//! The Stripe account rail: Shared Payment Tokens from a card the owner
//! enrolled on Stripe's own page.
//!
//! This is an adapter, the one place Stripe is named. It speaks Stripe's REST
//! API through an [`HttpFetch`] with a restricted key:
//!
//! - **enrol**: a Checkout Session in `setup` mode. The owner enters the card
//!   on Stripe's page; this VTA receives a PaymentMethod id, a brand and four
//!   digits, never the card.
//! - **mint**: `POST /v1/shared_payment/issued_tokens`, limited to the
//!   seller's network profile, the amount and an expiry, with the payment's
//!   reference as the `Idempotency-Key`, so a repeat is the same token.
//! - **revoke**, and **lookup** by repeating the mint under its key.
//!
//! **Run against Stripe's test mode in part** (2026-12-15; payments-tasks.md,
//! M5): issuing a token, the repeat under its key, lookup, revoke and a
//! refused payment method, through `vta-service`'s fetch adapter; and, by
//! hand, opening the hosted enrolment page. Not run: a completed enrolment,
//! a charged token, live mode. What is still open is marked `UNVERIFIED`.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::guard;
use crate::http::{HttpError, HttpFetch, HttpRequest, HttpResponse};
use crate::model::{DeploymentMode, LastFour, PaymentReference, RailId};
use crate::money::Currency;
use crate::rail::{
    Credential, CredentialKind, CredentialRef, CredentialSecret, Cursor, EnrolOutcome,
    EnrolRequest, EnrolmentKind, EventPage, MintOutcome, MintRequest, ProviderEnforcement,
    ProviderRecord, ProviderState, Rail, RailDescriptor, RailError, Reporting, RevokeOutcome,
};

/// The rail's identifier.
pub const STRIPE_RAIL_ID: &str = "com.stripe.shared-payment-token";
/// The API version every request is pinned to.
///
/// Accepted by Stripe's test mode for every call this rail makes (2026-12-15).
pub const API_VERSION: &str = "2026-11-18.endive";
const API: &str = "https://api.stripe.com";

/// How the rail is set up.
pub struct StripeConfig {
    /// A restricted key (`rk_live_…` or `rk_test_…`). Never a secret key.
    pub restricted_key: Zeroizing<String>,
    /// Where Stripe sends the owner's device when enrolment ends.
    pub enrol_return_url: String,
    /// The currencies this account can issue tokens in.
    pub currencies: Vec<Currency>,
}

/// What the rail is, for the currencies an account issues tokens in. Needs no
/// key, so a host can describe the rail before one is set.
#[must_use]
pub fn descriptor(currencies: &[Currency]) -> RailDescriptor {
    RailDescriptor {
        // Cannot be reached: the literal is a valid identifier.
        id: RailId::new(STRIPE_RAIL_ID).unwrap_or_else(|_| unreachable!()),
        api_version: API_VERSION.to_owned(),
        enrolment: EnrolmentKind::HostedPage,
        credential_kinds: vec![CredentialKind::SharedPaymentToken],
        enforces: ProviderEnforcement {
            amount: true,
            seller: true,
            expiry: true,
        },
        prompts_owner_each_payment: false,
        reporting: Reporting::Polling,
        currencies: currencies.to_vec(),
        // Issuing a token for someone else's card is a business's act.
        modes: vec![DeploymentMode::Personal, DeploymentMode::RegisteredBusiness],
        hosts: vec![
            "api.stripe.com".to_owned(),
            "checkout.stripe.com".to_owned(),
        ],
    }
}

/// The Stripe account rail.
pub struct StripeRail<H> {
    http: H,
    config: StripeConfig,
    /// The tokens minted by this process, by payment reference: the only way
    /// to find one without the request that minted it.
    minted: Mutex<BTreeMap<PaymentReference, String>>,
}

/// What a call to Stripe came to.
enum Answer {
    Ok(Value),
    /// Stripe refused, and did nothing.
    Refused {
        kind: String,
        message: String,
    },
    /// Not done; try again.
    Busy,
    /// Sent, and what happened is not known.
    Lost,
}

fn form(pairs: &[(&str, &str)]) -> Vec<u8> {
    fn encode(text: &str, out: &mut String) {
        for byte in text.bytes() {
            match byte {
                b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                    out.push(byte as char);
                }
                _ => out.push_str(&format!("%{byte:02X}")),
            }
        }
    }
    let mut body = String::new();
    for (name, value) in pairs {
        if !body.is_empty() {
            body.push('&');
        }
        encode(name, &mut body);
        body.push('=');
        encode(value, &mut body);
    }
    body.into_bytes()
}

/// An identifier Stripe returned, safe to put in a path.
fn path_id(id: &str) -> Result<&str, RailError> {
    let plain = !id.is_empty()
        && id.len() <= 255
        && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    plain.then_some(id).ok_or(RailError::Unsupported)
}

impl<H: HttpFetch> StripeRail<H> {
    /// A rail over `http`. Refuses a key that is not a restricted key: a
    /// secret key can do everything the account can.
    pub fn new(http: H, config: StripeConfig) -> Result<Self, RailError> {
        let key = config.restricted_key.as_str();
        if !(key.starts_with("rk_live_") || key.starts_with("rk_test_")) {
            return Err(RailError::Unsupported);
        }
        if !config.enrol_return_url.starts_with("https://") {
            return Err(RailError::Unsupported);
        }
        Ok(Self {
            http,
            config,
            minted: Mutex::new(BTreeMap::new()),
        })
    }

    /// Whether the rail's key is a live-mode key.
    pub fn livemode(&self) -> bool {
        self.config.restricted_key.starts_with("rk_live_")
    }

    // Never held across an await.
    fn minted(&self) -> MutexGuard<'_, BTreeMap<PaymentReference, String>> {
        self.minted.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn call(
        &self,
        method: &'static str,
        path: &str,
        body: &[(&str, &str)],
        idempotency_key: Option<&str>,
    ) -> Answer {
        let mut headers = vec![
            (
                "Authorization".to_owned(),
                format!("Bearer {}", self.config.restricted_key.as_str()),
            ),
            ("Stripe-Version".to_owned(), API_VERSION.to_owned()),
        ];
        if method == "POST" {
            headers.push((
                "Content-Type".to_owned(),
                "application/x-www-form-urlencoded".to_owned(),
            ));
        }
        if let Some(key) = idempotency_key {
            headers.push(("Idempotency-Key".to_owned(), key.to_owned()));
        }
        let request = HttpRequest {
            method,
            url: format!("{API}{path}"),
            headers,
            body: if method == "POST" {
                form(body)
            } else {
                Vec::new()
            },
        };
        let response: HttpResponse = match self.http.send(request).await {
            Ok(response) => response,
            // A read that got no answer did nothing; a write may have.
            Err(HttpError::NoAnswer) if method == "POST" => return Answer::Lost,
            Err(_) => return Answer::Busy,
        };
        let json: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        // Whatever Stripe sent, nothing that reads as a card number goes on.
        if guard::check_json(&json).is_err() {
            return Answer::Refused {
                kind: "card_data".to_owned(),
                message: "the provider returned card data".to_owned(),
            };
        }
        match response.status {
            200..=299 if json.is_object() => Answer::Ok(json),
            // Rate limited, or a request with the same key still running.
            409 | 429 => Answer::Busy,
            500..=599 if method == "POST" => Answer::Lost,
            500..=599 => Answer::Busy,
            _ => {
                let text = |name: &str| {
                    json["error"][name]
                        .as_str()
                        .unwrap_or_default()
                        .chars()
                        .take(200)
                        .collect::<String>()
                };
                Answer::Refused {
                    kind: text("type"),
                    message: text("message"),
                }
            }
        }
    }

    fn state_of(token: &Value) -> ProviderState {
        // UNVERIFIED: the token object shows what was captured and no charge
        // id, so the token's own id stands in for the charge.
        let captured = token["usage_details"]["amount_captured"]["value"]
            .as_u64()
            .unwrap_or(0);
        if captured > 0 {
            return ProviderState::Used {
                charge: token["id"].as_str().unwrap_or_default().to_owned(),
            };
        }
        match (
            token["status"].as_str(),
            token["deactivated_reason"].as_str(),
        ) {
            (Some("active" | "requires_action"), _) => ProviderState::Active,
            (_, Some("expired")) => ProviderState::Expired,
            _ => ProviderState::Revoked,
        }
    }

    fn mint_form(request: &MintRequest) -> [(&'static str, String); 5] {
        [
            ("payment_method", request.provider_reference.clone()),
            (
                "seller_details[network_business_profile]",
                request.seller.clone(),
            ),
            (
                "usage_limits[currency]",
                request.amount.currency.as_str().to_ascii_lowercase(),
            ),
            // The currency's smallest unit, as every other Stripe amount is
            // (accepted in test mode; no charge has been made to confirm it).
            (
                "usage_limits[max_amount]",
                request.amount.amount.to_string(),
            ),
            (
                "usage_limits[expires_at]",
                crate::time::unix_secs(request.expires_at).to_string(),
            ),
        ]
    }

    async fn issue(&self, request: &MintRequest) -> Answer {
        let pairs = Self::mint_form(request);
        let body: Vec<(&str, &str)> = pairs.iter().map(|(n, v)| (*n, v.as_str())).collect();
        self.call(
            "POST",
            "/v1/shared_payment/issued_tokens",
            &body,
            Some(request.key.as_str()),
        )
        .await
    }
}

#[async_trait]
impl<H: HttpFetch> Rail for StripeRail<H> {
    fn describe(&self) -> RailDescriptor {
        descriptor(&self.config.currencies)
    }

    async fn enrol(&self, request: EnrolRequest) -> Result<EnrolOutcome, RailError> {
        // The same key returns the same session for as long as Stripe keeps
        // the key, which is as long as a session lives.
        let key = format!("enrol-{}", request.idempotency_key);
        let created = self
            .call(
                "POST",
                "/v1/checkout/sessions",
                &[
                    ("mode", "setup"),
                    ("currency", "usd"),
                    ("customer_creation", "always"),
                    ("success_url", &self.config.enrol_return_url),
                    ("client_reference_id", &request.idempotency_key),
                ],
                Some(&key),
            )
            .await;
        let session = match created {
            Answer::Ok(session) => session,
            Answer::Busy | Answer::Lost => return Err(RailError::Unavailable),
            Answer::Refused { kind, message } => {
                return Err(RailError::Rejected(format!("{kind}: {message}")));
            }
        };
        let id = path_id(session["id"].as_str().unwrap_or_default())?;
        // The repeat above answers with the session as it was created, so
        // read it as it is now.
        // Test mode answers with the setup intent expanded.
        let path = format!("/v1/checkout/sessions/{id}?expand%5B%5D=setup_intent");
        let Answer::Ok(current) = self.call("GET", &path, &[], None).await else {
            return Err(RailError::Unavailable);
        };
        let method = current["setup_intent"]["payment_method"].as_str();
        let (Some("complete"), Some(method)) = (current["status"].as_str(), method) else {
            return match current["url"].as_str() {
                Some(url) if url.starts_with("https://") => Ok(EnrolOutcome::Continue {
                    url: url.to_owned(),
                }),
                // Expired, or complete with nothing set up.
                _ => Err(RailError::Rejected("the enrolment ended unfinished".into())),
            };
        };
        let method = path_id(method)?;
        let Answer::Ok(card) = self
            .call("GET", &format!("/v1/payment_methods/{method}"), &[], None)
            .await
        else {
            return Err(RailError::Unavailable);
        };
        Ok(EnrolOutcome::Enrolled {
            provider_reference: method.to_owned(),
            brand: card["card"]["brand"].as_str().map(str::to_owned),
            last_four: card["card"]["last4"]
                .as_str()
                .and_then(|digits| LastFour::new(digits).ok()),
        })
    }

    async fn mint(&self, request: MintRequest) -> Result<MintOutcome, RailError> {
        path_id(&request.provider_reference)?;
        match self.issue(&request).await {
            Answer::Ok(token) => {
                let id = token["id"].as_str().unwrap_or_default();
                if !id.starts_with("spt_") || path_id(id).is_err() {
                    return Err(RailError::Rejected("not a shared payment token".into()));
                }
                if token["livemode"].as_bool() != Some(self.livemode()) {
                    return Err(RailError::Rejected("a token for the other mode".into()));
                }
                self.minted().insert(request.key.clone(), id.to_owned());
                match token["status"].as_str() {
                    Some("active") => Ok(MintOutcome::Minted(Credential {
                        // The token's id is what pays, so it is not the
                        // name kept for it.
                        reference: CredentialRef(format!("stripe:{}", request.key.as_str())),
                        kind: CredentialKind::SharedPaymentToken,
                        secret: CredentialSecret::new(id.to_owned()),
                        expires_at: request.expires_at,
                    })),
                    // The bank wants the owner, and the token object gives
                    // nowhere to send them.
                    Some("requires_action") => Ok(MintOutcome::Declined {
                        reason: "the card's bank asks for its owner".to_owned(),
                    }),
                    _ => Ok(MintOutcome::Declined {
                        reason: "the token is not active".to_owned(),
                    }),
                }
            }
            Answer::Refused { kind, message } => match kind.as_str() {
                "idempotency_error" => Err(RailError::KeyReused),
                "card_error" => Ok(MintOutcome::Declined { reason: message }),
                _ => Err(RailError::Rejected(format!("{kind}: {message}"))),
            },
            Answer::Busy => Err(RailError::Unavailable),
            Answer::Lost => Ok(MintOutcome::Unknown),
        }
    }

    async fn revoke(&self, credential: &CredentialRef) -> Result<RevokeOutcome, RailError> {
        // The name kept for a token is its payment's reference; the token
        // itself is found among those this process minted.
        let key = credential
            .0
            .strip_prefix("stripe:")
            .and_then(|key| PaymentReference::new(key).ok())
            .ok_or(RailError::Unsupported)?;
        let Some(id) = self.minted().get(&key).cloned() else {
            // Minted by an earlier process: `lookup_request` finds it again.
            return Err(RailError::Unavailable);
        };
        let path = format!("/v1/shared_payment/issued_tokens/{}/revoke", path_id(&id)?);
        match self.call("POST", &path, &[], None).await {
            Answer::Ok(token) => Ok(match Self::state_of(&token) {
                ProviderState::Revoked => RevokeOutcome::Revoked,
                _ => RevokeOutcome::AlreadyGone,
            }),
            // Already deactivated, used or expired.
            Answer::Refused { .. } => Ok(RevokeOutcome::AlreadyGone),
            Answer::Busy | Answer::Lost => Err(RailError::Unavailable),
        }
    }

    async fn lookup(&self, key: &PaymentReference) -> Result<Option<ProviderRecord>, RailError> {
        let Some(id) = self.minted().get(key).cloned() else {
            // Stripe has no search by key. Not knowing is not "none exists".
            return Err(RailError::Unavailable);
        };
        let path = format!("/v1/shared_payment/issued_tokens/{}", path_id(&id)?);
        match self.call("GET", &path, &[], None).await {
            Answer::Ok(token) => Ok(Some(ProviderRecord {
                credential: CredentialRef(format!("stripe:{}", key.as_str())),
                state: Self::state_of(&token),
            })),
            _ => Err(RailError::Unavailable),
        }
    }

    /// Finds the token by repeating the request that minted it: under the
    /// same `Idempotency-Key` Stripe answers with the same token.
    async fn lookup_request(
        &self,
        request: &MintRequest,
    ) -> Result<Option<ProviderRecord>, RailError> {
        if !self.minted().contains_key(&request.key) {
            match self.issue(request).await {
                Answer::Ok(token) => {
                    let id = token["id"].as_str().unwrap_or_default();
                    path_id(id)?;
                    self.minted().insert(request.key.clone(), id.to_owned());
                }
                // Refused now, so no token was made then: a repeat of a
                // request that had succeeded is answered with its token.
                Answer::Refused { kind, .. } if kind != "idempotency_error" => return Ok(None),
                _ => return Err(RailError::Unavailable),
            }
        }
        self.lookup(&request.key).await
    }

    async fn events(&self, since: Cursor) -> Result<EventPage, RailError> {
        // Not read yet. Test mode lists `shared_payment.issued_token.active`
        // and `.deactivated` at `GET /v1/events` to a restricted key; the
        // event of a charge is UNVERIFIED, since no test token has been
        // charged. A payment's outcome comes from `lookup` meanwhile.
        Ok(EventPage {
            events: Vec::new(),
            next: since,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::money::Money;
    use std::collections::VecDeque;

    #[derive(Default)]
    struct Script {
        answers: Mutex<VecDeque<Result<HttpResponse, HttpError>>>,
        sent: Mutex<Vec<HttpRequest>>,
    }

    #[async_trait]
    impl HttpFetch for &Script {
        async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
            self.sent.lock().unwrap().push(request);
            self.answers
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Err(HttpError::NoAnswer))
        }
    }

    impl Script {
        fn answer(&self, status: u16, body: Value) {
            self.answers.lock().unwrap().push_back(Ok(HttpResponse {
                status,
                headers: Vec::new(),
                body: body.to_string().into_bytes(),
            }));
        }
        fn sent(&self, index: usize) -> HttpRequest {
            self.sent.lock().unwrap()[index].clone()
        }
        fn header(&self, index: usize, name: &str) -> Option<String> {
            self.sent(index)
                .headers
                .iter()
                .find(|(field, _)| field == name)
                .map(|(_, value)| value.clone())
        }
    }

    fn rail(script: &Script) -> StripeRail<&Script> {
        StripeRail::new(script, config("rk_test_abc")).unwrap()
    }

    fn config(key: &str) -> StripeConfig {
        StripeConfig {
            restricted_key: Zeroizing::new(key.to_owned()),
            enrol_return_url: "https://wallet.example/enrolled".to_owned(),
            currencies: vec![Currency::new("USD").unwrap()],
        }
    }

    fn request() -> MintRequest {
        MintRequest {
            key: PaymentReference::new("order-1").unwrap(),
            provider_reference: "pm_1".to_owned(),
            amount: Money::new(1_250, Currency::new("USD").unwrap()),
            seller: "profile_61".to_owned(),
            expires_at: crate::time::parse("2026-12-16T12:10:00Z").unwrap(),
        }
    }

    fn token(status: &str) -> Value {
        serde_json::json!({
            "id": "spt_1N4", "object": "shared_payment.issued_token", "livemode": false,
            "status": status, "usage_details": {"amount_captured": {"value": 0, "currency": "usd"}}
        })
    }

    #[test]
    fn only_a_restricted_key_and_an_https_return_address_are_accepted() {
        let script = Script::default();
        for key in ["sk_live_abc", "sk_test_abc", "pk_live_abc", ""] {
            assert!(StripeRail::new(&script, config(key)).is_err(), "{key}");
        }
        assert!(StripeRail::new(&script, config("rk_live_abc")).is_ok());
        let mut plain = config("rk_test_abc");
        plain.enrol_return_url = "http://wallet.example/".to_owned();
        assert!(StripeRail::new(&script, plain).is_err());
    }

    #[tokio::test]
    async fn a_token_is_issued_for_the_seller_the_amount_and_the_expiry_under_the_reference() {
        let script = Script::default();
        script.answer(200, token("active"));
        let rail = rail(&script);
        let MintOutcome::Minted(credential) = rail.mint(request()).await.unwrap() else {
            panic!("not minted");
        };
        assert_eq!(credential.secret.expose(), "spt_1N4");
        // The name kept for it is not the token.
        assert_eq!(credential.reference.0, "stripe:order-1");

        let sent = script.sent(0);
        assert_eq!(sent.method, "POST");
        assert_eq!(
            sent.url,
            "https://api.stripe.com/v1/shared_payment/issued_tokens"
        );
        assert_eq!(
            String::from_utf8(sent.body).unwrap(),
            "payment_method=pm_1&seller_details%5Bnetwork_business_profile%5D=profile_61\
             &usage_limits%5Bcurrency%5D=usd&usage_limits%5Bmax_amount%5D=1250\
             &usage_limits%5Bexpires_at%5D=1797423000"
        );
        assert_eq!(
            script.header(0, "Idempotency-Key").as_deref(),
            Some("order-1")
        );
        assert_eq!(
            script.header(0, "Stripe-Version").as_deref(),
            Some(API_VERSION)
        );
        assert_eq!(
            script.header(0, "Authorization").as_deref(),
            Some("Bearer rk_test_abc")
        );
    }

    #[tokio::test]
    async fn stripes_answers_map_to_declined_reused_unavailable_and_unknown() {
        let script = Script::default();
        let rail = rail(&script);
        let error = |kind: &str| serde_json::json!({"error": {"type": kind, "message": "why"}});

        script.answer(402, error("card_error"));
        assert!(matches!(
            rail.mint(request()).await,
            Ok(MintOutcome::Declined { reason }) if reason == "why"
        ));
        script.answer(400, error("idempotency_error"));
        assert!(matches!(
            rail.mint(request()).await,
            Err(RailError::KeyReused)
        ));
        script.answer(400, error("invalid_request_error"));
        assert!(matches!(
            rail.mint(request()).await,
            Err(RailError::Rejected(_))
        ));
        script.answer(429, Value::Null);
        assert!(matches!(
            rail.mint(request()).await,
            Err(RailError::Unavailable)
        ));
        // A write that got a server error, or no answer, may have happened.
        script.answer(500, Value::Null);
        assert!(matches!(
            rail.mint(request()).await,
            Ok(MintOutcome::Unknown)
        ));
        assert!(matches!(
            rail.mint(request()).await,
            Ok(MintOutcome::Unknown)
        ));
        // A bank's own check has nowhere to send the owner.
        script.answer(200, token("requires_action"));
        assert!(matches!(
            rail.mint(request()).await.unwrap(),
            MintOutcome::Declined { .. }
        ));
    }

    #[tokio::test]
    async fn a_token_for_the_other_mode_or_carrying_card_data_is_refused() {
        let script = Script::default();
        let rail = rail(&script);
        let mut live = token("active");
        live["livemode"] = Value::Bool(true);
        script.answer(200, live);
        assert!(matches!(
            rail.mint(request()).await,
            Err(RailError::Rejected(_))
        ));

        let mut leaky = token("active");
        leaky["card"] = serde_json::json!({"number": "4242424242424242"});
        script.answer(200, leaky);
        assert!(matches!(
            rail.mint(request()).await,
            Err(RailError::Rejected(_))
        ));
    }

    #[tokio::test]
    async fn a_token_is_found_again_after_a_restart_by_repeating_its_request() {
        let script = Script::default();
        // A new process: nothing minted in memory.
        let rail = rail(&script);
        assert_eq!(
            rail.lookup(&request().key).await,
            Err(RailError::Unavailable),
            "not knowing is not none"
        );
        // The repeat answers with the token, then its current state is read.
        script.answer(200, token("active"));
        let mut used = token("deactivated");
        used["usage_details"]["amount_captured"]["value"] = serde_json::json!(1_250);
        script.answer(200, used);
        let found = rail.lookup_request(&request()).await.unwrap().unwrap();
        assert_eq!(
            found.state,
            ProviderState::Used {
                charge: "spt_1N4".to_owned()
            }
        );
        assert_eq!(
            script.header(0, "Idempotency-Key").as_deref(),
            Some("order-1")
        );
        assert_eq!(
            script.sent(1).url,
            "https://api.stripe.com/v1/shared_payment/issued_tokens/spt_1N4"
        );
    }

    #[tokio::test]
    async fn a_token_is_revoked_by_its_payments_reference() {
        let script = Script::default();
        let rail = rail(&script);
        script.answer(200, token("active"));
        let MintOutcome::Minted(credential) = rail.mint(request()).await.unwrap() else {
            panic!("not minted");
        };
        let mut revoked = token("deactivated");
        revoked["deactivated_reason"] = serde_json::json!("revoked");
        script.answer(200, revoked);
        assert_eq!(
            rail.revoke(&credential.reference).await,
            Ok(RevokeOutcome::Revoked)
        );
        assert_eq!(
            script.sent(1).url,
            "https://api.stripe.com/v1/shared_payment/issued_tokens/spt_1N4/revoke"
        );
        // Already gone is not an error; an outage is.
        script.answer(
            400,
            serde_json::json!({"error": {"type": "invalid_request_error"}}),
        );
        assert_eq!(
            rail.revoke(&credential.reference).await,
            Ok(RevokeOutcome::AlreadyGone)
        );
        assert_eq!(
            rail.revoke(&credential.reference).await,
            Err(RailError::Unavailable)
        );
    }

    #[tokio::test]
    async fn enrolment_sends_the_owner_to_stripes_page_and_returns_only_brand_and_last_four() {
        let script = Script::default();
        let rail = rail(&script);
        let enrol = || {
            rail.enrol(EnrolRequest {
                owner: "did:example:owner".to_owned(),
                idempotency_key: "ins_1".to_owned(),
                redirect_uri: None,
            })
        };
        let open = serde_json::json!({
            "id": "cs_test_1", "status": "open", "url": "https://checkout.stripe.com/c/pay/cs_test_1"
        });
        script.answer(200, open.clone());
        script.answer(200, open.clone());
        assert_eq!(
            enrol().await,
            Ok(EnrolOutcome::Continue {
                url: "https://checkout.stripe.com/c/pay/cs_test_1".to_owned()
            })
        );
        let body = String::from_utf8(script.sent(0).body).unwrap();
        assert!(body.starts_with("mode=setup&"), "{body}");
        assert_eq!(
            script.header(0, "Idempotency-Key").as_deref(),
            Some("enrol-ins_1")
        );

        // The owner finished: the repeat returns the same session, read anew.
        script.answer(200, open);
        script.answer(
            200,
            serde_json::json!({"id": "cs_test_1", "status": "complete",
                               "setup_intent": {"payment_method": "pm_9"}}),
        );
        script.answer(
            200,
            serde_json::json!({"id": "pm_9", "card": {"brand": "visa", "last4": "4242"}}),
        );
        assert_eq!(
            enrol().await,
            Ok(EnrolOutcome::Enrolled {
                provider_reference: "pm_9".to_owned(),
                brand: Some("visa".to_owned()),
                last_four: LastFour::new("4242").ok(),
            })
        );
    }
}
