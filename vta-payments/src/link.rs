//! The Stripe Link rail: Shared Payment Tokens from the owner's own Link
//! wallet, each one approved by the owner in Link.
//!
//! This is an adapter, the one place Link is named. Design and decisions:
//! `docs/05-design-notes/payments-link-rail.md`. It speaks two hosts through
//! an [`HttpFetch`]:
//!
//! - `login.link.com`, as the operator's own OAuth confidential client
//!   (decision 1: each operator registers one). **enrol** sends the owner's
//!   device to Link's consent page (authorization code with PKCE `S256`); the
//!   owner's application hands the returned state and code back
//!   (`payments/instruments/authorize`, [`Rail::finish_enrolment`]), and the
//!   rail exchanges the code itself. The refresh token is kept in [`LinkGrants`], never
//!   here, and is replaced on every refresh because Link rotates it.
//! - `api.link.com`, with the owner's access token. **mint** creates a spend
//!   request for a `shared_payment_token` only (the default kind may be a
//!   card number, payments.md §1 rule 1), bound to the seller's network
//!   profile and the amount, with the payment's reference as its
//!   `idempotency_key`. The owner approves it in Link (`NeedsOwner` until
//!   then), and the token is read with `include=shared_payment_token`.
//!   **revoke** cancels the spend request; **lookup** reads it again.
//!
//! What the owner's country must be is configuration, not code (decision 2):
//! enrolment reads the Link account's country and refuses one the operator
//! has not listed. Every currency is passed through as configured.
//! Approval policies (unattended spending from a Link balance) are not used
//! (decision 3), so every payment prompts the owner.
//!
//! **Not run against Link.** The wire shapes come from Stripe's Link
//! documentation and the `stripe/link-cli` SDK source as read on 2026-12-18
//! (decision 4: tested against a scripted Link until test-mode OAuth is
//! confirmed). Points no source states are marked `UNVERIFIED`.

use std::collections::BTreeMap;
use std::sync::{Mutex, MutexGuard, PoisonError};

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::guard;
use crate::http::{HttpError, HttpFetch, HttpRequest, HttpResponse};
use crate::model::{DeploymentMode, PaymentReference, RailId};
use crate::money::Currency;
use crate::rail::{
    Credential, CredentialKind, CredentialRef, CredentialSecret, Cursor, EnrolOutcome,
    EnrolRequest, EnrolReturn, EnrolmentKind, EventPage, MintOutcome, MintRequest,
    ProviderEnforcement, ProviderRecord, ProviderState, Rail, RailDescriptor, RailError, Reporting,
    RevokeOutcome,
};

/// The rail's identifier.
pub const LINK_RAIL_ID: &str = "com.stripe.link.shared-payment-token";
/// What the adapter is pinned to. Link's API takes no version header, so
/// this names the source the wire shapes were read from.
pub const API_VERSION: &str = "link-api-unversioned/link-cli-2026-12-18";

const API: &str = "https://api.link.com";
const LOGIN: &str = "https://login.link.com";
/// The scopes asked for: payments, and the account's country (`userinfo`).
const SCOPE: &str = "payment_methods.agentic userinfo:read";
/// Link refuses a spend request whose `context` is shorter.
const MIN_CONTEXT: usize = 100;
/// The metadata key a spend request carries its payment's reference under,
/// so a lost answer can be found again.
const REFERENCE_KEY: &str = "vta_payment_reference";

/// How the rail is set up: the operator's own Link OAuth client.
pub struct LinkConfig {
    /// The OAuth client's identifier.
    pub client_id: String,
    /// The OAuth client's secret.
    pub client_secret: Zeroizing<String>,
    /// The Stripe publishable key the client was registered with
    /// (`pk_live_…` or `pk_test_…`). Link's consent page and token endpoint
    /// ask for it.
    pub publishable_key: String,
    /// The redirect addresses registered for the client, one for each
    /// application of the owner's that finishes a link. An enrolment uses
    /// exactly one of them ([`choose_redirect`]).
    pub redirect_uris: Vec<String>,
    /// The currencies to pay in.
    pub currencies: Vec<Currency>,
    /// The countries (ISO 3166-1 alpha-2) an owner's Link account may be in.
    /// Link serves `US` and `CA` today.
    pub owner_countries: Vec<String>,
    /// Ask Link for test spend requests: no money moves.
    pub test_mode: bool,
}

/// The longest redirect address taken: percent-encoded into the consent
/// page's address it still fits `ownerActionUrl`.
const MAX_REDIRECT: usize = 512;

/// Whether `uris` can be a client's redirect addresses: one at least, each an
/// HTTPS address of at most 512 characters with no fragment.
#[must_use]
pub fn redirects_ok(uris: &[String]) -> bool {
    !uris.is_empty()
        && uris.iter().all(|uri| {
            uri.starts_with("https://") && uri.len() <= MAX_REDIRECT && !uri.contains('#')
        })
}

/// The redirect address an enrolment uses. `asked` must equal a listed one,
/// character for character: no prefix, no wildcard, nothing normalised
/// (RFC 9700 §2.1). With none asked for, the listed one if there is only one.
pub fn choose_redirect(listed: &[String], asked: Option<&str>) -> Result<String, RailError> {
    match (asked, listed) {
        (Some(asked), _) => listed
            .iter()
            .find(|uri| *uri == asked)
            .cloned()
            .ok_or(RailError::RedirectNotAllowed),
        (None, [only]) => Ok(only.clone()),
        (None, _) => Err(RailError::RedirectRequired),
    }
}

/// What the rail is, for the currencies configured. Needs no secret, so a
/// host can describe the rail before one is set.
#[must_use]
pub fn descriptor(currencies: &[Currency]) -> RailDescriptor {
    RailDescriptor {
        // Cannot be reached: the literal is a valid identifier.
        id: RailId::new(LINK_RAIL_ID).unwrap_or_else(|_| unreachable!()),
        api_version: API_VERSION.to_owned(),
        enrolment: EnrolmentKind::AccountLink,
        credential_kinds: vec![CredentialKind::SharedPaymentToken],
        enforces: ProviderEnforcement {
            amount: true,
            seller: true,
            // Link's spend request lasts at least three hours, so the VTA's
            // shorter expiry is its own (it revokes), not the provider's.
            expiry: false,
        },
        // Every spend request waits for the owner in Link (VTI-PAY-043).
        prompts_owner_each_payment: true,
        reporting: Reporting::Polling,
        currencies: currencies.to_vec(),
        // The owner's own Link account: a person, or a community's card
        // holder.
        modes: vec![DeploymentMode::Personal, DeploymentMode::Community],
        hosts: vec!["login.link.com".to_owned(), "api.link.com".to_owned()],
    }
}

/// An authorization the owner has been sent to finish at Link.
pub struct PendingGrant {
    /// The enrolment it belongs to: the grant's name once finished.
    pub enrolment: String,
    /// The owner's DID.
    pub owner: String,
    /// The PKCE code verifier.
    pub verifier: Zeroizing<String>,
    /// The redirect address it was started with. The code is exchanged with
    /// this one and no other.
    pub redirect_uri: String,
}

/// A finished authorization: the owner's Link account, reachable by the
/// refresh token.
pub struct GrantRecord {
    /// The owner's DID.
    pub owner: String,
    /// The current refresh token. Link replaces it on every refresh.
    pub refresh_token: Zeroizing<String>,
}

/// Where the rail keeps owners' Link authorizations. The host implements it
/// over its encrypted store; every method is one durable write or read.
/// A failure is [`RailError::Unavailable`].
#[async_trait]
pub trait LinkGrants: Send + Sync {
    /// Records an authorization started under `state`.
    async fn begin(&self, state: &str, pending: PendingGrant) -> Result<(), RailError>;
    /// The authorization started for an enrolment and not yet finished, with
    /// its state.
    async fn pending_for(
        &self,
        enrolment: &str,
    ) -> Result<Option<(String, PendingGrant)>, RailError>;
    /// Takes the authorization started under `state`. Once only: a second
    /// call answers `None`.
    async fn take_pending(&self, state: &str) -> Result<Option<PendingGrant>, RailError>;
    /// The grant of that name.
    async fn grant(&self, grant: &str) -> Result<Option<GrantRecord>, RailError>;
    /// Stores a grant, replacing the one of that name.
    async fn put_grant(&self, grant: &str, record: GrantRecord) -> Result<(), RailError>;
    /// Forgets a grant, and any authorization still waiting for its
    /// enrolment.
    async fn forget(&self, grant: &str) -> Result<(), RailError>;
}

/// What a call to Link came to.
enum Answer {
    Ok(Value),
    /// Link refused, and did nothing.
    Refused {
        code: String,
        message: String,
    },
    /// Not done; try again.
    Busy,
    /// Sent, and what happened is not known.
    Lost,
}

/// The Stripe Link rail.
pub struct LinkRail<H, G> {
    http: H,
    grants: G,
    config: LinkConfig,
    /// Access tokens by grant. Held in memory only; a restart refreshes.
    access: Mutex<BTreeMap<String, Zeroizing<String>>>,
    /// Serialises refreshes: Link rotates the refresh token, so two
    /// refreshes of one grant at once would end it. An async mutex, held
    /// across the refresh call on purpose; nothing else takes it.
    refreshing: tokio::sync::Mutex<()>,
    /// The spend requests sent by this process, by payment reference: the
    /// grant, and the spend request's id once known.
    sent: Mutex<BTreeMap<PaymentReference, (String, Option<String>)>>,
}

fn form(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut body = String::new();
    for (name, value) in pairs {
        if !body.is_empty() {
            body.push('&');
        }
        body.push_str(&encode(name));
        body.push('=');
        body.push_str(&encode(value));
    }
    body.into_bytes()
}

fn encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// An identifier Link returned, safe to put in a path.
fn path_id(id: &str) -> Result<&str, RailError> {
    let plain = !id.is_empty()
        && id.len() <= 255
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    plain
        .then_some(id)
        .ok_or_else(|| RailError::Rejected("Link returned an unusable identifier".into()))
}

/// A grant's name: the enrolment's idempotency key, kept to characters a
/// provider reference and a credential reference carry safely.
fn grant_name(key: &str) -> Result<&str, RailError> {
    let plain = (1..=64).contains(&key.len())
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'));
    plain.then_some(key).ok_or(RailError::Unsupported)
}

/// `<grant>/<payment details id>`: which owner's Link account, and which of
/// its payment methods.
fn split_reference(reference: &str) -> Result<(&str, &str), RailError> {
    let (grant, details) = reference.split_once('/').ok_or(RailError::Unsupported)?;
    Ok((
        grant_name(grant)?,
        path_id(details).map_err(|_| RailError::Unsupported)?,
    ))
}

/// `link:<grant>/<spend request id>`. Names the spend request, which is not
/// what pays, so it is safe to store and log.
fn credential_ref(grant: &str, spend_request: &str) -> CredentialRef {
    CredentialRef(format!("link:{grant}/{spend_request}"))
}

fn parse_credential_ref(credential: &CredentialRef) -> Result<(&str, &str), RailError> {
    let rest = credential
        .0
        .strip_prefix("link:")
        .ok_or(RailError::Unsupported)?;
    split_reference(rest)
}

fn random_text() -> Result<Zeroizing<String>, RailError> {
    let mut bytes = Zeroizing::new([0_u8; 32]);
    getrandom::fill(bytes.as_mut()).map_err(|_| RailError::Unavailable)?;
    Ok(Zeroizing::new(URL_SAFE_NO_PAD.encode(bytes.as_ref())))
}

fn challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

/// The text Link shows the owner beside the approval. Link wants at least
/// [`MIN_CONTEXT`] characters.
fn context(request: &MintRequest) -> String {
    let mut text = format!(
        "Payment of {} {} (in the currency's smallest unit) to the seller with network \
         profile {}, asked for by an agent through your Verifiable Trust Agent within the \
         limits you set. Reference {}.",
        request.amount.amount,
        request.amount.currency.as_str(),
        request.seller,
        request.key.as_str(),
    );
    while text.chars().count() < MIN_CONTEXT {
        text.push(' ');
    }
    text
}

/// Where a spend request stands, read from its `status`.
/// UNVERIFIED: which states can still be charged is read from the status
/// names; no spend request has been charged through this adapter.
fn state_of(spend_request: &Value) -> ProviderState {
    let id = spend_request["id"].as_str().unwrap_or_default();
    match spend_request["status"].as_str() {
        Some("succeeded") => ProviderState::Used {
            charge: id.to_owned(),
        },
        Some("denied" | "canceled") => ProviderState::Revoked,
        Some("expired" | "failed") => ProviderState::Expired,
        // created, pending_approval, requires_action, approved, submitted,
        // and anything new: it may still be charged.
        _ => ProviderState::Active,
    }
}

/// The address the owner approves at, if the answer carries one.
fn approval_url(spend_request: &Value) -> Option<String> {
    ["approval_url", "approval_link"]
        .iter()
        .filter_map(|name| spend_request[*name].as_str())
        .chain(
            spend_request["status_details"]["requires_action"]["next_action"]["action_url"]
                .as_str(),
        )
        .find(|url| url.starts_with("https://"))
        .map(str::to_owned)
}

/// Whether a spend request is for what was asked. A repeat under the same
/// key with other terms answers with the first request's terms.
fn same_terms(spend_request: &Value, request: &MintRequest, details: &str) -> bool {
    let matches = |name: &str, expected: &str| match spend_request[name].as_str() {
        Some(value) => value.eq_ignore_ascii_case(expected),
        // UNVERIFIED: whether every field is echoed. An absent one is not
        // a mismatch; amount and currency are always checked.
        None => true,
    };
    spend_request["amount"].as_u64() == Some(request.amount.amount)
        && spend_request["currency"]
            .as_str()
            .is_some_and(|c| c.eq_ignore_ascii_case(request.amount.currency.as_str()))
        && matches("network_id", &request.seller)
        && matches("payment_details", details)
}

impl<H: HttpFetch, G: LinkGrants> LinkRail<H, G> {
    /// A rail over `http`, keeping grants in `grants`. Refuses a
    /// configuration that names no secret, no HTTPS redirect, no currency
    /// or no country.
    pub fn new(http: H, grants: G, config: LinkConfig) -> Result<Self, RailError> {
        let countries_ok = !config.owner_countries.is_empty()
            && config
                .owner_countries
                .iter()
                .all(|c| c.len() == 2 && c.bytes().all(|b| b.is_ascii_uppercase()));
        let usable = !config.client_id.is_empty()
            && !config.client_secret.is_empty()
            && (config.publishable_key.starts_with("pk_live_")
                || config.publishable_key.starts_with("pk_test_"))
            && redirects_ok(&config.redirect_uris)
            && !config.currencies.is_empty()
            && countries_ok;
        if !usable {
            return Err(RailError::Unsupported);
        }
        Ok(Self {
            http,
            grants,
            config,
            access: Mutex::new(BTreeMap::new()),
            refreshing: tokio::sync::Mutex::new(()),
            sent: Mutex::new(BTreeMap::new()),
        })
    }

    // Never held across an await.
    fn access(&self) -> MutexGuard<'_, BTreeMap<String, Zeroizing<String>>> {
        self.access.lock().unwrap_or_else(PoisonError::into_inner)
    }

    // Never held across an await.
    fn sent(&self) -> MutexGuard<'_, BTreeMap<PaymentReference, (String, Option<String>)>> {
        self.sent.lock().unwrap_or_else(PoisonError::into_inner)
    }

    async fn send(&self, request: HttpRequest) -> Answer {
        let method = request.method;
        self.answer_of(method, self.http.send(request).await)
    }

    async fn token_call(&self, pairs: &[(&str, &str)], path: &str) -> Answer {
        let mut body: Vec<(&str, &str)> = vec![
            ("client_id", self.config.client_id.as_str()),
            ("client_secret", self.config.client_secret.as_str()),
        ];
        body.extend_from_slice(pairs);
        self.send(HttpRequest {
            method: "POST",
            url: format!("{LOGIN}{path}"),
            headers: vec![
                (
                    "Authorization".to_owned(),
                    format!("Bearer {}", self.config.publishable_key),
                ),
                (
                    "Content-Type".to_owned(),
                    "application/x-www-form-urlencoded".to_owned(),
                ),
            ],
            body: form(&body),
        })
        .await
    }

    /// Keeps the tokens a token call returned: the refresh token durably
    /// first, then the access token in memory.
    async fn keep_tokens(
        &self,
        grant: &str,
        owner: String,
        answer: &Value,
    ) -> Result<Zeroizing<String>, RailError> {
        let (Some(access), Some(refresh)) = (
            answer["access_token"].as_str(),
            answer["refresh_token"].as_str(),
        ) else {
            return Err(RailError::Rejected("Link returned no tokens".into()));
        };
        let access = Zeroizing::new(access.to_owned());
        self.grants
            .put_grant(
                grant,
                GrantRecord {
                    owner,
                    refresh_token: Zeroizing::new(refresh.to_owned()),
                },
            )
            .await?;
        self.access().insert(grant.to_owned(), access.clone());
        Ok(access)
    }

    /// An access token for the grant: the one held, or a fresh one unless
    /// `stale` is the one held.
    async fn access_token(
        &self,
        grant: &str,
        stale: Option<&Zeroizing<String>>,
    ) -> Result<Zeroizing<String>, RailError> {
        let _one_at_a_time = self.refreshing.lock().await;
        if let Some(held) = self.access().get(grant).cloned()
            && stale != Some(&held)
        {
            return Ok(held);
        }
        let Some(record) = self.grants.grant(grant).await? else {
            return Err(RailError::Rejected(
                "the owner has not linked a Link account".into(),
            ));
        };
        let answer = self
            .token_call(
                &[
                    ("grant_type", "refresh_token"),
                    ("refresh_token", record.refresh_token.as_str()),
                ],
                "/auth/token",
            )
            .await;
        match answer {
            Answer::Ok(tokens) => self.keep_tokens(grant, record.owner, &tokens).await,
            // The owner revoked access at Link, or a lost refresh rotated the
            // token: only a new enrolment brings the account back.
            Answer::Refused { .. } => {
                self.access().remove(grant);
                Err(RailError::Rejected(
                    "the owner's Link authorization has ended; link the account again".into(),
                ))
            }
            Answer::Busy | Answer::Lost => Err(RailError::Unavailable),
        }
    }

    /// Calls the Link API as the grant's owner, refreshing the access token
    /// once if Link says it has expired.
    async fn api(
        &self,
        grant: &str,
        method: &'static str,
        path: &str,
        body: Option<&Value>,
    ) -> Answer {
        let mut stale = None;
        for _ in 0..2 {
            let token = match self.access_token(grant, stale.as_ref()).await {
                Ok(token) => token,
                Err(RailError::Rejected(message)) => {
                    return Answer::Refused {
                        code: "grant_ended".to_owned(),
                        message,
                    };
                }
                Err(_) => return Answer::Busy,
            };
            let mut headers = vec![(
                "Authorization".to_owned(),
                format!("Bearer {}", token.as_str()),
            )];
            if body.is_some() {
                headers.push(("Content-Type".to_owned(), "application/json".to_owned()));
            }
            let request = HttpRequest {
                method,
                url: format!("{API}{path}"),
                headers,
                body: body.map(Value::to_string).unwrap_or_default().into_bytes(),
            };
            // A 401 was not acted on, so it is safe to send again.
            let response = self.http.send(request).await;
            if let Ok(HttpResponse { status: 401, .. }) = response {
                stale = Some(token);
                continue;
            }
            return self.answer_of(method, response);
        }
        Answer::Refused {
            code: "unauthorized".to_owned(),
            message: "Link refused the owner's access token".to_owned(),
        }
    }

    fn answer_of(&self, method: &str, response: Result<HttpResponse, HttpError>) -> Answer {
        let writes = method == "POST";
        let response = match response {
            Ok(response) => response,
            // A read that got no answer did nothing; a write may have.
            Err(HttpError::NoAnswer) if writes => return Answer::Lost,
            Err(_) => return Answer::Busy,
        };
        let json: Value = serde_json::from_slice(&response.body).unwrap_or(Value::Null);
        // Whatever Link sent, nothing that reads as a card number goes on.
        if guard::check_json(&json).is_err() {
            return Answer::Refused {
                code: "card_data".to_owned(),
                message: "the provider returned card data".to_owned(),
            };
        }
        let text = |value: &Value| {
            value
                .as_str()
                .unwrap_or_default()
                .chars()
                .take(200)
                .collect::<String>()
        };
        match response.status {
            200..=299 if json.is_object() => Answer::Ok(json),
            // A duplicate create names the spend request it duplicates.
            429 if json["error"]["duplicate_spend_request"].is_object() => {
                Answer::Ok(json["error"]["duplicate_spend_request"].clone())
            }
            429 | 409 => Answer::Busy,
            500..=599 if writes => Answer::Lost,
            500..=599 => Answer::Busy,
            _ => Answer::Refused {
                code: match &json["error"] {
                    Value::String(code) => code.chars().take(200).collect(),
                    error => text(&error["code"]),
                },
                message: text(&json["error"]["message"]),
            },
        }
    }

    fn authorize_url(&self, state: &str, verifier: &str, redirect_uri: &str) -> String {
        format!(
            "{LOGIN}/auth?key={}&client_id={}&redirect_uri={}&response_type=code&scope={}\
             &state={}&code_challenge={}&code_challenge_method=S256",
            encode(&self.config.publishable_key),
            encode(&self.config.client_id),
            encode(redirect_uri),
            encode(SCOPE),
            encode(state),
            challenge(verifier),
        )
    }

    /// Takes the state and code Link returned for an enrolment, and
    /// exchanges the code. The state must be the one this enrolment's
    /// authorization was started under, and is used once: it is taken
    /// before the code is sent.
    async fn exchange(&self, enrolment: EnrolReturn) -> Result<(), RailError> {
        let grant = grant_name(&enrolment.idempotency_key)?;
        let waiting = self.grants.pending_for(grant).await?;
        let ours = waiting.as_ref().is_some_and(|(state, pending)| {
            *state == enrolment.state && pending.owner == enrolment.owner
        });
        if !ours {
            // A repeat after success finds the state used and the grant made.
            return match self.grants.grant(grant).await? {
                Some(record) if record.owner == enrolment.owner && waiting.is_none() => Ok(()),
                _ => Err(RailError::Rejected(
                    "no Link authorization of this enrolment is waiting under that state".into(),
                )),
            };
        }
        // An address the operator has since taken off the list is not used.
        if let Some((_, pending)) = &waiting {
            choose_redirect(&self.config.redirect_uris, Some(&pending.redirect_uri))?;
        }
        let Some(pending) = self.grants.take_pending(&enrolment.state).await? else {
            return Err(RailError::Rejected(
                "no Link authorization of this enrolment is waiting under that state".into(),
            ));
        };
        let answer = self
            .token_call(
                &[
                    ("grant_type", "authorization_code"),
                    ("redirect_uri", pending.redirect_uri.as_str()),
                    ("code", enrolment.code.as_str()),
                    ("code_verifier", pending.verifier.as_str()),
                ],
                "/auth/token",
            )
            .await;
        match answer {
            Answer::Ok(tokens) => {
                self.keep_tokens(grant, pending.owner, &tokens).await?;
                Ok(())
            }
            Answer::Refused { code, .. } => Err(RailError::Rejected(format!(
                "Link refused the authorization: {code}"
            ))),
            // The code is single use: the owner starts again.
            Answer::Busy | Answer::Lost => Err(RailError::Unavailable),
        }
    }

    /// Ends a grant at Link and forgets it, with any authorization still
    /// waiting. With no grant there is nothing at Link to end.
    pub async fn unlink(&self, grant: &str) -> Result<(), RailError> {
        // Never beside a refresh, which would store the token Link replaced
        // the revoked one with after it was forgotten here.
        let _no_refresh = self.refreshing.lock().await;
        let Some(record) = self.grants.grant(grant).await? else {
            return self.grants.forget(grant).await;
        };
        match self
            .token_call(
                &[
                    ("token", record.refresh_token.as_str()),
                    ("token_type_hint", "refresh_token"),
                ],
                "/auth/revoke",
            )
            .await
        {
            // Link refused this client, not the token, which may still be live:
            // kept, so that revoking it can be tried again (RFC 7009 §2.2.1).
            Answer::Refused { code, .. }
                if matches!(code.as_str(), "invalid_client" | "unauthorized_client") =>
            {
                return Err(RailError::Unavailable);
            }
            Answer::Ok(_) | Answer::Refused { .. } => {}
            Answer::Busy | Answer::Lost => return Err(RailError::Unavailable),
        }
        self.access().remove(grant);
        self.grants.forget(grant).await
    }

    /// Reads the linked account's country and payment methods, and chooses
    /// the method agent payments go through.
    async fn linked(&self, grant: &str) -> Result<EnrolOutcome, RailError> {
        let user = match self.api(grant, "GET", "/userinfo", None).await {
            Answer::Ok(user) => user,
            Answer::Refused { message, .. } => return Err(RailError::Rejected(message)),
            Answer::Busy | Answer::Lost => return Err(RailError::Unavailable),
        };
        // Absent is refused: an account with no country is in none listed.
        let country = user["address"]["country"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_uppercase();
        if !self.config.owner_countries.contains(&country) {
            self.unlink(grant).await?;
            return Err(RailError::Rejected(
                "Link agent payments are not offered here for the account's country".into(),
            ));
        }
        let methods = match self.api(grant, "GET", "/payment-details", None).await {
            Answer::Ok(methods) => methods,
            Answer::Refused { message, .. } => return Err(RailError::Rejected(message)),
            Answer::Busy | Answer::Lost => return Err(RailError::Unavailable),
        };
        let eligible: Vec<&Value> = methods["payment_details"]
            .as_array()
            .map(|all| {
                all.iter()
                    .filter(|m| m["capabilities"]["agentic_payments"]["eligible"] == true)
                    .collect()
            })
            .unwrap_or_default();
        let Some(chosen) = eligible
            .iter()
            .find(|m| m["is_default"] == true)
            .or_else(|| eligible.first())
        else {
            return Err(RailError::Rejected(
                "the Link account has no payment method for agent payments".into(),
            ));
        };
        let id = path_id(chosen["id"].as_str().unwrap_or_default())?;
        Ok(EnrolOutcome::Enrolled {
            provider_reference: format!("{grant}/{id}"),
            // UNVERIFIED: the payment-details list declares no brand or last
            // four digits, so none is shown rather than one parsed from a
            // display name.
            brand: None,
            last_four: None,
        })
    }

    fn create_body(&self, request: &MintRequest, details: &str) -> Value {
        json!({
            "payment_details": details,
            // Never the default: `card` may be a card number.
            "credential_type": "shared_payment_token",
            "network_id": request.seller,
            "amount": request.amount.amount,
            "currency": request.amount.currency.as_str().to_ascii_lowercase(),
            "context": context(request),
            "request_approval": true,
            "idempotency_key": request.key.as_str(),
            "metadata": { REFERENCE_KEY: request.key.as_str() },
            "test": self.config.test_mode,
        })
    }

    /// Creates (or repeats) the spend request for `request`, answering with
    /// it as created.
    async fn create(&self, request: &MintRequest, grant: &str, details: &str) -> Answer {
        self.sent()
            .entry(request.key.clone())
            .or_insert_with(|| (grant.to_owned(), None));
        let body = self.create_body(request, details);
        let answer = self
            .api(grant, "POST", "/spend_requests", Some(&body))
            .await;
        if let Answer::Ok(created) = &answer
            && let Some(id) = created["id"].as_str()
        {
            self.sent()
                .insert(request.key.clone(), (grant.to_owned(), Some(id.to_owned())));
        }
        answer
    }

    async fn read(&self, grant: &str, id: &str, include_token: bool) -> Answer {
        let path = if include_token {
            format!("/spend_requests/{id}?include=shared_payment_token")
        } else {
            format!("/spend_requests/{id}")
        };
        self.api(grant, "GET", &path, None).await
    }

    /// Finds a spend request by its payment's reference among the grant's,
    /// expired and finished ones included.
    /// UNVERIFIED: that the list carries each request's `metadata`.
    async fn find(&self, grant: &str, key: &PaymentReference) -> Result<Option<Value>, RailError> {
        match self
            .api(grant, "GET", "/spend_requests?include_history=true", None)
            .await
        {
            Answer::Ok(list) => Ok(list["data"]
                .as_array()
                .and_then(|all| {
                    all.iter()
                        .find(|s| s["metadata"][REFERENCE_KEY].as_str() == Some(key.as_str()))
                })
                .cloned()),
            _ => Err(RailError::Unavailable),
        }
    }
}

#[async_trait]
impl<H: HttpFetch, G: LinkGrants> Rail for LinkRail<H, G> {
    fn describe(&self) -> RailDescriptor {
        descriptor(&self.config.currencies)
    }

    fn enrolment_redirect(&self, asked: Option<&str>) -> Result<Option<String>, RailError> {
        choose_redirect(&self.config.redirect_uris, asked).map(Some)
    }

    async fn enrol(&self, request: EnrolRequest) -> Result<EnrolOutcome, RailError> {
        let grant = grant_name(&request.idempotency_key)?;
        if let Some(record) = self.grants.grant(grant).await? {
            if record.owner != request.owner {
                return Err(RailError::KeyReused);
            }
            return self.linked(grant).await;
        }
        let redirect_uri =
            choose_redirect(&self.config.redirect_uris, request.redirect_uri.as_deref())?;
        // Not finished: the same consent page again, or, when that has
        // lapsed or was used up, a new one.
        if let Some((state, pending)) = self.grants.pending_for(grant).await? {
            if pending.owner != request.owner {
                return Err(RailError::KeyReused);
            }
            if pending.redirect_uri == redirect_uri {
                return Ok(EnrolOutcome::Continue {
                    url: self.authorize_url(&state, &pending.verifier, &redirect_uri),
                });
            }
        }
        let state = random_text()?;
        let verifier = random_text()?;
        let url = self.authorize_url(&state, &verifier, &redirect_uri);
        self.grants
            .begin(
                &state,
                PendingGrant {
                    enrolment: grant.to_owned(),
                    owner: request.owner,
                    verifier,
                    redirect_uri,
                },
            )
            .await?;
        Ok(EnrolOutcome::Continue { url })
    }

    async fn finish_enrolment(&self, enrolment: EnrolReturn) -> Result<(), RailError> {
        self.exchange(enrolment).await
    }

    async fn forget_enrolment(&self, idempotency_key: &str) -> Result<(), RailError> {
        self.unlink(grant_name(idempotency_key)?).await
    }

    async fn mint(&self, request: MintRequest) -> Result<MintOutcome, RailError> {
        let (grant, details) = split_reference(&request.provider_reference)?;
        let created = match self.create(&request, grant, details).await {
            Answer::Ok(created) => created,
            Answer::Refused { code, message } => {
                return match code.as_str() {
                    "idempotency_error" => Err(RailError::KeyReused),
                    _ => Err(RailError::Rejected(format!("{code}: {message}"))),
                };
            }
            Answer::Busy => return Err(RailError::Unavailable),
            Answer::Lost => return Ok(MintOutcome::Unknown),
        };
        // Anything but a token would be a card number or a wallet token.
        if created["credential_type"]
            .as_str()
            .is_some_and(|kind| kind != "shared_payment_token")
        {
            return Err(RailError::Rejected(
                "Link answered with another kind of credential".into(),
            ));
        }
        if !same_terms(&created, &request, details) {
            return Err(RailError::KeyReused);
        }
        let id = path_id(created["id"].as_str().unwrap_or_default())?.to_owned();
        // The repeat above answers as the request was created; read it now.
        let current = match self.read(grant, &id, true).await {
            Answer::Ok(current) => current,
            Answer::Refused { code, message } => {
                return Err(RailError::Rejected(format!("{code}: {message}")));
            }
            Answer::Busy | Answer::Lost => return Err(RailError::Unavailable),
        };
        match current["status"].as_str() {
            Some("approved" | "submitted" | "succeeded") => {
                let token = match &current["shared_payment_token"] {
                    Value::String(token) => token.as_str(),
                    token => token["id"].as_str().unwrap_or_default(),
                };
                // Only a Shared Payment Token is ever a credential (`mpp`).
                if !token.starts_with("spt_") || path_id(token).is_err() {
                    return Err(RailError::Rejected("not a shared payment token".into()));
                }
                Ok(MintOutcome::Minted(Credential {
                    reference: credential_ref(grant, &id),
                    kind: CredentialKind::SharedPaymentToken,
                    secret: CredentialSecret::new(token.to_owned()),
                    expires_at: request.expires_at,
                }))
            }
            Some("created" | "pending_approval" | "requires_action") => {
                if let Some(url) = approval_url(&current).or_else(|| approval_url(&created)) {
                    return Ok(MintOutcome::NeedsOwner { url });
                }
                let path = format!("/spend_requests/{id}/request_approval");
                match self.api(grant, "POST", &path, None).await {
                    Answer::Ok(asked) => match approval_url(&asked) {
                        Some(url) => Ok(MintOutcome::NeedsOwner { url }),
                        None => Err(RailError::Unavailable),
                    },
                    Answer::Refused { code, message } => {
                        Err(RailError::Rejected(format!("{code}: {message}")))
                    }
                    Answer::Busy | Answer::Lost => Err(RailError::Unavailable),
                }
            }
            Some("denied") => Ok(MintOutcome::Declined {
                reason: "the owner declined the payment in Link".to_owned(),
            }),
            Some("expired") => Ok(MintOutcome::Declined {
                reason: "the owner did not approve the payment in Link in time".to_owned(),
            }),
            _ => Ok(MintOutcome::Declined {
                reason: "Link did not issue a token".to_owned(),
            }),
        }
    }

    async fn revoke(&self, credential: &CredentialRef) -> Result<RevokeOutcome, RailError> {
        let (grant, id) = parse_credential_ref(credential)?;
        let path = format!("/spend_requests/{id}/cancel");
        match self.api(grant, "POST", &path, None).await {
            Answer::Ok(_) => Ok(RevokeOutcome::Revoked),
            // Already canceled, charged, denied or expired.
            Answer::Refused { code, .. } if code != "grant_ended" => Ok(RevokeOutcome::AlreadyGone),
            _ => Err(RailError::Unavailable),
        }
    }

    async fn lookup(&self, key: &PaymentReference) -> Result<Option<ProviderRecord>, RailError> {
        let Some((grant, id)) = self.sent().get(key).cloned() else {
            // Link has no search by key without the owner. Not knowing is
            // not "none exists".
            return Err(RailError::Unavailable);
        };
        let found = match id {
            Some(id) => match self.read(&grant, path_id(&id)?, false).await {
                Answer::Ok(found) => Some(found),
                _ => return Err(RailError::Unavailable),
            },
            None => self.find(&grant, key).await?,
        };
        let Some(found) = found else {
            return Ok(None);
        };
        let id = path_id(found["id"].as_str().unwrap_or_default())?;
        Ok(Some(ProviderRecord {
            credential: credential_ref(&grant, id),
            state: state_of(&found),
        }))
    }

    /// Finds the spend request by repeating the request that created it:
    /// under the same `idempotency_key` Link answers with the same one.
    async fn lookup_request(
        &self,
        request: &MintRequest,
    ) -> Result<Option<ProviderRecord>, RailError> {
        let known = matches!(self.sent().get(&request.key), Some((_, Some(_))));
        if !known {
            let (grant, details) = split_reference(&request.provider_reference)?;
            match self.create(request, grant, details).await {
                Answer::Ok(_) => {}
                // Refused now, so none was made then.
                Answer::Refused { code, .. } if code != "idempotency_error" => return Ok(None),
                _ => return Err(RailError::Unavailable),
            }
        }
        self.lookup(&request.key).await
    }

    async fn events(&self, since: Cursor) -> Result<EventPage, RailError> {
        // Link documents no event feed for spend requests; a payment's
        // outcome comes from `lookup`.
        Ok(EventPage {
            events: Vec::new(),
            next: since,
        })
    }
}
