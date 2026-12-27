//! The Link rail against a scripted Link: what it sends, how it reads the
//! answers, and the rail conformance suite (decision 4 of
//! `payments-link-rail.md`: no live account until test-mode OAuth is
//! confirmed).

use std::collections::BTreeMap;
use std::sync::Mutex;

use async_trait::async_trait;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use zeroize::Zeroizing;

use crate::conformance::{self, FaultInjection, Fixture};
use crate::http::{HttpError, HttpFetch, HttpRequest, HttpResponse};
use crate::link::{
    GrantRecord, LinkConfig, LinkGrants, LinkRail, PendingGrant, choose_redirect, redirects_ok,
};
use crate::model::PaymentReference;
use crate::money::{Currency, Money};
use crate::rail::{
    EnrolOutcome, EnrolRequest, EnrolReturn, MintOutcome, MintRequest, ProviderState, Rail,
    RailError, RevokeOutcome,
};

const OWNER: &str = "did:example:owner";
const PLUGIN: &str = "https://plugin.example/payments";
const KEYRING: &str = "https://keyring.example/linked";

#[derive(Default)]
struct Grants {
    pending: Mutex<BTreeMap<String, (String, String, String, String)>>,
    grants: Mutex<BTreeMap<String, (String, String)>>,
}

#[async_trait]
impl LinkGrants for &Grants {
    async fn begin(&self, state: &str, pending: PendingGrant) -> Result<(), RailError> {
        self.pending.lock().unwrap().insert(
            state.to_owned(),
            (
                pending.enrolment,
                pending.owner,
                pending.verifier.to_string(),
                pending.redirect_uri,
            ),
        );
        Ok(())
    }
    async fn pending_for(
        &self,
        enrolment: &str,
    ) -> Result<Option<(String, PendingGrant)>, RailError> {
        Ok(self
            .pending
            .lock()
            .unwrap()
            .iter()
            .find(|(_, (e, _, _, _))| e == enrolment)
            .map(|(state, (e, o, v, r))| {
                (
                    state.clone(),
                    PendingGrant {
                        enrolment: e.clone(),
                        owner: o.clone(),
                        verifier: Zeroizing::new(v.clone()),
                        redirect_uri: r.clone(),
                    },
                )
            }))
    }
    async fn take_pending(&self, state: &str) -> Result<Option<PendingGrant>, RailError> {
        Ok(self.pending.lock().unwrap().remove(state).map(
            |(enrolment, owner, verifier, redirect_uri)| PendingGrant {
                enrolment,
                owner,
                verifier: Zeroizing::new(verifier),
                redirect_uri,
            },
        ))
    }
    async fn grant(&self, grant: &str) -> Result<Option<GrantRecord>, RailError> {
        Ok(self
            .grants
            .lock()
            .unwrap()
            .get(grant)
            .map(|(owner, token)| GrantRecord {
                owner: owner.clone(),
                refresh_token: Zeroizing::new(token.clone()),
            }))
    }
    async fn put_grant(&self, grant: &str, record: GrantRecord) -> Result<(), RailError> {
        self.grants.lock().unwrap().insert(
            grant.to_owned(),
            (record.owner, record.refresh_token.to_string()),
        );
        Ok(())
    }
    async fn forget(&self, grant: &str) -> Result<(), RailError> {
        self.grants.lock().unwrap().remove(grant);
        self.pending
            .lock()
            .unwrap()
            .retain(|_, (e, _, _, _)| e != grant);
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    Outage,
    Lost,
}

/// A Link that keeps spend requests in memory.
struct FakeLink {
    state: Mutex<FakeState>,
}

struct FakeState {
    refresh: String,
    access: String,
    issued: u32,
    /// Spend requests are approved at once, as a test owner would.
    approve: bool,
    country: &'static str,
    credential_type: &'static str,
    spend: BTreeMap<String, Value>,
    by_key: BTreeMap<String, String>,
    fault: Option<Fault>,
    sent: Vec<HttpRequest>,
    challenge: Option<String>,
}

fn reply(status: u16, body: Value) -> Result<HttpResponse, HttpError> {
    Ok(HttpResponse {
        status,
        headers: Vec::new(),
        body: body.to_string().into_bytes(),
    })
}

fn form_value(body: &[u8], name: &str) -> Option<String> {
    String::from_utf8_lossy(body).split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=')?;
        (key == name).then(|| {
            let mut out = Vec::new();
            let bytes = value.as_bytes();
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'%' {
                    out.push(u8::from_str_radix(&value[i + 1..i + 3], 16).unwrap());
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            String::from_utf8(out).unwrap()
        })
    })
}

impl FakeLink {
    fn new() -> Self {
        Self {
            state: Mutex::new(FakeState {
                refresh: "liwlrefresh_0".to_owned(),
                access: "liwltoken_0".to_owned(),
                issued: 0,
                approve: true,
                country: "US",
                credential_type: "shared_payment_token",
                spend: BTreeMap::new(),
                by_key: BTreeMap::new(),
                fault: None,
                sent: Vec::new(),
                challenge: None,
            }),
        }
    }

    fn sent(&self) -> Vec<HttpRequest> {
        self.state.lock().unwrap().sent.clone()
    }

    fn issue(state: &mut FakeState) -> Result<HttpResponse, HttpError> {
        state.issued += 1;
        state.refresh = format!("liwlrefresh_{}", state.issued);
        state.access = format!("liwltoken_{}", state.issued);
        reply(
            200,
            json!({"access_token": state.access, "refresh_token": state.refresh,
                   "token_type": "Bearer", "expires_in": 3600,
                   "scope": "payment_methods.agentic userinfo:read"}),
        )
    }

    fn login(state: &mut FakeState, request: &HttpRequest) -> Result<HttpResponse, HttpError> {
        let field = |name| form_value(&request.body, name);
        if field("client_secret").as_deref() != Some("secret-1") {
            return reply(401, json!({"error": "invalid_client"}));
        }
        match (request.url.as_str(), field("grant_type").as_deref()) {
            ("https://login.link.com/auth/token", Some("authorization_code")) => {
                let verifier = field("code_verifier").unwrap_or_default();
                let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                if field("code").as_deref() == Some("code-1")
                    && state.challenge.as_deref() == Some(challenge.as_str())
                {
                    Self::issue(state)
                } else {
                    reply(400, json!({"error": "invalid_grant"}))
                }
            }
            ("https://login.link.com/auth/token", Some("refresh_token")) => {
                if field("refresh_token") == Some(state.refresh.clone()) {
                    Self::issue(state)
                } else {
                    reply(400, json!({"error": "invalid_grant"}))
                }
            }
            ("https://login.link.com/auth/revoke", _) => {
                state.refresh = "revoked".to_owned();
                reply(200, json!({}))
            }
            _ => reply(404, json!({"error": "not_found"})),
        }
    }

    fn api(state: &mut FakeState, request: &HttpRequest) -> Result<HttpResponse, HttpError> {
        let bearer = format!("Bearer {}", state.access);
        if !request
            .headers
            .iter()
            .any(|(name, value)| name == "Authorization" && *value == bearer)
        {
            return reply(401, json!({"error": {"code": "unauthorized"}}));
        }
        let path = request.url.trim_start_matches("https://api.link.com");
        match (request.method, path) {
            ("GET", "/userinfo") => reply(
                200,
                json!({"id": "usr_1", "address": {"country": state.country}}),
            ),
            ("GET", "/payment-details") => reply(
                200,
                json!({"payment_details": [
                    {"id": "csmrpd_bank", "type": "bank_account", "is_default": false,
                     "capabilities": {"agentic_payments": {"eligible": false}}},
                    {"id": "csmrpd_card", "type": "card", "is_default": true,
                     "capabilities": {"agentic_payments": {"eligible": true}}}
                ]}),
            ),
            ("POST", "/spend_requests") => {
                let body: Value = serde_json::from_slice(&request.body).unwrap();
                let key = body["idempotency_key"].as_str().unwrap().to_owned();
                if let Some(id) = state.by_key.get(&key) {
                    return reply(200, state.spend[id].clone());
                }
                let id = format!("lsrq_{}", state.spend.len() + 1);
                let status = if state.approve {
                    "approved"
                } else {
                    "pending_approval"
                };
                let created = json!({
                    "id": id, "status": status, "amount": body["amount"],
                    "currency": body["currency"], "network_id": body["network_id"],
                    "payment_details": body["payment_details"],
                    "credential_type": state.credential_type, "metadata": body["metadata"],
                    "approval_url": format!("https://app.link.com/activity/approve/{id}"),
                    "created_at": "2026-12-18T10:00:00Z", "updated_at": "2026-12-18T10:00:00Z"
                });
                state.by_key.insert(key, id.clone());
                state.spend.insert(id, created.clone());
                reply(200, created)
            }
            ("GET", "/spend_requests?include_history=true") => reply(
                200,
                json!({"data": state.spend.values().cloned().collect::<Vec<_>>()}),
            ),
            ("GET", path) if path.starts_with("/spend_requests/") => {
                let (id, include) = match path["/spend_requests/".len()..].split_once('?') {
                    Some((id, query)) => (id, query == "include=shared_payment_token"),
                    None => (&path["/spend_requests/".len()..], false),
                };
                let Some(mut found) = state.spend.get(id).cloned() else {
                    return reply(404, json!({"error": {"code": "not_found"}}));
                };
                if include && found["status"] == "approved" {
                    found["shared_payment_token"] = json!({"id": format!("spt_{id}")});
                }
                reply(200, found)
            }
            ("POST", path) if path.ends_with("/cancel") => {
                let id = path["/spend_requests/".len()..].trim_end_matches("/cancel");
                let Some(found) = state.spend.get_mut(id) else {
                    return reply(404, json!({"error": {"code": "not_found"}}));
                };
                if matches!(
                    found["status"].as_str(),
                    Some("created" | "pending_approval" | "approved")
                ) {
                    found["status"] = json!("canceled");
                    reply(200, found.clone())
                } else {
                    reply(
                        400,
                        json!({"error": {"code": "invalid_state", "message": "not cancellable"}}),
                    )
                }
            }
            _ => reply(404, json!({"error": {"code": "not_found"}})),
        }
    }
}

#[async_trait]
impl HttpFetch for &FakeLink {
    async fn send(&self, request: HttpRequest) -> Result<HttpResponse, HttpError> {
        let mut state = self.state.lock().unwrap();
        state.sent.push(request.clone());
        if request.url.starts_with("https://login.link.com/") {
            return FakeLink::login(&mut state, &request);
        }
        match state.fault.take() {
            Some(Fault::Outage) => Err(HttpError::Refused),
            Some(Fault::Lost) => {
                let _ = FakeLink::api(&mut state, &request);
                Err(HttpError::NoAnswer)
            }
            None => FakeLink::api(&mut state, &request),
        }
    }
}

impl FaultInjection for &FakeLink {
    fn outage_next(&self) {
        self.state.lock().unwrap().fault = Some(Fault::Outage);
    }
    fn lose_next_answer(&self) {
        self.state.lock().unwrap().fault = Some(Fault::Lost);
    }
}

fn config() -> LinkConfig {
    LinkConfig {
        client_id: "client-1".to_owned(),
        client_secret: Zeroizing::new("secret-1".to_owned()),
        publishable_key: "pk_test_1".to_owned(),
        redirect_uris: vec![PLUGIN.to_owned()],
        currencies: vec![Currency::new("USD").unwrap(), Currency::new("CAD").unwrap()],
        owner_countries: vec!["US".to_owned(), "CA".to_owned()],
        test_mode: true,
    }
}

fn query_value(url: &str, name: &str) -> String {
    let query = url.split_once('?').unwrap().1;
    form_value(query.as_bytes(), name).unwrap()
}

/// Enrols the owner through the consent page and the callback.
async fn linked<'a>(
    link: &'a FakeLink,
    grants: &'a Grants,
) -> (LinkRail<&'a FakeLink, &'a Grants>, String) {
    let rail = LinkRail::new(link, grants, config()).unwrap();
    let enrol = || {
        rail.enrol(EnrolRequest {
            owner: OWNER.to_owned(),
            idempotency_key: "enr-1".to_owned(),
            redirect_uri: None,
        })
    };
    let Ok(EnrolOutcome::Continue { url }) = enrol().await else {
        panic!("no consent page");
    };
    link.state.lock().unwrap().challenge = Some(query_value(&url, "code_challenge"));
    let state = query_value(&url, "state");
    finish(&rail, "enr-1", &state, "code-1").await.unwrap();
    let Ok(EnrolOutcome::Enrolled {
        provider_reference, ..
    }) = enrol().await
    else {
        panic!("not enrolled");
    };
    (rail, provider_reference)
}

/// Hands the rail what Link returned for an enrolment of the owner's.
async fn finish<H: HttpFetch, G: LinkGrants>(
    rail: &LinkRail<H, G>,
    enrolment: &str,
    state: &str,
    code: &str,
) -> Result<(), RailError> {
    rail.finish_enrolment(EnrolReturn {
        owner: OWNER.to_owned(),
        idempotency_key: enrolment.to_owned(),
        state: state.to_owned(),
        code: Zeroizing::new(code.to_owned()),
    })
    .await
}

fn request(reference: &str, key: &str) -> MintRequest {
    MintRequest {
        key: PaymentReference::new(key).unwrap(),
        provider_reference: reference.to_owned(),
        amount: Money::new(1_250, Currency::new("USD").unwrap()),
        seller: "profile_61".to_owned(),
        expires_at: crate::time::parse("2026-12-18T10:10:00Z").unwrap(),
    }
}

#[test]
fn a_configuration_without_a_secret_an_https_redirect_or_a_country_is_refused() {
    let link = FakeLink::new();
    let grants = Grants::default();
    let mut no_secret = config();
    no_secret.client_secret = Zeroizing::new(String::new());
    let mut plain = config();
    plain.redirect_uris = vec![PLUGIN.to_owned(), "http://vta.example/cb".to_owned()];
    let mut nowhere = config();
    nowhere.owner_countries.clear();
    let mut lower = config();
    lower.owner_countries = vec!["us".to_owned()];
    let mut secret_key = config();
    secret_key.publishable_key = "sk_test_1".to_owned();
    for bad in [no_secret, plain, nowhere, lower, secret_key] {
        assert!(LinkRail::new(&link, &grants, bad).is_err());
    }
}

#[tokio::test]
async fn the_link_rail_passes_the_rail_conformance_suite() {
    let link = FakeLink::new();
    let grants = Grants::default();
    let (rail, reference) = linked(&link, &grants).await;
    let fixture = Fixture {
        provider_reference: reference,
        seller: "profile_61".to_owned(),
        amount: Money::new(1_250, Currency::new("USD").unwrap()),
        expires_at: crate::time::parse("2026-12-18T10:10:00Z").unwrap(),
        reference_prefix: "conf".to_owned(),
    };
    conformance::run(&rail, &&link, &fixture).await.unwrap();
}

#[tokio::test]
async fn enrolment_is_an_oauth_consent_with_pkce_and_chooses_the_eligible_default_method() {
    let link = FakeLink::new();
    let grants = Grants::default();
    let rail = LinkRail::new(&link, &grants, config()).unwrap();
    let enrol = |owner: &str| {
        rail.enrol(EnrolRequest {
            owner: owner.to_owned(),
            idempotency_key: "enr-1".to_owned(),
            redirect_uri: None,
        })
    };
    let Ok(EnrolOutcome::Continue { url }) = enrol(OWNER).await else {
        panic!("no consent page");
    };
    assert!(url.starts_with("https://login.link.com/auth?key=pk_test_1&client_id=client-1&"));
    assert_eq!(
        query_value(&url, "scope"),
        "payment_methods.agentic userinfo:read"
    );
    assert_eq!(query_value(&url, "code_challenge_method"), "S256");
    assert_eq!(query_value(&url, "redirect_uri"), PLUGIN);
    // A repeat is the same page; another owner under the key is refused.
    assert_eq!(
        enrol(OWNER).await,
        Ok(EnrolOutcome::Continue { url: url.clone() })
    );
    assert_eq!(enrol("did:example:other").await, Err(RailError::KeyReused));

    link.state.lock().unwrap().challenge = Some(query_value(&url, "code_challenge"));
    let state = query_value(&url, "state");
    // A wrong code ends the attempt: the state is single use.
    assert!(finish(&rail, "enr-1", &state, "code-x").await.is_err());
    assert!(finish(&rail, "enr-1", &state, "code-1").await.is_err());

    // A new attempt: a new page with a new state.
    let Ok(EnrolOutcome::Continue { url: again }) = enrol(OWNER).await else {
        panic!("no consent page");
    };
    assert_ne!(query_value(&again, "state"), state);
    link.state.lock().unwrap().challenge = Some(query_value(&again, "code_challenge"));
    finish(&rail, "enr-1", &query_value(&again, "state"), "code-1")
        .await
        .unwrap();
    let token_call = link
        .sent()
        .into_iter()
        .rfind(|r| r.url == "https://login.link.com/auth/token")
        .unwrap();
    assert_eq!(
        form_value(&token_call.body, "grant_type").as_deref(),
        Some("authorization_code")
    );
    assert!(form_value(&token_call.body, "code_verifier").is_some());

    assert_eq!(
        enrol(OWNER).await,
        Ok(EnrolOutcome::Enrolled {
            provider_reference: "enr-1/csmrpd_card".to_owned(),
            brand: None,
            last_four: None,
        })
    );
    assert_eq!(enrol("did:example:other").await, Err(RailError::KeyReused));
}

#[tokio::test]
async fn an_account_outside_the_configured_countries_is_refused_and_unlinked() {
    let link = FakeLink::new();
    link.state.lock().unwrap().country = "GB";
    let grants = Grants::default();
    let rail = LinkRail::new(&link, &grants, config()).unwrap();
    let enrol = || {
        rail.enrol(EnrolRequest {
            owner: OWNER.to_owned(),
            idempotency_key: "enr-1".to_owned(),
            redirect_uri: None,
        })
    };
    let Ok(EnrolOutcome::Continue { url }) = enrol().await else {
        panic!("no consent page");
    };
    link.state.lock().unwrap().challenge = Some(query_value(&url, "code_challenge"));
    finish(&rail, "enr-1", &query_value(&url, "state"), "code-1")
        .await
        .unwrap();
    assert!(matches!(enrol().await, Err(RailError::Rejected(_))));
    assert!(
        grants.grants.lock().unwrap().is_empty(),
        "the grant is forgotten"
    );
    assert!(
        link.sent()
            .iter()
            .any(|r| r.url == "https://login.link.com/auth/revoke"),
        "and ended at Link"
    );
}

#[tokio::test]
async fn a_spend_request_asks_for_a_token_only_and_waits_for_the_owner() {
    let link = FakeLink::new();
    let grants = Grants::default();
    let (rail, reference) = linked(&link, &grants).await;
    link.state.lock().unwrap().approve = false;

    let outcome = rail.mint(request(&reference, "order-1")).await.unwrap();
    let MintOutcome::NeedsOwner { url } = outcome else {
        panic!("expected the owner's approval, got {outcome:?}");
    };
    assert_eq!(url, "https://app.link.com/activity/approve/lsrq_1");
    let create = link
        .sent()
        .into_iter()
        .find(|r| r.url == "https://api.link.com/spend_requests")
        .unwrap();
    let body: Value = serde_json::from_slice(&create.body).unwrap();
    assert_eq!(body["credential_type"], "shared_payment_token");
    assert_eq!(body["payment_details"], "csmrpd_card");
    assert_eq!(body["network_id"], "profile_61");
    assert_eq!(body["amount"], 1_250);
    assert_eq!(body["currency"], "usd");
    assert_eq!(body["idempotency_key"], "order-1");
    assert_eq!(body["request_approval"], true);
    assert_eq!(body["test"], true);
    assert!(body["context"].as_str().unwrap().chars().count() >= 100);

    // The owner approves in Link; the repeat reads the token.
    link.state.lock().unwrap().spend.get_mut("lsrq_1").unwrap()["status"] = json!("approved");
    let MintOutcome::Minted(credential) = rail.mint(request(&reference, "order-1")).await.unwrap()
    else {
        panic!("not minted");
    };
    assert_eq!(credential.secret.expose(), "spt_lsrq_1");
    assert_eq!(credential.reference.0, "link:enr-1/lsrq_1");

    // A denial declines; it does not ask again.
    link.state.lock().unwrap().spend.get_mut("lsrq_1").unwrap()["status"] = json!("denied");
    assert!(matches!(
        rail.mint(request(&reference, "order-1")).await,
        Ok(MintOutcome::Declined { .. })
    ));
    assert_eq!(
        rail.lookup(&PaymentReference::new("order-1").unwrap())
            .await
            .unwrap()
            .unwrap()
            .state,
        ProviderState::Revoked
    );
}

#[tokio::test]
async fn any_credential_but_a_token_and_any_card_data_are_refused() {
    let link = FakeLink::new();
    let grants = Grants::default();
    let (rail, reference) = linked(&link, &grants).await;
    link.state.lock().unwrap().credential_type = "card";
    assert!(matches!(
        rail.mint(request(&reference, "order-card")).await,
        Err(RailError::Rejected(_))
    ));

    link.state.lock().unwrap().credential_type = "shared_payment_token";
    let MintOutcome::Minted(_) = rail.mint(request(&reference, "order-2")).await.unwrap() else {
        panic!("not minted");
    };
    // Link answers the repeat with a card number in it.
    let id = link.state.lock().unwrap().by_key["order-2"].clone();
    link.state.lock().unwrap().spend.get_mut(&id).unwrap()["card"] =
        json!({"number": "4242424242424242"});
    assert!(matches!(
        rail.mint(request(&reference, "order-2")).await,
        Err(RailError::Rejected(_))
    ));
}

#[tokio::test]
async fn an_expired_access_token_is_refreshed_once_and_the_rotated_refresh_token_kept() {
    let link = FakeLink::new();
    let grants = Grants::default();
    let (rail, reference) = linked(&link, &grants).await;
    let before = grants.grants.lock().unwrap()["enr-1"].1.clone();
    // Link expires the access token.
    link.state.lock().unwrap().access = "liwltoken_expired".to_owned();
    assert!(matches!(
        rail.mint(request(&reference, "order-3")).await,
        Ok(MintOutcome::Minted(_))
    ));
    let after = grants.grants.lock().unwrap()["enr-1"].1.clone();
    assert_ne!(before, after, "the rotated refresh token is stored");
    assert_eq!(after, link.state.lock().unwrap().refresh);

    // The owner revokes access at Link: the rail says so, and does not loop.
    link.state.lock().unwrap().refresh = "revoked".to_owned();
    link.state.lock().unwrap().access = "liwltoken_gone".to_owned();
    assert!(matches!(
        rail.mint(request(&reference, "order-4")).await,
        Err(RailError::Rejected(_))
    ));
}

#[tokio::test]
async fn a_charged_or_finished_spend_request_is_already_gone_when_revoked() {
    let link = FakeLink::new();
    let grants = Grants::default();
    let (rail, reference) = linked(&link, &grants).await;
    let MintOutcome::Minted(credential) = rail.mint(request(&reference, "order-5")).await.unwrap()
    else {
        panic!("not minted");
    };
    link.state.lock().unwrap().spend.get_mut("lsrq_1").unwrap()["status"] = json!("succeeded");
    assert_eq!(
        rail.revoke(&credential.reference).await,
        Ok(RevokeOutcome::AlreadyGone)
    );
    assert_eq!(
        rail.lookup(&PaymentReference::new("order-5").unwrap())
            .await
            .unwrap()
            .unwrap()
            .state,
        ProviderState::Used {
            charge: "lsrq_1".to_owned()
        }
    );
}

#[tokio::test]
async fn a_state_answers_only_for_its_own_enrolment_and_a_repeat_after_success_converges() {
    let link = FakeLink::new();
    let grants = Grants::default();
    let rail = LinkRail::new(&link, &grants, config()).unwrap();
    let start = |key: &str| {
        rail.enrol(EnrolRequest {
            owner: OWNER.to_owned(),
            idempotency_key: key.to_owned(),
            redirect_uri: None,
        })
    };
    let Ok(EnrolOutcome::Continue { url: first }) = start("enr-1").await else {
        panic!("no consent page");
    };
    let Ok(EnrolOutcome::Continue { url: second }) = start("enr-2").await else {
        panic!("no consent page");
    };
    link.state.lock().unwrap().challenge = Some(query_value(&first, "code_challenge"));
    let state = query_value(&first, "state");
    // The first enrolment's state, handed in for the second: refused, and
    // neither authorization is used up by it.
    assert!(matches!(
        finish(&rail, "enr-2", &state, "code-1").await,
        Err(RailError::Rejected(_))
    ));
    assert!(grants.pending.lock().unwrap().contains_key(&state));
    assert!(
        grants
            .pending
            .lock()
            .unwrap()
            .contains_key(&query_value(&second, "state"))
    );
    // Another owner under the right enrolment and state: refused too.
    assert!(matches!(
        rail.finish_enrolment(EnrolReturn {
            owner: "did:example:other".to_owned(),
            idempotency_key: "enr-1".to_owned(),
            state: state.clone(),
            code: Zeroizing::new("code-1".to_owned()),
        })
        .await,
        Err(RailError::Rejected(_))
    ));
    finish(&rail, "enr-1", &state, "code-1").await.unwrap();
    // The reply was lost and the owner's app sends it again.
    finish(&rail, "enr-1", &state, "code-1").await.unwrap();
    let exchanges = link
        .sent()
        .iter()
        .filter(|r| form_value(&r.body, "grant_type").as_deref() == Some("authorization_code"))
        .count();
    assert_eq!(exchanges, 1, "the code is exchanged once");

    // Deleting the instrument ends the grant at Link and here.
    rail.forget_enrolment("enr-1").await.unwrap();
    assert!(!grants.grants.lock().unwrap().contains_key("enr-1"));
    assert!(
        link.sent()
            .iter()
            .any(|r| r.url == "https://login.link.com/auth/revoke")
    );
}

#[tokio::test]
async fn forgetting_an_unfinished_enrolment_drops_its_authorization_and_calls_nobody() {
    let link = FakeLink::new();
    let grants = Grants::default();
    let rail = LinkRail::new(&link, &grants, config()).unwrap();
    for enrolment in ["enr-1", "enr-2"] {
        rail.enrol(EnrolRequest {
            owner: OWNER.to_owned(),
            idempotency_key: enrolment.to_owned(),
            redirect_uri: None,
        })
        .await
        .unwrap();
    }
    rail.forget_enrolment("enr-1").await.unwrap();
    let waiting: Vec<String> = grants
        .pending
        .lock()
        .unwrap()
        .values()
        .map(|(enrolment, ..)| enrolment.clone())
        .collect();
    assert_eq!(waiting, ["enr-2"], "only the forgotten one goes");
    assert!(link.sent().is_empty());
}

#[tokio::test]
async fn a_grant_link_would_not_revoke_for_this_client_is_kept_to_try_again() {
    let link = FakeLink::new();
    let grants = Grants::default();
    let _ = linked(&link, &grants).await;
    let mut wrong = config();
    wrong.client_secret = Zeroizing::new("no-longer-the-secret".to_owned());
    let misconfigured = LinkRail::new(&link, &grants, wrong).unwrap();
    assert_eq!(
        misconfigured.forget_enrolment("enr-1").await,
        Err(RailError::Unavailable)
    );
    assert!(grants.grants.lock().unwrap().contains_key("enr-1"));
    assert_ne!(link.state.lock().unwrap().refresh, "revoked");

    // With the secret put right the same call ends it.
    let rail = LinkRail::new(&link, &grants, config()).unwrap();
    rail.forget_enrolment("enr-1").await.unwrap();
    assert!(grants.grants.lock().unwrap().is_empty());
    assert_eq!(link.state.lock().unwrap().refresh, "revoked");
}

#[test]
fn a_redirect_is_a_listed_one_exactly_or_the_only_one() {
    let two = [PLUGIN.to_owned(), KEYRING.to_owned()];
    assert_eq!(choose_redirect(&two, Some(KEYRING)).unwrap(), KEYRING);
    for near in [
        "https://keyring.example/linked/",
        "https://keyring.example/linked?x=1",
        "https://keyring.example/linked#x",
        "https://keyring.example/linke",
        "https://keyring.example/linked/../linked",
        "https://keyring.example/%6Cinked",
        "https://keyring.example:443/linked",
        "https://KEYRING.example/linked",
        "https://keyring.example@evil.example/linked",
        "https://keyring.example.evil.example/linked",
        "http://keyring.example/linked",
        " https://keyring.example/linked",
        "https://evil.example/",
        "",
    ] {
        assert_eq!(
            choose_redirect(&two, Some(near)),
            Err(RailError::RedirectNotAllowed),
            "{near}"
        );
    }
    assert_eq!(
        choose_redirect(&two, None),
        Err(RailError::RedirectRequired)
    );
    assert_eq!(choose_redirect(&two[..1], None).unwrap(), PLUGIN);
    assert_eq!(
        choose_redirect(&two[..1], Some(KEYRING)),
        Err(RailError::RedirectNotAllowed)
    );
    assert!(!redirects_ok(&[]));
    assert!(!redirects_ok(&["https://a.example/#x".to_owned()]));
}

#[tokio::test]
async fn the_code_is_exchanged_with_the_address_its_enrolment_chose() {
    let link = FakeLink::new();
    let grants = Grants::default();
    let both = || LinkConfig {
        redirect_uris: vec![PLUGIN.to_owned(), KEYRING.to_owned()],
        ..config()
    };
    let rail = LinkRail::new(&link, &grants, both()).unwrap();
    let start = |key: &str, redirect: Option<&str>| {
        rail.enrol(EnrolRequest {
            owner: OWNER.to_owned(),
            idempotency_key: key.to_owned(),
            redirect_uri: redirect.map(str::to_owned),
        })
    };
    // Checked by the rail itself, whatever its caller did; nothing begins.
    assert_eq!(
        start("enr-1", Some("https://evil.example/")).await,
        Err(RailError::RedirectNotAllowed)
    );
    assert_eq!(start("enr-1", None).await, Err(RailError::RedirectRequired));
    assert!(grants.pending.lock().unwrap().is_empty());

    let Ok(EnrolOutcome::Continue { url: other }) = start("enr-2", Some(PLUGIN)).await else {
        panic!("no consent page");
    };
    assert_eq!(query_value(&other, "redirect_uri"), PLUGIN);
    let Ok(EnrolOutcome::Continue { url }) = start("enr-1", Some(KEYRING)).await else {
        panic!("no consent page");
    };
    assert_eq!(query_value(&url, "redirect_uri"), KEYRING);
    link.state.lock().unwrap().challenge = Some(query_value(&url, "code_challenge"));
    let state = query_value(&url, "state");

    // Taken off the list meanwhile: refused, nothing sent, not used up.
    let narrowed = LinkRail::new(&link, &grants, config()).unwrap();
    assert_eq!(
        finish(&narrowed, "enr-1", &state, "code-1").await,
        Err(RailError::RedirectNotAllowed)
    );
    assert!(link.sent().is_empty());

    finish(&rail, "enr-1", &state, "code-1").await.unwrap();
    let exchange = link.sent().pop().unwrap();
    assert_eq!(
        form_value(&exchange.body, "redirect_uri").as_deref(),
        Some(KEYRING)
    );
}
