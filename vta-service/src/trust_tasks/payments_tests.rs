//! The `payments/*` tasks through the VTA's own handlers, on the simulated
//! rail and seller: what the spine adds to `vta-payments` — the capabilities
//! read from the caller's ACL entry, its context scope, and the wire codes.

use super::*;
use crate::acl::{AclEntry, Role, store_acl_entry};
use crate::test_support::build_signing_test_app_state;
use serde_json::json;
use trust_tasks_rs::TypeUri;
use vta_payments::money::{Currency, Money};
use vta_payments::simulated::SIMULATED_RAIL_ID;

const OWNER: &str = "did:key:z6MkPaymentsOwnerExample";
const AGENT: &str = "did:key:z6MkPaymentsAgentExample";
const TARGET: &str = "https://seller.example/forecast";

fn claims(did: &str, role: Role) -> AuthClaims {
    AuthClaims {
        did: did.to_string(),
        role,
        allowed_contexts: vec!["home".to_string()],
        session_id: "test-session".into(),
        access_expires_at: 0,
        issued_at: 0,
        amr: Vec::new(),
        acr: String::new(),
    }
}

fn doc(uri: &str, payload: Value) -> TrustTask<Value> {
    let uri: TypeUri = uri.parse().expect("a payments type uri");
    TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload)
}

fn body(out: &TrustTaskOutcome) -> Value {
    serde_json::from_slice(&out.body).expect("response is JSON")
}

fn ok(out: &TrustTaskOutcome) -> Value {
    let b = body(out);
    assert!(out.status.is_success(), "expected success, got {b:#}");
    b["payload"].clone()
}

fn code(out: &TrustTaskOutcome) -> String {
    body(out)
        .pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

async fn grant(state: &AppState, did: &str, role: Role, capabilities: &[Capability]) {
    let mut entry = AclEntry::new(did, role, "did:key:z6MkOperator");
    entry.allowed_contexts = vec!["home".to_string()];
    entry.capabilities = capabilities.to_vec();
    store_acl_entry(&state.acl_ks, &entry).await.unwrap();
}

fn limits() -> Value {
    json!({"lines": [{
        "currency": "USD", "perPayment": 5_000,
        "day": {"amount": 10_000, "count": 10},
        "week": {"amount": 50_000, "count": 40},
        "month": {"amount": 100_000, "count": 120},
    }]})
}

fn enrol_payload() -> Value {
    json!({
        "label": "Everyday card", "railId": SIMULATED_RAIL_ID,
        "scope": {"kind": "contextTree", "path": "home"}, "policy": limits(),
    })
}

/// A VTA whose owner holds every owner-side payment capability and whose
/// agent may read instruments and ask for payments.
async fn world() -> (AppState, tempfile::TempDir) {
    let (state, dir) = build_signing_test_app_state().await;
    // The context the instrument is scoped to: an instrument names one that exists.
    vta_support::contexts::create_context(&state.contexts_ks, "home", "Home")
        .await
        .unwrap();
    grant(
        &state,
        OWNER,
        Role::Admin,
        &[
            Capability::PaymentInstrumentRead,
            Capability::PaymentInstrumentManage,
            Capability::PaymentPolicyManage,
            Capability::PaymentPay,
            Capability::PaymentHistoryRead,
        ],
    )
    .await;
    grant(
        &state,
        AGENT,
        Role::Application,
        &[
            Capability::PaymentInstrumentRead,
            Capability::PaymentRequest,
        ],
    )
    .await;
    state
        .payments
        .simulated_seller
        .as_ref()
        .expect("a test VTA runs the simulated seller")
        .set_price(
            TARGET,
            Money::new(1_250, Currency::new("USD").unwrap()),
            "one forecast",
        );
    (state, dir)
}

async fn enrolled(state: &AppState) -> String {
    let out = handle_instruments_enrol(
        state,
        &claims(OWNER, Role::Admin),
        doc(uris::INSTRUMENTS_ENROL, enrol_payload()),
    )
    .await;
    let enrolled = ok(&out);
    assert_eq!(enrolled["instrument"]["owner"], OWNER);
    enrolled["instrument"]["instrumentId"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[tokio::test]
async fn an_owner_enrols_gives_a_mandate_and_the_agent_pays() {
    let (state, _dir) = world().await;
    let owner = claims(OWNER, Role::Admin);
    let agent = claims(AGENT, Role::Application);
    let id = enrolled(&state).await;

    let mandate = json!({"instrumentId": id, "agent": AGENT, "terms": {
        "kind": "open", "notAfter": "2099-01-01T00:00:00Z",
        "policy": limits(), "sellers": {"kind": "anyVerified"},
    }});
    ok(&handle_mandates_create(&state, &owner, doc(uris::MANDATES_CREATE, mandate)).await);

    let pay =
        json!({"reference": "order-1", "instrumentId": id, "context": "home", "target": TARGET});
    let paid = ok(&handle_pay(&state, &agent, doc(uris::PAY, pay)).await);
    assert_eq!(paid["next"], "paid");
    assert_eq!(paid["payment"]["amount"]["amount"], 1_250);

    let usage = json!({"instrumentId": id, "currency": "USD"});
    let usage = ok(&handle_budget_usage(&state, &agent, doc(uris::BUDGET_USAGE, usage)).await);
    assert_eq!(usage["day"]["amountUsed"], 1_250);
}

#[tokio::test]
async fn an_administrator_without_the_capability_cannot_enrol() {
    let (state, _dir) = world().await;
    // An admin of the same context, and an unrestricted one in no ACL: a role
    // confers no payment capability.
    let admin = "did:key:z6MkAnotherAdminExample";
    grant(&state, admin, Role::Admin, &[]).await;
    for caller in [
        claims(admin, Role::Admin),
        AuthClaims {
            allowed_contexts: Vec::new(),
            ..claims("did:key:z6MkSuperAdminNoEntry", Role::Admin)
        },
    ] {
        let request = doc(uris::INSTRUMENTS_ENROL, enrol_payload());
        let out = handle_instruments_enrol(&state, &caller, request).await;
        assert_eq!(code(&out), "permissionDenied", "{:#}", body(&out));
    }
}

#[tokio::test]
async fn a_declared_code_goes_out_as_the_family_declares_it() {
    let (state, _dir) = world().await;
    let owner = claims(OWNER, Role::Admin);
    let request = doc(uris::INSTRUMENTS_GET, json!({"instrumentId": "absent"}));
    let out = handle_instruments_get(&state, &owner, request).await;
    assert_eq!(
        code(&out),
        "payments:instrumentNotFound",
        "{:#}",
        body(&out)
    );

    let mut unknown = enrol_payload();
    unknown["railId"] = json!("test.absent");
    let request = doc(uris::INSTRUMENTS_ENROL, unknown);
    let out = handle_instruments_enrol(&state, &owner, request).await;
    assert_eq!(code(&out), "payments:railUnknown", "{:#}", body(&out));
}

#[tokio::test]
async fn an_agent_cannot_pay_in_a_context_it_does_not_act_in() {
    let (state, _dir) = world().await;
    let id = enrolled(&state).await;
    let pay =
        json!({"reference": "order-1", "instrumentId": id, "context": "work", "target": TARGET});
    let agent = claims(AGENT, Role::Application);
    let out = handle_pay(&state, &agent, doc(uris::PAY, pay)).await;
    assert_eq!(code(&out), "permissionDenied", "{:#}", body(&out));
}

#[tokio::test]
async fn a_payload_with_a_card_number_member_is_refused_by_the_schema() {
    let (state, _dir) = world().await;
    let mut payload = enrol_payload();
    payload["cardNumber"] = json!("4242424242424242");
    let request = doc(uris::INSTRUMENTS_ENROL, payload);
    let out = handle_instruments_enrol(&state, &claims(OWNER, Role::Admin), request).await;
    assert_eq!(code(&out), "malformedRequest", "{:#}", body(&out));
}

/// Every code the family declares reaches the wire as declared, on a task
/// that declares it, and on no task that does not.
#[test]
fn each_declared_code_is_sent_only_where_its_task_declares_it() {
    fn assert_declared(uri: &str, declared: &'static str) {
        let out = refuse(&doc(uri, json!({})), ServiceError::Declared(declared));
        assert_eq!(code(&out), declared, "{uri}: {:#}", body(&out));
    }
    assert_declared(uris::INSTRUMENTS_GET, "payments:instrumentNotFound");
    assert_declared(uris::STATUS, "payments:paymentNotFound");
    assert_declared(uris::PAY, "payments:referenceReused");
    assert_declared(uris::INSTRUMENTS_DELETE, "payments:paymentsOutstanding");
    assert_declared(uris::CANCEL, "payments:notCancellable");
    assert_declared(uris::INSTRUMENTS_ENROL, "payments:railUnknown");
    assert_declared(uris::INSTRUMENTS_ENROL, "payments:railUnavailable");
    assert_declared(uris::INSTRUMENTS_ENROL, "payments:cardDataRefused");
    assert_declared(uris::MANDATES_CREATE, "payments:notApprovable");
    assert_declared(uris::PAY, "payments:busy");

    // A code the task does not declare is this VTA's defect, never invented
    // on the wire.
    let request = doc(uris::INSTRUMENTS_LIST, json!({}));
    let out = refuse(&request, ServiceError::Declared("payments:notCancellable"));
    assert_eq!(code(&out), "internalError", "{:#}", body(&out));
}

// ── The owner's approval on their device (payments.md §8) ──────────────────

use crate::test_support::{did_for_seed, sign_as_for};

const OWNER_SEED: u8 = 0xC1;
const OTHER_OWNER_SEED: u8 = 0xC2;
const DECISION: &str = vta_sdk::trust_tasks::TASK_TASK_CONSENT_DECISION_0_2;

/// A VTA whose instrument owner holds a key, so its decision can be signed,
/// with an instrument enrolled and a payment by the agent left waiting.
/// Returns the state, the instrument and the consent request the owner got.
async fn waiting_world() -> (AppState, tempfile::TempDir, String, Value) {
    let (state, dir) = world().await;
    // A mediator route, so the consent request is pushed to the owner.
    state.config.write().await.messaging = Some(vti_common::config::MessagingConfig {
        mediator_url: String::new(),
        mediator_did: "did:example:mediator".into(),
        mediator_host: None,
        setup_acl: false,
        drain_inbox_on_start: false,
    });
    let owner = did_for_seed(OWNER_SEED).0;
    for seed in [OWNER_SEED, OTHER_OWNER_SEED] {
        grant(
            &state,
            &did_for_seed(seed).0,
            Role::Admin,
            &[
                Capability::PaymentInstrumentRead,
                Capability::PaymentInstrumentManage,
                Capability::PaymentPolicyManage,
                Capability::PaymentPay,
            ],
        )
        .await;
    }
    let enrolled = ok(&handle_instruments_enrol(
        &state,
        &claims(&owner, Role::Admin),
        doc(uris::INSTRUMENTS_ENROL, enrol_payload()),
    )
    .await);
    let id = enrolled["instrument"]["instrumentId"]
        .as_str()
        .unwrap()
        .to_owned();
    crate::messaging::push::take_pushes(&state);

    let waiting = pay(&state, &id).await;
    assert_eq!(waiting["payment"]["state"], "awaitingApproval");
    let mut asked = consent_requests(&state);
    assert_eq!(asked.len(), 1, "the owner is asked once");
    let (to, request) = asked.remove(0);
    assert_eq!(to, owner, "and nobody else is");
    (state, dir, id, request)
}

async fn pay(state: &AppState, instrument: &str) -> Value {
    let payload = json!({
        "reference": "order-1", "instrumentId": instrument, "context": "home", "target": TARGET,
    });
    let agent = claims(AGENT, Role::Application);
    ok(&handle_pay(state, &agent, doc(uris::PAY, payload)).await)
}

fn consent_requests(state: &AppState) -> Vec<(String, Value)> {
    crate::messaging::push::take_pushes(state)
        .into_iter()
        .filter(|p| {
            p.body["type"].as_str() == Some("https://trusttasks.org/spec/task-consent/request/0.1")
        })
        .map(|p| (p.recipient_did, p.body))
        .collect()
}

/// `seed`'s signed decision on `request`, over DIDComm.
async fn decide(state: &AppState, seed: u8, request: &Value, decision: &str) -> Value {
    let mut doc = doc(
        DECISION,
        json!({
            "challenge": request["payload"]["challenge"],
            "payloadDigest": request["payload"]["payloadDigest"],
            "decision": decision,
        }),
    );
    doc.issuer = Some(did_for_seed(seed).0);
    doc.recipient = state.config.read().await.vta_did.clone();
    doc.issued_at = Some(trust_tasks_rs::issued_at_now());
    sign_as_for(seed, "assertionMethod", &mut doc);
    let outcome = super::super::transport::with_binding(
        "didcomm",
        super::super::accept_from_proven_sender(
            state,
            &did_for_seed(seed).0,
            &serde_json::to_vec(&doc).unwrap(),
            super::super::transport::TransportConfidentiality::EndToEnd,
        ),
    )
    .await;
    serde_json::from_slice(&outcome.body).unwrap_or(Value::Null)
}

#[tokio::test]
async fn a_waiting_payment_is_put_to_its_owner_and_paid_on_their_approval() {
    let (state, _dir, id, request) = waiting_world().await;

    // What the owner's device shows is what the seller asked for.
    let effects = request["payload"]["effects"].as_array().unwrap();
    assert_eq!(effects.len(), 1, "{request:#}");
    assert_eq!(effects[0]["kind"], approval::EFFECT_KIND);
    let summary = effects[0]["summary"].as_str().unwrap();
    assert!(summary.starts_with("Pay 12.50 USD to "), "{summary}");
    assert!(summary.contains("Everyday card"), "{summary}");
    assert_eq!(effects[0]["detail"]["amount"], 1_250);
    assert_eq!(effects[0]["detail"]["reference"], "order-1");
    assert_eq!(effects[0]["detail"]["agent"], AGENT);
    // No card number, token or credential is shown or sent.
    assert!(vta_payments::guard::check_json(&request).is_ok());

    // Asking again while it waits rings nobody again.
    assert_eq!(
        pay(&state, &id).await["payment"]["state"],
        "awaitingApproval"
    );
    assert!(consent_requests(&state).is_empty());

    let decided = decide(&state, OWNER_SEED, &request, "approve").await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided:#}");
    let paid = pay(&state, &id).await;
    assert_eq!(paid["payment"]["state"], "captured", "{paid:#}");
    assert_eq!(paid["payment"]["unattended"], false);
    // One approval, one payment: the approval is spent.
    let again = decide(&state, OWNER_SEED, &request, "approve").await;
    assert_ne!(again["payload"]["status"], "granted", "{again:#}");
}

#[tokio::test]
async fn the_owners_decline_denies_the_payment() {
    let (state, _dir, id, request) = waiting_world().await;
    let decided = decide(&state, OWNER_SEED, &request, "deny").await;
    assert_eq!(decided["payload"]["status"], "denied", "{decided:#}");
    let after = pay(&state, &id).await;
    assert_eq!(after["payment"]["state"], "denied", "{after:#}");
    assert_eq!(after["payment"]["reason"], "ownerDenied");
}

#[tokio::test]
async fn nobody_but_the_instruments_owner_approves_its_payment() {
    let (state, _dir, id, request) = waiting_world().await;
    // Another party holding every owner capability, on a card that is not theirs.
    let decided = decide(&state, OTHER_OWNER_SEED, &request, "approve").await;
    assert_ne!(decided["payload"]["status"], "granted", "{decided:#}");
    assert_eq!(
        pay(&state, &id).await["payment"]["state"],
        "awaitingApproval"
    );
}
