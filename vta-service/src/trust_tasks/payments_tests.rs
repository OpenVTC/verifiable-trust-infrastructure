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
