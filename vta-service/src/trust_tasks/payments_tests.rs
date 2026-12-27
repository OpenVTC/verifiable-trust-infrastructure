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
    // Driven into in vta-payments' service tests
    // (`an_enrolment_names_a_listed_redirect_exactly_and_keeps_it`).
    assert_declared(uris::INSTRUMENTS_ENROL, "payments:redirectNotAllowed");
    assert_declared(uris::INSTRUMENTS_ENROL, "payments:redirectRequired");
    assert_declared(uris::MANDATES_CREATE, "payments:notApprovable");
    assert_declared(uris::PAY, "payments:busy");
    // Driven into by a wrong state in vta-payments' service tests
    // (`an_account_link_is_handed_back_by_its_owner_and_activates_the_instrument`).
    assert_declared(uris::INSTRUMENTS_AUTHORIZE, "payments:authorizationRefused");
    assert_declared(uris::INSTRUMENTS_AUTHORIZE, "payments:railUnavailable");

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
    // The device's signature is enough: the ceremony itself is under test.
    waiting_world_with(Some(
        json!({"lines": [{"currency": "USD", "proof": "never"}]}),
    ))
    .await
}

/// As [`waiting_world`], on a card with these approval rules (`None`: none
/// were given, so every approval needs a proof).
async fn waiting_world_with(
    approval: Option<Value>,
) -> (AppState, tempfile::TempDir, String, Value) {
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
    let mut enrol = enrol_payload();
    if let Some(approval) = approval {
        enrol["approval"] = approval;
    }
    let enrolled = ok(&handle_instruments_enrol(
        &state,
        &claims(&owner, Role::Admin),
        doc(uris::INSTRUMENTS_ENROL, enrol),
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
    decide_with(state, seed, request, decision, json!({})).await
}

/// As [`decide`], with `extra` members (a proof) in the decision's payload.
async fn decide_with(
    state: &AppState,
    seed: u8,
    request: &Value,
    decision: &str,
    extra: Value,
) -> Value {
    let mut payload = json!({
        "challenge": request["payload"]["challenge"],
        "payloadDigest": request["payload"]["payloadDigest"],
        "decision": decision,
    });
    for (name, value) in extra.as_object().unwrap() {
        payload[name] = value.clone();
    }
    let mut doc = doc(DECISION, payload);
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
    assert_eq!(effects[0]["detail"]["userVerification"], "notRequired");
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

// ── Proof that the owner was verified on their device (conventions §5.7) ───

const UV_SEED: u8 = 0xC7;
const UV_CONSENT: &str = vta_sdk::protocols::device_management::EXT_UV_CONSENT;

/// Enrol `key` as the user-verification key of the owner's device.
async fn enrol_uv_key(state: &AppState, key: Value) {
    let owner = did_for_seed(OWNER_SEED).0;
    let mut entry = crate::acl::get_acl_entry(&state.acl_ks, &owner)
        .await
        .unwrap()
        .unwrap();
    let mut enrolment = json!({"hardwareBacked": true, "biometricGated": true});
    for (name, value) in key.as_object().unwrap() {
        enrolment[name] = value.clone();
    }
    entry.device = Some(vti_common::acl::DeviceBinding {
        device_id: "d1".into(),
        display_name: "phone".into(),
        platform: None,
        registered_at: "2026-12-15T00:00:00Z".into(),
        last_seen_at: None,
        disabled_at: None,
        wiped_at: None,
        hpke_public_key: None,
        wake: None,
        uv_key: Some(vti_common::acl::UvKey {
            enrolment: serde_json::from_value(enrolment).expect("a uv-key enrolment"),
            enrolled_at: "2026-12-15T00:00:00Z".into(),
        }),
    });
    // A PIN's salt is claimed by its enrolment (decision/0.3 consumer item 7),
    // as device enrolment does: an unclaimed salt is refused at use.
    if let Some(salt) = key.get("salt").and_then(serde_json::Value::as_str) {
        assert!(
            crate::operations::uv_pin::claim_salt(&state.acl_ks, &owner, salt, true)
                .await
                .unwrap()
        );
    }
    store_acl_entry(&state.acl_ks, &entry).await.unwrap();
}

/// The decision a device's own user-verification key (`seed`) makes over
/// `challenge` and `digest`, as the owner's decision carries it.
async fn device_key_decision(
    state: &AppState,
    seed: u8,
    challenge: &Value,
    digest: &Value,
) -> Value {
    let mut nested = doc(
        DECISION,
        json!({"challenge": challenge, "payloadDigest": digest, "decision": "approve"}),
    );
    nested.issuer = Some(did_for_seed(seed).0);
    nested.recipient = state.config.read().await.vta_did.clone();
    nested.issued_at = Some(trust_tasks_rs::issued_at_now());
    sign_as_for(seed, "assertionMethod", &mut nested);
    json!({ "ext": { UV_CONSENT: { "decision": nested } } })
}

fn refused_as(reply: &Value, code: &str) -> bool {
    reply.to_string().contains(code)
}

#[tokio::test]
async fn an_approval_without_proof_is_refused_where_the_card_asks_for_one() {
    // No rules were given, so every approval needs a proof.
    let (state, _dir, id, request) = waiting_world_with(None).await;
    let detail = &request["payload"]["effects"][0]["detail"];
    assert_eq!(detail["userVerification"], "required");

    let refused = decide(&state, OWNER_SEED, &request, "approve").await;
    assert!(refused_as(&refused, "evidenceRequired"), "{refused:#}");
    // Nothing changed: it still waits, and the owner can decide again.
    assert_eq!(
        pay(&state, &id).await["payment"]["state"],
        "awaitingApproval"
    );

    // A decline never needs one.
    let declined = decide(&state, OWNER_SEED, &request, "deny").await;
    assert_eq!(declined["payload"]["status"], "denied", "{declined:#}");
    assert_eq!(pay(&state, &id).await["payment"]["state"], "denied");
}

#[tokio::test]
async fn the_cards_rule_is_by_amount() {
    // The seller asks for 12.50 USD.
    for (above, needs_proof) in [(1_250, false), (1_249, true)] {
        let rules = json!({"lines": [{"currency": "USD", "proof": "above", "amount": above}]});
        let (state, _dir, id, request) = waiting_world_with(Some(rules)).await;
        let detail = &request["payload"]["effects"][0]["detail"];
        let shown = if needs_proof {
            "required"
        } else {
            "notRequired"
        };
        assert_eq!(detail["userVerification"], shown, "above {above}");

        let decided = decide(&state, OWNER_SEED, &request, "approve").await;
        let after = pay(&state, &id).await;
        if needs_proof {
            assert!(refused_as(&decided, "evidenceRequired"), "{decided:#}");
            assert_eq!(after["payment"]["state"], "awaitingApproval");
        } else {
            assert_eq!(decided["payload"]["status"], "granted", "{decided:#}");
            assert_eq!(after["payment"]["state"], "captured");
        }
    }
}

#[tokio::test]
async fn the_owner_sets_the_approval_rules_and_reads_them_back() {
    let (state, _dir, id, _request) = waiting_world_with(None).await;
    let owner = claims(&did_for_seed(OWNER_SEED).0, Role::Admin);
    let rules = json!({"lines": [{"currency": "USD", "proof": "above", "amount": 10_000}]});
    let set = json!({"instrumentId": id, "policy": limits(), "approval": rules});
    let set = ok(&handle_policy_set(&state, &owner, doc(uris::POLICY_SET, set)).await);
    assert_eq!(set["approval"], rules);
    let got = json!({"instrumentId": id});
    let got = ok(&handle_instruments_get(&state, &owner, doc(uris::INSTRUMENTS_GET, got)).await);
    assert_eq!(got["approval"], rules);

    // The rules are replaced whole: setting limits alone asks for a proof again.
    let set = json!({"instrumentId": id, "policy": limits()});
    let set = ok(&handle_policy_set(&state, &owner, doc(uris::POLICY_SET, set)).await);
    assert_eq!(set["approval"], json!({"lines": []}));

    // An amount belongs to `above` and to nothing else.
    for bad in [
        json!({"currency": "USD", "proof": "above"}),
        json!({"currency": "USD", "proof": "never", "amount": 1}),
    ] {
        let set = json!({"instrumentId": id, "policy": limits(), "approval": {"lines": [bad]}});
        let out = handle_policy_set(&state, &owner, doc(uris::POLICY_SET, set)).await;
        assert!(!out.status.is_success(), "{:#}", body(&out));
    }
}

#[tokio::test]
async fn the_devices_hardware_key_proves_the_owner_approved() {
    let (state, _dir, id, request) = waiting_world_with(None).await;
    enrol_uv_key(
        &state,
        json!({"kind": "hardwareKey", "did": did_for_seed(UV_SEED).0}),
    )
    .await;
    let (challenge, digest) = (
        &request["payload"]["challenge"],
        &request["payload"]["payloadDigest"],
    );

    // Another key; and this key approving something else.
    let other = device_key_decision(&state, OTHER_OWNER_SEED, challenge, digest).await;
    let refused = decide_with(&state, OWNER_SEED, &request, "approve", other).await;
    assert!(refused_as(&refused, "evidenceInvalid"), "{refused:#}");
    let elsewhere =
        device_key_decision(&state, UV_SEED, challenge, &json!("zQmSomethingElse")).await;
    let refused = decide_with(&state, OWNER_SEED, &request, "approve", elsewhere).await;
    assert!(refused_as(&refused, "evidenceInvalid"), "{refused:#}");
    assert_eq!(
        pay(&state, &id).await["payment"]["state"],
        "awaitingApproval"
    );

    let proof = device_key_decision(&state, UV_SEED, challenge, digest).await;
    let decided = decide_with(&state, OWNER_SEED, &request, "approve", proof).await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided:#}");
    assert_eq!(pay(&state, &id).await["payment"]["state"], "captured");
}

#[tokio::test]
async fn the_devices_pin_proves_the_owner_approved() {
    use base64::Engine as _;
    use ed25519_dalek::Signer as _;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let (state, _dir, id, request) = waiting_world_with(None).await;
    let pin = crate::operations::uv_pin::pin_signing_key(&[3u8; 32]);
    enrol_uv_key(
        &state,
        json!({
            "kind": "vtaPin", "salt": b64.encode([7u8; 16]), "iterations": 600_000,
            "verifier": b64.encode(pin.verifying_key().to_bytes()),
            "hardwareBacked": false, "biometricGated": false,
        }),
    )
    .await;
    let digest = request["payload"]["payloadDigest"].as_str().unwrap();
    let message = vta_sdk::protocols::device_management::uv_pin_grant_message(digest);
    let proof_of = |key: &ed25519_dalek::SigningKey| json!({ "ext": { UV_CONSENT: { "pinProof": b64.encode(key.sign(message.as_bytes()).to_bytes()) } } });

    let wrong = crate::operations::uv_pin::pin_signing_key(&[4u8; 32]);
    let refused = decide_with(&state, OWNER_SEED, &request, "approve", proof_of(&wrong)).await;
    assert!(refused_as(&refused, "evidenceInvalid"), "{refused:#}");
    assert_eq!(
        pay(&state, &id).await["payment"]["state"],
        "awaitingApproval"
    );

    let decided = decide_with(&state, OWNER_SEED, &request, "approve", proof_of(&pin)).await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided:#}");
    assert_eq!(pay(&state, &id).await["payment"]["state"], "captured");
}

#[tokio::test]
async fn the_devices_passkey_proves_the_owner_approved() {
    use base64::Engine as _;
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let (rp, origin) = ("wallet.test", "https://wallet.test");
    let (state, _dir, id, request) = waiting_world_with(None).await;
    let authenticator = crate::test_support::SoftAuthenticator::new(0x71);
    let registered = authenticator.register(rp, origin, &b64.encode(b"enrolment"));
    enrol_uv_key(
        &state,
        json!({
            "kind": "webauthn", "credentialId": registered.credential_id,
            "publicKeyMultibase": registered.public_key_multibase,
            "rpId": rp, "origin": origin,
        }),
    )
    .await;
    let evidence = |over: &str| {
        let a = authenticator.assert(rp, origin, &b64.encode(over.as_bytes()), true);
        json!({ "evidence": { "kind": "webauthn", "assertion": {
            "id": a.credential_id, "rawId": a.credential_id, "type": "public-key",
            "response": {
                "authenticatorData": a.authenticator_data,
                "clientDataJSON": a.client_data_json,
                "signature": a.signature,
            },
        }}})
    };

    // An assertion over anything but this decision's challenge proves nothing.
    let stale = evidence("another-challenge-entirely");
    let refused = decide_with(&state, OWNER_SEED, &request, "approve", stale).await;
    assert!(refused_as(&refused, "evidenceInvalid"), "{refused:#}");
    assert_eq!(
        pay(&state, &id).await["payment"]["state"],
        "awaitingApproval"
    );

    let challenge = request["payload"]["challenge"].as_str().unwrap();
    let decided = decide_with(&state, OWNER_SEED, &request, "approve", evidence(challenge)).await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided:#}");
    assert_eq!(pay(&state, &id).await["payment"]["state"], "captured");
}

// ── Scope, receipts and export ─────────────────────────────────────────────

/// A world with one payment captured under an open mandate.
async fn paid_world() -> (AppState, tempfile::TempDir, String) {
    let (state, dir) = world().await;
    let owner = claims(OWNER, Role::Admin);
    let id = enrolled(&state).await;
    let mandate = json!({"instrumentId": id, "agent": AGENT, "terms": {
        "kind": "open", "notAfter": "2099-01-01T00:00:00Z",
        "policy": limits(), "sellers": {"kind": "anyVerified"},
    }});
    ok(&handle_mandates_create(&state, &owner, doc(uris::MANDATES_CREATE, mandate)).await);
    // Rules that never ask for a proof, so the owner's own request unfreezes:
    // the proof itself is `unfreezing_needs_the_owner_proven_present_…`.
    let rules = json!({
        "instrumentId": id, "policy": limits(),
        "approval": {"lines": [{"currency": "USD", "proof": "never"}]},
    });
    ok(&handle_policy_set(&state, &owner, doc(uris::POLICY_SET, rules)).await);
    let pay =
        json!({"reference": "order-1", "instrumentId": id, "context": "home", "target": TARGET});
    let agent = claims(AGENT, Role::Application);
    let paid = ok(&handle_pay(&state, &agent, doc(uris::PAY, pay)).await);
    assert_eq!(paid["payment"]["state"], "captured");
    (state, dir, id)
}

#[tokio::test]
async fn only_the_owner_moves_an_instrument_and_only_to_a_context_that_exists() {
    let (state, _dir) = world().await;
    let owner = claims(OWNER, Role::Admin);
    let id = enrolled(&state).await;
    vta_support::contexts::create_context(&state.contexts_ks, "work", "Work")
        .await
        .unwrap();

    let to = |path: &str| json!({"instrumentId": id, "scope": {"kind": "context", "path": path}});
    let moved = ok(&handle_scope_set(&state, &owner, doc(uris::SCOPE_SET, to("work"))).await);
    assert_eq!(moved["instrument"]["scope"]["path"], "work");
    // No longer usable where it was.
    let pay =
        json!({"reference": "order-1", "instrumentId": id, "context": "home", "target": TARGET});
    let agent = claims(AGENT, Role::Application);
    assert_eq!(
        code(&handle_pay(&state, &agent, doc(uris::PAY, pay)).await),
        "payments:instrumentNotFound"
    );

    // A context that does not exist; and a party that is not the owner.
    let nowhere = handle_scope_set(&state, &owner, doc(uris::SCOPE_SET, to("nowhere"))).await;
    assert!(!nowhere.status.is_success(), "{:#}", body(&nowhere));
    let other = "did:key:z6MkAnotherAdminExample";
    grant(
        &state,
        other,
        Role::Admin,
        &[Capability::PaymentInstrumentManage],
    )
    .await;
    let out = handle_scope_set(
        &state,
        &AuthClaims {
            allowed_contexts: vec!["home".into(), "work".into()],
            ..claims(other, Role::Admin)
        },
        doc(uris::SCOPE_SET, to("home")),
    )
    .await;
    assert_eq!(code(&out), "permissionDenied", "{:#}", body(&out));
}

#[tokio::test]
async fn a_receipt_is_read_by_those_who_may_see_the_payment() {
    let (state, _dir, id) = paid_world().await;
    let ask = || {
        doc(
            uris::RECEIPTS_GET,
            json!({"instrumentId": id, "reference": "order-1"}),
        )
    };
    for caller in [claims(OWNER, Role::Admin), claims(AGENT, Role::Application)] {
        let got = ok(&handle_receipts_get(&state, &caller, ask()).await);
        assert_eq!(got["state"], "captured");
        assert!(got["receipt"]["document"].is_string(), "{got:#}");
        assert!(vta_payments::guard::check_json(&got).is_ok());
    }
    // Another agent is told the payment does not exist.
    let other = "did:key:z6MkAnotherAgentExample";
    grant(
        &state,
        other,
        Role::Application,
        &[
            Capability::PaymentInstrumentRead,
            Capability::PaymentRequest,
        ],
    )
    .await;
    let out = handle_receipts_get(&state, &claims(other, Role::Application), ask()).await;
    assert_eq!(code(&out), "payments:paymentNotFound", "{:#}", body(&out));
}

#[tokio::test]
async fn an_export_needs_its_own_capability_and_is_bounded_by_its_period() {
    let (state, _dir, id) = paid_world().await;
    let owner = claims(OWNER, Role::Admin);
    let ask = |extra: Value| {
        let mut payload = json!({"instrumentId": id});
        for (name, value) in extra.as_object().unwrap() {
            payload[name] = value.clone();
        }
        doc(uris::TRANSACTIONS_EXPORT, payload)
    };

    // The owner reads history, and still may not take it out.
    let out = handle_transactions_export(&state, &owner, ask(json!({}))).await;
    assert_eq!(code(&out), "permissionDenied", "{:#}", body(&out));

    let mut entry = crate::acl::get_acl_entry(&state.acl_ks, OWNER)
        .await
        .unwrap()
        .unwrap();
    entry.capabilities.push(Capability::PaymentHistoryExport);
    store_acl_entry(&state.acl_ks, &entry).await.unwrap();

    let all = ok(&handle_transactions_export(&state, &owner, ask(json!({}))).await);
    let payments = all["payments"].as_array().unwrap();
    assert_eq!(payments.len(), 1, "{all:#}");
    assert_eq!(payments[0]["payment"]["reference"], "order-1");
    assert_eq!(
        payments[0]["history"].as_array().unwrap().last().unwrap()["state"],
        "captured"
    );
    assert!(payments[0]["receipt"]["document"].is_string());
    assert!(vta_payments::guard::check_json(&all).is_ok());

    // A period before the payment holds nothing; one that ends first is refused.
    let before = ask(json!({"to": "2000-01-01T00:00:00Z"}));
    let none = ok(&handle_transactions_export(&state, &owner, before).await);
    assert!(none["payments"].as_array().unwrap().is_empty());
    let backwards = ask(json!({"from": "2026-01-02T00:00:00Z", "to": "2026-01-01T00:00:00Z"}));
    let out = handle_transactions_export(&state, &owner, backwards).await;
    assert!(!out.status.is_success(), "{:#}", body(&out));
}

// ── Freeze ─────────────────────────────────────────────────────────────────

#[tokio::test]
async fn an_agent_or_an_administrator_freezes_and_only_the_owner_unfreezes() {
    let (state, _dir, id) = paid_world().await;
    let owner = claims(OWNER, Role::Admin);
    let agent = claims(AGENT, Role::Application);
    let pay = |reference: &str| {
        let payload = json!({
            "reference": reference, "instrumentId": id, "context": "home", "target": TARGET,
        });
        doc(uris::PAY, payload)
    };
    let freeze = || {
        doc(
            uris::FREEZE,
            json!({"instrumentId": id, "reason": "an unknown seller"}),
        )
    };
    let unfreeze = || doc(uris::UNFREEZE, json!({"instrumentId": id}));

    // The agent that uses the card stops it; nothing new is paid.
    let frozen = ok(&handle_freeze(&state, &agent, freeze()).await);
    assert_eq!(frozen["instrument"]["status"], "frozen");
    let refused = handle_pay(&state, &agent, pay("order-2")).await;
    assert_ne!(body(&refused)["payload"]["payment"]["state"], "captured");
    // Freezing again changes nothing, and the agent cannot undo it.
    ok(&handle_freeze(&state, &agent, freeze()).await);
    let out = handle_unfreeze(&state, &agent, unfreeze()).await;
    assert_eq!(code(&out), "permissionDenied", "{:#}", body(&out));

    // Nor can an administrator of the context who is not the owner.
    let admin = "did:key:z6MkAnotherAdminExample";
    grant(
        &state,
        admin,
        Role::Admin,
        &[Capability::PaymentInstrumentManage],
    )
    .await;
    let admin = claims(admin, Role::Admin);
    let out = handle_unfreeze(&state, &admin, unfreeze()).await;
    assert_eq!(code(&out), "permissionDenied", "{:#}", body(&out));

    // The owner does, and the card pays again.
    let active = ok(&handle_unfreeze(&state, &owner, unfreeze()).await);
    assert_eq!(active["instrument"]["status"], "active");
    let paid = ok(&handle_pay(&state, &agent, pay("order-3")).await);
    assert_eq!(paid["payment"]["state"], "captured", "{paid:#}");

    // The administrator freezes too; a party with neither capability does not.
    let frozen = ok(&handle_freeze(&state, &admin, freeze()).await);
    assert_eq!(frozen["instrument"]["status"], "frozen");
    ok(&handle_unfreeze(&state, &owner, unfreeze()).await);
    let reader = "did:key:z6MkReaderExample";
    grant(
        &state,
        reader,
        Role::Admin,
        &[Capability::PaymentInstrumentRead],
    )
    .await;
    let out = handle_freeze(&state, &claims(reader, Role::Admin), freeze()).await;
    assert_eq!(code(&out), "permissionDenied", "{:#}", body(&out));

    // A freeze never replaces the owner's own suspension.
    let suspend = doc(uris::INSTRUMENTS_SUSPEND, json!({"instrumentId": id}));
    ok(&handle_instruments_suspend(&state, &owner, suspend).await);
    let still = ok(&handle_freeze(&state, &agent, freeze()).await);
    assert_eq!(still["instrument"]["status"], "suspended");
}

// ── The owner's note and flag ──────────────────────────────────────────────

#[tokio::test]
async fn the_owner_keeps_a_note_and_a_flag_with_a_payment_and_exports_them() {
    let (state, _dir, id) = paid_world().await;
    let owner = claims(OWNER, Role::Admin);
    let agent = claims(AGENT, Role::Application);
    let on = |extra: Value| {
        let mut payload = json!({"instrumentId": id, "reference": "order-1"});
        for (name, value) in extra.as_object().unwrap() {
            payload[name] = value.clone();
        }
        payload
    };
    let annotate = |note: &str| doc(uris::TRANSACTIONS_ANNOTATE, on(json!({"note": note})));
    let flag = |flag: &str| doc(uris::TRANSACTIONS_FLAG, on(json!({"flag": flag})));

    let noted = ok(&handle_transactions_annotate(&state, &owner, annotate("for the garden")).await);
    assert_eq!(noted["note"], "for the garden");
    let flagged = ok(&handle_transactions_flag(&state, &owner, flag("notReceived")).await);
    assert_eq!(flagged["flag"], "notReceived");
    assert_eq!(flagged["note"], "for the garden");

    // The agent that made the payment sets neither.
    let out = handle_transactions_annotate(&state, &agent, annotate("mine")).await;
    assert_eq!(code(&out), "permissionDenied", "{:#}", body(&out));
    let out = handle_transactions_flag(&state, &agent, flag("none")).await;
    assert_eq!(code(&out), "permissionDenied", "{:#}", body(&out));

    // A note that reads as a card number is refused and not kept.
    let out =
        handle_transactions_annotate(&state, &owner, annotate("card 4242 4242 4242 4242")).await;
    assert_eq!(code(&out), "payments:cardDataRefused", "{:#}", body(&out));

    // A payment that does not exist.
    let missing = json!({"instrumentId": id, "reference": "order-9", "flag": "other"});
    let out = handle_transactions_flag(&state, &owner, doc(uris::TRANSACTIONS_FLAG, missing)).await;
    assert_eq!(code(&out), "payments:paymentNotFound", "{:#}", body(&out));

    // Both are in the export; the payment itself is unchanged.
    let mut entry = crate::acl::get_acl_entry(&state.acl_ks, OWNER)
        .await
        .unwrap()
        .unwrap();
    entry.capabilities.push(Capability::PaymentHistoryExport);
    store_acl_entry(&state.acl_ks, &entry).await.unwrap();
    let export = doc(uris::TRANSACTIONS_EXPORT, json!({"instrumentId": id}));
    let all = ok(&handle_transactions_export(&state, &owner, export).await);
    assert_eq!(all["payments"][0]["note"], "for the garden");
    assert_eq!(all["payments"][0]["flag"], "notReceived");
    assert_eq!(all["payments"][0]["payment"]["state"], "captured");

    // Removing both leaves nothing behind.
    ok(&handle_transactions_annotate(&state, &owner, annotate("")).await);
    let cleared = ok(&handle_transactions_flag(&state, &owner, flag("none")).await);
    assert!(
        cleared.get("note").is_none() && cleared.get("flag").is_none(),
        "{cleared:#}"
    );
}

// ── Retention ──────────────────────────────────────────────────────────────

#[tokio::test]
async fn a_receipt_document_is_removed_once_past_the_owners_retention() {
    let (state, _dir, id) = paid_world().await;
    let owner = claims(OWNER, Role::Admin);
    let agent = claims(AGENT, Role::Application);
    let set = |retention: Value| {
        doc(
            uris::RETENTION_SET,
            json!({"instrumentId": id, "retention": retention}),
        )
    };
    let get = || doc(uris::RETENTION_GET, json!({"instrumentId": id}));
    let receipt = || {
        doc(
            uris::RECEIPTS_GET,
            json!({"instrumentId": id, "reference": "order-1"}),
        )
    };
    let flag = |flag: &str| {
        let payload = json!({"instrumentId": id, "reference": "order-1", "flag": flag});
        doc(uris::TRANSACTIONS_FLAG, payload)
    };
    let service = &state.payments.service;
    let later = crate::clock::now() + std::time::Duration::from_secs(3 * 86_400);

    // Nothing set: everything is kept, whatever its age.
    assert_eq!(
        ok(&handle_retention_get(&state, &owner, get()).await)["retention"],
        json!({})
    );
    assert_eq!(service.sweep_retention(later).await.unwrap(), 0);

    // Only the owner sets it; the agent reads it.
    let out = handle_retention_set(&state, &agent, set(json!({"receiptDays": 1}))).await;
    assert_eq!(code(&out), "permissionDenied", "{:#}", body(&out));
    let held = ok(&handle_retention_set(&state, &owner, set(json!({"receiptDays": 1}))).await);
    assert_eq!(held["retention"]["receiptDays"], 1);
    assert_eq!(
        ok(&handle_retention_get(&state, &agent, get()).await)["retention"]["receiptDays"],
        1
    );

    // Not yet past it; and a flagged payment keeps its receipt however old.
    assert_eq!(
        service.sweep_retention(crate::clock::now()).await.unwrap(),
        0
    );
    ok(&handle_transactions_flag(&state, &owner, flag("notReceived")).await);
    assert_eq!(service.sweep_retention(later).await.unwrap(), 0);
    ok(&handle_transactions_flag(&state, &owner, flag("none")).await);

    // Past it: the document goes, the payment and the charge reference stay.
    assert_eq!(service.sweep_retention(later).await.unwrap(), 1);
    let got = ok(&handle_receipts_get(&state, &owner, receipt()).await);
    assert_eq!(got["state"], "captured");
    assert_eq!(got["receipt"]["document"], "");
    assert!(got["receipt"]["removedAt"].is_string(), "{got:#}");
    assert!(got["receipt"]["charge"].is_string(), "{got:#}");
    // A second pass finds nothing left to remove.
    assert_eq!(service.sweep_retention(later).await.unwrap(), 0);
}

// ── Provider status ────────────────────────────────────────────────────────

#[tokio::test]
async fn the_rails_and_whether_each_is_ready_are_read_by_a_party_that_may_use_payments() {
    let (state, _dir) = world().await;
    let ask = || doc(uris::PROVIDERS_STATUS, json!({}));
    let got = ok(&handle_providers_status(&state, &claims(OWNER, Role::Admin), ask()).await);
    let rails = got["rails"].as_array().unwrap();
    assert!(!rails.is_empty(), "{got:#}");
    assert_eq!(rails[0]["ready"], true, "{got:#}");
    assert!(rails[0]["rail"].is_string() && rails[0]["currencies"].is_array());

    // An administrator with no payment capability learns nothing.
    let other = "did:key:z6MkAnotherAdminExample";
    grant(&state, other, Role::Admin, &[]).await;
    let out = handle_providers_status(&state, &claims(other, Role::Admin), ask()).await;
    assert_eq!(code(&out), "permissionDenied", "{:#}", body(&out));
}

// ── Credentials ────────────────────────────────────────────────────────────

#[tokio::test]
async fn the_owner_revokes_the_credential_of_a_payment_the_seller_is_still_reviewing() {
    let (state, _dir) = world().await;
    let owner = claims(OWNER, Role::Admin);
    let agent = claims(AGENT, Role::Application);
    let id = enrolled(&state).await;
    let mandate = json!({"instrumentId": id, "agent": AGENT, "terms": {
        "kind": "open", "notAfter": "2099-01-01T00:00:00Z",
        "policy": limits(), "sellers": {"kind": "anyVerified"},
    }});
    ok(&handle_mandates_create(&state, &owner, doc(uris::MANDATES_CREATE, mandate)).await);
    let pay = |reference: &str| {
        let payload = json!({
            "reference": reference, "instrumentId": id, "context": "home", "target": TARGET,
        });
        doc(uris::PAY, payload)
    };
    let on = |reference: &str| json!({"instrumentId": id, "reference": reference});
    let list = || doc(uris::CREDENTIALS_LIST, json!({"instrumentId": id}));
    let revoke = |reference: &str| doc(uris::CREDENTIALS_REVOKE, on(reference));
    let usage = || {
        let payload = json!({"instrumentId": id, "currency": "USD"});
        doc(uris::BUDGET_USAGE, payload)
    };

    // The seller takes the credential and holds the payment for review.
    state
        .payments
        .simulated_seller
        .as_ref()
        .unwrap()
        .review_next();
    let held = ok(&handle_pay(&state, &agent, pay("order-1")).await);
    assert_eq!(held["payment"]["state"], "submitted", "{held:#}");
    assert_eq!(held["wait"], "sellerReview");
    // Cancel refuses it: a credential exists.
    let out = handle_cancel(&state, &owner, doc(uris::CANCEL, on("order-1"))).await;
    assert_eq!(code(&out), "payments:notCancellable", "{:#}", body(&out));
    let used = ok(&handle_budget_usage(&state, &owner, usage()).await);
    assert_eq!(used["day"]["amountUsed"], 1_250);

    // The owner sees it, with no credential or token in the answer.
    let live = ok(&handle_credentials_list(&state, &owner, list()).await);
    let entries = live["credentials"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "{live:#}");
    assert_eq!(entries[0]["reference"], "order-1");
    assert_eq!(
        entries[0].as_object().unwrap().keys().collect::<Vec<_>>(),
        ["amount", "expiresAt", "rail", "reference", "state"]
    );
    // The agent neither lists nor revokes.
    let out = handle_credentials_list(&state, &agent, list()).await;
    assert_eq!(code(&out), "permissionDenied", "{:#}", body(&out));
    let out = handle_credentials_revoke(&state, &agent, revoke("order-1")).await;
    assert_eq!(code(&out), "permissionDenied", "{:#}", body(&out));

    // The owner revokes: the payment fails and the budget comes back.
    let revoked = ok(&handle_credentials_revoke(&state, &owner, revoke("order-1")).await);
    assert_eq!(revoked["payment"]["state"], "failed", "{revoked:#}");
    assert_eq!(revoked["settled"], true);
    let used = ok(&handle_budget_usage(&state, &owner, usage()).await);
    assert_eq!(used["day"]["amountUsed"], 0, "{used:#}");
    let live = ok(&handle_credentials_list(&state, &owner, list()).await);
    assert!(live["credentials"].as_array().unwrap().is_empty());
    // Again changes nothing, and the agent's next request finds it ended.
    let again = ok(&handle_credentials_revoke(&state, &owner, revoke("order-1")).await);
    assert_eq!(again["payment"]["state"], "failed");
    let after = ok(&handle_pay(&state, &agent, pay("order-1")).await);
    assert_eq!(after["payment"]["state"], "failed");
    assert_eq!(after["next"], "ended");

    // A paid payment is answered as it stands; one never paid for has none.
    let paid = ok(&handle_pay(&state, &agent, pay("order-2")).await);
    assert_eq!(paid["payment"]["state"], "captured");
    let kept = ok(&handle_credentials_revoke(&state, &owner, revoke("order-2")).await);
    assert_eq!(kept["payment"]["state"], "captured");
    assert_eq!(kept["settled"], true);
    let out = handle_credentials_revoke(&state, &owner, revoke("order-9")).await;
    assert_eq!(code(&out), "payments:paymentNotFound", "{:#}", body(&out));
}

#[tokio::test]
async fn a_payment_still_waiting_for_its_owner_has_no_credential_to_revoke() {
    let (state, _dir, id, _request) = waiting_world().await;
    let waiting = pay(&state, &id).await;
    let reference = waiting["payment"]["reference"].as_str().unwrap();
    let ask = json!({"instrumentId": id, "reference": reference});
    let owner = claims(&did_for_seed(OWNER_SEED).0, Role::Admin);
    let out = handle_credentials_revoke(&state, &owner, doc(uris::CREDENTIALS_REVOKE, ask)).await;
    assert_eq!(code(&out), "payments:noCredential", "{:#}", body(&out));
}

// ── Deletions and rotations ────────────────────────────────────────────────

#[tokio::test]
async fn an_agent_entry_deleted_and_granted_again_keeps_no_mandate() {
    let (state, _dir, id) = paid_world().await;
    let agent = claims(AGENT, Role::Application);
    let pay = |reference: &str| {
        let payload = json!({
            "reference": reference, "instrumentId": id, "context": "home", "target": TARGET,
        });
        doc(uris::PAY, payload)
    };
    // The same identifier, granted again later than the mandate was given.
    let mut entry = crate::acl::get_acl_entry(&state.acl_ks, AGENT)
        .await
        .unwrap()
        .unwrap();
    entry.created_at += 3_600;
    store_acl_entry(&state.acl_ks, &entry).await.unwrap();
    let asked = ok(&handle_pay(&state, &agent, pay("order-2")).await);
    assert_eq!(asked["next"], "awaitingApproval", "{asked:#}");
    assert_ne!(asked["payment"]["state"], "captured");
}

#[tokio::test]
async fn a_rotated_owner_keeps_its_card() {
    let (state, _dir, id) = paid_world().await;
    let successor = "did:key:z6MkOwnerRotatedExample";
    grant(
        &state,
        successor,
        Role::Admin,
        &[
            Capability::PaymentInstrumentRead,
            Capability::PaymentInstrumentManage,
        ],
    )
    .await;
    crate::operations::payments::carry_identity(&state, OWNER, successor).await;

    let ask = || doc(uris::INSTRUMENTS_GET, json!({"instrumentId": id}));
    let got = ok(&handle_instruments_get(&state, &claims(successor, Role::Admin), ask()).await);
    assert_eq!(got["instrument"]["owner"], successor);
    // The identifier it rotated from no longer owns it.
    let suspend = doc(uris::INSTRUMENTS_SUSPEND, json!({"instrumentId": id}));
    let out = handle_instruments_suspend(&state, &claims(OWNER, Role::Admin), suspend).await;
    assert_eq!(code(&out), "permissionDenied", "{:#}", body(&out));
}

#[tokio::test]
async fn the_owner_is_not_asked_again_about_a_payment_on_a_frozen_card() {
    let (state, _dir, id, _request) = waiting_world().await;
    let agent = claims(AGENT, Role::Application);
    let freeze = doc(
        uris::FREEZE,
        json!({"instrumentId": id, "reason": "odd requests"}),
    );
    ok(&handle_freeze(&state, &agent, freeze).await);

    let stopped = pay(&state, &id).await;
    assert_eq!(stopped["next"], "tryLater", "{stopped:#}");
    assert_eq!(stopped["wait"], "instrumentStopped");
    assert_eq!(stopped["payment"]["state"], "awaitingApproval");
    assert!(
        consent_requests(&state).is_empty(),
        "nothing is put to the owner while the card is stopped"
    );

    // The owner sees who froze it and why.
    let owner = claims(&did_for_seed(OWNER_SEED).0, Role::Admin);
    let get = doc(uris::INSTRUMENTS_GET, json!({"instrumentId": id}));
    let seen = ok(&handle_instruments_get(&state, &owner, get).await);
    assert_eq!(seen["instrument"]["freeze"]["by"], AGENT, "{seen:#}");
    assert_eq!(seen["instrument"]["freeze"]["reason"], "odd requests");
}

#[tokio::test]
async fn unfreezing_needs_the_owner_proven_present_where_the_cards_rules_ask() {
    // No approval rules: every approval needs a proof, an unfreeze included.
    let (state, _dir, id, _request) = waiting_world_with(None).await;
    enrol_uv_key(
        &state,
        json!({"kind": "hardwareKey", "did": did_for_seed(UV_SEED).0}),
    )
    .await;
    let owner = claims(&did_for_seed(OWNER_SEED).0, Role::Admin);
    let agent = claims(AGENT, Role::Application);
    let by_card = |uri| doc(uri, json!({"instrumentId": id}));
    ok(&handle_freeze(&state, &agent, by_card(uris::FREEZE)).await);
    consent_requests(&state);

    // The owner's request alone lifts nothing: it goes to their device.
    let asked = ok(&handle_unfreeze(&state, &owner, by_card(uris::UNFREEZE)).await);
    assert_eq!(asked["next"], "ownerVerification", "{asked:#}");
    assert_eq!(asked["instrument"]["status"], "frozen");
    let requests = consent_requests(&state);
    assert_eq!(requests.len(), 1, "one request, to the owner");
    let (recipient, request) = &requests[0];
    assert_eq!(recipient, &did_for_seed(OWNER_SEED).0);
    let effect = &request["payload"]["effects"][0];
    assert_eq!(effect["kind"], approval::EFFECT_UNFREEZE, "{request:#}");
    assert!(
        effect["summary"].as_str().unwrap().contains(AGENT),
        "{effect:#}"
    );
    // Asking again while it is pending rings nothing more.
    ok(&handle_unfreeze(&state, &owner, by_card(uris::UNFREEZE)).await);
    assert!(consent_requests(&state).is_empty());

    // An approval with no proof is refused, and the card stays frozen.
    let refused = decide(&state, OWNER_SEED, request, "approve").await;
    assert!(refused_as(&refused, "evidenceRequired"), "{refused:#}");
    let state_ref = &state;
    let owner_ref = &owner;
    let id = &id;
    let status = || async move {
        let get = doc(uris::INSTRUMENTS_GET, json!({"instrumentId": id}));
        ok(&handle_instruments_get(state_ref, owner_ref, get).await)["instrument"]["status"].clone()
    };
    assert_eq!(status().await, "frozen");

    // Proven on the device: lifted.
    let (challenge, digest) = (
        &request["payload"]["challenge"],
        &request["payload"]["payloadDigest"],
    );
    let proof = device_key_decision(&state, UV_SEED, challenge, digest).await;
    let decided = decide_with(&state, OWNER_SEED, request, "approve", proof).await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided:#}");
    assert_eq!(status().await, "active");
}

#[tokio::test]
async fn a_card_whose_rules_never_ask_for_proof_is_unfrozen_by_its_owners_request() {
    let (state, _dir, id, _request) = waiting_world().await;
    let owner = claims(&did_for_seed(OWNER_SEED).0, Role::Admin);
    let agent = claims(AGENT, Role::Application);
    let by_card = |uri| doc(uri, json!({"instrumentId": id}));
    ok(&handle_freeze(&state, &agent, by_card(uris::FREEZE)).await);
    consent_requests(&state);
    let lifted = ok(&handle_unfreeze(&state, &owner, by_card(uris::UNFREEZE)).await);
    assert!(lifted["next"].is_null(), "{lifted:#}");
    assert_eq!(lifted["instrument"]["status"], "active");
    assert!(consent_requests(&state).is_empty());
}

#[tokio::test]
async fn the_owner_is_told_once_when_their_card_is_frozen() {
    let (state, _dir, id, _request) = waiting_world().await;
    let agent = claims(AGENT, Role::Application);
    let freeze = || {
        doc(
            uris::FREEZE,
            json!({"instrumentId": id, "reason": "odd requests"}),
        )
    };
    crate::messaging::push::take_pushes(&state);
    ok(&handle_freeze(&state, &agent, freeze()).await);
    let notices: Vec<_> = crate::messaging::push::take_pushes(&state)
        .into_iter()
        .filter(|push| push.body["type"] == uris::INSTRUMENTS_FROZEN)
        .collect();
    assert_eq!(notices.len(), 1, "one notice, to the owner");
    assert_eq!(notices[0].recipient_did, did_for_seed(OWNER_SEED).0);
    let notice = &notices[0].body;
    assert_eq!(notice["payload"]["instrumentId"], id.as_str(), "{notice:#}");
    assert_eq!(notice["payload"]["freeze"]["by"], AGENT);
    assert_eq!(notice["payload"]["freeze"]["reason"], "odd requests");
    assert_eq!(notice["payload"]["credentialsRevoked"], 0);
    assert!(notice["proof"].is_object(), "signed by the VTA: {notice:#}");
    // No card number, and nothing about a payment.
    assert!(notice["payload"].get("reference").is_none());

    // A freeze sent again while one stands tells nobody.
    ok(&handle_freeze(&state, &agent, freeze()).await);
    assert!(
        crate::messaging::push::take_pushes(&state)
            .iter()
            .all(|push| push.body["type"] != uris::INSTRUMENTS_FROZEN)
    );
}

#[tokio::test]
async fn a_community_card_follows_the_contexts_administrators() {
    let (state, _dir) = world().await;
    // A mediator route, so a change is pushed to the other administrator.
    state.config.write().await.messaging = Some(vti_common::config::MessagingConfig {
        mediator_url: String::new(),
        mediator_did: "did:example:mediator".into(),
        mediator_host: None,
        setup_acl: false,
        drain_inbox_on_start: false,
    });
    // The fixture's own administrators would govern `home` too: an
    // unrestricted administrator administers every context.
    for entry in vti_common::acl::list_acl_entries(&state.acl_ks)
        .await
        .unwrap()
    {
        if entry.role == Role::Admin && entry.did != OWNER {
            vti_common::acl::delete_acl_entry(&state.acl_ks, &entry.did)
                .await
                .unwrap();
        }
    }
    let owner = claims(OWNER, Role::Admin);
    let mut enrol = enrol_payload();
    enrol["governance"] = json!({"kind": "administrators"});
    let card =
        ok(&handle_instruments_enrol(&state, &owner, doc(uris::INSTRUMENTS_ENROL, enrol)).await);
    let id = card["instrument"]["instrumentId"]
        .as_str()
        .unwrap()
        .to_owned();
    assert_eq!(card["instrument"]["governance"]["approvals"], 2, "{card:#}");

    // One administrator of `home`: they manage it alone.
    let set = || {
        doc(
            uris::POLICY_SET,
            json!({"instrumentId": id, "policy": limits()}),
        )
    };
    ok(&handle_policy_set(&state, &owner, set()).await);

    // A second administrator of `home` is granted; an agent's entry and an
    // administrator of another context change nothing.
    let second = did_for_seed(OTHER_OWNER_SEED).0;
    grant(
        &state,
        &second,
        Role::Admin,
        &[
            Capability::PaymentInstrumentRead,
            Capability::PaymentPolicyManage,
            Capability::PaymentInstrumentManage,
        ],
    )
    .await;
    let mut elsewhere = AclEntry::new("did:key:z6MkElsewhere", Role::Admin, "did:key:z6MkOperator");
    elsewhere.allowed_contexts = vec!["work".to_string()];
    store_acl_entry(&state.acl_ks, &elsewhere).await.unwrap();
    consent_requests(&state);

    // Now the one who enrolled it does not widen alone: the change is held
    // and put to the other administrator, and to nobody else.
    let request = set();
    let held = handle_policy_set(&state, &owner, request.clone()).await;
    assert_eq!(
        held.status,
        axum::http::StatusCode::ACCEPTED,
        "{}",
        body(&held)
    );
    assert_eq!(
        body(&held)["payload"]["continuation"],
        "resubmit",
        "{}",
        body(&held)
    );
    let asked = consent_requests(&state);
    assert_eq!(asked.len(), 1, "one request, to the other administrator");
    assert_eq!(asked[0].0, second);
    let effect = &asked[0].1["payload"]["effects"][0];
    assert_eq!(effect["kind"], approval::EFFECT_CHANGE, "{effect:#}");
    // Sent again before anyone approved: still held, and nobody asked twice.
    let again = handle_policy_set(&state, &owner, request.clone()).await;
    assert_eq!(again.status, axum::http::StatusCode::ACCEPTED);
    assert!(consent_requests(&state).is_empty());

    // The other administrator approves on their device; the same request,
    // sent again, is made. A different request is held afresh.
    let decided = decide(&state, OTHER_OWNER_SEED, &asked[0].1, "approve").await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided:#}");
    ok(&handle_policy_set(&state, &owner, request.clone()).await);
    // One approval, one change.
    let spent = handle_policy_set(&state, &owner, request).await;
    assert_eq!(spent.status, axum::http::StatusCode::ACCEPTED);

    // Either stops it alone.
    let pause = doc(uris::INSTRUMENTS_SUSPEND, json!({"instrumentId": id}));
    let paused =
        ok(&handle_instruments_suspend(&state, &claims(&second, Role::Admin), pause).await);
    assert_eq!(paused["instrument"]["status"], "suspended");
}

/// A community card on `home` with two administrators (`OWNER_SEED`, who
/// enrolled it, and `OTHER_OWNER_SEED`) and these approval rules.
async fn community_world(approval: Option<Value>) -> (AppState, tempfile::TempDir, String) {
    let (state, dir) = world().await;
    state.config.write().await.messaging = Some(vti_common::config::MessagingConfig {
        mediator_url: String::new(),
        mediator_did: "did:example:mediator".into(),
        mediator_host: None,
        setup_acl: false,
        drain_inbox_on_start: false,
    });
    for entry in vti_common::acl::list_acl_entries(&state.acl_ks)
        .await
        .unwrap()
    {
        if entry.role == Role::Admin {
            vti_common::acl::delete_acl_entry(&state.acl_ks, &entry.did)
                .await
                .unwrap();
        }
    }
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
    let mut enrol = enrol_payload();
    enrol["governance"] = json!({"kind": "administrators"});
    if let Some(approval) = approval {
        enrol["approval"] = approval;
    }
    let card = ok(&handle_instruments_enrol(
        &state,
        &claims(&did_for_seed(OWNER_SEED).0, Role::Admin),
        doc(uris::INSTRUMENTS_ENROL, enrol),
    )
    .await);
    let id = card["instrument"]["instrumentId"]
        .as_str()
        .unwrap()
        .to_owned();
    crate::messaging::push::take_pushes(&state);
    (state, dir, id)
}

#[tokio::test]
async fn a_community_cards_payment_and_freeze_go_to_every_administrator() {
    let (state, _dir, id) = community_world(Some(
        json!({"lines": [{"currency": "USD", "proof": "never"}]}),
    ))
    .await;
    let (first, second) = (did_for_seed(OWNER_SEED).0, did_for_seed(OTHER_OWNER_SEED).0);

    // A waiting payment is put to both, and either decides it.
    assert_eq!(
        pay(&state, &id).await["payment"]["state"],
        "awaitingApproval"
    );
    let asked = consent_requests(&state);
    let mut to: Vec<_> = asked.iter().map(|(did, _)| did.clone()).collect();
    to.sort();
    let mut both = vec![first.clone(), second.clone()];
    both.sort();
    assert_eq!(to, both, "every administrator is asked");
    // Asked again while it waits: nobody is rung again.
    pay(&state, &id).await;
    assert!(consent_requests(&state).is_empty());
    let theirs = &asked.iter().find(|(did, _)| did == &second).unwrap().1;
    let decided = decide(&state, OTHER_OWNER_SEED, theirs, "approve").await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided:#}");
    let paid = pay(&state, &id).await;
    assert_eq!(paid["payment"]["state"], "captured", "{paid:#}");

    // A freeze is told to both.
    let agent = claims(AGENT, Role::Application);
    let by_card = |uri| doc(uri, json!({"instrumentId": id}));
    ok(&handle_freeze(&state, &agent, by_card(uris::FREEZE)).await);
    let mut told: Vec<_> = crate::messaging::push::take_pushes(&state)
        .into_iter()
        .filter(|push| push.body["type"] == uris::INSTRUMENTS_FROZEN)
        .map(|push| push.recipient_did)
        .collect();
    told.sort();
    assert_eq!(told, both);
    // And both see who froze it: the record is not the enrolling one's alone.
    for admin in [&first, &second] {
        let get = doc(uris::INSTRUMENTS_GET, json!({"instrumentId": id}));
        let card = ok(&handle_instruments_get(&state, &claims(admin, Role::Admin), get).await);
        assert_eq!(card["instrument"]["freeze"]["by"], AGENT, "{card:#}");
    }

    // Lifting it takes both: the other is asked, then the same request lifts it.
    let admin = claims(&second, Role::Admin);
    let request = by_card(uris::UNFREEZE);
    let held = handle_unfreeze(&state, &admin, request.clone()).await;
    assert_eq!(
        held.status,
        axum::http::StatusCode::ACCEPTED,
        "{}",
        body(&held)
    );
    let asked = consent_requests(&state);
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].0, first);
    let decided = decide(&state, OWNER_SEED, &asked[0].1, "approve").await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided:#}");
    let lifted = ok(&handle_unfreeze(&state, &admin, request).await);
    assert_eq!(lifted["instrument"]["status"], "active", "{lifted:#}");
}

#[tokio::test]
async fn unfreezing_a_community_card_needs_its_quorum_and_the_asker_proven_present() {
    // No approval rules: lifting a freeze needs a proof.
    let (state, _dir, id) = community_world(None).await;
    enrol_uv_key(
        &state,
        json!({"kind": "hardwareKey", "did": did_for_seed(UV_SEED).0}),
    )
    .await;
    let (first, second) = (did_for_seed(OWNER_SEED).0, did_for_seed(OTHER_OWNER_SEED).0);
    let agent = claims(AGENT, Role::Application);
    let by_card = |uri| doc(uri, json!({"instrumentId": id}));
    ok(&handle_freeze(&state, &agent, by_card(uris::FREEZE)).await);
    crate::messaging::push::take_pushes(&state);

    // Held for the other administrator first.
    let admin = claims(&first, Role::Admin);
    let request = by_card(uris::UNFREEZE);
    let held = handle_unfreeze(&state, &admin, request.clone()).await;
    assert_eq!(
        held.status,
        axum::http::StatusCode::ACCEPTED,
        "{}",
        body(&held)
    );
    let asked = consent_requests(&state);
    assert_eq!(asked[0].0, second);
    decide(&state, OTHER_OWNER_SEED, &asked[0].1, "approve").await;

    // Approved by the other: now the asker must be proven present.
    let next = ok(&handle_unfreeze(&state, &admin, request).await);
    assert_eq!(next["next"], "ownerVerification", "{next:#}");
    assert_eq!(next["instrument"]["status"], "frozen");
    let asked = consent_requests(&state);
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].0, first, "put to the administrator who asked");
    let ask = &asked[0].1;
    let refused = decide(&state, OWNER_SEED, ask, "approve").await;
    assert!(refused_as(&refused, "evidenceRequired"), "{refused:#}");
    let proof = device_key_decision(
        &state,
        UV_SEED,
        &ask["payload"]["challenge"],
        &ask["payload"]["payloadDigest"],
    )
    .await;
    let decided = decide_with(&state, OWNER_SEED, ask, "approve", proof).await;
    assert_eq!(decided["payload"]["status"], "granted", "{decided:#}");
    let get = doc(uris::INSTRUMENTS_GET, json!({"instrumentId": id}));
    let card = ok(&handle_instruments_get(&state, &admin, get).await);
    assert_eq!(card["instrument"]["status"], "active", "{card:#}");
}

#[tokio::test]
async fn a_cards_governance_changes_under_the_governance_before_it() {
    let (state, _dir, id) = community_world(Some(
        json!({"lines": [{"currency": "USD", "proof": "never"}]}),
    ))
    .await;
    let (first, second) = (did_for_seed(OWNER_SEED).0, did_for_seed(OTHER_OWNER_SEED).0);
    let set = |governance: Value| {
        doc(
            uris::GOVERNANCE_SET,
            json!({"instrumentId": id, "governance": governance}),
        )
    };

    // Two administrators: making it one person's is held for the other.
    let admin = claims(&second, Role::Admin);
    let mine = set(json!({"kind": "owner"}));
    let held = handle_governance_set(&state, &admin, mine.clone()).await;
    assert_eq!(
        held.status,
        axum::http::StatusCode::ACCEPTED,
        "{}",
        body(&held)
    );
    let asked = consent_requests(&state);
    assert_eq!(asked.len(), 1);
    assert_eq!(asked[0].0, first);
    decide(&state, OWNER_SEED, &asked[0].1, "approve").await;
    let theirs = ok(&handle_governance_set(&state, &admin, mine).await);
    assert_eq!(theirs["instrument"]["owner"], second.as_str(), "{theirs:#}");
    assert!(
        theirs["instrument"].get("governance").is_none(),
        "{theirs:#}"
    );

    // Now theirs alone: the other administrator has no say.
    let other = claims(&first, Role::Admin);
    let refused = handle_policy_set(
        &state,
        &other,
        doc(
            uris::POLICY_SET,
            json!({"instrumentId": id, "policy": limits()}),
        ),
    )
    .await;
    assert!(!refused.status.is_success(), "{}", body(&refused));

    // And they make it a community card again, alone: it was theirs.
    let community = set(json!({"kind": "administrators", "approvals": 2}));
    let back = ok(&handle_governance_set(&state, &admin, community.clone()).await);
    assert_eq!(back["instrument"]["governance"]["approvals"], 2, "{back:#}");
    // The same again changes nothing, and needs nobody.
    ok(&handle_governance_set(&state, &admin, community).await);
    assert!(consent_requests(&state).is_empty());
}

#[tokio::test]
async fn an_owner_cannot_hand_a_card_to_administrators_they_are_not_among() {
    let (state, _dir, id, _request) = waiting_world().await;
    // The owner administers no context but `home`'s card is scoped there and
    // the owner is the fixture's admin of it; narrow them to another context.
    let owner = did_for_seed(OWNER_SEED).0;
    let mut entry = vti_common::acl::get_acl_entry(&state.acl_ks, &owner)
        .await
        .unwrap()
        .unwrap();
    entry.allowed_contexts = vec!["work".to_string()];
    store_acl_entry(&state.acl_ks, &entry).await.unwrap();
    let out = handle_governance_set(
        &state,
        &claims(&owner, Role::Admin),
        doc(
            uris::GOVERNANCE_SET,
            json!({"instrumentId": id, "governance": {"kind": "administrators"}}),
        ),
    )
    .await;
    assert!(!out.status.is_success(), "{}", body(&out));
    let get = doc(uris::INSTRUMENTS_GET, json!({"instrumentId": id}));
    let card = ok(&handle_instruments_get(&state, &claims(&owner, Role::Admin), get).await);
    assert!(card["instrument"].get("governance").is_none(), "{card:#}");
}

// A seller named by its DID, paid over the seller Trust Tasks
// (`vta_payments::trust_task_checkout`, carried by `seller_loop`).

const SELLER_DID: &str = "did:example:agent-pay-gateway";

fn seller_target(seller: &str) -> String {
    format!("{seller}?surface=forecasts&point=mpp:stripe:stripe")
}

/// What a seller answers to each signed request: its `#response`, threaded
/// to the request. `pay` answers `pay_answer`.
fn seller_reply(request: &Value, pay_answer: &Value) -> Result<Value, ()> {
    let kind = request["type"].as_str().unwrap();
    let task = kind
        .rsplit("/seller/")
        .next()
        .unwrap()
        .split('/')
        .next()
        .unwrap();
    let payload = match task {
        "describe" => json!({
            "surfaceId": "forecasts", "name": "Forecasts",
            "price": {"kind": "fixed", "amount": {"amount": 1250, "currency": "USD"}},
            "paymentPoints": [{"pointId": "mpp:stripe:stripe", "label": "Card",
                "credentialKinds": ["sharedPaymentToken"]}],
        }),
        "quote" => json!({
            "quoteId": format!("q-{}", request["payload"]["reference"].as_str().unwrap()),
            "amount": {"amount": 1250, "currency": "USD"},
            "payee": "profile_test_seller", "description": "one forecast",
            "expiresAt": "2099-01-01T00:00:00Z",
        }),
        "pay" => {
            if pay_answer.is_null() {
                return Err(());
            }
            pay_answer.clone()
        }
        "status" => json!({"status": "quoted"}),
        other => panic!("not a seller task: {other}"),
    };
    Ok(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": format!("{kind}#response"),
        "threadId": request["id"],
        "issuer": request["recipient"],
        "recipient": request["issuer"],
        "payload": payload,
    }))
}

/// A world whose agent may pay any verified seller, with the seller loop
/// running and every request to `seller` recorded.
async fn seller_world(
    seller: &'static str,
    pay_answer: Value,
) -> (
    AppState,
    tempfile::TempDir,
    String,
    std::sync::Arc<std::sync::Mutex<Vec<Value>>>,
) {
    let (state, dir) = world().await;
    let id = enrolled(&state).await;
    let mandate = json!({"instrumentId": id, "agent": AGENT, "terms": {
        "kind": "open", "notAfter": "2099-01-01T00:00:00Z",
        "policy": limits(), "sellers": {"kind": "anyVerified"},
    }});
    let owner = claims(OWNER, Role::Admin);
    ok(&handle_mandates_create(&state, &owner, doc(uris::MANDATES_CREATE, mandate)).await);
    let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = sent.clone();
    crate::operations::payments::test_seam::stand_in(seller, move |request| {
        seen.lock().unwrap().push(request.clone());
        seller_reply(request, &pay_answer)
    });
    tokio::spawn(crate::operations::payments::seller_loop(state.clone()));
    (state, dir, id, sent)
}

#[tokio::test]
async fn a_seller_named_by_its_did_is_paid_over_the_seller_trust_tasks() {
    let paid_answer = json!({"status": "paid", "receipt": {
        "id": "ch_1", "amount": {"amount": 1250, "currency": "USD"},
        "at": "2026-12-17T10:00:00Z",
    }});
    let (state, _dir, id, sent) = seller_world(SELLER_DID, paid_answer).await;
    let pay = json!({"reference": "order-tt-1", "instrumentId": id, "context": "home",
        "target": seller_target(SELLER_DID)});
    let agent = claims(AGENT, Role::Application);
    let paid = ok(&handle_pay(&state, &agent, doc(uris::PAY, pay)).await);
    // Verified by the DID that signs: paid under `anyVerified` without asking.
    assert_eq!(paid["next"], "paid", "{paid}");
    assert_eq!(paid["payment"]["amount"]["amount"], 1_250);

    let sent = sent.lock().unwrap().clone();
    let tasks: Vec<&str> = sent
        .iter()
        .map(|r| {
            r["type"]
                .as_str()
                .unwrap()
                .rsplit("/seller/")
                .next()
                .unwrap()
        })
        .collect();
    assert_eq!(tasks, ["describe/0.1", "quote/0.1", "pay/0.1"]);
    for request in &sent {
        assert_eq!(request["recipient"], SELLER_DID);
        assert_eq!(request["threadId"], request["id"], "its own thread");
        assert!(request["proof"].is_object(), "signed as the VTA: {request}");
    }
    // The token went to the seller and nowhere else.
    let token = sent[2]["payload"]["credential"]["token"].as_str().unwrap();
    assert!(!token.is_empty());
    assert!(!paid.to_string().contains(token));
}

#[tokio::test]
async fn a_lost_answer_to_pay_is_resolved_by_the_seller_and_the_rail_never_by_a_second_token() {
    const SILENT: &str = "did:example:silent-gateway";
    let (state, _dir, id, sent) = seller_world(SILENT, Value::Null).await;
    let pay = json!({"reference": "order-tt-2", "instrumentId": id, "context": "home",
        "target": seller_target(SILENT)});
    let agent = claims(AGENT, Role::Application);
    let first = ok(&handle_pay(&state, &agent, doc(uris::PAY, pay.clone())).await);
    // Not declined on the lost answer: the seller says it never saw a
    // payment, and only the rail's word that the token was never charged
    // ends it.
    assert_eq!(first["payment"]["state"], "failed", "{first}");
    assert_eq!(first["payment"]["reason"], "neverCharged", "{first}");
    let tasks = |sent: &[Value]| -> Vec<String> {
        sent.iter()
            .map(|r| {
                let kind = r["type"].as_str().unwrap();
                kind.rsplit("/seller/").next().unwrap().to_owned()
            })
            .collect()
    };
    assert_eq!(
        tasks(&sent.lock().unwrap()),
        ["describe/0.1", "quote/0.1", "pay/0.1", "status/0.1"]
    );
    // Asked again, the same payment answers; nothing more is sent.
    let again = ok(&handle_pay(&state, &agent, doc(uris::PAY, pay)).await);
    assert_eq!(again["payment"]["state"], "failed");
    assert_eq!(sent.lock().unwrap().len(), 4);
}
