//! The notifications slice through its own handlers: a notification or relay as an originator
//! and relayers sign it, delivered to a DID this VTA holds in a context, then listed, read and
//! dismissed by a client of that context. Every party is a `did:key`, so every proof verifies
//! with no network.

use super::*;
use crate::operations::persona::test_fixture as personas;
use crate::test_support::{admin_claims_for_context, did_for_seed, sign_received_as};
use trust_tasks_rs::TypeUri;
use vta_sdk::trust_tasks as uris;

const CTX: &str = "alice";
const OTHER: &str = "bob";
/// The originator — a community.
const COMMUNITY: u8 = 41;
/// A relayer — a member party of the community.
const PARTNER: u8 = 42;
/// A party nobody here has a relationship with.
const STRANGER: u8 = 43;

async fn state() -> (AppState, tempfile::TempDir, String) {
    let (state, dir) = crate::test_support::build_signing_test_app_state().await;
    for (id, name) in [(CTX, "Alice"), (OTHER, "Bob")] {
        crate::contexts::create_context(&state.contexts_ks, id, name)
            .await
            .expect("create context");
    }
    let persona = personas::did_key_persona(
        &state.keys_ks,
        &state.internal_ks,
        &state.contexts_ks,
        &state.acl_ks,
        &state.key_engine,
        &state.audit_sink,
        CTX,
        "alice-member",
    )
    .await;
    (state, dir, persona.did)
}

/// Give `seed`'s DID an ACL entry here: a relationship the policy counts (VTI-NTF-030).
async fn acl(state: &AppState, seed: u8) {
    let mut entry = crate::acl::AclEntry::new(&did_for_seed(seed).0, crate::acl::Role::Reader, "t");
    entry.allowed_contexts = vec![CTX.to_string()];
    crate::acl::store_acl_entry(&state.acl_ks, &entry)
        .await
        .unwrap();
}

fn now_secs() -> String {
    vta_sdk::tt_time::now_rfc3339_secs()
}

fn notification(id: &str, revision: u64, status: &str, relayable: bool) -> Value {
    let until = crate::clock::rfc3339_secs(crate::clock::now() + crate::clock::days(7));
    json!({
        "notificationId": id,
        "revision": revision,
        "kind": "election",
        "subject": {
            "heldBy": did_for_seed(COMMUNITY).0,
            "id": "board-2027",
            "openWith": "https://trusttasks.org/spec/vtc/elections/show/0.9",
        },
        "audience": did_for_seed(PARTNER).0,
        "status": status,
        "relayable": relayable,
        "validUntil": until,
    })
}

/// A signed document of `type_uri` from `seed`'s DID to `recipient`, with a `.000Z`-free
/// timestamp, as received.
fn signed(type_uri: &str, seed: u8, recipient: &str, payload: Value) -> Value {
    let now = now_secs();
    let mut doc = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuer": did_for_seed(seed).0,
        "recipient": recipient,
        "issuedAt": now,
        "payload": payload,
    });
    sign_received_as(seed, "assertionMethod", &now, &mut doc);
    doc
}

fn notify_doc(seed: u8, recipient: &str, n: Value) -> Value {
    signed(
        uris::TASK_NOTIFICATIONS_NOTIFY_0_1,
        seed,
        recipient,
        json!({ "notification": n }),
    )
}

fn relay_doc(seed: u8, recipient: &str, forwarded: Value) -> Value {
    signed(
        uris::TASK_NOTIFICATIONS_RELAY_0_1,
        seed,
        recipient,
        json!({ "forwarded": forwarded }),
    )
}

/// Deliver `received` as the spine would: parsed, with the received JSON recorded.
async fn deliver(state: &AppState, received: Value) -> TrustTaskOutcome {
    let doc: TrustTask<Value> = serde_json::from_value(received.clone()).unwrap();
    let auth = super::super::ceremony::ceremony_claims(doc.issuer.as_deref().unwrap());
    let relay = doc.type_uri.to_string() == uris::TASK_NOTIFICATIONS_RELAY_0_1;
    super::super::received::scope(std::sync::Arc::new(received), async move {
        if relay {
            handle_relay(state, &auth, doc).await
        } else {
            handle_notify(state, &auth, doc).await
        }
    })
    .await
}

fn task(uri: &str, payload: Value) -> TrustTask<Value> {
    let uri: TypeUri = uri.parse().unwrap();
    TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload)
}

fn body(out: &TrustTaskOutcome) -> Value {
    serde_json::from_slice(&out.body).expect("JSON")
}

fn ok(out: &TrustTaskOutcome) -> Value {
    let b = body(out);
    assert!(out.status.is_success(), "expected success, got {b:#}");
    b["payload"].clone()
}

fn code(out: &TrustTaskOutcome) -> String {
    body(out)["payload"]["code"]
        .as_str()
        .unwrap_or_default()
        .to_string()
}

async fn list(state: &AppState, ctx: &str, extra: Value) -> TrustTaskOutcome {
    let mut p = json!({ "contextId": ctx });
    for (k, v) in extra.as_object().unwrap() {
        p[k] = v.clone();
    }
    handle_list(
        state,
        &admin_claims_for_context(ctx),
        task(uris::TASK_VTA_NOTIFICATIONS_LIST_0_1, p),
    )
    .await
}

/// VTI-NTF-050: a notification from a party the principal has a relationship with is held in
/// the context of the DID it was addressed to, listed there, and read back with the document
/// exactly as received.
#[tokio::test]
async fn vti_ntf_050_a_notification_is_held_in_its_context_and_read_back_as_received() {
    let (state, _dir, member) = state().await;
    acl(&state, COMMUNITY).await;
    let sent = notify_doc(
        COMMUNITY,
        &member,
        notification("ntf-1", 1, "available", true),
    );
    let receipt = ok(&deliver(&state, sent.clone()).await);
    assert_eq!(receipt, json!({ "notificationId": "ntf-1", "revision": 1 }));

    let page = ok(&list(&state, CTX, json!({ "kind": "election" })).await);
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["originator"], json!(did_for_seed(COMMUNITY).0));
    assert_eq!(items[0]["relayedBy"], json!([]));
    assert_eq!(items[0]["addressee"], json!(member));
    let record_id = items[0]["recordId"].as_str().unwrap().to_string();

    let shown = ok(&handle_show(
        &state,
        &admin_claims_for_context(CTX),
        task(
            uris::TASK_VTA_NOTIFICATIONS_SHOW_0_1,
            json!({ "contextId": CTX, "recordId": record_id }),
        ),
    )
    .await);
    assert_eq!(shown["document"], sent, "the document exactly as received");
}

/// VTI-NTF-023 / VTI-NTF-030: a stranger's verified notification is declined, and answered with
/// exactly the receipt a held one gets.
#[tokio::test]
async fn vti_ntf_023_the_receipt_is_the_same_whether_held_or_declined() {
    let (state, _dir, member) = state().await;
    acl(&state, COMMUNITY).await;
    let held = ok(&deliver(
        &state,
        notify_doc(
            COMMUNITY,
            &member,
            notification("same", 1, "available", true),
        ),
    )
    .await);
    let declined = ok(&deliver(
        &state,
        notify_doc(
            STRANGER,
            &member,
            notification("same", 1, "available", true),
        ),
    )
    .await);
    assert_eq!(held, declined);
    let page = ok(&list(&state, CTX, json!({})).await);
    assert_eq!(
        page["items"].as_array().unwrap().len(),
        1,
        "only the held one"
    );
}

/// VTI-NTF-022 / VTI-NTF-024: one record per originator and notificationId; a higher revision
/// replaces it (a withdrawal leaves it lapsed), an equal or lower one changes nothing.
#[tokio::test]
async fn vti_ntf_022_a_higher_revision_replaces_and_a_lower_changes_nothing() {
    let (state, _dir, member) = state().await;
    acl(&state, COMMUNITY).await;
    ok(&deliver(
        &state,
        notify_doc(COMMUNITY, &member, notification("n", 1, "available", true)),
    )
    .await);
    ok(&deliver(
        &state,
        notify_doc(COMMUNITY, &member, notification("n", 2, "withdrawn", true)),
    )
    .await);
    ok(&deliver(
        &state,
        notify_doc(COMMUNITY, &member, notification("n", 1, "available", true)),
    )
    .await);

    assert!(
        ok(&list(&state, CTX, json!({})).await)["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let lapsed = ok(&list(&state, CTX, json!({ "includeLapsed": true })).await);
    let items = lapsed["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["notification"]["revision"], 2);
    assert_eq!(items[0]["notification"]["status"], "withdrawn");
}

/// VTI-NTF-031 / VTI-NTF-042: a relay is held on the relayer's standing, never the
/// originator's, and every layer is checked — a forwarded document not addressed to its
/// relayer, or a notification that may not be relayed, is `chainInvalid`.
#[tokio::test]
async fn vti_ntf_042_a_relay_is_verified_layer_by_layer_and_held_on_the_relayers_standing() {
    let (state, _dir, member) = state().await;
    // Only the partner has standing; the originating community has none here.
    acl(&state, PARTNER).await;
    let partner = did_for_seed(PARTNER).0;
    let inner = notify_doc(COMMUNITY, &partner, notification("r", 1, "available", true));
    ok(&deliver(&state, relay_doc(PARTNER, &member, inner.clone())).await);
    let page = ok(&list(&state, CTX, json!({})).await);
    assert_eq!(page["items"][0]["relayedBy"], json!([partner]));
    assert_eq!(
        page["items"][0]["originator"],
        json!(did_for_seed(COMMUNITY).0)
    );

    // Forwarded by a party it was not addressed to.
    let out = deliver(&state, relay_doc(STRANGER, &member, inner)).await;
    assert_eq!(code(&out), "notifications/relay:chainInvalid");

    // A notification its originator said may not be relayed.
    let fixed = notify_doc(
        COMMUNITY,
        &partner,
        notification("x", 1, "available", false),
    );
    let out = deliver(&state, relay_doc(PARTNER, &member, fixed)).await;
    assert_eq!(code(&out), "notifications/relay:chainInvalid");

    // A forwarded layer whose proof no longer holds.
    let mut tampered = notify_doc(COMMUNITY, &partner, notification("t", 1, "available", true));
    tampered["payload"]["notification"]["subject"]["id"] = json!("another");
    let out = deliver(&state, relay_doc(PARTNER, &member, tampered)).await;
    assert_eq!(code(&out), "notifications/relay:chainInvalid");
}

/// VTI-NTF-042: more than four relays in all is refused.
#[tokio::test]
async fn vti_ntf_042_more_than_four_relays_is_refused() {
    let (state, _dir, member) = state().await;
    acl(&state, 50).await;
    // community → 46 → 47 → 48 → 49 → 50 → member: five relays.
    let mut layer = notify_doc(
        COMMUNITY,
        &did_for_seed(46).0,
        notification("d", 1, "available", true),
    );
    for (from, to) in [(46u8, 47u8), (47, 48), (48, 49), (49, 50)] {
        layer = relay_doc(from, &did_for_seed(to).0, layer);
    }
    let out = deliver(&state, relay_doc(50, &member, layer)).await;
    assert_eq!(code(&out), "notifications/relay:chainInvalid");
}

/// VTI-NTF-032: a notification whose period has ended is discarded, never held.
#[tokio::test]
async fn vti_ntf_032_a_lapsed_notification_is_not_held() {
    let (state, _dir, member) = state().await;
    acl(&state, COMMUNITY).await;
    let mut n = notification("old", 1, "available", true);
    n["validUntil"] = json!("2020-01-01T00:00:00Z");
    ok(&deliver(&state, notify_doc(COMMUNITY, &member, n)).await);
    let page = ok(&list(&state, CTX, json!({ "includeLapsed": true })).await);
    assert!(page["items"].as_array().unwrap().is_empty());
}

/// VTI-NTF-051: a party without standing in the context learns nothing of it, and a record of
/// one context is unknown in another.
#[tokio::test]
async fn vti_ntf_051_another_context_learns_nothing() {
    let (state, _dir, member) = state().await;
    acl(&state, COMMUNITY).await;
    ok(&deliver(
        &state,
        notify_doc(COMMUNITY, &member, notification("c", 1, "available", true)),
    )
    .await);
    let record_id = ok(&list(&state, CTX, json!({})).await)["items"][0]["recordId"]
        .as_str()
        .unwrap()
        .to_string();

    let out = handle_list(
        &state,
        &admin_claims_for_context(OTHER),
        task(
            uris::TASK_VTA_NOTIFICATIONS_LIST_0_1,
            json!({ "contextId": CTX }),
        ),
    )
    .await;
    assert_eq!(code(&out), "permissionDenied");
    let out = handle_show(
        &state,
        &admin_claims_for_context(OTHER),
        task(
            uris::TASK_VTA_NOTIFICATIONS_SHOW_0_1,
            json!({ "contextId": OTHER, "recordId": record_id }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/notifications/show:notificationUnknown");
}

/// VTI-NTF-052: dismissal takes a notification out of the default list, says whether it
/// changed anything, and leaves it readable and listable when asked for.
#[tokio::test]
async fn vti_ntf_052_dismissal_hides_without_discarding() {
    let (state, _dir, member) = state().await;
    acl(&state, COMMUNITY).await;
    ok(&deliver(
        &state,
        notify_doc(COMMUNITY, &member, notification("z", 1, "available", true)),
    )
    .await);
    let record_id = ok(&list(&state, CTX, json!({})).await)["items"][0]["recordId"]
        .as_str()
        .unwrap()
        .to_string();
    let claims = admin_claims_for_context(CTX);
    let dismiss = || {
        handle_dismiss(
            &state,
            &claims,
            task(
                uris::TASK_VTA_NOTIFICATIONS_DISMISS_0_1,
                json!({ "contextId": CTX, "recordId": record_id }),
            ),
        )
    };
    assert_eq!(ok(&dismiss().await)["changed"], true);
    assert_eq!(ok(&dismiss().await)["changed"], false);
    assert!(
        ok(&list(&state, CTX, json!({})).await)["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let all = ok(&list(&state, CTX, json!({ "includeDismissed": true })).await);
    assert_eq!(all["items"][0]["state"], "dismissed");
    assert!(all["items"][0]["dismissedAt"].is_string());
}

/// `vta/notifications/dismiss:notificationUnknown`: a record this VTA holds nowhere, or in
/// another context, is the declared refusal.
#[tokio::test]
async fn vti_ntf_052_dismissing_an_unknown_record_is_notification_unknown() {
    let (state, _dir, _member) = state().await;
    let out = handle_dismiss(
        &state,
        &admin_claims_for_context(CTX),
        task(
            uris::TASK_VTA_NOTIFICATIONS_DISMISS_0_1,
            json!({ "contextId": CTX, "recordId": "hn-0000000000000000" }),
        ),
    )
    .await;
    assert_eq!(code(&out), "vta/notifications/dismiss:notificationUnknown");
}

/// VTI-NTF-041: four relays in all is the bound, and a delivery that reaches it is held — a
/// relayer that received the notification through three relays may relay it once more.
#[tokio::test]
async fn vti_ntf_041_a_fourth_relay_is_accepted() {
    let (state, _dir, member) = state().await;
    acl(&state, 49).await;
    // community → 46 → 47 → 48 → 49 → member: four relays.
    let mut layer = notify_doc(
        COMMUNITY,
        &did_for_seed(46).0,
        notification("four", 1, "available", true),
    );
    for (from, to) in [(46u8, 47u8), (47, 48), (48, 49)] {
        layer = relay_doc(from, &did_for_seed(to).0, layer);
    }
    ok(&deliver(&state, relay_doc(49, &member, layer)).await);
    let page = ok(&list(&state, CTX, json!({})).await);
    assert_eq!(page["items"][0]["relayedBy"].as_array().unwrap().len(), 4);
}

// ─── vta/notifications/deposit/0.1 (VTI-NTF-054 – 056) ─────────────────────────

/// Deposit `document` as a client holding `claims` in `context`.
async fn deposit(
    state: &AppState,
    claims: &AuthClaims,
    context: &str,
    document: Value,
) -> TrustTaskOutcome {
    handle_deposit(
        state,
        claims,
        task(
            uris::TASK_VTA_NOTIFICATIONS_DEPOSIT_0_1,
            json!({ "contextId": context, "document": document }),
        ),
    )
    .await
}

/// VTI-NTF-055: a document a client deposits for a persona DID is held exactly as a direct
/// delivery would be — in the DID's context, with the document whole as the client received
/// it — and answered with the same receipt.
#[tokio::test]
async fn vti_ntf_055_a_deposited_notification_is_held_as_if_delivered_directly() {
    let (state, _dir, member) = state().await;
    acl(&state, COMMUNITY).await;
    let sent = notify_doc(
        COMMUNITY,
        &member,
        notification("dep-1", 1, "available", true),
    );
    let receipt = ok(&deposit(&state, &admin_claims_for_context(CTX), CTX, sent.clone()).await);
    assert_eq!(receipt, json!({ "notificationId": "dep-1", "revision": 1 }));

    let page = ok(&list(&state, CTX, json!({})).await);
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["originator"], json!(did_for_seed(COMMUNITY).0));
    let record_id = items[0]["recordId"].as_str().unwrap().to_string();
    let shown = ok(&handle_show(
        &state,
        &admin_claims_for_context(CTX),
        task(
            uris::TASK_VTA_NOTIFICATIONS_SHOW_0_1,
            json!({ "contextId": CTX, "recordId": record_id }),
        ),
    )
    .await);
    assert_eq!(shown["document"], sent, "the document exactly as deposited");

    // A repeat of the same document: the same receipt, still one record (retry class 2).
    let again = ok(&deposit(&state, &admin_claims_for_context(CTX), CTX, sent).await);
    assert_eq!(again, receipt);
    assert_eq!(
        ok(&list(&state, CTX, json!({})).await)["items"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
}

/// A sender that lost the answer sends the same revision again, in a new document and perhaps
/// another way. It stays one record, as first received, and once dismissed stays dismissed.
#[tokio::test]
async fn vti_ntf_022_the_same_revision_sent_again_is_not_a_second_notification() {
    let (state, _dir, member) = state().await;
    acl(&state, COMMUNITY).await;
    let again = || notify_doc(COMMUNITY, &member, notification("n", 1, "available", true));
    let auth = admin_claims_for_context(CTX);
    ok(&deliver(&state, again()).await);
    let first = ok(&list(&state, CTX, json!({})).await)["items"].clone();
    assert_eq!(first.as_array().unwrap().len(), 1);
    ok(&deliver(&state, again()).await);
    ok(&deposit(&state, &auth, CTX, again()).await);
    assert_eq!(ok(&list(&state, CTX, json!({})).await)["items"], first);

    ok(&handle_dismiss(
        &state,
        &auth,
        task(
            uris::TASK_VTA_NOTIFICATIONS_DISMISS_0_1,
            json!({ "contextId": CTX, "recordId": first[0]["recordId"] }),
        ),
    )
    .await);
    ok(&deliver(&state, again()).await);
    ok(&deposit(&state, &auth, CTX, again()).await);
    assert_eq!(ok(&list(&state, CTX, json!({})).await)["items"], json!([]));
}

/// VTI-NTF-055: the acceptance policy counts the party that delivered the document, never the
/// depositing client — a client with standing cannot make the VTA hold a stranger's
/// notification — and the receipt does not say it was declined (VTI-NTF-023). A relay is
/// counted on its last relayer, as a direct one is.
#[tokio::test]
async fn vti_ntf_055_the_depositing_client_is_never_the_relationship_counted() {
    let (state, _dir, member) = state().await;
    let from_stranger = notify_doc(
        STRANGER,
        &member,
        notification("dep-s", 1, "available", true),
    );
    let receipt = ok(&deposit(&state, &admin_claims_for_context(CTX), CTX, from_stranger).await);
    assert_eq!(receipt, json!({ "notificationId": "dep-s", "revision": 1 }));
    assert!(
        ok(&list(&state, CTX, json!({ "includeLapsed": true })).await)["items"]
            .as_array()
            .unwrap()
            .is_empty(),
        "declined: the stranger has no relationship with the principal"
    );

    acl(&state, PARTNER).await;
    let partner = did_for_seed(PARTNER).0;
    let inner = notify_doc(
        COMMUNITY,
        &partner,
        notification("dep-r", 1, "available", true),
    );
    ok(&deposit(
        &state,
        &admin_claims_for_context(CTX),
        CTX,
        relay_doc(PARTNER, &member, inner),
    )
    .await);
    let page = ok(&list(&state, CTX, json!({})).await);
    assert_eq!(page["items"][0]["relayedBy"], json!([partner]));
}

/// VTI-NTF-056 (consumer item 1): a client without standing in the named context is refused
/// before the document is read.
#[tokio::test]
async fn vti_ntf_056_a_deposit_needs_standing_in_the_context() {
    let (state, _dir, member) = state().await;
    acl(&state, COMMUNITY).await;
    let sent = notify_doc(
        COMMUNITY,
        &member,
        notification("dep-p", 1, "available", true),
    );
    let out = deposit(&state, &admin_claims_for_context(OTHER), CTX, sent).await;
    assert_eq!(code(&out), "permissionDenied");
}

/// `vta/notifications/deposit:notAddressedHere` (VTI-NTF-056): a document addressed to a DID
/// this VTA holds no keys of, or to one it holds in another context, holds nothing.
#[tokio::test]
async fn vti_ntf_056_a_document_not_addressed_to_a_did_held_in_the_context_is_refused() {
    let (state, _dir, member) = state().await;
    acl(&state, COMMUNITY).await;
    let elsewhere = notify_doc(
        COMMUNITY,
        &did_for_seed(STRANGER).0,
        notification("dep-a", 1, "available", true),
    );
    let out = deposit(&state, &admin_claims_for_context(CTX), CTX, elsewhere).await;
    assert_eq!(code(&out), "vta/notifications/deposit:notAddressedHere");

    // Addressed to the persona, which is held in CTX — not in OTHER.
    let sent = notify_doc(
        COMMUNITY,
        &member,
        notification("dep-b", 1, "available", true),
    );
    let out = deposit(&state, &admin_claims_for_context(OTHER), OTHER, sent).await;
    assert_eq!(code(&out), "vta/notifications/deposit:notAddressedHere");
}

/// `vta/notifications/deposit:documentInvalid` (consumer item 3): a document that would not
/// have been accepted had it been delivered directly — a broken proof, a type that is not a
/// notification, one past its acceptance window at the hand-over, a relay with a misaddressed
/// layer — holds nothing.
#[tokio::test]
async fn vti_ntf_055_a_document_a_direct_delivery_would_refuse_is_document_invalid() {
    let (state, _dir, member) = state().await;
    acl(&state, COMMUNITY).await;
    acl(&state, PARTNER).await;
    let claims = admin_claims_for_context(CTX);

    let mut tampered = notify_doc(
        COMMUNITY,
        &member,
        notification("i-1", 1, "available", true),
    );
    tampered["payload"]["notification"]["subject"]["id"] = json!("another");
    let out = deposit(&state, &claims, CTX, tampered).await;
    assert_eq!(code(&out), "vta/notifications/deposit:documentInvalid");

    let not_a_notification = signed(
        uris::TASK_VTA_NOTIFICATIONS_LIST_0_1,
        COMMUNITY,
        &member,
        json!({ "contextId": CTX }),
    );
    let out = deposit(&state, &claims, CTX, not_a_notification).await;
    assert_eq!(code(&out), "vta/notifications/deposit:documentInvalid");

    // Signed two hours ago: outside the acceptance window at the time of the deposit.
    let stale_at =
        crate::clock::rfc3339_secs(crate::clock::now() - std::time::Duration::from_hours(2));
    let mut stale = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": uris::TASK_NOTIFICATIONS_NOTIFY_0_1,
        "issuer": did_for_seed(COMMUNITY).0,
        "recipient": member,
        "issuedAt": stale_at,
        "payload": { "notification": notification("i-3", 1, "available", true) },
    });
    sign_received_as(COMMUNITY, "authentication", &stale_at, &mut stale);
    let out = deposit(&state, &claims, CTX, stale).await;
    assert_eq!(code(&out), "vta/notifications/deposit:documentInvalid");

    let inner = notify_doc(
        COMMUNITY,
        &did_for_seed(STRANGER).0,
        notification("i-4", 1, "available", true),
    );
    let out = deposit(&state, &claims, CTX, relay_doc(PARTNER, &member, inner)).await;
    assert_eq!(code(&out), "vta/notifications/deposit:documentInvalid");

    assert!(
        ok(&list(&state, CTX, json!({ "includeLapsed": true })).await)["items"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

/// A notification handed over is kept only for a caller whose access is as it was once its
/// composer is looked up.
#[tokio::test]
async fn a_deposited_notification_is_kept_only_for_a_caller_who_still_stands() {
    use crate::auth::standing::{ClaimsSource, with_dispatch};
    use vti_common::acl::{AclEntry, delete_acl_entry, store_acl_entry};
    for ends in [false, true] {
        let (state, _dir, member) = state().await;
        acl(&state, COMMUNITY).await;
        let caller = did_for_seed(78).0;
        let entry =
            AclEntry::new(&caller, crate::acl::Role::Admin, "test").with_contexts(vec![CTX.into()]);
        store_acl_entry(&state.acl_ks, &entry).await.unwrap();
        let auth =
            crate::messaging::auth::auth_from_did(&caller, &state.acl_ks, &state.sessions_ks)
                .await
                .unwrap();
        let sent = notify_doc(
            COMMUNITY,
            &member,
            notification("dep-1", 1, "available", true),
        );
        let ask = async {
            if ends {
                delete_acl_entry(&state.acl_ks, &caller).await.unwrap();
            }
            deposit(&state, &auth, CTX, sent).await
        };
        let out = with_dispatch(&state, ClaimsSource::Sender, &auth, Vec::new(), ask).await;
        assert_eq!(code(&out) == "permissionDenied", ends, "{}", body(&out));
        let held = state
            .notifications_ks
            .prefix_iter_raw(format!("held:{CTX}\0"))
            .await
            .unwrap();
        assert_eq!(held.is_empty(), ends);
    }
}

/// VTI-NTF-030: a credential that only arrived is not a relationship of the principal. A
/// party with no entry here has no more standing after it sent one than before.
async fn standing_after_sending(types: &[&str], subject: &str) {
    let (state, _dir, member) = state().await;
    let stranger = did_for_seed(STRANGER).0;
    let receipts = crate::messaging::receipt_policy::VtaReceiptPolicy::new(state.clone());
    ok(&deliver(
        &state,
        notify_doc(STRANGER, &member, notification("a", 1, "available", true)),
    )
    .await);
    let held = ok(&list(&state, CTX, json!({})).await);
    assert!(held["items"].as_array().unwrap().is_empty(), "before");
    use affinidi_messaging_delivery::ReceiptPolicy as _;
    assert!(!receipts.has_standing(&stranger).await, "before");

    let now = now_secs();
    let mut credential = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": types,
        "issuer": stranger,
        "validFrom": now,
        "credentialSubject": { "id": if subject == "member" { member.as_str() } else { subject } },
    });
    sign_received_as(STRANGER, "assertionMethod", &now, &mut credential);
    let vta = state.config.read().await.vta_did.clone().unwrap();
    let issue = signed(
        "https://trusttasks.org/spec/credential-exchange/issue/0.1",
        STRANGER,
        &vta,
        json!({ "credential_response": { "credential": credential } }),
    );
    // The front door every transport ends at.
    let out = super::super::accept_from_proven_sender(
        &state,
        &stranger,
        &serde_json::to_vec(&issue).unwrap(),
        super::super::transport::TransportConfidentiality::EndToEnd,
    )
    .await;
    ok(&out);

    ok(&deliver(
        &state,
        notify_doc(STRANGER, &member, notification("b", 1, "available", true)),
    )
    .await);
    let held = ok(&list(&state, CTX, json!({})).await);
    let kept = held["items"].as_array().unwrap().len();
    let receipt = receipts.has_standing(&stranger).await;
    assert_eq!(
        (kept, receipt),
        (0, false),
        "(notifications kept, receipt given) after"
    );
}

#[tokio::test]
async fn vti_ntf_030_an_unasked_membership_credential_gives_no_standing() {
    standing_after_sending(&["VerifiableCredential", "MembershipCredential"], "member").await;
}

#[tokio::test]
async fn vti_ntf_030_an_unasked_membership_credential_of_another_gives_no_standing() {
    standing_after_sending(
        &["VerifiableCredential", "MembershipCredential"],
        "did:example:nobody",
    )
    .await;
}

#[tokio::test]
async fn vti_ntf_030_an_unasked_relationship_credential_gives_no_standing() {
    standing_after_sending(
        &["VerifiableCredential", "RelationshipCredential"],
        "member",
    )
    .await;
}

/// A credential from `seed`'s DID, of `types`, about `subject`.
fn credential_from(seed: u8, types: &[&str], subject: &str) -> Value {
    let now = now_secs();
    let mut credential = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": types,
        "issuer": did_for_seed(seed).0,
        "validFrom": now,
        "credentialSubject": { "id": subject },
    });
    sign_received_as(seed, "assertionMethod", &now, &mut credential);
    credential
}

const MEMBERSHIP: &[&str] = &["VerifiableCredential", "MembershipCredential"];

/// `seed`'s DID sends this VTA `credential`, over the front door.
async fn send_credential(state: &AppState, seed: u8, credential: &Value) -> TrustTaskOutcome {
    let vta = state.config.read().await.vta_did.clone().unwrap();
    let issue = signed(
        "https://trusttasks.org/spec/credential-exchange/issue/0.1",
        seed,
        &vta,
        json!({ "credential_response": { "credential": credential } }),
    );
    super::super::accept_from_proven_sender(
        state,
        &did_for_seed(seed).0,
        &serde_json::to_vec(&issue).unwrap(),
        super::super::transport::TransportConfidentiality::EndToEnd,
    )
    .await
}

/// How many notifications from `seed`'s DID to `member` are kept.
async fn kept_from(state: &AppState, seed: u8, member: &str) -> usize {
    let id = uuid::Uuid::new_v4().to_string();
    ok(&deliver(
        state,
        notify_doc(seed, member, notification(&id, 1, "available", true)),
    )
    .await);
    let held = ok(&list(state, CTX, json!({})).await);
    held["items"].as_array().unwrap().len()
}

/// VTI-NTF-030: a credential that a client deposits is a relationship of the principal.
#[tokio::test]
async fn vti_ntf_030_a_deposited_credential_gives_standing() {
    for types in [
        MEMBERSHIP,
        &["VerifiableCredential", "RelationshipCredential"],
    ] {
        let (state, _dir, member) = state().await;
        let credential = credential_from(COMMUNITY, types, &member);
        ok(&send_credential(&state, COMMUNITY, &credential).await);
        assert_eq!(kept_from(&state, COMMUNITY, &member).await, 0, "{types:?}");
        ok(&super::super::cred_vault::handle_receive(
            &state,
            &admin_claims_for_context(CTX),
            task(
                "https://trusttasks.org/spec/vault/credentials/receive/0.1",
                json!({ "credential": credential }),
            ),
        )
        .await);
        assert_eq!(kept_from(&state, COMMUNITY, &member).await, 1, "{types:?}");
    }
}

/// A second DID of the principal, and its key.
async fn applicant(state: &AppState) -> (String, String) {
    let persona = personas::did_key_persona(
        &state.keys_ks,
        &state.internal_ks,
        &state.contexts_ks,
        &state.acl_ks,
        &state.key_engine,
        &state.audit_sink,
        CTX,
        "applicant",
    )
    .await;
    (persona.did, persona.key_id)
}

fn join_request(applicant: &str) -> Value {
    json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": "https://trusttasks.org/spec/vtc/join-requests/submit/0.3",
        "issuer": applicant,
        "recipient": did_for_seed(COMMUNITY).0,
        "issuedAt": now_secs(),
        "payload": {},
    })
}

/// VTI-NTF-030: the membership credential of a community that `applicant` asked to join
/// counts, and one that the community sends about another DID does not. Nor does another
/// party's.
async fn only_what_was_asked_for_counts(state: &AppState, applicant: &str, member: &str) {
    for (seed, subject) in [(COMMUNITY, member), (STRANGER, applicant)] {
        ok(&send_credential(state, seed, &credential_from(seed, MEMBERSHIP, subject)).await);
        assert_eq!(kept_from(state, seed, member).await, 0, "{seed}");
    }
    let own = credential_from(COMMUNITY, MEMBERSHIP, applicant);
    ok(&send_credential(state, COMMUNITY, &own).await);
    assert_eq!(kept_from(state, COMMUNITY, member).await, 1);
}

#[tokio::test]
async fn vti_ntf_030_a_join_request_signed_with_a_key_gives_the_community_standing() {
    let (state, _dir, member) = state().await;
    let (applicant, key_id) = applicant(&state).await;
    let client = admin_claims_for_context(CTX);
    crate::test_support::give_key_to(&state, &key_id, &client.did).await;
    ok(&super::super::keys::handle_sign_document(
        &state,
        &client,
        task(
            uris::TASK_KEYS_SIGN_DOCUMENT_0_6,
            json!({
                "keyId": key_id,
                "keyOwner": client.did,
                "document": join_request(&applicant),
                "proofPurpose": "authentication",
            }),
        ),
    )
    .await);
    only_what_was_asked_for_counts(&state, &applicant, &member).await;
}

#[tokio::test]
async fn vti_ntf_030_a_join_request_signed_from_the_vault_gives_the_community_standing() {
    let (state, _dir, member) = state().await;
    let applicant = crate::test_support::seed_holder_key(&state, "m/26'/2'/0'/0'", Some(CTX)).await;
    let key_id = format!("{applicant}#{}", applicant.trim_start_matches("did:key:"));
    let entry: vti_common::vault::StoredVaultEntry = serde_json::from_value(json!({
        "entry": {
            "id": "applicant",
            "contextId": CTX,
            "targets": [{ "kind": "web-origin", "origin": "https://community.example" }],
            "label": "Applicant",
            "secretKind": "did-self-issued",
            "createdAt": "2026-01-01T00:00:00Z",
            "updatedAt": "2026-01-01T00:00:00Z",
            "version": 1,
            "principalDid": applicant,
        },
        "secret": { "kind": "did-self-issued", "did": applicant, "signingKeyId": key_id },
    }))
    .expect("a vault entry");
    vti_common::vault::put_stored_vault_entry(&state.vault_ks, &entry)
        .await
        .unwrap();
    ok(&super::super::vault::handle_sign_trust_task(
        &state,
        &admin_claims_for_context(CTX),
        task(
            "https://trusttasks.org/spec/vault/sign-trust-task/0.2",
            json!({ "entryId": "applicant", "unsignedEnvelope": join_request(&applicant) }),
        ),
    )
    .await);
    only_what_was_asked_for_counts(&state, &applicant, &member).await;
}

/// What arrives is bounded for each sender and in all; what a client deposits is neither
/// counted nor displaced.
#[tokio::test]
async fn arrived_credentials_are_bounded_and_deposited_ones_are_not() {
    use crate::operations::accepted_credentials::{MAX_ARRIVED, MAX_ARRIVED_PER_SENDER};
    use crate::vault::storage;
    let (state, _dir, member) = state().await;
    let stranger = did_for_seed(STRANGER).0;
    let credential = credential_from(STRANGER, MEMBERSHIP, &member);
    ok(&send_credential(&state, STRANGER, &credential).await);
    let one = storage::find_by_index(
        &state.vault_ks,
        crate::vault::model::IndexField::IssuerDid,
        &stranger,
    )
    .await
    .unwrap()
    .remove(0);
    let copies = async |sender: String, accepted: bool, n: usize| {
        for _ in 0..n {
            let mut c = one.clone();
            c.id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
            c.source = Some(sender.clone());
            c.accepted = accepted;
            storage::put(&state.vault_ks, &c).await.unwrap();
        }
    };
    // Deposited ones use up nothing.
    copies(stranger.clone(), true, MAX_ARRIVED_PER_SENDER).await;
    copies(stranger.clone(), false, MAX_ARRIVED_PER_SENDER - 2).await;
    ok(&send_credential(&state, STRANGER, &credential).await);
    let full = (MAX_ARRIVED_PER_SENDER, MAX_ARRIVED_PER_SENDER);
    let count = async || {
        storage::count_arrived(&state.vault_ks, &stranger)
            .await
            .unwrap()
    };
    assert_eq!(count().await, full);
    let refused = send_credential(&state, STRANGER, &credential).await;
    assert_eq!(code(&refused), "unavailable", "{:#}", body(&refused));
    assert_eq!(count().await, full, "nothing is stored or displaced");

    // Another sender has room, until as many wait in all.
    let other = credential_from(PARTNER, MEMBERSHIP, &member);
    ok(&send_credential(&state, PARTNER, &other).await);
    copies("did:example:many".into(), false, MAX_ARRIVED - full.0 - 1).await;
    let refused = send_credential(&state, PARTNER, &other).await;
    assert_eq!(code(&refused), "unavailable", "{:#}", body(&refused));

    // A client still deposits.
    ok(&super::super::cred_vault::handle_receive(
        &state,
        &admin_claims_for_context(CTX),
        task(
            "https://trusttasks.org/spec/vault/credentials/receive/0.1",
            json!({ "credential": other }),
        ),
    )
    .await);
}
