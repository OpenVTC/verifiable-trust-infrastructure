//! The community's payment cards (`payments/community/*/0.1`, feature `payments`),
//! driven through the signed-document door as a governor's and a member's clients do.
//!
//! The community's VTA is a stand-in holding the cards: it answers what this
//! community asks of it and records every request, so a test can say what was sent
//! and what was not. The rules held here:
//!
//! - a change that can start or widen spending parks for another governor, and
//!   nothing reaches the VTA before the approval;
//! - a member pays only under a group the card is open to, as the community, with
//!   the group's mandate and a reference of the community's own;
//! - a stop holds here first, whatever the VTA answers;
//! - no card number is stored or sent.

#![cfg(feature = "payments")]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use axum::http::StatusCode;
use serde_json::{Value, json};
use trust_tasks_rs::TrustTask;
use vti_rooms_dtg::test_support::Party;

use vtc_service::acl::{AdminAuthority, VtcAclEntry, VtcRole, store_acl_entry};
use vtc_service::config::PaymentsConfig;
use vtc_service::members::{Member, store_member};
use vtc_service::rooms::vta_storage::{PeerError, VtaChannel};
use vtc_service::test_support::{TEST_VTC_DID, TestVtc};

use crate::common::second_party::Gesturer;
use crate::common::signed::{error_code, post, seed_role, signed};

const RP_ORIGIN: &str = "https://vtc.example.com";
const SPEC: &str = "https://trust-tasks.affinidi.com/spec/payments";
const GROUP: &str = "grp_TeamTeamTeamTeam01";

fn task(name: &str) -> String {
    format!("{SPEC}/community/{name}/0.1")
}

fn wallet(name: &str) -> String {
    format!("{SPEC}/{name}/0.1")
}

/// A `trust-task-error` reply's code.
fn tt_error_code(doc: &Value) -> &str {
    error_code(doc).unwrap_or_default()
}

fn policy() -> Value {
    json!({ "lines": [{
        "currency": "USD",
        "perPayment": 5000,
        "day": { "amount": 10000, "count": 10 },
        "week": { "amount": 20000, "count": 20 },
        "month": { "amount": 50000, "count": 50 },
    }] })
}

// ─── the community's VTA, standing in ───────────────────────────────────

#[derive(Default)]
struct Wallet {
    calls: Vec<(String, Value)>,
    /// What `payments/pay` answers next: `paid` unless set.
    next: Option<&'static str>,
    /// Requests the stand-in does not answer.
    silent: Vec<String>,
    frozen: bool,
    mandates: u32,
}

#[derive(Clone, Default)]
struct FakeVta(Arc<Mutex<Wallet>>);

impl FakeVta {
    fn calls_of(&self, name: &str) -> Vec<Value> {
        let uri = wallet(name);
        self.0
            .lock()
            .unwrap()
            .calls
            .iter()
            .filter(|(t, _)| *t == uri)
            .map(|(_, p)| p.clone())
            .collect()
    }

    fn silence(&self, name: &str) {
        self.0.lock().unwrap().silent.push(wallet(name));
    }

    fn answer_pay(&self, next: &'static str) {
        self.0.lock().unwrap().next = Some(next);
    }
}

fn reply(type_uri: &str, payload: Value) -> TrustTask<Value> {
    serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "threadId": "urn:uuid:00000000-0000-4000-8000-000000000001",
        "issuer": "did:example:community-vta",
        "recipient": TEST_VTC_DID,
        "issuedAt": affinidi_time::format_rfc3339(std::time::SystemTime::now()).unwrap(),
        "payload": payload,
    }))
    .unwrap()
}

fn instrument(frozen: bool) -> Value {
    json!({
        "instrumentId": "ins_team",
        "kind": "ownerCard",
        "owner": TEST_VTC_DID,
        "label": "Team card",
        "brand": "visa",
        "lastFour": "4242",
        "scope": { "kind": "contextTree", "path": "community" },
        "status": if frozen { "frozen" } else { "active" },
        "rails": [],
    })
}

fn payment(reference: &str, state: &str) -> Value {
    json!({
        "reference": reference,
        "instrumentId": "ins_team",
        "context": "community",
        "agent": TEST_VTC_DID,
        "target": "https://shop.example.com/item",
        "state": state,
        "requestedAt": "2026-12-17T10:00:00Z",
        "updatedAt": "2026-12-17T10:00:00Z",
        "amount": { "amount": 1200, "currency": "USD" },
        "seller": { "id": "shop.example.com", "displayName": "Shop", "verified": true },
    })
}

#[async_trait]
impl VtaChannel for FakeVta {
    async fn exchange(
        &self,
        type_uri: &str,
        payload: &Value,
        _timeout: Duration,
    ) -> Result<TrustTask<Value>, PeerError> {
        let mut w = self.0.lock().unwrap();
        w.calls.push((type_uri.to_string(), payload.clone()));
        if w.silent.iter().any(|s| s == type_uri) {
            return Err(PeerError::Transient("no answer within the timeout".into()));
        }
        let name = type_uri
            .strip_prefix(&format!("{SPEC}/"))
            .and_then(|s| s.strip_suffix("/0.1"))
            .unwrap_or(type_uri)
            .to_string();
        let answer = match name.as_str() {
            "instruments/enrol" => json!({ "instrument": instrument(false) }),
            "instruments/get" => json!({
                "instrument": instrument(w.frozen),
                "policy": policy(),
                "approval": { "lines": [{ "currency": "USD", "proof": "never" }] },
            }),
            "instruments/delete" | "mandates/revoke" => json!({}),
            "policy/set" => {
                json!({ "instrument": instrument(w.frozen), "policy": payload["policy"] })
            }
            "freeze" => {
                w.frozen = true;
                json!({ "instrument": instrument(true), "credentialsRevoked": 1 })
            }
            "unfreeze" => {
                w.frozen = false;
                json!({ "instrument": instrument(false) })
            }
            "mandates/create" => {
                w.mandates += 1;
                json!({ "mandate": {
                    "mandateId": format!("man_{}", w.mandates),
                    "instrumentId": "ins_team",
                    "owner": TEST_VTC_DID,
                    "agent": payload["agent"],
                    "issuedAt": "2026-12-17T10:00:00Z",
                    "terms": payload["terms"],
                } })
            }
            "pay" => {
                let next = w.next.take().unwrap_or("paid");
                let state = match next {
                    "awaitingApproval" => "awaitingApproval",
                    _ => "captured",
                };
                json!({ "payment": payment(payload["reference"].as_str().unwrap(), state), "next": next })
            }
            "status" | "cancel" => {
                json!({ "payment": payment(payload["reference"].as_str().unwrap(), "awaitingApproval") })
            }
            "transactions/list" => {
                let refs: Vec<String> = w
                    .calls
                    .iter()
                    .filter(|(t, _)| *t == wallet("pay"))
                    .map(|(_, p)| p["reference"].as_str().unwrap().to_string())
                    .collect();
                let mut seen = std::collections::BTreeSet::new();
                let payments: Vec<Value> = refs
                    .into_iter()
                    .filter(|r| seen.insert(r.clone()))
                    .map(|r| payment(&r, "captured"))
                    .collect();
                json!({ "payments": payments })
            }
            other => panic!("the stand-in serves no {other}"),
        };
        Ok(reply(&format!("{type_uri}#response"), answer))
    }
}

// ─── the community ──────────────────────────────────────────────────────

struct Fixture {
    vtc: TestVtc,
    vta: FakeVta,
    gesturer: Gesturer,
    /// Two governors: one asks, the other approves.
    alice: Party,
    bob: Party,
    member: Party,
}

async fn governor(vtc: &TestVtc) -> Party {
    let p = Party::new();
    let admin = AdminAuthority::community_admin();
    store_acl_entry(
        &vtc.state.acl_ks,
        &VtcAclEntry {
            did: p.did.clone(),
            role: VtcRole::implied_by(admin.admin_role.as_ref()),
            label: None,
            admin,
            delegated_by: None,
            created_at: 0,
            created_by: "did:key:vtc-install".into(),
            updated_at: None,
            updated_by: None,
            expires_at: None,
            resource_grants: Vec::new(),
            group_grants: Vec::new(),
            label_set_by_subject: false,
            lineage: Default::default(),
            suspension: None,
        },
    )
    .await
    .unwrap();
    p
}

async fn fixture_with(payments: bool) -> Fixture {
    fixture_on(payments, None).await
}

/// The community, its wallet the stand-in unless `wallet` names another (a real VTA,
/// in `end_to_end`).
async fn fixture_on(payments: bool, wallet: Option<Arc<dyn VtaChannel>>) -> Fixture {
    let vta = FakeVta::default();
    let mut builder = TestVtc::builder()
        .vtc_did(TEST_VTC_DID)
        .with_public_url(RP_ORIGIN)
        .with_signers(true)
        .with_audit(true)
        .with_payments_wallet(wallet.unwrap_or_else(|| Arc::new(vta.clone())));
    if payments {
        builder = builder.with_payments(PaymentsConfig {
            context: Some("community".into()),
        });
    }
    let vtc = builder.build().await;
    vtc_service::policy::default::install_defaults(
        &vtc.state.policies_ks,
        &vtc.state.active_policies_ks,
    )
    .await
    .unwrap();
    let mut gesturer = Gesturer::new();
    let alice = governor(&vtc).await;
    let bob = governor(&vtc).await;
    gesturer.enrol(&vtc, &alice.did).await;
    gesturer.enrol(&vtc, &bob.did).await;
    let member = Party::new();
    seed_role(&vtc, &member.did, VtcRole::Member, &[]).await;
    store_member(&vtc.state.members_ks, &Member::fresh(&member.did))
        .await
        .unwrap();
    Fixture {
        vtc,
        vta,
        gesturer,
        alice,
        bob,
        member,
    }
}

async fn fixture() -> Fixture {
    fixture_with(true).await
}

impl Fixture {
    async fn send(&self, by: &Party, name: &str, payload: Value) -> (StatusCode, Value) {
        post(&self.vtc, &signed(by, &task(name), payload).await).await
    }

    /// Alice asks, Bob approves.
    async fn through(&mut self, name: &str, payload: Value) -> (StatusCode, Value) {
        let doc = signed(&self.alice, &task(name), payload).await;
        let Fixture {
            vtc,
            gesturer,
            alice,
            bob,
            ..
        } = self;
        gesturer.send_through(vtc, alice, &[&*bob], &doc).await
    }

    async fn enrol(&mut self) -> String {
        let (status, doc) = self
            .through(
                "cards/enrol",
                json!({ "label": "Team card", "railId": "org.openvtc.payments.simulated", "policy": policy() }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{doc}");
        doc["payload"]["card"]["cardId"]
            .as_str()
            .unwrap()
            .to_string()
    }

    /// A group with the member in it, seeded as the groups tasks would leave it.
    async fn group_with_member(&self) {
        let ks = self.vtc.state.directory.ks();
        let now = affinidi_time::format_rfc3339(std::time::SystemTime::now()).unwrap();
        let group = serde_json::from_value(json!({
            "groupId": GROUP,
            "groupDid": "did:key:z6MkGroup",
            "signingKeyId": "k",
            "name": "Team",
            "joinPolicy": "request",
            "visibility": "members",
            "showMembers": "members",
            "issuesCredentials": false,
            "createdAt": now,
            "updatedAt": now,
        }))
        .unwrap();
        vtc_service::groups::put(ks, &group).await.unwrap();
        let (status, card) = post(
            &self.vtc,
            &signed(
                &self.member,
                "https://trusttasks.org/spec/vtc/directory/card/show/0.1",
                json!({}),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{card}");
        let entry = card["payload"]["card"]["entryId"].as_str().unwrap();
        let m = serde_json::from_value(json!({
            "groupId": GROUP,
            "entryId": entry,
            "source": "added",
            "since": now,
            "state": "active",
        }))
        .unwrap();
        vtc_service::groups::put_membership(ks, &m).await.unwrap();
    }

    async fn open(&mut self, card: &str) -> Value {
        let (status, doc) = self
            .through(
                "groups/open",
                json!({
                    "cardId": card,
                    "groupId": GROUP,
                    "policy": policy(),
                    "sellers": { "kind": "anyVerified" },
                    "notAfter": "2027-12-31T00:00:00Z",
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{doc}");
        doc
    }

    async fn pay(&self, card: &str, reference: &str) -> (StatusCode, Value) {
        self.send(
            &self.member,
            "pay",
            json!({
                "cardId": card,
                "groupId": GROUP,
                "reference": reference,
                "target": "https://shop.example.com/item",
            }),
        )
        .await
    }
}

// ─── governors ──────────────────────────────────────────────────────────

#[tokio::test]
async fn enrolling_a_card_waits_for_another_governor_and_sends_nothing_before() {
    let mut fix = fixture().await;
    // Alice alone: parked, and nothing sent to the VTA.
    let doc = signed(
        &fix.alice,
        &task("cards/enrol"),
        json!({ "label": "Team card", "railId": "org.openvtc.payments.simulated", "policy": policy() }),
    )
    .await;
    let (_, first) = post(&fix.vtc, &doc).await;
    fix.gesturer.gesture(&fix.vtc, &fix.alice, &first).await;
    let (_, parked) = post(&fix.vtc, &doc).await;
    assert!(
        crate::common::second_party::parked_action(&parked).is_some(),
        "{parked}"
    );
    assert!(fix.vta.calls_of("instruments/enrol").is_empty());

    let card = fix.enrol().await;
    assert_eq!(card, "ins_team");
    let sent = fix.vta.calls_of("instruments/enrol");
    assert_eq!(sent.len(), 1);
    // Scoped to the configured context; approval rules `never` for each currency:
    // the governors' step-up here is the owner's presence.
    assert_eq!(
        sent[0]["scope"],
        json!({ "kind": "contextTree", "path": "community" })
    );
    assert_eq!(
        sent[0]["approval"],
        json!({ "lines": [{ "currency": "USD", "proof": "never" }] })
    );

    let (status, list) = fix.send(&fix.bob, "cards/list", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let c = &list["payload"]["cards"][0];
    assert_eq!(c["cardId"], "ins_team");
    assert_eq!(c["lastFour"], "4242");
    assert_eq!(c["enrolledBy"], json!(fix.alice.did));
}

/// The return address is shown to the other governor before they approve, and goes to the
/// VTA exactly as it was approved. Named by nobody, it is not made up here.
#[tokio::test]
async fn a_return_address_is_approved_with_the_card_and_sent_unchanged() {
    const RETURN: &str = "https://Keyring.example/Linked?app=1";
    let mut fix = fixture().await;
    fix.enrol().await;
    let sent = fix.vta.calls_of("instruments/enrol");
    assert!(sent[0].get("redirectUri").is_none(), "{}", sent[0]);

    let named = json!({
        "label": "Link", "railId": "com.stripe.link", "policy": policy(), "redirectUri": RETURN,
    });
    let doc = signed(&fix.alice, &task("cards/enrol"), named.clone()).await;
    let (_, first) = post(&fix.vtc, &doc).await;
    fix.gesturer.gesture(&fix.vtc, &fix.alice, &first).await;
    let (_, parked) = post(&fix.vtc, &doc).await;
    let action = crate::common::second_party::parked_action(&parked).expect("parked");
    let (_, shown) = crate::common::second_party::show_action(&fix.vtc, &fix.bob, &action).await;
    assert_eq!(
        shown["payload"]["action"]["summary"]["fields"]["returnAddress"]["value"], RETURN,
        "{shown}"
    );
    assert_eq!(fix.vta.calls_of("instruments/enrol").len(), 1);

    let (status, reply) = fix.through("cards/enrol", named).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let sent = fix.vta.calls_of("instruments/enrol");
    assert_eq!(sent.last().unwrap()["redirectUri"], RETURN);

    // A member of the community who governs no card may not choose one.
    let before = sent.len();
    let (_, refused) = fix
        .send(
            &fix.member,
            "cards/enrol",
            json!({
                "label": "Link", "railId": "com.stripe.link", "policy": policy(),
                "redirectUri": RETURN,
            }),
        )
        .await;
    assert_eq!(tt_error_code(&refused), "permissionDenied", "{refused}");
    assert_eq!(fix.vta.calls_of("instruments/enrol").len(), before);
}

#[tokio::test]
async fn without_payments_configured_every_task_is_wallet_unavailable() {
    let fix = fixture_with(false).await;
    let (status, doc) = fix.send(&fix.alice, "cards/list", json!({})).await;
    assert_ne!(status, StatusCode::OK);
    assert_eq!(tt_error_code(&doc), "payments:walletUnavailable", "{doc}");
    assert!(fix.vta.0.lock().unwrap().calls.is_empty());
}

#[tokio::test]
async fn a_member_pays_under_the_groups_mandate_as_the_community() {
    let mut fix = fixture().await;
    let card = fix.enrol().await;
    fix.group_with_member().await;

    // Not open to the group yet: not found.
    let (_, doc) = fix.pay(&card, "order-1").await;
    assert_eq!(tt_error_code(&doc), "payments:instrumentNotFound", "{doc}");
    assert!(fix.vta.calls_of("pay").is_empty());

    let opened = fix.open(&card).await;
    let group = &opened["payload"]["card"]["groups"][0];
    assert_eq!(group["groupId"], GROUP);
    let mandate = group["mandateId"].as_str().unwrap().to_string();
    let made = fix.vta.calls_of("mandates/create");
    assert_eq!(made[0]["agent"], TEST_VTC_DID);
    assert_eq!(made[0]["terms"]["kind"], "open");

    let (status, mine) = fix.send(&fix.member, "mine", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    assert_eq!(mine["payload"]["cards"][0]["groupId"], GROUP);
    assert_eq!(mine["payload"]["cards"][0]["lastFour"], "4242");

    let (status, paid) = fix.pay(&card, "order-1").await;
    assert_eq!(status, StatusCode::OK, "{paid}");
    assert_eq!(paid["payload"]["next"], "paid");
    // The member sees their own reference and themselves as the agent.
    assert_eq!(paid["payload"]["payment"]["reference"], "order-1");
    assert_eq!(paid["payload"]["payment"]["agent"], json!(fix.member.did));
    let sent = fix.vta.calls_of("pay");
    assert_eq!(sent[0]["mandateId"], json!(mandate));
    assert_eq!(sent[0]["context"], "community");
    let community_ref = sent[0]["reference"].as_str().unwrap();
    assert!(community_ref.starts_with("vtc-"), "{community_ref}");

    // The same reference for another target is another payment: refused.
    let (_, doc) = fix
        .send(
            &fix.member,
            "pay",
            json!({
                "cardId": card, "groupId": GROUP, "reference": "order-1",
                "target": "https://other.example.com/thing",
            }),
        )
        .await;
    assert_eq!(tt_error_code(&doc), "payments:referenceReused", "{doc}");

    // A governor sees the member and the group beside the payment.
    let (status, list) = fix
        .send(&fix.bob, "transactions/list", json!({ "cardId": card }))
        .await;
    assert_eq!(status, StatusCode::OK, "{list}");
    let row = &list["payload"]["payments"][0];
    assert_eq!(row["member"], json!(fix.member.did));
    assert_eq!(row["groupId"], GROUP);
    assert_eq!(row["memberReference"], "order-1");

    let (status, st) = fix
        .send(
            &fix.member,
            "status",
            json!({ "cardId": card, "reference": "order-1" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{st}");
    assert_eq!(st["payload"]["payment"]["reference"], "order-1");
}

#[tokio::test]
async fn a_card_number_is_refused_before_anything_is_stored_or_sent() {
    let mut fix = fixture().await;
    let card = fix.enrol().await;
    fix.group_with_member().await;
    fix.open(&card).await;
    let (_, doc) = fix.pay(&card, "4242-4242-4242-4242").await;
    assert_eq!(tt_error_code(&doc), "payments:cardDataRefused", "{doc}");
    assert!(fix.vta.calls_of("pay").is_empty());
}

#[tokio::test]
async fn closing_a_group_stops_its_spending_even_when_the_vta_is_not_reached() {
    let mut fix = fixture().await;
    let card = fix.enrol().await;
    fix.group_with_member().await;
    fix.open(&card).await;
    fix.vta.silence("mandates/revoke");
    let (status, doc) = fix
        .send(
            &fix.alice,
            "groups/close",
            json!({ "cardId": card, "groupId": GROUP }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(doc["payload"]["card"]["groups"], json!([]));
    let (_, doc) = fix.pay(&card, "order-2").await;
    assert_eq!(tt_error_code(&doc), "payments:instrumentNotFound", "{doc}");
    // The revocation is owed, and sent again at the next change.
    let owed = fix
        .vtc
        .state
        .community_payments
        .card(&card)
        .await
        .unwrap()
        .unwrap()
        .owed_revocations;
    assert_eq!(owed, vec!["man_1".to_string()]);
}

#[tokio::test]
async fn a_freeze_holds_here_first_and_unfreezing_waits_for_another_governor() {
    let mut fix = fixture().await;
    let card = fix.enrol().await;
    fix.group_with_member().await;
    fix.open(&card).await;
    fix.vta.silence("freeze");
    let (_, doc) = fix
        .send(&fix.alice, "cards/freeze", json!({ "cardId": card }))
        .await;
    assert_eq!(tt_error_code(&doc), "payments:walletUnavailable", "{doc}");
    // The VTA was not reached, and still the community pays nothing with it.
    let (_, doc) = fix.pay(&card, "order-3").await;
    assert_eq!(tt_error_code(&doc), "payments:walletRefused", "{doc}");
    assert!(fix.vta.calls_of("pay").is_empty());

    let (status, doc) = fix
        .through("cards/unfreeze", json!({ "cardId": card }))
        .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(doc["payload"]["card"]["status"], "active");
    let (status, _) = fix.pay(&card, "order-3").await;
    assert_eq!(status, StatusCode::OK);
}

#[tokio::test]
async fn a_payment_outside_the_mandate_waits_for_one_governor() {
    let mut fix = fixture().await;
    let card = fix.enrol().await;
    fix.group_with_member().await;
    fix.open(&card).await;
    fix.vta.answer_pay("awaitingApproval");
    let (status, paid) = fix.pay(&card, "big-order").await;
    assert_eq!(status, StatusCode::OK, "{paid}");
    assert_eq!(paid["payload"]["next"], "awaitingApproval");
    let reference = fix.vta.calls_of("pay")[0]["reference"]
        .as_str()
        .unwrap()
        .to_string();

    // One governor decides, after a step-up bound to the decision.
    let doc = signed(
        &fix.bob,
        &task("approvals/decide"),
        json!({ "cardId": card, "reference": reference, "decision": "approve" }),
    )
    .await;
    let (status, decided) = fix
        .gesturer
        .send_through(&fix.vtc, &fix.bob, &[], &doc)
        .await;
    assert_eq!(status, StatusCode::OK, "{decided}");
    assert_eq!(
        decided["payload"]["payment"]["memberReference"],
        "big-order"
    );
    let closed = fix.vta.calls_of("mandates/create");
    let approval = closed.last().unwrap();
    assert_eq!(approval["terms"]["kind"], "closed");
    assert_eq!(approval["terms"]["reference"], json!(reference));
    assert_eq!(approval["terms"]["seller"], "shop.example.com");
}

#[tokio::test]
async fn a_card_another_governor_cannot_see_is_not_found() {
    let fix = fixture().await;
    let (_, doc) = fix
        .send(
            &fix.alice,
            "cards/freeze",
            json!({ "cardId": "ins_nobody" }),
        )
        .await;
    assert_eq!(tt_error_code(&doc), "payments:instrumentNotFound", "{doc}");
    // A member holds no `vtc.payments.manage`.
    let (status, _) = fix.send(&fix.member, "cards/list", json!({})).await;
    assert_ne!(status, StatusCode::OK);
}

// ─── the console ────────────────────────────────────────────────────────

/// Every `payments/*` Type URI the console or the portal names is served by this
/// build. The manifest census reads only `trusttasks.org` URIs, so this is the
/// one that sees the draft family's.
#[test]
fn every_payments_uri_the_console_names_is_served() {
    use std::path::Path;
    fn walk(dir: &Path, out: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).expect("admin-ui/src is readable") {
            let path = entry.expect("dir entry").path();
            if path.is_dir() {
                walk(&path, out);
                continue;
            }
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if !(name.ends_with(".ts") || name.ends_with(".tsx")) || name.contains(".test.") {
                continue;
            }
            let text = std::fs::read_to_string(&path).expect("UTF-8");
            let mut rest = text.as_str();
            const PREFIX: &str = "https://trust-tasks.affinidi.com/spec/payments/";
            while let Some(at) = rest.find(PREFIX) {
                let tail = &rest[at..];
                let end = tail
                    .find(|c: char| !(c.is_ascii_alphanumeric() || "/:._-".contains(c)))
                    .unwrap_or(tail.len());
                // A whole Type URI ends in a version; a bare prefix is not one.
                if tail[..end]
                    .rsplit('/')
                    .next()
                    .is_some_and(|v| v.contains('.'))
                {
                    out.push(tail[..end].to_string());
                }
                rest = &tail[end..];
            }
        }
    }
    let mut named = Vec::new();
    walk(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("admin-ui/src"),
        &mut named,
    );
    assert!(named.len() >= 10, "found only {named:?}");
    let served: std::collections::BTreeSet<&str> =
        vtc_service::test_support::served_trust_task_uris()
            .into_iter()
            .collect();
    for uri in &named {
        assert!(
            served.contains(uri.as_str()),
            "the console names {uri}, not served"
        );
    }
}

// ─── the member portal ──────────────────────────────────────────────────

/// Arm `k_b` as the member's portal sign-in key, for `scope`.
async fn arm_portal_key(fix: &Fixture, k_b: &Party, scope: &[&str]) {
    let now = vti_common::auth::session::now_epoch();
    let session: vti_common::auth::session::Session = serde_json::from_value(json!({
        "session_id": "sess-payments-portal",
        "did": fix.member.did,
        "challenge": "c",
        "state": "Authenticated",
        "created_at": now,
        "refresh_token": null,
        "refresh_expires_at": now + 3600,
        "not_after": now + 3600,
        "session_pubkey_b58btc": k_b.did.strip_prefix("did:key:").unwrap(),
    }))
    .unwrap();
    vti_common::auth::session::store_session(&fix.vtc.state.member_sessions_ks, &session)
        .await
        .unwrap();
    vtc_service::member_portal::delegation::record(
        &fix.vtc.state.member_sessions_ks,
        &k_b.did,
        &vtc_service::member_portal::delegation::Delegation {
            member_did: fix.member.did.clone(),
            session_id: "sess-payments-portal".into(),
            scope: scope.iter().map(|s| s.to_string()).collect(),
            not_after: now + 3600,
            grant_id: Some("urn:uuid:payments-portal-grant".into()),
        },
    )
    .await
    .unwrap();
}

#[tokio::test]
async fn the_portal_key_pays_only_with_a_ceiling_and_the_members_own_step_up() {
    let mut fix = fixture().await;
    let card = fix.enrol().await;
    fix.group_with_member().await;
    fix.open(&card).await;
    let k_b = Party::new();
    arm_portal_key(
        &fix,
        &k_b,
        &[
            "payments/community/mine",
            "payments/community/status",
            "payments/community/pay",
        ],
    )
    .await;

    let (status, mine) = fix.send(&k_b, "mine", json!({})).await;
    assert_eq!(status, StatusCode::OK, "{mine}");
    assert_eq!(mine["payload"]["cards"][0]["cardId"], json!(card));

    let order = |max: Option<Value>| {
        let mut p = json!({
            "cardId": card, "groupId": GROUP, "reference": "portal-1",
            "target": "https://shop.example.com/item",
        });
        if let Some(m) = max {
            p["maxAmount"] = m;
        }
        p
    };
    let max = json!({ "amount": 2_500, "currency": "USD" });

    // No ceiling: refused before anything is recorded.
    let (_, doc) = fix.send(&k_b, "pay", order(None)).await;
    assert_eq!(
        doc["payload"]["code"], "payments:maxAmountRequired",
        "{doc}"
    );

    // A member with no device to approve on is told so; nothing is sent.
    let (_, doc) = fix.send(&k_b, "pay", order(Some(max.clone()))).await;
    assert_eq!(doc["payload"]["code"], "permissionDenied", "{doc}");
    assert!(
        doc.to_string().contains("enrol one from your wallet"),
        "the member is told what to do: {doc}"
    );
    assert!(fix.vta.calls_of("pay").is_empty());

    // With a factor: the member's own step-up, bound to exactly this request.
    fix.gesturer.enrol(&fix.vtc, &fix.member.did).await;
    let request = signed(&k_b, &task("pay"), order(Some(max.clone()))).await;
    let (_, first) = post(&fix.vtc, &request).await;
    let asked = crate::common::second_party::step_up_request(&first)
        .unwrap_or_else(|| panic!("a step-up request: {first}"))
        .clone();
    assert_eq!(asked["subject"], json!(fix.member.did), "{asked}");
    let reason = asked["reason"].as_str().unwrap_or_default();
    assert!(
        reason.contains("25.00 USD")
            && reason.contains("4242")
            && reason.contains("shop.example.com"),
        "{reason}"
    );
    assert!(fix.vta.calls_of("pay").is_empty());

    // Answered by the member's own identifier, then the same request pays once,
    // with the ceiling passed on.
    fix.gesturer.gesture(&fix.vtc, &fix.member, &first).await;
    let (status, paid) = post(&fix.vtc, &request).await;
    assert_eq!(status, StatusCode::OK, "{paid}");
    let sent = fix.vta.calls_of("pay");
    assert_eq!(sent.len(), 1);
    assert_eq!(sent[0]["maxAmount"], max);

    // A different ceiling under the same reference is another payment.
    let (_, doc) = fix
        .send(
            &k_b,
            "pay",
            order(Some(json!({ "amount": 9_999, "currency": "USD" }))),
        )
        .await;
    assert_eq!(doc["payload"]["code"], "payments:referenceReused", "{doc}");

    let (status, got) = fix
        .send(
            &k_b,
            "status",
            json!({ "cardId": card, "reference": "portal-1" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{got}");
    assert_eq!(got["payload"]["payment"]["reference"], "portal-1");
}

// ─── end to end: a real VTA, its simulated rail and seller ──────────────

/// The community and its own VTA (V6): every request the community makes goes to a real
/// VTA's Trust Task door, signed as the community, and the VTA pays a simulated seller on
/// its simulated rail. What the stand-in above asserts about what is *sent*, this asserts
/// about what *happens*: the VTA holds the card under the community, a group's open
/// mandate covers what it should and nothing more, a governor's decision pays exactly the
/// payment waiting, a member's ceiling holds, and a freeze stops the next payment.
mod end_to_end {
    use super::*;
    use ed25519_dalek::SigningKey;
    use vta_payments::money::{Currency, Money};
    use vta_service::acl::{AclEntry, Capability, Role};
    use vta_test_support::MockVta;

    /// The community's signing key at its VTA: a fixed test seed.
    const COMMUNITY_SEED: [u8; 32] = [0x5c; 32];
    const SHOP: &str = "https://shop.example.com";
    const SIMULATED_RAIL: &str = "org.openvtc.payments.simulated";

    /// The card's own limits: dollars and euros.
    fn card_policy() -> Value {
        let line = |currency: &str| {
            json!({
                "currency": currency,
                "perPayment": 5000,
                "day": { "amount": 10000, "count": 10 },
                "week": { "amount": 20000, "count": 20 },
                "month": { "amount": 50000, "count": 50 },
            })
        };
        json!({ "lines": [line("USD"), line("EUR")] })
    }

    /// The VTA reached as the community: the same channel a running community's
    /// `VtaLink` is, carried over the VTA's HTTPS door.
    struct RealVta(vta_sdk::client::VtaClient);

    #[async_trait]
    impl VtaChannel for RealVta {
        async fn exchange(
            &self,
            type_uri: &str,
            payload: &Value,
            timeout: Duration,
        ) -> Result<TrustTask<Value>, PeerError> {
            let doc = self
                .0
                .dispatch_trust_task_document(type_uri, payload.clone(), timeout.as_secs().max(1))
                .await
                .map_err(|e| PeerError::Transient(e.to_string()))?;
            serde_json::from_value(doc).map_err(|e| PeerError::Transient(e.to_string()))
        }
    }

    fn multikey(sk: &SigningKey) -> String {
        let mut mc = vec![0xed, 0x01];
        mc.extend_from_slice(sk.verifying_key().as_bytes());
        multibase::encode(multibase::Base::Base58Btc, mc)
    }

    /// The community's VTA: it resolves the community's DID to the test key, holds the
    /// `community` context, grants the community what an owner and its own agent need,
    /// and prices the seller's items.
    async fn community_vta() -> (MockVta, RealVta) {
        community_vta_on(MockVta::start().await).await
    }

    async fn community_vta_on(vta: MockVta) -> (MockVta, RealVta) {
        let sk = SigningKey::from_bytes(&COMMUNITY_SEED);
        let vm = format!("{TEST_VTC_DID}#key-0");
        vta.seed_did_document(
            TEST_VTC_DID,
            json!({
                "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
                "id": TEST_VTC_DID,
                "verificationMethod": [{
                    "id": vm, "type": "Multikey", "controller": TEST_VTC_DID,
                    "publicKeyMultibase": multikey(&sk),
                }],
                "authentication": [vm],
                "assertionMethod": [vm],
            }),
        )
        .await;
        vta_service::contexts::create_context(&vta.ctx.contexts_ks, "community", "Community")
            .await
            .unwrap();
        let mut entry = AclEntry::new(TEST_VTC_DID, Role::Admin, "did:key:z6MkOperator");
        entry.allowed_contexts = vec!["community".into()];
        entry.capabilities = vec![
            Capability::PaymentInstrumentRead,
            Capability::PaymentInstrumentManage,
            Capability::PaymentPolicyManage,
            Capability::PaymentPay,
            Capability::PaymentRequest,
            Capability::PaymentHistoryRead,
        ];
        vta_service::acl::store_acl_entry(&vta.ctx.acl_ks, &entry)
            .await
            .unwrap();
        if let Some(seller) = vta.ctx.state.payments.simulated_seller.as_ref() {
            let usd = |n| Money::new(n, Currency::new("USD").unwrap());
            seller.set_price(&format!("{SHOP}/pens"), usd(800), "pens");
            seller.set_price(&format!("{SHOP}/chair"), usd(1_250), "a chair");
            seller.set_price(&format!("{SHOP}/paper"), usd(900), "paper");
            seller.set_price(
                &format!("{SHOP}/train"),
                Money::new(1_500, Currency::new("EUR").unwrap()),
                "a train ticket",
            );
        }

        let token = vta
            .ctx
            .mint_token(TEST_VTC_DID, "admin", vec!["community".into()])
            .await;
        let client = vta_sdk::client::VtaClient::new(vta.base_url()).with_identity(
            vta_sdk::client::ClientIdentity {
                client_did: TEST_VTC_DID.into(),
                private_key_multibase: multibase::encode(
                    multibase::Base::Base58Btc,
                    sk.to_bytes().as_slice(),
                ),
                vta_did: vta.vta_did().to_string(),
                verification_method: Some(vm),
                ml_dsa_65: None,
            },
        );
        client.set_token_async(token).await;
        (vta, RealVta(client))
    }

    const PLUGIN: &str = "https://plugin.example/payments";
    const KEYRING: &str = "https://keyring.example/linked";

    /// A community of one governor (so a refusal is answered at once), its VTA running the
    /// Link rail with `listed` as the operator's return addresses. Nothing reaches Link:
    /// an enrolment only builds the address of its page.
    async fn linking(listed: &[&str]) -> (MockVta, Fixture) {
        linking_through(listed, Arc::new).await
    }

    /// [`linking`], its VTA reached through what `door` makes of the channel.
    async fn linking_through<C: VtaChannel + 'static>(
        listed: &[&str],
        door: impl FnOnce(RealVta) -> Arc<C>,
    ) -> (MockVta, Fixture) {
        use vta_service::external::{model, static_secret, store};
        let vta = MockVta::start_with(vta_test_support::TestAppOptions {
            provisionable_vta: true,
            payments: Some(
                serde_json::from_value(json!({ "link": {
                    "context": "community", "account": "link",
                    "client_id": "client_1", "publishable_key": "pk_test_abc",
                    "redirect_uris": listed, "owner_countries": ["US"], "test_mode": true,
                } }))
                .unwrap(),
            ),
            ..Default::default()
        })
        .await;
        let (vta, wallet) = community_vta_on(vta).await;
        let state = &vta.ctx.state;
        let seed_id = store::store_secret(
            &state.external_secrets_ks,
            &state.keys_ks,
            &state.key_engine,
            "community",
            "link",
            b"client-secret",
        )
        .await
        .unwrap();
        let mut account: model::AccountRecord = serde_json::from_value(json!({
            "id": "link", "label": "Link", "context": "community",
            "settings": {
                "model": "static-secret", "driver": static_secret::LINK_DRIVER,
                "baseUrl": static_secret::LINK_BASE_URL,
            },
            "state": "active", "providerSetupRequired": false,
            "createdAt": "2026-12-18T00:00:00Z", "updatedAt": "2026-12-18T00:00:00Z",
        }))
        .unwrap();
        account.secret = Some(model::SecretInfo {
            fingerprint: "test".into(),
            set_at: std::time::SystemTime::now(),
            seed_id,
        });
        store::put(&state.external_accounts_ks, &account)
            .await
            .unwrap();
        let fix = fixture_on(true, Some(door(wallet))).await;
        vtc_service::acl::delete_acl_entry(&fix.vtc.state.acl_ks, &fix.bob.did)
            .await
            .unwrap();
        fix.vtc.state.config.write().await.acl.single_admin_mode = true;
        (vta, fix)
    }

    /// The one governor enrols a Link card, naming `redirect`.
    async fn enrol_link(fix: &mut Fixture, redirect: Option<&str>) -> (StatusCode, Value) {
        let mut payload = json!({
            "label": "Link", "railId": vta_payments::link::LINK_RAIL_ID, "policy": group_policy(),
        });
        if let Some(redirect) = redirect {
            payload["redirectUri"] = json!(redirect);
        }
        let doc = signed(&fix.alice, &task("cards/enrol"), payload).await;
        let Fixture {
            vtc,
            gesturer,
            alice,
            ..
        } = fix;
        gesturer.send_through(vtc, alice, &[], &doc).await
    }

    /// The `redirect_uri` the provider's page was given, percent-decoded.
    fn returned_to(enrolled: &Value) -> String {
        let page = enrolled["payload"]["ownerActionUrl"]
            .as_str()
            .unwrap_or_else(|| panic!("the provider's page: {enrolled}"));
        url::Url::parse(page)
            .unwrap()
            .query_pairs()
            .find(|(name, _)| name == "redirect_uri")
            .map(|(_, value)| value.into_owned())
            .unwrap()
    }

    async fn assert_no_cards(fix: &Fixture) {
        let (_, listed) = fix.send(&fix.alice, "cards/list", json!({})).await;
        assert_eq!(listed["payload"]["cards"], json!([]), "{listed}");
    }

    #[tokio::test]
    async fn a_community_names_one_of_several_listed_return_addresses() {
        let (vta, mut fix) = linking(&[PLUGIN, KEYRING]).await;
        // Unlisted, and each close to a listed one.
        for near in [
            "https://evil.example/linked",
            "https://keyring.example/linked/",
            "https://keyring.example/linke",
            "https://keyring.example/linked?next=x",
            "https://keyring.example/linked#x",
            "https://KEYRING.example/linked",
            "https://keyring.example:443/linked",
            "https://keyring.example/linked ",
            "https://keyring.example/%6cinked",
            "https://keyring.example@evil.example/linked",
        ] {
            let (_, refused) = enrol_link(&mut fix, Some(near)).await;
            assert_eq!(
                tt_error_code(&refused),
                "payments:redirectNotAllowed",
                "{near}: {refused}"
            );
        }
        // None named: refused, saying what to do, and never sent to the first listed.
        let (_, refused) = enrol_link(&mut fix, None).await;
        assert_eq!(
            tt_error_code(&refused),
            "payments:redirectRequired",
            "{refused}"
        );
        let message = refused["payload"]["message"].as_str().unwrap_or_default();
        assert!(
            message.contains("several") && message.contains("`redirectUri`"),
            "{refused}"
        );
        // The operator's list is not given away.
        assert!(!refused.to_string().contains("plugin.example"), "{refused}");
        assert_no_cards(&fix).await;

        for listed in [KEYRING, PLUGIN] {
            let (status, enrolled) = enrol_link(&mut fix, Some(listed)).await;
            assert_eq!(status, StatusCode::OK, "{enrolled}");
            assert_eq!(enrolled["payload"]["card"]["status"], "pending");
            assert_eq!(returned_to(&enrolled), listed);
        }
        vta.shutdown().await;
    }

    #[tokio::test]
    async fn with_one_listed_return_address_naming_it_is_optional() {
        let (vta, mut fix) = linking(&[KEYRING]).await;
        let (_, refused) = enrol_link(&mut fix, Some(PLUGIN)).await;
        assert_eq!(
            tt_error_code(&refused),
            "payments:redirectNotAllowed",
            "{refused}"
        );
        assert_no_cards(&fix).await;
        for named in [None, Some(KEYRING)] {
            let (status, enrolled) = enrol_link(&mut fix, named).await;
            assert_eq!(status, StatusCode::OK, "{named:?}: {enrolled}");
            assert_eq!(returned_to(&enrolled), KEYRING);
        }
        vta.shutdown().await;
    }

    // ─── finishing a link ───────────────────────────────────────────────

    /// What the stand-in for Link answers the token call with.
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum Token {
        Granted,
        Refused,
        Lost,
    }

    /// Link's OAuth and account endpoints, standing in: what a finished link asks of them.
    struct FakeLink {
        token: Mutex<Token>,
        /// The body of every token call.
        exchanged: Mutex<Vec<String>>,
    }

    impl FakeLink {
        fn on(vta: &MockVta) -> Arc<Self> {
            let link = Arc::new(Self {
                token: Mutex::new(Token::Granted),
                exchanged: Mutex::default(),
            });
            vta.ctx
                .state
                .payments
                .stand_in_for_link(Arc::new(LinkDoor(link.clone())));
            link
        }

        fn answers(&self, token: Token) {
            *self.token.lock().unwrap() = token;
        }

        fn exchanges(&self) -> usize {
            self.exchanged.lock().unwrap().len()
        }
    }

    struct LinkDoor(Arc<FakeLink>);

    #[async_trait]
    impl vta_payments::http::HttpFetch for LinkDoor {
        async fn send(
            &self,
            request: vta_payments::http::HttpRequest,
        ) -> Result<vta_payments::http::HttpResponse, vta_payments::http::HttpError> {
            let (status, body) = match request.url.as_str() {
                "https://login.link.com/auth/token" => {
                    let body = String::from_utf8(request.body).unwrap();
                    assert!(body.contains("client_secret=client-secret"));
                    self.0.exchanged.lock().unwrap().push(body);
                    match *self.0.token.lock().unwrap() {
                        Token::Granted => (
                            200,
                            json!({
                                "access_token": "liwltoken_1", "refresh_token": "liwlrefresh_1",
                                "token_type": "Bearer", "expires_in": 3600,
                                "scope": "payment_methods.agentic userinfo:read",
                            }),
                        ),
                        Token::Refused => (400, json!({ "error": "invalid_grant" })),
                        Token::Lost => return Err(vta_payments::http::HttpError::NoAnswer),
                    }
                }
                "https://api.link.com/userinfo" => (
                    200,
                    json!({ "id": "usr_1", "address": { "country": "US" } }),
                ),
                "https://api.link.com/payment-details" => (
                    200,
                    json!({ "payment_details": [{
                        "id": "csmrpd_1", "type": "card", "is_default": true,
                        "capabilities": { "agentic_payments": { "eligible": true } },
                    }] }),
                ),
                other => panic!("the stand-in for Link serves no {other}"),
            };
            Ok(vta_payments::http::HttpResponse {
                status,
                headers: Vec::new(),
                body: body.to_string().into_bytes(),
            })
        }
    }

    /// The `state` the provider's page was given.
    fn state_of(page: &Value) -> String {
        url::Url::parse(page.as_str().expect("the provider's page"))
            .unwrap()
            .query_pairs()
            .find(|(name, _)| name == "state")
            .map(|(_, value)| value.into_owned())
            .unwrap()
    }

    /// A card enrolled and not linked yet, and the `state` its page was given.
    async fn pending_link(fix: &mut Fixture) -> (String, String) {
        let (status, enrolled) = enrol_link(fix, None).await;
        assert_eq!(status, StatusCode::OK, "{enrolled}");
        assert_eq!(enrolled["payload"]["card"]["status"], "pending");
        (
            enrolled["payload"]["card"]["cardId"]
                .as_str()
                .unwrap()
                .to_string(),
            state_of(&enrolled["payload"]["ownerActionUrl"]),
        )
    }

    const CODE: &str = "acd_ThisIsTheOneTimeCode";

    async fn finishing(by: &Party, card: &str, state: &str, code: &str) -> Value {
        signed(
            by,
            &task("cards/authorize"),
            json!({ "cardId": card, "state": state, "code": code }),
        )
        .await
    }

    /// The one governor finishes `card`, making the gesture they are asked for.
    async fn finish(fix: &mut Fixture, card: &str, state: &str, code: &str) -> (StatusCode, Value) {
        let doc = finishing(&fix.alice, card, state, code).await;
        let Fixture {
            vtc,
            gesturer,
            alice,
            ..
        } = fix;
        gesturer.send_through(vtc, alice, &[], &doc).await
    }

    /// `card` as `by` lists it.
    async fn listed(fix: &Fixture, by: &Party, card: &str) -> Value {
        let (status, doc) = fix.send(by, "cards/list", json!({})).await;
        assert_eq!(status, StatusCode::OK, "{doc}");
        doc["payload"]["cards"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["cardId"] == card)
            .unwrap_or_else(|| panic!("{card} is listed: {doc}"))
            .clone()
    }

    /// The keyspaces of the community whose rows hold `needle`.
    async fn kept_in(fix: &Fixture, needle: &str) -> Vec<&'static str> {
        let mut found = Vec::new();
        for name in vtc_service::store::keyspaces::ALL {
            let rows = fix.vtc.store.keyspace(name).unwrap();
            for (key, value) in rows.prefix_iter_raw(Vec::new()).await.unwrap() {
                let holds = |raw: &[u8]| raw.windows(needle.len()).any(|w| w == needle.as_bytes());
                if holds(&key) || holds(&value) {
                    found.push(*name);
                    break;
                }
            }
        }
        found
    }

    #[derive(Clone, Default)]
    struct Logged(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Logged {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Logged {
        /// Everything either service logs on this thread while the guard lives.
        fn capture() -> (Self, tracing::subscriber::DefaultGuard) {
            let logged = Self::default();
            let writer = logged.clone();
            let guard = tracing::subscriber::set_default(
                tracing_subscriber::fmt()
                    .with_max_level(tracing::Level::TRACE)
                    .with_writer(move || writer.clone())
                    .finish(),
            );
            (logged, guard)
        }

        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    #[tokio::test]
    async fn a_community_finishes_linking_a_card_and_keeps_no_code() {
        let (logged, _guard) = Logged::capture();
        let (vta, mut fix) = linking(&[KEYRING]).await;
        let link = FakeLink::on(&vta);
        let (card, state) = pending_link(&mut fix).await;
        let shown = listed(&fix, &fix.alice, &card).await;
        assert_eq!(state_of(&shown["ownerActionUrl"]), state, "{shown}");

        // The gesture first: nothing reaches the provider without it.
        let doc = finishing(&fix.alice, &card, &state, CODE).await;
        let (_, asked) = post(&fix.vtc, &doc).await;
        assert!(
            crate::common::second_party::step_up_request(&asked).is_some(),
            "{asked}"
        );
        assert!(!asked.to_string().contains(CODE), "{asked}");
        assert_eq!(link.exchanges(), 0);
        assert_eq!(kept_in(&fix, CODE).await, Vec::<&str>::new());

        // No other governor is asked, single-administrator mode or not.
        fix.vtc.state.config.write().await.acl.single_admin_mode = false;
        fix.gesturer.gesture(&fix.vtc, &fix.alice, &asked).await;
        let (status, linked) = post(&fix.vtc, &doc).await;
        assert_eq!(status, StatusCode::OK, "{linked}");
        assert_eq!(linked["payload"]["card"]["status"], "active", "{linked}");
        assert!(linked["payload"]["card"].get("ownerActionUrl").is_none());
        assert_eq!(link.exchanges(), 1);
        {
            let sent = link.exchanged.lock().unwrap();
            assert!(
                sent[0].contains(&format!("code={CODE}")),
                "the code as given"
            );
        }
        let shown = listed(&fix, &fix.alice, &card).await;
        assert_eq!(shown["status"], "active");
        assert!(shown.get("ownerActionUrl").is_none(), "{shown}");

        // The same document again, and the same authorization in a new one: the card as it
        // stands, and the provider is not asked again.
        let (_, again) = post(&fix.vtc, &doc).await;
        assert_eq!(again["payload"]["card"]["status"], "active", "{again}");
        let (status, again) = finish(&mut fix, &card, &state, CODE).await;
        assert_eq!(status, StatusCode::OK, "{again}");
        assert_eq!(again["payload"]["card"]["status"], "active", "{again}");
        assert_eq!(link.exchanges(), 1);

        // Kept nowhere and logged nowhere, with the scans shown to work.
        assert_eq!(kept_in(&fix, CODE).await, Vec::<&str>::new());
        assert!(!kept_in(&fix, &card).await.is_empty());
        for reply in [&linked, &again] {
            let reply = reply.to_string();
            assert!(!reply.contains(CODE) && !reply.contains("liwl"), "{reply}");
        }
        let log = logged.text();
        assert!(
            log.contains("community card link handed to the VTA"),
            "{log}"
        );
        for secret in [CODE, state.as_str(), "liwltoken", "liwlrefresh"] {
            assert!(!log.contains(secret), "logged: {secret}");
        }
        vta.shutdown().await;
    }

    /// A wallet approver is offered the step-up, and answers it from the sender's own
    /// device. A hand-off to another device would keep the operation, code and all, for it
    /// to read, so none is minted.
    #[tokio::test]
    async fn a_wallet_approver_answers_with_no_copy_of_the_code_kept_for_it() {
        let (vta, mut fix) = linking(&[KEYRING]).await;
        FakeLink::on(&vta);
        let (card, state) = pending_link(&mut fix).await;
        let wallet = Party::new();
        vtc_service::acl::approver::bind_for_test(&fix.vtc.state, &fix.alice.did, &wallet.did)
            .await
            .unwrap();
        // The control: any other step-up of theirs is handed off, and keeps the operation.
        let (_, asked) = fix
            .send(&fix.alice, "cards/unfreeze", json!({ "cardId": card }))
            .await;
        assert!(
            asked["payload"]["details"]["stepUpHandoff"].is_object(),
            "{asked}"
        );
        assert!(kept_in(&fix, &card).await.contains(&"step_up_marks"));

        let doc = finishing(&fix.alice, &card, &state, CODE).await;
        let (_, asked) = post(&fix.vtc, &doc).await;
        let request = crate::common::second_party::step_up_request(&asked)
            .unwrap_or_else(|| panic!("a step-up request: {asked}"));
        assert!(
            asked["payload"]["details"].get("stepUpHandoff").is_none(),
            "{asked}"
        );
        assert_eq!(kept_in(&fix, CODE).await, Vec::<&str>::new());
        let st = statement(
            &wallet,
            json!({
                "purpose": "stepUp", "subject": fix.alice.did, "audience": TEST_VTC_DID,
                "challenge": request["challenge"], "boundTo": request["boundTo"],
            }),
        )
        .await;
        let answer = json!({
            "subject": fix.alice.did, "challenge": request["challenge"], "decision": "approved",
            "evidence": { "kind": "approverSigned", "statement": st },
        });
        let (status, ack) = post(
            &fix.vtc,
            &signed(&fix.alice, APPROVE_RESPONSE, answer).await,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{ack}");
        let (_, linked) = post(&fix.vtc, &doc).await;
        assert_eq!(linked["payload"]["card"]["status"], "active", "{linked}");
        vta.shutdown().await;
    }

    #[tokio::test]
    async fn a_state_links_only_the_card_it_was_made_for() {
        // Boxed: two communities and their VTAs in one future overflow a test's stack.
        let (vta, mut fix) = Box::pin(linking(&[KEYRING])).await;
        let link = FakeLink::on(&vta);
        let (elsewhere, mut other) = Box::pin(linking(&[KEYRING])).await;
        let (_, theirs) = pending_link(&mut other).await;
        let (one, state_one) = pending_link(&mut fix).await;
        let (two, _) = pending_link(&mut fix).await;

        // Another card's, another community's, and one nobody made.
        for state in [
            state_one.as_str(),
            theirs.as_str(),
            "kT9xQ2mV7pL4sR8wZ1nB5cD3fH6jK0aY",
        ] {
            let (_, refused) = finish(&mut fix, &two, state, CODE).await;
            assert_eq!(
                tt_error_code(&refused),
                "payments:authorizationRefused",
                "{refused}"
            );
            let refused = refused.to_string();
            assert!(
                !refused.contains(CODE) && !refused.contains(state),
                "{refused}"
            );
        }
        // A card this community has no record of, at its VTA or not.
        let (_, refused) = finish(&mut fix, "ins_elsewhere", &state_one, CODE).await;
        assert_eq!(
            tt_error_code(&refused),
            "payments:instrumentNotFound",
            "{refused}"
        );
        assert_eq!(link.exchanges(), 0, "the provider was never asked");
        for card in [&one, &two] {
            assert_eq!(listed(&fix, &fix.alice, card).await["status"], "pending");
        }
        // The first card's own authorization is not spent by any of it.
        let (_, linked) = finish(&mut fix, &one, &state_one, CODE).await;
        assert_eq!(linked["payload"]["card"]["status"], "active", "{linked}");
        assert_eq!(listed(&fix, &fix.alice, &two).await["status"], "pending");
        vta.shutdown().await;
        elsewhere.shutdown().await;
    }

    #[tokio::test]
    async fn a_refused_lost_or_lapsed_authorization_leaves_the_card_pending_with_a_new_page() {
        let (vta, mut fix) = linking(&[PLUGIN, KEYRING]).await;
        let link = FakeLink::on(&vta);
        let (_, enrolled) = enrol_link(&mut fix, Some(KEYRING)).await;
        let card = enrolled["payload"]["card"]["cardId"]
            .as_str()
            .unwrap()
            .to_string();
        let mut state = state_of(&enrolled["payload"]["ownerActionUrl"]);
        for (token, code) in [
            (Token::Refused, "payments:authorizationRefused"),
            (Token::Lost, "payments:railUnavailable"),
        ] {
            link.answers(token);
            let (_, refused) = finish(&mut fix, &card, &state, CODE).await;
            assert_eq!(tt_error_code(&refused), code, "{refused}");
            assert!(!refused.to_string().contains(CODE), "{refused}");
            // The same one again is refused before the provider is asked.
            let asked = link.exchanges();
            let (_, refused) = finish(&mut fix, &card, &state, CODE).await;
            assert_eq!(
                tt_error_code(&refused),
                "payments:authorizationRefused",
                "{refused}"
            );
            assert_eq!(link.exchanges(), asked);
            // A new page, for the return address the governors approved.
            let shown = listed(&fix, &fix.alice, &card).await;
            assert_eq!(shown["status"], "pending");
            let fresh = state_of(&shown["ownerActionUrl"]);
            assert_ne!(fresh, state);
            assert_eq!(
                returned_to(&json!({ "payload": { "ownerActionUrl": shown["ownerActionUrl"] } })),
                KEYRING
            );
            state = fresh;
        }

        // Left too long: refused, though the provider would have taken the code.
        link.answers(Token::Granted);
        let asked = link.exchanges();
        vta.ctx.state.payments.lapse_links_for_test().await.unwrap();
        let (_, refused) = finish(&mut fix, &card, &state, CODE).await;
        assert_eq!(
            tt_error_code(&refused),
            "payments:authorizationRefused",
            "{refused}"
        );
        assert_eq!(link.exchanges(), asked);

        let shown = listed(&fix, &fix.alice, &card).await;
        let (_, linked) = finish(&mut fix, &card, &state_of(&shown["ownerActionUrl"]), CODE).await;
        assert_eq!(linked["payload"]["card"]["status"], "active", "{linked}");
        vta.shutdown().await;
    }

    /// The VTA behind a line that drops: `before` the request arrives, or `after` the VTA
    /// has acted and before its answer returns.
    struct Dropping {
        vta: RealVta,
        before: Arc<Mutex<Vec<String>>>,
        after: Arc<Mutex<Vec<String>>>,
    }

    #[async_trait]
    impl VtaChannel for Dropping {
        async fn exchange(
            &self,
            type_uri: &str,
            payload: &Value,
            timeout: Duration,
        ) -> Result<TrustTask<Value>, PeerError> {
            let drops =
                |list: &Mutex<Vec<String>>| list.lock().unwrap().iter().any(|t| t == type_uri);
            if drops(&self.before) {
                return Err(PeerError::Transient("no route".into()));
            }
            let answer = self.vta.exchange(type_uri, payload, timeout).await;
            if drops(&self.after) {
                return Err(PeerError::Transient("no answer within the timeout".into()));
            }
            answer
        }
    }

    #[tokio::test]
    async fn a_vta_that_drops_out_never_makes_a_card_look_linked() {
        let before = Arc::new(Mutex::new(Vec::new()));
        let after = Arc::new(Mutex::new(Vec::new()));
        let (vta, mut fix) = {
            let (before, after) = (before.clone(), after.clone());
            linking_through(&[KEYRING], |vta| Arc::new(Dropping { vta, before, after })).await
        };
        let link = FakeLink::on(&vta);
        let (card, state) = pending_link(&mut fix).await;

        // Not reached: the code never left the community, and the answer says so.
        *before.lock().unwrap() = vec![wallet("instruments/get"), wallet("instruments/authorize")];
        let (_, refused) = finish(&mut fix, &card, &state, CODE).await;
        assert_eq!(
            tt_error_code(&refused),
            "payments:walletUnavailable",
            "{refused}"
        );
        assert!(refused.to_string().contains("not used"), "{refused}");
        assert_eq!(link.exchanges(), 0);
        before.lock().unwrap().clear();

        // Reached, and its answer lost: the code is spent, and the community does not know.
        *after.lock().unwrap() = vec![wallet("instruments/authorize")];
        *before.lock().unwrap() = vec![];
        let (_, refused) = finish(&mut fix, &card, &state, CODE).await;
        assert_eq!(
            tt_error_code(&refused),
            "payments:walletUnavailable",
            "{refused}"
        );
        assert!(refused.to_string().contains("may have used"), "{refused}");
        assert!(!refused.to_string().contains(CODE), "{refused}");
        assert_eq!(link.exchanges(), 1);
        let record = fix
            .vtc
            .state
            .community_payments
            .card(&card)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            record.status, "pending",
            "not known, so not shown as linked"
        );
        assert_eq!(kept_in(&fix, CODE).await, Vec::<&str>::new());

        // The same authorization again is safe: the card as it stands, no second exchange.
        after.lock().unwrap().clear();
        let (status, linked) = finish(&mut fix, &card, &state, CODE).await;
        assert_eq!(status, StatusCode::OK, "{linked}");
        assert_eq!(linked["payload"]["card"]["status"], "active", "{linked}");
        assert_eq!(link.exchanges(), 1);
        vta.shutdown().await;
    }

    #[tokio::test]
    async fn only_the_governor_who_enrolled_a_card_finishes_it() {
        let (vta, mut fix) = linking(&[KEYRING]).await;
        let link = FakeLink::on(&vta);
        let (card, state) = pending_link(&mut fix).await;
        let carol = governor(&fix.vtc).await;
        fix.gesturer.enrol(&fix.vtc, &carol.did).await;

        // Another governor sees the card, and neither its page nor its finish.
        let shown = listed(&fix, &carol, &card).await;
        assert_eq!(shown["status"], "pending");
        assert!(shown.get("ownerActionUrl").is_none(), "{shown}");
        for who in [&carol, &fix.member] {
            let doc = finishing(who, &card, &state, CODE).await;
            let (_, refused) = post(&fix.vtc, &doc).await;
            assert_eq!(tt_error_code(&refused), "permissionDenied", "{refused}");
            assert!(
                crate::common::second_party::step_up_request(&refused).is_none(),
                "refused for good, not for a gesture: {refused}"
            );
        }
        // A gesture for one authorization does not answer for another.
        let doc = finishing(&fix.alice, &card, &state, CODE).await;
        let (_, asked) = post(&fix.vtc, &doc).await;
        fix.gesturer.gesture(&fix.vtc, &fix.alice, &asked).await;
        let doc = finishing(&fix.alice, &card, &state, "acd_another").await;
        let (_, asked) = post(&fix.vtc, &doc).await;
        assert!(
            crate::common::second_party::step_up_request(&asked).is_some(),
            "{asked}"
        );
        assert_eq!(link.exchanges(), 0);
        vta.shutdown().await;
    }

    #[tokio::test]
    async fn a_card_number_or_a_malformed_code_is_refused_unquoted() {
        const PAN: &str = "4242424242424242";
        let (vta, mut fix) = linking(&[KEYRING]).await;
        let link = FakeLink::on(&vta);
        let (card, state) = pending_link(&mut fix).await;
        for (card_id, state, code) in [
            (card.as_str(), state.as_str(), PAN),
            (card.as_str(), PAN, CODE),
            (PAN, state.as_str(), CODE),
        ] {
            let doc = finishing(&fix.alice, card_id, state, code).await;
            let (_, refused) = post(&fix.vtc, &doc).await;
            assert_eq!(
                tt_error_code(&refused),
                "payments:cardDataRefused",
                "{refused}"
            );
            assert!(!refused.to_string().contains(PAN), "{refused}");
        }
        let doc = finishing(&fix.alice, &card, &state, "acd_with a space").await;
        let (_, refused) = post(&fix.vtc, &doc).await;
        assert_eq!(tt_error_code(&refused), "malformedRequest", "{refused}");
        assert!(!refused.to_string().contains("acd_with"), "{refused}");
        assert_eq!(link.exchanges(), 0);
        assert_eq!(kept_in(&fix, PAN).await, Vec::<&str>::new());
        vta.shutdown().await;
    }

    /// A group policy narrower than the card's: 10.00 a payment.
    fn group_policy() -> Value {
        json!({ "lines": [{
            "currency": "USD",
            "perPayment": 1000,
            "day": { "amount": 5000, "count": 10 },
            "week": { "amount": 10000, "count": 20 },
            "month": { "amount": 20000, "count": 50 },
        }] })
    }

    fn order(card: &str, reference: &str, item: &str) -> Value {
        json!({
            "cardId": card, "groupId": GROUP, "reference": reference,
            "target": format!("{SHOP}/{item}"),
        })
    }

    #[tokio::test]
    async fn a_member_pays_a_seller_through_the_communitys_own_vta() {
        let (vta, wallet) = community_vta().await;
        let mut fix = fixture_on(true, Some(Arc::new(wallet))).await;

        // Enrolled at the VTA by the community, after a second governor approved: the card
        // spends dollars and euros, the group (below) dollars only.
        let (status, enrolled) = fix
            .through(
                "cards/enrol",
                json!({ "label": "Team card", "railId": SIMULATED_RAIL, "policy": card_policy() }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{enrolled}");
        let card = enrolled["payload"]["card"]["cardId"]
            .as_str()
            .unwrap()
            .to_string();
        let (status, listed) = fix.send(&fix.alice, "cards/list", json!({})).await;
        assert_eq!(status, StatusCode::OK, "{listed}");
        let shown = &listed["payload"]["cards"][0];
        assert_eq!(shown["cardId"], json!(card));
        assert_eq!(
            shown["lastFour"], "0000",
            "the simulated rail's card: {shown}"
        );
        assert!(
            !listed.to_string().contains("sim_pm_"),
            "no provider reference: {listed}"
        );

        // Opened to the group: one open mandate at the VTA, given to the community.
        fix.group_with_member().await;
        let (status, opened) = fix
            .through(
                "groups/open",
                json!({
                    "cardId": card, "groupId": GROUP, "policy": group_policy(),
                    "sellers": { "kind": "anyVerified" }, "notAfter": "2027-12-31T00:00:00Z",
                }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{opened}");

        // Within the group's mandate: paid at once, the seller's price.
        let (status, paid) = fix
            .send(&fix.member, "pay", order(&card, "m-1", "pens"))
            .await;
        assert_eq!(status, StatusCode::OK, "{paid}");
        assert_eq!(paid["payload"]["next"], "paid", "{paid}");
        assert_eq!(paid["payload"]["payment"]["state"], "captured");
        assert_eq!(
            paid["payload"]["payment"]["amount"],
            json!({ "amount": 800, "currency": "USD" })
        );
        assert_eq!(paid["payload"]["payment"]["reference"], "m-1");
        assert!(
            !paid.to_string().contains("sim_cred_"),
            "no credential reaches a member: {paid}"
        );
        // Asked again: the same payment, never a second.
        let (_, again) = fix
            .send(&fix.member, "pay", order(&card, "m-1", "pens"))
            .await;
        assert_eq!(again["payload"]["payment"]["state"], "captured", "{again}");

        // Over the group's own limit (12.50 > 10.00): denied at the VTA, though the card
        // would allow it. A group's mandate narrows the card and never widens it.
        let (_, over) = fix
            .send(&fix.member, "pay", order(&card, "m-2", "chair"))
            .await;
        assert_eq!(over["payload"]["payment"]["state"], "denied", "{over}");
        assert_eq!(over["payload"]["payment"]["reason"], "overBudget");

        // In euros, which the group's mandate does not cover and the card does: waits for
        // a governor.
        let (status, waiting) = fix
            .send(&fix.member, "pay", order(&card, "m-5", "train"))
            .await;
        assert_eq!(status, StatusCode::OK, "{waiting}");
        assert_eq!(
            waiting["payload"]["payment"]["state"], "awaitingApproval",
            "{waiting}"
        );
        let (_, history) = fix
            .send(&fix.alice, "transactions/list", json!({ "cardId": card }))
            .await;
        let held = history["payload"]["payments"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["memberReference"] == "m-5")
            .unwrap_or_else(|| panic!("the waiting payment, with its member: {history}"))
            .clone();
        assert_eq!(held["member"], json!(fix.member.did));
        let community_ref = held["payment"]["reference"].as_str().unwrap().to_string();
        assert_ne!(
            community_ref, "m-5",
            "the VTA sees the community's reference"
        );

        // One governor approves (bound step-up); the member carries it on and it is paid.
        let decide = signed(
            &fix.bob,
            &task("approvals/decide"),
            json!({ "cardId": card, "reference": community_ref, "decision": "approve" }),
        )
        .await;
        let (_, first) = post(&fix.vtc, &decide).await;
        fix.gesturer.gesture(&fix.vtc, &fix.bob, &first).await;
        let (status, decided) = post(&fix.vtc, &decide).await;
        assert_eq!(status, StatusCode::OK, "{decided}");
        let (_, carried) = fix
            .send(&fix.member, "pay", order(&card, "m-5", "train"))
            .await;
        assert_eq!(
            carried["payload"]["payment"]["state"], "captured",
            "{carried}"
        );
        assert_eq!(
            carried["payload"]["payment"]["amount"],
            json!({ "amount": 1500, "currency": "EUR" })
        );

        // The member's ceiling below the seller's price: denied, nothing held.
        let mut capped = order(&card, "m-3", "paper");
        capped["maxAmount"] = json!({ "amount": 500, "currency": "USD" });
        let (_, denied) = fix.send(&fix.member, "pay", capped).await;
        assert_eq!(denied["payload"]["payment"]["state"], "denied", "{denied}");
        assert_eq!(denied["payload"]["payment"]["reason"], "overMaxAmount");

        // A freeze holds here and at the VTA: the next payment is refused.
        let (status, frozen) = fix
            .send(&fix.alice, "cards/freeze", json!({ "cardId": card }))
            .await;
        assert_eq!(status, StatusCode::OK, "{frozen}");
        let (_, refused) = fix
            .send(&fix.member, "pay", order(&card, "m-4", "pens"))
            .await;
        assert_ne!(
            refused["payload"]["payment"]["state"], "captured",
            "{refused}"
        );

        // The VTA's own record, read through the community: two payments captured, at the
        // seller's prices; the denied ones held nothing.
        let (_, history) = fix
            .send(&fix.alice, "transactions/list", json!({ "cardId": card }))
            .await;
        let mut captured: Vec<(String, u64)> = history["payload"]["payments"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|p| p["payment"]["state"] == "captured")
            .map(|p| {
                (
                    p["memberReference"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string(),
                    p["payment"]["amount"]["amount"]
                        .as_u64()
                        .unwrap_or_default(),
                )
            })
            .collect();
        captured.sort();
        assert_eq!(
            captured,
            vec![("m-1".into(), 800), ("m-5".into(), 1500)],
            "{history}"
        );
        vta.shutdown().await;
    }
}

// ─── a member's own payment approvers ───────────────────────────────────

const ATTEST: &str = "https://trusttasks.org/spec/auth/step-up/approver/attest/0.2";
const APPROVE_RESPONSE: &str = "https://trusttasks.org/spec/auth/step-up/approve-response/0.7";
const ENROLL_STEP_UP_APPROVER: &str =
    "https://trusttasks.org/spec/auth/step-up/approver/enroll/0.2";

fn approvers(name: &str) -> String {
    format!("{SPEC}/community/approvers/{name}/0.1")
}

/// `device`'s `attest/0.2` statement, to the community.
async fn statement(device: &Party, payload: Value) -> Value {
    crate::common::signed::signed_to(device, TEST_VTC_DID, ATTEST, payload).await
}

/// The member enrols `device` from their own wallet: start, then finish with the
/// device's enrolment statement over the start's challenge.
async fn enrol_payment_approver(fix: &Fixture, device: &Party) -> (StatusCode, Value) {
    let (status, started) = post(
        &fix.vtc,
        &signed(&fix.member, &approvers("enrol/start"), json!({})).await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{started}");
    let s = &started["payload"];
    let st = statement(
        device,
        json!({
            "purpose": "enrol", "subject": fix.member.did, "audience": s["audience"],
            "challenge": s["challenge"], "boundTo": s["enrollmentId"],
        }),
    )
    .await;
    post(
        &fix.vtc,
        &signed(
            &fix.member,
            &approvers("enrol/finish"),
            json!({
                "enrollmentId": s["enrollmentId"], "approverDid": device.did,
                "label": "Keyring — phone", "statement": st,
            }),
        )
        .await,
    )
    .await
}

#[tokio::test]
async fn a_member_enrols_their_own_payment_approver_and_it_answers_only_their_payments() {
    let fix = fixture().await;
    let mut fix = fix;
    let card = fix.enrol().await;
    fix.group_with_member().await;
    fix.open(&card).await;
    let k_b = Party::new();
    arm_portal_key(
        &fix,
        &k_b,
        &[
            "payments/community/pay",
            "payments/community/approvers/list",
            "payments/community/approvers/revoke",
        ],
    )
    .await;

    // The portal's key never enrols one: it is what an approver guards against.
    let (_, doc) = post(
        &fix.vtc,
        &signed(&k_b, &approvers("enrol/start"), json!({})).await,
    )
    .await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");

    // A statement over another challenge proves nothing.
    let device = Party::new();
    let (_, started) = post(
        &fix.vtc,
        &signed(&fix.member, &approvers("enrol/start"), json!({})).await,
    )
    .await;
    let s = &started["payload"];
    let wrong = statement(
        &device,
        json!({
            "purpose": "enrol", "subject": fix.member.did, "audience": s["audience"],
            "challenge": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", "boundTo": s["enrollmentId"],
        }),
    )
    .await;
    let (_, doc) = post(
        &fix.vtc,
        &signed(
            &fix.member,
            &approvers("enrol/finish"),
            json!({ "enrollmentId": s["enrollmentId"], "approverDid": device.did, "statement": wrong }),
        )
        .await,
    )
    .await;
    assert_eq!(tt_error_code(&doc), "payments:statementInvalid", "{doc}");

    // Enrolled by the member alone: no administrator, no invitation.
    let (status, done) = enrol_payment_approver(&fix, &device).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(
        done["payload"]["approver"]["approverDid"],
        json!(device.did)
    );
    let (_, listed) = fix.send(&k_b, "approvers/list", json!({})).await;
    assert_eq!(
        listed["payload"]["approvers"][0]["approverDid"],
        json!(device.did),
        "{listed}"
    );

    // It is no step-up approver: nothing that counts factors sees it, so it
    // cannot be used to enrol one.
    assert!(
        vtc_service::acl::approver::live_approvers(&fix.vtc.state, &fix.member.did)
            .await
            .unwrap()
            .is_empty()
    );
    let (_, doc) = post(
        &fix.vtc,
        &signed(
            &fix.member,
            ENROLL_STEP_UP_APPROVER,
            json!({ "approverDid": Party::new().did }),
        )
        .await,
    )
    .await;
    assert_eq!(
        tt_error_code(&doc),
        "auth/step-up/approver/enroll:noFactorHeld",
        "{doc}"
    );

    // A portal payment: the step-up names the device and hands off to it; the
    // device's statement, carried by the member's own DID, lets it pay once.
    let order = |reference: &str| {
        json!({
            "cardId": card, "groupId": GROUP, "reference": reference,
            "target": "https://shop.example.com/item",
            "maxAmount": { "amount": 2_500, "currency": "USD" },
        })
    };
    let request = signed(&k_b, &task("pay"), order("portal-a")).await;
    let (_, first) = post(&fix.vtc, &request).await;
    let asked = crate::common::second_party::step_up_request(&first)
        .unwrap_or_else(|| panic!("a step-up request: {first}"))
        .clone();
    assert!(
        first["payload"]["details"]["stepUpHandoff"].is_object(),
        "the member's device is handed the request: {first}"
    );
    let st = statement(
        &device,
        json!({
            "purpose": "stepUp", "subject": fix.member.did, "audience": TEST_VTC_DID,
            "challenge": asked["challenge"], "boundTo": asked["boundTo"],
        }),
    )
    .await;
    let answer = |st: Value| {
        json!({
            "subject": fix.member.did, "challenge": asked["challenge"], "decision": "approved",
            "evidence": { "kind": "approverSigned", "statement": st },
        })
    };
    // Never from the portal's key.
    let (_, refused) = post(
        &fix.vtc,
        &signed(&k_b, APPROVE_RESPONSE, answer(st.clone())).await,
    )
    .await;
    assert!(!tt_error_code(&refused).is_empty(), "{refused}");
    let (status, ack) = post(
        &fix.vtc,
        &signed(&fix.member, APPROVE_RESPONSE, answer(st)).await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ack}");
    assert_eq!(ack["payload"]["status"], "recorded", "{ack}");
    let (status, paid) = post(&fix.vtc, &request).await;
    assert_eq!(status, StatusCode::OK, "{paid}");
    assert_eq!(fix.vta.calls_of("pay").len(), 1);

    // Removed from the portal (a stop): the next portal payment has no device.
    let (status, gone) = fix
        .send(
            &k_b,
            "approvers/revoke",
            json!({ "approverDid": device.did }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{gone}");
    let (_, doc) = fix.send(&k_b, "pay", order("portal-b")).await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");
    assert!(
        doc.to_string().contains("enrol one from your wallet"),
        "{doc}"
    );

    // The last one removed: no new one for 72 hours, so a DID someone else
    // has taken cannot clear the member's devices and enrol its own.
    let (_, cooling) = post(
        &fix.vtc,
        &signed(&fix.member, &approvers("enrol/start"), json!({})).await,
    )
    .await;
    assert_eq!(
        tt_error_code(&cooling),
        "payments:enrollmentCoolingOff",
        "{cooling}"
    );
    assert!(
        cooling["payload"]["details"]["retryAfter"].is_string(),
        "{cooling}"
    );
    vtc_service::payment_approvers::age_last_removal_for_test(
        &fix.vtc.state,
        &fix.member.did,
        vtc_service::payment_approvers::COOLING_OFF_SECS,
    )
    .await
    .unwrap();

    // A removed device is never bound again.
    let (_, again) = enrol_payment_approver(&fix, &device).await;
    assert_eq!(
        tt_error_code(&again),
        "payments:approverAlreadyBound",
        "{again}"
    );
}

/// The notices `device` reads, signing as itself.
async fn notices_of(fix: &Fixture, device: &Party) -> (StatusCode, Value) {
    post(
        &fix.vtc,
        &signed(device, &approvers("notices"), json!({})).await,
    )
    .await
}

fn kinds(notices: &Value) -> Vec<(String, String)> {
    notices["payload"]["notices"]
        .as_array()
        .unwrap_or_else(|| panic!("notices: {notices}"))
        .iter()
        .map(|n| {
            (
                n["kind"].as_str().unwrap().to_string(),
                n["approverDid"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

#[tokio::test]
async fn a_second_payment_approver_waits_for_the_first_and_every_approver_is_told() {
    let fix = fixture().await;
    let first = Party::new();
    // The first is trust on first use.
    let (status, done) = enrol_payment_approver(&fix, &first).await;
    assert_eq!(status, StatusCode::OK, "{done}");

    // The second: the member's DID alone is not enough — held for the first.
    let second = Party::new();
    let (_, started) = post(
        &fix.vtc,
        &signed(&fix.member, &approvers("enrol/start"), json!({})).await,
    )
    .await;
    let s = &started["payload"];
    let st = statement(
        &second,
        json!({
            "purpose": "enrol", "subject": fix.member.did, "audience": s["audience"],
            "challenge": s["challenge"], "boundTo": s["enrollmentId"],
        }),
    )
    .await;
    let finish = signed(
        &fix.member,
        &approvers("enrol/finish"),
        json!({
            "enrollmentId": s["enrollmentId"], "approverDid": second.did,
            "label": "Laptop", "statement": st,
        }),
    )
    .await;
    let (_, held) = post(&fix.vtc, &finish).await;
    assert_eq!(tt_error_code(&held), "permissionDenied", "{held}");
    let asked = crate::common::second_party::step_up_request(&held)
        .unwrap_or_else(|| panic!("a step-up request: {held}"))
        .clone();
    // Offered to the first approver only, naming the device being added.
    let offered = asked.to_string();
    assert!(offered.contains(&first.did), "{asked}");
    assert!(
        held["payload"]["details"]["stepUpHandoff"].is_object(),
        "{held}"
    );

    // The first approver hears of it before anything is bound.
    let (status, heard) = notices_of(&fix, &first).await;
    assert_eq!(status, StatusCode::OK, "{heard}");
    assert_eq!(heard["payload"]["member"], json!(fix.member.did));
    assert_eq!(
        kinds(&heard),
        vec![
            ("enrolled".to_string(), first.did.clone()),
            ("enrollmentHeld".to_string(), second.did.clone()),
        ]
    );
    assert!(
        vtc_service::acl::approver::live_payment_approvers(&fix.vtc.state, &fix.member.did)
            .await
            .unwrap()
            .len()
            == 1
    );

    // The device being added cannot approve itself: it is not offered.
    let own = statement(
        &second,
        json!({
            "purpose": "stepUp", "subject": fix.member.did, "audience": TEST_VTC_DID,
            "challenge": asked["challenge"], "boundTo": asked["boundTo"],
        }),
    )
    .await;
    let answer = |st: Value| {
        json!({
            "subject": fix.member.did, "challenge": asked["challenge"], "decision": "approved",
            "evidence": { "kind": "approverSigned", "statement": st },
        })
    };
    let (_, refused) = post(
        &fix.vtc,
        &signed(&fix.member, APPROVE_RESPONSE, answer(own)).await,
    )
    .await;
    assert!(!tt_error_code(&refused).is_empty(), "{refused}");

    // A refused answer ends that step-up: the same request again asks afresh,
    // still of the first approver alone.
    let (_, held) = post(&fix.vtc, &finish).await;
    assert_eq!(tt_error_code(&held), "permissionDenied", "{held}");
    let asked = crate::common::second_party::step_up_request(&held)
        .unwrap_or_else(|| panic!("a step-up request: {held}"))
        .clone();
    let answer = |st: Value| {
        json!({
            "subject": fix.member.did, "challenge": asked["challenge"], "decision": "approved",
            "evidence": { "kind": "approverSigned", "statement": st },
        })
    };

    // The first approves; the same request again binds the second.
    let yes = statement(
        &first,
        json!({
            "purpose": "stepUp", "subject": fix.member.did, "audience": TEST_VTC_DID,
            "challenge": asked["challenge"], "boundTo": asked["boundTo"],
        }),
    )
    .await;
    let (status, ack) = post(
        &fix.vtc,
        &signed(&fix.member, APPROVE_RESPONSE, answer(yes)).await,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{ack}");
    let (status, bound) = post(&fix.vtc, &finish).await;
    assert_eq!(status, StatusCode::OK, "{bound}");
    assert_eq!(
        bound["payload"]["approver"]["approverDid"],
        json!(second.did)
    );

    // Both are told; the new one sees nothing from before it was enrolled.
    let (_, heard) = notices_of(&fix, &first).await;
    assert_eq!(
        kinds(&heard).last().unwrap(),
        &("enrolled".to_string(), second.did.clone())
    );
    let (_, own_view) = notices_of(&fix, &second).await;
    assert_eq!(
        kinds(&own_view),
        vec![("enrolled".to_string(), second.did.clone())]
    );
    // Paged by the last one seen.
    let last = heard["payload"]["notices"][2]["noticeId"].clone();
    let (_, after) = post(
        &fix.vtc,
        &signed(&first, &approvers("notices"), json!({ "after": last })).await,
    )
    .await;
    assert_eq!(after["payload"]["notices"], json!([]), "{after}");

    // Nobody else reads them: not the member, not a stranger.
    for who in [&fix.member, &Party::new()] {
        let (_, doc) = notices_of(&fix, who).await;
        assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");
    }
}

#[tokio::test]
async fn a_card_can_ask_the_members_device_for_their_own_payments() {
    let mut fix = fixture().await;
    let card = fix.enrol().await;
    fix.group_with_member().await;
    fix.open(&card).await;

    // `above` without an amount says nothing a device could check.
    let (_, doc) = fix
        .send(
            &fix.alice,
            "cards/limits",
            json!({ "cardId": card, "policy": policy(), "memberStepUp": { "mode": "above" } }),
        )
        .await;
    assert_eq!(tt_error_code(&doc), "malformedRequest", "{doc}");

    let (status, doc) = fix
        .through(
            "cards/limits",
            json!({
                "cardId": card, "policy": policy(),
                "memberStepUp": { "mode": "above", "above": { "amount": 1_000, "currency": "USD" } },
            }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert_eq!(
        doc["payload"]["card"]["memberStepUp"]["mode"],
        json!("above"),
        "{doc}"
    );
    // The member is shown what applies to them.
    let (_, mine) = fix.send(&fix.member, "mine", json!({})).await;
    assert_eq!(
        mine["payload"]["cards"][0]["memberStepUp"]["above"]["amount"],
        json!(1_000),
        "{mine}"
    );

    let order = |reference: &str, max: Option<u64>| {
        let mut o = json!({
            "cardId": card, "groupId": GROUP, "reference": reference,
            "target": "https://shop.example.com/item",
        });
        if let Some(m) = max {
            o["maxAmount"] = json!({ "amount": m, "currency": "USD" });
        }
        o
    };
    // Naming no ceiling is refused: the card asks for one.
    let (_, doc) = fix.send(&fix.member, "pay", order("own-a", None)).await;
    assert_eq!(tt_error_code(&doc), "payments:maxAmountRequired", "{doc}");
    // Below the amount: the member's DID pays alone.
    let (status, paid) = fix
        .send(&fix.member, "pay", order("own-b", Some(800)))
        .await;
    assert_eq!(status, StatusCode::OK, "{paid}");
    // Above it: the member's own step-up, and nothing sent to the VTA first.
    let before = fix.vta.calls_of("pay").len();
    let (_, doc) = fix
        .send(&fix.member, "pay", order("own-c", Some(2_500)))
        .await;
    assert_eq!(tt_error_code(&doc), "permissionDenied", "{doc}");
    assert_eq!(fix.vta.calls_of("pay").len(), before);

    // Turned off again, held for the other governor like any widening.
    let (status, doc) = fix
        .through(
            "cards/limits",
            json!({ "cardId": card, "policy": policy(), "memberStepUp": { "mode": "off" } }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    assert!(
        doc["payload"]["card"].get("memberStepUp").is_none(),
        "{doc}"
    );
    let (status, paid) = fix
        .send(&fix.member, "pay", order("own-d", Some(2_500)))
        .await;
    assert_eq!(status, StatusCode::OK, "{paid}");
}
