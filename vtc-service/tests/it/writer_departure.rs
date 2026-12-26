//! **VTI-ACL-074 – 079**, **VTI-VTC-055** — when a community administrator
//! departs, what it wrote is transferred or suspended, through the router.
//!
//! The departure batch itself (transfer, ineligible adopter, self-adoption,
//! cascade, atomicity) is `acl::departure` unit tests; here are the doors:
//! `acl/revoke/0.2`, `0.4` and `0.5`, `acl/suspended/list/0.1` and `0.2`,
//! `acl/suspended/re-establish/0.1`, the sweep (lapse and withdrawal), and the
//! refusal a suspended entry meets on every request.
//!
//! Two community administrators — `r` (requester, adopter) and `a` (the
//! departing writer) — and `d`, a moderator `a` wrote. With nobody else to
//! approve, removing `a` cools off; the cooling-off is set to zero so it lands
//! on `r`'s step-up.

use axum::http::StatusCode;
use serde_json::{Value, json};
use vtc_audit::AuditEvent;
use vti_rooms_dtg::test_support::Party;

use vtc_service::acl::{
    AdminAuthority, AdminRole, VtcAclEntry, VtcRole, get_acl_entry, store_acl_entry,
};
use vtc_service::test_support::TestVtc;

use crate::common::second_party::Gesturer;
use crate::common::signed::{error_code, post, signed};

const RP_ORIGIN: &str = "https://vtc.example.com";
const REVOKE_V0_2: &str = "https://trusttasks.org/spec/acl/revoke/0.2";
const REVOKE_V0_4: &str = "https://trusttasks.org/spec/acl/revoke/0.4";
const SUSPENDED_LIST: &str = "https://trusttasks.org/spec/acl/suspended/list/0.1";
const SUSPENDED_LIST_V0_2: &str = "https://trusttasks.org/spec/acl/suspended/list/0.2";
const REVOKE_V0_5: &str = "https://trusttasks.org/spec/acl/revoke/0.5";
const REESTABLISH: &str = "https://trusttasks.org/spec/acl/suspended/re-establish/0.1";
const ACL_LIST: &str = "https://trusttasks.org/spec/acl/list/0.3";

struct Fixture {
    vtc: TestVtc,
    gesturer: Gesturer,
    r: Party,
    a: Party,
    d: Party,
}

async fn fixture() -> Fixture {
    let vtc = TestVtc::builder()
        .with_public_url(RP_ORIGIN)
        .with_signers(true)
        .with_audit(true)
        .build()
        .await;
    vtc_service::policy::default::install_defaults(
        &vtc.state.policies_ks,
        &vtc.state.active_policies_ks,
    )
    .await
    .unwrap();
    vtc.state.config.write().await.acl.removal_cooling_off = 0;
    let (r, a, d) = (Party::new(), Party::new(), Party::new());
    let seed = async |p: &Party, admin: AdminAuthority, by: Option<&Party>| {
        let role = if admin.admin_role == Some(AdminRole::CommunityAdmin) {
            VtcRole::Admin
        } else {
            VtcRole::Member
        };
        let mut e = VtcAclEntry::new(p.did.clone(), role, admin, "did:key:vtc-install");
        e.created_at = 0;
        e.delegated_by = by.map(|b| b.did.clone());
        store_acl_entry(&vtc.state.acl_ks, &e).await.unwrap();
    };
    seed(&r, AdminAuthority::community_admin(), None).await;
    seed(&a, AdminAuthority::community_admin(), None).await;
    seed(&d, AdminAuthority::for_role(AdminRole::Moderator), Some(&a)).await;
    let mut gesturer = Gesturer::new();
    gesturer.enrol(&vtc, &r.did).await;
    Fixture {
        vtc,
        gesturer,
        r,
        a,
        d,
    }
}

async fn entry(fix: &Fixture, did: &str) -> Option<VtcAclEntry> {
    get_acl_entry(&fix.vtc.state.acl_ks, did).await.unwrap()
}

/// `r` sends `type_uri` with `payload`, answering its step-up.
async fn as_r(fix: &mut Fixture, type_uri: &str, payload: Value) -> (StatusCode, Value) {
    let doc = signed(&fix.r, type_uri, payload).await;
    fix.gesturer.send_through(&fix.vtc, &fix.r, &[], &doc).await
}

fn revoke_a(fix: &Fixture, disposition: Option<Value>) -> Value {
    let mut revocation = json!({ "kind": "entry" });
    if let Some(d) = disposition {
        revocation["disposition"] = d;
    }
    json!({ "subject": fix.a.did, "revocation": revocation, "reason": "stepping down" })
}

/// The reply is the declared refusal `name` (on the wire `<task>:<name>`).
fn assert_code(reply: &Value, name: &str) {
    let code = error_code(reply).unwrap_or_default();
    assert!(
        code.rsplit(':').next() == Some(name),
        "expected {name}: {reply}"
    );
}

async fn dependant_rows(fix: &Fixture) -> Vec<vtc_audit::AclDependantData> {
    fix.vtc
        .state
        .audit_ks
        .prefix_iter_raw(Vec::new())
        .await
        .unwrap()
        .into_iter()
        .filter_map(|(_, v)| serde_json::from_slice::<vtc_audit::AuditEnvelope>(&v).ok())
        .filter_map(|env| match env.event {
            AuditEvent::AclDependant(d) => Some(d),
            _ => None,
        })
        .collect()
}

/// VTI-ACL-076: `acl/revoke/0.2` cannot state a disposition, so an entry with
/// dependants is refused there, naming 0.4; `acl/revoke/0.4` without one is
/// `dispositionRequired`, and an adopter with no entry `adopterNotEntry`.
/// Nothing is removed by any of them.
#[tokio::test]
async fn vti_acl_076_a_removal_with_dependants_must_state_their_disposition() {
    let mut fix = fixture().await;
    let payload = revoke_a(&fix, None);
    let (_, reply) = as_r(&mut fix, REVOKE_V0_2, payload.clone()).await;
    assert!(
        reply.to_string().contains("acl/revoke/0.4"),
        "names the version that can state one: {reply}"
    );
    assert!(entry(&fix, &fix.a.did).await.is_some());

    let (_, reply) = as_r(&mut fix, REVOKE_V0_4, payload).await;
    assert_code(&reply, "dispositionRequired");
    assert!(entry(&fix, &fix.a.did).await.is_some());

    let stranger = Party::new();
    let payload = revoke_a(
        &fix,
        Some(json!({ "kind": "adopt", "adopter": stranger.did })),
    );
    let (_, reply) = as_r(&mut fix, REVOKE_V0_4, payload).await;
    assert_code(&reply, "adopterNotEntry");
    // A dependant cannot be named to adopt what its own writer wrote.
    let payload = revoke_a(&fix, Some(json!({ "kind": "adopt", "adopter": fix.d.did })));
    let (_, reply) = as_r(&mut fix, REVOKE_V0_4, payload).await;
    assert_code(&reply, "adopterNotEntry");
    assert!(entry(&fix, &fix.a.did).await.is_some());
    assert!(
        entry(&fix, &fix.d.did)
            .await
            .unwrap()
            .lineage
            .suspension
            .is_none()
    );
}

/// VTI-ACL-075 item 1, VTI-ACL-079: adopted by `r`, `d` stands on `r` and
/// keeps administering; the transfer is audited.
#[tokio::test]
async fn vti_acl_075_revoke_transfers_to_the_adopter() {
    let mut fix = fixture().await;
    let payload = revoke_a(&fix, Some(json!({ "kind": "adopt", "adopter": fix.r.did })));
    let (status, reply) = as_r(&mut fix, REVOKE_V0_4, payload).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let p = &reply["payload"];
    assert_eq!(p["entry"], Value::Null);
    assert_eq!(p["adopter"], json!(fix.r.did));
    assert_eq!(p["dependants"][0]["outcome"], "transferred", "{reply}");
    assert_eq!(p["dependants"][0]["dependant"]["subject"], json!(fix.d.did));
    assert!(entry(&fix, &fix.a.did).await.is_none());
    let d = entry(&fix, &fix.d.did).await.unwrap();
    assert_eq!(d.delegated_by.as_deref(), Some(fix.r.did.as_str()));
    assert_eq!(
        d.lineage.writer_entry,
        entry(&fix, &fix.r.did).await.unwrap().lineage.entry_id
    );
    assert!(d.is_administrator());
    let rows = dependant_rows(&fix).await;
    assert!(
        rows.iter()
            .any(|r| r.event == "transfer" && r.adopter.as_deref() == Some(fix.r.did.as_str())),
        "{rows:?}"
    );
}

/// VTI-ACL-075 item 2, VTI-ACL-077, VTI-ACL-078: suspended, `d` is refused on
/// every request; `r` sees it in `acl/suspended/list` and re-establishes it,
/// after which it administers again.
#[tokio::test]
async fn vti_acl_077_a_suspended_dependant_is_listed_and_re_established() {
    let mut fix = fixture().await;
    let payload = revoke_a(&fix, Some(json!({ "kind": "suspend" })));
    let (status, reply) = as_r(&mut fix, REVOKE_V0_4, payload).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(reply["payload"]["dependants"][0]["outcome"], "suspended");
    assert_eq!(
        reply["payload"]["dependants"][0]["suspension"]["cause"],
        "revoked"
    );

    // Suspended: refused, signed by its own key.
    let (_, refused) = post(&fix.vtc, &signed(&fix.d, ACL_LIST, json!({})).await).await;
    assert!(error_code(&refused).is_some(), "{refused}");

    // Listed for the administrator who could adopt it, and for nobody else.
    let (status, listed) = as_r(&mut fix, SUSPENDED_LIST, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let items = listed["payload"]["dependants"].as_array().unwrap().clone();
    assert_eq!(items.len(), 1, "{listed}");
    assert_eq!(items[0]["dependant"]["subject"], json!(fix.d.did));
    assert_eq!(items[0]["suspension"]["departed"], json!(fix.a.did));
    let (_, own) = post(&fix.vtc, &signed(&fix.d, SUSPENDED_LIST, json!({})).await).await;
    assert!(
        error_code(&own).is_some(),
        "a suspended entry adopts nothing: {own}"
    );

    // A stale version is refused and writes nothing.
    let version = entry(&fix, &fix.d.did).await.unwrap().lineage.version;
    let (d_did, a_did) = (fix.d.did.clone(), fix.a.did.clone());
    let re = |v: u64| {
        json!({
            "dependant": { "kind": "entry", "subject": d_did },
            "departed": a_did,
            "expectedVersion": v,
        })
    };
    let (_, stale) = as_r(&mut fix, REESTABLISH, re(version + 7)).await;
    assert_code(&stale, "versionConflict");
    assert!(
        entry(&fix, &fix.d.did)
            .await
            .unwrap()
            .lineage
            .suspension
            .is_some()
    );

    let (status, done) = as_r(&mut fix, REESTABLISH, re(version)).await;
    assert_eq!(status, StatusCode::OK, "{done}");
    assert_eq!(done["payload"]["adopter"], json!(fix.r.did));
    let d = entry(&fix, &fix.d.did).await.unwrap();
    assert!(d.lineage.suspension.is_none());
    assert!(d.is_administrator());
    let (status, ok) = post(&fix.vtc, &signed(&fix.d, ACL_LIST, json!({})).await).await;
    assert_eq!(status, StatusCode::OK, "{ok}");
    let events: Vec<String> = dependant_rows(&fix)
        .await
        .into_iter()
        .map(|r| r.event)
        .collect();
    assert!(events.contains(&"suspend".to_string()), "{events:?}");
    assert!(events.contains(&"reestablish".to_string()), "{events:?}");

    // Nothing is left to re-establish.
    let (_, again) = as_r(&mut fix, REESTABLISH, re(d.lineage.version)).await;
    assert_code(&again, "notFound");
}

/// VTI-ACL-074: a lapse is a departure. Before the sweep, `d` already confers
/// nothing (its writer is past its expiry); the sweep suspends it (`expired`);
/// unclaimed past its deadline it is withdrawn and audited.
#[tokio::test]
async fn vti_acl_074_a_lapse_suspends_and_an_unclaimed_dependant_is_withdrawn() {
    let fix = fixture().await;
    let state = &fix.vtc.state;
    let mut a = entry(&fix, &fix.a.did).await.unwrap();
    a.expires_at = Some(1);
    store_acl_entry(&state.acl_ks, &a).await.unwrap();

    // Until the sweep: standing on a lapsed writer, it confers nothing.
    let d = entry(&fix, &fix.d.did).await.unwrap();
    assert!(d.lineage.writer_departed && !d.is_administrator());

    let swept = vtc_service::acl::suspended::sweep(state).await.unwrap();
    assert_eq!(swept.lapsed, 1);
    let d = entry(&fix, &fix.d.did).await.unwrap();
    let s = d.lineage.suspension.clone().expect("suspended");
    assert_eq!(s.cause.as_str(), "expired");
    assert!(
        entry(&fix, &fix.a.did).await.is_some(),
        "a lapse keeps the entry"
    );
    // Not repeated.
    assert_eq!(
        vtc_service::acl::suspended::sweep(state)
            .await
            .unwrap()
            .lapsed,
        0
    );

    // Its deadline passes with nobody re-establishing it.
    let mut d = d;
    d.lineage.suspension.as_mut().unwrap().withdraw_after = 1;
    // Straight to the row: the store keeps a suspension as it was.
    state
        .acl_ks
        .insert(format!("acl:{}", fix.d.did), &d)
        .await
        .unwrap();
    let swept = vtc_service::acl::suspended::sweep(state).await.unwrap();
    assert_eq!(swept.withdrawn, 1);
    assert!(
        entry(&fix, &fix.d.did).await.is_none(),
        "not a member: removed"
    );
    assert!(
        dependant_rows(&fix)
            .await
            .iter()
            .any(|r| r.event == "withdraw"),
    );
}

const UPDATE: &str = "https://trusttasks.org/spec/acl/update/0.2";

/// VTI-ACL-074: "An amendment by another writer MUST NOT change that record."
/// `r` amends `d`; `d`'s writer is still `a`, so `a`'s departure reaches it.
#[tokio::test]
async fn vti_acl_074_an_amendment_by_another_admin_keeps_the_writer() {
    let mut fix = fixture().await;
    let a_id = entry(&fix, &fix.a.did).await.unwrap().lineage.entry_id;
    let d_did = fix.d.did.clone();
    let (status, reply) = as_r(
        &mut fix,
        UPDATE,
        json!({ "subject": d_did, "label": "renamed by r" }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let d = entry(&fix, &fix.d.did).await.unwrap();
    assert_eq!(d.label.as_deref(), Some("renamed by r"));
    assert_eq!(d.lineage.writer_entry, a_id, "still a's");

    let payload = revoke_a(&fix, Some(json!({ "kind": "suspend" })));
    let (status, reply) = as_r(&mut fix, REVOKE_V0_4, payload).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert!(
        entry(&fix, &fix.d.did)
            .await
            .unwrap()
            .lineage
            .suspension
            .is_some()
    );
}

/// VTI-ACL-077: only a re-establishment lifts a suspension. An update of a
/// suspended entry is refused (`entrySuspended`, a conflict: `acl/update/0.2`
/// declares no code for it) and the entry stays suspended.
#[tokio::test]
async fn vti_acl_077_updating_a_suspended_entry_is_refused() {
    let mut fix = fixture().await;
    let payload = revoke_a(&fix, Some(json!({ "kind": "suspend" })));
    let (status, reply) = as_r(&mut fix, REVOKE_V0_4, payload).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let before = entry(&fix, &fix.d.did).await.unwrap();
    let d_did = fix.d.did.clone();
    let (status, reply) = as_r(
        &mut fix,
        UPDATE,
        json!({ "subject": d_did, "label": "lift it" }),
    )
    .await;
    assert_ne!(status, StatusCode::OK, "{reply}");
    assert!(reply.to_string().contains("entrySuspended"), "{reply}");
    let after = entry(&fix, &fix.d.did).await.unwrap();
    assert!(after.lineage.suspension.is_some());
    assert_eq!(after.label, before.label);
    assert!(!after.is_administrator());
}

/// VTI-ACL-074: a lapse at `expiresAt` is a departure, so renewing the lapsed
/// writer before the sweep has run carries out the lapse first — `d` is
/// suspended (`expired`) and stays so once `a` is renewed.
#[tokio::test]
async fn vti_acl_074_renewing_a_lapsed_writer_does_not_revive_its_dependants() {
    let mut fix = fixture().await;
    let state = &fix.vtc.state;
    let mut a = entry(&fix, &fix.a.did).await.unwrap();
    a.expires_at = Some(1);
    store_acl_entry(&state.acl_ks, &a).await.unwrap();
    // A third administrator to approve the renewal.
    let c = Party::new();
    let mut ce = VtcAclEntry::new(
        c.did.clone(),
        VtcRole::Admin,
        AdminAuthority::community_admin(),
        "did:key:vtc-install",
    );
    ce.created_at = 0;
    store_acl_entry(&state.acl_ks, &ce).await.unwrap();

    let doc = signed(
        &fix.r,
        UPDATE,
        json!({ "subject": fix.a.did, "expiresAt": null }),
    )
    .await;
    let (status, reply) = fix
        .gesturer
        .send_through(&fix.vtc, &fix.r, &[&c], &doc)
        .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    let a = entry(&fix, &fix.a.did).await.unwrap();
    assert_eq!(a.expires_at, None, "renewed");
    let d = entry(&fix, &fix.d.did).await.unwrap();
    let s = d
        .lineage
        .suspension
        .clone()
        .expect("the lapse was carried out first");
    assert_eq!(s.cause.as_str(), "expired");
    assert!(!d.is_administrator());
}

/// VTI-ACL-078, CONVENTIONS §15 item 8 and §17: an operator's offline
/// removal of `a` is not a revocation, so `d` is suspended `removed`.
/// `acl/suspended/list/0.2` discloses it under that cause; 0.1, on AclEntry
/// 0.5, which cannot state it, omits it rather than show another.
#[tokio::test]
async fn vti_acl_078_a_removal_is_disclosed_as_removed_and_never_to_0_1_as_another() {
    let mut fix = fixture().await;
    let out = vtc_service::acl::departure::remove_offline(
        &fix.vtc.state.acl_ks,
        &fix.a.did,
        "vtc:acl-cli",
    )
    .await
    .unwrap();
    assert_eq!(out.len(), 1, "{out:?}");
    let s = entry(&fix, &fix.d.did)
        .await
        .unwrap()
        .lineage
        .suspension
        .expect("suspended");
    assert_eq!(s.cause.as_str(), "removed");

    let (status, listed) = as_r(&mut fix, SUSPENDED_LIST_V0_2, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    let items = listed["payload"]["dependants"].as_array().unwrap().clone();
    assert_eq!(items.len(), 1, "{listed}");
    assert_eq!(items[0]["dependant"]["subject"], json!(fix.d.did));
    assert_eq!(items[0]["suspension"]["cause"], "removed", "{listed}");

    let (status, old) = as_r(&mut fix, SUSPENDED_LIST, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{old}");
    assert_eq!(old["payload"]["dependants"], json!([]), "{old}");
}

/// `acl/revoke/0.5` is 0.4 on AclEntry 0.6: a revocation stating suspension
/// still suspends `revoked`.
#[tokio::test]
async fn vti_acl_078_revoke_0_5_still_suspends_revoked() {
    let mut fix = fixture().await;
    let payload = revoke_a(&fix, Some(json!({ "kind": "suspend" })));
    let (status, reply) = as_r(&mut fix, REVOKE_V0_5, payload).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert_eq!(
        reply["payload"]["dependants"][0]["suspension"]["cause"], "revoked",
        "{reply}"
    );
    let s = entry(&fix, &fix.d.did)
        .await
        .unwrap()
        .lineage
        .suspension
        .expect("suspended");
    assert_eq!(s.cause.as_str(), "revoked");
    let (_, listed) = as_r(&mut fix, SUSPENDED_LIST, json!({})).await;
    assert_eq!(
        listed["payload"]["dependants"][0]["suspension"]["cause"], "revoked",
        "a revocation is shown to 0.1 as it always was: {listed}"
    );
}
