//! `vtc members reissue`: new membership credentials for every member after a key
//! rotation (`vtc_service::members::reissue`).
//!
//! Messaging does not run here, so nothing can be sent: these look at who is issued
//! to, and that a run that is stopped or fails goes on without issuing twice.
//! `member_push_didcomm` has one that arrives.

use std::sync::Arc;
use std::time::{Duration, SystemTime};

use affinidi_status_list::StatusPurpose;
use serde_json::{Value, json};
use vtc_service::acl::VtcRole;
use vtc_service::credentials::{
    CredentialStatusRef, Issuer, LocalSigner, RoleVacParams, VmcParams, build_role_vac, build_vmc,
};
use vtc_service::members::reissue::{self, Reason, Row, Run, State};
use vtc_service::members::{Member, get_member, store_member};
use vtc_service::server::AppState;
use vtc_service::status_list;
use vtc_service::test_support::TestVtc;

const VTC_DID: &str = "did:webvh:vtc.example.com:abc";
const PUBLIC_URL: &str = "https://vtc.example.com";
const DAY: Duration = Duration::from_secs(24 * 3600);

/// The key before the rotation, and the one after it. Both are `#key-0`.
fn keys() -> (Arc<LocalSigner>, Arc<LocalSigner>) {
    let key = |seed| Arc::new(LocalSigner::from_ed25519_seed(VTC_DID.into(), &[seed; 32]));
    (key(0xAA), key(0xBB))
}

async fn lists(state: &AppState) {
    for purpose in [StatusPurpose::Revocation, StatusPurpose::Suspension] {
        let url = format!("{PUBLIC_URL}/v1/status-lists/{purpose}");
        status_list::ensure_initial(&state.status_lists_ks, purpose, url)
            .await
            .unwrap();
    }
}

/// A VTC that holds the new key.
async fn community() -> TestVtc {
    let vtc = TestVtc::builder()
        .with_audit(true)
        .with_public_url(PUBLIC_URL)
        .with_credential_signer(keys().1)
        .build()
        .await;
    lists(&vtc.state).await;
    vtc
}

/// A member whose credentials `signer` made, valid for `validity`.
async fn member(
    vtc: &TestVtc,
    signer: &Arc<LocalSigner>,
    did: &str,
    validity: Duration,
    personhood: bool,
) -> Member {
    let state = &vtc.state;
    crate::common::signed::seed_role(vtc, did, VtcRole::Member, &[]).await;
    let (slot, list) =
        status_list::with_locked(&state.status_lists_ks, StatusPurpose::Revocation, |row| {
            let slot = status_list::allocate(row).expect("a free slot");
            Ok((slot, row.list_credential_id.clone()))
        })
        .await
        .unwrap();
    let mut then = state.clone();
    then.credential_signer = Some(signer.clone());
    let issuer = Issuer::of(&then).await.unwrap();
    let vmc = build_vmc(
        &issuer,
        VmcParams::new(did)
            .with_id(format!("urn:uuid:{}", uuid::Uuid::new_v4()))
            .with_status_ref(CredentialStatusRef::revocation(list, slot))
            .with_validity(validity)
            .with_personhood(personhood),
    )
    .await
    .unwrap();
    let vac = build_role_vac(
        &issuer,
        RoleVacParams::new(did, VtcRole::Member)
            .with_id(format!("urn:uuid:{}", uuid::Uuid::new_v4())),
    )
    .await
    .unwrap();
    let mut m = Member::fresh(did);
    m.status_list_index = Some(slot);
    m.personhood = personhood;
    m.record_issued_credentials(
        serde_json::to_value(vmc).unwrap(),
        serde_json::to_value(vac).unwrap(),
    );
    store_member(&state.members_ks, &m).await.unwrap();
    m
}

async fn start(vtc: &TestVtc) -> Run {
    let s = &vtc.state;
    let plan = reissue::plan(&s.members_ks, &s.community_ks, &keys().1)
        .await
        .unwrap();
    reissue::begin(&s.community_ks, &plan, SystemTime::now())
        .await
        .unwrap()
}

async fn row(vtc: &TestVtc, did: &str) -> Row {
    let ks = &vtc.state.community_ks;
    let run = reissue::current(ks).await.unwrap().unwrap();
    reissue::rows(ks, run.id)
        .await
        .unwrap()
        .into_iter()
        .find(|(d, _)| d == did)
        .expect("the member is in the run")
        .1
}

async fn held(vtc: &TestVtc, did: &str) -> Member {
    get_member(&vtc.state.members_ks, did)
        .await
        .unwrap()
        .unwrap()
}

fn verifies(signer: &LocalSigner, credential: &Option<Value>) -> bool {
    signer
        .verify(&serde_json::from_value(credential.clone().unwrap()).unwrap())
        .is_ok()
}

#[tokio::test]
async fn each_member_gets_what_they_are_due() {
    let vtc = community().await;
    let (old, new) = keys();
    let month = DAY * 30;
    let plain = member(&vtc, &old, "did:key:zPlain", month, false).await;
    let expired = member(
        &vtc,
        &old,
        "did:key:zExpired",
        Duration::from_secs(1),
        false,
    )
    .await;
    let revoked = member(&vtc, &old, "did:key:zRevoked", month, false).await;
    let person = member(&vtc, &old, "did:key:zPerson", DAY * 3, true).await;
    let lapsed = member(&vtc, &old, "did:key:zLapsed", Duration::from_secs(1), true).await;
    let joined = member(&vtc, &new, "did:key:zJoined", month, false).await;
    let left = member(&vtc, &old, "did:key:zLeft", month, false).await;
    status_list::with_locked(
        &vtc.state.status_lists_ks,
        StatusPurpose::Revocation,
        |list| {
            status_list::flip(list, revoked.status_list_index.unwrap(), true).unwrap();
            Ok(())
        },
    )
    .await
    .unwrap();

    let run = start(&vtc).await;
    assert_eq!((run.progress.open, run.progress.done), (6, 1));
    vtc_service::acl::delete_acl_entry(&vtc.state.acl_ks, &left.did)
        .await
        .unwrap();
    // Two seconds on, those made for one second have expired.
    let later = SystemTime::now() + Duration::from_secs(2);
    reissue::sweep(&vtc.state, later).await.unwrap();

    for before in [&plain, &expired, &person] {
        let after = held(&vtc, &before.did).await;
        assert_ne!(after.current_vmc_id, before.current_vmc_id);
        assert_eq!(after.status_list_index, before.status_list_index);
        assert_eq!(after.personhood, before.personhood);
        assert!(verifies(&new, &after.current_vmc), "{}", before.did);
        assert!(verifies(&new, &after.current_role_vac), "{}", before.did);
        // Nothing could be sent yet: the run goes on with this member.
        assert_eq!(row(&vtc, &before.did).await.state, State::Issued);
    }
    // A personhood mark is not extended, only signed again.
    let until = |m: &Member| {
        let text = m.current_vmc.as_ref().unwrap()["validUntil"]
            .as_str()
            .unwrap()
            .to_string();
        affinidi_time::parse_rfc3339(&text).unwrap()
    };
    let apart = vtc_service::clock::abs_diff(until(&held(&vtc, &person.did).await), until(&person));
    assert!(apart < Duration::from_secs(5), "{apart:?}");

    for (before, state) in [
        (&revoked, State::Missing(Reason::Revoked)),
        (&lapsed, State::Missing(Reason::PersonhoodExpired)),
        (&joined, State::Done),
        (&left, State::Left),
    ] {
        assert_eq!(row(&vtc, &before.did).await.state, state, "{}", before.did);
        assert_eq!(
            held(&vtc, &before.did).await.current_vmc_id,
            before.current_vmc_id,
            "{}",
            before.did
        );
    }

    let progress = reissue::current(&vtc.state.community_ks)
        .await
        .unwrap()
        .unwrap()
        .progress;
    assert_eq!((progress.open, progress.done, progress.missing), (3, 1, 2));
    assert!(progress.finished_at.is_none());

    // What an administrator reads.
    let admin = crate::common::signed::admin(&vtc).await;
    let task = "https://trusttasks.org/spec/vtc/registry/diagnostics/0.1";
    let (_, doc) = crate::common::signed::call(&vtc, &admin, task, json!({})).await;
    let shown = &doc["payload"]["ext"]["org.openvtc"]["memberReissue"];
    assert_eq!(shown["missing"], 2, "{doc}");
    assert!(
        shown["missingMembers"]
            .as_array()
            .unwrap()
            .contains(&json!({ "did": revoked.did, "reason": "revoked" })),
        "{doc}"
    );
}

#[tokio::test]
async fn nobody_is_issued_to_twice() {
    let vtc = community().await;
    let (old, _) = keys();
    let did = "did:key:zPlain";
    member(&vtc, &old, did, DAY, false).await;
    start(&vtc).await;
    let now = SystemTime::now();
    reissue::sweep(&vtc.state, now).await.unwrap();
    let first = held(&vtc, did).await.current_vmc_id;
    assert_eq!(row(&vtc, did).await.attempts, 1);

    // It waits before it tries again, and then sends what it issued.
    reissue::sweep(&vtc.state, now).await.unwrap();
    assert_eq!(row(&vtc, did).await.attempts, 1);
    reissue::sweep(&vtc.state, now + DAY).await.unwrap();
    assert_eq!(row(&vtc, did).await.attempts, 2);
    assert_eq!(held(&vtc, did).await.current_vmc_id, first);

    // Run again, the command takes them to be sent to, not to be issued to.
    let s = &vtc.state;
    let plan = reissue::plan(&s.members_ks, &s.community_ks, &keys().1)
        .await
        .unwrap();
    assert_eq!((plan.to_issue(), plan.to_send(), plan.current()), (0, 1, 0));
    let second = reissue::begin(&s.community_ks, &plan, now).await.unwrap();
    assert_eq!(second.progress.open, 1);
    reissue::sweep(&vtc.state, now).await.unwrap();
    assert_eq!(held(&vtc, did).await.current_vmc_id, first);

    // After 30 days without a way to send, the member is missing.
    reissue::sweep(&vtc.state, now + DAY * 31).await.unwrap();
    assert_eq!(
        row(&vtc, did).await.state,
        State::Missing(Reason::NotReached)
    );
    let run = reissue::current(&s.community_ks).await.unwrap().unwrap();
    assert!(run.progress.finished_at.is_some());
}

/// An old credential may have no id. It is replaced like any other, not sent again
/// and counted as done.
#[tokio::test]
async fn a_credential_without_an_id_is_replaced() {
    let vtc = community().await;
    let (old, new) = keys();
    let did = "did:key:zNoId";
    let mut m = member(&vtc, &old, did, DAY, false).await;
    m.current_vmc.as_mut().unwrap()["id"].take();
    m.current_vmc_id = None;
    store_member(&vtc.state.members_ks, &m).await.unwrap();

    start(&vtc).await;
    assert_eq!(row(&vtc, did).await.replaces, None);
    let now = SystemTime::now();
    reissue::sweep(&vtc.state, now).await.unwrap();
    let after = held(&vtc, did).await;
    assert!(after.current_vmc_id.is_some());
    assert!(verifies(&new, &after.current_vmc));

    reissue::sweep(&vtc.state, now + DAY).await.unwrap();
    assert_eq!(held(&vtc, did).await.current_vmc_id, after.current_vmc_id);
}

/// Who could not be issued to is not reported as somebody who was.
#[tokio::test]
async fn a_member_never_issued_to_is_reported_as_such() {
    let vtc = community().await;
    let did = "did:key:zPlain";
    let before = member(&vtc, &keys().0, did, DAY, false).await;
    start(&vtc).await;
    // Without its status list the VTC can issue nothing.
    let lists = &vtc.state.status_lists_ks;
    for (key, _) in lists.prefix_iter_raw(Vec::new()).await.unwrap() {
        lists.remove(key).await.unwrap();
    }
    let now = SystemTime::now();
    reissue::sweep(&vtc.state, now).await.unwrap();
    assert_eq!(row(&vtc, did).await.state, State::Waiting);
    reissue::sweep(&vtc.state, now + DAY * 31).await.unwrap();
    assert_eq!(
        row(&vtc, did).await.state,
        State::Missing(Reason::NotIssued)
    );
    assert_eq!(held(&vtc, did).await.current_vmc_id, before.current_vmc_id);

    // Running the command again takes them again.
    let s = &vtc.state;
    let plan = reissue::plan(&s.members_ks, &s.community_ks, &keys().1)
        .await
        .unwrap();
    assert_eq!(plan.to_issue(), 1);
}

/// A role change that is written after the new credentials were signed, and before
/// they are recorded, stands: nothing is recorded, and the next try has the new role.
#[tokio::test]
async fn a_role_change_during_a_reissue_stands() {
    let vtc = community().await;
    let (old, new) = keys();
    let (state, did) = (&vtc.state, "did:key:zMoves");
    let before = member(&vtc, &old, did, DAY, false).await;
    start(&vtc).await;
    let now = SystemTime::now();

    // Whoever holds this lock writes the member row.
    let moving = vtc_service::members::storage::edit_lock().await;
    let sweep = reissue::sweep(state, now);
    tokio::pin!(sweep);
    let early = tokio::time::timeout(Duration::from_millis(200), &mut sweep).await;
    assert!(early.is_err(), "{early:?}");

    // What a role change writes.
    crate::common::signed::seed_role(&vtc, did, VtcRole::Moderator, &[]).await;
    let issuer = Issuer::of(state).await.unwrap();
    let moderator = build_role_vac(
        &issuer,
        RoleVacParams::new(did, VtcRole::Moderator)
            .with_id(format!("urn:uuid:{}", uuid::Uuid::new_v4())),
    )
    .await
    .unwrap();
    let mut moved = held(&vtc, did).await;
    moved.record_role_vec(serde_json::to_value(moderator).unwrap());
    store_member(&state.members_ks, &moved).await.unwrap();
    drop(moving);
    sweep.await.unwrap();

    let after = held(&vtc, did).await;
    assert_eq!(after.current_role_vac, moved.current_role_vac);
    assert_eq!(after.current_vmc_id, before.current_vmc_id);
    let waits = row(&vtc, did).await;
    assert_eq!((waits.state, waits.attempts), (State::Waiting, 1));

    reissue::sweep(state, now + DAY / 2).await.unwrap();
    let after = held(&vtc, did).await;
    assert_ne!(after.current_vmc_id, before.current_vmc_id);
    assert!(verifies(&new, &after.current_vmc));
    assert!(verifies(&new, &after.current_role_vac));
    let role = |m: &Member| m.current_role_vac.as_ref().unwrap()["credentialSubject"].clone();
    assert_ne!(after.current_role_vac_id, moved.current_role_vac_id);
    assert_eq!(role(&after), role(&moved));
    assert_ne!(role(&after), role(&before));
}

/// Between `vtc keys refresh` and `vtc members reissue`, an administrator reads that the
/// second is missing, until it was run or nobody needs it any more.
#[tokio::test]
async fn a_reissue_that_is_due_is_shown_until_it_is_run() {
    async fn due(vtc: &TestVtc) -> Value {
        let admin = crate::common::signed::admin(vtc).await;
        let task = "https://trusttasks.org/spec/vtc/registry/diagnostics/0.1";
        let (_, doc) = crate::common::signed::call(vtc, &admin, task, json!({})).await;
        let ours = &doc["payload"]["ext"]["org.openvtc"];
        assert!(ours.is_object(), "{doc}");
        ours["memberReissueDue"].clone()
    }
    // As `vtc keys refresh` notes it, for the key of `seed`.
    async fn note(vtc: &TestVtc, seed: u8) {
        let key = ed25519_dalek::SigningKey::from_bytes(&[seed; 32]).verifying_key();
        let did = affinidi_crypto::did_key::ed25519_pub_to_did_key(&key.to_bytes());
        let key = did.strip_prefix("did:key:").unwrap();
        let ks = &vtc.state.community_ks;
        ks.insert("member-reissue-due", &vec![key]).await.unwrap();
    }

    let vtc = community().await;
    let (old, new) = keys();
    member(&vtc, &old, "did:key:zBefore", 30 * DAY, false).await;
    assert_eq!(due(&vtc).await, Value::Null);
    // A refresh that stopped before the key was in place.
    note(&vtc, 0xCC).await;
    assert_eq!(due(&vtc).await, Value::Null);

    note(&vtc, 0xBB).await;
    reissue::check_due(&vtc.state).await.unwrap();
    assert_eq!(due(&vtc).await, true);
    start(&vtc).await;
    assert_eq!(due(&vtc).await, Value::Null);

    // Every member has renewed since: the next start forgets it.
    let vtc = community().await;
    member(&vtc, &new, "did:key:zRenewed", 30 * DAY, false).await;
    note(&vtc, 0xBB).await;
    assert_eq!(due(&vtc).await, true);
    reissue::check_due(&vtc.state).await.unwrap();
    assert_eq!(due(&vtc).await, Value::Null);
}
