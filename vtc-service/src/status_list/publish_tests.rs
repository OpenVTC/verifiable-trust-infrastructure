//! The status list is signed when it changes and served as stored (decision
//! D7); while signing fails the last copy is served and the failure alerted
//! (decision D2, R6.2), but not past a bound (L2); a copy is bound to who
//! signed it (S2) and checked before it is served (L5).

use std::sync::Arc;

use affinidi_status_list::{DEFAULT_BITSTRING_SIZE, StatusPurpose};
use vta_sdk::key_assurance::KeyAssuranceLevel;

use super::*;
use crate::credentials::issuer::tests::{Answer, FakeVta, L2_DID, Level2};
use crate::credentials::{IssuanceContext, LocalSigner};
use crate::rooms::vta_storage::VtaChannel;
use crate::status_list::storage::{ensure_initial, store_state};
use crate::test_support::TestVtc;

const URL: &str = "https://vtc.example/v1/status-lists/revocation";

async fn flip(state: &AppState, index: usize) {
    let _guard = crate::status_list::storage::lock().await;
    let mut row = get_state(&state.status_lists_ks, StatusPurpose::Revocation)
        .await
        .unwrap()
        .unwrap();
    row.bits[index / 8] ^= 0x80 >> (index % 8);
    store_state(&state.status_lists_ks, &row).await.unwrap();
}

async fn provision(state: &AppState) {
    ensure_initial(
        &state.status_lists_ks,
        StatusPurpose::Revocation,
        URL.into(),
    )
    .await
    .unwrap();
}

async fn publish(state: &AppState) -> Outcome {
    publish_if_stale(state, StatusPurpose::Revocation)
        .await
        .unwrap()
}

async fn served(state: &AppState) -> String {
    serve(state, StatusPurpose::Revocation)
        .await
        .unwrap()
        .unwrap()
}

fn revocation_status(state: &AppState) -> PublicationStatus {
    state
        .status_list_publication
        .report()
        .into_iter()
        .find(|r| r.purpose == "revocation")
        .unwrap()
}

async fn level_2(vta: &Arc<FakeVta>, l2: &Level2) -> TestVtc {
    TestVtc::builder()
        .vtc_did(L2_DID)
        .with_credential_signer(l2.signer())
        .with_community_key_holder(vta.clone() as Arc<dyn VtaChannel>)
        .with_issuance(IssuanceContext::fixed_with_resolver(
            KeyAssuranceLevel::RoleSeparated,
            l2.resolver(),
        ))
        .build()
        .await
}

/// **Not re-signed per request, and a request never signs** (L4). Two reads
/// of an unchanged list serve the same stored bytes; a change is what the
/// publisher signs again.
#[tokio::test]
async fn an_unchanged_list_is_not_re_signed_per_get() {
    let tv = TestVtc::builder().with_signers(true).build().await;
    let state = &tv.state;
    provision(state).await;
    assert!(
        serve(state, StatusPurpose::Revocation)
            .await
            .unwrap()
            .is_none(),
        "a request does not sign"
    );

    assert_eq!(publish(state).await, Outcome::Signed);
    let first = served(state).await;
    let stored = stored_copy(&state.status_lists_ks, &StatusPurpose::Revocation)
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    assert_eq!(first, served(state).await, "the same bytes");
    assert_eq!(publish(state).await, Outcome::Current);
    let again = stored_copy(&state.status_lists_ks, &StatusPurpose::Revocation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored, again, "signed_at unchanged: nothing signed");

    flip(state, 3).await;
    assert_eq!(first, served(state).await, "a request serves, never signs");
    assert_eq!(publish(state).await, Outcome::Signed);
    assert_ne!(first, served(state).await, "a change is signed and served");
    assert!(revocation_status(state).current);
}

/// An allocation alone changes nothing published, and signs nothing.
#[test]
fn the_digest_covers_what_is_published_only() {
    let mut row = StatusListState::new(StatusPurpose::Revocation, URL.into());
    let before = list_digest(&row);
    row.assigned[7] = true;
    assert_eq!(list_digest(&row), before);
    row.bits[0] ^= 1;
    assert_ne!(list_digest(&row), before);
}

/// The copy's digest binds the signer: the same list under another binding
/// is another digest (S2).
#[test]
fn the_copy_digest_binds_the_signer() {
    let row = StatusListState::new(StatusPurpose::Revocation, URL.into());
    let list = list_digest(&row);
    let a = copy_digest(&list, &["issuer did:x".into(), "level 1".into()]);
    assert_ne!(
        a,
        copy_digest(&list, &["issuer did:x".into(), "level 2".into()])
    );
    assert_ne!(
        a,
        copy_digest(
            &list,
            &["issuer did:x".into(), "level 1".into(), "key k".into()]
        )
    );
}

#[test]
fn backoff_is_capped() {
    assert_eq!(backoff(1), BACKOFF_BASE);
    assert_eq!(backoff(2), BACKOFF_BASE * 2);
    assert_eq!(backoff(30), BACKOFF_CAP);
}

/// The VTA link's recovery wakes the publisher without resetting its backoff
/// (#3450 review, SHOULD 3): the waiting list may try now, and its failure
/// count — what the next backoff and the report are made from — stays.
#[test]
fn a_wake_brings_the_attempt_forward_and_keeps_the_backoff() {
    let publication = Publication::default();
    let purpose = PURPOSES[0].to_string();
    publication.record_failure(&purpose, "the VTA did not answer");
    publication.record_failure(&purpose, "the VTA did not answer");
    assert!(!publication.may_attempt(&purpose, Instant::now()));
    publication.wake();
    assert!(publication.may_attempt(&purpose, Instant::now()));
    let status = publication
        .report()
        .into_iter()
        .find(|p| p.purpose == purpose)
        .unwrap();
    assert_eq!(status.consecutive_failures, 2);
    assert!(status.failing_since.is_some());
    assert_eq!(
        publication.record_failure(&purpose, "again"),
        backoff(3),
        "the next failure backs off from where it was"
    );
}

/// **Before any look the publication is not current** (L3): nothing has
/// compared the stored copy with the list yet.
#[test]
fn nothing_is_current_before_a_look() {
    let publication = Publication::default();
    assert!(!publication.is_current());
    assert!(publication.report().iter().all(|r| !r.current));
}

/// **A rotation forces a new signature** (S2): the same list, signed by the
/// community's new key, is not the stored copy's binding.
#[tokio::test]
async fn a_rotation_re_signs_the_list() {
    let tv = TestVtc::builder().with_signers(true).build().await;
    provision(&tv.state).await;
    assert_eq!(publish(&tv.state).await, Outcome::Signed);
    assert_eq!(publish(&tv.state).await, Outcome::Current);
    let before = served(&tv.state).await;

    let mut rotated = tv.state.clone();
    let did = rotated
        .credential_signer
        .as_ref()
        .unwrap()
        .issuer_did()
        .to_string();
    rotated.credential_signer = Some(Arc::new(LocalSigner::from_ed25519_seed(did, &[0x5a; 32])));
    assert_eq!(publish(&rotated).await, Outcome::Signed);
    let after: serde_json::Value = serde_json::from_str(&served(&rotated).await).unwrap();
    let before: serde_json::Value = serde_json::from_str(&before).unwrap();
    assert_ne!(after["proof"], before["proof"], "signed by the new key");
}

/// **A raise forces a new signature** (S2): the copy signed at level 1 is not
/// current once the community is at level 2; the VTA signs it again.
#[tokio::test]
async fn a_raise_re_signs_the_list() {
    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Attest);
    let tv = level_2(&vta, &l2).await;
    provision(&tv.state).await;

    let mut at_level_1 = tv.state.clone();
    at_level_1.issuance = IssuanceContext::fixed(KeyAssuranceLevel::SingleKey);
    assert_eq!(publish(&at_level_1).await, Outcome::Signed);
    assert_eq!(vta.calls_to("vta/dids/attest"), 0);

    assert_eq!(publish(&tv.state).await, Outcome::Signed);
    assert_eq!(vta.calls_to("vta/dids/attest"), 1);
    let doc: serde_json::Value = serde_json::from_str(&served(&tv.state).await).unwrap();
    assert_eq!(doc["proof"]["verificationMethod"], l2.attestation.id);
}

/// **When the VTA is down** (level 2): the last signed copy is served, the
/// failure leaves the publication not current (it can go true again, R6.2),
/// the next attempt waits for its backoff, and nothing signs locally.
#[tokio::test]
async fn a_down_vta_serves_the_last_copy_and_alerts() {
    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Attest);
    let tv = level_2(&vta, &l2).await;
    let state = &tv.state;
    provision(state).await;

    assert_eq!(publish(state).await, Outcome::Signed);
    let first = served(state).await;
    assert_eq!(vta.calls_to("vta/dids/attest"), 1);
    let doc: serde_json::Value = serde_json::from_str(&first).unwrap();
    assert_eq!(doc["proof"]["verificationMethod"], l2.attestation.id);

    // Served again, looked at again: no second request to the VTA.
    served(state).await;
    assert_eq!(publish(state).await, Outcome::Current);
    assert_eq!(vta.calls_to("vta/dids/attest"), 1);

    vta.set(Answer::Down);
    flip(state, 9).await;
    assert_eq!(publish(state).await, Outcome::Failed);
    assert_eq!(
        served(state).await,
        first,
        "the last signed copy, never a local signature"
    );
    assert_eq!(vta.calls_to("vta/dids/attest"), 2);
    assert!(!state.status_list_publication.is_current());
    let revocation = revocation_status(state);
    assert!(!revocation.current);
    assert_eq!(revocation.consecutive_failures, 1);
    assert!(revocation.last_error.is_some());

    // Within the backoff, a look asks the VTA nothing.
    assert_eq!(publish(state).await, Outcome::Deferred);
    assert_eq!(vta.calls_to("vta/dids/attest"), 2);

    // Recovered: once a signature lands the signal goes true again.
    vta.set(Answer::Attest);
    state
        .status_list_publication
        .record_success("revocation", false);
    assert_eq!(publish(state).await, Outcome::Signed);
    assert!(revocation_status(state).current);
    assert_ne!(served(state).await, first);
}

/// **A stale list is not served forever** (L2): once the bits have been
/// unpublished for longer than the bound, the route answers 503 instead of a
/// copy that hides the change; a signature brings the list back.
#[tokio::test]
async fn an_unpublished_change_past_the_bound_is_withheld() {
    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Attest);
    let tv = level_2(&vta, &l2).await;
    let state = &tv.state;
    provision(state).await;
    assert_eq!(publish(state).await, Outcome::Signed);

    vta.set(Answer::Down);
    flip(state, 11).await;
    assert_eq!(publish(state).await, Outcome::Failed);
    served(state).await;

    backdate_unpublished(
        &state.status_lists_ks,
        &StatusPurpose::Revocation,
        SystemTime::now() - UNPUBLISHED_BOUND - Duration::from_secs(1),
    )
    .await;
    let err = serve(state, StatusPurpose::Revocation)
        .await
        .expect_err("withheld past the bound");
    assert!(matches!(
        err,
        AppError::ServiceError { status, .. } if status == axum::http::StatusCode::SERVICE_UNAVAILABLE
    ));

    vta.set(Answer::Attest);
    state
        .status_list_publication
        .record_success("revocation", false);
    assert_eq!(publish(state).await, Outcome::Signed);
    served(state).await;
    assert_eq!(
        unpublished_since(&state.status_lists_ks, &StatusPurpose::Revocation)
            .await
            .unwrap(),
        None,
        "a signature ends the unpublished time"
    );
}

/// **The bound survives a restart** (L-B): the change itself records when the
/// list fell behind, before any look, and a new process over the same store
/// (a fresh `Publication`) counts from that time, not from its own start. An
/// allocation alone records nothing.
#[tokio::test]
async fn the_unpublished_bound_survives_a_restart() {
    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Attest);
    let tv = level_2(&vta, &l2).await;
    let state = &tv.state;
    provision(state).await;
    assert_eq!(publish(state).await, Outcome::Signed);
    let ks = &state.status_lists_ks;
    let purpose = StatusPurpose::Revocation;
    assert_eq!(unpublished_since(ks, &purpose).await.unwrap(), None);

    // A reservation changes nothing published.
    crate::status_list::reserve(ks, purpose.clone())
        .await
        .unwrap();
    assert_eq!(unpublished_since(ks, &purpose).await.unwrap(), None);

    // A revocation with the VTA down: recorded by the write, no look needed.
    vta.set(Answer::Down);
    flip(state, 13).await;
    let since = unpublished_since(ks, &purpose)
        .await
        .unwrap()
        .expect("the change records when the list fell behind");
    assert_eq!(publish(state).await, Outcome::Failed);
    assert_eq!(
        unpublished_since(ks, &purpose).await.unwrap(),
        Some(since),
        "a later look keeps the first time"
    );

    // Past the bound, then a restart: a fresh publication over the same store.
    backdate_unpublished(
        ks,
        &purpose,
        SystemTime::now() - UNPUBLISHED_BOUND - Duration::from_secs(1),
    )
    .await;
    let mut restarted = state.clone();
    restarted.status_list_publication = Publication::default();
    assert_eq!(publish(&restarted).await, Outcome::Failed);
    let err = serve(&restarted, purpose.clone())
        .await
        .expect_err("still withheld after the restart");
    assert!(matches!(
        err,
        AppError::ServiceError { status, .. } if status == axum::http::StatusCode::SERVICE_UNAVAILABLE
    ));

    // Once signed, the list is served again and the time is gone.
    vta.set(Answer::Attest);
    restarted
        .status_list_publication
        .record_success("revocation", false);
    assert_eq!(publish(&restarted).await, Outcome::Signed);
    served(&restarted).await;
    assert_eq!(unpublished_since(ks, &purpose).await.unwrap(), None);
}

/// **A `GET` checks a stored copy once** (L-C): the verdict is kept for that
/// copy, and any rewrite of it — here only its credential — is checked again.
#[tokio::test]
async fn the_copy_check_is_kept_per_stored_copy() {
    let tv = TestVtc::builder().with_signers(true).build().await;
    let state = &tv.state;
    provision(state).await;
    assert_eq!(publish(state).await, Outcome::Signed);
    let first = serve_copy(state, StatusPurpose::Revocation)
        .await
        .unwrap()
        .unwrap();
    let key = copy_key(&StatusPurpose::Revocation);
    let checked = |raw: Vec<u8>, copy: &SignedCopy| CheckedCopy {
        digest: copy.digest.clone(),
        stored: Sha256::digest(&raw).into(),
        capacity: DEFAULT_BITSTRING_SIZE,
    };
    let raw = state
        .status_lists_ks
        .get_raw(key.clone())
        .await
        .unwrap()
        .unwrap();
    let copy: SignedCopy = serde_json::from_slice(&raw).unwrap();
    assert!(
        state
            .status_list_publication
            .already_checked("revocation", &checked(raw, &copy)),
        "the verdict is kept"
    );
    assert_eq!(
        serve_copy(state, StatusPurpose::Revocation)
            .await
            .unwrap()
            .unwrap(),
        first,
        "the same bytes and tag"
    );

    // The same digest beside another credential: checked again, refused.
    let mut forged = copy.clone();
    forged.credential = forged.credential.replace("revocation", "suspension");
    state.status_lists_ks.insert(key, &forged).await.unwrap();
    assert!(serve(state, StatusPurpose::Revocation).await.is_err());
}

/// **The served copy is checked against its digest** (L5): an older
/// credential written beside the current digest is not served.
#[tokio::test]
async fn a_copy_that_does_not_match_its_digest_is_not_served() {
    let tv = TestVtc::builder().with_signers(true).build().await;
    let state = &tv.state;
    provision(state).await;
    assert_eq!(publish(state).await, Outcome::Signed);
    let old = served(state).await;
    flip(state, 5).await;
    assert_eq!(publish(state).await, Outcome::Signed);

    let mut copy = stored_copy(&state.status_lists_ks, &StatusPurpose::Revocation)
        .await
        .unwrap()
        .unwrap();
    copy.credential = old;
    state
        .status_lists_ks
        .insert(copy_key(&StatusPurpose::Revocation), &copy)
        .await
        .unwrap();
    assert!(serve(state, StatusPurpose::Revocation).await.is_err());
}

/// A list with no signed copy yet and a VTA that is down has nothing to
/// serve: `None`, the route's 503 — never a locally signed list.
#[tokio::test]
async fn nothing_signed_yet_serves_nothing() {
    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Down);
    let tv = level_2(&vta, &l2).await;
    provision(&tv.state).await;
    assert_eq!(publish(&tv.state).await, Outcome::Failed);
    assert!(
        serve(&tv.state, StatusPurpose::Revocation)
            .await
            .unwrap()
            .is_none()
    );
    assert!(!tv.state.status_list_publication.is_current());
}

/// **A reader without the lock records the unpublished time only if the list
/// is still behind, and never moves it later** (L3). A `GET` (or the
/// publisher's first look) that saw the list behind, but finds under the lock
/// a copy of the list as it stands, writes nothing: the race where a copy
/// landed, and its time was removed, between the reader's look and its write.
/// A time already recorded is answered as is, never replaced by a later one.
#[tokio::test]
async fn a_look_records_the_unpublished_time_only_while_behind() {
    let tv = TestVtc::builder().with_signers(true).build().await;
    let state = &tv.state;
    provision(state).await;
    assert_eq!(publish(state).await, Outcome::Signed);
    let ks = &state.status_lists_ks;
    let purpose = StatusPurpose::Revocation;

    // The copy describes the list: a stale "behind" records nothing.
    assert_eq!(note_behind_checked(ks, &purpose).await.unwrap(), None);
    assert_eq!(unpublished_since(ks, &purpose).await.unwrap(), None);

    // Behind, with a time recorded: that time stands, never a later one.
    flip(state, 17).await;
    let whole_secs = (SystemTime::now() - Duration::from_secs(60))
        .duration_since(SystemTime::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let earlier = SystemTime::UNIX_EPOCH + Duration::from_secs(whole_secs);
    backdate_unpublished(ks, &purpose, earlier).await;
    assert_eq!(
        note_behind_checked(ks, &purpose).await.unwrap(),
        Some(earlier)
    );
    assert_eq!(note_behind(ks, &purpose).await.unwrap(), earlier);
    assert_eq!(
        unpublished_since(ks, &purpose).await.unwrap(),
        Some(earlier)
    );

    // Behind, with none recorded (a restore): the look records one.
    ks.remove(unpublished_key(&purpose)).await.unwrap();
    let noted = note_behind_checked(ks, &purpose)
        .await
        .unwrap()
        .expect("still behind");
    assert!(unpublished_since(ks, &purpose).await.unwrap().is_some());
    assert!(noted > earlier);
}
