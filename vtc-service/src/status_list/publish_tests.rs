//! The status list is signed when it changes and served as stored (decision
//! D7); while signing fails the last copy is served and the failure alerted
//! (decision D2, R6.2).

use std::sync::Arc;

use affinidi_status_list::StatusPurpose;
use vta_sdk::key_assurance::KeyAssuranceLevel;

use super::*;
use crate::credentials::IssuanceContext;
use crate::credentials::issuer::tests::{Answer, FakeVta, L2_DID, Level2};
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

/// **Not re-signed per request.** Two reads of an unchanged list serve the
/// same stored bytes; a change is what signs again.
#[tokio::test]
async fn an_unchanged_list_is_not_re_signed_per_get() {
    let tv = TestVtc::builder().with_signers(true).build().await;
    let state = &tv.state;
    ensure_initial(
        &state.status_lists_ks,
        StatusPurpose::Revocation,
        URL.into(),
    )
    .await
    .unwrap();

    let first = serve(state, StatusPurpose::Revocation)
        .await
        .unwrap()
        .unwrap();
    let stored = stored_copy(&state.status_lists_ks, &StatusPurpose::Revocation)
        .await
        .unwrap()
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let second = serve(state, StatusPurpose::Revocation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(first, second, "the same bytes, not a fresh signature");
    assert_eq!(
        publish_if_stale(state, StatusPurpose::Revocation)
            .await
            .unwrap(),
        Outcome::Current
    );
    let again = stored_copy(&state.status_lists_ks, &StatusPurpose::Revocation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(stored, again, "signed_at unchanged: nothing signed");

    flip(state, 3).await;
    let third = serve(state, StatusPurpose::Revocation)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(first, third, "a change is signed and served");
    assert!(state.status_list_publication.is_current());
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

#[test]
fn backoff_is_capped() {
    assert_eq!(backoff(1), BACKOFF_BASE);
    assert_eq!(backoff(2), BACKOFF_BASE * 2);
    assert_eq!(backoff(30), BACKOFF_CAP);
}

/// **When the VTA is down** (level 2): the last signed copy is served, the
/// failure leaves the publication not current (it can go true again, R6.2),
/// the next attempt waits for its backoff, and nothing signs locally.
#[tokio::test]
async fn a_down_vta_serves_the_last_copy_and_alerts() {
    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Attest);
    let tv = TestVtc::builder()
        .vtc_did(L2_DID)
        .with_credential_signer(l2.signer())
        .with_community_key_holder(vta.clone() as Arc<dyn VtaChannel>)
        .with_issuance(IssuanceContext::fixed_with_resolver(
            KeyAssuranceLevel::RoleSeparated,
            l2.resolver(),
        ))
        .build()
        .await;
    let state = &tv.state;
    ensure_initial(
        &state.status_lists_ks,
        StatusPurpose::Revocation,
        URL.into(),
    )
    .await
    .unwrap();

    let first = serve(state, StatusPurpose::Revocation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(vta.calls_to("vta/dids/attest"), 1);
    let doc: serde_json::Value = serde_json::from_str(&first).unwrap();
    assert_eq!(doc["proof"]["verificationMethod"], l2.attestation.id);

    // Served again: no second request to the VTA.
    serve(state, StatusPurpose::Revocation).await.unwrap();
    assert_eq!(vta.calls_to("vta/dids/attest"), 1);

    vta.set(Answer::Down);
    flip(state, 9).await;
    let served = serve(state, StatusPurpose::Revocation)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        served, first,
        "the last signed copy, never a local signature"
    );
    assert_eq!(vta.calls_to("vta/dids/attest"), 2);
    assert!(!state.status_list_publication.is_current());
    let report = state.status_list_publication.report();
    let revocation = report.iter().find(|r| r.purpose == "revocation").unwrap();
    assert!(!revocation.current);
    assert_eq!(revocation.consecutive_failures, 1);
    assert!(revocation.last_error.is_some());

    // Within the backoff, a request asks the VTA nothing.
    assert_eq!(
        publish_if_stale(state, StatusPurpose::Revocation)
            .await
            .unwrap(),
        Outcome::Deferred
    );
    assert_eq!(vta.calls_to("vta/dids/attest"), 2);

    // Recovered: once a signature lands the signal goes true again.
    vta.set(Answer::Attest);
    state
        .status_list_publication
        .record_success("revocation", false);
    assert_eq!(
        publish_if_stale(state, StatusPurpose::Revocation)
            .await
            .unwrap(),
        Outcome::Signed
    );
    assert!(state.status_list_publication.is_current());
    let served = serve(state, StatusPurpose::Revocation)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(served, first);
}

/// A list with no signed copy yet and a VTA that is down has nothing to
/// serve: `None`, the route's 503 — never a locally signed list.
#[tokio::test]
async fn nothing_signed_yet_serves_nothing() {
    let l2 = Level2::new();
    let vta = FakeVta::new(&l2, Answer::Down);
    let tv = TestVtc::builder()
        .vtc_did(L2_DID)
        .with_credential_signer(l2.signer())
        .with_community_key_holder(vta as Arc<dyn VtaChannel>)
        .with_issuance(IssuanceContext::fixed_with_resolver(
            KeyAssuranceLevel::RoleSeparated,
            l2.resolver(),
        ))
        .build()
        .await;
    ensure_initial(
        &tv.state.status_lists_ks,
        StatusPurpose::Revocation,
        URL.into(),
    )
    .await
    .unwrap();
    assert!(
        serve(&tv.state, StatusPurpose::Revocation)
            .await
            .unwrap()
            .is_none()
    );
    assert!(!tv.state.status_list_publication.is_current());
}
