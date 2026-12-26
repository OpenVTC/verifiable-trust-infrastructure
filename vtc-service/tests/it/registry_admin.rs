//! Integration coverage for the trust-registry operator surface.
//!
//! `vtc/registry/sync-jobs/{list,retry}/0.2` and `vtc/registry/sync-jobs/discard/0.1`
//! as signed documents
//! through the full router stack — the document endpoint, the spine, the
//! signer's ACL row, handler, fjall.
//!
//! The eligibility rule is the thing worth pinning. Both this surface and the
//! offline `vtc sync-jobs` CLI refuse to move a row the reconciler still owns,
//! and they refuse in *different ways* — the CLI prints and skips, retry
//! reports a `skipped` entry, discard returns 409 — so a shared unit test
//! cannot cover it. These are the wire-level half.

use axum::http::StatusCode;
use serde_json::{Value, json};

use crate::common::signed::{admin, call, error_code, party_with_role};
use vtc_service::acl::VtcRole;

use vtc_service::registry::{SyncJob, SyncJobKind, SyncJobState, get_sync_job, store_sync_job};
use vtc_service::test_support::TestVtc;

const LIST: &str = "https://trusttasks.org/spec/vtc/registry/sync-jobs/list/0.2";
const RETRY: &str = "https://trusttasks.org/spec/vtc/registry/sync-jobs/retry/0.2";
const DISCARD: &str = "https://trusttasks.org/spec/vtc/registry/sync-jobs/discard/0.1";

/// `task` signed by an unrestricted administrator: the reply's status and
/// `payload` — the `#response` payload, or the `trust-task-error` one.
async fn send(vtc: &TestVtc, task: &str, payload: Value) -> (StatusCode, Value) {
    let admin = admin(vtc).await;
    let (status, doc) = call(vtc, &admin, task, payload).await;
    (status, doc["payload"].clone())
}

fn failed(kind: SyncJobKind, did: &str) -> SyncJob {
    let mut job = SyncJob::fresh(kind, did);
    job.state = SyncJobState::Failed;
    job.attempts = 17;
    job.last_attempted_at = Some(vti_rooms::clock::now());
    job.last_error = Some("registry rejected registry/record/put: unsupportedType".into());
    job
}

/// A failed job lists with the member DID in the clear and no `nextAttemptAt`
/// — the spec forbids giving a terminal row a schedule it does not have, and
/// the stored row keeps a stale one from its last backoff.
#[tokio::test]
async fn a_failed_job_lists_without_claiming_a_next_attempt() {
    let vtc = TestVtc::builder().build().await;

    let mut job = failed(SyncJobKind::PublishMember, "did:key:z6MkStranded");
    job.next_attempt_at = vti_rooms::clock::add(
        vti_rooms::clock::now(),
        std::time::Duration::from_secs(86400),
    );
    store_sync_job(&vtc.state.sync_queue_ks, &job)
        .await
        .unwrap();

    let (status, v) = send(&vtc, LIST, json!({ "state": "failed" })).await;
    assert_eq!(status, StatusCode::OK, "{v}");

    let items = v["items"].as_array().expect("items");
    assert_eq!(items.len(), 1, "{v}");
    assert_eq!(items[0]["memberDid"], "did:key:z6MkStranded");
    assert_eq!(items[0]["state"], "failed");
    assert_eq!(items[0]["kind"], "publishMember");
    assert!(
        items[0].get("nextAttemptAt").is_none(),
        "a failed job must not claim a schedule: {v}"
    );
    assert!(items[0]["purgeDueAt"].is_string(), "{v}");
}

/// Retry moves a failed row and the reconciler will dispatch it: the attempt
/// budget resets and the error clears, which is what `is_dispatchable` reads.
#[tokio::test]
async fn retry_requeues_a_failed_job() {
    let vtc = TestVtc::builder().build().await;

    let job = failed(SyncJobKind::PublishMember, "did:key:z6MkStranded");
    store_sync_job(&vtc.state.sync_queue_ks, &job)
        .await
        .unwrap();

    let (status, v) = send(&vtc, RETRY, json!({ "jobId": job.id.to_string() })).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["requeued"].as_array().unwrap().len(), 1, "{v}");
    assert_eq!(v["requeued"][0]["memberDid"], "did:key:z6MkStranded");
    assert!(v["skipped"].as_array().unwrap().is_empty(), "{v}");

    let back = get_sync_job(&vtc.state.sync_queue_ks, job.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back.state, SyncJobState::Pending);
    assert_eq!(back.attempts, 0);
    assert!(back.is_dispatchable(vti_rooms::clock::now()));
}

/// A job the reconciler still owns is reported, not moved — and not raised as
/// an error, so one ineligible row cannot defeat a bulk retry.
#[tokio::test]
async fn retry_reports_a_live_job_as_skipped_rather_than_failing() {
    let vtc = TestVtc::builder().build().await;

    let mut live = SyncJob::fresh(SyncJobKind::UpdateMember, "did:key:z6MkBusy");
    live.state = SyncJobState::InFlight;
    live.attempts = 3;
    store_sync_job(&vtc.state.sync_queue_ks, &live)
        .await
        .unwrap();

    let (status, v) = send(&vtc, RETRY, json!({ "jobId": live.id.to_string() })).await;
    assert_eq!(status, StatusCode::OK, "reported, not an error: {v}");
    assert!(v["requeued"].as_array().unwrap().is_empty(), "{v}");
    assert_eq!(v["skipped"][0]["reason"], "inFlight", "{v}");

    let back = get_sync_job(&vtc.state.sync_queue_ks, live.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back.attempts, 3, "untouched");
    assert_eq!(back.state, SyncJobState::InFlight);
}

/// A job that vanished between the operator reading the list and pressing the
/// button is `notFound` — an ordinary race, not a failure.
#[tokio::test]
async fn retry_reports_an_unknown_job_as_not_found() {
    let vtc = TestVtc::builder().build().await;

    let (status, v) = send(
        &vtc,
        RETRY,
        json!({ "jobId": uuid::Uuid::new_v4().to_string() }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["skipped"][0]["reason"], "notFound", "{v}");
}

/// `allFailed` moves every terminal row and leaves live ones alone.
#[tokio::test]
async fn retry_all_failed_moves_only_terminal_rows() {
    let vtc = TestVtc::builder().build().await;

    for i in 0..3 {
        let job = failed(SyncJobKind::PublishMember, &format!("did:key:z6MkDead{i}"));
        store_sync_job(&vtc.state.sync_queue_ks, &job)
            .await
            .unwrap();
    }
    let live = SyncJob::fresh(SyncJobKind::UpdateMember, "did:key:z6MkBusy");
    store_sync_job(&vtc.state.sync_queue_ks, &live)
        .await
        .unwrap();

    let (status, v) = send(&vtc, RETRY, json!({ "allFailed": true })).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["requeued"].as_array().unwrap().len(), 3, "{v}");
    assert!(v["skipped"].as_array().unwrap().is_empty(), "{v}");

    let back = get_sync_job(&vtc.state.sync_queue_ks, live.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back.attempts, 0, "the pending row was never a target");
    assert_eq!(back.state, SyncJobState::Pending);
}

/// Neither member is a well-formed request. The schema's `oneOf` is what stops
/// a client that dropped `jobId` from silently performing a bulk retry, so an
/// empty payload must be refused rather than defaulted.
#[tokio::test]
async fn retry_refuses_a_payload_naming_neither_target() {
    let vtc = TestVtc::builder().build().await;

    let job = failed(SyncJobKind::PublishMember, "did:key:z6MkStranded");
    store_sync_job(&vtc.state.sync_queue_ks, &job)
        .await
        .unwrap();

    let (_, v) = send(&vtc, RETRY, json!({})).await;
    assert_eq!(
        v["code"], "malformedRequest",
        "an empty payload must not be readable as 'retry everything': {v}"
    );

    let back = get_sync_job(&vtc.state.sync_queue_ks, job.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back.state, SyncJobState::Failed, "nothing moved");
}

/// Discard deletes a terminal row and names the member it cost.
#[tokio::test]
async fn discard_deletes_a_failed_job_and_names_the_member() {
    let vtc = TestVtc::builder().build().await;

    let job = failed(SyncJobKind::PublishMember, "did:key:z6MkStranded");
    store_sync_job(&vtc.state.sync_queue_ks, &job)
        .await
        .unwrap();

    let (status, v) = send(&vtc, DISCARD, json!({ "jobId": job.id.to_string() })).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(v["memberDid"], "did:key:z6MkStranded", "{v}");

    assert!(
        get_sync_job(&vtc.state.sync_queue_ks, job.id)
            .await
            .unwrap()
            .is_none(),
        "the row is gone",
    );
}

/// Discard refuses anything the reconciler still owns. Unlike retry it raises
/// rather than reports: the request names exactly one job, so there is no
/// partial outcome to describe.
#[tokio::test]
async fn discard_refuses_a_live_job() {
    let vtc = TestVtc::builder().build().await;

    let mut live = SyncJob::fresh(SyncJobKind::PublishMember, "did:key:z6MkBusy");
    live.state = SyncJobState::InFlight;
    store_sync_job(&vtc.state.sync_queue_ks, &live)
        .await
        .unwrap();

    let (_, v) = send(&vtc, DISCARD, json!({ "jobId": live.id.to_string() })).await;
    assert_eq!(v["code"], "taskFailed", "{v}");
    assert_eq!(v["details"]["reason"], "conflict", "{v}");

    assert!(
        get_sync_job(&vtc.state.sync_queue_ks, live.id)
            .await
            .unwrap()
            .is_some(),
        "the row survives",
    );
}

/// The whole surface is admin-gated. It names members in the clear and
/// re-asserts membership to a third party, so a member is not enough.
#[tokio::test]
async fn the_surface_requires_an_admin() {
    let vtc = TestVtc::builder().build().await;
    let member = party_with_role(&vtc, VtcRole::Member, &[]).await;
    for (task, payload) in [
        (LIST, json!({})),
        (RETRY, json!({ "allFailed": true })),
        (RETRY, json!({ "allWaiting": true })),
    ] {
        let (_, doc) = call(&vtc, &member, task, payload).await;
        assert_eq!(error_code(&doc), Some("permissionDenied"), "{doc}");
    }
}

/// A pending job waiting out its retry backoff.
fn backing_off(did: &str) -> SyncJob {
    let mut job = SyncJob::fresh(SyncJobKind::PublishMember, did);
    job.record_failure("registry timed out");
    job.next_attempt_at = vti_rooms::clock::add(
        vti_rooms::clock::now(),
        std::time::Duration::from_secs(2400),
    );
    job
}

/// 0.2's `allWaiting`: every backing-off job becomes due now with its attempt
/// budget reset, reported `from: pending`. A failed job and an in-flight one
/// are not "waiting" and are left alone.
#[tokio::test]
async fn retry_all_waiting_brings_backing_off_jobs_forward() {
    let vtc = TestVtc::builder().build().await;

    let waiting = backing_off("did:key:z6MkWaiting");
    let failed_job = failed(SyncJobKind::PublishMember, "did:key:z6MkFailed");
    let mut in_flight = SyncJob::fresh(SyncJobKind::PublishMember, "did:key:z6MkInFlight");
    in_flight.state = SyncJobState::InFlight;
    for job in [&waiting, &failed_job, &in_flight] {
        store_sync_job(&vtc.state.sync_queue_ks, job).await.unwrap();
    }

    let (status, v) = send(&vtc, RETRY, json!({ "allWaiting": true })).await;
    assert_eq!(status, StatusCode::OK, "{v}");
    assert_eq!(
        v["requeued"],
        json!([{
            "jobId": waiting.id.to_string(),
            "memberDid": "did:key:z6MkWaiting",
            "from": "pending",
        }]),
        "{v}"
    );
    assert_eq!(v["skipped"], json!([]), "{v}");

    let back = get_sync_job(&vtc.state.sync_queue_ks, waiting.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back.state, SyncJobState::Pending);
    assert_eq!(back.attempts, 0, "the budget resets");
    assert!(
        back.is_dispatchable(vti_rooms::clock::now()),
        "due on the next pass"
    );

    let failed_back = get_sync_job(&vtc.state.sync_queue_ks, failed_job.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        failed_back.state,
        SyncJobState::Failed,
        "allWaiting is not allFailed"
    );
}

/// An RTBF-batched job is held: no member of 0.2 releases it, and the answer
/// says why rather than leaving it out.
#[tokio::test]
async fn retry_never_releases_a_held_job() {
    let vtc = TestVtc::builder().build().await;

    let mut held = SyncJob::fresh(SyncJobKind::DeleteMember, "did:key:z6MkForgotten");
    held.rtbf_batched = true;
    held.next_attempt_at = vti_rooms::clock::add(
        vti_rooms::clock::now(),
        std::time::Duration::from_secs(72000),
    );
    store_sync_job(&vtc.state.sync_queue_ks, &held)
        .await
        .unwrap();

    for payload in [
        json!({ "allWaiting": true }),
        json!({ "jobId": held.id.to_string() }),
    ] {
        let (status, v) = send(&vtc, RETRY, payload).await;
        assert_eq!(status, StatusCode::OK, "{v}");
        assert_eq!(v["requeued"], json!([]), "{v}");
        assert_eq!(
            v["skipped"],
            json!([{ "jobId": held.id.to_string(), "reason": "held" }]),
            "{v}"
        );
    }

    let back = get_sync_job(&vtc.state.sync_queue_ks, held.id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(back.next_attempt_at, held.next_attempt_at, "still held");
}

/// By `jobId`, 0.2 takes a pending job and a failed one alike, says which each
/// was, and reports an in-flight or unknown job instead of failing.
#[tokio::test]
async fn retry_by_job_id_names_where_each_job_came_from() {
    let vtc = TestVtc::builder().build().await;

    let waiting = backing_off("did:key:z6MkWaiting");
    let failed_job = failed(SyncJobKind::PublishMember, "did:key:z6MkFailed");
    let mut in_flight = SyncJob::fresh(SyncJobKind::PublishMember, "did:key:z6MkInFlight");
    in_flight.state = SyncJobState::InFlight;
    for job in [&waiting, &failed_job, &in_flight] {
        store_sync_job(&vtc.state.sync_queue_ks, job).await.unwrap();
    }

    let (_, v) = send(&vtc, RETRY, json!({ "jobId": waiting.id.to_string() })).await;
    assert_eq!(v["requeued"][0]["from"], "pending", "{v}");
    let (_, v) = send(&vtc, RETRY, json!({ "jobId": failed_job.id.to_string() })).await;
    assert_eq!(v["requeued"][0]["from"], "failed", "{v}");
    let (_, v) = send(&vtc, RETRY, json!({ "jobId": in_flight.id.to_string() })).await;
    assert_eq!(v["skipped"][0]["reason"], "inFlight", "{v}");
    let unknown = "0d5b5c1e-3f0a-4a5e-9c1d-2b3a4c5d6e7f";
    let (_, v) = send(&vtc, RETRY, json!({ "jobId": unknown })).await;
    assert_eq!(v["skipped"][0]["reason"], "notFound", "{v}");
}

/// Two targets at once is ambiguous, so the schema refuses it before the
/// handler sees it.
#[tokio::test]
async fn retry_refuses_two_targets() {
    let vtc = TestVtc::builder().build().await;
    let (_, v) = send(
        &vtc,
        RETRY,
        json!({ "allFailed": true, "allWaiting": true }),
    )
    .await;
    assert_eq!(v["code"], "malformedRequest", "{v}");
}
