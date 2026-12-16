//! The A5 acceptance tests (docs/05-design-notes/hcp-tasks.md) for the
//! provider's half: `hcp/grants/revoke`, who is told, and the notice's record
//! and end. The delivery itself (the push engine's schedule, a fresh document
//! per attempt) is tested in `vti-common`'s `trust_task_push` and through the
//! spine in `vta-service`. Every refusal test asserts the wire code, the typed
//! error and the audit row.

use std::sync::Arc;

use serde_json::json;
use std::time::{Duration, SystemTime};
use trust_tasks_rs::StandardCode;

use crate::check::verify_grant;
use crate::ctx::{ManagementAuthority, RequestOrigin, Transport, Vid};
use crate::error::{HcpError, InvalidTokenCause, NotPermittedCause, RefusalCode};
use crate::events::{EventOutcome, HcpEventKind, IndexRow};
use crate::model::{GrantId, NoticeId, NoticeState};
use crate::provider::{HcpProvider, IssuedGrant, NoticeAnswer, RevokeOutcome};
use crate::tests::{
    ADMIN, AGENT, DeadSink, Harness, OTHER, admin_origin, agent_origin, issue, read_preferences,
};
use crate::wire::{entries_query, grants_revoke};
use crate::{StubHcp, VtaHcp};

fn revoke_uri() -> &'static str {
    <grants_revoke::Payload as trust_tasks_rs::Payload>::TYPE_URI
}

fn by(origin: &RequestOrigin) -> ManagementAuthority {
    ManagementAuthority::from_enrolled_admin(origin, &Vid::new(ADMIN)).unwrap()
}

async fn revoke(h: &Harness, grant_id: &str, now: SystemTime) -> Result<RevokeOutcome, HcpError> {
    let admin = admin_origin();
    let p: grants_revoke::Payload = serde_json::from_value(json!({ "grantId": grant_id })).unwrap();
    VtaHcp
        .revoke_grant(&h.ctx(&admin, now), &by(&admin), &p)
        .await
}

/// The agent queries under `issued`, so it holds a disclosed entry.
async fn disclose(h: &Harness, thread: &str, issued: &IssuedGrant, now: SystemTime) {
    let origin = agent_origin(thread);
    let ctx = h.ctx(&origin, now);
    let grant = verify_grant(&ctx, &issued.token, &read_preferences())
        .await
        .unwrap();
    let q: entries_query::Payload = serde_json::from_value(json!({
        "accessToken": issued.token.expose(),
        "purpose": crate::tests::PURPOSE,
        "query": "seat",
    }))
    .unwrap();
    StubHcp.query_entries(&ctx, &grant, &q).await.unwrap();
}

fn grant_id(issued: &IssuedGrant) -> String {
    issued.grant.grant_id.to_string()
}

async fn rows(h: &Harness, kind: HcpEventKind) -> Vec<IndexRow> {
    h.index()
        .await
        .into_iter()
        .filter(|r| r.event.kind == kind)
        .collect()
}

fn client_origin(vid: &str) -> RequestOrigin {
    RequestOrigin::new(
        Vid::new(vid),
        Some(Vid::new(vid)),
        Transport::Tsp,
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        None,
    )
}

/// A revoked grant, its client holding a disclosed entry: the notice owed.
async fn revoked_with_notice(
    h: &Harness,
    thread: &str,
    now: SystemTime,
) -> (IssuedGrant, NoticeId) {
    let issued = issue(h, thread, now).await;
    disclose(h, thread, &issued, now).await;
    let out = revoke(h, &grant_id(&issued), now).await.unwrap();
    assert!(out.revoked_now);
    let plan = out
        .notice
        .expect("a client holding a disclosed entry is told");
    (issued, plan.notice_id)
}

// ---- revoke -------------------------------------------------------------------

/// HCP 6.2.2, hcp.md §8: a revoke takes effect at once — the grant's tokens
/// are `hcp:invalidToken` — with one `grant.revoked`, and a notice planned to
/// the client's registered VID, recorded pending.
#[tokio::test]
async fn hcp_6_2_2_a_revoke_takes_effect_at_once_and_plans_one_notice() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-revoke", now).await;
    disclose(&h, "t-revoke", &issued, now).await;
    let out = revoke(&h, &grant_id(&issued), now).await.unwrap();
    assert!(out.revoked_now);
    let plan = out.notice.unwrap();
    assert_eq!(plan.recipient, Vid::new(AGENT));
    assert_eq!(plan.grant_id.as_str(), grant_id(&issued));
    let record = h.stores.notice(&plan.notice_id).await.unwrap().unwrap();
    assert_eq!(record.state, NoticeState::Pending { attempts: 0 });
    assert_eq!(rows(&h, HcpEventKind::GrantRevoked).await.len(), 1);

    let origin = agent_origin("t-revoke");
    let err = verify_grant(&h.ctx(&origin, now), &issued.token, &read_preferences())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::InvalidToken(InvalidTokenCause::Revoked)
    ));
}

/// Question 15: revoking a revoked grant succeeds with no second event and no
/// second notice; so does revoking an expired one, which needs neither.
#[tokio::test]
async fn hcp_question_15_a_repeat_or_expired_revoke_succeeds_with_no_event_or_notice() {
    let h = Harness::new();
    let now = crate::clock::now();
    let (issued, _) = revoked_with_notice(&h, "t-repeat", now).await;
    let again = revoke(&h, &grant_id(&issued), now).await.unwrap();
    assert!(!again.revoked_now);
    assert!(again.notice.is_none());
    assert_eq!(rows(&h, HcpEventKind::GrantRevoked).await.len(), 1);
    assert_eq!(h.stores.notices().await.unwrap().len(), 1);

    let expired = issue(&h, "t-expired", now).await;
    disclose(&h, "t-expired", &expired, now).await;
    let out = revoke(&h, &grant_id(&expired), now + Duration::from_hours(5))
        .await
        .unwrap();
    assert!(!out.revoked_now && out.notice.is_none());
    assert_eq!(rows(&h, HcpEventKind::GrantRevoked).await.len(), 1);
}

/// Question 15: an unknown `grantId` is `permissionDenied`, with the one
/// message and a row, and changes nothing.
#[tokio::test]
async fn hcp_question_15_an_unknown_grant_is_permission_denied() {
    let h = Harness::new();
    let err = revoke(&h, GrantId::mint().as_str(), crate::clock::now())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        HcpError::NotPermitted(NotPermittedCause::UnknownGrant)
    ));
    assert_eq!(
        err.refusal(revoke_uri()).code(),
        RefusalCode::Standard(StandardCode::PermissionDenied)
    );
    let row = rows(&h, HcpEventKind::GrantRevoked).await.pop().unwrap();
    assert_eq!(row.event.outcome, EventOutcome::Denied);
    assert_eq!(
        row.event.refusal.as_deref(),
        Some("NotPermitted(UnknownGrant)")
    );
    assert!(h.stores.notices().await.unwrap().is_empty());
}

/// HCP 6.2.1: a revoke is never refused for want of an audit row; the
/// tombstone stands and the notice is still planned.
#[tokio::test]
async fn hcp_6_2_1_a_revoke_succeeds_with_the_audit_trail_down() {
    let mut h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-dead", now).await;
    disclose(&h, "t-dead", &issued, now).await;
    h.audit = Arc::new(DeadSink);
    let out = revoke(&h, &grant_id(&issued), now).await.unwrap();
    assert!(out.revoked_now);
    assert!(out.notice.is_some());
    assert!(
        h.stores
            .tombstone(&GrantId::new(grant_id(&issued)))
            .await
            .unwrap()
            .is_some()
    );
}

/// `hcp/grants/revoked`, "When a notice is sent": a client holding no entry
/// disclosed under the grant is not told.
#[tokio::test]
async fn hcp_6_2_3_a_client_holding_no_disclosed_entry_is_not_notified() {
    let h = Harness::new();
    let now = crate::clock::now();
    let issued = issue(&h, "t-quiet", now).await;
    let out = revoke(&h, &grant_id(&issued), now).await.unwrap();
    assert!(out.revoked_now);
    assert!(out.notice.is_none());
    assert!(h.stores.notices().await.unwrap().is_empty());
}

// ---- the notice's end -----------------------------------------------------------

/// hcp.md §8: the client's acknowledgement ends the notice `delivered` and
/// records `revocation.notified` once; a second acknowledgement changes
/// nothing, and one from another VID is ignored.
#[tokio::test]
async fn hcp_6_2_3_the_clients_acknowledgement_records_revocation_notified_once() {
    let h = Harness::new();
    let now = crate::clock::now();
    let (_, notice) = revoked_with_notice(&h, "t-ack", now).await;
    let p = VtaHcp;
    let stranger = client_origin(OTHER);
    p.notice_answered(&h.ctx(&stranger, now), &notice, NoticeAnswer::Acknowledged)
        .await
        .unwrap();
    assert!(matches!(
        h.stores.notice(&notice).await.unwrap().unwrap().state,
        NoticeState::Pending { .. }
    ));
    assert!(
        crate::notify::still_owed(&h.stores, &notice, now)
            .await
            .unwrap()
    );

    let client = client_origin(AGENT);
    for _ in 0..2 {
        p.notice_answered(&h.ctx(&client, now), &notice, NoticeAnswer::Acknowledged)
            .await
            .unwrap();
    }
    assert!(matches!(
        h.stores.notice(&notice).await.unwrap().unwrap().state,
        NoticeState::Delivered { .. }
    ));
    let notified = rows(&h, HcpEventKind::RevocationNotified).await;
    assert_eq!(notified.len(), 1);
    assert_eq!(notified[0].event.outcome, EventOutcome::Delivered);
    assert_eq!(notified[0].event.notice_id.as_ref(), Some(&notice));
    assert!(
        !crate::notify::still_owed(&h.stores, &notice, now)
            .await
            .unwrap()
    );
}

/// `hcp/grants/revoked`, "Errors": a non-retryable error from the client
/// abandons delivery, recorded once.
#[tokio::test]
async fn hcp_6_2_4_a_non_retryable_error_abandons_the_notice() {
    let h = Harness::new();
    let now = crate::clock::now();
    let (_, notice) = revoked_with_notice(&h, "t-refused", now).await;
    VtaHcp
        .notice_answered(
            &h.ctx(&client_origin(AGENT), now),
            &notice,
            NoticeAnswer::Refused,
        )
        .await
        .unwrap();
    assert!(matches!(
        h.stores.notice(&notice).await.unwrap().unwrap().state,
        NoticeState::Abandoned { .. }
    ));
    let notified = rows(&h, HcpEventKind::RevocationNotified).await;
    assert_eq!(notified.len(), 1);
    assert_eq!(notified[0].event.outcome, EventOutcome::Abandoned);
    assert!(
        !crate::notify::still_owed(&h.stores, &notice, now)
            .await
            .unwrap()
    );
}

/// The suite's 24-hour bound: a notice unanswered 24 hours after its first
/// attempt is no longer owed and is abandoned, recorded once; a late
/// acknowledgement does not turn it into a delivery.
#[tokio::test]
async fn hcp_6_2_4_a_notice_unanswered_for_24_hours_is_abandoned() {
    let h = Harness::new();
    let now = crate::clock::now();
    let (_, notice) = revoked_with_notice(&h, "t-silent", now).await;
    let later = now + Duration::from_hours(24);
    assert!(
        crate::notify::still_owed(&h.stores, &notice, later - Duration::from_secs(1))
            .await
            .unwrap()
    );
    assert!(
        !crate::notify::still_owed(&h.stores, &notice, later)
            .await
            .unwrap()
    );
    let vta = client_origin("did:example:vta");
    assert_eq!(
        crate::notify::expire_due(&h.ctx(&vta, later))
            .await
            .unwrap(),
        1
    );
    assert_eq!(
        crate::notify::expire_due(&h.ctx(&vta, later))
            .await
            .unwrap(),
        0
    );
    VtaHcp
        .notice_answered(
            &h.ctx(&client_origin(AGENT), later),
            &notice,
            NoticeAnswer::Acknowledged,
        )
        .await
        .unwrap();
    let notified = rows(&h, HcpEventKind::RevocationNotified).await;
    assert_eq!(notified.len(), 1);
    assert_eq!(notified[0].event.outcome, EventOutcome::Abandoned);
}

/// HCP 6.2.4, the operator's half: a notice that ends abandoned — refused by
/// the client, or unanswered for 24 hours — raises the abandonment alert once,
/// labelled by its cause, however often the end is reached again; a delivered
/// notice raises none.
#[test]
fn hcp_6_2_4_an_abandoned_notice_alerts_the_operator_once() {
    use metrics_util::debugging::{DebugValue, DebuggingRecorder};

    let recorder = DebuggingRecorder::new();
    let snapshotter = recorder.snapshotter();
    metrics::with_local_recorder(&recorder, || {
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .expect("runtime")
            .block_on(async {
                let h = Harness::new();
                let now = crate::clock::now();
                let agent = client_origin(AGENT);

                let (_, told) = revoked_with_notice(&h, "t-alert-told", now).await;
                VtaHcp
                    .notice_answered(&h.ctx(&agent, now), &told, NoticeAnswer::Acknowledged)
                    .await
                    .unwrap();

                let (_, refused) = revoked_with_notice(&h, "t-alert-refused", now).await;
                for _ in 0..2 {
                    VtaHcp
                        .notice_answered(&h.ctx(&agent, now), &refused, NoticeAnswer::Refused)
                        .await
                        .unwrap();
                }

                revoked_with_notice(&h, "t-alert-silent", now).await;
                let later = now + Duration::from_hours(24);
                let vta = client_origin("did:example:vta");
                for _ in 0..2 {
                    crate::notify::expire_due(&h.ctx(&vta, later))
                        .await
                        .unwrap();
                }
            });
    });

    let mut by_cause: Vec<(String, u64)> = snapshotter
        .snapshot()
        .into_vec()
        .into_iter()
        .filter(|(key, _, _, _)| key.key().name() == crate::notify::NOTICES_ABANDONED_METRIC)
        .map(|(key, _, _, value)| {
            let cause = key
                .key()
                .labels()
                .find(|l| l.key() == "cause")
                .map(|l| l.value().to_string())
                .unwrap_or_default();
            let DebugValue::Counter(n) = value else {
                panic!("the abandonment metric is not a counter: {value:?}");
            };
            (cause, n)
        })
        .collect();
    by_cause.sort();
    assert_eq!(
        by_cause,
        vec![("refused".to_string(), 1), ("unanswered".to_string(), 1)]
    );
}

/// hcp.md §10: a restore ends every grant it brought back live, so a
/// revocation made after the backup was taken cannot come back undone. An
/// already-revoked grant keeps its own tombstone, an expired one is left as it
/// ended, and a re-run (a restore that died part-way) ends nothing more.
#[tokio::test]
async fn hcp_10_a_restore_ends_every_restored_live_grant() {
    let h = Harness::new();
    let now = crate::clock::now();
    let live = GrantId::new(grant_id(&issue(&h, "t-restore-live", now).await));
    let revoked = grant_id(&issue(&h, "t-restore-revoked", now).await);
    revoke(&h, &revoked, now).await.unwrap();
    let revoked = GrantId::new(revoked);
    let before = h.stores.tombstone(&revoked).await.unwrap().unwrap();

    let later = now + Duration::from_mins(5);
    assert_eq!(
        crate::revoke::end_restored_grants(&h.stores, later)
            .await
            .unwrap(),
        1
    );
    let tomb = h.stores.tombstone(&live).await.unwrap().unwrap();
    assert_eq!(tomb.revoked_at, later);
    assert_eq!(tomb.revoked_by.as_str(), crate::revoke::RESTORE_REVOKER);
    assert_eq!(
        h.stores
            .tombstone(&revoked)
            .await
            .unwrap()
            .unwrap()
            .revoked_at,
        before.revoked_at,
        "the person's own revocation stands"
    );
    assert_eq!(
        crate::revoke::end_restored_grants(&h.stores, later)
            .await
            .unwrap(),
        0,
        "idempotent"
    );

    let expired = GrantId::new(grant_id(&issue(&h, "t-restore-expired", now).await));
    let ends = h
        .stores
        .grant(&expired)
        .await
        .unwrap()
        .unwrap()
        .expires_at()
        .expect("a V0 grant expires");
    assert_eq!(
        crate::revoke::end_restored_grants(&h.stores, ends)
            .await
            .unwrap(),
        0,
        "an expired grant has already ended"
    );
    assert!(h.stores.tombstone(&expired).await.unwrap().is_none());
}

/// hcp.md §10: the first boot after a restore records one `grant.revoked` per
/// grant the restore ended, as the VTA, with no notice; none for a grant the
/// person revoked (an expired one is never ended: the test above), none twice,
/// and a failed chain write leaves the grant for the next boot rather than
/// marking it done.
#[tokio::test]
async fn hcp_10_a_restore_s_ended_grants_are_recorded_once() {
    let mut h = Harness::new();
    let now = crate::clock::now();
    let live = grant_id(&issue(&h, "t-rr-live", now).await);
    let revoked = grant_id(&issue(&h, "t-rr-revoked", now).await);
    revoke(&h, &revoked, now).await.unwrap();
    let restored_at = now + Duration::from_mins(5);
    assert_eq!(
        crate::revoke::end_restored_grants(&h.stores, restored_at)
            .await
            .unwrap(),
        1,
        "only the live grant is ended; the revoked one keeps its own tombstone"
    );
    let before = rows(&h, HcpEventKind::GrantRevoked).await.len();

    // The sink is down at the first boot: nothing is recorded, nothing indexed.
    let live_sink = std::mem::replace(&mut h.audit, Arc::new(DeadSink));
    let vta = client_origin("did:example:vta");
    let err = crate::revoke::record_restore_revocations(&h.ctx(&vta, restored_at))
        .await
        .expect_err("a chain that cannot take the row stops the pass");
    assert!(matches!(err, HcpError::AuditUnavailable), "{err:?}");
    assert_eq!(rows(&h, HcpEventKind::GrantRevoked).await.len(), before);

    // The next boot records it, once.
    h.audit = live_sink;
    assert_eq!(
        crate::revoke::record_restore_revocations(&h.ctx(&vta, restored_at))
            .await
            .unwrap(),
        1
    );
    let revoked_rows = rows(&h, HcpEventKind::GrantRevoked).await;
    assert_eq!(revoked_rows.len(), before + 1);
    let row = revoked_rows.last().unwrap();
    assert_eq!(
        row.event.grant_id.as_ref().map(GrantId::to_string),
        Some(live.clone())
    );
    assert_eq!(row.event.outcome, EventOutcome::Success);
    assert_eq!(row.event.client.as_ref().map(Vid::as_str), Some(AGENT));
    assert_eq!(row.actor, "did:example:vta");
    assert_eq!(
        crate::revoke::record_restore_revocations(&h.ctx(&vta, restored_at))
            .await
            .unwrap(),
        0,
        "a re-run records nothing more"
    );
    assert!(
        rows(&h, HcpEventKind::RevocationNotified).await.is_empty(),
        "a restore sends no notice"
    );
    assert!(
        h.stores.notices().await.unwrap().is_empty(),
        "nor schedules one"
    );
}

/// Each signed attempt is counted on the pending notice.
#[tokio::test]
async fn hcp_8_each_attempt_is_counted_on_the_pending_notice() {
    let h = Harness::new();
    let (_, notice) = revoked_with_notice(&h, "t-count", crate::clock::now()).await;
    for _ in 0..3 {
        crate::notify::attempted(&h.stores, &notice, crate::clock::now())
            .await
            .unwrap();
    }
    assert_eq!(
        h.stores.notice(&notice).await.unwrap().unwrap().state,
        NoticeState::Pending { attempts: 3 }
    );
}

/// `hcp/disclosures/summary` 0.2's delivery fields: each attempt counts and
/// stamps its time, and clears the last outcome until it settles; a settled
/// attempt records its evidence, also after the notice ended.
#[tokio::test]
async fn question_76_each_attempt_and_its_outcome_are_recorded_on_the_notice() {
    use crate::model::DeliveryEvidence;
    let h = Harness::new();
    let (_, notice) = revoked_with_notice(&h, "t-delivery", crate::clock::now()).await;
    let fresh = h.stores.notice(&notice).await.unwrap().unwrap();
    assert_eq!(fresh.delivery.attempts, 0);
    assert!(fresh.delivery.last_attempt_at.is_none() && fresh.delivery.last_outcome.is_none());

    let at = crate::clock::now();
    crate::notify::attempted(&h.stores, &notice, at)
        .await
        .unwrap();
    crate::notify::attempt_settled(&h.stores, &notice, DeliveryEvidence::Collected)
        .await
        .unwrap();
    let record = h.stores.notice(&notice).await.unwrap().unwrap();
    assert_eq!(record.delivery.attempts, 1);
    assert_eq!(record.delivery.last_attempt_at, Some(at));
    assert_eq!(
        record.delivery.last_outcome,
        Some(DeliveryEvidence::Collected)
    );

    crate::notify::attempted(&h.stores, &notice, crate::clock::now())
        .await
        .unwrap();
    let record = h.stores.notice(&notice).await.unwrap().unwrap();
    assert_eq!(record.delivery.attempts, 2);
    assert!(record.delivery.last_outcome.is_none(), "unsettled again");
}

/// Review L5: a pending notice no push carries is handed back to be queued
/// again — not while the revoke's own first attempt may still be queueing,
/// not while a push carries it, not once it has ended, and not past its 24
/// hours, which still run from the first attempt.
#[tokio::test]
async fn hcp_8_a_notice_no_push_carries_is_queued_again_until_its_24_hours() {
    let h = Harness::new();
    let at = crate::clock::now();
    let (_, notice) = revoked_with_notice(&h, "t-unsent", at).await;
    let first_attempt_at = h
        .stores
        .notice(&notice)
        .await
        .unwrap()
        .unwrap()
        .first_attempt_at;
    let none = |_: &NoticeId| false;
    let unsent = |now| crate::notify::unsent(&h.stores, now, none);

    assert!(
        unsent(at).await.unwrap().is_empty(),
        "the first attempt's own grace"
    );
    let later = at + Duration::from_mins(5);
    let plans = unsent(later).await.unwrap();
    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].notice_id, notice);
    assert_eq!(
        plans[0].gives_up_at,
        crate::notify::gives_up_at(first_attempt_at),
        "the 24 hours run from the first attempt"
    );
    assert!(
        crate::notify::unsent(&h.stores, later, |n| n == &notice)
            .await
            .unwrap()
            .is_empty(),
        "a push carries it"
    );
    assert!(
        unsent(crate::notify::gives_up_at(first_attempt_at))
            .await
            .unwrap()
            .is_empty(),
        "nothing after 24 hours"
    );

    VtaHcp
        .notice_answered(
            &h.ctx(&client_origin(AGENT), later),
            &notice,
            NoticeAnswer::Acknowledged,
        )
        .await
        .unwrap();
    assert!(unsent(later).await.unwrap().is_empty(), "acknowledged");
}

/// Review I2: the hash of a token whose grant has ended — revoked, or past its
/// `expiresAt` — is forgotten by the sweep, and the token still answers
/// `hcp:invalidToken`, exactly as an unknown token does; a live grant's token
/// is kept and still works.
#[tokio::test]
async fn hcp_6_2_2_an_ended_grants_token_hash_is_pruned_and_still_invalid() {
    let h = Harness::new();
    let now = crate::clock::now();
    let revoked = issue(&h, "t-prune-revoked", now).await;
    revoke(&h, &grant_id(&revoked), now).await.unwrap();
    let expiring = issue(&h, "t-prune-expired", now).await;
    let live = issue(&h, "t-prune-live", now).await;
    assert_eq!(h.stores.token_rows().await.unwrap().len(), 3);

    let removed = crate::check::sweep_ended_tokens(&h.stores, now)
        .await
        .unwrap();
    assert_eq!(removed, 1, "only the revoked grant's token");
    assert!(
        h.stores
            .token(&revoked.token.hash())
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        h.stores
            .token(&expiring.token.hash())
            .await
            .unwrap()
            .is_some()
    );
    verify_grant(
        &h.ctx(&agent_origin("t-prune-live"), now),
        &live.token,
        &read_preferences(),
    )
    .await
    .expect("a live grant's token is kept and still works");

    let expired_at = expiring.token_expires_at;
    assert_eq!(
        crate::check::sweep_ended_tokens(&h.stores, expired_at)
            .await
            .unwrap(),
        // The live grant was issued at the same instant, so it ends then too.
        2
    );
    assert!(h.stores.token_rows().await.unwrap().is_empty());

    let unknown = crate::token::AccessToken::mint();
    for (token, at) in [(&revoked.token, now), (&expiring.token, expired_at)] {
        let origin = agent_origin("t-prune");
        let err = verify_grant(&h.ctx(&origin, at), token, &read_preferences())
            .await
            .unwrap_err();
        assert!(matches!(
            err,
            HcpError::InvalidToken(InvalidTokenCause::Unknown)
        ));
        let never = verify_grant(&h.ctx(&origin, at), &unknown, &read_preferences())
            .await
            .unwrap_err();
        let uri = <entries_query::Payload as trust_tasks_rs::Payload>::TYPE_URI;
        assert_eq!(err.refusal(uri), never.refusal(uri), "as an unknown token");
        assert_eq!(
            err.refusal(uri),
            HcpError::InvalidToken(InvalidTokenCause::Revoked).refusal(uri),
            "as a revoked token answered before the prune"
        );
    }
}

/// HCP 8.2, 6.2.4, question 59: the `revocation.notified` row carries the
/// attempts the notice took and the latest `useUntil` among the copies
/// disclosed under the grant, so a person's app reads this grant's outcome
/// from the log; `hcp/audit/read` answers both in the event's `data`.
#[tokio::test]
async fn hcp_8_2_revocation_notified_carries_attempts_and_last_use_until() {
    let h = Harness::new();
    let now = crate::clock::now();
    let (issued, notice) = revoked_with_notice(&h, "t-data", now).await;
    for _ in 0..2 {
        crate::notify::attempted(&h.stores, &notice, crate::clock::now())
            .await
            .unwrap();
    }
    VtaHcp
        .notice_answered(
            &h.ctx(&client_origin(AGENT), now),
            &notice,
            NoticeAnswer::Acknowledged,
        )
        .await
        .unwrap();

    let gid = issued.grant.grant_id.to_string();
    let expected = rows(&h, HcpEventKind::ContextRead)
        .await
        .into_iter()
        .filter(|r| r.event.grant_id.as_ref().map(|g| g.as_str()) == Some(gid.as_str()))
        .filter_map(|r| r.event.use_until)
        .max();
    assert!(expected.is_some(), "the disclosure recorded its useUntil");

    let notified = rows(&h, HcpEventKind::RevocationNotified).await;
    assert_eq!(notified.len(), 1);
    let e = &notified[0].event;
    assert_eq!(e.outcome, EventOutcome::Delivered);
    assert_eq!(e.attempts, Some(2));
    assert_eq!(e.use_until, expected);

    let admin = client_origin(ADMIN);
    let json = crate::audit::event_json(&h.ctx(&admin, now), &by(&admin), &notified[0])
        .await
        .unwrap();
    assert_eq!(json["data"]["outcome"], "delivered");
    assert_eq!(json["data"]["attempts"], 2);
    assert!(json["data"]["lastUseUntil"].is_string());
}
