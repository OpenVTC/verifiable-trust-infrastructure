//! The revocation notice, `hcp/grants/revoked` (task A5; hcp.md §8; the
//! suite's `hcp/grants/revoked` 0.1, "Delivery rules carried from HCP").
//!
//! This module owns the notice's **record** ([`NoticeRecord`], `hcp_notices`)
//! and its end; the spine owns its **delivery**. A revocation that owes a
//! notice returns a [`NoticePlan`]; the spine signs the first attempt (a
//! `threadId` equal to the `noticeId`) and pushes it through the push engine's
//! one retry loop, which makes every further attempt a fresh document and asks
//! [`still_owed`] before each. The notice ends once:
//!
//! - the client acknowledges it — the empty `#response`, from the VID the
//!   notice went to, on any attempt ([`NoticeAnswer::Acknowledged`]):
//!   `revocation.notified`, `delivered`. A mediator's hand-off or a delivery
//!   receipt is not an acknowledgement and never reaches here;
//! - the client refuses it with a non-retryable error ([`NoticeAnswer::Refused`]):
//!   `revocation.notified`, `abandoned`;
//! - 24 hours pass after the first attempt with neither ([`expire_due`]):
//!   `revocation.notified`, `abandoned`, and nothing more is sent.
//!
//! A first attempt that could not be queued at all (no VTA DID yet, a signing
//! failure, no transport) leaves a pending notice no push carries. The spine's
//! push sweep asks [`unsent`] for those and queues each again through the same
//! push engine, so the engine stays the one retry owner and the 24 hours still
//! run from the first attempt.
//!
//! Each records its event once, best effort (HCP 6.2.3): a notice is never
//! held up, or answered differently, for want of an audit row.

use chrono::{DateTime, Duration, Utc};

use crate::ctx::HcpCtx;
use crate::error::HcpError;
use crate::events::{self, EventOutcome, HcpEvent, HcpEventKind};
use crate::model::{DeliveryEvidence, GrantRecord, NoticeId, NoticeRecord, NoticeState};
use crate::policy::{NOTICE_GIVE_UP_AFTER, NOTICE_REQUEUE_AFTER};
use crate::provider::{NoticeAnswer, NoticePlan};

fn give_up_after() -> Duration {
    Duration::from_std(NOTICE_GIVE_UP_AFTER).unwrap_or(Duration::hours(24))
}

/// When a notice first sent at `first_attempt_at` is abandoned unanswered.
#[must_use]
pub fn gives_up_at(first_attempt_at: DateTime<Utc>) -> DateTime<Utc> {
    first_attempt_at + give_up_after()
}

/// The notice a revocation of `grant` owes, recorded `Pending`, or `None`
/// when its client is not told: it holds no entry disclosed under the grant,
/// or it registered no notice VID (`hcp/grants/revoked`, "When a notice is
/// sent").
pub async fn plan_notice(
    ctx: &HcpCtx<'_>,
    grant: &GrantRecord,
) -> Result<Option<NoticePlan>, HcpError> {
    if !crate::revoke::holds_disclosed_entries(ctx, grant).await? {
        return Ok(None);
    }
    let Some(registration) = ctx.stores().client(&grant.client).await? else {
        return Ok(None);
    };
    let record = NoticeRecord {
        notice_id: NoticeId::mint(),
        grant_id: grant.grant_id(),
        client: grant.client.clone(),
        notice_vid: registration.notice_vid.clone(),
        revoked_at: ctx.now(),
        first_attempt_at: ctx.now(),
        state: NoticeState::Pending { attempts: 0 },
        delivery: crate::model::NoticeDelivery::default(),
    };
    ctx.stores().put_notice(&record).await?;
    Ok(Some(plan_of(record)))
}

fn plan_of(record: NoticeRecord) -> NoticePlan {
    NoticePlan {
        gives_up_at: gives_up_at(record.first_attempt_at),
        notice_id: record.notice_id,
        grant_id: record.grant_id,
        recipient: record.notice_vid,
        revoked_at: record.revoked_at,
    }
}

fn requeue_after() -> Duration {
    Duration::from_std(NOTICE_REQUEUE_AFTER).unwrap_or(Duration::minutes(1))
}

/// Every notice still owed at `now` that no push carries (`in_flight` is
/// false for it), so the spine queues it again: pending, inside its 24 hours,
/// and planned at least [`NOTICE_REQUEUE_AFTER`] ago, so a revoke's own first
/// attempt, still being queued, is never doubled. Each plan's `gives_up_at`
/// is still 24 hours from the first attempt.
pub async fn unsent(
    stores: &crate::HcpStores,
    now: DateTime<Utc>,
    in_flight: impl Fn(&NoticeId) -> bool,
) -> Result<Vec<NoticePlan>, HcpError> {
    Ok(stores
        .notices()
        .await?
        .into_iter()
        .filter(|n| {
            matches!(n.state, NoticeState::Pending { .. })
                && now < gives_up_at(n.first_attempt_at)
                && now >= n.first_attempt_at + requeue_after()
                && !in_flight(&n.notice_id)
        })
        .map(plan_of)
        .collect())
}

/// Whether `notice` is still owed at `now`: pending, and inside its 24 hours.
/// The push engine asks before every attempt; `false` ends the push.
pub async fn still_owed(
    stores: &crate::HcpStores,
    notice: &NoticeId,
    now: DateTime<Utc>,
) -> Result<bool, HcpError> {
    Ok(stores.notice(notice).await?.is_some_and(|n| {
        matches!(n.state, NoticeState::Pending { .. }) && now < gives_up_at(n.first_attempt_at)
    }))
}

/// How many times a compare-and-set write of a notice is retried against
/// concurrent writers before giving up (each retry re-reads and re-decides).
const CAS_ATTEMPTS: usize = 8;

fn contended(notice: &NoticeId) -> HcpError {
    HcpError::Internal(format!("hcp notice {notice} kept changing under a write"))
}

/// Count one more attempt at a pending notice (for `hcp/disclosures/summary`
/// and the log); called as each attempt is signed. A compare-and-set, so a
/// count never writes back a notice an acknowledgement has just ended.
pub async fn attempted(
    stores: &crate::HcpStores,
    notice: &NoticeId,
    at: DateTime<Utc>,
) -> Result<(), HcpError> {
    for _ in 0..CAS_ATTEMPTS {
        let Some(read) = stores.notice_for_update(notice).await? else {
            return Ok(());
        };
        let NoticeState::Pending { attempts } = read.record.state else {
            return Ok(());
        };
        let mut record = read.record.clone();
        record.state = NoticeState::Pending {
            attempts: attempts.saturating_add(1),
        };
        // A record written before the delivery was kept counts on from the
        // attempts its state carries.
        record.delivery.attempts = record.delivery.attempts.max(attempts).saturating_add(1);
        record.delivery.last_attempt_at = Some(at);
        record.delivery.last_outcome = None;
        if stores.replace_notice(&read, &record).await? {
            return Ok(());
        }
    }
    Err(contended(notice))
}

/// Record what the push engine learnt of the latest attempt at `notice` once
/// it settled (`hcp/disclosures/summary` 0.2's `lastOutcome`). Kept whatever
/// the notice's state: an acknowledgement racing the settlement does not
/// erase the transport evidence.
pub async fn attempt_settled(
    stores: &crate::HcpStores,
    notice: &NoticeId,
    outcome: DeliveryEvidence,
) -> Result<(), HcpError> {
    for _ in 0..CAS_ATTEMPTS {
        let Some(read) = stores.notice_for_update(notice).await? else {
            return Ok(());
        };
        if read.record.delivery.last_outcome == Some(outcome) {
            return Ok(());
        }
        let mut record = read.record.clone();
        record.delivery.last_outcome = Some(outcome);
        if stores.replace_notice(&read, &record).await? {
            return Ok(());
        }
    }
    Err(contended(notice))
}

/// End the notice `read` as `state` if it is unchanged since it was read,
/// recording `revocation.notified` only when this write ended it: so the event
/// is recorded once, whichever of an acknowledgement, a refusal and the
/// 24-hour sweep gets there first. `false` when another writer changed it.
async fn end(
    ctx: &HcpCtx<'_>,
    read: &crate::store::Read<NoticeRecord>,
    state: NoticeState,
    outcome: EventOutcome,
    cause: EndCause,
) -> Result<bool, HcpError> {
    // HCP 8.2, 6.2.4: the event's data carries the attempts the notice took
    // and the latest `useUntil` among the copies disclosed under the grant,
    // so a person's app reads this grant's outcome from the log (question 59).
    let attempts = match read.record.state {
        NoticeState::Pending { attempts } => attempts,
        _ => 0,
    };
    let mut record = read.record.clone();
    record.state = state;
    if !ctx.stores().replace_notice(read, &record).await? {
        return Ok(false);
    }
    let last_use_until = match crate::revoke::last_use_until(ctx, &record.grant_id, &record.client)
        .await
    {
        Ok(at) => at,
        Err(e) => {
            // Best effort, as the row itself is: the outcome still lands.
            tracing::warn!(notice = %record.notice_id, error = %e, "could not read lastUseUntil for an hcp notice");
            None
        }
    };
    let mut event = HcpEvent::new(HcpEventKind::RevocationNotified, outcome)
        .with_notice(&record.notice_id)
        .with_grant(&record.grant_id)
        .with_client(&record.client)
        .with_attempts(attempts);
    if let Some(at) = last_use_until {
        event = event.with_use_until(at);
    }
    events::record_best_effort(ctx, &event).await;
    if matches!(outcome, EventOutcome::Abandoned) {
        alert_abandoned(&record, attempts, last_use_until, cause);
    }
    Ok(true)
}

/// Why a notice ended, for the abandonment alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EndCause {
    /// The client acknowledged it.
    Acknowledged,
    /// The client refused it with a non-retryable error.
    Refused,
    /// 24 hours passed after the first attempt with no answer.
    Unanswered,
}

impl EndCause {
    fn as_str(self) -> &'static str {
        match self {
            Self::Acknowledged => "acknowledged",
            Self::Refused => "refused",
            Self::Unanswered => "unanswered",
        }
    }
}

/// The counter [`alert_abandoned`] increments, labelled by `cause`
/// (`refused` | `unanswered`).
pub const NOTICES_ABANDONED_METRIC: &str = "hcp_notices_abandoned_total";

/// HCP 6.2.4: a revoked grant's client was not told. The person learns it from
/// `hcp/disclosures/summary` (`notification: abandoned`) and the
/// `revocation.notified` row; this tells the **operator**, once per notice,
/// whichever of a refusal and the 24-hour sweep ended it: a `warn!` carrying
/// `hcp_alert = "notice_abandoned"` and the notice, grant, client, attempts and
/// the last disclosed copy's `useUntil` (until when that client may still hold
/// usable context), and the [`NOTICES_ABANDONED_METRIC`] counter. Neither
/// carries a token or an entry's content.
fn alert_abandoned(
    record: &NoticeRecord,
    attempts: u32,
    last_use_until: Option<DateTime<Utc>>,
    cause: EndCause,
) {
    tracing::warn!(
        hcp_alert = "notice_abandoned",
        cause = cause.as_str(),
        notice = %record.notice_id,
        grant = %record.grant_id,
        client = %record.client,
        attempts,
        last_use_until = last_use_until.map(|t| t.to_rfc3339()).as_deref().unwrap_or("none"),
        "hcp revocation notice abandoned: the revoked grant's client was not told (HCP 6.2.4)"
    );
    metrics::counter!(NOTICES_ABANDONED_METRIC, "cause" => cause.as_str()).increment(1);
}

/// [`HcpProvider::notice_answered`](crate::HcpProvider::notice_answered) (A5):
/// the client's answer to an attempt at `notice`. Honoured only from the VID
/// the notice was sent to, and only while it is pending; anything else changes
/// nothing (a repeat acknowledgement, a stranger's, one after the 24 hours).
pub async fn notice_answered(
    ctx: &HcpCtx<'_>,
    notice: &NoticeId,
    answer: NoticeAnswer,
) -> Result<(), HcpError> {
    for _ in 0..CAS_ATTEMPTS {
        let Some(read) = ctx.stores().notice_for_update(notice).await? else {
            tracing::info!(notice = %notice, "answer to an unknown hcp notice — ignored");
            return Ok(());
        };
        let record = &read.record;
        if ctx.origin().sender() != &record.notice_vid {
            tracing::warn!(
                notice = %notice,
                sender = %ctx.origin().sender(),
                "answer to an hcp notice from a VID it was not sent to — ignored"
            );
            return Ok(());
        }
        if !matches!(record.state, NoticeState::Pending { .. }) {
            return Ok(());
        }
        let (state, outcome, cause) = if ctx.now() >= gives_up_at(record.first_attempt_at) {
            // Too late to count: it is abandoned, as `expire_due` records.
            (
                NoticeState::Abandoned {
                    at: gives_up_at(record.first_attempt_at),
                },
                EventOutcome::Abandoned,
                EndCause::Unanswered,
            )
        } else {
            let at = ctx.now();
            match answer {
                NoticeAnswer::Acknowledged => (
                    NoticeState::Delivered { at },
                    EventOutcome::Delivered,
                    EndCause::Acknowledged,
                ),
                NoticeAnswer::Refused => (
                    NoticeState::Abandoned { at },
                    EventOutcome::Abandoned,
                    EndCause::Refused,
                ),
                #[allow(unreachable_patterns)]
                _ => return Ok(()),
            }
        };
        if end(ctx, &read, state, outcome, cause).await? {
            return Ok(());
        }
    }
    Err(contended(notice))
}

/// Abandon every notice still pending 24 hours after its first attempt,
/// recording `revocation.notified` (`abandoned`) for each (HCP 6.2.4). Run by
/// the spine on the push engine's sweep: the engine has stopped sending by
/// then; this records the end. Returns how many this pass abandoned: a notice
/// answered meanwhile is left as its answer ended it.
pub async fn expire_due(ctx: &HcpCtx<'_>) -> Result<usize, HcpError> {
    let mut n = 0;
    for listed in ctx.stores().notices().await? {
        if !(matches!(listed.state, NoticeState::Pending { .. })
            && ctx.now() >= gives_up_at(listed.first_attempt_at))
        {
            continue;
        }
        for _ in 0..CAS_ATTEMPTS {
            let Some(read) = ctx.stores().notice_for_update(&listed.notice_id).await? else {
                break;
            };
            if !matches!(read.record.state, NoticeState::Pending { .. }) {
                break;
            }
            let at = gives_up_at(read.record.first_attempt_at);
            if end(
                ctx,
                &read,
                NoticeState::Abandoned { at },
                EventOutcome::Abandoned,
                EndCause::Unanswered,
            )
            .await?
            {
                n += 1;
                break;
            }
        }
    }
    Ok(n)
}
