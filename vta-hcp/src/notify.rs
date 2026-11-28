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
//! Each records its event once, best effort (HCP 6.2.3): a notice is never
//! held up, or answered differently, for want of an audit row.

use chrono::{DateTime, Duration, Utc};

use crate::ctx::HcpCtx;
use crate::error::HcpError;
use crate::events::{self, EventOutcome, HcpEvent, HcpEventKind};
use crate::model::{GrantRecord, NoticeId, NoticeRecord, NoticeState};
use crate::policy::NOTICE_GIVE_UP_AFTER;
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
    };
    ctx.stores().put_notice(&record).await?;
    Ok(Some(NoticePlan {
        notice_id: record.notice_id,
        grant_id: record.grant_id,
        recipient: record.notice_vid,
        revoked_at: record.revoked_at,
    }))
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

/// Count one more attempt at a pending notice (for `hcp/disclosures/summary`
/// and the log); called as each attempt is signed.
pub async fn attempted(stores: &crate::HcpStores, notice: &NoticeId) -> Result<(), HcpError> {
    let Some(mut record) = stores.notice(notice).await? else {
        return Ok(());
    };
    if let NoticeState::Pending { attempts } = record.state {
        record.state = NoticeState::Pending {
            attempts: attempts.saturating_add(1),
        };
        stores.put_notice(&record).await?;
    }
    Ok(())
}

/// End `record` as `state`, recording `revocation.notified` once.
async fn end(
    ctx: &HcpCtx<'_>,
    mut record: NoticeRecord,
    state: NoticeState,
    outcome: EventOutcome,
) -> Result<(), HcpError> {
    record.state = state;
    ctx.stores().put_notice(&record).await?;
    events::record_best_effort(
        ctx,
        &HcpEvent::new(HcpEventKind::RevocationNotified, outcome)
            .with_notice(&record.notice_id)
            .with_grant(&record.grant_id)
            .with_client(&record.client),
    )
    .await;
    Ok(())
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
    let Some(record) = ctx.stores().notice(notice).await? else {
        tracing::info!(notice = %notice, "answer to an unknown hcp notice — ignored");
        return Ok(());
    };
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
    if ctx.now() >= gives_up_at(record.first_attempt_at) {
        // Too late to count: it is abandoned, as `expire_due` records.
        return expire(ctx, record).await;
    }
    let at = ctx.now();
    match answer {
        NoticeAnswer::Acknowledged => {
            end(
                ctx,
                record,
                NoticeState::Delivered { at },
                EventOutcome::Delivered,
            )
            .await
        }
        NoticeAnswer::Refused => {
            end(
                ctx,
                record,
                NoticeState::Abandoned { at },
                EventOutcome::Abandoned,
            )
            .await
        }
        #[allow(unreachable_patterns)]
        _ => Ok(()),
    }
}

async fn expire(ctx: &HcpCtx<'_>, record: NoticeRecord) -> Result<(), HcpError> {
    let at = gives_up_at(record.first_attempt_at);
    end(
        ctx,
        record,
        NoticeState::Abandoned { at },
        EventOutcome::Abandoned,
    )
    .await
}

/// Abandon every notice still pending 24 hours after its first attempt,
/// recording `revocation.notified` (`abandoned`) for each (HCP 6.2.4). Run by
/// the spine on the push engine's sweep: the engine has stopped sending by
/// then; this records the end. Returns how many were abandoned.
pub async fn expire_due(ctx: &HcpCtx<'_>) -> Result<usize, HcpError> {
    let mut n = 0;
    for record in ctx.stores().notices().await? {
        if matches!(record.state, NoticeState::Pending { .. })
            && ctx.now() >= gives_up_at(record.first_attempt_at)
        {
            expire(ctx, record).await?;
            n += 1;
        }
    }
    Ok(n)
}
