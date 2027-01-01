//! Carry through the withdrawals that were recorded and answered, but whose
//! entry was not set `deleted` (HCP 5.2.5). Run once by the spine's sweep.
//!
//! The record is the `context.withdrawn` event: a client's withdrawal and the
//! person's alike. What was decided about the entry since stands:
//!
//! - the person confirmed it (HCP 3.8): it stays as it is;
//! - it has a version recorded since: somebody wrote new content, so it stays
//!   and is named in the outcome, for the person to decide;
//! - otherwise it is set `deleted`, as the withdrawal would have, under its own
//!   `context.withdrawn` event in the provider's name (HCP 8.1), recorded before
//!   the change (VTI-AUD-003).
//!
//! Nothing is erased: the versions stay, and the person may confirm the entry.

use std::collections::BTreeSet;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::ctx::HcpCtx;
use crate::entries::at;
use crate::error::HcpError;
use crate::events::{self, EventOutcome, HcpEvent, HcpEventKind, IndexRow};
use crate::model::{Disposition, EntryId, EntryRecord, EntryStatus};

/// How many times an entry that a concurrent writer changes is read again.
const ATTEMPTS: usize = 4;

/// How long a withdrawal is left to its own request: its event is recorded
/// before its change.
const UNDER_WAY: Duration = Duration::from_secs(60);

/// How the `reason` of the provider's own event begins.
const REASON: &str = "Corrected after the fact";

/// What one run of [`carry_through`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct Outcome {
    /// How many entries it set `deleted`.
    pub corrected: usize,
    /// The entries left as they are because they have a version recorded since
    /// their withdrawal.
    pub revised_since: Vec<EntryId>,
    /// How many entries could not be settled yet: a write failed, or the
    /// withdrawal is under way. While there is one, the next run starts again.
    pub unsettled: usize,
}

/// What the events say about an entry.
#[derive(Clone, Copy)]
struct Withdrawn {
    /// When it was last withdrawn.
    at: SystemTime,
    /// The provider's own event is there already: a run stopped before the
    /// change.
    recorded: bool,
    /// The person confirmed it since.
    confirmed: bool,
    /// A revision of it was recorded since.
    revised: bool,
}

fn is_ours(e: &HcpEvent) -> bool {
    e.client.is_none()
        && e.grant_id.is_none()
        && e.subject.is_none()
        && e.reason.as_deref().is_some_and(|r| r.starts_with(REASON))
}

/// The last withdrawal of `entry` in `rows`, and what came after it. The
/// provider's own event is never that withdrawal: what was decided between the
/// two still stands. An act of the same instant, or without one, counts as
/// after: the entry is then left. The entry's own record of a confirmation or
/// a version counts beside its event.
fn withdrawn(rows: &[IndexRow], entry: &EntryRecord) -> Option<Withdrawn> {
    let of = |kind: HcpEventKind| {
        rows.iter().map(|r| &r.event).filter(move |e| {
            e.kind == kind
                && e.outcome == EventOutcome::Success
                && e.entry_id.as_ref() == Some(&entry.id)
        })
    };
    let last = of(HcpEventKind::ContextWithdrawn)
        .filter(|e| !is_ours(e))
        .max_by_key(|e| e.at)?;
    let at = last.at.unwrap_or(UNIX_EPOCH);
    let since = |e: &HcpEvent| e.at.is_none_or(|t| t >= at);
    Some(Withdrawn {
        at,
        recorded: of(HcpEventKind::ContextWithdrawn).any(|e| is_ours(e) && since(e)),
        confirmed: entry
            .confirmations
            .last()
            .is_some_and(|c| c.disposition == Disposition::Confirmed && c.confirmed_at >= at)
            || of(HcpEventKind::ContextConfirmed).any(|e| {
                e.disposition.as_deref() == Some(Disposition::Confirmed.as_str()) && since(e)
            }),
        revised: entry.recorded_at() >= at || of(HcpEventKind::ContextRevised).any(since),
    })
}

/// How one entry was settled.
enum Settled {
    /// Nothing to do.
    AsItIs,
    /// Set `deleted`.
    Corrected,
    /// Left, with a version recorded since.
    RevisedSince,
    /// Its withdrawal is under way.
    NotYet,
}

async fn settle(ctx: &HcpCtx<'_>, id: &EntryId) -> Result<Settled, HcpError> {
    for _ in 0..ATTEMPTS {
        // The entry before the events: an act since is recorded before it
        // changes the entry, so either its event is read here or its change
        // refuses the write below.
        let Some(read) = ctx.stores().entry_for_update(id).await? else {
            return Ok(Settled::AsItIs);
        };
        if read.record.status == EntryStatus::Deleted {
            return Ok(Settled::AsItIs);
        }
        let Some(w) = withdrawn(&events::index_rows(ctx.stores()).await?, &read.record) else {
            return Ok(Settled::AsItIs);
        };
        if w.confirmed {
            return Ok(Settled::AsItIs);
        }
        if w.revised {
            return Ok(Settled::RevisedSince);
        }
        // Either way: one may have started after this run did.
        let apart = ctx
            .now()
            .duration_since(w.at)
            .unwrap_or_else(|e| e.duration());
        if !w.recorded && apart < UNDER_WAY {
            return Ok(Settled::NotYet);
        }
        if !w.recorded {
            let ev = HcpEvent::new(HcpEventKind::ContextWithdrawn, EventOutcome::Success)
                .with_entry(id)
                .with_categories(read.record.categories())
                .with_reason(format!(
                    "{REASON}: withdrawn at {}, and not marked deleted then",
                    at(w.at)
                ));
            events::record(ctx, &ev).await?;
        }
        let next = EntryRecord {
            status: EntryStatus::Deleted,
            ..read.record.clone()
        };
        if ctx.stores().replace_entry(&read, &next).await? {
            return Ok(Settled::Corrected);
        }
    }
    Err(HcpError::Internal(
        "the entry kept changing while its withdrawal was carried through".into(),
    ))
}

/// Set `deleted` every entry whose recorded withdrawal left it as it was.
///
/// Runs to its end once per store, which then says so; `None` when that has
/// happened. A run that stops, or that cannot settle an entry, leaves no mark,
/// and the next one starts again: what is settled already is left alone.
pub async fn carry_through(ctx: &HcpCtx<'_>) -> Result<Option<Outcome>, HcpError> {
    if ctx.stores().withdrawals_done().await? {
        return Ok(None);
    }
    let ids: BTreeSet<EntryId> = events::index_rows(ctx.stores())
        .await?
        .into_iter()
        .filter(|r| {
            r.event.kind == HcpEventKind::ContextWithdrawn
                && r.event.outcome == EventOutcome::Success
        })
        .filter_map(|r| r.event.entry_id)
        .collect();
    let mut outcome = Outcome::default();
    for id in ids {
        match settle(ctx, &id).await {
            Ok(Settled::AsItIs) => {}
            Ok(Settled::Corrected) => outcome.corrected += 1,
            Ok(Settled::RevisedSince) => outcome.revised_since.push(id),
            Ok(Settled::NotYet) => outcome.unsettled += 1,
            Err(e) => {
                tracing::warn!(entry = %id, error = %e, "hcp withdrawal not carried through yet");
                outcome.unsettled += 1;
            }
        }
    }
    if outcome.unsettled == 0 {
        ctx.stores().set_withdrawals_done(ctx.now()).await?;
    }
    Ok(Some(outcome))
}
