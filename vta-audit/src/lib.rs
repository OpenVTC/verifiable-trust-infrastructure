//! Structured audit logging for security-relevant operations.
//!
//! Audit events are:
//! 1. Emitted via `tracing` at a dedicated target (`audit`) for log shipping
//! 2. Persisted through an [`AuditSink`] — by default the `audit` fjall
//!    keyspace, which is what the retrieval API reads
//!
//! The `audit!` macro emits the tracing event. Persisting is done via
//! [`record`] / [`record_with_detail`], which should be called alongside the
//! macro in route/handler code.
//!
//! A call site that cannot propagate the error — most of them, since a failed
//! audit write must not fail the operation it records — should use
//! [`record_best_effort`] / [`record_with_detail_best_effort`] rather than
//! `let _ = record(..)`. They keep the same "never fails the caller" contract
//! and report the lost row instead of discarding it.
//!
//! The sink is an extension point, not a policy: see [`sink`] for why the write
//! path is pluggable while retention is not.

use vta_sdk::protocols::audit_management::list::AuditLogEntry;

use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

pub mod checkpoint;
pub mod event;
pub mod sink;
pub use event::{VtaAuditEnvelope, VtaAuditEvent, VtaAuditWriter, VtaOperationData};
pub use sink::{
    AUDIT_KEY_CREATED, AuditSink, ChainedKeyspaceAuditSink, FanOutAuditSink, KeyspaceAuditSink,
    SYSTEM_ACTOR, SharedAuditSink, shared_chained_sink, shared_keyspace_sink,
};

/// Emit a structured audit event to the tracing subsystem — **a log line, and
/// nothing else**.
///
/// This macro does **not** write to the [`AuditSink`]. Nothing it records
/// appears in `audit/list`, or in an operator's external sink, or anywhere a
/// later investigation would query. Persisting is [`record`] /
/// [`record_with_detail`], and a handler that needs a trail must call one of
/// those **as well as** this.
///
/// The emphasis is here because the call site does not carry it. A handler
/// containing `audit!("session.revoke", …)` three lines above its response
/// reads, on every measure a reviewer applies, as a handler that audits. It
/// compiles, it is named `audit`, it emits an event, and the row an operator
/// goes looking for is not there.
///
/// That is not hypothetical. `vta/management/reload-services` shipped with this
/// macro and no sink write, so restarting an agent — every open session
/// dropped, every counterparty disconnected — left nothing in the queryable
/// trail. It took a runtime census to notice, and the census could not see the
/// task at all until it was specified upstream (#1239). Two layers of checking
/// passed over a handler that looked audited and was not.
///
/// Uses `INFO` for successful outcomes and `ERROR` for failures (e.g. `denied:*`).
#[macro_export]
macro_rules! audit {
    ($action:expr, actor = $actor:expr, resource = $resource:expr, outcome = $outcome:expr) => {
        if $outcome.starts_with("success") {
            ::tracing::event!(
                target: "audit",
                ::tracing::Level::INFO,
                action = $action,
                actor = %$actor,
                resource = %$resource,
                outcome = $outcome,
            );
        } else {
            ::tracing::event!(
                target: "audit",
                ::tracing::Level::ERROR,
                action = $action,
                actor = %$actor,
                resource = %$resource,
                outcome = $outcome,
            );
        }
    };
    ($action:expr, actor = $actor:expr, outcome = $outcome:expr) => {
        if $outcome.starts_with("success") {
            ::tracing::event!(
                target: "audit",
                ::tracing::Level::INFO,
                action = $action,
                actor = %$actor,
                outcome = $outcome,
            );
        } else {
            ::tracing::event!(
                target: "audit",
                ::tracing::Level::ERROR,
                action = $action,
                actor = %$actor,
                outcome = $outcome,
            );
        }
    };
}

/// Persist an audit log entry through `sink`.
///
/// The default sink is the audit keyspace, which is what
/// [`cleanup_expired_logs`] prunes and what the retrieval API reads. A
/// deployment may install another; see [`sink`].
pub async fn record(
    sink: &SharedAuditSink,
    action: &str,
    actor: &str,
    resource: Option<&str>,
    outcome: &str,
    channel: Option<&str>,
    context_id: Option<&str>,
) -> Result<(), AppError> {
    record_with_detail(
        sink, action, actor, resource, outcome, channel, context_id, None,
    )
    .await
}

/// Tracing target for an audit write that did **not** land.
///
/// Deliberately not `audit`. That target carries the events themselves, and an
/// operator shipping it to a log sink is reading a stream of things that
/// happened; this carries the news that one of them is missing from the
/// queryable trail, which is a different kind of fact and worth routing (and
/// alerting) separately. Filtering still works from either end: EnvFilter
/// matches target prefixes, so `RUST_LOG=audit=error` picks this up too.
pub const AUDIT_WRITE_FAILURE_TARGET: &str = "audit.write_failure";

/// Counter incremented once per audit entry the sink refused, labelled by
/// `action`.
///
/// A log line is evidence for whoever is reading logs; a counter is what an
/// alert can be built on — and "the audit log stopped accepting writes" is
/// precisely the condition nobody notices by reading.
pub const AUDIT_WRITE_FAILURES: &str = "audit_sink_write_failures_total";

/// [`record`], with a failed write **reported** rather than discarded.
///
/// # Why this exists
///
/// Twenty-seven call sites in `vta-service` wrote `let _ = audit::record(..)`.
/// The intent was right and remains right: a failed audit write must not fail
/// the operation it records, because refusing to revoke a key on the grounds
/// that the log was full protects nobody. But `let _ =` implements "must not
/// fail the operation" as "must not be mentioned", and those are not the same
/// thing. The row was gone, the process knew, and it said nothing — so the
/// first symptom was an absence, which is the one thing nobody greps for.
///
/// That got worse when the VTA's log became a **hash chain** (#1420). A failed
/// append is then not one missing line: it is the point beyond which the chain
/// cannot be extended, and the person who finds out is whoever runs `verify`
/// weeks later, with no way to tell "the sink was unavailable on Tuesday" from
/// "somebody removed an entry" — the exact case the chain exists to detect.
/// A dropped error turns the tamper-evidence into a false positive generator.
///
/// So the write stays best-effort and the caller still cannot fail because of
/// it. What changes is that the failure leaves a trace: an `ERROR` on
/// [`AUDIT_WRITE_FAILURE_TARGET`] carrying enough of the row to reconstruct it
/// by hand, and [`AUDIT_WRITE_FAILURES`] for something to alert on.
///
/// Prefer this to `let _ = record(..)` at every call site that cannot
/// propagate. A site that *can* propagate should still use [`record`].
pub async fn record_best_effort(
    sink: &SharedAuditSink,
    action: &str,
    actor: &str,
    resource: Option<&str>,
    outcome: &str,
    channel: Option<&str>,
    context_id: Option<&str>,
) {
    record_with_detail_best_effort(
        sink, action, actor, resource, outcome, channel, context_id, None,
    )
    .await
}

/// [`record_with_detail`], with a failed write reported rather than discarded.
/// See [`record_best_effort`] for why.
#[allow(clippy::too_many_arguments)]
pub async fn record_with_detail_best_effort(
    sink: &SharedAuditSink,
    action: &str,
    actor: &str,
    resource: Option<&str>,
    outcome: &str,
    channel: Option<&str>,
    context_id: Option<&str>,
    detail: Option<&str>,
) {
    if let Err(e) = record_with_detail(
        sink, action, actor, resource, outcome, channel, context_id, detail,
    )
    .await
    {
        // The whole row, because reconstructing it by hand is what an operator
        // is left to do: the entry is not in the log and nothing retries it.
        // `detail` is omitted on purpose — it is operator free text, up to
        // `DETAIL_MAX_CHARS`, and this line goes to the ordinary log stream.
        tracing::error!(
            target: AUDIT_WRITE_FAILURE_TARGET,
            action,
            actor,
            resource = ?resource,
            outcome,
            channel = ?channel,
            context_id = ?context_id,
            error = %e,
            "audit sink rejected an entry; the operation it records still \
             succeeded, and this row is lost"
        );
        metrics::counter!(AUDIT_WRITE_FAILURES, "action" => action.to_string()).increment(1);
    }
}

/// [`record_with_detail`] for a row that is a **precondition** of the result:
/// on a failed write, report it as [`record_with_detail_best_effort`] does and
/// return an error, so the caller withholds what the row records.
///
/// # When to use it
///
/// Where the operation's effect *is* the value returned and nothing is
/// committed before it: a signature (VTI-VTA-006: "A VTA MUST record what it
/// signed, for which caller, under which authority"), or released key material
/// (VTI-VTA-003). The caller writes the row after producing the value and
/// before handing it over; if the row cannot be written, the value is
/// dropped and the caller is told the operation did not happen. An unrecorded
/// signature is the one thing an incident review cannot recover from: a
/// signature cannot be recalled, and its absence from the trail reads as
/// "this key never signed".
///
/// Not for an operation that has already committed (a revocation, a
/// deletion): failing it after the commit tells the caller it did not happen
/// when it did. Those stay [`record_with_detail_best_effort`], or record
/// before the commit, as a rollover does (VTI-ACL-057).
///
/// The error is [`AppError::ServiceError`] at `503` ([`audit_unavailable`]): the VTA cannot complete
/// the operation right now, the caller did nothing wrong, and a retry once
/// the audit sink recovers will succeed. Its text names neither the sink nor
/// its error; the operator's log does.
#[allow(clippy::too_many_arguments)]
pub async fn record_with_detail_or_withhold(
    sink: &SharedAuditSink,
    action: &str,
    actor: &str,
    resource: Option<&str>,
    outcome: &str,
    channel: Option<&str>,
    context_id: Option<&str>,
    detail: Option<&str>,
) -> Result<(), AppError> {
    let Err(e) = record_with_detail(
        sink, action, actor, resource, outcome, channel, context_id, detail,
    )
    .await
    else {
        return Ok(());
    };
    tracing::error!(
        target: AUDIT_WRITE_FAILURE_TARGET,
        action,
        actor,
        resource = ?resource,
        outcome,
        channel = ?channel,
        context_id = ?context_id,
        error = %e,
        "audit sink rejected an entry; the operation it records was withheld"
    );
    metrics::counter!(AUDIT_WRITE_FAILURES, "action" => action.to_string()).increment(1);
    Err(audit_unavailable(action))
}

/// The error [`record_with_detail_or_withhold`] returns.
pub fn audit_unavailable(action: &str) -> AppError {
    vti_common::error::service_unavailable_error(format!(
        "`{action}` was not completed: it could not be recorded in the audit trail, and \
         this agent does not perform it unrecorded; retry later"
    ))
}

/// The audit rows of an act that cannot be undone: `requested` before it, which
/// a sink that refuses withholds, then how it ended.
///
/// For a removal (a published log, a stored secret, a context): what it takes is
/// not there to be asked about afterwards, so the row comes first, and nothing is
/// removed unrecorded. The row says `requested`, not `success`, because nothing
/// has happened yet; one with no row after it is an act that was cut short.
///
/// Not for an act that withdraws authority (a revocation, a wipe): refusing that
/// because the trail is full protects nobody. See [`record_best_effort`].
#[derive(Clone, Copy)]
pub struct Removal<'a> {
    pub sink: &'a SharedAuditSink,
    pub action: &'a str,
    pub actor: &'a str,
    pub resource: &'a str,
    pub channel: &'a str,
    pub context_id: Option<&'a str>,
    pub detail: Option<&'a str>,
}

impl Removal<'_> {
    /// Record the act before it. On an error nothing may be removed.
    pub async fn requested(&self) -> Result<(), AppError> {
        record_with_detail_or_withhold(
            self.sink,
            self.action,
            self.actor,
            Some(self.resource),
            "requested",
            Some(self.channel),
            self.context_id,
            self.detail,
        )
        .await
    }

    /// [`Self::requested`], once for each of `details`: what goes may not fit in
    /// one row ([`details_naming`]). On an error nothing may be removed.
    pub async fn requested_naming(&self, details: &[String]) -> Result<(), AppError> {
        for detail in details {
            Removal {
                detail: Some(detail),
                ..*self
            }
            .requested()
            .await?;
        }
        Ok(())
    }

    /// Record how it ended. Best effort: the act is on record already.
    pub async fn ended(&self, done: bool) {
        record_with_detail_best_effort(
            self.sink,
            self.action,
            self.actor,
            Some(self.resource),
            if done { "success" } else { "failure" },
            Some(self.channel),
            self.context_id,
            self.detail,
        )
        .await;
    }
}

/// How much operator-supplied `detail` an audit row keeps.
///
/// Framework 0.5.0 requires every free-text member to carry a bound, on the
/// reasoning that free text is "where personal data arrives in a task declaring
/// it ingests none, where a secret arrives pasted by someone asked for a
/// reason" — and it is unbounded cost. Here the cost is worse than wire bytes:
/// this row goes into a **hash-chained, append-only** log, so an oversized
/// `detail` is permanent. It cannot be trimmed later without breaking the
/// chain that makes the log evidence.
///
/// 4096 characters is generous for a `reason` a human typed and small against
/// the chain.
pub const DETAIL_MAX_CHARS: usize = 4096;

/// Everything in `lists` by name, as `label=a,b label2=c`, in as many details as
/// it takes for none to be cut at [`DETAIL_MAX_CHARS`]. More than one say which
/// part each is. Never empty.
#[must_use]
pub fn details_naming(lists: &[(&str, &[String])]) -> Vec<String> {
    /// Kept free for `part=<n>/<m> `.
    const PART_CHARS: usize = 48;
    let mut parts = Vec::new();
    let mut part = String::new();
    for (label, items) in lists {
        let mut open = false;
        for item in *items {
            let more = match (open, part.is_empty()) {
                (true, _) => format!(",{item}"),
                (false, true) => format!("{label}={item}"),
                (false, false) => format!(" {label}={item}"),
            };
            let chars = part.chars().count() + more.chars().count();
            if part.is_empty() || chars <= DETAIL_MAX_CHARS - PART_CHARS {
                part.push_str(&more);
            } else {
                parts.push(std::mem::replace(&mut part, format!("{label}={item}")));
            }
            open = true;
        }
    }
    if !part.is_empty() || parts.is_empty() {
        parts.push(part);
    }
    let of = parts.len();
    if of > 1 {
        for (n, part) in parts.iter_mut().enumerate() {
            *part = format!("part={}/{of} {part}", n + 1);
        }
    }
    parts
}

/// Truncate an over-long `detail`, marking that it was cut.
///
/// Truncated rather than rejected, deliberately. This function runs *after* the
/// operation it records has already happened, so refusing the row would trade
/// an over-long reason for **no audit record at all** — losing the evidence to
/// protect its formatting. Truncation keeps the row, the actor, the action and
/// the outcome, which is what the log is for.
///
/// Cut on a character boundary: slicing bytes would panic mid-codepoint on the
/// first operator who wrote a reason in a language this workspace did not
/// anticipate.
fn bound_detail(detail: &str) -> String {
    if detail.chars().count() <= DETAIL_MAX_CHARS {
        return detail.to_string();
    }
    const MARK: &str = "… [truncated]";
    let kept: String = detail
        .chars()
        .take(DETAIL_MAX_CHARS - MARK.chars().count())
        .collect();
    tracing::warn!(
        original_chars = detail.chars().count(),
        "audit detail exceeded {DETAIL_MAX_CHARS} characters and was truncated"
    );
    format!("{kept}{MARK}")
}

/// Like [`record`], but also persists an operator-supplied `detail` (e.g. the
/// `reason` on a `vault.delete`/`vault.archive`). Kept as a separate function
/// so the existing `record(...)` call sites stay untouched.
#[allow(clippy::too_many_arguments)]
pub async fn record_with_detail(
    sink: &SharedAuditSink,
    action: &str,
    actor: &str,
    resource: Option<&str>,
    outcome: &str,
    channel: Option<&str>,
    context_id: Option<&str>,
    detail: Option<&str>,
) -> Result<(), AppError> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let id = uuid::Uuid::new_v4().to_string();

    let entry = AuditLogEntry {
        id,
        timestamp: now,
        action: action.to_string(),
        actor: actor.to_string(),
        resource: resource.map(String::from),
        outcome: outcome.to_string(),
        channel: channel.map(String::from),
        context_id: context_id.map(String::from),
        detail: detail.map(bound_detail),
    };

    // The storage key is the sink's business — a keyspace derives one, an
    // append-only or anchored backend has no use for it. See `sink`.
    sink.record(&entry).await
}

/// Best-effort audit write for the DTTE consent ceremony.
///
/// The consent gate and the approver-decision handler are security-relevant but
/// were entirely un-audited: a request raised, an approver's decision, a grant
/// minted/consumed, and every rejection left no durable trace, so a looped or
/// failed elevation was invisible after the fact. This records the whole chain
/// (`consent.required` → `consent.decision` → `consent.granted` →
/// `consent.consumed`) under stable action names.
///
/// A missing audit row must never change a gate/decision outcome — same contract
/// as the orchestrator's post-update emission — so errors are logged and
/// swallowed rather than propagated.
///
/// Emits to the `audit` tracing target *as well as* persisting to the keyspace.
/// [`record_with_detail`] alone only writes to storage — the log-stream line
/// comes from the [`audit!`] macro, which the other audit call sites invoke
/// alongside `record`. Without emitting here, `consent.*` rows were queryable
/// via the audit API but invisible in `RUST_LOG` output, so a live capture of a
/// consent loop showed no consent activity at all. Emit both.
pub async fn record_consent(
    sink: &SharedAuditSink,
    action: &str,
    actor: &str,
    resource: &str,
    outcome: &str,
    detail: Option<&str>,
) {
    // Emit to the `audit` target at a level that reflects the outcome: a denied
    // decision/consume is ERROR (like the `audit!` macro's failure arm), while
    // normal ceremony progress (pending raised, approval, grant, consume) is
    // INFO — a Destructive task requiring consent is expected, not an error.
    if outcome.starts_with("denied") {
        tracing::event!(
            target: "audit",
            tracing::Level::ERROR,
            action,
            actor,
            resource,
            outcome,
        );
    } else {
        tracing::event!(
            target: "audit",
            tracing::Level::INFO,
            action,
            actor,
            resource,
            outcome,
        );
    }
    if let Err(e) = record_with_detail(
        sink,
        action,
        actor,
        Some(resource),
        outcome,
        None,
        None,
        detail,
    )
    .await
    {
        tracing::warn!(
            action,
            actor,
            error = %e,
            "DTTE consent audit emission failed; ceremony outcome is unaffected"
        );
    }
}

/// Where the retention sweep has pruned to, so that verification can resume.
///
/// Deleting the oldest entries of a hash chain leaves the rest unverifiable:
/// the first surviving entry's `prev_hash` points at something that is gone,
/// which is **indistinguishable from an entry having been removed by an
/// attacker** — the case the chain exists to detect. Retention would therefore
/// break verification permanently, and the first person to run `verify` after
/// a sweep would get a failure that means nothing.
///
/// The watermark is what the sweep leaves behind: the hash it pruned through
/// and how many chained entries it removed, so a verifier resumes from that
/// point instead of expecting a chain back to genesis.
///
/// # What it is worth
///
/// It is stored in the same keyspace as the log, so it is exactly as
/// trustworthy as that store: an adversary who can delete entries can also
/// rewrite the watermark to match. It restores verification across an
/// *honest* sweep, and that is all it claims. Making a pruned prefix
/// verifiable against an adversary with store access needs the watermark
/// signed and published outside the store, which is what the VTC's signed
/// checkpoints do.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PruneWatermark {
    /// `entry_hash` of the newest chained entry the sweep removed — the
    /// `prev_hash` the oldest surviving entry points at.
    pub head: String,
    /// Chained entries removed by every sweep so far, so a break is still
    /// reported at its position in the whole log rather than in the remainder.
    pub pruned_entries: usize,
    /// When the most recent sweep ran.
    pub pruned_at: String,
}

/// Storage key of the watermark.
///
/// Outside the `log:` prefix on purpose: the sweep deletes by that prefix, so
/// a watermark stored under it would be pruned by the sweep that wrote it.
pub const PRUNE_WATERMARK_KEY: &str = "prune:watermark";

/// Read the retention sweep's watermark, if it has ever run.
pub async fn prune_watermark(
    audit_ks: &KeyspaceHandle,
) -> Result<Option<PruneWatermark>, AppError> {
    audit_ks.get(PRUNE_WATERMARK_KEY.to_string()).await
}

/// Remove audit log entries older than `retention_days`.
///
/// Records a [`PruneWatermark`] when it removes chained entries, so the
/// remainder still verifies. Without that, retention and tamper-evidence are
/// mutually exclusive.
pub async fn cleanup_expired_logs(
    audit_ks: &KeyspaceHandle,
    retention_days: u32,
) -> Result<u64, AppError> {
    let cutoff = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        .saturating_sub(retention_days as u64 * 86400);
    cleanup_logs_before(audit_ks, cutoff).await
}

/// [`cleanup_expired_logs`] with the cutoff supplied rather than derived from
/// the clock.
///
/// Separate so the sweep can be exercised against a known boundary: derived
/// from `now`, the only reachable boundaries in a test are "everything
/// written a whole day ago", which nothing in a test was, and "nothing".
///
/// The sweep removes entries in chunks, oldest first, and each chunk is one
/// store batch carrying its deletions *and* the watermark advanced past them.
/// Deleting entry by entry and writing the watermark at the end left, after a
/// crash (or alongside a concurrent sweep), a log whose oldest survivor points
/// at a removed entry the watermark does not account for — indistinguishable
/// from tampering. Each batch applies only while the watermark is still the one
/// it advanced and every entry it removes is still there, so two sweeps racing
/// never count a removal twice; the loser re-reads and carries on.
pub async fn cleanup_logs_before(audit_ks: &KeyspaceHandle, cutoff: u64) -> Result<u64, AppError> {
    let cutoff_key = format!("log:{cutoff:020}:");
    // Keys are `log:{ts:020}:{id}`, so time-ordered: page forward from the
    // oldest and stop at the first key at or past the cutoff. The sweep reads
    // what expired, not the whole retained log — whose key list alone stops
    // fitting in one vsock frame at a few hundred thousand rows (#2626).
    let mut pages = audit_ks.scan_pager(vti_common::store::ScanOpts::new("log:", PRUNE_CHUNK));
    let mut removed = 0u64;
    loop {
        let page = pages.next_page().await?;
        if page.is_empty() {
            break;
        }
        let keys: Vec<Vec<u8>> = page
            .into_iter()
            .map(|(k, _)| k)
            .take_while(|k| k.as_slice() < cutoff_key.as_bytes())
            .collect();
        let reached_cutoff = keys.len() < PRUNE_CHUNK;
        if !keys.is_empty() {
            removed += prune_chunk(audit_ks, &keys).await?;
        }
        if reached_cutoff {
            break;
        }
    }
    Ok(removed)
}

/// When the oldest entry still in the log was written, in Unix seconds, read
/// from its storage key (`log:{seconds:020}:…`). `None` when the log is empty.
///
/// One row read, so cheap enough for every sweep's log line. It is what tells
/// an operator why a sweep removed nothing: a log whose oldest entry is newer
/// than the retention period has nothing to remove yet.
pub async fn oldest_entry_secs(audit_ks: &KeyspaceHandle) -> Result<Option<u64>, AppError> {
    let first = audit_ks
        .scan_raw(vti_common::store::ScanOpts::new("log:", 1))
        .await?;
    Ok(first.first().and_then(|(key, _)| {
        let key = std::str::from_utf8(key).ok()?;
        key.strip_prefix("log:")?.split(':').next()?.parse().ok()
    }))
}

/// Run [`cleanup_expired_logs`] and log what it did, so an operator can see
/// from the logs that retention is running. Returns the number of entries
/// removed, or `None` when the sweep failed.
///
/// A sweep that removed entries logs at `info`: how many, the total pruned so
/// far (the watermark's count) and when the oldest surviving entry was
/// written. A sweep that removed nothing logs at `info` only when
/// `report_nothing` is set (the caller sets it for the first sweep after
/// start, so every process says once where retention stands) and at `debug`
/// otherwise. A failure logs at `warn`; the next pass retries it.
pub async fn sweep_expired_logged(
    audit_ks: &KeyspaceHandle,
    retention_days: u32,
    report_nothing: bool,
) -> Option<u64> {
    let removed = match cleanup_expired_logs(audit_ks, retention_days).await {
        Ok(n) => n,
        Err(e) => {
            tracing::warn!(
                retention_days,
                error = %e,
                "audit retention: sweep failed; expired entries stay until the next pass"
            );
            return None;
        }
    };
    if removed == 0 && !report_nothing {
        tracing::debug!(
            retention_days,
            "audit retention: nothing older than the retention period"
        );
        return Some(0);
    }
    // Both reads are advisory: a failure leaves the field out of the line.
    let pruned_total = prune_watermark(audit_ks)
        .await
        .ok()
        .flatten()
        .map(|w| w.pruned_entries);
    let oldest_entry = oldest_entry_secs(audit_ks)
        .await
        .ok()
        .flatten()
        .and_then(|secs| affinidi_time::from_unix_seconds(i64::try_from(secs).ok()?))
        .and_then(|at| vta_sdk::tt_time::rfc3339_offset(at).ok());
    tracing::info!(
        removed,
        retention_days,
        pruned_total = pruned_total.unwrap_or(0),
        oldest_entry = oldest_entry.as_deref().unwrap_or("none"),
        "audit retention: swept entries older than the retention period"
    );
    Some(removed)
}

/// How many entries one retention batch removes. Bounds the batch (and the
/// keyspace write lock it holds) while keeping a sweep of a large backlog to a
/// handful of journal records.
const PRUNE_CHUNK: usize = 256;

/// How many times a chunk is re-read after a concurrent sweep changed the
/// watermark or removed one of its entries first.
const PRUNE_ATTEMPTS: usize = 64;

/// Remove one chunk of entries (those still present) and advance the
/// watermark past its chained ones, as one conditional batch.
async fn prune_chunk(audit_ks: &KeyspaceHandle, chunk: &[Vec<u8>]) -> Result<u64, AppError> {
    for _ in 0..PRUNE_ATTEMPTS {
        let mut batch = vti_common::store::Batch::new();
        let mut removing = 0u64;
        let mut pruned_chained = 0usize;
        let mut last_chained_hash: Option<String> = None;
        for key in chunk {
            // Read before deleting: a chained entry carries the hash the
            // survivors will point back at, and once it is gone so is the
            // only copy of it.
            let Some(raw) = audit_ks.get_raw(key.clone()).await? else {
                continue; // a concurrent sweep removed it
            };
            if let Ok(env) = serde_json::from_slice::<VtaAuditEnvelope>(&raw) {
                last_chained_hash = Some(hex::encode(env.entry_hash));
                pruned_chained += 1;
            }
            batch.require_present(key.clone()).remove(key.clone());
            removing += 1;
        }
        if removing == 0 {
            return Ok(0);
        }
        if let Some(head) = last_chained_hash {
            let previous_raw = audit_ks.get_raw(PRUNE_WATERMARK_KEY).await?;
            let previous: Option<PruneWatermark> = previous_raw
                .as_deref()
                .map(serde_json::from_slice)
                .transpose()?;
            match previous_raw {
                Some(raw) => batch.require_unchanged(PRUNE_WATERMARK_KEY, raw),
                None => batch.require_absent(PRUNE_WATERMARK_KEY),
            };
            let watermark = PruneWatermark {
                head,
                pruned_entries: previous.map_or(0, |w| w.pruned_entries) + pruned_chained,
                pruned_at: vta_sdk::tt_time::now_rfc3339_offset(),
            };
            batch.insert(PRUNE_WATERMARK_KEY, &watermark)?;
        }
        if audit_ks.apply_batch(batch).await?.is_applied() {
            return Ok(removing);
        }
    }
    Err(AppError::Conflict(
        "audit retention: the log kept changing while a chunk was being pruned".into(),
    ))
}

#[cfg(test)]
mod detail_bound {
    use super::*;

    /// What a row names is never cut: a long list takes several.
    #[test]
    fn a_long_list_is_named_in_full() {
        let ctx = ["a".to_string(), "a/b".to_string()];
        let few = ["did:example:1".to_string()];
        assert_eq!(
            details_naming(&[("contexts", &ctx), ("dids", &few)]),
            ["contexts=a,a/b dids=did:example:1"]
        );
        assert_eq!(details_naming(&[("dids", &[])]), [""]);

        let many: Vec<String> = (0..500).map(|n| format!("did:example:{n:0>90}")).collect();
        let details = details_naming(&[("contexts", &ctx), ("dids", &many)]);
        assert!(details.len() > 1);
        let mut named = Vec::new();
        for (n, detail) in details.iter().enumerate() {
            assert_eq!(bound_detail(detail), *detail, "none is cut");
            assert!(detail.starts_with(&format!("part={}/{} ", n + 1, details.len())));
            let dids = detail.split("dids=").nth(1).unwrap_or_default();
            named.extend(dids.split(',').map(str::to_string));
        }
        assert_eq!(named, many);
    }

    #[test]
    fn a_short_detail_is_untouched() {
        assert_eq!(
            bound_detail("archived on operator request"),
            "archived on operator request"
        );
    }

    #[test]
    fn an_oversized_detail_is_truncated_and_marked() {
        let out = bound_detail(&"x".repeat(DETAIL_MAX_CHARS * 2));
        assert!(
            out.chars().count() <= DETAIL_MAX_CHARS,
            "{}",
            out.chars().count()
        );
        assert!(
            out.ends_with("… [truncated]"),
            "a silently shortened reason reads as the operator's own words: {out}"
        );
    }

    /// Cut on a character boundary, not a byte one.
    ///
    /// Slicing bytes panics mid-codepoint, and it would do so on the first
    /// operator who wrote a reason in a language this workspace did not
    /// anticipate — an audit path is the worst possible place to learn that.
    #[test]
    fn truncation_does_not_split_a_codepoint() {
        // Four bytes per character, so a byte-slice at any odd offset panics.
        let out = bound_detail(&"𝄞".repeat(DETAIL_MAX_CHARS * 2));
        assert!(out.chars().count() <= DETAIL_MAX_CHARS);
        assert!(out.starts_with('𝄞'));
    }
}

/// The property [`record_best_effort`] exists for: a refused write is still
/// best-effort for the caller, and no longer silent.
#[cfg(test)]
mod best_effort {
    use std::future::Future;
    use std::sync::{Arc, Mutex};

    use async_trait::async_trait;
    use tracing::field::{Field, Visit};
    use tracing_subscriber::Layer;
    use tracing_subscriber::layer::{Context, SubscriberExt};
    use tracing_subscriber::registry::Registry;

    use super::*;

    /// Refuses everything — the case the `let _ = record(..)` sites made
    /// invisible.
    struct Failing;

    #[async_trait]
    impl AuditSink for Failing {
        async fn record(&self, _entry: &AuditLogEntry) -> Result<(), AppError> {
            Err(AppError::Internal("sink is down".into()))
        }
    }

    struct Healthy;

    #[async_trait]
    impl AuditSink for Healthy {
        async fn record(&self, _entry: &AuditLogEntry) -> Result<(), AppError> {
            Ok(())
        }
    }

    type Events = Arc<Mutex<Vec<(String, tracing::Level, String)>>>;

    /// Collects `(target, level, rendered fields)` for every event emitted
    /// while it is installed.
    struct Capture(Events);

    impl<S: tracing::Subscriber> Layer<S> for Capture {
        fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
            struct Render<'a>(&'a mut String);
            impl Visit for Render<'_> {
                // Every other `record_*` defaults to this one, so Display- and
                // Debug-formatted fields alike land here.
                fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
                    use std::fmt::Write as _;
                    let _ = write!(self.0, "{}={value:?} ", field.name());
                }
            }
            let mut rendered = String::new();
            event.record(&mut Render(&mut rendered));
            self.0.lock().unwrap().push((
                event.metadata().target().to_string(),
                *event.metadata().level(),
                rendered,
            ));
        }
    }

    /// Drive `f` to completion with the capturing subscriber installed.
    ///
    /// The runtime is built *inside* `with_default` deliberately:
    /// `with_default` is synchronous and sets the subscriber for the current
    /// thread, so holding its guard across an `.await` that might resume
    /// elsewhere would emit the event where nothing is listening — a test that
    /// passes for the wrong reason, in the one place where a false pass means
    /// the reporting silently is not there.
    fn captured<F: Future<Output = ()>>(f: F) -> Vec<(String, tracing::Level, String)> {
        let events: Events = Arc::default();
        let subscriber = Registry::default().with(Capture(Arc::clone(&events)));
        tracing::subscriber::with_default(subscriber, || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("a current-thread runtime")
                .block_on(f);
        });
        events.lock().unwrap().clone()
    }

    #[test]
    fn a_refused_write_is_reported_at_error_with_the_row_it_lost() {
        let events = captured(async {
            record_best_effort(
                &(Arc::new(Failing) as SharedAuditSink),
                "key.create.internal",
                "did:key:zActor",
                Some("key-1"),
                "success",
                Some("rest"),
                Some("acme/eng"),
            )
            .await;
        });

        let (_, level, fields) = events
            .iter()
            .find(|(target, ..)| target == AUDIT_WRITE_FAILURE_TARGET)
            .expect(
                "a refused audit write must be reported — that report is the \
                 entire difference from `let _ = record(..)`",
            );

        assert_eq!(
            *level,
            tracing::Level::ERROR,
            "a lost audit row in a hash-chained log is not a warning"
        );
        for expected in [
            "key.create.internal",
            "did:key:zActor",
            "key-1",
            "acme/eng",
            "sink is down",
        ] {
            assert!(
                fields.contains(expected),
                "the report has to carry enough to reconstruct the row by hand, \
                 because nothing retries it; {expected:?} is missing from \
                 {fields:?}"
            );
        }
    }

    /// The caller is not failed by a refused write. Asserted because the fix
    /// would be worthless if it had turned audit failures into operation
    /// failures — refusing to revoke a key because the log is full protects
    /// nobody.
    #[test]
    fn a_refused_write_still_returns_to_the_caller() {
        // `record_best_effort` returns `()`, so reaching the assertion below is
        // the assertion: it did not panic and there is no error to propagate.
        let events = captured(async {
            record_best_effort(
                &(Arc::new(Failing) as SharedAuditSink),
                "key.revoke",
                "did:key:zActor",
                None,
                "success",
                None,
                None,
            )
            .await;
        });
        assert!(!events.is_empty(), "the failure should have been reported");
    }

    /// The fail-closed form: a refused write is reported as the best-effort
    /// form reports it, and the caller gets a 503 to withhold its result on.
    #[test]
    fn a_refused_write_withholds_and_is_reported() {
        let result: Arc<Mutex<Option<Result<(), AppError>>>> = Arc::default();
        let slot = Arc::clone(&result);
        let events = captured(async move {
            let r = record_with_detail_or_withhold(
                &(Arc::new(Failing) as SharedAuditSink),
                "keys.sign",
                "did:key:zActor",
                Some("key-1"),
                "success",
                Some("didcomm"),
                Some("acme/eng"),
                None,
            )
            .await;
            *slot.lock().unwrap() = Some(r);
        });

        let err = result
            .lock()
            .unwrap()
            .take()
            .expect("ran")
            .expect_err("a refused row must fail the caller");
        assert!(
            matches!(&err, AppError::ServiceError { status, .. } if status.as_u16() == 503),
            "{err:?}"
        );
        assert!(
            !err.to_string().contains("sink is down"),
            "the caller is not told the sink's error: {err}"
        );
        let (_, level, fields) = events
            .iter()
            .find(|(target, ..)| target == AUDIT_WRITE_FAILURE_TARGET)
            .expect("a withheld operation is reported");
        assert_eq!(*level, tracing::Level::ERROR);
        assert!(fields.contains("withheld"), "{fields:?}");
        assert!(fields.contains("sink is down"), "{fields:?}");
    }

    #[test]
    fn a_healthy_write_does_not_withhold() {
        let events = captured(async {
            record_with_detail_or_withhold(
                &(Arc::new(Healthy) as SharedAuditSink),
                "keys.sign",
                "did:key:zActor",
                None,
                "success",
                None,
                None,
                None,
            )
            .await
            .expect("a recorded row does not withhold");
        });
        assert!(events.is_empty(), "{events:?}");
    }

    #[test]
    fn a_healthy_write_reports_nothing() {
        let events = captured(async {
            record_best_effort(
                &(Arc::new(Healthy) as SharedAuditSink),
                "key.revoke",
                "did:key:zActor",
                None,
                "success",
                None,
                None,
            )
            .await;
        });

        assert!(
            !events
                .iter()
                .any(|(target, ..)| target == AUDIT_WRITE_FAILURE_TARGET),
            "nothing failed, so nothing should be reported: {events:?}"
        );
    }

    /// A plain-keyspace store with rows at the given Unix seconds; the plain
    /// sink keys rows by the entry's own timestamp, so old rows can be made.
    fn store_with_rows_at(dir: &std::path::Path, at: &[u64]) -> KeyspaceHandle {
        let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.to_path_buf(),
        })
        .expect("store")
        .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let audit = store.keyspace("audit").expect("audit");
        let sink = KeyspaceAuditSink::new(audit.clone());
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        for (i, secs) in at.iter().enumerate() {
            rt.block_on(sink.record(&AuditLogEntry {
                id: format!("row-{i}"),
                timestamp: *secs,
                action: "op".to_string(),
                actor: "did:key:z6MkA".to_string(),
                resource: None,
                outcome: "success".to_string(),
                channel: None,
                context_id: None,
                detail: None,
            }))
            .expect("record");
        }
        audit
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    fn sweep_lines(events: &[(String, tracing::Level, String)]) -> Vec<(tracing::Level, String)> {
        events
            .iter()
            .filter(|(.., fields)| fields.contains("audit retention"))
            .map(|(_, level, fields)| (*level, fields.clone()))
            .collect()
    }

    #[test]
    fn the_oldest_entry_is_read_from_its_key() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let empty_dir = tempfile::tempdir().unwrap();
        let empty = store_with_rows_at(empty_dir.path(), &[]);
        assert_eq!(rt.block_on(oldest_entry_secs(&empty)).unwrap(), None);

        let dir = tempfile::tempdir().unwrap();
        let audit = store_with_rows_at(dir.path(), &[1_700_000_500, 1_700_000_100]);
        assert_eq!(
            rt.block_on(oldest_entry_secs(&audit)).unwrap(),
            Some(1_700_000_100)
        );
    }

    #[test]
    fn a_sweep_that_removes_entries_says_how_many_at_info() {
        let dir = tempfile::tempdir().unwrap();
        let now = now_secs();
        let audit = store_with_rows_at(dir.path(), &[1_000, 2_000, 3_000, now]);
        let removed = Arc::new(Mutex::new(None));
        let events = captured({
            let removed = Arc::clone(&removed);
            let audit = audit.clone();
            async move {
                *removed.lock().unwrap() = sweep_expired_logged(&audit, 28, false).await;
            }
        });
        assert_eq!(*removed.lock().unwrap(), Some(3));
        let lines = sweep_lines(&events);
        assert_eq!(lines.len(), 1, "{lines:?}");
        let (level, fields) = &lines[0];
        assert_eq!(*level, tracing::Level::INFO);
        assert!(fields.contains("removed=3"), "{fields}");
        assert!(fields.contains("retention_days=28"), "{fields}");
        let oldest =
            vta_sdk::tt_time::rfc3339_offset(affinidi_time::from_unix_seconds(now as i64).unwrap())
                .unwrap();
        assert!(
            fields.contains(&oldest),
            "the line names the oldest surviving entry: {fields}"
        );
    }

    #[test]
    fn a_sweep_with_nothing_to_remove_reports_once_when_asked() {
        let dir = tempfile::tempdir().unwrap();
        let audit = store_with_rows_at(dir.path(), &[now_secs()]);

        let events = captured({
            let audit = audit.clone();
            async move {
                assert_eq!(sweep_expired_logged(&audit, 28, true).await, Some(0));
            }
        });
        let lines = sweep_lines(&events);
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0].0, tracing::Level::INFO);
        assert!(lines[0].1.contains("removed=0"), "{}", lines[0].1);

        let events = captured(async move {
            assert_eq!(sweep_expired_logged(&audit, 28, false).await, Some(0));
        });
        let lines = sweep_lines(&events);
        assert!(
            lines
                .iter()
                .all(|(level, _)| *level == tracing::Level::DEBUG),
            "an empty sweep after the first is not news: {lines:?}"
        );
    }
}
