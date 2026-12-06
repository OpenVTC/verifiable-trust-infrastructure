//! Signed audit checkpoints for the VTA's audit log.
//!
//! The log is a hash chain ([`crate::shared_chained_sink`]), and a hash chain
//! is unkeyed: anyone who can write the `audit` keyspace can restamp it after
//! an edit, or cut its tail off and leave a shorter chain that still verifies.
//! A checkpoint is a periodic commitment to the chain's head **and the number
//! of entries behind it**, signed with this VTA's own authentication key, so a
//! log shorter than a signed checkpoint claims is truncation that cannot be
//! hidden without that key. The type, the signature scheme and the threat
//! model are `vti_common::audit::checkpoint`'s — the VTC signs its own log the
//! same way (#708) — and this module is the VTA's wiring of them.
//!
//! Every HCP event is a row of this log (`vta_hcp::events`), so checkpoints
//! are what lets the VTA hold its HCP audit log at the `signed-checkpoints`
//! integrity level (HCP 8.7) rather than `hash-chained`.
//!
//! # Retention
//!
//! Unlike the VTC's, the VTA's log is pruned ([`crate::cleanup_expired_logs`]),
//! which leaves a [`crate::PruneWatermark`] counting what it removed. A
//! checkpoint's `entry_count` counts **every chained entry the log has ever
//! held** — the watermark's `pruned_entries` plus the chained rows still there —
//! so an honest sweep never reads as truncation. The watermark lives beside
//! the rows and is as rewritable as they are; what the count check proves is
//! that the log was not shortened *below* a signed count, which a rewritten
//! watermark cannot raise without also inventing the pruned entries' hashes.
//! A checkpoint whose head was itself pruned since can no longer have its
//! anchor checked; its count still is.
//!
//! # Cadence
//!
//! Time-based, `[audit_checkpoints] interval_secs` (default 15 minutes, `0`
//! disables, at least 60 s): the interval is the window in which entries are
//! covered by the chain alone. A tick with nothing new emits nothing.
//!
//! A tick reads only what was written since the last checkpoint
//! ([`measure_since`]): the rows newer than its signed head, newest first,
//! each checked to chain onto the next. It falls back to walking the whole
//! log ([`measure_chain`]) when that cannot be shown, so the cost of a tick
//! follows the write rate, not the size of the retained log. `verify` still
//! walks the whole log.

use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use ed25519_dalek::SigningKey;
use tracing::{debug, info, warn};
use uuid::Uuid;
use vti_common::audit::{
    AuditCheckpoint, CheckpointAudit, CheckpointBreak, CheckpointClaim, GENESIS_HASH,
    verify_checkpoints,
};
use vti_common::error::AppError;
use vti_common::store::{KeyspaceHandle, ScanOpts};

use crate::VtaAuditEnvelope;

/// Rows read per page while walking the log.
const SCAN_BATCH: usize = 500;

/// Where the audit chain stands, as measured by walking the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainState {
    /// `entry_hash` of the newest chained envelope ([`GENESIS_HASH`] when
    /// there is none, and the watermark's head when only pruned ones were).
    pub head: [u8; 32],
    /// `event_id` of that envelope ([`Uuid::nil`] when there is none left).
    pub head_event_id: Uuid,
    /// Chained entries the log has ever held: the retention sweep's
    /// `pruned_entries` plus the chained rows still present.
    pub entry_count: u64,
    /// Of `entry_count`, how many the retention sweep removed.
    pub pruned_entries: u64,
}

/// Walk the log and measure the chain, also answering the `entry_hash` the
/// log now holds for `find`, from the same walk.
///
/// Linear in the log's size; called once per verify, and by a checkpoint only
/// when [`measure_since`] cannot answer. The count is recounted from the rows themselves, never read from a
/// pointer kept beside them, because a pointer is as rewritable as the rows.
/// Rows that are not envelopes, and envelopes from before the chain
/// (`schema_version < 2`), are not counted — the verifier skips them too.
pub async fn measure_chain(
    audit_ks: &KeyspaceHandle,
    find: Option<Uuid>,
) -> Result<(ChainState, Option<[u8; 32]>), AppError> {
    let watermark = crate::prune_watermark(audit_ks).await?;
    let pruned = watermark.as_ref().map_or(0, |w| w.pruned_entries as u64);
    let mut head = watermark
        .as_ref()
        .and_then(|w| hex::decode(&w.head).ok())
        .and_then(|raw| <[u8; 32]>::try_from(raw).ok())
        .unwrap_or(GENESIS_HASH);
    let mut head_event_id = Uuid::nil();
    let mut live = 0u64;
    let mut found = None;

    let mut pages = audit_ks.scan_pager(ScanOpts::new("log:", SCAN_BATCH));
    loop {
        let rows = pages.next_page().await?;
        if rows.is_empty() {
            break;
        }
        for (_key, value) in &rows {
            let Ok(env) = serde_json::from_slice::<VtaAuditEnvelope>(value) else {
                continue;
            };
            if found.is_none() && find == Some(env.event_id) {
                found = Some(env.entry_hash);
            }
            if env.schema_version < 2 {
                continue;
            }
            head = env.entry_hash;
            head_event_id = env.event_id;
            live += 1;
        }
    }

    Ok((
        ChainState {
            head,
            head_event_id,
            entry_count: pruned + live,
            pruned_entries: pruned,
        },
        found,
    ))
}

/// Every checkpoint, oldest first.
///
/// An unparseable checkpoint is an error, not a skip: checkpoints are what is
/// trusted, so dropping one quietly would let an adversary erase an
/// inconvenient attestation by corrupting it.
pub async fn load_checkpoints(
    checkpoint_ks: &KeyspaceHandle,
) -> Result<Vec<AuditCheckpoint>, AppError> {
    let mut rows = checkpoint_ks.prefix_iter_raw(Vec::new()).await?;
    rows.sort_by(|(a, _), (b, _)| a.cmp(b));
    rows.iter()
        .map(|(key, value)| {
            serde_json::from_slice::<AuditCheckpoint>(value).map_err(|e| {
                AppError::Internal(format!(
                    "unparseable audit checkpoint at {}: {e}",
                    String::from_utf8_lossy(key)
                ))
            })
        })
        .collect()
}

/// The newest checkpoint, read alone: checkpoint keys sort by time
/// ([`AuditCheckpoint::storage_key`]), so it is the last key in the keyspace.
/// The checkpoints are never pruned, so [`load_checkpoints`] grows without
/// bound; emitting needs only this one. An unparseable newest checkpoint is
/// an error, as in [`load_checkpoints`].
pub async fn latest_checkpoint(
    checkpoint_ks: &KeyspaceHandle,
) -> Result<Option<AuditCheckpoint>, AppError> {
    let rows = checkpoint_ks
        .scan_raw(ScanOpts::newest_first(Vec::new(), 1))
        .await?;
    rows.first()
        .map(|(key, value)| {
            serde_json::from_slice::<AuditCheckpoint>(value).map_err(|e| {
                AppError::Internal(format!(
                    "unparseable audit checkpoint at {}: {e}",
                    String::from_utf8_lossy(key)
                ))
            })
        })
        .transpose()
}

/// Measure the chain from `prev` forward, reading only the rows written since
/// it, newest first. `None` means "walk the whole log instead"
/// ([`measure_chain`]), and is the answer whenever the shortcut cannot be
/// shown to give the same count:
///
/// - `prev` anchors to no entry (an empty log), or its anchor has been pruned;
/// - its anchor is not found, or found with a different `entry_hash`;
/// - the rows after it do not chain: each must name the next older one as its
///   `prev_hash`, and the oldest must name `prev`'s head. A clock that stepped
///   back puts a row below the head in key order and breaks this, as does a
///   removed or rewritten row among the new ones.
///
/// When it answers, the count is `prev.entry_count` plus the new rows: what
/// the full walk would find on an honestly kept (and honestly pruned) log.
/// What it does not re-check is the log *below* `prev`'s head. A removal
/// there is no longer refused at emission; it is still found by [`verify`]
/// (VTI-AUD-004), as `truncated` against the signed count, which a later
/// checkpoint only carries forward. Callers pass only a `prev` whose
/// signature they have checked, so a rewritten checkpoint row cannot steer
/// the count.
///
/// Cost: one row per entry written since `prev`, plus the watermark, instead
/// of one per entry in the log.
pub async fn measure_since(
    audit_ks: &KeyspaceHandle,
    prev: &AuditCheckpoint,
) -> Result<Option<ChainState>, AppError> {
    if prev.head == GENESIS_HASH {
        return Ok(None);
    }
    let pruned = crate::prune_watermark(audit_ks)
        .await?
        .map_or(0, |w| w.pruned_entries as u64);
    if prev.entry_count <= pruned {
        return Ok(None);
    }

    let mut newest: Option<(/* head */ [u8; 32], /* event */ Uuid)> = None;
    // The `prev_hash` the next older chained row must have as its own hash.
    let mut expected: Option<[u8; 32]> = None;
    let mut new_rows = 0u64;
    let mut pages = audit_ks.scan_pager(ScanOpts::newest_first("log:", SCAN_BATCH));
    loop {
        let rows = pages.next_page().await?;
        if rows.is_empty() {
            // Walked off the oldest row without meeting the anchor.
            return Ok(None);
        }
        for (_key, value) in &rows {
            let Ok(env) = serde_json::from_slice::<VtaAuditEnvelope>(value) else {
                continue;
            };
            if env.schema_version < 2 {
                continue;
            }
            if let Some(hash) = expected
                && hash != env.entry_hash
            {
                return Ok(None);
            }
            if env.event_id == prev.head_event_id {
                if env.entry_hash != prev.head {
                    return Ok(None);
                }
                let (head, head_event_id) = newest.unwrap_or((prev.head, prev.head_event_id));
                return Ok(Some(ChainState {
                    head,
                    head_event_id,
                    entry_count: prev.entry_count + new_rows,
                    pruned_entries: pruned,
                }));
            }
            newest.get_or_insert((env.entry_hash, env.event_id));
            expected = Some(env.prev_hash);
            new_rows += 1;
        }
    }
}

/// Sign and keep a checkpoint of the log as it stands, unless nothing has been
/// written since the last one. Returns the new checkpoint, if one was made.
///
/// Refuses to sign a count below one already signed: that is the truncation
/// signature, and signing it would launder it into a fresh "this is fine".
pub async fn emit_checkpoint(
    audit_ks: &KeyspaceHandle,
    checkpoint_ks: &KeyspaceHandle,
    signing_key: &SigningKey,
    verification_method: &str,
    now: DateTime<Utc>,
) -> Result<Option<AuditCheckpoint>, AppError> {
    let previous = latest_checkpoint(checkpoint_ks).await?;
    let previous = previous.as_ref();
    // Count only what was written since the last checkpoint when that
    // checkpoint is ours and the new rows chain onto its head; otherwise, and
    // whenever anything about that does not hold, walk the whole log.
    let incremental = match previous {
        Some(prev)
            if prev.verification_method == verification_method
                && prev.verify_signature(&signing_key.verifying_key().to_bytes()) =>
        {
            measure_since(audit_ks, prev).await?
        }
        _ => None,
    };
    let state = match incremental {
        Some(state) => state,
        None => {
            debug!("audit checkpoint: measuring the whole log");
            measure_chain(audit_ks, None).await?.0
        }
    };

    if let Some(prev) = previous {
        if prev.entry_count == state.entry_count && prev.head == state.head {
            return Ok(None);
        }
        if state.entry_count < prev.entry_count {
            return Err(AppError::Internal(format!(
                "refusing to checkpoint: the audit log has held {} chained entries but the last \
                 checkpoint attests to {}. This is the truncation signature — investigate \
                 before checkpointing again.",
                state.entry_count, prev.entry_count
            )));
        }
    }

    let checkpoint = AuditCheckpoint::sign(
        CheckpointClaim {
            checkpoint_id: Uuid::new_v4(),
            head: state.head,
            entry_count: state.entry_count,
            head_event_id: state.head_event_id,
            checkpoint_at: now,
            prev_checkpoint: previous.map(AuditCheckpoint::link_hash),
            verification_method: verification_method.to_string(),
        },
        signing_key,
    );
    checkpoint_ks
        .insert(checkpoint.storage_key(), &checkpoint)
        .await?;
    info!(
        entry_count = checkpoint.entry_count,
        checkpoint_id = %checkpoint.checkpoint_id,
        "signed audit checkpoint",
    );
    Ok(Some(checkpoint))
}

/// Measure `state` against `newest`, an **already-verified** checkpoint
/// ([`verify_checkpoints`]). `anchor` is the `entry_hash` the log now holds
/// for `newest.head_event_id`, from the measuring walk.
///
/// A checkpoint whose head the retention sweep has since removed
/// (`entry_count <= pruned_entries`) has no anchor left to check; its count
/// still is.
#[must_use]
pub fn judge(
    newest: Option<&AuditCheckpoint>,
    state: &ChainState,
    anchor: Option<[u8; 32]>,
) -> CheckpointAudit {
    let Some(cp) = newest else {
        return CheckpointAudit::NoCheckpoints;
    };
    if state.entry_count < cp.entry_count {
        return CheckpointAudit::Truncated {
            attested: cp.entry_count,
            found: state.entry_count,
        };
    }
    let anchor_pruned = cp.entry_count <= state.pruned_entries;
    if cp.head != GENESIS_HASH && !anchor_pruned {
        match anchor {
            Some(hash) if hash == cp.head => {}
            other => {
                return CheckpointAudit::HeadMismatch {
                    head_event_id: cp.head_event_id,
                    found: other.is_some(),
                };
            }
        }
    }
    CheckpointAudit::Consistent {
        checkpoint_at: cp.checkpoint_at,
        attested_entries: cp.entry_count,
        unattested_entries: state.entry_count.saturating_sub(cp.entry_count),
    }
}

/// What verifying the checkpoints found, as `audit/verify` reports it under
/// this VTA's `ext`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointFinding {
    /// `noCheckpoints`, `consistent`, `truncated`, `headMismatch`,
    /// `chainBroken` or `unverifiable`.
    pub status: &'static str,
    /// Why, for every status but `consistent` and `noCheckpoints`.
    pub detail: Option<String>,
    /// Checkpoints whose signatures verified.
    pub verified_checkpoints: usize,
    /// Entries the newest checkpoint attests to.
    pub attested_entries: Option<u64>,
    /// Chained entries written since it: covered by the chain alone.
    pub unattested_entries: Option<u64>,
    /// When the newest checkpoint was signed.
    pub newest_checkpoint_at: Option<DateTime<Utc>>,
}

/// Verify every checkpoint and measure the log against the newest. Never
/// fails: every problem is a status an operator can act on.
///
/// `keys` maps a verification method to its Ed25519 public key — this VTA's
/// own authentication key as it stands. A checkpoint signed under a key this
/// VTA no longer holds (a rotation, or a log restored from another identity)
/// is `unverifiable` rather than broken: it proves nothing either way.
pub async fn verify(
    audit_ks: &KeyspaceHandle,
    checkpoint_ks: &KeyspaceHandle,
    keys: &BTreeMap<String, Vec<u8>>,
) -> CheckpointFinding {
    let fail = |status: &'static str, detail: String| CheckpointFinding {
        status,
        detail: Some(detail),
        verified_checkpoints: 0,
        attested_entries: None,
        unattested_entries: None,
        newest_checkpoint_at: None,
    };
    let checkpoints = match load_checkpoints(checkpoint_ks).await {
        Ok(c) => c,
        Err(e) => return fail("chainBroken", format!("could not load checkpoints: {e}")),
    };
    if let Some(unknown) = checkpoints
        .iter()
        .find(|c| !keys.contains_key(&c.verification_method))
    {
        return fail(
            "unverifiable",
            format!(
                "checkpoint {} was signed by {}, a key this VTA does not hold",
                unknown.checkpoint_id, unknown.verification_method
            ),
        );
    }
    let newest = match verify_checkpoints(&checkpoints, |vm| keys.get(vm).cloned()) {
        Ok(n) => n,
        Err(brk) => {
            let detail = match brk {
                CheckpointBreak::BadSignature { index, .. } => {
                    format!("checkpoint {index} has a signature that does not verify")
                }
                CheckpointBreak::BrokenLink { index, .. } => {
                    format!("checkpoint {index} does not link to the one before it")
                }
                CheckpointBreak::CountWentBackwards {
                    index,
                    previous,
                    claimed,
                    ..
                } => format!(
                    "checkpoint {index} attests {claimed} entries, fewer than the {previous} \
                     before it"
                ),
            };
            return fail("chainBroken", detail);
        }
    };
    let (state, anchor) = match measure_chain(audit_ks, newest.map(|cp| cp.head_event_id)).await {
        Ok(m) => m,
        Err(e) => return fail("chainBroken", format!("could not measure the log: {e}")),
    };
    let mut finding = CheckpointFinding {
        status: "consistent",
        detail: None,
        verified_checkpoints: checkpoints.len(),
        attested_entries: newest.map(|cp| cp.entry_count),
        unattested_entries: None,
        newest_checkpoint_at: newest.map(|cp| cp.checkpoint_at),
    };
    match judge(newest, &state, anchor) {
        CheckpointAudit::NoCheckpoints => finding.status = "noCheckpoints",
        CheckpointAudit::Consistent {
            unattested_entries, ..
        } => finding.unattested_entries = Some(unattested_entries),
        CheckpointAudit::Truncated { attested, found } => {
            finding.status = "truncated";
            finding.detail = Some(format!(
                "the log has held {found} chained entries but a signed checkpoint attests to \
                 {attested}"
            ));
        }
        CheckpointAudit::HeadMismatch {
            head_event_id,
            found,
        } => {
            finding.status = "headMismatch";
            finding.detail = Some(if found {
                format!("the entry {head_event_id} a checkpoint anchors to has been altered")
            } else {
                format!("the entry {head_event_id} a checkpoint anchors to is gone")
            });
        }
    }
    finding
}

/// Emit one checkpoint and log the outcome. A failure is logged loudly and
/// left for the next tick; it never stops the emitter.
pub async fn emit_and_log(
    audit_ks: &KeyspaceHandle,
    checkpoint_ks: &KeyspaceHandle,
    signing_key: &SigningKey,
    verification_method: &str,
) {
    if let Err(e) = emit_checkpoint(
        audit_ks,
        checkpoint_ks,
        signing_key,
        verification_method,
        Utc::now(),
    )
    .await
    {
        warn!(error = %e, security_alert = true, "audit checkpoint not emitted");
    }
}

#[cfg(test)]
#[path = "checkpoint_tests.rs"]
mod tests;
