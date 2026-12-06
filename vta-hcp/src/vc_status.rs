//! The VC Evidence Profile's credential status after ingest (HCP 14.7): the
//! gate every disclosure to a Context Client passes, and the sweep that keeps
//! the cached status lists fresh and moves entries between `active`,
//! `suspended` and `revoked`.
//!
//! A disclosure never fetches a list ([`disclosable`] reads the cache only),
//! so no fetch is timed to a disclosure (HCP 14.7, "Before disclosure"). The
//! sweep ([`refresh_statuses`]) re-reads every list it relies on once it is
//! half the policy's `credential_status_interval` old, so a list in use stays
//! within the interval while its issuer answers; one that cannot be fetched
//! ages out and the entries resting on it are withheld until it can.

use chrono::{DateTime, Duration, Utc};
use serde_json::{Value, json};

use crate::ctx::HcpCtx;
use crate::error::HcpError;
use crate::events::{self, CredentialStatusFacts, EventOutcome, HcpEvent, HcpEventKind};
use crate::model::{EntryRecord, EntryStatus};
use crate::vc_evidence::{
    CredentialSources, CredentialState, content_credential, credential_issuer, credential_state,
    status_established,
};

/// How many times a status change re-reads an entry a concurrent write keeps
/// changing before leaving it to the next pass.
const CAS_ATTEMPTS: usize = 4;

/// The policy's `credential_status_interval`, as a chrono duration.
#[must_use]
pub fn status_interval(ctx: &HcpCtx<'_>) -> Duration {
    Duration::from_std(ctx.policy().credential_status_interval())
        .unwrap_or_else(|_| Duration::hours(1))
}

/// Whether `entry` may be disclosed to a Context Client at `now` as far as
/// its content credential's status goes (HCP 14.7): it rests on no
/// credential with a `credentialStatus`, or every list that credential names
/// is cached, no older than the interval, and clear. Reads the cache only.
#[must_use]
pub fn disclosable(ctx: &HcpCtx<'_>, entry: &EntryRecord, now: DateTime<Utc>) -> bool {
    let Ok(write) = serde_json::to_value(&entry.write) else {
        return false;
    };
    status_established(
        &write,
        ctx.credentials().and_then(CredentialSources::cache),
        status_interval(ctx),
        now,
    )
}

/// What one pass of [`refresh_statuses`] did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct RefreshOutcome {
    /// Credentials whose status was established this pass.
    pub checked: usize,
    /// Credentials whose status could not be established (left as they
    /// were; a content credential's entry is withheld once its list ages
    /// out).
    pub unknown: usize,
    /// Status changes recorded (`context.credentialStatus`).
    pub changed: usize,
}

/// The entry status a content credential's `state` leaves an entry in
/// `current`, where it changes.
fn next_status(current: EntryStatus, state: CredentialState) -> Option<EntryStatus> {
    match (current, state) {
        (EntryStatus::Active | EntryStatus::Suspended, CredentialState::Revoked) => {
            Some(EntryStatus::Revoked)
        }
        (EntryStatus::Active, CredentialState::Suspended) => Some(EntryStatus::Suspended),
        (EntryStatus::Suspended, CredentialState::Valid) => Some(EntryStatus::Active),
        _ => None,
    }
}

/// Re-check the status of every credential an `active` or `suspended`
/// entry carries (HCP 14.7, 14.8), reading each list from the cache while it
/// is younger than half the interval and fetching it otherwise:
///
/// - a content credential revoked moves its entry to `revoked` (left only by
///   a revision carrying a new credential), suspended to `suspended`, and a
///   `suspended` entry whose suspension is lifted back to `active`;
/// - a supporting credential found revoked or suspended has its
///   `verification` set `failed`; the entry's status is unchanged (HCP 14.8);
///
/// each change recorded as `context.credentialStatus` before it is stored.
/// A credential whose status cannot be established changes nothing. Run by
/// the spine on its sweep; without credential sources it does nothing.
pub async fn refresh_statuses(ctx: &HcpCtx<'_>) -> Result<RefreshOutcome, HcpError> {
    let mut outcome = RefreshOutcome::default();
    let Some(sources) = ctx.credentials() else {
        return Ok(outcome);
    };
    let now = ctx.now();
    let fresh = status_interval(ctx) / 2;
    for listed in ctx.stores().entries().await? {
        if !matches!(listed.status, EntryStatus::Active | EntryStatus::Suspended) {
            continue;
        }
        let Ok(write) = serde_json::to_value(&listed.write) else {
            continue;
        };
        let Some(items) = write.get("evidence").and_then(Value::as_array) else {
            continue;
        };
        let content = content_credential(&write);
        for (i, item) in items.iter().enumerate() {
            let Some(credential) = item.get("credential") else {
                continue;
            };
            if credential.get("credentialStatus").is_none() {
                continue;
            }
            let is_content = content.is_some_and(|c| std::ptr::eq(c, credential));
            let role = if is_content { "content" } else { "supports" };
            if !is_content
                && item.pointer("/verification/result").and_then(Value::as_str) != Some("verified")
            {
                continue;
            }
            let Some(issuer) = credential_issuer(credential) else {
                continue;
            };
            let state = match credential_state(credential, issuer, sources, Some(fresh), now).await
            {
                Ok(s) => s,
                Err(f) => {
                    tracing::debug!(
                        entry = %listed.id,
                        check = f.detail(),
                        "credential status not established; entry left as it was"
                    );
                    outcome.unknown += 1;
                    continue;
                }
            };
            outcome.checked += 1;
            if apply(ctx, &listed, i, role, state).await? {
                outcome.changed += 1;
            }
        }
    }
    Ok(outcome)
}

/// Apply `state`, the status of evidence item `index` (`role`) of `listed`,
/// where it changes anything: record `context.credentialStatus`, then store
/// the change, re-reading the entry while a concurrent write changes it.
/// `true` if a change was stored.
async fn apply(
    ctx: &HcpCtx<'_>,
    listed: &EntryRecord,
    index: usize,
    role: &str,
    state: CredentialState,
) -> Result<bool, HcpError> {
    for _ in 0..CAS_ATTEMPTS {
        let Some(read) = ctx.stores().entry_for_update(&listed.id).await? else {
            return Ok(false);
        };
        // A revision or withdrawal since the listing: the next pass sees it.
        if read.record.version != listed.version
            || !matches!(
                read.record.status,
                EntryStatus::Active | EntryStatus::Suspended
            )
        {
            return Ok(false);
        }
        let mut next = read.record.clone();
        if role == "content" {
            let Some(status) = next_status(read.record.status, state) else {
                return Ok(false);
            };
            next.status = status;
        } else {
            if state == CredentialState::Valid {
                return Ok(false);
            }
            let mut write = serde_json::to_value(&next.write)
                .map_err(|e| HcpError::Internal(format!("entry write: {e}")))?;
            let Some(item) = write.get_mut("evidence").and_then(|e| e.get_mut(index)) else {
                return Ok(false);
            };
            if item.pointer("/verification/result").and_then(Value::as_str) != Some("verified") {
                return Ok(false);
            }
            item["verification"] = json!({ "result": "failed", "at": crate::entries::at(ctx.now()), "by": "provider" });
            next.write = serde_json::from_value(write)
                .map_err(|e| HcpError::Internal(format!("entry write: {e}")))?;
        }
        let ev = HcpEvent::new(HcpEventKind::ContextCredentialStatus, EventOutcome::Success)
            .with_entry(&listed.id)
            .with_categories(listed.categories())
            .with_credential_status(CredentialStatusFacts::new(
                index,
                role,
                state.as_str(),
                next.status.as_str(),
            ));
        events::record(ctx, &ev).await?;
        if ctx.stores().replace_entry(&read, &next).await? {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn next_status_moves_between_the_resting_states() {
        use CredentialState as C;
        use EntryStatus as E;
        assert_eq!(next_status(E::Active, C::Revoked), Some(E::Revoked));
        assert_eq!(next_status(E::Suspended, C::Revoked), Some(E::Revoked));
        assert_eq!(next_status(E::Active, C::Suspended), Some(E::Suspended));
        assert_eq!(next_status(E::Suspended, C::Valid), Some(E::Active));
        assert_eq!(next_status(E::Active, C::Valid), None);
        assert_eq!(next_status(E::Suspended, C::Suspended), None);
        assert_eq!(next_status(E::Revoked, C::Valid), None);
        assert_eq!(next_status(E::Deleted, C::Revoked), None);
    }
}
