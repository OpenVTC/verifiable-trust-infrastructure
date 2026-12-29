//! A departed granter's grants — `docs/05-design-notes/vtc-admin-roles.md`
//! §6.3 and §11.2; **VTI-ACL-071**, **VTI-ACL-073**.
//!
//! A grant is a delegation, recorded in the entry's `delegated_by`. A delegated
//! entry must not retain authority its delegator has since lost
//! (`acl/_shared/0.2` CONVENTIONS §9): when a granter's entry is removed or
//! narrowed so that it no longer covers an entry it granted
//! ([`super::granting::covers_entry`]), that entry goes **to review**, and is
//! **withdrawn** — its administrative authority removed, its membership kept —
//! unless an administrator re-affirms it within the action lifetime
//! (`acl.action_lifetime`).
//!
//! ## What re-affirming is
//!
//! Writing the entry again with `acl/update` (0.1 or 0.2) — even unchanged — by
//! an administrator who covers it. That write is a grant like any other: bounded
//! by the writer's own authority (§6.3) and gated as one, and it records the
//! writer as the new `delegated_by`, which is exactly what re-affirming means.
//! The review is then closed ([`clear`]).
//!
//! ## Where a review is decided
//!
//! In the **action list**: every review a departed granter leaves behind is
//! raised as one approval item (kind `acl.grants.review`,
//! [`crate::admin_actions::raise_grants_review`]) for the holders who may
//! approve `vtc.roles.assign`, other than the granter and the entries under
//! review. **Approving** re-affirms each listed grant the approver covers
//! ([`reaffirm`]) — the approver becomes its `delegated_by`, exactly as an
//! `acl/update` by that administrator would make it. **Declining** withdraws
//! them at once ([`withdraw_reviewed`]). **Letting it lapse** leaves them to
//! [`sweep`], the backstop that withdraws every review past its deadline
//! whether or not an item was raised (none is, when nobody could approve one).
//!
//! `acl/show` and `acl/list` (0.2) still render an entry under review with
//! `ext["org.openvtc"].delegationReview` = `{granter, deadline}`.
//!
//! ## What departs
//!
//! A granter departs when its entry is removed, narrowed so that it no longer
//! covers what it granted, or **expires**: the sweeper notices an expired (or
//! vanished) granter on its next pass, since nothing writes on expiry.

use serde::{Deserialize, Serialize};
use tracing::{info, warn};
use vtc_audit::{AclChangeData, AuditEvent};
use vti_common::error::AppError;

use super::{
    AclWriteRetry, AdminAuthority, VtcAclEntry, get_acl_entry, list_acl_entries, modify_acl_entry,
    modify_acl_entry_with,
};
use crate::auth::session::now_epoch;
use crate::server::AppState;

const REVIEW_PREFIX: &str = "delegation-review:";

/// An entry whose granter no longer covers it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DelegationReview {
    /// The delegated entry under review.
    pub subject: String,
    /// The granter it was delegated from, who has left or narrowed.
    pub granter: String,
    pub raised_at: u64,
    /// When it is withdrawn unless re-affirmed.
    pub deadline: u64,
}

fn key(subject: &str) -> String {
    format!("{REVIEW_PREFIX}{subject}")
}

/// The open review for `subject`, if any.
pub async fn review_for(
    state: &AppState,
    subject: &str,
) -> Result<Option<DelegationReview>, AppError> {
    state.admin_actions_ks.get(key(subject)).await
}

/// Every open review.
pub async fn list(state: &AppState) -> Result<Vec<DelegationReview>, AppError> {
    let mut out = Vec::new();
    for (_, v) in state
        .admin_actions_ks
        .prefix_iter_raw(REVIEW_PREFIX.as_bytes().to_vec())
        .await?
    {
        match serde_json::from_slice::<DelegationReview>(&v) {
            Ok(r) => out.push(r),
            Err(e) => warn!(error = %e, "delegation review: unreadable record"),
        }
    }
    Ok(out)
}

/// Close `subject`'s review: re-affirmed, or the entry is gone.
pub async fn clear(state: &AppState, subject: &str) -> Result<(), AppError> {
    state.admin_actions_ks.remove(key(subject)).await
}

/// `granter`'s entry has been removed (`after = None`) or rewritten to
/// `after`: put every live entry it delegated, and no longer covers, to review.
/// Returns how many were raised.
///
/// Called by every door that removes or narrows an entry, after its write.
pub async fn on_granter_changed(
    state: &AppState,
    granter: &str,
    after: Option<&VtcAclEntry>,
) -> Result<usize, AppError> {
    let now = now_epoch();
    let lifetime =
        crate::admin_actions::setting(state, crate::config_store::ACTION_LIFETIME).await?;
    let mut raised = Vec::new();
    for e in list_acl_entries(&state.acl_ks).await? {
        if e.delegated_by.as_deref() != Some(granter)
            || e.is_expired(now)
            || !e.admin.is_administrator()
        {
            continue;
        }
        // A granter's departure is carried out by `departure`: what it wrote
        // was transferred or suspended in the batch that removed it, and a
        // suspended dependant is withdrawn at its own deadline (VTI-ACL-075,
        // VTI-ACL-078). A review here is for a narrowing, or for a row whose
        // writer was never recorded.
        if e.lineage.suspension.is_some() || (after.is_none() && e.lineage.writer_entry.is_some()) {
            continue;
        }
        if after.is_some_and(|a| super::granting::covers_entry(a, &e, now)) {
            continue;
        }
        if review_for(state, &e.did).await?.is_some() {
            continue;
        }
        let review = DelegationReview {
            subject: e.did.clone(),
            granter: granter.to_string(),
            raised_at: now,
            deadline: now.saturating_add(lifetime),
        };
        state.admin_actions_ks.insert(key(&e.did), &review).await?;
        warn!(
            subject = %e.did,
            granter,
            deadline = review.deadline,
            "a delegated ACL entry's granter no longer covers it: under review, and withdrawn \
             unless re-affirmed (VTI-ACL-071)"
        );
        raised.push(e.did.clone());
    }
    // One item in the action list for all of them (§6.3).
    if let Err(e) = crate::admin_actions::raise_grants_review(
        state,
        granter,
        &raised,
        now.saturating_add(lifetime),
    )
    .await
    {
        warn!(granter, error = %e, "the grants review could not be raised; the sweeper still withdraws at the deadline");
    }
    Ok(raised.len())
}

/// `old` rolled its entry to `new` (`acl/swap-key`, a member's own rotation):
/// the same granter under a new name, not a departure. Every entry it
/// delegated now names `new`, and every open review follows its subject or
/// granter. Returns how many entries were re-pointed.
pub async fn repoint(state: &AppState, old: &str, new: &str) -> Result<u32, AppError> {
    let mut repointed = 0;
    // The entry's resource grants moved with it (phase C3): the holder index
    // follows, and every git grant this subject delegated names it anew.
    let _git = crate::git_ns::store::write_lock().await;
    if get_acl_entry(&state.acl_ks, new)
        .await?
        .is_some_and(|e| !e.resource_grants.is_empty())
    {
        super::resource_grant::index_holder(&state.acl_ks, new, true).await?;
    }
    super::resource_grant::index_holder(&state.acl_ks, old, false).await?;
    for listed in list_acl_entries(&state.acl_ks).await? {
        let names_old = listed.delegated_by.as_deref() == Some(old)
            || listed.resource_grants.iter().any(|g| {
                g.delegated_by == old || g.review.as_ref().is_some_and(|r| r.granter == old)
            })
            || listed.group_grants.iter().any(|g| g.delegated_by == old);
        if !names_old {
            continue;
        }
        // Re-pointed on the entry as stored when the write lands: only the
        // granter names move, and a change made to the rest meanwhile is kept.
        let moved = modify_acl_entry(&state.acl_ks, &listed.did, |e| {
            let mut entry_moved = false;
            if e.delegated_by.as_deref() == Some(old) {
                e.delegated_by = Some(new.to_string());
                entry_moved = true;
            }
            for g in e.resource_grants.iter_mut() {
                if g.delegated_by == old {
                    g.delegated_by = new.to_string();
                }
                if let Some(r) = g.review.as_mut()
                    && r.granter == old
                {
                    r.granter = new.to_string();
                }
            }
            for g in e.group_grants.iter_mut() {
                if g.delegated_by == old {
                    g.delegated_by = new.to_string();
                }
            }
            Ok(entry_moved)
        })
        .await?;
        if moved.is_some_and(|(_, m)| m) {
            repointed += 1;
        }
    }
    drop(_git);
    crate::groups::bindings::repoint(state.directory.ks(), old, new).await?;
    super::departure::repoint_binders(&state.acl_ks, old, new).await?;
    for mut review in list(state).await? {
        let moved = review.subject == old;
        if review.granter == old {
            review.granter = new.to_string();
        }
        if moved {
            // The review moves to its subject's new key as one store batch: a
            // crash between the removal and the insert lost the review.
            review.subject = new.to_string();
            let mut batch = vti_common::store::Batch::new();
            batch
                .remove(key(old))
                .insert(key(&review.subject), &review)?;
            state.admin_actions_ks.apply_batch(batch).await?;
        } else if review.granter == new {
            state
                .admin_actions_ks
                .insert(key(&review.subject), &review)
                .await?;
        }
    }
    Ok(repointed)
}

/// Re-affirm the grants `granter` made that are still under its review,
/// under the authority of the first of `approvers` who covers each — what an
/// approved `acl.grants.review` item does. Returns what was re-affirmed and
/// what nobody among them covered (left for the sweeper).
pub async fn reaffirm(
    state: &AppState,
    granter: &str,
    subjects: &[String],
    approvers: &[String],
) -> Result<serde_json::Value, AppError> {
    let now = now_epoch();
    let mut deciders = Vec::new();
    for d in approvers {
        if let Some(e) = get_acl_entry(&state.acl_ks, d).await? {
            deciders.push(e);
        }
    }
    let (mut reaffirmed, mut uncovered) = (Vec::new(), Vec::new());
    for subject in subjects {
        if review_for(state, subject).await?.is_none() {
            continue;
        }
        // Decided on the entry as stored when the write lands — re-affirmed or
        // rewritten since, nothing is left of this review; widened since, it
        // is re-affirmed only by a decider covering what it holds now.
        let decided = modify_acl_entry(&state.acl_ks, subject, |entry| {
            if entry.delegated_by.as_deref() != Some(granter) {
                return Ok(None);
            }
            let Some(by) = deciders
                .iter()
                .find(|d| super::granting::covers_entry(d, entry, now))
            else {
                return Ok(Some(None));
            };
            entry.delegated_by = Some(by.did.clone());
            entry.updated_at = Some(now);
            entry.updated_by = Some(by.did.clone());
            Ok(Some(Some(by)))
        })
        .await?;
        let (entry, by) = match decided {
            Some((entry, Some(Some(by)))) => (entry, by),
            Some((_, Some(None))) => {
                uncovered.push(subject.clone());
                continue;
            }
            _ => continue,
        };
        clear(state, subject).await?;
        if let Some(writer) = state.audit_writer.as_ref() {
            writer
                .write(
                    &by.did,
                    Some(subject),
                    AuditEvent::AclUpdated(AclChangeData {
                        did: entry.did.clone(),
                        role: entry
                            .admin
                            .admin_role
                            .as_ref()
                            .map(|r| r.to_string())
                            .unwrap_or_else(|| entry.role.to_string()),
                        contexts: entry.capability_list(),
                        expires_at: entry.expires_at.map(|e| e.to_string()),
                    }),
                )
                .await?;
        }
        info!(subject, granter, by = %by.did, "a departed granter's grant was re-affirmed");
        reaffirmed.push(subject.clone());
    }
    Ok(serde_json::json!({ "reaffirmed": reaffirmed, "notCovered": uncovered }))
}

/// Withdraw, now, the grants `granter` made that are still under its review —
/// a declined `acl.grants.review` item. Returns how many were withdrawn.
pub async fn withdraw_reviewed(
    state: &AppState,
    granter: &str,
    subjects: &[String],
) -> Result<usize, AppError> {
    let now = now_epoch();
    let mut withdrawn = 0;
    for subject in subjects {
        let Some(review) = review_for(state, subject).await? else {
            continue;
        };
        if review.granter != granter {
            continue;
        }
        let Some(mut entry) = get_acl_entry(&state.acl_ks, subject).await? else {
            clear(state, subject).await?;
            continue;
        };
        if entry.delegated_by.as_deref() != Some(granter) {
            clear(state, subject).await?;
            continue;
        }
        if super::admin_consent::is_live_role_assigner(&entry, now) {
            let _guard = crate::ceremony::lock_admin_set().await;
            if super::admin_consent::check_attrition(state, &entry.did)
                .await
                .is_err()
            {
                warn!(
                    subject,
                    "a declined review's grant is the last holder of vtc.roles.assign: kept"
                );
                continue;
            }
            withdraw(state, &mut entry, now).await?;
        } else {
            withdraw(state, &mut entry, now).await?;
        }
        clear(state, subject).await?;
        withdrawn += 1;
    }
    Ok(withdrawn)
}

/// Withdraw every entry whose review has passed its deadline unre-affirmed: its
/// administrative authority is removed (the membership and community role
/// stay), its sessions revoked and the change audited. Returns how many were
/// withdrawn.
pub async fn sweep(state: &AppState) -> Result<usize, AppError> {
    let now = now_epoch();
    // A granter that expired (or vanished) has departed as surely as one that
    // was removed, but nothing wrote when it did: raise its grants' review now.
    let entries = list_acl_entries(&state.acl_ks).await?;
    let mut departed: Vec<String> = entries
        .iter()
        .filter(|e| !e.is_expired(now) && e.admin.is_administrator())
        // A recorded writer's departure — removal or lapse — is carried out
        // by `departure` (and its sweep), not reviewed here.
        .filter(|e| e.lineage.writer_entry.is_none() && e.lineage.suspension.is_none())
        .filter_map(|e| e.delegated_by.clone())
        .filter(|g| {
            entries
                .iter()
                .find(|x| &x.did == g)
                .is_none_or(|x| x.is_expired(now))
        })
        .collect();
    departed.sort();
    departed.dedup();
    for granter in departed {
        on_granter_changed(state, &granter, None).await?;
    }
    let mut withdrawn = 0;
    for review in list(state).await? {
        if review.deadline > now {
            continue;
        }
        let Some(mut entry) = get_acl_entry(&state.acl_ks, &review.subject).await? else {
            clear(state, &review.subject).await?;
            continue;
        };
        // Re-affirmed since (a newer granter recorded): nothing to withdraw.
        if entry.delegated_by.as_deref() != Some(review.granter.as_str()) {
            clear(state, &review.subject).await?;
            continue;
        }
        // Never strand the community: the last holder of vtc.roles.assign is
        // kept, and the review stays open for a human to resolve.
        if super::admin_consent::is_live_role_assigner(&entry, now) {
            let _guard = crate::ceremony::lock_admin_set().await;
            if super::admin_consent::check_attrition(state, &entry.did)
                .await
                .is_err()
            {
                warn!(
                    subject = %entry.did,
                    "a delegated entry under review is the last holder of vtc.roles.assign: \
                     not withdrawn"
                );
                continue;
            }
            withdraw(state, &mut entry, now).await?;
        } else {
            withdraw(state, &mut entry, now).await?;
        }
        clear(state, &review.subject).await?;
        withdrawn += 1;
    }
    Ok(withdrawn)
}

async fn withdraw(state: &AppState, entry: &mut VtcAclEntry, now: u64) -> Result<(), AppError> {
    let granter = entry.delegated_by.clone().unwrap_or_default();
    // Withdrawn on the entry as stored when the write lands, and only while it
    // is still the delegation under review: re-affirmed meanwhile (a newer
    // granter recorded), it is left as it is.
    let under_review = entry.delegated_by.clone();
    let did = entry.did.clone();
    let written = modify_acl_entry_with(
        &state.acl_ks,
        &did,
        AclWriteRetry::privilege_reducing(),
        |e| {
            if e.delegated_by != under_review {
                return Ok(false);
            }
            e.admin = AdminAuthority::none();
            e.delegated_by = None;
            e.updated_at = Some(now);
            e.updated_by = Some("vtc:delegation-review".into());
            Ok(true)
        },
    )
    .await?;
    let Some((stored, true)) = written else {
        return Ok(());
    };
    *entry = stored;
    let _ = crate::routes::auth::revoke_sessions_for_did(&state.sessions_ks, &entry.did).await;
    if let Some(writer) = state.audit_writer.as_ref() {
        writer
            .write(
                "vtc:delegation-review",
                Some(&entry.did),
                AuditEvent::AclUpdated(AclChangeData {
                    did: entry.did.clone(),
                    role: entry.role.to_string(),
                    contexts: Vec::new(),
                    expires_at: entry.expires_at.map(|e| e.to_string()),
                }),
            )
            .await?;
    }
    info!(
        subject = %entry.did,
        granter,
        "delegated ACL entry withdrawn: its granter left and nobody re-affirmed it"
    );
    // Its own grants are now uncovered too.
    let did = entry.did.clone();
    on_granter_changed(state, &did, Some(&*entry)).await?;
    Ok(())
}
