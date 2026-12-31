//! Background pruning of expired ACL rows.
//!
//! Called from the storage thread's interval loop. Walks the ACL keyspace
//! once and deletes any rows whose `expires_at` has passed.
//!
//! Every deletion is logged at `info!` AND recorded in the audit log as
//! an `acl.expire` event so operators can correlate "DID not in ACL"
//! errors with the deletion that caused them. Without this trail, the
//! sweeper's removals are invisible — there's nothing for the operator
//! to grep / SIEM-query when an entry mysteriously stops working.

use tracing::{debug, info, warn};

use vta_audit::SharedAuditSink;
use vti_common::acl::{
    AclEntry, Departure, SuspensionCause, clear_departure_event, depart_acl_entry_if_unchanged,
    list_departure_events, withdraw_due_creator_records, withdraw_due_grants_if_unchanged,
};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

/// The actor the sweep's audit rows name.
const SWEEPER: &str = "system:sweeper";

fn now_epoch() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Sweep the ACL keyspace: every departure no request directs (VTI-ACL-074).
///
/// - An entry past its `expiresAt`, or past an uncleared `claimBy`, **lapses**:
///   it is removed, and every dependant of it — the entries and
///   `sign-attestation` grants it wrote — is suspended in the same batch
///   (VTI-ACL-075: "A departure by lapse or by withdrawal, which no caller
///   directs, MUST suspend every dependant").
/// - A suspended entry past its deadline is **withdrawn** (VTI-ACL-078): it is
///   removed, and its own dependants are suspended in turn, in the same batch.
/// - A suspended grant past its deadline is withdrawn from the entry carrying
///   it.
/// - A suspended context creator record past its deadline is withdrawn: it is
///   removed, and its context has no creator (VTI-CTX-029 item 3).
///
/// Each is one conditional batch ([`depart_acl_entry_if_unchanged`]): a row
/// changed since it was read is left for the next sweep. Each removal produces
/// an `info!` line and an `acl.expire` (or `acl.withdraw`) audit row; every
/// transfer, suspension and withdrawal the batch recorded is moved into the
/// audit log by [`audit_departure_events`] before this returns.
pub async fn sweep_expired(
    acl_ks: &KeyspaceHandle,
    audit: &SharedAuditSink,
) -> Result<(), AppError> {
    let now = now_epoch();
    let mut pruned = 0usize;

    let mut rows = crate::rows::rows(acl_ks, "acl:");
    while let Some((key, value)) = rows.next().await? {
        let entry: AclEntry = match serde_json::from_slice(&value) {
            Ok(e) => e,
            Err(e) => {
                debug!(
                    key = %String::from_utf8_lossy(&key),
                    error = %e,
                    "sweeper: skipping unreadable acl row",
                );
                continue;
            }
        };
        let did = entry.did.clone();
        let departure = if entry.is_expired(now) {
            // `claimBy` before `expiresAt`: an unrotated entry lapses at its
            // claim deadline first.
            let cause = if entry.is_past_claim_by(now) {
                SuspensionCause::ClaimLapsed
            } else {
                SuspensionCause::Expired
            };
            Some((
                Departure::lapse(&did, value.to_vec(), cause, SWEEPER),
                "acl.expire",
                "expired",
            ))
        } else if entry.suspension.as_ref().is_some_and(|s| s.due(now)) {
            Some((
                Departure::withdrawal(&did, value.to_vec(), SWEEPER),
                "acl.withdraw",
                "withdrawn",
            ))
        } else {
            None
        };
        let Some((departure, action, reason)) = departure else {
            if entry
                .attestation_grants
                .iter()
                .any(|g| g.suspension.as_ref().is_some_and(|s| s.due(now)))
                && !withdraw_due_grants_if_unchanged(acl_ks, value.to_vec(), now, SWEEPER).await?
            {
                debug!(did = %did, "sweeper: acl entry changed since it was read; left");
            }
            continue;
        };
        // Only while the row, and every dependant of it, is still as read: an
        // administrator who extended the expiry meanwhile keeps the entry.
        let Some(outcomes) = depart_acl_entry_if_unchanged(acl_ks, departure, |_, _| false).await?
        else {
            debug!(did = %did, "sweeper: acl entry changed since it was read; left");
            continue;
        };
        pruned += 1;

        info!(
            did = %did,
            role = %entry.role,
            expired_at = ?entry.expires_at,
            now_epoch = now,
            reason,
            dependants_suspended = outcomes.len(),
            "acl sweeper removed entry"
        );

        // The actor is `system:sweeper` because no human or consumer
        // triggered this: it is a background timer firing on a deadline.
        if let Err(e) =
            vta_audit::record(audit, action, SWEEPER, Some(&did), "success", None, None).await
        {
            warn!(
                did = %did,
                error = %e,
                "acl sweeper: removal succeeded but audit::record failed; audit log will be missing this removal"
            );
        }
    }

    if pruned > 0 {
        info!(
            acl_pruned = pruned,
            "acl sweeper removed lapsed or withdrawn rows"
        );
    }
    // An unreadable record stops this step only: a suspended record confers
    // nothing while it waits.
    match withdraw_due_creator_records(acl_ks, now, SWEEPER).await {
        Ok(0) => {}
        Ok(n) => info!(
            withdrawn = n,
            "acl sweeper withdrew suspended context creator records (VTI-ACL-078)"
        ),
        Err(e) => warn!(error = %e, "acl sweeper: context creator records not withdrawn"),
    }
    audit_departure_events(acl_ks, audit).await?;
    Ok(())
}

/// Move every recorded transfer, suspension, re-establishment and withdrawal
/// into the audit log (VTI-ACL-079), deleting each once its row is written.
/// An event whose audit row cannot be written is kept for the next pass, so a
/// crash or an audit outage loses none. Returns how many were moved.
pub async fn audit_departure_events(
    acl_ks: &KeyspaceHandle,
    audit: &SharedAuditSink,
) -> Result<usize, AppError> {
    let mut done = 0;
    for (key, read) in list_departure_events(acl_ks).await? {
        let (action, actor, resource, detail) = match &read {
            Ok(e) => (
                e.event.action(),
                e.actor.clone(),
                e.dependant
                    .subject
                    .clone()
                    .or_else(|| e.dependant.resource.clone())
                    .unwrap_or_else(|| "-".into()),
                format!(
                    "departed={}; departedEntry={}; dependant={}; subject={}; resource={}; \
                     adopter={}; cause={}; at={} (VTI-ACL-079)",
                    e.departed,
                    e.departed_entry.as_deref().unwrap_or("-"),
                    e.dependant.kind.as_str(),
                    e.dependant.subject.as_deref().unwrap_or("-"),
                    e.dependant.resource.as_deref().unwrap_or("-"),
                    e.adopter.as_deref().unwrap_or("-"),
                    e.cause.map_or("-", |c| c.as_str()),
                    e.at,
                ),
            ),
            Err(err) => (
                "acl.dependant.unreadable",
                "system:acl".to_string(),
                "-".to_string(),
                format!("departure event unreadable: {err}"),
            ),
        };
        if read.is_err() {
            warn!(security_alert = true, %detail, "departure event unreadable");
        }
        if vta_audit::record_with_detail(
            audit,
            action,
            &actor,
            Some(&resource),
            "success",
            None,
            None,
            Some(&detail),
        )
        .await
        .is_err()
        {
            continue;
        }
        clear_departure_event(acl_ks, key).await?;
        done += 1;
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vti_common::acl::{Role, store_acl_entry};
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    async fn fresh_store() -> (
        Store,
        KeyspaceHandle,
        SharedAuditSink,
        KeyspaceHandle,
        tempfile::TempDir,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let config = StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };
        let store = Store::open(&config)
            .unwrap()
            .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let acl_ks = store.keyspace(vta_keyspaces::ACL).unwrap();
        let audit_ks = store.keyspace(vta_keyspaces::AUDIT).unwrap();
        // Both halves: the sink the sweeper writes through, and the keyspace
        // the assertions read back from. They are the same storage here — the
        // split exists so a deployment can point the write half elsewhere.
        let audit: SharedAuditSink = vta_audit::shared_keyspace_sink(audit_ks.clone());
        (store, acl_ks, audit, audit_ks, dir)
    }

    fn entry(did: &str, expires_at: Option<u64>) -> AclEntry {
        AclEntry::new(did, Role::Admin, "test").with_expires_at(expires_at)
    }

    /// Expired entries get deleted; permanent (no `expires_at`)
    /// entries are untouched. This is the core invariant — without
    /// it, either the wallet's long-term DID would be permanently
    /// orphaned by stale entries, or every entry would be at risk.
    #[tokio::test]
    async fn sweeper_deletes_expired_and_preserves_permanent() {
        let (_store, acl_ks, audit, audit_ks, _dir) = fresh_store().await;

        let now = now_epoch();
        let expired = entry("did:key:zExpired", Some(now - 1));
        let live_ttl = entry("did:key:zLiveTtl", Some(now + 3600));
        let permanent = entry("did:key:zPermanent", None);
        store_acl_entry(&acl_ks, &expired).await.unwrap();
        store_acl_entry(&acl_ks, &live_ttl).await.unwrap();
        store_acl_entry(&acl_ks, &permanent).await.unwrap();

        sweep_expired(&acl_ks, &audit).await.unwrap();

        // Expired entry: gone.
        assert!(
            vti_common::acl::get_acl_entry(&acl_ks, &expired.did)
                .await
                .unwrap()
                .is_none(),
            "expired entry must be pruned"
        );
        // Live-TTL + permanent: still there.
        assert!(
            vti_common::acl::get_acl_entry(&acl_ks, &live_ttl.did)
                .await
                .unwrap()
                .is_some(),
            "live-TTL entry must NOT be pruned"
        );
        assert!(
            vti_common::acl::get_acl_entry(&acl_ks, &permanent.did)
                .await
                .unwrap()
                .is_some(),
            "permanent entry must NOT be pruned"
        );

        // Audit-log entry for the deletion exists under
        // `log:<timestamp>:<uuid>`. Without this, the sweeper's
        // removals would be invisible to forensic queries.
        let audit_rows = audit_ks.prefix_iter_raw("log:").await.unwrap();
        let mut found_expire_row_for_did = false;
        for (_, value) in audit_rows {
            let s = String::from_utf8_lossy(&value);
            if s.contains("acl.expire") && s.contains(&expired.did) {
                found_expire_row_for_did = true;
                break;
            }
        }
        assert!(
            found_expire_row_for_did,
            "audit log must contain an acl.expire entry for the pruned DID"
        );
    }

    /// Sweep over an empty keyspace is a no-op + does not panic.
    #[tokio::test]
    async fn sweeper_handles_empty_keyspace() {
        let (_store, acl_ks, audit, _audit_ks, _dir) = fresh_store().await;
        sweep_expired(&acl_ks, &audit).await.unwrap();
    }

    async fn audit_actions(audit_ks: &KeyspaceHandle) -> Vec<(String, String)> {
        audit_ks
            .prefix_iter_raw("log:")
            .await
            .unwrap()
            .into_iter()
            .filter_map(|(_, v)| {
                let row: serde_json::Value = serde_json::from_slice(&v).ok()?;
                Some((
                    row["action"].as_str()?.to_string(),
                    row["resource"].as_str().unwrap_or_default().to_string(),
                ))
            })
            .collect()
    }

    /// VTI-ACL-074, VTI-ACL-075, VTI-ACL-079: a lapse at `expiresAt` suspends
    /// the entries the lapsed entry wrote, in its batch, and each suspension
    /// reaches the audit log; a lapse at `claimBy` says so.
    #[tokio::test]
    async fn vti_acl_075_a_lapse_suspends_what_the_entry_wrote_and_audits_it() {
        let (_store, acl_ks, audit, audit_ks, _dir) = fresh_store().await;
        let now = now_epoch();
        let writer = entry("did:key:zLapsing", Some(now - 1));
        let unclaimed = entry("did:key:zUnclaimed", Some(now + 3600)).with_claim_by(Some(now - 1));
        let dep = entry("did:key:zDep", None).written_by(&writer);
        let dep2 = entry("did:key:zDep2", None).written_by(&unclaimed);
        for e in [&writer, &unclaimed, &dep, &dep2] {
            store_acl_entry(&acl_ks, e).await.unwrap();
        }
        sweep_expired(&acl_ks, &audit).await.unwrap();

        let get = |d: &'static str| {
            let ks = acl_ks.clone();
            async move { vti_common::acl::get_acl_entry(&ks, d).await.unwrap() }
        };
        assert!(get("did:key:zLapsing").await.is_none());
        assert!(get("did:key:zUnclaimed").await.is_none());
        let s = get("did:key:zDep").await.unwrap().suspension.unwrap();
        assert_eq!(s.cause, SuspensionCause::Expired);
        let s = get("did:key:zDep2").await.unwrap().suspension.unwrap();
        assert_eq!(s.cause, SuspensionCause::ClaimLapsed);
        // No revocation record: a lapse is not a revocation.
        assert!(
            vti_common::acl::get_revocation_record(&acl_ks, "did:key:zLapsing")
                .await
                .unwrap()
                .is_none()
        );
        let rows = audit_actions(&audit_ks).await;
        assert!(rows.contains(&("acl.dependant.suspend".into(), "did:key:zDep".into())));
        assert!(rows.contains(&("acl.dependant.suspend".into(), "did:key:zDep2".into())));
        assert!(
            list_departure_events(&acl_ks).await.unwrap().is_empty(),
            "every event moved into the audit log"
        );
    }

    /// VTI-ACL-078: a suspended entry past its deadline is withdrawn, and its
    /// own dependants are suspended in turn (the cascade); a suspended grant
    /// past its deadline is withdrawn from its carrier.
    #[tokio::test]
    async fn vti_acl_078_withdrawal_cascades() {
        let (_store, acl_ks, audit, audit_ks, _dir) = fresh_store().await;
        let now = now_epoch();
        let gone = entry("did:key:zGone", None);
        let mut mid = entry("did:key:zMid", None).written_by(&gone);
        // Revoked 40 days ago; its review period is over.
        mid.suspension = Some(
            serde_json::from_value(serde_json::json!({
                "departed": "did:key:zGone",
                "departed_entry": gone.entry_id,
                "cause": "revoked",
                "suspended_at": now - 40 * 86_400,
                "withdraw_after": now - 1,
            }))
            .unwrap(),
        );
        let leaf = entry("did:key:zLeaf", None).written_by(&mid);
        let mut carrier = entry("did:key:zCarrier", None);
        let mut g =
            vti_common::acl::AttestationGrant::written_by_entry("did:web:id.example", &gone);
        g.suspension = mid.suspension.clone();
        carrier.attestation_grants.push(g);
        for e in [&mid, &leaf, &carrier] {
            store_acl_entry(&acl_ks, e).await.unwrap();
        }
        sweep_expired(&acl_ks, &audit).await.unwrap();

        assert!(
            vti_common::acl::get_acl_entry(&acl_ks, "did:key:zMid")
                .await
                .unwrap()
                .is_none()
        );
        let leaf = vti_common::acl::get_acl_entry(&acl_ks, "did:key:zLeaf")
            .await
            .unwrap()
            .unwrap();
        let s = leaf.suspension.unwrap();
        assert_eq!(s.cause, SuspensionCause::Withdrawn);
        assert_eq!(s.departed, "did:key:zMid");
        assert!(
            vti_common::acl::get_acl_entry(&acl_ks, "did:key:zCarrier")
                .await
                .unwrap()
                .unwrap()
                .attestation_grants
                .is_empty()
        );
        let rows = audit_actions(&audit_ks).await;
        assert!(rows.contains(&("acl.withdraw".into(), "did:key:zMid".into())));
        assert!(rows.contains(&("acl.dependant.withdraw".into(), "did:key:zMid".into())));
        assert!(rows.contains(&("acl.dependant.suspend".into(), "did:key:zLeaf".into())));
        assert!(
            rows.iter()
                .any(|(a, r)| a == "acl.dependant.withdraw" && r == "did:key:zCarrier")
        );
    }

    /// VTI-ACL-078: a suspended entry can be re-established for thirty days.
    /// Until then the sweep leaves it; after that it is removed, and not
    /// revoked, so its DID can be granted anew.
    #[tokio::test]
    async fn vti_acl_078_a_suspended_entry_is_kept_for_thirty_days() {
        use vti_common::acl::{get_acl_entry, get_revocation_record};
        const SERVICE: &str = "did:key:zService";
        const DAY: u64 = 86_400;

        let (_store, acl_ks, audit, _audit_ks, _dir) = fresh_store().await;
        let setup = entry("did:key:zSetup", Some(now_epoch() - 1));
        let service = entry(SERVICE, None).written_by(&setup);
        for e in [&setup, &service] {
            store_acl_entry(&acl_ks, e).await.unwrap();
        }
        sweep_expired(&acl_ks, &audit).await.unwrap();
        let mut kept = get_acl_entry(&acl_ks, SERVICE).await.unwrap().unwrap();
        let s = kept.suspension.clone().expect("suspended with its writer");
        assert_eq!(s.withdraw_after - s.suspended_at, 30 * DAY);

        // The same entry, that many days later.
        for (days, there) in [(29, true), (30, false)] {
            let suspension = kept.suspension.as_mut().unwrap();
            suspension.suspended_at = s.suspended_at - days * DAY;
            suspension.withdraw_after = s.withdraw_after - days * DAY;
            store_acl_entry(&acl_ks, &kept).await.unwrap();
            sweep_expired(&acl_ks, &audit).await.unwrap();
            let found = get_acl_entry(&acl_ks, SERVICE).await.unwrap();
            assert_eq!(found.is_some(), there, "after {days} days");
        }
        let revoked = get_revocation_record(&acl_ks, SERVICE).await.unwrap();
        assert!(revoked.is_none(), "the DID can be granted anew");
    }
}
