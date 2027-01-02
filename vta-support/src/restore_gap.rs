//! What a restore cannot know: the DIDs created, or taken over, after the
//! backup was made.
//!
//! A restored store has no record of them, yet the DID host still lists their
//! slots under this VTA. By the comparison of `vta/webvh/servers/reconcile`
//! they are orphans, and `servers/retire-orphan` would remove them for good,
//! though each may be in use: by whoever it was handed to, or by a service
//! that holds its keys.
//!
//! So a restore leaves a row with the time of its backup ([`widen`]), and a
//! slot the host says changed later than that ([`RestoreGap::may_hide`]) is not
//! retired until an operator, who has looked, ends the protection ([`end`]).
//! It has no other end: a copy restored beside its source shares the source's
//! listing for as long as that runs.
//!
//! The row is in the `webvh` keyspace, so a backup carries it: what the first
//! restore did not know, a backup made after it does not know either.

use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

const GAP_KEY: &str = "restored:gap";

/// How much earlier than the backup a change may be dated and still count as
/// later: the backup's clock and the host's are two clocks. Too much costs an
/// operator a question; too little may cost a DID.
const CLOCK_MARGIN: Duration = Duration::from_secs(24 * 60 * 60);

/// Since when this VTA may have created DIDs it has no record of.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RestoreGap {
    /// When the backup was made. `None`: it does not say, so any time.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "affinidi_time::serde_rfc3339_option"
    )]
    pub since: Option<SystemTime>,
}

impl RestoreGap {
    /// Whether a slot the host last changed at `changed_at`, of which there is
    /// no record here, may be one the restore forgot.
    pub fn may_hide(&self, changed_at: SystemTime) -> bool {
        match self.since.and_then(|s| s.checked_sub(CLOCK_MARGIN)) {
            Some(from) => changed_at >= from,
            None => true,
        }
    }

    /// Both gaps: from the earlier of the two on.
    fn and(self, other: Self) -> Self {
        Self {
            since: self.since.zip(other.since).map(|(a, b)| a.min(b)),
        }
    }
}

/// Record that the store was just restored from a backup made at
/// `backup_created_at`, beside what that backup itself says it did not know.
/// To be called once the backup's rows are written; again is the same.
pub async fn widen(
    webvh_ks: &KeyspaceHandle,
    backup_created_at: Option<SystemTime>,
) -> Result<(), AppError> {
    let mut gap = RestoreGap {
        // A clock that ran ahead must not date the backup after its restore.
        since: backup_created_at.map(|at| at.min(affinidi_time::now())),
    };
    if let Some(raw) = webvh_ks.get_raw(GAP_KEY).await? {
        // One that does not read says nothing of its time.
        gap = gap.and(serde_json::from_slice(&raw).unwrap_or(RestoreGap { since: None }));
    }
    webvh_ks.insert(GAP_KEY, &gap).await
}

/// The gap a restore left and nobody ended. A row that does not read is an
/// error: the caller retires nothing.
pub async fn read(webvh_ks: &KeyspaceHandle) -> Result<Option<RestoreGap>, AppError> {
    webvh_ks.get(GAP_KEY).await
}

/// Whether there is a gap, readable or not.
pub async fn is_open(webvh_ks: &KeyspaceHandle) -> Result<bool, AppError> {
    Ok(webvh_ks.get_raw(GAP_KEY).await?.is_some())
}

/// End the protection. The caller has audited it.
pub async fn end(webvh_ks: &KeyspaceHandle) -> Result<(), AppError> {
    webvh_ks.remove(GAP_KEY).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const DAY: Duration = Duration::from_secs(24 * 60 * 60);

    async fn webvh() -> (tempfile::TempDir, KeyspaceHandle) {
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().into(),
        })
        .unwrap()
        .with_layouts(vta_keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(vta_keyspaces::WEBVH).unwrap();
        (dir, ks)
    }

    #[test]
    fn a_slot_counts_from_the_backup_on_with_a_margin_for_two_clocks() {
        let at = affinidi_time::now();
        let gap = RestoreGap { since: Some(at) };
        assert!(gap.may_hide(at + DAY));
        assert!(gap.may_hide(at - Duration::from_secs(3600)));
        assert!(!gap.may_hide(at - 2 * DAY));
        // A backup that does not say when it was made.
        let any = RestoreGap { since: None };
        assert!(any.may_hide(SystemTime::UNIX_EPOCH));
    }

    /// The gap is the backup's age, and the backup's own gap where that began
    /// earlier. An older backup restored later, one that does not say when it
    /// was made and a row that does not read each widen it; none narrows it.
    #[tokio::test]
    async fn a_restore_keeps_the_earliest_time_its_backup_knows_of() {
        let (_dir, ks) = webvh().await;
        let now = affinidi_time::now();
        let since = async |ks: &KeyspaceHandle| read(ks).await.unwrap().unwrap().since;
        assert_eq!(read(&ks).await.unwrap(), None);

        widen(&ks, Some(now - DAY)).await.unwrap();
        assert_eq!(since(&ks).await, Some(now - DAY));
        widen(&ks, Some(now)).await.unwrap();
        assert_eq!(since(&ks).await, Some(now - DAY));
        widen(&ks, Some(now - 3 * DAY)).await.unwrap();
        assert_eq!(since(&ks).await, Some(now - 3 * DAY));
        widen(&ks, None).await.unwrap();
        assert_eq!(since(&ks).await, None);
        widen(&ks, Some(now)).await.unwrap();
        assert_eq!(since(&ks).await, None);

        end(&ks).await.unwrap();
        assert!(!is_open(&ks).await.unwrap());
        // Dated by a clock that ran ahead: not after the restore.
        widen(&ks, Some(now + 300 * DAY)).await.unwrap();
        assert!(since(&ks).await.unwrap() <= affinidi_time::now());

        ks.insert_raw(GAP_KEY, b"{bad".to_vec()).await.unwrap();
        assert!(read(&ks).await.is_err() && is_open(&ks).await.unwrap());
        widen(&ks, Some(now)).await.unwrap();
        assert_eq!(since(&ks).await, None);
    }
}
