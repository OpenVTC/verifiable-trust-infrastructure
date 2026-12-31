//! CRUD helpers for [`super::Member`] over the `members` keyspace.

use vtc_audit::AuditKey;
use vti_common::error::AppError;
use vti_common::pagination::{Cursor, Paginated, paginate};
use vti_common::store::{Batch, BatchOutcome, KeyspaceHandle};

use super::{Disposition, Member};

/// Hard cap on the bytes-on-disk size of `Member.extensions`. The
/// route layer enforces this at write time (mirrors the
/// `CommunityProfile.extensions` rule from M0.7.1).
pub const MEMBER_EXTENSIONS_MAX_BYTES: usize = 16 * 1024;

/// The disposition value the join-approval flow writes by default
/// — [`Disposition::PolicyDefault`], which resolves to
/// `Tombstone` in Phase 1.
pub const DEFAULT_DEPARTURE_PREFERENCE: Disposition = Disposition::PolicyDefault;

/// Every member row lives at `members:<did>`.
pub const MEMBERS_PREFIX: &[u8] = b"members:";
const PREFIX: &[u8] = MEMBERS_PREFIX;

fn member_key(did: &str) -> Vec<u8> {
    let mut k = PREFIX.to_vec();
    k.extend_from_slice(did.as_bytes());
    k
}

fn decode(bytes: &[u8]) -> Result<Member, AppError> {
    serde_json::from_slice(bytes).map_err(|e| AppError::Internal(format!("Member decode: {e}")))
}

/// Retrieve a member by DID. `Ok(None)` if absent.
pub async fn get_member(ks: &KeyspaceHandle, did: &str) -> Result<Option<Member>, AppError> {
    let raw = ks.get_raw(member_key(did)).await?;
    match raw {
        Some(bytes) => Ok(Some(decode(&bytes)?)),
        None => Ok(None),
    }
}

/// Store (create or overwrite) a member. Enforces the
/// `extensions` size cap.
pub async fn store_member(ks: &KeyspaceHandle, member: &Member) -> Result<(), AppError> {
    let extensions_bytes = serde_json::to_vec(&member.extensions)
        .map_err(|e| AppError::Internal(format!("Member extensions serialize: {e}")))?;
    if extensions_bytes.len() > MEMBER_EXTENSIONS_MAX_BYTES {
        return Err(AppError::Validation(format!(
            "member.extensions exceeds {} bytes (got {})",
            MEMBER_EXTENSIONS_MAX_BYTES,
            extensions_bytes.len(),
        )));
    }
    ks.insert(
        String::from_utf8(member_key(&member.did)).expect("member key is ASCII"),
        member,
    )
    .await?;
    // Every member write — admission, edit, departure — passes here or
    // through `delete_member` (`crate::admin_events`).
    crate::admin_events::notify(crate::admin_events::Topic::Members);
    Ok(())
}

static EDIT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// The lock every read-modify-write of an existing member row holds.
///
/// [`store_member`] replaces the whole row, so two writers that each read the
/// row, change a different field and write it back lose one change — a
/// member's forge-account link written by `git-ns` and an administrator's
/// `PATCH /v1/members/{did}` are the case that prompted this. One VTC is one
/// process, so a process-wide async mutex is enough.
///
/// Every writer of an existing row goes through [`edit_member`] or holds this
/// across its read and write, and a delete holds it too. Lock order: the
/// `git_ns` store lock, when held, is taken **before** this one, never after.
/// A closure passed to [`edit_member`] is synchronous, so nothing can take
/// another lock while this one is held.
pub async fn edit_lock() -> tokio::sync::MutexGuard<'static, ()> {
    EDIT_LOCK.lock().await
}

/// Read, change and write one member row under [`edit_lock`]. Returns the
/// row as written, or `Ok(None)` when there is no such member (nothing is
/// written). `f` returning `false` means "no change" and writes nothing.
pub async fn edit_member(
    ks: &KeyspaceHandle,
    did: &str,
    f: impl FnOnce(&mut super::Member) -> bool,
) -> Result<Option<super::Member>, AppError> {
    let _guard = edit_lock().await;
    let Some(mut member) = get_member(ks, did).await? else {
        return Ok(None);
    };
    if f(&mut member) {
        store_member(ks, &member).await?;
    }
    Ok(Some(member))
}

/// What [`move_member`] did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MemberMove {
    Moved,
    /// `old_did` has no member row: an entry of the access list alone. Any
    /// personhood binding it holds has moved.
    NoMember,
    /// `new_did` already has a member row. Nothing was written.
    TargetExists,
}

/// Move what `old_did`'s member has to `new_did` (a key rotation) as it is
/// stored: the member row, and the member's personhood bindings
/// ([`super::pseudonym`]). One conditional batch under [`edit_lock`]: an edit
/// made meanwhile moves with the row, and a row or a binding deleted meanwhile
/// does not come back.
///
/// The caller holds the admin set lock from before it moved the ACL entry until
/// this is done, so that a departure finds both under one DID.
pub(crate) async fn move_member(
    ks: &KeyspaceHandle,
    old_did: &str,
    new_did: &str,
) -> Result<MemberMove, AppError> {
    let _guard = edit_lock().await;
    let mut batch = Batch::new();
    let stored = ks.get_raw(member_key(old_did)).await?;
    let has_member = stored.is_some();
    if let Some(raw) = stored {
        let mut member = decode(&raw)?;
        member.did = new_did.to_string();
        batch
            .require_unchanged(member_key(old_did), raw)
            .require_absent(member_key(new_did))
            .insert(member_key(new_did), &member)?
            .remove(member_key(old_did));
        super::moves::record(ks, &mut batch, old_did, new_did).await?;
    }
    let bindings = super::pseudonym::follow_into_batch(ks, &mut batch, old_did, new_did).await?;
    if !has_member && bindings == 0 {
        return Ok(MemberMove::NoMember);
    }
    match ks.apply_batch(batch).await? {
        BatchOutcome::Applied if has_member => {
            crate::admin_events::notify(crate::admin_events::Topic::Members);
            Ok(MemberMove::Moved)
        }
        BatchOutcome::Applied => Ok(MemberMove::NoMember),
        BatchOutcome::Refused { check: 1 } if has_member => Ok(MemberMove::TargetExists),
        BatchOutcome::Refused { .. } => Err(AppError::Conflict(format!(
            "the member record of {old_did} changed while it was being moved"
        ))),
    }
}

/// Delete a member by DID. Idempotent.
pub async fn delete_member(ks: &KeyspaceHandle, did: &str) -> Result<(), AppError> {
    ks.remove(member_key(did)).await?;
    crate::admin_events::notify(crate::admin_events::Topic::Members);
    Ok(())
}

/// Return every member. Whole-keyspace walk — use
/// [`list_members_paginated`] from user-facing routes.
pub async fn list_members(ks: &KeyspaceHandle) -> Result<Vec<Member>, AppError> {
    let raw = ks.prefix_iter_raw(PREFIX.to_vec()).await?;
    let mut out = Vec::with_capacity(raw.len());
    for (_k, v) in raw {
        match decode(&v) {
            Ok(member) => out.push(member),
            Err(err) => tracing::warn!(error = %err, "skipping unparseable member row"),
        }
    }
    Ok(out)
}

/// Paginated list. Cursor signed under `audit_key`.
pub async fn list_members_paginated(
    ks: &KeyspaceHandle,
    audit_key: &AuditKey,
    cursor: Option<&Cursor>,
    limit: usize,
) -> Result<Paginated<Member>, AppError> {
    list_members_filtered(ks, audit_key, cursor, limit, |_| true).await
}

/// One page of the members `keep` admits, the filter applied **before**
/// paging: the cursor walks the filtered set, so a page is never empty while
/// a matching row lies further on, and `totalEstimate` is the exact number of
/// members the filter admits (`vtc/members/list/0.2`).
///
/// Exact rather than estimated because it is free here: the page is already
/// cut from the whole keyspace held in memory (see `vti_common::pagination`,
/// *Storage iteration model*), which is the right trade at a community's
/// size. A row that does not decode is skipped and logged, never fatal.
pub async fn list_members_filtered(
    ks: &KeyspaceHandle,
    audit_key: &AuditKey,
    cursor: Option<&Cursor>,
    limit: usize,
    keep: impl Fn(&Member) -> bool,
) -> Result<Paginated<Member>, AppError> {
    let mut pairs = ks.prefix_iter_raw(PREFIX.to_vec()).await?;
    pairs.sort_by(|(a, _), (b, _)| a.cmp(b));
    let snapshot_id: u64 = pairs.len() as u64;
    pairs.retain(|(_, v)| match decode(v) {
        Ok(m) => keep(&m),
        Err(err) => {
            tracing::warn!(error = %err, "skipping unparseable member row");
            false
        }
    });
    let total = pairs.len() as u64;
    let mut page = paginate(pairs, cursor, limit, &audit_key.key, snapshot_id, decode)?;
    page.total_estimate = Some(total);
    Ok(page)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::SystemTime;
    use vtc_audit::AuditKeyStore;
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    async fn temp_ks() -> (KeyspaceHandle, tempfile::TempDir) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("store");
        let ks = store.keyspace("members").expect("ks");
        (ks, dir)
    }

    fn fresh(did: &str) -> Member {
        Member::fresh(did)
    }

    #[tokio::test]
    async fn round_trip_through_keyspace() {
        let (ks, _dir) = temp_ks().await;
        let m = fresh("did:key:zMember1");
        store_member(&ks, &m).await.unwrap();
        let got = get_member(&ks, "did:key:zMember1").await.unwrap().unwrap();
        assert_eq!(got.did, m.did);
        assert_eq!(got.departure_preference, Disposition::PolicyDefault);
        assert!(!got.publish_consent);
        assert!(got.status_list_index.is_none());
    }

    #[tokio::test]
    async fn list_returns_every_member() {
        let (ks, _dir) = temp_ks().await;
        for did in ["did:key:zA", "did:key:zB", "did:key:zC"] {
            store_member(&ks, &fresh(did)).await.unwrap();
        }
        let list = list_members(&ks).await.unwrap();
        assert_eq!(list.len(), 3);
    }

    #[tokio::test]
    async fn delete_is_idempotent() {
        let (ks, _dir) = temp_ks().await;
        store_member(&ks, &fresh("did:key:zD")).await.unwrap();
        delete_member(&ks, "did:key:zD").await.unwrap();
        delete_member(&ks, "did:key:zD").await.unwrap();
        assert!(get_member(&ks, "did:key:zD").await.unwrap().is_none());
    }

    #[tokio::test]
    async fn extensions_size_limit_enforced() {
        let (ks, _dir) = temp_ks().await;
        let big = "a".repeat(MEMBER_EXTENSIONS_MAX_BYTES + 1);
        let mut m = fresh("did:key:zBig");
        m.extensions = serde_json::json!(big);
        let err = store_member(&ks, &m).await.expect_err("size limit hit");
        assert!(matches!(err, AppError::Validation(_)));
    }

    #[tokio::test]
    async fn paginated_walks_members() {
        let (ks, _dir) = temp_ks().await;
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap();
        let audit_key = AuditKeyStore::new(store.keyspace("audit_key").unwrap())
            .ensure_initial(&[0xAB; 32])
            .await
            .unwrap();

        for did in [
            "did:key:zA",
            "did:key:zB",
            "did:key:zC",
            "did:key:zD",
            "did:key:zE",
        ] {
            store_member(&ks, &fresh(did)).await.unwrap();
        }
        let page1 = list_members_paginated(&ks, &audit_key, None, 2)
            .await
            .unwrap();
        assert_eq!(page1.items.len(), 2);
        assert!(page1.next_cursor.is_some());
        assert_eq!(page1.items[0].did, "did:key:zA");
        assert_eq!(page1.items[1].did, "did:key:zB");
    }

    #[test]
    fn member_round_trips_through_json_with_camel_case_fields() {
        let m = Member {
            did: "did:key:zX".into(),
            joined_at: SystemTime::now(),
            status_list_index: Some(42),
            publish_consent: true,
            departure_preference: Disposition::Historical,
            current_vmc_id: Some("vmc-1".into()),
            current_vmc: Some(serde_json::json!({ "id": "vmc-1" })),
            current_role_vac_id: Some("vec-1".into()),
            current_role_vac: Some(serde_json::json!({ "id": "vec-1" })),
            extensions: serde_json::json!({ "team": "platform" }),
            removed_at: None,
            personhood: false,
            personhood_asserted_at: None,
            reciprocal_vc_id: None,
            accepted_at: None,
            joined_via_invitation: false,
            member_vmc: None,
            member_vmc_id: None,
            member_vmc_bound: false,
            member_vmc_received_at: None,
        };
        let json = serde_json::to_value(&m).unwrap();
        assert!(json["joinedAt"].is_string());
        assert_eq!(json["statusListIndex"], 42);
        assert_eq!(json["publishConsent"], true);
        assert_eq!(json["departurePreference"], "historical");
        assert_eq!(json["currentVmcId"], "vmc-1");
        assert_eq!(json["currentRoleVacId"], "vec-1");
        assert_eq!(json["personhood"], false);
        assert!(json["personhoodAssertedAt"].is_null());
        let parsed: Member = serde_json::from_value(json).unwrap();
        assert_eq!(parsed, m);
    }

    #[test]
    fn member_round_trips_with_personhood_asserted() {
        let now = SystemTime::now();
        let m = Member {
            did: "did:key:zPerson".into(),
            joined_at: now,
            status_list_index: None,
            publish_consent: false,
            departure_preference: Disposition::PolicyDefault,
            current_vmc_id: None,
            current_vmc: None,
            current_role_vac_id: None,
            current_role_vac: None,
            extensions: serde_json::Value::Null,
            removed_at: None,
            personhood: true,
            personhood_asserted_at: Some(now),
            reciprocal_vc_id: None,
            accepted_at: None,
            joined_via_invitation: false,
            member_vmc: None,
            member_vmc_id: None,
            member_vmc_bound: false,
            member_vmc_received_at: None,
        };
        let json = serde_json::to_value(&m).unwrap();
        assert_eq!(json["personhood"], true);
        assert!(json["personhoodAssertedAt"].is_string());
        let parsed: Member = serde_json::from_value(json).unwrap();
        assert_eq!(parsed, m);
    }

    #[test]
    fn member_backward_compat_pre_phase4_row_deserialises() {
        // Hand-crafted JSON from before M4.1 — no `personhood`
        // or `personhoodAssertedAt` keys. Round-trips with the
        // new fields defaulted (`false`, `None`).
        let raw = serde_json::json!({
            "did": "did:key:zLegacy",
            "joinedAt": "2026-01-15T00:00:00Z",
            "publishConsent": false,
            "departurePreference": "tombstone",
            "extensions": null
        });
        let parsed: Member = serde_json::from_value(raw).expect("legacy row deserialises");
        assert_eq!(parsed.did, "did:key:zLegacy");
        assert!(!parsed.personhood);
        assert!(parsed.personhood_asserted_at.is_none());
    }

    #[test]
    fn disposition_default_is_policy_default() {
        let m = Member::fresh("did:key:z");
        assert_eq!(m.departure_preference, Disposition::PolicyDefault);
        assert_eq!(m.departure_preference.resolve(), Disposition::Tombstone);
    }

    #[test]
    fn disposition_purge_resolves_to_itself() {
        assert_eq!(Disposition::Purge.resolve(), Disposition::Purge);
        assert_eq!(Disposition::Tombstone.resolve(), Disposition::Tombstone);
        assert_eq!(Disposition::Historical.resolve(), Disposition::Historical);
    }
}
