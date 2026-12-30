//! The record of an access control entry's moves from one DID to another.
//!
//! `acl/swap-key` moves an entry onto a new DID and changes nothing else about
//! it. An administrator names an entry by its DID, so an entry stays under a
//! DID long enough for one to act on: it moves at most [`MOVES_PER_INTERVAL`]
//! times in any [`MOVE_INTERVAL_SECS`]. A request that names a DID the entry
//! has left is refused with the DID it has now.
//!
//! Two rows of the ACL keyspace, beside the entry, hold this:
//!
//! - `moved-at:<did>`: when the entry under `<did>` last moved, newest first.
//!   Written by the move, taken along by the next one, and removed with the
//!   entry. No row, or one with older times only, limits nothing.
//! - `moved-to:<old did>`: where the entry that was under `<old did>` went.

use serde::{Deserialize, Serialize};
use vta_sdk::protocols::auth::epoch_to_rfc3339;

use super::standing_documents::ACL_ROW_PREFIX;
use crate::acl::{AclEntry, get_acl_entry, is_acl_entry_auditable};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::store::{Batch, BatchOutcome, KeyspaceHandle, MoveOutcome};

/// The time within which an entry's moves are counted.
const MOVE_INTERVAL_SECS: u64 = 600;

/// How often an entry may move within [`MOVE_INTERVAL_SECS`]. Two, because a
/// new client moves its entry onto a key of its own and may then upgrade it.
const MOVES_PER_INTERVAL: usize = 2;

/// How long a `moved-to` row that leads to no entry is kept.
const LINK_LIFETIME_SECS: u64 = 30 * 86_400;

/// How many `moved-to` rows one request follows: more than three days of an
/// entry that moves as often as it may.
const MAX_LINKS: usize = 1024;

const MOVED_AT_PREFIX: &str = "moved-at:";
const MOVED_TO_PREFIX: &str = "moved-to:";

fn moved_at_key(did: &str) -> String {
    format!("{MOVED_AT_PREFIX}{did}")
}

fn moved_to_key(did: &str) -> String {
    format!("{MOVED_TO_PREFIX}{did}")
}

#[derive(Debug, Serialize, Deserialize)]
struct MovedTo {
    to: String,
    at: u64,
}

/// The moves of an entry, newest first, and the row they were read from.
struct Moves {
    times: Vec<u64>,
    row: Option<Vec<u8>>,
}

async fn moves_of(acl: &KeyspaceHandle, did: &str) -> Result<Moves, AppError> {
    let row = acl.get_raw(moved_at_key(did)).await?;
    let times = match &row {
        Some(raw) => serde_json::from_slice(raw)?,
        None => Vec::new(),
    };
    Ok(Moves { times, row })
}

/// Whether `at` is within the interval of `now`. By distance, so a clock that
/// was set back holds an entry no longer than the interval.
fn recent(at: u64, now: u64) -> bool {
    now.abs_diff(at) < MOVE_INTERVAL_SECS
}

fn require_interval(did: &str, moves: &Moves, now: u64) -> Result<(), AppError> {
    let counted: Vec<u64> = moves
        .times
        .iter()
        .copied()
        .filter(|at| recent(*at, now))
        .take(MOVES_PER_INTERVAL)
        .collect();
    if counted.len() < MOVES_PER_INTERVAL {
        return Ok(());
    }
    let last = counted[0];
    let next = counted[MOVES_PER_INTERVAL - 1].saturating_add(MOVE_INTERVAL_SECS);
    Err(AppError::Conflict(format!(
        "{did}'s entry last moved to a new key at {}; it can move again from {}. Nothing was \
         moved",
        epoch_to_rfc3339(last),
        epoch_to_rfc3339(next),
    )))
}

/// Refuse when the entry under `did` has moved as often as it may for now.
pub(super) async fn require_may_move(
    acl: &KeyspaceHandle,
    did: &str,
    now: u64,
) -> Result<(), AppError> {
    require_interval(did, &moves_of(acl, did).await?, now)
}

/// Add the rows of a move from `old_did` to `new_did` at `now` to `batch`.
fn record(
    batch: &mut Batch,
    old_did: &str,
    new_did: &str,
    moves: &Moves,
    now: u64,
) -> Result<(), AppError> {
    match &moves.row {
        Some(raw) => batch.require_unchanged(moved_at_key(old_did), raw.clone()),
        None => batch.require_absent(moved_at_key(old_did)),
    };
    let times: Vec<u64> = std::iter::once(now)
        .chain(moves.times.iter().copied())
        .take(MOVES_PER_INTERVAL)
        .collect();
    batch.remove(moved_at_key(old_did));
    batch.insert(moved_at_key(new_did), &times)?;
    batch.insert(
        moved_to_key(old_did),
        &MovedTo {
            to: new_did.to_string(),
            at: now,
        },
    )?;
    Ok(())
}

/// Record that the entry under `new_did` replaces the one under `old_did`,
/// where the two are written one after the other: a move like any other. One
/// entry is replaced by one other: a second replacement is refused. Asked
/// before anything of the old entry is carried over, and before it is removed.
pub(super) async fn record_replacement(
    acl: &KeyspaceHandle,
    old_did: &str,
    new_did: &str,
    now: u64,
) -> Result<(), AppError> {
    let link = acl.get_raw(moved_to_key(old_did)).await?;
    if let Some(raw) = &link
        && serde_json::from_slice::<MovedTo>(raw)?.to == new_did
    {
        return Ok(());
    }
    let refused = || {
        AppError::Conflict(format!(
            "{old_did}'s entry has moved or is being replaced already; nothing was carried over \
             from it"
        ))
    };
    if at_the_end_of(acl, old_did).await?.is_some() {
        return Err(refused());
    }
    let moves = moves_of(acl, old_did).await?;
    require_interval(old_did, &moves, now)?;
    let mut batch = Batch::new();
    match link {
        Some(raw) => batch.require_unchanged(moved_to_key(old_did), raw),
        None => batch.require_absent(moved_to_key(old_did)),
    };
    record(&mut batch, old_did, new_did, &moves, now)?;
    if !acl.apply_batch(batch).await?.is_applied() {
        return Err(refused());
    }
    Ok(())
}

fn entry_key(did: &str) -> String {
    format!("{ACL_ROW_PREFIX}{did}")
}

/// Move the entry stored under `old_did` to `successor`, only while it is
/// exactly `expected` and `successor`'s DID has none, and record the move.
pub(super) async fn move_entry(
    acl: &KeyspaceHandle,
    old_did: &str,
    expected: Vec<u8>,
    successor: &AclEntry,
    now: u64,
) -> Result<MoveOutcome, AppError> {
    let moves = moves_of(acl, old_did).await?;
    require_interval(old_did, &moves, now)?;
    // Between a replacement's record and the removal of the entry it replaces,
    // both are there. The one replaced moves nowhere: its successor has the
    // times of its moves already, and the same entry would go on twice.
    let replaced = acl.get_raw(moved_to_key(old_did)).await?;
    if at_the_end_of(acl, old_did).await?.is_some() {
        return Err(AppError::Conflict(format!(
            "{old_did}'s entry is being replaced by another already. Nothing was moved"
        )));
    }
    let trail = acl.get_raw(moved_to_key(&successor.did)).await?;
    let left = moved_away(acl, &successor.did).await?;
    if left.is_some_and(|entry| entry.did != old_did) {
        return Ok(MoveOutcome::TargetExists);
    }
    let mut batch = Batch::new();
    batch.require_unchanged(entry_key(old_did), expected);
    batch.require_absent(entry_key(&successor.did));
    match &trail {
        Some(raw) => batch.require_unchanged(moved_to_key(&successor.did), raw.clone()),
        None => batch.require_absent(moved_to_key(&successor.did)),
    };
    match &replaced {
        Some(raw) => batch.require_unchanged(moved_to_key(old_did), raw.clone()),
        None => batch.require_absent(moved_to_key(old_did)),
    };
    // Before the entry itself: a store that takes the writes one by one then
    // has the move recorded whatever interrupts them.
    record(&mut batch, old_did, &successor.did, &moves, now)?;
    batch.remove(entry_key(old_did));
    batch.insert(entry_key(&successor.did), successor)?;
    match acl.apply_batch(batch).await? {
        BatchOutcome::Applied => {
            vti_common::integrity::reseal_if_active().await?;
            Ok(MoveOutcome::Moved)
        }
        BatchOutcome::Refused { check: 0 } if get_acl_entry(acl, old_did).await?.is_none() => {
            Ok(MoveOutcome::SourceMissing)
        }
        BatchOutcome::Refused { check: 1 } => Ok(MoveOutcome::TargetExists),
        BatchOutcome::Refused { .. } => Ok(MoveOutcome::SourceChanged),
    }
}

/// Store `entry` over the row it was read from, only while that row is still
/// exactly `expected`.
pub(super) async fn replace_entry(
    acl: &KeyspaceHandle,
    expected: Vec<u8>,
    entry: &AclEntry,
) -> Result<bool, AppError> {
    let mut batch = Batch::new();
    batch.require_unchanged(entry_key(&entry.did), expected);
    batch.insert(entry_key(&entry.did), entry)?;
    apply(acl, batch).await
}

/// Remove the entry of `did`, only while its row is still exactly `expected`.
pub(super) async fn remove_entry(
    acl: &KeyspaceHandle,
    did: &str,
    expected: Vec<u8>,
) -> Result<bool, AppError> {
    let mut batch = Batch::new();
    batch.require_unchanged(entry_key(did), expected);
    batch.remove(entry_key(did));
    batch.remove(moved_at_key(did));
    apply(acl, batch).await
}

async fn apply(acl: &KeyspaceHandle, batch: Batch) -> Result<bool, AppError> {
    if !acl.apply_batch(batch).await?.is_applied() {
        return Ok(false);
    }
    vti_common::integrity::reseal_if_active().await?;
    Ok(true)
}

/// The attempts of a write that is judged again on the entry as it stands
/// whenever another write to it landed first.
pub(super) struct Attempts {
    made: u32,
    started: std::time::Instant,
}

impl Attempts {
    const LEAST: u32 = 8;
    const BUDGET: std::time::Duration = std::time::Duration::from_secs(2);

    pub(super) fn new() -> Self {
        Self {
            made: 0,
            started: std::time::Instant::now(),
        }
    }

    /// Count a write that did not land; a refusal once there were enough.
    pub(super) fn again(&mut self, did: &str) -> Result<(), AppError> {
        self.made += 1;
        if self.made < Self::LEAST || self.started.elapsed() < Self::BUDGET {
            return Ok(());
        }
        Err(changed_meanwhile(did))
    }
}

/// The refusal of a write whose entry changed after it was read.
pub(super) fn changed_meanwhile(did: &str) -> AppError {
    AppError::Conflict(format!(
        "the ACL entry for {did} changed while it was being updated; nothing was written — \
         re-read it and retry"
    ))
}

/// The entry that was under `did` and moved to another DID, as it stands now.
/// `None` where `did` has an entry, or the one that left it is gone, also when
/// the DID it had last was given a new entry since.
pub(super) async fn moved_away(
    acl: &KeyspaceHandle,
    did: &str,
) -> Result<Option<AclEntry>, AppError> {
    match get_acl_entry(acl, did).await? {
        Some(_) => Ok(None),
        None => at_the_end_of(acl, did).await,
    }
}

/// The entry that the `moved-to` rows starting at `did` lead to, whether or not
/// `did` has one.
async fn at_the_end_of(acl: &KeyspaceHandle, did: &str) -> Result<Option<AclEntry>, AppError> {
    let mut at = did.to_string();
    for _ in 0..MAX_LINKS {
        let Some(link) = acl.get::<MovedTo>(moved_to_key(&at)).await? else {
            break;
        };
        if link.to == did {
            break;
        }
        if let Some(entry) = get_acl_entry(acl, &link.to).await? {
            return Ok((entry.created_at <= link.at).then_some(entry));
        }
        at = link.to;
    }
    Ok(None)
}

/// Refuse a new entry for `did` while the one that left it is there: a request
/// that names `did` means that one. Whoever may not read that entry gets the
/// answer for a DID that has an entry.
pub(super) async fn require_free(
    acl: &KeyspaceHandle,
    auth: &AuthClaims,
    did: &str,
) -> Result<(), AppError> {
    match moved_away(acl, did).await? {
        None => Ok(()),
        Some(entry) if is_acl_entry_auditable(auth, &entry) => Err(AppError::Conflict(format!(
            "the entry that was {did}'s has moved to a new key, and {did} can hold no other \
             entry while that one is there: remove it first (a removal that names {did} is told \
             its DID), or have it move back. Nothing was written"
        ))),
        Some(_) => Err(AppError::Conflict(format!(
            "ACL entry already exists for DID: {did}"
        ))),
    }
}

/// `did`, with the DID its entry has now when it moved there and `auth` may
/// read it, as `acl/show` decides. For a caller who may not, and for a DID that
/// has an entry of its own, `did` alone.
pub(super) async fn named(
    acl: &KeyspaceHandle,
    auth: &AuthClaims,
    did: &str,
) -> Result<String, AppError> {
    Ok(match moved_away(acl, did).await? {
        Some(entry) if is_acl_entry_auditable(auth, &entry) => format!(
            "{did} — that entry has moved to a new key and is now {}; send the request again \
             for that DID",
            entry.did
        ),
        _ => did.to_string(),
    })
}

/// [`named`] for the local command line, whose user may read every entry.
pub async fn named_offline(acl: &KeyspaceHandle, did: &str) -> Result<String, AppError> {
    let local = AuthClaims {
        role: crate::acl::Role::Admin,
        ..Default::default()
    };
    named(acl, &local, did).await
}

/// The refusal of a request that names a DID without an entry.
pub(super) async fn not_found(acl: &KeyspaceHandle, auth: &AuthClaims, did: &str) -> AppError {
    match named(acl, auth, did).await {
        Ok(named) => AppError::NotFound(format!("ACL entry not found for DID: {named}")),
        Err(e) => e,
    }
}

/// Remove the rows that no longer say anything: moves outside the interval,
/// and links older than [`LINK_LIFETIME_SECS`] whose entry is gone.
pub(crate) async fn sweep(acl: &KeyspaceHandle, now: u64) -> Result<(), AppError> {
    for (key, raw) in acl.prefix_iter_raw(MOVED_AT_PREFIX).await? {
        // One that cannot be read holds its entry where it is, and stays.
        let Ok(times) = serde_json::from_slice::<Vec<u64>>(&raw) else {
            continue;
        };
        if !times.iter().any(|at| recent(*at, now)) {
            remove_as_read(acl, key, raw).await?;
        }
    }
    for (key, raw) in acl.prefix_iter_raw(MOVED_TO_PREFIX).await? {
        let old = serde_json::from_slice::<MovedTo>(&raw)
            .is_ok_and(|link| now.abs_diff(link.at) >= LINK_LIFETIME_SECS);
        let did = String::from_utf8_lossy(&key)[MOVED_TO_PREFIX.len()..].to_string();
        // One that still leads to an entry stays, however old.
        let kept = !old || moved_away(acl, &did).await?.is_some();
        if !kept {
            remove_as_read(acl, key, raw).await?;
        }
    }
    Ok(())
}

/// Conditional, so that a move made meanwhile keeps its row.
async fn remove_as_read(acl: &KeyspaceHandle, key: Vec<u8>, raw: Vec<u8>) -> Result<(), AppError> {
    let mut batch = Batch::new();
    batch.require_unchanged(key.clone(), raw);
    batch.remove(key);
    acl.apply_batch(batch).await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
    use serde_json::json;
    use vta_sdk::protocols::acl_management::v0_2::{AuthorityScope, Revocation};
    use vti_common::acl::{DeviceBinding, Role, delete_acl_entry, store_acl_entry};

    use super::super::acl::{delete_acl, swap_acl, write_hook};
    use super::super::acl_v0_3::{self, V03Error};
    use super::super::device;
    use super::*;
    use crate::auth::session::now_epoch;
    use crate::store::Store;
    use crate::test_support::did_for_seed;

    const VTA: &str = "did:key:zThisVta";
    const OPERATOR: &str = "did:key:zOperator";

    struct Fixture {
        store: Store,
        acl: KeyspaceHandle,
        contexts: KeyspaceHandle,
        audit: vta_audit::SharedAuditSink,
        resolver: DIDCacheClient,
        _dir: tempfile::TempDir,
    }

    fn did(seed: u8) -> String {
        did_for_seed(seed).0
    }

    fn claims(did: &str, contexts: &[&str]) -> AuthClaims {
        AuthClaims {
            did: did.into(),
            role: Role::Admin,
            allowed_contexts: contexts.iter().map(|c| c.to_string()).collect(),
            ..Default::default()
        }
    }

    impl Fixture {
        /// The entry under test, an administrator of two contexts, under the
        /// DID of seed 1, and an unrestricted operator.
        async fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = Store::open(&vti_common::config::StoreConfig {
                data_dir: dir.path().into(),
            })
            .unwrap();
            let acl = store.keyspace(crate::keyspaces::ACL).unwrap();
            for entry in [
                AclEntry::new(OPERATOR, Role::Admin, "test"),
                AclEntry::new(did(1), Role::Admin, OPERATOR)
                    .with_created_at(0)
                    .with_contexts(vec!["a".into(), "b".into()]),
            ] {
                store_acl_entry(&acl, &entry).await.unwrap();
            }
            Self {
                contexts: store.keyspace(crate::keyspaces::CONTEXTS).unwrap(),
                audit: vta_audit::shared_keyspace_sink(
                    store.keyspace(crate::keyspaces::AUDIT).unwrap(),
                ),
                resolver: DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                    .await
                    .unwrap(),
                acl,
                store,
                _dir: dir,
            }
        }

        async fn entry(&self, seed: u8) -> Option<AclEntry> {
            get_acl_entry(&self.acl, &did(seed)).await.unwrap()
        }

        /// `acl/swap-key` by the holder of seed `from`, onto the DID of `to`.
        async fn swap(&self, from: u8, to: u8) -> Result<(), AppError> {
            let proof = vta_sdk::protocols::acl_management::swap::build_swap_presentation(
                &ed25519_dalek::SigningKey::from_bytes(&[to; 32]),
                &did(to),
                VTA,
                now_epoch(),
                300,
                None,
            );
            swap_acl(
                &self.acl,
                &self.audit,
                &AuthClaims {
                    did: did(from),
                    allowed_contexts: vec!["a".into(), "b".into()],
                    // The move asks once more after the look-up, which needs a
                    // dispatch: these stand on their own.
                    ..super::super::internal_authority::claims_everywhere("internal:test")
                },
                &proof,
                &self.resolver,
                VTA,
                "test",
            )
            .await
            .map(|_| ())
        }

        /// The entry's move as another request would make it.
        fn moving(&self, from: u8, to: u8) -> write_hook::Hook {
            let acl = self.acl.clone();
            self.before_write(async move {
                let (mut entry, raw) = vti_common::acl::get_acl_entry_with_bytes(&acl, &did(from))
                    .await
                    .unwrap()
                    .unwrap();
                entry.did = did(to);
                let outcome = move_entry(&acl, &did(from), raw, &entry, now_epoch()).await;
                assert_eq!(outcome.unwrap(), MoveOutcome::Moved);
            })
        }

        fn before_write(
            &self,
            f: impl std::future::Future<Output = ()> + Send + 'static,
        ) -> write_hook::Hook {
            Arc::new(Mutex::new(Some(Box::pin(f))))
        }

        async fn revoke(&self, auth: &AuthClaims, seed: u8, what: Revocation) -> Option<String> {
            match acl_v0_3::revoke(
                &self.acl,
                &self.audit,
                &self.contexts,
                auth,
                &did(seed),
                what,
                None,
                "test",
            )
            .await
            {
                Ok(_) => None,
                Err(V03Error::NotFound(named)) => Some(named),
                Err(V03Error::App(AppError::NotFound(m))) => {
                    Some(m.replace("ACL entry not found for DID: ", ""))
                }
                Err(e) => panic!("{e:?}"),
            }
        }

        async fn revoke_entry(&self, seed: u8) -> Option<String> {
            self.revoke(&claims(OPERATOR, &[]), seed, Revocation::Entry)
                .await
        }

        /// `acl/grant` of a reader of context `a`.
        async fn grant(&self, auth: &AuthClaims, seed: u8) -> Result<(), AppError> {
            let params = super::super::acl::CreateAclParams {
                did: did(seed),
                role: Role::Reader,
                allowed_contexts: vec!["a".into()],
                ..Default::default()
            };
            super::super::acl::create_acl(
                &self.acl,
                &self.audit,
                &self.contexts,
                auth,
                params,
                "test",
            )
            .await
            .map(|_| ())
        }

        async fn times(&self, seed: u8) -> Option<Vec<u64>> {
            self.acl.get(moved_at_key(&did(seed))).await.unwrap()
        }
    }

    fn now_is(seed: u8, now: u8) -> Option<String> {
        Some(format!(
            "{} — that entry has moved to a new key and is now {}; send the request again for \
             that DID",
            did(seed),
            did(now)
        ))
    }

    #[tokio::test]
    async fn an_entry_moves_twice_within_the_interval_and_then_waits() {
        let f = Fixture::new().await;
        f.swap(1, 2).await.unwrap();
        f.swap(2, 3).await.unwrap();
        let times = f.times(3).await.expect("the times move with the entry");
        assert_eq!(times.len(), 2);
        assert_eq!((f.times(1).await, f.times(2).await), (None, None));

        let refused = f.swap(3, 4).await.unwrap_err();
        let AppError::Conflict(text) = &refused else {
            panic!("{refused:?}");
        };
        assert_eq!(
            text,
            &format!(
                "{}'s entry last moved to a new key at {}; it can move again from {}. Nothing \
                 was moved",
                did(3),
                epoch_to_rfc3339(times[0]),
                epoch_to_rfc3339(times[1] + MOVE_INTERVAL_SECS)
            )
        );
        assert!(f.entry(3).await.is_some() && f.entry(4).await.is_none());

        // The older of the two moves is outside the interval.
        let aged = [times[0], times[1] - MOVE_INTERVAL_SECS];
        f.acl.insert(moved_at_key(&did(3)), &aged).await.unwrap();
        f.swap(3, 4).await.expect("it may move again");
        assert!(f.swap(4, 5).await.is_err());
    }

    /// The move itself counts too, so requests under way together do not each
    /// pass the first check.
    #[tokio::test]
    async fn the_move_counts_the_moves_made_since_it_was_requested() {
        let f = Fixture::new().await;
        let now = now_epoch();
        f.acl
            .insert(moved_at_key(&did(1)), &[now, now])
            .await
            .unwrap();
        let (mut entry, raw) = vti_common::acl::get_acl_entry_with_bytes(&f.acl, &did(1))
            .await
            .unwrap()
            .unwrap();
        entry.did = did(2);
        let refused = move_entry(&f.acl, &did(1), raw, &entry, now).await;
        assert!(matches!(refused, Err(AppError::Conflict(_))), "{refused:?}");
        assert!(f.entry(1).await.is_some() && f.entry(2).await.is_none());
    }

    #[test]
    fn a_clock_set_back_holds_an_entry_no_longer_than_the_interval() {
        let ahead = Moves {
            times: vec![1_000_000; 2],
            row: None,
        };
        let back = |by: u64| require_interval("did:key:z", &ahead, 1_000_000 - by);
        assert!(back(MOVE_INTERVAL_SECS - 1).is_err());
        assert!(back(MOVE_INTERVAL_SECS).is_ok());
    }

    #[tokio::test]
    async fn an_entry_removed_while_it_is_about_to_move_stays_removed() {
        let f = Fixture::new().await;
        let acl = f.acl.clone();
        let removed = f.before_write(async move { delete_acl_entry(&acl, &did(1)).await.unwrap() });
        let refused = write_hook::BEFORE_WRITE.scope(removed, f.swap(1, 2)).await;
        assert!(matches!(refused, Err(AppError::NotFound(_))), "{refused:?}");
        assert!(f.entry(1).await.is_none() && f.entry(2).await.is_none());
    }

    #[tokio::test]
    async fn a_request_naming_a_did_the_entry_left_is_told_the_one_it_has() {
        let f = Fixture::new().await;
        f.swap(1, 2).await.unwrap();
        f.swap(2, 3).await.unwrap();
        let narrower = || Revocation::Act {
            act: acl_scope(&["a"]),
        };
        assert_eq!(f.revoke_entry(1).await, now_is(1, 3));
        assert_eq!(f.revoke_entry(2).await, now_is(2, 3));
        let operator = claims(OPERATOR, &[]);
        assert_eq!(f.revoke(&operator, 1, narrower()).await, now_is(1, 3));
        assert!(f.entry(3).await.is_some(), "nothing was removed");

        // One who may not read the entry is not told.
        let other = claims("did:key:zOther", &["c"]);
        assert_eq!(f.revoke(&other, 1, Revocation::Entry).await, Some(did(1)));

        assert_eq!(f.revoke_entry(3).await, None);
        assert_eq!(f.times(3).await, None, "the times go with the entry");
        assert_eq!(f.revoke_entry(1).await, Some(did(1)));
    }

    fn acl_scope(contexts: &[&str]) -> AuthorityScope {
        AuthorityScope::Contexts {
            contexts: contexts.iter().map(|c| c.to_string()).collect(),
        }
    }

    #[tokio::test]
    async fn a_revocation_whose_entry_moves_meanwhile_is_not_answered_as_done() {
        let f = Fixture::new().await;
        for what in [
            Revocation::Entry,
            Revocation::Act {
                act: acl_scope(&["a"]),
            },
        ] {
            for ctx in ["a", "b"] {
                crate::contexts::create_context(&f.contexts, ctx, ctx)
                    .await
                    .ok();
            }
            let answer = write_hook::BEFORE_WRITE
                .scope(f.moving(1, 2), f.revoke(&claims(OPERATOR, &[]), 1, what))
                .await;
            assert_eq!(answer, now_is(1, 2));
            assert!(f.entry(1).await.is_none(), "the DID it left has no entry");
            let moved = f.entry(2).await.expect("the entry, under its new DID");
            assert_eq!(moved.allowed_contexts, ["a", "b"]);
            // Back, for the other kind.
            let back = AclEntry {
                did: did(1),
                ..moved
            };
            delete_acl_entry(&f.acl, &did(2)).await.unwrap();
            store_acl_entry(&f.acl, &back).await.unwrap();
        }
    }

    fn device() -> DeviceBinding {
        serde_json::from_value(json!({
            "deviceId": "dev-1", "displayName": "laptop",
            "registeredAt": "2026-01-01T00:00:00Z",
        }))
        .unwrap()
    }

    /// A device is named by its `deviceId`, which its entry keeps.
    #[tokio::test]
    async fn a_device_is_disabled_and_wiped_wherever_its_entry_moves_meanwhile() {
        for wipe in [false, true] {
            let f = Fixture::new().await;
            let mut entry = f.entry(1).await.unwrap();
            entry.device = Some(device());
            store_acl_entry(&f.acl, &entry).await.unwrap();
            let operator = claims(OPERATOR, &[]);
            write_hook::BEFORE_WRITE
                .scope(f.moving(1, 2), async {
                    if wipe {
                        device::wipe_device(&f.acl, &f.audit, &operator, "dev-1", "lost", "full")
                            .await
                    } else {
                        device::disable_device(&f.acl, &f.audit, &operator, "dev-1").await
                    }
                })
                .await
                .expect("the device is found again");
            assert!(f.entry(1).await.is_none(), "the DID it left has no entry");
            let binding = f.entry(2).await.unwrap().device.unwrap();
            assert!(binding.disabled_at.is_some());
            assert_eq!(binding.wiped_at.is_some(), wipe);
        }
    }

    #[tokio::test]
    async fn a_heartbeat_does_not_write_an_entry_that_was_removed_meanwhile() {
        let f = Fixture::new().await;
        let mut entry = f.entry(1).await.unwrap();
        entry.device = Some(device());
        store_acl_entry(&f.acl, &entry).await.unwrap();
        let acl = f.acl.clone();
        let removed = f.before_write(async move { delete_acl_entry(&acl, &did(1)).await.unwrap() });
        let me = claims(&did(1), &["a", "b"]);
        let refused = write_hook::BEFORE_WRITE
            .scope(
                removed,
                device::heartbeat_device(&f.acl, &f.audit, &me, None, None),
            )
            .await;
        assert!(matches!(refused, Err(AppError::Conflict(_))), "{refused:?}");
        assert!(f.entry(1).await.is_none());
    }

    #[tokio::test]
    async fn the_sweep_removes_only_rows_that_say_nothing_any_more() {
        let f = Fixture::new().await;
        f.swap(1, 2).await.unwrap();
        let now = now_epoch();
        sweep(&f.acl, now).await.unwrap();
        assert!(f.times(2).await.is_some());
        assert_eq!(f.revoke_entry(1).await, now_is(1, 2));

        sweep(&f.acl, now + MOVE_INTERVAL_SECS + 5).await.unwrap();
        assert_eq!(f.times(2).await, None);
        assert_eq!(f.revoke_entry(1).await, now_is(1, 2), "the link stays");

        let later = now + LINK_LIFETIME_SECS + 5;
        sweep(&f.acl, later).await.unwrap();
        assert_eq!(f.revoke_entry(1).await, now_is(1, 2), "its entry is there");
        assert_eq!(f.revoke_entry(2).await, None);
        sweep(&f.acl, later).await.unwrap();
        let link = f.acl.get_raw(moved_to_key(&did(1))).await.unwrap();
        assert_eq!(link, None);
        drop(f.store);
    }

    /// A DID that an entry left holds no other one while that entry is there.
    #[tokio::test]
    async fn a_did_an_entry_left_holds_no_other_entry() {
        let f = Fixture::new().await;
        for ctx in ["a", "b"] {
            crate::contexts::create_context(&f.contexts, ctx, ctx)
                .await
                .unwrap();
        }
        f.swap(1, 2).await.unwrap();
        f.swap(2, 3).await.unwrap();
        let me = claims(&did(3), &["a", "b"]);
        let operator = claims(OPERATOR, &[]);
        for left in [1, 2] {
            for auth in [&me, &operator] {
                let refused = f.grant(auth, left).await.unwrap_err();
                assert!(matches!(refused, AppError::Conflict(_)), "{refused:?}");
                assert!(f.entry(left).await.is_none());
            }
        }
        f.grant(&me, 7).await.expect("any other DID");
        // Nor does another entry move there.
        let refused = f.swap(7, 1).await.unwrap_err();
        assert!(matches!(refused, AppError::Conflict(_)), "{refused:?}");
        assert!(f.entry(7).await.is_some() && f.entry(1).await.is_none());
        assert_eq!(f.revoke_entry(7).await, None);

        // However long ago it left, and until it is removed.
        for (left, to) in [(1, 2), (2, 3)] {
            let link = MovedTo { to: did(to), at: 1 };
            f.acl.insert(moved_to_key(&did(left)), &link).await.unwrap();
        }
        assert!(f.grant(&operator, 2).await.is_err());
        assert_eq!(f.revoke_entry(1).await, now_is(1, 3));
        assert_eq!(f.revoke_entry(3).await, None);
        f.grant(&operator, 1).await.unwrap();
        // A new entry for the DID it had last is not the one that moved there.
        let link = f.acl.get::<MovedTo>(moved_to_key(&did(2))).await.unwrap();
        assert_eq!(link.map(|link| link.to), Some(did(3)));
        f.grant(&operator, 3).await.unwrap();
        f.grant(&operator, 2).await.unwrap();
    }

    #[tokio::test]
    async fn an_entry_moves_back_to_its_did_and_is_found_there() {
        let f = Fixture::new().await;
        f.swap(1, 2).await.unwrap();
        f.swap(2, 1).await.unwrap();
        assert_eq!(f.times(1).await.unwrap().len(), 2);
        assert!(f.swap(1, 2).await.is_err());
        assert!(moved_away(&f.acl, &did(1)).await.unwrap().is_none());
        assert_eq!(f.revoke_entry(1).await, None);
    }

    #[tokio::test]
    async fn a_row_that_cannot_be_read_holds_the_entry() {
        let f = Fixture::new().await;
        f.acl
            .insert_raw(moved_at_key(&did(1)), b"?".to_vec())
            .await
            .unwrap();
        assert!(f.swap(1, 2).await.is_err());
        sweep(&f.acl, now_epoch()).await.unwrap();
        assert!(f.swap(1, 2).await.is_err());
        assert!(f.entry(1).await.is_some());
    }

    #[tokio::test]
    async fn a_replacement_counts_as_a_move_once() {
        let f = Fixture::new().await;
        let now = now_epoch();
        for _ in 0..2 {
            record_replacement(&f.acl, &did(1), &did(2), now)
                .await
                .unwrap();
        }
        assert_eq!(f.times(2).await, Some(vec![now]));
        let mut entry = f.entry(1).await.unwrap();
        entry.did = did(2);
        store_acl_entry(&f.acl, &entry).await.unwrap();
        // The old entry is still there, and has its successor.
        let second = record_replacement(&f.acl, &did(1), &did(3), now).await;
        assert!(matches!(second, Err(AppError::Conflict(_))), "{second:?}");
        assert_eq!(f.times(3).await, None);
        delete_acl_entry(&f.acl, &did(1)).await.unwrap();
        assert_eq!(f.revoke_entry(1).await, now_is(1, 2));
    }

    /// Also for an entry that no write has counted yet.
    #[tokio::test]
    async fn a_role_change_whose_entry_moves_meanwhile_is_not_answered_as_done() {
        let f = Fixture::new().await;
        assert_eq!(f.entry(1).await.unwrap().version, 0);
        let operator = claims(OPERATOR, &[]);
        let left = did(1);
        let change = super::super::acl::change_role_by_subject(
            &f.acl, &f.audit, &operator, &left, "admin", "reader", None, "test",
        );
        let answer = write_hook::BEFORE_WRITE.scope(f.moving(1, 2), change).await;
        let AppError::NotFound(text) = answer.unwrap_err() else {
            panic!("another refusal");
        };
        assert!(text.contains(&did(2)), "{text}");
        assert!(f.entry(1).await.is_none(), "the DID it left has no entry");
        assert_eq!(f.entry(2).await.unwrap().role, Role::Admin);
    }

    #[tokio::test]
    async fn an_entry_being_replaced_does_not_move() {
        // The replacement is recorded and its entry written, the old one not
        // removed yet: before the move begins, and while it writes.
        for during in [false, true] {
            let f = Fixture::new().await;
            let acl = f.acl.clone();
            let replacing = async move {
                record_replacement(&acl, &did(1), &did(2), now_epoch())
                    .await
                    .unwrap();
                let mut entry = get_acl_entry(&acl, &did(1)).await.unwrap().unwrap();
                entry.did = did(2);
                store_acl_entry(&acl, &entry).await.unwrap();
            };
            let moved = if during {
                write_hook::BEFORE_WRITE
                    .scope(f.before_write(replacing), f.swap(1, 3))
                    .await
            } else {
                replacing.await;
                f.swap(1, 3).await
            };
            assert!(
                matches!(moved, Err(AppError::Conflict(_))),
                "during {during}: {moved:?}"
            );
            assert!(f.entry(3).await.is_none());
            // The successor goes on with the replacement counted.
            delete_acl_entry(&f.acl, &did(1)).await.unwrap();
            f.swap(2, 3).await.unwrap();
            assert!(f.swap(3, 4).await.is_err());
        }
    }

    /// Both rows are read from what an older version stored: nothing.
    #[tokio::test]
    async fn an_entry_without_a_row_has_never_moved() {
        let f = Fixture::new().await;
        require_may_move(&f.acl, &did(1), now_epoch())
            .await
            .unwrap();
        delete_acl(&f.acl, &f.audit, &claims(OPERATOR, &[]), &did(1), "test")
            .await
            .unwrap();
        assert_eq!(f.revoke_entry(1).await, Some(did(1)));
    }
}
