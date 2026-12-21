//! A room's revocation list, as its key holder keeps it (`rooms/owner/revoke/0.1`,
//! `rooms/owner/group/remove/0.4`, trust-tasks-tf #804, #975).
//!
//! The list is the **room's** statement — signed with the room's key, cumulative, numbered —
//! and this agent is where it is made: it holds the room's key, so only it can sign the
//! next list. Three things follow, each a requirement of `rooms/owner/revoke`:
//!
//! - **Kept with the room's key** (item 4): stored here, in `room_groups`, which is backed up
//!   and encrypted like the group secrets beside it. A key holder that lost its list could
//!   not sign a later one keeping the live entries; restored from an old backup, it
//!   recovers the highest list a host holds ([`adopt`]).
//! - **One list per sequence** (item 3): building and signing a room's next list happens
//!   under the room's [`signing_lock`], so two requests never sign two lists at one
//!   position — which every host would see as the room's key equivocating.
//! - **Signed as the room, through the gated oracle**: [`sign_next`] signs with
//!   [`RoomKeySigner`], which reaches the key only through `keys::sign_payload` — the same
//!   path, and the same custody gates, that mint the room's credentials.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, Mutex, Weak};

use affinidi_data_integrity::DataIntegrityProof;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::SystemTime;
use tokio::sync::{Mutex as AsyncMutex, OwnedMutexGuard};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;
use vti_rooms::revocation::{Entry, RevocationList, next_unsigned};

use crate::operations::room_issuance::{RoomKeySigner, SigningContext};

/// Prefix of a room's list in `room_groups`: `room-revocations/<roomId>`. Keyed by the
/// room, not by a member: a room has one list and one sequence, whichever persona on this
/// agent signs for it.
const LIST_PREFIX: &str = "room-revocations/";

/// Prefix of a room's tier, as this agent registered it: `room-tier/<roomId>`. What
/// `rooms/owner/revoke` item 2 means by "unless it already knows it from registering the
/// room".
const TIER_PREFIX: &str = "room-tier/";

/// Prefix of an outstanding delivery: `room-revocation-delivery/<roomId>|<host>`
/// (`rooms/owner/register/0.2`, *The room's revocation list* item 4). `|` appears in no DID.
const DELIVERY_PREFIX: &str = "room-revocation-delivery/";

fn list_key(room_id: &str) -> String {
    format!("{LIST_PREFIX}{room_id}")
}

fn delivery_key(room_id: &str, host: &str) -> String {
    format!("{DELIVERY_PREFIX}{room_id}|{host}")
}

/// A room's revocation list that did not reach a host the room was registered with —
/// `rooms/owner/register/0.2` item 4: the recipient goes on delivering a `pending` list on
/// its own, and "keeps for this only the room, the host and the sequence, and only until"
/// the host answers with its head or refuses it.
///
/// `persona` is the one thing kept beside those three, and it is not a fact about the room
/// or where it lives: it is which of the identities this agent already holds for the room
/// signs the delivery — the persona whose `admin` grant the first delivery presented. A
/// redelivery made as anyone else would be a different party speaking to the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct OutstandingDelivery {
    pub room_id: String,
    pub host: String,
    /// The list's sequence when it was first delivered. Each attempt delivers the latest
    /// list held, which keeps every live entry of this one.
    pub sequence: u64,
    pub persona: String,
}

/// A delivery record that fails to write, for a test of what its caller does then.
#[cfg(test)]
pub(crate) mod test_faults {
    use std::collections::HashSet;
    use std::sync::{LazyLock, Mutex};

    static RETAIN_FAILS: LazyLock<Mutex<HashSet<String>>> =
        LazyLock::new(|| Mutex::new(HashSet::new()));

    /// Every [`retain_delivery`](super::retain_delivery) for `room_id` fails while `fail`.
    pub(crate) fn fail_retain(room_id: &str, fail: bool) {
        let mut set = RETAIN_FAILS.lock().unwrap_or_else(|p| p.into_inner());
        if fail {
            set.insert(room_id.to_string());
        } else {
            set.remove(room_id);
        }
    }

    pub(super) fn retain_fails(room_id: &str) -> bool {
        RETAIN_FAILS
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .contains(room_id)
    }
}

/// Retain `delivery` durably — **before** the delivery it stands for is attempted, so a
/// process that dies mid-delivery leaves the record for the redelivery sweeper rather than a
/// host silently serving the room without its withdrawals.
pub async fn retain_delivery(
    groups: &KeyspaceHandle,
    delivery: &OutstandingDelivery,
) -> Result<(), AppError> {
    #[cfg(test)]
    if test_faults::retain_fails(&delivery.room_id) {
        return Err(AppError::Internal(
            "a delivery record could not be written (test fault)".into(),
        ));
    }
    groups
        .insert(delivery_key(&delivery.room_id, &delivery.host), delivery)
        .await?;
    groups.persist().await
}

/// The audit action of an outstanding delivery this build cannot read.
pub const UNREADABLE_DELIVERY_ACTION: &str = "rooms.owner.register.delivery-unreadable";

/// What an operator does about an outstanding delivery this build cannot read.
pub const UNREADABLE_DELIVERY_REMEDY: &str = "run a build that can read it, or re-deliver \
     with rooms/owner/revoke, which overwrites it";

/// The unreadable delivery rows already reported, by store key: held by the caller beside
/// the store it reads (the redelivery sweeper keeps one per store it sweeps), so a second
/// store in the same process reports its own rows.
#[derive(Debug, Default)]
pub struct UnreadableDeliveries {
    reported: HashSet<Vec<u8>>,
}

impl UnreadableDeliveries {
    /// Whether the row at `key` has been reported and is still unreadable.
    pub fn reported(&self, key: &[u8]) -> bool {
        self.reported.contains(key)
    }
}

/// Every outstanding delivery this build reads, in key order.
///
/// A row that does not read is **skipped and kept**, never removed. It stands for a list a
/// host may still lack (`rooms/owner/register/0.2` item 4), and "this build cannot read it"
/// is no evidence that the host has it: the row may have been written by a newer build
/// (a rollback after an upgrade), or caught by a partly applied restore. Removing it would
/// leave the host serving the room without its withdrawals, for good; keeping it costs a
/// read per sweep, and a build that reads it delivers it. It is not attempted here, so no
/// backoff is kept for it.
///
/// Each such row is reported once while it stays unreadable, as `reports` records: an
/// `error` with `security_alert`, and one audit entry ([`UNREADABLE_DELIVERY_ACTION`])
/// naming the room and host, both carrying [`UNREADABLE_DELIVERY_REMEDY`]. An audit write
/// that fails is tried again at the next read. A row that reads again, or is gone, leaves
/// `reports`, so one that later becomes unreadable again is reported again. No operation
/// removes the row; that is left to an operator.
pub async fn outstanding_deliveries(
    groups: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    reports: &mut UnreadableDeliveries,
) -> Result<Vec<OutstandingDelivery>, AppError> {
    let mut out = Vec::new();
    let mut unreadable = HashSet::new();
    for (key, raw) in groups.prefix_iter_raw(DELIVERY_PREFIX).await? {
        match serde_json::from_slice::<OutstandingDelivery>(&raw) {
            Ok(d) => out.push(d),
            Err(e) => {
                if !reports.reported.contains(&key) && report_unreadable(audit, &key, &e).await {
                    reports.reported.insert(key.clone());
                }
                unreadable.insert(key);
            }
        }
    }
    reports.reported.retain(|k| unreadable.contains(k));
    Ok(out)
}

/// Report the unreadable delivery row at `key`. Returns whether the audit entry landed.
async fn report_unreadable(
    audit: &vta_audit::SharedAuditSink,
    key: &[u8],
    e: &serde_json::Error,
) -> bool {
    let raw_key = String::from_utf8_lossy(key);
    let resource = raw_key.strip_prefix(DELIVERY_PREFIX).unwrap_or(&raw_key);
    let (room, host) = resource.split_once('|').unwrap_or((resource, ""));
    tracing::error!(room = %room, host = %host, error = %e, security_alert = true,
        remedy = UNREADABLE_DELIVERY_REMEDY,
        "an outstanding revocation-list delivery does not read in this build; it is kept and \
         not attempted, and until it is delivered the host may serve the room without its \
         withdrawals");
    let detail = format!(
        "the delivery record does not read in this build; kept: {e}. Remedy: \
         {UNREADABLE_DELIVERY_REMEDY}"
    );
    match vta_audit::record_with_detail(
        audit,
        UNREADABLE_DELIVERY_ACTION,
        vta_audit::SYSTEM_ACTOR,
        Some(resource),
        "failure",
        None,
        None,
        Some(&detail),
    )
    .await
    {
        Ok(()) => true,
        Err(err) => {
            tracing::error!(room = %room, host = %host, error = %err,
                "could not audit an unreadable revocation-list delivery; trying again next read");
            false
        }
    }
}

/// The outstanding delivery of `room_id`'s list to `host`, if there is one.
pub async fn outstanding_delivery(
    groups: &KeyspaceHandle,
    room_id: &str,
    host: &str,
) -> Result<Option<OutstandingDelivery>, AppError> {
    groups.get(delivery_key(room_id, host)).await
}

/// Forget the outstanding delivery of `room_id`'s list to `host`: the host has the list, or
/// refused it (register/0.2 item 5: a refused list is never delivered again on its own).
pub async fn drop_delivery(
    groups: &KeyspaceHandle,
    room_id: &str,
    host: &str,
) -> Result<(), AppError> {
    groups.remove(delivery_key(room_id, host)).await?;
    groups.persist().await
}

/// `host` answered with the head of `room_id`'s list at `accepted`: an outstanding delivery
/// of that list or an earlier one is done, whoever delivered it. Returns whether one was.
pub async fn settle_delivery(
    groups: &KeyspaceHandle,
    room_id: &str,
    host: &str,
    accepted: u64,
) -> Result<bool, AppError> {
    match outstanding_delivery(groups, room_id, host).await? {
        Some(d) if d.sequence <= accepted => {
            drop_delivery(groups, room_id, host).await?;
            Ok(true)
        }
        _ => Ok(false),
    }
}

fn tier_key(room_id: &str) -> String {
    format!("{TIER_PREFIX}{room_id}")
}

/// The stored row: the list exactly as signed.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Stored {
    list: Value,
}

/// The list this agent holds for `room_id`, if any.
pub async fn held(
    groups: &KeyspaceHandle,
    room_id: &str,
) -> Result<Option<RevocationList>, AppError> {
    let Some(stored) = groups.get::<Stored>(list_key(room_id)).await? else {
        return Ok(None);
    };
    RevocationList::parse(&stored.list, room_id)
        .map(Some)
        .map_err(|e| {
            AppError::Internal(format!(
                "this agent's revocation list for room `{room_id}` does not read: {e}"
            ))
        })
}

/// Keep `list` as the room's list, durably (`rooms/owner/revoke` item 4: retained before
/// it is delivered anywhere). Called under [`signing_lock`].
pub async fn keep(groups: &KeyspaceHandle, list: &RevocationList) -> Result<(), AppError> {
    groups
        .insert(
            list_key(list.room_id()),
            &Stored {
                list: list.raw().clone(),
            },
        )
        .await?;
    groups.persist().await
}

/// Undo [`keep`] of `signed`, restoring `previous` — only while `signed` is still the list
/// held, so a later list built on it is never lost. `rooms/owner/group/remove/0.4` item 6:
/// a list no host accepted is discarded with the removal it was for. Called under
/// [`signing_lock`].
pub async fn discard_unaccepted(
    groups: &KeyspaceHandle,
    signed: &RevocationList,
    previous: Option<&Value>,
) -> Result<(), AppError> {
    let room_id = signed.room_id();
    match held(groups, room_id).await? {
        Some(current) if current.head() == signed.head() => match previous {
            Some(prev) => {
                groups
                    .insert(list_key(room_id), &Stored { list: prev.clone() })
                    .await?;
                groups.persist().await
            }
            None => {
                groups.remove(list_key(room_id)).await?;
                groups.persist().await
            }
        },
        _ => Ok(()),
    }
}

/// Adopt `recovered` — a list a host holds — if it is the room's (`roomId`, and a proof by
/// the room's own key, `public_key` being the key this agent signs as the room with) and
/// its sequence is above the one held (`rooms/revocations/get`, *reader*; `rooms/owner/
/// revoke` item 4). Returns whether it was adopted. Called under [`signing_lock`].
pub async fn adopt(
    groups: &KeyspaceHandle,
    room_id: &str,
    recovered: &Value,
    public_key: &[u8],
) -> Result<bool, AppError> {
    let Ok(list) = RevocationList::parse(recovered, room_id) else {
        return Ok(false);
    };
    if !signed_by_room(recovered, room_id, public_key) {
        tracing::warn!(room = %room_id, security_alert = true,
            "a host served a revocation list the room did not sign; not adopted");
        return Ok(false);
    }
    let ahead = match held(groups, room_id).await? {
        Some(h) => list.sequence() > h.sequence(),
        None => true,
    };
    if ahead {
        keep(groups, &list).await?;
    }
    Ok(ahead)
}

/// Whether `document`'s proof is by `room_id` with `public_key` — the room's own key, a
/// method under the room's DID, `assertionMethod`, over every other member.
fn signed_by_room(document: &Value, room_id: &str, public_key: &[u8]) -> bool {
    let Some(proof) = document
        .get("proof")
        .cloned()
        .and_then(|p| serde_json::from_value::<DataIntegrityProof>(p).ok())
    else {
        return false;
    };
    if proof.proof_purpose != "assertionMethod"
        || vti_common::auth::check_issuer_binding(&proof.verification_method, room_id).is_err()
    {
        return false;
    }
    let mut unsigned = document.clone();
    if let Some(obj) = unsigned.as_object_mut() {
        obj.remove("proof");
    }
    proof
        .verify_with_public_key(
            &unsigned,
            public_key,
            vta_sdk::data_integrity_suites::verify_options(),
        )
        .is_ok()
}

/// Build and sign the room's next list (`rooms/owner/revoke` item 3): every entry of `held`
/// except those lapsed more than a day ago, then `added`, at the next sequence — signed as
/// `room_id` with `signing_key_id`, its proof naming `verification_method`, and **not yet
/// kept**. Called under [`signing_lock`].
///
/// `verification_method` is the method the room's document lists the key under
/// ([`room_retirement::key_belongs_to_room`](crate::operations::room_retirement::key_belongs_to_room),
/// [`list_method`]): a host verifies the list against that document, so a proof naming any
/// other method is a list every host refuses.
pub async fn sign_next_as(
    ctx: SigningContext<'_>,
    signing_key_id: &str,
    verification_method: &str,
    room_id: &str,
    held: Option<&RevocationList>,
    added: &[Entry],
    now: SystemTime,
) -> Result<RevocationList, AppError> {
    if vti_common::auth::check_issuer_binding(verification_method, room_id).is_err() {
        return Err(AppError::Internal(format!(
            "`{verification_method}` is not a method of room `{room_id}`; its list is not signed"
        )));
    }
    let mut document = next_unsigned(room_id, held, added, now);
    let signer = RoomKeySigner::with_method(ctx, signing_key_id, verification_method);
    let proof = DataIntegrityProof::sign(
        &document,
        &signer,
        affinidi_data_integrity::SignOptions::new(),
    )
    .await
    .map_err(|e| {
        let mut cause = String::new();
        let mut src: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(&e);
        while let Some(inner) = src {
            cause = format!("{cause}: {inner}");
            src = inner.source();
        }
        AppError::Internal(format!(
            "sign room `{room_id}`'s revocation list: {e}{cause}"
        ))
    })?;
    document["proof"] = serde_json::to_value(proof)
        .map_err(|e| AppError::Internal(format!("serialise the list's proof: {e}")))?;
    RevocationList::parse(&document, room_id)
        .map_err(|e| AppError::Internal(format!("this agent built a list it cannot read: {e}")))
}

/// [`sign_next_as`] naming the `room` template's `#key-1`, as every list was signed before the
/// method was taken from the room's document. Kept for callers outside this crate; this crate
/// signs through [`sign_next_as`] with [`list_method`].
pub async fn sign_next(
    ctx: SigningContext<'_>,
    signing_key_id: &str,
    room_id: &str,
    held: Option<&RevocationList>,
    added: &[Entry],
    now: SystemTime,
) -> Result<RevocationList, AppError> {
    let method = format!("{room_id}#key-1");
    sign_next_as(ctx, signing_key_id, &method, room_id, held, added, now).await
}

/// The verification method a list of `room_id` signed with `key` names
/// (`rooms/owner/revoke`, `rooms/owner/group/remove`): the method the room's own document, as
/// this agent holds it, lists the key under `assertionMethod`, matched by key material
/// ([`room_retirement::key_belongs_to_room`](crate::operations::room_retirement::key_belongs_to_room)),
/// else the `room` template's `#key-1` — for a room whose document this agent does not hold
/// (resolving it here would make signing depend on the network), as before.
pub(crate) async fn list_method(
    stores: crate::operations::persona::PersonaStores<'_>,
    room_id: &str,
    key: &crate::keys::KeyRecord,
) -> Result<String, AppError> {
    Ok(
        crate::operations::room_retirement::key_belongs_to_room(stores, room_id, key)
            .await?
            .unwrap_or_else(|| format!("{room_id}#key-1")),
    )
}

/// Record the tier a room was registered at.
pub async fn record_tier(
    groups: &KeyspaceHandle,
    room_id: &str,
    tier: &str,
) -> Result<(), AppError> {
    groups.insert(tier_key(room_id), &tier.to_string()).await
}

/// The tier this agent registered `room_id` at, if it did.
pub async fn known_tier(
    groups: &KeyspaceHandle,
    room_id: &str,
) -> Result<Option<String>, AppError> {
    groups.get(tier_key(room_id)).await
}

/// The lock that serializes building and signing one room's lists in this process
/// (`rooms/owner/revoke` item 3). Held from reading the held list until the next one is
/// kept; never across a delivery.
pub async fn signing_lock(room_id: &str) -> OwnedMutexGuard<()> {
    static LOCKS: LazyLock<Mutex<HashMap<String, Weak<AsyncMutex<()>>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let lock = {
        let mut locks = LOCKS.lock().unwrap_or_else(|p| p.into_inner());
        match locks.get(room_id).and_then(Weak::upgrade) {
            Some(l) => l,
            None => {
                if locks.len() >= 1024 {
                    locks.retain(|_, w| w.strong_count() > 0);
                }
                let l = Arc::new(AsyncMutex::new(()));
                locks.insert(room_id.to_string(), Arc::downgrade(&l));
                l
            }
        }
    };
    lock.lock_owned().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use vti_rooms_dtg::test_support::{Party, sign_as};

    async fn ks() -> (tempfile::TempDir, KeyspaceHandle) {
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(crate::keyspaces::ROOM_GROUPS).unwrap();
        (dir, ks)
    }

    /// An audit sink that keeps what it is given, for a test to count, and refuses the next
    /// `.1` writes.
    #[derive(Default)]
    struct Recorded(
        Mutex<Vec<vta_sdk::protocols::audit_management::list::AuditLogEntry>>,
        std::sync::atomic::AtomicUsize,
    );

    impl Recorded {
        fn unreadable(&self) -> Vec<vta_sdk::protocols::audit_management::list::AuditLogEntry> {
            self.0
                .lock()
                .unwrap()
                .iter()
                .filter(|e| e.action == UNREADABLE_DELIVERY_ACTION)
                .cloned()
                .collect()
        }
    }

    #[async_trait::async_trait]
    impl vta_audit::AuditSink for Recorded {
        async fn record(
            &self,
            entry: &vta_sdk::protocols::audit_management::list::AuditLogEntry,
        ) -> Result<(), AppError> {
            use std::sync::atomic::Ordering;
            if self
                .1
                .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
                .is_ok()
            {
                return Err(AppError::Internal("the audit sink is unavailable".into()));
            }
            self.0.lock().unwrap().push(entry.clone());
            Ok(())
        }
    }

    /// Write `raw` as the delivery row of `room_id` to `host`, as another build would.
    async fn put_row(groups: &KeyspaceHandle, room_id: &str, host: &str, raw: &[u8]) -> String {
        let key = delivery_key(room_id, host);
        groups.insert_raw(key.clone(), raw.to_vec()).await.unwrap();
        key
    }

    fn recorded() -> (Arc<Recorded>, vta_audit::SharedAuditSink) {
        let r = Arc::new(Recorded::default());
        (r.clone(), r)
    }

    fn pk(p: &Party) -> Vec<u8> {
        vta_sdk::did_key::decode_ed25519_public_key_multibase(
            p.did.strip_prefix("did:key:").unwrap(),
        )
        .unwrap()
        .to_vec()
    }

    async fn list(room: &Party, sequence: u64) -> Value {
        sign_as(
            room,
            serde_json::json!({
                "roomId": room.did, "sequence": sequence,
                "issuedAt": "2026-10-16T09:00:00Z", "entries": [],
            }),
        )
        .await
    }

    /// `rooms/revocations/get`, *reader*: a recovered list is adopted only if the room
    /// signed it and it is ahead of what is held.
    #[tokio::test]
    async fn only_a_later_list_the_room_signed_is_adopted() {
        let (_d, groups) = ks().await;
        let room = Party::new();
        let other = Party::new();
        assert!(
            adopt(&groups, &room.did, &list(&room, 3).await, &pk(&room))
                .await
                .unwrap()
        );
        assert_eq!(
            held(&groups, &room.did).await.unwrap().unwrap().sequence(),
            3
        );
        assert!(
            !adopt(&groups, &room.did, &list(&room, 2).await, &pk(&room))
                .await
                .unwrap()
        );
        // Signed by another key, however valid.
        let mut forged = list(&room, 9).await;
        forged.as_object_mut().unwrap().remove("proof");
        let forged = sign_as(&other, forged).await;
        assert!(
            !adopt(&groups, &room.did, &forged, &pk(&room))
                .await
                .unwrap()
        );
        assert_eq!(
            held(&groups, &room.did).await.unwrap().unwrap().sequence(),
            3
        );
    }

    /// `group/remove/0.2` item 6: an unaccepted list is discarded only while nothing was
    /// built on it.
    #[tokio::test]
    async fn an_unaccepted_list_is_rolled_back_only_while_it_is_still_the_head() {
        let (_d, groups) = ks().await;
        let room = Party::new();
        let first = RevocationList::parse(&list(&room, 1).await, &room.did).unwrap();
        keep(&groups, &first).await.unwrap();
        let second = RevocationList::parse(&list(&room, 2).await, &room.did).unwrap();
        keep(&groups, &second).await.unwrap();
        discard_unaccepted(&groups, &second, Some(first.raw()))
            .await
            .unwrap();
        assert_eq!(
            held(&groups, &room.did).await.unwrap().unwrap().sequence(),
            1
        );

        keep(&groups, &second).await.unwrap();
        let third = RevocationList::parse(&list(&room, 3).await, &room.did).unwrap();
        keep(&groups, &third).await.unwrap();
        discard_unaccepted(&groups, &second, Some(first.raw()))
            .await
            .unwrap();
        assert_eq!(
            held(&groups, &room.did).await.unwrap().unwrap().sequence(),
            3,
            "a list built on the discarded one stays"
        );
    }

    /// `rooms/owner/register/0.2` item 4: an outstanding delivery is kept per room and host
    /// until a host answers with that list or a later one.
    #[tokio::test]
    async fn an_outstanding_delivery_is_settled_only_by_its_list_or_a_later_one() {
        let (_d, groups) = ks().await;
        let d = OutstandingDelivery {
            room_id: "did:example:room".into(),
            host: "did:example:host".into(),
            sequence: 3,
            persona: "did:example:owner".into(),
        };
        let (_, audit) = recorded();
        let mut reports = UnreadableDeliveries::default();
        retain_delivery(&groups, &d).await.unwrap();
        assert_eq!(
            outstanding_deliveries(&groups, &audit, &mut reports)
                .await
                .unwrap(),
            vec![d.clone()]
        );
        assert!(
            !settle_delivery(&groups, &d.room_id, "did:example:other", 9)
                .await
                .unwrap()
        );
        assert!(
            !settle_delivery(&groups, &d.room_id, &d.host, 2)
                .await
                .unwrap()
        );
        assert!(
            settle_delivery(&groups, &d.room_id, &d.host, 3)
                .await
                .unwrap()
        );
        assert!(
            outstanding_deliveries(&groups, &audit, &mut reports)
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// `rooms/owner/register/0.2` item 4: a delivery record this build cannot read — one
    /// written by a newer build, or caught by a partly applied restore — still stands for a
    /// list the host may lack. It is kept and not returned, it is reported once while it
    /// stays unreadable, with the remedy, and a readable record beside it is still returned.
    #[tokio::test]
    async fn an_unreadable_delivery_is_kept_and_audited_once_not_dropped() {
        let (_d, groups) = ks().await;
        let (seen, audit) = recorded();
        let mut reports = UnreadableDeliveries::default();
        let room = "did:example:room";
        let valid = OutstandingDelivery {
            room_id: room.into(),
            host: "did:example:host-a".into(),
            sequence: 2,
            persona: "did:example:owner".into(),
        };
        retain_delivery(&groups, &valid).await.unwrap();
        // A newer build's record: a field this build's `deny_unknown_fields` refuses.
        let raw = serde_json::json!({
            "roomId": room, "host": "did:example:host-b", "sequence": 3,
            "persona": "did:example:owner", "attempts": 4,
        });
        let newer = put_row(
            &groups,
            room,
            "did:example:host-b",
            &serde_json::to_vec(&raw).unwrap(),
        )
        .await;
        // A partly restored one: not JSON at all.
        let torn = put_row(&groups, room, "did:example:host-c", b"{\"roomId\":").await;

        for _ in 0..3 {
            assert_eq!(
                outstanding_deliveries(&groups, &audit, &mut reports)
                    .await
                    .unwrap(),
                vec![valid.clone()],
                "only the readable record is returned"
            );
        }

        for key in [&newer, &torn] {
            assert!(
                groups.get_raw(key.clone()).await.unwrap().is_some(),
                "an unreadable record is kept: {key}"
            );
            assert!(reports.reported(key.as_bytes()));
        }
        let unreadable = seen.unreadable();
        assert_eq!(
            unreadable.len(),
            2,
            "one audit entry per record, however many reads"
        );
        for host in ["did:example:host-b", "did:example:host-c"] {
            let resource = format!("{room}|{host}");
            let rows: Vec<_> = unreadable
                .iter()
                .filter(|e| e.resource.as_deref() == Some(resource.as_str()))
                .collect();
            assert_eq!(rows.len(), 1, "audited once: {resource}");
            assert!(
                rows[0]
                    .detail
                    .as_deref()
                    .is_some_and(|d| d.contains(UNREADABLE_DELIVERY_REMEDY)),
                "the audit entry names the remedy"
            );
        }
        assert_eq!(seen.0.lock().unwrap().len(), 2, "nothing else is audited");
    }

    /// The record of what was reported is held per store, not per process: a second store
    /// with a row under the same room and host reports its own.
    #[tokio::test]
    async fn a_second_store_reports_its_own_unreadable_row() {
        let (seen, audit) = recorded();
        let (_d1, first) = ks().await;
        let (_d2, second) = ks().await;
        put_row(&first, "did:example:room", "did:example:host", b"{").await;
        put_row(&second, "did:example:room", "did:example:host", b"{").await;
        let mut first_reports = UnreadableDeliveries::default();
        let mut second_reports = UnreadableDeliveries::default();
        outstanding_deliveries(&first, &audit, &mut first_reports)
            .await
            .unwrap();
        outstanding_deliveries(&second, &audit, &mut second_reports)
            .await
            .unwrap();
        assert_eq!(seen.unreadable().len(), 2);
    }

    /// A row that reads again, or is gone, is forgotten, so one that later becomes
    /// unreadable again is reported again.
    #[tokio::test]
    async fn a_row_unreadable_again_is_reported_again() {
        let (_d, groups) = ks().await;
        let (seen, audit) = recorded();
        let mut reports = UnreadableDeliveries::default();
        let key = put_row(&groups, "did:example:room", "did:example:host", b"{").await;
        outstanding_deliveries(&groups, &audit, &mut reports)
            .await
            .unwrap();
        assert_eq!(seen.unreadable().len(), 1);

        // A build that reads it re-delivered it: the row is readable now.
        let d = OutstandingDelivery {
            room_id: "did:example:room".into(),
            host: "did:example:host".into(),
            sequence: 4,
            persona: "did:example:owner".into(),
        };
        retain_delivery(&groups, &d).await.unwrap();
        assert_eq!(
            outstanding_deliveries(&groups, &audit, &mut reports)
                .await
                .unwrap(),
            vec![d]
        );
        assert!(!reports.reported(key.as_bytes()));

        put_row(&groups, "did:example:room", "did:example:host", b"{").await;
        outstanding_deliveries(&groups, &audit, &mut reports)
            .await
            .unwrap();
        assert_eq!(
            seen.unreadable().len(),
            2,
            "unreadable again, reported again"
        );
    }

    /// An audit write that fails is tried again at the next read, and once it lands the row
    /// is not reported again.
    #[tokio::test]
    async fn a_failed_audit_of_an_unreadable_row_is_retried() {
        let (_d, groups) = ks().await;
        let seen = Arc::new(Recorded::default());
        seen.1.store(1, std::sync::atomic::Ordering::SeqCst);
        let audit: vta_audit::SharedAuditSink = seen.clone();
        let mut reports = UnreadableDeliveries::default();
        let key = put_row(&groups, "did:example:room", "did:example:host", b"{").await;

        outstanding_deliveries(&groups, &audit, &mut reports)
            .await
            .unwrap();
        assert!(seen.unreadable().is_empty(), "the first write was refused");
        assert!(!reports.reported(key.as_bytes()));

        for _ in 0..2 {
            outstanding_deliveries(&groups, &audit, &mut reports)
                .await
                .unwrap();
        }
        assert_eq!(seen.unreadable().len(), 1, "retried once, then not again");
        assert!(reports.reported(key.as_bytes()));
    }
}
