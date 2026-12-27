//! Switching the running VTA to its own identity's keys under changed method
//! ids, in process and with no restart (VTI-KEY-125, VTI-KEY-147,
//! VTI-KEY-150).
//!
//! A level-1 → level-2 raise binds the VTA's roles to new keys with
//! key-derived fragments, and a role rotation of a did:webs gives every
//! replaced key a new id: the ids the VTA signs, authenticates and decrypts
//! under change, not only the material. [`load_own_live_keys`] reads what the
//! VTA's own stored document lists — the same reading boot makes
//! (`server::init_auth`), so a crash between the publish and the switch
//! recovers to exactly these keys at the next boot — and
//! [`switch_to_own_document`] installs them through
//! [`own_identity::switch_own_keys`], the one atomic swap.
//!
//! Callers run it only once the host serves the document listing the new
//! keys (remote first, R2.1): the webvh/did:scid own completion
//! (`rotate::try_complete_own_rotation`) after its entry is confirmed
//! published, and the did:webs role rotation after its event is published and
//! committed.
//!
//! What the document lists is read with no fallback
//! (`self_keys::self_keys_strict`): after a raise the did:webvh convention
//! (`#key-0`, `#key-1`) names the retired level-1 keys, so a document that
//! cannot be read lists nothing, never those. A switch that fails takes out
//! every key held that the document does not list under its id with its public
//! key (all of them when it cannot be read), ends the session, and leaves the
//! switch **owed** ([`switch_owed`]): `GET /readyz` answers `503` while it is
//! (`routes::health`), a pending own rotation stays pending, and
//! [`retry_owed_switch`] tries again with capped backoff, a bounded number of
//! times, from the document as it then reads.
//!
//! What a failure takes out is **withdrawn**, not retired
//! (`own_identity::withdraw_own_secrets`): refused at every door, but
//! installed again by a later switch whose strict read lists the material —
//! a raise lists the ML-KEM-1024 key, and `#key-0` under `previousKeys:
//! keep`, under new ids (#3342 review, S1). Material is retired for good only
//! once a successful strict read proves the document no longer lists it
//! (`own_identity::retire_withdrawn_unlisted`), and retired material is never
//! installed again (`own_identity::switch_own_keys` refuses it).

use std::collections::{BTreeSet, HashMap};
use std::sync::{LazyLock, Mutex};
use std::time::Duration;

use vti_common::store::KeyspaceHandle;

use crate::operations::own_identity::{
    self, OwnKeyIds, OwnKeySwitch, OwnSecretHolders, SwitchedOwnKeys,
};

/// Where the VTA's own keys are read from.
pub struct OwnKeyStores<'a> {
    pub keys_ks: &'a KeyspaceHandle,
    pub contexts_ks: &'a KeyspaceHandle,
    /// The did:webvh logs (`None` without the `webvh` feature).
    pub webvh_ks: Option<&'a KeyspaceHandle>,
    /// The did:webs records (`None` where there are none).
    pub webs_ks: Option<&'a KeyspaceHandle>,
    pub engine: &'a crate::keys::engine::KeyEngine,
    pub audit: &'a vta_audit::SharedAuditSink,
}

/// A switch to changed own key ids that failed and is still owed, and how
/// many retries it has had ([`retry_owed_switch`]).
#[derive(Debug, Clone, Copy, Default)]
struct Owed {
    failed_retries: u32,
    gave_up: bool,
}

/// The switches owed, keyed by `own_identity::own_identity_key`. Process
/// state, as the keys held are: a restart loads what the document lists.
static SWITCHES_OWED: LazyLock<Mutex<HashMap<String, Owed>>> = LazyLock::new(Default::default);

fn owed() -> std::sync::MutexGuard<'static, HashMap<String, Owed>> {
    SWITCHES_OWED.lock().unwrap_or_else(|p| p.into_inner())
}

/// Whether a switch of `did`, this VTA's own, failed and is still owed: its
/// keys stay out of every holder, and a pending own rotation stays pending,
/// until one succeeds.
pub fn switch_owed(did: &str) -> bool {
    owed().contains_key(&own_identity::own_identity_key(did))
}

/// Whether any switch is owed: the readiness signal (`GET /readyz` answers
/// `503`), which turns back once one succeeds (R6.2).
pub fn any_switch_owed() -> bool {
    !owed().is_empty()
}

/// Whether a switch of `did` is owed and still retried.
fn switch_retried(did: &str) -> bool {
    owed()
        .get(&own_identity::own_identity_key(did))
        .is_some_and(|o| !o.gave_up)
}

pub(crate) fn mark_owed(did: &str) {
    owed()
        .entry(own_identity::own_identity_key(did))
        .or_default();
}

pub(crate) fn clear_owed(did: &str) {
    owed().remove(&own_identity::own_identity_key(did));
}

/// Count a failed retry of `did`'s owed switch; `true` when that was the
/// last one `max` allows.
fn note_failed_retry(did: &str, max: u32) -> bool {
    let mut owed = owed();
    let Some(entry) = owed.get_mut(&own_identity::own_identity_key(did)) else {
        return false;
    };
    entry.failed_retries += 1;
    if entry.failed_retries >= max && !entry.gave_up {
        entry.gave_up = true;
        return true;
    }
    false
}

/// The keys the VTA's own stored document lists now, with their secrets under
/// their live ids, as boot loads them: the authentication key and the
/// key-agreement key, each an active record derived through key custody's
/// record door and checked against the public key it publishes, and every
/// ML-KEM-1024 key-agreement key through the one loader
/// (`server::load_own_ml_kem_secrets`). A did:key cannot change its ids and
/// is refused. A document that cannot be read, or lists no usable key, is an
/// error: unlike boot, no convention stands in for it.
pub async fn load_own_live_keys(
    vta_did: &str,
    stores: &OwnKeyStores<'_>,
    channel: &str,
) -> Result<OwnKeySwitch, String> {
    if vta_did.starts_with("did:key:") {
        return Err("a did:key's key ids never change".into());
    }
    let (self_keys, ml_kem) =
        crate::self_keys::self_keys_strict(vta_did, stores.webvh_ks, stores.webs_ks).await?;
    let Some(ka_key) = self_keys.key_agreement.clone() else {
        return Err("the document lists no key-agreement key".into());
    };
    let (signing_record, ka_record) =
        crate::server::find_vta_key_records(&self_keys, stores.keys_ks)
            .await
            .map_err(|e| format!("the VTA's key records: {e}"))?;
    let ka_record = ka_record.ok_or("the document lists no key-agreement record")?;

    let derive = |record: crate::keys::KeyRecord| async move {
        crate::operations::key_custody::derive_record_key(
            stores.contexts_ks,
            stores.keys_ks,
            stores.engine,
            stores.audit,
            crate::server::VTA_IDENTITY_ACTOR,
            &record,
            channel,
        )
        .await
        .map_err(|e| format!("key `{}` refused or underivable: {e}", record.key_id))
    };
    let signing_public = signing_record.public_key.clone();
    let ka_public = ka_record.public_key.clone();
    let signing_secret = derive(signing_record)
        .await?
        .ed25519_secret()
        .map_err(|e| e.to_string())?;
    let ka_secret = derive(ka_record)
        .await?
        .x25519_secret()
        .map_err(|e| e.to_string())?;
    for (secret, published, what) in [
        (&signing_secret, &signing_public, "authentication"),
        (&ka_secret, &ka_public, "key-agreement"),
    ] {
        if secret.get_public_keymultibase().ok().as_ref() != Some(published) {
            return Err(format!(
                "the derived {what} key does not match the one its record publishes"
            ));
        }
    }

    let mut secrets = Vec::new();
    for (secret, key) in [
        (&signing_secret, &self_keys.authentication),
        (&ka_secret, &ka_key),
    ] {
        for id in own_identity::self_secret_ids(vta_did, key.fragment()) {
            let mut s = secret.clone();
            s.id = id;
            secrets.push(s);
        }
    }
    // An ML-KEM-1024 key a failed switch retired stays retired: left out, so
    // the authentication and key-agreement keys still switch, and it opens
    // nothing until a restart loads it (VTI-KEY-125). A retired authentication
    // or key-agreement key is refused by `switch_own_keys` instead.
    for secret in crate::server::load_own_ml_kem_secrets(
        vta_did,
        &ml_kem,
        stores.contexts_ks,
        stores.keys_ks,
        stores.engine,
        stores.audit,
        channel,
    )
    .await
    {
        if own_identity::own_secret_retired_for_good(&secret) {
            tracing::warn!(
                security_alert = true,
                key_id = %secret.id,
                "an ML-KEM-1024 key this VTA's own document lists was retired; it is not loaded \
                 again before a restart"
            );
            continue;
        }
        secrets.push(secret);
    }
    // The post-quantum TSP keys the document lists (ML-DSA-65,
    // `mlkem768x25519`); one retired for good is not loaded again before a
    // restart.
    // A key the document lists that cannot be loaded is an error (the switch
    // fails closed), never left out as if unlisted; only material refused on
    // purpose is (`server::load_own_pq_tsp_secrets_strict`). All or nothing,
    // on purpose: a listed key that cannot be loaded withholds successes (no
    // ML-DSA proof can be made) rather than letting the switch go on and
    // retire anything on the strength of a partial load.
    let pq_tsp = crate::self_keys::pq_tsp_keys(vta_did, stores.webvh_ks, stores.webs_ks).await;
    for secret in crate::server::load_own_pq_tsp_secrets_strict(
        vta_did,
        &pq_tsp,
        stores.contexts_ks,
        stores.keys_ks,
        stores.engine,
        stores.audit,
        channel,
    )
    .await?
    {
        if own_identity::own_secret_retired_for_good(&secret) {
            tracing::warn!(
                security_alert = true,
                key_id = %secret.id,
                "a post-quantum TSP key this VTA's own document lists was retired; it is not \
                 loaded again before a restart"
            );
            continue;
        }
        secrets.push(secret);
    }
    // What replies' post-quantum proof is read from, swapped with the ids
    // (2.0 Conformance item 10): never read per reply. Provisional: a switch
    // reads it again under the lock, just before it stores the ids
    // (`own_identity::switch_own_keys_at`).
    let reply_pq = crate::self_keys::reply_pq_key(vta_did, stores.webvh_ks, stores.webs_ks).await;
    let ids = OwnKeyIds::new(
        Some(self_keys.authentication.vm_id.clone()),
        Some(ka_key.vm_id.clone()),
        secrets.iter().map(|s| s.id.clone()),
    )
    .with_reply_pq(reply_pq);
    Ok(OwnKeySwitch { ids, secrets })
}

/// Switch the running VTA to the keys its own stored document lists, when
/// their ids differ from the live ones or a failed switch is owed
/// ([`switch_owed`]). `Ok(None)` when there is nothing to switch, or the
/// holders are no running VTA's: an in-place rotation keeps its ids and is
/// swapped by `own_identity::replace_own_secrets`. Run only once the host
/// serves that document (R2.1).
///
/// The document is read with no fallback (`self_keys::self_keys_strict`). On
/// an error it fails closed: every key held that the document does not list
/// under its id with its public key leaves every holder — every key held, when
/// the document cannot be read, since after a raise the conventional ids are the retired level-1
/// keys (VTI-KEY-125) — withdrawn, not retired
/// (`own_identity::withdraw_own_secrets`); the session ends, and the switch
/// is owed until one succeeds ([`retry_owed_switch`]). Material is retired
/// for good only where a successful strict read proves it unlisted.
pub async fn switch_to_own_document(
    vta_did: &str,
    stores: &OwnKeyStores<'_>,
    holders: &dyn OwnSecretHolders,
    channel: &str,
) -> Result<Option<SwitchedOwnKeys>, String> {
    switch_to_own_document_ending(vta_did, stores, holders, channel, false)
        .await
        .map_err(|f| f.why)
}

/// Why [`switch_to_own_document`] failed, and whether the failure ended the
/// session (its failure path withdraws and ends it).
struct SwitchFailed {
    why: String,
    session_ended: bool,
}

/// [`switch_to_own_document`]; `after_replace` when a published change's keys
/// were just replaced in place ([`switch_after_replace`]), so that unchanged
/// ids alone do not say the right keys are held.
async fn switch_to_own_document_ending(
    vta_did: &str,
    stores: &OwnKeyStores<'_>,
    holders: &dyn OwnSecretHolders,
    channel: &str,
    after_replace: bool,
) -> Result<Option<SwitchedOwnKeys>, SwitchFailed> {
    let Some(live) = holders.live_keys() else {
        return Ok(None);
    };
    if vta_did.starts_with("did:key:") {
        return Ok(None);
    }
    // What the document lists, read before anything is derived: whether the
    // ids changed at all. Nothing is provably listed when it cannot be read.
    let (listed, ml_kem) =
        match crate::self_keys::self_keys_strict(vta_did, stores.webvh_ks, stores.webs_ks).await {
            Ok(listed) => listed,
            Err(e) => {
                let held: Vec<String> = live.snapshot().held.iter().cloned().collect();
                own_identity::withdraw_own_secrets(holders, &held).await;
                mark_owed(vta_did);
                return Err(SwitchFailed {
                    why: e,
                    session_ended: true,
                });
            }
        };
    // Only the authentication and key-agreement ids are compared. ML-KEM-1024
    // ids are left out on purpose: no signer, session or sender id is named
    // by them, and a change to them alone — a key `keys/add` or
    // `vta/webvh/dids/update/1.4` added, or one rotated in place — is
    // installed where it happens (`rotate::install_own_ml_kem`, the own
    // completion's promotion), through the one loader
    // (`server::load_own_ml_kem_secrets`). A switch, when one runs, loads
    // them with the rest.
    let now = live.snapshot();
    let listed_ka = listed.key_agreement.as_ref().map(|k| k.vm_id.clone());
    if !switch_owed(vta_did)
        && now.signing.as_deref() == Some(listed.authentication.vm_id.as_str())
        && now.key_agreement == listed_ka
        // A completion that promoted some records in an earlier attempt has
        // installed only the rest: a key still held under an id the document
        // lists with another one is replaced by the switch below.
        && !(after_replace && holds_an_unlisted_key(vta_did, stores, holders).await)
    {
        // The ids stand, but an in-place posture change may have changed
        // what replies' post-quantum proof is read from.
        refresh_reply_pq(vta_did, stores, &live).await;
        return Ok(None);
    }
    drop((listed, ml_kem));
    // Load, then store only if the document is still the one loaded from:
    // checked under `OWN_SECRETS_LOCK`, just before anything held changes
    // (`own_identity::switch_own_keys_at`). A document that moved meanwhile —
    // a posture change published and installed its keys — is loaded again,
    // so nothing it installed is taken out or retired on the strength of the
    // older read.
    let mut refused = String::from("the own document kept changing while its keys were loaded");
    for attempt in 1..=MAX_SWITCH_LOADS {
        let loaded_at =
            crate::self_keys::own_document_state(vta_did, stores.webvh_ks, stores.webs_ks)
                .await
                .version;
        let material = listed_material_now(vta_did, stores).await;
        let next =
            match own_identity::admitting_withdrawn(load_own_live_keys(vta_did, stores, channel))
                .await
            {
                Ok(next) => next,
                // Intended fail-closed: a load error — also one in a raise's
                // activation window, while its keys are not yet loadable —
                // fails the switch closed. It stays owed and is retried
                // (`retry_owed_switch`), never stored from a partial load.
                Err(e) => {
                    refused = e;
                    break;
                }
            };
        let Some(loaded_at) = loaded_at else {
            refused = "the own document could not be read".into();
            break;
        };
        #[cfg(test)]
        {
            let between = between_load_and_store().remove(vta_did);
            if let Some(between) = between {
                between.await;
            }
        }
        // A key is loaded by its record, and a record can lag the document: a
        // rotation confirmed on its host whose records are not promoted yet
        // leaves the replaced key's record active under the listed id. So each
        // key loaded is compared, under the lock too, with the one the
        // document lists there. A record promoted meanwhile is loaded again.
        let loaded = next.secrets.clone();
        let other_key = std::sync::Mutex::new(None);
        let at = || async {
            let now =
                crate::self_keys::own_document_state(vta_did, stores.webvh_ks, stores.webs_ks)
                    .await;
            if now.version.as_deref() != Some(loaded_at.as_str()) {
                return Err(own_identity::DocumentMoved);
            }
            let listed = listed_own_keys_now(vta_did, stores).await;
            if let Some(secret) = loaded.iter().find(|s| !listed.lists(&s.id, s)) {
                *other_key.lock().unwrap_or_else(|p| p.into_inner()) = Some(secret.id.clone());
                return Err(own_identity::DocumentMoved);
            }
            Ok(Some(now.reply_pq))
        };
        let switched = own_identity::switch_own_keys_at(holders, next, at).await;
        let other_key = other_key.into_inner().unwrap_or_else(|p| p.into_inner());
        match switched {
            Err(own_identity::DocumentMoved) if other_key.is_some() => {
                let id = other_key.unwrap_or_default();
                refused = format!(
                    "the record of {id} names another key than the own document lists there"
                );
                tracing::warn!(
                    did = %vta_did, attempt, key_id = %id,
                    "a key record of this VTA does not name the key its own document lists; \
                     loading again"
                );
            }
            Err(own_identity::DocumentMoved) => {
                tracing::info!(
                    did = %vta_did, attempt,
                    "this VTA's own document changed while its keys were loaded; loading again"
                );
            }
            Ok(Ok(switched)) => {
                clear_owed(vta_did);
                if let Some(material) = &material {
                    own_identity::retire_withdrawn_unlisted(vta_did, material);
                }
                return Ok(Some(switched));
            }
            Ok(Err(e)) => {
                refused = e.to_string();
                break;
            }
        }
    }
    // Fail closed on a read made now: every key the document lists stays, and
    // everything else held is withdrawn — a listed id holding other material
    // included, and all of it when the document cannot be read — and the
    // session ends.
    own_identity::withdraw_unlisted_own_secrets(holders, &live, || {
        listed_own_keys_now(vta_did, stores)
    })
    .await;
    // A read that succeeded: what it proves unlisted is retired for good, and
    // what it lists under another id stays withdrawn for the retry.
    if let Some(material) = listed_material_now(vta_did, stores).await {
        own_identity::retire_withdrawn_unlisted(vta_did, &material);
    }
    mark_owed(vta_did);
    Err(SwitchFailed {
        why: refused,
        session_ended: true,
    })
}

/// How many times a switch loads its keys again when the own document moves
/// between their load and their store, before it fails closed.
const MAX_SWITCH_LOADS: u32 = 3;

#[cfg(test)]
type Between = std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send>>;

/// Run once by the next switch of the DID it is keyed by, between its load and
/// its store: a test makes the own document move there. Keyed, because tests
/// share one process under `cargo test`, and another test's switch must not
/// take it.
#[cfg(test)]
static BETWEEN_LOAD_AND_STORE: LazyLock<Mutex<HashMap<String, Between>>> =
    LazyLock::new(Default::default);

#[cfg(test)]
pub(crate) fn between_load_and_store() -> std::sync::MutexGuard<'static, HashMap<String, Between>> {
    BETWEEN_LOAD_AND_STORE
        .lock()
        .unwrap_or_else(|p| p.into_inner())
}

/// [`listed_material`] of a strict read made now: every public key the own
/// document lists — the authentication, assertion and key-agreement keys, the
/// ML-KEM-1024 keys and the post-quantum TSP keys. `None` when it cannot be
/// read, so nothing is proved unlisted.
async fn listed_material_now(vta_did: &str, stores: &OwnKeyStores<'_>) -> Option<BTreeSet<String>> {
    let (listed, ml_kem) =
        crate::self_keys::self_keys_strict(vta_did, stores.webvh_ks, stores.webs_ks)
            .await
            .ok()?;
    let pq_tsp = crate::self_keys::pq_tsp_keys(vta_did, stores.webvh_ks, stores.webs_ks).await;
    listed_material(&listed, &ml_kem, &pq_tsp, stores.keys_ks).await
}

/// Every public key multibase the strictly read document lists, from the
/// records its methods name; `None` when a record cannot be read, so nothing
/// is proved unlisted and nothing is retired on its strength.
async fn listed_material(
    listed: &crate::self_keys::SelfKeys,
    ml_kem: &[crate::self_keys::SelfKey],
    pq_tsp: &[crate::self_keys::SelfKey],
    keys_ks: &KeyspaceHandle,
) -> Option<BTreeSet<String>> {
    let mut material = BTreeSet::new();
    for key in [&listed.signing, &listed.authentication]
        .into_iter()
        .chain(listed.key_agreement.as_ref())
        .chain(ml_kem)
        .chain(pq_tsp)
    {
        let record: crate::keys::KeyRecord = keys_ks
            .get(crate::keys::store_key(&key.record_id))
            .await
            .ok()
            .flatten()?;
        material.insert(record.public_key);
    }
    Some(material)
}

/// The keys the own document lists, read strictly now, for a switch to compare
/// what it loaded, or what is held when it fails, with; nothing when it cannot
/// be read.
///
/// While an own did:webvh rotation is not confirmed on its host, the stored
/// document already lists the successor and the host still serves the
/// predecessor, under the same id. The record in force under that id, which
/// only the confirmed rotation replaces, is then listed beside it: it is the
/// key peers verify and the one that signs the publish completing the
/// rotation (`rotate::complete_own_rotation`), so taking it out would leave
/// the VTA with no usable key and the rotation with no way to finish.
async fn listed_own_keys_now(
    vta_did: &str,
    stores: &OwnKeyStores<'_>,
) -> crate::self_keys::ListedOwnKeys {
    let listed =
        crate::self_keys::listed_own_keys_strict(vta_did, stores.webvh_ks, stores.webs_ks).await;
    #[cfg(feature = "webvh")]
    let listed = match (listed, stores.webvh_ks) {
        (Ok(mut listed), Some(webvh_ks)) => {
            let store_did = crate::self_keys::key_record_did_for(vta_did, Some(webvh_ks)).await;
            if crate::operations::did_webvh::own_head_unconfirmed(webvh_ks, &store_did).await {
                for id in listed.ids() {
                    let Some(fragment) = vta_sdk::node_keys::fragment(&id) else {
                        continue;
                    };
                    let record: Option<crate::keys::KeyRecord> = stores
                        .keys_ks
                        .get(crate::keys::store_key(&format!("{store_did}#{fragment}")))
                        .await
                        .ok()
                        .flatten();
                    if let Some(record) =
                        record.filter(|r| r.status == vta_sdk::keys::KeyStatus::Active)
                    {
                        listed.also(&id, &record.public_key);
                    }
                }
            }
            Ok(listed)
        }
        (listed, _) => listed,
    };
    listed.unwrap_or_default()
}

/// Whether a secret is held under an id the own document lists with another
/// key. `false` for a `did:key`, for holders that are no running VTA's, and
/// where the document cannot be read.
async fn holds_an_unlisted_key(
    vta_did: &str,
    stores: &OwnKeyStores<'_>,
    holders: &dyn OwnSecretHolders,
) -> bool {
    let Some(live) = holders.live_keys() else {
        return false;
    };
    let listed = listed_own_keys_now(vta_did, stores).await;
    let ids: Vec<String> = live.snapshot().held.iter().cloned().collect();
    own_identity::holds_other_material(holders, &ids, &listed).await
}

/// A periodic check that the running VTA holds the keys its own document
/// lists (`did_webvh::own_raise`'s pass): it switches only when a switch is
/// owed or a successful strict read lists other authentication or
/// key-agreement ids than the live ones. A read that fails while nothing is
/// owed changes nothing — a transient error on a healthy VTA must not take
/// its keys out (#3342 review, S1) — and is only logged.
pub async fn switch_if_listed_ids_changed(
    vta_did: &str,
    stores: &OwnKeyStores<'_>,
    holders: &dyn OwnSecretHolders,
    channel: &str,
) -> Result<Option<SwitchedOwnKeys>, String> {
    if vta_did.starts_with("did:key:") {
        return Ok(None);
    }
    let Some(live) = holders.live_keys() else {
        return Ok(None);
    };
    if !switch_owed(vta_did) {
        let listed =
            crate::self_keys::self_keys_strict(vta_did, stores.webvh_ks, stores.webs_ks).await;
        let (listed, _) = match listed {
            Ok(listed) => listed,
            Err(e) => {
                tracing::warn!(
                    did = %vta_did,
                    error = %e,
                    "this VTA's own document could not be read for the periodic key check; \
                     the keys held are kept"
                );
                return Ok(None);
            }
        };
        let now = live.snapshot();
        if now.signing.as_deref() == Some(listed.authentication.vm_id.as_str())
            && now.key_agreement == listed.key_agreement.as_ref().map(|k| k.vm_id.clone())
        {
            // As for the keys: a read that fails here changes nothing, so a
            // transient error never withholds a healthy VTA's replies. Set
            // only over the ids read before the document was (`now`), so a
            // switch or posture change that overtook this read stands.
            let reply_pq =
                crate::self_keys::reply_pq_key(vta_did, stores.webvh_ks, stores.webs_ks).await;
            if reply_pq != own_identity::ReplyPqKey::Unreadable {
                live.set_reply_pq_if_current(&now, reply_pq);
            }
            hold_reply_pq_key(vta_did, stores, holders, &live, channel).await;
            return Ok(None);
        }
    }
    switch_to_own_document(vta_did, stores, holders, channel).await
}

/// Read again what the own document says about replies' post-quantum proof
/// (`self_keys::reply_pq_key`) and set it on the live ids, the method ids
/// unchanged, when a switch finds the ids already current. A read that fails
/// for a raised identity sets `Unreadable`, so successes are withheld rather
/// than signed classical-only. Compare-and-set against the ids read first, so
/// a switch or posture change that stores newer ids meanwhile stands.
pub(crate) async fn refresh_reply_pq(
    vta_did: &str,
    stores: &OwnKeyStores<'_>,
    live: &own_identity::LiveOwnKeys,
) {
    // The ids before the read: a switch or posture change that stores ids
    // while the document is read is newer than this read, and stands.
    let before = live.snapshot();
    let reply_pq = crate::self_keys::reply_pq_key(vta_did, stores.webvh_ks, stores.webs_ks).await;
    live.set_reply_pq_if_current(&before, reply_pq);
}

/// When the live ids name an ML-DSA key every reply must carry a proof by
/// (`OwnKeyIds::reply_pq`) whose secret some holder lacks — a change to the
/// own document a path other than the apply committed, such as a restart
/// between publish and install — load the post-quantum TSP keys the document
/// lists (`server::load_own_pq_tsp_secrets_strict`) and hold them where they
/// are missing (`own_identity::hold_missing_own_secrets`, which leaves out,
/// under `OWN_SECRETS_LOCK`, material retired or withdrawn). Not while a
/// rotation or raise of the own identity is pending, a switch is owed, or its
/// keys are refused: those settle the keys themselves. Until it is held,
/// successes are withheld, never classical-only.
pub(crate) async fn hold_reply_pq_key(
    vta_did: &str,
    stores: &OwnKeyStores<'_>,
    holders: &dyn OwnSecretHolders,
    live: &own_identity::LiveOwnKeys,
    channel: &str,
) {
    let own_identity::ReplyPqKey::MlDsa65(id) = live.snapshot().reply_pq.clone() else {
        return;
    };
    #[cfg(feature = "webvh")]
    if crate::operations::did_webvh::own_rotation_pending(vta_did) {
        return;
    }
    if own_identity::own_raise_in_flight(vta_did)
        || switch_owed(vta_did)
        || own_identity::own_keys_refused(vta_did)
    {
        return;
    }
    let mut every_holder_has_it = true;
    for resolver in holders.holders() {
        use affinidi_tdk::secrets_resolver::SecretsResolver as _;
        every_holder_has_it &= resolver.get_secret(&id).await.is_some();
    }
    if every_holder_has_it {
        return;
    }
    // All or nothing, on purpose: a listed key that cannot be loaded holds
    // nothing, and successes stay withheld until the next pass loads it.
    let secrets = match crate::server::load_own_pq_tsp_secrets_strict(
        vta_did,
        &crate::self_keys::pq_tsp_keys(vta_did, stores.webvh_ks, stores.webs_ks).await,
        stores.contexts_ks,
        stores.keys_ks,
        stores.engine,
        stores.audit,
        channel,
    )
    .await
    {
        Ok(secrets) => secrets,
        Err(e) => {
            tracing::error!(
                did = %vta_did, key_id = %id, error = %e, security_alert = true,
                "this VTA's own document names an ML-DSA authentication key its replies must \
                 carry a proof by, and it cannot be loaded: successes are withheld until it is"
            );
            return;
        }
    };
    let held = own_identity::hold_missing_own_secrets(holders, &secrets).await;
    if held > 0 {
        tracing::info!(
            did = %vta_did, key_id = %id, held,
            "the ML-DSA key this VTA's replies carry a proof by is held again"
        );
    }
}

/// [`switch_to_own_document`] after the caller took the keys a published
/// change replaced out of every holder (`own_identity::replace_own_secrets`)
/// asking no session end, as this switch follows (`session_end_owed`: they
/// included a key a session authenticates or decrypts with). The session is
/// then ended exactly once, whichever way the switch goes: by the switch, by
/// its failure, or here when there was nothing to switch. A failure is a
/// `security_alert`.
pub async fn switch_after_replace(
    vta_did: &str,
    stores: &OwnKeyStores<'_>,
    holders: &dyn OwnSecretHolders,
    channel: &str,
    session_end_owed: bool,
) -> Result<Option<SwitchedOwnKeys>, String> {
    let outcome = switch_to_own_document_ending(vta_did, stores, holders, channel, true).await;
    match &outcome {
        Ok(Some(switched)) if switched.session_ended => {}
        Ok(_) => {
            if session_end_owed {
                own_identity::end_own_sessions(holders).await;
            }
        }
        // Whatever the failure, a session a replaced key authenticated never
        // outlives it (VTI-KEY-125): ended here unless the failure path
        // already ended it, so it is still ended exactly once.
        Err(SwitchFailed {
            why: e,
            session_ended,
        }) => {
            if session_end_owed && !session_ended {
                own_identity::end_own_sessions(holders).await;
            }
            tracing::error!(
            security_alert = true,
            did = %vta_did,
            error = %e,
            "this VTA's own key ids changed and it could not switch to the new keys in \
             process; every key held that its document does not list was taken out of \
             its live secrets and is refused, its session was ended, and it is not ready until \
             a retry of the switch succeeds (or a restart loads the new keys)"
            );
        }
    }
    outcome.map_err(|f| f.why)
}

/// Pacing of [`retry_owed_switch`].
#[derive(Debug, Clone, Copy)]
pub struct SwitchRetry {
    /// How often an owed switch is looked for while there is none.
    pub idle: Duration,
    /// The first wait before a retry; doubled after each failure.
    pub first: Duration,
    /// The longest wait between retries.
    pub cap: Duration,
    /// Failed retries after which the switch is given up: it stays owed (not
    /// ready, its keys out) until a restart.
    pub max_retries: u32,
}

impl SwitchRetry {
    /// The daemon's: a retry within seconds, at most every five minutes,
    /// given up after twelve (about forty minutes).
    pub const DAEMON: Self = Self {
        idle: Duration::from_secs(5),
        first: Duration::from_secs(5),
        cap: Duration::from_secs(300),
        max_retries: 12,
    };
}

/// While a switch of the VTA's own DID (`vta_did()`) is owed and not given
/// up, run `attempt` (a [`switch_to_own_document`] from the document as it
/// reads then) with capped exponential backoff, at most
/// `policy.max_retries` failed times; the last raises one `security_alert`.
/// The one retry owner of an owed switch: a pending own rotation's retry
/// waits while one is owed. A retry never brings back a retired key
/// (`own_identity::switch_own_keys` refuses retired material). Returns when
/// `shutdown` is cancelled.
pub async fn retry_owed_switch<D, DF, F, Fut>(
    policy: SwitchRetry,
    shutdown: tokio_util::sync::CancellationToken,
    vta_did: D,
    mut attempt: F,
) where
    D: Fn() -> DF,
    DF: std::future::Future<Output = Option<String>>,
    F: FnMut(String) -> Fut,
    Fut: std::future::Future<Output = Result<Option<SwitchedOwnKeys>, String>>,
{
    let mut wait = policy.first;
    loop {
        let did = if any_switch_owed() {
            vta_did().await
        } else {
            None
        };
        let Some(did) = did.filter(|d| switch_retried(d)) else {
            wait = policy.first;
            tokio::select! {
                _ = shutdown.cancelled() => return,
                _ = tokio::time::sleep(policy.idle) => continue,
            }
        };
        tokio::select! {
            _ = shutdown.cancelled() => return,
            _ = tokio::time::sleep(wait) => {}
        }
        if !switch_retried(&did) {
            continue;
        }
        let outcome = attempt(did.clone()).await;
        if !switch_owed(&did) {
            tracing::warn!(
                security_alert = true,
                did = %did,
                "a retry switched this VTA to the keys its own document lists: it is ready again"
            );
            wait = policy.first;
            continue;
        }
        let error = match outcome {
            Err(e) => e,
            Ok(_) => "no running VTA's keys were reached".to_string(),
        };
        if note_failed_retry(&did, policy.max_retries) {
            tracing::error!(
                security_alert = true,
                did = %did,
                error = %error,
                retries = policy.max_retries,
                "this VTA could not switch to the keys its own document lists and has stopped \
                 retrying: it holds none of its own keys and is not ready; restart it once its \
                 document reads"
            );
        } else {
            tracing::warn!(
                did = %did,
                error = %error,
                "a retry of this VTA's switch to its own document's keys failed; retrying"
            );
        }
        wait = (wait * 2).min(policy.cap);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use affinidi_secrets_resolver::secrets::Secret;
    use affinidi_tdk::secrets_resolver::{SecretsResolver as _, ThreadedSecretsResolver};
    use serde_json::{Value, json};

    use crate::operations::own_identity::{
        self, EndSessions, LiveOwnKeys, OwnKeyIds, OwnKeySwitch, OwnSecretHolders,
    };
    use crate::server::AppState;

    /// The running VTA as a holder, counting how often its session is ended.
    struct Counting<'a>(&'a AppState, AtomicUsize);

    impl OwnSecretHolders for Counting<'_> {
        fn holders(&self) -> Vec<ThreadedSecretsResolver> {
            self.0.holders()
        }
        fn end_sessions(&self) -> EndSessions<'_> {
            self.1.fetch_add(1, Ordering::SeqCst);
            self.0.end_sessions()
        }
        fn live_keys(&self) -> Option<LiveOwnKeys> {
            self.0.live_keys()
        }
    }

    fn new_keys(did: &str) -> (OwnKeySwitch, Secret) {
        let signing_id = format!("{did}#op-{}", uuid::Uuid::new_v4().simple());
        let ka_id = format!("{did}#msg-{}", uuid::Uuid::new_v4().simple());
        let signing = Secret::generate_ed25519(Some(&signing_id), None);
        let mut ka = Secret::generate_x25519(Some(&ka_id), None).expect("x25519");
        ka.id = ka_id.clone();
        let ids = OwnKeyIds::new(Some(signing_id), Some(ka_id), []);
        (
            OwnKeySwitch {
                ids,
                secrets: vec![signing.clone(), ka],
            },
            signing,
        )
    }

    fn request(did: &str) -> Value {
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": "https://example.org/t/0.1#request",
            "issuer": did,
            "recipient": "did:example:peer",
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": {},
        })
    }

    /// The proof on `doc` names `secret` and verifies under its public key.
    fn verifies_under(doc: &Value, secret: &Secret) {
        let mut unsigned = doc.clone();
        let proof: affinidi_data_integrity::DataIntegrityProof =
            serde_json::from_value(unsigned.as_object_mut().unwrap().remove("proof").unwrap())
                .unwrap();
        assert_eq!(proof.verification_method, secret.id, "{doc}");
        proof
            .verify_with_public_key(
                &unsigned,
                secret.get_public_bytes(),
                affinidi_data_integrity::VerifyOptions::new(),
            )
            .expect("verifies under the new key");
    }

    /// VTI-KEY-125, VTI-KEY-147, VTI-KEY-150: after a switch to changed own
    /// key ids, every signer of the running VTA — Trust Task replies, the
    /// bridge's originated requests, the audit checkpoint, a new messaging
    /// session's keys — uses the new ids and nothing else; the old ids are in
    /// no holder, their material is refused at every door (a copy a request
    /// in flight took included) and never comes back through the messaging
    /// SDK's resolver; and the live session is ended exactly once.
    #[tokio::test]
    async fn a_switch_reaches_every_signer_and_refuses_the_old_keys_everywhere() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let did = state.config.read().await.vta_did.clone().unwrap();
        let shared = (**state.secrets_resolver.as_ref().unwrap()).clone();
        let before = state.own_keys.snapshot();
        let old_id = before.signing.clone().expect("boot loaded a signing key");
        // A request in flight across the switch: its secret read before it.
        let in_flight = shared.get_secret(&old_id).await.expect("held");

        let (next, new_signing) = new_keys(&did);
        let new_ka = next.ids.key_agreement.clone().unwrap();
        let holders = Counting(&state, AtomicUsize::new(0));
        let switched = own_identity::switch_own_keys(&holders, next)
            .await
            .expect("switched");
        assert!(switched.ids_changed);
        assert!(switched.retired.contains(&old_id), "{switched:?}");
        assert_eq!(
            holders.1.load(Ordering::SeqCst),
            1,
            "the session is ended once"
        );

        // The live ids, read by every signer, are the new ones.
        let now = state.own_keys.snapshot();
        assert_eq!(now.signing.as_deref(), Some(new_signing.id.as_str()));
        assert_eq!(now.key_agreement.as_deref(), Some(new_ka.as_str()));
        assert!(!now.held.contains(&old_id));

        // A Trust Task reply.
        let reply = crate::trust_tasks::sign_response(
            &state,
            crate::trust_tasks::TrustTaskOutcome {
                status: axum::http::StatusCode::OK,
                body: serde_json::to_vec(&json!({
                    "id": "urn:uuid:x",
                    "type": "https://example.org/t#response",
                    "payload": {},
                }))
                .unwrap(),
                restart: false,
            },
        )
        .await;
        verifies_under(&serde_json::from_slice(&reply.body).unwrap(), &new_signing);

        // A request the bridge originates (pushes, DID hosting, peers).
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        {
            let mut doc = request(&did);
            assert!(state.didcomm_bridge.sign_outbound_request(&mut doc).await);
            verifies_under(&doc, &new_signing);
        }

        // An audit checkpoint, signed and verified under the new id.
        vta_audit::record_best_effort(
            &state.audit_sink,
            "test.switch",
            "did:example:actor",
            None,
            "success",
            None,
            None,
        )
        .await;
        let deps = crate::operations::audit_checkpoint::CheckpointDeps::of(&state).await;
        assert!(crate::operations::audit_checkpoint::emit(&deps).await);
        let report = crate::operations::audit_checkpoint::report(&deps).await;
        assert_eq!(report.verified_checkpoints, 1, "{report:?}");

        // What a new messaging session copies (`connect_once`): the new keys.
        let session = own_identity::session_secrets(
            &shared,
            now.signing.as_deref(),
            now.key_agreement.as_deref(),
        )
        .await
        .expect("the new keys are held");
        let ids: Vec<&str> = session.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, [new_signing.id.as_str(), new_ka.as_str()]);

        // The old ids are in no holder, and their material signs nothing.
        for holder in state.holders() {
            for id in &before.held {
                assert!(holder.get_secret(id).await.is_none(), "{id} still held");
            }
        }
        assert!(own_identity::own_secret_retired(&in_flight));
        let mut doc = request(&did);
        assert!(
            !crate::trust_tasks::sign_as_authentication(
                &in_flight,
                &mut doc,
                vti_common::trust_task::envelope::EnvelopeRole::Request,
            )
            .await,
            "a request in flight never signs with a retired key"
        );
        assert!(doc.get("proof").is_none());

        // Never resurrected: put back under its id, the SDK's resolver and
        // `own_secret` still refuse it.
        shared.insert(in_flight.clone()).await;
        let sdk = own_identity::gated_sdk_resolver(shared.clone()).await;
        assert!(
            sdk.get_secret(&old_id).await.is_none(),
            "the SDK never sees it"
        );
        assert!(own_identity::own_secret(&shared, &old_id).await.is_err());
        assert!(sdk.get_secret(&new_signing.id).await.is_some());
    }

    /// A switch with nothing to switch to leaves the keys held: new keys
    /// missing a secret, or a holder that is no running VTA's.
    #[tokio::test]
    async fn an_incomplete_switch_changes_nothing() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let did = state.config.read().await.vta_did.clone().unwrap();
        let before = state.own_keys.snapshot();
        let (mut next, _) = new_keys(&did);
        next.secrets.pop();
        assert!(matches!(
            own_identity::switch_own_keys(&state, next).await,
            Err(own_identity::SwitchRefused::Incomplete(_))
        ));
        assert_eq!(state.own_keys.snapshot(), before);
        let (resolver, _t) = ThreadedSecretsResolver::new(None).await;
        let (next, _) = new_keys(&did);
        assert_eq!(
            own_identity::switch_own_keys(&vec![resolver], next).await,
            Err(own_identity::SwitchRefused::NoLiveKeys)
        );
    }

    /// Retired material is never switched back in, under any id: a retry
    /// after a failed switch cannot re-enable an old key (#3340 review, S1).
    #[tokio::test]
    async fn a_switch_never_reinstalls_retired_material() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let did = state.config.read().await.vta_did.clone().unwrap();
        let (mut next, signing) = new_keys(&did);
        own_identity::retire_own_material(&signing);
        let before = state.own_keys.snapshot();
        next.secrets[0].id = signing.id.clone();
        assert_eq!(
            own_identity::switch_own_keys(&state, next).await,
            Err(own_identity::SwitchRefused::Retired(signing.id.clone()))
        );
        assert_eq!(state.own_keys.snapshot(), before);
    }

    fn retry_policy(max_retries: u32) -> super::SwitchRetry {
        super::SwitchRetry {
            idle: std::time::Duration::from_millis(10),
            first: std::time::Duration::from_millis(20),
            cap: std::time::Duration::from_millis(80),
            max_retries,
        }
    }

    /// Wait until `done`, checking every 10 ms, at most `ticks` times.
    async fn until(ticks: u64, done: impl Fn() -> bool) {
        for _ in 0..ticks {
            if done() {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(done(), "not within {ticks} ticks");
    }

    /// #3340 review, L1: an owed switch is retried with capped exponential
    /// backoff until one succeeds; then the owed mark (the readiness signal)
    /// clears and nothing more is tried.
    #[tokio::test]
    async fn an_owed_switch_is_retried_with_backoff_until_it_succeeds() {
        let did = format!("did:webvh:retry-{}.example", uuid::Uuid::new_v4().simple());
        super::mark_owed(&did);
        let attempts = std::sync::Arc::new(AtomicUsize::new(0));
        let shutdown = tokio_util::sync::CancellationToken::new();
        let started = tokio::time::Instant::now();
        let task = tokio::spawn({
            let (did, attempts) = (did.clone(), attempts.clone());
            super::retry_owed_switch(
                retry_policy(12),
                shutdown.clone(),
                move || {
                    let did = did.clone();
                    async move { Some(did) }
                },
                move |d| {
                    let attempts = attempts.clone();
                    async move {
                        if attempts.fetch_add(1, Ordering::SeqCst) == 2 {
                            super::clear_owed(&d);
                            Ok(Some(Default::default()))
                        } else {
                            Err("the document cannot be read".into())
                        }
                    }
                },
            )
        });
        until(500, || !super::switch_owed(&did)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        // 20 ms, then 40 ms, then 80 ms.
        assert!(started.elapsed() >= std::time::Duration::from_millis(140));
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 3, "nothing more is tried");
        shutdown.cancel();
        task.await.unwrap();
    }

    /// #3340 review, L1: the retry is bounded. After the last failure the
    /// switch is given up but stays owed — not ready, its keys out — until a
    /// restart.
    #[tokio::test]
    async fn an_owed_switch_is_given_up_after_its_last_retry() {
        let did = format!("did:webvh:giveup-{}.example", uuid::Uuid::new_v4().simple());
        super::mark_owed(&did);
        let attempts = std::sync::Arc::new(AtomicUsize::new(0));
        let shutdown = tokio_util::sync::CancellationToken::new();
        let task = tokio::spawn({
            let (did, attempts) = (did.clone(), attempts.clone());
            super::retry_owed_switch(
                retry_policy(3),
                shutdown.clone(),
                move || {
                    let did = did.clone();
                    async move { Some(did) }
                },
                move |_| {
                    let attempts = attempts.clone();
                    async move {
                        attempts.fetch_add(1, Ordering::SeqCst);
                        Err("the document cannot be read".into())
                    }
                },
            )
        });
        until(1000, || !super::switch_retried(&did)).await;
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
        assert!(super::switch_owed(&did), "still owed: not ready");
        shutdown.cancel();
        task.await.unwrap();
        super::clear_owed(&did);
    }
}
