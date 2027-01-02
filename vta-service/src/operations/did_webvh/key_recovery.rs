//! The keys of a `did:webvh` DID whose records this VTA lost, found again from
//! the seed (`vta did-mgmt dids recover-keys`).
//!
//! A power failure can take back what the store had not yet put on the disk,
//! while the DID's host already has the entry that names the new keys. The path
//! counter goes back with the records, so nothing here says where the keys
//! were. They are derived, though: each lies under the base path of the DID's
//! context, or a branch of it that a restore drew, at an index near the counter
//! there. So the stored log (put back first with `restore-log`) says which keys
//! are wanted, and every index up to some way past each counter is tried.
//!
//! - **What is wanted** is only what the log's last entry names: the keys that
//!   authorize the next entry, and the keys of the document.
//! - **What is found** is the context's own key by its derivation, so a log of
//!   another's making gives the context no key it does not have.
//! - **A key out of force** (revoked, retired or deleted) is not brought back.
//! - **The counter** is moved past the highest index found before any record is
//!   written, so that no later key is made at the same path. Only the base in
//!   force needs it: no path is handed out below another one any more.

use std::collections::BTreeSet;

use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::Value;
use vta_key_roles::role_keys::{KeySlot, PendingKey, PendingMaterial};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::keys::{KeyPurpose, KeyRecord, KeyStatus, KeyType};
use vta_sdk::specs::vta::dids::create::v1_5::IdentityKeyRole;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use super::key_role_append::{IdentityHead, read_head};
use super::webvh_keys::{self, WebvhKeyHandle, WebvhKeyRole};
use crate::keys::engine::KeyEngine;
use crate::keys::paths::{PathPin, allocate_paths, counted_bases, path_at, peek_pin};
use crate::operations::dids::plans::PlanStore;
use crate::operations::dids::role_keys;
use crate::operations::key_custody;

/// The audit action of a recovery.
pub const KEYS_RECOVERED_ACTION: &str = "did.keys-recovered";

/// How far past the counter to look when the operator names nothing: a change
/// takes a handful of paths.
pub const LOOK_AHEAD: u32 = 200;
/// The most the operator may ask for.
pub const MAX_LOOK_AHEAD: u32 = 100_000;

/// The stores a recovery reads and writes.
#[derive(Clone, Copy)]
pub struct Stores<'a> {
    pub webvh_ks: &'a KeyspaceHandle,
    pub keys_ks: &'a KeyspaceHandle,
    pub contexts_ks: &'a KeyspaceHandle,
    pub plans_ks: &'a KeyspaceHandle,
}

/// What a wanted key is known by.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Named {
    Key(String),
    Hash(String),
}

/// What a wanted key is for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Use {
    /// It authorizes the DID's next entry.
    NextEntry,
    /// It is this verification method of the document.
    Method(String),
}

#[derive(Debug, Clone)]
struct Wanted {
    named: Named,
    key_type: KeyType,
    purpose: Use,
    /// Its role, where the DID has key roles.
    role: Option<IdentityKeyRole>,
}

/// A key found again.
#[derive(Debug, Clone)]
pub struct Found {
    pub purpose: Use,
    pub key_type: KeyType,
    pub public_key: String,
    pub derivation_path: String,
    /// The record of the same material under another name, if there is one: a
    /// key made at this path after the counter went back.
    pub shared_with: Option<String>,
    role: Option<IdentityKeyRole>,
    seed_id: u32,
    /// The base it lies below, and its index there.
    base: String,
    index: u32,
}

/// A key not brought back, and why.
#[derive(Debug, Clone)]
pub struct Left {
    pub purpose: Use,
    pub why: String,
}

/// What a recovery does. Made by [`look`], which writes nothing.
#[derive(Debug)]
pub struct Recovery {
    pub did: String,
    pub context_id: String,
    /// The entry the wanted keys are of.
    pub version_id: String,
    pub found: Vec<Found>,
    pub left: Vec<Left>,
    /// Role keys still in force that an earlier entry had and the last has not, or
    /// has as revoked.
    pub gone: Vec<String>,
    scid: String,
    pre_rotation: bool,
    level: KeyAssuranceLevel,
    base_path: String,
    /// Where new keys were derived when this was looked for.
    pin: PathPin,
}

/// The keys `did`'s stored log names that have no record here, and where the
/// seed has them, up to `look_ahead` paths past each counter of the context.
pub async fn look(
    stores: Stores<'_>,
    engine: &KeyEngine,
    did: &str,
    look_ahead: u32,
) -> Result<Recovery, AppError> {
    let keys_ks = stores.keys_ks;
    if look_ahead > MAX_LOOK_AHEAD {
        return Err(AppError::Validation(format!(
            "look at most {MAX_LOOK_AHEAD} paths ahead"
        )));
    }
    let head = head_of(stores.webvh_ks, did).await?;
    let did = head.record.did.clone();
    super::key_role_append::refuse_in_flight(
        &PlanStore::new(stores.plans_ks),
        &did,
        "cli:recover-keys",
        None,
    )
    .await
    .map_err(|why| {
        AppError::Conflict(format!(
            "{why}. Its keys are kept with it: start the VTA, which finishes it or says what to \
             do (`vta key-roles plans list` shows it)"
        ))
    })?;
    let context = crate::contexts::get_context(stores.contexts_ks, &head.record.context_id)
        .await?
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "the DID's context {} is missing",
                head.record.context_id
            ))
        })?;
    let pin = peek_pin(keys_ks, &context.base_path).await?;
    let bases = bases(keys_ks, &context.base_path, &pin).await?;
    let records = key_records(keys_ks).await?;
    let wanted = missing(keys_ks, &head, &records).await?;
    let mut recovery = Recovery {
        context_id: head.record.context_id.clone(),
        version_id: head.version_id.clone(),
        found: Vec::new(),
        left: Vec::new(),
        gone: gone(keys_ks, &head).await?,
        scid: head.record.scid.clone(),
        pre_rotation: !head.next_key_hashes.is_empty(),
        level: level(&head.document)?,
        base_path: context.base_path,
        pin,
        did,
    };
    for (w, found) in search(keys_ks, engine, &bases, wanted, look_ahead).await? {
        let Some(mut key) = found else {
            recovery.left.push(Left {
                purpose: w.purpose,
                why: format!(
                    "the seed has no such key among the context's paths, up to {look_ahead} past \
                     the last one used. Look further with --look-ahead, unless the key was never \
                     this VTA's, or was imported or generated without the seed"
                ),
            });
            continue;
        };
        let out_of_force =
            key_custody::retired_material_holder(keys_ks, &key.public_key, &key.key_type).await?;
        key.shared_with = records
            .iter()
            .find(|r| {
                r.public_key == key.public_key
                    || (r.seed_id == Some(key.seed_id)
                        && key_custody::same_derivation_path(
                            &r.derivation_path,
                            &key.derivation_path,
                        ))
            })
            .map(|r| r.key_id.clone());
        let why = match (&out_of_force, &key.shared_with, &key.purpose) {
            (Some(holder), _, _) => format!(
                "it is kept as {holder}, which is out of force (revoked, retired or deleted)"
            ),
            // A key of the document can be replaced by a later change; the one
            // that authorizes the change has no substitute.
            (None, Some(holder), Use::Method(_)) => format!(
                "the same secret is kept as {holder}, and a key has one use. Replace this one \
                 with a new key"
            ),
            _ => {
                recovery.found.push(key);
                continue;
            }
        };
        recovery.left.push(Left {
            purpose: key.purpose,
            why,
        });
    }
    Ok(recovery)
}

/// How many keys `did`'s stored log names that have no record here.
pub async fn count_missing(stores: Stores<'_>, did: &str) -> Result<usize, AppError> {
    let head = head_of(stores.webvh_ks, did).await?;
    let records = key_records(stores.keys_ks).await?;
    Ok(missing(stores.keys_ks, &head, &records).await?.len())
}

/// Every base the context's keys may lie below, each with its counter: the one
/// in force first, then those before it.
async fn bases(
    keys_ks: &KeyspaceHandle,
    base_path: &str,
    pin: &PathPin,
) -> Result<Vec<PathPin>, AppError> {
    // The one in force has no counter before its first path, so it may not be
    // among those counted.
    let mut bases = vec![pin.clone()];
    for counted in counted_bases(keys_ks, base_path).await? {
        if counted.path != pin.base {
            bases.push(PathPin {
                base: counted.path,
                counter: counted.next,
            });
        }
    }
    Ok(bases)
}

/// Write the records of what `recovery` found. Refused, with nothing written, if
/// new keys are derived elsewhere than when it was looked for.
pub async fn recover(keys_ks: &KeyspaceHandle, recovery: &Recovery) -> Result<(), AppError> {
    let r = recovery;
    if peek_pin(keys_ks, &r.base_path).await? != r.pin {
        return Err(AppError::Conflict(
            "since the search, keys were made in this context or a restore changed where they are \
             made. Nothing was changed; run the command again"
                .into(),
        ));
    }
    let highest = r.found.iter().filter(|k| k.base == r.pin.base);
    if let Some(highest) = highest.map(|k| k.index).max()
        && highest >= r.pin.counter
    {
        // Persisted by the allocation itself, which holds to the pin too.
        let count = highest - r.pin.counter + 1;
        allocate_paths(keys_ks, &r.base_path, count, Some(&r.pin)).await?;
    }
    let records = key_records(keys_ks).await?;
    for key in &r.found {
        match (&key.role, &key.purpose) {
            (Some(role), _) => {
                let pending = PendingKey {
                    role: role.to_string(),
                    slot: if *role == IdentityKeyRole::Update {
                        KeySlot::Successor
                    } else {
                        KeySlot::Current
                    },
                    key_type: vta_key_roles::key_type_of_multikey(&key.public_key)
                        .ok_or_else(|| unusable(&key.public_key))?,
                    public_key_multibase: key.public_key.clone(),
                    material: PendingMaterial::Derived {
                        context_id: r.context_id.clone(),
                        derivation_path: key.derivation_path.clone(),
                        seed_id: key.seed_id,
                    },
                    label: None,
                    switch: None,
                };
                role_keys::record_recovered(keys_ks, &pending, &r.did, r.level).await?;
            }
            (None, Use::NextEntry) => {
                let handle = WebvhKeyHandle {
                    scid: r.scid.clone(),
                    version_id: r.version_id.clone(),
                    hash: hash_of(&key.public_key)?,
                    public_key: key.public_key.clone(),
                    derivation_path: key.derivation_path.clone(),
                    seed_id: Some(key.seed_id),
                    role: if r.pre_rotation {
                        WebvhKeyRole::PreRotation
                    } else {
                        WebvhKeyRole::UpdateKey
                    },
                    label: "found again from the seed".into(),
                    created_at: crate::clock::now(),
                };
                webvh_keys::install(keys_ks, &handle).await?;
            }
            (None, Use::Method(id)) => {
                let replaced = records.iter().find(|k| k.key_id == *id);
                let now = crate::clock::now();
                let record = KeyRecord {
                    owner: None,
                    owner_handle: None,
                    key_id: id.clone(),
                    derivation_path: key.derivation_path.clone(),
                    key_type: key.key_type.clone(),
                    status: KeyStatus::Active,
                    public_key: key.public_key.clone(),
                    label: Some(
                        replaced
                            .and_then(|k| k.label.clone())
                            .unwrap_or_else(|| id.clone()),
                    ),
                    context_id: Some(r.context_id.clone()),
                    seed_id: Some(key.seed_id),
                    // As at a rotation: a restriction outlives the key.
                    exportable: replaced.and_then(|k| k.exportable),
                    origin: vta_sdk::keys::KeyOrigin::Derived,
                    purpose: Some(KeyPurpose::DidVerificationMethod),
                    created_at: now,
                    updated_at: now,
                };
                crate::keys::record_write::replace_rotated_key(
                    keys_ks,
                    replaced.map(crate::keys::record_write::Expected::of),
                    Some(&format!("{id}@before-{}", r.version_id)),
                    &record,
                    None,
                )
                .await?;
            }
        }
    }
    for id in &r.gone {
        let Some(mut record) = keys_ks.get::<KeyRecord>(crate::keys::store_key(id)).await? else {
            continue;
        };
        let as_read = key_custody::record_as_read(keys_ks, &record).await?;
        record.status = KeyStatus::Revoked;
        record.updated_at = crate::clock::now();
        key_custody::rewrite_record_as_read(keys_ks, as_read, &record).await?;
    }
    Ok(())
}

async fn head_of(webvh_ks: &KeyspaceHandle, did: &str) -> Result<IdentityHead, AppError> {
    let log_did = crate::webvh_store::log_did_for(webvh_ks, did)
        .await?
        .unwrap_or_else(|| did.to_string());
    let head = read_head(webvh_ks, &log_did)
        .await?
        .ok_or_else(|| AppError::NotFound(format!("this VTA has no record of {did}")))?;
    super::log_check::verify(&head.record.did, &head.log).map_err(|why| {
        AppError::Validation(format!(
            "the stored log of {did} does not verify ({why}). Put the one its host publishes \
             back first, with `vta did-mgmt dids restore-log`"
        ))
    })?;
    Ok(head)
}

fn level(document: &Value) -> Result<KeyAssuranceLevel, AppError> {
    vta_sdk::key_assurance::read_declaration(document)
        .map(|d| d.level)
        .map_err(|e| AppError::Validation(format!("the DID's key assurance cannot be read: {e}")))
}

async fn key_records(keys_ks: &KeyspaceHandle) -> Result<Vec<KeyRecord>, AppError> {
    Ok(keys_ks
        .prefix_iter_raw(crate::keys::store_key(""))
        .await?
        .iter()
        .filter_map(|(_, raw)| serde_json::from_slice(raw).ok())
        .collect())
}

fn hash_of(public_key: &str) -> Result<String, AppError> {
    Secret::base58_hash_string(public_key)
        .map_err(|e| AppError::Internal(format!("hash a public key: {e}")))
}

fn unusable(public_key: &str) -> AppError {
    AppError::Internal(format!("{public_key} is no key this version can record"))
}

/// The keys `head` names that have no record here.
async fn missing(
    keys_ks: &KeyspaceHandle,
    head: &IdentityHead,
    records: &[KeyRecord],
) -> Result<Vec<Wanted>, AppError> {
    let did = &head.record.did;
    let with_roles = level(&head.document)? != KeyAssuranceLevel::SingleKey;
    let mut wanted = Vec::new();
    // The next entry. At level 1 its key has a handle, or an old record.
    let committed = match head.next_key_hashes.is_empty() {
        true => head
            .active_update_keys
            .iter()
            .map(|k| Ok((Named::Key(k.clone()), hash_of(k)?)))
            .collect::<Result<Vec<_>, AppError>>()?,
        false => head
            .next_key_hashes
            .iter()
            .map(|h| (Named::Hash(h.clone()), h.clone()))
            .collect(),
    };
    if with_roles {
        if super::key_role_append::committed_update_key(keys_ks, head)
            .await
            .is_err()
        {
            wanted.extend(committed.into_iter().map(|(named, _)| (named, true)));
        }
    } else {
        for (named, hash) in committed {
            let recorded = records.iter().any(|r| {
                r.status == KeyStatus::Active && hash_of(&r.public_key).is_ok_and(|h| h == hash)
            });
            if !recorded
                && webvh_keys::find_handle_by_hash(keys_ks, &head.record.scid, &hash)
                    .await?
                    .is_none()
            {
                wanted.push((named, false));
            }
        }
    }
    let mut out: Vec<Wanted> = wanted
        .into_iter()
        .map(|(named, role)| Wanted {
            named,
            key_type: KeyType::Ed25519,
            purpose: Use::NextEntry,
            role: role.then_some(IdentityKeyRole::Update),
        })
        .collect();
    for method in methods(&head.document) {
        let id = absolute(did, method);
        let (Some(id), Some(public)) = (id, method["publicKeyMultibase"].as_str()) else {
            continue;
        };
        // One revoked in the document is in no use.
        let Some(key_type) = KeyType::from_public_multibase(public) else {
            continue;
        };
        if !method["revoked"].is_null()
            || records
                .iter()
                .any(|r| r.key_id == id && r.public_key == public)
        {
            continue;
        }
        let role = match with_roles {
            false => None,
            true => match role_in(&head.document, &id) {
                Some(role) => Some(role),
                // Not a key of this VTA's making: every key it makes there has
                // a role.
                None => continue,
            },
        };
        out.push(Wanted {
            named: Named::Key(public.to_string()),
            key_type,
            purpose: Use::Method(id),
            role,
        });
    }
    Ok(out)
}

fn methods(document: &Value) -> impl Iterator<Item = &Value> {
    document["verificationMethod"]
        .as_array()
        .into_iter()
        .flatten()
}

/// The absolute id of `method`, where it is one of `did`'s own.
fn absolute(did: &str, method: &Value) -> Option<String> {
    let id = method["id"].as_str()?;
    match id.strip_prefix('#') {
        Some(_) => Some(format!("{did}{id}")),
        None => id.starts_with(&format!("{did}#")).then(|| id.to_string()),
    }
}

fn role_in(document: &Value, id: &str) -> Option<IdentityKeyRole> {
    vta_key_roles::retire::published_key(document, id)
        .ok()
        .flatten()
        .map(|key| key.role)
}

/// The role keys of `head`'s DID still in force that an earlier entry published
/// and its document has no more, or keeps as revoked: the lost records said that
/// they were retired or revoked.
async fn gone(keys_ks: &KeyspaceHandle, head: &IdentityHead) -> Result<Vec<String>, AppError> {
    let did = &head.record.did;
    let now: BTreeSet<String> = methods(&head.document)
        .filter(|m| m["revoked"].is_null())
        .filter_map(|m| absolute(did, m))
        .collect();
    let mut once = BTreeSet::new();
    for entry in head.log.lines().filter(|l| !l.trim().is_empty()) {
        let entry: Value = serde_json::from_str(entry)
            .map_err(|e| AppError::Internal(format!("read an entry of {did}: {e}")))?;
        once.extend(methods(&entry["state"]).filter_map(|m| absolute(did, m)));
    }
    Ok(role_keys::bindings_for(keys_ks, did)
        .await?
        .into_iter()
        .filter_map(|(_, record)| record)
        .filter(|r| r.status == KeyStatus::Active)
        .map(|r| r.key_id)
        .filter(|id| once.contains(id) && !now.contains(id))
        .collect())
}

/// Each of `wanted` with the path the seed has it at: below each of `bases`,
/// first past the counter, where a lost allocation lies, then below it; the seed
/// in use first, then its earlier generations.
async fn search(
    keys_ks: &KeyspaceHandle,
    engine: &KeyEngine,
    bases: &[PathPin],
    wanted: Vec<Wanted>,
    look_ahead: u32,
) -> Result<Vec<(Wanted, Option<Found>)>, AppError> {
    let mut out: Vec<(Wanted, Option<Found>)> = wanted.into_iter().map(|w| (w, None)).collect();
    let active = engine.active_seed_id(keys_ks).await?;
    let earlier = crate::keys::seeds::list_seed_records(keys_ks)
        .await
        .map_err(|e| AppError::Internal(format!("list the seed generations: {e}")))?;
    let seeds = std::iter::once(active).chain(
        earlier
            .into_iter()
            .rev()
            .map(|s| s.id)
            .filter(|id| *id != active),
    );
    let paths = || {
        bases.iter().flat_map(|b| {
            let ahead = b.counter..b.counter.saturating_add(look_ahead);
            ahead.chain(0..b.counter).map(move |index| (b, index))
        })
    };
    for seed_id in seeds {
        for (at, index) in paths() {
            let types: Vec<KeyType> = out
                .iter()
                .filter(|(_, found)| found.is_none())
                .map(|(w, _)| w.key_type.clone())
                .fold(Vec::new(), |mut types, t| {
                    if !types.contains(&t) {
                        types.push(t);
                    }
                    types
                });
            if types.is_empty() {
                return Ok(out);
            }
            let path = path_at(&at.base, index);
            for key_type in types {
                let public_key = match engine
                    .public_key_at(keys_ks, seed_id, &path, &key_type)
                    .await
                {
                    Ok(key) => key,
                    // An earlier generation that no longer opens holds nothing
                    // that can be used.
                    Err(e) if seed_id != active => {
                        tracing::warn!(seed_id, error = %e, "a seed generation was not searched");
                        break;
                    }
                    Err(e) => return Err(e),
                };
                let hash = hash_of(&public_key)?;
                for (w, found) in &mut out {
                    let is_it = match &w.named {
                        Named::Key(key) => *key == public_key,
                        Named::Hash(h) => *h == hash,
                    };
                    if found.is_none() && w.key_type == key_type && is_it {
                        *found = Some(Found {
                            purpose: w.purpose.clone(),
                            key_type: key_type.clone(),
                            public_key: public_key.clone(),
                            derivation_path: path.clone(),
                            shared_with: None,
                            role: w.role,
                            seed_id,
                            base: at.base.clone(),
                            index,
                        });
                    }
                }
            }
        }
    }
    Ok(out)
}
