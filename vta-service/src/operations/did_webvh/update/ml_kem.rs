//! The ML-KEM-1024 key-agreement key of a level-1 did:webvh, and the hybrid
//! post-quantum DIDComm profile that sends senders to it
//! (`vta/webvh/dids/update/1.4`; `keys/_shared/0.4` CONVENTIONS §8).
//!
//! Unlike the X-Wing key ([`super::xwing`]), an ML-KEM-1024 key is **not**
//! derived from another key of the document: it is a key of its own, which
//! this VTA mints from its seed under the DID's context (`vta_keys`'
//! `ml-kem-1024-key-derivation`, the derivation `create` uses for a template's
//! `mlkem1024` slot) and keeps as it keeps the DID's other keys — a key record
//! under the method id, with its derivation path, so it is recoverable,
//! exported to whoever operates the DID (`vta/contexts/secrets`: a mediator
//! whose DID the VTA manages fetches it at its next refresh), rotated by
//! `rotate-keys` and carried unchanged into a later form of the identity.
//!
//! The DID does not change, and neither does any key it already lists: the key
//! joins in a new entry of the same log.
//!
//! # Order
//!
//! The update applies, after the X-Wing step: [`apply`] (`mlKem1024KeyAgreement`)
//! and then [`apply_pq_hybrid`] (`pqHybridDidcomm`, or `did_webvh::pq_accept`'s
//! rule on this VTA's own DID). A minted key's method is written with a
//! placeholder ([`PENDING_KEY`]) until the update allocates its path, at the end
//! of the block its update and pre-rotation keys take — so a plan peeks the
//! same path the execution allocates — and [`fill_minted`] writes the key.
//!
//! # The record, and when it is in force
//!
//! The minted key's record is written as an inert staging record
//! (`{method id}@rotating-{uuid}`, revoked) before the entry is committed, and
//! promoted to the active record under the method id only once the entry is
//! published — by the same recovery a rotation's keys go through, so a crash
//! in between leaves the path recorded rather than a published key nobody can
//! re-derive, and the boot recovery finishes it. Until it is promoted nothing
//! exports it and nothing loads it: this VTA's own DID loads it into its live
//! secrets when its completion promotes it (`rotate::complete_own_rotation`,
//! through `server::load_own_ml_kem_secrets`).
//!
//! A removed key's record is retired under the version it was last listed at
//! (`{method id}@{versionId}`, revoked), as a rotation retires a replaced key:
//! nothing exports, loads or opens with it afterwards.

use serde_json::Value;
use vta_sdk::did_templates::PQ_HYBRID_ACCEPT;
use vta_sdk::keys::{KeyOrigin, KeyRecord, KeyStatus, KeyType};

use super::errors::UpdateDidWebvhError;
use super::xwing::{
    Custody, absolute, entry_id, is_xwing, key_agreement_ids, methods, remove_methods, xwing_ids,
};
use crate::keys::record_write::{Expected, move_key_record};
use crate::keys::store_key;

/// The fragment prefix of a method this VTA mints: `#mlkem1024-0`, or the next
/// `#mlkem1024-N` the document and the keystore leave free.
const FRAGMENT: &str = "mlkem1024-";

/// The `publicKeyMultibase` of a minted method until [`fill_minted`] writes the
/// key. Never published: the update replaces it before it signs, and refuses
/// to sign a document still carrying it.
pub(super) const PENDING_KEY: &str = "z-mlkem1024-pending";

/// What [`apply`] and [`apply_pq_hybrid`] decided, for the steps after them.
#[derive(Debug, Default)]
pub(super) struct Applied {
    /// The method id of a key to mint: the document carries it with
    /// [`PENDING_KEY`] until [`fill_minted`].
    pub mint: Option<String>,
    /// The ML-KEM-1024 methods removed, whose records are retired once the
    /// entry is committed.
    pub removed: Vec<String>,
    /// `pqHybridDidcomm: true` on a DID that is not this VTA's own: whom the
    /// caller vouched for as receiving its DIDComm with the key (update 1.3,
    /// "Who receives"), recorded in the audit trail.
    pub vouched_receivers: Option<String>,
}

/// Whether `vm` is an ML-KEM-1024 method: a Multikey whose multicodec is
/// ML-KEM-1024. An X-Wing method's key carries no multicodec prefix, so its
/// first bytes could read as one; it is never one.
fn is_ml_kem_1024(vm: &Value) -> bool {
    !is_xwing(vm)
        && vm
            .get("publicKeyMultibase")
            .and_then(Value::as_str)
            .is_some_and(|mb| {
                mb == PENDING_KEY || KeyType::from_public_multibase(mb) == Some(KeyType::MlKem1024)
            })
}

/// The ML-KEM-1024 methods `doc` defines: `(absolute id, publicKeyMultibase)`.
fn ml_kem_methods(doc: &Value, did: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for vm in methods(doc).into_iter().filter(|vm| is_ml_kem_1024(vm)) {
        let (Some(id), Some(mb)) = (
            vm.get("id").and_then(Value::as_str),
            vm.get("publicKeyMultibase").and_then(Value::as_str),
        ) else {
            continue;
        };
        let id = absolute(did, id);
        if !out.iter().any(|(seen, _)| *seen == id) {
            out.push((id, mb.to_string()));
        }
    }
    out
}

/// Whether this VTA holds the decapsulation key `public_key` publishes under
/// `vm_id`: the method's active record, in this DID's context, holding that
/// key — or a staged one, a rotation's or a mint's whose entry is committed
/// and not yet confirmed published.
async fn holds(
    custody: &Custody<'_>,
    vm_id: &str,
    public_key: &str,
) -> Result<bool, UpdateDidWebvhError> {
    let persistence = |e: crate::error::AppError| {
        UpdateDidWebvhError::Persistence(format!("load key record: {e}"))
    };
    let record: Option<KeyRecord> = custody
        .keys_ks
        .get(store_key(vm_id))
        .await
        .map_err(persistence)?;
    if record.is_some_and(|r| {
        r.key_id == vm_id
            && r.key_type == KeyType::MlKem1024
            && r.status == KeyStatus::Active
            && r.context_id.as_deref() == Some(custody.context_id)
            && r.public_key == public_key
    }) {
        return Ok(true);
    }
    super::rotate::held_rotation_of(custody.keys_ks, vm_id, public_key)
        .await
        .map_err(persistence)
}

/// Refuse with `mlKemKeyNotHeld` unless this VTA holds every ML-KEM-1024
/// method of `doc` that `prior` — the latest entry's document — does not
/// already publish as it is (update 1.3 consumer item 4, for every version
/// this handler serves). A caller never chooses the key a sender encapsulates
/// to. A method the latest entry already publishes unchanged is not the
/// caller's choice, and is left to item 2.
pub(super) async fn check_caller_document(
    doc: &Value,
    prior: &Value,
    did: &str,
    custody: &Custody<'_>,
) -> Result<(), UpdateDidWebvhError> {
    let published = ml_kem_methods(prior, did);
    for (id, key) in ml_kem_methods(doc, did) {
        if published.iter().any(|(i, k)| *i == id && *k == key) {
            continue;
        }
        if key == PENDING_KEY || !holds(custody, &id, &key).await? {
            return Err(not_held(did, &id));
        }
    }
    Ok(())
}

fn not_held(did: &str, id: &str) -> UpdateDidWebvhError {
    UpdateDidWebvhError::MlKemKeyNotHeld(format!(
        "{did}'s document would list the ML-KEM-1024 key-agreement method `{id}`, whose \
         decapsulation key this VTA does not hold; a caller never chooses the key a sender \
         encapsulates to. Send mlKem1024KeyAgreement: true without the method and let the VTA \
         mint one"
    ))
}

/// Apply `mlKem1024KeyAgreement` to `doc`, the document of `did`
/// (update 1.3, "What the consumer does" items 2 and 3).
///
/// - `list == true`: an ML-KEM-1024 method the document lists must be one
///   this VTA holds (else `mlKemKeyNotHeld`) and is left as it is; with none,
///   a method is added under an unused `#mlkem1024-N`, `type` `Multikey`,
///   `controller` the DID, referenced under `keyAgreement` only, after every
///   X25519 method (and before any X-Wing method, which comes last) — its key
///   minted later ([`Applied::mint`], [`fill_minted`]).
/// - `list == false`: every ML-KEM-1024 method and every reference to one is
///   removed, and — in the same entry — the hybrid profile when the document
///   is left with no ML-KEM key-agreement method (`vta/dids/_shared/0.4`
///   CONVENTIONS §14 item 8).
pub(super) async fn apply(
    doc: &mut Value,
    did: &str,
    list: bool,
    custody: &Custody<'_>,
) -> Result<Applied, UpdateDidWebvhError> {
    let listed = ml_kem_methods(doc, did);
    if !list {
        let ids: Vec<String> = listed.into_iter().map(|(id, _)| id).collect();
        remove_methods(doc, did, &ids);
        if vta_sdk::did_templates::ml_kem_key_agreement_ids(doc).is_empty() {
            vta_sdk::did_templates::set_pq_hybrid_accept(doc, false);
        }
        return Ok(Applied {
            removed: ids,
            ..Applied::default()
        });
    }
    if !listed.is_empty() {
        for (id, key) in &listed {
            if !holds(custody, id, key).await? {
                return Err(not_held(did, id));
            }
        }
        return Ok(Applied::default());
    }
    let id = unused_id(doc, did, custody).await?;
    add_method(doc, did, &id);
    Ok(Applied {
        mint: Some(id),
        ..Applied::default()
    })
}

/// `#mlkem1024-0`, or the first `#mlkem1024-N` neither the document nor the
/// keystore uses: a stable id, which stays the method's for as long as the key
/// is listed (update 1.3, "The minted key" item 2).
async fn unused_id(
    doc: &Value,
    did: &str,
    custody: &Custody<'_>,
) -> Result<String, UpdateDidWebvhError> {
    let used: Vec<String> = methods(doc)
        .into_iter()
        .filter_map(|vm| vm.get("id")?.as_str().map(|id| absolute(did, id)))
        .collect();
    for n in 0..1024u32 {
        let id = format!("{did}#{FRAGMENT}{n}");
        if used.contains(&id) {
            continue;
        }
        let taken = custody
            .keys_ks
            .get_raw(store_key(&id))
            .await
            .map_err(|e| UpdateDidWebvhError::Persistence(format!("load key record: {e}")))?
            .is_some();
        if !taken {
            return Ok(id);
        }
    }
    Err(UpdateDidWebvhError::InvalidDocument(format!(
        "{did} has no free {FRAGMENT}N method id"
    )))
}

/// Add the method `id` with [`PENDING_KEY`], referenced under `keyAgreement`
/// after every other entry but X-Wing ones.
fn add_method(doc: &mut Value, did: &str, id: &str) {
    let xwing = xwing_ids(doc, did);
    let Some(obj) = doc.as_object_mut() else {
        return;
    };
    if let Value::Array(vms) = obj
        .entry("verificationMethod")
        .or_insert_with(|| Value::Array(Vec::new()))
    {
        vms.push(serde_json::json!({
            "id": id,
            "type": "Multikey",
            "controller": did,
            "publicKeyMultibase": PENDING_KEY,
        }));
    }
    if let Value::Array(ka) = obj
        .entry("keyAgreement")
        .or_insert_with(|| Value::Array(Vec::new()))
    {
        let at = ka
            .iter()
            .position(|e| entry_id(e, did).is_some_and(|i| xwing.contains(&i)))
            .unwrap_or(ka.len());
        ka.insert(at, Value::String(id.to_string()));
    }
}

/// Write `public_key` as the key of the minted method `id`.
pub(super) fn fill_minted(doc: &mut Value, did: &str, id: &str, public_key: &str) {
    let Some(obj) = doc.as_object_mut() else {
        return;
    };
    for (field, value) in obj.iter_mut() {
        if field != "verificationMethod" && !super::rotate::RELATIONSHIPS.contains(&field.as_str())
        {
            continue;
        }
        let Value::Array(entries) = value else {
            continue;
        };
        for vm in entries
            .iter_mut()
            .filter(|e| entry_id(e, did).as_deref() == Some(id))
        {
            if let Some(o) = vm.as_object_mut()
                && o.contains_key("publicKeyMultibase")
            {
                o.insert(
                    "publicKeyMultibase".into(),
                    Value::String(public_key.into()),
                );
            }
        }
    }
}

/// Whether `doc` still carries a method waiting for its key.
pub(super) fn has_pending(doc: &Value) -> bool {
    methods(doc)
        .into_iter()
        .any(|vm| vm.get("publicKeyMultibase").and_then(Value::as_str) == Some(PENDING_KEY))
}

/// The record of a key minted for `vm_id` at `path`, staged under
/// `staging_id`: inert (`revoked`) until the entry publishing it is, then
/// promoted to the method's active record.
pub(super) fn staged_record(
    staging_id: &str,
    vm_id: &str,
    path: &str,
    public_key: &str,
    context_id: &str,
    seed_id: u32,
) -> KeyRecord {
    let now = std::time::SystemTime::now();
    KeyRecord {
        owner: None,
        owner_handle: None,
        key_id: staging_id.to_string(),
        derivation_path: path.to_string(),
        key_type: KeyType::MlKem1024,
        status: KeyStatus::Revoked,
        public_key: public_key.to_string(),
        label: Some(vm_id.to_string()),
        context_id: Some(context_id.to_string()),
        seed_id: Some(seed_id),
        exportable: None,
        origin: KeyOrigin::Derived,
        purpose: Some(vta_sdk::keys::KeyPurpose::DidVerificationMethod),
        created_at: now,
        updated_at: now,
    }
}

/// Retire the active record of each removed method under `version_id`, the
/// version that last listed it (`{method id}@{versionId}`, revoked) — as a
/// rotation retires a replaced key. A method this VTA holds no record for
/// (one published before the VTA held its keys) has nothing to retire.
pub(super) async fn retire_removed(
    keys_ks: &crate::store::KeyspaceHandle,
    removed: &[String],
    version_id: &str,
    context_id: &str,
) -> Result<(), UpdateDidWebvhError> {
    let persistence = |e: crate::error::AppError| {
        UpdateDidWebvhError::Persistence(format!("retire a removed ML-KEM-1024 key: {e}"))
    };
    for vm_id in removed {
        let record: Option<KeyRecord> = keys_ks.get(store_key(vm_id)).await.map_err(persistence)?;
        let Some(record) = record else {
            continue;
        };
        if record.key_type != KeyType::MlKem1024 || record.context_id.as_deref() != Some(context_id)
        {
            continue;
        }
        move_key_record(
            keys_ks,
            vm_id,
            &format!("{vm_id}@{version_id}"),
            Expected::of(&record),
            |r| {
                r.status = KeyStatus::Revoked;
                r.updated_at = std::time::SystemTime::now();
            },
        )
        .await
        .map_err(persistence)?;
    }
    Ok(())
}

/// How [`apply_pq_hybrid`] treats the DID.
pub(super) enum Receiver<'a> {
    /// This VTA's own DID: `did_webvh::pq_accept`'s rule decides, with
    /// `enabled` its `[crypto] pq_hybrid_didcomm`.
    Own {
        vta_did: &'a str,
        log_did: &'a str,
        enabled: bool,
        resolver: Option<&'a affinidi_tdk::secrets_resolver::ThreadedSecretsResolver>,
    },
    /// Any other DID: the profile changes only when asked for.
    Other,
    /// The path cannot tell (it does not know the setting): the profile is
    /// left as it is, and `pqHybridDidcomm: true` is refused.
    Unknown,
}

/// Apply `pqHybridDidcomm` (update 1.3, "Advertising the hybrid post-quantum
/// DIDComm profile"), after [`apply`], to the same document; `mint` is the key
/// [`apply`] is minting, which counts as held.
///
/// - **This VTA's own DID** (config `vta_did`): `pq_accept`'s rule stays
///   authoritative — the profile is present exactly when `[crypto]
///   pq_hybrid_didcomm` is on, an ML-KEM-1024 key is listed and the VTA holds
///   every such key. `true` while the setting is off is refused naming it;
///   `true` the rule leaves off is refused `pqHybridKeyUnavailable`; `false`
///   removes the profile; absent, the rule decides — on an entry that changes
///   the document anyway (`document_changes`), never by itself.
/// - **Any other DID**: never added unless asked for. `true` needs an
///   ML-KEM key-agreement method this VTA holds and a `DIDCommMessaging`
///   service (else `pqHybridKeyUnavailable`), and adds the profile beside
///   `didcomm/v2` on every one (`did_templates::set_pq_hybrid_accept`); the caller vouches for whoever receives the
///   DID's DIDComm holding the key ([`Applied::vouched_receivers`]). `false`
///   removes it.
#[allow(clippy::too_many_arguments)]
pub(super) async fn apply_pq_hybrid(
    doc: &mut Value,
    did: &str,
    asked: Option<bool>,
    receiver: Receiver<'_>,
    document_changes: bool,
    mint: Option<&str>,
    custody: &Custody<'_>,
    applied: &mut Applied,
) -> Result<(), UpdateDidWebvhError> {
    if asked == Some(false) {
        vta_sdk::did_templates::set_pq_hybrid_accept(doc, false);
        return Ok(());
    }
    match receiver {
        Receiver::Unknown => {
            if asked == Some(true) {
                return Err(UpdateDidWebvhError::InvalidParameter(format!(
                    "pqHybridDidcomm: true is decided only where this VTA can tell its own DID \
                     from {did}; send it as vta/webvh/dids/update/1.4"
                )));
            }
            Ok(())
        }
        Receiver::Own {
            vta_did,
            log_did,
            enabled,
            resolver,
        } => {
            if asked == Some(true) && !enabled {
                return Err(UpdateDidWebvhError::InvalidParameter(format!(
                    "{did} is this VTA's own DID, whose hybrid post-quantum DIDComm profile it \
                     advertises only while `[crypto] pq_hybrid_didcomm` is on, and it is off. Turn \
                     it on in the VTA's configuration (once the mediators named in its \
                     DIDCommMessaging service recognise the hybrid key agreement — 0.64 or later) \
                     and send this again"
                )));
            }
            if asked.is_none() && !document_changes {
                return Ok(());
            }
            if asked == Some(true) {
                require_receivable(doc, did, mint, custody).await?;
            }
            let fragment = mint.and_then(vta_sdk::node_keys::fragment);
            let on = own_rule(doc, vta_did, log_did, enabled, resolver, fragment).await;
            vta_sdk::did_templates::set_pq_hybrid_accept(doc, on);
            if asked == Some(true) && !on {
                return Err(UpdateDidWebvhError::PqHybridKeyUnavailable(format!(
                    "{did} lists an ML-KEM-1024 key-agreement key whose secret this VTA has not \
                     loaded; restart the VTA to load it, then send this again"
                )));
            }
            Ok(())
        }
        Receiver::Other => {
            if asked != Some(true) {
                return Ok(());
            }
            require_receivable(doc, did, mint, custody).await?;
            vta_sdk::did_templates::set_pq_hybrid_accept(doc, true);
            applied.vouched_receivers = Some(receivers(doc).join(", "));
            Ok(())
        }
    }
}

/// `did_webvh::pq_accept`'s rule for this VTA's own DID: whether the profile
/// is advertised. `adding` is the fragment of a key this entry mints, held
/// once it applies.
async fn own_rule(
    doc: &Value,
    vta_did: &str,
    log_did: &str,
    enabled: bool,
    resolver: Option<&affinidi_tdk::secrets_resolver::ThreadedSecretsResolver>,
    adding: Option<&str>,
) -> bool {
    let keys = crate::self_keys::ml_kem_keys_of(vta_did, log_did, doc);
    crate::operations::did_webvh::pq_accept::own_profile_on(enabled, &keys, adding, resolver).await
}

/// Refuse `pqHybridKeyUnavailable` unless `doc` lists an ML-KEM key-agreement
/// method whose decapsulation key this VTA holds (or mints in this entry) and
/// a `DIDCommMessaging` service to advertise it on (update 1.3, profile item 2).
async fn require_receivable(
    doc: &Value,
    did: &str,
    mint: Option<&str>,
    custody: &Custody<'_>,
) -> Result<(), UpdateDidWebvhError> {
    let ka = key_agreement_ids(doc, did);
    let mut held = false;
    for (id, key) in ml_kem_methods(doc, did) {
        if !ka.contains(&id) {
            continue;
        }
        if mint == Some(id.as_str()) || holds(custody, &id, &key).await? {
            held = true;
            break;
        }
    }
    if !held {
        return Err(UpdateDidWebvhError::PqHybridKeyUnavailable(format!(
            "{did}'s document lists no ML-KEM-1024 key-agreement method whose decapsulation key \
             this VTA holds; send mlKem1024KeyAgreement: true with pqHybridDidcomm: true"
        )));
    }
    if didcomm_services(doc).is_empty() {
        return Err(UpdateDidWebvhError::PqHybridKeyUnavailable(format!(
            "{did}'s document has no DIDCommMessaging service to advertise the hybrid profile on"
        )));
    }
    Ok(())
}

/// Whom `doc`'s DIDComm services route to, where `doc` may advertise the hybrid
/// profile: it lists an ML-KEM-1024 key-agreement key, `held` (public keys)
/// has every one it lists, and it has a `DIDCommMessaging` service. For a
/// key-role identity, whose keys are not [`Custody`]'s.
pub(crate) fn hybrid_receivers(
    doc: &Value,
    did: &str,
    held: &[String],
) -> Result<String, UpdateDidWebvhError> {
    let ka = key_agreement_ids(doc, did);
    let mut listed = ml_kem_methods(doc, did);
    listed.retain(|(id, _)| ka.contains(id));
    let why = if listed.is_empty() {
        format!("{did}'s document lists no ML-KEM-1024 key-agreement key; add one first")
    } else if let Some((id, _)) = listed.iter().find(|(_, key)| !held.contains(key)) {
        format!("this VTA does not hold {id}, an ML-KEM-1024 key senders would use")
    } else if didcomm_services(doc).is_empty() {
        format!("{did}'s document has no DIDCommMessaging service to advertise the profile on")
    } else {
        return Ok(receivers(doc).join(", "));
    };
    Err(UpdateDidWebvhError::PqHybridKeyUnavailable(why))
}

fn is_didcomm_service(service: &Value) -> bool {
    match service.get("type") {
        Some(Value::String(t)) => t == "DIDCommMessaging",
        Some(Value::Array(types)) => types.iter().any(|t| t == "DIDCommMessaging"),
        _ => false,
    }
}

fn didcomm_services(doc: &Value) -> Vec<&Value> {
    match doc.get("service") {
        Some(Value::Array(services)) => services.iter().filter(|s| is_didcomm_service(s)).collect(),
        Some(s @ Value::Object(_)) if is_didcomm_service(s) => vec![s],
        _ => Vec::new(),
    }
}

/// The holders of an `accept` list in one DIDComm service: the service itself
/// and each endpoint object (each "treated as one service", update 1.3).
fn accept_holders(service: &Value) -> Vec<&Value> {
    let mut out = vec![service];
    match service.get("serviceEndpoint") {
        Some(Value::Array(endpoints)) => out.extend(endpoints.iter().filter(|e| e.is_object())),
        Some(e @ Value::Object(_)) => out.push(e),
        _ => {}
    }
    out
}

fn names(list: &[Value], profile: &str) -> bool {
    list.iter().any(|a| a.as_str() == Some(profile))
}

/// Whom the DIDComm services of `doc` route to: each endpoint's `uri` (a
/// mediator DID, or a URL), for the audit record of a vouched receiver.
fn receivers(doc: &Value) -> Vec<String> {
    let mut out = Vec::new();
    for service in didcomm_services(doc) {
        match service.get("serviceEndpoint") {
            Some(Value::String(uri)) => out.push(uri.clone()),
            Some(Value::Array(endpoints)) => {
                for e in endpoints {
                    match e {
                        Value::String(uri) => out.push(uri.clone()),
                        Value::Object(o) => {
                            if let Some(uri) = o.get("uri").and_then(Value::as_str) {
                                out.push(uri.to_string());
                            }
                        }
                        _ => {}
                    }
                }
            }
            Some(Value::Object(o)) => {
                if let Some(uri) = o.get("uri").and_then(Value::as_str) {
                    out.push(uri.to_string());
                }
            }
            _ => {}
        }
    }
    out.dedup();
    out
}

/// What a 1.3 response reports of the published `document` of `did`:
/// `(mlKem1024KeyAgreement, mlKem1024VerificationMethod, pqHybridDidcomm)`.
///
/// The key is reported listed when an ML-KEM-1024 method is referenced under
/// `keyAgreement` — every one this update listed or left is one this VTA
/// holds, which the update checked before it published. The profile is
/// reported when the document has a `DIDCommMessaging` service and every one
/// accepts the hybrid envelope.
pub(crate) fn report(document: &Value, did: &str) -> (bool, Option<String>, bool) {
    let ka = key_agreement_ids(document, did);
    let method = ml_kem_methods(document, did)
        .into_iter()
        .map(|(id, _)| id)
        .find(|id| ka.contains(id));
    let services = didcomm_services(document);
    let pq = !services.is_empty()
        && services.iter().all(|s| {
            accept_holders(s)
                .into_iter()
                .filter_map(|h| h.get("accept").and_then(Value::as_array))
                .any(|l| names(l, PQ_HYBRID_ACCEPT))
        });
    (method.is_some(), method, pq)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const DID: &str = "did:webvh:QmScid:example.com:med";

    fn ml_kem_multibase() -> String {
        let root = vti_common::slip10::ExtendedSigningKey::from_seed(&[7u8; 64]).unwrap();
        use vta_keys::derivation::Bip32Extension;
        root.derive_ml_kem_1024("m/26'/2'/1'/0'")
            .unwrap()
            .get_public_keymultibase()
            .unwrap()
    }

    fn doc() -> Value {
        json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": DID,
            "verificationMethod": [
                { "id": "#key-0", "type": "Multikey", "controller": DID,
                  "publicKeyMultibase": "z6MkSigning" },
                { "id": "#key-1", "type": "Multikey", "controller": DID,
                  "publicKeyMultibase": "z6LSka" },
                { "id": "#key-2", "type": "XWingKeyAgreementKey2026", "controller": DID,
                  "publicKeyMultibase": "zXWing" }
            ],
            "authentication": ["#key-0"],
            "keyAgreement": ["#key-1", "#key-2"],
            "service": [{
                "id": "#didcomm",
                "type": "DIDCommMessaging",
                "serviceEndpoint": [{ "uri": "did:webvh:QmMed:mediator.example.com",
                                      "accept": ["didcomm/v2"] }]
            }]
        })
    }

    /// A minted method comes after the X25519 key and before the X-Wing one,
    /// referenced under keyAgreement only, and is filled in place.
    #[test]
    fn a_minted_method_is_listed_after_x25519_and_before_xwing() {
        let mut d = doc();
        let id = format!("{DID}#mlkem1024-0");
        add_method(&mut d, DID, &id);
        assert_eq!(d["keyAgreement"], json!(["#key-1", id.clone(), "#key-2"]));
        assert!(d["authentication"].as_array().unwrap().len() == 1);
        assert!(has_pending(&d));
        let mb = ml_kem_multibase();
        fill_minted(&mut d, DID, &id, &mb);
        assert!(!has_pending(&d));
        assert_eq!(ml_kem_methods(&d, DID), vec![(id.clone(), mb)]);
        assert_eq!(
            vta_sdk::did_templates::ml_kem_key_agreement_ids(&d),
            vec![id]
        );
    }

    /// The hybrid profile goes right after didcomm/v2, once, on every accept
    /// list naming it; the report reads it back.
    #[test]
    fn the_profile_is_added_after_didcomm_v2_and_reported() {
        let mut d = doc();
        let id = format!("{DID}#mlkem1024-0");
        add_method(&mut d, DID, &id);
        fill_minted(&mut d, DID, &id, &ml_kem_multibase());
        assert_eq!(report(&d, DID), (true, Some(id.clone()), false));
        vta_sdk::did_templates::set_pq_hybrid_accept(&mut d, true);
        vta_sdk::did_templates::set_pq_hybrid_accept(&mut d, true);
        assert_eq!(
            d["service"][0]["serviceEndpoint"][0]["accept"],
            json!(["didcomm/v2", PQ_HYBRID_ACCEPT])
        );
        assert_eq!(report(&d, DID), (true, Some(id), true));
        assert_eq!(
            receivers(&d),
            vec!["did:webvh:QmMed:mediator.example.com".to_string()]
        );
    }

    /// Removing the key removes every reference and, the last ML-KEM key
    /// gone, the profile in the same document — leaving didcomm/v2 and the
    /// X-Wing key as they were.
    #[test]
    fn removal_drops_the_profile_once_no_ml_kem_key_is_left() {
        let mut d = doc();
        let id = format!("{DID}#mlkem1024-0");
        add_method(&mut d, DID, &id);
        fill_minted(&mut d, DID, &id, &ml_kem_multibase());
        vta_sdk::did_templates::set_pq_hybrid_accept(&mut d, true);
        let ids: Vec<String> = ml_kem_methods(&d, DID)
            .into_iter()
            .map(|(i, _)| i)
            .collect();
        remove_methods(&mut d, DID, &ids);
        if vta_sdk::did_templates::ml_kem_key_agreement_ids(&d).is_empty() {
            vta_sdk::did_templates::set_pq_hybrid_accept(&mut d, false);
        }
        assert_eq!(d["keyAgreement"], json!(["#key-1", "#key-2"]));
        assert_eq!(
            d["service"][0]["serviceEndpoint"][0]["accept"],
            json!(["didcomm/v2"])
        );
        assert_eq!(report(&d, DID), (false, None, false));
    }

    /// An X-Wing method is never read as an ML-KEM-1024 one, whatever its
    /// first bytes decode as.
    #[test]
    fn an_xwing_method_is_never_an_ml_kem_one() {
        let mut d = doc();
        d["verificationMethod"][2]["publicKeyMultibase"] = json!(ml_kem_multibase());
        assert!(ml_kem_methods(&d, DID).is_empty());
    }
}
