//! A **persona**: a DID this agent holds for a person in one of their trust contexts, and
//! the key it signs with as that DID.
//!
//! # Why one resolver
//!
//! In a data room a member is a DID: the subject of the invitation the room issued, the
//! identity on their MLS leaf, the subject of their membership and authority credentials,
//! and the signer of anything they narrow those credentials into. All four must be the
//! same DID, and it must be one the member's own agent holds the key for — otherwise the
//! agent cannot act for them, and somebody else's key is standing in for theirs.
//!
//! That DID is **never the interface client's** (a `pnm` session's `did:key`, a wallet
//! extension's, an agent's). A client key lives in the client: this agent cannot sign as it,
//! it changes whenever the client is reinstalled or rotated, and a person using two clients
//! would be two members. So every room path that asks "who is the member?" asks this
//! module, and the answer is a persona the caller may act as — or nothing.
//!
//! # The rule
//!
//! [`persona_signing_key`] answers for `did` and the caller's `auth`:
//!
//! - **A `did:webvh` this agent minted** (`webvh` builds only): the caller must be able to
//!   act in the DID's context. The method is read from the DID's **own log** — no
//!   resolution: this agent published it, and an answer that depends on the network is one
//!   a host can shape — as the first `assertionMethod` entry, under the DID itself, whose
//!   public key is an active Ed25519 key record **of that same context**.
//! - **A `did:key`**: an active Ed25519 key record with that public key, in a context the
//!   caller may act in (or, for a record with no context, a caller who is super-admin).
//! - **A `did:peer`**: its document is derived from the identifier with no I/O, exactly as a
//!   verifier derives it. The method is the first entry of the wanted relationship, under
//!   the DID itself, whose public key is an active Ed25519 key record in a context the caller
//!   may act in — the `did:key` rule, applied per method. This is the shape of a pairwise
//!   **relationship DID** (`did:peer:2`, its signing key `V`, its key-agreement key `E`),
//!   whose keys a client may keep at its VTA.
//!
//! Anything else is `None`, and `None` deliberately does not say why: an unknown DID and one
//! held in a context the caller cannot reach answer alike, so a refusal never tells a caller
//! which DIDs this agent holds for other people. Callers turn `None` into one refusal and
//! must keep it one.
//!
//! # What it is not
//!
//! **This agent's own DID is not a persona.** It is shared infrastructure: every principal's
//! rooms would carry the same identifier, linking them to one another, and acting as it is
//! not bounded by any context a caller acts in. The one task that may still sign as the
//! agent — `rooms/owner/register` naming it as `ownerDid`, which predates personas — handles
//! that case itself ([`crate::operations::room_host::owner_signing_key`]), outside this rule.
//!
//! **It confers nothing.** It decides *which* key; whoever then signs goes through the gated
//! oracle ([`crate::operations::keys::sign_payload`]), which re-checks the key's context, the
//! caller's key scope and the context's signing policy. No key material is derived here.

use serde_json::Value;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::auth::AuthClaims;

/// The key, and the verification method it is published as, that this agent signs with
/// **as** a persona.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PersonaKey {
    /// The key record the gated oracle signs with.
    pub key_id: String,
    /// The method the persona's DID document lists the key under, which a proof names.
    pub verification_method: String,
}

/// The stores [`persona_signing_key`] reads.
#[derive(Clone, Copy)]
pub struct PersonaStores<'a> {
    pub keys_ks: &'a KeyspaceHandle,
    /// The `did:webvh` logs this agent publishes. A build without `webvh` publishes none,
    /// so a `did:webvh` is never a persona there.
    #[cfg(feature = "webvh")]
    pub webvh_ks: &'a KeyspaceHandle,
    /// The `did:webs` records this agent holds, with the key event stream each published.
    #[cfg(feature = "webs")]
    pub webs_ks: &'a KeyspaceHandle,
}

impl<'a> PersonaStores<'a> {
    /// The stores, from the running service.
    pub fn from_state(state: &'a crate::server::AppState) -> Self {
        Self {
            keys_ks: &state.keys_ks,
            #[cfg(feature = "webvh")]
            webvh_ks: &state.webvh_ks,
            #[cfg(feature = "webs")]
            webs_ks: &state.webs_ks,
        }
    }

    /// The same stores again, for a holder that keeps one and hands it on.
    pub fn reborrow(&self) -> Self {
        Self {
            keys_ks: self.keys_ks,
            #[cfg(feature = "webvh")]
            webvh_ks: self.webvh_ks,
            #[cfg(feature = "webs")]
            webs_ks: self.webs_ks,
        }
    }
}

/// The verification relationship a persona's key is wanted for.
///
/// A credential the persona issues, or a record body it authors, is an attestation
/// (`assertionMethod`); a room request it sends as itself — `rooms/keys/act`, and the
/// documents `read` / `browse` / `backfill` send — proves control of the identifier
/// (`authentication`). A verifier checks the key against the relationship the proof
/// declares (VTI-KEY-022), so the method a proof names must be listed under that one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Relationship {
    /// `assertionMethod`.
    AssertionMethod,
    /// `authentication`.
    Authentication,
}

impl Relationship {
    /// The DID-document property, which is also the `proofPurpose` value.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AssertionMethod => "assertionMethod",
            Self::Authentication => "authentication",
        }
    }
}

/// The key this agent signs with as persona `did`, if `did` is a persona `auth` may act as.
///
/// `None` for a DID this agent does not hold **and** for one it holds in a context the
/// caller cannot act in — indistinguishably, see the module docs.
pub async fn persona_signing_key(
    stores: PersonaStores<'_>,
    auth: &AuthClaims,
    did: &str,
) -> Result<Option<PersonaKey>, AppError> {
    persona_key_for(stores, auth, did, Relationship::AssertionMethod).await
}

/// [`persona_signing_key`], for the key the persona's document lists under `relationship`.
///
/// Whether `did` is a persona the caller may act as does not depend on the relationship:
/// the context rules are the same, and only which method a proof names differs.
pub async fn persona_key_for(
    stores: PersonaStores<'_>,
    auth: &AuthClaims,
    did: &str,
    relationship: Relationship,
) -> Result<Option<PersonaKey>, AppError> {
    // A DID URL is not a DID. Accepting `did#fragment` here would let a caller name a
    // persona by a string no credential or leaf carries.
    if did.contains('#') {
        return Ok(None);
    }

    if let Some(id) = did.strip_prefix("did:key:") {
        let record = held_ed25519(stores.keys_ks, id, &|ctx| match ctx {
            Some(ctx) => auth.has_context_access(ctx),
            None => auth.is_super_admin(),
        })
        .await?;
        return Ok(record.map(|record| PersonaKey {
            key_id: record.key_id,
            verification_method: format!("did:key:{id}#{id}"),
        }));
    }

    if did.starts_with("did:peer:") {
        return peer_persona_key(stores.keys_ks, auth, did, relationship).await;
    }

    #[cfg(feature = "webvh")]
    if did.starts_with("did:webvh:") {
        return webvh_persona_key(stores.keys_ks, stores.webvh_ks, auth, did, relationship).await;
    }

    #[cfg(feature = "webs")]
    if did.starts_with("did:webs:") {
        return webs_persona_key(stores, auth, did, relationship).await;
    }

    // A did:scid persona's keys are its log's, named under the did:scid as the
    // caller named it: bare, or with its `src`, so issuer and method agree in
    // form (VTI-KEY-161, VTI-KEY-163).
    #[cfg(feature = "webvh")]
    if vta_sdk::did_scid::is_scid(did) {
        let Some(log_did) = crate::webvh_store::log_did_for(stores.webvh_ks, did).await? else {
            return Ok(None);
        };
        let key = webvh_persona_key(
            stores.keys_ks,
            stores.webvh_ks,
            auth,
            &log_did,
            relationship,
        )
        .await?;
        return Ok(key.and_then(|mut key| {
            let (_, fragment) = key.verification_method.split_once('#')?;
            vta_sdk::did_scid::presented_reference(did, &key.verification_method)?;
            key.verification_method = format!("{did}#{fragment}");
            Some(key)
        }));
    }

    Ok(None)
}

/// The current DID document of `did` as this agent knows it **without the network**: a
/// `did:peer`'s, derived from the identifier, or a `did:webvh` this agent minted, read from
/// its own log. `None` for anything else. A custodian that holds a DID's key reads that
/// DID's document from here before it resolves anything (`keys/sign-document`).
pub async fn own_document(stores: PersonaStores<'_>, did: &str) -> Result<Option<Value>, AppError> {
    if did.starts_with("did:peer:") {
        use affinidi_did_resolver_traits::{PeerResolver, Resolver};
        let Ok(parsed) = affinidi_did_common::DID::try_from(did) else {
            return Ok(None);
        };
        let Some(Ok(document)) = PeerResolver.resolve(&parsed) else {
            return Ok(None);
        };
        return serde_json::to_value(&document)
            .map(Some)
            .map_err(|e| AppError::Internal(format!("encode the document of {did}: {e}")));
    }
    #[cfg(feature = "webvh")]
    if did.starts_with("did:webvh:") {
        let Some(log) = crate::webvh_store::get_did_log(stores.webvh_ks, did).await? else {
            return Ok(None);
        };
        return crate::operations::protocol::document::current_document_from_log(&log)
            .map(Some)
            .map_err(|e| AppError::Internal(format!("read the current document of {did}: {e}")));
    }
    // A did:scid this agent holds the log of: the identity's own document
    // (VTI-KEY-161), derived from that log.
    #[cfg(feature = "webvh")]
    if vta_sdk::did_scid::is_scid(did) {
        let Some(log_did) = crate::webvh_store::log_did_for(stores.webvh_ks, did).await? else {
            return Ok(None);
        };
        let Some(log) = crate::webvh_store::get_did_log(stores.webvh_ks, &log_did).await? else {
            return Ok(None);
        };
        let webvh = crate::operations::protocol::document::current_document_from_log(&log)
            .map_err(|e| AppError::Internal(format!("read the current document of {did}: {e}")))?;
        return didwebvh_rs::did_web::to_scid_did_document(&webvh)
            .map(Some)
            .map_err(|e| AppError::Internal(format!("express {did} as its did:scid: {e}")));
    }
    // A did:webs this agent holds: the document its own key event stream implies.
    #[cfg(feature = "webs")]
    if did.starts_with("did:webs:") {
        return webs_document(stores.webs_ks, did).await;
    }
    let _ = stores;
    Ok(None)
}

/// The document of a `did:webs` this agent holds, derived from the stream it published:
/// no resolution, since an answer from the network is one a host can shape.
#[cfg(feature = "webs")]
async fn webs_document(webs_ks: &KeyspaceHandle, did: &str) -> Result<Option<Value>, AppError> {
    let Some(record) = crate::webs_store::get(webs_ks, did).await? else {
        return Ok(None);
    };
    let parsed = affinidi_did_webs::DidWebs::parse(did)
        .map_err(|e| AppError::Internal(format!("{did} is not a did:webs: {e}")))?;
    let document = affinidi_did_webs::resolve_from_artifacts(&parsed, &record.keri_cesr, None)
        .map_err(|e| AppError::Internal(format!("read the document of {did}: {e}")))?;
    serde_json::to_value(&document)
        .map(Some)
        .map_err(|e| AppError::Internal(format!("encode the document of {did}: {e}")))
}

/// Whether `document` lists the method `absolute` (`{did}#{fragment}`) under `relationship`,
/// by its absolute id or its fragment alone.
#[cfg(feature = "webs")]
fn lists_method(document: &Value, relationship: Relationship, absolute: &str) -> bool {
    let fragment = absolute.split_once('#').map(|(_, f)| format!("#{f}"));
    document[relationship.as_str()]
        .as_array()
        .into_iter()
        .flatten()
        .any(|m| {
            let id = m.as_str().or_else(|| m.get("id").and_then(Value::as_str));
            id == Some(absolute) || (fragment.is_some() && id == fragment.as_deref())
        })
}

/// The key record a **key-role** `did:webs` signs with for `relationship` (VTI-KEY-072):
/// its `operational` key for `authentication`, its `attestation` key for `assertionMethod`.
/// The key event log's own key signs neither, so the record's `signing_key_id` is never the
/// answer for such an identity.
///
/// `None` for an identity without key roles, one this agent does not hold, a deactivated
/// one, and a role key the identity's own document does not list under `relationship` — it
/// is checked there rather than assumed.
#[cfg(feature = "webs")]
async fn webs_role_key_id(
    webs_ks: &KeyspaceHandle,
    did: &str,
    relationship: Relationship,
) -> Result<Option<String>, AppError> {
    let Some(record) = crate::webs_store::get(webs_ks, did).await? else {
        return Ok(None);
    };
    if record.deactivated {
        return Ok(None);
    }
    let role_key = match relationship {
        Relationship::AssertionMethod => record.attestation_key_id,
        Relationship::Authentication => record.operational_key_id,
    };
    let Some(role_key) = role_key else {
        return Ok(None);
    };
    let Some(document) = webs_document(webs_ks, did).await? else {
        return Ok(None);
    };
    Ok(lists_method(&document, relationship, &role_key).then_some(role_key))
}

/// The key record to sign with **as** `did` for `relationship`, where that is decided by the
/// identity and not by whoever named a key: a key-role `did:webs` this agent holds, which
/// publishes a different key for each relationship. `None` for every other DID, whose one
/// signing key the caller already has.
///
/// This names a key record and authorises nothing: the caller still holds the key to its own
/// custody rule (a vault entry's key must be in the entry's context).
pub async fn role_key_id_for(
    stores: PersonaStores<'_>,
    did: &str,
    relationship: Relationship,
) -> Result<Option<String>, AppError> {
    #[cfg(feature = "webs")]
    if did.starts_with("did:webs:") && !did.contains('#') {
        return webs_role_key_id(stores.webs_ks, did, relationship).await;
    }
    let _ = (stores, did, relationship);
    Ok(None)
}

/// The `did:webs` arm of [`persona_key_for`]: a `did:webs` this agent holds, in a context
/// the caller may act in, not deactivated. Its key is the key state's signing key, which a
/// level-1 `did:webs` document lists under both `authentication` and `assertionMethod` as
/// `#{key}`; it is checked there rather than assumed, and its record must be the active
/// Ed25519 key of the DID's own context. A key-role identity signs with the key of the
/// relationship's role instead ([`webs_role_key_id`]), held to the same record checks.
#[cfg(feature = "webs")]
async fn webs_persona_key(
    stores: PersonaStores<'_>,
    auth: &AuthClaims,
    did: &str,
    relationship: Relationship,
) -> Result<Option<PersonaKey>, AppError> {
    let Some(record) = crate::webs_store::get(stores.webs_ks, did).await? else {
        return Ok(None);
    };
    if !auth.has_context_access(&record.context_id) || record.deactivated {
        return Ok(None);
    }
    if record.attestation_key_id.is_some() || record.operational_key_id.is_some() {
        let Some(role_key) = webs_role_key_id(stores.webs_ks, did, relationship).await? else {
            return Ok(None);
        };
        let held: Option<vta_sdk::keys::KeyRecord> = stores
            .keys_ks
            .get(crate::keys::store_key(&role_key))
            .await?;
        let held = held.filter(|k| {
            k.status == vta_sdk::keys::KeyStatus::Active
                && k.key_type == vta_sdk::keys::KeyType::Ed25519
                && k.context_id.as_deref() == Some(record.context_id.as_str())
        });
        return Ok(held.map(|k| PersonaKey {
            key_id: k.key_id,
            verification_method: role_key,
        }));
    }
    let kels = affinidi_did_webs::Kels::parse(&record.keri_cesr)
        .map_err(|e| AppError::Internal(format!("read the stream of {did}: {e}")))?;
    let state = kels
        .key_state(&record.aid)
        .map_err(|e| AppError::Internal(format!("verify the stream of {did}: {e}")))?;
    let [key] = state.keys.as_slice() else {
        return Ok(None);
    };
    let Some(document) = webs_document(stores.webs_ks, did).await? else {
        return Ok(None);
    };
    let fragment = format!("#{key}");
    let absolute = format!("{did}{fragment}");
    let listed = document[relationship.as_str()]
        .as_array()
        .into_iter()
        .flatten()
        .any(|m| {
            let id = m.as_str().or_else(|| m.get("id").and_then(Value::as_str));
            id == Some(fragment.as_str()) || id == Some(absolute.as_str())
        });
    if !listed || record.signing_key_id != absolute {
        return Ok(None);
    }
    let held: Option<vta_sdk::keys::KeyRecord> = stores
        .keys_ks
        .get(crate::keys::store_key(&record.signing_key_id))
        .await?;
    let held = held.filter(|k| {
        k.status == vta_sdk::keys::KeyStatus::Active
            && k.key_type == vta_sdk::keys::KeyType::Ed25519
            && k.context_id.as_deref() == Some(record.context_id.as_str())
    });
    Ok(held.map(|k| PersonaKey {
        key_id: k.key_id,
        verification_method: absolute,
    }))
}

/// The `did:peer` arm of [`persona_key_for`]: the document is derived from the identifier —
/// "pure computation", as the verifier's own `did:peer` path does — and each method of the
/// relationship is matched against the caller's key records as a `did:key` is.
async fn peer_persona_key(
    keys_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    did: &str,
    relationship: Relationship,
) -> Result<Option<PersonaKey>, AppError> {
    use affinidi_did_resolver_traits::{PeerResolver, Resolver};
    let Ok(parsed) = affinidi_did_common::DID::try_from(did) else {
        return Ok(None);
    };
    let Some(Ok(document)) = PeerResolver.resolve(&parsed) else {
        return Ok(None);
    };
    let document = serde_json::to_value(&document)
        .map_err(|e| AppError::Internal(format!("encode the document of {did}: {e}")))?;
    held_method(keys_ks, did, &document, relationship, |ctx| match ctx {
        Some(ctx) => auth.has_context_access(ctx),
        None => auth.is_super_admin(),
    })
    .await
}

/// The `did:webvh` arm of [`persona_signing_key`].
#[cfg(feature = "webvh")]
async fn webvh_persona_key(
    keys_ks: &KeyspaceHandle,
    webvh_ks: &KeyspaceHandle,
    auth: &AuthClaims,
    did: &str,
    relationship: Relationship,
) -> Result<Option<PersonaKey>, AppError> {
    let Some(record) = crate::webvh_store::get_did(webvh_ks, did).await? else {
        return Ok(None);
    };
    if !auth.has_context_access(&record.context_id) {
        return Ok(None);
    }
    let Some(log) = crate::webvh_store::get_did_log(webvh_ks, did).await? else {
        return Ok(None);
    };
    let document = crate::operations::protocol::document::current_document_from_log(&log)
        .map_err(|e| AppError::Internal(format!("read the current document of {did}: {e}")))?;
    // Of the DID's own context only: a public key someone copied into their document must
    // not reach a record another context holds.
    held_method(keys_ks, did, &document, relationship, |ctx| {
        ctx == Some(record.context_id.as_str())
    })
    .await
}

/// The first method `document` lists under `relationship`, under `did` itself, whose public
/// key is an active Ed25519 key record in a context `in_scope` accepts.
async fn held_method(
    keys_ks: &KeyspaceHandle,
    did: &str,
    document: &Value,
    relationship: Relationship,
    in_scope: impl Fn(Option<&str>) -> bool + Sync,
) -> Result<Option<PersonaKey>, AppError> {
    let rel = relationship.as_str();
    // Every method, by id, with its public key — a relationship may list ids or embed the
    // method itself.
    let mut methods: Vec<(String, String)> = Vec::new();
    let mut add = |m: &Value| {
        if let (Some(id), Some(pk)) = (
            m.get("id").and_then(Value::as_str),
            m.get("publicKeyMultibase").and_then(Value::as_str),
        ) {
            methods.push((id.to_string(), pk.to_string()));
        }
    };
    for m in document["verificationMethod"]
        .as_array()
        .into_iter()
        .flatten()
    {
        add(m);
    }
    for m in document[rel].as_array().into_iter().flatten() {
        add(m);
    }
    let absolute = |id: &str| {
        if id.starts_with('#') {
            format!("{did}{id}")
        } else {
            id.to_string()
        }
    };
    for entry in document[rel].as_array().into_iter().flatten() {
        let id = match entry {
            Value::String(s) => s.as_str(),
            other => match other.get("id").and_then(Value::as_str) {
                Some(s) => s,
                None => continue,
            },
        };
        let id = absolute(id);
        // Only the DID's own methods: a key named under another DID is not this persona's.
        if !id.starts_with(&format!("{did}#")) {
            continue;
        }
        let Some((_, public_key)) = methods.iter().find(|(m, _)| absolute(m) == id) else {
            continue;
        };
        if let Some(held) = held_ed25519(keys_ks, public_key, &in_scope).await? {
            return Ok(Some(PersonaKey {
                key_id: held.key_id,
                verification_method: id,
            }));
        }
    }
    Ok(None)
}

/// An active Ed25519 key record holding `public_key`, in a context `in_scope` accepts.
///
/// Compared as key bytes, not as strings: a key published with its multicodec prefix and
/// one recorded without it are the same key.
async fn held_ed25519(
    keys_ks: &KeyspaceHandle,
    public_key: &str,
    in_scope: &(dyn Fn(Option<&str>) -> bool + Sync),
) -> Result<Option<vta_sdk::keys::KeyRecord>, AppError> {
    use vta_sdk::did_key::decode_ed25519_public_key_multibase as decode;
    let Ok(wanted) = decode(public_key) else {
        return Ok(None);
    };
    for (_, value) in keys_ks.prefix_iter_raw("key:").await? {
        let Ok(record) = serde_json::from_slice::<vta_sdk::keys::KeyRecord>(&value) else {
            continue;
        };
        if record.key_type == vta_sdk::keys::KeyType::Ed25519
            && record.status == vta_sdk::keys::KeyStatus::Active
            && decode(&record.public_key).is_ok_and(|k| k == wanted)
            && in_scope(record.context_id.as_deref())
        {
            return Ok(Some(record));
        }
    }
    Ok(None)
}

/// Personas as this agent mints them, for tests across the room modules.
#[cfg(test)]
pub(crate) mod test_fixture {
    use super::*;
    use serde_json::Value;

    /// A persona: a DID, the key record it signs with, and its public key.
    pub(crate) struct Persona {
        pub did: String,
        pub key_id: String,
        pub public_key: [u8; 32],
        /// The persona's DID document, for a test resolver to serve.
        pub document: Value,
    }

    /// Mint an Ed25519 key in `context` through the real path, as an admin of everything.
    pub(crate) async fn mint_key(
        keys_ks: &KeyspaceHandle,
        internal_ks: &KeyspaceHandle,
        contexts_ks: &KeyspaceHandle,
        acl_ks: &KeyspaceHandle,
        engine: &crate::keys::engine::KeyEngine,
        audit: &vta_audit::SharedAuditSink,
        context: &str,
        key_id: &str,
    ) -> [u8; 32] {
        let created = crate::operations::keys::create_key(
            keys_ks,
            internal_ks,
            contexts_ks,
            engine,
            audit,
            acl_ks,
            &crate::test_support::super_admin_claims(),
            crate::operations::keys::CreateKeyParams {
                owner_handle: None,
                key_type: vta_keys::KeyType::Ed25519,
                internal: true,
                derivation_path: None,
                key_id: Some(key_id.into()),
                mnemonic: None,
                label: None,
                context_id: Some(context.into()),
            },
            "test",
        )
        .await
        .expect("mint a key");
        vta_sdk::did_key::decode_ed25519_public_key_multibase(&created.public_key)
            .expect("the minted key")
    }

    /// A `did:key` persona in `context`: the key record is named after nothing in
    /// particular, because the resolver matches by key, never by name.
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn did_key_persona(
        keys_ks: &KeyspaceHandle,
        internal_ks: &KeyspaceHandle,
        contexts_ks: &KeyspaceHandle,
        acl_ks: &KeyspaceHandle,
        engine: &crate::keys::engine::KeyEngine,
        audit: &vta_audit::SharedAuditSink,
        context: &str,
        key_id: &str,
    ) -> Persona {
        let raw = mint_key(
            keys_ks,
            internal_ks,
            contexts_ks,
            acl_ks,
            engine,
            audit,
            context,
            key_id,
        )
        .await;
        let id = vta_sdk::did_key::ed25519_multibase_pubkey(&raw);
        let did = format!("did:key:{id}");
        let vm = format!("{did}#{id}");
        Persona {
            document: serde_json::json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": did,
                "verificationMethod": [{
                    "id": vm, "type": "Multikey", "controller": did, "publicKeyMultibase": id,
                }],
                "authentication": [vm],
                "assertionMethod": [vm],
            }),
            did,
            key_id: key_id.into(),
            public_key: raw,
        }
    }

    /// A `did:webvh` persona in `context`: a real published log whose document numbers its
    /// signing method `#key-1` (as the templates do), over a key minted through the real
    /// path into `context`.
    #[cfg(feature = "webvh")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn webvh_persona(
        keys_ks: &KeyspaceHandle,
        internal_ks: &KeyspaceHandle,
        contexts_ks: &KeyspaceHandle,
        acl_ks: &KeyspaceHandle,
        webvh_ks: &KeyspaceHandle,
        engine: &crate::keys::engine::KeyEngine,
        audit: &vta_audit::SharedAuditSink,
        context: &str,
        key_id: &str,
    ) -> Persona {
        let raw = mint_key(
            keys_ks,
            internal_ks,
            contexts_ks,
            acl_ks,
            engine,
            audit,
            context,
            key_id,
        )
        .await;
        let published = vta_sdk::did_key::ed25519_multibase_pubkey(&raw);
        let document = serde_json::json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": "{DID}",
            "verificationMethod": [
                { "id": "{DID}#key-1", "type": "Multikey", "controller": "{DID}",
                  "publicKeyMultibase": published },
            ],
            "authentication": ["{DID}#key-1"],
            "assertionMethod": ["{DID}#key-1"],
        });
        let (did, document) = publish_webvh(webvh_ks, context, key_id, document).await;
        Persona {
            did,
            key_id: key_id.into(),
            public_key: raw,
            document,
        }
    }

    /// A **key-role-shaped** `did:webvh` persona in `context` (VTI-KEY-072): its operational
    /// key, `#key-1` (record `key_id`), listed under `authentication` alone, and a separate
    /// attestation key, `#key-2` (record `{key_id}-attestation`), under `assertionMethod`
    /// alone. The persona returned names the operational key.
    #[cfg(feature = "webvh")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn key_role_webvh_persona(
        keys_ks: &KeyspaceHandle,
        internal_ks: &KeyspaceHandle,
        contexts_ks: &KeyspaceHandle,
        acl_ks: &KeyspaceHandle,
        webvh_ks: &KeyspaceHandle,
        engine: &crate::keys::engine::KeyEngine,
        audit: &vta_audit::SharedAuditSink,
        context: &str,
        key_id: &str,
    ) -> Persona {
        let operational = mint_key(
            keys_ks,
            internal_ks,
            contexts_ks,
            acl_ks,
            engine,
            audit,
            context,
            key_id,
        )
        .await;
        let attestation = mint_key(
            keys_ks,
            internal_ks,
            contexts_ks,
            acl_ks,
            engine,
            audit,
            context,
            &format!("{key_id}-attestation"),
        )
        .await;
        let document = serde_json::json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": "{DID}",
            "verificationMethod": [
                { "id": "{DID}#key-1", "type": "Multikey", "controller": "{DID}",
                  "publicKeyMultibase": vta_sdk::did_key::ed25519_multibase_pubkey(&operational) },
                { "id": "{DID}#key-2", "type": "Multikey", "controller": "{DID}",
                  "publicKeyMultibase": vta_sdk::did_key::ed25519_multibase_pubkey(&attestation) },
            ],
            "authentication": ["{DID}#key-1"],
            "assertionMethod": ["{DID}#key-2"],
        });
        let (did, document) = publish_webvh(webvh_ks, context, key_id, document).await;
        Persona {
            did,
            key_id: key_id.into(),
            public_key: operational,
            document,
        }
    }

    /// A `did:webvh` persona in `context` whose one key, `#key-1`, is listed under
    /// `assertionMethod` alone — as an operator-uploaded template may shape one. It can
    /// attest, and it can sign no request (VTI-KEY-081).
    #[cfg(feature = "webvh")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn assertion_only_webvh_persona(
        keys_ks: &KeyspaceHandle,
        internal_ks: &KeyspaceHandle,
        contexts_ks: &KeyspaceHandle,
        acl_ks: &KeyspaceHandle,
        webvh_ks: &KeyspaceHandle,
        engine: &crate::keys::engine::KeyEngine,
        audit: &vta_audit::SharedAuditSink,
        context: &str,
        key_id: &str,
    ) -> Persona {
        let key = mint_key(
            keys_ks,
            internal_ks,
            contexts_ks,
            acl_ks,
            engine,
            audit,
            context,
            key_id,
        )
        .await;
        let document = serde_json::json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": "{DID}",
            "verificationMethod": [
                { "id": "{DID}#key-1", "type": "Multikey", "controller": "{DID}",
                  "publicKeyMultibase": vta_sdk::did_key::ed25519_multibase_pubkey(&key) },
            ],
            "assertionMethod": ["{DID}#key-1"],
        });
        let (did, document) = publish_webvh(webvh_ks, context, key_id, document).await;
        Persona {
            did,
            key_id: key_id.into(),
            public_key: key,
            document,
        }
    }

    /// Publish `document` (with `{DID}` placeholders) as a `did:webvh` log this agent holds
    /// in `context`, and return the DID and its current document.
    #[cfg(feature = "webvh")]
    async fn publish_webvh(
        webvh_ks: &KeyspaceHandle,
        context: &str,
        key_id: &str,
        document: Value,
    ) -> (String, Value) {
        use didwebvh_rs::create::{CreateDIDConfig, create_did};
        use didwebvh_rs::parameters::Parameters as WebVHParameters;

        // The log's own update key is separate from the persona's signing key.
        let mut update = affinidi_tdk::secrets_resolver::secrets::Secret::generate_ed25519(
            None,
            Some(&[9u8; 32]),
        );
        let update_pub = update.get_public_keymultibase().expect("update key");
        update.id = format!("did:key:{update_pub}#{update_pub}");
        let cfg = CreateDIDConfig::builder()
            .address(format!(
                "https://example.invalid/{context}/{key_id}/did.jsonl"
            ))
            .authorization_key(update)
            .did_document(document)
            .parameters(WebVHParameters {
                update_keys: Some(std::sync::Arc::new(vec![update_pub.into()])),
                ..Default::default()
            })
            .build()
            .expect("create config");
        let result = create_did(cfg).await.expect("create did");
        let did = result.did().to_string();
        let log = serde_json::to_string(result.log_entry()).expect("serialise log");
        crate::webvh_store::store_did_log(webvh_ks, &did, &log)
            .await
            .expect("store log");
        let now = chrono::Utc::now();
        crate::webvh_store::store_did(
            webvh_ks,
            &vta_sdk::webvh::WebvhDidRecord {
                did: did.clone(),
                server_id: "serverless".into(),
                mnemonic: String::new(),
                scid: "irrelevant".into(),
                context_id: context.into(),
                portable: false,
                log_entry_count: 1,
                pre_rotation_count: 0,
                next_fragment_id: 2,
                created_at: std::time::SystemTime::from(now),
                updated_at: std::time::SystemTime::from(now),
            },
        )
        .await
        .expect("store did record");
        let document = crate::operations::protocol::document::current_document_from_log(&log)
            .expect("the published document");
        (did, document)
    }
}

#[cfg(test)]
mod tests {
    use super::test_fixture::*;
    use super::*;

    struct Fixture {
        ts: crate::test_support::TestStore,
        engine: crate::keys::engine::KeyEngine,
    }

    impl Fixture {
        async fn new() -> Self {
            let ts = crate::test_support::open_test_store().await;
            for (id, name) in [("alice", "Alice"), ("bob", "Bob")] {
                crate::contexts::create_context(&ts.contexts_ks, id, name)
                    .await
                    .expect("create context");
            }
            Self {
                ts,
                engine: crate::keys::engine::KeyEngine::new(std::sync::Arc::new(
                    crate::test_support::TestSeedStore(vec![7u8; 32]),
                )),
            }
        }

        fn stores(&self) -> PersonaStores<'_> {
            PersonaStores {
                keys_ks: &self.ts.keys_ks,
                #[cfg(feature = "webvh")]
                webvh_ks: &self.ts.webvh_ks,
                #[cfg(feature = "webs")]
                webs_ks: &self.ts.webs_ks,
            }
        }

        async fn did_key(&self, context: &str, key_id: &str) -> Persona {
            did_key_persona(
                &self.ts.keys_ks,
                &self.ts.internal_ks,
                &self.ts.contexts_ks,
                &self.ts.acl_ks,
                &self.engine,
                &self.ts.audit,
                context,
                key_id,
            )
            .await
        }

        #[cfg(feature = "webvh")]
        async fn webvh(&self, context: &str, key_id: &str) -> Persona {
            webvh_persona(
                &self.ts.keys_ks,
                &self.ts.internal_ks,
                &self.ts.contexts_ks,
                &self.ts.acl_ks,
                &self.ts.webvh_ks,
                &self.engine,
                &self.ts.audit,
                context,
                key_id,
            )
            .await
        }
    }

    /// A `did:webvh` minted in the caller's context is a persona the caller may act as, and
    /// its key is the one its own log publishes for `assertionMethod`.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn a_webvh_persona_in_the_callers_context_resolves() {
        let f = Fixture::new().await;
        let alice = f.webvh("alice", "alice-persona").await;
        let caller = crate::test_support::admin_claims_for_context("alice");
        let key = persona_signing_key(f.stores(), &caller, &alice.did)
            .await
            .unwrap()
            .expect("alice's persona");
        assert_eq!(key.key_id, alice.key_id);
        assert_eq!(key.verification_method, format!("{}#key-1", alice.did));
    }

    /// Someone else's persona and a DID nobody holds answer alike, so the answer does not
    /// say which DIDs this agent holds for other people.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn another_contexts_persona_reads_like_an_unknown_one() {
        let f = Fixture::new().await;
        let bob_webvh = f.webvh("bob", "bob-persona").await;
        let bob_key = f.did_key("bob", "bob-did-key").await;
        let caller = crate::test_support::admin_claims_for_context("alice");
        for did in [
            bob_webvh.did.as_str(),
            bob_key.did.as_str(),
            "did:webvh:QmNobody:nowhere.example",
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        ] {
            assert_eq!(
                persona_signing_key(f.stores(), &caller, did).await.unwrap(),
                None,
                "{did}"
            );
        }
    }

    /// A held `did:key` is a persona in its own context and nowhere else.
    #[tokio::test]
    async fn a_held_did_key_is_a_persona_only_in_its_context() {
        let f = Fixture::new().await;
        let alice = f.did_key("alice", "alice-key").await;
        let id = alice.did.strip_prefix("did:key:").unwrap();
        let key = persona_signing_key(
            f.stores(),
            &crate::test_support::admin_claims_for_context("alice"),
            &alice.did,
        )
        .await
        .unwrap()
        .expect("held in alice");
        assert_eq!(key.key_id, "alice-key");
        assert_eq!(key.verification_method, format!("{}#{id}", alice.did));
        assert_eq!(
            vta_sdk::did_key::ed25519_multibase_pubkey(&alice.public_key),
            id
        );

        assert_eq!(
            persona_signing_key(
                f.stores(),
                &crate::test_support::admin_claims_for_context("bob"),
                &alice.did,
            )
            .await
            .unwrap(),
            None
        );
    }

    /// An interface client's `did:key` — a key that lives in the client, not here — is no
    /// persona, whoever asks.
    #[tokio::test]
    async fn a_client_held_did_key_is_not_a_persona() {
        let f = Fixture::new().await;
        let caller = crate::test_support::admin_claims_for_context("alice");
        assert_eq!(
            persona_signing_key(f.stores(), &caller, &caller.did)
                .await
                .unwrap(),
            None
        );
        assert_eq!(
            persona_signing_key(
                f.stores(),
                &crate::test_support::super_admin_claims(),
                &caller.did
            )
            .await
            .unwrap(),
            None
        );
    }

    /// A DID URL is not a DID: naming a persona by `did#fragment` is not naming it.
    #[tokio::test]
    async fn a_did_url_is_not_a_persona() {
        let f = Fixture::new().await;
        let alice = f.did_key("alice", "alice-key-2").await;
        let id = alice.did.strip_prefix("did:key:").unwrap();
        assert_eq!(
            persona_signing_key(
                f.stores(),
                &crate::test_support::admin_claims_for_context("alice"),
                &format!("{}#{id}", alice.did),
            )
            .await
            .unwrap(),
            None
        );
    }
}
