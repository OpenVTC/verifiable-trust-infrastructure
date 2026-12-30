//! Vault operations layer — primitives the vault trust-task handlers
//! reach for when they need elevated authority (e.g. resolving the
//! signing key referenced by a `did-self-issued` vault entry without
//! re-running the caller-facing ACL gate).
//!
//! M2B.2b ships the SIOP id-token issuance path used by
//! `vault/proxy-login/0.1` when the entry's secret is a
//! `did-self-issued` reference. Password POST + OAuth refresh drivers
//! land in M2B.5 — they'll grow this module rather than the handler's
//! file so the auth-elevated paths stay scoped here.

use affinidi_messaging_didcomm::Message;
use affinidi_tdk::messaging::ATM;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use uuid::Uuid;

use crate::error::AppError;
use crate::operations::internal_authority::InternalAuthority;
use crate::store::KeyspaceHandle;

/// Default policy for wallet sign-in documents (`auth/oob/identify`,
/// `auth/oob/grant`) on `vault/sign-trust-task`.
pub mod oob_sign_in;
/// `vault/proxy-login/0.1` driver dispatch + session-blob sealing.
pub(crate) mod pq_principal;
pub mod proxy_login;
/// `vault/release/0.1` sealing logic.
pub mod release;
/// `vault/sign-trust-task/0.1` envelope validation + signing.
pub mod sign_trust_task;
/// `vault/upsert/0.1` sealed-secret unsealing.
pub mod upsert;
/// `vault/sign-trust-task/0.4` item 7a: an approval is signed only on the
/// principal's user verification for that envelope (VTI-KEY-089).
pub mod user_verification;

/// DIDComm `Message.typ` for the proxy-login envelope's cleartext (a
/// `SessionBlob` per `vault/_shared/0.1/session-blob`). Workspace-namespaced,
/// same as [`RELEASE_INNER_MSG_TYPE`].
pub const PROXY_LOGIN_INNER_MSG_TYPE: &str =
    "https://openvtc.org/vault/proxy-login/session-envelope/1.0";

/// Human-readable label for a [`vti_common::vault::SecretKind`] — used in
/// error messages so the consumer sees `secretKind password` instead of a
/// numeric discriminant. Shared by the proxy-login + sign-trust-task handlers.
pub fn secret_kind_label(kind: vti_common::vault::SecretKind) -> &'static str {
    use vti_common::vault::SecretKind;
    match kind {
        SecretKind::Password => "password",
        SecretKind::Passkey => "passkey",
        SecretKind::OauthTokens => "oauth-tokens",
        SecretKind::DidSelfIssued => "did-self-issued",
        SecretKind::DidcommPeer => "didcomm-peer",
        SecretKind::BearerToken => "bearer-token",
        SecretKind::SshKey => "ssh-key",
        SecretKind::Custom => "custom",
        // `SecretKind` is `#[non_exhaustive]`.
        _ => "unknown",
    }
}

/// DIDComm `Message.typ` for the release envelope's cleartext. Workspace-
/// namespaced (not a Trust Task URI) — purely transport metadata inside the
/// JWE; the consumer parses the JWE body as `VaultSecret` directly per the
/// `vault/release/0.1` spec.
pub const RELEASE_INNER_MSG_TYPE: &str = "https://openvtc.org/vault/release/secret-envelope/1.0";

/// Authcrypt `body` from the VTA (`vta_did`) to `holder_did`, returning the
/// JWE. Shared by the release + proxy-login flows — both seal a cleartext body
/// (a `VaultSecret` / a `SessionBlob`) to the calling holder, authcrypted as
/// the VTA and never signed first (`vti_common::didcomm_pack`): the holder may
/// be the browser wallet, whose JS DIDComm library binds the plaintext `from`
/// to the authcrypt `skid`. `inner_type` is the inner DIDComm `Message.typ`.
pub async fn authcrypt_to_holder(
    atm: &ATM,
    vta_did: &str,
    holder_did: &str,
    inner_type: &str,
    body: serde_json::Value,
) -> Result<String, AppError> {
    let msg = Message::build(Uuid::new_v4().to_string(), inner_type.to_string(), body)
        .from(vta_did.to_string())
        .to(holder_did.to_string())
        .finalize();
    vti_common::didcomm_pack::pack_authcrypt(atm, &msg, holder_did, vta_did)
        .await
        .map_err(|e| AppError::Internal(format!("pack_authcrypt failed: {e}")))
}

/// HTTP-POST driver for vault/proxy-login/0.1 against
/// `VaultSecret::Password` entries with a populated `loginConfig`.
/// Pulls in `reqwest` + `url`, so it's gated behind `webvh` — every
/// real consumer of vta-service (local binary + enclave) enables that
/// feature already, but the gating keeps `cargo check
/// --no-default-features` honest.
#[cfg(feature = "webvh")]
pub mod password_post;

/// Audit channel tag for the internal authority used by
/// proxy-login key resolution.
const PROXY_LOGIN_CHANNEL: &str = "vault-proxy-login-internal";

/// Audit channel tag for the internal authority used by
/// sign-trust-task key resolution.
const SIGN_TRUST_TASK_CHANNEL: &str = "vault-sign-trust-task-internal";

/// Default SIOP id_token lifetime (seconds). The vault/proxy-login spec
/// recommends a short window; 300 s is a sensible ceiling for a one-shot
/// login token.
pub const PROXY_LOGIN_ID_TOKEN_TTL_SECS: u64 = 300;

/// The key a vault entry names (`signingKeyId`), held in custody, to sign as
/// the entry's DID: the SIOP id_token of `vault/proxy-login` and the envelope
/// proof of `vault/sign-trust-task`. The signer signs; the private key is never
/// read out.
///
/// Auth: gated by `InternalAuthority`. The caller has already validated the
/// capability and the entry's context scope. The key is held to
/// `entry_context_id`'s subtree here (key custody rule 7): `key_id` is the
/// entry's `signingKeyId`, which whoever wrote the entry chose, and
/// `InternalAuthority` skips the ACL, so without this check an entry naming
/// `{vta_did}#key-0` (or another tenant's key) makes the VTA sign as that key
/// for the entry's writer. `purpose` names the door in the audit row.
#[allow(clippy::too_many_arguments)]
pub async fn load_entry_signer<'a>(
    keys_ks: &'a KeyspaceHandle,
    imported_ks: &'a KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    engine: &'a crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    key_id: &str,
    entry_context_id: &str,
    purpose: EntrySigningPurpose,
) -> Result<crate::operations::keys::InternalKeySigner<'a>, AppError> {
    let (tag, channel) = match purpose {
        EntrySigningPurpose::ProxyLogin => ("vault-proxy-login", PROXY_LOGIN_CHANNEL),
        EntrySigningPurpose::SignTrustTask => ("vault-sign-trust-task", SIGN_TRUST_TASK_CHANNEL),
    };
    crate::operations::key_custody::require_referenced_key_in_scope(
        keys_ks,
        key_id,
        entry_context_id,
        audit,
        &format!("internal:{tag}"),
        tag,
    )
    .await?;
    // An entry signs as its writer: general signing, which a key bound to an
    // `attestation`, `update` or `messaging` role never does (VTI-KEY-110,
    // VTI-KEY-113, VTI-VTA-009).
    crate::operations::key_custody::require_key_use(
        keys_ks,
        audit,
        &format!("internal:{tag}"),
        key_id,
        vta_key_roles::key_use::KeyUse::GeneralSigning,
        channel,
    )
    .await?;
    let signer = crate::operations::keys::get_key_signer_internal(
        keys_ks,
        imported_ks,
        contexts_ks,
        engine,
        audit,
        InternalAuthority::new(tag),
        key_id,
        channel,
    )
    .await?;
    // The proof's (or the JWS's) key id IS the key record's id.
    Ok(signer.with_verification_method(key_id))
}

/// Which vault door is signing as an entry: what the audit row names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntrySigningPurpose {
    /// `vault/proxy-login`'s SIOP id_token.
    ProxyLogin,
    /// `vault/sign-trust-task`'s envelope proof.
    SignTrustTask,
}

/// The key a vault entry signs with **as** its DID, and the method a proof
/// names it by ([`entry_signing_key`]).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct EntrySigningKey {
    /// The key record the signer loads.
    pub key_id: String,
    /// The verification method the proof (or the id_token's `kid`) names:
    /// under the DID as the entry names it. For a `did:scid` this is
    /// `{scid}#…` while the record is `{log_did}#…`.
    pub verification_method: String,
    /// Whether this is not the key the entry names: the identity moved on, or
    /// publishes another key for this purpose.
    pub replaced_entry_key: bool,
}

impl EntrySigningKey {
    fn entry(entry_key: &str) -> Self {
        Self {
            key_id: entry_key.to_string(),
            verification_method: entry_key.to_string(),
            replaced_entry_key: false,
        }
    }
}

/// The key a vault entry signs with **as** `did` for `relationship`: the
/// entry's own `signingKeyId` while `did`'s current document lists its public
/// key there and it is in force, otherwise the key `did`'s current document
/// lists there now.
///
/// An entry stores one key id when it is written, but the identity it acts as
/// moves on: a rotation of its keys, a planned switch to a staged successor
/// (VTI-KEY-122), a raise to key assurance level 2 that retires every level-1
/// key (VTI-KEY-147). A retired or revoked key is used for nothing
/// (VTI-KEY-125), so an entry still naming it would be refused at every use.
/// The identity decides which key signs as it, not the stored id: for a
/// key-role identity, its `operational` key signs Trust Task documents and
/// every other artefact that is no attestation (VTI-KEY-081, VTI-KEY-082),
/// and the document lists it under `authentication`, and nothing else
/// (VTI-KEY-072). Read at each use, so no rotation path has to rewrite
/// entries, a scheduled switch is followed when it happens, and no crash
/// leaves an entry behind its identity (R2.1).
///
/// Only identities this agent holds the history of are followed, from that
/// history and never from the network (`persona::own_document`): a
/// `did:webvh`, a `did:scid` whose log this agent holds (its methods are
/// named `{scid}#…`, its records `{log_did}#…`), and a `did:webs`, whose
/// key-role records answer first (`persona::role_key_id_for`). Every other
/// DID signs with the entry's key. A method is matched to a key by public
/// key, never by id alone; a candidate must be an active Ed25519 record named
/// by the method's fragment under the record DID, and in force now. When none
/// is, the entry's key is returned, and the gates refuse it if it is out of
/// force — a retired key is never fallen back to.
///
/// `own_document` reads the head of the log this agent holds, which can be
/// ahead of what its host has published while an entry is being published;
/// the key gates (`retirement_pending`, the rotation schedule) are what keep
/// a key out of use until its switch, not the document.
///
/// This chooses a key and authorises nothing: [`load_entry_signer`] still
/// holds the answer to the entry's context (custody rule 7), to general
/// signing (an `attestation` key listed under `assertionMethod` is refused
/// there, VTI-VTA-009) and to being in force.
///
/// The method it answers with is always `did`'s own: an entry naming a key of
/// another DID is refused, here at each use and where it is written.
pub async fn entry_signing_key(
    persona: crate::operations::persona::PersonaStores<'_>,
    did: &str,
    entry_key: &str,
    relationship: crate::operations::persona::Relationship,
) -> Result<EntrySigningKey, AppError> {
    let mut chosen = choose_entry_key(persona, did, entry_key, relationship).await?;
    // A free-standing key has a name, not a method: a `did:key` made of it
    // states its own.
    if !vta_keys::owner::is_did_url(&chosen.verification_method)
        && let Some(method) =
            crate::operations::sign_formats::did_key_methods(did).and_then(|m| m.into_iter().next())
        && let Some(record) = persona
            .keys_ks
            .get::<vta_sdk::keys::KeyRecord>(crate::keys::store_key(&chosen.key_id))
            .await?
        && did.strip_prefix("did:key:") == Some(record.public_key.as_str())
    {
        chosen.verification_method = method.id;
    }
    crate::operations::standing_documents::require_own_method(did, &chosen.verification_method)?;
    Ok(chosen)
}

/// The key and method of [`entry_signing_key`], before the method is held to
/// be `did`'s own.
async fn choose_entry_key(
    persona: crate::operations::persona::PersonaStores<'_>,
    did: &str,
    entry_key: &str,
    relationship: crate::operations::persona::Relationship,
) -> Result<EntrySigningKey, AppError> {
    use crate::operations::key_custody::key_out_of_force;
    if did.contains('#') {
        return Ok(EntrySigningKey::entry(entry_key));
    }
    if let Some(role_key) =
        crate::operations::persona::role_key_id_for(persona, did, relationship).await?
    {
        return Ok(EntrySigningKey {
            replaced_entry_key: role_key != entry_key,
            verification_method: role_key.clone(),
            key_id: role_key,
        });
    }
    // The DID the key records are named under.
    let record_did = if did.starts_with("did:webvh:") || did.starts_with("did:webs:") {
        did.to_string()
    } else {
        match scid_log_did(persona, did).await? {
            Some(log_did) => log_did,
            None => return Ok(EntrySigningKey::entry(entry_key)),
        }
    };
    let Some(document) = crate::operations::persona::own_document(persona, did).await? else {
        return Ok(EntrySigningKey::entry(entry_key));
    };
    let listed = listed_methods(&document, relationship);
    let entry_record = active_ed25519(persona.keys_ks, entry_key).await?;
    if let Some(record) = &entry_record
        && let Some((fragment, _)) = listed
            .iter()
            .find(|(_, pk)| record_is(pk, &record.public_key))
        && key_out_of_force(persona.keys_ks, entry_key).await.is_none()
    {
        return Ok(EntrySigningKey {
            key_id: entry_key.to_string(),
            verification_method: format!("{did}#{fragment}"),
            replaced_entry_key: false,
        });
    }
    for (fragment, public_key) in &listed {
        let key_id = format!("{record_did}#{fragment}");
        let Some(record) = active_ed25519(persona.keys_ks, &key_id).await? else {
            continue;
        };
        if !record_is(public_key, &record.public_key)
            || key_out_of_force(persona.keys_ks, &key_id).await.is_some()
        {
            continue;
        }
        tracing::info!(
            did,
            entry_key,
            key_id = %key_id,
            relationship = relationship.as_str(),
            "a vault entry names a key its identity no longer signs with for this; signing with \
             the key the identity's current document lists"
        );
        return Ok(EntrySigningKey {
            replaced_entry_key: key_id != entry_key,
            verification_method: format!("{did}#{fragment}"),
            key_id,
        });
    }
    Ok(EntrySigningKey::entry(entry_key))
}

/// The log DID a `did:scid` this agent holds names its key records under.
#[cfg(feature = "webvh")]
async fn scid_log_did(
    persona: crate::operations::persona::PersonaStores<'_>,
    did: &str,
) -> Result<Option<String>, AppError> {
    if !vta_sdk::did_scid::is_scid(did) {
        return Ok(None);
    }
    crate::webvh_store::log_did_for(persona.webvh_ks, did).await
}

#[cfg(not(feature = "webvh"))]
async fn scid_log_did(
    _persona: crate::operations::persona::PersonaStores<'_>,
    _did: &str,
) -> Result<Option<String>, AppError> {
    Ok(None)
}

/// An active Ed25519 key record named `key_id`.
async fn active_ed25519(
    keys_ks: &KeyspaceHandle,
    key_id: &str,
) -> Result<Option<vta_sdk::keys::KeyRecord>, AppError> {
    let record: Option<vta_sdk::keys::KeyRecord> =
        keys_ks.get(crate::keys::store_key(key_id)).await?;
    Ok(record.filter(|r| {
        r.status == vta_sdk::keys::KeyStatus::Active
            && r.key_type == vta_sdk::keys::KeyType::Ed25519
    }))
}

/// Whether a key record's multibase Ed25519 public key is `key`, compared as
/// key bytes (a key recorded with its multicodec prefix and one without are
/// the same key).
fn record_is(key: &[u8; 32], record_public_key: &str) -> bool {
    vta_sdk::did_key::decode_ed25519_public_key_multibase(record_public_key)
        .is_ok_and(|k| &k == key)
}

/// The Ed25519 public key a verification method publishes, as a
/// `publicKeyMultibase` or as an OKP / Ed25519 `publicKeyJwk` (`x`,
/// base64url) — a `did:webs` document carries the latter — and only under a
/// method type that holds an Ed25519 signing key.
fn method_ed25519(method: &serde_json::Value) -> Option<[u8; 32]> {
    use serde_json::Value;
    const ED25519_TYPES: [&str; 5] = [
        "Multikey",
        "Ed25519VerificationKey2018",
        "Ed25519VerificationKey2020",
        "JsonWebKey2020",
        "JsonWebKey",
    ];
    if !method
        .get("type")
        .and_then(Value::as_str)
        .is_some_and(|t| ED25519_TYPES.contains(&t))
    {
        return None;
    }
    if let Some(mb) = method.get("publicKeyMultibase").and_then(Value::as_str) {
        return vta_sdk::did_key::decode_ed25519_public_key_multibase(mb).ok();
    }
    let jwk = method.get("publicKeyJwk")?;
    if jwk.get("kty").and_then(Value::as_str) != Some("OKP")
        || jwk.get("crv").and_then(Value::as_str) != Some("Ed25519")
    {
        return None;
    }
    let x = jwk.get("x").and_then(Value::as_str)?;
    URL_SAFE_NO_PAD.decode(x).ok()?.as_slice().try_into().ok()
}

/// The methods `document` lists under `relationship` that are its own
/// (relative, or under the document's own `id`) and hold an Ed25519 key, in
/// the document's order, as `(fragment, public key)`.
fn listed_methods(
    document: &serde_json::Value,
    relationship: crate::operations::persona::Relationship,
) -> Vec<(String, [u8; 32])> {
    use serde_json::Value;
    let own = document["id"].as_str().map(|id| format!("{id}#"));
    let fragment_of = |id: &str| -> Option<String> {
        if let Some(f) = id.strip_prefix('#') {
            return Some(f.to_string());
        }
        let own = own.as_deref()?;
        id.strip_prefix(own).map(str::to_string)
    };
    let mut keys: Vec<(String, [u8; 32])> = Vec::new();
    let mut add = |m: &Value| {
        if let Some(id) = m.get("id").and_then(Value::as_str)
            && let Some(f) = fragment_of(id)
            && let Some(pk) = method_ed25519(m)
        {
            keys.push((f, pk));
        }
    };
    for m in document["verificationMethod"]
        .as_array()
        .into_iter()
        .flatten()
    {
        add(m);
    }
    for m in document[relationship.as_str()]
        .as_array()
        .into_iter()
        .flatten()
    {
        add(m);
    }
    document[relationship.as_str()]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|entry| match entry {
            Value::String(s) => Some(s.as_str()),
            other => other.get("id").and_then(Value::as_str),
        })
        .filter_map(fragment_of)
        .filter_map(|f| keys.iter().find(|(k, _)| *k == f).map(|(_, pk)| (f, *pk)))
        .collect()
}

/// Audit, best effort, that a vault entry signed with a key other than the
/// one it names (`entry_key`), and which. Called once the signature is made.
/// `actor`: the caller the signature was made for, where the door knows it.
pub async fn audit_entry_key_followed(
    audit: &vta_audit::SharedAuditSink,
    actor: Option<&str>,
    entry_context_id: &str,
    entry_key: &str,
    chosen: &EntrySigningKey,
    purpose: EntrySigningPurpose,
) {
    if !chosen.replaced_entry_key {
        return;
    }
    let tag = match purpose {
        EntrySigningPurpose::ProxyLogin => "vault-proxy-login",
        EntrySigningPurpose::SignTrustTask => "vault-sign-trust-task",
    };
    crate::audit::record_with_detail_best_effort(
        audit,
        ENTRY_KEY_FOLLOWED_ACTION,
        &actor.map_or_else(|| format!("internal:{tag}"), str::to_string),
        Some(&chosen.key_id),
        "success",
        Some(tag),
        Some(entry_context_id),
        Some(&format!(
            "entry_key={entry_key} key={} method={}",
            chosen.key_id, chosen.verification_method
        )),
    )
    .await;
}

/// Audit action: a vault entry signed with the key its identity uses now in
/// place of the one it names ([`entry_signing_key`]).
pub const ENTRY_KEY_FOLLOWED_ACTION: &str = "vault.entry_key_followed";

/// A SIOP id_token signed as a `did-self-issued` entry's DID `siop_did`: the
/// key [`entry_signing_key`] chooses for `authentication` (an id_token
/// proves control of the identifier and asserts no decision, so a key-role
/// identity's `operational` key signs it, VTI-KEY-082), loaded through
/// [`load_entry_signer`]. The `kid` is the method of the key that signed.
#[allow(clippy::too_many_arguments)]
pub async fn entry_siop_id_token(
    persona: crate::operations::persona::PersonaStores<'_>,
    imported_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    actor: Option<&str>,
    entry_context_id: &str,
    siop_did: &str,
    entry_key: &str,
    audience: &str,
    nonce: Option<&str>,
    ttl_secs: u64,
) -> Result<String, AppError> {
    let chosen = entry_signing_key(
        persona,
        siop_did,
        entry_key,
        crate::operations::persona::Relationship::Authentication,
    )
    .await?;
    let signer = load_entry_signer(
        persona.keys_ks,
        imported_ks,
        contexts_ks,
        engine,
        audit,
        &chosen.key_id,
        entry_context_id,
        EntrySigningPurpose::ProxyLogin,
    )
    .await?
    .with_verification_method(chosen.verification_method.clone());
    let iat = crate::clock::now_secs().max(0) as u64;
    let token = build_siop_id_token(
        siop_did,
        &chosen.verification_method,
        audience,
        nonce,
        iat,
        ttl_secs,
        &signer,
    )
    .await?;
    audit_entry_key_followed(
        audit,
        actor,
        entry_context_id,
        entry_key,
        &chosen,
        EntrySigningPurpose::ProxyLogin,
    )
    .await;
    Ok(token)
}

/// Build a SIOPv2 id_token (compact Ed25519 JWS) on behalf of a
/// `did-self-issued` vault entry. Header carries the entry's
/// `signing_key_id` as `kid`; payload follows SIOP shape with
/// `iss == sub` (the self-issued DID), `aud` (the relying-party DID or
/// origin), `nonce` (caller-supplied verbatim if `Some`, else a fresh
/// UUIDv4), server-issued `iat`/`exp`.
///
/// Unlike a token where the VTA vouches for someone (`iss = vta_did`,
/// `sub = holder_did`), SIOP has `iss == sub` (the holder self-asserts). The actual signing
/// authority is the VTA — it holds the key — but the wire shape
/// presents the DID as both issuer and subject because the relying
/// party only knows the DID, not who custodies its keys.
///
/// **Nonce handling.** Per `vault/proxy-login/0.1` conformance bullet
/// #5, when the consumer supplies `nonce` the maintainer MUST embed
/// it verbatim. The canonical use is SIOPv2: the RP's authorization-
/// request `nonce` MUST appear as the `nonce` claim in the id_token
/// or the RP's exact-match check fails. We treat the supplied nonce
/// as opaque — no trimming, canonicalisation, or re-encoding. When
/// `None`, the maintainer generates a fresh UUIDv4; that path is
/// appropriate for push-mode flows where the consumer doesn't
/// pre-fetch a challenge.
pub async fn build_siop_id_token(
    siop_did: &str,
    signing_key_id: &str,
    audience: &str,
    nonce: Option<&str>,
    iat: u64,
    ttl_secs: u64,
    signer: &dyn affinidi_data_integrity::signer::Signer,
) -> Result<String, AppError> {
    // The header says EdDSA, so only an Ed25519 key may sign it.
    if signer.key_type() != affinidi_secrets_resolver::secrets::KeyType::Ed25519 {
        return Err(AppError::Validation(format!(
            "a SIOP id_token is EdDSA; key `{signing_key_id}` is not Ed25519"
        )));
    }
    let header = json!({
        "alg": "EdDSA",
        "typ": "JWT",
        "kid": signing_key_id,
    });
    let nonce_claim = match nonce {
        Some(n) => n.to_string(),
        None => uuid::Uuid::new_v4().to_string(),
    };
    let payload = json!({
        "iss": siop_did,
        "sub": siop_did,
        "aud": audience,
        "nonce": nonce_claim,
        "iat": iat,
        "exp": iat.saturating_add(ttl_secs),
    });

    let header_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&header)
            .map_err(|e| AppError::Internal(format!("serialize SIOP header: {e}")))?,
    );
    let payload_b64 = URL_SAFE_NO_PAD.encode(
        serde_json::to_vec(&payload)
            .map_err(|e| AppError::Internal(format!("serialize SIOP payload: {e}")))?,
    );
    let signing_input = format!("{header_b64}.{payload_b64}");
    let signature = signer
        .sign(signing_input.as_bytes())
        .await
        .map_err(|e| AppError::Internal(format!("sign the SIOP id_token: {e}")))?;
    let sig_b64 = URL_SAFE_NO_PAD.encode(signature);

    Ok(format!("{signing_input}.{sig_b64}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use affinidi_secrets_resolver::secrets::Secret;
    use ed25519_dalek::SigningKey;
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    #[tokio::test]
    async fn siop_id_token_round_trip_verifies_against_signing_key() {
        let signing_key = SigningKey::from_bytes(&[42u8; 32]);
        let signer = Secret::generate_ed25519(None, Some(&[42u8; 32]));
        let verifying_key: VerifyingKey = (&signing_key).into();

        let siop_did = "did:webvh:Q1:proxy.example:persona-work";
        let kid = format!("{siop_did}#key-0");
        let audience = "did:web:rp.example";
        let iat = 1_700_000_000u64;
        let ttl = 300;

        let jws = build_siop_id_token(siop_did, &kid, audience, None, iat, ttl, &signer)
            .await
            .expect("build SIOP id_token");

        let parts: Vec<&str> = jws.split('.').collect();
        assert_eq!(parts.len(), 3, "compact JWS = 3 parts");

        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig_bytes = URL_SAFE_NO_PAD.decode(parts[2]).expect("sig decode");
        let signature = Signature::from_slice(&sig_bytes).expect("sig parse");
        verifying_key
            .verify(signing_input.as_bytes(), &signature)
            .expect("signature verifies against the signing key's public half");

        // Header carries the right kid + alg.
        let header_json: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[0]).expect("header decode"))
                .expect("header parse");
        assert_eq!(header_json["alg"], "EdDSA");
        assert_eq!(header_json["typ"], "JWT");
        assert_eq!(header_json["kid"], kid);

        // Payload: iss == sub == siop_did; aud, iat, exp as specified;
        // nonce is a non-empty server-generated string.
        let payload_json: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).expect("payload decode"))
                .expect("payload parse");
        assert_eq!(payload_json["iss"], siop_did);
        assert_eq!(payload_json["sub"], siop_did);
        assert_eq!(payload_json["aud"], audience);
        assert_eq!(payload_json["iat"], iat);
        assert_eq!(payload_json["exp"], iat + ttl);
        assert!(
            payload_json["nonce"]
                .as_str()
                .map(|n| !n.is_empty())
                .unwrap_or(false),
            "nonce is server-generated and non-empty"
        );
    }

    #[tokio::test]
    async fn siop_id_token_different_signing_key_fails_verification() {
        let signer = Secret::generate_ed25519(None, Some(&[42u8; 32]));
        let wrong_key: VerifyingKey = (&SigningKey::from_bytes(&[99u8; 32])).into();

        let jws = build_siop_id_token(
            "did:webvh:foo",
            "did:webvh:foo#key-0",
            "did:web:rp.example",
            None,
            1_700_000_000,
            300,
            &signer,
        )
        .await
        .unwrap();
        let parts: Vec<&str> = jws.split('.').collect();
        let signing_input = format!("{}.{}", parts[0], parts[1]);
        let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(parts[2]).unwrap()).unwrap();
        assert!(
            wrong_key.verify(signing_input.as_bytes(), &sig).is_err(),
            "verification must fail against an unrelated public key"
        );
    }

    #[tokio::test]
    async fn siop_id_token_embeds_caller_nonce_verbatim() {
        let signer = Secret::generate_ed25519(None, Some(&[42u8; 32]));
        // Pick a nonce that's NOT a UUID and contains characters the
        // server might be tempted to canonicalise — verifies we treat
        // it as opaque per the spec.
        let nonce = "rp-challenge_5e3f-AB cd~!@#$%^&*()";
        let jws = build_siop_id_token(
            "did:webvh:foo",
            "did:webvh:foo#key-0",
            "did:web:rp.example",
            Some(nonce),
            1_700_000_000,
            300,
            &signer,
        )
        .await
        .expect("build SIOP id_token with caller nonce");
        let parts: Vec<&str> = jws.split('.').collect();
        let payload_json: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(
            payload_json["nonce"], nonce,
            "caller-supplied nonce must appear verbatim in the id_token's nonce claim"
        );
    }

    #[tokio::test]
    async fn siop_id_token_generates_uuid_nonce_when_none_supplied() {
        let signer = Secret::generate_ed25519(None, Some(&[42u8; 32]));
        let jws = build_siop_id_token(
            "did:webvh:foo",
            "did:webvh:foo#key-0",
            "did:web:rp.example",
            None,
            1_700_000_000,
            300,
            &signer,
        )
        .await
        .unwrap();
        let parts: Vec<&str> = jws.split('.').collect();
        let payload_json: serde_json::Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(parts[1]).unwrap()).unwrap();
        let n = payload_json["nonce"].as_str().expect("nonce is a string");
        // UUIDv4: 8-4-4-4-12 hex with dashes = 36 chars total.
        assert_eq!(n.len(), 36, "fallback nonce is a UUIDv4 (36 chars)");
        assert!(
            uuid::Uuid::parse_str(n).is_ok(),
            "fallback nonce parses as a UUID"
        );
    }

    /// The header says EdDSA, so a key of any other type is refused before
    /// anything is signed.
    #[tokio::test]
    async fn siop_id_token_refuses_a_key_that_is_not_ed25519() {
        let p256 = Secret::generate_p256(None, None).expect("a P-256 key");
        let err = build_siop_id_token(
            "did:webvh:foo",
            "did:webvh:foo#key-0",
            "did:web:rp.example",
            None,
            1_700_000_000,
            300,
            &p256,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AppError::Validation(_)), "{err:?}");
    }
}
