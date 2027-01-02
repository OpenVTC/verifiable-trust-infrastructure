//! ACL-gated holder-key resolution for credential presentation (Phase 3).
//!
//! To sign a presentation server-side — the SD-JWT-VC holder `kb-jwt`, and the
//! Data-Integrity proof on a consent record — the VTA needs the holder subject
//! key's private material. That key is **VTA-managed** (derived from the master
//! seed), looked up by the subject `did:key`, and — the load-bearing constraint
//! — only usable **within the context the caller's ACL allows**. The VTA must
//! refuse to sign with a key outside the caller's authorised context(s): the
//! privilege boundary (memory `vta-holder-key-acl-gated-signing`).
//!
//! This reuses the **exact** ACL gate ([`AuthClaims::require_context`]) and
//! BIP-32 derivation the signing oracle uses — the boundary is not reinvented.

use std::fmt;

use affinidi_sd_jwt::error::SdJwtError;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::Value;
use vta_keys::custody::RecordKey;
use vta_sdk::keys::{KeyOrigin, KeyRecord, KeyStatus, KeyType};

use crate::auth::AuthClaims;
use crate::store::KeyspaceHandle;
use vti_common::error::AppError;

/// A derived holder key that signs through key custody: the SD-JWT `kb-jwt`
/// ([`JwtSigner`](affinidi_sd_jwt::signer::JwtSigner)), the Data-Integrity
/// consent receipt and presentation proof
/// ([`Signer`](affinidi_data_integrity::signer::Signer)), and an mdoc `DeviceAuth`
/// ([`CoseSigner`](affinidi_mdoc::CoseSigner)).
///
/// It holds the custody door's [`RecordKey`], never a raw secret: each
/// signature is made by [`RecordKey::sign_message`] and only the signature
/// leaves. EdDSA for an Ed25519 holder, ES256 for a P-256 one (#1988: a
/// credential bound to a P-256 `cnf.jwk`, as swiyu and EUDI issue them). The
/// algorithm is the key's, never a caller's choice. Construction admits only
/// those two key types.
pub struct HolderSigner {
    key: RecordKey,
    /// The verification method every proof this key makes names.
    kid: String,
}

impl fmt::Debug for HolderSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HolderSigner")
            .field("key", &self.key)
            .field("kid", &self.kid)
            .finish()
    }
}

impl HolderSigner {
    fn new(key: RecordKey, kid: String) -> Result<Self, AppError> {
        match key.key_type() {
            KeyType::Ed25519 | KeyType::P256 => Ok(Self { key, kid }),
            other => Err(AppError::Validation(format!(
                "a holder key is Ed25519 or P-256, not {other:?}"
            ))),
        }
    }

    fn is_p256(&self) -> bool {
        *self.key.key_type() == KeyType::P256
    }
}

impl affinidi_sd_jwt::signer::JwtSigner for HolderSigner {
    fn algorithm(&self) -> &str {
        if self.is_p256() { "ES256" } else { "EdDSA" }
    }
    fn key_id(&self) -> Option<&str> {
        Some(&self.kid)
    }
    fn sign_jwt(&self, header: &Value, payload: &Value) -> Result<String, SdJwtError> {
        let h = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(header).map_err(|e| SdJwtError::Verification(e.to_string()))?,
        );
        let p = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(payload).map_err(|e| SdJwtError::Verification(e.to_string()))?,
        );
        let input = format!("{h}.{p}");
        // JWS ES256 is the fixed-width `r || s` (RFC 7518 §3.4), which is what
        // `sign_message` gives for a P-256 key — not DER.
        let signature = self
            .key
            .sign_message(input.as_bytes())
            .map_err(|e| SdJwtError::Signing(e.to_string()))?;
        Ok(format!("{input}.{}", URL_SAFE_NO_PAD.encode(signature)))
    }
}

#[async_trait::async_trait]
impl affinidi_data_integrity::signer::Signer for HolderSigner {
    fn key_type(&self) -> affinidi_secrets_resolver::secrets::KeyType {
        if self.is_p256() {
            affinidi_secrets_resolver::secrets::KeyType::P256
        } else {
            affinidi_secrets_resolver::secrets::KeyType::Ed25519
        }
    }
    fn verification_method(&self) -> &str {
        &self.kid
    }
    async fn sign(
        &self,
        data: &[u8],
    ) -> Result<Vec<u8>, affinidi_data_integrity::DataIntegrityError> {
        self.key
            .sign_message(data)
            .map_err(affinidi_data_integrity::DataIntegrityError::signing)
    }
}

impl affinidi_mdoc::CoseSigner for HolderSigner {
    fn algorithm(&self) -> coset::iana::Algorithm {
        if self.is_p256() {
            coset::iana::Algorithm::ES256
        } else {
            coset::iana::Algorithm::EdDSA
        }
    }
    fn sign(&self, data: &[u8]) -> affinidi_mdoc::error::Result<Vec<u8>> {
        self.key
            .sign_message(data)
            .map_err(|e| affinidi_mdoc::error::MdocError::DeviceAuth(e.to_string()))
    }
}

/// The holder's signing material for presenting `subject_did`'s credentials:
/// one custody-held key for the SD-JWT `kb-jwt` and the consent record's DI
/// proof alike.
#[derive(Debug)]
pub struct HolderKeys {
    /// Signs the `kb-jwt`, the consent record and the DI presentation.
    pub signer: HolderSigner,
}

/// The id of the key that signs as the holder `subject_did`, a `did:key`.
fn holder_key_id(subject_did: &str) -> Result<String, AppError> {
    let multibase = subject_did.strip_prefix("did:key:").ok_or_else(|| {
        AppError::Validation(format!("holder subject `{subject_did}` is not a did:key"))
    })?;
    // did:key VMs are `<did>#<multibase>` (the multibase IS the did suffix).
    Ok(format!("{subject_did}#{multibase}"))
}

/// Whether this VTA has the key that signs as the holder `subject_did`.
pub async fn holds_key_of(keys_ks: &KeyspaceHandle, subject_did: &str) -> Result<bool, AppError> {
    let Ok(key_id) = holder_key_id(subject_did) else {
        return Ok(false);
    };
    let key = keys_ks.get_raw(crate::keys::store_key(&key_id)).await?;
    Ok(key.is_some())
}

/// Resolve the VTA-managed holder key for `subject_did`, **gated by the caller's
/// ACL** for the key's context.
///
/// - The subject must be a `did:key` whose (derived, active, Ed25519 or P-256)
///   key the VTA manages — else `NotFound` / `Validation`. A P-256 holder
///   signs its `kb-jwt` ES256 and its consent record `ecdsa-jcs-2019`.
/// - The caller must have ACL access to the key's `context_id` (or be
///   super-admin for a context-less key) — else `Forbidden`. **This is the
///   privilege boundary**: it stops a caller minting presentations from keys
///   outside their authorised context.
/// - The key is then derived from the master seed exactly as the signing oracle
///   derives it.
pub async fn resolve_holder_keys(
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    subject_did: &str,
) -> Result<HolderKeys, AppError> {
    let key_id = holder_key_id(subject_did)?;

    let record: KeyRecord = keys_ks
        .get(crate::keys::store_key(&key_id))
        .await?
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "holder key for `{subject_did}` is not managed by this VTA"
            ))
        })?;

    keys_for_record(keys_ks, contexts_ks, engine, audit, auth, &record, key_id).await
}

/// The holder keys for a persona subject — a `did:webvh` or `did:peer` this VTA
/// holds a key of — under the key its document lists for `authentication`, so a
/// presentation's holder proof names a method a verifier will find there.
///
/// `NotFound` for a DID this agent does not hold **and** for one held in a
/// context the caller cannot act in, indistinguishably
/// ([`crate::operations::persona::persona_key_for`]). A `did:key` subject takes
/// [`resolve_holder_keys`].
pub async fn resolve_persona_holder_keys(
    stores: crate::operations::persona::PersonaStores<'_>,
    contexts_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    subject_did: &str,
) -> Result<HolderKeys, AppError> {
    let not_held = || {
        AppError::NotFound(format!(
            "holder key for `{subject_did}` is not managed by this VTA"
        ))
    };
    let key = crate::operations::persona::persona_key_for(
        stores,
        auth,
        subject_did,
        crate::operations::persona::Relationship::Authentication,
    )
    .await?
    .ok_or_else(not_held)?;
    let record: KeyRecord = stores
        .keys_ks
        .get(crate::keys::store_key(&key.key_id))
        .await?
        .ok_or_else(not_held)?;
    keys_for_record(
        stores.keys_ks,
        contexts_ks,
        engine,
        audit,
        auth,
        &record,
        key.verification_method,
    )
    .await
}

/// Derive the holder keys from a held key record, gated by the caller's ACL for
/// the record's context. `kid` is the verification method a proof names.
async fn keys_for_record(
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    record: &KeyRecord,
    key_id: String,
) -> Result<HolderKeys, AppError> {
    if !matches!(record.key_type, KeyType::Ed25519 | KeyType::P256) {
        return Err(AppError::Validation(format!(
            "holder key `{key_id}` is {:?}; a holder key is Ed25519 or P-256",
            record.key_type
        )));
    }
    if record.status != KeyStatus::Active {
        return Err(AppError::Validation(format!(
            "holder key `{key_id}` is not active"
        )));
    }
    if record.origin != KeyOrigin::Derived {
        return Err(AppError::Validation(
            "imported holder keys are not supported for presentation yet".into(),
        ));
    }

    // ── Privilege boundary: only sign with a key in an authorised context. ──
    match &record.context_id {
        Some(ctx) => auth.require_context(ctx)?,
        None => auth.require_super_admin()?,
    }

    // A key bound to a role of an identity is held to its role (VTI-KEY-110,
    // VTI-KEY-113, VTI-VTA-009): a holder's presentation is general signing,
    // which an `attestation`, `update` or `messaging` key never does.
    crate::operations::key_custody::require_key_use(
        keys_ks,
        audit,
        &auth.did,
        &record.key_id,
        vta_key_roles::key_use::KeyUse::GeneralSigning,
        "holder-keys",
    )
    .await?;

    // Derive through key custody (same door as the signing oracle): the
    // record's path must lie in its context's base (`vta_keys::custody` rule 6).
    let key = crate::operations::key_custody::derive_record_key(
        contexts_ks,
        keys_ks,
        engine,
        audit,
        &auth.did,
        record,
        "holder-keys",
    )
    .await?;
    Ok(HolderKeys {
        signer: HolderSigner::new(key, key_id)?,
    })
}

/// The signing material for presenting an **ISO mdoc**.
///
/// Separate from [`HolderKeys`] because an mdoc's holder is a *key*, not a DID:
/// there is no subject to resolve, and the two things that must be signed are
/// different from every other format's.
#[derive(Debug)]
pub struct MdocHolderKeys {
    /// The `did:key` the device key resolves to. Names the consent receipt's
    /// `dpv:hasDataSubject`, which must be the DID whose key signs it —
    /// `ConsentRecord::verify_proof` binds the two.
    pub device_did: String,
    /// The P-256 device key, held by custody: it signs the consent receipt
    /// under `ecdsa-jcs-2019` and the COSE_Sign1 `DeviceAuth` that binds the
    /// presentation to the verifier's session.
    pub signer: HolderSigner,
}

/// Resolve the VTA-managed **mdoc device key** named by `key_id`, gated by the
/// caller's ACL exactly as [`resolve_holder_keys`] is.
///
/// `key_id` comes off the stored credential's `MDOC_DEVICE_KEY_TAG`, recorded at
/// receive — an mdoc carries no subject DID to look one up from, and #990
/// refuses at receive any mdoc whose device key this VTA does not hold, so a
/// stored one always resolves here.
pub async fn resolve_mdoc_device_keys(
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    audit: &vta_audit::SharedAuditSink,
    auth: &AuthClaims,
    key_id: &str,
) -> Result<MdocHolderKeys, AppError> {
    let record: KeyRecord = keys_ks
        .get(crate::keys::store_key(key_id))
        .await?
        .ok_or_else(|| {
            AppError::NotFound(format!(
                "mdoc device key `{key_id}` is not managed by this VTA"
            ))
        })?;

    if record.key_type != KeyType::P256 {
        return Err(AppError::Validation(format!(
            "mdoc device key `{key_id}` is {:?}, but ISO 18013-5 device keys are P-256",
            record.key_type
        )));
    }
    if record.status != KeyStatus::Active {
        return Err(AppError::Validation(format!(
            "mdoc device key `{key_id}` is not active"
        )));
    }
    if record.origin != KeyOrigin::Derived {
        return Err(AppError::Validation(
            "imported mdoc device keys are not supported for presentation yet".into(),
        ));
    }

    // ── Privilege boundary: only sign with a key in an authorised context. ──
    // Same gate as `resolve_holder_keys`; without it a caller could present
    // another context's mdoc by naming its device key.
    match &record.context_id {
        Some(ctx) => auth.require_context(ctx)?,
        None => auth.require_super_admin()?,
    }

    // A key bound to a role of an identity is held to its role (VTI-KEY-110,
    // VTI-KEY-113, VTI-VTA-009): a holder's presentation is general signing,
    // which an `attestation`, `update` or `messaging` key never does.
    crate::operations::key_custody::require_key_use(
        keys_ks,
        audit,
        &auth.did,
        &record.key_id,
        vta_key_roles::key_use::KeyUse::GeneralSigning,
        "holder-keys",
    )
    .await?;

    let key = crate::operations::key_custody::derive_record_key(
        contexts_ks,
        keys_ks,
        engine,
        audit,
        &auth.did,
        &record,
        "holder-keys",
    )
    .await?;

    // The device key's canonical `did:key`, so the receipt has a subject that
    // resolves to the key that signed it.
    let device_did = format!("did:key:{}", record.public_key);
    let vm = format!("{device_did}#{}", record.public_key);

    Ok(MdocHolderKeys {
        device_did,
        signer: HolderSigner::new(key, vm)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::Role;
    use affinidi_sd_jwt::signer::JwtSigner;
    use std::sync::Arc;
    use vti_common::config::StoreConfig;
    use vti_common::slip10::{DerivationPath, ExtendedSigningKey};
    use vti_common::store::Store;

    fn admin_of(ctx: &str) -> AuthClaims {
        AuthClaims {
            role: Role::Admin,
            allowed_contexts: vec![ctx.to_string()],
            ..Default::default()
        }
    }
    fn super_admin() -> AuthClaims {
        AuthClaims {
            role: Role::Admin,
            allowed_contexts: Vec::new(),
            ..Default::default()
        }
    }

    /// Open a keys keyspace + seed store, derive an Ed25519 key at
    /// `m/26'/2'/0'/0'` in `context`, store its `KeyRecord`, and return the
    /// pieces plus the derived subject `did:key`.
    ///
    /// The key's context is created with base `context_base`. Pass a base that
    /// does not contain the key's path to model a planted record.
    async fn setup_with_base(context: Option<&str>, context_base: &str) -> Fixture {
        setup_key(context, context_base, KeyType::Ed25519).await
    }

    /// As [`setup_with_base`], for a holder key of `key_type` (Ed25519 or
    /// P-256), with the record's public key derived exactly as the VTA mints it.
    async fn setup_key(context: Option<&str>, context_base: &str, key_type: KeyType) -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let keys_ks = store.keyspace(crate::keyspaces::KEYS).unwrap();
        let contexts_ks = store.keyspace(crate::keyspaces::CONTEXTS).unwrap();
        let audit =
            vta_audit::shared_keyspace_sink(store.keyspace(crate::keyspaces::AUDIT).unwrap());
        if let Some(ctx) = context {
            crate::contexts::store_context(
                &contexts_ks,
                &crate::contexts::ContextRecord {
                    id: ctx.into(),
                    name: ctx.into(),
                    did: None,
                    description: None,
                    parent: None,
                    base_path: context_base.into(),
                    index: 0,
                    created_at: crate::clock::now(),
                    updated_at: crate::clock::now(),
                    context_policy: None,
                },
            )
            .await
            .unwrap();
        }

        let seed = vec![42u8; 64];
        let engine = crate::keys::engine::KeyEngine::new(Arc::new(
            crate::test_support::TestSeedStore(seed.clone()),
        ));

        let path = "m/26'/2'/0'/0'";
        let bip32 = ExtendedSigningKey::from_seed(&seed).unwrap();
        let subject_did = if key_type == KeyType::P256 {
            use p256::elliptic_curve::sec1::ToSec1Point;
            use vta_keys::derivation::Bip32Extension;
            let point = bip32
                .derive_p256(path)
                .unwrap()
                .secret_key
                .public_key()
                .to_sec1_point(true);
            vta_sdk::jws::JwsKey::P256(point.as_bytes().to_vec()).did_key()
        } else {
            let derived = bip32
                .derive(&path.parse::<DerivationPath>().unwrap())
                .unwrap();
            affinidi_crypto::did_key::ed25519_pub_to_did_key(
                derived.signing_key.verifying_key().as_bytes(),
            )
        };
        let multibase = subject_did.strip_prefix("did:key:").unwrap();
        let key_id = format!("{subject_did}#{multibase}");

        let record = KeyRecord {
            owner: None,
            owner_handle: None,
            exportable: None,
            key_id: key_id.clone(),
            derivation_path: path.to_string(),
            key_type: key_type.clone(),
            status: KeyStatus::Active,
            public_key: multibase.to_string(),
            label: None,
            context_id: context.map(str::to_string),
            seed_id: None,
            origin: KeyOrigin::Derived,
            purpose: None,
            created_at: crate::clock::now(),
            updated_at: crate::clock::now(),
        };
        keys_ks
            .insert(crate::keys::store_key(&key_id), &record)
            .await
            .unwrap();

        Fixture {
            _dir: dir,
            _store: store,
            keys_ks,
            contexts_ks,
            audit,
            engine,
            subject_did,
        }
    }

    struct Fixture {
        _dir: tempfile::TempDir,
        _store: Store,
        keys_ks: KeyspaceHandle,
        contexts_ks: KeyspaceHandle,
        audit: vta_audit::SharedAuditSink,
        engine: crate::keys::engine::KeyEngine,
        subject_did: String,
    }

    async fn setup(context: Option<&str>) -> Fixture {
        setup_with_base(context, "m/26'/2'/0'").await
    }

    async fn resolve(
        f: &Fixture,
        auth: &AuthClaims,
        subject: &str,
    ) -> Result<HolderKeys, AppError> {
        resolve_holder_keys(
            &f.keys_ks,
            &f.contexts_ks,
            &f.engine,
            &f.audit,
            auth,
            subject,
        )
        .await
    }

    #[tokio::test]
    async fn resolves_within_an_authorised_context() {
        let f = setup(Some("acme")).await;
        let subject_did = f.subject_did.clone();
        let keys = resolve(&f, &admin_of("acme"), &subject_did)
            .await
            .expect("resolve");
        let multibase = subject_did.strip_prefix("did:key:").unwrap();
        let key_id = format!("{subject_did}#{multibase}");
        assert_eq!(keys.signer.key_id(), Some(key_id.as_str()));
        assert_eq!(
            affinidi_data_integrity::signer::Signer::verification_method(&keys.signer),
            key_id
        );
    }

    /// #1988: a P-256 holder (a credential bound to a P-256 `cnf.jwk`) signs
    /// its `kb-jwt` ES256, and the JWS verifies under the holder's own
    /// `did:key`; its consent secret is P-256 too (`ecdsa-jcs-2019`).
    #[tokio::test]
    async fn a_p256_holder_signs_its_kb_jwt_es256() {
        let f = setup_key(Some("acme"), "m/26'/2'/0'", KeyType::P256).await;
        assert!(
            f.subject_did.starts_with("did:key:zDn"),
            "{}",
            f.subject_did
        );
        let keys = resolve(&f, &admin_of("acme"), &f.subject_did)
            .await
            .expect("a P-256 holder key resolves");
        assert_eq!(keys.signer.algorithm(), "ES256");

        let jws = keys
            .signer
            .sign_jwt(
                &serde_json::json!({ "alg": "ES256", "typ": "kb+jwt" }),
                &serde_json::json!({ "aud": "did:web:verifier.example", "nonce": "n-1" }),
            )
            .unwrap();
        let payload = vta_sdk::jws::JwsKey::from_did_key(&f.subject_did)
            .unwrap()
            .verify_compact(&jws)
            .expect("the kb-jwt verifies under the holder's did:key");
        assert_eq!(payload["nonce"], "n-1");
        assert_eq!(
            vta_vault::consent::holder_suite(&keys.signer).unwrap(),
            affinidi_data_integrity::crypto_suites::CryptoSuite::EcdsaJcs2019
        );
    }

    /// The custody-held holder key signs a consent receipt under the suite its
    /// key type fixes, and the receipt's proof verifies against the subject:
    /// the DI `Signer` over `RecordKey::sign_message` is a drop-in for the raw
    /// `Secret` it replaced, for both holder key types.
    #[tokio::test]
    async fn a_custody_held_holder_key_signs_a_verifiable_consent_receipt() {
        for key_type in [KeyType::Ed25519, KeyType::P256] {
            let f = setup_key(Some("acme"), "m/26'/2'/0'", key_type.clone()).await;
            let keys = resolve(&f, &admin_of("acme"), &f.subject_did)
                .await
                .expect("resolve");
            let vault = f._store.keyspace(crate::keyspaces::VAULT).unwrap();
            let record = vta_vault::consent::create(
                &vault,
                &vta_vault::consent::ConsentGrant {
                    holder: vta_vault::consent::HolderIdentity::Subject(&f.subject_did),
                    credential_id: "cred-1",
                    verifier_did: "did:web:verifier.example",
                    purpose: "age check",
                    claims: vec!["age_over_18".into()],
                    valid_until: crate::clock::now() + std::time::Duration::from_secs(5 * 60),
                },
                &keys.signer,
            )
            .await
            .unwrap_or_else(|e| panic!("{key_type:?} signs a consent receipt: {e}"));
            record
                .verify_proof()
                .unwrap_or_else(|e| panic!("{key_type:?} receipt verifies: {e}"));
        }
    }

    /// An mdoc device key signs its COSE `DeviceAuth` ES256 through custody,
    /// and the signature verifies under the device key's own `did:key`.
    #[tokio::test]
    async fn a_custody_held_mdoc_device_key_signs_es256() {
        use affinidi_mdoc::CoseVerifier as _;
        let f = setup_key(Some("acme"), "m/26'/2'/0'", KeyType::P256).await;
        let multibase = f.subject_did.strip_prefix("did:key:").unwrap();
        let key_id = format!("{}#{multibase}", f.subject_did);
        let keys = resolve_mdoc_device_keys(
            &f.keys_ks,
            &f.contexts_ks,
            &f.engine,
            &f.audit,
            &admin_of("acme"),
            &key_id,
        )
        .await
        .expect("an mdoc device key resolves");
        assert_eq!(keys.device_did, f.subject_did);
        assert_eq!(
            affinidi_mdoc::CoseSigner::algorithm(&keys.signer),
            coset::iana::Algorithm::ES256
        );
        let signature = affinidi_mdoc::CoseSigner::sign(&keys.signer, b"device-auth").unwrap();
        let vta_sdk::jws::JwsKey::P256(sec1) =
            vta_sdk::jws::JwsKey::from_did_key(&f.subject_did).unwrap()
        else {
            panic!("a P-256 did:key");
        };
        let verifier = affinidi_mdoc::es256_cose::Es256CoseVerifier::from_bytes(&sec1).unwrap();
        assert!(verifier.verify(b"device-auth", &signature).unwrap());
    }

    #[tokio::test]
    async fn refuses_a_key_outside_the_callers_context() {
        let f = setup(Some("acme")).await;
        // The privilege boundary: an admin of `other` must NOT sign with `acme`'s key.
        let Err(err) = resolve(&f, &admin_of("other"), &f.subject_did).await else {
            panic!("expected a refusal");
        };
        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
    }

    #[tokio::test]
    async fn parent_admin_resolves_a_descendant_context_key() {
        let f = setup(Some("acme/eng")).await;
        // Folder authority (ties to hierarchical contexts): an admin of `acme`
        // reaches a key whose context is `acme/eng`.
        assert!(resolve(&f, &admin_of("acme"), &f.subject_did).await.is_ok());
    }

    #[tokio::test]
    async fn unknown_subject_is_not_found() {
        let f = setup(Some("acme")).await;
        let Err(err) = resolve(&f, &super_admin(), "did:key:zUnknownHolder").await else {
            panic!("expected a refusal");
        };
        assert!(matches!(err, AppError::NotFound(_)), "{err:?}");
    }

    /// Key custody rule 6: a record in `acme` whose path is not under
    /// `acme`'s base (a planted record) is refused even to `acme`'s own admin.
    #[tokio::test]
    async fn a_record_outside_its_contexts_base_cannot_sign() {
        let f = setup_with_base(Some("acme"), "m/26'/2'/5'").await;
        let Err(err) = resolve(&f, &admin_of("acme"), &f.subject_did).await else {
            panic!("expected a refusal");
        };
        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
    }
}
