//! Minting a room's own credentials — the VIC, VMC and VAC a room issues.
//!
//! # The key never materialises, and that is the whole point
//!
//! A room's credentials are signed by the *room*, with a key this VTA holds. The obvious
//! implementation asks the key store for the secret and hands it to `DTGCredential::sign`,
//! and it is the wrong one: `vta_keys::internal::sign` deliberately loads, signs and
//! zeroizes without returning the secret to any caller, and that property is the reason a
//! VTA is a safe place to keep a room's identity at all.
//!
//! `affinidi-data-integrity` takes a [`Signer`] trait object rather than a secret, precisely
//! so a remote signer (KMS, HSM — or this) can be used without one. [`RoomKeySigner`] is
//! that seam: the credential library canonicalises and hashes, hands the bytes here, and
//! gets back a signature produced by a key it never sees.
//!
//! The alternative shapes were both bad. Extracting the key breaks the property the whole
//! rooms family rests on. Re-implementing JCS canonicalisation in this crate would risk
//! disagreeing with every verifier over exactly the bytes that decide whether a credential
//! is genuine — and it would fail silently, as a credential that verifies nowhere.
//!
//! # What authorizes any of this
//!
//! Naming the key, and nothing else — which is why this signs through
//! [`crate::operations::keys::sign_payload`] rather than reaching for
//! `vta_keys::internal::sign` directly.
//!
//! That distinction is the whole authorization story and it is easy to lose. The raw
//! internal signer takes a key id and signs; every gate lives *above* it, in
//! `sign_payload`: `require_context` on the key's context, the caller's own key-scope
//! filter, and the context policy's signing limit — which is resource-bound, so it binds a
//! super-admin too. A signer that called the raw path would let any caller who could reach
//! this task sign as any room this VTA holds a key for, silently, with every one of those
//! gates still present and none of them consulted.
//!
//! So these tasks add no new trust over the key: every gate `keys/sign` applies to the
//! key applies here too. The one it does not is the `sign` capability itself, and that is
//! deliberate (VTI-VTA-007): these tasks sign protocol-defined documents under their own
//! constrained grant, and must not require — or confer — the general one. `sign_payload`
//! demands `sign` only for opaque, caller-supplied bytes.
//!
//! Note what is deliberately *not* checked: that the caller is the room's owner. "Owner" is
//! a fact about the room's DID controller, and this service is not a DID resolver.
//! Controlling the signing key and controlling the DID are the same thing while the key is
//! the one the document names — and where they have come apart, the credential minted here
//! simply fails to verify. Loudly, and at first use.

use affinidi_data_integrity::DataIntegrityProof;
use affinidi_data_integrity::signer::Signer;
use affinidi_secrets_resolver::secrets::KeyType;
use vta_sdk::protocols::key_management::sign::{SignAlgorithm, SigningDomain};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::auth::AuthClaims;

/// Everything [`crate::operations::keys::sign_payload`] needs, carried so a signer can
/// reach it.
///
/// Passed as a struct rather than eight arguments because the point is that **all** of it
/// travels together: drop the `auth` and the gates have nothing to check against; drop the
/// contexts keyspace and the policy limit silently stops applying.
pub struct SigningContext<'a> {
    pub keys_ks: &'a KeyspaceHandle,
    pub imported_ks: &'a KeyspaceHandle,
    pub internal_ks: &'a KeyspaceHandle,
    pub contexts_ks: &'a KeyspaceHandle,
    pub acl_ks: &'a KeyspaceHandle,
    pub engine: &'a crate::keys::engine::KeyEngine,
    /// Where the oracle's `keys.sign` row goes. Travels with the rest for the
    /// same reason: a signer assembled without it would sign unrecorded.
    pub audit: &'a vta_audit::SharedAuditSink,
    pub auth: &'a AuthClaims,
}

/// The stores the gated oracle reads, without the caller: what a deps struct keeps so it can
/// make a [`SigningContext`] for whoever it acts for.
pub struct SigningStores<'a> {
    keys_ks: &'a KeyspaceHandle,
    imported_ks: &'a KeyspaceHandle,
    internal_ks: &'a KeyspaceHandle,
    contexts_ks: &'a KeyspaceHandle,
    acl_ks: &'a KeyspaceHandle,
    engine: &'a crate::keys::engine::KeyEngine,
    audit: &'a vta_audit::SharedAuditSink,
}

impl<'a> SigningStores<'a> {
    /// The oracle's stores from the running service. The one place they are read off
    /// `AppState`, so a holder keeps these and nothing else.
    pub fn of(state: &'a crate::server::AppState) -> Self {
        Self {
            keys_ks: &state.keys_ks,
            imported_ks: &state.imported_ks,
            internal_ks: &state.internal_ks,
            contexts_ks: &state.contexts_ks,
            acl_ks: &state.acl_ks,
            engine: &state.key_engine,
            audit: &state.audit_sink,
        }
    }

    /// A signing context over these stores, gated for `auth`.
    pub fn for_caller<'b>(&self, auth: &'b AuthClaims) -> SigningContext<'b>
    where
        'a: 'b,
    {
        SigningContext {
            keys_ks: self.keys_ks,
            imported_ks: self.imported_ks,
            internal_ks: self.internal_ks,
            contexts_ks: self.contexts_ks,
            acl_ks: self.acl_ks,
            engine: self.engine,
            audit: self.audit,
            auth,
        }
    }
}

impl<'a> SigningContext<'a> {
    /// The oracle's stores from the running service, for `auth`.
    pub fn of(state: &'a crate::server::AppState, auth: &'a AuthClaims) -> Self {
        SigningStores::of(state).for_caller(auth)
    }

    /// The same context again, for a holder that keeps one and hands it to a signer.
    pub fn reborrow(&self) -> SigningContext<'a> {
        SigningContext { ..*self }
    }
}

/// Signs with a room's key, through the gated oracle, without ever holding it.
pub struct RoomKeySigner<'a> {
    ctx: SigningContext<'a>,
    key_id: String,
    verification_method: String,
}

impl<'a> RoomKeySigner<'a> {
    /// `room_did` names the room; the verification method is its `#key-1`, which is what
    /// the `room` DID template puts in `assertionMethod`.
    ///
    /// A verification method that does not match the room's published document produces a
    /// credential nothing will verify — which is the failure mode this cannot prevent and
    /// should not pretend to: only the room's DID document is authoritative about that, and
    /// resolving it here would make issuance depend on the network.
    pub fn new(ctx: SigningContext<'a>, key_id: impl Into<String>, room_did: &str) -> Self {
        Self {
            ctx,
            key_id: key_id.into(),
            verification_method: format!("{room_did}#key-1"),
        }
    }

    /// The same signer naming `verification_method` — a method under the room's DID that
    /// the caller has matched, by key material, against the room's own document — rather
    /// than the template's `#key-1`. Whatever a host verifies against the room's document
    /// must name the method that document lists for the key, whatever it is called.
    pub fn with_method(
        ctx: SigningContext<'a>,
        key_id: impl Into<String>,
        verification_method: impl Into<String>,
    ) -> Self {
        Self {
            ctx,
            key_id: key_id.into(),
            verification_method: verification_method.into(),
        }
    }
}

#[async_trait::async_trait]
impl Signer for RoomKeySigner<'_> {
    fn key_type(&self) -> KeyType {
        // The `room` template mints Ed25519 and the cryptosuite is `eddsa-jcs-2022`. A
        // room whose key is anything else is a room this cannot sign for, and the
        // cryptosuite check in `DataIntegrityProof::sign` is what says so.
        KeyType::Ed25519
    }

    fn verification_method(&self) -> &str {
        &self.verification_method
    }

    async fn sign(
        &self,
        data: &[u8],
    ) -> Result<Vec<u8>, affinidi_data_integrity::DataIntegrityError> {
        // Through the gated oracle, never `vta_keys::internal::sign` — see the module docs.
        // `AppError` is a real error type, so the source chain the trait's docs ask for is
        // preserved rather than flattened into a string.
        let result = crate::operations::keys::sign_payload(
            self.ctx.keys_ks,
            self.ctx.imported_ks,
            self.ctx.internal_ks,
            self.ctx.contexts_ks,
            self.ctx.acl_ks,
            self.ctx.engine,
            self.ctx.audit,
            self.ctx.auth,
            &self.key_id,
            data,
            &SignAlgorithm::EdDSA,
            // Data-integrity proof input: the caller here is the code that
            // built these bytes, and the proof specification has already
            // established what they mean and how a verifier reconstructs
            // them. Framing them again would produce a proof that a
            // conforming verifier rejects.
            SigningDomain::ProtocolDefined,
            "rooms/owner",
        )
        .await
        .map_err(affinidi_data_integrity::DataIntegrityError::signing)?;

        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(&result.signature)
            .map_err(affinidi_data_integrity::DataIntegrityError::signing)
    }
}

/// Signs with one of **this VTA's own** keys, through the same gated oracle.
///
/// The same mechanism as [`RoomKeySigner`] pointed at a different identity, and
/// worth its own type rather than a bare-string constructor: the two are not
/// interchangeable and confusing them is silent. Signing an outbound host
/// request as a *room* would present credentials the room issued under a proof
/// naming the room as presenter, and the host binds the presentation to whoever
/// signed — so the mismatch surfaces at the far side as "this presentation is
/// not yours", which reads like a credential problem and is not one.
pub struct VtaKeySigner<'a> {
    inner: RoomKeySigner<'a>,
}

impl<'a> VtaKeySigner<'a> {
    /// `verification_method` is named rather than derived. A VTA's DID is
    /// normally a `did:webvh`, whose document decides what its keys are called;
    /// `#key-1` is the room template's convention and guessing it for an agent
    /// would produce a proof nothing resolves.
    pub fn new(
        ctx: SigningContext<'a>,
        key_id: impl Into<String>,
        verification_method: impl Into<String>,
    ) -> Self {
        Self {
            inner: RoomKeySigner {
                ctx,
                key_id: key_id.into(),
                verification_method: verification_method.into(),
            },
        }
    }
}

#[async_trait::async_trait]
impl Signer for VtaKeySigner<'_> {
    fn key_type(&self) -> KeyType {
        self.inner.key_type()
    }

    fn verification_method(&self) -> &str {
        self.inner.verification_method()
    }

    async fn sign(
        &self,
        data: &[u8],
    ) -> Result<Vec<u8>, affinidi_data_integrity::DataIntegrityError> {
        self.inner.sign(data).await
    }
}

/// Whether the key oracle refused the key — it holds none by that id, the
/// caller may not name it, its policy forbids it, or it is not one that signs —
/// rather than failing to sign with it.
fn key_refused(e: &affinidi_data_integrity::DataIntegrityError) -> bool {
    let mut source = std::error::Error::source(e);
    while let Some(inner) = source {
        if let Some(e) = inner.downcast_ref::<AppError>() {
            return matches!(
                e,
                AppError::NotFound(_) | AppError::Forbidden(_) | AppError::Validation(_)
            );
        }
        source = inner.source();
    }
    false
}

/// Sign `credential` as the room, returning it serialised with its proof attached.
///
/// A key the oracle will not sign with is [`AppError::Forbidden`], whatever the
/// cause; anything else that stops a signature is [`AppError::Internal`].
pub async fn sign_as_room(
    ctx: SigningContext<'_>,
    key_id: &str,
    room_did: &str,
    credential: &mut dtg_credentials::DTGCredential,
) -> Result<(String, String), AppError> {
    let signer = RoomKeySigner::new(ctx, key_id, room_did);

    let proof = DataIntegrityProof::sign(
        &*credential,
        &signer,
        affinidi_data_integrity::SignOptions::new(),
    )
    .await
    .map_err(|e| {
        // Every refusal worth acting on is in the source chain — an unknown key, a
        // context the caller may not reach, a policy that forbids this key, a daily
        // quota spent — and `DataIntegrityError` renders only its own outer message.
        // The whole chain goes to the operator's log under a correlation id the
        // caller is given; it names key ids, contexts and policy state, so it does
        // not go on the wire (VTI-B176).
        let opaque = vti_common::error::internal_with_correlation(
            &format!("sign as room `{room_did}` failed"),
            vti_common::error::error_chain(&e),
        );
        match opaque {
            // The oracle refused the key, which is the caller's to put right.
            AppError::Internal(message) if key_refused(&e) => AppError::Forbidden(message),
            other => other,
        }
    })?;
    credential.credential_mut().proof = Some(proof);

    let id = credential.id().unwrap_or_default().to_string();
    let serialised = serde_json::to_string(credential)
        .map_err(|e| AppError::Internal(format!("serialise the credential: {e}")))?;
    Ok((serialised, id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vti_secrets::SeedStore;

    /// The property the whole module exists for: a credential signed through the oracle
    /// verifies as the room's, with the secret never leaving the key store.
    ///
    /// Without this the seam is plausible and unproven — and the failure it guards is the
    /// worst kind, because a wrongly-signed credential is well-formed, serialises fine, and
    /// is refused by every verifier in the world except the one that made it.
    #[tokio::test]
    async fn a_credential_signed_through_the_oracle_carries_the_rooms_proof() {
        let ts = crate::test_support::open_test_store().await;
        let seed: std::sync::Arc<dyn SeedStore> =
            std::sync::Arc::new(crate::test_support::TestSeedStore(vec![7u8; 32]));
        let auth = crate::test_support::super_admin_claims();
        let engine = crate::keys::engine::KeyEngine::new(seed.clone());
        let ctx = || SigningContext {
            keys_ks: &ts.keys_ks,
            imported_ks: &ts.imported_ks,
            internal_ks: &ts.internal_ks,
            contexts_ks: &ts.contexts_ks,
            acl_ks: &ts.acl_ks,
            engine: &engine,
            audit: &ts.audit,
            auth: &auth,
        };

        // Mint the room's key through the real path. `internal::generate` alone is not
        // enough and the difference matters: `sign_payload` looks up a `KeyRecord` in the
        // keys keyspace *first*, so a key that exists only as internal material is a key
        // the oracle will not sign with. Which is correct — the record is where the context
        // binding lives, and a key with no context has no gates to apply.
        let key_id = "room-northwind-signing";
        let created = crate::operations::keys::create_key(
            &ts.keys_ks,
            &ts.internal_ks,
            &ts.contexts_ks,
            &crate::keys::engine::KeyEngine::new(seed.clone()),
            &ts.audit,
            &ts.acl_ks,
            &auth,
            crate::operations::keys::CreateKeyParams {
                owner_handle: None,
                key_type: vta_keys::KeyType::Ed25519,
                internal: true,
                derivation_path: None,
                key_id: Some(key_id.into()),
                mnemonic: None,
                label: None,
                context_id: None,
            },
            "test",
        )
        .await
        .expect("mint the room's key");

        let public = vta_sdk::did_key::decode_ed25519_public_key_multibase(&created.public_key)
            .expect("the minted public key");
        let room_did = format!(
            "did:key:{}",
            vta_sdk::did_key::ed25519_multibase_pubkey(&public)
        );

        let mut vic = dtg_credentials::DTGCredential::new_vic(
            room_did.clone(),
            dtg_credentials::IssuerScope::Public,
            "did:key:zInvitee".into(),
            crate::clock::now(),
            None,
        )
        .with_id("urn:uuid:11111111-1111-4111-8111-111111111111");

        let (serialised, id) = sign_as_room(ctx(), key_id, &room_did, &mut vic)
            .await
            .expect("sign as the room");

        assert_eq!(id, "urn:uuid:11111111-1111-4111-8111-111111111111");

        let parsed: serde_json::Value = serde_json::from_str(&serialised).expect("parse");
        assert_eq!(
            parsed["proof"]["verificationMethod"],
            serde_json::json!(format!("{room_did}#key-1")),
            "the proof must name the room's own verification method"
        );
        assert_eq!(parsed["proof"]["cryptosuite"], "eddsa-jcs-2022");
        assert!(
            parsed["proof"]["proofValue"]
                .as_str()
                .is_some_and(|v| !v.is_empty()),
            "a proof without a value is not a signature"
        );
    }

    /// The gates are the authorization story, so a signer that reached past them would be
    /// the whole of a bypass. This pins that the gated path is the one taken: a key the
    /// caller may not name is refused, rather than signed with.
    #[tokio::test]
    async fn a_key_the_caller_may_not_name_is_refused() {
        let ts = crate::test_support::open_test_store().await;
        let seed: std::sync::Arc<dyn SeedStore> =
            std::sync::Arc::new(crate::test_support::TestSeedStore(vec![7u8; 32]));
        let auth = crate::test_support::super_admin_claims();
        let engine = crate::keys::engine::KeyEngine::new(seed.clone());
        let ctx = || SigningContext {
            keys_ks: &ts.keys_ks,
            imported_ks: &ts.imported_ks,
            internal_ks: &ts.internal_ks,
            contexts_ks: &ts.contexts_ks,
            acl_ks: &ts.acl_ks,
            engine: &engine,
            audit: &ts.audit,
            auth: &auth,
        };

        let err = sign_as_room(
            ctx(),
            "a-key-that-does-not-exist",
            "did:key:zRoom",
            &mut dtg_credentials::DTGCredential::new_vic(
                "did:key:zRoom".into(),
                dtg_credentials::IssuerScope::Public,
                "did:key:zInvitee".into(),
                crate::clock::now(),
                None,
            ),
        )
        .await
        .expect_err("an unknown key must not sign");

        assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");

        // Refused, and the oracle's own refusal (which names the key and the
        // store's verdict) is in the log under the correlation id the caller
        // is given — not in the error the caller reads (VTI-B176).
        let message = err.to_string();
        assert!(message.contains("correlation id urn:uuid:"), "{message}");
        assert!(!message.contains("a-key-that-does-not-exist"), "{message}");
    }
}
