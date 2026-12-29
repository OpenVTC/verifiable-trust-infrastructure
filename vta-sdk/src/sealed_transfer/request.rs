//! Bootstrap request: the consumer-side artifact that initiates a sealed transfer.
//!
//! Carries no secrets — only the consumer's ephemeral Ed25519 `did:key`
//! (multicodec `0xed01`), a fresh nonce, and an optional human-readable label
//! so the producer knows which request they're sealing for.
//!
//! The `client_did` ships as a `did:key:z6Mk…` string rather than a raw
//! X25519 pubkey so every public-key surface in the stack reads as a DID.
//! The producer derives the X25519 pubkey for HPKE at seal time via
//! [`affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes`]; the consumer
//! keeps the Ed25519 seed and derives the X25519 secret at open time via
//! [`affinidi_crypto::ed25519::ed25519_private_to_x25519`].
//!
//! **Version 2** adds the consumer's X-Wing (MLKEM768-X25519) encapsulation
//! key, so the producer seals under the post-quantum v2 suite. The key is 1216
//! bytes — a `did:key` over it would pass the 1,000-byte DID limit resolvers
//! enforce — so it travels beside `client_did` rather than as a DID, bound to
//! it by an Ed25519 signature over both (a recorded exception to "DIDs for
//! public keys": the binding identity is still a DID). Post-quantum design
//! note §5.3.
//!
//! **Version 3** carries an ML-KEM-1024 key (1568 bytes) in the same fields,
//! bound the same way under a domain tag of its own. The version names the
//! suite; the key's length never does.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use super::chunk::{VERSION, VERSION_V2, VERSION_V3};
use super::error::SealedTransferError;
use super::hpke::{
    MlKem1024PublicKey, XWingPublicKey, derive_mlkem1024_keypair, derive_xwing_keypair,
};
use super::{Recipient, RequestedSuite};

/// Domain tag of the signature binding a v2 request's KEM key to its
/// `client_did`. Used for nothing else.
pub const KEM_KEY_BINDING_DOMAIN_TAG: &[u8] = b"vta-sealed-transfer/v2/kem-key-binding\0";

/// Domain tag of the signature binding a v3 request's ML-KEM-1024 key to its
/// `client_did`. Used for nothing else.
pub const KEM_KEY_BINDING_DOMAIN_TAG_V3: &[u8] = b"vta-sealed-transfer/v3/kem-key-binding\0";

/// A request from a consumer to receive a sealed bundle.
///
/// JSON-serialized for offline transport. Contains no secret material.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "openapi", schema(as = SealedBootstrapRequest))]
#[serde(deny_unknown_fields)]
pub struct BootstrapRequest {
    /// Wire-format version: 1 (X25519), 2 (X-Wing) or 3 (ML-KEM-1024).
    pub version: u8,

    /// Consumer's ephemeral `did:key` (Ed25519). The producer derives the
    /// X25519 pubkey from this for the HPKE seal.
    pub client_did: String,

    /// Random 16-byte nonce, base64url-no-pad. Becomes the bundle_id under HPKE.
    pub nonce: String,

    /// Optional human-readable label (operator-visible only).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,

    /// Versions 2 and 3: the consumer's X-Wing (1216 bytes) or ML-KEM-1024
    /// (1568 bytes) encapsulation key, base64url-no-pad.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_key: Option<String>,

    /// Versions 2 and 3: the `client_did` key's Ed25519 signature,
    /// base64url-no-pad, over `KEM_KEY_BINDING_DOMAIN_TAG(_V3) || client
    /// Ed25519 key || nonce || kem_key`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem_key_proof: Option<String>,

    /// Sealed payload kinds, by their `SealedPayloadV1` tag, that this
    /// consumer can take up beyond installing what a bundle carries — today
    /// only [`ACCEPTS_CONTEXT_ADMIN_GRANT`]. Absent means none: a producer
    /// then sends what every consumer can install. Read it only through
    /// [`BootstrapRequest::accepts`], which checks [`Self::accepts_proof`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepts: Option<Vec<String>>,

    /// The `client_did` key's Ed25519 signature, base64url-no-pad, over
    /// `ACCEPTS_DOMAIN_TAG || client Ed25519 key || nonce || accepts`
    /// (each entry followed by a NUL), so a relay cannot add a declaration
    /// the consumer did not make.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepts_proof: Option<String>,
}

/// Domain tag of the signature over a request's [`BootstrapRequest::accepts`].
/// Used for nothing else.
pub const ACCEPTS_DOMAIN_TAG: &[u8] = b"vta-sealed-transfer/request-accepts/v1\0";

/// The [`BootstrapRequest::accepts`] entry declaring that the consumer can
/// take up a `context_admin_grant`: sign in with its request key and roll the
/// provisional entry over to a key of its own (`pnm bootstrap open --out`).
pub const ACCEPTS_CONTEXT_ADMIN_GRANT: &str = "context_admin_grant";

impl BootstrapRequest {
    /// Build a new request from raw Ed25519 pubkey + nonce bytes. The pubkey
    /// is encoded as a `did:key:z6Mk…` string on the wire.
    pub fn new(client_ed25519_pub: [u8; 32], nonce: [u8; 16], label: Option<String>) -> Self {
        Self {
            version: VERSION,
            client_did: affinidi_crypto::did_key::ed25519_pub_to_did_key(&client_ed25519_pub),
            nonce: BASE64.encode(nonce),
            label,
            kem_key: None,
            kem_key_proof: None,
            accepts: None,
            accepts_proof: None,
        }
    }

    /// Declare, signed by the request key, the payload kinds this consumer
    /// can take up ([`Self::accepts`]). `client_ed25519_seed` must be the seed
    /// behind `client_did`.
    pub fn declare_accepts(
        mut self,
        client_ed25519_seed: &[u8; 32],
        accepts: &[&str],
    ) -> Result<Self, SealedTransferError> {
        let signing = SigningKey::from_bytes(client_ed25519_seed);
        let ed_pub = signing.verifying_key().to_bytes();
        if ed_pub != self.decode_client_ed25519_pub()? {
            return Err(SealedTransferError::Wire(
                "the seed is not the key behind client_did".into(),
            ));
        }
        let accepts: Vec<String> = accepts.iter().map(|a| a.to_string()).collect();
        check_accepts_entries(&accepts)?;
        let proof = signing.sign(&accepts_message(&ed_pub, &self.decode_nonce()?, &accepts));
        self.accepts = Some(accepts);
        self.accepts_proof = Some(BASE64.encode(proof.to_bytes()));
        Ok(self)
    }

    /// The payload kinds this consumer declared it can take up, once the
    /// declaration's signature verifies under `client_did`. No declaration
    /// is an empty list. A declaration whose signature does not verify — or a
    /// signature without one — is an error, never read as "none": something
    /// changed the request after its consumer made it.
    pub fn accepts(&self) -> Result<Vec<String>, SealedTransferError> {
        let (accepts, proof) = match (&self.accepts, &self.accepts_proof) {
            (None, None) => return Ok(Vec::new()),
            (Some(a), Some(p)) => (a, p),
            _ => {
                return Err(SealedTransferError::Wire(
                    "accepts and accepts_proof travel together".into(),
                ));
            }
        };
        check_accepts_entries(accepts)?;
        let proof = BASE64
            .decode(proof)
            .map_err(|e| SealedTransferError::Base64(format!("accepts_proof: {e}")))?;
        let proof = Signature::from_slice(&proof)
            .map_err(|e| SealedTransferError::Wire(format!("accepts_proof: {e}")))?;
        let ed_pub = self.decode_client_ed25519_pub()?;
        let vk = VerifyingKey::from_bytes(&ed_pub)
            .map_err(|e| SealedTransferError::Wire(format!("client_did key: {e}")))?;
        vk.verify_strict(
            &accepts_message(&ed_pub, &self.decode_nonce()?, accepts),
            &proof,
        )
        .map_err(|_| {
            SealedTransferError::AssertionVerification(
                "accepts_proof does not verify under client_did".into(),
            )
        })?;
        Ok(accepts.clone())
    }

    /// Build a version 2 request from the consumer's Ed25519 seed: the X-Wing
    /// key is derived from the seed ([`derive_xwing_keypair`]) and bound to
    /// the seed's `did:key` by a signature. The consumer keeps only the seed
    /// and opens with `open_bundle_v2(&derive_xwing_keypair(seed).0, …)`.
    pub fn new_v2(client_ed25519_seed: &[u8; 32], nonce: [u8; 16], label: Option<String>) -> Self {
        let signing = SigningKey::from_bytes(client_ed25519_seed);
        let ed_pub = signing.verifying_key().to_bytes();
        let (_, kem_key) = derive_xwing_keypair(client_ed25519_seed);
        let proof = signing.sign(&kem_binding_message(&ed_pub, &nonce, &kem_key));
        Self {
            version: VERSION_V2,
            client_did: affinidi_crypto::did_key::ed25519_pub_to_did_key(&ed_pub),
            nonce: BASE64.encode(nonce),
            label,
            kem_key: Some(BASE64.encode(kem_key.as_bytes())),
            kem_key_proof: Some(BASE64.encode(proof.to_bytes())),
            accepts: None,
            accepts_proof: None,
        }
    }

    /// Build a version 3 request: as [`Self::new_v2`], with the ML-KEM-1024
    /// key [`derive_mlkem1024_keypair`] derives from the seed. The consumer
    /// opens with `open_bundle_v3(&derive_mlkem1024_keypair(seed).0, …)`.
    pub fn new_v3(client_ed25519_seed: &[u8; 32], nonce: [u8; 16], label: Option<String>) -> Self {
        let signing = SigningKey::from_bytes(client_ed25519_seed);
        let ed_pub = signing.verifying_key().to_bytes();
        let (_, kem_key) = derive_mlkem1024_keypair(client_ed25519_seed);
        let proof = signing.sign(&kem_binding_message_v3(&ed_pub, &nonce, &kem_key));
        Self {
            version: VERSION_V3,
            client_did: affinidi_crypto::did_key::ed25519_pub_to_did_key(&ed_pub),
            nonce: BASE64.encode(nonce),
            label,
            kem_key: Some(kem_key.to_wire()),
            kem_key_proof: Some(BASE64.encode(proof.to_bytes())),
            accepts: None,
            accepts_proof: None,
        }
    }

    /// The suite this request asks the producer to seal under, by its
    /// `version`: what the consumer opens the answering bundle with
    /// ([`super::open_requested_bundle`]).
    pub fn requested_suite(&self) -> Result<RequestedSuite, SealedTransferError> {
        RequestedSuite::from_version(self.version)
    }

    /// The key to seal to, and so the suite: X25519 from `client_did` for a
    /// version 1 request; for version 2, the X-Wing key once its binding
    /// signature verifies under `client_did`. A producer seals with
    /// [`super::seal_payload_to`] on what this returns, never on a key read
    /// off the request by hand.
    pub fn recipient(&self) -> Result<Recipient, SealedTransferError> {
        match self.version {
            VERSION => {
                if self.kem_key.is_some() || self.kem_key_proof.is_some() {
                    return Err(SealedTransferError::Wire(
                        "a version 1 request carries no kem_key".into(),
                    ));
                }
                Ok(Recipient::X25519(self.decode_client_x25519_pub()?))
            }
            VERSION_V2 => {
                let (Some(key), Some(proof)) = (&self.kem_key, &self.kem_key_proof) else {
                    return Err(SealedTransferError::Wire(
                        "a version 2 request needs kem_key and kem_key_proof".into(),
                    ));
                };
                let key = BASE64
                    .decode(key)
                    .map_err(|e| SealedTransferError::Base64(format!("kem_key: {e}")))?;
                let key = XWingPublicKey::from_bytes(&key)?;
                self.verify_kem_key_proof(proof, &|ed_pub, nonce| {
                    kem_binding_message(ed_pub, nonce, &key)
                })?;
                Ok(Recipient::XWing(key))
            }
            VERSION_V3 => {
                let (Some(key), Some(proof)) = (&self.kem_key, &self.kem_key_proof) else {
                    return Err(SealedTransferError::Wire(
                        "a version 3 request needs kem_key and kem_key_proof".into(),
                    ));
                };
                let key = MlKem1024PublicKey::from_wire(key)?;
                self.verify_kem_key_proof(proof, &|ed_pub, nonce| {
                    kem_binding_message_v3(ed_pub, nonce, &key)
                })?;
                Ok(Recipient::MlKem1024(key))
            }
            other => Err(SealedTransferError::UnsupportedVersion(other)),
        }
    }

    /// Check `proof`, the request's `kem_key_proof`, over the binding message
    /// `message(client Ed25519 key, nonce)` under `client_did`.
    fn verify_kem_key_proof(
        &self,
        proof: &str,
        message: &dyn Fn(&[u8; 32], &[u8; 16]) -> Vec<u8>,
    ) -> Result<(), SealedTransferError> {
        let proof = BASE64
            .decode(proof)
            .map_err(|e| SealedTransferError::Base64(format!("kem_key_proof: {e}")))?;
        let proof = Signature::from_slice(&proof)
            .map_err(|e| SealedTransferError::Wire(format!("kem_key_proof: {e}")))?;
        let ed_pub = self.decode_client_ed25519_pub()?;
        let vk = VerifyingKey::from_bytes(&ed_pub)
            .map_err(|e| SealedTransferError::Wire(format!("client_did key: {e}")))?;
        vk.verify_strict(&message(&ed_pub, &self.decode_nonce()?), &proof)
            .map_err(|_| {
                SealedTransferError::AssertionVerification(
                    "kem_key_proof does not verify under client_did".into(),
                )
            })
    }

    /// Decode the embedded `did:key` back to its raw 32-byte Ed25519 public key.
    pub fn decode_client_ed25519_pub(&self) -> Result<[u8; 32], SealedTransferError> {
        affinidi_crypto::did_key::did_key_to_ed25519_pub(&self.client_did)
            .map_err(|e| SealedTransferError::Wire(format!("client_did: {e}")))
    }

    /// Decode the embedded `did:key` and derive the X25519 public key used as
    /// the HPKE recipient. Producers should call this rather than working
    /// with the Ed25519 pubkey directly.
    pub fn decode_client_x25519_pub(&self) -> Result<[u8; 32], SealedTransferError> {
        let ed = self.decode_client_ed25519_pub()?;
        affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&ed)
            .map_err(|e| SealedTransferError::Wire(format!("client_did X25519 derivation: {e}")))
    }

    /// Decode the embedded nonce.
    pub fn decode_nonce(&self) -> Result<[u8; 16], SealedTransferError> {
        let raw = BASE64
            .decode(&self.nonce)
            .map_err(|e| SealedTransferError::Base64(e.to_string()))?;
        raw.try_into()
            .map_err(|_| SealedTransferError::Wire("nonce must be 16 bytes".into()))
    }
}

/// What a v2 request's `kem_key_proof` signs.
fn kem_binding_message(ed_pub: &[u8; 32], nonce: &[u8; 16], kem_key: &XWingPublicKey) -> Vec<u8> {
    let mut msg = Vec::with_capacity(KEM_KEY_BINDING_DOMAIN_TAG.len() + 32 + 16 + 1216);
    msg.extend_from_slice(KEM_KEY_BINDING_DOMAIN_TAG);
    msg.extend_from_slice(ed_pub);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(kem_key.as_bytes());
    msg
}

/// The bytes a v3 request's `kem_key_proof` signs.
fn kem_binding_message_v3(
    ed_pub: &[u8; 32],
    nonce: &[u8; 16],
    kem_key: &MlKem1024PublicKey,
) -> Vec<u8> {
    let mut msg = Vec::with_capacity(KEM_KEY_BINDING_DOMAIN_TAG_V3.len() + 32 + 16 + 1568);
    msg.extend_from_slice(KEM_KEY_BINDING_DOMAIN_TAG_V3);
    msg.extend_from_slice(ed_pub);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(kem_key.as_bytes());
    msg
}

/// Entries are payload tags: short, lowercase, `_`-separated, never a NUL.
fn check_accepts_entries(accepts: &[String]) -> Result<(), SealedTransferError> {
    if accepts.len() > 16 {
        return Err(SealedTransferError::Wire(
            "accepts: at most 16 entries".into(),
        ));
    }
    for a in accepts {
        if a.is_empty()
            || a.len() > 64
            || !a
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b == b'_' || b.is_ascii_digit())
        {
            return Err(SealedTransferError::Wire(format!(
                "accepts: `{a}` is not a payload tag"
            )));
        }
    }
    Ok(())
}

/// What a request's `accepts_proof` signs.
fn accepts_message(ed_pub: &[u8; 32], nonce: &[u8; 16], accepts: &[String]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(ACCEPTS_DOMAIN_TAG.len() + 48 + accepts.len() * 24);
    msg.extend_from_slice(ACCEPTS_DOMAIN_TAG);
    msg.extend_from_slice(ed_pub);
    msg.extend_from_slice(nonce);
    for a in accepts {
        msg.extend_from_slice(a.as_bytes());
        msg.push(0);
    }
    msg
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sealed_transfer::generate_ed25519_keypair;

    /// The declaration is signed by the request key: it round-trips, a relay
    /// cannot add or change one, and no declaration reads as none.
    #[test]
    fn the_accepts_declaration_is_bound_to_the_request_key() {
        let (seed, req) = v2();
        assert!(req.accepts().unwrap().is_empty(), "absent is none");
        let declared = req
            .clone()
            .declare_accepts(&seed, &[ACCEPTS_CONTEXT_ADMIN_GRANT])
            .unwrap();
        let json = serde_json::to_string(&declared).unwrap();
        let back: BootstrapRequest = serde_json::from_str(&json).unwrap();
        assert_eq!(back.accepts().unwrap(), vec![ACCEPTS_CONTEXT_ADMIN_GRANT]);
        assert!(back.recipient().is_ok(), "the seal key is unaffected");

        // Added by a relay, without the request key.
        let (other_seed, _) = generate_ed25519_keypair();
        assert!(req.clone().declare_accepts(&other_seed, &["x"]).is_err());
        let mut forged = req.clone();
        forged.accepts = Some(vec![ACCEPTS_CONTEXT_ADMIN_GRANT.into()]);
        forged.accepts_proof = declared.accepts_proof.clone();
        forged.nonce = BASE64.encode([1u8; 16]);
        assert!(
            forged.accepts().is_err(),
            "a proof does not move between requests"
        );
        let mut changed = declared.clone();
        changed.accepts = Some(vec!["admin_credential".into()]);
        assert!(changed.accepts().is_err());
        let mut half = declared.clone();
        half.accepts_proof = None;
        assert!(half.accepts().is_err());
    }

    /// An older producer's request (no declaration) still parses, and a
    /// declaration also works on a version 1 request.
    #[test]
    fn a_v1_request_can_declare_and_an_old_one_still_parses() {
        let (seed, ed) = generate_ed25519_keypair();
        let req = BootstrapRequest::new(ed, [1u8; 16], None)
            .declare_accepts(&seed, &[ACCEPTS_CONTEXT_ADMIN_GRANT])
            .unwrap();
        assert_eq!(req.accepts().unwrap().len(), 1);
        let old = r#"{"version":1,"client_did":"did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK","nonce":"AAAAAAAAAAAAAAAAAAAAAA"}"#;
        let old: BootstrapRequest = serde_json::from_str(old).unwrap();
        assert!(old.accepts().unwrap().is_empty());
    }

    fn v2() -> (zeroize::Zeroizing<[u8; 32]>, BootstrapRequest) {
        let (seed, _) = generate_ed25519_keypair();
        let req = BootstrapRequest::new_v2(&seed, [9u8; 16], None);
        (seed, req)
    }

    #[test]
    fn a_v2_request_names_the_seeds_xwing_key() {
        let (seed, req) = v2();
        let json = serde_json::to_string(&req).unwrap();
        let back: BootstrapRequest = serde_json::from_str(&json).unwrap();
        let Recipient::XWing(key) = back.recipient().unwrap() else {
            panic!("version 2 names an X-Wing key")
        };
        assert_eq!(key, derive_xwing_keypair(&seed).1);
    }

    #[test]
    fn a_v1_request_names_the_x25519_key() {
        let (_, ed) = generate_ed25519_keypair();
        let req = BootstrapRequest::new(ed, [1u8; 16], None);
        assert!(matches!(req.recipient().unwrap(), Recipient::X25519(_)));
    }

    /// A relay that swaps in its own KEM key cannot sign for `client_did`.
    #[test]
    fn a_substituted_kem_key_is_refused() {
        let (_, mut req) = v2();
        let (_, theirs) = crate::sealed_transfer::generate_xwing_keypair();
        req.kem_key = Some(BASE64.encode(theirs.as_bytes()));
        assert!(matches!(
            req.recipient(),
            Err(SealedTransferError::AssertionVerification(_))
        ));
    }

    /// The proof binds the nonce: lifted onto another request it fails.
    #[test]
    fn a_proof_moved_to_another_nonce_is_refused() {
        let (_, mut req) = v2();
        req.nonce = BASE64.encode([8u8; 16]);
        assert!(req.recipient().is_err());
    }

    #[test]
    fn a_v2_request_without_its_key_or_a_v1_with_one_is_refused() {
        let (_, mut req) = v2();
        req.kem_key_proof = None;
        assert!(req.recipient().is_err());
        let (_, mut req) = v2();
        req.version = VERSION;
        assert!(req.recipient().is_err());
        let (_, mut req) = v2();
        req.version = 4;
        assert!(matches!(
            req.recipient(),
            Err(SealedTransferError::UnsupportedVersion(4))
        ));
    }

    #[test]
    fn a_v3_request_names_the_seeds_mlkem1024_key() {
        let (seed, _) = generate_ed25519_keypair();
        let req = BootstrapRequest::new_v3(&seed, [9u8; 16], None);
        let back: BootstrapRequest =
            serde_json::from_str(&serde_json::to_string(&req).unwrap()).unwrap();
        let Recipient::MlKem1024(key) = back.recipient().unwrap() else {
            panic!("version 3 names an ML-KEM-1024 key")
        };
        assert_eq!(key, derive_mlkem1024_keypair(&seed).1);
    }

    /// The version names the suite. A v3 key under version 2, a v2 key under
    /// version 3, or a v2 proof replayed onto a v3 request is refused, never
    /// sealed under whichever suite the key's length suggests.
    #[test]
    fn v3_keys_and_proofs_do_not_cross_versions() {
        let (seed, _) = generate_ed25519_keypair();
        let mut req = BootstrapRequest::new_v3(&seed, [9u8; 16], None);
        req.version = VERSION_V2;
        assert!(req.recipient().is_err());
        let mut req = BootstrapRequest::new_v2(&seed, [9u8; 16], None);
        req.version = VERSION_V3;
        assert!(req.recipient().is_err());
        let v2 = BootstrapRequest::new_v2(&seed, [9u8; 16], None);
        let mut req = BootstrapRequest::new_v3(&seed, [9u8; 16], None);
        req.kem_key_proof = v2.kem_key_proof;
        assert!(matches!(
            req.recipient(),
            Err(SealedTransferError::AssertionVerification(_))
        ));
    }
}
