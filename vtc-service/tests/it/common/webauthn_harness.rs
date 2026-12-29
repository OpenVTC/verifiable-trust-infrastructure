//! Deterministic soft authenticator for WebAuthn integration tests.
//!
//! Implements **M0.5.0** of the VTC MVP Phase 0 plan. The harness
//! produces real CTAP attestation objects + COSE OKP-Ed25519 public
//! keys that the relying party can parse, so route-level integration
//! tests can drive a complete register + authenticate ceremony
//! without a browser.
//!
//! ## Why we ship our own instead of `webauthn-authenticator-rs::SoftPasskey`
//!
//! The upstream `SoftPasskey` (`webauthn-authenticator-rs` 0.5)
//! generates ES256/EC keys only — its key-generation code is
//! hard-coded to `openssl::ec`. VTC's install flow demands EdDSA
//! (spec §4.2: the passkey's COSE public key projects directly into
//! a `did:key`), so we need an authenticator that produces COSE OKP
//! Ed25519 credentials. This module is ~250 lines of CTAP-format
//! encoding on top of `ed25519-dalek` — small enough to ship and
//! understand in tree.
//!
//! ## Scope
//!
//! - Format: WebAuthn CTAP 2 "none" attestation. No attestation
//!   signature, no `attStmt`. Sufficient because the relying party's
//!   `start_passkey_registration` uses
//!   `AttestationConveyancePreference::None`.
//! - Algorithm: EdDSA only. `register()` panics if the challenge's
//!   `pub_key_cred_params` doesn't include `alg == -8` — the very
//!   contract `vtc_service::webauthn::start_eddsa_passkey_registration`
//!   enforces.
//! - Resident-key / discoverable-credential semantics are out of
//!   scope (start_passkey_registration sets
//!   `require_resident_key = false`).
//!
//! ## Encoding references
//!
//! - <https://www.w3.org/TR/webauthn-3/#attestation-object>
//! - <https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data>
//! - <https://datatracker.ietf.org/doc/html/rfc8152#section-13>
//!   (COSE Key — OKP)

use std::collections::HashMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use vti_passkey::webauthn::{
    AuthenticatorAssertionResponseRaw, AuthenticatorAttestationResponseRaw,
};
use vti_passkey::webauthn::{
    Base64UrlData, CreationChallengeResponse, PublicKeyCredential, RegisterPublicKeyCredential,
    RequestChallengeResponse,
};

/// Flags byte: User Present.
const FLAG_UP: u8 = 0x01;
/// Flags byte: User Verified.
const FLAG_UV: u8 = 0x04;
/// Flags byte: Attested Credential Data present.
const FLAG_AT: u8 = 0x40;

/// COSE algorithm identifier for EdDSA.
const COSE_ALG_EDDSA: i64 = -8;

/// Pinned AAGUID for the harness — distinctive enough to spot in
/// debug output without colliding with any real authenticator's
/// identifier.
const HARNESS_AAGUID: [u8; 16] = *b"vtc-soft-eddsa\0\0";

/// Soft Ed25519 authenticator. Owns the credentials it mints; pass
/// `&mut self` to `register()` to add a new one, `&mut self` to
/// `authenticate()` to sign + bump the per-credential counter.
pub struct SoftEd25519Authenticator {
    credentials: HashMap<Vec<u8>, CredentialEntry>,
}

struct CredentialEntry {
    signing_key: CredentialKey,
    sign_count: u32,
}

/// The key a soft credential signs with.
enum CredentialKey {
    Ed25519(SigningKey),
    P256(p256::ecdsa::SigningKey),
}

impl CredentialKey {
    /// A WebAuthn assertion signature over `msg`: raw Ed25519, or DER ECDSA.
    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        match self {
            Self::Ed25519(k) => k.sign(msg).to_bytes().to_vec(),
            Self::P256(k) => {
                use p256::ecdsa::signature::Signer as _;
                let sig: p256::ecdsa::Signature = k.sign(msg);
                sig.to_der().as_bytes().to_vec()
            }
        }
    }
}

impl Default for SoftEd25519Authenticator {
    fn default() -> Self {
        Self::new()
    }
}

impl SoftEd25519Authenticator {
    pub fn new() -> Self {
        Self {
            credentials: HashMap::new(),
        }
    }

    /// Process a [`CreationChallengeResponse`] and return a fake
    /// [`RegisterPublicKeyCredential`] plus the Ed25519 verifying-key
    /// bytes (32 bytes) of the credential just minted. The
    /// verifying-key bytes are what consumers project into a `did:key`.
    ///
    /// Asserts the challenge advertises EdDSA in
    /// `pubKeyCredParams` — `vtc_service::webauthn::start_eddsa_passkey_registration`
    /// is the only sanctioned producer of these challenges, and it
    /// always restricts to `[{public-key, -8}]`. Other test code that
    /// drives the upstream-default challenge directly will trip this
    /// panic, which is the intended failure mode.
    pub fn register(
        &mut self,
        ccr: &CreationChallengeResponse,
        origin: &str,
    ) -> (RegisterPublicKeyCredential, [u8; 32]) {
        let cred_params = &ccr.public_key.pub_key_cred_params;
        assert!(
            cred_params.iter().any(|p| p.alg == COSE_ALG_EDDSA),
            "soft authenticator only produces EdDSA credentials but challenge advertises {cred_params:?}",
        );

        // Deterministic seed: SHA-256 of the challenge bytes + the
        // RP id. Tests that want distinct credentials for the same
        // challenge can mutate either side; the default gives a
        // stable, reproducible key per ceremony.
        let mut seed_input = Vec::new();
        seed_input.extend_from_slice(ccr.public_key.challenge.as_ref());
        seed_input.extend_from_slice(ccr.public_key.rp.id.as_bytes());
        seed_input.extend_from_slice(b"soft-eddsa-seed/v1");
        let seed: [u8; 32] = Sha256::digest(&seed_input).into();
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key().to_bytes();

        // 16-byte credential ID — short enough to look like a passkey
        // synced credential, deterministic for reproducibility.
        let mut cred_id_input = Vec::new();
        cred_id_input.extend_from_slice(&verifying_key);
        cred_id_input.extend_from_slice(b"cred-id/v1");
        let cred_id = Sha256::digest(&cred_id_input)[..16].to_vec();

        let client_data_json =
            client_data_json("webauthn.create", ccr.public_key.challenge.as_ref(), origin);

        let auth_data = authenticator_data(
            &ccr.public_key.rp.id,
            FLAG_UP | FLAG_UV | FLAG_AT,
            0,
            Some(AttestedCredentialData {
                aaguid: &HARNESS_AAGUID,
                credential_id: &cred_id,
                cose_public_key: &cose_okp_ed25519(&verifying_key),
            }),
        );

        let attestation_object = attestation_object_none(&auth_data);

        self.credentials.insert(
            cred_id.clone(),
            CredentialEntry {
                signing_key: CredentialKey::Ed25519(signing_key),
                sign_count: 0,
            },
        );

        let credential = RegisterPublicKeyCredential {
            id: B64.encode(&cred_id),
            raw_id: Base64UrlData::from(cred_id),
            response: AuthenticatorAttestationResponseRaw {
                attestation_object: Base64UrlData::from(attestation_object),
                client_data_json: Base64UrlData::from(client_data_json),
                transports: None,
            },
            type_: "public-key".to_string(),
            extensions: Default::default(),
        };

        (credential, verifying_key)
    }

    /// [`Self::register`], but under the credential id `cred_id` — what an
    /// authenticator controlled by an attacker can claim, since credential
    /// ids are public. A fresh Ed25519 key, owned by this authenticator.
    pub fn register_with_id(
        &mut self,
        ccr: &CreationChallengeResponse,
        origin: &str,
        cred_id: &[u8],
    ) -> RegisterPublicKeyCredential {
        let seed: [u8; 32] = Sha256::digest(
            [
                ccr.public_key.challenge.as_ref(),
                cred_id,
                b"soft-eddsa-seed/id",
            ]
            .concat(),
        )
        .into();
        let signing_key = SigningKey::from_bytes(&seed);
        let cose = cose_okp_ed25519(&signing_key.verifying_key().to_bytes());
        let credential = self.attest(ccr, origin, cred_id, &cose);
        self.credentials.insert(
            cred_id.to_vec(),
            CredentialEntry {
                signing_key: CredentialKey::Ed25519(signing_key),
                sign_count: 0,
            },
        );
        credential
    }

    /// Process a [`RequestChallengeResponse`] and produce a signed
    /// [`PublicKeyCredential`] for one of the credentials this
    /// authenticator owns. Increments the credential's `sign_count`
    /// on success.
    ///
    /// Picks the first credential in `allowCredentials` that this
    /// authenticator owns. Panics if none match — a programming bug
    /// in the calling test.
    pub fn authenticate(
        &mut self,
        rcr: &RequestChallengeResponse,
        origin: &str,
    ) -> PublicKeyCredential {
        self.assert_with_flags(rcr, origin, FLAG_UP | FLAG_UV)
    }

    /// As [`Self::authenticate`], but the authenticator reports the user
    /// **present and not verified** — a touch with no PIN or biometric. For
    /// tests that a relying party demanding a human gesture refuses it.
    #[allow(dead_code)]
    pub fn authenticate_without_uv(
        &mut self,
        rcr: &RequestChallengeResponse,
        origin: &str,
    ) -> PublicKeyCredential {
        self.assert_with_flags(rcr, origin, FLAG_UP)
    }

    fn assert_with_flags(
        &mut self,
        rcr: &RequestChallengeResponse,
        origin: &str,
        flags: u8,
    ) -> PublicKeyCredential {
        let cred_id = rcr
            .public_key
            .allow_credentials
            .iter()
            .find_map(|allow| {
                let id_bytes: Vec<u8> = allow.id.as_ref().to_vec();
                if self.credentials.contains_key(&id_bytes) {
                    Some(id_bytes)
                } else {
                    None
                }
            })
            .expect("no credential in allowCredentials is known to this authenticator");

        let entry = self
            .credentials
            .get_mut(&cred_id)
            .expect("cred_id resolved above");
        entry.sign_count = entry.sign_count.wrapping_add(1);
        let sign_count = entry.sign_count;

        let client_data_json =
            client_data_json("webauthn.get", rcr.public_key.challenge.as_ref(), origin);
        let client_data_hash = Sha256::digest(&client_data_json);

        let auth_data = authenticator_data(&rcr.public_key.rp_id, flags, sign_count, None);

        // EdDSA signature is over `authenticatorData || clientDataHash`.
        let mut signed = Vec::with_capacity(auth_data.len() + client_data_hash.len());
        signed.extend_from_slice(&auth_data);
        signed.extend_from_slice(&client_data_hash);
        let signature = entry.signing_key.sign(&signed);

        PublicKeyCredential {
            id: B64.encode(&cred_id),
            raw_id: Base64UrlData::from(cred_id),
            response: AuthenticatorAssertionResponseRaw {
                authenticator_data: Base64UrlData::from(auth_data),
                client_data_json: Base64UrlData::from(client_data_json),
                signature: Base64UrlData::from(signature),
                user_handle: None,
            },
            type_: "public-key".to_string(),
            extensions: Default::default(),
        }
    }

    /// Register an **ES256 / P-256** credential — what most platform
    /// authenticators create. Returns the credential and the key's SEC1
    /// uncompressed point (65 bytes).
    pub fn register_p256(
        &mut self,
        ccr: &CreationChallengeResponse,
        origin: &str,
    ) -> (RegisterPublicKeyCredential, Vec<u8>) {
        assert!(
            ccr.public_key
                .pub_key_cred_params
                .iter()
                .any(|p| p.alg == COSE_ALG_ES256),
            "the challenge does not offer ES256"
        );
        let mut seed_input = ccr.public_key.challenge.as_ref().to_vec();
        seed_input.extend_from_slice(b"soft-p256-seed/v1");
        let seed: [u8; 32] = Sha256::digest(&seed_input).into();
        let signing_key = p256::ecdsa::SigningKey::from_slice(&seed).expect("a valid scalar");
        let point = {
            use p256::elliptic_curve::sec1::ToSec1Point as _;
            p256::PublicKey::from(signing_key.verifying_key())
                .to_sec1_point(false)
                .as_bytes()
                .to_vec()
        };
        let cred_id = Sha256::digest([&point[..], b"cred-id/v1"].concat())[..16].to_vec();
        let cose = cose_ec2_p256(&point[1..33], &point[33..65]);
        let credential = self.attest(ccr, origin, &cred_id, &cose);
        self.credentials.insert(
            cred_id,
            CredentialEntry {
                signing_key: CredentialKey::P256(signing_key),
                sign_count: 0,
            },
        );
        (credential, point)
    }

    /// Register an **RS256** credential, which no `did:key` the passkey
    /// install defines can name. The authenticator keeps no key for it.
    pub fn register_rs256(
        &mut self,
        ccr: &CreationChallengeResponse,
        origin: &str,
    ) -> RegisterPublicKeyCredential {
        use ciborium::Value;
        let map = Value::Map(vec![
            (Value::Integer(1.into()), Value::Integer(3.into())),
            (Value::Integer(3.into()), Value::Integer((-257).into())),
            (Value::Integer((-1).into()), Value::Bytes(vec![0xC5; 256])),
            (
                Value::Integer((-2).into()),
                Value::Bytes(vec![0x01, 0x00, 0x01]),
            ),
        ]);
        let mut cose = Vec::new();
        ciborium::into_writer(&map, &mut cose).expect("CBOR encode");
        let cred_id = Sha256::digest(b"rs256-cred-id")[..16].to_vec();
        self.attest(ccr, origin, &cred_id, &cose)
    }

    fn attest(
        &self,
        ccr: &CreationChallengeResponse,
        origin: &str,
        cred_id: &[u8],
        cose_public_key: &[u8],
    ) -> RegisterPublicKeyCredential {
        let client_data_json =
            client_data_json("webauthn.create", ccr.public_key.challenge.as_ref(), origin);
        let auth_data = authenticator_data(
            &ccr.public_key.rp.id,
            FLAG_UP | FLAG_UV | FLAG_AT,
            0,
            Some(AttestedCredentialData {
                aaguid: &HARNESS_AAGUID,
                credential_id: cred_id,
                cose_public_key,
            }),
        );
        RegisterPublicKeyCredential {
            id: B64.encode(cred_id),
            raw_id: Base64UrlData::from(cred_id.to_vec()),
            response: AuthenticatorAttestationResponseRaw {
                attestation_object: Base64UrlData::from(attestation_object_none(&auth_data)),
                client_data_json: Base64UrlData::from(client_data_json),
                transports: None,
            },
            type_: "public-key".to_string(),
            extensions: Default::default(),
        }
    }

    /// [`Self::register`] (an Ed25519 credential), but with a **packed**
    /// attestation statement (WebAuthn L3 §8.2): full attestation by `ca`'s
    /// attestation certificate, which chains to `ca`'s root. A relying party
    /// that trusts that root records the attestation `verified`.
    #[allow(dead_code)]
    pub fn register_packed(
        &mut self,
        ccr: &CreationChallengeResponse,
        origin: &str,
        ca: &AttestationCa,
    ) -> (RegisterPublicKeyCredential, [u8; 32]) {
        let (mut credential, public_key) = self.register(ccr, origin);
        let auth_data = authenticator_data_of(credential.response.attestation_object.as_ref());
        let client_data_hash = Sha256::digest(credential.response.client_data_json.as_ref());
        let sig = ca.sign(&[&auth_data[..], &client_data_hash[..]].concat());
        let stmt = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("alg".into()),
                ciborium::Value::Integer(COSE_ALG_ES256.into()),
            ),
            (
                ciborium::Value::Text("sig".into()),
                ciborium::Value::Bytes(sig),
            ),
            (
                ciborium::Value::Text("x5c".into()),
                ciborium::Value::Array(vec![ciborium::Value::Bytes(ca.leaf_der.clone())]),
            ),
        ]);
        let object = ciborium::Value::Map(vec![
            (
                ciborium::Value::Text("fmt".into()),
                ciborium::Value::Text("packed".into()),
            ),
            (ciborium::Value::Text("attStmt".into()), stmt),
            (
                ciborium::Value::Text("authData".into()),
                ciborium::Value::Bytes(auth_data),
            ),
        ]);
        let mut out = Vec::new();
        ciborium::into_writer(&object, &mut out).expect("CBOR encode");
        credential.response.attestation_object = Base64UrlData::from(out);
        (credential, public_key)
    }

    /// The possession assertion `vtc/install/claim/passkey/finish/0.1`
    /// requires: one `navigator.credentials.get()` by `credential` (just
    /// registered here) over the `assertionOptions` start answered, as the
    /// install page sends it.
    pub fn install_assertion(
        &mut self,
        start_payload: &serde_json::Value,
        credential: &RegisterPublicKeyCredential,
        origin: &str,
    ) -> serde_json::Value {
        let options = &start_payload["assertionOptions"]["publicKey"];
        let challenge = B64
            .decode(options["challenge"].as_str().expect("assertion challenge"))
            .expect("base64url challenge");
        let rp_id = options["rpId"].as_str().expect("rpId");
        let assertion = self.assert_raw(
            credential.raw_id.as_ref(),
            rp_id,
            &challenge,
            origin,
            FLAG_UP | FLAG_UV,
        );
        serde_json::to_value(assertion).expect("assertion serialises")
    }

    /// A signed assertion by `cred_id` over `challenge` for `rp_id`.
    pub fn assert_raw(
        &mut self,
        cred_id: &[u8],
        rp_id: &str,
        challenge: &[u8],
        origin: &str,
        flags: u8,
    ) -> PublicKeyCredential {
        let entry = self
            .credentials
            .get_mut(cred_id)
            .expect("a credential this authenticator holds");
        entry.sign_count = entry.sign_count.wrapping_add(1);
        let client_data_json = client_data_json("webauthn.get", challenge, origin);
        let client_data_hash = Sha256::digest(&client_data_json);
        let auth_data = authenticator_data(rp_id, flags, entry.sign_count, None);
        let signature = entry
            .signing_key
            .sign(&[&auth_data[..], &client_data_hash[..]].concat());
        PublicKeyCredential {
            id: B64.encode(cred_id),
            raw_id: Base64UrlData::from(cred_id.to_vec()),
            response: AuthenticatorAssertionResponseRaw {
                authenticator_data: Base64UrlData::from(auth_data),
                client_data_json: Base64UrlData::from(client_data_json),
                signature: Base64UrlData::from(signature),
                user_handle: None,
            },
            type_: "public-key".to_string(),
            extensions: Default::default(),
        }
    }
}

/// Flags for [`SoftEd25519Authenticator::assert_raw`]: user present and verified.
#[allow(dead_code)]
pub const FLAGS_UP_UV: u8 = FLAG_UP | FLAG_UV;

/// COSE algorithm identifier for ES256.
const COSE_ALG_ES256: i64 = -7;

/// Encode a COSE EC2 P-256 public key (RFC 8152 §13.1.1).
fn cose_ec2_p256(x: &[u8], y: &[u8]) -> Vec<u8> {
    use ciborium::Value;
    let map = Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(2.into())),
        (Value::Integer(3.into()), Value::Integer((-7).into())),
        (Value::Integer((-1).into()), Value::Integer(1.into())),
        (Value::Integer((-2).into()), Value::Bytes(x.to_vec())),
        (Value::Integer((-3).into()), Value::Bytes(y.to_vec())),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&map, &mut out).expect("CBOR encode never fails for owned Value");
    out
}

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

struct AttestedCredentialData<'a> {
    aaguid: &'a [u8; 16],
    credential_id: &'a [u8],
    cose_public_key: &'a [u8],
}

/// Build the WebAuthn `authenticatorData` byte string. Spec ref:
/// <https://www.w3.org/TR/webauthn-3/#sctn-authenticator-data>.
fn authenticator_data(
    rp_id: &str,
    flags: u8,
    sign_count: u32,
    attested: Option<AttestedCredentialData<'_>>,
) -> Vec<u8> {
    let rp_id_hash = Sha256::digest(rp_id.as_bytes());

    let mut out = Vec::with_capacity(37 + 16 + 2 + 16 + 64);
    out.extend_from_slice(&rp_id_hash);
    out.push(flags);
    out.extend_from_slice(&sign_count.to_be_bytes());

    if let Some(data) = attested {
        debug_assert!(
            flags & FLAG_AT != 0,
            "AT flag must be set with attested data"
        );
        out.extend_from_slice(data.aaguid);
        out.extend_from_slice(
            &u16::try_from(data.credential_id.len())
                .expect("credential ID fits in u16")
                .to_be_bytes(),
        );
        out.extend_from_slice(data.credential_id);
        out.extend_from_slice(data.cose_public_key);
    }

    out
}

/// Encode the CTAP attestation object using format `"none"`. Spec ref:
/// <https://www.w3.org/TR/webauthn-3/#sctn-attestation-formats>.
fn attestation_object_none(auth_data: &[u8]) -> Vec<u8> {
    use ciborium::Value;
    let map = Value::Map(vec![
        (
            Value::Text("fmt".to_string()),
            Value::Text("none".to_string()),
        ),
        (Value::Text("attStmt".to_string()), Value::Map(vec![])),
        (
            Value::Text("authData".to_string()),
            Value::Bytes(auth_data.to_vec()),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&map, &mut out).expect("CBOR encode never fails for owned Value");
    out
}

/// Encode a COSE OKP Ed25519 public key. Spec ref:
/// <https://datatracker.ietf.org/doc/html/rfc8152#section-13.2>.
fn cose_okp_ed25519(public_key: &[u8; 32]) -> Vec<u8> {
    use ciborium::Value;
    // Key parameters (CBOR integer keys):
    //   1 (kty)  = 1 (OKP)
    //   3 (alg)  = -8 (EdDSA)
    //  -1 (crv)  = 6 (Ed25519)
    //  -2 (x)    = <32-byte public key>
    let map = Value::Map(vec![
        (Value::Integer(1.into()), Value::Integer(1.into())),
        (Value::Integer(3.into()), Value::Integer((-8).into())),
        (Value::Integer((-1).into()), Value::Integer(6.into())),
        (
            Value::Integer((-2).into()),
            Value::Bytes(public_key.to_vec()),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&map, &mut out).expect("CBOR encode never fails for owned Value");
    out
}

/// Build the WebAuthn `clientDataJSON` byte string. Spec ref:
/// <https://www.w3.org/TR/webauthn-3/#dictionary-client-data>.
fn client_data_json(type_: &str, challenge_bytes: &[u8], origin: &str) -> Vec<u8> {
    let challenge = B64.encode(challenge_bytes);
    serde_json::to_vec(&serde_json::json!({
        "type": type_,
        "challenge": challenge,
        "origin": origin,
        "crossOrigin": false,
    }))
    .expect("static JSON serialises")
}

/// `authData` out of an attestation object this harness made.
fn authenticator_data_of(attestation_object: &[u8]) -> Vec<u8> {
    let v: ciborium::Value = ciborium::from_reader(attestation_object).expect("CBOR");
    v.as_map()
        .and_then(|m| {
            m.iter()
                .find(|(k, _)| k.as_text() == Some("authData"))
                .and_then(|(_, v)| v.as_bytes().cloned())
        })
        .expect("authData")
}

/// A P-256 key `rcgen` signs certificates with (the service's `rcgen` has
/// no crypto backend of its own).
struct RcgenP256 {
    key: p256::ecdsa::SigningKey,
    point: Vec<u8>,
}

impl RcgenP256 {
    fn new(seed: &[u8]) -> Self {
        let scalar: [u8; 32] = Sha256::digest(seed).into();
        let key = p256::ecdsa::SigningKey::from_slice(&scalar).expect("a valid scalar");
        let point = {
            use p256::elliptic_curve::sec1::ToSec1Point as _;
            p256::PublicKey::from(key.verifying_key())
                .to_sec1_point(false)
                .as_bytes()
                .to_vec()
        };
        Self { key, point }
    }

    fn sign_der(&self, msg: &[u8]) -> Vec<u8> {
        use p256::ecdsa::signature::Signer as _;
        let sig: p256::ecdsa::Signature = self.key.sign(msg);
        sig.to_der().as_bytes().to_vec()
    }
}

impl rcgen::PublicKeyData for RcgenP256 {
    fn der_bytes(&self) -> &[u8] {
        &self.point
    }

    fn algorithm(&self) -> &'static rcgen::SignatureAlgorithm {
        &rcgen::PKCS_ECDSA_P256_SHA256
    }
}

impl rcgen::SigningKey for RcgenP256 {
    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, rcgen::Error> {
        Ok(self.sign_der(msg))
    }
}

/// A test attestation PKI: a self-signed P-256 root, and an attestation
/// certificate under it shaped as packed attestation requires (WebAuthn L3
/// §8.2.1: version 3; subject C, O, `OU=Authenticator Attestation`, CN;
/// CA=false; no AAGUID extension, so it fits any authenticator).
#[allow(dead_code)]
pub struct AttestationCa {
    /// The root, DER — what a relying party's trust store configures.
    pub root_der: Vec<u8>,
    leaf_der: Vec<u8>,
    leaf_key: RcgenP256,
}

#[allow(dead_code)]
impl AttestationCa {
    /// Deterministic from `name`.
    pub fn new(name: &str) -> Self {
        use rcgen::{
            BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer,
            KeyUsagePurpose,
        };
        let root_key = RcgenP256::new(format!("{name}/root").as_bytes());
        let mut root = CertificateParams::default();
        root.distinguished_name = DistinguishedName::new();
        root.distinguished_name
            .push(DnType::CommonName, format!("{name} Root"));
        root.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        // No crypto backend: rcgen can neither draw a serial nor hash a key
        // identifier itself.
        root.serial_number = Some(rcgen::SerialNumber::from(vec![0x01, 0x23]));
        root.key_identifier_method =
            rcgen::KeyIdMethod::PreSpecified(Sha256::digest(&root_key.point)[..20].to_vec());
        root.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let root_der = root.self_signed(&root_key).expect("root").der().to_vec();
        let issuer = Issuer::new(root, root_key);

        let leaf_key = RcgenP256::new(format!("{name}/leaf").as_bytes());
        let mut leaf = CertificateParams::default();
        leaf.distinguished_name = DistinguishedName::new();
        leaf.distinguished_name.push(DnType::CountryName, "SE");
        leaf.distinguished_name
            .push(DnType::OrganizationName, "Test Authenticators");
        leaf.distinguished_name
            .push(DnType::OrganizationalUnitName, "Authenticator Attestation");
        leaf.distinguished_name
            .push(DnType::CommonName, format!("{name} Key"));
        leaf.is_ca = IsCa::ExplicitNoCa;
        leaf.serial_number = Some(rcgen::SerialNumber::from(vec![0x01, 0x24]));
        leaf.key_identifier_method =
            rcgen::KeyIdMethod::PreSpecified(Sha256::digest(&leaf_key.point)[..20].to_vec());
        let leaf_der = leaf
            .signed_by(&leaf_key, &issuer)
            .expect("leaf")
            .der()
            .to_vec();
        Self {
            root_der,
            leaf_der,
            leaf_key,
        }
    }

    /// A trust store configuring this root only (no FIDO metadata).
    pub fn trust_store(&self) -> std::sync::Arc<vti_passkey::AttestationTrustStore> {
        let root = vti_passkey::webauthn::ConfiguredRoot::from_der(
            self.root_der.clone(),
            Some("Test attestation root".into()),
            &[],
        )
        .expect("a usable root");
        std::sync::Arc::new(vti_passkey::AttestationTrustStore::new(false, vec![root]))
    }

    fn sign(&self, msg: &[u8]) -> Vec<u8> {
        self.leaf_key.sign_der(msg)
    }
}
