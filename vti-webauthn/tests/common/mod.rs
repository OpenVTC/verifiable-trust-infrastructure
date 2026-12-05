//! A software authenticator for the relying-party tests, built on
//! aws-lc-rs keys, with every byte it emits adjustable so a test can break
//! exactly one thing.

#![allow(dead_code)]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256,
    RsaKeyPair,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ciborium::Value as C;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use vti_webauthn::rp::*;

pub const RP_ID: &str = "vtc.example.com";
pub const ORIGIN: &str = "https://vtc.example.com";

pub fn rp() -> RelyingParty {
    RelyingParty::new(
        RP_ID,
        &url::Url::parse(ORIGIN).unwrap(),
        "Verifiable Trust Infrastructure",
    )
    .unwrap()
}

pub enum Key {
    Ed(Ed25519KeyPair),
    P256(EcdsaKeyPair),
    Rsa(RsaKeyPair),
}

impl Key {
    pub fn ed25519() -> Self {
        Key::Ed(Ed25519KeyPair::generate().unwrap())
    }
    pub fn p256() -> Self {
        Key::P256(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap())
    }
    pub fn rsa() -> Self {
        Key::Rsa(RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap())
    }
    pub fn alg(&self) -> i64 {
        match self {
            Key::Ed(_) => -8,
            Key::P256(_) => -7,
            Key::Rsa(_) => -257,
        }
    }
    pub fn cose(&self) -> Vec<u8> {
        let m = match self {
            Key::Ed(k) => C::Map(vec![
                (C::Integer(1.into()), C::Integer(1.into())),
                (C::Integer(3.into()), C::Integer((-8).into())),
                (C::Integer((-1).into()), C::Integer(6.into())),
                (
                    C::Integer((-2).into()),
                    C::Bytes(k.public_key().as_ref().to_vec()),
                ),
            ]),
            Key::P256(k) => {
                let p = k.public_key().as_ref();
                C::Map(vec![
                    (C::Integer(1.into()), C::Integer(2.into())),
                    (C::Integer(3.into()), C::Integer((-7).into())),
                    (C::Integer((-1).into()), C::Integer(1.into())),
                    (C::Integer((-2).into()), C::Bytes(p[1..33].to_vec())),
                    (C::Integer((-3).into()), C::Bytes(p[33..65].to_vec())),
                ])
            }
            Key::Rsa(k) => {
                let c = aws_lc_rs::rsa::PublicKeyComponents::<Vec<u8>>::from(k.public_key());
                C::Map(vec![
                    (C::Integer(1.into()), C::Integer(3.into())),
                    (C::Integer(3.into()), C::Integer((-257).into())),
                    (C::Integer((-1).into()), C::Bytes(c.n)),
                    (C::Integer((-2).into()), C::Bytes(c.e)),
                ])
            }
        };
        cbor(&m)
    }
    pub fn sign(&self, msg: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        match self {
            Key::Ed(k) => k.sign(msg).as_ref().to_vec(),
            Key::P256(k) => k.sign(&rng, msg).unwrap().as_ref().to_vec(),
            Key::Rsa(k) => {
                let mut sig = vec![0u8; k.public_modulus_len()];
                k.sign(&RSA_PKCS1_SHA256, &rng, msg, &mut sig).unwrap();
                sig
            }
        }
    }
}

pub fn cbor(v: &C) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).unwrap();
    out
}

/// What the client and authenticator put in a response; each test changes
/// one member.
#[derive(Clone)]
pub struct Shape {
    pub ctype: String,
    pub origin: String,
    pub cross_origin: Option<Value>,
    pub top_origin: Option<String>,
    pub challenge: Option<Vec<u8>>,
    pub rp_id: String,
    pub flags: u8,
    pub counter: u32,
    pub fmt: String,
    pub att_stmt: Option<C>,
    pub packed_self: bool,
    pub cose: Option<Vec<u8>>,
    pub trailing: Vec<u8>,
    pub raw_id: Option<Vec<u8>>,
    pub id: Option<String>,
    pub cred_type: String,
    pub corrupt_sig: bool,
}

impl Shape {
    pub fn create() -> Self {
        Self {
            ctype: "webauthn.create".into(),
            origin: ORIGIN.into(),
            cross_origin: Some(json!(false)),
            top_origin: None,
            challenge: None,
            rp_id: RP_ID.into(),
            flags: FLAG_UP | FLAG_UV | FLAG_AT,
            counter: 0,
            fmt: "none".into(),
            att_stmt: None,
            packed_self: false,
            cose: None,
            trailing: vec![],
            raw_id: None,
            id: None,
            cred_type: "public-key".into(),
            corrupt_sig: false,
        }
    }
    pub fn get() -> Self {
        Self {
            ctype: "webauthn.get".into(),
            flags: FLAG_UP | FLAG_UV,
            counter: 1,
            ..Self::create()
        }
    }
}

pub fn client_data(s: &Shape, challenge: &[u8]) -> Vec<u8> {
    let ch = s.challenge.clone().unwrap_or_else(|| challenge.to_vec());
    let mut v = json!({ "type": s.ctype, "challenge": B64.encode(ch), "origin": s.origin });
    if let Some(c) = &s.cross_origin {
        v["crossOrigin"] = c.clone();
    }
    if let Some(t) = &s.top_origin {
        v["topOrigin"] = json!(t);
    }
    serde_json::to_vec(&v).unwrap()
}

/// A registration response for `challenge`, as JSON a browser would send.
pub fn registration(key: &Key, cred_id: &[u8], challenge: &[u8], s: &Shape) -> Value {
    let cdj = client_data(s, challenge);
    let mut ad = Sha256::digest(s.rp_id.as_bytes()).to_vec();
    ad.push(s.flags);
    ad.extend_from_slice(&s.counter.to_be_bytes());
    if s.flags & FLAG_AT != 0 {
        ad.extend_from_slice(&[0u8; 16]);
        ad.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        ad.extend_from_slice(cred_id);
        ad.extend_from_slice(&s.cose.clone().unwrap_or_else(|| key.cose()));
    }
    ad.extend_from_slice(&s.trailing);
    let att_stmt = match (&s.att_stmt, s.packed_self) {
        (Some(st), _) => st.clone(),
        (None, true) => {
            let msg = [&ad[..], &Sha256::digest(&cdj)[..]].concat();
            C::Map(vec![
                (C::Text("alg".into()), C::Integer(key.alg().into())),
                (C::Text("sig".into()), C::Bytes(key.sign(&msg))),
            ])
        }
        (None, false) => C::Map(vec![]),
    };
    let ao = cbor(&C::Map(vec![
        (C::Text("fmt".into()), C::Text(s.fmt.clone())),
        (C::Text("attStmt".into()), att_stmt),
        (C::Text("authData".into()), C::Bytes(ad)),
    ]));
    let raw = s.raw_id.clone().unwrap_or_else(|| cred_id.to_vec());
    json!({
        "id": s.id.clone().unwrap_or_else(|| B64.encode(&raw)),
        "rawId": B64.encode(&raw),
        "type": s.cred_type,
        "response": { "attestationObject": B64.encode(ao), "clientDataJSON": B64.encode(cdj) },
    })
}

/// An assertion over `challenge`, as JSON a browser would send.
pub fn assertion(key: &Key, cred_id: &[u8], challenge: &[u8], s: &Shape) -> Value {
    let cdj = client_data(s, challenge);
    let mut ad = Sha256::digest(s.rp_id.as_bytes()).to_vec();
    ad.push(s.flags);
    ad.extend_from_slice(&s.counter.to_be_bytes());
    ad.extend_from_slice(&s.trailing);
    let mut sig = key.sign(&[&ad[..], &Sha256::digest(&cdj)[..]].concat());
    if s.corrupt_sig {
        let n = sig.len();
        sig[n - 1] ^= 1;
    }
    let raw = s.raw_id.clone().unwrap_or_else(|| cred_id.to_vec());
    json!({
        "id": s.id.clone().unwrap_or_else(|| B64.encode(&raw)),
        "rawId": B64.encode(&raw),
        "type": s.cred_type,
        "response": {
            "authenticatorData": B64.encode(ad),
            "clientDataJSON": B64.encode(cdj),
            "signature": B64.encode(sig),
            "userHandle": null,
        },
    })
}

pub fn all_algs() -> [CoseAlgorithm; 3] {
    [
        CoseAlgorithm::EdDsa,
        CoseAlgorithm::Es256,
        CoseAlgorithm::Rs256,
    ]
}

/// Run a registration with `shape` against a fresh ceremony offering
/// `algs`.
pub fn register_with(
    key: &Key,
    cred_id: &[u8],
    algs: &[CoseAlgorithm],
    shape: &Shape,
) -> Result<Passkey, WebauthnError> {
    let rp = rp();
    let (ccr, state) = rp
        .start_registration(uuid::Uuid::from_u128(7), "u", "U", algs, None)
        .unwrap();
    let j = registration(key, cred_id, ccr.public_key.challenge.as_slice(), shape);
    let cred: RegisterPublicKeyCredential = serde_json::from_value(j).unwrap();
    finish_reg(&rp, &cred, &state)
}

pub fn register(key: &Key, cred_id: &[u8]) -> Passkey {
    register_with(key, cred_id, &all_algs(), &Shape::create()).expect("registration")
}

/// Run an assertion with `shape` against a fresh ceremony allowing `pk`.
pub fn authenticate_with(
    pk: &Passkey,
    key: &Key,
    shape: &Shape,
) -> Result<AuthenticationResult, WebauthnError> {
    let rp = rp();
    let (rcr, state) = rp
        .start_passkey_authentication(std::slice::from_ref(pk))
        .unwrap();
    let j = assertion(
        key,
        pk.cred_id(),
        rcr.public_key.challenge.as_slice(),
        shape,
    );
    let cred: PublicKeyCredential = serde_json::from_value(j).unwrap();
    finish_auth(&rp, &cred, &state)
}

/// Finish a registration whose state the test holds: parked in a memory
/// store and taken, as a host would.
pub fn finish_reg(
    rp: &RelyingParty,
    cred: &RegisterPublicKeyCredential,
    state: &PasskeyRegistration,
) -> Result<Passkey, WebauthnError> {
    rp.finish_registration(ceremony::MemoryStore::taken(state), cred)
        .result
}

/// Finish an authentication whose state the test holds.
pub fn finish_auth(
    rp: &RelyingParty,
    cred: &PublicKeyCredential,
    state: &PasskeyAuthentication,
) -> Result<AuthenticationResult, WebauthnError> {
    rp.finish_authentication(ceremony::MemoryStore::taken(state), cred)
        .result
}
