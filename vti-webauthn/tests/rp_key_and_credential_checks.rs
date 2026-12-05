//! Credential-key validity and credential identity: small-order and
//! non-canonical Ed25519 keys, RSA modulus size by bits, stored keys that
//! fail validation, and two allowed credentials under one id.

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ciborium::Value as C;
use common::*;
use serde_json::{Value, json};
use vti_webauthn::rp::*;

fn fixture(name: &str) -> Value {
    let path = format!(
        "{}/tests/fixtures/webauthn-rs-0.5.5/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn i(n: i64) -> C {
    C::Integer(n.into())
}

fn ed25519_cose(x: &[u8]) -> Vec<u8> {
    cbor(&C::Map(vec![
        (i(1), i(1)),
        (i(3), i(-8)),
        (i(-1), i(6)),
        (i(-2), C::Bytes(x.to_vec())),
    ]))
}

/// Little-endian encodings of points an Ed25519 key must never be.
fn bad_ed25519_encodings() -> Vec<(&'static str, [u8; 32])> {
    let mut identity = [0u8; 32];
    identity[0] = 1;
    // y = p − 1 = 2^255 − 20: the point (0, −1), of order 2.
    let mut minus_one = [0xffu8; 32];
    minus_one[0] = 0xec;
    minus_one[31] = 0x7f;
    // y = p + 1, a non-canonical encoding of y = 1 (the identity).
    let mut p_plus_one = [0xffu8; 32];
    p_plus_one[0] = 0xee;
    p_plus_one[31] = 0x7f;
    // The identity with the sign bit of x set: x = 0 has no negative.
    let mut signed_identity = identity;
    signed_identity[31] |= 0x80;
    // A point of order 8: y = 0x…7a (one of the 8-torsion encodings).
    let order_8 = [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ];
    vec![
        ("identity", identity),
        ("order 2", minus_one),
        ("non-canonical identity (y = p + 1)", p_plus_one),
        ("identity with the x sign bit", signed_identity),
        ("order 8", order_8),
    ]
}

/// A small-order key would verify a forged signature (R the identity,
/// S = 0) for any message; none is registered.
#[test]
fn small_order_and_non_canonical_ed25519_keys_are_not_registered() {
    for (what, x) in bad_ed25519_encodings() {
        let shape = Shape {
            cose: Some(ed25519_cose(&x)),
            ..Shape::create()
        };
        let got = register_with(&Key::ed25519(), &[1; 16], &all_algs(), &shape);
        assert!(
            matches!(got, Err(WebauthnError::InvalidCoseKey(_))),
            "{what}: {got:?}"
        );
    }
}

/// A stored record whose Ed25519 key is of small order (written by an
/// earlier release, which did not check) still loads and round-trips, but
/// reads as an unknown key and verifies nothing — not the forged
/// identity/zero signature either.
#[test]
fn a_stored_small_order_key_loads_but_verifies_nothing() {
    for (what, x) in bad_ed25519_encodings() {
        let mut v = fixture("passkey_ed25519.json");
        v["cred"]["cred"]["key"]["EC_OKP"]["x"] = json!(B64.encode(x));
        let pk: Passkey = serde_json::from_value(v.clone()).unwrap();
        assert!(pk.public_key().is_none(), "{what}");
        assert_eq!(serde_json::to_value(&pk).unwrap(), v, "{what}");

        let rp = rp();
        let (rcr, state) = rp
            .start_passkey_authentication(std::slice::from_ref(&pk))
            .unwrap();
        let mut a = assertion(
            &Key::ed25519(),
            pk.cred_id(),
            rcr.public_key.challenge.as_slice(),
            &Shape::get(),
        );
        let mut forged = [0u8; 64];
        forged[0] = 1; // R = the identity, S = 0
        a["response"]["signature"] = json!(B64.encode(forged));
        let cred: PublicKeyCredential = serde_json::from_value(a).unwrap();
        assert!(
            rp.finish_passkey_authentication(&cred, &state).is_err(),
            "{what}"
        );
    }
}

#[test]
fn a_valid_ed25519_key_is_still_registered_and_verified() {
    let key = Key::ed25519();
    let pk = register(&key, &[2; 16]);
    assert!(pk.public_key().unwrap().validate().is_ok());
    authenticate_with(&pk, &key, &Shape::get()).unwrap();
}

fn rsa_cose(n: Vec<u8>, e: Vec<u8>) -> Vec<u8> {
    cbor(&C::Map(vec![
        (i(1), i(3)),
        (i(3), i(-257)),
        (i(-1), C::Bytes(n)),
        (i(-2), C::Bytes(e)),
    ]))
}

/// The modulus is held to 2048–8192 *bits*: 256 bytes with the top bit
/// clear is 2047 bits.
#[test]
fn rsa_modulus_size_is_counted_in_bits() {
    let mut n = vec![0xffu8; 256];
    n[0] = 0x7f;
    let shape = Shape {
        cose: Some(rsa_cose(n, vec![1, 0, 1])),
        ..Shape::create()
    };
    let got = register_with(&Key::rsa(), &[3; 16], &all_algs(), &shape);
    assert!(
        matches!(got, Err(WebauthnError::InvalidCoseKey(_))),
        "{got:?}"
    );
    let shape = Shape {
        cose: Some(rsa_cose(vec![0xff; 1025], vec![1, 0, 1])),
        ..Shape::create()
    };
    let got = register_with(&Key::rsa(), &[3; 16], &all_algs(), &shape);
    assert!(matches!(got, Err(WebauthnError::InvalidCoseKey(_))));
}

/// A real 2048-bit key whose modulus arrives with a leading zero byte (257
/// bytes, 2048 bits) is registered, and verifies.
#[test]
fn a_zero_padded_rsa_modulus_is_its_bit_length() {
    let key = Key::rsa();
    let Key::Rsa(k) = &key else { unreachable!() };
    let c = aws_lc_rs::rsa::PublicKeyComponents::<Vec<u8>>::from(
        aws_lc_rs::signature::KeyPair::public_key(k),
    );
    let shape = Shape {
        cose: Some(rsa_cose([&[0u8][..], &c.n].concat(), c.e)),
        ..Shape::create()
    };
    let pk = register_with(&key, &[4; 16], &all_algs(), &shape).unwrap();
    authenticate_with(&pk, &key, &Shape::get()).unwrap();
}

/// A stored RSA record with a zero-padded modulus loads, writes back as it
/// was stored, and still verifies the assertion the earlier code accepted.
#[test]
fn a_stored_zero_padded_rsa_key_verifies_and_round_trips() {
    let g = fixture("golden_rs256.json");
    let mut stored = g["passkey"].clone();
    let n = B64
        .decode(stored["cred"]["cred"]["key"]["RSA"]["n"].as_str().unwrap())
        .unwrap();
    stored["cred"]["cred"]["key"]["RSA"]["n"] = json!(B64.encode([&[0u8][..], &n].concat()));
    let pk: Passkey = serde_json::from_value(stored.clone()).unwrap();
    assert!(pk.public_key().is_some());
    assert_eq!(serde_json::to_value(&pk).unwrap(), stored);

    let challenge: Base64UrlData =
        serde_json::from_value(g["requestOptions"]["publicKey"]["challenge"].clone()).unwrap();
    let rp = rp();
    let (_, state) = rp.start_passkey_authentication_with_challenge(&[pk], &challenge);
    let cred: PublicKeyCredential = serde_json::from_value(g["assertion"].clone()).unwrap();
    rp.finish_passkey_authentication(&cred, &state).unwrap();
}

/// A stored RSA key outside the size range loads as unknown and verifies
/// nothing — fails closed, never panics.
#[test]
fn a_stored_rsa_key_out_of_range_loads_as_unknown() {
    let mut v = fixture("passkey_rs256.json");
    v["cred"]["cred"]["key"]["RSA"]["n"] = json!(B64.encode([0xffu8; 128]));
    let pk: Passkey = serde_json::from_value(v.clone()).unwrap();
    assert!(pk.public_key().is_none());
    assert_eq!(serde_json::to_value(&pk).unwrap(), v);
}

/// WebAuthn L3 §7.1 step 26 is the registration sites' to enforce; if two
/// credentials with one id are ever allowed together, an assertion naming
/// that id is refused rather than checked against whichever comes first.
#[test]
fn two_allowed_credentials_under_one_id_are_ambiguous() {
    let id = [5u8; 16];
    let victim = Key::ed25519();
    let attacker = Key::ed25519();
    let victim_pk = register(&victim, &id);
    let attacker_pk = register(&attacker, &id);
    for (key, order) in [
        (&attacker, [attacker_pk.clone(), victim_pk.clone()]),
        (&victim, [victim_pk.clone(), attacker_pk.clone()]),
    ] {
        let rp = rp();
        let (rcr, state) = rp.start_passkey_authentication(&order).unwrap();
        let a = assertion(key, &id, rcr.public_key.challenge.as_slice(), &Shape::get());
        let cred: PublicKeyCredential = serde_json::from_value(a).unwrap();
        assert_eq!(
            rp.finish_passkey_authentication(&cred, &state).unwrap_err(),
            WebauthnError::AmbiguousCredential
        );
    }
}
