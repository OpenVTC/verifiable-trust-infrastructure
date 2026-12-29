//! Compatibility with what was on the wire and in storage before this crate.
//!
//! The fixtures under `tests/fixtures/webauthn-rs-0.5.5/` were produced by
//! running the relying-party code this crate replaced (`webauthn-rs` 0.5.5,
//! through its public API only) — see `capture.rs.txt` there. They are the
//! JSON it sent browsers, the records it stored, the ceremony states it kept,
//! and complete ceremonies it accepted.

mod common;

use serde_json::{Value, json};
use vti_webauthn::rp::*;

fn fixture(name: &str) -> Value {
    let path = format!(
        "{}/tests/fixtures/webauthn-rs-0.5.5/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    let s = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
    serde_json::from_str(&s).unwrap()
}

fn raw(name: &str) -> String {
    let path = format!(
        "{}/tests/fixtures/webauthn-rs-0.5.5/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    std::fs::read_to_string(path).unwrap().trim().to_string()
}

fn rp() -> RelyingParty {
    common::rp()
}

fn user() -> uuid::Uuid {
    uuid::Uuid::from_u128(0x0102030405060708090a0b0c0d0e0f10)
}

// ── Wire: what browsers are sent ────────────────────────────────────────

/// What webauthn-rs 0.5 offered by default, and the fixtures were made with.
/// The default now offers EdDSA in place of RS256
/// ([`the_default_offers_es256_then_eddsa_and_not_rs256`]); the wire shape is
/// checked against the fixtures with the fixtures' own algorithms.
const LEGACY_ALGORITHMS: [CoseAlgorithm; 2] = [CoseAlgorithm::Es256, CoseAlgorithm::Rs256];

fn legacy_start(
    exclude: Option<Vec<CredentialId>>,
) -> (CreationChallengeResponse, PasskeyRegistration) {
    rp().start_registration(
        user(),
        "alice name",
        "Alice Display",
        &LEGACY_ALGORITHMS,
        exclude,
    )
    .unwrap()
}

/// Creation options are byte-identical — member names, order, casing,
/// base64url, which members are present — once the random challenge is the
/// fixture's.
#[test]
fn creation_options_are_byte_identical() {
    let want = raw("raw_ccr.json");
    let want_v: Value = serde_json::from_str(&want).unwrap();
    let (mut ccr, _) = legacy_start(Some(vec![vec![1u8; 3].into()]));
    ccr.public_key.challenge =
        serde_json::from_value(want_v["publicKey"]["challenge"].clone()).unwrap();
    assert_eq!(serde_json::to_string(&ccr).unwrap(), want);
}

#[test]
fn creation_options_match_without_and_with_empty_exclusions() {
    for (fixture_name, exclude) in [
        ("ccr_default.json", None),
        ("ccr_exclude_empty.json", Some(vec![])),
        (
            "ccr_exclude.json",
            Some(vec![vec![1u8, 2, 3].into(), vec![0xffu8; 20].into()]),
        ),
    ] {
        let mut want = fixture(fixture_name);
        let (ccr, _) = legacy_start(exclude);
        let mut got = serde_json::to_value(&ccr).unwrap();
        got["publicKey"]["challenge"] = json!("x");
        want["publicKey"]["challenge"] = json!("x");
        assert_eq!(got, want, "{fixture_name}");
    }
}

/// RS256 is no longer offered to new credentials: the default creation
/// options are the fixture's but for `pubKeyCredParams`, ES256 then EdDSA.
#[test]
fn the_default_offers_es256_then_eddsa_and_not_rs256() {
    let mut want = fixture("ccr_default.json");
    let (ccr, _) = rp()
        .start_passkey_registration(user(), "alice name", "Alice Display", None)
        .unwrap();
    let mut got = serde_json::to_value(&ccr).unwrap();
    assert_eq!(
        got["publicKey"]["pubKeyCredParams"],
        json!([{"type": "public-key", "alg": -7}, {"type": "public-key", "alg": -8}])
    );
    assert!(!got.to_string().contains("-257"));
    got["publicKey"]["challenge"] = json!("x");
    want["publicKey"]["challenge"] = json!("x");
    got["publicKey"]["pubKeyCredParams"] = json!(null);
    want["publicKey"]["pubKeyCredParams"] = json!(null);
    assert_eq!(got, want);
}

#[test]
fn request_options_are_byte_identical() {
    let want = raw("raw_rcr.json");
    let want_v: Value = serde_json::from_str(&want).unwrap();
    let pk: Passkey = serde_json::from_str(&raw("raw_passkey.json")).unwrap();
    let challenge: Base64UrlData =
        serde_json::from_value(want_v["publicKey"]["challenge"].clone()).unwrap();
    let (rcr, _) = rp().start_passkey_authentication_with_challenge(&[pk], &challenge);
    assert_eq!(serde_json::to_string(&rcr).unwrap(), want);

    let want = raw("raw_rcr_empty.json");
    let want_v: Value = serde_json::from_str(&want).unwrap();
    let challenge: Base64UrlData =
        serde_json::from_value(want_v["publicKey"]["challenge"].clone()).unwrap();
    let (rcr, _) = rp().start_passkey_authentication_with_challenge(&[], &challenge);
    assert_eq!(serde_json::to_string(&rcr).unwrap(), want);
}

/// The option types also read what they write, so a test or a client that
/// round-trips options sees the same value.
#[test]
fn options_deserialise_from_the_fixtures() {
    for f in ["ccr_default.json", "ccr_exclude.json"] {
        let v = fixture(f);
        let ccr: CreationChallengeResponse = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(serde_json::to_value(&ccr).unwrap(), v, "{f}");
    }
    let v = fixture("rcr_two.json");
    let rcr: RequestChallengeResponse = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(serde_json::to_value(&rcr).unwrap(), v);
}

// ── Wire: what browsers send ────────────────────────────────────────────

#[test]
fn responses_in_every_accepted_shape_parse() {
    let reg = fixture("reg_cred_ed_input.json");
    let asr = fixture("assert_cred_input.json");
    let variants: Vec<(&str, Value, fn(&mut Value))> = vec![
        ("as sent", reg.clone(), |_| {}),
        ("extensions member", reg.clone(), |v| {
            v["extensions"] = json!({})
        }),
        ("clientExtensionResults", reg.clone(), |v| {
            v["clientExtensionResults"] = json!({"credProps": {"rk": true}})
        }),
        ("authenticatorAttachment", reg.clone(), |v| {
            v["authenticatorAttachment"] = json!("platform")
        }),
        ("unknown member", reg.clone(), |v| v["zzz"] = json!(1)),
        ("transports null", reg.clone(), |v| {
            v["response"]["transports"] = Value::Null
        }),
        ("transports unknown", reg.clone(), |v| {
            v["response"]["transports"] = json!(["usb", "bogus"])
        }),
        ("rawId standard base64", reg.clone(), |v| {
            v["rawId"] = json!("4eHh4eHh4eHh4eHh4eHh4Q==")
        }),
        ("rawId byte array", reg.clone(), |v| {
            v["rawId"] = json!(vec![225u8; 16])
        }),
    ];
    for (what, mut v, f) in variants {
        f(&mut v);
        serde_json::from_value::<RegisterPublicKeyCredential>(v)
            .unwrap_or_else(|e| panic!("registration {what}: {e}"));
    }
    let variants: Vec<(&str, Value, fn(&mut Value))> = vec![
        ("as sent", asr.clone(), |_| {}),
        ("userHandle null", asr.clone(), |v| {
            v["response"]["userHandle"] = Value::Null
        }),
        ("userHandle string", asr.clone(), |v| {
            v["response"]["userHandle"] = json!("AQID")
        }),
        ("extensions", asr.clone(), |v| v["extensions"] = json!({})),
        ("clientExtensionResults", asr.clone(), |v| {
            v["clientExtensionResults"] = json!({})
        }),
    ];
    for (what, mut v, f) in variants {
        f(&mut v);
        serde_json::from_value::<PublicKeyCredential>(v)
            .unwrap_or_else(|e| panic!("assertion {what}: {e}"));
    }
    for (what, mut v, f) in [
        (
            "no type",
            reg.clone(),
            (|v: &mut Value| {
                v.as_object_mut().unwrap().remove("type");
            }) as fn(&mut Value),
        ),
        ("no id", reg.clone(), |v| {
            v.as_object_mut().unwrap().remove("id");
        }),
        ("bad base64", reg.clone(), |v| {
            v["response"]["clientDataJSON"] = json!("!!!")
        }),
    ] {
        f(&mut v);
        assert!(
            serde_json::from_value::<RegisterPublicKeyCredential>(v).is_err(),
            "{what}"
        );
    }
}

// ── Storage ─────────────────────────────────────────────────────────────

const STORED: &[&str] = &[
    "passkey_ed25519.json",
    "passkey_es256_be_bs_transports.json",
    "passkey_rs256.json",
    "passkey_ed_credprotect_ext.json",
    "passkey_ed_packed_self.json",
    "passkey_ed_packed_x5c.json",
    "passkey_ed25519_after_counter1.json",
    "passkey_ed_after_be_upgrade.json",
    "passkey_es256_after_bs_cleared.json",
];

/// Every stored record loads, and writes back exactly as it was read — so a
/// record updated after the upgrade still loads in a build from before it.
#[test]
fn stored_records_load_and_round_trip_unchanged() {
    for f in STORED {
        let v = fixture(f);
        let pk: Passkey = serde_json::from_value(v.clone()).unwrap_or_else(|e| panic!("{f}: {e}"));
        assert!(pk.public_key().is_some(), "{f}: key not understood");
        assert_eq!(serde_json::to_value(&pk).unwrap(), v, "{f}");
    }
    // Member order too, for the members this crate writes itself (the
    // opaque ones keep their content; JSON object order carries no meaning).
    let raw_pk = raw("raw_passkey.json");
    let pk: Passkey = serde_json::from_str(&raw_pk).unwrap();
    let got = serde_json::to_string(&pk).unwrap();
    let prefix = |s: &str| s[..s.find("\"extensions\"").unwrap()].to_string();
    assert_eq!(prefix(&got), prefix(&raw_pk));
}

#[test]
fn stored_record_fields_are_read() {
    let pk: Passkey =
        serde_json::from_value(fixture("passkey_es256_be_bs_transports.json")).unwrap();
    assert_eq!(pk.algorithm(), Some(CoseAlgorithm::Es256));
    assert!(pk.backup_eligible() && pk.backup_state() && pk.user_verified());
    let pk: Passkey =
        serde_json::from_value(fixture("passkey_ed25519_after_counter1.json")).unwrap();
    assert_eq!(pk.counter(), 1);
    assert_eq!(pk.algorithm(), Some(CoseAlgorithm::EdDsa));
    let pk: Passkey = serde_json::from_value(fixture("passkey_rs256.json")).unwrap();
    assert_eq!(pk.algorithm(), Some(CoseAlgorithm::Rs256));
}

/// A record whose key this crate does not know still loads (its user's
/// other credentials stay usable) and is kept as read; it only fails to
/// verify.
#[test]
fn an_unknown_key_shape_loads_and_round_trips() {
    let mut v = fixture("passkey_ed25519.json");
    v["cred"]["cred"] =
        json!({"type_": "ES384", "key": {"EC_EC2": {"curve": "SECP384R1", "x": "AA", "y": "AA"}}});
    v["cred"]["future_member"] = json!({"x": 1});
    let pk: Passkey = serde_json::from_value(v.clone()).unwrap();
    assert!(pk.public_key().is_none());
    assert_eq!(serde_json::to_value(&pk).unwrap(), v);
}

/// A record written by this crate has the same members, of the same types,
/// as one the earlier code wrote for the same credential — plus one new
/// member, `fido_attestation`, which the earlier code ignores on load.
#[test]
fn new_records_have_the_stored_shape() {
    for g in [
        "golden_ed25519.json",
        "golden_es256.json",
        "golden_rs256.json",
    ] {
        let g = fixture(g);
        let challenge: Base64UrlData =
            serde_json::from_value(g["creationOptions"]["publicKey"]["challenge"].clone()).unwrap();
        let state: PasskeyRegistration = serde_json::from_value(json!({
            "challenge": challenge,
            "algorithms": [-7, -257, -8],
            "excludeCredentials": [],
            "userVerification": "required",
        }))
        .unwrap();
        let reg: RegisterPublicKeyCredential =
            serde_json::from_value(g["registrationResponse"].clone()).unwrap();
        let pk = common::finish_reg(&rp(), &reg, &state).unwrap();
        let mut v = serde_json::to_value(&pk).unwrap();
        let added = v["cred"]
            .as_object_mut()
            .unwrap()
            .remove("fido_attestation")
            .expect("new records carry fido_attestation");
        assert_eq!(v, g["passkey"]);
        assert_eq!(added["trust"], "none");
        assert_eq!(added["format"], "none");
        assert_eq!(added["type"], "none");
        assert!(added["evaluatedAt"].as_u64().unwrap() > 1_700_000_000);
    }
}

/// Records written before attestation was recorded have none; a record
/// carrying one round-trips it unchanged, and one whose member a later
/// release reshaped still loads (its attestation reads as absent).
#[test]
fn attestation_records_load_across_versions() {
    for f in [
        "passkey_ed25519.json",
        "passkey_ed_packed_self.json",
        "passkey_ed_packed_x5c.json",
        "passkey_rs256.json",
    ] {
        let pk: Passkey = serde_json::from_value(fixture(f)).unwrap();
        assert!(pk.attestation_info().is_none(), "{f}");
    }
    let mut v = fixture("passkey_ed25519.json");
    v["cred"]["fido_attestation"] = json!({
        "trust": "verified",
        "format": "packed",
        "type": "basicOrAttCa",
        "aaguid": "0b4f3699-4016-4fa5-8e32-9948e0dce59c",
        "description": "Some Key",
        "certificationStatus": "FIDO_CERTIFIED_L2",
        "trustSource": "fidoMds",
        "mdsSerial": 306,
        "evaluatedAt": 1_800_000_000u64,
        "someFutureMember": [1, 2],
    });
    let pk: Passkey = serde_json::from_value(v.clone()).unwrap();
    assert_eq!(serde_json::to_value(&pk).unwrap(), v);
    let i = pk.attestation_info().unwrap();
    assert!(i.is_verified());
    assert_eq!(i.certification_level(), Some(CertificationLevel::L2));
    // A trust value this release does not know reads as unknown, not as
    // verified.
    v["cred"]["fido_attestation"]["trust"] = json!("quantumVerified");
    let pk: Passkey = serde_json::from_value(v.clone()).unwrap();
    let i = pk.attestation_info().unwrap();
    assert_eq!(i.trust, AttestationTrust::Unknown);
    assert!(!i.is_verified());
    // Not an object at all: loads, attestation absent.
    v["cred"]["fido_attestation"] = json!("garbage");
    let pk: Passkey = serde_json::from_value(v.clone()).unwrap();
    assert!(pk.attestation_info().is_none());
    assert_eq!(serde_json::to_value(&pk).unwrap(), v);
}

// ── Complete ceremonies the earlier code accepted ───────────────────────

/// For each algorithm: the registration it accepted is accepted, producing
/// the record it stored; and the assertion it accepted against that stored
/// record is accepted, with the same result and the same updated record.
#[test]
fn golden_ceremonies_verify() {
    for name in [
        "golden_ed25519.json",
        "golden_es256.json",
        "golden_rs256.json",
    ] {
        let g = fixture(name);
        let stored: Passkey = serde_json::from_value(g["passkey"].clone()).unwrap();
        let challenge: Base64UrlData =
            serde_json::from_value(g["requestOptions"]["publicKey"]["challenge"].clone()).unwrap();
        let (rcr, state) = rp()
            .start_passkey_authentication_with_challenge(std::slice::from_ref(&stored), &challenge);
        assert_eq!(
            serde_json::to_value(&rcr).unwrap(),
            g["requestOptions"],
            "{name}"
        );
        let cred: PublicKeyCredential = serde_json::from_value(g["assertion"].clone()).unwrap();
        let r = common::finish_auth(&rp(), &cred, &state).unwrap_or_else(|e| panic!("{name}: {e}"));
        let want = &g["result"];
        assert_eq!(r.user_verified(), want["userVerified"].as_bool().unwrap());
        assert_eq!(r.backup_state(), want["backupState"].as_bool().unwrap());
        assert_eq!(
            r.backup_eligible(),
            want["backupEligible"].as_bool().unwrap()
        );
        assert_eq!(u64::from(r.counter()), want["counter"].as_u64().unwrap());
        assert_eq!(r.needs_update(), want["needsUpdate"].as_bool().unwrap());
        let mut after = stored.clone();
        after.update_credential(&r);
        assert_eq!(
            serde_json::to_value(&after).unwrap(),
            g["passkeyAfter"],
            "{name}"
        );
    }
}

// ── Ceremony states in flight across the upgrade ────────────────────────

#[test]
fn earlier_states_still_finish() {
    let st: PasskeyRegistration =
        serde_json::from_value(fixture("reg_state_default.json")).unwrap();
    assert_eq!(
        st.algorithms(),
        [CoseAlgorithm::Es256, CoseAlgorithm::Rs256]
    );
    let st: PasskeyRegistration =
        serde_json::from_value(fixture("reg_state_exclude.json")).unwrap();
    assert_eq!(st.algorithms().len(), 2);

    // A legacy registration state with EDDSA added (as the VTC wrote them),
    // finished by a fresh credential.
    let mut v = fixture("reg_state_default.json");
    v["rs"]["credential_algorithms"] = json!(["ES256", "RS256", "EDDSA"]);
    let st: PasskeyRegistration = serde_json::from_value(v).unwrap();
    let key = common::Key::ed25519();
    let j = common::registration(&key, &[1; 16], st.challenge(), &common::Shape::create());
    let reg: RegisterPublicKeyCredential = serde_json::from_value(j).unwrap();
    common::finish_reg(&rp(), &reg, &st).unwrap();

    // A legacy authentication state, with its two credentials.
    let st: PasskeyAuthentication = serde_json::from_value(fixture("auth_state_two.json")).unwrap();
    assert_eq!(st.credentials().len(), 2);
    let raw_ast: PasskeyAuthentication = serde_json::from_str(&raw("raw_ast.json")).unwrap();
    assert_eq!(raw_ast.credentials().len(), 1);
}
