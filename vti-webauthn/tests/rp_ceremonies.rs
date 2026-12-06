//! Relying-party ceremonies: round trips for each algorithm, and one
//! negative test per check (WebAuthn L3 §7.1, §7.2).

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ciborium::Value as C;
use common::*;
use serde_json::json;
use vti_webauthn::rp::*;

fn err<T: std::fmt::Debug>(r: Result<T, WebauthnError>) -> WebauthnError {
    r.expect_err("must fail")
}

// ── Round trips ─────────────────────────────────────────────────────────

fn round_trip(key: Key, alg: CoseAlgorithm) {
    let id = vec![0x42; 16];
    let mut pk = register(&key, &id);
    assert_eq!(pk.algorithm(), Some(alg));
    assert_eq!(pk.cred_id().as_slice(), id.as_slice());
    assert_eq!(pk.counter(), 0);
    assert!(pk.user_verified());

    let r = authenticate_with(&pk, &key, &Shape::get()).expect("first assertion");
    assert!(r.user_verified());
    assert_eq!(r.counter(), 1);
    assert!(r.needs_update());
    assert_eq!(pk.update_credential(&r), Some(true));
    assert_eq!(pk.counter(), 1);

    // The stored record survives a JSON round trip and still verifies.
    let pk: Passkey = serde_json::from_str(&serde_json::to_string(&pk).unwrap()).unwrap();
    let r = authenticate_with(
        &pk,
        &key,
        &Shape {
            counter: 2,
            ..Shape::get()
        },
    )
    .unwrap();
    assert_eq!(r.counter(), 2);
}

#[test]
fn ed25519_registers_and_authenticates() {
    round_trip(Key::ed25519(), CoseAlgorithm::EdDsa);
}

#[test]
fn es256_registers_and_authenticates() {
    round_trip(Key::p256(), CoseAlgorithm::Es256);
}

#[test]
fn rs256_registers_and_authenticates() {
    round_trip(Key::rsa(), CoseAlgorithm::Rs256);
}

#[test]
fn creation_options_offer_what_was_asked_and_state_survives_json() {
    let rp = rp();
    let (ccr, state) = rp
        .start_registration(
            uuid::Uuid::nil(),
            "n",
            "d",
            &[CoseAlgorithm::EdDsa, CoseAlgorithm::Es256],
            Some(vec![vec![9u8; 4].into()]),
        )
        .unwrap();
    let algs: Vec<i64> = ccr
        .public_key
        .pub_key_cred_params
        .iter()
        .map(|p| p.alg)
        .collect();
    assert_eq!(algs, [-8, -7]);
    assert_eq!(ccr.public_key.challenge.len(), CHALLENGE_LEN);
    assert_eq!(state.challenge(), ccr.public_key.challenge.as_slice());
    let back: PasskeyRegistration =
        serde_json::from_str(&serde_json::to_string(&state).unwrap()).unwrap();
    assert_eq!(back, state);
    // Two starts never share a challenge.
    let (ccr2, _) = rp
        .start_passkey_registration(uuid::Uuid::nil(), "n", "d", None)
        .unwrap();
    assert_ne!(ccr.public_key.challenge, ccr2.public_key.challenge);
}

// ── Registration negatives ──────────────────────────────────────────────

fn reg_err(shape: Shape) -> WebauthnError {
    err(register_with(
        &Key::ed25519(),
        &[1; 16],
        &all_algs(),
        &shape,
    ))
}

#[test]
fn registration_refuses_wrong_client_data() {
    use WebauthnError::*;
    assert_eq!(
        reg_err(Shape {
            ctype: "webauthn.get".into(),
            ..Shape::create()
        }),
        InvalidClientDataType
    );
    assert_eq!(
        reg_err(Shape {
            challenge: Some(vec![1; 32]),
            ..Shape::create()
        }),
        MismatchedChallenge
    );
    assert_eq!(
        reg_err(Shape {
            origin: "https://evil.example".into(),
            ..Shape::create()
        }),
        InvalidRPOrigin
    );
    assert_eq!(
        reg_err(Shape {
            origin: "http://vtc.example.com".into(),
            ..Shape::create()
        }),
        InvalidRPOrigin
    );
    assert_eq!(
        reg_err(Shape {
            origin: "https://vtc.example.com:8443".into(),
            ..Shape::create()
        }),
        InvalidRPOrigin
    );
    assert_eq!(
        reg_err(Shape {
            origin: "https://a.vtc.example.com".into(),
            ..Shape::create()
        }),
        InvalidRPOrigin
    );
    assert_eq!(
        reg_err(Shape {
            origin: "https://vtc.example.com/x".into(),
            ..Shape::create()
        }),
        InvalidRPOrigin
    );
    assert_eq!(
        reg_err(Shape {
            cross_origin: Some(json!(true)),
            ..Shape::create()
        }),
        CredentialCrossOrigin
    );
    assert_eq!(
        reg_err(Shape {
            top_origin: Some("https://evil.example".into()),
            ..Shape::create()
        }),
        InvalidRPOrigin
    );
    assert!(matches!(
        reg_err(Shape {
            cross_origin: Some(json!("true")),
            ..Shape::create()
        }),
        Malformed(_)
    ));
}

#[test]
fn registration_accepts_equivalent_origin_spellings() {
    for o in [
        "https://vtc.example.com/",
        "https://vtc.example.com:443",
        "https://VTC.example.com",
    ] {
        register_with(
            &Key::ed25519(),
            &[1; 16],
            &all_algs(),
            &Shape {
                origin: o.into(),
                ..Shape::create()
            },
        )
        .unwrap_or_else(|e| panic!("{o}: {e}"));
    }
    register_with(
        &Key::ed25519(),
        &[1; 16],
        &all_algs(),
        &Shape {
            top_origin: Some(ORIGIN.into()),
            ..Shape::create()
        },
    )
    .unwrap();
}

#[test]
fn registration_refuses_wrong_authenticator_data() {
    use WebauthnError::*;
    assert_eq!(
        reg_err(Shape {
            rp_id: "evil.example".into(),
            ..Shape::create()
        }),
        InvalidRPIDHash
    );
    assert_eq!(
        reg_err(Shape {
            flags: FLAG_UV | FLAG_AT,
            ..Shape::create()
        }),
        UserNotPresent
    );
    assert_eq!(
        reg_err(Shape {
            flags: FLAG_UP | FLAG_AT,
            ..Shape::create()
        }),
        UserNotVerified
    );
    assert_eq!(
        reg_err(Shape {
            flags: FLAG_UP | FLAG_UV,
            ..Shape::create()
        }),
        MissingAttestedCredentialData
    );
    assert_eq!(
        reg_err(Shape {
            flags: FLAG_UP | FLAG_UV | FLAG_AT | FLAG_BS,
            ..Shape::create()
        }),
        InconsistentBackupFlags
    );
    assert!(matches!(
        reg_err(Shape {
            trailing: vec![0xff],
            ..Shape::create()
        }),
        Malformed(_)
    ));
    assert!(matches!(
        reg_err(Shape {
            flags: FLAG_UP | FLAG_UV | FLAG_AT | FLAG_ED,
            ..Shape::create()
        }),
        Malformed(_)
    ));
}

#[test]
fn registration_records_backup_flags_and_cred_protect() {
    let ext = cbor(&C::Map(vec![(
        C::Text("credProtect".into()),
        C::Integer(2.into()),
    )]));
    let pk = register_with(
        &Key::p256(),
        &[1; 16],
        &all_algs(),
        &Shape {
            flags: FLAG_UP | FLAG_UV | FLAG_AT | FLAG_BE | FLAG_BS | FLAG_ED,
            trailing: ext,
            ..Shape::create()
        },
    )
    .unwrap();
    assert!(pk.backup_eligible() && pk.backup_state());
    let v = serde_json::to_value(&pk).unwrap();
    assert_eq!(
        v["cred"]["extensions"]["cred_protect"],
        json!({"Set": "userVerificationOptionalWithCredentialIDList"})
    );
}

#[test]
fn registration_refuses_an_algorithm_the_ceremony_did_not_offer() {
    // RS256 is not offered by default: an RS256 registration is refused.
    let r = register_with(&Key::rsa(), &[1; 16], &DEFAULT_ALGORITHMS, &Shape::create());
    assert_eq!(err(r), WebauthnError::AlgorithmNotAllowed);
    let r = register_with(
        &Key::rsa(),
        &[1; 16],
        &[CoseAlgorithm::EdDsa, CoseAlgorithm::Es256],
        &Shape::create(),
    );
    assert_eq!(err(r), WebauthnError::AlgorithmNotAllowed);
}

#[test]
fn registration_refuses_bad_cose_keys() {
    let key = |m: Vec<(C, C)>| Shape {
        cose: Some(cbor(&C::Map(m))),
        ..Shape::create()
    };
    let i = |n: i64| C::Integer(n.into());
    // OKP with alg ES256.
    assert!(matches!(
        reg_err(key(vec![
            (i(1), i(1)),
            (i(3), i(-7)),
            (i(-1), i(6)),
            (i(-2), C::Bytes(vec![1; 32]))
        ])),
        WebauthnError::InvalidCoseKey(_)
    ));
    // Ed448.
    assert_eq!(
        reg_err(key(vec![
            (i(1), i(1)),
            (i(3), i(-8)),
            (i(-1), i(7)),
            (i(-2), C::Bytes(vec![1; 57]))
        ])),
        WebauthnError::UnsupportedAlgorithm
    );
    // Short Ed25519 x.
    assert!(matches!(
        reg_err(key(vec![
            (i(1), i(1)),
            (i(3), i(-8)),
            (i(-1), i(6)),
            (i(-2), C::Bytes(vec![1; 31]))
        ])),
        WebauthnError::InvalidCoseKey(_)
    ));
    // ES384: not supported here.
    assert_eq!(
        reg_err(key(vec![
            (i(1), i(2)),
            (i(3), i(-35)),
            (i(-1), i(2)),
            (i(-2), C::Bytes(vec![1; 48])),
            (i(-3), C::Bytes(vec![1; 48]))
        ])),
        WebauthnError::UnsupportedAlgorithm
    );
    // P-256 point off the curve.
    assert!(matches!(
        reg_err(key(vec![
            (i(1), i(2)),
            (i(3), i(-7)),
            (i(-1), i(1)),
            (i(-2), C::Bytes(vec![1; 32])),
            (i(-3), C::Bytes(vec![1; 32]))
        ])),
        WebauthnError::InvalidCoseKey(_)
    ));
    // RSA-1024.
    assert!(matches!(
        reg_err(key(vec![
            (i(1), i(3)),
            (i(3), i(-257)),
            (i(-1), C::Bytes(vec![0xc5; 128])),
            (i(-2), C::Bytes(vec![1, 0, 1]))
        ])),
        WebauthnError::InvalidCoseKey(_)
    ));
    // Duplicate label.
    assert!(matches!(
        reg_err(key(vec![
            (i(1), i(1)),
            (i(1), i(1)),
            (i(3), i(-8)),
            (i(-1), i(6)),
            (i(-2), C::Bytes(vec![1; 32]))
        ])),
        WebauthnError::InvalidCoseKey(_)
    ));
    // Truncated.
    assert!(matches!(
        reg_err(Shape {
            cose: Some(vec![0xa4, 0x01, 0x01]),
            ..Shape::create()
        }),
        WebauthnError::Malformed(_)
    ));
}

#[test]
fn registration_checks_credential_ids() {
    use WebauthnError::*;
    let k = Key::ed25519();
    let r = |id: &[u8], s: Shape| register_with(&k, id, &all_algs(), &s);
    assert!(r(&[1], Shape::create()).is_ok());
    assert!(r(&vec![1; 1023], Shape::create()).is_ok());
    assert!(matches!(
        err(r(&vec![1; 1024], Shape::create())),
        InvalidCredentialId(_)
    ));
    assert!(matches!(
        err(r(&[], Shape::create())),
        InvalidCredentialId(_)
    ));
    assert!(matches!(
        err(r(
            &[1; 16],
            Shape {
                raw_id: Some(vec![2; 16]),
                ..Shape::create()
            }
        )),
        InvalidCredentialId(_)
    ));
    assert!(matches!(
        err(r(
            &[1; 16],
            Shape {
                id: Some(B64.encode([2u8; 16])),
                ..Shape::create()
            }
        )),
        InvalidCredentialId(_)
    ));
    assert!(matches!(
        err(r(
            &[1; 16],
            Shape {
                cred_type: "other".into(),
                ..Shape::create()
            }
        )),
        Malformed(_)
    ));
}

#[test]
fn registration_refuses_an_excluded_credential() {
    let rp = rp();
    let k = Key::ed25519();
    let (ccr, state) = rp
        .start_registration(
            uuid::Uuid::nil(),
            "u",
            "U",
            &all_algs(),
            Some(vec![vec![7u8; 16].into()]),
        )
        .unwrap();
    let ch = ccr.public_key.challenge.as_slice();
    let excluded: RegisterPublicKeyCredential =
        serde_json::from_value(registration(&k, &[7; 16], ch, &Shape::create())).unwrap();
    assert_eq!(
        err(common::finish_reg(&rp, &excluded, &state)),
        WebauthnError::CredentialExcluded
    );
    let other: RegisterPublicKeyCredential =
        serde_json::from_value(registration(&k, &[8; 16], ch, &Shape::create())).unwrap();
    common::finish_reg(&rp, &other, &state).unwrap();
}

#[test]
fn attestation_policy() {
    use WebauthnError::*;
    let i = |n: i64| C::Integer(n.into());
    let t = |s: &str| C::Text(s.into());
    let reg = |key: Key, s: Shape| register_with(&key, &[1; 16], &all_algs(), &s);
    // none: an empty statement (§8.7), and nothing else.
    reg(Key::ed25519(), Shape::create()).unwrap();
    assert!(matches!(
        reg(
            Key::ed25519(),
            Shape {
                att_stmt: Some(C::Map(vec![(t("x"), i(1))])),
                ..Shape::create()
            },
        ),
        Err(AttestationStatementInvalid(_))
    ));
    // packed self attestation, each algorithm.
    for k in [Key::ed25519(), Key::p256(), Key::rsa()] {
        let pk = reg(
            k,
            Shape {
                fmt: "packed".into(),
                packed_self: true,
                ..Shape::create()
            },
        )
        .unwrap();
        let v = serde_json::to_value(&pk).unwrap();
        assert_eq!(v["cred"]["attestation"]["data"], "Self_");
        assert_eq!(v["cred"]["attestation_format"], "packed");
    }
    // packed self with a bad signature, a mismatched alg, no alg.
    let packed = |stmt: Vec<(C, C)>| Shape {
        fmt: "packed".into(),
        att_stmt: Some(C::Map(stmt)),
        ..Shape::create()
    };
    assert!(matches!(
        err(reg(
            Key::ed25519(),
            packed(vec![(t("alg"), i(-8)), (t("sig"), C::Bytes(vec![0; 64]))])
        )),
        AttestationStatementInvalid(_)
    ));
    assert!(matches!(
        err(reg(
            Key::ed25519(),
            packed(vec![(t("alg"), i(-7)), (t("sig"), C::Bytes(vec![0; 64]))])
        )),
        AttestationStatementInvalid(_)
    ));
    assert!(matches!(
        err(reg(Key::ed25519(), packed(vec![]))),
        AttestationStatementInvalid(_)
    ));
    // Full attestation with a certificate that does not parse: class (a),
    // refused (it was accepted unverified before attestation was checked).
    assert!(matches!(
        err(reg(
            Key::ed25519(),
            packed(vec![
                (t("alg"), i(-7)),
                (t("sig"), C::Bytes(vec![0; 70])),
                (t("x5c"), C::Array(vec![C::Bytes(vec![0x30, 0])])),
            ]),
        )),
        AttestationStatementInvalid(_)
    ));
    // Formats with a certificate chain and an empty statement: refused.
    // android-safetynet is deprecated and not verified: accepted, recorded
    // unverified. (Valid statements of each: tests/attestation_formats.rs.)
    for f in ["fido-u2f", "tpm", "android-key", "apple"] {
        let r = reg(
            Key::p256(),
            Shape {
                fmt: f.into(),
                ..Shape::create()
            },
        );
        assert!(
            matches!(r, Err(AttestationStatementInvalid(_))),
            "{f}: {:?}",
            r.map(|_| ())
        );
    }
    let pk = reg(
        Key::p256(),
        Shape {
            fmt: "android-safetynet".into(),
            ..Shape::create()
        },
    )
    .unwrap();
    let info = pk.attestation_info().unwrap();
    assert_eq!(info.trust, AttestationTrust::Unverified);
    assert_eq!(info.reason, Some(UnverifiedReason::DeprecatedFormat));
    // Unknown formats register, recorded unverified: nothing checked.
    let info = reg(
        Key::ed25519(),
        Shape {
            fmt: "foo".into(),
            ..Shape::create()
        },
    )
    .expect("an unknown format registers")
    .attestation_info()
    .expect("recorded");
    assert_eq!(info.trust, AttestationTrust::Unverified);
    assert_eq!(info.reason, Some(UnverifiedReason::UnsupportedFormat));
}

#[test]
fn registration_refuses_garbage_attestation_objects() {
    let rp = rp();
    let (ccr, state) = rp
        .start_passkey_registration(uuid::Uuid::nil(), "u", "U", None)
        .unwrap();
    let good = registration(
        &Key::p256(),
        &[1; 16],
        ccr.public_key.challenge.as_slice(),
        &Shape::create(),
    );
    let ao = B64
        .decode(good["response"]["attestationObject"].as_str().unwrap())
        .unwrap();
    let mut variants: Vec<Vec<u8>> = (0..ao.len()).map(|n| ao[..n].to_vec()).collect();
    variants.push([ao.clone(), vec![0]].concat());
    variants.push(vec![0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
    variants.push(vec![0x80; 70_000]);
    for v in variants {
        let mut j = good.clone();
        j["response"]["attestationObject"] = json!(B64.encode(&v));
        let cred: RegisterPublicKeyCredential = serde_json::from_value(j).unwrap();
        assert!(common::finish_reg(&rp, &cred, &state).is_err());
    }
}

// ── Authentication negatives ────────────────────────────────────────────

fn auth_setup() -> (Key, Passkey) {
    let k = Key::ed25519();
    let pk = register(&k, &[3; 16]);
    (k, pk)
}

fn auth_err(shape: Shape) -> WebauthnError {
    let (k, pk) = auth_setup();
    err(authenticate_with(&pk, &k, &shape))
}

#[test]
fn authentication_refuses_wrong_client_data() {
    use WebauthnError::*;
    assert_eq!(
        auth_err(Shape {
            ctype: "webauthn.create".into(),
            ..Shape::get()
        }),
        InvalidClientDataType
    );
    assert_eq!(
        auth_err(Shape {
            challenge: Some(vec![1; 32]),
            ..Shape::get()
        }),
        MismatchedChallenge
    );
    assert_eq!(
        auth_err(Shape {
            origin: "https://evil.example".into(),
            ..Shape::get()
        }),
        InvalidRPOrigin
    );
    assert_eq!(
        auth_err(Shape {
            cross_origin: Some(json!(true)),
            ..Shape::get()
        }),
        CredentialCrossOrigin
    );
    assert_eq!(
        auth_err(Shape {
            top_origin: Some("https://evil.example".into()),
            ..Shape::get()
        }),
        InvalidRPOrigin
    );
}

#[test]
fn authentication_refuses_wrong_authenticator_data() {
    use WebauthnError::*;
    assert_eq!(
        auth_err(Shape {
            rp_id: "evil.example".into(),
            ..Shape::get()
        }),
        InvalidRPIDHash
    );
    assert_eq!(
        auth_err(Shape {
            flags: FLAG_UV,
            ..Shape::get()
        }),
        UserNotPresent
    );
    assert_eq!(
        auth_err(Shape {
            flags: FLAG_UP,
            ..Shape::get()
        }),
        UserNotVerified
    );
    assert_eq!(
        auth_err(Shape {
            flags: FLAG_UP | FLAG_UV | FLAG_BS,
            ..Shape::get()
        }),
        InconsistentBackupFlags
    );
    assert!(matches!(
        auth_err(Shape {
            flags: FLAG_UP | FLAG_UV | FLAG_AT,
            ..Shape::get()
        }),
        Malformed(_)
    ));
    assert!(matches!(
        auth_err(Shape {
            trailing: vec![1, 2, 3],
            ..Shape::get()
        }),
        Malformed(_)
    ));
    assert!(matches!(
        auth_err(Shape {
            flags: FLAG_UP | FLAG_UV | FLAG_ED,
            ..Shape::get()
        }),
        Malformed(_)
    ));
    // Extensions under ED are fine.
    let (k, pk) = auth_setup();
    let ext = cbor(&C::Map(vec![(C::Text("x".into()), C::Integer(1.into()))]));
    authenticate_with(
        &pk,
        &k,
        &Shape {
            flags: FLAG_UP | FLAG_UV | FLAG_ED,
            trailing: ext,
            ..Shape::get()
        },
    )
    .unwrap();
}

#[test]
fn authentication_refuses_a_bad_signature() {
    use WebauthnError::*;
    assert_eq!(
        auth_err(Shape {
            corrupt_sig: true,
            ..Shape::get()
        }),
        AuthenticationFailure
    );
    // Another key's signature.
    let (_, pk) = auth_setup();
    assert_eq!(
        err(authenticate_with(&pk, &Key::ed25519(), &Shape::get())),
        AuthenticationFailure
    );
    for k in [Key::p256(), Key::rsa()] {
        let pk = register(&k, &[4; 16]);
        assert_eq!(
            err(authenticate_with(
                &pk,
                &k,
                &Shape {
                    corrupt_sig: true,
                    ..Shape::get()
                }
            )),
            AuthenticationFailure
        );
    }
}

#[test]
fn authentication_refuses_a_credential_not_allowed() {
    let rp = rp();
    let (k1, pk1) = auth_setup();
    let k2 = Key::ed25519();
    let pk2 = register(&k2, &[5; 16]);
    let (rcr, state) = rp
        .start_passkey_authentication(std::slice::from_ref(&pk1))
        .unwrap();
    let j = assertion(
        &k2,
        pk2.cred_id(),
        rcr.public_key.challenge.as_slice(),
        &Shape::get(),
    );
    let cred: PublicKeyCredential = serde_json::from_value(j).unwrap();
    assert_eq!(
        err(common::finish_auth(&rp, &cred, &state)),
        WebauthnError::CredentialNotFound
    );
    // `id` and `rawId` must agree.
    let j = assertion(
        &k1,
        pk1.cred_id(),
        rcr.public_key.challenge.as_slice(),
        &Shape {
            id: Some(B64.encode([5u8; 16])),
            ..Shape::get()
        },
    );
    let cred: PublicKeyCredential = serde_json::from_value(j).unwrap();
    assert!(matches!(
        err(common::finish_auth(&rp, &cred, &state)),
        WebauthnError::InvalidCredentialId(_)
    ));
}

#[test]
fn a_challenge_is_bound_to_its_state() {
    // The state's challenge, not any challenge the client chose: an assertion
    // for one ceremony does not finish another (replay across ceremonies).
    let rp = rp();
    let (k, pk) = auth_setup();
    let (rcr1, _state1) = rp
        .start_passkey_authentication(std::slice::from_ref(&pk))
        .unwrap();
    let (_rcr2, state2) = rp
        .start_passkey_authentication(std::slice::from_ref(&pk))
        .unwrap();
    let j = assertion(
        &k,
        pk.cred_id(),
        rcr1.public_key.challenge.as_slice(),
        &Shape::get(),
    );
    let cred: PublicKeyCredential = serde_json::from_value(j).unwrap();
    assert_eq!(
        err(common::finish_auth(&rp, &cred, &state2)),
        WebauthnError::MismatchedChallenge
    );
    // A caller-chosen challenge.
    let (_, state3) =
        rp.start_passkey_authentication_with_challenge(std::slice::from_ref(&pk), b"issued");
    let j = assertion(&k, pk.cred_id(), b"issued", &Shape::get());
    let cred: PublicKeyCredential = serde_json::from_value(j).unwrap();
    common::finish_auth(&rp, &cred, &state3).unwrap();
}

#[test]
fn counter_policy() {
    let (k, mut pk) = auth_setup();
    // Both zero: an authenticator without a counter, accepted every time.
    let r = authenticate_with(
        &pk,
        &k,
        &Shape {
            counter: 0,
            ..Shape::get()
        },
    )
    .unwrap();
    assert!(!r.needs_update());
    assert_eq!(pk.update_credential(&r), Some(false));
    let r = authenticate_with(
        &pk,
        &k,
        &Shape {
            counter: 5,
            ..Shape::get()
        },
    )
    .unwrap();
    pk.update_credential(&r);
    for c in [0, 4, 5] {
        assert_eq!(
            err(authenticate_with(
                &pk,
                &k,
                &Shape {
                    counter: c,
                    ..Shape::get()
                }
            )),
            WebauthnError::CredentialPossibleCompromise,
            "counter {c} after 5"
        );
    }
    authenticate_with(
        &pk,
        &k,
        &Shape {
            counter: 6,
            ..Shape::get()
        },
    )
    .unwrap();
}

#[test]
fn backup_eligibility_may_appear_but_not_disappear() {
    let k = Key::p256();
    let mut pk = register(&k, &[6; 16]);
    assert!(!pk.backup_eligible());
    let r = authenticate_with(
        &pk,
        &k,
        &Shape {
            flags: FLAG_UP | FLAG_UV | FLAG_BE | FLAG_BS,
            ..Shape::get()
        },
    )
    .unwrap();
    assert_eq!(pk.update_credential(&r), Some(true));
    assert!(pk.backup_eligible() && pk.backup_state());
    assert_eq!(
        err(authenticate_with(
            &pk,
            &k,
            &Shape {
                counter: 2,
                ..Shape::get()
            }
        )),
        WebauthnError::BackupEligibilityChanged
    );
    // BS may clear.
    let r = authenticate_with(
        &pk,
        &k,
        &Shape {
            counter: 2,
            flags: FLAG_UP | FLAG_UV | FLAG_BE,
            ..Shape::get()
        },
    )
    .unwrap();
    pk.update_credential(&r);
    assert!(!pk.backup_state());
}

#[test]
fn update_ignores_another_credentials_result() {
    let (k, pk) = auth_setup();
    let r = authenticate_with(&pk, &k, &Shape::get()).unwrap();
    let mut other = register(&Key::ed25519(), &[9; 16]);
    assert_eq!(other.update_credential(&r), None);
}

#[test]
fn oversized_inputs_are_refused() {
    let (k, pk) = auth_setup();
    let rp = rp();
    let (rcr, state) = rp
        .start_passkey_authentication(std::slice::from_ref(&pk))
        .unwrap();
    let good = assertion(
        &k,
        pk.cred_id(),
        rcr.public_key.challenge.as_slice(),
        &Shape::get(),
    );
    for (member, len) in [
        ("signature", MAX_SIGNATURE_LEN + 1),
        ("authenticatorData", MAX_AUTHENTICATOR_DATA_LEN + 1),
        ("clientDataJSON", MAX_CLIENT_DATA_JSON_LEN + 1),
    ] {
        let mut j = good.clone();
        j["response"][member] = json!(B64.encode(vec![b' '; len]));
        let cred: PublicKeyCredential = serde_json::from_value(j).unwrap();
        assert!(
            matches!(
                common::finish_auth(&rp, &cred, &state),
                Err(WebauthnError::Malformed(_))
            ),
            "{member}"
        );
    }
    let mut j = good.clone();
    j["rawId"] = json!(B64.encode(vec![3u8; 1024]));
    j["id"] = j["rawId"].clone();
    let cred: PublicKeyCredential = serde_json::from_value(j).unwrap();
    assert!(matches!(
        common::finish_auth(&rp, &cred, &state),
        Err(WebauthnError::InvalidCredentialId(_))
    ));
}

#[test]
fn truncated_and_mutated_authenticator_data_never_panics() {
    let (k, pk) = auth_setup();
    let rp = rp();
    let (rcr, state) = rp
        .start_passkey_authentication(std::slice::from_ref(&pk))
        .unwrap();
    let good = assertion(
        &k,
        pk.cred_id(),
        rcr.public_key.challenge.as_slice(),
        &Shape::get(),
    );
    let ad = B64
        .decode(good["response"]["authenticatorData"].as_str().unwrap())
        .unwrap();
    for n in 0..ad.len() {
        for m in [ad[..n].to_vec(), {
            let mut x = ad.clone();
            x[n] ^= 0xff;
            x
        }] {
            let mut j = good.clone();
            j["response"]["authenticatorData"] = json!(B64.encode(&m));
            let cred: PublicKeyCredential = serde_json::from_value(j).unwrap();
            assert!(common::finish_auth(&rp, &cred, &state).is_err());
        }
    }
}

#[test]
fn relying_party_configuration_is_checked() {
    let u = |s: &str| url::Url::parse(s).unwrap();
    assert!(RelyingParty::new("example.com", &u("https://vtc.example.com"), "x").is_ok());
    assert!(RelyingParty::new("other.com", &u("https://vtc.example.com"), "x").is_err());
    assert!(RelyingParty::new("le.com", &u("https://example.com"), "x").is_err());
    assert!(RelyingParty::new("", &u("https://example.com"), "x").is_err());
    assert!(RelyingParty::new("localhost", &u("http://localhost:8100"), "x").is_ok());
}
