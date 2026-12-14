//! Attestation statement formats (WebAuthn L3 §8) against generated PKI,
//! and the FIDO MDS3 BLOB.
//!
//! Each test is one of three kinds, named by its prefix:
//!
//! - `verified_*`: a valid statement chaining to a trusted root registers
//!   and records what was established.
//! - `refused_*`: class (a) — the statement is cryptographically invalid or
//!   inconsistent with the authenticator data, and the registration fails.
//! - `unverified_*`: class (b) — the statement is valid but its provenance
//!   is not established; the registration goes ahead, recorded so.

mod common;

use std::sync::Arc;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
use ciborium::Value as C;
use rcgen::{
    BasicConstraints, CertificateParams, CustomExtension, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, SigningKey,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use vti_webauthn::rp::mds::{MdsBlob, MdsError};
use vti_webauthn::rp::*;

use common::{ORIGIN, RP_ID, Shape, cbor, client_data};

const AAGUID: [u8; 16] = [
    0x0b, 0x4f, 0x36, 0x99, 0x40, 0x16, 0x4f, 0xa5, 0x8e, 0x32, 0x99, 0x48, 0xe0, 0xdc, 0xe5, 0x9c,
];
const AAGUID_STR: &str = "0b4f3699-4016-4fa5-8e32-9948e0dce59c";
const FIDO_AAGUID_EXT: &[u64] = &[1, 3, 6, 1, 4, 1, 45724, 1, 1, 4];

// ---------------------------------------------------------------- DER bits

fn tlv(tag: &[u8], content: &[u8]) -> Vec<u8> {
    let mut out = tag.to_vec();
    let n = content.len();
    if n < 0x80 {
        out.push(n as u8);
    } else if n < 0x100 {
        out.extend([0x81, n as u8]);
    } else {
        out.extend([0x82, (n >> 8) as u8, n as u8]);
    }
    out.extend_from_slice(content);
    out
}

fn seq(items: &[Vec<u8>]) -> Vec<u8> {
    tlv(&[0x30], &items.concat())
}

fn octets(b: &[u8]) -> Vec<u8> {
    tlv(&[0x04], b)
}

fn int(v: u8) -> Vec<u8> {
    tlv(&[0x02], &[v])
}

fn oid(arcs: &[u64]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut push = |mut n: u64| {
        let mut tmp = vec![(n & 0x7f) as u8];
        n >>= 7;
        while n > 0 {
            tmp.push(((n & 0x7f) as u8) | 0x80);
            n >>= 7;
        }
        tmp.reverse();
        out.extend(tmp);
    };
    push(arcs[0] * 40 + arcs[1]);
    for a in &arcs[2..] {
        push(*a);
    }
    tlv(&[0x06], &out)
}

fn aaguid_ext(aaguid: &[u8; 16]) -> CustomExtension {
    CustomExtension::from_oid_content(FIDO_AAGUID_EXT, octets(aaguid))
}

// ---------------------------------------------------------------- PKI

struct Ca {
    der: Vec<u8>,
    issuer: Issuer<'static, KeyPair>,
}

fn ca(cn: &str) -> Ca {
    let key = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let mut p = CertificateParams::default();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    let der = p.self_signed(&key).unwrap().der().to_vec();
    Ca {
        der,
        issuer: Issuer::new(p, key),
    }
}

/// A §8.2.1-shaped attestation certificate's parameters.
fn packed_params() -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(DnType::CountryName, "SE");
    p.distinguished_name
        .push(DnType::OrganizationName, "Test Authenticators");
    p.distinguished_name
        .push(DnType::OrganizationalUnitName, "Authenticator Attestation");
    p.distinguished_name
        .push(DnType::CommonName, "Test Key Series");
    p.is_ca = IsCa::ExplicitNoCa;
    p.custom_extensions = vec![aaguid_ext(&AAGUID)];
    p
}

fn issue(p: &CertificateParams, key: &KeyPair, ca: &Ca) -> Vec<u8> {
    p.signed_by(key, &ca.issuer).unwrap().der().to_vec()
}

// ---------------------------------------------------------------- ceremony

/// The credential key: P-256, so it can also be a certificate's key.
fn cose_p256(key: &KeyPair) -> Vec<u8> {
    let p = key.public_key_raw();
    cbor(&C::Map(vec![
        (C::Integer(1.into()), C::Integer(2.into())),
        (C::Integer(3.into()), C::Integer((-7).into())),
        (C::Integer((-1).into()), C::Integer(1.into())),
        (C::Integer((-2).into()), C::Bytes(p[1..33].to_vec())),
        (C::Integer((-3).into()), C::Bytes(p[33..65].to_vec())),
    ]))
}

const CRED_ID: &[u8] = b"attested-credential-0001";

fn auth_data(cred: &KeyPair, aaguid: &[u8; 16]) -> Vec<u8> {
    let s = Shape::create();
    let mut ad = Sha256::digest(RP_ID.as_bytes()).to_vec();
    ad.push(s.flags);
    ad.extend_from_slice(&s.counter.to_be_bytes());
    ad.extend_from_slice(aaguid);
    ad.extend_from_slice(&(CRED_ID.len() as u16).to_be_bytes());
    ad.extend_from_slice(CRED_ID);
    ad.extend_from_slice(&cose_p256(cred));
    ad
}

/// What a statement builder is given.
struct Signed<'a> {
    ad: &'a [u8],
    cdh: &'a [u8],
}

impl Signed<'_> {
    fn data(&self) -> Vec<u8> {
        [self.ad, self.cdh].concat()
    }
}

fn register(
    trust: Option<Arc<AttestationTrustStore>>,
    cred: &KeyPair,
    aaguid: &[u8; 16],
    fmt: &str,
    stmt: impl FnOnce(&Signed<'_>) -> C,
) -> Result<Passkey, WebauthnError> {
    let mut rp = common::rp();
    if let Some(t) = trust {
        rp = rp.with_attestation_trust(t);
    }
    let (ccr, state) = rp
        .start_registration_with_attestation(
            uuid::Uuid::from_u128(7),
            "u",
            "U",
            &[CoseAlgorithm::Es256],
            None,
            AttestationConveyance::Direct,
        )
        .unwrap();
    let cdj = client_data(&Shape::create(), ccr.public_key.challenge.as_slice());
    let cdh = Sha256::digest(&cdj).to_vec();
    let ad = auth_data(cred, aaguid);
    let att_stmt = stmt(&Signed { ad: &ad, cdh: &cdh });
    let ao = cbor(&C::Map(vec![
        (C::Text("fmt".into()), C::Text(fmt.into())),
        (C::Text("attStmt".into()), att_stmt),
        (C::Text("authData".into()), C::Bytes(ad)),
    ]));
    let j = json!({
        "id": B64.encode(CRED_ID),
        "rawId": B64.encode(CRED_ID),
        "type": "public-key",
        "response": { "attestationObject": B64.encode(ao), "clientDataJSON": B64.encode(cdj) },
    });
    let reg: RegisterPublicKeyCredential = serde_json::from_value(j).unwrap();
    common::finish_reg(&rp, &reg, &state)
}

fn info(pk: &Passkey) -> AttestationInfo {
    pk.attestation_info().expect("an attestation record")
}

fn stmt(alg: i64, sig: Vec<u8>, x5c: &[&[u8]]) -> C {
    let mut m = vec![
        (C::Text("alg".into()), C::Integer(alg.into())),
        (C::Text("sig".into()), C::Bytes(sig)),
    ];
    if !x5c.is_empty() {
        m.push((
            C::Text("x5c".into()),
            C::Array(x5c.iter().map(|c| C::Bytes(c.to_vec())).collect()),
        ));
    }
    C::Map(m)
}

fn configured(root: &Ca, description: &str) -> Arc<AttestationTrustStore> {
    let r = ConfiguredRoot::from_der(root.der.clone(), Some(description.into()), &[]).unwrap();
    Arc::new(AttestationTrustStore::new(false, vec![r]))
}

fn assert_refused(r: Result<Passkey, WebauthnError>, why: &str) {
    match r {
        Err(WebauthnError::AttestationStatementInvalid(m)) => {
            assert!(m.contains(why), "refused for {m:?}, expected {why:?}")
        }
        Err(e) => panic!("refused with {e:?}, expected an invalid statement ({why})"),
        Ok(_) => panic!("registered, expected a refusal ({why})"),
    }
}

/// A registration that went ahead with a certificate off its format's
/// profile: recorded unverified, `nonConformingCertificate`, never verified.
fn assert_nonconforming(r: Result<Passkey, WebauthnError>, what: &str) {
    let pk = r.unwrap_or_else(|e| panic!("{what}: refused with {e:?}, expected to register"));
    let i = info(&pk);
    assert_eq!(i.trust, AttestationTrust::Unverified, "{what}");
    assert_eq!(
        i.reason,
        Some(UnverifiedReason::NonConformingCertificate),
        "{what}"
    );
    assert!(i.certificate_sha256.is_some(), "{what}");
}

/// A packed statement over `ad ‖ cdh` with a leaf from `params` under `ca`.
fn packed(ca: &Ca, params: CertificateParams) -> impl FnOnce(&Signed<'_>) -> C {
    let att = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = issue(&params, &att, ca);
    move |s| stmt(-7, att.sign(&s.data()).unwrap(), &[&leaf])
}

// ---------------------------------------------------------------- packed

#[test]
fn verified_packed_through_a_configured_root() {
    let root = ca("Test Attestation Root");
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(
        Some(configured(&root, "Test Key Series")),
        &cred,
        &AAGUID,
        "packed",
        packed(&root, packed_params()),
    )
    .expect("registers");
    let i = info(&pk);
    assert_eq!(i.trust, AttestationTrust::Verified);
    assert!(i.is_verified());
    assert_eq!(i.attestation_type, AttestationType::BasicOrAttCa);
    assert_eq!(i.format, "packed");
    assert_eq!(i.aaguid.as_deref(), Some(AAGUID_STR));
    assert_eq!(i.description.as_deref(), Some("Test Key Series"));
    assert_eq!(i.trust_source, Some(TrustSource::Configured));
    assert_eq!(i.reason, None);
    assert!(i.certificate_sha256.is_some());
    // The legacy member is what the previous release wrote.
    let stored = serde_json::to_value(&pk).unwrap();
    assert_eq!(stored["cred"]["attestation"]["data"], "None");
    assert_eq!(stored["cred"]["fido_attestation"]["trust"], "verified");
}

#[test]
fn verified_packed_through_an_intermediate() {
    let root = ca("Test Attestation Root");
    let mut ip = CertificateParams::default();
    ip.distinguished_name = DistinguishedName::new();
    ip.distinguished_name
        .push(DnType::CommonName, "Test Intermediate");
    ip.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ip.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ikey = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let ider = issue(&ip, &ikey, &root);
    let inter = Ca {
        der: ider.clone(),
        issuer: Issuer::new(ip, ikey),
    };
    let att = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = issue(&packed_params(), &att, &inter);
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(
        Some(configured(&root, "r")),
        &cred,
        &AAGUID,
        "packed",
        |s| stmt(-7, att.sign(&s.data()).unwrap(), &[&leaf, &ider]),
    )
    .unwrap();
    assert_eq!(info(&pk).trust, AttestationTrust::Verified);
}

#[test]
fn verified_self_attestation_and_none_are_recorded() {
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(None, &cred, &AAGUID, "packed", |s| {
        stmt(-7, cred.sign(&s.data()).unwrap(), &[])
    })
    .unwrap();
    let i = info(&pk);
    assert_eq!(i.trust, AttestationTrust::SelfAttested);
    assert_eq!(i.attestation_type, AttestationType::SelfAttestation);
    assert_eq!(i.aaguid.as_deref(), Some(AAGUID_STR));
    assert_eq!(
        serde_json::to_value(&pk).unwrap()["cred"]["attestation"]["data"],
        "Self_"
    );

    let pk = register(None, &cred, &[0; 16], "none", |_| C::Map(vec![])).unwrap();
    let i = info(&pk);
    assert_eq!(i.trust, AttestationTrust::None);
    assert_eq!(i.format, "none");
    assert_eq!(i.aaguid, None);
}

#[test]
fn refused_packed_bad_signature() {
    let root = ca("r");
    let att = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = issue(&packed_params(), &att, &root);
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let r = register(
        Some(configured(&root, "r")),
        &cred,
        &AAGUID,
        "packed",
        |s| {
            let mut d = s.data();
            d[0] ^= 1;
            stmt(-7, att.sign(&d).unwrap(), &[&leaf])
        },
    );
    assert_refused(r, "signature does not verify");
}

#[test]
fn refused_packed_aaguid_mismatch() {
    let root = ca("r");
    let mut p = packed_params();
    p.custom_extensions = vec![aaguid_ext(&[7; 16])];
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    // Even with no trust configured: (a) does not depend on trust.
    let r = register(None, &cred, &AAGUID, "packed", packed(&root, p));
    assert_refused(r, "AAGUID in the certificate");
}

/// §8.2.1 certificate-profile departures register, recorded unverified —
/// even under a root that would otherwise verify them. Refusal is kept for
/// what is cryptographically wrong.
#[test]
fn unverified_packed_certificate_off_profile() {
    let root = ca("r");
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let with_subject = |attrs: &[(DnType, &str)]| {
        let mut p = packed_params();
        p.distinguished_name = DistinguishedName::new();
        for (t, v) in attrs {
            p.distinguished_name.push(t.clone(), *v);
        }
        p
    };
    let ou = (DnType::OrganizationalUnitName, "Authenticator Attestation");
    let cases: Vec<(&str, CertificateParams)> = vec![
        ("critical AAGUID extension", {
            let mut p = packed_params();
            let mut e = aaguid_ext(&AAGUID);
            e.set_criticality(true);
            p.custom_extensions = vec![e];
            p
        }),
        ("CA leaf", {
            let mut p = packed_params();
            p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            p
        }),
        (
            "wrong OU",
            with_subject(&[
                (DnType::CountryName, "SE"),
                (DnType::OrganizationName, "Test"),
                (DnType::OrganizationalUnitName, "Something Else"),
                (DnType::CommonName, "Test"),
            ]),
        ),
        (
            "missing OU",
            with_subject(&[
                (DnType::CountryName, "SE"),
                (DnType::OrganizationName, "Test"),
                (DnType::CommonName, "Test"),
            ]),
        ),
        (
            "missing C",
            with_subject(&[
                (DnType::OrganizationName, "Test"),
                ou.clone(),
                (DnType::CommonName, "Test"),
            ]),
        ),
        (
            "missing O",
            with_subject(&[
                (DnType::CountryName, "SE"),
                ou.clone(),
                (DnType::CommonName, "Test"),
            ]),
        ),
        (
            "missing CN",
            with_subject(&[
                (DnType::CountryName, "SE"),
                (DnType::OrganizationName, "Test"),
                ou.clone(),
            ]),
        ),
    ];
    for (what, p) in cases {
        assert_nonconforming(
            register(
                Some(configured(&root, "r")),
                &cred,
                &AAGUID,
                "packed",
                packed(&root, p),
            ),
            what,
        );
    }
}

/// An off-profile certificate does not excuse a bad signature: the
/// signature is checked first, and refuses.
#[test]
fn refused_packed_off_profile_with_a_bad_signature() {
    let root = ca("r");
    let mut p = packed_params();
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let att = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = issue(&p, &att, &root);
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    assert_refused(
        register(None, &cred, &AAGUID, "packed", move |s| {
            let mut sig = att.sign(&s.data()).unwrap();
            let n = sig.len() - 1;
            sig[n] ^= 1;
            stmt(-7, sig, &[&leaf])
        }),
        "signature",
    );
}

#[test]
fn refused_packed_alg_not_fitting_the_key() {
    let root = ca("r");
    let att = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = issue(&packed_params(), &att, &root);
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let r = register(None, &cred, &AAGUID, "packed", |s| {
        stmt(-257, att.sign(&s.data()).unwrap(), &[&leaf])
    });
    assert_refused(r, "alg does not fit");
}

#[test]
fn refused_x5c_that_is_not_a_certificate() {
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let r = register(None, &cred, &AAGUID, "packed", |_| {
        stmt(-7, vec![1, 2, 3], &[&[0x30, 0x00]])
    });
    assert_refused(r, "does not parse");
}

#[test]
fn refused_self_attestation_with_the_wrong_key() {
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let other = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let r = register(None, &cred, &AAGUID, "packed", |s| {
        stmt(-7, other.sign(&s.data()).unwrap(), &[])
    });
    assert_refused(r, "self-attestation");
}

#[test]
fn unverified_packed_unknown_root() {
    let root = ca("The real root");
    let other = ca("Some other root");
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(
        Some(configured(&other, "o")),
        &cred,
        &AAGUID,
        "packed",
        packed(&root, packed_params()),
    )
    .expect("registers");
    let i = info(&pk);
    assert_eq!(i.trust, AttestationTrust::Unverified);
    assert_eq!(i.reason, Some(UnverifiedReason::ChainNotTrusted));
    assert_eq!(i.aaguid.as_deref(), Some(AAGUID_STR));
    assert_eq!(i.description, None);
}

#[test]
fn unverified_without_any_trust() {
    let root = ca("r");
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(
        None,
        &cred,
        &AAGUID,
        "packed",
        packed(&root, packed_params()),
    )
    .unwrap();
    assert_eq!(info(&pk).reason, Some(UnverifiedReason::TrustNotConfigured));

    // MDS disabled and no configured roots: the same.
    let store = Arc::new(AttestationTrustStore::new(false, vec![]));
    let pk = register(
        Some(store),
        &cred,
        &AAGUID,
        "packed",
        packed(&root, packed_params()),
    )
    .unwrap();
    assert_eq!(info(&pk).trust, AttestationTrust::Unverified);
    assert_eq!(info(&pk).reason, Some(UnverifiedReason::TrustNotConfigured));
}

#[test]
fn unverified_configured_root_restricted_to_other_aaguids() {
    let root = ca("r");
    let r = ConfiguredRoot::from_der(
        root.der.clone(),
        None,
        &["00000000-0000-0000-0000-000000000001".into()],
    )
    .unwrap();
    let store = Arc::new(AttestationTrustStore::new(false, vec![r]));
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(
        Some(store),
        &cred,
        &AAGUID,
        "packed",
        packed(&root, packed_params()),
    )
    .unwrap();
    assert_eq!(info(&pk).reason, Some(UnverifiedReason::NoTrustAnchor));
}

// ---------------------------------------------------------------- fido-u2f

fn u2f_stmt(att: &KeyPair, x5c: &[&[u8]], cred: &KeyPair) -> impl FnOnce(&Signed<'_>) -> C {
    let p = cred.public_key_raw().to_vec();
    let x5c: Vec<Vec<u8>> = x5c.iter().map(|c| c.to_vec()).collect();
    move |s| {
        let data = [&[0u8][..], &s.ad[..32], s.cdh, CRED_ID, &p].concat();
        C::Map(vec![
            (C::Text("sig".into()), C::Bytes(att.sign(&data).unwrap())),
            (
                C::Text("x5c".into()),
                C::Array(x5c.into_iter().map(C::Bytes).collect()),
            ),
        ])
    }
}

fn u2f_leaf(root: &Ca, att: &KeyPair) -> Vec<u8> {
    let mut p = CertificateParams::default();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name
        .push(DnType::CommonName, "U2F Test Key");
    issue(&p, att, root)
}

#[test]
fn verified_fido_u2f_through_metadata_key_identifier() {
    let mds = MdsPki::new();
    let root = ca("U2F Root");
    let att = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = u2f_leaf(&root, &att);
    // The key identifier MDS lists: SHA-1 of the subject public key.
    let parsed = x509_parser::parse_x509_certificate(&leaf).unwrap().1;
    let kid = hex(aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
        &parsed.public_key().subject_public_key.data,
    )
    .as_ref());
    let blob = mds.blob(
        10,
        &soon(),
        json!([{
            "attestationCertificateKeyIdentifiers": [kid],
            "metadataStatement": {
                "description": "Test U2F Key",
                "attestationRootCertificates": [STANDARD.encode(&root.der)],
            },
            "statusReports": [{"status": "FIDO_CERTIFIED", "effectiveDate": "2020-01-01"}],
        }]),
    );
    let store = mds.store();
    store.load_blob(&blob, now()).unwrap();
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(
        Some(store),
        &cred,
        &[0; 16],
        "fido-u2f",
        u2f_stmt(&att, &[&leaf], &cred),
    )
    .expect("registers");
    let i = info(&pk);
    assert_eq!(i.trust, AttestationTrust::Verified, "{i:?}");
    assert_eq!(i.description.as_deref(), Some("Test U2F Key"));
    assert_eq!(i.trust_source, Some(TrustSource::FidoMds));
    assert_eq!(i.aaguid, None);
    assert_eq!(i.mds_serial, Some(10));
}

#[test]
fn refused_fido_u2f_two_certificates_or_bad_signature() {
    let root = ca("U2F Root");
    let att = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = u2f_leaf(&root, &att);
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    assert_refused(
        register(
            None,
            &cred,
            &[0; 16],
            "fido-u2f",
            u2f_stmt(&att, &[&leaf, &root.der], &cred),
        ),
        "exactly one certificate",
    );
    // Signed over another credential's key.
    let other = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    assert_refused(
        register(
            None,
            &cred,
            &[0; 16],
            "fido-u2f",
            u2f_stmt(&att, &[&leaf], &other),
        ),
        "signature does not verify",
    );
}

// ---------------------------------------------------------------- tpm

fn tpm2b(b: &[u8]) -> Vec<u8> {
    [&(b.len() as u16).to_be_bytes()[..], b].concat()
}

fn pub_area(cred: &KeyPair) -> Vec<u8> {
    let p = cred.public_key_raw();
    [
        &0x0023u16.to_be_bytes()[..], // ECC
        &0x000Bu16.to_be_bytes(),     // nameAlg SHA-256
        &0x0004_0072u32.to_be_bytes(),
        &tpm2b(&[]),
        &0x0010u16.to_be_bytes(), // symmetric NULL
        &0x0010u16.to_be_bytes(), // scheme NULL
        &0x0003u16.to_be_bytes(), // NIST P-256
        &0x0010u16.to_be_bytes(), // kdf NULL
        &tpm2b(&p[1..33]),
        &tpm2b(&p[33..65]),
    ]
    .concat()
}

fn cert_info(extra: &[u8], pub_area: &[u8]) -> Vec<u8> {
    let name = [&0x000Bu16.to_be_bytes()[..], &Sha256::digest(pub_area)].concat();
    [
        &0xff54_4347u32.to_be_bytes()[..],
        &0x8017u16.to_be_bytes(),
        &tpm2b(&[1, 2]),
        &tpm2b(extra),
        &[0u8; 17],
        &[0u8; 8],
        &tpm2b(&name),
        &tpm2b(&[]),
    ]
    .concat()
}

fn aik_params() -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name = DistinguishedName::new();
    p.is_ca = IsCa::ExplicitNoCa;
    p.extended_key_usages = vec![ExtendedKeyUsagePurpose::Other(vec![2, 23, 133, 8, 3])];
    let rdn = |arcs: &[u64], v: &str| tlv(&[0x31], &seq(&[oid(arcs), tlv(&[0x0c], v.as_bytes())]));
    let name = seq(&[
        rdn(&[2, 23, 133, 2, 1], "id:FFFFF1D0"),
        rdn(&[2, 23, 133, 2, 2], "Test TPM"),
        rdn(&[2, 23, 133, 2, 3], "id:00010002"),
    ]);
    let mut san = CustomExtension::from_oid_content(&[2, 5, 29, 17], seq(&[tlv(&[0xa4], &name)]));
    san.set_criticality(true);
    p.custom_extensions = vec![san, aaguid_ext(&AAGUID)];
    p
}

fn tpm_stmt(
    aik: KeyPair,
    leaf: Vec<u8>,
    cred: &KeyPair,
    tamper: fn(&mut Vec<u8>, &mut Vec<u8>),
) -> impl FnOnce(&Signed<'_>) -> C {
    let mut pa = pub_area(cred);
    move |s| {
        let mut ci = cert_info(&Sha256::digest(s.data()), &pa);
        tamper(&mut pa, &mut ci);
        C::Map(vec![
            (C::Text("ver".into()), C::Text("2.0".into())),
            (C::Text("alg".into()), C::Integer((-7).into())),
            (C::Text("x5c".into()), C::Array(vec![C::Bytes(leaf)])),
            (C::Text("sig".into()), C::Bytes(aik.sign(&ci).unwrap())),
            (C::Text("certInfo".into()), C::Bytes(ci)),
            (C::Text("pubArea".into()), C::Bytes(pa)),
        ])
    }
}

fn tpm_case(tamper: fn(&mut Vec<u8>, &mut Vec<u8>)) -> (Ca, Result<Passkey, WebauthnError>) {
    let root = ca("TPM Root");
    let aik = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = issue(&aik_params(), &aik, &root);
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let store = configured(&root, "Test TPM");
    let r = register(
        Some(store),
        &cred,
        &AAGUID,
        "tpm",
        tpm_stmt(aik, leaf, &cred, tamper),
    );
    (root, r)
}

#[test]
fn verified_tpm() {
    let (_, r) = tpm_case(|_, _| {});
    let i = info(&r.expect("registers"));
    assert_eq!(i.trust, AttestationTrust::Verified, "{i:?}");
    assert_eq!(i.format, "tpm");
    assert_eq!(i.aaguid.as_deref(), Some(AAGUID_STR));
}

#[test]
fn refused_tpm_inconsistencies() {
    // certInfo's extraData not the hash of authData ‖ clientDataHash.
    assert_refused(
        tpm_case(|_, ci| {
            ci[12] ^= 1;
        })
        .1,
        "extraData",
    );
    // pubArea's key not the credential's.
    assert_refused(
        tpm_case(|pa, _| {
            let n = pa.len();
            pa[n - 1] ^= 1;
        })
        .1,
        "pubArea key",
    );
    // magic.
    assert_refused(tpm_case(|_, ci| ci[0] = 0).1, "magic");
    // certInfo trailing bytes.
    assert_refused(tpm_case(|_, ci| ci.push(0)).1, "certInfo malformed");
}

/// §8.3.1 AIK certificate-profile departures register, recorded
/// unverified: a subject, no TCG names in the SAN, no AIK EKU.
#[test]
fn unverified_tpm_aik_certificate_off_profile() {
    let root = ca("TPM Root");
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cases: Vec<(&str, CertificateParams)> = vec![
        ("a subject", {
            let mut p = aik_params();
            p.distinguished_name.push(DnType::CommonName, "not empty");
            p
        }),
        ("no TCG SAN attributes", {
            let mut p = aik_params();
            p.custom_extensions = vec![aaguid_ext(&AAGUID)];
            p
        }),
        ("no AIK EKU", {
            let mut p = aik_params();
            p.extended_key_usages = vec![];
            p
        }),
    ];
    for (what, p) in cases {
        let aik = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let leaf = issue(&p, &aik, &root);
        assert_nonconforming(
            register(
                Some(configured(&root, "TPM")),
                &cred,
                &AAGUID,
                "tpm",
                tpm_stmt(aik, leaf, &cred, |_, _| {}),
            ),
            what,
        );
    }
    // The cryptographic checks still refuse an off-profile AIK.
    let mut p = aik_params();
    p.distinguished_name.push(DnType::CommonName, "not empty");
    let aik = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = issue(&p, &aik, &root);
    assert_refused(
        register(
            None,
            &cred,
            &AAGUID,
            "tpm",
            tpm_stmt(aik, leaf, &cred, |_, ci| ci[12] ^= 1),
        ),
        "extraData",
    );
}

// ---------------------------------------------------------------- android-key

fn key_description(cdh: &[u8], all_apps: bool, origin: u8, purpose: u8) -> Vec<u8> {
    let mut tee = vec![
        tlv(&[0xa1], &tlv(&[0x31], &int(purpose))),
        tlv(&[0xbf, 0x85, 0x3e], &int(origin)),
    ];
    if all_apps {
        tee.push(tlv(&[0xbf, 0x84, 0x58], &[0x05, 0x00]));
    }
    seq(&[
        int(3),
        tlv(&[0x0a], &[1]),
        int(4),
        tlv(&[0x0a], &[1]),
        octets(cdh),
        octets(&[]),
        seq(&[]),
        seq(&tee),
    ])
}

/// The certificate must carry the client data hash, which is known only
/// once the ceremony started: issue it inside the statement builder.
fn android_case(
    all_apps: bool,
    origin: u8,
    wrong_challenge: bool,
    cert_key_is_cred: bool,
) -> Result<Passkey, WebauthnError> {
    let root = ca("Android Root");
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let other = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let store = configured(&root, "Android");
    register(Some(store), &cred, &AAGUID, "android-key", |s| {
        let mut cdh = s.cdh.to_vec();
        if wrong_challenge {
            cdh[0] ^= 1;
        }
        let mut p = CertificateParams::default();
        p.distinguished_name = DistinguishedName::new();
        p.distinguished_name
            .push(DnType::CommonName, "Android Keystore Key");
        p.custom_extensions = vec![CustomExtension::from_oid_content(
            &[1, 3, 6, 1, 4, 1, 11129, 2, 1, 17],
            key_description(&cdh, all_apps, origin, 2),
        )];
        let k = if cert_key_is_cred { &cred } else { &other };
        let leaf = issue(&p, k, &root);
        stmt(-7, cred.sign(&s.data()).unwrap(), &[&leaf])
    })
}

#[test]
fn verified_android_key() {
    let i = info(&android_case(false, 0, false, true).expect("registers"));
    assert_eq!(i.trust, AttestationTrust::Verified, "{i:?}");
    assert_eq!(i.format, "android-key");
}

#[test]
fn refused_android_key() {
    assert_refused(android_case(false, 0, true, true), "attestationChallenge");
    assert_refused(android_case(true, 0, false, true), "all applications");
    assert_refused(android_case(false, 1, false, true), "not generated");
    assert_refused(
        android_case(false, 0, false, false),
        "not the credential key",
    );
}

// ---------------------------------------------------------------- apple

fn apple_case(break_nonce: bool, cert_key_is_cred: bool) -> Result<Passkey, WebauthnError> {
    let root = ca("Apple WebAuthn Root");
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let other = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let store = configured(&root, "Apple");
    register(Some(store), &cred, &AAGUID, "apple", |s| {
        let mut nonce = Sha256::digest(s.data()).to_vec();
        if break_nonce {
            nonce[0] ^= 1;
        }
        let mut p = CertificateParams::default();
        p.distinguished_name = DistinguishedName::new();
        p.distinguished_name
            .push(DnType::CommonName, "Apple anonymous");
        p.custom_extensions = vec![CustomExtension::from_oid_content(
            &[1, 2, 840, 113635, 100, 8, 2],
            seq(&[tlv(&[0xa1], &octets(&nonce))]),
        )];
        let leaf = issue(&p, if cert_key_is_cred { &cred } else { &other }, &root);
        C::Map(vec![(
            C::Text("x5c".into()),
            C::Array(vec![C::Bytes(leaf), C::Bytes(root.der.clone())]),
        )])
    })
}

#[test]
fn verified_apple() {
    let i = info(&apple_case(false, true).expect("registers"));
    assert_eq!(i.trust, AttestationTrust::Verified, "{i:?}");
    assert_eq!(i.attestation_type, AttestationType::AnonCa);
}

#[test]
fn refused_apple() {
    assert_refused(apple_case(true, true), "nonce");
    assert_refused(apple_case(false, false), "not the credential key");
}

// ---------------------------------------------------------------- other formats

#[test]
fn unverified_android_safetynet_is_deprecated() {
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(None, &cred, &AAGUID, "android-safetynet", |_| {
        C::Map(vec![
            (C::Text("ver".into()), C::Text("1".into())),
            (C::Text("response".into()), C::Bytes(b"x.y.z".to_vec())),
        ])
    })
    .expect("registers");
    let i = info(&pk);
    assert_eq!(i.trust, AttestationTrust::Unverified);
    assert_eq!(i.reason, Some(UnverifiedReason::DeprecatedFormat));
}

#[test]
fn unverified_unknown_format() {
    let root = ca("r");
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    for fmt in ["compound", "mystery"] {
        let pk = register(Some(configured(&root, "r")), &cred, &AAGUID, fmt, |_| {
            C::Map(vec![(C::Text("x".into()), C::Integer(1.into()))])
        })
        .unwrap_or_else(|e| panic!("{fmt}: refused with {e:?}"));
        let i = info(&pk);
        assert_eq!(i.trust, AttestationTrust::Unverified);
        assert_eq!(i.reason, Some(UnverifiedReason::UnsupportedFormat));
        assert_eq!(i.format, fmt);
    }
}

#[test]
fn refused_empty_statements() {
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    for fmt in ["packed", "fido-u2f", "tpm", "android-key", "apple"] {
        let r = register(None, &cred, &AAGUID, fmt, |_| C::Map(vec![]));
        assert!(
            matches!(r, Err(WebauthnError::AttestationStatementInvalid(_))),
            "{fmt}: {r:?}"
        );
    }
    assert_refused(
        register(None, &cred, &AAGUID, "none", |_| {
            C::Map(vec![(C::Text("x".into()), C::Integer(1.into()))])
        }),
        "must be empty",
    );
}

// ---------------------------------------------------------------- MDS

/// A `YYYY-MM-DD` `days` from now (UTC).
fn date_in(days: i64) -> String {
    // Civil from days (H. Hinnant).
    let z = (now() / 86_400) as i64 + days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}

/// A `nextUpdate` a month ahead: current, and within the 90-day ceiling.
fn soon() -> String {
    date_in(30)
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A metadata service: its root, and a signing leaf under it.
struct MdsPki {
    root: Ca,
    leaf: Vec<u8>,
    key: EcdsaKeyPair,
}

impl MdsPki {
    /// A BLOB signer under its own test root, named as the official one.
    fn new() -> Self {
        Self::named(mds::DEFAULT_MDS_SIGNER)
    }

    /// A BLOB signer under its own test root, its CN and SAN `dNSName`
    /// `name`.
    fn named(name: &str) -> Self {
        let root = ca("Test MDS Root");
        let k = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut p = CertificateParams::default();
        p.distinguished_name = DistinguishedName::new();
        p.distinguished_name.push(DnType::CommonName, name);
        p.subject_alt_names = vec![rcgen::SanType::DnsName(name.try_into().unwrap())];
        let leaf = issue(&p, &k, &root);
        let key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &k.serialize_der()).unwrap();
        Self { root, leaf, key }
    }

    fn jws(&self, header: Value, payload: &[u8]) -> Vec<u8> {
        let h = B64.encode(serde_json::to_vec(&header).unwrap());
        let p = B64.encode(payload);
        let input = format!("{h}.{p}");
        let sig = self
            .key
            .sign(&aws_lc_rs::rand::SystemRandom::new(), input.as_bytes())
            .unwrap();
        format!("{input}.{}", B64.encode(sig)).into_bytes()
    }

    fn header(&self) -> Value {
        json!({ "alg": "ES256", "typ": "JWT", "x5c": [STANDARD.encode(&self.leaf)] })
    }

    fn blob(&self, no: u64, next_update: &str, entries: Value) -> Vec<u8> {
        let payload = json!({
            "legalHeader": "test",
            "no": no,
            "nextUpdate": next_update,
            "entries": entries,
        });
        self.jws(self.header(), &serde_json::to_vec(&payload).unwrap())
    }

    fn store(&self) -> Arc<AttestationTrustStore> {
        Arc::new(
            AttestationTrustStore::new(true, vec![])
                .with_mds_anchors(vec![self.root.der.clone()])
                .unwrap(),
        )
    }
}

fn packed_entry(root: &Ca, statuses: Value) -> Value {
    json!([{
        "aaguid": AAGUID_STR,
        "metadataStatement": {
            "description": "Test Key Series from MDS",
            "attestationRootCertificates": [STANDARD.encode(&root.der)],
        },
        "statusReports": statuses,
    }])
}

#[test]
fn verified_packed_through_metadata() {
    let mds = MdsPki::new();
    let root = ca("Vendor Root");
    let blob = mds.blob(
        42,
        &soon(),
        packed_entry(
            &root,
            json!([
                {"status": "FIDO_CERTIFIED_L1", "effectiveDate": "2021-01-01"},
                {"status": "FIDO_CERTIFIED_L2", "effectiveDate": "2023-01-01"},
                {"status": "UPDATE_AVAILABLE", "effectiveDate": "2024-01-01"},
            ]),
        ),
    );
    let store = mds.store();
    assert_eq!(store.load_blob(&blob, now()).unwrap(), 42);
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(
        Some(store.clone()),
        &cred,
        &AAGUID,
        "packed",
        packed(&root, packed_params()),
    )
    .unwrap();
    let i = info(&pk);
    assert_eq!(i.trust, AttestationTrust::Verified, "{i:?}");
    assert_eq!(i.trust_source, Some(TrustSource::FidoMds));
    assert_eq!(i.description.as_deref(), Some("Test Key Series from MDS"));
    assert_eq!(i.certification_status.as_deref(), Some("FIDO_CERTIFIED_L2"));
    assert_eq!(i.latest_status.as_deref(), Some("UPDATE_AVAILABLE"));
    assert_eq!(i.certification_level(), Some(CertificationLevel::L2));
    assert!(i.meets_certification(CertificationLevel::L1));
    assert!(!i.meets_certification(CertificationLevel::L3));
    assert_eq!(i.mds_serial, Some(42));
    let st = store.status(now());
    assert!(st.enabled && st.current);
    assert_eq!((st.serial, st.entries), (Some(42), 1));
}

#[test]
fn unverified_revoked_in_metadata_is_untrusted() {
    let mds = MdsPki::new();
    let root = ca("Vendor Root");
    let blob = mds.blob(
        1,
        &soon(),
        packed_entry(
            &root,
            json!([
                {"status": "FIDO_CERTIFIED_L1", "effectiveDate": "2021-01-01"},
                {"status": "REVOKED", "effectiveDate": "2024-01-01"},
            ]),
        ),
    );
    let store = mds.store();
    store.load_blob(&blob, now()).unwrap();
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(
        Some(store),
        &cred,
        &AAGUID,
        "packed",
        packed(&root, packed_params()),
    )
    .expect("registers: a compromise status is recorded, not refused");
    let i = info(&pk);
    assert_eq!(i.trust, AttestationTrust::Untrusted);
    assert_eq!(i.reason, Some(UnverifiedReason::StatusCompromised));
    assert!(!i.is_verified());
    assert_eq!(i.certification_status.as_deref(), Some("REVOKED"));
}

#[test]
fn unverified_metadata_without_an_entry_or_unavailable() {
    let mds = MdsPki::new();
    let root = ca("Vendor Root");
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();

    // Enabled, nothing loaded.
    let store = mds.store();
    let pk = register(
        Some(store.clone()),
        &cred,
        &AAGUID,
        "packed",
        packed(&root, packed_params()),
    )
    .unwrap();
    assert_eq!(
        info(&pk).reason,
        Some(UnverifiedReason::MetadataUnavailable)
    );

    // Loaded, but no entry for this AAGUID.
    let blob = mds.blob(
        1,
        &soon(),
        json!([{"aaguid": "00000000-0000-0000-0000-000000000009"}]),
    );
    store.load_blob(&blob, now()).unwrap();
    let pk = register(
        Some(store),
        &cred,
        &AAGUID,
        "packed",
        packed(&root, packed_params()),
    )
    .unwrap();
    assert_eq!(info(&pk).reason, Some(UnverifiedReason::NoTrustAnchor));
}

#[test]
fn unverified_when_the_held_metadata_has_gone_stale() {
    let mds = MdsPki::new();
    let root = ca("Vendor Root");
    let blob = mds.blob(5, "2020-01-01", packed_entry(&root, json!([])));
    let store = mds.store();
    // Current when loaded (2019-12-01) ...
    store.load_blob(&blob, 1_575_158_400).unwrap();
    // ... and past its nextUpdate by the time of this registration.
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(
        Some(store.clone()),
        &cred,
        &AAGUID,
        "packed",
        packed(&root, packed_params()),
    )
    .unwrap();
    assert_eq!(
        info(&pk).reason,
        Some(UnverifiedReason::MetadataUnavailable)
    );
    assert!(!store.status(now()).current);
}

/// A configured root verifying a chain that claims a model listed in FIDO
/// metadata does not borrow that model's description or certification.
#[test]
fn verified_by_a_configured_root_does_not_inherit_metadata() {
    let mds = MdsPki::new();
    let vendor = ca("Vendor Root");
    let corporate = ca("Corporate Root");
    let store = Arc::new(
        AttestationTrustStore::new(
            true,
            vec![
                ConfiguredRoot::from_der(corporate.der.clone(), Some("Corporate".into()), &[])
                    .unwrap(),
            ],
        )
        .with_mds_anchors(vec![mds.root.der.clone()])
        .unwrap(),
    );
    let blob = mds.blob(
        3,
        &soon(),
        packed_entry(
            &vendor,
            json!([{"status": "FIDO_CERTIFIED_L3", "effectiveDate": "2024-01-01"}]),
        ),
    );
    store.load_blob(&blob, now()).unwrap();
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(
        Some(store),
        &cred,
        &AAGUID,
        "packed",
        packed(&corporate, packed_params()),
    )
    .unwrap();
    let i = info(&pk);
    assert_eq!(i.trust, AttestationTrust::Verified);
    assert_eq!(i.trust_source, Some(TrustSource::Configured));
    assert_eq!(i.description.as_deref(), Some("Corporate"));
    assert_eq!(i.certification_status, None);
    assert_eq!(i.mds_serial, None);
}

#[test]
fn unverified_metadata_disabled_ignores_a_blob() {
    let mds = MdsPki::new();
    let root = ca("Vendor Root");
    let store = Arc::new(
        AttestationTrustStore::new(false, vec![])
            .with_mds_anchors(vec![mds.root.der.clone()])
            .unwrap(),
    );
    store
        .load_blob(&mds.blob(1, &soon(), packed_entry(&root, json!([]))), now())
        .unwrap();
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(
        Some(store),
        &cred,
        &AAGUID,
        "packed",
        packed(&root, packed_params()),
    )
    .unwrap();
    assert_eq!(info(&pk).reason, Some(UnverifiedReason::TrustNotConfigured));
}

#[test]
fn mds_blob_checks() {
    let mds = MdsPki::new();
    let anchors: [&[u8]; 1] = [&mds.root.der];
    let good = mds.blob(7, &soon(), json!([]));
    let b = MdsBlob::verify(&good, &anchors, mds::DEFAULT_MDS_SIGNER, now()).expect("valid");
    assert_eq!(
        (b.serial(), b.next_update(), b.len()),
        (7, soon().as_str(), 0)
    );

    // Tampered payload.
    let s = String::from_utf8(good.clone()).unwrap();
    let parts: Vec<&str> = s.split('.').collect();
    let other_payload = B64.encode(br#"{"no":8,"nextUpdate":"2999-01-01","entries":[]}"#);
    let tampered = format!("{}.{}.{}", parts[0], other_payload, parts[2]);
    assert_eq!(
        MdsBlob::verify(
            tampered.as_bytes(),
            &anchors,
            mds::DEFAULT_MDS_SIGNER,
            now()
        )
        .unwrap_err(),
        MdsError::BadSignature
    );

    // Signed under another root.
    let stranger = MdsPki::new();
    assert_eq!(
        MdsBlob::verify(&good, &[&stranger.root.der], mds::DEFAULT_MDS_SIGNER, now()).unwrap_err(),
        MdsError::UntrustedChain
    );
    // Nor the real FIDO root.
    assert_eq!(
        MdsBlob::verify(
            &good,
            &[mds::FIDO_MDS_ROOT_DER],
            mds::DEFAULT_MDS_SIGNER,
            now()
        )
        .unwrap_err(),
        MdsError::UntrustedChain
    );

    // alg none (and any other alg) is refused.
    let mut h = mds.header();
    h["alg"] = json!("none");
    let none = mds.jws(h, br#"{"no":1,"nextUpdate":"2999-01-01","entries":[]}"#);
    assert_eq!(
        MdsBlob::verify(&none, &anchors, mds::DEFAULT_MDS_SIGNER, now()).unwrap_err(),
        MdsError::UnsupportedAlgorithm
    );
    let mut h = mds.header();
    h["alg"] = json!("RS256");
    let wrong = mds.jws(h, br#"{"no":1,"nextUpdate":"2999-01-01","entries":[]}"#);
    assert_eq!(
        MdsBlob::verify(&wrong, &anchors, mds::DEFAULT_MDS_SIGNER, now()).unwrap_err(),
        MdsError::UnsupportedAlgorithm
    );

    // Oversized.
    let big = vec![b'a'; mds::MAX_BLOB_LEN + 1];
    assert_eq!(
        MdsBlob::verify(&big, &anchors, mds::DEFAULT_MDS_SIGNER, now()).unwrap_err(),
        MdsError::TooLarge
    );

    // Not a date.
    let bad = mds.blob(1, "next tuesday", json!([]));
    assert!(matches!(
        MdsBlob::verify(&bad, &anchors, mds::DEFAULT_MDS_SIGNER, now()),
        Err(MdsError::Malformed(_))
    ));
}

#[test]
fn mds_store_refuses_expired_and_older_blobs() {
    let mds = MdsPki::new();
    let store = mds.store();
    // Expired.
    let old = mds.blob(9, "2020-01-01", json!([]));
    assert!(matches!(
        store.load_blob(&old, now()),
        Err(MdsError::Expired(_))
    ));
    store.record_failure("expired", now());
    assert_eq!(store.status(now()).consecutive_failures, 1);
    assert_eq!(store.serial(), None);

    // Newer replaces; same is a no-op success; older is a rollback.
    assert_eq!(
        store.load_blob(&mds.blob(5, &soon(), json!([])), now()),
        Ok(5)
    );
    assert_eq!(store.status(now()).consecutive_failures, 0);
    assert_eq!(
        store.load_blob(&mds.blob(5, &soon(), json!([])), now()),
        Ok(5)
    );
    assert_eq!(
        store.load_blob(&mds.blob(6, &soon(), json!([])), now()),
        Ok(6)
    );
    assert_eq!(
        store.load_blob(&mds.blob(4, &soon(), json!([])), now()),
        Err(MdsError::NotNewer { got: 4, held: 6 })
    );
    assert_eq!(store.serial(), Some(6));

    // A tampered BLOB leaves the held one in place.
    assert!(store.load_blob(b"x.y.z", now()).is_err());
    assert_eq!(store.serial(), Some(6));
}

/// The signing chain reaching the MDS root is not enough: the root is a
/// public WebPKI root, so the leaf must also be the publisher's.
#[test]
fn mds_blob_signed_by_another_name_is_refused() {
    let other = MdsPki::named("www.example.com");
    let anchors: [&[u8]; 1] = [&other.root.der];
    let blob = other.blob(3, &soon(), json!([]));
    assert_eq!(
        MdsBlob::verify(&blob, &anchors, mds::DEFAULT_MDS_SIGNER, now()).unwrap_err(),
        MdsError::WrongSigner
    );
    let store = Arc::new(
        AttestationTrustStore::new(true, vec![])
            .with_mds_anchors(vec![other.root.der.clone()])
            .unwrap(),
    );
    assert_eq!(store.load_blob(&blob, now()), Err(MdsError::WrongSigner));
    assert_eq!(store.serial(), None);

    // A mirror signing as its own name is accepted once configured.
    let mirror = store_with_signer(&other, "www.example.com");
    assert_eq!(mirror.load_blob(&blob, now()), Ok(3));
    // Names are compared whole: no suffix or wildcard match.
    assert!(
        AttestationTrustStore::new(true, vec![])
            .with_mds_signer("not a name")
            .is_err()
    );
    let suffix = MdsPki::named("evil-mds.fidoalliance.org.example");
    assert_eq!(
        MdsBlob::verify(
            &suffix.blob(1, &soon(), json!([])),
            &[&suffix.root.der],
            mds::DEFAULT_MDS_SIGNER,
            now()
        )
        .unwrap_err(),
        MdsError::WrongSigner
    );
}

fn store_with_signer(pki: &MdsPki, name: &str) -> Arc<AttestationTrustStore> {
    Arc::new(
        AttestationTrustStore::new(true, vec![])
            .with_mds_anchors(vec![pki.root.der.clone()])
            .unwrap()
            .with_mds_signer(name)
            .unwrap(),
    )
}

/// A BLOB claiming to stay current for more than 90 days is refused, so one
/// bad BLOB cannot pin itself (and its serial) for long.
#[test]
fn mds_blob_next_update_ceiling() {
    let mds = MdsPki::new();
    let store = mds.store();
    assert!(matches!(
        store.load_blob(&mds.blob(u64::MAX, &date_in(400), json!([])), now()),
        Err(MdsError::TooFarAhead(_))
    ));
    assert!(matches!(
        store.load_blob(&mds.blob(u64::MAX, "2999-01-01", json!([])), now()),
        Err(MdsError::TooFarAhead(_))
    ));
    assert_eq!(store.serial(), None);
    assert_eq!(
        store.load_blob(&mds.blob(1, &date_in(85), json!([])), now()),
        Ok(1)
    );
}

/// The serial floor lasts only while the BLOB that set it is current: once
/// it is stale, a valid current BLOB replaces it whatever its `no`.
#[test]
fn mds_stale_blob_gives_way_to_a_lower_serial() {
    let mds = MdsPki::new();
    let store = mds.store();
    assert_eq!(
        store.load_blob(&mds.blob(u64::MAX, &date_in(10), json!([])), now()),
        Ok(u64::MAX)
    );
    // While it is current, a lower serial is a rollback.
    assert_eq!(
        store.load_blob(&mds.blob(5, &date_in(20), json!([])), now()),
        Err(MdsError::NotNewer {
            got: 5,
            held: u64::MAX
        })
    );
    // Forty days on, it is stale: the lower serial replaces it.
    let later = now() + 40 * 86_400;
    assert_eq!(
        store.load_blob(&mds.blob(5, &date_in(60), json!([])), later),
        Ok(5)
    );
    assert_eq!(store.serial(), Some(5));
}

/// A model the metadata reports revoked stays untrusted when its chain
/// reaches a configured root instead of the entry's own.
#[test]
fn untrusted_revoked_model_under_a_configured_root() {
    let mds = MdsPki::new();
    let vendor = ca("Vendor Root");
    let corporate = ca("Corporate Root");
    let store = Arc::new(
        AttestationTrustStore::new(
            true,
            vec![
                ConfiguredRoot::from_der(corporate.der.clone(), Some("Corporate".into()), &[])
                    .unwrap(),
            ],
        )
        .with_mds_anchors(vec![mds.root.der.clone()])
        .unwrap(),
    );
    store
        .load_blob(
            &mds.blob(
                2,
                &soon(),
                packed_entry(
                    &vendor,
                    json!([{"status": "REVOKED", "effectiveDate": "2024-01-01"}]),
                ),
            ),
            now(),
        )
        .unwrap();
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(
        Some(store),
        &cred,
        &AAGUID,
        "packed",
        packed(&corporate, packed_params()),
    )
    .expect("registers");
    let i = info(&pk);
    assert_eq!(i.trust, AttestationTrust::Untrusted);
    assert_eq!(i.reason, Some(UnverifiedReason::StatusCompromised));
    assert_eq!(i.trust_source, Some(TrustSource::Configured));
}

/// A `REVOKED` after more than 64 other reports is still seen.
#[test]
fn untrusted_late_revocation_beyond_the_report_cap() {
    let mds = MdsPki::new();
    let root = ca("Vendor Root");
    let mut reports: Vec<Value> = (0..100)
        .map(|i| json!({"status": "FIDO_CERTIFIED_L1", "effectiveDate": format!("2030-01-{:02}", i % 28 + 1)}))
        .collect();
    reports.push(json!({"status": "REVOKED", "effectiveDate": "2020-06-01"}));
    let store = mds.store();
    store
        .load_blob(
            &mds.blob(1, &soon(), packed_entry(&root, json!(reports))),
            now(),
        )
        .unwrap();
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(
        Some(store),
        &cred,
        &AAGUID,
        "packed",
        packed(&root, packed_params()),
    )
    .expect("registers");
    assert_eq!(info(&pk).trust, AttestationTrust::Untrusted);
}

#[test]
fn configured_roots_from_pem() {
    let root = ca("PEM Root");
    let pem = format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        STANDARD.encode(&root.der)
    );
    let roots = ConfiguredRoot::from_pem(&pem, Some("pem".into()), &[AAGUID_STR.into()]).unwrap();
    assert_eq!(roots.len(), 1);
    assert_eq!(roots[0].sha256().len(), 64);
    assert!(ConfiguredRoot::from_pem("nothing here", None, &[]).is_err());
    assert!(ConfiguredRoot::from_der(vec![0x30, 0], None, &[]).is_err());
    assert!(ConfiguredRoot::from_der(root.der.clone(), None, &["not-a-uuid".into()]).is_err());
}

#[test]
fn conveyance_is_what_the_options_ask() {
    let rp = common::rp();
    for (c, s) in [
        (AttestationConveyance::None, "none"),
        (AttestationConveyance::Indirect, "indirect"),
        (AttestationConveyance::Direct, "direct"),
    ] {
        let (ccr, _) = rp
            .start_registration_with_attestation(
                uuid::Uuid::from_u128(1),
                "u",
                "U",
                &[CoseAlgorithm::Es256],
                None,
                c,
            )
            .unwrap();
        let j = serde_json::to_value(&ccr).unwrap();
        assert_eq!(j["publicKey"]["attestation"], s);
    }
    let _ = ORIGIN;
}

// ---------------------------------------------------------------- requirements

/// A key registered verified through metadata (certified L2), then the
/// metadata held is replaced: what a requirement check says now.
fn registered_then(later: Value) -> (Arc<AttestationTrustStore>, AttestationInfo) {
    let mds = MdsPki::new();
    let root = ca("Vendor Root");
    let store = mds.store();
    store
        .load_blob(
            &mds.blob(
                10,
                &soon(),
                packed_entry(
                    &root,
                    json!([{"status": "FIDO_CERTIFIED_L2", "effectiveDate": "2023-01-01"}]),
                ),
            ),
            now(),
        )
        .unwrap();
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(
        Some(store.clone()),
        &cred,
        &AAGUID,
        "packed",
        packed(&root, packed_params()),
    )
    .unwrap();
    let i = info(&pk);
    assert_eq!(
        check_requirement(
            AttestationRequirement::Certified,
            CertificationLevel::L2,
            Some(&i),
            Some(&store),
            now()
        ),
        Ok(())
    );
    store
        .load_blob(&mds.blob(11, &soon(), packed_entry(&root, later)), now())
        .unwrap();
    (store, i)
}

fn check_now(
    r: AttestationRequirement,
    i: &AttestationInfo,
    store: &AttestationTrustStore,
) -> Result<(), Unmet> {
    check_requirement(r, CertificationLevel::L1, Some(i), Some(store), now())
}

#[test]
fn requirement_a_model_revoked_since_registration_stops_qualifying() {
    let (store, i) = registered_then(json!([
        {"status": "FIDO_CERTIFIED_L2", "effectiveDate": "2023-01-01"},
        {"status": "REVOKED", "effectiveDate": "2024-06-01"},
    ]));
    assert!(matches!(
        store.recheck(&i, now()),
        MetadataRecheck::Compromised(s) if s == "REVOKED"
    ));
    for r in [
        AttestationRequirement::Attested,
        AttestationRequirement::Certified,
    ] {
        assert_eq!(check_now(r, &i, &store), Err(Unmet::Compromised), "{r}");
    }
    // `any` asks nothing.
    assert_eq!(check_now(AttestationRequirement::Any, &i, &store), Ok(()));
}

#[test]
fn requirement_a_withdrawn_certification_stops_qualifying_for_certified_only() {
    let (store, i) = registered_then(json!([
        {"status": "FIDO_CERTIFIED_L2", "effectiveDate": "2023-01-01"},
        {"status": "NOT_FIDO_CERTIFIED", "effectiveDate": "2024-06-01"},
    ]));
    assert_eq!(
        check_now(AttestationRequirement::Certified, &i, &store),
        Err(Unmet::NotCertified)
    );
    assert_eq!(
        check_now(AttestationRequirement::Attested, &i, &store),
        Ok(())
    );
}

#[test]
fn requirement_a_key_compromise_of_another_certificate_does_not_apply() {
    let other = ca("Some Other Attestation Certificate");
    let (store, i) = registered_then(json!([
        {"status": "FIDO_CERTIFIED_L2", "effectiveDate": "2023-01-01"},
        {"status": "ATTESTATION_KEY_COMPROMISE", "effectiveDate": "2024-06-01",
         "certificate": STANDARD.encode(&other.der)},
    ]));
    assert!(matches!(
        store.recheck(&i, now()),
        MetadataRecheck::Clear { .. }
    ));
    assert_eq!(
        check_now(AttestationRequirement::Certified, &i, &store),
        Ok(())
    );
}

/// Metadata that cannot answer (disabled, none held, no entry) leaves the
/// stored record to decide: an outage must not lock out verified keys.
#[test]
fn requirement_without_current_metadata_the_stored_record_stands() {
    let (_, i) = registered_then(json!([]));
    let mds = MdsPki::new();
    let empty = mds.store();
    let disabled = AttestationTrustStore::new(false, vec![]);
    let no_entry = mds.store();
    no_entry
        .load_blob(
            &mds.blob(
                1,
                &soon(),
                json!([{"aaguid": "00000000-0000-0000-0000-000000000009"}]),
            ),
            now(),
        )
        .unwrap();
    for store in [&*empty, &disabled, &*no_entry] {
        assert_eq!(store.recheck(&i, now()), MetadataRecheck::NoInformation);
        assert_eq!(
            check_now(AttestationRequirement::Certified, &i, store),
            Ok(())
        );
    }
}

#[test]
fn requirement_levels_against_real_registrations() {
    use AttestationRequirement as R;
    // A configured root: attested and configured, never certified.
    let root = ca("Corporate Root");
    let store = configured(&root, "Corporate key");
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(
        Some(store.clone()),
        &cred,
        &AAGUID,
        "packed",
        packed(&root, packed_params()),
    )
    .unwrap();
    let i = info(&pk);
    assert_eq!(check_now(R::Attested, &i, &store), Ok(()));
    assert_eq!(check_now(R::Configured, &i, &store), Ok(()));
    assert_eq!(
        check_now(R::Certified, &i, &store),
        Err(Unmet::WrongTrustSource)
    );
    // An unknown root: recorded unverified, meets nothing above `any`.
    let stranger = ca("Unknown Root");
    let pk = register(
        Some(store.clone()),
        &cred,
        &AAGUID,
        "packed",
        packed(&stranger, packed_params()),
    )
    .unwrap();
    let i = info(&pk);
    for r in [R::Attested, R::Configured, R::Certified] {
        assert_eq!(check_now(r, &i, &store), Err(Unmet::NotVerified), "{r}");
    }
    assert_eq!(check_now(R::Any, &i, &store), Ok(()));
}

#[test]
fn requirement_a_u2f_key_revoked_since_registration_is_found_by_key_identifier() {
    let mds = MdsPki::new();
    let root = ca("U2F Root");
    let att = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let leaf = u2f_leaf(&root, &att);
    let parsed = x509_parser::parse_x509_certificate(&leaf).unwrap().1;
    let kid = hex(aws_lc_rs::digest::digest(
        &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
        &parsed.public_key().subject_public_key.data,
    )
    .as_ref());
    let entry = |statuses: Value| {
        json!([{
            "attestationCertificateKeyIdentifiers": [kid],
            "metadataStatement": {
                "description": "Test U2F Key",
                "attestationRootCertificates": [STANDARD.encode(&root.der)],
            },
            "statusReports": statuses,
        }])
    };
    let store = mds.store();
    store
        .load_blob(
            &mds.blob(
                10,
                &soon(),
                entry(json!([{"status": "FIDO_CERTIFIED", "effectiveDate": "2020-01-01"}])),
            ),
            now(),
        )
        .unwrap();
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let pk = register(
        Some(store.clone()),
        &cred,
        &[0; 16],
        "fido-u2f",
        u2f_stmt(&att, &[&leaf], &cred),
    )
    .expect("registers");
    let i = info(&pk);
    assert_eq!(i.aaguid, None);
    assert_eq!(
        i.key_identifiers,
        vec![kid.clone()],
        "the key identifier is kept"
    );
    assert!(matches!(
        store.recheck(&i, now()),
        MetadataRecheck::Clear { .. }
    ));
    assert_eq!(
        check_now(AttestationRequirement::Certified, &i, &store),
        Ok(())
    );

    // The model revoked since: found again through the key identifier.
    store
        .load_blob(
            &mds.blob(
                11,
                &soon(),
                entry(json!([
                    {"status": "FIDO_CERTIFIED", "effectiveDate": "2020-01-01"},
                    {"status": "REVOKED", "effectiveDate": "2024-06-01"},
                ])),
            ),
            now(),
        )
        .unwrap();
    assert!(matches!(
        store.recheck(&i, now()),
        MetadataRecheck::Compromised(s) if s == "REVOKED"
    ));
    assert_eq!(
        check_now(AttestationRequirement::Attested, &i, &store),
        Err(Unmet::Compromised)
    );

    // A record made before key identifiers were kept: no information, so
    // the stored record stands.
    let mut old = i.clone();
    old.key_identifiers.clear();
    assert!(matches!(
        store.recheck(&old, now()),
        MetadataRecheck::NoInformation
    ));
    assert_eq!(
        check_now(AttestationRequirement::Attested, &old, &store),
        Ok(())
    );
}

#[test]
fn requirement_a_removed_configured_root_stops_its_keys_counting() {
    let root = ca("Corporate Root");
    let cred = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let store = configured(&root, "Corporate");
    let pk = register(
        Some(store.clone()),
        &cred,
        &AAGUID,
        "packed",
        packed(&root, packed_params()),
    )
    .unwrap();
    let i = info(&pk);
    assert_eq!(i.trust_source, Some(TrustSource::Configured));
    let fp = hex(aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &root.der).as_ref());
    assert_eq!(i.configured_root_sha256.as_deref(), Some(fp.as_str()));
    for r in [
        AttestationRequirement::Attested,
        AttestationRequirement::Configured,
    ] {
        assert_eq!(check_now(r, &i, &store), Ok(()), "{r}");
    }

    // The operator removes the root (another root stays configured).
    let other = configured(&ca("Other Root"), "Other");
    for r in [
        AttestationRequirement::Attested,
        AttestationRequirement::Configured,
    ] {
        assert_eq!(
            check_now(r, &i, &other),
            Err(Unmet::RootNotConfigured),
            "{r}"
        );
    }
    // A record from before the root was named does not qualify either.
    let mut old = i.clone();
    old.configured_root_sha256 = None;
    assert_eq!(
        check_now(AttestationRequirement::Attested, &old, &store),
        Err(Unmet::RootNotConfigured)
    );
}
