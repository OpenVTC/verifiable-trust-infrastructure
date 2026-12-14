//! Revocation of the MDS BLOB's signing chain (`vti_webauthn::rp::crl`),
//! against generated PKI: a test root, an intermediate and a BLOB signer
//! named as the official one, each naming its CRL's distribution point, and
//! CRLs made by rcgen.

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CrlDistributionPoint,
    CrlIssuingDistributionPoint, CrlScope, DistinguishedName, DnType, IsCa, Issuer, KeyIdMethod,
    KeyPair, KeyUsagePurpose, RevokedCertParams, SerialNumber,
};
use serde_json::json;
use vti_webauthn::rp::AttestationTrustStore;
use vti_webauthn::rp::crl::{self, CrlError, RevocationError, SigningChain};
use vti_webauthn::rp::mds::DEFAULT_MDS_SIGNER;

const ROOT_CRL: &str = "http://crl.example.com/root.crl";
const INT_CRL: &str = "http://crl.example.com/int.crl";
const LEAF_SERIAL: u64 = 0x1001;
const INT_SERIAL: u64 = 0x2002;

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

/// `(y, m, d)` `days` from now (UTC).
fn ymd(days: i64) -> (i32, u8, u8) {
    let z = (now() / 86_400) as i64 + days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y as i32, m as u8, d as u8)
}

/// Midnight UTC `days` from now, as rcgen takes a time.
macro_rules! day {
    ($days:expr) => {{
        let (y, m, d) = ymd($days);
        rcgen::date_time_ymd(y, m, d)
    }};
}

fn ca_params(cn: &str) -> CertificateParams {
    let mut p = CertificateParams::default();
    p.distinguished_name = DistinguishedName::new();
    p.distinguished_name.push(DnType::CommonName, cn);
    p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    p.key_usages = vec![
        KeyUsagePurpose::KeyCertSign,
        KeyUsagePurpose::CrlSign,
        KeyUsagePurpose::DigitalSignature,
    ];
    p
}

struct Pki {
    root_der: Vec<u8>,
    root: Issuer<'static, KeyPair>,
    int_der: Vec<u8>,
    int: Issuer<'static, KeyPair>,
    leaf_der: Vec<u8>,
    leaf_key: EcdsaKeyPair,
}

impl Pki {
    fn new() -> Self {
        let rk = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let rp = ca_params("Test MDS Root");
        let root_der = rp.self_signed(&rk).unwrap().der().to_vec();
        let root = Issuer::new(rp, rk);

        let ik = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut ip = ca_params("Test MDS Intermediate");
        ip.serial_number = Some(SerialNumber::from(INT_SERIAL));
        ip.crl_distribution_points = vec![CrlDistributionPoint {
            uris: vec![ROOT_CRL.into()],
        }];
        let int_der = ip.signed_by(&ik, &root).unwrap().der().to_vec();
        let int = Issuer::new(ip, ik);

        let lk = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut lp = CertificateParams::default();
        lp.distinguished_name = DistinguishedName::new();
        lp.distinguished_name
            .push(DnType::CommonName, DEFAULT_MDS_SIGNER);
        lp.subject_alt_names = vec![rcgen::SanType::DnsName(
            DEFAULT_MDS_SIGNER.try_into().unwrap(),
        )];
        lp.serial_number = Some(SerialNumber::from(LEAF_SERIAL));
        lp.crl_distribution_points = vec![CrlDistributionPoint {
            uris: vec![INT_CRL.into()],
        }];
        let leaf_der = lp.signed_by(&lk, &int).unwrap().der().to_vec();
        let leaf_key =
            EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &lk.serialize_der())
                .unwrap();
        Self {
            root_der,
            root,
            int_der,
            int,
            leaf_der,
            leaf_key,
        }
    }

    fn blob(&self) -> Vec<u8> {
        self.blob_no(7, "2099-01-01")
    }

    /// A BLOB `no`, current until `next_update`.
    fn blob_no(&self, no: u64, next_update: &str) -> Vec<u8> {
        let header = json!({
            "alg": "ES256",
            "typ": "JWT",
            "x5c": [STANDARD.encode(&self.leaf_der), STANDARD.encode(&self.int_der)],
        });
        let payload =
            json!({ "legalHeader": "test", "no": no, "nextUpdate": next_update, "entries": [] });
        let input = format!(
            "{}.{}",
            B64.encode(serde_json::to_vec(&header).unwrap()),
            B64.encode(serde_json::to_vec(&payload).unwrap())
        );
        let sig = self
            .leaf_key
            .sign(&aws_lc_rs::rand::SystemRandom::new(), input.as_bytes())
            .unwrap();
        format!("{input}.{}", B64.encode(sig)).into_bytes()
    }

    fn chain(&self) -> SigningChain {
        SigningChain::from_jws(&self.blob(), &[&self.root_der], now()).unwrap()
    }
}

/// A CRL by `issuer` listing `revoked`, current from `from` to `until` days
/// from now.
fn crl_by(
    issuer: &Issuer<'_, KeyPair>,
    revoked: &[u64],
    from: i64,
    until: i64,
    idp: Option<CrlIssuingDistributionPoint>,
) -> Vec<u8> {
    CertificateRevocationListParams {
        this_update: day!(from),
        next_update: day!(until),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: idp,
        revoked_certs: revoked
            .iter()
            .map(|s| RevokedCertParams {
                serial_number: SerialNumber::from(*s),
                revocation_time: day!(from),
                reason_code: None,
                invalidity_date: None,
            })
            .collect(),
        key_identifier_method: KeyIdMethod::Sha256,
    }
    .signed_by(issuer)
    .unwrap()
    .der()
    .to_vec()
}

fn current(issuer: &Issuer<'_, KeyPair>, revoked: &[u64]) -> Vec<u8> {
    crl_by(issuer, revoked, -1, 7, None)
}

#[test]
fn the_chain_and_its_distribution_points_are_read() {
    let pki = Pki::new();
    let chain = pki.chain();
    assert_eq!(chain.len(), 2);
    assert_eq!(chain.crl_urls(0), vec![INT_CRL.to_string()]);
    assert_eq!(chain.crl_urls(1), vec![ROOT_CRL.to_string()]);
    assert!(chain.crl_urls(2).is_empty());
    // Under another root, the chain is not read at all.
    let other = Pki::new();
    assert!(SigningChain::from_jws(&pki.blob(), &[&other.root_der], now()).is_err());
}

#[test]
fn a_chain_nothing_revokes_passes() {
    let pki = Pki::new();
    let crls = vec![current(&pki.int, &[0x77]), current(&pki.root, &[])];
    assert_eq!(pki.chain().check_revocation(&crls, now()), Ok(()));
    // Order does not matter.
    let crls = vec![crls[1].clone(), crls[0].clone()];
    assert_eq!(pki.chain().check_revocation(&crls, now()), Ok(()));
}

#[test]
fn a_revoked_leaf_is_refused() {
    let pki = Pki::new();
    let crls = vec![current(&pki.int, &[LEAF_SERIAL]), current(&pki.root, &[])];
    assert_eq!(
        pki.chain().check_revocation(&crls, now()),
        Err(RevocationError::Revoked { position: 0 })
    );
}

#[test]
fn a_revoked_intermediate_is_refused() {
    let pki = Pki::new();
    let crls = vec![current(&pki.int, &[]), current(&pki.root, &[INT_SERIAL])];
    assert_eq!(
        pki.chain().check_revocation(&crls, now()),
        Err(RevocationError::Revoked { position: 1 })
    );
    // A revocation wins over an undetermined status elsewhere in the chain.
    let crls = vec![current(&pki.root, &[INT_SERIAL])];
    assert_eq!(
        pki.chain().check_revocation(&crls, now()),
        Err(RevocationError::Revoked { position: 1 })
    );
}

fn undetermined(r: Result<(), RevocationError>, position: usize, why: &str) {
    match r {
        Err(RevocationError::Undetermined {
            position: p,
            reason,
        }) => {
            assert_eq!(p, position, "{reason}");
            assert!(reason.contains(why), "{reason}");
        }
        other => panic!("expected undetermined at {position}: {other:?}"),
    }
}

#[test]
fn a_crl_with_a_bad_signature_is_not_used() {
    let pki = Pki::new();
    // Signed by an impostor under the same name.
    let impostor = {
        let k = KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        Issuer::new(ca_params("Test MDS Intermediate"), k)
    };
    let forged = current(&impostor, &[]);
    let chain = pki.chain();
    assert_eq!(
        chain.verify_crl(0, &forged, now()).unwrap_err(),
        CrlError::BadSignature
    );
    undetermined(
        chain.check_revocation(&[forged, current(&pki.root, &[])], now()),
        0,
        "signature",
    );
    // A flipped bit in a genuine one.
    let mut flipped = current(&pki.int, &[]);
    let n = flipped.len();
    flipped[n - 3] ^= 0x01;
    assert_eq!(
        chain.verify_crl(0, &flipped, now()).unwrap_err(),
        CrlError::BadSignature
    );
}

#[test]
fn an_expired_or_future_crl_is_not_used() {
    let pki = Pki::new();
    let chain = pki.chain();
    let expired = crl_by(&pki.int, &[], -10, -1, None);
    assert_eq!(
        chain.verify_crl(0, &expired, now()).unwrap_err(),
        CrlError::Expired
    );
    undetermined(
        chain.check_revocation(&[expired, current(&pki.root, &[])], now()),
        0,
        "nextUpdate",
    );
    let future = crl_by(&pki.int, &[], 2, 9, None);
    assert_eq!(
        chain.verify_crl(0, &future, now()).unwrap_err(),
        CrlError::NotYetValid
    );
}

#[test]
fn a_missing_or_unrelated_crl_leaves_the_status_undetermined() {
    let pki = Pki::new();
    let chain = pki.chain();
    undetermined(chain.check_revocation(&[], now()), 0, "no CRL");
    undetermined(
        chain.check_revocation(&[current(&pki.int, &[])], now()),
        1,
        "no CRL",
    );
    // The root's CRL says nothing about the leaf.
    assert_eq!(
        chain
            .verify_crl(0, &current(&pki.root, &[]), now())
            .unwrap_err(),
        CrlError::WrongIssuer
    );
    undetermined(
        chain.check_revocation(&[b"not a crl".to_vec(), current(&pki.root, &[])], now()),
        0,
        "malformed",
    );
}

#[test]
fn an_issuing_distribution_point_must_cover_the_certificate() {
    let pki = Pki::new();
    let chain = pki.chain();
    let ca_only = crl_by(
        &pki.int,
        &[],
        -1,
        7,
        Some(CrlIssuingDistributionPoint {
            distribution_point: CrlDistributionPoint {
                uris: vec![INT_CRL.into()],
            },
            scope: Some(CrlScope::CaCertsOnly),
        }),
    );
    assert!(matches!(
        chain.verify_crl(0, &ca_only, now()),
        Err(CrlError::OutOfScope(_))
    ));
    let elsewhere = crl_by(
        &pki.int,
        &[],
        -1,
        7,
        Some(CrlIssuingDistributionPoint {
            distribution_point: CrlDistributionPoint {
                uris: vec!["http://crl.example.com/other.crl".into()],
            },
            scope: None,
        }),
    );
    assert!(matches!(
        chain.verify_crl(0, &elsewhere, now()),
        Err(CrlError::OutOfScope(_))
    ));
    let users = crl_by(
        &pki.int,
        &[LEAF_SERIAL],
        -1,
        7,
        Some(CrlIssuingDistributionPoint {
            distribution_point: CrlDistributionPoint {
                uris: vec![INT_CRL.into()],
            },
            scope: Some(CrlScope::UserCertsOnly),
        }),
    );
    assert_eq!(
        chain.check_revocation(&[users, current(&pki.root, &[])], now()),
        Err(RevocationError::Revoked { position: 0 })
    );
}

#[test]
fn pem_and_der_crl_files_are_read() {
    let pki = Pki::new();
    let a = current(&pki.int, &[]);
    let b = current(&pki.root, &[]);
    assert_eq!(crl::crls_from_bytes(&a).unwrap(), vec![a.clone()]);
    let pem = |der: &[u8]| {
        let b64 = STANDARD.encode(der);
        let lines: Vec<&str> = b64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN X509 CRL-----\n{}\n-----END X509 CRL-----\n",
            lines.join("\n")
        )
    };
    let both = format!("{}{}", pem(&a), pem(&b));
    assert_eq!(crl::crls_from_bytes(both.as_bytes()).unwrap(), vec![a, b]);
}

#[test]
fn the_store_reads_the_chain_and_drops_its_blob_on_revocation() {
    let pki = Pki::new();
    let store = AttestationTrustStore::new(true, vec![])
        .with_mds_anchors(vec![pki.root_der.clone()])
        .unwrap();
    let t = now();
    assert_eq!(store.mds_signing_chain(&pki.blob(), t).unwrap().len(), 2);
    // A store anchored elsewhere (the default, the FIDO root) refuses it.
    assert!(
        AttestationTrustStore::new(true, vec![])
            .mds_signing_chain(&pki.blob(), t)
            .is_err()
    );
    store.discard_blob("revoked", t);
    let st = store.status(t);
    assert_eq!(st.serial, None);
    assert_eq!(st.last_error.as_deref(), Some("revoked"));
    assert_eq!(st.consecutive_failures, 1);
}

#[test]
fn the_newest_crl_decides() {
    let pki = Pki::new();
    let chain = pki.chain();
    let root = current(&pki.root, &[]);
    let older_clean = crl_by(&pki.int, &[], -5, 7, None);
    let newer_revoked = crl_by(&pki.int, &[LEAF_SERIAL], -1, 7, None);
    for crls in [
        vec![older_clean.clone(), newer_revoked.clone(), root.clone()],
        vec![newer_revoked.clone(), older_clean.clone(), root.clone()],
    ] {
        assert_eq!(
            chain.check_revocation(&crls, now()),
            Err(RevocationError::Revoked { position: 0 })
        );
    }
    // A hold lifted in a later CRL lifts it.
    let older_revoked = crl_by(&pki.int, &[LEAF_SERIAL], -5, 7, None);
    let newer_clean = crl_by(&pki.int, &[], -1, 7, None);
    assert_eq!(
        chain.check_revocation(&[older_revoked, newer_clean, root], now()),
        Ok(())
    );
}

/// `YYYY-MM-DD`, `days` from now.
fn date(days: i64) -> String {
    let (y, m, d) = ymd(days);
    format!("{y:04}-{m:02}-{d:02}")
}

#[test]
fn verify_then_hold_and_the_floor_outlives_a_dropped_blob() {
    let pki = Pki::new();
    let store = AttestationTrustStore::new(true, vec![])
        .with_mds_anchors(vec![pki.root_der.clone()])
        .unwrap();
    let t = now();
    let v = store.verify_blob(&pki.blob_no(5, &date(30)), t).unwrap();
    assert_eq!(v.serial(), 5);
    assert_eq!(v.signing_chain().len(), 2);
    // Verified is not held.
    assert_eq!(store.serial(), None);
    assert_eq!(store.hold_blob(v, t).unwrap(), 5);
    assert_eq!(store.held_signing_chain().unwrap().len(), 2);

    store.discard_blob("the held chain is revoked", t);
    assert_eq!(store.serial(), None);
    assert!(store.held_signing_chain().is_none());
    // An older genuine BLOB is still a rollback.
    assert!(matches!(
        store.load_blob(&pki.blob_no(4, &date(30)), t),
        Err(vti_webauthn::rp::mds::MdsError::NotNewer { got: 4, held: 5 })
    ));
    assert_eq!(store.load_blob(&pki.blob_no(5, &date(30)), t).unwrap(), 5);
    assert_eq!(store.load_blob(&pki.blob_no(6, &date(30)), t).unwrap(), 6);
    // Once the floor's BLOB would be stale, a lower serial is accepted.
    assert_eq!(
        store
            .load_blob(&pki.blob_no(2, &date(60)), t + 40 * 86_400)
            .unwrap(),
        2
    );
}

#[test]
fn junk_with_a_revocable_chain_does_not_verify() {
    // A chain that reaches the root but a payload not signed by its leaf.
    let pki = Pki::new();
    let store = AttestationTrustStore::new(true, vec![])
        .with_mds_anchors(vec![pki.root_der.clone()])
        .unwrap();
    let mut junk = pki.blob_no(9, &date(30));
    let dot = junk.iter().position(|b| *b == b'.').unwrap();
    junk[dot + 3] = if junk[dot + 3] == b'A' { b'B' } else { b'A' };
    // Its chain reads...
    assert!(store.mds_signing_chain(&junk, now()).is_ok());
    // ...but it never verifies, so it is never judged for revocation.
    assert!(store.verify_blob(&junk, now()).is_err());
}
