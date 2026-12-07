//! Where the BLOB comes from and what its revocation check does: the
//! enclave default, `mds.blob_file` and `mds.crl_files`, and CRLs that
//! cannot be fetched — against a generated MDS PKI (a test root, an
//! intermediate and a signer named as the official one) and rcgen CRLs.

use std::sync::Arc;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64};
use rcgen::{
    BasicConstraints, CertificateParams, CertificateRevocationListParams, CrlDistributionPoint,
    DistinguishedName, DnType, IsCa, Issuer, KeyIdMethod, KeyPair, KeyUsagePurpose,
    RevokedCertParams, SerialNumber,
};
use serde_json::json;
use vti_webauthn::rp::AttestationTrustStore;

use super::*;

const LEAF_SERIAL: u64 = 0x1001;
const INT_SERIAL: u64 = 0x2002;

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

fn date(days: i64) -> String {
    let (y, m, d) = ymd(days);
    format!("{y:04}-{m:02}-{d:02}")
}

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
    /// A signer named `signer`, whose CRLs are published at `int_crl` (the
    /// intermediate's, listing the signer) and `root_crl` (the root's).
    fn new(signer: &str, int_crl: &str, root_crl: &str) -> Self {
        let rk = KeyPair::generate().unwrap();
        let rp = ca_params("Test MDS Root");
        let root_der = rp.self_signed(&rk).unwrap().der().to_vec();
        let root = Issuer::new(rp, rk);
        let ik = KeyPair::generate().unwrap();
        let mut ip = ca_params("Test MDS Intermediate");
        ip.serial_number = Some(SerialNumber::from(INT_SERIAL));
        ip.crl_distribution_points = vec![CrlDistributionPoint {
            uris: vec![root_crl.into()],
        }];
        let int_der = ip.signed_by(&ik, &root).unwrap().der().to_vec();
        let int = Issuer::new(ip, ik);
        let lk = KeyPair::generate().unwrap();
        let mut lp = CertificateParams::default();
        lp.distinguished_name = DistinguishedName::new();
        lp.distinguished_name.push(DnType::CommonName, signer);
        lp.subject_alt_names = vec![rcgen::SanType::DnsName(signer.try_into().unwrap())];
        lp.serial_number = Some(SerialNumber::from(LEAF_SERIAL));
        lp.crl_distribution_points = vec![CrlDistributionPoint {
            uris: vec![int_crl.into()],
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

    fn official() -> Self {
        Self::new(
            DEFAULT_MDS_SIGNER,
            "http://crl.example.com/int.crl",
            "http://crl.example.com/root.crl",
        )
    }

    fn blob(&self, no: u64, next_update: &str) -> Vec<u8> {
        self.blob_by(&self.leaf_der, &self.leaf_key, no, next_update)
    }

    /// Another signer under the same intermediate, named `name`, with
    /// serial `serial`.
    fn other_leaf(&self, name: &str, serial: u64) -> (Vec<u8>, EcdsaKeyPair) {
        let lk = KeyPair::generate().unwrap();
        let mut lp = CertificateParams::default();
        lp.distinguished_name = DistinguishedName::new();
        lp.distinguished_name.push(DnType::CommonName, name);
        lp.subject_alt_names = vec![rcgen::SanType::DnsName(name.try_into().unwrap())];
        lp.serial_number = Some(SerialNumber::from(serial));
        lp.crl_distribution_points = vec![CrlDistributionPoint {
            uris: vec!["http://crl.example.com/int.crl".into()],
        }];
        let der = lp.signed_by(&lk, &self.int).unwrap().der().to_vec();
        let key = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &lk.serialize_der())
            .unwrap();
        (der, key)
    }

    /// A BLOB signed by `leaf` (with `key`), under the intermediate.
    fn blob_by(&self, leaf: &[u8], key: &EcdsaKeyPair, no: u64, next_update: &str) -> Vec<u8> {
        let header = json!({
            "alg": "ES256",
            "typ": "JWT",
            "x5c": [STANDARD.encode(leaf), STANDARD.encode(&self.int_der)],
        });
        let payload =
            json!({ "legalHeader": "test", "no": no, "nextUpdate": next_update, "entries": [] });
        let input = format!(
            "{}.{}",
            B64.encode(serde_json::to_vec(&header).unwrap()),
            B64.encode(serde_json::to_vec(&payload).unwrap())
        );
        let sig = key
            .sign(&aws_lc_rs::rand::SystemRandom::new(), input.as_bytes())
            .unwrap();
        format!("{input}.{}", B64.encode(sig)).into_bytes()
    }

    fn store(&self) -> Arc<AttestationTrustStore> {
        Arc::new(
            AttestationTrustStore::new(true, vec![])
                .with_mds_anchors(vec![self.root_der.clone()])
                .unwrap(),
        )
    }
}

fn crl(issuer: &Issuer<'_, KeyPair>, revoked: &[u64]) -> Vec<u8> {
    CertificateRevocationListParams {
        this_update: day!(-1),
        next_update: day!(7),
        crl_number: SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: revoked
            .iter()
            .map(|s| RevokedCertParams {
                serial_number: SerialNumber::from(*s),
                revocation_time: day!(-1),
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

/// A file-mode config reading `blob_file` (and `crl_files`) in `dir`.
fn file_cfg(dir: &tempfile::TempDir, blob: &[u8], crls: &[(&str, Vec<u8>)]) -> MdsConfig {
    let path = dir.path().join("blob.jwt");
    std::fs::write(&path, blob).unwrap();
    let mut crl_files = Vec::new();
    for (name, der) in crls {
        let p = dir.path().join(name);
        std::fs::write(&p, der).unwrap();
        crl_files.push(p);
    }
    MdsConfig {
        enabled: Some(true),
        blob_file: Some(path),
        crl_files,
        ..Default::default()
    }
}

// ------------------------------------------------------------ the default

#[test]
fn an_enclave_build_defaults_metadata_off_and_an_explicit_setting_wins() {
    let unset = AttestationTrustConfig::default();
    assert!(
        unset
            .build_store_with_mds_default(true)
            .unwrap()
            .mds_enabled()
    );
    assert!(
        !unset
            .build_store_with_mds_default(false)
            .unwrap()
            .mds_enabled()
    );
    // `build_store` is the default-on host's (the VTC's, a plain VTA's).
    assert!(unset.build_store().unwrap().mds_enabled());

    let on: AttestationTrustConfig =
        serde_json::from_value(json!({ "mds": { "enabled": true } })).unwrap();
    assert!(
        on.build_store_with_mds_default(false)
            .unwrap()
            .mds_enabled()
    );
    let off: AttestationTrustConfig =
        serde_json::from_value(json!({ "mds": { "enabled": false } })).unwrap();
    assert!(
        !off.build_store_with_mds_default(true)
            .unwrap()
            .mds_enabled()
    );

    // Unset is not serialised, so a config round-trips to "unset".
    let v = serde_json::to_value(&unset).unwrap();
    assert!(v["mds"].get("enabled").is_none(), "{v}");
}

#[tokio::test]
async fn nothing_is_spawned_when_metadata_is_off() {
    let (_tx, rx) = watch::channel(false);
    let store = Arc::new(
        AttestationTrustConfig::default()
            .build_store_with_mds_default(false)
            .unwrap(),
    );
    assert!(spawn_mds_refresh(store, MdsConfig::default(), None, rx).is_none());
}

// ------------------------------------------------------------ blob_file

#[test]
fn blob_file_settings_are_checked() {
    let with = |mds: serde_json::Value| {
        serde_json::from_value::<AttestationTrustConfig>(json!({ "mds": mds }))
            .unwrap()
            .build_store()
    };
    // A file that does not exist does not fail startup.
    assert!(with(json!({ "blob_file": "/nonexistent/blob.jwt" })).is_ok());
    assert!(
        with(json!({ "blob_file": "/b.jwt", "crl_files": ["/a.crl"] })).is_ok(),
        "crl_files beside blob_file"
    );
    // Fetching and a file are exclusive.
    let e = with(json!({ "blob_file": "/b.jwt", "url": "https://mds.example.com/" }))
        .unwrap_err()
        .to_string();
    assert!(e.contains("exclusive"), "{e}");
    // crl_files only applies to a file.
    let e = with(json!({ "crl_files": ["/a.crl"] }))
        .unwrap_err()
        .to_string();
    assert!(e.contains("crl_files"), "{e}");
    // The size cap still applies.
    assert!(with(json!({ "blob_file": "/b.jwt", "max_bytes": MAX_BLOB_LEN + 1 })).is_err());
}

#[tokio::test]
async fn a_valid_blob_file_is_loaded_and_re_read() {
    let pki = Pki::official();
    let store = pki.store();
    let dir = tempfile::tempdir().unwrap();
    let cfg = file_cfg(&dir, &pki.blob(3, &date(30)), &[]);
    let mut warned = false;
    assert_eq!(refresh_from_file(&store, &cfg, &mut warned).await, Ok(3));
    assert!(warned, "no crl_files: the unchecked revocation is warned");
    assert_eq!(store.serial(), Some(3));
    // The operator replaces the file; the next refresh reads it.
    std::fs::write(cfg.blob_file.as_ref().unwrap(), pki.blob(4, &date(30))).unwrap();
    assert_eq!(refresh_from_file(&store, &cfg, &mut warned).await, Ok(4));
    // An older one is refused while the held one is current.
    std::fs::write(cfg.blob_file.as_ref().unwrap(), pki.blob(2, &date(30))).unwrap();
    assert!(refresh_from_file(&store, &cfg, &mut warned).await.is_err());
    assert_eq!(store.serial(), Some(4));
}

async fn refused_file(store: &Arc<AttestationTrustStore>, cfg: &MdsConfig, why: &str) {
    let e = refresh_from_file(store, cfg, &mut true).await.unwrap_err();
    assert!(e.contains(why), "{e}");
    let st = store.status(now());
    assert_eq!(st.serial, None, "{why}");
    assert!(st.last_error.is_some());
    assert!(st.consecutive_failures >= 1);
}

#[tokio::test]
async fn a_tampered_blob_file_is_refused() {
    let pki = Pki::official();
    let mut blob = pki.blob(3, &date(30));
    let dot = blob.iter().position(|b| *b == b'.').unwrap();
    blob[dot + 5] = if blob[dot + 5] == b'A' { b'B' } else { b'A' };
    let dir = tempfile::tempdir().unwrap();
    refused_file(&pki.store(), &file_cfg(&dir, &blob, &[]), "does not verify").await;
}

#[tokio::test]
async fn a_blob_file_from_another_signer_is_refused() {
    let pki = Pki::new(
        "mds.example.com",
        "http://crl.example.com/int.crl",
        "http://crl.example.com/root.crl",
    );
    let dir = tempfile::tempdir().unwrap();
    refused_file(
        &pki.store(),
        &file_cfg(&dir, &pki.blob(3, &date(30)), &[]),
        "expected publisher",
    )
    .await;
}

#[tokio::test]
async fn a_stale_blob_file_is_refused() {
    let pki = Pki::official();
    let dir = tempfile::tempdir().unwrap();
    refused_file(
        &pki.store(),
        &file_cfg(&dir, &pki.blob(3, &date(-2)), &[]),
        "nextUpdate",
    )
    .await;
}

#[tokio::test]
async fn an_oversize_blob_file_is_refused_unread() {
    let pki = Pki::official();
    let blob = pki.blob(3, &date(30));
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = file_cfg(&dir, &blob, &[]);
    cfg.max_bytes = blob.len() - 1;
    refused_file(&pki.store(), &cfg, "cap").await;
    cfg.max_bytes = blob.len();
    assert_eq!(
        refresh_from_file(&pki.store(), &cfg, &mut true).await,
        Ok(3)
    );
}

#[tokio::test]
async fn a_missing_blob_file_is_recorded_not_fatal() {
    let pki = Pki::official();
    let dir = tempfile::tempdir().unwrap();
    let mut cfg = file_cfg(&dir, b"", &[]);
    cfg.blob_file = Some(dir.path().join("absent.jwt"));
    refused_file(&pki.store(), &cfg, "opening").await;
    // A directory is not read either.
    cfg.blob_file = Some(dir.path().to_path_buf());
    refused_file(&pki.store(), &cfg, "regular file").await;
}

// ------------------------------------------------------------ crl_files

#[tokio::test]
async fn crl_files_covering_the_chain_admit_the_blob() {
    let pki = Pki::official();
    let dir = tempfile::tempdir().unwrap();
    let cfg = file_cfg(
        &dir,
        &pki.blob(3, &date(30)),
        &[
            ("int.crl", crl(&pki.int, &[0x99])),
            ("root.crl", crl(&pki.root, &[])),
        ],
    );
    let mut warned = false;
    assert_eq!(
        refresh_from_file(&pki.store(), &cfg, &mut warned).await,
        Ok(3)
    );
    assert!(!warned, "with crl_files nothing is warned");
}

#[tokio::test]
async fn a_revoked_signer_in_crl_files_refuses_the_blob_and_drops_the_held_one() {
    let pki = Pki::official();
    let store = pki.store();
    let dir = tempfile::tempdir().unwrap();
    let good = file_cfg(
        &dir,
        &pki.blob(3, &date(30)),
        &[
            ("int.crl", crl(&pki.int, &[])),
            ("root.crl", crl(&pki.root, &[])),
        ],
    );
    assert_eq!(refresh_from_file(&store, &good, &mut true).await, Ok(3));
    std::fs::write(&good.crl_files[0], crl(&pki.int, &[LEAF_SERIAL])).unwrap();
    let e = refresh_from_file(&store, &good, &mut true)
        .await
        .unwrap_err();
    assert!(e.contains("revoked"), "{e}");
    assert_eq!(store.serial(), None, "the held BLOB is dropped");
}

#[tokio::test]
async fn crl_files_missing_a_certificate_leave_the_blob_unusable() {
    let pki = Pki::official();
    let dir = tempfile::tempdir().unwrap();
    // Only the intermediate's CRL: the intermediate itself is not covered.
    let cfg = file_cfg(
        &dir,
        &pki.blob(3, &date(30)),
        &[("int.crl", crl(&pki.int, &[]))],
    );
    refused_file(&pki.store(), &cfg, "could not be determined").await;
    // A CRL file that cannot be read is the same.
    let mut cfg = cfg;
    cfg.crl_files.push(dir.path().join("absent.crl"));
    refused_file(&pki.store(), &cfg, "not determined").await;
}

// ------------------------------------------------------------ fetched CRLs

#[tokio::test]
async fn an_unreachable_crl_leaves_the_blob_unusable_and_keeps_the_held_one() {
    // Distribution points the fetch guard refuses (and one that does not
    // resolve), so nothing leaves the machine.
    let pki = Pki::new(
        DEFAULT_MDS_SIGNER,
        "http://127.0.0.1/int.crl",
        "http://crl.invalid/root.crl",
    );
    let store = pki.store();
    let cfg = MdsConfig::default();
    let crls = CrlCache::new();
    let r = take_blob(
        &store,
        pki.blob(3, &date(30)),
        revocation::Crls::Fetch(&cfg, &crls),
    )
    .await;
    let Err(Refusal::Other(e)) = r else {
        panic!("expected an undetermined status");
    };
    assert!(e.contains("could not be determined"), "{e}");
    assert!(e.contains("signing certificate 0"), "{e}");
    assert!(crls.is_empty());

    // Held BLOB first (from a file with CRLs), then the fetched check fails:
    // the held one stays — the status is unknown, not revoked.
    let dir = tempfile::tempdir().unwrap();
    let file = file_cfg(
        &dir,
        &pki.blob(3, &date(30)),
        &[
            ("int.crl", crl(&pki.int, &[])),
            ("root.crl", crl(&pki.root, &[])),
        ],
    );
    assert_eq!(refresh_from_file(&store, &file, &mut true).await, Ok(3));
    let r = take_blob(
        &store,
        pki.blob(4, &date(30)),
        revocation::Crls::Fetch(&cfg, &crls),
    )
    .await;
    let Err(e) = r else { panic!("refused") };
    e.record(&store);
    assert_eq!(store.serial(), Some(3));
}

// ------------------------------------------------------------ the order

const LEAF2_SERIAL: u64 = 0x1002;

/// Point `cfg`'s BLOB file at `blob`, and its first CRL file (the
/// intermediate's) at a CRL listing `revoked`.
fn rewrite(cfg: &MdsConfig, pki: &Pki, blob: &[u8], revoked: &[u64]) {
    std::fs::write(cfg.blob_file.as_ref().unwrap(), blob).unwrap();
    std::fs::write(&cfg.crl_files[0], crl(&pki.int, revoked)).unwrap();
}

fn with_crls(dir: &tempfile::TempDir, pki: &Pki, blob: &[u8]) -> MdsConfig {
    file_cfg(
        dir,
        blob,
        &[
            ("int.crl", crl(&pki.int, &[])),
            ("root.crl", crl(&pki.root, &[])),
        ],
    )
}

#[tokio::test]
async fn junk_or_another_signer_with_a_revoked_chain_leaves_the_held_blob() {
    let pki = Pki::official();
    let store = pki.store();
    let dir = tempfile::tempdir().unwrap();
    let cfg = with_crls(&dir, &pki, &pki.blob(5, &date(30)));
    assert_eq!(refresh_from_file(&store, &cfg, &mut true).await, Ok(5));

    // The held BLOB's own signer revoked, under junk bytes: a bad
    // signature never reaches the revocation check.
    let mut junk = pki.blob(6, &date(30));
    let dot = junk.iter().position(|b| *b == b'.').unwrap();
    junk[dot + 5] = if junk[dot + 5] == b'A' { b'B' } else { b'A' };
    rewrite(&cfg, &pki, &junk, &[LEAF_SERIAL]);
    let e = refresh_from_file(&store, &cfg, &mut true)
        .await
        .unwrap_err();
    assert!(e.contains("does not verify"), "{e}");
    assert_eq!(store.serial(), Some(5), "the held BLOB stays");

    // A revoked certificate of the same root, but not the expected signer.
    let (other, key) = pki.other_leaf("www.example.com", LEAF2_SERIAL);
    rewrite(
        &cfg,
        &pki,
        &pki.blob_by(&other, &key, 6, &date(30)),
        &[LEAF2_SERIAL],
    );
    let e = refresh_from_file(&store, &cfg, &mut true)
        .await
        .unwrap_err();
    assert!(e.contains("expected publisher"), "{e}");
    assert_eq!(store.serial(), Some(5), "the held BLOB stays");
}

#[tokio::test]
async fn a_revoked_new_signer_does_not_drop_a_blob_held_under_another() {
    let pki = Pki::official();
    let store = pki.store();
    let dir = tempfile::tempdir().unwrap();
    // Held: signed by a second official signer, not revoked.
    let (leaf2, key2) = pki.other_leaf(DEFAULT_MDS_SIGNER, LEAF2_SERIAL);
    let cfg = with_crls(&dir, &pki, &pki.blob_by(&leaf2, &key2, 5, &date(30)));
    assert_eq!(refresh_from_file(&store, &cfg, &mut true).await, Ok(5));
    // New: genuine, newer, but its signer is revoked.
    rewrite(&cfg, &pki, &pki.blob(6, &date(30)), &[LEAF_SERIAL]);
    let e = refresh_from_file(&store, &cfg, &mut true)
        .await
        .unwrap_err();
    assert!(e.contains("revoked"), "{e}");
    assert!(!e.contains("dropped"), "{e}");
    assert_eq!(
        store.serial(),
        Some(5),
        "the held BLOB's chain is not revoked"
    );
}

#[tokio::test]
async fn after_a_held_blob_is_dropped_an_older_one_is_still_refused() {
    let pki = Pki::official();
    let store = pki.store();
    let dir = tempfile::tempdir().unwrap();
    let cfg = with_crls(&dir, &pki, &pki.blob(5, &date(30)));
    assert_eq!(refresh_from_file(&store, &cfg, &mut true).await, Ok(5));
    // Its signer is revoked: a newer BLOB from it is refused, and the held
    // one (same chain) dropped.
    rewrite(&cfg, &pki, &pki.blob(6, &date(30)), &[LEAF_SERIAL]);
    let e = refresh_from_file(&store, &cfg, &mut true)
        .await
        .unwrap_err();
    assert!(e.contains("dropped"), "{e}");
    assert_eq!(store.serial(), None);
    // A genuine older BLOB from a signer that is not revoked: still a
    // rollback.
    let (leaf2, key2) = pki.other_leaf(DEFAULT_MDS_SIGNER, LEAF2_SERIAL);
    rewrite(
        &cfg,
        &pki,
        &pki.blob_by(&leaf2, &key2, 4, &date(30)),
        &[LEAF_SERIAL],
    );
    let e = refresh_from_file(&store, &cfg, &mut true)
        .await
        .unwrap_err();
    assert!(e.contains("older"), "{e}");
    assert_eq!(store.serial(), None);
    // The same signer's next BLOB is taken.
    rewrite(
        &cfg,
        &pki,
        &pki.blob_by(&leaf2, &key2, 7, &date(30)),
        &[LEAF_SERIAL],
    );
    assert_eq!(refresh_from_file(&store, &cfg, &mut true).await, Ok(7));
}

#[tokio::test]
async fn a_cached_blob_is_verified_before_its_revocation_is_judged() {
    // `load_cached_blob` goes through `take_blob`, as a refresh does: junk
    // with a revocable chain never drops the BLOB held.
    let pki = Pki::official();
    let store = pki.store();
    let dir = tempfile::tempdir().unwrap();
    let cfg = with_crls(&dir, &pki, &pki.blob(5, &date(30)));
    assert_eq!(refresh_from_file(&store, &cfg, &mut true).await, Ok(5));
    let mut junk = pki.blob(6, &date(30));
    let dot = junk.iter().position(|b| *b == b'.').unwrap();
    junk[dot + 5] = if junk[dot + 5] == b'A' { b'B' } else { b'A' };
    let files = [cfg.crl_files[0].clone()];
    std::fs::write(&files[0], crl(&pki.int, &[LEAF_SERIAL])).unwrap();
    let r = take_blob(&store, junk, revocation::Crls::Files(&files)).await;
    let Err(Refusal::Other(e)) = r else {
        panic!("junk must be refused without dropping anything")
    };
    assert!(e.contains("does not verify"), "{e}");
    assert_eq!(store.serial(), Some(5));
}

#[test]
fn a_fifo_in_place_of_a_blob_file_does_not_hang() {
    #[cfg(unix)]
    {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("blob.jwt");
        // `mkfifo(1)`: the crate forbids `unsafe`, so not `libc::mkfifo`.
        let made = std::process::Command::new("mkfifo").arg(&fifo).status();
        if !made.is_ok_and(|s| s.success()) {
            return;
        }
        let rt = tokio::runtime::Runtime::new().unwrap();
        let e = rt.block_on(read_file_capped(&fifo, 1024)).unwrap_err();
        assert!(e.contains("not a regular file"), "{e}");
    }
}

#[test]
fn a_blob_file_turns_metadata_on_unless_disabled() {
    let file: AttestationTrustConfig =
        serde_json::from_value(json!({ "mds": { "blob_file": "/b.jwt" } })).unwrap();
    // In an enclave build too: naming the file is asking for metadata.
    assert!(
        file.build_store_with_mds_default(false)
            .unwrap()
            .mds_enabled()
    );
    let off: AttestationTrustConfig =
        serde_json::from_value(json!({ "mds": { "blob_file": "/b.jwt", "enabled": false } }))
            .unwrap();
    assert!(
        !off.build_store_with_mds_default(true)
            .unwrap()
            .mds_enabled()
    );
}
