//! The verifier against a real MDS3 BLOB, when one is given
//! (`VTI_MDS_BLOB=/path/to/blob.jwt`). Skipped otherwise: the BLOB is 11 MB
//! and changes monthly, so it is not a fixture.

use vti_webauthn::rp::AttestationTrustStore;
use vti_webauthn::rp::mds::{DEFAULT_MDS_SIGNER, FIDO_MDS_ROOT_DER, MdsBlob};

#[test]
fn a_real_blob_verifies_when_given() {
    let Ok(path) = std::env::var("VTI_MDS_BLOB") else {
        return;
    };
    let jws = std::fs::read(path).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let blob = MdsBlob::verify(&jws, &[FIDO_MDS_ROOT_DER], DEFAULT_MDS_SIGNER, now)
        .expect("the live BLOB verifies");
    assert!(blob.len() > 100, "{}", blob.len());
    eprintln!(
        "no {} nextUpdate {} entries {}",
        blob.serial(),
        blob.next_update(),
        blob.len()
    );
    let yubikey5 = [
        0xcb, 0x69, 0x48, 0x1e, 0x8f, 0xf7, 0x40, 0x39, 0x93, 0xec, 0x0a, 0x27, 0x29, 0xa1, 0x54,
        0xa8,
    ];
    if let Some(e) = blob.by_aaguid(&yubikey5) {
        eprintln!(
            "{:?} {:?} roots {}",
            e.description,
            e.certification_status(),
            e.roots.len()
        );
    }
    let store = AttestationTrustStore::new(true, vec![]);
    assert_eq!(store.load_blob(&jws, now).unwrap(), blob.serial());
    // A tampered payload fails.
    let mut bad = jws.clone();
    let dot = bad.iter().position(|b| *b == b'.').unwrap();
    bad[dot + 10] = if bad[dot + 10] == b'A' { b'B' } else { b'A' };
    assert!(MdsBlob::verify(&bad, &[FIDO_MDS_ROOT_DER], DEFAULT_MDS_SIGNER, now).is_err());
}
