//! A guard on the embedded FIDO MDS root (`FIDO_MDS_ROOT_DER`, GlobalSign
//! Root CA - R3, valid until 2029-03-18): it fails a year before the root
//! expires, so its successor is embedded while BLOBs still verify.

use vti_webauthn::rp::mds::FIDO_MDS_ROOT_DER;
use x509_parser::prelude::{FromDer, X509Certificate};

/// How long before the root's `notAfter` this test starts failing.
const WARN_DAYS: i64 = 365;

/// What to do, for the failure message.
const ACTION: &str = "Replace it with the root the FIDO Alliance now names for MDS3 \
     (https://fidoalliance.org/metadata/, \"MDS3 root certificate\"): put the DER in \
     vti-webauthn/roots/, point `FIDO_MDS_ROOT_DER` at it, update `FIDO_MDS_ROOT_SHA256` \
     and the root's description in vti-webauthn/src/rp/mds.rs and \
     docs/04-reference/passkey-attestation.md, then check a live BLOB verifies \
     (VTI_MDS_BLOB=/path/to/blob.jwt cargo test -p vti-webauthn --test mds_live_blob). \
     Every VTI release built before the change stops accepting the BLOB when the old \
     root expires (passkeys are then recorded unverified).";

fn not_after() -> i64 {
    let (_, c) = X509Certificate::from_der(FIDO_MDS_ROOT_DER).expect("the embedded root parses");
    c.validity().not_after.timestamp()
}

/// The message when `now` (Unix seconds) is within [`WARN_DAYS`] of
/// `not_after`, `None` otherwise.
fn expiry_warning(not_after: i64, now: i64) -> Option<String> {
    let days_left = (not_after - now).div_euclid(86_400);
    (days_left < WARN_DAYS).then(|| {
        format!(
            "the embedded FIDO MDS root expires in {days_left} days (notAfter {not_after}, \
             Unix seconds): within the {WARN_DAYS}-day guard. {ACTION}"
        )
    })
}

#[test]
fn the_embedded_mds_root_is_not_within_a_year_of_expiry() {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    if let Some(msg) = expiry_warning(not_after(), now) {
        panic!("{msg}");
    }
}

#[test]
fn the_guard_trips_a_year_before_the_documented_expiry() {
    // 2029-03-18T23:59:59Z, the date documented for GlobalSign Root CA - R3.
    let documented = 1_868_543_999;
    let na = not_after();
    assert!(
        (na - documented).abs() <= 86_400,
        "the embedded root's notAfter ({na}) is not 2029-03-18: if the root was replaced, \
         update the documented date here and in the docs"
    );
    assert!(expiry_warning(na, na - 366 * 86_400).is_none());
    let msg = expiry_warning(na, na - 364 * 86_400).expect("trips inside the year");
    assert!(msg.contains("FIDO_MDS_ROOT_DER"), "{msg}");
}
