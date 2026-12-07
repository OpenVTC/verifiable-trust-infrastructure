//! libFuzzer target for the WebAuthn relying party, `vti_webauthn::rp`: the
//! registration and assertion responses a browser (or anyone reaching the
//! passkey routes) sends, parsed and verified before anything is
//! authenticated — JSON and base64url, `clientDataJSON`, the CBOR attestation
//! object and its statement, the authenticator data, the COSE key and the
//! signature.
//!
//! The first byte picks what the rest is:
//!
//! - `0`: a whole registration response (JSON), finished against a fixed
//!   ceremony state;
//! - `1`: a whole assertion (JSON), finished against a fixed state allowing
//!   one stored Ed25519 credential;
//! - `2`: the raw `attestationObject` bytes, inside an otherwise valid
//!   registration response;
//! - `3`: the raw `authenticatorData` bytes, inside an otherwise valid
//!   assertion;
//! - `4`: an attestation statement: the next byte picks the format
//!   (`packed`, `fido-u2f`, `tpm`, `android-key`, `apple`,
//!   `android-safetynet`, `none`), the rest is the `attStmt` CBOR, put in an
//!   attestation object with the golden authenticator data and finished
//!   against a relying party holding attestation trust — the X.509, DER and
//!   TPM structure parsers and the chain walk;
//! - `5`: an MDS3 BLOB (`vti_webauthn::rp::mds`): the JWS, its header, the
//!   `x5c` chain and the payload;
//! - `6`: a configured trust root, as DER and as PEM;
//! - `7`: a CRL (`vti_webauthn::rp::crl`): split as a CRL file (DER or PEM
//!   `X509 CRL` blocks), each parsed and verified against the FIDO MDS root
//!   as its issuer, and checked as the CRLs of a fixed signing chain under
//!   the same root (the cross-signed GlobalSign R46 certificate of the live
//!   chain; seed `7-crl.der` is GlobalSign's R3 CRL, which covers it) — the CRL parser, its extensions and entries, and the
//!   revocation walk.
//!
//! The vectors are `webauthn-rs` 0.5.5's golden Ed25519 ceremony
//! (`vti-webauthn/tests/fixtures/webauthn-rs-0.5.5/golden_ed25519.json`). The
//! invariant is totality: every input is accepted or refused with a typed
//! error, never a panic.
//!
//! Seed corpus: `seeds/webauthn-rp/`.
#![no_main]

use std::sync::LazyLock;

use libfuzzer_sys::fuzz_target;
use serde_json::{Value, json};
use std::sync::Arc;
use vti_webauthn::rp::ceremony::MemoryStore;

use vti_webauthn::rp::crl::{self, SigningChain};
use vti_webauthn::rp::mds::{DEFAULT_MDS_SIGNER, FIDO_MDS_ROOT_DER, MdsBlob};
use vti_webauthn::rp::{
    AttestationTrustStore, Base64UrlData, ConfiguredRoot, Passkey, PasskeyAuthentication,
    PasskeyRegistration, PublicKeyCredential, RegisterPublicKeyCredential, RelyingParty,
};

const CREATION_CHALLENGE: &str = "epp5US_LNkyeU4Nh58JPjpXQ8mR9oxrZs7BHk9lgVAQ";
const REQUEST_CHALLENGE: &str = "FSdh-jNnrQ96nBkjPqjQEHjyCm2JiJS58nk7mvdjLEc";
const STORED_PASSKEY: &str = r#"{"cred":{"attestation":{"data":"None","metadata":"None"},"attestation_format":"none","backup_eligible":false,"backup_state":false,"counter":0,"cred":{"key":{"EC_OKP":{"curve":"ED25519","x":"1UIH2hlJd9z0atv-wrwudbUtWopCGE_t_cAAJPDj6No"}},"type_":"EDDSA"},"cred_id":"oaGhoaGhoaGhoaGhoaGhoQ","extensions":{"appid":"NotRequested","cred_props":"Ignored","cred_protect":"Ignored","hmac_create_secret":"NotRequested"},"registration_policy":"required","transports":null,"user_verified":true}}"#;
const CREDENTIAL_ID: &str = "oaGhoaGhoaGhoaGhoaGhoQ";
const REGISTRATION_CLIENT_DATA: &str = "eyJjaGFsbGVuZ2UiOiJlcHA1VVNfTE5reWVVNE5oNThKUGpwWFE4bVI5b3hyWnM3QkhrOWxnVkFRIiwiY3Jvc3NPcmlnaW4iOmZhbHNlLCJvcmlnaW4iOiJodHRwczovL3Z0Yy5leGFtcGxlLmNvbSIsInR5cGUiOiJ3ZWJhdXRobi5jcmVhdGUifQ";
const ASSERTION_CLIENT_DATA: &str = "eyJjaGFsbGVuZ2UiOiJGU2RoLWpObnJROTZuQmtqUHFqUUVIanlDbTJKaUpTNThuazdtdmRqTEVjIiwiY3Jvc3NPcmlnaW4iOmZhbHNlLCJvcmlnaW4iOiJodHRwczovL3Z0Yy5leGFtcGxlLmNvbSIsInR5cGUiOiJ3ZWJhdXRobi5nZXQifQ";
const ASSERTION_SIGNATURE: &str =
    "lgfK3bp0lynbwwgQJlkQGALo-uQQ5YjFK66P4no2FmEyye0hejM6lyVnEtQTs9TV3UEWdtC1O4dJFekwQ6DGBg";

const FORMATS: [&str; 7] = [
    "packed",
    "fido-u2f",
    "tpm",
    "android-key",
    "apple",
    "android-safetynet",
    "none",
];

/// The golden registration's attestation object, whose `authData` mode 4
/// reuses (a `none` statement: the map ends with `authData` as a byte
/// string of 0x58 / 0x59 length).
const GOLDEN_ATTESTATION_OBJECT: &str =
    include_str!("../../vti-webauthn/tests/fixtures/webauthn-rs-0.5.5/golden_ed25519.json");

struct Fixed {
    rp: RelyingParty,
    trusted_rp: RelyingParty,
    trust: Arc<AttestationTrustStore>,
    registration: PasskeyRegistration,
    authentication: PasskeyAuthentication,
    auth_data: Vec<u8>,
}

fn golden_auth_data() -> Vec<u8> {
    let g: Value = serde_json::from_str(GOLDEN_ATTESTATION_OBJECT).expect("golden fixture");
    let ao: Base64UrlData =
        serde_json::from_value(g["registrationResponse"]["response"]["attestationObject"].clone())
            .expect("attestationObject");
    let ao: Vec<u8> = ao.into();
    let key = b"hauthData";
    let at = ao
        .windows(key.len())
        .position(|w| w == key)
        .expect("authData key")
        + key.len();
    let (len, start) = match ao[at] {
        0x58 => (usize::from(ao[at + 1]), at + 2),
        0x59 => (
            usize::from(u16::from_be_bytes([ao[at + 1], ao[at + 2]])),
            at + 3,
        ),
        _ => panic!("authData length form"),
    };
    ao[start..start + len].to_vec()
}

/// A CBOR head: major type `major`, length `n`.
fn cbor_head(major: u8, n: usize, out: &mut Vec<u8>) {
    let m = major << 5;
    match n {
        0..=23 => out.push(m | n as u8),
        24..=0xff => out.extend([m | 24, n as u8]),
        0x100..=0xffff => {
            out.push(m | 25);
            out.extend((n as u16).to_be_bytes());
        }
        _ => {
            out.push(m | 26);
            out.extend((n as u32).to_be_bytes());
        }
    }
}

fn cbor_text(s: &str, out: &mut Vec<u8>) {
    cbor_head(3, s.len(), out);
    out.extend(s.as_bytes());
}

static FIXED: LazyLock<Fixed> = LazyLock::new(|| {
    let rp = RelyingParty::new(
        "vtc.example.com",
        &url::Url::parse("https://vtc.example.com").expect("origin"),
        "Verifiable Trust Infrastructure",
    )
    .expect("relying party");
    let registration = serde_json::from_value(json!({
        "challenge": CREATION_CHALLENGE,
        "algorithms": [-7, -257, -8],
        "excludeCredentials": [],
        "userVerification": "required",
    }))
    .expect("registration state");
    let stored: Passkey = serde_json::from_str(STORED_PASSKEY).expect("stored passkey");
    let challenge: Base64UrlData =
        serde_json::from_value(json!(REQUEST_CHALLENGE)).expect("challenge");
    let (_, authentication) = rp.start_passkey_authentication_with_challenge(&[stored], &challenge);
    // Trust: the MDS root as a configured root (so chains are walked), and
    // MDS enabled with nothing loaded.
    let root = ConfiguredRoot::from_der(FIDO_MDS_ROOT_DER.to_vec(), None, &[]).expect("root");
    let trust = Arc::new(AttestationTrustStore::new(true, vec![root]));
    let trusted_rp = rp.clone().with_attestation_trust(trust.clone());
    Fixed {
        rp,
        trusted_rp,
        trust,
        registration,
        authentication,
        auth_data: golden_auth_data(),
    }
});

fn b64(bytes: &[u8]) -> Value {
    serde_json::to_value(Base64UrlData::from(bytes.to_vec())).expect("base64url")
}

fn register(v: Value) {
    if let Ok(cred) = serde_json::from_value::<RegisterPublicKeyCredential>(v) {
        let _ = FIXED
            .rp
            .finish_registration(MemoryStore::taken(&FIXED.registration), &cred);
    }
}

fn authenticate(v: Value) {
    if let Ok(cred) = serde_json::from_value::<PublicKeyCredential>(v) {
        let _ = FIXED
            .rp
            .finish_authentication(MemoryStore::taken(&FIXED.authentication), &cred);
    }
}

/// A signing chain of one certificate under the FIDO MDS root: GlobalSign
/// Root R46, cross-signed by R3 (the last certificate of the live BLOB's
/// `x5c`, valid to 2029-03-18). `None` if it no longer validates at the
/// fuzzer's fixed time.
static CRL_CHAIN: LazyLock<Option<SigningChain>> = LazyLock::new(|| {
    let cert = include_bytes!("../../vti-webauthn/tests/fixtures/mds/globalsign-r46-cross-r3.der");
    SigningChain::from_chain(vec![cert.to_vec()], &[FIDO_MDS_ROOT_DER], 1_800_000_000).ok()
});

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode {
        0 => {
            if let Ok(v) = serde_json::from_slice(rest) {
                register(v);
            }
        }
        1 => {
            if let Ok(v) = serde_json::from_slice(rest) {
                authenticate(v);
            }
        }
        2 => register(json!({
            "id": CREDENTIAL_ID,
            "rawId": CREDENTIAL_ID,
            "type": "public-key",
            "response": {
                "attestationObject": b64(rest),
                "clientDataJSON": REGISTRATION_CLIENT_DATA,
            },
        })),
        3 => authenticate(json!({
            "id": CREDENTIAL_ID,
            "rawId": CREDENTIAL_ID,
            "type": "public-key",
            "response": {
                "authenticatorData": b64(rest),
                "clientDataJSON": ASSERTION_CLIENT_DATA,
                "signature": ASSERTION_SIGNATURE,
            },
        })),
        4 => {
            let Some((&f, stmt)) = rest.split_first() else {
                return;
            };
            let fmt = FORMATS[usize::from(f) % FORMATS.len()];
            let mut ao = vec![0xa3];
            cbor_text("fmt", &mut ao);
            cbor_text(fmt, &mut ao);
            cbor_text("attStmt", &mut ao);
            ao.extend_from_slice(stmt);
            cbor_text("authData", &mut ao);
            cbor_head(2, FIXED.auth_data.len(), &mut ao);
            ao.extend_from_slice(&FIXED.auth_data);
            let v = json!({
                "id": CREDENTIAL_ID,
                "rawId": CREDENTIAL_ID,
                "type": "public-key",
                "response": {
                    "attestationObject": b64(&ao),
                    "clientDataJSON": REGISTRATION_CLIENT_DATA,
                },
            });
            if let Ok(cred) = serde_json::from_value::<RegisterPublicKeyCredential>(v) {
                let _ = FIXED
                    .trusted_rp
                    .finish_registration(MemoryStore::taken(&FIXED.registration), &cred);
            }
        }
        5 => {
            let _ = MdsBlob::verify(
                rest,
                &[FIDO_MDS_ROOT_DER],
                DEFAULT_MDS_SIGNER,
                1_800_000_000,
            );
            let _ = FIXED.trust.load_blob(rest, 1_800_000_000);
            let _ = SigningChain::from_jws(rest, &[FIDO_MDS_ROOT_DER], 1_800_000_000);
        }
        7 => {
            let now = 1_800_000_000;
            let _ = crl::verify_crl(rest, FIDO_MDS_ROOT_DER, now);
            if let Ok(crls) = crl::crls_from_bytes(rest) {
                for der in &crls {
                    let _ = crl::verify_crl(der, FIDO_MDS_ROOT_DER, now);
                }
                if let Some(chain) = CRL_CHAIN.as_ref() {
                    let _ = chain.check_revocation(&crls, now);
                    for i in 0..chain.len() {
                        if let Some(der) = crls.first() {
                            let _ = chain.verify_crl(i, der, now);
                        }
                    }
                }
            }
        }
        6 => {
            let _ = ConfiguredRoot::from_der(rest.to_vec(), None, &[]);
            if let Ok(s) = std::str::from_utf8(rest) {
                let _ = ConfiguredRoot::from_pem(s, None, &[]);
            }
        }
        _ => {}
    }
});
