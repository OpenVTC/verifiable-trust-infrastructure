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
//!   assertion.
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
use vti_webauthn::rp::ceremony::MemoryStore;
use vti_webauthn::rp::{
    Base64UrlData, Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, RelyingParty,
};

const CREATION_CHALLENGE: &str = "epp5US_LNkyeU4Nh58JPjpXQ8mR9oxrZs7BHk9lgVAQ";
const REQUEST_CHALLENGE: &str = "FSdh-jNnrQ96nBkjPqjQEHjyCm2JiJS58nk7mvdjLEc";
const STORED_PASSKEY: &str = r#"{"cred":{"attestation":{"data":"None","metadata":"None"},"attestation_format":"none","backup_eligible":false,"backup_state":false,"counter":0,"cred":{"key":{"EC_OKP":{"curve":"ED25519","x":"1UIH2hlJd9z0atv-wrwudbUtWopCGE_t_cAAJPDj6No"}},"type_":"EDDSA"},"cred_id":"oaGhoaGhoaGhoaGhoaGhoQ","extensions":{"appid":"NotRequested","cred_props":"Ignored","cred_protect":"Ignored","hmac_create_secret":"NotRequested"},"registration_policy":"required","transports":null,"user_verified":true}}"#;
const CREDENTIAL_ID: &str = "oaGhoaGhoaGhoaGhoaGhoQ";
const REGISTRATION_CLIENT_DATA: &str = "eyJjaGFsbGVuZ2UiOiJlcHA1VVNfTE5reWVVNE5oNThKUGpwWFE4bVI5b3hyWnM3QkhrOWxnVkFRIiwiY3Jvc3NPcmlnaW4iOmZhbHNlLCJvcmlnaW4iOiJodHRwczovL3Z0Yy5leGFtcGxlLmNvbSIsInR5cGUiOiJ3ZWJhdXRobi5jcmVhdGUifQ";
const ASSERTION_CLIENT_DATA: &str = "eyJjaGFsbGVuZ2UiOiJGU2RoLWpObnJROTZuQmtqUHFqUUVIanlDbTJKaUpTNThuazdtdmRqTEVjIiwiY3Jvc3NPcmlnaW4iOmZhbHNlLCJvcmlnaW4iOiJodHRwczovL3Z0Yy5leGFtcGxlLmNvbSIsInR5cGUiOiJ3ZWJhdXRobi5nZXQifQ";
const ASSERTION_SIGNATURE: &str = "lgfK3bp0lynbwwgQJlkQGALo-uQQ5YjFK66P4no2FmEyye0hejM6lyVnEtQTs9TV3UEWdtC1O4dJFekwQ6DGBg";

struct Fixed {
    rp: RelyingParty,
    registration: PasskeyRegistration,
    authentication: PasskeyAuthentication,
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
    let (_, authentication) =
        rp.start_passkey_authentication_with_challenge(&[stored], &challenge);
    Fixed { rp, registration, authentication }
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
        _ => {}
    }
});
