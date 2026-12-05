//! VTC WebAuthn helpers — the algorithms each VTC registration offers.
//!
//! Implements **M0.5.1** of the VTC MVP Phase 0 plan, over the relying party
//! `vti_passkey` builds (`vti_webauthn::rp`). There is **no** algorithm
//! restriction on a session or step-up passkey: the admin `did:key` is
//! carried in the install token, *not* projected from the passkey's COSE
//! key, so the credential's algorithm is purely an auth-factor choice. The
//! ceremony offers **ES256, RS256 and EdDSA**, and any of the three finishes.
//!
//! ES256 and RS256 are what browser-platform authenticators create (Apple
//! iCloud Keychain, Windows Hello, Chrome passkeys); EdDSA is added so
//! Ed25519-capable hardware keys (YubiKey 5+, the soft test authenticator)
//! register alongside them. The order — ES256, RS256, then EdDSA — is the
//! one browsers have always been offered here.
//!
//! The passkey install (`vtc/install/claim/passkey/*`) is the exception: its
//! passkey's key *names* the administrator, so it offers exactly EdDSA and
//! ES256 ([`start_install_passkey_registration`]).

use vti_passkey::webauthn::CoseKey;
use vti_passkey::{
    CoseAlgorithm, CreationChallengeResponse, CredentialId, Passkey, PasskeyRegistration,
    PublicKeyCredential, RegisterPublicKeyCredential, RelyingParty,
};

use vti_passkey::AuthenticatorName;

use crate::error::AppError;

/// COSE algorithm identifier for EdDSA.
pub const EDDSA_ALG: i64 = -8;

/// What a session or step-up passkey registration offers, in order.
pub const SESSION_ALGORITHMS: [CoseAlgorithm; 3] = [
    CoseAlgorithm::Es256,
    CoseAlgorithm::Rs256,
    CoseAlgorithm::EdDsa,
];

/// Start a passkey registration ceremony that accepts ES256, RS256 and
/// EdDSA ([`SESSION_ALGORITHMS`]). The candidate admin DID is carried in the
/// install token, so the algorithm of the credential the authenticator
/// produces is purely an auth-factor choice — not an identity input.
///
/// `name` is what the authenticator shows the passkey as — for a passkey whose
/// subject is a DID, [`AuthenticatorName::for_did`]. Its type holds it to the
/// 64 bytes some authenticators refuse to go past.
pub fn start_passkey_registration(
    webauthn: &RelyingParty,
    user_unique_id: uuid::Uuid,
    name: &AuthenticatorName,
    exclude_credentials: Option<Vec<CredentialId>>,
) -> Result<(CreationChallengeResponse, PasskeyRegistration), AppError> {
    vti_passkey::start_passkey_registration_with(
        webauthn,
        user_unique_id,
        name,
        &SESSION_ALGORITHMS,
        exclude_credentials,
    )
    .map_err(|e| AppError::Internal(format!("webauthn registration start failed: {e}")))
}

/// Finish a passkey registration ceremony. Any algorithm the ceremony
/// offered is valid — the install token, not the passkey shape, dictates the
/// admin DID.
pub fn finish_passkey_registration(
    webauthn: &RelyingParty,
    credential: &RegisterPublicKeyCredential,
    state: &PasskeyRegistration,
) -> Result<Passkey, AppError> {
    webauthn
        .finish_passkey_registration(credential, state)
        .map_err(|e| AppError::Authentication(format!("passkey registration failed: {e}")))
}

/// Whether `passkey`'s credential id is already registered with this
/// community, as anyone's session, step-up or member-portal passkey — the
/// three keyspaces holding credentials of this relying party (WebAuthn L3
/// §7.1 step 26). Every registration site refuses such a credential before
/// binding it: ids are public (a sign-in start lists them), and one bound
/// twice would let its second registrant take over the id → user mapping.
pub async fn credential_id_taken(
    state: &crate::server::AppState,
    passkey: &Passkey,
) -> Result<bool, AppError> {
    let hex_id = hex::encode(passkey.cred_id().as_slice());
    vti_passkey::store::credential_registered(
        &[
            &state.passkey_ks,
            &state.step_up_passkeys_ks,
            &state.member_passkey_ks,
        ],
        &hex_id,
    )
    .await
}

// ---------------------------------------------------------------------------
// The passkey install (`vtc/install/claim/passkey/{start,finish}/0.1`)
// ---------------------------------------------------------------------------

/// COSE algorithm identifier for ES256 (ECDSA over P-256 with SHA-256).
pub const ES256_ALG: i64 = -7;

/// Start the registration of a passkey whose key **names the administrator**:
/// `vtc/install/claim/passkey/start/0.1` item 3 offers exactly EdDSA (-8) and
/// ES256 (-7), the two algorithms a `did:key` this task defines can name, and
/// item 5 puts no DID in the `user` members — the DID does not exist until
/// finish derives it from the credential.
///
/// The ceremony state accepts the same two, so the relying party refuses any
/// other algorithm at finish (`AlgorithmNotAllowed` / `UnsupportedAlgorithm`),
/// which the install answers as `unsupportedAlgorithm`.
pub fn start_install_passkey_registration(
    webauthn: &RelyingParty,
    user_unique_id: uuid::Uuid,
) -> Result<(CreationChallengeResponse, PasskeyRegistration), AppError> {
    let names_no_one = AuthenticatorName::from_label("first administrator");
    vti_passkey::start_passkey_registration_with(
        webauthn,
        user_unique_id,
        &names_no_one,
        &[CoseAlgorithm::EdDsa, CoseAlgorithm::Es256],
        None,
    )
    .map_err(|e| AppError::Internal(format!("webauthn registration start failed: {e}")))
}

/// Why a registered credential's key names no administrator DID.
#[derive(Debug, PartialEq, Eq)]
pub enum PasskeyDidError {
    /// Neither EdDSA over Ed25519 nor ES256 over P-256
    /// (`vtc/install/claim/passkey/finish:unsupportedAlgorithm`).
    UnsupportedAlgorithm,
    /// One of the two, but malformed: the wrong length, or a P-256 point not
    /// on the curve (`bindingInvalid`, finish item 4).
    Malformed(&'static str),
}

/// The `did:key` of a passkey credential's own public key
/// (`vtc/install/claim/passkey/finish/0.1` item 5):
///
/// - **Ed25519** (COSE -8, OKP crv 6): multicodec `0xed01` + the 32-byte `x`,
///   a DID beginning `did:key:z6Mk`;
/// - **P-256** (COSE -7, EC2 crv 1): multicodec `0x1200` (varint `0x80 0x24`)
///   + the 33-byte SEC1 **compressed** point, a DID beginning `did:key:zDn`.
///
/// Read from the attested credential data alone — never from the install token
/// or anything else in the request. The relying party has already refused a
/// malformed key (a wrong length, a P-256 point off the curve, a small-order
/// or non-canonical Ed25519 point) at registration; the key is validated
/// again here, and [`PasskeyDidError::Malformed`] answers a record that came
/// from anywhere else.
pub fn passkey_did_key(passkey: &Passkey) -> Result<String, PasskeyDidError> {
    // A key the relying party would not verify against (a small-order or
    // non-canonical Ed25519 point, a P-256 point off the curve) names no
    // administrator.
    if let Some(key) = passkey.public_key() {
        key.validate()
            .map_err(|_| PasskeyDidError::Malformed("the credential's key is not a valid key"))?;
    }
    let multicodec: Vec<u8> = match passkey.public_key() {
        Some(CoseKey::Ed25519 { x }) => [&[0xed, 0x01][..], x].concat(),
        Some(CoseKey::P256 { x, y }) => {
            let uncompressed = [&[0x04][..], x, y].concat();
            let point = p256::PublicKey::from_sec1_bytes(&uncompressed)
                .map_err(|_| PasskeyDidError::Malformed("the P-256 point is not on the curve"))?;
            use p256::elliptic_curve::sec1::ToSec1Point;
            let compressed = point.to_sec1_point(true);
            [&[0x80, 0x24][..], compressed.as_bytes()].concat()
        }
        _ => return Err(PasskeyDidError::UnsupportedAlgorithm),
    };
    Ok(format!(
        "did:key:{}",
        multibase::encode(multibase::Base::Base58Btc, multicodec)
    ))
}

/// Verify `assertion` — one `navigator.credentials.get()` by `passkey` — over
/// `challenge`, bytes this service issued at start
/// (`vtc/install/claim/passkey/finish/0.1` item 6). Every check of a passkey
/// authentication runs: `webauthn.get`, the challenge, the origin, the RP ID
/// hash, user presence and verification, the credential offered being this
/// one, and the signature under its key.
pub fn verify_install_assertion(
    webauthn: &RelyingParty,
    passkey: &Passkey,
    challenge: &[u8],
    assertion: &serde_json::Value,
) -> Result<(), String> {
    let (_, auth_state) = webauthn
        .start_passkey_authentication_with_challenge(std::slice::from_ref(passkey), challenge);
    let credential: PublicKeyCredential = serde_json::from_value(assertion.clone())
        .map_err(|e| format!("webauthnAssertion does not parse: {e}"))?;
    webauthn
        .finish_passkey_authentication(&credential, &auth_state)
        .map(|_| ())
        .map_err(|e| e.to_string())
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;
    use vti_passkey::build_webauthn;

    fn webauthn() -> RelyingParty {
        build_webauthn("https://vtc.example.com").expect("relying party")
    }

    fn offered(ccr: &CreationChallengeResponse) -> Vec<i64> {
        ccr.public_key
            .pub_key_cred_params
            .iter()
            .map(|p| p.alg)
            .collect()
    }

    /// ES256 and RS256 (what platform authenticators make), then EdDSA —
    /// the list browsers have always been sent here.
    #[test]
    fn a_session_registration_offers_es256_rs256_then_eddsa() {
        let (ccr, state) = start_passkey_registration(
            &webauthn(),
            Uuid::new_v4(),
            &AuthenticatorName::for_did("did:key:zABC"),
            None,
        )
        .unwrap();
        assert_eq!(offered(&ccr), [ES256_ALG, -257, EDDSA_ALG]);
        assert_eq!(state.algorithms(), SESSION_ALGORITHMS);
    }

    #[test]
    fn the_install_registration_offers_exactly_eddsa_and_es256() {
        let (ccr, state) = start_install_passkey_registration(&webauthn(), Uuid::new_v4()).unwrap();
        assert_eq!(offered(&ccr), [EDDSA_ALG, ES256_ALG]);
        assert_eq!(
            state.algorithms(),
            [CoseAlgorithm::EdDsa, CoseAlgorithm::Es256]
        );
        assert_eq!(ccr.public_key.user.name, "first administrator");
    }

    /// A small-order Ed25519 key would verify forged signatures, so it names
    /// no administrator, even from a stored record.
    #[test]
    fn a_small_order_ed25519_key_names_no_did() {
        let mut identity = [0u8; 32];
        identity[0] = 1;
        let x = base64::Engine::encode(&base64::engine::general_purpose::URL_SAFE_NO_PAD, identity);
        let stored = serde_json::json!({"cred": {
            "cred_id": "oaGhoaGhoaGhoaGhoaGhoQ",
            "cred": {"type_": "EDDSA", "key": {"EC_OKP": {"curve": "ED25519", "x": x}}},
            "counter": 0, "transports": null, "user_verified": true,
            "backup_eligible": false, "backup_state": false,
            "registration_policy": "required",
            "extensions": {"cred_protect": "Ignored", "hmac_create_secret": "NotRequested",
                           "appid": "NotRequested", "cred_props": "Ignored"},
            "attestation": {"data": "None", "metadata": "None"},
            "attestation_format": "none"}});
        let passkey: Passkey = serde_json::from_value(stored).unwrap();
        assert!(passkey_did_key(&passkey).is_err());
    }
}
