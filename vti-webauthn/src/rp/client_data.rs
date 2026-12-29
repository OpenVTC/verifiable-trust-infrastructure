//! `clientDataJSON` (WebAuthn L3 §5.8.1) for the relying-party ceremonies.

use serde::Deserialize;

use super::base64url::decode_lenient;
use super::error::WebauthnError;
use super::origin::RpOrigin;

/// The largest `clientDataJSON` accepted. A browser's is a few hundred
/// bytes; this bounds work on hostile input.
pub const MAX_CLIENT_DATA_JSON_LEN: usize = 8 * 1024;

#[derive(Deserialize)]
struct CollectedClientData {
    #[serde(rename = "type")]
    type_: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: Option<bool>,
    #[serde(rename = "topOrigin", default)]
    top_origin: Option<String>,
}

/// Check `bytes` as the client data of a ceremony of type `expected_type`
/// (`webauthn.create` / `webauthn.get`) over `challenge`, at `origin`
/// (WebAuthn L3 §7.1 steps 5–10, §7.2 steps 9–14).
///
/// - `type` must be `expected_type`.
/// - `challenge` must decode to exactly `challenge`, compared in constant
///   time.
/// - `origin` must be the relying party's origin (scheme, host, port).
/// - `crossOrigin: true` is refused: this relying party never runs a
///   ceremony inside a cross-origin frame. A `topOrigin`, if present, must
///   also be the relying party's origin.
pub(crate) fn verify(
    bytes: &[u8],
    expected_type: &str,
    challenge: &[u8],
    origin: &RpOrigin,
) -> Result<(), WebauthnError> {
    if bytes.len() > MAX_CLIENT_DATA_JSON_LEN {
        return Err(WebauthnError::Malformed("clientDataJSON too large"));
    }
    let c: CollectedClientData = serde_json::from_slice(bytes)
        .map_err(|_| WebauthnError::Malformed("clientDataJSON does not parse"))?;
    if c.type_ != expected_type {
        return Err(WebauthnError::InvalidClientDataType);
    }
    let presented = decode_lenient(&c.challenge).ok_or(WebauthnError::Malformed(
        "clientData.challenge is not base64url",
    ))?;
    if aws_lc_rs::constant_time::verify_slices_are_equal(&presented, challenge).is_err() {
        return Err(WebauthnError::MismatchedChallenge);
    }
    if !origin.matches(&c.origin) {
        return Err(WebauthnError::InvalidRPOrigin);
    }
    if c.cross_origin == Some(true) {
        return Err(WebauthnError::CredentialCrossOrigin);
    }
    if let Some(top) = &c.top_origin
        && !origin.matches(top)
    {
        return Err(WebauthnError::InvalidRPOrigin);
    }
    Ok(())
}
