//! The pairwise subject and the synthetic email (note §3.6, §3.5).
//!
//! `sub = base64url_nopad(HMAC-SHA256(key = subject_secret, msg =
//! "vti-oidc-provider/sub/v1" || 0x00 || sector || 0x00 || subject_key))`.
//! The subject is deterministic, so a person keeps it across sign-ins; it is
//! unique per sector (OIDC Core 1.0 §8.1), and not reversible without the
//! secret. `subject_key` comes from admission: the oldest DID of the person's
//! entry, so a rotated DID keeps its `sub`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use hmac::{Hmac, KeyInit as _, Mac as _};
use sha2::{Digest as _, Sha256};

use crate::keys::SubjectSecret;

/// Domain separation of the subject HMAC.
const SUB_DOMAIN: &[u8] = b"vti-oidc-provider/sub/v1";

/// The HMAC output the `sub` encodes.
fn sub_mac(secret: &SubjectSecret, sector: &str, subject_key: &str) -> [u8; 32] {
    let mut mac =
        <Hmac<Sha256>>::new_from_slice(secret.as_bytes()).expect("HMAC accepts a key of any size");
    mac.update(SUB_DOMAIN);
    mac.update(&[0]);
    mac.update(sector.as_bytes());
    mac.update(&[0]);
    mac.update(subject_key.as_bytes());
    mac.finalize().into_bytes().into()
}

/// The pairwise `sub` for `subject_key` in `sector`: 43 characters.
pub fn pairwise_sub(secret: &SubjectSecret, sector: &str, subject_key: &str) -> String {
    URL_SAFE_NO_PAD.encode(sub_mac(secret, sector, subject_key))
}

/// The synthetic email for `sub`: `u-<32 lowercase hex>@<domain>`, the hex being
/// the first 16 bytes of the HMAC output the `sub` encodes. Unique per subject,
/// so per person and per sector.
///
/// A `sub` that does not decode (never one this module made) falls back to the
/// first 16 bytes of its SHA-256, so the result is still well formed.
pub fn synthetic_email(sub: &str, domain: &str) -> String {
    let local = match URL_SAFE_NO_PAD.decode(sub) {
        Ok(bytes) if bytes.len() >= 16 => hex::encode(&bytes[..16]),
        _ => hex::encode(&Sha256::digest(sub.as_bytes())[..16]),
    };
    format!("u-{local}@{domain}")
}

#[cfg(test)]
mod tests;
