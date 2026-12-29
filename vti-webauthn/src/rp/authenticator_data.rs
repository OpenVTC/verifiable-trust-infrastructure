//! Authenticator data (WebAuthn L3 §6.1), parsed in full.
//!
//! ```text
//! rpIdHash (32) | flags (1) | signCount (4, BE)
//!   [ attestedCredentialData: aaguid (16) | L (2, BE) | credentialId (L) | COSE_Key ]   if AT
//!   [ extensions: CBOR map ]                                                          if ED
//! ```
//!
//! Strict: the AT and ED flags must agree with what follows, and nothing may
//! follow the last part.

use ciborium::Value;

use super::cbor::{self, map_entries, read_item};
use super::cose::{CoseAlgorithm, CoseKey};
use super::error::WebauthnError;

/// User Present.
pub const FLAG_UP: u8 = 0x01;
/// User Verified.
pub const FLAG_UV: u8 = 0x04;
/// Backup Eligible.
pub const FLAG_BE: u8 = 0x08;
/// Backup State.
pub const FLAG_BS: u8 = 0x10;
/// Attested credential data included.
pub const FLAG_AT: u8 = 0x40;
/// Extension data included.
pub const FLAG_ED: u8 = 0x80;

/// The longest credential id accepted (WebAuthn L3 §7.1: "Verify that
/// the credentialId is ≤ 1023 bytes").
pub const MAX_CREDENTIAL_ID_LEN: usize = 1023;

/// The largest authenticator data accepted. Real authenticator data is a
/// few hundred bytes (an RSA-4096 key is the large case); this only bounds
/// work on hostile input.
pub const MAX_AUTHENTICATOR_DATA_LEN: usize = 16 * 1024;

/// The attested credential: id, key and its raw COSE encoding.
#[derive(Debug, Clone)]
pub(crate) struct AttestedCredential {
    pub aaguid: [u8; 16],
    pub credential_id: Vec<u8>,
    pub key: CoseKey,
    pub algorithm: CoseAlgorithm,
}

/// Parsed authenticator data.
#[derive(Debug, Clone)]
pub(crate) struct AuthenticatorData {
    pub rp_id_hash: [u8; 32],
    pub flags: u8,
    pub sign_count: u32,
    pub attested: Option<AttestedCredential>,
    pub extensions: Option<Value>,
}

impl AuthenticatorData {
    pub fn user_present(&self) -> bool {
        self.flags & FLAG_UP != 0
    }
    pub fn user_verified(&self) -> bool {
        self.flags & FLAG_UV != 0
    }
    pub fn backup_eligible(&self) -> bool {
        self.flags & FLAG_BE != 0
    }
    pub fn backup_state(&self) -> bool {
        self.flags & FLAG_BS != 0
    }

    /// Parse `bytes`. The credential key, if present, must be one this crate
    /// supports; unknown algorithms are [`WebauthnError::UnsupportedAlgorithm`].
    pub fn parse(bytes: &[u8]) -> Result<Self, WebauthnError> {
        if bytes.len() > MAX_AUTHENTICATOR_DATA_LEN {
            return Err(WebauthnError::Malformed("authenticatorData too large"));
        }
        if bytes.len() < 37 {
            return Err(WebauthnError::Malformed(
                "authenticatorData shorter than 37 bytes",
            ));
        }
        let mut rp_id_hash = [0u8; 32];
        rp_id_hash.copy_from_slice(&bytes[..32]);
        let flags = bytes[32];
        let sign_count = u32::from_be_bytes([bytes[33], bytes[34], bytes[35], bytes[36]]);
        let mut rest = &bytes[37..];

        let attested = if flags & FLAG_AT != 0 {
            if rest.len() < 18 {
                return Err(WebauthnError::Malformed(
                    "attested credential data truncated",
                ));
            }
            let mut aaguid = [0u8; 16];
            aaguid.copy_from_slice(&rest[..16]);
            let len = usize::from(u16::from_be_bytes([rest[16], rest[17]]));
            if len == 0 {
                return Err(WebauthnError::InvalidCredentialId("empty"));
            }
            if len > MAX_CREDENTIAL_ID_LEN {
                return Err(WebauthnError::InvalidCredentialId("longer than 1023 bytes"));
            }
            let id_end = 18 + len;
            let credential_id = rest
                .get(18..id_end)
                .ok_or(WebauthnError::Malformed("credential id truncated"))?
                .to_vec();
            let (cose, used) = read_item(&rest[id_end..]).map_err(cbor_err)?;
            let (key, algorithm) = CoseKey::from_cbor(&cose)?;
            rest = &rest[id_end + used..];
            Some(AttestedCredential {
                aaguid,
                credential_id,
                key,
                algorithm,
            })
        } else {
            None
        };

        let extensions = if flags & FLAG_ED != 0 {
            let (ext, used) = read_item(rest).map_err(cbor_err)?;
            if map_entries(&ext).is_none() {
                return Err(WebauthnError::Malformed("extensions are not a map"));
            }
            rest = &rest[used..];
            Some(ext)
        } else {
            None
        };

        if !rest.is_empty() {
            return Err(WebauthnError::Malformed(
                "trailing bytes after authenticatorData",
            ));
        }

        Ok(Self {
            rp_id_hash,
            flags,
            sign_count,
            attested,
            extensions,
        })
    }
}

fn cbor_err(e: cbor::CborError) -> WebauthnError {
    match e {
        cbor::CborError::TooDeep => WebauthnError::Malformed("CBOR nested too deeply"),
        cbor::CborError::Unsupported => WebauthnError::Malformed("unsupported CBOR encoding"),
        _ => WebauthnError::Malformed("authenticatorData CBOR truncated or invalid"),
    }
}
