//! The sealed payload of a calendar connector's CalDAV password
//! (`vta/calendar/connectors/create/0.1` `caldav.sealedPassword`,
//! `vta/calendar/connectors/update/0.1` `caldavPassword`; VTI-CAL-106).
//!
//! A client seals the app-specific password to a single-use wrapping key from
//! `keys/import-wrapping-key`, naming the server and the account inside the
//! seal, so a bundle sealed for one account cannot be replayed into a
//! connector for another: the VTA refuses a bundle whose `endpoint` or
//! `username` differs from the request's.
//!
//! The private iCalendar address of an `icsBusy` connector (`create/0.2`
//! `ics.sealedAddress`, `update/0.2` `icsAddress`; VTI-CAL-124) is sealed the
//! same way: whoever holds it reads the calendar, so it is a credential.

use serde::{Deserialize, Serialize};

/// The payload of
/// [`SealedPayloadV1::CalendarCredential`](super::SealedPayloadV1::CalendarCredential).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CalendarCredentialPayload {
    /// The CalDAV server's HTTPS address, as the request names it.
    pub endpoint: String,
    /// The account's user name, as the request names it.
    pub username: String,
    /// The app-specific password.
    pub password: String,
}

impl Drop for CalendarCredentialPayload {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.password);
    }
}

/// Written by hand so the password never reaches a log.
impl std::fmt::Debug for CalendarCredentialPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CalendarCredentialPayload")
            .field("endpoint", &self.endpoint)
            .field("username", &"<redacted>")
            .field("password", &"<redacted>")
            .finish()
    }
}

/// Seal a CalDAV password in the client to `wrapping_did_key` (the `wrappingKey`
/// of a fresh `keys/import-wrapping-key` answer) — or, when that answer carried
/// one, to its `kemKey` under the post-quantum v2 (`0.2`) — naming the server
/// and the account it is for. Returns the armor `caldav.sealedPassword` /
/// `caldavPassword` carries (VTI-CAL-106).
///
/// # Errors
/// The wrapping key is not an Ed25519 `did:key`, or sealing fails.
pub async fn seal_calendar_credential(
    wrapping_did_key: &str,
    kem_key: Option<&str>,
    ml_kem_1024_key: Option<&str>,
    endpoint: &str,
    username: &str,
    password: &str,
) -> Result<String, super::SealedTransferError> {
    seal(
        wrapping_did_key,
        kem_key,
        ml_kem_1024_key,
        super::SealedPayloadV1::CalendarCredential(Box::new(CalendarCredentialPayload {
            endpoint: endpoint.to_string(),
            username: username.to_string(),
            password: password.to_string(),
        })),
    )
    .await
}

/// The payload of
/// [`SealedPayloadV1::CalendarIcsAddress`](super::SealedPayloadV1::CalendarIcsAddress).
#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CalendarIcsAddressPayload {
    /// The private iCalendar address (`https://` or `webcal://`).
    pub address: String,
}

impl Drop for CalendarIcsAddressPayload {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.address);
    }
}

/// Written by hand so the address never reaches a log (VTI-CAL-124).
impl std::fmt::Debug for CalendarIcsAddressPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CalendarIcsAddressPayload")
            .field("address", &"<redacted>")
            .finish()
    }
}

/// Seal a private iCalendar address in the client to `wrapping_did_key` (the
/// `wrappingKey` of a fresh `keys/import-wrapping-key` answer), or to its
/// `kemKey` under v2 when it carried one, or to its `mlKem1024Key` under v3
/// (preferred) when it carried that. Returns the
/// armor `ics.sealedAddress` / `icsAddress` carries (VTI-CAL-124).
///
/// # Errors
/// The wrapping key is not an Ed25519 `did:key`, or sealing fails.
pub async fn seal_calendar_ics_address(
    wrapping_did_key: &str,
    kem_key: Option<&str>,
    ml_kem_1024_key: Option<&str>,
    address: &str,
) -> Result<String, super::SealedTransferError> {
    seal(
        wrapping_did_key,
        kem_key,
        ml_kem_1024_key,
        super::SealedPayloadV1::CalendarIcsAddress(Box::new(CalendarIcsAddressPayload {
            address: address.to_string(),
        })),
    )
    .await
}

async fn seal(
    wrapping_did_key: &str,
    kem_key: Option<&str>,
    ml_kem_1024_key: Option<&str>,
    payload: super::SealedPayloadV1,
) -> Result<String, super::SealedTransferError> {
    use super::{
        AssertionProof, InMemoryNonceStore, ProducerAssertion, Recipient, armor,
        generate_ed25519_keypair, seal_payload_to,
    };
    let recipient = Recipient::for_published_key(wrapping_did_key, kem_key, ml_kem_1024_key)
        .map_err(|e| {
            super::SealedTransferError::Hpke(format!("wrapping key is not usable: {e}"))
        })?;
    // The request carrying the bundle is authenticated and the wrapping key is
    // single-use and seconds old, so `PinnedOnly` is the honest assertion.
    let (_seed, producer) = generate_ed25519_keypair();
    let mut bundle_id = [0u8; 16];
    getrandom::fill(&mut bundle_id)
        .map_err(|e| super::SealedTransferError::Hpke(format!("no randomness: {e}")))?;
    let bundle = seal_payload_to(
        &recipient,
        bundle_id,
        ProducerAssertion {
            producer_did: affinidi_crypto::did_key::ed25519_pub_to_did_key(&producer),
            proof: AssertionProof::PinnedOnly,
        },
        &payload,
        &InMemoryNonceStore::new(),
    )
    .await?;
    Ok(armor::encode(&bundle))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_password_never_reaches_debug() {
        let p = CalendarCredentialPayload {
            endpoint: "https://caldav.example/".into(),
            username: "ada@example.com".into(),
            password: "hunter2-app".into(),
        };
        let shown = format!("{p:?}");
        assert!(!shown.contains("hunter2"));
        assert!(!shown.contains("ada@example.com"));
    }

    #[test]
    fn the_ics_address_never_reaches_debug() {
        let p = CalendarIcsAddressPayload {
            address: "https://p01-caldav.icloud.com/published/2/SECRET".into(),
        };
        assert!(!format!("{p:?}").contains("SECRET"));
    }
}
