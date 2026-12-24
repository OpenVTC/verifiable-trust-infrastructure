//! Stateless challenges (VTI-SES-005, VTI-SES-007).
//!
//! A challenge the node holds no state for: beyond a subject's per-DID cap,
//! and for a subject with no effective entry. It is redeemable like any other
//! challenge, so reaching the cap neither refuses nor evicts, and nothing is
//! stored until a response that verifies redeems it.
//!
//! # Form
//!
//! It has the form of a stored challenge, so neither a prober nor the subject
//! can tell the two apart:
//!
//! - `session_id` is a version-4 UUID. Its first nine bytes (less the version
//!   and variant bits) are a random nonce; its last seven carry the issue
//!   time, masked by a keyed PRF over the nonce, so they read as random to
//!   anyone without the key.
//!
//! The issue time is authenticated by the MAC (which covers the whole
//! `session_id`), not by the mask. The attestation outcome is not carried: it
//! is produced over the challenge, so the challenge cannot also encode it. A
//! session redeemed from a stateless challenge is therefore recorded as not
//! attested — the conservative reading; the client already holds the report
//! from the challenge answer.
//! - `challenge` is 32 bytes, hex-encoded: an HMAC-SHA256 over the subject,
//!   the `session_id`, and the session key the request bound (if any).
//!
//! # Key and redemption record
//!
//! The MAC key is drawn from the OS RNG once per process and never leaves
//! memory. A restart therefore invalidates outstanding stateless challenges —
//! they live for one `challenge_ttl` — which is also why the redemption record
//! can live in memory: a challenge issued before the restart no longer
//! verifies. A record is kept from redemption until the challenge's expiry, so
//! each is redeemable at most once (VTI-SES-004), and expired records are
//! dropped whenever one is added, so the set never holds more than the
//! challenges redeemed within one TTL.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex, PoisonError};

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use uuid::Uuid;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

const MAC_DOMAIN: &[u8] = b"vti/auth/stateless-challenge/v1/mac";
const MASK_DOMAIN: &[u8] = b"vti/auth/stateless-challenge/v1/mask";

/// Bytes of the `session_id` that are the nonce (version and variant bits
/// included); the rest carry the masked metadata.
const NONCE_LEN: usize = 9;
const META_LEN: usize = 16 - NONCE_LEN;

static KEY: LazyLock<Zeroizing<[u8; 32]>> = LazyLock::new(|| {
    let mut k = Zeroizing::new([0u8; 32]);
    rand::fill(&mut *k);
    k
});

/// `session_id` → the time after which its record may be dropped.
static REDEEMED: LazyLock<Mutex<HashMap<String, u64>>> = LazyLock::new(Default::default);

fn mac() -> HmacSha256 {
    HmacSha256::new_from_slice(KEY.as_slice()).expect("HMAC accepts any key length")
}

fn mask(nonce: &[u8]) -> [u8; META_LEN] {
    let mut m = mac();
    m.update(MASK_DOMAIN);
    m.update(nonce);
    let out = m.finalize().into_bytes();
    let mut mask = [0u8; META_LEN];
    mask.copy_from_slice(&out[..META_LEN]);
    mask
}

fn tag(did: &str, id: &[u8; 16], session_pubkey: Option<&str>) -> String {
    let mut m = mac();
    m.update(MAC_DOMAIN);
    // Length-prefixed, so no two (did, key) pairs share an input.
    m.update(&(did.len() as u64).to_be_bytes());
    m.update(did.as_bytes());
    m.update(id);
    match session_pubkey {
        Some(k) => {
            m.update(&[1]);
            m.update(&(k.len() as u64).to_be_bytes());
            m.update(k.as_bytes());
        }
        None => m.update(&[0]),
    }
    hex::encode(m.finalize().into_bytes())
}

/// A stateless challenge: what `/auth/challenge` answers with.
pub(crate) struct Issued {
    pub session_id: String,
    pub challenge: String,
}

/// Issue a stateless challenge for `did`, issued at `created_at`.
pub(crate) fn issue(did: &str, created_at: u64, session_pubkey: Option<&str>) -> Issued {
    let mut id = [0u8; 16];
    rand::fill(&mut id[..NONCE_LEN]);
    // Version 4, RFC 4122 variant — both inside the nonce, so the mask covers
    // the final bytes and decoding sees what was encoded.
    id[6] = (id[6] & 0x0f) | 0x40;
    id[8] = (id[8] & 0x3f) | 0x80;
    let meta = created_at.to_be_bytes();
    let mask = mask(&id[..NONCE_LEN]);
    for i in 0..META_LEN {
        id[NONCE_LEN + i] = meta[8 - META_LEN + i] ^ mask[i];
    }
    Issued {
        session_id: Uuid::from_bytes(id).to_string(),
        challenge: tag(did, &id, session_pubkey),
    }
}

/// A stateless challenge that verified: when it was issued.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Verified {
    pub created_at: u64,
}

/// Verify a stateless challenge presented by `signer_did`. `None` for anything
/// this node did not issue to that subject (with that session key) in this
/// process. Expiry and single use are the caller's to enforce.
pub(crate) fn verify(
    session_id: &str,
    challenge: &str,
    signer_did: &str,
    session_pubkey: Option<&str>,
) -> Option<Verified> {
    let id = *Uuid::parse_str(session_id).ok()?.as_bytes();
    if id[6] >> 4 != 4 || id[8] >> 6 != 0b10 {
        return None;
    }
    if !super::constant_time_challenge_eq(&tag(signer_did, &id, session_pubkey), challenge) {
        return None;
    }
    let mask = mask(&id[..NONCE_LEN]);
    let mut meta = [0u8; 8];
    for i in 0..META_LEN {
        meta[8 - META_LEN + i] = id[NONCE_LEN + i] ^ mask[i];
    }
    Some(Verified {
        created_at: u64::from_be_bytes(meta),
    })
}

/// Record that `session_id` has been redeemed; `false` if it already was.
/// The record is kept until `forget_after`.
pub(crate) fn claim_redemption(session_id: &str, now: u64, forget_after: u64) -> bool {
    let mut redeemed = REDEEMED.lock().unwrap_or_else(PoisonError::into_inner);
    redeemed.retain(|_, until| *until >= now);
    if redeemed.contains_key(session_id) {
        return false;
    }
    redeemed.insert(session_id.to_owned(), forget_after);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn issued_challenge_has_the_stored_form_and_verifies_for_its_subject_only() {
        let issued = issue("did:key:zAlice", 1_700_000_000, None);
        let uuid = Uuid::parse_str(&issued.session_id).unwrap();
        assert_eq!(uuid.get_version_num(), 4);
        assert_eq!(uuid.get_variant(), uuid::Variant::RFC4122);
        assert_eq!(issued.challenge.len(), 64);
        assert!(issued.challenge.bytes().all(|b| b.is_ascii_hexdigit()));

        assert_eq!(
            verify(
                &issued.session_id,
                &issued.challenge,
                "did:key:zAlice",
                None
            ),
            Some(Verified {
                created_at: 1_700_000_000
            })
        );
        assert!(
            verify(
                &issued.session_id,
                &issued.challenge,
                "did:key:zMallory",
                None
            )
            .is_none()
        );
        assert!(
            verify(
                &issued.session_id,
                &issued.challenge,
                "did:key:zAlice",
                Some("z6MkOther")
            )
            .is_none(),
            "a challenge bound to no session key does not verify with one"
        );
        let other = issue("did:key:zAlice", 1_700_000_000, None);
        assert!(verify(&other.session_id, &issued.challenge, "did:key:zAlice", None).is_none());
    }

    #[test]
    fn a_redemption_is_claimed_once_until_it_is_forgotten() {
        let id = Uuid::new_v4().to_string();
        assert!(claim_redemption(&id, 100, 200));
        assert!(!claim_redemption(&id, 150, 250));
        assert!(
            claim_redemption(&id, 201, 300),
            "forgotten after its expiry"
        );
    }
}
