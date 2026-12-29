//! The guess limit behind a `vtaPin` UV key.
//!
//! A `vtaPin` device proves its PIN with an Ed25519 signature over the message,
//! by a seed derived from `K` (the PBKDF2 output) with HKDF; the key's
//! `verifier` is that seed's public key ([`pin_signing_key`]). The VTA holds
//! no secret: a copy of the stored verifier cannot make a proof, where v1's
//! stored `K` could make one for any grant without the PIN.
//!
//! The PBKDF2 cost alone does not protect a six-digit PIN from a copied browser
//! profile, or a copied verifier — a million guesses is an afternoon offline —
//! so the online defence is that every guess has to come **here**, and here it
//! is counted:
//!
//! - five consecutive wrong proofs lock the PIN for 15 minutes;
//! - each wrong proof after a lock has expired locks it again for twice as
//!   long as the last (15 min, 30 min, 1 h, … capped at 24 h);
//! - while locked, a proof is refused without being checked;
//! - a correct proof resets the count and the doubling.
//!
//! The count is persisted in the ACL keyspace beside the device's row, under
//! `uv-pin:<did>` (outside the `acl:` prefix, so nothing that enumerates ACL
//! entries sees it), and every update is a conditional write against the row as
//! read: two guesses racing each other both count.
//!
//! The count is the **signer's**, not the enrolment's
//! (`task-consent/decision/0.3` consumer item 7, `vault/sign-trust-task/0.4`
//! item 7a): enrolling a new PIN for the same device does not reset it or end
//! a lock. Records written before that rule carried the enrolment instant and
//! were read as fresh for a new PIN; that field is now ignored, so an existing
//! count carries over. A record that does not read is refused, never read as
//! fresh — a migration that fails closed.
//!
//! Every PIN enrolment's salt is unique ([`claim_salt`]): at least 128 bits
//! (the enrolment's own validation) and never one another enrolment used, so
//! one offline dictionary never serves two verifiers. Enrolments made before
//! the registry are claimed once at boot ([`claim_enrolled_salts`]); at use,
//! a salt the device has not claimed is refused.
//!
//! Nothing here logs, audits or returns the verifier or a proof.

use ed25519_dalek::{Signature, SigningKey, VerifyingKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use vta_sdk::protocols::device_management::{
    UV_PIN_CHANGE_PREFIX, UV_PIN_SEED_INFO, UvKeyMaterial,
};
use vti_common::acl::UvKey;
use vti_common::error::AppError;
use vti_common::store::{Batch, KeyspaceHandle};

/// Consecutive wrong proofs before the first lock.
pub const MAX_ATTEMPTS: u32 = 5;
/// Length of the first lock.
pub const FIRST_LOCK_SECS: i64 = 15 * 60;
/// Longest lock.
pub const MAX_LOCK_SECS: i64 = 24 * 60 * 60;

/// How many times a conditional update re-reads after losing a race.
const WRITE_ATTEMPTS: usize = 32;

fn guard_key(device_did: &str) -> String {
    format!("uv-pin:{device_did}")
}

/// Key prefix, in the ACL keyspace, of the record that a PIN salt has been
/// used: `uv-pin-salt:<hex SHA-256 of the decoded salt>`. Outside the `acl:`
/// prefix, like the guard.
const SALT_PREFIX: &str = "uv-pin-salt:";

fn salt_key(salt: &[u8]) -> String {
    format!("{SALT_PREFIX}{}", hex::encode(Sha256::digest(salt)))
}

/// The prefix of the message a `task-consent/decision/0.3` `pin` proof signs
/// (decision/0.3 producer item 4).
pub const DECISION_PIN_PREFIX: &str = "task-consent/decision/0.3/pin|";

/// The **PIN message** of a `task-consent/decision/0.3` carrying `pin`
/// evidence: `task-consent/decision/0.3/pin|<recipient>|<challenge>|<payloadDigest>`,
/// from the decision's members as received (decision/0.3 producer item 4).
#[must_use]
pub fn decision_pin_message(recipient: &str, challenge: &str, payload_digest: &str) -> String {
    format!("{DECISION_PIN_PREFIX}{recipient}|{challenge}|{payload_digest}")
}

/// The persisted guess-limit state of one device's PIN.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PinGuard {
    /// `enrolledAt` of the PIN this record was last written for. Kept for the
    /// records written before the count became the signer's; it no longer
    /// decides anything: a new enrolment keeps the count (decision/0.3
    /// consumer item 7).
    #[serde(default)]
    pub enrolled_at: String,
    /// Consecutive wrong proofs since the last correct one.
    pub failed_attempts: u32,
    /// Locks imposed since the last correct proof; sets the next lock's length.
    pub locks: u32,
    /// Unix seconds until which proofs are refused unchecked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locked_until: Option<i64>,
}

impl PinGuard {
    fn fresh(enrolled_at: &str) -> Self {
        Self {
            enrolled_at: enrolled_at.to_string(),
            ..Self::default()
        }
    }

    /// Whether nothing is counted: no wrong proof, no lock served.
    fn is_clean(&self) -> bool {
        self.failed_attempts == 0 && self.locks == 0 && self.locked_until.is_none()
    }

    /// The lock in force at `now`, if any.
    #[must_use]
    pub fn locked_at(&self, now: i64) -> Option<i64> {
        self.locked_until.filter(|t| *t > now)
    }

    /// Wrong proofs left before the next lock, at `now`.
    #[must_use]
    pub fn attempts_remaining(&self) -> u32 {
        if self.locks > 0 {
            // A lock has been served: the next wrong proof locks again.
            0
        } else {
            MAX_ATTEMPTS.saturating_sub(self.failed_attempts)
        }
    }

    /// The state after one more wrong proof at `now`.
    fn after_wrong(&self, now: i64) -> Self {
        let mut next = self.clone();
        next.failed_attempts = next.failed_attempts.saturating_add(1);
        let lock_now = next.locks > 0 || next.failed_attempts >= MAX_ATTEMPTS;
        if lock_now {
            next.locks = next.locks.saturating_add(1);
            next.locked_until = Some(now + lock_secs(next.locks));
        }
        next
    }
}

/// Length of the `n`th lock (1-based): 15 min doubling, capped at 24 h.
#[must_use]
pub fn lock_secs(n: u32) -> i64 {
    let shift = n.saturating_sub(1).min(16);
    FIRST_LOCK_SECS
        .saturating_mul(1i64 << shift)
        .min(MAX_LOCK_SECS)
}

/// What the device sees of its PIN's guard: for the uv-key summary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PinStatus {
    pub failed_attempts: u32,
    pub locked_until: Option<i64>,
}

/// Why a PIN proof was refused.
#[derive(Debug)]
#[non_exhaustive]
pub enum PinRefusal {
    /// Locked until this unix second; the proof was not checked.
    Locked {
        locked_until: i64,
    },
    /// The proof is wrong. `locked_until` is set when this proof imposed a
    /// lock.
    Wrong {
        attempts_remaining: u32,
        failed_attempts: u32,
        locked_until: Option<i64>,
    },
    /// The proof is not a 64-byte base64url Ed25519 signature. Not counted: it
    /// says nothing about the PIN.
    Malformed,
    /// The key is not a `vtaPin` key, or its stored verifier is unreadable.
    NotAPin,
    /// The enrolment's salt is not registered to this device: another
    /// enrolment holds it, so the verifiers share an offline dictionary, or it
    /// was never claimed (decision/0.3 consumer item 7). Refused unchecked and
    /// not counted; the device enrols a new PIN.
    SaltReused,
    App(AppError),
}

impl From<AppError> for PinRefusal {
    fn from(e: AppError) -> Self {
        PinRefusal::App(e)
    }
}

/// The Ed25519 key a PIN proves with: the seed is HKDF-SHA256 over `K` (the
/// PBKDF2 output), salt empty, `info` [`UV_PIN_SEED_INFO`]. The browser derives
/// it; the VTA needs only its public half, the enrolled verifier. Public so a
/// Rust client, and the tests, prove a PIN exactly as the browser does.
#[must_use]
pub fn pin_signing_key(k: &[u8; 32]) -> SigningKey {
    let mut seed = [0u8; 32];
    Hkdf::<Sha256>::new(None, k)
        .expand(UV_PIN_SEED_INFO.as_bytes(), &mut seed)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    key
}

/// The message a PIN change proof covers: [`UV_PIN_CHANGE_PREFIX`] and the
/// lowercase hex SHA-256 of the RFC 8785 form of the new enrolment as sent.
pub fn change_message(new_enrolment: &Value) -> Result<String, AppError> {
    let canonical = serde_json_canonicalizer::to_string(new_enrolment)
        .map_err(|e| AppError::Internal(format!("uv-key JCS canonicalization failed: {e}")))?;
    Ok(format!(
        "{UV_PIN_CHANGE_PREFIX}{}",
        hex::encode(Sha256::digest(canonical.as_bytes()))
    ))
}

async fn read(
    acl_ks: &KeyspaceHandle,
    device_did: &str,
    enrolled_at: &str,
) -> Result<(Option<Vec<u8>>, PinGuard), AppError> {
    let raw = acl_ks.get_raw(guard_key(device_did)).await?;
    let guard = match raw.as_deref().map(serde_json::from_slice::<PinGuard>) {
        // The signer's count, whichever enrolment it was written for.
        Some(Ok(g)) => g,
        None => PinGuard::fresh(enrolled_at),
        // Fails closed: an unreadable record might be hiding a lock.
        Some(Err(_)) => {
            return Err(AppError::Internal(format!(
                "the PIN guess-limit record for {device_did} is unreadable; the PIN is refused \
                 until an administrator repairs it"
            )));
        }
    };
    Ok((raw, guard))
}

/// Who a salt was first used by.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SaltClaim {
    device: String,
    /// Set by the boot migration when it found a second enrolment using this
    /// salt: neither enrolment's PIN is accepted any more (each enrolment's
    /// salt must be its own), and the collision has been alerted once.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    collided: bool,
}

/// Record that `device_did` uses the PIN salt `salt_b64` (base64url), or say
/// it may not.
///
/// - At enrolment (`enrolling`): the salt must never have been used, by any
///   enrolment of any device, this device's earlier PINs included — each
///   enrolment has a salt of its own (decision/0.3 consumer item 7). The claim
///   is written here.
/// - At use: only the device that claimed the salt may use it. Nothing is
///   written: a salt nobody claimed is refused ([`PinRefusal::SaltReused`]),
///   as is one another device claimed. Enrolments made before the registry
///   are claimed once, at boot, before anything is served
///   ([`claim_enrolled_salts`]); a claim made lazily on first use would let
///   another device, which reads the salt from `device/list`, enrol it first
///   and so lock the PIN's owner out.
pub async fn claim_salt(
    acl_ks: &KeyspaceHandle,
    device_did: &str,
    salt_b64: &str,
    enrolling: bool,
) -> Result<bool, AppError> {
    let key = salt_key(&decode_salt(salt_b64)?);
    if enrolling {
        let claim = SaltClaim {
            device: device_did.to_string(),
            collided: false,
        };
        return acl_ks.insert_if_absent(key, &claim).await;
    }
    let held: Option<SaltClaim> = acl_ks.get(key).await?;
    Ok(held.is_some_and(|h| h.device == device_did && !h.collided))
}

fn decode_salt(salt_b64: &str) -> Result<Vec<u8>, AppError> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(salt_b64.trim_end_matches('='))
        .map_err(|_| AppError::Validation("a PIN UV key's salt must be base64url".into()))
}

/// What [`claim_enrolled_salts`] did.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct SaltMigration {
    /// PIN enrolments whose salt was claimed now.
    pub claimed: usize,
    /// Salts found shared by two enrolments on this pass, for the first time:
    /// both enrolments' PINs are refused at use (fails closed) until each
    /// device enrols a new one. A collision found on an earlier boot is not
    /// counted, or alerted, again.
    pub collisions: usize,
}

/// Claim the salt of every PIN enrolment made before the salt registry, once,
/// at boot and before anything is served (decision/0.3 consumer item 7).
///
/// Idempotent: a salt already claimed by its own device is left alone. A salt
/// two enrolments share belongs to neither: its claim is marked collided, so
/// both PINs are refused at use, whatever order the ACL is read in, and the
/// collision is alerted once, when it is first found. A store error aborts
/// the pass; an enrolment left unclaimed is refused at use until a later boot
/// claims it.
pub async fn claim_enrolled_salts(acl_ks: &KeyspaceHandle) -> Result<SaltMigration, AppError> {
    let mut out = SaltMigration::default();
    for entry in vti_common::acl::list_acl_entries(acl_ks).await? {
        let Some(UvKeyMaterial::VtaPin { salt, .. }) = entry
            .device
            .as_ref()
            .and_then(|d| d.uv_key.as_ref())
            .map(|k| &k.enrolment.key)
        else {
            continue;
        };
        // Enrolment validation admits no undecodable salt; left unclaimed,
        // it is refused at use.
        let Ok(salt) = decode_salt(salt) else {
            continue;
        };
        let key = salt_key(&salt);
        let claim = SaltClaim {
            device: entry.did.clone(),
            collided: false,
        };
        if acl_ks.insert_if_absent(key.clone(), &claim).await? {
            out.claimed += 1;
            continue;
        }
        let Some(mut held) = acl_ks.get::<SaltClaim>(key.clone()).await? else {
            continue;
        };
        if held.device == entry.did || held.collided {
            continue;
        }
        held.collided = true;
        acl_ks.insert(key, &held).await?;
        out.collisions += 1;
        tracing::warn!(
            security_alert = true,
            device = %entry.did,
            other_device = %held.device,
            "uv-pin: two PIN enrolments share a salt; both PINs are refused until each \
             device enrols a new one"
        );
    }
    Ok(out)
}

/// Write `next` only while the row is still `expected`. `false` on a lost race.
async fn write_if_unchanged(
    acl_ks: &KeyspaceHandle,
    device_did: &str,
    expected: Option<Vec<u8>>,
    next: &PinGuard,
) -> Result<bool, AppError> {
    let key = guard_key(device_did);
    let mut batch = Batch::new();
    match expected {
        Some(raw) => batch.require_unchanged(key.clone(), raw),
        None => batch.require_absent(key.clone()),
    };
    batch.insert(key, next)?;
    Ok(acl_ks.apply_batch(batch).await?.is_applied())
}

/// The guard's state for the summary. Never fails the caller: an unreadable
/// record reads as a clean one here, for display only — [`check`] refuses it.
pub async fn status(acl_ks: &KeyspaceHandle, device_did: &str, key: &UvKey, now: i64) -> PinStatus {
    match read(acl_ks, device_did, &key.enrolled_at).await {
        Ok((_, g)) => PinStatus {
            failed_attempts: g.failed_attempts,
            locked_until: g.locked_at(now),
        },
        Err(_) => PinStatus::default(),
    }
}

/// Check `proof_b64` — an Ed25519 signature over `message` — against the
/// device's `vtaPin` verifier, counting it against the guess limit. Locked:
/// refused unchecked. Correct: the count resets.
pub async fn check(
    acl_ks: &KeyspaceHandle,
    device_did: &str,
    key: &UvKey,
    message: &str,
    proof_b64: &str,
    now: i64,
) -> Result<(), PinRefusal> {
    let UvKeyMaterial::VtaPin { verifier, salt, .. } = &key.enrolment.key else {
        return Err(PinRefusal::NotAPin);
    };
    let verifying = verifier
        .key_bytes()
        .and_then(|b| VerifyingKey::from_bytes(&b).ok())
        .ok_or(PinRefusal::NotAPin)?;
    // A salt not claimed by this device (another enrolment holds it, or it
    // was never claimed) is refused before any guess is counted.
    if !claim_salt(acl_ks, device_did, salt, false).await? {
        return Err(PinRefusal::SaltReused);
    }

    for _ in 0..WRITE_ATTEMPTS {
        let (raw, guard) = read(acl_ks, device_did, &key.enrolled_at).await?;
        if let Some(locked_until) = guard.locked_at(now) {
            return Err(PinRefusal::Locked { locked_until });
        }
        // Checked inside the loop, after the lock: a locked PIN is refused
        // whatever was sent.
        use base64::Engine as _;
        let proof = base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(proof_b64.trim_end_matches('='))
            .ok()
            .and_then(|p| <[u8; 64]>::try_from(p.as_slice()).ok())
            .map(|p| Signature::from_bytes(&p))
            .ok_or(PinRefusal::Malformed)?;
        // Strict: no malleable or small-order signatures.
        if verifying.verify_strict(message.as_bytes(), &proof).is_ok() {
            let clean = PinGuard::fresh(&key.enrolled_at);
            if guard.is_clean() {
                // Nothing to reset.
                return Ok(());
            }
            if write_if_unchanged(acl_ks, device_did, raw, &clean).await? {
                return Ok(());
            }
            // Lost a race with another proof: re-read, so a lock it imposed
            // in the meantime holds.
            continue;
        }
        let next = guard.after_wrong(now);
        if write_if_unchanged(acl_ks, device_did, raw, &next).await? {
            return Err(PinRefusal::Wrong {
                attempts_remaining: next.attempts_remaining(),
                failed_attempts: next.failed_attempts,
                locked_until: next.locked_at(now),
            });
        }
    }
    Err(PinRefusal::App(AppError::Conflict(format!(
        "the PIN guard for {device_did} kept changing; retry"
    ))))
}

/// Audit a refused proof: `device.uv-pin.failed` for a wrong one,
/// `device.uv-pin.locked` when it imposed a lock or met one. Counts and
/// instants only — never the proof or the verifier.
pub async fn audit_refusal(
    audit: &vta_audit::SharedAuditSink,
    device_did: &str,
    purpose: &str,
    refusal: &PinRefusal,
) {
    let (action, outcome, detail) = match refusal {
        PinRefusal::Wrong {
            attempts_remaining,
            failed_attempts,
            locked_until,
        } => {
            let detail = serde_json::json!({
                "purpose": purpose,
                "failedAttempts": failed_attempts,
                "attemptsRemaining": attempts_remaining,
                "lockedUntil": locked_until,
            })
            .to_string();
            vta_audit::record_with_detail_best_effort(
                audit,
                "device.uv-pin.failed",
                device_did,
                Some(device_did),
                "denied",
                None,
                None,
                Some(&detail),
            )
            .await;
            match locked_until {
                Some(_) => ("device.uv-pin.locked", "locked", detail),
                None => return,
            }
        }
        PinRefusal::Locked { locked_until } => (
            "device.uv-pin.locked",
            "denied",
            serde_json::json!({ "purpose": purpose, "lockedUntil": locked_until }).to_string(),
        ),
        _ => return,
    };
    vta_audit::record_with_detail_best_effort(
        audit,
        action,
        device_did,
        Some(device_did),
        outcome,
        None,
        None,
        Some(&detail),
    )
    .await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;

    /// The vector the browser plugin pins too (`packages/core/tests/vault.uv-pin.mjs`):
    /// both sides must derive the same verifier and signature from one `K`.
    #[test]
    fn pin_key_matches_the_browser() {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let key = pin_signing_key(&[3u8; 32]);
        assert_eq!(
            b64.encode(key.verifying_key().to_bytes()),
            "Bo7ay7uYjg122JZpcucIbdsUX9JljoLcFihVoMpyCpc"
        );
        let sig = key.sign(b"org.openvtc.uv-pin/v2|zQmTestDigest");
        assert_eq!(
            b64.encode(sig.to_bytes()),
            "_IgJ8YBskrJwpO3pwntn1Y1fQ6TNVWZzn8GztTmCm1t7IQ9jbwqgOJga4Pzj3TM7Nn3-1SFAeVEiwVM22RPaAg"
        );
    }

    #[test]
    fn locks_double_from_fifteen_minutes_to_a_day() {
        assert_eq!(lock_secs(1), 15 * 60);
        assert_eq!(lock_secs(2), 30 * 60);
        assert_eq!(lock_secs(3), 60 * 60);
        assert_eq!(lock_secs(7), 16 * 60 * 60);
        assert_eq!(lock_secs(8), 24 * 60 * 60);
        assert_eq!(lock_secs(40), 24 * 60 * 60);
    }

    #[test]
    fn five_wrong_lock_and_each_wrong_after_a_lock_locks_again_for_longer() {
        let mut g = PinGuard::fresh("t");
        for n in 1..=4 {
            g = g.after_wrong(1_000);
            assert_eq!(g.locked_until, None);
            assert_eq!(g.attempts_remaining(), MAX_ATTEMPTS - n);
        }
        g = g.after_wrong(1_000);
        assert_eq!(g.locked_until, Some(1_000 + 15 * 60));
        assert_eq!(g.attempts_remaining(), 0);
        // After the lock expires one wrong proof re-locks, doubled.
        let later = 1_000 + 15 * 60 + 1;
        assert_eq!(g.locked_at(later), None);
        g = g.after_wrong(later);
        assert_eq!(g.locked_until, Some(later + 30 * 60));
    }

    fn pin_key(k: &[u8; 32], salt: u8, enrolled_at: &str) -> UvKey {
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        UvKey {
            enrolment: vta_sdk::protocols::device_management::UvKeyEnrolment {
                key: UvKeyMaterial::VtaPin {
                    salt: b64.encode([salt; 16]),
                    iterations: 600_000,
                    verifier: vta_sdk::protocols::device_management::PinVerifier(
                        b64.encode(pin_signing_key(k).verifying_key().to_bytes()),
                    ),
                },
                hardware_backed: false,
                biometric_gated: false,
                attestation: None,
            },
            enrolled_at: enrolled_at.into(),
        }
    }

    fn proof(k: &[u8; 32], message: &str) -> String {
        use base64::Engine as _;
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .encode(pin_signing_key(k).sign(message.as_bytes()).to_bytes())
    }

    const DEVICE: &str = "did:key:z6MkDevice";
    const RIGHT: [u8; 32] = [1; 32];

    /// Claim `key`'s salt for `device`, as `device/register` does.
    async fn enrol(acl_ks: &KeyspaceHandle, device: &str, key: &UvKey) {
        let UvKeyMaterial::VtaPin { salt, .. } = &key.enrolment.key else {
            panic!("not a PIN");
        };
        assert!(claim_salt(acl_ks, device, salt, true).await.unwrap());
    }
    const WRONG: [u8; 32] = [2; 32];

    /// decision/0.3 consumer item 7, sign-trust-task/0.4 item 7a: enrolling a
    /// new PIN for the same signer neither resets the count nor ends a lock.
    #[tokio::test]
    async fn the_guess_count_survives_a_new_enrolment() {
        let ts = crate::test_support::open_test_store().await;
        let first = pin_key(&RIGHT, 0x11, "2026-01-01T00:00:00Z");
        enrol(&ts.acl_ks, DEVICE, &first).await;
        for _ in 0..4 {
            let r = check(&ts.acl_ks, DEVICE, &first, "m", &proof(&WRONG, "m"), 1_000).await;
            assert!(matches!(r, Err(PinRefusal::Wrong { .. })), "{r:?}");
        }
        // A new PIN, a new salt, a later enrolment: the fifth wrong proof
        // still locks.
        let second = pin_key(&RIGHT, 0x12, "2026-02-01T00:00:00Z");
        enrol(&ts.acl_ks, DEVICE, &second).await;
        let r = check(&ts.acl_ks, DEVICE, &second, "m", &proof(&WRONG, "m"), 1_000).await;
        let Err(PinRefusal::Wrong {
            locked_until,
            attempts_remaining,
            ..
        }) = r
        else {
            panic!("{r:?}");
        };
        assert_eq!(attempts_remaining, 0);
        assert_eq!(locked_until, Some(1_000 + FIRST_LOCK_SECS));
        // And a third enrolment does not end the lock: even the right PIN is
        // refused unchecked.
        let third = pin_key(&RIGHT, 0x13, "2026-03-01T00:00:00Z");
        enrol(&ts.acl_ks, DEVICE, &third).await;
        let r = check(&ts.acl_ks, DEVICE, &third, "m", &proof(&RIGHT, "m"), 1_001).await;
        assert!(matches!(r, Err(PinRefusal::Locked { .. })), "{r:?}");
    }

    /// The migration fails closed: a guard record that does not read is a
    /// refusal, never a clean count.
    #[tokio::test]
    async fn an_unreadable_guard_refuses_the_pin() {
        let ts = crate::test_support::open_test_store().await;
        ts.acl_ks
            .insert_raw(guard_key(DEVICE), b"not json".to_vec())
            .await
            .unwrap();
        let key = pin_key(&RIGHT, 0x21, "2026-01-01T00:00:00Z");
        enrol(&ts.acl_ks, DEVICE, &key).await;
        let r = check(&ts.acl_ks, DEVICE, &key, "m", &proof(&RIGHT, "m"), 1_000).await;
        assert!(matches!(r, Err(PinRefusal::App(_))), "{r:?}");
    }

    /// A guard written before the count became the signer's (for another
    /// enrolment instant) keeps its count.
    #[tokio::test]
    async fn a_guard_for_an_earlier_enrolment_keeps_its_count() {
        let ts = crate::test_support::open_test_store().await;
        let old = PinGuard {
            enrolled_at: "2025-01-01T00:00:00Z".into(),
            failed_attempts: 4,
            locks: 0,
            locked_until: None,
        };
        ts.acl_ks.insert(guard_key(DEVICE), &old).await.unwrap();
        let key = pin_key(&RIGHT, 0x31, "2026-01-01T00:00:00Z");
        enrol(&ts.acl_ks, DEVICE, &key).await;
        let r = check(&ts.acl_ks, DEVICE, &key, "m", &proof(&WRONG, "m"), 1_000).await;
        assert!(
            matches!(
                r,
                Err(PinRefusal::Wrong {
                    locked_until: Some(_),
                    ..
                })
            ),
            "{r:?}"
        );
    }

    /// Each enrolment's salt is its own: a salt used once is refused at the
    /// next enrolment, this device's included, and a verifier whose salt
    /// another device holds is refused at use, unchecked and uncounted.
    #[tokio::test]
    async fn a_salt_is_used_by_one_enrolment_only() {
        use base64::Engine as _;
        let ts = crate::test_support::open_test_store().await;
        let salt = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode([0x41u8; 16]);
        assert!(claim_salt(&ts.acl_ks, DEVICE, &salt, true).await.unwrap());
        assert!(!claim_salt(&ts.acl_ks, DEVICE, &salt, true).await.unwrap());
        assert!(
            !claim_salt(&ts.acl_ks, "did:key:z6MkOther", &salt, true)
                .await
                .unwrap()
        );
        // At use, the holder keeps using it; another device does not.
        assert!(claim_salt(&ts.acl_ks, DEVICE, &salt, false).await.unwrap());
        let other = pin_key(&RIGHT, 0x41, "2026-01-01T00:00:00Z");
        let r = check(
            &ts.acl_ks,
            "did:key:z6MkOther",
            &other,
            "m",
            &proof(&RIGHT, "m"),
            1,
        )
        .await;
        assert!(matches!(r, Err(PinRefusal::SaltReused)), "{r:?}");
        // A salt nobody claimed is refused at use, never claimed there: that
        // claim is the boot migration's.
        let legacy = pin_key(&RIGHT, 0x42, "2025-01-01T00:00:00Z");
        let r = check(&ts.acl_ks, DEVICE, &legacy, "m", &proof(&RIGHT, "m"), 1).await;
        assert!(matches!(r, Err(PinRefusal::SaltReused)), "{r:?}");
        assert!(
            !claim_salt(&ts.acl_ks, DEVICE, &salt_of(&legacy), false)
                .await
                .unwrap(),
            "use claims nothing"
        );
    }

    fn salt_of(key: &UvKey) -> String {
        let UvKeyMaterial::VtaPin { salt, .. } = &key.enrolment.key else {
            panic!("not a PIN");
        };
        salt.clone()
    }

    async fn store_device(acl_ks: &KeyspaceHandle, did: &str, key: UvKey) {
        let mut entry = vti_common::acl::AclEntry::new(did, vti_common::acl::Role::Admin, "test");
        entry.device = Some(vti_common::acl::DeviceBinding {
            device_id: did.into(),
            display_name: did.into(),
            platform: None,
            registered_at: "2025-01-01T00:00:00Z".into(),
            last_seen_at: None,
            disabled_at: None,
            wiped_at: None,
            hpke_public_key: None,
            wake: None,
            uv_key: Some(key),
        });
        vti_common::acl::store_acl_entry(acl_ks, &entry)
            .await
            .unwrap();
    }

    /// The boot migration claims every enrolment made before the registry,
    /// once; a salt two enrolments share is claimed by one, and the other's
    /// PIN is refused at use (fails closed).
    #[tokio::test]
    async fn the_boot_migration_claims_every_enrolled_salt_once() {
        let ts = crate::test_support::open_test_store().await;
        let a = "did:key:z6MkLegacyA";
        let b = "did:key:z6MkLegacyB";
        let c = "did:key:z6MkLegacyC";
        store_device(&ts.acl_ks, a, pin_key(&RIGHT, 0x51, "2025-01-01T00:00:00Z")).await;
        store_device(&ts.acl_ks, b, pin_key(&RIGHT, 0x52, "2025-01-01T00:00:00Z")).await;
        store_device(&ts.acl_ks, c, pin_key(&RIGHT, 0x52, "2025-01-01T00:00:00Z")).await;
        let key_a = pin_key(&RIGHT, 0x51, "2025-01-01T00:00:00Z");
        let r = check(&ts.acl_ks, a, &key_a, "m", &proof(&RIGHT, "m"), 1).await;
        assert!(matches!(r, Err(PinRefusal::SaltReused)), "unclaimed: {r:?}");

        let m = claim_enrolled_salts(&ts.acl_ks).await.unwrap();
        assert_eq!((m.claimed, m.collisions), (2, 1), "{m:?}");
        check(&ts.acl_ks, a, &key_a, "m", &proof(&RIGHT, "m"), 1)
            .await
            .expect("a's salt is claimed");
        // A shared salt is neither enrolment's.
        let shared = pin_key(&RIGHT, 0x52, "2025-01-01T00:00:00Z");
        for d in [b, c] {
            let r = check(&ts.acl_ks, d, &shared, "m", &proof(&RIGHT, "m"), 1).await;
            assert!(matches!(r, Err(PinRefusal::SaltReused)), "{d}: {r:?}");
        }
        // Nor can a new enrolment take it.
        assert!(
            !claim_salt(&ts.acl_ks, b, &salt_of(&shared), true)
                .await
                .unwrap()
        );

        // Idempotent, and the collision is not found (or alerted) again.
        let m = claim_enrolled_salts(&ts.acl_ks).await.unwrap();
        assert_eq!((m.claimed, m.collisions), (0, 0), "{m:?}");
    }

    #[test]
    fn the_decision_pin_message_is_the_specifications() {
        assert_eq!(
            decision_pin_message("did:web:vta.example", "zC", "zD"),
            "task-consent/decision/0.3/pin|did:web:vta.example|zC|zD"
        );
    }
}
