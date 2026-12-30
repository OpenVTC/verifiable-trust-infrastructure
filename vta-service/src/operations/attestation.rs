use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use tokio::sync::RwLock;
use tracing::{debug, warn};

use crate::config::AppConfig;
use crate::error::{AppError, tee_attestation_error};
use crate::tee::TeeState;
use crate::tee::provider::StructuralCheckOutcome;
use crate::tee::types::{AttestationReport, TeeStatus};
use vta_sdk::attestation_report::ConfigAttestationReport;

/// Get the cached TEE detection status.
pub fn get_tee_status(tee_state: &TeeState) -> TeeStatus {
    tee_state.status.clone()
}

/// Generate a fresh attestation report binding the VTA DID and client nonce.
///
/// The server-side structural smoke-check is logged but **not** returned
/// on the wire — there is no honest way for a producer to claim its own
/// attestation is valid in a way the consumer should trust. Consumers
/// must verify via `vta_sdk::attestation::verify_nitro_assertion`
/// (gated behind the `attest-verify` feature) against the vendor root
/// of trust.
pub async fn generate_attestation_report(
    tee_state: &TeeState,
    config: &Arc<RwLock<AppConfig>>,
    nonce: &str,
) -> Result<AttestationReport, AppError> {
    // Validate nonce: must be hex-encoded, 1-64 bytes
    let nonce_bytes = hex::decode(nonce)
        .map_err(|e| AppError::Validation(format!("nonce must be hex-encoded: {e}")))?;
    if nonce_bytes.is_empty() || nonce_bytes.len() > 64 {
        return Err(AppError::Validation(
            "nonce must be 1-64 bytes (2-128 hex chars)".into(),
        ));
    }

    // Read VTA DID from config
    let vta_did = config.read().await.vta_did.clone();
    let user_data = vta_did.as_deref().unwrap_or("").as_bytes();

    debug!(
        nonce_len = nonce_bytes.len(),
        "generating attestation report"
    );

    // Generate the report via the platform provider
    let mut report = tee_state.provider.attest(user_data, &nonce_bytes)?;
    report.vta_did = vta_did;

    // Structural smoke-check — NOT full cryptographic verification. The
    // remote verifier is responsible for checking the vendor cert chain,
    // signature, and PCR values. We log the outcome so a malformed
    // evidence blob is visible in the producer's traces; we do NOT
    // expose it on the wire (per typestate discipline — see CLAUDE.md).
    match tee_state.provider.smoke_check_structure(&report)? {
        StructuralCheckOutcome::StructurallyValid => {}
        StructuralCheckOutcome::Malformed => {
            warn!(
                tee_type = %report.tee_type,
                "attestation evidence failed structural smoke-check — \
                 returning anyway, consumer must verify cryptographically"
            );
        }
    }

    Ok(report)
}

/// Get a cached attestation report (no client nonce — uses a timestamp-based nonce).
pub async fn get_cached_report(
    tee_state: &TeeState,
    config: &Arc<RwLock<AppConfig>>,
) -> Result<AttestationReport, AppError> {
    // Use a deterministic nonce derived from the current time bucket
    let cache_ttl = {
        #[cfg(feature = "tee")]
        {
            config.read().await.tee.attestation_cache_ttl
        }
        #[cfg(not(feature = "tee"))]
        {
            let _ = config;
            300u64
        }
    };

    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let time_bucket = now / cache_ttl;
    let nonce = hex::encode(time_bucket.to_be_bytes());

    generate_attestation_report(tee_state, config, &nonce).await
}

/// Generate a [`ConfigAttestationReport`] committing the booted config's digest.
///
/// The shared wire type lives in `vta_sdk::attestation_report` so the endpoint
/// serializes exactly the type a consumer deserializes and verifies (via
/// `ConfigAttestationReport::verify`). This is the pull path that makes the
/// un-baked config verifiable: the enclave returns the canonical secret-free
/// `config_view` it hashed, committed (as the digest) into the signed `user_data`
/// and bound to the caller's nonce — obtainable on demand and, unlike the boot
/// log, not forgeable or replayable by the parent.
pub async fn generate_config_attestation(
    tee_state: &TeeState,
    config: &Arc<RwLock<AppConfig>>,
    nonce: &str,
) -> Result<ConfigAttestationReport, AppError> {
    // Validate nonce (same rules as the DID report path).
    let nonce_bytes = hex::decode(nonce)
        .map_err(|e| AppError::Validation(format!("nonce must be hex-encoded: {e}")))?;
    if nonce_bytes.is_empty() || nonce_bytes.len() > 64 {
        return Err(AppError::Validation(
            "nonce must be 1-64 bytes (2-128 hex chars)".into(),
        ));
    }

    // Commit the digest of the EFFECTIVE (post-overlay) config the enclave
    // booted. This is the digest captured at boot into
    // `AppConfig::effective_config_digest` — after ALL effective-config mutations
    // (tenant overlay applied, KMS-injected JWT signing key, DID
    // reconciliation/generation, WebVH backfill, admin bootstrap) — so it reflects
    // the tenant's real key_arn / mediator / anchor / public_url / DID, and matches
    // the boot-time attestation anchor exactly. Capturing after secret injection is
    // safe because `compute_config_attestation_view` strips the secret fields
    // (JWT signing key, `[secrets]`) before serialization, so the view stays
    // secret-free. We do NOT re-read config_path (which, in fleet mode, is only
    // the baked placeholder base).
    //
    // Absence is a *capability* answer, not an internal fault: only the enclave
    // front-end (`vta-enclave`) calls `capture_effective_config_attestation`, so
    // any other `tee`-feature build — the local daemon in simulated mode, for
    // one — reaches here with `None` on every call, forever. That is a 503 (this
    // build does not offer config attestation), never a 500.
    let (digest, view) = {
        let cfg = config.read().await;
        let digest = cfg.effective_config_digest.clone().ok_or_else(|| {
            tee_attestation_error(
                "config attestation is not available on this build — no effective \
                 config digest was captured at boot (the enclave front-end captures it)",
            )
        })?;
        let view = cfg.effective_config_view.clone().ok_or_else(|| {
            tee_attestation_error(
                "config attestation is not available on this build — no effective \
                 config view was captured at boot (the enclave front-end captures it)",
            )
        })?;
        (digest, view)
    };

    debug!(
        nonce_len = nonce_bytes.len(),
        "generating config attestation report"
    );

    // Commit the digest into the attestation `user_data`; nonce gives freshness.
    let report = tee_state.provider.attest(digest.as_slice(), &nonce_bytes)?;

    Ok(ConfigAttestationReport {
        config_digest_sha384: BASE64.encode(&digest),
        config_view: BASE64.encode(&view),
        nonce: report.nonce,
        // Shared wire type is vta-tee-free, so serialize the platform as its
        // snake_case string (identical to `TeeType`'s serde form, e.g. "nitro").
        tee_type: report.tee_type.to_string(),
        evidence: report.evidence,
        generated_at: report.generated_at,
    })
}

/// Serializes exports: the guard's reservation already refuses a second
/// concurrent one, and this keeps the refusal from racing the audit row.
static MNEMONIC_EXPORT_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Whether the caller may have the root seed. It is the export of every key
/// this VTA holds: the capability any other export needs (VTI-VTA-003), and,
/// as for a backup, authority over every subject whose key that is.
pub async fn require_root_seed(
    state: &crate::server::AppState,
    auth: &crate::auth::AuthClaims,
    channel: &str,
) -> Result<(), AppError> {
    const DOOR: &str = "attestation/mnemonic-export";
    auth.require_super_admin()?;
    crate::operations::keys::ensure_may_export(&state.acl_ks, auth, DOOR).await?;
    crate::operations::subject_authority::require_authority_over_all(state, auth, DOOR, channel)
        .await
}

/// Release the TEE VTA's BIP-39 mnemonic **sealed** to the requester
/// (`spec/vta/attestation/mnemonic-export/1.1`, and `1.2` sealed v2 to the
/// requester's `kemKey`): super admin holding
/// `key-export`, inside the first-boot export window, one time.
///
/// `channel` is the audit channel of an end-to-end transport (DIDComm authcrypt
/// or TSP); the caller refuses every other transport before reaching here. The
/// words are the VTA's root derivation material (VTI-VTA-001, VTI-KEY-033):
/// sealed to the request's `client_did` under an `Attested` assertion whose
/// quote binds `SHA256(client_ed25519 || nonce || producer_ed25519)`, and sent
/// only over a channel no intermediary can read, so neither the words nor the
/// sealed bundle exist anywhere TLS terminates.
///
/// Two-phase: the entropy is consumed only once the bundle exists and the
/// release is recorded, so a failure cannot lose the root seed, and a failure
/// leaves the export available to retry inside the window.
pub async fn export_mnemonic_sealed(
    state: &crate::server::AppState,
    auth: &crate::auth::AuthClaims,
    req: vta_sdk::sealed_transfer::BootstrapRequest,
    pq_recipient: Option<vta_sdk::sealed_transfer::Recipient>,
    channel: &str,
) -> Result<vta_sdk::protocols::attestation_management::MnemonicExportResultBody, AppError> {
    use sha2::{Digest, Sha256};
    use vta_sdk::sealed_transfer::{
        AssertionProof, AttestationQuoteAssertion, ProducerAssertion, Recipient, SealedPayloadV1,
        SeedMnemonicBundle, armor, bundle_digest, generate_ed25519_keypair, seal_payload_to,
    };

    require_root_seed(state, auth, channel).await?;

    if req.version != 1 {
        return Err(AppError::Validation(format!(
            "unsupported request version: {}",
            req.version
        )));
    }
    let client_ed25519_pub = req
        .decode_client_ed25519_pub()
        .map_err(|e| AppError::Validation(format!("invalid client_did: {e}")))?;
    let client_x25519_pub = req
        .decode_client_x25519_pub()
        .map_err(|e| AppError::Validation(format!("invalid client_did: {e}")))?;
    let bundle_id = req
        .decode_nonce()
        .map_err(|e| AppError::Validation(format!("invalid nonce: {e}")))?;
    // `vta/attestation/mnemonic-export/1.2`'s `kemKey` asks for the
    // post-quantum v2 seal and 1.3's `mlKem1024Key` for v3, and the requester
    // refuses anything else. The mnemonic is the root of every key this VTA
    // holds, valuable for as long as they are — the harvest-now-decrypt-later
    // case.
    let recipient = pq_recipient.unwrap_or(Recipient::X25519(client_x25519_pub));

    let tee = state.tee.as_ref().ok_or_else(|| {
        tee_attestation_error("mnemonic export not available (TEE mode not active)")
    })?;
    let guard = tee.mnemonic_guard.as_ref().ok_or_else(|| {
        tee_attestation_error(
            "mnemonic export not available (TEE mode not active or no KMS bootstrap)",
        )
    })?;

    let _serial = MNEMONIC_EXPORT_LOCK.lock().await;
    // Two-phase: the entropy is consumed only once the bundle exists and the
    // release is recorded, so a failure here cannot lose the root seed.
    let reservation = guard.reserve()?;

    let (_producer_seed, producer_ed_pub) = generate_ed25519_keypair();
    let producer_did = affinidi_crypto::did_key::ed25519_pub_to_did_key(&producer_ed_pub);
    let mut hasher = Sha256::new();
    hasher.update(client_ed25519_pub);
    hasher.update(bundle_id);
    hasher.update(producer_ed_pub);
    let user_data = hasher.finalize();
    let report = tee
        .state
        .provider
        .attest(user_data.as_slice(), &bundle_id)
        .map_err(|e| AppError::Internal(format!("tee attest failed: {e}")))?;
    let assertion = ProducerAssertion {
        producer_did,
        proof: AssertionProof::Attested(AttestationQuoteAssertion {
            format: format!("{}", report.tee_type),
            quote_b64: report.evidence,
        }),
    };
    let vta_did = state.config.read().await.vta_did.clone();
    let payload = SealedPayloadV1::SeedMnemonic(Box::new(SeedMnemonicBundle {
        mnemonic: reservation.mnemonic().to_string(),
        vta_did,
    }));
    let nonce_store =
        crate::sealed_nonce_store::PersistentNonceStore::new(state.sealed_nonces_ks.clone());
    let sealed = seal_payload_to(&recipient, bundle_id, assertion, &payload, &nonce_store).await;
    drop(payload);
    let bundle =
        sealed.map_err(|e| AppError::Internal(format!("sealed-transfer seal failed: {e}")))?;
    let digest = bundle_digest(&bundle);

    // Recorded durably before the bundle leaves, and a failed write refuses
    // the export — the same rule as `keys/export-secret` (VTI-VTA-003). The
    // row names the caller, the recipient key and the transport; never the
    // words.
    crate::audit::record_with_detail(
        &state.audit_sink,
        "seed.mnemonic_export",
        &auth.did,
        Some(&req.client_did),
        "success",
        Some(channel),
        None,
        Some(&format!("bundle_sha256:{digest}")),
    )
    .await
    .map_err(|e| {
        tracing::error!(
            target: vta_audit::AUDIT_WRITE_FAILURE_TARGET,
            error = %e, actor = %auth.did,
            "mnemonic export refused: its audit row could not be written"
        );
        AppError::Internal(
            "the mnemonic was not released: the export could not be recorded in the audit \
             trail, and an unrecorded export is not permitted (VTI-VTA-003)"
                .into(),
        )
    })?;

    let window_remaining_secs = reservation.window_remaining_secs();
    reservation.commit();
    Ok(
        vta_sdk::protocols::attestation_management::MnemonicExportResultBody {
            bundle: armor::encode(&bundle),
            digest,
            window_remaining_seconds: window_remaining_secs,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::BASE64;
    use base64::Engine;
    use sha2::{Digest, Sha384};

    #[test]
    fn config_digest_is_deterministic_sha384_b64() {
        let input = b"resolver_url = \"ws://127.0.0.1:4445/did/v1/ws\"\n";
        let a = BASE64.encode(Sha384::digest(input));
        let b = BASE64.encode(Sha384::digest(input));
        assert_eq!(a, b, "digest must be deterministic");
        assert_eq!(
            BASE64.decode(&a).unwrap().len(),
            48,
            "SHA-384 digest is 48 bytes"
        );
    }

    /// The root seed is every subject's keys: an administrator whose own entry
    /// is narrowed is not given it.
    #[tokio::test]
    async fn the_root_seed_needs_an_administrator_not_narrowed() {
        use vti_common::acl::{AclEntry, Role, store_acl_entry};
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let auth = crate::test_support::super_admin_claims();
        let entry = AclEntry::new(auth.did.clone(), Role::Admin, "test");
        let mut filtered = entry.clone();
        filtered.allowed_keys = Some(["k".to_string()].into());
        let expiring = entry
            .clone()
            .with_expires_at(Some(vti_common::auth::session::now_epoch() + 3600));
        for (entry, released) in [(filtered, false), (expiring, false), (entry, true)] {
            store_acl_entry(&state.acl_ks, &entry).await.unwrap();
            assert_eq!(
                super::require_root_seed(&state, &auth, "test")
                    .await
                    .is_ok(),
                released
            );
        }
    }
}
