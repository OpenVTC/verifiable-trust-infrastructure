//! VTA binary for AWS Nitro Enclaves (TEE mode).
//!
//! This binary handles TEE-specific bootstrapping:
//! - VsockStore connection to parent's persistent storage proxy
//! - KMS secret bootstrap (seed + JWT key generation/decryption)
//! - TEE provider initialization (Nitro/SEV-SNP/Simulated)
//! - Mnemonic export guard
//! - Automatic did:webvh identity generation
//!
//! After bootstrapping, it calls vta_service::server::run() with
//! the TeeContext — the same server code as the local VTA binary.

// jemalloc as the global allocator (the `jemalloc` feature, on by default).
// glibc malloc keeps freed pages in its arenas rather than returning them, so
// RSS ratchets to the high-water mark and never falls back — indistinguishable
// from a leak on a memory graph. jemalloc purges freed pages back to the OS.
#[cfg(all(feature = "jemalloc", not(target_env = "msvc")))]
#[global_allocator]
static GLOBAL: tikv_jemallocator::Jemalloc = tikv_jemallocator::Jemalloc;

/// jemalloc tuning, read by jemalloc itself at startup via this well-known symbol.
///
/// `background_thread:true` runs the purger on its own thread, so freed pages
/// are returned even while the process is idle (without it, purging only
/// happens as a side effect of later allocator calls). `dirty_decay_ms` /
/// `muzzy_decay_ms` are how long freed pages linger before being returned;
/// 5s (default 10s) keeps RSS close to the live heap at negligible cost for an
/// I/O-bound service.
///
/// The name is `_rjem_malloc_conf`, not `malloc_conf`: `tikv-jemalloc-sys`
/// builds jemalloc with the `_rjem_` symbol prefix, so an unprefixed
/// `malloc_conf` would be silently ignored.
///
/// SAFETY: exporting a symbol is unsafe because it could clash with another
/// definition of the same name. This is the name jemalloc documents for
/// exactly this, it is defined once (in the binary, never the library), and
/// the value is the NUL-terminated static string jemalloc expects. The type is a
/// reference to a fixed-size array, a thin pointer matching jemalloc's
/// `const char *malloc_conf`; a `&[u8]` slice reference would be two words.
#[cfg(all(feature = "jemalloc", not(target_env = "msvc")))]
#[allow(unsafe_code)]
#[unsafe(export_name = "_rjem_malloc_conf")]
pub static MALLOC_CONF: &[u8; 63] =
    b"background_thread:true,dirty_decay_ms:5000,muzzy_decay_ms:5000\0";

#[cfg(feature = "vsock-log")]
mod vsock_log;

use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
use clap::Parser;
use tracing::info;

use vta_service::config::AppConfig;
use vta_service::keys::seed_store::{KmsTeeSeedStore, SeedStore};
use vta_service::server::TeeContext;
use vta_service::store;
use vta_service::tee;

#[cfg(not(any(feature = "rest", feature = "didcomm")))]
compile_error!("At least one of 'rest' or 'didcomm' must be enabled.");

#[derive(Parser)]
#[command(name = "vta", about = "Verifiable Trust Agent (TEE Enclave mode)")]
struct Cli {
    /// Path to config file
    #[arg(long, short)]
    config: Option<std::path::PathBuf>,
}

/// Connect to the parent instance's vsock storage proxy, retrying with bounded
/// backoff so a boot-ordering race isn't an outage.
///
/// On a cold boot the enclave and the parent-side storage proxy start
/// concurrently; if the enclave's connect races ahead of the proxy binding its
/// vsock port, a single attempt would `exit(1)` — and Nitro does **not** restart
/// the enclave, so a benign ordering race becomes an outage on every unattended
/// host reboot. Wait for the dependency instead, giving up only after the proxy
/// is clearly not coming up (~80s total).
#[cfg(feature = "vsock-store")]
async fn connect_vsock_with_retry() -> Result<store::VsockStore, String> {
    use std::time::Duration;
    const MAX_ATTEMPTS: u32 = 30;
    const BASE_DELAY: Duration = Duration::from_millis(250);
    const MAX_DELAY: Duration = Duration::from_secs(3);

    let mut delay = BASE_DELAY;
    for attempt in 1..=MAX_ATTEMPTS {
        match store::VsockStore::connect(None).await {
            Ok(vs) => {
                if attempt > 1 {
                    tracing::info!("connected to vsock storage proxy on attempt {attempt}");
                }
                return Ok(vs);
            }
            Err(e) if attempt < MAX_ATTEMPTS => {
                tracing::warn!(
                    "vsock storage proxy not ready (attempt {attempt}/{MAX_ATTEMPTS}): {e}; \
                     retrying in {delay:?}"
                );
                tokio::time::sleep(delay).await;
                delay = (delay * 2).min(MAX_DELAY);
            }
            Err(e) => return Err(e.to_string()),
        }
    }
    unreachable!("the loop returns on the final attempt")
}

#[tokio::main]
async fn main() {
    // Pin rustls to the aws-lc-rs backend before any TLS object is built;
    // see `vta_sdk::crypto_init` (re-exported by vta-service). Without this,
    // rustls 0.23 panics on backend auto-detection when both backends are
    // compiled in.
    vta_service::crypto_init::install_default_crypto_provider();

    // Before any secret is loaded (VTI-OPR-010): see
    // `vta_service::process_hardening`. Logged once tracing is up.
    let hardening = vta_service::process_hardening::harden_process();

    eprintln!("VTA enclave binary starting...");

    let cli = Cli::parse();

    // Load config — resolve the path first so we can print diagnostics on failure
    let config_path = cli
        .config
        .clone()
        .or_else(|| {
            std::env::var("VTA_CONFIG_PATH")
                .ok()
                .map(std::path::PathBuf::from)
        })
        .unwrap_or_else(|| std::path::PathBuf::from("config.toml"));
    eprintln!("Loading config from: {}", config_path.display());
    if config_path.exists() {
        eprintln!(
            "Config file exists ({} bytes)",
            std::fs::metadata(&config_path)
                .map(|m| m.len())
                .unwrap_or(0)
        );
    } else {
        eprintln!("Config file NOT FOUND at {}", config_path.display());
    }
    let config = match AppConfig::load(cli.config) {
        Ok(c) => {
            eprintln!("Config loaded successfully");
            c
        }
        Err(e) => {
            eprintln!("FATAL: failed to load config: {e}");
            // Print the raw config file for debugging
            if let Ok(raw) = std::fs::read_to_string(&config_path) {
                eprintln!("--- config file contents ---\n{raw}\n--- end config ---");
            }
            std::process::exit(1);
        }
    };

    eprintln!("Config loaded. Initializing tracing...");

    // Initialize tracing. When vsock-log is enabled, logs go to a vsock
    // channel on port 5700 (visible via enclave-proxy), and to stderr (the
    // console, visible only in debug mode) only while that channel is down. The initial connection is awaited
    // (with a 2s timeout) so early boot logs are forwarded before bootstrap.
    #[cfg(feature = "vsock-log")]
    {
        eprintln!("vsock-log feature enabled, starting vsock writer...");
        let vsock_writer = vsock_log::start().await;
        eprintln!("vsock writer started, initializing tracing...");
        vta_service::init_tracing_with_writer(&config, vsock_writer);
    }
    #[cfg(not(feature = "vsock-log"))]
    {
        eprintln!("vsock-log feature NOT enabled, using stderr tracing");
        vta_service::init_tracing(&config);
    }
    eprintln!("Tracing initialized.");
    hardening.log("vta-enclave");
    print_banner();

    // Before anything stamps or checks a time: an enclave's clock runs free.
    if let Err(e) = tokio::task::block_in_place(tee::clock_sync::start) {
        tracing::error!("FATAL: {e}. Refusing to boot.");
        std::process::exit(1);
    }

    // Are we on real Nitro hardware? Drives every un-baked-config security floor
    // and the attestation anchor below (all no-ops in simulated/dev, where the
    // config is trusted local input rather than parent-delivered).
    let on_nitro = std::path::Path::new("/dev/nsm").exists();

    // ── Tenant-config overlay (un-baked fleet build only) ──
    // In a `BAKE_CONFIG=false` build the image bakes a fleet-policy base config
    // with placeholders; the tenant-scoped fields arrive at runtime as a typed,
    // allowlisted overlay fetched over vsock:5800 and applied here, in place,
    // BEFORE the floor check and BEFORE KMS bootstrap (which reads key_arn /
    // region). `deny_unknown_fields` on the overlay makes any field outside the
    // allowlist a hard parse error, so the parent cannot deliver `admin_did`,
    // `mode`, or any `allow_*` flag. Fail-closed on real Nitro. See design note
    // §3.1/§3.8. A `BAKE_CONFIG=true` (self-host) build does not compile this in.
    #[cfg(feature = "tenant-overlay")]
    let (config, overlay_applied) = {
        let mut config = config;
        match vta_tee::tenant_overlay::fetch_and_apply_overlay(&mut config).await {
            Ok(()) => (config, true),
            Err(e) if on_nitro => {
                tracing::error!(
                    "FATAL: tenant-config overlay fetch/apply failed: {e}. Refusing to boot."
                );
                std::process::exit(1);
            }
            Err(e) => {
                tracing::warn!(
                    "tenant-config overlay fetch/apply failed (not on Nitro — continuing with \
                     the baked base config for local/dev): {e}"
                );
                (config, false)
            }
        }
    };

    // Config provenance for the security floor below. A parent-delivered
    // (untrusted) config must face the floor; a fully-baked/mounted config is
    // committed to PCR0 (or a trusted local mount) and is exempt.
    // - fleet build: parent-influenced iff an overlay was actually applied.
    // - self-host build (no overlay feature): the config is baked → trusted.
    #[cfg(feature = "tenant-overlay")]
    let parent_delivered = overlay_applied;
    #[cfg(not(feature = "tenant-overlay"))]
    let parent_delivered = false;

    // ── Security floor for a parent-delivered (un-baked) config ──
    // The tenant config is authored by the untrusted parent, so on real Nitro
    // hardware (and only for a parent-delivered source) refuse to boot if it would
    // (a) weaken `[tee] mode` below `required` (the default is `Optional`, which
    // silently continues without TEE), (b) omit `[tee.kms]` — which silently
    // disables KMS bootstrap and lets the seed come from the parent-supplied
    // `[secrets]` block (a full bypass of the property the floor protects), or
    // (c) set `[tee.kms] admin_did` (a parent-supplied super-admin is not
    // attested). The attested path for admin is sealed-bootstrap Mode B. See
    // `config_floor_violation` for the exact rules (unit-tested).
    if let Some(violation) = config_floor_violation(
        on_nitro,
        parent_delivered,
        &config.tee.mode,
        config.tee.kms.is_some(),
        config
            .tee
            .kms
            .as_ref()
            .and_then(|kms| kms.admin_did.as_deref()),
    ) {
        tracing::error!("FATAL: {violation}. Refusing to boot.");
        std::process::exit(1);
    }

    // `[hardened]` has no effect in this binary: the enclave's store is always
    // encrypted, under the storage key and JWT signing key from the TEE KMS
    // bootstrap above, not the HKDF seed path `hardened_bootstrap` uses. Its
    // `enabled` now defaults to true for every VTA (D8), so it is not worth a
    // warning here.

    // ── Open store (vsock-proxied or local) ──
    #[cfg(feature = "vsock-store")]
    let store = if config.tee.kms.is_some() {
        match connect_vsock_with_retry().await {
            Ok(vs) => store::Store::Vsock(vs),
            Err(e) => {
                tracing::error!("failed to connect to vsock storage proxy after retries: {e}");
                std::process::exit(1);
            }
        }
    } else {
        match store::Store::open(&config.store) {
            Ok(s) => s.with_layouts(vta_service::keyspaces::layouts::LAYOUTS),
            Err(e) => {
                tracing::error!("failed to open store: {e}");
                std::process::exit(1);
            }
        }
    };
    #[cfg(not(feature = "vsock-store"))]
    let store = match store::Store::open(&config.store) {
        Ok(s) => s.with_layouts(vta_service::keyspaces::layouts::LAYOUTS),
        Err(e) => {
            tracing::error!("failed to open store: {e}");
            std::process::exit(1);
        }
    };

    // ── KMS secret bootstrap (uses the store for ciphertext K/V storage) ──
    let tee_bootstrap = if let Some(ref kms_config) = config.tee.kms {
        match tee::kms_bootstrap::bootstrap_secrets(
            kms_config,
            &config.tee.storage_key_salt,
            &store,
        )
        .await
        {
            Ok(secrets) => Some(secrets),
            Err(e) => {
                tracing::error!("TEE KMS bootstrap failed: {e}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    // ── Seed store ──
    let seed_store: Arc<dyn SeedStore> = if let Some(ref bootstrap) = tee_bootstrap {
        let kms_config = match config.tee.kms.as_ref() {
            Some(c) => c,
            None => {
                tracing::error!("KMS config missing after successful bootstrap");
                std::process::exit(1);
            }
        };
        Arc::new(KmsTeeSeedStore::new(
            bootstrap.seed.clone(),
            kms_config.key_arn.clone(),
            kms_config.region.clone(),
        ))
    } else {
        match vta_service::keys::seed_store::create_seed_store(&config) {
            Ok(store) => Arc::from(store),
            Err(e) => {
                tracing::error!("failed to create seed store: {e}");
                std::process::exit(1);
            }
        }
    };

    // ── JWT signing key + storage encryption key from bootstrap ──
    let (mut config, storage_encryption_key) = if let Some(ref bootstrap) = tee_bootstrap {
        let mut config = config;
        let jwt_b64 = BASE64.encode(bootstrap.jwt_signing_key);
        config.auth.jwt_signing_key = Some(jwt_b64);
        (config, Some(bootstrap.storage_key))
    } else {
        (config, None)
    };

    // ── Apply a committed backup restore ──
    // Before anything reads the store — in particular before the stored identity
    // is reconciled below, which must find the restored one. The KMS bootstrap
    // above already adopted the restored seed and JWT key if a restore committed
    // them, so the storage key here is the one the restored state is written
    // under.
    {
        let (seed, storage_key) = match tee_bootstrap.as_ref() {
            Some(bootstrap) => (Some(bootstrap.seed.clone()), Some(bootstrap.storage_key)),
            None => (seed_store.get().await.ok().flatten(), None),
        };
        if let Some(seed) = seed
            && let Err(e) = vta_service::restore::apply_pending_restore(
                &store,
                storage_key,
                vta_service::restore::environment_of(storage_key, tee_bootstrap.is_some()),
                &seed,
                &mut config,
            )
            .await
        {
            tracing::error!(
                "applying the committed backup restore failed: {e}. The restore is still \
                 staged and is applied again on the next boot. Refusing to boot."
            );
            std::process::exit(1);
        }
    }

    // ── Mnemonic export guard ──
    let mnemonic_guard = {
        let export_window: Option<u64> = std::env::var("VTA_MNEMONIC_EXPORT_WINDOW")
            .ok()
            .and_then(|v| v.parse().ok());

        if let Some(ref bootstrap) = tee_bootstrap {
            if let (Some(entropy), Some(window_secs)) = (bootstrap.entropy, export_window) {
                Some(Arc::new(tee::mnemonic_guard::MnemonicExportGuard::new(
                    entropy,
                    window_secs,
                )))
            } else if bootstrap.entropy.is_some() && export_window.is_none() {
                info!(
                    "first boot but VTA_MNEMONIC_EXPORT_WINDOW not set — mnemonic export disabled"
                );
                Some(Arc::new(tee::mnemonic_guard::MnemonicExportGuard::empty()))
            } else {
                Some(Arc::new(tee::mnemonic_guard::MnemonicExportGuard::empty()))
            }
        } else {
            None
        }
    };

    // ── Auto-generate / reconcile DID identity on first boot ──
    // On real Nitro this is the authoritative identity step: a directly-supplied
    // `vta_did` is persisted (first-boot), and on later boots the stored identity
    // wins. A failure here means the enclave's identity is unknown/unpersisted, so
    // it must NOT continue (it could otherwise run as a non-authoritative DID that
    // changes next boot). Fail-closed on hardware; tolerate in dev/simulated.
    if let Err(e) = tee::did_autogen::maybe_generate_vta_did(
        &mut config,
        &*seed_store,
        &store,
        storage_encryption_key,
    )
    .await
    {
        if on_nitro {
            tracing::error!(
                "FATAL: VTA DID reconciliation/persistence failed: {e}. Refusing to boot."
            );
            std::process::exit(1);
        }
        tracing::warn!("VTA DID auto-generation failed (non-Nitro — continuing): {e}");
    }

    // ── Mint a did:webs identity on first boot (`[tee.kms] vta_did_webs`) ──
    // After the reconciliation above, which restores an established identity
    // and refuses a template beside it. The identity is published at its host
    // by `server::run`, before messaging starts. Fail-closed like the step
    // above: a VTA that asked for a did:webs never boots as another identifier
    // (VTI-KEY-009).
    if let Err(e) = vta_service::tee_webs::maybe_generate_webs_vta_did(
        &mut config,
        &seed_store,
        &store,
        storage_encryption_key,
    )
    .await
    {
        if on_nitro {
            tracing::error!(
                "FATAL: VTA did:webs identity could not be minted: {e}. Refusing to boot."
            );
            std::process::exit(1);
        }
        tracing::warn!("VTA did:webs identity could not be minted (non-Nitro — continuing): {e}");
    }

    // ── Mint the did:webvh at key assurance level 2 on first boot ──
    // Only when `[tee.kms] key_assurance_level = 2` asks for it (VTI-KEY-196;
    // level 1, the default again since 2026-12-17, leaves the mint to
    // `did_autogen` above, and this step does nothing). After
    // the reconciliation, which restores an established identity; through the
    // creation `vta setup` runs, on the first-boot authority only this call
    // site holds. Fail-closed like the steps above.
    if let Err(e) = vta_service::tee_webvh::maybe_generate_key_role_vta_did(
        &mut config,
        &seed_store,
        &store,
        storage_encryption_key,
    )
    .await
    {
        if on_nitro {
            tracing::error!(
                "FATAL: VTA did:webvh identity could not be minted at key assurance level 2: \
                 {e}. Refusing to boot."
            );
            std::process::exit(1);
        }
        tracing::warn!(
            "VTA did:webvh identity could not be minted at key assurance level 2 (non-Nitro — \
             continuing): {e}"
        );
    }

    // ── Backfill the serverless did:webvh identity into the webvh keyspace ──
    // Auto-gen persists the DID + did.jsonl only under the KEYS/BOOTSTRAP
    // keyspaces; `list_services`, the self-DID resolver preload, and
    // `/.well-known/did.jsonl` read the record + log from the webvh keyspace via
    // `webvh_store`. Idempotent: no-op once populated, so it also repairs an
    // already-generated DID on a rebuild + restore.
    if let Some(vta_did) = config.vta_did.clone()
        && let Err(e) = vta_service::tee_webvh::backfill_serverless_webvh_identity(
            &store,
            storage_encryption_key,
            &vta_did,
        )
        .await
    {
        // `Forbidden` is the backfill refusing to restore a key-role
        // identity's first entry over a deleted log and raise marker (#3364
        // review, S1): the store was altered, so the boot stops on every
        // platform. Anything else leaves the read paths to report it.
        if matches!(e, vta_service::error::AppError::Forbidden(_)) {
            tracing::error!(security_alert = true, "FATAL: {e}. Refusing to boot.");
            std::process::exit(1);
        }
        tracing::warn!("webvh identity backfill failed: {e}");
    }

    // ── Auto-bootstrap super-admin credential on first boot ──
    if let Err(e) =
        tee::admin_bootstrap::maybe_bootstrap_admin(&config, &store, storage_encryption_key).await
    {
        tracing::warn!("admin credential bootstrap failed: {e}");
    }

    // ── Snapshot the EFFECTIVE config digest + view for attestation ──
    // Captured HERE — after overlay apply AND after DID reconciliation/generation
    // — so the attested digest matches the config the VTA actually runs as
    // (including the stored/generated `vta_did`), not a value the overlay proposed
    // that reconciliation then overrode. The helper strips the JWT signing key and
    // `[secrets]`, so it stays secret-free and reproducible even though this runs
    // after secret injection. Both the boot anchor below and
    // `vta/attestation/config-report` read `effective_config_digest`; the report
    // also returns `effective_config_view` (the exact bytes hashed) so a verifier
    // can authenticate the config without re-deriving the enclave-generated DID.
    match config.capture_effective_config_attestation() {
        Ok(()) => {}
        Err(e) if on_nitro => {
            tracing::error!(
                "FATAL: could not compute effective config attestation view: {e}. \
                 Refusing to boot."
            );
            std::process::exit(1);
        }
        Err(e) => {
            tracing::warn!("effective config attestation view unavailable (non-Nitro): {e}")
        }
    }

    // ── Initialize TEE provider + build context ──
    let tee_context = {
        let tee_state = match tee::init_tee(&config.tee) {
            Ok(s) => s,
            Err(e) => {
                tracing::error!("TEE initialization failed: {e}");
                std::process::exit(1);
            }
        };

        // ── Config attestation anchor (un-baked config hardening) ──
        // The tenant config is delivered by the untrusted parent, so it is no
        // longer committed to PCR0. Commit a SHA-384 digest of the exact config
        // this enclave booted into an NSM attestation document (`user_data`). PCR0
        // stays tenant-agnostic (one image / one PCR0), while a verifier who
        // obtains this AWS-signed document can pin `(PCR0, config-digest)`.
        //
        // SCOPE: this boot-time anchor only *produces* signed evidence and logs
        // it — the log flows over the vsock-log channel to the (untrusted)
        // parent, which can withhold it, and the empty nonce gives no freshness.
        // The on-demand, nonce-bound pull path that completes the verifier story
        // now exists: ``vta/attestation/config-report`` returns the current
        // digest bound to a caller-supplied nonce (see
        // `vta_service::operations::attestation::generate_config_attestation` and
        // the "config-report" section of README). This anchor is retained as a
        // best-effort boot record; verifiers should use the pull endpoint.
        //
        // The digest is over the EFFECTIVE config captured earlier in
        // `config.effective_config_digest` — after overlay apply AND after DID
        // reconciliation, so it reflects the tenant's real key_arn / mediator /
        // anchor / public_url and the identity the VTA actually runs as, NOT the
        // baked placeholder file. Secret-free: the digest helper strips the JWT
        // signing key and `[secrets]`, so it is safe even though it is computed
        // after secret injection. Additive and non-fatal: a failure here does not
        // block boot (the KMS bootstrap already hard-requires attestation on real
        // hardware).
        if let Some(state) = tee_state.as_ref().filter(|_| on_nitro) {
            match config.effective_config_digest.as_ref() {
                Some(digest) => {
                    let digest_b64 = BASE64.encode(digest);
                    match state.provider.attest(digest.as_slice(), &[]) {
                        Ok(report) => {
                            info!(
                                config_sha384_b64url = %digest_b64,
                                "config attestation anchor — signed NSM document committing the config digest generated; a tenant/verifier MUST check (PCR0, config-digest), incl. that key_arn is theirs, before onboarding (see deploy/nitro/README.md)"
                            );
                            // Full multi-KB document at debug to keep boot logs lean.
                            tracing::debug!(
                                attestation_doc_b64 = %report.evidence,
                                "config attestation document"
                            );
                        }
                        Err(e) => {
                            tracing::warn!("config attestation anchor failed (non-fatal): {e}")
                        }
                    }
                }
                None => tracing::warn!(
                    "config attestation anchor skipped — no effective config digest was computed"
                ),
            }
        }

        tee_state.map(|state| TeeContext {
            state,
            mnemonic_guard,
        })
    };

    // ── Start the server ──
    // `allow_degraded = true`: in a TEE the signing identity is established
    // earlier in this boot by KMS autogen (`maybe_generate_vta_did`) +
    // admin-bootstrap, and a degraded first boot is an existing, documented
    // state (see the TEE-required warning in `server::run`). The
    // missing-identity hard-fail (P0.9b) is a guard for the local `vta`
    // daemon, which exposes the `--allow-degraded` opt-out on its CLI; the
    // enclave has no such CLI surface.
    if let Err(e) = vta_service::server::run(
        config,
        store,
        seed_store,
        storage_encryption_key,
        tee_context,
        true,
        false, // flush_queues: not applicable to ephemeral enclave boots
    )
    .await
    {
        tracing::error!("server error: {e}");
        std::process::exit(1);
    }
    // A backup import committed: boot again so it is applied. Nothing restarts
    // an enclave's process from outside, so this is the only way it can.
    if vta_service::restore::reboot_requested() {
        vta_service::restore::reexec();
    }
}

// init_tracing is in vta_service::init_tracing (shared with all front-ends)

/// Security floor for a runtime-delivered (un-baked) tenant config.
///
/// Only a parent-authored config is untrusted: the floor applies when
/// `nsm_present` (real Nitro) **and** `parent_delivered` (config came over vsock
/// / env-fallback, not baked into the PCR0-measured image). A baked/mounted
/// config is trusted (in PCR0 when baked), so it is never blocked here — that is
/// what keeps this consistent with the "a baked config.toml wins" precedence.
/// Returns a human-readable violation message, or `None` when acceptable.
///
/// Rules (only when `nsm_present && parent_delivered`):
/// - `[tee] mode` must be `Required` (its default is `Optional`, which silently
///   continues without TEE).
/// - `[tee.kms]` must be present (`kms_present`) — without it the enclave skips
///   KMS bootstrap and takes its seed from the parent-supplied `[secrets]` block,
///   a full bypass of `mode = required`.
/// - `[tee.kms] admin_did` must be unset — a parent-supplied super-admin is not
///   attested. The attested path is sealed-bootstrap Mode B
///   (`POST /bootstrap/request`).
fn config_floor_violation(
    nsm_present: bool,
    parent_delivered: bool,
    mode: &vta_service::config::TeeMode,
    kms_present: bool,
    admin_did: Option<&str>,
) -> Option<String> {
    use vta_service::config::TeeMode;

    if !nsm_present || !parent_delivered {
        return None;
    }
    if !matches!(mode, TeeMode::Required) {
        return Some(format!(
            "/dev/nsm is present but [tee] mode = {mode:?} (not `required`) — a runtime-delivered \
             config must not weaken TEE enforcement"
        ));
    }
    if !kms_present {
        // Without `[tee.kms]` the enclave skips KMS bootstrap entirely: the seed
        // comes from the parent-supplied `[secrets]` block, the store is local
        // (not vsock), the env-override lockdown turns off, and the admin
        // carve-out stays open. `mode = "required"` without `[tee.kms]` is
        // therefore a silent bypass — refuse it.
        return Some(
            "/dev/nsm is present and [tee] mode = required but [tee.kms] is absent — the enclave \
             would skip KMS bootstrap and take its seed from the parent-supplied [secrets] block. \
             A runtime-delivered config must include [tee.kms] (region + key_arn)"
                .to_string(),
        );
    }
    if admin_did.is_some() {
        return Some(
            "/dev/nsm is present and the delivered config sets [tee.kms] admin_did — a \
             runtime-delivered admin_did is not attested and must not grant super-admin; leave it \
             unset, deliver tee.bootstrap_claim_did instead and claim through the attested \
             sealed-bootstrap flow (Mode B: POST /bootstrap/request)"
                .to_string(),
        );
    }
    None
}

fn print_banner() {
    let cyan = "\x1b[36m";
    let magenta = "\x1b[35m";
    let yellow = "\x1b[33m";
    let red = "\x1b[31m";
    let dim = "\x1b[2m";
    let reset = "\x1b[0m";

    eprintln!(
        r#"
{cyan} ██╗   ██╗{magenta}████████╗{yellow} █████╗{reset}
{cyan} ██║   ██║{magenta}╚══██╔══╝{yellow}██╔══██╗{reset}
{cyan} ██║   ██║{magenta}   ██║   {yellow}███████║{reset}
{cyan} ╚██╗ ██╔╝{magenta}   ██║   {yellow}██╔══██║{reset}
{cyan}  ╚████╔╝ {magenta}   ██║   {yellow}██║  ██║{reset}
{cyan}   ╚═══╝  {magenta}   ╚═╝   {yellow}╚═╝  ╚═╝{reset}
{dim}  Verifiable Trust Agent v{version}{reset}  {red}[TEE ENCLAVE]{reset}
"#,
        version = env!("CARGO_PKG_VERSION"),
    );
}

#[cfg(test)]
mod tests {
    use super::config_floor_violation;
    use vta_service::config::TeeMode;

    #[test]
    fn clock_sync_runs_before_anything_that_reads_the_time() {
        // Only `main`'s own body, so a mention elsewhere in the file (a doc
        // comment, a helper above `main`) neither fails nor satisfies this.
        let file = include_str!("main.rs");
        let start = file.find("async fn main()").expect("main is in main.rs");
        let len = file[start..].find("\n}\n").expect("main ends");
        let main = &file[start..start + len];
        let at = |call: &str| {
            main.find(call)
                .unwrap_or_else(|| panic!("{call} not in main"))
        };
        let clock = at("clock_sync::start");
        for later in [
            "fetch_and_apply_overlay",
            "Store::open",
            "bootstrap_secrets",
        ] {
            assert!(clock < at(later), "clock sync must run before {later}");
        }
    }

    #[test]
    fn no_enforcement_off_real_hardware() {
        // Simulated/dev (no /dev/nsm): config is trusted local input — never blocked.
        assert!(
            config_floor_violation(
                false,
                true,
                &TeeMode::Optional,
                false,
                Some("did:key:zAdmin")
            )
            .is_none()
        );
        assert!(config_floor_violation(false, true, &TeeMode::Simulated, false, None).is_none());
    }

    #[test]
    fn baked_config_is_never_blocked_on_nitro() {
        // A baked/mounted config is in PCR0 (trusted). Even a weak mode / admin_did
        // must NOT be rejected here — it is attested, and the floor is only for
        // parent-delivered configs.
        assert!(
            config_floor_violation(
                true,
                false,
                &TeeMode::Optional,
                false,
                Some("did:key:zAdmin")
            )
            .is_none()
        );
        assert!(config_floor_violation(true, false, &TeeMode::Required, true, None).is_none());
    }

    #[test]
    fn required_mode_with_kms_and_no_admin_is_accepted_on_nitro() {
        assert!(config_floor_violation(true, true, &TeeMode::Required, true, None).is_none());
    }

    #[test]
    fn weakened_mode_is_rejected_on_nitro() {
        for mode in [TeeMode::Optional, TeeMode::Simulated] {
            let v = config_floor_violation(true, true, &mode, true, None)
                .expect("weakened mode must be rejected on real Nitro");
            assert!(v.contains("mode"), "message should mention mode: {v}");
        }
    }

    #[test]
    fn missing_tee_kms_is_rejected_on_nitro_even_when_mode_required() {
        // mode = required but [tee.kms] absent must NOT pass — it silently
        // disables KMS bootstrap (seed from parent [secrets]).
        let v = config_floor_violation(true, true, &TeeMode::Required, false, None)
            .expect("mode=required with [tee.kms] absent must be rejected on real Nitro");
        assert!(
            v.contains("[tee.kms]"),
            "message should mention [tee.kms]: {v}"
        );
    }

    #[test]
    fn admin_did_is_rejected_on_nitro_even_when_mode_required() {
        let v =
            config_floor_violation(true, true, &TeeMode::Required, true, Some("did:key:zAdmin"))
                .expect("a parent-supplied admin_did must be rejected on real Nitro");
        assert!(
            v.contains("admin_did"),
            "message should mention admin_did: {v}"
        );
        assert!(
            v.contains("Mode B"),
            "message should point to the attested path: {v}"
        );
    }

    #[test]
    fn mode_floor_takes_precedence() {
        // Multiple violations present: the mode message is returned first.
        let v = config_floor_violation(
            true,
            true,
            &TeeMode::Optional,
            false,
            Some("did:key:zAdmin"),
        )
        .unwrap();
        assert!(
            v.contains("mode"),
            "mode violation should be reported first: {v}"
        );
    }

    #[test]
    fn missing_kms_takes_precedence_over_admin_did() {
        // kms-absent is checked before admin_did (admin_did lives under kms anyway).
        let v = config_floor_violation(
            true,
            true,
            &TeeMode::Required,
            false,
            Some("did:key:zAdmin"),
        )
        .unwrap();
        assert!(
            v.contains("[tee.kms]"),
            "missing-kms should be reported before admin_did: {v}"
        );
    }
}
