//! `vta bootstrap` — sealed-transfer subcommands.
//!
//! Producer-side commands (`seal`, `provision-integration`) live alongside
//! consumer-side commands (`request`, `open`) so the same `vta` binary can
//! drive both ends of an offline round-trip in cold-start scenarios where
//! `pnm` is not yet available (e.g. the mediator or webvh hosting service
//! the integration would normally rely on does not exist yet).
//!
//! Consumer commands delegate to `vta_cli_common::sealed_consumer`, which
//! is the same shared layer `pnm` and `cnm` use — the only per-CLI concern
//! is which seed directory to default to.

use std::path::PathBuf;

use vta_cli_common::render::{BOLD, RESET, YELLOW, shown};
use vta_cli_common::tell;
use vta_sdk::provision_integration::http::AdminScope;
use vta_sdk::sealed_transfer::{
    AssertionProof, BootstrapRequest, ProducerAssertion, SealedPayloadV1, armor, bundle_digest,
    generate_ed25519_keypair, minimum_version, seal_payload_to,
};

use crate::cli_store::CliStore;
use crate::config::AppConfig;
use crate::sealed_nonce_store::PersistentNonceStore;

/// Default per-user seed cache for `vta bootstrap request` / `open`.
///
/// Mirrors the `~/.config/pnm/bootstrap-secrets/` convention used by `pnm`,
/// but lives under `vta/` so the two tools can coexist on the same host
/// without colliding. `--seed-dir` overrides this for portable / sandboxed
/// use (CI, sealed images with no `$HOME`).
fn default_seed_dir() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let dir = dirs::config_dir()
        .ok_or("could not determine config directory (set --seed-dir to override)")?
        .join("vta");
    Ok(dir)
}

fn resolve_seed_dir(override_dir: Option<PathBuf>) -> Result<PathBuf, Box<dyn std::error::Error>> {
    match override_dir {
        Some(d) => Ok(d),
        None => default_seed_dir(),
    }
}

/// Load the producer's config and apply its `[crypto]` policy, as the daemon
/// does at boot, so an offline seal honours `min_sealed_transfer_version`.
fn load_producer_config(
    config_path: Option<PathBuf>,
) -> Result<AppConfig, Box<dyn std::error::Error>> {
    let config = AppConfig::load(config_path)?;
    config.crypto.apply()?;
    Ok(config)
}

/// Seal a payload to a consumer's BootstrapRequest (Mode C, offline).
pub async fn run_seal(
    config_path: Option<PathBuf>,
    request_path: PathBuf,
    payload_path: PathBuf,
    out_path: PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    let request_json = std::fs::read_to_string(&request_path)
        .map_err(|e| format!("read {}: {e}", request_path.display()))?;
    let request: BootstrapRequest =
        serde_json::from_str(&request_json).map_err(|e| format!("parse BootstrapRequest: {e}"))?;
    // The request names the suite: X25519 for version 1, the bound X-Wing
    // key for version 2 (checked here, before anything is sealed).
    let recipient = request
        .recipient()
        .map_err(|e| format!("BootstrapRequest version {}: {e}", request.version))?;
    let bundle_id = request.decode_nonce()?;
    // Refused before the store is unlocked; `seal_payload_to` checks again.
    let config_store = load_producer_config(config_path)?;
    recipient.require_at_least(minimum_version())?;

    let payload_json = std::fs::read_to_string(&payload_path)
        .map_err(|e| format!("read {}: {e}", payload_path.display()))?;
    let payload: SealedPayloadV1 =
        serde_json::from_str(&payload_json).map_err(|e| format!("parse SealedPayloadV1: {e}"))?;

    // Fresh per-seal producer identity. In Mode C the consumer pins this
    // did:key out-of-band — it is not tied to the VTA's long-lived DID.
    let (_producer_seed, producer_ed_pub) = generate_ed25519_keypair();
    let producer_did = affinidi_crypto::did_key::ed25519_pub_to_did_key(&producer_ed_pub);
    let producer = ProducerAssertion {
        producer_did: producer_did.clone(),
        proof: AssertionProof::PinnedOnly,
    };

    // Persistent nonce store — re-running `vta bootstrap seal` against the
    // same BootstrapRequest (e.g. after a network glitch) is rejected and
    // forces the consumer to regenerate their request.
    let cs_seal = CliStore::open(&config_store).await?;
    let nonce_ks = cs_seal.keyspace(crate::keyspaces::SEALED_NONCES)?;
    let nonce_store = PersistentNonceStore::new(nonce_ks);
    let bundle = seal_payload_to(&recipient, bundle_id, producer, &payload, &nonce_store).await?;
    cs_seal.persist().await?;

    let armored = armor::encode(&bundle);
    std::fs::write(&out_path, armored.as_bytes())
        .map_err(|e| format!("write {}: {e}", out_path.display()))?;

    let digest = bundle_digest(&bundle);
    eprintln!("Sealed bundle written to {}", out_path.display());
    eprintln!();
    eprintln!("  Bundle-Id:       {}", hex_lower(&bundle.bundle_id));
    eprintln!("  Chunks:          {}", bundle.chunks.len());
    eprintln!("  Producer DID:    {producer_did}");
    eprintln!("  SHA-256 digest:  {digest}");
    eprintln!();
    eprintln!(
        "Communicate the digest to the consumer out-of-band so they can run\n  \
         vta bootstrap open --bundle <file> --expect-digest {digest}\n  \
         (or `pnm bootstrap open` if the consumer has pnm installed)"
    );
    Ok(())
}

/// `vta bootstrap request` — consumer-side. Generate an ephemeral Ed25519
/// keypair, persist the seed under `<seed-dir>/bootstrap-secrets/<bundle_id>.key`,
/// and write a `BootstrapRequest` JSON the producer can hand to
/// `vta bootstrap seal` or `vta bootstrap provision-integration`.
///
/// Used in cold-start scenarios where `pnm bootstrap request` isn't
/// available — same wire shape, same on-disk format, different binary.
pub async fn run_request(
    out_path: PathBuf,
    label: Option<String>,
    suite: vta_cli_common::sealed_consumer::SuiteArg,
    seed_dir: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let seed_dir = resolve_seed_dir(seed_dir)?;
    let created = vta_cli_common::sealed_consumer::create_bootstrap_request_for(
        &seed_dir,
        label,
        suite.requested(),
    )?;

    let json = serde_json::to_string_pretty(&created.request)?;
    std::fs::write(&out_path, json.as_bytes())
        .map_err(|e| format!("write {}: {e}", out_path.display()))?;

    eprintln!("Bootstrap request written to {}", out_path.display());
    eprintln!();
    eprintln!("  Bundle-Id:  {}", created.bundle_id_hex);
    eprintln!("  Client DID: {}", created.request.client_did);
    eprintln!("  Seed saved: {}", created.secret_path.display());
    eprintln!("  Suite:      {}", suite.describe());
    eprintln!();
    eprintln!("Hand the request to the VTA operator. They will return an armored bundle.");
    eprintln!("Verify the SHA-256 digest they print to you out-of-band, then run:");
    eprintln!("  vta bootstrap open --bundle <file> --expect-digest <hex>");
    Ok(())
}

/// `vta bootstrap provision-request` — consumer-side. Generate a
/// VP-framed `BootstrapRequest` for the provision-integration flow.
///
/// Mints an ephemeral Ed25519 keypair, persists the seed under
/// `<seed-dir>/bootstrap-secrets/<bundle_id>.key`, and writes a signed
/// VP naming the target DID template (e.g. `didcomm-mediator`,
/// `did-host-http`, `did-host-http-didcomm`) + variables. Hand
/// the JSON to the VTA
/// operator; they run `vta bootstrap provision-integration --request
/// <file>` and return an armored sealed bundle + SHA-256 digest.
/// Decrypt with `vta bootstrap open` on this host.
#[allow(clippy::too_many_arguments)]
pub async fn run_provision_request(
    template: String,
    vars: Vec<String>,
    context_hint: Option<String>,
    admin_template: Option<String>,
    validity_hours: f64,
    label: Option<String>,
    suite: vta_cli_common::sealed_consumer::SuiteArg,
    seed_dir: Option<PathBuf>,
    out_path: PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    use vta_sdk::provision_integration::ProvisionRequestBuilder;

    if !validity_hours.is_finite() || validity_hours <= 0.0 {
        return Err(format!(
            "--validity-hours must be a positive finite number, got {validity_hours}"
        )
        .into());
    }
    // Positive and finite (checked above); `as` saturates a value too large.
    let validity = std::time::Duration::from_secs((validity_hours * 3600.0) as u64);

    let mut builder = ProvisionRequestBuilder::new(template)
        .validity(validity)
        .sealed_transfer_suite(suite.requested());
    for raw in &vars {
        let (k, v) = parse_var(raw)?;
        builder = builder.var(k, v);
    }
    if let Some(ctx) = context_hint {
        builder = builder.context_hint(ctx);
    }
    if let Some(admin) = admin_template {
        builder = builder.admin_template(admin);
    }
    if let Some(l) = label {
        builder = builder.label(l);
    }

    let seed_dir = resolve_seed_dir(seed_dir)?;
    let created =
        vta_cli_common::sealed_consumer::create_provision_request(&seed_dir, builder).await?;

    let json = serde_json::to_string_pretty(&created.request)?;
    std::fs::write(&out_path, json.as_bytes())
        .map_err(|e| format!("write {}: {e}", out_path.display()))?;

    eprintln!(
        "Provision bootstrap request written to {}",
        out_path.display()
    );
    eprintln!();
    eprintln!("  Bundle-Id:  {}", created.bundle_id_hex);
    eprintln!("  Client DID: {}", created.client_did);
    eprintln!("  Seed saved: {}", created.secret_path.display());
    eprintln!();
    eprintln!("Hand the request to the VTA operator. They will run:");
    eprintln!("  vta bootstrap provision-integration --request <file> --out <bundle>");
    eprintln!("and return an armored sealed bundle + SHA-256 digest.");
    eprintln!();
    eprintln!("Verify the digest out-of-band, then:");
    eprintln!("  vta bootstrap open --bundle <file> --expect-digest <hex>");
    Ok(())
}

/// Parse a single `--var KEY=VALUE` argument. Value is tried as JSON
/// first (handles numbers, booleans, null, arrays, objects, quoted
/// strings); falls back to a plain string for unquoted values like
/// `URL=https://mediator.example.com`.
fn parse_var(raw: &str) -> Result<(String, serde_json::Value), Box<dyn std::error::Error>> {
    let (key, value) = raw
        .split_once('=')
        .ok_or_else(|| format!("invalid --var '{raw}': expected KEY=VALUE"))?;
    if key.is_empty() {
        return Err(format!("invalid --var '{raw}': empty key").into());
    }
    let parsed = serde_json::from_str::<serde_json::Value>(value)
        .unwrap_or_else(|_| serde_json::Value::String(value.to_string()));
    Ok((key.to_string(), parsed))
}

/// `vta bootstrap open` — consumer-side. Read an armored sealed bundle,
/// look up the matching seed under `<seed-dir>/bootstrap-secrets/`, derive
/// the X25519 HPKE secret, decrypt, verify the digest, and print the
/// payload contents.
///
/// `--expect-digest` is required by default; `--no-verify-digest` is an
/// opt-out that prints a warning. There is no silent TOFU.
///
/// When `expect_vta_did` is `Some(..)` and the payload is a
/// `TemplateBootstrap`, the VC + DidSigned producer assertion are
/// verified end-to-end against the pinned DID.
pub async fn run_open(
    bundle_path: PathBuf,
    expect_digest: Option<String>,
    no_verify_digest: bool,
    expect_vta_did: Option<String>,
    seed_dir: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    if no_verify_digest {
        eprintln!(
            "WARNING: --no-verify-digest disables out-of-band integrity verification.\n\
             You are trusting the producer pubkey embedded in the bundle without\n\
             any external anchor. Use only for testing."
        );
    }

    let seed_dir = resolve_seed_dir(seed_dir)?;
    // `open` shows the bundle and installs nothing, so the request seed stays
    // for whatever does install it (VTI-53).
    let (opened, secret) = vta_cli_common::sealed_consumer::open_armored_bundle_keeping_secret(
        &bundle_path,
        &seed_dir,
        expect_digest.as_deref(),
        no_verify_digest,
    )?;

    print_opened(&opened, expect_vta_did.as_deref(), !no_verify_digest)?;
    println!();
    println!(
        "The request seed was kept at {} so the bundle can still be installed.",
        secret.display()
    );
    Ok(())
}

fn print_opened(
    opened: &vta_cli_common::sealed_consumer::OpenedArmored,
    expect_vta_did: Option<&str>,
    digest_checked: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    only_tell!();
    // Checked and said before anything that the bundle says of itself.
    let checked = check_opened(opened, expect_vta_did, digest_checked)?;
    tell!("Sealed bundle opened.");
    tell!();
    for line in &checked {
        tell!("  {line}");
    }
    if !checked.is_empty() {
        tell!();
    }
    tell!("  Bundle-Id:       {}", opened.bundle_id_hex);
    tell!("  Digest (sha256): {}", opened.digest);
    tell!(
        "  Producer DID:    {}",
        shown(&opened.producer.producer_did)
    );
    tell!(
        "  Producer proof:  {}",
        shown(&format!("{:?}", opened.producer.proof))
    );
    tell!();
    match &opened.payload {
        SealedPayloadV1::AdminCredential(c) => {
            tell!("Payload: AdminCredential");
            tell!("  DID:     {}", shown(&c.did));
            tell!("  VTA DID: {}", shown(&c.vta_did));
            if let Some(ref u) = c.vta_url {
                tell!("  VTA URL: {}", shown(u));
            }
        }
        SealedPayloadV1::ContextProvision(p) => {
            tell!("Payload: ContextProvision");
            tell!(
                "  Context:   {} ({})",
                shown(&p.context_id),
                shown(&p.context_name)
            );
            tell!("  Admin DID: {}", shown(&p.admin_did));
        }
        SealedPayloadV1::DidSecrets(s) => {
            tell!("Payload: DidSecrets");
            tell!("  DID:     {}", shown(&s.did));
            tell!("  Secrets: {}", s.secrets.len());
        }
        SealedPayloadV1::AdminKeySet(keys) => {
            tell!("Payload: AdminKeySet ({} keys)", keys.len());
            for k in keys {
                tell!("  - {}", shown(&k.label));
            }
        }
        SealedPayloadV1::RawPrivateKey(k) => {
            tell!(
                "Payload: RawPrivateKey ({})",
                shown(&k.key_type.to_string())
            );
        }
        SealedPayloadV1::TemplateBootstrapKeyRoles(p) => {
            tell!("Payload: TemplateBootstrapKeyRoles");
            tell!("  Template:     {}", shown(&p.config.template_name));
            tell!("  Kind:         {}", shown(&p.config.template_kind));
            tell!(
                "  Integration:  {} (key assurance level {})",
                shown(&p.integration.did),
                p.integration.assurance_level
            );
            tell!("  Outputs:      {}", p.config.outputs.len());
            // Name every key by role: the bundle carries only operational and
            // messaging keys; the attestation and update keys stay in the VTA
            // (VTI-VTA-033), and an operator should see that before installing.
            for key in &p.integration.keys {
                tell!(
                    "    {} ({:?}) {}",
                    shown(&key.role.to_string()),
                    key.key_type,
                    shown(&key.key_id)
                );
            }
            tell!("    attestation and update keys: held by the VTA, not in this bundle");
            for (did, material) in &p.secrets {
                tell!("  {}", shown(did));
                tell!(
                    "    {} (signing, {:?})",
                    shown(&material.signing_key.slot),
                    material.signing_key.key_type
                );
                tell!(
                    "    {} (key agreement, {:?})",
                    shown(&material.ka_key.slot),
                    material.ka_key.key_type
                );
            }
            if let Some(ref u) = p.config.vta_url {
                tell!("  VTA URL:      {}", shown(u));
            }
        }
        SealedPayloadV1::TemplateBootstrapV2(p) => {
            tell!("Payload: TemplateBootstrapV2");
            tell!("  Template:     {}", shown(&p.config.template_name));
            tell!("  Kind:         {}", shown(&p.config.template_kind));
            tell!("  Secrets for:  {} DID(s)", p.secrets.len());
            tell!("  Outputs:      {}", p.config.outputs.len());
            // Name every key held, because the extra one is the whole reason
            // this variant exists — an operator should see it before
            // installing, not infer it from its absence.
            for (did, material) in &p.secrets {
                tell!("  {}", shown(did));
                tell!(
                    "    {} (signing, {:?})",
                    shown(&material.signing_key.slot),
                    material.signing_key.key_type
                );
                for extra in &material.additional_signing_keys {
                    tell!("    {} (signing, {:?})", shown(&extra.slot), extra.key_type);
                }
                tell!(
                    "    {} (key agreement, {:?})",
                    shown(&material.ka_key.slot),
                    material.ka_key.key_type
                );
            }
            if let Some(ref u) = p.config.vta_url {
                tell!("  VTA URL:      {}", shown(u));
            }
        }
        SealedPayloadV1::TemplateBootstrap(p) => {
            tell!("Payload: TemplateBootstrap");
            tell!("  Template:     {}", shown(&p.config.template_name));
            tell!("  Kind:         {}", shown(&p.config.template_kind));
            tell!("  Secrets for:  {} DID(s)", p.secrets.len());
            tell!("  Outputs:      {}", p.config.outputs.len());
            if let Some(ref u) = p.config.vta_url {
                tell!("  VTA URL:      {}", shown(u));
            }
        }
        SealedPayloadV1::AdminRotation(p) => {
            tell!("Payload: AdminRotation");
            tell!("  Admin DID:    {}", shown(&p.admin.did));
            tell!("  VTA DID:      {}", shown(&p.vta_trust.vta_did));
            if let Some(ref u) = p.vta_url {
                tell!("  VTA URL:      {}", shown(u));
            }
        }
        SealedPayloadV1::IssuedCredential(c) => {
            tell!("Payload: IssuedCredential");
            tell!("  Issuer DID: {}", shown(&c.issuer_did));
            if let Some(ref label) = c.label {
                tell!("  Label:      {}", shown(label));
            }
            let kind = if c.credential.is_string() {
                "SD-JWT-VC (compact)"
            } else {
                "W3C Data-Integrity VC"
            };
            tell!("  Format:     {kind}");
        }
        SealedPayloadV1::MessagingBridgeCredentials(b) => {
            tell!("Payload: MessagingBridgeCredentials");
            tell!("  Platform:   {}", shown(&b.platform));
            tell!("  Fields:     {}", b.fields.len());
        }
        SealedPayloadV1::SeedMnemonic(m) => {
            tell!("Payload: SeedMnemonic");
            if let Some(ref did) = m.vta_did {
                tell!("  VTA DID:    {}", shown(did));
            }
            tell!("  Words:      {}", m.mnemonic.split_whitespace().count());
            tell!(
                "  Open with `pnm bootstrap open` on the offline machine that will hold the backup."
            );
        }
        // Never print the secret or the credential, here or anywhere.
        SealedPayloadV1::ExternalSecret(b) => {
            tell!("Payload: ExternalSecret");
            tell!("  Account:    {}/{}", shown(&b.context), shown(&b.account));
        }
        SealedPayloadV1::ExternalCredential(c) => {
            tell!("Payload: ExternalCredential");
            tell!("  Expires at: {}", c.expires_at());
        }
        // `SealedPayloadV1` is `#[non_exhaustive]`: a payload kind newer than
        // this binary is opened but not described.
        _ => tell!("Payload: a kind this version of vta does not describe"),
    }
    Ok(())
}

/// What vouches for the bundle, in this program's own words. An error if the VC was to be verified
/// against `expect_vta_did` and does not verify.
fn check_opened(
    opened: &vta_cli_common::sealed_consumer::OpenedArmored,
    expect_vta_did: Option<&str>,
    digest_checked: bool,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    // A bundle carrying an attestation or update key (VTI-VTA-033) is refused,
    // never described as one that does not.
    if let SealedPayloadV1::TemplateBootstrapKeyRoles(p) = &opened.payload {
        p.integration
            .check_deliverable()
            .map_err(|refusal| format!("refusing this bundle: {}", shown(&refusal.to_string())))?;
    }
    use vta_cli_common::sealed_consumer::check_template_bundle;
    let not_verified = if digest_checked {
        "VC NOT verified — digest-only trust anchor."
    } else {
        "VC NOT verified and digest NOT checked — nothing vouches for this bundle."
    };
    let not_verified = format!("{BOLD}{YELLOW}⚠ {not_verified}{RESET}");
    let unused = match expect_vta_did {
        Some(_) => ", so --expect-vta-did was not used",
        None => "",
    };
    let mut said = match (&opened.payload, expect_vta_did) {
        (SealedPayloadV1::TemplateBootstrap(_), Some(pinned)) => {
            check_template_bundle(opened, pinned, digest_checked)
                .map_err(|e| shown(&e.to_string()))?
        }
        (SealedPayloadV1::TemplateBootstrap(_), None) => vec![
            not_verified,
            "  Re-run with --expect-vta-did <did> to verify the authorization".into(),
            "  VC + DidSigned producer assertion end-to-end.".into(),
        ],
        (
            SealedPayloadV1::TemplateBootstrapKeyRoles(_)
            | SealedPayloadV1::TemplateBootstrapV2(_)
            | SealedPayloadV1::AdminRotation(_),
            _,
        ) => vec![
            not_verified,
            format!("  This command does not verify the VC of this kind of bundle{unused}."),
        ],
        (_, Some(_)) => vec![format!(
            "{BOLD}{YELLOW}⚠ Not verified against --expect-vta-did: this kind of bundle holds no \
             authorization VC.{RESET}"
        )],
        (_, None) => Vec::new(),
    };
    let has_vc = matches!(
        opened.payload,
        SealedPayloadV1::TemplateBootstrap(_)
            | SealedPayloadV1::TemplateBootstrapV2(_)
            | SealedPayloadV1::TemplateBootstrapKeyRoles(_)
            | SealedPayloadV1::AdminRotation(_)
    );
    if !has_vc && !digest_checked {
        said.insert(
            0,
            format!("{BOLD}{YELLOW}⚠ Digest NOT checked — nothing vouches for this bundle.{RESET}"),
        );
    }
    Ok(said)
}

use vta_sdk::hex::lower as hex_lower;

/// `vta bootstrap provision-integration` — offline provisioning from
/// the VTA host.
///
/// Reads the consumer's VP-framed `BootstrapRequest` JSON, verifies the
/// proof + freshness, calls the shared
/// [`crate::operations::provision_integration`] library fn, and writes
/// the resulting armored sealed bundle.
///
/// Produces all persistent state atomically (integration DID + log,
/// minted keys, admin ACL row) as part of the library-fn execution; the
/// returned bundle is derived from that state.
#[cfg(feature = "webvh")]
#[allow(clippy::too_many_arguments)]
pub async fn run_provision_integration(
    config_path: Option<PathBuf>,
    request_path: PathBuf,
    context: Option<String>,
    create_context: bool,
    assertion: AssertionModeFlag,
    vc_validity_hours: Option<f64>,
    out_path: PathBuf,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::auth::AuthClaims;
    use crate::operations::provision_integration::{
        AssertionMode, ProvisionIntegrationParams, provision_integration,
    };
    use crate::server::build_app_state;
    use tokio::sync::watch;
    use vta_sdk::provision_integration::BootstrapRequest;

    // 1. Parse + verify the request file (VP shape).
    //
    // Verify over the JSON **exactly as it arrived in the file**, never a
    // re-serialisation of the typed struct: the holder's proof covers the
    // bytes it signed, and this crate's serde output need not reproduce
    // them. `ask.type` is the live example — a holder on vta-sdk < 0.21.11
    // signed the 0.1 `TemplateBootstrap` tag, which `verify()` would
    // re-emit as 0.2's `templateBootstrap` and then fail to verify against
    // its own signature. `verify_value` is what the DIDComm and Trust-Task
    // handlers already use, and what its own docs require of any surface
    // receiving a request from elsewhere.
    let request_json = std::fs::read_to_string(&request_path)
        .map_err(|e| format!("read {}: {e}", request_path.display()))?;
    let request_value: serde_json::Value = serde_json::from_str(&request_json)
        .map_err(|e| format!("parse BootstrapRequest (VP): {e}"))?;
    let verified = BootstrapRequest::verify_value(request_value)
        .map_err(|e| format!("verify BootstrapRequest: {e}"))?;

    // 2. Resolve target context: explicit --context overrides the
    //    request's contextHint; otherwise take the hint; otherwise fail.
    let target_context = resolve_target_context(&verified, context)?;

    // 3. Build AppState from the VTA config the same way `vta` itself
    //    does. Storage-encryption key + TEE context are None here —
    //    offline CLI use, no enclave involvement — and the restart
    //    channel is a fresh local pair the CLI never signals on.
    let app_config = load_producer_config(config_path)?;
    let cs = CliStore::open(&app_config)
        .await
        .map_err(|e| format!("{e}"))?;
    let seed_store = crate::keys::seed_store::create_seed_store(&app_config)
        .map_err(|e| format!("create seed store: {e}"))?;
    let (restart_tx, _restart_rx) = watch::channel(false);
    let state = build_app_state(
        app_config,
        &cs,
        seed_store.into(),
        None,
        restart_tx,
        crate::server::AppStateParts::default(),
    )
    .await
    .map_err(|e| format!("build app state: {e}"))?;

    // 4. Synthesize a super-admin AuthClaims. The operator running
    //    `vta bootstrap provision-integration` on the VTA host has root
    //    access to the keyspace; there is no over-the-wire authn to
    //    delegate through. Production-grade gating happens on the HTTP
    //    endpoint which extracts a real session-backed claim.
    let auth = AuthClaims::unsafe_local_cli_super_admin("provision-integration");

    // 4a. Validate the target context exists, or create it inline when
    //     the operator opted in via --create-context. Same helper
    //     drives the REST + DIDComm transport handlers — the
    //     super-admin gate inside `operations::contexts::
    //     create_context` is the authoritative auth check.
    let context_created =
        crate::operations::provision_integration::ensure_target_context_or_create(
            &state.contexts_ks,
            &state.acl_ks,
            &auth,
            &target_context,
            create_context,
        )
        .await
        .map_err(|e| format!("ensure context '{target_context}': {e}"))?;
    if context_created {
        eprintln!("Created context '{target_context}' (--create-context).");
    }

    // 5. Call the shared library fn.
    if let Some(hrs) = vc_validity_hours
        && (!hrs.is_finite() || hrs <= 0.0)
    {
        return Err(
            format!("--vc-validity-hours must be a positive finite number, got {hrs}").into(),
        );
    }
    // Positive and finite (checked above); `as` saturates a value too large.
    let vc_validity =
        vc_validity_hours.map(|hrs| std::time::Duration::from_secs((hrs * 3600.0) as u64));
    let assertion_mode = match assertion {
        AssertionModeFlag::DidSigned => AssertionMode::DidSigned,
        AssertionModeFlag::PinnedOnly => AssertionMode::PinnedOnly,
    };

    let deps = crate::operations::provision_integration::ProvisionIntegrationDeps::from(&state);
    let output = provision_integration(
        &deps,
        &auth,
        ProvisionIntegrationParams {
            origin_id: None,
            origin_task: None,
            request: verified,
            context: target_context,
            // The offline path provisions an integration into a context the
            // operator named on the command line, which is the context-scoped
            // shape. An unrestricted admin is an online ask — it has to be
            // conferred by a super-admin, and this path runs with the
            // synthesized local authority instead of one.
            admin_scope: AdminScope::Context,
            assertion_mode,
            vc_validity,
        },
    )
    .await
    .map_err(|e| format!("provision-integration: {e}"))?;
    // Its holder collects for the integration's DID, never this VTA
    // (VTI-NTF-080 item 2).
    if let Some(did) = output.summary.integration_did.as_deref() {
        crate::operations::collection::mark_provisioned(&state.collection_ks, did)
            .await
            .map_err(|e| format!("record the integration as provisioned: {e}"))?;
        #[cfg(feature = "webvh")]
        crate::operations::dids::holder_record::record_taken(
            &state.webvh_ks,
            &state.acl_ks,
            did,
            Some(&output.summary.admin_did),
            output.summary.template_kind.as_deref(),
            "provision-integration (offline)",
        )
        .await
        .map_err(|e| format!("record the integration's holder: {e}"))?;
    }

    // 6. Persist nonce-store writes + any other fjall flushes. The
    //    shared fn already committed its rows via the keyspaces; this
    //    call just forces any buffered-writes to disk before the CLI
    //    exits.
    cs.persist().await?;

    // 7. Write the armored bundle.
    std::fs::write(&out_path, output.armored.as_bytes())
        .map_err(|e| format!("write {}: {e}", out_path.display()))?;

    // 8. Print the operator summary.
    eprintln!(
        "Integration provisioned — sealed bundle written to {}",
        out_path.display()
    );
    eprintln!();
    eprintln!("  Bundle-Id:       {}", output.summary.bundle_id_hex);
    eprintln!("  Client DID:      {}", output.summary.client_did);
    if output.summary.admin_rolled_over {
        eprintln!(
            "  Admin DID:       {} (VTA-minted, rolled over from client)",
            output.summary.admin_did
        );
        if let Some(ref admin_tpl) = output.summary.admin_template_name {
            eprintln!("  Admin template:  {admin_tpl}");
        }
    } else {
        eprintln!(
            "  Admin DID:       {} (== client)",
            output.summary.admin_did
        );
    }
    if let Some(ref integration_did) = output.summary.integration_did {
        eprintln!("  Integration DID: {integration_did}");
    } else {
        eprintln!("  Integration DID: (none — admin-rotation only)");
    }
    if let (Some(name), Some(kind)) = (
        output.summary.template_name.as_deref(),
        output.summary.template_kind.as_deref(),
    ) {
        eprintln!("  Template:        {name} ({kind})");
    }
    eprintln!("  Secrets:         {}", output.summary.secret_count);
    eprintln!("  Outputs:         {}", output.summary.output_count);
    eprintln!("  SHA-256 digest:  {}", output.digest);
    eprintln!();
    eprintln!(
        "Communicate the digest to the integration's operator out-of-band so they can\n  \
         verify the bundle on first boot:\n  \
         pnm bootstrap open --bundle <file> --expect-digest {}",
        output.digest
    );

    Ok(())
}

/// Resolve which context the operator wants to provision into.
///
/// Rules:
/// - If `--context` was passed, it must either match the request's
///   `contextHint` or the request must have no hint.
/// - If `--context` was omitted, the request's hint is authoritative.
/// - If neither is present, fail with a clear error.
///
/// Silent normalization hides operator bugs — the brief is explicit on
/// this. Mismatches are rejected, not reconciled.
#[cfg(feature = "webvh")]
fn resolve_target_context(
    request: &vta_sdk::provision_integration::VerifiedBootstrapRequest,
    explicit: Option<String>,
) -> Result<String, Box<dyn std::error::Error>> {
    use vta_sdk::provision_integration::BootstrapAsk;
    let hint = match request.ask() {
        BootstrapAsk::TemplateBootstrap(ask) => ask.context_hint.clone(),
        BootstrapAsk::AdminRotation(ask) => ask.context_hint.clone(),
    };
    match (explicit, hint) {
        (Some(explicit), Some(hint)) if explicit != hint => Err(format!(
            "--context '{explicit}' does not match request contextHint '{hint}' — \
             operator and integration must agree on the context before provisioning"
        )
        .into()),
        (Some(explicit), _) => Ok(explicit),
        (None, Some(hint)) => Ok(hint),
        (None, None) => Err(
            "no context specified — pass --context <id> or have the integration's \
             BootstrapRequest include a contextHint"
                .into(),
        ),
    }
}

/// CLI-friendly enum for `--assertion` flag values.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum AssertionModeFlag {
    #[default]
    DidSigned,
    PinnedOnly,
}

impl std::str::FromStr for AssertionModeFlag {
    type Err = String;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "did-signed" | "didsigned" | "did_signed" => Ok(Self::DidSigned),
            "pinned-only" | "pinnedonly" | "pinned_only" | "pinned" => Ok(Self::PinnedOnly),
            other => Err(format!(
                "invalid --assertion value '{other}' — use 'did-signed' or 'pinned-only'"
            )),
        }
    }
}

/// `vta keys bundle` — offline equivalent of `pnm keys bundle`.
///
/// Reads the local VTA store directly (no HTTP, no running service),
/// builds a [`vta_sdk::did_secrets::DidSecretsBundle`] for the named
/// context, and seals it to the consumer's BootstrapRequest. Shared
/// emit surface with the PNM version so bundle shape + armored output
/// + banner are byte-identical.
pub async fn run_keys_bundle(
    config_path: Option<PathBuf>,
    context: String,
    recipient: Option<PathBuf>,
    recipient_did: Option<String>,
    recipient_nonce: Option<String>,
    out: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::auth::AuthClaims;
    use crate::operations::export::{ExportDeps, build_did_secrets_bundle};
    use crate::server::build_app_state;
    use tokio::sync::watch;

    let recipient = vta_cli_common::sealed_producer::resolve_recipient(
        recipient.as_deref(),
        recipient_did.as_deref(),
        recipient_nonce.as_deref(),
    )?;

    let app_config = load_producer_config(config_path)?;
    let cs = CliStore::open(&app_config)
        .await
        .map_err(|e| format!("{e}"))?;
    let seed_store = crate::keys::seed_store::create_seed_store(&app_config)
        .map_err(|e| format!("create seed store: {e}"))?;
    let (restart_tx, _restart_rx) = watch::channel(false);
    let state = build_app_state(
        app_config,
        &cs,
        seed_store.into(),
        None,
        restart_tx,
        crate::server::AppStateParts::default(),
    )
    .await
    .map_err(|e| format!("build app state: {e}"))?;

    let auth = AuthClaims::unsafe_local_cli_super_admin("keys-bundle");

    let deps = ExportDeps {
        approvers: Some(&state.approvers),
        keys_ks: &state.keys_ks,
        contexts_ks: &state.contexts_ks,
        imported_ks: &state.imported_ks,
        audit: &state.audit_sink,
        acl_ks: &state.acl_ks,
        plans_ks: &state.dids_plans_ks,
        #[cfg(feature = "webvh")]
        webvh_ks: &state.webvh_ks,
        webs_ks: &state.webs_ks,
        engine: &state.key_engine,
    };
    let bundle = build_did_secrets_bundle(
        &deps,
        &auth,
        &context,
        crate::operations::keys::ExportChannel::Local("vta-keys-bundle"),
    )
    .await?;

    vta_cli_common::sealed_producer::emit_did_secrets_bundle(
        bundle,
        &recipient,
        &context,
        out.as_deref(),
    )
    .await
}

// The `to_context_response` adapter that used to sit here is gone (#1035).
//
// It copied a `CreateContextResultBody` field-by-field into the client's
// separate `ContextResponse`, and its comment said the two were "identical on
// the wire". They were not: the client struct had no `parent`, so this silently
// dropped it and `vta contexts create --parent x` rendered the new context with
// no parent shown. Both are now one type, so the render helpers take the record
// directly and the member cannot go missing.

/// `vta contexts create` — offline equivalent of `POST /contexts`
/// (and `pnm contexts create`).
///
/// Allocates the next BIP-32 context index and writes the context
/// record directly to the local keystore. When `--admin-did` is set,
/// also writes an admin ACL entry scoped to the new context, mirroring
/// the online `pnm contexts create --admin-did` shorthand.
#[allow(clippy::too_many_arguments)]
pub async fn run_context_create(
    config_path: Option<PathBuf>,
    id: String,
    name: Option<String>,
    description: Option<String>,
    parent: Option<String>,
    admin_did: Option<String>,
    admin_label: Option<String>,
    admin_expires: Option<String>,
    admin_claim_by: Option<String>,
    admin_handoff: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::auth::AuthClaims;
    use vta_cli_common::commands::contexts::render_context_record;

    let app_config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&app_config).await?;
    let contexts_ks = cs.keyspace(crate::keyspaces::CONTEXTS)?;
    let acl_ks = cs.keyspace(crate::keyspaces::ACL)?;

    let auth = AuthClaims::unsafe_local_cli_super_admin("context-create");
    let display_name = name.unwrap_or_else(|| id.clone());

    // Everything the admin grant needs is checked before anything is written,
    // so a bad flag refuses the command rather than leaving a context created
    // and the grant half done.
    if let Some(did) = &admin_did
        && !did.starts_with("did:")
    {
        return Err(format!("--admin-did must start with `did:` (got {did:?})").into());
    }
    let admin_expires_at = match admin_expires.as_deref() {
        Some(raw) => Some(vta_cli_common::duration::duration_to_expires_at(raw)?),
        None => None,
    };
    let admin_claim_by = match admin_claim_by.as_deref() {
        Some(raw) => Some(vta_cli_common::duration::duration_to_expires_at(raw)?),
        None => None,
    };
    // `--admin-handoff --admin-expires D` (withdrawn, VTI-ACL-054 – 058) meant a
    // bootstrap window of D and a permanent long-term admin: that is now a
    // claim deadline of D and no expiry of its own.
    let (admin_claim_by, admin_expires_at) = if admin_handoff {
        eprintln!(
            "warning: --admin-handoff is deprecated (the one-time hand-off is withdrawn); read \
             as --admin-claim-by {} with no expiry. Use --admin-claim-by.",
            admin_expires.as_deref().unwrap_or_default()
        );
        (admin_expires_at, None)
    } else {
        (admin_claim_by, admin_expires_at)
    };
    if admin_handoff && admin_claim_by.is_none() {
        return Err("--admin-handoff requires --admin-expires".into());
    }
    crate::operations::acl::validate_claim_by(
        admin_claim_by,
        admin_expires_at,
        crate::auth::session::now_epoch(),
    )?;

    let record = crate::operations::contexts::create_context(
        &contexts_ks,
        &acl_ks,
        &auth,
        &id,
        display_name,
        description,
        parent,
        "vta-context-create",
    )
    .await?;
    // The context's derivation index stays allocated if this is undone: an
    // index is never handed out twice.
    cs.audit_or_undo("context.create", &record.id, Some(&record.id), || {
        crate::contexts::delete_context(&contexts_ks, &record.id)
    })
    .await?;

    // Optionally grant admin access to the supplied DID, scoped to the
    // new context. Mirrors `pnm contexts create --admin-did ...` so the
    // offline path can also do "create context + grant first admin" in
    // one shot.
    if let Some(did) = admin_did {
        // Never a DID document's key as the admin's credential (VTI-KEY-021).
        cs.refuse_a_did_documents_key(&did).await?;
        let entry = crate::acl::AclEntry::new(
            did.clone(),
            crate::acl::Role::Admin,
            format!("vta-context-create:{}", auth.did),
        )
        .with_label(admin_label)
        // Scope to the full path the operation assigned (`<parent>/<id>` nested).
        .with_contexts(vec![record.id.clone()])
        .with_expires_at(admin_expires_at)
        .with_claim_by(admin_claim_by);
        // The bytes written, so an undo removes only this entry, never one
        // changed after it.
        let written = serde_json::to_vec(&entry)?;
        // Only while the DID has no entry: an existing one (with its own roles
        // and contexts) is never replaced by this context-scoped grant.
        if crate::acl::create_acl_entry_if_absent(&acl_ks, &entry, None)
            .await?
            .is_err()
        {
            return Err(format!(
                "an ACL entry already exists for {did}; it was not changed — use \
                 `vta acl update` to add context '{}' to it",
                record.id
            )
            .into());
        }
        cs.audit_or_undo("acl.create", &did, Some(&record.id), || {
            undo_created_entry(&acl_ks, &did, written)
        })
        .await?;
        eprintln!(
            "Admin ACL entry created for {did} (context: {}).",
            record.id
        );
    }
    cs.persist().await?;

    println!("Context created:");
    render_context_record(&record);
    Ok(())
}

/// `vta contexts list` — offline equivalent of `GET /contexts`
/// (and `pnm contexts list`).
pub async fn run_context_list(
    config_path: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::auth::AuthClaims;
    use vta_cli_common::commands::contexts::render_context_list;

    let app_config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&app_config).await?;
    let contexts_ks = cs.keyspace(crate::keyspaces::CONTEXTS)?;

    let auth = AuthClaims::unsafe_local_cli_super_admin("context-list");
    let resp = crate::operations::contexts::list_contexts(&contexts_ks, &auth, "vta-contexts-list")
        .await?;

    let contexts = resp.contexts;
    render_context_list(&contexts);
    Ok(())
}

/// `vta contexts get` — offline equivalent of `GET /contexts/{id}`
/// (and `pnm contexts get`).
pub async fn run_context_get(
    config_path: Option<PathBuf>,
    id: String,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::auth::AuthClaims;
    use vta_cli_common::commands::contexts::render_context_record;

    let app_config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&app_config).await?;
    let contexts_ks = cs.keyspace(crate::keyspaces::CONTEXTS)?;

    let auth = AuthClaims::unsafe_local_cli_super_admin("context-get");
    let record =
        crate::operations::contexts::get_context_op(&contexts_ks, &auth, &id, "vta-contexts-get")
            .await?;

    render_context_record(&record);
    Ok(())
}

/// `vta contexts update` — offline equivalent of `PUT /contexts/{id}`
/// (and `pnm contexts update`).
pub async fn run_context_update(
    config_path: Option<PathBuf>,
    id: String,
    name: Option<String>,
    did: Option<String>,
    clear_did: bool,
    description: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::auth::AuthClaims;
    use crate::operations::contexts::UpdateContextParams;
    use vta_cli_common::commands::contexts::render_context_record;

    let app_config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&app_config).await?;
    let contexts_ks = cs.keyspace(crate::keyspaces::CONTEXTS)?;

    let auth = AuthClaims::unsafe_local_cli_super_admin("context-update");
    let params = UpdateContextParams {
        name,
        did,
        description,
        context_policy: None,
    };
    let mut record = crate::operations::contexts::update_context(
        &contexts_ks,
        &auth,
        &id,
        params,
        "vta-contexts-update",
    )
    .await?;
    // `update_context` only ever sets a DID; clearing is update-did's job, as
    // it is for `pnm contexts update --clear-did`.
    if clear_did {
        record = crate::operations::contexts::update_context_did(
            &contexts_ks,
            &cs.keyspace(crate::keyspaces::KEYS)?,
            &cs.keyspace(crate::keyspaces::ACL)?,
            &auth,
            &id,
            None,
            "vta-contexts-update",
        )
        .await?;
    }

    cs.persist().await?;
    println!("Context updated:");
    render_context_record(&record);
    Ok(())
}

/// `vta contexts delete` — offline equivalent of `DELETE /contexts/{id}`
/// (and `pnm contexts delete`).
pub async fn run_context_delete(
    config_path: Option<PathBuf>,
    id: String,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::auth::AuthClaims;
    use crate::operations::Keyspaces;
    use vta_cli_common::commands::contexts::{confirm_destructive, render_delete_context_preview};
    use vta_cli_common::display::{NameBook, NameSource};

    let app_config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&app_config).await?;
    let contexts_ks = cs.keyspace(crate::keyspaces::CONTEXTS)?;
    let keys_ks = cs.keyspace(crate::keyspaces::KEYS)?;
    let acl_ks = cs.keyspace(crate::keyspaces::ACL)?;
    let did_templates_ks = cs.keyspace(crate::keyspaces::DID_TEMPLATES)?;
    // Keyspace, not sink: this path hands the bundle to `Keyspaces`, which
    // carries the audit keyspace so backup export can dump it.
    let audit_ks = cs.keyspace(crate::keyspaces::AUDIT)?;
    let imported_ks = cs.keyspace(crate::keyspaces::IMPORTED_SECRETS)?;
    let memory_ks = cs.keyspace(crate::keyspaces::MEMORY)?;
    let app_state_ks = cs.keyspace(crate::keyspaces::APP_STATE)?;
    let internal_ks = cs.keyspace(crate::keyspaces::INTERNAL_KEYS)?;
    let vault_ks = cs.keyspace(crate::keyspaces::VAULT)?;
    let consent_ks = cs.keyspace(crate::keyspaces::CONSENT)?;
    let consent_approvers_ks = cs.keyspace(crate::keyspaces::CONSENT_APPROVERS)?;
    let persona_ks = cs.keyspace(crate::keyspaces::PERSONA)?;
    let pcs_engine_ks = cs.keyspace(crate::keyspaces::PCS_ENGINE)?;
    let notifications_ks = cs.keyspace(crate::keyspaces::NOTIFICATIONS)?;
    let external_accounts_ks = cs.keyspace(crate::keyspaces::EXTERNAL_ACCOUNTS)?;
    let external_secrets_ks = cs.keyspace(crate::keyspaces::EXTERNAL_SECRETS)?;
    let collection_ks = cs.keyspace(crate::keyspaces::COLLECTION)?;
    let calendar_ks = cs.keyspace(crate::keyspaces::CALENDAR)?;
    #[cfg(feature = "webvh")]
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;
    let webs_ks = cs.keyspace(crate::keyspaces::WEBS)?;

    let auth = AuthClaims::unsafe_local_cli_super_admin("context-delete");

    let preview = crate::operations::contexts::preview_delete_context(
        &contexts_ks,
        &keys_ks,
        &acl_ks,
        &did_templates_ks,
        #[cfg(feature = "webvh")]
        &webvh_ks,
        &webs_ks,
        &auth,
        &id,
        "vta-contexts-delete",
    )
    .await?;

    // Name the DIDs in the confirmation prompt from the local ACL rows. The
    // offline path is exactly as destructive as the online one, so it gets
    // the same help deciding. Best-effort — a read failure degrades to bare
    // DIDs rather than blocking the delete.
    let mut book = NameBook::new();
    if let Ok(entries) = vti_common::acl::list_acl_entries(&acl_ks).await {
        for entry in &entries {
            book.insert_opt(&entry.did, entry.label.as_deref(), NameSource::AclLabel);
        }
    }

    let has_resources = render_delete_context_preview(&id, &preview, &book);
    if has_resources && !force && !confirm_destructive("Proceed with deletion?")? {
        println!("Aborted.");
        return Ok(());
    }

    let ks = Keyspaces {
        contexts: &contexts_ks,
        keys: &keys_ks,
        acl: &acl_ks,
        did_templates: &did_templates_ks,
        audit: &audit_ks,
        imported: &imported_ks,
        memory: &memory_ks,
        app_state: &app_state_ks,
        internal: &internal_ks,
        vault: &vault_ks,
        consent: &consent_ks,
        consent_approvers: &consent_approvers_ks,
        persona: &persona_ks,
        pcs_engine: &pcs_engine_ks,
        notifications: &notifications_ks,
        external_accounts: &external_accounts_ks,
        external_secrets: &external_secrets_ks,
        collection: &collection_ks,
        calendar: &calendar_ks,
        #[cfg(feature = "webvh")]
        webvh: &webvh_ks,
        webs: &webs_ks,
    };

    // The person's HCP entries go only by the Management Client, offline as
    // online: the synthesized `cli:` caller is on no Management Client list,
    // so a subtree holding entries is refused here.
    #[cfg(feature = "hcp")]
    let hcp_stores = vta_hcp::HcpStores::open(&cs).map_err(|e| format!("hcp: {e}"))?;
    #[cfg(feature = "hcp")]
    let hcp = crate::operations::contexts::HcpContextGuard::new(
        crate::operations::hcp_one_store::OneStore::new(
            memory_ks.clone(),
            crate::operations::app_state::NamespaceLocks::default(),
            &hcp_stores,
        ),
        &hcp_stores,
        app_config.hcp.management_client.as_deref(),
    );

    // Assigned by whichever arm below compiles, so neither build carries a
    // dead initialiser (CI runs clippy with `-D warnings`).
    let orphans: Vec<String>;
    let secrets_left;

    // The offline delete takes the subtree's DIDs off their hosting servers
    // exactly as the online one does. An operator reaching for the break-glass
    // CLI is the last person who should be left with DIDs that still resolve
    // for a context that no longer exists — the same reasoning, in the same
    // words, as the offline `webvh_cli` delete.
    #[cfg(feature = "webvh")]
    {
        use std::sync::Arc;

        let sessions_ks = cs.keyspace(crate::keyspaces::SESSIONS)?;
        let issued_credentials_ks = cs.keyspace(crate::keyspaces::ISSUED_CREDENTIALS)?;
        let plans_ks = cs.keyspace(crate::keyspaces::DIDS_PLANS)?;
        let audit_sink: vta_audit::SharedAuditSink =
            vta_audit::shared_keyspace_sink(audit_ks.clone());
        let seed_store: Arc<dyn crate::keys::seed_store::SeedStore> =
            Arc::from(crate::keys::seed_store::create_seed_store(&app_config)?);
        let did_resolver = vta_sdk::resolver::shared_did_resolver_from_env().await?;
        let no_bridge: Arc<crate::didcomm_bridge::DIDCommBridge> =
            Arc::new(crate::didcomm_bridge::DIDCommBridge::placeholder());
        let deps = crate::operations::did_webvh::WebvhDeps {
            approvers: None,
            acl_ks: Some(&acl_ks),
            delete_cascade: Some(crate::operations::did_webvh::DeleteCascadeDeps {
                acl_ks: &acl_ks,
                sessions_ks: &sessions_ks,
                issued_credentials_ks: &issued_credentials_ks,
                internal_ks: &internal_ks,
            }),
            keys_ks: &keys_ks,
            imported_ks: &imported_ks,
            contexts_ks: &contexts_ks,
            webvh_ks: &webvh_ks,
            plans_ks: &plans_ks,
            webs_ks: Some(&webs_ks),
            audit: &audit_sink,
            key_engine: &crate::keys::engine::KeyEngine::new(seed_store.clone()),
            did_resolver: &did_resolver,
            didcomm_bridge: &no_bridge,
            // Offline: no mediator session at all, so the seam is left with
            // REST. Same as `webvh_cli`.
            #[cfg(feature = "tsp")]
            tsp: None,
        };
        let cleanup = crate::operations::contexts::ContextDidCleanup {
            deps: &deps,
            vta_did: app_config.vta_did.as_deref(),
            // The break-glass path keeps the 1.0 contract it always had, and
            // prints every orphan below.
            host_copies: crate::operations::contexts::HostCopies::ReportAfter,
            // Offline: no hosting client, so a did:webs in the subtree is an
            // unconfirmed host copy, reported rather than dropped unseen.
            #[cfg(feature = "webs")]
            webs: None,
        };
        let result = crate::operations::contexts::delete_context_reporting(
            &ks,
            &auth,
            &id,
            true,
            "vta-contexts-delete",
            Some(&cleanup),
            #[cfg(feature = "hcp")]
            &hcp,
        )
        .await?;
        orphans = result.body.daemon_cleanup_errors;
        secrets_left = result.secrets_left;
    }
    #[cfg(not(feature = "webvh"))]
    {
        secrets_left = crate::operations::contexts::delete_context_reporting(
            &ks,
            &auth,
            &id,
            true,
            "vta-contexts-delete",
            #[cfg(feature = "hcp")]
            &hcp,
        )
        .await?
        .secrets_left;
        // No webvh in this build, so no host copy could have been left behind.
        orphans = Vec::new();
    }

    cs.persist().await?;
    println!("Context deleted: {id}");
    // The break-glass path reports the partial success the online one does.
    // An operator who reached for the offline CLI is the least likely to have
    // another channel telling them a DID is still being served.
    if !orphans.is_empty() {
        eprintln!(
            "\nwarning: {} DID(s) may still resolve — their hosting server did not confirm \
             removal of the published log. Clean these up out-of-band:",
            orphans.len()
        );
        for line in &orphans {
            eprintln!("  - {line}");
        }
    }
    if !secrets_left.is_empty() {
        eprintln!("\nwarning: the stored secrets of these deleted keys were NOT destroyed:");
        for left in &secrets_left {
            eprintln!("  - {}: {}", left.key_id.escape_debug(), left.reason);
        }
        eprintln!("`vta keys check` lists what is still stored.");
    }
    Ok(())
}

/// `vta context reprovision` — offline equivalent of
/// `pnm contexts reprovision`.
///
/// The DID's operational keys (signing, KA, any pre-rotation) are
/// auto-included — the operator does not need to enumerate them. The admin
/// identity is chosen by `opts.admin`, as online; by default the first when
/// the request declares it can take a grant up, else the second:
///
/// - **The recipient's own request key** (`--grant`): its `did:key` gets an
///   admin entry in exactly this context whose claim deadline (`claimBy`)
///   is 24 hours away (or `--admin-expires`; VTI-CLT-014), and the bundle is
///   a `ContextAdminGrant` carrying no admin private key (VTI-CLT-001/002).
///   The recipient rotates it onto a long-term key with `pnm bootstrap open
///   --out` (`acl/swap-key`, VTI-CLT-025).
/// - **`--mint-admin-key`**: a key minted in this process, never in the
///   keystore, its secret sealed into the bundle.
/// - **`--admin-key <id>`**: an existing keystore entry, exported. Refused
///   when it names a verification method of a DID (VTI-KEY-021).
pub async fn run_context_reprovision(
    config_path: Option<PathBuf>,
    id: String,
    opts: vta_cli_common::commands::contexts::ReprovisionOptions,
    recipient: vta_cli_common::sealed_producer::SealedRecipient,
    out: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::acl::{AclEntry, Role};
    use crate::auth::AuthClaims;
    use crate::operations::export::{
        ContextReprovisionInputs, ExportDeps, build_context_provision_bundle,
        build_context_provision_bundle_with_credential, gather_context_did_material,
    };
    use crate::server::build_app_state;
    use tokio::sync::watch;
    use vta_cli_common::commands::contexts::{
        PreviousDecision, REPROVISION_PROVISIONAL_SECS, ReprovisionAdmin, is_reprovision_admin,
        reprovision_label,
    };

    let app_config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&app_config)
        .await
        .map_err(|e| format!("{e}"))?;
    let vta_did = app_config
        .vta_did
        .clone()
        .ok_or("VTA DID not configured — run `vta setup` or set vta_did in config")?;
    let vta_url = app_config.public_url.clone();
    let seed_store = crate::keys::seed_store::create_seed_store(&app_config)
        .map_err(|e| format!("create seed store: {e}"))?;
    let (restart_tx, _restart_rx) = watch::channel(false);
    let state = build_app_state(
        app_config,
        &cs,
        seed_store.into(),
        None,
        restart_tx,
        crate::server::AppStateParts::default(),
    )
    .await
    .map_err(|e| format!("build app state: {e}"))?;

    let auth = AuthClaims::unsafe_local_cli_super_admin("context-reprovision");

    let deps = ExportDeps {
        approvers: Some(&state.approvers),
        keys_ks: &state.keys_ks,
        contexts_ks: &state.contexts_ks,
        imported_ks: &state.imported_ks,
        audit: &state.audit_sink,
        acl_ks: &state.acl_ks,
        plans_ks: &state.dids_plans_ks,
        #[cfg(feature = "webvh")]
        webvh_ks: &state.webvh_ks,
        webs_ks: &state.webs_ks,
        engine: &state.key_engine,
    };

    #[cfg(feature = "webvh")]
    for key in crate::operations::export::listed_not_in_force(&deps, &id).await? {
        eprintln!(
            "WARNING: this bundle will NOT contain {key}. The DID's document lists that key, but \
             the host has not confirmed the entry that adds it, so it is not in force. Start the \
             VTA, publish the entry (docs/02-vta/did-webvh-update.md), and reprovision again.",
            key = vti_common::terminal::shown(&key)
        );
    }

    // Earlier reprovisions' admin entries for this context: an admin acting
    // in exactly this context, labelled by a reprovision. Read through the
    // entry's act scope, never its context list's emptiness. The offline
    // caller has no entry of its own.
    let previous: Vec<(String, Option<String>)> = crate::acl::list_acl_entries(&state.acl_ks)
        .await?
        .into_iter()
        .filter(|e| {
            is_reprovision_admin(
                e.role == Role::Admin,
                &e.act_scope(),
                e.label.as_deref(),
                &id,
            )
        })
        .map(|e| (e.did, e.label))
        .collect();
    let decision = if previous.is_empty() {
        PreviousDecision::Keep
    } else {
        match opts
            .previous
            .decide(std::io::IsTerminal::is_terminal(&std::io::stdin()))
        {
            PreviousDecision::Ask => {
                if vta_cli_common::commands::contexts::ask_revoke_previous(&id, &previous)? {
                    PreviousDecision::Revoke
                } else {
                    PreviousDecision::Keep
                }
            }
            d => d,
        }
    };

    let label = reprovision_label(opts.admin_label.as_deref());
    // Build and seal the bundle before anything is written: every read is
    // done and the seal is local, so a failure up to here leaves the store as
    // it was (R2.1). Then the entry to write, if there is none yet.
    let resolved = opts
        .admin
        .clone()
        .resolve_for(recipient.accepts_admin_grant, "vta")?;
    if resolved != ReprovisionAdmin::RecipientKey && opts.admin_expires_at.is_some() {
        eprintln!("--admin-expires is ignored: no provisional entry is written for a minted key.");
    }
    let (sealed, admin_did, entry) = match resolved {
        ReprovisionAdmin::RecipientKey => {
            let admin_did = recipient.client_did.clone();
            // The request key becomes an ACL subject: never a DID document's
            // key this VTA holds (VTI-KEY-021).
            crate::operations::acl_subject::refuse_a_did_documents_key(
                &state.keys_ks,
                &state.audit_sink,
                &auth.did,
                &admin_did,
                "vta-context-reprovision",
            )
            .await?;
            let expires_at = opts.admin_expires_at.unwrap_or_else(|| {
                crate::auth::session::now_epoch() + REPROVISION_PROVISIONAL_SECS
            });
            let (context_name, did) =
                gather_context_did_material(&deps, &auth, &id, "vta-context-reprovision").await?;
            let bundle = vta_sdk::context_provision::ContextAdminGrantBundle::new(
                id.clone(),
                context_name,
                vta_did.clone(),
                admin_did.clone(),
                expires_at,
            )
            .with_vta_url(vta_url.clone())
            .with_label(Some(label.clone()))
            .with_did(did);
            let sealed =
                vta_cli_common::sealed_producer::seal_context_admin_grant(bundle, &recipient)
                    .await?;
            // A bootstrap entry (VTI-CLT-014), granted by this break-glass
            // authority: an administrator of this context whose claim window
            // closes at `expires_at`, and which — once the recipient rotates
            // it onto its own long-term key with `acl/swap-key` — stands with
            // no expiry, as the withdrawn hand-off's successor did.
            let entry = AclEntry::new(admin_did.clone(), Role::Admin, auth.did.clone())
                .with_contexts(vec![id.clone()])
                .with_label(Some(label.clone()))
                .with_claim_by(Some(expires_at));
            (sealed, admin_did, Some(entry))
        }
        ReprovisionAdmin::MintLocally => {
            // Minted here, in this process, as `pnm contexts reprovision
            // --mint-admin-key` does (VTI-CLT-001): no key record is written,
            // so the VTA keeps no copy it could derive or export again
            // (VTI-CLT-002), and the secret leaves only sealed to the
            // recipient.
            let (credential, admin_did) = vta_cli_common::local_keygen::generate_admin_did_key(
                vta_did.clone(),
                vta_url.clone(),
            );
            eprintln!("Minted a new admin key locally: {admin_did}");
            let bundle = build_context_provision_bundle_with_credential(
                &deps,
                &auth,
                id.clone(),
                credential,
                admin_did.clone(),
                &vta_did,
                vta_url.as_deref(),
                "vta-context-reprovision",
            )
            .await?;
            let sealed =
                vta_cli_common::sealed_producer::seal_context_provision_bundle(bundle, &recipient)
                    .await?;
            let entry = AclEntry::new(admin_did.clone(), Role::Admin, auth.did.clone())
                .with_contexts(vec![id.clone()])
                .with_label(Some(label.clone()));
            (sealed, admin_did, Some(entry))
        }
        ReprovisionAdmin::ExistingKey(kid) => {
            let kid = kid.ok_or(
                "`vta contexts reprovision --admin-key` needs a key id offline; list them with \
                 `vta keys list --context <id>`",
            )?;
            // Never a DID's verification-method key (VTI-KEY-021).
            vta_cli_common::commands::contexts::refuse_foreign_did_admin_key("vta", &id, &kid)?;
            // The shape check reads the id; the key's recorded purpose is what
            // settles it, a DID's key renamed to a bare name included.
            if let Some(record) = state
                .keys_ks
                .get::<crate::keys::KeyRecord>(crate::keys::store_key(&kid))
                .await?
            {
                crate::operations::acl_subject::refuse_a_did_documents_key(
                    &state.keys_ks,
                    &state.audit_sink,
                    &auth.did,
                    &format!("did:key:{}", record.public_key),
                    "vta-context-reprovision",
                )
                .await?;
            }
            let bundle = build_context_provision_bundle(
                &deps,
                &auth,
                ContextReprovisionInputs {
                    context_id: id.clone(),
                    key_id: kid,
                },
                &vta_did,
                vta_url.as_deref(),
                "vta-context-reprovision",
            )
            .await?;
            let admin_did = bundle.admin_did.clone();
            let sealed =
                vta_cli_common::sealed_producer::seal_context_provision_bundle(bundle, &recipient)
                    .await?;
            // An entry for an existing key keeps no reprovision label: it
            // was not created to be superseded.
            let entry = AclEntry::new(admin_did.clone(), Role::Admin, auth.did.clone())
                .with_contexts(vec![id.clone()]);
            (sealed, admin_did, Some(entry))
        }
        other => return Err(format!("admin source {other:?} is not supported offline").into()),
    };
    let recipient_key = sealed.provisional_until.is_some();

    // Ensure the admin DID has an ACL entry for this context. Conditional: an
    // entry written for this DID meanwhile is kept as it is, the same as one
    // that existed before.
    let existing = crate::acl::get_acl_entry(&state.acl_ks, &admin_did).await?;
    if existing.is_some() && recipient_key {
        return Err(format!(
            "the recipient's request key {admin_did} already has an ACL entry, so it was not \
             enrolled again and nothing was written. A bootstrap request key is single-use: ask \
             the recipient for a fresh `pnm bootstrap request`, or, to reuse this one, remove \
             its entry first:\n\n  vta acl delete {admin_did}"
        )
        .into());
    }
    let created = match (existing, entry) {
        (None, Some(entry)) => {
            let entry =
                entry.with_created_at(affinidi_time::unix_seconds(affinidi_time::now()) as u64);
            let written = serde_json::to_vec(&entry)?;
            crate::acl::create_acl_entry_if_absent(&state.acl_ks, &entry, None)
                .await?
                .is_ok()
                .then_some(written)
        }
        _ => None,
    };
    if let Some(ref written) = created {
        // The state's own sink, not the CLI store's: the exports above wrote
        // through it, and a second chained sink would start from a stale head.
        if let Err(audit) = vta_audit::record(
            &state.audit_sink,
            "acl.create",
            crate::cli_store::BREAK_GLASS_ACTOR,
            Some(&admin_did),
            "success",
            Some(crate::cli_store::BREAK_GLASS_CHANNEL),
            Some(&id),
        )
        .await
        {
            undo_created_entry(&state.acl_ks, &admin_did, written.clone())
                .await
                .map_err(|undo| {
                    format!(
                        "acl.create on {admin_did}: its audit row could not be written ({audit}), \
                         and undoing the write failed ({undo}). The change is in the store \
                         without a row; inspect it before starting the VTA."
                    )
                })?;
            cs.persist().await?;
            return Err(format!(
                "acl.create on {admin_did} was undone: its audit row could not be written \
                 ({audit}). Nothing changed; no bundle was produced."
            )
            .into());
        }
        cs.persist().await?;
        if recipient_key {
            eprintln!(
                "Enrolled the recipient's request key {admin_did} as a provisional admin of \
                 context '{id}'"
            );
        } else {
            eprintln!("Created ACL entry for {admin_did} in context '{id}'");
        }
    }

    let emitted = vta_cli_common::sealed_producer::emit_sealed_context_provision(
        &sealed,
        &recipient,
        out.as_deref(),
    );
    if let Err(e) = emitted {
        // The entry just written is for a bundle that was not handed out:
        // take it back out, audited like any other offline delete.
        if let Some(written) = created {
            withdraw_unissued_admin_entry(&state, &cs, &id, &admin_did, written).await;
        }
        return Err(e);
    }
    if recipient_key {
        eprintln!();
        eprintln!(
            "The recipient takes the grant up, before it lapses, with `pnm bootstrap open \
             --bundle <file> --expect-digest {} --out <credential.json>` once the VTA is \
             running and reachable at its public URL.",
            sealed.sealed.digest
        );
        eprintln!(
            "Confirm {admin_did} with the recipient over a channel other than the one that \
             carried their request (VTI-CLT-015)."
        );
    }

    // Earlier reprovisions' entries, now that the new bundle is out — only
    // when this run created an entry.
    let previous: Vec<_> = previous
        .into_iter()
        .filter(|(did, _)| *did != admin_did)
        .collect();
    if decision == PreviousDecision::Revoke && created.is_some() {
        revoke_previous_offline(&state, &cs, &id, &previous).await;
    } else {
        vta_cli_common::commands::contexts::print_kept_previous("vta", &id, &previous);
    }
    Ok(())
}

/// Delete earlier reprovisions' admin entries, each audited as `acl.delete`
/// before it is persisted. One that cannot be removed is reported with the
/// command that removes it; the reprovision itself has already succeeded.
async fn revoke_previous_offline(
    state: &crate::server::AppState,
    cs: &CliStore,
    context_id: &str,
    previous: &[(String, Option<String>)],
) {
    for (did, _) in previous {
        let written = match vti_common::acl::get_acl_entry_with_bytes(&state.acl_ks, did).await {
            Ok(Some((_, bytes))) => bytes,
            Ok(None) => continue,
            Err(e) => {
                eprintln!(
                    "Could not read the earlier admin entry for {did} ({e}). Revoke it with:\n  vta acl delete {did}",
                    e = vti_common::terminal::shown(&e.to_string())
                );
                continue;
            }
        };
        if let Err(e) = undo_created_entry(&state.acl_ks, did, written).await {
            eprintln!(
                "Could not revoke the earlier admin entry for {did} ({e}). Revoke it with:\n  vta acl delete {did}",
                e = vti_common::terminal::shown(&e.to_string())
            );
            continue;
        }
        if let Err(e) = vta_audit::record_with_detail(
            &state.audit_sink,
            "acl.delete",
            crate::cli_store::BREAK_GLASS_ACTOR,
            Some(did),
            "success",
            Some(crate::cli_store::BREAK_GLASS_CHANNEL),
            Some(context_id),
            Some("superseded by a reprovision of the context"),
        )
        .await
        {
            eprintln!(
                "Revoked the earlier admin entry for {did}, but its audit row failed ({e}).",
                e = vti_common::terminal::shown(&e.to_string())
            );
        }
        match cs.persist().await {
            Ok(()) => eprintln!("Revoked the earlier admin entry for {did}."),
            Err(e) => eprintln!(
                "The revocation of {did} was not persisted ({e}). Revoke it with:\n  vta acl delete {did}",
                e = vti_common::terminal::shown(&e.to_string())
            ),
        }
    }
}

/// Remove the admin entry `vta contexts reprovision` wrote for a key it
/// minted, after the bundle carrying that key could not be emitted. Reports,
/// rather than fails, when it cannot: the entry's key was never handed out,
/// so it is inert, and the operator is given the command that removes it.
async fn withdraw_unissued_admin_entry(
    state: &crate::server::AppState,
    cs: &CliStore,
    context_id: &str,
    admin_did: &str,
    written: Vec<u8>,
) {
    if let Err(e) = undo_created_entry(&state.acl_ks, admin_did, written).await {
        eprintln!(
            "The admin entry for {admin_did} could not be removed ({e}). Its key was never handed out, so nobody can use it. Remove it with:\n\n  vta acl delete {admin_did}",
            e = vti_common::terminal::shown(&e.to_string())
        );
        return;
    }
    if let Err(e) = vta_audit::record(
        &state.audit_sink,
        "acl.delete",
        crate::cli_store::BREAK_GLASS_ACTOR,
        Some(admin_did),
        "success",
        Some(crate::cli_store::BREAK_GLASS_CHANNEL),
        Some(context_id),
    )
    .await
    {
        eprintln!(
            "Removed the admin entry for {admin_did}, but its audit row failed ({e}).",
            e = vti_common::terminal::shown(&e.to_string())
        );
    }
    match cs.persist().await {
        Ok(()) => eprintln!("Removed the admin entry for {admin_did}; nothing was left behind."),
        Err(e) => {
            eprintln!(
                "The removal of {admin_did}'s admin entry was not persisted ({e}). Its key was never handed out, so nobody can use it. Remove it with:\n\n  vta acl delete {admin_did}",
                e = vti_common::terminal::shown(&e.to_string())
            )
        }
    }
}

/// Undo an ACL create whose audit row could not be written: remove the entry
/// only while it is still the one this command wrote. An entry changed since
/// is left as it is and reported, so an undo never deletes someone else's edit.
async fn undo_created_entry(
    acl: &vti_common::store::KeyspaceHandle,
    did: &str,
    written: Vec<u8>,
) -> Result<(), vti_common::error::AppError> {
    if crate::acl::delete_acl_entry_if_unchanged(acl, did, written, None).await? {
        Ok(())
    } else {
        Err(vti_common::error::AppError::Conflict(format!(
            "the ACL entry for {did} changed after it was written; it was left as it is"
        )))
    }
}

#[cfg(test)]
mod floor_tests {
    use super::run_seal;
    use vta_sdk::sealed_transfer::{BootstrapRequest, generate_ed25519_keypair};

    /// An offline seal honours the config's sealed-transfer floor, refusing a
    /// v1 request before it reads the payload or unlocks the store.
    #[tokio::test]
    async fn offline_seal_refuses_a_request_below_the_configured_floor() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        std::fs::write(
            &config_path,
            format!(
                "[store]\ndata_dir = \"{}\"\n\n[crypto]\nmin_sealed_transfer_version = 2\n",
                dir.path().join("data").display()
            ),
        )
        .unwrap();
        let (_seed, public) = generate_ed25519_keypair();
        let request_path = dir.path().join("request.json");
        std::fs::write(
            &request_path,
            serde_json::to_string(&BootstrapRequest::new(public, [7u8; 16], None)).unwrap(),
        )
        .unwrap();

        let err = run_seal(
            Some(config_path),
            request_path,
            dir.path().join("absent-payload.json"),
            dir.path().join("bundle.armor"),
        )
        .await
        .unwrap_err();
        assert!(err.to_string().contains("minimum"), "{err}");
        assert!(!dir.path().join("bundle.armor").exists());
    }
}

#[cfg(test)]
mod tests {
    use super::parse_var;
    use serde_json::Value;

    #[cfg(feature = "webvh")]
    use crate::auth::AuthClaims;
    #[cfg(feature = "webvh")]
    use crate::contexts::get_context;
    #[cfg(feature = "webvh")]
    use crate::operations::provision_integration::ensure_target_context_or_create;
    #[cfg(feature = "webvh")]
    use crate::store::Store;
    #[cfg(feature = "webvh")]
    use vti_common::config::StoreConfig;

    /// Open a tempdir-backed `Store` and return the `contexts` keyspace
    /// handle. The tempdir is held in the returned guard so it lives as
    /// long as the test needs the store.
    #[cfg(feature = "webvh")]
    fn open_test_contexts_keyspace() -> (tempfile::TempDir, Store, crate::store::KeyspaceHandle) {
        let dir = tempfile::tempdir().expect("tempdir");
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("open store")
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let ks = store
            .keyspace(crate::keyspaces::CONTEXTS)
            .expect("contexts keyspace");
        (dir, store, ks)
    }

    fn opened(v: &Value) -> vta_cli_common::sealed_consumer::OpenedArmored {
        vta_cli_common::sealed_consumer::OpenedArmored {
            payload: serde_json::from_value(v["payload"].clone()).unwrap(),
            producer: vta_sdk::sealed_transfer::ProducerAssertion {
                producer_did: v["producer"].as_str().unwrap().into(),
                proof: vta_sdk::sealed_transfer::AssertionProof::PinnedOnly,
            },
            bundle_id: [0; 16],
            bundle_id_hex: "00".into(),
            digest: "ab".into(),
            client_x25519_pub: [0; 32],
            kem_key: None,
            ml_kem_1024_key: None,
        }
    }

    fn template_bundle() -> vta_sdk::sealed_transfer::TemplateBootstrapPayload {
        serde_json::from_value(serde_json::json!({
            "authorization": {}, "secrets": {},
            "config": {
                "template_name": "didcomm-mediator", "template_kind": "mediator",
                "did_document": {}, "outputs": [], "vta_url": "https://vta.example.com",
                "vta_trust": { "vta_did": "did:webvh:QmA:vta.example.com", "vta_did_document": {} },
            },
        }))
        .unwrap()
    }

    #[test]
    fn what_a_bundle_says_stays_in_its_place() {
        use vta_sdk::sealed_transfer::SealedPayloadV1;
        let payload = SealedPayloadV1::TemplateBootstrap(Box::new(template_bundle()));
        let mut values = serde_json::json!({
            "producer": "did:key:z6MkA", "template_name": "didcomm-mediator",
            "template_kind": "mediator", "vta_url": "https://vta.example.com",
        });
        values["did"] = "did:webvh:QmB:mediator.example.com".into();
        vta_cli_common::test_support::stays_in_its_place(&values, |v| {
            let is = |k: &str| v[k].as_str().unwrap().to_string();
            let mut bundle = opened(&serde_json::json!({
                "payload": serde_json::to_value(&payload).unwrap(), "producer": is("producer"),
            }));
            if let SealedPayloadV1::TemplateBootstrap(p) = &mut bundle.payload {
                p.config.template_name = is("template_name");
                p.config.template_kind = is("template_kind");
                p.config.vta_url = Some(is("vta_url"));
            }
            super::print_opened(&bundle, None, true).unwrap();
            let bundle = opened(&serde_json::json!({
                "payload": { "did_secrets": { "did": is("did"), "secrets": [] } },
                "producer": is("producer"),
            }));
            super::print_opened(&bundle, None, true).unwrap();
        });
    }

    #[test]
    fn what_was_checked_is_said_before_what_the_bundle_says() {
        use vta_cli_common::render::overheard;
        use vta_sdk::sealed_transfer::SealedPayloadV1;
        let payload = SealedPayloadV1::TemplateBootstrap(Box::new(template_bundle()));
        let bundle = opened(&serde_json::json!({
            "payload": serde_json::to_value(&payload).unwrap(), "producer": "did:key:z6MkA",
        }));
        for (digest_checked, words) in [(true, "digest-only"), (false, "digest NOT checked")] {
            let said = overheard(|| super::print_opened(&bundle, None, digest_checked).unwrap());
            let at = said.find("VC NOT verified").expect("the result is shown");
            assert!(said.contains(words), "{said}");
            assert!(at < said.find("did:key:z6MkA").unwrap(), "{said}");
            assert!(at < said.find("didcomm-mediator").unwrap(), "{said}");
        }
        // One that does not verify shows nothing of the bundle.
        let mut refused = false;
        let said = overheard(|| {
            refused =
                super::print_opened(&bundle, Some("did:webvh:QmC:other.example"), true).is_err();
        });
        assert!(refused && said.is_empty(), "{said}");
    }

    #[tokio::test]
    async fn a_template_bundle_is_judged_by_the_pinned_vta() {
        vta_cli_common::test_bundles::check_open(|bundle, digest_checked, vta| {
            let mut refusal = None;
            let said = vta_cli_common::render::overheard(|| {
                refusal = super::print_opened(bundle, Some(vta), digest_checked)
                    .err()
                    .map(|e| e.to_string());
            });
            (said, refusal)
        })
        .await;
    }

    #[test]
    fn what_was_not_checked_is_said() {
        let bundle = opened(&serde_json::json!({
            "payload": { "did_secrets": { "did": "did:key:z6MkB", "secrets": [] } },
            "producer": "did:key:z6MkA",
        }));
        let said = vta_cli_common::render::overheard(|| {
            super::print_opened(&bundle, Some("did:key:z6MkC"), true).unwrap();
        });
        let unchecked = vta_cli_common::render::overheard(|| {
            super::print_opened(&bundle, None, false).unwrap();
        });
        assert!(unchecked.contains("Digest NOT checked"), "{unchecked}");
        assert!(
            said.contains("Not verified against --expect-vta-did"),
            "{said}"
        );
    }

    #[test]
    fn parse_var_plain_string() {
        let (k, v) = parse_var("URL=https://mediator.example.com").unwrap();
        assert_eq!(k, "URL");
        assert_eq!(v, Value::String("https://mediator.example.com".into()));
    }

    #[test]
    fn parse_var_quoted_string_is_json() {
        let (k, v) = parse_var(r#"LABEL="hello world""#).unwrap();
        assert_eq!(k, "LABEL");
        assert_eq!(v, Value::String("hello world".into()));
    }

    #[test]
    fn parse_var_number_is_json() {
        let (k, v) = parse_var("COUNT=42").unwrap();
        assert_eq!(k, "COUNT");
        assert_eq!(v, Value::Number(42.into()));
    }

    #[test]
    fn parse_var_bool_is_json() {
        let (_, v) = parse_var("ENABLED=true").unwrap();
        assert_eq!(v, Value::Bool(true));
    }

    #[test]
    fn parse_var_array_is_json() {
        let (_, v) = parse_var(r#"ROUTING_KEYS=["did:key:z1"]"#).unwrap();
        assert!(v.is_array());
        assert_eq!(v.as_array().unwrap().len(), 1);
    }

    #[test]
    fn parse_var_value_may_contain_equals() {
        // URLs with query strings include '=' — the first '=' is the
        // delimiter, rest of the string is the value.
        let (k, v) = parse_var("URL=https://m.example.com?x=1&y=2").unwrap();
        assert_eq!(k, "URL");
        assert_eq!(v, Value::String("https://m.example.com?x=1&y=2".into()));
    }

    #[test]
    fn parse_var_missing_equals_errors() {
        let err = parse_var("LONELY").unwrap_err();
        assert!(err.to_string().contains("KEY=VALUE"));
    }

    #[test]
    fn parse_var_empty_key_errors() {
        let err = parse_var("=value").unwrap_err();
        assert!(err.to_string().contains("empty key"));
    }

    /// Negative case for the operator UX fix: when the operator pastes a
    /// generated `vta bootstrap provision-integration` command without
    /// `--create-context` and the target context doesn't exist yet, the
    /// CLI must fail with an error that names the missing flag (so the
    /// fix is "obvious paste-and-go", not "search the docs"). Reproduces
    /// the failure mode reported by an operator who ran a wizard-
    /// generated command against a fresh VTA.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn ensure_target_context_or_create_returns_actionable_error_when_missing() {
        let (_dir, _store, contexts_ks) = open_test_contexts_keyspace();
        let auth = AuthClaims::unsafe_local_cli_super_admin("test");

        let err = ensure_target_context_or_create(
            &contexts_ks,
            &_store.keyspace(crate::keyspaces::ACL).unwrap(),
            &auth,
            "missing-ctx",
            false,
        )
        .await
        .expect_err("missing context with create_context=false must error");

        let msg = err.to_string();
        assert!(
            msg.contains("--create-context"),
            "error must name --create-context flag, got: {msg}"
        );
        assert!(
            msg.contains("missing-ctx"),
            "error must name the missing context, got: {msg}"
        );
        // Belt-and-suspenders: the context is still absent — the helper
        // must not have created anything as a side effect of the failure.
        assert!(
            get_context(&contexts_ks, "missing-ctx")
                .await
                .unwrap()
                .is_none(),
            "context must remain absent after the negative path"
        );
    }

    /// Positive case for the same fix: when `--create-context` is set,
    /// the helper creates the missing context inline and returns Ok.
    /// The context exists in the keyspace afterwards, ready for the
    /// downstream `provision_integration` library call.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn ensure_target_context_or_create_creates_context_when_flag_set() {
        let (_dir, _store, contexts_ks) = open_test_contexts_keyspace();
        let auth = AuthClaims::unsafe_local_cli_super_admin("test");

        ensure_target_context_or_create(
            &contexts_ks,
            &_store.keyspace(crate::keyspaces::ACL).unwrap(),
            &auth,
            "fresh-ctx",
            true,
        )
        .await
        .expect("create_context=true must succeed against a missing context");

        let record = get_context(&contexts_ks, "fresh-ctx")
            .await
            .unwrap()
            .expect("context must exist after create_context=true");
        assert_eq!(record.id, "fresh-ctx");
    }

    /// Idempotence: when the context already exists, the helper is a
    /// no-op regardless of the `create_context` flag — provisioning
    /// proceeds normally.
    #[cfg(feature = "webvh")]
    #[tokio::test]
    async fn ensure_target_context_or_create_is_idempotent_when_context_exists() {
        let (_dir, _store, contexts_ks) = open_test_contexts_keyspace();
        let auth = AuthClaims::unsafe_local_cli_super_admin("test");

        crate::operations::contexts::create_context(
            &contexts_ks,
            &_store.keyspace(crate::keyspaces::ACL).unwrap(),
            &auth,
            "existing-ctx",
            "existing-ctx".into(),
            None,
            None,
            "test-setup",
        )
        .await
        .expect("seed existing context");

        // create_context=false should still succeed because the context
        // is already there.
        ensure_target_context_or_create(
            &contexts_ks,
            &_store.keyspace(crate::keyspaces::ACL).unwrap(),
            &auth,
            "existing-ctx",
            false,
        )
        .await
        .expect("existing context with create_context=false must be a no-op");

        // create_context=true must also succeed — it doesn't try to
        // re-create when the row is already present.
        ensure_target_context_or_create(
            &contexts_ks,
            &_store.keyspace(crate::keyspaces::ACL).unwrap(),
            &auth,
            "existing-ctx",
            true,
        )
        .await
        .expect("existing context with create_context=true must be a no-op");
    }
}
