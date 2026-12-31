//! `pnm bootstrap` — sealed-transfer consumer commands.
//!
//! Thin pnm-side wrapper over `vta_cli_common::sealed_consumer`. The shared
//! crate owns the seed-file conventions (`<config_dir>/bootstrap-secrets/<bundle_id>.key`,
//! 0600 on Unix, owner-only DACL on Windows), the armor-decode/HPKE-open
//! pipeline, and the `--no-verify-digest` warning text. This module only
//! adds pnm-specific glue: payload pretty-printing for `bootstrap open`,
//! the online TEE attest/connect flow, and the authed REST bridge for
//! `provision-integration`.
//!
//! Offline opening requires `--expect-digest` or an explicit warning-bearing
//! `--no-verify-digest`. Online connect is not a sealed transfer at all since
//! #2066 — the VTA enrols the claim DID and returns an attested
//! acknowledgement with no key in it — so its anchor is the pinned enclave
//! image (`--expect-pcr0`), not a digest.

use std::fs;
use std::path::{Path, PathBuf};

use vta_cli_common::render::{BOLD, GREEN, RESET, YELLOW, shown};
use vta_cli_common::sealed_consumer::{
    OpenedArmored, VerifiedContextAdminGrant, check_template_bundle, verify_admin_bundle,
    verify_context_admin_grant,
};
use vta_cli_common::tell;
use vta_sdk::credentials::CredentialBundle;
use vta_sdk::sealed_transfer::{AssertionProof, SealedPayloadV1};
use vta_sdk::tee_bootstrap::{FirstBootAck, FirstBootClaim, FirstBootClaimInfo};

use zeroize::Zeroizing;

use crate::auth;
use crate::config;

/// `pnm bootstrap request --out <PATH> [--label <NAME>] [--classical | --suite <v1|v2|v3>] [--no-admin-grant]`
pub async fn run_request(
    out: PathBuf,
    label: Option<String>,
    suite: vta_cli_common::sealed_consumer::SuiteArg,
    admin_grant: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let classical = suite == vta_cli_common::sealed_consumer::SuiteArg::V1;
    let config_dir = config::config_dir()?;
    // `bootstrap open --out` takes a context admin grant up, so say so,
    // signed by the request key (`BootstrapRequest::accepts`).
    let accepts: &[&str] = if admin_grant {
        &[vta_sdk::sealed_transfer::ACCEPTS_CONTEXT_ADMIN_GRANT]
    } else {
        &[]
    };
    let created = vta_cli_common::sealed_consumer::create_bootstrap_request_accepting(
        &config_dir,
        label,
        suite.requested(),
        accepts,
    )?;
    let json = serde_json::to_string_pretty(&created.request)?;
    fs::write(&out, json.as_bytes())?;

    println!("Bootstrap request written to {}", out.display());
    println!();
    println!("  Bundle-Id:  {}", created.bundle_id_hex);
    println!("  Client DID: {}", created.request.client_did);
    println!("  Seed saved: {}", created.secret_path.display());
    println!("  Suite:      {}", suite.describe());
    println!();
    if classical {
        println!("Hand the Client DID and Bundle-Id to the producer.");
        if admin_grant {
            println!(
                "(Hand over the file instead if the producer will reprovision a context to you: \
                 only the file carries the declaration that lets it send a grant, not a key.)"
            );
        }
    } else {
        println!("Hand the request file itself to the producer (it carries the post-quantum key;");
        println!("the Client DID and Bundle-Id alone are not enough).");
    }
    println!("They will return an armored bundle.");
    println!("Verify the SHA-256 digest they print to you out-of-band, then run:");
    println!("  pnm bootstrap open --bundle <file> --expect-digest <hex>");
    Ok(())
}

/// `pnm bootstrap provision-request` — consumer-side. Generate a
/// VP-framed `BootstrapRequest` for the provision-integration flow.
///
/// Mints an ephemeral Ed25519 keypair, persists the seed under
/// `~/.config/pnm/bootstrap-secrets/<bundle_id>.key`, and writes a
/// signed VP naming the target DID template + variables. Hand the JSON
/// to the VTA operator's `vta bootstrap provision-integration` or
/// `pnm bootstrap provision-integration` (authed bridge) and decrypt
/// the returned bundle with `pnm bootstrap open`.
#[allow(clippy::too_many_arguments)]
pub async fn run_provision_request(
    template: String,
    vars: Vec<String>,
    context_hint: Option<String>,
    admin_template: Option<String>,
    validity_hours: f64,
    suite: vta_cli_common::sealed_consumer::SuiteArg,
    label: Option<String>,
    out: PathBuf,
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

    let config_dir = config::config_dir()?;
    let created =
        vta_cli_common::sealed_consumer::create_provision_request(&config_dir, builder).await?;

    let json = serde_json::to_string_pretty(&created.request)?;
    fs::write(&out, json.as_bytes())?;

    println!("Provision bootstrap request written to {}", out.display());
    println!();
    println!("  Bundle-Id:  {}", created.bundle_id_hex);
    println!("  Client DID: {}", created.client_did);
    println!("  Seed saved: {}", created.secret_path.display());
    println!();
    println!("Hand the request to the VTA operator. They will run:");
    println!("  vta bootstrap provision-integration --request <file> --out <bundle>");
    println!("(or `pnm bootstrap provision-integration` over REST against a live VTA).");
    println!();
    println!("Verify the returned digest out-of-band, then:");
    println!("  pnm bootstrap open --bundle <file> --expect-digest <hex>");
    Ok(())
}

/// Parse a single `--var KEY=VALUE` argument. Value is tried as JSON
/// first; falls back to a plain string for unquoted values.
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

/// What `--out` writes, once it is verified.
enum Verified {
    Grant(Box<VerifiedContextAdminGrant>),
    Credential(Box<CredentialBundle>),
}

/// [`OpenedArmored`] for a check that takes it, as the listing still needs it.
fn copy_of(opened: &OpenedArmored) -> OpenedArmored {
    OpenedArmored {
        payload: opened.payload.clone(),
        producer: opened.producer.clone(),
        bundle_id: opened.bundle_id,
        bundle_id_hex: opened.bundle_id_hex.clone(),
        digest: opened.digest.clone(),
        client_x25519_pub: opened.client_x25519_pub,
        kem_key: opened.kem_key.clone(),
        ml_kem_1024_key: opened.ml_kem_1024_key.clone(),
    }
}

/// What can be said of who made the bundle, before anything that the bundle says of itself. An error
/// when it does not hold what the operator pinned. `verified`: it passed the check for writing.
fn check_opened(
    opened: &OpenedArmored,
    expect_vta_did: Option<&str>,
    digest_checked: bool,
    verified: bool,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    // A bundle carrying an attestation or update key (VTI-VTA-033) is refused,
    // never described as one that does not.
    if let SealedPayloadV1::TemplateBootstrapKeyRoles(p) = &opened.payload {
        p.integration
            .check_deliverable()
            .map_err(|refusal| format!("refusing this bundle: {}", shown(&refusal.to_string())))?;
    }
    let good = |text: &str| format!("{BOLD}{GREEN}✓ {text}{RESET}");
    let warning = |text: &str| format!("{BOLD}{YELLOW}⚠ {text}{RESET}");
    let not_verified = warning(if digest_checked {
        "VC NOT verified — digest-only trust anchor."
    } else {
        "VC NOT verified and digest NOT checked — nothing vouches for this bundle."
    });
    // The VTA that an admin credential names.
    let named = match &opened.payload {
        SealedPayloadV1::AdminCredential(c) => Some(&c.vta_did),
        SealedPayloadV1::ContextProvision(p) => Some(&p.credential.vta_did),
        SealedPayloadV1::ContextAdminGrant(g) => Some(&g.vta_did),
        _ => None,
    };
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
            "  Re-run with --expect-vta-did <did> to verify the authorization VC.".into(),
        ],
        (
            SealedPayloadV1::TemplateBootstrapV2(_)
            | SealedPayloadV1::TemplateBootstrapKeyRoles(_)
            | SealedPayloadV1::AdminRotation(_),
            _,
        ) => vec![
            not_verified,
            format!("  This command does not verify the VC of this kind of bundle{unused}."),
        ],
        (_, Some(pinned)) => match named {
            Some(named) if named != pinned => {
                return Err(format!(
                    "the credential is for VTA {}, not the expected {}",
                    shown(named),
                    shown(pinned)
                )
                .into());
            }
            // Without a digest, `verify_admin_bundle` took it for its signature.
            Some(_) if verified && !digest_checked => {
                vec!["  It is signed by the pinned VTA DID, and the credential is for it.".into()]
            }
            Some(_) if verified => vec![good(match opened.producer.proof {
                AssertionProof::DidSigned(_) => {
                    "Signed by the pinned VTA DID, and the credential is for it"
                }
                _ => "The credential is for the pinned VTA DID; the digest vouches for the bundle",
            })],
            Some(_) => vec![
                warning(
                    "The credential names the pinned VTA DID. Who made the bundle was not verified.",
                ),
                "  That is done when the credential is written, with --out.".into(),
            ],
            None => vec![warning(
                "Not verified against --expect-vta-did: this command cannot do that for this \
                 kind of bundle.",
            )],
        },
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
        let signed = verified && expect_vta_did.is_some();
        said.insert(
            0,
            warning(if signed {
                "Digest NOT checked."
            } else {
                "Digest NOT checked — nothing vouches for this bundle."
            }),
        );
    }
    Ok(said)
}

/// What `pnm bootstrap open` shows of a bundle: what was checked, then what the bundle says.
fn print_opened(opened: &OpenedArmored, checked: &[String], writes: bool) {
    tell!("Sealed bundle opened.");
    tell!();
    for line in checked {
        tell!("  {line}");
    }
    if !checked.is_empty() {
        tell!();
    }
    tell!("  Bundle-Id:       {}", shown(&opened.bundle_id_hex));
    tell!("  Digest (sha256): {}", shown(&opened.digest));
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
            if !writes {
                tell!();
                tell!("Nothing was written. To install this credential either:");
                tell!("  - re-open with --out <path> for a file-based consumer, or");
                tell!(
                    "  - use the online flow: pnm bootstrap connect --vta-did <did> \
                     --expect-pcr0 <hex> [--expect-pcr8 <hex>]"
                );
                tell!(
                    "    (--vta-url <url> is the fallback when the DID log is not yet \
                     resolvable; it does not pin the VTA's identity)"
                );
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
            if !writes {
                tell!();
                tell!(
                    "Nothing was written — this payload carries an admin credential. \
                     Re-open with --out <path> to write it as JSON."
                );
            }
        }
        SealedPayloadV1::ContextAdminGrant(g) => {
            tell!("Payload: ContextAdminGrant");
            tell!(
                "  Context:   {} ({})",
                shown(&g.context_id),
                shown(&g.context_name)
            );
            tell!(
                "  Admin DID: {} (this request's own key)",
                shown(&g.admin_did)
            );
            tell!("  VTA DID:   {}", shown(&g.vta_did));
            if let Some(ref u) = g.vta_url {
                tell!("  VTA URL:   {}", shown(u));
            }
            if let Some(ref d) = g.did {
                tell!(
                    "  DID:       {} ({} secrets)",
                    shown(&d.id),
                    d.secrets.len()
                );
            }
            tell!(
                "  Provisional until {}.",
                vta_cli_common::duration::format_local_time(g.expires_at)
            );
            if !writes {
                tell!();
                tell!(
                    "Nothing was written. This bundle carries no admin private key: it enrols \
                     this request's key provisionally. Re-open with --out <path> before it \
                     lapses to sign in, roll the entry over to a long-term key minted here, and \
                     write that key's credential."
                );
            }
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
            tell!("Payload: RawPrivateKey ({})", shown(&k.key_type));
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
            tell!();
            tell!("Install via the provision-integration flow on the integration host.");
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
                    shown(&key.role),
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
            tell!();
            tell!("Install via the provision-integration flow on the integration host.");
        }
        SealedPayloadV1::TemplateBootstrapV2(p) => {
            tell!("Payload: TemplateBootstrapV2");
            tell!("  Template:     {}", shown(&p.config.template_name));
            tell!("  Kind:         {}", shown(&p.config.template_kind));
            tell!("  Secrets for:  {} DID(s)", p.secrets.len());
            tell!("  Outputs:      {}", p.config.outputs.len());
            // The reason this variant exists — say what each DID actually
            // holds, so an operator can see that the post-quantum key is there
            // before installing, rather than discovering it by its absence.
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
            tell!();
            tell!("Install via the provision-integration flow on the integration host.");
        }
        SealedPayloadV1::AdminRotation(p) => {
            tell!("Payload: AdminRotation");
            tell!("  Admin DID:    {}", shown(&p.admin.did));
            tell!("  VTA DID:      {}", shown(&p.vta_trust.vta_did));
            if let Some(ref u) = p.vta_url {
                tell!("  VTA URL:      {}", shown(u));
            }
            tell!();
            tell!("Install via the provision-integration flow on the integration host.");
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
            tell!("  Format:     {}", shown(kind));
            tell!();
            tell!(
                "Receive this credential into the holder vault via the credential-exchange flow."
            );
        }
        SealedPayloadV1::MessagingBridgeCredentials(b) => {
            tell!("Payload: MessagingBridgeCredentials");
            tell!("  Platform:   {}", shown(&b.platform));
            tell!("  Fields:     {}", b.fields.len());
            tell!();
            tell!(
                "Load these platform secrets into the messaging-bridge connector's secret store."
            );
        }
        SealedPayloadV1::SeedMnemonic(m) => {
            tell!("Payload: SeedMnemonic");
            if let Some(ref did) = m.vta_did {
                tell!("  VTA DID: {}", shown(did));
            }
            tell!();
            tell!(
                "{BOLD}{YELLOW}⚠ This is the VTA's root seed. Write it down offline, then clear this \
                 terminal. It will not be shown again.{RESET}"
            );
            tell!();
            println!("  {}", shown(&m.mnemonic));
        }
        // The secret and the credential are never printed.
        SealedPayloadV1::ExternalSecret(b) => {
            tell!("Payload: ExternalSecret");
            tell!("  Account: {}/{}", shown(&b.context), shown(&b.account));
            tell!("  Set it on the VTA with external/accounts/secret/set; it is not shown here.");
        }
        SealedPayloadV1::ExternalCredential(c) => {
            tell!("Payload: ExternalCredential");
            tell!("  Expires at: {}", c.expires_at());
        }
        // `SealedPayloadV1` is `#[non_exhaustive]`: a payload kind newer than
        // this `pnm` is opened but not described.
        _ => {
            tell!("Payload: a kind this version of pnm does not describe");
        }
    }
}

/// Check the bundle, then show it. Nothing of a bundle that is refused is shown. With `write_for`,
/// the request's secret, the bundle must hold an admin identity that can be written, and is
/// anchored as any install: by the out-of-band digest, or by a signature of `--expect-vta-did`
/// (see `verify_admin_bundle`). The seed survives a refusal, so that it does not cost the operator
/// a fresh request cycle.
fn check_and_show(
    opened: &OpenedArmored,
    expect_digest: Option<&str>,
    expect_vta_did: Option<&str>,
    write_for: Option<&Path>,
) -> Result<Option<Verified>, Box<dyn std::error::Error>> {
    let plain = |e: Box<dyn std::error::Error>| shown(&e.to_string());
    let copy = || copy_of(opened);
    let verified = match (&opened.payload, write_for) {
        (_, None) => None,
        (SealedPayloadV1::ContextAdminGrant(_), Some(secret)) => Some(Verified::Grant(Box::new(
            verify_context_admin_grant(copy(), expect_digest, expect_vta_did, secret)
                .map_err(plain)?,
        ))),
        (_, Some(_)) => Some(Verified::Credential(Box::new(
            verify_admin_bundle(copy(), expect_digest, expect_vta_did).map_err(plain)?,
        ))),
    };
    let checked = check_opened(
        opened,
        expect_vta_did,
        expect_digest.is_some(),
        verified.is_some(),
    )?;
    print_opened(opened, &checked, verified.is_some());
    Ok(verified)
}

/// `pnm bootstrap open --bundle <PATH> [--expect-digest <HEX>] [--no-verify-digest]`
pub async fn run_open(
    bundle_path: PathBuf,
    out: Option<PathBuf>,
    force: bool,
    expect_digest: Option<String>,
    no_verify_digest: bool,
    expect_vta_did: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let config_dir = config::config_dir()?;
    // The request seed is consumed only once something is written (`--out`).
    // Opening to look is not installing, and the seed is the only key that
    // opens the bundle again (VTI-53).
    let (opened, secret) = vta_cli_common::sealed_consumer::open_armored_bundle_keeping_secret(
        &bundle_path,
        &config_dir,
        expect_digest.as_deref(),
        no_verify_digest,
    )?;

    let verified = check_and_show(
        &opened,
        expect_digest.as_deref(),
        expect_vta_did.as_deref(),
        out.as_ref().map(|_| secret.as_path()),
    )?;
    if let (Some(path), Some(Verified::Grant(verified))) = (&out, &verified) {
        // No credential travelled: the request key is the provisional admin,
        // and taking it up rolls that entry over to a key minted here
        // (VTI-CLT-017). Anchored first, like any install. The take-up
        // removes the seed itself, and only once the long-term key is
        // confirmed and written (VTI-CLT-034); on an error it is kept, with
        // the long-term key, so the same command resumes (VTI-CLT-035, #3248).
        println!();
        match verified.pending_successor_did()? {
            Some(pending) => println!(
                "Resuming the take-up of the grant of context '{}' with {pending}...",
                verified.grant.context_id
            ),
            None => println!(
                "Taking up the grant of context '{}'...",
                verified.grant.context_id
            ),
        }
        let did =
            vta_cli_common::sealed_consumer::take_up_context_admin_grant(verified, path, force)
                .await?;
        println!(
            "Admin of context '{}' is now {did}. Its credential is in {} (0600); the request \
             key's provisional entry is gone.",
            verified.grant.context_id,
            path.display()
        );
        if verified.grant.did.is_some() {
            println!(
                "The context DID's secrets in the bundle were not written; open it without --out \
                 to see them listed, as for a ContextProvision bundle."
            );
        }
    } else if let (Some(path), Some(Verified::Credential(bundle))) = (out, verified) {
        vta_cli_common::sealed_consumer::write_credential_file(&path, &bundle)?;
        vta_cli_common::sealed_consumer::consume_request_secret(&secret);
        println!();
        println!("Credential written to {} (0600).", path.display());
    } else {
        println!();
        println!(
            "The request seed was kept at {} so the bundle can still be installed.",
            secret.display()
        );
    }

    Ok(())
}

// ── online flow (Mode B — TEE first-boot claim, wire version 2) ──────────

/// Resolve without the session helper's URL-guessing fallback. Bootstrap must
/// fail closed on an invalid WebVH log, not silently trust the DID's DNS host.
/// Use a local resolver so SCID/log verification happens on the operator's
/// machine rather than trusting a remote resolver's returned document.
async fn resolve_connect_url(
    vta_did: &str,
    resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
) -> Result<String, Box<dyn std::error::Error>> {
    resolve_connect_url_with_policy(
        vta_did,
        resolver,
        vta_sdk::http::EndpointPolicy::process_default(),
    )
    .await
}

/// Deliberately ignores `PNM_RESOLVER_URL` / `[resolver_url]`, which every
/// other `DIDCacheClient` in PNM honours (see `main.rs`). The document
/// resolved here selects the endpoint that is handed the VTA's single-use
/// first-boot claim — a remote resolver returning a document of its choosing
/// would pick that endpoint on the operator's behalf, once, irreversibly.
/// Local mode verifies the SCID and the signed log chain on this machine
/// instead. The resolution error names the exception, because an operator
/// whose egress only reaches a resolver sidecar would otherwise be told to
/// wait for a DID log that is already published.
async fn resolve_connect_url_with_policy(
    vta_did: &str,
    resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
    policy: vta_sdk::http::EndpointPolicy,
) -> Result<String, Box<dyn std::error::Error>> {
    let url = async {
        let resolved = resolver.resolve(vta_did).await?;
        let doc = serde_json::to_value(&resolved.doc)?;
        if doc["id"].as_str() != Some(vta_did) {
            return Err("resolved DID document does not match requested VTA DID".into());
        }
        vta_sdk::protocol::matching::ServiceCapabilities::from_did_document(&doc)
            .rest
            .ok_or_else(|| "VTA DID document does not advertise a REST endpoint".into())
    }
    .await
    .map_err(|e: Box<dyn std::error::Error>| {
        format!(
            "Could not resolve bootstrap endpoint for VTA DID {vta_did}: {e}. \
             Resolution is always local here — a configured PNM_RESOLVER_URL / \
             [resolver_url] is not used for bootstrap, so a reachable resolver \
             sidecar does not satisfy this. Retry once its DID log is published \
             and reachable from this machine, or explicitly use --vta-url <URL> \
             instead of --vta-did (without DID identity pinning)."
        )
    })?;
    // An authentic DID document can still advertise an unsafe destination. The
    // guard's own message carries the remedy (`--allow-private-endpoints` /
    // `VTA_ALLOW_PRIVATE_ENDPOINTS`); do NOT append a `--vta-url` suggestion
    // to it. That flag is not guarded, so offering it as the fix for a guard
    // failure teaches operators to route around the control instead of making
    // a decision about it.
    vta_sdk::http::guard_vta_endpoint(&url, policy).map_err(|e| {
        format!("VTA DID {vta_did} advertises a REST endpoint that is not safe to call: {e}")
    })?;
    Ok(url.trim_end_matches('/').to_string())
}

/// The connect anchor is the attested enclave image: the acknowledgement
/// carries no key, no bundle and so no digest to pin (#2066). `--expect-pcr0`
/// pins it; `--no-verify-pcr0` is the explicit, warned opt-out. PCR8 alone is
/// not an image pin.
///
/// Every pin is syntax-checked here, before any network I/O, because
/// `/bootstrap/request` closes `BOOTSTRAP_CARVEOUT_CLOSED_KEY` server-side
/// *before* it answers (`routes/bootstrap.rs`). A pin that is only rejected
/// later, at `VerifiedAttestation::check_pcrs`, is rejected after the VTA's
/// one-shot first boot has already been spent. Malformed in, nothing sent.
///
/// `--expect-key-arn` (VTI-B034) is syntax-checked here for the same reason,
/// and needs `--expect-pcr0`: the KMS key is read from the configuration the
/// attested image reports, and an unpinned image could report anything. Without
/// it, a warning: see [`MISSING_KEY_ARN_WARNING`].
fn validate_connect_anchor(
    no_verify_pcr0: bool,
    expect_pcr0: Option<&str>,
    expect_pcr8: Option<&str>,
    expect_key_arn: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(pcr0) = expect_pcr0 {
        vta_sdk::attestation::validate_expected_pcr(0, pcr0)?;
    }
    if let Some(pcr8) = expect_pcr8 {
        vta_sdk::attestation::validate_expected_pcr(8, pcr8)?;
    }
    if let Some(arn) = expect_key_arn {
        validate_expected_key_arn(arn)?;
        if expect_pcr0.is_none() {
            return Err(
                "--expect-key-arn needs --expect-pcr0: the key is read from the \
                        configuration the attested image reports, so the image must be pinned \
                        for the key check to mean anything."
                    .into(),
            );
        }
    }
    match (expect_pcr0.is_some(), no_verify_pcr0) {
        (true, false) => {
            if expect_key_arn.is_none() {
                eprintln!("{MISSING_KEY_ARN_WARNING}");
            }
            Ok(())
        }
        (true, true) => Err("--expect-pcr0 and --no-verify-pcr0 are mutually exclusive".into()),
        (false, true) => {
            eprintln!(
                "WARNING: --no-verify-pcr0 — any genuine Nitro enclave image will be accepted. \
                 The acknowledgement has no other anchor: an enclave built from different code \
                 could answer this claim. Use only for testing."
            );
            Ok(())
        }
        (false, false) => Err(
            "connect requires --expect-pcr0 <hex>, or --no-verify-pcr0 (explicit opt-out with \
             a warning). The VTA's acknowledgement carries no key material and no digest; the \
             pinned enclave image measurement is what makes it trustworthy."
                .into(),
        ),
    }
}

/// Printed by `connect` when `--expect-pcr0` is given without `--expect-key-arn`.
///
/// A warning, not a refusal. For a baked image (the default build) the KMS key
/// ARN is part of the configuration PCR0 measures, so the PCR0 pin already
/// fixes it; refusing would break those operators for no gain. For a fleet
/// image (`BAKE_CONFIG=false`) PCR0 is shared by every tenant and the parent
/// supplies `tee.kms.key_arn` at boot, and nothing visible to `connect` before
/// the check tells the two apart. The cost of skipping the check in fleet mode
/// is a first-boot seed sealed under a key the parent controls, which cannot be
/// undone after onboarding, so the warning is loud and names the flag.
const MISSING_KEY_ARN_WARNING: &str = "WARNING: no --expect-key-arn. The KMS key this VTA \
     sealed its seed under is not checked. On a fleet (un-baked, BAKE_CONFIG=false) image the \
     parent host chooses that key at boot, and PCR0 does not cover it: a hostile parent can \
     seal the seed under a key it controls. Fleet-mode tenants MUST pass --expect-key-arn \
     <your KMS key ARN>. On a baked image the key is part of the pinned PCR0 and this check \
     is redundant.";

/// Syntax of an `--expect-key-arn`: the shape the tenant overlay accepts for
/// `tee.kms.key_arn` (`vta-config`'s `tenant_overlay`),
/// `arn:aws:kms:<region>:<12-digit account>:key/<id>`. Any other value can
/// never match an attested key, so it is refused before any network I/O
/// instead of failing after a round trip.
fn validate_expected_key_arn(arn: &str) -> Result<(), Box<dyn std::error::Error>> {
    let parts: Vec<&str> = arn.splitn(6, ':').collect();
    let ok = matches!(
        parts.as_slice(),
        ["arn", "aws", "kms", region, account, resource]
            if !region.is_empty()
                && account.len() == 12
                && account.bytes().all(|b| b.is_ascii_digit())
                && resource.strip_prefix("key/").is_some_and(|id| {
                    !id.is_empty() && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                })
    );
    if ok {
        Ok(())
    } else {
        Err(format!(
            "--expect-key-arn {arn:?} is not a KMS key ARN \
             (arn:aws:kms:<region>:<12-digit account>:key/<key id>; aliases are not accepted)"
        )
        .into())
    }
}

/// Fetch a fresh `vta/attestation/config-report/0.1` from the VTA at
/// `base_url`, binding `nonce`. A public Trust Task: no session, no proof; the
/// evidence is what is trusted, not the transport or the response's signature.
async fn fetch_config_report(
    client: &reqwest::Client,
    base_url: &str,
    vta_did: &str,
    nonce: &[u8],
) -> Result<vta_sdk::attestation_report::ConfigAttestationReport, Box<dyn std::error::Error>> {
    let body = config_report_request(vta_did, nonce)?;
    let url = format!("{base_url}/trust-tasks");
    let resp = client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .header(
            "Trust-Task",
            vta_sdk::trust_tasks::TASK_ATTESTATION_CONFIG_REPORT_0_1,
        )
        .body(body)
        .send()
        .await?;
    let status = resp.status();
    let bytes = vta_sdk::http::read_body_capped(resp, MAX_BOOTSTRAP_RESPONSE_BYTES)
        .await
        .map_err(|e| format!("config attestation ({status}): {e}"))?;
    if !status.is_success() {
        return Err(format!(
            "the VTA did not return a config attestation ({status}): {}. --expect-key-arn \
             cannot be checked, so nothing was claimed.",
            String::from_utf8_lossy(&bytes)
        )
        .into());
    }
    parse_config_report(&bytes)
}

/// The anonymous request document: no `issuer` and no proof (the task is
/// public), `recipient` and `issuedAt` set, as the VTA requires of every
/// document.
fn config_report_request(
    vta_did: &str,
    nonce: &[u8],
) -> Result<String, Box<dyn std::error::Error>> {
    let mut doc = vta_sdk::trust_task_sign::build_unsigned(
        vta_sdk::trust_tasks::TASK_ATTESTATION_CONFIG_REPORT_0_1,
        serde_json::json!({ "nonce": hex::encode(nonce) }),
        vta_did,
        vta_did,
    )?;
    doc.issuer = None;
    Ok(serde_json::to_string(&doc)?)
}

/// The report from the VTA's `#response` document, read as the generated
/// `vta/attestation/config-report/0.1` response (so a refusal or any other
/// shape fails here) and handed to the SDK's verifier form. The task carries
/// `generatedAt` as an RFC 3339 `date-time`, where the verifier form (the
/// REST-era report) holds Unix seconds; both treat it as informational.
fn parse_config_report(
    bytes: &[u8],
) -> Result<vta_sdk::attestation_report::ConfigAttestationReport, Box<dyn std::error::Error>> {
    use vta_sdk::specs::vta::attestation::config_report::v0_1 as spec;

    let mut doc: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|e| format!("config attestation: not a Trust Task document: {e}"))?;
    let payload = doc
        .get_mut("payload")
        .map(serde_json::Value::take)
        .ok_or("config attestation: the response has no payload")?;
    let response: spec::Response = serde_json::from_value(payload)
        .map_err(|e| format!("config attestation: the payload is not a config report: {e}"))?;
    let wire = serde_json::to_value(&response)?;
    let field = |name: &str| -> Result<String, Box<dyn std::error::Error>> {
        wire.get(name)
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| format!("config attestation: the report has no `{name}`").into())
    };
    let generated_at = affinidi_time::parse_rfc3339(&field("generatedAt")?)
        .map(affinidi_time::unix_seconds)
        .map_err(|e| format!("config attestation: `generatedAt` is not a date-time: {e}"))?;
    Ok(vta_sdk::attestation_report::ConfigAttestationReport {
        config_digest_sha384: field("configDigestSha384")?,
        config_view: field("configView")?,
        nonce: field("nonce")?,
        tee_type: field("teeType")?,
        evidence: field("evidence")?,
        // Informational only (freshness is the signed nonce); a pre-1970
        // stamp is no reason to refuse a report that verifies.
        generated_at: u64::try_from(generated_at).unwrap_or(0),
    })
}

/// VTI-B034: before anything is claimed, check that the enclave sealed its
/// first-boot seed under the tenant's own KMS key. Fetch a fresh config
/// attestation and verify it with [`vta_sdk::attestation::verify_config_attestation`]
/// (through `ConfigAttestationReport::verify`): the evidence chains to the AWS
/// Nitro root, binds this nonce, measures the pinned image, and commits to a
/// configuration whose `tee.kms.key_arn` is `expected_key_arn`. Any failure
/// refuses the connect, before `/bootstrap/request` spends the one-shot
/// carve-out or enrols the claim DID.
async fn verify_attested_key_arn(
    client: &reqwest::Client,
    base_url: &str,
    vta_did: &str,
    expect_pcr0: &str,
    expect_pcr8: Option<&str>,
    expected_key_arn: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let nonce: [u8; 32] = rand::random();
    let report = fetch_config_report(client, base_url, vta_did, &nonce).await?;
    let verified = report
        .verify(&nonce, expect_pcr0, expect_pcr8, expected_key_arn)
        .map_err(|e| {
            format!(
                "{e}. The VTA's configuration attestation does not show the pinned image sealing \
                 its seed under {expected_key_arn} — refusing to claim it. If the key differs, \
                 the host that started this enclave chose it: do not use this VTA."
            )
        })?;
    println!("KMS key verified: {} (pinned ✓)", verified.key_arn());
    Ok(())
}

/// For a VTA whose enclave predates claim wire version 2 (vta-service 0.63).
const OLDER_VTA_HINT: &str = "This VTA's enclave predates vta-service 0.63 and its first-boot \
     claim format, which this pnm no longer speaks. If its claim key was created with --slug, \
     claim it with pnm-cli 0.42; otherwise recreate the VTA on a newer enclave. The carve-out \
     is not spent.";

/// Largest bootstrap response read into memory: an acknowledgement plus an
/// attestation document, a few KiB in practice.
const MAX_BOOTSTRAP_RESPONSE_BYTES: usize = 1024 * 1024;

/// With `--vta-url` there is no DID to sign, so ask the VTA which DID a claim
/// on it names (`GET /bootstrap/request`).
///
/// Trusting the server's answer weakens nothing that `--vta-url` had not
/// already given up. The claim signature binds the DID, and a pinned enclave
/// image refuses a claim naming any DID but its own, so the acknowledgement of
/// a claim on this DID can only come from an enclave holding it: a host that
/// lies here gets a claim no genuine enclave accepts. What it cannot tell you
/// is *which* VTA you reached — that is what `--vta-did` pins.
async fn fetch_claim_vta_did(
    client: &reqwest::Client,
    base_url: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let url = format!("{base_url}/bootstrap/request");
    let resp = client.get(&url).send().await?;
    let status = resp.status();
    let bytes = vta_sdk::http::read_body_capped(resp, MAX_BOOTSTRAP_RESPONSE_BYTES)
        .await
        .map_err(|e| format!("bootstrap claim info ({status}): {e}"))?;
    if !status.is_success() {
        // A VTA before wire version 2 serves only the POST.
        let hint = match status {
            reqwest::StatusCode::NOT_FOUND | reqwest::StatusCode::METHOD_NOT_ALLOWED => {
                format!("\n{OLDER_VTA_HINT}")
            }
            _ => String::new(),
        };
        return Err(format!(
            "could not learn the VTA's DID from {url} ({status}): {}{hint}",
            String::from_utf8_lossy(&bytes)
        )
        .into());
    }
    let info: FirstBootClaimInfo = serde_json::from_slice(&bytes)?;
    if info.version != vta_sdk::tee_bootstrap::CLAIM_VERSION {
        return Err(format!(
            "the VTA speaks bootstrap claim version {}, this pnm speaks {}",
            info.version,
            vta_sdk::tee_bootstrap::CLAIM_VERSION
        )
        .into());
    }
    Ok(info.vta_did)
}

/// `pnm bootstrap connect (--vta-did <DID> | --vta-url <URL> --slug <SLUG>)
///   --claim-did <DID> (--expect-pcr0 <HEX> | --no-verify-pcr0) [--expect-pcr8 <HEX>]
///   [--expect-key-arn <ARN>]`
///
/// Online TEE first-boot bootstrap (#2066):
///
/// 1. Load the key of `--claim-did`, created by `pnm bootstrap claim-did
///    create`, from the OS keyring. With `--expect-key-arn`, verify a fresh
///    config attestation pins the tenant's KMS key ([`verify_attested_key_arn`],
///    VTI-B034) before anything is sent.
/// 2. Sign a claim on the VTA's DID with it and POST it to
///    `/bootstrap/request`. The VTA enrols the claim DID itself as a bootstrap
///    admin with a claim deadline (`claimBy`, VTI-CLT-014, VTI-ACL-059) — it
///    mints no key for us (VTI-CLT-002) — and answers with an attested
///    acknowledgement, which is checked against the claim and the pinned
///    enclave image.
/// 3. Mint the long-term did:key here, persist it, and — authenticated as the
///    claim DID — rotate the entry onto it with `acl/swap-key` (VTI-CLT-025;
///    see [`hand_over_claim`]).
/// 4. Destroy the claim key (VTI-CLT-034).
///
/// A 403 at step 2 is the substitution signal (VTI-CLT-016). A 410 means the
/// carve-out is spent; if this machine's earlier run got as far as an
/// acknowledgement, the hand-over is resumed instead.
///
/// For non-TEE VTAs use `pnm setup` (temp did:key + admin grant via
/// `vta acl create` + auto-rotate on first authenticated connect).
#[allow(clippy::too_many_arguments)]
pub async fn run_connect(
    vta_did: Option<String>,
    vta_url: Option<String>,
    no_verify_pcr0: bool,
    expect_pcr0: Option<String>,
    expect_pcr8: Option<String>,
    expect_key_arn: Option<String>,
    claim_did: Option<String>,
    vta_slug: Option<String>,
    pnm_config: &mut crate::config::PnmConfig,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_connect_anchor(
        no_verify_pcr0,
        expect_pcr0.as_deref(),
        expect_pcr8.as_deref(),
        expect_key_arn.as_deref(),
    )?;

    // Resolved before any network I/O: the slug only names the VTA locally.
    let slug = connect_slug(vta_slug, vta_did.as_deref())?;
    let claim = crate::bootstrap_claim::load_for_connect(claim_did.as_deref(), &slug)?;

    // The SDK client: finite timeouts, and no redirect off the VTA's origin.
    let client = vta_sdk::http::rest_client();
    let (base_url, target_vta_did) = match (vta_did, vta_url) {
        (Some(did), None) => {
            let resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
                vta_sdk::resolver::build_did_cache_config(None),
            )
            .await?;
            (resolve_connect_url(&did, &resolver).await?, did)
        }
        (None, Some(url)) => {
            let url = url.trim_end_matches('/').to_string();
            let did = fetch_claim_vta_did(&client, &url).await?;
            eprintln!(
                "The VTA at {url} names itself {did}. --vta-url does not pin which VTA this is; \
                 the claim is bound to that DID, so only an enclave holding it can accept."
            );
            (url, did)
        }
        _ => return Err("provide exactly one of --vta-did or --vta-url".into()),
    };

    // VTI-B034: the KMS key, checked before the claim is sent, so a VTA whose
    // seed a hostile parent can unseal is never claimed and its carve-out is
    // left unspent. `validate_connect_anchor` made `--expect-pcr0` a
    // precondition.
    if let (Some(arn), Some(pcr0)) = (expect_key_arn.as_deref(), expect_pcr0.as_deref()) {
        verify_attested_key_arn(
            &client,
            &base_url,
            &target_vta_did,
            pcr0,
            expect_pcr8.as_deref(),
            arn,
        )
        .await?;
    }

    let nonce: [u8; 16] = rand::random();
    // The claim is checked locally too: the typed claim is what the
    // acknowledgement is verified against.
    let signed = FirstBootClaim::new_signed(&claim.seed, &target_vta_did, nonce, None);
    let verified_claim = signed.verify()?;

    let url = format!("{base_url}/bootstrap/request");
    let resp = client.post(&url).json(&signed).send().await?;
    let status = resp.status();
    // Capture the headers before the body consumes the response: a 429 from the
    // VTA's unauth limiter carries `x-rate-limit-source` / `retry-after`, which
    // `rate_limited_from_http` reads to attribute the refusal.
    let headers = resp.headers().clone();
    let bytes = vta_sdk::http::read_body_capped(resp, MAX_BOOTSTRAP_RESPONSE_BYTES)
        .await
        .map_err(|e| format!("bootstrap request ({status}): {e}"))?;
    if !status.is_success() {
        let body = String::from_utf8_lossy(&bytes);
        // A rate limit must stay typed, or its message reads as a bootstrap
        // failure and sends the operator to check the enclave. The limiter runs
        // *before* the carve-out is touched, so the one-shot first boot is not
        // spent — retrying after the wait is safe.
        if let Some(rl) =
            vta_sdk::error::VtaError::rate_limited_from_http(status, &headers, &body, &url)
        {
            eprintln!(
                "The rate limit rejected this request before the enclave did anything, \
                 so the one-time bootstrap is not spent — retry after the wait."
            );
            return Err(rl.into());
        }
        if status == reqwest::StatusCode::GONE {
            // An earlier run of this command reached the acknowledgement and
            // was interrupted before the hand-over finished: resume it. Only
            // when that run recorded an *attested* acknowledgement for this
            // slug and VTA — an unauthenticated 410 could come from anyone,
            // so it never discards the claim key on its own.
            if pending_hand_over(pnm_config, &slug, &target_vta_did) {
                eprintln!(
                    "The claim on {target_vta_did} was already accepted by an earlier run; \
                     resuming the hand-over."
                );
                return finish_connect(&slug, &claim, &target_vta_did, &base_url, Resume::Yes)
                    .await;
            }
            eprintln!(
                "This VTA's first-boot claim is already used. If its claim DID is no longer \
                 needed, remove it with: pnm bootstrap claim-did discard {}",
                claim.discard_arg()
            );
        }
        // VTI-CLT-016: an enrolled bootstrap identity that is refused is the
        // signal that the registration was substituted, not a transport fault.
        if status == reqwest::StatusCode::FORBIDDEN {
            eprintln!(
                "The VTA refused this claim before enrolling anything. Check that the DID it was \
                 created with is this claim DID:\n  {}\n\
                 and that {target_vta_did} is the VTA you meant to claim.\n\
                 If both are right and the VTA still refuses, the VTA is not configured with \
                 your claim DID — someone else may hold its first admin. Do not trust this VTA; \
                 recreate it.",
                claim.did
            );
        }
        // A VTA before wire version 2 cannot parse a v2 claim at all.
        if status == reqwest::StatusCode::UNPROCESSABLE_ENTITY {
            eprintln!("{OLDER_VTA_HINT}");
        }
        if status == reqwest::StatusCode::BAD_REQUEST && body.contains("version") {
            eprintln!(
                "The VTA and this pnm speak different first-boot claim versions. Wire version 2 \
                 (#2066) is a clean break: upgrade whichever side is older. The carve-out is \
                 not spent."
            );
        }
        return Err(format!("bootstrap request failed ({status}): {body}").into());
    }
    let ack: FirstBootAck = serde_json::from_slice(&bytes)?;

    // The quote binds the did:key-visible bytes end-to-end —
    // SHA256(client_ed25519 || nonce || producer_ed25519) — and the ack must
    // acknowledge *this* claim: same claim DID, same signed VTA DID.
    let verified = ack.verify(&verified_claim)?;
    // Client-side PCR pinning (P3.4): refuse a genuine-but-WRONG enclave image
    // / signing cert.
    let attest = verified.attestation();
    attest
        .check_pcrs(expect_pcr0.as_deref(), expect_pcr8.as_deref())
        .map_err(|e| {
            format!(
                "{e}. The attestation is cryptographically valid but the enclave does not \
                 match the pinned measurement — refusing to bootstrap. Confirm the expected \
                 PCR against the deployed EIF / KMS key policy. The claim DID is enrolled on \
                 that enclave; do not use it."
            )
        })?;
    println!("TEE attestation verified.");
    println!("  Enclave module: {}", attest.module_id);
    if !attest.pcr0_hex.is_empty() {
        let pinned = if expect_pcr0.is_some() {
            " (pinned ✓)"
        } else {
            ""
        };
        println!("  PCR0:           {}{pinned}", attest.pcr0_hex);
    }
    if !attest.pcr8_hex.is_empty() {
        let pinned = if expect_pcr8.is_some() {
            " (pinned ✓)"
        } else {
            ""
        };
        println!("  PCR8:           {}{pinned}", attest.pcr8_hex);
    }
    println!(
        "  Bootstrap admin: {} (valid until {} unless handed over)",
        verified.ack().admin_did,
        format_epoch(verified.ack().expires_at)
    );

    // Recorded before the hand-over, so an interrupted run can resume it: the
    // VTA is registered only once a genuine, pinned enclave has acknowledged
    // this claim on this DID.
    pnm_config.vtas.insert(
        slug.clone(),
        crate::config::VtaConfig {
            name: slug.clone(),
            vta_did: Some(target_vta_did.clone()),
            url: None,
            mediator_did: None,
        },
    );
    if pnm_config.default_vta.is_none() {
        pnm_config.default_vta = Some(slug.clone());
    }
    crate::config::save_config(pnm_config)?;

    finish_connect(&slug, &claim, &target_vta_did, &base_url, Resume::No).await
}

/// The hand-over and the summary — shared by a fresh connect and a resumed one.
async fn finish_connect(
    slug: &str,
    claim: &crate::bootstrap_claim::ClaimKey,
    vta_did: &str,
    base_url: &str,
    resume: Resume,
) -> Result<(), Box<dyn std::error::Error>> {
    let admin_did = hand_over_claim(slug, claim, vta_did, base_url, resume).await?;
    println!();
    println!("Bootstrap complete.");
    println!("  VTA slug:   {slug}");
    println!("  Admin DID:  {admin_did}");
    println!("  VTA DID:    {vta_did}");
    Ok(())
}

/// Whether this slug holds an acknowledged-but-unfinished claim on `vta_did`:
/// the config registered it (which happens only after a verified, pinned
/// acknowledgement) and the claim key, which a finished hand-over destroys,
/// is still here (the caller loaded it).
fn pending_hand_over(pnm_config: &crate::config::PnmConfig, slug: &str, vta_did: &str) -> bool {
    pnm_config.vtas.get(slug).and_then(|v| v.vta_did.as_deref()) == Some(vta_did)
}

/// Whether [`hand_over_claim`] continues an interrupted run (the VTA answered
/// 410 and this machine recorded an attested acknowledgement) or follows an
/// acknowledgement received just now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Resume {
    Yes,
    No,
}

/// Where the long-term key is staged until the hand-over is verified: bound to
/// the claim it is the successor for, not to the slug, so that a key this
/// machine holds for some other reason can never be taken for it (VTI-CLT-036).
fn handover_keyring_key(claim_did: &str) -> String {
    format!("bootstrap-handover:{claim_did}")
}

/// The long-term key staged by an earlier, interrupted run of this hand-over,
/// if it may be reused.
///
/// Only on a resume: an acknowledgement received just now means the carve-out
/// was free, so no earlier run of this claim can have committed, and a key
/// found in place is not this hand-over's (#3248: a key found in place was a
/// revoked one, and the VTA re-enrolled it). On a resume the key staged under
/// the claim is the one; a session left under the slug by an older pnm is
/// considered only when it is for this VTA and is not the claim key itself,
/// and — like every reuse — is accepted only once the VTA shows the entry it
/// holds is this claim's rotated bootstrap entry ([`check_handed_over`]).
fn reusable_successor(
    resume: Resume,
    bound: Option<vta_sdk::session::SessionInfo>,
    legacy: Option<vta_sdk::session::SessionInfo>,
    claim_did: &str,
    vta_did: &str,
) -> Option<vta_sdk::session::SessionInfo> {
    if resume == Resume::No {
        return None;
    }
    let for_this = |s: &vta_sdk::session::SessionInfo| {
        s.vta_did.as_deref() == Some(vta_did) && s.client_did != claim_did
    };
    bound.filter(for_this).or_else(|| legacy.filter(for_this))
}

/// The writer the VTA records on the Mode B bootstrap entry, which a rotation
/// keeps (VTI-CLT-029). The carve-out is single-use, so a VTA holds at most
/// one entry ever written by it.
const MODE_B_WRITER: &str = "tee:mode-b";

/// The evidence a hand-over completed: the VTA's entry for the long-term DID
/// exists, is an administrator's, is the claim's bootstrap entry — written by
/// the Mode B enrolment and kept by the rotation, or by this claim's hand-off
/// rollover on a VTA from before it was withdrawn — and has been rotated
/// (`claimBy` cleared, VTI-CLT-029). Authenticating as the long-term DID alone
/// proves only that *some* entry exists for it — one left by an earlier
/// enrolment would pass, and the claim key would be destroyed with the
/// bootstrap entry never rotated.
fn check_handed_over(
    entry: &vta_sdk::client::AclEntryResponse,
    claim_did: &str,
    admin_did: &str,
) -> Result<(), String> {
    if entry.did != admin_did {
        return Err(format!(
            "the VTA answered for {} when asked for {admin_did}",
            entry.did
        ));
    }
    if entry.created_by != MODE_B_WRITER && entry.created_by != claim_did {
        return Err(format!(
            "the VTA's entry for {admin_did} was written by {}, not by this claim's enrolment \
             ({MODE_B_WRITER}): it is not the entry this command hands over",
            if entry.created_by.is_empty() {
                "an unnamed writer"
            } else {
                entry.created_by.as_str()
            }
        ));
    }
    if entry.role != "admin" {
        return Err(format!(
            "the VTA's entry for {admin_did} has role {}, not admin",
            entry.role
        ));
    }
    match entry.claim_by() {
        Ok(None) => Ok(()),
        Ok(Some(_)) => Err(format!(
            "the VTA's entry for {admin_did} still carries a claim deadline: it was not rotated"
        )),
        Err(e) => Err(format!("the VTA's entry for {admin_did}: {e}")),
    }
}

/// Hand the claim DID's bootstrap entry over to a long-term did:key minted
/// here, then destroy the claim key. Returns the long-term DID.
///
/// Ordering (VTI-CLT-033 – VTI-CLT-036):
///
/// 1. **Mint and persist** the long-term key *before* anything is committed,
///    staged under the claim it succeeds ([`handover_keyring_key`]). Only a
///    resumed run reuses a staged key ([`reusable_successor`]) — it may be the
///    DID a lost-response commit already enrolled. Persisting first closes the
///    window VTI-CLT-033 is about: at the commit the replacement key is
///    already durable.
/// 2. **Commit**: authenticated as the claim DID, `acl/swap-key` onto the
///    long-term DID, with a link proof signed by its key (VTI-CLT-025 –
///    VTI-CLT-028). The bootstrap entry carries `claimBy` and no expiry; the
///    rotation clears `claimBy` and keeps everything else (VTI-CLT-029), so
///    the long-term admin is a permanent unrestricted one.
/// 3. **Confirm** by authenticating as the long-term DID and reading its
///    entry back: it must be the claim's admin entry, rotated
///    ([`check_handed_over`]). This, not the swap's answer, is the evidence:
///    a retried swap after a lost response is refused (the claim DID no
///    longer has an entry) although the commit happened.
/// 4. **Install** the long-term key as this slug's session, and **destroy**
///    the claim key (VTI-CLT-034).
async fn hand_over_claim(
    slug: &str,
    claim: &crate::bootstrap_claim::ClaimKey,
    vta_did: &str,
    base_url: &str,
    resume: Resume,
) -> Result<String, Box<dyn std::error::Error>> {
    let keyring_key = crate::config::vta_keyring_key(slug);
    let staging_key = handover_keyring_key(&claim.did);

    // 1. Stage the long-term key.
    let staged = reusable_successor(
        resume,
        auth::loaded_session(&staging_key),
        auth::loaded_session(&keyring_key),
        &claim.did,
        vta_did,
    );
    let (admin_did, admin_key) = match staged {
        Some(s) => (s.client_did, Zeroizing::new(s.private_key_multibase)),
        None => {
            let (did, private_key_multibase) =
                vta_cli_common::local_keygen::generate_unbound_admin_did_key();
            (did, Zeroizing::new(private_key_multibase))
        }
    };
    // Re-stored even when reused, so a key found under the slug by an older
    // pnm is from now on bound to this claim.
    auth::store_session(&staging_key, &admin_did, &admin_key, vta_did)?;

    // 2. Commit, as the claim DID.
    let committed = async {
        let token = vta_sdk::session::challenge_response(
            base_url,
            &claim.did,
            &claim.private_key_multibase,
            vta_did,
        )
        .await?;
        let client = vta_sdk::client::VtaClient::authenticated(
            base_url,
            vta_sdk::client::ClientIdentity {
                client_did: claim.did.clone(),
                private_key_multibase: claim.private_key_multibase.to_string(),
                vta_did: vta_did.to_string(),
                verification_method: None,
                ml_dsa_65: None,
            },
            token.access_token,
        )
        .await;
        client
            .claim_bootstrap_entry(&claim.did, &admin_did, &admin_key, vta_did)
            .await?;
        Ok::<(), Box<dyn std::error::Error>>(())
    }
    .await;

    // 3. Confirm as the long-term DID, whatever the commit reported, and read
    //    back the entry the rotation moved.
    let confirmed = async {
        let client = auth::authenticated_client(base_url, &staging_key).await?;
        let entry = client.get_acl(&admin_did).await?;
        check_handed_over(&entry, &claim.did, &admin_did)?;
        Ok::<(), Box<dyn std::error::Error>>(())
    }
    .await;
    if let Err(confirm) = confirmed {
        let cause = match committed {
            Err(e) => e.to_string(),
            Ok(()) => confirm.to_string(),
        };
        return Err(format!(
            "the VTA enrolled the claim DID, but handing its entry over to the long-term \
             DID {admin_did} did not complete: {cause}\n\n\
             The claim key is kept. Re-run the same `pnm bootstrap connect` command before \
             the bootstrap entry's claim deadline to resume the hand-over."
        )
        .into());
    }

    // 4. The long-term key becomes this slug's session; the claim DID has no
    //    standing left, and its key goes (VTI-CLT-034).
    auth::store_session(&keyring_key, &admin_did, &admin_key, vta_did)?;
    auth::store().logout(&staging_key);
    crate::bootstrap_claim::discard_after_claim(claim);
    Ok(admin_did)
}

/// Epoch seconds as RFC 3339, for messages.
fn format_epoch(epoch: u64) -> String {
    i64::try_from(epoch)
        .ok()
        .and_then(affinidi_time::from_unix_seconds)
        .and_then(|t| vta_sdk::tt_time::rfc3339_offset(t).ok())
        .unwrap_or_else(|| epoch.to_string())
}

/// `pnm bootstrap provision-integration` — bridge a VP-framed
/// BootstrapRequest to the VTA over whichever transport the client
/// is currently using (REST or DIDComm), writing the returned
/// armored bundle to disk.
///
/// The VTA runs the same shared library fn for every transport and
/// the offline `vta bootstrap provision-integration` CLI.
/// `VtaClient::provision_integration` sends the signed
/// `provision/integration/0.3` Trust Task over whichever transport the
/// open session holds (TSP, DIDComm, or HTTPS on `/trust-tasks`). The
/// relayer (this session) and the VP holder may differ: the bundle is
/// sealed to the holder, so the relayer cannot open it.
#[allow(clippy::too_many_arguments)]
pub async fn run_provision_integration(
    client: &vta_sdk::client::VtaClient,
    request: PathBuf,
    context: Option<String>,
    assertion: String,
    vc_validity_seconds: Option<i64>,
    out: PathBuf,
    create_context: bool,
    admin_scope: String,
) -> Result<(), Box<dyn std::error::Error>> {
    use vta_sdk::provision_integration::http::{
        AdminScope, AssertionMode as WireAssertionMode, ProvisionIntegrationRequest,
    };

    // 1. Parse the integration's VP (but don't verify locally — the
    //    server does the authoritative verification).
    //
    //    Two views of the same document, deliberately. `vp_raw` is what
    //    goes on the wire: this VP was signed by the integration, not by
    //    us, so relaying the typed struct would re-render it in the SDK's
    //    casing and the maintainer would verify bytes the holder never
    //    signed. `vp` is a local read-only view, used only to resolve the
    //    context hint below.
    let request_json =
        fs::read_to_string(&request).map_err(|e| format!("read {}: {e}", request.display()))?;
    let vp_raw: serde_json::Value = serde_json::from_str(&request_json)
        .map_err(|e| format!("parse BootstrapRequest (VP): {e}"))?;
    let vp: vta_sdk::provision_integration::BootstrapRequest =
        serde_json::from_value(vp_raw.clone())
            .map_err(|e| format!("parse BootstrapRequest (VP): {e}"))?;

    // 2. Resolve context: explicit > hint > fail. If both present they
    //    must agree.
    let target_context = resolve_target_context_wire(&vp, context)?;

    // 3. Map assertion flag.
    let assertion_mode = match assertion.as_str() {
        "did-signed" | "didsigned" | "did_signed" => WireAssertionMode::DidSigned,
        "pinned-only" | "pinnedonly" | "pinned_only" | "pinned" => WireAssertionMode::PinnedOnly,
        other => {
            return Err(format!(
                "invalid --assertion value '{other}' — use 'did-signed' or 'pinned-only'"
            )
            .into());
        }
    };

    // 3b. Map the admin-scope flag. Clap's `value_parser` already rejects
    //     anything outside the pair, so the fallthrough is a wiring bug rather
    //     than operator input — say so instead of inventing a default, which
    //     would silently narrow a grant someone asked to widen.
    let admin_scope = match admin_scope.as_str() {
        "context" => AdminScope::Context,
        "unrestricted" => AdminScope::Unrestricted,
        other => {
            return Err(format!(
                "invalid --admin-scope value '{other}' — use 'context' or 'unrestricted'"
            )
            .into());
        }
    };

    // 4. Submit.
    let resp = client
        .provision_integration(ProvisionIntegrationRequest {
            request: vp_raw,
            // `--context` is required on the pnm-cli surface today, so
            // we always pass a concrete value. The wire field is
            // `Option<String>` per the canonical spec; future flag
            // changes can pass `None` to opt into VTA-side inference.
            context: Some(target_context.clone()),
            assertion: Some(assertion_mode),
            vc_validity_seconds,
            create_context,
            admin_scope,
        })
        .await?;

    // 5. Write bundle + print summary.
    fs::write(&out, resp.bundle.as_bytes()).map_err(|e| format!("write {}: {e}", out.display()))?;

    eprintln!(
        "Integration provisioned via {} — sealed bundle written to {}",
        client.endpoint_label(),
        out.display()
    );
    eprintln!();
    eprintln!("  Bundle-Id:       {}", resp.summary.bundle_id_hex);
    if resp.summary.context_created {
        eprintln!("  Context:         {target_context} (created inline via --create-context)");
    } else if create_context {
        eprintln!(
            "  Context:         {target_context} (already existed; --create-context was a no-op)"
        );
    } else {
        eprintln!("  Context:         {target_context}");
    }
    eprintln!("  Client DID:      {}", resp.summary.client_did);
    if resp.summary.admin_rolled_over {
        eprintln!(
            "  Admin DID:       {} (VTA-minted, rolled over from client)",
            resp.summary.admin_did
        );
        if let Some(ref admin_tpl) = resp.summary.admin_template_name {
            eprintln!("  Admin template:  {admin_tpl}");
        }
    } else {
        eprintln!("  Admin DID:       {} (== client)", resp.summary.admin_did);
    }
    if let Some(ref integration_did) = resp.summary.integration_did {
        eprintln!("  Integration DID: {integration_did}");
    } else {
        eprintln!("  Integration DID: (none — admin-rotation only)");
    }
    if let (Some(name), Some(kind)) = (
        resp.summary.template_name.as_deref(),
        resp.summary.template_kind.as_deref(),
    ) {
        eprintln!("  Template:        {name} ({kind})");
    }
    eprintln!("  Secrets:         {}", resp.summary.secret_count);
    eprintln!("  Outputs:         {}", resp.summary.output_count);
    // Printed as hex, because that is what `--expect-digest` takes and what an
    // operator reads out loud. The wire carries a multibase multihash as of
    // `provision/integration/0.3`; the two are the same digest in two
    // encodings, and the human-facing one should not change under an operator
    // mid-migration.
    let digest_hex = resp
        .digest_multibase
        .as_deref()
        .map(vta_sdk::sealed_transfer::multibase_digest_to_hex)
        .transpose()
        .unwrap_or(None);
    match digest_hex {
        Some(hex) => {
            eprintln!("  SHA-256 digest:  {hex}");
            eprintln!();
            eprintln!(
                "Communicate the digest to the integration's operator out-of-band so they can\n  \
                 verify the bundle on first boot:\n  \
                 pnm bootstrap open --bundle <file> --expect-digest {hex}",
            );
        }
        // The member is OPTIONAL from 0.3 on. Say so rather than print an empty
        // line an operator might read as a digest of nothing.
        None => {
            eprintln!("  SHA-256 digest:  (not supplied by this VTA)");
            eprintln!();
        }
    }
    Ok(())
}

fn resolve_target_context_wire(
    request: &vta_sdk::provision_integration::BootstrapRequest,
    explicit: Option<String>,
) -> Result<String, Box<dyn std::error::Error>> {
    use vta_sdk::provision_integration::BootstrapAsk;
    let hint = match &request.ask {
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

/// `--slug`, else the VTA DID's tail. `--vta-url` has no DID to derive from.
fn connect_slug(
    explicit: Option<String>,
    vta_did: Option<&str>,
) -> Result<String, Box<dyn std::error::Error>> {
    match (explicit, vta_did) {
        (Some(slug), _) => Ok(slug),
        (None, Some(did)) => Ok(default_slug(did)),
        (None, None) => {
            Err("--slug is required with --vta-url: it names the VTA in pnm config".into())
        }
    }
}

fn default_slug(vta_did: &str) -> String {
    vta_did.rsplit(':').next().unwrap_or("vta").to_string()
}

#[cfg(test)]
mod tests {
    use super::{
        AssertionProof, OpenedArmored, SealedPayloadV1, check_and_show, format_epoch, parse_var,
    };
    use serde_json::Value;
    use vta_cli_common::render::overheard;
    use vta_cli_common::test_support::stays_in_its_place;
    fn opened(payload: Value, producer: &str) -> OpenedArmored {
        OpenedArmored {
            payload: serde_json::from_value(payload).unwrap(),
            producer: vta_sdk::sealed_transfer::ProducerAssertion {
                producer_did: producer.into(),
                proof: AssertionProof::PinnedOnly,
            },
            bundle_id: [0; 16],
            bundle_id_hex: "00".into(),
            digest: "ab".into(),
            client_x25519_pub: [0; 32],
            kem_key: None,
            ml_kem_1024_key: None,
        }
    }

    fn template(name: &str, kind: &str, url: &str) -> Value {
        serde_json::json!({ "template_bootstrap": {
            "authorization": {}, "secrets": {},
            "config": {
                "template_name": name, "template_kind": kind,
                "did_document": {}, "outputs": [], "vta_url": url,
                "vta_trust": { "vta_did": "did:webvh:QmA:vta.example", "vta_did_document": {} },
            },
        }})
    }

    fn admin_credential(vta: &str) -> Value {
        serde_json::json!({ "admin_credential": {
            "did": "did:key:z6MkB", "privateKeyMultibase": "zTest", "vtaDid": vta,
        }})
    }

    /// What is shown, and the refusal if there is one.
    fn show(
        bundle: &OpenedArmored,
        digest: Option<&str>,
        pinned: Option<&str>,
        write: bool,
    ) -> (String, Option<String>) {
        let mut refused = None;
        let said = overheard(|| {
            refused = check_and_show(
                bundle,
                digest,
                pinned,
                write.then_some(std::path::Path::new("unused")),
            )
            .err()
            .map(|e| e.to_string());
        });
        (said, refused)
    }

    #[test]
    fn what_a_bundle_says_stays_in_its_place() {
        let values = serde_json::json!({
            "producer": "did:key:z6MkA", "name": "didcomm-mediator", "kind": "mediator",
            "url": "https://vta.example", "did": "did:webvh:QmB:mediator.example",
        });
        stays_in_its_place(&values, |v| {
            let is = |k: &str| v[k].as_str().unwrap();
            let bundle = opened(template(is("name"), is("kind"), is("url")), is("producer"));
            check_and_show(&bundle, Some("ab"), None, None).unwrap();
            let secrets = serde_json::json!({ "did_secrets": { "did": is("did"), "secrets": [] } });
            check_and_show(&opened(secrets, is("producer")), Some("ab"), None, None).unwrap();
        });
    }

    #[test]
    fn what_was_checked_is_said_before_what_the_bundle_says() {
        let url = "https://vta.example";
        let bundle = opened(
            template("didcomm-mediator", "mediator", url),
            "did:key:z6MkA",
        );
        for (digest, words) in [(Some("ab"), "digest-only"), (None, "digest NOT checked")] {
            let (said, refused) = show(&bundle, digest, None, false);
            assert_eq!(refused, None);
            let at = said.find("VC NOT verified").expect("the result is shown");
            assert!(said.contains(words), "{said}");
            assert!(at < said.find("did:key:z6MkA").unwrap(), "{said}");
            assert!(at < said.find("didcomm-mediator").unwrap(), "{said}");
        }
        let (said, _) = show(
            &opened(admin_credential("did:key:zV"), "did:key:z6MkA"),
            None,
            None,
            false,
        );
        assert!(
            said.find("Digest NOT checked").unwrap() < said.find("did:key:z6MkA").unwrap(),
            "{said}"
        );
    }

    #[test]
    fn nothing_of_a_refused_bundle_is_shown() {
        let url = "https://vta.example";
        let bundle = opened(
            template("didcomm-mediator", "mediator", url),
            "did:key:z6MkA",
        );
        let credential = opened(admin_credential("did:key:zVta"), "did:key:z6MkA");
        for (bundle, digest, pinned, write) in [
            (&bundle, Some("ab"), Some("did:key:zOther"), false),
            // A payload that is no admin credential cannot be written.
            (&bundle, Some("ab"), None, true),
            (&credential, Some("ab"), Some("did:key:zOther"), false),
            (&credential, Some("ab"), Some("did:key:zOther"), true),
            // Neither a digest nor a signature.
            (&credential, None, Some("did:key:zVta"), true),
        ] {
            let (said, refused) = show(bundle, digest, pinned, write);
            assert!(refused.is_some(), "{said}");
            assert_eq!(said, "");
        }
    }

    #[tokio::test]
    async fn a_template_bundle_is_judged_by_the_pinned_vta() {
        vta_cli_common::test_bundles::check_open(|bundle, digest_checked, vta| {
            show(
                bundle,
                digest_checked.then_some("checked"),
                Some(vta),
                false,
            )
        })
        .await;
    }

    #[tokio::test]
    async fn a_grant_to_write_is_verified_before_it_is_shown() {
        use vta_cli_common::test_bundles::{Dir, Maker, Proof};
        let dir = Dir::new();
        let vta = Maker {
            proof: Proof::Unsigned,
            ..Maker::did_key()
        };
        let created = dir.request();
        let own = affinidi_crypto::did_key::ed25519_pub_to_did_key(
            &created.request.decode_client_ed25519_pub().unwrap(),
        );
        let grant = |admin: &str| {
            SealedPayloadV1::ContextAdminGrant(Box::new(
                vta_sdk::context_provision::ContextAdminGrantBundle::new(
                    "app",
                    "App",
                    &vta.did,
                    admin,
                    u64::MAX,
                ),
            ))
        };

        let bundle = vta.seal(&dir, &created, &grant(&own)).await;
        let digest = bundle.digest.clone();
        let mut verified = None;
        let said = overheard(|| {
            let secret = Some(created.secret_path.as_path());
            verified = check_and_show(&bundle, Some(&digest), Some(&vta.did), secret).unwrap();
        });
        let Some(super::Verified::Grant(verified)) = verified else {
            panic!("a grant: {said}");
        };
        assert_eq!(verified.grant.admin_did, own);
        let at = said
            .find("The credential is for the pinned VTA DID")
            .expect("said");
        assert!(
            at < said.find("Payload: ContextAdminGrant").unwrap(),
            "{said}"
        );

        // Without its digest, or for another key than this request's.
        let created_again = dir.request();
        let other = vta
            .seal(&dir, &created_again, &grant("did:key:zOther"))
            .await;
        for (created, bundle, digest, why) in [
            (&created, &bundle, None, "no producer signature"),
            (
                &created_again,
                &other,
                Some(other.digest.as_str()),
                "not this request's key",
            ),
        ] {
            let secret = created.secret_path.as_path();
            let mut refused = String::new();
            let said = overheard(|| {
                refused = match check_and_show(bundle, digest, Some(&vta.did), Some(secret)) {
                    Ok(_) => panic!("shown"),
                    Err(e) => e.to_string(),
                };
            });
            assert!(refused.contains(why), "{refused}");
            assert_eq!(said, "");
            assert!(secret.exists(), "a refusal keeps the request's secret");
        }
    }

    #[test]
    fn a_pinned_did_without_a_digest_says_both() {
        let bundle = opened(admin_credential("did:key:zVta"), "did:key:z6MkA");
        let (said, refused) = show(&bundle, None, Some("did:key:zVta"), false);
        assert_eq!(refused, None);
        for words in ["was not verified", "Digest NOT checked"] {
            assert!(said.contains(words), "{said}");
        }
    }

    #[test]
    fn a_vc_that_is_not_verified_says_the_pinned_did_was_not_used() {
        let mut payload = template("didcomm-mediator", "mediator", "https://vta.example");
        payload = serde_json::json!({ "template_bootstrap_v2": payload["template_bootstrap"] });
        let bundle = opened(payload, "did:key:z6MkA");
        let (said, _) = show(&bundle, Some("ab"), Some("did:key:zVta"), false);
        assert!(said.contains("--expect-vta-did was not used"), "{said}");
    }

    #[test]
    fn what_became_of_a_pinned_did_is_said() {
        let secrets =
            serde_json::json!({ "did_secrets": { "did": "did:key:z6MkB", "secrets": [] } });
        let secrets = opened(secrets, "did:key:z6MkA");
        let credential = opened(admin_credential("did:key:zVta"), "did:key:z6MkA");
        for (bundle, write, words) in [
            (&secrets, false, "Not verified against --expect-vta-did"),
            (&credential, false, "Who made the bundle was not verified"),
            (
                &credential,
                true,
                "The credential is for the pinned VTA DID",
            ),
        ] {
            let (said, refused) = show(bundle, Some("ab"), Some("did:key:zVta"), write);
            assert_eq!(refused, None);
            let at = said.find(words).unwrap_or_else(|| panic!("{said}"));
            assert!(at < said.find("Producer DID").unwrap(), "{said}");
        }
    }

    /// chrono's `DateTime::from_timestamp(..).to_rfc3339()`: `+00:00`; past
    /// what it could write, the number.
    #[test]
    fn format_epoch_writes_chronos_form() {
        assert_eq!(format_epoch(1_797_138_000), "2026-12-13T05:00:00+00:00");
        assert_eq!(format_epoch(0), "1970-01-01T00:00:00+00:00");
        assert_eq!(format_epoch(u64::MAX), u64::MAX.to_string());
    }

    const CLAIM_DID: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    const VTA_DID: &str =
        "did:webvh:Qmd1FCL9Vj2vJ433UDfC9MBstK6W6QWSQvYyeNn8va2fai:identity.example.com";

    async fn fixture_resolver(doc: Value) -> affinidi_did_resolver_cache_sdk::DIDCacheClient {
        let mut resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
            vta_sdk::resolver::build_did_cache_config(None),
        )
        .await
        .unwrap();
        // These fixtures exercise endpoint selection, not log verification.
        resolver
            .add_did_document(VTA_DID, serde_json::from_value(doc).unwrap())
            .await;
        resolver
    }

    #[tokio::test]
    async fn connect_resolves_advertised_rest_host_port_and_path() {
        let resolver = fixture_resolver(serde_json::json!({
            "id": VTA_DID,
            "service": [
                {"id": format!("{VTA_DID}#tsp"), "type": "TSPTransport", "serviceEndpoint": "did:example:mediator"},
                {"id": format!("{VTA_DID}#custom-rest"), "type": "VTARest", "serviceEndpoint": "https://api.example.com:8443/vta/"}
            ]
        })).await;
        assert_eq!(
            super::resolve_connect_url(VTA_DID, &resolver)
                .await
                .unwrap(),
            "https://api.example.com:8443/vta"
        );
    }

    #[tokio::test]
    async fn connect_guards_did_advertised_rest_endpoints() {
        use vta_sdk::http::EndpointPolicy;

        for (url, public_allowed, private_allowed) in [
            ("https://api.example.com:8443/vta/", true, true),
            ("http://localhost:8100/vta/", true, true),
            ("http://127.0.0.1:8100/", true, true),
            ("http://[::1]:8100/", true, true),
            ("http://api.example.com/", false, false),
            ("http://10.0.0.5/", false, false),
            ("https://169.254.169.254/latest/meta-data/", false, false),
            ("https://[fe80::1]/", false, false),
            ("https://[fd00:ec2::254]/", false, false),
            ("https://metadata.google.internal/", false, false),
            (
                "https://operator:fixture-secret@api.example.com/",
                false,
                false,
            ),
            ("https://[::ffff:10.0.0.5]/", false, false),
            ("https://[::ffff:169.254.169.254]/", false, false),
            ("https://0.0.0.0/", false, false),
            ("https://192.0.2.1/", false, false),
            ("https://10.0.0.5:8443/vta/", false, true),
            ("https://192.168.1.10/", false, true),
            ("https://[fd00::1]/", false, true),
            ("https://100.64.0.1/", false, true),
            ("https://vta.internal/", false, true),
            ("file:///tmp/vta", false, false),
        ] {
            let resolver = fixture_resolver(serde_json::json!({
                "id": VTA_DID,
                "service": [{
                    "id": format!("{VTA_DID}#custom-rest"),
                    "type": "VTARest",
                    "serviceEndpoint": url,
                }],
            }))
            .await;
            for (policy, allowed) in [
                (EndpointPolicy::public_only(), public_allowed),
                (EndpointPolicy::private_allowed(), private_allowed),
            ] {
                let result =
                    super::resolve_connect_url_with_policy(VTA_DID, &resolver, policy).await;
                if allowed {
                    assert_eq!(result.unwrap(), url.trim_end_matches('/'));
                } else {
                    let error = result
                        .expect_err("unsafe DID endpoint must not fall back to its host")
                        .to_string();
                    assert!(error.contains(VTA_DID), "{error}");
                    assert!(!error.contains("fixture-secret"), "{error}");
                    // A guard rejection must not advertise --vta-url as its
                    // remedy: that flag skips this guard entirely, so
                    // suggesting it here would teach operators to route
                    // around the control rather than decide about it.
                    assert!(!error.contains("--vta-url"), "{error}");
                    if private_allowed {
                        assert!(error.contains("VTA_ALLOW_PRIVATE_ENDPOINTS"), "{error}");
                        assert!(error.contains("--allow-private-endpoints"), "{error}");
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn connect_refuses_missing_rest_or_wrong_document_instead_of_guessing_url() {
        for doc in [
            serde_json::json!({"id": VTA_DID}),
            serde_json::json!({"id": "did:web:other.example.com", "service": [
                {"id": "did:web:other.example.com#rest", "type": "VTARest", "serviceEndpoint": "https://api.example.com"}
            ]}),
        ] {
            let resolver = fixture_resolver(doc).await;
            let error = super::resolve_connect_url(VTA_DID, &resolver)
                .await
                .unwrap_err()
                .to_string();
            assert!(error.contains(VTA_DID));
            // Bootstrap resolution is local-only by design; say so, or an
            // operator whose egress reaches only a resolver sidecar reads
            // this as "the DID log is not published yet".
            assert!(error.contains("PNM_RESOLVER_URL"), "{error}");
            assert!(error.contains("--vta-url"));
        }
    }

    #[tokio::test]
    async fn connect_resolution_failure_names_did_and_explicit_fallback() {
        let resolver = fixture_resolver(serde_json::json!({"id": VTA_DID})).await;
        let did = "did:unsupported:bootstrap-target";
        let error = super::resolve_connect_url(did, &resolver)
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains(did));
        assert!(error.contains("--vta-url"));
    }

    // ── the hand-over's successor key (VTI-CLT-036, #3248 class) ────────

    const ADMIN_DID: &str = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";

    fn session(client_did: &str, vta_did: &str) -> vta_sdk::session::SessionInfo {
        vta_sdk::session::SessionInfo {
            client_did: client_did.into(),
            vta_did: Some(vta_did.into()),
            private_key_multibase: "z-not-a-real-key".into(),
        }
    }

    /// A fresh acknowledgement means no earlier run of this claim committed:
    /// whatever key sits under the slug or the claim is not this hand-over's,
    /// and a new one is minted.
    #[test]
    fn a_fresh_hand_over_never_reuses_a_key_found_in_place() {
        use super::{Resume, reusable_successor};
        assert!(
            reusable_successor(
                Resume::No,
                Some(session(ADMIN_DID, VTA_DID)),
                Some(session(ADMIN_DID, VTA_DID)),
                CLAIM_DID,
                VTA_DID,
            )
            .is_none()
        );
    }

    /// A resume reuses the key staged for this claim first, an older pnm's
    /// slug session only for this VTA, and never the claim key itself.
    #[test]
    fn a_resumed_hand_over_reuses_only_a_key_staged_for_this_vta() {
        use super::{Resume, reusable_successor};
        let other = "did:key:z6MkOther";
        let pick = |bound, legacy| {
            reusable_successor(Resume::Yes, bound, legacy, CLAIM_DID, VTA_DID).map(|s| s.client_did)
        };
        assert_eq!(
            pick(
                Some(session(ADMIN_DID, VTA_DID)),
                Some(session(other, VTA_DID))
            )
            .as_deref(),
            Some(ADMIN_DID)
        );
        assert_eq!(
            pick(None, Some(session(other, VTA_DID))).as_deref(),
            Some(other)
        );
        assert_eq!(
            pick(None, Some(session(other, "did:webvh:x:elsewhere"))),
            None
        );
        assert_eq!(pick(Some(session(CLAIM_DID, VTA_DID)), None), None);
        assert_eq!(pick(None, None), None);
    }

    fn entry(subject: &str, role: &str, created_by: &str) -> vta_sdk::client::AclEntryResponse {
        serde_json::from_value(serde_json::json!({
            "subject": subject,
            "role": role,
            "scopes": [],
            "createdAt": "2026-12-12T00:00:00Z",
            "createdBy": created_by,
        }))
        .expect("an AclEntry")
    }

    /// The hand-over is complete only when the long-term DID's entry is the
    /// claim's bootstrap entry, rotated. An entry some earlier enrolment left
    /// for the same key authenticates just as well, and would otherwise be
    /// reported as success with the claim key destroyed; so would the
    /// bootstrap entry itself, unrotated (VTI-CLT-031).
    #[test]
    fn a_hand_over_is_confirmed_only_by_the_entry_this_claim_wrote() {
        use super::{MODE_B_WRITER, check_handed_over};
        assert!(
            check_handed_over(
                &entry(ADMIN_DID, "admin", MODE_B_WRITER),
                CLAIM_DID,
                ADMIN_DID
            )
            .is_ok()
        );
        // A VTA from before the hand-off was withdrawn recorded the claim DID.
        assert!(
            check_handed_over(&entry(ADMIN_DID, "admin", CLAIM_DID), CLAIM_DID, ADMIN_DID).is_ok()
        );
        let unrotated: vta_sdk::client::AclEntryResponse =
            serde_json::from_value(serde_json::json!({
                "subject": ADMIN_DID,
                "role": "admin",
                "scopes": [],
                "createdAt": "2026-12-12T00:00:00Z",
                "createdBy": MODE_B_WRITER,
                "ext": { "org.openvtc.claim-by": "2027-01-15T08:00:00Z" },
            }))
            .expect("an AclEntry");
        let pending = check_handed_over(&unrotated, CLAIM_DID, ADMIN_DID).unwrap_err();
        assert!(pending.contains("not rotated"), "{pending}");
        let foreign = check_handed_over(
            &entry(ADMIN_DID, "admin", "did:key:z6MkSomeOtherAdmin"),
            CLAIM_DID,
            ADMIN_DID,
        )
        .unwrap_err();
        assert!(foreign.contains("not by this claim"), "{foreign}");
        assert!(check_handed_over(&entry(ADMIN_DID, "admin", ""), CLAIM_DID, ADMIN_DID).is_err());
        assert!(
            check_handed_over(&entry(ADMIN_DID, "reader", CLAIM_DID), CLAIM_DID, ADMIN_DID)
                .is_err()
        );
        assert!(
            check_handed_over(
                &entry("did:key:z6MkElse", "admin", CLAIM_DID),
                CLAIM_DID,
                ADMIN_DID
            )
            .is_err()
        );
    }

    #[test]
    fn connect_slug_needs_a_source() {
        assert_eq!(
            super::connect_slug(Some("acme".into()), Some(VTA_DID)).unwrap(),
            "acme"
        );
        assert_eq!(
            super::connect_slug(None, Some(VTA_DID)).unwrap(),
            "identity.example.com"
        );
        let error = super::connect_slug(None, None).unwrap_err().to_string();
        assert!(error.contains("--slug"), "{error}");
    }

    #[test]
    fn connect_anchor_flag_matrix() {
        let valid = "ab12".repeat(24);
        for opt_out in [false, true] {
            for pcr0 in [None, Some(valid.as_str())] {
                // PCR8 is an additional pin, never an anchor on its own:
                // it measures the signing certificate, not the image.
                for pcr8 in [None, Some(valid.as_str())] {
                    let expected = pcr0.is_some() != opt_out;
                    assert_eq!(
                        super::validate_connect_anchor(opt_out, pcr0, pcr8, None).is_ok(),
                        expected,
                        "opt_out={opt_out}, pcr0={pcr0:?}, pcr8={pcr8:?}",
                    );
                }
            }
        }
    }

    #[test]
    fn connect_accepts_valid_normalized_pcr0_as_sole_anchor() {
        let pcr0 = "ab12".repeat(24);
        for value in [
            pcr0.clone(),
            pcr0.to_uppercase(),
            format!("0x{pcr0}"),
            format!(" \t0X{}\n ", "AB12 \t".repeat(24)),
        ] {
            super::validate_connect_anchor(false, Some(&value), None, None).unwrap();
            super::validate_connect_anchor(false, Some(&value), Some(&value), None).unwrap();
        }
    }

    /// Both pins, not just PCR0. `/bootstrap/request` closes the first-boot
    /// carve-out server-side before it answers, so a pin rejected
    /// only at `check_pcrs` — after the POST — is rejected once the VTA's
    /// one-shot bootstrap has already been spent. A typo'd `--expect-pcr8`
    /// must therefore fail here, with nothing sent.
    #[tokio::test]
    async fn connect_rejects_malformed_pcrs_before_resolving_or_posting() {
        let valid = "ab12".repeat(24);
        for value in [
            "".to_string(),
            " ".to_string(),
            "0x".to_string(),
            " \t0X\n".to_string(),
            "abcd".to_string(),
            "a".repeat(95),
            "a".repeat(97),
            format!("{}g", "a".repeat(95)),
        ] {
            // `which` names the malformed pin; the other is well-formed, so a
            // failure can only come from the one under test.
            for (which, pcr0, pcr8) in [
                (0u8, Some(value.clone()), None),
                (0, Some(value.clone()), Some(valid.clone())),
                (8, Some(valid.clone()), Some(value.clone())),
                // A malformed PCR8 alongside another valid anchor still fails:
                // the pin is checked, not merely consulted when it is load-bearing.
                (8, None, Some(value.clone())),
            ] {
                for opt_out in [false, true] {
                    for by_did in [true, false] {
                        let mut config = crate::config::PnmConfig::default();
                        // Invalid targets fail differently if preflight is skipped.
                        // Neither target can contact an external service in a regression.
                        let error = super::run_connect(
                            by_did.then(|| "did:unsupported:bootstrap-target".into()),
                            (!by_did).then(|| "not-a-url".into()),
                            opt_out,
                            pcr0.clone(),
                            pcr8.clone(),
                            None,
                            Some(CLAIM_DID.into()),
                            None,
                            &mut config,
                        )
                        .await
                        .unwrap_err();
                        assert!(
                            matches!(
                                error.downcast_ref::<vta_sdk::attestation::ConfigAttestationVerifyError>(),
                                Some(vta_sdk::attestation::ConfigAttestationVerifyError::InvalidExpectedPcr { which: actual, .. })
                                    if *actual == which
                            ),
                            "which={which}, value={value:?}, error={error}"
                        );
                        assert!(config.vtas.is_empty());
                        assert!(config.default_vta.is_none());
                    }
                }
            }
        }
    }

    /// A claim DID that is not an Ed25519 `did:key` (a pasted private key, a
    /// typo) is refused with nothing resolved, sent or registered.
    #[tokio::test]
    async fn connect_rejects_malformed_claim_did_before_resolving_or_posting() {
        let pcr0 = "ab12".repeat(24);
        for bad in [
            "",
            "did:web:example.com",
            "z3u2en7t5LR2WtQH5PfsRMFLNBXLXmkDTqQr4nvXcrJ8e",
        ] {
            let mut config = crate::config::PnmConfig::default();
            let error = super::run_connect(
                Some("did:unsupported:bootstrap-target".into()),
                None,
                false,
                Some(pcr0.clone()),
                None,
                None,
                Some(bad.into()),
                None,
                &mut config,
            )
            .await
            .unwrap_err()
            .to_string();
            assert!(error.contains("Ed25519 did:key"), "{bad}: {error}");
            assert!(config.vtas.is_empty());
            assert!(config.default_vta.is_none());
        }
    }

    #[test]
    fn connect_missing_anchor_explains_all_routes() {
        // PCR8 alone leaves the image unpinned, so it must land on the same
        // error rather than reading as a satisfied anchor.
        for pcr8 in [None, Some("ab12".repeat(24))] {
            let error = super::validate_connect_anchor(false, None, pcr8.as_deref(), None)
                .unwrap_err()
                .to_string();
            for route in ["--expect-pcr0", "--no-verify-pcr0"] {
                assert!(error.contains(route), "{error}");
            }
            assert!(error.contains("no key material"), "{error}");
        }
    }

    const KEY_ARN: &str =
        "arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab";

    /// VTI-B034: `--expect-key-arn` is syntax-checked with the PCR pins, before
    /// any network I/O, and needs `--expect-pcr0` (an unpinned image could
    /// report any configuration).
    #[test]
    fn connect_key_arn_is_checked_before_anything_is_sent() {
        let pcr0 = "ab12".repeat(24);
        super::validate_connect_anchor(false, Some(&pcr0), None, Some(KEY_ARN)).unwrap();
        for bad in [
            "",
            "arn:aws:kms:us-east-1:111122223333:alias/tenant",
            "arn:aws:kms:us-east-1:1111:key/abcd",
            "arn:aws:kms::111122223333:key/abcd",
            "arn:aws:kms:us-east-1:111122223333:key/",
            "arn:aws:s3:::bucket",
            " arn:aws:kms:us-east-1:111122223333:key/abcd",
        ] {
            let error = super::validate_connect_anchor(false, Some(&pcr0), None, Some(bad))
                .unwrap_err()
                .to_string();
            assert!(error.contains("not a KMS key ARN"), "{bad:?}: {error}");
        }
        for opt_out in [false, true] {
            let error = super::validate_connect_anchor(opt_out, None, None, Some(KEY_ARN))
                .unwrap_err()
                .to_string();
            assert!(error.contains("--expect-pcr0"), "{error}");
        }
    }

    #[test]
    fn config_report_request_is_anonymous_and_addressed() {
        let nonce = [7u8; 32];
        let doc: Value =
            serde_json::from_str(&super::config_report_request(VTA_DID, &nonce).unwrap()).unwrap();
        assert_eq!(
            doc["type"],
            vta_sdk::trust_tasks::TASK_ATTESTATION_CONFIG_REPORT_0_1
        );
        assert_eq!(doc["recipient"], VTA_DID);
        assert!(doc.get("issuer").is_none(), "{doc}");
        assert!(doc.get("proof").is_none(), "{doc}");
        assert!(doc["issuedAt"].is_string(), "{doc}");
        assert_eq!(doc["payload"]["nonce"], hex::encode(nonce));
    }

    #[test]
    fn config_report_parsing_fails_closed() {
        // What the VTA sends (vta-service `handle_config_report`): the
        // schema's patterns, and `generatedAt` as an RFC 3339 date-time.
        let report = serde_json::json!({
            "configDigestSha384": "A".repeat(64),
            "configView": "e30=",
            "nonce": "0".repeat(64),
            "teeType": "nitro",
            "evidence": "AAAA",
            "generatedAt": "2026-12-16T17:01:52Z"
        });
        let ok = serde_json::json!({ "type": "x#response", "payload": report });
        let parsed = super::parse_config_report(ok.to_string().as_bytes()).unwrap();
        assert_eq!(parsed.generated_at, 1_797_440_512);
        assert_eq!(parsed.tee_type, "nitro");
        assert_eq!(parsed.config_view, "e30=");
        let mut unix_seconds = report.clone();
        unix_seconds["generatedAt"] = serde_json::json!(0);
        for bad in [
            serde_json::json!({ "type": "x#response", "payload": unix_seconds }),
            serde_json::json!({ "type": "x#error", "payload": { "code": "notAttested" } }),
            serde_json::json!({ "type": "x#response" }),
            serde_json::json!({ "type": "x#response", "payload": { "extra": 1 } }),
        ] {
            assert!(
                super::parse_config_report(bad.to_string().as_bytes()).is_err(),
                "{bad}"
            );
        }
        assert!(super::parse_config_report(b"not json").is_err());
    }

    /// A config attestation that does not verify is a refusal. `run_connect`
    /// runs this before `/bootstrap/request`, so such a VTA is never claimed.
    /// (The key comparison itself is `verify_config_attestation`'s, tested in
    /// vta-sdk against synthetic Nitro quotes.)
    #[tokio::test]
    async fn unverifiable_config_attestation_refuses_before_the_claim() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base_url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let mut paths = Vec::new();
            while let Ok(Ok((mut sock, _))) =
                tokio::time::timeout(std::time::Duration::from_secs(2), listener.accept()).await
            {
                let mut buf = vec![0u8; 64 * 1024];
                let n = sock.read(&mut buf).await.unwrap();
                let head = String::from_utf8_lossy(&buf[..n]).to_string();
                paths.push(head.lines().next().unwrap_or_default().to_string());
                // A well-formed report whose evidence is not a Nitro quote.
                let body = serde_json::json!({
                    "type": "https://trusttasks.org/spec/vta/attestation/config-report/0.1#response",
                    "payload": {
                        "configDigestSha384": "A".repeat(64),
                        "configView": "e30=",
                        "nonce": "0".repeat(64),
                        "teeType": "nitro",
                        "evidence": "AAAA",
                        "generatedAt": "2026-12-16T17:01:52Z"
                    }
                })
                .to_string();
                let resp = format!(
                    "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
                    body.len()
                );
                sock.write_all(resp.as_bytes()).await.unwrap();
            }
            paths
        });

        let error = super::verify_attested_key_arn(
            &vta_sdk::http::rest_client(),
            &base_url,
            VTA_DID,
            &"ab12".repeat(24),
            None,
            KEY_ARN,
        )
        .await
        .unwrap_err()
        .to_string();
        assert!(error.contains("refusing to claim"), "{error}");
        let requests = server.await.unwrap();
        assert_eq!(requests.len(), 1, "{requests:?}");
        assert!(
            requests[0].starts_with("POST /trust-tasks "),
            "{requests:?}"
        );
    }

    /// A resume is offered only for a VTA this slug registered — which pnm
    /// does only after a verified, pinned acknowledgement.
    #[test]
    fn hand_over_resumes_only_an_acknowledged_claim() {
        let mut config = crate::config::PnmConfig::default();
        assert!(!super::pending_hand_over(&config, "acme", VTA_DID));
        config.vtas.insert(
            "acme".into(),
            crate::config::VtaConfig {
                name: "acme".into(),
                vta_did: Some(VTA_DID.into()),
                url: None,
                mediator_did: None,
            },
        );
        assert!(super::pending_hand_over(&config, "acme", VTA_DID));
        assert!(!super::pending_hand_over(
            &config,
            "acme",
            "did:web:other.example.com"
        ));
        assert!(!super::pending_hand_over(&config, "other", VTA_DID));
    }

    #[test]
    fn parse_var_plain_string() {
        let (k, v) = parse_var("URL=https://mediator.example.com").unwrap();
        assert_eq!(k, "URL");
        assert_eq!(v, Value::String("https://mediator.example.com".into()));
    }

    #[test]
    fn parse_var_json_types_round_trip() {
        assert_eq!(parse_var("N=42").unwrap().1, Value::Number(42.into()));
        assert_eq!(parse_var("B=true").unwrap().1, Value::Bool(true));
        assert!(parse_var(r#"A=[1,2]"#).unwrap().1.is_array());
    }

    #[test]
    fn parse_var_value_may_contain_equals() {
        let (_, v) = parse_var("URL=https://m.example.com?x=1").unwrap();
        assert_eq!(v.as_str(), Some("https://m.example.com?x=1"));
    }

    #[test]
    fn parse_var_missing_equals_errors() {
        assert!(parse_var("LONELY").is_err());
    }

    #[test]
    fn parse_var_empty_key_errors() {
        assert!(parse_var("=value").is_err());
    }

    fn scratch_path(name: &str) -> std::path::PathBuf {
        let mut p = std::env::temp_dir();
        p.push(format!("pnm-open-out-{name}-{}.json", std::process::id()));
        p
    }

    fn sample_bundle() -> vta_sdk::credentials::CredentialBundle {
        vta_sdk::credentials::CredentialBundle {
            did: "did:key:z6MkTest".into(),
            private_key_multibase: "z3SecretTest".into(),
            vta_did: "did:webvh:QmTest:vta.example.com:vta".into(),
            vta_url: Some("https://vta.example.com".into()),
        }
    }

    /// The on-disk field names are the contract with file-based consumers
    /// (the trust registry's `TR_VTA_CREDENTIAL` parses exactly these), so
    /// assert the serde renames rather than the Rust field names.
    #[test]
    fn written_credential_uses_wire_field_names() {
        let path = scratch_path("fields");
        vta_cli_common::sealed_consumer::write_credential_file(&path, &sample_bundle()).unwrap();

        let v: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(v["did"], "did:key:z6MkTest");
        assert_eq!(v["privateKeyMultibase"], "z3SecretTest");
        assert_eq!(v["vtaDid"], "did:webvh:QmTest:vta.example.com:vta");
        assert_eq!(v["vtaUrl"], "https://vta.example.com");

        std::fs::remove_file(&path).ok();
    }

    /// `vtaUrl` is `skip_serializing_if = "Option::is_none"`, so an absent
    /// URL must omit the key entirely rather than emit `null` — the
    /// registry's loader treats an explicit null as a parse error.
    #[test]
    fn written_credential_omits_absent_vta_url() {
        let path = scratch_path("nourl");
        let mut bundle = sample_bundle();
        bundle.vta_url = None;
        vta_cli_common::sealed_consumer::write_credential_file(&path, &bundle).unwrap();

        let v: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(v.get("vtaUrl").is_none());

        std::fs::remove_file(&path).ok();
    }

    #[cfg(unix)]
    #[test]
    fn written_credential_is_owner_only() {
        use std::os::unix::fs::PermissionsExt;

        let path = scratch_path("perms");
        vta_cli_common::sealed_consumer::write_credential_file(&path, &sample_bundle()).unwrap();

        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "credential file must not be group/world readable"
        );

        std::fs::remove_file(&path).ok();
    }

    /// Writing must overwrite, not append — re-running against an existing
    /// path would otherwise produce trailing garbage after valid JSON.
    #[cfg(unix)]
    #[test]
    fn written_credential_truncates_existing_file() {
        let path = scratch_path("truncate");
        std::fs::write(&path, vec![b'x'; 4096]).unwrap();
        vta_cli_common::sealed_consumer::write_credential_file(&path, &sample_bundle()).unwrap();

        // Parses cleanly => no leftover bytes from the longer previous file.
        let v: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert_eq!(v["did"], "did:key:z6MkTest");

        std::fs::remove_file(&path).ok();
    }
}
