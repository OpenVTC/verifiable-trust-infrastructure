use std::path::PathBuf;
use std::sync::Arc;

use vta_sdk::protocols::did_management::create::WebvhPathMode;

use crate::auth::AuthClaims;
use crate::cli_store::CliStore;
use crate::config::AppConfig;
use crate::didcomm_bridge::DIDCommBridge;
use crate::keys::seed_store::create_seed_store;
use crate::operations;
use vta_cli_common::render::shown;
use vta_cli_common::time_fmt::{Layout, format_local};
use vta_cli_common::{tell, tell_err};

/// Create a synthetic super-admin AuthClaims for CLI operations.
///
/// Thin wrapper over the workspace-level
/// [`AuthClaims::unsafe_local_cli_super_admin`] factory so the
/// trust-boundary documentation lives in one place. Callers should
/// prefer the factory directly in new code.
pub(crate) fn cli_super_admin() -> AuthClaims {
    AuthClaims::unsafe_local_cli_super_admin("webvh")
}

/// [`DIDCommBridge::signing_only`] for the offline commands: a bridge that
/// signs as this VTA, so they can reach a DID hosting server at all.
///
/// A signing key that will not load is a warning, not an error, so that a
/// local-only delete, which signs nothing, still works as a break-glass.
/// Anything that does sign then fails as it did before.
pub(crate) async fn offline_signing_bridge(
    config: &AppConfig,
    keys_ks: &crate::store::KeyspaceHandle,
    imported_ks: &crate::store::KeyspaceHandle,
    contexts_ks: &crate::store::KeyspaceHandle,
    webvh_ks: &crate::store::KeyspaceHandle,
    webs_ks: Option<&crate::store::KeyspaceHandle>,
    service_state_ks: crate::store::KeyspaceHandle,
    seed_store: &Arc<dyn crate::keys::seed_store::SeedStore>,
    audit: &vta_audit::SharedAuditSink,
) -> Arc<DIDCommBridge> {
    let engine = crate::keys::engine::KeyEngine::new(seed_store.clone());
    match DIDCommBridge::signing_only(
        config.vta_did.as_deref(),
        keys_ks,
        imported_ks,
        contexts_ks,
        Some(webvh_ks),
        webs_ks,
        &engine,
        audit,
    )
    .await
    {
        Ok(bridge) => {
            bridge.set_proof_set_peers(service_state_ks);
            Arc::new(bridge)
        }
        Err(e) => {
            eprintln!(
                "warning: could not load this VTA's signing key ({e}); nothing sent to a DID \
                 hosting server can be signed"
            );
            Arc::new(DIDCommBridge::placeholder())
        }
    }
}

pub async fn run_add_server(
    config_path: Option<PathBuf>,
    id: String,
    did: String,
    label: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;
    let did_resolver = vta_sdk::resolver::shared_did_resolver_from_env().await?;

    let auth = cli_super_admin();
    let result = operations::did_webvh::register_webvh_server(
        &webvh_ks,
        &auth,
        &id,
        Some(&did),
        label,
        Some(&did_resolver),
        "cli",
    )
    .await?;
    cs.persist().await?;

    eprintln!("WebVH server added:");
    eprintln!("  ID:  {}", shown(&result.id));
    eprintln!("  DID: {}", shown(&result.did));
    if let Some(label) = &result.label {
        eprintln!("  Label: {label}", label = shown(label));
    }
    Ok(())
}

/// `vta did-mgmt servers end-restore-protection --reason <text>`.
pub async fn run_end_restore_protection(
    config_path: Option<PathBuf>,
    reason: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let result = operations::did_webvh::end_restore_protection(
        &cs.keyspace(crate::keyspaces::WEBVH)?,
        &cs.audit_sink()?,
        &operations::dids::holder_record::Correction {
            actor: crate::cli_store::BREAK_GLASS_ACTOR,
            channel: crate::cli_store::BREAK_GLASS_CHANNEL,
            reason: &reason,
        },
    )
    .await;
    cs.persist().await?;
    result?;
    println!(
        "Ended. A slot this VTA has no record of now counts as an orphan again, whenever it was \
         created, and can be removed for good. DIDs with another owner on record stay protected."
    );
    Ok(())
}

pub async fn run_list_servers(
    config_path: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;

    let auth = cli_super_admin();
    let result = operations::did_webvh::list_webvh_servers(&webvh_ks, &auth, "cli").await?;

    if result.servers.is_empty() {
        eprintln!("No WebVH servers configured.");
        return Ok(());
    }

    eprintln!("{} WebVH server(s):\n", result.servers.len());
    for server in &result.servers {
        eprintln!("  ID:      {}", shown(&server.id));
        eprintln!("  DID:     {}", shown(&server.did));
        if let Some(label) = &server.label {
            eprintln!("  Label:   {label}", label = shown(label));
        }
        eprintln!(
            "  Created: {}",
            format_local(server.created_at, Layout::Full)
        );
        eprintln!();
    }
    Ok(())
}

pub async fn run_update_server(
    config_path: Option<PathBuf>,
    id: String,
    label: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;

    let auth = cli_super_admin();
    // `did: None` — label-only, so an unknown id is NotFound rather
    // than a silent registration, and no resolver is needed.
    let result = operations::did_webvh::register_webvh_server(
        &webvh_ks, &auth, &id, None, label, None, "cli",
    )
    .await?;
    cs.persist().await?;

    eprintln!("WebVH server updated:");
    eprintln!("  ID:  {}", shown(&result.id));
    eprintln!("  DID: {}", shown(&result.did));
    if let Some(label) = &result.label {
        eprintln!("  Label: {label}", label = shown(label));
    }
    Ok(())
}

pub async fn run_remove_server(
    config_path: Option<PathBuf>,
    id: String,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;

    // Read before the row goes: DIDs still naming this server, and the
    // server's own DID for the re-add command in the notice below. Deleting
    // the registry row does not refuse in that case — it is what the
    // operation does over the wire too — but it is not a complete delete of
    // what the operator may think they are deleting, so say what remains.
    let dependents: Vec<String> = crate::webvh_store::list_dids(&webvh_ks)
        .await?
        .into_iter()
        .filter(|d| d.server_id == id)
        .map(|d| d.did)
        .collect();
    let server_did = crate::webvh_store::get_server(&webvh_ks, &id)
        .await?
        .map(|s| s.did);

    let auth = cli_super_admin();
    operations::did_webvh::remove_webvh_server(&webvh_ks, &auth, &id, "cli").await?;
    cs.persist().await?;

    eprintln!("WebVH server deleted: {id}", id = shown(&id));
    if !dependents.is_empty() {
        eprintln!(
            "Warning: only the registry entry was deleted. {} DID(s) are still registered \
             against server '{id}', and their logs are still hosted on it:",
            dependents.len(),
            id = shown(&id)
        );
        for did in &dependents {
            eprintln!("    {did}", did = shown(did));
        }
        eprintln!(
            "  While the id is unregistered, `vta did-mgmt dids delete` removes only the local \
             record and leaves the hosted log behind. To delete those DIDs completely, re-add \
             the server and delete them first:\n    \
             vta did-mgmt servers add --id {id} --did {}\n    \
             vta did-mgmt dids delete <did>",
            shown(server_did.as_deref().unwrap_or("<server-did>")),
            id = shown(&id)
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn run_create_did(
    config_path: Option<PathBuf>,
    context_id: String,
    server_id: String,
    path: Option<String>,
    label: Option<String>,
    portable: bool,
    mediator_service: bool,
    services_json: Option<String>,
    pre_rotation: Option<u32>,
    print_mnemonic: bool,
    did_method: Option<vta_sdk::did_scid::DidMethod>,
    scid_also_known_as: Option<bool>,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(config_path.clone())?;
    let cs = CliStore::open(&config).await?;
    let keys_ks = cs.keyspace(crate::keyspaces::KEYS)?;
    let imported_ks = cs.keyspace(crate::keyspaces::IMPORTED_SECRETS)?;
    let contexts_ks = cs.keyspace(crate::keyspaces::CONTEXTS)?;
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;
    let audit_ks = cs.keyspace(crate::keyspaces::AUDIT)?;
    let audit: vta_audit::SharedAuditSink = vta_audit::shared_keyspace_sink(audit_ks.clone());
    let did_templates_ks = cs.keyspace(crate::keyspaces::DID_TEMPLATES)?;
    let seed_store: Arc<dyn crate::keys::seed_store::SeedStore> =
        Arc::from(create_seed_store(&config)?);

    let additional_services: Option<Vec<serde_json::Value>> = match services_json {
        Some(json) => Some(serde_json::from_str(&json)?),
        None => None,
    };

    let auth = cli_super_admin();
    let params = operations::did_webvh::CreateDidWebvhParams {
        context_id: context_id.clone(),
        server_id: Some(server_id),
        url: None,
        // `--path <p>` → explicit; `--path .well-known` → root; absent
        // → server auto-assigns.
        path_mode: WebvhPathMode::from(path),
        // CLI-driven flow: no per-DID domain selection here. Wired
        // via `--domain` in pnm-cli's surface.
        domain: None,
        label,
        portable,
        add_mediator_service: mediator_service,
        add_tsp_service: Some(false),
        additional_services,
        pre_rotation_count: pre_rotation.unwrap_or(0),
        did_document: None,
        did_log: None,
        set_primary: true,
        // Online CLI: no local preview to keep in step with.
        pre_derived: None,
        signing_key_id: None,
        ka_key_id: None,
        template: None,
        template_context: None,
        template_vars: std::collections::HashMap::new(),
        // `pnm did-mgmt dids create` is a runtime integration-DID CLI; it
        // never mints the VTA's own identity (setup wizard does that).
        is_vta_identity: false,
        did_method,
        scid_also_known_as,
    };

    let did_resolver = vta_sdk::resolver::shared_did_resolver_from_env().await?;
    let signing_bridge = offline_signing_bridge(
        &config,
        &keys_ks,
        &imported_ks,
        &contexts_ks,
        &webvh_ks,
        cs.keyspace(crate::keyspaces::WEBS).ok().as_ref(),
        cs.keyspace(crate::keyspaces::SERVICE_STATE)?,
        &seed_store,
        &audit,
    )
    .await;
    let key_engine = crate::keys::engine::KeyEngine::new(seed_store.clone());
    let deps = operations::did_webvh::CreateDidWebvhDeps {
        approvers: None,
        keys_ks: &keys_ks,
        imported_ks: &imported_ks,
        contexts_ks: &contexts_ks,
        webvh_ks: &webvh_ks,
        did_templates_ks: &did_templates_ks,
        audit: &audit,
        key_engine: &key_engine,
        config: &config,
        did_resolver: &did_resolver,
        didcomm_bridge: &signing_bridge,
        acl_ks: None,
        // Offline: no mediator session to lend, so the seam cannot choose
        // TSP or DIDComm and is left with REST.
        #[cfg(feature = "tsp")]
        tsp: None,
    };
    let result = operations::did_webvh::create_did_webvh(&deps, &auth, params, "cli").await?;
    cs.persist().await?;

    eprintln!("\x1b[1;32mCreated DID:\x1b[0m {}", shown(&result.did));
    eprintln!("  Context:    {}", shown(&result.context_id));
    if let Some(ref server_id) = result.server_id {
        eprintln!("  Server:     {}", shown(server_id));
    }
    eprintln!("  SCID:       {}", shown(&result.scid));
    if let Some(ref webvh_did) = result.webvh_did
        && *webvh_did != result.did
    {
        eprintln!("  Log:        {webvh_did}", webvh_did = shown(webvh_did));
    }
    if result.scid_also_known_as == Some(true)
        && let Some(ref url) = result.scid_did_url
    {
        eprintln!("  did:scid:   {url}", url = shown(url));
    }
    if let Some(ref mnemonic) = result.mnemonic {
        if print_mnemonic {
            eprintln!("  Mnemonic:   {mnemonic}", mnemonic = shown(mnemonic));
        } else {
            eprintln!(
                "  Mnemonic:   <redacted — re-run with `--print-mnemonic` if you really need it on stderr>"
            );
        }
    }
    eprintln!("  Portable:   {}", result.portable);
    eprintln!("  Signing:    {}", shown(&result.signing_key_id));
    eprintln!("  KA:         {}", shown(&result.ka_key_id));
    if result.pre_rotation_key_count > 0 {
        eprintln!("  Pre-rot:    {} keys", result.pre_rotation_key_count);
    }
    Ok(())
}

pub async fn run_list_dids(
    config_path: Option<PathBuf>,
    context_id: Option<String>,
    server_id: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;

    let auth = cli_super_admin();
    let result = operations::did_webvh::list_dids_webvh(
        &webvh_ks,
        &auth,
        context_id.as_deref(),
        server_id.as_deref(),
        "cli",
    )
    .await?;

    if result.dids.is_empty() {
        eprintln!("No WebVH DIDs found.");
        return Ok(());
    }

    eprintln!("{} WebVH DID(s):\n", result.dids.len());
    for d in &result.dids {
        eprintln!("  DID:      {}", shown(&d.did));
        eprintln!("  Context:  {}", shown(&d.context_id));
        eprintln!("  Server:   {}", shown(&d.server_id));
        eprintln!("  SCID:     {}", shown(&d.scid));
        eprintln!("  Portable: {}", d.portable);
        eprintln!("  Created:  {}", format_local(d.created_at, Layout::Full));
        eprintln!();
    }
    Ok(())
}

/// What an edit of a DID document is confirmed on. The document names the members that change.
fn show_update_plan<'a>(
    did: &str,
    (prior, new): (&str, &str),
    effects: impl Iterator<Item = &'a str>,
) {
    only_tell!();
    tell_err!();
    tell_err!("Planned changes to {}:", shown(did));
    tell_err!("  Version: {} → {}", shown(prior), shown(new));
    tell_err!();
    let mut any = false;
    for summary in effects {
        any = true;
        tell_err!("  • {}", shown(summary));
    }
    if !any {
        tell_err!("  (no effects — this update would change nothing)");
    }
    tell_err!();
}

/// What a deletion did. The spec's partial success: the record is gone but the host copy was not
/// confirmed deleted, so the DID may still resolve. Said, never swallowed.
fn show_deleted(did: &str, left: Option<&str>) {
    only_tell!();
    tell_err!("WebVH DID deleted: {}", shown(did));
    if let Some(reason) = left {
        tell_err!("warning: {}", shown(reason));
    }
}

/// Print what deleting a DID would destroy and revoke.
///
/// Credentials are listed by id rather than counted. An operator deciding
/// whether to proceed is deciding about *those* credentials, and "3 will be
/// revoked" cannot be checked against what they expected — which is the only
/// question a confirmation prompt is actually asking.
fn render_did_deletion_plan(
    did: &str,
    plan: &operations::did_webvh::DidDeletionPlan,
    local_only: bool,
) {
    only_tell!();
    if let Some(owner) = &plan.other_owner {
        tell!(
            "The key changes of {} belong to {}, not to this VTA.",
            shown(did),
            shown(&owner.to_string())
        );
    }
    tell!("Deleting {} would:", shown(did));
    if plan.has_acl_entry {
        tell!("  - remove its ACL entry (its authorization at this VTA)");
    }
    if plan.sessions_to_revoke > 0 {
        tell!("  - end {} live session(s)", plan.sessions_to_revoke);
    }
    if plan.credentials_to_revoke.is_empty() {
        tell!("  - revoke no credentials");
    } else {
        tell!(
            "  - REVOKE {} credential(s) issued to it — copies held by others stop being \
             valid, and this cannot be undone:",
            plan.credentials_to_revoke.len()
        );
        for id in &plan.credentials_to_revoke {
            tell!("      {}", shown(id));
        }
    }
    if !plan.unreadable_credential_rows.is_empty() {
        // VTI-B077: rows the deletion cannot read cannot be revoked by it.
        tell!(
            "  - SKIP {} issued-credential row(s) it cannot read; any issued to this DID will \
             NOT be revoked. Inspect them first:",
            plan.unreadable_credential_rows.len()
        );
        for row in &plan.unreadable_credential_rows {
            tell!("      {}", shown(row));
        }
    }
    if local_only {
        tell!("  - delete its keys and its local record");
        tell!("  - LEAVE its published log on the hosting server, where it may still resolve");
    } else {
        tell!("  - delete its keys, its local record and its published log");
    }
    if !plan.blockers.is_empty() {
        tell!();
        tell!("It will be refused until these are resolved:");
        for blocker in &plan.blockers {
            tell!("  - {}", shown(blocker));
        }
    }
    tell!();
}

pub async fn run_delete_did(
    config_path: Option<PathBuf>,
    did: String,
    local_only: bool,
    yes: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let options = if local_only {
        operations::did_webvh::DeleteDidOptions::local_only()
    } else {
        operations::did_webvh::DeleteDidOptions::default()
    };
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let keys_ks = cs.keyspace(crate::keyspaces::KEYS)?;
    let imported_ks = cs.keyspace(crate::keyspaces::IMPORTED_SECRETS)?;
    let contexts_ks = cs.keyspace(crate::keyspaces::CONTEXTS)?;
    let audit_ks = cs.keyspace(crate::keyspaces::AUDIT)?;
    let audit: vta_audit::SharedAuditSink = vta_audit::shared_keyspace_sink(audit_ks.clone());
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;
    let plans_ks = cs.keyspace(crate::keyspaces::DIDS_PLANS)?;
    // The offline delete cascades exactly as the online one does. An operator
    // reaching for the break-glass CLI is the *last* person who should be left
    // with a half-deleted DID.
    let acl_ks = cs.keyspace(crate::keyspaces::ACL)?;
    let sessions_ks = cs.keyspace(crate::keyspaces::SESSIONS)?;
    let issued_credentials_ks = cs.keyspace(crate::keyspaces::ISSUED_CREDENTIALS)?;
    let internal_ks = cs.keyspace(crate::keyspaces::INTERNAL_KEYS)?;
    let seed_store: Arc<dyn crate::keys::seed_store::SeedStore> =
        Arc::from(create_seed_store(&config)?);

    let auth = cli_super_admin();
    let did_resolver = vta_sdk::resolver::shared_did_resolver_from_env().await?;
    let signing_bridge = offline_signing_bridge(
        &config,
        &keys_ks,
        &imported_ks,
        &contexts_ks,
        &webvh_ks,
        cs.keyspace(crate::keyspaces::WEBS).ok().as_ref(),
        cs.keyspace(crate::keyspaces::SERVICE_STATE)?,
        &seed_store,
        &audit,
    )
    .await;
    let deps = operations::did_webvh::WebvhDeps {
        approvers: None,
        acl_ks: None,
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
        // Never compares a host's listing.
        webs_ks: None,
        audit: &audit,
        key_engine: &crate::keys::engine::KeyEngine::new(seed_store.clone()),
        did_resolver: &did_resolver,
        didcomm_bridge: &signing_bridge,
        // Offline: no mediator session to lend, so the seam cannot choose
        // TSP or DIDComm and is left with REST.
        #[cfg(feature = "tsp")]
        tsp: None,
    };
    // Show what this would do before doing it.
    //
    // Deleting a DID is irreversible and now also *revokes* — credentials in
    // other people's wallets stop being good, and no undo puts them back. The
    // same plan the deletion acts on is rendered here, so the preview cannot
    // under-report what is about to happen.
    let plan = operations::did_webvh::plan_did_deletion_with(
        &deps,
        &auth,
        &did,
        config.vta_did.as_deref(),
        options,
    )
    .await?;
    render_did_deletion_plan(&did, &plan, local_only);
    // `--yes` skips the *prompt*, not the blockers — those are refused by
    // `delete_did_webvh` regardless, and deliberately have no escape hatch.
    if plan.touches_anything_else()
        && !yes
        && !vta_cli_common::commands::contexts::confirm_destructive("Proceed with deletion?")?
    {
        println!("Aborted.");
        return Ok(());
    }

    let result = operations::did_webvh::delete_did_webvh_with(
        &deps,
        &auth,
        &did,
        config.vta_did.as_deref(),
        "cli",
        options,
    )
    .await?;
    cs.persist().await?;

    show_deleted(&did, result.daemon_cleanup_error.as_deref());
    Ok(())
}

/// `vta did-mgmt dids get-log` — print the raw `did.jsonl` log for a DID the
/// VTA knows (provisioning-time snapshot).
/// `vta did-mgmt dids check-logs`.
pub async fn run_check_logs(
    config_path: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    use operations::did_webvh::log_check;
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;
    let keys_ks = cs.keyspace(crate::keyspaces::KEYS)?;
    let contexts_ks = cs.keyspace(crate::keyspaces::CONTEXTS)?;
    let findings = log_check::check_stored_logs(&webvh_ks, &keys_ks, &contexts_ks).await?;
    if findings.is_empty() {
        println!("Every stored DID log verifies, with its record in its keys' context.");
        return Ok(());
    }
    let failed = findings.iter().filter(|f| f.failed()).count();
    println!(
        "{failed} stored DID(s) fail the check; {} more to look at.\n",
        findings.len() - failed
    );
    for f in &findings {
        println!("  {}", if f.failed() { "FAILS" } else { "To look at" });
        println!("  DID:      {}", shown(&f.did));
        println!(
            "  Context:  {}",
            shown(f.context_id.as_deref().unwrap_or("(no record)"))
        );
        for problem in &f.problems {
            println!(
                "  Because:  {problem}",
                problem = shown(&problem.to_string())
            );
        }
        if f.failed() && log_check::is_own(&webvh_ks, config.vta_did.as_deref(), &f.did).await {
            println!("  {}", log_check::own_did_advice(&f.did));
        }
        println!();
    }
    if failed > 0 {
        println!(
            "Compare each that fails with the did.jsonl its host publishes now, and put that \
             back with `vta did-mgmt dids restore-log`. The audit log's `did.create` rows \
             (`source=didLog`) say who imported a DID, and when; for an import by an earlier \
             version, look in the service's log for `did:webvh created (final mode)`. The \
             `did.update:` and `did.webvh.rotate_keys` rows say who changed it."
        );
    }
    Ok(())
}

/// `vta did-mgmt dids restore-log`.
pub async fn run_restore_log(
    config_path: Option<PathBuf>,
    did: String,
    file: PathBuf,
    current: bool,
    context: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    use operations::did_webvh::log_check;
    let log =
        std::fs::read_to_string(&file).map_err(|e| format!("read {}: {e}", file.display()))?;
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;
    let keys_ks = cs.keyspace(crate::keyspaces::KEYS)?;
    let contexts_ks = cs.keyspace(crate::keyspaces::CONTEXTS)?;
    let context = log_check::restore_log(
        &webvh_ks,
        &keys_ks,
        &contexts_ks,
        &did,
        &log,
        current,
        context.as_deref(),
    )
    .await?;
    cs.audit_break_glass(log_check::LOG_RESTORED_ACTION, &did, Some(&context))
        .await?;
    cs.persist().await?;
    eprintln!(
        "Log of {did} restored; its record is in context {context}.",
        did = shown(&did),
        context = shown(&context)
    );
    eprintln!(
        "If the DID is published at a hosting server and `vta did-mgmt dids list` shows it as \
         serverless, register it again with `vta did-mgmt dids register`."
    );
    Ok(())
}

pub async fn run_did_log(
    config_path: Option<PathBuf>,
    did: String,
    out: Option<PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;

    let log = crate::webvh_store::get_did_log(&webvh_ks, &did)
        .await?
        .ok_or_else(|| format!("webvh DID log not found: {did}"))?;

    match out {
        Some(path) => {
            std::fs::write(&path, log.as_bytes())
                .map_err(|e| format!("write {}: {e}", path.display()))?;
            eprintln!(
                "DID log written to {} ({} bytes)",
                path.display(),
                log.len()
            );
        }
        None => {
            // Raw to stdout so it can be piped to a webvh server or
            // saved to `.well-known/did.jsonl` directly.
            vta_cli_common::render::print_data(&log);
        }
    }
    Ok(())
}

/// Offline equivalent of `pnm did-mgmt dids edit` — edit a WebVH
/// DID document and publish a new LogEntry. Operates directly on
/// the local fjall keystore. The VTA daemon must be stopped
/// (fjall holds an exclusive lock when the daemon is running).
///
/// Same flag surface as the online command:
/// - No flags → interactive mode (opens `$EDITOR`, asks about
///   webvh parameters, confirms).
/// - `--document <file>` / `--options-file <file>` plus per-field
///   flags → non-interactive mode.
#[allow(clippy::too_many_arguments)]
pub async fn run_edit_did(
    config_path: Option<PathBuf>,
    did: String,
    document: Option<PathBuf>,
    options_file: Option<PathBuf>,
    pre_rotation: Option<u32>,
    ttl: Option<u32>,
    watchers: Vec<String>,
    no_watchers: bool,
    label: Option<String>,
    no_confirm: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use vta_cli_common::commands::webvh_edit::{
        EditFlags, assert_did_id_unchanged, build_options_from_flags, confirm_publish,
        diff_summary, document_id, extract_current_document, launch_editor, prompt_webvh_params,
    };
    use vta_sdk::protocols::did_management::update::UpdateDidWebvhBody;

    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;
    let plans_ks = cs.keyspace(crate::keyspaces::DIDS_PLANS)?;
    let keys_ks = cs.keyspace(crate::keyspaces::KEYS)?;
    let imported_ks = cs.keyspace(crate::keyspaces::IMPORTED_SECRETS)?;
    let contexts_ks = cs.keyspace(crate::keyspaces::CONTEXTS)?;
    let audit_ks = cs.keyspace(crate::keyspaces::AUDIT)?;
    let audit: vta_audit::SharedAuditSink = vta_audit::shared_keyspace_sink(audit_ks.clone());
    let did_resolver = vta_sdk::resolver::shared_did_resolver_from_env().await?;
    let seed_store: Arc<dyn crate::keys::seed_store::SeedStore> =
        Arc::from(create_seed_store(&config)?);
    let didcomm_bridge = offline_signing_bridge(
        &config,
        &keys_ks,
        &imported_ks,
        &contexts_ks,
        &webvh_ks,
        cs.keyspace(crate::keyspaces::WEBS).ok().as_ref(),
        cs.keyspace(crate::keyspaces::SERVICE_STATE)?,
        &seed_store,
        &audit,
    )
    .await;

    // Look up the DID record for scid (update_did_webvh keys off it), by any
    // name of the DID, its did:scid included.
    let did = crate::webvh_store::log_did_for(&webvh_ks, &did)
        .await?
        .unwrap_or(did);
    let record = crate::webvh_store::get_did(&webvh_ks, &did)
        .await?
        .ok_or_else(|| format!("DID `{did}` not found on this VTA"))?;
    let scid = record.scid.clone();

    let any_flag_set = document.is_some()
        || options_file.is_some()
        || pre_rotation.is_some()
        || ttl.is_some()
        || !watchers.is_empty()
        || no_watchers
        || label.is_some();

    let body: UpdateDidWebvhBody = if any_flag_set {
        let flags = EditFlags {
            document_file: document,
            options_file,
            pre_rotation,
            ttl,
            watchers,
            no_watchers,
            label,
        };
        let body = build_options_from_flags(&flags)?;
        if let Some(edited) = &body.document {
            let log = crate::webvh_store::get_did_log(&webvh_ks, &did)
                .await?
                .ok_or_else(|| format!("DID `{did}` has no log on disk"))?;
            let prior = extract_current_document(&log)?;
            assert_did_id_unchanged(&prior, edited)?;
        }
        body
    } else {
        let log = crate::webvh_store::get_did_log(&webvh_ks, &did)
            .await?
            .ok_or_else(|| format!("DID `{did}` has no log on disk"))?;
        let prior = extract_current_document(&log)?;
        let prior_id = document_id(&prior)?.to_string();
        let pre_rotation_status =
            vta_cli_common::commands::webvh_edit::extract_pre_rotation_status(&log);
        tell_err!("Editing DID document for {}.", shown(&prior_id));
        eprintln!("Opening $EDITOR — save and exit to continue, or quit without saving to abort.");

        let edited = match launch_editor(&prior)? {
            Some(doc) => {
                let summary = diff_summary(&prior, &doc);
                eprintln!();
                eprintln!("Document diff:");
                for line in summary.lines() {
                    tell_err!("  {line}");
                }
                eprintln!();
                Some(doc)
            }
            None => {
                eprintln!("Editor cancelled. No changes will be published.");
                return Ok(());
            }
        };
        prompt_webvh_params(edited, Some(&pre_rotation_status))?
    };

    if let Some(advertise) = body.pq_hybrid_didcomm
        && is_key_role_identity(&webvh_ks, &did).await?
    {
        refuse_beside_the_profile(&did, &body)?;
        let deps = operations::did_webvh::key_role_append::AppendDeps {
            keys_ks: &keys_ks,
            imported_ks: &imported_ks,
            internal_ks: &cs.keyspace(crate::keyspaces::INTERNAL_KEYS)?,
            contexts_ks: &contexts_ks,
            acl_ks: &cs.keyspace(crate::keyspaces::ACL)?,
            webvh_ks: &webvh_ks,
            plans_ks: &plans_ks,
            vault_ks: &cs.keyspace(crate::keyspaces::VAULT)?,
            collection_ks: &cs.keyspace(crate::keyspaces::COLLECTION)?,
            audit_ks: &audit_ks,
            audit: &audit,
            key_engine: &crate::keys::engine::KeyEngine::new(seed_store.clone()),
            config: &config,
            did_resolver: &did_resolver,
            didcomm_bridge: &didcomm_bridge,
            own_keys: None,
            #[cfg(feature = "tsp")]
            tsp: None,
        };
        let stores = operations::dids::DidStores {
            keys_ks: &keys_ks,
            contexts_ks: &contexts_ks,
            webvh_ks: &webvh_ks,
            webs_ks: &cs.keyspace(crate::keyspaces::WEBS)?,
        };
        let expected = body.expected_version_id.as_deref();
        let done =
            edit_key_role_profile(&deps, stores, &did, advertise, expected, no_confirm).await;
        // Also after an error: a signed entry that waits for its host is kept.
        cs.persist().await?;
        return done;
    }

    // `confirm_publish` needs the body, but building `opts` below moves out of
    // it — and the confirmation has to come after the plan, since the plan is
    // what the operator is confirming.
    let body_for_confirm = body.clone();

    // Convert the wire body into the op-layer options shape. The
    // SDK type carries `witnesses` as opaque JSON to stay
    // didwebvh-rs-free; we deserialise into the typed enum at
    // intake (matching the REST handler's behaviour).
    let witnesses = match body.witnesses {
        Some(value) => Some(
            serde_json::from_value(value)
                .map_err(|e| format!("invalid witnesses JSON in options-file: {e}"))?,
        ),
        None => None,
    };
    // On the VTA's own DID the hybrid post-quantum profile stays the running
    // VTA's to decide, which knows the keys it has loaded: an explicit
    // `pqHybridDidcomm: true` is refused here. On another DID it is the
    // operator's word, as online, and this is the only way to give it for the
    // mediator the VTA connects through (`holder_guard`).
    let own_pq_hybrid = match &config.vta_did {
        Some(own)
            if !crate::operations::did_webvh::is_own_log(&webvh_ks, own, &record.did).await? =>
        {
            Some(crate::operations::did_webvh::OwnPqHybrid {
                vta_did: own.clone(),
                enabled: config.crypto.own_pq_hybrid_didcomm(),
            })
        }
        _ => None,
    };
    let opts = crate::operations::did_webvh::UpdateDidWebvhOptions {
        document: body.document,
        pre_rotation_count: body.pre_rotation_count,
        witnesses,
        watchers: body.watchers,
        ttl: body.ttl,
        label: body.label,
        expected_version_id: body.expected_version_id,
        scid_also_known_as: body.scid_also_known_as,
        xwing_key_agreement: body.xwing_key_agreement,
        ml_kem_1024_key_agreement: body.ml_kem_1024_key_agreement,
        pq_hybrid_didcomm: body.pq_hybrid_didcomm,
        own_pq_hybrid,
        refuse_unasked_xwing: false,
        holder_break: None,
    };

    let auth = cli_super_admin();
    let vta_did = config.vta_did.clone();
    let deps = crate::operations::did_webvh::WebvhDeps {
        approvers: None,
        acl_ks: None,
        // `update` publishes a new log entry; it deletes nothing.
        delete_cascade: None,
        keys_ks: &keys_ks,
        imported_ks: &imported_ks,
        contexts_ks: &contexts_ks,
        webvh_ks: &webvh_ks,
        plans_ks: &plans_ks,
        // Never compares a host's listing.
        webs_ks: None,
        audit: &audit,
        key_engine: &crate::keys::engine::KeyEngine::new(seed_store.clone()),
        did_resolver: &did_resolver,
        didcomm_bridge: &didcomm_bridge,
        // Offline: no mediator session to lend, so the seam cannot choose
        // TSP or DIDComm and is left with REST.
        #[cfg(feature = "tsp")]
        tsp: None,
    };
    // Dry-run the real update and show the operator what it will actually do.
    //
    // The document diff shown during editing cannot answer this. It is computed
    // from the document alone, so it can say "you changed `service`" but it has
    // no way to know that changing *anything* rotates this DID's update key —
    // that consequence lives in the update handler's semantics, not in the
    // document's shape. An operator confirming on the strength of the diff is
    // being asked to approve a key rotation they were never shown.
    //
    // So the confirmation is driven by a plan produced by the update code
    // itself, run up to (and not through) its first write.
    let plan =
        crate::operations::did_webvh::plan_did_webvh_update(&deps, &auth, &scid, opts.clone())
            .await?;

    show_update_plan(
        &plan.did,
        (&plan.prior_version_id, &plan.new_version_id),
        plan.to_effects().iter().map(|e| e.summary.as_str()),
    );

    confirm_publish(&body_for_confirm, no_confirm)?;

    let result = match crate::operations::did_webvh::update_did_webvh_reporting_commit(
        &deps,
        &auth,
        &scid,
        opts,
        vta_did.as_deref(),
        "vta-cli-offline",
    )
    .await
    {
        Ok(result) => result,
        // A publish can fail on either side of the commit point: re-publishing
        // an unconfirmed head comes before it, publishing the new entry after.
        // The running VTA re-publishes an unconfirmed head before its next
        // update of the DID, so a committed entry is kept, as the success path
        // keeps it. Say which happened and what the operator can do about the
        // publish from here, which offline is less than it looks: this process
        // holds no mediator session.
        Err((
            e @ (operations::did_webvh::UpdateDidWebvhError::Publish(_)
            | operations::did_webvh::UpdateDidWebvhError::NoMatchingProtocol { .. }),
            commit,
        )) => {
            cs.persist().await?;
            return Err(offline_publish_failure(&plan.did, &e, commit).into());
        }
        Err((e, _)) => return Err(e.into()),
    };
    cs.persist().await?;

    eprintln!("WebVH DID updated.");
    eprintln!("  DID:             {}", shown(&result.did));
    eprintln!("  New version ID:  {}", shown(&result.new_version_id));
    eprintln!("  New SCID:        {}", shown(&result.new_scid));
    eprintln!("  Update keys:     {}", result.update_keys_count);
    eprintln!("  Pre-rotation:    {}", result.pre_rotation_key_count);
    Ok(())
}

/// Whether `did`, held here, is a key-role identity (level 2 or 3).
async fn is_key_role_identity(
    webvh_ks: &crate::store::KeyspaceHandle,
    did: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    let head = operations::did_webvh::key_role_append::read_head(webvh_ks, did).await?;
    Ok(head.is_some_and(|h| vta_key_roles::check_key_role_identity(&h.document).is_ok()))
}

/// Of a key-role identity, this command changes the hybrid profile alone.
fn refuse_beside_the_profile(
    did: &str,
    body: &vta_sdk::protocols::did_management::update::UpdateDidWebvhBody,
) -> Result<(), String> {
    let mut asked = serde_json::to_value(body).map_err(|e| e.to_string())?;
    let asked = asked.as_object_mut().ok_or("the update is not an object")?;
    asked.retain(|name, v| {
        // The acknowledgement is for the online path; here the operator confirms.
        let read = [
            "pqHybridDidcomm",
            "expectedVersionId",
            "acknowledgeHolderBreak",
        ];
        !v.is_null() && !read.contains(&name.as_str())
    });
    if asked.is_empty() {
        return Ok(());
    }
    let names: Vec<&str> = asked.keys().map(String::as_str).collect();
    Err(format!(
        "{} is a key-role identity (level 2): offline, only `pqHybridDidcomm` can be changed, \
         and on its own. Leave out: {}. Other changes are made while the VTA runs",
        shown(did),
        names.join(", ")
    ))
}

/// Have the key-role identity `did` advertise the hybrid post-quantum DIDComm
/// profile, or cease to, once the operator has read what that does to senders.
async fn edit_key_role_profile(
    deps: &operations::did_webvh::key_role_append::AppendDeps<'_>,
    stores: operations::dids::DidStores<'_>,
    did: &str,
    advertise: bool,
    expected_version_id: Option<&str>,
    no_confirm: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use operations::did_webvh::key_roles_update::OfflineProfile;
    let auth = cli_super_admin();
    let change =
        OfflineProfile::preview(deps, stores, &auth, did, advertise, expected_version_id).await?;
    eprintln!("\nPlanned change to {}:", shown(did));
    eprintln!(
        "  Version: a new entry after {}",
        shown(change.preview["baseVersionId"].as_str().unwrap_or("?"))
    );
    eprintln!(
        "  • {} the hybrid post-quantum DIDComm profile",
        if advertise {
            "advertises"
        } else {
            "no longer advertises"
        }
    );
    eprintln!("  • the update key rotates\n");
    eprintln!("{}\n", change.consequence());
    if !no_confirm {
        let typed: String = dialoguer::Input::new()
            .with_prompt("Type the DID to go on (--no-confirm skips this)")
            .allow_empty(true)
            .interact_text()?;
        if !confirms(&typed, did) {
            return Err("not confirmed: that is not the DID. Nothing was changed".into());
        }
    }
    match change.apply(deps, stores, &auth).await {
        Ok(applied) => {
            eprintln!("DID updated.");
            eprintln!("  DID:             {}", shown(did));
            eprintln!(
                "  New version ID:  {}",
                shown(applied["newVersionId"].as_str().unwrap_or("?"))
            );
            if applied["publication"]["selfPublish"] == true {
                eprintln!(
                    "  No registered hosting server has this DID: put its new did.jsonl on your \
                     web server (`vta did-mgmt dids get-log`)."
                );
            }
            Ok(())
        }
        Err(_) if change.waits(deps, &auth).await? => Err(format!(
            "The new entry of {} is signed and kept, but its hosting server has not confirmed \
             it. Start the VTA: once it reaches the server it publishes the entry by itself, \
             a few minutes after its start. Do not make this change again. It is done when the \
             DID's published document has the change.",
            shown(did)
        )
        .into()),
        Err(e) => Err(e.into()),
    }
}

/// `--previous-keys` of `vta did-mgmt dids upgrade`. No `revoke`: a key that may
/// be exposed is not a planned change.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum PreviousKeysArg {
    Keep,
    Retire,
}

/// `vta did-mgmt dids upgrade`: raise the mediator this VTA connects through to
/// level 2, or finish such a raise (`offline_key_change`).
pub async fn run_upgrade_did(
    config_path: Option<PathBuf>,
    did: String,
    previous_keys: PreviousKeysArg,
    no_confirm: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;
    let webs_ks = cs.keyspace(crate::keyspaces::WEBS)?;
    let keys_ks = cs.keyspace(crate::keyspaces::KEYS)?;
    let imported_ks = cs.keyspace(crate::keyspaces::IMPORTED_SECRETS)?;
    let contexts_ks = cs.keyspace(crate::keyspaces::CONTEXTS)?;
    let audit_ks = cs.keyspace(crate::keyspaces::AUDIT)?;
    let audit: vta_audit::SharedAuditSink = vta_audit::shared_keyspace_sink(audit_ks.clone());
    let did_resolver = vta_sdk::resolver::shared_did_resolver_from_env().await?;
    let seed_store: Arc<dyn crate::keys::seed_store::SeedStore> =
        Arc::from(create_seed_store(&config)?);
    let didcomm_bridge = offline_signing_bridge(
        &config,
        &keys_ks,
        &imported_ks,
        &contexts_ks,
        &webvh_ks,
        Some(&webs_ks),
        cs.keyspace(crate::keyspaces::SERVICE_STATE)?,
        &seed_store,
        &audit,
    )
    .await;
    let deps = operations::did_webvh::key_role_append::AppendDeps {
        keys_ks: &keys_ks,
        imported_ks: &imported_ks,
        internal_ks: &cs.keyspace(crate::keyspaces::INTERNAL_KEYS)?,
        contexts_ks: &contexts_ks,
        acl_ks: &cs.keyspace(crate::keyspaces::ACL)?,
        webvh_ks: &webvh_ks,
        plans_ks: &cs.keyspace(crate::keyspaces::DIDS_PLANS)?,
        vault_ks: &cs.keyspace(crate::keyspaces::VAULT)?,
        collection_ks: &cs.keyspace(crate::keyspaces::COLLECTION)?,
        audit_ks: &audit_ks,
        audit: &audit,
        key_engine: &crate::keys::engine::KeyEngine::new(seed_store.clone()),
        config: &config,
        did_resolver: &did_resolver,
        didcomm_bridge: &didcomm_bridge,
        own_keys: None,
        #[cfg(feature = "tsp")]
        tsp: None,
    };
    let stores = operations::dids::DidStores {
        keys_ks: &keys_ks,
        contexts_ks: &contexts_ks,
        webvh_ks: &webvh_ks,
        webs_ks: &webs_ks,
    };
    let keep = previous_keys == PreviousKeysArg::Keep;
    let done = raise_mediator(&deps, stores, &did, keep, no_confirm).await;
    // Also after an error: a signed entry that waits is kept.
    cs.persist().await?;
    done
}

async fn raise_mediator(
    deps: &operations::did_webvh::key_role_append::AppendDeps<'_>,
    stores: operations::dids::DidStores<'_>,
    did: &str,
    keep_single_key: bool,
    no_confirm: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use operations::did_webvh::offline_key_change::OfflineRaise;
    let auth = cli_super_admin();
    let raise = OfflineRaise::preview(deps, stores, &auth, did, keep_single_key).await?;
    if raise.resumes {
        eprintln!(
            "\nThe raise of {} was signed earlier and not confirmed as published. This publishes \
             that same entry; --previous-keys is not read.",
            shown(did)
        );
    }
    eprintln!("\nPlanned change to {}:", shown(did));
    eprintln!(
        "  Version: a new entry after {}",
        shown(raise.preview["baseVersionId"].as_str().unwrap_or("?"))
    );
    for line in planned_changes(&raise.preview) {
        eprintln!("  • {line}");
    }
    eprintln!("\n{MEDIATOR_RAISE_CONSEQUENCE}\n");
    if !no_confirm {
        let typed: String = dialoguer::Input::new()
            .with_prompt("Type the DID to go on (--no-confirm skips this)")
            .allow_empty(true)
            .interact_text()?;
        if !confirms(&typed, did) {
            return Err("not confirmed: that is not the DID. Nothing was changed now".into());
        }
    }
    let wait = raise.held_for(deps).await?;
    if wait > 0 {
        eprintln!("Waiting {wait} seconds for the earlier attempt to lapse.");
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
    }
    match raise.apply(deps, stores, &auth).await {
        Ok(applied) => {
            eprintln!("DID raised to level 2.");
            eprintln!("  DID:             {}", shown(did));
            eprintln!(
                "  New version ID:  {}",
                shown(applied["newVersionId"].as_str().unwrap_or("?"))
            );
            if applied["publication"]["selfPublish"] == true {
                eprintln!(
                    "  No registered hosting server has this DID: put its new did.jsonl where it \
                     is served, which may be the mediator itself (`vta did-mgmt dids get-log`)."
                );
            }
            eprintln!(
                "\nNext: `vta contexts reprovision --id <context> --recipient <request.json>`, \
                 install the bundle on the mediator, start the mediator, then the VTA."
            );
            Ok(())
        }
        Err(e) if raise.waits(deps).await? => Err(format!(
            "{e}\n\nThe new entry of {did} is signed and kept, but not confirmed as published. \
             Run this command again: it finishes this same entry. Until then the VTA hands out \
             none of the keys the entry removes, so do not start the mediator and the VTA yet: \
             they may not connect.",
            did = shown(did)
        )
        .into()),
        Err(e) => Err(e.into()),
    }
}

/// What the operator reads before the change, in one piece.
const MEDIATOR_RAISE_CONSEQUENCE: &str = "\
The mediator has none of the new keys until you deliver them. Until then it cannot read what is \
sent to it, and nothing sent through it arrives, for this VTA or for anyone else who uses it. Stop \
it before you go on, and have its key request ready (`mediator-setup`, phase 1). Senders that hold \
the old document fail until their copy expires.\n\
If this command is interrupted after it has signed, the mediator and the VTA may not connect until \
it has been run again.";

/// Each change of an `IdentityChangePreview`, for the operator.
fn planned_changes(preview: &serde_json::Value) -> Vec<String> {
    let text = |c: &serde_json::Value, k: &str| shown(c[k].as_str().unwrap_or("?")).to_string();
    preview["changes"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|c| match c["op"].as_str().unwrap_or_default() {
            "addKey" => format!(
                "adds the {} `{}` key {}",
                text(c, "keyType"),
                text(c, "role"),
                text(c, "verificationMethod")
            ),
            "retireKey" => format!(
                "removes the {} key {}",
                text(c, "keyType"),
                text(c, "verificationMethod")
            ),
            "rotateUpdateKey" => "the update key rotates".into(),
            "commitUpdateKey" => "commits to the next update key".into(),
            "declareAssuranceLevel" => "declares key assurance level 2".into(),
            other => format!("{} {}", shown(other), text(c, "role")),
        })
        .collect()
}

/// Whether what the operator typed names `did`: exactly, but for the space
/// around it.
fn confirms(typed: &str, did: &str) -> bool {
    typed.trim() == did
}

/// What to tell the operator when the offline edit wrote the new entry but the
/// hosting server did not receive it.
///
/// The transport case — the typed
/// [`operations::did_webvh::UpdateDidWebvhError::NoMatchingProtocol`] — gets
/// its own explanation. Offline, the seam has no
/// mediator session, so it can initiate REST and nothing else
/// (`Outbound::initiable_for`); a host whose document carries only
/// `TSPTransport` / `DIDCommMessaging` is reached by the running VTA alone.
/// The operator's real intent maps to `pnm did-mgmt dids edit`, so that is
/// printed verbatim.
fn offline_publish_failure(
    did: &str,
    publish_error: &operations::did_webvh::UpdateDidWebvhError,
    commit: operations::did_webvh::Commit,
) -> String {
    let mut text = format!("{publish_error}\n\n");
    text.push_str(match commit {
        operations::did_webvh::Commit::Committed => {
            "The new log entry is written to this VTA's store, but the hosting server has not \
             received it. The running VTA publishes a pending entry before its next update of \
             this DID. A key this entry adds is not in force until then: `vta contexts \
             reprovision` leaves it out and says so."
        }
        operations::did_webvh::Commit::NotCommitted => {
            "Nothing new is written. This DID already has a log entry the hosting server has \
             not received, and an update publishes that one before it builds another. The \
             running VTA publishes it before its next update of this DID."
        }
    });
    if matches!(
        publish_error,
        operations::did_webvh::UpdateDidWebvhError::NoMatchingProtocol { .. }
    ) {
        text.push_str(
            "\n\nThis offline command holds no mediator session, so it reaches a hosting \
             server over HTTPS only: the server's DID document has to advertise \
             `TrustTaskHTTPS`, or `WebVHHosting` at an https:// origin. A server that \
             advertises TSP or DIDComm alone is reached by the running VTA, which holds the \
             mediator session.",
        );
    }
    if matches!(commit, operations::did_webvh::Commit::Committed) {
        text.push_str(&format!(
            "\n\nTo publish the entry just written, start the VTA and make any update that \
             changes no key, for example:\n  pnm did-mgmt dids edit --did {did} --ttl 3600 \
             --no-confirm"
        ));
        return text;
    }
    text.push_str(&format!(
        "\n\nStart the VTA and make the change there instead; the pending entry goes first, \
         then this one:\n  pnm did-mgmt dids edit --did {did} --document <file> --no-confirm"
    ));
    text
}

/// Offline equivalent of `pnm did-mgmt dids register` — promote a
/// serverless WebVH DID to a server-managed one. Operates directly
/// on the local fjall keystore. The VTA daemon must be stopped
/// (fjall holds an exclusive lock when the daemon is running).
pub async fn run_register_did(
    config_path: Option<PathBuf>,
    did: String,
    server: String,
    force: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let webvh_ks = cs.keyspace(crate::keyspaces::WEBVH)?;
    let plans_ks = cs.keyspace(crate::keyspaces::DIDS_PLANS)?;
    let keys_ks = cs.keyspace(crate::keyspaces::KEYS)?;
    let imported_ks = cs.keyspace(crate::keyspaces::IMPORTED_SECRETS)?;
    let contexts_ks = cs.keyspace(crate::keyspaces::CONTEXTS)?;
    let audit_ks = cs.keyspace(crate::keyspaces::AUDIT)?;
    let audit: vta_audit::SharedAuditSink = vta_audit::shared_keyspace_sink(audit_ks.clone());
    let did_resolver = vta_sdk::resolver::shared_did_resolver_from_env().await?;
    let seed_store: Arc<dyn crate::keys::seed_store::SeedStore> =
        Arc::from(create_seed_store(&config)?);
    let didcomm_bridge = offline_signing_bridge(
        &config,
        &keys_ks,
        &imported_ks,
        &contexts_ks,
        &webvh_ks,
        cs.keyspace(crate::keyspaces::WEBS).ok().as_ref(),
        cs.keyspace(crate::keyspaces::SERVICE_STATE)?,
        &seed_store,
        &audit,
    )
    .await;

    let auth = cli_super_admin();
    let deps = operations::did_webvh::WebvhDeps {
        approvers: None,
        acl_ks: None,
        // This surface publishes; it deletes nothing.
        delete_cascade: None,
        keys_ks: &keys_ks,
        imported_ks: &imported_ks,
        contexts_ks: &contexts_ks,
        webvh_ks: &webvh_ks,
        plans_ks: &plans_ks,
        // Never compares a host's listing.
        webs_ks: None,
        audit: &audit,
        key_engine: &crate::keys::engine::KeyEngine::new(seed_store.clone()),
        did_resolver: &did_resolver,
        didcomm_bridge: &didcomm_bridge,
        // Offline: no mediator session to lend, so the seam cannot choose
        // TSP or DIDComm and is left with REST.
        #[cfg(feature = "tsp")]
        tsp: None,
    };
    let result = operations::did_webvh::register_did_with_server(
        &deps,
        &auth,
        operations::did_webvh::RegisterDidWithServerParams {
            did,
            server_id: server,
            force,
            domain: None,
            admission: None,
            referral: None,
        },
        config.vta_did.as_deref(),
        "vta-cli-offline",
    )
    .await?;
    cs.persist().await?;

    eprintln!("DID registered with WebVH server.");
    eprintln!("  DID:         {}", shown(&result.did));
    eprintln!("  Server:      {}", shown(&result.server_id));
    eprintln!("  Log entries: {}", result.log_entry_count);
    for warning in &result.warnings {
        eprintln!("  Warning: {warning}", warning = shown(warning));
    }
    eprintln!();
    eprintln!(
        "Future `pnm services …` mutations will auto-publish to `{}`.",
        shown(&result.server_id)
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use operations::did_webvh::UpdateDidWebvhError;
    use operations::dids::holder_record::Owner;
    use vta_cli_common::test_support::stays_in_its_place;
    use vta_sdk::protocol::matching::Protocol;
    use vti_common::error::NoMatchingProtocol;

    #[test]
    fn what_a_document_edit_asks_about_stays_in_its_place() {
        let answer = serde_json::json!({
            "did": "did:webvh:QmA:dids.example", "prior": "1-QmA", "new": "2-QmB",
            "summary": "Changes `service`.",
        });
        stays_in_its_place(&answer, |v| {
            let is = |k: &str| v[k].as_str().unwrap();
            show_update_plan(
                is("did"),
                (is("prior"), is("new")),
                std::iter::once(is("summary")),
            );
        });
    }

    #[test]
    fn what_a_did_deletion_asks_about_stays_in_its_place() {
        let answer = serde_json::json!({
            "did": "did:webvh:QmA:dids.example", "credential": "urn:uuid:1", "row": "issued:1",
            "owner": "did:webvh:QmB:vtc.example", "blocker": "on hosting server `main`",
        });
        stays_in_its_place(&answer, |v| {
            let is = |k: &str| v[k].as_str().unwrap().to_string();
            let plan = operations::did_webvh::DidDeletionPlan {
                blockers: vec![is("blocker")],
                credentials_to_revoke: vec![is("credential")],
                sessions_to_revoke: 1,
                has_acl_entry: true,
                unreadable_credential_rows: vec![is("row")],
                other_owner: Some(Owner::Service(is("owner"))),
            };
            render_did_deletion_plan(&is("did"), &plan, false);
        });
    }

    #[test]
    fn what_a_deletion_left_stays_in_its_place() {
        let answer = serde_json::json!({
            "did": "did:webvh:QmA:dids.example", "reason": "the host answered 503",
        });
        stays_in_its_place(&answer, |v| {
            show_deleted(v["did"].as_str().unwrap(), v["reason"].as_str());
        });
    }

    fn no_transport(step: &'static str) -> UpdateDidWebvhError {
        UpdateDidWebvhError::NoMatchingProtocol {
            step,
            refusal: Box::new(NoMatchingProtocol {
                peer: "did:webvh:QmHost:dids.example".into(),
                ours: vec![Protocol::Rest],
                theirs: vec![Protocol::Tsp, Protocol::Didcomm],
                note: None,
            }),
        }
    }

    #[test]
    fn only_the_did_itself_confirms_an_offline_profile() {
        let did = "did:webvh:QmVtc:dids.example:mediator";
        assert!(confirms(&format!(" {did}\n"), did));
        for typed in ["", "y", "yes", "did:webvh:QmVtc:dids.example"] {
            assert!(!confirms(typed, did), "{typed:?}");
        }
    }

    #[test]
    fn the_profile_is_the_only_offline_change_of_a_key_role_identity() {
        let body = |v| serde_json::from_value(v).unwrap();
        let alone = serde_json::json!({ "pqHybridDidcomm": true, "expectedVersionId": "2-x" });
        assert!(refuse_beside_the_profile("did:x", &body(alone)).is_ok());
        let more = serde_json::json!({ "pqHybridDidcomm": true, "ttl": 60, "document": {} });
        let why = refuse_beside_the_profile("did:x", &body(more)).unwrap_err();
        assert!(why.contains("document, ttl"), "{why}");
    }

    #[test]
    fn a_no_transport_publish_failure_explains_offline_and_names_the_online_command() {
        let text = offline_publish_failure(
            "did:webvh:QmVtc:dids.example:vtc",
            &no_transport("publish_did"),
            operations::did_webvh::Commit::Committed,
        );
        assert!(text.starts_with("publish error: publish_did: no transport in common"));
        assert!(text.contains("holds no mediator session"));
        assert!(text.contains("`TrustTaskHTTPS`, or `WebVHHosting` at an https:// origin"));
        // The entry is written: making the change again would find nothing to change.
        assert!(!text.contains("--document"));
        assert!(text.contains(
            "pnm did-mgmt dids edit --did did:webvh:QmVtc:dids.example:vtc --ttl 3600 --no-confirm"
        ));
        assert!(text.contains("not in force"));
    }

    /// The hint follows the type, not the words: a string publish error that
    /// happens to say "no transport in common" does not get it.
    #[test]
    fn any_other_publish_failure_still_says_the_entry_is_pending() {
        let text = offline_publish_failure(
            "did:webvh:QmVtc:dids.example:vtc",
            &UpdateDidWebvhError::Publish("publish_did: no transport in common (text only)".into()),
            operations::did_webvh::Commit::Committed,
        );
        assert!(!text.contains("holds no mediator session"));
        assert!(text.contains("written to this VTA's store"));
        assert!(text.contains("pnm did-mgmt dids edit --did did:webvh:QmVtc:dids.example:vtc"));
    }

    /// The second offline attempt: the first left an unconfirmed head, and
    /// re-publishing it fails before the commit point, so nothing new exists.
    #[test]
    fn a_failed_reconcile_does_not_claim_a_new_entry() {
        let text = offline_publish_failure(
            "did:webvh:QmVtc:dids.example:vtc",
            &no_transport("reconcile publish_did"),
            operations::did_webvh::Commit::NotCommitted,
        );
        assert!(text.starts_with("publish error: reconcile publish_did: no transport in common"));
        assert!(!text.contains("written to this VTA's store"));
        assert!(text.contains("Nothing new is written"));
        assert!(text.contains("holds no mediator session"));
        assert!(text.contains("pnm did-mgmt dids edit --did did:webvh:QmVtc:dids.example:vtc"));
    }
}
