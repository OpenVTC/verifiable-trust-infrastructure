use std::io::{self, Write};

use ratatui::{
    layout::Constraint,
    style::{Color, Modifier, Style},
    widgets::{Block, Cell, Row, Table},
};
use vta_sdk::client::{ContextResponse, CreateDidWebvhRequest, UpdateContextRequest};
use vta_sdk::context_provision::{ContextProvisionBundle, ProvisionedDid};
use vta_sdk::prelude::*;
use vta_sdk::protocols::did_management::create::WebvhPathMode;
use vta_sdk::sealed_transfer::SealedPayloadV1;

use crate::display::{NameBook, book_from_acl, inline};
use crate::render::{
    is_full_display, print_full_entry, print_full_list_title, print_widget, shown,
};
use crate::sealed_producer::{SealedRecipient, seal_for_recipient};

pub struct ProvisionDidOptions {
    pub server_id: Option<String>,
    pub did_url: Option<String>,
    /// Explicit path label for the DID on the hosting server. `None`
    /// leaves the host to auto-assign one; `.well-known` selects the
    /// reserved root slot. Mirrors `pnm did-mgmt dids create --path`.
    pub did_path: Option<String>,
    pub portable: bool,
    pub add_mediator_service: bool,
    pub pre_rotation_count: u32,
}

/// Build the create request for a context **path** (`acme` or `acme/eng`).
///
/// The wire request carries the leaf as `id` and the rest as `parent`, so the
/// path is split at its last separator after validating the whole of it.
fn create_request_for_path(
    path: &str,
    name: &str,
    description: Option<String>,
) -> Result<CreateContextRequest, Box<dyn std::error::Error>> {
    vta_sdk::context_path::validate_context_path(path)?;
    let mut req = match path.rsplit_once(vta_sdk::context_path::SEPARATOR) {
        Some((parent, leaf)) => CreateContextRequest::new(leaf, name).parent(parent),
        None => CreateContextRequest::new(path, name),
    };
    req.description = description;
    Ok(req)
}

pub async fn cmd_context_bootstrap(
    client: &VtaClient,
    id: &str,
    name: &str,
    description: Option<String>,
    admin_label: Option<String>,
    recipient: SealedRecipient,
) -> Result<(), Box<dyn std::error::Error>> {
    let ctx_req = create_request_for_path(id, name, description)?;
    let ctx = client.create_context(ctx_req).await?;
    println!("Context created:");
    println!("  ID:        {}", shown(&ctx.id));
    println!("  Name:      {}", shown(&ctx.name));
    println!("  Base Path: {}", shown(&ctx.base_path));

    // Fetch VTA config so the minted CredentialBundle carries VTA DID/URL.
    let config = client.get_config().await?;
    let vta_did = config
        .vta_did()
        .map(str::to_string)
        .ok_or("VTA DID not configured — cannot mint admin credential")?;
    let vta_url = config.public_url().map(str::to_string);

    // Mint admin did:key locally + register ACL. The VTA never sees the
    // private half; the full bundle reaches the recipient via sealed transfer.
    let (admin_bundle, admin_did) = crate::local_keygen::generate_admin_did_key(vta_did, vta_url);
    let mut acl_req =
        vta_sdk::client::CreateAclRequest::new(&admin_did, "admin").contexts(vec![id.to_string()]);
    if let Some(l) = admin_label {
        acl_req = acl_req.label(l);
    }
    client.create_acl(acl_req).await?;

    let sealed = seal_for_recipient(
        &recipient,
        &SealedPayloadV1::AdminCredential(Box::new(admin_bundle)),
    )
    .await?;
    println!();
    println!("Admin credential created:");
    println!("  DID:  {admin_did}", admin_did = shown(&admin_did));
    println!("  Role: admin");
    if let Some(ref label) = recipient.label {
        println!("  Recipient: {label}", label = shown(label));
    }
    println!();

    crate::sealed_producer::emit_sealed_output(&sealed, None)?;
    Ok(())
}

/// Render a list of context records — table view by default, full
/// `key: value` blocks when `--full-display` is set.
///
/// Shared by the online (`pnm contexts list`, REST) and offline
/// (`vta contexts list`, keystore-direct) paths so both render
/// identically.
pub fn render_context_list(contexts: &[ContextResponse]) {
    if contexts.is_empty() {
        println!("No contexts found.");
        return;
    }

    if is_full_display() {
        print_full_list_title("Contexts", contexts.len());
        for ctx in contexts {
            let did = ctx.did.as_deref().unwrap_or("—");
            let created =
                crate::time_fmt::format_local(ctx.created_at, crate::time_fmt::Layout::Full);
            print_full_entry(&[
                ("ID", &ctx.id),
                ("Name", &ctx.name),
                ("DID", did),
                ("Base Path", &ctx.base_path),
                ("Created", &created),
            ]);
        }
        return;
    }

    let header_style = Style::default()
        .fg(Color::White)
        .add_modifier(Modifier::BOLD);
    let header = Row::new(vec!["ID", "Name", "DID", "Base Path", "Created"])
        .style(header_style)
        .bottom_margin(1);

    let rows: Vec<Row> = contexts
        .iter()
        .map(|ctx| {
            let did = ctx.did.clone().unwrap_or_else(|| "\u{2014}".into());
            let created =
                crate::time_fmt::format_local(ctx.created_at, crate::time_fmt::Layout::Date);

            Row::new(vec![
                Cell::from(ctx.id.clone()),
                Cell::from(ctx.name.clone()),
                Cell::from(did).style(Style::default().fg(Color::DarkGray)),
                Cell::from(ctx.base_path.clone()),
                Cell::from(created),
            ])
        })
        .collect();

    let title = format!(" Contexts ({}) ", contexts.len());

    // DID field carries full did:webvh / did:key values (40+ chars).
    // Use `Min` so it expands on wide terminals rather than truncating
    // at the former fixed 30-char width.
    let table = Table::new(
        rows,
        [
            Constraint::Min(16),    // ID
            Constraint::Min(20),    // Name
            Constraint::Min(40),    // DID
            Constraint::Length(16), // Base Path
            Constraint::Length(10), // Created
        ],
    )
    .header(header)
    .column_spacing(2)
    .block(
        Block::bordered()
            .title(title)
            .border_style(Style::default().fg(Color::DarkGray)),
    );

    let height = contexts.len() as u16 + 4;
    print_widget(table, height);
}

/// Render a single context record's details, used by `get` and the
/// success path of `update`. Shared by online + offline call sites.
pub fn render_context_record(ctx: &ContextResponse) {
    println!("ID:          {}", shown(&ctx.id));
    println!("Name:        {}", shown(&ctx.name));
    println!(
        "DID:         {}",
        shown(ctx.did.as_deref().unwrap_or("(not set)"))
    );
    println!(
        "Description: {}",
        shown(ctx.description.as_deref().unwrap_or("(not set)"))
    );
    println!("Base Path:   {}", shown(&ctx.base_path));
    println!(
        "Created At:  {}",
        crate::duration::format_local_datetime(ctx.created_at)
    );
    println!(
        "Updated At:  {}",
        crate::duration::format_local_datetime(ctx.updated_at)
    );
}

pub async fn cmd_context_list(client: &VtaClient) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client.list_contexts().await?;
    if crate::render::is_json_output() {
        crate::render::print_json(&resp.contexts)?;
        return Ok(());
    }
    render_context_list(&resp.contexts);
    Ok(())
}

pub async fn cmd_context_get(
    client: &VtaClient,
    id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client.get_context(id).await?;
    // JSON under --json or off a terminal, like every read (#2588).
    if crate::render::is_json_output() {
        crate::render::print_json(&resp)?;
        return Ok(());
    }
    render_context_record(&resp);
    Ok(())
}

/// Options for optionally creating a context-scoped admin ACL entry as
/// part of `pnm contexts create`.
///
/// Omit the entire struct to create the context without touching the ACL —
/// the historical behaviour. Supply a [`AdminAclOptions::did`] to atomically
/// create an `admin`-role ACL entry scoped to the new context in the same
/// CLI invocation.
///
/// Setting [`AdminAclOptions::expires_at`] flips the entry from **permanent**
/// to a **setup ACL** that auto-expires (pruned by the VTA's ACL sweeper) if
/// the admin never authenticates and rotates to a fresh did:key.
#[derive(Debug, Default, Clone)]
pub struct AdminAclOptions {
    /// DID to grant admin access to. Must start with `did:`.
    pub did: Option<String>,
    /// Human-readable label stored on the ACL entry.
    pub label: Option<String>,
    /// Unix-epoch seconds at which the entry auto-expires. `None` = permanent.
    pub expires_at: Option<u64>,
    /// Raw `--admin-expires` input (e.g. `"1h"`). Preserved alongside the
    /// resolved `expires_at` so conflict hints can re-emit the operator's
    /// original duration verbatim instead of a drift-skewed seconds value.
    pub expires_duration: Option<String>,
    /// Also grant the `persona-holder` capability — authority over the holder's
    /// own identity, which sits above every trust context.
    ///
    /// Kept separate from the context grant beside it because they are
    /// different powers, and the whole point of the capability is that one does
    /// not imply the other: this entry administers exactly one context, and
    /// with this flag it also manages the identity of the person who owns the
    /// agent. Super-admin only, refused server-side otherwise.
    pub holder: bool,
    /// Bootstrap claim deadline (`claimBy`, VTI-CLT-014), unix-epoch seconds:
    /// the admin DID must rotate the entry onto a long-term key by then
    /// (`acl/swap-key`, or provision-integration's VTA-minted admin), or it
    /// lapses. `None` = an ordinary entry.
    pub claim_by: Option<u64>,
    /// Raw `--admin-claim-by` input, kept like [`Self::expires_duration`] for
    /// the conflict hint.
    pub claim_by_duration: Option<String>,
}

impl AdminAclOptions {
    fn is_requested(&self) -> bool {
        self.did.is_some()
    }
}

pub async fn cmd_context_create(
    client: &VtaClient,
    id: &str,
    name: &str,
    description: Option<String>,
    admin: AdminAclOptions,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::render::{RESET, YELLOW};
    use vta_sdk::error::VtaError;

    let effective_id = id;
    let req = create_request_for_path(id, name, description)?;
    let resp = match client.create_context(req).await {
        Ok(r) => r,
        // Friendly path when the operator's real intent was "grant this DID
        // admin access to this context": the context already exists, so the
        // scaffolding command is the wrong tool — point them at the ACL
        // command and exit cleanly so repeated provisioning scripts don't
        // choke on second runs.
        Err(VtaError::Conflict(_)) if admin.is_requested() => {
            let did = admin.did.as_deref().unwrap_or_default();
            let bin = crate::render::bin_name();
            eprintln!(
                "{YELLOW}\u{26a0}{RESET}  Context '{effective_id}' already exists — skipping context creation.",
                effective_id = shown(effective_id)
            );
            eprintln!();
            eprintln!("  The --admin-did was NOT added. To grant admin access to an existing");
            eprintln!("  context, use the ACL command directly:");
            eprintln!();
            let mut hint =
                format!("    {bin} acl create --did {did} --role admin --contexts {effective_id}");
            if let Some(label) = admin.label.as_deref() {
                hint.push_str(&format!(" --label '{label}'"));
            }
            match (admin.expires_duration.as_deref(), admin.expires_at) {
                // Prefer the raw duration the user typed — any latency between
                // --admin-expires being parsed and the conflict firing would
                // otherwise drift the re-rendered seconds (e.g. `1h` → `3599s`).
                (Some(raw), _) => hint.push_str(&format!(" --expires {raw}")),
                (None, Some(expires_at)) => {
                    let remaining = expires_at.saturating_sub(crate::duration::now_unix());
                    hint.push_str(&format!(" --expires {remaining}s"));
                }
                (None, None) => {}
            }
            match (admin.claim_by_duration.as_deref(), admin.claim_by) {
                (Some(raw), _) => hint.push_str(&format!(" --claim-by {raw}")),
                (None, Some(claim_by)) => {
                    let remaining = claim_by.saturating_sub(crate::duration::now_unix());
                    hint.push_str(&format!(" --claim-by {remaining}s"));
                }
                (None, None) => {}
            }
            eprintln!("{hint}");
            return Ok(());
        }
        Err(e) => return Err(e.into()),
    };
    println!("Context created:");
    println!("  ID:        {}", shown(&resp.id));
    println!("  Name:      {}", shown(&resp.name));
    println!("  Base Path: {}", shown(&resp.base_path));

    if admin.is_requested() {
        let did = admin.did.as_deref().unwrap_or_default();
        if !did.starts_with("did:") {
            return Err(format!(
                "--admin-did must start with `did:` (got {did:?}) — context was created but no ACL entry was added"
            )
            .into());
        }
        // Scope the admin grant to the **full path** the server assigned
        // (`<parent>/<id>` for a sub-context), not the leaf.
        let mut acl_req =
            vta_sdk::client::CreateAclRequest::new(did, "admin").contexts(vec![resp.id.clone()]);
        if let Some(label) = admin.label.as_deref() {
            acl_req = acl_req.label(label);
        }
        if let Some(expires_at) = admin.expires_at {
            acl_req = acl_req.expires_at(expires_at);
        }
        if admin.holder {
            // Additive: it does not narrow what the admin role carries, so the
            // entry keeps everything an admin of this context has and gains
            // the holder-scoped persona tasks on top.
            acl_req = acl_req.capabilities(vec!["persona-holder".to_string()]);
        }
        if let Some(claim_by) = admin.claim_by {
            acl_req = acl_req.claim_by(claim_by);
        }
        let acl = client.create_acl(acl_req).await?;

        println!();
        let granted = super::acl::Granted::read(client, &acl.did).await;
        println!("{}", granted.heading("Admin ACL entry"));
        println!("  DID:        {}", shown(&acl.did));
        println!("  Role:       {}", shown(&acl.role));
        println!("  Contexts:   {}", shown(&acl.allowed_contexts.join(", ")));
        if let Some(ref label) = acl.label {
            println!("  Label:      {label}", label = shown(label));
        }
        if admin.holder {
            println!("  Identity:   holder (persona-holder capability granted)");
        }
        if let Ok(Some(secs)) = acl.claim_by() {
            println!(
                "  Claim by:   {} ({}) — bootstrap entry: rotate it onto a long-term key \
                 before then, or it lapses",
                crate::duration::format_local_time(secs),
                crate::duration::format_remaining(secs),
            );
        }
        match acl.expires_at {
            Some(secs) => {
                println!(
                    "  Expires at: {} ({}) — setup ACL",
                    crate::duration::format_local_time(secs),
                    crate::duration::format_remaining(secs),
                );
                println!();
                println!("  The admin should authenticate before expiry. On first successful");
                println!("  connect PNM rotates to a fresh long-lived did:key and replaces this");
                println!("  temporary entry with a permanent one.");
            }
            None => println!("  Expires at: (permanent)"),
        }
        granted.into_result()?;
    }

    Ok(())
}

pub async fn cmd_context_update(
    client: &VtaClient,
    id: &str,
    name: Option<String>,
    did: Option<String>,
    description: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let req = UpdateContextRequest {
        name,
        did,
        description,
        context_policy: None,
    };
    let resp = client.update_context(id, req).await?;
    println!("Context updated:");
    render_context_record(&resp);
    Ok(())
}

/// Clear a context's DID (`vta/contexts/update-did/1.1`, `did: null`).
///
/// The context is left with no identity of its own; the DID is not deleted.
/// This is the step `pnm did-mgmt dids delete` asks for when the DID is the last
/// one a context acts as and there is nothing to reassign it to.
pub async fn cmd_context_clear_did(
    client: &VtaClient,
    id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client.clear_context_did(id).await?;
    println!("Context DID cleared:");
    println!("  ID:         {}", shown(&resp.id));
    println!(
        "  DID:        {}",
        shown(resp.did.as_deref().unwrap_or("(not set)"))
    );
    println!(
        "  Updated At: {}",
        crate::duration::format_local_datetime(resp.updated_at)
    );
    Ok(())
}

pub async fn cmd_context_update_did(
    client: &VtaClient,
    id: &str,
    did: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client.update_context_did(id, did).await?;
    println!("Context DID updated:");
    println!("  ID:         {}", shown(&resp.id));
    println!(
        "  DID:        {}",
        shown(resp.did.as_deref().unwrap_or("(not set)"))
    );
    println!(
        "  Updated At: {}",
        crate::duration::format_local_datetime(resp.updated_at)
    );
    Ok(())
}

/// Print the human-readable resource preview shown before context
/// deletion. Returns `true` when the preview lists any resources
/// (i.e. the caller should prompt for confirmation unless `--yes`).
///
/// Shared by online + offline delete paths so both warn about exactly
/// the same resource classes.
/// Render what deleting `id` destroys, and say whether it destroys anything —
/// which is what the caller uses to decide whether to prompt.
///
/// The subtree comes from the agent now (`subContexts`, trust-tasks 0.21.4).
/// Both callers used to derive it from the context list, which worked but put
/// two reimplementations of the agent's own cascade rule in front of a
/// destructive prompt — and the CLI's answer was only as good as its copy of
/// the path matching.
///
/// It **must** count toward the "anything at all" answer: a parent holding
/// nothing over children holding everything otherwise renders as an empty
/// preview, and the caller deletes the whole subtree without asking.
///
/// `did_templates` counts here too. It did not, so a context whose only
/// contents were templates rendered nothing and skipped the prompt.
pub fn render_delete_context_preview(
    id: &str,
    preview: &vta_sdk::protocols::context_management::delete::DeleteContextPreviewResultBody,
    book: &NameBook,
) -> bool {
    let sub_contexts = &preview.sub_contexts;
    let has_resources = !sub_contexts.is_empty()
        || !preview.keys.is_empty()
        || !preview.dids.is_empty()
        || !preview.acl_entries_removed.is_empty()
        || !preview.acl_entries_updated.is_empty()
        || !preview.did_templates.is_empty();

    if !has_resources {
        return false;
    }

    crate::tell!(
        "Deleting context '{}' will remove the following resources:\n",
        shown(id)
    );

    // First, because it reframes everything below it: those lists are the
    // whole subtree's, not this context's.
    if !sub_contexts.is_empty() {
        crate::tell!("  Sub-contexts ({}):", sub_contexts.len());
        for ctx in sub_contexts {
            crate::tell!("    - {}", shown(ctx));
        }
    }

    if !preview.keys.is_empty() {
        crate::tell!("  Keys ({}):", preview.keys.len());
        for key in &preview.keys {
            crate::tell!("    - {}", shown(key));
        }
    }

    // This is a destructive confirmation: the operator is deciding whether
    // these principals should lose access. A list of opaque DIDs is the
    // hardest possible form in which to make that call, so every DID here
    // renders name-first with its identifier alongside.
    // Every method's, not only did:webvh: a did:webs in the subtree is ended
    // and its slot removed just the same (`vta/contexts/delete/1.2`).
    if !preview.dids.is_empty() {
        crate::tell!("  DIDs ({}):", preview.dids.len());
        for did in &preview.dids {
            crate::tell!("    - {}", inline(book, did));
        }
    }

    if !preview.acl_entries_removed.is_empty() {
        crate::tell!(
            "  ACL entries removed ({}):",
            preview.acl_entries_removed.len()
        );
        for did in &preview.acl_entries_removed {
            crate::tell!("    - {}", inline(book, did));
        }
    }

    if !preview.acl_entries_updated.is_empty() {
        crate::tell!(
            "  ACL entries updated (context removed from access list) ({}):",
            preview.acl_entries_updated.len()
        );
        for did in &preview.acl_entries_updated {
            crate::tell!("    - {}", inline(book, did));
        }
    }

    if !preview.did_templates.is_empty() {
        crate::tell!("  DID templates ({}):", preview.did_templates.len());
        for name in &preview.did_templates {
            crate::tell!("    - {}", shown(name));
        }
    }

    crate::tell!();
    true
}

/// Read a `[y/N]` reply from stdin. Returns `true` for `y` / `yes`,
/// `false` otherwise. Shared by the destructive shared commands so
/// the prompt wording stays consistent.
pub fn confirm_destructive(prompt: &str) -> Result<bool, Box<dyn std::error::Error>> {
    print!("{prompt} [y/N] ");
    io::stdout().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let input = input.trim().to_lowercase();
    Ok(input == "y" || input == "yes")
}

/// `abandon_host_copies` is the operator saying, before the fact, that a DID
/// whose hosting server cannot confirm removing its log may be left behind.
/// Without it the deletion is tried with host copies required gone, and if one
/// is not, the operator is shown which and asked — `force` (`--yes`) skips the
/// *deletion* prompt, never this one, because it is a different decision.
pub async fn cmd_context_delete(
    client: &VtaClient,
    id: &str,
    force: bool,
    abandon_host_copies: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Fetch a preview of what will be removed
    let preview = client.preview_delete_context(id).await?;

    // Best-effort naming for the confirmation prompt — a failure here must
    // never block a deletion the operator is entitled to perform.
    let mut book = NameBook::new();
    if let Ok(acl) = client.list_acl(None).await {
        book_from_acl(&mut book, &acl.entries);
    }

    let has_resources = render_delete_context_preview(id, &preview, &book);

    if has_resources && !force && !confirm_destructive("Proceed with deletion?")? {
        println!("Aborted.");
        return Ok(());
    }

    use vta_sdk::protocols::context_management::delete::{
        HostCleanupRefusal, host_cleanup_refusal,
    };
    let result = match client
        .delete_context_settling_hosts(id, true, abandon_host_copies)
        .await
    {
        Ok(result) => result,
        Err(e) => {
            let failures = match host_cleanup_refusal(&e) {
                None => return Err(e.into()),
                Some(HostCleanupRefusal::Evidenced(failures)) => failures,
                // The refusal stands, but it names no DID the operator could
                // weigh, so there is nothing to base an abandonment on: report
                // it and offer only the plain retry (#2404).
                Some(HostCleanupRefusal::Unreadable { why }) => {
                    let bin = crate::render::bin_name();
                    eprintln!(
                        "\nwarning: context `{id}` was NOT deleted — the VTA could not confirm \
                         removing published DID logs from their hosting server, but did not \
                         say which ({why}).",
                        id = shown(id)
                    );
                    println!(
                        "Nothing was deleted. Retry once the host is back:\n  \
                         {bin} contexts delete {id}",
                        id = shown(id)
                    );
                    return Err(e.into());
                }
                // A refusal shape this build does not know: keep it as is.
                Some(_) => return Err(e.into()),
            };
            render_host_cleanup_failures(id, &failures);
            let asked = io::IsTerminal::is_terminal(&io::stdin())
                && confirm_destructive(
                    "Delete the context anyway, leaving these logs published for you to remove?",
                )?;
            if !asked {
                let bin = crate::render::bin_name();
                println!(
                    "Nothing was deleted. Retry once the host is back:\n  \
                     {bin} contexts delete {id}\nor finish now, leaving those logs behind:\n  \
                     {bin} contexts delete {id} --yes --abandon-host-copies",
                    id = shown(id)
                );
                return Err(e.into());
            }
            client.delete_context_settling_hosts(id, true, true).await?
        }
    };
    let left = vta_sdk::protocols::key_management::revoke::secrets_left(&serde_json::to_value(
        &result.ext,
    )?);
    let orphans = deletion_outcome(id, result)?;
    println!("Context deleted: {id}", id = shown(id));
    // The deletion succeeded and is still not finished. Said plainly, and
    // last, so it is the thing left on screen.
    if !orphans.is_empty() {
        eprintln!(
            "\nwarning: {} DID(s) may still resolve — their hosting server did not confirm \
             removal of the published log. Clean these up out-of-band:",
            orphans.len()
        );
        for line in &orphans {
            eprintln!("  - {line}", line = shown(line));
        }
    }
    super::keys::warn_secrets_left(&left);
    Ok(())
}

/// What a successful `vta/contexts/delete/1.1` response actually reports.
///
/// A success carrying `deleted: false` is the VTA declining to act, and the
/// specification forbids reporting the deletion as done on the response
/// status alone — so it is an error here, never "Context deleted". Otherwise
/// the DIDs the deletion left published.
fn deletion_outcome(
    id: &str,
    result: vta_sdk::specs::vta::contexts::delete::v1_2::Response,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    if !result.deleted {
        return Err(format!(
            "the VTA answered without deleting context `{id}` (deleted: false); nothing was removed"
        )
        .into());
    }
    Ok(result.daemon_cleanup_errors.unwrap_or_default())
}

/// Say, loudly and on stderr, which DIDs' logs a refused deletion could not
/// get removed — before asking whether to leave them.
fn render_host_cleanup_failures(
    id: &str,
    failures: &[vta_sdk::protocols::context_management::delete::HostCleanupFailure],
) {
    crate::tell_err!(
        "\nwarning: context `{id}` was NOT deleted — {} published DID(s) could not be removed \
         from their hosting server:",
        failures.len(),
        id = shown(id)
    );
    for f in failures {
        match &f.server {
            Some(server) => crate::tell_err!(
                "  - {} (server `{}`): {}",
                shown(&f.did),
                shown(server),
                shown(&f.reason)
            ),
            None => crate::tell_err!("  - {}: {}", shown(&f.did), shown(&f.reason)),
        }
    }
    crate::tell_err!(
        "\nIf the host may come back, wait and retry. If you go ahead now, these DIDs may keep \
         resolving, and removing them from their host is up to you.\n"
    );
}

pub async fn cmd_context_provision(
    client: &VtaClient,
    id: &str,
    name: &str,
    description: Option<String>,
    admin_label: Option<String>,
    did_opts: Option<ProvisionDidOptions>,
    recipient: SealedRecipient,
) -> Result<(), Box<dyn std::error::Error>> {
    // 1. Create the context
    eprintln!("Creating context '{id}'...", id = shown(id));
    let ctx_req = create_request_for_path(id, name, description)?;
    client.create_context(ctx_req).await?;

    // 2. Fetch VTA config for URL/DID (needed to build the admin credential).
    let config = client.get_config().await?;
    let vta_did = config
        .vta_did()
        .map(str::to_string)
        .ok_or("VTA DID not configured — cannot mint admin credential")?;
    let vta_url = config.public_url().map(str::to_string);

    // 3. Generate admin did:key locally (private key never crosses the wire)
    //    and register it with the VTA via POST /acl. This replaces the
    //    pre-5c6 `POST /auth/credentials` round-trip that returned a base64
    //    CredentialBundle in a plaintext JSON body.
    eprintln!("Minting local admin credential and registering ACL...");
    let (admin_credential, admin_did) =
        crate::local_keygen::generate_admin_did_key(vta_did, vta_url);
    let mut acl_req =
        vta_sdk::client::CreateAclRequest::new(&admin_did, "admin").contexts(vec![id.to_string()]);
    if let Some(l) = admin_label {
        acl_req = acl_req.label(l);
    }
    client.create_acl(acl_req).await?;

    // 4. Optionally create a DID and collect its secrets
    let provisioned_did = if let Some(opts) = did_opts {
        eprintln!("Creating WebVH DID...");
        let req = CreateDidWebvhRequest {
            context_id: id.to_string(),
            server_id: opts.server_id,
            url: opts.did_url,
            path: None,
            // `--did-path` maps onto the canonical path-mode selector:
            // absent → auto-assign server-side, `.well-known` → the
            // reserved root slot, anything else → an explicit label.
            // `WebvhPathMode::from(String)` owns that trimming/mapping
            // so the contexts surface can't drift from `dids create`.
            path_mode: opts.did_path.map(WebvhPathMode::from),
            // Context-bootstrap path: no per-DID domain override.
            // The server's caller-default → system-default resolves.
            domain: None,
            label: Some(id.to_string()),
            portable: opts.portable,
            add_mediator_service: opts.add_mediator_service,
            add_tsp_service: false,
            additional_services: None,
            pre_rotation_count: opts.pre_rotation_count,
            did_document: None,
            did_log: None,
            set_primary: true,
            signing_key_id: None,
            ka_key_id: None,
            template: None,
            template_context: None,
            template_vars: std::collections::HashMap::new(),
        };
        let did_result = client.create_did_webvh(req).await?;

        // Collect secrets for the DID keys
        eprintln!("Fetching DID key secrets...");
        let mut secrets: Vec<SecretEntry> = Vec::new();
        // Signing key
        secrets.push(
            client
                .get_key_secret(&did_result.signing_key_id)
                .await?
                .into(),
        );
        // Key-agreement key
        secrets.push(client.get_key_secret(&did_result.ka_key_id).await?.into());
        // Not the pre-rotation keys: they authorize the DID's next update, which
        // the VTA signs. The service only operates the two above.

        Some(ProvisionedDid {
            id: did_result.did,
            did_document: did_result.did_document,
            log_entry: did_result.log_entry,
            secrets,
        })
    } else {
        None
    };

    // 5. Build the provision bundle
    let bundle = ContextProvisionBundle {
        context_id: id.to_string(),
        context_name: name.to_string(),
        vta_url: config.public_url().map(str::to_string),
        vta_did: config.vta_did().map(str::to_string),
        credential: admin_credential,
        admin_did,
        did: provisioned_did,
    };

    // 6. Seal and emit via the shared helper
    crate::sealed_producer::emit_context_provision_bundle(bundle, &recipient, None).await
}

/// Whether `key_id` names a verification method of a DID document other than
/// the key's own `did:key` — a key that belongs to that DID (its signing,
/// key-agreement or pre-rotation key), not to an administrator.
///
/// A key bound to a DID document is named by its DID URL
/// (`vta_keys::owner::is_did_url`). The one DID URL that is *not* another
/// identity's key is `did:key:<mb>#<mb>`: a `did:key` admin identity the VTA
/// minted (provision-integration's admin template, `vta setup`), whose
/// fragment is its own method-specific id.
pub fn is_foreign_did_key(key_id: &str) -> bool {
    let Some((did, fragment)) = key_id.split_once('#') else {
        return false;
    };
    if !did.starts_with("did:") {
        return false;
    }
    did.strip_prefix("did:key:") != Some(fragment)
}

/// Refuse `--admin-key` naming a DID's verification-method key as the admin
/// credential of a reprovision bundle.
///
/// Turning such a key into an admin `did:key` would use one key for two
/// purposes — the DID's signatures and an administrator's sign-in — which
/// VTI-KEY-021 forbids, and would export the DID's signing key a second time
/// under another identity. The refusal names the fix: omit the flag.
pub fn refuse_foreign_did_admin_key(
    bin: &str,
    context_id: &str,
    key_id: &str,
) -> Result<(), String> {
    if !is_foreign_did_key(key_id) {
        return Ok(());
    }
    let did = key_id.split_once('#').map_or(key_id, |(d, _)| d);
    Err(format!(
        "key '{key_id}' is a verification method of {did}, not an admin credential key. \
         A DID's key is never reused as an administrator's identity (VTI-KEY-021). \
         Omit --admin-key to use a dedicated admin key for context '{context_id}' \
         instead:\n\n  \
         {bin} contexts reprovision --id {context_id} <recipient flags>"
    ))
}

/// The `did:key` an Ed25519 key record's public key is, if it decodes.
fn did_key_of(record: &KeyRecord) -> Option<String> {
    if record.key_type != KeyType::Ed25519 {
        return None;
    }
    let public = vta_sdk::did_key::decode_ed25519_public_key_multibase(&record.public_key).ok()?;
    Some(format!(
        "did:key:{}",
        vta_sdk::did_key::ed25519_multibase_pubkey(&public)
    ))
}

/// The subjects of the ACL entries that make a DID an administrator of
/// `context_id` and of nothing else: an admin role acting in exactly that
/// context. A super-admin's or a wider admin's key is never handed out in one
/// context's bundle.
fn context_admin_dids(
    entries: &[vta_sdk::client::AclEntryResponse],
    context_id: &str,
) -> std::collections::HashSet<String> {
    entries
        .iter()
        .filter(|e| e.role == "admin")
        .filter(|e| {
            matches!(e.act(), vta_sdk::acl::ActScope::Contexts(cs)
                if cs.len() == 1 && cs[0] == context_id)
        })
        .map(|e| e.did.clone())
        .collect()
}

/// The keys a reprovision may offer as the context's admin credential.
///
/// A key record states no purpose, so what marks a key as an admin credential
/// is that it already is one: an Ed25519 key whose `did:key` holds an admin
/// entry for this context (written by an earlier reprovision, or by
/// provision-integration's admin mint). A DID's verification-method key is
/// never offered, whatever the ACL says (VTI-KEY-021), and neither is any
/// other key the context holds — offering one would export its secret and turn
/// it into an administrator's sign-in.
fn admin_credential_candidates<'a>(
    keys: &'a [KeyRecord],
    admin_dids: &std::collections::HashSet<String>,
) -> Vec<&'a KeyRecord> {
    keys.iter()
        .filter(|k| k.status == KeyStatus::Active)
        .filter(|k| !is_foreign_did_key(&k.key_id))
        .filter(|k| did_key_of(k).is_some_and(|did| admin_dids.contains(&did)))
        .collect()
}

/// Build a `CredentialBundle` from a VTA-stored key, deriving its `did:key`.
///
/// Used only to reuse an **existing** admin credential key (`--admin-key`,
/// or one picked from the menu). That key's private half lives in the VTA and
/// is exported here, which is server-side custody of an administrator's key
/// and is kept for the reuse cases (rotation, backup recovery, multi-admin).
/// A new admin key is never made this way: it is minted locally
/// (`local_keygen::generate_admin_did_key`, VTI-CLT-001/002).
///
/// The REST fetch is transport-specific; the derivation is shared via
/// [`CredentialBundle::from_ed25519_seed_multibase`] with the offline
/// path in `vta-service::operations::export::credential_from_key_offline`
/// so the `did:key` encoding and bundle shape can't drift.
async fn credential_from_key(
    client: &VtaClient,
    key: vta_sdk::keys::KeyRef<'_>,
    vta_did: &str,
    vta_url: Option<&str>,
) -> Result<(CredentialBundle, String), Box<dyn std::error::Error>> {
    let secret = client.get_key_secret(key).await?;
    CredentialBundle::from_ed25519_seed_multibase(&secret.private_key_multibase, vta_did, vta_url)
        .map_err(|e| format!("Cannot decode key secret: {e}").into())
}

/// The label a reprovision gives the admin ACL entry it creates, and the
/// prefix of every such label: `--admin-label <X>` gives
/// `admin-reprovision: X`. Shared with the offline `vta contexts reprovision`,
/// so an entry reads the same whichever wrote it.
///
/// It is how a later reprovision finds the entries earlier ones created
/// ([`is_reprovision_admin`]). The ACL entry model has no structural marker a
/// client can set for this (`claimBy` is cleared by the rotation, and
/// `createdBy` names the producer, not the recipient), so the label is it, and it
/// is always kept: `--admin-label` adds to it, never replaces it.
pub const REPROVISION_ADMIN_LABEL: &str = "admin-reprovision";

/// How long the entry a default reprovision writes for the recipient's own
/// key stays good unless the recipient takes it up: 24 hours, as the TEE
/// first-boot bootstrap entry (VTI-CLT-014). Long enough for a bundle and
/// its digest to be relayed by people; short enough that an undelivered
/// bundle, or a crash between the ACL write and the bundle write, leaves no
/// long-lived grant behind.
pub const REPROVISION_PROVISIONAL_SECS: u64 = 24 * 60 * 60;

/// The label of an entry a reprovision creates: [`REPROVISION_ADMIN_LABEL`],
/// with the operator's `--admin-label` after it.
pub fn reprovision_label(admin_label: Option<&str>) -> String {
    match admin_label.map(str::trim).filter(|l| !l.is_empty()) {
        Some(l) if l == REPROVISION_ADMIN_LABEL => l.to_string(),
        Some(l) => format!("{REPROVISION_ADMIN_LABEL}: {l}"),
        None => REPROVISION_ADMIN_LABEL.to_string(),
    }
}

/// Whether an ACL entry is one an earlier reprovision of `context_id` created
/// (or the long-term entry its recipient rolled over to): an admin acting in
/// exactly that context and nowhere else, labelled by a reprovision.
///
/// The scope is read through the entry's [`ActScope`](vta_sdk::acl::ActScope)
/// — never by testing whether its context list is empty, which for an admin
/// means everywhere. An entry acting anywhere else is never a candidate, so a
/// revocation this answers yes to removes authority in this context only.
pub fn is_reprovision_admin(
    is_admin: bool,
    act: &vta_sdk::acl::ActScope,
    label: Option<&str>,
    context_id: &str,
) -> bool {
    is_admin
        && matches!(act, vta_sdk::acl::ActScope::Contexts(cs) if cs.len() == 1 && cs[0] == context_id)
        && label.is_some_and(|l| {
            l == REPROVISION_ADMIN_LABEL
                || l.strip_prefix(REPROVISION_ADMIN_LABEL)
                    .is_some_and(|rest| rest.starts_with(": "))
        })
}

/// Where a reprovision's admin identity comes from.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReprovisionAdmin {
    /// The default: [`Self::RecipientKey`] when the recipient's request
    /// declares, under its own key's signature, that it can take up a context
    /// admin grant (`BootstrapRequest::accepts`); otherwise
    /// [`Self::MintLocally`], so a consumer that can only install a
    /// credential file (an older pnm, mediator setup, a trust registry) still
    /// gets one. Resolved by [`Self::resolve_for`].
    #[default]
    Auto,
    /// The most secure: the recipient's own request key (`client_did`) is
    /// enrolled as the admin in a bootstrap entry (`claimBy`), and the bundle
    /// carries no admin private key (VTI-CLT-001/002, VTI-CLT-014).
    /// `--grant` asks for it outright, refusing a request
    /// that does not declare it can take one up.
    RecipientKey,
    /// Mint a new key in this process and seal its private half into the
    /// bundle (`--mint-admin-key`). The VTA never holds it, but it does travel.
    MintLocally,
    /// Reuse a VTA-held key, exporting its private half into the bundle
    /// (`--admin-key [<id>]`). `None` asks which, from the context's existing
    /// admin credential keys. The key stays in the VTA's custody.
    ExistingKey(Option<String>),
}

impl ReprovisionAdmin {
    /// The source to use for `recipient`: [`Self::Auto`] becomes the grant
    /// or a minted key, saying which and why; [`Self::RecipientKey`] is
    /// refused, with the fix, for a request that did not declare it can take
    /// a grant up. Never [`Self::Auto`].
    pub fn resolve_for(
        self,
        accepts_admin_grant: bool,
        bin: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        match (self, accepts_admin_grant) {
            (Self::Auto, true) | (Self::RecipientKey, true) => Ok(Self::RecipientKey),
            (Self::Auto, false) => {
                eprintln!(
                    "The recipient's request does not declare that it can take up an admin \
                     grant (an older pnm, an inline did:key, or a consumer that installs a \
                     credential file), so an admin key is minted here and sealed into the \
                     bundle. Pass --grant to require the grant instead."
                );
                Ok(Self::MintLocally)
            }
            (Self::RecipientKey, false) => Err(format!(
                "--grant needs a request that declares it can take up an admin grant, and this \
                 one does not: nothing was written. Ask the recipient for a request file made by \
                 a current personal network manager's `bootstrap request` (without \
                 --no-admin-grant), or drop --grant and {bin} mints an admin key into the bundle \
                 for a consumer that installs a credential file."
            )
            .into()),
            (other, _) => Ok(other),
        }
    }
}

/// What to do with the admin entries earlier reprovisions of the context
/// created, once a new one is in place.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum PreviousAdmins {
    /// Ask on a terminal (default: revoke); with no terminal, keep them and
    /// print the command that revokes them.
    #[default]
    AskOrKeep,
    /// `--revoke-previous`.
    Revoke,
    /// `--keep-previous`.
    Keep,
}

/// The decision [`PreviousAdmins`] comes to, given whether there is a
/// terminal to ask on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviousDecision {
    Revoke,
    Keep,
    Ask,
}

impl PreviousAdmins {
    /// The rule, apart from the terminal so it can be tested. Without a
    /// terminal and without a flag the entries are **kept**: revoking is
    /// irreversible, a script reprovisioning a second recipient must not lock
    /// out the first, and the new entry is only provisional until its
    /// recipient takes it up. A human at a terminal is asked, defaulting to
    /// revoke, which is the usual intent of a reprovision.
    pub fn decide(self, interactive: bool) -> PreviousDecision {
        match (self, interactive) {
            (Self::Revoke, _) => PreviousDecision::Revoke,
            (Self::Keep, _) => PreviousDecision::Keep,
            (Self::AskOrKeep, true) => PreviousDecision::Ask,
            (Self::AskOrKeep, false) => PreviousDecision::Keep,
        }
    }
}

/// Options for [`cmd_context_reprovision`].
#[derive(Debug, Clone, Default)]
#[non_exhaustive]
pub struct ReprovisionOptions {
    /// Where the admin identity comes from.
    pub admin: ReprovisionAdmin,
    /// Added to [`REPROVISION_ADMIN_LABEL`] on the entry a reprovision
    /// creates.
    pub admin_label: Option<String>,
    /// When the recipient's own key is enrolled: when the provisional entry
    /// lapses, Unix seconds. `None`: [`REPROVISION_PROVISIONAL_SECS`] from now.
    pub admin_expires_at: Option<u64>,
    /// What to do with earlier reprovisions' admin entries.
    pub previous: PreviousAdmins,
}

impl ReprovisionOptions {
    /// The defaults: the recipient's key when it can take a grant up (else a
    /// key minted here), a 24-hour provisional entry, and
    /// earlier entries asked about on a terminal and kept otherwise.
    pub fn new() -> Self {
        Self::default()
    }

    /// The options `pnm` / `vta contexts reprovision`'s flags state:
    /// `--grant`, `--admin-key [<id>]` (an empty id: pick),
    /// `--mint-admin-key`, `--admin-label`, `--admin-expires` and
    /// `--revoke-previous` / `--keep-previous`.
    #[allow(clippy::too_many_arguments)]
    pub fn from_flags(
        grant: bool,
        admin_key: Option<String>,
        mint_admin_key: bool,
        admin_label: Option<String>,
        admin_expires: Option<&str>,
        revoke_previous: bool,
        keep_previous: bool,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let admin = match (grant, admin_key, mint_admin_key) {
            (true, Some(_), _) | (true, _, true) | (_, Some(_), true) => {
                return Err(
                    "--grant, --admin-key and --mint-admin-key are alternatives; pass one".into(),
                );
            }
            (true, None, false) => ReprovisionAdmin::RecipientKey,
            (false, Some(k), false) if k.trim().is_empty() => ReprovisionAdmin::ExistingKey(None),
            (false, Some(k), false) => ReprovisionAdmin::ExistingKey(Some(k.trim().to_string())),
            (false, None, true) => ReprovisionAdmin::MintLocally,
            (false, None, false) => ReprovisionAdmin::Auto,
        };
        if admin_expires.is_some()
            && !matches!(
                admin,
                ReprovisionAdmin::Auto | ReprovisionAdmin::RecipientKey
            )
        {
            return Err(
                "--admin-expires applies only to the recipient's own key (the grant); \
                 drop --admin-key / --mint-admin-key, or drop --admin-expires"
                    .into(),
            );
        }
        let admin_expires_at = admin_expires
            .map(crate::duration::duration_to_expires_at)
            .transpose()?;
        let previous = match (revoke_previous, keep_previous) {
            (true, true) => {
                return Err("--revoke-previous and --keep-previous are alternatives".into());
            }
            (true, false) => PreviousAdmins::Revoke,
            (false, true) => PreviousAdmins::Keep,
            (false, false) => PreviousAdmins::AskOrKeep,
        };
        Ok(Self {
            admin,
            admin_label,
            admin_expires_at,
            previous,
        })
    }
}

/// The admin entries of earlier reprovisions of `context_id` that a new one
/// may revoke: never one named in `keep` (the caller's own entry, and the
/// one just created).
fn previous_reprovision_admins<'a>(
    entries: &'a [vta_sdk::client::AclEntryResponse],
    context_id: &str,
    keep: &[&str],
) -> Vec<&'a vta_sdk::client::AclEntryResponse> {
    entries
        .iter()
        .filter(|e| !keep.contains(&e.did.as_str()))
        .filter(|e| {
            is_reprovision_admin(e.role == "admin", e.act(), e.label.as_deref(), context_id)
        })
        .collect()
}

/// Ask whether to revoke the earlier entries `dids`, on stderr. Default yes.
pub fn ask_revoke_previous(
    context_id: &str,
    dids: &[(String, Option<String>)],
) -> Result<bool, Box<dyn std::error::Error>> {
    list_previous(context_id, dids);
    eprint!("Revoke them once the new bundle is handed out? [Y/n] ");
    io::stderr().flush()?;
    let mut input = String::new();
    io::stdin().read_line(&mut input)?;
    let input = input.trim().to_ascii_lowercase();
    Ok(input.is_empty() || input == "y" || input == "yes")
}

fn list_previous(context_id: &str, dids: &[(String, Option<String>)]) {
    crate::tell_err!();
    crate::tell_err!(
        "Earlier reprovisions of context '{context_id}' created these admin entries:",
        context_id = shown(context_id)
    );
    for (did, label) in dids {
        crate::tell_err!("  {}{}", shown(did), label_of(label.as_deref()));
    }
}

/// One key that can be chosen, by its number.
fn tell_choice(n: usize, key_id: &str, label: Option<&str>) {
    crate::tell_err!("  [{n}] {}{}", shown(key_id), label_of(label));
}

/// ` (<label>)`, or nothing.
fn label_of(label: Option<&str>) -> String {
    label
        .map(|l| format!(" ({})", shown(l)))
        .unwrap_or_default()
}

/// Print the commands that revoke kept entries, so an operator who wanted
/// them gone can do it.
pub fn print_kept_previous(bin: &str, context_id: &str, dids: &[(String, Option<String>)]) {
    if dids.is_empty() {
        return;
    }
    eprintln!();
    eprintln!(
        "Kept {} admin entr{} that earlier reprovisions of '{context_id}' created. To revoke:",
        dids.len(),
        if dids.len() == 1 { "y" } else { "ies" },
        context_id = shown(context_id)
    );
    for (did, _) in dids {
        eprintln!("  {bin} acl delete {did}", did = shown(did));
    }
    eprintln!("(or pass --revoke-previous next time).");
}

/// Where a reprovision's admin credential came from, when the bundle carries
/// one, which decides what the reprovision must write and what it leaves in
/// the VTA's custody.
enum AdminCredential {
    /// An existing VTA-held key, exported with `keys/export-secret`. That key
    /// stays in the VTA's custody, as before.
    Exported(CredentialBundle, String),
    /// A key minted here (VTI-CLT-001). The VTA holds no record of it and
    /// never sees its private half (VTI-CLT-002): only the public `did:key`
    /// is registered, and the secret leaves this process sealed to the
    /// recipient.
    Minted(CredentialBundle, String),
}

/// The admin ACL entry a reprovision registers: the `did:key` alone, the
/// admin role, acting in exactly this context, labelled as a reprovision's.
fn new_admin_acl_request(
    admin_did: &str,
    context_id: &str,
    admin_label: Option<&str>,
) -> vta_sdk::client::CreateAclRequest {
    vta_sdk::client::CreateAclRequest::new(admin_did, "admin")
        .contexts(vec![context_id.to_string()])
        .label(reprovision_label(admin_label))
}

/// The entry a default reprovision writes for the recipient's own key: an
/// admin acting in exactly this context (VTI-CLT-012), a bootstrap entry whose
/// claim deadline is `expires_at` and with no expiry of its own (VTI-CLT-014),
/// so the recipient rotates it onto a long-term key of its own with
/// `acl/swap-key` and that key stands (VTI-CLT-025, VTI-CLT-029).
fn recipient_admin_acl_request(
    recipient_did: &str,
    context_id: &str,
    admin_label: Option<&str>,
    expires_at: u64,
) -> vta_sdk::client::CreateAclRequest {
    new_admin_acl_request(recipient_did, context_id, admin_label).claim_by(expires_at)
}

/// The DID document of the newest entry of `log`: a DID log is JSON Lines,
/// one entry per version, oldest first.
fn latest_document(log: &str) -> Result<Option<serde_json::Value>, String> {
    let Some(newest) = log.lines().rfind(|line| !line.trim().is_empty()) else {
        return Ok(None);
    };
    let entry: serde_json::Value =
        serde_json::from_str(newest).map_err(|e| format!("failed to parse DID log: {e}"))?;
    Ok(entry.get("state").cloned())
}

/// The DID material of a context's DID, for a reprovision bundle.
async fn context_did_material(
    client: &VtaClient,
    id: &str,
    ctx: &ContextResponse,
) -> Result<Option<ProvisionedDid>, Box<dyn std::error::Error>> {
    let Some(ref did_id) = ctx.did else {
        return Ok(None);
    };
    eprintln!("Fetching DID material...");

    // Fetch the DID log and extract the DID document from it
    let log_resp = client.get_did_webvh_log(did_id).await?;
    let (did_document, log_entry) = match log_resp.log {
        Some(log) => (latest_document(&log)?, Some(log)),
        None => (None, None),
    };

    // Fetch all active key secrets for this context
    let secrets_bundle = client.fetch_did_secrets_bundle(id).await?;

    Ok(Some(ProvisionedDid {
        id: did_id.clone(),
        did_document,
        log_entry,
        secrets: secrets_bundle.secrets,
    }))
}

/// Regenerate a hand-over bundle for an existing context, sealed to
/// `recipient`.
///
/// By default ([`ReprovisionAdmin::Auto`]) the recipient's own request key
/// becomes the context's admin when its request declares it can take the
/// grant up and the bundle carries no admin private
/// key; see [`ReprovisionAdmin`] for the other ways.
pub async fn cmd_context_reprovision(
    client: &VtaClient,
    id: &str,
    opts: ReprovisionOptions,
    recipient: SealedRecipient,
) -> Result<(), Box<dyn std::error::Error>> {
    let bin = crate::render::bin_name();

    // 1. Fetch the existing context
    eprintln!("Fetching context '{id}'...", id = shown(id));
    let ctx = client.get_context(id).await?;

    // 2. Fetch VTA config for URL/DID
    let config = client.get_config().await?;
    let vta_did = config.vta_did().ok_or("VTA DID not configured")?;

    // 3. Earlier reprovisions' admin entries. Never the caller's own entry:
    //    without knowing which one that is, none is offered.
    let caller = client.signer_did().map(str::to_string);
    let previous: Vec<(String, Option<String>)> = match (client.list_acl(Some(id)).await, &caller) {
        (Ok(acl), Some(caller)) => previous_reprovision_admins(&acl.entries, id, &[caller])
            .into_iter()
            .map(|e| (e.did.clone(), e.label.clone()))
            .collect(),
        (Err(e), _) => {
            eprintln!(
                "Could not read the ACL of context '{id}' ({e}); no earlier entry is offered \
                 for revocation.",
                id = shown(id),
                e = shown(&e.to_string())
            );
            Vec::new()
        }
        (Ok(_), None) => {
            eprintln!(
                "This client's own DID is not known, so no earlier entry is offered for \
                 revocation."
            );
            Vec::new()
        }
    };

    // 4. The admin identity.
    let admin_label = opts.admin_label.as_deref();
    let resolved = opts
        .admin
        .clone()
        .resolve_for(recipient.accepts_admin_grant, bin)?;
    if resolved != ReprovisionAdmin::RecipientKey && opts.admin_expires_at.is_some() {
        eprintln!("--admin-expires is ignored: no provisional entry is written for a minted key.");
    }
    let admin = match resolved {
        ReprovisionAdmin::RecipientKey => None,
        ReprovisionAdmin::MintLocally => {
            // Minted here, as `cmd_context_provision` does: no key record at
            // the VTA and no secret export (VTI-CLT-001, VTI-CLT-002). Nothing
            // is written yet; the `did:key` is registered once the bundle is
            // sealed.
            eprintln!("Minting a new admin key locally...");
            let (credential, did) = crate::local_keygen::generate_admin_did_key(
                vta_did,
                config.public_url().map(str::to_string),
            );
            Some(AdminCredential::Minted(credential, did))
        }
        ReprovisionAdmin::ExistingKey(Some(kid)) => {
            // Never a DID's verification-method key (VTI-KEY-021).
            refuse_foreign_did_admin_key(bin, id, &kid)?;
            eprintln!("Using key '{kid}'...", kid = shown(&kid));
            let (credential, did) =
                credential_from_key(client, kid.as_str().into(), vta_did, config.public_url())
                    .await?;
            Some(AdminCredential::Exported(credential, did))
        }
        ReprovisionAdmin::ExistingKey(None) => {
            Some(pick_admin_credential(client, id, vta_did, config.public_url()).await?)
        }
        other => return Err(format!("admin source {other:?} was not resolved").into()),
    };

    // What to do with the earlier entries is asked now, before anything is
    // written, and done only once the new bundle is out.
    let decision = if previous.is_empty() {
        PreviousDecision::Keep
    } else {
        match opts
            .previous
            .decide(io::IsTerminal::is_terminal(&io::stdin()))
        {
            PreviousDecision::Ask => {
                if ask_revoke_previous(id, &previous)? {
                    PreviousDecision::Revoke
                } else {
                    PreviousDecision::Keep
                }
            }
            d => d,
        }
    };

    // 5. Collect DID material (document, log, secrets) when the context has a DID
    let provisioned_did = context_did_material(client, id, &ctx).await?;

    // 6. Build the bundle and seal it to the recipient (local), then make the
    //    one write each path needs (R2.1: every read and the seal come first).
    let (sealed, admin_did, created) = match admin {
        None => {
            let admin_did = recipient.client_did.clone();
            let expires_at = opts
                .admin_expires_at
                .unwrap_or_else(|| crate::duration::now_unix() + REPROVISION_PROVISIONAL_SECS);
            let bundle = vta_sdk::context_provision::ContextAdminGrantBundle::new(
                id,
                ctx.name.clone(),
                vta_did,
                admin_did.clone(),
                expires_at,
            )
            .with_vta_url(config.public_url().map(str::to_string))
            .with_label(Some(reprovision_label(admin_label)))
            .with_did(provisioned_did);
            let sealed =
                crate::sealed_producer::seal_context_admin_grant(bundle, &recipient).await?;

            // The only write: the recipient's own key, a bootstrap entry. A
            // failure here writes nothing; a crash after it leaves an entry
            // that lapses at its claim deadline, `expires_at`.
            eprintln!(
                "Enrolling the recipient's request key {admin_did} as a provisional admin of \
                 context '{id}'...",
                admin_did = shown(&admin_did),
                id = shown(id)
            );
            client
                .create_acl(recipient_admin_acl_request(
                    &admin_did,
                    id,
                    admin_label,
                    expires_at,
                ))
                .await
                .map_err(|e| recipient_enrol_error(bin, id, &admin_did, e))?;
            (sealed, admin_did, true)
        }
        Some(AdminCredential::Exported(credential, admin_did)) => {
            // An exported key: ensure an ACL entry exists for its admin DID.
            let mut created = false;
            if client.get_acl(&admin_did).await.is_err() {
                eprintln!(
                    "Creating ACL entry for {admin_did}...",
                    admin_did = shown(&admin_did)
                );
                client
                    .create_acl(new_admin_acl_request(&admin_did, id, admin_label))
                    .await?;
                created = true;
            }
            let bundle = ContextProvisionBundle {
                context_id: id.to_string(),
                context_name: ctx.name.clone(),
                vta_url: config.public_url().map(str::to_string),
                vta_did: config.vta_did().map(str::to_string),
                credential,
                admin_did: admin_did.clone(),
                did: provisioned_did,
            };
            let sealed =
                crate::sealed_producer::seal_context_provision_bundle(bundle, &recipient).await?;
            (sealed, admin_did, created)
        }
        Some(AdminCredential::Minted(credential, admin_did)) => {
            let bundle = ContextProvisionBundle {
                context_id: id.to_string(),
                context_name: ctx.name.clone(),
                vta_url: config.public_url().map(str::to_string),
                vta_did: config.vta_did().map(str::to_string),
                credential,
                admin_did: admin_did.clone(),
                did: provisioned_did,
            };
            let sealed =
                crate::sealed_producer::seal_context_provision_bundle(bundle, &recipient).await?;
            // The new-key path's only write. If it fails, nothing was written
            // and the key, held only in this process, is dropped.
            eprintln!(
                "Registering {admin_did} as an admin of context '{id}'...",
                admin_did = shown(&admin_did),
                id = shown(id)
            );
            client
                .create_acl(new_admin_acl_request(&admin_did, id, admin_label))
                .await?;
            (sealed, admin_did, true)
        }
    };

    // 7. Hand the sealed bundle out. Should that fail, an entry just written
    //    is for a grant nobody can take up, so take it back out.
    if let Err(e) = crate::sealed_producer::emit_sealed_context_provision(&sealed, &recipient, None)
    {
        if created {
            undo_unissued_admin_entry(client, &admin_did).await;
        }
        return Err(e);
    }
    if sealed.provisional_until.is_some() {
        print_take_up_instructions(&admin_did, &sealed.sealed.digest);
    }

    // 8. Earlier reprovisions' entries, now that the new one is handed out.
    //    Only when this run created an entry: reusing an existing admin key
    //    replaces nobody.
    let previous: Vec<_> = previous
        .into_iter()
        .filter(|(did, _)| *did != admin_did)
        .collect();
    match decision {
        PreviousDecision::Revoke if created => revoke_previous(client, bin, id, &previous).await,
        _ => print_kept_previous(bin, id, &previous),
    }
    Ok(())
}

/// What the recipient runs to take a grant up, and the check the operator
/// owes the enrolment (VTI-CLT-015).
fn print_take_up_instructions(admin_did: &str, digest: &str) {
    eprintln!();
    eprintln!("The recipient takes the grant up, before it lapses, with:");
    eprintln!(
        "  pnm bootstrap open --bundle <file> --expect-digest {digest} --out <credential.json>"
    );
    eprintln!(
        "which signs in with their request key, rolls the entry over to a long-term key \
         minted there, and writes that credential."
    );
    eprintln!();
    eprintln!(
        "Confirm {admin_did} with the recipient over a channel other than the one that \
         carried their request (VTI-CLT-015): it is now enrolled as an administrator.",
        admin_did = shown(admin_did)
    );
}

/// The refusal of the recipient's enrolment, with the fix where there is one.
fn recipient_enrol_error(
    bin: &str,
    context_id: &str,
    did: &str,
    e: vta_sdk::error::VtaError,
) -> Box<dyn std::error::Error> {
    match e {
        vta_sdk::error::VtaError::Conflict(_) => format!(
            "the recipient's request key {did} already has an ACL entry, so it was not enrolled \
             again and nothing was written. A bootstrap request key is single-use: ask the \
             recipient for a fresh bootstrap request, then:\n\n  {bin} contexts reprovision --id {context_id} --recipient <request.json>"
        )
        .into(),
        other => other.into(),
    }
}

/// Revoke the admin entries of earlier reprovisions. Each is reported; one
/// that cannot be revoked is named with the command that does it.
async fn revoke_previous(
    client: &VtaClient,
    bin: &str,
    context_id: &str,
    previous: &[(String, Option<String>)],
) {
    let reason = format!("superseded by a reprovision of context '{context_id}'");
    for (did, _) in previous {
        match client.delete_acl_with_reason(did, Some(&reason)).await {
            Ok(()) => eprintln!(
                "Revoked the earlier admin entry for {did}.",
                did = shown(did)
            ),
            Err(e) => eprintln!(
                "Could not revoke the earlier admin entry for {did} ({e}). Revoke it with:\n  \
                 {bin} acl delete {did}",
                did = shown(did),
                e = shown(&e.to_string())
            ),
        }
    }
}

/// The #3198 picker: the context's existing admin credential keys, or a new
/// key minted here.
async fn pick_admin_credential(
    client: &VtaClient,
    id: &str,
    vta_did: &str,
    vta_url: Option<&str>,
) -> Result<AdminCredential, Box<dyn std::error::Error>> {
    // Offer only keys that already are this context's admin credentials; a
    // DID's keys and keys made for anything else are never offered.
    let keys = client.list_all_keys(Some("active"), Some(id)).await?;
    let admin_dids = match client.list_acl(Some(id)).await {
        Ok(acl) => context_admin_dids(&acl.entries, id),
        Err(e) => {
            // Without the ACL no key can be shown to be an admin credential,
            // so none is offered.
            eprintln!(
                "Could not read the ACL of context '{id}' ({e}).",
                id = shown(id),
                e = shown(&e.to_string())
            );
            std::collections::HashSet::new()
        }
    };
    let candidates = admin_credential_candidates(&keys, &admin_dids);

    let selected = if candidates.is_empty() {
        eprintln!(
            "No existing admin credential key in context '{id}'; creating a new admin key.",
            id = shown(id)
        );
        None
    } else {
        eprintln!();
        eprintln!(
            "Select an admin credential key for context '{id}':",
            id = shown(id)
        );
        eprintln!();
        for (i, key) in candidates.iter().enumerate() {
            tell_choice(i + 1, &key.key_id, key.label.as_deref());
        }
        let new_option = candidates.len() + 1;
        eprintln!("  [{}] Create a new admin key", new_option);
        eprintln!();
        eprint!("Choice [{}]: ", new_option);
        io::stderr().flush()?;

        let mut input = String::new();
        io::stdin().read_line(&mut input)?;
        let input = input.trim();

        // Default to creating a new key if empty
        let choice: usize = if input.is_empty() {
            new_option
        } else {
            input
                .parse()
                .map_err(|_| format!("Invalid choice: {input}"))?
        };
        if choice == new_option {
            None
        } else if choice >= 1 && choice <= candidates.len() {
            Some(candidates[choice - 1])
        } else {
            return Err(format!("Invalid choice: {choice}").into());
        }
    };

    Ok(match selected {
        Some(selected) => {
            eprintln!("Using key '{}'...", shown(&selected.key_id));
            // Named with its owner: a listed key may be another owner's (VTI-B084).
            let (credential, did) = credential_from_key(
                client,
                vta_sdk::keys::KeyRef::with_owner(&selected.key_id, selected.owner.as_deref()),
                vta_did,
                vta_url,
            )
            .await?;
            AdminCredential::Exported(credential, did)
        }
        None => {
            eprintln!("Minting a new admin key locally...");
            let (credential, did) =
                crate::local_keygen::generate_admin_did_key(vta_did, vta_url.map(str::to_string));
            AdminCredential::Minted(credential, did)
        }
    })
}

/// Remove the admin entry a reprovision registered, after the bundle that
/// takes it up could not be emitted. If the removal fails too, print the
/// command that does it: nobody can take the entry up, but it should not
/// stay.
async fn undo_unissued_admin_entry(client: &VtaClient, admin_did: &str) {
    match client.delete_acl(admin_did).await {
        Ok(_) => eprintln!(
            "Removed the admin entry for {admin_did}; nothing was left behind.",
            admin_did = shown(admin_did)
        ),
        Err(e) => eprintln!(
            "The admin entry for {admin_did} could not be removed ({e}). Its bundle was never \
             handed out. Remove it with:\n\n  {} acl delete {admin_did}",
            crate::render::bin_name(),
            admin_did = shown(admin_did),
            e = shown(&e.to_string())
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        PreviousAdmins, PreviousDecision, REPROVISION_ADMIN_LABEL, ReprovisionAdmin,
        ReprovisionOptions, is_reprovision_admin, recipient_admin_acl_request, reprovision_label,
    };
    use super::{
        admin_credential_candidates, context_admin_dids, create_request_for_path, deletion_outcome,
        is_foreign_did_key, latest_document, new_admin_acl_request, refuse_foreign_did_admin_key,
    };
    use vta_sdk::keys::{KeyOrigin, KeyRecord, KeyStatus, KeyType};

    /// The bundle's document is the one the DID has now: the newest entry's,
    /// whatever the number of entries or a line break at the end.
    #[test]
    fn the_document_is_the_newest_entrys() {
        let log = "{\"versionId\":\"1-a\",\"state\":{\"v\":1}}\n\
                   {\"versionId\":\"2-b\",\"state\":{\"v\":2}}\n";
        let newest = Some(serde_json::json!({ "v": 2 }));
        assert_eq!(latest_document(log).unwrap(), newest);
        assert_eq!(latest_document(log.trim_end()).unwrap(), newest);
        let first = log.lines().next().unwrap();
        assert_eq!(
            latest_document(first).unwrap(),
            Some(serde_json::json!({ "v": 1 }))
        );
        assert_eq!(latest_document("\n").unwrap(), None);
        assert!(latest_document("not json").is_err());
    }

    /// An Ed25519 key whose public key is `[byte; 32]`, and its `did:key`.
    fn ed25519_key(key_id: &str, byte: u8, label: Option<&str>) -> (KeyRecord, String) {
        let mb = vta_sdk::did_key::ed25519_multibase_pubkey(&[byte; 32]);
        let now = affinidi_time::now();
        let record = KeyRecord {
            key_id: key_id.replace("{mb}", &mb),
            owner: None,
            owner_handle: None,
            derivation_path: "m/26'/2'/0'/0'".into(),
            key_type: KeyType::Ed25519,
            status: KeyStatus::Active,
            public_key: mb.clone(),
            label: label.map(String::from),
            context_id: Some("trust-registry".into()),
            seed_id: None,
            exportable: None,
            origin: KeyOrigin::Derived,
            purpose: None,
            created_at: now,
            updated_at: now,
        };
        (record, format!("did:key:{mb}"))
    }

    fn acl_entry(subject: &str, role: &str, scopes: &[&str]) -> vta_sdk::client::AclEntryResponse {
        serde_json::from_value(serde_json::json!({
            "subject": subject, "role": role, "scopes": scopes,
        }))
        .unwrap()
    }

    #[test]
    fn a_did_verification_method_is_a_foreign_did_key() {
        assert!(is_foreign_did_key("did:webvh:QmScid:example.com:reg#key-0"));
        assert!(is_foreign_did_key(
            "did:webvh:QmScid:example.com:reg#pre-rotation-0"
        ));
        assert!(is_foreign_did_key("did:key:z6MkA#z6MkB"));
        // A did:key admin identity's own key, and free-standing keys, are not.
        assert!(!is_foreign_did_key("did:key:z6MkA#z6MkA"));
        assert!(!is_foreign_did_key("admin-key"));
        assert!(!is_foreign_did_key("vta/admin-key"));
    }

    /// The tester's `trust-registry` context: the registry DID's `#key-0` was
    /// offered as an admin credential. It must not be, even if an earlier
    /// reprovision already registered its `did:key` as an admin (VTI-KEY-021).
    #[test]
    fn vti_key_021_a_dids_key_is_never_offered_as_an_admin_credential() {
        let (vm, vm_did) = ed25519_key("did:webvh:QmScid:example.com:reg#key-0", 1, None);
        let (unrelated, _) = ed25519_key("signing-key", 2, Some("signing"));
        let keys = vec![vm, unrelated];
        let acl = vec![acl_entry(&vm_did, "admin", &["trust-registry"])];
        let admins = context_admin_dids(&acl, "trust-registry");
        assert!(admin_credential_candidates(&keys, &admins).is_empty());
    }

    /// Keys that already are this context's admin credentials are offered:
    /// one an earlier reprovision created, and a VTA-minted `did:key` admin.
    #[test]
    fn existing_admin_credential_keys_are_offered() {
        let (reprovisioned, rep_did) = ed25519_key("admin-1", 3, Some("admin"));
        let (minted, minted_did) = ed25519_key("did:key:{mb}#{mb}", 4, None);
        let (labelled_only, _) = ed25519_key("admin-2", 5, Some("admin"));
        let keys = vec![reprovisioned, minted, labelled_only];
        let acl = vec![
            acl_entry(&rep_did, "admin", &["trust-registry"]),
            acl_entry(&minted_did, "admin", &["trust-registry"]),
        ];
        let admins = context_admin_dids(&acl, "trust-registry");
        let offered: Vec<&str> = admin_credential_candidates(&keys, &admins)
            .iter()
            .map(|k| k.key_id.as_str())
            .collect();
        assert_eq!(offered.len(), 2, "{offered:?}");
        assert!(offered.contains(&"admin-1"));
        assert!(offered[1].starts_with("did:key:"));
    }

    /// Only an admin of exactly this context marks a key: never a wider admin
    /// (whose key would carry more authority than the bundle), nor another
    /// role, nor a revoked key.
    #[test]
    fn only_a_live_admin_of_this_context_alone_marks_a_key() {
        let (wide, wide_did) = ed25519_key("wide", 6, None);
        let (super_admin, super_did) = ed25519_key("root", 7, None);
        let (reader, reader_did) = ed25519_key("reader", 8, None);
        let (mut revoked, revoked_did) = ed25519_key("revoked", 9, None);
        revoked.status = KeyStatus::Revoked;
        let keys = vec![wide, super_admin, reader, revoked];
        let acl = vec![
            acl_entry(&wide_did, "admin", &["trust-registry", "other"]),
            acl_entry(&super_did, "admin", &[]),
            acl_entry(&reader_did, "reader", &["trust-registry"]),
            acl_entry(&revoked_did, "admin", &["trust-registry"]),
        ];
        let admins = context_admin_dids(&acl, "trust-registry");
        assert_eq!(admins.len(), 1);
        assert!(admin_credential_candidates(&keys, &admins).is_empty());
    }

    /// `--admin-key` naming a DID's key is refused, and the refusal names the
    /// command to run instead (omit the flag).
    #[test]
    fn vti_key_021_admin_key_naming_a_dids_key_is_refused_with_the_fix() {
        let err = refuse_foreign_did_admin_key(
            "pnm",
            "trust-registry",
            "did:webvh:QmScid:example.com:reg#key-0",
        )
        .unwrap_err();
        assert!(err.contains("verification method of did:webvh:QmScid:example.com:reg"));
        assert!(err.contains("VTI-KEY-021"));
        assert!(err.contains("pnm contexts reprovision --id trust-registry"));
        assert!(refuse_foreign_did_admin_key("pnm", "c", "admin-1").is_ok());
        assert!(refuse_foreign_did_admin_key("pnm", "c", "did:key:z6MkA#z6MkA").is_ok());
    }

    /// VTI-CLT-001/002: a new admin key is minted here and the VTA is told
    /// only its public `did:key`, as an admin acting in this context alone.
    #[test]
    fn vti_clt_002_a_new_admin_key_is_registered_by_its_did_key_alone() {
        let (credential, did) =
            crate::local_keygen::generate_admin_did_key("did:key:z6MkVTA", None);
        let req = new_admin_acl_request(&did, "app", None);
        assert_eq!(req.did, did);
        assert!(req.did.starts_with("did:key:z6Mk"));
        assert_eq!(req.role, "admin");
        assert_eq!(
            req.allowed_contexts,
            vec!["app".to_string()],
            "an empty list would make the new key a super-admin"
        );
        assert_eq!(req.label.as_deref(), Some(super::REPROVISION_ADMIN_LABEL));
        assert!(req.expires_at.is_none() && req.capabilities.is_empty());

        // Nothing secret is in what is sent.
        let sent = format!(
            "{} {} {:?} {:?}",
            req.did, req.role, req.label, req.allowed_contexts
        );
        assert!(!sent.contains(&credential.private_key_multibase));

        // `--admin-label` adds to the reprovision label, never replaces it,
        // so a later reprovision still finds the entry.
        let named = new_admin_acl_request(&did, "app", Some("ops"));
        assert_eq!(named.label.as_deref(), Some("admin-reprovision: ops"));
    }

    /// VTI-CLT-014: the recipient's own key is enrolled in exactly this
    /// context as a bootstrap entry: a claim deadline, and no expiry, so the
    /// key it is rotated onto stands.
    #[test]
    fn vti_clt_014_the_recipient_key_entry_is_a_bootstrap_entry() {
        let req = recipient_admin_acl_request("did:key:z6MkR", "app", None, 1_000);
        assert_eq!(req.role, "admin");
        assert_eq!(req.allowed_contexts, vec!["app".to_string()]);
        assert_eq!(req.claim_by, Some(1_000));
        assert_eq!(req.expires_at, None);
        assert_eq!(req.label.as_deref(), Some(REPROVISION_ADMIN_LABEL));
    }

    #[test]
    fn reprovision_label_always_keeps_the_marker() {
        assert_eq!(reprovision_label(None), "admin-reprovision");
        assert_eq!(reprovision_label(Some("  ")), "admin-reprovision");
        assert_eq!(
            reprovision_label(Some("admin-reprovision")),
            "admin-reprovision"
        );
        assert_eq!(reprovision_label(Some("bob")), "admin-reprovision: bob");
    }

    /// Only an admin acting in exactly this context, labelled by a
    /// reprovision, is an earlier reprovision's entry: never a wider admin
    /// (an empty context list is everywhere for an admin), another context's,
    /// a non-admin, or an unrelated label.
    #[test]
    fn previous_reprovision_entries_are_admins_of_this_context_only() {
        use vta_sdk::acl::ActScope;
        let here = ActScope::Contexts(vec!["app".into()]);
        let l = Some("admin-reprovision");
        assert!(is_reprovision_admin(true, &here, l, "app"));
        assert!(is_reprovision_admin(
            true,
            &here,
            Some("admin-reprovision: bob"),
            "app"
        ));
        assert!(!is_reprovision_admin(false, &here, l, "app"));
        assert!(!is_reprovision_admin(true, &ActScope::All, l, "app"));
        assert!(!is_reprovision_admin(
            true,
            &ActScope::Contexts(vec!["app".into(), "other".into()]),
            l,
            "app"
        ));
        assert!(!is_reprovision_admin(true, &here, l, "other"));
        assert!(!is_reprovision_admin(
            true,
            &here,
            Some("admin-reprovisioned"),
            "app"
        ));
        assert!(!is_reprovision_admin(true, &here, Some("ops"), "app"));
        assert!(!is_reprovision_admin(true, &here, None, "app"));
    }

    /// Revoking is irreversible: with no terminal and no flag the earlier
    /// entries are kept; a terminal is asked; a flag decides.
    #[test]
    fn previous_entries_are_kept_without_a_terminal_or_a_flag() {
        assert_eq!(
            PreviousAdmins::AskOrKeep.decide(false),
            PreviousDecision::Keep
        );
        assert_eq!(
            PreviousAdmins::AskOrKeep.decide(true),
            PreviousDecision::Ask
        );
        assert_eq!(
            PreviousAdmins::Revoke.decide(false),
            PreviousDecision::Revoke
        );
        assert_eq!(PreviousAdmins::Keep.decide(true), PreviousDecision::Keep);
    }

    #[test]
    fn reprovision_flags_default_to_auto() {
        let f = |grant, key: Option<&str>, mint, exp: Option<&str>, rev, keep| {
            ReprovisionOptions::from_flags(grant, key.map(String::from), mint, None, exp, rev, keep)
        };
        let o = f(false, None, false, None, false, false).unwrap();
        assert_eq!(o.admin, ReprovisionAdmin::Auto);
        assert_eq!(o.previous, PreviousAdmins::AskOrKeep);
        let o = f(true, None, false, Some("1h"), false, false).unwrap();
        assert_eq!(o.admin, ReprovisionAdmin::RecipientKey);
        assert!(o.admin_expires_at.is_some());
        let o = f(false, Some(""), false, None, true, false).unwrap();
        assert_eq!(o.admin, ReprovisionAdmin::ExistingKey(None));
        assert_eq!(o.previous, PreviousAdmins::Revoke);
        let o = f(false, Some("k1"), false, None, false, true).unwrap();
        assert_eq!(o.admin, ReprovisionAdmin::ExistingKey(Some("k1".into())));
        let o = f(false, None, true, None, false, false).unwrap();
        assert_eq!(o.admin, ReprovisionAdmin::MintLocally);
        assert!(f(false, None, true, Some("1h"), false, false).is_err());
        assert!(f(true, None, true, None, false, false).is_err());
        assert!(f(true, Some("k"), false, None, false, false).is_err());
        assert!(f(false, None, false, None, true, true).is_err());
    }

    /// The grant goes only to a request that declared it can take one up; the
    /// rest get a minted key, and `--grant` refuses them.
    #[test]
    fn auto_sends_the_grant_only_to_a_declared_request() {
        let r = |a: ReprovisionAdmin, d| a.resolve_for(d, "pnm");
        assert_eq!(
            r(ReprovisionAdmin::Auto, true).unwrap(),
            ReprovisionAdmin::RecipientKey
        );
        assert_eq!(
            r(ReprovisionAdmin::Auto, false).unwrap(),
            ReprovisionAdmin::MintLocally
        );
        assert_eq!(
            r(ReprovisionAdmin::RecipientKey, true).unwrap(),
            ReprovisionAdmin::RecipientKey
        );
        assert!(r(ReprovisionAdmin::RecipientKey, false).is_err());
        assert_eq!(
            r(ReprovisionAdmin::MintLocally, true).unwrap(),
            ReprovisionAdmin::MintLocally
        );
    }

    /// The credential handed to the recipient signs as the `did:key` the ACL
    /// entry names, so the minted key is the one that was registered.
    #[test]
    fn vti_clt_001_the_minted_credential_is_the_registered_did() {
        let (credential, did) = crate::local_keygen::generate_admin_did_key(
            "did:key:z6MkVTA",
            Some("https://vta.example.com".into()),
        );
        let (rederived, rederived_did) =
            vta_sdk::credentials::CredentialBundle::from_ed25519_seed_multibase(
                &credential.private_key_multibase,
                "did:key:z6MkVTA",
                Some("https://vta.example.com"),
            )
            .unwrap();
        assert_eq!(rederived_did, did);
        assert_eq!(credential.did, did);
        assert_eq!(rederived.vta_url, credential.vta_url);

        // Two mints never share a key.
        let (_, other) = crate::local_keygen::generate_admin_did_key("did:key:z6MkVTA", None);
        assert_ne!(other, did);
    }

    fn response(
        deleted: bool,
        orphans: &[&str],
    ) -> vta_sdk::specs::vta::contexts::delete::v1_2::Response {
        serde_json::from_value(serde_json::json!({
            "id": "ctx",
            "deleted": deleted,
            "daemonCleanupErrors": orphans,
        }))
        .unwrap()
    }

    /// A success carrying `deleted: false` is never reported as a deletion.
    #[test]
    fn a_declined_deletion_is_not_reported_as_done() {
        let err = deletion_outcome("ctx", response(false, &[])).unwrap_err();
        assert!(err.to_string().contains("deleted: false"), "{err}");
    }

    #[test]
    fn a_deletion_reports_what_it_left_published() {
        assert_eq!(
            deletion_outcome("ctx", response(true, &["did:webvh:a: unreachable"])).unwrap(),
            vec!["did:webvh:a: unreachable".to_string()]
        );
        assert!(
            deletion_outcome("ctx", response(true, &[]))
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn a_path_splits_into_parent_and_leaf() {
        let r = create_request_for_path("vtc/trust-registry", "n", None).unwrap();
        assert_eq!(
            (r.id.as_str(), r.parent.as_deref()),
            ("trust-registry", Some("vtc"))
        );
        let r = create_request_for_path("a/b/c", "n", None).unwrap();
        assert_eq!((r.id.as_str(), r.parent.as_deref()), ("c", Some("a/b")));
    }

    #[test]
    fn a_bare_slug_is_top_level() {
        let r = create_request_for_path("acme", "n", None).unwrap();
        assert_eq!((r.id.as_str(), r.parent), ("acme", None));
    }

    #[test]
    fn a_malformed_path_is_refused() {
        for bad in ["", "/a", "a/", "a//b"] {
            assert!(create_request_for_path(bad, "n", None).is_err(), "{bad:?}");
        }
    }
}

#[cfg(test)]
mod decision_tests {
    use super::*;
    use crate::test_support::stays_in_its_place;

    #[test]
    fn a_deletion_preview_is_shown_as_nothing_but_text() {
        let preview = serde_json::json!({
            "id": "c", "subContexts": ["c/s"], "keys": ["k"], "dids": ["did:web:a.example"],
            "aclEntriesRemoved": ["did:web:b.example"], "aclEntriesUpdated": ["did:web:c.example"],
            "didTemplates": ["t"],
        });
        // The DIDs are shortened, so what follows them is not shown; the rest is.
        stays_in_its_place(&preview, |p| {
            let p = serde_json::from_value(p.clone()).unwrap();
            render_delete_context_preview("c", &p, &NameBook::new());
        });
    }

    #[test]
    fn earlier_entries_and_choices_are_shown_as_nothing_but_text() {
        let entry = serde_json::json!({ "did": "did:web:a.example", "label": "L" });
        let text = |v: &serde_json::Value| v.as_str().unwrap_or_default().to_string();
        stays_in_its_place(&entry, |e| {
            list_previous("c", &[(text(&e["did"]), Some(text(&e["label"])))]);
            tell_choice(1, &text(&e["did"]), e["label"].as_str());
        });
    }
}
