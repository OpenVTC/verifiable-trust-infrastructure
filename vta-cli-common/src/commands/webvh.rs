use ratatui::{
    layout::Constraint,
    style::{Color, Modifier, Style},
    widgets::{Block, Cell, Row, Table},
};
use vta_sdk::client::{AddWebvhServerRequest, CreateDidWebvhRequest, UpdateWebvhServerRequest};
use vta_sdk::prelude::*;

use crate::display::{
    NAME_HEADER, NameBook, book_from_webvh_servers, did_cell, full_display_pairs, name_cell,
};

use crate::render::{
    CYAN, DIM, GREEN, RESET, YELLOW, is_full_display, print_full_entry_owned,
    print_full_list_title, print_widget, shown, shown_json, shown_short,
};
use crate::render::{eprint_own, own_text};

pub async fn cmd_webvh_server_add(
    client: &VtaClient,
    id: String,
    did: String,
    label: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let req = AddWebvhServerRequest { id, did, label };
    let record = client.add_webvh_server(req).await?;
    println!("WebVH server added:");
    println!("  ID:  {}", shown(&record.id));
    println!("  DID: {}", shown(&record.did));
    if let Some(label) = &record.label {
        println!("  Label: {label}", label = shown(label));
    }
    Ok(())
}

pub async fn cmd_webvh_server_list(client: &VtaClient) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client.list_webvh_servers().await?;
    // JSON under --json or off a terminal, like every read (#2588).
    if crate::render::is_json_output() {
        crate::render::print_json(&resp)?;
        return Ok(());
    }

    if resp.servers.is_empty() {
        println!("No WebVH servers configured.");
        return Ok(());
    }

    // A hosting server's `label` is its name. Routing it through the book
    // rather than printing it directly means a verified agent name will
    // outrank it once these DIDs publish one.
    let mut book = NameBook::new();
    book_from_webvh_servers(&mut book, &resp.servers);

    if is_full_display() {
        print_full_list_title("WebVH Servers", resp.servers.len());
        for s in &resp.servers {
            let created =
                crate::time_fmt::format_local(s.created_at, crate::time_fmt::Layout::Full);
            let mut fields = vec![("ID", s.id.clone())];
            fields.extend(full_display_pairs(&book, &s.did));
            fields.push(("Created", created));
            print_full_entry_owned(&fields);
        }
        return Ok(());
    }

    let header_style = Style::default()
        .fg(Color::White)
        .add_modifier(Modifier::BOLD);
    let header = Row::new(vec!["ID", NAME_HEADER, "DID", "Created"])
        .style(header_style)
        .bottom_margin(1);

    let rows: Vec<Row> = resp
        .servers
        .iter()
        .map(|s| {
            let created =
                crate::time_fmt::format_local(s.created_at, crate::time_fmt::Layout::Minute);

            Row::new(vec![
                Cell::from(s.id.clone()),
                name_cell(&book, &s.did),
                did_cell(&s.did),
                Cell::from(created).style(Style::default().fg(Color::DarkGray)),
            ])
        })
        .collect();

    let title = format!(" WebVH Servers ({}) ", resp.servers.len());

    // Column order is ID, Name, DID, Created — as the header and the rows
    // above build it. The widths were written against a different order (their
    // own comments still said "DID, Label"), so the name column was handed the
    // DID's flexing `Min(40)` and the DID was squeezed into 16 characters:
    // every row read as a wide name beside an unusable `did:webvh:Qm0M8Cr`.
    let table = Table::new(
        rows,
        [
            Constraint::Length(16), // ID
            Constraint::Min(16),    // Name
            Constraint::Min(46),    // DID
            Constraint::Length(16), // Created
        ],
    )
    .header(header)
    .column_spacing(2)
    .block(
        Block::bordered()
            .title(title)
            .border_style(Style::default().fg(Color::DarkGray)),
    );

    let height = resp.servers.len() as u16 + 4;
    print_widget(table, height);

    Ok(())
}

pub async fn cmd_webvh_server_update(
    client: &VtaClient,
    id: &str,
    label: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let req = UpdateWebvhServerRequest { label };
    let record = client.update_webvh_server(id, req).await?;
    println!("WebVH server updated:");
    println!("  ID:  {}", shown(&record.id));
    println!("  DID: {}", shown(&record.did));
    if let Some(label) = &record.label {
        println!("  Label: {label}", label = shown(label));
    }
    Ok(())
}

/// `did-mgmt servers delete <id>` — delete a server from the VTA's registry.
///
/// A complete delete of the registry row, and only of that: DID records that
/// name the server keep naming it, and nothing hosted on the server is touched.
/// The operation does not refuse in that case (refusing would change what the
/// Trust Task does), so the command looks first and says what is left behind
/// and how to clean it up. The look-up is best-effort — a caller allowed to
/// delete a server but not to list DIDs still gets the delete.
pub async fn cmd_webvh_server_remove(
    client: &VtaClient,
    id: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // Every method's DIDs on the server, not only did:webvh: a did:webs slot
    // on it is left behind just the same.
    let dependents: Option<Vec<String>> = client
        .list_dids_report(&vta_sdk::client::DidListFilter {
            server_id: Some(id.to_string()),
            include_deactivated: true,
            ..Default::default()
        })
        .await
        .ok()
        .map(|r| {
            // One whose level cannot be read is on the server all the same.
            r.dids
                .into_iter()
                .map(|d| d.did.to_string())
                .chain(r.unreadable.into_iter().map(|u| u.did))
                .collect()
        });
    // Captured before the row goes, so the notice can print the exact
    // command that puts it back.
    let server_did = match dependents.as_deref() {
        Some(dids) if !dids.is_empty() => client
            .list_webvh_servers()
            .await
            .ok()
            .and_then(|r| r.servers.into_iter().find(|s| s.id == id))
            .map(|s| s.did),
        _ => None,
    };

    client.remove_webvh_server(id).await?;
    println!(
        "{GREEN}\u{2713}{RESET} WebVH server deleted: {CYAN}{id}{RESET}",
        id = shown(id)
    );

    match dependents.as_deref() {
        Some([]) => {}
        Some(dids) => {
            let server_did = server_did.as_deref().unwrap_or("<server-did>");
            eprintln!(
                "{YELLOW}\u{26a0}{RESET} Only the registry entry was deleted. {} DID(s) are still \
                 registered against server '{id}', and their logs are still hosted on it:",
                dids.len(),
                id = shown(id)
            );
            for did in dids {
                eprintln!("    {did}", did = shown(did));
            }
            eprintln!(
                "  While the id is unregistered, `did-mgmt dids delete` removes only the local \
                 record and leaves the hosted log behind. To delete those DIDs completely, \
                 re-add the server and delete them first:\n    \
                 did-mgmt servers add --id {id} --did {server_did}\n    \
                 did-mgmt dids delete <did>",
                id = shown(id)
            );
        }
        None => eprintln!(
            "{DIM}Could not check for DIDs still registered against '{id}'; \
             `did-mgmt dids list --server {id}` shows any that remain.{RESET}",
            id = shown(id)
        ),
    }
    Ok(())
}

/// `pnm did-mgmt dids register --did <did> --server <id> [--force]` —
/// promote a serverless WebVH DID to a server-managed one.
///
/// Pushes the local `did.jsonl` to the host atomically (single
/// batched write — no resolver gap) and flips the local record's
/// `server_id` so future `pnm services …` mutations auto-publish
/// there. Refused if the DID is already server-managed
/// (re-pointing a hosted DID is out of scope).
///
/// `--force` is honoured only when the VTA's DID authenticates to
/// the host as an admin replacing a slot owned by a different DID.
/// An owner re-registering their own slot is idempotent and always
/// succeeds without `--force`.
pub async fn cmd_webvh_did_register_server(
    client: &VtaClient,
    did: &str,
    server_id: &str,
    force: bool,
    domain: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let result = client
        .register_did_with_server(did, server_id, force, domain.as_deref())
        .await?;
    println!("DID registered with WebVH server.");
    println!("  DID:        {}", shown(&result.did));
    println!("  Server:     {}", shown(&result.server_id));
    println!("  Log entries: {}", result.log_entry_count);
    for warning in result.warnings() {
        println!(
            "  Warning: {warning}",
            warning = crate::render::shown(&warning)
        );
    }
    println!();
    println!(
        "Future `pnm services …` mutations will auto-publish to `{}`.",
        shown(&result.server_id)
    );
    Ok(())
}

/// `pnm did-mgmt dids edit --did <did>` — interactive or
/// non-interactive update of an existing WebVH DID document.
///
/// **Interactive (no flags):** fetches the latest published DID
/// document, opens it in `$EDITOR`, asks whether to change any of
/// the webvh parameters (pre-rotation, watchers, TTL, label),
/// confirms, then publishes a new LogEntry.
///
/// **Non-interactive:** supply `--document <file>` (and optionally
/// the per-field flags) or `--options-file <file>` to skip prompts
/// entirely. Useful for scripted flows.
///
/// Refuses to publish if the operator changed the DID's top-level
/// `id` field — the WebVH method treats the DID id as a permanent
/// commitment from the first LogEntry.
///
/// A DID with key roles (level 2) is changed through `vta/dids/update`: a
/// preview, then a step-up that `approve` answers without asking.
pub async fn cmd_webvh_did_edit(
    client: &VtaClient,
    did: &str,
    flags: super::webvh_edit::EditFlags,
    no_confirm: bool,
    approve: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use super::webvh_edit::{
        build_options_from_flags, confirm_publish, diff_summary, document_id,
        extract_current_document, extract_latest_version_id, extract_pre_rotation_status,
        launch_editor, prompt_webvh_params,
    };

    // Confirm the DID is registered here before opening an editor on it — a
    // clean 404 now beats a failed publish after the operator has typed a
    // document. The record's `context_id`/`scid` are no longer needed: the
    // canonical update task keys on the DID we already have.
    let _ = client.get_did_webvh(did).await?;
    let log = client.get_did_webvh_log(did).await?.log;
    let current = log.as_deref().map(extract_current_document).transpose()?;
    let has_key_roles = current
        .as_ref()
        .is_some_and(|d| !vta_key_roles::is_single_key_identity(d));
    let current_version = log
        .as_deref()
        .filter(|_| has_key_roles)
        .map(extract_latest_version_id)
        .transpose()?;

    // Decide between interactive and non-interactive paths. The
    // non-interactive heuristic: any flag set → skip the editor
    // and prompt chain. Interactive mode (no flags) opens $EDITOR
    // and asks the parameter questions.
    let any_flag_set = flags.document_file.is_some()
        || flags.options_file.is_some()
        || flags.pre_rotation.is_some()
        || flags.ttl.is_some()
        || !flags.watchers.is_empty()
        || flags.no_watchers
        || flags.label.is_some();

    let mut body = if any_flag_set {
        let body = build_options_from_flags(&flags)?;
        // Validate the supplied document doesn't change the DID id.
        if let Some(edited) = &body.document {
            let prior = current
                .as_ref()
                .ok_or_else(|| -> Box<dyn std::error::Error> {
                    "DID has no published log on the VTA — nothing to edit".into()
                })?;
            super::webvh_edit::assert_did_id_unchanged(prior, edited)?;
        }
        body
    } else {
        // Interactive path: fetch the log, extract the latest doc,
        // open in $EDITOR, then walk the parameter prompts. Capture
        // the latest versionId so the save call can carry an
        // optimistic-concurrency precondition (lost-update guard).
        let log_str = log.ok_or_else(|| -> Box<dyn std::error::Error> {
            "DID has no published log on the VTA — nothing to edit".into()
        })?;
        let prior = extract_current_document(&log_str)?;
        let prior_id = document_id(&prior)?.to_string();
        let fetched_version_id = extract_latest_version_id(&log_str).ok();
        let pre_rotation_status = extract_pre_rotation_status(&log_str);
        eprintln!("Editing DID document for {prior_id}.");
        if let Some(ref v) = fetched_version_id {
            eprintln!("  Current versionId: {v}");
        }
        eprintln!("Opening $EDITOR — save and exit to continue, or quit without saving to abort.");

        let edited = match launch_editor(&prior)? {
            Some(doc) => {
                let summary = diff_summary(&prior, &doc);
                eprintln!();
                eprintln!("Document diff:");
                for line in summary.lines() {
                    eprintln!("  {line}");
                }
                eprintln!();
                Some(doc)
            }
            None => {
                eprintln!("Editor cancelled. No changes will be published.");
                return Ok(());
            }
        };

        // A DID with key roles changes none of the parameters asked for here.
        let mut body = if has_key_roles {
            vta_sdk::protocols::did_management::update::UpdateDidWebvhBody {
                document: edited,
                ..Default::default()
            }
        } else {
            prompt_webvh_params(edited, Some(&pre_rotation_status))?
        };
        // Stamp the precondition so the VTA refuses the save if the
        // DID was updated by another operator while we were editing.
        body.expected_version_id = fetched_version_id;
        body
    };
    // Suppress the unused_mut warning when the flag-driven branch
    // doesn't mutate `body` after construction.
    let _ = &mut body;

    if let Some(at) = current.as_ref().zip(current_version)
        && has_key_roles
    {
        return super::did_key_role_edit::edit(client, did, at, body, no_confirm, approve).await;
    }

    confirm_publish(&body, no_confirm)?;

    // Cloned per attempt rather than moved: a consent grant is bound to a
    // digest of the payload, so every retry must send the identical bytes or
    // it raises a second, unanswerable question instead of consuming the
    // approval already in flight.
    let result = match crate::consent::with_consent(|| {
        let body = body.clone();
        async move { client.update_did_webvh_by_did(did, body).await }
    })
    .await?
    {
        Ok(result) => result,
        Err(outcome) => {
            match outcome {
                crate::consent::ConsentOutcome::Resolved => {
                    eprintln!(
                        "Not approved — the request was denied or expired. Nothing was published."
                    );
                }
                crate::consent::ConsentOutcome::TimedOut => {
                    eprintln!(
                        "Gave up waiting. The request is still pending, so approving on your \
                         device and re-running this command will publish it."
                    );
                }
            }
            return Ok(());
        }
    };
    println!("WebVH DID updated.");
    println!("  DID:             {}", shown(&result.did));
    println!("  New version ID:  {}", shown(&result.new_version_id));
    println!("  New SCID:        {}", shown(&result.new_scid));
    println!("  Update keys:     {}", result.update_keys_count);
    println!("  Pre-rotation:    {}", result.pre_rotation_key_count);
    // The VTA serves its own DID's log; any other self-hosted DID it manages —
    // a community's, say — is served somewhere this VTA cannot write to.
    if client.vta_did() == Some(result.did.as_str()) {
        crate::commands::services::print_serverless_hint(result.serverless, &result.did);
    } else {
        crate::commands::services::print_redeploy_hint(result.serverless, &result.did);
    }
    Ok(())
}

/// List (`list == true`) or remove the did:scid alias of an existing did:webvh
/// DID (`vta/webvh/dids/update/1.1`, `scidAlsoKnownAs`; VTI-KEY-164).
///
/// The VTA derives the `did:scid:vh:1:<scid>?src=<source>` DID URL itself, so
/// the operator never writes it. The update is pinned to the version read here
/// (`expectedVersionId`), so a concurrent edit is refused rather than
/// overwritten. Like any document change it publishes an entry and **rotates
/// the DID's update key** — the confirmation says so before anything is sent.
pub async fn cmd_webvh_did_scid_alias(
    client: &VtaClient,
    did: &str,
    list: bool,
    label: Option<String>,
    no_confirm: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let log = client.get_did_webvh_log(did).await?;
    let log_str = log.log.ok_or_else(|| -> Box<dyn std::error::Error> {
        "DID has no published log on the VTA — nothing to update".into()
    })?;
    let expected_version_id = super::webvh_edit::extract_latest_version_id(&log_str).ok();

    let verb = if list { "List" } else { "Remove" };
    eprintln!("{verb} the did:scid alias of {did}.", did = shown(did));
    eprintln!(
        "  This publishes a new log entry and ROTATES the DID's update key: the current \
         update key stops being able to authorize further changes."
    );
    if !list {
        eprintln!(
            "  Without the alias the did:webvh and did:scid forms are no longer one subject \
             (VTI-KEY-164). A DID this VTA presents as its did:scid is refused."
        );
    }
    if !no_confirm {
        let go = dialoguer::Confirm::new()
            .with_prompt("Publish?")
            .default(false)
            .interact()?;
        if !go {
            eprintln!("Cancelled. Nothing was published.");
            return Ok(());
        }
    }

    let body = vta_sdk::protocols::did_management::update::UpdateDidWebvhBody {
        scid_also_known_as: Some(list),
        expected_version_id,
        label: Some(label.unwrap_or_else(|| {
            if list {
                "list the did:scid alias".into()
            } else {
                "remove the did:scid alias".into()
            }
        })),
        ..Default::default()
    };
    // The same payload on every attempt, so a consent grant (bound to its
    // digest) is consumed rather than re-asked.
    let result = match crate::consent::with_consent(|| {
        let body = body.clone();
        async move { client.update_did_webvh_by_did(did, body).await }
    })
    .await?
    {
        Ok(result) => result,
        Err(crate::consent::ConsentOutcome::Resolved) => {
            eprintln!("Not approved — the request was denied or expired. Nothing was published.");
            return Ok(());
        }
        Err(crate::consent::ConsentOutcome::TimedOut) => {
            eprintln!(
                "Gave up waiting. The request is still pending, so approving on your device and \
                 re-running this command will publish it."
            );
            return Ok(());
        }
    };
    println!(
        "did:scid alias {}.",
        match result.scid_also_known_as {
            Some(true) => "listed",
            Some(false) => "removed",
            None => "updated",
        }
    );
    println!("  DID:             {}", shown(&result.did));
    if let Some(url) = &result.scid_did_url {
        println!("  did:scid DID:    {url}", url = shown(url));
    }
    println!("  New version ID:  {}", shown(&result.new_version_id));
    println!(
        "  Update keys:     {} (rotated — the previous update key no longer authorizes changes)",
        result.update_keys_count
    );
    println!("  Pre-rotation:    {}", result.pre_rotation_key_count);
    if client.vta_did() == Some(result.did.as_str()) {
        crate::commands::services::print_serverless_hint(result.serverless, &result.did);
    } else {
        crate::commands::services::print_redeploy_hint(result.serverless, &result.did);
    }
    Ok(())
}

/// Remove every X-Wing key-agreement method of an existing did:webvh DID
/// (`vta/webvh/dids/update/1.4`, `xwingKeyAgreement: false`).
///
/// An X-Wing key that 1.2 or 1.3 derived from the DID's X25519 key-agreement
/// secret protects nothing against a quantum adversary, who recovers that
/// secret from the published X25519 key and the X-Wing one with it; this VTA
/// lists none, and refuses an update whose entry would still carry one
/// (`derivedXWingKey`). Pinned to the version read here (`expectedVersionId`).
/// Like any document change it publishes an entry and **rotates the DID's
/// update key** — the confirmation says so before anything is sent.
pub async fn cmd_webvh_did_xwing_key_remove(
    client: &VtaClient,
    did: &str,
    label: Option<String>,
    no_confirm: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let log = client.get_did_webvh_log(did).await?;
    let log_str = log.log.ok_or_else(|| -> Box<dyn std::error::Error> {
        "DID has no published log on the VTA — nothing to update".into()
    })?;
    let expected_version_id = super::webvh_edit::extract_latest_version_id(&log_str).ok();

    eprintln!(
        "Remove every X-Wing key-agreement key of {did}.",
        did = shown(did)
    );
    eprintln!(
        "  This publishes a new log entry and ROTATES the DID's update key: the current \
         update key stops being able to authorize further changes."
    );
    eprintln!("  Without it, senders seal to the X25519 key alone (sealed transfer version 1).");
    if !no_confirm {
        let go = dialoguer::Confirm::new()
            .with_prompt("Publish?")
            .default(false)
            .interact()?;
        if !go {
            eprintln!("Cancelled. Nothing was published.");
            return Ok(());
        }
    }

    let body = vta_sdk::protocols::did_management::update::UpdateDidWebvhBody {
        xwing_key_agreement: Some(false),
        expected_version_id,
        label: Some(label.unwrap_or_else(|| "remove the X-Wing key-agreement key".into())),
        ..Default::default()
    };
    // The same payload on every attempt, so a consent grant (bound to its
    // digest) is consumed rather than re-asked.
    let result = match crate::consent::with_consent(|| {
        let body = body.clone();
        async move { client.update_did_webvh_by_did(did, body).await }
    })
    .await?
    {
        Ok(result) => result,
        Err(crate::consent::ConsentOutcome::Resolved) => {
            eprintln!("Not approved — the request was denied or expired. Nothing was published.");
            return Ok(());
        }
        Err(crate::consent::ConsentOutcome::TimedOut) => {
            eprintln!(
                "Gave up waiting. The request is still pending, so approving on your device and \
                 re-running this command will publish it."
            );
            return Ok(());
        }
    };
    println!("X-Wing key-agreement keys removed.");
    println!("  DID:             {}", shown(&result.did));
    println!("  New version ID:  {}", shown(&result.new_version_id));
    println!(
        "  Update keys:     {} (rotated — the previous update key no longer authorizes changes)",
        result.update_keys_count
    );
    println!("  Pre-rotation:    {}", result.pre_rotation_key_count);
    if client.vta_did() == Some(result.did.as_str()) {
        crate::commands::services::print_serverless_hint(result.serverless, &result.did);
    } else {
        crate::commands::services::print_redeploy_hint(result.serverless, &result.did);
    }
    Ok(())
}

/// Printed by `ml-kem-key`, which `dids posture` supersedes for a key-role
/// identity: the posture sets the whole suite — keys, `accept` lists and the
/// declaration — in one entry (CONVENTIONS §21).
pub fn print_ml_kem_key_replacement(did: &str) {
    eprintln!(
        "{YELLOW}note:{RESET} for a key-role (level-2) identity, use `pnm did-mgmt dids posture \
         --did {did} hybrid` (or `classical`): it sets the keys, the DIDComm accept lists and \
         the posture in one entry. `ml-kem-key` still works for a single-key identity.",
        did = shown(did)
    );
}

/// The longest `pnm` waits for an apply's approval before it stops asking.
const POSTURE_APPROVAL_WAIT: std::time::Duration = std::time::Duration::from_secs(600);

/// The longest one apply of `dids upgrade` or `dids posture` waits for the
/// VTA's answer. A change to the VTA's own DID moves it to new keys and ends
/// its mediator session; the VTA holds its answer until it has reconnected,
/// which the mediator may hold off for its DID cache's lifetime (five minutes
/// by default), and the SDK waits six minutes for it. Past this — the SDK's
/// wait, its reconnect to collect a stranded reply, and a margin — the
/// command stops rather than hang.
pub(super) const APPLY_ANSWER_WAIT: std::time::Duration = std::time::Duration::from_secs(450);

/// Await `apply` — one submission of a DID change — for at most `wait`.
/// `Ok` with the VTA's answer, or `Err` with what the operator should do when
/// none came: the change may have been published, so they check before
/// running the command again.
pub(super) async fn await_apply<T>(
    did: &str,
    wait: std::time::Duration,
    apply: impl std::future::Future<Output = Result<T, VtaError>>,
) -> Result<Result<T, VtaError>, Box<dyn std::error::Error>> {
    let no_answer = |why: String| -> Box<dyn std::error::Error> {
        format!(
            "{why}. The change may have been published: a change to the VTA's own DID moves it \
             to new keys and reconnects it to its mediator, which can take a few minutes. \
             Check before running the command again:\n  \
             pnm health\n  \
             pnm did-mgmt dids get-log {did}"
        )
        .into()
    };
    match tokio::time::timeout(wait, apply).await {
        Err(_) => Err(no_answer(format!(
            "no answer from the VTA within {} seconds",
            wait.as_secs()
        ))),
        Ok(Err(e)) if e.is_reply_timeout() || matches!(e, VtaError::RepliesNotArriving { .. }) => {
            Err(no_answer(format!("no answer from the VTA ({e})")))
        }
        Ok(answer) => Ok(answer),
    }
}

/// How many times one apply answers a step-up before giving up: one is the
/// norm; more means the VTA keeps asking, and asking the human again and again
/// would not help.
const MAX_INLINE_APPROVALS: u32 = 3;

/// The apply loop's state while the VTA holds a DID change for a step-up
/// (`dids upgrade`, `dids posture`): how long it has waited, what it has
/// already said, and how often it has approved.
/// The `vta/dids/posture/set` versions `VtaClient::set_did_posture` sends:
/// 1.1, or 1.0 to a VTA without it.
const POSTURE_SET: &[&str] = &[
    vta_sdk::trust_tasks::TASK_VTA_DIDS_POSTURE_SET_1_1,
    vta_sdk::trust_tasks::TASK_VTA_DIDS_POSTURE_SET_1_0,
];

/// The `vta/dids/upgrade` versions `VtaClient::upgrade_did` sends: 1.5, or
/// 1.3 to a VTA without it.
const UPGRADE: &[&str] = &[
    vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5,
    vta_sdk::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_3,
];

pub(super) struct ApprovalHold {
    started: std::time::Instant,
    announced: bool,
    passkey_announced: bool,
    approvals: u32,
    /// `--approve`: answer a step-up this client may answer without asking.
    approve: bool,
}

impl ApprovalHold {
    pub(super) fn new(approve: bool) -> Self {
        Self {
            started: std::time::Instant::now(),
            announced: false,
            passkey_announced: false,
            approvals: 0,
            approve,
        }
    }

    /// Act on a step-up hold of the request — sent as one of `request_types`,
    /// the SDK's newest version or, at a VTA without it, the one before — the plan previewed as
    /// `preview_id` (for a task without a preview, its request's digest). When the step-up is this client's own to answer with a
    /// DID-signed approval — its `subject` is this client and it accepts
    /// `didSigned` — and its `boundTo` names the previewed plan, ask the human
    /// (or take `--approve`) and send the approval; otherwise wait. `Ok(true)`:
    /// resubmit the request now or after the wait. `Ok(false)`: the human
    /// declined; stop, nothing published.
    pub(super) async fn on_hold(
        &mut self,
        client: &VtaClient,
        step: &vta_sdk::next_step::NextStep,
        request_types: &[&str],
        preview_id: Option<&str>,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        let me = client.signer_did();
        if let Some(ask) = &step.approve_request {
            let subject = ask["subject"].as_str().unwrap_or_default();
            let did_signed = ask["accepts"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v == "didSigned"));
            if me == Some(subject) && did_signed {
                return self
                    .approve(client, ask, subject, request_types, preview_id)
                    .await;
            }
            if me == Some(subject) && !self.passkey_announced {
                crate::tell_err!(
                    "{YELLOW}{} has a passkey{RESET}: this change must be approved with \
                     it, not from pnm. Approve it with the passkey; pnm resubmits once it is \
                     approved.",
                    shown(subject)
                );
                self.passkey_announced = true;
            } else if me != Some(subject) && !self.passkey_announced {
                crate::tell_err!(
                    "The approval is {}'s to give, not this client's.",
                    shown(subject)
                );
                self.passkey_announced = true;
            }
        }
        if !self.announced {
            crate::tell_err!(
                "Held for approval{}. Approve it (step-up) and pnm resubmits; Ctrl-C to stop — \
                 nothing is published until it is approved.",
                step.message
                    .as_deref()
                    .map(|m| format!(": {}", shown(m)))
                    .unwrap_or_default()
            );
            self.announced = true;
        }
        if self.started.elapsed() > POSTURE_APPROVAL_WAIT {
            return Err(
                "not approved within ten minutes; nothing was published. Run the \
                        command again to preview afresh"
                    .into(),
            );
        }
        let wait = step
            .retry_after
            .unwrap_or(std::time::Duration::from_secs(5))
            .min(std::time::Duration::from_secs(30));
        tokio::time::sleep(wait).await;
        Ok(true)
    }

    /// Show the step-up, ask, and answer it as `subject` (this client).
    async fn approve(
        &mut self,
        client: &VtaClient,
        ask: &serde_json::Value,
        subject: &str,
        request_types: &[&str],
        preview_id: Option<&str>,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        if self.approvals >= MAX_INLINE_APPROVALS {
            return Err(format!(
                "the VTA asked for a step-up {} times; nothing more is approved from here. \
                 Run the command again to preview afresh",
                self.approvals + 1
            )
            .into());
        }
        // Approve only the plan that was shown: the step-up's `boundTo` is
        // the VTA's digest of the request type, the previewed plan and the
        // challenge (`vta_key_roles::plan::step_up_binding`) — of whichever
        // of `request_types` the SDK sent.
        let challenge = ask["challenge"].as_str().unwrap_or_default();
        let bound_to = ask["boundTo"].as_str();
        let bound = preview_id.is_some_and(|p| {
            request_types.iter().any(|t| {
                vta_key_roles::plan::step_up_binding(t, p, challenge)
                    .ok()
                    .is_some_and(|b| Some(b.as_str()) == bound_to)
            })
        });
        if !bound {
            return Err(
                "the step-up is not bound to the plan shown above; not approving it. \
                        Nothing was published"
                    .into(),
            );
        }
        crate::tell!("Step-up approval requested of {}:", shown(subject));
        if let Some(reason) = ask["reason"].as_str() {
            crate::tell!("  {}", shown(reason));
        }
        if !self.approve {
            let go = dialoguer::Confirm::new()
                .with_prompt(format!("Approve this change as {}?", shown_short(subject)))
                .default(false)
                .interact()?;
            if !go {
                eprintln!(
                    "Not approved. Nothing was published; the held change lapses on its own."
                );
                return Ok(false);
            }
        }
        client.approve_step_up(ask).await?;
        self.approvals += 1;
        println!(
            "{GREEN}Approved{RESET} as {subject} (DID-signed). Applying…",
            subject = shown(subject)
        );
        Ok(true)
    }
}

/// `pnm did-mgmt dids posture`: preview a posture change
/// (`vta/dids/posture/set/1.0`, `dryRun`), show it, then apply the plan the
/// apply's own preview holds, resubmitting the same request while the VTA
/// holds it for its approval and the caller's step-up.
#[allow(clippy::too_many_arguments)]
pub async fn cmd_did_posture(
    client: &VtaClient,
    did: &str,
    posture: &str,
    attestation_key_type: Option<String>,
    reason: Option<String>,
    acknowledge_holder_break: bool,
    no_confirm: bool,
    approve: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let bin = crate::render::bin_name();
    let argv: Vec<String> = std::env::args().collect();
    let fix = super::did_raise::rerun_acknowledged(&argv, bin, &["posture", "posture-did"])
        .unwrap_or_else(|| {
            super::did_raise::PostureArgs {
                did,
                posture,
                attestation_key_type: attestation_key_type.as_deref(),
                reason: reason.as_deref(),
            }
            .acknowledged(bin)
        });
    let mut request = vta_sdk::client::PostureRequest::new(did, posture);
    request.attestation_key_type = attestation_key_type;
    request.reason = reason;
    request.acknowledge_holder_break = acknowledge_holder_break;
    request.dry_run = true;
    let answer = client
        .set_did_posture(&request)
        .await
        .map_err(|e| suggest_holder_break(e, acknowledge_holder_break, &fix))?;
    let preview = serde_json::to_value(&answer.preview)?;
    let changes = shown_json(&preview["changes"])
        .as_array()
        .cloned()
        .unwrap_or_default();
    if changes.is_empty() {
        println!(
            "{did} is already {posture}: nothing to change, nothing published.",
            did = shown(did)
        );
        return Ok(());
    }
    // `posture` in a preview is the posture the identity would declare once
    // the plan applies (`vta/dids/posture/set` Response), never the one it
    // declares now: show it as the destination.
    println!(
        "Moving {did} to posture {}:",
        answer.posture,
        did = shown(did)
    );
    for c in &changes {
        let op = c["op"].as_str().unwrap_or("?");
        let role = c["role"].as_str().unwrap_or("");
        let detail = c["keyType"]
            .as_str()
            .map(str::to_string)
            .or_else(|| c["accept"].as_array().map(|a| format!("{a:?}")))
            .or_else(|| c["cryptoPosture"].as_str().map(str::to_string))
            .unwrap_or_default();
        println!(
            "  {CYAN}{op:<22}{RESET} {role:<12} {detail}",
            role = shown(role)
        );
    }
    if let Some(warnings) = preview["warnings"].as_array().filter(|w| !w.is_empty()) {
        for w in warnings {
            println!(
                "  {YELLOW}warning:{RESET} {}",
                shown(w.as_str().unwrap_or_default())
            );
        }
    }
    println!("  {DIM}This publishes one log entry and ROTATES the DID's update key.{RESET}");
    if !no_confirm {
        let go = dialoguer::Confirm::new()
            .with_prompt("Publish?")
            .default(false)
            .interact()?;
        if !go {
            eprintln!("Cancelled. Nothing was published.");
            return Ok(());
        }
    }
    // The plan the preview holds, spent once by this same request (its digest
    // leaves out `dryRun` and `previewId`, CONVENTIONS §6.1); a change at the
    // DID since is `previewStale`.
    request.dry_run = false;
    request.preview_id = preview["previewId"].as_str().map(str::to_string);
    let mut hold = ApprovalHold::new(approve);
    loop {
        match await_apply(did, APPLY_ANSWER_WAIT, client.set_did_posture(&request)).await? {
            Ok(applied) => {
                let version = applied.new_version_id.as_deref().unwrap_or("(unchanged)");
                let now = applied.posture.to_string();
                if now == posture {
                    println!(
                        "{GREEN}{did} is {now}{RESET} at {version}: the document declares it.",
                        did = shown(did),
                        version = shown(version)
                    );
                } else {
                    // Published, but the suite is not whole (nothing declared,
                    // so readers take what the document publishes,
                    // CONVENTIONS §21.1).
                    println!(
                        "{GREEN}Published{RESET} at {version}. {did} reads as {now}: the \
                         {posture} suite is not complete on this VTA, so the document does not \
                         declare {posture}.",
                        version = shown(version),
                        did = shown(did)
                    );
                }
                return Ok(());
            }
            Err(VtaError::NextStep(step))
                if POSTURE_SET.iter().any(|t| step.holds_for_approval_of(t)) =>
            {
                if !hold
                    .on_hold(client, &step, POSTURE_SET, request.preview_id.as_deref())
                    .await?
                {
                    return Ok(());
                }
            }
            Err(e) => return Err(suggest_holder_break(e, acknowledge_holder_break, &fix).into()),
        }
    }
}

/// `pnm did-mgmt dids upgrade`: preview a raise of an identity's key
/// assurance level (`vta/dids/upgrade/1.3`, `dryRun`), show it, then apply the
/// plan the preview holds, resubmitting the same request while the VTA holds
/// it for its approval and the caller's step-up — as `dids posture` does.
#[allow(clippy::too_many_arguments)]
pub async fn cmd_did_upgrade(
    client: &VtaClient,
    did: &str,
    to_level: u8,
    previous_keys: &str,
    compromised_since: Option<String>,
    layout: Vec<vta_sdk::specs::vta::dids::upgrade::v1_5::RoleLayout>,
    reason: Option<String>,
    acknowledge_holder_break: bool,
    no_confirm: bool,
    approve: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if !layout.is_empty() {
        super::did_raise::check_raise_layout(&layout)?;
    }
    let bin = crate::render::bin_name();
    let argv: Vec<String> = std::env::args().collect();
    let fix = super::did_raise::rerun_acknowledged(&argv, bin, &["upgrade", "upgrade-did"])
        .unwrap_or_else(|| {
            super::did_raise::UpgradeArgs {
                did,
                to_level,
                previous_keys,
                compromised_since: compromised_since.as_deref(),
                layout: Some(&layout),
                reason: reason.as_deref(),
            }
            .acknowledged(bin)
        });
    let mut request = vta_sdk::client::UpgradeRequest::new(did, to_level, previous_keys);
    request.compromised_since = compromised_since;
    request.reason = reason;
    request.layout = (!layout.is_empty()).then_some(layout);
    request.acknowledge_holder_break = acknowledge_holder_break;
    request.dry_run = true;
    let answer = client
        .upgrade_did(&request)
        .await
        .map_err(|e| suggest_holder_break(e, acknowledge_holder_break, &fix))?;
    print_upgrade_preview(did, to_level, previous_keys, &answer);
    if !no_confirm {
        let go = dialoguer::Confirm::new()
            .with_prompt("Publish?")
            .default(false)
            .interact()?;
        if !go {
            eprintln!("Cancelled. Nothing was published.");
            return Ok(());
        }
    }
    // The plan the preview holds, spent once by this same request (its digest
    // leaves out `dryRun` and `previewId`, CONVENTIONS §6.1); a change at the
    // DID since is `previewStale`.
    request.dry_run = false;
    request.preview_id = answer["preview"]["previewId"].as_str().map(str::to_string);
    let mut hold = ApprovalHold::new(approve);
    loop {
        match await_apply(did, APPLY_ANSWER_WAIT, client.upgrade_did(&request)).await? {
            Ok(applied) => {
                let version = applied["newVersionId"].as_str().unwrap_or("(unchanged)");
                let level = applied["assuranceLevel"]
                    .as_u64()
                    .map_or_else(|| to_level.to_string(), |l| l.to_string());
                println!(
                    "{GREEN}{did} is at key assurance level {level}{RESET} at {version}: the \
                     document declares it.",
                    did = shown(did),
                    version = shown(version)
                );
                println!(
                    "  Next, to set its posture: pnm did-mgmt dids posture --did {did} hybrid",
                    did = shown(did)
                );
                return Ok(());
            }
            Err(VtaError::NextStep(step))
                if UPGRADE.iter().any(|t| step.holds_for_approval_of(t)) =>
            {
                if !hold
                    .on_hold(client, &step, UPGRADE, request.preview_id.as_deref())
                    .await?
                {
                    return Ok(());
                }
            }
            Err(e) => return Err(suggest_holder_break(e, acknowledge_holder_break, &fix).into()),
        }
    }
}

/// When `e` is the refusal of a held DID, print what to do: the command again
/// with `--acknowledge-holder-break` where that overrides it (VTI-KEY-233),
/// or that nothing does and the safe sequence (VTI-KEY-230, VTI-KEY-231);
/// then hand `e` back for the usual rendering.
fn suggest_holder_break(e: VtaError, acknowledged: bool, command: &str) -> VtaError {
    if let Some(fix) = super::did_raise::holder_break_fix(&e, acknowledged, command) {
        let mut text = own_text!("{YELLOW}");
        text.add(&fix);
        text.add(&own_text!("{RESET}"));
        eprint_own(&text);
    }
    e
}

/// The preview lines of `dids upgrade`, from a `vta/dids/upgrade/1.3` answer:
/// the levels, every change the plan makes (keys minted, kept, retired or
/// revoked, the update authority moved, the level declared) and its warnings.
fn print_upgrade_preview(did: &str, to_level: u8, previous_keys: &str, answer: &serde_json::Value) {
    let preview = &answer["preview"];
    let from = answer["fromLevel"]
        .as_u64()
        .map_or_else(|| "?".to_string(), |l| l.to_string());
    let to = answer["assuranceLevel"]
        .as_u64()
        .map_or_else(|| to_level.to_string(), |l| l.to_string());
    crate::tell!(
        "Key assurance level of {did}: {from} → {to} (previous keys: {previous_keys})",
        did = shown(did)
    );
    for c in shown_json(&preview["changes"])
        .as_array()
        .into_iter()
        .flatten()
    {
        let op = c["op"].as_str().unwrap_or("?");
        let role = c["role"].as_str().unwrap_or("");
        let detail = c["keyType"]
            .as_str()
            .map(str::to_string)
            .or_else(|| c["assuranceLevel"].as_u64().map(|l| format!("level {l}")))
            .unwrap_or_default();
        let vm = c["verificationMethod"].as_str().unwrap_or_default();
        crate::tell!(
            "  {CYAN}{op:<26}{RESET} {role:<12} {detail:<10} {DIM}{vm}{RESET}",
            role = shown(role)
        );
    }
    for w in preview["warnings"].as_array().into_iter().flatten() {
        crate::tell!(
            "  {YELLOW}warning:{RESET} {}",
            shown(w.as_str().unwrap_or_default())
        );
    }
    crate::tell!("  {DIM}This publishes one log entry and ROTATES the DID's update key.{RESET}");
}

/// An `ml-kem-key` refusal with the command that fixes it: the VTA's message
/// names wire members (`mlKem1024KeyAgreement`), not this command's flags.
/// `argv` is the command line it came from, printed again for a DID whose keys
/// a service holds unless it was `acknowledged`.
fn ml_kem_refusal_hint(
    e: vta_sdk::error::VtaError,
    did: &str,
    argv: &[String],
    acknowledged: bool,
) -> Box<dyn std::error::Error> {
    let again = super::did_raise::rerun_acknowledged(
        argv,
        crate::render::bin_name(),
        &["ml-kem-key", "ml-kem-key-did"],
    )
    .unwrap_or_else(|| "the same command with `--acknowledge-holder-break`".into());
    if let Some(fix) = super::did_raise::holder_break_fix(&e, acknowledged, &again) {
        return format!("{e}\n\nFix: {fix}").into();
    }
    let vta_sdk::error::VtaError::Rejected { code, .. } = &e else {
        return e.into();
    };
    let fix = match code.rsplit(':').next() {
        Some("pqHybridKeyUnavailable") => format!(
            "the hybrid profile needs an ML-KEM-1024 key-agreement key this VTA holds, listed \
             on a DIDComm service that accepts didcomm/v2. List the key with it:\n  \
             pnm did-mgmt dids ml-kem-key --did {did} --list --pq-hybrid"
        ),
        Some("mlKemKeyNotHeld") => format!(
            "the document lists an ML-KEM-1024 key-agreement key this VTA did not mint. Remove \
             it, then list one the VTA mints:\n  \
             pnm did-mgmt dids ml-kem-key --did {did} --remove\n  \
             pnm did-mgmt dids ml-kem-key --did {did} --list"
        ),
        _ => return e.into(),
    };
    format!("{e}\n\nFix: {fix}").into()
}

/// List or remove the ML-KEM-1024 key-agreement key of an existing did:webvh
/// DID, and add or remove the hybrid post-quantum DIDComm profile
/// (`vta/webvh/dids/update/1.4`, `mlKem1024KeyAgreement`, `pqHybridDidcomm`).
///
/// The VTA mints the key from its seed under the DID's context and keeps it
/// (keys/_shared/0.4 CONVENTIONS §8): the operator never sends a key. Whoever
/// operates the DID fetches it from the VTA — a mediator whose DID the VTA
/// manages picks it up at its next secrets refresh (at most an hour) or
/// restart. Pinned to the version read here (`expectedVersionId`). Like any
/// document change it publishes an entry and **rotates the DID's update key**;
/// the confirmation says so before anything is sent.
///
/// A service that holds the DID's keys does not have the new one, or loses one
/// it uses, so the VTA refuses such a DID unless `acknowledge_holder_break`.
pub async fn cmd_webvh_did_ml_kem_key(
    client: &VtaClient,
    did: &str,
    key: Option<bool>,
    pq_hybrid: Option<bool>,
    label: Option<String>,
    acknowledge_holder_break: bool,
    no_confirm: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    if key.is_none() && pq_hybrid.is_none() {
        return Err(
            "nothing to change: pass --list, --remove, --pq-hybrid or --no-pq-hybrid".into(),
        );
    }
    // The profile needs a listed key the VTA holds, so advertising it lists one
    // too. Asking for the key when a held one is already listed changes
    // nothing, so this can never mint a second key.
    let key = match (key, pq_hybrid) {
        (None, Some(true)) => Some(true),
        (key, _) => key,
    };
    let log = client.get_did_webvh_log(did).await?;
    let log_str = log.log.ok_or_else(|| -> Box<dyn std::error::Error> {
        "DID has no published log on the VTA — nothing to update".into()
    })?;
    let expected_version_id = super::webvh_edit::extract_latest_version_id(&log_str).ok();

    match key {
        Some(true) => eprintln!(
            "List an ML-KEM-1024 key-agreement key on {did} (the VTA mints and keeps it, unless \
             the document already lists one it holds).",
            did = shown(did)
        ),
        Some(false) => eprintln!(
            "Remove every ML-KEM-1024 key-agreement key of {did}, and with the last one the \
             hybrid post-quantum DIDComm profile.",
            did = shown(did)
        ),
        None => {}
    }
    match pq_hybrid {
        Some(true) => {
            eprintln!(
                "Advertise the hybrid post-quantum DIDComm profile (didcomm/v2;env=pq-hybrid) on \
                 {did}'s DIDComm services.",
                did = shown(did)
            );
            eprintln!(
                "  Senders then pack the hybrid envelope for it. Whoever receives its DIDComm \
                 must hold the ML-KEM-1024 key and accept the envelope — for a mediator, 0.64 or \
                 later; earlier mediators refuse to forward it. For a DID that is not this VTA's \
                 own, you vouch for that, and the VTA records it in its audit trail."
            );
        }
        Some(false) => eprintln!(
            "Withdraw the hybrid post-quantum DIDComm profile from {did}; senders fall back to \
             classical DIDComm.",
            did = shown(did)
        ),
        None => {}
    }
    eprintln!(
        "  This publishes a new log entry and ROTATES the DID's update key: the current \
         update key stops being able to authorize further changes."
    );
    if !no_confirm {
        let go = dialoguer::Confirm::new()
            .with_prompt("Publish?")
            .default(false)
            .interact()?;
        if !go {
            eprintln!("Cancelled. Nothing was published.");
            return Ok(());
        }
    }

    let default_label = match (key, pq_hybrid) {
        (Some(true), _) => "list an ML-KEM-1024 key-agreement key",
        (Some(false), _) => "remove the ML-KEM-1024 key-agreement key",
        (None, Some(true)) => "advertise the hybrid post-quantum DIDComm profile",
        (None, _) => "withdraw the hybrid post-quantum DIDComm profile",
    };
    let body = vta_sdk::protocols::did_management::update::UpdateDidWebvhBody {
        ml_kem_1024_key_agreement: key,
        pq_hybrid_didcomm: pq_hybrid,
        expected_version_id,
        label: Some(label.unwrap_or_else(|| default_label.into())),
        acknowledge_holder_break: acknowledge_holder_break.then_some(true),
        ..Default::default()
    };
    let argv: Vec<String> = std::env::args().collect();
    // The same payload on every attempt, so a consent grant (bound to its
    // digest) is consumed rather than re-asked.
    let result = match crate::consent::with_consent(|| {
        let body = body.clone();
        async move { client.update_did_webvh_by_did(did, body).await }
    })
    .await
    .map_err(|e| ml_kem_refusal_hint(e, did, &argv, acknowledge_holder_break))?
    {
        Ok(result) => result,
        Err(crate::consent::ConsentOutcome::Resolved) => {
            eprintln!("Not approved — the request was denied or expired. Nothing was published.");
            return Ok(());
        }
        Err(crate::consent::ConsentOutcome::TimedOut) => {
            eprintln!(
                "Gave up waiting. The request is still pending, so approving on your device and \
                 re-running this command will publish it."
            );
            return Ok(());
        }
    };
    match (
        result.ml_kem_1024_key_agreement,
        &result.ml_kem_1024_verification_method,
    ) {
        (Some(true), Some(vm)) => println!("ML-KEM-1024 key-agreement key listed: {vm}"),
        (Some(true), None) => println!("ML-KEM-1024 key-agreement key listed."),
        (Some(false), _) => println!("No ML-KEM-1024 key-agreement key is listed."),
        (None, _) => println!("Updated."),
    }
    if let Some(pq) = result.pq_hybrid_didcomm {
        println!(
            "  Hybrid PQ DIDComm: {}",
            if pq { "advertised" } else { "not advertised" }
        );
    }
    println!("  DID:             {}", shown(&result.did));
    println!("  New version ID:  {}", shown(&result.new_version_id));
    println!(
        "  Update keys:     {} (rotated — the previous update key no longer authorizes changes)",
        result.update_keys_count
    );
    println!("  Pre-rotation:    {}", result.pre_rotation_key_count);
    if client.vta_did() == Some(result.did.as_str()) {
        crate::commands::services::print_serverless_hint(result.serverless, &result.did);
    } else {
        crate::commands::services::print_redeploy_hint(result.serverless, &result.did);
        if result.ml_kem_1024_key_agreement == Some(true) {
            eprintln!(
                "  A mediator operating this DID loads the key from the VTA at its next secrets \
                 refresh (at most an hour) or restart; resolver caches may serve the previous \
                 document for a while."
            );
        }
    }
    Ok(())
}

// ── DID commands ────────────────────────────────────────────────────

pub async fn cmd_webvh_did_create(
    client: &VtaClient,
    req: CreateDidWebvhRequest,
) -> Result<(), Box<dyn std::error::Error>> {
    cmd_webvh_did_create_presented(client, req, Default::default()).await
}

/// [`cmd_webvh_did_create`], choosing how the DID is presented (VTI-VTA-036).
pub async fn cmd_webvh_did_create_presented(
    client: &VtaClient,
    req: CreateDidWebvhRequest,
    presentation: vta_sdk::client::DidPresentation,
) -> Result<(), Box<dyn std::error::Error>> {
    let result = client.create_did_webvh_presented(req, presentation).await?;
    println!("WebVH DID created:");
    println!("  DID:              {}", shown(&result.did));
    if result.log_did() != result.did {
        println!("  Log:              {}", shown(result.log_did()));
    }
    if result.scid_also_known_as == Some(true)
        && let Some(ref url) = result.scid_did_url
    {
        println!("  did:scid:         {url}", url = shown(url));
    }
    println!("  Context:          {}", shown(&result.context_id));
    if let Some(ref server_id) = result.server_id {
        println!("  Server:           {}", shown(server_id));
    }
    // Stated by the VTA from create/1.1 (VTI-20), so the summary says it even
    // when no log entry is printed below.
    if result.is_serverless() {
        println!("  Hosting:          serverless (you must serve did.jsonl)");
    }
    if let Some(ref mnemonic) = result.mnemonic {
        println!("  Mnemonic:         {}", shown(mnemonic));
    }
    println!("  SCID:             {}", shown(&result.scid));
    println!("  Portable:         {}", result.portable);
    println!("  Signing key:      {}", shown(&result.signing_key_id));
    println!("  KA key:           {}", shown(&result.ka_key_id));
    println!("  Pre-rotation keys: {}", result.pre_rotation_key_count);

    if let Some(ref did_document) = result.did_document {
        println!();
        println!("DID Document:");
        crate::render::print_json(did_document)?;
    }
    if let Some(ref log_entry) = result.log_entry {
        println!();
        println!("Log Entry (did.jsonl):");
        crate::render::print_json_text(log_entry);
        println!();
        for line in hosting_guidance(result.is_serverless(), result.server_id.as_deref()) {
            println!("{line}");
        }
    }

    Ok(())
}

/// What an operator must do with the log entry a mint just printed — which
/// depends entirely on whether a hosting server took it.
///
/// Keyring's VTI-20. The log entry comes back for **both** kinds of mint, and
/// the output used to say the same thing for both: "To self-host this DID,
/// place the log entry…". That was wrong in each direction. For a serverless
/// mint it read as an option, when it is the only way the DID will ever
/// resolve — the VTA that minted it does not serve it, so its URL answers 404
/// until someone publishes the file by hand. For a server-managed mint it told
/// the operator to do something the server had already done.
///
/// `serverless` is the VTA's own statement (`create/1.1`), read through
/// `CreateDidWebvhResultBody::is_serverless` so a 1.0-era answer still falls
/// back to an absent `server_id`.
fn hosting_guidance(serverless: bool, server_id: Option<&str>) -> Vec<String> {
    match (serverless, server_id) {
        (true, _) | (false, None) => vec![
            "This DID is serverless: nothing is hosting it, and it will NOT resolve".to_string(),
            "until you publish the log entry above yourself. Save it as `did.jsonl`".to_string(),
            "at the location your DID encodes (the `--did-url` path, or".to_string(),
            "`/.well-known/did.jsonl` for a bare domain). The VTA that minted it does".to_string(),
            "not serve it — its URL answers 404 until you do.".to_string(),
        ],
        (false, Some(server)) => vec![format!(
            "Hosted by server `{server}`, which is already serving this log. \
             No action is needed; the entry is printed for your records."
        )],
    }
}

/// Helper that reads optional file inputs before building a `CreateDidWebvhRequest`./// Helper that reads optional file inputs before building a `CreateDidWebvhRequest`.
#[allow(clippy::too_many_arguments)]
pub async fn cmd_webvh_did_create_with_files(
    client: &VtaClient,
    context_id: String,
    server_id: Option<String>,
    url: Option<String>,
    path: Option<String>,
    domain: Option<String>,
    label: Option<String>,
    portable: bool,
    add_mediator_service: bool,
    services: Option<String>,
    pre_rotation_count: u32,
    did_document_path: Option<String>,
    did_log_path: Option<String>,
    no_primary: bool,
    signing_key_id: Option<String>,
    ka_key_id: Option<String>,
    template: Option<String>,
    template_context: Option<String>,
    template_vars: Vec<(String, String)>,
    presentation: vta_sdk::client::DidPresentation,
) -> Result<(), Box<dyn std::error::Error>> {
    let did_document = match did_document_path {
        Some(p) => {
            let content =
                std::fs::read_to_string(&p).map_err(|e| format!("failed to read {p}: {e}"))?;
            Some(
                serde_json::from_str::<serde_json::Value>(&content)
                    .map_err(|e| format!("invalid JSON in {p}: {e}"))?,
            )
        }
        None => None,
    };
    if template.is_some() && (did_document.is_some() || did_log_path.is_some()) {
        return Err("--template is mutually exclusive with --did-document and --did-log".into());
    }
    let did_log = match did_log_path {
        Some(p) => {
            Some(std::fs::read_to_string(&p).map_err(|e| format!("failed to read {p}: {e}"))?)
        }
        None => None,
    };
    let additional_services = services
        .map(|s| serde_json::from_str::<Vec<serde_json::Value>>(&s))
        .transpose()
        .map_err(|e| format!("invalid --services JSON: {e}"))?;

    let template_vars: std::collections::HashMap<String, serde_json::Value> = template_vars
        .into_iter()
        .map(|(k, v)| (k, serde_json::Value::String(v)))
        .collect();

    let req = CreateDidWebvhRequest {
        context_id,
        server_id,
        url,
        path,
        // The `--path` value travels in the legacy `path` field, which
        // resolves to the right mode server-side (absent → auto-assign,
        // `.well-known` → root, else explicit).
        path_mode: None,
        domain,
        label,
        portable,
        add_mediator_service,
        // No operator flag yet — the first consumer of the field is the SDK
        // (a client minting a DID for a holder that reads TSP frames). Adding
        // one here means another positional on an 18-argument helper plus a
        // clap flag in both CLIs, which belongs in its own change.
        add_tsp_service: false,
        additional_services,
        pre_rotation_count,
        did_document,
        did_log,
        set_primary: !no_primary,
        signing_key_id,
        ka_key_id,
        template,
        template_context,
        template_vars,
    };
    cmd_webvh_did_create_presented(client, req, presentation).await
}

pub async fn cmd_webvh_did_delete(
    client: &VtaClient,
    did: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let outcome = client.delete_did_webvh_with_outcome(did).await?;
    println!("WebVH DID deleted: {did}", did = shown(did));
    // A partial success: the record is gone, but the host did not confirm
    // deleting the published log, so the DID may still resolve. The spec says a
    // consumer MUST surface it.
    if let Some(reason) = &outcome.daemon_cleanup_error {
        eprintln!("warning: {reason}", reason = shown(reason));
    }
    Ok(())
}

/// `pnm did-mgmt dids realign-keys <did> [--dry-run]` — rename this DID's key
/// records onto the verification-method ids its published document carries.
///
/// Prints the plan either way. A realign moves key custody records, so the
/// operator should read `--dry-run` first — and the output names the public key
/// behind every move so they can check it against the document themselves.
pub async fn cmd_webvh_did_realign_keys(
    client: &VtaClient,
    did: &str,
    dry_run: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let result = client.realign_did_webvh_keys(did, dry_run).await?;

    if result.moved.is_empty() {
        println!("Nothing to move — every key record already matches a verification method.");
    } else {
        println!(
            "{} key record(s) {}:",
            result.moved.len(),
            if result.dry_run {
                "would move"
            } else {
                "moved"
            }
        );
        for key in &result.moved {
            println!(
                "  {}\n    → {}\n    key {}",
                shown(&key.from),
                shown(&key.to),
                shown(&key.public_key)
            );
        }
    }
    if !result.already_aligned.is_empty() {
        println!(
            "Already correct: {}",
            shown(&result.already_aligned.join(", "))
        );
    }
    // Said out loud rather than omitted: a method with no record here is not
    // "nothing to do", it is a key this agent does not hold.
    if !result.unmatched.is_empty() {
        println!(
            "No key held for: {} — realign cannot name these.",
            shown(&result.unmatched.join(", "))
        );
    }
    println!(
        "Next rotation allocates from #key-{}",
        result.next_fragment_id
    );
    if result.dry_run {
        println!("\nNothing was written. Re-run without --dry-run to apply.");
    }
    Ok(())
}

/// `pnm did-mgmt dids get-log <did> [--out <path>]` — fetch the raw
/// `did.jsonl` log for a DID the VTA knows.
///
/// Goes through the authenticated, transport-agnostic client method so
/// it works on both REST and DIDComm sessions. (The VTA also mirrors
/// the log unauthenticated at `GET /did/{did}/log` for resolvers, but a
/// DIDComm client has no HTTP base URL to build that request from.)
pub async fn cmd_webvh_did_log(
    client: &VtaClient,
    did: &str,
    out: Option<std::path::PathBuf>,
) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client.get_did_webvh_log(did).await?;
    let log = resp
        .log
        .ok_or_else(|| format!("no did.jsonl log stored for {did}"))?;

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
            // Raw to stdout — pipe to a file, to `curl --data-binary`,
            // or to `.well-known/did.jsonl` directly.
            crate::render::print_data(&log);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// VTI-20: a serverless mint must say the DID will not resolve until the
    /// operator publishes it — not offer self-hosting as one option among
    /// several, which is how the old text read.
    #[test]
    fn a_serverless_mint_says_the_operator_must_host_it() {
        let text = hosting_guidance(true, None).join(" ");
        assert!(text.contains("will NOT resolve"), "{text}");
        assert!(text.contains("404"), "{text}");
        assert!(text.contains("/.well-known/did.jsonl"), "{text}");
    }

    /// And a server-managed mint must not tell the operator to do what the
    /// server already did.
    #[test]
    fn a_server_managed_mint_does_not_ask_the_operator_to_host_it() {
        let text = hosting_guidance(false, Some("prod-host")).join(" ");
        assert!(text.contains("prod-host"), "{text}");
        assert!(text.contains("No action is needed"), "{text}");
        assert!(!text.contains("will NOT resolve"), "{text}");
        assert!(!text.to_lowercase().contains("self-host"), "{text}");
    }

    /// The two `ml-kem-key` refusals name wire members; the CLI turns each into
    /// the command that fixes it, and leaves every other error as it was.
    #[test]
    fn ml_kem_refusals_suggest_the_command() {
        let rejected = |code: &str| vta_sdk::error::VtaError::Rejected {
            code: code.into(),
            message: "send mlKem1024KeyAgreement: true".into(),
            details: None,
        };
        let did = "did:webvh:abc:example.com";
        let text = super::ml_kem_refusal_hint(
            rejected("vta/webvh/dids/update:pqHybridKeyUnavailable"),
            did,
            &[],
            false,
        )
        .to_string();
        assert!(
            text.contains(&format!(
                "pnm did-mgmt dids ml-kem-key --did {did} --list --pq-hybrid"
            )),
            "{text}"
        );
        let text = super::ml_kem_refusal_hint(
            rejected("vta/webvh/dids/update:mlKemKeyNotHeld"),
            did,
            &[],
            false,
        )
        .to_string();
        assert!(
            text.contains("--remove") && text.contains("--list"),
            "{text}"
        );
        let text =
            super::ml_kem_refusal_hint(rejected("vta/webvh/dids/update:noChange"), did, &[], false)
                .to_string();
        assert!(!text.contains("Fix:"), "{text}");
    }

    /// A key listed on a DID a service holds the keys of: the reason, and the command as it
    /// was given with the acknowledgement. The mediator's own refusal offers none.
    #[test]
    fn an_ml_kem_key_for_a_held_did_offers_the_acknowledgement() {
        let argv: Vec<String> = "pnm did-mgmt dids ml-kem-key --did did:webvh:x:h.example --list"
            .split(' ')
            .map(String::from)
            .collect();
        let hint = |body: &str, acknowledged| {
            let e = vta_sdk::error::VtaError::Conflict(body.into());
            super::ml_kem_refusal_hint(e, "did:webvh:x:h.example", &argv, acknowledged).to_string()
        };
        let held = "vta/webvh:heldElsewhere: the update publishes a new ML-KEM-1024 key";
        let text = hint(held, false);
        assert!(text.contains("publishes a new ML-KEM-1024 key"), "{text}");
        let again = "dids ml-kem-key --did did:webvh:x:h.example --list --acknowledge-holder-break";
        assert!(text.contains(again), "{text}");
        assert!(!hint(held, true).contains("Fix:"));
        let mediator = "vta/webvh:wouldStrandTransport: it is the mediator";
        assert!(!hint(mediator, false).contains("--acknowledge-holder-break"));
    }

    /// An apply whose answer never comes — a change to the VTA's own DID
    /// ended its mediator session — stops after the bound with a message
    /// that says the change may have been published and how to check, never
    /// hanging.
    #[tokio::test(start_paused = true)]
    async fn an_apply_with_no_answer_stops_and_says_how_to_check() {
        let did = "did:webvh:QmVta:vta.example";
        let wait = std::time::Duration::from_secs(450);
        let started = tokio::time::Instant::now();
        let err = await_apply(did, wait, std::future::pending::<Result<(), VtaError>>())
            .await
            .expect_err("no answer is an error, not a hang");
        assert!(started.elapsed() >= wait);
        let text = err.to_string();
        assert!(
            text.contains("no answer from the VTA within 450 seconds"),
            "{text}"
        );
        assert!(text.contains("may have been published"), "{text}");
        assert!(text.contains("pnm health"), "{text}");
        assert!(
            text.contains(&format!("pnm did-mgmt dids get-log {did}")),
            "{text}"
        );
    }

    /// A reply timeout from the SDK is told the same way; any other answer,
    /// a refusal included, is the caller's to read.
    #[tokio::test]
    async fn a_reply_timeout_is_told_as_no_answer_and_other_answers_pass_through() {
        let did = "did:webvh:QmVta:vta.example";
        let wait = std::time::Duration::from_secs(5);
        let err = await_apply(did, wait, async {
            Err::<(), _>(VtaError::RepliesNotArriving {
                consecutive_timeouts: 3,
            })
        })
        .await
        .expect_err("a reply timeout is no answer");
        assert!(err.to_string().contains("pnm health"), "{err}");

        let answer = await_apply(did, wait, async { Ok::<_, VtaError>(7) })
            .await
            .expect("an answer");
        assert_eq!(answer.unwrap(), 7);
        let refused = await_apply(did, wait, async {
            Err::<(), _>(VtaError::Rejected {
                code: "vta/dids:previewStale".into(),
                message: "the DID changed since the preview".into(),
                details: None,
            })
        })
        .await
        .expect("a refusal is an answer");
        assert!(refused.is_err());
    }
}

#[cfg(test)]
mod preview_tests {
    #[test]
    fn an_upgrade_preview_is_shown_as_nothing_but_text() {
        let answer = serde_json::json!({
            "fromLevel": 1, "assuranceLevel": 2,
            "preview": {
                "changes": [
                    { "op": "add", "role": "r", "keyType": "k", "verificationMethod": "#v" },
                ],
                "warnings": ["w"],
            },
        });
        crate::test_support::stays_in_its_place(&answer, |a| {
            super::print_upgrade_preview("did:web:a.example", 2, "keep", a);
        });
    }
}
