use crate::render::shown;
use crate::render::{OwnText, eprint_own, own_text, print_own};
use ratatui::{
    layout::Constraint,
    style::{Color, Modifier, Style},
    widgets::{Block, Cell, Row, Table},
};
use vta_sdk::acl::{ActScope, ApproveScope, ContextDirection};
use vta_sdk::client::{ChangeAclRoleRequest, SuspendedAclEntry};
use vta_sdk::prelude::*;
use vta_sdk::untrusted_text::sanitize_display;
use vti_common::acl::{Role, act_scope_for};

use crate::display::{
    NAME_HEADER, NameBook, NameSource, book_from_acl, did_cell, full_display_pairs, name_cell,
    named_did_cell, resolve_agent_names_into,
};
use crate::render::{
    RESET, YELLOW, is_full_display, print_full_entry_owned, print_full_list_title, print_widget,
};

/// Human-readable context list — **role-aware**, because an empty
/// `allowed_contexts` means opposite things depending on the role.
///
/// `AuthClaims::is_super_admin` requires `Role::Admin` *and* an empty list;
/// `has_context_access` otherwise iterates `allowed_contexts`, and an empty
/// list matches nothing. So empty means "every context" for an admin and
/// "no context at all" for every other role.
///
/// Rendering both as `(unrestricted)` misled in both directions on a
/// security-relevant display: a correctly-scoped least-privilege approver
/// looked like a blanket grant, and an operator auditing for over-broad
/// access saw `(unrestricted)` on rows that were in fact inert.
pub fn format_contexts(role: &str, contexts: &[String]) -> String {
    // The wire form carries the role as a string, so parse it back before
    // decoding. An unrecognised role falls to the most restrictive reading:
    // a display must never invent authority it cannot confirm.
    //
    // `format_role` already renders an unrestricted admin as "super admin", so
    // the two columns read together without repeating the term.
    let role = Role::parse(role).unwrap_or(Role::Monitor);
    act_scope_for(&role, contexts).to_string()
}

/// What this entry may do, for display. **Always rendered, including when the
/// stored list is empty** — an omitted line is indistinguishable from a tool
/// that does not show capabilities at all, and reads as "not a field" rather
/// than "not granted".
///
/// That distinction is the whole value of the line. `persona-holder` is
/// additive: no role derives it, so it is held only where an operator granted
/// it by name, and its absence is a fact about the entry rather than a gap in
/// the output. An operator checking whether an install has it got silence, and
/// silence answers a different question than the one they asked.
///
/// The names are echoed as stored, not decoded into `Capability` and
/// re-rendered. That type is `#[non_exhaustive]` precisely so a consumer
/// meeting a capability it has never heard of must decide what to do with it —
/// and for a *display* the only safe decision is to show it. Decoding first
/// would drop an unrecognised grant from the very output somebody is reading to
/// find out whether a grant is there.
pub fn format_capabilities(role: &str, held: &[String]) -> String {
    if held.is_empty() {
        format!("(none granted by name — everything `{role}` allows)")
    } else {
        held.join(", ")
    }
}

pub fn format_role(role: &str, contexts: &[String]) -> String {
    if role == "admin" && contexts.is_empty() {
        "super admin".to_string()
    } else {
        role.to_string()
    }
}

/// Human-readable approve-authority — what this entry may *confer* via an
/// approval (task-consent delegation / step-up ratification) while acting
/// nowhere. `None` when it confers nothing, so callers omit the line entirely.
pub fn format_approve_scope(approve_all: bool, approve_contexts: &[String]) -> Option<String> {
    if approve_all {
        Some("all contexts".to_string())
    } else if !approve_contexts.is_empty() {
        Some(format!("contexts [{}]", approve_contexts.join(", ")))
    } else {
        None
    }
}

/// Human-readable signing-key filter (#818). `None` (no filter) omits the
/// line entirely; the empty filter is the state that must never be
/// misrendered — "no keys" and "no filter" are opposite grants, so the empty
/// set is spelled out rather than shown as a blank list.
pub fn format_allowed_keys(allowed_keys: Option<&[String]>) -> Option<String> {
    match allowed_keys {
        None => None,
        Some([]) => Some("(none — may invoke the signing oracle on no keys)".to_string()),
        Some(keys) => Some(format!("keys [{}]", keys.join(", "))),
    }
}

/// Resolve the two mutually-exclusive allowed-keys flags into the wire value.
///
/// `None` means "leave unchanged"; `Some(None)` clears the filter
/// (`--allowed-keys-unrestricted`); `Some(Some(keys))` replaces it. Clearing
/// needs its own flag for the same reason `--approve-none` does: an empty
/// `--allowed-keys` cannot mean both "no keys at all" and "no filter".
pub fn allowed_keys_from_flags(
    allowed_keys: Option<Vec<String>>,
    allowed_keys_unrestricted: bool,
) -> Option<Option<Vec<String>>> {
    if allowed_keys_unrestricted {
        Some(None)
    } else {
        allowed_keys.map(Some)
    }
}

/// What a granter must be shown before granting `service-owner`, or a
/// release capability beside it (VTI-CTX-045 item 3): the grant reaches every
/// context beneath the service root, those created later included, and a
/// holder of a DID's messaging keys can read what is sent to it and send as
/// it. `None` when the grant names neither.
pub fn service_grant_notice(capabilities: &[String], contexts: &[String]) -> Option<String> {
    let names = |n: &str| capabilities.iter().any(|c| c == n);
    if !names("service-owner") {
        return None;
    }
    let root = match contexts {
        [one] => format!("`{one}`"),
        _ => "its service root".to_string(),
    };
    let mut notice = format!(
        "Granting service-owner: this entry will administer {root} and every context beneath \
         it, including contexts created later, without further approval (VTI-CTX-040). It can \
         create contexts there and write its sub-services' entries, never key-export or the \
         administrator role (VTI-CTX-041)."
    );
    if names("context-messaging-release") || names("context-secrets-release") {
        notice.push_str(
            " With a release capability it can take the messaging keys of the DIDs of every \
             context in reach: whoever holds them can read what is sent to those DIDs and send as \
             them (VTI-CTX-044, VTI-KEY-152).",
        );
    }
    if names("context-did-create") {
        notice.push_str(
            " With context-did-create it can give any context in reach that has no DID a new \
             did:webvh or did:scid identity of the VTA's minting as its primary DID, with no \
             further approval of each; changing that DID later stays with an administrator (VTI-CTX-043).",
        );
    }
    Some(notice)
}

/// Show `notice` and confirm the grant (VTI-CTX-045 item 3): `--yes`
/// proceeds (the notice is still printed), a terminal is asked `[y/N]`, and
/// with neither the command is refused. `Ok(false)` when declined — the
/// caller sends nothing.
fn confirm_service_grant(
    notice: &str,
    subject: &str,
    yes: bool,
) -> Result<bool, Box<dyn std::error::Error>> {
    eprintln!("{notice}");
    let go = crate::confirm::confirm_grant(&format!("grant this to {subject}"), yes)?;
    if !go {
        eprintln!("Cancelled. Nothing was sent.");
    }
    Ok(go)
}

/// Resolve the two mutually-exclusive capability flags into the wire value.
///
/// `None` leaves the narrowing unchanged; `Some(vec![])` clears it
/// (`--capabilities-all`, a privilege increase); `Some(names)` narrows to
/// exactly those. Clearing needs its own flag because an empty
/// `--capabilities` cannot mean both "narrowed to nothing" and "not narrowed" —
/// and of those two readings, the one an operator would get by accident is the
/// one that hands the entry back everything.
/// `--purposes a,b` / `--purposes-any` as the purpose scope to write
/// (VTI-ACL-100): `None` when neither was given. Each name is checked here, so a
/// mistyped purpose is refused before anything is sent.
pub fn purposes_from_flags(
    purposes: Option<Vec<String>>,
    any: bool,
) -> Result<Option<vta_sdk::acl::PurposeScope>, Box<dyn std::error::Error>> {
    match (purposes, any) {
        (_, true) => Ok(Some(vta_sdk::acl::PurposeScope::Any)),
        (Some(names), false) => Ok(Some(vta_sdk::acl::PurposeScope::listed(names)?)),
        (None, false) => Ok(None),
    }
}

/// An entry's purposes for display.
pub fn format_purposes(purposes: Option<&vta_sdk::acl::PurposeScope>) -> String {
    match purposes {
        Some(vta_sdk::acl::PurposeScope::Any) => "any (never modelTraining)".to_string(),
        Some(p) => p.to_string().replace(',', ", "),
        None => "(not stated by this VTA)".to_string(),
    }
}

pub fn capabilities_from_flags(
    capabilities: Option<Vec<String>>,
    capabilities_all: bool,
) -> Option<Vec<String>> {
    if capabilities_all {
        Some(Vec::new())
    } else {
        capabilities
    }
}

/// `--attestation-grant <did>` (repeatable) / `--clear-attestation-grants` as
/// the grants to write on an update: `None` leaves them as stored,
/// `Some(vec![])` removes every one, `Some(dids)` makes them exactly these.
pub fn attestation_grants_from_flags(
    grants: Option<Vec<String>>,
    clear: bool,
) -> Result<Option<Vec<String>>, Box<dyn std::error::Error>> {
    match (grants, clear) {
        (Some(_), true) => Err(
            "name either --attestation-grant <did> or --clear-attestation-grants, not both".into(),
        ),
        (None, true) => Ok(Some(Vec::new())),
        (grants, false) => Ok(grants),
    }
}

/// `--remove-attestation-grant <did>` (repeatable): the entry's grants as
/// stored, without these, as the grants an update writes. Removing a grant the
/// entry does not hold is refused rather than written as a no-op, so a typo
/// cannot read as a removal that happened.
pub async fn attestation_grants_without(
    client: &VtaClient,
    did: &str,
    remove: &[String],
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let entry = client.get_acl(did).await?;
    let held = entry.attestation_grants();
    if let Some(missing) = remove.iter().find(|d| !held.contains(d)) {
        return Err(format!(
            "{did} holds no sign-attestation grant for {missing}; its grants: {}",
            format_attestation_grants(&entry.role, held)
        )
        .into());
    }
    Ok(held
        .iter()
        .filter(|d| !remove.contains(d))
        .cloned()
        .collect())
}

/// An entry's DID-qualified `sign-attestation` grants, for display. Rendered
/// even when there are none, so "no grant" reads as a fact about the entry.
pub fn format_attestation_grants(role: &str, grants: &[String]) -> String {
    if !grants.is_empty() {
        grants.join(", ")
    } else if role == "admin" {
        "(none by name — an administrator signs as the identities its contexts reach)".to_string()
    } else {
        "(none)".to_string()
    }
}

/// Each grant of an entry that the VTA marked as having no writing entry, never honoured
/// (VTI-ACL-112), and the two commands that restore it: stating a grant the entry already holds
/// keeps it unchanged, so it is removed and then granted again. A grant whose writer lapsed later
/// is not marked by the VTA; `vta/dids/attest` is what refuses it.
fn unhonoured_grants(entry: &AclEntryResponse) -> OwnText {
    let bin = crate::render::bin_name();
    let subject = shown(&entry.did);
    let mut out = OwnText::default();
    for did in &entry.unbound_attestation_grants() {
        out.add(&own_text!(
            "    NOT HONOURED: the grant for {did} has no writing entry (VTI-ACL-112). An \
             administrator holding sign-attestation for it restores it in two writes:\n      \
             {bin} acl update {subject} --remove-attestation-grant {did}\n      \
             {bin} acl update {subject} --attestation-grant {did}   (name every other grant \
             the entry keeps too)\n",
            did = shown(did)
        ));
    }
    out
}

/// An entry's grants under `label`, and what [`unhonoured_grants`] says of them.
fn print_attestation_grants(label: &str, entry: &AclEntryResponse) {
    println!(
        "{label}{}",
        shown(&format_attestation_grants(
            &entry.role,
            entry.attestation_grants()
        ))
    );
    let unhonoured = unhonoured_grants(entry);
    if !unhonoured.is_empty() {
        print_own(&unhonoured);
    }
}

/// A refusal of a write that carried `sign-attestation` grants, with the
/// command that does what the operator meant (Appendix C.2). Any other error,
/// or a write that named no grant, is returned unchanged.
///
/// - `permissionDenied`: the writer may not confer the grant. For the VTA's
///   own DID only a super-admin — an unrestricted administrator entry that
///   itself holds `sign-attestation` — writes it; for any other identity, an
///   administrator whose contexts reach it (VTI-ACL-112).
/// - `capabilityOutsideCeiling`: only an `initiator` or `application` entry
///   holds such a grant (VTI-ACL-111); an administrator holds the capability by
///   its role.
///
/// A refusal carrying [`vta_sdk::acl::ATTESTATION_GRANT_FIX_NAMED`] is returned
/// unchanged: the VTA has already named the write that fixes it, and
/// "ask an administrator to state the grant" would contradict it. That covers
/// a restatement that changes no grant (nothing to remove), a grant that is
/// not honoured (an administrator holding the capability restores it in two
/// writes, removing it and stating it anew, never by stating it once), and a
/// grant for an identity the VTA does not hold (removed, or left out of the
/// write; no administrator can keep it).
pub fn explain_attestation_grant_refusal(
    err: vta_sdk::error::VtaError,
    subject: &str,
    role: Option<&str>,
    grants: &[String],
) -> Box<dyn std::error::Error> {
    use vta_sdk::error::VtaError;
    if grants.is_empty() {
        return err.into();
    }
    let flags: String = grants
        .iter()
        .map(|d| format!(" --attestation-grant {d}"))
        .collect();
    let bin = crate::render::bin_name();
    let code = err.rejection_code().unwrap_or_default();
    let denied = matches!(err, VtaError::Forbidden(_)) || code == "permissionDenied";
    if denied
        && err
            .to_string()
            .contains(vta_sdk::acl::ATTESTATION_GRANT_FIX_NAMED)
    {
        return err.into();
    }
    if denied {
        return format!(
            "{err}

             A sign-attestation grant is written only by an administrator who holds the              capability for that identity (Appendix C.2):
               - for this VTA's own DID: a super-admin — an unrestricted administrator entry that              itself holds sign-attestation (restore it with `{bin} acl update <your-did>              --capabilities-all` if it was narrowed away);
               - for another identity: an administrator whose contexts include that identity's              context.

             Ask such an administrator to run:
  {bin} acl update {subject}{flags}"
        )
        .into();
    }
    if code.ends_with("capabilityOutsideCeiling")
        || role.is_some_and(|r| !role_admits_attestation_grant(r))
    {
        return format!(
            "{err}\n\n\
             Only an `initiator` or `application` entry holds a sign-attestation grant for one \
             identity (Appendix C.2, VTI-ACL-035, VTI-ACL-111); an administrator holds the \
             capability by its role for the identities its contexts reach and needs no grant, \
             and a reader or monitor entry cannot hold one. Grant it to the service's own \
             initiator or application entry instead, e.g.:\n\
             \x20 {bin} acl create --did <service-did> --role application --contexts \
             <context>{flags}"
        )
        .into();
    }
    err.into()
}

/// Whether an entry of `role` may hold a DID-qualified `sign-attestation`
/// grant (Appendix C.2, VTI-ACL-111): `initiator` and `application` only.
pub fn role_admits_attestation_grant(role: &str) -> bool {
    matches!(role, "initiator" | "application")
}

pub fn validate_role(role: &str) -> Result<(), Box<dyn std::error::Error>> {
    match role {
        "admin" | "initiator" | "application" | "reader" => Ok(()),
        _ => Err(format!(
            "invalid role '{role}', expected: admin, initiator, application, or reader"
        )
        .into()),
    }
}

/// Parse the operator's `--direction` value, defaulting to the historical
/// "who may act in this context" reading and refusing anything else with the
/// valid set — the same table the wire uses, so flag and payload cannot drift.
pub fn parse_direction(
    direction: Option<&str>,
) -> Result<ContextDirection, Box<dyn std::error::Error>> {
    match direction {
        None => Ok(ContextDirection::default()),
        Some(d) => Ok(d.parse::<ContextDirection>()?),
    }
}

/// The question a `--context` + `--direction` pair actually asked, in words.
///
/// On screen because the two directions are equally plausible readings of the
/// same flag and produce different lists: a subtree sweep that quietly ran as
/// an act-in query returns the ancestors it is not revoking and looks like a
/// complete answer (#822).
pub fn describe_filter(context: &str, direction: ContextDirection) -> String {
    match direction {
        ContextDirection::ActingIn => format!("able to act in {context}"),
        ContextDirection::Subtree => format!("granted at or beneath {context}"),
        ContextDirection::Any => format!("with authority touching {context}"),
    }
}

pub async fn cmd_acl_list(
    client: &VtaClient,
    context: Option<&str>,
    direction: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let direction = parse_direction(direction)?;
    if context.is_none() && direction != ContextDirection::default() {
        return Err(format!(
            "--direction {direction} says how to read --context, and no --context was given.\n\
             Try: pnm acl list --context <id> --direction {direction}"
        )
        .into());
    }
    let resp = client.list_acl_in_direction(context, direction).await?;

    // `--json` short-circuits all rendering and emits a single JSON
    // document. Empty result returns an empty array, NOT a printed
    // "no entries" string — automation scripts depend on the JSON
    // shape being consistent across populated and empty results.
    if crate::render::is_json_output() {
        crate::render::print_json(&resp.entries)?;
        return Ok(());
    }

    if resp.entries.is_empty() {
        // An empty subtree sweep is the answer that most needs qualifying:
        // it can equally mean "nothing is granted beneath this context" and
        // "you asked the other direction". Name the question that was asked.
        match context {
            Some(ctx) => println!(
                "No ACL entries found {}.",
                shown(&describe_filter(ctx, direction))
            ),
            None => println!("No ACL entries found."),
        }
        return Ok(());
    }

    // One pass over the entries names every subject from its label — and,
    // for free, the `Created By` column too, since a granting admin nearly
    // always holds an ACL entry of their own.
    let mut book = NameBook::new();
    book_from_acl(&mut book, &resp.entries);
    // Opt-in, and only over the DIDs actually on screen — including the
    // `created_by` column, which is where an unfamiliar DID most often shows up.
    resolve_agent_names_into(
        &mut book,
        resp.entries
            .iter()
            .flat_map(|e| [e.did.as_str(), e.created_by.as_str()]),
    )
    .await;

    // Name the question on screen whenever a context filter narrowed the
    // answer. Two opposite readings of the same `--context` produce two
    // legitimate, differently-shaped lists, and an operator who cannot see
    // which one they got cannot tell a short list from a wrong one.
    let heading = match context {
        Some(ctx) => format!("ACL Entries — {}", describe_filter(ctx, direction)),
        None => "ACL Entries".to_string(),
    };

    if is_full_display() {
        print_full_list_title(&heading, resp.entries.len());
        for entry in &resp.entries {
            let contexts = format_contexts(&entry.role, &entry.allowed_contexts);
            let role = format_role(&entry.role, &entry.allowed_contexts);
            let approve =
                format_approve_scope(entry.approve_all_contexts(), entry.approve_contexts());

            // Name + full DID. Full display exists so an operator can copy a
            // complete identifier, so the DID is never abbreviated here.
            let mut fields = full_display_pairs(&book, &entry.did);
            fields.push(("Role", role));
            // The raw label is normally what the Name line already shows; keep
            // it only when something higher-ranked (an agent name) displaced it.
            if let Some(label) = entry.label.as_deref()
                && book.name_of(&entry.did).as_deref() != Some(label)
            {
                fields.push(("Label", label.to_string()));
            }
            fields.push(("Contexts", contexts));
            if let Some(k) = format_allowed_keys(entry.allowed_keys.as_deref()) {
                fields.push(("Allowed Keys", k));
            }
            if let Some(a) = approve {
                fields.push(("Approve", a));
            }
            if !entry.attestation_grants().is_empty() {
                fields.push((
                    "Attestation",
                    format_attestation_grants(&entry.role, entry.attestation_grants()),
                ));
            }
            if let Some(rooms) = format_rooms(entry) {
                fields.push(("Rooms", rooms));
            }
            if let Some(cap) = format_leaf_lifetime(entry) {
                fields.push(("Leaf Lifetime", cap));
            }
            fields.push(("Created By", book.render_inline(&entry.created_by)));
            print_full_entry_owned(&fields);
            let unhonoured = unhonoured_grants(entry);
            if !unhonoured.is_empty() {
                print_own(&unhonoured);
                println!();
            }
        }
        return Ok(());
    }

    // Only give up a column to names if at least one entry has one — on a VTA
    // where nothing has been labelled, a column of dashes is worse than no
    // column.
    let show_names = book.names_any(resp.entries.iter().map(|e| e.did.as_str()));

    let header_style = Style::default()
        .fg(Color::White)
        .add_modifier(Modifier::BOLD);
    let mut header_cells = vec!["DID", "Role", "Contexts", "Created By"];
    if show_names {
        header_cells.insert(0, NAME_HEADER);
    }
    let header = Row::new(header_cells).style(header_style).bottom_margin(1);

    let rows: Vec<Row> = resp
        .entries
        .iter()
        .map(|entry| {
            let contexts = format_contexts(&entry.role, &entry.allowed_contexts);
            let mut cells = vec![
                did_cell(&entry.did),
                Cell::from(format_role(&entry.role, &entry.allowed_contexts)),
                Cell::from(contexts),
                named_did_cell(&book, &entry.created_by),
            ];
            if show_names {
                cells.insert(0, name_cell(&book, &entry.did));
            }
            Row::new(cells)
        })
        .collect();

    let title = format!(" {heading} ({}) ", resp.entries.len());

    // DIDs are abbreviated by `shorten_did` (SCID squeezed, domain tail kept),
    // which frees the width the name column needs. `--full-display` and
    // `--json` still carry every DID in full.
    let mut constraints = vec![
        Constraint::Min(34),    // DID
        Constraint::Length(12), // Role
        Constraint::Length(24), // Contexts
        Constraint::Min(30),    // Created By
    ];
    if show_names {
        constraints.insert(0, Constraint::Min(16));
    }

    let table = Table::new(rows, constraints)
        .header(header)
        .column_spacing(2)
        .block(
            Block::bordered()
                .title(title)
                .border_style(Style::default().fg(Color::DarkGray)),
        );

    let height = resp.entries.len() as u16 + 4;
    print_widget(table, height);

    Ok(())
}

pub async fn cmd_acl_get(client: &VtaClient, did: &str) -> Result<(), Box<dyn std::error::Error>> {
    let entry = client.get_acl(did).await?;
    // JSON under --json or off a terminal, like every read (#2588).
    if crate::render::is_json_output() {
        crate::render::print_json(&entry)?;
        return Ok(());
    }

    let mut book = NameBook::new();
    book.insert_opt(&entry.did, entry.label.as_deref(), NameSource::AclLabel);
    resolve_agent_names_into(&mut book, [entry.did.as_str()]).await;

    // Name above DID, DID in full — a single-entry view is where an operator
    // copies an identifier from.
    match book.name_of(&entry.did) {
        Some(name) => {
            println!("Name:             {name}", name = shown(&name));
            println!("DID:              {}", shown(&entry.did));
        }
        None => println!("DID:              {}", shown(&entry.did)),
    }
    println!(
        "Role:             {}",
        shown(&format_role(&entry.role, &entry.allowed_contexts))
    );
    // Normally the Name line above; shown separately only when something
    // higher-ranked (a verified agent name) displaced the operator's label.
    if let Some(label) = entry.label.as_deref()
        && book.name_of(&entry.did).as_deref() != Some(label)
    {
        println!("Label:            {label}", label = shown(label));
    }
    println!(
        "Contexts:         {}",
        shown(&format_contexts(&entry.role, &entry.allowed_contexts))
    );
    if let Some(keys) = format_allowed_keys(entry.allowed_keys.as_deref()) {
        println!("Allowed keys:     {keys}", keys = shown(&keys));
    }
    println!(
        "Capabilities:     {}",
        shown(&format_capabilities(&entry.role, &entry.capabilities()))
    );
    print_attestation_grants("Attestation:      ", &entry);
    println!(
        "Purposes:         {}",
        shown(&format_purposes(entry.purposes()))
    );
    if let Some(scope) =
        format_approve_scope(entry.approve_all_contexts(), entry.approve_contexts())
    {
        println!("Approve:          {scope}", scope = shown(&scope));
    }
    println!("Created At:       {}", entry.created_at);
    println!("Created By:       {}", shown(&entry.created_by));
    if let Some(rooms) = format_rooms(&entry) {
        println!("Rooms:            {rooms}", rooms = shown(&rooms));
    }
    if let Some(cap) = format_leaf_lifetime(&entry) {
        println!("Leaf lifetime:    at most {cap}", cap = shown(&cap));
    }
    match entry.claim_by() {
        Ok(Some(secs)) => println!(
            "Claim by:         {} ({}) — bootstrap entry: rotate it with acl/swap-key \
             before then (VTI-CLT-014)",
            crate::duration::format_local_time(secs),
            crate::duration::format_remaining(secs),
        ),
        Ok(None) => {}
        Err(e) => println!(
            "Claim by:         unreadable: {e}",
            e = crate::render::shown(&e.to_string())
        ),
    }
    Ok(())
}

/// Whether `entry` is one that could leave the HCP Management Client undecided:
/// an admin unrestricted in scope.
fn is_unrestricted_admin(entry: &AclEntryResponse) -> bool {
    entry.role == "admin" && *entry.act() == ActScope::All
}

/// The warning for an operator who has just written `entry`, given the VTA's
/// answer to `hcp/management-client/get`: only an admin unrestricted in scope
/// warns, and only when `readiness.reason` is `ambiguous` (several candidates,
/// none chosen).
fn management_client_warning(
    entry: &AclEntryResponse,
    answer: &serde_json::Value,
) -> Option<&'static str> {
    (is_unrestricted_admin(entry) && answer["readiness"]["reason"] == "ambiguous").then_some(
        "this VTA has more than one unrestricted admin and no HCP Management Client is named, \
         so new HCP grant requests are refused and no admin can revoke or govern grants until \
         one is (VTI-HCP-021).\n  Run: pnm hcp management-client set <did>   (the unrestricted \
         admin that should approve them)",
    )
}

/// How long [`warn_if_management_client_unnamed`] waits for the VTA: it is
/// advice after a command that has already succeeded.
const MANAGEMENT_CLIENT_CHECK_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// After `acl create` wrote `entry`: if it is an admin unrestricted in scope,
/// ask the VTA whether that leaves the HCP Management Client undecided, and say
/// so on stderr. Only `acl create` asks: `acl/change-role/0.3` carries the act
/// scope across (the VTA refuses a promotion that would widen it), and
/// `acl update --contexts` cannot send an empty list.
///
/// The question is a Trust Task the VTA serves over TSP or DIDComm only, so a
/// REST session is refused it and gets no warning. So is a VTA without HCP. No
/// answer here fails the command.
async fn warn_if_management_client_unnamed(client: &VtaClient, entry: &AclEntryResponse) {
    if !is_unrestricted_admin(entry) {
        return;
    }
    let asked = tokio::time::timeout(
        MANAGEMENT_CLIENT_CHECK_TIMEOUT,
        client.hcp_management_client_get(),
    );
    let answer = match asked.await {
        Ok(Ok(answer)) => answer,
        Ok(Err(_)) => return,
        Err(_) => {
            eprintln!(
                "{YELLOW}note:{RESET} could not check the HCP Management Client in time; check it with \
                 the pnm command `hcp management-client get`"
            );
            return;
        }
    };
    let Ok(answer) = serde_json::to_value(answer) else {
        return;
    };
    if let Some(warning) = management_client_warning(entry, &answer) {
        eprintln!("{YELLOW}warning:{RESET} {warning}");
    }
}

/// What a grant came to, asked of the VTA after it: the entry can be suspended
/// still (VTI-ACL-075), since a grant over a suspended entry changes it and
/// leaves the suspension.
pub(crate) enum Granted {
    InForce,
    Suspended(Box<SuspendedAclEntry>),
    /// The question failed, so neither is known.
    Unknown(String),
}

impl Granted {
    /// Ask for `did`'s entry. A VTA that serves no `acl/show/0.6` suspends no
    /// entry.
    pub(crate) async fn read(client: &VtaClient, did: &str) -> Self {
        Self::from_answer(did, client.suspended_acl_entry(did).await)
    }

    fn from_answer(
        did: &str,
        answer: Result<Option<SuspendedAclEntry>, vta_sdk::error::VtaError>,
    ) -> Self {
        match answer {
            Ok(Some(entry)) => Self::Suspended(Box::new(entry)),
            Ok(None) | Err(vta_sdk::error::VtaError::UnsupportedTaskType { .. }) => Self::InForce,
            Err(e) => Self::Unknown(format!(
                "the entry for {did} is stored, but it could not be checked whether it is \
                 suspended, in which case it confers nothing: {e}. `{} acl get {did}` shows \
                 the entry only while it is in force",
                crate::render::bin_name()
            )),
        }
    }

    /// The line the grant is reported under.
    pub(crate) fn heading(&self, what: &str) -> String {
        match self {
            Self::InForce => format!("{what} created:"),
            Self::Suspended(_) => format!("{what} stored, but SUSPENDED:"),
            Self::Unknown(_) => format!("{what} stored; whether it is in force is UNKNOWN:"),
        }
    }

    /// Success only for an entry that is in force.
    pub(crate) fn into_result(self) -> Result<(), Box<dyn std::error::Error>> {
        match self {
            Self::InForce => Ok(()),
            Self::Suspended(entry) => Err(suspended_grant_error(&entry).into()),
            Self::Unknown(why) => Err(why.into()),
        }
    }
}

/// The refusal a grant ends with when the entry stays suspended.
pub(crate) fn suspended_grant_error(e: &SuspendedAclEntry) -> String {
    format!(
        "{} is suspended and confers nothing: the entry that wrote it, {}, is gone ({}; \
         VTI-ACL-075). Granting it again does not lift that. An administrator lifts it with \
         {}, until {}; after that the entry is removed and can be granted anew",
        sanitize_display(&e.subject),
        sanitize_display(&e.suspension.departed),
        sanitize_display(&e.suspension.cause),
        reestablish_command(crate::render::bin_name(), &sanitize_display(&e.subject)),
        sanitize_display(&e.suspension.withdraw_after)
    )
}

/// How an administrator using `bin` re-establishes `did`; only `pnm` has the
/// command.
fn reestablish_command(bin: &str, did: &str) -> String {
    match bin {
        "pnm" => format!("`pnm acl re-establish {did}`"),
        _ => "the task acl/suspended/re-establish".to_string(),
    }
}

/// `pnm acl re-establish`: lift the suspension of an entry whose writer is
/// gone (`acl/suspended/re-establish/0.1`, VTI-ACL-077).
pub async fn cmd_acl_reestablish(
    client: &VtaClient,
    did: &str,
    reason: Option<&str>,
    yes: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let Some(entry) = client.suspended_acl_entry(did).await? else {
        // Which of the two it is: a suspended entry is absent to this call, one
        // in force is not.
        client.get_acl(did).await?;
        return Err(format!(
            "{did}'s entry is not suspended, so there is nothing to lift. Nothing was changed"
        )
        .into());
    };
    eprint_own(&describe_suspended(&entry));
    let what = format!("re-establish the entry for {did}, with you as the one who vouches for it");
    if !crate::confirm::confirm_grant(&what, yes)? {
        eprintln!("Cancelled. Nothing was changed.");
        return Ok(());
    }
    client.reestablish_acl_entry(&entry, reason).await?;
    if crate::render::is_json_output() {
        crate::render::print_json(&serde_json::json!({ "ok": true, "reestablished": did }))?;
    } else {
        println!("ACL entry re-established: {did}");
    }
    Ok(())
}

/// What is suspended, on whose departure, why, until when it can be lifted, and
/// everything it confers once it is: every member the VTA states, one this
/// command has no name for included.
fn describe_suspended(e: &SuspendedAclEntry) -> OwnText {
    /// Members with a line of their own, in this order.
    const NAMED: &[(&str, &str, &str)] = &[
        ("capabilities", "Capabilities", "(not stated)"),
        ("approve", "Approves for", "(not stated)"),
        ("approveCapabilities", "Approves", ""),
        ("keys", "Keys", "(not stated)"),
        ("purposes", "Purposes", "(not stated)"),
        ("expiresAt", "Expires at", "never"),
        ("claimBy", "Claim by", ""),
        ("stepUp", "Step-up", ""),
    ];
    let mut lines = vec![
        ("Role", e.role.clone()),
        ("Contexts", authority_text(&e.act)),
        ("Label", e.label.clone().unwrap_or_else(|| "-".into())),
    ];
    for (member, name, absent) in NAMED {
        match e.other.get(*member) {
            Some(v) if !v.is_null() => lines.push((name, authority_text(v))),
            _ if !absent.is_empty() => lines.push((name, absent.to_string())),
            _ => {}
        }
    }
    for (member, value) in &e.other {
        if !NAMED.iter().any(|(m, _, _)| m == member) {
            lines.push((member, authority_text(value)));
        }
    }
    let s = &e.suspension;
    lines.push(("Written by", format!("{} (gone: {})", s.departed, s.cause)));
    lines.push((
        "Removed",
        format!("{}, unless re-established before", s.withdraw_after),
    ));
    // One line for each value, whatever characters it contains.
    let mut out = own_text!("Suspended ACL entry {}\n", sanitize_display(&e.subject));
    for (name, value) in lines {
        let name = format!("{}:", sanitize_display(name));
        out.add(&own_text!("  {name:<14}{}\n", sanitize_display(&value)));
    }
    out
}

/// An authority axis of AclEntry in words: `{"scope": "all"}` is `all`, a
/// listing its items, a capability with the one resource it covers. Anything
/// else is shown as it came.
fn authority_text(v: &serde_json::Value) -> String {
    use serde_json::Value;
    fn item(v: &Value) -> Option<String> {
        match v {
            Value::String(s) => Some(s.clone()),
            Value::Object(m) => {
                let name = m.get("capability")?.as_str()?;
                let known = ["capability", "resource", "additive"];
                if m.keys().any(|k| !known.contains(&k.as_str())) {
                    return None;
                }
                match m.get("resource") {
                    None => Some(name.to_string()),
                    Some(r) => Some(format!("{name} for {}", r.as_str()?)),
                }
            }
            _ => None,
        }
    }
    let listed = |items: &Value| -> Option<String> {
        let items: Option<Vec<String>> = items.as_array()?.iter().map(item).collect();
        items.filter(|i| !i.is_empty()).map(|i| i.join(", "))
    };
    let words = match v {
        Value::String(s) => Some(s.clone()),
        Value::Object(m) => match (m.get("scope").and_then(Value::as_str), m.len()) {
            (Some("ceiling"), 1) => Some("everything the role allows".to_string()),
            (Some(scope), 1) => Some(scope.to_string()),
            (Some(_), 2) => m
                .iter()
                .find(|(k, _)| *k != "scope")
                .and_then(|(_, items)| listed(items)),
            _ => None,
        },
        _ => None,
    };
    words.unwrap_or_else(|| v.to_string())
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_acl_create(
    client: &VtaClient,
    did: String,
    role: String,
    label: Option<String>,
    contexts: Vec<String>,
    expires_at: Option<u64>,
    step_up_approver: Option<String>,
    step_up_require: Option<String>,
    approve_all: bool,
    approve_contexts: Vec<String>,
    allowed_keys: Option<Vec<String>>,
    capabilities: Option<Vec<String>>,
    claim_by: Option<u64>,
    purposes: Option<vta_sdk::acl::PurposeScope>,
    attestation_grants: Vec<String>,
    yes: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_role(&role)?;
    if !attestation_grants.is_empty() && !role_admits_attestation_grant(&role) {
        return Err(explain_attestation_grant_refusal(
            vta_sdk::error::VtaError::Validation(format!(
                "--attestation-grant on a `{role}` entry"
            )),
            &did,
            Some(&role),
            &attestation_grants,
        ));
    }
    let subject = did.clone();
    let grants_echo = attestation_grants.clone();
    let role_echo = role.clone();
    let contexts_echo = contexts.clone();
    let mut req = CreateAclRequest::new(did, role)
        .contexts(contexts)
        .attestation_grants(attestation_grants);
    if let Some(p) = purposes {
        req = req.purposes(p);
    }
    if let Some(secs) = claim_by {
        req = req.claim_by(secs);
    }
    if let Some(ref caps) = capabilities {
        if let Some(notice) = service_grant_notice(caps, &contexts_echo)
            && !confirm_service_grant(&notice, &subject, yes)?
        {
            return Ok(());
        }
        req = req.capabilities(caps.clone());
    }
    if let Some(keys) = allowed_keys {
        req = req.allowed_keys(keys);
    }
    if let Some(l) = label {
        req = req.label(l);
    }
    if let Some(secs) = expires_at {
        req = req.expires_at(secs);
    }
    if let Some(ref approver) = step_up_approver {
        req = req.step_up_approver(approver.clone());
    }
    if let Some(ref require) = step_up_require {
        req = req.step_up_require(require.clone());
    }
    if approve_all {
        req = req.approve_all();
    } else if !approve_contexts.is_empty() {
        req = req.approve_contexts(approve_contexts);
    }
    let entry = client.create_acl(req).await.map_err(|e| {
        explain_attestation_grant_refusal(e, &subject, Some(&role_echo), &grants_echo)
    })?;
    let granted = Granted::read(client, &entry.did).await;
    println!("{}", granted.heading("ACL entry"));
    println!("  DID:        {}", shown(&entry.did));
    println!(
        "  Role:       {}",
        shown(&format_role(&entry.role, &entry.allowed_contexts))
    );
    if let Some(label) = &entry.label {
        println!("  Label:      {label}", label = shown(label));
    }
    println!(
        "  Contexts:   {}",
        shown(&format_contexts(&entry.role, &entry.allowed_contexts))
    );
    if let Some(keys) = format_allowed_keys(entry.allowed_keys.as_deref()) {
        println!("  Allowed keys: {keys}", keys = shown(&keys));
    }
    // Echoed from the entry the VTA stored, so an operator sees the narrowing
    // that actually took effect rather than the one they asked for — and shown
    // even when empty, so a `--capabilities persona-holder` the server declined
    // is visible here rather than at the gate it was meant to open.
    println!(
        "  Capabilities: {}",
        shown(&format_capabilities(&entry.role, &entry.capabilities()))
    );
    println!(
        "  Purposes:   {}",
        shown(&format_purposes(entry.purposes()))
    );
    if !grants_echo.is_empty() || !entry.attestation_grants().is_empty() {
        print_attestation_grants("  Attestation: ", &entry);
    }
    if let Some(scope) =
        format_approve_scope(entry.approve_all_contexts(), entry.approve_contexts())
    {
        println!("  Approve:    {scope}", scope = shown(&scope));
    }
    if let Some(approver) = &step_up_approver {
        println!("  Step-up approver: {approver}", approver = shown(approver));
    }
    if let Some(require) = &step_up_require {
        println!("  Step-up require:  {require}", require = shown(require));
    }
    match entry.expires_at {
        Some(secs) => println!(
            "  Expires at: {} ({})",
            crate::duration::format_local_time(secs),
            crate::duration::format_remaining(secs),
        ),
        None => println!("  Expires at: (permanent)"),
    }
    if let Ok(Some(secs)) = entry.claim_by() {
        println!(
            "  Claim by:   {} ({}) — rotate with acl/swap-key before then, or it lapses",
            crate::duration::format_local_time(secs),
            crate::duration::format_remaining(secs),
        );
    }
    warn_if_management_client_unnamed(client, &entry).await;
    granted.into_result()
}

/// Resolve the three mutually-exclusive approve flags into the wire value.
///
/// `None` means "leave unchanged" — which is why revoking needs its own flag
/// rather than an empty `--approve-contexts`: an empty list cannot mean both
/// "confer nothing" and "don't touch it".
pub fn approve_scope_from_flags(
    approve_all: bool,
    approve_contexts: Option<Vec<String>>,
    approve_none: bool,
) -> Option<ApproveScope> {
    if approve_none {
        Some(ApproveScope::None)
    } else if approve_all {
        Some(ApproveScope::All)
    } else {
        approve_contexts.map(ApproveScope::Contexts)
    }
}

/// `pnm acl change-role` — transition a subject's role with a
/// compare-and-swap on the role they currently hold.
pub async fn cmd_acl_change_role(
    client: &VtaClient,
    did: &str,
    from_role: &str,
    to_role: &str,
    reason: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    validate_role(from_role)?;
    validate_role(to_role)?;

    let entry = client
        .change_acl_role(
            did,
            ChangeAclRoleRequest {
                from_role: from_role.to_string(),
                to_role: to_role.to_string(),
                reason,
            },
        )
        .await?;

    println!("ACL role changed:");
    println!("  DID:  {}", shown(&entry.did));
    println!(
        "  Role: {} \u{2192} {}",
        shown(from_role),
        shown(&format_role(&entry.role, &entry.allowed_contexts))
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_acl_update(
    client: &VtaClient,
    did: &str,
    role: Option<String>,
    label: Option<String>,
    contexts: Option<Vec<String>>,
    step_up_approver: Option<String>,
    step_up_require: Option<String>,
    approve_scope: Option<ApproveScope>,
    allowed_keys: Option<Option<Vec<String>>>,
    capabilities: Option<Vec<String>>,
    purposes: Option<vta_sdk::acl::PurposeScope>,
    attestation_grants: Option<Vec<String>>,
    reason: Option<&str>,
    yes: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Role transitions moved to `acl change-role`, which carries the
    // compare-and-swap that makes a concurrent edit an error instead of a
    // silent overwrite. Rather than just refusing, look up the role the
    // subject actually holds so the operator can copy the fixed command —
    // `--from` is the one argument they cannot guess.
    if let Some(ref r) = role {
        validate_role(r)?;
        let current = client
            .get_acl(did)
            .await
            .ok()
            .map(|e| e.role)
            .unwrap_or_else(|| "<current-role>".to_string());
        return Err(format!(
            "role changes are not part of `acl update` — they need the compare-and-swap that \
             `acl change-role` carries.\n\n  Run: pnm acl change-role --did {did} --from \
             {current} --to {r}"
        )
        .into());
    }
    // One spelling of the sign-attestation grants per command: both would send
    // each grant twice, and which one the operator meant to be authoritative
    // cannot be told.
    if attestation_grants.is_some()
        && capabilities
            .as_ref()
            .is_some_and(|names| names.iter().any(|n| n.starts_with("sign-attestation@")))
    {
        return Err("name the sign-attestation grants in one form: either \
                    `--capabilities sign-attestation@<did>` or `--attestation-grant <did>` \
                    (or `--clear-attestation-grants`), not both"
            .into());
    }
    let approve_scope_echo = approve_scope.clone();
    let allowed_keys_echo = allowed_keys.clone();
    if let Some(caps) = capabilities.as_deref()
        && let Some(notice) = service_grant_notice(caps, contexts.as_deref().unwrap_or(&[]))
        && !confirm_service_grant(&notice, did, yes)?
    {
        return Ok(());
    }
    let req = UpdateAclRequest {
        label,
        allowed_contexts: contexts,
        step_up_approver: step_up_approver.clone(),
        step_up_require: step_up_require.clone(),
        approve_scope,
        allowed_keys,
        capabilities: capabilities.clone(),
        purposes: purposes.clone(),
        attestation_grants: attestation_grants.clone(),
    };
    let grants_asked = attestation_grants.clone().unwrap_or_default();
    let entry = client
        .update_acl_with_reason(did, req, reason)
        .await
        .map_err(|e| explain_attestation_grant_refusal(e, did, None, &grants_asked))?;
    println!("ACL entry updated:");
    println!("  DID:      {}", shown(&entry.did));
    println!(
        "  Role:     {}",
        shown(&format_role(&entry.role, &entry.allowed_contexts))
    );
    if let Some(label) = &entry.label {
        println!("  Label:    {label}", label = shown(label));
    }
    println!(
        "  Contexts: {}",
        shown(&format_contexts(&entry.role, &entry.allowed_contexts))
    );
    if let Some(approver) = &step_up_approver {
        if approver.is_empty() {
            println!("  Step-up approver: (cleared)");
        } else {
            println!("  Step-up approver: {approver}", approver = shown(approver));
        }
    }
    if let Some(require) = &step_up_require {
        if require.is_empty() {
            println!("  Step-up require:  (cleared)");
        } else {
            println!("  Step-up require:  {require}", require = shown(require));
        }
    }
    // Echo the filter only when this call set it — and spell out the two
    // extremes, since "(cleared — every key in scope)" and "no keys at all"
    // are the grants an operator most needs to see they just made.
    if let Some(replacement) = &allowed_keys_echo {
        let rendered = match replacement.as_deref() {
            None => "(cleared — every key within the entry's contexts)".to_string(),
            Some([]) => "(none — may invoke the signing oracle on no keys)".to_string(),
            Some(keys) => format!("keys [{}]", keys.join(", ")),
        };
        println!("  Allowed keys: {rendered}", rendered = shown(&rendered));
    }
    // Echo the scope only when this call set it, so "unchanged" is visibly
    // different from "set to confer nothing".
    if let Some(scope) = &approve_scope_echo {
        let rendered = match scope {
            ApproveScope::None => "(revoked — confers nothing)".to_string(),
            ApproveScope::All => "all contexts".to_string(),
            ApproveScope::Contexts(cs) => format!("contexts [{}]", cs.join(", ")),
        };
        println!("  Approve:  {rendered}", rendered = shown(&rendered));
    }
    // Echoed from the entry the VTA returned, not from the flags: a narrowing
    // an operator cannot read back is one they cannot verify, and the whole
    // point of the field is that somebody later trusts what it says.
    if capabilities.is_some() {
        let held = entry.capabilities();
        let rendered = if held.is_empty() {
            "(cleared — everything the role allows)".to_string()
        } else {
            held.join(", ")
        };
        println!("  Capabilities: {rendered}", rendered = shown(&rendered));
    }
    if purposes.is_some() {
        println!("  Purposes: {}", shown(&format_purposes(entry.purposes())));
    }
    // Read back from the entry the VTA returned, like the capabilities.
    if attestation_grants.is_some() {
        print_attestation_grants("  Attestation: ", &entry);
    }
    Ok(())
}

/// `acl delete <did>`: show the entry, confirm, delete with the operator's
/// `reason` (#2583). Deleting the entry this session authenticates as locks
/// the operator out, so that case is said in so many words before asking.
pub async fn cmd_acl_delete(
    client: &VtaClient,
    did: &str,
    reason: Option<&str>,
    disposition: Option<vta_sdk::protocols::acl_management::revoke::RevokeDisposition>,
    yes: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // What is about to go, so the confirmation is about a thing, not a string.
    // A suspended entry is absent to `get_acl`, and can be deleted too.
    match client.get_acl(did).await {
        Ok(entry) => crate::tell_err!(
            "ACL entry {}: role {}, contexts [{}]{}",
            shown(did),
            shown(&entry.role),
            shown(&entry.allowed_contexts.join(", ")),
            entry
                .label
                .as_deref()
                .map(|l| format!(", label \"{}\"", shown(l)))
                .unwrap_or_default()
        ),
        Err(absent) => match client.suspended_acl_entry(did).await {
            Ok(Some(entry)) => {
                eprint_own(&describe_suspended(&entry));
                crate::tell_err!(
                    "Deleting revokes this DID here: it cannot be granted again in this scope. \
                     To give it its access back, use {}.",
                    reestablish_command(crate::render::bin_name(), &shown(did))
                );
            }
            _ => return Err(absent.into()),
        },
    }
    if crate::render::session_did() == Some(did) {
        eprintln!(
            "warning: {did} is the identity this session is signed in as. Deleting it ends \
             your own access to this VTA.",
            did = shown(did)
        );
    }
    if !crate::confirm::confirm_or_cancel(&format!("delete the ACL entry for {did}"), yes)? {
        return Ok(());
    }
    // With a disposition, `acl/revoke/0.4`, which says what becomes of the
    // entries and grants it wrote (VTI-ACL-076); without one, `acl/revoke/0.3`,
    // which a VTA refuses for an entry that has any.
    let Some(disposition) = disposition else {
        client
            .delete_acl_with_reason(did, reason)
            .await
            .map_err(name_the_disposition_flags)?;
        if crate::render::is_json_output() {
            crate::render::print_json(&serde_json::json!({ "ok": true, "deleted": did }))?;
        } else {
            println!("ACL entry deleted: {did}", did = shown(did));
        }
        return Ok(());
    };
    let result = serde_json::to_value(
        client
            .revoke_acl_entry(did, Some(&disposition), false, reason)
            .await?,
    )?;
    let dependants = result["dependants"].as_array().cloned().unwrap_or_default();
    if crate::render::is_json_output() {
        crate::render::print_json(&serde_json::json!({
            "ok": true,
            "deleted": did,
            "adopter": result.get("adopter"),
            "dependants": dependants,
        }))?;
    } else {
        println!("ACL entry deleted: {did}", did = shown(did));
        let text = |v: &serde_json::Value| v.as_str().unwrap_or("-").to_string();
        for d in &dependants {
            let dep = &d["dependant"];
            println!(
                "  {} {}{}: {}",
                text(&dep["kind"]),
                text(&dep["subject"]),
                dep["resource"]
                    .as_str()
                    .map(|r| format!(" ({})", shown(r)))
                    .unwrap_or_default(),
                text(&d["outcome"])
            );
        }
    }
    Ok(())
}

/// A refusal of a removal that stated no disposition, with the flags that
/// state one.
fn name_the_disposition_flags(e: vta_sdk::error::VtaError) -> Box<dyn std::error::Error> {
    let text = e.to_string();
    if text.contains("dispositionRequired") {
        format!(
            "{text}\nThis entry wrote other entries or grants; say what becomes of them with \
             --adopt <ADMIN-DID> (transfer to that administrator, acl/revoke/0.4) or \
             --suspend-dependants."
        )
        .into()
    } else {
        Box::new(e)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Only an unrestricted admin with an undecided choice warns, and the
    /// warning names the command.
    #[test]
    fn only_a_second_unrestricted_admin_warns_about_the_management_client() {
        let entry = |role: &str, scopes: &[&str]| -> AclEntryResponse {
            serde_json::from_value(serde_json::json!({
                "subject": "did:key:z6MkAdmin",
                "role": role,
                "scopes": scopes,
            }))
            .expect("an ACL entry")
        };
        let answer = |reason: &str| serde_json::json!({ "readiness": { "reason": reason } });

        let warning =
            management_client_warning(&entry("admin", &[]), &answer("ambiguous")).expect("warns");
        assert!(
            warning.contains("pnm hcp management-client set <did>"),
            "{warning}"
        );
        for other in [
            entry("admin", &["general"]),
            entry("reader", &[]),
            entry("application", &["general"]),
        ] {
            assert_eq!(
                management_client_warning(&other, &answer("ambiguous")),
                None,
                "{} {:?}",
                other.role,
                other.allowed_contexts
            );
        }
        for reason in ["ready", "notSeen", "noCandidate", ""] {
            assert_eq!(
                management_client_warning(&entry("admin", &[]), &answer(reason)),
                None,
                "{reason}"
            );
        }
    }

    // ── sign-attestation grants ────────────────────────────────────

    /// VTI-ACL-111, Appendix C.2: `--attestation-grant` is accepted on an
    /// `initiator` entry as on an `application` one (a community's entry
    /// holds its seal beside the room powers), and refused before any request
    /// on `admin` and `reader`, with a command that does what was meant.
    #[test]
    fn vti_acl_111_an_attestation_grant_is_for_initiator_or_application() {
        assert!(role_admits_attestation_grant("initiator"));
        assert!(role_admits_attestation_grant("application"));
        for role in ["admin", "reader", "monitor"] {
            assert!(!role_admits_attestation_grant(role), "{role}");
        }
        let err = explain_attestation_grant_refusal(
            vta_sdk::error::VtaError::Validation("--attestation-grant on a `reader` entry".into()),
            "did:key:zSvc",
            Some("reader"),
            &["did:webvh:Qm:vtc.example".to_string()],
        )
        .to_string();
        assert!(err.contains("initiator"), "{err}");
        assert!(
            err.contains("--attestation-grant did:webvh:Qm:vtc.example"),
            "{err}"
        );
    }

    /// VTI-ACL-112: a refusal carrying the VTA's fix-named marker is not
    /// followed by advice to ask an administrator to state the grants, whether
    /// it arrives as `Forbidden` or as a `permissionDenied` rejection, and
    /// whatever fix it names (a removal, or "leave it out"); a denial without
    /// the marker still is.
    #[test]
    fn vti_acl_112_a_refusal_naming_its_fix_is_not_sent_to_an_administrator() {
        use vta_sdk::acl::ATTESTATION_GRANT_FIX_NAMED as MARKER;
        use vta_sdk::error::VtaError;
        let grants = ["did:webvh:Qm:gone.example".to_string()];
        let explain =
            |err| explain_attestation_grant_refusal(err, "did:key:zSvc", None, &grants).to_string();
        let named = format!(
            "did:key:zSvc would carry a grant for did:webvh:Qm:gone.example, an identity this \
             VTA does not hold. Leave it out of this write. {MARKER}"
        );
        for err in [
            VtaError::Forbidden(named.clone()),
            VtaError::Rejected {
                code: "permissionDenied".into(),
                message: named.clone(),
                details: None,
            },
        ] {
            let out = explain(err);
            assert!(!out.contains("Ask such an administrator"), "{out}");
            assert!(out.contains("Leave it out of this write"), "{out}");
        }
        for err in [
            VtaError::Forbidden("refused (VTI-ACL-112)".into()),
            VtaError::Rejected {
                code: "permissionDenied".into(),
                message: "refused --remove-attestation-grant (VTI-ACL-112)".into(),
                details: None,
            },
        ] {
            assert!(explain(err).contains("Ask such an administrator"));
        }
    }

    #[test]
    fn vti_ctx_045_granting_service_owner_shows_its_reach() {
        let caps = |c: &[&str]| c.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert!(service_grant_notice(&caps(&["sign"]), &caps(&["svc"])).is_none());
        let n = service_grant_notice(&caps(&["service-owner"]), &caps(&["svc"])).unwrap();
        assert!(n.contains("`svc`") && n.contains("created later"));
        assert!(!n.contains("send as"));
        let n = service_grant_notice(
            &caps(&["service-owner", "context-messaging-release"]),
            &caps(&["svc"]),
        )
        .unwrap();
        assert!(n.contains("send as"));
    }

    #[test]
    fn vti_ctx_043_the_notice_says_what_context_did_create_adds() {
        let caps = |c: &[&str]| c.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let n = service_grant_notice(
            &caps(&["service-owner", "context-did-create"]),
            &caps(&["svc"]),
        )
        .unwrap();
        assert!(n.contains("VTI-CTX-043"), "{n}");
        let without = service_grant_notice(&caps(&["service-owner"]), &caps(&["svc"])).unwrap();
        assert!(!without.contains("VTI-CTX-043"));
    }

    // ── format_capabilities ────────────────────────────────────────

    /// The regression this formatter exists for. An install whose agent
    /// credential had never been granted `persona-holder` printed no
    /// `Capabilities:` line at all, so `pnm acl get` looked like a tool that
    /// does not report capabilities rather than one reporting none — and the
    /// grant's absence was only discovered later, at the gate it was meant to
    /// open. Empty must render as *something*.
    #[test]
    fn test_empty_capabilities_still_render() {
        let rendered = format_capabilities("admin", &[]);
        assert!(
            !rendered.is_empty(),
            "an entry with no named capabilities must still print a line"
        );
        assert!(
            rendered.contains("none granted by name"),
            "empty must say it is empty, not go silent: {rendered}"
        );
        // And it must say what the entry *does* hold, so "none granted by
        // name" is not misread as "this DID can do nothing".
        assert!(
            rendered.contains("admin"),
            "empty must name the role that still applies: {rendered}"
        );
    }

    /// A capability name is echoed exactly as the VTA stored it, so an
    /// operator can compare it against the `--capabilities` they passed.
    #[test]
    fn test_granted_capabilities_are_echoed_verbatim() {
        assert_eq!(
            format_capabilities("admin", &["persona-holder".to_string()]),
            "persona-holder"
        );
        assert_eq!(
            format_capabilities(
                "reader",
                &["vault-read".to_string(), "persona-holder".to_string()]
            ),
            "vault-read, persona-holder"
        );
    }

    /// A name this build has never heard of must still be shown. `Capability`
    /// is `#[non_exhaustive]`, so a newer VTA can store one; dropping it here
    /// would hide a grant from the display used to look for grants.
    #[test]
    fn test_unrecognised_capability_is_not_dropped() {
        let rendered = format_capabilities("admin", &["capability-from-the-future".to_string()]);
        assert_eq!(rendered, "capability-from-the-future");
    }

    // ── format_contexts ────────────────────────────────────────────

    /// Empty means "every context" only for an admin. This test previously
    /// asserted `(unrestricted)` for an empty list regardless of role, which
    /// pinned the bug rather than the behaviour.
    #[test]
    fn test_format_contexts_empty_is_role_dependent() {
        assert_eq!(format_contexts("admin", &[]), "(unrestricted)");
        for role in ["reader", "initiator", "application"] {
            assert_eq!(
                format_contexts(role, &[]),
                "(none — acts nowhere)",
                "empty contexts must not read as unrestricted for role {role}"
            );
        }
    }

    /// The shape the `--approve-all` help text itself recommends: a reader
    /// with no contexts whose authority is entirely `approve_scope`. It acts
    /// nowhere, and the display must not suggest otherwise.
    #[test]
    fn test_least_privilege_approver_does_not_read_as_unrestricted() {
        let contexts: Vec<String> = vec![];
        assert_eq!(
            format_contexts("reader", &contexts),
            "(none — acts nowhere)"
        );
        assert_eq!(format_role("reader", &contexts), "reader");
        assert_eq!(
            format_approve_scope(false, &["openvtc".to_string()]).as_deref(),
            Some("contexts [openvtc]")
        );
    }

    #[test]
    fn test_format_approve_scope() {
        assert_eq!(
            format_approve_scope(true, &[]).as_deref(),
            Some("all contexts")
        );
        assert_eq!(
            format_approve_scope(false, &["openvtc".to_string()]).as_deref(),
            Some("contexts [openvtc]")
        );
        assert_eq!(
            format_approve_scope(false, &["a".to_string(), "b".to_string()]).as_deref(),
            Some("contexts [a, b]")
        );
        // Confers nothing ⇒ no line.
        assert_eq!(format_approve_scope(false, &[]), None);
    }

    #[test]
    fn test_format_contexts_single() {
        let ctx = vec!["vta".to_string()];
        assert_eq!(format_contexts("reader", &ctx), "vta");
    }

    #[test]
    fn test_format_contexts_multiple() {
        let ctx = vec!["vta".to_string(), "payments".to_string()];
        assert_eq!(format_contexts("reader", &ctx), "vta, payments");
    }

    // ── format_allowed_keys (#818) ─────────────────────────────────

    /// "No filter" and "no keys" are opposite grants; the display must never
    /// blur them (the same lesson as #746 one axis over).
    #[test]
    fn test_format_allowed_keys_distinguishes_absent_from_empty() {
        assert_eq!(format_allowed_keys(None), None, "no filter → no line");
        assert_eq!(
            format_allowed_keys(Some(&[])).as_deref(),
            Some("(none — may invoke the signing oracle on no keys)")
        );
        assert_eq!(
            format_allowed_keys(Some(&["k1".to_string(), "k2".to_string()])).as_deref(),
            Some("keys [k1, k2]")
        );
    }

    #[test]
    fn test_allowed_keys_from_flags() {
        // Neither flag → leave unchanged.
        assert_eq!(allowed_keys_from_flags(None, false), None);
        // Replace with exactly these ids.
        assert_eq!(
            allowed_keys_from_flags(Some(vec!["k1".into()]), false),
            Some(Some(vec!["k1".to_string()]))
        );
        // Clear the filter — its own flag, because an empty `--allowed-keys`
        // cannot mean both "no keys at all" and "no filter".
        assert_eq!(allowed_keys_from_flags(None, true), Some(None));
    }

    // ── format_role ────────────────────────────────────────────────

    #[test]
    fn test_format_role_admin_no_contexts_is_super_admin() {
        assert_eq!(format_role("admin", &[]), "super admin");
    }

    #[test]
    fn test_format_role_admin_with_contexts_stays_admin() {
        let ctx = vec!["vta".to_string()];
        assert_eq!(format_role("admin", &ctx), "admin");
    }

    #[test]
    fn test_format_role_initiator_unchanged() {
        assert_eq!(format_role("initiator", &[]), "initiator");
    }

    #[test]
    fn test_format_role_application_unchanged() {
        let ctx = vec!["app".to_string()];
        assert_eq!(format_role("application", &ctx), "application");
    }

    // ── validate_role ──────────────────────────────────────────────

    #[test]
    fn test_validate_role_admin_ok() {
        assert!(validate_role("admin").is_ok());
    }

    #[test]
    fn test_validate_role_initiator_ok() {
        assert!(validate_role("initiator").is_ok());
    }

    #[test]
    fn test_validate_role_application_ok() {
        assert!(validate_role("application").is_ok());
    }

    #[test]
    fn test_validate_role_reader_ok() {
        assert!(validate_role("reader").is_ok());
    }

    #[test]
    fn test_validate_role_unknown_fails() {
        let err = validate_role("superuser").unwrap_err();
        assert!(err.to_string().contains("invalid role 'superuser'"));
    }

    #[test]
    fn test_validate_role_empty_fails() {
        assert!(validate_role("").is_err());
    }
}

/// The `acl/update/0.3` payload that states everything `entry` (an `AclEntry`
/// 0.2, as `acl/show/0.3` answers) may do and changes none of it.
pub fn vouch_payload(
    entry: &serde_json::Value,
    reason: Option<&str>,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let mut payload = serde_json::Map::new();
    for name in ["subject", "act", "keys", "capabilities", "purposes"] {
        let stated = entry
            .get(name)
            .ok_or_else(|| format!("the VTA's answer does not state the entry's `{name}`"))?;
        payload.insert(name.into(), stated.clone());
    }
    // Absent confers nothing.
    for name in ["approve", "approveCapabilities"] {
        let none = || serde_json::json!({ "scope": "none" });
        payload.insert(name.into(), entry.get(name).cloned().unwrap_or_else(none));
    }
    if let Some(reason) = reason {
        payload.insert("reason".into(), reason.into());
    }
    Ok(payload.into())
}

/// What the caller vouches for: who made `entry`, whether that one still has an
/// entry (`maker_there`), and what `entry` may do.
pub fn vouch_notice(entry: &serde_json::Value, maker_there: bool) -> String {
    let member = |name: &str| match entry.get(name) {
        Some(serde_json::Value::String(s)) => s.clone(),
        Some(serde_json::Value::Null) | None => "(none)".to_string(),
        Some(other) => other.to_string(),
    };
    let maker = match entry.get("createdBy").and_then(|v| v.as_str()) {
        None => "(not stated by this VTA)".to_string(),
        Some(by) if !by.starts_with("did:") => format!("{by} (on the VTA's host)"),
        Some(by) if maker_there => {
            format!("{by}\n                (still has an entry, and stays its maker)")
        }
        Some(by) => format!("{by}\n                (no entry any more)"),
    };
    let rows = [
        ("Entry", member("subject")),
        ("Made by", maker),
        ("Role", member("role")),
        ("Acts in", member("act")),
        ("Keys", member("keys")),
        ("Capabilities", member("capabilities")),
        ("Approves in", member("approve")),
        ("Purposes", member("purposes")),
        ("Expires", member("expiresAt")),
    ];
    let mut out = String::from("You vouch for this entry as it stands:\n");
    for (name, value) in rows {
        out.push_str(&format!("  {name:<13} {value}\n"));
    }
    out.push_str(
        "You answer for it as if you had made it: an approval by it, or for it, then counts \
         where it would not now. Vouch only if you know whose it is.",
    );
    out
}

/// `pnm acl update --vouch`: state an entry as it stands, so that the caller
/// counts as its maker where that one is gone. Shows the entry and asks first.
pub async fn cmd_acl_vouch(
    client: &VtaClient,
    did: &str,
    reason: Option<&str>,
    yes: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    use vta_sdk::trust_tasks::{TASK_ACL_SHOW_0_3, TASK_ACL_UPDATE_0_3};
    let show = async |did: &str| {
        let ask = serde_json::json!({ "subject": did });
        client.dispatch_trust_task(TASK_ACL_SHOW_0_3, ask, 30).await
    };
    let shown = show(did).await?;
    let entry = shown
        .get("entry")
        .ok_or("the VTA answered without the entry")?;
    let payload = vouch_payload(entry, reason)?;
    let maker_there = match entry.get("createdBy").and_then(|v| v.as_str()) {
        Some(by) if by.starts_with("did:") => match show(by).await {
            Ok(_) => true,
            Err(e) if e.is_not_found() => false,
            Err(e) => return Err(e.into()),
        },
        _ => true,
    };
    eprintln!("{}", vouch_notice(entry, maker_there));
    if !crate::confirm::confirm_grant(&format!("vouch for {did}"), yes)? {
        eprintln!("Cancelled. Nothing was sent.");
        return Ok(());
    }
    let answer = client
        .dispatch_trust_task(TASK_ACL_UPDATE_0_3, payload, 30)
        .await?;
    // An update states neither of these.
    for name in ["role", "expiresAt"] {
        let (was, is) = (entry.get(name), answer["entry"].get(name));
        if was != is {
            return Err(format!(
                "the entry's {name} changed while you vouched for it, from {was:?} to {is:?}. \
                 Check it with `pnm acl get {did}`"
            )
            .into());
        }
    }
    println!("{did}: stated as it stands. Nothing it may do has changed.");
    println!(
        "If its maker is gone, you count as its maker while your own entry carries key-mint and \
         key-export."
    );
    Ok(())
}

#[cfg(test)]
mod vouch_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_notice_names_the_maker_and_what_the_entry_may_do() {
        let mut entry = json!({
            "subject": "did:key:zAgent", "role": "admin", "createdBy": "did:key:zMaker",
            "act": { "scope": "contexts", "contexts": ["team"] }, "keys": { "scope": "all" },
            "capabilities": { "scope": "ceiling" }, "purposes": { "scope": "any" },
        });
        let gone = vouch_notice(&entry, false);
        for part in [
            "zAgent",
            "zMaker",
            "no entry any more",
            "admin",
            "team",
            "ceiling",
        ] {
            assert!(gone.contains(part), "{part}: {gone}");
        }
        assert!(vouch_notice(&entry, true).contains("stays its maker"));
        entry["createdBy"] = json!("cli");
        assert!(vouch_notice(&entry, true).contains("on the VTA's host"));
        let stated = vouch_payload(&entry, None).unwrap();
        assert_eq!(stated["approve"], json!({ "scope": "none" }));
        assert!(stated.get("role").is_none());
        entry.as_object_mut().unwrap().remove("purposes");
        assert!(vouch_payload(&entry, None).is_err());
    }
}

/// The room scope `acl rooms` sets on an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RoomScope {
    /// Exactly these rooms; empty is no room at all.
    Only(Vec<String>),
    /// No limit: every room the entry's persona reach allows.
    Every,
}

/// What `acl rooms` changes on an entry. Each `None` leaves that part alone.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoomsChange {
    /// Replace the room scope.
    pub scope: Option<RoomScope>,
    /// An end time for every room in a [`RoomScope::Only`] scope: at it, the
    /// entry's reach into those rooms ends.
    pub until: Option<std::time::SystemTime>,
    /// Replace the cap on each presentation leaf's lifetime, in seconds:
    /// `Some(None)` clears it.
    pub leaf_lifetime_secs: Option<Option<u64>>,
}

/// Parse `--until`: an RFC 3339 instant, or a duration from now
/// (`30m`, `7d`, as `--expires` takes).
pub fn parse_until(s: &str) -> Result<std::time::SystemTime, Box<dyn std::error::Error>> {
    if let Ok(t) = affinidi_time::parse_rfc3339(s.trim()) {
        return Ok(t);
    }
    let secs = crate::duration::parse_duration_secs(s).map_err(|_| {
        format!("--until takes an RFC 3339 time (2026-12-14T00:00:00Z) or a duration (30m, 7d), found '{s}'")
    })?;
    // Too far is past what the request can carry (RFC 3339 ends at 9999) or
    // what this clock holds.
    affinidi_time::now()
        .checked_add(std::time::Duration::from_secs(secs))
        .filter(|t| vta_sdk::tt_time::rfc3339_secs(*t).is_ok())
        .ok_or_else(|| format!("--until '{s}' is too far in the future").into())
}

/// The `acl/update/0.3` payload for a [`RoomsChange`]: only `subject` and the
/// `ext` members it changes, so nothing else on the entry changes.
pub fn rooms_change_payload(
    did: &str,
    change: &RoomsChange,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    use vta_sdk::protocols::acl_management::entry::{
        PRESENTATION_LIFETIME_EXT_MEMBER, ROOMS_EXT_MEMBER, rooms_into_ext,
    };
    let mut ext = serde_json::Map::new();
    match (&change.scope, change.until) {
        (None, None) => {}
        (None, Some(_)) | (Some(RoomScope::Every), Some(_)) => {
            return Err("--until ends the rooms named with --rooms; name them".into());
        }
        (Some(RoomScope::Every), None) => {
            ext.insert(ROOMS_EXT_MEMBER.to_string(), serde_json::Value::Null);
        }
        (Some(RoomScope::Only(rooms)), until) => {
            let scope = rooms.iter().map(|r| (r.clone(), until)).collect();
            if let Some(serde_json::Value::Object(m)) = rooms_into_ext(None, Some(&scope)) {
                ext.extend(m);
            }
        }
    }
    match change.leaf_lifetime_secs {
        None => {}
        Some(None) => {
            ext.insert(
                PRESENTATION_LIFETIME_EXT_MEMBER.to_string(),
                serde_json::Value::Null,
            );
        }
        Some(Some(secs)) => {
            ext.insert(
                PRESENTATION_LIFETIME_EXT_MEMBER.to_string(),
                serde_json::Value::from(secs),
            );
        }
    }
    if ext.is_empty() {
        return Err(
            "nothing to change: name --rooms, --rooms-none, --rooms-all, \
                    --leaf-lifetime or --leaf-lifetime-none"
                .into(),
        );
    }
    Ok(serde_json::json!({ "subject": did, "ext": ext }))
}

/// `pnm acl rooms`: replace an entry's room scope (with an end time for its
/// rooms, if `--until` is given) and its presentation lifetime cap with
/// `acl/update/0.3`, carrying only `subject` and the `ext` members changed
/// (`org.openvtc.rooms`, `org.openvtc.presentation-lifetime-secs`), so nothing
/// else on the entry changes.
pub async fn cmd_acl_rooms(
    client: &VtaClient,
    did: &str,
    change: RoomsChange,
) -> Result<(), Box<dyn std::error::Error>> {
    let payload = rooms_change_payload(did, &change)?;
    client
        .dispatch_trust_task(vta_sdk::trust_tasks::TASK_ACL_UPDATE_0_3, payload, 30)
        .await?;
    let until = change
        .until
        .map(|t| format!(" until {}", crate::time_fmt::display_rfc3339_secs(t)))
        .unwrap_or_default();
    match change.scope {
        None => {}
        Some(RoomScope::Only(rooms)) if rooms.is_empty() => {
            println!("{did}: may present in no room");
        }
        Some(RoomScope::Only(rooms)) => {
            println!("{did}: may present only in {}{until}", rooms.join(", "))
        }
        Some(RoomScope::Every) => println!("{did}: room limit removed (every room)"),
    }
    match change.leaf_lifetime_secs {
        None => {}
        Some(None) => println!("{did}: presentation lifetime cap removed"),
        Some(Some(secs)) => println!("{did}: each presentation lives at most {secs}s"),
    }
    Ok(())
}

/// An entry's room scope for display: `None` when it names no list (every
/// room). Each room is shown with its end time, if it has one; a list this
/// build cannot read says so rather than reading as "every room".
pub fn format_rooms(entry: &AclEntryResponse) -> Option<String> {
    match entry.rooms() {
        Err(e) => Some(format!("(unreadable: {e})")),
        Ok(None) => None,
        Ok(Some(rooms)) if rooms.is_empty() => Some("(no room)".to_string()),
        Ok(Some(rooms)) => Some(
            rooms
                .iter()
                .map(|(room, until)| match until {
                    None => room.clone(),
                    Some(t) => format!(
                        "{room} (until {})",
                        crate::time_fmt::display_rfc3339_secs(*t)
                    ),
                })
                .collect::<Vec<_>>()
                .join(", "),
        ),
    }
}

/// An entry's presentation lifetime cap for display, if it has one.
pub fn format_leaf_lifetime(entry: &AclEntryResponse) -> Option<String> {
    match entry.presentation_lifetime_secs() {
        Err(e) => Some(format!("(unreadable: {e})")),
        Ok(None) => None,
        Ok(Some(secs)) => Some(format!("{secs}s")),
    }
}

#[cfg(test)]
mod rooms_tests {
    use super::*;

    fn entry(ext: serde_json::Value) -> AclEntryResponse {
        use vta_sdk::protocols::acl_management::v0_2;
        let mut wire = v0_2::AclEntry::new(
            "did:key:zAgent",
            "application",
            v0_2::AuthorityScope::Contexts {
                contexts: vec!["ctx".into()],
            },
            v0_2::KeyScope::All,
            v0_2::CapabilityScope::Ceiling,
        );
        wire.ext = Some(ext);
        serde_json::from_value(serde_json::to_value(&wire).unwrap()).unwrap()
    }

    #[test]
    fn show_reads_rooms_with_and_without_end_times() {
        let plain = entry(serde_json::json!({ "org.openvtc.rooms": ["did:key:zA"] }));
        assert_eq!(format_rooms(&plain).as_deref(), Some("did:key:zA"));
        assert_eq!(format_leaf_lifetime(&plain), None);

        let ended = entry(serde_json::json!({
            "org.openvtc.rooms": [
                "did:key:zA",
                { "roomId": "did:key:zB", "until": "2026-12-14T00:00:00Z" },
            ],
            "org.openvtc.presentation-lifetime-secs": 3600,
        }));
        assert_eq!(
            format_rooms(&ended).as_deref(),
            Some("did:key:zA, did:key:zB (until 2026-12-14T00:00:00Z)")
        );
        assert_eq!(format_leaf_lifetime(&ended).as_deref(), Some("3600s"));

        let every = entry(serde_json::json!({}));
        assert_eq!(format_rooms(&every), None);
        let none = entry(serde_json::json!({ "org.openvtc.rooms": [] }));
        assert_eq!(format_rooms(&none).as_deref(), Some("(no room)"));
    }

    #[test]
    fn parse_until_refuses_a_duration_too_long_to_represent() {
        assert!(parse_until("99999999999999w").is_err());
        assert!(parse_until(&format!("{}s", u64::MAX)).is_err());
        let t = parse_until("30m").unwrap();
        let ahead = t.duration_since(affinidi_time::now()).unwrap();
        assert!(ahead.as_secs() >= 29 * 60, "{ahead:?}");
        assert_eq!(
            parse_until("2026-12-14T00:00:00Z").unwrap(),
            affinidi_time::parse_rfc3339("2026-12-14T00:00:00Z").unwrap()
        );
        // Past the year 9999 no request can carry it.
        assert!(parse_until("999999999d").is_err());
    }

    #[test]
    fn rooms_change_payload_writes_objects_only_with_until() {
        let plain = RoomsChange {
            scope: Some(RoomScope::Only(vec!["did:key:zA".into()])),
            ..Default::default()
        };
        assert_eq!(
            rooms_change_payload("did:key:zAgent", &plain).unwrap(),
            serde_json::json!({ "subject": "did:key:zAgent",
                                "ext": { "org.openvtc.rooms": ["did:key:zA"] } })
        );
        let until = affinidi_time::parse_rfc3339("2026-12-14T00:00:00Z").unwrap();
        let ended = RoomsChange {
            scope: Some(RoomScope::Only(vec!["did:key:zA".into()])),
            until: Some(until),
            leaf_lifetime_secs: Some(Some(3600)),
        };
        assert_eq!(
            rooms_change_payload("did:key:zAgent", &ended).unwrap()["ext"],
            serde_json::json!({
                "org.openvtc.rooms": [{ "roomId": "did:key:zA", "until": "2026-12-14T00:00:00Z" }],
                "org.openvtc.presentation-lifetime-secs": 3600,
            })
        );
        let every_until = RoomsChange {
            scope: Some(RoomScope::Every),
            until: Some(until),
            ..Default::default()
        };
        assert!(rooms_change_payload("did:key:zAgent", &every_until).is_err());
        assert!(rooms_change_payload("did:key:zAgent", &RoomsChange::default()).is_err());
        let clear_cap = RoomsChange {
            leaf_lifetime_secs: Some(None),
            ..Default::default()
        };
        assert_eq!(
            rooms_change_payload("did:key:zAgent", &clear_cap).unwrap()["ext"],
            serde_json::json!({ "org.openvtc.presentation-lifetime-secs": null })
        );
    }

    fn suspended_entry() -> SuspendedAclEntry {
        serde_json::from_value(serde_json::json!({
            "subject": "did:key:zService",
            "role": "admin",
            "label": "mediator",
            "act": { "scope": "contexts", "contexts": ["mediator"] },
            "approve": { "scope": "contexts", "contexts": ["mediator", "wallet"] },
            "capabilities": { "scope": "listed", "grants": [
                { "capability": "key-export" },
                { "capability": "sign-attestation", "resource": "did:web:vta.example" },
            ] },
            "keys": { "scope": "all" },
            "expiresAt": "2027-06-01T00:00:00Z",
            "ext": { "org.example/later": { "limit": 3 } },
            "aLaterMember": ["x"],
            "version": 2,
            "suspension": {
                "departed": "did:key:zSetup",
                "cause": "removed",
                "suspendedAt": "2026-12-25T00:00:00Z",
                "withdrawAfter": "2027-01-24T00:00:00Z",
            },
        }))
        .unwrap()
    }

    /// Only a grant known to be in force is reported as one, and exits 0.
    #[test]
    fn a_grant_not_known_to_be_in_force_says_so() {
        use vta_sdk::error::VtaError;
        let read = |answer| Granted::from_answer("did:key:zService", answer);
        let none = VtaError::UnsupportedTaskType {
            type_uri: "acl/show/0.6".into(),
            served_versions: Vec::new(),
        };
        for in_force in [read(Ok(None)), read(Err(none))] {
            assert_eq!(in_force.heading("ACL entry"), "ACL entry created:");
            assert!(in_force.into_result().is_ok());
        }

        let suspended = read(Ok(Some(suspended_entry())));
        assert!(!suspended.heading("ACL entry").contains("created"));
        let error = suspended.into_result().unwrap_err().to_string();
        for part in ["zService", "zSetup", "removed", "2027-01-24"] {
            assert!(error.contains(part), "{error}");
        }
        assert!(error.contains(&reestablish_command("vta", "did:key:zService")));

        let unknown = read(Err(VtaError::Protocol("no answer".into())));
        assert!(!unknown.heading("ACL entry").contains("created"));
        let error = unknown.into_result().unwrap_err().to_string();
        assert!(error.contains("could not be checked"), "{error}");
        assert!(error.contains("no answer"), "{error}");
    }

    #[test]
    fn only_pnm_is_told_to_use_its_own_command() {
        assert_eq!(
            reestablish_command("pnm", "did:key:zService"),
            "`pnm acl re-establish did:key:zService`"
        );
        assert!(!reestablish_command("cnm", "did:key:zService").contains("acl re-"));
    }

    /// Each value of the entry is shown on one line, whatever characters it
    /// contains.
    #[test]
    fn each_value_of_a_suspended_entry_is_shown_on_one_line() {
        let value_of_lines = "first\nsecond\r\t\u{1b}[1m";
        let lines = describe_suspended(&suspended_entry()).lines().count();
        let mut e = suspended_entry();
        e.subject = value_of_lines.into();
        e.role = value_of_lines.into();
        e.label = Some(value_of_lines.into());
        e.act = serde_json::json!({ "scope": "contexts", "contexts": [value_of_lines] });
        e.suspension.departed = value_of_lines.into();
        e.suspension.cause = value_of_lines.into();
        e.suspension.withdraw_after = value_of_lines.into();
        for (_, other) in e.other.iter_mut() {
            *other = value_of_lines.into();
        }
        e.other.remove("aLaterMember");
        e.other
            .insert(format!("later{value_of_lines}"), value_of_lines.into());

        let shown = describe_suspended(&e);
        assert_eq!(shown.lines().count(), lines, "{shown}");
        assert!(
            shown.contains(r"Label:        first\nsecond\r\t"),
            "{shown}"
        );
        for c in ['\r', '\t', '\u{1b}'] {
            assert!(!shown.contains(c), "{c:?} in {shown:?}");
        }
        assert_eq!(suspended_grant_error(&e).lines().count(), 1);
    }

    /// Everything the entry confers is shown before it is re-established, a
    /// member this command does not know included.
    #[test]
    fn a_suspended_entry_is_shown_whole() {
        let shown = describe_suspended(&suspended_entry());
        for part in [
            "Role:         admin",
            "Contexts:     mediator\n",
            "Approves for: mediator, wallet",
            "Capabilities: key-export, sign-attestation for did:web:vta.example",
            "Keys:         all",
            "Purposes:     (not stated)",
            "Expires at:   2027-06-01T00:00:00Z",
            r#"ext:          {"org.example/later":{"limit":3}}"#,
            r#"aLaterMember: ["x"]"#,
            "did:key:zSetup (gone: removed)",
            "2027-01-24T00:00:00Z",
        ] {
            assert!(shown.contains(part), "{part}\n{shown}");
        }
    }
}
