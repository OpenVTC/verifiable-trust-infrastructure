//! `pnm hcp …` beyond the Management Client list: the person's governance of
//! their HCP context — grants, the audit log, the disclosure summary,
//! directives, standing rules, entry governance, export and import, and the
//! context sources (`hcp/*` 0.1, `hcp/disclosures/summary/0.2`,
//! `hcp/import/0.2`; docs/05-design-notes/hcp.md).
//!
//! Each command is sent as the Management Client: by an admin key on the
//! Management Client list, with no access token (the request proof
//! authenticates it). A thin wrapper: the VTA decides and refuses; this builds
//! the generated payload, prints the answer, and with `--json` prints the
//! response as the VTA sent it.
//!
//! An export holds the person's whole context, so it is written owner-only
//! and never printed to a terminal.

use crate::render::shown;
use std::path::Path;

use serde::de::DeserializeOwned;
use serde_json::{Map, Value, json};
use vta_sdk::client::TransferProgress;
use vta_sdk::prelude::*;

use crate::render::{BOLD, DIM, GREEN, RESET, YELLOW, is_json_output, print_json};

/// An import file larger than this goes in chunks (`hcp/import/initiate`):
/// one Trust Task document must fit the transport and the VTA's request cap.
pub const CHUNKED_IMPORT_ABOVE: u64 = 512 * 1024;

type CmdResult = Result<(), Box<dyn std::error::Error>>;

/// Parse `value` as the generated payload `P`, so a malformed argument is
/// refused here, naming the task, rather than by the VTA.
fn payload<P: DeserializeOwned>(task: &str, value: Value) -> Result<P, Box<dyn std::error::Error>> {
    serde_json::from_value(value).map_err(|e| format!("invalid {task} request: {e}").into())
}

/// Insert `key: value` only when `value` is `Some`: an unset option is absent
/// from a payload, never `null`.
fn put<T: Into<Value>>(obj: &mut Map<String, Value>, key: &str, value: Option<T>) {
    if let Some(v) = value {
        obj.insert(key.to_string(), v.into());
    }
}

/// Insert a non-empty list.
fn put_list(obj: &mut Map<String, Value>, key: &str, values: &[String]) {
    if !values.is_empty() {
        obj.insert(key.to_string(), json!(values));
    }
}

/// A member printed as text: a string as it is, an object by its `id`, else
/// compact JSON.
fn text(v: &Value) -> String {
    use crate::render::shown;
    match v {
        Value::String(s) => shown(s),
        Value::Null => "-".into(),
        Value::Object(o) => o
            .get("id")
            .and_then(Value::as_str)
            .map(shown)
            .unwrap_or_else(|| shown(&v.to_string())),
        Value::Array(a) => a.iter().map(text).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

/// Print the response as JSON under `--json`; answers whether it did.
fn print_json_if_requested<T: serde::Serialize>(
    response: &T,
) -> Result<bool, Box<dyn std::error::Error>> {
    if is_json_output() {
        print_json(response)?;
        return Ok(true);
    }
    Ok(false)
}

fn next_page(response: &Value, command: &str) {
    if let Some(cursor) = response["nextCursor"].as_str() {
        println!(
            "{DIM}More: {command} --cursor {cursor}{RESET}",
            cursor = shown(cursor)
        );
    }
}

// ── Grants ──────────────────────────────────────────────────────────

/// `grants list` → `hcp/grants/list/0.1`.
pub async fn cmd_grants_list(
    client: &VtaClient,
    status: Option<String>,
    limit: Option<u64>,
    cursor: Option<String>,
) -> CmdResult {
    let mut p = Map::new();
    put(&mut p, "status", status);
    put(&mut p, "limit", limit);
    put(&mut p, "cursor", cursor);
    let response = client
        .hcp_grants_list(&payload("hcp/grants/list", Value::Object(p))?)
        .await?;
    if print_json_if_requested(&response)? {
        return Ok(());
    }
    let response = serde_json::to_value(response)?;
    let grants = response["grants"].as_array().cloned().unwrap_or_default();
    if grants.is_empty() {
        println!("{DIM}No grants.{RESET}");
    }
    for g in &grants {
        println!(
            "{BOLD}{}{RESET} {} {DIM}{} · client {} · expires {}{RESET}",
            text(&g["grantId"]),
            text(&g["status"]),
            text(&g["grantType"]),
            text(&g["client"]),
            text(&g["expiresAt"]),
        );
    }
    next_page(&response, "pnm hcp grants list");
    Ok(())
}

/// `grants revoke <grant-id>` → `hcp/grants/revoke/0.1`. A repeat revoke
/// succeeds.
pub async fn cmd_grants_revoke(client: &VtaClient, grant_id: &str) -> CmdResult {
    let response = client
        .hcp_grants_revoke(&payload(
            "hcp/grants/revoke",
            json!({ "grantId": grant_id }),
        )?)
        .await?;
    if print_json_if_requested(&response)? {
        return Ok(());
    }
    println!("{GREEN}Revoked{RESET} {grant_id}");
    Ok(())
}

// ── Audit and disclosures ───────────────────────────────────────────

/// The filters `audit` and `disclosures` share.
#[derive(Debug, Clone, Default)]
pub struct ReadFilter {
    /// Only this HCP category.
    pub category: Option<String>,
    /// Only this HCP Client, by its client identifier.
    pub client: Option<String>,
    /// At or after this instant (RFC 3339).
    pub from: Option<String>,
    /// At or before this instant (RFC 3339).
    pub to: Option<String>,
    /// Page size.
    pub limit: Option<u64>,
    /// Continuation from a previous page.
    pub cursor: Option<String>,
}

impl ReadFilter {
    fn into_map(self) -> Map<String, Value> {
        let mut p = Map::new();
        put(&mut p, "category", self.category);
        put(&mut p, "client", self.client);
        put(&mut p, "from", self.from);
        put(&mut p, "to", self.to);
        put(&mut p, "limit", self.limit);
        put(&mut p, "cursor", self.cursor);
        p
    }
}

/// `audit` → `hcp/audit/read/0.1`.
pub async fn cmd_audit_read(
    client: &VtaClient,
    filter: ReadFilter,
    event_type: Option<String>,
) -> CmdResult {
    let mut p = filter.into_map();
    put(&mut p, "eventType", event_type);
    let response = client
        .hcp_audit_read(&payload("hcp/audit/read", Value::Object(p))?)
        .await?;
    if print_json_if_requested(&response)? {
        return Ok(());
    }
    let response = serde_json::to_value(response)?;
    let events = response["events"].as_array().cloned().unwrap_or_default();
    if events.is_empty() {
        println!("{DIM}No events.{RESET}");
    }
    for e in &events {
        let mut line = format!(
            "{} {BOLD}{}{RESET}",
            text(&e["timestamp"]),
            text(&e["eventType"])
        );
        if !e["grantId"].is_null() {
            line.push_str(&format!(" {DIM}grant {}{RESET}", text(&e["grantId"])));
        }
        if !e["entryId"].is_null() {
            line.push_str(&format!(" {DIM}entry {}{RESET}", text(&e["entryId"])));
        }
        if !e["purpose"].is_null() {
            line.push_str(&format!(" {DIM}for {}{RESET}", text(&e["purpose"])));
        }
        println!("{line}");
    }
    next_page(&response, "pnm hcp audit");
    Ok(())
}

/// `disclosures` → `hcp/disclosures/summary/0.2`.
pub async fn cmd_disclosures_summary(client: &VtaClient, filter: ReadFilter) -> CmdResult {
    let response = client
        .hcp_disclosures_summary(&payload(
            "hcp/disclosures/summary",
            Value::Object(filter.into_map()),
        )?)
        .await?;
    if print_json_if_requested(&response)? {
        return Ok(());
    }
    let response = serde_json::to_value(response)?;
    let clients = response["clients"].as_array().cloned().unwrap_or_default();
    if clients.is_empty() {
        println!("{DIM}Nothing disclosed.{RESET}");
    }
    for c in &clients {
        println!(
            "{BOLD}{}{RESET} {DIM}{} retrieval(s) · categories {} · {} – {}{RESET}",
            text(&c["client"]),
            text(&c["retrievals"]),
            text(&c["categories"]),
            text(&c["firstAt"]),
            text(&c["lastAt"]),
        );
        if let Some(until) = c["usableUntil"].as_str() {
            println!("  {DIM}usable until {until}{RESET}");
        }
    }
    next_page(&response, "pnm hcp disclosures");
    Ok(())
}

// ── Directives and rules ────────────────────────────────────────────

/// `directives list` → `hcp/directives/list/0.1`.
pub async fn cmd_directives_list(client: &VtaClient) -> CmdResult {
    let response = client
        .hcp_directives_list(&payload("hcp/directives/list", json!({}))?)
        .await?;
    if print_json_if_requested(&response)? {
        return Ok(());
    }
    let response = serde_json::to_value(response)?;
    let list = response["directives"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    if list.is_empty() {
        println!("{DIM}No directives.{RESET}");
    }
    for d in &list {
        println!(
            "{BOLD}{}{RESET} {} {} {DIM}\"{}\"{RESET}",
            text(&d["directiveId"]),
            text(&d["effect"]),
            text(&d["action"]),
            text(&d["text"]),
        );
    }
    Ok(())
}

/// `directives remove <id>` → `hcp/directives/remove/0.1`.
pub async fn cmd_directives_remove(client: &VtaClient, directive_id: &str) -> CmdResult {
    let request = payload(
        "hcp/directives/remove",
        json!({ "directiveId": directive_id }),
    )?;
    let response = client
        .idempotent(|| client.hcp_directives_remove(&request))
        .await?;
    if print_json_if_requested(&response)? {
        return Ok(());
    }
    println!("{GREEN}Removed{RESET} {directive_id}");
    Ok(())
}

/// `rules set` → `hcp/rules/set/0.1`.
pub async fn cmd_rules_set(
    client: &VtaClient,
    operators: &[String],
    categories: &[String],
    requires: &[String],
) -> CmdResult {
    let mut p = Map::new();
    put_list(&mut p, "operators", operators);
    put_list(&mut p, "categories", categories);
    put_list(&mut p, "requires", requires);
    let request = payload("hcp/rules/set", Value::Object(p))?;
    let response = client.idempotent(|| client.hcp_rules_set(&request)).await?;
    if print_json_if_requested(&response)? {
        return Ok(());
    }
    let response = serde_json::to_value(response)?;
    println!(
        "{GREEN}Rule set{RESET} {}",
        text(&response["rule"]["ruleId"])
    );
    Ok(())
}

/// `rules list` → `hcp/rules/list/0.1`.
pub async fn cmd_rules_list(client: &VtaClient) -> CmdResult {
    let response = client
        .hcp_rules_list(&payload("hcp/rules/list", json!({}))?)
        .await?;
    if print_json_if_requested(&response)? {
        return Ok(());
    }
    let response = serde_json::to_value(response)?;
    let rules = response["rules"].as_array().cloned().unwrap_or_default();
    if rules.is_empty() {
        println!("{DIM}No standing rules.{RESET}");
    }
    for r in &rules {
        let or_all = |v: &Value| {
            if v.is_null() {
                "all".to_string()
            } else {
                text(v)
            }
        };
        println!(
            "{BOLD}{}{RESET} {} {DIM}operators {} · categories {}{RESET}",
            text(&r["ruleId"]),
            text(&r["effect"]),
            or_all(&r["operators"]),
            or_all(&r["categories"]),
        );
        if !r["requires"].is_null() {
            println!(
                "  {DIM}unless the client claims {}{RESET}",
                text(&r["requires"])
            );
        }
    }
    Ok(())
}

/// `rules remove <id>` → `hcp/rules/remove/0.1`.
pub async fn cmd_rules_remove(client: &VtaClient, rule_id: &str) -> CmdResult {
    let request = payload("hcp/rules/remove", json!({ "ruleId": rule_id }))?;
    let response = client
        .idempotent(|| client.hcp_rules_remove(&request))
        .await?;
    if print_json_if_requested(&response)? {
        return Ok(());
    }
    println!("{GREEN}Removed{RESET} {rule_id}");
    Ok(())
}

// ── Entry governance ────────────────────────────────────────────────

/// One governance change to an entry.
#[derive(Debug, Clone)]
pub enum EntryChange {
    /// Erase the entry and every version (`hcp/entries/hard-delete/0.1`).
    HardDelete,
    /// Confirm, or with `reject`, reject the current version
    /// (`hcp/entries/confirm/0.1`).
    Confirm {
        /// The version confirmed (still current).
        version: u64,
        /// Reject instead of confirm.
        reject: bool,
    },
    /// Replace the categories whole (`hcp/entries/set-categories/0.1`).
    SetCategories {
        /// The version changed (still current).
        version: u64,
        /// The new categories, one or more.
        categories: Vec<String>,
    },
    /// Set the permitted purposes; empty lifts the limit
    /// (`hcp/entries/restrict-purposes/0.1`).
    RestrictPurposes {
        /// The version changed (still current).
        version: u64,
        /// The purposes the entry may be used for.
        purposes: Vec<String>,
    },
}

/// `entries hard-delete|confirm|set-categories|restrict-purposes <id>`.
pub async fn cmd_entry_change(
    client: &VtaClient,
    entry_id: &str,
    change: EntryChange,
) -> CmdResult {
    let response: Value = match change {
        EntryChange::HardDelete => {
            let p = payload("hcp/entries/hard-delete", json!({ "entryId": entry_id }))?;
            serde_json::to_value(
                client
                    .idempotent(|| client.hcp_entries_hard_delete(&p))
                    .await?,
            )?
        }
        EntryChange::Confirm { version, reject } => {
            let p = payload(
                "hcp/entries/confirm",
                json!({
                    "entryId": entry_id,
                    "expectedVersion": version,
                    "disposition": if reject { "rejected" } else { "confirmed" },
                }),
            )?;
            serde_json::to_value(client.idempotent(|| client.hcp_entries_confirm(&p)).await?)?
        }
        EntryChange::SetCategories {
            version,
            categories,
        } => {
            let p = payload(
                "hcp/entries/set-categories",
                json!({ "entryId": entry_id, "expectedVersion": version, "categories": categories }),
            )?;
            serde_json::to_value(
                client
                    .idempotent(|| client.hcp_entries_set_categories(&p))
                    .await?,
            )?
        }
        EntryChange::RestrictPurposes { version, purposes } => {
            let mut m = Map::new();
            m.insert("entryId".into(), json!(entry_id));
            m.insert("expectedVersion".into(), json!(version));
            put_list(&mut m, "permittedPurposes", &purposes);
            let p = payload("hcp/entries/restrict-purposes", Value::Object(m))?;
            serde_json::to_value(
                client
                    .idempotent(|| client.hcp_entries_restrict_purposes(&p))
                    .await?,
            )?
        }
    };
    if print_json_if_requested(&response)? {
        return Ok(());
    }
    if response["hardDeleted"].as_bool() == Some(true) {
        println!("{GREEN}Erased{RESET} {entry_id} and every version of it");
        return Ok(());
    }
    let entry = &response["entry"];
    println!(
        "{GREEN}Updated{RESET} {} {DIM}version {} · categories {}{RESET}",
        text(&entry["id"]),
        text(&entry["record"]["version"]),
        text(&entry["classification"]["categories"]),
    );
    Ok(())
}

// ── Export and import ───────────────────────────────────────────────

/// What `export` asks for (HCP 5.4.1's options).
#[derive(Debug, Clone, Copy, Default)]
pub struct ExportOptions {
    /// Superseded versions too.
    pub include_versions: bool,
    /// The audit log too.
    pub include_audit: bool,
    /// Omit deleted entries.
    pub exclude_deleted: bool,
    /// Go straight to the chunked transfer.
    pub chunked: bool,
}

impl ExportOptions {
    fn payload(self) -> Map<String, Value> {
        let mut p = Map::new();
        put(
            &mut p,
            "includeVersions",
            self.include_versions.then_some(true),
        );
        put(&mut p, "includeAudit", self.include_audit.then_some(true));
        put(
            &mut p,
            "excludeDeleted",
            self.exclude_deleted.then_some(true),
        );
        p
    }
}

/// `export --out <file>` → `hcp/export/0.1`, or, when the VTA answers
/// `hcp/export:tooLarge` (or `--chunked`), the chunked
/// `hcp/export/initiate/0.1` transfer. The export document is written
/// owner-only to `out`.
pub async fn cmd_export(client: &VtaClient, out: &Path, options: ExportOptions) -> CmdResult {
    let mut chunked = options.chunked;
    let mut document: Option<Value> = None;
    if !chunked {
        let request = payload("hcp/export", Value::Object(options.payload()))?;
        match client.idempotent(|| client.hcp_export(&request)).await {
            Ok(response) => document = Some(serde_json::to_value(response)?["export"].take()),
            Err(e) if e.rejection_code() == Some("hcp/export:tooLarge") => chunked = true,
            Err(e) => return Err(e.into()),
        }
    }
    let bytes = match document {
        Some(doc) => serde_json::to_vec_pretty(&doc)?,
        None => {
            let request = payload("hcp/export/initiate", Value::Object(options.payload()))?;
            let mut progress = |p: TransferProgress| {
                if !is_json_output() {
                    crate::render::write_stderr(&format!(
                        "\r{DIM}chunk {}/{}{RESET}",
                        p.chunks_done, p.chunks_total
                    ));
                }
            };
            let bytes = client.hcp_export_chunked(&request, &mut progress).await?;
            if !is_json_output() {
                eprintln!();
            }
            bytes
        }
    };
    crate::secure_file::write_secret_file(out, &bytes)?;
    let summary = json!({
        "file": out.display().to_string(),
        "bytes": bytes.len(),
        "chunked": chunked,
    });
    if print_json_if_requested(&summary)? {
        return Ok(());
    }
    println!(
        "{GREEN}Exported{RESET} {} bytes to {} {DIM}(owner-only{}){RESET}",
        bytes.len(),
        out.display(),
        if chunked { ", in chunks" } else { "" }
    );
    Ok(())
}

/// `import --file <file> [--dry-run]` → `hcp/import/0.2`, or, for a file
/// above [`CHUNKED_IMPORT_ABOVE`] (or `--chunked`), the chunked
/// `hcp/import/initiate/0.1` transfer.
pub async fn cmd_import(
    client: &VtaClient,
    file: &Path,
    dry_run: bool,
    force_chunked: bool,
) -> CmdResult {
    let bytes = std::fs::read(file)?;
    let export: Value = serde_json::from_slice(&bytes)
        .map_err(|e| format!("{} is not an HCP export (JSON): {e}", file.display()))?;
    let chunked = force_chunked || bytes.len() as u64 > CHUNKED_IMPORT_ABOVE;
    let response = if chunked {
        let mut progress = |p: TransferProgress| {
            if !is_json_output() {
                crate::render::write_stderr(&format!(
                    "\r{DIM}chunk {}/{}{RESET}",
                    p.chunks_done, p.chunks_total
                ));
            }
        };
        let r = client
            .hcp_import_chunked(&bytes, dry_run, None, &mut progress)
            .await?;
        if !is_json_output() {
            eprintln!();
        }
        r
    } else {
        let mut p = Map::new();
        p.insert("export".into(), export);
        put(&mut p, "dryRun", dry_run.then_some(true));
        let request = payload("hcp/import", Value::Object(p))?;
        client.idempotent(|| client.hcp_import(&request)).await?
    };
    if print_json_if_requested(&response)? {
        return Ok(());
    }
    let response = serde_json::to_value(response)?;
    if !response["completion"].is_null() {
        println!("{GREEN}Import committed{RESET} {DIM}(its result was withheld){RESET}");
        return Ok(());
    }
    let outcomes = response["outcomes"].as_array().cloned().unwrap_or_default();
    let mut counts = std::collections::BTreeMap::<String, usize>::new();
    for o in &outcomes {
        *counts.entry(text(&o["outcome"])).or_default() += 1;
    }
    let verb = if dry_run { "Would import" } else { "Imported" };
    let tally: Vec<String> = counts.iter().map(|(k, n)| format!("{n} {k}")).collect();
    println!(
        "{GREEN}{verb}{RESET} {} entr{} {DIM}({}){RESET}",
        outcomes.len(),
        if outcomes.len() == 1 { "y" } else { "ies" },
        shown(&tally.join(", "))
    );
    for o in outcomes.iter().filter(|o| !o["reason"].is_null()) {
        println!(
            "  {YELLOW}{}{RESET} {} {DIM}{}{RESET}",
            text(&o["outcome"]),
            text(&o["id"]),
            text(&o["reason"])
        );
    }
    Ok(())
}

// ── Context sources ─────────────────────────────────────────────────

/// `context-sources get` → `hcp/context-sources/get/0.1`.
pub async fn cmd_context_sources_get(client: &VtaClient) -> CmdResult {
    let response = client
        .hcp_context_sources_get(&payload("hcp/context-sources/get", json!({}))?)
        .await?;
    if print_json_if_requested(&response)? {
        return Ok(());
    }
    print_sources(&serde_json::to_value(response)?);
    Ok(())
}

/// `context-sources set` → `hcp/context-sources/set/0.1`, replacing the
/// setting whole; `context = None` clears it.
pub async fn cmd_context_sources_set(
    client: &VtaClient,
    context: Option<String>,
    default_category: Option<String>,
    maps: &[String],
    excluded: &[String],
) -> CmdResult {
    let sources = match context {
        None => json!([]),
        Some(context) => {
            let default_category =
                default_category.ok_or("--default-category is required with --context")?;
            let mut prefixes = Vec::new();
            for m in maps {
                let (prefix, category) = m
                    .rsplit_once('=')
                    .ok_or_else(|| format!("--map takes PREFIX=CATEGORY, got `{m}`"))?;
                prefixes.push(json!({ "prefix": prefix, "category": category }));
            }
            let mut source = Map::new();
            source.insert("contextId".into(), json!(context));
            source.insert("defaultCategory".into(), json!(default_category));
            source.insert("prefixes".into(), json!(prefixes));
            put_list(&mut source, "excludedPrefixes", excluded);
            json!([source])
        }
    };
    let request = payload("hcp/context-sources/set", json!({ "sources": sources }))?;
    let response = client
        .idempotent(|| client.hcp_context_sources_set(&request))
        .await?;
    if print_json_if_requested(&response)? {
        return Ok(());
    }
    let response = serde_json::to_value(response)?;
    if response["changed"].as_bool() == Some(false) {
        println!("{DIM}Nothing changed.{RESET}");
    }
    if let Some(previous) = response["previous"].as_array().filter(|p| !p.is_empty()) {
        println!(
            "{DIM}No longer HCP context (nothing deleted): {}{RESET}",
            text(&Value::Array(previous.clone()))
        );
    }
    print_sources(&response);
    Ok(())
}

fn print_sources(response: &Value) {
    let sources = response["sources"].as_array().cloned().unwrap_or_default();
    if sources.is_empty() {
        println!("{DIM}No context is the person's HCP context.{RESET}");
    }
    for s in &sources {
        println!(
            "{BOLD}{}{RESET} {DIM}default category {}{RESET}",
            text(&s["contextId"]),
            text(&s["defaultCategory"])
        );
        for m in s["prefixes"].as_array().into_iter().flatten() {
            println!("  {} → {}", text(&m["prefix"]), text(&m["category"]));
        }
        if let Some(ex) = s["excludedPrefixes"].as_array().filter(|e| !e.is_empty()) {
            println!(
                "  {DIM}excluded: {}{RESET}",
                text(&Value::Array(ex.clone()))
            );
        }
    }
    if let Some(ex) = response["providerExcludedPrefixes"]
        .as_array()
        .filter(|e| !e.is_empty())
    {
        println!(
            "{DIM}Always excluded by the VTA: {}{RESET}",
            text(&Value::Array(ex.clone()))
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vta_sdk::specs::hcp;

    /// An unset option is absent, never `null`, and each built payload is
    /// its task's generated type.
    #[test]
    fn built_payloads_are_their_generated_types() {
        let filter = ReadFilter {
            client: Some("did:example:c".into()),
            limit: Some(5),
            ..Default::default()
        };
        let map = filter.into_map();
        assert_eq!(map.len(), 2);
        let _: hcp::audit::read::v0_1::Payload =
            payload("hcp/audit/read", Value::Object(map)).unwrap();

        let export = ExportOptions {
            include_audit: true,
            ..Default::default()
        }
        .payload();
        assert_eq!(
            Value::Object(export.clone()),
            json!({ "includeAudit": true })
        );
        let _: hcp::export::initiate::v0_1::Payload =
            payload("hcp/export/initiate", Value::Object(export)).unwrap();

        let mut rule = Map::new();
        put_list(&mut rule, "operators", &["example.org".to_string()]);
        put_list(&mut rule, "categories", &[]);
        assert_eq!(
            Value::Object(rule.clone()),
            json!({ "operators": ["example.org"] })
        );
        let _: hcp::rules::set::v0_1::Payload =
            payload("hcp/rules/set", Value::Object(rule)).unwrap();
    }

    /// A malformed argument is refused before anything is sent, naming the
    /// task.
    #[test]
    fn a_malformed_argument_is_refused_locally() {
        let err = payload::<hcp::grants::list::v0_1::Payload>(
            "hcp/grants/list",
            json!({ "status": "lapsed" }),
        )
        .unwrap_err();
        assert!(err.to_string().contains("hcp/grants/list"), "{err}");
    }

    #[test]
    fn text_reads_ids_and_lists() {
        assert_eq!(
            text(&json!({ "id": "did:example:x", "name": "X" })),
            "did:example:x"
        );
        assert_eq!(text(&json!(["a", "b"])), "a, b");
        assert_eq!(text(&Value::Null), "-");
    }
}
