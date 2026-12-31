//! `pnm memory …` (and any CLI that adopts it) — CRUD over the VTA's
//! per-context agent memory (`spec/vta/memory/{put,delete,list}/0.2` and
//! `get/0.1`, #2115; the 0.1 versions are superseded).
//!
//! A per-context key/value store the hosted agent reads before it answers:
//! `plant` upserts an entry, `recall` lists (optionally one key), `forget`
//! deletes one, and `wipe` clears the whole context. Each maps onto one of
//! the SDK memory methods.
//!
//! Two server-side gates gate every operation, and both matter to what an
//! operator sees here:
//!
//! - **Capability** — `MemoryRead` for `list` and `get`, `MemoryWrite` for `put` and
//!   `delete` (`vta-service/src/trust_tasks/memory.rs`). `wipe` therefore
//!   needs both: it lists before it deletes. A `reader` holds only
//!   `MemoryRead`, so `plant` / `forget` / `wipe` are refused for that role.
//! - **Context access** — the isolation boundary. A caller can only touch
//!   memory in a context it is permitted to act in, so a context-A agent
//!   never reaches context-B memory.
//!
//! The context is never defaulted at this layer. A super-admin's access check
//! passes for *any* context id and the memory tasks do not require the context
//! to exist, so a guessed or mistyped id would read and write a context that
//! is not there — silently, and looking exactly like an empty one. The caller
//! names the context or there is no call.

use crate::render::shown;
use serde_json::json;
use vta_sdk::prelude::*;
use vta_sdk::protocols::memory::{MemoryItem, MemoryListResponse};
use vta_sdk::specs::vta::memory::{get::v0_2 as get_spec, list::v0_3 as list_spec};
use vta_sdk::untrusted_text::{sanitize_display, sanitize_display_bounded};

/// The page size `recall` and `wipe` ask for while reading a whole context.
const PAGE: u64 = 500;

/// One live item as `recall` and `wipe` use it: the 0.1 `{key, value}` the
/// `--json` contract has always printed, plus the version `wipe` conditions
/// its delete on.
#[derive(Debug)]
struct Item {
    key: String,
    value: String,
    version: u64,
}

use crate::render::{BOLD, CYAN, DIM, GREEN, RED, RESET, is_json_output, print_json};

/// `plant` → `vta/memory/put/0.2`, unconditional. Upserts `value` under
/// `(context, key)`; re-planting the same key overwrites the stored value.
pub async fn cmd_memory_plant(
    client: &VtaClient,
    context: &str,
    key: &str,
    value: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client
        .memory_put_versioned(context, key, value, None)
        .await?;
    if is_json_output() {
        print_json(&resp)?;
        return Ok(());
    }
    let version = resp.get("version").and_then(|v| v.as_u64()).unwrap_or(0);
    println!(
        "{GREEN}\u{2713}{RESET} Planted {BOLD}{key}{RESET} in context '{context}' (version {version}).",
        context = shown(context)
    );
    println!(
        "  {DIM}{}{RESET}",
        sanitize_display_bounded(value, MAX_VALUE_DISPLAY_CHARS)
    );
    Ok(())
}

/// `recall` → `vta/memory/get/0.2` for one key, or every page of
/// `vta/memory/list/0.3` for the whole context, for `purpose` — what the
/// caller will use what it reads for (VTI-ACL-103). `None` names none, which
/// the VTA serves under an entry stating `any` and records as unstated.
pub async fn cmd_memory_recall(
    client: &VtaClient,
    context: &str,
    key: Option<&str>,
    purpose: Option<&str>,
) -> Result<(), Box<dyn std::error::Error>> {
    let items = match key {
        Some(k) => get_item(client, context, k, purpose)
            .await?
            .into_iter()
            .collect(),
        None => list_items(client, context, purpose).await?,
    };

    if is_json_output() {
        // The 0.1 list shape stays the `--json` contract, so scripts written
        // against it keep working: `{ "items": [ { "key", "value" } ] }`.
        let items = items
            .into_iter()
            .map(|i| MemoryItem {
                key: i.key,
                value: i.value,
            })
            .collect();
        print_json(&MemoryListResponse { items })?;
        return Ok(());
    }

    if items.is_empty() {
        match key {
            Some(k) => println!(
                "No memory under '{k}' in context '{context}'.",
                context = shown(context)
            ),
            None => println!(
                "Context '{context}' has no memories.",
                context = shown(context)
            ),
        }
        return Ok(());
    }

    println!();
    println!(
        "{BOLD}Memory for context '{context}'{RESET}",
        context = shown(context)
    );
    println!();
    for item in &items {
        println!("{}", recall_line(&item.key, &item.value));
    }
    println!();
    Ok(())
}

/// How much of a memory value the human output shows. Values are free text a
/// context writer chose; `--json` carries the whole of it.
const MAX_VALUE_DISPLAY_CHARS: usize = 4096;

/// One line of `recall`'s human output. Key and value were written by whoever
/// holds MemoryWrite in the context, so control characters (ANSI/OSC escapes,
/// CR/LF) and bidi overrides are escaped and the length bounded (VTI-B030).
fn recall_line(key: &str, value: &str) -> String {
    format!(
        "  {CYAN}{}{RESET}  {}",
        sanitize_display(key),
        sanitize_display_bounded(value, MAX_VALUE_DISPLAY_CHARS)
    )
}

/// `delete` (hidden alias `forget`) → `vta/memory/delete/0.2` for one key.
///
/// 0.2 answers a key holding nothing with `existed: false` rather than an
/// error; `pnm` keeps failing on it, as it did on 0.1's `notFound`, so a
/// mistyped key is never reported as forgotten.
pub async fn cmd_memory_forget(
    client: &VtaClient,
    context: &str,
    key: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let resp = client.memory_delete_versioned(context, key, None).await?;
    if resp.get("existed").and_then(|v| v.as_bool()) != Some(true) {
        return Err(
            format!("no memory under '{key}' in context '{context}' — nothing to delete").into(),
        );
    }
    if is_json_output() {
        print_json(&resp)?;
        return Ok(());
    }
    println!(
        "{GREEN}\u{2713}{RESET} Deleted memory {BOLD}{key}{RESET} in context '{context}'.",
        context = shown(context)
    );
    Ok(())
}

/// `wipe` → list, then delete every key. There is no bulk-delete Trust Task,
/// so this is N round-trips and *not* atomic. Needs both memory capabilities —
/// `MemoryRead` for the list, `MemoryWrite` for the deletes.
///
/// Each delete is conditional on the version the list showed, so an item
/// another writer changed after the operator confirmed is not wiped with it:
/// the `versionConflict` stops the wipe and says where.
///
/// Items written *after* the list are wiped too: the context is re-listed
/// after each pass until it comes back empty, for at most [`WIPE_PASSES`]
/// passes. A context still holding items after the last one fails the wipe
/// and names them, so a concurrent writer is never hidden behind a success
/// line (VTI-B029).
///
/// The confirmation is where the operator consents to a destructive op;
/// `--yes` is the only thing allowed to stand in for it. `--json` selects an
/// output format, not consent — so with neither a prompt (JSON mode) nor
/// `--yes`, this refuses rather than proceeds. See [`wipe_guard`].
pub async fn cmd_memory_wipe(
    client: &VtaClient,
    context: &str,
    assume_yes: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let items = list_items(client, context, None).await?;

    if items.is_empty() {
        if is_json_output() {
            print_json(&json!({ "wiped": Vec::<String>::new() }))?;
        } else {
            println!(
                "{DIM}Context '{context}' is already empty — nothing to wipe.{RESET}",
                context = shown(context)
            );
        }
        return Ok(());
    }

    match wipe_guard(assume_yes, is_json_output()) {
        WipeGuard::RefuseJson => {
            return Err("`memory wipe` needs `--yes` in --json mode: there is no \
                        prompt to confirm to"
                .into());
        }
        WipeGuard::Confirm => {
            println!(
                "{RED}This wipes all {} in context '{context}'.{RESET}",
                count_memories(items.len()),
                context = shown(context)
            );
            let go = dialoguer::Confirm::new()
                .with_prompt("Wipe every memory in this context?")
                .default(false)
                .interact()?;
            if !go {
                println!("Cancelled — nothing was wiped.");
                return Ok(());
            }
        }
        WipeGuard::Proceed => {}
    }

    // Not atomic: on a mid-loop failure, name what did delete before surfacing
    // the error. Re-running `wipe` is safe and finishes the job — but only if
    // the operator can see where it stopped.
    //
    // Nor is the list a snapshot: an item written after it is not in it. So
    // after each pass the context is listed again and whatever arrived is
    // wiped too, until a list comes back empty — bounded, so a writer that
    // never stops cannot keep the wipe running forever. Anything still there
    // after the last pass is named and the wipe fails, rather than reporting
    // a context wiped that is not (VTI-B029).
    let mut wiped: Vec<String> = Vec::with_capacity(items.len());
    let mut pending = items;
    for pass in 1..=WIPE_PASSES {
        let attempted = wiped.len() + pending.len();
        for item in &pending {
            if let Err(e) = client
                .memory_delete_versioned(context, &item.key, Some(item.version))
                .await
            {
                return Err(format!(
                    "wiped {} of {} before failing on '{}': {e}",
                    wiped.len(),
                    attempted,
                    sanitize_display_bounded(&item.key, MAX_KEY_DISPLAY_CHARS),
                )
                .into());
            }
            wiped.push(item.key.clone());
        }
        pending = list_items(client, context, None).await?;
        if pending.is_empty() {
            break;
        }
        if pass == WIPE_PASSES {
            return Err(survivors_error(context, wiped.len(), &pending).into());
        }
    }

    if is_json_output() {
        print_json(&json!({ "wiped": wiped }))?;
        return Ok(());
    }
    println!(
        "{RED}\u{2713}{RESET} Wiped {} from context '{context}'.",
        count_memories(wiped.len()),
        context = shown(context)
    );
    Ok(())
}

/// Delete passes `wipe` makes before giving up on a context that keeps being
/// written to: the confirmed list, then re-lists for what arrived meanwhile.
const WIPE_PASSES: usize = 4;

/// How many surviving keys a failed `wipe` names; the count covers the rest.
const MAX_SURVIVORS_NAMED: usize = 10;

/// How much of one key an error message shows.
const MAX_KEY_DISPLAY_CHARS: usize = 128;

/// The error for a `wipe` that ended with items still in the context: written
/// by someone else while it ran, faster than it could delete them. Keys are
/// caller-written, so they are escaped and bounded (as `recall` does).
fn survivors_error(context: &str, wiped: usize, survivors: &[Item]) -> String {
    let mut named: Vec<String> = survivors
        .iter()
        .take(MAX_SURVIVORS_NAMED)
        .map(|i| {
            format!(
                "'{}'",
                sanitize_display_bounded(&i.key, MAX_KEY_DISPLAY_CHARS)
            )
        })
        .collect();
    if survivors.len() > MAX_SURVIVORS_NAMED {
        named.push(format!(
            "and {} more",
            survivors.len() - MAX_SURVIVORS_NAMED
        ));
    }
    format!(
        "wiped {} but context '{}' is not empty: {} written during the wipe survived \
         {WIPE_PASSES} passes: {}",
        count_memories(wiped),
        sanitize_display_bounded(context, MAX_KEY_DISPLAY_CHARS),
        count_memories(survivors.len()),
        named.join(", ")
    )
}

/// Every live item in a context, every page, typed-decoded. Decoding into the
/// generated response means a malformed page is an error, not a
/// silently-shortened list — which matters most for `wipe`, which derives
/// *what to delete* from it.
async fn list_items(
    client: &VtaClient,
    context: &str,
    purpose: Option<&str>,
) -> Result<Vec<Item>, Box<dyn std::error::Error>> {
    let mut items = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut query = serde_json::Map::new();
        query.insert("limit".into(), json!(PAGE));
        if let Some(c) = &cursor {
            query.insert("cursor".into(), json!(c));
        }
        let (page, next) =
            decode_page(client.memory_list_page_for(context, query, purpose).await?)?;
        items.extend(page);
        match next {
            Some(n) => cursor = Some(n),
            None => break,
        }
    }
    Ok(items)
}

/// One named item, or `None` when the key holds nothing.
#[allow(deprecated)] // get 0.2 is superseded by 0.3; pnm still sends 0.2 so older VTAs answer
async fn get_item(
    client: &VtaClient,
    context: &str,
    key: &str,
    purpose: Option<&str>,
) -> Result<Option<Item>, Box<dyn std::error::Error>> {
    let resp: get_spec::Response =
        serde_json::from_value(client.memory_get_for(context, &[key], purpose).await?)?;
    for record in resp.items {
        if let Some(item) = live_item(record)? {
            return Ok(Some(item));
        }
    }
    Ok(None)
}

/// Typed decode of one `vta/memory/list/0.3` page: its live items and the
/// cursor for the next. Factored out so the "malformed → error" contract is
/// unit-testable without a live VTA.
#[allow(deprecated)] // list 0.3 is superseded by 0.4; pnm still sends 0.3 so older VTAs answer
fn decode_page(resp: serde_json::Value) -> Result<(Vec<Item>, Option<String>), serde_json::Error> {
    let page: list_spec::Response = serde_json::from_value(resp)?;
    let items = page
        .items
        .into_iter()
        .map(live_item)
        .filter_map(Result::transpose)
        .collect::<Result<Vec<_>, _>>()?;
    Ok((items, page.next_cursor))
}

/// A live item from a generated record; a tombstone is `Ok(None)`.
///
/// A record that is not a tombstone but lacks its key, value or version is an
/// error, never `None` (VTI-B168). The schema makes `value` optional for
/// tombstones and metadata-only views, and neither caller asks for a
/// metadata-only view, so a live record without one is a server breaking its
/// contract. Dropping it would shorten the list `recall` prints and, worse, the
/// list `wipe` deletes from and then re-checks: the wipe would report the
/// context empty while the record survived.
fn live_item<R: serde::Serialize>(record: R) -> Result<Option<Item>, serde_json::Error> {
    // Read through JSON rather than the generated newtypes: the two response
    // modules each generate their own `MemoryRecord`, with the same shape.
    let v = serde_json::to_value(record)?;
    if v.get("deleted").and_then(|d| d.as_bool()) == Some(true) {
        return Ok(None);
    }
    let key = v.get("key").and_then(|k| k.as_str());
    let value = v.get("value").and_then(|x| x.as_str());
    let version = v.get("version").and_then(|n| n.as_u64());
    match (key, value, version) {
        (Some(key), Some(value), Some(version)) => Ok(Some(Item {
            key: key.to_string(),
            value: value.to_string(),
            version,
        })),
        _ => Err(<serde_json::Error as serde::de::Error>::custom(
            "a live memory record came back without its key, value or version; \
             refusing to drop it from the list",
        )),
    }
}

/// What `wipe` should do about the confirmation, given the two inputs that
/// decide it. Pulled out as a pure function because getting it wrong is
/// destructive (see the `--json` finding): `--yes` always proceeds; without
/// it, JSON mode has no one to prompt so it refuses, and otherwise we confirm.
#[derive(Debug, PartialEq, Eq)]
enum WipeGuard {
    Proceed,
    Confirm,
    RefuseJson,
}

fn wipe_guard(assume_yes: bool, json: bool) -> WipeGuard {
    match (assume_yes, json) {
        (true, _) => WipeGuard::Proceed,
        (false, true) => WipeGuard::RefuseJson,
        (false, false) => WipeGuard::Confirm,
    }
}

/// "1 memory" / "N memories" — count with the noun agreed.
fn count_memories(n: usize) -> String {
    if n == 1 {
        "1 memory".to_string()
    } else {
        format!("{n} memories")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// VTI-B030: a stored value cannot drive the operator's terminal.
    #[test]
    fn recall_line_escapes_stored_control_sequences() {
        let line = recall_line("k\u{202e}", "v\u{1b}]0;pwned\u{7}\nforged");
        let body = line
            .replace(&CYAN.to_string(), "")
            .replace(&RESET.to_string(), "");
        assert!(!body.chars().any(char::is_control), "{body:?}");
        assert!(!body.contains('\u{202e}'), "{body:?}");
        assert!(body.contains("\\nforged"), "{body:?}");
    }

    #[test]
    fn wipe_yes_always_proceeds() {
        // --yes is the operator saying "yes"; it overrides both other inputs.
        assert_eq!(wipe_guard(true, false), WipeGuard::Proceed);
        assert_eq!(wipe_guard(true, true), WipeGuard::Proceed);
    }

    #[test]
    fn wipe_json_without_yes_refuses() {
        // The core finding: an output-format flag is not consent, and there is
        // no prompt to answer — so refuse rather than delete unguarded.
        assert_eq!(wipe_guard(false, true), WipeGuard::RefuseJson);
    }

    #[test]
    fn wipe_interactive_without_yes_confirms() {
        assert_eq!(wipe_guard(false, false), WipeGuard::Confirm);
    }

    fn record(key: &str, value: &str, version: u64) -> serde_json::Value {
        json!({
            "contextId": "c", "key": key, "value": value, "version": version,
            "deleted": false, "updatedAt": "2026-11-09T00:00:00Z"
        })
    }

    #[test]
    fn decode_reads_a_page_its_cursor_and_skips_tombstones() {
        let v = json!({
            "items": [
                record("a", "1", 3),
                { "contextId": "c", "key": "gone", "version": 4, "deleted": true,
                  "updatedAt": "2026-11-09T00:00:00Z" },
                record("b", "2", 5),
            ],
            "nextCursor": "next",
            "highWatermark": 5
        });
        let (items, next) = decode_page(v).expect("well-formed page decodes");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].key, "a");
        assert_eq!(items[1].value, "2");
        assert_eq!(items[1].version, 5, "wipe conditions on this");
        assert_eq!(next.as_deref(), Some("next"));
    }

    #[test]
    fn decode_of_a_malformed_body_errors_rather_than_shortening() {
        // A non-string value must fail the whole decode — never be dropped,
        // which would make `wipe` under-count what it leaves behind.
        let v = json!({ "items": [ { "contextId": "c", "key": "a", "value": 7, "version": 1,
                                     "deleted": false, "updatedAt": "2026-11-09T00:00:00Z" } ],
                        "highWatermark": 1 });
        assert!(decode_page(v).is_err());
    }

    /// VTI-B168: a live record without a value fails the decode. Dropped, it
    /// would vanish from the list `wipe` deletes from and re-checks, and the
    /// wipe would report the context empty with the record still there.
    #[test]
    fn vti_b168_live_record_without_value_errors_rather_than_vanishing() {
        let v = json!({
            "items": [
                record("a", "1", 3),
                { "contextId": "c", "key": "b", "version": 4, "deleted": false,
                  "updatedAt": "2026-11-09T00:00:00Z" },
            ],
            "highWatermark": 4
        });
        assert!(decode_page(v).is_err());
    }

    /// VTI-B029: a wipe that could not empty the context names what survived,
    /// escaped and bounded, instead of reporting the context wiped.
    #[test]
    fn vti_b029_survivors_are_named_not_hidden() {
        let item = |key: &str| Item {
            key: key.into(),
            value: String::new(),
            version: 1,
        };
        let one = survivors_error("ctx", 3, &[item("late\x1b[2Jkey")]);
        assert!(one.contains("wiped 3 memories"), "{one}");
        assert!(one.contains("1 memory written during the wipe"), "{one}");
        assert!(!one.contains('\x1b'), "keys are escaped: {one}");

        let many: Vec<Item> = (0..13).map(|i| item(&format!("k{i}"))).collect();
        let msg = survivors_error("ctx", 0, &many);
        assert!(msg.contains("'k9'") && !msg.contains("'k10'"), "{msg}");
        assert!(msg.contains("and 3 more"), "{msg}");
    }

    #[test]
    fn count_memories_agrees_the_noun() {
        assert_eq!(count_memories(0), "0 memories");
        assert_eq!(count_memories(1), "1 memory");
        assert_eq!(count_memories(2), "2 memories");
    }
}
