use crate::render::shown;
use ratatui::layout::Constraint;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::Span;
use ratatui::widgets::{Cell, Row, Table};
use vta_sdk::prelude::*;
use vta_sdk::protocols::audit_management::list::{AuditEnvelope, ListAuditLogsResultBody};

use crate::display::{NameBook, book_from_acl, named_did_cell};
use crate::render::{
    BOLD, CYAN, DIM, GREEN, RED, RESET, YELLOW, is_full_display, print_full_entry_owned,
    print_full_list_title, print_widget,
};

/// Display audit logs with beautiful colored formatting.
pub async fn cmd_list_audit_logs(
    client: &VtaClient,
    params: &ListAuditLogsBody,
) -> Result<(), Box<dyn std::error::Error>> {
    let result = client.list_audit_logs(params).await?;

    if crate::render::is_json_output() {
        crate::render::print_json(&result)?;
        return Ok(());
    }

    if result.entries.is_empty() {
        println!("  No audit log entries found.");
        return Ok(());
    }

    // Audit rows carry only an actor DID — "who did this" is exactly the
    // question a log is read to answer, so it is worth one extra request to
    // put names on them. Best-effort: an operator may hold audit-read without
    // ACL-read, and a naming failure must never fail the command.
    let mut book = NameBook::new();
    if let Ok(acl) = client.list_acl(None).await {
        book_from_acl(&mut book, &acl.entries);
    }

    if is_full_display() {
        print_full_list_title("Audit Log", result.entries.len());
        for entry in &result.entries {
            let ts = format_recorded_at(&entry.recorded_at);
            let actor = entry.actor.as_deref().unwrap_or("—");
            let target = entry.target.as_deref().unwrap_or("—");
            let channel = detail_str(entry, "channel").unwrap_or_else(|| "—".to_string());
            let context = entry.context_id.as_deref().unwrap_or("—");
            let mut fields = vec![
                ("ID", entry.event_id.clone()),
                ("Timestamp", ts),
                ("Action", entry.action.clone()),
            ];
            if let Some(name) = book.name_of(actor) {
                fields.push(("Actor", name));
            }
            // Actor DID stays in full — an audit trail is evidence.
            fields.push(("Actor DID", actor.to_string()));
            fields.push(("Resource", target.to_string()));
            fields.push(("Channel", channel));
            fields.push(("Context", context.to_string()));
            fields.push((
                "Outcome",
                entry.outcome.clone().unwrap_or_else(|| "—".to_string()),
            ));
            if let Some(reason) = detail_str(entry, "reason") {
                fields.push(("Reason", reason));
            }
            print_full_entry_owned(&fields);
        }
        print_cursor_footer(&result);
        return Ok(());
    }

    println!("\n  {BOLD}Audit Log{RESET}\n");

    // Build table rows
    let rows: Vec<Row> = result
        .entries
        .iter()
        .map(|entry| {
            // Format timestamp in operator's local timezone.
            let ts = format_recorded_at(&entry.recorded_at);
            let outcome = entry.outcome.as_deref().unwrap_or("—");

            // Color the outcome
            let outcome_style = if outcome == "success" {
                Style::default().fg(Color::Green)
            } else if outcome.starts_with("denied") {
                Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Yellow)
            };

            // Color the action
            let action_style = if entry.action.starts_with("auth.") {
                Style::default().fg(Color::Cyan)
            } else if entry.action.starts_with("key.") || entry.action.starts_with("seed.") {
                Style::default().fg(Color::Magenta)
            } else if entry.action.starts_with("acl.") {
                Style::default().fg(Color::Yellow)
            } else if entry.action.starts_with("session.") {
                Style::default().fg(Color::Blue)
            } else {
                Style::default()
            };

            // Actor: the entry's name when we have one, else the shortened
            // DID. (The previous `&entry.actor[..29]` sliced on a byte
            // boundary and would panic on a multi-byte character.)
            let resource_display = entry.target.as_deref().unwrap_or("\u{2014}");

            Row::new(vec![
                Cell::from(Span::styled(ts, Style::default().fg(Color::DarkGray))),
                Cell::from(Span::styled(entry.action.clone(), action_style)),
                named_did_cell(&book, entry.actor.as_deref().unwrap_or("\u{2014}")),
                Cell::from(resource_display.to_string()),
                Cell::from(Span::styled(outcome.to_string(), outcome_style)),
            ])
        })
        .collect();

    let header = Row::new(vec![
        Cell::from(Span::styled(
            "Timestamp",
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )),
        Cell::from(Span::styled(
            "Action",
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )),
        Cell::from(Span::styled(
            "Actor",
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )),
        Cell::from(Span::styled(
            "Resource",
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )),
        Cell::from(Span::styled(
            "Outcome",
            Style::default()
                .fg(Color::White)
                .add_modifier(Modifier::BOLD),
        )),
    ]);

    let row_count = result.entries.len();

    // `Actor` holds DID strings that can run 50+ chars — use `Min` so
    // the column expands on wide terminals rather than cutting off at
    // a fixed 30 (operators still see the ellipsis-truncated DID on
    // narrow screens, and can use `--full-display` for full values).
    let table = Table::new(
        rows,
        [
            Constraint::Length(25), // Timestamp (local tz with offset)
            Constraint::Length(22), // Action
            Constraint::Min(30),    // Actor
            Constraint::Min(16),    // Resource
            Constraint::Length(20), // Outcome
        ],
    )
    .header(header)
    .column_spacing(2);

    let height = row_count as u16 + 2; // rows + header + spacing
    print_widget(table, height);

    print_cursor_footer(&result);

    Ok(())
}

/// Render `recordedAt` (RFC 3339 on the wire) in the operator's local
/// timezone, falling back to the raw string if it does not parse —
/// an audit row must still be readable when its timestamp is odd.
fn format_recorded_at(recorded_at: &str) -> String {
    match affinidi_time::parse_rfc3339(recorded_at) {
        Ok(at) => crate::duration::format_local_datetime(at),
        Err(_) => recorded_at.to_string(),
    }
}

/// Pull a string member out of the canonical `detail` object.
fn detail_str(entry: &AuditEnvelope, key: &str) -> Option<String> {
    entry
        .detail
        .get(key)
        .and_then(|v| v.as_str())
        .map(str::to_owned)
}

/// Print the continuation hint. Paging is by opaque cursor, so there
/// is no page count to show — the only thing an operator can act on is
/// whether another page exists and the token that fetches it.
fn print_cursor_footer(result: &ListAuditLogsResultBody) {
    if let Some(cursor) = &result.next_cursor {
        println!(
            "\n  {DIM}More entries \u{2014} fetch the next page with --cursor {cursor}{RESET}",
            cursor = shown(cursor)
        );
        println!("  {DIM}(keep the same filters; changing them invalidates the cursor){RESET}");
    }
}

/// Display the current audit retention period.
pub async fn cmd_get_retention(client: &VtaClient) -> Result<(), Box<dyn std::error::Error>> {
    let result = client.get_audit_retention().await?;
    // JSON under --json or off a terminal, like every read (#2588).
    if crate::render::is_json_output() {
        crate::render::print_json(&result)?;
        return Ok(());
    }
    println!("\n  {BOLD}Audit Retention{RESET}");
    println!(
        "  Retention period: {CYAN}{}{RESET} days",
        result.retention_days
    );
    println!();
    Ok(())
}

/// Verify the audit log's hash chain.
pub async fn cmd_verify_chain(client: &VtaClient) -> Result<(), Box<dyn std::error::Error>> {
    use vta_sdk::protocols::audit_management::verify::{VTA_EXT_KEY, VtaVerifyExt};

    let r = client.verify_audit_chain().await?;
    let ext: VtaVerifyExt = r
        .ext
        .as_ref()
        .and_then(|e| e.get(VTA_EXT_KEY).cloned())
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default();

    println!("\n  {BOLD}Audit Chain{RESET}");
    if r.verified {
        println!("  Status: {GREEN}\u{2713} verified{RESET}");
    } else {
        println!("  Status: {RED}\u{2717} BROKEN{RESET}");
    }
    println!("  Entries examined: {}", r.entries_examined);
    println!("  Entries verified: {}", r.entries_verified);
    if let Some(head) = &r.head {
        println!(
            "  Head:             {CYAN}{head}{RESET}",
            head = shown(head)
        );
    }

    if ext.resumed_from_prune {
        println!(
            "  Resumed from the retention watermark: {CYAN}{}{RESET} entries pruned",
            ext.pruned_entries
        );
        println!("    Those entries were not verified by this run and cannot be — they are");
        println!("    gone. What holds is that the survivors continue a chain that ran");
        println!("    through the watermark, which lives in the same store as the log.");
    }

    // Printed whatever their value, because zero is the interesting answer
    // and an operator who has to remember to ask has not been told.
    println!("  Rows before the chain opened: {}", ext.pre_chain_rows);
    if ext.unchained_after_open > 0 {
        println!(
            "  {RED}Rows after the chain opened that are not chained: {}{RESET}",
            ext.unchained_after_open
        );
        println!("    Everything written since the chain opened is chained, so these arrived");
        println!("    by another route. Treat them as an insertion until shown otherwise.");
    }
    if r.legacy_skipped > 0 {
        println!(
            "  {RED}Envelopes skipped by schema version: {}{RESET}",
            r.legacy_skipped
        );
        println!("    These were passed over rather than checked, so a forged one would pass");
        println!("    here untouched.");
    }

    if let Some(cp) = &ext.checkpoints {
        print_checkpoints(cp);
    }

    if let Some(b) = &r.chain_break {
        println!(
            "\n  {RED}Broke at entry {}{}: {}{RESET}",
            b.index,
            b.event_id
                .as_deref()
                .map(|id| format!(" ({})", shown(id)))
                .unwrap_or_default(),
            shown(&b.kind)
        );
        match b.kind.as_str() {
            "tamperedEntry" => {
                println!("  The entry's content was altered after it was written.")
            }
            "brokenLink" => {
                println!("  An entry was reordered, dropped, or inserted at this point.")
            }
            _ => {}
        }
    }
    println!();

    if r.verified && ext.unchained_after_open == 0 && r.legacy_skipped == 0 {
        Ok(())
    } else {
        // A findings-and-exit-zero report is one nobody wires an alert to.
        Err("audit chain verification reported findings".into())
    }
}

/// Update the audit retention period.
pub async fn cmd_update_retention(
    client: &VtaClient,
    days: u32,
) -> Result<(), Box<dyn std::error::Error>> {
    let result = client.update_audit_retention(days).await?;
    println!(
        "\n  {GREEN}\u{2713}{RESET} Audit retention updated to {CYAN}{}{RESET} days",
        result.retention_days
    );
    println!();
    Ok(())
}

/// The signed-checkpoint half of a verify: what a store-level adversary
/// cannot satisfy, so it is printed beside the chain whatever it says.
fn print_checkpoints(cp: &vta_sdk::protocols::audit_management::verify::CheckpointReport) {
    let (colour, mark) = match cp.status.as_str() {
        "consistent" => (GREEN, "\u{2713}"),
        "noCheckpoints" | "disabled" => (YELLOW, "-"),
        _ => (RED, "\u{2717}"),
    };
    println!(
        "  Signed checkpoints: {colour}{mark} {}{RESET} ({} verified)",
        shown(&cp.status),
        cp.verified_checkpoints
    );
    if let Some(n) = cp.attested_entries {
        println!("    Entries attested by the newest: {n}");
    }
    if let Some(n) = cp.unattested_entries {
        println!("    Entries since it (chain only):  {n}");
    }
    if let Some(at) = &cp.newest_checkpoint_at {
        println!("    Newest signed:                  {at}", at = shown(at));
    }
    if let Some(detail) = &cp.detail {
        println!("    {colour}{detail}{RESET}");
    }
}

#[cfg(test)]
mod tests {
    use super::format_recorded_at;

    /// chrono's `%Y-%m-%d %H:%M:%S %:z`, local (UTC in unit tests); a stamp that does not parse is shown as it came.
    #[test]
    fn recorded_at_keeps_chronos_layout() {
        assert_eq!(
            format_recorded_at("2026-07-01T09:15:00.123Z"),
            "2026-07-01 09:15:00 +00:00"
        );
        assert_eq!(format_recorded_at("not a time"), "not a time");
    }
}
