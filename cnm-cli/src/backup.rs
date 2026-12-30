//! `cnm backup …` — encrypted full-state backup / restore of the VTC
//! community.
//!
//! Mirrors `pnm backup` but targets the VTC, whose backup is a `vtc-backup-v1`
//! envelope. The CLI treats the envelope as **opaque JSON** — it never needs the typed
//! struct, just save/load/forward — so this stays decoupled from the
//! vtc-service crate.
//!
//! Backup is super-admin, and it moves only over a channel confidential
//! end-to-end: the VTC refuses it over REST, where the password and the bundle
//! would exist in plaintext wherever TLS terminates. So it opens a TSP or
//! DIDComm session to the VTC itself ([`crate::vtc::connect_end_to_end`]) —
//! with the VTC's DID as the audience, as [`crate::vtc`] explains — rather than
//! riding the profile's VTA session.

use std::path::{Path, PathBuf};

use serde_json::Value;
use vta_cli_common::confirm::confirm_destructive;
use vta_cli_common::render::{DIM, GREEN, RED, RESET, bin_name};
use vta_cli_common::secret_input::backup_password;
use vta_cli_common::secure_file;
use vta_sdk::protocols::backup_management::{MIN_BACKUP_PASSWORD_LEN, validate_backup_password};
use vta_sdk::untrusted_text::sanitize_display;

use crate::vtc::{self, Connected, VtcTarget};

/// An operator error for a failed backup call.
fn backup_error(vtc: &Connected, err: vtc_client::VtcError) -> Box<dyn std::error::Error> {
    if let Some((code, message)) = vtc_client::git_ns::task_error(&err) {
        return format!(
            "the VTC refused the backup request ({}): {}",
            sanitize_display(&code),
            sanitize_display(&message)
        )
        .into();
    }
    vtc::super_admin_call_error("VTC backup request", err, &vtc.client_did, bin_name()).into()
}

/// The environment variable a scheduled backup reads its password from.
const PASSWORD_ENV: &str = "CNM_BACKUP_PASSWORD";

/// A string field of a backup envelope, made safe to print: the file may have
/// come from someone else, so its text is untrusted (control characters and
/// bidi overrides escaped, length bounded).
fn str_field(v: &Value, key: &str) -> String {
    sanitize_display(v.get(key).and_then(Value::as_str).unwrap_or("(none)"))
}

pub(crate) async fn cmd_export(
    keyring_key: &str,
    target: &VtcTarget,
    include_audit: bool,
    output: Option<PathBuf>,
    force: bool,
    password_file: Option<&Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(path) = &output {
        secure_file::check_export_path(path, force)?;
    }
    // `--password-file`, then CNM_BACKUP_PASSWORD, then the terminal (#2585).
    let password = backup_password(password_file, PASSWORD_ENV, true, MIN_BACKUP_PASSWORD_LEN)?;
    validate_backup_password(&password)?;

    let vtc = vtc::connect_end_to_end(keyring_key, target).await?;
    println!("Exporting community backup...");
    let exported = vtc.client.export_backup(&password, include_audit).await;
    vtc.client.shutdown().await;
    let envelope = exported.map_err(|e| backup_error(&vtc, e))?;

    let source_did = envelope.get("sourceDid").and_then(Value::as_str);
    let path = output.unwrap_or_else(|| {
        let slug = secure_file::did_filename_slug(source_did, "vtc");
        PathBuf::from(format!(
            "vtc-backup-{slug}-{}.vtcbak",
            file_stamp(&envelope)
        ))
    });

    let json_str = serde_json::to_string_pretty(&envelope)?;
    // Owner-only (0600), and never silently over an existing file.
    secure_file::write_secret_export(&path, json_str.as_bytes(), force)?;

    println!("{GREEN}✓{RESET} Backup saved to {}", path.display());
    println!(
        "  Source DID:     {}",
        sanitize_display(source_did.unwrap_or("(none)"))
    );
    println!(
        "  Includes audit: {}",
        envelope
            .get("includesAudit")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    );
    println!("  File size:      {} bytes", json_str.len());
    println!(
        "{DIM}  The backup contains the community's signing key — store it like a \
         secret.{RESET}"
    );
    Ok(())
}

pub(crate) async fn cmd_import(
    keyring_key: &str,
    target: &VtcTarget,
    file: PathBuf,
    preview_only: bool,
    password_file: Option<&Path>,
    yes: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let json_str = std::fs::read_to_string(&file)
        .map_err(|e| format!("could not read {}: {e}", file.display()))?;
    let envelope: Value = serde_json::from_str(&json_str)
        .map_err(|e| format!("{} is not a valid backup file: {e}", file.display()))?;

    println!("Backup file: {}", file.display());
    println!("  Source DID:  {}", str_field(&envelope, "sourceDid"));
    println!("  Created:     {}", str_field(&envelope, "createdAt"));
    println!("  Format:      {}", str_field(&envelope, "format"));
    println!(
        "  Audit:       {}",
        envelope
            .get("includesAudit")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    );

    // The floor binds on the way in too, so check it here rather than let the
    // refusal arrive as a schema-conformance error naming a task URI.
    let password = backup_password(password_file, PASSWORD_ENV, false, MIN_BACKUP_PASSWORD_LEN)?;
    validate_backup_password(&password)?;

    let (_, key) = crate::git::signing_key(keyring_key)?;
    let vtc = vtc::connect_end_to_end(keyring_key, target).await?;
    // The session is closed on every path out, success or not.
    let step_up = StepUp {
        base: &target.base,
        key: &key,
    };
    let outcome = import_over(&vtc, &step_up, &envelope, &password, preview_only, yes).await;
    vtc.client.shutdown().await;
    outcome
}

/// What a restore's step-up is answered with.
struct StepUp<'a> {
    /// The VTC's API base, whose origin serves the step-up page.
    base: &'a str,
    key: &'a vtc_client::HolderKey,
}

/// The preview, the confirmation and the import, over an open session: one
/// upload, since the step-up the restore needs is bound to it.
async fn import_over(
    vtc: &Connected,
    step_up: &StepUp<'_>,
    envelope: &Value,
    password: &str,
    preview_only: bool,
    yes: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // Preview first (confirm=false) — no mutation, just row counts.
    println!("Validating backup...");
    let bundle = vtc
        .client
        .upload_backup(envelope)
        .await
        .map_err(|e| backup_error(vtc, e))?;
    let preview = vtc
        .client
        .finalize_backup_import(&bundle, password, false)
        .await
        .map_err(|e| backup_error(vtc, e))?;
    print_counts(&preview);

    if preview_only {
        println!("\n{DIM}Preview only — no changes applied.{RESET}");
        return Ok(());
    }

    println!();
    println!("{RED}WARNING: This will REPLACE ALL community state in the VTC.{RESET}");
    // The same rule as every destructive command: `--yes`, or a terminal to
    // ask on, or a refusal (#2583, #2585).
    if !confirm_destructive(
        "replace all community state in the VTC with this backup",
        yes,
    )? {
        println!("Import cancelled.");
        return Ok(());
    }

    println!("Importing...");
    let Some(result) = commit(vtc, step_up, &bundle, password).await? else {
        return Ok(());
    };
    println!(
        "{GREEN}✓{RESET} {}",
        sanitize_display(
            result
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("Import complete")
        )
    );
    if result.get("status").and_then(Value::as_str) == Some("committed") {
        println!("  Restart the VTC daemon to serve the restored identity.");
        println!("  Browser passkeys are not restored — re-enrol via your admin DID.");
    }
    Ok(())
}

/// Restore the uploaded `bundle`, answering the step-up the VTC binds to it.
/// `None` when the restore now waits for other administrators' approval.
async fn commit(
    vtc: &Connected,
    step_up: &StepUp<'_>,
    bundle: &str,
    password: &str,
) -> Result<Option<Value>, Box<dyn std::error::Error>> {
    use vtc_client::VtcError;
    use vtc_client::git_ns::step_up_request;
    for _ in 0..4 {
        let err = match vtc
            .client
            .finalize_backup_import(bundle, password, true)
            .await
        {
            Ok(result) => return Ok(Some(result)),
            Err(e) => e,
        };
        if let VtcError::Parked { action_id, message } = &err {
            println!(
                "{}\n  Nothing more to send: the restore runs when the approvals land. Follow it \
                 with `{bin} actions show {id}`, or withdraw it with `{bin} actions cancel {id}`.",
                sanitize_display(message),
                bin = bin_name(),
                id = sanitize_display(action_id)
            );
            return Ok(None);
        }
        let Some(request) = step_up_request(&err) else {
            return Err(backup_error(vtc, err));
        };
        crate::git::ask_step_up(&vtc.client, step_up.base, &request, step_up.key).await?;
    }
    Err("the step-up was not completed; nothing was changed".into())
}

/// The most keyspaces [`print_counts`] lists. The VTC has a few dozen; a reply
/// naming more is not one to scroll through.
const MAX_COUNT_LINES: usize = 64;

/// Print the per-keyspace row counts from an import preview/result.
fn print_counts(result: &Value) {
    let lines = count_lines(result);
    if lines.is_empty() {
        return;
    }
    println!();
    println!("  Rows by keyspace:");
    for line in lines {
        println!("{line}");
    }
}

/// The lines [`print_counts`] prints. The counts come from the VTC's reply, so
/// keyspace names are sanitised and the list is capped at
/// [`MAX_COUNT_LINES`].
fn count_lines(result: &Value) -> Vec<String> {
    let Some(counts) = result.get("counts").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut lines: Vec<String> = counts
        .iter()
        .take(MAX_COUNT_LINES)
        .map(|(ks, n)| format!("    {}: {}", sanitize_display(ks), n.as_u64().unwrap_or(0)))
        .collect();
    if counts.len() > MAX_COUNT_LINES {
        lines.push(format!("    … and {} more", counts.len() - MAX_COUNT_LINES));
    }
    lines
}

/// A filename-safe stamp derived from the envelope's `created_at` (the
/// digits of its ISO-8601 timestamp), avoiding a `chrono` dependency.
fn file_stamp(envelope: &Value) -> String {
    let created = envelope
        .get("createdAt")
        .and_then(Value::as_str)
        .unwrap_or("");
    let digits: String = created
        .chars()
        .filter(char::is_ascii_digit)
        .take(14)
        .collect();
    if digits.is_empty() {
        "backup".to_string()
    } else {
        digits
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn file_stamp_uses_created_at_digits() {
        let env = json!({ "createdAt": "2026-06-15T14:30:05Z" });
        assert_eq!(file_stamp(&env), "20260615143005");
    }

    #[test]
    fn file_stamp_falls_back_without_timestamp() {
        assert_eq!(file_stamp(&json!({})), "backup");
    }

    #[test]
    fn print_counts_tolerates_missing_or_empty() {
        // Must not panic on a result without counts or with an empty map.
        print_counts(&json!({ "status": "imported" }));
        print_counts(&json!({ "counts": {} }));
    }

    /// VTI-B012: a backup file or a VTC reply cannot drive the terminal.
    #[test]
    fn envelope_fields_and_counts_are_sanitised_before_printing() {
        let env = json!({ "sourceDid": "did:web:x\u{1b}]0;pwned\u{7}\u{202e}" });
        let shown = str_field(&env, "sourceDid");
        assert!(!shown.chars().any(char::is_control), "{shown:?}");
        assert!(!shown.contains('\u{202e}'), "{shown:?}");

        let lines = count_lines(&json!({ "counts": { "ks\u{1b}[2J": 3 } }));
        assert_eq!(lines.len(), 1);
        assert!(!lines[0].chars().any(char::is_control), "{lines:?}");
    }

    #[test]
    fn count_lines_are_capped() {
        let counts: serde_json::Map<String, Value> = (0..MAX_COUNT_LINES + 5)
            .map(|i| (format!("ks{i:03}"), json!(1)))
            .collect();
        let lines = count_lines(&json!({ "counts": counts }));
        assert_eq!(lines.len(), MAX_COUNT_LINES + 1);
        assert!(lines.last().unwrap().contains("5 more"), "{lines:?}");
    }
}
