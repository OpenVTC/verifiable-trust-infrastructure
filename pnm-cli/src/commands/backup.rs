//! Dispatch for `pnm backup …`.
//!
//! Both export and import take the encryption password (Argon2id KDF, ≥15
//! chars) from `--password-file <path|->`, then `PNM_BACKUP_PASSWORD`, then a
//! no-echo prompt — so a scheduled export runs without a terminal (#2585). `--preview` on import skips the
//! destructive write so an operator can inspect a backup before
//! committing.

use vta_cli_common::confirm::confirm_destructive;
use vta_cli_common::render::{DIM, GREEN, RED, RESET, shown};
use vta_cli_common::secret_input::backup_password;
use vta_cli_common::{secure_file, tell};

/// The environment variable a scheduled backup reads its password from.
const PASSWORD_ENV: &str = "PNM_BACKUP_PASSWORD";
use vta_sdk::client::{SurfaceTransport, TransferProgress, VtaClient};
use vta_sdk::protocols::backup_management::{MIN_BACKUP_PASSWORD_LEN, validate_backup_password};

use crate::cli::BackupCommands;

pub(crate) async fn run(
    client: &VtaClient,
    command: BackupCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        BackupCommands::Export {
            include_audit,
            output,
            force,
            password_file,
        } => {
            if let Some(path) = &output {
                secure_file::check_export_path(path, force)?;
            }
            cmd_backup_export_descriptor(
                client,
                include_audit,
                output,
                force,
                password_file.as_deref(),
            )
            .await
        }
        BackupCommands::Import {
            file,
            preview,
            replace_identity,
            move_identity,
            password_file,
            yes,
        } => {
            use vta_sdk::protocols::backup_management::descriptors::IdentityChange;
            let change = if move_identity {
                IdentityChange::Move
            } else if replace_identity {
                IdentityChange::Replace
            } else {
                IdentityChange::Keep
            };
            cmd_backup_import_descriptor(
                client,
                file,
                preview,
                change,
                password_file.as_deref(),
                yes,
            )
            .await
        }
    }
}

// ─── Descriptor-pattern variants ──────────────────────────────────────────
//
// Drive the 3-phase ceremony via the trust-task envelope + the
// out-of-band blob endpoint. See
// `docs/05-design-notes/backup-descriptor-pattern.md`.

async fn cmd_backup_export_descriptor(
    client: &VtaClient,
    include_audit: bool,
    output: Option<std::path::PathBuf>,
    force: bool,
    password_file: Option<&std::path::Path>,
) -> Result<(), Box<dyn std::error::Error>> {
    let password = backup_password(password_file, PASSWORD_ENV, true, MIN_BACKUP_PASSWORD_LEN)?;
    validate_backup_password(&password)?;

    let surface = client.trust_task_transport();
    println!("Exporting backup ({})...", flow_label(surface));
    let bytes = client
        .backup_export_with_progress(&password, include_audit, &mut progress_line("received"))
        .await;
    finish_progress_line(surface);
    let bytes = bytes?;

    // Bytes are the JSON-serialised `BackupEnvelope`; inflate just
    // enough to surface the source DID + audit flag for the user.
    let envelope: vta_sdk::protocols::backup_management::types::BackupEnvelope =
        serde_json::from_slice(&bytes)?;

    let path = output.unwrap_or_else(|| {
        let ts = vta_cli_common::time_fmt::format_utc(
            affinidi_time::now(),
            vta_cli_common::time_fmt::Layout::Compact,
        );
        let slug = secure_file::did_filename_slug(envelope.source_did.as_deref(), "vta");
        std::path::PathBuf::from(format!("vta-backup-{slug}-{ts}.vtabak"))
    });

    // Owner-only (0600), and never silently over an existing file.
    secure_file::write_secret_export(&path, &bytes, force)?;

    println!("{GREEN}✓{RESET} Backup saved to {}", path.display());
    println!(
        "  Source DID: {}",
        shown(envelope.source_did.as_deref().unwrap_or("(none)"))
    );
    println!("  Includes audit: {}", envelope.includes_audit);
    println!("  File size: {} bytes", bytes.len());
    println!("{DIM}  Flow: {}{RESET}", flow_detail(surface));
    Ok(())
}

/// What the operator is told the transfer is using. The algorithm follows the
/// client's Trust-Task transport, which follows what the VTA advertises.
fn flow_label(surface: SurfaceTransport) -> String {
    match surface {
        SurfaceTransport::Rest => "trust-task descriptor flow, HTTPS stream".into(),
        other => format!("trust-task descriptor flow, chunked over {other}"),
    }
}

fn flow_detail(surface: SurfaceTransport) -> &'static str {
    match surface {
        SurfaceTransport::Rest => {
            "trust-task descriptor, `stream` (one-shot bearer token, bytes deleted server-side)"
        }
        _ => {
            "trust-task descriptor, `chunkedTrustTask` (each chunk verified, bundle released on completion)"
        }
    }
}

/// A progress reporter for a chunked transfer: one line on stderr, rewritten
/// in place. Called only by the chunked path, so a `stream` transfer prints
/// nothing extra.
fn progress_line(verb: &'static str) -> impl FnMut(TransferProgress) + Send {
    move |p: TransferProgress| {
        vta_cli_common::render::write_stderr(&format!(
            "\r  {verb} chunk {}/{} ({} / {})",
            p.chunks_done,
            p.chunks_total,
            human_bytes(p.bytes_done),
            human_bytes(p.bytes_total)
        ));
        let _ = std::io::Write::flush(&mut std::io::stderr());
    }
}

/// End the in-place progress line, if one was drawn.
fn finish_progress_line(surface: SurfaceTransport) {
    if surface != SurfaceTransport::Rest {
        eprintln!();
    }
}

fn human_bytes(n: u64) -> String {
    const KIB: f64 = 1024.0;
    let n = n as f64;
    if n < KIB {
        format!("{n} B")
    } else if n < KIB * KIB {
        format!("{:.1} KiB", n / KIB)
    } else {
        format!("{:.1} MiB", n / (KIB * KIB))
    }
}

/// Whose backup it is, as the file says: what is replaced is decided on it.
fn tell_source(did: Option<&str>, version: &str) {
    tell!("  Source DID:  {}", shown(did.unwrap_or("(none)")));
    tell!("  Version:     {}", shown(version));
}

async fn cmd_backup_import_descriptor(
    client: &VtaClient,
    file: std::path::PathBuf,
    preview_only: bool,
    change: vta_sdk::protocols::backup_management::descriptors::IdentityChange,
    password_file: Option<&std::path::Path>,
    yes: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    let bytes =
        std::fs::read(&file).map_err(|e| format!("could not read {}: {e}", file.display()))?;

    // Surface the envelope's metadata to the operator before
    // prompting for password.
    let envelope: vta_sdk::protocols::backup_management::types::BackupEnvelope =
        serde_json::from_slice(&bytes)
            .map_err(|e| format!("{} is not a valid backup file: {e}", file.display()))?;

    println!("Backup file: {}", file.display());
    tell_source(envelope.source_did.as_deref(), &envelope.source_version);
    println!(
        "  Created:     {}",
        vta_cli_common::time_fmt::display_utc_chrono(envelope.created_at)
    );
    println!("  Audit:       {}", envelope.includes_audit);

    // The floor binds on the way in too, so check it here rather than let the
    // refusal arrive as a schema-conformance error naming a task URI.
    let password = backup_password(password_file, PASSWORD_ENV, false, MIN_BACKUP_PASSWORD_LEN)?;
    validate_backup_password(&password)?;

    // Preview run: confirm=false. This uploads the bytes; the commit below
    // re-runs finalize against the same bundle. Each finalize call reads the
    // staged bytes server-side; the state machine allows preview → commit.
    let surface = client.trust_task_transport();
    println!("Validating backup ({})...", flow_label(surface));
    let preview = client
        .backup_import_with_identity(&bytes, &password, false, change, &mut progress_line("sent"))
        .await;
    finish_progress_line(surface);
    let preview = preview?;
    println!();
    println!("  Keys:        {}", preview.key_count);
    println!("  ACL entries: {}", preview.acl_count);
    println!("  Contexts:    {}", preview.context_count);
    println!("  Audit logs:  {}", preview.audit_count);

    if let Some(note) = preview_note(preview.message.as_deref()) {
        println!("\n{RED}{}{RESET}", shown(note));
    }

    if preview_only {
        println!("\n{DIM}Preview only — no changes applied.{RESET}");
        // Best-effort: abort the bundle so it doesn't tie up the
        // per-DID open-bundle cap. Errors are non-fatal.
        let _ = client.backup_abort_bundle(&preview.bundle_id).await;
        return Ok(());
    }

    println!();
    println!("{RED}WARNING: This will REPLACE ALL DATA in the VTA.{RESET}");
    // The same rule as every destructive command: `--yes`, or a terminal to
    // ask on, or a refusal (#2583, #2585).
    let go = match confirm_destructive("replace all data in the VTA with this backup", yes) {
        Ok(go) => go,
        Err(e) => {
            let _ = client.backup_abort_bundle(&preview.bundle_id).await;
            return Err(e);
        }
    };
    if !go {
        println!("Import cancelled.");
        let _ = client.backup_abort_bundle(&preview.bundle_id).await;
        return Ok(());
    }

    // Commit run: confirm=true, against the bundle the preview already
    // uploaded — a previewed bundle accepts the commit, so the bytes do not
    // cross the wire twice. The slot is short-lived (5 minutes), though, and
    // the confirmation prompt above waits on a human. A slot the sweeper has
    // already collected answers not-found, and only then is the full
    // initiate → upload → finalize sequence re-run.
    //
    // A conflict is deliberately NOT retried that way. It covers both an
    // expired-but-not-yet-collected slot and "already committed", and the two
    // cannot be told apart without parsing prose. Re-uploading and committing
    // after the second would apply the backup twice — commit is not idempotent
    // (`vta/backup/finalize-import` §"Why commit is not idempotent") — so the
    // operator is told to re-run instead.
    println!("Importing...");
    let result = match client
        .backup_finalize_import_with_identity(&preview.bundle_id, &password, true, change)
        .await
    {
        Ok(result) => result,
        Err(vta_sdk::error::VtaError::NotFound(_)) => {
            println!("{DIM}  Upload slot expired during confirmation; uploading again...{RESET}");
            let result = client
                .backup_import_with_identity(
                    &bytes,
                    &password,
                    true,
                    change,
                    &mut progress_line("sent"),
                )
                .await;
            finish_progress_line(surface);
            result?
        }
        Err(e @ vta_sdk::error::VtaError::Conflict(_)) => {
            eprintln!(
                "{RED}error:{RESET} the previewed bundle can no longer be committed ({e}). \
                 If the confirmation took longer than the 5-minute upload slot, re-run \
                 `pnm backup import {}`; nothing was applied by this attempt unless the \
                 message says the bundle was already committed.",
                file.display()
            );
            return Err(e.into());
        }
        Err(e) => return Err(e.into()),
    };
    println!(
        "{GREEN}✓{RESET} {}",
        shown(result.message.as_deref().unwrap_or("Import complete"))
    );

    if result.status == "committed" {
        print_restart_notice();
    }
    Ok(())
}

/// What the VTA says of a previewed backup beyond that it is a preview, to be
/// read before anything is confirmed: internal keys it lacks, damaged rows.
fn preview_note(message: Option<&str>) -> Option<&str> {
    let (_, note) = message?.split_once("Set confirm=true to import.")?;
    Some(note.trim()).filter(|note| !note.is_empty())
}

fn print_restart_notice() {
    println!("  The VTA is restarting to apply the restore.");
    println!(
        "  Once it is back, `pnm health` reports the restore it came from (vta/restore/status)."
    );
    println!("  You may need to re-authenticate if the VTA DID changed.");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_flow_names_the_algorithm_the_transport_selects() {
        assert!(flow_label(SurfaceTransport::Rest).contains("stream"));
        assert!(flow_label(SurfaceTransport::Didcomm).contains("chunked over DIDComm"));
        assert!(flow_label(SurfaceTransport::Tsp).contains("chunked over TSP"));
    }

    #[test]
    fn a_preview_says_what_is_wrong_with_the_backup() {
        let preview = "Preview only — no changes applied. Set confirm=true to import.";
        assert_eq!(preview_note(Some(preview)), None);
        assert_eq!(preview_note(None), None);
        let damaged = format!("{preview} Warning: these rows are damaged");
        assert_eq!(
            preview_note(Some(&damaged)),
            Some("Warning: these rows are damaged")
        );
    }

    #[test]
    fn progress_sizes_are_human_readable() {
        assert_eq!(human_bytes(12), "12 B");
        assert_eq!(human_bytes(262_144), "256.0 KiB");
        assert_eq!(human_bytes(3 * 1024 * 1024), "3.0 MiB");
    }
}

#[cfg(test)]
mod source_tests {
    #[test]
    fn a_backup_files_words_are_shown_as_nothing_but_text() {
        let file = serde_json::json!({ "did": "did:web:vta.example", "version": "1.2.3" });
        vta_cli_common::test_support::stays_in_its_place(&file, |f| {
            super::tell_source(f["did"].as_str(), f["version"].as_str().unwrap_or_default());
        });
    }
}
