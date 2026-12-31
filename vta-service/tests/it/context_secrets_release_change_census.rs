//! Every production function that writes an ACL entry is listed here, either
//! as calling `require_context_secrets_release_change_authority` or with the
//! reason it need not (VTI-CTX-031 item 2).
//!
//! # What this is guarding
//!
//! An entry holding `context-secrets-release` may have its act scope, expiry,
//! `stepUp`, key narrowing or role changed only under unrestricted act
//! authority: the person who granted the capability decided over exactly
//! those. The check ran in `acl/update` alone at first, so `acl/change-role`
//! (and every `acl/*/0.3` writer routed through it) could make the change the
//! check refuses. A write path added later would repeat that, so each one is a
//! reviewed decision.
//!
//! # When it fails
//!
//! - **An unlisted function writes an entry:** if it can change one of those
//!   fields on an entry another party holds, call the check on the entry as
//!   read and as it will be written. Otherwise list it with the reason.
//! - **A listed `Check` function no longer calls it:** put the call back.
//! - **A listed function no longer writes an entry:** remove its row.
//!
//! The holder-of-record rows and the removal's audit are not this census's:
//! every write below removes the rows and records the removal in its own store
//! batch (`vti_common::acl::secrets_holder`), whichever function makes it, and
//! the node audits each record (`audit_capability_removals`).
//!
//! A restore writes ACL rows raw (`vta-backup`'s `insert_raw`), past every
//! writer here. It is held instead by `vta_backup::ops::check_restored_acl_row`,
//! which refuses an entry outside `context-secrets-release`'s scope before
//! staging and again at the write. A restored entry replaces the node's whole
//! ACL; its grant was decided where the backup was taken.

use super::source_scan::production_part;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const CHECK: &str = "require_context_secrets_release_change_authority(";
/// The same check, through the wrapper that first lets a service owner change
/// a sub-service it may write (VTI-CTX-042) and otherwise calls [`CHECK`].
const CHECK_IN_SERVICE: &str = "require_entry_bound_change_authority(";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Rule {
    /// Calls the check.
    Check,
    /// Need not, for the reason given.
    Exempt(&'static str),
}
use Rule::*;

/// `(file, function, rule)`.
const WRITERS: &[(&str, &str, Rule)] = &[
    (
        "vta-service/src/acl_cli.rs",
        "run_acl_create",
        Exempt(
            "offline CLI, daemon stopped: the operator holds the store itself, the unrestricted authority item 2 asks for",
        ),
    ),
    (
        "vta-service/src/acl_cli.rs",
        "run_acl_delete",
        Exempt(
            "offline CLI, daemon stopped: the operator holds the store itself, the unrestricted authority item 2 asks for",
        ),
    ),
    (
        "vta-service/src/acl_cli.rs",
        "run_acl_update",
        Exempt(
            "offline CLI, daemon stopped: the operator holds the store itself, the unrestricted authority item 2 asks for",
        ),
    ),
    (
        "vta-service/src/bootstrap_cli.rs",
        "run_context_create",
        Exempt(
            "offline CLI, daemon stopped: the operator holds the store itself, the unrestricted authority item 2 asks for",
        ),
    ),
    (
        "vta-service/src/bootstrap_cli.rs",
        "run_context_reprovision",
        Exempt(
            "offline CLI, daemon stopped: the operator holds the store itself, the unrestricted authority item 2 asks for",
        ),
    ),
    (
        "vta-service/src/bootstrap_cli.rs",
        "undo_created_entry",
        Exempt("offline CLI: removes the entry its own command just created"),
    ),
    (
        "vta-service/src/did_key.rs",
        "run_create_did_key",
        Exempt(
            "offline CLI, daemon stopped: the operator holds the store itself, the unrestricted authority item 2 asks for",
        ),
    ),
    (
        "vta-service/src/did_peer.rs",
        "run_create_did_peer",
        Exempt(
            "offline CLI, daemon stopped: the operator holds the store itself, the unrestricted authority item 2 asks for",
        ),
    ),
    (
        "vta-service/src/did_webvh.rs",
        "run_create_did_webvh",
        Exempt(
            "offline CLI, daemon stopped: the operator holds the store itself, the unrestricted authority item 2 asks for",
        ),
    ),
    (
        "vta-service/src/import_did.rs",
        "run_import_did",
        Exempt(
            "offline CLI, daemon stopped: the operator holds the store itself, the unrestricted authority item 2 asks for",
        ),
    ),
    (
        "vta-service/src/main.rs",
        "run_bootstrap_admin",
        Exempt(
            "offline CLI, daemon stopped: the operator holds the store itself, the unrestricted authority item 2 asks for",
        ),
    ),
    ("vta-service/src/operations/acl.rs", "change_role_as", Check),
    ("vta-service/src/operations/acl.rs", "update_acl_as", Check),
    (
        "vta-service/src/operations/acl.rs",
        "create_acl",
        Exempt(
            "creates an entry: there is no grant before it to change; a create holding the capability is held to item 1 by the store and to grant authority where it is conferred",
        ),
    ),
    (
        "vta-service/src/operations/acl_service.rs",
        "depart_sub_services",
        Exempt(
            "service-owner was removed from the entry by an update already held to item 2; this suspends the sub-services written under it (VTI-CTX-045 item 2), changing no field item 2 names on them and keeping their capabilities and holder rows, and leaves the entry as stored",
        ),
    ),
    (
        "vta-service/src/operations/acl.rs",
        "remove_entry_departing",
        Exempt(
            "removes the entry (a context's deletion, a deleted DID's cascade, a provisioning rollover): a removal, and the holder rows go in its batch; its dependants are transferred unchanged or suspended, keeping the capability and the holder rows, as revoke_entry's are",
        ),
    ),
    (
        "vta-service/src/operations/acl.rs",
        "revoke_entry",
        Exempt(
            "removes the entry (a revocation): removing a grant is never a new one, and the holder rows go in its batch. Its dependants are transferred unchanged (VTI-ACL-075: the writer alone moves, never a field item 2 names) or suspended, which keeps the capability and the holder rows; an adopter must be able to write the dependant as it stands, so one holding the capability needs unrestricted act authority (VTI-ACL-033)",
        ),
    ),
    (
        "vta-service/src/operations/acl.rs",
        "rotate_claim_onto",
        Exempt(
            "a claim never carries the capability (is_carried_by_handoff; prepare_claim_rotation refuses a successor holding it), so no holder's entry is written",
        ),
    ),
    (
        "vta-service/src/operations/acl_move.rs",
        "move_entry",
        Exempt(
            "writes the entry its caller prepared; each caller is a writer listed here of its own",
        ),
    ),
    (
        "vta-service/src/operations/acl.rs",
        "swap_acl_to",
        Exempt(
            "the subject's own rotation, copying its entry exactly (VTI-CLT-029): VTI-CTX-031 lets a rotation move the capability, and nothing item 2 names changes",
        ),
    ),
    (
        "vta-service/src/operations/contexts.rs",
        "drop_context_from_entry",
        Exempt(
            "context deletion only removes a context: a holder's one context removed deletes its entry, and a list left with another is refused by the store (item 1)",
        ),
    ),
    (
        "vta-service/src/operations/device.rs",
        "disable_device",
        Exempt("sets the device binding's disabled time alone: no field item 2 names"),
    ),
    (
        "vta-service/src/operations/device.rs",
        "heartbeat_device_with_remote",
        Exempt("the device's heartbeat: its binding's metadata alone, no field item 2 names"),
    ),
    (
        "vta-service/src/operations/device.rs",
        "register_device",
        Exempt("binds a device (kind and binding): no field item 2 names"),
    ),
    (
        "vta-service/src/operations/device.rs",
        "set_wake_device",
        Exempt("sets the binding's wake channel alone: no field item 2 names"),
    ),
    (
        "vta-service/src/operations/device.rs",
        "wipe_device",
        Exempt("sets the binding's wiped and disabled times alone: no field item 2 names"),
    ),
    (
        "vta-service/src/operations/provision_integration/mod.rs",
        "carry_additive_capabilities",
        Exempt(
            "adds only what is_carried_by_handoff carries, which never includes the capability, to a fresh successor",
        ),
    ),
    (
        "vta-service/src/operations/uv_pin.rs",
        "replace_verifier",
        Exempt(
            "boot conversion of an old PIN: the binding's PIN verifier alone, no field item 2 names",
        ),
    ),
    (
        "vta-service/src/routes/bootstrap.rs",
        "enrol_mode_b",
        Exempt(
            "TEE first boot: enrols the claimant as a hand-off admin (no capability list) and removes it on a failed write",
        ),
    ),
    (
        "vta-service/src/setup/from_toml.rs",
        "seed_initial_admin",
        Exempt("first-boot setup, no daemon: creates the first admin"),
    ),
    (
        "vta-service/src/setup/from_toml.rs",
        "seed_staff",
        Exempt("first-boot setup, no daemon: creates the staff entries the operator listed"),
    ),
    (
        "vta-sweepers/src/acl_sweeper.rs",
        "sweep_expired",
        Exempt(
            "removes lapsed and withdrawn entries and withdrawn grants: a removal, and the holder rows go in its batch; the dependants it suspends keep every field item 2 names, and the capability",
        ),
    ),
    (
        "vta-service/src/operations/acl_departure.rs",
        "reestablish",
        Exempt(
            "re-establishment (VTI-ACL-077) clears a suspension and records the new writer, changing no field item 2 names; the re-establishing administrator must be able to write the dependant as it stands, so one holding the capability needs unrestricted act authority (VTI-ACL-033)",
        ),
    ),
];

/// The ACL entry writers of `vti_common::acl`.
const WRITES: &[&str] = &[
    "store_acl_entry(",
    "create_acl_entry_if_absent(",
    "move_acl_entry_if_unchanged(",
    "move_acl_entry_if_unchanged_with(",
    "replace_acl_entry_if_unchanged(",
    "update_acl_entry_versioned(",
    "modify_acl_entry(",
    "modify_acl_entry_with(",
    "delete_acl_entry_if_unchanged(",
    "delete_acl_entry(",
    "revoke_acl_entry_if_unchanged(",
    "undo_revocation(",
    "depart_acl_entry_if_unchanged(",
    "reestablish_if_unchanged(",
    "withdraw_due_grants_if_unchanged(",
    // `operations::acl_move`'s, which its callers move an entry through.
    "move_entry(",
];

/// Crates whose production code writes ACL entries, relative to the workspace.
const CRATES: &[&str] = &[
    "vta-service/src",
    "vta-sweepers/src",
    "vta-tee/src",
    "vta-backup/src",
    "vta-enclave/src",
    "vta-cli-common/src",
];

#[test]
fn vti_ctx_031_every_acl_entry_writer_is_held_to_the_grants_authority_or_listed() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let mut found: BTreeSet<(String, String)> = BTreeSet::new();
    let mut missing_check = Vec::new();
    for krate in CRATES {
        let dir = workspace.join(krate);
        if !dir.exists() {
            continue;
        }
        for file in rust_files(&dir) {
            let rel = file
                .strip_prefix(workspace)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if rel.ends_with("_tests.rs")
                || rel.ends_with("/tests.rs")
                || rel.ends_with("test_support.rs")
                || rel.contains("/test_support/")
            {
                continue;
            }
            let text = production_part(&std::fs::read_to_string(&file).unwrap());
            for (name, body) in functions(&text) {
                if !WRITES.iter().any(|w| calls(body, w)) {
                    continue;
                }
                let listed = WRITERS
                    .iter()
                    .find(|(f, n, _)| *f == rel && *n == name)
                    .map(|(_, _, r)| *r);
                if listed == Some(Check) && !calls(body, CHECK) && !calls(body, CHECK_IN_SERVICE) {
                    missing_check.push(format!("{rel}::{name}"));
                }
                found.insert((rel.clone(), name.to_string()));
            }
        }
    }
    let listed: BTreeSet<(String, String)> = WRITERS
        .iter()
        .map(|(f, n, _)| (f.to_string(), n.to_string()))
        .collect();
    let unlisted: Vec<_> = found.difference(&listed).collect();
    let stale: Vec<_> = listed.difference(&found).collect();
    assert!(
        unlisted.is_empty() && stale.is_empty() && missing_check.is_empty(),
        "ACL entry writers (VTI-CTX-031 item 2)\n  unlisted: {unlisted:#?}\n  listed but \
         writing no entry: {stale:#?}\n  listed Check but not calling it: {missing_check:#?}"
    );
}

/// Whether `body` calls `pattern`, outside `//` comments, other than as a
/// method or path of another name (`foo_store_acl_entry(` is not a match).
fn calls(body: &str, pattern: &str) -> bool {
    body.lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .any(|code| {
            code.match_indices(pattern).any(|(i, _)| {
                code[..i]
                    .chars()
                    .next_back()
                    .is_none_or(|c| !(c.is_alphanumeric() || c == '_'))
            })
        })
}

/// Every function in `text` by name, with its text from its `fn` to the start
/// of the next function (any depth): a call is attributed to the nearest
/// function declared before it.
fn functions(text: &str) -> Vec<(&str, &str)> {
    let mut starts = Vec::new();
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let code = line.split("//").next().unwrap_or("");
        if let Some(i) = code.find("fn ") {
            let before = &code[..i];
            let is_decl = before.trim().is_empty()
                || before.trim_end().ends_with("async")
                || before.trim_end().ends_with("pub")
                || before.trim_end().ends_with(')')
                || before.trim_end().ends_with("const")
                || before.trim_end().ends_with("unsafe");
            let name: String = code[i + 3..]
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_')
                .collect();
            if is_decl && !name.is_empty() {
                starts.push((offset, offset + i + 3, name.len()));
            }
        }
        offset += line.len();
    }
    let mut out = Vec::new();
    for (k, (start, name_at, len)) in starts.iter().enumerate() {
        let end = starts.get(k + 1).map_or(text.len(), |s| s.0);
        out.push((&text[*name_at..name_at + len], &text[*start..end]));
    }
    out
}

fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(rust_files(&path));
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    out.sort();
    out
}
