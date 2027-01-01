//! Which code does an act that has several task names.
//!
//! [`vta_sdk::approvals::same_act`] is kept by hand. This scan of the crate's
//! production code finds every function that calls an operation doing one of its
//! acts ([`ACTS`]) and fails for one not listed in [`SITES`]: a task that starts
//! to do such an act needs a row in `SAME_ACTS`, one that does it on the way to
//! its own work needs one in `CONTAINS`, or the entry says why neither.

use std::collections::BTreeSet;
use std::path::PathBuf;

use vta_sdk::approvals::same_act::{CONTAINS, SAME_ACTS};

use crate::operations::signing_door_census::{
    fn_spans, is_ident, production_code, production_files, rel,
};

/// The operations that do an act of the list: writing an access entry,
/// destroying a vault entry or a stored credential, setting a context's DID,
/// writing application state, changing a DID's document.
const ACTS: &[&str] = &[
    "create_acl(",
    "create_acl_entry_if_absent(",
    "replace_acl_entry_if_unchanged(",
    "modify_acl_entry(",
    "modify_acl_entry_with(",
    "move_acl_entry_if_unchanged(",
    "move_acl_entry_if_unchanged_with(",
    "store_acl_entry(",
    "update_acl_entry_versioned(",
    "reestablish_if_unchanged(",
    "update_acl_as(",
    "update_from_params(",
    "change_role_as(",
    "change_role_by_subject(",
    "delete_vault_entry(",
    "storage::delete(",
    "update_context_did_held(",
    "update_context_held(",
    "app_state::put(",
    "ops::put(",
    "ops::put_many(",
    "app_state::put_measured(",
    "app_state::put_many(",
    "app_state::stage_put_one(",
    "update_did_webvh(",
    "update_key_role_identity(",
];

/// How a function that calls one of [`ACTS`] stands to the list.
enum As {
    /// It is, or is only reached from, these tasks, which are on the list.
    Listed(&'static [&'static str]),
    /// The task contains the act and is in `CONTAINS`.
    Contains(&'static str),
    /// Neither, because.
    Not(&'static str),
}
use As::{Contains, Listed, Not};

/// `(file under the crate, function, how it stands)`.
const SITES: &[(&str, &str, As)] = &[
    (
        "src/acl_cli.rs",
        "run_acl_create",
        Not("an offline command of whoever has the store; no rule holds it"),
    ),
    (
        "src/acl_cli.rs",
        "run_acl_update",
        Not("an offline command of whoever has the store; no rule holds it"),
    ),
    (
        "src/bootstrap_cli.rs",
        "run_context_create",
        Not("an offline command of whoever has the store; no rule holds it"),
    ),
    (
        "src/bootstrap_cli.rs",
        "run_context_reprovision",
        Not("an offline command of whoever has the store; no rule holds it"),
    ),
    (
        "src/did_key.rs",
        "run_create_did_key",
        Not("an offline command of whoever has the store; no rule holds it"),
    ),
    (
        "src/did_peer.rs",
        "run_create_did_peer",
        Not("an offline command of whoever has the store; no rule holds it"),
    ),
    (
        "src/did_webvh.rs",
        "run_create_did_webvh",
        Not("an offline command of whoever has the store; no rule holds it"),
    ),
    (
        "src/import_did.rs",
        "run_import_did",
        Not("an offline command of whoever has the store; no rule holds it"),
    ),
    (
        "src/main.rs",
        "run_bootstrap_admin",
        Not("an offline command of whoever has the store; no rule holds it"),
    ),
    (
        "src/operations/accepted_credentials.rs",
        "keep_arrived",
        Not("takes back what the same receipt has just stored; nothing held before"),
    ),
    (
        "src/operations/acl.rs",
        "<outside a function>",
        Not("the names of the store functions, imported"),
    ),
    (
        "src/operations/acl.rs",
        "change_role_as",
        Listed(&["acl/change-role"]),
    ),
    (
        "src/operations/acl.rs",
        "change_role_by_subject",
        Listed(&["acl/change-role"]),
    ),
    (
        "src/operations/acl.rs",
        "create_acl",
        Listed(&["acl/grant"]),
    ),
    (
        "src/operations/acl.rs",
        "revoke_from_params",
        Not("acl/revoke: only ever narrows"),
    ),
    (
        "src/operations/acl.rs",
        "update_acl_as",
        Listed(&["acl/grant", "acl/update"]),
    ),
    (
        "src/operations/acl.rs",
        "update_from_params",
        Listed(&["acl/grant", "acl/update"]),
    ),
    (
        "src/operations/acl_departure.rs",
        "reestablish",
        Contains("acl/suspended/re-establish"),
    ),
    (
        "src/operations/acl_move.rs",
        "move_entry",
        Not("acl/swap-key: the entry goes to a new key as it is"),
    ),
    (
        "src/operations/acl_v0_3.rs",
        "change_role",
        Listed(&["acl/change-role"]),
    ),
    (
        "src/operations/acl_v0_3.rs",
        "grant",
        Listed(&["acl/grant"]),
    ),
    (
        "src/operations/acl_v0_3.rs",
        "update",
        Listed(&["acl/grant", "acl/update"]),
    ),
    (
        "src/operations/contexts.rs",
        "drop_context_from_entry",
        Not("the deletion of a context: only ever narrows"),
    ),
    (
        "src/operations/device.rs",
        "disable_device",
        Not("the entry's record of its device; its rights stay or end"),
    ),
    (
        "src/operations/device.rs",
        "heartbeat_device_with_remote",
        Not("the entry's record of its device; its rights stay or end"),
    ),
    (
        "src/operations/device.rs",
        "register_device",
        Not("the entry's record of its device; its rights stay or end"),
    ),
    (
        "src/operations/device.rs",
        "set_wake_device",
        Not("the entry's record of its device; its rights stay or end"),
    ),
    (
        "src/operations/device.rs",
        "wipe_device",
        Not("the entry's record of its device; its rights stay or end"),
    ),
    (
        "src/operations/hcp_one_store.rs",
        "insert_new",
        Not("memory, kept in the same store under a namespace of its own"),
    ),
    (
        "src/operations/hcp_one_store.rs",
        "memory_put_with",
        Not("memory, kept in the same store under a namespace of its own"),
    ),
    (
        "src/operations/hcp_one_store.rs",
        "migrate_legacy",
        Not("memory, kept in the same store under a namespace of its own"),
    ),
    (
        "src/operations/hcp_one_store.rs",
        "revise_entry",
        Not("memory, kept in the same store under a namespace of its own"),
    ),
    (
        "src/operations/memory.rs",
        "migrate_legacy",
        Not("memory, kept in the same store under a namespace of its own"),
    ),
    (
        "src/operations/memory.rs",
        "put_as",
        Not("memory, kept in the same store under a namespace of its own"),
    ),
    (
        "src/operations/passkey_vms/mod.rs",
        "finish_enrollment",
        Contains("vta/passkey-vms/enroll-submit"),
    ),
    (
        "src/operations/passkey_vms/mod.rs",
        "revoke_passkey",
        Contains("vta/passkey-vms/revoke"),
    ),
    (
        "src/operations/protocol/passkey_vm_cleanup.rs",
        "strip_all_passkey_vms",
        Contains("vta/services/"),
    ),
    (
        "src/operations/protocol/service_lifecycle.rs",
        "publish_patch",
        Contains("vta/services/"),
    ),
    (
        "src/operations/provision_integration/mod.rs",
        "carry_additive_capabilities",
        Contains("provision/integration"),
    ),
    (
        "src/operations/provision_integration/mod.rs",
        "register_admin",
        Contains("provision/integration"),
    ),
    (
        "src/operations/room_anchor.rs",
        "publish",
        Contains("rooms/owner/anchor"),
    ),
    (
        "src/operations/uv_pin.rs",
        "replace_verifier",
        Not("how a device's PIN is kept; no rights"),
    ),
    (
        "src/routes/bootstrap.rs",
        "enrol_mode_b",
        Not("the first administrator, before there are rules"),
    ),
    (
        "src/setup/from_toml.rs",
        "seed_initial_admin",
        Not("the setup, before there are rules"),
    ),
    (
        "src/setup/from_toml.rs",
        "seed_staff",
        Not("the setup, before there are rules"),
    ),
    (
        "src/trust_tasks/app_state.rs",
        "handle_put",
        Listed(&["vta/app-state/put"]),
    ),
    (
        "src/trust_tasks/app_state.rs",
        "handle_put_many",
        Listed(&["vta/app-state/put-many"]),
    ),
    (
        "src/trust_tasks/contexts.rs",
        "handle_update",
        Listed(&["vta/contexts/update"]),
    ),
    (
        "src/trust_tasks/contexts.rs",
        "handle_update_did",
        Listed(&["vta/contexts/update-did"]),
    ),
    (
        "src/trust_tasks/cred_vault.rs",
        "handle_delete",
        Listed(&["vault/credentials/delete"]),
    ),
    (
        "src/trust_tasks/cred_vault.rs",
        "handle_purge",
        Listed(&["vault/credentials/purge"]),
    ),
    (
        "src/trust_tasks/dids_update.rs",
        "handle_update",
        Listed(&["vta/dids/update"]),
    ),
    (
        "src/trust_tasks/vault.rs",
        "handle_delete",
        Listed(&["vault/delete"]),
    ),
    (
        "src/trust_tasks/vault.rs",
        "handle_purge",
        Listed(&["vault/purge"]),
    ),
    (
        "src/trust_tasks/webvh.rs",
        "handle_dids_update",
        Listed(&["vta/webvh/dids/update"]),
    ),
];

/// `(file, innermost enclosing function)` of every call of one of [`ACTS`].
fn sites() -> BTreeSet<(String, String)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let mut found = BTreeSet::new();
    for path in production_files(&dir.join("src")) {
        let Some(code) = production_code(&path) else {
            continue;
        };
        let spans = fn_spans(&code);
        for act in ACTS {
            for (at, _) in code.match_indices(act) {
                if at > 0 && is_ident(code.as_bytes()[at - 1]) || code[..at].ends_with("fn ") {
                    continue;
                }
                let function = spans
                    .iter()
                    .filter(|(_, start, end)| *start <= at && at < *end)
                    .min_by_key(|(_, start, end)| end - start)
                    .map_or("<outside a function>", |(name, _, _)| name.as_str());
                found.insert((rel(&dir, &path), function.to_string()));
            }
        }
    }
    found
}

#[test]
fn whatever_does_a_listed_act_stands_somewhere_to_the_list() {
    let listed: BTreeSet<(String, String)> = SITES
        .iter()
        .map(|(file, function, _)| (file.to_string(), function.to_string()))
        .collect();
    let found = sites();
    let new: Vec<_> = found.difference(&listed).collect();
    let gone: Vec<_> = listed.difference(&found).collect();
    assert!(
        new.is_empty() && gone.is_empty(),
        "see this file's header.\nnot listed: {new:#?}\nlisted, not found: {gone:#?}"
    );
    for (file, function, how) in SITES {
        match how {
            Listed(tasks) => {
                for task in *tasks {
                    assert!(
                        SAME_ACTS.iter().any(|row| row.request == *task),
                        "{file} {function}: `{task}` is not in SAME_ACTS"
                    );
                }
            }
            Contains(task) => assert!(
                CONTAINS.iter().any(|(container, _)| container == task),
                "{file} {function}: `{task}` is not in CONTAINS"
            ),
            Not(why) => assert!(!why.is_empty()),
        }
    }
}

/// A row whose task is not served, or was renamed, would hold nothing.
#[test]
fn every_name_on_the_lists_is_a_served_task() {
    let served = super::dispatched_uris();
    let is_served = |task: &str| {
        let at = format!("https://trusttasks.org/spec/{task}");
        served.iter().any(|uri| match task.ends_with('/') {
            true => uri.starts_with(&at),
            false => uri.rsplit_once('/').is_some_and(|(t, _)| t == at),
        })
    };
    let rows = SAME_ACTS.iter().flat_map(|row| [row.request, row.also]);
    let contained = CONTAINS.iter().flat_map(|(a, b)| [*a, *b]);
    let not_served: BTreeSet<&str> = rows.chain(contained).filter(|t| !is_served(t)).collect();
    assert!(not_served.is_empty(), "{not_served:?}");
}
