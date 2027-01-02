//! What each operation that asks for the administrator role asks besides.
//!
//! # What this is guarding
//!
//! An entry's capability list narrows its role, so a gate that asks for the
//! role alone is open to an administrator whose list was meant to keep it out.
//! What changes a DID, a key or a context's DID asks `operations::key_authority`
//! too. A new operation that asks for the role shows up here, and states why
//! the role is enough, or asks for more.
//!
//! # When it fails
//!
//! - A **role** count went up, or a file is new: does the operation change a
//!   document, a key, who holds one, or what a DID is made from? Then it asks
//!   `key_authority`. If not, say here why the role is enough.
//! - A **rights** count went down: an operation lost its check. Put it back.
//!
//! The key-role operations (`key_roles_*.rs`) name the role in their own way,
//! and so have a rights count alone.

use super::source_scan::production_part;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `(file under src, asks for the role, asks for rights, what for)`.
const PLACES: &[(&str, usize, usize, &str)] = &[
    (
        "operations/acl.rs",
        2,
        0,
        "an entry written is held to the writer's own (`validate_entry_write`), which asks the rights here for approve authority; removing another's entry is the role's",
    ),
    (
        "operations/attestation.rs",
        1,
        0,
        "the root seed: `key-export`, and `require_authority_over_all`",
    ),
    (
        "operations/audit.rs",
        3,
        0,
        "the audit log and how long it is kept",
    ),
    (
        "operations/config.rs",
        1,
        0,
        "settings: an administrator of the whole VTA. This VTA's DID is none of them",
    ),
    (
        "operations/contexts.rs",
        10,
        7,
        "another DID for a context, and a deletion, ask for `key-mint`; a name, a new context and a preview are the role's",
    ),
    (
        "operations/did_templates.rs",
        4,
        3,
        "a context's template asks for the rights of a key in a document; a global one as trust_tasks/did_templates.rs",
    ),
    (
        "operations/did_webs/lifecycle.rs",
        4,
        4,
        "update, both rotations and the deletion",
    ),
    (
        "operations/did_webvh/key_roles_add.rs",
        0,
        1,
        "a change to a key-role identity",
    ),
    (
        "operations/did_webvh/key_roles_held.rs",
        0,
        1,
        "a delivered rotation, on its initiator's entry",
    ),
    (
        "operations/did_webvh/key_roles_posture.rs",
        0,
        1,
        "a change to a key-role identity",
    ),
    (
        "operations/did_webvh/key_roles_retire.rs",
        0,
        1,
        "a change to a key-role identity",
    ),
    (
        "operations/did_webvh/key_roles_revoke.rs",
        0,
        1,
        "a change to a key-role identity",
    ),
    (
        "operations/did_webvh/key_roles_rotate.rs",
        0,
        1,
        "a change to a key-role identity",
    ),
    (
        "operations/did_webvh/key_roles_update.rs",
        0,
        1,
        "a change to a key-role identity",
    ),
    (
        "operations/did_webvh/key_roles_upgrade.rs",
        0,
        1,
        "a change to a key-role identity",
    ),
    (
        "operations/did_webvh/key_roles.rs",
        1,
        1,
        "a creation asks for `key-mint` in its own way, and for `key-export` with another controller; the role only tells an administrator from a service under `context-did-create`",
    ),
    (
        "operations/did_webvh/mod.rs",
        2,
        2,
        "a creation asks for `key-mint` in its own way, and for `key-export` with a key of the caller's; the deletion",
    ),
    (
        "operations/did_webvh/realign.rs",
        1,
        1,
        "which record is which key of the document",
    ),
    (
        "operations/did_webvh/register_server.rs",
        1,
        0,
        "where a DID's log is published; the log is not changed",
    ),
    (
        "operations/did_webvh/servers.rs",
        4,
        0,
        "which hosts this VTA publishes to",
    ),
    (
        "operations/did_webvh/update/orchestrator.rs",
        1,
        2,
        "any change to a document, and again where it takes in a key",
    ),
    (
        "operations/did_webvh/update/rotate.rs",
        1,
        1,
        "new keys for a document",
    ),
    (
        "operations/did_webvh/witnesses/mod.rs",
        2,
        0,
        "the list of witnesses: the super-administrator's. A witness on it changes no DID until an update names it",
    ),
    (
        "operations/dids/primary.rs",
        1,
        0,
        "which new DID a context takes; its creation asks for `key-mint`",
    ),
    (
        "operations/holder_keys.rs",
        2,
        0,
        "a presentation with a key of no context",
    ),
    (
        "operations/keys/records.rs",
        1,
        2,
        "import; revocation asks too, where the caller reaches the key",
    ),
    (
        "operations/keys/secret.rs",
        2,
        0,
        "whether a key may be exported at all; an export asks for `key-export`",
    ),
    (
        "operations/passkey_vms/mod.rs",
        3,
        4,
        "both steps of an enrolment, and the removal",
    ),
    ("operations/policy.rs", 2, 0, "as trust_tasks/policy.rs"),
    (
        "operations/protocol/disable_didcomm.rs",
        1,
        0,
        "this VTA's services; a document it publishes asks in `update_did_webvh`",
    ),
    (
        "operations/protocol/disable_rest.rs",
        1,
        0,
        "this VTA's services; a document it publishes asks in `update_did_webvh`",
    ),
    (
        "operations/protocol/disable_tsp.rs",
        1,
        0,
        "this VTA's services; a document it publishes asks in `update_did_webvh`",
    ),
    (
        "operations/protocol/disable_webauthn.rs",
        1,
        0,
        "this VTA's services; a document it publishes asks in `update_did_webvh`",
    ),
    (
        "operations/protocol/drain_cancel.rs",
        1,
        0,
        "this VTA's services; a document it publishes asks in `update_did_webvh`",
    ),
    (
        "operations/protocol/enable_didcomm.rs",
        1,
        0,
        "this VTA's services; a document it publishes asks in `update_did_webvh`",
    ),
    (
        "operations/protocol/list.rs",
        1,
        0,
        "this VTA's services; a document it publishes asks in `update_did_webvh`",
    ),
    (
        "operations/protocol/list_drain.rs",
        1,
        0,
        "this VTA's services; a document it publishes asks in `update_did_webvh`",
    ),
    (
        "operations/protocol/report.rs",
        1,
        0,
        "this VTA's services; a document it publishes asks in `update_did_webvh`",
    ),
    (
        "operations/protocol/rollback_didcomm.rs",
        1,
        0,
        "this VTA's services; a document it publishes asks in `update_did_webvh`",
    ),
    (
        "operations/protocol/rollback_rest.rs",
        1,
        0,
        "this VTA's services; a document it publishes asks in `update_did_webvh`",
    ),
    (
        "operations/protocol/rollback_tsp.rs",
        1,
        0,
        "this VTA's services; a document it publishes asks in `update_did_webvh`",
    ),
    (
        "operations/protocol/rollback_webauthn.rs",
        1,
        0,
        "this VTA's services; a document it publishes asks in `update_did_webvh`",
    ),
    (
        "operations/protocol/service_lifecycle.rs",
        2,
        0,
        "this VTA's services; a document it publishes asks in `update_did_webvh`",
    ),
    (
        "operations/protocol/update_didcomm.rs",
        1,
        0,
        "this VTA's services; a document it publishes asks in `update_did_webvh`",
    ),
    (
        "operations/provision_integration/preconditions.rs",
        2,
        0,
        "makes a new DID and gives its keys out: `key-export`; its administrator is written as `acl::validate_entry_write` allows",
    ),
    (
        "operations/room_retirement_rights.rs",
        1,
        1,
        "the retirement of a DID that is not only a data room",
    ),
    (
        "trust_tasks/acl.rs",
        2,
        0,
        "entries: `acl::validate_entry_write` compares the caller's own, and asks the rights here for approve authority. Removing another's entry is the role's",
    ),
    (
        "trust_tasks/attestation.rs",
        1,
        0,
        "reads whether the seed can still be exported",
    ),
    ("trust_tasks/audit.rs", 1, 0, "reads the audit log"),
    (
        "trust_tasks/backup.rs",
        1,
        0,
        "backup and restore: `require_authority_over_all`",
    ),
    (
        "trust_tasks/consent.rs",
        6,
        0,
        "consents; one of no context: `require_authority_over_all`",
    ),
    (
        "trust_tasks/dids_changes.rs",
        0,
        1,
        "a word for a holder, and the end of a change",
    ),
    (
        "trust_tasks/contexts.rs",
        3,
        0,
        "asked again in the operation",
    ),
    ("trust_tasks/cred_vault.rs", 1, 0, "stores a credential"),
    (
        "trust_tasks/credential_exchange.rs",
        3,
        0,
        "pending requests",
    ),
    (
        "trust_tasks/did_templates.rs",
        1,
        0,
        "global templates: `require_authority_over_all`",
    ),
    (
        "trust_tasks/hosting_account.rs",
        1,
        0,
        "reads a hosting account",
    ),
    (
        "trust_tasks/keys.rs",
        4,
        0,
        "import and revoke ask again in the operation. A new name for a key, and the key an import is wrapped for, give no key away and change no document",
    ),
    (
        "trust_tasks/management.rs",
        1,
        0,
        "reloads this VTA's services",
    ),
    ("trust_tasks/metrics.rs", 1, 0, "reads the metrics"),
    (
        "trust_tasks/policy.rs",
        1,
        0,
        "policies: an administrator of the whole VTA that is not narrowed (`require_authority_over_all`)",
    ),
    (
        "trust_tasks/provision_integration.rs",
        1,
        0,
        "asked again in the operation",
    ),
    (
        "trust_tasks/rest_gate.rs",
        2,
        0,
        "a REST route that does a task's work; asked again in the operation",
    ),
    (
        "trust_tasks/services.rs",
        9,
        0,
        "this VTA's services; the document each publishes asks in `update_did_webvh`. Two of them only in a build without DIDComm, which refuses there",
    ),
    (
        "trust_tasks/webvh.rs",
        5,
        0,
        "which hosts this VTA publishes to, and refusals said before the operation's own",
    ),
];

const ROLE: &[&str] = &["require_admin()", "require_super_admin()"];
const RIGHTS: &[&str] = &[
    "key_authority::require(",
    "key_authority::refusal(",
    "key_authority::holds(",
    "require_key_authority(",
    "require_did_change(",
    "require_template_change(",
];

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            walk(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

#[test]
fn an_operation_that_asks_for_the_role_says_what_else_it_asks() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&src, &mut files);
    assert!(files.len() > 100, "the scan found the sources");
    let mut found: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for file in files {
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        if name.ends_with("_tests.rs")
            || ["tests.rs", "test_support.rs", "key_authority.rs"].contains(&name.as_str())
        {
            continue;
        }
        let text = production_part(&std::fs::read_to_string(&file).unwrap());
        let count = |needles: &[&str]| {
            text.lines()
                .filter(|l| !l.trim_start().starts_with("//") && !l.contains("fn "))
                .filter(|l| needles.iter().any(|n| l.contains(n)))
                .count()
        };
        let counts = (count(ROLE), count(RIGHTS));
        if counts != (0, 0) {
            let rel = file.strip_prefix(&src).unwrap().to_string_lossy();
            found.insert(rel.replace('\\', "/"), counts);
        }
    }
    let listed: BTreeMap<String, (usize, usize)> = PLACES
        .iter()
        .map(|(file, role, rights, _)| ((*file).to_string(), (*role, *rights)))
        .collect();
    let differ: Vec<_> = found
        .keys()
        .chain(listed.keys())
        .filter(|f| found.get(*f) != listed.get(*f))
        .map(|f| format!("{f}: found {:?}, listed {:?}", found.get(f), listed.get(f)))
        .collect();
    assert!(differ.is_empty(), "see this file's header.\n{differ:#?}");
}
