//! Census: a crate names a keyspace it does not own only where that reach is
//! listed here, with its reason (post-quantum-vta design note, §5.8.3).
//!
//! [`vta_keyspaces::OWNERS`] gives every keyspace one owning crate. This test
//! scans every workspace crate's production source for `keyspaces::NAME`
//! (`vta_keyspaces::NAME`, or `crate::keyspaces::NAME` in `vta-service`, which
//! re-exports them) and fails on:
//!
//! - **NEW**: a crate naming a keyspace another crate owns, not listed in
//!   [`REACHES`]. Hand the subsystem a handle from its owner's API instead, or
//!   list the reach with why the crate needs that keyspace itself.
//! - **GONE**: a listed reach that no longer happens. Remove it; the list only
//!   shrinks.
//!
//! The granularity is the crate, which is what a dependency edge can enforce.
//! Within `vta-service`, which files reach which `AppState` keyspace is frozen
//! by `vta-service/tests/it/keyspace_reach_census.rs`.
//!
//! `vtc-service` is not scanned: its `keyspaces` module names a different
//! store's keyspaces.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

/// `(crate, keyspace, why)`: a crate naming a keyspace it does not own.
const REACHES: &[(&str, &str, &str)] = &[
    (
        "vta-backup",
        "acl",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "app_state",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "audit",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "bootstrap",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "calendar",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "collection",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "consent",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "consent_approvers",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "contexts",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "did_templates",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "external_accounts",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "external_secrets",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "imported_secrets",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "internal_keys",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "keys",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "memory",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "notifications",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "pcs_engine",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "persona",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "vault",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "webs",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-backup",
        "webvh",
        "whole-store backup: the encrypted export reads, and the staged restore writes, every backed-up keyspace",
    ),
    (
        "vta-service",
        "audit",
        "composition root: opens it at boot and in the offline CLIs and passes the handle to the owner's API; which vta-service files reach it is frozen by `keyspace_reach_census`",
    ),
    (
        "vta-service",
        "audit_checkpoint",
        "composition root: opens it at boot and in the offline CLIs and passes the handle to the owner's API; which vta-service files reach it is frozen by `keyspace_reach_census`",
    ),
    (
        "vta-service",
        "audit_key",
        "composition root: opens it at boot and in the offline CLIs and passes the handle to the owner's API; which vta-service files reach it is frozen by `keyspace_reach_census`",
    ),
    (
        "vta-service",
        "backup_bundles",
        "composition root: opens it at boot and in the offline CLIs and passes the handle to the owner's API; which vta-service files reach it is frozen by `keyspace_reach_census`",
    ),
    (
        "vta-service",
        "bootstrap",
        "composition root: opens it at boot and in the offline CLIs and passes the handle to the owner's API; which vta-service files reach it is frozen by `keyspace_reach_census`",
    ),
    (
        "vta-service",
        "contexts",
        "composition root: opens it at boot and in the offline CLIs and passes the handle to the owner's API; which vta-service files reach it is frozen by `keyspace_reach_census`",
    ),
    (
        "vta-service",
        "hcp_transfers",
        "composition root: opens it at boot and in the offline CLIs and passes the handle to the owner's API; which vta-service files reach it is frozen by `keyspace_reach_census`",
    ),
    (
        "vta-service",
        "imported_secrets",
        "composition root: opens it at boot and in the offline CLIs and passes the handle to the owner's API; which vta-service files reach it is frozen by `keyspace_reach_census`",
    ),
    (
        "vta-service",
        "internal_keys",
        "composition root: opens it at boot and in the offline CLIs and passes the handle to the owner's API; which vta-service files reach it is frozen by `keyspace_reach_census`",
    ),
    (
        "vta-service",
        "keys",
        "composition root: opens it at boot and in the offline CLIs and passes the handle to the owner's API; which vta-service files reach it is frozen by `keyspace_reach_census`",
    ),
    (
        "vta-service",
        "persona",
        "composition root: opens it at boot and in the offline CLIs and passes the handle to the owner's API; which vta-service files reach it is frozen by `keyspace_reach_census`",
    ),
    (
        "vta-service",
        "policy",
        "composition root: opens it at boot and in the offline CLIs and passes the handle to the owner's API; which vta-service files reach it is frozen by `keyspace_reach_census`",
    ),
    (
        "vta-service",
        "vault",
        "composition root: opens it at boot and in the offline CLIs and passes the handle to the owner's API; which vta-service files reach it is frozen by `keyspace_reach_census`",
    ),
    (
        "vta-service",
        "webvh",
        "composition root: opens it at boot and in the offline CLIs and passes the handle to the owner's API; which vta-service files reach it is frozen by `keyspace_reach_census`",
    ),
    (
        "vta-support",
        "acl",
        "the store's seal record and integrity anchor live in the ACL keyspace (`seal`, `store_format`)",
    ),
    (
        "vta-support",
        "keys",
        "restore check: whether a counter or a kept `ties` row can be read, so that the person who restores is told; it only reads",
    ),
    (
        "vta-support",
        "webs",
        "restore check: whether a counter or a kept `ties` row can be read, so that the person who restores is told; it only reads",
    ),
    (
        "vta-support",
        "webvh",
        "restore check: whether a counter or a kept `ties` row can be read, so that the person who restores is told; it only reads",
    ),
    (
        "vta-tee",
        "bootstrap",
        "the KMS-protected boot keyspace holds the TEE integrity manifest and anchor MAC (TEE, set aside under D10)",
    ),
    (
        "vta-tee",
        "contexts",
        "TEE bootstrap creates the contexts of the VTA's own DID and first administrator (TEE, set aside under D10)",
    ),
    (
        "vta-tee",
        "keys",
        "TEE bootstrap mints the VTA's own DID keys and the first administrator's key (TEE, set aside under D10)",
    ),
    (
        "vta-tee",
        "webvh",
        "the level-1 first boot reads the own-raise marker (`webvh_store::own_raised`) to tell an interrupted level-2 boot from its own (TEE, set aside under D10)",
    ),
];

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("vta-keyspaces sits inside the workspace")
        .to_path_buf()
}

/// The `[workspace] members` of the root manifest.
fn workspace_members(root: &Path) -> Vec<String> {
    let manifest = fs::read_to_string(root.join("Cargo.toml")).expect("workspace manifest");
    let start = manifest
        .find("members = [")
        .expect("the workspace manifest lists its members");
    let rest = &manifest[start + "members = [".len()..];
    let list = &rest[..rest.find(']').expect("the members list closes")];
    list.lines()
        .map(|line| line.split('#').next().unwrap_or_default())
        .flat_map(|line| line.split(','))
        .map(|m| m.trim().trim_matches('"').to_string())
        .filter(|m| !m.is_empty())
        .collect()
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("source directory is readable") {
        let path = entry.expect("readable dir entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "tests") {
                continue;
            }
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            let name = path.file_name().unwrap().to_string_lossy();
            if name == "tests.rs" || name.ends_with("_tests.rs") || name.starts_with("test_support")
            {
                continue;
            }
            out.push(path);
        }
    }
}

/// Source with `#[cfg(test)] mod` blocks removed.
fn production_part(text: &str) -> String {
    let mut out = String::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if line.trim() == "#[cfg(test)]"
            && lines
                .peek()
                .is_some_and(|next| next.trim_start().starts_with("mod "))
        {
            let mut depth = 0i32;
            let mut opened = false;
            for inner in lines.by_ref() {
                for c in inner.chars() {
                    match c {
                        '{' => {
                            depth += 1;
                            opened = true;
                        }
                        '}' => depth -= 1,
                        _ => {}
                    }
                }
                if (opened && depth <= 0) || (!opened && inner.trim_end().ends_with(';')) {
                    break;
                }
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// `NAME -> keyspace` for every `pub const NAME: &str = "keyspace";` in the
/// registry that names a keyspace in `ALL`.
fn constants() -> BTreeMap<String, String> {
    let text = fs::read_to_string(workspace_root().join("vta-keyspaces/src/lib.rs"))
        .expect("registry source");
    let all: BTreeSet<&str> = vta_keyspaces::ALL.iter().copied().collect();
    text.lines()
        .filter_map(|line| {
            let rest = line.trim().strip_prefix("pub const ")?;
            let (name, rest) = rest.split_once(": &str = \"")?;
            let (value, _) = rest.split_once('"')?;
            all.contains(value)
                .then(|| (name.to_string(), value.to_string()))
        })
        .collect()
}

/// Every `(crate, keyspace)` where a crate's production source names a keyspace
/// it does not own.
fn cross_owner_reaches() -> BTreeSet<(String, String)> {
    let root = workspace_root();
    let names = constants();
    assert!(
        names.len() == vta_keyspaces::ALL.len(),
        "found {} keyspace constants for {} keyspaces; the registry parse has drifted",
        names.len(),
        vta_keyspaces::ALL.len()
    );
    let mut found = BTreeSet::new();
    for member in workspace_members(&root) {
        if member == "vta-keyspaces" || member == "vtc-service" {
            continue;
        }
        let krate = member.rsplit('/').next().unwrap().to_string();
        let src = root.join(&member).join("src");
        if !src.is_dir() {
            continue;
        }
        let mut files = Vec::new();
        rust_files(&src, &mut files);
        for path in files {
            let text = production_part(&fs::read_to_string(&path).expect("readable source"));
            for (i, _) in text.match_indices("keyspaces::") {
                let tail = &text[i + "keyspaces::".len()..];
                let ident: String = tail
                    .chars()
                    .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                    .collect();
                let Some(keyspace) = names.get(&ident) else {
                    continue;
                };
                let owner = vta_keyspaces::owner_of(keyspace).expect("every keyspace is owned");
                if owner != krate {
                    found.insert((krate.clone(), keyspace.clone()));
                }
            }
        }
    }
    found
}

#[test]
fn a_crate_names_a_keyspace_it_does_not_own_only_where_listed() {
    let found = cross_owner_reaches();
    assert!(
        found.len() > 20,
        "the census found only {} cross-owner reaches; the scan has stopped seeing them, \
         so a pass here would prove nothing",
        found.len()
    );
    let listed: BTreeSet<(String, String)> = REACHES
        .iter()
        .map(|(c, k, _)| (c.to_string(), k.to_string()))
        .collect();
    let mut drift: Vec<String> = found
        .difference(&listed)
        .map(|(c, k)| {
            format!(
                "  NEW   {c} names `{k}` (owned by {})",
                vta_keyspaces::owner_of(k).unwrap()
            )
        })
        .collect();
    drift.extend(
        listed
            .difference(&found)
            .map(|(c, k)| format!("  GONE  {c} no longer names `{k}`")),
    );
    assert!(
        drift.is_empty(),
        "cross-owner keyspace reaches differ from REACHES:\n\n{}\n\n\
         NEW: take the keyspace through its owner's API, or list the reach with why this \
         crate needs it. GONE: remove the entry; the list only shrinks.",
        drift.join("\n")
    );
}

#[test]
fn every_listed_reach_names_a_keyspace_and_a_reason() {
    let mut seen = BTreeSet::new();
    for (krate, keyspace, why) in REACHES {
        let owner = vta_keyspaces::owner_of(keyspace)
            .unwrap_or_else(|| panic!("{krate}: `{keyspace}` is not a keyspace"));
        assert_ne!(
            owner, *krate,
            "{krate} owns `{keyspace}`; it needs no entry"
        );
        assert!(
            !why.trim().is_empty(),
            "{krate} → `{keyspace}` gives no reason"
        );
        assert!(
            seen.insert((krate, keyspace)),
            "{krate} → `{keyspace}` is listed twice"
        );
    }
}
