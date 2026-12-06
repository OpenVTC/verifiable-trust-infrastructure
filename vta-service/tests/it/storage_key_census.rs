//! Every production place the storage key enters a store, or a keyspace is
//! reached around it, is listed here with the reason it may
//! (post-quantum-vta design note §5.8.2, "only the store holds the storage
//! key").
//!
//! # What this is guarding
//!
//! The storage key encrypts every keyspace but `bootstrap`. A store is given
//! it once, at boot (`Store::seal`), and hands out handles already encrypted;
//! keys derived from it come from the store for one named purpose
//! (`Store::derived_key`). So the key reaches only the handful of places that
//! derive it and seal a store. The ways around that stay public because the
//! store layer needs them:
//!
//! - `KeyspaceHandle::with_encryption` puts a key on one handle by hand. Only
//!   the TEE paths still do, deferred with the rest of the TEE work (D10).
//! - `Store::unsealed_keyspace` reads rows as they are on disk, whatever key
//!   wrote them: store maintenance only (moving rows into the hidden form, a
//!   restore's wipe of rows a previous key sealed).
//!
//! This census makes each use a reviewed decision rather than a habit.
//!
//! # When it fails
//!
//! - **A count went up / a file appeared:** open keyspaces from a sealed store
//!   instead (`Store::keyspace`, `CliStore`, `vta_support::store_format::seal`
//!   for an offline command). If the key genuinely has to enter a store here,
//!   or a row has to be reached around it, add or bump the entry with a reason
//!   a reviewer can check.
//! - **A count went down:** lower the entry so it cannot silently grow back.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `(file, call sites, why this file may)`.
const ALLOWED: &[(&str, usize, &str)] = &[
    // ── Where the key enters a store (`.seal(` / `store_format::seal(`) ───
    (
        "vta-service/src/server.rs",
        2,
        "run_with seals the daemon's store with the key boot derived; the TEE integrity manifest's MAC key is derived_key(IntegrityManifest)",
    ),
    (
        "vta-service/src/restore.rs",
        2,
        "a restore applied at boot seals the store under the key the restored seed yields; the persona correlation key is derived_key(PersonaCorrelation)",
    ),
    (
        "vta-service/src/embedded.rs",
        1,
        "the embedded VTA seals its store as soon as boot preparation derives the key, before any export can read it",
    ),
    (
        "vta-service/src/hardened_bootstrap.rs",
        1,
        "the hardened boot seals the store after the boot migration, before the JWT key is read",
    ),
    (
        "vta-service/src/main.rs",
        3,
        "offline commands (rotate-jwt, the seal check, sign-challenge) seal the store with the key load_storage_key_for_cli derived",
    ),
    (
        "vta-service/src/cli_store.rs",
        2,
        "CliStore seals the store it opens with the key load_storage_key_for_cli derived, and keeps no copy",
    ),
    (
        "vta-service/src/setup/from_toml.rs",
        3,
        "setup seals the store it creates under the key it derived, and its admin and staff seeding reopen and seal it",
    ),
    (
        "vta-support/src/seal.rs",
        2,
        "seal/unseal open the store offline and seal it with the key their caller derived",
    ),
    (
        "vta-support/src/store_format.rs",
        2,
        "store_format::seal is the offline door that seals; migrate reads every keyspace unsealed to move its rows into the hidden form",
    ),
    // ── Around the sealed store ─────────────────────────────────────────
    (
        "vta-backup/src/restore.rs",
        2,
        "a restore's wipe and its internal_keys reconcile reach rows a previous storage key sealed, which no sealed handle can read",
    ),
    // ── The TEE paths, deferred (D10) ───────────────────────────────────
    (
        "vta-service/src/tee_webvh.rs",
        1,
        "TEE did:webvh mint before the enclave's store is sealed (D10: TEE paths move with the TEE work)",
    ),
    (
        "vta-service/src/tee_webs.rs",
        2,
        "TEE did:webs mint before the enclave's store is sealed (D10: TEE paths move with the TEE work)",
    ),
    (
        "vta-tee/src/did_autogen.rs",
        1,
        "TEE DID auto-generation before the enclave's store is sealed (D10: TEE paths move with the TEE work)",
    ),
    (
        "vta-tee/src/admin_bootstrap.rs",
        1,
        "TEE Mode B admin bootstrap before the enclave's store is sealed (D10: TEE paths move with the TEE work)",
    ),
];

const PATTERNS: &[&str] = &[
    ".with_encryption(",
    "unsealed_keyspace(",
    ".seal(",
    "store_format::seal(",
    "derived_key(",
];

/// The store layer itself, where these are defined and used by design.
const STORE_LAYER: &[&str] = &["vti-common/src/store/"];

/// Crates whose production code can hold the storage key or a store.
const CRATES: &[&str] = &[
    "vta-service/src",
    "vta-keys/src",
    "vta-tee/src",
    "vta-enclave/src",
    "vta-backup/src",
    "vta-support/src",
    "vta-external/src",
    "vta-vault/src",
    "vta-persona/src",
    "vta-hcp/src",
    "vta-audit/src",
    "vta-policy/src",
    "vta-webvh/src",
    "vta-sweepers/src",
];

#[test]
fn every_storage_key_entry_is_listed_with_its_reason() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let mut actual: BTreeMap<String, usize> = BTreeMap::new();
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
            if rel.ends_with("test_support.rs")
                || rel.contains("/test_support/")
                || rel.ends_with("_tests.rs")
                || STORE_LAYER.iter().any(|s| rel.starts_with(s))
            {
                continue;
            }
            let text = production_part(&std::fs::read_to_string(&file).unwrap());
            let n: usize = PATTERNS.iter().map(|p| count_calls(&text, p)).sum();
            if n > 0 {
                actual.insert(rel, n);
            }
        }
    }

    let allowed: BTreeMap<&str, usize> = ALLOWED.iter().map(|(f, n, _)| (*f, *n)).collect();
    let mut problems = Vec::new();
    for (file, n) in &actual {
        match allowed.get(file.as_str()) {
            None => problems.push(format!("  NEW   {file}: {n} site(s)")),
            Some(a) if n > a => problems.push(format!("  GREW  {file}: {a} -> {n}")),
            Some(a) if n < a => problems.push(format!("  SHRANK {file}: {a} -> {n} (lower it)")),
            _ => {}
        }
    }
    for (file, a) in &allowed {
        if !actual.contains_key(*file) {
            problems.push(format!("  GONE  {file}: {a} -> 0 (remove the entry)"));
        }
    }
    assert!(
        problems.is_empty(),
        "storage key census changed. Read the module documentation of \
         tests/it/storage_key_census.rs before updating ALLOWED:\n{}\n\ncurrent:\n{}",
        problems.join("\n"),
        actual
            .iter()
            .map(|(f, n)| format!("    (\"{f}\", {n}, \"\"),"))
            .collect::<Vec<_>>()
            .join("\n"),
    );
}

#[test]
fn every_allowed_entry_states_a_reason() {
    for (file, _, reason) in ALLOWED {
        assert!(
            reason.len() >= 20,
            "{file}: a storage-key entry needs a reason a reviewer can check"
        );
    }
}

/// Source with `#[cfg(test)]` modules removed.
pub(crate) fn production_part(text: &str) -> String {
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
                if opened && depth <= 0 {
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

/// Occurrences of `pattern` outside `//` comments.
pub(crate) fn count_calls(text: &str, pattern: &str) -> usize {
    text.lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .map(|code| code.matches(pattern).count())
        .sum()
}

pub(crate) fn rust_files(dir: &Path) -> Vec<PathBuf> {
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
