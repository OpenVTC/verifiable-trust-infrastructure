//! Every production place a session-token key is written into config, with
//! the reason it may (post-quantum-vta design note §5.8.4, "the session key
//! becomes one object").
//!
//! A VTA's session-token key lives in the encrypted `KEYS` row
//! (`hardened:jwt_key`); `server::init_auth` reads it from there into a
//! `SessionTokenKey`, which cannot be cloned, printed or serialised. Config
//! is a fallback only where no row exists. Writing the key into
//! `auth.jwt_signing_key` puts it in a struct that is cloned, reloaded and
//! printed, so each such write is a reviewed decision.
//!
//! **A count went up / a file appeared:** leave the key in the `KEYS` row, or
//! justify the entry. **A count went down:** lower the entry.

use std::collections::BTreeMap;
use std::path::Path;

use super::source_scan::production_part;
use super::storage_key_census::{count_calls, rust_files};

/// `(file, writes, why this file may)`.
const ALLOWED: &[(&str, usize, &str)] = &[
    (
        "vta-config/src/lib.rs",
        1,
        "VTA_AUTH_JWT_SIGNING_KEY: an operator-supplied key, the config fallback init_auth reads when no KEYS row exists",
    ),
    (
        "vta-backup/src/restore.rs",
        1,
        "restoring a plain-environment backup onto a plain target, which has no KEYS row to hold it",
    ),
    (
        "vta-enclave/src/main.rs",
        1,
        "the TEE enclave's key is sealed under KMS, not in a KEYS row, and injected at boot (D10: moves with the TEE work)",
    ),
];

const PATTERN: &str = "jwt_signing_key = Some(";

const CRATES: &[&str] = &[
    "vta-service/src",
    "vta-config/src",
    "vta-backup/src",
    "vta-support/src",
    "vta-tee/src",
    "vta-enclave/src",
];

#[test]
fn every_session_key_write_into_config_is_listed() {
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
            if rel.ends_with("test_support.rs") || rel.ends_with("_tests.rs") {
                continue;
            }
            let text = production_part(&std::fs::read_to_string(&file).unwrap());
            let n = count_calls(&text, PATTERN);
            if n > 0 {
                actual.insert(rel, n);
            }
        }
    }
    let allowed: BTreeMap<&str, usize> = ALLOWED.iter().map(|(f, n, _)| (*f, *n)).collect();
    let mut problems = Vec::new();
    for (file, n) in &actual {
        match allowed.get(file.as_str()) {
            None => problems.push(format!("  NEW   {file}: {n}")),
            Some(a) if n != a => problems.push(format!("  CHANGED {file}: {a} -> {n}")),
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
        "session-key census changed (read the module docs):\n{}",
        problems.join("\n")
    );
    assert!(ALLOWED.iter().all(|(_, _, why)| !why.is_empty()));
}
