//! The decryption hold is honoured at exactly one door (VTI-KEY-236,
//! VTI-CTX-033 item 4; CONVENTIONS §8 "Who may use a `retiring` key").
//!
//! # What this is guarding
//!
//! A retired or revoked key is refused for every use — signing, encryption and
//! decryption alike — by every party and at every interface, with one
//! exception: a removed `messaging` key's decryption hold, during which its
//! private half goes to a holder of record the hold names, through
//! `vta/contexts/secrets/2.0`, as `retiring`, for decryption only. Every other
//! door — `keys/export-secret`, `keys/unwrap-cek`, signing, the VTA's own
//! decryption — must treat the key as retired (VTI-KEY-236 item 4).
//!
//! In code the exception is `key_custody::InForce::DecryptionHoldToHolder`,
//! the one mode under which `key_custody::in_decryption_hold` is consulted. So
//! the hold reaches no other door as long as:
//!
//! - `InForce::DecryptionHoldToHolder` is named only by key custody itself
//!   (its definition, the gate that reads it and the derivation that passes
//!   it), the export step that maps the release's `ReleaseState::Retiring` to
//!   it, and the 2.0 release decision;
//! - `in_decryption_hold` is called only under that mode; and
//! - `derive_held_record_key_for_holder` is called only by that export step;
//! - `release_under_context_secrets_release` is called only by the 2.0
//!   release's delivery; and
//! - `ReleaseState::Retiring` is built only by the release decision.
//!
//! `test_support.rs` is read too: a fixture that honoured the hold would be a
//! door the other censuses do not see.
//!
//! # When it fails
//!
//! - **A count went up / a file appeared:** a door started honouring the
//!   hold. VTI-KEY-236 says no other door may; take the reference out. If the
//!   change is to the one door itself, update the count with the reason.
//! - **A count went down:** lower the entry so it cannot silently grow back.

use super::own_secret_census::{count_calls, rust_files};
use super::source_scan::production_part;
use std::collections::BTreeMap;
use std::path::Path;

/// `(pattern, [(file, count)])`: where each name of the exception may appear
/// in production code (comments and whitespace stripped).
const ALLOWED: &[(&str, &[(&str, usize)])] = &[
    (
        "DecryptionHoldToHolder",
        &[
            ("vta-service/src/operations/key_custody.rs", 4),
            ("vta-service/src/operations/keys/secret.rs", 3),
            ("vta-service/src/operations/context_secrets_release.rs", 1),
        ],
    ),
    (
        "in_decryption_hold(",
        &[
            ("vta-service/src/operations/key_custody.rs", 3),
            ("vta-service/src/operations/keys/secret.rs", 1),
        ],
    ),
    (
        "derive_held_record_key_for_holder(",
        &[
            ("vta-service/src/operations/key_custody.rs", 1),
            ("vta-service/src/operations/keys/secret.rs", 1),
        ],
    ),
    (
        "release_under_context_secrets_release(",
        &[
            ("vta-service/src/operations/keys/secret.rs", 1),
            ("vta-service/src/operations/context_secrets_release.rs", 1),
        ],
    ),
    (
        "ReleaseState::Retiring",
        &[
            ("vta-service/src/operations/keys/secret.rs", 1),
            ("vta-service/src/operations/context_secrets_release.rs", 4),
        ],
    ),
];

#[test]
fn vti_key_236_the_decryption_hold_is_honoured_at_one_door_only() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let files = rust_files(&workspace.join("vta-service/src"));
    let mut problems = Vec::new();
    for (pattern, allowed) in ALLOWED {
        let mut actual: BTreeMap<String, usize> = BTreeMap::new();
        for file in &files {
            let rel = file
                .strip_prefix(workspace)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            if rel.ends_with("_tests.rs") || rel.ends_with("/tests.rs") {
                continue;
            }
            let text = production_part(&std::fs::read_to_string(file).unwrap());
            let n = count_calls(&text, pattern);
            if n > 0 {
                actual.insert(rel, n);
            }
        }
        let allowed: BTreeMap<&str, usize> = allowed.iter().copied().collect();
        for (file, n) in &actual {
            match allowed.get(file.as_str()) {
                None => problems.push(format!("  NEW   `{pattern}` {file}: {n}")),
                Some(a) if a != n => {
                    problems.push(format!("  COUNT `{pattern}` {file}: {a} -> {n}"))
                }
                _ => {}
            }
        }
        for (file, a) in &allowed {
            if !actual.contains_key(*file) {
                problems.push(format!(
                    "  GONE  `{pattern}` {file}: {a} -> 0 (remove the entry)"
                ));
            }
        }
    }
    assert!(
        problems.is_empty(),
        "the decryption hold (VTI-KEY-236) is honoured outside its one door, or the census is \
         stale; see tests/it/decryption_hold_census.rs:\n{}",
        problems.join("\n"),
    );
}
