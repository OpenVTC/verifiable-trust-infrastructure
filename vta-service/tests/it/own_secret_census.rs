//! Every read of this VTA's own secrets goes through a door that refuses a
//! retired key (#3284 sixth review, S8; VTI-KEY-122, VTI-KEY-125).
//!
//! # What this is guarding
//!
//! While a rotation of the VTA's own DID is pending and its host has refused
//! the keys held (or a boot presumes so), those keys are retired, and a
//! retired key is used for nothing, at any door. Two doors make that hold:
//!
//! - **The resolver's**: `own_identity::own_secret`, the one production read
//!   of a secret from a secrets resolver. Reply proofs, originated requests
//!   and pushes, consent and step-up requests, the first-enable handshake,
//!   audit checkpoints and a session's keys all read through it.
//! - **The store's**: `key_custody::require_key_in_force`, which every
//!   internal-authority load of a key record passes
//!   (`get_key_secret_internal`, `get_key_signer_internal`), refusing the
//!   material refused (`own_refused_material`): the issuer and VC-issuance
//!   signers, the sealed-transfer producer key.
//!
//! The sixth review found three signers that read the resolver directly and
//! signed with a refused key; this census keeps a fourth from appearing.
//!
//! # When it fails
//!
//! - **A count went up / a file appeared:** you read a secret from a resolver
//!   directly. Use `own_identity::own_secret` instead. If the read only tests
//!   whether a secret is held (and signs nothing), add or bump the entry with
//!   a reason saying so.
//! - **A count went down:** lower the entry so it cannot silently grow back.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `(file, direct resolver reads, why this file may read directly)`.
const ALLOWED: &[(&str, usize, &str)] = &[
    (
        "vta-service/src/operations/own_identity.rs",
        1,
        "own_secret itself: the door, refusing a retired own key before it reads",
    ),
    (
        "vta-service/src/server.rs",
        2,
        "connect_once's belt after a session is installed: whether the shared resolver and the \
         session's copy still hold an own key, to take a retired one out of the copy; nothing \
         is signed with what it reads",
    ),
];

const PATTERN: &str = ".get_secret(";

#[test]
fn every_own_secret_read_goes_through_a_gated_door() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let mut actual: BTreeMap<String, usize> = BTreeMap::new();
    for file in rust_files(&workspace.join("vta-service/src")) {
        let rel = file
            .strip_prefix(workspace)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel.ends_with("_tests.rs")
            || rel.ends_with("/tests.rs")
            || rel.ends_with("test_support.rs")
        {
            continue;
        }
        let text = production_part(&std::fs::read_to_string(&file).unwrap());
        let n = count_calls(&text, PATTERN);
        if n > 0 {
            actual.insert(rel, n);
        }
    }
    let allowed: BTreeMap<&str, usize> = ALLOWED.iter().map(|(f, n, _)| (*f, *n)).collect();
    let mut problems = Vec::new();
    for (file, n) in &actual {
        match allowed.get(file.as_str()) {
            None => problems.push(format!("  NEW   {file}: {n}")),
            Some(a) if a != n => problems.push(format!("  COUNT {file}: {a} -> {n}")),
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
        "direct reads of a secret from a resolver changed; read own secrets through \
         own_identity::own_secret, or justify the read in tests/it/own_secret_census.rs:\n{}",
        problems.join("\n"),
    );
}

#[test]
fn every_allowed_entry_states_a_reason() {
    for (file, _, reason) in ALLOWED {
        assert!(
            reason.len() >= 20,
            "{file}: a direct read needs a reason a reviewer can check"
        );
    }
}

/// The store's door: both internal-authority loaders pass
/// `require_key_in_force`, and it refuses the material refused.
#[test]
fn the_store_loaders_refuse_the_material_refused() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let read = |rel: &str| std::fs::read_to_string(workspace.join(rel)).unwrap();
    let secret = read("vta-service/src/operations/keys/secret.rs");
    for loader in ["get_key_secret_internal", "get_key_signer_internal"] {
        let body = function_body(&secret, loader)
            .unwrap_or_else(|| panic!("{loader} is not in keys/secret.rs"));
        assert!(
            body.contains("require_key_in_force("),
            "{loader} must pass key_custody::require_key_in_force"
        );
    }
    let custody = read("vta-service/src/operations/key_custody.rs");
    let gate = function_body(&custody, "require_key_in_force").expect("require_key_in_force");
    assert!(
        gate.contains("own_refused_material("),
        "require_key_in_force must refuse the own material refused"
    );
}

/// The text of `fn name`'s body: from its signature to the brace closing it.
fn function_body<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let start = text.find(&format!("fn {name}"))?;
    let open = start + text[start..].find('{')?;
    let mut depth = 0i32;
    for (i, c) in text[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[start..open + i + 1]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Source with `#[cfg(test)]` modules removed.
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
fn count_calls(text: &str, pattern: &str) -> usize {
    text.lines()
        .map(|l| l.split("//").next().unwrap_or(""))
        .map(|code| code.matches(pattern).count())
        .sum()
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
