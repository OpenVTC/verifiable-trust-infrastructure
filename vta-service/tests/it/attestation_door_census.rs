//! VTI-VTA-009: an `attestation` key signs through one door,
//! `vta/dids/attest/0.1` (`operations::did_attest`), which parses the
//! artefact, checks the caller's `sign-attestation`, signs with every active
//! attestation key and records the signing. This census fails on any other
//! use of the VTA's keys by role that could sign with one.
//!
//! `SelfKeys::signing` is a key-role identity's first `attestation` key, and
//! `SelfKeys::attestation` every one of them. Each use outside the door is
//! listed here with why it does not sign an artefact past it: a level-1
//! issuance path (an identity with no `attestation` role, which the door does
//! not apply to, VTI-KEY-195, and whose loader refuses an `attestation` key
//! anyway), or a check that **refuses** an attestation key for operational
//! material. A new use is a reviewer's decision, recorded by adding a row.
//!
//! This is not the enforcement. It reads `vta-service/src` for two textual
//! patterns, so it notices new by-role reach and nothing else: not a key
//! reached by its record id, nor another crate. What holds an attestation key
//! to the door is its custodian binding — `key_custody::require_key_use` in
//! the oracle and `require_internally_loadable` in the loaders refuse a key
//! bound to `attestation`, and every key-role identity's attestation keys are
//! bound (`did:webvh` by its plan, `did:webs` by `did_webs::bindings`).

use std::path::Path;

/// Each pattern that names a role key, per file outside tests, and how many
/// times it may appear.
const ALLOWED: &[(&str, &str, usize, &str)] = &[
    (
        "vta-service/src/operations/did_attest.rs",
        "keys.attestation",
        4,
        "the door itself: the identity's active attestation keys sign the proof set, and \
         `preflight` selects them before a caller's side effects (R2.1)",
    ),
    (
        "vta-service/src/operations/credentials.rs",
        ".signing.",
        2,
        "load_vta_issuer_signer: the level-1 issuer key; at level 2 or 3 issue_credential goes \
         through the door, and the loader refuses an attestation key",
    ),
    (
        "vta-service/src/operations/provision_integration/vta_keys.rs",
        ".signing.",
        2,
        "load_vta_vc_issuance_signer: the level-1 issuer key; at level 2 or 3 the authorization \
         credential goes through the door, and the loader refuses an attestation key",
    ),
    (
        "vta-service/src/operations/provision_integration/vta_keys.rs",
        "keys.attestation",
        1,
        "require_own_operational_key: refuses an attestation key for the producer assertion",
    ),
    (
        "vta-service/src/operations/room_host.rs",
        "keys.attestation",
        1,
        "require_own_operational_key: refuses an attestation key for the room owner's key",
    ),
];

const PATTERNS: &[&str] = &[".signing.", "keys.attestation"];

/// The non-test text of a source file: everything before its first
/// top-level `#[cfg(test)]` module.
fn production(text: &str) -> &str {
    let mut at = 0;
    while let Some(i) = text[at..].find("\n#[cfg(") {
        let start = at + i + 1;
        let line_end = text[start..].find('\n').map_or(text.len(), |e| start + e);
        let attribute = &text[start..line_end];
        let after = text[line_end..].trim_start_matches('\n');
        if attribute.contains("test") && (after.starts_with("mod ") || after.starts_with("#[path"))
        {
            return &text[..start];
        }
        at = line_end;
    }
    text
}

fn walk(dir: &Path, out: &mut Vec<std::path::PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            walk(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The identifier immediately before byte `i` of `text`.
fn word_before(text: &str, i: usize) -> &str {
    text[..i]
        .rsplit(|c: char| !(c.is_alphanumeric() || c == '_'))
        .next()
        .unwrap_or("")
}

#[test]
fn vti_vta_009_only_the_attestation_door_signs_with_an_attestation_key() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let mut files = Vec::new();
    walk(&workspace.join("vta-service/src"), &mut files);
    let mut found = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(workspace)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        // Test files, and `self_keys.rs`, which defines the roles.
        if name.ends_with("_tests.rs") || name == "tests.rs" || rel.ends_with("src/self_keys.rs") {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        let text = production(&text);
        for pattern in PATTERNS {
            // Only a `SelfKeys` value: `secrets.signing` is the boot-time own
            // secret set, and `vm_ids.signing`, `plan.signing` and `ids.signing`
            // are other types.
            let count = text
                .match_indices(pattern)
                .filter(|(i, _)| match *pattern {
                    ".signing." => matches!(word_before(text, *i), "keys" | "self_keys"),
                    _ => true,
                })
                .count();
            if count > 0 {
                found.push((rel.clone(), *pattern, count));
            }
        }
    }
    let mut unexpected = Vec::new();
    for (file, pattern, count) in &found {
        match ALLOWED
            .iter()
            .find(|(f, p, _, _)| f == file && p == pattern)
        {
            Some((_, _, allowed, _)) if count <= allowed => {}
            _ => unexpected.push(format!("{file}: `{pattern}` x{count}")),
        }
    }
    assert!(
        unexpected.is_empty(),
        "a use of the VTA's keys by role outside the attestation door (VTI-VTA-009); sign an \
         attestation artefact through operations::did_attest, or add a row to ALLOWED saying \
         why this use cannot: {unexpected:#?}"
    );
    for (file, pattern, _, reason) in ALLOWED {
        assert!(
            reason.len() >= 20,
            "{file} `{pattern}`: give a reason a reviewer can check"
        );
        assert!(
            found.iter().any(|(f, p, _)| f == file && p == pattern),
            "{file} `{pattern}` is allowed but no longer used: remove its row"
        );
    }
}
