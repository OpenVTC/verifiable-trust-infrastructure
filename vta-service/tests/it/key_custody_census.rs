//! Every production call site that touches the raw master seed is listed here,
//! with the reason it may.
//!
//! # What this is guarding
//!
//! Every key the VTA holds is a pure function of the seed and a derivation
//! path. So code that loads the seed, or builds a BIP-32 root from it, can
//! reach *every* key, not just the one it meant to. FTL-29904 and the holes
//! found beside it were all reachable-by-a-network-caller code doing exactly
//! that with an authorization check that asked the wrong question:
//! `keys/create` deriving at a caller-chosen path, `keys/derive-and-sign`
//! signing as any path, and vault signing loading a key a caller named.
//!
//! `vta_keys::custody` (and `vta_service::operations::key_custody` above it) is
//! the door that asks the right questions: whose context owns this path, does
//! this record's path lie in its context, is this key in the resource's scope.
//! The raw primitives (`load_seed_bytes`, `SeedStore::get`,
//! `ExtendedSigningKey::from_seed`) stay public because boot, setup, rotation,
//! backup and the offline CLIs need the whole seed. This census makes each use
//! a reviewed decision rather than a habit.
//!
//! # When it fails
//!
//! - **A count went up / a file appeared:** you added a raw seed access. If the
//!   caller is network-reachable, don't. Go through `key_custody` (or add a
//!   door there). If it is genuinely boot / setup / offline, add or bump the
//!   entry below with a reason that says why no caller-chosen path or key id
//!   can reach it.
//! - **A count went down:** thank you. Lower the entry so it cannot silently
//!   grow back.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `(file, raw call sites, why this file may touch the seed)`.
const ALLOWED: &[(&str, usize, &str)] = &[
    // ── The primitives and the custody doors themselves ──────────────────
    (
        "vta-keys/src/seeds.rs",
        1,
        "defines load_seed_bytes; its one call is the external store read inside it",
    ),
    (
        "vta-keys/src/engine.rs",
        3,
        "the key engine (post-quantum design note §5.8.1): the seed load the custody doors derive through (KeyEngine::load_seed, crate-private), and the BIP-32 root behind public_key_at. Minting (entity, pre-rotation, sealed-transfer, did:key and slot keys) happens here, at paths allocated under a base the caller authorized, and returns only the keys minted; imported keys are wrapped and unwrapped here under the seed KEK; and instance_seed_store, the one accessor of the store itself, for seed rotation, backup and restore",
    ),
    (
        "vta-keys/src/custody.rs",
        6,
        "the custody doors, deriving from the seed the key engine loads: the root for an authorized record (holding the root privately), for an authorized PCS member key (returning only its domain-separated seed — the hidden-vetting domain, or the events key's own, VTI-EVT-212), for an authorized, bounded PCS key search inside one context's base (returning only which candidate matched), and for an instance secret at its fixed node in the reserved m/26'/10' subtree (returning only its domain-separated hash; rule 8, the HCP subject.id and ref keys); and a key the VTA recorded outside the key store, re-derived only at a path strictly inside its stored context base (derive_secret_in_base: did:webvh authorization keys and rotated methods)",
    ),
    (
        "vta-keys/src/derivation.rs",
        5,
        "derivation helpers taking a seed their caller already loaded; paths come from allocate_path under a caller-supplied base",
    ),
    (
        "vta-keys/src/lib.rs",
        6,
        "entity-key derivation helpers (ML-KEM-1024 template slot keys included) taking a caller-loaded seed at VTA-allocated bases",
    ),
    // ── Seed-wide operations, gated on instance authority ────────────────
    (
        "vta-service/src/operations/seeds.rs",
        2,
        "seed rotation: old and new seed to re-encrypt imported keys; gated by require_instance_authority",
    ),
    (
        "vta-service/src/trust_tasks/seeds.rs",
        1,
        "seed rotation: hands the engine's seed store to operations::seeds::rotate_seed, gated by require_instance_authority",
    ),
    (
        "vta-service/src/server.rs",
        1,
        "AppState::backup_access: the seed store for a backup's sealed seed and a restore's seed adoption, both instance-authority gated",
    ),
    (
        "vta-service/src/messaging/router.rs",
        1,
        "VtaState::backup_access: the DIDComm twin of AppState::backup_access",
    ),
    (
        "vta-service/src/operations/mod.rs",
        1,
        "backup descriptor deps: the seed store a backup seals the seed from, instance-authority gated",
    ),
    (
        "vta-service/src/trust_tasks/pcs_tests.rs",
        1,
        "test: rotates the seed under a PCS engine to prove its state still opens",
    ),
    // ── Boot, setup, status, offline CLIs: no network caller ─────────────
    (
        "vta-service/src/setup/from_toml.rs",
        2,
        "first-boot setup (no daemon running): mints the VTA's own keys",
    ),
    (
        "vta-service/src/main.rs",
        1,
        "offline, daemon stopped: applies a staged backup restore at boot, before anything reads the store",
    ),
    (
        "vta-tee/src/did_autogen.rs",
        1,
        "TEE first boot: autogenerates the VTA's own DID inside the enclave",
    ),
    (
        "vta-enclave/src/main.rs",
        1,
        "enclave boot, non-KMS fallback: applies a staged backup restore before anything reads the store",
    ),
];

/// The raw primitives. `seed_store.get()` is matched by receiver name, which is
/// how every call site in the workspace spells it.
const PATTERNS: &[&str] = &[
    "load_seed_bytes(",
    "ExtendedSigningKey::from_seed(",
    "seed_store.get()",
    "instance_seed_store(",
];

/// Crates whose production code can reach the seed, relative to the workspace.
const CRATES: &[&str] = &[
    "vta-service/src",
    "vta-keys/src",
    "vta-tee/src",
    "vta-enclave/src",
    "vta-backup/src",
    "vta-support/src",
    "vta-external/src",
];

#[test]
fn every_raw_seed_access_is_listed_with_its_reason() {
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
            if rel.ends_with("test_support.rs") || rel.contains("/test_support/") {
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
            None => problems.push(format!("  NEW   {file}: {n} raw seed access(es)")),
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
        "raw seed access census changed. Read the module documentation of \
         tests/key_custody_census.rs before updating ALLOWED:\n{}\n\ncurrent:\n{}",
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
            "{file}: a raw seed access needs a reason a reviewer can check"
        );
    }
}

/// VTI-KEY-113, VTI-VTA-009: both internal-authority loaders pass
/// `key_custody::require_internally_loadable`, and that gate refuses an
/// `update` and an `attestation` key. An `update` key signs only its
/// identity's history, through the history signer; an `attestation` key only
/// attestation artefacts, through `vta/dids/attest`. A loader that handed
/// either out would let the VTA sign as that role by any path.
#[test]
fn vti_key_113_vti_vta_009_the_internal_loaders_refuse_update_and_attestation_keys() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let read = |rel: &str| std::fs::read_to_string(workspace.join(rel)).unwrap();
    let secret = read("vta-service/src/operations/keys/secret.rs");
    for loader in ["get_key_secret_internal", "get_key_signer_internal"] {
        let body = function_body(&secret, &format!("pub async fn {loader}"))
            .unwrap_or_else(|| panic!("{loader} is not in keys/secret.rs"));
        assert!(
            count_calls(body, "require_internally_loadable(") == 1,
            "{loader} must pass key_custody::require_internally_loadable (VTI-KEY-113)"
        );
    }
    let custody = read("vta-service/src/operations/key_custody.rs");
    let gate = function_body(&custody, "pub async fn require_internally_loadable")
        .expect("key_custody::require_internally_loadable");
    assert!(
        gate.contains("IdentityKeyRole::Update"),
        "require_internally_loadable must refuse the update role"
    );
    assert!(
        gate.contains("IdentityKeyRole::Attestation"),
        "require_internally_loadable must refuse the attestation role (VTI-VTA-009)"
    );
}

/// The text of the function whose signature starts with `signature`, from it
/// to the brace closing its body.
fn function_body<'a>(text: &'a str, signature: &str) -> Option<&'a str> {
    let start = text.find(signature)?;
    let open = start + text[start..].find(") -> ")?;
    let open = open + text[open..].find('{')?;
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

/// Source with `#[cfg(test)]` modules removed. Test code builds roots from
/// fixed seeds all the time, and none of it ships.
fn production_part(text: &str) -> String {
    let mut out = String::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if line.trim() == "#[cfg(test)]"
            && lines
                .peek()
                .is_some_and(|next| next.trim_start().starts_with("mod "))
        {
            // Skip the module: track braces from its opening line.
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

/// `KeyUse::RaiseEntry` has one door (#3238 review): `require_raise_key_use`
/// is called only by `sign_raise_entry`, and `sign_raise_entry` only by the
/// key-role log append's raise signer. A second caller of either is a second
/// way to sign with a level-1 identity's update key, and must be reviewed as
/// such.
#[test]
fn the_raise_door_has_one_caller_each() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let callers = |name: &str| -> BTreeMap<String, usize> {
        let call = format!("{name}(");
        let definition = format!("fn {name}(");
        let mut found = BTreeMap::new();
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
                if rel.ends_with("_tests.rs") || rel.ends_with("test_support.rs") {
                    continue;
                }
                let text = production_part(&std::fs::read_to_string(&file).unwrap());
                let n = count_calls(&text, &call) - count_calls(&text, &definition);
                if n > 0 {
                    found.insert(rel, n);
                }
            }
        }
        found
    };
    assert_eq!(
        callers("require_raise_key_use"),
        BTreeMap::from([("vta-service/src/operations/keys/sign.rs".to_string(), 1)]),
    );
    assert_eq!(
        callers("sign_raise_entry"),
        BTreeMap::from([(
            "vta-service/src/operations/did_webvh/key_role_append.rs".to_string(),
            1
        )]),
    );
}
