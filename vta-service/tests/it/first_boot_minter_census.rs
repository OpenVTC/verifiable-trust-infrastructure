//! VTI-VTA-008, VTI-KEY-196: the VTA's own level-2 did:webvh is minted at
//! first boot with no step-up — there is no principal yet to approve it — so
//! the minter (`did_webvh::key_roles::create_own_identity`) must be reachable
//! from first boot and from nowhere else: `vta setup`, and a TEE first boot
//! (`tee_webvh::maybe_generate_key_role_vta_did`, called by `vta-enclave`'s
//! `main` before any transport is up) — never a route, a Trust Task, a
//! DIDComm or TSP handler.
//!
//! The enforcement is the type: the minter takes a
//! `first_boot::FirstBootAuthority`, whose fields are private to
//! `vta_service::first_boot`, so only that module builds one, through
//! `setup()` (feature `setup`), `tee_first_boot()` (feature `tee`) and a
//! `cfg(test)` one. This census keeps each constructor to its one caller: it
//! fails on any production file that names the token, a constructor or the
//! minter beyond the files listed here, on a constructor named anywhere but
//! its one caller, on another constructor of the token, and on a call of the
//! TEE mint from anywhere but `vta-enclave`'s `main`.
//! Runtime proof that the network path is unaffected lives beside the
//! harness test (`trust_tasks::own_level2_tests`): a network
//! `vta/dids/create` at level 2 is still held for its bound step-up, and the
//! minter refuses once the VTA has an identity.

use super::source_scan::production_part;
use std::path::Path;

/// Files allowed to name each pattern outside tests, and why.
const ALLOWED: &[(&str, &str, &str)] = &[
    (
        "vta-service/src/first_boot.rs",
        "FirstBootAuthority",
        "the token's definition and its constructors",
    ),
    (
        "vta-service/src/first_boot.rs",
        "create_own_identity",
        "the token's documentation names the minter it unlocks",
    ),
    (
        "vta-service/src/setup/from_toml.rs",
        "FirstBootAuthority",
        "first-boot setup constructs the token to mint the level-2 own identity",
    ),
    (
        "vta-service/src/setup/from_toml.rs",
        "create_own_identity",
        "first-boot setup calls the minter (and the did:webs one, on its own authority)",
    ),
    (
        "vta-service/src/tee_webvh.rs",
        "FirstBootAuthority",
        "the TEE first boot constructs the token to mint the enclave's level-2 identity",
    ),
    (
        "vta-service/src/tee_webvh.rs",
        "create_own_identity",
        "the TEE first boot calls the minter",
    ),
    (
        "vta-service/src/operations/did_webvh/key_roles.rs",
        "FirstBootAuthority",
        "the minter's parameter: it takes the token, it cannot make one",
    ),
    (
        "vta-service/src/operations/did_webvh/key_roles.rs",
        "create_own_identity",
        "the minter's definition",
    ),
    (
        "vta-service/src/tee_webvh.rs",
        "maybe_generate_key_role_vta_did",
        "the TEE mint's definition",
    ),
    (
        "vta-enclave/src/main.rs",
        "maybe_generate_key_role_vta_did",
        "the enclave's first boot calls the TEE mint, before any transport is up",
    ),
];

const PATTERNS: &[&str] = &[
    "FirstBootAuthority",
    "create_own_identity",
    "maybe_generate_key_role_vta_did",
];

/// Each constructor of the token and the one file allowed to call it.
const CONSTRUCTORS: &[(&str, &str)] = &[
    (
        "FirstBootAuthority::setup(",
        "vta-service/src/setup/from_toml.rs",
    ),
    (
        "FirstBootAuthority::tee_first_boot(",
        "vta-service/src/tee_webvh.rs",
    ),
];

/// Files that name `did_webs`'s own first-boot minter, which shares the name:
/// its definition and re-export, and the TEE first boot that calls it.
const WEBS_MINTER: &[&str] = &[
    "vta-service/src/operations/did_webs/own_identity.rs",
    "vta-service/src/operations/did_webs/mod.rs",
    "vta-service/src/tee_webs.rs",
];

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

/// Every production source file of the crates that could reach the minter:
/// `vta-service` and the front-ends built on it.
fn production_files(workspace: &Path) -> Vec<(String, String)> {
    let mut files = Vec::new();
    for dir in ["vta-service/src", "vta-enclave/src"] {
        walk(&workspace.join(dir), &mut files);
    }
    files
        .into_iter()
        .filter_map(|file| {
            let rel = file
                .strip_prefix(workspace)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let name = file.file_name().unwrap().to_string_lossy().to_string();
            if name.ends_with("_tests.rs") || name == "tests.rs" {
                return None;
            }
            let text = std::fs::read_to_string(&file).unwrap();
            Some((rel, production_part(&text)))
        })
        .collect()
}

/// Who may name what, from [`ALLOWED`], [`CONSTRUCTORS`] and [`WEBS_MINTER`]:
/// the offending `file: pattern` pairs in `files`.
fn unexpected_reach(files: &[(String, String)]) -> Vec<String> {
    let mut unexpected = Vec::new();
    for (rel, text) in files {
        for pattern in PATTERNS {
            if !text.contains(pattern) {
                continue;
            }
            // `did_webs` has a `create_own_identity` of its own (a did:webs
            // VTA's, which refuses once the VTA has an identity and takes no
            // claims). Its files are listed by name, each a reviewer's
            // decision; any other file naming the name is flagged, whatever
            // path it imports it by (`use super::key_roles::…` included).
            if *pattern == "create_own_identity" && WEBS_MINTER.contains(&rel.as_str()) {
                continue;
            }
            if !ALLOWED.iter().any(|(f, p, _)| f == rel && p == pattern) {
                unexpected.push(format!("{rel}: `{pattern}`"));
            }
        }
        for (constructor, caller) in CONSTRUCTORS {
            if text.contains(constructor) && rel != caller {
                unexpected.push(format!("{rel}: `{constructor}`"));
            }
        }
    }
    unexpected
}

#[test]
fn vti_vta_008_the_first_boot_minter_is_reached_only_from_first_boot() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let files = production_files(workspace);
    let unexpected = unexpected_reach(&files);
    assert!(
        unexpected.is_empty(),
        "the level-2 first-boot minter is reachable outside first boot (VTI-VTA-008): it \
         mints the VTA's own identity with no step-up, so no route, Trust Task or messaging \
         handler may reach it: {unexpected:#?}"
    );

    // Each constructor is called, by exactly its one caller.
    for (constructor, caller) in CONSTRUCTORS {
        let (_, text) = files
            .iter()
            .find(|(rel, _)| rel == caller)
            .unwrap_or_else(|| panic!("{caller} exists"));
        assert!(text.contains(constructor), "{caller} calls `{constructor}`");
    }

    // The token is built only in `first_boot.rs`: its fields stay private,
    // and it has the two constructors above plus the cfg(test) one.
    let source = std::fs::read_to_string(workspace.join("vta-service/src/first_boot.rs")).unwrap();
    let def = source
        .find("pub struct FirstBootAuthority {")
        .expect("the token is defined in first_boot.rs");
    let body = &source[def..source[def..].find('}').map(|e| def + e).unwrap()];
    assert!(
        !body
            .lines()
            .skip(1)
            .any(|l| l.trim_start().starts_with("pub")),
        "its fields stay private, so no other module can build one: {body}"
    );
    assert_eq!(
        source.matches("        Self {\n").count(),
        3,
        "FirstBootAuthority has setup(), tee_first_boot() and for_tests(), and no other \
         constructor"
    );
    for signature in [
        "    pub(crate) fn setup() -> Self {",
        "    pub(crate) fn tee_first_boot() -> Self {",
        "    pub(crate) fn for_tests() -> Self {",
    ] {
        assert!(source.contains(signature), "{signature}");
    }
    assert!(
        source.contains("#[cfg(test)]\n    pub(crate) fn for_tests()"),
        "the test constructor stays cfg(test)"
    );
}

/// The census is not vacuous: a route, a Trust Task or a messaging handler
/// that constructs the TEE authority, calls the minter or calls the TEE mint
/// is caught — the TEE constructor in particular, whose `pub(crate)`
/// visibility the type alone does not confine to `tee_webvh`.
#[test]
fn the_census_refuses_another_caller() {
    let others = [
        (
            "vta-service/src/routes/bootstrap.rs",
            "let a = crate::first_boot::FirstBootAuthority::tee_first_boot();",
        ),
        (
            "vta-service/src/trust_tasks/dids.rs",
            "create_own_identity(&deps, &plans, &authority, spec).await",
        ),
        (
            "vta-service/src/messaging/handlers.rs",
            "crate::tee_webvh::maybe_generate_key_role_vta_did(&mut c, &s, &st, k).await",
        ),
        (
            "vta-service/src/setup/from_toml.rs",
            "FirstBootAuthority::tee_first_boot()",
        ),
        (
            "vta-service/src/tee_webvh.rs",
            "FirstBootAuthority::setup()",
        ),
    ];
    for (rel, text) in others {
        let found = unexpected_reach(&[(rel.to_string(), text.to_string())]);
        assert!(!found.is_empty(), "{rel} reaching the minter is refused");
    }
    // The listed callers are not.
    assert!(
        unexpected_reach(&[(
            "vta-service/src/tee_webvh.rs".into(),
            "create_own_identity(&deps, &plans, &FirstBootAuthority::tee_first_boot(), s)".into(),
        )])
        .is_empty()
    );
}
