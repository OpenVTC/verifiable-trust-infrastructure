//! VTI-VTA-008, VTI-KEY-196: the VTA's own level-2 did:webvh is minted at
//! first-boot setup with no step-up — there is no principal yet to approve it
//! — so the minter (`did_webvh::key_roles::create_own_identity`) must be
//! reachable from first-boot setup and from nowhere else: never a route, a
//! Trust Task, a DIDComm or TSP handler.
//!
//! The enforcement is the type: the minter takes a
//! `setup::FirstBootAuthority`, whose only constructor is private to
//! `vta_service::setup` (plus a `cfg(test)` one), so code outside setup
//! cannot call it. This census keeps that true: it fails on any production
//! file outside `src/setup/` and `src/setup.rs` that names the token's
//! constructor or the minter, and on a second constructor of the token.
//! Runtime proof that the network path is unaffected lives beside the
//! harness test (`trust_tasks::own_level2_tests`): a network
//! `vta/dids/create` at level 2 is still held for its bound step-up, and the
//! minter refuses once the VTA has an identity.

use super::source_scan::production_part;
use std::path::Path;

/// Files allowed to name each pattern outside tests, and why.
const ALLOWED: &[(&str, &str, &str)] = &[
    (
        "vta-service/src/setup.rs",
        "FirstBootAuthority",
        "the token's definition and its private constructor",
    ),
    (
        "vta-service/src/setup.rs",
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
        "vta-service/src/operations/did_webvh/key_roles.rs",
        "FirstBootAuthority",
        "the minter's parameter: it takes the token, it cannot make one",
    ),
    (
        "vta-service/src/operations/did_webvh/key_roles.rs",
        "create_own_identity",
        "the minter's definition",
    ),
];

const PATTERNS: &[&str] = &["FirstBootAuthority", "create_own_identity"];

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

#[test]
fn vti_vta_008_the_first_boot_minter_is_reached_only_from_setup() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let mut files = Vec::new();
    walk(&workspace.join("vta-service/src"), &mut files);
    let mut unexpected = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(workspace)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        if name.ends_with("_tests.rs") || name == "tests.rs" {
            continue;
        }
        let text = std::fs::read_to_string(&file).unwrap();
        let text = production_part(&text);
        let text = text.as_str();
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
            if !ALLOWED.iter().any(|(f, p, _)| *f == rel && p == pattern) {
                unexpected.push(format!("{rel}: `{pattern}`"));
            }
        }
    }
    assert!(
        unexpected.is_empty(),
        "the level-2 first-boot minter is reachable outside first-boot setup (VTI-VTA-008): \
         it mints the VTA's own identity with no step-up, so no route, Trust Task or messaging \
         handler may reach it: {unexpected:#?}"
    );

    // One constructor of the token, private to setup, and a cfg(test) one.
    let setup = std::fs::read_to_string(workspace.join("vta-service/src/setup.rs")).unwrap();
    let constructors = setup.matches("Self { _private: () }").count();
    assert_eq!(constructors, 1, "FirstBootAuthority has one constructor");
    let def = setup
        .find("pub struct FirstBootAuthority")
        .expect("the token is defined in setup.rs");
    assert!(
        setup[def..].contains("_private: ()"),
        "its field stays private, so no other module can build one"
    );
    assert!(
        setup.contains("    fn setup() -> Self {"),
        "the constructor stays private to setup"
    );
}
