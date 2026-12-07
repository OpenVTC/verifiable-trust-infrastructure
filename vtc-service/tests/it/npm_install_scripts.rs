//! SEC-4254 VTI-B122: no `npm install` / `npm ci` that builds the admin UI runs
//! dependency lifecycle scripts — not `cargo build` (`build.rs`), not CI, not
//! the release bundle script. A dependency's install script is arbitrary code
//! on the build machine, and nothing the bundle needs has one.

use std::path::Path;

fn read(rel: &str) -> String {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    std::fs::read_to_string(root.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"))
}

#[test]
fn build_rs_installs_without_lifecycle_scripts() {
    let src = read("vtc-service/build.rs");
    let mut found = 0;
    for (at, _) in src
        .match_indices("&[\"install\"")
        .chain(src.match_indices("&[\"ci\""))
    {
        found += 1;
        let call = &src[at..src[at..].find(']').map_or(src.len(), |e| at + e)];
        assert!(call.contains("\"--ignore-scripts\""), "{call}");
    }
    assert!(
        found > 0,
        "build.rs no longer installs the admin UI's dependencies?"
    );
}

#[test]
fn scripts_and_ci_install_without_lifecycle_scripts() {
    for rel in [
        "scripts/build-vtc-web-bundles.sh",
        ".github/workflows/ci.yml",
        ".github/workflows/publish.yml",
    ] {
        for line in read(rel).lines() {
            let code = line.split('#').next().unwrap_or_default();
            if code.contains("npm ci") || code.contains("npm install") {
                assert!(code.contains("--ignore-scripts"), "{rel}: {line}");
            }
        }
    }
}
