//! Plan step 3: the production crate cannot contain the conformance harness.
//!
//! The harness plays a wallet for generated DIDs, so it must never be reachable
//! from the provider: no cargo feature, no dependency naming it. (A dependency
//! cannot reach the crate above it; the `cargo tree -i` step of the
//! `Test (workspace)` job checks the resolved graph, this test the manifest.)

use toml::Value;

fn manifest() -> Value {
    let raw = include_str!("../Cargo.toml");
    Value::Table(toml::from_str(raw).expect("the crate's own Cargo.toml parses"))
}

fn names_harness(s: &str) -> bool {
    s.to_ascii_lowercase().contains("conformance")
}

#[test]
fn the_crate_declares_no_feature_naming_the_harness() {
    let m = manifest();
    let features = m
        .get("features")
        .and_then(Value::as_table)
        .cloned()
        .unwrap_or_default();
    for (name, members) in &features {
        assert!(
            !names_harness(name),
            "feature `{name}` names the conformance harness"
        );
        for item in members.as_array().into_iter().flatten() {
            let item = item.as_str().unwrap_or_default();
            assert!(!names_harness(item), "feature `{name}` enables `{item}`");
        }
    }
}

fn check_dependencies(path: &str, table: &Value) {
    for (name, spec) in table.as_table().into_iter().flatten() {
        assert!(
            !names_harness(name),
            "{path} names the conformance harness: `{name}`"
        );
        if let Some(package) = spec.get("package").and_then(Value::as_str) {
            assert!(
                !names_harness(package),
                "{path}.{name} is the conformance harness"
            );
        }
        if let Some(p) = spec.get("path").and_then(Value::as_str) {
            assert!(
                !names_harness(p),
                "{path}.{name} points at the conformance harness"
            );
        }
    }
}

#[test]
fn the_crate_depends_on_nothing_naming_the_harness() {
    let m = manifest();
    for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
        if let Some(t) = m.get(section) {
            check_dependencies(section, t);
        }
    }
    for (target, spec) in m
        .get("target")
        .and_then(Value::as_table)
        .into_iter()
        .flatten()
    {
        for section in ["dependencies", "dev-dependencies", "build-dependencies"] {
            if let Some(t) = spec.get(section) {
                check_dependencies(&format!("target.{target}.{section}"), t);
            }
        }
    }
}

#[test]
fn the_harness_check_catches_a_planted_feature_and_dependency() {
    // The detector itself: what it would flag.
    assert!(names_harness("vti-oidc-provider-conformance"));
    assert!(names_harness("conformance-harness"));
    assert!(!names_harness("keyring"));
}

#[test]
fn no_route_or_source_file_of_the_provider_names_the_harness() {
    fn walk(dir: &std::path::Path, hits: &mut Vec<String>) {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path, hits);
            } else if path.extension().is_some_and(|e| e == "rs") {
                let text = std::fs::read_to_string(&path).unwrap();
                if text.lines().any(|l| {
                    let l = l.trim_start();
                    !l.starts_with("//") && names_harness(l)
                }) {
                    hits.push(path.display().to_string());
                }
            }
        }
    }
    let mut hits = Vec::new();
    walk(
        &std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut hits,
    );
    assert!(
        hits.is_empty(),
        "code naming the conformance harness: {hits:?}"
    );
}
