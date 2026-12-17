//! Every `PurposeVmResolver` in the workspace's production code either
//! implements `refresh_document` and `can_refresh`, or is listed here as a
//! resolver that legitimately cannot refresh, with why (#3368 review S1).
//!
//! Both methods have defaults (refresh nothing, report `false`), so the trait
//! stays non-breaking for implementors outside the workspace. The cost of the
//! defaults is that a wrapper which forgets to forward them compiles and runs:
//! `vtc-service`'s `DidVmResolver` wrapped a `TrustTaskVmResolver` and took
//! the no-op, so `vta_sdk::dids_attest::verify_attest_reply` would have judged
//! a VTC's attest replies against a stale cached document with no error. This
//! census is the guard against the next such wrapper.
//!
//! It reads the `src/` tree of every workspace crate, less test modules (the
//! shared lexer, `source_scan.rs`) and test files (`*_tests.rs`, `tests.rs`,
//! anything under a `tests/` directory). It lives here, beside the other
//! source censuses, because a scan is crate-agnostic: it walks from the
//! workspace root, so `vtc-service`, `vti-witness` and the SDK are covered
//! without each carrying a copy. A test resolver with fixed keys is in test
//! code and is not scanned; it takes the defaults, which are right for it.

use super::source_scan::{block_len, production_part};
use std::path::{Path, PathBuf};

/// Production resolvers that may take the defaults: `(file, type, why)`.
/// Only a resolver holding no cached document belongs here (fixed keys, an
/// identifier that carries its own key). A wrapper never does: it forwards.
const ALLOWED_WITHOUT_REFRESH: &[(&str, &str, &str)] = &[];

/// Resolvers the census must find, so a change to how impls are spelled that
/// hides them from the scan fails here instead of passing vacuously.
const MUST_FIND: &[(&str, &str)] = &[
    (
        "vta-sdk/src/trust_task_proof/vm_resolver.rs",
        "TrustTaskVmResolver",
    ),
    ("vta-sdk/src/trust_task_proof/purpose.rs", "&R"),
    (
        "vta-sdk/src/trust_task_proof/purpose.rs",
        "std::sync::Arc<R>",
    ),
    (
        "vtc-service/src/credentials/vm_resolver.rs",
        "DidVmResolver",
    ),
    ("vtc-service/src/elections/presentation.rs", "Noting<'_>"),
    ("vti-witness/src/witness.rs", "ObservedResolver<'_>"),
];

const SKIP_DIRS: &[&str] = &["target", "node_modules", "tests", "benches", "examples"];

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        if path.is_dir() {
            if name.starts_with('.') || SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            walk(&path, out);
        } else if name.ends_with(".rs")
            && !name.ends_with("_tests.rs")
            && name != "tests.rs"
            && path.components().any(|c| c.as_os_str() == "src")
        {
            out.push(path);
        }
    }
}

/// Each `impl … PurposeVmResolver for <Type>` in `text`, with the body of
/// its block. Matches the generic (`impl<R: …>`) and path-qualified
/// (`impl vti_common::auth::PurposeVmResolver for`) spellings alike.
fn impls(text: &str) -> Vec<(String, &str)> {
    let mut out = Vec::new();
    for (at, m) in text.match_indices("PurposeVmResolver for ") {
        let line_start = text[..at].rfind('\n').map_or(0, |n| n + 1);
        if !text[line_start..at].trim_start().starts_with("impl") {
            continue;
        }
        let after = &text[at + m.len()..];
        let Some(open) = after.find('{') else {
            continue;
        };
        let head = &after[..open];
        let ty = head.split(" where").next().unwrap_or(head).trim();
        let body = &after[open..open + block_len(&after[open..])];
        out.push((ty.to_string(), body));
    }
    out
}

/// Whether `body` defines method `name` (not merely calls it).
fn defines(body: &str, name: &str) -> bool {
    body.contains(&format!("fn {name}("))
}

#[test]
fn every_purpose_vm_resolver_refreshes_or_is_listed() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let mut files = Vec::new();
    walk(workspace, &mut files);

    let mut found: Vec<(String, String)> = Vec::new();
    let mut missing = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(workspace)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        if !text.contains("PurposeVmResolver for ") {
            continue;
        }
        let text = production_part(&text);
        for (ty, body) in impls(&text) {
            let allowed = ALLOWED_WITHOUT_REFRESH
                .iter()
                .any(|(f, t, _)| *f == rel && *t == ty);
            let complete = defines(body, "refresh_document") && defines(body, "can_refresh");
            if !complete && !allowed {
                missing.push(format!("{rel}: {ty}"));
            }
            found.push((rel.clone(), ty));
        }
    }

    assert!(
        missing.is_empty(),
        "these PurposeVmResolver impls take the no-op `refresh_document` / `can_refresh` \
         defaults, so a verifier that must judge against a current DID document \
         (verify_attest_reply) silently gets a cached one through them:\n  {}\n\
         Forward both to the resolver they wrap, implement them, or — only for a resolver \
         that holds no cached document — add a row to ALLOWED_WITHOUT_REFRESH with why.",
        missing.join("\n  ")
    );

    for (f, t) in MUST_FIND {
        assert!(
            found.iter().any(|(rf, rt)| rf == f && rt == t),
            "the census no longer finds `impl PurposeVmResolver for {t}` in {f}; found: {found:?}"
        );
    }
    for (f, t, _) in ALLOWED_WITHOUT_REFRESH {
        assert!(
            found.iter().any(|(rf, rt)| rf == f && rt == t),
            "stale ALLOWED_WITHOUT_REFRESH row: {f}: {t}"
        );
    }
}

#[test]
fn the_scan_reads_every_impl_spelling() {
    let text = "impl PurposeVmResolver for A {\n    fn refresh_document(&self) {}\n}\n\
                impl<R: PurposeVmResolver + ?Sized> PurposeVmResolver for &R {\n    \
                fn x() { let _ = \"}\"; }\n    fn can_refresh(&self) -> bool { true }\n}\n\
                impl vti_common::auth::PurposeVmResolver for C<'_> where C: Send {}\n\
                // impl PurposeVmResolver for D {}\n";
    let got = impls(text);
    let names: Vec<&str> = got.iter().map(|(t, _)| t.as_str()).collect();
    assert_eq!(names, ["A", "&R", "C<'_>"]);
    assert!(defines(got[0].1, "refresh_document") && !defines(got[0].1, "can_refresh"));
    assert!(
        defines(got[1].1, "can_refresh"),
        "a brace in a string does not end the block"
    );
}
