//! Census: every text from somebody else is held to a length before it is decoded from base58.
//!
//! Base58 takes time in the square of the length of the text, so a decoder without a limit lets
//! whoever sends the text decide how long it takes. `vta_sdk::bounded_multibase::decode` and
//! `vti_vetting_pcs::scheme::bytes_from_text` check the length first. This test finds each call
//! that goes past them, in every crate of the workspace, outside tests. A new one belongs behind
//! one of those two; [`CHECKED`] lists the calls that check the length themselves or read only
//! what this node or its operator wrote.

use std::fs;
use std::path::{Path, PathBuf};

/// `(file, calls, why)`.
const CHECKED: &[(&str, usize, &str)] = &[
    ("pnm-cli/src/auth.rs", 1, "this program's own session key"),
    (
        "vta-cli-common/src/commands/keys.rs",
        2,
        "the operator's own key",
    ),
    (
        "vta-keys/src/stored_secret.rs",
        1,
        "this VTA's own key record",
    ),
    (
        "vta-signing/src/bounded_multibase.rs",
        1,
        "the check itself",
    ),
    (
        "vta-support/src/seal.rs",
        1,
        "the administrator's DID, from the seal this VTA wrote",
    ),
    (
        "vtc-service/src/setup/bundle.rs",
        2,
        "this VTC's own secrets",
    ),
    (
        "vtc-service/src/setup/refresh.rs",
        4,
        "this VTC's own DID document, and the public keys in its own bundle",
    ),
    ("vti-oidc-provider/src/keys.rs", 1, "this service's own key"),
    (
        "vti-rooms-wasm/src/invitation.rs",
        1,
        "checks the length first",
    ),
    (
        "vti-rooms/src/files.rs",
        1,
        "checks the length of both texts first",
    ),
    ("vti-rooms/src/merkle.rs", 1, "checks the length first"),
    (
        "vti-vetting-pcs/src/scheme.rs",
        1,
        "`bytes_from_text`, the check itself",
    ),
    (
        "vti-voting-service/src/identity.rs",
        1,
        "this service's own seed file",
    ),
    ("vti-voting/src/commitment.rs", 1, "checks the length first"),
    ("vti-voting/src/rules.rs", 1, "checks the length first"),
    (
        "vti-voting/src/trustees.rs",
        1,
        "checks the length first; a long body takes a faster path",
    ),
    ("vti-webauthn/src/multikey.rs", 1, "checks the length first"),
];

/// The lines of `src` outside its test modules and comments. A module ends at the first `}` in the
/// first column: code after it counts again.
fn code(src: &str) -> Vec<&str> {
    let lines: Vec<&str> = src.lines().collect();
    let mut out = Vec::new();
    let mut in_tests = false;
    for (i, line) in lines.iter().enumerate() {
        // The attribute may be followed by others.
        in_tests |= (line.starts_with("mod ") || line.starts_with("pub(crate) mod "))
            && line.ends_with('{')
            && lines[i.saturating_sub(4)..i]
                .iter()
                .any(|l| l.starts_with("#[cfg(test)]") || l.starts_with("#[cfg(all(test"));
        if !in_tests && !line.trim_start().starts_with("//") {
            out.push(*line);
        }
        in_tests &= *line != "}";
    }
    out
}

/// How many calls in `src` decode a text without checking its length.
fn unbounded(src: &str) -> usize {
    let scheme = src.contains("predicate_credential_system");
    let of_the_scheme = [
        "serialization::from_multibase",
        "(from_multibase(",
        "(&from_multibase(",
        " from_multibase(",
        " from_multibase,",
        "{from_multibase,",
    ];
    code(src)
        .into_iter()
        .filter(|l| {
            let raw = l.replace("bounded_multibase::decode(", "");
            raw.contains("multibase::decode(")
                || raw.contains("bs58::decode(")
                || (scheme && of_the_scheme.iter().any(|call| raw.contains(call)))
        })
        .count()
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).expect("a source folder reads") {
        let path = entry.expect("an entry").path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        if path.is_dir() {
            if name != "tests" {
                sources(&path, out);
            }
        } else if name.ends_with(".rs") && !name.contains("tests") && name != "test_support.rs" {
            out.push(path);
        }
    }
}

#[test]
fn every_text_is_held_to_a_length_before_it_is_decoded() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    // Outside the workspace (a published copy of this crate) there is nothing to read.
    if !root.join("vta-service/src").is_dir() {
        return;
    }
    let mut files = Vec::new();
    for entry in fs::read_dir(root).expect("the workspace reads") {
        let src = entry.expect("an entry").path().join("src");
        if src.is_dir() {
            sources(&src, &mut files);
        }
    }
    let mut found: Vec<(String, usize)> = files
        .iter()
        .filter_map(|p| {
            let n = unbounded(&fs::read_to_string(p).expect("a source file reads"));
            let file = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
            (n > 0).then_some((file, n))
        })
        .collect();
    found.sort();
    let mut listed: Vec<(String, usize)> =
        CHECKED.iter().map(|(f, n, _)| ((*f).into(), *n)).collect();
    listed.sort();
    assert_eq!(
        found, listed,
        "a text is decoded without a limit on its length (left: found, right: CHECKED)"
    );
}

#[test]
fn the_census_sees_each_form_of_the_call() {
    for call in [
        "let (_, b) = multibase::decode(text)?;",
        "let b = bs58::decode(text).into_vec()?;",
        "use predicate_credential_system::serialization::{from_bytes, from_multibase, to_bytes};",
        "use predicate_credential_system as p;\nlet b = p::serialization::from_multibase(text)?;",
        "use predicate_credential_system::x;\nlet v = from_bytes(&from_multibase(text)?)?;",
        "#[cfg(test)]\nmod tests {\n    multibase::decode(text);\n}\nlet b = multibase::decode(text)?;",
    ] {
        assert_eq!(unbounded(call), 1, "{call}");
    }
    for call in [
        "let (_, b) = vta_sdk::bounded_multibase::decode(text)?;",
        "// multibase::decode(text)",
        "#[cfg(test)]\nmod tests {\n    multibase::decode(text);\n}",
        "let k = Secret::from_multibase(text)?;",
    ] {
        assert_eq!(unbounded(call), 0, "{call}");
    }
}
