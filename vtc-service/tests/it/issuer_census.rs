//! Every credential the community signs goes through `credentials::Issuer`
//! (or, for an identity its VTA holds, `credentials::issuer::sign_held`).
//!
//! At key assurance level 2 a credential is an attestation artefact the
//! service cannot sign: the attestation key is held only by the VTA
//! (VTI-KEY-080, VTI-KEY-110, VTI-KEY-111), and the key a level-2 service
//! does hold — its operational key, in the same slot the one key occupies at
//! level 1 — signs a credential that verifies against nothing the community
//! publishes for `assertionMethod`. So a site that signs a credential with
//! `LocalSigner` directly, takes the raw private key out of it, or asks the
//! VTA for `keys/sign-document`, works at level 1 and is wrong at level 2.
//! This census fails on any such site outside the issuer and the signer it
//! wraps, unless it is listed below with the reason it is not a credential.
//!
//! **How it reads a file** (#3396 review, L1):
//!
//! - test modules are dropped by the workspace's shared lexer
//!   (`vta-service/tests/it/source_scan.rs`, shared by path), wherever they sit
//!   — production code after a test module is scanned — and so is any other
//!   item carrying a test-only `#[cfg(…)]` (a `#[cfg(test)] fn`), and nothing
//!   else;
//! - comments and string text are blanked first, so a call named in a doc
//!   comment does not count and one hidden by a string does not escape; the
//!   VTA task URIs are then matched in string text, with comments blanked;
//! - calls are matched with whitespace removed, so a call rustfmt wraps
//!   (`.sign(` then `&mut vc` on the next line) is read like any other, and a
//!   method is matched by name as a whole identifier, so a fully qualified or
//!   UFCS call (`LocalSigner::sign_doc(&s, …)`, `<P>::sign(…)`) is caught;
//! - an import renaming `DataIntegrityProof` or `LocalSigner` fails the census,
//!   since the scan could not follow the alias.
//!
//! What it does not prove: that a site it passes signs nothing — a signature
//! made through a crate it does not name is for review.

use std::path::{Path, PathBuf};

// The shared lexer lives in another crate; its module docs name this file as
// a dependent, so whoever moves it there knows to update this path.
#[path = "../../../vta-service/tests/it/source_scan.rs"]
#[allow(dead_code)]
mod source_scan;

use source_scan::{block_len, is_test_only_cfg, literal_end, production_lines};

/// Methods and items that sign, hand out a raw private key, or ask the VTA to
/// sign, matched as whole identifiers in code where they are called or named
/// by path (`x.f(`, `f(`, `T::f`, `m::f::…`) — not a local variable that
/// happens to share the name.
const SIGNING_WORDS: &[&str] = &[
    "sign_doc",
    "sign_multi",
    "sign_attested_response",
    "ed25519_signing_key",
    "authentication_ed25519_key",
    "ed25519_seed",
    "dids_attest",
    "attest_via",
];

/// Identifiers matched by their start, whatever version suffix follows
/// (`TASK_KEYS_SIGN_DOCUMENT_0_1`).
const SIGNING_PREFIXES: &[&str] = &["TASK_KEYS_SIGN_DOCUMENT"];

/// Calls matched in code with whitespace removed: a credential signed in
/// place, and the associated `sign` of the types that sign credentials, by
/// path or UFCS.
const SIGNING_CALLS: &[&str] = &[
    ".sign(&mut",
    "DataIntegrityProof::sign(",
    "DataIntegrityProof>::sign(",
    "LocalSigner::sign(",
    "LocalSigner>::sign(",
];

/// Task URIs that ask the VTA to sign, matched in string text.
const SIGNING_URIS: &[&str] = &["keys/sign-document", "vta/dids/attest"];

/// Types whose renamed import the scan could not follow.
const NO_ALIAS: &[&str] = &["DataIntegrityProof", "LocalSigner"];

/// The issuer and the signer it wraps: the one place these calls belong.
const OWNERS: &[&str] = &["credentials/issuer.rs", "credentials/signer.rs"];

/// Sites that sign something which is not a credential the community issues,
/// or take a key for something that is not signing, each with the reason.
/// `(file, call, why)`; keep the reason honest.
const NOT_CREDENTIALS: &[(&str, &str, &str)] = &[
    (
        "trust_tasks/oob_tasks.rs",
        "sign_attested_response",
        "goes through `Issuer::sign_attested_response`, which refuses at level 2 \
         (VTI-KEY-087)",
    ),
    (
        "setup/wizard.rs",
        "vta/dids/attest",
        "names the task only to ask the VTA whether it serves it (trust-task-discovery) \
         and to explain a level-2 community to the operator; signs nothing",
    ),
    (
        "vta_link/health.rs",
        "vta/dids/attest",
        "names the task only to ask the VTA whether it serves it (trust-task-discovery, \
         the link-health probe) and to tell the administrator when it does not; signs nothing",
    ),
    (
        "server.rs",
        "ed25519_seed",
        "derives the keys that open storage credentials sealed to the community's DID \
         (`rooms::storage_credentials`); signs nothing",
    ),
];

fn src_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("src is readable") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            if path.file_name().is_some_and(|n| n == "tests") {
                continue;
            }
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn is_test_file(rel: &str) -> bool {
    rel.ends_with("_tests.rs")
        || rel.ends_with("/tests.rs")
        || rel.ends_with("_test.rs")
        || rel == "test_support.rs"
}

/// `text` without its test modules, every dropped line kept as an empty line
/// so offsets still map to the file's line numbers.
fn production_text(text: &str) -> String {
    let mut lines = vec![String::new(); text.lines().count() + 1];
    for (n, piece) in production_lines(text) {
        if let Some(slot) = lines.get_mut(n - 1) {
            slot.push_str(piece.trim_end_matches('\n'));
        }
    }
    lines.join("\n")
}

/// Replace `text[from..to]` with spaces, newlines kept.
fn blank(out: &mut [u8], from: usize, to: usize) {
    for b in &mut out[from..to] {
        if *b != b'\n' {
            *b = b' ';
        }
    }
}

/// `code` with every item carrying a test-only `#[cfg(…)]` blanked: from its
/// attributes through its `;` or the end of its block.
fn without_test_items(code: &str) -> String {
    let b = code.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    while i < b.len() {
        if let Some(end) = literal_end(code, i) {
            i = end;
            continue;
        }
        if !code[i..].starts_with("#[") {
            i += 1;
            continue;
        }
        let start = i;
        let mut test_only = false;
        let mut j = i;
        while code[j..].starts_with("#[") {
            let mut depth = 0;
            let mut k = j + 1;
            while k < b.len() {
                match b[k] {
                    b'[' => depth += 1,
                    b']' => {
                        depth -= 1;
                        if depth == 0 {
                            break;
                        }
                    }
                    _ => {}
                }
                k += 1;
            }
            test_only |= is_test_only_cfg(&code[j..(k + 1).min(b.len())]);
            j = k + 1;
            while j < b.len() && b[j].is_ascii_whitespace() {
                j += 1;
            }
        }
        if !test_only {
            i = j.max(start + 2);
            continue;
        }
        // The item's end: its `;`, or the close of its first block.
        let mut k = j;
        let mut end = b.len();
        while k < b.len() {
            if let Some(e) = literal_end(code, k) {
                k = e;
                continue;
            }
            match b[k] {
                b';' => {
                    end = k + 1;
                    break;
                }
                b'{' => {
                    end = k + block_len(&code[k..]);
                    break;
                }
                _ => k += 1,
            }
        }
        blank(&mut out, start, end);
        i = end;
    }
    String::from_utf8(out).expect("blanking keeps UTF-8")
}

/// `code` with comments blanked, and string and character text too when
/// `strings` is set.
fn blank_literals(code: &str, strings: bool) -> String {
    let b = code.as_bytes();
    let mut out = b.to_vec();
    let mut i = 0;
    while i < b.len() {
        match literal_end(code, i) {
            Some(end) => {
                let comment = code[i..].starts_with("//") || code[i..].starts_with("/*");
                if comment || strings {
                    blank(&mut out, i, end);
                }
                i = end;
            }
            None => i += 1,
        }
    }
    String::from_utf8(out).expect("blanking keeps UTF-8")
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// Offsets of `word` in `code` as a whole identifier that is called or
/// named by path: followed by `(` or `::`, or preceded by `.` or `::`.
fn calls_of(code: &str, word: &str) -> Vec<usize> {
    words(code, word)
        .into_iter()
        .filter(|&at| {
            let after = code[at + word.len()..].trim_start();
            let before = code[..at].trim_end();
            after.starts_with('(')
                || after.starts_with("::")
                || before.ends_with('.')
                || before.ends_with("::")
        })
        .collect()
}

/// Offsets of identifiers starting with `prefix`.
fn prefixed(code: &str, prefix: &str) -> Vec<usize> {
    let b = code.as_bytes();
    code.match_indices(prefix)
        .map(|(at, _)| at)
        .filter(|&at| !(at > 0 && is_ident(b[at - 1])))
        .collect()
}

/// Offsets of `word` in `code` as a whole identifier.
fn words(code: &str, word: &str) -> Vec<usize> {
    let b = code.as_bytes();
    code.match_indices(word)
        .map(|(at, _)| at)
        .filter(|&at| {
            !(at > 0 && is_ident(b[at - 1]))
                && !b.get(at + word.len()).copied().is_some_and(is_ident)
        })
        .collect()
}

/// Offsets (in `code`) where `call` occurs once whitespace is removed.
fn compact_hits(code: &str, call: &str) -> Vec<usize> {
    let (compact, offsets): (String, Vec<usize>) = code
        .char_indices()
        .filter(|(_, c)| !c.is_whitespace())
        .map(|(i, c)| (c, i))
        .unzip();
    let char_at: Vec<usize> = compact.char_indices().map(|(i, _)| i).collect();
    compact
        .match_indices(call)
        .filter_map(|(at, _)| char_at.iter().position(|&p| p == at))
        .map(|n| offsets[n])
        .collect()
}

/// Renamed imports of a type the scan follows by name.
fn aliases(code: &str) -> Vec<usize> {
    let b = code.as_bytes();
    NO_ALIAS
        .iter()
        .flat_map(|ty| words(code, ty).into_iter().map(move |at| (at, ty.len())))
        .filter(|&(at, len)| {
            let rest = code[at + len..].trim_start();
            rest.strip_prefix("as").is_some_and(|r| {
                r.starts_with(char::is_whitespace) && !r.trim_start().starts_with('_')
            }) && b.get(at + len).is_some_and(u8::is_ascii_whitespace)
        })
        .map(|(at, _)| at)
        .collect()
}

/// Each signing site in `text`: `(line, call)`.
fn signing_sites(text: &str) -> Vec<(usize, String)> {
    let production = without_test_items(&production_text(text));
    let code = blank_literals(&production, true);
    let with_strings = blank_literals(&production, false);
    let line_of = |at: usize| production[..at].matches('\n').count() + 1;
    let mut sites = Vec::new();
    for word in SIGNING_WORDS {
        sites.extend(
            calls_of(&code, word)
                .into_iter()
                .map(|at| (line_of(at), word.to_string())),
        );
    }
    for prefix in SIGNING_PREFIXES {
        sites.extend(
            prefixed(&code, prefix)
                .into_iter()
                .map(|at| (line_of(at), prefix.to_string())),
        );
    }
    for call in SIGNING_CALLS {
        sites.extend(
            compact_hits(&code, call)
                .into_iter()
                .map(|at| (line_of(at), call.to_string())),
        );
    }
    for uri in SIGNING_URIS {
        sites.extend(
            with_strings
                .match_indices(uri)
                .map(|(at, _)| (line_of(at), uri.to_string())),
        );
    }
    sites.extend(
        aliases(&code)
            .into_iter()
            .map(|at| (line_of(at), "a renamed import".into())),
    );
    sites.sort();
    sites.dedup();
    sites
}

/// VTI-KEY-080, VTI-KEY-110: no credential-signing site bypasses `Issuer`.
#[test]
fn no_credential_signing_site_bypasses_the_issuer() {
    let root = src_dir();
    let mut files = Vec::new();
    rust_files(&root, &mut files);
    files.sort();

    let mut offenders = Vec::new();
    let mut used = vec![false; NOT_CREDENTIALS.len()];
    for path in files {
        let rel = path
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if OWNERS.contains(&rel.as_str()) || is_test_file(&rel) {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("readable");
        let lines: Vec<&str> = text.lines().collect();
        for (line_no, call) in signing_sites(&text) {
            match NOT_CREDENTIALS
                .iter()
                .position(|(f, c, _)| *f == rel && *c == call)
            {
                Some(i) => used[i] = true,
                None => offenders.push(format!(
                    "{rel}:{line_no}: `{call}` — {}",
                    lines.get(line_no - 1).map_or("", |l| l.trim())
                )),
            }
        }
    }

    assert!(
        offenders.is_empty(),
        "these sites sign without `credentials::Issuer` / `issuer::sign_held`; at key \
         assurance level 2 a credential must be attested by the VTA (VTI-KEY-080, \
         VTI-KEY-111) and anything else is operational (VTI-KEY-081):\n  {}\n\nRoute a \
         credential through `Issuer::attest` / `attest_typed` (or `sign_held` for an \
         identity the VTA holds), invitation credentials included; an \
         operational document through `LocalSigner::sign_operational_doc` / \
         `sign_authentication_doc`. Only a site that signs no credential belongs in \
         `NOT_CREDENTIALS`, with its reason.",
        offenders.join("\n  ")
    );
    let stale: Vec<_> = NOT_CREDENTIALS
        .iter()
        .zip(&used)
        .filter(|(_, u)| !**u)
        .map(|((f, c, _), _)| format!("{f} `{c}`"))
        .collect();
    assert!(
        stale.is_empty(),
        "these NOT_CREDENTIALS rows match nothing any more; remove them: {stale:?}"
    );
}

fn calls(text: &str) -> Vec<String> {
    signing_sites(text).into_iter().map(|(_, c)| c).collect()
}

/// A wrapped call, a fully qualified one, a UFCS one and a raw key are each
/// found; one in a comment or a string is not.
#[test]
fn the_scan_reads_wrapped_qualified_and_raw_key_calls() {
    let text = "fn a(vc: &mut Vc, s: &LocalSigner) {\n    s.sign(\n        &mut vc,\n    );\n}\n\
                fn b(s: &LocalSigner, d: &mut Value) { LocalSigner::sign_doc(s, d); }\n\
                fn c() { affinidi_data_integrity::DataIntegrityProof::sign(&d, &k, o); }\n\
                fn d(s: &LocalSigner) { let _ = s.authentication_ed25519_key(); }\n\
                fn e(s: &LocalSigner) { let _ = s\n    .ed25519_seed(); }\n\
                // s.sign_doc(&mut d) in a comment\n\
                fn f() { let _ = \"call .sign_doc( here\"; }\n";
    assert_eq!(
        calls(text),
        [
            ".sign(&mut",
            "sign_doc",
            "DataIntegrityProof::sign(",
            "authentication_ed25519_key",
            "ed25519_seed"
        ]
    );
    let lines: Vec<usize> = signing_sites(text).into_iter().map(|(l, _)| l).collect();
    assert_eq!(lines, [2, 6, 7, 8, 10]);
}

/// A VTA task URI is found in string text, not in a comment; a renamed import
/// fails the scan.
#[test]
fn the_scan_reads_task_uris_and_reports_aliases() {
    let text = "const T: &str = \"https://trusttasks.org/spec/keys/sign-document/0.1\";\n\
                // keys/sign-document\n\
                use affinidi_data_integrity::DataIntegrityProof as P;\n\
                use crate::credentials::LocalSigner as _;\n\
                const U: &str = vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_1;\n\
                fn g(ed25519_seed: &[u8]) { derive(ed25519_seed); }\n";
    assert_eq!(
        calls(text),
        [
            "keys/sign-document",
            "a renamed import",
            "TASK_KEYS_SIGN_DOCUMENT"
        ],
        "a variable sharing a method's name is not a call"
    );
}

/// Test modules and test-only items are dropped wherever they are, and
/// production code after them is still scanned.
#[test]
fn the_scan_skips_test_items_only() {
    let text = "#[cfg(test)]\nmod tests {\n    fn t(s: &S) { s.sign_doc(d); }\n}\n\
                #[cfg(test)]\npub(crate) fn helper(s: &S) { s.ed25519_seed(); }\n\
                #[cfg(test)]\nuse x::sign_doc;\n\
                #[cfg(any(test, feature = \"x\"))]\nfn kept(s: &S) { s.sign_multi(); }\n\
                fn after(s: &S) { s.sign_doc(d); }\n";
    let sites = signing_sites(text);
    assert_eq!(
        sites,
        [(10, "sign_multi".to_string()), (11, "sign_doc".to_string())]
    );
}
