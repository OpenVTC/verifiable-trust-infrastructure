//! No production code anywhere in the workspace packs a DIDComm message as
//! `authcrypt(sign(plaintext))`.
//!
//! # What this is guarding
//!
//! `ATM::pack_encrypted(message, to, from, sign_by)` ignored `sign_by` through
//! affinidi-messaging-sdk 0.55, and every VTI sender passed its own DID there.
//! From 0.57 (#3377) the SDK honours it, so every reply, push and sealed vault
//! secret silently became sign-then-encrypt: once decrypted, the plaintext was
//! a JWS with no `from`. The browser wallet's JS DIDComm library binds an
//! authcrypt plaintext's `from` to the JWE `skid` and refused every one
//! (`unpack: authcrypt from (undefined) is not the DID of skid (…)`), so the
//! wallet could not sign in and vault release failed.
//!
//! DIDComm Messaging v2.1 (<https://identity.foundation/didcomm-messaging/spec/v2.1/>),
//! *Media Types*: `authcrypt(plaintext)` "is the default wrapping choice, and
//! SHOULD be used unless a different goal is clearly identified";
//! `authcrypt(sign(plaintext))` "Adds no useful guarantees over the previous
//! choice … SHOULD NOT be emitted by conforming implementations. However,
//! implementations MAY accept it." Signing is "only necessary when the origin
//! of plaintext has to be provable to third parties" (*DIDComm Signed
//! Messages*), and where that is needed the form is
//! `anoncrypt(sign(plaintext))` — `pack_encrypted(message, to, None,
//! Some(signer))` — never `authcrypt(sign(…))`.
//!
//! Senders go through `vti_common::didcomm_pack::pack_authcrypt`. This census
//! fails on any production call that names both a sender and a signer. There
//! is no allowlist, on purpose.
//!
//! # What it reads
//!
//! The messaging SDK's signing entry points, keyed on their argument shape
//! (a method call, or the same call in function form with the receiver first,
//! which takes one argument more):
//!
//! | Call | Signing (method) | Sender, signer | Known non-signing (method) |
//! |---|---|---|---|
//! | `pack_encrypted` | 4 (`ATM::pack_encrypted`) | the last two | 3 (`SharedState::pack_encrypted`) |
//! | `pack_encrypted_signed` | 4 | the last two | — |
//! | `send_to` | 5 (`ATM::send_to`, protocols/tsp.rs) | the last two | 2 (VTI's `TspTransport::send_to`) |
//!
//! A call of any other arity **fails** the census: it is either a new SDK
//! signature (which may add a way to sign) or a new function of the same
//! name, and either way the table above needs updating alongside it. Comments
//! and string literals are skipped, using the shared lexer.
//!
//! Every crate at the top of the workspace is read: `src/`, `examples/`,
//! `benches/` and `build.rs`, without their `#[cfg(test)]` modules. Skipped:
//! `tests/` trees and `tests.rs` / `*_tests.rs` (test modules by convention),
//! and a file named `*test_support*` (or inside a `*test_support*` module
//! directory) only when it is gated to test builds or the `test-support`
//! feature — by its leading `#![cfg(…)]`, or by the attributes directly on its
//! `mod` declaration in the parent module file that owns its path. An
//! ungated production file of that name is still read, and a gate the census
//! cannot read leaves the file read: every mistake here errs toward reading
//! more.

//! # Where it runs
//!
//! This one file runs in two test binaries: `vta-service`'s (`Test
//! (workspace)`) and, included by path, `vtc-service`'s (`Test (VTC)`), so a
//! PR touching only `vtc-service` cannot put a signer back unseen. It brings
//! its own copy of the shared lexer (`source_scan.rs`, beside it) for the same
//! reason. Moving either file breaks `vtc-service/tests/it/main.rs`.

// Its own copy of the shared lexer, so the file stands alone in either binary
// (both already load `source_scan.rs` once for other censuses).
#[path = "source_scan.rs"]
#[allow(dead_code, clippy::duplicate_mod)]
mod source_scan;

use source_scan::{literal_end, production_lines};
use std::path::{Path, PathBuf};

/// `(name, signing arity as a method call, known non-signing method arities)`.
/// The function form of each takes one argument more.
const CALLS: &[(&str, usize, &[usize])] = &[
    ("pack_encrypted", 4, &[3]),
    ("pack_encrypted_signed", 4, &[]),
    ("send_to", 5, &[2]),
];

/// Files that must be read and hold a signing-shaped call: if one goes
/// missing, crate enumeration has broken and the census reads nothing.
const MUST_SEE_CALLS_IN: &[&str] = &[
    "vti-common/src/didcomm_pack.rs",
    "vta-sdk/src/didcomm_session.rs",
];

/// Files that must be read: one per service the census exists to cover.
const MUST_READ: &[&str] = &[
    "vtc-service/src/messaging.rs",
    "vta-service/src/messaging/service.rs",
];

#[test]
fn no_production_code_emits_authcrypt_over_a_signed_plaintext() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let mut offenders = Vec::new();
    let mut unknown = Vec::new();
    let mut read = Vec::new();
    let mut with_calls = Vec::new();

    for krate in workspace_crates(workspace) {
        let texts: Vec<(PathBuf, String)> = crate_files(&krate)
            .into_iter()
            .map(|f| {
                let text = std::fs::read_to_string(&f).expect("read source file");
                (f, text)
            })
            .collect();
        for (file, text) in &texts {
            let rel = file
                .strip_prefix(workspace)
                .unwrap_or(file)
                .display()
                .to_string()
                .replace('\\', "/");
            if is_test_file(&rel, file, text, &texts) {
                continue;
            }
            read.push(rel.clone());
            let lines = production_lines(text);
            let production: String = lines.iter().map(|(_, s)| *s).collect();
            for call in calls(&production) {
                let line = line_of(&lines, call.offset);
                match classify(&call) {
                    Shape::Signing(arity) => {
                        with_calls.push(rel.clone());
                        let sender = call.args[arity - 2].trim();
                        let signer = call.args[arity - 1].trim();
                        if sender != "None" && signer != "None" {
                            offenders
                                .push(format!("{rel}:{line} {}(…, {sender}, {signer})", call.name));
                        }
                    }
                    Shape::NonSigning => {}
                    Shape::Unknown => unknown.push(format!(
                        "{rel}:{line} {}{}() with {} arguments",
                        if call.method { "." } else { "::" },
                        call.name,
                        call.args.len()
                    )),
                }
            }
        }
    }

    for must in MUST_READ {
        assert!(
            read.iter().any(|r| r == must),
            "the census did not read {must}: crate enumeration or the test-file filter is broken"
        );
    }
    for must in MUST_SEE_CALLS_IN {
        assert!(
            with_calls.iter().any(|r| r == must),
            "the census saw no signing-shaped call in {must}: crate enumeration or call \
             parsing is broken (or the call moved — update MUST_SEE_CALLS_IN)"
        );
    }
    assert!(
        unknown.is_empty(),
        "these calls share a name with a messaging-SDK signing entry point but match none of \
         the shapes this census knows:\n  {}\n\
         If the SDK changed the signature, or a new function took the name, update `CALLS` in \
         vta-service/tests/it/authcrypt_only_census.rs alongside it (and say whether the new \
         shape can sign).",
        unknown.join("\n  "),
    );
    assert!(
        offenders.is_empty(),
        "these calls pack authcrypt(sign(plaintext)), which DIDComm v2.1 says SHOULD NOT be \
         emitted and which non-Rust receivers (the browser wallet) refuse:\n  {}\n\
         Use vti_common::didcomm_pack::pack_authcrypt. If a third party must be able to prove \
         who sent the message, use anoncrypt(sign(plaintext)) — no sender, a signer.",
        offenders.join("\n  "),
    );
}

enum Shape {
    /// A signing entry point of this many arguments: sender, signer last.
    Signing(usize),
    NonSigning,
    Unknown,
}

fn classify(call: &Call) -> Shape {
    let Some(&(_, signing, non_signing)) = CALLS.iter().find(|(n, _, _)| *n == call.name) else {
        return Shape::NonSigning;
    };
    let extra = usize::from(!call.method);
    let n = call.args.len();
    if n == signing + extra {
        Shape::Signing(n)
    } else if non_signing.iter().any(|a| a + extra == n) {
        Shape::NonSigning
    } else {
        Shape::Unknown
    }
}

/// The census's own reading, on inputs it must get right.
#[test]
fn the_census_reads_call_shapes_comments_and_strings() {
    let text = r#"
        let a = atm.pack_encrypted(&m, to, Some(me), Some(me)).await;
        let b = ATM::pack_encrypted(&atm, &m, to, Some(me), None);
        let c = atm.send_to(&profile, &m, to, Some(me), Some(me));
        let d = transport.send_to(peer, &bytes);
        let e = atm.pack_encrypted(
            &m,
            to,
            Some(me),
            // a comment, with commas, and a ) paren
            None,
        );
        let f = format!("x.pack_encrypted(a, b, Some(c), Some(d))");
        let g = atm.pack_encrypted(&m, "a // b, c", Some(me), None);
        let h = shared.pack_encrypted(&m, to, Some(me));
        let i = atm.pack_encrypted(&m, to, Some(me), Some(me), opts);
    "#;
    let found = calls(text);
    let names: Vec<&str> = found.iter().map(|c| c.name.as_str()).collect();
    assert_eq!(
        names,
        [
            "pack_encrypted",
            "pack_encrypted",
            "send_to",
            "send_to",
            "pack_encrypted",
            "pack_encrypted",
            "pack_encrypted",
            "pack_encrypted"
        ],
        "{found:?}"
    );
    assert!(
        found[0].method && !found[1].method,
        "method vs function form"
    );
    assert_eq!(found[4].args, ["&m", "to", "Some(me)", "None"]);
    assert_eq!(found[5].args, ["&m", "\"a // b, c\"", "Some(me)", "None"]);
    let shapes: Vec<&str> = found
        .iter()
        .map(|c| match classify(c) {
            Shape::Signing(_) => "signing",
            Shape::NonSigning => "non-signing",
            Shape::Unknown => "unknown",
        })
        .collect();
    assert_eq!(
        shapes,
        [
            "signing",     // a
            "signing",     // b: function form, 5
            "signing",     // c: ATM::send_to
            "non-signing", // d: TspTransport::send_to
            "signing",     // e
            "signing",     // g
            "non-signing", // h: SharedState::pack_encrypted
            "unknown",     // i: a signature the census does not know fails it
        ]
    );
}

/// The test-file filter, on the ways a looser one was fooled (#3452 review).
#[test]
fn the_census_reads_test_gates_strictly() {
    let p = |s: &str| PathBuf::from(s);
    let gated = |rel: &str, files: &[(&str, &str)]| {
        let texts: Vec<(PathBuf, String)> =
            files.iter().map(|(f, t)| (p(f), t.to_string())).collect();
        let (file, text) = texts.iter().find(|(f, _)| *f == p(rel)).expect("file");
        is_test_file(rel, file, text, &texts)
    };

    // Gated by its declaration in the owning file, or its leading inner attribute.
    assert!(gated(
        "c/src/test_support.rs",
        &[
            ("c/src/lib.rs", "#[cfg(test)]\nmod test_support;\n"),
            ("c/src/test_support.rs", "")
        ]
    ));
    assert!(gated(
        "c/src/test_support.rs",
        &[
            ("c/src/lib.rs", "pub mod test_support;\n"),
            (
                "c/src/test_support.rs",
                "//! Docs.\n\n#![cfg(any(test, feature = \"test-support\"))]\n"
            ),
        ]
    ));
    assert!(gated(
        "c/src/test_support.rs",
        &[
            (
                "c/src/lib.rs",
                "#[cfg(feature = \"test-support\")]\npub mod test_support;\n"
            ),
            ("c/src/test_support.rs", ""),
        ]
    ));
    // A child of a gated test_support module is gated with it.
    assert!(gated(
        "c/src/test_support/x.rs",
        &[
            ("c/src/lib.rs", "pub mod test_support;\n"),
            ("c/src/test_support.rs", "#![cfg(test)]\npub mod x;\n"),
            ("c/src/test_support/x.rs", ""),
        ]
    ));

    // `not(test)`, an `any` with a production arm, and `not(test-support)` are
    // production.
    for cfg in [
        "#[cfg(not(test))]",
        "#[cfg(any(test, feature = \"x\"))]",
        "#[cfg(not(feature = \"test-support\"))]",
    ] {
        let lib = format!("{cfg}\nmod test_support;\n");
        assert!(
            !gated(
                "c/src/test_support.rs",
                &[("c/src/lib.rs", &lib), ("c/src/test_support.rs", "")]
            ),
            "{cfg}"
        );
    }
    // A same-named declaration in a file that does not own the path does not
    // gate it (`operations/keys/mod.rs` gates its own `keys/test_support.rs`).
    assert!(!gated(
        "c/src/test_support.rs",
        &[
            ("c/src/lib.rs", "pub mod test_support;\n"),
            ("c/src/keys/mod.rs", "#[cfg(test)]\nmod test_support;\n"),
            ("c/src/test_support.rs", ""),
        ]
    ));
    // A `cfg(test)` on another item above the declaration is not its attribute.
    assert!(!gated(
        "c/src/test_support.rs",
        &[
            (
                "c/src/lib.rs",
                "#[cfg(test)]\nfn helper() {}\nmod test_support;\n"
            ),
            ("c/src/test_support.rs", ""),
        ]
    ));
    assert!(!gated(
        "c/src/test_support.rs",
        &[
            (
                "c/src/lib.rs",
                "#[cfg(test)] use x::y;\nmod test_support;\n"
            ),
            ("c/src/test_support.rs", ""),
        ]
    ));
    // An inner `#![cfg(test)]` that is not leading (in an inline module) does
    // not gate the file.
    assert!(!gated(
        "c/src/test_support.rs",
        &[
            ("c/src/lib.rs", "pub mod test_support;\n"),
            (
                "c/src/test_support.rs",
                "pub fn f() {}\nmod tests {\n    #![cfg(test)]\n}\n"
            ),
        ]
    ));
    // `tests` is read from the workspace-relative path only.
    assert!(gated("c/tests/x.rs", &[("c/tests/x.rs", "")]));
    assert!(!gated("c/src/x.rs", &[("c/src/x.rs", "")]));
}

/// Every top-level directory holding a crate (a `Cargo.toml`).
fn workspace_crates(workspace: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(workspace)
        .expect("read workspace")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("Cargo.toml").is_file())
        .collect();
    out.sort();
    out
}

/// A crate's compiled sources other than its tests: `src/`, `examples/`,
/// `benches/` and `build.rs`.
fn crate_files(krate: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for dir in ["src", "examples", "benches"] {
        rust_files(&krate.join(dir), &mut out);
    }
    let build = krate.join("build.rs");
    if build.is_file() {
        out.push(build);
    }
    out
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// Test-only sources: a `tests/` tree (read from `rel`, the workspace-relative
/// path), `tests.rs` / `*_tests.rs`, and a `*test_support*` file (or one inside
/// a `*test_support*` module directory) that is gated to test builds.
fn is_test_file(rel: &str, file: &Path, text: &str, crate_texts: &[(PathBuf, String)]) -> bool {
    let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if rel.split('/').any(|c| c == "tests") || name == "tests.rs" || name.ends_with("_tests.rs") {
        return true;
    }
    if name.contains("test_support") {
        return test_gated(file, text, crate_texts);
    }
    // A child of a `test_support` module (`test_support/x.rs`) is gated with it.
    if let Some(parent) = file.parent()
        && parent
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.contains("test_support"))
    {
        let module_file = parent.with_extension("rs");
        return crate_texts
            .iter()
            .find(|(f, _)| *f == module_file)
            .is_some_and(|(f, t)| test_gated(f, t, crate_texts));
    }
    false
}

/// Whether the module in `file` compiles only for tests or the `test-support`
/// feature: by a leading inner `#![cfg(…)]`, or by the attributes directly on
/// its `mod` declaration in the module file that owns its path.
fn test_gated(file: &Path, text: &str, crate_texts: &[(PathBuf, String)]) -> bool {
    if leading_inner_attributes(text)
        .iter()
        .any(|a| is_test_gate(a))
    {
        return true;
    }
    let Some(stem) = file.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    let owners = owning_files(file);
    crate_texts
        .iter()
        .filter(|(f, _)| owners.contains(f))
        .any(|(_, t)| {
            declaration_attributes(t, stem)
                .iter()
                .any(|a| is_test_gate(a))
        })
}

/// The files that may declare the module at `file`: for `dir/x.rs`, `dir.rs`
/// or `dir/mod.rs`; at a crate root (`src/x.rs`), also `src/lib.rs` and
/// `src/main.rs`.
fn owning_files(file: &Path) -> Vec<PathBuf> {
    let Some(dir) = file.parent() else {
        return Vec::new();
    };
    let mut out = vec![dir.with_extension("rs"), dir.join("mod.rs")];
    if dir.file_name().is_some_and(|n| n == "src") {
        out.push(dir.join("lib.rs"));
        out.push(dir.join("main.rs"));
    }
    out
}

/// The `#![…]` attributes at the head of a file, before its first item —
/// past blank lines and comments, nowhere else.
fn leading_inner_attributes(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    for line in text.lines() {
        let l = line.trim();
        if l.is_empty() || l.starts_with("//") {
            continue;
        }
        if l.starts_with("#![") && l.ends_with(']') {
            out.push(l.to_string());
            continue;
        }
        break;
    }
    out
}

/// The outer attributes written directly on `mod <stem>;` in `text`: the run
/// of whole-line `#[…]` attributes (and comments) immediately above it. An
/// attribute sharing its line with another item, or one above another item,
/// is not the declaration's.
fn declaration_attributes(text: &str, stem: &str) -> Vec<String> {
    let lines: Vec<&str> = text.lines().collect();
    let want = format!("mod {stem};");
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let l = line.trim();
        let decl = l
            .strip_prefix("pub(crate) ")
            .or_else(|| l.strip_prefix("pub "))
            .unwrap_or(l);
        if decl != want {
            continue;
        }
        for above in lines[..i].iter().rev().map(|p| p.trim()) {
            if above.starts_with("//") {
                continue;
            }
            if above.starts_with("#[") && above.ends_with(']') && attribute_is_whole(above) {
                out.push(above.to_string());
                continue;
            }
            break;
        }
    }
    out
}

/// Whether `line` (starting `#[`, ending `]`) is one attribute and nothing
/// else: its first bracket closes at the end of the line.
fn attribute_is_whole(line: &str) -> bool {
    let mut depth = 0i32;
    for (i, c) in line.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => {
                depth -= 1;
                if depth == 0 {
                    return i == line.len() - 1;
                }
            }
            _ => {}
        }
    }
    false
}

/// A `cfg` that compiles its item only in test builds
/// ([`source_scan::is_test_only_cfg`]), or only under the `test-support`
/// feature — which exists to compile test fixtures into another crate's tests,
/// and is never enabled in a production build. `any(…)` counts only when every
/// arm is `test` or that feature; `not(…)` never does.
fn is_test_gate(attribute: &str) -> bool {
    let outer = attribute.replacen("#![", "#[", 1);
    if source_scan::is_test_only_cfg(&outer) {
        return true;
    }
    let compact: String = outer.chars().filter(|c| !c.is_whitespace()).collect();
    let Some(predicate) = compact
        .strip_prefix("#[cfg(")
        .and_then(|rest| rest.strip_suffix(")]"))
    else {
        return false;
    };
    const FEATURE: &str = "feature=\"test-support\"";
    let is_arm = |a: &str| a == "test" || a == FEATURE;
    if predicate == FEATURE {
        return true;
    }
    if let Some(args) = predicate
        .strip_prefix("any(")
        .and_then(|r| r.strip_suffix(')'))
    {
        let arms = split_top_level(args);
        return !arms.is_empty() && arms.iter().all(|a| is_arm(a));
    }
    if let Some(args) = predicate
        .strip_prefix("all(")
        .and_then(|r| r.strip_suffix(')'))
    {
        return split_top_level(args).iter().any(|a| is_arm(a));
    }
    false
}

/// A compact cfg list's top-level arguments (not inside parentheses or a string).
fn split_top_level(args: &str) -> Vec<String> {
    let mut parts = Vec::new();
    let (mut depth, mut in_str, mut start) = (0i32, false, 0);
    for (i, c) in args.char_indices() {
        match c {
            '"' => in_str = !in_str,
            '(' if !in_str => depth += 1,
            ')' if !in_str => depth -= 1,
            ',' if !in_str && depth == 0 => {
                parts.push(args[start..i].to_string());
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(args[start..].to_string());
    parts.retain(|p| !p.is_empty());
    parts
}

/// The line of the original file that byte `offset` of the concatenated
/// production text falls on.
fn line_of(lines: &[(usize, &str)], offset: usize) -> usize {
    let mut at = 0;
    for (line, piece) in lines {
        if offset < at + piece.len() {
            return *line;
        }
        at += piece.len();
    }
    lines.last().map_or(0, |(l, _)| *l)
}

#[derive(Debug)]
struct Call {
    name: String,
    /// `x.name(…)` rather than `T::name(…)`.
    method: bool,
    offset: usize,
    args: Vec<String>,
}

/// Every call of a [`CALLS`] name, as a method (`.name(`) or in
/// function form (`::name(`), with its top-level arguments — outside
/// comments and string literals, whose text is not code.
fn calls(text: &str) -> Vec<Call> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if let Some(end) = literal_end(text, i) {
            i = end.max(i + 1);
            continue;
        }
        let found = CALLS.iter().find_map(|(name, _, _)| {
            let rest = &text[i..];
            let (method, after) = match rest.strip_prefix('.') {
                Some(r) => (true, r),
                None => (false, rest.strip_prefix("::")?),
            };
            after
                .strip_prefix(name)
                .and_then(|r| r.strip_prefix('('))
                .map(|_| (*name, method, rest.len() - after.len() + name.len() + 1))
        });
        let Some((name, method, skip)) = found else {
            i += 1;
            continue;
        };
        let open = i + skip;
        let (args, close) = arguments(text, open);
        out.push(Call {
            name: name.to_string(),
            method,
            offset: i,
            args,
        });
        i = close;
    }
    out
}

/// The top-level arguments of the call whose `(` ends just before `open`, and
/// the offset past its `)`. Comments are dropped; string literals are kept
/// whole, their commas and parens not counted.
fn arguments(text: &str, open: usize) -> (Vec<String>, usize) {
    let b = text.as_bytes();
    let mut depth = 1usize;
    let mut args = Vec::new();
    let mut current = String::new();
    let mut i = open;
    while i < b.len() {
        if let Some(end) = literal_end(text, i) {
            let end = end.max(i + 1);
            if !text[i..].starts_with("//") && !text[i..].starts_with("/*") {
                current.push_str(&text[i..end]);
            }
            i = end;
            continue;
        }
        let c = b[i];
        match c {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    args.push(current.trim().to_string());
                    i += 1;
                    break;
                }
            }
            b',' if depth == 1 => {
                args.push(current.trim().to_string());
                current.clear();
                i += 1;
                continue;
            }
            _ => {}
        }
        // Push the whole character, not a byte of it.
        let ch = text[i..].chars().next().expect("char boundary");
        current.push(ch);
        i += ch.len_utf8();
    }
    if args.last().is_some_and(|a| a.is_empty()) {
        args.pop();
    }
    (args, i)
}
