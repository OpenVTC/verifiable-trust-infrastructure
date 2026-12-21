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
//! (a method call, or the same call in function form with the receiver first):
//!
//! | Call | Method args | Function-form args | Sender, signer |
//! |---|---|---|---|
//! | `pack_encrypted` | 4 | 5 | the last two |
//! | `pack_encrypted_signed` | 4 | 5 | the last two |
//! | `send_to` (`ATM::send_to`, protocols/tsp.rs) | 5 | 6 | the last two |
//!
//! A call of any other arity is not one of these: `SharedState::pack_encrypted`
//! takes three (and cannot sign), and VTI's own `TspTransport::send_to` takes
//! two. Comments and string literals are skipped, using the shared lexer.
//!
//! Every crate at the top of the workspace is read: `src/`, `examples/`,
//! `benches/` and `build.rs`, without their `#[cfg(test)]` modules. Skipped
//! by name: `tests/` trees and `tests.rs` / `*_tests.rs` (test modules by
//! convention), and a file named `*test_support*` — only when it is gated to
//! test builds or a `test-support` feature, by its declaration or its own
//! `#![cfg(…)]`, so an ungated production file of that name is still read.
//!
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

/// `(name, arity as a method call)`. The function form takes one more.
const SIGNING_CALLS: &[(&str, usize)] = &[
    ("pack_encrypted", 4),
    ("pack_encrypted_signed", 4),
    ("send_to", 5),
];

#[test]
fn no_production_code_emits_authcrypt_over_a_signed_plaintext() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let mut offenders = Vec::new();
    let mut seen = 0usize;

    for krate in workspace_crates(workspace) {
        let files = crate_files(&krate);
        let texts: Vec<(PathBuf, String)> = files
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
                .to_string();
            if is_test_file(file, text, &texts) {
                continue;
            }
            let lines = production_lines(text);
            let production: String = lines.iter().map(|(_, s)| *s).collect();
            for call in calls(&production) {
                let Some(&(_, method_arity)) = SIGNING_CALLS.iter().find(|(n, _)| *n == call.name)
                else {
                    continue;
                };
                let arity = if call.method {
                    method_arity
                } else {
                    method_arity + 1
                };
                if call.args.len() != arity {
                    // Not the SDK's signing entry point (see the module docs).
                    continue;
                }
                seen += 1;
                let sender = call.args[arity - 2].trim();
                let signer = call.args[arity - 1].trim();
                if sender != "None" && signer != "None" {
                    offenders.push(format!(
                        "{rel}:{} {}(…, {sender}, {signer})",
                        line_of(&lines, call.offset),
                        call.name
                    ));
                }
            }
        }
    }

    // The helper's own call, at least: a census that finds nothing has stopped
    // reading the workspace.
    assert!(seen > 0, "found no pack_encrypted call at all");
    assert!(
        offenders.is_empty(),
        "these calls pack authcrypt(sign(plaintext)), which DIDComm v2.1 says SHOULD NOT be \
         emitted and which non-Rust receivers (the browser wallet) refuse:\n  {}\n\
         Use vti_common::didcomm_pack::pack_authcrypt. If a third party must be able to prove \
         who sent the message, use anoncrypt(sign(plaintext)) — no sender, a signer.",
        offenders.join("\n  "),
    );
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
    "#;
    let found: Vec<(String, bool, Vec<String>)> = calls(text)
        .into_iter()
        .map(|c| (c.name, c.method, c.args))
        .collect();
    let names: Vec<&str> = found.iter().map(|(n, _, _)| n.as_str()).collect();
    assert_eq!(
        names,
        [
            "pack_encrypted",
            "pack_encrypted",
            "send_to",
            "send_to",
            "pack_encrypted",
            "pack_encrypted"
        ],
        "{found:?}"
    );
    assert!(found[0].1 && !found[1].1, "method vs function form");
    assert_eq!(found[1].2.len(), 5);
    assert_eq!(found[3].2.len(), 2, "VTI's TspTransport::send_to");
    assert_eq!(found[4].2, ["&m", "to", "Some(me)", "None"]);
    assert_eq!(found[5].2, ["&m", "\"a // b, c\"", "Some(me)", "None"]);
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

/// Test-only sources: a `tests/` tree, `tests.rs` / `*_tests.rs`, and a
/// `*test_support*` file (or one inside a `*test_support*` module directory)
/// that is gated to test builds.
fn is_test_file(file: &Path, text: &str, crate_texts: &[(PathBuf, String)]) -> bool {
    let name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
    if file.components().any(|c| c.as_os_str() == "tests")
        || name == "tests.rs"
        || name.ends_with("_tests.rs")
    {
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
/// feature: its own `#![cfg(…)]`, or a gate on its `mod` declaration.
fn test_gated(file: &Path, text: &str, crate_texts: &[(PathBuf, String)]) -> bool {
    if text
        .lines()
        .any(|l| l.trim_start().starts_with("#![cfg(") && is_test_gate(l))
    {
        return true;
    }
    let Some(stem) = file.file_stem().and_then(|s| s.to_str()) else {
        return false;
    };
    crate_texts.iter().any(|(_, t)| {
        let lines: Vec<&str> = t.lines().collect();
        lines.iter().enumerate().any(|(i, l)| {
            let l = l.trim();
            let decl = l
                .trim_start_matches("pub(crate) ")
                .trim_start_matches("pub ");
            if decl != format!("mod {stem};") {
                return false;
            }
            lines[..i]
                .iter()
                .rev()
                .map(|p| p.trim())
                .take_while(|p| p.starts_with("#[") || p.starts_with("//"))
                .any(|p| p.starts_with("#[cfg(") && is_test_gate(p))
        })
    })
}

/// A `cfg` naming `test` or the `test-support` feature.
fn is_test_gate(attribute: &str) -> bool {
    let compact: String = attribute.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains("feature=\"test-support\"")
        || compact
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .any(|token| token == "test")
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

/// Every call of a [`SIGNING_CALLS`] name, as a method (`.name(`) or in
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
        let found = SIGNING_CALLS.iter().find_map(|(name, _)| {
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
