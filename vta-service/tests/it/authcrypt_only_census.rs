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
//! fails on any production `pack_encrypted` / `pack_encrypted_signed` call that
//! names both a sender (the third argument) and a signer (the fourth). There is
//! no allowlist, on purpose.

use super::source_scan::production_lines;
use std::path::{Path, PathBuf};

const NEEDLES: &[&str] = &[".pack_encrypted(", ".pack_encrypted_signed("];

#[test]
fn no_production_code_emits_authcrypt_over_a_signed_plaintext() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let mut offenders = Vec::new();
    let mut seen = 0usize;

    for krate in workspace_crates(workspace) {
        for file in rust_files(&krate.join("src")) {
            let rel = file
                .strip_prefix(workspace)
                .unwrap_or(&file)
                .display()
                .to_string();
            if is_test_file(&rel) {
                continue;
            }
            let text = std::fs::read_to_string(&file).expect("read source file");
            let lines = production_lines(&text);
            let production: String = lines.iter().map(|(_, s)| *s).collect();
            for (offset, args) in calls(&production) {
                seen += 1;
                assert_eq!(
                    args.len(),
                    4,
                    "{rel}: a pack call took {} arguments, not 4 — this census reads the \
                     sender as the third and the signer as the fourth and needs updating \
                     alongside the signature",
                    args.len(),
                );
                if args[2].trim() != "None" && args[3].trim() != "None" {
                    let line = line_of(&lines, offset);
                    offenders.push(format!("{rel}:{line}"));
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

/// Test-only sources by name: integration `tests/` trees, `*tests.rs` and
/// test-support modules.
fn is_test_file(rel: &str) -> bool {
    let name = rel.rsplit('/').next().unwrap_or(rel);
    rel.split('/').any(|c| c == "tests")
        || name == "tests.rs"
        || name.ends_with("_tests.rs")
        || name.contains("test_support")
}

/// Every top-level directory holding a crate (a `Cargo.toml` and a `src/`).
fn workspace_crates(workspace: &Path) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = std::fs::read_dir(workspace)
        .expect("read workspace")
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.join("Cargo.toml").is_file() && p.join("src").is_dir())
        .collect();
    out.sort();
    out
}

fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(rust_files(&path));
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    out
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

/// Byte offset and top-level arguments of each pack call, matching parens so
/// a multi-line call with nested arguments reads correctly.
fn calls(text: &str) -> Vec<(usize, Vec<String>)> {
    let bytes = text.as_bytes();
    let mut out = Vec::new();
    for needle in NEEDLES {
        let mut from = 0;
        while let Some(found) = text[from..].find(needle) {
            let open = from + found + needle.len();
            from = open;
            let line_start = text[..open].rfind('\n').map_or(0, |i| i + 1);
            let prefix = text[line_start..open].trim_start();
            if prefix.starts_with("//") || prefix.starts_with('*') {
                continue;
            }
            let mut depth = 1usize;
            let mut args = Vec::new();
            let mut arg_start = open;
            let mut i = open;
            while i < bytes.len() {
                // A `//` comment between arguments is prose: its commas and
                // parens are not the call's.
                if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'/') {
                    i = text[i..].find('\n').map_or(bytes.len(), |n| i + n);
                    continue;
                }
                match bytes[i] {
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' | b'}' => {
                        depth -= 1;
                        if depth == 0 {
                            args.push(without_comments(&text[arg_start..i]));
                            break;
                        }
                    }
                    b',' if depth == 1 => {
                        args.push(without_comments(&text[arg_start..i]));
                        arg_start = i + 1;
                    }
                    _ => {}
                }
                i += 1;
            }
            if args.last().is_some_and(|a| a.is_empty()) {
                args.pop();
            }
            out.push((open, args));
            from = i;
        }
    }
    out
}

/// An argument's text without its `//` comment lines, trimmed.
fn without_comments(arg: &str) -> String {
    arg.lines()
        .filter(|l| !l.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n")
        .trim()
        .to_string()
}
