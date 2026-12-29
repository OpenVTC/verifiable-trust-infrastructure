//! Census: no caller asks `keys/list` for more than its specification allows.
//!
//! `keys/list/0.3` caps `limit` at 100, and the client checks every request
//! against the pinned schema before sending it, so a larger page is refused
//! locally (`10000 is greater than the maximum of 100`) and nothing reaches
//! the VTA. `pnm contexts reprovision` and `pnm keys secrets --context` both
//! asked for 10000 and failed that way for every operator; no test ran either
//! path against a client that checks.
//!
//! This reads every `list_keys(` / `list_keys_of(` call in the workspace and
//! fails on a literal page size above [`KEYS_LIST_MAX_LIMIT`] (itself held to
//! the schema by `client::keys::list_limit_tests`). A caller that needs every
//! key uses `VtaClient::list_all_keys`, which pages by the cursor.

#![cfg(feature = "client")]

use std::fs;
use std::path::{Path, PathBuf};

use vta_sdk::client::KEYS_LIST_MAX_LIMIT;

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("vta-sdk sits inside the workspace")
        .to_path_buf()
}

fn rust_sources(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if path.is_dir() {
            if name.starts_with('.') || name == "target" || name == "node_modules" {
                continue;
            }
            rust_sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The top-level, comma-separated arguments of the call whose `(` is at
/// `open`, or `None` when the parentheses do not close.
fn call_args(text: &str, open: usize) -> Option<Vec<String>> {
    let mut depth = 0usize;
    let mut args = Vec::new();
    let mut current = String::new();
    for c in text[open..].chars() {
        match c {
            '(' | '[' | '{' => {
                depth += 1;
                if depth > 1 {
                    current.push(c);
                }
            }
            ')' | ']' | '}' => {
                depth -= 1;
                if depth == 0 {
                    args.push(current.trim().to_string());
                    return Some(args);
                }
                current.push(c);
            }
            ',' if depth == 1 => args.push(std::mem::take(&mut current).trim().to_string()),
            _ => current.push(c),
        }
    }
    None
}

/// An integer literal such as `100`, `10_000` or `50u64`.
fn integer_literal(arg: &str) -> Option<u64> {
    let end = arg
        .find(|c: char| !(c.is_ascii_digit() || c == '_'))
        .unwrap_or(arg.len());
    let (number, suffix) = arg.split_at(end);
    if !matches!(suffix, "" | "u32" | "u64" | "usize") {
        return None;
    }
    number.replace('_', "").parse().ok()
}

#[test]
fn no_caller_asks_keys_list_for_more_than_the_specification_maximum() {
    let root = workspace_root();
    let mut files = Vec::new();
    rust_sources(&root, &mut files);
    let this_file = Path::new(file!()).file_name().unwrap();

    let mut calls = 0usize;
    let mut offenders = Vec::new();
    for file in &files {
        if file.file_name() == Some(this_file) {
            continue;
        }
        let Ok(text) = fs::read_to_string(file) else {
            continue;
        };
        for needle in [".list_keys(", ".list_keys_of("] {
            for (at, _) in text.match_indices(needle) {
                let Some(args) = call_args(&text, at + needle.len() - 1) else {
                    continue;
                };
                calls += 1;
                let Some(limit) = args.get(1).and_then(|a| integer_literal(a)) else {
                    continue;
                };
                if limit > KEYS_LIST_MAX_LIMIT {
                    let line = text[..at].lines().count();
                    offenders.push(format!(
                        "{}:{line}: limit {limit}",
                        file.strip_prefix(&root).unwrap_or(file).display()
                    ));
                }
            }
        }
    }
    assert!(calls > 0, "the census found no keys/list caller to check");
    assert!(
        offenders.is_empty(),
        "keys/list/0.3 allows at most {KEYS_LIST_MAX_LIMIT} per page; page with the cursor \
         (`VtaClient::list_all_keys`) instead:\n  {}",
        offenders.join("\n  ")
    );
}

#[test]
fn the_census_reads_page_sizes() {
    assert_eq!(integer_literal("10000"), Some(10000));
    assert_eq!(integer_literal("10_000"), Some(10000));
    assert_eq!(integer_literal("100u64"), Some(100));
    assert_eq!(integer_literal("KEY_PAGE"), None);
    assert_eq!(integer_literal("page_size"), None);
    let text = "c.list_keys(None, 10000, Some(\"active\"), Some(id))";
    let args = call_args(text, text.find('(').unwrap()).unwrap();
    assert_eq!(args[1], "10000");
    assert_eq!(args.len(), 4);
}
