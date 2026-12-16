//! Every read of this VTA's own secrets goes through a door that refuses a
//! retired key (#3284 sixth review, S8; VTI-KEY-122, VTI-KEY-125).
//!
//! # What this is guarding
//!
//! While a rotation of the VTA's own DID is pending and its host has refused
//! the keys held (or a boot presumes so), those keys are retired, and a
//! retired key is used for nothing, at any door. Two doors make that hold:
//!
//! - **The resolver's**: `own_identity::own_secret`, the one production read
//!   of a secret from a secrets resolver. Reply proofs, originated requests
//!   and pushes, consent and step-up requests, the first-enable handshake,
//!   audit checkpoints and a session's keys all read through it.
//! - **The store's**: `key_custody::require_key_in_force`, which every
//!   internal-authority load of a key record passes
//!   (`get_key_secret_internal`, `get_key_signer_internal`), refusing the
//!   material refused (`own_refused_material`): the issuer and VC-issuance
//!   signers, the sealed-transfer producer key.
//!
//! The sixth review found three signers that read the resolver directly and
//! signed with a refused key; this census keeps a fourth from appearing.
//!
//! # When it fails
//!
//! - **A count went up / a file appeared:** you read a secret from a resolver
//!   directly. Use `own_identity::own_secret` instead. If the read only tests
//!   whether a secret is held (and signs nothing), add or bump the entry with
//!   a reason saying so.
//! - **A count went down:** lower the entry so it cannot silently grow back.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// `(file, direct resolver reads, why this file may read directly)`.
const ALLOWED: &[(&str, usize, &str)] = &[
    (
        "vta-service/src/operations/own_identity.rs",
        2,
        "own_secret itself: the door, refusing a retired own key before it reads; and \
         held_secret, which reads a key a replacement or a switch is about to take out of the \
         holders only to retire its material (RETIRED_OWN_SECRETS) — nothing is signed with \
         what it reads",
    ),
    (
        "vta-service/src/server.rs",
        2,
        "connect_once's belt after a session is installed: whether the shared resolver and the \
         session's copy still hold an own key, to take a retired one out of the copy; nothing \
         is signed with what it reads",
    ),
];

const PATTERN: &str = ".get_secret(";

#[test]
fn every_own_secret_read_goes_through_a_gated_door() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let mut actual: BTreeMap<String, usize> = BTreeMap::new();
    for file in rust_files(&workspace.join("vta-service/src")) {
        let rel = file
            .strip_prefix(workspace)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel.ends_with("_tests.rs")
            || rel.ends_with("/tests.rs")
            || rel.ends_with("test_support.rs")
        {
            continue;
        }
        let text = production_part(&std::fs::read_to_string(&file).unwrap());
        let n = count_calls(&text, PATTERN);
        if n > 0 {
            actual.insert(rel, n);
        }
    }
    let allowed: BTreeMap<&str, usize> = ALLOWED.iter().map(|(f, n, _)| (*f, *n)).collect();
    let mut problems = Vec::new();
    for (file, n) in &actual {
        match allowed.get(file.as_str()) {
            None => problems.push(format!("  NEW   {file}: {n}")),
            Some(a) if a != n => problems.push(format!("  COUNT {file}: {a} -> {n}")),
            _ => {}
        }
    }
    for (file, a) in &allowed {
        if !actual.contains_key(*file) {
            problems.push(format!("  GONE  {file}: {a} -> 0 (remove the entry)"));
        }
    }
    assert!(
        problems.is_empty(),
        "direct reads of a secret from a resolver changed; read own secrets through \
         own_identity::own_secret, or justify the read in tests/it/own_secret_census.rs:\n{}",
        problems.join("\n"),
    );
}

/// The messaging SDK's door (#3298 review, M1): a resolver handed to a TDK
/// (`with_secrets_resolver`) is read inside the SDK, where `own_secret` never
/// sees it, so it must be `own_identity::gated_sdk_resolver` over the shared
/// store. Secrets put straight into a TDK's own resolver are pinned here with
/// why the gate is not needed there.
const SDK_INSERTS: &[(&str, usize, &str)] = &[
    (
        "vta-service/src/messaging/service.rs",
        1,
        "the session ATM's copy of the own keys: built by connect_once under OWN_SECRETS_LOCK \
         from own_identity::session_secrets (refused keys are never copied, and the supervisor \
         connects only past the own-rotation gate); a rotation removes them from it and ends \
         the session",
    ),
    (
        "vta-service/src/messaging/transient_handshake.rs",
        1,
        "the first-enable handshake's copy: trust_tasks::services takes it under \
         OWN_SECRETS_LOCK, through own_secret, which refuses a refused key",
    ),
    (
        "vta-service/src/messaging/collector.rs",
        1,
        "persona DIDs the VTA collects for: never this VTA's own keys \
         (the collector never opens a session for its own DID, collector::own_did)",
    ),
    (
        "vta-service/src/messaging/watch_addresses.rs",
        1,
        "fresh did:peer watch addresses minted per watch: never this VTA's own keys",
    ),
    (
        "vta-service/src/status.rs",
        4,
        "the offline `vta status` command's trust-ping: a separate process with no running \
         VTA, loading the key records itself",
    ),
];

#[test]
fn every_resolver_handed_to_the_sdk_is_gated() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let mut problems = Vec::new();
    let mut inserts: BTreeMap<String, usize> = BTreeMap::new();
    for file in rust_files(&workspace.join("vta-service/src")) {
        let rel = file
            .strip_prefix(workspace)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        if rel.ends_with("_tests.rs") || rel.ends_with("/tests.rs") {
            continue;
        }
        let text = production_part(&std::fs::read_to_string(&file).unwrap());
        let handed = count_calls(&text, ".with_secrets_resolver(");
        let gated = count_calls(&text, "gated_sdk_resolver(")
            + count_calls(&text, "gated_sdk_resolver_audited(");
        if handed > gated {
            problems.push(format!(
                "  UNGATED {rel}: {handed} with_secrets_resolver, {gated} gated_sdk_resolver"
            ));
        }
        if rel.ends_with("test_support.rs") {
            continue;
        }
        let n = count_calls(&text, ".secrets_resolver().insert");
        if n > 0 {
            inserts.insert(rel, n);
        }
    }
    let allowed: BTreeMap<&str, usize> = SDK_INSERTS.iter().map(|(f, n, _)| (*f, *n)).collect();
    for (file, n) in &inserts {
        match allowed.get(file.as_str()) {
            None => problems.push(format!("  NEW   {file}: {n}")),
            Some(a) if a != n => problems.push(format!("  COUNT {file}: {a} -> {n}")),
            _ => {}
        }
    }
    for (file, a) in &allowed {
        if !inserts.contains_key(*file) {
            problems.push(format!("  GONE  {file}: {a} -> 0 (remove the entry)"));
        }
    }
    for (file, _, reason) in SDK_INSERTS {
        if reason.len() < 20 {
            problems.push(format!("  {file}: state why the gate is not needed"));
        }
    }
    assert!(
        problems.is_empty(),
        "secrets reach the messaging SDK past the own-key refusal gate; hand a TDK \
         own_identity::gated_sdk_resolver(shared), or justify the insert in \
         tests/it/own_secret_census.rs:\n{}",
        problems.join("\n"),
    );
}

#[test]
fn every_allowed_entry_states_a_reason() {
    for (file, _, reason) in ALLOWED {
        assert!(
            reason.len() >= 20,
            "{file}: a direct read needs a reason a reviewer can check"
        );
    }
}

/// The store's door: both internal-authority loaders pass
/// `require_key_in_force`, and it refuses the material refused.
#[test]
fn the_store_loaders_refuse_the_material_refused() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let read = |rel: &str| std::fs::read_to_string(workspace.join(rel)).unwrap();
    let secret = read("vta-service/src/operations/keys/secret.rs");
    for loader in ["get_key_secret_internal", "get_key_signer_internal"] {
        let body = function_body(&secret, loader)
            .unwrap_or_else(|| panic!("{loader} is not in keys/secret.rs"));
        assert!(
            body.contains("require_key_in_force("),
            "{loader} must pass key_custody::require_key_in_force"
        );
    }
    let custody = read("vta-service/src/operations/key_custody.rs");
    let gate = function_body(&custody, "require_key_in_force").expect("require_key_in_force");
    assert!(
        gate.contains("own_refused_material("),
        "require_key_in_force must refuse the own material refused"
    );
}

/// The VTA's own ML-KEM-1024 secrets load from one place
/// (`server::load_own_ml_kem_secrets`, through key custody's record door):
/// at boot, when a `keys/add` applies, and when the own-DID completion
/// promotes a key — the one `vta/webvh/dids/update/1.3` minted, or a
/// rotation's successor. Nothing else derives one, and the update path never
/// puts one into a resolver itself.
#[test]
fn the_own_ml_kem_keys_load_from_one_place() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let mut loaders = Vec::new();
    let mut derivers = Vec::new();
    for file in rust_files(&workspace.join("vta-service/src")) {
        let rel = file
            .strip_prefix(workspace)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let text = production_part(&std::fs::read_to_string(&file).unwrap());
        if count_calls(&text, "fnload_own_ml_kem_secrets(") > 0 {
            loaders.push(rel.clone());
        }
        if count_calls(&text, ".ml_kem_1024_secret()") > 0 {
            derivers.push(rel);
        }
    }
    assert_eq!(loaders, ["vta-service/src/server.rs"], "one loader");
    assert_eq!(
        derivers,
        ["vta-service/src/server.rs"],
        "an own ML-KEM-1024 secret is derived only by the loader"
    );
    let read = |rel: &str| std::fs::read_to_string(workspace.join(rel)).unwrap();
    let server = read("vta-service/src/server.rs");
    let loader = function_body(&server, "load_own_ml_kem_secrets").expect("the loader");
    assert!(loader.contains("derive_record_key("), "through key custody");
    assert!(loader.contains("require_active("), "active records only");
    let rotate = read("vta-service/src/operations/did_webvh/update/rotate.rs");
    let completion =
        function_body(&rotate, "try_complete_own_rotation").expect("the own completion");
    assert!(
        completion.contains("load_own_ml_kem_secrets("),
        "the completion loads a promoted ML-KEM-1024 key through the loader"
    );
    for rel in [
        "vta-service/src/operations/did_webvh/update/ml_kem.rs",
        "vta-service/src/operations/did_webvh/update/orchestrator.rs",
    ] {
        let text = production_part(&read(rel));
        for pattern in [
            ".insert(secret",
            "secrets_resolver().insert(",
            "load_own_ml_kem_secrets(",
        ] {
            assert_eq!(
                count_calls(&text, pattern),
                0,
                "{rel} must leave the key's loading to the own completion ({pattern})"
            );
        }
    }
}

/// The text of `fn name`'s body: from its signature to the brace closing it.
fn function_body<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let start = text.find(&format!("fn {name}"))?;
    let open = start + text[start..].find('{')?;
    let mut depth = 0i32;
    for (i, c) in text[open..].char_indices() {
        match c {
            '{' => depth += 1,
            '}' => {
                depth -= 1;
                if depth == 0 {
                    return Some(&text[start..open + i + 1]);
                }
            }
            _ => {}
        }
    }
    None
}

/// Source with `#[cfg(test)]` modules removed.
fn production_part(text: &str) -> String {
    let mut out = String::new();
    let mut lines = text.lines().peekable();
    while let Some(line) = lines.next() {
        if line.trim() == "#[cfg(test)]"
            && lines
                .peek()
                .is_some_and(|next| next.trim_start().starts_with("mod "))
        {
            let mut depth = 0i32;
            let mut opened = false;
            for inner in lines.by_ref() {
                for c in inner.chars() {
                    match c {
                        '{' => {
                            depth += 1;
                            opened = true;
                        }
                        '}' => depth -= 1,
                        _ => {}
                    }
                }
                if opened && depth <= 0 {
                    break;
                }
            }
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Occurrences of `pattern` outside comments, whatever the whitespace
/// between its tokens (#3298 review, low 3): the code is read with its
/// comments dropped ([`strip_comments`]) and every whitespace character
/// removed, so a call chain rustfmt splits across lines
/// (`.secrets_resolver()` on one, `.insert(` on the next) counts as the
/// one-line form does. `pattern` itself holds no whitespace.
fn count_calls(text: &str, pattern: &str) -> usize {
    debug_assert!(
        !pattern.chars().any(char::is_whitespace),
        "a census pattern is matched against code with its whitespace removed"
    );
    let code: String = strip_comments(text)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    code.matches(pattern).count()
}

/// `text` with its `//` and (nested) `/* */` comments replaced by a space,
/// reading string, raw-string and char literals as literals (#3306 review):
/// a `//` or `/*` inside `"https://…"` starts no comment, so a call later on
/// that line is still counted.
///
/// The census reads only code that compiles, so a file ending inside a block
/// comment, a string, a raw string or a char literal is a bug in this lexer,
/// never real input: it panics rather than drop the rest of the file and
/// undercount (#3307 review).
fn strip_comments(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < chars.len() {
        let c = chars[i];
        let next = chars.get(i + 1).copied();
        match c {
            '/' if next == Some('/') => {
                while i < chars.len() && chars[i] != '\n' {
                    i += 1;
                }
                out.push(' ');
            }
            '/' if next == Some('*') => {
                let mut depth = 0usize;
                while i < chars.len() {
                    if chars[i] == '/' && chars.get(i + 1) == Some(&'*') {
                        depth += 1;
                        i += 2;
                    } else if chars[i] == '*' && chars.get(i + 1) == Some(&'/') {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
                assert!(
                    depth == 0,
                    "strip_comments: the file ends inside a block comment (a lexer bug: \
                     compiling code cannot)"
                );
                out.push(' ');
            }
            '"' => {
                // An ordinary (or byte) string: up to the unescaped `"`.
                out.push(c);
                i += 1;
                let mut closed = false;
                while i < chars.len() {
                    out.push(chars[i]);
                    if chars[i] == '\\' {
                        if let Some(&escaped) = chars.get(i + 1) {
                            out.push(escaped);
                        }
                        i += 2;
                        continue;
                    }
                    i += 1;
                    if chars[i - 1] == '"' {
                        closed = true;
                        break;
                    }
                }
                assert!(
                    closed,
                    "strip_comments: the file ends inside a string literal (a lexer bug: \
                     compiling code cannot)"
                );
            }
            'r' if raw_string_hashes(&chars, i).is_some() => {
                // `r"…"`, `r#"…"#` (and `br…`): no escapes, ends at `"` and
                // as many `#` as opened it.
                let hashes = raw_string_hashes(&chars, i).unwrap_or(0);
                let open = 1 + hashes + 1;
                out.extend(&chars[i..i + open]);
                i += open;
                let mut closed = false;
                while i < chars.len() {
                    if chars[i] == '"'
                        && chars[i + 1..]
                            .iter()
                            .take(hashes)
                            .filter(|&&h| h == '#')
                            .count()
                            == hashes
                    {
                        out.extend(&chars[i..i + 1 + hashes]);
                        i += 1 + hashes;
                        closed = true;
                        break;
                    }
                    out.push(chars[i]);
                    i += 1;
                }
                assert!(
                    closed,
                    "strip_comments: the file ends inside a raw string literal (a lexer bug: \
                     compiling code cannot)"
                );
            }
            '\'' => {
                // A char literal (`'"'`, `'\''`), or a lifetime, left as is.
                let len = if next == Some('\\') {
                    // An escape: skip the escaped character, which may itself
                    // be `'`, then find the closing quote (`'\''`, `'\\'`,
                    // `'\u{…}'`). Only a char literal has a backslash here.
                    let close = chars
                        .get(i + 3..)
                        .and_then(|rest| rest.iter().position(|&ch| ch == '\''));
                    assert!(
                        close.is_some(),
                        "strip_comments: the file ends inside a char literal (a lexer bug: \
                         compiling code cannot)"
                    );
                    close.map(|p| p + 4)
                } else if chars.get(i + 2) == Some(&'\'') {
                    Some(3)
                } else {
                    None
                };
                let len = len.unwrap_or(1).min(chars.len() - i);
                out.extend(&chars[i..i + len]);
                i += len;
            }
            _ => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

/// The number of `#` of a raw string literal opening at `chars[i]` (an `r`
/// not ending an identifier, then `#`s, then `"`); `None` when none opens.
fn raw_string_hashes(chars: &[char], i: usize) -> Option<usize> {
    let ident =
        |at: Option<usize>| at.is_some_and(|j| chars[j].is_alphanumeric() || chars[j] == '_');
    let before = i.checked_sub(1);
    // `br"…"` is a raw string too; `bar"` is no literal.
    let byte_prefix = before.is_some_and(|j| chars[j] == 'b') && !ident(i.checked_sub(2));
    if ident(before) && !byte_prefix {
        return None;
    }
    let hashes = chars[i + 1..].iter().take_while(|&&c| c == '#').count();
    (chars.get(i + 1 + hashes) == Some(&'"')).then_some(hashes)
}

/// The census reads a call however rustfmt lays it out: a chain split across
/// lines, or with spaces inside it, counts once, and a commented-out call not
/// at all (#3298 review, low 3).
#[test]
fn the_census_matches_a_call_split_across_lines() {
    let split = "        atm.get_tdk()\n            .secrets_resolver()\n            .insert(\n                secret,\n            )\n            .await;\n";
    assert_eq!(count_calls(split, ".secrets_resolver().insert"), 1);
    let one_line = "tdk.secrets_resolver().insert(secret).await;\n";
    assert_eq!(count_calls(one_line, ".secrets_resolver().insert"), 1);
    let spaced = "tdk.secrets_resolver ( )\n    . insert(secret).await;\n";
    assert_eq!(count_calls(spaced, ".secrets_resolver().insert"), 1);

    let handed = "TDKConfig::builder()\n    .with_secrets_resolver(\n        own_identity::gated_sdk_resolver(\n            shared,\n        )\n        .await,\n    )\n";
    assert_eq!(count_calls(handed, ".with_secrets_resolver("), 1);
    assert_eq!(count_calls(handed, "gated_sdk_resolver("), 1);

    let commented = "// tdk.secrets_resolver()\n//     .insert(secret);\n";
    assert_eq!(count_calls(commented, ".secrets_resolver().insert"), 0);
}

/// A `//` inside a string literal starts no comment, so a call later on the
/// line still counts; a `/* */` block comment, nested or across lines, hides
/// the call inside it (#3306 review).
#[test]
fn the_census_reads_strings_and_block_comments() {
    let url = "let u = \"https://example.com\"; tdk.secrets_resolver().insert(s).await;\n";
    assert_eq!(count_calls(url, ".secrets_resolver().insert"), 1);
    let raw = "let u = r#\"a \"// b\"#; tdk.secrets_resolver().insert(s).await;\n";
    assert_eq!(count_calls(raw, ".secrets_resolver().insert"), 1);
    let escaped = "let u = \"\\\"//\"; let q = '\"'; tdk.secrets_resolver().insert(s);\n";
    assert_eq!(count_calls(escaped, ".secrets_resolver().insert"), 1);
    let lifetime = "fn f<'a>(x: &'a str) { tdk.secrets_resolver().insert(s); }\n";
    assert_eq!(count_calls(lifetime, ".secrets_resolver().insert"), 1);

    let block = "/* tdk.secrets_resolver()\n    .insert(secret); */\n";
    assert_eq!(count_calls(block, ".secrets_resolver().insert"), 0);
    let nested = "/* outer /* inner */ tdk.secrets_resolver().insert(s); */ x();\n";
    assert_eq!(count_calls(nested, ".secrets_resolver().insert"), 0);
    let after = "/* gone */ tdk.secrets_resolver().insert(s);\n";
    assert_eq!(count_calls(after, ".secrets_resolver().insert"), 1);
}

/// An escaped quote in a char literal (`'\''`, `b'\''`) ends where the
/// literal does, so what follows lexes as code: a comment after it still
/// hides a call, and a `"` after it opens no string (#3307 review). Before
/// the fix the escaped quote closed the literal and a later `'"'` opened a
/// string that swallowed the comment.
#[test]
fn the_census_reads_an_escaped_quote_char() {
    let quote = "let q = ['\\'','\"']; // \" tdk.secrets_resolver().insert(s);\n";
    assert_eq!(count_calls(quote, ".secrets_resolver().insert"), 0);
    assert_eq!(strip_comments("let q = '\\'';"), "let q = '\\'';");

    let byte = "let q = [b'\\'',b'\"']; // \" tdk.secrets_resolver().insert(s);\n";
    assert_eq!(count_calls(byte, ".secrets_resolver().insert"), 0);
    assert_eq!(strip_comments("let q = b'\\'';"), "let q = b'\\'';");

    let backslash = "let q = '\\\\'; tdk.secrets_resolver().insert(s);\n";
    assert_eq!(count_calls(backslash, ".secrets_resolver().insert"), 1);
    let replace = "s.replace('\\'', \"&#39;\"); tdk.secrets_resolver().insert(s);\n";
    assert_eq!(count_calls(replace, ".secrets_resolver().insert"), 1);
}

/// A `/*` inside a string literal opens no comment, so a call after the
/// string is counted (#3307 review).
#[test]
fn the_census_reads_a_block_opener_inside_a_string() {
    let s = "let p = \"x/*y\"; tdk.secrets_resolver().insert(s);\n";
    assert_eq!(count_calls(s, ".secrets_resolver().insert"), 1);
}

/// A file ending inside a block comment cannot compile, so reaching it is a
/// lexer bug and fails loud rather than hide the rest of the file (#3307
/// review).
#[test]
#[should_panic(expected = "ends inside a block comment")]
fn the_census_refuses_an_unterminated_block_comment() {
    strip_comments("fn f() {} /* tdk.secrets_resolver().insert(s);\n");
}

/// Likewise a string, a raw string or a char literal left open at the end.
#[test]
fn the_census_refuses_an_unterminated_literal() {
    for (text, what) in [
        ("let s = \"open;\n", "a string literal"),
        ("let s = r#\"open\";\n", "a raw string literal"),
        ("let c = '\\'", "a char literal"),
    ] {
        let caught = std::panic::catch_unwind(|| strip_comments(text));
        let payload = caught.expect_err(what);
        let message = payload
            .downcast_ref::<&str>()
            .map(|m| m.to_string())
            .or_else(|| payload.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        assert!(
            message.contains(&format!("ends inside {what}")),
            "{message}"
        );
    }
}

fn rust_files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            out.extend(rust_files(&path));
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
    out.sort();
    out
}
