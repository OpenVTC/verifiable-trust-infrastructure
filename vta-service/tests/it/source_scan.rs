//! The production text of a source file, as the source censuses read it: the
//! file with its inline test modules removed and nothing else.
//!
//! One implementation for every census. The copies it replaced each had one
//! of two bugs (#3344 review, S1): cutting the file at its first
//! `#[cfg(test)]` module *declaration* (`#[cfg(test)] mod x;`), which left
//! most of a file such as `trust_tasks/mod.rs` unscanned; or, on such a
//! declaration, swallowing every line up to the end of the next balanced
//! `{ … }` block — production code the census then never saw.
//!
//! Here a test module is an item whose attributes include a `#[cfg(…)]`
//! naming `test` (and not `not(test)`) and whose item is a `mod`:
//!
//! - a declaration (`mod x;`) is dropped alone — its body lives in another
//!   file, which the census reads (and skips by name if it is a test file);
//! - an inline module (`mod x { … }`) is dropped through its matching close
//!   brace, braces counted outside string, character and comment text.
//!
//! Everything else, before and after, is kept.

/// `text` without its inline `#[cfg(test)]` modules and test-module
/// declarations.
pub(crate) fn production_part(text: &str) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < lines.len() {
        if is_test_cfg(lines[i]) {
            // The attributes after it, then the item they apply to.
            let mut j = i + 1;
            while j < lines.len() && lines[j].trim_start().starts_with("#[") {
                j += 1;
            }
            if j < lines.len() && is_mod_item(lines[j]) {
                let item = lines[j].trim_end();
                if item.ends_with(';') {
                    i = j + 1;
                    continue;
                }
                // Inline: skip from the item line to its matching brace.
                let rest = lines[j..].join("\n");
                let consumed = block_len(&rest);
                let skipped_lines = rest[..consumed].matches('\n').count();
                i = j + skipped_lines + 1;
                continue;
            }
        }
        out.push_str(lines[i]);
        out.push('\n');
        i += 1;
    }
    out
}

/// A `#[cfg(...)]` attribute line that confines its item to test builds.
fn is_test_cfg(line: &str) -> bool {
    let t = line.trim();
    if !t.starts_with("#[cfg(") {
        return false;
    }
    if t.contains("not(test") {
        return false;
    }
    t.split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(|word| word == "test")
}

/// The line starts a module item (`mod x`, `pub mod x`, `pub(crate) mod x`).
fn is_mod_item(line: &str) -> bool {
    let mut t = line.trim_start();
    if let Some(rest) = t.strip_prefix("pub") {
        t = rest.trim_start();
        if t.starts_with('(') {
            match t.find(')') {
                Some(close) => t = t[close + 1..].trim_start(),
                None => return false,
            }
        }
    }
    t.starts_with("mod ")
}

/// The byte length of `text` up to and including the brace that closes the
/// first `{`, reading braces only outside string, character and comment text.
/// The whole text if it never closes.
fn block_len(text: &str) -> usize {
    let b = text.as_bytes();
    let mut depth = 0i32;
    let mut opened = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let mut nest = 1;
                i += 2;
                while i < b.len() && nest > 0 {
                    if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                        nest += 1;
                        i += 2;
                    } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                        nest -= 1;
                        i += 2;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            b'r' if matches!(b.get(i + 1), Some(b'"') | Some(b'#'))
                && (i == 0 || !is_ident_byte(b[i - 1])) =>
            {
                // A raw string: r"…", r#"…"#, …
                let mut j = i + 1;
                let mut hashes = 0;
                while b.get(j) == Some(&b'#') {
                    hashes += 1;
                    j += 1;
                }
                if b.get(j) != Some(&b'"') {
                    i += 1;
                    continue;
                }
                j += 1;
                'raw: while j < b.len() {
                    if b[j] == b'"' {
                        let mut k = 0;
                        while k < hashes && b.get(j + 1 + k) == Some(&b'#') {
                            k += 1;
                        }
                        if k == hashes {
                            j += 1 + hashes;
                            break 'raw;
                        }
                    }
                    j += 1;
                }
                i = j;
                continue;
            }
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
                i += 1;
                continue;
            }
            b'\'' => {
                // A character literal ('x', '\n', '\u{..}'), not a lifetime.
                if b.get(i + 1) == Some(&b'\\') {
                    let mut j = i + 2;
                    while j < b.len() && b[j] != b'\'' {
                        j += 1;
                    }
                    i = j + 1;
                    continue;
                }
                if let Some(c) = text[i + 1..].chars().next() {
                    let after = i + 1 + c.len_utf8();
                    if b.get(after) == Some(&b'\'') {
                        i = after + 1;
                        continue;
                    }
                }
                i += 1;
                continue;
            }
            b'{' => {
                depth += 1;
                opened = true;
            }
            b'}' => {
                depth -= 1;
                if opened && depth == 0 {
                    return i + 1;
                }
            }
            _ => {}
        }
        i += 1;
    }
    text.len()
}

fn is_ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// The #3344 review's S1: a reach placed after a test-module declaration is
/// still production text, and an inline test module is removed exactly.
#[test]
fn a_reach_after_a_test_module_declaration_is_still_scanned() {
    let text = r#"use a::b;
#[cfg(test)]
mod declared_tests;
#[cfg(all(test, feature = "setup"))]
#[path = "x_tests.rs"]
mod other_tests;

fn after_declarations() { reach_one(); }

#[cfg(test)]
mod tests {
    fn inner() { let s = "}"; let c = '}'; /* } */ // }
        test_only(); }
}

fn after_inline() { reach_two(); }

#[cfg(not(test))]
mod production_only { fn f() { reach_three(); } }
"#;
    let kept = production_part(text);
    assert!(kept.contains("reach_one()"), "{kept}");
    assert!(kept.contains("reach_two()"), "{kept}");
    assert!(
        kept.contains("reach_three()"),
        "cfg(not(test)) is production: {kept}"
    );
    assert!(!kept.contains("test_only()"), "{kept}");
    assert!(!kept.contains("declared_tests"), "{kept}");
    assert!(!kept.contains("other_tests"), "{kept}");
    assert!(kept.contains("use a::b;"));
}

/// The real crate: `trust_tasks/mod.rs` declares test modules near its top
/// and has its dispatcher thousands of lines below them. Its production text
/// must reach the end of the file.
#[test]
fn the_dispatcher_is_scanned_past_its_test_module_declarations() {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/trust_tasks/mod.rs");
    let text = std::fs::read_to_string(path).unwrap();
    let kept = production_part(&text);
    let declared = text
        .find("\nmod audit_coverage;")
        .expect("a test-module declaration");
    assert!(
        kept.len() > declared * 4,
        "trust_tasks/mod.rs scanned only to byte {} of {}",
        kept.len(),
        text.len()
    );
    // Production items far below the declarations (line ~3000 of ~9000).
    assert!(
        kept.contains("fn vault_audit_outcome_label"),
        "{}",
        kept.len()
    );
    assert!(kept.contains("pub(crate) fn reject_trust_task"));
    // And the inline test module after them is gone.
    assert!(!kept.contains("\nmod tests {"));
}
