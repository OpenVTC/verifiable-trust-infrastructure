//! The production text of a source file, as the source censuses read it: the
//! file with its test modules removed and nothing else.
//!
//! One implementation for every census, shared by path: the integration
//! censuses under `tests/it` declare it as a module, and the library's own
//! `#[cfg(test)]` censuses (`trust_tasks::spec_pin_census`, the spine-parse
//! sweep in `trust_tasks`) include this file with `#[path]`. Its self-tests
//! live in `tests/it/source_scan_tests.rs`, so they run once.
//!
//! **`authcrypt_only_census.rs`, beside it, includes it by path** (as
//! `source_scan.rs`), and `vtc-service/tests/it/main.rs` includes that census
//! by path too.
//!
//! **Another crate includes it too:** `vtc-service/tests/it/issuer_census.rs`
//! reads it by `#[path = "../../../vta-service/tests/it/source_scan.rs"]`.
//! Moving or renaming this file breaks that crate's test build, which a
//! `vta-service`-only run does not show: update that path in the same change.
//!
//! The copies it replaced each had one of two bugs (#3344 review, S1):
//! cutting the file at its first `#[cfg(test)]` module *declaration*
//! (`#[cfg(test)] mod x;`), which left most of a file such as
//! `trust_tasks/mod.rs` unscanned; or, on such a declaration, swallowing every
//! line up to the end of the next balanced `{ … }` block — production code the
//! census then never saw.
//!
//! Here a test module is a `mod` item one of whose own outer attributes is a
//! test-only `#[cfg(…)]` (see [`is_test_only_cfg`]):
//!
//! - a declaration (`mod x;`) is dropped alone — its body lives in another
//!   file, which the census reads (and skips by name if it is a test file);
//! - an inline module (`mod x { … }`) is dropped through its matching close
//!   brace, braces counted outside string, character and comment text.
//!
//! The attributes are read as Rust reads them, up to the item they apply to,
//! whether they share its line or not and however many lines each spans: a
//! `#[cfg(test)]` on a function or a `use` that happens to sit on the line
//! before a production `mod` does not drop that module (#3344 review, L-M1).
//!
//! Everything else, before and after, is kept.

/// `text` without its `#[cfg(test)]` modules: inline ones through their
/// closing brace, declarations alone.
pub(crate) fn production_part(text: &str) -> String {
    production_lines(text).into_iter().map(|(_, s)| s).collect()
}

/// [`production_part`] as the pieces it keeps, each with the 1-based number
/// of the line of `text` it comes from, so a census reports an offender's
/// real line (#3350 review, N2) — not the first line with the same text.
/// Each piece is a whole line (its `\n` included), or the tail of the line
/// a dropped module ends on.
pub(crate) fn production_lines(text: &str) -> Vec<(usize, &str)> {
    let b = text.as_bytes();
    let mut out = Vec::new();
    let mut line_start = 0;
    let mut line_no = 1;
    // How far the text has been read as Rust: a line starting before this
    // starts inside a string, raw string or block comment, so a `#[` there is
    // text, not an attribute (#3350 review, N1).
    let mut lexed = 0;
    while line_start < b.len() {
        let line_end = text[line_start..]
            .find('\n')
            .map_or(b.len(), |n| line_start + n + 1);
        while lexed < line_start {
            lexed = literal_end(text, lexed).unwrap_or(lexed + 1);
        }
        let first = skip_spaces(b, line_start);
        if lexed == line_start
            && text[first..].starts_with("#[")
            && let Some(end) = test_module_end(text, first)
        {
            // Drop the module; keep whatever shares its last line after it.
            let next_line = text[end..].find('\n').map_or(b.len(), |n| end + n + 1);
            line_no += text[line_start..end].matches('\n').count();
            let tail = &text[end..next_line];
            if !tail.trim().is_empty() {
                out.push((line_no, tail));
            }
            if next_line > end && text.as_bytes()[next_line - 1] == b'\n' {
                line_no += 1;
            }
            line_start = next_line;
            lexed = next_line;
            continue;
        }
        out.push((line_no, &text[line_start..line_end]));
        line_no += 1;
        line_start = line_end;
    }
    out
}

/// When the run of outer attributes starting at `at` (a `#[`) applies to a
/// test module, the byte offset just past that module: past its `;` for a
/// declaration, past its closing brace for an inline module.
fn test_module_end(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes();
    let mut i = at;
    let mut test_only = false;
    loop {
        i = skip_trivia(text, i);
        if text[i..].starts_with("#[") {
            let end = attribute_end(b, i)?;
            test_only |= is_test_only_cfg(&text[i..end]);
            i = end;
            continue;
        }
        break;
    }
    if !test_only {
        return None;
    }
    let after_mod = mod_item_body(&text[i..])? + i;
    let body = skip_trivia(text, after_mod);
    match b.get(body) {
        Some(b';') => Some(body + 1),
        Some(b'{') => Some(i + block_len(&text[i..])),
        _ => None,
    }
}

/// Past spaces and tabs (not newlines).
fn skip_spaces(b: &[u8], mut i: usize) -> usize {
    while i < b.len() && matches!(b[i], b' ' | b'\t') {
        i += 1;
    }
    i
}

/// Past whitespace and comments (doc comments included) between an
/// attribute and the next attribute or the item.
fn skip_trivia(text: &str, mut i: usize) -> usize {
    let b = text.as_bytes();
    loop {
        while i < b.len() && b[i].is_ascii_whitespace() {
            i += 1;
        }
        if text[i..].starts_with("//") {
            i = text[i..].find('\n').map_or(b.len(), |n| i + n + 1);
        } else if text[i..].starts_with("/*") {
            i = text[i + 2..].find("*/").map_or(b.len(), |n| i + 2 + n + 2);
        } else {
            return i;
        }
    }
}

/// The offset just past the `]` closing the attribute that starts at `at`
/// (`#[`), brackets counted outside string text. `None` if it never closes.
fn attribute_end(b: &[u8], at: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut i = at + 1;
    while i < b.len() {
        match b[i] {
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    if b[i] == b'\\' {
                        i += 1;
                    }
                    i += 1;
                }
            }
            b'[' => depth += 1,
            b']' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

/// An attribute (`#[…]`, any spacing, any number of lines) that compiles its
/// item only in test builds: `cfg(test)` or `cfg(all(…))` with `test` among
/// its top-level arguments. `cfg(any(test, …))` compiles in production when
/// another arm holds, `cfg(not(test))` only there, and a feature named
/// `test-store` is a feature, not `test` — all production (#3344 review,
/// L-M2).
pub(crate) fn is_test_only_cfg(attribute: &str) -> bool {
    let compact: String = attribute.chars().filter(|c| !c.is_whitespace()).collect();
    let Some(predicate) = compact
        .strip_prefix("#[cfg(")
        .and_then(|rest| rest.strip_suffix(")]"))
    else {
        return false;
    };
    if predicate == "test" {
        return true;
    }
    predicate
        .strip_prefix("all(")
        .and_then(|rest| rest.strip_suffix(')'))
        .is_some_and(|args| top_level_args(args).any(|arg| arg == "test"))
}

/// The comma-separated arguments of a cfg predicate list, split only at its
/// own level (not inside `not(…)`, `any(…)` or a string).
fn top_level_args(args: &str) -> impl Iterator<Item = &str> {
    let mut parts = Vec::new();
    let (mut depth, mut in_str, mut start) = (0i32, false, 0);
    let b = args.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' if in_str => i += 1,
            b'"' => in_str = !in_str,
            b'(' if !in_str => depth += 1,
            b')' if !in_str => depth -= 1,
            b',' if !in_str && depth == 0 => {
                parts.push(&args[start..i]);
                start = i + 1;
            }
            _ => {}
        }
        i += 1;
    }
    parts.push(&args[start..]);
    parts.into_iter()
}

/// If `item` starts a module item (`mod x`, `pub mod x`, `pub(crate) mod x`),
/// the offset just past its name.
fn mod_item_body(item: &str) -> Option<usize> {
    let mut t = item;
    if let Some(rest) = t.strip_prefix("pub") {
        t = rest.trim_start();
        if t.starts_with('(') {
            t = t[t.find(')')? + 1..].trim_start();
        }
    }
    let rest = t.strip_prefix("mod")?;
    if !rest.starts_with(|c: char| c.is_whitespace()) {
        return None;
    }
    let name = rest.trim_start();
    let name_len = name
        .find(|c: char| !(c.is_alphanumeric() || c == '_'))
        .unwrap_or(name.len());
    if name_len == 0 {
        return None;
    }
    Some(item.len() - name.len() + name_len)
}

/// The byte length of `text` up to and including the brace that closes the
/// first `{`, reading braces only outside string, character and comment text.
/// The whole text if it never closes.
pub(crate) fn block_len(text: &str) -> usize {
    let b = text.as_bytes();
    let mut depth = 0i32;
    let mut opened = false;
    let mut i = 0;
    while i < b.len() {
        if let Some(end) = literal_end(text, i) {
            i = end;
            continue;
        }
        match b[i] {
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

/// When a comment, string, raw string or character literal starts at `i`,
/// the offset just past it (the end of the text if it never closes); `None`
/// when `i` starts none of them. A lifetime is not a literal.
pub(crate) fn literal_end(text: &str, i: usize) -> Option<usize> {
    let b = text.as_bytes();
    match b[i] {
        b'/' if b.get(i + 1) == Some(&b'/') => {
            Some(text[i..].find('\n').map_or(b.len(), |n| i + n))
        }
        b'/' if b.get(i + 1) == Some(&b'*') => {
            let mut nest = 1;
            let mut i = i + 2;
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
            Some(i)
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
                return None;
            }
            j += 1;
            while j < b.len() {
                if b[j] == b'"' {
                    let mut k = 0;
                    while k < hashes && b.get(j + 1 + k) == Some(&b'#') {
                        k += 1;
                    }
                    if k == hashes {
                        return Some(j + 1 + hashes);
                    }
                }
                j += 1;
            }
            Some(b.len())
        }
        b'"' => {
            let mut i = i + 1;
            while i < b.len() && b[i] != b'"' {
                if b[i] == b'\\' {
                    i += 1;
                }
                i += 1;
            }
            Some((i + 1).min(b.len()))
        }
        b'\'' => {
            // A character literal ('x', '\n', '\u{..}'), not a lifetime.
            if b.get(i + 1) == Some(&b'\\') {
                let mut j = i + 2;
                while j < b.len() && b[j] != b'\'' {
                    j += 1;
                }
                return Some((j + 1).min(b.len()));
            }
            let c = text[i + 1..].chars().next()?;
            let after = i + 1 + c.len_utf8();
            (b.get(after) == Some(&b'\'')).then_some(after + 1)
        }
        _ => None,
    }
}

fn is_ident_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}
