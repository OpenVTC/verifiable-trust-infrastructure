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
//! **What it proves, and what it does not** (#3368 re-review, N2): that each
//! impl *defines* both methods, outside comments and strings. It does not
//! prove that they forward correctly: a `can_refresh` returning `false`, or a
//! `refresh_document` forwarding to the wrong inner value, passes. That is for
//! review and for each resolver's own behavioural tests.
//!
//! It reads the `src/` tree of every workspace crate, less test modules (the
//! shared lexer, `source_scan.rs`) and test files (`*_tests.rs`, `tests.rs`,
//! anything under a `tests/` directory). It lives here, beside the other
//! source censuses, because a scan is crate-agnostic: it walks from the
//! workspace root, so `vtc-service`, `vti-witness` and the SDK are covered
//! without each carrying a copy. A test resolver with fixed keys is in test
//! code and is not scanned.
//!
//! Impl heads are parsed from the `impl` keyword with comments and string text
//! blanked first, so a head rustfmt wraps across lines
//! (`impl<…> PurposeVmResolver\n    for Foo`) or an attribute on the same line
//! (`#[async_trait] impl …`) is read like any other (#3368 re-review, N1). An
//! `impl` naming `PurposeVmResolver` whose head the scanner cannot read, and an
//! import renaming the trait (`use … PurposeVmResolver as Pvr`), fail the
//! census rather than being skipped.

use super::source_scan::{block_len, literal_end, production_part};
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

const TRAIT: &str = "PurposeVmResolver";

const SKIP_DIRS: &[&str] = &["target", "node_modules", "tests", "benches", "examples"];

fn walk(workspace: &Path, dir: &Path, out: &mut Vec<PathBuf>) {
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
            walk(workspace, &path, out);
        } else if name.ends_with(".rs")
            && !name.ends_with("_tests.rs")
            && name != "tests.rs"
            // Judged below the workspace: the checkout may lie under a `src` directory.
            && path
                .strip_prefix(workspace)
                .expect("a file of the workspace")
                .components()
                .any(|c| c.as_os_str() == "src")
        {
            out.push(path);
        }
    }
}

/// `text` with every comment, string and character literal replaced by
/// spaces (newlines kept), byte for byte, so offsets are unchanged.
fn blank_literals(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut i = 0;
    while i < text.len() {
        if let Some(end) = literal_end(text, i) {
            for c in text[i..end].chars() {
                if c == '\n' {
                    out.push('\n');
                } else {
                    out.extend(std::iter::repeat_n(' ', c.len_utf8()));
                }
            }
            i = end;
        } else {
            let c = text[i..].chars().next().unwrap();
            out.push(c);
            i += c.len_utf8();
        }
    }
    out
}

fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Offsets of `word` in `text` as a whole identifier.
fn word_at(text: &str, word: &str) -> Vec<usize> {
    text.match_indices(word)
        .filter(|(at, _)| {
            let before = text[..*at].chars().next_back();
            let after = text[at + word.len()..].chars().next();
            !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
        })
        .map(|(at, _)| at)
        .collect()
}

/// Past a balanced `<…>` starting at `at` (a `<`), not counting the `>` of
/// `->`. `None` if it reaches a `{` or `;` first, or never closes.
fn skip_angles(s: &str, at: usize) -> Option<usize> {
    let b = s.as_bytes();
    let mut depth = 0i32;
    for (i, &c) in b.iter().enumerate().skip(at) {
        match c {
            b'<' => depth += 1,
            b'>' if i > 0 && b[i - 1] == b'-' => {}
            b'>' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            b'{' | b';' => return None,
            _ => {}
        }
    }
    None
}

/// The offset of the keyword `word` in `s` at angle depth 0, with whitespace
/// (newlines included) on both sides.
fn keyword_at_depth0(s: &str, word: &str) -> Option<usize> {
    let b = s.as_bytes();
    let mut depth = 0i32;
    for (i, c) in s.char_indices() {
        match c {
            '<' => depth += 1,
            '>' if i > 0 && b[i - 1] != b'-' => depth -= 1,
            _ => {}
        }
        if depth == 0
            && s[i..].starts_with(word)
            && s[..i].ends_with(char::is_whitespace)
            && s[i + word.len()..].starts_with(char::is_whitespace)
        {
            return Some(i);
        }
    }
    None
}

/// A trait path's last segment, without generic arguments.
fn last_segment(path: &str) -> &str {
    let path = path.trim();
    let path = path.split('<').next().unwrap_or(path);
    path.rsplit("::").next().unwrap_or(path).trim()
}

/// What the scan read from one `impl` head naming the trait.
#[derive(Debug)]
enum Head<'a> {
    /// `impl … PurposeVmResolver for <ty>`, with its block.
    Resolver(String, &'a str),
    /// An `impl` naming the trait whose head the scanner could not read.
    Unreadable(String),
}

/// Each `impl` head in `code` (literals already blanked) that names the
/// trait: an `impl … PurposeVmResolver for <Type>` with its block, or one the
/// scanner could not read. Reads the generic (`impl<R: …>`), path-qualified,
/// `where`-clause and rustfmt-wrapped spellings alike. An impl of another
/// trait, an inherent impl that only bounds a parameter by it, and
/// argument-position `impl PurposeVmResolver` are not resolvers and are
/// passed over.
fn impls(code: &str) -> Vec<Head<'_>> {
    let mut out = Vec::new();
    for at in word_at(code, "impl") {
        let after_kw = at + "impl".len();
        let rest = &code[after_kw..];
        let end = rest.find(['{', ';']).unwrap_or(rest.len());
        if word_at(&rest[..end], TRAIT).is_empty() {
            continue;
        }
        let first_line = || {
            code[at..]
                .lines()
                .next()
                .unwrap_or("")
                .trim_end()
                .to_string()
        };
        let lead = rest.len() - rest.trim_start().len();
        let generics_end = if rest[lead..].starts_with('<') {
            match skip_angles(rest, lead) {
                Some(e) => e,
                None => {
                    out.push(Head::Unreadable(first_line()));
                    continue;
                }
            }
        } else {
            lead
        };
        let Some(open) = rest[generics_end..]
            .find(['{', ';'])
            .map(|n| generics_end + n)
        else {
            out.push(Head::Unreadable(first_line()));
            continue;
        };
        let head = &rest[generics_end..open];
        let Some(for_at) = keyword_at_depth0(head, "for") else {
            continue;
        };
        if last_segment(&head[..for_at]) != TRAIT {
            continue;
        }
        let target = &head[for_at + "for".len()..];
        let target = keyword_at_depth0(target, "where").map_or(target, |w| &target[..w]);
        let ty = target.split_whitespace().collect::<Vec<_>>().join(" ");
        if ty.is_empty() || rest.as_bytes()[open] != b'{' {
            out.push(Head::Unreadable(first_line()));
            continue;
        }
        let body_at = after_kw + open;
        let body = &code[body_at..body_at + block_len(&code[body_at..])];
        out.push(Head::Resolver(ty, body));
    }
    out
}

/// Imports renaming the trait (`PurposeVmResolver as Pvr`), which the scan
/// would not recognise in an impl head. `as _` (the trait in scope for its
/// methods) names nothing and is allowed.
fn renames(code: &str) -> Vec<String> {
    word_at(code, TRAIT)
        .into_iter()
        .filter_map(|at| {
            let alias = code[at + TRAIT.len()..].trim_start().strip_prefix("as")?;
            if !alias.starts_with(char::is_whitespace) {
                return None;
            }
            let name: String = alias
                .trim_start()
                .chars()
                .take_while(|c| is_ident(*c))
                .collect();
            (name != "_").then(|| format!("{TRAIT} as {name}"))
        })
        .collect()
}

/// Whether `body` defines method `name` (not merely calls it). Comments are
/// blanked before this runs, so a commented-out definition does not count.
fn defines(body: &str, name: &str) -> bool {
    word_at(body, name).into_iter().any(|at| {
        body[..at].trim_end().ends_with("fn")
            && body[at + name.len()..].trim_start().starts_with(['(', '<'])
    })
}

#[test]
fn a_checkout_under_a_src_directory_reads_only_the_crates_sources() {
    let temp = tempfile::tempdir().unwrap();
    let workspace = temp.path().join("src").join("checkout");
    std::fs::create_dir_all(workspace.join("crate/src")).unwrap();
    for file in ["crate/src/lib.rs", "crate/build.rs"] {
        std::fs::write(workspace.join(file), "").unwrap();
    }
    let mut files = Vec::new();
    walk(&workspace, &workspace, &mut files);
    assert_eq!(files, [workspace.join("crate/src/lib.rs")]);
}

#[test]
fn every_purpose_vm_resolver_refreshes_or_is_listed() {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("workspace root");
    let mut files = Vec::new();
    walk(workspace, workspace, &mut files);

    let mut found: Vec<(String, String)> = Vec::new();
    let mut missing = Vec::new();
    let mut unreadable = Vec::new();
    for file in files {
        let rel = file
            .strip_prefix(workspace)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        if !text.contains(TRAIT) {
            continue;
        }
        let code = blank_literals(&production_part(&text));
        for alias in renames(&code) {
            unreadable.push(format!("{rel}: {alias}"));
        }
        for head in impls(&code) {
            match head {
                Head::Resolver(ty, body) => {
                    let allowed = ALLOWED_WITHOUT_REFRESH
                        .iter()
                        .any(|(f, t, _)| *f == rel && *t == ty);
                    let complete =
                        defines(body, "refresh_document") && defines(body, "can_refresh");
                    if !complete && !allowed {
                        missing.push(format!("{rel}: {ty}"));
                    }
                    found.push((rel.clone(), ty));
                }
                Head::Unreadable(line) => unreadable.push(format!("{rel}: {line}")),
            }
        }
    }

    assert!(
        unreadable.is_empty(),
        "the census cannot read these impl heads or imports naming {TRAIT}, so it cannot \
         tell whether they forward `refresh_document` / `can_refresh`:\n  {}\n\
         Spell the impl `impl … {TRAIT} for Type {{ … }}`, and import the trait under its \
         own name (or `as _`).",
        unreadable.join("\n  ")
    );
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

/// The resolver impls the scan reads in `text`: `(type, body)`.
fn resolvers(text: &str) -> Vec<(String, String)> {
    impls(&blank_literals(text))
        .into_iter()
        .filter_map(|h| match h {
            Head::Resolver(ty, body) => Some((ty, body.to_string())),
            Head::Unreadable(_) => None,
        })
        .collect()
}

/// What the scan reports as unreadable in `text`: impl heads, then renames.
fn unreadable(text: &str) -> Vec<String> {
    let code = blank_literals(text);
    let mut out: Vec<String> = impls(&code)
        .into_iter()
        .filter_map(|h| match h {
            Head::Unreadable(line) => Some(line),
            Head::Resolver(..) => None,
        })
        .collect();
    out.extend(renames(&code));
    out
}

#[test]
fn the_scan_reads_every_impl_spelling() {
    let text = "impl PurposeVmResolver for A {\n    fn refresh_document(&self) {}\n}\n\
                impl<R: PurposeVmResolver + ?Sized> PurposeVmResolver for &R {\n    \
                fn x() { let _ = \"}\"; }\n    fn can_refresh(&self) -> bool { true }\n}\n\
                impl vti_common::auth::PurposeVmResolver for C<'_> where C: Send {}\n\
                // impl PurposeVmResolver for D {}\n";
    let got = resolvers(text);
    let names: Vec<&str> = got.iter().map(|(t, _)| t.as_str()).collect();
    assert_eq!(names, ["A", "&R", "C<'_>"]);
    assert!(defines(&got[0].1, "refresh_document") && !defines(&got[0].1, "can_refresh"));
    assert!(
        defines(&got[1].1, "can_refresh"),
        "a brace in a string does not end the block"
    );
    assert!(unreadable(text).is_empty());
}

/// rustfmt wraps a long head before `for`; an attribute may share the `impl`
/// line; a `where` clause may span lines (#3368 re-review, N1).
#[test]
fn the_scan_reads_wrapped_heads_and_same_line_attributes() {
    let text = "impl<'a, R: Send + Sync + 'a, F: Fn(&str) -> bool + Send + Sync> PurposeVmResolver\n    \
                for Wrapped<'a, R, F>\nwhere\n    R: PurposeVmResolver,\n{\n    \
                async fn refresh_document(&self, d: &str) -> bool { self.0.refresh_document(d).await }\n    \
                fn can_refresh(&self) -> bool { self.0.can_refresh() }\n}\n\
                #[async_trait::async_trait] impl PurposeVmResolver for Attributed {\n    \
                fn can_refresh(&self) -> bool { true }\n}\n\
                #[async_trait::async_trait]\nimpl crate::trust_task_proof::PurposeVmResolver\n    \
                for Pathed\n{\n}\n";
    let got = resolvers(text);
    let names: Vec<&str> = got.iter().map(|(t, _)| t.as_str()).collect();
    assert_eq!(names, ["Wrapped<'a, R, F>", "Attributed", "Pathed"]);
    assert!(defines(&got[0].1, "refresh_document") && defines(&got[0].1, "can_refresh"));
    assert!(!defines(&got[1].1, "refresh_document") && defines(&got[1].1, "can_refresh"));
    assert!(unreadable(text).is_empty());
}

/// What is not a resolver impl is passed over; an impl naming the trait whose
/// head the scan cannot read, and a renamed import, are reported, never
/// skipped (#3368 re-review, N1).
#[test]
fn the_scan_reports_what_it_cannot_read() {
    // Bounds and argument position: not resolver impls, nothing to report.
    let ok = "impl<R: PurposeVmResolver> Wrapper<R> { fn new(r: R) -> Self { Self(r) } }\n\
              impl<R: PurposeVmResolver> Other for Wrapper<R> {}\n\
              fn check(r: impl PurposeVmResolver, s: &dyn PurposeVmResolver) {}\n\
              use vti_common::auth::PurposeVmResolver as _;\n";
    assert!(resolvers(ok).is_empty());
    assert!(unreadable(ok).is_empty(), "{:?}", unreadable(ok));

    // Unbalanced generics, a head with no block, a renamed import.
    let bad = "impl<R: PurposeVmResolver PurposeVmResolver for X {}\n\
               impl PurposeVmResolver for Y;\n\
               use vta_sdk::trust_task_proof::PurposeVmResolver as Pvr;\n";
    let got = unreadable(bad);
    assert_eq!(
        got,
        [
            "impl<R: PurposeVmResolver PurposeVmResolver for X {}",
            "impl PurposeVmResolver for Y;",
            "PurposeVmResolver as Pvr",
        ]
    );

    // A commented-out method is not a definition (#3368 re-review, N2).
    let commented = "impl PurposeVmResolver for E {\n    // fn refresh_document(&self) {}\n    \
                     fn can_refresh(&self) -> bool { true }\n}\n";
    let got = resolvers(commented);
    assert_eq!(got.len(), 1);
    assert!(!defines(&got[0].1, "refresh_document"));
}
