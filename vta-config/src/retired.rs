//! **Retired configuration settings**: the one registry of `config.toml`
//! settings a VTA no longer reads, and what an upgrade does with each.
//!
//! An operator who upgrades a VTA keeps the `config.toml` it was set up with.
//! A setting this version no longer has is one of two kinds, and
//! [`RETIRED_SETTINGS`] says which ([`Disposition`]):
//!
//! - **[`Ignore`](Disposition::Ignore)**: the value no longer has any effect,
//!   or dropping it gives the same behaviour or a safer one. The VTA warns,
//!   carries on, and comments the line out of the file when it can write it
//!   (`vta-service`'s `config_migrate`). `vta config migrate` does the same
//!   to a source file offline.
//! - **[`Refuse`](Disposition::Refuse)**: dropping it would silently change
//!   behaviour in a less safe way, or change data. The VTA does not start,
//!   and the error names the fix.
//!
//! **The rule for choosing.** Never mark a setting `Ignore` if ignoring it
//! weakens a security control or changes stored data without the operator
//! knowing: an operator whose file says a control is on believes it is on. And
//! retiring a setting must never itself turn a control off: the value the VTA
//! uses in its place (the field's default, or what the entry's normaliser sets)
//! has to be the same or stricter than every value the retired key could hold.
//! When only some values are safe to drop, say so with [`Applies::Bool`] and
//! add a second, `Refuse` entry for the rest (`server.trust_xff`).
//!
//! # Adding an entry
//!
//! 1. Add a [`RetiredSetting`] to [`RETIRED_SETTINGS`] — the dotted path as it
//!    appears in `config.toml`, the values it covers, when it was retired, a
//!    one-line `reason` (written into the file beside the commented-out line,
//!    so no secrets and no newlines) and the `guidance` an operator reads.
//!    Entries with the same path are tried in order; the first match wins.
//! 2. Keep the key parsing. In a section that is `deny_unknown_fields`, keep
//!    the field (a `#[serde(default, skip_serializing)]` `Option<…>` or `()`);
//!    elsewhere an unknown key is already accepted (and recorded by
//!    `serde_ignored`), and [`find`] takes it out of the unknown-key warnings.
//! 3. If the in-memory configuration must change when the key is present (a
//!    field kept only so an old file parses), set `normalize`. It runs right
//!    after parsing, before environment overrides.
//! 4. Set `value_is_secret` when the value can hold a secret. Its value is then
//!    never logged, never shown in a diff, and not kept in the commented-out
//!    line.
//!
//! Operator documentation: `docs/02-vta/retired-settings.md`.

use std::fmt;

/// What an upgrade does with a retired setting. See the module docs for the
/// rule that decides between them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Disposition {
    /// No longer has any effect, or dropping it is as safe or safer: warn,
    /// continue, and comment the line out where the file is writable.
    Ignore,
    /// Dropping it would weaken security or change behaviour or data without
    /// the operator knowing: refuse to start, naming the fix.
    Refuse,
}

/// Which values of a retired key an entry covers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Applies {
    /// Whatever the value (a table, an array of tables, a string …).
    AnyValue,
    /// Only this boolean. A boolean is never a secret, so it may be logged.
    Bool(bool),
}

impl Applies {
    fn matches(self, value: &toml::Value) -> bool {
        match self {
            Applies::AnyValue => true,
            Applies::Bool(b) => value.as_bool() == Some(b),
        }
    }
}

/// One retired setting. See the module docs for how to add one.
#[non_exhaustive]
pub struct RetiredSetting {
    /// Dotted path of the key as `config.toml` spells it, e.g.
    /// `hardened.enabled`.
    pub path: &'static str,
    /// The values this entry covers.
    pub applies: Applies,
    /// When it was retired: the date and the change that did it.
    pub retired_in: &'static str,
    /// One line, no secrets: why it is retired. Written into `config.toml`
    /// above the commented-out line.
    pub reason: &'static str,
    /// What the operator should do instead. For a `Refuse` entry this is the
    /// whole error.
    pub guidance: &'static str,
    /// Ignore or refuse.
    pub disposition: Disposition,
    /// The value can hold a secret: never log it, never show it, and do not
    /// keep it in the commented-out line.
    pub value_is_secret: bool,
    /// Adjust the parsed configuration when the key is present, for a field
    /// kept only so an old file still parses.
    pub(crate) normalize: Option<fn(&mut crate::AppConfig)>,
}

impl fmt::Debug for RetiredSetting {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetiredSetting")
            .field("path", &self.path)
            .field("applies", &self.applies)
            .field("disposition", &self.disposition)
            .finish_non_exhaustive()
    }
}

impl RetiredSetting {
    /// The setting as an operator reads it in a log line: the section and
    /// key, plus the value only when it is a boolean (never a secret), e.g.
    /// `` `[hardened] enabled = false` ``.
    pub fn display(&self) -> String {
        let (section, key) = match self.path.rsplit_once('.') {
            Some((s, k)) => (Some(s), k),
            None => (None, self.path),
        };
        let mut out = String::from("`");
        if let Some(s) = section {
            out.push('[');
            out.push_str(s);
            out.push_str("] ");
        }
        out.push_str(key);
        if let Applies::Bool(b) = self.applies {
            out.push_str(if b { " = true" } else { " = false" });
        }
        out.push('`');
        out
    }

    /// The error a `Refuse` entry fails a load with.
    pub fn refusal(&self) -> String {
        self.guidance.to_string()
    }
}

/// `[hardened] enabled = false` — kept as a field so `enabled = true` parses.
fn normalize_hardened_enabled(config: &mut crate::AppConfig) {
    config.hardened.enabled = true;
}

/// Every retired `config.toml` setting. **The one place** an upgrade learns
/// what a key it no longer reads means; see the module docs before adding one.
pub static RETIRED_SETTINGS: &[RetiredSetting] = &[
    RetiredSetting {
        path: "hardened.enabled",
        applies: Applies::Bool(false),
        retired_in: "2026-12-06 (#3084, D8)",
        reason: "a VTA's store is always encrypted; `false` no longer turns encryption off",
        guidance: "A VTA's store is always encrypted (D8), so the line has no effect. If this \
                   VTA's store is still plaintext, this start converts it to the encrypted form \
                   before anything reads it: row by row, crash-safe and resumed by the next start \
                   if interrupted, and one way (an older VTA cannot read the result). Remove the \
                   line.",
        disposition: Disposition::Ignore,
        value_is_secret: false,
        normalize: Some(normalize_hardened_enabled),
    },
    RetiredSetting {
        path: crate::RETIRED_COLLECT_BY_DEFAULT_KEY,
        applies: Applies::AnyValue,
        retired_in: "2026-11-05 (#2467, VTI-NTF-093 withdrawn)",
        reason: "collection by default is now a setting of each trust context",
        guidance: "Collection by default is now a setting of each trust context, on unless a \
                   context administrator turns it off (`pnm collection disable --context <id>`, \
                   VTI-NTF-094 – 095). To stop collection on this whole VTA, set `[collection] \
                   suspend = true` (VTI-NTF-098). Remove the line.",
        disposition: Disposition::Ignore,
        value_is_secret: false,
        normalize: None,
    },
    RetiredSetting {
        path: "server.trust_xff",
        applies: Applies::Bool(false),
        retired_in: "2026-09-19 (#1562)",
        reason: "replaced by `trust_xff_cidrs`; `false` was, and is, the default",
        guidance: "`false` was the default and still is: with no `trust_xff_cidrs` the rate \
                   limiter keys on the socket peer, as it did. Remove the line; list the reverse \
                   proxies in front of this VTA in `trust_xff_cidrs` if there are any.",
        disposition: Disposition::Ignore,
        value_is_secret: false,
        normalize: None,
    },
    RetiredSetting {
        path: "server.trust_xff",
        applies: Applies::AnyValue,
        retired_in: "2026-09-19 (#1562)",
        reason: "replaced by `trust_xff_cidrs`",
        guidance: crate::RETIRED_TRUST_XFF,
        disposition: Disposition::Refuse,
        value_is_secret: false,
        normalize: None,
    },
    RetiredSetting {
        path: "policy.require_consent",
        applies: Applies::AnyValue,
        retired_in: "2026-08-10 (#914)",
        reason: "replaced by `[policy.approvals]`",
        guidance: crate::RETIRED_REQUIRE_CONSENT,
        disposition: Disposition::Refuse,
        value_is_secret: false,
        normalize: None,
    },
    RetiredSetting {
        path: "auth.step_up",
        applies: Applies::AnyValue,
        retired_in: "2026-08-10 (#914)",
        reason: "replaced by approval rules",
        guidance: "`[auth.step_up]` has been retired. The step-up floors were a second, parallel \
                   answer to \"does this operation need another human decision?\". Delete the \
                   `[auth.step_up]` section and express the same requirement as a rule with \
                   `pnm approvals require <task-uri> --reauth` (or `--consent`); `pnm approvals \
                   list` then shows every gated operation. Dropping the section silently would \
                   leave the file saying operations are gated when nothing gates them.",
        disposition: Disposition::Refuse,
        value_is_secret: false,
        normalize: None,
    },
    #[cfg(feature = "tee")]
    RetiredSetting {
        path: "tee.embed_in_did",
        applies: Applies::AnyValue,
        retired_in: "2026-09-27 (#1776)",
        reason: "attestation is the `vta/attestation/*` Trust Tasks",
        guidance: crate::RETIRED_EMBED_IN_DID,
        disposition: Disposition::Refuse,
        value_is_secret: false,
        normalize: None,
    },
];

/// The registry entry with this path that covers `value`, if any.
pub fn lookup(path: &str, value: &toml::Value) -> Option<&'static RetiredSetting> {
    RETIRED_SETTINGS
        .iter()
        .find(|s| s.path == path && s.applies.matches(value))
}

/// The value at a dotted path, walking tables only.
fn value_at<'a>(table: &'a toml::Table, path: &str) -> Option<&'a toml::Value> {
    let mut parts = path.split('.');
    let mut value = table.get(parts.next()?)?;
    for part in parts {
        value = value.as_table()?.get(part)?;
    }
    Some(value)
}

/// Every retired setting `table` (a parsed `config.toml`) holds, in registry
/// order, at most one per path.
pub fn find(table: &toml::Table) -> Vec<&'static RetiredSetting> {
    let mut found: Vec<&'static RetiredSetting> = Vec::new();
    for setting in RETIRED_SETTINGS {
        if found.iter().any(|f| f.path == setting.path) {
            continue;
        }
        if let Some(value) = value_at(table, setting.path)
            && setting.applies.matches(value)
        {
            found.push(setting);
        }
    }
    found
}

/// The refusal for every `Refuse` entry in `found`, one per line, or `None`
/// when there is none.
pub fn refusals(found: &[&'static RetiredSetting]) -> Option<String> {
    let lines: Vec<String> = found
        .iter()
        .filter(|s| s.disposition == Disposition::Refuse)
        .map(|s| s.refusal())
        .collect();
    (!lines.is_empty()).then(|| lines.join("\n"))
}

/// Apply each found entry's normaliser to a freshly parsed configuration.
pub(crate) fn normalize(config: &mut crate::AppConfig, found: &[&'static RetiredSetting]) {
    for setting in found {
        if setting.disposition == Disposition::Ignore
            && let Some(f) = setting.normalize
        {
            f(config);
        }
    }
}

// ── Commenting retired lines out of a config file ──────────────────────────

/// What the commented-out lines are stamped with.
#[derive(Debug, Clone, Copy)]
pub struct Stamp<'a> {
    /// Today, `YYYY-MM-DD`.
    pub date: &'a str,
    /// The version of the VTA doing the edit.
    pub vta_version: &'a str,
}

/// One line commented out.
#[derive(Debug, Clone)]
pub struct LineEdit {
    /// The setting.
    pub setting: &'static RetiredSetting,
    /// 1-based line number in the original file.
    pub line: usize,
    /// The original line, without its line ending — **`None` when the value
    /// is a secret**, so it is never displayed.
    pub original: Option<String>,
    /// The lines that replace it, without line endings.
    pub replacement: Vec<String>,
}

/// A retired setting the rewriter will not edit, and why.
#[derive(Debug, Clone)]
pub struct ManualEdit {
    /// The setting.
    pub setting: &'static RetiredSetting,
    /// 1-based line number where the key starts, when it was found.
    pub line: Option<usize>,
    /// Why it is left for a person.
    pub why: &'static str,
}

/// The result of [`comment_out`].
#[derive(Debug, Clone, Default)]
pub struct Rewrite {
    /// The new file text, or `None` when no line changed.
    pub text: Option<String>,
    /// Lines commented out.
    pub edits: Vec<LineEdit>,
    /// Settings left for a person, with the reason.
    pub manual: Vec<ManualEdit>,
}

/// A key = value line the scanner found.
struct KeyLine {
    /// 0-based index into the file's lines.
    index: usize,
    /// Full dotted path: the table header plus the key's own parts.
    path: Vec<String>,
    /// The value runs past the end of its line (a multi-line string, array or
    /// inline table).
    multi_line: bool,
    /// The line's key text as written, before `=`.
    key_text: String,
}

/// Lexer state carried from one line to the next.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lex {
    Normal,
    Basic,
    Literal,
    MlBasic,
    MlLiteral,
}

/// Scan the rest of a line from `state` with bracket depth `depth`; return
/// the state and depth at its end. `None` when the line cannot be read
/// (a single-line string left open).
fn lex_line(line: &str, mut state: Lex, mut depth: usize) -> Option<(Lex, usize)> {
    let bytes = line.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        match state {
            Lex::Normal => match c {
                b'#' => break,
                b'"' if bytes[i..].starts_with(b"\"\"\"") => {
                    state = Lex::MlBasic;
                    i += 2;
                }
                b'"' => state = Lex::Basic,
                b'\'' if bytes[i..].starts_with(b"'''") => {
                    state = Lex::MlLiteral;
                    i += 2;
                }
                b'\'' => state = Lex::Literal,
                b'[' | b'{' => depth += 1,
                b']' | b'}' => depth = depth.saturating_sub(1),
                _ => {}
            },
            Lex::Basic => match c {
                b'\\' => i += 1,
                b'"' => state = Lex::Normal,
                _ => {}
            },
            Lex::Literal => {
                if c == b'\'' {
                    state = Lex::Normal;
                }
            }
            Lex::MlBasic => match c {
                b'\\' => i += 1,
                b'"' if bytes[i..].starts_with(b"\"\"\"") => {
                    // Up to two further quotes belong to the content.
                    let mut end = i + 3;
                    while end < bytes.len() && bytes[end] == b'"' && end < i + 5 {
                        end += 1;
                    }
                    state = Lex::Normal;
                    i = end - 1;
                }
                _ => {}
            },
            Lex::MlLiteral => {
                if bytes[i..].starts_with(b"'''") {
                    let mut end = i + 3;
                    while end < bytes.len() && bytes[end] == b'\'' && end < i + 5 {
                        end += 1;
                    }
                    state = Lex::Normal;
                    i = end - 1;
                }
            }
        }
        i += 1;
    }
    match state {
        Lex::Basic | Lex::Literal => None,
        _ => Some((state, depth)),
    }
}

/// Parse a dotted key (`a.b`, `"a b".c`, `'x'`) from the start of `s`.
/// Returns its parts and the rest of `s` after the key and any whitespace.
fn parse_key(s: &str) -> Option<(Vec<String>, &str)> {
    let mut parts = Vec::new();
    let mut rest = s.trim_start();
    loop {
        let (part, after) = if let Some(r) = rest.strip_prefix('"') {
            let mut out = String::new();
            let mut chars = r.char_indices();
            let mut end = None;
            while let Some((i, c)) = chars.next() {
                match c {
                    '\\' => {
                        let (_, e) = chars.next()?;
                        match e {
                            '"' | '\\' => out.push(e),
                            // Anything rarer in a key: do not guess.
                            _ => return None,
                        }
                    }
                    '"' => {
                        end = Some(i);
                        break;
                    }
                    _ => out.push(c),
                }
            }
            let end = end?;
            (out, &r[end + 1..])
        } else if let Some(r) = rest.strip_prefix('\'') {
            let end = r.find('\'')?;
            (r[..end].to_string(), &r[end + 1..])
        } else {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                .unwrap_or(rest.len());
            if end == 0 {
                return None;
            }
            (rest[..end].to_string(), &rest[end..])
        };
        parts.push(part);
        rest = after.trim_start();
        match rest.strip_prefix('.') {
            Some(r) => rest = r.trim_start(),
            None => return Some((parts, rest)),
        }
    }
}

/// Split `text` into lines, each with its line ending.
fn split_lines(text: &str) -> Vec<&str> {
    text.split_inclusive('\n').collect()
}

fn strip_eol(line: &str) -> (&str, &str) {
    if let Some(s) = line.strip_suffix("\r\n") {
        (s, "\r\n")
    } else if let Some(s) = line.strip_suffix('\n') {
        (s, "\n")
    } else {
        (line, "")
    }
}

/// Find every `key = value` line in `lines`, with its full path. `None` when
/// the file is not something this scanner reads with confidence.
fn scan(lines: &[&str]) -> Option<Vec<KeyLine>> {
    let mut out: Vec<KeyLine> = Vec::new();
    let mut table: Vec<String> = Vec::new();
    // Continuation of a multi-line value: (lexer state, bracket depth).
    let mut cont: Option<(Lex, usize)> = None;
    for (index, raw) in lines.iter().enumerate() {
        let (line, _) = strip_eol(raw);
        if let Some((state, depth)) = cont {
            let (state, depth) = lex_line(line, state, depth)?;
            cont = (state != Lex::Normal || depth > 0).then_some((state, depth));
            continue;
        }
        let trimmed = line.trim_start();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(header) = trimmed.strip_prefix('[') {
            let (inner, array) = match header.strip_prefix('[') {
                Some(h) => (h, true),
                None => (header, false),
            };
            let (parts, rest) = parse_key(inner)?;
            let rest = rest.strip_prefix(']')?;
            let rest = if array { rest.strip_prefix(']')? } else { rest };
            let rest = rest.trim_start();
            if !(rest.is_empty() || rest.starts_with('#')) {
                return None;
            }
            table = parts;
            continue;
        }
        let (key, rest) = parse_key(trimmed)?;
        let value = rest.strip_prefix('=')?;
        let (state, depth) = lex_line(value, Lex::Normal, 0)?;
        let multi_line = state != Lex::Normal || depth > 0;
        if multi_line {
            cont = Some((state, depth));
        }
        let key_len = trimmed.len() - rest.len();
        let mut path = table.clone();
        path.extend(key);
        out.push(KeyLine {
            index,
            path,
            multi_line,
            key_text: trimmed[..key_len].trim_end().to_string(),
        });
    }
    if cont.is_some() {
        return None;
    }
    Some(out)
}

/// Remove the value at `path` from `table`; `true` when it was there.
fn remove_path(table: &mut toml::Table, path: &[&str]) -> bool {
    match path {
        [] => false,
        [leaf] => table.remove(*leaf).is_some(),
        [head, rest @ ..] => match table.get_mut(*head) {
            Some(toml::Value::Table(t)) => remove_path(t, rest),
            _ => false,
        },
    }
}

/// Drop tables along `path` that are empty in `expected` and absent in
/// `actual`: a dotted key that was a table's only member takes the table with
/// it, while an explicit header left empty does not. Either reads the same.
fn prune_empty(expected: &mut toml::Table, actual: &toml::Table, path: &[&str]) {
    if let [head, rest @ ..] = path
        && !rest.is_empty()
    {
        match (expected.get_mut(*head), actual.get(*head)) {
            (Some(toml::Value::Table(e)), Some(toml::Value::Table(a))) => prune_empty(e, a, rest),
            (Some(toml::Value::Table(e)), None) => {
                prune_empty(e, &toml::Table::new(), rest);
                if e.is_empty() {
                    expected.remove(*head);
                }
            }
            _ => {}
        }
    }
}

/// Comment each `Ignore` setting in `settings` out of `text`, a `config.toml`,
/// changing nothing else.
///
/// Each line becomes two:
///
/// ```toml
/// # 2026-12-10 retired (vta 0.80.0): a VTA's store is always encrypted; …
/// # enabled = false
/// ```
///
/// A secret's value is not kept: the second line is `# <key> = <value
/// removed>`. Only a key whose whole `key = value` sits on one line, under the
/// section the path names (or as a dotted key that spells it), is edited. A
/// multi-line value, a key set inside an inline table, or a file the scanner
/// cannot read with confidence is reported in [`Rewrite::manual`] instead.
///
/// The result is checked before it is returned: it must parse, and parse to
/// exactly the original minus the commented keys. If it does not, nothing is
/// edited and every setting is reported for a person.
///
/// `Refuse` settings are never edited; pass only those you mean to comment out.
pub fn comment_out(
    text: &str,
    settings: &[&'static RetiredSetting],
    stamp: &Stamp<'_>,
) -> Result<Rewrite, String> {
    let original: toml::Table = text
        .parse()
        .map_err(|e| format!("the file does not parse as TOML: {e}"))?;
    let lines = split_lines(text);
    let mut rewrite = Rewrite::default();
    let wanted: Vec<&'static RetiredSetting> = settings
        .iter()
        .copied()
        .filter(|s| s.disposition == Disposition::Ignore)
        .collect();
    if wanted.is_empty() {
        return Ok(rewrite);
    }
    let Some(keys) = scan(&lines) else {
        rewrite.manual = wanted
            .into_iter()
            .map(|setting| ManualEdit {
                setting,
                line: None,
                why: "the file has a construct this editor does not rewrite",
            })
            .collect();
        return Ok(rewrite);
    };

    // index → replacement lines (with line endings).
    let mut replace: Vec<Option<Vec<String>>> = vec![None; lines.len()];
    for setting in &wanted {
        let target: Vec<&str> = setting.path.split('.').collect();
        let exact = keys.iter().find(|k| k.path == target);
        let inside = keys.iter().find(|k| {
            k.path.len() < target.len() && k.path.iter().zip(&target).all(|(a, b)| a == b)
        });
        match (exact, inside) {
            (Some(k), _) if k.multi_line => rewrite.manual.push(ManualEdit {
                setting,
                line: Some(k.index + 1),
                why: "its value spans several lines",
            }),
            (Some(k), _) => {
                let (body, eol) = strip_eol(lines[k.index]);
                let indent_len = body.len() - body.trim_start().len();
                let indent = &body[..indent_len];
                let content = body[indent_len..].trim_end();
                let kept = if setting.value_is_secret {
                    format!("{} = <value removed>", k.key_text)
                } else {
                    content.to_string()
                };
                let new_lines = vec![
                    format!(
                        "{indent}# {} retired (vta {}): {}",
                        stamp.date, stamp.vta_version, setting.reason
                    ),
                    format!("{indent}# {kept}"),
                ];
                // The last line of a file may have no newline; the first new
                // line needs one regardless.
                let first_eol = if eol.is_empty() { "\n" } else { eol };
                replace[k.index] = Some(vec![
                    format!("{}{first_eol}", new_lines[0]),
                    format!("{}{eol}", new_lines[1]),
                ]);
                rewrite.edits.push(LineEdit {
                    setting,
                    line: k.index + 1,
                    original: (!setting.value_is_secret).then(|| content.to_string()),
                    replacement: new_lines,
                });
            }
            (None, Some(k)) => rewrite.manual.push(ManualEdit {
                setting,
                line: Some(k.index + 1),
                why: "it is set inside an inline table",
            }),
            (None, None) => rewrite.manual.push(ManualEdit {
                setting,
                line: None,
                why: "its line could not be found",
            }),
        }
    }
    if rewrite.edits.is_empty() {
        return Ok(rewrite);
    }

    let mut out = String::with_capacity(text.len() + 128 * rewrite.edits.len());
    for (index, line) in lines.iter().enumerate() {
        match &replace[index] {
            Some(new) => new.iter().for_each(|l| out.push_str(l)),
            None => out.push_str(line),
        }
    }

    // The edit must mean exactly "these keys are gone".
    let verified = out.parse::<toml::Table>().ok().is_some_and(|actual| {
        let mut expected = original.clone();
        for edit in &rewrite.edits {
            let path: Vec<&str> = edit.setting.path.split('.').collect();
            if !remove_path(&mut expected, &path) {
                return false;
            }
            prune_empty(&mut expected, &actual, &path);
        }
        expected == actual
    });
    if !verified {
        let edits = std::mem::take(&mut rewrite.edits);
        rewrite.manual.extend(edits.into_iter().map(|e| ManualEdit {
            setting: e.setting,
            line: Some(e.line),
            why: "the edited file would not read the same without it",
        }));
        return Ok(rewrite);
    }
    rewrite.text = Some(out);
    Ok(rewrite)
}

// ── Writing the file ────────────────────────────────────────────────────────

/// Where [`write_rewrite`] put things.
#[derive(Debug, Clone)]
pub struct Written {
    /// The file that was replaced (the symlink's target, if it was one).
    pub path: std::path::PathBuf,
    /// The copy of the original kept beside it, when one was written by this
    /// call or already existed for today.
    pub backup: Option<std::path::PathBuf>,
}

/// Replace `path` with `new_text`, atomically, keeping its permissions and
/// owner, and keep a one-time copy of the original beside it as
/// `<name>.bak-<date>` (an existing copy for that date is never overwritten).
///
/// `expected` is what the file held when `new_text` was computed; if it no
/// longer does, nothing is written. A symlink is followed and its target
/// replaced, so a link stays a link. The new file is written beside the
/// target, synced, then renamed over it, and the directory is synced.
///
/// Set `keep_backup` to `false` when an edited line held a secret, so the
/// secret does not survive in the copy.
///
/// Any failure — a read-only file or directory (a Kubernetes ConfigMap), a
/// changed owner that cannot be restored — leaves the original untouched and
/// is returned for the caller to report; it is never fatal to a boot.
pub fn write_rewrite(
    path: &std::path::Path,
    expected: &str,
    new_text: &str,
    date: &str,
    keep_backup: bool,
) -> std::io::Result<Written> {
    use std::io::Write;

    let real = std::fs::canonicalize(path)?;
    let current = std::fs::read_to_string(&real)?;
    if current != expected {
        return Err(std::io::Error::other(
            "the file changed while it was being edited; not replacing it",
        ));
    }
    // A file its owner made read-only stays unedited even where its directory
    // would allow replacing it; this also fails on a read-only mount.
    drop(std::fs::OpenOptions::new().write(true).open(&real)?);
    let meta = std::fs::metadata(&real)?;
    let dir = real
        .parent()
        .ok_or_else(|| std::io::Error::other("the file has no parent directory"))?;
    let name = real
        .file_name()
        .ok_or_else(|| std::io::Error::other("the file has no name"))?
        .to_string_lossy()
        .into_owned();

    let backup = if keep_backup {
        let backup = dir.join(format!("{name}.bak-{date}"));
        match create_like(&backup, &meta) {
            Ok(mut f) => {
                f.write_all(current.as_bytes())?;
                f.sync_all()?;
                Some(backup)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Some(backup),
            Err(e) => return Err(e),
        }
    } else {
        None
    };

    let tmp = dir.join(format!(".{name}.retired-{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&tmp);
    let result = (|| {
        let mut f = create_like(&tmp, &meta)?;
        f.write_all(new_text.as_bytes())?;
        f.sync_all()?;
        drop(f);
        std::fs::rename(&tmp, &real)
    })();
    if let Err(e) = result {
        let _ = std::fs::remove_file(&tmp);
        return Err(e);
    }
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    Ok(Written { path: real, backup })
}

/// Create `path` (which must not exist) with the permissions and owner of
/// `like`. Fails if the owner cannot be matched, rather than leave a file
/// someone else can no longer read or one only we can.
fn create_like(path: &std::path::Path, like: &std::fs::Metadata) -> std::io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        options.mode(like.permissions().mode() & 0o7777);
    }
    let file = options.open(path)?;
    let fixed = (|| {
        // The umask may have narrowed the mode; set it exactly.
        file.set_permissions(like.permissions())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let mine = file.metadata()?;
            let uid = (mine.uid() != like.uid()).then_some(like.uid());
            let gid = (mine.gid() != like.gid()).then_some(like.gid());
            if uid.is_some() || gid.is_some() {
                std::os::unix::fs::fchown(&file, uid, gid)?;
            }
        }
        Ok::<(), std::io::Error>(())
    })();
    if let Err(e) = fixed {
        drop(file);
        let _ = std::fs::remove_file(path);
        return Err(e);
    }
    Ok(file)
}

#[cfg(test)]
#[path = "retired_tests.rs"]
mod tests;
