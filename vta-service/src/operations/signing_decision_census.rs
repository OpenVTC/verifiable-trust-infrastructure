//! The signing-decision census: each newly pinned Trust Task type carries an
//! explicit decision on who may sign it (`docs/05-design-notes/`
//! `one-rule-every-door.md`, decision 2).
//!
//! At run time a pinned type with no row in
//! [`REGISTRY`](super::signing_classification::REGISTRY) is free to sign, and
//! the approval-shape census only catches a type that *looks* like an approval.
//! So each pinned type, by slug **and version**, is one of:
//!
//! - **gated**: its slug has a `UserVerified` or `MemberOnly` row, which covers
//!   every version, so a new version needs nothing;
//! - **ordinary**: a `<slug>/<M.N> = <reason>` line in `signing_decisions.txt`;
//! - **baseline**: a line there with no reason, pinned before this check.
//!
//! # A new version is a new decision
//!
//! A `Free` row or an earlier version's line does not cover a new version. The
//! row was decided on the payload of its day, and a later version can add the
//! member that turns a request into an approval. If one does, its slug gets a
//! gated row, which gates the earlier versions too.
//!
//! # The baseline only shrinks
//!
//! Its lines are frozen by [`BASELINE_SHA256`], so adding one fails. A line
//! whose type is no longer pinned fails until it says `retired`, and a retired
//! line decides nothing. Lines are marked, not deleted, so retiring one never
//! edits the digest (or a count) that another branch also edits.
//!
//! Baseline and decisions share one sorted file so that a new line lands beside
//! its own slug: two branches conflict there only where their
//! `trust-tasks.toml` pins are neighbours too.

use std::collections::{BTreeMap, BTreeSet};

use sha2::{Digest, Sha256};
use trust_tasks_rs::TypeUri;

use super::signing_classification::{SigningClass, class_of_slug};

const FILE: &str = "vta-service/src/operations/signing_decisions.txt";
const DECISIONS: &str = include_str!("signing_decisions.txt");

/// SHA-256 of the baseline: each of its `<slug>/<M.N>` names, retired ones
/// included, then a newline, in file order. **Never change it**: a change here
/// is a type let past the decision this check exists to require.
const BASELINE_SHA256: &str = "50593c7620ef9ec91456273ce200f3cf7e7b9ac5ee12352efbd901e223820ccf";

/// One type: slug, then version, which is the order of the file.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Pin {
    slug: String,
    major: u32,
    minor: u32,
}

impl std::fmt::Display for Pin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}.{}", self.slug, self.major, self.minor)
    }
}

/// `<slug>/<M.N>`, in exactly that spelling.
fn pin(name: &str) -> Option<Pin> {
    let (slug, version) = name.rsplit_once('/')?;
    let (major, minor) = version.split_once('.')?;
    let pin = Pin {
        slug: slug.to_string(),
        major: major.parse().ok()?,
        minor: minor.parse().ok()?,
    };
    (pin.to_string() == name).then_some(pin)
}

/// Every pinned type, its request and response counted once.
fn pinned() -> BTreeSet<Pin> {
    vti_specs::schema_index::type_uris()
        .map(|uri| {
            let uri: TypeUri = uri
                .parse()
                .unwrap_or_else(|e| panic!("the pinned Type URI {uri} does not parse: {e}"));
            Pin {
                slug: uri.slug().to_string(),
                major: uri.major(),
                minor: uri.minor(),
            }
        })
        .collect()
}

/// What a line says of its type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Entry {
    Baseline,
    Retired,
    Ordinary,
}

/// What is wrong with `file` against the types `pinned`, one message for each
/// problem; empty when every pinned type is decided.
fn problems(file: &str, pinned: &BTreeSet<Pin>) -> Vec<String> {
    let mut problems = Vec::new();
    let mut lines: Vec<(usize, Pin, Entry)> = Vec::new();
    let mut baseline = Sha256::new();

    for (n, line) in file.lines().enumerate().map(|(i, l)| (i + 1, l.trim())) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (name, entry) = if let Some((name, reason)) = line.split_once('=') {
            if reason.split_whitespace().count() < 3 || reason.contains('<') {
                problems.push(format!(
                    "{FILE}:{n}: `{line}` gives no reason. After the `=`, say why no receiver \
                     takes the document as a person's own decision."
                ));
            }
            (name.trim(), Entry::Ordinary)
        } else if let Some(name) = line.strip_suffix(" retired") {
            (name.trim(), Entry::Retired)
        } else {
            (line, Entry::Baseline)
        };
        let Some(pin) = pin(name) else {
            problems.push(format!(
                "{FILE}:{n}: `{line}` is not `<slug>/<M.N> = <reason>`."
            ));
            continue;
        };
        if entry != Entry::Ordinary {
            baseline.update(format!("{pin}\n"));
        }
        if let Some((_, previous, previous_entry)) = lines.last() {
            // A retired type pinned again is decided on the line after it.
            let decided_again =
                *previous == pin && (*previous_entry, entry) == (Entry::Retired, Entry::Ordinary);
            if *previous >= pin && !decided_again {
                problems.push(format!(
                    "{FILE}:{n}: `{pin}` is repeated or out of order after `{previous}`. Lines \
                     are sorted by slug, then version number (0.9 before 0.10), so that \
                     branches adding different pins merge cleanly."
                ));
            }
        }
        lines.push((n, pin, entry));
    }

    if hex::encode(baseline.finalize()) != BASELINE_SHA256 {
        problems.push(format!(
            "{FILE}: the baseline (the lines with no reason) was changed. It is only the types \
             pinned before this check, and is frozen.\n  \
             - A line you added needs its decision: `<slug>/<M.N> = <reason>`.\n  \
             - A line you deleted or gave a reason: restore it and write `retired` after it. A \
             decision for that type goes on the next line.\n\
             `git diff origin/main -- {FILE}` shows which. Do not change BASELINE_SHA256."
        ));
    }

    let mut decided: BTreeMap<&Pin, Entry> = BTreeMap::new();
    for (n, pin, entry) in &lines {
        match entry {
            Entry::Retired => continue,
            Entry::Baseline if !pinned.contains(pin) => problems.push(format!(
                "{FILE}:{n}: `{pin}` is no longer pinned. Change the line to `{pin} retired`."
            )),
            Entry::Ordinary if !pinned.contains(pin) => problems.push(format!(
                "{FILE}:{n}: `{pin}` is not pinned. Delete the line."
            )),
            Entry::Ordinary if is_gated(&pin.slug) => problems.push(format!(
                "{FILE}:{n}: `{pin}` is called ordinary, but REGISTRY in \
                 signing_classification.rs gates its slug, in every version. Delete the line."
            )),
            _ => {}
        }
        decided.insert(pin, *entry);
    }

    let undecided: Vec<&Pin> = pinned
        .iter()
        .filter(|p| !decided.contains_key(p) && !is_gated(&p.slug))
        .collect();
    if !undecided.is_empty() {
        problems.push(undecided_message(&undecided, &lines));
    }
    problems
}

/// Whether the slug has a gated row, which decides every version of it.
fn is_gated(slug: &str) -> bool {
    class_of_slug(slug).is_some_and(SigningClass::refused_by_general_signers)
}

/// What to add for each of `undecided`, where, and how to choose.
fn undecided_message(undecided: &[&Pin], lines: &[(usize, Pin, Entry)]) -> String {
    let mut text =
        String::from("These newly pinned Trust Task types have no signing decision:\n\n");
    for pin in undecided {
        let earlier = lines.iter().any(|(_, p, _)| p.slug == pin.slug);
        text.push_str(&format!(
            "  {pin}{}\n",
            if earlier {
                "  (a new version: read what changed in its payload)"
            } else {
                ""
            }
        ));
    }
    text.push_str(
        "\nFor each, read its payload and ask: would a receiver take this document, signed by a \
         member's key, as that person's own decision (an approval, a consent, a \
         sign-in)?\n\n\
         NO, it is an ordinary request, answer or notice, which any holder of the signing \
         capability over the key may sign. Add one line to\n",
    );
    text.push_str(FILE);
    text.push_str(", saying why:\n\n");
    for pin in undecided {
        let place = lines.iter().rev().find(|(_, p, _)| p <= pin).map_or_else(
            || "before the first line".to_string(),
            |(n, p, _)| format!("after line {n}, `{p}`"),
        );
        text.push_str(&format!("  {pin} = <why>\n      ({place})\n"));
    }
    text.push_str(
        "\nYES, or you are not sure. Add a row for the slug to REGISTRY in \
         vta-service/src/operations/signing_classification.rs instead: UserVerified if the \
         vault signs it on the person's verification, MemberOnly if only their wallet sign-in \
         or their own device may. It covers every version, and no line is needed.\n\n\
         Do not add a line without a reason: that is the frozen baseline. A type whose name or \
         schema looks like an approval needs a REGISTRY row as well, even when it is Free. See \
         CLAUDE.md, \"Pinning a task version\".",
    );
    text
}

/// The census: every pinned type is gated, ordinary or in the baseline.
#[test]
fn every_newly_pinned_type_has_a_signing_decision() {
    let problems = problems(DECISIONS, &pinned());
    assert!(problems.is_empty(), "\n\n{}\n", problems.join("\n\n"));
}

/// The pins with `names` added.
fn pinned_and(names: &[&str]) -> BTreeSet<Pin> {
    let mut pins = pinned();
    for name in names {
        let new = pin(name).expect("a type name");
        assert!(pins.insert(new), "{name} is already pinned; pick another");
    }
    pins
}

/// The one problem `file` has against `pins`.
fn only_problem(file: &str, pins: &BTreeSet<Pin>) -> String {
    let mut found = problems(file, pins);
    assert_eq!(found.len(), 1, "one problem: {found:#?}");
    found.remove(0)
}

/// The file with `line` added after the line `after`.
fn with_line(after: &str, line: &str) -> String {
    let anchor = format!("\n{after}\n");
    assert_eq!(DECISIONS.matches(&anchor).count(), 1, "{after} is one line");
    DECISIONS.replacen(&anchor, &format!("{anchor}{line}\n"), 1)
}

#[test]
fn a_new_type_fails_until_it_is_decided() {
    // Not approval-shaped, so only this census sees it.
    let name = "acl/zz-simulated/0.1";
    let pins = pinned_and(&[name]);
    let message = only_problem(DECISIONS, &pins);
    for part in [
        &format!("{name} = <why>"),
        FILE,
        "after line ",
        "signing_classification.rs",
        "as that person's own decision",
        "UserVerified",
    ] {
        assert!(message.contains(part), "no {part:?} in:\n{message}");
    }

    // The placeholder the message prints is not a decision, and neither is a
    // baseline line; one line with a reason is.
    let last_acl = DECISIONS
        .lines()
        .rfind(|l| l.starts_with("acl/"))
        .expect("acl types are listed");
    assert!(
        only_problem(&with_line(last_acl, &format!("{name} = <why>")), &pins)
            .contains("gives no reason")
    );
    assert!(only_problem(&with_line(last_acl, name), &pins).contains("is frozen"));
    let decided = with_line(
        last_acl,
        &format!("{name} = a request the receiver authorizes"),
    );
    assert_eq!(problems(&decided, &pins), Vec::<String>::new());
}

#[test]
fn a_new_version_needs_a_decision_unless_its_slug_is_gated() {
    // A baseline slug, and one with a `Free` row.
    for name in ["acl/list/99.0", "acl/grant/99.0"] {
        let message = only_problem(DECISIONS, &pinned_and(&[name]));
        assert!(
            message.contains(&format!("{name}  (a new version")),
            "{message}"
        );
    }
    let gated = "task-consent/decision/99.0";
    assert_eq!(
        problems(DECISIONS, &pinned_and(&[gated])),
        Vec::<String>::new()
    );
}

#[test]
fn a_stale_line_fails() {
    // Baseline: retired in place, not deleted.
    let name = "acl/swap-key/0.1";
    let mut pins = pinned();
    assert!(pins.remove(&pin(name).unwrap()));
    assert!(only_problem(DECISIONS, &pins).contains(&format!("`{name} retired`")));
    let line = format!("\n{name}\n");
    let deleted = DECISIONS.replacen(&line, "\n", 1);
    assert!(only_problem(&deleted, &pins).contains("is frozen"));
    let retired = DECISIONS.replacen(&line, &format!("\n{name} retired\n"), 1);
    assert_eq!(problems(&retired, &pins), Vec::<String>::new());

    // Pinned again, a retired type needs a decision like any other.
    assert!(only_problem(&retired, &pinned()).contains(&format!("{name} = <why>")));
    let decided = retired.replacen(
        &format!("\n{name} retired\n"),
        &format!("\n{name} retired\n{name} = a request the receiver authorizes\n"),
        1,
    );
    assert_eq!(problems(&decided, &pinned()), Vec::<String>::new());

    // Ordinary: deleted.
    let ordinary = with_line(
        name,
        "acl/swap-key/99.0 = a request the receiver authorizes",
    );
    assert!(only_problem(&ordinary, &pinned()).contains("Delete the line"));
}

#[test]
fn a_misplaced_or_contradictory_line_fails() {
    let pins = pinned_and(&["acl/list/99.0", "task-consent/decision/99.0"]);
    let misplaced = with_line(
        "acl/swap-key/0.1",
        "acl/list/99.0 = a request the receiver authorizes",
    );
    assert!(only_problem(&misplaced, &pins).contains("out of order"));

    let last = DECISIONS
        .lines()
        .rfind(|l| l.starts_with("task-consent/decision/"))
        .expect("listed");
    let contradictory = with_line(
        last,
        "task-consent/decision/99.0 = a request the receiver authorizes",
    )
    .replacen(
        "\nacl/revoke/0.2\n",
        "\nacl/list/99.0 = a request the receiver authorizes\nacl/revoke/0.2\n",
        1,
    );
    assert!(only_problem(&contradictory, &pins).contains("gates its slug"));
}
