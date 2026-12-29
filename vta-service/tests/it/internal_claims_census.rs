//! Which production files make claims that no caller stands behind.
//!
//! # What this is guarding
//!
//! A caller without an access control entry holds no capability
//! (`AuthClaims::holds`). The exception is a step the node takes on its own
//! initiative, which has no caller: its claims say so and are judged by their
//! role. So whoever can make such claims decides where the rule does not
//! apply, and that is a short list on purpose.
//!
//! # When it fails
//!
//! - **NEW:** a file makes the node's own claims, or judges a role without
//!   reading an entry. A request handler never does: it passes on the claims
//!   it was given. A background step does, with its context
//!   (`internal_authority::claims_in`) whenever it has one; add it here and say
//!   in the PR on whose authority it runs.
//! - **GONE:** remove the line, so that it cannot silently grow back.

use super::source_scan::production_part;
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// `(what is named, the file, on whose authority)`.
const MADE: &[(&str, &str, &str)] = &[
    (
        "claims_in(",
        "vta-service/src/operations/agenda.rs",
        "the agenda's refresh of what the context's identifiers subscribed to",
    ),
    (
        "claims_in(",
        "vta-service/src/operations/calendar.rs",
        "the calendar's sync, and the look-up of a receipt's addressee",
    ),
    (
        "claims_in(",
        "vta-service/src/operations/did_webvh/key_roles.rs",
        "first boot, before there is an entry",
    ),
    (
        "claims_in(",
        "vta-service/src/operations/findtime.rs",
        "a revision of a request its host made",
    ),
    (
        "claims_in(",
        "vta-service/src/operations/hosted_invitations.rs",
        "a revision of an invitation its host made",
    ),
    (
        "claims_in(",
        "vta-service/src/operations/internal_authority.rs",
        "the definition",
    ),
    (
        "claims_in(",
        "vta-service/src/operations/poll_answering.rs",
        "answers under the holder's own rules",
    ),
    (
        "claims_everywhere(",
        "vta-service/src/operations/internal_authority.rs",
        "the definition",
    ),
    (
        "claims_everywhere(",
        "vta-service/src/trust_tasks/credential_exchange.rs",
        "this VTA's own answer to a counterparty",
    ),
    (
        "claims_everywhere(",
        "vta-service/src/trust_tasks/room_list_delivery.rs",
        "redelivery of a room's own lists",
    ),
];

/// Names that may appear in no production file outside `vti-common`: each
/// decides on a role without the caller's entry.
const NOWHERE: &[&str] = &[
    "role_has_capability(",
    "[\"internal\".to_string()",
    "[\"internal\".into()",
    "[\"internal\".to_owned()",
];

/// The one place that writes the mark the exception is recognised by.
const MARKED_IN: &str = "vta-service/src/operations/internal_authority.rs";

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            walk(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

fn production_files() -> Vec<(String, String)> {
    let workspace = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    for dir in std::fs::read_dir(workspace).unwrap() {
        let dir = dir.unwrap().path();
        let name = dir.file_name().unwrap().to_string_lossy().to_string();
        if name.starts_with("vta-") && name != "vta-test-support" && dir.join("src").is_dir() {
            walk(&dir.join("src"), &mut files);
        }
    }
    files
        .into_iter()
        .filter_map(|file| {
            let name = file.file_name().unwrap().to_string_lossy().to_string();
            if name.ends_with("_tests.rs")
                || name == "tests.rs"
                || name == "conformance.rs"
                || file.to_string_lossy().contains("test_support")
            {
                return None;
            }
            let rel = file
                .strip_prefix(workspace)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            let text = std::fs::read_to_string(&file).unwrap();
            Some((rel, production_part(&text)))
        })
        .collect()
}

/// Lines that are not comments.
fn code(text: &str) -> impl Iterator<Item = &str> {
    text.lines().filter(|l| !l.trim_start().starts_with("//"))
}

#[test]
fn the_nodes_own_claims_are_made_only_where_listed() {
    let files = production_files();
    assert!(files.len() > 100, "the scan found the sources");
    let mut found = BTreeSet::new();
    let mut wrong = Vec::new();
    for (rel, text) in &files {
        for line in code(text) {
            for what in ["claims_in(", "claims_everywhere("] {
                if line.contains(what) {
                    found.insert((what, rel.as_str()));
                }
            }
            for what in NOWHERE {
                if line.contains(what) && rel != MARKED_IN {
                    wrong.push(format!("{rel}: {}", line.trim()));
                }
            }
        }
    }
    let listed: BTreeSet<_> = MADE.iter().map(|(what, file, _)| (*what, *file)).collect();
    let new: Vec<_> = found.difference(&listed).collect();
    let gone: Vec<_> = listed.difference(&found).collect();
    assert!(
        new.is_empty() && gone.is_empty() && wrong.is_empty(),
        "see this file's header.\nNEW: {new:#?}\nGONE: {gone:#?}\nNOWHERE: {wrong:#?}"
    );
}
