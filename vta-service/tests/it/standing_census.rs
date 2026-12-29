//! Where a caller is asked about again after a wait on another host.
//!
//! # What this is guarding
//!
//! A handler's claims are read again just before it runs. One that then waits
//! for another host (a DID looked up, a provider's answer) and goes on to sign,
//! send, store or publish asks once more with `standing::recheck`. Leaving that
//! line out breaks no other test, so the places that have it are counted here,
//! and so are the ways round it.
//!
//! # When it fails
//!
//! - A count went **down**: a step lost its check. Put it back, or say in the
//!   PR why the step no longer waits, or does nothing after it.
//! - A count went **up**, or a file is new: for `recheck`, add it. For the
//!   others, say in the PR whose authority the step runs on.
//!
//! A new step that waits and has no check does not show here. Ask of each new
//! `.resolve(` or outbound call in a handler what it does afterwards.

use super::source_scan::production_part;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const ASKS: &str = "standing::recheck(";

/// `(what is named, the file under src, how often, why)`.
const PLACES: &[(&str, &str, usize, &str)] = &[
    // What is asked after, and before what.
    (
        ASKS,
        "operations/calendar_connectors/mod.rs",
        6,
        "the provider answered; a connector or its credential is kept",
    ),
    (
        ASKS,
        "operations/did_webs/lifecycle.rs",
        2,
        "a staged entry was settled with the host; the next is published",
    ),
    (ASKS, "operations/did_webs/mod.rs", 1, "a DID is published"),
    (
        ASKS,
        "operations/did_webvh/key_role_append.rs",
        1,
        "the host was read; an entry is held for publication",
    ),
    (
        ASKS,
        "operations/did_webvh/key_roles.rs",
        1,
        "a planned DID is published",
    ),
    (
        ASKS,
        "operations/did_webvh/mod.rs",
        1,
        "the host gave an address; the DID is recorded and published",
    ),
    (
        ASKS,
        "operations/did_webvh/servers.rs",
        1,
        "the host's DID was looked up; it is registered",
    ),
    (
        ASKS,
        "operations/did_webvh/update/orchestrator.rs",
        1,
        "the host was read; the entry is committed",
    ),
    (
        ASKS,
        "operations/keys/sign.rs",
        1,
        "the signer's DID was looked up; the document is signed",
    ),
    (
        ASKS,
        "operations/outbound.rs",
        1,
        "the recipient was looked up; the document is sent",
    ),
    (
        ASKS,
        "operations/pcs_trustee.rs",
        2,
        "the trustees, or the community, were looked up; a step is signed",
    ),
    (
        ASKS,
        "operations/pcs_voter.rs",
        1,
        "the trustees were looked up; the ballot is cast",
    ),
    (
        ASKS,
        "operations/send_as.rs",
        1,
        "the recipient was looked up; the document is sent",
    ),
    (
        ASKS,
        "operations/witness.rs",
        1,
        "the witness was looked up; the session is signed",
    ),
    (
        ASKS,
        "trust_tasks/context_secrets_v2.rs",
        1,
        "the caller was looked up; secrets are released",
    ),
    (
        ASKS,
        "trust_tasks/cred_vault.rs",
        1,
        "the issuer was looked up; the credential is stored",
    ),
    (
        ASKS,
        "trust_tasks/external.rs",
        1,
        "the caller was looked up; a credential is issued",
    ),
    (
        ASKS,
        "trust_tasks/hcp_fetch.rs",
        1,
        "the site answered; its request is held",
    ),
    (
        ASKS,
        "trust_tasks/held_changes.rs",
        1,
        "the caller was looked up; its answer is recorded",
    ),
    (
        ASKS,
        "trust_tasks/persona.rs",
        1,
        "the issuer was looked up; a value is given",
    ),
    (
        ASKS,
        "trust_tasks/room_group.rs",
        1,
        "an invitation's issuers were looked up; the room is joined",
    ),
    (
        ASKS,
        "trust_tasks/vault.rs",
        1,
        "the relying party answered; the sign-in is given",
    ),
    // The seam that does not ask: its caller does.
    (
        "Outbound::from_parts(",
        "webvh_host.rs",
        1,
        "DID create and update ask themselves, before the first change",
    ),
    // Which caller is meant.
    (
        "standing::with_dispatch(",
        "trust_tasks/mod.rs",
        1,
        "every Trust Task",
    ),
    (
        "standing::with_dispatch(",
        "trust_tasks/planner.rs",
        1,
        "a plan, which changes nothing",
    ),
    (
        "standing::with_dispatch(",
        "routes/passkey_vms.rs",
        3,
        "a passkey added to or taken from a DID over REST",
    ),
    (
        "standing::on_entry(",
        "operations/did_webvh/key_roles_auto_retire.rs",
        2,
        "a retirement on its initiator's entry",
    ),
    (
        "standing::carry(",
        "trust_tasks/credential_exchange.rs",
        1,
        "an approval, finished if the connection ends",
    ),
    (
        "standing::carry(",
        "trust_tasks/webvh.rs",
        1,
        "a rotation, finished if the connection ends",
    ),
];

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

#[test]
fn a_caller_is_asked_about_again_where_listed() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    walk(&src, &mut files);
    assert!(files.len() > 100, "the scan found the sources");
    let needles: std::collections::BTreeSet<_> = PLACES.iter().map(|p| p.0).collect();
    let mut found: BTreeMap<(&str, String), usize> = BTreeMap::new();
    for file in files {
        let name = file.file_name().unwrap().to_string_lossy().to_string();
        if name.ends_with("_tests.rs") || name == "tests.rs" || name == "test_support.rs" {
            continue;
        }
        let rel = file
            .strip_prefix(&src)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let text = production_part(&std::fs::read_to_string(&file).unwrap());
        for line in text.lines().filter(|l| !l.trim_start().starts_with("//")) {
            for needle in &needles {
                if line.contains(needle) {
                    *found.entry((needle, rel.clone())).or_default() += 1;
                }
            }
        }
    }
    let listed: BTreeMap<(&str, String), usize> = PLACES
        .iter()
        .map(|(what, file, n, _)| ((*what, (*file).to_string()), *n))
        .collect();
    let differ: Vec<_> = found
        .iter()
        .filter(|(k, n)| listed.get(*k) != Some(n))
        .map(|(k, n)| format!("{k:?}: found {n}, listed {:?}", listed.get(k)))
        .chain(
            listed
                .keys()
                .filter(|k| !found.contains_key(*k))
                .map(|k| format!("{k:?}: listed, not found")),
        )
        .collect();
    assert!(differ.is_empty(), "see this file's header.\n{differ:#?}");
}
