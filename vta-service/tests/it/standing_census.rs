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
//! What a task that only reads answers is asked about once more in one place, the
//! dispatcher (`answer_for`), whatever its handler waited for. The listing below
//! holds those handlers to asking too, for work that is not dispatched as such a
//! task, and because an answer can be written down before it leaves.
//!
//! # When it fails
//!
//! - A count went **down**: a step lost its check. Put it back, or say in the
//!   PR why the step no longer waits, or does nothing after it.
//! - A count went **up**, or a file is new: for `recheck`, add it. For the
//!   others, say in the PR whose authority the step runs on.
//!
//! # A new wait
//!
//! The second test finds each function that waits for another party (one of
//! [`WAITS`], or a function [`LISTED`] as waiting for its caller) and does not
//! ask after its last such wait. It asks what the function, or its caller, does
//! afterwards:
//!
//! - It signs, sends, stores, publishes or answers with something for a caller:
//!   add `standing::recheck(auth)` between the wait and that.
//! - Its caller does: list it as [`Then::CallerAsks`], and each function that
//!   calls it is held to the same.
//! - It does nothing for a caller after it: list it as [`Then::Nothing`], and
//!   say why.
//!
//! A wait of a kind [`WAITS`] does not name is not found. Add its name there with
//! the first function that makes it.

use super::source_scan::production_part;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const ASKS: &str = "standing::recheck(";
/// As [`ASKS`], of whoever sent the request under way.
const ASKS_SENDER: &str = "standing::recheck_dispatched(";

/// `(what is named, the file under src, how often, why)`.
const PLACES: &[(&str, &str, usize, &str)] = &[
    (
        ASKS,
        "operations/did_webs/lifecycle.rs",
        5,
        "the host was looked up, or a staged entry settled with it; the next is published",
    ),
    (ASKS, "operations/did_webs/mod.rs", 1, "a DID is published"),
    (
        ASKS,
        "operations/did_webvh/mod.rs",
        1,
        "the host gave an address; the DID is recorded and published",
    ),
    (
        ASKS,
        "operations/did_webvh/servers.rs",
        2,
        "the host was looked up, or its list read; it is registered, or a slot retired",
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
        ASKS_SENDER,
        "operations/outbound.rs",
        1,
        "as above, for a seam that is not told whose request it is",
    ),
    (
        ASKS,
        "operations/pcs_trustee.rs",
        1,
        "the community was looked up; a step is signed",
    ),
    (
        ASKS_SENDER,
        "operations/pcs_trustee.rs",
        1,
        "the trustees were looked up; a step is signed",
    ),
    (
        ASKS_SENDER,
        "operations/pcs_voter.rs",
        5,
        "the ballot box or the trustees were looked up; a ticket is asked for or kept, the ballot \
         is cast, or what was read is kept",
    ),
    (
        ASKS,
        "operations/witness.rs",
        4,
        "the witness was looked up; a step is signed, or its credential stored",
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
        "trust_tasks/persona.rs",
        1,
        "the issuer was looked up; a value is given",
    ),
    (
        ASKS,
        "trust_tasks/room_group.rs",
        3,
        "an invitation's issuers were looked up, or the host answered; the room is joined, or the answer used",
    ),
    (
        ASKS,
        "trust_tasks/vault.rs",
        1,
        "the relying party answered; the sign-in is given",
    ),
    (
        ASKS,
        "operations/acl.rs",
        1,
        "the new DID was looked up; the entry moves",
    ),
    (
        ASKS,
        "operations/contexts.rs",
        1,
        "the hosts of its DIDs were looked up; the deletion begins, and runs to its end",
    ),
    (
        ASKS,
        "operations/credential_exchange.rs",
        2,
        "a status list was fetched; the presentation is given",
    ),
    (
        ASKS,
        "operations/provision_integration/vta_keys.rs",
        1,
        "this agent's own DID was looked up; the bundle is sealed",
    ),
    (
        ASKS,
        "trust_tasks/room_owner_group.rs",
        4,
        "the room's DID, or its host's profile, was read; its group is made or changed",
    ),
    (
        ASKS,
        "trust_tasks/room_owner_revoke.rs",
        1,
        "the room's list was read; the next is signed",
    ),
    (
        ASKS,
        "trust_tasks/room_profile.rs",
        1,
        "the host answered; the profile is handed back",
    ),
    // The seam that asks only when told for whom.
    (
        "Outbound::from_parts(",
        "webvh_host.rs",
        1,
        "asks where the client is told for whom; else DID create and update do, before the first change",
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
        "trust_tasks/rest_gate.rs",
        1,
        "every REST route that does a task's work: a passkey added to or taken from a DID",
    ),
    (
        "standing::to_its_end(",
        "operations/contexts.rs",
        1,
        "a context's deletion, once its caller is asked about",
    ),
    (
        "standing::carry(",
        "trust_tasks/credential_exchange.rs",
        1,
        "an approval, finished if the connection ends",
    ),
    (
        ASKS,
        "trust_tasks/room_read.rs",
        2,
        "the host answered, and a member was brought up to date; the records are handed back",
    ),
    (
        ASKS,
        "trust_tasks/notifications.rs",
        1,
        "who signed the notification was looked up; it is kept",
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

/// What a function that waits does not need to ask itself.
#[derive(Clone, Copy, PartialEq)]
enum Then {
    /// Its caller goes on with what it read, and is held to asking.
    CallerAsks,
    /// Nothing is done for a caller after the wait, or not by the wait's word.
    Nothing,
}
use Then::{CallerAsks, Nothing};

/// The calls that wait for another party.
const WAITS: &[&str] = &[
    ".resolve(",
    ".resolve_log(",
    ".send()",
    ".send_and_wait(",
    ".send_rest(",
    "status_list_resolver",
    // A did:webs' host.
    "hosts.host(",
    // Who signed a document that asks for more than its caller's word.
    "verify_trust_task_proof(",
    "verify_approval_proof(",
    "verify_proof_set(",
    "verify_trust_task_issuer(",
    "verify_trust_task_proof_value(",
    "unretrievable_signer(",
    // Who vouches for a credential.
    ".resolve_vm_for_purpose(",
    // Who a secret is sealed to.
    "authcrypt_to_holder(",
    // Another party's answer to a request sent as an identifier.
    "send_as_and_wait(",
    // A room's host.
    "send_room_task_typed(",
    "send_signed_room_task_typed(",
    "carry_before_advance(",
    ".fetch_list(",
    ".tier(",
    // A document sent as this node or one of its identifiers, and its answer.
    ".send(",
    // Who signed what is kept for another.
    "verify_delivery(",
];

/// Sources in which no request has a caller to ask about.
const NO_CALLER: &[(&str, &str)] = &[
    (
        "messaging/",
        "a message's sender is judged as it is dispatched",
    ),
    ("server.rs", "start-up and the node's own loops"),
    ("setup/", "the offline command line"),
    ("setup.rs", "the offline command line"),
    ("status.rs", "the offline command line"),
    ("bootstrap_cli.rs", "the offline command line"),
    ("webvh_cli.rs", "the offline command line"),
];

/// `(file, function, what then, why)`: the functions that wait and do not ask
/// after it.
const LISTED: &[(&str, &str, Then, &str)] = &[
    (
        "operations/contexts.rs",
        "look_up_hosts",
        CallerAsks,
        "the hosts of a context's DIDs",
    ),
    (
        "operations/did_webs/mod.rs",
        "explicit_designations",
        Nothing,
        "its one caller, the mint, asks before it publishes",
    ),
    (
        "operations/did_webvh/document.rs",
        "mediator_carries_tsp",
        CallerAsks,
        "the mediator's document",
    ),
    (
        "operations/did_webvh/document.rs",
        "resolve_add_tsp_service",
        CallerAsks,
        "the mediator's document",
    ),
    (
        "operations/did_webvh/host.rs",
        "agent_name_op_on_server",
        Nothing,
        "a name in a log entry that is committed already",
    ),
    (
        "operations/did_webvh/host.rs",
        "check_agent_name_on_server",
        Nothing,
        "a read; the update asks before it commits",
    ),
    (
        "operations/did_webvh/host.rs",
        "delete_log_on_server",
        Nothing,
        "asked before the deletion of the DID, or of its context, began",
    ),
    (
        "operations/did_webvh/host.rs",
        "host_client",
        CallerAsks,
        "the host's document",
    ),
    (
        "operations/did_webvh/host.rs",
        "list_agent_names_on_server",
        Nothing,
        "a read",
    ),
    (
        "operations/did_webvh/host.rs",
        "list_dids_on_server",
        Nothing,
        "a read; retiring a slot by it asks",
    ),
    (
        "operations/did_webvh/host.rs",
        "my_domains_on_server",
        Nothing,
        "a read",
    ),
    (
        "operations/did_webvh/host.rs",
        "publish_log_to_server",
        Nothing,
        "a log entry that is committed already",
    ),
    (
        "operations/did_webvh/host.rs",
        "register_did_atomic_on_server",
        Nothing,
        "the client asks (`asking_for`)",
    ),
    (
        "operations/did_webvh/mod.rs",
        "create_did_webvh",
        Nothing,
        "asks before the DID is recorded; what waits after that publishes it",
    ),
    (
        "operations/did_webvh/mod.rs",
        "create_path_host_client",
        CallerAsks,
        "the host's document",
    ),
    (
        "operations/did_webvh/servers.rs",
        "validate_server_did",
        CallerAsks,
        "the host's document",
    ),
    (
        "operations/outbound.rs",
        "send_didcomm",
        Nothing,
        "asked before it, once the recipient is looked up",
    ),
    (
        "operations/outbound.rs",
        "send_inner",
        Nothing,
        "asks once the recipient is looked up, just before it sends",
    ),
    (
        "operations/outbound.rs",
        "send_rest_to",
        Nothing,
        "asked before it, once the recipient is looked up",
    ),
    (
        "operations/passkey_login.rs",
        "resolve_vm",
        CallerAsks,
        "the document of who signs in",
    ),
    (
        "operations/pcs_voter.rs",
        "look_up",
        CallerAsks,
        "a ballot box's or a trustee's DID document",
    ),
    (
        "operations/pcs_voter.rs",
        "look_up_trustees",
        CallerAsks,
        "the trustees' DID documents",
    ),
    (
        "operations/persona.rs",
        "own_document",
        Nothing,
        "a did:peer, read from the identifier itself",
    ),
    (
        "operations/persona.rs",
        "peer_persona_key",
        Nothing,
        "a did:peer, read from the identifier itself",
    ),
    (
        "operations/protocol/webs_backing.rs",
        "publish",
        Nothing,
        "the update it hands the host to asks",
    ),
    (
        "operations/provision_integration/mod.rs",
        "provision_did_peer",
        Nothing,
        "a did:peer, read from the identifier itself",
    ),
    (
        "operations/provision_integration/webs.rs",
        "host",
        Nothing,
        "the mint it hands the host to asks",
    ),
    (
        "operations/room_anchor.rs",
        "publish",
        Nothing,
        "the update that follows asks",
    ),
    (
        "operations/vault/password_post.rs",
        "run_password_post",
        CallerAsks,
        "the relying party's answer",
    ),
    (
        "operations/vault/password_post.rs",
        "run_password_post_with_policy",
        CallerAsks,
        "the relying party's answer",
    ),
    (
        "operations/vault/proxy_login.rs",
        "proxy_login",
        Nothing,
        "awaits the check its caller hands it before it answers",
    ),
    (
        "operations/witness.rs",
        "require_resolvable",
        CallerAsks,
        "the witness's document",
    ),
    (
        "routes/auth.rs",
        "passkey_login_finish",
        Nothing,
        "a sign-in reads the entry after it",
    ),
    (
        "trust_tasks/credential_exchange.rs",
        "approve_and_send",
        Nothing,
        "the presentation asks after it, and so does sending it",
    ),
    (
        "trust_tasks/credential_exchange.rs",
        "handle_query",
        Nothing,
        "the node's own consent answers, not the asker's access",
    ),
    (
        "trust_tasks/device.rs",
        "provision_gateway",
        Nothing,
        "a wake handle that is stored already",
    ),
    (
        "trust_tasks/mod.rs",
        "dispatch_claimed",
        Nothing,
        "reads what its caller holds after it",
    ),
    (
        "trust_tasks/room_group.rs",
        "compare_anchor",
        CallerAsks,
        "the room's log",
    ),
    (
        "trust_tasks/room_owner_group.rs",
        "is_rooms_signing_key",
        CallerAsks,
        "the room's document",
    ),
    (
        "trust_tasks/step_up.rs",
        "trigger_gateway_wake",
        Nothing,
        "a notice to the approver's device",
    ),
    (
        "trust_tasks/webs.rs",
        "create",
        Nothing,
        "the mint it hands the host to asks before it publishes",
    ),
    (
        "trust_tasks/webs.rs",
        "delete",
        Nothing,
        "the deletion it hands the host to asks before it changes anything",
    ),
    (
        "trust_tasks/webs.rs",
        "host",
        Nothing,
        "the operation that looks a host up by it asks",
    ),
    (
        "trust_tasks/webs.rs",
        "host_for",
        CallerAsks,
        "the host's document",
    ),
    (
        "trust_tasks/webs.rs",
        "rotate_keys",
        Nothing,
        "the rotation it hands the host to asks",
    ),
    (
        "trust_tasks/webs.rs",
        "settle",
        Nothing,
        "part of a context's deletion, asked before it began",
    ),
    (
        "trust_tasks/webs.rs",
        "update",
        Nothing,
        "the update it hands the host to asks",
    ),
    (
        "operations/provision_integration/webs.rs",
        "mint",
        Nothing,
        "the mint it hands the host to asks",
    ),
    (
        "operations/vault/release.rs",
        "release_secret",
        Nothing,
        "awaits the check its caller hands it before it answers",
    ),
    (
        "trust_tasks/attestation.rs",
        "signed_by_the_caller",
        Nothing,
        "the export reads the caller's entry after it",
    ),
    (
        "trust_tasks/step_up.rs",
        "verify_did_signed_gate",
        Nothing,
        "the approver's did:key, read from the identifier itself",
    ),
    (
        "trust_tasks/task_consent.rs",
        "handle_decision",
        Nothing,
        "the approver is judged after it, by what is stored then",
    ),
    (
        "webvh_host.rs",
        "for_server",
        CallerAsks,
        "the host's document",
    ),
    (
        "operations/pcs_voter.rs",
        "ballot_box_proof",
        Nothing,
        "checked against a kept document or the did:key itself; nobody is asked",
    ),
    (
        "operations/pcs_voter.rs",
        "step_signer",
        Nothing,
        "checked against a kept document or the did:key itself; nobody is asked",
    ),
    (
        "operations/pcs_trustee.rs",
        "authorized",
        CallerAsks,
        "the community's document",
    ),
    (
        "operations/room_host.rs",
        "send_room_task",
        Nothing,
        "asks before it sends; no caller in this crate",
    ),
    (
        "operations/room_host.rs",
        "send_room_task_typed",
        Nothing,
        "asks before it sends; each of its callers is listed",
    ),
    (
        "operations/room_profile.rs",
        "judge_statement",
        Nothing,
        "part of a profile's reading, which asks before it answers",
    ),
    (
        "operations/room_profile.rs",
        "judge_unproven",
        CallerAsks,
        "part of `judge_statement`",
    ),
    (
        "operations/room_profile.rs",
        "prove_author",
        CallerAsks,
        "part of `judge_statement`: the author's keys",
    ),
    (
        "operations/room_profile.rs",
        "read_chain",
        CallerAsks,
        "part of `judge_statement`: the keys of who granted the author's authority",
    ),
    (
        "operations/witness.rs",
        "verify_answer",
        CallerAsks,
        "the witness's document",
    ),
    (
        "operations/witness.rs",
        "verify_outcome",
        CallerAsks,
        "the document of who issued the credential",
    ),
    (
        "trust_tasks/mod.rs",
        "verified_issuer",
        Nothing,
        "who sent the request; its claims are read after it",
    ),
    (
        "trust_tasks/room_key_watch.rs",
        "send_watch",
        Nothing,
        "a watch the host has armed; what follows records it",
    ),
    (
        "trust_tasks/room_owner.rs",
        "register_at",
        Nothing,
        "a room the host has made; what follows records it",
    ),
    (
        "trust_tasks/room_owner_group.rs",
        "send",
        Nothing,
        "the owner's act, done at the host; what follows records it",
    ),
    (
        "trust_tasks/room_profile.rs",
        "send",
        Nothing,
        "a reading asks before it answers; a writing is done at the host",
    ),
    (
        "operations/outbound.rs",
        "verify_reply",
        Nothing,
        "who signed the reply; what is done with the reply asks",
    ),
    (
        "trust_tasks/auth.rs",
        "dispatch_authenticate_v3",
        Nothing,
        "a sign-in reads the entry after it",
    ),
    (
        "trust_tasks/received.rs",
        "verify_received",
        Nothing,
        "who sent the request; its claims are read after it",
    ),
    (
        "trust_tasks/received.rs",
        "verify_trust_task_proof",
        Nothing,
        "who sent the request; its claims are read after it",
    ),
    (
        "operations/witness.rs",
        "accepted_again",
        CallerAsks,
        "the witness's document",
    ),
    (
        "didcomm_bridge.rs",
        "send_guaranteed",
        Nothing,
        "a notice queued for a device",
    ),
    (
        "operations/room_host.rs",
        "send_signed_room_task_typed",
        CallerAsks,
        "a room host's answer",
    ),
    (
        "trust_tasks/collection.rs",
        "take_delivery",
        Nothing,
        "the sender's own delivery, proven by its signature; no entry stands behind it",
    ),
    (
        "trust_tasks/notifications.rs",
        "handle_delivery",
        Nothing,
        "the sender's own delivery, proven by its signature; no entry stands behind it",
    ),
    (
        "trust_tasks/pending_replies.rs",
        "complete",
        Nothing,
        "hands an answer to who waits for it",
    ),
    (
        "trust_tasks/room_owner_group.rs",
        "advance",
        Nothing,
        "the owner's act, done at the host; what follows records it",
    ),
    (
        "trust_tasks/room_owner_group.rs",
        "deliver_list",
        Nothing,
        "the owner's act, done at the host; what follows records it",
    ),
    (
        "trust_tasks/room_owner_group.rs",
        "epoch",
        Nothing,
        "the room's epoch at its host, to settle a change its owner began",
    ),
    (
        "trust_tasks/room_owner_group.rs",
        "fetch_list",
        CallerAsks,
        "a room host's answer",
    ),
    (
        "trust_tasks/room_owner_group.rs",
        "tier",
        CallerAsks,
        "a room host's answer",
    ),
    (
        "trust_tasks/room_profile.rs",
        "clear",
        Nothing,
        "a writing, done at the host",
    ),
    (
        "trust_tasks/room_profile.rs",
        "fetch",
        Nothing,
        "a reading asks before it answers; a writing asks before each document it sends",
    ),
    (
        "trust_tasks/room_profile.rs",
        "head_version",
        Nothing,
        "part of a writing, which asks before each document it sends",
    ),
    (
        "trust_tasks/room_profile.rs",
        "sealed",
        Nothing,
        "a reading asks before it answers; a writing asks before each document it sends",
    ),
    (
        "trust_tasks/room_profile.rs",
        "write",
        Nothing,
        "a writing, done at the host",
    ),
    (
        "trust_tasks/room_read.rs",
        "fetch",
        Nothing,
        "part of a reading, which asks before it answers",
    ),
    (
        "webvh_host.rs",
        "call",
        Nothing,
        "the client asks (`asking_for`)",
    ),
    (
        "trust_tasks/room_profile.rs",
        "verification",
        CallerAsks,
        "what a record is compared with, the room's log among it",
    ),
    (
        "trust_tasks/room_read.rs",
        "checked",
        CallerAsks,
        "what a record is compared with, the room's log among it",
    ),
    (
        "trust_tasks/room_profile.rs",
        "resolve",
        Nothing,
        "a reading asks after it; a writing asks before each document it sends",
    ),
    (
        "trust_tasks/room_read.rs",
        "first_pass",
        CallerAsks,
        "a record, and what it is compared with",
    ),
    (
        "trust_tasks/room_read.rs",
        "read_all",
        CallerAsks,
        "records, and what they are compared with",
    ),
];

/// The functions of the production part of `text`: name and body, up to the next
/// function. A body is its code without line comments.
fn functions(text: &str) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    for line in production_part(text).lines() {
        let code = line.trim_start();
        if code.starts_with("//") {
            continue;
        }
        let mut words = code.split_whitespace();
        let named = words
            .by_ref()
            .find(|w| {
                // `pub`, and what it is open to: `pub(in crate::a)` is two words.
                !w.starts_with("pub")
                    && !w.ends_with(')')
                    && !matches!(*w, "const" | "async" | "unsafe")
            })
            .filter(|w| *w == "fn")
            .and_then(|_| words.next());
        if let Some(name) = named {
            let end = name
                .find(|c: char| !c.is_alphanumeric() && c != '_')
                .unwrap_or(name.len());
            out.push((name[..end].to_string(), String::new()));
        } else if let Some((_, body)) = out.last_mut() {
            body.push_str(line);
            body.push('\n');
        }
    }
    out
}

/// Where `body` last calls the function `name`, by that whole name.
fn last_call(body: &str, name: &str) -> Option<usize> {
    let call = format!("{name}(");
    body.rmatch_indices(&call)
        .map(|(at, _)| at)
        .find(|at| !body[..*at].ends_with(|c: char| c.is_alphanumeric() || c == '_'))
}

/// The functions of `files` that wait and do not ask after their last wait.
fn unasked(files: &[(String, String)], callers_ask: &[&str]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (file, text) in files {
        for (name, body) in functions(text) {
            let waits = WAITS.iter().filter_map(|w| body.rfind(w));
            let calls = callers_ask.iter().filter_map(|n| last_call(&body, n));
            let Some(last) = waits.chain(calls).max() else {
                continue;
            };
            if body
                .rfind(ASKS)
                .max(body.rfind(ASKS_SENDER))
                .is_none_or(|asked| asked < last)
            {
                out.push((file.clone(), name));
            }
        }
    }
    out
}

/// Every function that waits for another party asks about its caller after it, or
/// is listed with what makes that needless.
#[test]
fn a_wait_is_followed_by_asking_or_listed() {
    let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut paths = Vec::new();
    walk(&src, &mut paths);
    let mut files = Vec::new();
    for path in paths {
        let name = path.file_name().unwrap().to_string_lossy().to_string();
        let rel = path
            .strip_prefix(&src)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let test = name.ends_with("_tests.rs") || name == "tests.rs" || name == "test_support.rs";
        if !test && !NO_CALLER.iter().any(|(p, _)| rel.starts_with(p)) {
            files.push((rel, std::fs::read_to_string(&path).unwrap()));
        }
    }
    let callers_ask: Vec<&str> = LISTED
        .iter()
        .filter(|l| l.2 == CallerAsks)
        .map(|l| l.1)
        .collect();
    let found = unasked(&files, &callers_ask);
    let listed = |file: &str, name: &str| LISTED.iter().any(|l| l.0 == file && l.1 == name);
    let missing: Vec<_> = found
        .iter()
        .filter(|(file, name)| !listed(file, name))
        .collect();
    assert!(
        missing.is_empty(),
        "waits for another party and does not ask about its caller after it; see this \
         file's header.\n{missing:#?}"
    );
    let gone: Vec<_> = LISTED
        .iter()
        .filter(|l| !found.iter().any(|(file, name)| l.0 == file && l.1 == name))
        .map(|l| (l.0, l.1))
        .collect();
    assert!(gone.is_empty(), "listed and not found: {gone:#?}");
}

/// The scan itself: a check before the last wait does not count, and a function
/// whose callers are to ask counts as a wait in them.
#[test]
fn a_new_wait_shows() {
    let text = "async fn read(d: &str) {\n    r.resolve(d).await;\n}\n\
                pub(crate) async fn store() {\n    standing::recheck(a).await?;\n    \
                read(d).await;\n    put();\n}\n\
                pub(in crate::a) async fn fine() {\n    read(d).await;\n    standing::recheck(a).await?;\n}\n\
                fn spread(d: &str) {\n    // .resolve(\n    proofread(d);\n}\n";
    let files = [("a.rs".to_string(), text.to_string())];
    let names = |callers: &[&str]| -> Vec<String> {
        unasked(&files, callers).into_iter().map(|f| f.1).collect()
    };
    assert_eq!(names(&[]), ["read"]);
    assert_eq!(names(&["read"]), ["read", "store"]);
}
