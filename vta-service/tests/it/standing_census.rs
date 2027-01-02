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
/// As [`ASKS`], in `vta-hcp`, which asks this crate, and about the grant as well.
const ASKS_HCP: &str = "check::recheck(";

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
        5,
        "the host was looked up, or a staged entry settled with it; the next is published",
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
        2,
        "a planned DID is published",
    ),
    (
        ASKS,
        "operations/did_webvh/key_roles_rotate.rs",
        1,
        "new keys are staged for the service that holds the old ones",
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
        "operations/did_webvh/witnesses/mod.rs",
        1,
        "`add_witness`, after the witness service answered, before the list is written",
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
        5,
        "the ballot box or the trustees were looked up; a ticket is asked for or kept, a ballot \
         is cast, or what was read is kept",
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
        4,
        "the witness was looked up; a step is signed, or its credential stored",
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
        "trust_tasks/dids_changes.rs",
        1,
        "a key change is moved or ended",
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
        5,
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
    (
        ASKS,
        "operations/calendar.rs",
        1,
        "the issuer was looked up; the receipt is kept",
    ),
    (
        ASKS,
        "operations/invited_events.rs",
        1,
        "the host answered; its answer is kept or handed back",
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
        "standing::on_entry(",
        "operations/did_webvh/key_roles_auto_retire.rs",
        2,
        "a retirement on its initiator's entry",
    ),
    (
        "standing::on_entry(",
        "operations/did_webvh/key_roles_held.rs",
        1,
        "a delivered rotation, published on its initiator's entry",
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
        "standing::carry(",
        "trust_tasks/webvh.rs",
        1,
        "a rotation, finished if the connection ends",
    ),
    (
        ASKS,
        "trust_tasks/room_catch_up.rs",
        1,
        "the room's authorities were looked up; its floor and links are stored",
    ),
    (
        ASKS,
        "trust_tasks/room_read.rs",
        2,
        "the host answered, and a member was brought up to date; the records are handed back",
    ),
    (
        ASKS,
        "trust_tasks/hcp.rs",
        1,
        "who vouches for an entry was asked; it is recorded and stored",
    ),
    (
        ASKS,
        "trust_tasks/calendar_agenda.rs",
        2,
        "the community answered; a seat is asked for, or an item removed",
    ),
    (
        ASKS,
        "trust_tasks/notifications.rs",
        1,
        "who signed the notification was looked up; it is kept",
    ),
    (
        ASKS,
        "operations/findtime.rs",
        1,
        "the host was looked up; an answer is signed, recorded and sent",
    ),
    (
        ASKS_HCP,
        "vta-hcp/entries.rs",
        1,
        "who vouches for the entry was asked; it is recorded and stored",
    ),
    (
        ASKS_HCP,
        "vta-hcp/entry_ops.rs",
        2,
        "who vouches for the entry was asked; it is recorded and revised",
    ),
    (
        ASKS_HCP,
        "vta-hcp/import.rs",
        1,
        "who vouches for the entries was asked; they are recorded and stored",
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

/// The sources of this crate and of `vta-hcp`, without the tests: the file, named
/// under its `src`, and its text.
fn sources() -> Vec<(String, String)> {
    let here = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut out = Vec::new();
    for (src, prefix) in [
        (here.join("src"), ""),
        (here.join("../vta-hcp/src"), "vta-hcp/"),
    ] {
        let mut paths = Vec::new();
        walk(&src, &mut paths);
        assert!(paths.len() > 15, "the scan found the sources");
        for path in paths {
            let name = path.file_name().unwrap().to_string_lossy().to_string();
            if name.ends_with("_tests.rs") || name == "tests.rs" || name == "test_support.rs" {
                continue;
            }
            let rel = path.strip_prefix(&src).unwrap().to_string_lossy();
            out.push((
                format!("{prefix}{}", rel.replace('\\', "/")),
                std::fs::read_to_string(&path).unwrap(),
            ));
        }
    }
    out
}

#[test]
fn a_caller_is_asked_about_again_where_listed() {
    let files = sources();
    let needles: std::collections::BTreeSet<_> = PLACES.iter().map(|p| p.0).collect();
    let mut found: BTreeMap<(&str, String), usize> = BTreeMap::new();
    for (rel, text) in files {
        let text = production_part(&text);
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
    // A calendar's feed.
    "ics_fetch(",
    // A did:webs' host.
    "hosts.host(",
    // Who signed a document that asks for more than its caller's word.
    "verify_trust_task_proof(",
    "verify_approval_proof(",
    "verify_proof_set(",
    "verify_trust_task_issuer(",
    "verify_trust_task_proof_value(",
    "unretrievable_signer(",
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
    // Who vouches for a credential, and who serves its status.
    ".resolve_vm_for_purpose(",
    "status.fetch(",
    // A community asked for its calendar.
    "ag::ask(",
    "ag::ask_for(",
    "ag::anonymous_event(",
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
        "hosting_account.rs",
        "talk_to_host",
        Nothing,
        "the node's own account at a host",
    ),
    (
        "operations/calendar_connectors/mod.rs",
        "check_ics",
        CallerAsks,
        "a calendar's feed",
    ),
    (
        "operations/calendar_connectors/mod.rs",
        "poll_device",
        Nothing,
        "the node's own pass, for a connection begun before",
    ),
    (
        "operations/calendar_connectors/provider.rs",
        "google_redeem",
        CallerAsks,
        "a provider's token",
    ),
    (
        "operations/calendar_connectors/provider.rs",
        "google_revoke",
        Nothing,
        "a token given back as a calendar is let go",
    ),
    (
        "operations/calendar_connectors/provider.rs",
        "ics_free_busy",
        Nothing,
        "a read for the node's own answer",
    ),
    (
        "operations/calendar_connectors/provider.rs",
        "microsoft_device_authorize",
        CallerAsks,
        "a provider's code",
    ),
    (
        "operations/calendar_connectors/provider.rs",
        "microsoft_device_poll",
        CallerAsks,
        "a provider's token",
    ),
    (
        "operations/calendar_connectors/provider.rs",
        "microsoft_redeem",
        CallerAsks,
        "a provider's token",
    ),
    (
        "operations/calendar_connectors/provider.rs",
        "redeem_at",
        CallerAsks,
        "a provider's token",
    ),
    (
        "operations/calendar_connectors/provider.rs",
        "send",
        Nothing,
        "calendar entries kept in step by the node's own pass",
    ),
    (
        "operations/contexts.rs",
        "look_up_hosts",
        CallerAsks,
        "the hosts of a context's DIDs",
    ),
    (
        "operations/credential_exchange.rs",
        "of",
        Nothing,
        "names the field; waits for nothing",
    ),
    (
        "operations/credential_exchange.rs",
        "presentable_now",
        Nothing,
        "names the field; waits for nothing",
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
        "latest_version_on_server",
        Nothing,
        "a read; the update asks before it commits",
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
        "register_account_on_server",
        Nothing,
        "the client asks (`asking_for`)",
    ),
    (
        "operations/did_webvh/host.rs",
        "register_did_atomic_on_server",
        Nothing,
        "the client asks (`asking_for`)",
    ),
    (
        "operations/did_webvh/key_role_append.rs",
        "apply_locked",
        Nothing,
        "an entry sent for publication already, recorded as its host has it",
    ),
    (
        "operations/did_webvh/key_role_append.rs",
        "host_client",
        CallerAsks,
        "the host's document",
    ),
    (
        "operations/did_webvh/key_role_append.rs",
        "host_client_for",
        CallerAsks,
        "the host's document",
    ),
    (
        "operations/did_webvh/key_role_append.rs",
        "host_head",
        Nothing,
        "a read; the append asks before it commits",
    ),
    (
        "operations/did_webvh/key_role_append.rs",
        "publish",
        Nothing,
        "a log entry that is committed already",
    ),
    (
        "operations/did_webvh/key_role_append.rs",
        "served_log",
        Nothing,
        "a read; the append asks before it commits",
    ),
    (
        "operations/did_webvh/key_role_append.rs",
        "slot_reading_at",
        Nothing,
        "a read; the append asks before it commits",
    ),
    (
        "operations/did_webvh/key_role_reconcile.rs",
        "settle",
        Nothing,
        "the node's own pass finishes a change that was sent already",
    ),
    (
        "operations/did_webvh/key_roles.rs",
        "preview",
        Nothing,
        "a preview; carrying it out asks",
    ),
    (
        "operations/did_webvh/key_roles.rs",
        "publish",
        Nothing,
        "each of its callers asks before it",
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
        "operations/did_webvh/own_raise.rs",
        "host_serves_log",
        CallerAsks,
        "a public log",
    ),
    (
        "operations/did_webvh/own_raise.rs",
        "public_log",
        CallerAsks,
        "a public log",
    ),
    (
        "operations/did_webvh/own_raise.rs",
        "read_host_log",
        CallerAsks,
        "a public log",
    ),
    (
        "operations/did_webvh/own_raise.rs",
        "settle",
        Nothing,
        "the node's own upgrade, finished as its host has it",
    ),
    (
        "operations/did_webvh/own_raise.rs",
        "settle_withdrawn",
        Nothing,
        "the node's own upgrade, finished as its host has it",
    ),
    (
        "operations/did_webvh/servers.rs",
        "validate_server_did",
        CallerAsks,
        "the host's document",
    ),
    (
        "operations/did_webvh/update/rotate.rs",
        "published_own_document",
        Nothing,
        "the node's own rotation, finished as its host has it",
    ),
    (
        "operations/dids/held_change.rs",
        "check_reach",
        CallerAsks,
        "the document of a key's holder",
    ),
    (
        "operations/dids/held_change.rs",
        "audience",
        Nothing,
        "whom the node tells of a revocation already applied, for its audit row",
    ),
    (
        "operations/dids/held_change.rs",
        "open_as",
        Nothing,
        "a change its caller was asked about; publishing it reads its initiator's entry again",
    ),
    (
        "operations/hcp.rs",
        "fetch",
        Nothing,
        "a status list, read for the node's own copy",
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
        "require_passkey_method",
        CallerAsks,
        "the document of who signs in",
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
        "operations/request_proofs.rs",
        "posture_of",
        Nothing,
        "how the node signs its own request",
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
        "trust_tasks/did_resolve.rs",
        "resolve_cached",
        Nothing,
        "a read",
    ),
    (
        "trust_tasks/did_resolve.rs",
        "resolve_webvh",
        Nothing,
        "a read",
    ),
    (
        "trust_tasks/external.rs",
        "require_post_quantum_signer",
        CallerAsks,
        "the caller's document",
    ),
    (
        "trust_tasks/hcp.rs",
        "ctx",
        Nothing,
        "names the field; waits for nothing",
    ),
    (
        "trust_tasks/held_changes.rs",
        "check",
        Nothing,
        "a notice the node sends for a change already decided",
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
        "fetch_public_log",
        CallerAsks,
        "a public log",
    ),
    (
        "webvh_host.rs",
        "for_server",
        CallerAsks,
        "the host's document",
    ),
    (
        "webvh_host.rs",
        "for_server_offline",
        Nothing,
        "the offline command line",
    ),
    (
        "webvh_host.rs",
        "served_at",
        Nothing,
        "a read; the update asks before it commits",
    ),
    (
        "webvh_host.rs",
        "served_log",
        Nothing,
        "a read; the update asks before it commits",
    ),
    (
        "operations/pcs_voter.rs",
        "ballot_box_proof",
        Nothing,
        "checked against documents kept before; nobody is asked",
    ),
    (
        "operations/pcs_voter.rs",
        "step_signer",
        Nothing,
        "checked against documents kept before; nobody is asked",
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
        "check_statement",
        Nothing,
        "part of a profile's reading, which asks before it answers",
    ),
    (
        "operations/room_profile.rs",
        "judge_unproven",
        CallerAsks,
        "part of `check_statement`",
    ),
    (
        "operations/room_profile.rs",
        "prove_author",
        CallerAsks,
        "part of `check_statement`: the author's keys",
    ),
    (
        "operations/room_profile.rs",
        "read_chain",
        CallerAsks,
        "part of `check_statement`: the keys of who granted the author's authority",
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
        "operations/pcs_trustee.rs",
        "crowd_reached",
        CallerAsks,
        "the ballot box's document",
    ),
    (
        "operations/calendar.rs",
        "read_hosts",
        Nothing,
        "the hosts' answers, kept for the node's own calendar",
    ),
    (
        "trust_tasks/auth.rs",
        "dispatch_authenticate",
        Nothing,
        "a sign-in reads the entry after it",
    ),
    (
        "trust_tasks/hcp_fetch.rs",
        "proven_by",
        CallerAsks,
        "the site's document",
    ),
    (
        "trust_tasks/received.rs",
        "pq_protected",
        Nothing,
        "how the request itself is signed; the change it gates asks",
    ),
    (
        "trust_tasks/room_group.rs",
        "verify_floor_authority",
        CallerAsks,
        "the documents of a room's authorities",
    ),
    (
        "operations/witness.rs",
        "accepted_again",
        CallerAsks,
        "the witness's document",
    ),
    (
        "trust_tasks/hcp_fetch.rs",
        "verify_answer",
        CallerAsks,
        "the site's document",
    ),
    (
        "trust_tasks/hcp_fetch.rs",
        "verify_fetched",
        CallerAsks,
        "the site's document",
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
        "operations/agenda.rs",
        "ask_for",
        Nothing,
        "each of its callers is held to asking (`ag::ask(`, `ag::ask_for(`)",
    ),
    (
        "operations/calendar.rs",
        "read_actions",
        Nothing,
        "the node's own reading of a community",
    ),
    (
        "operations/calendar.rs",
        "read_community",
        Nothing,
        "the node's own reading of a community",
    ),
    (
        "operations/calendar.rs",
        "send_busy",
        Nothing,
        "the node's own pass",
    ),
    (
        "operations/own_identity.rs",
        "serve_gated_sdk_resolver",
        Nothing,
        "a channel within the node",
    ),
    (
        "operations/poll_answering.rs",
        "ask",
        Nothing,
        "the node's own pass, on what its principal set",
    ),
    (
        "trust_tasks/calendar_agenda.rs",
        "handle_agenda_add",
        Nothing,
        "asks before the seat is reserved; what follows records it",
    ),
    (
        "trust_tasks/hcp_fetch.rs",
        "ask_site",
        CallerAsks,
        "the site's answer",
    ),
    (
        "webvh_host.rs",
        "send_via",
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
        "trust_tasks/room_group.rs",
        "verified_floor",
        CallerAsks,
        "the documents of a room's authorities",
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
    (
        "vta-hcp/vc_evidence.rs",
        "list",
        Nothing,
        "a status list, counted against its write's bound",
    ),
    (
        "vta-hcp/vc_evidence.rs",
        "verify_proof_within",
        CallerAsks,
        "an issuer's document",
    ),
    (
        "vta-hcp/vc_evidence.rs",
        "credential_state_within",
        CallerAsks,
        "a status list",
    ),
    (
        "vta-hcp/vc_evidence.rs",
        "check_status",
        CallerAsks,
        "a status list",
    ),
    (
        "vta-hcp/vc_evidence.rs",
        "credential_state",
        CallerAsks,
        "a status list",
    ),
    (
        "vta-hcp/vc_evidence.rs",
        "verify_credential_within",
        CallerAsks,
        "an issuer's document, and a status list",
    ),
    (
        "vta-hcp/vc_evidence.rs",
        "verify_proof",
        CallerAsks,
        "an issuer's document",
    ),
    (
        "vta-hcp/vc_evidence.rs",
        "reverify_imported",
        CallerAsks,
        "who vouches for an imported entry",
    ),
    (
        "vta-hcp/vc_evidence.rs",
        "verify_credential",
        CallerAsks,
        "an issuer's document, and a status list",
    ),
    (
        "vta-hcp/vc_evidence.rs",
        "verify_evidence",
        CallerAsks,
        "who vouches for an entry",
    ),
    (
        "vta-hcp/vc_status.rs",
        "refresh_statuses",
        Nothing,
        "the node's own pass",
    ),
    (
        "vta-hcp/entry_ops.rs",
        "vet_evidence",
        CallerAsks,
        "who vouches for an entry",
    ),
    (
        "vta-hcp/import.rs",
        "plan_entry",
        CallerAsks,
        "who vouches for an imported entry",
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
            let asked = body.rfind(ASKS).max(body.rfind(ASKS_HCP));
            if asked.is_none_or(|asked| asked < last) {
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
    let mut files = sources();
    files.retain(|(rel, _)| !NO_CALLER.iter().any(|(p, _)| rel.starts_with(p)));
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
