//! `cnm elections …` — an administrator running the community's polls, surveys and elections
//! (`vtc/elections/*`, VTI-VOT-001 – 100).
//!
//! - `create` sends a manifest (a JSON file) for the community to check, record and register
//!   with the ballot box it names. A binding election is parked for another holder of
//!   `vtc.elections.manage` and runs itself on approval.
//! - `ballot-boxes` lists the voting services the community trusts, which a manifest's
//!   `ballotBox` must name.
//! - `list` and `show` read them, `close` and `cancel` end them, and `certify` asks the
//!   community to verify the ballot box's board from its own voting key and record the result.
//!
//! - `manifest init` writes a starting manifest and `manifest check` checks one, both offline:
//!   `check` validates it against the pinned `vtc/elections/create` schema and runs
//!   [`vti_voting::rules::check_new_manifest`] — the checks the community runs that need nothing
//!   but the manifest and the clock — plus that it names this community. What only the community
//!   knows (its trusted ballot boxes, the identifiers it has used) is checked on `create`.
//!
//! The rest travel as `cnm access` does ([`vtc_target::connect_for_tasks`]), signed with this
//! profile's own key. Members take tickets and vote through their own VTA, never through here.

// What another party wrote reaches the terminal through `tell!` and `tell_err!` alone.
#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::path::PathBuf;
use std::time::{Duration, SystemTime};

use clap::Subcommand;
use serde_json::{Value, json};
use trust_tasks_rs::validate::ValidatedPayload;
use vta_cli_common::render::{
    BOLD, DIM, GREEN, RED, RESET, YELLOW, bin_name, is_json_output, print_json,
};
use vta_cli_common::{tell, tell_err};
use vta_sdk::session::TransportChoice;
use vtc_client::VtcError;
use vtc_client::election_disclosure::{self, plain, plain_json};
use vtc_client::election_rules::{ElectionRules, small_group_warning};
use vtc_client::elections::{certify, create};

use crate::vtc::{self as vtc_target, Connected, VtcTarget};

type CliResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Subcommand)]
pub enum ElectionsCommands {
    /// Write or check a manifest, offline: nothing is sent.
    Manifest {
        #[command(subcommand)]
        command: ManifestCommands,
    },
    /// Create an election from its manifest (a JSON file, `voting/_shared` `Manifest`).
    Create {
        /// The manifest. Sent exactly as written: its digest is what every ticket and cast is
        /// bound to.
        manifest: PathBuf,
    },
    /// List the voting services this community trusts: a manifest's `ballotBox` names one.
    BallotBoxes,
    /// List the community's elections.
    List {
        /// Only elections in this state (registration, voting, closed, tallied, cancelled,
        /// pendingRegistration, registrationRefused, registered).
        #[arg(long)]
        state: Option<String>,
    },
    /// Show one election: its manifest, state, disclosure and board checkpoints.
    Show { election_id: String },
    /// Show what the community keeps of an election on a deleted board — its tombstone: the
    /// manifest digest, ballot box and the board heads it kept, to check a receipt against.
    Tombstone { election_id: String },
    /// Close an election early, where its manifest allows it.
    Close {
        election_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Cancel an election. Ticket issuance stops before the ballot box is asked.
    Cancel {
        election_id: String,
        #[arg(long)]
        reason: String,
    },
    /// Certify a tallied election: the community re-verifies the ballot box's whole board from
    /// its own voting key and records the result.
    Certify {
        election_id: String,
        /// An auditor's attestation (a verifiable credential, as a JSON file). Repeat for each.
        #[arg(long = "attestation")]
        attestations: Vec<PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum ManifestCommands {
    /// Write a starting manifest for this community: one yes/no question, open voting by its
    /// members for a week from tomorrow. Edit it, `check` it, then `create` it.
    Init {
        /// The voting service that will hold the board: one of this community's trusted
        /// ballot boxes (`[voting] trusted_ballot_boxes` in the VTC's configuration).
        #[arg(long)]
        ballot_box: String,
        /// The election's identifier (letters, digits, `.`, `-`, `_`). Default: `poll-<today>`.
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        title: Option<String>,
        /// Put the election to the holders of a membership credential for this DID (a
        /// `credential` roll, VTI-VOT-025): this community's own DID, one of its groups' DIDs,
        /// or the DID of a party that is itself an active member of this community. Each voter
        /// proves it when they claim their ticket. Default: the community's active members.
        #[arg(long)]
        member_of: Option<String>,
        /// Where to write it. Default: standard output.
        #[arg(long, short)]
        out: Option<PathBuf>,
        /// Replace `--out` if it exists.
        #[arg(long)]
        force: bool,
    },
    /// Check a manifest as the community will: its schema, the rules between its fields, that
    /// voting has not closed, and that it names this community. Prints its digest.
    Check { manifest: PathBuf },
}

/// A starting manifest: one yes/no question, tickets from `now`, voting for a week from a day
/// after the next whole hour.
const HOUR: i64 = 3_600;
const DAY: i64 = 86_400;

pub fn starter_manifest(
    community: &str,
    ballot_box: &str,
    id: Option<&str>,
    title: Option<&str>,
    member_of: Option<&str>,
    now: SystemTime,
) -> Value {
    // UTC, to whole seconds, as chrono's `to_rfc3339_opts(Secs, true)`; a
    // clock RFC 3339 cannot write shows its `Debug` form, which the schema
    // check then refuses.
    let rfc3339 =
        |t: SystemTime| vta_sdk::tt_time::rfc3339_secs(t).unwrap_or_else(|_| format!("{t:?}"));
    // The next whole hour after `now` (chrono's `duration_trunc` to the hour,
    // plus one), then a day of registration before voting opens.
    let secs = affinidi_time::unix_seconds(now);
    let next_hour = secs
        .saturating_sub(secs.rem_euclid(HOUR))
        .saturating_add(HOUR);
    let opens = affinidi_time::from_unix_seconds(next_hour.saturating_add(DAY)).unwrap_or(now);
    let closes = opens
        .checked_add(Duration::from_secs(7 * DAY as u64))
        .unwrap_or(opens);
    let day = vta_sdk::tt_time::utc_date(now).unwrap_or_else(|_| format!("{now:?}"));
    let mut m = json!({
        "electionId": id.map_or_else(|| format!("poll-{day}"), str::to_string),
        "community": community,
        "questions": [{
            "key": "q1",
            "type": "choice",
            "text": "",
            "options": [{ "key": "yes", "label": "Yes" }, { "key": "no", "label": "No" }],
            "minSelections": 1,
            "maxSelections": 1,
            "optional": true
        }],
        "secrecy": "open",
        "roll": { "rule": "members" },
        "registrationOpensAt": rfc3339(now),
        "votingOpensAt": rfc3339(opens),
        "votingClosesAt": rfc3339(closes),
        "revote": "replace",
        "board": { "visibility": "public", "auditors": [] },
        "ballotBox": ballot_box,
        "binding": false,
        "allowEarlyClose": false,
        "resultsBeforeClose": false,
        "textReleaseThreshold": 10
    });
    if let Some(t) = title {
        m["title"] = json!(t);
    }
    if let Some(did) = member_of {
        m["roll"] = json!({ "rule": "credential", "memberOf": did });
    }
    m
}

/// What an administrator is told of a `credential` roll before creating it (VTI-VOT-026): the
/// community decides only whether it trusts the DID, and that party decides who holds its
/// credential. `None` under every other rule.
#[must_use]
pub fn credential_roll_note(manifest: &Value, community: &str) -> Option<String> {
    let did = manifest["roll"]["memberOf"].as_str()?;
    let whose = if did == community {
        "this community's own membership credential".to_string()
    } else {
        format!(
            "a membership credential issued by {did}, which must be one of this community's \
             groups or a party that is itself an active member of this community — the \
             community refuses any other DID (rollUntrusted)"
        )
    };
    Some(format!(
        "credential roll: a ticket goes to whoever presents {whose}, checked when they claim it; \
         the community never learns the roll's size, and a voter's claim shows the community \
         their membership of that party"
    ))
}

/// The warning an administrator is given for a manifest that releases written answers after
/// fewer than 10 counted ballots (VTI-VOT-065: at least 1, and SHOULD be at least 10); `None`
/// at 10 or more. Members are told the same before they take a ticket (VTI-VOT-090).
#[must_use]
pub fn low_text_release(manifest: &Value) -> Option<String> {
    let t = manifest["textReleaseThreshold"].as_u64()?;
    (t < 10).then(|| {
        format!(
            "textReleaseThreshold is {t}: below 10, a written answer may identify who wrote it — \
             members are told this before they take a ticket. Use only where that is acceptable."
        )
    })
}

/// What `manifest check` finds: the digest of a manifest that passes, or the first problem.
///
/// # Errors
/// The first problem, as the community would name it.
pub fn check_manifest_offline(
    manifest: &Value,
    community: &str,
    now: SystemTime,
) -> Result<String, String> {
    create::Payload::validate_value(&json!({ "manifest": manifest }))
        .map_err(|e| format!("out of schema (vtc/elections/create/0.5): {e}"))?;
    let m = vti_voting::rules::check_new_manifest(manifest, now).map_err(|e| e.to_string())?;
    if m.community.as_str() != community {
        return Err(format!(
            "community is {}, not this community ({community}): a community creates only its own \
             elections",
            m.community.as_str()
        ));
    }
    let digest = vti_voting::rules::manifest_digest(manifest).map_err(|e| e.to_string())?;
    Ok(vti_voting::rules::digest_multibase(&digest))
}

/// Say of a small group vote, before anything else of it and by itself, that it is one and is not
/// secret (VTI-VOT-067): to stderr, so that it is seen where stdout carries JSON too.
fn warn_small_group(manifest: &Value) {
    if manifest["smallGroup"] == true {
        tell_err!(
            "\n{RED}{BOLD}{}{RESET}\n",
            small_group_warning(manifest).join("\n")
        );
    }
}

/// Run a `cnm elections manifest` command for the community whose DID is `community`. Offline:
/// nothing is sent and no session is opened.
pub fn run_manifest(command: ManifestCommands, community: &str) -> CliResult {
    let bin = bin_name();
    match command {
        ManifestCommands::Init {
            ballot_box,
            id,
            title,
            member_of,
            out,
            force,
        } => {
            let m = starter_manifest(
                community,
                &ballot_box,
                id.as_deref(),
                title.as_deref(),
                member_of.as_deref(),
                affinidi_time::now(),
            );
            let text = format!("{}\n", serde_json::to_string_pretty(&m)?);
            let Some(path) = out else {
                // This program's own file, to redirect or copy: as written.
                #[allow(clippy::print_stdout)]
                {
                    print!("{text}");
                }
                return Ok(());
            };
            if path.exists() && !force {
                return Err(format!(
                    "{} exists. Pass --force to replace it, or choose another --out.",
                    path.display()
                )
                .into());
            }
            std::fs::write(&path, text)
                .map_err(|e| format!("could not write {}: {e}", path.display()))?;
            if is_json_output() {
                return Ok(print_json(
                    &json!({ "written": path.display().to_string() }),
                )?);
            }
            tell!("{GREEN}wrote{RESET} {}", path.display());
            tell!(
                "  {DIM}set the question, the schedule and who votes; then{RESET}\n  \
                 {bin} elections manifest check {p}\n  {bin} elections create {p}",
                p = path.display()
            );
            Ok(())
        }
        ManifestCommands::Check { manifest } => {
            let m = read_json(&manifest)?;
            let outcome = check_manifest_offline(&m, community, affinidi_time::now());
            if is_json_output() {
                print_json(&match &outcome {
                    Ok(digest) => json!({ "ok": true, "manifestDigest": digest }),
                    Err(problem) => json!({ "ok": false, "problem": problem }),
                })?;
                return outcome.map(|_| ()).map_err(Into::into);
            }
            match outcome {
                Ok(digest) => {
                    tell!(
                        "{GREEN}ok{RESET} {BOLD}{}{RESET} — manifest {digest}",
                        m["electionId"].as_str().unwrap_or_default()
                    );
                    if let Some(warning) = low_text_release(&m) {
                        tell!("  {YELLOW}{warning}{RESET}");
                    }
                    if let Some(note) = credential_roll_note(&m, community) {
                        tell!("  {YELLOW}{note}{RESET}");
                    }
                    tell!(
                        "  {DIM}on create the community also checks that the ballot box is one it \
                         trusts and that the identifier is unused{RESET}"
                    );
                    Ok(())
                }
                Err(problem) => {
                    Err(format!("{} does not pass: {problem}", manifest.display()).into())
                }
            }
        }
    }
}

/// Run one `cnm elections` command. The session is closed on every path out; `manifest`
/// opens none.
pub async fn run(
    command: ElectionsCommands,
    keyring_key: &str,
    target: &VtcTarget,
    transport: TransportChoice,
) -> CliResult {
    if let ElectionsCommands::Manifest { command } = command {
        return run_manifest(command, &target.did);
    }
    let vtc = vtc_target::connect_for_tasks(keyring_key, target, transport).await?;
    let outcome = run_command(command, &vtc, keyring_key).await;
    vtc.client.shutdown().await;
    outcome
}

fn read_json(path: &PathBuf) -> CliResult<Value> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| format!("could not read {}: {e}", path.display()))?;
    Ok(serde_json::from_str(&raw).map_err(|e| format!("{} is not JSON: {e}", path.display()))?)
}

async fn run_command(command: ElectionsCommands, vtc: &Connected, keyring_key: &str) -> CliResult {
    let key = crate::access::signing_key(keyring_key)?;
    let c = &vtc.client;
    match command {
        ElectionsCommands::Manifest { .. } => {
            unreachable!("`manifest` is answered in `run`, before a session is opened")
        }
        ElectionsCommands::Create { manifest } => {
            let manifest = read_json(&manifest)?;
            // vtc/elections/create/0.5: a composing client SHOULD warn below 10 (VTI-VOT-065).
            if !is_json_output()
                && let Some(warning) = low_text_release(&manifest)
            {
                tell_err!("{YELLOW}{warning}{RESET}");
            }
            if !is_json_output()
                && let Some(note) =
                    credential_roll_note(&manifest, manifest["community"].as_str().unwrap_or(""))
            {
                tell_err!("{YELLOW}{note}{RESET}");
            }
            let id = manifest["electionId"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let box_did = manifest["ballotBox"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            let created = c
                .elections_create(manifest, &key)
                .await
                .map_err(|e| refusal(vtc, e, &id, Some(&box_did)))?;
            if is_json_output() {
                return Ok(print_json(&created)?);
            }
            let state = created.state.to_string();
            tell!(
                "{GREEN}created{RESET} {BOLD}{id}{RESET} — {state} (manifest {})",
                created.manifest_digest.as_str()
            );
            if state == "pendingRegistration" {
                tell!(
                    "  {DIM}the ballot box has not answered yet; the community keeps delivering the \
                     registration, and no ticket is issued until it is registered{RESET}"
                );
            }
            if let Some(note) = created_note(&serde_json::to_value(&created)?) {
                tell!("  {YELLOW}{note}{RESET}");
            }
            Ok(())
        }
        ElectionsCommands::BallotBoxes => {
            let listed = c
                .elections_ballot_boxes(&key)
                .await
                .map_err(|e| refusal(vtc, e, "", None))?;
            if is_json_output() {
                return Ok(print_json(&listed)?);
            }
            if listed.ballot_boxes.is_empty() {
                tell!(
                    "{DIM}no trusted ballot boxes: the host operator adds one under \
                     [voting] trusted_ballot_boxes{RESET}"
                );
            }
            for b in &listed.ballot_boxes {
                let same = if b.same_operator {
                    format!("  {YELLOW}also runs this community{RESET}")
                } else {
                    String::new()
                };
                tell!(
                    "{BOLD}{}{RESET}  {}{same}",
                    plain(&b.did),
                    plain(&b.operator)
                );
            }
            Ok(())
        }
        ElectionsCommands::List { state } => {
            let mut all = Vec::new();
            let mut cursor: Option<String> = None;
            loop {
                let page = c
                    .elections_list(state.as_deref(), cursor.as_deref(), Some(100), &key)
                    .await
                    .map_err(|e| refusal(vtc, e, "", None))?;
                all.extend(page.elections);
                match page.next_cursor {
                    Some(n) => cursor = Some(n.to_string()),
                    None => break,
                }
            }
            if is_json_output() {
                return Ok(print_json(&all)?);
            }
            if all.is_empty() {
                tell!("{DIM}no elections{RESET}");
            }
            for e in &all {
                let title = e.title.as_ref().map(|t| plain(t)).unwrap_or_default();
                // To an elections manager only (list/0.6 item 7).
                let attention = e
                    .ballot_box_attention
                    .as_ref()
                    .map(|r| format!("  {RED}ballot box: {r}{RESET}"))
                    .unwrap_or_default();
                tell!(
                    "{BOLD}{}{RESET}  {}  {} → {}{}{attention}  {DIM}{title}{RESET}",
                    e.election_id.as_str(),
                    e.state,
                    e.voting_opens_at,
                    e.voting_closes_at,
                    if e.binding { "  binding" } else { "" },
                );
            }
            Ok(())
        }
        ElectionsCommands::Tombstone { election_id } => {
            let t = c
                .elections_tombstone(&election_id, &key)
                .await
                .map_err(|e| refusal(vtc, e, &election_id, None))?;
            if is_json_output() {
                return Ok(print_json(&t)?);
            }
            print_tombstone(&election_id, &serde_json::to_value(&t)?);
            Ok(())
        }
        ElectionsCommands::Show { election_id } => {
            let shown = c
                .elections_show(&election_id, &key)
                .await
                .map_err(|e| refusal(vtc, e, &election_id, None))?;
            let v = shown.answer;
            warn_small_group(&v["manifest"]);
            if is_json_output() {
                return Ok(print_json(&v)?);
            }
            print_election(&election_id, &v, shown.rules);
            Ok(())
        }
        ElectionsCommands::Close {
            election_id,
            reason,
        } => {
            let closed = c
                .elections_close(&election_id, reason.as_deref(), &key)
                .await
                .map_err(|e| refusal(vtc, e, &election_id, None))?;
            if is_json_output() {
                return Ok(print_json(&closed)?);
            }
            tell!("{GREEN}closed{RESET} {election_id} — {}", closed.state);
            Ok(())
        }
        ElectionsCommands::Cancel {
            election_id,
            reason,
        } => {
            let cancelled = c
                .elections_cancel(&election_id, &reason, &key)
                .await
                .map_err(|e| refusal(vtc, e, &election_id, None))?;
            if is_json_output() {
                return Ok(print_json(&cancelled)?);
            }
            tell!(
                "{GREEN}cancelled{RESET} {election_id} — {}",
                cancelled.state
            );
            Ok(())
        }
        ElectionsCommands::Certify {
            election_id,
            attestations,
        } => {
            let attestations = attestations
                .iter()
                .map(read_json)
                .collect::<CliResult<Vec<Value>>>()?;
            let certified = c
                .elections_certify(&election_id, attestations, &key)
                .await
                .map_err(|e| refusal(vtc, e, &election_id, None))?;
            if is_json_output() {
                return Ok(print_json(&certified)?);
            }
            let v = plain_json(&serde_json::to_value(&certified)?);
            tell!(
                "{GREEN}certified{RESET} {election_id}: {} ballots counted, board of {} entries",
                v["result"]["ballotsCounted"],
                v["head"]["treeSize"]
            );
            for q in v["result"]["questions"].as_array().into_iter().flatten() {
                tell!(
                    "  {BOLD}{}{RESET}  {}",
                    q["question"].as_str().unwrap_or_default(),
                    q
                );
            }
            Ok(())
        }
    }
}

/// What the community keeps of an election on a deleted board.
fn print_tombstone(election_id: &str, v: &Value) {
    let v = &plain_json(v);
    tell!("{BOLD}{election_id}{RESET}  tombstone (its board was deleted)");
    tell!(
        "  manifest     {}",
        v["manifestDigest"].as_str().unwrap_or_default()
    );
    tell!(
        "  ballot box   {}",
        v["ballotBox"].as_str().unwrap_or_default()
    );
    tell!(
        "  deleted      {}",
        v["deletedAt"].as_str().unwrap_or_default()
    );
    tell!(
        "  removed      {}",
        v["removeAt"].as_str().unwrap_or("never — kept for ever")
    );
    let heads = v["checkpoints"].as_array().cloned().unwrap_or_default();
    tell!("  heads kept   {}", heads.len());
    for h in heads {
        tell!(
            "    {}  size {}  root {}",
            h["head"]["issuedAt"].as_str().unwrap_or_default(),
            h["head"]["treeSize"],
            h["head"]["rootHash"].as_str().unwrap_or_default()
        );
    }
}

/// An election as [`VtcClient::elections_show`](vtc_client::VtcClient::elections_show) gave it.
fn print_election(election_id: &str, v: &Value, rules: ElectionRules) {
    let v = &plain_json(v);
    tell!(
        "{BOLD}{election_id}{RESET}  {}",
        v["state"].as_str().unwrap_or_default()
    );
    tell!(
        "  manifest     {}",
        v["manifestDigest"].as_str().unwrap_or_default()
    );
    if let Some(floor) = rules.crowd_floor() {
        tell!(
            "  crowd floor  the community says {floor} — with fewer tickets issued, no ballot, decryption or \
             result is ever disclosed"
        );
    }
    tell!(
        "  ballot box   {}",
        plain(v["manifest"]["ballotBox"].as_str().unwrap_or_default())
    );
    let (operator, another) = election_disclosure::operator(&v["disclosure"]);
    tell!(
        "  run by       the community says {}{}",
        plain(operator),
        if another {
            ", which is not its own operator"
        } else {
            ", which is or may be its own operator"
        }
    );
    tell!(
        "  voting       {} → {}",
        v["manifest"]["votingOpensAt"].as_str().unwrap_or_default(),
        v["manifest"]["votingClosesAt"].as_str().unwrap_or_default()
    );
    if let Some(party) = election_disclosure::roll_party_words(&v["manifest"], &v["disclosure"]) {
        tell!(
            "  roll         holders of a membership credential issued by {}",
            plain(&party)
        );
    }
    if let Some(n) = v["ticketsIssued"].as_u64() {
        // VTI-VOT-028: under a credential roll there is no roll size to state.
        tell!("  tickets      {n} issued");
        if rules.crowd_floor().is_some_and(|floor| n < floor)
            && matches!(v["state"].as_str(), Some("closed" | "tallied"))
        {
            tell!(
                "  {YELLOW}withheld for good{RESET}: fewer tickets than the crowd floor; \
                 this protects the voters, and is no fault of the ballot box"
            );
        }
    }
    tell!(
        "  checkpoints  {}",
        v["checkpoints"].as_array().map_or(0, Vec::len)
    );
    // To an elections manager only (show/0.9 items 9 – 10, VTI-VOT-051).
    if let Some(b) = v.get("ballotBox") {
        print_ballot_box(b);
    }
    if v.get("certified").is_some() {
        tell!(
            "  {GREEN}certified{RESET} {}",
            v["certified"]["certifiedAt"].as_str().unwrap_or_default()
        );
    }
}

/// The declared code a refusal carries, if it is a create's or a certify's.
fn declared_code(err: &VtcError) -> Option<&'static str> {
    let text = match err {
        VtcError::Http { body, .. } => body.as_str(),
        VtcError::Refused { document } => document.as_str(),
        VtcError::NotFound { code, .. } => code.as_str(),
        _ => return None,
    };
    create::ERROR_CODES
        .iter()
        .chain(certify::ERROR_CODES)
        .map(|d| d.code)
        .find(|c| text.contains(&format!("\"{c}\"")) || text == *c)
}

/// The fix, when a refusal names one (root CLAUDE.md, "Operator errors should suggest the fix").
fn suggested_fix(code: &str, election_id: &str, ballot_box: Option<&str>) -> Option<String> {
    let bin = bin_name();
    Some(match code {
        c if c == create::error_codes::BALLOT_BOX_NOT_TRUSTED.code => format!(
            "{} is not one of this community's trusted voting services. A host operator adds it \
             to the VTC's config.toml and restarts the VTC:\n\n  [[voting.trusted_ballot_boxes]]\n  \
             did = \"{}\"\n  operator = \"<who runs it>\"\n  same_operator = false\n\n\
             Or name one it already trusts, listed by:\n\n  {bin} elections ballot-boxes",
            ballot_box.unwrap_or("the ballot box"),
            ballot_box.unwrap_or("<its DID>")
        ),
        c if c == create::error_codes::ELECTION_EXISTS.code => format!(
            "this community already holds an election called {election_id}. Pick another \
             electionId, or see it with:\n  {bin} elections show {election_id}"
        ),
        c if c == create::error_codes::ROLL_UNTRUSTED.code => format!(
            "the roll's memberOf is not this community, one of its groups, or a party that is \
             itself an active member of this community (VTI-VOT-026). Name one of those — admit \
             the party as a member first if it should be trusted for this — and check again:\n  \
             {bin} elections manifest check <manifest.json>"
        ),
        c if c == create::error_codes::INVALID_MANIFEST.code => format!(
            "the manifest breaks the rule named below. Check it offline until it passes, then \
             create it again:\n  {bin} elections manifest check <manifest.json>"
        ),
        c if c == certify::error_codes::NOT_TALLIED.code => format!(
            "the ballot box has not published a final result yet. Check where it stands with:\n  \
             {bin} elections show {election_id}"
        ),
        _ => return None,
    })
}

fn refusal(
    vtc: &Connected,
    err: VtcError,
    election_id: &str,
    ballot_box: Option<&str>,
) -> Box<dyn std::error::Error> {
    if let VtcError::Parked { action_id, message } = &err {
        let (action_id, message) = (plain(action_id), plain(message));
        return format!(
            "{message}\n  A binding election takes another administrator's consent. Nothing more \
             to send: it is created when the approval lands. Follow it with `{bin} actions show \
             {action_id}`.",
            bin = bin_name()
        )
        .into();
    }
    let text = plain(&err.to_string());
    if let Some(fix) = declared_code(&err).and_then(|c| suggested_fix(c, election_id, ballot_box)) {
        return format!("{fix}\n({text})").into();
    }
    if text.contains("stepUpRequest") || text.contains("passkey gesture") {
        return format!(
            "{YELLOW}the VTC needs a passkey gesture from {} first{RESET}: approve it in the admin \
             console, then run the same command again.\n({text})",
            vtc.client_did
        )
        .into();
    }
    format!("the VTC refused {}: {text}", vtc.client_did).into()
}

/// What the community has heard from an election's ballot box (`vtc/elections/show/0.9`
/// `ballotBox`), and what an administrator might do when it needs one.
fn print_ballot_box(b: &Value) {
    let at = |k: &str| b[k].as_str().map(str::to_string);
    match at("lastAnsweredAt") {
        Some(t) => tell!("  box answered {t}"),
        None => tell!("  box answered {DIM}never{RESET}"),
    }
    if let Some(since) = at("failingSince") {
        tell!(
            "  {YELLOW}unanswered{RESET}   since {since}, {} request(s){}",
            b["failures"].as_u64().unwrap_or_default(),
            at("lastError")
                .map(|e| format!(" — {e}"))
                .unwrap_or_default()
        );
    }
    if let Some(since) = at("electionUnknownSince") {
        tell!("  {RED}box lost it{RESET}  answers electionUnknown since {since}");
    }
    if let Some(t) = at("probedAt") {
        tell!("  box probed   {t}");
    }
    let Some(a) = b.get("attention") else {
        return;
    };
    let reason = a["reason"].as_str().unwrap_or_default();
    tell!("  {RED}needs an administrator{RESET}: {reason}");
    let hint = match reason {
        "registrationRefused" => format!(
            "the ballot box refused the registration ({}{}); fix its configuration for this \
             community, then approve the action item to deliver it again",
            a["code"].as_str().unwrap_or_default(),
            a["message"]
                .as_str()
                .map(|m| format!(": {m}"))
                .unwrap_or_default()
        ),
        "electionUnknown" => "the ballot box no longer holds this election and it cannot be \
             registered again without forking the board the community checkpointed; restore \
             the ballot box's journal, then approve the action item"
            .into(),
        _ => "check the ballot box is running with its configuration and reachable through its \
              mediator; approve the action item to ask it again now"
            .into(),
    };
    tell!("    {DIM}{hint}{RESET}");
    tell!("    {DIM}cnm actions list{RESET}");
}

/// What the community tells whoever created an election beyond that it did (`ext`): that nothing
/// of it may ever be disclosed, say, or that it issues no ticket.
fn created_note(answer: &Value) -> Option<String> {
    answer["ext"]["org.openvtc.elections"]["message"]
        .as_str()
        .map(plain)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_the_community_adds_to_a_creation_is_shown() {
        let told = json!({ "ext": { "org.openvtc.elections": { "message": "only 4 may vote" } } });
        assert_eq!(created_note(&told).as_deref(), Some("only 4 may vote"));
        assert_eq!(created_note(&json!({ "state": "registered" })), None);
    }

    fn refused(code: &str) -> VtcError {
        VtcError::Refused {
            document: serde_json::json!({ "payload": { "code": code, "message": "no" } })
                .to_string(),
        }
    }

    #[test]
    fn an_untrusted_ballot_box_prints_the_config_to_add() {
        let code =
            declared_code(&refused(create::error_codes::BALLOT_BOX_NOT_TRUSTED.code)).unwrap();
        let fix = suggested_fix(code, "agm", Some("did:web:ballots.example")).unwrap();
        assert!(fix.contains("[[voting.trusted_ballot_boxes]]"), "{fix}");
        assert!(fix.contains("did = \"did:web:ballots.example\""), "{fix}");
    }

    #[test]
    fn no_string_of_an_answer_reaches_the_terminal_as_more_than_text() {
        use vta_cli_common::test_support::shows_only_text;
        let at = "2027-03-04T10:20:30Z";
        let election = json!({
            "electionId": "agm", "state": "tallied", "manifestDigest": "zD",
            "manifest": { "community": "did:web:c", "ballotBox": "did:web:b",
                "votingOpensAt": at, "votingClosesAt": at,
                "roll": { "rule": "credential", "memberOf": "did:web:p" } },
            "disclosure": { "ballotBoxOperator": "Ballots Ltd", "sameOperator": false,
                "rollCredential": { "memberOfName": "Party", "memberOfKind": "memberParty" } },
            "certified": { "certifiedAt": at },
            "ballotBox": { "lastAnsweredAt": at, "failingSince": at, "lastError": "timeout",
                "electionUnknownSince": at, "probedAt": at, "attention": {
                    "reason": "registrationRefused", "code": "notAllowed", "message": "no" } },
        });
        for rules in [
            ElectionRules::Earlier,
            ElectionRules::V0_5 {
                crowd_floor: 10,
                small_group: false,
            },
        ] {
            shows_only_text(&election, |v| print_election("agm", v, rules));
        }
        let kept = json!({ "manifestDigest": "zD", "ballotBox": "did:web:b", "deletedAt": at,
            "removeAt": at, "checkpoints": [{ "head": { "issuedAt": at, "rootHash": "zR" } }] });
        shows_only_text(&kept, |v| print_tombstone("agm", v));
    }

    const COMMUNITY: &str = "did:webvh:QmCommunity:community.example";
    const BOX: &str = "did:webvh:QmBallots:votes.example.net";

    fn now() -> SystemTime {
        affinidi_time::parse_rfc3339("2027-03-04T10:20:30Z").unwrap()
    }

    #[test]
    fn the_starter_manifest_passes_as_written() {
        let m = starter_manifest(COMMUNITY, BOX, Some("agm-2027"), Some("AGM"), None, now());
        assert_eq!(m["electionId"], "agm-2027");
        assert_eq!(m["title"], "AGM");
        assert_eq!(m["registrationOpensAt"], "2027-03-04T10:20:30Z");
        assert_eq!(m["votingOpensAt"], "2027-03-05T11:00:00Z");
        assert_eq!(m["votingClosesAt"], "2027-03-12T11:00:00Z");
        let digest = check_manifest_offline(&m, COMMUNITY, now()).unwrap();
        assert!(digest.starts_with('z'), "{digest}");
        let defaulted = starter_manifest(COMMUNITY, BOX, None, None, None, now());
        assert_eq!(defaulted["electionId"], "poll-2027-03-04");
        assert!(defaulted.get("title").is_none());
    }

    /// VTI-VOT-065: 1 – 9 passes the check, with a warning; 10 does not warn.
    #[test]
    fn vti_vot_065_a_threshold_below_ten_passes_with_a_warning() {
        let mut m = starter_manifest(COMMUNITY, BOX, None, None, None, now());
        assert_eq!(low_text_release(&m), None);
        m["textReleaseThreshold"] = json!(1);
        check_manifest_offline(&m, COMMUNITY, now()).expect("1 is a valid threshold");
        let w = low_text_release(&m).unwrap();
        assert!(w.contains("may identify who wrote it"), "{w}");
        m["textReleaseThreshold"] = json!(0);
        assert!(check_manifest_offline(&m, COMMUNITY, now()).is_err());
    }

    /// VTI-VOT-025, VTI-VOT-026: `manifest init --member-of` writes a credential roll that
    /// passes the offline check, and the administrator is told what it trusts.
    #[test]
    fn vti_vot_026_a_credential_roll_passes_and_says_whom_it_trusts() {
        let group = format!("{COMMUNITY}:groups:g7");
        let m = starter_manifest(COMMUNITY, BOX, None, None, Some(&group), now());
        assert_eq!(
            m["roll"],
            json!({ "rule": "credential", "memberOf": group })
        );
        assert!(check_manifest_offline(&m, COMMUNITY, now()).is_ok());
        let note = credential_roll_note(&m, COMMUNITY).expect("a credential roll is noted");
        assert!(
            note.contains(&group) && note.contains("rollUntrusted"),
            "{note}"
        );
        let own = starter_manifest(COMMUNITY, BOX, None, None, Some(COMMUNITY), now());
        assert!(
            credential_roll_note(&own, COMMUNITY)
                .unwrap()
                .contains("own membership credential")
        );
        let members = starter_manifest(COMMUNITY, BOX, None, None, None, now());
        assert_eq!(credential_roll_note(&members, COMMUNITY), None);
    }

    #[test]
    fn check_names_what_the_community_would_refuse() {
        let m = starter_manifest(COMMUNITY, BOX, None, None, None, now());

        let mut out_of_schema = m.clone();
        out_of_schema["secrecy"] = json!("secret");
        let e = check_manifest_offline(&out_of_schema, COMMUNITY, now()).unwrap_err();
        assert!(e.starts_with("out of schema"), "{e}");

        let mut bounds = m.clone();
        bounds["questions"][0]["maxSelections"] = json!(3);
        let e = check_manifest_offline(&bounds, COMMUNITY, now()).unwrap_err();
        assert!(
            e.contains("minSelections <= maxSelections <= options"),
            "{e}"
        );

        let later = now() + Duration::from_secs(30 * 86_400);
        let e = check_manifest_offline(&m, COMMUNITY, later).unwrap_err();
        assert!(e.contains("votingClosesAt is already past"), "{e}");

        let e = check_manifest_offline(&m, "did:web:other.example", now()).unwrap_err();
        assert!(e.contains("not this community"), "{e}");
    }

    #[test]
    fn check_and_the_community_agree_on_the_digest() {
        let m = starter_manifest(COMMUNITY, BOX, None, None, None, now());
        let expected =
            vti_voting::rules::digest_multibase(&vti_voting::rules::manifest_digest(&m).unwrap());
        assert_eq!(
            check_manifest_offline(&m, COMMUNITY, now()).unwrap(),
            expected
        );
    }

    #[test]
    fn an_invalid_manifest_points_at_the_offline_check() {
        let code = declared_code(&refused(create::error_codes::INVALID_MANIFEST.code)).unwrap();
        assert!(
            suggested_fix(code, "agm", None)
                .unwrap()
                .contains("elections manifest check")
        );
    }

    #[test]
    fn a_taken_identifier_points_at_the_election() {
        let code = declared_code(&refused(create::error_codes::ELECTION_EXISTS.code)).unwrap();
        assert!(
            suggested_fix(code, "agm", None)
                .unwrap()
                .contains("elections show agm")
        );
    }
}
