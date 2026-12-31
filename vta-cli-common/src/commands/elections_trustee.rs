//! A trustee's side of a sealed or tallied-encrypted election (VTI-VOT-060 – 063, CONVENTIONS
//! §9.6 – 9.7): generate the election key with the other trustees, then decrypt after close —
//! with every key in the trustee's VTA.
//!
//! The VTA holds the transport key, the polynomial and the key share, and signs each
//! `voting/trustees/*` request as the trustee (`vta/pcs/trustee/*`); it also signs the trustee's
//! reads of the ballot box (`vta/pcs/trustee/read`), which a private board answers only to a
//! trustee. This client carries every document to the ballot box's HTTPS Trust Task door and
//! works out the next step from what the ballot box reports, so `step` can be run again and
//! again — or with `--watch` — until the ceremony needs nothing more of this trustee.
//!
//! The ballot box's `voting/election/show/0.5` says whether the election was registered under
//! `voting/election/register/0.5`. One that was takes the versions made for it at every step, and
//! the VTA is told the digest and the crowd floor it was registered with, which it then holds the
//! decryption to (VTI-VOT-066). Any other is served exactly as before. Both come from the ballot
//! box, so where the trustee can also read the election at its community the two are compared.

// What another party wrote reaches the terminal through `tell!` and `tell_err!` alone.
#![deny(clippy::print_stdout, clippy::print_stderr)]

use std::time::Duration;

use serde_json::{Value, json};
use vta_sdk::client::VtaClient;
use vtc_client::election_disclosure::plain;

use vta_sdk::error::VtaError;
use vtc_client::election_rules::{ElectionRules, names_election};

use super::elections::{Presenting, VoteTarget, ballot_box_url, hint_newer, read_election};
use super::elections_0_5::{Outcome, say, signed_count};
use crate::render::{BOLD, DIM, GREEN, RESET, YELLOW, is_json_output, print_json};
use crate::tell;

type CliResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The election, and who the trustee is.
pub struct TrusteeTarget<'a> {
    /// The community's DID: the registrar that registered the election.
    pub community: &'a str,
    /// The ballot box's DID (the manifest's `ballotBox`).
    pub ballot_box: &'a str,
    /// The trustee's DID: a persona this VTA holds, named in the manifest's `trustees.dids`.
    pub trustee: &'a str,
    /// The VTA context that persona lives in.
    pub context: &'a str,
    /// Where to read the community's own answer about the election, to hold the ballot box's
    /// against. `None`: it is not checked, and the trustee is told so.
    pub community_door: Option<CommunityDoor<'a>>,
}

/// Where, and as whom, a trustee reads the election at its community.
#[derive(Debug, Clone, Copy)]
pub struct CommunityDoor<'a> {
    /// Base URL of the community's Trust Task endpoint.
    pub vtc_url: &'a str,
    /// The DID the community knows the trustee by: a persona in the same VTA context.
    pub member: &'a str,
}

/// How often `--watch` asks again.
const WATCH_EVERY: Duration = Duration::from_secs(30);

/// A ballot box reached over its HTTPS door.
pub(super) struct BallotBox {
    pub(super) url: String,
}

/// What the ballot box answered one document with.
enum Answer {
    Payload(Value),
    /// The ballot box does not serve this version, or not for this election.
    UnsupportedVersion(String),
}

impl BallotBox {
    /// Post one signed document; the answer's payload, or the ballot box's refusal.
    async fn send(&self, doc: &Value) -> CliResult<Value> {
        match self.ask(doc).await? {
            Answer::Payload(p) => Ok(p),
            Answer::UnsupportedVersion(text) => Err(text.into()),
        }
    }

    async fn ask(&self, doc: &Value) -> CliResult<Answer> {
        let resp = vta_sdk::http::foreign_fetch_client()
            .post(format!("{}/trust-tasks", self.url.trim_end_matches('/')))
            .header("content-type", "application/json")
            .body(serde_json::to_string(doc)?)
            .send()
            .await
            .map_err(|e| {
                format!("the ballot box did not answer ({e}); run the same command again")
            })?;
        let status = resp.status();
        let answer: Value = resp.json().await?;
        if !status.is_success() {
            let code = answer["payload"]["code"].as_str().unwrap_or("unknown");
            let text = format!(
                "the ballot box refused {}: {} {}",
                doc["type"].as_str().unwrap_or_default(),
                plain(code),
                plain(answer["payload"]["message"].as_str().unwrap_or_default()),
            );
            return if code == "unsupportedVersion" {
                Ok(Answer::UnsupportedVersion(text))
            } else {
                Err(text.into())
            };
        }
        Ok(Answer::Payload(answer["payload"].clone()))
    }
}

fn base(t: &TrusteeTarget<'_>, election_id: &str) -> Value {
    json!({
        "contextId": t.context,
        "community": t.community,
        "electionId": election_id,
        "trustee": t.trustee,
    })
}

fn hint_trustee(text: String, trustee: &str) -> Box<dyn std::error::Error> {
    if text.contains("trusteeNotHeld") {
        return format!(
            "{text}\n\nYour VTA holds no authentication key of {trustee} that you may act as. \
             Pass the persona DID the manifest names as a trustee as --trustee, and the context \
             it lives in as --context."
        )
        .into();
    }
    text.into()
}

/// One of the trustee's two reads, signed as the trustee by the VTA and sent to the ballot box.
#[allow(deprecated)] // an earlier election's versions
async fn read(
    client: &VtaClient,
    bb: &BallotBox,
    t: &TrusteeTarget<'_>,
    election_id: &str,
    which: &str,
) -> CliResult<Value> {
    let signed = client
        .pcs_trustee_read(&serde_json::from_value(read_request(
            t,
            election_id,
            which,
        ))?)
        .await
        .map_err(|e| hint_trustee(e.to_string(), t.trustee))?;
    bb.send(&serde_json::to_value(&signed.document)?).await
}

fn read_request(t: &TrusteeTarget<'_>, election_id: &str, which: &str) -> Value {
    let mut req = base(t, election_id);
    req["ballotBox"] = json!(t.ballot_box);
    req["read"] = json!(which);
    req
}

/// [`read`] with `vta/pcs/trustee/read/0.5`; `None` where the VTA or the ballot box does not
/// serve the version, which the caller may read again at the older one only while it does not yet
/// know the election to be of the newer rules.
async fn read_0_5(
    client: &VtaClient,
    bb: &BallotBox,
    t: &TrusteeTarget<'_>,
    election_id: &str,
    which: &str,
) -> CliResult<Option<Value>> {
    let req = read_request(t, election_id, which);
    let signed = match client.pcs_trustee_read_0_5_json(req).await {
        Ok(signed) => signed,
        Err(VtaError::UnsupportedTaskType { .. }) => return Ok(None),
        Err(e) => return Err(hint_trustee(e.to_string(), t.trustee)),
    };
    Ok(match bb.ask(&signed["document"]).await? {
        Answer::Payload(p) => Some(p),
        Answer::UnsupportedVersion(_) => None,
    })
}

/// The election and where its ceremony stands, as the ballot box reports them to the trustee.
struct View {
    /// The manifest as the ballot box answered it, or its projection without text.
    manifest: Value,
    /// The ballot box's `ElectionSummary`.
    election: Value,
    rules: ElectionRules,
    /// The community's ticket count, once the ballot box shows it signed.
    tickets: Option<u64>,
    status: Value,
    /// This trustee's index in the manifest's `trustees.dids`, from 1.
    index: u64,
}

impl View {
    fn phase(&self) -> &str {
        self.status["phase"].as_str().unwrap_or_default()
    }

    fn mine(&self, list: &str, field: &str) -> bool {
        self.status[list]
            .as_array()
            .into_iter()
            .flatten()
            .any(|v| v[field].as_u64() == Some(self.index))
    }

    fn confirmed(&self) -> bool {
        self.status["confirmed"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|v| v.as_u64() == Some(self.index))
    }

    fn decrypted(&self) -> bool {
        self.status["decrypted"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|v| v.as_u64() == Some(self.index))
    }

    /// The trustees' signed steps, as the ballot box received them: what the VTA acts on,
    /// verifying each itself (CONVENTIONS §9.6).
    fn steps(&self) -> Value {
        self.status
            .get("steps")
            .cloned()
            .unwrap_or_else(|| json!([]))
    }

    /// Whether the election may be disclosed, once it has closed; `None` before, and for an
    /// election registered before there was a crowd floor.
    fn outcome(&self) -> Option<Outcome> {
        let mut stated = self.election.clone();
        stated["ticketsIssued"] = json!(self.tickets);
        Outcome::of_summary(&self.manifest, self.rules.crowd_floor()?, &stated)
    }

    /// The trustees who complained of this trustee's dealing and have no answer yet.
    fn unanswered(&self) -> Vec<u64> {
        self.status["complaints"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|c| c["dealer"].as_u64() == Some(self.index) && c["justified"] != true)
            .filter_map(|c| c["recipient"].as_u64())
            .collect()
    }
}

/// The manifest of a `voting/election/show` answer, or its projection.
fn manifest_of(shown: &Value) -> &Value {
    shown
        .get("manifest")
        .unwrap_or(&shown["manifestProjection"])
}

fn rules_of(shown: &Value) -> CliResult<ElectionRules> {
    let e = &shown["election"];
    ElectionRules::read(
        manifest_of(shown),
        e["manifestDigest"].as_str().unwrap_or_default(),
        e.get("crowdFloor"),
    )
    .map_err(|why| {
        format!("the ballot box's answer cannot be right: {why}. Nothing was done.").into()
    })
}

/// Hold what the ballot box says of the election — its digest, crowd floor and whether it is a
/// small group vote — against the community's own answer. The VTA records what it is told at
/// enrolment and holds the decryption to it, so a ballot box alone must not decide it.
///
/// # Errors
/// If they differ, or the community's answer cannot be read: the trustee asked for the check.
async fn check_with_community(
    client: &VtaClient,
    t: &TrusteeTarget<'_>,
    v: &View,
    election_id: &str,
) -> CliResult {
    let Some(door) = t.community_door else {
        say(&format!(
            "{YELLOW}{} come from the ballot box alone; give --vtc to check them against the \
             community's own answer{RESET}",
            if v.rules.is_earlier() {
                "the manifest, and that the election has no crowd floor,"
            } else {
                "the manifest digest and crowd floor"
            },
        ));
        return Ok(());
    };
    let at = VoteTarget {
        vtc_url: door.vtc_url,
        vtc_did: t.community,
        member: door.member,
        context: t.context,
    };
    let (shown, rules) = read_election(client, &at, election_id, Presenting::default())
        .await
        .map_err(|e| {
            format!(
                "could not read the election at the community to check the ballot box against it: \
                 {e}\n\nNothing was signed. To go on without this check, leave out --vtc."
            )
        })?;
    let differs = if shown["manifestDigest"] != v.election["manifestDigest"] {
        Some("another manifest digest".to_string())
    } else if rules != v.rules {
        let floor = |r: ElectionRules| {
            r.crowd_floor().map_or("no crowd floor".to_string(), |f| {
                format!("a crowd floor of {f}")
            })
        };
        Some(format!(
            "{}, and the community {}",
            floor(v.rules),
            floor(rules)
        ))
    } else {
        None
    };
    match differs {
        None => Ok(()),
        Some(what) => Err(format!(
            "THE BALLOT BOX AND THE COMMUNITY DISAGREE about {election_id}: the ballot box states \
             {what}. Nothing was signed. Do not take part until the community has explained it."
        )
        .into()),
    }
}

/// One step's request to the VTA, at the version the election's rules call for; its answer.
#[allow(deprecated)] // an earlier election's versions
async fn act(
    client: &VtaClient,
    t: &TrusteeTarget<'_>,
    rules: ElectionRules,
    step: Step,
    req: Value,
) -> CliResult<Value> {
    if !rules.is_earlier() {
        return match step {
            Step::Enrol => client.pcs_trustee_enrol_0_5_json(req).await,
            Step::Deal => client.pcs_trustee_deal_0_6_json(req).await,
            Step::Keys => client.pcs_trustee_keys_0_6_json(req).await,
            Step::Justify => client.pcs_trustee_justify_0_6_json(req).await,
            Step::Decrypt => client.pcs_trustee_decrypt_0_3_json(req).await,
        }
        .map_err(|e| hint_newer(e, |text| hint_trustee(text, t.trustee)));
    }
    macro_rules! typed {
        ($method:ident) => {
            client
                .$method(&serde_json::from_value(req)?)
                .await
                .map_err(|e| hint_trustee(e.to_string(), t.trustee))
                .and_then(|r| Ok(serde_json::to_value(&r)?))
        };
    }
    match step {
        Step::Enrol => typed!(pcs_trustee_enrol),
        Step::Deal => typed!(pcs_trustee_deal),
        Step::Keys => typed!(pcs_trustee_keys),
        Step::Justify => typed!(pcs_trustee_justify),
        Step::Decrypt => typed!(pcs_trustee_decrypt),
    }
}

#[derive(Debug, Clone, Copy)]
enum Step {
    Enrol,
    Deal,
    Keys,
    Justify,
    Decrypt,
}

async fn view(
    client: &VtaClient,
    bb: &BallotBox,
    t: &TrusteeTarget<'_>,
    election_id: &str,
) -> CliResult<View> {
    let (mut shown, mut rules) = (Value::Null, ElectionRules::Earlier);
    if let Some(newest) = read_0_5(client, bb, t, election_id, "election").await? {
        rules = rules_of(&newest)?;
        shown = newest;
    }
    if rules.is_earlier() {
        shown = read(client, bb, t, election_id, "election").await?;
        // Read again at the older version, it is still refused if it is not an earlier election.
        rules = rules_of(&shown)?;
    }
    let manifest = manifest_of(&shown).clone();
    if names_election(&manifest, election_id, t.community).is_err()
        || manifest["ballotBox"] != t.ballot_box
    {
        return Err("the ballot box answered with another election's manifest".into());
    }
    let index = manifest["trustees"]["dids"]
        .as_array()
        .and_then(|dids| dids.iter().position(|d| d.as_str() == Some(t.trustee)))
        .map(|i| i as u64 + 1)
        .ok_or_else(|| {
            format!(
                "the manifest of {election_id} does not name {} as a trustee",
                t.trustee
            )
        })?;
    let status = if rules.is_earlier() {
        read(client, bb, t, election_id, "status").await?
    } else {
        read_0_5(client, bb, t, election_id, "status")
            .await?
            .ok_or("your VTA or the ballot box does not serve voting/trustees/status/0.2, which this election needs")?
    };
    let tickets = match status.get("ticketCount") {
        Some(request) if !rules.is_earlier() => {
            Some(signed_count(request, t.community, election_id).await?)
        }
        _ => None,
    };
    Ok(View {
        manifest,
        election: shown["election"].clone(),
        rules,
        tickets,
        status,
        index,
    })
}

/// What one pass did, and what it waits for.
#[derive(Default)]
pub(super) struct Pass {
    did: Vec<String>,
    pub(super) waiting: Option<String>,
    finished: bool,
    /// Why nothing more is needed where no result is ever to come.
    ended: Option<String>,
}

/// One pass: every step the ceremony needs of this trustee now.
pub(super) async fn pass(
    client: &VtaClient,
    bb: &BallotBox,
    t: &TrusteeTarget<'_>,
    election_id: &str,
) -> CliResult<Pass> {
    let v = view(client, bb, t, election_id).await?;
    let mut out = Pass::default();
    let mut req = base(t, election_id);
    req["manifest"] = v.manifest.clone();
    match v.phase() {
        "enrolling" if !v.mine("transportKeys", "trustee") => {
            check_with_community(client, t, &v, election_id).await?;
            if let Some(floor) = v.rules.crowd_floor() {
                req["manifestDigest"] = v.election["manifestDigest"].clone();
                req["crowdFloor"] = json!(floor);
            }
            if v.rules.small_group() {
                say(&format!(
                    "{YELLOW}{election_id} is a small group vote: nothing you keep hides how its \
                     few voters voted. You may decline to take part{RESET}"
                ));
            }
            let r = act(client, t, v.rules, Step::Enrol, req).await?;
            bb.send(&r["document"]).await?;
            out.did.push("enrolled: published the transport key".into());
            out.waiting = Some("the other trustees to enrol".into());
        }
        "enrolling" => out.waiting = Some("the other trustees to enrol".into()),
        "dealing" if !v.mine("dealings", "dealer") => {
            req["ceremony"] = v.steps();
            let r = act(client, t, v.rules, Step::Deal, req).await?;
            bb.send(&r["document"]).await?;
            out.did
                .push("dealt: published the commitments and sealed shares".into());
            out.waiting = Some("the other trustees to deal".into());
        }
        "dealing" => out.waiting = Some("the other trustees to deal".into()),
        "confirming" => {
            // Answer every complaint against this trustee's dealing: the share in the clear.
            for recipient in v.unanswered() {
                let mut j = base(t, election_id);
                j["manifest"] = v.manifest.clone();
                j["ceremony"] = v.steps();
                j["recipient"] = json!(recipient);
                let r = act(client, t, v.rules, Step::Justify, j).await?;
                bb.send(&r["document"]).await?;
                out.did.push(format!(
                    "answered trustee {recipient}'s complaint with its share"
                ));
            }
            if !v.confirmed() {
                req["ceremony"] = v.steps();
                let r = act(client, t, v.rules, Step::Keys, req).await?;
                if r["document"].is_object() {
                    bb.send(&r["document"]).await?;
                }
                let complaints = r["complaints"].as_array().map_or(0, Vec::len);
                out.did.push(if complaints == 0 {
                    "confirmed: every share dealt to this trustee checks".into()
                } else {
                    format!(
                        "confirmed, complaining of {complaints} dealer(s): {}",
                        r["complaints"]
                    )
                });
            }
            out.waiting =
                Some("the other trustees to confirm, and complaints to be answered".into());
        }
        "done" => out.finished = true,
        // Nothing is ever decrypted: the ballot box holds it back, and so must every trustee.
        "keyed" | "decrypting" if v.outcome().is_some_and(Outcome::withheld_for_good) => {
            out.ended = v.outcome().and_then(Outcome::why);
        }
        "keyed" if !v.rules.is_earlier() && v.election["state"] == "cancelled" => {
            out.ended = Some("the election was cancelled: nothing of it is decrypted".into());
        }
        "keyed" | "decrypting" => {
            // Keep the key share once the key has formed — the VTA forms it itself from the
            // signed steps — and answers a repeat at once.
            req["ceremony"] = v.steps();
            let r = act(client, t, v.rules, Step::Keys, req).await?;
            if r["keyHeld"] != true {
                return Err("the election key formed, but this trustee's share does not match its verification key".into());
            }
            match v.phase() {
                "keyed" | "decrypting" if v.outcome() == Some(Outcome::AwaitingCount) => {
                    out.waiting = Some(
                        "the community to state how many tickets it issued; nothing may be \
                         decrypted before"
                            .into(),
                    );
                }
                "keyed" => out.waiting = Some("voting to close; then decrypt".into()),
                "decrypting"
                    if !v.decrypted()
                        && !v.rules.is_earlier()
                        && v.status.get("ticketCount").is_none() =>
                {
                    out.waiting =
                        Some("the ballot box to show the community's ticket count".into());
                }
                "decrypting" if !v.decrypted() && v.status.get("authorization").is_none() => {
                    out.waiting = Some("the community to authorize the decryption".into());
                }
                "decrypting" if !v.decrypted() => {
                    // Exactly the targets the community's signed authorization pins; the VTA
                    // checks both, and decrypts no other set (CONVENTIONS §9.7).
                    let mut d = base(t, election_id);
                    d["targets"] = v.status["targets"].clone();
                    d["authorization"] = v.status["authorization"].clone();
                    if !v.rules.is_earlier() {
                        // The community's signed count: the VTA verifies it and holds it to the
                        // floor it recorded, whatever the ballot box says (VTI-VOT-066).
                        d["ticketCount"] = v.status["ticketCount"].clone();
                    }
                    let r = act(client, t, v.rules, Step::Decrypt, d).await?;
                    let answer = bb.send(&r["document"]).await?;
                    out.did
                        .push("decrypted: published this trustee's partial decryptions".into());
                    if answer["phase"] == "done" {
                        out.finished = true;
                    } else {
                        out.waiting = Some("enough other trustees to decrypt".into());
                    }
                }
                _ => out.waiting = Some("enough other trustees to decrypt".into()),
            }
        }
        "failed" => {
            return Err(
                "the ceremony failed: no election key formed by votingOpensAt, so the community \
                 cancels the election"
                    .into(),
            );
        }
        other => return Err(format!("the ballot box reports an unknown phase {other:?}").into()),
    }
    Ok(out)
}

/// `pnm elections trustee status <id>`: where the ceremony stands, as the ballot box reports it.
pub async fn cmd_status(client: &VtaClient, t: TrusteeTarget<'_>, election_id: &str) -> CliResult {
    let bb = BallotBox {
        url: ballot_box_url(t.ballot_box).await?,
    };
    let v = view(client, &bb, &t, election_id).await?;
    if t.community_door.is_some() {
        check_with_community(client, &t, &v, election_id).await?;
    }
    if is_json_output() {
        let mut answer = json!({ "trustee": v.index, "status": v.status });
        if let Some(floor) = v.rules.crowd_floor() {
            answer["crowdFloor"] = json!(floor);
            answer["smallGroup"] = json!(v.rules.small_group());
        }
        if let Some(o) = v.outcome() {
            answer["outcome"] = json!(o.word());
        }
        return Ok(print_json(&answer)?);
    }
    let count = |k: &str| v.status[k].as_array().map_or(0, Vec::len);
    let n = v.manifest["trustees"]["dids"]
        .as_array()
        .map_or(0, Vec::len);
    tell!(
        "{BOLD}{election_id}{RESET}  phase {}  — you are trustee {} of {n}, threshold {}",
        v.phase(),
        v.index,
        v.status["threshold"]
    );
    tell!(
        "  enrolled {}/{n}   dealt {}/{n}   confirmed {}/{n}   decrypted {}",
        count("transportKeys"),
        count("dealings"),
        count("confirmed"),
        count("decrypted"),
    );
    let open = v.unanswered();
    if !open.is_empty() {
        tell!("  {YELLOW}complaints against your dealing to answer: {open:?}{RESET}");
    }
    if v.status.get("electionKey").is_some() {
        tell!("  {DIM}the election key has formed{RESET}");
    }
    if let Some(floor) = v.rules.crowd_floor() {
        tell!(
            "  {}decrypted only if at least {floor} tickets were issued",
            if v.rules.small_group() {
                "small group vote; "
            } else {
                ""
            }
        );
    }
    if let Some(why) = v.outcome().and_then(Outcome::why) {
        tell!("  {YELLOW}{why}{RESET}");
    }
    Ok(())
}

/// `pnm elections trustee step <id> [--watch]`: take every step the ceremony needs of this
/// trustee now; with `--watch`, again every 30 seconds until it needs nothing more.
pub async fn cmd_step(
    client: &VtaClient,
    t: TrusteeTarget<'_>,
    election_id: &str,
    watch: bool,
) -> CliResult {
    let bb = BallotBox {
        url: ballot_box_url(t.ballot_box).await?,
    };
    loop {
        let p = pass(client, &bb, &t, election_id).await?;
        if is_json_output() {
            let mut answer = json!({ "did": p.did, "waiting": p.waiting, "finished": p.finished });
            if let Some(why) = &p.ended {
                answer["ended"] = json!(why);
            }
            print_json(&answer)?;
        } else {
            for d in &p.did {
                tell!("{GREEN}{d}{RESET}");
            }
            if let Some(why) = &p.ended {
                tell!("{YELLOW}{why}{RESET}");
                tell!("nothing more is needed of you");
            }
            match (&p.waiting, p.finished) {
                (_, true) => {
                    tell!("{GREEN}nothing more is needed of you: the result is out{RESET}")
                }
                (Some(w), _) => tell!("{DIM}waiting for {w}{RESET}"),
                (None, _) => {}
            }
        }
        if p.finished || p.ended.is_some() || !watch {
            return Ok(());
        }
        tokio::time::sleep(WATCH_EVERY).await;
    }
}
