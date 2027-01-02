//! What an election registered under `voting/election/register/0.5` asks of a voter's client
//! beyond an earlier one (CONVENTIONS §10): the small group warning each voter confirms, what may
//! be disclosed and when, and checking a vote against the published board and its reveal.
//!
//! Nothing here prints a ballot, a tag, a cast, a receipt token or a ticket, in an error either:
//! a refusal is reported by its code alone.

// What another party wrote reaches the terminal through `tell!` and `tell_err!` alone.
#![deny(clippy::print_stdout, clippy::print_stderr)]

use crate::{tell, tell_err};
use std::collections::{BTreeMap, HashSet};
use std::io::IsTerminal as _;

use serde_json::{Value, json};
use vta_sdk::client::VtaClient;
use vtc_client::election_disclosure::plain;
use vtc_client::election_rules::{
    ElectionRules, asks_text, entry_leaf, from_multibase, inclusion_proof, root_of,
    small_group_warning, verify_consistency,
};

use super::elections::{VoteTarget, inclusion};
use crate::render::{BOLD, DIM, GREEN, RED, RESET, YELLOW, bin_name, is_json_output, print_json};

type CliResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// The largest answer to a board read: a page is about 256 KiB, or one revealed ballot.
const MAX_PAGE_BYTES: usize = 4 * 1024 * 1024;

/// Ticket counts of one board whose signature is checked. The ballot box takes one.
const MAX_COUNTS: usize = 4;

const HEAD: &str = "https://trusttasks.org/spec/voting/board/head/0.2";
const CONSISTENCY: &str = "https://trusttasks.org/spec/voting/board/consistency/0.2";
const READ: &str = "https://trusttasks.org/spec/voting/board/read/0.3";
const SHOW: &str = "https://trusttasks.org/spec/voting/election/show/0.5";

/// A line of the progress or disclosure a person reads: to stdout, or to stderr where stdout
/// carries JSON.
pub(super) fn say(line: &str) {
    if is_json_output() {
        tell_err!("{line}");
    } else {
        tell!("{line}");
    }
}

// ─── the small group warning (VTI-VOT-067) ───────────────────────────────

/// The flag that confirms a small group vote, naming the election it confirms.
pub const SMALL_GROUP_FLAG: &str = "--confirm-small-group-vote";

type Ask<'a> = Box<dyn FnMut(&str) -> std::io::Result<String> + 'a>;

/// How a voter may confirm a small group vote: with [`SMALL_GROUP_FLAG`], or at their terminal.
/// Nothing else does it — no `--yes`, no environment variable, and nothing remembered.
pub struct SmallGroupConfirmation<'a> {
    flag: Option<&'a str>,
    ask: Option<Ask<'a>>,
}

impl<'a> SmallGroupConfirmation<'a> {
    /// `flag` is the value given to [`SMALL_GROUP_FLAG`]. Without it the voter is asked, where
    /// there is a terminal to ask them on.
    #[must_use]
    pub fn from_flag(flag: Option<&'a str>) -> Self {
        let terminal = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
        Self {
            flag,
            ask: terminal.then(|| Box::new(read_line) as Ask<'a>),
        }
    }

    /// For a command that acts on several elections at once: no small group vote is confirmed.
    #[must_use]
    pub fn never() -> Self {
        Self {
            flag: None,
            ask: None,
        }
    }

    #[cfg(test)]
    pub(super) fn answering(answer: &'a str) -> Self {
        Self {
            flag: None,
            ask: Some(Box::new(move |_| Ok(answer.to_string()))),
        }
    }
}

fn read_line(prompt: &str) -> std::io::Result<String> {
    use std::io::Write as _;
    let mut err = std::io::stderr();
    write!(err, "{}", crate::render::shown(prompt))?;
    err.flush()?;
    let mut line = String::new();
    std::io::stdin().read_line(&mut line)?;
    Ok(line)
}

/// Tell whoever reads a small group vote that it is one and not secret, before anything else of
/// it: to stderr where stdout carries JSON. Nothing is said of any other election, which the
/// community does not promise to be secret either.
pub(super) fn warn_small_group(manifest: &Value, rules: ElectionRules) {
    if rules.small_group() {
        say(&format!(
            "\n{RED}{BOLD}{}{RESET}\n",
            small_group_warning(manifest).join("\n")
        ));
    }
}

/// Warn, and go on only once the voter has confirmed it for this election.
///
/// # Errors
/// If they did not: nothing is asked of the VTA or the community.
pub(super) fn confirm_small_group(
    manifest: &Value,
    election_id: &str,
    by: &mut SmallGroupConfirmation<'_>,
) -> CliResult {
    tell_err!(
        "\n{RED}{BOLD}{}\nIf you do not accept that, do not take a ticket.{RESET}\n",
        small_group_warning(manifest).join("\n")
    );
    if let Some(named) = by.flag {
        if named == election_id {
            return Ok(());
        }
        return Err(format!(
            "{SMALL_GROUP_FLAG} names another election than {election_id}: no ticket was taken"
        )
        .into());
    }
    let Some(ask) = by.ask.as_mut() else {
        return Err(format!(
            "{election_id} is a small group vote and nobody has confirmed the warning about it: \
             no ticket was taken. Run `{bin} elections ticket {election_id}` in a terminal and \
             confirm it there, or, once you have read the warning and accept it, add \
             `{SMALL_GROUP_FLAG} {election_id}`.",
            bin = bin_name()
        )
        .into());
    };
    let typed = ask(&format!(
        "Type the election's id ({election_id}) to confirm that you accept this, or anything \
         else to stop: "
    ))?;
    if typed.trim() == election_id {
        Ok(())
    } else {
        Err("not confirmed: no ticket was taken".into())
    }
}

// ─── what is disclosed, and when (VTI-VOT-065, 066, 090) ─────────────────

/// The lines a voter is shown with the rest of the disclosure, before a ticket (VTI-VOT-090).
pub(super) fn disclosure_lines(manifest: &Value, rules: ElectionRules) -> Vec<String> {
    let Some(crowd_floor) = rules.crowd_floor() else {
        return Vec::new();
    };
    let mut lines = vec![format!(
        "  disclosed   the community says: only if at least {crowd_floor} tickets are issued; with \
         fewer, no ballot, decryption or result is ever disclosed"
    )];
    if asks_text(manifest) {
        let threshold = manifest["textReleaseThreshold"].as_u64().unwrap_or(1);
        lines.push(format!(
            "  written     nothing of this election, its other questions included, is disclosed \
             unless at least {threshold} ballot{} cast",
            if threshold == 1 { " is" } else { "s are" }
        ));
    }
    lines.push(
        "  published   the board is published at most once an hour until voting closes".into(),
    );
    lines
}

/// Whether anything of a closed election may be disclosed (CONVENTIONS §10.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    Disclosed,
    AwaitingCount,
    BelowCrowdFloor { issued: u64, floor: u64 },
    BelowTextThreshold { ballots: u64, threshold: u64 },
}

impl Outcome {
    pub(super) fn of(manifest: &Value, floor: u64, issued: Option<u64>, ballots: u64) -> Self {
        let Some(issued) = issued else {
            return Self::AwaitingCount;
        };
        if issued < floor {
            return Self::BelowCrowdFloor { issued, floor };
        }
        if let Some(threshold) = manifest["textReleaseThreshold"].as_u64()
            && asks_text(manifest)
            && ballots < threshold
        {
            return Self::BelowTextThreshold { ballots, threshold };
        }
        Self::Disclosed
    }

    /// The same from the ballot box's `ElectionSummary`; `None` until voting has closed.
    pub(super) fn of_summary(manifest: &Value, floor: u64, election: &Value) -> Option<Self> {
        matches!(election["state"].as_str(), Some("closed" | "tallied")).then(|| {
            Self::of(
                manifest,
                floor,
                election["ticketsIssued"].as_u64(),
                election["ballotsAdmitted"].as_u64().unwrap_or_default(),
            )
        })
    }

    /// Whether nothing of the election is ever to be disclosed.
    pub(super) fn withheld_for_good(self) -> bool {
        matches!(
            self,
            Self::BelowCrowdFloor { .. } | Self::BelowTextThreshold { .. }
        )
    }

    /// What a person is told; `None` where nothing is held back.
    pub(super) fn why(self) -> Option<String> {
        const FOR_GOOD: &str = "No ballot, decryption or result of this election will ever be \
                                disclosed. This rule protects the voters; it is not a fault of \
                                the ballot box.";
        let were =
            |n: u64, what: &str| format!("{n} {what}{}", if n == 1 { " was" } else { "s were" });
        Some(match self {
            Self::Disclosed => return None,
            Self::AwaitingCount => "NO RESULT YET: the ballot box shows no statement by the \
                                    community of how many tickets it issued. Nothing is disclosed \
                                    until it does. If it stays so, ask the community whether it \
                                    stated the number."
                .into(),
            Self::BelowCrowdFloor { issued, floor } => format!(
                "WITHHELD FOR GOOD: {} issued, fewer than the {floor} this election needs. \
                 {FOR_GOOD}",
                were(issued, "ticket")
            ),
            Self::BelowTextThreshold { ballots, threshold } => format!(
                "WITHHELD FOR GOOD: {} cast, fewer than the {threshold} this election needs \
                 because it asks for written answers. {FOR_GOOD}",
                were(ballots, "ballot")
            ),
        })
    }

    pub(super) fn word(self) -> &'static str {
        match self {
            Self::Disclosed => "disclosed",
            Self::AwaitingCount => "awaitingTicketCount",
            Self::BelowCrowdFloor { .. } => "belowCrowdFloor",
            Self::BelowTextThreshold { .. } => "belowTextThreshold",
        }
    }
}

/// Who signed `doc`, a Trust Task document exactly as it was received.
async fn signer(doc: &Value) -> Result<String, String> {
    use vta_sdk::trust_task_proof::{TrustTaskVmResolver, verify_trust_task_issuer};
    let resolver = TrustTaskVmResolver::from_optional(
        vta_sdk::resolver::shared_did_resolver_from_env().await.ok(),
    );
    verify_trust_task_issuer(doc, &resolver)
        .await
        .map_err(|e| plain(&e.to_string()))
}

/// The head in `doc` once the ballot box is seen to have signed it: nothing is held against the
/// ballot box on a head that is not its own.
async fn signed_head<'a>(doc: &'a Value, from: &str, door: &Door<'_>) -> CliResult<&'a Value> {
    let by = signer(doc).await.map_err(|why| {
        format!("the signature on the board's head from {from} could not be checked: {why}")
    })?;
    let head = &doc["payload"]["head"];
    if by != door.ballot_box || head["electionId"] != door.election_id {
        return Err(format!(
            "{from} gave a head of the board that the ballot box did not sign for this election: \
             nothing can be checked against it. Raise it with the community."
        )
        .into());
    }
    Ok(head)
}

/// [`signed_head`], for the document and the size the head states.
async fn sized_head(doc: Value, from: &str, door: &Door<'_>) -> CliResult<(u64, Value)> {
    let head = head(signed_head(&doc, from, door).await?);
    let (size, _) = head.ok_or("the board's head cannot be read")?;
    Ok((size, doc))
}

/// How many tickets the community states it issued, from its signed `ticketCount` request as the
/// ballot box passes it on. The ballot box alone must not decide that an election is withheld.
///
/// # Errors
/// If it is not the community's, for this election, or the signature could not be checked.
pub(super) async fn signed_count(
    request: &Value,
    community: &str,
    election_id: &str,
) -> CliResult<u64> {
    let signer = signer(request).await.map_err(|why| {
        format!("the signature on the community's ticket count could not be checked: {why}")
    })?;
    let p = &request["payload"];
    let is_count = request["type"].as_str().is_some_and(|t| {
        t.starts_with("https://trusttasks.org/spec/voting/election/ticket-count/")
    });
    match p["ticketsIssued"].as_u64() {
        Some(n)
            if is_count
                && signer == community
                && request["issuer"] == community
                && p["community"] == community
                && p["electionId"] == election_id =>
        {
            Ok(n)
        }
        _ => Err(
            "the ballot box shows a ticket count the community did not sign for this election: \
             do not rely on it, and raise it with the community"
                .into(),
        ),
    }
}

// ─── the ballot box's public reads ───────────────────────────────────────

/// Why a read of the ballot box gave nothing to check.
enum Unread {
    /// It answered, and refused: the code.
    Refused(String),
    /// No answer that can be read.
    Lost(String),
}

impl Unread {
    fn into_error(self, what: &str) -> Box<dyn std::error::Error> {
        match self {
            Self::Refused(code) => format!("the ballot box refused {what}: {code}"),
            Self::Lost(why) => {
                format!("the ballot box did not answer {what} ({why}); try again later")
            }
        }
        .into()
    }
}

/// The ballot box's signed record is not what the community says ([`Door::holds_to`]).
#[derive(Debug)]
struct Differs(String);

impl std::fmt::Display for Differs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Differs {}

/// A ballot box's HTTPS door, for the reads of one election anybody may make of a public board.
/// Unsigned: nothing in them names the voter.
pub(super) struct Door<'a> {
    pub url: String,
    pub ballot_box: &'a str,
    pub community: &'a str,
    pub election_id: &'a str,
}

impl Door<'_> {
    /// Ask `task` with `more` beside the election; the whole answer document.
    async fn ask(&self, task: &str, more: Value) -> Result<Value, Unread> {
        self.ask_as(task, more).await.map(|(_, answer)| answer)
    }

    /// [`Self::ask`], with the request's id: what a signed answer must say it answers.
    async fn ask_as(&self, task: &str, more: Value) -> Result<(String, Value), Unread> {
        let lost = |e: String| Unread::Lost(plain(&e));
        let mut payload = json!({ "community": self.community, "electionId": self.election_id });
        if let (Some(p), Some(more)) = (payload.as_object_mut(), more.as_object()) {
            p.extend(more.clone());
        }
        let mut doc = vta_sdk::trust_task_sign::build_unsigned(
            &format!("{task}#request"),
            payload,
            self.ballot_box,
            self.ballot_box,
        )
        .map_err(|e| lost(e.to_string()))?;
        doc.issuer = None;
        let id = doc.id.to_string();
        let resp = vta_sdk::http::foreign_fetch_client()
            .post(format!("{}/trust-tasks", self.url.trim_end_matches('/')))
            .header("content-type", "application/json")
            .body(serde_json::to_string(&doc).map_err(|e| lost(e.to_string()))?)
            .send()
            .await
            .map_err(|e| lost(e.to_string()))?;
        let status = resp.status();
        let answer: Value = vta_sdk::http::read_body_capped(resp, MAX_PAGE_BYTES)
            .await
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        if status.is_success() && answer["payload"].is_object() {
            return Ok((id, answer));
        }
        match answer["payload"]["code"].as_str() {
            // `unavailable` and the like are no answer to the question.
            Some(code) if !status.is_server_error() => Err(Unread::Refused(plain(code))),
            _ => Err(Unread::Lost(format!("HTTP {status}"))),
        }
    }

    /// The ballot box's own summary of the election.
    pub(super) async fn summary(&self) -> CliResult<Value> {
        let a = self
            .ask(SHOW, json!({}))
            .await
            .map_err(|e| e.into_error("the election's summary"))?;
        Ok(a["payload"]["election"].clone())
    }

    /// Hold what the community says of an election of the newer rules to the ballot box's own
    /// signed record of it (`voting/election/show/0.5`): the manifest digest and the crowd floor
    /// it was registered with (VTI-VOT-066). For a public board only.
    ///
    /// # Errors
    /// Where the two differ, or the record cannot be read or is not the ballot box's.
    pub(super) async fn holds_to(&self, digest: &Value, rules: ElectionRules) -> CliResult {
        let (id, doc) = self
            .ask_as(SHOW, json!({}))
            .await
            .map_err(|e| e.into_error("its record of this election"))?;
        let by = signer(&doc).await.map_err(|why| {
            format!(
                "the ballot box's signature on its record of this election could not be checked: \
                 {why}"
            )
        })?;
        let own = &doc["payload"]["election"];
        if by != self.ballot_box
            || doc["issuer"] != self.ballot_box
            || doc["threadId"] != id
            || doc["type"] != format!("{SHOW}#response")
            || own["electionId"] != self.election_id
            || own["community"] != self.community
        {
            return Err(
                "the ballot box did not give its own signed record of this election. Raise it with \
                 the community"
                    .into(),
            );
        }
        let differ = |what: &str| {
            Err(Differs(format!(
                "the community and the ballot box do not agree on {what}, so nothing the \
                 community says of this election can be relied on. Raise it with the community"
            ))
            .into())
        };
        if own["manifestDigest"] != *digest {
            return differ("what this election is");
        }
        if own["crowdFloor"].as_u64() != rules.crowd_floor() {
            return differ("its crowd floor");
        }
        Ok(())
    }

    /// Whether the board under `later` still begins with the one under `earlier`, both heads the
    /// ballot box signed (VTI-VOT-051). `Ok(false)` where it does not, or the ballot box will not
    /// prove it: it owes that proof for every head it signed.
    /// `read` is the whole board under `later`, where there is one: it is worked out from that, and
    /// the ballot box is not asked.
    async fn extends(
        &self,
        earlier: &Value,
        later: &Value,
        read: Option<&Board>,
    ) -> CliResult<bool> {
        let (Some((first, first_root)), Some((second, second_root))) = (head(earlier), head(later))
        else {
            return Err("a head of the board cannot be read".into());
        };
        if first == 0 {
            return Ok(true);
        }
        if first > second {
            return Ok(false);
        }
        if let Some(board) = read {
            let start = usize::try_from(first)
                .ok()
                .and_then(|n| board.leaves.get(..n));
            return Ok(start.is_some_and(|start| root_of(start) == first_root));
        }
        let path = if first == second {
            Vec::new()
        } else {
            let sizes = json!({ "firstSize": first, "secondSize": second });
            match self.ask(CONSISTENCY, sizes).await {
                Ok(a) => {
                    let path: Option<Vec<_>> = a["payload"]["path"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .map(|h| h.as_str().and_then(|h| from_multibase(h).ok()))
                        .collect();
                    match path {
                        Some(path) => path,
                        None => return Ok(false),
                    }
                }
                Err(Unread::Refused(_)) => return Ok(false),
                Err(lost) => return Err(lost.into_error("a consistency proof")),
            }
        };
        Ok(verify_consistency(
            first,
            second,
            &first_root,
            &second_root,
            &path,
        ))
    }

    /// The whole board under `under`, a head the ballot box signed, kept only if its entries give
    /// that head's root (`voting/board/read/0.3`: a page is not evidence on its own).
    async fn board(&self, under: &Value) -> CliResult<Board> {
        const UNREADABLE: &str = "the ballot box's board could not be read whole";
        let (size, root) = head(under).ok_or("the board's head cannot be read")?;
        let mut board = Board::default();
        while (board.leaves.len() as u64) < size {
            let from = board.leaves.len() as u64;
            let page = self
                .ask(
                    READ,
                    json!({ "from": from, "limit": 1000, "treeSize": size }),
                )
                .await
                .map_err(|e| e.into_error("a page of its board"))?;
            let entries = page["payload"]["entries"].as_array().ok_or(UNREADABLE)?;
            if entries.is_empty() {
                return Err(UNREADABLE.into());
            }
            for e in entries {
                if e["index"].as_u64() != Some(board.leaves.len() as u64) {
                    return Err(UNREADABLE.into());
                }
                board.take(&e["entry"])?;
            }
        }
        if board.leaves.len() as u64 != size || root_of(&board.leaves) != root {
            return Err(format!(
                "{RED}{BOLD}BOARD MISMATCH{RESET}: the entries the ballot box gave are not those \
                 of the head it signed, so nothing on its board can be relied on. Raise it with \
                 the community."
            )
            .into());
        }
        Ok(board)
    }
}

/// A `BoardHead`'s size and root.
fn head(h: &Value) -> Option<(u64, [u8; 32])> {
    Some((
        h["treeSize"].as_u64()?,
        from_multibase(h["rootHash"].as_str()?).ok()?,
    ))
}

/// What a voter needs of a board, whose root has been checked.
#[derive(Default)]
struct Board {
    leaves: Vec<[u8; 32]>,
    /// Each `revealedCast` entry, by the committed entry it names: its own index, and itself.
    reveals: BTreeMap<u64, (u64, Value)>,
    /// Distinct tags among the casts.
    tags: HashSet<String>,
    /// The community's signed ticket count, as the entry carries it; more than one only where the
    /// ballot box put others there, of which the first few are looked at.
    counts: Vec<Value>,
    /// Whether the ballot box has ended voting on it: it takes no cast after this.
    closed: bool,
}

impl Board {
    fn take(&mut self, entry: &Value) -> CliResult {
        let at = self.leaves.len() as u64;
        self.leaves.push(entry_leaf(entry)?);
        match entry["kind"].as_str() {
            Some("committedCast") => {
                self.tags
                    .insert(entry["tag"].as_str().unwrap_or_default().into());
            }
            Some("encryptedCast") => {
                self.tags
                    .insert(entry["cast"]["tag"].as_str().unwrap_or_default().into());
            }
            Some("revealedCast") => {
                if let Some(leaf) = entry["leafIndex"].as_u64() {
                    self.reveals.entry(leaf).or_insert((at, entry.clone()));
                }
            }
            Some("ticketCount") if self.counts.len() < MAX_COUNTS => {
                self.counts.push(entry["request"].clone());
            }
            Some("closed" | "closedEarly") => self.closed = true,
            _ => {}
        }
        Ok(())
    }

    /// The inclusion of the entry at `leaf`, as `voting/board/inclusion` answers it; `None` if the
    /// board is too small to hold it.
    fn inclusion(&self, leaf: u64) -> Option<Value> {
        let index = usize::try_from(leaf).ok()?;
        let hash = self.leaves.get(index)?;
        let path: Vec<String> = inclusion_proof(&self.leaves, index)?
            .iter()
            .map(|s| vti_rooms::merkle::to_multibase(&s.sibling))
            .collect();
        Some(json!({
            "leafIndex": leaf,
            "treeSize": self.leaves.len(),
            "entryHash": vti_rooms::merkle::to_multibase(hash),
            "path": path,
        }))
    }

    /// Whether the entry a receipt's payload names is at the position it names.
    fn holds(&self, payload: &Value) -> bool {
        let leaf = payload["leafIndex"]
            .as_u64()
            .and_then(|i| usize::try_from(i).ok());
        let hash = payload["entryHash"]
            .as_str()
            .and_then(|h| from_multibase(h).ok());
        hash.is_some() && leaf.and_then(|i| self.leaves.get(i)) == hash.as_ref()
    }

    /// The reveal of the cast at `leaf`, with its audit path — worked out here from the board
    /// read whole, so the ballot box is not asked about this voter's leaf once more.
    fn reveal(&self, leaf: u64) -> CliResult<Option<(Value, Value)>> {
        let Some((at, entry)) = self.reveals.get(&leaf) else {
            return Ok(None);
        };
        let inclusion = self
            .inclusion(*at)
            .ok_or("the board's reveal is not on it")?;
        Ok(Some((entry.clone(), inclusion)))
    }
}

// ─── the receipt, and checking a vote (VTI-VOT-043, 053, 054, 061) ───────

/// What is wrong with a receipt the voter was just given, by what it says alone; the VTA checks
/// who signed it and that it is for this voter's cast.
pub(super) fn receipt_fault(
    receipt: &Value,
    ballot_box: &str,
    election_id: &str,
    open: bool,
) -> Option<&'static str> {
    let p = &receipt["payload"];
    if receipt["issuer"] != ballot_box {
        return Some("it is not from this election's ballot box");
    }
    if p["electionId"] != election_id || p["head"]["electionId"] != election_id {
        return Some("it is for another election");
    }
    match (p["leafIndex"].as_u64(), head(&p["head"])) {
        (Some(leaf), Some((size, _))) if leaf < size => {}
        _ => return Some("the head it carries does not cover your cast"),
    }
    if open && p["entry"]["kind"] != "committedCast" {
        return Some("it does not carry the board entry your cast was recorded as");
    }
    None
}

/// What was found of one cast.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Found {
    /// The ballot box has not published the board it is on yet.
    Pending,
    /// The head a deleted election's record keeps is too small to hold it, and is not known to be
    /// from after voting closed.
    OlderHead,
    /// The check could not be made ([`Cast::why`]).
    NotKnown,
    Included,
    Revealed,
    NotIncluded,
    RevealMismatch,
    NotRevealed,
    BoardChanged,
}

impl Found {
    fn is_fault(self) -> bool {
        matches!(
            self,
            Self::NotIncluded | Self::RevealMismatch | Self::NotRevealed | Self::BoardChanged
        )
    }

    fn word(self) -> &'static str {
        match self {
            Self::Pending => "notYetPublished",
            Self::OlderHead => "keptBoardTooOld",
            Self::NotKnown => "notKnown",
            Self::Included => "included",
            Self::Revealed => "revealed",
            Self::NotIncluded => "notIncluded",
            Self::RevealMismatch => "revealMismatch",
            Self::NotRevealed => "notRevealed",
            Self::BoardChanged => "boardChanged",
        }
    }
}

/// One receipt the VTA keeps, and what was found of its cast. What the board shows and whether the
/// receipt is verified are said apart: a ballot box can sign a receipt with a key it does not
/// publish, and that must not hide what it did with the ballot.
#[derive(Debug, PartialEq, Eq)]
struct Cast {
    leaf: u64,
    found: Found,
    /// The VTA could not verify the receipt: it is no evidence.
    unproven: bool,
    /// The board does not begin with the one the receipt names.
    changed: bool,
    /// What could not be checked, and why.
    why: Option<String>,
}

/// A head the ballot box signed, to look for casts under.
struct View<'a> {
    document: &'a Value,
    size: u64,
    /// It is from after voting ended: a cast that is not under it is missing.
    last: bool,
    /// Its entries, where they were read.
    board: Option<&'a Board>,
}

/// What `view` shows of the cast `receipt` is for; its reveal is `due` once the election is
/// disclosed. `unproven` is set to what the VTA says of the receipt.
#[allow(clippy::too_many_arguments)]
async fn look(
    client: &VtaClient,
    t: &VoteTarget<'_>,
    door: &Door<'_>,
    receipt: &Value,
    view: &View<'_>,
    due: bool,
    public: bool,
    unproven: &mut bool,
) -> CliResult<Cast> {
    let p = &receipt["payload"];
    let leaf = p["leafIndex"].as_u64().unwrap_or_default();
    let mut cast = Cast {
        leaf,
        found: Found::NotKnown,
        unproven: false,
        changed: false,
        why: None,
    };
    if public {
        let now = &view.document["payload"]["head"];
        match door.extends(&p["head"], now, view.board).await {
            Ok(extends) => cast.changed = !extends,
            Err(e) => cast.why = Some(e.to_string()),
        }
    }
    let due = due && view.board.is_some();
    let reveal = match view.board {
        Some(b) if due => b.reveal(leaf)?,
        _ => None,
    };
    let mut status = check(client, t, door, receipt, view, &reveal).await;
    if matches!(status, Ok((Found::NotIncluded, _))) {
        // Asked once more before the voter is told to raise it (receipt/0.2 item 3).
        status = check(client, t, door, receipt, view, &reveal).await;
    }
    match status {
        Ok((found, by_vta)) => (cast.found, *unproven) = (found, by_vta),
        Err(e) => {
            cast.why = Some(e.to_string());
            // That the entry the VTA took the receipt for is not revealed is there to see on the
            // board. Whether it is the cast the receipt answers, only the VTA can say.
            if due && reveal.is_none() && view.board.is_some_and(|b| b.holds(p)) {
                cast.found = Found::NotRevealed;
            }
        }
    }
    // That a ballot is not revealed shows on the board, whatever the receipt is worth.
    if cast.found == Found::Included && due {
        cast.found = Found::NotRevealed;
    }
    if cast.changed && !cast.found.is_fault() {
        cast.found = Found::BoardChanged;
    }
    Ok(cast)
}

impl Cast {
    /// What two heads show of one cast: the worse of the two, and what is known over what is not.
    fn with(self, other: Self) -> Self {
        let rank = |f: Found| match f {
            Found::NotRevealed => 0,
            Found::RevealMismatch => 1,
            Found::NotIncluded => 2,
            Found::BoardChanged => 3,
            Found::Revealed => 4,
            Found::Included => 5,
            Found::NotKnown | Found::Pending | Found::OlderHead => 6,
        };
        Self {
            leaf: self.leaf,
            found: std::cmp::min_by_key(self.found, other.found, |f| rank(*f)),
            unproven: self.unproven || other.unproven,
            changed: self.changed || other.changed,
            why: self.why.or(other.why),
        }
    }

    fn lines(&self, deleted: bool, reserve: bool) -> Vec<String> {
        let at = format!("(board entry {})", self.leaf);
        let changed = if self.unproven {
            format!(
                "{RED}{BOLD}BOARD CHANGED{RESET} {at}: the board does not begin with the one this \
                 receipt names. Your VTA could not verify the receipt, so this alone does not show \
                 which of the two is wrong"
            )
        } else {
            format!(
                "{RED}{BOLD}BOARD CHANGED{RESET} {at}: the ballot box cannot show that its board \
                 still begins with the one it signed when it took your cast."
            )
        };
        let mut lines = vec![match self.found {
            Found::Pending => format!(
                "{YELLOW}not published yet{RESET} {at}: the ballot box publishes at most once an \
                 hour, and has not published the board your vote is on. Check again after the \
                 next full hour"
            ),
            Found::OlderHead => format!(
                "{YELLOW}not known{RESET} {at}: the record of the deleted election ends before \
                 your vote"
            ),
            Found::NotKnown => format!("{YELLOW}{BOLD}NOT CHECKED{RESET} {at}"),
            Found::Included if deleted => format!(
                "{YELLOW}only partly checked{RESET} {at}: your vote is on the board as the \
                 community kept it before it deleted the election"
            ),
            Found::Included => format!("{GREEN}included{RESET} {at}: your vote is on the board"),
            Found::Revealed => format!(
                "{GREEN}revealed{RESET} {at}: the ballot box revealed exactly the ballot you cast"
            ),
            Found::NotIncluded if self.unproven => format!(
                "{RED}{BOLD}NOT INCLUDED{RESET} {at}: the entry on the board is not your vote"
            ),
            Found::NotIncluded => format!(
                "{RED}{BOLD}NOT INCLUDED{RESET} {at}: the ballot box took your vote and signed a \
                 receipt for it, but its board does not show it. YOUR VOTE IS NOT ON THE BOARD. If \
                 you voted more than once, it may have kept an earlier vote and dropped this one."
            ),
            Found::RevealMismatch => format!(
                "{RED}{BOLD}REVEAL MISMATCH{RESET} {at}: the ballot box revealed a different \
                 ballot from the one it gave you this receipt for. YOUR VOTE WAS NOT COUNTED AS \
                 YOU CAST IT. If you voted more than once, it may have kept an earlier vote and \
                 dropped this one."
            ),
            Found::NotRevealed if reserve => format!(
                "{RED}{BOLD}NOT REVEALED{RESET} {at}: the ballot box has not revealed your ballot on \
                 the board that could be read, and by what the community says of this election it is \
                 due. YOUR VOTE CANNOT BE COUNTED UNTIL IT IS REVEALED."
            ),
            Found::NotRevealed => format!(
                "{RED}{BOLD}NOT REVEALED{RESET} {at}: this election's casts are due to be \
                 revealed, and the ballot box has not revealed yours. YOUR VOTE CANNOT BE COUNTED \
                 UNTIL IT DOES."
            ),
            Found::BoardChanged => changed.clone(),
        }];
        if self.changed && self.found != Found::BoardChanged {
            lines.push(changed);
        }
        if self.unproven {
            lines.push(format!(
                "{YELLOW}{BOLD}RECEIPT NOT CHECKED{RESET} {at}: your VTA could not verify this \
                 receipt"
            ));
        }
        if let Some(why) = &self.why {
            lines.push(format!(
                "{YELLOW}not everything was checked{RESET} {at}: {why}"
            ));
        }
        lines
    }
}

/// The `ext` namespace the VTA keeps the shown crowd floor under, and says what it registered.
pub(super) const ELECTIONS_EXT: &str = "org.openvtc.elections";

/// Hold what the community shows now to what the VTA recorded when the ticket was taken: the
/// manifest's digest and, for an election that has one, the crowd floor. `kept` is the VTA's
/// answer to `vta/pcs/voter/receipts/list`; `shown` the community's, or a tombstone, which has the
/// digest alone. `false` where the VTA's record does not say enough to compare.
///
/// # Errors
/// Where the two differ: the election shown is not the one the member voted in.
pub(super) fn same_as_ticketed(
    kept: &Value,
    shown: &Value,
    rules: ElectionRules,
) -> Result<bool, String> {
    let recorded = &kept["ext"][ELECTIONS_EXT];
    let digest = recorded.get("manifestDigest");
    let floor = recorded.get("crowdFloor").and_then(Value::as_u64);
    let tombstone = shown.get("manifest").is_none();
    let differs = |what: &str| {
        Err(format!(
            "the community now shows another {what} for this election than when you took your \
             ticket: this is not the election you were shown. Nothing was cast or checked. Raise \
             it with the community"
        ))
    };
    if digest.is_some_and(|d| *d != shown["manifestDigest"]) {
        return differs("manifest");
    }
    if !tombstone && floor.is_some() && floor != rules.crowd_floor() {
        return differs("crowd floor");
    }
    let floor_compared = rules.is_earlier() || floor.is_some();
    Ok(digest.is_some() && !tombstone && floor_compared)
}

/// What a voter is told where [`same_as_ticketed`] had too little to compare.
pub(super) fn not_compared() -> String {
    format!(
        "{YELLOW}{BOLD}NOT CHECKED{RESET}{YELLOW}: whether the election shown now, its crowd floor \
         included, is as it was shown to you when you took your ticket. Your VTA has no complete \
         record of that{RESET}"
    )
}

/// The election as the community shows it, for [`verify`].
pub(super) struct Shown<'a> {
    pub answer: &'a Value,
    /// Read from its tombstone, which has no manifest: the board the election was opened on is
    /// deleted.
    pub deleted: bool,
    /// Whether it was held to what the ticket was taken for ([`same_as_ticketed`]).
    pub compared: bool,
    pub rules: ElectionRules,
    /// What the VTA says of the election the ticket was taken for, under [`ELECTIONS_EXT`].
    pub ticketed: &'a Value,
}

/// A head of the board, as it is told.
#[derive(Debug, PartialEq, Eq)]
struct ReadHead {
    size: u64,
    issued: String,
    /// From the community, which kept it; else from the ballot box.
    by_community: bool,
}

impl ReadHead {
    fn json(&self) -> Value {
        json!({
            "treeSize": self.size, "issuedAt": self.issued,
            "from": if self.by_community { "community" } else { "ballotBox" },
        })
    }
}

impl std::fmt::Display for ReadHead {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let from = match self.by_community {
            true => "kept by the community",
            false => "given by the ballot box",
        };
        write!(f, "{} entries, signed {}, {from}", self.size, self.issued)
    }
}

/// What [`examine`] found.
pub(super) struct Report {
    size: u64,
    /// The ballot box's board is not the one the community kept a head of.
    changed: bool,
    /// The community deleted the election, so there is no manifest: neither the reveal nor that
    /// the board only grew since each cast was checked.
    deleted: bool,
    /// The election was held to what the ticket was taken for.
    compared: bool,
    /// The ballot box's own board was held against the heads it signed before.
    history_checked: bool,
    /// What could not be checked for any cast.
    whys: Vec<String>,
    /// The ballot box did not give its newest board, or its record of the election is not the
    /// community's: that a reveal is due is then said by the community and the board that was read.
    reserve: bool,
    /// The ballot box's record is of another election than the community's, or of another crowd
    /// floor: which of them is wrong is not known.
    disputed: bool,
    /// The ballot box's newest board was read, or nothing told here hangs on it.
    whole: bool,
    /// The head whose board was read, and the newest one the ballot box is known to have signed,
    /// where they are not of the same board.
    older: Option<(ReadHead, ReadHead)>,
    outcome: Option<Outcome>,
    found: Vec<Cast>,
    /// Voting closed on an open election with a private board: its reveal is not the voter's to
    /// check.
    reveal_unread: bool,
    /// Whether a receipt that is not verified stays so ([`super::elections::settled`]).
    settled: bool,
    /// When the ballot box signed the head checked against.
    issued: String,
    /// Voting has closed, and the head checked against is not known to be from after it.
    before_close: bool,
    /// The board commits to each cast, and this voter could check its reveal.
    commits: bool,
}

/// [`examine`], told to the voter.
///
/// # Errors
/// If anything does not check, for a non-zero exit code; and where the check could not be made.
pub(super) async fn verify(
    client: &VtaClient,
    t: &VoteTarget<'_>,
    door: &Door<'_>,
    shown: Shown<'_>,
    receipts: &[Value],
) -> CliResult {
    let small_group = shown.rules.small_group();
    let report = examine(client, t, door, shown, receipts).await?;
    if is_json_output() {
        print_json(&report.json(door.election_id, small_group))?;
    }
    for line in report.lines(small_group) {
        say(&line);
    }
    match report.fault(door, t.vtc_did) {
        Some(fault) => Err(fault.into()),
        None => Ok(()),
    }
}

/// Check every cast the VTA keeps a receipt for: that the board the ballot box signed with the
/// receipt is still the start of the one it publishes, that the cast is on it and, once the
/// election is disclosed, that what was revealed is what was cast.
///
/// On a public board the head is the ballot box's own latest, held against the newest the
/// community kept. A private board is closed to a voter, so the head is the community's, and the
/// reveal is for the community and the auditors to check. An election the community deleted has no
/// manifest left, so only the head it kept is checked, and the report says what was not.
///
/// Voting has closed once the manifest's `votingClosesAt` has passed or the board says so, whatever
/// the community says: a reveal it does not mention is still checked.
///
/// # Errors
/// Where the check could not be made.
async fn examine(
    client: &VtaClient,
    t: &VoteTarget<'_>,
    door: &Door<'_>,
    shown: Shown<'_>,
    receipts: &[Value],
) -> CliResult<Report> {
    let manifest = &shown.answer["manifest"];
    let state = shown.answer["state"].as_str().unwrap_or_default();
    if state == "cancelled" {
        return Err(
            "the election was cancelled: no cast in it is counted, and none is ever revealed"
                .into(),
        );
    }
    let mut closed = shown.deleted
        || matches!(state, "closed" | "tallied")
        || affinidi_time::parse_rfc3339(manifest["votingClosesAt"].as_str().unwrap_or_default())
            .is_ok_and(|closes| std::time::SystemTime::now() >= closes);
    let public = manifest["board"]["visibility"] == "public";
    let kept = shown.answer["checkpoints"]
        .as_array()
        .and_then(|c| c.last())
        .map(|c| c["document"].clone());
    // Before `votingClosesAt` only an early close ends voting, and only the board says it did.
    let may_have_closed = closed || manifest["allowEarlyClose"] == true;
    // What could not be checked. None of it keeps back what the board shows: a ballot box could
    // otherwise hide what it did with a ballot by refusing one answer.
    let mut whys = Vec::new();

    // 1. The heads the ballot box signed, the newest first, and the newest of their boards that can
    // be read whole.
    let mut changed = false;
    let mut history_checked = public;
    let mut reserve = false;
    let mut disputed = false;
    // Whether the ballot box gave its newest head, as far as anyone can see.
    let mut newest = true;
    let mut may_ask = true;
    let mut board = None;
    let mut older = None;
    let mut kept_head = None;
    let checkpoint = if public {
        let mut record = Ok(());
        if !shown.rules.is_earlier() {
            record = door
                .holds_to(&shown.answer["manifestDigest"], shown.rules)
                .await;
            // Only a whole board is worth reading then: it is not asked for by this voter's entry.
            if !may_have_closed {
                record?;
                record = Ok(());
            }
        }
        let own = match door.ask(HEAD, json!({})).await {
            Ok(latest) => sized_head(latest, "the ballot box", door).await,
            Err(e) => Err(e.into_error("the head of its board")),
        };
        let kept = match kept {
            Some(kept) => match sized_head(kept, "the community", door).await {
                Ok(kept) => Some(kept),
                Err(e) => {
                    history_checked = false;
                    whys.push(e.to_string());
                    None
                }
            },
            None => None,
        };
        let mut heads: Vec<(u64, Value)> = Vec::new();
        match own {
            Ok(own) => heads.push(own),
            Err(e) if kept.is_none() => return Err(e),
            Err(e) => {
                history_checked = false;
                newest = false;
                whys.push(e.to_string());
            }
        }
        // The board the community kept shows more than a head from before it.
        let own = heads.first().cloned();
        kept_head = kept.as_ref().map(|(_, document)| document.clone());
        if let Some(kept) = &kept {
            let ahead = own.as_ref().is_some_and(|(size, _)| *size < kept.0);
            newest &= !ahead;
            let head = |h: &(u64, Value)| h.1["payload"]["head"].clone();
            if own.as_ref().map(head) != Some(head(kept)) {
                heads.insert(if ahead { 0 } else { heads.len() }, kept.clone());
            }
        }
        if may_have_closed {
            for (size, document) in &heads {
                match door.board(&document["payload"]["head"]).await {
                    Ok(b) => {
                        board = Some(b);
                        // Two heads of the same entries are of the same board.
                        let of = |d: &Value| head(&d["payload"]["head"]);
                        if of(document) != of(&heads[0].1) {
                            older = Some((*size, document.clone()));
                        }
                        break;
                    }
                    Err(e) => whys.push(e.to_string()),
                }
            }
        }
        if let Err(e) = record {
            if board.is_none() {
                return Err(e);
            }
            // Only a whole board is worth reading then: it is not asked for by this voter's entry.
            may_ask = false;
            reserve = true;
            disputed = e.is::<Differs>();
            whys.push(e.to_string());
        }
        let (size, document) = heads.swap_remove(0);
        if let (Some(own), Some(kept)) = (&own, &kept) {
            let (own_head, kept_head) = (&own.1["payload"]["head"], &kept.1["payload"]["head"]);
            // Worked out where the board read is the later of the two.
            let read = board
                .as_ref()
                .filter(|_| older.is_none() && size == own.0 && document == own.1);
            match door.extends(kept_head, own_head, read).await {
                Ok(extends) => changed = !extends,
                Err(e) => {
                    history_checked = false;
                    whys.push(format!(
                        "whether the board still begins with the one the community kept: {e}"
                    ));
                }
            }
        }
        document
    } else {
        kept.ok_or("the community has kept no head of this election's board yet: try again later")?
    };
    let now = &checkpoint["payload"]["head"];
    let (size, _) = head(now).ok_or("the board's head cannot be read")?;

    // 2. What may be disclosed by now, and the reveals.
    let open = manifest["secrecy"] == "open";
    // The community's count, which it states only once voting is over. An entry that is not the
    // community's is reported, and does not stand in for one that is.
    let mut issued = None;
    let mut miscounted = false;
    for request in board.iter().flat_map(|b| &b.counts) {
        match signed_count(request, door.community, door.election_id).await {
            Ok(n) => {
                issued = Some(n);
                break;
            }
            Err(e) => {
                miscounted = true;
                whys.push(e.to_string());
            }
        }
    }
    closed |= issued.is_some() || board.as_ref().is_some_and(|b| b.closed);
    let mut outcome = match (shown.rules.crowd_floor(), &board) {
        (Some(floor), Some(b)) if closed && (issued.is_some() || !miscounted) => {
            Some(Outcome::of(manifest, floor, issued, b.tags.len() as u64))
        }
        _ => None,
    };
    // A head from before the close may still grow, and a missing cast is then only not there yet.
    // The ballot box closes by its own clock, which may be behind the community's. With the
    // community's count on it, a board is from after the close, whatever date it has.
    // The record of a deleted election does not say when voting closed; the VTA may.
    let closes = if shown.deleted {
        shown.ticketed
    } else {
        manifest
    };
    let ended = issued.is_some() || board.as_ref().is_some_and(|b| b.closed);
    let last = closed && (ended || kept_after_close(now, closes));
    // The ballot box's newest board was read, or nothing told here hangs on it. If not, that a
    // count is not on the board that was read says nothing.
    let whole = !public || !may_have_closed || (newest && older.is_none() && board.is_some());
    if !whole {
        reserve = true;
        if outcome.is_none_or(|o| o == Outcome::AwaitingCount) {
            outcome = None;
            whys.push(
                "whether a result is due, and whether the ballot box revealed your ballots as you \
                 cast them, is not known: that is seen on its newest board alone, and the ballot \
                 box did not show that"
                    .into(),
            );
        }
    }
    // The newest head, and an older one whose board was read where the newest one's was not: what
    // either shows of a cast stands, since a board only grows.
    let read = board.as_ref();
    let mut views = Vec::new();
    if may_ask || older.is_none() {
        views.push(View {
            document: &checkpoint,
            size,
            last,
            board: read.filter(|_| older.is_none()),
        });
    }
    if let Some((size, document)) = &older {
        views.push(View {
            document,
            size: *size,
            last: closed && (ended || kept_after_close(&document["payload"]["head"], closes)),
            board: read,
        });
    }

    // 3. Each cast.
    let due = open && outcome == Some(Outcome::Disclosed);
    let unchecked = shown.ticketed["unchecked"].as_array();
    let mut found = Vec::new();
    for receipt in receipts {
        let p = &receipt["payload"];
        let leaf = p["leafIndex"]
            .as_u64()
            .ok_or("a receipt your VTA keeps names no board entry")?;
        let holds_it = p["head"]["treeSize"]
            .as_u64()
            .unwrap_or_default()
            .max(leaf + 1);
        let mut unproven = unchecked.is_some_and(|u| u.contains(receipt));
        let mut told: Option<Cast> = None;
        for view in &views {
            let on_newer = told.as_ref().is_some_and(|c| c.found == Found::Included);
            if view.size < holds_it && (!view.last || on_newer) {
                continue;
            }
            let cast = look(client, t, door, receipt, view, due, public, &mut unproven).await?;
            told = Some(match told {
                Some(before) => before.with(cast),
                None => cast,
            });
        }
        let mut cast = told.unwrap_or_else(|| {
            let (found, why) = match (shown.deleted, newest && may_ask) {
                (true, _) => (Found::OlderHead, None),
                (false, true) => (Found::Pending, None),
                (false, false) => (
                    Found::NotKnown,
                    Some(
                        "the ballot box did not show its newest board, and the one it showed ends \
                         before your vote"
                            .into(),
                    ),
                ),
            };
            Cast {
                leaf,
                found,
                unproven: false,
                changed: false,
                why,
            }
        });
        cast.unproven = unproven;
        found.push(cast);
    }

    // Two heads: the board that was read, and the newest one known.
    let of_community = |d: &Value| kept_head.as_ref() == Some(d);
    let older = older.map(|(older_size, document)| {
        let named = |size: u64, d: &Value| ReadHead {
            size,
            issued: plain(
                d["payload"]["head"]["issuedAt"]
                    .as_str()
                    .unwrap_or("no date"),
            ),
            by_community: of_community(d),
        };
        (named(older_size, &document), named(size, &checkpoint))
    });
    Ok(Report {
        size,
        changed,
        deleted: shown.deleted,
        compared: shown.compared,
        history_checked,
        whys,
        reserve,
        disputed,
        whole,
        older,
        outcome,
        found,
        reveal_unread: closed && open && !public,
        settled: super::elections::settled(shown.ticketed),
        issued: now["issuedAt"].as_str().unwrap_or_default().to_string(),
        before_close: closed && !last && !shown.deleted,
        commits: open && public,
    })
}

impl Report {
    /// What is said of one cast: of a deleted election never that it checked, only that it is on
    /// the board the community kept.
    fn word(&self, f: Found) -> &'static str {
        match f {
            Found::Included if self.deleted => "onKeptBoardOnly",
            f => f.word(),
        }
    }

    fn json(&self, election_id: &str, small_group: bool) -> Value {
        let mut answer = json!({
            "electionId": election_id,
            "treeSize": self.size,
            "deleted": self.deleted,
            "smallGroup": small_group,
            "boardConsistent": self.history_checked.then_some(!self.changed),
            "receipts": self.found.iter().map(|c| {
                let mut said = json!({
                    "leafIndex": c.leaf, "status": self.word(c.found),
                    "receiptChecked": !c.unproven,
                });
                if c.changed {
                    said["boardChanged"] = json!(true);
                }
                if let Some(why) = &c.why {
                    said["notChecked"] = json!(why);
                }
                said
            }).collect::<Vec<_>>(),
        });
        let unchecked: &[&str] = match (self.deleted, self.compared) {
            (true, _) => &["reveal", "boardHistory"],
            (false, false) => &["electionAsShown"],
            (false, true) => &[],
        };
        if !unchecked.is_empty() {
            answer["notChecked"] = json!(unchecked);
        }
        if !self.whys.is_empty() {
            answer["problems"] = json!(self.whys);
        }
        if let Some((read, newest)) = &self.older {
            answer["boardRead"] = read.json();
            answer["newestBoard"] = newest.json();
        }
        if let Some(o) = self.outcome {
            answer["outcome"] = json!(o.word());
        }
        answer
    }

    fn lines(&self, small_group: bool) -> Vec<String> {
        let mut lines = Vec::new();
        if let Some((read, newest)) = &self.older {
            lines.push(format!(
                "{RED}{BOLD}NOT THE NEWEST BOARD{RESET}: the ballot box showed only an older board \
                 ({read}), and not its newest ({newest}). What the newest shows can't be told"
            ));
        }
        if small_group {
            lines.push(format!("{BOLD}small group vote{RESET}"));
        }
        // A ballot that was not revealed first, then whatever else did not check.
        let mut casts: Vec<&Cast> = self.found.iter().collect();
        casts.sort_by_key(|c| match c.found {
            Found::NotRevealed => 0,
            f if f.is_fault() => 1,
            _ => 2,
        });
        lines.extend(
            casts
                .iter()
                .flat_map(|c| c.lines(self.deleted, self.reserve)),
        );
        if self.changed {
            lines.push(format!(
                "{RED}{BOLD}BOARD CHANGED{RESET}: the ballot box cannot show that its board still \
                 begins with the one the community kept"
            ));
        }
        lines.extend(
            self.whys
                .iter()
                .map(|why| format!("{YELLOW}{BOLD}NOT CHECKED{RESET}{YELLOW}: {why}{RESET}")),
        );
        if self.deleted {
            lines.push(format!(
                "{YELLOW}{BOLD}NOT CHECKED{RESET}{YELLOW}: whether the ballot box revealed the \
                 ballot you cast, and whether its board changed after it took your vote. The \
                 community deleted this election and keeps no manifest of it, and neither can be \
                 checked without one{RESET}"
            ));
        }
        if !self.deleted && !self.compared {
            lines.push(not_compared());
        }
        // Until it is revealed, a commitment does not say which cast it is of (receipt/0.2).
        if self.commits && self.whole && self.found.iter().any(|c| c.found == Found::Included) {
            lines.push(if self.outcome.is_some_and(Outcome::withheld_for_good) {
                format!(
                    "{DIM}no ballot of this election is ever revealed, so nobody can check that \
                     the one on the board is as you cast it{RESET}"
                )
            } else {
                format!(
                    "{DIM}the board shows that you voted, not yet what: check again once the \
                     ballots are revealed, to see that yours is the one you cast last{RESET}"
                )
            });
        }
        if let Some(why) = self.outcome.and_then(Outcome::why) {
            lines.push(format!("{YELLOW}{why}{RESET}"));
        }
        if self.reveal_unread {
            lines.push(format!(
                "{DIM}only the community and its auditors may read this board: whether your \
                 ballot was revealed as you cast it is theirs to check, not yours{RESET}"
            ));
        }
        if self.before_close {
            lines.push(format!(
                "{YELLOW}this was checked against a board from before voting closed: check again in \
                 a little while, and if it stays so, raise it with the community{RESET}"
            ));
        }
        lines
    }

    /// What the command fails with, if anything did not check.
    fn fault(&self, door: &Door<'_>, community: &str) -> Option<String> {
        let count = |of: &dyn Fn(&Cast) -> bool| self.found.iter().filter(|c| of(c)).count();
        let (id, ballot_box) = (door.election_id, plain(door.ballot_box));
        let mut said = Vec::new();
        // Where the two do not agree on the election, the ballot box may rightly keep back a reveal.
        let excused = |c: &Cast| self.disputed && c.found == Found::NotRevealed;
        let faults = count(&|c| !c.unproven && c.found.is_fault() && !excused(c));
        // Said once: with what the ballot box did not keep its word in, if there is any of that.
        let raise = if faults > 0 || self.changed {
            String::new()
        } else {
            format!(" Raise it with the community {} now.", plain(community))
        };

        // What the ballot box did with a ballot comes first, whatever the receipt is worth.
        let unrevealed = count(&|c| c.found == Found::NotRevealed);
        if unrevealed > 0 {
            said.push(format!(
                "the ballot box {ballot_box} has not revealed {unrevealed} of your ballots in \
                 {id}, though {}its ballots are due to be revealed: a ballot that is not revealed \
                 is not counted. The board it signed shows this.{}{raise}",
                if self.reserve {
                    "by what the community says "
                } else {
                    ""
                },
                if self.disputed {
                    " The two do not agree on this election, and which of them is wrong is not \
                     known."
                } else {
                    ""
                },
            ));
        }
        let mismatched = count(&|c| c.unproven && c.found == Found::RevealMismatch);
        if mismatched > 0 {
            said.push(format!(
                "the ballot box {ballot_box} revealed {mismatched} of your ballots in {id} \
                 differently from how you cast them.{raise}"
            ));
        }
        if faults > 0 || self.changed {
            let mut what = Vec::new();
            if faults > 0 {
                what.push(format!("{faults} of your casts in {id} did not check"));
            }
            if self.changed {
                what.push("its board is not the one it showed the community".into());
            }
            said.push(format!(
                "the ballot box {ballot_box} did not keep its word: {}.{} Raise it with the \
                 community {} now.",
                what.join(", and "),
                if faults > 0 {
                    " Your VTA keeps the receipts as evidence."
                } else {
                    ""
                },
                plain(community),
            ));
        }

        // A receipt still unchecked while the board is not out yet is only told, not failed for.
        let failing = |c: &Cast| c.unproven && (c.found != Found::Pending || self.settled);
        if self.found.iter().any(failing) {
            said.push(format!(
                "your VTA could not verify {} of your receipts in {id}, and {} of those votes are \
                 not on the board. {}",
                count(&failing),
                count(&|c| c.unproven && c.found == Found::NotIncluded),
                if self.settled {
                    super::elections::UNPROVEN
                } else {
                    super::elections::NOT_YET
                }
            ));
        }
        let mut whys: Vec<&String> = Vec::new();
        let of_casts = self.found.iter().filter_map(|c| c.why.as_ref());
        for why in of_casts.chain(&self.whys) {
            if !whys.contains(&why) {
                whys.push(why);
            }
        }
        said.extend(
            whys.into_iter()
                .map(|why| format!("not everything could be checked: {why}")),
        );
        if count(&|c| c.found == Found::OlderHead) > 0 {
            said.push(format!(
                "The newest head in the record of the deleted election, of {}, is from before one \
                 of your casts. This does not show that the ballot box left it out. Ask the \
                 community {} for the head from the close.",
                plain(&self.issued),
                plain(community)
            ));
        }
        (!said.is_empty()).then(|| said.join("\n\n"))
    }
}

/// Whether the community's head dates from after voting closed.
fn kept_after_close(head: &Value, manifest: &Value) -> bool {
    let at = |v: &Value| affinidi_time::parse_rfc3339(v.as_str()?).ok();
    matches!(
        (at(&head["issuedAt"]), at(&manifest["votingClosesAt"])),
        (Some(at), Some(closes)) if at >= closes
    )
}

/// Have the VTA check one receipt against the head of `view` and, where there is one, the reveal
/// (`vta/pcs/voter/receipt/0.2`), with an inclusion proof: worked out from the board where that
/// was read whole, so that the ballot box can neither refuse it nor see which entry is asked about,
/// and fetched from it otherwise. What was found, and whether the VTA could not verify the receipt.
async fn check(
    client: &VtaClient,
    t: &VoteTarget<'_>,
    door: &Door<'_>,
    receipt: &Value,
    view: &View<'_>,
    reveal: &Option<(Value, Value)>,
) -> CliResult<(Found, bool)> {
    let leaf = receipt["payload"]["leafIndex"].as_u64();
    let (checkpoint, size) = (view.document, view.size);
    let proof = match view.board.zip(leaf).and_then(|(b, leaf)| b.inclusion(leaf)) {
        Some(proof) => proof,
        None => inclusion(&door.url, door.ballot_box, t.vtc_did, receipt, size).await?,
    };
    let mut req = json!({
        "contextId": t.context, "community": t.vtc_did, "electionId": door.election_id,
        "receipt": receipt, "checkpoint": checkpoint, "inclusion": proof,
    });
    if let Some(entry) = receipt["payload"].get("entry") {
        req["entry"] = entry.clone();
    }
    if let Some((entry, inclusion)) = reveal {
        req["reveal"] = entry.clone();
        req["revealInclusion"] = inclusion.clone();
    }
    let answer = client.pcs_voter_receipt_0_2_json(req).await;
    const UNSAID: &str = "your VTA did not say whether your cast is on the board";
    if let Err(e) = &answer
        && super::elections::of_unproven(e, "onBoard").is_some()
    {
        // The head and what the VTA built decide this, not the receipt.
        let status = e.rejection_details().map(|d| &d[ELECTIONS_EXT]["status"]);
        return Ok((status.and_then(found_of).ok_or(UNSAID)?, true));
    }
    let answer = answer.map_err(|e| {
        let text = e.to_string();
        if text.contains("evidenceInvalid") || text.contains("receiptInvalid") {
            format!(
                "your VTA could not use the proof the ballot box gave ({text}). That does not show \
                 your vote is missing, and does not show it is there: check again, and raise it \
                 with the community if it goes on"
            )
        } else {
            text
        }
    })?;
    Ok((found_of(&answer["status"]).ok_or(UNSAID)?, false))
}

/// The VTA's `status` of a cast held against a head.
fn found_of(status: &Value) -> Option<Found> {
    Some(match status.as_str()? {
        "included" => Found::Included,
        "revealed" => Found::Revealed,
        "notIncluded" => Found::NotIncluded,
        "revealMismatch" => Found::RevealMismatch,
        _ => return None,
    })
}

#[cfg(test)]
#[path = "elections_0_5_tests.rs"]
mod tests;
