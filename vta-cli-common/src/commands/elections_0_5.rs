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
            Self::AwaitingCount => "NO RESULT YET: the community has not stated how many tickets \
                                    it issued. Nothing is disclosed until it does."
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
            Err(format!(
                "the community and the ballot box do not agree on {what}, so nothing the \
                 community says of this election can be relied on. Raise it with the community"
            )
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
    async fn extends(&self, earlier: &Value, later: &Value) -> CliResult<bool> {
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
    /// The community's signed ticket count, as the entry carries it.
    count: Option<Value>,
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
            Some("ticketCount") if self.count.is_none() => {
                self.count = Some(entry["request"].clone());
            }
            Some("closed" | "closedEarly") => self.closed = true,
            _ => {}
        }
        Ok(())
    }

    /// The reveal of the cast at `leaf`, with its audit path — worked out here from the board
    /// read whole, so the ballot box is not asked about this voter's leaf once more.
    fn reveal(&self, leaf: u64) -> CliResult<Option<(Value, Value)>> {
        let Some((at, entry)) = self.reveals.get(&leaf) else {
            return Ok(None);
        };
        let index = usize::try_from(*at)?;
        let path: Vec<String> = inclusion_proof(&self.leaves, index)
            .unwrap_or_default()
            .iter()
            .map(|s| vti_rooms::merkle::to_multibase(&s.sibling))
            .collect();
        let inclusion = json!({
            "leafIndex": at,
            "treeSize": self.leaves.len(),
            "entryHash": vti_rooms::merkle::to_multibase(&self.leaves[index]),
            "path": path,
        });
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
    Included,
    Revealed,
    NotIncluded,
    RevealMismatch,
    NotRevealed,
    BoardChanged,
}

impl Found {
    fn is_fault(self) -> bool {
        !matches!(
            self,
            Self::Pending | Self::OlderHead | Self::Included | Self::Revealed
        )
    }

    fn word(self) -> &'static str {
        match self {
            Self::Pending => "notYetPublished",
            Self::OlderHead => "keptBoardTooOld",
            Self::Included => "included",
            Self::Revealed => "revealed",
            Self::NotIncluded => "notIncluded",
            Self::RevealMismatch => "revealMismatch",
            Self::NotRevealed => "notRevealed",
            Self::BoardChanged => "boardChanged",
        }
    }

    fn line(self, leaf: u64) -> String {
        let at = format!("(board entry {leaf})");
        match self {
            Self::Pending => format!(
                "{YELLOW}not published yet{RESET} {at}: the ballot box publishes at most once an \
                 hour, and has not published the board your vote is on. Check again after the \
                 next full hour"
            ),
            Self::OlderHead => format!(
                "{YELLOW}not known{RESET} {at}: the record of the deleted election ends before \
                 your vote"
            ),
            Self::Included => format!("{GREEN}included{RESET} {at}: your vote is on the board"),
            Self::Revealed => format!(
                "{GREEN}revealed{RESET} {at}: the ballot box revealed exactly the ballot you cast"
            ),
            Self::NotIncluded => format!(
                "{RED}{BOLD}NOT INCLUDED{RESET} {at}: the ballot box took your vote and signed a \
                 receipt for it, but its board does not show it. YOUR VOTE IS NOT ON THE BOARD. If \
                 you voted more than once, it may have kept an earlier vote and dropped this one."
            ),
            Self::RevealMismatch => format!(
                "{RED}{BOLD}REVEAL MISMATCH{RESET} {at}: the ballot box revealed a different \
                 ballot from the one it gave you this receipt for. YOUR VOTE WAS NOT COUNTED AS \
                 YOU CAST IT. If you voted more than once, it may have kept an earlier vote and \
                 dropped this one."
            ),
            Self::NotRevealed => format!(
                "{RED}{BOLD}NOT REVEALED{RESET} {at}: this election's casts are due to be \
                 revealed, and the ballot box has not revealed yours. YOUR VOTE CANNOT BE COUNTED \
                 UNTIL IT DOES."
            ),
            Self::BoardChanged => format!(
                "{RED}{BOLD}BOARD CHANGED{RESET} {at}: the ballot box cannot show that its board \
                 still begins with the one it signed when it took your cast."
            ),
        }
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
    outcome: Option<Outcome>,
    found: Vec<(u64, Found)>,
    /// Voting closed on an open election with a private board: its reveal is not the voter's to
    /// check.
    reveal_unread: bool,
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

    // 1. The head to check against.
    let mut changed = false;
    let checkpoint = if public {
        if !shown.rules.is_earlier() {
            door.holds_to(&shown.answer["manifestDigest"], shown.rules)
                .await?;
        }
        let latest = door
            .ask(HEAD, json!({}))
            .await
            .map_err(|e| e.into_error("the head of its board"))?;
        let now = signed_head(&latest, "the ballot box", door).await?;
        if let Some(kept) = &kept {
            let kept = signed_head(kept, "the community", door).await?;
            changed = !door.extends(kept, now).await?;
        }
        latest
    } else {
        kept.ok_or("the community has kept no head of this election's board yet: try again later")?
    };
    let now = &checkpoint["payload"]["head"];
    let (size, _) = head(now).ok_or("the board's head cannot be read")?;

    // 2. What may be disclosed by now, and the reveals.
    let open = manifest["secrecy"] == "open";
    let floor = shown.rules.crowd_floor();
    // Before `votingClosesAt` only an early close ends voting, and only the board says it did.
    let may_have_closed = closed || manifest["allowEarlyClose"] == true;
    let mut board = match may_have_closed && public {
        true => Some(door.board(now).await?),
        false => None,
    };
    closed |= board.as_ref().is_some_and(|b| b.closed);
    if !closed {
        board = None;
    }
    // A head from before the close may still grow, and a missing cast is then only not there yet.
    // The ballot box closes by its own clock, which may be behind the community's.
    // Nor does the record of a deleted election say when voting closed.
    let last =
        closed && (kept_after_close(now, manifest) || board.as_ref().is_some_and(|b| b.closed));
    let outcome = match (floor, &board) {
        (Some(floor), Some(b)) => {
            let issued = match &b.count {
                Some(request) => {
                    Some(signed_count(request, door.community, door.election_id).await?)
                }
                None => None,
            };
            Some(Outcome::of(manifest, floor, issued, b.tags.len() as u64))
        }
        _ => None,
    };

    // 3. Each cast.
    let mut found = Vec::new();
    for receipt in receipts {
        let p = &receipt["payload"];
        let leaf = p["leafIndex"]
            .as_u64()
            .ok_or("a receipt your VTA keeps names no board entry")?;
        let signed = &p["head"];
        let signed_size = signed["treeSize"].as_u64().unwrap_or_default();
        if !last && size < signed_size.max(leaf + 1) {
            let why = match shown.deleted {
                true => Found::OlderHead,
                false => Found::Pending,
            };
            found.push((leaf, why));
            continue;
        }
        if public && !door.extends(signed, now).await? {
            found.push((leaf, Found::BoardChanged));
            continue;
        }
        let reveal = match (&board, outcome) {
            (Some(b), Some(Outcome::Disclosed)) => b.reveal(leaf)?,
            _ => None,
        };
        let mut status = check(client, t, door, receipt, &checkpoint, size, &reveal).await?;
        if status == Found::NotIncluded {
            // Asked once more before the voter is told to raise it (receipt/0.2 item 3).
            status = check(client, t, door, receipt, &checkpoint, size, &reveal).await?;
        }
        if status == Found::Included && outcome == Some(Outcome::Disclosed) && open {
            status = Found::NotRevealed;
        }
        found.push((leaf, status));
    }

    Ok(Report {
        size,
        changed,
        deleted: shown.deleted,
        compared: shown.compared,
        history_checked: public,
        outcome,
        found,
        reveal_unread: closed && open && !public,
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
            "receipts": self.found.iter().map(|(leaf, f)| json!({
                "leafIndex": leaf, "status": self.word(*f),
            })).collect::<Vec<_>>(),
        });
        let unchecked: &[&str] = match (self.deleted, self.compared) {
            (true, _) => &["reveal", "boardHistory"],
            (false, false) => &["electionAsShown"],
            (false, true) => &[],
        };
        if !unchecked.is_empty() {
            answer["notChecked"] = json!(unchecked);
        }
        if let Some(o) = self.outcome {
            answer["outcome"] = json!(o.word());
        }
        answer
    }

    fn lines(&self, small_group: bool) -> Vec<String> {
        let mut lines = Vec::new();
        if small_group {
            lines.push(format!("{BOLD}small group vote{RESET}"));
        }
        if self.changed {
            lines.push(format!(
                "{RED}{BOLD}BOARD CHANGED{RESET}: the ballot box cannot show that its board still \
                 begins with the one the community kept"
            ));
        }
        lines.extend(self.found.iter().map(|(leaf, f)| match f {
            Found::Included if self.deleted => format!(
                "{YELLOW}only partly checked{RESET} (board entry {leaf}): your vote is on the \
                 board as the community kept it before it deleted the election"
            ),
            f => f.line(*leaf),
        }));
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
        if self.commits && self.found.iter().any(|(_, f)| *f == Found::Included) {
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
                 a little while{RESET}"
            ));
        }
        lines
    }

    /// What the command fails with, if anything did not check.
    fn fault(&self, door: &Door<'_>, community: &str) -> Option<String> {
        let faults = self.found.iter().filter(|(_, f)| f.is_fault()).count();
        if faults == 0 && !self.changed {
            return self.found.iter().any(|(_, f)| *f == Found::OlderHead).then(|| {
                format!(
                    "The newest head in the record of the deleted election, of {}, is from before \
                     one of your casts. This does not show that the ballot box left it out. Ask \
                     the community {} for the head from the close.",
                    plain(&self.issued),
                    plain(community)
                )
            });
        }
        Some(format!(
            "the ballot box {} did not keep its word: {}. Your VTA keeps the receipts as \
             evidence. Raise it with the community {} now.",
            plain(door.ballot_box),
            if faults > 0 {
                format!(
                    "{faults} of your casts in {} did not check",
                    door.election_id
                )
            } else {
                "its board is not the one it showed the community".to_string()
            },
            plain(community),
        ))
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

/// Have the VTA check one receipt against `checkpoint` and, where there is one, the reveal
/// (`vta/pcs/voter/receipt/0.2`), with an inclusion proof fetched for it.
async fn check(
    client: &VtaClient,
    t: &VoteTarget<'_>,
    door: &Door<'_>,
    receipt: &Value,
    checkpoint: &Value,
    size: u64,
    reveal: &Option<(Value, Value)>,
) -> CliResult<Found> {
    let proof = inclusion(&door.url, door.ballot_box, t.vtc_did, receipt, size).await?;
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
    let answer = client.pcs_voter_receipt_0_2_json(req).await.map_err(|e| {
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
    match answer["status"].as_str() {
        Some("included") => Ok(Found::Included),
        Some("revealed") => Ok(Found::Revealed),
        Some("notIncluded") => Ok(Found::NotIncluded),
        Some("revealMismatch") => Ok(Found::RevealMismatch),
        _ => Err("your VTA did not say whether your cast is on the board".into()),
    }
}

#[cfg(test)]
#[path = "elections_0_5_tests.rs"]
mod tests;
