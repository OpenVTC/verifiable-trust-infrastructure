//! Re-verify a whole board, as a community certifying its result or any auditor would
//! (VTI-VOT-070 – 073): no secret, only the community's published voting key, the manifest and
//! the board's entries as the ballot box served them.
//!
//! In order, each failure naming where it was found:
//!
//! 1. The entries hash to the head's root at its size (RFC 9162).
//! 2. The board is consistent with every checkpoint kept while it was open: the root of its
//!    first `treeSize` entries is the checkpoint's. Having every entry, this is the root itself
//!    rather than a consistency proof, which is the stronger check.
//! 3. Every cast would have been admitted: its ballot names this election and manifest and
//!    answers as the manifest admits, its attestation is of this election's class, and it
//!    verifies for this election's point with the ballot bound in. On an encrypted board, every
//!    step of the trustees' ceremony before it is the named trustee's signed request, its proof
//!    vouched for by the caller ([`ProvenRequests`], CONVENTIONS §9.6), and the key a cast is
//!    checked under is the one those steps form.
//! 4. Every tag counts once: under `refuse`, no tag twice; under `replace`, a later cast under a
//!    tag is followed by a `replaced` entry naming the two, and only the last counts.
//! 5. The result is the board's: recomputed from the counted ballots, it equals the published
//!    one, whose head is a prefix of the verified board.
//! 6. No more ballots than tickets (VTI-VOT-072).
//!
//! # Elections registered under `voting/election/register/0.5`
//!
//! Such an election's board commits to the casts of an open election and reveals them once it may
//! be disclosed, and may end with nothing disclosed at all (CONVENTIONS §10.2, §10.3). The checks
//! above hold for it too, a revealed cast standing where its committed one does, and before them:
//!
//! - Every entry is of a kind such a board holds, where its order allows it.
//! - The board holds one ticket count after its closing entry, proven to be the community's own
//!   for this election and manifest, and no smaller than the number of tags on the board.
//! - Nothing is disclosed before that count, below the crowd floor or below the text threshold.
//! - Every committed cast is revealed, in board order, and opens its commitment.
//!
//! An election without a result is not a failure if it disclosed nothing: [`outcome`] says which
//! of its ends it came to. [`audit`] is for whoever certifies, and succeeds for a result alone.
//!
//! # What the ballot box must not be the source of
//!
//! The board is the ballot box's, and so is what it says of it. An audit is worth no more than what
//! it holds the board to, so these come from elsewhere:
//!
//! | [`Evidence`] | From |
//! |---|---|
//! | `manifest`, `rules` | The community, as it registered the election. **The crowd floor is not on the board**: a floor taken from the ballot box is one a dishonest box chose. |
//! | `params` | The community's published voting key. |
//! | `checkpoints` | The auditor's own reads while voting was open, and receipts voters kept. Without any, a board rewritten before `head` was signed passes. |
//! | `tickets_issued` | The community's issuance record (VTI-VOT-072), never the count on the board. |
//! | `proven` | The auditor's own check of each proof against the signer's DID document. |
//!
//! `head` is the ballot box's own statement: the caller verifies its signature.
//!
//! What no audit shows: that a cast the box refused, or never entered, was missing (a voter's
//! receipt shows that), or, where nothing was revealed, that a committed cast is one at all.

use std::collections::HashMap;

use serde_json::Value;
use sha2::{Digest, Sha256};
use vti_specs::voting::{
    ballot::cast::v0_1 as cast,
    election::register::v0_4::{Manifest, Revote},
};

use crate::{
    ballot_box::{BallotBox, MemoryNullifiers, Revote as BoxRevote},
    board::{Board, Hash},
    disclosure::Withheld,
    election::{Election, ElectionId},
    rule_set::{self, RuleSet},
    rules::{self, digest_from_multibase},
    scheme::VotingParams,
    steps::ProvenRequests,
    tally,
    voter::Cast,
};

/// What a certification found wrong.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum AuditFailure {
    /// The entries do not hash to the head's root.
    #[error("the entries do not hash to the head's root")]
    RootMismatch,
    /// The board is not an extension of a checkpoint kept earlier.
    #[error("the board is not consistent with the checkpoint at tree size {tree_size}")]
    CheckpointInconsistent { tree_size: u64 },
    /// A cast would not have been admitted.
    #[error("the cast at index {index} would not have been admitted: {reason}")]
    CastInvalid { index: u64, reason: String },
    /// A tag counted twice where the manifest refuses a revote.
    #[error("the tag at index {index} is already on the board")]
    TagRepeated { index: u64 },
    /// A replacement that does not follow the manifest's revote rule.
    #[error("the replacement at index {index} is not valid: {reason}")]
    ReplacementInvalid { index: u64, reason: String },
    /// The published result is not the one the counted ballots give.
    #[error("the published result is not the board's: {0}")]
    ResultMismatch(String),
    /// More ballots counted than tickets issued.
    #[error("{counted} ballots counted, but only {issued} tickets were issued")]
    CountExceedsTickets { counted: u64, issued: u64 },
    /// The manifest, the parameters or an entry could not be read.
    #[error("{0}")]
    Unreadable(String),
    /// A trustee step on an encrypted board does not hold (CONVENTIONS §9.6 – 9.7).
    #[error("the trustee entry at index {index} does not hold: {reason}")]
    CeremonyInvalid { index: u64, reason: String },
    /// The board is not the election's lifecycle in order (CONVENTIONS §3.9).
    #[error("the entry at index {index} is out of the election's order: {reason}")]
    OrderInvalid { index: u64, reason: String },
    /// A committed cast is not revealed on a board that may be disclosed (VTI-VOT-061).
    #[error("the committed cast at index {index} is not revealed")]
    CommitmentUnrevealed { index: u64 },
    /// What reveals a committed cast does not open its commitment (VTI-VOT-061).
    #[error("the committed cast at index {index} is not the one revealed: {reason}")]
    CommitmentMismatch { index: u64, reason: String },
    /// The board discloses the election without the community's own ticket count of at least the
    /// crowd floor, or holds a count that is not one (VTI-VOT-066). `index` is the count's, where
    /// there is one. **Nothing of the election may be passed on.**
    #[error("the community's ticket count does not hold: {reason}")]
    TicketCountInvalid { index: Option<u64>, reason: String },
    /// The entry at `index` discloses ballots with written answers though too few were cast
    /// (VTI-VOT-065). **Nothing of the election may be passed on.**
    #[error(
        "the entry at index {index} discloses ballots under {tags} tags, below the text release \
         threshold of {threshold}"
    )]
    TextThresholdUnmet {
        index: u64,
        tags: u64,
        threshold: u64,
    },
    /// The board holds, and has no result to certify. Only [`audit`] says so; [`outcome`] says
    /// where the election stands instead.
    #[error("the election has no result: {0}")]
    NotTallied(String),
}

/// A board head: its size and root.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HeadRef {
    pub tree_size: u64,
    pub root: Hash,
}

impl HeadRef {
    /// From a `BoardHead` as the wire carries it.
    ///
    /// # Errors
    /// [`AuditFailure::Unreadable`] for a head without a size or a decodable root.
    pub fn from_wire(head: &Value) -> Result<Self, AuditFailure> {
        let tree_size = head["treeSize"]
            .as_u64()
            .ok_or_else(|| AuditFailure::Unreadable("a head without treeSize".into()))?;
        let root = head["rootHash"]
            .as_str()
            .and_then(digest_from_multibase)
            .ok_or_else(|| AuditFailure::Unreadable("a head without a rootHash".into()))?;
        Ok(Self { tree_size, root })
    }
}

/// Everything a certification checks, as received. The module says which of it must not come from
/// the ballot box.
#[derive(Debug, Clone, Copy)]
pub struct Evidence<'a> {
    /// The rules the community registered the election under, its crowd floor among them
    /// ([`rule_set::CrowdRules::registered`]). From the auditor's own knowledge of the election: a
    /// board that keeps back its ticket count does not itself show which rules it is under.
    pub rules: RuleSet,
    /// The manifest as registered: under 0.5, whole or its projection.
    pub manifest: &'a Value,
    /// The community's published voting parameters.
    pub params: &'a VotingParams,
    /// Every entry under the head, in board order.
    pub entries: &'a [Value],
    /// The head the entries are read under.
    pub head: HeadRef,
    /// The heads kept while the board was open.
    pub checkpoints: &'a [HeadRef],
    /// The result the ballot box published (`ElectionResult`); `None` where it answered that the
    /// election has none.
    pub result: Option<&'a Value>,
    /// How many tickets the community's own record says it issued. `None` for an auditor that does
    /// not hold the record, which then takes the community's word for the crowd: only [`outcome`]
    /// accepts that. Never the count on the board, which this is what checks.
    pub tickets_issued: Option<u64>,
    /// The signers of the requests on the board, the trustees' and the community's, as the caller
    /// verified them. Empty for an open election registered before 0.5.
    pub proven: &'a ProvenRequests,
}

/// What a board that verified holds: the counted ballots and the result recomputed from them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    pub ballots_counted: u64,
    pub questions: Value,
}

/// Where an election stands on a board that holds, as of the head it was read under. Only
/// [`Self::Tallied`] is a result; the others are honest boards without one, on which nothing is
/// disclosed.
#[derive(Debug, Clone, PartialEq, Eq)]
#[must_use]
pub enum Outcome {
    /// The result is the board's.
    Tallied(Verified),
    /// Nothing of it is ever to be disclosed, and nothing is: too few tickets were issued, or too
    /// few ballots cast (VTI-VOT-065, VTI-VOT-066).
    WithheldForGood(Withheld),
    /// Closed, and the board holds no ticket count: the community has not stated one, or the
    /// ballot box is keeping it back. The auditor asks the community which.
    AwaitingCount,
    /// It may be disclosed, and its trustees have not finished decrypting it.
    AwaitingDecryption,
    /// An encrypted election whose trustees formed no key by `votingOpensAt`: nobody could cast in
    /// it, and there is nothing to decrypt. The community was to cancel it (CONVENTIONS §9.6).
    KeyNeverFormed,
    /// Cancelled before voting closed.
    Cancelled,
    /// Voting has not closed.
    NotClosed,
}

#[path = "audit_encrypted.rs"]
mod encrypted;
#[path = "audit_0_5.rs"]
mod under_0_5;

/// An election as the community registered it, read under its rules.
struct Registered {
    manifest: Manifest,
    digest: [u8; 32],
    election: Election,
    revote: BoxRevote,
}

impl Registered {
    fn read(rules: &RuleSet, manifest: &Value, community: &str) -> Result<Self, AuditFailure> {
        let unreadable = |err: rules::RuleError| AuditFailure::Unreadable(err.to_string());
        rules::require_current_manifest(manifest).map_err(unreadable)?;
        let typed: Manifest = match rules {
            RuleSet::Earlier => serde_json::from_value(manifest.clone())
                .map_err(|err| AuditFailure::Unreadable(format!("manifest: {err}")))?,
            RuleSet::V0_5(crowd) => {
                // Refused where the floor is not one this manifest admits, so that the rules of a
                // small group vote never pass for another election's (VTI-VOT-067).
                let (_, typed) = rule_set::check_registration(manifest, crowd.crowd_floor(), None)
                    .map_err(unreadable)?;
                if typed.community.as_str() != community {
                    return Err(AuditFailure::Unreadable(
                        "the manifest is another community's".into(),
                    ));
                }
                typed
            }
        };
        let digest = rule_set::election_digest(rules, manifest).map_err(unreadable)?;
        let election = ElectionId::new(typed.election_id.as_str())
            .and_then(|id| Election::new(community, id, digest))
            .map_err(|err| AuditFailure::Unreadable(err.to_string()))?;
        let revote = if typed.revote == Revote::Replace {
            BoxRevote::Replace
        } else {
            BoxRevote::Refuse
        };
        Ok(Self {
            manifest: typed,
            digest,
            election,
            revote,
        })
    }

    /// The check a ballot box admits a cast by.
    fn verifier(&self, params: &VotingParams) -> Result<BallotBox<MemoryNullifiers>, AuditFailure> {
        BallotBox::new(
            params,
            self.election.clone(),
            self.revote,
            MemoryNullifiers::default(),
        )
        .map_err(|err| AuditFailure::Unreadable(err.to_string()))
    }

    fn steps<'a>(&self, rules: &RuleSet, proven: &'a ProvenRequests) -> encrypted::Steps<'a> {
        encrypted::Steps {
            community: self.election.community().to_string(),
            ctx: self.election.trustee_context(),
            proven,
            strict: !rules.is_earlier(),
        }
    }
}

/// A cast in the clear at `index`, admitted as a ballot box must have admitted it (CONVENTIONS
/// §3.7): its tag and its ballot.
fn admit_cast(
    election: &Registered,
    verifier: &BallotBox<MemoryNullifiers>,
    index: u64,
    value: &Value,
) -> Result<(String, cast::Ballot), AuditFailure> {
    let invalid = |reason: String| AuditFailure::CastInvalid { index, reason };
    let wire: cast::Cast = serde_json::from_value(value.clone())
        .map_err(|err| invalid(format!("unreadable: {err}")))?;
    rules::check_ballot(&election.manifest, &election.digest, &wire.ballot)
        .map_err(|err| invalid(err.to_string()))?;
    let attestation = vti_vetting_pcs::scheme::dec(wire.attestation.as_str())
        .map_err(|err| invalid(format!("attestation: {err}")))?;
    let ballot = canonical(&value["ballot"])?;
    let tag = verifier
        .verify(&Cast { attestation }, &ballot)
        .map_err(|err| invalid(err.to_string()))?;
    if tag != wire.tag.as_str() {
        return Err(invalid("the tag is not the attestation's".into()));
    }
    Ok((tag, wire.ballot))
}

fn owed_failure(by: u64) -> AuditFailure {
    AuditFailure::ReplacementInvalid {
        index: by,
        reason: "a later cast under a counted tag is not followed by its replacement".into(),
    }
}

/// The `replaced` entry at `index` against the replacement the board owes: the tag, the earlier
/// cast and the later one.
fn check_replaced(
    index: u64,
    entry: &Value,
    owed: Option<(String, u64, u64)>,
) -> Result<(), AuditFailure> {
    let bad = |reason: &str| AuditFailure::ReplacementInvalid {
        index,
        reason: reason.into(),
    };
    let Some((tag, earlier, by)) = owed else {
        return Err(bad("no cast is waiting to be replaced"));
    };
    if entry["tag"].as_str() != Some(tag.as_str())
        || entry["replaces"].as_u64() != Some(earlier)
        || entry["by"].as_u64() != Some(by)
    {
        return Err(bad("it names other casts than the two under its tag"));
    }
    Ok(())
}

fn canonical(v: &Value) -> Result<Vec<u8>, AuditFailure> {
    serde_json_canonicalizer::to_vec(v)
        .map_err(|e| AuditFailure::Unreadable(format!("canonicalize: {e}")))
}

/// Certify a result: run every check, in the order the module lists.
///
/// # Errors
/// The first check that fails; [`AuditFailure::NotTallied`] where the board holds and has no
/// result; [`AuditFailure::Unreadable`] without the community's issuance record.
pub fn audit(e: Evidence<'_>) -> Result<Verified, AuditFailure> {
    if e.tickets_issued.is_none() {
        return Err(AuditFailure::Unreadable(
            "a certification needs the community's own record of the tickets it issued \
             (VTI-VOT-072)"
                .into(),
        ));
    }
    let none = |why: String| Err(AuditFailure::NotTallied(why));
    match outcome(e)? {
        Outcome::Tallied(verified) => Ok(verified),
        Outcome::WithheldForGood(why) => none(format!("it is withheld for good: {why}")),
        Outcome::AwaitingCount => none(Withheld::NoTicketCount.to_string()),
        Outcome::AwaitingDecryption => none("its trustees have not decrypted it".into()),
        Outcome::KeyNeverFormed => none("its trustees formed no key".into()),
        Outcome::Cancelled => none(Withheld::Cancelled.to_string()),
        Outcome::NotClosed => none(Withheld::NotClosed.to_string()),
    }
}

/// Run every check, and say where the election stands: for an auditor, or anyone the board admits.
/// An election registered before `voting/election/register/0.5` is held to have a result.
///
/// Without `tickets_issued` everything else is checked, and the crowd is as large as the community
/// states and no larger than it says.
///
/// # Errors
/// The first check that fails. Never for an election that ended, or stands, without a result and
/// disclosed nothing.
pub fn outcome(e: Evidence<'_>) -> Result<Outcome, AuditFailure> {
    let election = Registered::read(&e.rules, e.manifest, e.params.community())?;

    // 1.
    let mut board = Board::new();
    for entry in e.entries {
        board.append(&canonical(entry)?);
    }
    if board.len() as u64 != e.head.tree_size || board.root(board.len()).ok() != Some(e.head.root) {
        return Err(AuditFailure::RootMismatch);
    }
    // 2.
    for c in e.checkpoints {
        let size = usize::try_from(c.tree_size).unwrap_or(usize::MAX);
        if board.root(size).ok() != Some(c.root) {
            return Err(AuditFailure::CheckpointInconsistent {
                tree_size: c.tree_size,
            });
        }
    }

    match e.rules {
        RuleSet::Earlier => tallied_before_0_5(e, &election, &board).map(Outcome::Tallied),
        RuleSet::V0_5(_) => outcome_under_0_5(e, &election, &board),
    }
}

/// Checks 3 – 6 for an election registered under `voting/election/register/0.5`.
fn outcome_under_0_5(
    e: Evidence<'_>,
    election: &Registered,
    board: &Board,
) -> Result<Outcome, AuditFailure> {
    let stands = under_0_5::lifecycle(&e.rules, election, e.proven, e.tickets_issued, e.entries)?;
    let verifier = election.verifier(e.params)?;
    // Every cast is held to what the board shows of it, whether or not there is a result.
    let totals = if election.manifest.trustees.is_some() {
        let steps = election.steps(&e.rules, e.proven);
        encrypted::totals(election, steps, &verifier, e.entries, board)?
    } else {
        let ballots = under_0_5::open_ballots(election, &verifier, election.revote, e.entries)?;
        Some(open_totals(&election.manifest, ballots.iter())?)
    };
    let without = match stands.disclosable {
        Err(Withheld::NotClosed) => Outcome::NotClosed,
        Err(Withheld::Cancelled) => Outcome::Cancelled,
        Err(Withheld::NoTicketCount) => Outcome::AwaitingCount,
        Err(why @ (Withheld::BelowCrowdFloor { .. } | Withheld::BelowTextThreshold { .. })) => {
            Outcome::WithheldForGood(why)
        }
        Ok(()) => match (stands.result, totals) {
            (Some(at), Some((n, questions))) => {
                return finish(e, election, board, n, questions, at).map(Outcome::Tallied);
            }
            (Some(_), None) => {
                return Err(AuditFailure::ResultMismatch(
                    "the board holds no complete decryption".into(),
                ));
            }
            // Its casts are all revealed, or decrypted, and it stopped short of counting them.
            (None, Some(_)) => return Err(no_result()),
            (None, None) if !stands.key => Outcome::KeyNeverFormed,
            (None, None) => Outcome::AwaitingDecryption,
        },
    };
    if e.result.is_some() {
        return Err(AuditFailure::ResultMismatch(
            "the ballot box published a result its board does not record".into(),
        ));
    }
    Ok(without)
}

fn no_result() -> AuditFailure {
    AuditFailure::ResultMismatch("the board records no result".into())
}

/// The totals of an open election's counted ballots.
fn open_totals<'a>(
    manifest: &Manifest,
    counted: impl IntoIterator<Item = &'a cast::Ballot>,
) -> Result<(u64, Value), AuditFailure> {
    let (n, questions) = tally::tally(manifest, counted, false)
        .map_err(|err| AuditFailure::Unreadable(err.to_string()))?;
    let questions = serde_json::to_value(&questions)
        .map_err(|err| AuditFailure::Unreadable(err.to_string()))?;
    Ok((n, questions))
}

/// Checks 3 – 6 for an election registered before `voting/election/register/0.5`.
fn tallied_before_0_5(
    e: Evidence<'_>,
    election: &Registered,
    board: &Board,
) -> Result<Verified, AuditFailure> {
    // The election's order (CONVENTIONS §3.9), and where its one result is.
    let result_index = check_order(&election.manifest, e.entries)?;

    // 3 – 4.
    let verifier = election.verifier(e.params)?;
    if election.manifest.trustees.is_some() {
        let steps = election.steps(&e.rules, e.proven);
        let (n, questions) = encrypted::recount(election, steps, &verifier, e.entries, board)?;
        return finish(e, election, board, n, questions, result_index);
    }
    // Tag → (index of the counted cast, its ballot).
    let mut counted: HashMap<String, (u64, cast::Ballot)> = HashMap::new();
    // A later cast under a counted tag, still owed its `replaced` entry.
    let mut owed: Option<(String, u64, u64)> = None;
    for (i, entry) in e.entries.iter().enumerate() {
        let index = i as u64;
        match entry["kind"].as_str() {
            Some("cast") => {
                if let Some((_, _, by)) = owed {
                    return Err(owed_failure(by));
                }
                let (tag, ballot) = admit_cast(election, &verifier, index, &entry["cast"])?;
                match counted.get(&tag) {
                    None => {
                        counted.insert(tag, (index, ballot));
                    }
                    Some(_) if election.revote == BoxRevote::Refuse => {
                        return Err(AuditFailure::TagRepeated { index });
                    }
                    Some((earlier, held)) => {
                        if canonical(&serde_json::to_value(held).unwrap_or_default())?
                            == canonical(&entry["cast"]["ballot"])?
                        {
                            return Err(AuditFailure::ReplacementInvalid {
                                index,
                                reason: "a replacement must carry another ballot".into(),
                            });
                        }
                        owed = Some((tag.clone(), *earlier, index));
                        counted.insert(tag, (index, ballot));
                    }
                }
            }
            Some("replaced") => check_replaced(index, entry, owed.take())?,
            _ => {}
        }
    }
    if let Some((_, _, by)) = owed {
        return Err(owed_failure(by));
    }

    // 5.
    // In board order, the order a result lists written answers in.
    let mut counted: Vec<_> = counted.into_values().collect();
    counted.sort_unstable_by_key(|(index, _)| *index);
    let (n, questions) = open_totals(&election.manifest, counted.iter().map(|(_, b)| b))?;
    finish(e, election, board, n, questions, result_index)
}

/// Refuse the entry at `index` if it is one of an election registered under
/// `voting/election/register/0.5`, which this one is said to come before: read by the earlier
/// rules it would be passed over, and with it the crowd floor.
fn before_0_5(index: u64, entry: &Value) -> Result<(), AuditFailure> {
    match entry["kind"].as_str() {
        Some(kind @ ("committedCast" | "revealedCast" | "ticketCount")) => {
            Err(AuditFailure::Unreadable(format!(
                "board entry {index} ({kind}) is of an election registered under \
                 voting/election/register/0.5, which has to be audited by the rules it was \
                 registered with"
            )))
        }
        _ => Ok(()),
    }
}

/// CONVENTIONS §3.9: the board is the election's lifecycle in order. Returns the index of its one
/// `result` entry.
// Clippy 1.95 (the pinned toolchain, rust-toolchain.toml) asks for the `cast` and
// `partials` arms' checks to become match guards; later clippy no longer does. A
// guard that fails falls through to the arms below it, so each arm keeps its own
// `if`: what an entry kind is allowed to do stays in that kind's arm.
#[allow(clippy::collapsible_match)]
fn check_order(manifest: &Manifest, entries: &[Value]) -> Result<usize, AuditFailure> {
    let at = |e: &Value| {
        e["occurredAt"]
            .as_str()
            .and_then(|t| affinidi_time::parse_rfc3339(t).ok())
    };
    let mut opened = false;
    let mut key = false;
    let mut closing = false;
    let mut cancelled = false;
    let mut authorized = false;
    let mut result: Option<usize> = None;
    for (i, e) in entries.iter().enumerate() {
        let bad = |reason: &str| AuditFailure::OrderInvalid {
            index: i as u64,
            reason: reason.into(),
        };
        if result.is_some() {
            return Err(bad("an entry after the result"));
        }
        if let Some(why) = rules::v0_1_lifecycle_entry(i as u64, e) {
            return Err(AuditFailure::Unreadable(why));
        }
        before_0_5(i as u64, e)?;
        match e["kind"].as_str() {
            Some(crate::steps::KIND) if key => {
                return Err(bad("a trustee step after the election key"));
            }
            Some("electionKey") => {
                if key || opened {
                    return Err(bad("the election key after voting opened, or twice"));
                }
                key = true;
            }
            Some("opened") => {
                if opened || closing {
                    return Err(bad("voting opened twice, or after it ended"));
                }
                if at(e).is_none_or(|t| t < manifest.voting_opens_at.system_time()) {
                    return Err(bad("voting opened before votingOpensAt"));
                }
                opened = true;
            }
            Some("cast" | "encryptedCast") => {
                if !opened || closing {
                    return Err(bad("a cast outside the voting window"));
                }
            }
            Some(kind @ ("closed" | "closedEarly" | "cancelled")) => {
                if closing {
                    return Err(bad("the election ended twice"));
                }
                if kind == "closedEarly" && !manifest.allow_early_close {
                    return Err(bad("closed early where the manifest allows no early close"));
                }
                if kind == "closed"
                    && at(e).is_none_or(|t| t < manifest.voting_closes_at.system_time())
                {
                    return Err(bad("closed before votingClosesAt"));
                }
                if kind != "cancelled" && !opened {
                    return Err(bad("closed before it opened"));
                }
                closing = true;
                cancelled = kind == "cancelled";
            }
            Some("decryptionAuthorized") => {
                if !closing || authorized {
                    return Err(bad("a decryption authorized before the close, or twice"));
                }
                authorized = true;
            }
            Some("partials" | "unsealed" | "spoiled") => {
                if !authorized {
                    return Err(bad("a decryption the community did not authorize"));
                }
            }
            Some("result") => {
                if !closing {
                    return Err(bad("a result before the close"));
                }
                if cancelled {
                    return Err(bad("a result after the election was cancelled"));
                }
                result = Some(i);
            }
            _ => {}
        }
    }
    result.ok_or_else(no_result)
}

/// The decryption a closed sealed or tallied-encrypted board calls for — the targets its counted
/// casts give, and the closing entry — for the community to authorize (CONVENTIONS §9.7): every
/// entry through the closing one held as certification holds it (the ceremony from its signed
/// steps, every cast re-admitted). `None` while the board has not closed, and, for an election
/// registered under `voting/election/register/0.5`, while or where nothing of it may be disclosed
/// (CONVENTIONS §10.3).
///
/// # Errors
/// The first entry that does not hold.
pub fn decryption(
    rules: &RuleSet,
    manifest: &Value,
    params: &VotingParams,
    entries: &[Value],
    proven: &ProvenRequests,
) -> Result<Option<encrypted::Closing>, AuditFailure> {
    let election = Registered::read(rules, manifest, params.community())?;
    match rules {
        RuleSet::Earlier => {
            for (i, entry) in entries.iter().enumerate() {
                before_0_5(i as u64, entry)?;
            }
        }
        RuleSet::V0_5(_) => {
            let stands = under_0_5::lifecycle(rules, &election, proven, None, entries)?;
            if stands.disclosable.is_err() {
                return Ok(None);
            }
        }
    }
    let mut board = Board::new();
    for entry in entries {
        board.append(&canonical(entry)?);
    }
    let verifier = election.verifier(params)?;
    let steps = election.steps(rules, proven);
    encrypted::closing(&election, steps, &verifier, entries, &board)
}

pub use encrypted::{Closing, targets_digest};

/// The election key a sealed or tallied-encrypted board's ceremony formed, once its `electionKey`
/// entry is on the board: replayed from the trustees' steps alone, each the named trustee's
/// request with a proof `proven` vouches for (CONVENTIONS §9.6), and returned only when the entry
/// states the very key that replay forms. `None` while no key has formed.
///
/// This is what a community shows its voters (`vtc/elections/show` item 6): whatever else a
/// ballot box serves, a key formed only from trustees' own dealings is one it does not hold.
///
/// # Errors
/// [`AuditFailure::CeremonyInvalid`] at the first step or key entry that does not hold, and
/// [`AuditFailure::Unreadable`] for a manifest without trustees.
pub fn election_key(
    rules: &RuleSet,
    manifest: &Value,
    community: &str,
    entries: &[Value],
    proven: &ProvenRequests,
) -> Result<Option<Value>, AuditFailure> {
    let election = Registered::read(rules, manifest, community)?;
    let steps = election.steps(rules, proven);
    encrypted::formed_key(&election.manifest, steps, entries)
}

/// Checks 5 and 6, on the totals the board gives.
fn finish(
    e: Evidence<'_>,
    election: &Registered,
    board: &Board,
    n: u64,
    questions: Value,
    result_index: usize,
) -> Result<Verified, AuditFailure> {
    let Some(published) = e.result else {
        return Err(AuditFailure::ResultMismatch(
            "the board records a result, and the ballot box published none".into(),
        ));
    };
    let id = Some(election.election.id().as_str());
    if !e.rules.is_earlier()
        && (published["electionId"].as_str() != id
            || published["head"]["electionId"].as_str() != id)
    {
        return Err(AuditFailure::ResultMismatch(
            "it names another election".into(),
        ));
    }
    if published["ballotsCounted"].as_u64() != Some(n) {
        return Err(AuditFailure::ResultMismatch(format!(
            "it counts {}, the board {n}",
            published["ballotsCounted"]
        )));
    }
    if !same_questions(&published["questions"], &questions) {
        return Err(AuditFailure::ResultMismatch(
            "the totals differ from the counted ballots'".into(),
        ));
    }
    if published["manifestDigest"]
        .as_str()
        .and_then(digest_from_multibase)
        != Some(election.digest)
    {
        return Err(AuditFailure::ResultMismatch(
            "it names another manifest".into(),
        ));
    }
    // The result's head is the board just before its `result` entry (CONVENTIONS §3.9 item 5).
    let at = HeadRef::from_wire(&published["head"])?;
    if at.tree_size != result_index as u64 || board.root(result_index).ok() != Some(at.root) {
        return Err(AuditFailure::ResultMismatch(
            "its head is not the board the result was published on".into(),
        ));
    }
    if !same_result(&e.entries[result_index]["result"], published) {
        return Err(AuditFailure::ResultMismatch(
            "it is not the result the board records".into(),
        ));
    }
    // 6.
    if let Some(issued) = e.tickets_issued
        && n > issued
    {
        return Err(AuditFailure::CountExceedsTickets { counted: n, issued });
    }
    Ok(Verified {
        ballots_counted: n,
        questions,
    })
}

/// Totals compared as values, question by question, in any order.
fn same_questions(a: &Value, b: &Value) -> bool {
    let index = |v: &Value| -> Option<HashMap<String, Value>> {
        v.as_array()?
            .iter()
            .map(|q| Some((q["question"].as_str()?.to_string(), q.clone())))
            .collect()
    };
    let rows = |v: &Value| v.as_array().map_or(0, Vec::len);
    if rows(a) != rows(b) {
        return false;
    }
    match (index(a), index(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

/// The same result, whatever the time its head was read at.
fn same_result(a: &Value, b: &Value) -> bool {
    let strip = |v: &Value| {
        let mut v = v.clone();
        if let Some(h) = v.get_mut("head").and_then(Value::as_object_mut) {
            h.remove("issuedAt");
        }
        v
    };
    strip(a) == strip(b)
}

/// A digest of a result, multibase, for the audit row.
///
/// # Errors
/// [`AuditFailure::Unreadable`] if it cannot be canonicalized.
pub fn result_digest(result: &Value) -> Result<String, AuditFailure> {
    Ok(rules::digest_multibase(
        &Sha256::digest(canonical(result)?).into(),
    ))
}
