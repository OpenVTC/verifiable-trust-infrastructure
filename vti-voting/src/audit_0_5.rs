//! What [`super::audit`] checks on the board of an election registered under
//! `voting/election/register/0.5` beside, or in place of, what it checks on an earlier one
//! (CONVENTIONS §3.9 as §10.2 extends it, and §10.3): the election's order, the community's ticket
//! count, that nothing was disclosed that may not be, and every committed cast revealed.
//!
//! None of it is the ballot box's own replay ([`crate::service`]): an audit that shared it would
//! share its mistakes. What the two have in common are the rules themselves: [`crate::rule_set`],
//! [`crate::commitment`], [`crate::disclosure`] and [`crate::rules`].

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::Value;
use vti_specs::voting::{
    ballot::cast::v0_1 as cast, board::read::v0_3::BoardEntry,
    election::register::v0_4::SecrecyLevel,
};

use super::{AuditFailure, Registered, admit_cast, canonical, check_replaced, owed_failure};
use crate::{
    ballot_box::{BallotBox, MemoryNullifiers, Revote},
    commitment::check_reveal,
    disclosure::{Crowd, Voting, Withheld, count_covers_ballots, may_disclose, read_ticket_count},
    rule_set::RuleSet,
    steps::ProvenRequests,
};

/// Every kind of entry such a board may hold, with the members it has and no others. A `cast`
/// entry, and the retired trustee entries, are kinds of earlier boards.
const ENTRIES: [(&str, &[&str]); 17] = [
    ("trusteeStep", &["request"]),
    ("electionKey", &["electionKey"]),
    ("opened", &["occurredAt"]),
    ("committedCast", &["tag", "commitment"]),
    ("encryptedCast", &["cast"]),
    ("replaced", &["tag", "replaces", "by"]),
    ("closed", &["occurredAt"]),
    ("closedEarly", &["occurredAt"]),
    ("cancelled", &["occurredAt"]),
    ("ticketCount", &["request"]),
    ("revealedCast", &["leafIndex", "cast", "nonce"]),
    ("decryptionAuthorized", &["request"]),
    ("partials", &["trustee", "partials"]),
    ("unsealed", &["leafIndex", "ballot"]),
    ("spoiled", &["leafIndex"]),
    ("result", &["result"]),
    // Listed for the reason it is refused with.
    ("cast", &["cast"]),
];

/// The entry's kind, once it is one of [`ENTRIES`] and holds exactly what that kind does: a member
/// nobody asked for could say how a withheld ballot was cast.
fn read_entry(index: u64, entry: &Value) -> Result<&'static str, AuditFailure> {
    let kind = entry["kind"].as_str().unwrap_or_default();
    let Some((kind, members)) = ENTRIES.iter().find(|(k, _)| *k == kind) else {
        return Err(AuditFailure::OrderInvalid {
            index,
            reason: format!("no board of this election holds an entry of the kind {kind:?}"),
        });
    };
    let exact = entry.as_object().is_some_and(|o| {
        o.len() == members.len() + 1 && members.iter().all(|m| o.contains_key(*m))
    });
    // The type is untagged: that the members are this kind's is checked above, and their shape,
    // all the way down, here. The parser's own words may quote a ballot, and are not passed on.
    if !exact || serde_json::from_value::<BoardEntry>(entry.clone()).is_err() {
        return Err(AuditFailure::Unreadable(format!(
            "board entry {index} does not read as a {kind} entry"
        )));
    }
    Ok(kind)
}

/// Where a board stands, its entries being in the election's order and disclosing nothing they may
/// not.
pub(super) struct Lifecycle {
    /// Whether the election may be disclosed, by what its board holds.
    pub disclosable: Result<(), Withheld>,
    /// The index of the one `result` entry.
    pub result: Option<usize>,
    /// Whether an `electionKey` entry is on the board.
    pub key: bool,
}

/// The number of tickets the community states in the `ticketCount` entry at `index`, held to its
/// own `issuance` record where the auditor has it, and to the `tags` on the board.
fn ticket_count(
    election: &Registered,
    proven: &ProvenRequests,
    issuance: Option<u64>,
    index: u64,
    request: &Value,
    tags: u64,
) -> Result<u64, AuditFailure> {
    let invalid = |reason: String| AuditFailure::TicketCountInvalid {
        index: Some(index),
        reason,
    };
    let signer = proven
        .signer(request)
        .ok_or_else(|| invalid("nobody vouched for its proof".into()))?;
    let stated = read_ticket_count(request, &election.election, signer)
        .map_err(|e| invalid(e.to_string()))?;
    if let Some(issued) = issuance
        && issued != stated
    {
        return Err(invalid(format!(
            "it states {stated} tickets, and the community's record holds {issued} (VTI-VOT-072)"
        )));
    }
    if !count_covers_ballots(stated, tags) {
        return Err(AuditFailure::CountExceedsTickets {
            counted: tags,
            issued: stated,
        });
    }
    Ok(stated)
}

/// Hold `entries` to the election's order (CONVENTIONS §3.9, §10.2), to its ticket count, and to
/// disclosing nothing before both that count and the text threshold allow it (§10.3).
pub(super) fn lifecycle(
    rules: &RuleSet,
    election: &Registered,
    proven: &ProvenRequests,
    issuance: Option<u64>,
    entries: &[Value],
) -> Result<Lifecycle, AuditFailure> {
    let manifest = &election.manifest;
    let encrypted = manifest.trustees.is_some();
    let at = |e: &Value| {
        e["occurredAt"]
            .as_str()
            .and_then(|t| affinidi_time::parse_rfc3339(t).ok())
    };
    let leaf = |e: &Value| e["leafIndex"].as_u64();
    let named: HashSet<u64> = entries
        .iter()
        .filter(|e| e["kind"] == "revealedCast")
        .filter_map(leaf)
        .collect();

    let (mut key, mut opened, mut authorized) = (false, false, false);
    let mut voting = Voting::NotClosed;
    let mut tags: HashSet<&str> = HashSet::new();
    // The ticket count's index, and the number it states.
    let mut count: Option<(u64, u64)> = None;
    let mut committed: Vec<u64> = Vec::new();
    let mut revealed = 0;
    let mut result = None;
    let crowd = |voting, count: Option<(u64, u64)>, tags: &HashSet<&str>| Crowd {
        voting,
        tickets_issued: count.map(|(_, stated)| stated),
        distinct_tags: tags.len() as u64,
    };
    for (i, e) in entries.iter().enumerate() {
        let index = i as u64;
        let bad = |reason: &str| AuditFailure::OrderInvalid {
            index,
            reason: reason.into(),
        };
        let kind = read_entry(index, e)?;
        if result.is_some() || voting == Voting::Cancelled {
            return Err(bad("an entry after the election's last"));
        }
        match kind {
            "cast" => return Err(bad("a cast in the clear, on a board that commits to them")),
            "trusteeStep"
            | "electionKey"
            | "encryptedCast"
            | "decryptionAuthorized"
            | "partials"
                if !encrypted =>
            {
                return Err(bad("an entry of the encrypted levels on an open board"));
            }
            "unsealed" | "spoiled" if manifest.secrecy != SecrecyLevel::Sealed => {
                return Err(bad("a ballot opened that was never sealed"));
            }
            "committedCast" | "revealedCast" if encrypted => {
                return Err(bad("a committed cast on an encrypted board"));
            }
            _ => {}
        }
        // Whatever discloses anything waits for the count, the floor and the text threshold.
        if matches!(
            kind,
            "revealedCast"
                | "decryptionAuthorized"
                | "partials"
                | "unsealed"
                | "spoiled"
                | "result"
        ) {
            may_disclose(rules, manifest, &crowd(voting, count, &tags)).map_err(|why| {
                let reason = format!("the {kind} entry at {index} may not be there: {why}");
                match why {
                    Withheld::NoTicketCount => AuditFailure::TicketCountInvalid {
                        index: None,
                        reason,
                    },
                    Withheld::BelowCrowdFloor { .. } => AuditFailure::TicketCountInvalid {
                        index: count.map(|(at, _)| at),
                        reason,
                    },
                    Withheld::BelowTextThreshold { tags, threshold } => {
                        AuditFailure::TextThresholdUnmet {
                            index,
                            tags,
                            threshold,
                        }
                    }
                    Withheld::NotClosed | Withheld::Cancelled => bad(&reason),
                }
            })?;
        }
        match kind {
            "trusteeStep" if key || opened || voting != Voting::NotClosed => {
                return Err(bad(
                    "a trustee step after the election key, or after voting opened",
                ));
            }
            "electionKey" => {
                if key || opened || voting != Voting::NotClosed {
                    return Err(bad("the election key after voting opened, or twice"));
                }
                key = true;
            }
            "opened" => {
                if opened || voting != Voting::NotClosed {
                    return Err(bad("voting opened twice, or after it ended"));
                }
                if at(e).is_none_or(|t| t < manifest.voting_opens_at.system_time()) {
                    return Err(bad("voting opened before votingOpensAt"));
                }
                opened = true;
            }
            "committedCast" | "encryptedCast" => {
                if !opened || voting != Voting::NotClosed {
                    return Err(bad("a cast outside the voting window"));
                }
                if kind == "committedCast" {
                    committed.push(index);
                    tags.extend(e["tag"].as_str());
                } else {
                    tags.extend(e["cast"]["tag"].as_str());
                }
            }
            "closed" | "closedEarly" => {
                if !opened || voting != Voting::NotClosed {
                    return Err(bad("closed before it opened, or twice"));
                }
                if kind == "closedEarly" && !manifest.allow_early_close {
                    return Err(bad("closed early where the manifest allows no early close"));
                }
                if kind == "closed"
                    && at(e).is_none_or(|t| t < manifest.voting_closes_at.system_time())
                {
                    return Err(bad("closed before votingClosesAt"));
                }
                voting = Voting::Closed;
            }
            "cancelled" => {
                if voting != Voting::NotClosed {
                    return Err(bad("cancelled after voting closed"));
                }
                voting = Voting::Cancelled;
            }
            "ticketCount" => {
                let invalid = |reason: &str| AuditFailure::TicketCountInvalid {
                    index: Some(index),
                    reason: reason.into(),
                };
                if voting != Voting::Closed {
                    return Err(invalid("a ticket count before voting closed"));
                }
                if count.is_some() {
                    return Err(invalid("a second ticket count"));
                }
                let tags = tags.len() as u64;
                let stated = ticket_count(election, proven, issuance, index, &e["request"], tags)?;
                count = Some((index, stated));
            }
            "revealedCast" => {
                if committed.get(revealed).copied() != leaf(e) {
                    return Err(unrevealed(&committed, &named).unwrap_or_else(|| {
                        bad("it does not reveal the next committed cast, in board order")
                    }));
                }
                revealed += 1;
            }
            "decryptionAuthorized" => {
                if authorized {
                    return Err(bad("a decryption authorized twice"));
                }
                authorized = true;
            }
            "partials" | "unsealed" | "spoiled" if !authorized => {
                return Err(bad("a decryption the community did not authorize"));
            }
            "result" => {
                if revealed < committed.len() {
                    return Err(unrevealed(&committed, &named)
                        .unwrap_or_else(|| bad("a result before every cast is revealed")));
                }
                result = Some(i);
            }
            _ => {}
        }
    }
    let disclosable = may_disclose(rules, manifest, &crowd(voting, count, &tags));
    if disclosable.is_ok() && revealed < committed.len() {
        // It appends them at once, so a board read halfway through is not one to rest on.
        return Err(AuditFailure::CommitmentUnrevealed {
            index: committed[revealed],
        });
    }
    Ok(Lifecycle {
        disclosable,
        result,
        key,
    })
}

/// The first committed cast that nothing on the board reveals.
fn unrevealed(committed: &[u64], named: &HashSet<u64>) -> Option<AuditFailure> {
    let index = *committed.iter().find(|i| !named.contains(i))?;
    Some(AuditFailure::CommitmentUnrevealed { index })
}

/// Every cast of an open board: one counted under each tag, each replacement followed by its
/// entry, and, where they are revealed, each opening its commitment and admitted again as a
/// ballot box must have admitted it. Returns the counted ballots, in board order.
///
/// `entries` are in the order [`lifecycle`] holds them to, which is what pairs the n-th revealed
/// cast with the n-th committed one.
pub(super) fn open_ballots(
    election: &Registered,
    verifier: &BallotBox<MemoryNullifiers>,
    revote: Revote,
    entries: &[Value],
) -> Result<Vec<cast::Ballot>, AuditFailure> {
    let mut committed: Vec<(u64, &Value)> = Vec::new();
    // Tag → the index of the cast counted under it.
    let mut counted: HashMap<&str, u64> = HashMap::new();
    let mut replaced: Vec<(u64, u64)> = Vec::new();
    let mut owed: Option<(String, u64, u64)> = None;
    for (i, e) in entries.iter().enumerate() {
        let index = i as u64;
        if e["kind"] == "replaced" {
            check_replaced(index, e, owed.take())?;
            continue;
        }
        if let Some((_, _, by)) = owed {
            return Err(owed_failure(by));
        }
        if e["kind"] == "committedCast" {
            let tag = e["tag"].as_str().unwrap_or_default();
            committed.push((index, e));
            if let Some(earlier) = counted.insert(tag, index) {
                if revote == Revote::Refuse {
                    return Err(AuditFailure::TagRepeated { index });
                }
                replaced.push((earlier, index));
                owed = Some((tag.to_string(), earlier, index));
            }
        }
    }
    if let Some((_, _, by)) = owed {
        return Err(owed_failure(by));
    }

    let mut ballots: BTreeMap<u64, (cast::Ballot, Vec<u8>)> = BTreeMap::new();
    let reveals = entries.iter().filter(|e| e["kind"] == "revealedCast");
    for ((index, entry), reveal) in committed.into_iter().zip(reveals) {
        check_reveal(index, entry, reveal).map_err(|e| AuditFailure::CommitmentMismatch {
            index,
            reason: e.to_string(),
        })?;
        let (_, ballot) = admit_cast(election, verifier, index, &reveal["cast"])?;
        ballots.insert(index, (ballot, canonical(&reveal["cast"]["ballot"])?));
    }
    for (earlier, later) in replaced {
        // Neither is there on a board that reveals nothing.
        if let (Some((_, a)), Some((_, b))) = (ballots.get(&earlier), ballots.get(&later))
            && a == b
        {
            return Err(AuditFailure::ReplacementInvalid {
                index: later,
                reason: "a replacement must carry another ballot".into(),
            });
        }
    }
    let kept: HashSet<u64> = counted.into_values().collect();
    Ok(ballots
        .into_iter()
        .filter(|(i, _)| kept.contains(i))
        .map(|(_, (b, _))| b)
        .collect())
}
