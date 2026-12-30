//! Whether anything of an election may be disclosed (CONVENTIONS §10.3): its casts revealed, its
//! ballots or totals decrypted, its result computed. The ballot box, each trustee, the community
//! and an auditor all decide it here, each on what it holds and has verified itself.

use serde_json::Value;
use vti_specs::voting::election::{register::v0_4::Manifest, ticket_count::v0_1 as ticket_count};

use crate::{
    election::Election,
    rule_set::{RuleSet, text_threshold},
    rules::digest_from_multibase,
};

/// Why a document is not the community's ticket count for an election.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum TicketCountError {
    #[error("not a voting/election/ticket-count request")]
    NotACount,
    /// Its issuer is not the party proven to have signed it.
    #[error("its proof is not its issuer's")]
    Unproven,
    #[error("it is not signed by the election's community")]
    NotTheCommunity,
    #[error("it names another election")]
    OtherElection,
    #[error("it names another manifest digest")]
    ManifestMismatch,
    #[error("it does not read as a ticket count: {0}")]
    Malformed(String),
}

/// How many tickets the community states it issued for `election`: `request` is its
/// `voting/election/ticket-count` request as received, and `signer` the party proven to have
/// signed it — the ballot box's own record of a request it verified, or
/// [`crate::steps::ProvenRequests::signer`] for a board someone else kept.
///
/// The count is returned whatever it is: a ballot box records one below the floor, and
/// [`may_disclose`] is what holds it to the floor.
///
/// # Errors
/// The first check that fails.
pub fn read_ticket_count(
    request: &Value,
    election: &Election,
    signer: &str,
) -> Result<u64, TicketCountError> {
    // No fragment and `#request` name the same document (framework SPEC §4.4.1).
    let uri = <ticket_count::Payload as trust_tasks_rs::Payload>::TYPE_URI;
    let ty = request["type"].as_str().unwrap_or_default();
    if ty.strip_suffix("#request").unwrap_or(ty) != uri {
        return Err(TicketCountError::NotACount);
    }
    if request["issuer"].as_str() != Some(signer) {
        return Err(TicketCountError::Unproven);
    }
    if signer != election.community() {
        return Err(TicketCountError::NotTheCommunity);
    }
    let p: ticket_count::Payload = serde_json::from_value(request["payload"].clone())
        .map_err(|e| TicketCountError::Malformed(e.to_string()))?;
    if p.community.as_str() != election.community()
        || p.election_id.as_str() != election.id().as_str()
    {
        return Err(TicketCountError::OtherElection);
    }
    if digest_from_multibase(p.manifest_digest.as_str()).as_ref()
        != Some(election.manifest_digest())
    {
        return Err(TicketCountError::ManifestMismatch);
    }
    Ok(p.tickets_issued)
}

/// Whether a count of `tickets_issued` can be true of a board holding ballots under
/// `distinct_tags` tags: each ticket makes one tag (VTI-VOT-072).
///
/// For whoever certifies or audits. A ballot box records the community's statement and does not
/// check it (`voting/election/ticket-count`), so [`may_disclose`] does not ask this.
#[must_use]
pub fn count_covers_ballots(tickets_issued: u64, distinct_tags: u64) -> bool {
    tickets_issued >= distinct_tags
}

/// Where an election's voting stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Voting {
    /// Not yet closed, whether or not it has opened.
    NotClosed,
    /// The board holds its `closed` or `closedEarly` entry.
    Closed,
    Cancelled,
}

/// What [`may_disclose`] decides on.
#[derive(Debug, Clone, Copy)]
pub struct Crowd {
    pub voting: Voting,
    /// The count the community stated ([`read_ticket_count`]), once the board holds one.
    pub tickets_issued: Option<u64>,
    /// Distinct tags among the casts on the board, a replaced cast's tag counted once. For a
    /// trustee, which may not read the board, the number of sealed casts it is asked to decrypt.
    pub distinct_tags: u64,
}

/// Why nothing of an election may be disclosed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum Withheld {
    #[error("voting has not closed")]
    NotClosed,
    #[error("the election was cancelled")]
    Cancelled,
    #[error("the community has not stated how many tickets it issued (VTI-VOT-066)")]
    NoTicketCount,
    #[error("{issued} tickets issued, below the crowd floor of {floor} (VTI-VOT-066)")]
    BelowCrowdFloor { issued: u64, floor: u64 },
    #[error(
        "ballots under {tags} tags, below the text release threshold of {threshold} (VTI-VOT-065)"
    )]
    BelowTextThreshold { tags: u64, threshold: u64 },
}

impl Withheld {
    /// Whether the election is withheld for good, rather than until voting closes and the
    /// community states its count.
    #[must_use]
    pub fn is_final(self) -> bool {
        !matches!(self, Self::NotClosed | Self::NoTicketCount)
    }
}

/// Whether an election run under `rules` may be disclosed: any committed cast revealed, any
/// partial decryption made or accepted, any result computed. `manifest` is as
/// [`crate::rule_set::read_manifest`] reads it.
///
/// Under [`RuleSet::Earlier`] a closed election may be; [`crate::tally`] then withholds its text
/// answers below the threshold. Such an election's running totals are its manifest's to allow,
/// and are not decided here.
///
/// # Errors
/// The reason, in the order `voting/trustees/decrypt/0.2` gives its refusals.
pub fn may_disclose(rules: &RuleSet, manifest: &Manifest, crowd: &Crowd) -> Result<(), Withheld> {
    may_disclose_to(rules, text_threshold(manifest), crowd)
}

/// [`may_disclose`] for a party that no longer has the manifest, such as a trustee asked to
/// decrypt: `text_threshold` is what [`crate::rule_set::text_threshold`] gave when it had.
///
/// # Errors
/// As [`may_disclose`].
pub fn may_disclose_to(
    rules: &RuleSet,
    text_threshold: Option<u64>,
    crowd: &Crowd,
) -> Result<(), Withheld> {
    match crowd.voting {
        Voting::NotClosed => return Err(Withheld::NotClosed),
        Voting::Cancelled => return Err(Withheld::Cancelled),
        Voting::Closed => {}
    }
    let floor = match rules {
        RuleSet::Earlier => return Ok(()),
        RuleSet::V0_5(r) => r.crowd_floor(),
    };
    let issued = crowd.tickets_issued.ok_or(Withheld::NoTicketCount)?;
    if issued < floor {
        return Err(Withheld::BelowCrowdFloor { issued, floor });
    }
    if let Some(threshold) = text_threshold
        && crowd.distinct_tags < threshold
    {
        return Err(Withheld::BelowTextThreshold {
            tags: crowd.distinct_tags,
            threshold,
        });
    }
    Ok(())
}
