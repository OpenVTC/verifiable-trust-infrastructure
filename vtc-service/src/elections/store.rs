//! The registrar's records: one per election, one per ticket issued.
//!
//! Plain data, compiled whatever the build's features, because the action list pins a parked
//! binding election to whether a record exists under its identifier
//! (`acl::admin_consent::pin_for`), and that pin must be readable by every build that can hold
//! the action.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::time::SystemTime;

use crate::error::AppError;
use crate::store::KeyspaceHandle;

/// Where an election stands with its ballot box, as the community records it. The clock turns
/// [`Standing::Registered`] into the state a reader sees ([`ElectionRecord::state`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Standing {
    /// Recorded, and the registration is still being delivered (create item 8).
    PendingRegistration,
    /// The ballot box refused the registration on a later delivery. A cancellation clears it, or
    /// an administrator asking again from the action list (`elections.ballotBox.review`).
    RegistrationRefused,
    /// The ballot box registered it.
    Registered,
    /// The ballot box closed it early, on this community's request.
    Closed,
    /// The community certified its result.
    Tallied,
    /// Cancelled.
    Cancelled,
}

/// A registration still being delivered: the community is the only retry owner (create item 8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Delivery {
    pub attempts: u32,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub next_at: SystemTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// A close or cancellation the community has asked for and not yet had answered: the elections
/// sweeper is its one retry owner (VTI-BRD-006). Written before the ballot box is asked.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PendingEnd {
    pub kind: EndKind,
    pub reason: String,
    pub attempts: u32,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub next_at: SystemTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
}

/// Which end a [`PendingEnd`] asks for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum EndKind {
    /// Close voting early (VTI-VOT-013): the count as it stands is final.
    Close,
    /// Cancel the election.
    Cancel,
}

/// What the community keeps of an election on a deleted board (VTI-BRD-007): its identifier,
/// its manifest's digest and the board heads it kept (VTI-VOT-051) — never its title,
/// description, roll or tickets. Removed once `remove_at` passes; kept for ever without one
/// (VTI-BRD-008).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tombstone {
    pub election_id: String,
    pub manifest_digest: String,
    pub ballot_box: String,
    #[serde(default)]
    pub checkpoints: Vec<Value>,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub deleted_at: SystemTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub remove_at: Option<SystemTime>,
}

impl Tombstone {
    /// The tombstone of `rec`, removed at `remove_at` (none: kept for ever).
    #[must_use]
    pub fn of(rec: &ElectionRecord, deleted_at: SystemTime, remove_at: Option<SystemTime>) -> Self {
        Self {
            election_id: rec.election_id.clone(),
            manifest_digest: rec.manifest_digest.clone(),
            ballot_box: rec.ballot_box.clone(),
            checkpoints: rec.checkpoints.clone(),
            deleted_at,
            remove_at,
        }
    }
}

/// What the ballot box said when it refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoxRefusal {
    pub code: String,
    pub message: String,
}

/// Under a credential roll, what the DID `roll.memberOf` names was to this community when the
/// election was created (VTI-VOT-026), kept so a claim reads the roll from the community's own
/// records: a group the community has since deleted is still known as one of its groups, never
/// mistaken for a party outside it (VTI-VOT-029).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
pub enum RollParty {
    /// The community itself.
    ThisCommunity,
    /// One of the community's groups, by its local identifier.
    #[serde(rename_all = "camelCase")]
    CommunityGroup { group_id: String },
    /// A party outside the community that is itself an active member of it.
    MemberParty,
}

impl RollParty {
    /// `RollCredentialDisclosure.memberOfKind`.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            RollParty::ThisCommunity => "thisCommunity",
            RollParty::CommunityGroup { .. } => "communityGroup",
            RollParty::MemberParty => "memberParty",
        }
    }
}

/// What the community has heard from an election's ballot box since it was registered, kept so
/// an outage, or a box that no longer holds the election, is seen rather than retried in silence.
/// Written by every request the elections sweeper sends for a registered election (its head, and
/// before voting opens a probe of it); read by the action list ([`box_trouble`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BoxContact {
    /// When the ballot box last answered a request for this election, by the community's clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub last_answered_at: Option<SystemTime>,
    /// The first unanswered request of the current outage; cleared by an answer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub failing_since: Option<SystemTime>,
    /// Unanswered requests in the current outage.
    #[serde(default)]
    pub failures: u32,
    /// Why the last request went unanswered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// When the ballot box first answered `electionUnknown` for this registered election: it holds
    /// no board for it (its journal lost, or another box answering at its DID). Cleared once it
    /// answers for the election again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub unknown_since: Option<SystemTime>,
    /// When the community last probed the election before voting opened, when no head is read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub probed_at: Option<SystemTime>,
}

/// The rules an election runs under, fixed before it is registered and never changed after: which
/// versions of the ballot box's tasks it is spoken of in, what its digest covers and whether a
/// crowd floor holds it (voting CONVENTIONS §10). Plain data, read by every build;
/// `elections::ops` gives it to `vti-voting` as a `RuleSet`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "register")]
pub enum ElectionRules {
    /// Registered under `voting/election/register/0.4` or earlier.
    #[serde(rename = "earlier")]
    Earlier,
    /// Registered under `voting/election/register/0.5` (`vtc/elections/create/0.6`).
    #[serde(rename = "0.5", rename_all = "camelCase")]
    V0_5 {
        /// The floor registered: the deployment's, or 2 for a small group vote.
        crowd_floor: u64,
        /// Whether the manifest says it is a small group vote's (VTI-VOT-067).
        small_group: bool,
        /// Whether the ballot box was given the manifest's projection without text in place of
        /// the manifest (VTI-VOT-014).
        projection: bool,
    },
}

impl ElectionRules {
    /// The crowd floor registered, where the rules have one.
    #[must_use]
    pub fn crowd_floor(&self) -> Option<u64> {
        match self {
            Self::Earlier => None,
            Self::V0_5 { crowd_floor, .. } => Some(*crowd_floor),
        }
    }

    /// Which form of the manifest the ballot box is given, as the audit names it: only where
    /// there is a choice.
    #[must_use]
    pub fn registered_form(&self) -> Option<&'static str> {
        match self {
            Self::Earlier => None,
            Self::V0_5 {
                projection: true, ..
            } => Some("projection"),
            Self::V0_5 { .. } => Some("manifest"),
        }
    }
}

/// The community's count of the tickets it issued for an election, and its delivery to the
/// ballot box (`voting/election/ticket-count/0.1`). Kept before it is first sent, and the number
/// never changes after: the ballot box takes one count for ever.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TicketCount {
    pub tickets_issued: u64,
    pub attempts: u32,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub next_at: SystemTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    /// The signed request last sent, resent as it is while the ballot box would still take it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub document: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub signed_at: Option<SystemTime>,
    /// When the ballot box answered that its board holds this count.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub accepted_at: Option<SystemTime>,
    /// The ballot box refused it, and asking again by itself would not help.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<BoxRefusal>,
}

/// Fewer parties than the crowd floor are eligible, before voting has opened (create/0.6 item
/// 13). Set by the elections sweeper and cleared by it once enough are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct BelowFloor {
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub since: SystemTime,
    pub eligible: u64,
}

/// How long before voting opens an election still below its crowd floor is cancelled.
pub const CANCEL_BELOW_FLOOR_BEFORE: std::time::Duration = crate::clock::hours(1);

/// How long a registration may go unanswered, or a registered election's ballot box unreachable,
/// before an administrator is asked to look (`elections.ballotBox.review`).
pub const BOX_REVIEW_AFTER: std::time::Duration = crate::clock::hours(24);

/// Why an election's ballot box needs an administrator, as the action list raises it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BoxTrouble {
    /// The registration has gone unanswered since the election was created, for
    /// [`BOX_REVIEW_AFTER`] or more. The sweeper keeps delivering it.
    RegistrationUnanswered {
        since: SystemTime,
        attempts: u32,
        last_error: Option<String>,
    },
    /// The ballot box refused the registration on a later delivery.
    RegistrationRefused { code: String, message: String },
    /// The ballot box has not answered for this registered election for [`BOX_REVIEW_AFTER`] or
    /// more.
    Unreachable {
        since: SystemTime,
        failures: u32,
        last_error: Option<String>,
    },
    /// The ballot box answers `electionUnknown` for a registered election the community could not
    /// register again by itself: a board head was kept, or voting has opened, so a new board
    /// would not be the one voters cast on (VTI-VOT-050, VTI-VOT-051).
    Unknown { since: SystemTime },
    /// Created before this build, and its ballot box holds no registration of it: nothing more is
    /// sent until a manager says whether to register it under the settings it was created with.
    HeldFromBefore { since: SystemTime },
    /// Fewer parties than the crowd floor may vote in it. It is cancelled at `cancel_at`; with
    /// `None`, voting was open before a restore from a backup, whose member list is an older one,
    /// and only a manager may cancel it.
    BelowCrowdFloor {
        since: SystemTime,
        eligible: u64,
        crowd_floor: u64,
        cancel_at: Option<SystemTime>,
    },
    /// The ballot box refused the community's ticket count, so it will disclose nothing.
    TicketCountRefused {
        code: String,
        message: String,
        tickets_issued: u64,
    },
    /// Voting is over, and the community was restored from a backup taken while it issued tickets:
    /// its count may be too low, and one stated is stated for ever, so none is until a manager
    /// agrees to it.
    CountAfterRestore {
        since: SystemTime,
        tickets_issued: u64,
        crowd_floor: u64,
    },
}

impl BoxTrouble {
    /// Which trouble, for the item's key: an item dismissed for one is never raised again for it,
    /// and a new outage or refusal is a new item.
    #[must_use]
    pub fn episode(&self) -> String {
        match self {
            Self::RegistrationUnanswered { since, .. } => {
                format!("unanswered:{}", crate::clock::unix_secs(*since))
            }
            Self::RegistrationRefused { code, .. } => format!("refused:{code}"),
            Self::Unreachable { since, .. } => {
                format!("unreachable:{}", crate::clock::unix_secs(*since))
            }
            Self::Unknown { since } => format!("unknown:{}", crate::clock::unix_secs(*since)),
            Self::HeldFromBefore { since } => {
                format!("held:{}", crate::clock::unix_secs(*since))
            }
            Self::BelowCrowdFloor {
                since,
                cancel_at: None,
                ..
            } => {
                format!("belowFloorOpen:{}", crate::clock::unix_secs(*since))
            }
            Self::BelowCrowdFloor { since, .. } => {
                format!("belowFloor:{}", crate::clock::unix_secs(*since))
            }
            Self::TicketCountRefused { code, .. } => format!("countRefused:{code}"),
            // By number: an item agrees to the one it names and to no other.
            Self::CountAfterRestore {
                since,
                tickets_issued,
                ..
            } => format!(
                "countAfterRestore:{}:{tickets_issued}",
                crate::clock::unix_secs(*since)
            ),
        }
    }
}

/// Everything about `rec` an administrator should be asked to look at, one item each
/// (`elections.ballotBox.review`): what [`box_trouble`] finds of its ballot box, and what the
/// crowd floor asks for. Several can hold at once, and none hides another.
#[must_use]
pub fn box_troubles(rec: &ElectionRecord, now: SystemTime) -> Vec<BoxTrouble> {
    let mut out: Vec<BoxTrouble> = box_trouble(rec, now).into_iter().collect();
    let running = matches!(
        rec.standing,
        Standing::PendingRegistration | Standing::RegistrationRefused | Standing::Registered
    );
    let opened = rec.opened_before_restore(now);
    if running
        && !(opened && now >= rec.voting_closes)
        && let (Some(b), Some(crowd_floor)) = (&rec.below_floor, rec.crowd_floor())
    {
        out.push(BoxTrouble::BelowCrowdFloor {
            since: b.since,
            eligible: b.eligible,
            crowd_floor,
            cancel_at: (!opened).then(|| rec.voting_opens - CANCEL_BELOW_FLOOR_BEFORE),
        });
    }
    if matches!(rec.standing, Standing::Registered | Standing::Closed)
        && let Some(c) = &rec.ticket_count
        && let Some(r) = &c.refusal
    {
        out.push(BoxTrouble::TicketCountRefused {
            code: r.code.clone(),
            message: r.message.clone(),
            tickets_issued: c.tickets_issued,
        });
    }
    if let Some(since) = count_held(rec)
        && let Some(crowd_floor) = rec.crowd_floor()
        && (rec.standing == Standing::Closed
            || (rec.standing == Standing::Registered && now >= rec.voting_closes))
    {
        out.push(BoxTrouble::CountAfterRestore {
            since,
            tickets_issued: rec.tickets_issued,
            crowd_floor,
        });
    }
    out
}

/// Since when `rec`'s ticket count waits for a manager: a restore found it issuing tickets, and no
/// count was fixed before the backup or agreed to since.
#[must_use]
pub fn count_held(rec: &ElectionRecord) -> Option<SystemTime> {
    rec.issuance_closed_by_restore
        .filter(|_| rec.crowd_floor().is_some() && rec.ticket_count.is_none())
}

/// What, if anything, about `rec`'s ballot box an administrator should be asked to look at
/// (`elections.ballotBox.review`). Nothing once the election is cancelled or tallied, nor for a
/// registration a cancellation has stopped.
#[must_use]
pub fn box_trouble(rec: &ElectionRecord, now: SystemTime) -> Option<BoxTrouble> {
    let overdue = |since: SystemTime| crate::clock::since(now, since) >= BOX_REVIEW_AFTER;
    match rec.standing {
        Standing::PendingRegistration
            if !rec.issuance_stopped
                && let Some(since) = rec.held_from_before =>
        {
            Some(BoxTrouble::HeldFromBefore { since })
        }
        Standing::PendingRegistration if !rec.issuance_stopped && overdue(rec.created_at) => {
            let d = rec.delivery.as_ref();
            Some(BoxTrouble::RegistrationUnanswered {
                since: rec.created_at,
                attempts: d.map_or(0, |d| d.attempts),
                last_error: d.and_then(|d| d.last_error.clone()),
            })
        }
        Standing::RegistrationRefused if !rec.issuance_stopped => {
            let r = rec.refusal.clone().unwrap_or(BoxRefusal {
                code: "unknown".into(),
                message: String::new(),
            });
            Some(BoxTrouble::RegistrationRefused {
                code: r.code,
                message: r.message,
            })
        }
        Standing::Registered | Standing::Closed => {
            let c = rec.box_contact.as_ref()?;
            if let Some(since) = c.unknown_since {
                return Some(BoxTrouble::Unknown { since });
            }
            let since = c.failing_since.filter(|s| overdue(*s))?;
            Some(BoxTrouble::Unreachable {
                since,
                failures: c.failures,
                last_error: c.last_error.clone(),
            })
        }
        _ => None,
    }
}

impl BoxTrouble {
    /// The reason `vtc/elections/show/0.7` and `list/0.6` name it by (`BallotBoxAttentionReason`),
    /// whose list is closed: `None` for what it has no word for, which only the action list says.
    #[must_use]
    pub fn reason(&self) -> Option<&'static str> {
        match self {
            // A registration the ballot box does not hold.
            Self::RegistrationUnanswered { .. } | Self::HeldFromBefore { .. } => {
                Some("registrationUnanswered")
            }
            Self::RegistrationRefused { .. } => Some("registrationRefused"),
            Self::Unreachable { .. } => Some("unreachable"),
            Self::Unknown { .. } => Some("electionUnknown"),
            Self::BelowCrowdFloor { .. }
            | Self::TicketCountRefused { .. }
            | Self::CountAfterRestore { .. } => None,
        }
    }
}

/// The longest `lastError` / refusal `message` the `BallotBox` schema admits.
const BOX_TEXT_MAX: usize = 1024;
/// The longest refusal `code` it admits.
const BOX_CODE_MAX: usize = 256;

fn bounded(s: &str, max: usize) -> String {
    match s.char_indices().nth(max) {
        Some((at, _)) => s[..at].to_string(),
        None => s.to_string(),
    }
}

/// `ballotBox` of `vtc/elections/show/0.7` (Conformance items 9 – 10): what the community has
/// heard from the election's ballot box, and under `attention` the trouble [`box_trouble`] finds,
/// for a caller holding `vtc.elections.manage` only (VTI-VOT-051). While the registration is
/// still being delivered the outage is the delivery's.
#[must_use]
pub fn ballot_box_view(rec: &ElectionRecord, now: SystemTime) -> Value {
    let stamp = |t: SystemTime| Value::String(crate::clock::secs(t));
    let mut out = serde_json::Map::new();
    let c = rec.box_contact.clone().unwrap_or_default();
    if let Some(t) = c.last_answered_at {
        out.insert("lastAnsweredAt".into(), stamp(t));
    }
    let delivering = rec.standing == Standing::PendingRegistration;
    let (since, failures, last_error) = match (&rec.delivery, delivering) {
        (Some(d), true) if d.attempts > 0 => {
            (Some(rec.created_at), d.attempts, d.last_error.clone())
        }
        (_, true) => (None, 0, None),
        (_, false) => (c.failing_since, c.failures, c.last_error),
    };
    if let Some(t) = since {
        out.insert("failingSince".into(), stamp(t));
        out.insert("failures".into(), Value::from(failures));
        if let Some(e) = last_error {
            out.insert("lastError".into(), Value::String(bounded(&e, BOX_TEXT_MAX)));
        }
    }
    if let Some(t) = c.unknown_since {
        out.insert("electionUnknownSince".into(), stamp(t));
    }
    if let Some(t) = c.probed_at {
        out.insert("probedAt".into(), stamp(t));
    }
    if let Some(trouble) = box_trouble(rec, now)
        && let Some(reason) = trouble.reason()
    {
        let mut a = serde_json::Map::new();
        a.insert("reason".into(), Value::String(reason.into()));
        match &trouble {
            BoxTrouble::RegistrationUnanswered { since, .. }
            | BoxTrouble::Unreachable { since, .. }
            | BoxTrouble::BelowCrowdFloor { since, .. }
            | BoxTrouble::CountAfterRestore { since, .. }
            | BoxTrouble::HeldFromBefore { since }
            | BoxTrouble::Unknown { since } => {
                a.insert("since".into(), stamp(*since));
            }
            BoxTrouble::RegistrationRefused { code, message }
            | BoxTrouble::TicketCountRefused { code, message, .. } => {
                if !code.is_empty() {
                    a.insert("code".into(), Value::String(bounded(code, BOX_CODE_MAX)));
                }
                a.insert(
                    "message".into(),
                    Value::String(bounded(message, BOX_TEXT_MAX)),
                );
            }
        }
        out.insert("attention".into(), Value::Object(a));
    }
    Value::Object(out)
}

/// One election.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElectionRecord {
    pub election_id: String,
    /// The manifest exactly as registered: every ticket, cast and certification is bound to it.
    pub manifest: Value,
    /// Its digest, multibase multihash.
    pub manifest_digest: String,
    pub standing: Standing,
    pub binding: bool,
    pub ballot_box: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub registration_opens: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub voting_opens: SystemTime,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub voting_closes: SystemTime,
    pub created_by: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    /// The parked action a binding creation executed from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
    /// Set durably before anything else on a cancellation, and never cleared (VTI-VOT-024).
    #[serde(default)]
    pub issuance_stopped: bool,
    /// A close was sent and the community does not know what came of it: no ticket is issued
    /// meanwhile (close item 4). Cleared only once the ballot box is known to have closed, or to
    /// be still open with no close left that could reach it; the elections sweeper finds out
    /// which (`ops::resolve_close`).
    #[serde(default)]
    pub close_in_flight: bool,
    /// With `close_in_flight`, when the latest close was sent, by the community's clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub close_sent_at: Option<SystemTime>,
    /// When a restore found this election able to issue tickets. A ticket issued after the
    /// backup was taken is not in it, so its holder could take a second one (VTI-VOT-022): no
    /// ticket is issued after a restore, ever. Never cleared. The tickets counted here may be too
    /// few, so a count of them waits for a manager ([`BoxTrouble::CountAfterRestore`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub issuance_closed_by_restore: Option<SystemTime>,
    /// A running count, written after each ticket and so behind by any whose write was cut
    /// short. Never read it alone: [`tickets_issued`] counts the tickets themselves.
    #[serde(default)]
    pub tickets_issued: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delivery: Option<Delivery>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<BoxRefusal>,
    /// Board heads kept, oldest first: `{head, document}`, the document exactly as the ballot
    /// box signed it.
    #[serde(default)]
    pub checkpoints: Vec<Value>,
    /// When the community last asked for a head, by its own clock: what checkpoints are paced
    /// by, never a time the ballot box wrote into a head.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub checkpoint_asked_at: Option<SystemTime>,
    /// Whether the head as it stood at close is among them.
    #[serde(default)]
    pub final_checkpoint: bool,
    /// The certification, once recorded: `{result, certifiedAt, auditAttestations}`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub certified: Option<Value>,
    /// A sealed or tallied-encrypted election's key, once its trustees formed it, as the ballot
    /// box reported it and checked against the dealings it reported with it (show item 6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub election_key: Option<Value>,
    /// With `election_key`: the trustees' signed steps it forms from, as received — what a
    /// voter's VTA forms the key from itself (show item 6, CONVENTIONS §9.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ceremony: Option<Value>,
    /// Whether the ballot box has accepted this community's decryption authorization
    /// (CONVENTIONS §9.7).
    #[serde(default)]
    pub decryption_authorized: bool,
    /// Under a credential roll, what `roll.memberOf` was to the community at creation; absent
    /// under every other rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub roll_party: Option<RollParty>,
    /// The ballot box's published result, verified by the community from the board and its own
    /// voting key exactly as certification verifies it, but **not certified**: `{result, head,
    /// verifiedAt}`. Kept for a board's election (`crate::boards`), whose facilitators select
    /// with the result in view and may not hold `vtc.elections.manage` (VTI-BRD-040). It decides
    /// nothing and is never shown as a certification.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verified: Option<Value>,
    /// A close or cancellation asked for by closing the election's board and not yet answered
    /// (VTI-BRD-006); the elections sweeper retries it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_end: Option<PendingEnd>,
    /// What the community has heard from the ballot box since registration ([`BoxContact`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub box_contact: Option<BoxContact>,
    /// The rules the election runs under, written before it is registered. `None` only for a
    /// record written by a build from before they were kept: an election registered then runs
    /// under the earlier rules, and one still waiting to be is asked about first
    /// (`held_from_before`). Never replaced once set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rules: Option<ElectionRules>,
    /// When the ballot box said that it holds no registration of an election a build from before
    /// `rules` left waiting: its delivery stops until a manager decides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub held_from_before: Option<SystemTime>,
    /// The count of the tickets issued, once voting has closed under a crowd floor.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ticket_count: Option<TicketCount>,
    /// Set while fewer parties than the crowd floor may vote.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub below_floor: Option<BelowFloor>,
    /// Enough parties to meet the crowd floor were counted within [`CANCEL_BELOW_FLOOR_BEFORE`]
    /// of voting opening. An election that opened without that is counted once more before any
    /// ticket is issued in it, and cancelled if they are too few.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub floor_met: bool,
    /// Nothing of the election is ever to be disclosed: too few tickets were issued, or too few
    /// ballots cast for its written answers (VTI-VOT-065, VTI-VOT-066). Never cleared.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub withheld: bool,
}

impl ElectionRecord {
    /// Whether the community counts who may vote in it before it opens: it has a crowd floor, and
    /// its roll is not a credential one, whose holders are not numbered (VTI-VOT-028).
    #[must_use]
    pub fn floor_counted(&self) -> bool {
        self.crowd_floor().is_some() && self.roll_member_of().is_none()
    }

    /// Whether voting has opened in an election a restore brought back while it was issuing
    /// tickets. The community's member list is then the backup's, not the one voting opened with.
    #[must_use]
    pub fn opened_before_restore(&self, now: SystemTime) -> bool {
        self.issuance_closed_by_restore.is_some() && now >= self.voting_opens
    }

    /// The crowd floor registered with the election: only one created under
    /// `vtc/elections/create/0.6` has one.
    #[must_use]
    pub fn crowd_floor(&self) -> Option<u64> {
        self.rules.as_ref().and_then(ElectionRules::crowd_floor)
    }

    /// Whether it is a small group vote (VTI-VOT-067), whose votes are not secret.
    #[must_use]
    pub fn is_small_group(&self) -> bool {
        matches!(
            self.rules,
            Some(ElectionRules::V0_5 {
                small_group: true,
                ..
            })
        )
    }

    /// The DID a credential roll names, when the roll is one.
    #[must_use]
    pub fn roll_member_of(&self) -> Option<&str> {
        (self.manifest["roll"]["rule"] == "credential")
            .then(|| self.manifest["roll"]["memberOf"].as_str())
            .flatten()
    }

    /// Whether the roll names a member party (VTI-VOT-015 item 3): the election is then shown
    /// only to managers, the party itself, and a reader who presents its membership.
    #[must_use]
    pub fn is_member_party_election(&self) -> bool {
        matches!(self.roll_party, Some(RollParty::MemberParty))
    }

    /// The state a reader is shown (`RegistrarState`): the record's standing, with the clock
    /// read for a registered election as the ballot box would.
    #[must_use]
    pub fn state(&self, now: SystemTime) -> &'static str {
        match self.standing {
            Standing::PendingRegistration => "pendingRegistration",
            Standing::RegistrationRefused => "registrationRefused",
            Standing::Cancelled => "cancelled",
            Standing::Tallied => "tallied",
            Standing::Closed => "closed",
            Standing::Registered if now < self.registration_opens => "registered",
            Standing::Registered if now < self.voting_opens => "registration",
            Standing::Registered if now < self.voting_closes => "voting",
            Standing::Registered => "closed",
        }
    }

    /// Whether the ballot box has registered it (whatever has happened since).
    #[must_use]
    pub fn is_registered(&self) -> bool {
        matches!(
            self.standing,
            Standing::Registered | Standing::Closed | Standing::Tallied
        )
    }
}

/// A ticket issued: the record that spends the signer's one ticket (VTI-VOT-022), and what a
/// resend of the same request is answered from (tickets/issue item 1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TicketIssued {
    pub election_id: String,
    pub signer: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub issued_at: SystemTime,
    /// The request document's `id`, and a digest of its bytes as received.
    pub doc_id: String,
    pub doc_digest: String,
    /// The pre-credential answered, kept until voting closes and then discarded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pre_credential: Option<String>,
}

const ELECTION_PREFIX: &str = "election:";
const TICKET_PREFIX: &str = "ticket:";

fn election_key(election_id: &str) -> String {
    format!("{ELECTION_PREFIX}{election_id}")
}

/// Hashed, so a DID's length or characters never shape the key.
fn ticket_key(election_id: &str, signer: &str) -> String {
    let mut h = Sha256::new();
    for part in [election_id, signer] {
        h.update((part.len() as u64).to_be_bytes());
        h.update(part.as_bytes());
    }
    format!("{TICKET_PREFIX}{election_id}:{}", hex::encode(h.finalize()))
}

/// The election under `election_id`.
///
/// # Errors
/// A store failure.
pub async fn get(
    ks: &KeyspaceHandle,
    election_id: &str,
) -> Result<Option<ElectionRecord>, AppError> {
    ks.get(election_key(election_id)).await
}

/// Write `record` whole. Only for a record nobody else can be writing — one just made, or
/// one written under [`WRITE_LOCK`]; every change to a stored election goes through
/// [`update`].
///
/// # Errors
/// A store failure.
pub async fn put(ks: &KeyspaceHandle, record: &ElectionRecord) -> Result<(), AppError> {
    ks.insert(election_key(&record.election_id), record).await
}

/// Every change to a stored election is a read, a change and a write under this lock, so two
/// writers — a task, the board's closing in the background, the sweeper's tick — never write
/// over what the other just wrote. Held only from the read to the write, never across a call
/// to the ballot box (R1.3).
pub(crate) static WRITE_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Apply `change` to the election under `election_id` as it is stored now, and write it:
/// `None` when there is no such election. `change` sets only the fields its caller decided,
/// never a whole record read earlier.
///
/// # Errors
/// A store failure.
pub async fn update<T>(
    ks: &KeyspaceHandle,
    election_id: &str,
    change: impl FnOnce(&mut ElectionRecord) -> T,
) -> Result<Option<T>, AppError> {
    let _guard = WRITE_LOCK.lock().await;
    let Some(mut rec) = get(ks, election_id).await? else {
        return Ok(None);
    };
    let out = change(&mut rec);
    put(ks, &rec).await?;
    Ok(Some(out))
}

/// Write `record` only when no election holds its identifier: `false` when one does.
///
/// # Errors
/// A store failure.
pub async fn put_new(ks: &KeyspaceHandle, record: &ElectionRecord) -> Result<bool, AppError> {
    ks.insert_if_absent(election_key(&record.election_id), record)
        .await
}

/// Remove the election (a registration the ballot box refused at once records nothing).
///
/// # Errors
/// A store failure.
pub async fn remove(ks: &KeyspaceHandle, election_id: &str) -> Result<(), AppError> {
    ks.remove(election_key(election_id)).await
}

/// Every election.
///
/// # Errors
/// A store failure, or a record that does not parse.
pub async fn all(ks: &KeyspaceHandle) -> Result<Vec<ElectionRecord>, AppError> {
    ks.prefix_iter_raw(ELECTION_PREFIX)
        .await?
        .into_iter()
        .map(|(_, v)| {
            serde_json::from_slice(&v)
                .map_err(|e| AppError::Internal(format!("an election record does not parse: {e}")))
        })
        .collect()
}

/// The ticket `signer` took for `election_id`.
///
/// # Errors
/// A store failure.
pub async fn ticket(
    ks: &KeyspaceHandle,
    election_id: &str,
    signer: &str,
) -> Result<Option<TicketIssued>, AppError> {
    ks.get(ticket_key(election_id, signer)).await
}

/// Record a ticket. `false` when `signer` already holds one for the election.
///
/// # Errors
/// A store failure.
pub async fn put_ticket(ks: &KeyspaceHandle, t: &TicketIssued) -> Result<bool, AppError> {
    ks.insert_if_absent(ticket_key(&t.election_id, &t.signer), t)
        .await
}

/// Copy every ticket `from` holds, in every election, to `to` — never over one `to` already
/// holds. Idempotent: a rotation retried after a failure copies nothing twice.
///
/// # Errors
/// A store failure, or a record that does not parse.
pub async fn carry_tickets(ks: &KeyspaceHandle, from: &str, to: &str) -> Result<usize, AppError> {
    let mut carried = 0;
    for (_, v) in ks.prefix_iter_raw(TICKET_PREFIX).await? {
        let t: TicketIssued = serde_json::from_slice(&v)
            .map_err(|e| AppError::Internal(format!("a ticket record does not parse: {e}")))?;
        if t.signer != from {
            continue;
        }
        let moved = TicketIssued {
            signer: to.to_string(),
            ..t
        };
        if put_ticket(ks, &moved).await? {
            carried += 1;
        }
    }
    Ok(carried)
}

/// Every ticket of one election (to discard stored pre-credentials after voting closes).
///
/// # Errors
/// A store failure, or a record that does not parse.
pub async fn tickets(
    ks: &KeyspaceHandle,
    election_id: &str,
) -> Result<Vec<TicketIssued>, AppError> {
    ks.prefix_iter_raw(format!("{TICKET_PREFIX}{election_id}:"))
        .await?
        .into_iter()
        .map(|(_, v)| {
            serde_json::from_slice(&v)
                .map_err(|e| AppError::Internal(format!("a ticket record does not parse: {e}")))
        })
        .collect()
}

/// How many tickets the community issued for `rec`: what `show` tells a manager and what
/// certification holds the count to (VTI-VOT-072).
///
/// Counted from the ticket records, which are written before a ticket is answered. A rotation
/// copies a record to the party's new DID ([`carry_tickets`]) with the request it answered, so
/// one issue is one distinct request: its `doc_digest` covers the whole signed document, its
/// issuer included, and no two parties can share one. The election's own running count is behind
/// when its write failed after the ticket's, and never ahead, so the larger of the two is taken.
///
/// # Errors
/// A store failure, or a ticket record that does not parse.
pub async fn tickets_issued(ks: &KeyspaceHandle, rec: &ElectionRecord) -> Result<u64, AppError> {
    let held = tickets(ks, &rec.election_id).await?;
    let issues: std::collections::HashSet<(&str, &str)> = held
        .iter()
        .map(|t| (t.doc_id.as_str(), t.doc_digest.as_str()))
        .collect();
    Ok(rec.tickets_issued.max(issues.len() as u64))
}

/// Overwrite a ticket record (to discard its pre-credential).
///
/// # Errors
/// A store failure.
pub async fn replace_ticket(ks: &KeyspaceHandle, t: &TicketIssued) -> Result<(), AppError> {
    ks.insert(ticket_key(&t.election_id, &t.signer), t).await
}

/// Remove every ticket record of `election_id` — the community's record of the tickets it
/// issued, which a deleted board's election does not keep (VTI-BRD-007). Returns how many.
///
/// # Errors
/// A store failure.
pub async fn remove_tickets(ks: &KeyspaceHandle, election_id: &str) -> Result<usize, AppError> {
    let rows = ks
        .prefix_iter_raw(format!("{TICKET_PREFIX}{election_id}:"))
        .await?;
    let n = rows.len();
    for (k, _) in rows {
        ks.remove(k).await?;
    }
    Ok(n)
}

const TOMBSTONE_PREFIX: &str = "tombstone:";

/// Keep `t` (VTI-BRD-007).
///
/// # Errors
/// A store failure.
pub async fn put_tombstone(ks: &KeyspaceHandle, t: &Tombstone) -> Result<(), AppError> {
    ks.insert(format!("{TOMBSTONE_PREFIX}{}", t.election_id), t)
        .await
}

/// The tombstone of `election_id`, if one is kept.
///
/// # Errors
/// A store failure.
pub async fn tombstone(
    ks: &KeyspaceHandle,
    election_id: &str,
) -> Result<Option<Tombstone>, AppError> {
    ks.get(format!("{TOMBSTONE_PREFIX}{election_id}")).await
}

/// Every tombstone kept.
///
/// # Errors
/// A store failure, or a record that does not parse.
pub async fn tombstones(ks: &KeyspaceHandle) -> Result<Vec<Tombstone>, AppError> {
    ks.prefix_iter_raw(TOMBSTONE_PREFIX)
        .await?
        .into_iter()
        .map(|(_, v)| {
            serde_json::from_slice(&v)
                .map_err(|e| AppError::Internal(format!("a tombstone does not parse: {e}")))
        })
        .collect()
}

/// Remove the tombstone of `election_id` (VTI-BRD-008).
///
/// # Errors
/// A store failure.
pub async fn remove_tombstone(ks: &KeyspaceHandle, election_id: &str) -> Result<(), AppError> {
    ks.remove(format!("{TOMBSTONE_PREFIX}{election_id}")).await
}

const PRESENTATION_PREFIX: &str = "presented:";

/// A read document whose presentation was accepted (show/0.6 Conformance item 8.1), kept for
/// the acceptance window so the same document cannot be accepted twice (VTI-CRD-022). Only its
/// `id`: never the presentation, the credential or a claim of it (VTI-CRD-042).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PresentationAccepted {
    #[serde(with = "affinidi_time::serde_rfc3339")]
    until: SystemTime,
}

fn presentation_key(doc_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(doc_id.as_bytes());
    format!("{PRESENTATION_PREFIX}{}", hex::encode(h.finalize()))
}

/// Whether a presentation was already accepted in the document `doc_id`, within its window.
///
/// # Errors
/// A store failure.
pub async fn presentation_accepted(
    ks: &KeyspaceHandle,
    doc_id: &str,
    now: SystemTime,
) -> Result<bool, AppError> {
    let seen: Option<PresentationAccepted> = ks.get(presentation_key(doc_id)).await?;
    Ok(seen.is_some_and(|s| s.until > now))
}

/// Record that a presentation was accepted in `doc_id`, until `until`. `false` when one already
/// was and its window has not passed.
///
/// # Errors
/// A store failure.
pub async fn accept_presentation(
    ks: &KeyspaceHandle,
    doc_id: &str,
    until: SystemTime,
    now: SystemTime,
) -> Result<bool, AppError> {
    if presentation_accepted(ks, doc_id, now).await? {
        return Ok(false);
    }
    ks.insert(presentation_key(doc_id), &PresentationAccepted { until })
        .await?;
    Ok(true)
}

/// Forget accepted presentations whose window has passed. Returns how many.
///
/// # Errors
/// A store failure.
pub async fn prune_presentations(ks: &KeyspaceHandle, now: SystemTime) -> Result<usize, AppError> {
    let mut gone = 0;
    for (key, raw) in ks
        .prefix_iter_raw(PRESENTATION_PREFIX.as_bytes().to_vec())
        .await?
    {
        let expired =
            serde_json::from_slice::<PresentationAccepted>(&raw).map_or(true, |p| p.until <= now);
        if expired {
            ks.remove(key).await?;
            gone += 1;
        }
    }
    Ok(gone)
}

/// A registered election opening tomorrow, for tests.
#[cfg(all(test, feature = "voting"))]
pub(crate) fn test_record(now: SystemTime) -> ElectionRecord {
    tests::record(now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock;

    #[test]
    fn a_ballot_box_is_brought_to_an_administrator_only_once_it_needs_one() {
        let now = SystemTime::now();
        let mut rec = record(now);
        // Registered and answering, or never asked yet: nothing.
        assert_eq!(box_trouble(&rec, now), None);

        // A registration unanswered for less than a day is the sweeper's; after, an item.
        rec.standing = Standing::PendingRegistration;
        rec.created_at = now - clock::hours(23);
        assert_eq!(box_trouble(&rec, now), None);
        rec.created_at = now - clock::hours(25);
        assert!(matches!(
            box_trouble(&rec, now),
            Some(BoxTrouble::RegistrationUnanswered { .. })
        ));
        // A cancellation stops it.
        rec.issuance_stopped = true;
        assert_eq!(box_trouble(&rec, now), None);
        rec.issuance_stopped = false;

        rec.standing = Standing::RegistrationRefused;
        assert!(matches!(
            box_trouble(&rec, now),
            Some(BoxTrouble::RegistrationRefused { .. })
        ));

        // A registered election's box: unreachable for a day, or no longer holding it at once.
        rec.standing = Standing::Registered;
        rec.box_contact = Some(BoxContact {
            failing_since: Some(now - clock::hours(2)),
            failures: 3,
            ..BoxContact::default()
        });
        assert_eq!(box_trouble(&rec, now), None);
        rec.box_contact.as_mut().unwrap().failing_since = Some(now - clock::hours(25));
        let unreachable = box_trouble(&rec, now).unwrap();
        assert!(matches!(
            unreachable,
            BoxTrouble::Unreachable { failures: 3, .. }
        ));
        rec.box_contact.as_mut().unwrap().unknown_since = Some(now);
        let unknown = box_trouble(&rec, now).unwrap();
        assert!(matches!(unknown, BoxTrouble::Unknown { .. }));
        // Each trouble is its own item.
        assert_ne!(unreachable.episode(), unknown.episode());

        // Over once the election is.
        rec.standing = Standing::Cancelled;
        assert_eq!(box_trouble(&rec, now), None);
    }

    /// `vtc/elections/show/0.7` Conformance items 9 – 10: the view says only what the community
    /// heard, the delivery's outage while the registration is pending, and the trouble
    /// `box_trouble` finds under `attention` — bounded to the schema.
    #[test]
    fn the_ballot_box_view_reports_what_the_community_heard_and_why_it_needs_an_administrator() {
        let now = SystemTime::now();
        let mut rec = record(now);
        // Never asked: an empty object.
        assert_eq!(ballot_box_view(&rec, now), serde_json::json!({}));

        // Answering: when it last answered, nothing else.
        rec.box_contact = Some(BoxContact {
            last_answered_at: Some(now - clock::hours(1)),
            probed_at: Some(now - clock::hours(1)),
            ..BoxContact::default()
        });
        let v = ballot_box_view(&rec, now);
        assert!(v.get("lastAnsweredAt").is_some() && v.get("probedAt").is_some());
        assert!(v.get("failingSince").is_none() && v.get("attention").is_none());

        // Unanswering for a day: the outage, and attention naming it.
        let c = rec.box_contact.as_mut().unwrap();
        c.failing_since = Some(now - clock::hours(25));
        c.failures = 7;
        c.last_error = Some("x".repeat(5000));
        let v = ballot_box_view(&rec, now);
        assert_eq!(v["failures"], 7);
        assert_eq!(
            v["lastError"].as_str().unwrap().chars().count(),
            BOX_TEXT_MAX
        );
        assert_eq!(v["attention"]["reason"], "unreachable");
        assert_eq!(v["attention"]["since"], v["failingSince"]);

        // Still being registered: the delivery's attempts, not the contact's.
        rec.box_contact = None;
        rec.standing = Standing::PendingRegistration;
        rec.created_at = now - clock::hours(30);
        rec.delivery = Some(Delivery {
            attempts: 4,
            next_at: now,
            last_error: Some("timed out".into()),
        });
        let v = ballot_box_view(&rec, now);
        assert_eq!(v["failures"], 4);
        assert_eq!(v["lastError"], "timed out");
        assert_eq!(v["attention"]["reason"], "registrationUnanswered");

        // Refused: the box's code and message, no `since`.
        rec.standing = Standing::RegistrationRefused;
        rec.refusal = Some(BoxRefusal {
            code: "voting/election/register:communityUnknown".into(),
            message: "not served here".into(),
        });
        let a = &ballot_box_view(&rec, now)["attention"];
        assert_eq!(a["reason"], "registrationRefused");
        assert_eq!(a["code"], "voting/election/register:communityUnknown");
        assert!(a.get("since").is_none());

        // Never once the election is over.
        rec.standing = Standing::Cancelled;
        assert!(ballot_box_view(&rec, now).get("attention").is_none());
    }

    #[test]
    fn a_record_written_before_box_contact_reads_with_none() {
        let mut v = serde_json::to_value(record(SystemTime::now())).unwrap();
        v.as_object_mut().unwrap().remove("boxContact");
        let rec: ElectionRecord = serde_json::from_value(v).unwrap();
        assert!(rec.box_contact.is_none());
    }

    pub(super) fn record(now: SystemTime) -> ElectionRecord {
        ElectionRecord {
            election_id: "agm".into(),
            manifest: Value::Null,
            manifest_digest: "z".into(),
            standing: Standing::Registered,
            binding: false,
            ballot_box: "did:key:z6MkBox".into(),
            registration_opens: now + clock::days(1),
            voting_opens: now + clock::days(2),
            voting_closes: now + clock::days(3),
            created_by: "did:key:z6MkAdmin".into(),
            created_at: now,
            action_id: None,
            issuance_stopped: false,
            close_in_flight: false,
            close_sent_at: None,
            issuance_closed_by_restore: None,
            tickets_issued: 0,
            delivery: None,
            refusal: None,
            checkpoints: Vec::new(),
            checkpoint_asked_at: None,
            final_checkpoint: false,
            certified: None,
            election_key: None,
            ceremony: None,
            decryption_authorized: false,
            roll_party: None,
            verified: None,
            pending_end: None,
            box_contact: None,
            rules: Some(ElectionRules::Earlier),
            held_from_before: None,
            ticket_count: None,
            below_floor: None,
            floor_met: false,
            withheld: false,
        }
    }

    #[test]
    fn a_registered_election_reads_its_state_off_the_clock() {
        let now = SystemTime::now();
        let r = record(now);
        assert_eq!(r.state(now), "registered");
        assert_eq!(r.state(now + clock::hours(25)), "registration");
        assert_eq!(r.state(now + clock::hours(49)), "voting");
        assert_eq!(r.state(now + clock::hours(73)), "closed");
        let cancelled = ElectionRecord {
            standing: Standing::Cancelled,
            ..r
        };
        assert_eq!(cancelled.state(now + clock::hours(49)), "cancelled");
    }

    /// VTI-VOT-022: a rotation carries the party's tickets to its new DID, so the new DID is
    /// refused a second ticket; another party's tickets stay where they are, and carrying again
    /// copies nothing twice.
    #[tokio::test]
    async fn vot_022_a_rotation_carries_the_tickets_to_the_new_did() {
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::test_fixture::open_with_keyspaces(
            &dir.path().join("db"),
            &["elections"],
        )
        .unwrap();
        let ks = store.keyspace("elections").unwrap();
        let ticket = |election: &str, signer: &str| TicketIssued {
            election_id: election.into(),
            signer: signer.into(),
            issued_at: SystemTime::now(),
            doc_id: "urn:uuid:1".into(),
            doc_digest: "z".into(),
            pre_credential: None,
        };
        for t in [
            ticket("agm", "did:key:A"),
            ticket("budget", "did:key:A"),
            ticket("agm", "did:key:C"),
        ] {
            assert!(put_ticket(&ks, &t).await.unwrap());
        }
        assert_eq!(
            carry_tickets(&ks, "did:key:A", "did:key:B").await.unwrap(),
            2
        );
        for election in ["agm", "budget"] {
            let carried = super::ticket(&ks, election, "did:key:B").await.unwrap();
            assert_eq!(carried.unwrap().signer, "did:key:B");
            assert!(
                !put_ticket(&ks, &ticket(election, "did:key:B"))
                    .await
                    .unwrap()
            );
        }
        assert!(
            super::ticket(&ks, "budget", "did:key:C")
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            carry_tickets(&ks, "did:key:A", "did:key:B").await.unwrap(),
            0
        );
    }

    /// VTI-VOT-072: one issue is counted once, however many DIDs its record was carried to and
    /// whether or not the election's running count was written.
    #[tokio::test]
    async fn vot_072_tickets_issued_counts_each_issue_once() {
        let dir = tempfile::tempdir().unwrap();
        let store = vti_common::store::test_fixture::open_with_keyspaces(
            &dir.path().join("db"),
            &["elections"],
        )
        .unwrap();
        let ks = store.keyspace("elections").unwrap();
        let mut rec = record(SystemTime::now());
        for (election, signer, digest) in [
            ("agm", "did:key:A", "d1"),
            ("agm", "did:key:C", "d2"),
            ("agm.2", "did:key:A", "d3"),
        ] {
            let t = TicketIssued {
                election_id: election.into(),
                signer: signer.into(),
                issued_at: SystemTime::now(),
                // A party chooses its document's `id`, so two may share one.
                doc_id: "urn:uuid:1".into(),
                doc_digest: digest.into(),
                pre_credential: None,
            };
            assert!(put_ticket(&ks, &t).await.unwrap());
        }
        for (from, to) in [("did:key:A", "did:key:B"), ("did:key:B", "did:key:D")] {
            carry_tickets(&ks, from, to).await.unwrap();
        }
        // The running count was never written.
        assert_eq!(tickets_issued(&ks, &rec).await.unwrap(), 2);
        // A running count ahead of the records held is what was issued.
        rec.tickets_issued = 3;
        assert_eq!(tickets_issued(&ks, &rec).await.unwrap(), 3);
    }

    #[test]
    fn a_record_written_before_close_sent_at_reads_with_none() {
        let mut v = serde_json::to_value(record(SystemTime::now())).unwrap();
        assert!(v.as_object_mut().unwrap().remove("closeSentAt").is_none());
        let rec: ElectionRecord = serde_json::from_value(v).unwrap();
        assert!(rec.close_sent_at.is_none());
    }

    #[test]
    fn ticket_keys_separate_elections_and_signers() {
        assert_ne!(ticket_key("a", "did:x"), ticket_key("a", "did:y"));
        assert_ne!(ticket_key("a", "did:x"), ticket_key("b", "did:x"));
        assert!(ticket_key("a", "did:x").starts_with("ticket:a:"));
    }
}
