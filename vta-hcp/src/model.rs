//! The records the HCP provider stores (hcp.md §4.1, §5.2, §8, §10).
//!
//! Requirements: HCP 6.1.5 (the grant), 3.2.8 and 6.1.6 (the registration and
//! the consent evidence), 6.2.3 (the notice), 4.2 (entries).
//!
//! A stored grant keeps the wire [`Grant`](grants_request::Grant) exactly as it
//! was issued, beside the VTA's own bookkeeping, rather than a hand-written
//! mirror of it (the root `CLAUDE.md`, "Trust Task wire types come from the
//! generated `vti-specs` crates"). An entry keeps the `hcp/entries/create`
//! payload it was written from, with the `accessToken` taken out before it is
//! stored: a token is never stored, only its hash (hcp.md §4.2).
//!
//! Which keyspace holds what:
//!
//! | Record | Keyspace | Backup (§10) |
//! |---|---|---|
//! | [`GrantRecord`] | `hcp_grants` | backed up |
//! | [`ClientRegistration`] | `hcp_clients` | backed up |
//! | [`TokenRecord`] | `hcp_tokens` | excluded: never restored |
//! | [`ManagementTokenRecord`] | `hcp_tokens` | excluded: never restored |
//! | [`Tombstone`] | `hcp_tombstones` | backed up; never removed within one store |
//! | [`HoldRecord`] | `hcp_holds` | excluded |
//! | [`EntryRecord`] | `hcp_entries` | backed up |
//! | [`EntryRecord`], a superseded version | `hcp_entries` | backed up |
//! | [`DirectiveRecord`] | `hcp_directives` | backed up |
//! | [`RuleRecord`] | `hcp_directives` | backed up |
//! | [`NoticeRecord`] | `hcp_notices` | backed up |
//! | [`ManagementClientRecord`] | `hcp_settings` | backed up |

#![allow(deprecated)] // a held write is create 0.1's shape, which 0.2 adds only request metadata to.

use std::fmt;
use std::num::NonZeroU64;

use serde::{Deserialize, Serialize};
use std::time::SystemTime;

use crate::ctx::Vid;
use crate::wire::{directives_set, entries_create, grants_request, rules_set};

macro_rules! urn_id {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(String);

        impl $name {
            /// A fresh `urn:uuid:` identifier (v4).
            #[must_use]
            pub fn mint() -> Self {
                Self(format!("urn:uuid:{}", uuid::Uuid::new_v4()))
            }

            /// Wrap an identifier as a request or a stored row carries it.
            #[must_use]
            pub fn new(id: impl Into<String>) -> Self {
                Self(id.into())
            }

            /// The identifier.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), self.0)
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }
    };
}

/// Whether `s` may be one segment of a store key: it holds no NUL and no other
/// ASCII control character (U+0000–U+001F, U+007F).
///
/// The HCP keyspaces separate a key's segments with `\0` (`hold:<threadId>\0
/// <issuer>`, `version:<entryId>\0<n>`, the one store's `hcpver:<ctx>\0<id>\0
/// <n>`), and a hiding store splits each key at those separators before it
/// tokenises each segment (`vta_keyspaces::layouts`). A NUL inside a value
/// would move a segment boundary, so a value received from outside that
/// becomes a key segment (a `threadId`, an `entryId`, an imported entry's
/// `id`) is refused at the boundary with `malformedRequest` when this is
/// false. The other control characters are refused with it: none belongs in an
/// identifier, and U+001F separates keys elsewhere in the VTA.
#[must_use]
pub fn is_key_segment(s: &str) -> bool {
    !s.bytes().any(|b| b.is_ascii_control())
}

urn_id!(
    /// A grant's `grantId` (HCP 6.1.5): a URN, minted at issue.
    GrantId
);
urn_id!(
    /// An entry's id (HCP 4.2). Never on the wire to a Context Client, which
    /// sees only a grant-scoped `ref` (HCP 7.4).
    EntryId
);
urn_id!(
    /// A directive's `directiveId` (HCP 6.4): a URN, minted when it is set and
    /// stable for its life.
    DirectiveId
);
urn_id!(
    /// A standing rule's `ruleId` (HCP 6.3): a URN, minted when it is set and
    /// stable for its life.
    RuleId
);
urn_id!(
    /// A revocation notice's `noticeId`: stable across every attempt, each a
    /// fresh document (hcp.md §8; the suite's question 16).
    NoticeId
);

/// How the person's affirmative act was made (HCP 6.1.6; carried on
/// `grant.issued`, HCP 8.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConsentEvidence {
    /// The modality of the act: `task-consent` in V0 (Keyring's signed
    /// `task-consent/decision`), `oauth` from V3.
    pub modality: String,
    /// The authentication context of the act, as Keyring reported it (the
    /// biometric or passcode gate on the decision).
    pub acr: Option<String>,
    /// When the decision was accepted.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub decided_at: SystemTime,
}

/// A grant as the VTA keeps it, in `hcp_grants` under `grant:<grantId>`.
///
/// Live-ness is not a field: the per-request check reads the tombstone, then
/// the expiry, and only then this record. A restored grant comes back with no
/// token (token hashes are never restored) and no hold, and the restore
/// tombstones it ([`crate::revoke::end_restored_grants`], hcp.md §10).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GrantRecord {
    /// The grant as issued on the wire, `status` included as it was at issue.
    pub grant: grants_request::Grant,
    /// The client VID, the token binding's anchor: the issuer of the request
    /// the grant answered (`client.id`).
    pub client: Vid,
    /// The (`threadId`, `issuer`) the grant was issued on, for a resubmission
    /// within the hour.
    pub hold: HoldKey,
    /// The person's act.
    pub consent: ConsentEvidence,
    /// When the first response for the grant was sent; a resubmission is
    /// answered with a new token for the same grant until an hour after it.
    /// For a grant issued by an election, when the election issued it.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub first_response_at: SystemTime,
    /// The person's election, for a grant whose request asked for
    /// persistence; `None` for one that did not ask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub election: Option<ElectionRecord>,
}

impl GrantRecord {
    /// The grant's id.
    #[must_use]
    pub fn grant_id(&self) -> GrantId {
        GrantId::new(self.grant.grant_id.to_string())
    }

    /// The grant's `expiresAt`, or `None` for a persistent grant.
    #[must_use]
    pub fn expires_at(&self) -> Option<SystemTime> {
        self.grant.expires_at.as_ref().map(|t| t.system_time())
    }

    /// The grant as the wire carries it: the grant as issued, naming the
    /// request it was approved from (`requestThreadId`, the held request's
    /// `threadId`, which is the consent request's `parentThreadId`; the
    /// suite's question 63). Taken from the stored hold, so a grant stored
    /// before the member existed carries it too; omitted when the hold has no
    /// thread, never written as `""`.
    pub fn wire_grant(&self) -> Result<serde_json::Value, serde_json::Error> {
        let mut grant = serde_json::to_value(&self.grant)?;
        if !self.hold.thread_id.is_empty()
            && let Some(o) = grant.as_object_mut()
        {
            o.insert(
                "requestThreadId".to_owned(),
                serde_json::Value::String(self.hold.thread_id.clone()),
            );
        }
        Ok(grant)
    }
}

/// A client registered at the person's first approval of its request
/// (hcp.md §5.2, §11 decision 10; the suite's question 52), in `hcp_clients`
/// under `client:<vid>`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientRegistration {
    /// The client VID (`client.id`).
    pub client: Vid,
    /// The name the person confirmed; never one the request supplied.
    pub name: String,
    /// The Client Operator, from VTA configuration.
    pub operator: grants_request::Named,
    /// Where revocation notices go (`hcp/grants/revoked`, "Parties"): the
    /// `issuer` VID in V0.
    pub notice_vid: Vid,
    /// When the person approved.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub registered_at: SystemTime,
}

/// One live token, in `hcp_tokens` under `token:<sha256 hex>`. The key is the
/// hash; the value never holds the token.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TokenRecord {
    /// The grant the token was minted under.
    pub grant_id: GrantId,
    /// When it was minted. It expires with its grant (hcp.md §11 decision 21).
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub minted_at: SystemTime,
}

/// One live Management Client token, in `hcp_tokens` under
/// `mgmt:<sha256 hex>` (hcp.md §4.4, "Management tokens"). The key is the
/// hash; the value never holds the token. It is the credential the Management
/// Client presents in a request's `accessToken` (HCP 3.2.3, 9.3): it names no
/// grant, since governance and the person's own reads and writes are under
/// none.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagementTokenRecord {
    /// The Management Client it was minted for: the enrolled admin DID, which
    /// must be the sender and the proven `issuer` of every request presenting
    /// it.
    pub management_client: Vid,
    /// When it was minted.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub minted_at: SystemTime,
    /// When it stops being honoured
    /// ([`crate::policy::MANAGEMENT_TOKEN_LIFETIME`] after minting).
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub expires_at: SystemTime,
}

/// A revoked grant, in `hcp_tombstones` under `tomb:<grantId>`. Written before
/// anything else a revocation does, and never removed (hcp.md §8).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Tombstone {
    /// The grant.
    pub grant_id: GrantId,
    /// When it was revoked.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub revoked_at: SystemTime,
    /// Who revoked it: the Management Client's admin DID in V0.
    pub revoked_by: Vid,
}

/// A hold's key: (`threadId`, `issuer`) (hcp.md §5.2; the suite's
/// `hcp/grants/request` "Holding while the person decides", rule 3).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HoldKey {
    /// The held request's `threadId`.
    pub thread_id: String,
    /// The held request's proven `issuer`.
    pub issuer: Vid,
}

/// How a hold ended. Each end answers every later resubmission on the thread
/// with the same `permissionDenied`, and the thread is never reopened
/// (hcp.md §5.2, §11 decision 18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum HoldEnd {
    /// The person declined.
    Declined,
    /// Not decided within the hold's lifetime (300 s, VTA policy).
    TimedOut,
    /// Approved, and the hour after the first response has passed, or the
    /// grant ended.
    Closed,
}

/// Where a hold stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "state")]
#[non_exhaustive]
pub enum HoldState {
    /// Waiting on the person.
    Pending,
    /// Approved: the grant it produced.
    Approved {
        /// The grant.
        grant_id: GrantId,
    },
    /// Approved, for a request that asked for persistence: the grant waits on
    /// the person's separate election (HCP 6.1.4; the suite's
    /// `hcp/grants/elect`), until [`HoldRecord::elect_by`]. Nothing is issued
    /// yet; the approval is kept here, so it is never spent without a grant.
    AwaitingElection {
        /// The person's approval.
        evidence: ConsentEvidence,
    },
    /// Ended; kept for as long as a resubmission on the thread would be
    /// accepted.
    Ended {
        /// How.
        end: HoldEnd,
    },
}

/// A held `hcp/grants/request`, in `hcp_holds` under
/// `hold:<threadId>\0<issuer>` (task A3 owns its life).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HoldRecord {
    /// The key.
    pub key: HoldKey,
    /// Hex SHA-256 of the held request's canonical payload; a resubmission
    /// whose payload differs is `malformedRequest`.
    pub payload_digest: String,
    /// The held request's payload, to issue the grant from on approval.
    pub payload: grants_request::Payload,
    /// When it was first received.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub received_at: SystemTime,
    /// When it times out undecided.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub expires_at: SystemTime,
    /// Where it stands.
    pub state: HoldState,
    /// For a request that asked for persistence, the instant until which the
    /// person's election is accepted (the suite's `hcp/grants/request` 0.2,
    /// rule 7): fixed when the request is put to the person, after the latest
    /// approval. `None` for a request that did not ask.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub elect_by: Option<SystemTime>,
}

impl HoldRecord {
    /// Whether the held request asked for `grantType: persistent`.
    #[must_use]
    pub fn asks_persistence(&self) -> bool {
        matches!(
            self.payload.grant_type,
            Some(grants_request::PayloadGrantType::Persistent)
        )
    }
}

/// A held request the provider fetched from its client, the site, at the
/// Management Client's ask (the suite's `hcp/grants/fetch-request` 0.1,
/// question 77), in `hcp_holds` under `fetched:<threadId>\0<issuer>` beside
/// its hold and forgotten with it. The site did not send the request and is
/// not polling, so once the person approves the grant is pushed to it with
/// `hcp/grants/issued` (question 78); this record says the hold is one of
/// those, and how that push stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct FetchedRequest {
    /// The hold: the fetched request's `threadId` and its proven `issuer`, the
    /// site.
    pub key: HoldKey,
    /// The `hcp/grants/request` Type URI the site signed it at (bare), which
    /// the pushed response answers at.
    pub request_type: String,
    /// The Management Client that asked for the fetch.
    pub asked_by: Vid,
    /// When the provider held it.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub fetched_at: SystemTime,
    /// How the grant's push stands.
    pub delivery: FetchedDelivery,
}

impl FetchedRequest {
    /// A request just fetched and held: nothing pushed yet.
    #[must_use]
    pub fn new(
        key: HoldKey,
        request_type: impl Into<String>,
        asked_by: Vid,
        fetched_at: SystemTime,
    ) -> Self {
        Self {
            key,
            request_type: request_type.into(),
            asked_by,
            fetched_at,
            delivery: FetchedDelivery::Awaiting,
        }
    }

    /// Whether the push is still owed: nothing acknowledged, refused or ended.
    #[must_use]
    pub fn owed(&self) -> bool {
        matches!(
            self.delivery,
            FetchedDelivery::Awaiting | FetchedDelivery::Pushing { .. }
        )
    }

    /// The `threadId` of the `hcp/grants/issued` push, once one was queued.
    #[must_use]
    pub fn push_thread(&self) -> Option<&str> {
        match &self.delivery {
            FetchedDelivery::Pushing { thread, .. }
            | FetchedDelivery::Acknowledged { thread, .. }
            | FetchedDelivery::Refused { thread, .. } => Some(thread),
            _ => None,
        }
    }
}

/// Where the `hcp/grants/issued` push for a fetched request stands.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "state")]
#[non_exhaustive]
pub enum FetchedDelivery {
    /// Held, or approved and not yet pushed.
    Awaiting,
    /// Pushed on `thread` (every attempt shares it), first at `first_at`,
    /// under `grant_id`; not yet acknowledged.
    Pushing {
        /// The push's `threadId`.
        thread: String,
        /// The grant pushed.
        grant_id: GrantId,
        /// When the first attempt was queued: the hour of retries runs from
        /// here.
        #[serde(with = "affinidi_time::serde_rfc3339")]
        first_at: SystemTime,
    },
    /// The site acknowledged the grant.
    Acknowledged {
        /// The push's `threadId`.
        thread: String,
        /// The grant acknowledged.
        grant_id: GrantId,
        /// When.
        #[serde(with = "affinidi_time::serde_rfc3339")]
        at: SystemTime,
    },
    /// The site refused the push for good (`hcp/grants/issued:unknownRequest`
    /// or another non-retryable error): no further attempt.
    Refused {
        /// The push's `threadId`.
        thread: String,
        /// When.
        #[serde(with = "affinidi_time::serde_rfc3339")]
        at: SystemTime,
    },
    /// Nothing more will be pushed: the request was declined, its hold
    /// expired, or the hour after approval passed.
    Ended,
}

/// How the person's election of persistence ended (HCP 6.1.4; the suite's
/// `hcp/grants/request` 0.2 `election`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum ElectionOutcome {
    /// The person elected persistence.
    Persistent,
    /// The person kept the grant temporary.
    Declined,
    /// No election arrived by `electBy`: temporary, HCP's default.
    None,
}

impl ElectionOutcome {
    /// The wire value (`persistent`, `declined`, `none`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Persistent => "persistent",
            Self::Declined => "declined",
            Self::None => "none",
        }
    }
}

/// The election a grant was issued under, for a request that asked for
/// persistence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ElectionRecord {
    /// How it ended.
    pub outcome: ElectionOutcome,
    /// The modality the election was made through, as the Management Client
    /// reported it; `None` where none was made, or none was reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modality: Option<String>,
}

/// Who wrote an entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
#[non_exhaustive]
pub enum EntryAuthorRecord {
    /// The person, through the Management Client, under no grant.
    Person {
        /// The admin DID.
        admin: Vid,
    },
    /// A Context Client, under a grant.
    Client {
        /// The client VID.
        client: Vid,
        /// The grant.
        grant_id: GrantId,
    },
    /// Loaded from another provider's export by `hcp/import` (HCP 5.4.3): the
    /// person, through the Management Client, under no grant. The exported
    /// `record.provenance`, confirmation records included, is kept as it
    /// was exported and shown unchanged ("Provenance is preserved", HCP 5.4.3,
    /// 3.11 invariant 15): assurance values stay the exporting provider's
    /// record, which its `recordedByProvider` names.
    Imported {
        /// The admin DID that imported it.
        admin: Vid,
        /// The exported `record.provenance`, verbatim.
        provenance: serde_json::Value,
    },
    /// Written through `vta/memory` into the person's HCP context by an
    /// identity that was not one of the person's Management Client keys when
    /// it wrote (an agent, the plugin, another admin), or by an unknown
    /// writer (`docs/05-design-notes/hcp-memory-one-store.md` §5):
    /// `model-inferred`, withheld from every Context Client and from export
    /// until the Memory Manager profile (H3). `writer` is the authenticated
    /// caller of the write, never anything the item or the request said.
    Memory {
        /// The writer's DID; `None` when no writer was recorded.
        writer: Option<Vid>,
    },
}

/// An entry's `record.status` (HCP 4.2, 5.2.5). Absent from a row written
/// before H1, which reads as [`Active`](Self::Active).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum EntryStatus {
    /// Disclosed, revised and withdrawn as the grant allows.
    #[default]
    Active,
    /// Withdrawn (`hcp/entries/withdraw`, HCP 5.2.5): never disclosed again,
    /// kept, with its versions, until a hard delete (not served).
    Deleted,
    /// Its content credential's issuer revoked it (HCP 4.2.4, 14.7): never
    /// disclosed to a Context Client; left only by a revision carrying a new
    /// credential.
    Revoked,
    /// Its content credential's issuer suspended it (HCP 4.2.4, 14.7): never
    /// disclosed to a Context Client; back to `active` when the suspension is
    /// lifted.
    Suspended,
    /// Past its content credential's `validUntil` (HCP 14.6, 4.2.4). Shown,
    /// never stored: an `active` entry reads as `expired` once its credential
    /// lapses (`entries::entry_json`), and is not disclosed to a Context
    /// Client (`query`, `entry_ops::get`).
    Expired,
}

impl EntryStatus {
    /// The HCP `record.status` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Deleted => "deleted",
            Self::Revoked => "revoked",
            Self::Suspended => "suspended",
            Self::Expired => "expired",
        }
    }
}

/// The person's decision on one version of an entry (HCP 3.8;
/// `hcp/entries/confirm`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum Disposition {
    /// The person endorsed the version.
    Confirmed,
    /// The person rejected the version.
    Rejected,
}

impl Disposition {
    /// The HCP `disposition` value.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Rejected => "rejected",
        }
    }
}

/// A confirmation record (HCP 3.8, 9.4.9): appended to the version it was
/// made on, never carried to a later one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConfirmationRecord {
    /// The person's decision.
    pub disposition: Disposition,
    /// Who decided: the person's own `subject.id` as the Management Client
    /// sees it (HCP 3.4), never the admin DID.
    pub confirmed_by: String,
    /// When.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub confirmed_at: SystemTime,
    /// The Management Client key that confirmed (question 82): a
    /// confirmation settles a write withheld by a compromise mark only where
    /// this key was not itself compromised then. `None` on a record made
    /// before keys were recorded, which settles nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirmed_with: Option<crate::ctx::Vid>,
}

/// An entry, in `hcp_entries` under `entry:<entryId>`: its current version.
/// Each version a revision replaces is kept, whole, under
/// `version:<entryId>\0<version>` (HCP 5.1, 5.2.4: "the prior version is never
/// deleted; it is versioned"), until a hard delete removes the entry and every
/// version (HCP 5.4.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntryRecord {
    /// The entry's id.
    pub id: EntryId,
    /// Its linear version (HCP 5.2.4), from 1.
    pub version: NonZeroU64,
    /// This version's write, with `accessToken` removed: the create's, or the
    /// create's `schema`, `subject` and `classification` with a revision's
    /// `content`, `assertion` and `record` (a revision never changes the
    /// first three, HCP 4.2.1, 5.2.4).
    pub write: entries_create::Payload,
    /// Who wrote this version.
    pub author: EntryAuthorRecord,
    /// When the entry was created (version 1).
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
    /// When this version was recorded; `None` for version 1, recorded at
    /// [`created_at`](Self::created_at).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub version_recorded_at: Option<SystemTime>,
    /// The entry's status (HCP 5.2.5).
    #[serde(default)]
    pub status: EntryStatus,
    /// The person's confirmation records on this version, oldest first
    /// (HCP 3.8; `hcp/entries/confirm`). A revision starts with none.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub confirmations: Vec<ConfirmationRecord>,
    /// The person's narrowing of the entry's purposes,
    /// `classification.permittedPurposes` (HCP 4.2.6;
    /// `hcp/entries/restrict-purposes`): `None` sets no limit; a list, empty
    /// included, permits only the purposes it names. Set only by that
    /// governance operation, never by a write, and kept across revisions,
    /// which never change `classification` (HCP 4.2.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restricted_purposes: Option<Vec<String>>,
}

impl EntryRecord {
    /// A version-1 entry from a create's payload. The payload's
    /// `accessToken` is dropped here, so no stored entry ever holds one.
    #[must_use]
    pub fn new(
        id: EntryId,
        mut write: entries_create::Payload,
        author: EntryAuthorRecord,
        now: SystemTime,
    ) -> Self {
        write.access_token = None;
        Self {
            id,
            version: NonZeroU64::MIN,
            write,
            author,
            created_at: now,
            version_recorded_at: None,
            status: EntryStatus::Active,
            confirmations: Vec::new(),
            restricted_purposes: None,
        }
    }

    /// The next version of this entry, written from `write` by `author` at
    /// `now`: `active`, with no confirmation records (a revision never inherits
    /// the person's endorsement of earlier wording, HCP 3.8) and the person's
    /// purpose narrowing kept (`classification` never changes with a version,
    /// HCP 4.2.1).
    #[must_use]
    pub fn next_version(
        &self,
        write: entries_create::Payload,
        author: EntryAuthorRecord,
        now: SystemTime,
    ) -> Self {
        Self {
            id: self.id.clone(),
            version: self.version.saturating_add(1),
            write,
            author,
            created_at: self.created_at,
            version_recorded_at: Some(now),
            status: EntryStatus::Active,
            confirmations: Vec::new(),
            restricted_purposes: self.restricted_purposes.clone(),
        }
    }

    /// Whether `other` is this entry with nothing changed: its version, and
    /// everything the person may set without making a new one (categories,
    /// purposes, confirmations, status).
    pub(crate) fn is_unchanged(&self, other: &Self) -> Result<bool, serde_json::Error> {
        Ok(serde_json::to_value(self)? == serde_json::to_value(other)?)
    }

    /// Whether the entry may be disclosed for `purpose` (HCP 4.2.6): only
    /// where each list present, the asserter's and the person's, includes it;
    /// an absent list sets no limit.
    #[must_use]
    pub fn permits_purpose(&self, purpose: &str) -> bool {
        let asserter = self
            .write
            .assertion
            .permitted_purposes
            .as_ref()
            .is_none_or(|p| p.iter().any(|q| **q == purpose));
        let person = self
            .restricted_purposes
            .as_ref()
            .is_none_or(|p| p.iter().any(|q| q == purpose));
        asserter && person
    }

    /// Whether this version's most recent confirmation record is `confirmed`
    /// (HCP 3.8: standing).
    #[must_use]
    pub fn is_confirmed(&self) -> bool {
        self.confirmations
            .last()
            .is_some_and(|c| c.disposition == Disposition::Confirmed)
    }

    /// When this version was recorded.
    #[must_use]
    pub fn recorded_at(&self) -> SystemTime {
        self.version_recorded_at.unwrap_or(self.created_at)
    }

    /// Whether the entry is `active`.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.status == EntryStatus::Active
    }

    /// Whether the entry takes a revision: `active`, or `revoked` or
    /// `suspended`, which a revision carrying a new credential leaves
    /// (HCP 4.2.4, 14.7).
    #[must_use]
    pub fn is_revisable(&self) -> bool {
        matches!(
            self.status,
            EntryStatus::Active | EntryStatus::Revoked | EntryStatus::Suspended
        )
    }

    /// The categories it is classified under.
    #[must_use]
    pub fn categories(&self) -> Vec<String> {
        self.write
            .classification
            .categories
            .iter()
            .map(|c| c.as_str().to_owned())
            .collect()
    }
}

/// Where a revocation notice stands (hcp.md §8). The summary's
/// `notification` reads it: `delivered`, `abandoned`, or `none` while pending
/// (HCP 6.2.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", tag = "state")]
#[non_exhaustive]
pub enum NoticeState {
    /// Being sent; `attempts` so far.
    Pending {
        /// Attempts so far.
        attempts: u32,
    },
    /// The client acknowledged it (the empty `#response`), from any attempt.
    Delivered {
        /// When.
        #[serde(with = "affinidi_time::serde_rfc3339")]
        at: SystemTime,
    },
    /// A non-retryable error, or 24 hours without an acknowledgement.
    Abandoned {
        /// When.
        #[serde(with = "affinidi_time::serde_rfc3339")]
        at: SystemTime,
    },
}

/// A revocation notice's schedule, in `hcp_notices` under
/// `notice:<noticeId>` (task A5 owns its life).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NoticeRecord {
    /// The stable `noticeId`.
    pub notice_id: NoticeId,
    /// The revoked grant.
    pub grant_id: GrantId,
    /// The client told.
    pub client: Vid,
    /// The VID it is told at (its registration's).
    pub notice_vid: Vid,
    /// When the grant was revoked (the notice's `revokedAt`).
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub revoked_at: SystemTime,
    /// When the first attempt went out; nothing is sent 24 hours after it.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub first_attempt_at: SystemTime,
    /// Where it stands.
    pub state: NoticeState,
    /// How its delivery has gone so far, for `hcp/disclosures/summary` 0.2's
    /// per-grant `notice`. Absent from a record written before 0.2: read as
    /// no attempt recorded.
    #[serde(default)]
    pub delivery: NoticeDelivery,
}

/// What the provider knows of a revocation notice's delivery, short of an
/// acknowledgement (`hcp/disclosures/summary` 0.2, "Notice delivery per
/// grant"; HCP 9.9). Kept after the notice ends, so an acknowledged or
/// abandoned notice still says how many attempts it took.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct NoticeDelivery {
    /// Attempts made: each fresh, re-signed notice is one, whatever number
    /// of transports it was tried over.
    pub attempts: u32,
    /// When the latest attempt was signed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub last_attempt_at: Option<SystemTime>,
    /// What the push engine learnt of the latest attempt once it settled;
    /// `None` while it has not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_outcome: Option<DeliveryEvidence>,
}

/// The evidence one attempt at a notice settled with, as the push engine
/// reports it (VTI-TRN-041).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum DeliveryEvidence {
    /// The client's own agent confirmed receipt: a delivery receipt from it,
    /// or its server's 2xx.
    Delivered,
    /// A relay reported that the client collected it.
    Collected,
    /// Handed to a relay that reports nothing back.
    Unconfirmable,
    /// The attempt settled with no evidence at all.
    None,
}

impl DeliveryEvidence {
    /// The summary's `lastOutcome` value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Delivered => "delivered",
            Self::Collected => "collected",
            Self::Unconfirmable => "unconfirmable",
            Self::None => "none",
        }
    }
}

/// The person's Management Client list set through
/// `hcp/management-client/set`, in `hcp_settings` under `management-client`
/// (the suite's `hcp/management-client/set`, "Choosing the Management
/// Client", rule 2; question 82): an ordered list of the person's keys, one
/// of them the primary, and the key history that decides a write's
/// provenance.
///
/// Used only for the keys still unrestricted admins; the configured `[hcp]
/// management_client` wins over it. The list may be empty (every key dropped
/// as no longer a candidate) while the history is kept: a record is never
/// removed while a write may depend on it.
///
/// Reads the single-DID record the first `hcp/management-client/set` stored
/// (`did`, `setBy`, `setAt`, `request`) as a one-key list.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", try_from = "ManagementClientRecordWire")]
#[non_exhaustive]
pub struct ManagementClientRecord {
    /// The keys on the list, in order.
    pub keys: Vec<ManagementClientKeyRecord>,
    /// The primary, one of `keys`; `None` only while `keys` is empty.
    pub primary: Option<Vid>,
    /// The DID the person's own `subject.id` is derived from (HCP 3.4,
    /// hcp.md §4.4): the first key ever set, kept whatever the list becomes,
    /// so each key sees the person under one pseudonym.
    pub person: Vid,
    /// Every period a key was on the list, oldest first; open while it is.
    ///
    /// Never pruned. Its length is bounded only by the person's own
    /// governance acts (each `add` opens one period, each signed by a listed
    /// key that is an unrestricted admin), not by anything a client sends. A
    /// period cannot be dropped without knowing no stored write depends on
    /// it: a compromise mark withholds the key's writes in it, and a period
    /// with no mark still decides whether a confirmation made by that key
    /// settled a withheld write (`settles`; a key with no period at all reads
    /// as in effect from config). Proving that needs every stored entry's
    /// author and confirmations, so no cap is applied here; the display is
    /// capped instead ([`crate::management_client::FORMER_KEYS_SHOWN`]).
    pub history: Vec<KeyPeriod>,
    /// The issuer of the last change; for a key's rotation, the key it left.
    pub changed_by: Vid,
    /// When.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub changed_at: SystemTime,
    /// The signed request behind the last `set`, kept as the record of who
    /// changed the list (the task's retention). It carries no token. A key's
    /// rotation, which has none here, leaves it.
    pub request: serde_json::Value,
    /// The removals waiting out the removal delay (trust-tasks-tf #1506), at
    /// most one per target, in the order requested.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pending: Vec<PendingRemovalRecord>,
}

/// A removal of a key, or a compromise mark on a former key, waiting out the
/// removal delay. Until `effective_at` the target stays as it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct PendingRemovalRecord {
    /// The key to remove, or the former key to mark.
    pub did: Vid,
    /// The listed key that asked; it lapses if that key is not listed when
    /// it falls due.
    pub requested_by: Vid,
    /// When the provider received the request.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub requested_at: SystemTime,
    /// `requested_at` plus the removal delay.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub effective_at: SystemTime,
    /// Whether it marks the key compromised when it takes effect.
    pub compromised: bool,
    /// From when, where given; absent, from the period's `from`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub compromised_since: Option<SystemTime>,
    /// When the sweep first held it because `[hcp] management_client` named
    /// the Management Client (no pending removal takes effect then); `None`
    /// while it runs. Once the configuration no longer names one, the sweep
    /// resets `effective_at` to that time plus the removal delay and clears
    /// this. Absent from rows stored before it existed, which read as not
    /// held.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub held_since: Option<SystemTime>,
}

/// The delivery of one `hcp/management-client/removal-notice` to one
/// recipient, in `hcp_holds` under `mcnotice:<threadId>`: what the push
/// engine asks before each attempt (`still_owed`), and what the recipient's
/// acknowledgement settles, and what the sweep queues again when no push
/// carries it (`management_client::unsent_removal_notices`). Never backed
/// up: it lives only as long as the push it belongs to (24 hours, then
/// swept).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RemovalNoticeDelivery {
    /// The notice's `noticeId`, shared by every recipient of one event.
    pub notice_id: String,
    /// This recipient's `threadId`, the same on every attempt to it.
    pub thread_id: String,
    /// The key told.
    pub recipient: Vid,
    /// When the first attempt was signed.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub first_attempt_at: SystemTime,
    /// No attempt is made at or after it (24 hours after the first).
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub gives_up_at: SystemTime,
    /// Where it stands.
    pub state: RemovalNoticeState,
    /// The notice's payload, the same on every attempt, so an attempt that
    /// could not be queued is built again from it.
    #[serde(default)]
    pub payload: serde_json::Value,
}

impl RemovalNoticeDelivery {
    /// A pending delivery of `notice_id`, carrying `payload`, to
    /// `recipient` on `thread_id`, first attempted at `at`, given up at
    /// `gives_up_at`.
    #[must_use]
    pub fn pending(
        notice_id: String,
        thread_id: String,
        recipient: Vid,
        at: SystemTime,
        gives_up_at: SystemTime,
        payload: serde_json::Value,
    ) -> Self {
        Self {
            notice_id,
            thread_id,
            recipient,
            first_attempt_at: at,
            gives_up_at,
            state: RemovalNoticeState::Pending,
            payload,
        }
    }
}

/// Where one removal notice's delivery to one recipient stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum RemovalNoticeState {
    /// Not yet acknowledged; attempts continue until `gives_up_at`.
    Pending,
    /// The recipient acknowledged it.
    Acknowledged,
    /// The recipient refused it with a non-retryable error.
    Refused,
}

/// One key on the Management Client list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ManagementClientKeyRecord {
    /// The key's DID.
    pub did: Vid,
    /// When it joined the list.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub added_at: SystemTime,
    /// The issuer that put it there.
    pub added_by: Vid,
}

/// One period a key was on the list (the suite's key history).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct KeyPeriod {
    /// The key's DID.
    pub did: Vid,
    /// When it joined.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub from: SystemTime,
    /// When it left; `None` while it is on the list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub until: Option<SystemTime>,
    /// Who added it.
    pub added_by: Vid,
    /// The key that removed it; `None` while listed, or where the provider
    /// dropped it (no longer a candidate) or a replacement took it off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub removed_by: Option<Vid>,
    /// From when its writes stop counting as the person's, where a key on
    /// the list marked it compromised. Never earlier than `from`; never
    /// cleared, only moved earlier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub compromised_since: Option<SystemTime>,
}

impl KeyPeriod {
    /// An open period for `did`, from `from`, added by `added_by`.
    #[must_use]
    pub fn open(did: Vid, from: SystemTime, added_by: Vid) -> Self {
        Self {
            did,
            from,
            until: None,
            added_by,
            removed_by: None,
            compromised_since: None,
        }
    }

    /// Whether the period covers `at`: `from` ≤ `at` < `until`.
    #[must_use]
    pub fn covers(&self, at: SystemTime) -> bool {
        self.from <= at && self.until.is_none_or(|u| at < u)
    }

    /// Mark the key compromised from `since` (raised to `from`); a later mark
    /// moves it earlier, never later.
    pub fn mark_compromised(&mut self, since: Option<SystemTime>) {
        let since = since.map_or(self.from, |s| s.max(self.from));
        self.compromised_since = Some(match self.compromised_since {
            Some(existing) => existing.min(since),
            None => since,
        });
    }
}

impl ManagementClientRecord {
    /// A first list `[did]`, set by `set_by` at `at` through `request`.
    #[must_use]
    pub fn first(did: Vid, set_by: Vid, at: SystemTime, request: serde_json::Value) -> Self {
        Self {
            keys: vec![ManagementClientKeyRecord {
                did: did.clone(),
                added_at: at,
                added_by: set_by.clone(),
            }],
            primary: Some(did.clone()),
            person: did.clone(),
            history: vec![KeyPeriod::open(did, at, set_by.clone())],
            changed_by: set_by,
            changed_at: at,
            request,
            pending: Vec::new(),
        }
    }

    /// The pending removal of `did`, if any.
    #[must_use]
    pub fn pending_for(&self, did: &Vid) -> Option<&PendingRemovalRecord> {
        self.pending.iter().find(|p| &p.did == did)
    }

    /// Whether `did` is on the list.
    #[must_use]
    pub fn lists(&self, did: &Vid) -> bool {
        self.keys.iter().any(|k| &k.did == did)
    }
}

/// The stored shape, current or as the first set stored it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct ManagementClientRecordWire {
    #[serde(default)]
    keys: Option<Vec<ManagementClientKeyRecord>>,
    #[serde(default)]
    primary: Option<Vid>,
    #[serde(default)]
    person: Option<Vid>,
    #[serde(default)]
    history: Vec<KeyPeriod>,
    #[serde(default)]
    changed_by: Option<Vid>,
    #[serde(default)]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    changed_at: Option<SystemTime>,
    #[serde(default)]
    request: serde_json::Value,
    #[serde(default)]
    pending: Vec<PendingRemovalRecord>,
    // The single-DID record.
    #[serde(default)]
    did: Option<Vid>,
    #[serde(default)]
    set_by: Option<Vid>,
    #[serde(default)]
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    set_at: Option<SystemTime>,
}

impl TryFrom<ManagementClientRecordWire> for ManagementClientRecord {
    type Error = String;

    fn try_from(w: ManagementClientRecordWire) -> Result<Self, String> {
        if let Some(keys) = w.keys {
            return Ok(Self {
                keys,
                primary: w.primary,
                person: w
                    .person
                    .ok_or("a Management Client list names its person")?,
                history: w.history,
                changed_by: w
                    .changed_by
                    .ok_or("a Management Client list names its changer")?,
                changed_at: w
                    .changed_at
                    .ok_or("a Management Client list names its time")?,
                request: w.request,
                pending: w.pending,
            });
        }
        match (w.did, w.set_by, w.set_at) {
            (Some(did), Some(set_by), Some(set_at)) => {
                Ok(Self::first(did, set_by, set_at, w.request))
            }
            _ => Err("neither a Management Client list nor a single DID".into()),
        }
    }
}

/// A directive the person set (HCP 6.4; `hcp/directives/set`, A7).
///
/// Keeps the wire [`Directive`](directives_set::Directive) exactly as the
/// provider answered it, beside who set it here. A directive carries no
/// context and no token; its `text` is the person's own words, delivered to
/// every client it applies to (HCP 6.4), so it is never written to an audit
/// row (VTI-AUD-005).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectiveRecord {
    /// The directive, as held and answered.
    pub directive: directives_set::Directive,
    /// The Management Client that set it (the enrolled admin DID).
    pub set_by_client: Vid,
}

impl DirectiveRecord {
    /// The directive's id.
    #[must_use]
    pub fn id(&self) -> DirectiveId {
        DirectiveId::new(self.directive.directive_id.to_string())
    }

    /// When it was set.
    #[must_use]
    pub fn created_at(&self) -> SystemTime {
        self.directive.created_at.0.system_time()
    }
}

/// A standing rule the person set (HCP 6.3; `hcp/rules/set`).
///
/// Keeps the wire [`StandingRule`](rules_set::StandingRule) exactly as the
/// provider answered it, beside who set it here. A rule only denies; it is
/// enforced on every grant from the moment it is set ([`crate::rules`]).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RuleRecord {
    /// The rule, as held and answered.
    pub rule: rules_set::StandingRule,
    /// The Management Client that set it (the enrolled admin DID).
    pub set_by_client: Vid,
}

impl RuleRecord {
    /// The rule's id.
    #[must_use]
    pub fn id(&self) -> RuleId {
        RuleId::new(self.rule.rule_id.to_string())
    }

    /// When it was set.
    #[must_use]
    pub fn created_at(&self) -> SystemTime {
        self.rule.created_at.0.system_time()
    }
}
