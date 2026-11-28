//! The HCP event vocabulary (HCP 8.1) and the one door every task records it
//! through (hcp.md §7; task A6 builds the reads over it).
//!
//! # The vocabulary
//!
//! Each HCP 8.1 event is a `VtaOperation` **dotted action** in the existing
//! hash-chained `audit` sink, the HCP name under an `hcp.` prefix
//! ([`HcpEventKind::action`]), never a new `VtaAuditEvent` variant:
//!
//! | HCP 8.1 | Action | Emitted by |
//! |---|---|---|
//! | `grant.issued` | `hcp.grant.issued` | A3, with `modality` and `acr` (HCP 6.1.6) |
//! | `context.read` | `hcp.context.read` | A4, with what was disclosed (by `ref`) and its `useUntil` |
//! | `context.created` | `hcp.context.created` | A4 |
//! | `context.shared` | `hcp.context.shared` | onward sharing (not reached in V0) |
//! | `grant.revoked` | `hcp.grant.revoked` | A5 |
//! | `revocation.notified` | `hcp.revocation.notified` | A5, `delivered` or `abandoned` |
//! | `directive.set` | `hcp.directive.set` | V1 |
//!
//! This module is the single source: no other module names an `hcp.*` action
//! as a literal, and [`HcpEventKind::ALL`] is the census of them.
//!
//! # The rules
//!
//! - **Audit before the state change, fail closed** (VTI-AUD-003):
//!   [`record`] returns [`HcpError::AuditUnavailable`] when the row did not
//!   land, and the caller stops.
//! - **Except revocation** (HCP 6.2.1, 6.2.3): [`record_best_effort`], which
//!   reports a failed write and never refuses (never `let _ =`).
//! - **Refusals are recorded too** (VTI-AUD-003), with the outcome `denied` and
//!   the typed cause; a wrong-VID token also logs `security_alert = true`.
//! - **Referenced, not embedded** (VTI-AUD-005): a row names grants, entries
//!   (by grant-scoped `ref`), purposes and categories; never content, never a
//!   token (only a [`TokenHash`](crate::TokenHash) where one is needed).
//!
//! # The index
//!
//! After the chain row lands, [`record`] writes its projection to
//! `hcp_audit_index` for `hcp/audit/read` and `hcp/disclosures/summary`. The
//! index holds nothing the chain does not; it is excluded from backup and
//! rebuilt from the chain ([`rebuild_index`]). A failed index write after a
//! landed chain row is logged and does not fail the operation: the evidence
//! is the chain.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

use crate::ctx::{HcpCtx, Vid};
use crate::error::HcpError;
use crate::model::{GrantId, NoticeId};

/// The `hcp.` prefix every HCP action carries.
pub const ACTION_PREFIX: &str = "hcp.";

/// An HCP 8.1 event kind.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[non_exhaustive]
pub enum HcpEventKind {
    /// `grant.issued`.
    GrantIssued,
    /// `context.read`.
    ContextRead,
    /// `context.created`.
    ContextCreated,
    /// `context.shared`.
    ContextShared,
    /// `grant.revoked`.
    GrantRevoked,
    /// `revocation.notified`.
    RevocationNotified,
    /// `directive.set`.
    DirectiveSet,
}

impl HcpEventKind {
    /// Every kind, in HCP 8.1's order.
    pub const ALL: [Self; 7] = [
        Self::GrantIssued,
        Self::ContextRead,
        Self::ContextCreated,
        Self::ContextShared,
        Self::GrantRevoked,
        Self::RevocationNotified,
        Self::DirectiveSet,
    ];

    /// The HCP 8.1 name, as `hcp/audit/read` reports it (`eventType`).
    #[must_use]
    pub const fn hcp_name(self) -> &'static str {
        match self {
            Self::GrantIssued => "grant.issued",
            Self::ContextRead => "context.read",
            Self::ContextCreated => "context.created",
            Self::ContextShared => "context.shared",
            Self::GrantRevoked => "grant.revoked",
            Self::RevocationNotified => "revocation.notified",
            Self::DirectiveSet => "directive.set",
        }
    }

    /// The `VtaOperation` action: [`ACTION_PREFIX`] + [`hcp_name`](Self::hcp_name).
    #[must_use]
    pub const fn action(self) -> &'static str {
        match self {
            Self::GrantIssued => "hcp.grant.issued",
            Self::ContextRead => "hcp.context.read",
            Self::ContextCreated => "hcp.context.created",
            Self::ContextShared => "hcp.context.shared",
            Self::GrantRevoked => "hcp.grant.revoked",
            Self::RevocationNotified => "hcp.revocation.notified",
            Self::DirectiveSet => "hcp.directive.set",
        }
    }

    /// The kind an action names, or `None` for one that is not `hcp.*`.
    #[must_use]
    pub fn from_action(action: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|k| k.action() == action)
    }
}

/// How the recorded act came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum EventOutcome {
    /// It happened.
    Success,
    /// It was refused; the cause is in the event's `refusal`.
    Denied,
    /// A notice the client acknowledged.
    Delivered,
    /// A notice given up on.
    Abandoned,
}

impl EventOutcome {
    /// The `VtaOperation` `outcome` string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "success",
            Self::Denied => "denied",
            Self::Delivered => "delivered",
            Self::Abandoned => "abandoned",
        }
    }
}

/// One HCP event, as recorded: the chain row's `detail` is this, as JSON.
///
/// Everything here is a reference (VTI-AUD-005). `#[non_exhaustive]` and
/// built through [`HcpEvent::new`] and its `with_*` methods, so A3–A6 can add
/// members without breaking each other.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct HcpEvent {
    /// The kind.
    pub kind: HcpEventKind,
    /// The outcome.
    pub outcome: EventOutcome,
    /// The grant concerned, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<GrantId>,
    /// The Context Client concerned, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client: Option<Vid>,
    /// The purpose (its IRI), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    /// Categories concerned.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
    /// Disclosed or created entries, by their grant-scoped `ref`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub refs: Vec<String>,
    /// The latest `useUntil` of what was disclosed (`context.read`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub use_until: Option<DateTime<Utc>>,
    /// The consent modality (`grant.issued`, HCP 6.1.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modality: Option<String>,
    /// The consent `acr` (`grant.issued`, HCP 6.1.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// The notice concerned (`revocation.notified`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_id: Option<NoticeId>,
    /// For a denial, the typed cause (the error's `Debug`), never sent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal: Option<String>,
    /// Whether the act is one an honest client never makes.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub security_alert: bool,
}

impl HcpEvent {
    /// An event of `kind` with `outcome` and nothing else set.
    #[must_use]
    pub fn new(kind: HcpEventKind, outcome: EventOutcome) -> Self {
        Self {
            kind,
            outcome,
            grant_id: None,
            client: None,
            purpose: None,
            categories: Vec::new(),
            refs: Vec::new(),
            use_until: None,
            modality: None,
            acr: None,
            notice_id: None,
            refusal: None,
            security_alert: false,
        }
    }

    /// The refusal of an act of `kind` with `error`: outcome `denied`, the typed
    /// cause recorded, and `security_alert` set when the refusal is one an
    /// honest client never triggers ([`HcpError::WrongClient`]).
    #[must_use]
    pub fn denied(kind: HcpEventKind, error: &HcpError) -> Self {
        let mut ev = Self::new(kind, EventOutcome::Denied);
        ev.refusal = Some(format!("{error:?}"));
        ev.security_alert = matches!(error, HcpError::WrongClient);
        ev
    }

    /// With the grant.
    #[must_use]
    pub fn with_grant(mut self, grant: &GrantId) -> Self {
        self.grant_id = Some(grant.clone());
        self
    }

    /// With the client.
    #[must_use]
    pub fn with_client(mut self, client: &Vid) -> Self {
        self.client = Some(client.clone());
        self
    }

    /// With the purpose.
    #[must_use]
    pub fn with_purpose(mut self, purpose: impl Into<String>) -> Self {
        self.purpose = Some(purpose.into());
        self
    }

    /// With the categories.
    #[must_use]
    pub fn with_categories(mut self, categories: Vec<String>) -> Self {
        self.categories = categories;
        self
    }

    /// With disclosed or created entries' `ref`s.
    #[must_use]
    pub fn with_refs(mut self, refs: Vec<String>) -> Self {
        self.refs = refs;
        self
    }

    /// With the latest `useUntil`.
    #[must_use]
    pub fn with_use_until(mut self, at: DateTime<Utc>) -> Self {
        self.use_until = Some(at);
        self
    }

    /// With the consent modality and `acr`.
    #[must_use]
    pub fn with_consent(mut self, modality: impl Into<String>, acr: Option<String>) -> Self {
        self.modality = Some(modality.into());
        self.acr = acr;
        self
    }

    /// With the notice.
    #[must_use]
    pub fn with_notice(mut self, notice: &NoticeId) -> Self {
        self.notice_id = Some(notice.clone());
        self
    }
}

/// Record `event` in the chained sink, then index it. Fails closed: a chain
/// row that did not land is [`HcpError::AuditUnavailable`], and the caller
/// must not perform the act (VTI-AUD-003). The actor is the request's proven
/// issuer, else its sender; the channel its transport.
pub async fn record(ctx: &HcpCtx<'_>, event: &HcpEvent) -> Result<(), HcpError> {
    let _ = (ctx, event);
    todo!("A2 phase 2: chain row via vta_audit::record_with_detail, then the index row")
}

/// [`record`] for revocation and its notices (HCP 6.2.1, 6.2.3): a failed
/// write is reported (`audit.write_failure` and the failure counter, through
/// `vta_audit::record_with_detail_best_effort`) and never refuses the act.
pub async fn record_best_effort(ctx: &HcpCtx<'_>, event: &HcpEvent) {
    let _ = (ctx, event);
    todo!("A2 phase 2")
}

/// Rebuild `hcp_audit_index` from the chain: every `hcp.*` row of the `audit`
/// keyspace, re-projected. Run after a restore (the index is not backed up)
/// and whenever the index is found behind the chain. Returns the rows indexed.
pub async fn rebuild_index(
    audit: &vti_common::store::KeyspaceHandle,
    stores: &crate::HcpStores,
) -> Result<usize, HcpError> {
    let _ = (audit, stores);
    todo!("A2 phase 2")
}
