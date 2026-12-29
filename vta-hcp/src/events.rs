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
//! | `context.revised` | `hcp.context.revised` | H1, `hcp/entries/revise`, with the new version and the `reason` |
//! | `context.withdrawn` | `hcp.context.withdrawn` | H1, `hcp/entries/withdraw`, with the `reason` |
//! | `context.shared` | `hcp.context.shared` | H1, `hcp/shares/report`, with `permitted` |
//! | `grant.revoked` | `hcp.grant.revoked` | A5 |
//! | `revocation.notified` | `hcp.revocation.notified` | A5, `delivered` or `abandoned` |
//! | `directive.set` | `hcp.directive.set` | A7 |
//! | `directive.removed` | `hcp.directive.removed` | `hcp/directives/remove` |
//! | `rule.set` | `hcp.rule.set` | standing rules (HCP 6.3) |
//! | `rule.removed` | `hcp.rule.removed` | standing rules (HCP 6.3) |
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
//!   (by id, and by the grant-scoped `ref` a client was given), purposes and
//!   categories; never content, never query text, never a client's
//!   `purposeDescription`, never a token (only a
//!   [`TokenHash`](crate::TokenHash) where one is needed).
//!
//! # The index
//!
//! After the chain row lands, [`record`] writes its projection to
//! `hcp_audit_index` for `hcp/audit/read` and `hcp/disclosures/summary`. The
//! index holds nothing the chain does not; it is excluded from backup and
//! rebuilt from the chain ([`rebuild_index`]). A failed index write after a
//! landed chain row is logged and does not fail the operation: the evidence
//! is the chain.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::SystemTime;

use crate::ctx::{HcpCtx, Vid};
use crate::error::HcpError;
use crate::model::{DirectiveId, ElectionRecord, EntryId, GrantId, NoticeId, RuleId};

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
    /// `context.revised` (HCP 5.2.4).
    ContextRevised,
    /// `context.withdrawn` (HCP 5.2.5).
    ContextWithdrawn,
    /// `context.shared`.
    ContextShared,
    /// `grant.revoked`.
    GrantRevoked,
    /// `revocation.notified`.
    RevocationNotified,
    /// `directive.set`.
    DirectiveSet,
    /// `context.exported` (HCP 5.4.1, 8.1).
    ContextExported,
    /// `context.imported` (HCP 5.4.3, 8.1).
    ContextImported,
    /// `context.confirmed` (HCP 3.8, 8.1).
    ContextConfirmed,
    /// `context.recategorized` (HCP 4.2.1, 8.1).
    ContextRecategorized,
    /// `context.restricted` (HCP 4.2.6, 8.1).
    ContextRestricted,
    /// `context.hardDeleted` (HCP 5.4.2, 8.1).
    ContextHardDeleted,
    /// `directive.removed` (HCP 6.4, 8.1).
    DirectiveRemoved,
    /// `rule.set` (HCP 6.3, 8.1).
    RuleSet,
    /// `rule.removed` (HCP 6.3, 8.1).
    RuleRemoved,
    /// `context.credentialStatus` (HCP 14.7, 8.1).
    ContextCredentialStatus,
}

impl HcpEventKind {
    /// Every kind, in HCP 8.1's order.
    pub const ALL: [Self; 19] = [
        Self::GrantIssued,
        Self::ContextRead,
        Self::ContextCreated,
        Self::ContextRevised,
        Self::ContextWithdrawn,
        Self::ContextShared,
        Self::GrantRevoked,
        Self::RevocationNotified,
        Self::DirectiveSet,
        Self::ContextExported,
        Self::ContextImported,
        Self::ContextConfirmed,
        Self::ContextRecategorized,
        Self::ContextRestricted,
        Self::ContextHardDeleted,
        Self::DirectiveRemoved,
        Self::RuleSet,
        Self::RuleRemoved,
        Self::ContextCredentialStatus,
    ];

    /// The HCP 8.1 name, as `hcp/audit/read` reports it (`eventType`).
    #[must_use]
    pub const fn hcp_name(self) -> &'static str {
        match self {
            Self::GrantIssued => "grant.issued",
            Self::ContextRead => "context.read",
            Self::ContextCreated => "context.created",
            Self::ContextRevised => "context.revised",
            Self::ContextWithdrawn => "context.withdrawn",
            Self::ContextShared => "context.shared",
            Self::GrantRevoked => "grant.revoked",
            Self::RevocationNotified => "revocation.notified",
            Self::DirectiveSet => "directive.set",
            Self::ContextExported => "context.exported",
            Self::ContextImported => "context.imported",
            Self::ContextConfirmed => "context.confirmed",
            Self::ContextRecategorized => "context.recategorized",
            Self::ContextRestricted => "context.restricted",
            Self::ContextHardDeleted => "context.hardDeleted",
            Self::DirectiveRemoved => "directive.removed",
            Self::RuleSet => "rule.set",
            Self::RuleRemoved => "rule.removed",
            Self::ContextCredentialStatus => "context.credentialStatus",
        }
    }

    /// The `VtaOperation` action: [`ACTION_PREFIX`] + [`hcp_name`](Self::hcp_name).
    #[must_use]
    pub const fn action(self) -> &'static str {
        match self {
            Self::GrantIssued => "hcp.grant.issued",
            Self::ContextRead => "hcp.context.read",
            Self::ContextCreated => "hcp.context.created",
            Self::ContextRevised => "hcp.context.revised",
            Self::ContextWithdrawn => "hcp.context.withdrawn",
            Self::ContextShared => "hcp.context.shared",
            Self::GrantRevoked => "hcp.grant.revoked",
            Self::RevocationNotified => "hcp.revocation.notified",
            Self::DirectiveSet => "hcp.directive.set",
            Self::ContextExported => "hcp.context.exported",
            Self::ContextImported => "hcp.context.imported",
            Self::ContextConfirmed => "hcp.context.confirmed",
            Self::ContextRecategorized => "hcp.context.recategorized",
            Self::ContextRestricted => "hcp.context.restricted",
            Self::ContextHardDeleted => "hcp.context.hardDeleted",
            Self::DirectiveRemoved => "hcp.directive.removed",
            Self::RuleSet => "hcp.rule.set",
            Self::RuleRemoved => "hcp.rule.removed",
            Self::ContextCredentialStatus => "hcp.context.credentialStatus",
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
    /// The event's own id (a UUID): with `at`, the key of its index row, so
    /// a rebuild from the chain lands every row where it was.
    pub event_id: String,
    /// When the act happened (the request's `now`). Set by [`record`].
    #[serde(default, with = "affinidi_time::serde_rfc3339_option")]
    pub at: Option<SystemTime>,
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
    /// The person, by their own `subject.id` as the Management Client sees
    /// it (`entries::person_subject_id`), on a row for the person's own act
    /// (`context.created` with no grant). Never the admin DID, which is the
    /// row's actor only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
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
    #[serde(with = "affinidi_time::serde_rfc3339_option")]
    pub use_until: Option<SystemTime>,
    /// The entry concerned, by its stable id (`context.created`): the
    /// person's log names entries by `id`, never by a client's `ref`
    /// (HCP 8.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<EntryId>,
    /// Every entry a retrieval disclosed (`context.read`, HCP 8.2): its id,
    /// the version and the `useUntil` it was disclosed with, and the
    /// categories it was disclosed under. References only (VTI-AUD-005).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disclosed: Vec<DisclosedEntry>,
    /// The retrieval's `retrievalId` (`context.read`, HCP 8.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retrieval_id: Option<String>,
    /// The `maxEntries` a query asked for, as asked (`context.read`, HCP 8.2);
    /// absent for a get, and where the query named none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entries: Option<u64>,
    /// The `directiveId` of each directive the result carried (`context.read`,
    /// HCP 6.4, 8.2). Ids only, never a directive's `text` (VTI-AUD-005).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub directive_ids: Vec<String>,
    /// The consent modality (`grant.issued`, HCP 6.1.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub modality: Option<String>,
    /// The consent `acr` (`grant.issued`, HCP 6.1.6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub acr: Option<String>,
    /// The `threadId` of the held request the grant was approved from
    /// (`grant.issued`): the consent request's `parentThreadId`, so the
    /// Management Client matches an approval to its grant exactly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_thread_id: Option<String>,
    /// How the person's election of persistence ended, and its modality
    /// (`grant.issued`, HCP 6.1.4), for a grant whose request asked for
    /// persistence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub election: Option<ElectionRecord>,
    /// The notice concerned (`revocation.notified`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice_id: Option<NoticeId>,
    /// How many attempts the notice took (`revocation.notified`, HCP 8.2,
    /// 6.2.4): counted by the provider over its pushes, the last included.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub attempts: Option<u32>,
    /// The directive concerned (`directive.set`, HCP 8.1, 8.2): its id and the
    /// members HCP records, never its `text` (VTI-AUD-005). Its categories are
    /// in [`categories`](Self::categories).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directive: Option<DirectiveFacts>,
    /// The entry version written (`context.revised`, HCP 8.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u64>,
    /// The `reason` the client gave (`context.revised`, `context.withdrawn`):
    /// HCP records it in the audit log (HCP 5.2.4, 5.2.5, 8.1), the one
    /// client-written text a row carries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The share reported (`context.shared`, HCP 5.2.8, 8.2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub share: Option<ShareFacts>,
    /// The options an export was made with (`context.exported`, HCP 5.4.1,
    /// 8.2: "recording in its `options` detail the options used").
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub export: Option<ExportFacts>,
    /// Each entry an import carried and its outcome (`context.imported`,
    /// HCP 5.4.3, 8.2: "listing each entry's `id` and outcome"). References
    /// only, never content.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub imported: Vec<ImportedEntryFacts>,
    /// The person's decision (`context.confirmed`, HCP 3.8, 8.2): `confirmed`
    /// or `rejected`. The version it was made on is in
    /// [`version`](Self::version).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disposition: Option<String>,
    /// What a governance change moved from and to (`context.recategorized`:
    /// category lists; `context.restricted`: purpose lists or none, HCP 4.2.1,
    /// 4.2.6, 8.2). References only, never content.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change: Option<ChangeFacts>,
    /// A credential's change of status (`context.credentialStatus`, HCP 14.7,
    /// 8.2): the evidence item, its role, the status and the entry's status
    /// after. Never the status list or the index.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub credential_status: Option<CredentialStatusFacts>,
    /// The standing rule concerned (`rule.set`, `rule.removed`, HCP 8.1,
    /// 8.2): its id, `operators`, `requires` and `setBy`; its categories are
    /// in [`categories`](Self::categories).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule: Option<RuleFacts>,
    /// The client gave up its own grant (`grant.revoked` from
    /// `hcp/grants/relinquish`): the initiator is that Context Client, which
    /// the row's actor says until a redaction erases it (HCP 3.9, 8.2).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub relinquished: bool,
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
            event_id: uuid::Uuid::new_v4().to_string(),
            at: None,
            kind,
            outcome,
            grant_id: None,
            client: None,
            subject: None,
            purpose: None,
            categories: Vec::new(),
            refs: Vec::new(),
            use_until: None,
            entry_id: None,
            disclosed: Vec::new(),
            retrieval_id: None,
            max_entries: None,
            directive_ids: Vec::new(),
            modality: None,
            acr: None,
            request_thread_id: None,
            election: None,
            notice_id: None,
            attempts: None,
            directive: None,
            version: None,
            reason: None,
            share: None,
            export: None,
            imported: Vec::new(),
            disposition: None,
            change: None,
            credential_status: None,
            rule: None,
            relinquished: false,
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

    /// With the person, by their own `subject.id`.
    #[must_use]
    pub fn with_subject(mut self, subject: impl Into<String>) -> Self {
        self.subject = Some(subject.into());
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
    pub fn with_use_until(mut self, at: SystemTime) -> Self {
        self.use_until = Some(at);
        self
    }

    /// With the entry concerned, by its stable id.
    #[must_use]
    pub fn with_entry(mut self, entry: &EntryId) -> Self {
        self.entry_id = Some(entry.clone());
        self
    }

    /// With what a retrieval disclosed, and its `retrievalId`.
    #[must_use]
    pub fn with_disclosed(
        mut self,
        retrieval_id: impl Into<String>,
        disclosed: Vec<DisclosedEntry>,
    ) -> Self {
        self.retrieval_id = Some(retrieval_id.into());
        self.disclosed = disclosed;
        self
    }

    /// With the consent modality and `acr`.
    #[must_use]
    pub fn with_consent(mut self, modality: impl Into<String>, acr: Option<String>) -> Self {
        self.modality = Some(modality.into());
        self.acr = acr;
        self
    }

    /// With the `threadId` of the held request a grant was approved from.
    #[must_use]
    pub fn with_request_thread(mut self, thread_id: impl Into<String>) -> Self {
        self.request_thread_id = Some(thread_id.into());
        self
    }

    /// With the person's election of persistence (`grant.issued`).
    #[must_use]
    pub fn with_election(mut self, election: ElectionRecord) -> Self {
        self.election = Some(election);
        self
    }

    /// With the notice.
    #[must_use]
    pub fn with_notice(mut self, notice: &NoticeId) -> Self {
        self.notice_id = Some(notice.clone());
        self
    }

    /// With the directive concerned (`directive.set`).
    #[must_use]
    pub fn with_directive(mut self, directive: DirectiveFacts) -> Self {
        self.directive = Some(directive);
        self
    }

    /// With the standing rule concerned (`rule.set`, `rule.removed`).
    #[must_use]
    pub fn with_rule(mut self, rule: RuleFacts) -> Self {
        self.rule = Some(rule);
        self
    }

    /// With the entry version written (`context.revised`).
    #[must_use]
    pub fn with_version(mut self, version: u64) -> Self {
        self.version = Some(version);
        self
    }

    /// With the client's `reason` (`context.revised`, `context.withdrawn`).
    #[must_use]
    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = Some(reason.into());
        self
    }

    /// With the share reported (`context.shared`).
    #[must_use]
    pub fn with_share(mut self, share: ShareFacts) -> Self {
        self.share = Some(share);
        self
    }

    /// Each entry an import carried and its outcome (`context.imported`).
    #[must_use]
    pub fn with_imported(mut self, imported: Vec<ImportedEntryFacts>) -> Self {
        self.imported = imported;
        self
    }

    /// The options an export was made with (`context.exported`).
    #[must_use]
    pub fn with_export(mut self, export: ExportFacts) -> Self {
        self.export = Some(export);
        self
    }

    /// With the person's decision (`context.confirmed`).
    #[must_use]
    pub fn with_disposition(mut self, disposition: impl Into<String>) -> Self {
        self.disposition = Some(disposition.into());
        self
    }

    /// With what a governance change moved from and to
    /// (`context.recategorized`, `context.restricted`).
    #[must_use]
    pub fn with_change(mut self, change: ChangeFacts) -> Self {
        self.change = Some(change);
        self
    }

    /// With a credential's change of status (`context.credentialStatus`).
    #[must_use]
    pub fn with_credential_status(mut self, facts: CredentialStatusFacts) -> Self {
        self.credential_status = Some(facts);
        self
    }

    /// Marked as the client giving up its own grant (`grant.revoked`).
    #[must_use]
    pub fn relinquished(mut self) -> Self {
        self.relinquished = true;
        self
    }

    /// With the `maxEntries` a query asked for (`context.read`).
    #[must_use]
    pub fn with_max_entries(mut self, max_entries: u64) -> Self {
        self.max_entries = Some(max_entries);
        self
    }

    /// With the `directiveId` of each directive a result carried
    /// (`context.read`): read from the directives as answered, so the log
    /// names exactly what the client received.
    #[must_use]
    pub fn with_directives(mut self, directives: &[Value]) -> Self {
        self.directive_ids = directives
            .iter()
            .filter_map(|d| d.get("directiveId").and_then(Value::as_str))
            .map(str::to_owned)
            .collect();
        self
    }

    /// How many attempts a revocation notice took (`revocation.notified`).
    #[must_use]
    pub fn with_attempts(mut self, attempts: u32) -> Self {
        self.attempts = Some(attempts);
        self
    }
}

/// What a governance change moved from and to (HCP 8.2's `from` and `to`):
/// lists of categories (`context.recategorized`) or of purpose codes, `None`
/// where there was or is no narrowing (`context.restricted`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct CredentialStatusFacts {
    /// The evidence item's index.
    pub evidence: usize,
    /// Its role, `content` or `supports`.
    pub role: String,
    /// `revoked`, `suspended` or `valid`.
    pub status: String,
    /// The entry's status after the change.
    pub entry_status: String,
}

impl CredentialStatusFacts {
    /// The facts of one change.
    #[must_use]
    pub fn new(evidence: usize, role: &str, status: &str, entry_status: &str) -> Self {
        Self {
            evidence,
            role: role.to_owned(),
            status: status.to_owned(),
            entry_status: entry_status.to_owned(),
        }
    }
}

/// `from`/`to` of a change (`context.recategorized`, `context.restricted`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ChangeFacts {
    /// Before.
    pub from: Option<Vec<String>>,
    /// After.
    pub to: Option<Vec<String>>,
}

impl ChangeFacts {
    /// A change from `from` to `to`.
    #[must_use]
    pub fn new(from: Option<Vec<String>>, to: Option<Vec<String>>) -> Self {
        Self { from, to }
    }
}

/// One entry a retrieval disclosed, as its `context.read` event records it
/// (HCP 8.2's `disclosed`): references and use limits, never content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct DisclosedEntry {
    /// The entry's stable id.
    pub entry_id: EntryId,
    /// The version disclosed.
    pub version: u64,
    /// The `useUntil` the disclosure was given (HCP 7.6).
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub use_until: SystemTime,
    /// The categories it was disclosed under: its own, within those the
    /// retrieval searched.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub categories: Vec<String>,
}

impl DisclosedEntry {
    /// One disclosed entry.
    #[must_use]
    pub fn new(
        entry_id: EntryId,
        version: u64,
        use_until: SystemTime,
        categories: Vec<String>,
    ) -> Self {
        Self {
            entry_id,
            version,
            use_until,
            categories,
        }
    }
}

/// What a `directive.set` or `directive.removed` event records of the
/// directive (HCP 8.1, 8.2):
/// `directiveId`, `action`, `effect`, `operators` and `setBy`, the categories
/// riding on the event's own `categories`. Never the `text`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct DirectiveFacts {
    /// The directive's id.
    pub directive_id: DirectiveId,
    /// Its `action`.
    pub action: String,
    /// Its `effect`.
    pub effect: String,
    /// Its `operators`; empty when absent (every operator).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operators: Vec<String>,
    /// Its `setBy`.
    pub set_by: String,
}

impl DirectiveFacts {
    /// The facts of one directive.
    #[must_use]
    pub fn new(
        directive_id: DirectiveId,
        action: impl Into<String>,
        effect: impl Into<String>,
        operators: Vec<String>,
        set_by: impl Into<String>,
    ) -> Self {
        Self {
            directive_id,
            action: action.into(),
            effect: effect.into(),
            operators,
            set_by: set_by.into(),
        }
    }
}

/// What a `rule.set` or `rule.removed` event records of the standing rule
/// (HCP 8.1, 8.2): `ruleId`, `operators`, `requires` and `setBy`, the
/// categories riding on the event's own `categories`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct RuleFacts {
    /// The rule's id.
    pub rule_id: RuleId,
    /// Its `operators`; empty when absent (every operator).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub operators: Vec<String>,
    /// Its `requires`; empty when absent.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requires: Vec<String>,
    /// Its `setBy`.
    pub set_by: String,
}

impl RuleFacts {
    /// The facts of one rule.
    #[must_use]
    pub fn new(
        rule_id: RuleId,
        operators: Vec<String>,
        requires: Vec<String>,
        set_by: impl Into<String>,
    ) -> Self {
        Self {
            rule_id,
            operators,
            requires,
            set_by: set_by.into(),
        }
    }
}

/// What a `context.shared` event records of the share (HCP 5.2.8, 8.2): the
/// organization told, when, whether the grant allowed it, and the entries
/// shared, by their stable `id` (the log never names an entry by a client's
/// `ref`, HCP 8.2). The purpose rides on the event's `purpose`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ShareFacts {
    /// The recipient organization's DNS domain.
    pub domain: String,
    /// The recipient's name, as the client reported it for the person.
    pub name: String,
    /// When the client says it shared.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub shared_at: SystemTime,
    /// Whether the grant allowed the share (HCP 5.2.8).
    pub permitted: bool,
    /// The entries the report named that this grant disclosed to the client,
    /// by `id`; a `ref` naming none is left out (HCP 8.2's `entries`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub entries: Vec<EntryId>,
}

impl ShareFacts {
    /// The facts of one reported share.
    #[must_use]
    pub fn new(
        domain: impl Into<String>,
        name: impl Into<String>,
        shared_at: SystemTime,
        permitted: bool,
    ) -> Self {
        Self {
            domain: domain.into(),
            name: name.into(),
            shared_at,
            permitted,
            entries: Vec::new(),
        }
    }

    /// With the entries shared, by `id`.
    #[must_use]
    pub fn with_entries(mut self, entries: Vec<EntryId>) -> Self {
        self.entries = entries;
        self
    }
}

/// What a `context.exported` event records (HCP 5.4.1, 8.2): the options the
/// export was made with. Never anything the export held.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ExportFacts {
    /// Whether entries marked `deleted` were left out.
    pub exclude_deleted: bool,
    /// Whether superseded versions were included.
    pub include_versions: bool,
    /// Whether the audit log was included.
    pub include_audit: bool,
}

impl ExportFacts {
    /// The options of one export.
    #[must_use]
    pub fn new(exclude_deleted: bool, include_versions: bool, include_audit: bool) -> Self {
        Self {
            exclude_deleted,
            include_versions,
            include_audit,
        }
    }
}

/// One entry of a `context.imported` event (HCP 5.4.3, 8.2): its `id` and
/// outcome (`imported`, `converted`, `skipped` or `rejected`). Never content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct ImportedEntryFacts {
    /// The entry's `id` as the export carried it.
    pub id: String,
    /// Its outcome.
    pub outcome: String,
}

impl ImportedEntryFacts {
    /// The facts of one entry.
    #[must_use]
    pub fn new(id: impl Into<String>, outcome: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            outcome: outcome.into(),
        }
    }
}

/// One row of `hcp_audit_index`: the chain row's facts, re-projected.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct IndexRow {
    /// The chain row's actor (the proven issuer, else the sender).
    pub actor: String,
    /// The transport, as the chain row's `channel`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub channel: Option<String>,
    /// The event.
    pub event: HcpEvent,
}

/// The index key of an event: time-ordered, then by id.
fn index_key(event: &HcpEvent) -> String {
    let micros = event.at.map_or(0, |t| crate::clock::unix_micros(t).max(0));
    format!("ev:{micros:020}:{}", event.event_id)
}

/// Every index row, oldest first.
pub async fn index_rows(stores: &crate::HcpStores) -> Result<Vec<IndexRow>, HcpError> {
    Ok(index_rows_keyed(stores)
        .await?
        .into_iter()
        .map(|(_, row)| row)
        .collect())
}

/// Every index row with its index key, oldest first: the key is the row's
/// position, which `hcp/audit/read` pages by (never shown to a caller).
pub async fn index_rows_keyed(
    stores: &crate::HcpStores,
) -> Result<Vec<(String, IndexRow)>, HcpError> {
    let rows = stores.audit_index().prefix_iter_raw("ev:").await?;
    rows.into_iter()
        .map(|(k, v)| {
            let row = serde_json::from_slice(&v)
                .map_err(|e| HcpError::Internal(format!("corrupt hcp audit index row: {e}")))?;
            Ok((String::from_utf8_lossy(&k).into_owned(), row))
        })
        .collect()
}

/// The chain row's actor, channel and detail for `event` in `ctx`.
fn chain_fields(ctx: &HcpCtx<'_>, event: &HcpEvent) -> Result<(String, String), HcpError> {
    let origin = ctx.origin();
    let actor = origin
        .proven_issuer()
        .unwrap_or_else(|| origin.sender())
        .to_string();
    let detail = serde_json::to_string(event)
        .map_err(|e| HcpError::Internal(format!("hcp event encoding: {e}")))?;
    Ok((actor, detail))
}

fn stamp(ctx: &HcpCtx<'_>, event: &HcpEvent) -> HcpEvent {
    let mut ev = event.clone();
    ev.at = Some(ctx.now());
    if ev.security_alert {
        tracing::warn!(
            security_alert = true,
            action = ev.kind.action(),
            sender = %ctx.origin().sender(),
            grant = ev.grant_id.as_ref().map_or("", |g| g.as_str()),
            refusal = ev.refusal.as_deref().unwrap_or(""),
            "HCP refusal an honest client never triggers"
        );
    }
    ev
}

async fn write_index(ctx: &HcpCtx<'_>, actor: String, event: HcpEvent) {
    let key = index_key(&event);
    let row = IndexRow {
        actor,
        channel: Some(ctx.origin().transport().as_str().to_string()),
        event,
    };
    if let Err(e) = ctx.stores().audit_index().insert(key, &row).await {
        // The chain row landed and is the evidence; the index is rebuilt
        // from it (`rebuild_index`).
        tracing::error!(error = %e, "hcp audit index write failed; rebuild_index restores it");
    }
}

/// Record `event` in the chained sink, then index it. Fails closed: a chain
/// row that did not land is [`HcpError::AuditUnavailable`], and the caller
/// must not perform the act (VTI-AUD-003). The actor is the request's proven
/// issuer, else its sender; the channel its transport.
pub async fn record(ctx: &HcpCtx<'_>, event: &HcpEvent) -> Result<(), HcpError> {
    let ev = stamp(ctx, event);
    let (actor, detail) = chain_fields(ctx, &ev)?;
    let resource = ev.grant_id.as_ref().map(GrantId::to_string);
    vta_audit::record_with_detail(
        ctx.audit(),
        ev.kind.action(),
        &actor,
        resource.as_deref(),
        ev.outcome.as_str(),
        Some(ctx.origin().transport().as_str()),
        None,
        Some(&detail),
    )
    .await
    .map_err(|e| {
        tracing::error!(error = %e, action = ev.kind.action(), "hcp audit row not written; refusing");
        HcpError::AuditUnavailable
    })?;
    write_index(ctx, actor, ev).await;
    Ok(())
}

/// [`record`] for revocation and its notices (HCP 6.2.1, 6.2.3): a failed
/// write is reported (`audit.write_failure` and the failure counter, through
/// `vta_audit::record_with_detail_best_effort`) and never refuses the act.
pub async fn record_best_effort(ctx: &HcpCtx<'_>, event: &HcpEvent) {
    let ev = stamp(ctx, event);
    let (actor, detail) = match chain_fields(ctx, &ev) {
        Ok(f) => f,
        Err(e) => {
            tracing::error!(error = %e, "hcp event not encodable; recording without detail");
            (ctx.origin().sender().to_string(), String::new())
        }
    };
    let resource = ev.grant_id.as_ref().map(GrantId::to_string);
    vta_audit::record_with_detail_best_effort(
        ctx.audit(),
        ev.kind.action(),
        &actor,
        resource.as_deref(),
        ev.outcome.as_str(),
        Some(ctx.origin().transport().as_str()),
        None,
        (!detail.is_empty()).then_some(detail.as_str()),
    )
    .await;
    write_index(ctx, actor, ev).await;
}

/// Rebuild `hcp_audit_index` from the chain: every `hcp.*` row of the `audit`
/// keyspace, re-projected. Run after a restore (the index is not backed up)
/// and whenever the index is found behind the chain. Returns the rows indexed.
///
/// Reads both row shapes the `audit` keyspace holds: the chained envelope and
/// the flat entry of an unchained sink. A row that is neither, or an `hcp.*`
/// row whose detail is not an [`HcpEvent`], is skipped: the index can only
/// say what the chain says.
pub async fn rebuild_index(
    audit: &vti_common::store::KeyspaceHandle,
    stores: &crate::HcpStores,
) -> Result<usize, HcpError> {
    use vta_audit::{VtaAuditEnvelope, VtaAuditEvent};
    use vta_sdk::protocols::audit_management::list::AuditLogEntry;

    let index = stores.audit_index();
    for key in index.prefix_keys("ev:").await? {
        index.remove(key).await?;
    }
    let mut n = 0;
    for (_, raw) in audit.prefix_iter_raw("log:").await? {
        let (actor, channel, action, detail) =
            if let Ok(env) = serde_json::from_slice::<VtaAuditEnvelope>(&raw) {
                let VtaAuditEvent::VtaOperation(op) = env.event else {
                    continue;
                };
                (
                    env.actor_did_plain.unwrap_or_default(),
                    op.channel,
                    op.action,
                    op.detail,
                )
            } else if let Ok(flat) = serde_json::from_slice::<AuditLogEntry>(&raw) {
                (flat.actor, flat.channel, flat.action, flat.detail)
            } else {
                continue;
            };
        if HcpEventKind::from_action(&action).is_none() {
            continue;
        }
        let Some(event) = detail.and_then(|d| serde_json::from_str::<HcpEvent>(&d).ok()) else {
            continue;
        };
        let key = index_key(&event);
        index
            .insert(
                key,
                &IndexRow {
                    actor,
                    channel,
                    event,
                },
            )
            .await?;
        n += 1;
    }
    Ok(n)
}
