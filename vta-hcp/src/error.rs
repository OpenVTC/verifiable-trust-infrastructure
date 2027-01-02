//! [`HcpError`], and its one mapping onto the wire ([`HcpRefusal`]).
//!
//! The mapping follows each `hcp/*` 0.1 specification's `## Errors` table and
//! the suite's `CONVENTIONS.md` §1 (hcp.md §4.2, §11 decision 20):
//!
//! | `HcpError` | Wire code | `message` |
//! |---|---|---|
//! | [`InvalidToken`](HcpError::InvalidToken) (revoked, expired, unknown) | `hcp:invalidToken`, `retryable: false`, as the task declares it | [`INVALID_TOKEN_MESSAGE`] |
//! | [`OutsideGrant`](HcpError::OutsideGrant), [`WrongClient`](HcpError::WrongClient), [`NotPermitted`](HcpError::NotPermitted) | `permissionDenied` | [`PERMISSION_DENIED_MESSAGE`], whatever the reason (HCP 5.5, SPEC §8.2.1) |
//! | [`ProofRequired`](HcpError::ProofRequired) | `proofRequired` | fixed |
//! | [`Malformed`](HcpError::Malformed) | `malformedRequest` (HCP "invalid request"; there is no `invalidRequest`) | the cause's public wording |
//! | [`IdConflict`](HcpError::IdConflict) | `idConflict` (HCP "conflict", 9.6) | fixed |
//! | [`VersionConflict`](HcpError::VersionConflict) | `hcp:versionConflict`, `retryable: false`, where declared | fixed |
//! | [`CredentialInvalid`](HcpError::CredentialInvalid) | `hcp:credentialInvalid`, `retryable: false`, where declared | which check failed |
//! | [`AuditUnavailable`](HcpError::AuditUnavailable), [`SubjectUnavailable`](HcpError::SubjectUnavailable) | `unavailable` | fixed |
//! | [`EntryLimitReached`](HcpError::EntryLimitReached) | `unavailable` with `retryAfter` (HCP 5.5 "rate limited", as `hcp/entries/create` maps it) | [`ENTRY_LIMIT_MESSAGE`] |
//! | [`Internal`](HcpError::Internal) | `internalError` | fixed; the cause goes to the log only |
//!
//! Every `message` is a `&'static str` chosen here, so no refusal can carry
//! consumer-internal state, a contested value or a verifier's internals
//! (SPEC §8.2.1). The typed cause stays on the error, for the audit row and
//! the log.
//!
//! An extended code is only ever one the answered task **declares**: it is
//! looked up in that task's generated `ERROR_CODES` (by Type URI), never
//! written as a literal. HCP's own `invalid-token` and `scope-denied` are its
//! HTTP names (HCP 5.5, 9.7) and are never sent on this wire.

use trust_tasks_rs::{DeclaredErrorCode, StandardCode, TrustTaskCode};
use vti_common::error::AppError;

use crate::model::GrantId;

/// The one `message` of every `permissionDenied` (HCP 5.5; SPEC §8.2.1; the
/// suite's `hcp/grants/request` "Errors": "Every `permissionDenied` carries
/// the same fixed `message`, whatever the reason").
pub const PERMISSION_DENIED_MESSAGE: &str = "permission denied";

/// The `message` of a create refused because its client holds as many entries
/// as the provider accepts ([`HcpError::EntryLimitReached`]). It names no
/// count, so it says nothing the client could not learn by counting its own
/// writes.
pub const ENTRY_LIMIT_MESSAGE: &str =
    "this client holds as many entries as the provider accepts; withdraw one or try again later";

/// The `retryAfter` of [`HcpError::EntryLimitReached`] (one hour): the cap
/// lifts only when one of the client's entries is withdrawn or erased, so an
/// early retry would be refused the same way.
pub const ENTRY_LIMIT_RETRY_AFTER: std::time::Duration = std::time::Duration::from_secs(3600);

/// The one `message` of every `hcp:invalidToken`: revoked, expired and unknown
/// read alike.
pub const INVALID_TOKEN_MESSAGE: &str = "the access token is not valid";

/// Why a token is not valid. Recorded on the audit row; never on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidTokenCause {
    /// No row in `hcp_tokens` for the token's hash (never minted, or lost to a
    /// restore, which never brings token hashes back).
    Unknown,
    /// The grant is tombstoned (HCP 6.2.2; the suite's question 2).
    Revoked,
    /// The grant's `expiresAt` has passed.
    Expired,
    /// The token row names a grant that is not stored.
    GrantMissing,
}

/// Why a request falls outside the grant. Recorded; never on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum OutsideGrantCause {
    /// A category the grant does not cover (HCP 5.2.1).
    Category,
    /// A purpose the grant does not name (HCP 6.1.5.2).
    Purpose,
    /// An action (`read`, `write`, `provenance`) the grant does not give.
    Action,
    /// An entry that does not exist, or is not visible under the grant.
    UnknownEntry,
    /// A write about a subject other than the grant's (HCP 5.2.3).
    Subject,
    /// A `ref` not disclosed under the presenting grant, or an entry that is
    /// not `active` (HCP 5.2.2, 5.2.4, 5.2.5).
    UndisclosedRef,
    /// A version the entry does not have (`hcp/entries/get`, "Errors": its
    /// version history is not disclosed).
    UnknownVersion,
    /// An entry with a category the grant does not let the caller write
    /// (HCP 5.2.4, 5.2.5).
    EntryCategory,
    /// An entry whose `permittedPurposes` exclude the stated purpose
    /// (HCP 4.2.6, 5.2.2).
    EntryPurpose,
    /// A category, or an entry with a category, that a standing rule denies to
    /// the grant's Client Operator (HCP 6.3).
    StandingRule,
    /// An entry whose content credential's status is not established within
    /// the policy's `credential_status_interval`, or whose credential is
    /// suspended or revoked (HCP 14.7).
    CredentialStatus,
    /// An entry past its `assertion.validUntil` or its content credential's
    /// `validUntil` (HCP 14.6, `expired`).
    Expired,
}

/// Why a request is not permitted, other than a grant's scope or a token's
/// binding. Recorded; never on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum NotPermittedCause {
    /// The person declined the held request.
    Declined,
    /// The hold passed its lifetime undecided: denied, never reopened
    /// (hcp.md §5.2, §11 decision 18).
    HoldExpired,
    /// A resubmission after the hour following the first response, or after
    /// the grant ended (the suite's `hcp/grants/request` "After approval").
    ThreadEnded,
    /// A document on a held or approved thread from another `issuer`; the
    /// hold is unchanged.
    ForeignIssuerOnThread,
    /// A `grantId` the provider does not know, or the caller may not see
    /// (`hcp/grants/revoke`, "Repeated requests").
    UnknownGrant,
    /// A governance task, or a create with no token, from an issuer that is
    /// not the enrolled admin DID (hcp.md §4.4).
    NotManagementClient,
    /// A Context Client's token on a governance task (`hcp/grants/revoke`,
    /// "Authorization").
    ContextClientOnGovernance,
    /// A request over a transport that does not authenticate its sender (REST
    /// in V0): neither a token's binding nor the Management Client's identity
    /// can be checked (hcp.md §4.2, §11 decision 5).
    UnboundTransport,
    /// A Context Client naming an entry by its `id` (the suite's question 6):
    /// it knows only the `ref`s disclosed to it.
    EntryIdFromContextClient,
    /// An entry write with nowhere to go: no context source is set, so the
    /// person's HCP context holds nothing (`hcp/context-sources/set`,
    /// "Changing the setting" rule 6;
    /// `docs/05-design-notes/hcp-memory-one-store.md` §4.1).
    NoContextSource,
    /// A Management Client naming an entry by a `ref` (the suite's question
    /// 6): a `ref` is grant-scoped, and the Management Client holds no grant;
    /// it names entries by `id`.
    RefFromManagementClient,
    /// A relinquishment naming a grant other than the one the token was
    /// issued under (HCP 5.2.7).
    OtherGrant,
    /// A reported share the grant did not allow (HCP 5.2.8). The share is
    /// recorded all the same, with `permitted: false`.
    ShareNotAllowed,
    /// A `directiveId` the provider does not hold, including one already
    /// removed (`hcp/directives/remove`, question 27): refused as every
    /// not-authorized request is, so an unknown directive and one the caller
    /// may not remove read the same.
    UnknownDirective,
    /// A `ruleId` the provider does not hold, including one already removed
    /// (`hcp/rules/remove`, "Repeated requests"; the suite's question 27).
    UnknownRule,
    /// A grant every category of which a standing rule denies the client's
    /// operator (HCP 6.3 "New grants"): nothing is issued.
    StandingRule,
    /// `hcp/management-client/{get,set}` from an issuer that is not an
    /// administrator (`get`) or not one unrestricted in scope (`set`).
    NotAdministrator,
    /// A write whose content is a credential from anyone but a Context
    /// Client authenticated as the credential's issuer (HCP 3.7, 14.6): the
    /// person's Management Client included, since a holder is not the
    /// issuer. Attestation authorizations (HCP 14.10) are not built.
    NotIssuer,
    /// The access of the party that sent the request changed while the request
    /// waited for another party.
    AccessChanged,
}

/// A failure of an HCP operation.
///
/// `#[non_exhaustive]`: the HCP work grows it, task by task. Map it to the
/// wire only through [`HcpError::refusal`].
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HcpError {
    /// The token is revoked, expired or unknown → `hcp:invalidToken`.
    #[error("invalid access token ({0:?})")]
    InvalidToken(InvalidTokenCause),

    /// The request falls outside the grant → `permissionDenied`.
    #[error("outside the grant ({0:?})")]
    OutsideGrant(OutsideGrantCause),

    /// A live token presented by a VID other than its client's →
    /// `permissionDenied`, revealing nothing else (the suite's token binding,
    /// questions 22 and 49). An honest client never triggers it, so its audit
    /// row carries `security_alert = true`.
    #[error("token presented by a VID other than its client")]
    WrongClient,

    /// A token-carrying (or governance) request with no verified proof →
    /// `proofRequired` (the suite's question 53).
    #[error("request proof required")]
    ProofRequired,

    /// Refused for a reason the suite answers `permissionDenied` →
    /// `permissionDenied`.
    #[error("not permitted ({0:?})")]
    NotPermitted(NotPermittedCause),

    /// HCP "invalid request" → `malformedRequest`. The text is public
    /// vocabulary, chosen at the call site from the specification's own words.
    #[error("malformed request: {0}")]
    Malformed(&'static str),

    /// A document `id` the provider has acted on, sent again with different
    /// content → `idConflict` (HCP 9.6 "conflict"; SPEC §7.2 item 11).
    #[error("document id reused with different content")]
    IdConflict,
    /// A revision whose `expectedVersion` is not the entry's current version →
    /// `hcp:versionConflict`, where the task declares it (HCP 5.2.4, 5.5).
    /// Nothing is changed.
    #[error("expected version is not the current version")]
    VersionConflict,

    /// An entry's content credential failed verification →
    /// `hcp:credentialInvalid`, where the task declares it. The text names
    /// which check failed and nothing more (HCP 5.5).
    #[error("credential invalid: {0}")]
    CredentialInvalid(&'static str),

    /// The audit row could not be written, so the operation did not happen
    /// (VTI-AUD-003, fail closed) → `unavailable`. Never raised by a
    /// revocation (HCP 6.2.1).
    #[error("audit trail unavailable")]
    AuditUnavailable,

    /// An export too large for one document → `hcp/export:tooLarge`, where
    /// the task declares it (the suite's `hcp/export`, "Export size"). Never
    /// a truncated export: a partial one would hide what HCP 5.4.1 requires it
    /// to show.
    #[error("export too large for one document")]
    ExportTooLarge,

    /// HCP "subject unavailable" → `unavailable`.
    #[error("subject unavailable")]
    SubjectUnavailable,

    /// No request of the person is awaiting an election under the thread named
    /// → `hcp/grants/elect:notAwaiting` (the suite's `hcp/grants/elect`): no
    /// such hold, not yet approved, declined or ended, or one that asked for no
    /// persistence. One answer for every such cause.
    #[error("no request is awaiting an election there")]
    ElectNotAwaiting,

    /// The request's `electBy` passed before the election arrived, and the
    /// grant was issued temporary → `hcp/grants/elect:electionClosed`, with
    /// `details.grantId`.
    #[error("the election closed; the grant was issued temporary")]
    ElectionClosed {
        /// The grant issued.
        grant_id: GrantId,
    },

    /// An election was already made for the request →
    /// `hcp/grants/elect:alreadyElected`, with `details.grantId` and
    /// `details.grantType`.
    #[error("an election was already made")]
    AlreadyElected {
        /// The grant issued.
        grant_id: GrantId,
        /// Whether it was issued persistent.
        persistent: bool,
    },

    /// The grant was revoked or relinquished → `hcp/grants/renew:grantRevoked`.
    /// Told only to the grant's own client.
    #[error("the grant was revoked")]
    GrantRevoked,

    /// The temporary grant has expired → `hcp/grants/renew:grantExpired`.
    #[error("the grant has expired")]
    GrantExpired,

    /// The persistent grant's renewal horizon has passed →
    /// `hcp/grants/renew:renewalLapsed`.
    #[error("the grant's renewal horizon has passed")]
    RenewalLapsed,

    /// The provider serves one person and cannot choose the Management Client
    /// to put a grant request to: no unrestricted admin, or several and none
    /// named (`ambiguous`) → `hcp/grants/request:managementClientNotConfigured`
    /// where the request's version declares it (0.3), with `details.reason`
    /// and `details.setWith`; `unavailable` (HCP 5.5 `subject-unavailable`)
    /// for a version that does not (0.1, 0.2).
    #[error("no Management Client to put the request to")]
    ManagementClientNotConfigured {
        /// Several candidates and none named, rather than none at all.
        ambiguous: bool,
    },

    /// A Management Client list is in effect, and the request would change
    /// it without the act of a key on it →
    /// `hcp/management-client/set:alreadySet`, with `details.current`.
    #[error("a different Management Client is already set")]
    ManagementClientAlreadySet {
        /// The primary of the list in effect.
        current: crate::ctx::Vid,
    },

    /// An `add` would put more keys on the list than the provider accepts →
    /// `hcp/management-client/set:tooManyKeys`, with `details.maxKeys`.
    #[error("the Management Client list is full")]
    ManagementClientTooManyKeys {
        /// The most keys the provider accepts.
        max_keys: usize,
    },

    /// A `remove` or `primary` names a key not on the list (or a compromise
    /// mark one never on it) → `hcp/management-client/set:notListed`.
    #[error("that key is not on the Management Client list")]
    ManagementClientNotListed,

    /// A `remove` names the only key on the list →
    /// `hcp/management-client/set:lastKey`.
    #[error("the last Management Client key cannot be removed")]
    ManagementClientLastKey,

    /// A removal of that key is already pending →
    /// `hcp/management-client/set:removalPending`, with `details.effectiveAt`.
    #[error("a removal of that Management Client key is already pending")]
    ManagementClientRemovalPending {
        /// When the pending removal takes effect.
        effective_at: std::time::SystemTime,
    },

    /// Too many removals pending at once →
    /// `hcp/management-client/set:tooManyPendingRemovals`, with
    /// `details.maxPendingRemovals`.
    #[error("too many Management Client removals are pending")]
    ManagementClientTooManyPendingRemovals {
        /// The most the provider holds pending.
        max_pending_removals: usize,
    },

    /// A `cancelRemoval` with nothing pending →
    /// `hcp/management-client/set:noPendingRemoval`.
    #[error("no removal of that Management Client key is pending")]
    ManagementClientNoPendingRemoval,

    /// A replacement while other keys are listed →
    /// `hcp/management-client/set:otherKeysListed`.
    #[error("other Management Client keys are listed")]
    ManagementClientOtherKeysListed,

    /// The provider's configuration names the Management Client →
    /// `hcp/management-client/set:fixedByProvider`, with `details.current`.
    #[error("the Management Client is fixed by the provider's configuration")]
    ManagementClientFixed {
        /// The configured Management Client.
        current: crate::ctx::Vid,
    },

    /// The DID named is not an administrator unrestricted in scope →
    /// `hcp/management-client/set:notEligible`.
    #[error("the DID named cannot be the Management Client")]
    ManagementClientNotEligible,
    /// More sources than the provider accepts →
    /// `hcp/context-sources/set:tooManySources`, with `details.maxSources`.
    #[error("more context sources than accepted")]
    TooManySources {
        /// The most the provider accepts.
        max_sources: usize,
    },

    /// A source names a context the VTA does not hold →
    /// `hcp/context-sources/set:unknownContext`, with `details.contextId`.
    #[error("unknown context")]
    UnknownContext {
        /// The context, as the request named it.
        context_id: String,
    },

    /// A source's prefix map cannot be applied →
    /// `hcp/context-sources/set:invalidMap`, with `details.contextId`,
    /// `reason` and `prefix`.
    #[error("prefix map cannot be applied ({reason:?})")]
    InvalidMap {
        /// The source's context.
        context_id: String,
        /// Why.
        reason: crate::context_sources::InvalidMapReason,
        /// The prefix at fault.
        prefix: String,
        /// For `prefixExcluded` and `fallbackExcluded`: the excluded prefix
        /// it begins with.
        excluded_prefix: Option<String>,
        /// And whose exclusion that is.
        excluded_by: Option<crate::context_sources::ExcludedBy>,
    },

    /// A category the provider does not accept →
    /// `hcp/context-sources/set:categoryNotAccepted`, with `details.category`.
    #[error("category not accepted")]
    CategoryNotAccepted {
        /// The first such category.
        category: String,
    },

    /// The Context Client already holds as many live entries (neither
    /// withdrawn nor erased) it created in this context as the provider
    /// accepts (`HcpPolicy::max_entries_per_client`), so its create is
    /// refused and nothing is stored → `unavailable` with `retryAfter`: HCP
    /// 5.5's "rate limited", as `hcp/entries/create` maps it (Errors). A
    /// withdrawal or erasure of one of its entries frees a slot.
    #[error("the client holds as many entries as the provider accepts ({max_entries})")]
    EntryLimitReached {
        /// The cap in force.
        max_entries: u64,
    },

    /// The provider could not obtain a site's grant request
    /// (`hcp/grants/fetch-request`, leg B): the site did not answer within the
    /// provider's bound, or refused — no request under `requestId`, expired,
    /// or already handed to another provider. One answer for every cause →
    /// `hcp/grants/fetch-request:notFetched`, retryable. Nothing is held.
    #[error("the site's grant request could not be fetched")]
    NotFetched,

    /// The site answered, but what it returned is not a grant request the
    /// provider can hold: its answer or the request is unsigned or signed by
    /// another, not an `hcp/grants/request` version served, not addressed to
    /// this provider, outside the acceptance window, or its payload fails the
    /// schema → `hcp/grants/fetch-request:invalidRequest`. The text is for the
    /// log, never the wire.
    #[error("the fetched grant request cannot be held: {0}")]
    FetchedRequestInvalid(&'static str),

    /// A store, custody or encoding failure → `internalError`. The text is for
    /// the log, never the wire.
    #[error("internal: {0}")]
    Internal(String),
}

impl From<AppError> for HcpError {
    fn from(e: AppError) -> Self {
        Self::Internal(e.to_string())
    }
}

/// The code half of an [`HcpRefusal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RefusalCode {
    /// A framework code (SPEC §8.3).
    Standard(StandardCode),
    /// A code the answered task declares (SPEC §8.5), from its generated
    /// `ERROR_CODES`. Send it with the spine's `reject_declared`.
    Declared(DeclaredErrorCode),
}

/// What the spine sends for an [`HcpError`]: a code the task may send, a fixed
/// message, and whether the refusal is a security alert.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HcpRefusal {
    code: RefusalCode,
    message: &'static str,
    security_alert: bool,
    retry_after: Option<std::time::Duration>,
}

impl HcpRefusal {
    /// The code.
    #[must_use]
    pub fn code(&self) -> RefusalCode {
        self.code
    }

    /// The code as the framework's `TrustTaskCode`.
    #[must_use]
    pub fn trust_task_code(&self) -> TrustTaskCode {
        match self.code {
            RefusalCode::Standard(c) => TrustTaskCode::Standard(c),
            RefusalCode::Declared(d) => TrustTaskCode::Extended {
                slug: d.namespace().to_string(),
                local: d.local().to_string(),
            },
        }
    }

    /// The fixed `message`.
    #[must_use]
    pub fn message(&self) -> &'static str {
        self.message
    }

    /// Whether the refusal is one an honest client never triggers, logged and
    /// audited with `security_alert = true` (hcp.md §7).
    #[must_use]
    pub fn security_alert(&self) -> bool {
        self.security_alert
    }

    /// How long from now the client is told to wait before trying again
    /// (`retryAfter`), where the refusal carries one: HCP's "rate limited"
    /// (5.5), which the `hcp/*` specifications map to `unavailable` with
    /// `retryAfter`.
    #[must_use]
    pub fn retry_after(&self) -> Option<std::time::Duration> {
        self.retry_after
    }
}

impl HcpError {
    /// The refusal for this error, answering a request of `type_uri` (the
    /// bare request Type URI of a pinned `hcp/*` task).
    ///
    /// A declared code the task does not declare is never sent: the refusal
    /// falls back to the standard code with the same meaning to the client
    /// (`permissionDenied` for a token, `taskFailed` for a credential).
    #[must_use]
    pub fn refusal(&self, type_uri: &str) -> HcpRefusal {
        let standard = |code, message, security_alert| HcpRefusal {
            code: RefusalCode::Standard(code),
            message,
            security_alert,
            retry_after: None,
        };
        let denied = standard(
            StandardCode::PermissionDenied,
            PERMISSION_DENIED_MESSAGE,
            false,
        );
        match self {
            Self::InvalidToken(_) => match declared(type_uri, family::INVALID_TOKEN) {
                Some(code) => HcpRefusal {
                    code: RefusalCode::Declared(code),
                    message: INVALID_TOKEN_MESSAGE,
                    security_alert: false,
                    retry_after: None,
                },
                None => denied,
            },
            Self::OutsideGrant(_) | Self::NotPermitted(_) => denied,
            Self::WrongClient => HcpRefusal {
                security_alert: true,
                ..denied
            },
            Self::ProofRequired => standard(
                StandardCode::ProofRequired,
                "a proof by the issuer is required",
                false,
            ),
            Self::Malformed(why) => standard(StandardCode::MalformedRequest, why, false),
            Self::IdConflict => standard(
                StandardCode::IdConflict,
                "this document id was used before with different content",
                false,
            ),
            Self::VersionConflict => {
                let message = "the entry has changed since that version";
                match declared(type_uri, family::VERSION_CONFLICT) {
                    Some(code) => HcpRefusal {
                        code: RefusalCode::Declared(code),
                        message,
                        security_alert: false,
                        retry_after: None,
                    },
                    None => standard(StandardCode::TaskFailed, message, false),
                }
            }
            Self::CredentialInvalid(why) => match declared(type_uri, family::CREDENTIAL_INVALID) {
                Some(code) => HcpRefusal {
                    code: RefusalCode::Declared(code),
                    message: why,
                    security_alert: false,
                    retry_after: None,
                },
                None => standard(StandardCode::TaskFailed, why, false),
            },
            Self::ExportTooLarge => {
                let message =
                    "the export exceeds the size this task can carry; use narrower options";
                match declared(type_uri, family::EXPORT_TOO_LARGE) {
                    Some(code) => HcpRefusal {
                        code: RefusalCode::Declared(code),
                        message,
                        security_alert: false,
                        retry_after: None,
                    },
                    None => standard(StandardCode::TaskFailed, message, false),
                }
            }
            Self::ElectNotAwaiting => task_code(
                type_uri,
                task::NOT_AWAITING,
                "no request of this person is awaiting an election there",
            ),
            Self::ElectionClosed { .. } => task_code(
                type_uri,
                task::ELECTION_CLOSED,
                "the time for the election passed; the grant was issued temporary",
            ),
            Self::AlreadyElected { .. } => task_code(
                type_uri,
                task::ALREADY_ELECTED,
                "an election was already made for this request",
            ),
            Self::GrantRevoked => task_code(type_uri, task::GRANT_REVOKED, "the grant was revoked"),
            Self::GrantExpired => task_code(type_uri, task::GRANT_EXPIRED, "the grant has expired"),
            Self::RenewalLapsed => task_code(
                type_uri,
                task::RENEWAL_LAPSED,
                "the grant was not renewed in time; ask for a new grant",
            ),
            Self::ManagementClientNotConfigured { .. } => {
                let message = "the person has not yet chosen where their consent is asked";
                match declared(type_uri, task::MANAGEMENT_CLIENT_NOT_CONFIGURED)
                    .or_else(|| declared(type_uri, task::FETCH_MANAGEMENT_CLIENT_NOT_CONFIGURED))
                {
                    Some(code) => HcpRefusal {
                        code: RefusalCode::Declared(code),
                        message,
                        security_alert: false,
                        retry_after: None,
                    },
                    // 0.1 and 0.2 keep their own answer (HCP 5.5).
                    None => standard(StandardCode::Unavailable, "temporarily unavailable", false),
                }
            }
            Self::NotFetched => task_code(
                type_uri,
                task::NOT_FETCHED,
                "the site's request could not be obtained; scan its code again",
            ),
            Self::FetchedRequestInvalid(_) => task_code(
                type_uri,
                task::INVALID_REQUEST,
                "what the site returned is not a grant request this provider can hold",
            ),
            Self::ManagementClientAlreadySet { .. } => task_code(
                type_uri,
                task::ALREADY_SET,
                "a Management Client is in effect; only a key on its list can change it",
            ),
            Self::ManagementClientTooManyKeys { .. } => task_code(
                type_uri,
                task::TOO_MANY_KEYS,
                "the Management Client list already holds as many keys as the provider accepts",
            ),
            Self::ManagementClientNotListed => task_code(
                type_uri,
                task::NOT_LISTED,
                "that key is not on the Management Client list",
            ),
            Self::ManagementClientLastKey => task_code(
                type_uri,
                task::LAST_KEY,
                "the only key on the Management Client list cannot be removed",
            ),
            Self::ManagementClientRemovalPending { .. } => task_code(
                type_uri,
                task::REMOVAL_PENDING,
                "a removal of that key is already pending",
            ),
            Self::ManagementClientTooManyPendingRemovals { .. } => task_code(
                type_uri,
                task::TOO_MANY_PENDING_REMOVALS,
                "too many removals are pending",
            ),
            Self::ManagementClientNoPendingRemoval => task_code(
                type_uri,
                task::NO_PENDING_REMOVAL,
                "no removal of that key is pending",
            ),
            Self::ManagementClientOtherKeysListed => task_code(
                type_uri,
                task::OTHER_KEYS_LISTED,
                "other keys are listed; remove them before replacing the list",
            ),
            Self::ManagementClientFixed { .. } => task_code(
                type_uri,
                task::FIXED_BY_PROVIDER,
                "the provider's configuration names the Management Client",
            ),
            Self::ManagementClientNotEligible => task_code(
                type_uri,
                task::NOT_ELIGIBLE,
                "that DID is not an administrator unrestricted in scope",
            ),
            Self::TooManySources { .. } => task_code(
                type_uri,
                task::TOO_MANY_SOURCES,
                "more context sources than this provider accepts",
            ),
            Self::UnknownContext { .. } => task_code(
                type_uri,
                task::UNKNOWN_CONTEXT,
                "a source names a context this provider does not hold",
            ),
            Self::InvalidMap { .. } => task_code(
                type_uri,
                task::INVALID_MAP,
                "a source's prefix map cannot be applied",
            ),
            Self::CategoryNotAccepted { .. } => task_code(
                type_uri,
                task::CATEGORY_NOT_ACCEPTED,
                "a category this provider does not accept",
            ),
            Self::AuditUnavailable | Self::SubjectUnavailable => {
                standard(StandardCode::Unavailable, "temporarily unavailable", false)
            }
            Self::EntryLimitReached { .. } => HcpRefusal {
                retry_after: Some(ENTRY_LIMIT_RETRY_AFTER),
                ..standard(StandardCode::Unavailable, ENTRY_LIMIT_MESSAGE, false)
            },
            Self::Internal(_) => standard(StandardCode::InternalError, "internal error", false),
        }
    }
}

impl HcpError {
    /// The refusal's `details`, for the errors whose code declares them: the
    /// grant an election refusal concerns (the suite's `hcp/grants/elect`,
    /// Errors). Never anything about another person's request.
    #[must_use]
    pub fn refusal_details(&self) -> Option<serde_json::Value> {
        match self {
            Self::ElectionClosed { grant_id } => Some(serde_json::json!({
                "grantId": grant_id.as_str(),
                "grantType": "temporary",
            })),
            Self::AlreadyElected {
                grant_id,
                persistent,
            } => Some(serde_json::json!({
                "grantId": grant_id.as_str(),
                "grantType": if *persistent { "persistent" } else { "temporary" },
            })),
            // Only where the answered version declares the code: 0.1 and 0.2
            // answer `unavailable`, which carries no details.
            Self::ManagementClientNotConfigured { ambiguous } => Some(serde_json::json!({
                "reason": if *ambiguous { "ambiguous" } else { "none" },
                "setWith": format!("{SET_MANAGEMENT_CLIENT}#request"),
            })),
            Self::ManagementClientAlreadySet { current }
            | Self::ManagementClientFixed { current } => {
                Some(serde_json::json!({ "current": current.as_str() }))
            }
            Self::TooManySources { max_sources } => {
                Some(serde_json::json!({ "maxSources": max_sources }))
            }
            Self::UnknownContext { context_id } => {
                Some(serde_json::json!({ "contextId": context_id }))
            }
            Self::InvalidMap {
                context_id,
                reason,
                prefix,
                excluded_prefix,
                excluded_by,
            } => {
                let mut d = serde_json::json!({
                    "contextId": context_id,
                    "reason": reason.as_str(),
                    "prefix": prefix,
                });
                if let Some(x) = excluded_prefix {
                    d["excludedPrefix"] = serde_json::json!(x);
                }
                if let Some(by) = excluded_by {
                    d["excludedBy"] = serde_json::json!(by.as_str());
                }
                Some(d)
            }
            Self::CategoryNotAccepted { category } => {
                Some(serde_json::json!({ "category": category }))
            }
            Self::ManagementClientTooManyKeys { max_keys } => {
                Some(serde_json::json!({ "maxKeys": max_keys }))
            }
            Self::ManagementClientRemovalPending { effective_at } => Some(serde_json::json!({
                "effectiveAt": crate::clock::secs(*effective_at),
            })),
            Self::ManagementClientTooManyPendingRemovals {
                max_pending_removals,
            } => Some(serde_json::json!({ "maxPendingRemovals": max_pending_removals })),
            _ => None,
        }
    }
}

/// The Type URI of `hcp/management-client/set` 0.3, the newest served, which
/// `managementClientNotConfigured` names in `details.setWith`.
const SET_MANAGEMENT_CLIENT: &str =
    <vti_specs_hcp::hcp::management_client::set::v0_3::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// A code only one task declares, as that task declares it; `taskFailed` with
/// the same message where the answered task does not declare it.
fn task_code(type_uri: &str, code: &str, message: &'static str) -> HcpRefusal {
    match declared(type_uri, code) {
        Some(code) => HcpRefusal {
            code: RefusalCode::Declared(code),
            message,
            security_alert: false,
            retry_after: None,
        },
        None => HcpRefusal {
            code: RefusalCode::Standard(StandardCode::TaskFailed),
            message,
            security_alert: false,
            retry_after: None,
        },
    }
}

/// The codes `hcp/grants/elect` and `hcp/grants/renew` declare, by their
/// generated constants, never by a literal.
mod task {
    use vti_specs_hcp::hcp::context_sources::set::v0_1::error_codes as sources;
    use vti_specs_hcp::hcp::grants::elect::v0_1::error_codes as elect;
    // 0.2's codes are 0.1's (it extends 0.1, bounding only its DIDs).
    use vti_specs_hcp::hcp::grants::fetch_request::v0_2::error_codes as fetch;
    use vti_specs_hcp::hcp::grants::renew::v0_1::error_codes as renew;
    use vti_specs_hcp::hcp::grants::request::v0_3::error_codes as request;
    use vti_specs_hcp::hcp::management_client::set::v0_3::error_codes as set;

    pub(super) const NOT_AWAITING: &str = elect::NOT_AWAITING.code;
    pub(super) const ELECTION_CLOSED: &str = elect::ELECTION_CLOSED.code;
    pub(super) const ALREADY_ELECTED: &str = elect::ALREADY_ELECTED.code;
    pub(super) const GRANT_REVOKED: &str = renew::GRANT_REVOKED.code;
    pub(super) const GRANT_EXPIRED: &str = renew::GRANT_EXPIRED.code;
    pub(super) const RENEWAL_LAPSED: &str = renew::RENEWAL_LAPSED.code;
    pub(super) const MANAGEMENT_CLIENT_NOT_CONFIGURED: &str =
        request::MANAGEMENT_CLIENT_NOT_CONFIGURED.code;
    pub(super) const FETCH_MANAGEMENT_CLIENT_NOT_CONFIGURED: &str =
        fetch::MANAGEMENT_CLIENT_NOT_CONFIGURED.code;
    pub(super) const NOT_FETCHED: &str = fetch::NOT_FETCHED.code;
    pub(super) const INVALID_REQUEST: &str = fetch::INVALID_REQUEST.code;
    pub(super) const ALREADY_SET: &str = set::ALREADY_SET.code;
    pub(super) const FIXED_BY_PROVIDER: &str = set::FIXED_BY_PROVIDER.code;
    pub(super) const NOT_ELIGIBLE: &str = set::NOT_ELIGIBLE.code;
    pub(super) const TOO_MANY_SOURCES: &str = sources::TOO_MANY_SOURCES.code;
    pub(super) const UNKNOWN_CONTEXT: &str = sources::UNKNOWN_CONTEXT.code;
    pub(super) const INVALID_MAP: &str = sources::INVALID_MAP.code;
    pub(super) const CATEGORY_NOT_ACCEPTED: &str = sources::CATEGORY_NOT_ACCEPTED.code;
    pub(super) const TOO_MANY_KEYS: &str = set::TOO_MANY_KEYS.code;
    pub(super) const NOT_LISTED: &str = set::NOT_LISTED.code;
    pub(super) const LAST_KEY: &str = set::LAST_KEY.code;
    pub(super) const REMOVAL_PENDING: &str = set::REMOVAL_PENDING.code;
    pub(super) const TOO_MANY_PENDING_REMOVALS: &str = set::TOO_MANY_PENDING_REMOVALS.code;
    pub(super) const NO_PENDING_REMOVAL: &str = set::NO_PENDING_REMOVAL.code;
    pub(super) const OTHER_KEYS_LISTED: &str = set::OTHER_KEYS_LISTED.code;
}

/// The family codes of the suite's `CONVENTIONS.md` §1, named by one
/// declaring task's generated constant (each is declared identically by every
/// task that can reach it), never by a literal.
mod family {
    use vti_specs_hcp::hcp::entries::create::v0_1::error_codes;
    use vti_specs_hcp::hcp::entries::revise::v0_1::error_codes as revise_codes;

    pub(super) const INVALID_TOKEN: &str = error_codes::INVALID_TOKEN.code;
    pub(super) const CREDENTIAL_INVALID: &str = error_codes::CREDENTIAL_INVALID.code;
    pub(super) const VERSION_CONFLICT: &str = revise_codes::VERSION_CONFLICT.code;
    pub(super) const EXPORT_TOO_LARGE: &str =
        vti_specs_hcp::hcp::export::v0_1::error_codes::TOO_LARGE.code;
}

/// `code` as the task at `type_uri` declares it, or `None` if it does not.
fn declared(type_uri: &str, code: &str) -> Option<DeclaredErrorCode> {
    vti_specs_hcp::schema_index::error_codes_for(type_uri)?
        .iter()
        .copied()
        .find(|d| d.code == code)
}
