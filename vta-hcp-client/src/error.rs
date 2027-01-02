//! What an HCP client operation fails with.
//!
//! Typed, so a host words the failure for its own audience (a tool result for
//! a model, a line on a terminal) without parsing a message. No variant carries
//! an access token: a refusal's message and a transport error's text are
//! scrubbed of it before they are put here.

use std::fmt;

use vta_sdk::error::VtaError;

/// The operation a refusal answered, so a host can say what to do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Operation {
    /// `hcp/grants/request` — asking for, or re-asking after a hold, a grant.
    Request,
    /// `hcp/grants/renew` — renewing a persistent grant's token.
    Renew,
    /// `hcp/entries/query`.
    Query,
    /// `hcp/entries/create`.
    CreateEntry,
    /// `hcp/entries/get`.
    GetEntry,
    /// `hcp/entries/revise`.
    ReviseEntry,
    /// `hcp/entries/withdraw`.
    WithdrawEntry,
    /// `hcp/shares/report`.
    ReportShare,
    /// `hcp/grants/read-own`.
    ReadGrant,
    /// `hcp/grants/relinquish`.
    Relinquish,
}

impl Operation {
    /// The task's slug and version, as the specification names it.
    pub fn task(self) -> &'static str {
        match self {
            Self::Request => "hcp/grants/request/0.3",
            Self::Renew => "hcp/grants/renew/0.1",
            Self::Query => "hcp/entries/query/0.1",
            Self::CreateEntry => "hcp/entries/create/0.2",
            Self::GetEntry => "hcp/entries/get/0.3",
            Self::ReviseEntry => "hcp/entries/revise/0.3",
            Self::WithdrawEntry => "hcp/entries/withdraw/0.3",
            Self::ReportShare => "hcp/shares/report/0.1",
            Self::ReadGrant => "hcp/grants/read-own/0.1",
            Self::Relinquish => "hcp/grants/relinquish/0.1",
        }
    }
}

impl fmt::Display for Operation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.task())
    }
}

/// Why a grant handle ended. Its token is gone in every case.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndReason {
    /// The VTA refused the request, the person declined it, or it was held
    /// too long (the VTA answers all three alike).
    Refused {
        /// The refusal's code.
        code: String,
    },
    /// The VTA refused to renew a persistent grant's token, for good: revoked,
    /// expired, past its renewal horizon, or no grant of this client. A refusal
    /// that is only for now is [`HcpError::PutOff`] and ends nothing.
    RenewalRefused {
        /// The refusal's code.
        code: String,
    },
    /// The person revoked the grant (a verified `hcp/grants/revoked` notice).
    Revoked,
    /// This client gave the grant up (`hcp/grants/relinquish`).
    Relinquished,
    /// The token ran out with no renewal to come (a temporary grant past its
    /// `tokenExpiresAt`), or the grant passed its `expiresAt`. Nothing more is
    /// presented under it; ask again for a fresh grant.
    Expired,
    /// The VTA no longer honours the token (`hcp:invalidToken` or
    /// `grantRevoked` on a request under it), or refused the check of a grant
    /// kept across a restart for good, so the grant is forgotten at once.
    TokenRefused {
        /// The refusal's code.
        code: String,
    },
    /// A one-scan code expired before the person's VTA fetched the request,
    /// so nothing was asked. Show a new code.
    CodeExpired,
    /// A one-scan request was handed over, but no grant was pushed within
    /// [`HANDED_OVER_LIFETIME`](crate::one_scan::HANDED_OVER_LIFETIME): the
    /// person declined, or never decided. A decline pushes nothing.
    NoPush,
    /// A grant kept across a restart could not be read back, or named another
    /// VTA or grant, so nothing is presented under it.
    Unreadable,
}

impl fmt::Display for EndReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused { code } => write!(f, "refused ({code})"),
            Self::RenewalRefused { code } => write!(f, "renewal refused ({code})"),
            Self::Revoked => f.write_str("revoked by the person"),
            Self::Relinquished => f.write_str("relinquished"),
            Self::Expired => f.write_str("expired"),
            Self::TokenRefused { code } => write!(f, "token refused ({code})"),
            Self::CodeExpired => f.write_str("the code expired before the VTA fetched the request"),
            Self::NoPush => f.write_str("no grant was pushed for the request handed over"),
            Self::Unreadable => f.write_str("its kept record could not be read"),
        }
    }
}

/// What a refusal said beyond its code and message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
#[non_exhaustive]
pub struct RefusalDetail {
    /// How long to wait before trying again, from an `unavailable`'s
    /// `retryAfter`, counted from when the refusal was read. HCP's "rate
    /// limited" is `unavailable` with this set. Absent on any other code, and
    /// when the VTA sent no instant that is still ahead.
    pub retry_after: Option<std::time::Duration>,
    /// The error's `details.reason`, where the task's specification gives one
    /// (`denied`, say). Absent unless it is a short identifier.
    pub reason: Option<String>,
}

/// An HCP client operation's failure.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum HcpError {
    /// No grant handle by that name in this client.
    #[error("no grant handle `{handle}`")]
    UnknownHandle {
        /// The handle asked for.
        handle: String,
    },
    /// The handle's request is still held while the person decides.
    #[error("{handle} is still waiting for the person's decision")]
    NotGranted {
        /// The handle asked for.
        handle: String,
    },
    /// The handle has ended; nothing more is sent under it.
    #[error("{handle} has ended: {reason}")]
    GrantEnded {
        /// The handle asked for.
        handle: String,
        /// Why it ended.
        reason: EndReason,
    },
    /// The arguments are not the shape the operation takes.
    #[error("{0}")]
    InvalidArguments(String),
    /// A request under a grant named its own `accessToken`: the client adds
    /// the grant's, and nothing else may.
    #[error("the request names an `accessToken`: the client adds the grant's own")]
    TokenInRequest,
    /// A thread a request was asked to start on is already another handle's.
    #[error("the thread {thread_id} already carries another request")]
    ThreadInUse {
        /// The thread.
        thread_id: String,
    },
    /// The payload does not match the pinned schema of `task`; nothing was sent.
    #[error("the request does not match {task}: {detail}")]
    InvalidRequest {
        /// The task's slug and version.
        task: &'static str,
        /// What the schema check said, scrubbed of the token.
        detail: String,
    },
    /// The VTA refused (a `trust-task-error`).
    #[error("the VTA refused {operation} ({code}): {message}")]
    Refused {
        /// What it refused.
        operation: Operation,
        /// The refusal's code.
        code: String,
        /// Its message, scrubbed of the token.
        message: String,
        /// When to retry and why, where the VTA said.
        detail: RefusalDetail,
    },
    /// The VTA refused, but only for now: a renewal, the check of a grant kept
    /// across a restart, or a held request asked again. Nothing was served and
    /// the handle stays. The client does not ask again by itself: a call after
    /// `retry_after` does, and one before it fails the same way without asking.
    #[error(
        "the VTA refused {operation} for now ({code}): {message}. {handle} is kept; \
         try again in {} s",
        retry_after.as_secs_f64().ceil()
    )]
    PutOff {
        /// The handle, which has not ended.
        handle: String,
        /// What it refused.
        operation: Operation,
        /// The refusal's code; `unavailable` for a renewal answered with a next
        /// step.
        code: String,
        /// Its message, scrubbed of the token.
        message: String,
        /// How long to wait before the next call.
        retry_after: std::time::Duration,
    },
    /// The VTA answered with something this client cannot use: a reply from
    /// another party, one the VTA did not sign, a next step it cannot
    /// follow, a grant with no token. It changes nothing: the request counts as
    /// unanswered.
    #[error("{0}")]
    UnexpectedReply(String),
    /// The exchange failed on the transport: no answer came. Not retried here
    /// — retry has one owner — and the text is scrubbed of the token.
    #[error("the VTA did not answer: {0}")]
    NoAnswer(String),
    /// The VTA's key could not be looked up, so its reply was not checked and
    /// changes nothing here. The VTA may have done what was asked. Asking again
    /// is safe the same way as after [`NoAnswer`](Self::NoAnswer): a write under
    /// the same idempotency key, a held request under its handle, and a first
    /// request for access on `thread_id` with the same payload
    /// ([`request_access_on`](crate::HcpClient::request_access_on)), which the
    /// VTA answers with the grant already made.
    #[error("the VTA's key could not be looked up, so its reply was not checked: try again")]
    NotChecked {
        /// The thread the request went on.
        thread_id: String,
    },
    /// The client could not connect to the VTA. [`VtaError::NoMatchingProtocol`]
    /// when the VTA advertises neither TSP nor DIDComm (`hcp/*` is refused
    /// over REST).
    #[error("connecting the HCP client: {0}")]
    Connect(VtaError),
    /// The client's identity cannot be used: secrets that name no signing key,
    /// a stored session for another VTA.
    #[error("the HCP client's identity: {0}")]
    Identity(String),
    /// The visitor has not confirmed what arrived, so it is not used
    /// ([`OpenOffer::confirm`](crate::open_scan::OpenOffer::confirm)).
    #[error("the visitor has not confirmed what arrived")]
    NotConfirmed,
    /// Building, signing or serialising a document failed.
    #[error("{0}")]
    Internal(String),
}

impl HcpError {
    /// Whether this is a connect failure because the VTA advertises no
    /// transport the client speaks.
    pub fn is_no_matching_protocol(&self) -> bool {
        matches!(self, Self::Connect(VtaError::NoMatchingProtocol { .. }))
    }
}
