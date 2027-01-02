//! Errors produced by the `update` submodule + their mapping to
//! [`AppError`].

use crate::error::AppError;

/// Errors produced by
/// [`crate::operations::did_webvh::update::update_did_webvh`] and
/// [`crate::operations::did_webvh::update::rotate_did_webvh_keys`].
///
/// `From<UpdateDidWebvhError> for AppError` maps each variant to a stable
/// HTTP status: `NotFound` and `Forbidden` both surface as 404 to avoid
/// leaking cross-context existence information; validation errors — including
/// `Rejected`, a transition webvh refuses — map to 400; concurrency conflicts
/// map to 409; everything else is 500.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum UpdateDidWebvhError {
    /// SCID not found, or the DID exists but is owned by a different
    /// context than the caller has admin rights for. Both cases collapse
    /// to a single error variant + 404 status to avoid leaking
    /// cross-context existence.
    #[error("did not found: {0}")]
    NotFound(String),

    /// Caller authenticated successfully but is not an admin of the
    /// DID's context. Mapped to 404 by the REST/DIDComm boundary —
    /// see [`From<UpdateDidWebvhError> for AppError`].
    #[error("forbidden: {0}")]
    Forbidden(String),

    /// Optimistic-concurrency mismatch: the DID's `log_entry_count`
    /// changed between load and write. Caller should re-read and retry.
    #[error("concurrent update: {0}")]
    Conflict(String),

    /// Caller-supplied DID document is malformed (missing `@context`,
    /// `id` doesn't match the existing DID, verificationMethod entries
    /// missing required fields, …).
    #[error("invalid document: {0}")]
    InvalidDocument(String),

    /// Witnesses this VTA does not support yet: the caller names some, or the
    /// log's next entry needs proofs by those it already names.
    #[error("witnesses not supported: {0}")]
    InvalidWitness(String),

    /// Caller-supplied watcher URL is invalid (parse error, wrong
    /// scheme, query/fragment present, …).
    #[error("invalid watcher: {0}")]
    InvalidWatcher(String),

    /// A caller-supplied parameter is out of range — `preRotationCount`
    /// above [`crate::operations::did_webvh::MAX_PRE_ROTATION_COUNT`].
    #[error("invalid parameter: {0}")]
    InvalidParameter(String),

    /// The update breaks what holds the DID, and that could not be recorded in
    /// the audit trail, so nothing was committed.
    #[error("the acknowledged break of the DID's holder could not be recorded")]
    HolderBreakUnrecorded,

    /// Underlying `didwebvh-rs` library error *other than* a refused
    /// transition: a malformed stored log, a missing record, an
    /// orchestration invariant that broke. Surface as 500 — there is
    /// nothing the caller can do differently.
    ///
    /// A transition webvh refuses is [`Self::Rejected`], not this.
    #[error("webvh library error: {0}")]
    Library(String),

    /// The webvh state machine refused the transition this request asked
    /// for — parameters that contradict the DID's current state, a
    /// pre-rotation commitment that cannot be satisfied, a document the
    /// chain will not accept.
    ///
    /// Split out from [`Self::Library`] because the two need opposite
    /// treatment at the wire boundary. An internal error is deliberately
    /// opaque: Trust Task framework 0.5.0 forbids an `internalError`
    /// message from revealing consumer-internal state, so the cause goes
    /// to the log and the caller gets a fixed string. That is right for a
    /// broken invariant and wrong here — it left an operator whose
    /// *request* was refused reading "internal error: the consumer could
    /// not complete this task" with the reason visible only in the VTA's
    /// log.
    ///
    /// Returning the reason leaks nothing: every value webvh can name in
    /// one (`updateKeys`, `nextKeyHashes`, version ids, the SCID) is
    /// published in the DID's own log, and reaching this code at all
    /// requires admin in that DID's context — so the caller can already
    /// fetch all of it.
    #[error("webvh rejected this update: {0}")]
    Rejected(String),

    /// Persistence failure (keys keyspace, webvh keyspace, contexts
    /// keyspace).
    #[error("persistence error: {0}")]
    Persistence(String),

    /// The update would remove the did:scid alias of an identity this VTA
    /// presents in the did:scid form — `scidAlsoKnownAs: false`, or a
    /// `document` that drops it. That form exists only while the did:webvh
    /// document lists it (VTI-KEY-166). `vta/webvh/dids/update/1.1` answers
    /// with its declared `scidAliasRequired`.
    #[error("scidAliasRequired: {0}")]
    ScidAliasRequired(String),

    /// A `scidAlsoKnownAs`, `xwingKeyAgreement`, `mlKem1024KeyAgreement` or
    /// `pqHybridDidcomm` update whose resulting document and parameters equal
    /// the latest entry's. Nothing is published and the update key is not
    /// rotated. `vta/webvh/dids/update/1.1` answers with its declared
    /// `noChange`.
    #[error("noChange: {0}")]
    NoChange(String),

    /// `xwingKeyAgreement: true`: this VTA offers the sealed transfer version
    /// 3 alone and lists no X-Wing key (`vta/webvh/dids/update/1.4`, "An agent
    /// may offer version 3 alone"). Nothing is published. 1.4 answers with its
    /// declared `xwingKeyNotOffered`.
    #[error("xwingKeyNotOffered: {0}")]
    XwingKeyNotOffered(String),

    /// The resulting document would list an X-Wing key-agreement method whose
    /// key its X25519 key-agreement secret derives — the derivation of 1.2 and
    /// 1.3, which a quantum adversary undoes from the published X25519 key.
    /// Nothing is published. 1.4 answers with its declared `derivedXWingKey`.
    #[error("derivedXWingKey: {0}")]
    DerivedXWingKey(String),

    /// The resulting document would list an X-Wing key-agreement method whose
    /// key this VTA did not mint for the DID. A caller never chooses the key a
    /// sender seals to. Nothing is published.
    /// 1.4 answers with its declared `sealingKeyNotHeld`.
    #[error("sealingKeyNotHeld: {0}")]
    SealingKeyNotHeld(String),

    /// The resulting document would list an ML-KEM-1024 key-agreement method
    /// whose decapsulation key this VTA does not hold — supplied in
    /// `document`, or already listed when `mlKem1024KeyAgreement` is `true`.
    /// A caller never chooses the key a sender encapsulates to. Nothing is
    /// published. `vta/webvh/dids/update/1.4` answers with its declared
    /// `mlKemKeyNotHeld`.
    #[error("mlKemKeyNotHeld: {0}")]
    MlKemKeyNotHeld(String),

    /// `pqHybridDidcomm: true`, but the resulting document lists no ML-KEM
    /// key-agreement method whose decapsulation key this VTA holds, or no
    /// `DIDCommMessaging` service whose `accept` list names `didcomm/v2`.
    /// Nothing is published. `vta/webvh/dids/update/1.4` answers with its
    /// declared `pqHybridKeyUnavailable`.
    #[error("pqHybridKeyUnavailable: {0}")]
    PqHybridKeyUnavailable(String),

    /// The DID is a key-role identity, whose history only the key-role log
    /// append writes (`vta/dids/*`; VTI-KEY-113, VTI-KEY-180). Refused on
    /// every single-key update path, audited.
    #[error("keyRoleIdentity: {0}")]
    KeyRoleIdentity(String),

    /// The new document brings a key into the DID of an access-control subject
    /// whose entry the caller could not write (`operations::subject_authority`).
    /// Answered as a refusal, unlike [`Self::Forbidden`]: the caller already
    /// administers the DID's context, so the DID is no secret to it.
    ///
    /// Also the answer to a caller whose entry lacks the rights a change to a
    /// DID needs (`operations::key_authority`).
    #[error("{0}")]
    SubjectAuthority(String),

    /// Failed to publish the new log entry to the webvh hosting server.
    /// The local log was written successfully; the operator can retry
    /// publication independently.
    #[error("publish error: {0}")]
    Publish(String),

    /// Publishing to the webvh hosting server failed because this VTA and the
    /// host share no transport: nothing the outbound seam can initiate is in
    /// what the host's DID document advertises.
    ///
    /// Kept typed rather than folded into [`Self::Publish`], so it reaches the
    /// caller as [`AppError::NoMatchingProtocol`] (and the SDK's
    /// `VtaError::NoMatchingProtocol`) instead of an opaque 500, and so the
    /// offline CLI can say what to do without matching on rendered text
    /// (#2279). `step` names the publish that failed — `reconcile publish_did`
    /// (before the commit point) or `publish_did` / `agent_name` (after it) —
    /// in the same words [`Self::Publish`] uses.
    #[error("publish error: {step}: {refusal}")]
    NoMatchingProtocol {
        step: &'static str,
        refusal: Box<vti_common::error::NoMatchingProtocol>,
    },
}

impl UpdateDidWebvhError {
    /// A refusal of `operations::key_authority`: said to the caller, which
    /// reaches the DID's context.
    pub(super) fn from_key_authority(e: AppError) -> Self {
        match e {
            AppError::Forbidden(why) => Self::SubjectAuthority(why),
            e => Self::Persistence(format!("ask about the caller's rights: {e}")),
        }
    }

    /// The error for a failed call to the hosting server at `step`: the typed
    /// no-common-transport refusal stays typed, anything else becomes
    /// [`Self::Publish`] as before.
    pub(crate) fn publish_failed(step: &'static str, err: AppError) -> Self {
        match err {
            AppError::NoMatchingProtocol(refusal) => Self::NoMatchingProtocol { step, refusal },
            other => Self::Publish(format!("{step}: {other}")),
        }
    }
}

/// What every "no such DID" and "not a DID you can reach" says on the wire,
/// so the two cannot be told apart (CWE-204).
pub const DID_NOT_REACHABLE: &str =
    "no DID by that identifier is held in a context this caller can reach";

/// Longest library rejection text forwarded to the caller, in characters.
pub(crate) const MAX_REJECTION_CHARS: usize = 512;

impl From<UpdateDidWebvhError> for AppError {
    fn from(err: UpdateDidWebvhError) -> Self {
        match err {
            // Both NotFound and Forbidden map to NotFound at the wire
            // boundary so an admin of context A can't probe whether a
            // DID exists in context B.
            //
            // The *message* is uniform too: the variants' own text names the
            // context a DID lives in ("not an admin of context `payroll`") or
            // differs between "absent" and "not yours", either of which would
            // rebuild the oracle the status collapse removes. The detail goes
            // to the log.
            UpdateDidWebvhError::NotFound(msg) | UpdateDidWebvhError::Forbidden(msg) => {
                tracing::debug!(detail = %msg, "webvh DID not reachable by this caller");
                AppError::NotFound(DID_NOT_REACHABLE.into())
            }
            UpdateDidWebvhError::SubjectAuthority(msg) => AppError::Forbidden(msg),
            UpdateDidWebvhError::Conflict(msg) => AppError::Conflict(msg),
            UpdateDidWebvhError::HolderBreakUnrecorded => {
                vta_audit::audit_unavailable(super::super::holder_guard::HOLDER_BREAK_ACTION)
            }
            UpdateDidWebvhError::InvalidDocument(msg)
            | UpdateDidWebvhError::InvalidWitness(msg)
            | UpdateDidWebvhError::InvalidWatcher(msg)
            | UpdateDidWebvhError::InvalidParameter(msg)
            | UpdateDidWebvhError::KeyRoleIdentity(msg) => AppError::Validation(msg),
            // Kept as the variant's own text: the declared code leads it, so an
            // operator on a path that cannot answer with the code (a 1.0
            // request, a consent dry-run) still reads which refusal it was.
            e @ (UpdateDidWebvhError::ScidAliasRequired(_)
            | UpdateDidWebvhError::NoChange(_)
            | UpdateDidWebvhError::XwingKeyNotOffered(_)
            | UpdateDidWebvhError::DerivedXWingKey(_)
            | UpdateDidWebvhError::SealingKeyNotHeld(_)
            | UpdateDidWebvhError::MlKemKeyNotHeld(_)
            | UpdateDidWebvhError::PqHybridKeyUnavailable(_)) => {
                AppError::Validation(e.to_string())
            }
            UpdateDidWebvhError::Library(msg)
            | UpdateDidWebvhError::Publish(msg)
            | UpdateDidWebvhError::Persistence(msg) => AppError::Internal(msg),
            // Framed rather than passed through bare, so the caller reads what
            // refused their update and not just its complaint. The wording
            // mirrors the variant's `#[error]` attribute above, and the
            // `rejected_carries_the_reason_to_the_caller` test pins it.
            // Bounded and control-escaped: the library's text is not ours,
            // and nothing else caps how much of it reaches the caller.
            UpdateDidWebvhError::Rejected(msg) => AppError::Validation(format!(
                "webvh rejected this update: {}",
                vti_common::error::quote_untrusted(&msg, MAX_REJECTION_CHARS)
            )),
            // The transports' own refusal, passed through so the caller learns
            // both protocol sets and the SDK recovers its typed variant.
            UpdateDidWebvhError::NoMatchingProtocol { refusal, .. } => {
                AppError::NoMatchingProtocol(refusal)
            }
        }
    }
}
