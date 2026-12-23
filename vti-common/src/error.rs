use affinidi_tdk::secrets_resolver::errors::SecretsResolverError;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use tracing::{debug, warn};

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum AppError {
    #[error("configuration error: {0}")]
    Config(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("store error: {0}")]
    Store(#[from] fjall::Error),

    #[error("serialization error: {0}")]
    Serialization(#[from] serde_json::Error),

    #[error("internal error: {0}")]
    Internal(String),

    #[error("secret store error: {0}")]
    SecretStore(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict: {0}")]
    Conflict(String),

    /// The resource existed but has been permanently, irreversibly consumed
    /// or removed — rendered as **410 Gone**, distinct from [`Self::NotFound`]
    /// (never existed / not visible to this caller) and [`Self::Conflict`]
    /// (a transient state mismatch a retry or different request could
    /// resolve). Canonical use: the TEE Mode B bootstrap carve-out after it
    /// has been claimed — a second `/bootstrap/request` cannot succeed no
    /// matter what the caller sends, ever again for this VTA. The SDK's
    /// `vta_sdk::error::VtaError::Gone` mirrors this on the client side
    /// (`from_http` maps 410 → `Gone`) with an operator-facing hint.
    #[error("gone: {0}")]
    Gone(String),

    #[error("secrets error: {0}")]
    Secrets(#[from] SecretsResolverError),

    #[error("authentication error: {0}")]
    Authentication(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("forbidden: {0}")]
    Forbidden(String),

    /// The write would give a revoked subject authority within the scope it
    /// was revoked from, and a revocation record bars it (VTI-ACL-086). Only
    /// a separate, audited lift of the record clears it (VTI-ACL-087).
    ///
    /// Typed rather than folded into [`Self::Forbidden`], because the spec
    /// requires the refusal to be distinguishable from a refusal of the
    /// caller's authority. Rendered as **403 Forbidden** with
    /// `{"error": "subjectRevoked"}`; on the Trust Task wire it is the
    /// task's `subjectRevoked` code where the task declares one, and
    /// `permissionDenied` with `details.reason: subjectRevoked` otherwise.
    #[error("subject revoked: {0}")]
    SubjectRevoked(String),

    /// Operation requires a stepped-up (`acr=aal2`) session, but
    /// the caller's JWT carries a lower acr (typically `aal1`).
    /// Distinct from [`Self::Forbidden`] so wallets can react —
    /// `step_up_required` is the operator-friendly signal to
    /// trigger a passkey-login or VTA-approval ceremony, not a
    /// hard rejection.
    ///
    /// Rendered as **403 Forbidden** with body
    /// `{ "error": "step_up_required", "message": "...",
    ///   "requiredAcr": "aal2" }` so clients can distinguish it
    /// from a role-based rejection without parsing English.
    #[error("step-up required: {0}")]
    StepUpRequired(String),

    /// The Policy Decision Point refused the request until an approval is
    /// obtained, and is handing back what obtaining it requires.
    ///
    /// Distinct from [`Self::StepUpRequired`] because that variant can only say
    /// *that* elevation is needed — it renders `{error, message, requiredAcr}`
    /// and has nowhere to put the `approveRequest` the caller must get signed,
    /// nor any way to express a consent requirement (approver set, threshold,
    /// challenge). A REST caller receiving it could learn it was blocked but
    /// not what to do about it, while the trust-task caller for the very same
    /// decision received the full document. That asymmetry is what this closes.
    ///
    /// `code` is the stable machine-readable reason (`auth:step_up_required`,
    /// `auth:consent_required`) — the field a client keys on, rather than the
    /// HTTP status or the English message. `details` is merged into the body,
    /// so the REST response carries exactly what the trust-task reject's
    /// `details` carries.
    ///
    /// Rendered as **403 Forbidden**: the request was understood and the caller
    /// authenticated; it is refused pending a decision they can still obtain.
    #[error("approval required: {code}")]
    ApprovalRequired {
        code: &'static str,
        details: serde_json::Value,
    },

    #[error("validation error: {0}")]
    Validation(String),

    /// A peer this service had to reach shares no transport it can use: the
    /// intersection of what the peer's DID document advertises and what this
    /// service can initiate is empty.
    ///
    /// Typed rather than folded into [`Self::Validation`], whose wire form is
    /// `malformedRequest` — which tells the producer its document was wrong,
    /// when nothing in it was. The remedy is a transport on one side or the
    /// other, and a client can say which only if it is told both sets. The
    /// SDK's `VtaError::NoMatchingProtocol` is what this becomes on the far
    /// side of either transport.
    ///
    /// Rendered as **502 Bad Gateway**: the failure is in reaching the peer.
    ///
    /// Boxed so the variant does not grow every `Result<_, AppError>` in the
    /// workspace (`clippy::result_large_err`).
    #[error("{0}")]
    NoMatchingProtocol(Box<NoMatchingProtocol>),

    /// The request can be relied on only by resolving an identifier of a
    /// method this service does not resolve, so it was refused unprocessed
    /// (VTI-KEY-009). Rendered as **401** (a proof that cannot be checked)
    /// with the discriminator `unsupportedDidMethod` and the method — which
    /// is the requester's own identifier's, so naming it reveals nothing.
    #[error("did:{method} is not a DID method this service resolves (VTI-KEY-009)")]
    UnsupportedDidMethod {
        /// The method-name component of the identifier.
        method: String,
    },

    /// The request did not carry a required `Trust-Task` header. Routes
    /// registered via [`crate::trust_task::TrustTaskRouter::route_with_task`]
    /// reject missing headers with this variant (400). Only `/health` is
    /// allowed to omit it.
    #[error("request is missing required Trust-Task header")]
    TrustTaskMissing,

    /// The request's `Trust-Task` header did not match the handler's
    /// registered task. Returned as 415 per spec §16.2; the response body
    /// carries the expected + received task URLs so clients can diagnose
    /// without re-reading the route table.
    #[error("Trust-Task header does not match handler (expected {expected})")]
    TrustTaskMismatch {
        expected: String,
        received: Option<String>,
    },

    /// The supplied Trust-Task value was not a well-formed identifier
    /// (empty, non-`https://`, or contained header-injection control
    /// characters). Returned as 400.
    #[error("malformed Trust-Task identifier: {0}")]
    TrustTaskMalformed(String),

    /// A request reused an `Idempotency-Key` it had previously sent
    /// with a *different* body hash. The cached response is preserved
    /// for the original requester; the conflicting retry is rejected
    /// with 422 so clients don't silently get a stale response from a
    /// drifting payload.
    #[error("Idempotency-Key conflict: same key, different request body")]
    IdempotencyKeyConflict,

    /// A pagination cursor failed integrity verification — either the
    /// HMAC tag didn't validate (tampered, forged, or signed under a
    /// different community's audit_key) or the encoded form was
    /// malformed. Returned as 400 with no extra detail so an attacker
    /// can't learn whether their guessed cursor was structurally
    /// close to a valid one.
    #[error("invalid pagination cursor")]
    InvalidCursor,

    /// A bounded computation aborted because it hit a resource ceiling
    /// (time/instruction budget or an input-size cap) before completing.
    /// Used by the Rego policy evaluator to refuse pathological policies
    /// or adversarial inputs on the unauthenticated join path rather than
    /// burning CPU unbounded. Rendered as **503 Service Unavailable** — the
    /// evaluation did not complete, and the message is generic so an
    /// attacker can't probe the exact limits.
    #[error("resource limit exceeded: {0}")]
    ResourceExhausted(String),

    /// Catch-all for service-specific errors (e.g., KeyDerivation, BadGateway, TeeAttestation).
    /// Services create helper functions to construct these with appropriate status codes.
    #[error("{message}")]
    ServiceError { status: StatusCode, message: String },

    /// An I/O failure in a vsock operation. Preserves the underlying
    /// `std::io::Error` via `#[source]` while adding a human-readable
    /// label of which operation failed (connect / read / write / flush).
    ///
    /// Construct via [`AppError::vsock`] for ergonomic `.map_err(...)`.
    #[error("{operation} failed: {source}")]
    Vsock {
        operation: &'static str,
        #[source]
        source: std::io::Error,
    },
}

/// [`AppError::NoMatchingProtocol`]'s payload: who, and what each side has.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "no transport in common with `{peer}`: it advertises [{}] and this agent can initiate [{}]{}",
    protocol_list(theirs),
    protocol_list(ours),
    note.as_deref().map(|n| format!(". {n}")).unwrap_or_default()
)]
pub struct NoMatchingProtocol {
    /// The peer's DID.
    pub peer: String,
    /// What this service can initiate, for the document it was sending.
    pub ours: Vec<vta_sdk::protocol::matching::Protocol>,
    /// What the peer's DID document advertises.
    pub theirs: Vec<vta_sdk::protocol::matching::Protocol>,
    /// Why a transport one side has was not usable, where that is not
    /// evident from the two sets (a plaintext REST endpoint; a document
    /// issued by a DID the messaging transports do not authenticate).
    pub note: Option<String>,
}

impl From<NoMatchingProtocol> for AppError {
    fn from(e: NoMatchingProtocol) -> Self {
        Self::NoMatchingProtocol(Box::new(e))
    }
}

/// `[tsp, rest]`'s inside, or `nothing` for an empty set.
fn protocol_list(set: &[vta_sdk::protocol::matching::Protocol]) -> String {
    if set.is_empty() {
        "nothing".to_string()
    } else {
        set.iter()
            .map(|p| p.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl AppError {
    /// Build a closure suitable for `.map_err(...)` that wraps an
    /// `std::io::Error` into [`AppError::Vsock`] with the given operation
    /// label. Keeps the source chain intact for downstream error walkers
    /// while giving log readers the operation name.
    pub fn vsock(operation: &'static str) -> impl FnOnce(std::io::Error) -> AppError {
        move |source| AppError::Vsock { operation, source }
    }
}

/// Convert the canonical auth-flow errors into [`AppError`] so
/// the route layer's existing `IntoResponse` plumbing renders
/// them without backend-specific glue. Each variant lands on the
/// HTTP status reflected in the [`crate::auth::AuthError`]
/// doc-comments:
///
/// - `Forbidden`, `DidMethodRejected` → 403
/// - `PendingChallengeLimitReached` → 400 via the Validation arm.
///   No longer raised: beyond the per-DID cap `handle_challenge` issues a
///   stateless challenge (VTI-SES-005). Kept so the enum does not break.
/// - `SessionNotFound`, `SessionStateMismatch`, `ChallengeMismatch`,
///   `ChallengeExpired`, `SignerMismatch`, `StaleMessage`,
///   `RefreshTokenInvalid`, `RefreshTokenExpired` → 401
/// - `SessionIdleTimeout` → 401, but with its own message: it is only
///   reachable by the proven session owner, so it does not share the
///   group's enumeration-resistance constraint.
/// - `AttestationFailed` → 503 via Internal (TEE outages are not
///   the caller's fault).
/// - `Internal` → 500.
impl From<crate::auth::backend::AuthError> for AppError {
    fn from(e: crate::auth::backend::AuthError) -> Self {
        use crate::auth::backend::AuthError as A;
        match e {
            A::Forbidden | A::DidMethodRejected => AppError::Forbidden(e.to_string()),
            A::PendingChallengeLimitReached => AppError::Validation(e.to_string()),
            // One message for every failure reachable *without* the
            // subject's private key. These variants differ in ways a caller
            // must not be able to observe: "session not found" versus
            // "signer mismatch" tells a party probing identifiers whether
            // the subject it named is enrolled here, which is precisely what
            // `handle_challenge` stops disclosing at the other end of the
            // flow. The variant is preserved for the log line; the caller is
            // told that authentication failed.
            A::SessionNotFound
            | A::SessionStateMismatch
            | A::ChallengeMismatch
            | A::ChallengeExpired
            | A::SignerMismatch
            | A::StaleMessage
            | A::RefreshTokenInvalid
            | A::RefreshTokenExpired => {
                tracing::debug!(reason = %e, "authentication failed");
                AppError::Authentication("authentication failed".into())
            }
            // Told plainly, unlike the group above, because this one is
            // not reachable by probing. `handle_refresh` claims-and-
            // deletes the refresh-token index before it runs, so anyone
            // who gets this answer has already proven possession of a
            // valid, unconsumed refresh token for an authenticated
            // session — they are the session's owner, and there is
            // nothing left to disclose to them. It earns its own message
            // because "you were signed out for being away" and "your
            // session hit its maximum age" send an operator to different
            // places, and the generic string sends them to neither.
            A::SessionIdleTimeout => {
                tracing::debug!(reason = %e, "refresh refused: idle timeout");
                AppError::Authentication(
                    "session signed out after the configured period of inactivity".into(),
                )
            }
            // SPEC §8.3 names both, so the message leads with the code.
            A::MissingRecipient => AppError::Validation(
                "malformedRequest: a signed auth/authenticate document must name this service \
                 as its `recipient` (SPEC §7.2 item 5)"
                    .into(),
            ),
            A::WrongRecipient { recipient, own } => AppError::Authentication(format!(
                "wrongRecipient: this document is addressed to {recipient}, not to this \
                 service ({own})"
            )),
            A::AttestationFailed(msg) => AppError::Internal(format!("tee attestation: {msg}")),
            A::Internal(msg) => AppError::Internal(msg),
            // Deliberately no wildcard arm. `AuthError` is
            // `#[non_exhaustive]`, but that constrains only *other*
            // crates — in here the match stays exhaustive, so a new
            // variant is a compile error at this spot rather than
            // something that silently inherits a catch-all mapping.
        }
    }
}

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let status = match &self {
            AppError::Config(_) => StatusCode::INTERNAL_SERVER_ERROR,
            AppError::Io(_) => StatusCode::INTERNAL_SERVER_ERROR,
            AppError::Store(_) => StatusCode::INTERNAL_SERVER_ERROR,
            AppError::Serialization(_) => StatusCode::INTERNAL_SERVER_ERROR,
            AppError::Internal(_) => StatusCode::INTERNAL_SERVER_ERROR,
            AppError::SecretStore(_) => StatusCode::INTERNAL_SERVER_ERROR,
            AppError::NotFound(_) => StatusCode::NOT_FOUND,
            AppError::Conflict(_) => StatusCode::CONFLICT,
            AppError::Gone(_) => StatusCode::GONE,
            AppError::Secrets(_) => StatusCode::INTERNAL_SERVER_ERROR,
            AppError::Authentication(_) => StatusCode::UNAUTHORIZED,
            AppError::Unauthorized(_) => StatusCode::UNAUTHORIZED,
            AppError::Forbidden(_) => StatusCode::FORBIDDEN,
            AppError::SubjectRevoked(_) => StatusCode::FORBIDDEN,
            AppError::StepUpRequired(_) => StatusCode::FORBIDDEN,
            AppError::ApprovalRequired { .. } => StatusCode::FORBIDDEN,
            AppError::Validation(_) => StatusCode::BAD_REQUEST,
            AppError::NoMatchingProtocol(_) => StatusCode::BAD_GATEWAY,
            AppError::UnsupportedDidMethod { .. } => StatusCode::UNAUTHORIZED,
            AppError::TrustTaskMissing => StatusCode::BAD_REQUEST,
            AppError::TrustTaskMismatch { .. } => StatusCode::UNSUPPORTED_MEDIA_TYPE,
            AppError::TrustTaskMalformed(_) => StatusCode::BAD_REQUEST,
            AppError::IdempotencyKeyConflict => StatusCode::UNPROCESSABLE_ENTITY,
            AppError::InvalidCursor => StatusCode::BAD_REQUEST,
            AppError::ResourceExhausted(_) => StatusCode::SERVICE_UNAVAILABLE,
            AppError::ServiceError { status, .. } => *status,
            AppError::Vsock { .. } => StatusCode::INTERNAL_SERVER_ERROR,
        };

        // A fault inside this service answers with an opaque body and a
        // correlation id; the cause — store paths, serde field names, a
        // signing error's source chain — goes to the operator's log under the
        // same id, never onto the wire (CWE-209).
        if let Some(correlation_id) = self.is_internal_fault().then(new_correlation_id) {
            warn!(status = %status.as_u16(), %correlation_id, error = %self, "server error");
            let body = serde_json::json!({
                "error": format!("{OPAQUE_SERVER_ERROR} (correlation id {correlation_id})"),
                "correlationId": correlation_id,
            });
            return (status, axum::Json(body)).into_response();
        }
        if status.is_server_error() {
            warn!(status = %status.as_u16(), error = %self, "server error");
        } else {
            debug!(status = %status.as_u16(), error = %self, "client error");
        }

        // Trust-Task variants get structured payloads so clients can
        // diagnose without re-reading the route table. Every other
        // variant retains the existing `{ "error": "<display>" }` shape
        // for backwards-compat with the workspace's existing consumers.
        let body = match &self {
            AppError::TrustTaskMissing => serde_json::json!({
                "error": "TrustTaskMissing",
                "message": self.to_string(),
            }),
            AppError::TrustTaskMismatch { expected, received } => serde_json::json!({
                "error": "TrustTaskMismatch",
                "message": self.to_string(),
                "expected": expected,
                "received": received,
            }),
            AppError::TrustTaskMalformed(value) => serde_json::json!({
                "error": "TrustTaskMalformed",
                "message": self.to_string(),
                "received": value,
            }),
            AppError::IdempotencyKeyConflict => serde_json::json!({
                "error": "IdempotencyKeyConflict",
                "message": self.to_string(),
            }),
            AppError::StepUpRequired(msg) => serde_json::json!({
                "error": "step_up_required",
                "message": msg,
                "requiredAcr": "aal2",
            }),
            // `details` is merged at the top level rather than nested, so the
            // body reads the same as the trust-task reject's `details` object
            // and a client can key on one shape across both transports. `error`
            // is written last so a `details` carrying that key cannot displace
            // the code the caller switches on.
            AppError::ApprovalRequired { code, details } => {
                let mut body = match details {
                    serde_json::Value::Object(map) => map.clone(),
                    _ => serde_json::Map::new(),
                };
                body.insert("error".to_string(), serde_json::json!(code));
                serde_json::Value::Object(body)
            }
            // The same members the Trust Task rejection carries in `details`,
            // so the SDK reads both with one parser.
            AppError::NoMatchingProtocol(e) => serde_json::json!({
                "error": vta_sdk::protocols::trust_task_reject_reasons::NO_MATCHING_PROTOCOL,
                "message": self.to_string(),
                "counterpartyDid": e.peer,
                "ours": e.ours,
                "theirs": e.theirs,
            }),
            // VTI-KEY-009's discriminator, with the method it names.
            AppError::UnsupportedDidMethod { method } => serde_json::json!({
                "error": vta_sdk::protocols::trust_task_reject_reasons::UNSUPPORTED_DID_METHOD,
                "message": self.to_string(),
                "method": method,
            }),
            AppError::SubjectRevoked(msg) => serde_json::json!({
                "error": vta_sdk::protocols::trust_task_reject_reasons::SUBJECT_REVOKED,
                "message": msg,
            }),
            _ => serde_json::json!({ "error": self.to_string() }),
        };
        (status, axum::Json(body)).into_response()
    }
}

/// What a REST caller reads in place of an internal fault's cause.
pub const OPAQUE_SERVER_ERROR: &str = "internal error";

/// A fresh correlation id (`urn:uuid:…`) tying an opaque error a caller saw to
/// the log line that carries its cause.
#[must_use]
pub fn new_correlation_id() -> String {
    format!("urn:uuid:{}", uuid::Uuid::new_v4())
}

/// An [`AppError::Internal`] whose message carries only `context` and a fresh
/// correlation id; `detail` — a source chain, a serde error naming stored
/// structures, a peer-supplied value — is logged under that id and goes no
/// further. For a fault whose message may be interpolated into a
/// caller-visible refusal before any boundary can make it opaque.
pub fn internal_with_correlation(context: &str, detail: impl std::fmt::Display) -> AppError {
    let correlation_id = new_correlation_id();
    tracing::error!(%correlation_id, %detail, "{context}");
    AppError::Internal(format!("{context} (correlation id {correlation_id})"))
}

/// The `Display` of `err` followed by its whole `source()` chain, for a log
/// line: an error that renders only its outer message hides the refusal worth
/// acting on.
#[must_use]
pub fn error_chain(err: &(dyn std::error::Error + 'static)) -> String {
    let mut out = err.to_string();
    let mut src = err.source();
    while let Some(inner) = src {
        out.push_str(": ");
        out.push_str(&inner.to_string());
        src = inner.source();
    }
    out
}

/// Longest untrusted value [`quote_untrusted`] reflects, in characters.
pub const MAX_REFLECTED_CHARS: usize = 128;

/// `value`, safe to reflect into an error message: control characters
/// (CR/LF, ANSI escapes, NUL…) escaped, and cut to `max_chars` characters with
/// an ellipsis. For a caller- or peer-supplied string that an error names, so
/// it can neither forge a log line or terminal output nor grow the message
/// without bound (CWE-117, CWE-770).
#[must_use]
pub fn quote_untrusted(value: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for (i, c) in value.chars().enumerate() {
        if i == max_chars {
            out.push('…');
            break;
        }
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

impl AppError {
    /// Whether this is a fault inside the service — storage, I/O,
    /// serialisation, secrets, configuration, an internal invariant — whose
    /// cause the caller has no use for and must not be shown.
    #[must_use]
    pub fn is_internal_fault(&self) -> bool {
        matches!(
            self,
            AppError::Config(_)
                | AppError::Io(_)
                | AppError::Store(_)
                | AppError::Serialization(_)
                | AppError::Internal(_)
                | AppError::SecretStore(_)
                | AppError::Secrets(_)
                | AppError::Vsock { .. }
        )
    }
}

/// Helper to create a service-specific error for key derivation failures.
pub fn key_derivation_error(msg: impl Into<String>) -> AppError {
    AppError::ServiceError {
        status: StatusCode::BAD_REQUEST,
        message: format!("key derivation error: {}", msg.into()),
    }
}

/// Helper to create a service-specific error for bad gateway responses.
pub fn bad_gateway_error(msg: impl Into<String>) -> AppError {
    AppError::ServiceError {
        status: StatusCode::BAD_GATEWAY,
        message: format!("bad gateway: {}", msg.into()),
    }
}

/// Helper to create a `503 Service Unavailable` error: this node cannot complete
/// the operation now, through no fault of the caller, and a later retry may.
pub fn service_unavailable_error(msg: impl Into<String>) -> AppError {
    AppError::ServiceError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        message: msg.into(),
    }
}

/// Helper to create a service-specific error for TEE attestation failures.
pub fn tee_attestation_error(msg: impl Into<String>) -> AppError {
    AppError::ServiceError {
        status: StatusCode::SERVICE_UNAVAILABLE,
        message: format!("TEE attestation error: {}", msg.into()),
    }
}

#[cfg(test)]
mod approval_required_tests {
    use super::*;
    use axum::body::to_bytes;
    use axum::response::IntoResponse;

    async fn body_of(err: AppError) -> serde_json::Value {
        let resp = err.into_response();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
        serde_json::from_slice(&bytes).expect("json body")
    }

    /// The point of the variant: a REST caller must receive the same actionable
    /// payload the trust-task caller gets, not merely "you were blocked".
    #[tokio::test]
    async fn details_are_merged_alongside_the_code() {
        let body = body_of(AppError::ApprovalRequired {
            code: "auth:step_up_required",
            details: serde_json::json!({
                "requiredAcr": "aal2",
                "approveRequest": { "id": "urn:uuid:abc" },
            }),
        })
        .await;

        assert_eq!(body["error"], "auth:step_up_required");
        assert_eq!(body["requiredAcr"], "aal2");
        assert_eq!(body["approveRequest"]["id"], "urn:uuid:abc");
    }

    #[tokio::test]
    async fn consent_details_survive_the_round_trip() {
        let body = body_of(AppError::ApprovalRequired {
            code: "auth:consent_required",
            details: serde_json::json!({
                "approverSet": "ops",
                "minApprovals": 2,
                "excludeRequester": true,
            }),
        })
        .await;

        assert_eq!(body["error"], "auth:consent_required");
        assert_eq!(body["minApprovals"], 2);
        assert_eq!(body["excludeRequester"], true);
    }

    /// `details` is assembled from a policy decision, so a stray `error` key in
    /// it must not be able to displace the code a client switches on.
    #[tokio::test]
    async fn details_cannot_overwrite_the_code() {
        let body = body_of(AppError::ApprovalRequired {
            code: "auth:consent_required",
            details: serde_json::json!({ "error": "allow", "approverSet": "ops" }),
        })
        .await;

        assert_eq!(body["error"], "auth:consent_required");
        assert_eq!(body["approverSet"], "ops");
    }

    /// A non-object `details` must still yield a well-formed body rather than
    /// panicking or emitting a bare scalar.
    #[tokio::test]
    async fn a_non_object_details_still_renders_the_code() {
        let body = body_of(AppError::ApprovalRequired {
            code: "auth:step_up_required",
            details: serde_json::Value::Null,
        })
        .await;

        assert_eq!(body["error"], "auth:step_up_required");
        assert!(body.as_object().is_some_and(|m| m.len() == 1));
    }

    #[tokio::test]
    async fn renders_as_forbidden() {
        let resp = AppError::ApprovalRequired {
            code: "auth:consent_required",
            details: serde_json::json!({}),
        }
        .into_response();
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
    }
}

#[cfg(test)]
mod gone_tests {
    use super::*;

    /// The whole point of the variant: a consumed single-use resource (the
    /// canonical example being the TEE Mode B bootstrap carve-out) must
    /// render 410, not 403/409 — the SDK's `VtaError::from_http` keys its
    /// `Gone` mapping off exactly this status code.
    #[test]
    fn renders_as_410_gone() {
        let resp =
            AppError::Gone("TEE first-boot carve-out has already been used".into()).into_response();
        assert_eq!(resp.status(), StatusCode::GONE);
    }

    #[tokio::test]
    async fn body_carries_the_message() {
        use axum::body::to_bytes;

        let resp = AppError::Gone("carve-out closed".into()).into_response();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
        let body: serde_json::Value = serde_json::from_slice(&bytes).expect("json body");
        assert_eq!(body["error"], "gone: carve-out closed");
    }
}

#[cfg(test)]
mod opaque_fault_tests {
    use super::*;
    use axum::body::to_bytes;

    async fn body_of(err: AppError) -> (StatusCode, serde_json::Value) {
        let resp = err.into_response();
        let status = resp.status();
        let bytes = to_bytes(resp.into_body(), usize::MAX).await.expect("body");
        (status, serde_json::from_slice(&bytes).expect("json body"))
    }

    /// An internal fault answers 500 with an opaque message and a correlation
    /// id; its cause stays in the log.
    #[tokio::test]
    async fn an_internal_fault_does_not_send_its_cause() {
        for err in [
            AppError::Internal("stored authority credential: missing field `proof`".into()),
            AppError::Config("vtc_did not configured at /etc/vtc/config.toml".into()),
            AppError::SecretStore("keyring backend unavailable at /run/user/1000".into()),
        ] {
            let (status, body) = body_of(err).await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
            let text = body.to_string();
            for leak in ["proof", "/etc/vtc", "keyring"] {
                assert!(!text.contains(leak), "{text}");
            }
            let id = body["correlationId"].as_str().expect("correlation id");
            assert!(id.starts_with("urn:uuid:"), "{id}");
            let message = body["error"].as_str().expect("error");
            assert!(message.starts_with(OPAQUE_SERVER_ERROR), "{message}");
            assert!(message.contains(id), "{message}");
        }
    }

    /// A caller-visible error keeps its message.
    #[tokio::test]
    async fn a_client_error_keeps_its_message() {
        let (status, body) = body_of(AppError::Validation("limit must be positive".into())).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            body["error"]
                .as_str()
                .unwrap()
                .contains("limit must be positive")
        );
        assert!(body.get("correlationId").is_none());
    }

    #[test]
    fn internal_with_correlation_keeps_the_detail_out_of_the_message() {
        let err =
            internal_with_correlation("sign as room", "key store: no key `vta-7` in ctx `payroll`");
        let message = err.to_string();
        assert!(matches!(err, AppError::Internal(_)), "{err:?}");
        assert!(message.contains("sign as room"), "{message}");
        assert!(message.contains("correlation id urn:uuid:"), "{message}");
        assert!(!message.contains("payroll"), "{message}");
    }

    #[test]
    fn quote_untrusted_escapes_controls_and_bounds_length() {
        assert_eq!(quote_untrusted("jwt_vc", 16), "jwt_vc");
        let q = quote_untrusted("a\r\nFAKE LOG\u{1b}[31m", 64);
        assert!(
            !q.contains('\r') && !q.contains('\n') && !q.contains('\u{1b}'),
            "{q}"
        );
        assert!(q.contains("\\r\\n"), "{q}");
        let long = "x".repeat(1000);
        let q = quote_untrusted(&long, MAX_REFLECTED_CHARS);
        assert_eq!(q.chars().count(), MAX_REFLECTED_CHARS + 1);
        assert!(q.ends_with('…'));
    }
}
