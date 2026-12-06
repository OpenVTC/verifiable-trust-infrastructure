//! Consent store — records + KV helpers for VTA-gated inbound messaging.
//!
//! Generic across platforms / agents / interaction kinds (see the `consent/*`
//! Trust Task family). A messaging bridge asks the VTA to gate a conversation
//! (**default-deny**); an approver's decision is recorded as a [`ConsentGrant`]
//! the bridge then enforces. The pending-request store mirrors the step-up
//! pattern in [`crate::auth::step_up`] (challenge-keyed, single-use, TTL'd).

use serde::{Deserialize, Serialize};

use crate::auth::session::now_epoch;
use crate::error::AppError;
use crate::store::KeyspaceHandle;

/// Interaction kind — a 1:1 DM, a multi-party group, or a broadcast channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum ConsentKind {
    Dm,
    Group,
    Channel,
}

/// What the agent may do on a conversation: read inbound, or read and reply.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConsentScope {
    Receive,
    Converse,
}

/// Allow or deny. The ABSENCE of a grant is treated as deny (default-deny).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConsentEffect {
    Allow,
    Deny,
}

/// Platform-agnostic identifier of WHAT consent is about: one conversation, for
/// one agent. `conversation_ref` is the bridge's OPAQUE handle — never a raw
/// platform address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentSubject {
    pub platform: String,
    pub conversation_ref: String,
    pub kind: ConsentKind,
    pub agent: String,
}

impl ConsentSubject {
    /// Storage key for a grant over this subject. Unit-separator (`\x1f`) joined
    /// so the colons in `agent` (a DID) can't collide with the field delimiter.
    fn grant_key(&self) -> String {
        format!(
            "grant:{}\u{1f}{}\u{1f}{}",
            self.platform, self.conversation_ref, self.agent
        )
    }
}

/// A recorded consent decision over a [`ConsentSubject`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentGrant {
    pub subject: ConsentSubject,
    pub effect: ConsentEffect,
    /// Granted scope; present when `effect == Allow`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub scope: Option<ConsentScope>,
    /// VID of the approver who made the decision.
    pub granted_by: String,
    pub granted_at: u64,
    /// Optional TTL; after this the grant lapses and the subject re-consents.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub expires_at: Option<u64>,
    /// How the decision was authorized, e.g. `"did-signed"` | `"bridge-attested"`.
    pub evidence: String,
    /// The VTA context the grant was decided in: the context of the pending
    /// request it answers. Every stored datum belongs to a context
    /// (VTI-CTX-001), and this is what lets withdrawal be scoped to it
    /// (VTI-CTX-002). `None` for an operator pre-authorization or a grant
    /// written before this member existed; only a super-admin may withdraw
    /// either.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub context: Option<String>,
}

impl ConsentGrant {
    pub fn is_expired(&self, now: u64) -> bool {
        self.expires_at.is_some_and(|e| now >= e)
    }

    /// Effective allow: an `allow` grant that has not expired.
    pub fn allows(&self, now: u64) -> bool {
        self.effect == ConsentEffect::Allow && !self.is_expired(now)
    }
}

/// A pending consent request awaiting an approver decision. Keyed by challenge,
/// single-use, TTL'd — mirrors [`crate::auth::step_up::PendingStepUp`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingConsent {
    pub subject: ConsentSubject,
    pub scope: ConsentScope,
    pub challenge: String,
    /// The bridge DID that raised the request.
    pub requested_by: String,
    /// The VTA context the subject was scoped to (drives approver resolution).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub context: Option<String>,
    pub created_at: u64,
    pub expires_at: u64,
}

fn pending_key(challenge: &str) -> String {
    format!("consent_pending:{challenge}")
}

/// Outcome of consuming a pending consent by challenge.
#[derive(Debug, PartialEq)]
pub enum ConsumeConsent {
    NotFound,
    Expired,
    Found(Box<PendingConsent>),
}

// ── Grants ───────────────────────────────────────────────────────────────────

/// Refuse a unit separator (U+001F) inside a field that a storage key joins
/// with it. Two subjects whose fields differ only in where a separator falls
/// would otherwise share one key, and the store's declared key layout splits
/// these keys at the separator.
fn refuse_unit_separator(field: &str, value: &str) -> Result<(), AppError> {
    if value.contains('\u{1f}') {
        return Err(AppError::Validation(format!(
            "{field} must not contain the unit separator (U+001F)"
        )));
    }
    Ok(())
}

/// Store (upsert) a consent grant keyed by its subject.
pub async fn store_consent_grant(
    ks: &KeyspaceHandle,
    grant: &ConsentGrant,
) -> Result<(), AppError> {
    refuse_unit_separator("platform", &grant.subject.platform)?;
    refuse_unit_separator("conversationRef", &grant.subject.conversation_ref)?;
    ks.insert(grant.subject.grant_key(), grant).await
}

/// Read the grant for a subject, if any.
pub async fn get_consent_grant(
    ks: &KeyspaceHandle,
    subject: &ConsentSubject,
) -> Result<Option<ConsentGrant>, AppError> {
    ks.get(subject.grant_key()).await
}

/// Delete the grant for a subject (revert to default-deny).
pub async fn delete_consent_grant(
    ks: &KeyspaceHandle,
    subject: &ConsentSubject,
) -> Result<(), AppError> {
    ks.remove(subject.grant_key()).await
}

/// All grants. Callers filter by agent / platform / subject in memory.
pub async fn list_consent_grants(ks: &KeyspaceHandle) -> Result<Vec<ConsentGrant>, AppError> {
    let rows = ks.prefix_iter_raw("grant:").await?;
    let mut out = Vec::with_capacity(rows.len());
    for (_key, value) in rows {
        match serde_json::from_slice::<ConsentGrant>(&value) {
            Ok(g) => out.push(g),
            Err(e) => tracing::warn!(error = %e, "skipping undeserializable consent grant"),
        }
    }
    Ok(out)
}

// ── Pending ──────────────────────────────────────────────────────────────────

/// Store a pending consent keyed by its challenge.
pub async fn store_pending_consent(
    ks: &KeyspaceHandle,
    pending: &PendingConsent,
) -> Result<(), AppError> {
    ks.insert(pending_key(&pending.challenge), pending).await
}

/// Locate and **consume** the pending consent matching `challenge` (single-use).
///
/// The read and the removal are one atomic take, so of two responses racing on
/// one challenge exactly one finds it.
pub async fn consume_pending_consent(
    ks: &KeyspaceHandle,
    challenge: &str,
    now: u64,
) -> Result<ConsumeConsent, AppError> {
    // Single-use, live or expired.
    let Some(bytes) = ks.take_raw(pending_key(challenge)).await? else {
        return Ok(ConsumeConsent::NotFound);
    };
    let pending: PendingConsent = serde_json::from_slice(&bytes)?;
    if now >= pending.expires_at {
        return Ok(ConsumeConsent::Expired);
    }
    Ok(ConsumeConsent::Found(Box::new(pending)))
}

/// Read the pending consent matching `challenge` **without** consuming it.
///
/// For a caller that must authorise the responder against the pending row
/// before spending it: an unauthorised response must not be able to destroy a
/// live request (VTI-B099). Peek, authorise, then [`consume_pending_consent`]
/// and check the taken row is the one that was authorised.
pub async fn peek_pending_consent(
    ks: &KeyspaceHandle,
    challenge: &str,
    now: u64,
) -> Result<ConsumeConsent, AppError> {
    let Some(bytes) = ks.get_raw(pending_key(challenge)).await? else {
        return Ok(ConsumeConsent::NotFound);
    };
    let pending: PendingConsent = serde_json::from_slice(&bytes)?;
    if now >= pending.expires_at {
        return Ok(ConsumeConsent::Expired);
    }
    Ok(ConsumeConsent::Found(Box::new(pending)))
}

/// Build a pending consent expiring `ttl_secs` from now.
pub fn new_pending_consent(
    subject: ConsentSubject,
    scope: ConsentScope,
    challenge: impl Into<String>,
    requested_by: impl Into<String>,
    context: Option<String>,
    ttl_secs: u64,
) -> PendingConsent {
    let created_at = now_epoch();
    PendingConsent {
        subject,
        scope,
        challenge: challenge.into(),
        requested_by: requested_by.into(),
        context,
        created_at,
        expires_at: created_at + ttl_secs,
    }
}

// ── Approver registry (Track A) ──────────────────────────────────────────────

/// How a consent prompt reaches the approver.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ConsentRoute {
    /// Push to the approver's device for a DID-signed decision.
    Wake,
    /// Render through an enrolled bridge (e.g. a card in the operator's app) for
    /// a bridge-attested decision.
    BridgeRelay,
}

/// Who approves inbound-messaging consent for a platform within a context, and
/// how the prompt reaches them. Keyed by `(platform, context)`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApproverBinding {
    pub platform: String,
    pub context: String,
    /// VID of the operator authorized to decide consent.
    pub approver: String,
    /// How to deliver the prompt; treated as `bridge-relay` when absent.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub route: Option<ConsentRoute>,
    /// Optional routing detail — e.g. the operator's opaque conversationRef.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub route_hint: Option<String>,
}

impl ApproverBinding {
    fn key(platform: &str, context: &str) -> String {
        format!("approver:{platform}\u{1f}{context}")
    }
}

/// Store (upsert) an approver binding keyed by `(platform, context)`.
pub async fn store_approver(
    ks: &KeyspaceHandle,
    binding: &ApproverBinding,
) -> Result<(), AppError> {
    refuse_unit_separator("platform", &binding.platform)?;
    refuse_unit_separator("context", &binding.context)?;
    ks.insert(
        ApproverBinding::key(&binding.platform, &binding.context),
        binding,
    )
    .await
}

/// Resolve the approver bound for `(platform, context)`, if any.
pub async fn get_approver(
    ks: &KeyspaceHandle,
    platform: &str,
    context: &str,
) -> Result<Option<ApproverBinding>, AppError> {
    ks.get(ApproverBinding::key(platform, context)).await
}

/// Delete the binding for `(platform, context)`.
pub async fn delete_approver(
    ks: &KeyspaceHandle,
    platform: &str,
    context: &str,
) -> Result<(), AppError> {
    ks.remove(ApproverBinding::key(platform, context)).await
}

/// All approver bindings. Callers filter by platform / context in memory.
pub async fn list_approvers(ks: &KeyspaceHandle) -> Result<Vec<ApproverBinding>, AppError> {
    let rows = ks.prefix_iter_raw("approver:").await?;
    let mut out = Vec::with_capacity(rows.len());
    for (_key, value) in rows {
        match serde_json::from_slice::<ApproverBinding>(&value) {
            Ok(b) => out.push(b),
            Err(e) => tracing::warn!(error = %e, "skipping undeserializable approver binding"),
        }
    }
    Ok(out)
}

// ── Context deletion ─────────────────────────────────────────────────────────

/// Remove every grant decided in, and every pending request scoped to,
/// `context` (the `consent` keyspace), returning how many rows went.
///
/// For a context deletion. Both carry the context they belong to
/// (VTI-CTX-001); left behind, a context created again under the same id would
/// list and act on the deleted one's decisions. Rows with no context (operator
/// pre-authorizations, rows from before the member existed) belong to no
/// context and are untouched. A row this build cannot read is left alone.
pub async fn purge_context_consent(ks: &KeyspaceHandle, context: &str) -> Result<usize, AppError> {
    let mut removed = 0;
    for (key, value) in ks.prefix_iter_raw("grant:").await? {
        if serde_json::from_slice::<ConsentGrant>(&value)
            .is_ok_and(|g| g.context.as_deref() == Some(context))
        {
            ks.remove(key).await?;
            removed += 1;
        }
    }
    for (key, value) in ks.prefix_iter_raw("consent_pending:").await? {
        if serde_json::from_slice::<PendingConsent>(&value)
            .is_ok_and(|p| p.context.as_deref() == Some(context))
        {
            ks.remove(key).await?;
            removed += 1;
        }
    }
    Ok(removed)
}

/// Remove every approver binding for `context`, on any platform, returning how
/// many went. For a context deletion: a binding left behind would route a
/// recreated context's consent prompts to the deleted one's approver.
pub async fn purge_context_approvers(
    ks: &KeyspaceHandle,
    context: &str,
) -> Result<usize, AppError> {
    let mut removed = 0;
    for binding in list_approvers(ks).await? {
        if binding.context == context {
            delete_approver(ks, &binding.platform, &binding.context).await?;
            removed += 1;
        }
    }
    Ok(removed)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::StoreConfig;
    use crate::store::Store;

    fn subject() -> ConsentSubject {
        ConsentSubject {
            platform: "signal".into(),
            conversation_ref: "sig-1a2b3c4d".into(),
            kind: ConsentKind::Group,
            agent: "did:key:z6MkAgent".into(),
        }
    }

    async fn ks() -> KeyspaceHandle {
        let dir = tempfile::tempdir().expect("tempdir");
        let dir = Box::leak(Box::new(dir)); // outlive the test
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .expect("open store");
        store.keyspace("consent").expect("keyspace")
    }

    fn grant(effect: ConsentEffect) -> ConsentGrant {
        ConsentGrant {
            subject: subject(),
            effect,
            scope: matches!(effect, ConsentEffect::Allow).then_some(ConsentScope::Converse),
            granted_by: "did:web:operator".into(),
            granted_at: 1_000,
            expires_at: None,
            evidence: "bridge-attested".into(),
            context: None,
        }
    }

    #[tokio::test]
    async fn grant_store_get_delete_round_trip() {
        let ks = ks().await;
        // Default-deny: nothing stored yet.
        assert!(get_consent_grant(&ks, &subject()).await.unwrap().is_none());

        let g = grant(ConsentEffect::Allow);
        store_consent_grant(&ks, &g).await.unwrap();
        assert_eq!(get_consent_grant(&ks, &subject()).await.unwrap(), Some(g));

        delete_consent_grant(&ks, &subject()).await.unwrap();
        assert!(get_consent_grant(&ks, &subject()).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn list_returns_all_grants() {
        let ks = ks().await;
        store_consent_grant(&ks, &grant(ConsentEffect::Allow))
            .await
            .unwrap();
        let mut other = grant(ConsentEffect::Deny);
        other.subject.conversation_ref = "sig-99999999".into();
        store_consent_grant(&ks, &other).await.unwrap();
        assert_eq!(list_consent_grants(&ks).await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn pending_consume_is_single_use_and_ttl_aware() {
        let ks = ks().await;
        let p = new_pending_consent(
            subject(),
            ConsentScope::Converse,
            "chal-1",
            "did:webvh:bridge",
            None,
            300,
        );
        store_pending_consent(&ks, &p).await.unwrap();

        // Live match → Found, and consumed (single-use).
        match consume_pending_consent(&ks, "chal-1", p.created_at + 1)
            .await
            .unwrap()
        {
            ConsumeConsent::Found(found) => assert_eq!(found.subject, subject()),
            other => panic!("expected Found, got {other:?}"),
        }
        assert_eq!(
            consume_pending_consent(&ks, "chal-1", p.created_at + 1)
                .await
                .unwrap(),
            ConsumeConsent::NotFound,
        );

        // Expired match → Expired (and still removed).
        let p2 = new_pending_consent(subject(), ConsentScope::Receive, "chal-2", "b", None, 10);
        store_pending_consent(&ks, &p2).await.unwrap();
        assert_eq!(
            consume_pending_consent(&ks, "chal-2", p2.expires_at + 1)
                .await
                .unwrap(),
            ConsumeConsent::Expired,
        );
        assert_eq!(
            consume_pending_consent(&ks, "chal-2", p2.expires_at + 1)
                .await
                .unwrap(),
            ConsumeConsent::NotFound,
        );
    }

    /// Single use under contention: of many responses racing on one challenge,
    /// exactly one finds it. A get-then-remove let several through.
    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn concurrent_consumes_find_a_pending_exactly_once() {
        let ks = ks().await;
        for round in 0..40 {
            let chal = format!("race-{round}");
            let p = new_pending_consent(subject(), ConsentScope::Converse, &chal, "a", None, 300);
            store_pending_consent(&ks, &p).await.unwrap();
            let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(16));
            let mut tasks = Vec::new();
            for _ in 0..16 {
                let (ks, barrier, chal) = (ks.clone(), barrier.clone(), chal.clone());
                tasks.push(tokio::spawn(async move {
                    barrier.wait().await;
                    matches!(
                        consume_pending_consent(&ks, &chal, p.created_at + 1)
                            .await
                            .unwrap(),
                        ConsumeConsent::Found(_)
                    )
                }));
            }
            let mut found = 0;
            for t in tasks {
                found += t.await.unwrap() as usize;
            }
            assert_eq!(found, 1, "a pending consent must be consumed exactly once");
        }
    }

    #[test]
    fn allow_grant_is_effective_until_expiry() {
        let g = ConsentGrant {
            subject: subject(),
            effect: ConsentEffect::Allow,
            scope: Some(ConsentScope::Converse),
            granted_by: "did:web:operator".into(),
            granted_at: 1_000,
            expires_at: Some(2_000),
            evidence: "bridge-attested".into(),
            context: None,
        };
        assert!(g.allows(1_500));
        assert!(!g.allows(2_000)); // expired
        let deny = ConsentGrant {
            effect: ConsentEffect::Deny,
            scope: None,
            ..g.clone()
        };
        assert!(!deny.allows(1_500));
    }

    #[test]
    fn pending_ttl_is_set_from_now() {
        let p = new_pending_consent(
            subject(),
            ConsentScope::Converse,
            "chal",
            "did:webvh:bridge",
            Some("ctx".into()),
            300,
        );
        assert_eq!(p.expires_at, p.created_at + 300);
    }

    #[test]
    fn grant_round_trips_through_json() {
        let g = ConsentGrant {
            subject: subject(),
            effect: ConsentEffect::Allow,
            scope: Some(ConsentScope::Receive),
            granted_by: "did:web:operator".into(),
            granted_at: 42,
            expires_at: None,
            evidence: "did-signed".into(),
            context: None,
        };
        let s = serde_json::to_string(&g).unwrap();
        assert_eq!(serde_json::from_str::<ConsentGrant>(&s).unwrap(), g);
    }

    #[tokio::test]
    async fn a_unit_separator_in_a_key_field_is_refused() {
        let ks = ks().await;
        for field in ["platform", "conversationRef"] {
            let mut g = grant(ConsentEffect::Allow);
            match field {
                "platform" => g.subject.platform = "sig\u{1f}nal".into(),
                _ => g.subject.conversation_ref = "sig\u{1f}1".into(),
            }
            let err = store_consent_grant(&ks, &g).await.unwrap_err();
            assert!(matches!(err, AppError::Validation(_)), "{field}: {err:?}");
        }
        assert!(list_consent_grants(&ks).await.unwrap().is_empty());

        let binding = |platform: &str, context: &str| ApproverBinding {
            platform: platform.into(),
            context: context.into(),
            approver: "did:web:operator".into(),
            route: None,
            route_hint: None,
        };
        for b in [
            binding("sig\u{1f}nal", "ctx"),
            binding("signal", "c\u{1f}tx"),
        ] {
            let err = store_approver(&ks, &b).await.unwrap_err();
            assert!(matches!(err, AppError::Validation(_)), "{err:?}");
        }
        assert!(list_approvers(&ks).await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn approver_store_get_list_delete_round_trip() {
        let ks = ks().await;
        assert!(get_approver(&ks, "signal", "ctx").await.unwrap().is_none());

        let b = ApproverBinding {
            platform: "signal".into(),
            context: "ctx".into(),
            approver: "did:web:operator".into(),
            route: Some(ConsentRoute::BridgeRelay),
            route_hint: Some("sig-0a1b".into()),
        };
        store_approver(&ks, &b).await.unwrap();
        assert_eq!(
            get_approver(&ks, "signal", "ctx").await.unwrap(),
            Some(b.clone())
        );

        // A second platform in the same context is independent.
        let mut other = b.clone();
        other.platform = "slack".into();
        store_approver(&ks, &other).await.unwrap();
        assert_eq!(list_approvers(&ks).await.unwrap().len(), 2);

        delete_approver(&ks, "signal", "ctx").await.unwrap();
        assert!(get_approver(&ks, "signal", "ctx").await.unwrap().is_none());
        assert_eq!(list_approvers(&ks).await.unwrap().len(), 1);
    }

    #[test]
    fn route_serializes_kebab_case() {
        assert_eq!(
            serde_json::to_string(&ConsentRoute::BridgeRelay).unwrap(),
            "\"bridge-relay\""
        );
        assert_eq!(
            serde_json::to_string(&ConsentRoute::Wake).unwrap(),
            "\"wake\""
        );
    }
}
