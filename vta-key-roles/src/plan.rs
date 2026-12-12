//! Preview plans and the step-up bound to them — the pure half
//! (CONVENTIONS §6.1 – 6.3 and §6.5; `vta/dids/create/1.2`, *A step-up hold is
//! a next step*; VTI-KEY-180, VTI-APV-013).
//!
//! Every mutating `vta/dids/*` task previews first. The preview is a [`Plan`]:
//! the request it was computed for (by [`request_digest`]), the version it was
//! computed against, the keys it holds `pending`, the document it would
//! publish, and when it lapses. The apply request carries the `previewId` back,
//! and [`Plan::check_apply`] decides whether that request may spend this plan
//! — the same request, by the same caller, against the same version, before
//! the plan lapses — or is `vta/dids:previewStale`.
//!
//! Where policy wants a human's step-up ([`approval_floor`]), it is bound to
//! the plan and never to a session: the approver is shown [`step_up_binding`],
//! a digest of the task type and the `previewId` salted with the step-up's
//! challenge, and the approval marks this plan ([`Plan::approve`]) and nothing
//! else. A session elevation never satisfies it (CONVENTIONS §6.2).
//!
//! What is stored, and the sweep that destroys an expired plan's pending keys,
//! is `vta-service`'s (`operations::dids_plans`, keyspace `dids_plans`): this
//! module does no I/O.

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_3::IdentityKeyRole;

/// `vta/dids:previewStale` (CONVENTIONS §6.1 item 2, §17).
pub const PREVIEW_STALE: &str = "vta/dids:previewStale";
/// `vta/dids:rotationInProgress` (CONVENTIONS §6.4, §17).
pub const ROTATION_IN_PROGRESS: &str = "vta/dids:rotationInProgress";

/// How long a plan waits to be applied: one hour (key-roles plan, decision 5).
pub const DEFAULT_PLAN_TTL_SECS: i64 = 3600;

/// The payload members an apply request may differ in from its preview
/// (CONVENTIONS §6.1 item 2): the dry-run switch, the plan it names, and the
/// recovery proof that can only be made over a `previewId` once there is one.
pub const NOT_COMPARED: [&str; 3] = ["dryRun", "previewId", "recoveryProof"];

/// Domain separation for [`request_digest`]: no other digest in the system is
/// computed under it, so a plan's digest can never be mistaken for a task
/// consent's (`vta/task-consent/v1\0`) or a VTC step-up mark's
/// (`vtc/step-up/v1\0`).
const REQUEST_DIGEST_DOMAIN: &[u8] = b"vta/dids/plan/v1\0";

/// Domain separation for [`step_up_binding`] (key-roles plan, decision 6).
const STEP_UP_DOMAIN: &[u8] = b"vta/dids/step-up/v1\0";

/// What a plan refuses, before or while it is spent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum PlanError {
    /// The payload is not a JSON object, or could not be canonicalised.
    #[error("the request payload cannot be digested: {0}")]
    Digest(String),
}

/// Why a `previewId` cannot be spent: each is `vta/dids:previewStale`
/// (CONVENTIONS §6.1 item 2; §17's meaning lists them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum StaleReason {
    /// No plan by that id — or one this caller did not preview, which is
    /// answered the same way so a `previewId` is never a bearer token and a
    /// refusal never confirms someone else's plan exists.
    Unknown,
    /// The plan lapsed at its `expiresAt`.
    Expired,
    /// The plan was applied, or is being applied (CONVENTIONS §6.1 item 3).
    Applied,
    /// A later preview of the same identity and role by the same caller
    /// replaced it, or it was withdrawn.
    Superseded,
    /// The identity has moved past the version the plan was computed against.
    VersionMovedPast,
    /// The request differs from the one previewed, other than in
    /// [`NOT_COMPARED`] — or is a different task.
    DifferentRequest,
}

impl StaleReason {
    /// Words for the error's `message`.
    pub fn message(self) -> &'static str {
        match self {
            Self::Unknown => "the previewId names no plan of yours",
            Self::Expired => "the plan has expired; preview the change again",
            Self::Applied => "the plan has already been applied",
            Self::Superseded => "a later preview replaced this plan",
            Self::VersionMovedPast => {
                "the identity has changed since the plan was computed; preview the change again"
            }
            Self::DifferentRequest => {
                "the request differs from the one previewed; send the previewed request, or \
                 preview this one"
            }
        }
    }
}

/// Why an apply request may not spend a plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApplyRefusal {
    /// `vta/dids:previewStale`.
    Stale(StaleReason),
    /// The bound step-up was declined, which ends the hold: the request is
    /// refused `permissionDenied`, not held again (`vta/dids/create/1.2`, *A
    /// step-up hold is a next step*, item 3).
    Declined,
}

/// Why a state change to a plan was not made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum TransitionRefusal {
    /// The plan has lapsed.
    Expired,
    /// The plan is no longer waiting for this: it was applied, withdrawn,
    /// superseded or declined, or (for an approval) already approved.
    NotPending,
}

/// Why a party may not approve a plan (CONVENTIONS §6.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApproverRefusal {
    /// The approver is the identity being changed, or a `did:key` of one of
    /// its keys, in any role (§6.3 item 2; VTI-KEY-115).
    KeyOfTheIdentity,
    /// The approver is one of the node's own identities (§6.3 item 2).
    NodeIdentity,
    /// The approver is not the caller whose plan it is. The step-up is the
    /// initiator's own; a quorum's other approvers are counted in step 12,
    /// not here.
    NotTheInitiator,
}

/// What a plan changes: an identity that exists, or one being created.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase")]
pub enum PlanSubject {
    /// A creation (`vta/dids/create`): nothing exists yet, so the plan is
    /// held per context — a caller holds at most one outstanding creation
    /// preview per context.
    #[serde(rename_all = "camelCase")]
    Creation {
        /// The context the identity is created in.
        context_id: String,
    },
    /// A change to an identity this VTA holds.
    Identity {
        /// The identity's DID.
        did: String,
    },
}

impl PlanSubject {
    /// The subject as one string, for the store's outstanding-plan index.
    /// The two kinds cannot collide: each carries its own prefix.
    pub fn index_key(&self) -> String {
        match self {
            Self::Creation { context_id } => format!("create:{context_id}"),
            Self::Identity { did } => format!("did:{}", did.trim_start_matches("did:")),
        }
    }
}

pub use crate::role_keys::PendingKey;

/// The human approval a plan carries (CONVENTIONS §6.2): who gave it, when.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Approval {
    /// The approver's DID.
    pub approver: String,
    /// Unix seconds.
    pub at: i64,
}

/// Why a plan was set aside unapplied.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub enum AbortReason {
    /// A later preview of the same identity and role by the same caller.
    Superseded,
    /// The caller, or the VTA, withdrew it.
    Withdrawn,
    /// An operator set aside a change being applied whose entry its host never
    /// took ([`Plan::discard`]).
    Discarded,
}

/// Where a plan is in its life.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "camelCase")]
pub enum PlanState {
    /// Waiting to be applied — with [`Plan::approval`] once its step-up is
    /// answered.
    Pending,
    /// The bound step-up was declined; the plan is spent.
    #[serde(rename_all = "camelCase")]
    Declined {
        /// Who declined.
        approver: String,
        /// Unix seconds.
        at: i64,
    },
    /// An apply request claimed it. Only that request may finish it.
    #[serde(rename_all = "camelCase")]
    Applying {
        /// Unix seconds.
        since: i64,
    },
    /// Set aside unapplied; its pending keys are destroyed when it is reaped.
    #[serde(rename_all = "camelCase")]
    Aborted {
        /// Unix seconds.
        at: i64,
        /// Why.
        reason: AbortReason,
    },
}

/// What a handler computed by running the change it would apply (CONVENTIONS
/// §6.1), before it is a [`Plan`].
#[derive(Debug, Clone, PartialEq)]
pub struct PlanDraft {
    /// The task's Type URI, without a fragment.
    pub type_uri: String,
    /// What the plan changes.
    pub subject: PlanSubject,
    /// The proven DID of the caller who previewed it.
    pub caller: String,
    /// Every role the plan changes. One outstanding plan is held per subject,
    /// role and caller.
    pub roles: Vec<IdentityKeyRole>,
    /// The key assurance level of the resulting document.
    pub assurance_level: KeyAssuranceLevel,
    /// [`request_digest`] of the previewed request.
    pub request_digest: String,
    /// The version the plan was computed against; `None` only for a creation.
    pub base_version_id: Option<String>,
    /// The `publicKeyMultibase` of every key of the identity, before the
    /// change and after it, in every role: none of them may approve it
    /// (CONVENTIONS §6.3 item 2).
    pub identity_keys: Vec<String>,
    /// The `IdentityChangePreview`, `previewId` and `expiresAt` included, as
    /// the dry run returns it.
    pub preview: Value,
    /// Keys minted for the plan, held `pending`.
    pub pending_keys: Vec<PendingKey>,
}

/// A preview, held under its `previewId` until it is applied or lapses
/// (CONVENTIONS §6.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    /// Opaque and unguessable ([`new_preview_id`]).
    pub preview_id: String,
    /// The task's Type URI, without a fragment.
    pub type_uri: String,
    /// What the plan changes.
    pub subject: PlanSubject,
    /// The proven DID of the caller who previewed it.
    pub caller: String,
    /// The roles it changes, by name.
    pub roles: Vec<String>,
    /// The key assurance level of the resulting document, by number.
    pub assurance_level: u8,
    /// [`request_digest`] of the previewed request.
    pub request_digest: String,
    /// The version the plan was computed against; `None` only for a creation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_version_id: Option<String>,
    /// See [`PlanDraft::identity_keys`].
    #[serde(default)]
    pub identity_keys: Vec<String>,
    /// The `IdentityChangePreview`, as the dry run returns it.
    pub preview: Value,
    /// Keys minted for the plan, held `pending`.
    #[serde(default)]
    pub pending_keys: Vec<PendingKey>,
    /// Unix seconds.
    pub created_at: i64,
    /// Unix seconds; the plan is stale from this instant on.
    pub expires_at: i64,
    /// Where it is in its life.
    pub state: PlanState,
    /// The bound step-up's approval, once given.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval: Option<Approval>,
    /// What the method's apply publishes, computed with the preview so the
    /// approval binds exactly it (CONVENTIONS §6.1): for did:webvh, the signed
    /// first log entry and where it is published. Opaque to this crate. Held
    /// with the plan so an apply interrupted after publishing resumes with the
    /// same artefact rather than computing a second one (R2.1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prepared: Option<Value>,
}

/// The apply request, as [`Plan::check_apply`] compares it.
#[derive(Debug, Clone, Copy)]
pub struct ApplyRequest<'a> {
    /// The task's Type URI, without a fragment.
    pub type_uri: &'a str,
    /// The proven DID of the caller.
    pub caller: &'a str,
    /// [`request_digest`] of the apply request.
    pub request_digest: &'a str,
    /// The identity's current version; `None` for a creation.
    pub current_version_id: Option<&'a str>,
}

impl Plan {
    /// A new plan from `draft`, under `preview_id`, lapsing `ttl_secs` after
    /// `now`.
    pub fn new(draft: PlanDraft, preview_id: String, now: i64, ttl_secs: i64) -> Self {
        let PlanDraft {
            type_uri,
            subject,
            caller,
            roles,
            assurance_level,
            request_digest,
            base_version_id,
            identity_keys,
            preview,
            pending_keys,
        } = draft;
        let mut roles: Vec<String> = roles.iter().map(ToString::to_string).collect();
        roles.sort();
        roles.dedup();
        Self {
            preview_id,
            type_uri: bare(&type_uri).to_string(),
            subject,
            caller,
            roles,
            assurance_level: assurance_level.number(),
            request_digest,
            base_version_id,
            identity_keys,
            preview,
            pending_keys,
            created_at: now,
            expires_at: now.saturating_add(ttl_secs),
            state: PlanState::Pending,
            approval: None,
            prepared: None,
        }
    }

    /// Whether the plan has lapsed at `now`.
    pub fn is_expired(&self, now: i64) -> bool {
        now >= self.expires_at
    }

    /// Whether the plan still holds its roles for its caller at `now`: it has
    /// not lapsed and is waiting to be applied (approved or not), declined, or
    /// being applied. A new preview of the same subject and role by the same
    /// caller replaces it, except while it is being applied.
    pub fn is_outstanding(&self, now: i64) -> bool {
        !self.is_expired(now) && !matches!(self.state, PlanState::Aborted { .. })
    }

    /// Whether the plan's bound step-up has been approved.
    pub fn is_approved(&self) -> bool {
        self.approval.is_some() && self.state == PlanState::Pending
    }

    /// The key assurance level the plan would publish.
    pub fn level(&self) -> Option<KeyAssuranceLevel> {
        KeyAssuranceLevel::from_number(self.assurance_level.into())
    }

    /// Whether `request` may spend this plan (CONVENTIONS §6.1 items 1 – 3).
    ///
    /// The checks are ordered so the answer reveals no more than the caller
    /// is entitled to: someone else's plan is [`StaleReason::Unknown`] before
    /// anything about it is compared.
    pub fn check_apply(&self, request: &ApplyRequest<'_>, now: i64) -> Result<(), ApplyRefusal> {
        let stale = |r| Err(ApplyRefusal::Stale(r));
        if request.caller != self.caller {
            return stale(StaleReason::Unknown);
        }
        if bare(request.type_uri) != self.type_uri {
            return stale(StaleReason::DifferentRequest);
        }
        if self.is_expired(now) {
            return stale(StaleReason::Expired);
        }
        match self.state {
            PlanState::Pending => {}
            PlanState::Applying { .. } => return stale(StaleReason::Applied),
            PlanState::Aborted { .. } => return stale(StaleReason::Superseded),
            PlanState::Declined { .. } => {
                // A different request is stale whatever happened to this
                // one; the same request was declined.
                if request.request_digest != self.request_digest {
                    return stale(StaleReason::DifferentRequest);
                }
                return Err(ApplyRefusal::Declined);
            }
        }
        if request.request_digest != self.request_digest {
            return stale(StaleReason::DifferentRequest);
        }
        if request.current_version_id != self.base_version_id.as_deref() {
            return stale(StaleReason::VersionMovedPast);
        }
        Ok(())
    }

    /// Whether `request` may resume this plan's interrupted apply: it is the
    /// same caller's same request, the plan was claimed (`Applying`) at least
    /// `lease_secs` before `now`, so the request that claimed it has stopped,
    /// and its preview is the one being applied (CONVENTIONS §6.1 items 1 – 3).
    ///
    /// The lease is what keeps two live applies from publishing together: a
    /// resume is refused while the claimant may still be running.
    pub fn check_resume(
        &self,
        request: &ApplyRequest<'_>,
        now: i64,
        lease_secs: i64,
    ) -> Result<(), ApplyRefusal> {
        let stale = |r| Err(ApplyRefusal::Stale(r));
        if request.caller != self.caller {
            return stale(StaleReason::Unknown);
        }
        if bare(request.type_uri) != self.type_uri || request.request_digest != self.request_digest
        {
            return stale(StaleReason::DifferentRequest);
        }
        match self.state {
            PlanState::Applying { since } if now.saturating_sub(since) >= lease_secs => Ok(()),
            _ => stale(StaleReason::Applied),
        }
    }

    /// Re-claim a plan whose apply was interrupted, as of `now`.
    pub fn resume_apply(&mut self, now: i64) -> Result<(), TransitionRefusal> {
        match self.state {
            PlanState::Applying { .. } => {
                self.state = PlanState::Applying { since: now };
                Ok(())
            }
            _ => Err(TransitionRefusal::NotPending),
        }
    }

    /// Whether `approver` may answer this plan's bound step-up
    /// (CONVENTIONS §6.3). `node_dids` are the node's own identities — the
    /// VTA's DID at least.
    pub fn check_approver(
        &self,
        approver: &str,
        node_dids: &[&str],
    ) -> Result<(), ApproverRefusal> {
        if node_dids.contains(&approver) {
            return Err(ApproverRefusal::NodeIdentity);
        }
        if let PlanSubject::Identity { did } = &self.subject
            && same_did(approver, did)
        {
            return Err(ApproverRefusal::KeyOfTheIdentity);
        }
        if let Some(multibase) = approver.strip_prefix("did:key:") {
            let multibase = multibase.split('#').next().unwrap_or(multibase);
            if self.identity_keys.iter().any(|k| k == multibase) {
                return Err(ApproverRefusal::KeyOfTheIdentity);
            }
        }
        if approver != self.caller {
            return Err(ApproverRefusal::NotTheInitiator);
        }
        Ok(())
    }

    /// Record the bound step-up's approval (CONVENTIONS §6.2). Only a pending,
    /// unexpired, unapproved plan is marked: an approval that arrives after
    /// its plan lapsed or was replaced authorizes nothing.
    pub fn approve(&mut self, approver: &str, now: i64) -> Result<(), TransitionRefusal> {
        if self.is_expired(now) {
            return Err(TransitionRefusal::Expired);
        }
        if self.state != PlanState::Pending || self.approval.is_some() {
            return Err(TransitionRefusal::NotPending);
        }
        self.approval = Some(Approval {
            approver: approver.to_string(),
            at: now,
        });
        Ok(())
    }

    /// Record that the bound step-up was declined, which ends the hold.
    pub fn decline(&mut self, approver: &str, now: i64) -> Result<(), TransitionRefusal> {
        if self.is_expired(now) {
            return Err(TransitionRefusal::Expired);
        }
        if self.state != PlanState::Pending {
            return Err(TransitionRefusal::NotPending);
        }
        self.state = PlanState::Declined {
            approver: approver.to_string(),
            at: now,
        };
        Ok(())
    }

    /// Claim the plan for the apply request that passed
    /// [`check_apply`](Self::check_apply), so no second request spends it
    /// (CONVENTIONS §6.1 item 3).
    pub fn begin_apply(&mut self, now: i64) -> Result<(), TransitionRefusal> {
        if self.is_expired(now) {
            return Err(TransitionRefusal::Expired);
        }
        if self.state != PlanState::Pending {
            return Err(TransitionRefusal::NotPending);
        }
        self.state = PlanState::Applying { since: now };
        Ok(())
    }

    /// Hand a claimed plan back unapplied — the apply failed before anything
    /// was published — keeping any approval it had.
    ///
    /// Refused for a plan that [`holds_signed_entry`](Self::holds_signed_entry):
    /// that entry may be published whatever any answer said, so the plan stays
    /// claimed until the request that holds it finishes it.
    pub fn release(&mut self) -> Result<(), TransitionRefusal> {
        if !matches!(self.state, PlanState::Applying { .. }) || self.holds_signed_entry() {
            return Err(TransitionRefusal::NotPending);
        }
        self.state = PlanState::Pending;
        Ok(())
    }

    /// Set the plan aside unapplied. A plan being applied cannot be: whether
    /// its keys were published is the applying request's to say. Nor can one
    /// that [`holds_signed_entry`](Self::holds_signed_entry).
    pub fn abort(&mut self, reason: AbortReason, now: i64) -> Result<(), TransitionRefusal> {
        if matches!(
            self.state,
            PlanState::Applying { .. } | PlanState::Aborted { .. }
        ) || self.holds_signed_entry()
        {
            return Err(TransitionRefusal::NotPending);
        }
        self.state = PlanState::Aborted { at: now, reason };
        Ok(())
    }

    /// Set aside a claimed plan whose entry its host never took — the
    /// operator escape of `vta-service` (`key_role_reconcile::discard`), which
    /// decides that from evidence before calling this. The held entry is
    /// forgotten with the plan, so the sweep reaps it and destroys its pending
    /// keys, the successor the entry committed to included. Refused for any
    /// plan not being applied.
    pub fn discard(&mut self, now: i64) -> Result<(), TransitionRefusal> {
        if !matches!(self.state, PlanState::Applying { .. }) {
            return Err(TransitionRefusal::NotPending);
        }
        self.prepared = None;
        self.state = PlanState::Aborted {
            at: now,
            reason: AbortReason::Discarded,
        };
        Ok(())
    }

    /// Whether the plan holds a signed entry of an existing identity's
    /// history ([`PlanSubject::Identity`] with [`prepared`](Self::prepared)):
    /// signed by the identity's update key, revealing it, and committing the
    /// plan's successor. Such an entry may be published — a failed or
    /// timed-out send is no proof it was dropped — so until the plan is
    /// completed it holds the identity against every other change, and its
    /// pending successor, which the entry commits to, is never destroyed
    /// (R2.1; CONVENTIONS §6.4). A creation's `prepared` entry is not this: no
    /// identity exists until it is published.
    pub fn holds_signed_entry(&self) -> bool {
        matches!(self.subject, PlanSubject::Identity { .. }) && self.prepared.is_some()
    }

    /// Whether the plan holds its subject against every other change: it is
    /// being applied, or it [`holds_signed_entry`](Self::holds_signed_entry).
    pub fn is_in_flight(&self) -> bool {
        matches!(self.state, PlanState::Applying { .. }) || self.holds_signed_entry()
    }

    /// Whether the sweep may reap the plan at `now` — destroy its pending keys
    /// and drop it: once it has lapsed, or as soon as it was set aside. Never
    /// while it is in flight ([`is_in_flight`](Self::is_in_flight)): the keys
    /// may be published.
    pub fn is_reapable(&self, now: i64) -> bool {
        if self.is_in_flight() {
            return false;
        }
        match self.state {
            PlanState::Applying { .. } => false,
            PlanState::Aborted { .. } => true,
            PlanState::Pending | PlanState::Declined { .. } => self.is_expired(now),
        }
    }
}

/// A fresh `previewId`: `pv_` and 244 bits from the CSPRNG (two v4 UUIDs).
/// The schema asks for at least 16 characters; this is 67.
pub fn new_preview_id() -> String {
    format!(
        "pv_{}{}",
        uuid::Uuid::new_v4().simple(),
        uuid::Uuid::new_v4().simple()
    )
}

/// The digest of a request a plan is bound to (CONVENTIONS §6.1 item 2):
/// SHA-256 over a domain tag, the task's Type URI and the RFC 8785
/// canonical payload with the members an apply request may add removed —
/// [`NOT_COMPARED`], and the recovery commitment's `proofOfPossession`
/// (a member's own, for a threshold commitment), which signs the `previewId`
/// and so can exist only on the apply request (`vta/dids/create/1.2`,
/// *Request*). Base58btc multihash.
pub fn request_digest(type_uri: &str, payload: &Value) -> Result<String, PlanError> {
    let Value::Object(members) = payload else {
        return Err(PlanError::Digest("the payload is not an object".into()));
    };
    let mut compared: Map<String, Value> = members
        .iter()
        .filter(|(k, _)| !NOT_COMPARED.contains(&k.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    if let Some(Value::Object(commitment)) = compared.get_mut("recoveryCommitment") {
        commitment.remove("proofOfPossession");
        if let Some(Value::Array(group)) = commitment.get_mut("members") {
            for member in group.iter_mut() {
                if let Value::Object(m) = member {
                    m.remove("proofOfPossession");
                }
            }
        }
    }
    vti_common::task_consent::domain_digest(
        REQUEST_DIGEST_DOMAIN,
        bare(type_uri),
        &Value::Object(compared),
        None,
    )
    .map_err(|e| PlanError::Digest(e.to_string()))
}

/// The `boundTo` of a step-up bound to a plan (CONVENTIONS §6.2; key-roles
/// plan, decision 6): SHA-256 over `vta/dids/step-up/v1\0`, the length-prefixed
/// task Type URI, the length-prefixed canonical `previewId` (a JSON string)
/// and the step-up's `challenge`, as a base58btc multihash.
///
/// Salted with the challenge so a `previewId` seen once cannot be recognised
/// in another step-up. An approver's agent holding the `previewId` and the
/// challenge recomputes it; nobody else learns which plan it names.
pub fn step_up_binding(
    type_uri: &str,
    preview_id: &str,
    challenge: &str,
) -> Result<String, PlanError> {
    vti_common::task_consent::domain_digest(
        STEP_UP_DOMAIN,
        bare(type_uri),
        &json!(preview_id),
        Some(challenge),
    )
    .map_err(|e| PlanError::Digest(e.to_string()))
}

/// A Type URI without its fragment (`#request`, `#response`).
pub fn bare(type_uri: &str) -> &str {
    type_uri.split('#').next().unwrap_or(type_uri)
}

/// Whether two DIDs name the same identity, ignoring any fragment or query.
fn same_did(a: &str, b: &str) -> bool {
    let strip = |s: &str| s.split(['#', '?']).next().unwrap_or(s).to_string();
    strip(a) == strip(b)
}

/// A change the floor of CONVENTIONS §6.5 distinguishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyChange {
    /// `vta/dids/create`, at the level being created.
    Create,
    /// `vta/dids/upgrade`, to the level being raised to.
    Upgrade,
    /// `keys/add`, `keys/rotate`, `keys/retire` of a role. Rotating the
    /// routine `update` key is this with [`IdentityKeyRole::Update`].
    AddRotateRetire(IdentityKeyRole),
    /// Replacing the recovery commitment, authorized by the current recovery
    /// key.
    ReplaceRecoveryCommitment,
    /// Replacing the recovery commitment with the recovery key lost.
    ReplaceLostRecoveryCommitment,
    /// `keys/revoke` of a role.
    Revoke(IdentityKeyRole),
    /// `vta/dids/recover`.
    Recover,
    /// `vta/dids/update` (members other than keys).
    Update,
}

/// How strongly the floor asks for an approval kind (RFC 2119 keywords, as
/// CONVENTIONS §6.5 writes them).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Requirement {
    /// MUST.
    Must,
    /// SHOULD.
    Should,
    /// MAY.
    May,
    /// MUST NOT be required.
    MustNotBeRequired,
}

/// The floor CONVENTIONS §6.5 sets for one change: a bound step-up, and a
/// quorum of two (VTI-KEY-180 – 182).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ApprovalFloor {
    /// The human's step-up, bound to the plan.
    pub bound_step_up: Requirement,
    /// A second approver.
    pub quorum: Requirement,
}

/// The floor of CONVENTIONS §6.5 for `change` at `level` — the level created
/// or raised to, or the identity's own for every other change.
pub fn approval_floor(change: KeyChange, level: KeyAssuranceLevel) -> ApprovalFloor {
    use Requirement::*;
    let floor = |bound_step_up, quorum| ApprovalFloor {
        bound_step_up,
        quorum,
    };
    match change {
        KeyChange::Create if level >= KeyAssuranceLevel::Recoverable => floor(Must, May),
        KeyChange::Create => floor(Should, May),
        KeyChange::Upgrade if level >= KeyAssuranceLevel::Recoverable => floor(Must, Must),
        KeyChange::Upgrade => floor(Must, Should),
        KeyChange::AddRotateRetire(IdentityKeyRole::Operational | IdentityKeyRole::Messaging) => {
            floor(Should, May)
        }
        // `attestation`, the routine `update` key, and any role this build
        // does not know: the strictest row.
        KeyChange::AddRotateRetire(_) => floor(Must, Should),
        KeyChange::ReplaceRecoveryCommitment => floor(Must, MustNotBeRequired),
        KeyChange::ReplaceLostRecoveryCommitment => floor(Must, Must),
        KeyChange::Revoke(_) | KeyChange::Recover => floor(Must, MustNotBeRequired),
        KeyChange::Update => floor(Should, May),
    }
}

/// Whether this VTA holds `change` for a bound step-up: wherever the floor
/// says MUST, and wherever it says SHOULD — this VTA's policy takes every
/// recommendation in §6.5, a level-2 creation included (VTI-KEY-180). A
/// session elevation never answers it (CONVENTIONS §6.2).
pub fn requires_bound_step_up(change: KeyChange, level: KeyAssuranceLevel) -> bool {
    matches!(
        approval_floor(change, level).bound_step_up,
        Requirement::Must | Requirement::Should
    )
}

#[cfg(test)]
#[path = "plan_tests.rs"]
mod tests;
