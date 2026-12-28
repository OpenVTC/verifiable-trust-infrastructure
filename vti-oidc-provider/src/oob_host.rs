//! [`ProviderOobHost`]: the provider as an `auth/oob` host (note §3.3).
//!
//! `vti-oob-server` owns the check order, the request record and every refusal
//! the family defines; this is what the provider supplies:
//!
//! | `OobHost` item | Provider behaviour |
//! |---|---|
//! | audience | one, the default: responses carry no `ext` |
//! | records, accepted ids | keyspaces of the provider's own store |
//! | identity | `service_did`, `public_url`, `service_name` from configuration |
//! | step signer | `assertionMethod`, with the DID's service identity key |
//! | carried proofs | the configured DID resolver, through `vti-trust-task-server` |
//! | `gate` | admission ([`crate::admission::Admission`]), read live each time |
//! | `audit` | a structured log line; at `requested`, the binding of [`crate::binding`] |
//! | `complete` | the provider session and its cookie (note §3.2 rule 5) |
//!
//! Admission fails closed everywhere: an `Unavailable` answer refuses.

use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_sign::{HolderKey, sign_in_place_with, sign_object_for_assertion};
use vti_common::auth::session::now_epoch;
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;
use vti_common::trust_task::envelope::{EnvelopeRole, seal_envelope};
use vti_oob_server::types::StepProof;
use vti_oob_server::{
    Approved, Audience, Completion, Eligibility, Gate, HttpContext, OobHost, SESSION_EXT,
    SignInEvent,
};
use vti_trust_task_server::{AcceptedIdStore, StoreAcceptedIds};

use crate::admission::{Admission, Decision};
use crate::binding;
use crate::cookie::{self, SESSION_COOKIE};
use crate::metrics::{Metrics, Refusal};
use crate::store::{AuthzApproval, ProviderStore, SessionRecord};

/// The `details.reason` of a refusal told to a proven DID.
pub const NOT_ADMITTED: &str = "notAdmitted";
const NOT_ADMITTED_MESSAGE: &str = "This account is not allowed to sign in here.";

/// The provider's one audience: a sign-in for an app. A request that names
/// another through `ext` is refused.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum OnlyAudience {
    /// The only one.
    #[default]
    App,
}

impl Audience for OnlyAudience {
    fn from_ext(ext: Option<&Value>) -> Result<Self, String> {
        match ext.and_then(|e| e.get(SESSION_EXT)) {
            None => Ok(Self::App),
            Some(_) => Err("this service has one audience".into()),
        }
    }

    fn to_ext(self) -> Option<Value> {
        None
    }
}

/// What the host needs from the configuration.
#[derive(Debug, Clone)]
pub struct HostSettings {
    /// The provider's DID.
    pub service_did: String,
    /// The name a wallet shows (and `redeem`'s `displayName`).
    pub service_name: String,
    /// The issuer URL, whose origin is the only one `request` is taken from.
    pub public_url: String,
    /// `tokens.session_max_secs`; `0` means no provider session.
    pub session_max_secs: u64,
}

struct Inner {
    settings: HostSettings,
    store: ProviderStore,
    admission: Arc<dyn Admission>,
    accepted: StoreAcceptedIds,
    key: HolderKey,
    resolver: TrustTaskVmResolver,
    metrics: Arc<Metrics>,
}

/// The provider as an `OobHost`. Cheap to clone.
#[derive(Clone)]
pub struct ProviderOobHost {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for ProviderOobHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProviderOobHost")
            .field("service_did", &self.inner.settings.service_did)
            .finish_non_exhaustive()
    }
}

impl ProviderOobHost {
    /// A host over `store`, asking `admission`, signing with `key` (the DID's
    /// service identity key) and verifying carried proofs through `resolver`.
    pub fn new(
        settings: HostSettings,
        store: ProviderStore,
        admission: Arc<dyn Admission>,
        key: HolderKey,
        resolver: TrustTaskVmResolver,
    ) -> Self {
        let accepted = StoreAcceptedIds::new(store.oob_accepted_ids().clone());
        Self {
            inner: Arc::new(Inner {
                settings,
                store,
                admission,
                accepted,
                key,
                resolver,
                metrics: Arc::new(Metrics::default()),
            }),
        }
    }

    /// The counters this host feeds; share them with the other endpoints and
    /// the metrics listener.
    pub fn metrics(&self) -> &Arc<Metrics> {
        &self.inner.metrics
    }

    /// The provider's store.
    pub fn store(&self) -> &ProviderStore {
        &self.inner.store
    }

    /// The configured settings.
    pub fn settings(&self) -> &HostSettings {
        &self.inner.settings
    }

    /// The accepted-document-id record, as the spine needs it.
    pub fn accepted_ids_store(&self) -> &dyn AcceptedIdStore {
        &self.inner.accepted
    }

    /// The service identity key, for signing the door's responses.
    pub fn signing_key(&self) -> &HolderKey {
        &self.inner.key
    }
}

impl ProviderOobHost {
    /// Admission could not answer: fail closed, and say nothing of why. The
    /// reason (which may be a `subject_conflict` with its fix) goes to the
    /// audit row and the log only.
    fn unavailable(&self, unavailable: impl std::fmt::Display) -> Eligibility {
        self.inner
            .metrics
            .sign_in_refused(Refusal::AdmissionUnavailable);
        Eligibility::Refused {
            reason: unavailable.to_string(),
        }
    }
}

/// A short reference to a DID for logs: the first 8 hex digits of its SHA-256.
fn did_ref(did: &str) -> String {
    hex::encode(&Sha256::digest(did.as_bytes())[..4])
}

#[async_trait::async_trait]
impl OobHost for ProviderOobHost {
    type Audience = OnlyAudience;

    fn records(&self) -> &KeyspaceHandle {
        self.inner.store.oob_records()
    }

    async fn service_did(&self) -> Option<String> {
        Some(self.inner.settings.service_did.clone())
    }

    async fn public_url(&self) -> Option<String> {
        Some(self.inner.settings.public_url.clone())
    }

    async fn service_name(&self) -> Option<String> {
        Some(self.inner.settings.service_name.clone()).filter(|n| !n.is_empty())
    }

    /// The provider has one signing key, listed under both `authentication`
    /// and `assertionMethod` (the DID template), so it can serve the attested
    /// exchange (`claim/0.2`, `prove/0.3`) as well as the operational one
    /// (`claim/0.4`, `prove/0.6`).
    async fn serves_attested_steps(&self) -> Result<bool, String> {
        Ok(true)
    }

    async fn sign_step(&self, response: &mut Value, proof: StepProof) -> Result<(), String> {
        seal_envelope(
            response,
            &self.inner.settings.service_did,
            EnvelopeRole::Response,
        )
        .map_err(|e| e.to_string())?;
        match proof {
            StepProof::Attestation => sign_object_for_assertion(response, &self.inner.key)
                .await
                .map_err(|e| e.to_string()),
            // The document's own type decides the purpose: an `auth/oob`
            // response is not an attestation type, so this is `authentication`.
            StepProof::Authentication => {
                let mut doc: trust_tasks_rs::TrustTask<Value> =
                    serde_json::from_value(response.clone()).map_err(|e| e.to_string())?;
                sign_in_place_with(&mut doc, &self.inner.key)
                    .await
                    .map_err(|e| e.to_string())?;
                *response = serde_json::to_value(doc).map_err(|e| e.to_string())?;
                Ok(())
            }
            other => Err(format!("unknown sign-in step proof {other:?}")),
        }
    }

    async fn verify_authentication(&self, received: &Value) -> Result<String, AppError> {
        vti_trust_task_server::verify::verify_received_issuer(&self.inner.resolver, received).await
    }

    /// The approval verifier, which picks the relationship by the grant's
    /// version and judges a key-role approver's method by role (VTI-KEY-089,
    /// VTI-KEY-234).
    async fn verify_grant(&self, received: &Value, type_uri: &str) -> Result<String, AppError> {
        vti_trust_task_server::verify::verify_received_approval_proof(
            &self.inner.resolver,
            received,
            type_uri,
        )
        .await
    }

    /// The provider arms no sign-in starter, console or session key as an
    /// approver's delegate, so no signer acts for an approver (VTI-KEY-235).
    ///
    /// `Ok(false)` does not let a delegate in. A grant is accepted only from a
    /// signer that proved it is a DID the provider's admission admits
    /// ([`Gate::Decided`]); a key that is not the approver's own identity is
    /// some other DID, and is refused there ("not on the allow list"), so this
    /// stays closed without a delegation record to consult. If the provider
    /// ever arms delegate keys, this must answer `true` for them, and
    /// `a_delegate_that_is_not_the_approver_is_refused` in `tests/door.rs`
    /// must then be extended to cover that key.
    async fn acts_for_approver(&self, _signer: &str) -> Result<bool, AppError> {
        Ok(false)
    }

    fn accepted_ids(&self) -> &dyn AcceptedIdStore {
        &self.inner.accepted
    }

    async fn gate(
        &self,
        gate: Gate,
        _audience: OnlyAudience,
        did: &str,
    ) -> Result<Eligibility, AppError> {
        match gate {
            // `prove` step 3, before any DID is resolved: local records only.
            Gate::Known => Ok(if self.inner.admission.known(did) {
                Eligibility::Eligible
            } else {
                self.inner.metrics.sign_in_refused(Refusal::NotAllowed);
                Eligibility::Refused {
                    reason: "not on the allow list".into(),
                }
            }),
            // `prove`, after the DID proved it is the signer's: the person has
            // only chosen an identity and has not approved, so a refusal is a
            // plain one (a bystander holding a relayed QR code learns nothing
            // about membership; VTI-OPS-035). The allow list is read again.
            Gate::Proved => Ok(match self.inner.admission.decide(did).await {
                Ok(Decision::Admit { .. }) => Eligibility::Eligible,
                Ok(Decision::Refuse) => {
                    self.inner.metrics.sign_in_refused(Refusal::NotAllowed);
                    Eligibility::Refused {
                        reason: "not on the allow list".into(),
                    }
                }
                Err(unavailable) => self.unavailable(unavailable),
            }),
            // `respond`, after the approver approved: the starter may be told
            // why, at `redeem` (the wallet is told nothing). The allow list is
            // read again, each time.
            Gate::Decided => Ok(match self.inner.admission.decide(did).await {
                Ok(Decision::Admit { .. }) => Eligibility::Eligible,
                Ok(Decision::Refuse) => {
                    self.inner.metrics.sign_in_refused(Refusal::NotAllowed);
                    Eligibility::RefusedTelling {
                        reason: "not on the allow list".into(),
                        told: NOT_ADMITTED.into(),
                    }
                }
                Err(unavailable) => self.unavailable(unavailable),
            }),
        }
    }

    fn told_message(&self, told: &str) -> Option<String> {
        (told == NOT_ADMITTED).then(|| NOT_ADMITTED_MESSAGE.to_string())
    }

    fn signing_scope(&self, _audience: OnlyAudience) -> Option<Vec<String>> {
        // Nothing is signed for the app through the wallet.
        None
    }

    async fn audit(&self, event: SignInEvent<'_, OnlyAudience>) {
        match event.stage {
            "requested" => self.inner.metrics.sign_in_started(),
            "approved" => self.inner.metrics.sign_in_approved(),
            stage => {
                if let Some(reason) = Refusal::from_stage(stage) {
                    self.inner.metrics.sign_in_refused(reason);
                }
            }
        }
        // The audit line: one per event, DIDs as references, never a token.
        tracing::info!(
            target: "vti_oidc_provider::audit",
            stage = event.stage,
            request_id = %event.record.request_id,
            actor = %did_ref(event.actor),
            member = event.member.map(did_ref).as_deref(),
            reason = event.reason,
            "auth/oob sign-in step"
        );
        if event.stage == "requested" {
            let http = HttpContext::current();
            let bound = binding::bind(
                &self.inner.store,
                http.as_deref(),
                &event.record.request_id,
                now_epoch(),
            )
            .await;
            match bound {
                Ok(true) => {}
                // Fail closed: the library's request stands but can never
                // complete, because `complete` finds no binding.
                Ok(false) => tracing::warn!(
                    request_id = %event.record.request_id,
                    "auth/oob request not bound to an authorization request; it cannot complete"
                ),
                Err(e) => tracing::warn!(
                    request_id = %event.record.request_id,
                    error = %e,
                    "could not bind an auth/oob request; it cannot complete"
                ),
            }
        }
    }

    async fn complete(&self, approved: Approved<'_, OnlyAudience>) -> Result<Completion, AppError> {
        let inner = &self.inner;
        let now = now_epoch();
        // The cookie on the `redeem` connection must equal what the request
        // was bound to. A missing or different cookie, or a missing binding,
        // is refused.
        let Some(authz_id) = binding::bound_authorization(
            &inner.store,
            approved.http,
            &approved.record.request_id,
            now,
        )
        .await?
        else {
            return Ok(Completion::NotAuthorized);
        };
        // Admission again, now (T18).
        match inner.admission.decide(approved.subject).await {
            Ok(Decision::Admit { .. }) => {}
            Ok(Decision::Refuse) => {
                return Ok(Completion::Declined {
                    told: NOT_ADMITTED.into(),
                });
            }
            Err(_) => return Ok(Completion::NotAuthorized),
        }
        // Record the approval: the first and only one.
        let sid = crate::logout::new_sid();
        let approval = AuthzApproval {
            did: approved.subject.to_string(),
            not_after: approved.not_after,
            auth_time: now,
            sid: sid.clone(),
        };
        if !inner.store.approve_authz(&authz_id, &approval).await? {
            return Ok(Completion::NotAuthorized);
        }
        // The provider session, under a fresh id; any session the browser's
        // cookie named before is deleted, never reused.
        let mut ends_at = approved.not_after;
        if inner.settings.session_max_secs > 0 {
            ends_at = ends_at.min(now.saturating_add(inner.settings.session_max_secs));
            if let Some(old) = approved
                .http
                .cookie(SESSION_COOKIE)
                .filter(|v| !v.is_empty())
            {
                inner.store.delete_session(old).await?;
            }
            let session_id = cookie::new_session_id();
            inner
                .store
                .put_session(
                    &session_id,
                    &SessionRecord {
                        did: approved.subject.to_string(),
                        confirmed_client_ids: Vec::new(),
                        auth_time: now,
                        ends_at,
                        sid,
                    },
                )
                .await?;
            approved.http.set_cookies([cookie::set_cookie(
                SESSION_COOKIE,
                &session_id,
                ends_at.saturating_sub(now),
            )]);
        }
        Ok(Completion::Issued {
            display_name: inner.settings.service_name.clone(),
            ends_at,
        })
    }
}
