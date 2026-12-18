//! `Issuer` — the one door every credential this community signs goes through.
//!
//! What signs a credential depends on the **key assurance level** of the
//! identity it is issued as (VTI-KEY-194), read from that identity's own DID
//! document — never from configuration alone:
//!
//! - **Level 1.** The identity's one signing key signs everything, and a
//!   verifier judges by relationship (VTI-KEY-022). The community's own
//!   credentials are signed by its local key ([`LocalSigner`]) exactly as
//!   before this module existed: same key, same proof, same bytes.
//! - **Level 2 or 3.** The `attestation` keys are held only by the VTA
//!   (VTI-KEY-110, VTI-KEY-111): every attestation artefact — every
//!   credential, every status list (VTI-KEY-080) — is obtained by a
//!   `vta/dids/attest/0.1` request over the community's link to its VTA, with
//!   the community's DID-qualified `sign-attestation@<did>` grant (Appendix
//!   C.2), and the answer is checked ([`verify_attest_reply`]) before anything
//!   is published. An invitation is the one credential VTI-KEY-080 item 5
//!   excepts: VTI-KEY-081 puts it on the `operational` key, which the service
//!   process holds (VTI-KEY-114), with proof purpose `authentication`
//!   (VTI-KEY-106). Audit checkpoints are operational too (VTI-KEY-081).
//!
//! **There is no fallback.** A level-2 identity whose VTA does not answer, or
//! answers with something that does not verify, gets no credential: the
//! request fails closed (decision D2). Nothing here ever signs a level-2
//! artefact with a local key, the operational key included, and nothing asks
//! the VTA to sign one with `keys/sign-document`, which the VTA's
//! GeneralSigning gate refuses for a level-2 `attestation` key (VTI-KEY-110).
//!
//! Two shapes of issuance come through here:
//!
//! - [`Issuer`]: credentials issued **as this community**, signed at level 1
//!   by its local key ([`Issuer::attest`], [`Issuer::sign_invitation`]).
//! - [`sign_held`]: credentials issued as an identity **whose key the VTA
//!   holds** at every level — the community's own key as the VTA holds it
//!   (a group's authority, a badge), a group's, an event's — signed at level 1
//!   by `keys/sign-document` as before, and at level 2 by `vta/dids/attest`.
//!
//! `tests/it/issuer_census.rs` fails when a signing site in this crate
//! bypasses both.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use affinidi_vc::VerifiableCredential;
use serde_json::{Map, Value, json};
use vta_sdk::dids_attest::{AttestError, VerifiedAttestation, attest_payload, verify_attest_reply};
use vta_sdk::key_assurance::{KeyAssuranceLevel, read_declaration};
use vta_sdk::trust_task_proof::PurposeVmResolver;
use vti_common::error::AppError;

pub use vti_specs::vta::dids::attest::v0_1::ArtefactKind;

use super::signer::LocalSigner;
use crate::rooms::community::{HolderError, KeyHolder, SIGN_TIMEOUT};
use crate::server::AppState;

/// How long one DID resolution for a key assurance level may take.
const LEVEL_RESOLVE_TIMEOUT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------------------
// Reading an identity's level
// ---------------------------------------------------------------------------

/// What the issuance paths need beside the keys: each identity's key assurance
/// level, read once from its DID document and kept, and the resolver the VTA's
/// attestations are verified with.
///
/// Cheap to clone; every clone shares one cache. A level is cached only once it
/// has been read: a document that could not be read is asked for again at the
/// next issuance, and that issuance fails closed meanwhile.
#[derive(Clone, Default)]
pub struct IssuanceContext {
    inner: Arc<Inner>,
}

#[derive(Default)]
struct Inner {
    /// Every identity at this level, without reading a document — tests, which
    /// have none to read.
    fixed: Option<KeyAssuranceLevel>,
    /// Levels read so far, by DID. Never held across an await.
    levels: Mutex<HashMap<String, KeyAssuranceLevel>>,
    /// The resolver attestations are verified with, when not one built from
    /// the state's DID cache — tests, whose identities publish nowhere.
    attest_resolver: Option<Arc<dyn PurposeVmResolver>>,
}

impl std::fmt::Debug for IssuanceContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IssuanceContext")
            .field("fixed", &self.inner.fixed)
            .finish_non_exhaustive()
    }
}

impl IssuanceContext {
    /// Read each identity's level from its DID document (production).
    pub fn detect() -> Self {
        Self::default()
    }

    /// Treat every identity as being at `level`, reading no document. For
    /// tests, and for an offline command that has no resolver.
    pub fn fixed(level: KeyAssuranceLevel) -> Self {
        Self {
            inner: Arc::new(Inner {
                fixed: Some(level),
                ..Inner::default()
            }),
        }
    }

    /// [`Self::fixed`] at level 2, verifying the VTA's answers with
    /// `resolver`. For tests.
    pub fn fixed_with_resolver(
        level: KeyAssuranceLevel,
        resolver: Arc<dyn PurposeVmResolver>,
    ) -> Self {
        Self {
            inner: Arc::new(Inner {
                fixed: Some(level),
                attest_resolver: Some(resolver),
                ..Inner::default()
            }),
        }
    }

    /// Forget `did`'s level, so the next issuance reads its document again —
    /// after its level is raised.
    pub fn forget(&self, did: &str) {
        self.inner.levels.lock().expect("levels lock").remove(did);
    }

    /// `did`'s key assurance level, as its own DID document declares it
    /// (VTI-KEY-197). The declaration, not an established level: this is the
    /// identity deciding how to sign as itself, and a document that declares
    /// level 2 is one whose `attestation` keys the VTA holds, whatever a
    /// verifier will later establish of it (VTI-KEY-199). A `did:key` or
    /// `did:peer` is level 1: it binds one key and no roles.
    ///
    /// The document is read through the state's DID resolver — what every
    /// verifier reads — and, for this community's own DID, from the log it
    /// keeps locally when that fails. An error when neither answers: the
    /// caller fails closed.
    pub async fn level_of(&self, state: &AppState, did: &str) -> Result<KeyAssuranceLevel, String> {
        if let Some(level) = self.inner.fixed {
            return Ok(level);
        }
        if did.starts_with("did:key:") || did.starts_with("did:peer:") {
            return Ok(KeyAssuranceLevel::SingleKey);
        }
        if let Some(level) = self
            .inner
            .levels
            .lock()
            .expect("levels lock")
            .get(did)
            .copied()
        {
            return Ok(level);
        }
        let document = read_document(state, did).await?;
        let level = read_declaration(&document)
            .map_err(|e| format!("the DID document of {did} has an unreadable keyAssurance: {e}"))?
            .level;
        self.inner
            .levels
            .lock()
            .expect("levels lock")
            .insert(did.to_string(), level);
        Ok(level)
    }

    /// The resolver the VTA's attestations are verified with: the override,
    /// or one over the state's DID cache, which refreshes the identity's
    /// document before judging (`verify_attest_reply`).
    fn attest_resolver(&self, state: &AppState) -> Result<Arc<dyn PurposeVmResolver>, String> {
        if let Some(r) = &self.inner.attest_resolver {
            return Ok(r.clone());
        }
        let cache = state.did_resolver.clone().ok_or_else(|| {
            "this community has no DID resolver, so the VTA's attestations cannot be verified"
                .to_string()
        })?;
        Ok(Arc::new(
            vta_sdk::trust_task_proof::TrustTaskVmResolver::new(cache),
        ))
    }
}

/// `did`'s current DID document: resolved, or — for this community's own DID —
/// the last entry of the log it serves.
async fn read_document(state: &AppState, did: &str) -> Result<Value, String> {
    let mut why = String::from("no DID resolver is configured");
    if let Some(resolver) = state.did_resolver.as_ref() {
        match tokio::time::timeout(LEVEL_RESOLVE_TIMEOUT, resolver.resolve(did)).await {
            Ok(Ok(resolved)) => {
                return serde_json::to_value(&resolved.doc)
                    .map_err(|e| format!("the DID document of {did} does not serialise: {e}"));
            }
            Ok(Err(e)) => why = format!("{did} did not resolve: {e}"),
            Err(_) => why = format!("resolving {did} timed out"),
        }
    }
    let (own, data_dir) = {
        let config = state.config.read().await;
        (
            config.vtc_did.as_deref() == Some(did),
            config.store.data_dir.clone(),
        )
    };
    if own
        && let Some(label) = crate::routes::did_log::did_log_label(did)
        && let Ok(log) =
            tokio::fs::read_to_string(data_dir.join("did").join(format!("{label}.jsonl"))).await
        && let Some(document) = last_log_state(&log)
    {
        return Ok(document);
    }
    Err(format!(
        "the key assurance level of {did} could not be read from its DID document: {why}"
    ))
}

/// The document of a `did:webvh` log's last entry.
fn last_log_state(log: &str) -> Option<Value> {
    let line = log.lines().rev().find(|l| !l.trim().is_empty())?;
    let entry: Value = serde_json::from_str(line).ok()?;
    entry.get("state").filter(|s| s.is_object()).cloned()
}

// ---------------------------------------------------------------------------
// Asking the VTA
// ---------------------------------------------------------------------------

/// Why the VTA did not attest an artefact.
#[derive(Debug)]
pub enum AttestFailure {
    /// The VTA was not reached, or answered something unreadable.
    Unavailable(String),
    /// The VTA refused, with its own code and message.
    Refused { code: String, message: String },
    /// The VTA answered, and the answer is not the artefact asked for
    /// (`verify_attest_reply`). Never published.
    NotVerified(AttestError),
}

impl std::fmt::Display for AttestFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unavailable(m) => f.write_str(m),
            Self::Refused { code, message } => {
                write!(f, "the community's VTA refused to attest: {code} {message}")
            }
            Self::NotVerified(e) => write!(
                f,
                "the community's VTA answered an attestation that does not verify: {e}"
            ),
        }
    }
}

impl From<AttestFailure> for HolderError {
    fn from(f: AttestFailure) -> Self {
        match f {
            AttestFailure::Refused { code, message } => HolderError::Refused { code, message },
            other => HolderError::Unavailable(other.to_string()),
        }
    }
}

impl From<AttestFailure> for AppError {
    fn from(f: AttestFailure) -> Self {
        AppError::ServiceError {
            status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
            message: f.to_string(),
        }
    }
}

/// Have the VTA attest `document` as `did` (`vta/dids/attest/0.1`) and check
/// its answer. What comes back is published as returned: a verifier accepts the
/// proof set only whole (VTI-KEY-222).
///
/// One request; no retry. A caller whose work can wait (the status-list
/// publisher) owns its own schedule; an interactive one fails closed (D2).
pub async fn attest_via(
    holder: &KeyHolder,
    resolver: &dyn PurposeVmResolver,
    did: &str,
    kind: ArtefactKind,
    document: Map<String, Value>,
) -> Result<VerifiedAttestation, AttestFailure> {
    let payload = attest_payload(did, kind, document).map_err(AttestFailure::NotVerified)?;
    let request = serde_json::to_value(&payload)
        .map_err(|e| AttestFailure::Unavailable(format!("attest request: {e}")))?;
    let reply = holder
        .ask(vta_sdk::dids_attest::TYPE_URI, request, SIGN_TIMEOUT)
        .await
        .map_err(|e| match e {
            HolderError::Unavailable(m) => AttestFailure::Unavailable(m),
            HolderError::Refused { code, message } => AttestFailure::Refused { code, message },
        })?;
    verify_attest_reply(&payload, &reply, resolver)
        .await
        .map_err(AttestFailure::NotVerified)
}

// ---------------------------------------------------------------------------
// The community as issuer
// ---------------------------------------------------------------------------

/// How the community's attestation artefacts are signed.
#[derive(Clone)]
enum Route {
    /// Level 1: the community's local key.
    Local,
    /// Level 2 or 3: the VTA, through `vta/dids/attest`.
    Vta {
        holder: KeyHolder,
        resolver: Arc<dyn PurposeVmResolver>,
    },
}

/// The community as the issuer of what it signs as itself. Built per issuance
/// by [`Issuer::of`]; cheap.
#[derive(Clone)]
pub struct Issuer {
    signer: Arc<LocalSigner>,
    level: KeyAssuranceLevel,
    route: Route,
}

impl std::fmt::Debug for Issuer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issuer")
            .field("did", &self.signer.issuer_did())
            .field("level", &self.level)
            .finish_non_exhaustive()
    }
}

impl Issuer {
    /// The community's issuer: its local keys, and the route its level gives.
    ///
    /// Fails when the community has no key material, when its level cannot be
    /// read, or — at level 2 or 3 — when it has no link to its VTA or no way
    /// to verify the VTA's answers. Never degrades to local signing.
    pub async fn of(state: &AppState) -> Result<Self, AppError> {
        let signer = state
            .credential_signer
            .clone()
            .ok_or_else(|| AppError::Internal("credential signer not configured".into()))?;
        let did = signer.issuer_did().to_string();
        let level = state
            .issuance
            .level_of(state, &did)
            .await
            .map_err(unavailable)?;
        if level == KeyAssuranceLevel::SingleKey {
            return Ok(Self::local(signer));
        }
        let holder = state.community_rooms.key_holder().ok_or_else(|| {
            unavailable(format!(
                "{did} is at key assurance {level}: its credentials are signed by its VTA \
                 (VTI-KEY-111), and this community has no link to it — set `vta_did`, the \
                 community's signing key and `[messaging]`, and restart"
            ))
        })?;
        let resolver = state.issuance.attest_resolver(state).map_err(unavailable)?;
        Ok(Self::through_vta(signer, level, holder, resolver))
    }

    /// A level-1 issuer over `signer`. For tests, and for [`Self::of`].
    pub(crate) fn local(signer: Arc<LocalSigner>) -> Self {
        Self {
            signer,
            level: KeyAssuranceLevel::SingleKey,
            route: Route::Local,
        }
    }

    /// An issuer at `level` (2 or 3) whose attestation artefacts `holder`'s
    /// VTA signs, checked with `resolver`. For tests, and for [`Self::of`].
    pub(crate) fn through_vta(
        signer: Arc<LocalSigner>,
        level: KeyAssuranceLevel,
        holder: KeyHolder,
        resolver: Arc<dyn PurposeVmResolver>,
    ) -> Self {
        Self {
            signer,
            level,
            route: Route::Vta { holder, resolver },
        }
    }

    /// The community's DID: every credential's `issuer`.
    pub fn issuer_did(&self) -> &str {
        self.signer.issuer_did()
    }

    /// The `issuerScope` the community declares on its DTG credentials.
    pub fn issuer_scope(&self) -> dtg_credentials::IssuerScope {
        self.signer.issuer_scope()
    }

    /// The community's key assurance level.
    pub fn level(&self) -> KeyAssuranceLevel {
        self.level
    }

    /// The local keys, for what is not an attestation artefact (Trust Task
    /// documents, DIDComm, sign-in proofs: all operational, VTI-KEY-081).
    pub fn signer(&self) -> &Arc<LocalSigner> {
        &self.signer
    }

    /// Sign `doc`, an attestation artefact (VTI-KEY-080) — a credential, or a
    /// status list when `kind` says so — in place. Any `proof` it carries is
    /// dropped first: a proof never covers itself, and the VTA attests only an
    /// unsigned artefact.
    ///
    /// Level 1: the local key, the proof [`LocalSigner::sign_doc`] has always
    /// made. Level 2 or 3: `vta/dids/attest`, verified, the document replaced
    /// by the one the VTA returned.
    pub async fn attest(&self, kind: ArtefactKind, doc: &mut Value) -> Result<(), AppError> {
        match &self.route {
            Route::Local => self.signer.sign_doc(doc).await,
            Route::Vta { holder, resolver } => {
                let mut document = doc.as_object().cloned().ok_or_else(|| {
                    AppError::Internal("credential document is not a JSON object".into())
                })?;
                document.remove("proof");
                let verified =
                    attest_via(holder, resolver.as_ref(), self.issuer_did(), kind, document)
                        .await?;
                *doc = Value::Object(verified.into_document());
                Ok(())
            }
        }
    }

    /// [`Self::attest`] for a typed credential, returned as the JSON to
    /// publish. Level 1 signs the typed credential and serialises it, as the
    /// status list always has; level 2 returns the VTA's document as received,
    /// never re-serialised through the typed form.
    pub async fn attest_typed(
        &self,
        kind: ArtefactKind,
        mut vc: VerifiableCredential,
    ) -> Result<Value, AppError> {
        match &self.route {
            Route::Local => {
                self.signer.sign(&mut vc).await?;
                serde_json::to_value(&vc)
                    .map_err(|e| AppError::Internal(format!("credential serialise: {e}")))
            }
            Route::Vta { .. } => {
                let mut doc = serde_json::to_value(&vc)
                    .map_err(|e| AppError::Internal(format!("credential serialise: {e}")))?;
                self.attest(kind, &mut doc).await?;
                Ok(doc)
            }
        }
    }

    /// Sign `doc`, an invitation credential, in place. VTI-KEY-080 item 5
    /// excepts invitations and VTI-KEY-081 puts them on the `operational`
    /// key "whatever its form".
    ///
    /// Level 1: the one key, as before. Level 2 or 3: the `operational` key,
    /// with proof purpose `authentication` (VTI-KEY-106) — the only
    /// relationship that key is listed in. Never the VTA, which attests only
    /// what VTI-KEY-080 names.
    pub async fn sign_invitation(&self, doc: &mut Value) -> Result<(), AppError> {
        match self.route {
            Route::Local => self.signer.sign_doc(doc).await,
            Route::Vta { .. } => self.signer.sign_authentication_doc(doc).await,
        }
    }

    /// Sign an `auth/oob` step 1 or step 2 response for `assertionMethod`
    /// (sign-in contract C5), at level 1. At level 2 or 3 refused:
    /// VTI-KEY-087 forbids serving a version whose specification requires the
    /// response to verify under `assertionMethod`, and the versions that do
    /// not are not served yet.
    pub async fn sign_attested_response(&self, doc: &mut Value) -> Result<(), AppError> {
        match self.route {
            Route::Local => self.signer.sign_attested_response(doc).await,
            Route::Vta { .. } => Err(AppError::ServiceError {
                status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
                message: format!(
                    "{} is at key assurance {}: an auth/oob response signed for \
                     assertionMethod cannot be served (VTI-KEY-087)",
                    self.issuer_did(),
                    self.level
                ),
            }),
        }
    }

    /// Sign a new attempt at a pushed Trust Task document whose earlier attempt
    /// carried a proof for the signer's default purpose. Level 1: as it was
    /// signed. Level 2 or 3: a Trust Task document is operational
    /// (VTI-KEY-081), so the operational key, for `authentication`.
    pub async fn resign_pushed(&self, doc: &mut Value) -> Result<(), AppError> {
        match self.route {
            Route::Local => self.signer.sign_doc(doc).await,
            Route::Vta { .. } => self.signer.sign_operational_doc(doc).await,
        }
    }

    /// The key audit checkpoints are signed with, and the verification method
    /// they name. Checkpoints are operational material (VTI-KEY-081): at level
    /// 2 or 3 the `operational` key; at level 1 the one key, as before.
    /// `None` when that key is not Ed25519.
    pub fn checkpoint_key(&self) -> Option<(ed25519_dalek::SigningKey, String)> {
        checkpoint_key_at(&self.signer, self.level)
    }
}

/// The key audit checkpoints are signed with at `level`, and its method
/// (VTI-KEY-081): the one key at level 1, as before; the `operational` key
/// at level 2 or 3.
pub fn checkpoint_key_at(
    signer: &LocalSigner,
    level: KeyAssuranceLevel,
) -> Option<(ed25519_dalek::SigningKey, String)> {
    if level == KeyAssuranceLevel::SingleKey {
        signer
            .ed25519_signing_key()
            .map(|k| (k, signer.assertion_method_id().to_string()))
    } else {
        signer
            .authentication_ed25519_key()
            .map(|k| (k, signer.authentication_method_id().to_string()))
    }
}

/// The community's checkpoint key, by its level as its DID document declares
/// it. Needs no VTA: checkpoints are signed by the service process at every
/// level. `Ok(None)` when there is no Ed25519 key to sign with; an error when
/// the level cannot be read yet.
pub async fn community_checkpoint_key(
    state: &AppState,
) -> Result<Option<(ed25519_dalek::SigningKey, String)>, String> {
    let Some(signer) = state.credential_signer.clone() else {
        return Ok(None);
    };
    let level = state.issuance.level_of(state, signer.issuer_did()).await?;
    Ok(checkpoint_key_at(&signer, level))
}

fn unavailable(message: String) -> AppError {
    AppError::ServiceError {
        status: axum::http::StatusCode::SERVICE_UNAVAILABLE,
        message,
    }
}

// ---------------------------------------------------------------------------
// Identities whose key the VTA holds
// ---------------------------------------------------------------------------

/// Have the VTA sign `document` as `did`, whose signing key it holds under
/// `key_id`, by `did`'s level: `keys/sign-document` at level 1, as before;
/// `vta/dids/attest` at level 2 or 3, verified (VTI-KEY-110 — the
/// GeneralSigning gate refuses `keys/sign-document` for a level-2 attestation
/// key). Returns the signed document. `document` is a credential
/// (VTI-KEY-080): a group's authority, a member's group credential, a badge,
/// an event ticket.
pub async fn sign_held(
    state: &AppState,
    holder: &KeyHolder,
    did: &str,
    key_id: &str,
    document: Value,
) -> Result<Value, HolderError> {
    let level = state
        .issuance
        .level_of(state, did)
        .await
        .map_err(HolderError::Unavailable)?;
    if level == KeyAssuranceLevel::SingleKey {
        let answer = holder
            .ask(
                vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_1,
                json!({ "keyId": key_id, "document": document }),
                SIGN_TIMEOUT,
            )
            .await?;
        let signed: vta_sdk::protocols::key_management::sign_document::SignDocumentResponse =
            serde_json::from_value(answer).map_err(|e| {
                HolderError::Unavailable(format!(
                    "keys/sign-document answered a shape not its own: {e}"
                ))
            })?;
        return Ok(Value::Object(signed.document));
    }
    let resolver = state
        .issuance
        .attest_resolver(state)
        .map_err(HolderError::Unavailable)?;
    let mut document = match document {
        Value::Object(m) => m,
        _ => {
            return Err(HolderError::Unavailable(
                "the credential to sign is not a JSON object".into(),
            ));
        }
    };
    document.remove("proof");
    let verified = attest_via(
        holder,
        resolver.as_ref(),
        did,
        ArtefactKind::Credential,
        document,
    )
    .await?;
    Ok(Value::Object(verified.into_document()))
}

#[cfg(test)]
#[path = "issuer_tests.rs"]
pub(crate) mod tests;
