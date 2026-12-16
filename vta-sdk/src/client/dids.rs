//! Method-neutral DID client methods (`vta/dids/{list,methods/list}/0.1`,
//! `vta/dids/{get,resolve}/0.2` and, at a VTA without them, `0.1`):
//! what every identity a VTA holds is, whatever its method
//! (`docs/05-design-notes/did-management.md`).
//!
//! These answer *which identities* and *what is this one* once, for every
//! method. What an identity does — create, update, rotate, its log or key
//! event log, delete — stays with its method's own client methods
//! (`webvh.rs`, `webs.rs`).

use serde_json::{Value, json};
use vti_specs::vta::dids;

use super::VtaClient;
use crate::error::VtaError;
use crate::trust_tasks;

/// Round-trip timeout (seconds): reads only.
const DIDS_TT_TIMEOUT: u64 = 30;

/// Round-trip timeout (seconds) for a posture change, which mints keys and
/// may publish an entry.
const POSTURE_TT_TIMEOUT: u64 = 120;

/// What [`VtaClient::set_did_posture`] asks for
/// (`vta/dids/posture/set/1.0`, CONVENTIONS §21).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PostureRequest {
    pub did: String,
    /// `classical`, `hybrid` or `pq`.
    pub posture: String,
    /// The algorithm of a new attestation key (`mldsa44`, the default, or
    /// the draft `mldsa65` / `mldsa87`).
    pub attestation_key_type: Option<String>,
    /// Applied only at this version of the log (`previewStale` otherwise).
    pub expected_version_id: Option<String>,
    /// Ask for the preview only; nothing is held or published.
    pub dry_run: bool,
    /// Apply the plan previewed under this id.
    pub preview_id: Option<String>,
    pub reason: Option<String>,
}

impl PostureRequest {
    pub fn new(did: impl Into<String>, posture: impl Into<String>) -> Self {
        Self {
            did: did.into(),
            posture: posture.into(),
            attestation_key_type: None,
            expected_version_id: None,
            dry_run: false,
            preview_id: None,
            reason: None,
        }
    }

    fn payload(&self) -> Value {
        let mut p = json!({ "did": self.did, "posture": self.posture });
        let o = p.as_object_mut().expect("an object");
        if let Some(t) = &self.attestation_key_type {
            o.insert("attestationKeyType".into(), json!(t));
        }
        if let Some(v) = &self.expected_version_id {
            o.insert("expectedVersionId".into(), json!(v));
        }
        if self.dry_run {
            o.insert("dryRun".into(), json!(true));
        }
        if let Some(id) = &self.preview_id {
            o.insert("previewId".into(), json!(id));
        }
        if let Some(r) = &self.reason {
            o.insert("reason".into(), json!(r));
        }
        p
    }
}

/// The most pages [`VtaClient::list_dids`] reads before deciding the VTA is
/// misbehaving: a cursor that never ends must not spin a client. At the
/// maximum page size this is 25,000 identities.
const MAX_PAGES: usize = 50;

/// What [`VtaClient::list_dids`] is narrowed to. Every filter narrows.
#[derive(Debug, Clone, Default)]
pub struct DidListFilter {
    pub context_id: Option<String>,
    /// Method profile names: `webvh`, `scid:vh`, `webs`, `key`.
    pub methods: Option<Vec<String>>,
    pub server_id: Option<String>,
    /// `relationship`, `persona` or `service`.
    pub class: Option<String>,
    pub include_deactivated: bool,
}

impl DidListFilter {
    fn payload(&self, cursor: Option<&str>) -> Value {
        let mut p = json!({});
        let o = p.as_object_mut().expect("an object literal");
        if let Some(c) = &self.context_id {
            o.insert("contextId".into(), json!(c));
        }
        if let Some(m) = &self.methods {
            o.insert("methods".into(), json!(m));
        }
        if let Some(s) = &self.server_id {
            o.insert("serverId".into(), json!(s));
        }
        if let Some(c) = &self.class {
            o.insert("class".into(), json!(c));
        }
        if self.include_deactivated {
            o.insert("includeDeactivated".into(), json!(true));
        }
        if let Some(c) = cursor {
            o.insert("cursor".into(), json!(c));
        }
        p
    }
}

impl VtaClient {
    async fn dids_call<R: serde::de::DeserializeOwned>(
        &self,
        uri: &str,
        payload: Value,
    ) -> Result<R, VtaError> {
        let answer = self
            .dispatch_trust_task(uri, payload, DIDS_TT_TIMEOUT)
            .await?;
        serde_json::from_value(answer).map_err(|e| {
            VtaError::Protocol(format!("{uri} response does not match its schema: {e}"))
        })
    }

    /// [`Self::dids_call`] at `current`, or at `earlier` when the VTA does not
    /// serve `current`. Only for a pair whose request and answer are the same
    /// shape, `current` admitting more.
    async fn dids_call_or_earlier<R: serde::de::DeserializeOwned>(
        &self,
        current: &str,
        earlier: &str,
        payload: Value,
    ) -> Result<R, VtaError> {
        match self.dids_call(current, payload.clone()).await {
            Err(VtaError::UnsupportedTaskType { .. }) => self.dids_call(earlier, payload).await,
            other => other,
        }
    }

    /// `vta/dids/attest/0.1`: the VTA signs `document`, an unsigned W3C
    /// Verifiable Credentials 2.0 credential (or, for
    /// [`ArtefactKind::StatusList`](dids::attest::v0_1::ArtefactKind), a
    /// `BitstringStatusListCredential`) whose `issuer` is `did`, with every
    /// active `attestation` key of that key-role identity, and answers it with
    /// `proof` added and nothing else changed (VTI-VTA-009, VTI-KEY-103).
    ///
    /// The caller needs `sign-attestation` for `did` (Appendix C.2). Deliver
    /// or publish the returned `document` exactly as returned: a verifier
    /// accepts the proof set only whole (VTI-KEY-222).
    pub async fn attest(
        &self,
        did: &str,
        kind: dids::attest::v0_1::ArtefactKind,
        document: serde_json::Map<String, Value>,
    ) -> Result<dids::attest::v0_1::Response, VtaError> {
        let payload = crate::dids_attest::attest_payload(did, kind, document)
            .map_err(|e| VtaError::Validation(e.to_string()))?;
        self.dids_call(
            trust_tasks::TASK_VTA_DIDS_ATTEST_0_1,
            serde_json::to_value(payload)?,
        )
        .await
    }

    /// `vta/dids/posture/set/1.0`: preview (`dry_run`) or apply a key-role
    /// identity's cryptographic posture (CONVENTIONS §21). Applying holds
    /// for the preview's approval and the caller's step-up: such an answer
    /// is [`VtaError::NextStep`]; resubmit the same request once approved.
    pub async fn set_did_posture(
        &self,
        request: &PostureRequest,
    ) -> Result<dids::posture::set::v1_0::Response, VtaError> {
        let uri = trust_tasks::TASK_VTA_DIDS_POSTURE_SET_1_0;
        let answer = self
            .dispatch_trust_task(uri, request.payload(), POSTURE_TT_TIMEOUT)
            .await?;
        serde_json::from_value(answer).map_err(|e| {
            VtaError::Protocol(format!("{uri} response does not match its schema: {e}"))
        })
    }

    /// `vta/dids/list/0.1`, one page. A page carrying `nextCursor` is not the
    /// whole listing; [`Self::list_dids`] reads to the end.
    pub async fn list_dids_page(
        &self,
        filter: &DidListFilter,
        cursor: Option<&str>,
    ) -> Result<dids::list::v0_1::Response, VtaError> {
        self.dids_call(trust_tasks::TASK_VTA_DIDS_LIST_0_1, filter.payload(cursor))
            .await
    }

    /// `vta/dids/list/0.1`, read to the end: every identity the caller may
    /// see, whatever its method. Only an absent `nextCursor` ends it.
    pub async fn list_dids(
        &self,
        filter: &DidListFilter,
    ) -> Result<Vec<dids::list::v0_1::DidSummary>, VtaError> {
        let mut all = Vec::new();
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let page = self.list_dids_page(filter, cursor.as_deref()).await?;
            all.extend(page.dids);
            match page.next_cursor {
                Some(next) => cursor = Some(next.to_string()),
                None => return Ok(all),
            }
        }
        Err(VtaError::Protocol(format!(
            "vta/dids/list did not end after {MAX_PAGES} pages; refusing to return a partial list"
        )))
    }

    /// `vta/dids/get/0.2` — one identity's summary. `vta/dids/get:notFound`
    /// (as [`VtaError::Rejected`]) for one the VTA does not hold **or** the
    /// caller cannot see.
    ///
    /// 0.2 admits a `did` of up to 4,096 characters (an ML-DSA-65 or -87
    /// `did:key`); a VTA that does not serve it is asked 0.1, whose answer is
    /// the same shape.
    pub async fn get_did(&self, did: &str) -> Result<dids::get::v0_2::DidSummary, VtaError> {
        let r: dids::get::v0_2::Response = self
            .dids_call_or_earlier(
                trust_tasks::TASK_VTA_DIDS_GET_0_2,
                trust_tasks::TASK_VTA_DIDS_GET_0_1,
                json!({ "did": did }),
            )
            .await?;
        Ok(r.did)
    }

    /// `vta/dids/methods/list/0.1` — the DID methods the VTA holds, lists and
    /// will create now, and the tasks that serve each.
    pub async fn did_methods(
        &self,
    ) -> Result<Vec<dids::methods::list::v0_1::MethodInfo>, VtaError> {
        let r: dids::methods::list::v0_1::Response = self
            .dids_call(trust_tasks::TASK_VTA_DIDS_METHODS_LIST_0_1, json!({}))
            .await?;
        Ok(r.methods)
    }

    /// `vta/dids/resolve/0.2` — resolve **any** DID through this VTA, under its
    /// public-hosts-only egress policy, as the W3C DID Resolution result.
    /// 0.2 admits a `did` of up to 4,096 characters (an ML-DSA-65 or -87
    /// `did:key`); a VTA that does not serve it is asked 0.1, whose answer is
    /// the same shape.
    ///
    /// At most one of `version_time` (RFC 3339) and `version_id`; both is
    /// `vta/dids/resolve:invalidDid`. A refusal arrives as
    /// [`VtaError::Rejected`] carrying the specification's code;
    /// `resolutionFailed` says nothing about why and is **not** evidence that
    /// the DID does not exist.
    pub async fn resolve_did_via_vta(
        &self,
        did: &str,
        version_time: Option<&str>,
        version_id: Option<&str>,
    ) -> Result<dids::resolve::v0_2::Response, VtaError> {
        let mut payload = json!({ "did": did });
        if let Some(t) = version_time {
            payload["versionTime"] = json!(t);
        }
        if let Some(v) = version_id {
            payload["versionId"] = json!(v);
        }
        self.dids_call_or_earlier(
            trust_tasks::TASK_VTA_DIDS_RESOLVE_0_2,
            trust_tasks::TASK_VTA_DIDS_RESOLVE_0_1,
            payload,
        )
        .await
    }
}
