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

/// The typed acknowledgement of a held-key break (`vta/dids/_shared/0.6`
/// §22.5), carried by `upgrade/1.5`, `posture/set/1.1`,
/// `vta/webvh/dids/update/1.5` and `rotate-keys/1.1`.
pub(crate) const HOLDER_BREAK_MEMBER: &str = "acknowledgeHolderBreak";

/// `payload` for the version before §22: the typed acknowledgement, which its
/// closed schema refuses, moved to the interim
/// `ext["org.openvtc.holder-break"]` that VTA reads there.
pub(crate) fn holder_break_as_ext(mut payload: Value) -> Value {
    if let Some(o) = payload.as_object_mut()
        && let Some(ack) = o.remove(HOLDER_BREAK_MEMBER)
        && ack == Value::Bool(true)
    {
        let ext = o.entry("ext").or_insert_with(|| json!({}));
        if let Some(ext) = ext.as_object_mut() {
            ext.insert(
                "org.openvtc.holder-break".into(),
                json!({ "acknowledge": true }),
            );
        }
    }
    payload
}

impl VtaClient {
    /// Ask `newest`, a `vta/dids/_shared/0.6` §22 version, and `older`, the
    /// version it superseded, of a VTA that does not serve it
    /// (`unsupportedType` / `unsupportedVersion`: the VTA did nothing, so asking
    /// again is not a retry), the acknowledgement moved to the interim `ext`
    /// form `older` takes ([`holder_break_as_ext`]).
    pub(crate) async fn dispatch_held_keys(
        &self,
        newest: &str,
        older: &str,
        payload: Value,
        timeout: u64,
    ) -> Result<Value, VtaError> {
        match self
            .dispatch_trust_task(newest, payload.clone(), timeout)
            .await
        {
            Err(VtaError::UnsupportedTaskType { .. }) => {
                self.dispatch_trust_task(older, holder_break_as_ext(payload), timeout)
                    .await
            }
            other => other,
        }
    }
}

/// Round-trip timeout (seconds): reads only.
const DIDS_TT_TIMEOUT: u64 = 30;

/// Round-trip timeout (seconds) for a posture change, which mints keys and
/// may publish an entry. Long enough for a change to the VTA's own DID: that
/// ends the VTA's mediator session (VTI-KEY-125), and the answer, held by the
/// VTA, arrives once it has reconnected with its new keys — which the
/// mediator may hold off for its DID cache's lifetime (five minutes by
/// default).
const POSTURE_TT_TIMEOUT: u64 = OWN_KEY_CHANGE_TT_TIMEOUT;

/// Round-trip timeout (seconds) for a change that may replace the VTA's own
/// keys: the mediator's default DID cache lifetime (300 s) and a minute for
/// the VTA's reconnect.
pub(super) const OWN_KEY_CHANGE_TT_TIMEOUT: u64 = 360;

/// What [`VtaClient::set_did_posture`] asks for
/// (`vta/dids/posture/set/1.1`, or 1.0 of a VTA without it; CONVENTIONS §21).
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
    /// Apply the change although a holder of the identity's keys outside the
    /// VTA loses keys it uses (`acknowledgeHolderBreak`, `vta/dids/_shared/0.6`
    /// §22.5): audited by the VTA, and never honoured for its own transport.
    pub acknowledge_holder_break: bool,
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
            acknowledge_holder_break: false,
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
        if self.acknowledge_holder_break {
            o.insert(HOLDER_BREAK_MEMBER.into(), json!(true));
        }
        p
    }
}

/// What [`VtaClient::rotate_role_key`] asks for (`vta/dids/keys/rotate/1.6`):
/// replace the key of one role of a key-role identity.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RotateRoleRequest {
    pub did: String,
    /// `attestation`, `operational` or `messaging`.
    pub role: String,
    /// The new key's algorithm; the replaced key's when absent.
    pub key_type: Option<String>,
    /// The old key stays published until retired by request, rather than
    /// being retired by the VTA at the end of the overlap.
    pub keep_old_key: bool,
    /// Ask for the preview only; nothing is held, sent or published.
    pub dry_run: bool,
    /// Apply the plan previewed under this id.
    pub preview_id: Option<String>,
    pub reason: Option<String>,
}

impl RotateRoleRequest {
    pub fn new(did: impl Into<String>, role: impl Into<String>) -> Self {
        Self {
            did: did.into(),
            role: role.into(),
            key_type: None,
            keep_old_key: false,
            dry_run: false,
            preview_id: None,
            reason: None,
        }
    }

    fn payload(&self) -> Value {
        let mut p = json!({ "did": self.did, "role": self.role });
        if let Some(t) = &self.key_type {
            p["keyType"] = json!(t);
        }
        if self.keep_old_key {
            p["autoRetire"] = json!(false);
        }
        if self.dry_run {
            p["dryRun"] = json!(true);
        }
        if let Some(id) = &self.preview_id {
            p["previewId"] = json!(id);
        }
        if let Some(r) = &self.reason {
            p["reason"] = json!(r);
        }
        p
    }
}

/// What [`VtaClient::update_did`] asks for (`vta/dids/update/1.3`): a change to
/// the document of a key-role identity. Its keys have tasks of their own.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct UpdateDidRequest {
    pub did: String,
    /// The whole new document.
    pub document: Option<Value>,
    /// The method's own parameters, for a `did:webvh` such as
    /// `{ "ttlSeconds": 300 }`. A VTA refuses those it can't show in a preview.
    pub method_parameters: Option<Value>,
    /// Applied only at this version of the log.
    pub expected_version_id: Option<String>,
    pub label: Option<String>,
    pub reason: Option<String>,
    /// Ask for the preview only; nothing is published.
    pub dry_run: bool,
    /// Apply the plan previewed under this id.
    pub preview_id: Option<String>,
}

impl UpdateDidRequest {
    pub fn new(did: impl Into<String>) -> Self {
        Self {
            did: did.into(),
            document: None,
            method_parameters: None,
            expected_version_id: None,
            label: None,
            reason: None,
            dry_run: false,
            preview_id: None,
        }
    }

    fn payload(&self) -> Value {
        let text = |v: &Option<String>| v.as_ref().map(|v| json!(v));
        let mut p = json!({ "did": self.did });
        for (member, value) in [
            ("document", self.document.clone()),
            ("methodParameters", self.method_parameters.clone()),
            ("expectedVersionId", text(&self.expected_version_id)),
            ("label", text(&self.label)),
            ("reason", text(&self.reason)),
            ("previewId", text(&self.preview_id)),
            ("dryRun", self.dry_run.then_some(json!(true))),
        ] {
            if let Some(value) = value {
                p[member] = value;
            }
        }
        p
    }
}

/// Round-trip timeout (seconds) for a level raise, which mints a key for
/// every role and may publish an entry; as [`POSTURE_TT_TIMEOUT`], long
/// enough for the answer to a raise of the VTA's own identity.
const UPGRADE_TT_TIMEOUT: u64 = OWN_KEY_CHANGE_TT_TIMEOUT;

/// What [`VtaClient::upgrade_did`] asks for (`vta/dids/upgrade/1.5`, or 1.3
/// of a VTA without it; CONVENTIONS §3.5): raise an identity's key assurance
/// level in place.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct UpgradeRequest {
    pub did: String,
    /// The level to raise to. Only `2` is reachable without a recovery
    /// commitment; `3` needs one this request does not carry.
    pub to_level: u8,
    /// What becomes of every key the raise replaces: `keep` (from level 1
    /// only — the single key stays as the `operational` key), `retire` or
    /// `revoke`.
    pub previous_keys: String,
    /// RFC 3339; required with `previous_keys: revoke`, refused otherwise.
    pub compromised_since: Option<String>,
    /// Applied only at this version of the log (`versionConflict` otherwise).
    pub expected_version_id: Option<String>,
    /// Ask for the preview only; nothing is held or published.
    pub dry_run: bool,
    /// Apply the plan previewed under this id.
    pub preview_id: Option<String>,
    pub reason: Option<String>,
    /// Apply the raise although a holder of the identity's keys outside the
    /// VTA loses the level-1 keys it uses (`acknowledgeHolderBreak`,
    /// `vta/dids/_shared/0.6` §22.5): audited by the VTA, and never honoured
    /// for its own transport or with `previous_keys: revoke`.
    pub acknowledge_holder_break: bool,
    /// From level 1: the roles and algorithms to mint (`layout`, CONVENTIONS
    /// §4) — for example `operational` `[ed25519, mldsa65]` and `messaging`
    /// `[x25519, mlkem768x25519, mlkem1024]` for a hybrid post-quantum
    /// identity. It names `operational` and `messaging`, and never `update`
    /// or `authenticator`. `None` takes the VTA's default: one `attestation`
    /// and one `operational` key of the level-1 key's algorithm and one
    /// `x25519` `messaging` key. Sent as given to 1.5; a VTA answering only
    /// 1.3 refuses an algorithm 1.3 cannot name (`mlkem768x25519`).
    pub layout: Option<Vec<dids::upgrade::v1_5::RoleLayout>>,
}

impl UpgradeRequest {
    pub fn new(did: impl Into<String>, to_level: u8, previous_keys: impl Into<String>) -> Self {
        Self {
            did: did.into(),
            to_level,
            previous_keys: previous_keys.into(),
            compromised_since: None,
            expected_version_id: None,
            dry_run: false,
            preview_id: None,
            reason: None,
            acknowledge_holder_break: false,
            layout: None,
        }
    }

    /// Why a VTA that answers only `vta/dids/upgrade/1.3` cannot be sent this
    /// request: its layout names `mlkem768x25519`, an algorithm 1.3 cannot
    /// name (the X-Wing key-agreement key arrived with 1.5).
    fn refused_before_1_5(&self) -> Option<VtaError> {
        let xwing = self.layout.iter().flatten().any(|l| {
            l.algorithms
                .contains(&dids::upgrade::v1_5::KeyType::Mlkem768x25519)
        });
        xwing.then(|| {
            VtaError::Validation(
                "the layout names mlkem768x25519, and this VTA predates vta/dids/upgrade/1.5, \
                 the first version that can mint it; upgrade the VTA, or leave mlkem768x25519 \
                 out of the layout"
                    .into(),
            )
        })
    }

    fn payload(&self) -> Value {
        let mut p = json!({
            "did": self.did,
            "toLevel": self.to_level,
            "previousKeys": self.previous_keys,
        });
        let o = p.as_object_mut().expect("an object");
        if let Some(t) = &self.compromised_since {
            o.insert("compromisedSince".into(), json!(t));
        }
        if let Some(layout) = &self.layout {
            o.insert("layout".into(), json!(layout));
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
        if self.acknowledge_holder_break {
            o.insert(HOLDER_BREAK_MEMBER.into(), json!(true));
        }
        p
    }
}

/// The `vta/dids/list` response extension in which a VTA names the identities
/// of a page whose summary it cannot state — their document's `keyAssurance`
/// cannot be read — rather than failing the whole listing or guessing a level
/// (the `DidSummary` `level` is required, and is 1, 2 or 3).
pub const UNREADABLE_DIDS_EXT: &str = "org.openvtc.unreadable-dids";

/// An identity a VTA holds but whose summary it cannot state
/// ([`UNREADABLE_DIDS_EXT`]).
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "camelCase")]
#[non_exhaustive]
pub struct UnreadableDid {
    pub did: String,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_id: Option<String>,
    /// What could not be read.
    pub problem: String,
}

/// A whole `vta/dids/list` listing: every summary, and every identity whose
/// summary the VTA could not state.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct DidListing {
    pub dids: Vec<dids::list::v0_1::DidSummary>,
    pub unreadable: Vec<UnreadableDid>,
}

/// The identities a page's extension names as unreadable. A member that is
/// not the expected shape is ignored: an extension never fails a listing.
fn unreadable_of(ext: Option<&dids::list::v0_1::Ext>) -> Vec<UnreadableDid> {
    ext.and_then(|e| serde_json::to_value(e).ok())
        .and_then(|v| v.get(UNREADABLE_DIDS_EXT).cloned())
        .and_then(|v| serde_json::from_value(v).ok())
        .unwrap_or_default()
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

    /// [`Self::dids_call`] at the first of `versions` (newest first) the VTA
    /// serves: each one it answers `unsupportedType` is followed by the next.
    /// The last version's answer, whatever it is, is returned. Only for
    /// versions whose request and answer are the same shape, each newer one
    /// admitting more.
    async fn dids_call_newest<R: serde::de::DeserializeOwned>(
        &self,
        versions: &[&str],
        payload: Value,
    ) -> Result<R, VtaError> {
        let (last, newer) = versions
            .split_last()
            .ok_or_else(|| VtaError::Validation("no task version to send".into()))?;
        for uri in newer {
            match self.dids_call(uri, payload.clone()).await {
                Err(VtaError::UnsupportedTaskType { .. }) => continue,
                other => return other,
            }
        }
        self.dids_call(last, payload).await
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

    /// `vta/dids/posture/set/1.1` (1.0 of a VTA without it): preview
    /// (`dry_run`) or apply a key-role identity's cryptographic posture
    /// (CONVENTIONS §21). Applying holds for the preview's approval and the
    /// caller's step-up: such an answer is [`VtaError::NextStep`]; resubmit
    /// the same request once approved. 1.1's response is 1.0's.
    pub async fn set_did_posture(
        &self,
        request: &PostureRequest,
    ) -> Result<dids::posture::set::v1_1::Response, VtaError> {
        let uri = trust_tasks::TASK_VTA_DIDS_POSTURE_SET_1_1;
        let answer = self
            .dispatch_held_keys(
                uri,
                trust_tasks::TASK_VTA_DIDS_POSTURE_SET_1_0,
                request.payload(),
                POSTURE_TT_TIMEOUT,
            )
            .await?;
        serde_json::from_value(answer).map_err(|e| {
            VtaError::Protocol(format!("{uri} response does not match its schema: {e}"))
        })
    }

    /// `vta/dids/upgrade/1.5` (1.3 of a VTA without it): preview
    /// (`dry_run`) or apply a raise of an identity's key assurance level — a
    /// single-key (level-1) identity to a key-role identity at level 2
    /// (CONVENTIONS §3.5). Applying holds for the preview's approval and the
    /// caller's step-up: such an answer is [`VtaError::NextStep`]; resubmit
    /// the same request once approved.
    ///
    /// The answer is returned as JSON, read against 1.5's response, which
    /// admits 1.3's.
    ///
    /// A `layout` naming `mlkem768x25519`, which 1.3 cannot name, is refused
    /// here rather than sent to a VTA that answers only 1.3.
    pub async fn upgrade_did(&self, request: &UpgradeRequest) -> Result<Value, VtaError> {
        let uri = trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5;
        let payload = request.payload();
        let answer = match self
            .dispatch_trust_task(uri, payload.clone(), UPGRADE_TT_TIMEOUT)
            .await
        {
            Err(VtaError::UnsupportedTaskType { .. }) => {
                if let Some(e) = request.refused_before_1_5() {
                    return Err(e);
                }
                self.dispatch_trust_task(
                    trust_tasks::TASK_VTA_DIDS_UPGRADE_1_3,
                    holder_break_as_ext(payload),
                    UPGRADE_TT_TIMEOUT,
                )
                .await
            }
            other => other,
        }?;
        let checked = serde_json::from_value::<dids::upgrade::v1_5::Response>(answer)
            .and_then(serde_json::to_value);
        checked.map_err(|e| {
            VtaError::Protocol(format!("{uri} response does not match its schema: {e}"))
        })
    }

    /// `vta/dids/keys/rotate/1.6`: preview (`dry_run`) or apply the rotation of
    /// one role's key. Applying holds for the preview's approval and the
    /// caller's step-up, as [`Self::upgrade_did`] does.
    ///
    /// Where a service holds the role's keys, the applied answer is
    /// `waitingForHolder`: the service is given the new key first, and `change`
    /// is what [`Self::list_key_changes_v0_3`] follows.
    pub async fn rotate_role_key(&self, request: &RotateRoleRequest) -> Result<Value, VtaError> {
        let uri = trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_6;
        let answer = self
            .dispatch_trust_task(uri, request.payload(), OWN_KEY_CHANGE_TT_TIMEOUT)
            .await?;
        serde_json::from_value::<dids::keys::rotate::v1_6::Response>(answer)
            .and_then(serde_json::to_value)
            .map_err(|e| {
                VtaError::Protocol(format!("{uri} response does not match its schema: {e}"))
            })
    }

    /// `vta/dids/update/1.3`, or 1.2 at a VTA without it: change the document
    /// of a key-role identity. Ask with `dry_run`, show the preview, then send
    /// the same request with its `previewId`. The VTA holds that for a step-up
    /// ([`VtaError::NextStep`]) and publishes it once it is approved.
    pub async fn update_did(&self, request: &UpdateDidRequest) -> Result<Value, VtaError> {
        let newest = trust_tasks::TASK_VTA_DIDS_UPDATE_1_3;
        let send =
            |uri| self.dispatch_trust_task(uri, request.payload(), OWN_KEY_CHANGE_TT_TIMEOUT);
        let answer = match send(newest).await {
            Err(VtaError::UnsupportedTaskType { .. }) => {
                send(trust_tasks::TASK_VTA_DIDS_UPDATE_1_2).await?
            }
            answer => answer?,
        };
        // The newest version this repository's VTA serves; 1.4 is published only.
        #[allow(deprecated)]
        let answer = serde_json::from_value::<dids::update::v1_3::Response>(answer);
        answer.and_then(serde_json::to_value).map_err(|e| {
            VtaError::Protocol(format!("vta/dids/update response does not decode: {e}"))
        })
    }

    /// `vta/dids/changes/list/0.1`, one page: the key changes that wait for a
    /// service, in the contexts the caller administers. Without a revocation
    /// that nobody answered, which [`Self::list_key_changes_v0_3`] has.
    #[allow(deprecated)] // What a VTA before 0.3 serves, and callers use.
    pub async fn list_key_changes(
        &self,
        request: &dids::changes::list::v0_1::Payload,
    ) -> Result<dids::changes::list::v0_1::Response, VtaError> {
        self.dids_call(
            trust_tasks::TASK_VTA_DIDS_CHANGES_LIST_0_1,
            serde_json::to_value(request)?,
        )
        .await
    }

    /// `vta/dids/changes/advance/0.1`: the caller's word, in place of a
    /// service's answer, that it did what the change waits for. Always held
    /// for a step-up bound to `request` itself.
    #[allow(deprecated)] // What a VTA before 0.3 serves, and callers use.
    pub async fn advance_key_change(
        &self,
        request: &dids::changes::advance::v0_1::Payload,
    ) -> Result<dids::changes::advance::v0_1::Response, VtaError> {
        self.dids_call(
            trust_tasks::TASK_VTA_DIDS_CHANGES_ADVANCE_0_1,
            serde_json::to_value(request)?,
        )
        .await
    }

    /// `vta/dids/changes/list/0.3`, or 0.1 of a VTA without it, one page: the
    /// key changes that wait for a service, in the contexts the caller
    /// administers. 0.1 leaves out a revocation that nobody answered.
    #[allow(deprecated)] // 0.4 adds what a holder declined, which no VTA records yet.
    pub async fn list_key_changes_v0_3(
        &self,
        request: &dids::changes::list::v0_3::Payload,
    ) -> Result<dids::changes::list::v0_3::Response, VtaError> {
        self.dids_call_newest(
            &[
                trust_tasks::TASK_VTA_DIDS_CHANGES_LIST_0_3,
                trust_tasks::TASK_VTA_DIDS_CHANGES_LIST_0_1,
            ],
            serde_json::to_value(request)?,
        )
        .await
    }

    /// `vta/dids/changes/advance/0.3`, or 0.1 of a VTA without it: the
    /// caller's word, in place of a service's answer, that it did what the
    /// change waits for. Always held for a step-up bound to `request` itself and
    /// to the version the VTA serves.
    pub async fn advance_key_change_v0_3(
        &self,
        request: &dids::changes::advance::v0_3::Payload,
    ) -> Result<dids::changes::advance::v0_3::Response, VtaError> {
        self.dids_call_newest(
            &[
                trust_tasks::TASK_VTA_DIDS_CHANGES_ADVANCE_0_3,
                trust_tasks::TASK_VTA_DIDS_CHANGES_ADVANCE_0_1,
            ],
            serde_json::to_value(request)?,
        )
        .await
    }

    /// `vta/dids/changes/abort/0.1`: end a change nothing of which is
    /// published; its new keys are destroyed.
    pub async fn abort_key_change(
        &self,
        request: &dids::changes::abort::v0_1::Payload,
    ) -> Result<dids::changes::abort::v0_1::Response, VtaError> {
        self.dids_call(
            trust_tasks::TASK_VTA_DIDS_CHANGES_ABORT_0_1,
            serde_json::to_value(request)?,
        )
        .await
    }

    /// Answer an inline step-up as this client's own DID: send
    /// `auth/step-up/approve-response/0.7` approving the step-up that
    /// `approve_request` (a [`NextStep::approve_request`](crate::next_step::NextStep)
    /// hint, an `approve-request/0.6` payload) asks for, with `didSigned`
    /// evidence — the document's own proof, which this client's identity makes
    /// for `assertionMethod`.
    ///
    /// Refused, before anything is sent, when the hint fails its schema, when
    /// its `subject` is not this client's DID, or when it does not accept
    /// `didSigned` (an identity with a passkey approves with the passkey). The
    /// caller is responsible for having shown the human what is approved, and
    /// for checking `boundTo` names the plan it showed. Answers the response
    /// payload once the VTA has `recorded` the approval; an answer it
    /// `rejected` (a lapsed or replaced plan) is an error.
    pub async fn approve_step_up(&self, approve_request: &Value) -> Result<Value, VtaError> {
        use vti_specs::auth::step_up::approve_request::v0_6 as approve_request_spec;
        // 0.6 is superseded by 0.7; it is still what the VTA's DID step-up
        // hint carries, and this reads that hint.
        #[allow(deprecated)]
        crate::schema_cache::check_payload::<approve_request_spec::Payload>(approve_request)
            .map_err(|e| {
                VtaError::Protocol(format!(
                    "the step-up request does not match auth/step-up/approve-request/0.6: {e}"
                ))
            })?;
        let subject = approve_request["subject"].as_str().unwrap_or_default();
        let me = self.signer_did().ok_or_else(|| {
            VtaError::Validation("this client has no DID to approve a step-up as".into())
        })?;
        if subject != me {
            return Err(VtaError::Validation(format!(
                "the step-up asks {subject} to approve, not this client ({me})"
            )));
        }
        let did_signed = approve_request["accepts"]
            .as_array()
            .is_some_and(|a| a.iter().any(|v| v == "didSigned"));
        if !did_signed {
            return Err(VtaError::Validation(format!(
                "the step-up does not accept a DID-signed approval: {subject} has a passkey, so \
                 approve it with the passkey"
            )));
        }
        let mut payload = json!({
            "subject": subject,
            "challenge": approve_request["challenge"],
            "decision": "approved",
        });
        if let Some(session) = approve_request.get("sessionId") {
            payload["sessionId"] = session.clone();
        }
        let uri = trust_tasks::TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_7;
        let answer = self
            .dispatch_trust_task(uri, payload, DIDS_TT_TIMEOUT)
            .await?;
        match answer["status"].as_str() {
            Some("recorded") => Ok(answer),
            other => Err(VtaError::Protocol(format!(
                "the VTA did not record the approval (status {}): the change it was bound to \
                 has lapsed, been replaced or been answered already",
                other.unwrap_or("absent")
            ))),
        }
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
    ///
    /// An identity the VTA could not summarise is left out; use
    /// [`Self::list_dids_report`] to see those too.
    pub async fn list_dids(
        &self,
        filter: &DidListFilter,
    ) -> Result<Vec<dids::list::v0_1::DidSummary>, VtaError> {
        Ok(self.list_dids_report(filter).await?.dids)
    }

    /// [`Self::list_dids`], with the identities the VTA holds but could not
    /// summarise ([`UNREADABLE_DIDS_EXT`]).
    pub async fn list_dids_report(&self, filter: &DidListFilter) -> Result<DidListing, VtaError> {
        let mut all = DidListing {
            dids: Vec::new(),
            unreadable: Vec::new(),
        };
        let mut cursor: Option<String> = None;
        for _ in 0..MAX_PAGES {
            let page = self.list_dids_page(filter, cursor.as_deref()).await?;
            all.unreadable.extend(unreadable_of(page.ext.as_ref()));
            all.dids.extend(page.dids);
            match page.next_cursor {
                Some(next) => cursor = Some(next.to_string()),
                None => return Ok(all),
            }
        }
        Err(VtaError::Protocol(format!(
            "vta/dids/list did not end after {MAX_PAGES} pages; refusing to return a partial list"
        )))
    }

    /// `vta/dids/get/0.3` — one identity's summary. `vta/dids/get:notFound`
    /// (as [`VtaError::Rejected`]) for one the VTA does not hold **or** the
    /// caller cannot see.
    ///
    /// 0.3 admits a `did` of up to 8,192 characters (a post-quantum
    /// `did:peer:2`, trust-tasks-tf #1648); a VTA that does not serve it is
    /// asked 0.2 (4,096), then 0.1 (2,048), whose answers are the same shape.
    pub async fn get_did(&self, did: &str) -> Result<dids::get::v0_3::DidSummary, VtaError> {
        let r: dids::get::v0_3::Response = self
            .dids_call_newest(
                &[
                    trust_tasks::TASK_VTA_DIDS_GET_0_3,
                    trust_tasks::TASK_VTA_DIDS_GET_0_2,
                    trust_tasks::TASK_VTA_DIDS_GET_0_1,
                ],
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

    /// `vta/dids/resolve/0.3` — resolve **any** DID through this VTA, under its
    /// public-hosts-only egress policy, as the W3C DID Resolution result.
    /// 0.3 admits a `did` of up to 8,192 characters (a post-quantum
    /// `did:peer:2`, trust-tasks-tf #1648); a VTA that does not serve it is
    /// asked 0.2 (4,096), then 0.1 (2,048), whose answers are the same shape.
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
    ) -> Result<dids::resolve::v0_3::Response, VtaError> {
        let mut payload = json!({ "did": did });
        if let Some(t) = version_time {
            payload["versionTime"] = json!(t);
        }
        if let Some(v) = version_id {
            payload["versionId"] = json!(v);
        }
        self.dids_call_newest(
            &[
                trust_tasks::TASK_VTA_DIDS_RESOLVE_0_3,
                trust_tasks::TASK_VTA_DIDS_RESOLVE_0_2,
                trust_tasks::TASK_VTA_DIDS_RESOLVE_0_1,
            ],
            payload,
        )
        .await
    }
}

#[cfg(all(test, feature = "test-loopback", feature = "client"))]
mod upgrade_tests {
    use crate::client::loopback::RecordingSink;
    use std::sync::Arc;

    use super::UpgradeRequest;

    /// The producer side of `vta/dids/upgrade/1.5` (`pnm did-mgmt dids
    /// upgrade`): the URI, the required members, and the preview / apply
    /// members only when set.
    #[tokio::test]
    async fn an_upgrade_sends_its_level_and_previous_keys_under_1_5() {
        let sink = Arc::new(RecordingSink::new());
        let client = crate::client::VtaClient::loopback(sink.clone());

        let mut request = UpgradeRequest::new("did:webvh:scid:h.example", 2, "keep");
        request.dry_run = true;
        let _ = client.upgrade_did(&request).await;
        let (uri, payload) = sink.recorded().pop().expect("one task was dispatched");
        assert_eq!(uri, crate::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5);
        assert_eq!(payload["did"], "did:webvh:scid:h.example");
        assert_eq!(payload["toLevel"], 2, "an integer, as the schema's enum");
        assert_eq!(payload["previousKeys"], "keep");
        assert_eq!(payload["dryRun"], true);
        for absent in [
            "previewId",
            "compromisedSince",
            "reason",
            "expectedVersionId",
            "acknowledgeHolderBreak",
            "layout",
        ] {
            assert!(payload.get(absent).is_none(), "{absent}: {payload}");
        }

        let mut request = UpgradeRequest::new("did:webvh:scid:h.example", 2, "revoke");
        request.compromised_since = Some("2026-12-01T00:00:00Z".into());
        request.preview_id = Some("p".repeat(16));
        request.reason = Some("key-role split".into());
        request.acknowledge_holder_break = true;
        let _ = client.upgrade_did(&request).await;
        let (_, payload) = sink.recorded().pop().expect("dispatched");
        assert_eq!(payload["acknowledgeHolderBreak"], true);
        assert_eq!(payload["compromisedSince"], "2026-12-01T00:00:00Z");
        assert_eq!(payload["previewId"], "p".repeat(16));
        assert_eq!(payload["reason"], "key-role split");
        assert!(
            payload.get("dryRun").is_none(),
            "an apply omits dryRun: {payload}"
        );

        // Both read as the version's generated payload type, which holds the
        // schema's enums (`toLevel`, `previousKeys`).
        for (_, p) in sink.recorded() {
            let parsed = serde_json::from_value::<vti_specs::vta::dids::upgrade::v1_5::Payload>(p);
            parsed.expect("the payload is a valid upgrade/1.5 payload");
        }
    }

    /// A raise with a layout and the acknowledgement — a held service DID
    /// (the did-hosting service's) raised to hybrid post-quantum keys: the
    /// layout goes out as 1.5's `layout`, role by role and in order, beside
    /// `acknowledgeHolderBreak`, and reads as 1.5's payload.
    #[tokio::test]
    async fn an_upgrade_sends_its_layout_beside_the_acknowledgement() {
        use vti_specs::vta::dids::upgrade::v1_5::RoleLayout;
        let sink = Arc::new(RecordingSink::new());
        let client = crate::client::VtaClient::loopback(sink.clone());

        let layout: Vec<RoleLayout> = serde_json::from_value(serde_json::json!([
            { "role": "operational", "algorithms": ["ed25519", "mldsa65"] },
            { "role": "messaging", "algorithms": ["x25519", "mlkem768x25519", "mlkem1024"] },
        ]))
        .unwrap();
        let mut request = UpgradeRequest::new("did:webvh:scid:h.example", 2, "keep");
        request.layout = Some(layout);
        request.acknowledge_holder_break = true;
        request.dry_run = true;
        let _ = client.upgrade_did(&request).await;
        let (uri, payload) = sink.recorded().pop().expect("one task was dispatched");
        assert_eq!(uri, crate::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5);
        assert_eq!(payload["acknowledgeHolderBreak"], true);
        assert_eq!(
            payload["layout"],
            serde_json::json!([
                { "role": "operational", "algorithms": ["ed25519", "mldsa65"] },
                { "role": "messaging", "algorithms": ["x25519", "mlkem768x25519", "mlkem1024"] },
            ]),
            "{payload}"
        );
        serde_json::from_value::<vti_specs::vta::dids::upgrade::v1_5::Payload>(payload)
            .expect("the payload is a valid upgrade/1.5 payload");
    }

    /// A sink standing in for a VTA from before `vta/dids/_shared/0.6` §22:
    /// it does not serve the newest versions.
    struct BeforeSection22(crate::client::loopback::RecordingSink);

    impl crate::client::loopback::LoopbackSink for BeforeSection22 {
        fn dispatch(
            &self,
            type_uri: &str,
            payload: &serde_json::Value,
        ) -> Result<serde_json::Value, crate::error::VtaError> {
            let _ = self.0.dispatch(type_uri, payload);
            if type_uri == crate::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5
                || type_uri == crate::trust_tasks::TASK_VTA_DIDS_POSTURE_SET_1_1
                || type_uri == crate::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_5
                || type_uri == crate::trust_tasks::TASK_WEBVH_DIDS_ROTATE_KEYS_1_1
            {
                return Err(crate::error::VtaError::UnsupportedTaskType {
                    type_uri: type_uri.to_string(),
                    served_versions: Vec::new(),
                });
            }
            Ok(serde_json::Value::Null)
        }
    }

    /// A layout on the fallback path: a VTA answering only
    /// `vta/dids/upgrade/1.3` is sent a layout 1.3 can name, and refused, before
    /// anything is sent, one naming `mlkem768x25519` (1.5's), with a message
    /// saying the VTA predates 1.5.
    #[tokio::test]
    #[allow(deprecated)] // 1.3 is superseded by 1.5; it is the fallback read here.
    async fn a_layout_on_the_fallback_path_is_sent_only_when_1_3_can_name_it() {
        use vti_specs::vta::dids::upgrade::v1_5::RoleLayout;
        let sink = Arc::new(BeforeSection22(RecordingSink::new()));
        let client = crate::client::VtaClient::loopback(sink.clone());
        let layout = |messaging: &[&str]| -> Vec<RoleLayout> {
            serde_json::from_value(serde_json::json!([
                { "role": "operational", "algorithms": ["ed25519", "mldsa65"] },
                { "role": "messaging", "algorithms": messaging },
            ]))
            .unwrap()
        };

        let mut request = UpgradeRequest::new("did:webvh:scid:h.example", 2, "keep");
        request.layout = Some(layout(&["x25519", "mlkem1024"]));
        request.dry_run = true;
        let _ = client.upgrade_did(&request).await;
        let (uri, payload) = sink.0.recorded().pop().expect("the fallback was sent");
        assert_eq!(uri, crate::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_3);
        assert_eq!(
            payload["layout"][1]["algorithms"],
            serde_json::json!(["x25519", "mlkem1024"])
        );
        serde_json::from_value::<vti_specs::vta::dids::upgrade::v1_3::Payload>(payload)
            .expect("the fallback payload is a valid upgrade/1.3 payload");

        let before = sink.0.recorded().len();
        request.layout = Some(layout(&["x25519", "mlkem768x25519"]));
        let e = client.upgrade_did(&request).await.unwrap_err();
        let crate::error::VtaError::Validation(message) = &e else {
            panic!("not a validation refusal: {e}");
        };
        assert!(
            message.contains("predates vta/dids/upgrade/1.5"),
            "{message}"
        );
        let sent: Vec<String> = sink.0.recorded()[before..]
            .iter()
            .map(|(uri, _)| uri.clone())
            .collect();
        assert_eq!(
            sent,
            [crate::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5],
            "only 1.5 was asked; nothing reached the 1.3 VTA"
        );
    }

    /// A VTA without the §22 versions is asked the version before, the
    /// acknowledgement moved to the interim `ext` form that version takes
    /// (its closed schema refuses the typed member).
    #[tokio::test]
    async fn an_older_vta_is_asked_the_version_before_with_the_ext_acknowledgement() {
        let sink = Arc::new(BeforeSection22(RecordingSink::new()));
        let client = crate::client::VtaClient::loopback(sink.clone());

        let mut request = UpgradeRequest::new("did:webvh:scid:h.example", 2, "keep");
        request.acknowledge_holder_break = true;
        let _ = client.upgrade_did(&request).await;
        let mut posture = super::PostureRequest::new("did:webvh:scid:h.example", "classical");
        posture.acknowledge_holder_break = true;
        let _ = client.set_did_posture(&posture).await;
        let did = "did:webvh:scid:h.example";
        let update = crate::protocols::did_management::update::UpdateDidWebvhBody {
            scid_also_known_as: Some(true),
            acknowledge_holder_break: Some(true),
            ..Default::default()
        };
        let _ = client.update_did_webvh_by_did(did, update).await;
        let rotate = crate::protocols::did_management::update::RotateDidWebvhKeysBody {
            acknowledge_holder_break: Some(true),
            ..Default::default()
        };
        let _ = client.rotate_did_webvh_keys_by_did(did, rotate).await;

        let seen = sink.0.recorded();
        let uris: Vec<&str> = seen.iter().map(|(u, _)| u.as_str()).collect();
        assert_eq!(
            uris,
            [
                crate::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_5,
                crate::trust_tasks::TASK_VTA_DIDS_UPGRADE_1_3,
                crate::trust_tasks::TASK_VTA_DIDS_POSTURE_SET_1_1,
                crate::trust_tasks::TASK_VTA_DIDS_POSTURE_SET_1_0,
                crate::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_5,
                crate::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_1,
                crate::trust_tasks::TASK_WEBVH_DIDS_ROTATE_KEYS_1_1,
                crate::trust_tasks::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0,
            ]
        );
        for (i, (_, payload)) in seen.iter().enumerate() {
            if i % 2 == 0 {
                assert_eq!(payload["acknowledgeHolderBreak"], true, "{payload}");
                assert!(payload.get("ext").is_none(), "{payload}");
            } else {
                assert!(payload.get("acknowledgeHolderBreak").is_none(), "{payload}");
                assert_eq!(
                    payload["ext"]["org.openvtc.holder-break"]["acknowledge"], true,
                    "{payload}"
                );
            }
        }
        #[allow(deprecated)] // the versions a VTA before §22 serves
        {
            serde_json::from_value::<vti_specs::vta::dids::upgrade::v1_3::Payload>(
                seen[1].1.clone(),
            )
            .expect("a valid upgrade/1.3 payload");
            serde_json::from_value::<vti_specs::vta::dids::posture::set::v1_0::Payload>(
                seen[3].1.clone(),
            )
            .expect("a valid posture/set/1.0 payload");
        }
    }
}

#[cfg(all(test, feature = "test-loopback", feature = "client"))]
mod step_up_tests {
    use crate::client::loopback::RecordingSink;
    use serde_json::{Value, json};
    use std::sync::Arc;

    const ME: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";

    fn as_me(sink: Arc<RecordingSink>) -> crate::client::VtaClient {
        crate::client::VtaClient::loopback(sink).with_identity(crate::client::ClientIdentity {
            client_did: ME.into(),
            private_key_multibase: String::new(),
            vta_did: "did:key:z6MkVta".into(),
            verification_method: None,
            ml_dsa_65: None,
        })
    }

    /// What `dids_step_up::hold_for_step_up` puts in its next step's hint.
    fn hint(subject: &str, accepts: &[&str]) -> Value {
        json!({
            "subject": subject,
            "challenge": "c".repeat(32),
            "boundTo": "b".repeat(43),
            "reason": "Raise did:webvh:x to key assurance level 2",
            "targetAcr": "aal2",
            "accepts": accepts,
            "webauthn": { "challenge": "c".repeat(32), "userVerification": "required" },
            "ttlSeconds": 300,
        })
    }

    /// The answer echoes subject and challenge, approves, carries nothing
    /// else, and is a valid approve-response/0.7 payload.
    #[tokio::test]
    async fn a_did_signed_approval_answers_the_hint() {
        let sink = Arc::new(RecordingSink::replying_with(
            json!({ "status": "recorded", "boundTo": "b".repeat(43) }),
        ));
        let client = as_me(sink.clone());
        client
            .approve_step_up(&hint(ME, &["didSigned", "webauthn"]))
            .await
            .expect("recorded");
        let (uri, payload) = sink.recorded().pop().expect("one task was dispatched");
        assert_eq!(
            uri,
            crate::trust_tasks::TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_7
        );
        assert_eq!(
            payload,
            json!({ "subject": ME, "challenge": "c".repeat(32), "decision": "approved" })
        );
        crate::schema_cache::check_payload::<
            vti_specs::auth::step_up::approve_response::v0_7::Payload,
        >(&payload)
        .expect("a valid approve-response/0.7 payload");
    }

    /// Nothing is sent for a hint that is not ours, accepts only a passkey,
    /// or fails its schema; and an answer the VTA did not record is an error.
    #[tokio::test]
    async fn an_approval_is_refused_before_sending_when_it_cannot_count() {
        let sink = Arc::new(RecordingSink::replying_with(
            json!({ "status": "recorded" }),
        ));
        let client = as_me(sink.clone());
        let mut malformed = hint(ME, &["didSigned"]);
        malformed["challenge"] = json!("short");
        for bad in [
            hint("did:key:z6MkSomeoneElse", &["didSigned", "webauthn"]),
            hint(ME, &["webauthn"]),
            malformed,
        ] {
            assert!(client.approve_step_up(&bad).await.is_err(), "{bad}");
        }
        assert!(sink.recorded().is_empty(), "nothing is sent");

        let sink = Arc::new(RecordingSink::replying_with(
            json!({ "status": "rejected" }),
        ));
        let client = as_me(sink.clone());
        assert!(
            client
                .approve_step_up(&hint(ME, &["didSigned"]))
                .await
                .is_err()
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A page naming an identity the VTA could not summarise conforms to the
    /// pinned response, and the client reads the identity out of the
    /// extension; a page without it, or with a malformed one, names none.
    #[test]
    fn the_unreadable_extension_is_read_and_never_fails_a_page() {
        let page: dids::list::v0_1::Response = serde_json::from_value(json!({
            "dids": [],
            "ext": { UNREADABLE_DIDS_EXT: [{
                "did": "did:webvh:QmBad:host.example:acme",
                "method": "webvh",
                "contextId": "acme",
                "problem": "keyAssurance.level is missing or is not 1, 2 or 3",
            }] },
        }))
        .expect("a conforming page");
        let named = unreadable_of(page.ext.as_ref());
        assert_eq!(named.len(), 1);
        assert_eq!(named[0].did, "did:webvh:QmBad:host.example:acme");
        assert_eq!(named[0].context_id.as_deref(), Some("acme"));

        let plain: dids::list::v0_1::Response =
            serde_json::from_value(json!({ "dids": [] })).unwrap();
        assert!(unreadable_of(plain.ext.as_ref()).is_empty());
        let odd: dids::list::v0_1::Response = serde_json::from_value(json!({
            "dids": [], "ext": { UNREADABLE_DIDS_EXT: "not a list" },
        }))
        .unwrap();
        assert!(unreadable_of(odd.ext.as_ref()).is_empty());
    }
}
