//! The member's **events** engine (`vta/pcs/member/*`, VTI-EVT-212 – 215, 230): the VTA holds
//! its principal's key for anonymous and persona event registration, obtains the community's
//! class credentials blind, and makes the attestation each anonymous or persona document
//! carries — so the client carrying the documents never holds a PCS key.
//!
//! The cryptography is [`vti_vetting_pcs::events`] — new, unaudited protocol code over the
//! audited PCS primitives.
//!
//! - **The key is derived for events alone** (VTI-EVT-212): one per (context, community), at a
//!   path allocated under the context's base, its seed taken through
//!   [`key_custody::derive_pcs_events_seed`](super::key_custody::derive_pcs_events_seed) under
//!   the events key's own domain — never the hidden-vetting key, even at the same node. No
//!   `usk` is stored or returned.
//! - **Everything secret is wrapped** under the seed-derived KEK in `pcs_engine`, as the
//!   vetting engine's state is: the blinding state of each enrolment in flight (dropped once
//!   the community answers) and the class credentials held.
//! - **An anonymous document is signed by a key made for it alone**: a `did:key` generated
//!   here, used for one signature and dropped before this returns (VTI-EVT-214). A persona
//!   document is signed as the persona, through the gated oracle.
//!
//! Records (`pcs_engine` keyspace):
//!
//! | Key | Value |
//! |---|---|
//! | `member:<digest(context, community)>` | [`MemberRecord`] — public: who, where, the key path |
//! | (wrapped, same key) | [`MemberState`] — enrolments in flight and credentials held |

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::SystemTime;
use trust_tasks_rs::TrustTask;
use zeroize::Zeroizing;

use vti_vetting_pcs::events::{Binding, ClassBlinding, MemberEngine, SUITE};

use super::pcs::{
    Caller, PcsError, Result, allocate_member_path, load_secret_json, store_secret_json, write_lock,
};
use super::pcs_voter::{PersonaTicketSigner, TicketSigner};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::server::AppState;

const MEMBER_STATE_TYPE: &str = "pcs-member-state";

/// `vtc/events/classes/enrol/0.1`, the request [`enrol_request`] signs as the member.
pub const CLASSES_ENROL_TYPE: &str =
    <vti_specs::vtc::events::classes::enrol::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// `vtc/events/anonymous/register/0.1`.
pub const ANON_REGISTER_TYPE: &str =
    <vti_specs::vtc::events::anonymous::register::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// `vtc/events/anonymous/withdraw/0.1`.
pub const ANON_WITHDRAW_TYPE: &str =
    <vti_specs::vtc::events::anonymous::withdraw::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// `vtc/events/anonymous/checkin/0.1`.
pub const ANON_CHECKIN_TYPE: &str =
    <vti_specs::vtc::events::anonymous::checkin::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// `vtc/events/personas/register/0.1`.
pub const PERSONA_REGISTER_TYPE: &str =
    <vti_specs::vtc::events::personas::register::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// `vtc/boards/anonymous/propose/0.1` (VTI-EVT-252, 253).
pub const BOARD_PROPOSE_TYPE: &str =
    <vti_specs::vtc::boards::anonymous::propose::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// `vtc/boards/anonymous/note/0.1`.
pub const BOARD_NOTE_TYPE: &str =
    <vti_specs::vtc::boards::anonymous::note::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// `vtc/boards/anonymous/withdraw/0.1`.
pub const BOARD_WITHDRAW_TYPE: &str =
    <vti_specs::vtc::boards::anonymous::withdraw::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// `vtc/events/feedback/enrol/0.1` (VTI-EVT-295), the request [`enrol_request_form`] makes.
pub const FEEDBACK_ENROL_TYPE: &str =
    <vti_specs::vtc::events::feedback::enrol::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// `vtc/events/feedback/anonymous/answer/0.1` (VTI-EVT-295).
pub const FEEDBACK_ANSWER_TYPE: &str = <vti_specs::vtc::events::feedback::anonymous::answer::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// `vtc/events/sessions/seats/anonymous/reserve/0.1` (VTI-EVT-309).
pub const SEAT_RESERVE_TYPE: &str = <vti_specs::vtc::events::sessions::seats::anonymous::reserve::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;
/// `vtc/events/sessions/seats/anonymous/release/0.1` (VTI-EVT-309).
pub const SEAT_RELEASE_TYPE: &str = <vti_specs::vtc::events::sessions::seats::anonymous::release::v0_1::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// A member events engine's public record.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MemberRecord {
    pub context_id: String,
    pub community: String,
    /// The member's identifier in the community: who signs the enrolment.
    pub member_did: String,
    pub suite: String,
    pub path: String,
    pub seed_id: u32,
    /// The member's PCS identifier for events — public, and what the community binds.
    pub id: String,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub created_at: SystemTime,
}

/// The engine's secret state. No derived `Debug`: it carries credentials and blinding state.
#[derive(Serialize, Deserialize, Default)]
#[serde(rename_all = "camelCase")]
pub struct MemberState {
    /// The verification key the credentials were issued under.
    #[serde(default)]
    verification_key: Option<String>,
    /// The period the credentials are for.
    #[serde(default)]
    period: Option<String>,
    /// Enrolments in flight: class label → the multibase of the blinding state. As secret as
    /// the key, and dropped once the community answers.
    #[serde(default)]
    enrolments: BTreeMap<String, String>,
    /// Class credentials held: class label → the credential, encoded.
    #[serde(default)]
    credentials: BTreeMap<String, String>,
    /// Anonymous feedback forms (VTI-EVT-295): form identifier → its class's enrolment in
    /// flight and credential, kept until the form closes — apart from the period's classes,
    /// which a new period replaces.
    #[serde(default)]
    forms: BTreeMap<String, FormHold>,
}

/// One anonymous feedback form's class, as the engine holds it. No derived `Debug`: it carries
/// blinding state and a credential.
#[derive(Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct FormHold {
    /// `feedback/<formId>`.
    label: String,
    /// The community's key the credential is issued under.
    verification_key: String,
    /// When the form closes; the credential is dropped then.
    #[serde(default, with = "affinidi_time::serde_rfc3339_option")]
    closes_at: Option<SystemTime>,
    /// The blinding state of the enrolment in flight, dropped once the community answers.
    #[serde(default)]
    blinding: Option<String>,
    /// The credential, once unblinded.
    #[serde(default)]
    credential: Option<String>,
}

impl MemberState {
    /// Drop every form's credential whose form has closed (VTI-EVT-295).
    fn forget_closed_forms(&mut self, now: SystemTime) {
        self.forms
            .retain(|_, f| f.closes_at.is_none_or(|closes| closes > now));
    }
}

fn member_key(context_id: &str, community: &str) -> String {
    let mut h = Sha256::new();
    h.update(context_id.as_bytes());
    h.update([0]);
    h.update(community.as_bytes());
    format!("member:{}", hex::encode(h.finalize()))
}

fn proto(e: impl std::fmt::Display) -> PcsError {
    PcsError::App(AppError::Internal(format!("PCS events engine: {e}")))
}

async fn events_seed(
    state: &AppState,
    caller: &Caller<'_>,
    context_id: &str,
    path: &str,
    seed_id: u32,
) -> Result<Zeroizing<[u8; 32]>> {
    Ok(super::key_custody::derive_pcs_events_seed(
        &state.contexts_ks,
        &state.keys_ks,
        &state.key_engine,
        &state.audit_sink,
        caller.did,
        context_id,
        path,
        Some(seed_id),
        caller.channel,
    )
    .await?)
}

async fn engine_of(
    state: &AppState,
    caller: &Caller<'_>,
    record: &MemberRecord,
) -> Result<MemberEngine> {
    let seed = events_seed(
        state,
        caller,
        &record.context_id,
        &record.path,
        record.seed_id,
    )
    .await?;
    MemberEngine::from_seed(&record.community, &seed).map_err(proto)
}

async fn record_of(
    state: &AppState,
    context_id: &str,
    community: &str,
) -> Result<Option<MemberRecord>> {
    Ok(state
        .pcs_engine_ks
        .get(member_key(context_id, community))
        .await?)
}

async fn load_state(state: &AppState, record: &MemberRecord) -> Result<MemberState> {
    load_secret_json(
        &super::pcs::PcsDeps::of(state),
        &member_key(&record.context_id, &record.community),
        MEMBER_STATE_TYPE,
        record.seed_id,
    )
    .await
}

async fn save_state(state: &AppState, record: &MemberRecord, st: &MemberState) -> Result<()> {
    store_secret_json(
        &super::pcs::PcsDeps::of(state),
        &member_key(&record.context_id, &record.community),
        MEMBER_STATE_TYPE,
        record.seed_id,
        st,
    )
    .await
}

fn stamp(t: SystemTime) -> String {
    crate::clock::rfc3339_secs(t)
}

fn labels(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// The parameters a `vtc/events/classes/show` response carries, checked.
struct Parameters {
    verification_key: String,
    period: String,
    period_ends: SystemTime,
    classes: Vec<String>,
}

fn parameters(published: &Value) -> Result<Parameters> {
    let s = |k: &str| published.get(k).and_then(Value::as_str).unwrap_or_default();
    if s("suite") != SUITE {
        return Err(PcsError::UnsupportedSuite(s("suite").to_string()));
    }
    let key = s("verificationKey");
    let period = s("period");
    let ends = affinidi_time::parse_rfc3339(s("periodEndsAt"))
        .map_err(|_| PcsError::ParametersInvalid("periodEndsAt is not an instant".into()))?;
    if key.is_empty() || period.is_empty() {
        return Err(PcsError::ParametersInvalid(
            "verificationKey and period are required".into(),
        ));
    }
    Ok(Parameters {
        verification_key: key.to_string(),
        period: period.to_string(),
        period_ends: ends,
        classes: labels(&published["classes"]),
    })
}

/// The engine record for `(context_id, community)`, made on first use for `member_did`: one
/// events key per context and community, for the identifier the member is a member by.
async fn ensure_record(
    state: &AppState,
    caller: &Caller<'_>,
    context_id: &str,
    community: &str,
    member_did: &str,
) -> Result<MemberRecord> {
    match record_of(state, context_id, community).await? {
        Some(r) if r.member_did != member_did => {
            Err(PcsError::MemberUnknown(member_did.to_string()))
        }
        Some(r) => Ok(r),
        None => {
            let (path, seed_id) =
                allocate_member_path(&super::pcs::PcsDeps::of(state), context_id).await?;
            let seed = events_seed(state, caller, context_id, &path, seed_id).await?;
            let engine = MemberEngine::from_seed(community, &seed).map_err(proto)?;
            let record = MemberRecord {
                context_id: context_id.to_string(),
                community: community.to_string(),
                member_did: member_did.to_string(),
                suite: SUITE.to_string(),
                path,
                seed_id,
                id: engine.identity().map_err(proto)?,
                created_at: crate::clock::now(),
            };
            state
                .pcs_engine_ks
                .insert(member_key(context_id, community), &record)
                .await?;
            Ok(record)
        }
    }
}

/// The engine's state, or an empty one for a new engine.
async fn state_or_new(state: &AppState, record: &MemberRecord) -> Result<MemberState> {
    match load_state(state, record).await {
        Ok(s) => Ok(s),
        Err(PcsError::App(AppError::NotFound(_))) => Ok(MemberState::default()),
        Err(e) => Err(e),
    }
}

/// A form as `vtc/events/feedback/show` answered it, checked to be `anonymous` and to carry the
/// identity and class an answer is attested to (VTI-EVT-295).
struct AnonymousForm {
    form_id: String,
    label: String,
    identity: String,
    closes_at: Option<SystemTime>,
}

fn anonymous_form(form: &Value) -> Result<AnonymousForm> {
    if form["mode"].as_str() != Some("anonymous") {
        return Err(PcsError::NotAnonymousForm);
    }
    let a = &form["anonymity"];
    let suite = a["suite"].as_str().unwrap_or_default();
    if suite != SUITE {
        return Err(PcsError::UnsupportedSuite(suite.to_string()));
    }
    let form_id = form["formId"].as_str().unwrap_or_default().to_string();
    let label = a["classLabel"].as_str().unwrap_or_default().to_string();
    let identity = a["pcsIdentity"].as_str().unwrap_or_default().to_string();
    if form_id.is_empty()
        || identity.is_empty()
        || label != vti_vetting_pcs::events::feedback_class(&form_id)
    {
        return Err(PcsError::ParametersInvalid(
            "the form's anonymity names no identity, or a class that is not this form's".into(),
        ));
    }
    let closes_at = form["closesAt"].as_str().and_then(crate::clock::parse);
    Ok(AnonymousForm {
        form_id,
        label,
        identity,
        closes_at,
    })
}

/// `vta/pcs/member/enrol-request/0.2` given `form` (VTI-EVT-295): one blinded request for the
/// anonymous form's class under the member's events key, and the `vtc/events/feedback/enrol`
/// request — signed as `sign_as` (a persona) or the member; or, given `event` (an anonymous
/// event's form), carrying an attestation to the event under the registration's tag and signed
/// by a key made for it alone. The client sends it unchanged.
///
/// The verification key is `parameters.verificationKey`: the form's `anonymity` as
/// `feedback/show/0.2` shows it (VTI-EVT-313), passed as the parameters — `form` itself is
/// typed at `feedback/_shared/0.1`, whose `anonymity` carries no key. A form is its own class
/// with its own key, which the membership's key list never covers, so there is no fallback.
#[allow(clippy::too_many_arguments)]
pub async fn enrol_request_form(
    state: &AppState,
    caller: &Caller<'_>,
    auth: &AuthClaims,
    context_id: &str,
    community: &str,
    member_did: &str,
    parameters: &Value,
    form: &Value,
    sign_as: Option<&str>,
    event: Option<&Value>,
) -> Result<Value> {
    let f = anonymous_form(form)?;
    if sign_as.is_some() && event.is_some() {
        return Err(PcsError::ParametersInvalid(
            "signAs is never used with event: an anonymous event's enrolment is signed by a key \
             made for it alone"
                .into(),
        ));
    }
    // Who signs, checked before anything is kept.
    let named_signer = match (event, sign_as) {
        (Some(_), _) => None,
        (None, Some(persona)) => Some(
            PersonaTicketSigner::for_member(state, auth, persona)
                .await
                .map_err(|_| PcsError::PersonaUnknown(persona.to_string()))?,
        ),
        (None, None) => Some(
            PersonaTicketSigner::for_member(state, auth, member_did)
                .await
                .map_err(|_| PcsError::MemberUnknown(member_did.to_string()))?,
        ),
    };
    let _guard = write_lock().await;
    let record = ensure_record(state, caller, context_id, community, member_did).await?;
    let engine = engine_of(state, caller, &record).await?;
    let mut st = state_or_new(state, &record).await?;
    st.forget_closed_forms(crate::clock::now());
    let key = parameters
        .get("verificationKey")
        .and_then(Value::as_str)
        .map(str::to_string)
        .ok_or_else(|| {
            PcsError::ParametersInvalid(
                "no verification key: read the form with vtc/events/feedback/show/0.2 and pass \
                 its anonymity as parameters; the form's class has its own key"
                    .into(),
            )
        })?;
    let mut rng = vti_vetting_pcs::rand::rngs::OsRng;
    let (request, blinding) = engine
        .enrol_request(&key, &f.label, &mut rng)
        .map_err(|e| PcsError::ParametersInvalid(e.to_string()))?;
    let blinding = predicate_credential_system::serialization::to_multibase(
        &blinding.to_bytes().map_err(proto)?,
    );
    let document_id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let mut payload = json!({
        "formId": f.form_id,
        "pcsIdentity": record.id,
        "request": request,
    });
    let now = crate::clock::now();
    let signed = if let Some(ev) = event {
        // On an anonymous event the respondent is the registration's tag (VTI-EVT-295): an
        // attestation to the event, bound to this enrolment, signed by a key made for it alone.
        let one_time = OneTimeKey::new()?;
        let att = event_attestation(
            state,
            caller,
            &record,
            &st,
            community,
            ev,
            FEEDBACK_ENROL_TYPE,
            &document_id,
            &one_time.did,
        )
        .await?;
        payload["attestation"] = att;
        let doc = json!({
            "id": document_id,
            "type": FEEDBACK_ENROL_TYPE,
            "issuer": one_time.did,
            "recipient": community,
            "issuedAt": stamp(now),
            "expiresAt": stamp(now + std::time::Duration::from_secs(3600)),
            "payload": payload,
        });
        one_time.sign(doc).await?
    } else {
        let signer = named_signer.expect("a named signer without an event");
        let mut doc = json!({
            "id": document_id,
            "type": FEEDBACK_ENROL_TYPE,
            "issuer": signer.did(),
            "recipient": community,
            "issuedAt": stamp(now),
            "expiresAt": stamp(now + std::time::Duration::from_secs(3600)),
            "payload": payload,
        });
        signer.sign(&mut doc).await?;
        doc
    };
    st.forms.insert(
        f.form_id.clone(),
        FormHold {
            label: f.label,
            verification_key: key,
            closes_at: f.closes_at,
            blinding: Some(blinding),
            credential: None,
        },
    );
    save_state(state, &record, &st).await?;
    Ok(signed)
}

/// An attestation to the anonymous event `ev` with a credential the engine holds for a live
/// class of its audience, bound to `operation`, `document_id` and `signer` (VTI-EVT-213, 214).
#[allow(clippy::too_many_arguments)]
async fn event_attestation(
    state: &AppState,
    caller: &Caller<'_>,
    record: &MemberRecord,
    st: &MemberState,
    community: &str,
    ev: &Value,
    operation: &str,
    document_id: &str,
    signer: &str,
) -> Result<Value> {
    let a = &ev["anonymity"];
    let suite = a["suite"].as_str().unwrap_or_default();
    if suite != SUITE {
        return Err(PcsError::UnsupportedSuite(suite.to_string()));
    }
    let identity = a["pcsIdentity"].as_str().unwrap_or_default();
    let event_id = ev["eventId"].as_str().unwrap_or_default();
    if identity.is_empty() || event_id.is_empty() {
        return Err(PcsError::ParametersInvalid(
            "the event's identity and eventId are required".into(),
        ));
    }
    let classes = labels(&a["classes"]);
    let (label, credential) = st
        .credentials
        .iter()
        .find(|(l, _)| classes.contains(l))
        .ok_or(PcsError::NoCredential)?;
    let key = st
        .verification_key
        .as_deref()
        .ok_or(PcsError::NoCredential)?;
    let binding = Binding {
        community: community.to_string(),
        event_identity: identity.to_string(),
        event_id: event_id.to_string(),
        operation: operation.to_string(),
        document_id: document_id.to_string(),
        signer: signer.to_string(),
        challenge: None,
    };
    let engine = engine_of(state, caller, record).await?;
    let mut rng = vti_vetting_pcs::rand::rngs::OsRng;
    let att = engine
        .attest(key, label, credential, &binding, &mut rng)
        .map_err(proto)?;
    serde_json::to_value(&att).map_err(proto)
}

/// `vta/pcs/member/attest/0.2` `feedbackAnswer` (VTI-EVT-295): the
/// `vtc/events/feedback/anonymous/answer` document, with an attestation to the form's identity
/// under the form's class credential, bound to the form, the task, the document's `id` and a key
/// made for it alone. Returns the document and the tag.
pub async fn attest_feedback(
    state: &AppState,
    caller: &Caller<'_>,
    context_id: &str,
    community: &str,
    form: &Value,
    payload: &Value,
) -> Result<(Value, String)> {
    let f = anonymous_form(form)?;
    let mut payload = payload.clone();
    let Some(body) = payload.as_object_mut() else {
        return Err(PcsError::OperationInvalid(
            "payload is not an object".into(),
        ));
    };
    if body.contains_key("attestation") {
        return Err(PcsError::OperationInvalid(
            "payload carries an attestation; this engine makes it".into(),
        ));
    }
    match body.get("formId").and_then(Value::as_str) {
        Some(id) if id != f.form_id => {
            return Err(PcsError::OperationInvalid(
                "payload names another form".into(),
            ));
        }
        Some(_) => {}
        None => {
            body.insert("formId".into(), json!(f.form_id));
        }
    }
    let record = record_of(state, context_id, community)
        .await?
        .ok_or(PcsError::NoCredential)?;
    let mut st = load_state(state, &record).await?;
    if st
        .forms
        .values()
        .any(|h| h.closes_at.is_some_and(|c| c <= crate::clock::now()))
    {
        let _guard = write_lock().await;
        st.forget_closed_forms(crate::clock::now());
        save_state(state, &record, &st).await?;
    }
    let hold = st.forms.get(&f.form_id).ok_or(PcsError::NoCredential)?;
    let credential = hold.credential.as_deref().ok_or(PcsError::NoCredential)?;
    let one_time = OneTimeKey::new()?;
    let document_id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let binding = Binding {
        community: community.to_string(),
        event_identity: f.identity.clone(),
        event_id: f.form_id.clone(),
        operation: FEEDBACK_ANSWER_TYPE.to_string(),
        document_id: document_id.clone(),
        signer: one_time.did.clone(),
        challenge: None,
    };
    let engine = engine_of(state, caller, &record).await?;
    let mut rng = vti_vetting_pcs::rand::rngs::OsRng;
    let att = engine
        .attest(
            &hold.verification_key,
            &hold.label,
            credential,
            &binding,
            &mut rng,
        )
        .map_err(proto)?;
    let tag = att.tag.clone();
    body.insert(
        "attestation".into(),
        serde_json::to_value(&att).map_err(proto)?,
    );
    let now = crate::clock::now();
    let doc = json!({
        "id": document_id,
        "type": FEEDBACK_ANSWER_TYPE,
        "issuer": one_time.did,
        "recipient": community,
        "issuedAt": stamp(now),
        "expiresAt": stamp(now + std::time::Duration::from_secs(3600)),
        "payload": payload,
    });
    Ok((one_time.sign(doc).await?, tag))
}

/// `vta/pcs/member/enrol-request`: blinded requests for `classes`, and the
/// `vtc/events/classes/enrol` request signed as the member, for the client to send unchanged.
#[allow(clippy::too_many_arguments)]
pub async fn enrol_request(
    state: &AppState,
    caller: &Caller<'_>,
    auth: &AuthClaims,
    context_id: &str,
    community: &str,
    member_did: &str,
    published: &Value,
    classes: &[String],
) -> Result<Value> {
    let params = parameters(published)?;
    if let Some(c) = classes.iter().find(|c| !params.classes.contains(c)) {
        return Err(PcsError::ClassNotOffered(c.clone()));
    }
    let signer = PersonaTicketSigner::for_member(state, auth, member_did)
        .await
        .map_err(|_| PcsError::MemberUnknown(member_did.to_string()))?;
    let _guard = write_lock().await;
    let record = ensure_record(state, caller, context_id, community, member_did).await?;
    let engine = engine_of(state, caller, &record).await?;
    let mut st = state_or_new(state, &record).await?;
    let mut rng = vti_vetting_pcs::rand::rngs::OsRng;
    let mut requests = Vec::with_capacity(classes.len());
    for label in classes {
        let (request, blinding) = engine
            .enrol_request(&params.verification_key, label, &mut rng)
            .map_err(|e| PcsError::ParametersInvalid(e.to_string()))?;
        let bytes = blinding.to_bytes().map_err(proto)?;
        st.enrolments.insert(
            label.clone(),
            predicate_credential_system::serialization::to_multibase(&bytes),
        );
        requests.push(json!({ "classLabel": label, "request": request }));
    }
    st.verification_key = Some(params.verification_key.clone());
    st.period = Some(params.period.clone());
    save_state(state, &record, &st).await?;
    let now = crate::clock::now();
    let mut doc = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": CLASSES_ENROL_TYPE,
        "issuer": member_did,
        "recipient": community,
        "issuedAt": stamp(now),
        "expiresAt": stamp((now + std::time::Duration::from_secs(3600)).min(params.period_ends)),
        "payload": {
            "period": params.period,
            "pcsIdentity": record.id,
            "requests": requests,
        },
    });
    signer.sign(&mut doc).await?;
    Ok(doc)
}

/// `vta/pcs/member/enrol-accept`: unblind the community's answer into class credentials.
pub async fn enrol_accept(
    state: &AppState,
    caller: &Caller<'_>,
    context_id: &str,
    community: &str,
    response: &Value,
) -> Result<Value> {
    let _guard = write_lock().await;
    let record = record_of(state, context_id, community)
        .await?
        .ok_or(PcsError::NoEnrolmentPending)?;
    if record.suite != SUITE {
        return Err(PcsError::UnsupportedSuite(record.suite.clone()));
    }
    let mut st = load_state(state, &record).await?;
    // The answer to `vtc/events/feedback/enrol` (VTI-EVT-295): the form's credential, kept
    // until the form closes.
    if let Some(form_id) = response.get("formId").and_then(Value::as_str) {
        let label = response
            .get("classLabel")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let pre = response
            .get("preCredential")
            .and_then(Value::as_str)
            .unwrap_or_default();
        st.forget_closed_forms(crate::clock::now());
        let engine = engine_of(state, caller, &record).await?;
        let Some(hold) = st.forms.get_mut(form_id) else {
            return Err(PcsError::NoEnrolmentPending);
        };
        let Some(encoded) = hold.blinding.as_deref() else {
            return Err(PcsError::NoEnrolmentPending);
        };
        if label != hold.label {
            return Err(PcsError::ParametersInvalid(
                "the answer is not for the form's class".into(),
            ));
        }
        let bytes = Zeroizing::new(
            vti_vetting_pcs::scheme::bytes_from_text(
                encoded,
                vti_vetting_pcs::scheme::MAX_LIST_LEN,
            )
            .map_err(proto)?,
        );
        let blinding = ClassBlinding::from_bytes(&bytes).map_err(proto)?;
        let cred = engine
            .accept(&hold.verification_key, label, pre, blinding)
            .map_err(|e| PcsError::PreCredentialInvalid(e.to_string()))?;
        hold.blinding = None;
        hold.credential = Some(cred);
        let label = hold.label.clone();
        save_state(state, &record, &st).await?;
        return Ok(json!({ "classes": [label] }));
    }
    let period = response
        .get("period")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let Some(key) = st.verification_key.clone() else {
        return Err(PcsError::NoEnrolmentPending);
    };
    let engine = engine_of(state, caller, &record).await?;
    let answers: Vec<(String, String)> = response
        .get("preCredentials")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .map(|p| {
                    (
                        p["classLabel"].as_str().unwrap_or_default().to_string(),
                        p["preCredential"].as_str().unwrap_or_default().to_string(),
                    )
                })
                .collect()
        })
        .unwrap_or_default();
    if st.enrolments.is_empty() {
        return Err(PcsError::NoEnrolmentPending);
    }
    if answers.is_empty() || st.period.as_deref() != Some(period.as_str()) {
        return Err(PcsError::ParametersInvalid(
            "the answer is not for the period enrolled for".into(),
        ));
    }
    let mut made = Vec::new();
    for (label, pre) in &answers {
        let Some(encoded) = st.enrolments.get(label) else {
            return Err(PcsError::NoEnrolmentPending);
        };
        let bytes = Zeroizing::new(
            vti_vetting_pcs::scheme::bytes_from_text(
                encoded,
                vti_vetting_pcs::scheme::MAX_LIST_LEN,
            )
            .map_err(proto)?,
        );
        let blinding = ClassBlinding::from_bytes(&bytes).map_err(proto)?;
        let cred = engine
            .accept(&key, label, pre, blinding)
            .map_err(|e| PcsError::PreCredentialInvalid(e.to_string()))?;
        made.push((label.clone(), cred));
    }
    // A new period's credentials replace the last one's: revocation is the period running out.
    st.credentials.retain(|l, _| {
        vti_vetting_pcs::events::ClassLabel::parse(l).is_some_and(|c| c.period() == period)
    });
    for (label, cred) in made {
        st.enrolments.remove(&label);
        st.credentials.insert(label, cred);
    }
    save_state(state, &record, &st).await?;
    Ok(json!({ "period": period, "classes": st.credentials.keys().collect::<Vec<_>>() }))
}

/// Which document `vta/pcs/member/attest` builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operation {
    AnonymousRegister,
    AnonymousWithdraw,
    AnonymousCheckin,
    PersonaRegister,
    /// `vta/pcs/member/attest/0.2` only: a post to an anonymous event's board (VTI-EVT-253).
    BoardPropose,
    BoardNote,
    BoardWithdraw,
    /// `vta/pcs/member/attest/0.2` only: a seat in a session of an anonymous event
    /// (VTI-EVT-309).
    SeatReserve,
    SeatRelease,
}

impl Operation {
    /// From the wire's `operation`, as `vta/pcs/member/attest/0.1` names them — no board or
    /// seat operation, which 0.1 does not declare.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Self::parse_v0_2(s).filter(|op| !op.names_its_own_subject())
    }

    /// From the wire's `operation`, as `vta/pcs/member/attest/0.2` names them.
    #[must_use]
    pub fn parse_v0_2(s: &str) -> Option<Self> {
        Some(match s {
            "anonymousRegister" => Self::AnonymousRegister,
            "anonymousWithdraw" => Self::AnonymousWithdraw,
            "anonymousCheckin" => Self::AnonymousCheckin,
            "personaRegister" => Self::PersonaRegister,
            "boardPropose" => Self::BoardPropose,
            "boardNote" => Self::BoardNote,
            "boardWithdraw" => Self::BoardWithdraw,
            "seatReserve" => Self::SeatReserve,
            "seatRelease" => Self::SeatRelease,
            _ => return None,
        })
    }

    /// A post to an anonymous event's board, which names the board rather than the event.
    #[must_use]
    pub fn is_board(self) -> bool {
        matches!(
            self,
            Self::BoardPropose | Self::BoardNote | Self::BoardWithdraw
        )
    }

    /// A seat in a session of an anonymous event, which names the session rather than the
    /// event (VTI-EVT-309).
    #[must_use]
    pub fn is_seat(self) -> bool {
        matches!(self, Self::SeatReserve | Self::SeatRelease)
    }

    /// An operation whose payload names its own subject — a board or a session — and never the
    /// event, which is bound into the attestation instead; it is taken only on an `anonymous`
    /// roster (VTI-EVT-253, 309).
    #[must_use]
    pub fn names_its_own_subject(self) -> bool {
        self.is_board() || self.is_seat()
    }

    /// The payload field naming that subject.
    fn subject_field(self) -> Option<&'static str> {
        if self.is_board() {
            Some("boardId")
        } else if self.is_seat() {
            Some("sessionId")
        } else {
            None
        }
    }

    fn type_uri(self) -> &'static str {
        match self {
            Self::AnonymousRegister => ANON_REGISTER_TYPE,
            Self::AnonymousWithdraw => ANON_WITHDRAW_TYPE,
            Self::AnonymousCheckin => ANON_CHECKIN_TYPE,
            Self::PersonaRegister => PERSONA_REGISTER_TYPE,
            Self::BoardPropose => BOARD_PROPOSE_TYPE,
            Self::BoardNote => BOARD_NOTE_TYPE,
            Self::BoardWithdraw => BOARD_WITHDRAW_TYPE,
            Self::SeatReserve => SEAT_RESERVE_TYPE,
            Self::SeatRelease => SEAT_RELEASE_TYPE,
        }
    }
}

/// `vta/pcs/member/attest`: the anonymous or persona document, with its attestation to the
/// event's identity, signed by a key made for it alone or as the persona. Returns the document
/// and the tag.
#[allow(clippy::too_many_arguments)]
pub async fn attest(
    state: &AppState,
    caller: &Caller<'_>,
    auth: &AuthClaims,
    context_id: &str,
    community: &str,
    event: &Value,
    operation: Operation,
    payload: &Value,
    persona: Option<&str>,
) -> Result<(Value, String)> {
    // A board post or a seat is anonymous only where the event is (VTI-EVT-253, 309): on any
    // other roster the community answers it with the ordinary tasks, and an attestation here
    // would only put a tag where none belongs.
    if operation.names_its_own_subject() && event["roster"].as_str() != Some("anonymous") {
        return Err(PcsError::NotAnonymous);
    }
    let a = &event["anonymity"];
    let suite = a["suite"].as_str().unwrap_or_default();
    if a.is_null() {
        return Err(PcsError::ParametersInvalid(
            "the event shows no anonymity: it takes no anonymous or persona registration".into(),
        ));
    }
    if suite != SUITE {
        return Err(PcsError::UnsupportedSuite(suite.to_string()));
    }
    let identity = a["pcsIdentity"].as_str().unwrap_or_default();
    let classes = labels(&a["classes"]);
    let event_id = event["eventId"].as_str().unwrap_or_default();
    if identity.is_empty() || event_id.is_empty() {
        return Err(PcsError::ParametersInvalid(
            "the event's identity and eventId are required".into(),
        ));
    }
    let mut payload = payload.clone();
    let Some(body) = payload.as_object_mut() else {
        return Err(PcsError::OperationInvalid(
            "payload is not an object".into(),
        ));
    };
    if body.contains_key("attestation") {
        return Err(PcsError::OperationInvalid(
            "payload carries an attestation; this engine makes it".into(),
        ));
    }
    if let Some(field) = operation.subject_field() {
        // A board post names its board, a seat its session; the event is bound into the
        // attestation, and never written into a payload whose schema has no place for it.
        if body.contains_key("eventId") {
            return Err(PcsError::OperationInvalid(format!(
                "this operation names its `{field}`, not the event"
            )));
        }
        if body
            .get(field)
            .and_then(Value::as_str)
            .is_none_or(str::is_empty)
        {
            return Err(PcsError::OperationInvalid(format!(
                "this operation names the `{field}` it is for"
            )));
        }
    } else {
        match body.get("eventId").and_then(Value::as_str) {
            Some(e) if e != event_id => {
                return Err(PcsError::OperationInvalid(
                    "payload names another event".into(),
                ));
            }
            Some(_) => {}
            None => {
                body.insert("eventId".into(), json!(event_id));
            }
        }
    }
    let challenge = body
        .get("challenge")
        .and_then(Value::as_str)
        .map(str::to_string);
    match (operation, persona, &challenge) {
        (Operation::PersonaRegister, None, _) => {
            return Err(PcsError::OperationInvalid(
                "personaRegister names personaDid".into(),
            ));
        }
        (Operation::PersonaRegister, Some(_), _) => {}
        (_, Some(_), _) => {
            return Err(PcsError::OperationInvalid(
                "an anonymous document is signed by a key made for it alone, never a persona"
                    .into(),
            ));
        }
        (Operation::AnonymousCheckin, None, None) => {
            return Err(PcsError::OperationInvalid(
                "a check-in names the door's challenge".into(),
            ));
        }
        _ => {}
    }
    let record = record_of(state, context_id, community)
        .await?
        .ok_or(PcsError::NoCredential)?;
    let st = load_state(state, &record).await?;
    let (label, credential) = st
        .credentials
        .iter()
        .find(|(l, _)| classes.contains(l))
        .map(|(l, c)| (l.clone(), c.clone()))
        .ok_or(PcsError::NoCredential)?;
    let key = st.verification_key.clone().ok_or(PcsError::NoCredential)?;
    // The signer: the persona through the oracle, or a key made here for this document alone.
    let persona_signer = match persona {
        Some(did) if did == record.member_did => {
            return Err(PcsError::OperationInvalid(
                "a persona is any identifier but the one you are a member by".into(),
            ));
        }
        Some(did) => Some(
            PersonaTicketSigner::for_member(state, auth, did)
                .await
                .map_err(|_| PcsError::PersonaUnknown(did.to_string()))?,
        ),
        None => None,
    };
    let one_time = match persona_signer {
        Some(_) => None,
        None => Some(OneTimeKey::new()?),
    };
    let signer_did = match (&persona_signer, &one_time) {
        (Some(p), _) => p.did().to_string(),
        (None, Some(k)) => k.did.clone(),
        (None, None) => unreachable!("one signer is always chosen"),
    };
    let document_id = format!("urn:uuid:{}", uuid::Uuid::new_v4());
    let binding = Binding {
        community: community.to_string(),
        event_identity: identity.to_string(),
        event_id: event_id.to_string(),
        operation: operation.type_uri().to_string(),
        document_id: document_id.clone(),
        signer: signer_did.clone(),
        challenge: if operation == Operation::AnonymousCheckin {
            challenge
        } else {
            None
        },
    };
    let engine = engine_of(state, caller, &record).await?;
    let mut rng = vti_vetting_pcs::rand::rngs::OsRng;
    let att = engine
        .attest(&key, &label, &credential, &binding, &mut rng)
        .map_err(proto)?;
    let tag = att.tag.clone();
    body.insert(
        "attestation".into(),
        serde_json::to_value(&att).map_err(proto)?,
    );
    let now = crate::clock::now();
    let doc = json!({
        "id": document_id,
        "type": operation.type_uri(),
        "issuer": signer_did,
        "recipient": community,
        "issuedAt": stamp(now),
        "expiresAt": stamp(now + std::time::Duration::from_secs(3600)),
        "payload": payload,
    });
    let signed = match (persona_signer, one_time) {
        (Some(p), _) => {
            let mut doc = doc;
            p.sign(&mut doc).await?;
            doc
        }
        (None, Some(k)) => k.sign(doc).await?,
        (None, None) => unreachable!("one signer is always chosen"),
    };
    // VTI-CAL-011, 015: the calendar reads a persona's registrations as that persona, so it
    // remembers which persona this VTA made a registration for at which community. A failure
    // to note it never withholds the document: the read is a convenience of the calendar.
    if operation == Operation::PersonaRegister
        && let Some(did) = persona
        && let Err(e) =
            crate::operations::calendar::note_persona(state, context_id, community, did).await
    {
        tracing::warn!(error = %e, "a persona registration was not noted for the calendar");
    }
    Ok((signed, tag))
}

/// A `did:key` made for one document and dropped with this value (VTI-EVT-214): no record of
/// it outlives the call.
struct OneTimeKey {
    did: String,
    seed: Zeroizing<[u8; 32]>,
}

impl OneTimeKey {
    fn new() -> Result<Self> {
        let mut seed = Zeroizing::new([0u8; 32]);
        vti_vetting_pcs::rand::RngCore::fill_bytes(
            &mut vti_vetting_pcs::rand::rngs::OsRng,
            &mut *seed,
        );
        let public = ed25519_dalek::SigningKey::from_bytes(&seed)
            .verifying_key()
            .to_bytes();
        let did = format!(
            "did:key:{}",
            vta_sdk::did_key::ed25519_multibase_pubkey(&public)
        );
        Ok(Self { did, seed })
    }

    async fn sign(self, doc: Value) -> Result<Value> {
        let key = vta_sdk::trust_task_sign::HolderKey::from_did_key(
            &self.did,
            multibase::encode(multibase::Base::Base58Btc, *self.seed),
        )
        .map_err(|e| AppError::Internal(format!("one-time key: {e}")))?;
        let mut typed: TrustTask<Value> =
            serde_json::from_value(doc).map_err(|e| AppError::Internal(e.to_string()))?;
        vta_sdk::trust_task_sign::sign_in_place_with(&mut typed, &key)
            .await
            .map_err(|e| AppError::Internal(format!("signing with the one-time key: {e}")))?;
        Ok(serde_json::to_value(&typed).map_err(|e| AppError::Internal(e.to_string()))?)
    }
}

#[cfg(test)]
mod chrono_form_tests {
    #[test]
    fn form_holds_keep_their_chrono_form() {
        crate::clock::assert_chrono_forms_round_trip::<super::FormHold>(
            r#"{"label":"l","verificationKey":"k","closesAt":"{T}","blinding":null,"credential":"c"}"#,
        );
        crate::clock::assert_chrono_forms_round_trip::<super::MemberState>(
            r#"{"verificationKey":null,"period":null,"enrolments":{},"credentials":{},"forms":{"f":{"label":"l","verificationKey":"k","closesAt":"{T}","blinding":null,"credential":null}}}"#,
        );
    }
}
