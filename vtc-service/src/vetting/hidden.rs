//! `/v1/vetting/hidden` — the operator's side of hidden-vetter admission.
//!
//! Hidden vetting needs a community to publish four things before anyone can use it: the suite,
//! the two verification keys, and which labels are live. Everything else on this path already
//! existed — the minting half ([`crate::vetting::pcs_issue`]), the four Trust Tasks
//! ([`crate::vetting::pcs_tasks`]), and the manifest that carries the parameters to a client —
//! and none of it could be reached, because nothing derived the keys and wrote them down.
//!
//! That is what this route is. One call turns a criterion that asks for named vetting into one
//! that also accepts a hidden proof, and returns the parameters so an operator can see what
//! their community now publishes.
//!
//! **The keys are derived, never chosen.** They come from the credential signer's master secret
//! through HKDF, so there is no second secret to provision, back up or leak — and the master
//! secret *is* the vetter class. That is why [`crate::vetting::pcs_issue::issuer`] refuses to
//! mint if what it derives is not what was published: a community whose signer changed under it
//! would otherwise hand out credentials nobody can verify.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use vti_common::error::AppError;

use crate::error::TaskError;
use crate::schemas::accepts::AcceptsCriterion;
use crate::schemas::accepts::{get_accepts, store_accepts};
use crate::server::AppState;
use crate::trust_tasks::TrustTaskOutcome;
use crate::vetting::pcs::{HiddenVettingConfig, HiddenVettingEvent};
use crate::vetting::pcs_tasks::{
    HIDDEN_PUBLISH_ERR_APPROVER_IN_EVENT, HIDDEN_PUBLISH_ERR_APPROVER_NOT_SIGNER,
    HIDDEN_PUBLISH_ERR_LABEL_RETIRED, HIDDEN_PUBLISH_ERR_NO_SUCH_CRITERION,
    HIDDEN_PUBLISH_ERR_NO_VETTING, HIDDEN_PUBLISH_ERR_OTHER_CRITERION,
    HIDDEN_PUBLISH_ERR_SIGNER_CHANGED, HIDDEN_SHOW_ERR_NO_SUCH_CRITERION,
    HIDDEN_WITHDRAW_ERR_NO_SUCH_CRITERION,
};
use trust_tasks_rs::TrustTask;
use vtc_audit::{AuditEvent, HiddenVettingChangedData};

/// What an operator asks for when they turn hidden vetting on for a criterion.
///
/// Every member but `criterionId` has a default, because the useful call is the short one: a
/// community starting hidden vetting this month wants this month's labels, and having to spell
/// them out is an invitation to spell one of them wrong.
#[derive(Debug, Clone, Deserialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PublishHiddenVettingBody {
    /// The Accepts criterion this applies to. It must already ask for vetting — the parameters
    /// describe how this community's vetting is carried out, so there must be some.
    pub criterion_id: String,
    /// Live vetter class periods, current first (`["2026-09"]`). Defaults to this month.
    #[serde(default)]
    pub live_periods: Option<Vec<String>>,
    /// Live token labels (`["token/2026-09"]`). Defaults to this month's.
    #[serde(default)]
    pub live_token_labels: Option<Vec<String>>,
    /// How many attestation tokens a vetter draws per tick. Defaults to three.
    #[serde(default)]
    pub drip_per_tick: Option<usize>,
    /// Events this community is running (§5.1), as an array of
    /// `{eventId, startDate, endDate, graceDays?, groupFloor?, tiers[], approvedBy?}`.
    /// Replaces whatever was there; an event is removed by publishing without it.
    ///
    /// Carried as raw JSON rather than the typed shape because the typed shape lives in a
    /// feature-gated module and the OpenAPI derive reaches it from the unconditional document.
    /// It is parsed immediately below, so an operator still gets a refusal naming the member
    /// they got wrong.
    #[serde(default)]
    #[schema(value_type = Option<Vec<Object>>)]
    pub events: Option<Value>,
}

/// What the community now publishes.
#[derive(Debug, Clone, Serialize, utoipa::ToSchema)]
#[serde(rename_all = "camelCase")]
pub struct PublishHiddenVettingResponse {
    /// The criterion that now accepts a hidden proof.
    pub criterion_id: String,
    /// The parameters as stored — including the members a client is not told.
    #[schema(value_type = Object)]
    pub stored: Value,
    /// The parameters exactly as they now appear in this community's join manifest, under
    /// `vetting.ext`. This is what an applicant and a vetter will read.
    #[schema(value_type = Object)]
    pub published: Value,
    /// The criterion's `requirementsDigest` **after** the change. It moves, because the digest
    /// covers the published parameters — an applicant mid-application will be told its
    /// requirements changed, which is the honest answer.
    pub requirements_digest: Option<String>,
}

/// Why a publish or withdraw stopped without answering: refused for its own faults, or held at
/// its consent gate (VTI-APV-023) — a step-up to answer, a parked action, or a refusal the gate
/// settled — which the handler returns as it stands.
pub(crate) enum Halted {
    Refused(TaskError),
    Gate(TrustTaskOutcome),
}

impl Halted {
    fn declared(code: &'static str, error: AppError) -> Self {
        Self::Refused(TaskError::declared(code, error))
    }
}

impl From<TaskError> for Halted {
    fn from(e: TaskError) -> Self {
        Self::Refused(e)
    }
}

impl From<AppError> for Halted {
    fn from(e: AppError) -> Self {
        Self::Refused(e.into())
    }
}

/// The consent a change to hidden vetting on a criterion takes (VTI-APV-023):
/// [`crate::acl::admin_consent::Act::ChangeHiddenVetting`], approved by the other holders of
/// `vtc.vetting.manage`; in single-administrator mode the requester's bound gesture alone, at
/// `Critical`. A parked action re-runs the task on its N-th approval, every check again, against
/// the criterion as it is then (VTI-APV-017) — pinned to it, so another write voids the action.
async fn settle(
    state: &AppState,
    actor: &crate::acl::AdminActor,
    doc: &TrustTask<Value>,
    criterion_id: &str,
    summary: &str,
) -> Result<(), Halted> {
    crate::trust_tasks::surface_tasks::settle_criterion_consent(
        state,
        actor,
        doc,
        crate::acl::admin_consent::Act::ChangeHiddenVetting,
        criterion_id,
        summary,
    )
    .await
    .map_err(Halted::Gate)
}

/// `YYYY-MM` for today, which is the period a community starting now wants.
fn this_month() -> String {
    let (year, month, _) = vti_rooms::clock::Day::today().ymd();
    format!("{year:04}-{month:02}")
}

/// Turn on hidden-vetter admission for one criterion.
///
/// Idempotent in the way that matters: calling it again with the same body derives the same keys
/// (they are a function of the master secret) and writes the same parameters. Calling it with
/// different labels rotates them, which is a real change and moves the digest.
///
/// Shared by the REST route below and `vtc/vetting/hidden/publish/0.1`
/// (`crate::trust_tasks::handle_hidden_publish`) — one implementation, so the
/// two doors cannot drift.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn publish_hidden_vetting_core(
    state: &AppState,
    actor: &crate::acl::AdminActor,
    doc: &TrustTask<Value>,
    criterion_id: String,
    live_periods: Option<Vec<String>>,
    live_token_labels: Option<Vec<String>>,
    drip_per_tick: Option<usize>,
    tick_length: Option<String>,
    events: Option<Value>,
) -> Result<PublishHiddenVettingResponse, Halted> {
    let signer = actor.did.as_str();
    let community_did = state
        .config
        .read()
        .await
        .vtc_did
        .clone()
        .filter(|d| !d.is_empty())
        .ok_or_else(|| AppError::Internal("VTC DID not configured".into()))?;

    let mut criterion = get_accepts(&state.schemas_ks, &criterion_id)
        .await?
        .ok_or_else(|| {
            TaskError::declared(
                HIDDEN_PUBLISH_ERR_NO_SUCH_CRITERION,
                AppError::NotFound(format!("no criterion `{criterion_id}`")),
            )
        })?;
    if criterion.vetting.is_none() {
        return Err(Halted::declared(
            HIDDEN_PUBLISH_ERR_NO_VETTING,
            AppError::Validation(format!(
                "criterion `{criterion_id}` asks for no vetting, so there is nothing for \
                 hidden-vetting parameters to qualify — give it `vetting` requirements first",
            )),
        ));
    }

    // A community runs hidden vetting on one criterion: enrolment, the drip and the challenge
    // are all served from a single configuration (`pcs_tasks::config_for` takes the first), so
    // a second would accept proofs nobody could mint for (publish/0.1 `otherCriterion`).
    if let Some(other) = crate::schemas::accepts::list_accepts(&state.schemas_ks)
        .await?
        .into_iter()
        .find(|c| c.id != criterion_id && c.hidden_vetting.is_some())
    {
        return Err(Halted::declared(
            HIDDEN_PUBLISH_ERR_OTHER_CRITERION,
            AppError::Conflict(format!(
                "hidden vetting is already on for criterion `{}` — a community runs it on one \
                 criterion; turn it off there first",
                other.id
            )),
        ));
    }

    let period = this_month();
    let live_periods = live_periods.unwrap_or_else(|| vec![period.clone()]);
    let live_token_labels = live_token_labels.unwrap_or_else(|| vec![format!("token/{period}")]);

    let mut config: HiddenVettingConfig = crate::vetting::pcs_issue::publish(
        state,
        &community_did,
        live_periods,
        live_token_labels,
        drip_per_tick.unwrap_or(3),
    )?;
    // The keys are derived from the community's signer. If what is stored was derived from a
    // different one — the signer rotated, or a restore brought another key — every enrolled
    // vetter's credential has stopped verifying, and re-publishing would replace the keys
    // without a word (publish/0.1 `signerChanged`). Re-keying is deliberate: withdraw, then
    // publish under a new period.
    if let Some(stored) = criterion
        .hidden_vetting
        .as_ref()
        .and_then(|v| serde_json::from_value::<HiddenVettingConfig>(v.clone()).ok())
        && !crate::vetting::pcs_issue::same_keys(&stored, &config)
    {
        return Err(Halted::declared(
            HIDDEN_PUBLISH_ERR_SIGNER_CHANGED,
            AppError::Conflict(format!(
                "criterion `{criterion_id}`'s hidden-vetting keys were derived from a signing key \
                 this community no longer holds, so vetters' credentials no longer verify. Turn \
                 hidden vetting off for it, then on again under a new period; vetters enrol again"
            )),
        ));
    }
    if let Some(tick_length) = tick_length {
        if crate::vetting::pcs::parse_tick_length(&tick_length).is_none() {
            return Err(AppError::Validation(format!(
                "tickLength `{tick_length}`: an ISO 8601 duration in days and/or hours, at least PT1H"
            ))
            .into());
        }
        config.tick_length = tick_length;
    }
    if let Some(events) = events {
        config.events = serde_json::from_value::<Vec<HiddenVettingEvent>>(events)
            .map_err(|e| AppError::Validation(format!("events: {e}")))?;
    }

    // A label a re-bound member's old identifier held never comes back (pcs-binding/reset/0.1,
    // "Labels never come back"): a credential under it on the old key would count beside the
    // new one. Refused before the consent gate, so nobody is asked to approve it, and checked
    // again under the enrolment lock just before the write.
    let vetter_labels = crate::vetting::pcs_issue::vetter_labels(&config);
    refuse_retired(state, &vetter_labels).await?;

    let previous: Vec<HiddenVettingEvent> = criterion
        .hidden_vetting
        .as_ref()
        .and_then(|v| serde_json::from_value::<HiddenVettingConfig>(v.clone()).ok())
        .map(|c| c.events)
        .unwrap_or_default();
    let approved_events = check_approvals(state, signer, &previous, &config.events).await?;

    let stored = serde_json::to_value(&config)
        .map_err(|e| AppError::Internal(format!("encode hidden-vetting parameters: {e}")))?;
    // VTI-APV-023: a way of meeting the criterion is part of it, so turning hidden vetting on,
    // or changing what it publishes, is a change to the join criteria — the requester's bound
    // gesture and the other `vtc.vetting.manage` holders' consent. Last, after every refusal
    // above, so a publish the community would refuse asks nobody for anything; and a publish
    // that leaves the stored parameters exactly as they are is no change and asks nothing.
    if criterion.hidden_vetting.as_ref() != Some(&stored) {
        let verb = if criterion.hidden_vetting.is_some() {
            "Change hidden vetting on"
        } else {
            "Turn on hidden vetting for"
        };
        settle(
            state,
            actor,
            doc,
            &criterion_id,
            &format!(
                "{verb} the join criterion {criterion_id}, which decides who may become a member \
                 of this community"
            ),
        )
        .await?;
    }
    criterion.hidden_vetting = Some(stored.clone());
    {
        // A re-binding retires labels under this lock; holding it across the last check and the
        // write means one cannot land between them.
        let _paused = crate::vetting::pcs_issue::enrolment_paused().await;
        refuse_retired(state, &vetter_labels).await?;
        store_accepts(&state.schemas_ks, &criterion).await?;
    }

    audit_change(
        state,
        signer,
        HiddenVettingChangedData {
            criterion_id: criterion_id.clone(),
            change: "published".into(),
            vetter_labels: config
                .live_periods
                .iter()
                .map(|p| format!("vetter/{p}"))
                .collect(),
            token_labels: config.live_token_labels.clone(),
            drip_per_tick: Some(config.drip_per_tick),
            events: config.events.iter().map(|e| e.event_id.clone()).collect(),
            approved_events,
        },
    )
    .await?;

    // Read the digest back off the criterion as the manifest will serve it, rather than
    // computing it here a second way. Two computations of one digest is how they come to
    // disagree, and this one is what an applicant's proof binds to.
    let served = crate::join::ops::manifest::manifest_criterion(criterion)?;

    Ok(PublishHiddenVettingResponse {
        criterion_id,
        stored,
        published: config.published(),
        requirements_digest: served
            .json
            .get("requirementsDigest")
            .and_then(Value::as_str)
            .map(str::to_string),
    })
}

/// Refuse a live set naming a retired vetter label.
///
/// publish/0.1 `labelRetired`, with text naming the labels and why.
async fn refuse_retired(state: &AppState, vetter_labels: &[String]) -> Result<(), Halted> {
    let retired = crate::vetting::pcs_issue::retired_among(state, vetter_labels).await?;
    if retired.is_empty() {
        return Ok(());
    }
    Err(Halted::declared(
        HIDDEN_PUBLISH_ERR_LABEL_RETIRED,
        AppError::Conflict(format!(
            "{} cannot be live again: a member's binding was reset and re-bound, and the \
             identifier it replaced held {}. A credential under it on the old key would count \
             beside the new one — publish a later period instead",
            retired.join(", "),
            if retired.len() == 1 { "it" } else { "them" },
        )),
    ))
}

/// The approval rules publish/0.1 states (items 9 and 10): an event's `approvedBy`, when it is
/// newly set or changed against what is stored, must be the administrator publishing it — an
/// approver names themselves — and no approver may be someone who asked to vet at the event.
/// An unchanged stored approval may be re-sent by anyone, so a re-publish keeps it.
///
/// Returns the ids of the events this publish approves.
async fn check_approvals(
    state: &AppState,
    signer: &str,
    previous: &[HiddenVettingEvent],
    events: &[HiddenVettingEvent],
) -> Result<Vec<String>, TaskError> {
    let mut approved = Vec::new();
    for event in events {
        let Some(approver) = event.approved_by.as_deref() else {
            continue;
        };
        let stored = previous
            .iter()
            .find(|p| p.event_id == event.event_id)
            .and_then(|p| p.approved_by.as_deref());
        if stored != Some(approver) {
            if approver != signer {
                return Err(TaskError::declared(
                    HIDDEN_PUBLISH_ERR_APPROVER_NOT_SIGNER,
                    AppError::Forbidden(format!(
                        "event `{}` would be approved by {approver}, but an approver names \
                         themselves — set `approvedBy` to your own DID ({signer})",
                        event.event_id
                    )),
                ));
            }
            approved.push(event.event_id.clone());
        }
        if crate::vetting::pcs_event::has_asked(state, &event.event_id, approver).await? {
            return Err(TaskError::declared(
                HIDDEN_PUBLISH_ERR_APPROVER_IN_EVENT,
                AppError::Forbidden(format!(
                    "{approver} has asked to vet at event `{}`, so cannot approve it — \
                     another administrator has to",
                    event.event_id
                )),
            ));
        }
    }
    Ok(approved)
}

/// Record a hidden-vetting change against the administrator who made it. Written after the
/// store, so the log never claims a change the criterion does not hold.
async fn audit_change(
    state: &AppState,
    actor: &str,
    data: HiddenVettingChangedData,
) -> Result<(), AppError> {
    if let Some(writer) = state.audit_writer.as_ref() {
        writer
            .write(actor, None, AuditEvent::HiddenVettingChanged(data))
            .await?;
    }
    Ok(())
}

/// The criterion's `requirementsDigest` as the manifest serves it.
fn served_digest(criterion: AcceptsCriterion) -> Result<Option<String>, AppError> {
    let served = crate::join::ops::manifest::manifest_criterion(criterion)?;
    Ok(served
        .json
        .get("requirementsDigest")
        .and_then(Value::as_str)
        .map(str::to_string))
}

/// Turn hidden-vetter admission off for one criterion (`vtc/vetting/hidden/withdraw/0.1`).
///
/// Removes the stored parameters and republishes the criterion without them; its named vetting
/// is untouched. Enrolment rows and the spent-token ledger stay: withdrawing unmasks nothing, and
/// a later publish derives the same keys, so enrolments under still-live labels work again.
/// Withdrawing a criterion that has none is a success that says so (`withdrawn: false`). It is
/// refused where the criterion asks for more statements than an application without hidden
/// vetting may carry.
pub(crate) async fn withdraw_hidden_vetting_core(
    state: &AppState,
    actor: &crate::acl::AdminActor,
    doc: &TrustTask<Value>,
    criterion_id: String,
) -> Result<Value, Halted> {
    let signer = actor.did.as_str();
    let mut criterion = get_accepts(&state.schemas_ks, &criterion_id)
        .await?
        .ok_or_else(|| {
            TaskError::declared(
                HIDDEN_WITHDRAW_ERR_NO_SUCH_CRITERION,
                AppError::NotFound(format!("no criterion `{criterion_id}`")),
            )
        })?;
    let withdrawn = criterion.hidden_vetting.take().is_some();
    if withdrawn {
        // Without hidden vetting each statement is a credential in the application, and an
        // application carries fewer of them than a proof: the number is lowered first.
        if let Some(why) = criterion.unmeetable_statements() {
            return Err(AppError::Conflict(format!(
                "without hidden vetting nobody could meet criterion `{criterion_id}`: {why}. \
                 Lower its number of statements first, then turn hidden vetting off"
            ))
            .into());
        }
        // VTI-APV-023: taking a way of meeting the criterion away is as much a change to the
        // join criteria as adding one. Withdrawing what is not there changes nothing and asks
        // nothing.
        settle(
            state,
            actor,
            doc,
            &criterion_id,
            &format!(
                "Turn off hidden vetting for the join criterion {criterion_id}, which decides \
                 who may become a member of this community"
            ),
        )
        .await?;
        store_accepts(&state.schemas_ks, &criterion).await?;
        audit_change(
            state,
            signer,
            HiddenVettingChangedData {
                criterion_id: criterion_id.clone(),
                change: "withdrawn".into(),
                vetter_labels: Vec::new(),
                token_labels: Vec::new(),
                drip_per_tick: None,
                events: Vec::new(),
                approved_events: Vec::new(),
            },
        )
        .await?;
    }
    let response = serde_json::json!({
        "criterionId": criterion_id,
        "withdrawn": withdrawn,
        "requirementsDigest": served_digest(criterion)?,
    });
    // Built as JSON and read through the generated type, so the answer is the specification's
    // shape or nothing.
    let typed: vti_specs::vtc::vetting::hidden::withdraw::v0_1::Response =
        serde_json::from_value(response)
            .map_err(|e| AppError::Internal(format!("withdraw response: {e}")))?;
    serde_json::to_value(typed)
        .map_err(|e| AppError::Internal(format!("withdraw response: {e}")).into())
}

/// Read one criterion's stored hidden-vetting configuration (`vtc/vetting/hidden/show/0.1`):
/// what an edit has to start from, since publish replaces `events` wholesale and the manifest
/// omits each event's `approvedBy` and `graceDays`. With it, the counts an administrator needs —
/// members enrolled under each live vetter label, and each event's demand against its floor —
/// as counts only, never which members.
pub(crate) async fn show_hidden_vetting_core(
    state: &AppState,
    criterion_id: String,
) -> Result<Value, TaskError> {
    let criterion = get_accepts(&state.schemas_ks, &criterion_id)
        .await?
        .ok_or_else(|| {
            TaskError::declared(
                HIDDEN_SHOW_ERR_NO_SUCH_CRITERION,
                AppError::NotFound(format!("no criterion `{criterion_id}`")),
            )
        })?;
    let config = match criterion.hidden_vetting.as_ref() {
        Some(v) => Some(
            serde_json::from_value::<HiddenVettingConfig>(v.clone())
                .map_err(|e| AppError::Internal(format!("stored hidden vetting: {e}")))?,
        ),
        None => None,
    };
    let mut response = serde_json::json!({
        "criterionId": criterion_id,
        "enabled": config.is_some(),
        "requirementsDigest": served_digest(criterion)?,
    });
    if let Some(config) = config {
        let labels: Vec<String> = config
            .live_periods
            .iter()
            .map(|p| format!("vetter/{p}"))
            .collect();
        let enrolled = crate::vetting::pcs_issue::enrolled_counts(state, &labels).await?;
        let today = vti_rooms::clock::Day::today();
        let mut status = Vec::with_capacity(config.events.len());
        for event in &config.events {
            let size = crate::vetting::pcs_event::group_size(state, &event.event_id).await?;
            let approver_in_event = match event.approved_by.as_deref() {
                Some(a) => crate::vetting::pcs_event::has_asked(state, &event.event_id, a).await?,
                None => false,
            };
            let approved = event.approved_by.is_some() && !approver_in_event;
            status.push(serde_json::json!({
                "eventId": event.event_id,
                "groupFloor": event.group_floor,
                "groupSize": size,
                "approved": approved,
                "live": approved && size >= event.group_floor && today <= event.closes_after(),
            }));
        }
        let map = response.as_object_mut().expect("object literal");
        map.insert(
            "stored".into(),
            serde_json::to_value(&config)
                .map_err(|e| AppError::Internal(format!("encode stored: {e}")))?,
        );
        map.insert("published".into(), config.published());
        map.insert(
            "enrolledVetters".into(),
            serde_json::to_value(enrolled)
                .map_err(|e| AppError::Internal(format!("encode counts: {e}")))?,
        );
        map.insert("eventStatus".into(), Value::Array(status));
    }
    let typed: vti_specs::vtc::vetting::hidden::show::v0_1::Response =
        serde_json::from_value(response)
            .map_err(|e| AppError::Internal(format!("show response: {e}")))?;
    serde_json::to_value(typed)
        .map_err(|e| AppError::Internal(format!("show response: {e}")).into())
}

// `POST /vetting/hidden` was a REST route here — always admin-only, and its
// derivation is `publish_hidden_vetting_core` above. It is
// `vtc/vetting/hidden/publish/0.1` now, served on the spine
// (`crate::trust_tasks::handle_hidden_publish`), behind the same
// `vetting-pcs` feature this whole module is gated on.
