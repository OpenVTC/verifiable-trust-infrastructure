//! A planned rotation of a role a service holds (CONVENTIONS §22.3,
//! VTI-KEY-228, VTI-KEY-229): the approved successors are delivered first,
//! published once every holder has proved it holds them, and the old keys
//! removed once every holder uses the new ones.
//!
//! [`super::key_roles_rotate`] previews such a rotation as any other. What
//! differs is the apply: [`deliver`] records the plan's successors
//! *unpublished* (`role_keys::stage_for_holder`), opens the change its holders
//! are told of (`dids::held_change`) and spends the plan. Nothing is signed.
//! [`run`], a step of the key-role reconciler's pass, then takes each open
//! change as far as its holders' answers and the clock allow:
//!
//! 1. every holder has `loaded`: the successors are published beside the old
//!    keys, by an entry computed against the identity as it then is. A plan of
//!    this module's own carries it, so it is signed, held, published, resumed
//!    and settled as every key-role entry is (`key_role_append`);
//! 2. the switch, no earlier than that entry's cache horizon: the holders are
//!    asked to switch;
//! 3. every holder has `switched` and the overlap has ended: the old keys are
//!    retired by `key_roles_auto_retire`, or by request, which both ask
//!    [`may_retire`] first;
//! 4. the removal is published: the holders are asked to destroy the old keys
//!    once their hold ends.
//!
//! **Whose authority.** The rotation's initiator's, read again before the
//! entry, as for a scheduled retirement, with the rights a change to a DID's
//! keys needs (`operations::key_authority`). Without it nothing is published:
//! the change waits, and is ended or started again by an administrator.
//!
//! **Crash safety.** Each step reads what is stored and may be taken again:
//!
//! - after staging, before the change is opened: the plan is still there. The
//!   same request finishes it; once the plan has lapsed, the staged keys are
//!   destroyed here ([`destroy_orphans`]);
//! - after the change is opened, before the plan is spent: the same request
//!   gets the same change;
//! - once a publication is decided (`held_change::begin_publish`) the change
//!   can be aborted only while no entry of it is signed ([`abort`]). The entry's
//!   own plan says what became of it,
//!   and the successors' schedule rows say when it was published;
//! - a power failure can take back every record of a publication that the host
//!   has. Once the log is put back (`restore-log`), the new key is in the
//!   identity's document and staged here: [`settle_listed`] gives it its
//!   schedule, and no staged key the document lists is ever destroyed;
//! - an abort marks the change first, then destroys its keys: a crash between
//!   leaves them to [`destroy_orphans`].

use std::collections::BTreeSet;

use serde_json::{Value, json};
use vta_key_roles::plan::{
    DEFAULT_PLAN_TTL_SECS, Plan, PlanDraft, PlanState, PlanSubject, bare, new_preview_id,
    request_digest,
};
use vta_key_roles::role_keys::RoleBinding;
use vta_key_roles::rotate::{
    KeySchedule, ScheduleSide, Switch, horizon_secs, role_keys, stage_successors,
};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_5::IdentityKeyRole;

use super::concurrency::DID_UPDATE_LOCKS;
use super::holder_guard::{Evidence, same_identity};
use super::key_role_append::{
    self, AppendDeps, ApplyArgs, ApplyError, ApplyOutcome, EntryChange, IdentityHead,
    commitment_of, committed_update_key, mint_successor, read_head,
};
use super::key_roles::APPLY_LEASE_SECS;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::keys::{KeyRecord, KeyStatus};
use crate::operations::dids::held_change::{
    self, AddedKey, ConfirmedBy, HeldChange, NewChange, Phase, RemovedKey, RotationTerms, State,
    StepRefusal,
};
use crate::operations::dids::holder_record;
use crate::operations::dids::plans::PlanStore;
use crate::operations::dids::role_keys::{self, bindings_for, decryption_hold, schedule};
use crate::operations::key_authority;
use crate::server::AppState;

/// The audit action of a rotation delivered to its holders.
pub const DELIVERED_ACTION: &str = "did.changes.deliver";
/// The audit action of the entry that published its successors.
pub const PUBLISHED_ACTION: &str = "did.changes.publish";

const CHANNEL: &str = "scheduled";

/// The task whose plan carries the entry that publishes a delivered rotation.
/// Its request names `changeId`, a member the task's schema does not have, so
/// no request from outside can have the same digest.
const TASK: &str = vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_ROTATE_1_6;

/// The caller is a party to the change it asks for or acts on (CONVENTIONS
/// §22.8).
pub const PARTY_TO_CHANGE: &str = "vta/dids:partyToChange";

/// Why a rotation of a held role cannot be taken through its holders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Unable {
    /// The identity is the mediator this VTA connects through.
    Transport,
    /// The caller holds the keys, or is the identity itself.
    Party,
    /// Somebody holds the keys whom the VTA cannot ask. Says who and what to
    /// do about it.
    Unreachable(String),
}

/// Who holds a role outside this VTA, as far as a rotation is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Held {
    /// Nobody: it rotates as any other.
    No,
    /// These entries, all of which can be told and asked.
    By(Vec<String>),
    Unable(Unable),
}

pub(super) fn stores<'a>(deps: &'a AppendDeps<'_>) -> held_change::Stores<'a> {
    held_change::Stores {
        webvh_ks: deps.webvh_ks,
        acl_ks: deps.acl_ks,
        mediator_did: super::holder_guard::mediator_did(deps.config),
        resolver: Some(deps.did_resolver),
        audit: Some(deps.audit),
    }
}

/// Who holds `role` of `did` outside this VTA, for a rotation `caller` asks
/// for.
///
/// A named credential that took the keys and cannot be told of new ones, or a
/// release to nobody known by name, is somebody a rotation would strand
/// (CONVENTIONS §22.2): refused. The markers of a release name nobody. Where
/// the DID has a holder that can be asked they are read as that holder's, and
/// where it has none they too refuse.
pub(crate) async fn held_by(
    deps: &AppendDeps<'_>,
    did: &str,
    role: IdentityKeyRole,
    caller: &str,
) -> Result<Held, AppError> {
    if !super::holder_guard::holder_may_hold(role) {
        return Ok(Held::No);
    }
    let record = holder_record::read(deps.guard_stores(), did).await?;
    if !record.is_held() {
        return Ok(Held::No);
    }
    if record.evidence.contains(&Evidence::Transport) {
        return Ok(Held::Unable(Unable::Transport));
    }
    let names = holder_record::names(deps.webvh_ks, did).await?;
    let askable = held_change::askable_holders(stores(deps), did).await?;
    let mut parties = names.clone();
    for (entry, _) in &askable {
        parties.extend(held_change::credential_of(deps.acl_ks, entry).await?);
    }
    if parties.iter().any(|p| same_identity(p, caller)) {
        return Ok(Held::Unable(Unable::Party));
    }
    let told_of_role: Vec<String> = askable
        .iter()
        .filter(|(_, messaging_only)| !messaging_only || role == IdentityKeyRole::Messaging)
        .map(|(entry, _)| entry.clone())
        .collect();
    if let Some(t) = record.row.taken.iter().find(|t| {
        t.entry
            .as_ref()
            .is_none_or(|entry| askable.iter().all(|(e, _)| e != entry))
    }) {
        return Ok(Held::Unable(Unable::Unreachable(format!(
            "{} took its keys ({}) and holds no capability to be given new ones. Give its entry \
             `context-secrets-release` and let it load its keys that way; or, if it no longer \
             has them, say so offline with `vta holders clear`",
            t.credential.as_deref().unwrap_or("somebody unnamed"),
            t.through
        ))));
    }
    if told_of_role.is_empty() {
        // Held under `context-messaging-release` alone: no holder has this
        // role's keys.
        if !askable.is_empty() && record.evidence.is_empty() {
            return Ok(Held::No);
        }
        let mut why: Vec<_> = record.evidence.iter().map(Evidence::describe).collect();
        if why.is_empty() {
            why.push("the entry of the service that holds its keys has expired".into());
        }
        return Ok(Held::Unable(Unable::Unreachable(format!(
            "{}, and no entry can be given new keys. Give the service that runs it an entry \
             with `context-secrets-release` and let it load its keys that way; or, if nobody has \
             them, say so offline with `vta holders clear`",
            why.join("; ")
        ))));
    }
    Ok(Held::By(told_of_role))
}

/// Refuse another change to `role` of `log_did` while a delivered rotation of
/// it is open (`rotationInProgress`): the words, or `None`.
pub(crate) async fn busy(
    deps: &AppendDeps<'_>,
    log_did: &str,
    role: IdentityKeyRole,
) -> Result<Option<String>, AppError> {
    Ok(held_change::changes(deps.webvh_ks, log_did)
        .await?
        .iter()
        .find(|c| c.holds_role(&role.to_string()))
        .map(|c| {
            format!(
                "the `{role}` role of {log_did} has a rotation under way with the service that \
                 holds it (changeId {}); it must finish first, or be ended before it is \
                 published (vta/dids/changes/list, vta/dids/changes/abort)",
                c.change_id
            )
        }))
}

/// The change the approved rotation `rotation_id` started, open or ended.
pub(crate) async fn started_by(
    deps: &AppendDeps<'_>,
    log_did: &str,
    rotation_id: &str,
) -> Result<Option<HeldChange>, AppError> {
    Ok(held_change::changes(deps.webvh_ks, log_did)
        .await?
        .into_iter()
        .find(|c| {
            c.terms
                .as_ref()
                .is_some_and(|t| t.rotation_id == rotation_id)
        }))
}

/// What stands against retiring a key while a delivered rotation is open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RetireGate {
    /// No open change touches it: judged as any key.
    Free,
    /// Every holder uses its successor.
    Ready,
    /// A holder has not confirmed the switch (`holderNotConfirmed`): why.
    NotConfirmed(String),
    /// It is the successor, or another key of a role that is changing
    /// (`rotationInProgress`): why.
    Busy(String),
}

/// Whether the open changes of `log_did` let the `role` key `key_id` be
/// retired.
pub(crate) async fn may_retire(
    deps: &AppendDeps<'_>,
    log_did: &str,
    role: IdentityKeyRole,
    key_id: &str,
) -> Result<RetireGate, AppError> {
    let changes = held_change::changes(deps.webvh_ks, log_did).await?;
    let same = |id: &str| under(log_did, id) == under(log_did, key_id);
    let open = |c: &&HeldChange| c.state.is_open() && c.terms.is_some();
    if let Some(c) = changes
        .iter()
        .filter(open)
        .find(|c| c.remove.iter().any(|k| same(&k.key_id)))
    {
        // Asked of whoever holds the keys now, not of whoever did at the last
        // pass.
        return Ok(
            if c.may_remove() && !waits_for_holder(deps, log_did, &c.change_id).await? {
                RetireGate::Ready
            } else {
                RetireGate::NotConfirmed(format!(
                    "{key_id} is being replaced (changeId {}), and the service that holds it has \
                 not confirmed that it uses the new key. It is retired once it has",
                    c.change_id
                ))
            },
        );
    }
    Ok(match busy(deps, log_did, role).await? {
        Some(why) => RetireGate::Busy(why),
        None => RetireGate::Free,
    })
}

/// `change` as the tasks answer it (`HeldKeyChange`), each holder by its
/// credential as it is now. One that is `unanswered` has no name before
/// `vta/dids/changes/list/0.3` and `advance/0.3`: an earlier version leaves it
/// out.
pub(crate) async fn view(deps: &AppendDeps<'_>, change: &HeldChange) -> Result<Value, AppError> {
    let at = held_change::rfc3339;
    let mut holders = Vec::new();
    for h in &change.holders {
        // An entry that is gone has no credential left to name.
        let named = held_change::credential_of(deps.acl_ks, &h.entry)
            .await?
            .unwrap_or_else(|| h.entry.clone());
        let mut view = json!({ "holder": named, "confirmations": [] });
        for c in h.full_confirmations() {
            let mut one = json!({ "gate": c.gate, "recordedAt": at(c.at) });
            match &c.by {
                ConfirmedBy::Holder { .. } => one["confirmedBy"] = json!("holder"),
                ConfirmedBy::Administrator { did, reason } => {
                    one["confirmedBy"] = json!("administrator");
                    if let Some(did) = did {
                        one["administrator"] = json!(did);
                    }
                    if let Some(reason) = reason {
                        one["reason"] = json!(reason);
                    }
                }
            }
            if let Some(list) = view["confirmations"].as_array_mut() {
                list.push(one);
            }
        }
        let sent = h.notices.iter().filter(|n| n.last_at > 0);
        if let Some(n) = sent.max_by_key(|n| n.last_at) {
            view["lastNoticeAt"] = json!(at(n.last_at));
            view["adoptBefore"] = json!(at(n.adopt_before));
        }
        holders.push(view);
    }
    let mut roles: Vec<&str> = change
        .add
        .iter()
        .map(|k| k.messaging)
        .chain(change.remove.iter().map(|k| k.messaging))
        .map(|m| if m { "messaging" } else { "operational" })
        .collect();
    roles.sort_unstable();
    roles.dedup();
    let mut out = json!({
        "changeId": change.change_id,
        "did": change.did,
        "contextId": change.context_id,
        "kind": if change.is_revocation() { "revocation" } else { "rotation" },
        "roles": roles,
        "state": match change.is_unanswered() {
            true => json!("unanswered"),
            false => json!(change.state),
        },
        "holders": holders,
        "startedBy": change.started_by,
        "startedAt": at(change.started_at),
    });
    if change.state == State::WaitingForHolder {
        out["waitingFor"] = json!(change.phase.gate());
    }
    let next = if change.may_remove() {
        // The end of the overlap, as the old key's schedule has it.
        match change.remove.first() {
            Some(k) => {
                let log_did = holder_record::log_did(deps.webvh_ks, &change.did).await?;
                schedule(deps.keys_ks, &under(&log_did, &k.key_id))
                    .await?
                    .map(|s| s.overlap_until)
            }
            None => None,
        }
    } else {
        change.next_step_after
    };
    if let Some(next) = next {
        out["nextStepAfter"] = json!(at(next));
    }
    let unread = change.unread_entry.as_ref().map(|row| {
        format!(
            "the access entry of {row} cannot be read and may belong to a holder of these keys: \
             the change stays open until it is repaired or removed"
        )
    });
    let ids = |keys: Vec<&String>| (!keys.is_empty()).then(|| json!(keys));
    let optional = [
        (
            "successors",
            ids(change.add.iter().map(|k| &k.key_id).collect()),
        ),
        (
            "predecessors",
            ids(change.remove.iter().map(|k| &k.key_id).collect()),
        ),
        (
            "publishedInVersionId",
            change.published_in.as_ref().map(|v| json!(v)),
        ),
        (
            "removedInVersionId",
            change.removed_in.as_ref().map(|v| json!(v)),
        ),
        (
            "rotationId",
            change.terms.as_ref().map(|t| json!(t.rotation_id)),
        ),
        ("endedAt", change.ended_at.map(|t| json!(at(t)))),
        (
            "reason",
            unread
                .as_ref()
                .or(change.reason.as_ref())
                .or(change.terms.as_ref().and_then(|t| t.reason.as_ref()))
                .map(|r| json!(r)),
        ),
    ];
    for (member, value) in optional {
        if let Some(value) = value {
            out[member] = value;
        }
    }
    Ok(out)
}

/// Whether `caller` is a party to a change of `did`'s keys (CONVENTIONS
/// §22.8): the identity, or a holder of its keys, of those `change` names too,
/// by the credential its entry has now.
pub(crate) async fn is_party(
    deps: &AppendDeps<'_>,
    did: &str,
    change: Option<&HeldChange>,
    caller: &str,
) -> Result<bool, AppError> {
    let mut parties = holder_record::names(deps.webvh_ks, did).await?;
    let askable = held_change::askable_holders(stores(deps), did).await?;
    for entry in change
        .into_iter()
        .flat_map(|c| &c.holders)
        .map(|h| &h.entry)
        .chain(askable.iter().map(|(e, _)| e))
    {
        parties.extend(held_change::credential_of(deps.acl_ks, entry).await?);
    }
    Ok(parties.iter().any(|p| same_identity(p, caller)))
}

/// Why `caller` may not start a planned change to the `role` keys of `did`: it
/// is a party to it (CONVENTIONS §22.8). `None` where it may, and for a role
/// whose keys never leave this VTA.
pub(crate) async fn refuse_party(
    deps: &AppendDeps<'_>,
    did: &str,
    role: IdentityKeyRole,
    caller: &str,
) -> Result<Option<String>, AppError> {
    let party =
        super::holder_guard::holder_may_hold(role) && is_party(deps, did, None, caller).await?;
    Ok(party.then(|| {
        format!(
            "you hold the `{role}` keys of {did}, or are {did}: an administrator who does not \
             changes them"
        )
    }))
}

/// Whether the step-up of `plan` must show that a person was there (CONVENTIONS
/// §22.8): it changes a role a service may hold, for a caller that was once
/// given the identity's private keys.
pub(crate) async fn needs_person(deps: &AppendDeps<'_>, plan: &Plan) -> Result<bool, AppError> {
    let PlanSubject::Identity { did } = &plan.subject else {
        return Ok(false);
    };
    let held = [IdentityKeyRole::Operational, IdentityKeyRole::Messaging]
        .iter()
        .any(|r| plan.roles.contains(&r.to_string()));
    Ok(held && took_keys(deps, did, &plan.caller).await?)
}

/// The tasks that plan a change to the keys of the identity their `did` names.
/// A revocation is none: nobody waits for an approval to withdraw a key.
const KEY_CHANGES: [&str; 8] = [
    "vta/dids/keys/add",
    "vta/dids/keys/rotate",
    "vta/dids/keys/retire",
    "vta/dids/changes/advance",
    "vta/dids/posture/set",
    "vta/dids/upgrade",
    "vta/webvh/dids/update",
    "vta/webvh/dids/rotate-keys",
];

fn plans_a_key_change(type_uri: &str) -> bool {
    type_uri
        .strip_prefix("https://trusttasks.org/spec/")
        .and_then(|task| task.rsplit_once('/'))
        .is_some_and(|(task, _version)| KEY_CHANGES.contains(&task))
}

/// Those of `approvers` whose approval of this task counts for nothing: the
/// parties to the key change it plans (CONVENTIONS §22.8).
pub(crate) async fn parties_among(
    state: &AppState,
    type_uri: &str,
    payload: &Value,
    approvers: &[String],
) -> Result<Vec<String>, AppError> {
    let Some(did) = payload.get("did").and_then(Value::as_str) else {
        return Ok(Vec::new());
    };
    if !plans_a_key_change(type_uri) {
        return Ok(Vec::new());
    }
    let log_did = holder_record::log_did(&state.webvh_ks, did).await?;
    if crate::webvh_store::get_did(&state.webvh_ks, &log_did)
        .await?
        .is_none()
    {
        return Ok(Vec::new());
    }
    let resolver = state
        .did_resolver
        .as_ref()
        .ok_or_else(|| AppError::Internal("DID resolver not available".into()))?;
    let config = state.config.read().await.clone();
    let deps = AppendDeps::from_app_state(state, &config, resolver);
    let change = match payload.get("changeId").and_then(Value::as_str) {
        Some(id) => held_change::changes(deps.webvh_ks, &log_did)
            .await?
            .into_iter()
            .find(|c| c.change_id == id),
        None => None,
    };
    let mut parties = Vec::new();
    for approver in approvers {
        if is_party(&deps, &log_did, change.as_ref(), approver).await? {
            parties.push(approver.clone());
        }
    }
    Ok(parties)
}

/// Whether `did` is the mediator this VTA connects through.
pub(crate) async fn is_transport(deps: &AppendDeps<'_>, did: &str) -> Result<bool, AppError> {
    let Some(mediator) = super::holder_guard::mediator_did(deps.config) else {
        return Ok(false);
    };
    Ok(holder_record::names(deps.webvh_ks, did)
        .await?
        .iter()
        .any(|n| same_identity(n, mediator)))
}

/// Whether `caller` was ever given the identity's private keys, and so may be
/// a service (CONVENTIONS §22.8): its step on a change then needs an approval
/// that shows a person was there.
pub(crate) async fn took_keys(
    deps: &AppendDeps<'_>,
    did: &str,
    caller: &str,
) -> Result<bool, AppError> {
    let record = holder_record::read(deps.guard_stores(), did).await?;
    Ok(record.row.taken.iter().any(|t| {
        t.credential
            .as_deref()
            .is_some_and(|c| same_identity(c, caller))
    }))
}

/// Deliver the approved rotation `plan`, claimed by its apply: record its
/// successors unpublished and open the change `holders` are asked about.
/// `did` is the identity as the request named it.
pub(crate) async fn deliver(
    deps: &AppendDeps<'_>,
    plan: &Plan,
    head: &IdentityHead,
    did: &str,
    role: IdentityKeyRole,
    holders: Vec<String>,
    reason: Option<&str>,
) -> Result<HeldChange, AppError> {
    let log_did = &head.record.did;
    let staged = role_keys::stage_for_holder(deps.keys_ks, plan, log_did)
        .await
        .map_err(|e| match e {
            role_keys::ActivateError::Store(e) => e,
            e => AppError::Internal(e.to_string()),
        })?;
    let named = context_name(deps, &head.record.context_id, log_did, did).await?;
    let messaging = role == IdentityKeyRole::Messaging;
    let successors: Vec<_> = plan
        .pending_keys
        .iter()
        .filter(|k| k.switch.is_some())
        .cloned()
        .collect();
    let switches: Vec<_> = successors
        .iter()
        .filter_map(|k| k.switch.as_ref())
        .collect();
    let first = switches
        .first()
        .ok_or_else(|| AppError::Internal("the plan stages no successor".into()))?;
    let change = held_change::open(
        stores(deps),
        NewChange {
            did: named.clone(),
            context_id: head.record.context_id.clone(),
            add: staged
                .iter()
                .map(|r| AddedKey {
                    key_id: under(&named, &r.key_id),
                    key_type: r.key_type.clone(),
                    public_key: r.public_key.clone(),
                    messaging,
                })
                .collect(),
            remove: switches
                .iter()
                .map(|s| RemovedKey {
                    key_id: under(&named, &s.replaces),
                    messaging,
                })
                .collect(),
            holders,
            started_by: plan.caller.clone(),
            revoked_at_version: None,
            terms: Some(RotationTerms {
                rotation_id: plan.preview_id.clone(),
                role: role.to_string(),
                activates_at: first.activates_at,
                overlap_until: first.overlap_until,
                auto_retire: first.auto_retire,
                successors,
                reason: reason.map(str::to_string),
            }),
        },
    )
    .await?;
    audit(
        deps,
        DELIVERED_ACTION,
        &plan.caller,
        log_did,
        Some(&change.context_id),
        &format!(
            "changeId={} rotationId={} role={role} successors={} holders={}",
            change.change_id,
            plan.preview_id,
            joined(change.add.iter().map(|k| k.key_id.as_str())),
            joined(change.holders.iter().map(|h| h.entry.as_str())),
        ),
    )
    .await;
    Ok(change)
}

fn joined<'a>(ids: impl Iterator<Item = &'a str>) -> String {
    ids.collect::<Vec<_>>().join(",")
}

/// `key_id` under the name `did`.
pub(super) fn under(did: &str, key_id: &str) -> String {
    let fragment = key_id.split_once('#').map_or(key_id, |(_, f)| f);
    format!("{did}#{fragment}")
}

/// The DID as the identity's context, and so its holder, names it.
pub(super) async fn context_name(
    deps: &AppendDeps<'_>,
    context_id: &str,
    log_did: &str,
    asked: &str,
) -> Result<String, AppError> {
    let names = holder_record::names(deps.webvh_ks, log_did).await?;
    let context = crate::contexts::get_context(deps.contexts_ks, context_id).await?;
    Ok(context
        .and_then(|c| c.did)
        .filter(|d| names.iter().any(|n| n == d || same_identity(n, d)))
        .unwrap_or_else(|| {
            if names.iter().any(|n| n == asked) {
                asked.to_string()
            } else {
                log_did.to_string()
            }
        }))
}

async fn audit(
    deps: &AppendDeps<'_>,
    action: &str,
    actor: &str,
    did: &str,
    context_id: Option<&str>,
    detail: &str,
) {
    vta_audit::record_with_detail_best_effort(
        deps.audit,
        action,
        actor,
        Some(did),
        "success",
        Some(CHANNEL),
        context_id,
        Some(detail),
    )
    .await;
}

// ── The pass ────────────────────────────────────────────────────────────────

/// What a pass did with one change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Nothing to do yet: why.
    Waits(String),
    /// Its successors were published.
    Published { version_id: String },
    /// Its holders are asked for the next phase.
    Asked(Phase),
    /// It can no longer be made; its keys are destroyed.
    Superseded(String),
    /// Something an administrator has to put right.
    Withheld(String),
}

/// One pass over every open rotation delivered to a holder, and over the keys
/// of those that ended unpublished. One change that fails is logged and tried
/// again; it holds up no other.
pub async fn run(state: &AppState, deps: &AppendDeps<'_>) -> Result<Vec<(String, Step)>, AppError> {
    let mut out = Vec::new();
    let plans = PlanStore::new(deps.plans_ks);
    let staged: BTreeSet<_> = role_keys::unpublished_successors(deps.keys_ks)
        .await?
        .into_iter()
        .map(|row| (row.did, row.rotation_id))
        .collect();
    for (did, rotation_id) in staged {
        let _guard = DID_UPDATE_LOCKS.acquire(&did).await;
        if let Err(e) = settle_listed(deps, &did, &rotation_id).await {
            tracing::warn!(%did, rotation_id, error = %e,
                "whether a staged key is published already could not be settled; it is tried \
                 again");
        }
    }
    for (log_did, changes) in held_change::all(deps.webvh_ks).await? {
        // The approval each was started with is spent, also where its apply
        // died before it could say so.
        for terms in changes.iter().filter_map(|c| c.terms.as_ref()) {
            let now = crate::clock::now_secs();
            if let Err(e) = plans
                .drop_spent(&terms.rotation_id, now, APPLY_LEASE_SECS)
                .await
            {
                tracing::warn!(did = %log_did, preview_id = %terms.rotation_id, error = %e,
                    "the spent plan of a delivered rotation could not be dropped");
            }
        }
        let revoked = match forget_revoked(deps, &log_did, &changes).await {
            Ok(revoked) => revoked,
            Err(e) => {
                tracing::warn!(did = %log_did, error = %e,
                    "its revoked keys were not read; its key changes wait");
                continue;
            }
        };
        for change in changes {
            if !change.state.is_open() || change.terms.is_none() {
                continue;
            }
            let id = change.change_id.clone();
            let next = if revoked {
                // Read as the revocation left it.
                let now = held_change::changes(deps.webvh_ks, &log_did).await?;
                match now.into_iter().find(|c| c.change_id == id) {
                    Some(c) if c.state.is_open() => advance(state, deps, &log_did, c).await,
                    _ => Ok(Step::Superseded("a key it adds was revoked".into())),
                }
            } else {
                advance(state, deps, &log_did, change).await
            };
            match next {
                Ok(step) => {
                    match &step {
                        Step::Waits(why) => {
                            tracing::debug!(did = %log_did, change = %id, why, "a key change waits")
                        }
                        Step::Withheld(why) => tracing::warn!(did = %log_did, change = %id, why,
                            "a key change cannot go on until an administrator acts"),
                        step => {
                            tracing::info!(did = %log_did, change = %id, ?step, "a key change moved on")
                        }
                    }
                    out.push((id, step));
                }
                Err(e) => tracing::warn!(did = %log_did, change = %id, error = %e,
                    "a key change could not be taken further; it is tried again"),
            }
        }
    }
    destroy_orphans(deps).await?;
    Ok(out)
}

/// Take the keys the published document lists as revoked, and new keys whose
/// records are, out of the open changes of `log_did`. Read from what is
/// published, so it does not matter which request revoked a key, or whether
/// this process lived to say so. `true` when there was one.
async fn forget_revoked(
    deps: &AppendDeps<'_>,
    log_did: &str,
    changes: &[HeldChange],
) -> Result<bool, AppError> {
    let open = || {
        changes
            .iter()
            .filter(|c| c.state.is_open() && c.terms.is_some())
    };
    if open().next().is_none() {
        return Ok(false);
    }
    let Some(head) = read_head(deps.webvh_ks, log_did).await? else {
        return Ok(false);
    };
    let mut revoked: Vec<String> = head.document["verificationMethod"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|m| m.get("revoked").is_some())
        .filter_map(|m| Some(under(log_did, m["id"].as_str()?)))
        .collect();
    let named = |id: &String| {
        open().any(|c| {
            let mut ids = c
                .add
                .iter()
                .map(|k| &k.key_id)
                .chain(c.remove.iter().map(|k| &k.key_id));
            ids.any(|k| under(log_did, k) == *id)
        })
    };
    revoked.retain(named);
    for key in open().flat_map(|c| &c.add) {
        // A new key is not retired while its change is open, so one out of
        // force was revoked, with the key it replaces or by itself.
        let id = under(log_did, &key.key_id);
        if record(deps, &id)
            .await?
            .is_some_and(|r| r.status == KeyStatus::Revoked)
        {
            revoked.push(id);
        }
    }
    if revoked.is_empty() {
        return Ok(false);
    }
    let ids: Vec<&str> = revoked.iter().map(String::as_str).collect();
    let by = "vta/dids/keys/revoke";
    held_change::forget_revoked(deps.webvh_ks, log_did, &ids, by).await?;
    Ok(true)
}

async fn advance(
    state: &AppState,
    deps: &AppendDeps<'_>,
    log_did: &str,
    change: HeldChange,
) -> Result<Step, AppError> {
    // Another party's to finish (VTI-KEY-226).
    holder_record::refuse_other_owner(deps.webvh_ks, log_did).await?;
    let now = crate::clock::now_secs();
    let id = change.change_id.as_str();
    match change.phase {
        Phase::Deliver if change.published_in.is_some() => match change.next_step_after {
            Some(at) if now >= at => {
                held_change::next_phase(deps.webvh_ks, log_did, id, Phase::Deliver, None).await?;
                Ok(Step::Asked(Phase::Switch))
            }
            _ => Ok(Step::Waits("the switch is not due".into())),
        },
        Phase::Deliver => {
            // What the keys' own rows say comes first: a publication this
            // process did not live to record.
            if let Some(row) = published_row(deps, log_did, &change).await? {
                return record_publication(deps, log_did, &change, &row).await;
            }
            if waits_for_holder(deps, log_did, id).await? {
                return Ok(Step::Waits("a holder has not loaded the new keys".into()));
            }
            publish(state, deps, log_did, change).await
        }
        Phase::Switch => {
            if waits_for_holder(deps, log_did, id).await? {
                return Ok(Step::Waits("a holder has not switched".into()));
            }
            let Some((version, hold_until)) = removal(deps, log_did, &change).await? else {
                return Ok(Step::Waits("the old keys are still published".into()));
            };
            held_change::removed(deps.webvh_ks, log_did, id, &version, hold_until).await?;
            Ok(Step::Asked(Phase::Retire))
        }
        Phase::Retire | Phase::Revoke => Ok(Step::Waits(
            "a holder has not destroyed the old keys".into(),
        )),
    }
}

/// Whether `change_id` waits for somebody who holds the keys now
/// (`held_change::sync_holders`).
async fn waits_for_holder(
    deps: &AppendDeps<'_>,
    log_did: &str,
    change_id: &str,
) -> Result<bool, AppError> {
    let (waits, left) = held_change::sync_holders(stores(deps), log_did, change_id).await?;
    for l in &left {
        tracing::warn!(did = %l.did, change = %l.change_id, entry = %l.entry,
            entirely = l.entirely, "a holder lost a DID's keys during a key change");
        audit(
            deps,
            held_change::LEFT_ACTION,
            deps.config.vta_did.as_deref().unwrap_or("vta"),
            log_did,
            Some(&l.context_id),
            &l.detail(),
        )
        .await;
    }
    Ok(waits)
}

/// The schedule row of the change's first successor, once a version published
/// it.
async fn published_row(
    deps: &AppendDeps<'_>,
    log_did: &str,
    change: &HeldChange,
) -> Result<Option<KeySchedule>, AppError> {
    let Some(key) = change.add.first() else {
        return Ok(None);
    };
    Ok(schedule(deps.keys_ks, &under(log_did, &key.key_id))
        .await?
        .filter(|s| !s.is_unpublished()))
}

async fn record_publication(
    deps: &AppendDeps<'_>,
    log_did: &str,
    change: &HeldChange,
    row: &KeySchedule,
) -> Result<Step, AppError> {
    let version = row.started_in_version_id.clone();
    let id = change.change_id.as_str();
    held_change::published(deps.webvh_ks, log_did, id, &version, row.switch_at).await?;
    audit(
        deps,
        PUBLISHED_ACTION,
        &change.started_by,
        log_did,
        Some(&change.context_id),
        &format!(
            "changeId={id} rotationId={} newVersionId={version} successors={}",
            row.rotation_id,
            joined(change.add.iter().map(|k| k.key_id.as_str()))
        ),
    )
    .await;
    Ok(Step::Published {
        version_id: version,
    })
}

/// The change can no longer be made as it was approved: end it. Its keys go
/// with it ([`destroy_orphans`], in this pass).
async fn supersede(
    deps: &AppendDeps<'_>,
    log_did: &str,
    change: &HeldChange,
    why: String,
) -> Result<Step, AppError> {
    held_change::end(
        deps.webvh_ks,
        log_did,
        &change.change_id,
        State::Superseded,
        &why,
    )
    .await?;
    Ok(Step::Superseded(why))
}

/// Publish the successors every holder has loaded, beside the old keys.
async fn publish(
    state: &AppState,
    deps: &AppendDeps<'_>,
    log_did: &str,
    change: HeldChange,
) -> Result<Step, AppError> {
    let terms = change
        .terms
        .as_ref()
        .ok_or_else(|| AppError::Internal("a rotation without its terms".into()))?;
    let id = change.change_id.as_str();
    let role: IdentityKeyRole = serde_json::from_value(json!(terms.role))?;
    let Some(head) = read_head(deps.webvh_ks, log_did).await? else {
        return Ok(Step::Withheld(format!("{log_did} is no longer held here")));
    };
    let plans = PlanStore::new(deps.plans_ks);
    let subject = PlanSubject::Identity {
        did: log_did.to_string(),
    };
    let raw = json!({ "did": log_did, "role": role, "changeId": id });
    let digest = request_digest(TASK, &raw)
        .map_err(|e| AppError::Internal(format!("request digest: {e}")))?;
    let is_mine = |p: &Plan| {
        p.caller == change.started_by && p.type_uri == bare(TASK) && p.request_digest == digest
    };
    let now = crate::clock::now_secs();
    let mut resume = None;
    for p in plans.for_subject(&subject).await? {
        // The approval of a request, not a change (`payload_approval`).
        if p.roles.is_empty() {
            continue;
        }
        // Holding an entry, or about to: its own request or the reconciler
        // finishes it. This change's own entry included.
        if p.is_in_flight() {
            return Ok(Step::Waits("another change to it is being applied".into()));
        }
        if !p.is_outstanding(now) {
            continue;
        }
        if !is_mine(&p) {
            return Ok(Step::Waits(
                "another change to it awaits its approval".into(),
            ));
        }
        if p.state == PlanState::Pending && p.base_version_id.as_deref() == Some(&head.version_id) {
            resume = Some(p.preview_id);
        }
    }

    // Exactly the approved key changes or none (`keys/rotate/1.6`, *A role held
    // outside the VTA*, item 5).
    let identity = vta_key_roles::check_key_role_identity(&head.document);
    let level = match identity {
        Ok(i) if i.declared_level() == KeyAssuranceLevel::RoleSeparated => i.declared_level(),
        _ => {
            let why = format!("{log_did} no longer keeps its keys at level 2");
            return supersede(deps, log_did, &change, why).await;
        }
    };
    let listed = role_keys(&head.document, role)
        .map_err(|e| AppError::Internal(format!("the identity's `{role}` keys: {e}")))?;
    for switch in terms.successors.iter().filter_map(|k| k.switch.as_ref()) {
        let in_use = listed
            .iter()
            .any(|k| k.verification_method == switch.replaces)
            && record(deps, &switch.replaces)
                .await?
                .is_some_and(|r| r.status == KeyStatus::Active);
        if !in_use {
            let why = format!("{} is no longer a key of the role", switch.replaces);
            return supersede(deps, log_did, &change, why).await;
        }
    }
    if let Some(key) = destroyed(deps, log_did, &change).await? {
        let why = format!("{key} is no longer one this VTA may publish");
        return supersede(deps, log_did, &change, why).await;
    }

    // The initiator's authority, as it stands now (CONVENTIONS §7, §12).
    let auth = super::key_roles_auto_retire::initiator_claims(deps, &change.started_by).await;
    let Some(auth) = auth.filter(|a| {
        a.role == crate::acl::Role::Admin && a.has_context_access(&head.record.context_id)
    }) else {
        // No entry of it is signed: a plan that holds one is in flight, above.
        return Ok(Step::Withheld(format!(
            "{}, who started it, no longer administers the context `{}`: give them that access \
             again, or end it (vta/dids/changes/abort) and rotate the role again",
            change.started_by, head.record.context_id
        )));
    };

    // On that entry: what the entry needs is asked of it, and it is read once
    // more where the change is held for publication.
    let on_it = || async {
        if let Some(why) = key_authority::refusal(
            &auth,
            Some(&head.record.context_id),
            Some(log_did),
            key_authority::Change::Other,
            "a change to a DID's keys",
        )
        .await?
        {
            return Ok(Step::Withheld(format!(
                "{}, who started it, may not make it now: {why}. Give them that right again, or end it \
             (vta/dids/changes/abort) and rotate the role again",
                change.started_by
            )));
        }
        let preview_id = match resume {
            Some(id) => id,
            None => match preview(deps, &auth, &plans, &change, &head, role, level, &digest).await?
            {
                Ok(id) => id,
                Err(why) => return Ok(Step::Waits(why)),
            },
        };
        // From here the change counts as published. Refused where it was ended
        // meanwhile; its plan then lapses, unapplied.
        held_change::begin_publish(deps.webvh_ks, log_did, id).await?;
        // The keys' own records again, last before the entry is signed: a key
        // revoked since they were read above is not published. What the change row
        // knows of revocations is pruned in time (`held_change::prune`); a record
        // is not.
        if let Some(key) = destroyed(deps, log_did, &change).await? {
            let why = format!("{key} is no longer one this VTA may publish");
            return supersede(deps, log_did, &change, why).await;
        }
        let outcome = key_role_append::claim_and_append(
            deps,
            &auth,
            ApplyArgs {
                type_uri: TASK,
                did: log_did,
                preview_id: &preview_id,
                request_digest: &digest,
                head_version_id: &head.version_id,
                // Given to the rotation, before its keys were delivered.
                step_up: false,
                authority: key_role_append::EntryAuthority::RoleKey,
                holder_break: None,
            },
            |plan| {
                Ok(EntryChange {
                    document: Some(plan.preview["document"].clone()),
                })
            },
            CHANNEL,
        )
        .await;
        match outcome {
            Ok(ApplyOutcome::Applied { .. }) => {
                let row = published_row(deps, log_did, &change)
                    .await?
                    .ok_or_else(|| {
                        AppError::Internal("a published successor has no schedule".into())
                    })?;
                record_publication(deps, log_did, &change, &row).await
            }
            Ok(ApplyOutcome::AwaitingStepUp(_)) => Err(AppError::Internal(
                "a delivered rotation was held for a second approval".into(),
            )),
            Err(ApplyError::App(e)) => Err(e),
            // The reconciler finishes an entry that was signed; anything else is
            // planned again.
            Err(e) => Ok(Step::Waits(format!(
                "its entry was not published yet: {e:?}"
            ))),
        }
    };
    crate::auth::standing::on_entry(state, &auth, on_it).await
}

/// Hold the plan of the entry that publishes the change's successors. `Err`:
/// another change came first.
#[allow(clippy::too_many_arguments)]
async fn preview(
    deps: &AppendDeps<'_>,
    auth: &AuthClaims,
    plans: &PlanStore<'_>,
    change: &HeldChange,
    head: &IdentityHead,
    role: IdentityKeyRole,
    level: KeyAssuranceLevel,
    digest: &str,
) -> Result<Result<String, String>, AppError> {
    let did = &head.record.did;
    let terms = change
        .terms
        .as_ref()
        .ok_or_else(|| AppError::Internal("a rotation without its terms".into()))?;
    let malformed =
        |e: vta_key_roles::RenderError| AppError::Internal(format!("a staged key: {e}"));
    let mut pending = terms.successors.clone();
    let horizon = horizon_secs(head.ttl);
    for switch in pending.iter_mut().filter_map(|k| k.switch.as_mut()) {
        switch.horizon_secs = horizon;
    }
    let staged = pending
        .iter()
        .map(|k| Ok((k.key_type, k.raw_public_key()?)))
        .collect::<Result<Vec<_>, _>>()
        .map_err(malformed)?;
    let document = stage_successors(&head.document, role, &staged)
        .map_err(|e| AppError::Internal(format!("add the delivered keys: {e}")))?;
    let committed = committed_update_key(deps.keys_ks, head).await?;
    let successor = mint_successor(deps, auth, &head.record.context_id, level)
        .await
        .map_err(|e| AppError::Internal(format!("mint an update successor: {e}")))?;
    let relationship =
        vta_key_roles::registry::registration(role).and_then(|r| r.relationship_name());
    let mut changes = Vec::new();
    for key in &pending {
        changes.push(json!({
            "op": "addKey",
            "role": role,
            "keyType": key.key_type,
            "publicKeyMultibase": key.public_key_multibase,
            "verificationMethod": format!("{did}#{}", key.fragment().map_err(malformed)?),
            "relationships": relationship.map(|r| vec![r]).unwrap_or_default(),
        }));
    }
    changes.push(json!({
        "op": "rotateUpdateKey",
        "role": IdentityKeyRole::Update,
        "keyType": "ed25519",
        "publicKeyMultibase": committed.public_key,
    }));
    changes.push(json!({
        "op": "commitUpdateKey",
        "role": IdentityKeyRole::Update,
        "keyType": "ed25519",
        "commitment": commitment_of(&successor.public_key_multibase)?,
    }));
    pending.push(successor);

    let mut identity_keys: Vec<String> = bindings_for(deps.keys_ks, did)
        .await?
        .into_iter()
        .filter_map(|(_, r): (RoleBinding, Option<KeyRecord>)| r.map(|r| r.public_key))
        .collect();
    identity_keys.extend(pending.iter().map(|k| k.public_key_multibase.clone()));
    let now = crate::clock::now_secs();
    let preview_id = new_preview_id();
    let draft = PlanDraft {
        type_uri: TASK.to_string(),
        subject: PlanSubject::Identity { did: did.clone() },
        caller: change.started_by.clone(),
        roles: vec![role, IdentityKeyRole::Update],
        assurance_level: level,
        request_digest: digest.to_string(),
        base_version_id: Some(head.version_id.clone()),
        identity_keys,
        preview: json!({
            "previewId": preview_id,
            "baseVersionId": head.version_id,
            "assuranceLevel": level.number(),
            "changes": changes,
            "document": document,
            "updateKeyRotates": true,
        }),
        pending_keys: pending,
    };
    use crate::operations::dids::plans::PreviewError;
    match plans
        .preview_beside(draft, preview_id.clone(), now, DEFAULT_PLAN_TTL_SECS)
        .await
    {
        Ok(_) => Ok(Ok(preview_id)),
        Err(PreviewError::Store(e)) => Err(e),
        Err(_) => Ok(Err("another change to it came first".into())),
    }
}

async fn record(deps: &AppendDeps<'_>, key_id: &str) -> Result<Option<KeyRecord>, AppError> {
    deps.keys_ks.get(crate::keys::store_key(key_id)).await
}

/// The first successor of `change` that is not staged any more: revoked, or
/// its rows gone.
async fn destroyed(
    deps: &AppendDeps<'_>,
    log_did: &str,
    change: &HeldChange,
) -> Result<Option<String>, AppError> {
    for key in &change.add {
        let id = under(log_did, &key.key_id);
        let staged = schedule(deps.keys_ks, &id).await?.is_some()
            && record(deps, &id)
                .await?
                .is_some_and(|r| r.status == KeyStatus::Active && r.public_key == key.public_key);
        if !staged {
            return Ok(Some(id));
        }
    }
    Ok(None)
}

/// The version that removed the change's old keys and the end of their hold,
/// once every one of them is out of the document.
async fn removal(
    deps: &AppendDeps<'_>,
    log_did: &str,
    change: &HeldChange,
) -> Result<Option<(String, i64)>, AppError> {
    let Some(head) = read_head(deps.webvh_ks, log_did).await? else {
        return Ok(None);
    };
    let methods: Vec<&str> = head.document["verificationMethod"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m["id"].as_str())
        .collect();
    let mut hold_until = None;
    for key in &change.remove {
        let id = under(log_did, &key.key_id);
        let listed = methods.iter().any(|m| under(log_did, m) == id);
        let retired = record(deps, &id)
            .await?
            .is_none_or(|r| r.status != KeyStatus::Active);
        if listed || !retired {
            return Ok(None);
        }
        if let Some(hold) = decryption_hold(deps.keys_ks, &id).await? {
            hold_until = hold_until.max(Some(hold.hold_until));
        }
    }
    let version = role_keys::rotation_records_for(deps.keys_ks, log_did)
        .await?
        .into_iter()
        .filter(|r| {
            change
                .terms
                .as_ref()
                .is_some_and(|t| t.rotation_id == r.rotation_id)
        })
        .find_map(|r| r.ended.and_then(|e| e.in_version_id))
        .unwrap_or(head.version_id);
    // A signing key has no hold of its own: what the holder signed with it is
    // checked against the version before for one cache horizon.
    let hold_until = hold_until
        .unwrap_or_else(|| crate::clock::now_secs().saturating_add(horizon_secs(head.ttl)));
    Ok(Some((version, hold_until)))
}

// ── A publication whose records were lost ───────────────────────────────────

/// Whether `document` of `did` lists `key_id`, not revoked.
fn names(document: &Value, did: &str, key_id: &str) -> bool {
    document["verificationMethod"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|m| m["revoked"].is_null())
        .filter_map(|m| m["id"].as_str())
        .any(|id| under(did, id) == key_id)
}

/// The entry of `head`'s log since which its document lists `key_id`: its
/// `versionId` and `versionTime`.
fn listed_since(head: &IdentityHead, key_id: &str) -> Option<(String, Option<i64>)> {
    let mut since = None;
    for line in head.log.lines().filter(|l| !l.trim().is_empty()) {
        let entry: Value = serde_json::from_str(line).ok()?;
        if !names(&entry["state"], &head.record.did, key_id) {
            since = None;
        } else if since.is_none() {
            let time = entry["versionTime"]
                .as_str()
                .and_then(|t| affinidi_time::parse_rfc3339(t).ok())
                .map(crate::clock::unix_secs);
            since = Some((entry["versionId"].as_str()?.to_string(), time));
        }
    }
    since
}

/// Settle the staged keys of the rotation `rotation_id` that `log_did`'s document
/// lists already: their publication happened, and the records of it were lost.
/// The change goes on as `publishing`, and the keys get their schedule, all in
/// one batch as at an activation. Called under the identity's update lock.
async fn settle_listed(
    deps: &AppendDeps<'_>,
    log_did: &str,
    rotation_id: &str,
) -> Result<(), AppError> {
    let Some(head) = read_head(deps.webvh_ks, log_did).await? else {
        return Ok(());
    };
    let rows: Vec<KeySchedule> = role_keys::unpublished_successors(deps.keys_ks)
        .await?
        .into_iter()
        .filter(|r| r.did == log_did && r.rotation_id == rotation_id)
        .filter(|r| names(&head.document, log_did, &r.key_id))
        .collect();
    let Some((version, started_at)) = rows.first().and_then(|r| listed_since(&head, &r.key_id))
    else {
        return Ok(());
    };
    holder_record::refuse_other_owner(deps.webvh_ks, log_did).await?;
    let subject = PlanSubject::Identity {
        did: log_did.to_string(),
    };
    // Their own entry's plan, if it is still here, writes the same.
    if PlanStore::new(deps.plans_ks)
        .for_subject(&subject)
        .await?
        .iter()
        .any(|p| p.is_in_flight() && rows.iter().any(|r| adds(p, r)))
    {
        return Ok(());
    }
    let terms = held_change::found_published(deps.webvh_ks, log_did, rotation_id).await?;
    let mut settled = Vec::new();
    for row in rows {
        let replaced_in_force = names(&head.document, log_did, &row.counterpart)
            && record(deps, &row.counterpart)
                .await?
                .is_some_and(|r| r.status == KeyStatus::Active);
        settled.push((row, replaced_in_force));
    }
    role_keys::settle_staged(
        deps.keys_ks,
        &settled,
        &version,
        started_at,
        &Switch {
            // Each row names its own.
            replaces: String::new(),
            activates_at: terms.as_ref().and_then(|t| t.activates_at),
            overlap_until: terms.as_ref().and_then(|t| t.overlap_until),
            horizon_secs: horizon_secs(head.ttl),
            auto_retire: settled.iter().any(|(row, _)| row.auto_retire),
        },
        crate::clock::now_secs(),
    )
    .await?;
    tracing::warn!(
        did = log_did,
        rotation_id,
        version,
        keys = settled.len(),
        "keys delivered to a holder are published already, and the record was lost: settled"
    );
    Ok(())
}

/// Whether `plan` adds the key of `row`.
fn adds(plan: &Plan, row: &KeySchedule) -> bool {
    plan.pending_keys.iter().any(|k| {
        k.fragment()
            .is_ok_and(|f| row.key_id.ends_with(&format!("#{f}")))
    })
}

// ── Keys nobody will publish ────────────────────────────────────────────────

/// Destroy the staged key `row`, unless its identity's document lists it.
async fn destroy_staged_key(deps: &AppendDeps<'_>, row: &KeySchedule) -> Result<(), AppError> {
    let head = read_head(deps.webvh_ks, &row.did).await?;
    if head.is_some_and(|h| names(&h.document, &row.did, &row.key_id)) {
        return Err(AppError::Conflict(format!(
            "{} is published: it is not destroyed",
            row.key_id
        )));
    }
    role_keys::destroy_unpublished(deps.keys_ks, row).await
}

/// Whether an entry that publishes keys of `change` was ever signed. Asked
/// under the identity's update lock, where entries are signed.
async fn is_signed(
    deps: &AppendDeps<'_>,
    log_did: &str,
    change: &HeldChange,
) -> Result<bool, AppError> {
    if change.published_in.is_some() || published_row(deps, log_did, change).await?.is_some() {
        return Ok(true);
    }
    PlanStore::new(deps.plans_ks)
        .any_signed(|p| {
            p.pending_keys.iter().any(|k| {
                change
                    .add
                    .iter()
                    .any(|a| a.public_key == k.public_key_multibase)
            })
        })
        .await
}

/// Whether `change` can still be ended, as far as can be told now
/// ([`abort`] decides).
pub(crate) async fn may_abort(
    deps: &AppendDeps<'_>,
    log_did: &str,
    change: &HeldChange,
) -> Result<bool, AppError> {
    Ok(!change.let_out || (change.may_be_unsigned() && !is_signed(deps, log_did, change).await?))
}

/// End `change` and destroy its new keys, unless an entry of it was signed.
/// Decided and done under the identity's update lock, where every entry is
/// signed: one that waits for the lock finds its keys out of force.
pub(crate) async fn abort(
    deps: &AppendDeps<'_>,
    log_did: &str,
    change: &HeldChange,
    reason: Option<&str>,
) -> Result<HeldChange, StepRefusal> {
    let _guard = DID_UPDATE_LOCKS.acquire(log_did).await;
    if let Some(terms) = &change.terms {
        settle_listed(deps, log_did, &terms.rotation_id).await?;
    }
    let unsigned = !is_signed(deps, log_did, change).await?;
    let id = change.change_id.as_str();
    let ended = held_change::abort(deps.webvh_ks, log_did, id, reason, unsigned).await?;
    // Every time it is asked: an earlier request may have died after the
    // change was ended.
    destroy_successors(deps, log_did, &ended).await?;
    Ok(ended)
}

/// Destroy at once what the plan `rotation_id` staged, where it started no
/// change. What is left, by a failure or a crash, [`destroy_orphans`] does.
pub(crate) async fn destroy_staged(
    deps: &AppendDeps<'_>,
    log_did: &str,
    rotation_id: &str,
) -> Result<(), AppError> {
    if started_by(deps, log_did, rotation_id).await?.is_some() {
        return Ok(());
    }
    for row in role_keys::unpublished_successors(deps.keys_ks).await? {
        if row.rotation_id == rotation_id {
            destroy_staged_key(deps, &row).await?;
        }
    }
    Ok(())
}

/// Destroy the unpublished successors of a change ended before anything of it
/// was published.
async fn destroy_successors(
    deps: &AppendDeps<'_>,
    log_did: &str,
    change: &HeldChange,
) -> Result<(), AppError> {
    for key in &change.add {
        if let Some(row) = schedule(deps.keys_ks, &under(log_did, &key.key_id)).await?
            && row.is_unpublished()
        {
            destroy_staged_key(deps, &row).await?;
        }
    }
    Ok(())
}

/// Destroy every unpublished successor nothing will publish: its change has
/// ended, or was never opened, and no plan holds its key. A quarantined plan
/// still counts: its entry may prove to be published after all. One set aside
/// unsigned does not.
///
/// The plans are read before the changes: a delivery has its plan until its
/// change is open, so one of the two is seen.
async fn destroy_orphans(deps: &AppendDeps<'_>) -> Result<(), AppError> {
    let rows = role_keys::unpublished_successors(deps.keys_ks).await?;
    if rows.is_empty() {
        return Ok(());
    }
    let plans = PlanStore::new(deps.plans_ks);
    let aside = plans.quarantined().await?;
    for row in rows {
        debug_assert_eq!(row.side, ScheduleSide::Successor);
        let subject = PlanSubject::Identity {
            did: row.did.clone(),
        };
        let holds = |p: &Plan| adds(p, &row);
        let live = plans.for_subject(&subject).await?;
        let held = live
            .iter()
            .any(|p| holds(p) && !matches!(p.state, PlanState::Aborted { .. }))
            || aside.iter().any(holds);
        if held {
            continue;
        }
        let open = held_change::changes(deps.webvh_ks, &row.did)
            .await?
            .iter()
            .any(|c| {
                c.state.is_open()
                    && c.terms
                        .as_ref()
                        .is_some_and(|t| t.rotation_id == row.rotation_id)
            });
        if open {
            continue;
        }
        match destroy_staged_key(deps, &row).await {
            Ok(()) => tracing::info!(did = %row.did, key_id = %row.key_id,
                "a key delivered to a holder and never published was destroyed"),
            Err(e) => tracing::warn!(did = %row.did, key_id = %row.key_id, error = %e,
                "a key that will not be published could not be destroyed; it is tried again"),
        }
    }
    Ok(())
}
