//! The pre-dispatch Policy Decision Point gate — the single approvals authority.
//!
//! Every dispatched Trust Task routes through [`policy_gate`] before its
//! handler runs. One trigger feeds it: the **policy rules**. When
//! `config.policy.enforcement` is on, a policy may return `requireStepUp`
//! (self-approve), `deny`, `requireConsent`, or `allow`. The session's assurance
//! (`acr`/`amr`) is fed into `PolicyInput.consumer`, so a policy can gate on
//! step-up state.
//!
//! The gate used to consult a second trigger first — the `[auth.step_up]` config
//! floors, a closed list of eleven op-class slugs, resolved out of band from the
//! rules. Two answers to one question is how an operator came to see
//! `auth:step_up_required` on an operation no rule mentioned, with nothing in
//! `pnm approvals list` to explain it. The floors are retired: a VTA that wants
//! an operation gated says so as a rule, and this gate is the only thing that
//! reads them.
//!
//! ## Ordering note
//!
//! The inline `require_step_up` used to run *after* a handler's role check; the
//! gate runs *before* dispatch, hence before the role check. A caller lacking
//! the role now sees a step-up challenge before the role denial — they still
//! can't complete the op, so this is a UX/ordering change, not a security one.
//! It is inherent to a single pre-dispatch gate.
//!
//! ## Opt-in Rego, fail-safe
//!
//! The gate is inert unless enforcement is enabled. Any failure to load the
//! policy set denies.

use serde_json::{Value, json};
use trust_tasks_rs::{RejectReason, TrustTask};
use uuid::Uuid;

use super::TrustTaskOutcome;
use super::helpers::{app_error_to_reject, reject_with};
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::policy::{self, Disposition, RequireConsent, consent};
use crate::server::AppState;

/// How long a pending consent request stays open for approvals.
const CONSENT_PENDING_TTL_SECS: u64 = 900;

fn gate_now_secs() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// The ceremony-task predicate now lives in [`super::ceremony`], shared with the
// transport-level ACL gate. It was private here, which meant only one of the two
// gates in front of a handler knew that a `task-consent/decision` carries its
// own authority — and the other one refused it. See that module's header.
use super::ceremony::is_ceremony_task;

/// The ACR a satisfied step-up reaches. Mirrors `step_up::STEP_UP_TARGET_ACR`.
const STEP_UP_TARGET_ACR: &str = "aal2";

/// Evaluate the gate for a task about to be dispatched.
///
/// `None` → proceed to the handler. `Some(outcome)` → reject before dispatch
/// (the caller still audits the rejected task).
pub(super) async fn policy_gate(
    state: &AppState,
    auth: &AuthClaims,
    type_uri: &str,
    doc: &TrustTask<Value>,
    delegated_out: &mut Vec<String>,
) -> Option<TrustTaskOutcome> {
    decide(state, auth, type_uri, &doc.payload, delegated_out)
        .await
        .map(|r| r.into_trust_task(doc))
}

/// What a refused gate decided, before it is shaped for a transport.
///
/// The gate used to build its trust-task rejection inline, which is why it
/// threaded `&TrustTask<Value>` all the way down. That made the decision
/// unreachable from the REST handlers — they had no document — which is how a
/// `requireConsent` rule came to be enforced on one transport and not the
/// other. Deciding first and shaping second is what lets both call it.
pub(crate) enum GateReject {
    /// An already-shaped framework reason.
    Reason(RejectReason),
    /// An error to be mapped by whichever transport is answering.
    Error(AppError),
}

impl GateReject {
    /// Shape for the trust-task dispatcher.
    fn into_trust_task(self, doc: &TrustTask<Value>) -> TrustTaskOutcome {
        match self {
            GateReject::Reason(r) => reject_with(doc, r),
            GateReject::Error(e) => app_error_to_reject(doc, e),
        }
    }

    /// Shape for a REST route. A reason that asks for an approval keeps its code
    /// and its `details` ([`AppError::ApprovalRequired`]), so a client reads the
    /// refusal of a route and of its task with one parser.
    #[cfg(feature = "webvh")]
    fn into_app_error(self) -> AppError {
        match self {
            GateReject::Error(e) => e,
            GateReject::Reason(RejectReason::TaskFailed { reason, details }) => {
                match APPROVAL_CODES.iter().find(|code| **code == reason) {
                    Some(code) => AppError::ApprovalRequired {
                        code,
                        details: details.unwrap_or(Value::Null),
                    },
                    None => AppError::Forbidden(reason),
                }
            }
            GateReject::Reason(RejectReason::PermissionDenied { reason }) => {
                AppError::Forbidden(reason)
            }
            GateReject::Reason(RejectReason::InternalError { reason }) => {
                AppError::Internal(reason)
            }
            // None that the gate gives today; a refusal in any case.
            GateReject::Reason(other) => AppError::Forbidden(format!("{other:?}")),
        }
    }
}

/// The reasons with which the gate asks for an approval.
#[cfg(feature = "webvh")]
const APPROVAL_CODES: [&str; 3] = [
    "auth:step_up_required",
    "auth:consent_required",
    "auth:consent_stale",
];

/// [`policy_gate`] for a REST route that does `type_uri`'s work, with that
/// task's payload: the contexts an approval conferred on this one call, or the
/// refusal. Called by [`super::rest_gate`] only, which every such route uses.
#[cfg(feature = "webvh")]
pub(super) async fn rest_gate(
    state: &AppState,
    auth: &AuthClaims,
    type_uri: &str,
    payload: &Value,
) -> Result<Vec<String>, AppError> {
    let mut delegated = Vec::new();
    match decide(state, auth, type_uri, payload, &mut delegated).await {
        Some(refused) => Err(refused.into_app_error()),
        None => Ok(delegated),
    }
}

/// The identifier a task acts on, for the policy input and the approver's prompt.
///
/// The payload probe ([`crate::policy::input::subject_of`]) unless this VTA knows the
/// task's `subjectPath` says otherwise. `rooms/keys/act/0.2` names the member
/// (`/document/issuer`), and where `issuer` is absent the member its recipient item 2
/// resolves — a policy MUST be evaluated against that member, never against a request
/// read as having no subject (act 0.2 *The subject*).
async fn task_subject(
    state: &AppState,
    auth: &AuthClaims,
    type_uri: &str,
    payload: &Value,
) -> Option<String> {
    let bare = type_uri.split('#').next().unwrap_or(type_uri);
    if bare == vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_8
        || bare == vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_9
        || bare == vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_10
        || bare == vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_11
        || bare == vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_12
    {
        return super::room_act::act_subject(state, auth, payload).await;
    }
    // `rooms/keys/label/0.1`'s `subjectPath` is `/member`: the member whose label it is,
    // never the room, and never a detail of the label.
    // `rooms/keys/watch/0.1`'s `subjectPath` is `/member` too: the member watched as.
    // So is `rooms/keys/read-marker/set/0.1`'s: the member whose marker it is, never the
    // room, and never the marker.
    if bare == vta_sdk::trust_tasks::TASK_ROOMS_KEYS_LABEL_0_1
        || bare == vta_sdk::trust_tasks::TASK_ROOMS_KEYS_WATCH_0_1
        || bare == vta_sdk::trust_tasks::TASK_ROOMS_KEYS_READ_MARKER_SET_0_1
        || bare == vta_sdk::trust_tasks::TASK_ROOMS_KEYS_WATCH_0_2
    {
        return payload
            .get("member")
            .and_then(Value::as_str)
            .map(str::to_string);
    }
    crate::policy::input::subject_of(payload)
}

/// The Type URIs under which the act of `row` is asked about: every served
/// version of its other task, and every one a policy names.
fn uris_of<'a>(
    row: &vta_sdk::approvals::same_act::SameAct,
    policies: impl Iterator<Item = &'a [(i32, policy::VersionedPolicy)]>,
) -> Vec<String> {
    let mut out: Vec<String> = super::dispatched_uris()
        .into_iter()
        .filter(|uri| row.is_also(uri))
        .map(str::to_string)
        .collect();
    // No version is 0.0, so every version named is another one.
    let any = row.also_uri("0.0");
    for named in policies.flat_map(|p| policy::other_versions(p, &any)) {
        if !out.contains(&named) {
            out.push(named);
        }
    }
    out
}

/// What an operator should know at boot of the policies in force, now that each
/// holds every version of the tasks it names ([`policy::decide_every_version`]):
///
/// - two approval rules for one task that no one approval satisfies, for which
///   the task is refused;
/// - a hand-written policy that refuses, or asks more of, a version it names
///   and thereby a served version it does not name, or another task that does
///   the same ([`vta_sdk::approvals::same_act`]);
/// - a rule or policy for a task whose work another one does too, which it does
///   not hold;
/// - a rule or policy for a version of `policy/upsert` or `policy/delete` that is
///   not served, which holds nothing.
///
/// What a policy does is found by asking the policy about each version as a request
/// with no payload from no particular caller, so one that turns on either may
/// go unreported here. Its refusal says the same when it happens.
///
/// Asking takes the policies' own time, so it is done on the blocking pool and
/// ends after [`VERSION_CHECK_LIMIT`], saying so.
pub(crate) async fn version_warnings(state: &AppState) -> Result<Vec<String>, AppError> {
    let rules = policy::approvals::load(&state.policy_ks).await?.rules;
    let sets = effective_approver_sets(state).await?.into_iter().collect();
    let mut out: Vec<String> = vta_sdk::approvals::versions::irreconcilable_rules(&rules, &sets)
        .into_iter()
        .map(|pair| format!("the task is refused where both apply: {pair}"))
        .collect();

    let types: Vec<&str> = rules.iter().map(|r| r.task_type.as_str()).collect();
    for (i, rule) in types.iter().enumerate() {
        if types[..i].contains(rule) {
            continue;
        }
        if vta_sdk::approvals::versions::versions_stand_alone(rule)
            && !super::dispatched_uris().contains(rule)
        {
            out.push(format!(
                "the approval rule for {rule} holds nothing: this version is not served, and each \
                 version of the task is decided by itself. Name a version that is served"
            ));
        }
        out.extend(open_doors(
            &format!("an approval rule holds {rule}"),
            rule,
            &types,
        ));
    }

    let rows = policy::storage::list_policies(&state.policy_ks).await?;
    let until = std::time::Instant::now() + VERSION_CHECK_LIMIT;
    let of_policies = tokio::task::spawn_blocking(move || policy_version_warnings(&rows, until))
        .await
        .map_err(|e| AppError::Internal(format!("the check of the policies panicked: {e}")))?;
    out.extend(of_policies);
    Ok(out)
}

/// The tasks that do the work of `task_type` on the way to their own and that
/// nothing in `held` holds ([`vta_sdk::approvals::same_act::CONTAINS`]), in one
/// sentence that begins with `who`.
fn open_doors(who: &str, task_type: &str, held: &[&str]) -> Option<String> {
    let tasks: Vec<String> =
        vta_sdk::approvals::same_act::contained_elsewhere(task_type, held.iter().copied())
            .into_iter()
            .map(|task| match task.ends_with('/') {
                true => format!("`{task}*`"),
                false => format!("`{task}`"),
            })
            .collect();
    (!tasks.is_empty()).then(|| {
        format!(
            "{who}, but what it is for is also done on the way by {}, which nothing holds. If that \
             should be held, write a rule for it",
            tasks.join(", ")
        )
    })
}

/// How long [`version_warnings`] may ask the hand-written policies at start.
const VERSION_CHECK_LIMIT: std::time::Duration = std::time::Duration::from_secs(5);

/// The hand-written policies' part of [`version_warnings`].
fn policy_version_warnings(
    rows: &[policy::PolicyModule],
    until: std::time::Instant,
) -> Vec<String> {
    let mut out = Vec::new();
    for row in rows {
        if !row.enabled || row.id == vta_sdk::approvals::DECLARATIVE_POLICY_ID {
            continue;
        }
        let Ok(compiled) = policy::VersionedPolicy::compile(&row.module, &row.id) else {
            continue; // Reported when the active set is loaded.
        };
        let context = row.applies_to.first().map_or("default", String::as_str);
        let asks = |uri: &str, class| {
            let mut input = policy::build_policy_input(uri, &Value::Null, "", "", &[], class);
            input.context_id = context.to_string();
            policy::evaluate_decision(compiled.compiled(), &input).map(|d| d.map(|d| d.decision))
        };
        let one = [(row.priority, compiled.clone())];
        // Named Type URI → what the policy does with it, and whom it now holds:
        // versions of its task, and tasks that do the same with when they do.
        type Holds<'a> = (&'a str, Vec<String>, Vec<String>);
        let mut held: std::collections::BTreeMap<String, Holds<'_>> = Default::default();
        let mut open: std::collections::BTreeMap<String, &str> = Default::default();
        let does = |named: &str, class| match asks(named, class) {
            Ok(Some(Disposition::Deny)) => Some("refuses"),
            Ok(Some(Disposition::RequireStepUp | Disposition::RequireConsent)) => {
                Some("requires an approval for")
            }
            Ok(_) => None,
            Err(_) => Some("cannot be evaluated for"),
        };
        let late = || std::time::Instant::now() >= until;
        let cut_short = || {
            format!(
                "the check of which task versions the policies hold took too long and was ended at \
                 policy `{}`: what it and the policies after it do is not reported",
                row.id
            )
        };
        let served = super::dispatched_uris();
        let by_name: Vec<&str> = served
            .iter()
            .copied()
            .filter(|uri| policy::names_version(&compiled, uri))
            .collect();
        for &uri in &served {
            if vta_sdk::approvals::versions::versions_stand_alone(uri) {
                for version in policy::versions_named(&compiled, uri) {
                    let task = uri.rsplit_once('/').map_or(uri, |(task, _)| task);
                    let named = format!("{task}/{version}");
                    if !served.contains(&named.as_str()) {
                        out.push(format!(
                            "policy `{}` names {named}, which is not served, and each version of \
                             the task is decided by itself: what it says of that version holds \
                             nothing. Name {uri}",
                            row.id
                        ));
                    }
                }
            }
            let class = super::class_for(uri);
            // A task that contains this one's work, once per policy.
            if (by_name.contains(&uri) || !policy::other_versions(&one, uri).is_empty())
                && !vta_sdk::approvals::same_act::contained_elsewhere(uri, by_name.iter().copied())
                    .is_empty()
            {
                let names = std::iter::once(uri.to_string())
                    .filter(|u| by_name.contains(&u.as_str()))
                    .chain(policy::other_versions(&one, uri));
                for named in names {
                    if late() {
                        out.push(cut_short());
                        return out;
                    }
                    if let Some(does) = does(&named, class) {
                        open.insert(named, does);
                    }
                }
            }
            if by_name.contains(&uri) {
                continue;
            }
            let of_acts = vta_sdk::approvals::same_act::SameAct::of(uri).flat_map(|act| {
                uris_of(act, std::iter::once(one.as_slice()))
                    .into_iter()
                    .filter(|also| {
                        !policy::versions_named(&compiled, also).is_empty()
                            && (by_name.contains(&also.as_str())
                                || !served.contains(&also.as_str()))
                    })
                    .map(move |also| (also, Some(act.when)))
            });
            let of_versions = policy::other_versions(&one, uri)
                .into_iter()
                .map(|v| (v, None));
            for (named, when) in of_versions.chain(of_acts) {
                if late() {
                    out.push(cut_short());
                    return out;
                }
                let Some(does) = does(&named, class) else {
                    continue;
                };
                // Says as much of the served version by itself: nothing new.
                if matches!((asks(&named, class), asks(uri, class)), (Ok(a), Ok(b)) if a == b) {
                    continue;
                }
                let entry = held
                    .entry(named)
                    .or_insert_with(|| (does, Vec::new(), Vec::new()));
                match when {
                    None => entry.1.push(uri.to_string()),
                    Some(when) => entry.2.push(format!("{uri} ({when})")),
                }
            }
        }
        for (named, (does, versions, acts)) in held {
            let mut holds = Vec::new();
            if !versions.is_empty() {
                holds.push(format!(
                    "holds every version of the task, so also {}",
                    versions.join(", ")
                ));
            }
            if !acts.is_empty() {
                holds.push(format!("holds what does the same: {}", acts.join(", ")));
            }
            out.push(format!(
                "policy `{}` {does} {named}, which {}. If it was meant for that Type URI alone, add \
                 a rule to the policy that decides the others by name",
                row.id,
                holds.join(", and ")
            ));
        }
        for (named, does) in open {
            out.extend(open_doors(
                &format!("policy `{}` {does} {named}", row.id),
                &named,
                &by_name,
            ));
        }
    }
    out
}

/// Versions that are asked about whether or not a policy names them:
/// `(served, the version before it)`, followed down the chain.
///
/// [`policy::decide_every_version`] finds the other versions of a task by the
/// names the policies give them. A policy can speak of a version without naming
/// it (`endswith(uri, "/1.0")`, a pattern, a string put together), and these
/// rows held the later version for such a policy before versions were found by
/// name. They stay so that none of those lapses. A new version needs no row.
///
/// Each row is one operation under two versions, with the same handler and
/// class ([`tests::extended_versions_share_handler_class_and_plan`]).
const GATED_AS: &[(&str, &str)] = &[(
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_1,
    vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_0,
)];

/// The versions `type_uri` is asked about as well, from [`GATED_AS`].
fn gated_as(type_uri: &str) -> Vec<&'static str> {
    let mut at = type_uri.split('#').next().unwrap_or(type_uri);
    let mut chain = Vec::new();
    while let Some((_, before)) = GATED_AS.iter().find(|(served, _)| *served == at) {
        chain.push(*before);
        at = before;
    }
    chain
}

/// The gate proper: one decision, no transport.
async fn decide(
    state: &AppState,
    auth: &AuthClaims,
    type_uri: &str,
    payload: &Value,
    // Out: contexts a consumed delegated grant confers on this execution (see
    // `consent_gate`). Only the consent path ever writes it; every other gate
    // outcome leaves it empty.
    delegated_out: &mut Vec<String>,
) -> Option<GateReject> {
    // Ceremony tasks are the mechanism, not a gated operation — never gate them.
    if is_ceremony_task(type_uri) {
        return None;
    }

    // The rules are the only trigger — only when enforcement is enabled.
    if !state.config.read().await.policy.enforcement {
        return None;
    }

    let class = super::class_for(type_uri);
    let mut input =
        policy::build_policy_input(type_uri, payload, &auth.did, &auth.acr, &auth.amr, class);
    input.request.subject = task_subject(state, auth, type_uri, payload).await;

    // Compiled once per change to the policy keyspace, not per task (#2623).
    let policies = match state
        .policy_cache
        .versioned_for_context(&state.policy_ks, &input.context_id)
        .await
    {
        Ok(p) => p,
        Err(e) => {
            tracing::error!(error = %e, type_uri, "policy load failed — denying (fail-closed)");
            return Some(GateReject::Reason(RejectReason::PermissionDenied {
                reason: "policy evaluation unavailable".to_string(),
            }));
        }
    };

    // A policy that names another version of this task holds this one too
    // ([`policy::decide_every_version`]). Only then can two consents meet, and
    // only then are the approver sets read to tell which is the stricter.
    // So does one that names a task which does the same act as this request
    // ([`super::same_act`]), in any version.
    let mut floor: Vec<String> = gated_as(type_uri)
        .iter()
        .map(|uri| uri.to_string())
        .collect();
    for row in super::same_act::applying(state, auth, type_uri, payload).await {
        floor.extend(uris_of(row, std::iter::once(&policies[..])));
    }
    let sets = if floor.is_empty() && policy::other_versions(&policies, type_uri).is_empty() {
        Default::default()
    } else {
        match effective_approver_sets(state).await {
            Ok(sets) => sets,
            Err(e) => {
                tracing::error!(error = %e, type_uri, "approver sets unreadable — denying (fail-closed)");
                return Some(GateReject::Reason(RejectReason::PermissionDenied {
                    reason: "policy evaluation unavailable".to_string(),
                }));
            }
        }
    };

    // On the blocking pool: evaluation is synchronous, CPU-bound and allowed up
    // to `POLICY_EVAL_TIME_LIMIT` per policy and version named, and on an
    // executor thread one slow policy stalled unrelated requests (#2623).
    let policy::HeldDecision { decision, reauth } = match tokio::task::spawn_blocking(move || {
        let floor: Vec<&str> = floor.iter().map(String::as_str).collect();
        policy::decide_every_version(&policies, &input, &floor, &sets, true)
    })
    .await
    {
        Ok(decision) => decision,
        Err(e) => {
            tracing::error!(error = %e, type_uri, "policy evaluation panicked — denying (fail-closed)");
            return Some(GateReject::Reason(RejectReason::PermissionDenied {
                reason: "policy evaluation unavailable".to_string(),
            }));
        }
    };
    match decision.decision {
        Disposition::Allow => None,
        Disposition::Deny => Some(GateReject::Reason(RejectReason::PermissionDenied {
            reason: decision
                .explanation
                .unwrap_or_else(|| "denied by policy".to_string()),
        })),
        Disposition::RequireStepUp => {
            if auth.acr == STEP_UP_TARGET_ACR {
                // Already elevated — the requirement is satisfied.
                None
            } else {
                Some(GateReject::Reason(
                    super::step_up::initiate_self_step_up(state, auth, payload).await,
                ))
            }
        }
        // Both: first the caller's own part, so nobody is asked to approve a
        // request that does not have it. An elevated session keeps it met while
        // the approval is on its way.
        Disposition::RequireConsent if reauth && auth.acr != STEP_UP_TARGET_ACR => Some(
            GateReject::Reason(super::step_up::initiate_self_step_up(state, auth, payload).await),
        ),
        Disposition::RequireConsent => {
            consent_gate(
                state,
                auth,
                payload,
                type_uri,
                decision.require_consent,
                delegated_out,
            )
            .await
        }
    }
}

/// Members of the named approver set, resolved **row-first**.
///
/// The declarative approvals row is authoritative; config is consulted only as a
/// fallback, for a VTA whose sets are still declared there and which has not yet
/// been seeded. Row-first is what makes `pnm approvals approvers` take effect
/// without a restart.
///
/// # Why this is one function
///
/// Both halves of the ceremony ask "who is in this set?", and they must get the
/// same answer. They did not: the gate resolved row-first (here) while the
/// decision handler read `config.policy.approver_sets` alone. So a set built the
/// documented way — `pnm approvals approvers add`, which writes the row — raised
/// a pending, pushed the request, and had the approver's valid decision denied
/// `not_a_member` against a config table that never had the set.
///
/// That made DTTE unusable through its own CLI: the only way to get a decision
/// accepted was to *also* carry the set in `config.toml` and restart, which is
/// the very thing row-first exists to avoid. Resolving it in one place is what
/// stops the two sides drifting apart again.
/// Every approver set as it effectively stands: config, with the row's entries
/// overriding it **per set name**.
///
/// Per-set rather than whole-model, so an operator who declares three sets in
/// config and then edits one with `pnm approvals approvers` does not lose the
/// other two. A whole-model "row wins if non-empty" would strand them, and —
/// worse — would strand them *inconsistently*, since the named lookup below is
/// per-set: an approver could pass the membership check and still be turned away
/// by the transport gate.
pub(crate) async fn effective_approver_sets(
    state: &AppState,
) -> Result<std::collections::HashMap<String, Vec<String>>, AppError> {
    // The sets the subject checks go by, so that who approves and whom they
    // count as an approver are one answer.
    crate::operations::approvers::Approvers::beside(&state.policy_ks)
        .ok_or_else(|| AppError::Internal("the approver sets are not at hand".into()))?
        .sets()
        .await
}

pub(crate) async fn approver_set_members(
    state: &AppState,
    set_name: &str,
) -> Result<Vec<String>, AppError> {
    Ok(effective_approver_sets(state)
        .await?
        .remove(set_name)
        .unwrap_or_default())
}

/// Every DID any approver set names — the operator's designation of the
/// devices that approve, which a browser may name as its `remoteApprover`
/// (`operations::device::uv_approver_eligible`).
pub(crate) async fn all_named_approvers(
    state: &AppState,
) -> Result<std::collections::HashSet<String>, AppError> {
    Ok(effective_approver_sets(state)
        .await?
        .into_values()
        .flatten()
        .collect())
}

/// Whether `did` is named by *any* approver set — the question the pre-auth
/// transport gate asks before letting a ceremony task past the ACL.
pub(crate) async fn is_named_approver(state: &AppState, did: &str) -> Result<bool, AppError> {
    Ok(effective_approver_sets(state)
        .await?
        .values()
        .any(|members| members.iter().any(|m| m == did)))
}

/// Resolve the PDP `requireConsent` disposition.
///
/// Proceeds (`None`) when a valid grant for this exact task already exists — but
/// only after re-asserting, at the moment of execution, that the world the
/// approver was shown is still the world the task will run against. Otherwise it
/// dry-runs the handler, mints a VTA-signed `task-consent/request` carrying the
/// effects, and rejects with it for the requester to relay to the approver set.
///
/// The signed request is what a consent surface renders. It has to come from
/// here — from the executor — because the requester cannot be allowed to author
/// the prose on which a human bases the decision, and because the payload alone
/// does not contain the consequences (a webvh document update silently rotates
/// the DID's update key).
async fn consent_gate(
    state: &AppState,
    auth: &AuthClaims,
    payload: &Value,
    type_uri: &str,
    require: Option<RequireConsent>,
    // Out: filled with the contexts a consumed *delegated* grant confers on this
    // one execution, so the caller can widen `auth` for the dispatch. Left empty
    // for an ordinary same-context consent (the requester already held the
    // context). The bodies below never widen authority themselves — they only
    // report what the approvers conferred, keeping the augmentation on one
    // explicit, auditable path.
    delegated_out: &mut Vec<String>,
) -> Option<GateReject> {
    // A requireConsent naming no approver set can never be satisfied — fail closed.
    let Some(require) = require else {
        return Some(GateReject::Reason(RejectReason::PermissionDenied {
            reason: "policy requires consent but named no approver set".into(),
        }));
    };

    let digest = match consent::payload_digest(type_uri, payload) {
        Ok(d) => d,
        Err(e) => return Some(GateReject::Error(e)),
    };
    let now = gate_now_secs();

    // The approver set as it stands *now*, not as it stood when the request was
    // raised. This is resolved before the grant is consumed, because a grant
    // cannot be honoured against a set that no longer exists.
    let members = match approver_set_members(state, &require.approver_set).await {
        Ok(m) => m,
        Err(e) => return Some(GateReject::Error(e)),
    };
    if members.is_empty() {
        return Some(GateReject::Reason(RejectReason::PermissionDenied {
            reason: format!(
                "approver set '{}' is unknown or empty",
                require.approver_set
            ),
        }));
    }

    // An existing grant authorizes this payload — but it was minted minutes ago,
    // against a world that may have moved. Three things get re-checked here, and
    // all three used to be one:
    //
    //   1. **Policy.** Already covered: this gate runs on every submit, including
    //      the re-submit that consumes the grant, so `require` below is the
    //      *current* decision — a policy tightened during the approval window
    //      applies.
    //   2. **Enrolment.** The approvers who signed must STILL be members of the
    //      set the current policy names, and must still meet its threshold.
    //   3. **Data.** The state the effects were computed against, and the
    //      executor's own preconditions.
    match consent::consume_grant(&state.task_consent_ks, &auth.did, type_uri, &digest, now).await {
        Ok(Some(grant)) => {
            // The grant is consumed by now — single-use is single-use, even when
            // we go on to refuse. Re-submitting mints a fresh request, and the
            // approver is asked again against the world as it now is.
            if let Err(why) = approvals_still_authorize(&require, &members, &grant, &auth.did) {
                crate::audit::record_consent(
                    &state.audit_sink,
                    "consent.consumed",
                    &auth.did,
                    type_uri,
                    "denied:approver_no_longer_authorized",
                    Some(&format!("digest={digest}; {why}")),
                )
                .await;
                return Some(GateReject::Reason(RejectReason::PermissionDenied {
                    reason: why,
                }));
            }
            let current = match super::planner::assert_plan_still_holds(
                state,
                auth,
                type_uri,
                payload,
                grant.state_pin.as_ref(),
                &grant.guards,
            )
            .await
            {
                Ok(current) => current,
                Err(why) => {
                    tracing::info!(
                        consent_diag = true,
                        type_uri,
                        digest = %digest.chars().take(12).collect::<String>(),
                        grant_state_pin = ?grant.state_pin,
                        grant_guards = ?grant.guards,
                        %why,
                        "consent-diag: grant CONSUMED but the re-planned world no longer matches it \
                         — re-raising consent. If this line repeats, THIS is the loop."
                    );
                    crate::audit::record_consent(
                        &state.audit_sink,
                        "consent.consumed",
                        &auth.did,
                        type_uri,
                        "denied:plan_changed",
                        Some(&format!("digest={digest}; {why}")),
                    )
                    .await;
                    return Some(GateReject::Reason(RejectReason::TaskFailed {
                        reason: "auth:consent_stale".into(),
                        details: Some(json!({ "explanation": why })),
                    }));
                }
            };
            // The grant is authorized and the world still matches. If it carries
            // a delegation (approvers conferred a context the requester lacked),
            // hand it to the caller to widen `auth` for this one dispatch.
            crate::audit::record_consent(
                &state.audit_sink,
                "consent.consumed",
                &auth.did,
                type_uri,
                "success",
                Some(&format!(
                    "digest={digest}; approvers={}",
                    grant.approvers.join(",")
                )),
            )
            .await;
            // The conferral is re-checked here, not trusted from grant time: an
            // approver who lost authority over a delegated context during the
            // approval window confers nothing (VTI-B108).
            let still_valid: Vec<String> = grant
                .approvers
                .iter()
                .filter(|a| members.iter().any(|m| m == *a))
                .filter(|a| !(require.exclude_requester && a.as_str() == auth.did))
                .cloned()
                .collect();
            let conferred = super::task_consent::reconfirm_delegated_contexts(
                state,
                auth,
                &still_valid,
                grant.delegated_contexts.clone(),
                current.and_then(|p| p.needs).unwrap_or_default(),
                require.min_approvals,
            )
            .await;
            if conferred.len() != grant.delegated_contexts.len() {
                let dropped: Vec<&str> = grant
                    .delegated_contexts
                    .iter()
                    .filter(|c| !conferred.contains(c))
                    .map(String::as_str)
                    .collect();
                tracing::warn!(
                    security_alert = true,
                    requester = %auth.did,
                    type_uri,
                    dropped = ?dropped,
                    "consent grant delegation dropped: its approvers no longer hold authority \
                     over the delegated context(s)"
                );
                crate::audit::record_consent(
                    &state.audit_sink,
                    "consent.consumed",
                    &auth.did,
                    type_uri,
                    "denied:delegation_dropped",
                    Some(&format!("digest={digest}; dropped={}", dropped.join(","))),
                )
                .await;
            }
            *delegated_out = conferred;
            return None;
        }
        Ok(None) => {
            tracing::info!(
                consent_diag = true,
                type_uri,
                requester = %auth.did,
                digest = %digest.chars().take(12).collect::<String>(),
                "consent-diag: no grant found for (requester, digest) — the approval has not landed \
                 for this exact payload; will mint/reuse a pending below"
            );
        }
        Err(e) => return Some(GateReject::Error(e)),
    }

    // Dry-run the handler we are about to gate. `None` means this executor has no
    // dry-run for it — the effects are *unknown*, not absent, and the consent
    // surface is required to say so.
    let plan = match super::planner::plan_task(state, auth, type_uri, payload).await {
        Ok(p) => p,
        Err(e) => return Some(GateReject::Error(e)),
    };
    let (effects, state_pin, guards, subject_context, requester_authorized) = match &plan {
        Some(p) => (
            p.effects.clone(),
            p.state_pin.clone(),
            p.guards.clone(),
            p.subject_context.clone(),
            p.requester_authorized,
        ),
        // No planner ⇒ no delegation concept: treat as self-authorized so the
        // approver-authority path below never engages for an unplanned task.
        None => (vec![], None, Default::default(), None, true),
    };

    let min_approvals = require.min_approvals.max(1);

    // Fail fast on an *unsatisfiable* elevation. When the requester can't
    // self-authorize the subject context, the only way this task ever executes
    // is for enough approvers to CONFER that context. If fewer than
    // `min_approvals` members of the set even *can* (no approve-scope covering
    // it, not admin over it), then no approval — however many arrive — will ever
    // produce a non-empty delegation: the ceremony would complete, the grant
    // would carry nothing, and execute would forbid. That is the silent
    // consent-approved-but-still-forbidden loop. Reject now, before minting a
    // doomed pending, with a message that names the context and the gap.
    if !requester_authorized && let Some(ctx) = subject_context.as_deref() {
        let needs = plan.as_ref().and_then(|p| p.needs).unwrap_or_default();
        let eligible =
            super::task_consent::count_able_to_confer(state, auth, &members, ctx, needs).await;
        if eligible < min_approvals {
            crate::audit::record_consent(
                &state.audit_sink,
                "consent.required",
                &auth.did,
                type_uri,
                "denied:unsatisfiable",
                Some(&format!(
                    "context={ctx}; approverSet={}; eligible={eligible}/{min_approvals}",
                    require.approver_set
                )),
            )
            .await;
            return Some(GateReject::Reason(RejectReason::PermissionDenied {
                reason: format!(
                    "this task updates context `{ctx}`, which the requester is not authorized \
                         for and which consent cannot confer: {eligible} of the required \
                         {min_approvals} member(s) of approver set `{}` may confer it: a member \
                         must hold approve authority over `{ctx}`, or administer it with the \
                         rights the change needs, and be neither the requester nor an entry the \
                         requester made or could write. A member with approve authority alone \
                         also does not count where it made the requester's entry or could write \
                         it, where one entry without those rights made both, or where the \
                         administrator that made either entry was removed. After a removal, \
                         an administrator who holds the rights \
                         removes both entries and grants them again (`pnm acl delete <did>`, then \
                         `pnm acl create`), or gives the approver the rights. Grant an approver approve-scope (or admin) over `{ctx}`, \
                         or run this as a principal that already holds the context — otherwise \
                         the approval would succeed but the update would still be refused.",
                    require.approver_set
                ),
            }));
        }
    }

    // Reuse the pending request — and so the challenge, and so the digest the
    // approver is being asked to sign — but only while it still describes the
    // world. If the state moved under it, the effects it was minted with are no
    // longer what would happen, so it is retired and the approver is asked afresh
    // rather than left holding a stale question.
    let existing = match consent::get_pending(&state.task_consent_ks, &digest, now).await {
        Ok(p) => p,
        Err(e) => return Some(GateReject::Error(e)),
    };
    // Whether this submit *raised* a new question, as opposed to re-asking one
    // already outstanding. Only a new question is pushed — see below.
    let mut newly_raised = true;
    let pending = match existing {
        Some(p) if p.state_pin == state_pin && p.guards == guards => {
            newly_raised = false;
            tracing::info!(
                consent_diag = true,
                type_uri,
                digest = %digest.chars().take(12).collect::<String>(),
                "consent-diag: REUSING the outstanding pending (state_pin + guards unchanged) — \
                 the code should stay the same; waiting on the approver's grant"
            );
            p
        }
        Some(stale) => {
            tracing::info!(
                consent_diag = true,
                type_uri,
                digest = %digest.chars().take(12).collect::<String>(),
                state_pin_changed = stale.state_pin != state_pin,
                guards_changed = stale.guards != guards,
                old_guards = ?stale.guards,
                new_guards = ?guards,
                old_state_pin = ?stale.state_pin,
                new_state_pin = ?state_pin,
                "consent-diag: RE-MINTING — the outstanding pending went stale, so a fresh code is \
                 issued. `guards_changed`/`state_pin_changed` say which drifted. If this repeats, \
                 THIS is why the code changes every time."
            );
            if let Err(e) = consent::delete_pending(&state.task_consent_ks, &stale).await {
                return Some(GateReject::Error(e));
            }
            match mint_pending(
                state,
                auth,
                payload,
                type_uri,
                &require,
                min_approvals,
                now,
                &state_pin,
                &guards,
                &subject_context,
                requester_authorized,
            )
            .await
            {
                Ok(p) => p,
                Err(e) => return Some(GateReject::Error(e)),
            }
        }
        None => {
            match mint_pending(
                state,
                auth,
                payload,
                type_uri,
                &require,
                min_approvals,
                now,
                &state_pin,
                &guards,
                &subject_context,
                requester_authorized,
            )
            .await
            {
                Ok(p) => p,
                Err(e) => return Some(GateReject::Error(e)),
            }
        }
    };

    let class = super::class_for(type_uri).unwrap_or_else(crate::policy::TaskClass::floor);
    let subject = task_subject(state, auth, type_uri, payload).await;
    // The page that proposed this, when one did. Stamped into `payload.ext` by the
    // enrolled device from the origin its browser attested — so the approver is
    // told *which site* is asking, and told it by the only party in the chain with
    // any standing to say.
    let origin = crate::policy::input::origin_of(payload);
    let requests = match super::consent_request::mint_signed_requests(
        state,
        &pending,
        &members,
        class,
        &effects,
        subject.as_deref(),
        origin.as_deref(),
    )
    .await
    {
        Ok(r) => r,
        Err(e) => return Some(GateReject::Error(e)),
    };

    // Wake the approvers — but only for a question we have not already asked.
    //
    // The reject is deliberately idempotent: a requester re-submitting the same
    // payload gets the same challenge back, so it can retry without invalidating
    // an approval already in flight. Pushing on every re-submit would turn that
    // into a weapon: a relying party could ring an approver's phone as fast as it
    // can retry a task it knows will be rejected. Consent designs die to
    // habituation long before they die to cryptography, and an attacker who can
    // make the prompt appear on demand is the one holding the habituation lever.
    //
    // So the push follows the *question*, not the submit.
    if newly_raised {
        super::consent_request::push_signed_requests(state, &requests).await;
    }

    // Durable record that a Destructive task was gated behind consent. Auditing
    // on every re-submit (not just the newly-raised one) is deliberate: a wedged
    // elevation shows up here as a run of `consent.required` rows with a stable
    // digest and no matching `consent.consumed` — the loop, made visible after
    // the fact without needing live logs.
    crate::audit::record_consent(
        &state.audit_sink,
        "consent.required",
        &auth.did,
        type_uri,
        if newly_raised {
            "pending:raised"
        } else {
            "pending:reasked"
        },
        Some(&format!(
            "digest={digest}; approverSet={}; minApprovals={min_approvals}; challenge={}",
            require.approver_set, pending.challenge
        )),
    )
    .await;

    Some(GateReject::Reason(RejectReason::TaskFailed {
        reason: "auth:consent_required".into(),
        details: Some(json!({
            // The machine-readable reason, so a consumer keys on a stable
            // field in `details` rather than the standard top-level `code`
            // (which is `taskFailed` for this rejection) or the free-text
            // `message`. Mirrors the `RejectReason::TaskFailed.reason` above.
            "reason": "auth:consent_required",
            // The salted digest: what the approver signs, and what the two
            // screens compare. The internal one never leaves this process.
            "payloadDigest": pending.wire_digest,
            // What the granted notice will be threaded on. The requester needs
            // it to correlate, and it is deliberately *not* the digest: see
            // `PendingTaskConsent::correlator`.
            "correlator": pending.correlator,
            "challenge": pending.challenge,
            "approverSet": require.approver_set,
            "minApprovals": min_approvals,
            // Whether the requesting device is barred from the threshold.
            // Told to the caller so a CLI can say "waiting for your device"
            // versus "approve here" instead of blind-attempting a
            // self-approval and reading `denied:requester_excluded` back.
            // This reveals policy shape to a caller that has already
            // authenticated and just triggered the rule — it grants
            // nothing; the gate still decides every approval.
            "excludeRequester": require.exclude_requester,
            // The signed requests to relay. Each is VTA-authored, so the
            // approver renders effects it can attribute to the executor
            // rather than to whoever handed it the document.
            "consentRequests": requests,
        })),
    }))
}

/// Do the approvals on this grant *still* authorize the task?
///
/// A grant records who approved. It does not record that they are still allowed
/// to. Between an approval and the execution it authorizes there is a human-sized
/// gap — minutes — and `device/disable`, `device/wipe`, or an operator editing the
/// approver set all land inside it.
///
/// Without this, revoking a compromised approver does not stop the approvals
/// already in flight from it: the grant is keyed by payload and requester, both
/// of which are unchanged, so it consumes cleanly and the task runs on the
/// authority of someone who is no longer trusted to give it. Revocation that does
/// not reach in-flight approvals is not revocation.
///
/// Checked against the **current** policy decision and the **current** set —
/// never the ones captured when the request was raised, which is the whole point.
fn approvals_still_authorize(
    require: &RequireConsent,
    members: &[String],
    grant: &consent::TaskConsentGrant,
    requester_did: &str,
) -> Result<(), String> {
    let min_approvals = require.min_approvals.max(1);

    let still_valid: Vec<&String> = grant
        .approvers
        .iter()
        .filter(|a| members.iter().any(|m| m == *a))
        // A policy that has *since* excluded the requester retroactively
        // disqualifies their own approval, exactly as it would a fresh one.
        .filter(|a| !(require.exclude_requester && a.as_str() == requester_did))
        .collect();

    if (still_valid.len() as u32) >= min_approvals {
        return Ok(());
    }

    let revoked: Vec<&str> = grant
        .approvers
        .iter()
        .filter(|a| !still_valid.contains(a))
        .map(String::as_str)
        .collect();

    Err(format!(
        "the approval for this task is no longer valid: {} of the {} required approver(s) are no \
         longer permitted to approve it ({}). Re-submit to ask the current approver set.",
        min_approvals as usize - still_valid.len(),
        min_approvals,
        if revoked.is_empty() {
            "the approver set or its threshold changed".to_string()
        } else {
            revoked.join(", ")
        },
    ))
}

#[allow(clippy::too_many_arguments)]
async fn mint_pending(
    state: &AppState,
    auth: &AuthClaims,
    payload: &Value,
    type_uri: &str,
    require: &RequireConsent,
    min_approvals: u32,
    now: u64,
    state_pin: &Option<crate::policy::effects::StatePin>,
    guards: &super::planner::Guards,
    subject_context: &Option<String>,
    requester_authorized: bool,
) -> Result<consent::PendingTaskConsent, vti_common::error::AppError> {
    // 256 bits of entropy. It is both the replay nonce and the digest salt, so
    // guessing it would both replay a decision and unmask the payload.
    let challenge = format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let digest = consent::payload_digest(type_uri, payload)?;
    let wire_digest = consent::wire_digest(type_uri, payload, &challenge)?;

    let pending = consent::PendingTaskConsent {
        digest,
        wire_digest,
        // A correlator of its own, not the digest. Framework 0.5.0 requires a
        // `threadId` to be freshly minted; deriving one from the payload hands
        // a mediator the link between the routing metadata it sees and the
        // digest it forwards.
        correlator: format!("urn:uuid:{}", Uuid::new_v4()),
        type_uri: type_uri.to_string(),
        requester_did: auth.did.clone(),
        approver_set: require.approver_set.clone(),
        min_approvals,
        exclude_requester: require.exclude_requester,
        challenge,
        approvals: vec![],
        state_pin: state_pin.clone(),
        guards: guards.clone(),
        subject_context: subject_context.clone(),
        requester_authorized,
        bound_approver: None,
        created_at: now,
        expires_at: now + CONSENT_PENDING_TTL_SECS,
    };
    consent::store_pending(&state.task_consent_ks, &pending).await?;
    Ok(pending)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::types::PolicyModule;

    async fn seed_row(state: &AppState, set: &str, members: &[&str]) {
        crate::policy::seed_declarative_approvals(
            &state.policy_ks,
            &[],
            &std::collections::HashMap::from([(
                set.to_string(),
                members.iter().map(|m| (*m).to_string()).collect::<Vec<_>>(),
            )]),
            &chrono::Utc::now().to_rfc3339(),
        )
        .await
        .expect("seed the declarative row");
    }

    async fn seed_config(state: &AppState, set: &str, members: &[&str]) {
        state.config.write().await.policy.approver_sets.insert(
            set.to_string(),
            members.iter().map(|m| (*m).to_string()).collect(),
        );
        crate::test_support::leave_known_config(&state.policy_ks, &state.config).await;
    }

    /// The regression. A set written to the declarative row — which is what
    /// `pnm approvals approvers add` does — must resolve.
    ///
    /// The decision handler used to read `config.policy.approver_sets` alone, so
    /// a row-only set resolved as empty there and every decision from an approver
    /// added the documented way was denied `not_a_member`. The gate had already
    /// raised the pending and pushed the request off the row, so the two halves
    /// of one ceremony disagreed about who was in the set.
    #[tokio::test]
    async fn a_row_only_set_resolves() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        seed_row(&state, "ops", &["did:key:zApprover"]).await;
        assert_eq!(
            approver_set_members(&state, "ops").await.unwrap(),
            vec!["did:key:zApprover".to_string()]
        );
    }

    /// Config remains the fallback for a VTA whose sets are still declared there
    /// and which has not been seeded.
    #[tokio::test]
    async fn a_config_only_set_still_resolves() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        seed_config(&state, "ops", &["did:key:zFromConfig"]).await;
        assert_eq!(
            approver_set_members(&state, "ops").await.unwrap(),
            vec!["did:key:zFromConfig".to_string()]
        );
    }

    /// Row-first: once the row carries the set, config no longer decides.
    /// Otherwise removing an approver with `pnm approvals approvers remove`
    /// would leave a stale config entry still able to approve.
    #[tokio::test]
    async fn the_row_wins_over_config() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        seed_config(&state, "ops", &["did:key:zStaleFromConfig"]).await;
        seed_row(&state, "ops", &["did:key:zFromRow"]).await;
        assert_eq!(
            approver_set_members(&state, "ops").await.unwrap(),
            vec!["did:key:zFromRow".to_string()],
            "a stale config entry must not outlive the row that replaced it"
        );
    }

    /// An unknown set is empty, not an error — the caller turns that into the
    /// "unknown or empty" denial with the set's name in it.
    #[tokio::test]
    async fn an_unknown_set_is_empty() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        assert!(
            approver_set_members(&state, "nobody")
                .await
                .unwrap()
                .is_empty()
        );
    }

    fn module(id: &str, priority: i32, rego: &str) -> PolicyModule {
        PolicyModule {
            id: id.into(),
            name: id.into(),
            description: None,
            module: rego.into(),
            applies_to: vec![],
            priority,
            enabled: true,
            version: 1,
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
            ext: serde_json::Value::Null,
        }
    }

    const DENY_ALL: &str = "package vta.policy\nimport rego.v1\ndecision := {\"decision\": \"deny\", \"explanation\": \"blocked\"}";
    const ALLOW_ALL: &str =
        "package vta.policy\nimport rego.v1\ndecision := {\"decision\": \"allow\"}";
    // Step-up unless the session is already aal2 — the canonical policy shape
    // the acr feed enables. Explicitly allows at aal2 (an abstaining policy
    // would default-deny).
    const STEPUP_IF_NOT_AAL2: &str = "package vta.policy\nimport rego.v1\ndecision := {\"decision\": \"requireStepUp\"} if input.consumer.acr != \"aal2\"\ndecision := {\"decision\": \"allow\"} if input.consumer.acr == \"aal2\"";

    fn doc(type_uri: &str) -> TrustTask<Value> {
        serde_json::from_value(serde_json::json!({
            "id": "urn:uuid:00000000-0000-0000-0000-000000000001",
            "type": type_uri,
            "issuer": crate::test_support::test_admin_did().0,
            "recipient": "did:example:vta",
            "issuedAt": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "payload": { "contextId": "default" }
        }))
        .expect("valid trust task")
    }

    // A task URI no rule names by default, so each test's own policy module is
    // the only thing deciding it.
    const UNGATED_URI: &str = "https://trusttasks.org/spec/vta/memory/list/0.1";

    /// `rooms/keys/act/0.2` *The subject*: the policy sees the member at
    /// `/document/issuer`, not a payload-field guess (which finds nothing in an act
    /// payload). A policy allowing exactly that member lets the request through, and the
    /// same request naming another member is refused.
    #[tokio::test]
    async fn act_0_2_is_gated_on_the_member_as_its_subject() {
        const ACT: &str = vta_sdk::trust_tasks::TASK_ROOMS_KEYS_ACT_0_8;
        const MEMBER: &str = "did:webvh:example.com:people:alice";
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let auth = crate::test_support::super_admin_claims();
        state.config.write().await.policy.enforcement = true;
        let only_alice = format!(
            "package vta.policy\nimport rego.v1\n\
             decision := {{\"decision\": \"allow\"}} if input.request.subject == \"{MEMBER}\"\n\
             decision := {{\"decision\": \"deny\", \"explanation\": \"not alice\"}} if input.request.subject != \"{MEMBER}\""
        );
        crate::policy::storage::store_policy(&state.policy_ks, &module("alice", 0, &only_alice))
            .await
            .unwrap();
        let act = |issuer: &str| -> TrustTask<Value> {
            let mut d = doc(ACT);
            d.payload = serde_json::json!({
                "document": {
                    "id": "urn:uuid:00000000-0000-4000-8000-0000000000a1",
                    "type": "https://trusttasks.org/spec/rooms/blobs/upload/commit/0.2",
                    "issuer": issuer,
                    "recipient": "did:key:zHost",
                    "issuedAt": "2026-01-01T00:00:00Z",
                    "payload": { "uploadId": "u" }
                }
            });
            d
        };
        assert!(
            policy_gate(&state, &auth, ACT, &act(MEMBER), &mut Vec::new())
                .await
                .is_none(),
            "the member named at subjectPath is the policy's subject"
        );
        assert!(
            policy_gate(&state, &auth, ACT, &act("did:example:bob"), &mut Vec::new())
                .await
                .is_some()
        );
    }

    /// `rooms/keys/label/0.1`'s `subjectPath` is `/member`: a policy sees the member whose
    /// label it is — never the room, and never the label's own text.
    #[tokio::test]
    async fn label_is_gated_on_the_member_as_its_subject() {
        const LABEL: &str = vta_sdk::trust_tasks::TASK_ROOMS_KEYS_LABEL_0_1;
        const MEMBER: &str = "did:webvh:example.com:people:alice";
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let auth = crate::test_support::super_admin_claims();
        state.config.write().await.policy.enforcement = true;
        let only_alice = format!(
            "package vta.policy\nimport rego.v1\n\
             decision := {{\"decision\": \"allow\"}} if input.request.subject == \"{MEMBER}\"\n\
             decision := {{\"decision\": \"deny\", \"explanation\": \"not alice\"}} if input.request.subject != \"{MEMBER}\""
        );
        crate::policy::storage::store_policy(&state.policy_ks, &module("alice", 0, &only_alice))
            .await
            .unwrap();
        let label = |member: &str| -> TrustTask<Value> {
            let mut d = doc(LABEL);
            d.payload = serde_json::json!({
                "roomId": "did:webvh:example.com:rooms:northwind",
                "member": member,
                "label": "did:example:bob",
            });
            d
        };
        assert!(
            policy_gate(&state, &auth, LABEL, &label(MEMBER), &mut Vec::new())
                .await
                .is_none(),
            "the member at subjectPath is the policy's subject"
        );
        assert!(
            policy_gate(
                &state,
                &auth,
                LABEL,
                &label("did:example:bob"),
                &mut Vec::new()
            )
            .await
            .is_some()
        );
    }

    #[tokio::test]
    async fn gate_inert_when_disabled_enforces_when_enabled() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let auth = crate::test_support::super_admin_claims();
        let d = doc(UNGATED_URI);

        // Disabled: proceed even with an empty policy set.
        assert!(
            policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
                .await
                .is_none()
        );

        // Enabled + empty set → default-deny.
        state.config.write().await.policy.enforcement = true;
        assert!(
            policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
                .await
                .is_some()
        );

        // Deny policy → reject.
        crate::policy::storage::store_policy(&state.policy_ks, &module("deny", 0, DENY_ALL))
            .await
            .unwrap();
        assert!(
            policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
                .await
                .is_some()
        );

        // Higher-priority allow overrides → proceed.
        crate::policy::storage::store_policy(&state.policy_ks, &module("allow", 10, ALLOW_ALL))
            .await
            .unwrap();
        assert!(
            policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
                .await
                .is_none()
        );
    }

    #[tokio::test]
    async fn rego_requires_step_up_when_session_not_elevated() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let mut auth = crate::test_support::super_admin_claims();
        let d = doc(UNGATED_URI);

        state.config.write().await.policy.enforcement = true;
        crate::policy::storage::store_policy(
            &state.policy_ks,
            &module("su", 0, STEPUP_IF_NOT_AAL2),
        )
        .await
        .unwrap();

        // aal1 session → policy demands step-up → rejected (with approve-request).
        auth.acr = "aal1".into();
        assert!(
            policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
                .await
                .is_some(),
            "aal1 session must be sent to step-up"
        );

        // aal2 session → requirement already satisfied → proceed.
        auth.acr = "aal2".into();
        assert!(
            policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
                .await
                .is_none(),
            "aal2 session must pass the step-up gate"
        );
    }

    // A second ungated URI. `doc()` gives both the *same* payload, which is the
    // whole point: without a type binding in the digest they collide.
    const OTHER_UNGATED_URI: &str = "https://trusttasks.org/spec/vta/memory/delete/0.1";

    const REQUIRE_CONSENT: &str = "package vta.policy\nimport rego.v1\ndecision := {\"decision\": \"requireConsent\", \"requireConsent\": {\"approverSet\": \"ops\", \"minApprovals\": 1, \"excludeRequester\": false}}";

    /// The reject must carry VTA-**signed** consent requests.
    ///
    /// This is the load-bearing property of the whole flow: a consent surface
    /// renders `effects` as the basis of a human's decision, so if the requester
    /// could author that document, the least-trusted party in the system would be
    /// writing the prose the human reads — while every downstream signature still
    /// verified. The approver must be able to attribute what it renders to the
    /// executor.
    #[tokio::test]
    async fn consent_reject_carries_vta_signed_requests() {
        use crate::policy::consent;
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let auth = crate::test_support::super_admin_claims();
        let d = doc(UNGATED_URI);

        {
            let mut cfg = state.config.write().await;
            cfg.policy.enforcement = true;
            cfg.policy
                .approver_sets
                .insert("ops".into(), vec!["did:key:zApprover".into()]);
        }
        crate::test_support::leave_known_config(&state.policy_ks, &state.config).await;
        crate::policy::storage::store_policy(
            &state.policy_ks,
            &module("consent", 0, REQUIRE_CONSENT),
        )
        .await
        .unwrap();

        let outcome = policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
            .await
            .expect("first submit is rejected pending consent");
        let body: Value = serde_json::from_slice(&outcome.body).expect("reject body");
        let details = body
            .pointer("/payload/details")
            .expect("reject carries details");

        // The machine-readable reason a consumer keys on lives in `details`,
        // not the top-level `code` (`taskFailed`) — so clients don't string-match
        // the free-text message.
        assert_eq!(
            details["reason"].as_str(),
            Some("auth:consent_required"),
            "consent rejects must carry a machine-readable reason in details"
        );

        let requests = details["consentRequests"]
            .as_array()
            .expect("consentRequests present");
        assert_eq!(requests.len(), 1, "one request per eligible approver");
        let req = &requests[0];

        assert!(
            req.get("proof").is_some(),
            "the request must be signed — an unsigned one lets anyone author what the human reads"
        );
        let vta_did = state.config.read().await.vta_did.clone().unwrap();
        assert_eq!(req["issuer"], serde_json::json!(vta_did));
        assert_eq!(req["recipient"], serde_json::json!("did:key:zApprover"));
        assert_eq!(
            req["type"],
            serde_json::json!(super::super::consent_request::TASK_CONSENT_REQUEST_0_1)
        );

        // The digest on the wire is the salted one, and both the requester's copy
        // and the approver's agree on it — that is what lets the two screens be
        // compared.
        let wire = req["payload"]["payloadDigest"].as_str().unwrap();
        assert_eq!(details["payloadDigest"].as_str().unwrap(), wire);
        assert_eq!(
            req["payload"]["challenge"].as_str().unwrap(),
            details["challenge"].as_str().unwrap()
        );

        let challenge = details["challenge"].as_str().unwrap();
        assert_eq!(
            wire,
            consent::wire_digest(UNGATED_URI, &d.payload, challenge).unwrap()
        );
        assert_ne!(
            wire,
            consent::payload_digest(UNGATED_URI, &d.payload).unwrap(),
            "the internal digest must never reach the wire"
        );

        // The authoritative class comes from the **compiled dispatch table**, not
        // from the registry. If the registry decided this, it would be a consent
        // kill-switch: publish a version declaring `sideEffects: none` and consent
        // evaporates for anyone resolving by URI.
        let compiled = serde_json::to_value(
            super::super::class_for(UNGATED_URI).expect("this URI is in the dispatch table"),
        )
        .unwrap();
        assert_eq!(req["payload"]["sideEffects"], compiled["sideEffects"]);
        assert_eq!(req["payload"]["exposure"], compiled["exposure"]);

        // No planner for this task, so no effects. That is "unknown", not
        // "harmless" — and the spec obliges the surface to say so.
        assert_eq!(
            req["payload"]["effects"],
            serde_json::json!([]),
            "a handler with no dry-run yields no effects"
        );
        assert_eq!(req["payload"]["taskType"], serde_json::json!(UNGATED_URI));
    }

    /// The approver is told which site is asking — and told it by the device,
    /// which is the only party in the chain with any standing to say.
    ///
    /// The origin rides in `payload.ext`, so it is inside the digest the approver
    /// signs: the site shown to the human is bound to the payload that executes
    /// and cannot be swapped after the fact.
    #[tokio::test]
    async fn the_consent_request_names_the_origin_that_proposed_the_task() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let auth = crate::test_support::super_admin_claims();

        let mut d = doc(UNGATED_URI);
        d.payload["ext"] = json!({ "openvtc.origin": "https://control.example.com" });

        {
            let mut cfg = state.config.write().await;
            cfg.policy.enforcement = true;
            cfg.policy
                .approver_sets
                .insert("ops".into(), vec!["did:key:zApprover".into()]);
        }
        crate::test_support::leave_known_config(&state.policy_ks, &state.config).await;
        crate::policy::storage::store_policy(
            &state.policy_ks,
            &module("consent", 0, REQUIRE_CONSENT),
        )
        .await
        .unwrap();

        let outcome = policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&outcome.body).unwrap();
        let req = &body.pointer("/payload/details/consentRequests").unwrap()[0];

        assert_eq!(
            req["payload"]["origin"],
            json!("https://control.example.com"),
            "the approver must be able to see which site asked"
        );
    }

    /// A task nobody proposed from a page carries no origin — and we do not invent
    /// one. An origin the approver cannot rely on is worse than none: it invites
    /// them to weigh a fact that is not a fact.
    #[tokio::test]
    async fn a_task_with_no_page_behind_it_carries_no_origin() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let auth = crate::test_support::super_admin_claims();
        let d = doc(UNGATED_URI);

        {
            let mut cfg = state.config.write().await;
            cfg.policy.enforcement = true;
            cfg.policy
                .approver_sets
                .insert("ops".into(), vec!["did:key:zApprover".into()]);
        }
        crate::test_support::leave_known_config(&state.policy_ks, &state.config).await;
        crate::policy::storage::store_policy(
            &state.policy_ks,
            &module("consent", 0, REQUIRE_CONSENT),
        )
        .await
        .unwrap();

        let outcome = policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&outcome.body).unwrap();
        let req = &body.pointer("/payload/details/consentRequests").unwrap()[0];
        assert!(req["payload"].get("origin").is_none());
    }

    /// The approver named by `excludeRequester` is dropped before we ask, rather
    /// than asked a question whose answer we would refuse.
    #[tokio::test]
    async fn the_requester_is_never_asked_to_approve_its_own_task() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let auth = crate::test_support::super_admin_claims();
        let d = doc(UNGATED_URI);

        {
            let mut cfg = state.config.write().await;
            cfg.policy.enforcement = true;
            // The approver set contains ONLY the requester.
            cfg.policy
                .approver_sets
                .insert("ops".into(), vec![auth.did.clone()]);
        }
        crate::test_support::leave_known_config(&state.policy_ks, &state.config).await;
        crate::policy::storage::store_policy(
            &state.policy_ks,
            &module("consent", 0, REQUIRE_CONSENT_EXCLUDE_REQUESTER),
        )
        .await
        .unwrap();

        let outcome = policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&outcome.body).unwrap();
        let requests = body
            .pointer("/payload/details/consentRequests")
            .and_then(Value::as_array)
            .expect("consentRequests present");
        assert!(
            requests.is_empty(),
            "the only member of the set is the requester, and the policy excludes them — \
             so there is nobody to ask, and we must not pretend otherwise"
        );
    }

    const REQUIRE_CONSENT_EXCLUDE_REQUESTER: &str = "package vta.policy\nimport rego.v1\ndecision := {\"decision\": \"requireConsent\", \"requireConsent\": {\"approverSet\": \"ops\", \"minApprovals\": 1, \"excludeRequester\": true}}";

    /// The push must follow the *question*, not the submit.
    ///
    /// The reject is deliberately idempotent — a requester re-submitting the same
    /// payload gets the same challenge back, so a retry cannot invalidate an
    /// approval already in flight. Pushing on every re-submit would turn that into
    /// a weapon: a relying party could ring an approver's phone as fast as it can
    /// retry a task it knows will be rejected. Consent designs die to habituation
    /// long before they die to cryptography, and an attacker who can summon the
    /// prompt at will is the one holding that lever.
    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn a_resubmit_re_asks_nobody() {
        use crate::messaging::registry::MediatorBinding;

        const MEDIATOR: &str = "did:example:mediator";
        const APPROVER: &str = "did:key:zApprover";

        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let auth = crate::test_support::super_admin_claims();
        let d = doc(UNGATED_URI);

        // A live mediator the approver routes through, so the push actually lands
        // somewhere we can observe.
        state
            .mediator_registry
            .record_activate(MediatorBinding {
                mediator_did: MEDIATOR.into(),
                endpoint: "https://mediator.test".into(),
            })
            .await;
        {
            let mut cfg = state.config.write().await;
            cfg.policy.enforcement = true;
            cfg.policy
                .approver_sets
                .insert("ops".into(), vec![APPROVER.into()]);
            cfg.messaging = Some(vti_common::config::MessagingConfig {
                mediator_url: String::new(),
                mediator_did: MEDIATOR.into(),
                mediator_host: None,
                setup_acl: false,
                drain_inbox_on_start: false,
            });
        }
        crate::test_support::leave_known_config(&state.policy_ks, &state.config).await;
        crate::policy::storage::store_policy(
            &state.policy_ks,
            &module("consent", 0, REQUIRE_CONSENT),
        )
        .await
        .unwrap();

        // First submit raises the question — the approver is asked.
        assert!(
            policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
                .await
                .is_some()
        );
        let pushed = crate::messaging::push::take_pushes(&state);
        assert_eq!(pushed.len(), 1, "the approver is asked exactly once");
        assert_eq!(
            pushed[0].body.get("type").and_then(|t| t.as_str()),
            Some(super::super::consent_request::TASK_CONSENT_REQUEST_0_1),
            "the task type belongs in the enveloped document, not on the envelope"
        );
        assert_eq!(pushed[0].recipient_did, APPROVER);
        assert!(
            pushed[0].body.get("proof").is_some(),
            "the pushed document is the same signed one the reject carries — one \
             document on two transports, so a device cannot be shown different \
             effects depending on how it arrived"
        );

        // Re-submitting the identical payload re-asks the same question, and must
        // not ring the phone again.
        assert!(
            policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
                .await
                .is_some()
        );
        assert!(
            state
                .mediator_registry
                .take_outbound(MEDIATOR)
                .await
                .is_empty(),
            "a re-submit must not re-push — otherwise a relying party can spam an \
             approver by retrying a task it knows will be rejected"
        );
    }

    /// Revocation must reach approvals already in flight.
    ///
    /// A grant records who approved. It does not record that they are *still*
    /// allowed to — and between the approval and the execution it authorizes
    /// there is a human-sized gap. Without a re-check, disabling a compromised
    /// approver leaves every approval it already signed executable: the grant is
    /// keyed by payload and requester, both unchanged, so it consumes cleanly and
    /// the task runs on the authority of someone no longer trusted to give it.
    ///
    /// Revocation that does not reach in-flight approvals is not revocation.
    #[tokio::test]
    async fn a_revoked_approver_cannot_carry_a_grant_through() {
        use crate::policy::consent;
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let auth = crate::test_support::super_admin_claims();
        let d = doc(UNGATED_URI);

        {
            let mut cfg = state.config.write().await;
            cfg.policy.enforcement = true;
            cfg.policy
                .approver_sets
                .insert("ops".into(), vec!["did:key:zApprover".into()]);
        }
        crate::test_support::leave_known_config(&state.policy_ks, &state.config).await;
        crate::policy::storage::store_policy(
            &state.policy_ks,
            &module("consent", 0, REQUIRE_CONSENT),
        )
        .await
        .unwrap();

        // The approver signs off: a grant lands.
        let now = super::gate_now_secs();
        let digest = consent::payload_digest(UNGATED_URI, &d.payload).unwrap();
        let grant = consent::TaskConsentGrant {
            digest: digest.clone(),
            requester_did: auth.did.clone(),
            type_uri: UNGATED_URI.into(),
            approvers: vec!["did:key:zApprover".into()],
            state_pin: None,
            guards: Default::default(),
            delegated_contexts: vec![],
            granted_at: now,
            expires_at: now + 600,
        };
        consent::store_grant(&state.task_consent_ks, &grant)
            .await
            .unwrap();

        // …and is then revoked, while the requester is still holding the grant.
        {
            let mut cfg = state.config.write().await;
            cfg.policy
                .approver_sets
                .insert("ops".into(), vec!["did:key:zSomeoneElse".into()]);
        }
        crate::test_support::leave_known_config(&state.policy_ks, &state.config).await;

        assert!(
            policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
                .await
                .is_some(),
            "a grant signed by a now-revoked approver must NOT carry the task through"
        );
    }

    /// The same grant, with the approver still enrolled, still works — the check
    /// must refuse the revoked case without breaking the ordinary one.
    #[tokio::test]
    async fn a_still_enrolled_approver_carries_the_grant_through() {
        use crate::policy::consent;
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let auth = crate::test_support::super_admin_claims();
        let d = doc(UNGATED_URI);

        {
            let mut cfg = state.config.write().await;
            cfg.policy.enforcement = true;
            cfg.policy
                .approver_sets
                .insert("ops".into(), vec!["did:key:zApprover".into()]);
        }
        crate::test_support::leave_known_config(&state.policy_ks, &state.config).await;
        crate::policy::storage::store_policy(
            &state.policy_ks,
            &module("consent", 0, REQUIRE_CONSENT),
        )
        .await
        .unwrap();

        let now = super::gate_now_secs();
        let digest = consent::payload_digest(UNGATED_URI, &d.payload).unwrap();
        consent::store_grant(
            &state.task_consent_ks,
            &consent::TaskConsentGrant {
                digest,
                requester_did: auth.did.clone(),
                type_uri: UNGATED_URI.into(),
                approvers: vec!["did:key:zApprover".into()],
                state_pin: None,
                guards: Default::default(),
                delegated_contexts: vec![],
                granted_at: now,
                expires_at: now + 600,
            },
        )
        .await
        .unwrap();

        assert!(
            policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
                .await
                .is_none(),
            "an approver still in the set must carry the task through"
        );
    }

    /// A threshold raised during the approval window applies to the grant already
    /// in flight. One approval no longer authorizes a task that now needs two.
    #[tokio::test]
    async fn a_threshold_raised_mid_flight_invalidates_the_grant() {
        use crate::policy::consent;
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let auth = crate::test_support::super_admin_claims();
        let d = doc(UNGATED_URI);

        {
            let mut cfg = state.config.write().await;
            cfg.policy.enforcement = true;
            cfg.policy
                .approver_sets
                .insert("ops".into(), vec!["did:key:zA".into(), "did:key:zB".into()]);
        }
        crate::test_support::leave_known_config(&state.policy_ks, &state.config).await;
        // The policy now demands two approvals.
        crate::policy::storage::store_policy(
            &state.policy_ks,
            &module("consent", 0, REQUIRE_CONSENT_MIN_TWO),
        )
        .await
        .unwrap();

        // The grant carries only one.
        let now = super::gate_now_secs();
        let digest = consent::payload_digest(UNGATED_URI, &d.payload).unwrap();
        consent::store_grant(
            &state.task_consent_ks,
            &consent::TaskConsentGrant {
                digest,
                requester_did: auth.did.clone(),
                type_uri: UNGATED_URI.into(),
                approvers: vec!["did:key:zA".into()],
                state_pin: None,
                guards: Default::default(),
                delegated_contexts: vec![],
                granted_at: now,
                expires_at: now + 600,
            },
        )
        .await
        .unwrap();

        assert!(
            policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
                .await
                .is_some(),
            "a single approval must not satisfy a threshold that has since risen to two"
        );
    }

    const REQUIRE_CONSENT_MIN_TWO: &str = "package vta.policy\nimport rego.v1\ndecision := {\"decision\": \"requireConsent\", \"requireConsent\": {\"approverSet\": \"ops\", \"minApprovals\": 2}}";

    /// A grant approved for one task URI must not authorize a *different* task
    /// URI that happens to carry an identical payload. The approver only ever
    /// sees an opaque digest, so if the digest didn't bind the type URI, consent
    /// for a benign task would silently authorize a destructive one.
    #[tokio::test]
    async fn grant_for_one_task_uri_does_not_authorize_another() {
        use crate::policy::consent;
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let auth = crate::test_support::super_admin_claims();

        let approved = doc(UNGATED_URI);
        let substituted = doc(OTHER_UNGATED_URI);
        assert_eq!(
            approved.payload, substituted.payload,
            "the two tasks must share a payload for this test to mean anything"
        );

        {
            let mut cfg = state.config.write().await;
            cfg.policy.enforcement = true;
            cfg.policy
                .approver_sets
                .insert("ops".into(), vec!["did:key:zApprover".into()]);
        }
        crate::test_support::leave_known_config(&state.policy_ks, &state.config).await;
        crate::policy::storage::store_policy(
            &state.policy_ks,
            &module("consent", 0, REQUIRE_CONSENT),
        )
        .await
        .unwrap();

        // Approvers sign off on UNGATED_URI: mint the grant the gate would consume.
        let now = super::gate_now_secs();
        let digest = consent::payload_digest(UNGATED_URI, &approved.payload).unwrap();
        consent::store_grant(
            &state.task_consent_ks,
            &consent::TaskConsentGrant {
                digest: digest.clone(),
                state_pin: None,
                guards: Default::default(),
                requester_did: auth.did.clone(),
                type_uri: UNGATED_URI.into(),
                approvers: vec!["did:key:zApprover".into()],
                delegated_contexts: vec![],
                granted_at: now,
                expires_at: now + 600,
            },
        )
        .await
        .unwrap();

        // The substituted task must NOT ride that grant through.
        assert!(
            policy_gate(
                &state,
                &auth,
                OTHER_UNGATED_URI,
                &substituted,
                &mut Vec::new()
            )
            .await
            .is_some(),
            "a grant for a different task URI must not authorize this one"
        );

        // …while the task actually approved still passes.
        assert!(
            policy_gate(&state, &auth, UNGATED_URI, &approved, &mut Vec::new())
                .await
                .is_none(),
            "the approved task must still consume its own grant"
        );
    }

    #[tokio::test]
    async fn require_consent_records_pending_then_grant_lets_resubmit_through() {
        use crate::policy::consent;
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let auth = crate::test_support::super_admin_claims();
        let d = doc(UNGATED_URI);

        {
            let mut cfg = state.config.write().await;
            cfg.policy.enforcement = true;
            cfg.policy
                .approver_sets
                .insert("ops".into(), vec!["did:key:zApprover".into()]);
        }
        crate::test_support::leave_known_config(&state.policy_ks, &state.config).await;
        crate::policy::storage::store_policy(
            &state.policy_ks,
            &module("consent", 0, REQUIRE_CONSENT),
        )
        .await
        .unwrap();

        // First submit → consent required (rejected) + a pending is recorded.
        assert!(
            policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
                .await
                .is_some(),
            "first submit must be rejected pending consent"
        );
        let digest = consent::payload_digest(UNGATED_URI, &d.payload).unwrap();
        let now = super::gate_now_secs();
        assert!(
            consent::get_pending(&state.task_consent_ks, &digest, now)
                .await
                .unwrap()
                .is_some(),
            "a pending consent record must exist"
        );

        // Simulate approvers reaching threshold: store a grant.
        consent::store_grant(
            &state.task_consent_ks,
            &consent::TaskConsentGrant {
                digest: digest.clone(),
                state_pin: None,
                guards: Default::default(),
                requester_did: auth.did.clone(),
                type_uri: UNGATED_URI.into(),
                approvers: vec!["did:key:zApprover".into()],
                delegated_contexts: vec![],
                granted_at: now,
                expires_at: now + 600,
            },
        )
        .await
        .unwrap();

        // Re-submit → grant consumed → proceed.
        assert!(
            policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
                .await
                .is_none(),
            "a valid grant must let the re-submit proceed"
        );
        // Grant was single-use → the next submit needs consent again.
        assert!(
            policy_gate(&state, &auth, UNGATED_URI, &d, &mut Vec::new())
                .await
                .is_some(),
            "grant is single-use; a further submit re-requires consent"
        );
    }

    // ── 1.1 is gated exactly as the 1.0 it extends ──────────────────────
    //
    // An approval rule names one Type URI. `vta/webvh/dids/update/1.1` is the
    // same handler and rotates the same key as 1.0, so a rule an operator wrote
    // for 1.0 must hold it too — otherwise sending 1.1 is a way around it.

    const UPDATE_1_0: &str = vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_0;
    const UPDATE_1_1: &str = vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_1;

    /// A version not served, and so not spelt out: the censuses would take it
    /// for one this VTA sends.
    fn update_1_3() -> String {
        UPDATE_1_0.replace("/1.0", "/1.3")
    }

    #[test]
    fn the_versions_before_are_asked_about_too() {
        assert_eq!(gated_as(UPDATE_1_1), [UPDATE_1_0]);
        assert_eq!(gated_as(&format!("{UPDATE_1_1}#request")), [UPDATE_1_0]);
        assert!(gated_as(UPDATE_1_0).is_empty() && gated_as(UNGATED_URI).is_empty());
    }

    /// Every extending version shares the extended one's authoritative class
    /// and its dry-run planner, so the consent surface shows the same
    /// consequences (the key rotation) for both.
    #[test]
    fn extended_versions_share_handler_class_and_plan() {
        for (served, _) in GATED_AS {
            // A retired version (1.2, 1.3) is in the chain only to carry its
            // rules on; compare a served one with the nearest served ancestor.
            let Some(a) = super::super::class_for(served) else {
                continue;
            };
            let (extended, b) = gated_as(served)
                .into_iter()
                .find_map(|e| Some((e, super::super::class_for(e)?)))
                .expect("a served ancestor");
            assert_eq!(a, b, "{served} must be classed as {extended}");
            assert_eq!(a.side_effects, crate::policy::SideEffectLevel::Destructive);
        }
    }

    /// The declarative approvals row for `rules`, under an allow-all baseline,
    /// with enforcement on — the shape `pnm approvals require` leaves.
    async fn gate_with_rules(state: &AppState, rules: &[vta_sdk::approvals::ApprovalRule]) {
        {
            let mut cfg = state.config.write().await;
            cfg.policy.enforcement = true;
            cfg.policy
                .approver_sets
                .insert("ops".into(), vec!["did:key:zApprover".into()]);
        }
        crate::test_support::leave_known_config(&state.policy_ks, &state.config).await;
        crate::policy::storage::store_policy(&state.policy_ks, &module("base", 0, ALLOW_ALL))
            .await
            .unwrap();
        crate::policy::seed_declarative_approvals(
            &state.policy_ks,
            rules,
            &std::collections::HashMap::from([(
                "ops".to_string(),
                vec!["did:key:zApprover".to_string()],
            )]),
            &chrono::Utc::now().to_rfc3339(),
        )
        .await
        .unwrap();
    }

    /// A `requires: reauth` rule written for 1.0 sends an un-elevated 1.1
    /// request to step-up, and lets an elevated one through.
    #[tokio::test]
    async fn a_reauth_rule_for_1_0_holds_1_1() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        gate_with_rules(
            &state,
            &[vta_sdk::approvals::ApprovalRule::reauth(UPDATE_1_0)],
        )
        .await;
        let mut auth = crate::test_support::super_admin_claims();
        auth.acr = "aal1".into();
        assert!(
            policy_gate(&state, &auth, UPDATE_1_1, &doc(UPDATE_1_1), &mut Vec::new())
                .await
                .is_some(),
            "1.1 must not slip past a reauth rule naming 1.0"
        );
        assert!(
            policy_gate(&state, &auth, UPDATE_1_0, &doc(UPDATE_1_0), &mut Vec::new())
                .await
                .is_some()
        );
        // The control: the baseline admits a task no rule names.
        assert!(
            policy_gate(
                &state,
                &auth,
                UNGATED_URI,
                &doc(UNGATED_URI),
                &mut Vec::new()
            )
            .await
            .is_none()
        );
        auth.acr = "aal2".into();
        assert!(
            policy_gate(&state, &auth, UPDATE_1_1, &doc(UPDATE_1_1), &mut Vec::new())
                .await
                .is_none(),
            "an elevated session satisfies it, as for 1.0"
        );
    }

    /// A `requires: consent` rule written for 1.0 requires consent for 1.1,
    /// from the 1.0 rule's approver set — decided against the stored policy set
    /// exactly as the gate decides it — and the gate goes on to the consent
    /// path, whose first step is the update's own dry-run (here refusing a
    /// payload that names no DID, which only the consent path plans).
    #[tokio::test]
    async fn a_consent_rule_for_1_0_holds_1_1() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        gate_with_rules(
            &state,
            &[vta_sdk::approvals::ApprovalRule::consent(UPDATE_1_0, "ops")],
        )
        .await;
        let mut auth = crate::test_support::super_admin_claims();
        auth.acr = "aal2".into();

        let policies = state
            .policy_cache
            .versioned_for_context(&state.policy_ks, "default")
            .await
            .unwrap();
        let input = crate::policy::build_policy_input(
            UPDATE_1_1,
            &serde_json::json!({}),
            &auth.did,
            &auth.acr,
            &auth.amr,
            super::super::class_for(UPDATE_1_1),
        );
        let decision =
            crate::policy::decide_every_version(&policies, &input, &[], &Default::default(), true)
                .decision;
        assert_eq!(decision.decision, Disposition::RequireConsent);
        assert_eq!(
            decision
                .require_consent
                .expect("consent terms")
                .approver_set,
            "ops"
        );
        let alone = state
            .policy_cache
            .active_for_context(&state.policy_ks, "default")
            .await
            .unwrap();
        assert_eq!(
            crate::policy::decide(&alone, &input).decision,
            Disposition::Allow,
            "without the extension the 1.0 rule would not have fired"
        );

        let outcome = policy_gate(&state, &auth, UPDATE_1_1, &doc(UPDATE_1_1), &mut Vec::new())
            .await
            .expect("1.1 is held by the 1.0 rule");
        let body: Value = serde_json::from_slice(&outcome.body).unwrap();
        assert!(
            body.to_string().contains("invalid webvh update payload"),
            "the consent path dry-ran the update: {body}"
        );
    }

    /// A seed rotation is refused before an approval is asked for: under a rule
    /// that requires one, the caller gets the refusal and nothing is pending.
    #[tokio::test]
    async fn a_refused_seed_rotation_asks_for_no_approval() {
        use vta_sdk::protocols::seed_management::rotate::SEED_ROTATION_REFUSED;
        const ROTATE: &str = vta_sdk::trust_tasks::TASK_SEEDS_ROTATE_1_0;
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        let rule = vta_sdk::approvals::ApprovalRule::consent(ROTATE, "ops");
        gate_with_rules(&state, &[rule]).await;
        let mut auth = crate::test_support::super_admin_claims();
        auth.acr = "aal2".into();
        let entry =
            vti_common::acl::AclEntry::new(auth.did.clone(), vti_common::acl::Role::Admin, "test");
        vti_common::acl::store_acl_entry(&state.acl_ks, &entry)
            .await
            .unwrap();
        let mut request = doc(ROTATE);
        request.payload = serde_json::json!({});
        let held = policy_gate(&state, &auth, ROTATE, &request, &mut Vec::new()).await;
        assert!(held.is_some(), "the rule does hold the task at the gate");
        let pending = || state.task_consent_ks.prefix_iter_raw("");
        for (row, _) in pending().await.unwrap() {
            state.task_consent_ks.remove(row).await.unwrap();
        }
        crate::test_support::sign_as_test_admin(&mut request);
        let source = super::super::ClaimsSource::Unbacked;
        let outcome = super::super::dispatch_claimed(&state, &auth, source, request).await;
        let body: Value = serde_json::from_slice(&outcome.body).unwrap();
        assert!(body.to_string().contains(SEED_ROTATION_REFUSED), "{body}");
        assert!(pending().await.unwrap().is_empty());
    }

    /// A rule naming the newer version holds the older one, which is the same
    /// operation and still served.
    #[tokio::test]
    async fn a_rule_naming_1_1_holds_1_0() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        gate_with_rules(
            &state,
            &[vta_sdk::approvals::ApprovalRule::reauth(UPDATE_1_1)],
        )
        .await;
        let mut auth = crate::test_support::super_admin_claims();
        auth.acr = "aal1".into();
        assert!(
            policy_gate(&state, &auth, UPDATE_1_1, &doc(UPDATE_1_1), &mut Vec::new())
                .await
                .is_some()
        );
        assert!(
            policy_gate(&state, &auth, UPDATE_1_0, &doc(UPDATE_1_0), &mut Vec::new())
                .await
                .is_some()
        );
    }

    /// Two versions, one asking the caller to re-authenticate and one for the
    /// approval of a set the caller is alone in: both are asked for, and the
    /// caller's approval by itself carries nothing.
    #[tokio::test]
    async fn the_caller_s_own_approval_does_not_replace_its_reauthentication() {
        // Neither has a dry run, which would ask for a payload.
        const FIRST: &str = vta_sdk::trust_tasks::TASK_VTA_MEMORY_DELETE_0_1;
        const SECOND: &str = vta_sdk::trust_tasks::TASK_VTA_MEMORY_DELETE_0_2;
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        gate_with_rules(
            &state,
            &[
                vta_sdk::approvals::ApprovalRule::reauth(FIRST),
                consent_rule(SECOND, "ops"),
            ],
        )
        .await;
        let approver = "did:key:zApprover";
        let mut entry = crate::acl::AclEntry::new(approver, crate::acl::Role::Admin, "test");
        entry.approve_scope = vta_sdk::acl::ApproveScope::All;
        crate::acl::store_acl_entry(&state.acl_ks, &entry)
            .await
            .unwrap();
        let mut auth = crate::test_support::super_admin_claims();
        for (who, acr, asked_for) in [
            (approver, "aal1", "auth:step_up_required"),
            (approver, "aal2", "auth:consent_required"),
            ("did:key:zSomebodyElse", "aal1", "auth:consent_required"),
        ] {
            auth.did = who.into();
            auth.acr = acr.into();
            for uri in [FIRST, SECOND] {
                let held = decide(&state, &auth, uri, &json!({}), &mut Vec::new()).await;
                let Some(GateReject::Reason(RejectReason::TaskFailed { reason, .. })) = held else {
                    panic!("{who} at {acr}, {uri}: not held");
                };
                assert_eq!(reason, asked_for, "{who} at {acr}, {uri}");
            }
        }
    }

    /// One served version each. A second one has to be held by the rules for the
    /// first some other way: `versions_stand_alone` leaves it out. What an
    /// administrator may do with them is in `tests/it/trust_task_admin.rs`.
    #[test]
    fn the_policy_tasks_are_served_in_one_version_each() {
        use vta_sdk::trust_tasks::{TASK_POLICY_DELETE_0_1, TASK_POLICY_UPSERT_0_3};
        let served: Vec<&str> = super::super::dispatched_uris()
            .into_iter()
            .filter(|u| vta_sdk::approvals::versions::versions_stand_alone(u))
            .collect();
        assert_eq!(served, [TASK_POLICY_UPSERT_0_3, TASK_POLICY_DELETE_0_1]);
    }

    /// A policy that takes its time does not hold up the start.
    #[test]
    fn the_check_at_start_ends_in_time() {
        let row = module("mine", 300, &deny_only(UPDATE_1_0));
        let now = std::time::Instant::now();
        let cut = policy_version_warnings(std::slice::from_ref(&row), now);
        assert_eq!(cut.len(), 1, "{cut:?}");
        assert!(cut[0].contains("took too long") && cut[0].contains("`mine`"));
        let whole = policy_version_warnings(&[row], now + VERSION_CHECK_LIMIT);
        assert_eq!(
            whole.len(),
            2,
            "what it holds, and what it does not: {whole:?}"
        );
        assert!(
            whole.iter().all(|w| w.contains("`mine` refuses")),
            "{whole:?}"
        );
    }

    fn consent_rule(uri: &str, set: &str) -> vta_sdk::approvals::ApprovalRule {
        vta_sdk::approvals::ApprovalRule::consent(uri, set)
    }

    async fn enforce(state: &AppState, on: bool) {
        state.config.write().await.policy.enforcement = on;
    }

    /// A row as an operator's `policy/upsert` leaves it.
    async fn store_module(state: &AppState, id: &str, priority: i32, rego: &str) {
        crate::policy::storage::store_policy(&state.policy_ks, &module(id, priority, rego))
            .await
            .unwrap();
    }

    fn deny_only(uri: &str) -> String {
        format!(
            "package vta.policy\nimport rego.v1\n\
             decision := {{\"decision\": \"deny\"}} if input.request.typeUri == \"{uri}\""
        )
    }

    /// With enforcement off nothing is decided, whichever version a rule or a
    /// policy names, and two rules that conflict refuse nothing.
    #[tokio::test]
    async fn with_enforcement_off_no_version_is_held() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        gate_with_rules(
            &state,
            &[
                consent_rule(UPDATE_1_0, "ops"),
                consent_rule(&update_1_3(), "ops"),
            ],
        )
        .await;
        store_module(&state, "mine", 300, &deny_only(UPDATE_1_0)).await;
        let mut auth = crate::test_support::super_admin_claims();
        auth.acr = "aal1".into();
        enforce(&state, false).await;
        for uri in [UPDATE_1_0, UPDATE_1_1] {
            assert!(
                policy_gate(&state, &auth, uri, &doc(uri), &mut Vec::new())
                    .await
                    .is_none(),
                "{uri}"
            );
        }
        enforce(&state, true).await;
        for uri in [UPDATE_1_0, UPDATE_1_1] {
            assert!(
                policy_gate(&state, &auth, uri, &doc(uri), &mut Vec::new())
                    .await
                    .is_some(),
                "{uri}"
            );
        }
    }

    /// The caller is told which policy and which version stand in the way.
    #[tokio::test]
    async fn a_refusal_for_another_version_names_it() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        gate_with_rules(&state, &[]).await;
        store_module(&state, "mine", 300, &deny_only(UPDATE_1_0)).await;
        let auth = crate::test_support::super_admin_claims();
        let refused = policy_gate(&state, &auth, UPDATE_1_1, &doc(UPDATE_1_1), &mut Vec::new())
            .await
            .expect("held by the refusal of 1.0");
        let body = String::from_utf8(refused.body.to_vec()).unwrap();
        for part in ["`mine`", UPDATE_1_0, "by name"] {
            assert!(body.contains(part), "{part} in {body}");
        }
    }

    /// What the log says at boot: each pair of rules that conflicts, and each
    /// served version a policy now refuses without naming it.
    #[tokio::test]
    async fn boot_names_the_rules_and_policies_that_need_attention() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        gate_with_rules(
            &state,
            &[
                consent_rule(UPDATE_1_0, "ops"),
                consent_rule(&update_1_3(), "ops"),
            ],
        )
        .await;
        // The same requirement twice, and a baseline that allows: only what
        // another task does on the way.
        let warnings = version_warnings(&state).await.unwrap();
        assert!(
            warnings.iter().all(|w| w.contains("which nothing holds")),
            "{warnings:?}"
        );

        crate::policy::storage::delete_policy(
            &state.policy_ks,
            vta_sdk::approvals::DECLARATIVE_POLICY_ID,
        )
        .await
        .unwrap();
        crate::policy::seed_declarative_approvals(
            &state.policy_ks,
            &[
                consent_rule(UPDATE_1_0, "ops"),
                consent_rule(&update_1_3(), "eng"),
            ],
            &std::collections::HashMap::from([
                ("ops".to_string(), vec!["did:key:zOne".to_string()]),
                ("eng".to_string(), vec!["did:key:zTwo".to_string()]),
            ]),
            &chrono::Utc::now().to_rfc3339(),
        )
        .await
        .unwrap();
        store_module(&state, "mine", 300, &deny_only(UPDATE_1_0)).await;
        let mut warnings = version_warnings(&state).await.unwrap();
        warnings.retain(|w| !w.contains("which nothing holds"));
        assert_eq!(warnings.len(), 2, "{warnings:?}");
        for part in [UPDATE_1_0, &update_1_3(), "`ops`", "`eng`"] {
            assert!(warnings[0].contains(part), "{part} in {warnings:?}");
        }
        for part in ["`mine` refuses", UPDATE_1_0, UPDATE_1_1] {
            assert!(warnings[1].contains(part), "{part} in {warnings:?}");
        }
    }
}
