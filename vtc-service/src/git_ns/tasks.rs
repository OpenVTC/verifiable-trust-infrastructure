//! The `git-ns/*` Trust Task handlers — the dispatch surface over [`super::ops`].
//!
//! Registered on an [`AsyncDispatcher`] keyed on each task's generated
//! payload type, exactly as the `rooms/*` family is: the URI comes from the
//! type, so a task cannot be served under a URI nobody publishes, and
//! [`served_uris`] is the routing table itself rather than a list kept beside
//! it. The dispatcher also enforces each task's declared proof requirement
//! before a handler runs.
//!
//! # Who is acting
//!
//! The actor is the DID the dispatch spine verified the document's proof
//! against — never a payload member. Every task in this family declares the
//! proof REQUIRED, and the spine refuses it without one. That now includes
//! the two reads, `git-ns/view` (every served version) and
//! `git-ns/account/link-status` (0.1, the only version), which once declared
//! it RECOMMENDED ("a read … transport integrity suffices where the
//! transport already authenticates the caller") and fell back to the
//! transport's authenticated sender when there was no proof. Trust-tasks
//! 0.23.1 closed that for `view`'s last RECOMMENDED version, 0.4; `caller`
//! below still carries the fallback for `link-status`, which is unreachable
//! now that the spine enforces the proof itself, but is left in place rather
//! than removed here.

use serde_json::Value;
use vti_specs::git_ns::account::{
    link::v0_1 as link, link_status::v0_1 as link_status, unlink::v0_1 as unlink,
};
// The bridge's own tasks are served at their current versions only, like
// every other task: `vgi-bridge` has sent nothing older than
// `git-ns/bridge/event` 0.6 and `git-ns/bridge/result` 0.2 since v0.31.0.
use trust_tasks_rs::{AsyncDispatcher, RejectReason, StandardCode, TrustTask, TrustTaskCode};
use vti_specs::git_ns::bridge::{event::v0_6 as event, result::v0_2 as result};
use vti_specs::git_ns::drift::resolve::v0_5 as drift_resolve;
use vti_specs::git_ns::namespace::{
    bind::v0_2 as bind, reseat::v0_5 as reseat, unbind::v0_1 as unbind,
};
use vti_specs::git_ns::repo::{
    adopt::v0_4 as adopt, archive::v0_4 as archive, create::v0_5 as create,
    transfer::v0_4 as transfer,
};
use vti_specs::git_ns::right::{
    break_glass::v0_3 as break_glass, grant::v0_5 as grant, ratify::v0_3 as ratify,
    revoke::v0_5 as revoke,
};
use vti_specs::git_ns::roles::reproject::v0_2 as reproject;
use vti_specs::git_ns::view::v0_7 as view;

use super::admin_reads::{
    account_list, activity_list, bridge_job_list, namespace_list, projection_show, repo_list,
    right_issued_by_departed, right_list,
};

use crate::server::AppState;
use crate::trust_tasks::helpers::{
    TrustTaskOutcome, app_error_to_reject, extended_code, reject_with, reject_with_code,
    success_response,
};

use super::ops::{self, OpError};

static GIT_NS: std::sync::LazyLock<AsyncDispatcher<GitNsCtx, TrustTaskOutcome>> =
    std::sync::LazyLock::new(dispatcher);

/// Does this service dispatch `type_uri` as a `git-ns/*` task?
#[must_use]
pub(crate) fn serves(type_uri: &str) -> bool {
    GIT_NS.registered_uris().contains(&type_uri)
}

/// Tasks whose response carries the code a member types at the forge's device
/// flow (`userCode`). The duplicate-execution record keeps no copy of these; a
/// redelivery is answered `204`.
pub(crate) const SECRET_RESPONSES: &[&str] =
    &[<link::Payload as trust_tasks_rs::Payload>::TYPE_URI];

/// Every URI this family serves. Public so `tests/trust_task_manifest.rs`
/// can check the admin console's signed-document types against it.
#[must_use]
pub fn served_uris() -> Vec<&'static str> {
    GIT_NS.registered_uris()
}

/// What a handler needs that is not in the document.
#[derive(Clone)]
pub(crate) struct GitNsCtx {
    pub state: AppState,
    /// The verified signer of the document's proof.
    pub signer: Option<String>,
    /// The transport's authenticated sender. Every task now declares its
    /// proof REQUIRED, so the spine never lets a handler run without one and
    /// no handler needs this to answer for the caller — `caller` below still
    /// reads it as the fallback `view` and `account/link-status` once needed
    /// while either declared the proof merely RECOMMENDED, but that fallback
    /// is unreachable on both now. Kept rather than threaded out in this
    /// change.
    pub sender: Option<String>,
}

pub(crate) async fn dispatch(
    state: &AppState,
    doc: TrustTask<Value>,
    signer: Option<&str>,
    sender: Option<&str>,
) -> TrustTaskOutcome {
    let ctx = GitNsCtx {
        state: state.clone(),
        signer: signer.map(str::to_string),
        sender: sender.map(str::to_string),
    };
    match GIT_NS
        .dispatch_or_reject(doc, ctx, format!("urn:uuid:{}", uuid::Uuid::new_v4()))
        .await
    {
        Ok(outcome) => outcome,
        Err(err_doc) => crate::trust_tasks::helpers::error_response(err_doc),
    }
}

pub(crate) fn dispatcher() -> AsyncDispatcher<GitNsCtx, TrustTaskOutcome> {
    AsyncDispatcher::new()
        .on_async(handle_bind)
        .on_async(handle_unbind)
        .on_async(handle_create)
        .on_async(handle_adopt)
        .on_async(handle_transfer)
        .on_async(handle_archive)
        .on_async(handle_grant)
        .on_async(handle_revoke)
        .on_async(handle_break_glass)
        .on_async(handle_ratify)
        // `git-ns/view/0.7`: the member's view, or with `scope: administrator`
        // the administrator's (`super::admin_reads::read_view`).
        .on_async(handle_view)
        .on_async(handle_namespace_list)
        .on_async(handle_repo_list)
        .on_async(handle_drift_resolve)
        .on_async(handle_reseat)
        .on_async(handle_reproject)
        .on_async(handle_link)
        .on_async(handle_link_status)
        .on_async(handle_unlink)
        .on_async(handle_result)
        // `git-ns/bridge/event/0.6`: serving it — and so listing it in
        // `trust-task-discovery` — is what tells a bridge it may report pull
        // requests (`pullRequestOpened`) here, and that this VTC answers
        // `git-ns:unknownNamespace` only for a namespace it does not have.
        .on_async(handle_event)
        .on_async(handle_right_list)
        .on_async(handle_right_issued_by_departed)
        .on_async(handle_bridge_job_list)
        .on_async(handle_projection_show)
        .on_async(handle_account_list)
        .on_async(handle_activity_list)
        // The versions trust-tasks-tf #1544 superseded, still answered
        // ([`superseded`]).
        .on_async(superseded::handle_create)
        .on_async(superseded::handle_adopt)
        .on_async(superseded::handle_transfer)
        .on_async(superseded::handle_archive)
        .on_async(superseded::handle_grant)
        .on_async(superseded::handle_revoke)
        .on_async(superseded::handle_break_glass)
        .on_async(superseded::handle_ratify)
        .on_async(superseded::handle_drift_resolve)
        .on_async(superseded::handle_reseat)
        .on_async(superseded::handle_namespace_list)
        .on_async(superseded::handle_repo_list)
        .on_async(superseded::handle_right_list)
        .on_async(superseded::handle_right_issued_by_departed)
        .on_async(superseded::handle_bridge_job_list)
        .on_async(superseded::handle_projection_show)
        .on_async(superseded::handle_account_list)
        .on_async(superseded::handle_activity_list)
        .on_async(superseded::handle_view)
}

/// Render an operation's outcome.
fn respond<P, R: serde::Serialize>(doc: &TrustTask<P>, r: Result<R, OpError>) -> TrustTaskOutcome {
    match r {
        Ok(body) => success_response(doc, body),
        Err(OpError::Declared { code, message }) => {
            reject_with_code(doc, extended_code(code), message, None)
        }
        Err(OpError::PermissionDenied(reason)) => {
            reject_with(doc, RejectReason::PermissionDenied { reason })
        }
        Err(OpError::Malformed(reason)) => {
            reject_with(doc, RejectReason::MalformedRequest { reason })
        }
        Err(OpError::StepUpRequired { message, request }) => reject_with_code(
            doc,
            TrustTaskCode::Standard(StandardCode::PermissionDenied),
            message,
            Some(crate::acl::bound_step_up::refusal_details(&request)),
        ),
        Err(OpError::Unavailable(message)) => reject_with_code(
            doc,
            TrustTaskCode::Standard(StandardCode::Unavailable),
            message,
            None,
        ),
        Err(OpError::UnsupportedVersion(message)) => reject_with_code(
            doc,
            TrustTaskCode::Standard(StandardCode::UnsupportedVersion),
            message,
            None,
        ),
        Err(OpError::Internal(e)) => app_error_to_reject(doc, &e),
    }
}

/// The verified signer, for a task whose proof is REQUIRED. The spine has
/// already refused a document without one; this is the belt to that brace,
/// kept because an absent signer must never become an empty actor.
fn signer<P>(doc: &TrustTask<P>, ctx: &GitNsCtx) -> Result<String, TrustTaskOutcome> {
    ctx.signer
        .clone()
        .ok_or_else(|| reject_with(doc, RejectReason::ProofRequired))
}

/// The caller, for a task whose proof is RECOMMENDED rather than REQUIRED —
/// used only by `handle_link_status` now that `handle_view*` call [`signer`]
/// directly. No task this dispatcher serves is actually RECOMMENDED any
/// more (trust-tasks 0.23.1 closed `view`'s last one, 0.4; `link-status` 0.1
/// requires it too), so the `ctx.sender` fallback below never fires: the
/// spine already refused an unsigned document before a handler runs. Left in
/// place rather than folded into [`signer`], since removing it is
/// `link-status`'s own cleanup, not this one's.
fn caller<P>(doc: &TrustTask<P>, ctx: &GitNsCtx) -> Result<String, TrustTaskOutcome> {
    ctx.signer
        .clone()
        .or_else(|| ctx.sender.clone())
        .ok_or_else(|| {
            reject_with(
                doc,
                RejectReason::PermissionDenied {
                    reason:
                        "nobody identified: sign the document, or send it over a transport that \
                         authenticates you"
                            .into(),
                },
            )
        })
}

/// The DID a member-facing task acts as.
///
/// Usually the signer. The exception is a **console signing key** (#1684,
/// #1692): a `did:key` the admin console enrolled as a credential of the
/// operator's admin DID. A signer with no ACL row of its own and a live
/// delegation acts as the delegating admin DID — whose ACL row and whose git
/// rights are then read, at execution time, exactly as for a signer who used
/// their own key. The same resolution, and the same rule, as the admin verbs'
/// `admin_signer`: the fall-through is only for a signer with *no row at
/// all*, so a delegation can never route around a row that refuses; a revoked
/// or expired delegation resolves to the signer itself, who holds nothing. A
/// delegation carries no role and no right of its own (VTI-OPS-050: it is not
/// self-promotion).
///
/// Never applied to `git-ns/bridge/*`: a bridge is identified by its own DID
/// and nothing else.
async fn acting_as(state: &AppState, signer: &str) -> Result<String, OpError> {
    let actor = acting_as_unchecked(state, signer).await?;
    // A subject whose reduction is cooling off holds no git right
    // (`vtc-action-list.md` §8.2): every git-ns operation it signs is refused,
    // naming the action and when it lands. Its rights are kept, untouched, for
    // a cancelled reduction to restore.
    if let Some(s) = crate::acl::storage::get_suspension(&state.acl_ks, &actor).await? {
        return Err(OpError::PermissionDenied(s.message(&actor)));
    }
    Ok(actor)
}

async fn acting_as_unchecked(state: &AppState, signer: &str) -> Result<String, OpError> {
    if crate::acl::get_acl_entry(&state.acl_ks, signer)
        .await?
        .is_some()
    {
        return Ok(signer.to_string());
    }
    match crate::acl::console_key::resolve_delegated_admin(&state.console_keys_ks, signer).await? {
        Some(delegation) => {
            crate::acl::console_key::touch_last_used(&state.console_keys_ks, &delegation).await;
            tracing::info!(
                console_did = %signer,
                admin_did = %delegation.admin_did,
                "authorizing a git-ns document under a console-key delegation"
            );
            Ok(delegation.admin_did)
        }
        None => Ok(signer.to_string()),
    }
}

/// The member a **member-portal sign-in key** reads `type_uri` as, else
/// [`acting_as`]: `(actor, delegated)`.
///
/// A portal sign-in under `auth/oob/grant/0.3` lets the browser's key sign the
/// families in `PORTAL_SIGNING_SCOPE` as the member for that session (consumer
/// item 4, `member_portal::delegation`). Only the member's reads call this —
/// `view/0.4` and `account/link-status` — so whatever the scope names, no
/// git-ns change is authorized by a portal key: each confers, withdraws or
/// changes authority, or binds an account the forge then relies on as the
/// member's, which item 6 excludes. Those take the member's own signature,
/// through their wallet. The member's standing is read at execution time
/// (item 5), and a cooling-off suspension refuses the read as it refuses a
/// change.
async fn reader_as<P>(
    state: &AppState,
    signer: &str,
    doc: &TrustTask<P>,
) -> Result<(String, bool), OpError> {
    let delegated = crate::member_portal::delegation::accept(
        state,
        signer,
        &doc.type_uri.to_string(),
        &doc.id.to_string(),
    )
    .await?;
    let Some(member) = delegated else {
        return Ok((acting_as(state, signer).await?, false));
    };
    if let Some(s) = crate::acl::storage::get_suspension(&state.acl_ks, &member).await? {
        return Err(OpError::PermissionDenied(s.message(&member)));
    }
    Ok((member, true))
}

macro_rules! signed_handler {
    ($name:ident, $payload:ty, $op:path) => {
        pub(crate) async fn $name(doc: TrustTask<$payload>, ctx: GitNsCtx) -> TrustTaskOutcome {
            let signer = match signer(&doc, &ctx) {
                Ok(a) => a,
                Err(r) => return r,
            };
            let actor = match acting_as(&ctx.state, &signer).await {
                Ok(a) => a,
                Err(e) => return respond::<_, ()>(&doc, Err(e)),
            };
            let r = $op(&ctx.state, &actor, doc.payload.clone()).await;
            respond(&doc, r)
        }
    };
}

/// As [`signed_handler`], for the bridge's tasks: the signer is the actor,
/// with no delegation — only the namespace's own bridge DID is accepted.
macro_rules! bridge_handler {
    ($name:ident, $payload:ty, $op:path) => {
        pub(crate) async fn $name(doc: TrustTask<$payload>, ctx: GitNsCtx) -> TrustTaskOutcome {
            let actor = match signer(&doc, &ctx) {
                Ok(a) => a,
                Err(r) => return r,
            };
            let r = $op(&ctx.state, &actor, doc.payload.clone()).await;
            respond(&doc, r)
        }
    };
}

signed_handler!(handle_bind, bind::Payload, ops::bind);
signed_handler!(handle_unbind, unbind::Payload, ops::unbind);
signed_handler!(handle_create, create::Payload, ops::repo_create);
signed_handler!(handle_adopt, adopt::Payload, ops::repo_adopt);
signed_handler!(handle_transfer, transfer::Payload, ops::repo_transfer);
signed_handler!(handle_archive, archive::Payload, ops::repo_archive);
signed_handler!(handle_grant, grant::Payload, ops::right_grant);
signed_handler!(handle_revoke, revoke::Payload, ops::right_revoke);
signed_handler!(
    handle_break_glass,
    break_glass::Payload,
    super::break_glass::right_break_glass
);
signed_handler!(
    handle_ratify,
    ratify::Payload,
    super::break_glass::right_ratify
);
signed_handler!(handle_link, link::Payload, ops::account_link);
signed_handler!(handle_unlink, unlink::Payload, ops::account_unlink);
bridge_handler!(handle_result, result::Payload, super::bridge::handle_result);
signed_handler!(
    handle_drift_resolve,
    drift_resolve::Payload,
    super::drift::drift_resolve
);
// `git-ns/namespace/reseat/0.5`, and 0.4 through [`superseded`] (0.1 and
// 0.2 queued a namespace-level forge projection that no longer exists).
signed_handler!(handle_reseat, reseat::Payload, ops::namespace_reseat);
// The administrator's reads (`super::admin_reads`). Each refuses an unsigned
// document in `signer`, because this build's registry cannot yet tell the
// spine their proof is REQUIRED; a console key acts as the admin DID that
// delegated it, exactly as for the family's changes.
signed_handler!(
    handle_namespace_list,
    namespace_list::Payload,
    super::admin_reads::namespace_list
);
signed_handler!(
    handle_repo_list,
    repo_list::Payload,
    super::admin_reads::repo_list
);
signed_handler!(
    handle_right_list,
    right_list::Payload,
    super::admin_reads::right_list
);
signed_handler!(
    handle_right_issued_by_departed,
    right_issued_by_departed::Payload,
    super::admin_reads::right_issued_by_departed
);
signed_handler!(
    handle_bridge_job_list,
    bridge_job_list::Payload,
    super::admin_reads::bridge_job_list
);
signed_handler!(
    handle_projection_show,
    projection_show::Payload,
    super::admin_reads::projection_show
);
signed_handler!(
    handle_account_list,
    account_list::Payload,
    super::admin_reads::account_list
);
signed_handler!(
    handle_activity_list,
    activity_list::Payload,
    super::admin_reads::activity_list
);
signed_handler!(
    handle_reproject,
    reproject::Payload,
    super::reproject::roles_reproject
);

/// As [`bridge_handler`], passing the document's `issuedAt` too: it orders
/// role-map reports (`git-ns/bridge/event/0.3`, request step 5.2). The spine
/// refuses a document without one before any handler runs.
macro_rules! event_handler {
    ($name:ident, $payload:ty, $op:path) => {
        pub(crate) async fn $name(doc: TrustTask<$payload>, ctx: GitNsCtx) -> TrustTaskOutcome {
            let actor = match signer(&doc, &ctx) {
                Ok(a) => a,
                Err(r) => return r,
            };
            let r = match doc
                .issued_at
                .as_ref()
                .map(|t| chrono::DateTime::<chrono::Utc>::from(t.system_time()))
            {
                Some(at) => $op(&ctx.state, &actor, at, doc.payload.clone()).await,
                None => Err(OpError::Malformed(
                    "a bridge event carries `issuedAt`".into(),
                )),
            };
            respond(&doc, r)
        }
    };
}
event_handler!(handle_event, event::Payload, super::bridge::handle_event);

/// `git-ns/view/0.7` — any member, what they may see; with `scope:
/// administrator`, everything in the namespaces they administer
/// ([`super::admin_reads::read_view`]).
///
/// A member-portal sign-in key reads as the member it signs for (grant 0.2
/// consumer item 5: the portal is the member's surface), so it is given the
/// member's view only — never what a community administrator sees beyond it,
/// and never `scope: administrator`.
pub(crate) async fn handle_view(doc: TrustTask<view::Payload>, ctx: GitNsCtx) -> TrustTaskOutcome {
    let who = match signer(&doc, &ctx) {
        Ok(w) => w,
        Err(r) => return r,
    };
    let r = async {
        let (who, delegated) = reader_as(&ctx.state, &who, &doc).await?;
        super::admin_reads::read_view(&ctx.state, &who, delegated, doc.payload.clone()).await
    }
    .await;
    respond(&doc, r)
}

/// `git-ns/account/link-status/0.1` — the member who began the link.
pub(crate) async fn handle_link_status(
    doc: TrustTask<link_status::Payload>,
    ctx: GitNsCtx,
) -> TrustTaskOutcome {
    let who = match caller(&doc, &ctx) {
        Ok(w) => w,
        Err(r) => return r,
    };
    let r = match reader_as(&ctx.state, &who, &doc).await {
        Ok((who, _)) => ops::account_link_status(&ctx.state, &who, doc.payload.clone()).await,
        Err(e) => Err(e),
    };
    respond(&doc, r)
}

/// The versions trust-tasks-tf #1544 superseded, still answered.
///
/// `git-ns/_shared/0.7` raised `Did` from 2,048 to 4,096 characters, so a DID
/// that is an ML-DSA-65 or -87 `did:key` (up to 3,552) fits, and every task
/// whose wire reaches it has a new version. The operations take and answer the
/// current version only. A request at a superseded version is read as the
/// current one: each superseded schema is narrower (a longer DID is refused at
/// the older version by its own generated type before a handler runs), except
/// the seven new versions that add a bound to an unbounded `cursor` or array
/// and so do not `extends` — there a request outside the new bound is
/// `malformedRequest`. The answer is given back at the version asked, and one
/// that version cannot carry (a DID over 2,048 characters in a listing or a
/// record) is refused `unsupportedVersion`, naming the version that can —
/// never an answer its schema does not admit (as `keys/sign-document` 0.4
/// refuses an ML-DSA-87 signer, #3247).
///
/// A step-up bound to one of these operations is bound to the current
/// version's Type URI and the request's payload read as the current version:
/// the operation knows one version, so the resend at the older version
/// redeems the same binding.
mod superseded {
    // Every module named here is deprecated (superseded by the version the
    // operations take). They stay pinned and served for callers that have not
    // moved yet, so this module, which holds nothing else, allows it.
    #![allow(deprecated)]

    use serde::Serialize;
    use serde::de::DeserializeOwned;
    use trust_tasks_rs::TrustTask;
    use vti_specs::git_ns::account::list::v0_2 as account_list;
    use vti_specs::git_ns::activity::list::v0_3 as activity_list;
    use vti_specs::git_ns::bridge::job::list::v0_4 as bridge_job_list;
    use vti_specs::git_ns::drift::resolve::v0_4 as drift_resolve;
    use vti_specs::git_ns::namespace::{list::v0_2 as namespace_list, reseat::v0_4 as reseat};
    use vti_specs::git_ns::projection::show::v0_3 as projection_show;
    use vti_specs::git_ns::repo::{
        adopt::v0_3 as adopt, archive::v0_3 as archive, create::v0_4 as create,
        list::v0_2 as repo_list, transfer::v0_3 as transfer,
    };
    use vti_specs::git_ns::right::{
        break_glass::v0_2 as break_glass, grant::v0_4 as grant,
        issued_by_departed::v0_3 as right_issued_by_departed, list::v0_3 as right_list,
        ratify::v0_2 as ratify, revoke::v0_4 as revoke,
    };
    use vti_specs::git_ns::view::v0_6 as view;

    use super::{GitNsCtx, OpError, acting_as, reader_as, respond, signer};
    use crate::trust_tasks::helpers::TrustTaskOutcome;

    /// A superseded version's request, read as the current version's.
    pub(super) fn forward<O: Serialize, N: DeserializeOwned>(old: &O) -> Result<N, OpError> {
        let v = serde_json::to_value(old).map_err(|e| OpError::Malformed(e.to_string()))?;
        serde_json::from_value(v).map_err(|e| {
            OpError::Malformed(format!(
                "the request does not fit the current version of this task, which bounds what \
                 the older one left open: {e}"
            ))
        })
    }

    /// The current version's answer, given back at the version asked — or
    /// `unsupportedVersion` naming `current`, when the older schema cannot
    /// carry it.
    pub(super) fn backward<N: Serialize, O: DeserializeOwned>(
        new: N,
        current: &str,
    ) -> Result<O, OpError> {
        let v = serde_json::to_value(new)
            .map_err(|e| OpError::Internal(vti_common::error::AppError::from(e)))?;
        serde_json::from_value(v).map_err(|e| {
            OpError::UnsupportedVersion(format!(
                "the answer names what this version cannot carry, such as a DID longer than \
                 2,048 characters ({e}); ask {current}, whose DIDs admit 4,096"
            ))
        })
    }

    /// As `super::signed_handler`, for a superseded version `$old` of a task
    /// whose operation takes the current version `$new`.
    macro_rules! superseded_handler {
        ($name:ident, $old:ident, $new:path, $op:path) => {
            pub(crate) async fn $name(
                doc: TrustTask<$old::Payload>,
                ctx: GitNsCtx,
            ) -> TrustTaskOutcome {
                use $new as new;
                let signer = match signer(&doc, &ctx) {
                    Ok(a) => a,
                    Err(r) => return r,
                };
                let r = async {
                    let actor = acting_as(&ctx.state, &signer).await?;
                    let p: new::Payload = forward(&doc.payload)?;
                    let out = $op(&ctx.state, &actor, p).await?;
                    backward::<_, $old::Response>(
                        out,
                        <new::Payload as trust_tasks_rs::Payload>::TYPE_URI,
                    )
                }
                .await;
                respond(&doc, r)
            }
        };
    }

    superseded_handler!(
        handle_create,
        create,
        vti_specs::git_ns::repo::create::v0_5,
        crate::git_ns::ops::repo_create
    );
    superseded_handler!(
        handle_adopt,
        adopt,
        vti_specs::git_ns::repo::adopt::v0_4,
        crate::git_ns::ops::repo_adopt
    );
    superseded_handler!(
        handle_transfer,
        transfer,
        vti_specs::git_ns::repo::transfer::v0_4,
        crate::git_ns::ops::repo_transfer
    );
    superseded_handler!(
        handle_archive,
        archive,
        vti_specs::git_ns::repo::archive::v0_4,
        crate::git_ns::ops::repo_archive
    );
    superseded_handler!(
        handle_grant,
        grant,
        vti_specs::git_ns::right::grant::v0_5,
        crate::git_ns::ops::right_grant
    );
    superseded_handler!(
        handle_revoke,
        revoke,
        vti_specs::git_ns::right::revoke::v0_5,
        crate::git_ns::ops::right_revoke
    );
    superseded_handler!(
        handle_break_glass,
        break_glass,
        vti_specs::git_ns::right::break_glass::v0_3,
        crate::git_ns::break_glass::right_break_glass
    );
    superseded_handler!(
        handle_ratify,
        ratify,
        vti_specs::git_ns::right::ratify::v0_3,
        crate::git_ns::break_glass::right_ratify
    );
    superseded_handler!(
        handle_drift_resolve,
        drift_resolve,
        vti_specs::git_ns::drift::resolve::v0_5,
        crate::git_ns::drift::drift_resolve
    );
    superseded_handler!(
        handle_reseat,
        reseat,
        vti_specs::git_ns::namespace::reseat::v0_5,
        crate::git_ns::ops::namespace_reseat
    );
    superseded_handler!(
        handle_namespace_list,
        namespace_list,
        vti_specs::git_ns::namespace::list::v0_3,
        crate::git_ns::admin_reads::namespace_list
    );
    superseded_handler!(
        handle_repo_list,
        repo_list,
        vti_specs::git_ns::repo::list::v0_3,
        crate::git_ns::admin_reads::repo_list
    );
    superseded_handler!(
        handle_right_list,
        right_list,
        vti_specs::git_ns::right::list::v0_4,
        crate::git_ns::admin_reads::right_list
    );
    superseded_handler!(
        handle_right_issued_by_departed,
        right_issued_by_departed,
        vti_specs::git_ns::right::issued_by_departed::v0_4,
        crate::git_ns::admin_reads::right_issued_by_departed
    );
    superseded_handler!(
        handle_bridge_job_list,
        bridge_job_list,
        vti_specs::git_ns::bridge::job::list::v0_5,
        crate::git_ns::admin_reads::bridge_job_list
    );
    superseded_handler!(
        handle_projection_show,
        projection_show,
        vti_specs::git_ns::projection::show::v0_4,
        crate::git_ns::admin_reads::projection_show
    );
    superseded_handler!(
        handle_account_list,
        account_list,
        vti_specs::git_ns::account::list::v0_3,
        crate::git_ns::admin_reads::account_list
    );
    superseded_handler!(
        handle_activity_list,
        activity_list,
        vti_specs::git_ns::activity::list::v0_4,
        crate::git_ns::admin_reads::activity_list
    );

    /// `git-ns/view/0.6`, as `super::handle_view` answers 0.7.
    pub(crate) async fn handle_view(
        doc: TrustTask<view::Payload>,
        ctx: GitNsCtx,
    ) -> TrustTaskOutcome {
        use vti_specs::git_ns::view::v0_7 as new;
        let who = match signer(&doc, &ctx) {
            Ok(w) => w,
            Err(r) => return r,
        };
        let r = async {
            let (who, delegated) = reader_as(&ctx.state, &who, &doc).await?;
            let p: new::Payload = forward(&doc.payload)?;
            let out = crate::git_ns::admin_reads::read_view(&ctx.state, &who, delegated, p).await?;
            backward::<_, view::Response>(out, <new::Payload as trust_tasks_rs::Payload>::TYPE_URI)
        }
        .await;
        respond(&doc, r)
    }
}
