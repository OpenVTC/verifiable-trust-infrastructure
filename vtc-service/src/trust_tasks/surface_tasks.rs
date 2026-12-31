//! The community's administration surfaces that had only bearer REST, on the
//! signed-document spine: how the community presents itself to applicants,
//! its credential-schema registry, the vetting reads, the relationship graph's
//! suspend and restore, a join request's vetting facts and the credential
//! query an administrator sends a holder, and the rooms this host stores.
//!
//! | task | authority (the signer's ACL row, read now) |
//! |---|---|
//! | `vtc/community/{branding,requested-attributes,join-discovery}/show/0.1` | any entry |
//! | `vtc/community/{branding,requested-attributes,join-discovery}/update/0.1` | `Admin` |
//! | `vtc/schemas/{register,list,show,delete}/0.1` | `Admin` |
//! | `vtc/schemas/accepts/{register,list,show}/0.2`, `…/delete/0.1` | `Admin` |
//! | `vtc/vetting/vetters/grants/list/0.1` | `Admin` |
//! | `vtc/vetting/auto-grant/{show,update}/0.1` | `Admin` |
//! | `vtc/vetting/revocations/list/0.1` | `Admin` |
//! | `vtc/relationships/{suspend,restore}/0.1` | the edge's issuer, or `Admin` |
//! | `vtc/join-requests/vetting/show/0.1` | `Admin` |
//! | `vtc/join-requests/query/0.1` | `Admin` |
//! | `vtc/rooms/list/0.2` | `Admin` |
//!
//! Each is the question its bearer route asked: `AuthClaims` (any session —
//! which the VTC minted for an administrator only) for the presentation reads,
//! `AdminAuth` for everything else, and for suspend and restore the edge's
//! issuer or an administrator. On a document the edge's issuer is the signer
//! itself, so its proof stands in for the route's `pop` authorization: an edge
//! issued under a pairwise relationship DID is suspended by a document that DID
//! signs.
//!
//! None of them has a bearer route. The branding, requested-attributes,
//! vetter-grant, automatic-grant and withdrawal-notice routes were the last to
//! go, once `vtc-client` and the admin console signed the documents instead.
//!
//! The listings page in memory: every one of these collections is an
//! administrator's view of one community, bounded by what the community holds,
//! so the cursor is the offset of the next item.

use super::routing::{Routes, on};
use serde::Serialize;
use serde_json::{Value, json};
use std::time::SystemTime;
use trust_tasks_rs::{Payload, RejectReason, TrustTask};
use uuid::Uuid;
use vti_specs::vtc::community::{
    branding::{show::v0_1 as branding_show, update::v0_1 as branding_update},
    join_discovery::{show::v0_1 as join_discovery_show, update::v0_1 as join_discovery_update},
    logo::{show::v0_1 as logo_show, update::v0_1 as logo_update},
    requested_attributes::{show::v0_1 as requested_show, update::v0_1 as requested_update},
    theme::{show::v0_1 as theme_show, update::v0_1 as theme_update},
};
use vti_specs::vtc::join_requests::{
    query::v0_1 as join_query, vetting::show::v0_1 as join_vetting_show,
};
use vti_specs::vtc::relationships::{restore::v0_2 as rel_restore, suspend::v0_2 as rel_suspend};
use vti_specs::vtc::rooms::list::v0_2 as rooms_list;
use vti_specs::vtc::schemas::{
    accepts::{
        delete::v0_1 as accepts_delete, list::v0_2 as accepts_list,
        register::v0_2 as accepts_register, show::v0_2 as accepts_show,
    },
    delete::v0_1 as schemas_delete,
    list::v0_1 as schemas_list,
    register::v0_1 as schemas_register,
    show::v0_1 as schemas_show,
};
use vti_specs::vtc::vetting::{
    auto_grant::{show::v0_1 as auto_grant_show, update::v0_1 as auto_grant_update},
    revocations::list::v0_1 as revocations_list,
    vetters::grants::list::v0_1 as grants_list,
};

use super::admin_tasks::member_signer;
use super::helpers::{
    TrustTaskOutcome, app_error_to_reject, extended_code, parse_payload, reject_with,
    reject_with_code, success_response, task_error_to_reject,
};
use super::{JoinAuthCtx, admin_signer, parse_spec_payload};
use crate::error::AppError;
use crate::server::AppState;

#[cfg(test)]
pub(crate) const VETTER_GRANTS_LIST_TYPE: &str = <grants_list::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const THEME_SHOW_TYPE: &str = <theme_show::Payload as Payload>::TYPE_URI;
/// Read by the proof census (`spine_proof_tests`); dispatch keys on the type.
#[cfg(test)]
pub(crate) const LOGO_SHOW_TYPE: &str = <logo_show::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const SCHEMAS_SHOW_TYPE: &str = <schemas_show::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const SCHEMAS_LIST_TYPE: &str = <schemas_list::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const ROOMS_LIST_TYPE: &str = <rooms_list::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const REVOCATIONS_LIST_TYPE: &str = <revocations_list::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const REQUESTED_SHOW_TYPE: &str = <requested_show::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const JOIN_VETTING_SHOW_TYPE: &str = <join_vetting_show::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const JOIN_DISCOVERY_SHOW_TYPE: &str =
    <join_discovery_show::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const BRANDING_SHOW_TYPE: &str = <branding_show::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const AUTO_GRANT_SHOW_TYPE: &str = <auto_grant_show::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const ACCEPTS_SHOW_TYPE: &str = <accepts_show::Payload as Payload>::TYPE_URI;

#[cfg(test)]
pub(crate) const ACCEPTS_LIST_TYPE: &str = <accepts_list::Payload as Payload>::TYPE_URI;

pub(crate) const ACCEPTS_REGISTER_TYPE: &str = <accepts_register::Payload as Payload>::TYPE_URI;
pub(crate) const ACCEPTS_DELETE_TYPE: &str = <accepts_delete::Payload as Payload>::TYPE_URI;

// ─── the codes these tasks declare, as the error-code census witnesses them ─

pub(crate) const THEME_UPDATE_ERR_OUTSIDE_PROFILE: &str =
    theme_update::error_codes::OUTSIDE_PROFILE.code;
pub(crate) const LOGO_UPDATE_ERR_TOO_LARGE: &str = logo_update::error_codes::TOO_LARGE.code;
pub(crate) const LOGO_UPDATE_ERR_NOT_AN_IMAGE: &str = logo_update::error_codes::NOT_AN_IMAGE.code;
pub(crate) const LOGO_UPDATE_ERR_RATE_LIMITED: &str = logo_update::error_codes::RATE_LIMITED.code;
pub(crate) const REQUESTED_ERR_DUPLICATE_TYPE: &str =
    requested_update::error_codes::DUPLICATE_TYPE.code;
pub(crate) const SCHEMAS_REGISTER_ERR_INVALID_CREDENTIAL_SCHEMA: &str =
    schemas_register::error_codes::INVALID_CREDENTIAL_SCHEMA.code;
pub(crate) const SCHEMAS_SHOW_ERR_NOT_FOUND: &str = schemas_show::error_codes::NOT_FOUND.code;
pub(crate) const SCHEMAS_DELETE_ERR_NOT_FOUND: &str = schemas_delete::error_codes::NOT_FOUND.code;
pub(crate) const SCHEMAS_DELETE_ERR_IN_USE: &str = schemas_delete::error_codes::IN_USE.code;
pub(crate) const ACCEPTS_REGISTER_ERR_INVALID_QUERY: &str =
    accepts_register::error_codes::INVALID_QUERY.code;
pub(crate) const ACCEPTS_REGISTER_ERR_UNREGISTERED_TYPE: &str =
    accepts_register::error_codes::UNREGISTERED_TYPE.code;
pub(crate) const ACCEPTS_REGISTER_ERR_UNREGISTERED_STATEMENT_TYPE: &str =
    accepts_register::error_codes::UNREGISTERED_STATEMENT_TYPE.code;
pub(crate) const ACCEPTS_REGISTER_ERR_INVALID_VETTING: &str =
    accepts_register::error_codes::INVALID_VETTING.code;
pub(crate) const ACCEPTS_REGISTER_ERR_NOT_PUBLISHABLE: &str =
    accepts_register::error_codes::NOT_PUBLISHABLE.code;
pub(crate) const ACCEPTS_REGISTER_ERR_UNSUPPORTED_REQUIREMENT: &str =
    accepts_register::error_codes::UNSUPPORTED_REQUIREMENT.code;
pub(crate) const ACCEPTS_SHOW_ERR_NOT_FOUND: &str = accepts_show::error_codes::NOT_FOUND.code;
pub(crate) const ACCEPTS_DELETE_ERR_NOT_FOUND: &str = accepts_delete::error_codes::NOT_FOUND.code;
pub(crate) const SUSPEND_ERR_NOT_FOUND: &str = rel_suspend::error_codes::NOT_FOUND.code;
pub(crate) const SUSPEND_ERR_ALREADY_SUSPENDED: &str =
    rel_suspend::error_codes::ALREADY_SUSPENDED.code;
pub(crate) const SUSPEND_ERR_TERMINAL: &str = rel_suspend::error_codes::TERMINAL.code;
pub(crate) const RESTORE_ERR_NOT_FOUND: &str = rel_restore::error_codes::NOT_FOUND.code;
pub(crate) const RESTORE_ERR_NOT_SUSPENDED: &str = rel_restore::error_codes::NOT_SUSPENDED.code;
pub(crate) const RESTORE_ERR_TERMINAL: &str = rel_restore::error_codes::TERMINAL.code;
pub(crate) const JOIN_VETTING_ERR_NOT_FOUND: &str = join_vetting_show::error_codes::NOT_FOUND.code;
pub(crate) const JOIN_QUERY_ERR_CRITERION_NOT_FOUND: &str =
    join_query::error_codes::CRITERION_NOT_FOUND.code;

/// Register every task this family serves (#2579).
pub(super) fn register(routes: Routes) -> Routes {
    let routes = on!(routes, branding_show::Payload => |state, ctx, doc| handle_branding_show(state, ctx, doc));
    let routes = on!(routes, branding_update::Payload => |state, ctx, doc| handle_branding_update(state, ctx, doc));
    let routes = on!(routes, theme_show::Payload => |state, _, doc| handle_theme_show(state, doc));
    let routes = on!(routes, theme_update::Payload => |state, ctx, doc| handle_theme_update(state, ctx, doc));
    let routes = on!(routes, logo_show::Payload => |state, _, doc| handle_logo_show(state, doc));
    let routes =
        on!(routes, logo_update::Payload => |state, ctx, doc| handle_logo_update(state, ctx, doc));
    let routes = on!(routes, requested_show::Payload => |state, ctx, doc| handle_requested_show(state, ctx, doc));
    let routes = on!(routes, requested_update::Payload => |state, ctx, doc| handle_requested_update(state, ctx, doc));
    let routes = on!(routes, join_discovery_show::Payload => |state, ctx, doc| handle_join_discovery_show(state, ctx, doc));
    let routes = on!(routes, join_discovery_update::Payload => |state, ctx, doc| handle_join_discovery_update(state, ctx, doc));
    let routes = on!(routes, schemas_register::Payload => |state, ctx, doc| handle_schemas_register(state, ctx, doc));
    let routes = on!(routes, schemas_list::Payload => |state, ctx, doc| handle_schemas_list(state, ctx, doc));
    let routes = on!(routes, schemas_show::Payload => |state, ctx, doc| handle_schemas_show(state, ctx, doc));
    let routes = on!(routes, schemas_delete::Payload => |state, ctx, doc| handle_schemas_delete(state, ctx, doc));
    let routes = on!(routes, accepts_register::Payload => |state, ctx, doc| handle_accepts_register(state, ctx, doc));
    let routes = on!(routes, accepts_list::Payload => |state, ctx, doc| handle_accepts_list(state, ctx, doc));
    let routes = on!(routes, accepts_show::Payload => |state, ctx, doc| handle_accepts_show(state, ctx, doc));
    let routes = on!(routes, accepts_delete::Payload => |state, ctx, doc| handle_accepts_delete(state, ctx, doc));
    let routes = on!(routes, grants_list::Payload => |state, ctx, doc| handle_vetter_grants_list(state, ctx, doc));
    let routes = on!(routes, auto_grant_show::Payload => |state, ctx, doc| handle_auto_grant_show(state, ctx, doc));
    let routes = on!(routes, auto_grant_update::Payload => |state, ctx, doc| handle_auto_grant_update(state, ctx, doc));
    let routes = on!(routes, revocations_list::Payload => |state, ctx, doc| handle_revocations_list(state, ctx, doc));
    let routes = on!(routes, rel_suspend::Payload => |state, ctx, doc| handle_edge_lifecycle(state, ctx, doc, EdgeVerb::Suspend));
    let routes = on!(routes, rel_restore::Payload => |state, ctx, doc| handle_edge_lifecycle(state, ctx, doc, EdgeVerb::Restore));
    let routes = on!(routes, join_vetting_show::Payload => |state, ctx, doc| handle_join_vetting_show(state, ctx, doc));
    let routes =
        on!(routes, join_query::Payload => |state, ctx, doc| handle_join_query(state, ctx, doc));
    on!(routes, rooms_list::Payload => |state, ctx, doc| handle_rooms_list(state, ctx, doc))
}

// ─── authority, payloads and pages ───────────────────────────────────────

/// The signer as an administrator of any role, with its payload held to the
/// published schema — the gate on this family's reads. A write asks the
/// capability it needs instead ([`as_capable`]).
async fn as_admin<P>(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: &TrustTask<Value>,
) -> Result<String, TrustTaskOutcome>
where
    P: trust_tasks_rs::validate::ValidatedPayload + serde::de::DeserializeOwned,
{
    let actor = admin_signer(state, ctx, doc).await?;
    parse_spec_payload::<P>(doc)?;
    Ok(actor.did)
}

/// The signer holding `cap` (`vtc-admin-roles.md` §4 "Gates"), with its
/// payload held to the published schema.
async fn as_capable<P>(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: &TrustTask<Value>,
    cap: crate::acl::Capability,
) -> Result<String, TrustTaskOutcome>
where
    P: trust_tasks_rs::validate::ValidatedPayload + serde::de::DeserializeOwned,
{
    let actor = super::capable_signer(state, ctx, doc, cap, None).await?;
    parse_spec_payload::<P>(doc)?;
    Ok(actor.did)
}

/// [`as_capable`], keeping the signer's claims for a consent gate.
async fn as_capable_claims<P>(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: &TrustTask<Value>,
    cap: crate::acl::Capability,
) -> Result<crate::acl::AdminActor, TrustTaskOutcome>
where
    P: trust_tasks_rs::validate::ValidatedPayload + serde::de::DeserializeOwned,
{
    let actor = super::capable_signer(state, ctx, doc, cap, None).await?;
    parse_spec_payload::<P>(doc)?;
    Ok(actor)
}

/// What a criterion states — every requirement the register payload carries —
/// without what the store adds (registrant, time, position, hidden-vetting
/// parameters). Two criteria that state the same are no change, so
/// re-registering one as it stands asks nobody for anything.
fn stated_requirements(c: &crate::schemas::AcceptsCriterion) -> Value {
    json!({
        "admission": c.admission.as_str(),
        "query": c.query,
        "credentialIssuers": c.credential_issuers,
        "invitationRequired": c.invitation_required,
        "description": c.description,
        "vetting": c.vetting,
    })
}

/// The gate on registering, replacing or deleting a join criterion —
/// **VTI-APV-023**: the requester's bound gesture and the consent of the other
/// holders of `vtc.surface.admin`, or, in single-administrator mode
/// (VTI-APV-022), the gesture alone at `Critical`
/// ([`super::acl_tasks::settle_consent_gate`]). The parked action runs this
/// handler again on its N-th approval, against the criteria as they are then
/// (VTI-APV-017); the consent is pinned to the criterion as stored, so a write
/// to it in the meantime voids the action.
async fn settle_criteria_gate(
    state: &AppState,
    actor: &crate::acl::AdminActor,
    doc: &TrustTask<Value>,
    id: &str,
    summary: &str,
) -> Result<(), TrustTaskOutcome> {
    settle_criterion_consent(
        state,
        actor,
        doc,
        crate::acl::admin_consent::Act::ChangeJoinCriteria,
        id,
        summary,
    )
    .await
}

/// [`settle_criteria_gate`] for any act that changes a join criterion —
/// [`Act::ChangeHiddenVetting`](crate::acl::admin_consent::Act::ChangeHiddenVetting)
/// too, which `vtc/vetting/hidden/{publish,withdraw}` settle before they write.
pub(crate) async fn settle_criterion_consent(
    state: &AppState,
    actor: &crate::acl::AdminActor,
    doc: &TrustTask<Value>,
    act: crate::acl::admin_consent::Act,
    id: &str,
    summary: &str,
) -> Result<(), TrustTaskOutcome> {
    super::acl_tasks::settle_consent_gate(state, actor, doc, act, id, summary, summary).await
}

/// Any signer the community holds an entry for, with its payload held to the
/// published schema.
async fn as_member<P>(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: &TrustTask<Value>,
) -> Result<String, TrustTaskOutcome>
where
    P: trust_tasks_rs::validate::ValidatedPayload + serde::de::DeserializeOwned,
{
    let actor = member_signer(state, ctx, doc).await?;
    parse_spec_payload::<P>(doc)?;
    Ok(actor.did)
}

/// The default and largest page, as the listing specifications state them.
const DEFAULT_PAGE: usize = 50;
const MAX_PAGE: usize = 100;

/// One page of `items` from the payload's `cursor` and `limit`, as
/// `{ items, nextCursor? }`. The cursor is the decimal offset of the next item,
/// prefixed so that a cursor from another listing's scheme is refused rather
/// than read as an offset.
fn page<T: Serialize>(doc: &TrustTask<Value>, items: Vec<T>) -> TrustTaskOutcome {
    page_with(doc, items, None)
}

/// [`page`], with an `ext` member on the response.
fn page_with<T: Serialize>(
    doc: &TrustTask<Value>,
    items: Vec<T>,
    ext: Option<Value>,
) -> TrustTaskOutcome {
    let start = match doc.payload.get("cursor").and_then(Value::as_str) {
        None => 0,
        Some(c) => match c.strip_prefix("o").and_then(|n| n.parse::<usize>().ok()) {
            Some(n) if n <= items.len() => n,
            _ => {
                return reject_with(
                    doc,
                    RejectReason::MalformedRequest {
                        reason: "cursor is not one this listing issued".into(),
                    },
                );
            }
        },
    };
    let limit = vti_common::pagination::clamp_limit(
        doc.payload.get("limit").and_then(Value::as_u64),
        DEFAULT_PAGE,
        MAX_PAGE,
    );
    let end = start.saturating_add(limit).min(items.len());
    let next = (end < items.len()).then(|| format!("o{end}"));
    let slice: Vec<&T> = items[start..end].iter().collect();
    let mut body = json!({ "items": slice });
    if let Some(next) = next {
        body["nextCursor"] = Value::String(next);
    }
    if let Some(ext) = ext {
        body["ext"] = ext;
    }
    success_response(doc, body)
}

/// The payload member `field`, parsed as the route parsed its body.
fn member_of<T: serde::de::DeserializeOwned>(
    doc: &TrustTask<Value>,
    field: &str,
) -> Result<T, TrustTaskOutcome> {
    serde_json::from_value(doc.payload.get(field).cloned().unwrap_or(Value::Null)).map_err(|e| {
        reject_with(
            doc,
            RejectReason::MalformedRequest {
                reason: format!("payload.{field}: {e}"),
            },
        )
    })
}

/// The payload's own members without `ext`, for a route type that refuses
/// unknown members.
fn without_ext(doc: &TrustTask<Value>) -> Value {
    let mut v = doc.payload.clone();
    if let Some(map) = v.as_object_mut() {
        map.remove("ext");
    }
    v
}

fn declared(doc: &TrustTask<Value>, code: &str, message: impl Into<String>) -> TrustTaskOutcome {
    reject_with_code(doc, extended_code(code), message, None)
}

/// A declared code carrying `err`'s kind as `details.reason` (`not_found`,
/// `conflict`), the marker `vtc-client` reads a typed error back from.
fn declared_as(doc: &TrustTask<Value>, code: &'static str, err: AppError) -> TrustTaskOutcome {
    task_error_to_reject(doc, &crate::error::TaskError::declared(code, err))
}

// ─── how the community presents itself ───────────────────────────────────

async fn handle_branding_show(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(reject) = as_member::<branding_show::Payload>(state, ctx, &doc).await {
        return reject;
    }
    match crate::community::branding::load_branding(&state.community_ks).await {
        Ok(b) => success_response(&doc, json!({ "branding": b })),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

async fn handle_branding_update(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let actor = match as_capable::<branding_update::Payload>(
        state,
        ctx,
        &doc,
        crate::acl::Capability::SurfaceAdmin,
    )
    .await
    {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let body = doc.payload.get("branding").cloned().unwrap_or(Value::Null);
    match crate::community::ops::branding::update_branding(state, &actor, &body).await {
        Ok(b) => success_response(&doc, json!({ "branding": b })),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

/// `vtc/community/theme/show/0.1`. Answered to anyone, identified or not
/// (show item 1): the sign-in pages draw the theme before the visitor holds an
/// identity, and the stylesheet is what every loaded page shows anyway.
async fn handle_theme_show(state: &AppState, doc: TrustTask<Value>) -> TrustTaskOutcome {
    if let Err(reject) = parse_spec_payload::<theme_show::Payload>(&doc) {
        return reject;
    }
    match crate::community::theme::shown_stylesheet(&state.community_ks).await {
        Ok(Some(t)) => success_response(
            &doc,
            json!({ "stylesheet": t.stylesheet, "updatedAt": crate::clock::rfc3339(t.updated_at) }),
        ),
        Ok(None) => success_response(&doc, json!({ "stylesheet": "" })),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

/// `vtc/community/theme/update/0.1` — administrator standing, as for branding.
async fn handle_theme_update(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use crate::community::ops::theme::{ThemeUpdateError, update_theme};

    let actor = match as_capable::<theme_update::Payload>(
        state,
        ctx,
        &doc,
        crate::acl::Capability::SurfaceAdmin,
    )
    .await
    {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let stylesheet = doc
        .payload
        .get("stylesheet")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let dry_run = doc
        .payload
        .get("dryRun")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    match update_theme(state, &actor, &stylesheet, dry_run).await {
        Ok(u) => {
            let mut body = json!({ "stylesheet": u.stylesheet, "stored": u.stored });
            if let Some(at) = u.updated_at {
                body["updatedAt"] = json!(crate::clock::rfc3339(at));
            }
            success_response(&doc, body)
        }
        Err(ThemeUpdateError::OutsideProfile(v)) => reject_with_code(
            &doc,
            extended_code(THEME_UPDATE_ERR_OUTSIDE_PROFILE),
            v.message.clone(),
            Some(json!({ "line": v.line, "column": v.column, "rule": v.rule })),
        ),
        // Item 2's byte bound arrives here as a validation error, so it is
        // `malformedRequest`, not `outsideProfile`.
        Err(ThemeUpdateError::App(e)) => app_error_to_reject(&doc, &e),
    }
}

/// The absolute URL the community serves its logo at, for a `LogoRef`.
async fn served_logo_url(state: &AppState) -> Option<String> {
    crate::community::logo::logo_url(state.config.read().await.public_url.as_deref())
}

/// `vtc/community/logo/show/0.1` — a public read, answered to an unidentified
/// caller too (item 1): the sign-in pages draw the logo before the visitor has
/// an identity. Answered from the same snapshot the route serves, so `data`
/// is exactly the bytes whose digest is `logo.sha256` (item 3).
async fn handle_logo_show(state: &AppState, doc: TrustTask<Value>) -> TrustTaskOutcome {
    use base64::Engine as _;

    let payload = match parse_spec_payload::<logo_show::Payload>(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let snapshot = state.community_logo.snapshot(&state.community_ks).await;
    let url = served_logo_url(state).await;
    let logo = match snapshot
        .held
        .as_ref()
        .map(|h| crate::community::logo::logo_ref!(logo_show::LogoRef, &h.meta, url))
        .transpose()
    {
        Ok(l) => l,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    let data = match (&snapshot.held, payload.include_data) {
        (Some(held), Some(true)) => {
            let encoded = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&held.bytes);
            match logo_show::ResponseData::try_from(encoded) {
                Ok(d) => Some(d),
                Err(e) => {
                    return app_error_to_reject(
                        &doc,
                        &AppError::Internal(format!("logo/show data: {e}")),
                    );
                }
            }
        }
        _ => None,
    };
    let built: Result<logo_show::Response, _> = logo_show::Response::builder()
        .logo(logo)
        .data(data)
        .updated_at(snapshot.updated_at.map(vta_sdk::tt_time::stamp))
        .try_into();
    match built {
        Ok(response) => success_response(&doc, response),
        Err(e) => app_error_to_reject(
            &doc,
            &AppError::Internal(format!("logo/show response: {e}")),
        ),
    }
}

/// `vtc/community/logo/update/0.1` — administrator standing, as for the theme,
/// checked before `data` is decoded (item 1).
async fn handle_logo_update(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use crate::community::ops::logo::{LogoChange, LogoUpdateError, update_logo};

    let actor = match as_capable::<logo_update::Payload>(
        state,
        ctx,
        &doc,
        crate::acl::Capability::SurfaceAdmin,
    )
    .await
    {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let payload = match parse_spec_payload::<logo_update::Payload>(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    // Exactly one of `image` and `remove: true` (item 6): the schema's
    // `oneOf`, and `remove`'s `const`, already hold this; a `remove: false`
    // that reached here is still never read as anything.
    let change = match &payload {
        logo_update::Payload::Variant0 { image, .. } => LogoChange::Set(image),
        logo_update::Payload::Variant1 { remove: true, .. } => LogoChange::Remove,
        _ => {
            return reject_with_code(
                &doc,
                trust_tasks_rs::TrustTaskCode::Standard(
                    trust_tasks_rs::StandardCode::MalformedRequest,
                ),
                "send exactly one of `image` and `remove: true`",
                None,
            );
        }
    };
    match update_logo(state, &actor, change).await {
        Ok(u) => {
            let url = served_logo_url(state).await;
            let logo = match u
                .logo
                .as_ref()
                .map(|m| crate::community::logo::logo_ref!(logo_update::LogoRef, m, url))
                .transpose()
            {
                Ok(l) => l,
                Err(e) => return app_error_to_reject(&doc, &e),
            };
            let built: Result<logo_update::Response, _> = logo_update::Response::builder()
                .logo(logo)
                .stored(u.stored)
                .updated_at(u.updated_at.map(vta_sdk::tt_time::stamp))
                .try_into();
            match built {
                Ok(response) => success_response(&doc, response),
                Err(e) => app_error_to_reject(
                    &doc,
                    &AppError::Internal(format!("logo/update response: {e}")),
                ),
            }
        }
        Err(LogoUpdateError::TooLarge) => reject_with_code(
            &doc,
            extended_code(LOGO_UPDATE_ERR_TOO_LARGE),
            "the logo is larger than the community stores or decodes; nothing was stored",
            None,
        ),
        Err(LogoUpdateError::NotAnImage) => reject_with_code(
            &doc,
            extended_code(LOGO_UPDATE_ERR_NOT_AN_IMAGE),
            "`data` is not an image of its `mediaType` this community can read; \
             nothing was stored",
            None,
        ),
        Err(LogoUpdateError::RateLimited) => reject_with_code(
            &doc,
            extended_code(LOGO_UPDATE_ERR_RATE_LIMITED),
            "too many logo updates in the last hour; try again later",
            None,
        ),
        Err(LogoUpdateError::App(e)) => app_error_to_reject(&doc, &e),
    }
}

async fn handle_requested_show(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(reject) = as_member::<requested_show::Payload>(state, ctx, &doc).await {
        return reject;
    }
    match crate::community::requested_attributes::load_requested(&state.community_ks).await {
        Ok(r) => success_response(&doc, json!({ "requestedAttributes": r })),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

async fn handle_requested_update(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let actor = match as_capable::<requested_update::Payload>(
        state,
        ctx,
        &doc,
        crate::acl::Capability::SurfaceAdmin,
    )
    .await
    {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let body = doc
        .payload
        .get("requestedAttributes")
        .cloned()
        .unwrap_or(Value::Null);
    // A type asked for twice is the one refusal the specification names.
    if let Some(list) = body.as_array() {
        let mut seen = std::collections::BTreeSet::new();
        for t in list.iter().filter_map(|a| a["type"].as_str()) {
            if !seen.insert(t) {
                return declared(
                    &doc,
                    REQUESTED_ERR_DUPLICATE_TYPE,
                    format!("`{t}` is requested twice"),
                );
            }
        }
    }
    match crate::community::ops::requested_attributes::update_requested_attributes(
        state, &actor, body,
    )
    .await
    {
        Ok(r) => success_response(&doc, json!({ "requestedAttributes": r })),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

async fn handle_join_discovery_show(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(reject) = as_member::<join_discovery_show::Payload>(state, ctx, &doc).await {
        return reject;
    }
    match crate::community::ops::join_discovery::show_join_discovery(state).await {
        Ok(d) => success_response(&doc, json!({ "joinDiscovery": d })),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

async fn handle_join_discovery_update(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let actor = match as_capable::<join_discovery_update::Payload>(
        state,
        ctx,
        &doc,
        crate::acl::Capability::SurfaceAdmin,
    )
    .await
    {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let mut setting = doc
        .payload
        .get("joinDiscovery")
        .cloned()
        .unwrap_or(Value::Null);
    if let Some(map) = setting.as_object_mut() {
        map.remove("ext");
    }
    let setting: crate::community::join_discovery::JoinDiscovery =
        match serde_json::from_value(setting) {
            Ok(s) => s,
            Err(e) => {
                return reject_with(
                    &doc,
                    RejectReason::MalformedRequest {
                        reason: format!("payload.joinDiscovery: {e}"),
                    },
                );
            }
        };
    match crate::community::ops::join_discovery::update_join_discovery(state, &actor, &setting)
        .await
    {
        Ok(d) => success_response(&doc, json!({ "joinDiscovery": d })),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

// ─── the credential-schema registry ──────────────────────────────────────

async fn handle_schemas_register(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let actor =
        match super::capable_signer(state, ctx, &doc, crate::acl::Capability::SurfaceAdmin, None)
            .await
        {
            Ok(a) => a.did,
            Err(reject) => return reject,
        };
    let body = match parse_spec_payload::<schemas_register::Payload>(&doc) {
        Ok(b) => b,
        Err(reject) => return reject,
    };
    if let Some(schema) = &body.credential_schema
        && let Err(e) = jsonschema::validator_for(&Value::Object(schema.0.clone()))
    {
        return declared(
            &doc,
            SCHEMAS_REGISTER_ERR_INVALID_CREDENTIAL_SCHEMA,
            format!("credentialSchema does not compile: {e}"),
        );
    }
    match crate::schemas::ops::register_inner(state, &actor, body).await {
        Ok(entry) => success_response(&doc, json!({ "schema": entry })),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

/// A registry entry as a listing shows it: whether it carries a credential
/// schema, not the schema itself.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct SchemaSummary {
    pub(crate) type_uri: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) dtg_type: Option<String>,
    pub(crate) kind: crate::schemas::SchemaKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) description: Option<String>,
    pub(crate) has_credential_schema: bool,
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub(crate) created_at: SystemTime,
    pub(crate) created_by_did: String,
}

async fn handle_schemas_list(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(reject) = as_admin::<schemas_list::Payload>(state, ctx, &doc).await {
        return reject;
    }
    let kind: Option<crate::schemas::SchemaKind> = match member_of(&doc, "kind") {
        Ok(k) => k,
        Err(reject) => return reject,
    };
    let mut entries = match crate::schemas::list_schemas(&state.schemas_ks).await {
        Ok(e) => e,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    entries.sort_by(|a, b| a.type_uri.cmp(&b.type_uri));
    let items: Vec<SchemaSummary> = entries
        .into_iter()
        .filter(|e| kind.is_none_or(|k| e.kind == k))
        .map(|e| SchemaSummary {
            has_credential_schema: e.credential_schema.is_some(),
            type_uri: e.type_uri,
            dtg_type: e.dtg_type,
            kind: e.kind,
            description: e.description,
            created_at: e.created_at,
            created_by_did: e.created_by_did,
        })
        .collect();
    page(&doc, items)
}

async fn handle_schemas_show(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(reject) = as_admin::<schemas_show::Payload>(state, ctx, &doc).await {
        return reject;
    }
    let type_uri: String = match member_of(&doc, "typeUri") {
        Ok(t) => t,
        Err(reject) => return reject,
    };
    match crate::schemas::get_schema(&state.schemas_ks, type_uri.trim()).await {
        Ok(Some(entry)) => success_response(&doc, json!({ "schema": entry })),
        Ok(None) => declared_as(
            &doc,
            SCHEMAS_SHOW_ERR_NOT_FOUND,
            AppError::NotFound(format!("schema `{type_uri}` not found")),
        ),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

async fn handle_schemas_delete(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let actor = match as_capable::<schemas_delete::Payload>(
        state,
        ctx,
        &doc,
        crate::acl::Capability::SurfaceAdmin,
    )
    .await
    {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let type_uri: String = match member_of(&doc, "typeUri") {
        Ok(t) => t,
        Err(reject) => return reject,
    };
    // A criterion whose query names the type would be left unevaluable.
    let type_uri = type_uri.trim().to_string();
    let criteria = match crate::schemas::list_accepts(&state.schemas_ks).await {
        Ok(c) => c,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    let users: Vec<String> = criteria
        .into_iter()
        .filter(|c| {
            c.dcql()
                .ok()
                .flatten()
                .is_some_and(|q| crate::schemas::accepts::referenced_types(&q).contains(&type_uri))
        })
        .map(|c| c.id)
        .collect();
    if !users.is_empty() {
        return reject_with_code(
            &doc,
            extended_code(SCHEMAS_DELETE_ERR_IN_USE),
            format!(
                "`{type_uri}` is referenced by the Accepts criteria {}; delete or re-register \
                 them first",
                users.join(", ")
            ),
            Some(json!({ "criterionIds": users.iter().take(16).collect::<Vec<_>>() })),
        );
    }
    match crate::schemas::ops::delete_inner(state, &actor, &type_uri).await {
        Ok(id) => success_response(&doc, json!({ "typeUri": id })),
        Err(e @ AppError::NotFound(_)) => declared_as(&doc, SCHEMAS_DELETE_ERR_NOT_FOUND, e),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

async fn handle_accepts_register(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let claims = match as_capable_claims::<accepts_register::Payload>(
        state,
        ctx,
        &doc,
        crate::acl::Capability::SurfaceAdmin,
    )
    .await
    {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let actor = claims.did.clone();
    let body: accepts_register::Payload = match parse_payload(&doc) {
        Ok(b) => b,
        Err(reject) => return reject,
    };
    let criterion = match accepts_criterion_from(body) {
        Ok(c) => c,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    // The refusals the specification orders: the query parses, the types it
    // names are registered, the statement type is registered, the vetting
    // requirements are satisfiable, every requirement is one this community
    // can evaluate, and the manifest can publish the result.
    if let Some(query) = &criterion.query {
        use crate::schemas::accepts::AcceptsQueryError;
        let code =
            match crate::schemas::accepts::validate_accepts_query(&state.schemas_ks, query).await {
                Ok(_) => None,
                Err(e @ AcceptsQueryError::InvalidQuery(_)) => {
                    Some((ACCEPTS_REGISTER_ERR_INVALID_QUERY, e))
                }
                // An uncheckable `trusted_authorities` has no code of its own in
                // register 0.x; it has always been answered as the unregistered-type
                // refusal, and stays so until the specification names one.
                Err(e @ AcceptsQueryError::UnregisteredType(_))
                | Err(e @ AcceptsQueryError::UncheckableTrustedAuthorities(_)) => {
                    Some((ACCEPTS_REGISTER_ERR_UNREGISTERED_TYPE, e))
                }
                // A store failure is not a refusal of the query; `store_accepts`
                // re-runs the check below and propagates it.
                Err(AcceptsQueryError::Store(_)) => None,
            };
        if let Some((code, e)) = code {
            return declared(&doc, code, e.to_string());
        }
    }
    if let Some(vetting) = &criterion.vetting {
        match crate::endorsement_types::storage::type_exists(
            &state.endorsement_types_ks,
            &vetting.statement_type,
        )
        .await
        {
            Ok(true) => {}
            Ok(false) => {
                return declared(
                    &doc,
                    ACCEPTS_REGISTER_ERR_UNREGISTERED_STATEMENT_TYPE,
                    format!(
                        "vetting.statementType `{}` is not a registered endorsement type — \
                         register it with vtc/endorsement-types/register first",
                        vetting.statement_type.as_str()
                    ),
                );
            }
            Err(e) => return app_error_to_reject(&doc, &e),
        }
        use vta_sdk::protocols::vetting::CheckShape as _;
        if let Err(e) = vetting.check_shape() {
            return declared(
                &doc,
                ACCEPTS_REGISTER_ERR_INVALID_VETTING,
                format!("vetting: {e}"),
            );
        }
    }
    if let Some(reason) = unsupported_requirement(state, &criterion) {
        return declared(&doc, ACCEPTS_REGISTER_ERR_UNSUPPORTED_REQUIREMENT, reason);
    }
    let stored = match crate::schemas::get_accepts(&state.schemas_ks, &criterion.id).await {
        Ok(c) => c,
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    // A replacement keeps the hidden vetting of the stored criterion, whose
    // proof carries no statement: only without it does the number bind.
    if stored.as_ref().is_none_or(|c| c.hidden_vetting.is_none())
        && let Some(wanted) = criterion.unmeetable_statements()
    {
        return declared(
            &doc,
            ACCEPTS_REGISTER_ERR_INVALID_VETTING,
            format!(
                "vetting: minStatements asks for {wanted} statements, and one submission carries \
                 at most {} credentials, so nobody could meet it",
                crate::join::MAX_CREDENTIALS_PER_PRESENTATION
            ),
        );
    }
    // VTI-APV-023: a criterion that differs from the one stored under its id —
    // a new one, or any requirement changed — takes the requester's bound
    // gesture and the other `vtc.surface.admin` holders' consent. Last, so a
    // criterion the checks above refuse asks nobody for anything.
    if !criterion.id.is_empty()
        && stored.as_ref().map(stated_requirements) != Some(stated_requirements(&criterion))
    {
        let verb = if stored.is_some() { "Replace" } else { "Add" };
        let summary = format!(
            "{verb} the join criterion {} (admission {}), which decides who may become a \
             member of this community",
            criterion.id,
            criterion.admission.as_str()
        );
        if let Err(refusal) =
            settle_criteria_gate(state, &claims, &doc, &criterion.id, &summary).await
        {
            return refusal;
        }
    }
    match crate::schemas::ops::register_accepts_inner(state, &actor, criterion).await {
        Ok(criterion) => success_response(&doc, json!({ "criterion": criterion.to_wire() })),
        // Every check above passed, so what is left is the manifest refusing it.
        Err(AppError::Validation(m)) => declared(&doc, ACCEPTS_REGISTER_ERR_NOT_PUBLISHABLE, m),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

/// The criterion a `vtc/schemas/accepts/register/0.2` payload states, as the
/// store holds it: every requirement it states, and none it does not. The
/// registrant and time are the handler's to set.
fn accepts_criterion_from(
    body: accepts_register::Payload,
) -> Result<crate::schemas::AcceptsCriterion, AppError> {
    use crate::schemas::{Admission, CredentialIssuers};
    let admission = match body.admission {
        accepts_register::Admission::Automatic => Admission::Automatic,
        accepts_register::Admission::Review => Admission::Review,
        // A mode this build does not know is one it cannot honour; refusing is
        // the only reading that does not change what the criterion says.
        #[allow(unreachable_patterns)]
        other => {
            return Err(AppError::Validation(format!(
                "admission `{other}` is not one this community can decide by"
            )));
        }
    };
    let credential_issuers = match body.credential_issuers {
        None => None,
        Some(accepts_register::CredentialIssuers::Any) => Some(CredentialIssuers::Any),
        Some(accepts_register::CredentialIssuers::Community) => Some(CredentialIssuers::Community),
        Some(accepts_register::CredentialIssuers::Recognised) => {
            Some(CredentialIssuers::Recognised)
        }
        #[allow(unreachable_patterns)]
        Some(other) => {
            return Err(AppError::Validation(format!(
                "credentialIssuers `{other}` is not one this community can evaluate"
            )));
        }
    };
    let vetting = body
        .vetting
        .map(|v| serde_json::to_value(v).and_then(serde_json::from_value))
        .transpose()
        .map_err(|e| AppError::Validation(format!("vetting: {e}")))?;
    let mut criterion = crate::schemas::AcceptsCriterion::new(
        String::from(body.id).trim(),
        admission,
        String::new(),
    );
    criterion.query = body.query.map(|q| Value::Object(q.0));
    criterion.credential_issuers = credential_issuers;
    criterion.invitation_required = body.invitation_required.unwrap_or(false);
    criterion.description = body.description.map(String::from);
    criterion.vetting = vetting;
    Ok(criterion)
}

/// A requirement the criterion states that this community cannot decide a
/// submission against, if it states one. Only `recognised` issuers can be: a
/// community with no trust registry recognises no other community, and a
/// criterion it publishes must be one it can evaluate.
fn unsupported_requirement(
    state: &AppState,
    criterion: &crate::schemas::AcceptsCriterion,
) -> Option<String> {
    (criterion.credential_issuers == Some(crate::schemas::CredentialIssuers::Recognised)
        && state.registry_client.is_none())
    .then(|| {
        "credentialIssuers `recognised` needs a trust registry to recognise other communities \
         by, and this community has none configured — use `community`, or configure the \
         registry first"
            .to_string()
    })
}

async fn handle_accepts_list(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(reject) = as_admin::<accepts_list::Payload>(state, ctx, &doc).await {
        return reject;
    }
    match crate::schemas::list_accepts(&state.schemas_ks).await {
        Ok(mut criteria) => {
            criteria.sort_by(|a, b| a.id.cmp(&b.id));
            page(&doc, criteria.iter().map(|c| c.to_wire()).collect())
        }
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

async fn handle_accepts_show(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(reject) = as_admin::<accepts_show::Payload>(state, ctx, &doc).await {
        return reject;
    }
    let id: String = match member_of(&doc, "id") {
        Ok(i) => i,
        Err(reject) => return reject,
    };
    match crate::schemas::get_accepts(&state.schemas_ks, id.trim()).await {
        Ok(Some(c)) => success_response(&doc, json!({ "criterion": c.to_wire() })),
        Ok(None) => declared_as(
            &doc,
            ACCEPTS_SHOW_ERR_NOT_FOUND,
            AppError::NotFound(format!("accepts criterion `{id}` not found")),
        ),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

async fn handle_accepts_delete(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let claims = match as_capable_claims::<accepts_delete::Payload>(
        state,
        ctx,
        &doc,
        crate::acl::Capability::SurfaceAdmin,
    )
    .await
    {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let actor = claims.did.clone();
    let id: String = match member_of(&doc, "id") {
        Ok(i) => i,
        Err(reject) => return reject,
    };
    // VTI-APV-023: removing a criterion changes who may become a member as
    // surely as adding one does. One that does not exist is refused as such,
    // without asking anyone to approve it.
    match crate::schemas::get_accepts(&state.schemas_ks, id.trim()).await {
        Ok(Some(_)) => {
            let summary = format!(
                "Remove the join criterion {}, which decides who may become a member of this \
                 community",
                id.trim()
            );
            if let Err(refusal) =
                settle_criteria_gate(state, &claims, &doc, id.trim(), &summary).await
            {
                return refusal;
            }
        }
        Ok(None) => {
            return declared_as(
                &doc,
                ACCEPTS_DELETE_ERR_NOT_FOUND,
                AppError::NotFound(format!("accepts criterion `{}` not found", id.trim())),
            );
        }
        Err(e) => return app_error_to_reject(&doc, &e),
    }
    match crate::schemas::ops::delete_accepts_inner(state, &actor, id.trim()).await {
        Ok(id) => success_response(&doc, json!({ "id": id })),
        Err(e @ AppError::NotFound(_)) => declared_as(&doc, ACCEPTS_DELETE_ERR_NOT_FOUND, e),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

// ─── the vetting reads ───────────────────────────────────────────────────

async fn handle_vetter_grants_list(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(reject) = as_admin::<grants_list::Payload>(state, ctx, &doc).await {
        return reject;
    }
    match crate::vetting::vetters::grant_rows(state).await {
        Ok(rows) => page(&doc, rows),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

async fn handle_auto_grant_show(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(reject) = as_admin::<auto_grant_show::Payload>(state, ctx, &doc).await {
        return reject;
    }
    match crate::vetting::auto_grant::status(state).await {
        Ok(s) => success_response(&doc, json!({ "autoGrant": s })),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

async fn handle_auto_grant_update(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let actor = match as_capable::<auto_grant_update::Payload>(
        state,
        ctx,
        &doc,
        crate::acl::Capability::VettingManage,
    )
    .await
    {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let config: vta_sdk::protocols::vetting::AutoGrantConfig =
        match serde_json::from_value(without_ext(&doc)) {
            Ok(c) => c,
            Err(e) => {
                return reject_with(
                    &doc,
                    RejectReason::MalformedRequest {
                        reason: format!("payload: {e}"),
                    },
                );
            }
        };
    match crate::vetting::auto_grant::configure(state, &actor, &config).await {
        Ok(s) => success_response(&doc, json!({ "autoGrant": s })),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

async fn handle_revocations_list(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(reject) = as_admin::<revocations_list::Payload>(state, ctx, &doc).await {
        return reject;
    }
    let wanted: Option<crate::vetting::ops::RevocationReviewState> =
        match member_of(&doc, "reviewState") {
            Ok(w) => w,
            Err(reject) => return reject,
        };
    match crate::vetting::ops::revocation_rows(state).await {
        Ok(rows) => page(
            &doc,
            rows.into_iter()
                .filter(|r| wanted.is_none_or(|w| r.review_state == w))
                .collect(),
        ),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

// ─── the relationship graph's suspend and restore ────────────────────────

#[derive(Clone, Copy)]
enum EdgeVerb {
    Suspend,
    Restore,
}

/// `vtc/relationships/{suspend,restore}/0.1`.
///
/// The edge is loaded first. Its issuer — the signer itself, whatever DID the
/// edge was issued under — acts as issuer; an administrator acts as
/// moderator; anyone else is told `notFound`, as for an edge that does not
/// exist.
async fn handle_edge_lifecycle(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
    verb: EdgeVerb,
) -> TrustTaskOutcome {
    use crate::credentials::lifecycle::LifecycleError;
    use crate::relationships::LifecycleRecordError;
    use crate::relationships::ops::EdgeLifecycleVerb;
    let (not_found, already, terminal, route_verb) = match verb {
        EdgeVerb::Suspend => (
            SUSPEND_ERR_NOT_FOUND,
            SUSPEND_ERR_ALREADY_SUSPENDED,
            SUSPEND_ERR_TERMINAL,
            EdgeLifecycleVerb::Suspend,
        ),
        EdgeVerb::Restore => (
            RESTORE_ERR_NOT_FOUND,
            RESTORE_ERR_NOT_SUSPENDED,
            RESTORE_ERR_TERMINAL,
            EdgeLifecycleVerb::Restore,
        ),
    };
    let Some(signer) = ctx.verified_signer.clone() else {
        return reject_with(&doc, RejectReason::ProofRequired);
    };
    let valid = match verb {
        EdgeVerb::Suspend => parse_spec_payload::<rel_suspend::Payload>(&doc).map(|_| ()),
        EdgeVerb::Restore => parse_spec_payload::<rel_restore::Payload>(&doc).map(|_| ()),
    };
    if let Err(reject) = valid {
        return reject;
    }
    let id: String = match member_of(&doc, "id") {
        Ok(i) => i,
        Err(reject) => return reject,
    };
    let reason: Option<String> = match member_of(&doc, "reason") {
        Ok(r) => r,
        Err(reject) => return reject,
    };
    let missing = |doc: &TrustTask<Value>| {
        declared_as(
            doc,
            not_found,
            AppError::NotFound(format!("VRC {id} not found")),
        )
    };
    let Ok(uuid) = id.parse::<Uuid>() else {
        return missing(&doc);
    };
    let rel = match crate::relationships::get_relationship(&state.relationships_ks, uuid).await {
        Ok(Some(rel)) => rel,
        Ok(None) => return missing(&doc),
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    let (actor, capacity) = if signer == rel.issuer_did {
        (signer, "issuer")
    } else {
        // Suspending or restoring another member's relationship is managing
        // members (vtc-admin-roles.md §4).
        match super::capable_signer(
            state,
            ctx,
            &doc,
            crate::acl::Capability::MembersManage,
            None,
        )
        .await
        {
            Ok(admin) => (admin.did, "admin"),
            Err(_) => return missing(&doc),
        }
    };
    match crate::relationships::ops::record_lifecycle_as(
        state, &actor, capacity, &rel, route_verb, reason,
    )
    .await
    {
        Ok(response) => success_response(&doc, response),
        Err(LifecycleRecordError::Refused(e @ LifecycleError::Terminal { .. })) => {
            declared_as(&doc, terminal, e.into())
        }
        Err(LifecycleRecordError::Refused(e)) => declared_as(&doc, already, e.into()),
        // The row kept changing under the retries: a state conflict, answered
        // as the edge already being where the verb would put it, as before.
        Err(LifecycleRecordError::Other(e @ AppError::Conflict(_))) => {
            declared_as(&doc, already, e)
        }
        Err(LifecycleRecordError::Other(AppError::NotFound(_))) => missing(&doc),
        Err(LifecycleRecordError::Other(e)) => app_error_to_reject(&doc, &e),
    }
}

// ─── the join queue's vetting facts and credential query ─────────────────

async fn handle_join_vetting_show(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    if let Err(reject) = as_admin::<join_vetting_show::Payload>(state, ctx, &doc).await {
        return reject;
    }
    let id: String = match member_of(&doc, "id") {
        Ok(i) => i,
        Err(reject) => return reject,
    };
    let not_found = |doc: &TrustTask<Value>| {
        declared_as(
            doc,
            JOIN_VETTING_ERR_NOT_FOUND,
            AppError::NotFound(format!("join request not found: {id}")),
        )
    };
    let Ok(uuid) = id.parse::<Uuid>() else {
        return not_found(&doc);
    };
    match crate::join::ops::read::vetting_of(state, uuid).await {
        Ok(response) => success_response(&doc, response),
        Err(AppError::NotFound(_)) => not_found(&doc),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

async fn handle_join_query(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    // A write, not a read: it queues a credential query the community signs to
    // a DID the caller names. So it asks the capability that decides join
    // requests, not merely an administrative role.
    if let Err(reject) =
        super::capable_signer(state, ctx, &doc, crate::acl::Capability::JoinDecide, None).await
    {
        return reject;
    }
    let body = match parse_spec_payload::<join_query::Payload>(&doc) {
        Ok(b) => b,
        Err(reject) => return reject,
    };
    match crate::join::ops::present::send_query_inner(state, &body).await {
        Ok(response) => success_response(&doc, response),
        Err(e @ AppError::NotFound(_)) => declared_as(&doc, JOIN_QUERY_ERR_CRITERION_NOT_FOUND, e),
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

// ─── the rooms this host stores ──────────────────────────────────────────

async fn handle_rooms_list(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    // `vtc.rooms.admin`, as every task about hosting rooms is
    // (`data-rooms-files.md` §6.2): a community can hand room hosting to someone
    // who is not a full administrator.
    if let Err(reject) =
        as_capable::<rooms_list::Payload>(state, ctx, &doc, crate::acl::Capability::RoomsAdmin)
            .await
    {
        return reject;
    }
    let lifecycle: Option<String> = match member_of(&doc, "lifecycle") {
        Ok(l) => l,
        Err(reject) => return reject,
    };
    // Keyset-paged in the store (VTI-B157): a page reads the rooms it returns,
    // not every room this host stores decoded and sorted per call.
    let after = match doc.payload.get("cursor").and_then(Value::as_str) {
        None => None,
        Some(c) => match open_rooms_cursor(c) {
            Some(id) => Some(id),
            None => {
                return reject_with(
                    &doc,
                    RejectReason::MalformedRequest {
                        reason: "cursor is not one this listing issued".into(),
                    },
                );
            }
        },
    };
    let limit = vti_common::pagination::clamp_limit(
        doc.payload.get("limit").and_then(Value::as_u64),
        DEFAULT_PAGE,
        MAX_PAGE,
    );
    let now = crate::routes::rooms::now_secs();
    let page = vti_rooms::storage::list_rooms_page(&state.rooms_ks, after.as_deref(), limit, |r| {
        lifecycle
            .as_deref()
            .is_none_or(|l| r.lifecycle(now).as_str() == l)
    })
    .await;
    match page {
        Ok((rooms, next)) => {
            // Whether this community takes room files, so the console can say how to
            // turn them on (a `[rooms.files]` section) rather than show uploads that
            // would be refused — and, when it does, the defaults its configuration
            // sets: what every room is held to unless the rooms policy or an override
            // says otherwise (`data-rooms-files.md` §8.1, Settings ▸ Rooms). Read-only:
            // they are changed in the configuration file.
            let host = state.room_files.host_limits();
            let room_files = if host.files_enabled {
                let mut on = json!({
                    "enabled": true,
                    "defaults": {
                        "room": host.room.capped(host.max_file_bytes),
                        "member": host.member.capped(host.max_file_bytes),
                    },
                    "maxFileBytes": host.max_file_bytes,
                    "orphanGraceHours": host.orphan_grace_secs / 3600,
                });
                if let Some(capacity) = host.storage_capacity_bytes {
                    on["storageCapacityBytes"] = json!(capacity);
                }
                on
            } else {
                json!({ "enabled": false })
            };
            let ext = json!({ "org.openvtc": { "roomFiles": room_files } });
            let items: Vec<_> = rooms
                .into_iter()
                .map(|r| crate::routes::rooms::hosted(r, now))
                .collect();
            let mut body = json!({ "items": items, "ext": ext });
            if let Some(next) = next {
                body["nextCursor"] = Value::String(rooms_cursor(&next));
            }
            success_response(&doc, body)
        }
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

/// The `vtc/rooms/list` cursor naming the room a page resumes after.
fn rooms_cursor(room_id: &str) -> String {
    use base64::Engine;
    format!(
        "k{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(room_id)
    )
}

/// The room id a [`rooms_cursor`] names, or `None` for one this listing did
/// not issue.
fn open_rooms_cursor(cursor: &str) -> Option<String> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(cursor.strip_prefix('k')?)
        .ok()?;
    String::from_utf8(raw).ok().filter(|s| !s.is_empty())
}

#[cfg(test)]
mod rooms_cursor_tests {
    use super::*;

    /// The `vtc/rooms/list` keyset cursor round-trips, and one this listing
    /// did not issue — including the retired offset form — opens to nothing.
    #[test]
    fn a_rooms_cursor_round_trips_and_a_foreign_one_does_not_open() {
        let c = rooms_cursor("room:with/odd chars");
        assert_eq!(
            open_rooms_cursor(&c).as_deref(),
            Some("room:with/odd chars")
        );
        for foreign in ["o50", "k", "k!!!", "", "zabc"] {
            assert!(open_rooms_cursor(foreign).is_none(), "{foreign}");
        }
    }
}
