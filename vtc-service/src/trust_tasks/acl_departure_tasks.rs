//! When a writer departs (**VTI-ACL-074 – 079**, **VTI-VTC-055**):
//! `acl/revoke/0.4` and `0.5` (a removal stating its dependants' disposition),
//! `acl/suspended/list/0.1` and `0.2`, and `acl/suspended/re-establish/0.1`.
//!
//! The 0.5 and 0.2 versions are on AclEntry 0.6, whose suspension may be
//! `removed` (a member's removal, an invitation's withdrawal, an offline
//! removal). The 0.5-era versions are on AclEntry 0.5, which cannot state it:
//! `acl/suspended/list/0.1` omits such a dependant rather than show it under
//! another cause (`acl/_shared/0.6` CONVENTIONS §17). A revocation never
//! suspends `removed`, so `acl/revoke/0.4`'s answer is unaffected.
//!
//! The departure is [`crate::acl::departure`]; the suspended dependants'
//! life after it is [`crate::acl::suspended`]. Authority is the verified
//! signer's live entry, read now ([`super::admin_signer`]), as on every `acl/*`
//! task.
//!
//! `acl/revoke/0.4` is served for `{kind: entry}`. Its `{kind: act}` answers
//! with an AclEntry 0.5, which this community does not render (it serves
//! AclEntry 0.2); narrowing act scope stays `acl/revoke/0.2`.
//!
//! A suspended dependant is disclosed without `entry`: the member is for an
//! AclEntry 0.5, and is optional.

use serde_json::{Value, json};
use trust_tasks_rs::{DeclaredErrorCode, RejectReason, TrustTask};
use vti_specs::acl::revoke::v0_4 as revoke;
use vti_specs::acl::revoke::v0_5 as revoke_v0_5;
use vti_specs::acl::suspended::list::v0_2 as list_v0_2;
use vti_specs::acl::suspended::{list::v0_1 as list, re_establish::v0_1 as re};

use super::helpers::{
    TrustTaskOutcome, app_error_to_reject, extended_code, reject_with, reject_with_code,
    success_response, task_error_to_reject,
};
use super::routing::{Routes, on};
use super::{JoinAuthCtx, admin_signer, parse_spec_payload};
use crate::acl::departure::{Dependant, DependantKind};
use crate::acl::ops;
use crate::acl::suspended::{Reader, SuspendedError, SuspendedQuery};
use crate::server::AppState;

/// Register the tasks of this family.
#[allow(deprecated)] // acl/revoke/0.4 and acl/suspended/list/0.1, superseded, still served
pub(super) fn register(routes: Routes) -> Routes {
    let routes = on!(routes, revoke::Payload => handle_revoke_v0_4);
    let routes = on!(routes, revoke_v0_5::Payload => handle_revoke_v0_5);
    let routes = on!(routes, list::Payload => handle_suspended_list);
    let routes = on!(routes, list_v0_2::Payload => handle_suspended_list_v0_2);
    on!(routes, re::Payload => handle_suspended_reestablish)
}

fn code(
    doc: &TrustTask<Value>,
    c: DeclaredErrorCode,
    message: impl Into<String>,
    details: Option<Value>,
) -> TrustTaskOutcome {
    reject_with_code(doc, extended_code(c.code), message.into(), details)
}

/// `acl/revoke/0.4` `{kind: entry}` — remove the subject's entry, its
/// dependants transferred to the stated adopter where it could write them and
/// suspended otherwise, or all suspended (VTI-ACL-075, VTI-ACL-076).
#[allow(deprecated)] // 0.4, superseded by 0.5, still served
pub(super) async fn handle_revoke_v0_4(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let actor = match admin_signer(state, ctx, &doc).await {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let subject = match parse_spec_payload::<revoke::Payload>(&doc) {
        Ok(p) => p.subject.to_string(),
        Err(reject) => return reject,
    };
    revoke_entry::<revoke::Response>(state, doc, actor, subject, super::ACL_REVOKE_V0_4_TYPE).await
}

/// `acl/revoke/0.5` `{kind: entry}` — 0.4 on AclEntry 0.6. A revocation
/// suspends nothing `removed`, so its answer is 0.4's; it is served so that
/// a client on AclEntry 0.6 has its revoke beside its show and list.
pub(super) async fn handle_revoke_v0_5(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let actor = match admin_signer(state, ctx, &doc).await {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    let subject = match parse_spec_payload::<revoke_v0_5::Payload>(&doc) {
        Ok(p) => p.subject.to_string(),
        Err(reject) => return reject,
    };
    revoke_entry::<revoke_v0_5::Response>(state, doc, actor, subject, super::ACL_REVOKE_V0_5_TYPE)
        .await
}

/// The removal both `acl/revoke` versions serve, answered as `R`. 0.4 and
/// 0.5 declare the same refusal codes.
async fn revoke_entry<R>(
    state: &AppState,
    doc: TrustTask<Value>,
    actor: crate::acl::AdminActor,
    subject: String,
    type_uri: &'static str,
) -> TrustTaskOutcome
where
    R: serde::de::DeserializeOwned + serde::Serialize,
{
    let revocation = &doc.payload["revocation"];
    if revocation["kind"] != "entry" {
        return reject_with(
            &doc,
            RejectReason::MalformedRequest {
                reason: "this community narrows act scope with acl/revoke/0.2; acl/revoke/0.4 \
                         and 0.5 are served for removing an entry (`revocation.kind: entry`)"
                    .into(),
            },
        );
    }
    let compromised = revocation["compromised"].as_bool().unwrap_or(false);
    let disposition = match revocation["disposition"]["kind"].as_str() {
        Some("suspend") => ops::Disposition::Suspend,
        Some("adopt") => match revocation["disposition"]["adopter"].as_str() {
            Some(a) => ops::Disposition::Adopt(a.to_string()),
            None => ops::Disposition::Unstated,
        },
        _ => ops::Disposition::Unstated,
    };
    let adopter = match &disposition {
        ops::Disposition::Adopt(a) => Some(a.clone()),
        _ => None,
    };
    let op = crate::acl::admin_consent::Operation {
        type_uri,
        payload: &doc.payload,
    };
    let removal = ops::Removal {
        disposition,
        compromised,
        codes: ops::RevokeCodes {
            not_present: revoke::error_codes::SUBJECT_NOT_PRESENT.code,
            last_authority: revoke::error_codes::LAST_AUTHORITY_PROTECTED.code,
            disposition_required: Some(revoke::error_codes::DISPOSITION_REQUIRED.code),
            adopter_not_entry: Some(revoke::error_codes::ADOPTER_NOT_ENTRY.code),
        },
    };
    let reason = doc.payload["reason"].as_str();
    match ops::remove_entry(state, &actor.did, &subject, reason, op, removal).await {
        Ok(outcomes) => {
            let mut body = json!({
                "entry": null,
                "dependants": outcomes.iter().map(|o| o.wire()).collect::<Vec<_>>(),
            });
            if let Some(a) = adopter.filter(|_| {
                outcomes
                    .iter()
                    .any(|o| o.outcome == crate::acl::departure::Outcome::Transferred)
            }) {
                body["adopter"] = json!(a);
            }
            match ops::conform::<R>(body) {
                Ok(r) => success_response(&doc, r),
                Err(e) => app_error_to_reject(&doc, &e),
            }
        }
        Err(e) => task_error_to_reject(&doc, &e),
    }
}

fn suspended_refusal(doc: &TrustTask<Value>, e: SuspendedError) -> TrustTaskOutcome {
    match e {
        SuspendedError::CursorMismatch => code(
            doc,
            list::error_codes::CURSOR_MISMATCH,
            "the cursor was minted under other filters",
            None,
        ),
        SuspendedError::NotFound => code(
            doc,
            re::error_codes::NOT_FOUND,
            "no suspended dependant matching this request is within your act scope",
            None,
        ),
        SuspendedError::AdopterIneligible(m) => {
            code(doc, re::error_codes::ADOPTER_INELIGIBLE, m, None)
        }
        SuspendedError::DependantExpired => code(
            doc,
            re::error_codes::DEPENDANT_EXPIRED,
            "the dependant has passed its own expiry; write it anew",
            None,
        ),
        SuspendedError::VersionConflict { expected, current } => code(
            doc,
            re::error_codes::VERSION_CONFLICT,
            format!("expected version {expected}, found {current}"),
            Some(json!({ "expectedVersion": expected, "currentVersion": current })),
        ),
        SuspendedError::App(e) => app_error_to_reject(doc, &e),
    }
}

/// `acl/suspended/list/0.1` (VTI-ACL-078): the suspended dependants the caller
/// could adopt, earliest deadline first — less any suspended `removed` or
/// `authorityRemoved`, which AclEntry 0.5 cannot state (CONVENTIONS §17).
#[allow(deprecated)] // 0.1, superseded by 0.2, still served
pub(super) async fn handle_suspended_list(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let actor = match admin_signer(state, ctx, &doc).await {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    if let Err(reject) = parse_spec_payload::<list::Payload>(&doc) {
        return reject;
    }
    suspended_list::<list::Response>(state, doc, actor, Reader::AclEntry0_5).await
}

/// `acl/suspended/list/0.2` (VTI-ACL-078): every suspended dependant the
/// caller could adopt, each under its own cause (AclEntry 0.6).
pub(super) async fn handle_suspended_list_v0_2(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let actor = match admin_signer(state, ctx, &doc).await {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    if let Err(reject) = parse_spec_payload::<list_v0_2::Payload>(&doc) {
        return reject;
    }
    suspended_list::<list_v0_2::Response>(state, doc, actor, Reader::AclEntry0_6).await
}

async fn suspended_list<R>(
    state: &AppState,
    doc: TrustTask<Value>,
    actor: crate::acl::AdminActor,
    reader: Reader,
) -> TrustTaskOutcome
where
    R: serde::de::DeserializeOwned + serde::Serialize,
{
    let p = &doc.payload;
    let s = |k: &str| p.get(k).and_then(Value::as_str).map(str::to_string);
    let withdraw_before = match s("withdrawBefore") {
        None => None,
        Some(t) => match affinidi_time::parse_rfc3339(&t) {
            Ok(t) => Some(u64::try_from(crate::clock::unix_secs(t)).unwrap_or(0)),
            Err(e) => {
                return reject_with(
                    &doc,
                    RejectReason::MalformedRequest {
                        reason: format!("`withdrawBefore`: {e}"),
                    },
                );
            }
        },
    };
    let q = SuspendedQuery {
        departed: s("departed"),
        kind: s("kind"),
        withdraw_before,
        cursor: s("cursor"),
        limit: p
            .get("limit")
            .and_then(Value::as_u64)
            .and_then(|l| usize::try_from(l).ok()),
    };
    match crate::acl::suspended::list_suspended(state, actor.did(), &q, reader).await {
        Ok(body) => match ops::conform::<R>(body) {
            Ok(r) => success_response(&doc, r),
            Err(e) => app_error_to_reject(&doc, &e),
        },
        Err(e) => suspended_refusal(&doc, e),
    }
}

/// `acl/suspended/re-establish/0.1` (VTI-ACL-077): the signer adopts one
/// suspended dependant, unchanged, when its own entry could write it now.
pub(super) async fn handle_suspended_reestablish(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let actor = match admin_signer(state, ctx, &doc).await {
        Ok(a) => a,
        Err(reject) => return reject,
    };
    if let Err(reject) = parse_spec_payload::<re::Payload>(&doc) {
        return reject;
    }
    let p = &doc.payload;
    let d = &p["dependant"];
    let kind = d["kind"].as_str().and_then(DependantKind::parse);
    let dependant = match kind {
        Some(kind) => Dependant {
            kind,
            subject: d["subject"].as_str().map(str::to_string),
            resource: d["resource"].as_str().map(str::to_string),
        },
        // A kind this community keeps none of (creatorRecord, ownerRecord).
        None => return suspended_refusal(&doc, SuspendedError::NotFound),
    };
    let departed = p["departed"].as_str().unwrap_or_default();
    let expected = p.get("expectedVersion").and_then(Value::as_u64);
    match crate::acl::suspended::reestablish(state, actor.did(), &dependant, departed, expected)
        .await
    {
        Ok(body) => match ops::conform::<re::Response>(body) {
            Ok(r) => success_response(&doc, r),
            Err(e) => app_error_to_reject(&doc, &e),
        },
        Err(e) => suspended_refusal(&doc, e),
    }
}
