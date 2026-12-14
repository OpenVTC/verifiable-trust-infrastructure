//! `auth/signing-key/enroll/0.2` and `/0.3`, `auth/signing-key/list/0.1` and
//! `/0.2`, and `auth/signing-key/revoke/0.1` — the administration console's
//! signing keys, as delegations of an identity ([`crate::acl::console_key`]).
//!
//! The later versions (over `auth/_shared/0.4`, trust-tasks-tf #1552) admit an
//! `identityDid` of up to 4,096 characters — a post-quantum `did:key` — where
//! their predecessors stop at 2,048; each version is read and answered under
//! its own bounds, and an enrolment's `authorization` may be
//! `auth/signing-key/authorize/0.1` or `/0.2`.
//!
//! These replace `/v1/admin/console-keys`. The console can now enrol a key
//! with nothing but the key and a passkey: the enrolment is a document the new
//! key signs (proof of possession), and control of the identity it names is a
//! passkey gesture by that identity bound to that one document.
//!
//! # Enrolment, against `auth/signing-key/enroll/0.2`
//!
//! 0.1 is no longer served; every 0.1 payload is a valid 0.2 payload (0.2 adds
//! the identity's own `authorization` and `replaces`).
//!
//! | item | here |
//! |---|---|
//! | 1 | `signingKeyDid` is the document's `issuer` and verified signer, or `keyNotIssuer` |
//! | 2 | the key rules (`selfDelegation`, `keyHoldsStanding`, `alreadyEnrolled`, `keyRevoked`, `expiryInPast`) first, before anything about the identity |
//! | 3, 4 | nothing is written without a passkey gesture of `identityDid` bound by [`crate::acl::bound_step_up::operation_digest`] to the type and the **whole** payload, recomputed over the document as received |
//! | 5 | the gesture is asked for inline, of the requester, over every registered console passkey — the same answer whoever `identityDid` is — and nothing reaches the identity's devices; standing is checked after the gesture |
//! | 6 | every delegation expires, at most [`console_key::MAX_LIFETIME_DAYS`] away |
//! | 7 | `console` scope; the spine refuses any approval signed by a delegated key |
//! | 8 | at most [`console_key::MAX_ACTIVE_PER_IDENTITY`] active per identity (`tooManyKeys`), and attempts are rate-limited per identity, per key and overall (`unavailable` with `retryAfter`) |
//! | 9 | the re-check of the key rules and the write are one critical section ([`console_key::DELEGATION_LOCK`]) |
//! | 10, 11 | a delegated document is authorized by the identity's ACL row read at execution ([`super::admin_signer`]), and a key with a row of its own is answered by that row alone |
//! | 12 | audited against the identity, naming the key |
//!
//! The standing a delegation borrows is an administrator's ACL row: a
//! delegated document is only ever authorized through [`super::admin_signer`].
//!
//! # List and revoke
//!
//! The signer resolves to an identity — its own live ACL row, or the identity
//! an active delegation names — and lists that identity's delegations only.
//! A revocation is accepted from the owning identity, from the delegated key
//! itself (a console revoking its own key on sign-out), or from an
//! unrestricted administrator for incident response; anyone else is told
//! `notFound`, as for a key never enrolled.

use super::routing::{Routes, on};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use trust_tasks_rs::validate::ValidatedPayload;
use trust_tasks_rs::{Payload, RejectReason, StandardCode, TrustTask, TrustTaskCode};
use vtc_audit::{AdminConsoleKeyData, AuditEvent};
use vti_specs::auth::signing_key::{
    authorize::v0_2 as authorize, enroll::v0_3 as enroll, list::v0_2 as list,
    revoke::v0_1 as revoke,
};
// Superseded by the versions above and still served (authorize: still
// accepted inside an enrolment), each under its own bounds.
#[allow(deprecated)]
use vti_specs::auth::signing_key::{
    authorize::v0_1 as authorize_v1, enroll::v0_2 as enroll_v2, list::v0_1 as list_v1,
};

use super::helpers::{
    TrustTaskOutcome, app_error_to_reject, extended_code, reject_with, reject_with_code,
    success_response,
};
use super::{JoinAuthCtx, parse_spec_payload};
use crate::acl::bound_step_up;
use crate::acl::console_key::{self, ConsoleKeyDelegation, EnrolError};
use crate::error::AppError;
use crate::server::AppState;

/// Never dispatched: carried inside an enrolment as its `authorization`.
pub(crate) const AUTHORIZE_TYPE: &str = <authorize::Payload as Payload>::TYPE_URI;
/// `authorize/0.1`, still accepted as an enrolment's `authorization`.
#[allow(deprecated)] // 0.1 is superseded by 0.2 and still accepted.
pub(crate) const AUTHORIZE_V0_1_TYPE: &str = <authorize_v1::Payload as Payload>::TYPE_URI;

pub(crate) const ENROLL_ERR_KEY_NOT_ISSUER: &str = enroll::error_codes::KEY_NOT_ISSUER.code;
pub(crate) const ENROLL_ERR_SELF_DELEGATION: &str = enroll::error_codes::SELF_DELEGATION.code;
pub(crate) const ENROLL_ERR_KEY_HOLDS_STANDING: &str = enroll::error_codes::KEY_HOLDS_STANDING.code;
pub(crate) const ENROLL_ERR_ALREADY_ENROLLED: &str = enroll::error_codes::ALREADY_ENROLLED.code;
pub(crate) const ENROLL_ERR_KEY_REVOKED: &str = enroll::error_codes::KEY_REVOKED.code;
pub(crate) const ENROLL_ERR_EXPIRY_IN_PAST: &str = enroll::error_codes::EXPIRY_IN_PAST.code;
pub(crate) const ENROLL_ERR_TOO_MANY_KEYS: &str = enroll::error_codes::TOO_MANY_KEYS.code;
pub(crate) const ENROLL_ERR_AUTHORIZATION_INVALID: &str =
    enroll::error_codes::AUTHORIZATION_INVALID.code;
pub(crate) const ENROLL_ERR_REPLACE_NOT_FOUND: &str = enroll::error_codes::REPLACE_NOT_FOUND.code;

/// The most active keys `tooManyKeys` lists (`details.activeKeys`, 0.2).
const MAX_LISTED_ACTIVE_KEYS: usize = 16;
pub(crate) const REVOKE_ERR_NOT_FOUND: &str = revoke::error_codes::NOT_FOUND.code;

/// Register every task this family serves (#2579): `enroll/0.3` and its
/// predecessor 0.2, `list/0.2` and its predecessor 0.1, on one handler each.
#[allow(deprecated)] // the predecessors are registered on purpose.
pub(super) fn register(routes: Routes) -> Routes {
    let routes = on!(routes, enroll::Payload => |state, ctx, doc| handle_enroll(state, ctx, doc));
    let routes =
        on!(routes, enroll_v2::Payload => |state, ctx, doc| handle_enroll(state, ctx, doc));
    let routes = on!(routes, list::Payload => |state, ctx, doc| handle_list(state, ctx, doc));
    let routes = on!(routes, list_v1::Payload => |state, ctx, doc| handle_list(state, ctx, doc));
    on!(routes, revoke::Payload => |state, ctx, doc| handle_revoke(state, ctx, doc))
}

// ─── rate limits ─────────────────────────────────────────────────────────

/// The window every enrolment limit counts over.
const WINDOW: Duration = Duration::from_secs(600);
/// Attempts per identity named, per key enrolling, and in all, per window.
/// An enrolment is a request a stranger can make with a throwaway key, and
/// each one parks a WebAuthn ceremony.
const PER_IDENTITY: u32 = 10;
const PER_KEY: u32 = 5;
const OVERALL: u32 = 120;
/// Past this many tracked buckets, lapsed ones are dropped on the next attempt.
const MAX_TRACKED: usize = 4096;

static ATTEMPTS: LazyLock<Mutex<HashMap<String, (Instant, u32)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Count one enrolment attempt against every bucket it falls in, or say when
/// the first full one frees up. Nothing is counted when any bucket is full.
fn admit_attempt(identity: &str, key: &str) -> Result<(), DateTime<Utc>> {
    let now = Instant::now();
    let mut buckets = ATTEMPTS.lock().unwrap_or_else(|p| p.into_inner());
    if buckets.len() > MAX_TRACKED {
        buckets.retain(|_, (start, _)| now.duration_since(*start) < WINDOW);
    }
    let keys = [
        (format!("identity:{identity}"), PER_IDENTITY),
        (format!("key:{key}"), PER_KEY),
        ("overall".to_string(), OVERALL),
    ];
    for (bucket, limit) in &keys {
        if let Some((start, count)) = buckets.get(bucket)
            && now.duration_since(*start) < WINDOW
            && *count >= *limit
        {
            let wait = WINDOW.saturating_sub(now.duration_since(*start));
            return Err(Utc::now() + chrono::Duration::from_std(wait).unwrap_or_default());
        }
    }
    for (bucket, _) in keys {
        let entry = buckets.entry(bucket).or_insert((now, 0));
        if now.duration_since(entry.0) >= WINDOW {
            *entry = (now, 0);
        }
        entry.1 += 1;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) fn reset_attempts_for_test() {
    ATTEMPTS.lock().unwrap_or_else(|p| p.into_inner()).clear();
}

// ─── shared ──────────────────────────────────────────────────────────────

fn declared(doc: &TrustTask<Value>, code: &str, message: impl Into<String>) -> TrustTaskOutcome {
    reject_with_code(doc, extended_code(code), message, None)
}

/// A delegation as `auth/_shared/0.1/signing-key.schema.json` describes it.
fn view(d: &ConsoleKeyDelegation, now: DateTime<Utc>) -> Value {
    let mut v = json!({
        "signingKeyDid": d.console_did,
        "identityDid": d.admin_did,
        "scope": d.scope.as_str(),
        "createdAt": d.created_at,
        "expiresAt": d.expires_at,
        "active": d.is_active_at(now),
    });
    if let Some(label) = &d.label {
        v["deviceLabel"] = json!(label);
    }
    if let Some(t) = d.last_used_at {
        v["lastUsedAt"] = json!(t);
    }
    if let Some(t) = d.revoked_at {
        v["revokedAt"] = json!(t);
    }
    v
}

/// Whether `did` holds a live ACL row here, and whether it is an
/// administrator's.
async fn standing(
    state: &AppState,
    did: &str,
) -> Result<Option<crate::acl::VtcAclEntry>, AppError> {
    let now = crate::auth::session::now_epoch();
    Ok(crate::acl::get_acl_entry(&state.acl_ks, did)
        .await?
        .filter(|e| !e.is_expired(now)))
}

/// The identity a signer speaks for: itself, where it holds a live ACL row,
/// or the identity an active delegation of it names.
async fn identity_of(state: &AppState, signer: &str) -> Result<Option<String>, AppError> {
    if standing(state, signer).await?.is_some() {
        return Ok(Some(signer.to_string()));
    }
    // A key with a row of its own never falls back to a delegation (item 11);
    // one without is answered by its delegation, if active.
    if crate::acl::get_acl_entry(&state.acl_ks, signer)
        .await?
        .is_some()
    {
        return Ok(None);
    }
    Ok(
        console_key::resolve_delegated_admin(&state.console_keys_ks, signer)
            .await?
            .map(|d| d.admin_did),
    )
}

// ─── enroll ──────────────────────────────────────────────────────────────

/// The terms of an enrolment.
struct EnrolTerms {
    key: String,
    identity: String,
    label: Option<String>,
    expires_at: Option<DateTime<Utc>>,
    /// An active key of the same identity to revoke in the same step.
    replaces: Option<String>,
    /// The enrolment can list active keys in `tooManyKeys`.
    lists_active_keys: bool,
}

/// Read under the schema of the version received: `identityDid` of at most
/// 2,048 characters at 0.2, 4,096 at 0.3.
fn enrol_terms(doc: &TrustTask<Value>) -> Result<EnrolTerms, TrustTaskOutcome> {
    if doc.type_uri.to_string() != <enroll::Payload as Payload>::TYPE_URI {
        #[allow(deprecated)] // enroll/0.2 is read under its own bounds.
        let p: enroll_v2::Payload = parse_spec_payload(doc)?;
        #[allow(deprecated)]
        return Ok(EnrolTerms {
            key: p.signing_key_did.to_string(),
            identity: p.identity_did.to_string(),
            label: p.device_label.as_ref().map(|l| l.to_string()),
            expires_at: p
                .expires_at
                .as_ref()
                .map(|t| chrono::DateTime::<chrono::Utc>::from(t.system_time())),
            replaces: p.replaces.as_ref().map(|k| k.to_string()),
            lists_active_keys: true,
        });
    }
    let p: enroll::Payload = parse_spec_payload(doc)?;
    Ok(EnrolTerms {
        key: p.signing_key_did.to_string(),
        identity: p.identity_did.to_string(),
        label: p.device_label.as_ref().map(|l| l.to_string()),
        expires_at: p
            .expires_at
            .as_ref()
            .map(|t| chrono::DateTime::<chrono::Utc>::from(t.system_time())),
        replaces: p.replaces.as_ref().map(|k| k.to_string()),
        lists_active_keys: true,
    })
}

async fn handle_enroll(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let terms = match enrol_terms(&doc) {
        Ok(t) => t,
        Err(reject) => return reject,
    };
    let EnrolTerms {
        key,
        identity,
        label,
        ..
    } = &terms;
    let (key, identity, label) = (key.clone(), identity.clone(), label.clone());
    let now = Utc::now();

    // Item 1 — the enrolment is signed by the key being enrolled.
    let Some(signer) = ctx.verified_signer.clone() else {
        return reject_with(&doc, RejectReason::ProofRequired);
    };
    if signer != key || doc.issuer.as_deref() != Some(key.as_str()) {
        return declared(
            &doc,
            ENROLL_ERR_KEY_NOT_ISSUER,
            "signingKeyDid must be the document's issuer, and the proof made by it",
        );
    }

    // Item 2 — the key's own rules, before anything about the identity.
    if let Err(reject) = key_rules(state, &doc, &key, &identity).await {
        return reject;
    }
    if terms.expires_at.is_some_and(|t| t <= now) {
        return declared(
            &doc,
            ENROLL_ERR_EXPIRY_IN_PAST,
            "expiresAt is not in the future, so the delegation would authorize nothing",
        );
    }

    // Item 8 — a stranger can start this with a throwaway key.
    if let Err(retry_after) = admit_attempt(&identity, &key) {
        return reject_with(
            &doc,
            RejectReason::Unavailable {
                retry_after: Some(vta_sdk::tt_time::stamp(retry_after)),
            },
        );
    }

    // Items 3–5 and 0.2's item 13 — the authority evidence. Either the
    // identity's own signed authorization of exactly these terms, or the
    // identity's passkey gesture bound to this exact document. Both are
    // established before standing is known, so they are asked the same way of
    // everyone.
    let type_uri = doc.type_uri.to_string();
    let authorization = match doc.payload.get("authorization") {
        Some(raw) => match verify_authorization(state, &doc, raw, &identity, now).await {
            Ok(inner) => Some(inner),
            Err(reject) => return reject,
        },
        None => None,
    };
    let by_authorization = authorization.is_some();
    match if by_authorization {
        Ok(true)
    } else {
        bound_step_up::has_mark(state, &identity, &type_uri, &doc.payload).await
    } {
        Ok(true) => {}
        Ok(false) => {
            let reason = match &label {
                Some(label) => format!(
                    "Let the signing key {key} ({label}) act as you in the administration console"
                ),
                None => {
                    format!("Let the signing key {key} act as you in the administration console")
                }
            };
            return match bound_step_up::request_for_enrolment(
                state,
                &identity,
                &key,
                &type_uri,
                &doc.payload,
                &reason,
            )
            .await
            {
                Ok(request) => reject_with_code(
                    &doc,
                    TrustTaskCode::Standard(StandardCode::PermissionDenied),
                    "a passkey gesture of the identity, bound to this enrolment, is required",
                    Some(bound_step_up::refusal_details(&request)),
                ),
                Err(e) => app_error_to_reject(&doc, &e),
            };
        }
        Err(e) => return app_error_to_reject(&doc, &e),
    }

    // Only a gesture of the identity's own passkey records a mark, and only
    // the identity's own key makes a valid authorization, so from here the
    // enrolling party controls `identity`. Now the standing it lends.
    match standing(state, &identity).await {
        // Any administrative role signs in to the console (vtc-admin-roles.md
        // §6), so any may enrol a console key; what each may then do is its
        // own entry's, read at every operation.
        Ok(Some(entry)) if entry.is_administrator() => {}
        Ok(_) => {
            return app_error_to_reject(
                &doc,
                &AppError::Forbidden(
                    "the identity holds no administrator standing here to delegate".into(),
                ),
            );
        }
        Err(e) => return app_error_to_reject(&doc, &e),
    }

    // Item 9 — the key rules again, the replacement, the cap, and the write,
    // as one section.
    let _guard = console_key::DELEGATION_LOCK.lock().await;
    if let Err(reject) = key_rules(state, &doc, &key, &identity).await {
        return reject;
    }
    // 0.2 item 14 — after the evidence, and one answer for every reason, so
    // the code cannot be used to test another identity's keys.
    let replaced = match &terms.replaces {
        None => None,
        Some(old) => match console_key::get_delegation(&state.console_keys_ks, old).await {
            Ok(Some(d)) if d.admin_did == identity && d.is_active_at(now) => Some(d),
            Ok(_) => {
                return declared(
                    &doc,
                    ENROLL_ERR_REPLACE_NOT_FOUND,
                    format!("{old} is not an active signing key of {identity}"),
                );
            }
            Err(e) => return app_error_to_reject(&doc, &e),
        },
    };
    // Item 8 — decided after the evidence and standing, counting a replaced
    // key as already gone.
    match console_key::active_count(&state.console_keys_ks, &identity, now).await {
        Ok(n) if n - usize::from(replaced.is_some()) >= console_key::MAX_ACTIVE_PER_IDENTITY => {
            let mut details = json!({ "maxActiveKeys": console_key::MAX_ACTIVE_PER_IDENTITY });
            if terms.lists_active_keys {
                match active_keys_summary(state, &identity, now).await {
                    Ok(keys) => details["activeKeys"] = keys,
                    Err(e) => return app_error_to_reject(&doc, &e),
                }
            }
            return reject_with_code(
                &doc,
                extended_code(ENROLL_ERR_TOO_MANY_KEYS),
                format!(
                    "the identity already holds {n} active signing keys; enrol again \
                     replacing one of them, or revoke one (auth/signing-key/revoke) first"
                ),
                Some(details),
            );
        }
        Ok(_) => {}
        Err(e) => return app_error_to_reject(&doc, &e),
    }
    // Spend the evidence: the authorization's `id` (0.2 item 13), or the
    // passkey gesture's mark.
    let authorization_claim = match &authorization {
        Some(inner) => {
            match state
                .accepted_ids()
                .claim(
                    inner,
                    super::retain_until(inner, now).map(std::time::SystemTime::from),
                    std::time::SystemTime::from(now),
                )
                .await
            {
                Ok(super::accepted_ids::Acceptance::Fresh(claim)) => Some(claim),
                Ok(_) => {
                    return declared(
                        &doc,
                        ENROLL_ERR_AUTHORIZATION_INVALID,
                        "the authorization has already been used",
                    );
                }
                Err(e) => return reject_with(&doc, e.reject_reason()),
            }
        }
        None => {
            match bound_step_up::spend_mark(state, &identity, &type_uri, &doc.payload).await {
                Ok(true) => None,
                // Lapsed or spent by a concurrent re-send: ask again.
                Ok(false) => {
                    return app_error_to_reject(
                        &doc,
                        &AppError::StepUpRequired(
                            "the passkey gesture for this enrolment has lapsed; send it again"
                                .into(),
                        ),
                    );
                }
                Err(e) => return app_error_to_reject(&doc, &e),
            }
        }
    };
    if let Some(old) = &replaced
        && let Err(e) =
            console_key::revoke_delegation(&state.console_keys_ks, &old.console_did, &identity)
                .await
    {
        if let Some(claim) = authorization_claim {
            claim.release().await;
        }
        return app_error_to_reject(&doc, &e);
    }
    let delegation = match console_key::enrol_delegation(
        &state.console_keys_ks,
        &state.acl_ks,
        &key,
        &identity,
        label,
        terms.expires_at,
    )
    .await
    {
        Ok(d) => d,
        Err(e) => {
            if let Some(claim) = authorization_claim {
                claim.release().await;
            }
            return app_error_to_reject(&doc, &e);
        }
    };
    if let Some(claim) = authorization_claim {
        claim.completed(None).await;
    }

    // Item 12 — a replacement is audited as the identity revoking the key.
    if let Some(old) = &replaced
        && let Some(writer) = state.audit_writer.as_ref()
        && let Err(e) = writer
            .write(
                &identity,
                Some(&old.console_did),
                AuditEvent::AdminConsoleKeyRevoked(AdminConsoleKeyData {
                    console_did: old.console_did.clone(),
                    label: old.label.clone(),
                }),
            )
            .await
    {
        return app_error_to_reject(&doc, &e);
    }

    // Item 12.
    if let Some(writer) = state.audit_writer.as_ref()
        && let Err(e) = writer
            .write(
                &identity,
                Some(&delegation.console_did),
                AuditEvent::AdminConsoleKeyEnrolled(AdminConsoleKeyData {
                    console_did: delegation.console_did.clone(),
                    label: delegation.label.clone(),
                }),
            )
            .await
    {
        return app_error_to_reject(&doc, &e);
    }
    tracing::info!(
        identity = %identity,
        key = %delegation.console_did,
        replaced = replaced.as_ref().map(|d| d.console_did.as_str()),
        evidence = if by_authorization { "authorization" } else { "passkey" },
        "signing key enrolled"
    );
    success_response(&doc, json!({ "signingKey": view(&delegation, Utc::now()) }))
}

/// Verify an `enroll/0.2` document's `authorization` — the identity's own
/// signed `auth/signing-key/authorize/0.1` — and return it as a document, to
/// claim its `id` when the enrolment is written. Every failure is
/// `authorizationInvalid`; there is no fallback to a step-up (item 13).
///
/// Verified **as received**: `raw` is the member of the payload the inbound
/// bytes parsed to, so the proof is checked over what the identity signed
/// (VTI-45), and the payload comparison is over the two payloads as received.
async fn verify_authorization(
    state: &AppState,
    outer: &TrustTask<Value>,
    raw: &Value,
    identity: &str,
    now: DateTime<Utc>,
) -> Result<TrustTask<Value>, TrustTaskOutcome> {
    let invalid = |why: &str| {
        declared(
            outer,
            ENROLL_ERR_AUTHORIZATION_INVALID,
            format!("the authorization is not valid for this enrolment: {why}"),
        )
    };
    let inner: TrustTask<Value> = serde_json::from_value(raw.clone())
        .map_err(|_| invalid("it is not a Trust Task document"))?;
    let inner_type = inner.type_uri.to_string();
    let is_authorize = |t: &str| inner_type == t || inner_type == format!("{t}#request");
    if !is_authorize(AUTHORIZE_TYPE) && !is_authorize(AUTHORIZE_V0_1_TYPE) {
        return Err(invalid(
            "it is not an auth/signing-key/authorize/0.1 or 0.2 document",
        ));
    }
    if inner.issuer.as_deref() != Some(identity) {
        return Err(invalid("it is not issued by identityDid"));
    }
    // Its own acceptance window and recipient binding, as the spine applies
    // them to any document (SPEC §7.2 items 4, 5 and 13).
    if inner
        .validate_freshness(std::time::SystemTime::from(now), &super::freshness_policy())
        .is_err()
    {
        return Err(invalid("it is outside its acceptance window"));
    }
    let Some(vtc_did) = state.config.read().await.vtc_did.clone() else {
        return Err(invalid("this community has no DID to bind it to"));
    };
    if inner
        .validate_basic(std::time::SystemTime::from(now), &vtc_did)
        .is_err()
    {
        return Err(invalid(
            "it is not addressed to this community, or has expired",
        ));
    }
    // The terms: the outer payload without `authorization`, as received.
    let mut terms = outer.payload.clone();
    if let Some(obj) = terms.as_object_mut() {
        obj.remove("authorization");
    }
    let canonical = |v: &Value| serde_json_canonicalizer::to_string(v).ok();
    match raw.get("payload") {
        Some(signed) if canonical(signed).is_some() && canonical(signed) == canonical(&terms) => {}
        _ => return Err(invalid("its payload differs from this enrolment's terms")),
    }
    // The proof: by the identity, over the document as received.
    let signer = super::helpers::verify_received_trust_task_proof(state, raw)
        .await
        .map_err(|_| invalid("its proof does not verify"))?;
    if signer != identity {
        return Err(invalid("it is not signed by identityDid"));
    }
    // Made by the identity, not by a credential the identity delegated.
    match console_key::get_delegation(&state.console_keys_ks, &signer).await {
        Ok(None) => {}
        Ok(Some(_)) => return Err(invalid("it is signed by a delegated signing key")),
        Err(e) => return Err(app_error_to_reject(outer, &e)),
    }
    Ok(inner)
}

/// The identity's active delegations, as `tooManyKeys`' `details.activeKeys`
/// lists them — least recently used first, the likeliest to replace.
async fn active_keys_summary(
    state: &AppState,
    identity: &str,
    now: DateTime<Utc>,
) -> Result<Value, AppError> {
    let mut active: Vec<ConsoleKeyDelegation> =
        console_key::list_delegations_for_admin(&state.console_keys_ks, identity)
            .await?
            .into_iter()
            .filter(|d| d.is_active_at(now))
            .collect();
    active.sort_by_key(|d| d.last_used_at.unwrap_or(d.created_at));
    Ok(Value::Array(
        active
            .iter()
            .take(MAX_LISTED_ACTIVE_KEYS)
            .map(|d| {
                let mut v = json!({
                    "signingKeyDid": d.console_did,
                    "createdAt": d.created_at,
                    "expiresAt": d.expires_at,
                });
                if let Some(label) = &d.label {
                    v["deviceLabel"] = json!(label);
                }
                if let Some(t) = d.last_used_at {
                    v["lastUsedAt"] = json!(t);
                }
                v
            })
            .collect(),
    ))
}

/// The key rules (item 2), as their declared codes.
async fn key_rules(
    state: &AppState,
    doc: &TrustTask<Value>,
    key: &str,
    identity: &str,
) -> Result<(), TrustTaskOutcome> {
    let refusal = console_key::key_refusal(&state.console_keys_ks, &state.acl_ks, key, identity)
        .await
        .map_err(|e| app_error_to_reject(doc, &e))?;
    let Some(refusal) = refusal else {
        return Ok(());
    };
    let code = match refusal {
        // The schema holds signingKeyDid to did:key, so this is a key that
        // cannot have made the proof it claims.
        EnrolError::NotADidKey => ENROLL_ERR_KEY_NOT_ISSUER,
        EnrolError::SelfDelegation => ENROLL_ERR_SELF_DELEGATION,
        EnrolError::SubjectHoldsAclRow => ENROLL_ERR_KEY_HOLDS_STANDING,
        EnrolError::AlreadyDelegated => ENROLL_ERR_ALREADY_ENROLLED,
        EnrolError::Revoked => ENROLL_ERR_KEY_REVOKED,
    };
    Err(declared(doc, code, refusal.into_app_error(key).to_string()))
}

// ─── list ────────────────────────────────────────────────────────────────

async fn handle_list(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let current = doc.type_uri.to_string() == <list::Payload as Payload>::TYPE_URI;
    let parsed = if current {
        parse_spec_payload::<list::Payload>(&doc).map(|_| ())
    } else {
        #[allow(deprecated)] // list/0.1 is read under its own bounds.
        parse_spec_payload::<list_v1::Payload>(&doc).map(|_| ())
    };
    if let Err(reject) = parsed {
        return reject;
    }
    let Some(signer) = ctx.verified_signer.clone() else {
        return reject_with(&doc, RejectReason::ProofRequired);
    };
    let identity = match identity_of(state, &signer).await {
        Ok(Some(i)) => i,
        Ok(None) => {
            return app_error_to_reject(
                &doc,
                &AppError::Forbidden("the signer speaks for no identity here".into()),
            );
        }
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    let now = Utc::now();
    match console_key::list_delegations_for_admin(&state.console_keys_ks, &identity).await {
        Ok(keys) => {
            let body = json!({ "signingKeys": keys.iter().take(256).map(|d| view(d, now)).collect::<Vec<_>>() });
            // list/0.1 carries an `identityDid` of at most 2,048 characters:
            // an identity longer than that is answered at 0.2 only.
            #[allow(deprecated)] // list/0.1 is answered under its own schema.
            let fits = current || list_v1::Response::validate_value(&body).is_ok();
            if !fits {
                return reject_with(
                    &doc,
                    RejectReason::TaskFailed {
                        reason: format!(
                            "this identity's DID is longer than {} carries; send this request \
                             as {}",
                            doc.type_uri,
                            <list::Payload as Payload>::TYPE_URI
                        ),
                        details: None,
                    },
                );
            }
            success_response(&doc, body)
        }
        Err(e) => app_error_to_reject(&doc, &e),
    }
}

// ─── revoke ──────────────────────────────────────────────────────────────

async fn handle_revoke(
    state: &AppState,
    ctx: &JoinAuthCtx,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let payload: revoke::Payload = match parse_spec_payload(&doc) {
        Ok(p) => p,
        Err(reject) => return reject,
    };
    let key = payload.signing_key_did.to_string();
    let Some(signer) = ctx.verified_signer.clone() else {
        return reject_with(&doc, RejectReason::ProofRequired);
    };
    let not_found = |doc: &TrustTask<Value>| {
        declared(
            doc,
            REVOKE_ERR_NOT_FOUND,
            format!("no signing key {key} that you may revoke"),
        )
    };

    // Serialised with enrolment (item 6).
    let _guard = console_key::DELEGATION_LOCK.lock().await;
    let existing = match console_key::get_delegation(&state.console_keys_ks, &key).await {
        Ok(Some(d)) => d,
        Ok(None) => return not_found(&doc),
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    // The key itself, the identity it acts for, or a holder of
    // `vtc.sessions.revoke` (incident response, vtc-admin-roles.md §4) whose
    // entry covers the identity's (VTI-ACL-050). A narrower administrator may
    // not disarm a peer's console: revocation cannot escalate, but it can deny
    // service.
    let authorized = if signer == key {
        true
    } else {
        let identity = match identity_of(state, &signer).await {
            Ok(i) => i,
            Err(e) => return app_error_to_reject(&doc, &e),
        };
        let responder = match super::admin_signer(state, ctx, &doc).await {
            Ok(claims) => {
                let actor = crate::acl::get_acl_entry(&state.acl_ks, &claims.did)
                    .await
                    .ok()
                    .flatten();
                let owner = crate::acl::get_acl_entry(&state.acl_ks, &existing.admin_did)
                    .await
                    .ok()
                    .flatten();
                actor.is_some_and(|a| {
                    a.can(crate::acl::Capability::SessionsRevoke, None)
                        && owner.as_ref().is_none_or(|o| {
                            crate::acl::granting::covers_entry(
                                &a,
                                o,
                                crate::auth::session::now_epoch(),
                            )
                        })
                })
            }
            Err(_) => false,
        };
        identity.as_deref() == Some(existing.admin_did.as_str()) || responder
    };
    if !authorized {
        return not_found(&doc);
    }

    let revoked = match console_key::revoke_delegation(&state.console_keys_ks, &key, &signer).await
    {
        Ok(Some(d)) => d,
        Ok(None) => return not_found(&doc),
        Err(e) => return app_error_to_reject(&doc, &e),
    };
    let now = Utc::now();
    let remaining =
        match console_key::active_count(&state.console_keys_ks, &revoked.admin_did, now).await {
            Ok(n) => n,
            Err(e) => return app_error_to_reject(&doc, &e),
        };
    if let Some(writer) = state.audit_writer.as_ref()
        && let Err(e) = writer
            .write(
                &signer,
                Some(&revoked.console_did),
                AuditEvent::AdminConsoleKeyRevoked(AdminConsoleKeyData {
                    console_did: revoked.console_did.clone(),
                    label: revoked.label.clone(),
                }),
            )
            .await
    {
        return app_error_to_reject(&doc, &e);
    }
    tracing::info!(revoked_by = %signer, key = %revoked.console_did, "signing key revoked");
    success_response(
        &doc,
        json!({
            "signingKeyDid": revoked.console_did,
            "revokedAt": revoked.revoked_at.unwrap_or(now),
            "remainingActive": remaining,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_attempt_past_a_full_bucket_is_refused_and_counts_nothing() {
        reset_attempts_for_test();
        let identity = "did:key:z6MkRateLimitedIdentity";
        for i in 0..PER_IDENTITY {
            assert!(admit_attempt(identity, &format!("did:key:z6MkKey{i}")).is_ok());
        }
        let retry = admit_attempt(identity, "did:key:z6MkOneMore").unwrap_err();
        assert!(retry > Utc::now());
        // A different identity is unaffected by the first one's bucket.
        assert!(admit_attempt("did:key:z6MkAnotherIdentity", "did:key:z6MkKeyX").is_ok());
        let key = "did:key:z6MkBusyKey";
        for i in 0..PER_KEY {
            assert!(admit_attempt(&format!("did:key:z6MkIdentity{i}"), key).is_ok());
        }
        assert!(admit_attempt("did:key:z6MkIdentityLast", key).is_err());
        reset_attempts_for_test();
    }
}
