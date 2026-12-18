//! `rooms/owner/retire/0.1` — the room's owner asks this agent, which holds the room's keys,
//! to end the room for good (VTI-VTA-021, VTI-KEY-064): withdraw everything the room issued
//! at every host, deactivate its identifier, stop acting for it, and destroy its keys.
//!
//! # Who may retire a room
//!
//! The room's current owner, exactly as `rooms/owner/revoke` establishes it: a caller with
//! `credentialWrite` whose entry reaches the room, who may name the room's signing key, and
//! for whom this agent holds the room's own `admin` grant on a persona it acts as
//! ([`HostCall::as_owner`]). Never who created the room's identity, and never authority to
//! update or delete identifiers in the room's trust context, which VTI-VTA-021 says retiring
//! must not need: the deactivation is this agent acting for the room's owner. Withdrawing the
//! retired identity's record stays an administrator's act.
//!
//! # The order (conformance items 1 – 9)
//!
//! 1. A room already retired is answered from its record (*Repeats*), signing nothing, after
//!    checking the caller as for any request — the key is gone by then, so its name and
//!    trust context are checked against the record instead.
//! 2. `noSigningKey`, `noAuthority`, `notDeactivatable`, before anything is signed.
//!    The signing key must be one of the room's own: a method under the room's DID that the
//!    room's own document lists under `assertionMethod`, matched by key material.
//! 3. The room's keys are marked retiring — the first write, so from it every door refuses
//!    them but the retirement's own signatures, run under its [`RetirementPass`](crate::operations::room_retirement::RetirementPass)
//!    — and the retirement is recorded ([`room_retirement`]). From here every other
//!    `rooms/owner/*` act for the room is refused (`room_owner::refuse_retired_room`), and
//!    one past that gate already signs nothing as the room. Collection for the room's
//!    identifier stops here too, before anything is signed.
//! 4. The final list — the held list plus one `room` withdrawal, `revokedAt` the time it is
//!    signed — is signed under the room's signing lock through the gated oracle and kept, in
//!    the room's list slot and the record, before it goes anywhere.
//! 5. It is delivered to each host, each delivery retained first, so one that did not land is
//!    carried on by `room_list_delivery` (the one retry owner) — all before the deactivation
//!    is published, since a host verifies the list against the room's document.
//! 6. The deactivating entry is signed and kept; a hosted log is published once here and
//!    then by the same retry owner until accepted; a serverless one is returned.
//! 7. Collection for the identifier, watches on the room and every persona's group state end.
//! 8. The room's keys are retired, only now that nothing needs them.
//! 9. Success, whatever the deliveries did.
//!
//! A retirement that stopped part way resumes from its record: nothing kept is signed again.

use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, SystemTime};

use serde_json::Value;
use trust_tasks_rs::TrustTask;
use vti_common::acl::Capability;
use vti_common::error::AppError;
use vti_rooms::revocation::{Entry, RevocationList};
use vti_specs::rooms::owner::retire::v0_1 as spec;

use crate::auth::AuthClaims;
use crate::operations::persona::PersonaStores;
use crate::operations::room_retirement::{self as retirement, KeptDeactivation, Retirement};
use crate::operations::room_revocation as revocation;
use crate::server::AppState;

use super::TrustTaskOutcome;
use super::helpers::{app_error_to_reject, parse_payload, reject_with_code, success_response};
use super::room_group::{declared, outbound_identity, record, signing_context};
use super::room_owner_group::{Delivery, HostCall};

/// `rooms/owner/retire/0.1`.
pub(super) async fn handle_retire(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    use spec::error_codes as codes;
    if let Err(r) = super::helpers::require_capability(
        state,
        auth,
        &doc,
        Capability::CredentialWrite,
        "retiring a room",
    )
    .await
    {
        return r;
    }
    let req: spec::Payload = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };
    let room_id = req.room_id.as_str().to_string();
    let signing_key_id = req.signing_key_id.as_str().to_string();
    let hosts: Vec<String> = req.hosts.iter().map(|h| h.as_str().to_string()).collect();
    // `reason` is the owner's own record: never kept, signed, logged or audited here.

    // The room scope alone: the retirement record answers a repeat, so this task does not
    // take the gate that refuses every other act for a retiring room.
    if let Err(e) =
        crate::operations::room_member::require_room_in_scope(state, auth, &room_id).await
    {
        return app_error_to_reject(&doc, e);
    }
    let _retiring = retirement::lock(&room_id).await;
    let held = match retirement::get(&state.room_groups_ks, &room_id).await {
        Ok(h) => h,
        Err(e) => return app_error_to_reject(&doc, e),
    };
    // One answer for every `noSigningKey`, whatever the cause — an unknown key, one out of
    // the caller's reach, or one that does not match a retirement this agent holds — so the
    // answer never says that a retirement exists. The cause goes to the log.
    let no_signing_key = |why: String| {
        tracing::info!(room = %room_id, key = %signing_key_id, reason = %why,
            "rooms/owner/retire refused: noSigningKey");
        reject_with_code(
            &doc,
            declared(codes::NO_SIGNING_KEY),
            format!(
                "this agent holds no key `{signing_key_id}` that the caller may name to act as \
                 room `{room_id}`. Nothing was signed"
            ),
            None,
        )
    };

    // Item 2: `noSigningKey`. Once the final list is kept the key may already be retired, so
    // the caller is checked against the key the record names and the context it lived in.
    let key = match &held {
        Some(r) if r.list.is_some() => {
            if r.signing_key_id != signing_key_id {
                return no_signing_key("it is not the key the room was retired with".into());
            }
            // The key's trust context, as the record kept it; a key with none was
            // reachable only with unrestricted authority, and still is.
            match &r.key_context {
                Some(ctx) => {
                    if let Err(e) = auth.require_context(ctx) {
                        return no_signing_key(e.to_string());
                    }
                }
                None if !auth.is_super_admin() => {
                    return no_signing_key(
                        "the key had no trust context, so only unrestricted authority names it"
                            .into(),
                    );
                }
                None => {}
            }
            None
        }
        _ => match crate::operations::keys::require_key_nameable(
            &state.keys_ks,
            &state.acl_ks,
            auth,
            &signing_key_id,
        )
        .await
        {
            Ok(k) => Some(k),
            Err(e) => return no_signing_key(e.to_string()),
        },
    };
    if let (Some(r), Some(k)) = (&held, &key)
        && r.signing_key_record != k.key_id
    {
        return no_signing_key("it is not the key the room's retirement began with".into());
    }
    // A key the caller may name is not yet the room's: it must be one of the room's own
    // signing keys — its public key that of a method under the room's DID which the room's
    // own document, as this agent holds it, lists under `assertionMethod`. Anything else
    // (a persona's key, another room's) is never marked, signed with or destroyed here.
    if let Some(k) = &key {
        match retirement::key_belongs_to_room(PersonaStores::from_state(state), &room_id, k).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                return no_signing_key(
                    "it is not a key the room's own document lists under assertionMethod".into(),
                );
            }
            Err(e) => return app_error_to_reject(&doc, e),
        }
    }

    // Item 2: `noAuthority` — the owner persona's `admin`, which every delivery presents.
    let (_, resolver) = match outbound_identity(state, &doc).await {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let host_call =
        match HostCall::as_owner(state, auth, &resolver, &room_id, &doc, codes::NO_AUTHORITY).await
        {
            Ok(h) => h,
            Err(r) => return r,
        };
    let presentation = match host_call
        .admin_presentation(&doc, codes::NO_AUTHORITY)
        .await
    {
        Ok(p) => p,
        Err(r) => return r,
    };

    // *Repeats*: answered from the record, signing nothing; the kept list delivered again.
    if let Some(r) = held.as_ref().filter(|r| r.complete()) {
        let Some(list) = kept_list(r) else {
            return app_error_to_reject(&doc, unreadable_list(&room_id));
        };
        let deliveries = deliver(state, &host_call, &hosts, &list, &presentation).await;
        record(state, "rooms.owner.retire.repeat", auth, &room_id).await;
        return answer(&doc, r, &list, deliveries);
    }

    // Item 2: `notDeactivatable`, before anything is signed.
    let method = did_method(&room_id);
    if held.as_ref().is_none_or(|r| r.deactivation.is_none())
        && let Err(why) = check_deactivatable(state, &resolver, &room_id).await
    {
        return reject_with_code(
            &doc,
            declared(codes::NOT_DEACTIVATABLE),
            format!("this agent cannot deactivate room `{room_id}`: {why}. Nothing was signed"),
            None,
        );
    }

    // Item 3: the room's keys marked retiring and the retirement recorded, before anything
    // is signed. The pass is what lets the retirement's own signatures through the marks.
    // A mark held for another room refuses the whole batch, writing nothing: answered as any
    // key this agent will not use for the room.
    let (mut rec, pass) = match held {
        Some(_) => match retirement::resume(
            &state.room_groups_ks,
            PersonaStores::from_state(state),
            &state.collection,
            &room_id,
        )
        .await
        {
            Ok(Some(resumed)) => resumed,
            Ok(None) => {
                return app_error_to_reject(
                    &doc,
                    AppError::Internal("the retirement record read a moment ago is gone".into()),
                );
            }
            Err(AppError::Forbidden(why)) => return no_signing_key(why),
            Err(e) => return app_error_to_reject(&doc, e),
        },
        None => {
            let Some(k) = &key else {
                return app_error_to_reject(
                    &doc,
                    AppError::Internal("no signing key resolved for a new retirement".into()),
                );
            };
            let retired_at = match vta_sdk::tt_time::rfc3339_secs(crate::clock::now()) {
                Ok(t) => t,
                Err(e) => return app_error_to_reject(&doc, AppError::Internal(e.to_string())),
            };
            let mut r = Retirement {
                room_id: room_id.clone(),
                retired_at,
                signing_key_id: signing_key_id.clone(),
                signing_key_record: k.key_id.clone(),
                key_context: k.context_id.clone(),
                persona: host_call.persona().to_string(),
                verification_method: None,
                list: None,
                deactivation: None,
                keys_retired: false,
            };
            let pass = match retirement::begin(
                &state.room_groups_ks,
                PersonaStores::from_state(state),
                &state.collection,
                &mut r,
            )
            .await
            {
                Ok(pass) => pass,
                Err(AppError::Forbidden(why)) => return no_signing_key(why),
                Err(e) => return app_error_to_reject(&doc, e),
            };
            record(state, "rooms.owner.retire.recorded", auth, &room_id).await;
            bulk_signal(&auth.did, &room_id);
            (r, pass)
        }
    };
    // From the marks on, no session this agent holds for the room's identifier goes on
    // decrypting or signing for it: `begin` and `resume` stop collection the moment the marks
    // are written, before the record is kept or anything signed, so a retirement that fails
    // part way leaves none open (item 7 does it again, idempotently).

    // Item 4: the final list, signed once and kept with the record before it goes anywhere.
    if rec.list.is_none() {
        let list = match pass.run(final_list(state, auth, &rec)).await {
            Ok(l) => l,
            Err(e) => {
                // The retirement is recorded and the room's keys refuse every other use: say
                // so, and that a repeat resumes it — never a code meaning nothing happened.
                tracing::warn!(room = %room_id, error = %e,
                    "the room's final revocation list could not be signed; the retirement is \
                     recorded and a repeat resumes it");
                return super::helpers::reject_with(
                    &doc,
                    trust_tasks_rs::RejectReason::TaskFailed {
                        reason: format!(
                            "this agent could not sign the final revocation list of room \
                             `{room_id}`. The retirement is recorded and the room acts for \
                             nothing more; repeat the request to resume"
                        ),
                        details: None,
                    },
                );
            }
        };
        rec.list = Some(list.raw().clone());
        if let Err(e) = retirement::keep(&state.room_groups_ks, &rec).await {
            return app_error_to_reject(&doc, e);
        }
    }
    let Some(list) = kept_list(&rec) else {
        return app_error_to_reject(&doc, unreadable_list(&room_id));
    };

    // Item 5: every host, before the deactivation is published.
    let deliveries = deliver(state, &host_call, &hosts, &list, &presentation).await;

    // Item 6: the deactivating entry, kept before it is published.
    if rec.deactivation.is_none() {
        let d = match pass
            .run(deactivate(state, &resolver, &room_id, &auth.did))
            .await
        {
            Ok(d) => d,
            Err(why) => {
                // Checked before the retirement was recorded; a failure now leaves the
                // record for a repeat to resume from.
                return reject_with_code(
                    &doc,
                    declared(codes::NOT_DEACTIVATABLE),
                    format!(
                        "this agent could not deactivate room `{room_id}`: {why}. The retirement \
                         is recorded and the final list kept; repeat the request to resume"
                    ),
                    None,
                );
            }
        };
        rec.deactivation = Some(KeptDeactivation {
            method: method.clone(),
            log_entry: Some(d.log_entry),
            serverless: d.serverless,
            published: false,
        });
        if let Err(e) = retirement::keep(&state.room_groups_ks, &rec).await {
            return app_error_to_reject(&doc, e);
        }
    }
    if rec
        .deactivation
        .as_ref()
        .is_some_and(|d| !d.serverless && !d.published)
    {
        // One attempt here; `room_list_delivery` publishes it again until it is accepted.
        match publish(state, &resolver, &room_id).await {
            Ok(()) => {
                if let Some(d) = rec.deactivation.as_mut() {
                    d.published = true;
                }
                if let Err(e) = retirement::keep(&state.room_groups_ks, &rec).await {
                    return app_error_to_reject(&doc, e);
                }
            }
            Err(e) => tracing::warn!(room = %room_id, error = %e,
                "the room's deactivation was not accepted by its hosting service yet; this \
                 agent publishes it again until it is"),
        }
    }

    // Item 7: stop acting for the room. A deactivated identifier is an answer, not a
    // delivery failure: the collector excludes it from here on.
    retirement::stop_collection(&state.collection, &room_id).await;
    if let Err(e) =
        retirement::stop_acting(&state.room_groups_ks, &state.room_key_watches, &room_id).await
    {
        return app_error_to_reject(&doc, e);
    }

    // Item 8: the keys, only once the list and the deactivation are kept.
    if !rec.keys_retired {
        if let Err(e) = retirement::retire_keys(
            PersonaStores::from_state(state),
            &room_id,
            &rec.signing_key_record,
        )
        .await
        {
            return app_error_to_reject(&doc, e);
        }
        rec.keys_retired = true;
        if let Err(e) = retirement::keep(&state.room_groups_ks, &rec).await {
            return app_error_to_reject(&doc, e);
        }
    }

    // Item 9.
    record(state, "rooms.owner.retire", auth, &room_id).await;
    answer(&doc, &rec, &list, deliveries)
}

/// The kept final list, read back.
fn kept_list(rec: &Retirement) -> Option<RevocationList> {
    RevocationList::parse(rec.list.as_ref()?, &rec.room_id).ok()
}

fn unreadable_list(room_id: &str) -> AppError {
    AppError::Internal(format!(
        "the final revocation list kept for room `{room_id}` does not read"
    ))
}

/// The identifier's DID method: `did:webvh:…` → `webvh`.
fn did_method(room_id: &str) -> String {
    room_id
        .strip_prefix("did:")
        .and_then(|r| r.split(':').next())
        .unwrap_or_default()
        .to_string()
}

/// Item 4: the room's final list — every live entry of the list held, at the next sequence,
/// and one `room` withdrawal stamped with the time it is signed — signed under the room's
/// signing lock through the gated oracle, and kept as the room's list. A list this agent
/// already signed for this retirement (kept, then the process stopped before the record
/// said so) is taken as it is: never a second final list.
async fn final_list(
    state: &AppState,
    auth: &AuthClaims,
    rec: &Retirement,
) -> Result<RevocationList, AppError> {
    let room_id = rec.room_id.as_str();
    let _lock = revocation::signing_lock(room_id).await;
    let held = revocation::held(&state.room_groups_ks, room_id).await?;
    let retired_at = affinidi_time::parse_rfc3339(&rec.retired_at)
        .map_err(|e| AppError::Internal(format!("the retirement's own time: {e}")))?;
    if let Some(h) = &held
        && h.entries().iter().any(
            |e| matches!(e, Entry::Room { revoked_at, until: None } if *revoked_at >= retired_at),
        )
    {
        return Ok(h.clone());
    }
    // The method the room's own document lists the key under, kept with the record when the
    // retirement began: a host verifies the list against that document, so a proof naming
    // any other method is a list every host refuses — and the room is then deactivated and
    // its keys destroyed with nothing withdrawn.
    let Some(method) = rec.verification_method.as_deref() else {
        return Err(AppError::Internal(format!(
            "the retirement of room `{room_id}` names no verification method of the room's own \
             document for its signing key; its final list is not signed"
        )));
    };
    let signed_at = crate::clock::now();
    let list = revocation::sign_next_as(
        signing_context(state, auth),
        &rec.signing_key_id,
        method,
        room_id,
        held.as_ref(),
        &[Entry::Room {
            revoked_at: signed_at,
            until: None,
        }],
        signed_at,
    )
    .await?;
    revocation::keep(&state.room_groups_ks, &list).await?;
    Ok(list)
}

/// Item 5: deliver `list` to each host with `rooms/revocations/put`, presenting the owner's
/// `admin` grant, each delivery retained before it is attempted so the redelivery sweeper
/// carries on one that did not land. One outcome per host, in order.
async fn deliver(
    state: &AppState,
    host_call: &HostCall<'_>,
    hosts: &[String],
    list: &RevocationList,
    presentation: &Value,
) -> Vec<Value> {
    let room_id = list.room_id();
    let mut out = Vec::with_capacity(hosts.len());
    for host in hosts {
        let outstanding = revocation::OutstandingDelivery {
            room_id: room_id.to_string(),
            host: host.clone(),
            sequence: list.sequence(),
            persona: host_call.persona().to_string(),
        };
        if let Err(e) = revocation::retain_delivery(&state.room_groups_ks, &outstanding).await {
            tracing::warn!(room = %room_id, %host, error = %e,
                "could not retain the final list's delivery before attempting it");
        }
        out.push(
            match host_call.deliver_list(host, list, presentation).await {
                Delivery::Accepted { head, in_force_at } => serde_json::json!({
                    "host": host, "outcome": "accepted", "head": head, "inForceAt": in_force_at,
                }),
                Delivery::Refused { code, .. } => {
                    if let Err(e) =
                        revocation::drop_delivery(&state.room_groups_ks, room_id, host).await
                    {
                        tracing::warn!(room = %room_id, %host, error = %e,
                        "could not drop a refused revocation-list delivery");
                    }
                    serde_json::json!({ "host": host, "outcome": "refused", "code": code })
                }
                Delivery::Unreachable(why) => {
                    tracing::warn!(room = %room_id, %host, reason = %why,
                    "a host did not answer the room's final revocation list; redelivered later");
                    serde_json::json!({ "host": host, "outcome": "unreachable" })
                }
            },
        );
    }
    out
}

/// The success response, from the record: the same `retiredAt`, list, head and deactivation
/// on every answer.
fn answer(
    doc: &TrustTask<Value>,
    rec: &Retirement,
    list: &RevocationList,
    deliveries: Vec<Value>,
) -> TrustTaskOutcome {
    let mut deactivation = serde_json::json!({});
    if let Some(d) = &rec.deactivation {
        deactivation = serde_json::json!({
            "method": d.method,
            "serverless": d.serverless,
            "published": d.published,
        });
        if let Some(entry) = &d.log_entry {
            deactivation["logEntry"] = Value::String(entry.clone());
        }
    }
    success_response(
        doc,
        serde_json::json!({
            "roomId": rec.room_id,
            "retiredAt": rec.retired_at,
            "list": list.raw(),
            "head": list.head().to_wire(),
            "deliveries": deliveries,
            "deactivation": deactivation,
        }),
    )
}

/// Several retirements by one caller within a short time are what a stolen authority does
/// first (*Bulk retirement*): surfaced as a security signal, never refused here.
fn bulk_signal(caller: &str, room_id: &str) {
    const WINDOW: Duration = Duration::from_secs(15 * 60);
    const THRESHOLD: usize = 3;
    static SEEN: LazyLock<Mutex<HashMap<String, Vec<SystemTime>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let now = crate::clock::now();
    let count = {
        let mut seen = SEEN.lock().unwrap_or_else(|p| p.into_inner());
        if seen.len() >= 1024 {
            seen.retain(|_, v| {
                v.iter()
                    .any(|t| now.duration_since(*t).unwrap_or_default() < WINDOW)
            });
        }
        let times = seen.entry(caller.to_string()).or_default();
        times.retain(|t| now.duration_since(*t).unwrap_or_default() < WINDOW);
        times.push(now);
        times.len()
    };
    if count >= THRESHOLD {
        tracing::warn!(security_alert = true, caller, room = %room_id, retirements = count,
            "several rooms retired by one caller within fifteen minutes: ending many rooms at \
             once is what a stolen authority does first");
    }
}

#[cfg(feature = "webvh")]
async fn check_deactivatable(
    state: &AppState,
    resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
    room_id: &str,
) -> Result<(), String> {
    use crate::operations::did_webvh::{WebvhDeps, deactivation};
    if did_method(room_id) != "webvh" {
        return Err(format!(
            "`{}` is not a method this agent deactivates",
            did_method(room_id)
        ));
    }
    let deps = WebvhDeps::from_app_state(state, resolver);
    deactivation::check_deactivatable(&deps, room_id)
        .await
        .map_err(|e| e.to_string())
}

#[cfg(not(feature = "webvh"))]
async fn check_deactivatable(
    _state: &AppState,
    _resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
    room_id: &str,
) -> Result<(), String> {
    Err(format!(
        "this build does not hold did:webvh identifiers, so it cannot deactivate `{room_id}`"
    ))
}

#[cfg(feature = "webvh")]
async fn deactivate(
    state: &AppState,
    resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
    room_id: &str,
    actor: &str,
) -> Result<crate::operations::did_webvh::deactivation::Deactivated, String> {
    use crate::operations::did_webvh::{WebvhDeps, deactivation};
    let deps = WebvhDeps::from_app_state(state, resolver);
    deactivation::deactivate(&deps, room_id, actor, super::helpers::TRANSPORT_TRUST_TASK)
        .await
        .map_err(|e| e.to_string())
}

/// What [`deactivate`] returns, in a build without `did:webvh`.
#[cfg(not(feature = "webvh"))]
struct Unbuilt {
    log_entry: String,
    serverless: bool,
}

#[cfg(not(feature = "webvh"))]
async fn deactivate(
    _state: &AppState,
    _resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
    room_id: &str,
    _actor: &str,
) -> Result<Unbuilt, String> {
    Err(format!(
        "this build does not hold did:webvh identifiers, so it cannot deactivate `{room_id}`"
    ))
}

/// Publish the room's deactivated log to the hosting service that serves it — one attempt.
#[cfg(feature = "webvh")]
pub(super) async fn publish(
    state: &AppState,
    resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
    room_id: &str,
) -> Result<(), AppError> {
    use crate::operations::did_webvh::{WebvhDeps, deactivation};
    let vta_did = state.config.read().await.vta_did.clone();
    let deps = WebvhDeps::from_app_state(state, resolver);
    deactivation::publish_deactivation(&deps, vta_did.as_deref(), room_id).await
}

#[cfg(not(feature = "webvh"))]
pub(super) async fn publish(
    _state: &AppState,
    _resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
    room_id: &str,
) -> Result<(), AppError> {
    Err(AppError::Validation(format!(
        "this build cannot publish the deactivation of `{room_id}`"
    )))
}
