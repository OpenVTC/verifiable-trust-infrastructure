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
//! That is for a data room. A DID this agent does not recognise as one, one that a trust
//! context acts as, and this agent's own are other identities, or more than a room: ending
//! one asks for what a change to it does (`operations::room_retirement_rights`), on every
//! request with a step left to do, and of the retry owner from the record.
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
//!    is published, since a host verifies the list against the room's document. A delivery
//!    whose record does not write is not attempted (R2.1): it is answered `unreachable`, and
//!    the retry owner retains and delivers it later.
//! 6. The deactivating entry is signed and kept; a hosted log is published once here and
//!    then by the same retry owner until accepted; a serverless one is returned.
//! 7. Collection for the identifier, watches on the room and every persona's group state end.
//! 8. The room's keys are retired, only now that nothing needs them.
//! 9. Success, whatever the deliveries did.
//!
//! A retirement that stopped part way resumes from its record, nothing kept signed again —
//! and not only on a repeat: the record keeps the request's hosts, and the retry owner
//! (`room_list_delivery::resume_due`, at boot and on each sweep) carries every unfinished
//! retirement on through the same steps ([`carry_on`]), acting as the persona and within the
//! key's context the record names. Until it does, the room's keys refuse every other use.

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
use crate::operations::room_retirement_rights as rights;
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
        let mut r = r.clone();
        // A deactivation the retry owner may not publish yet is a step left to do: it is let
        // go by a caller who holds what the DID asks for, and by no other.
        if r.deactivation
            .as_ref()
            .is_some_and(|d| !d.serverless && !d.published)
        {
            let let_go = async {
                if rights::uncovered(state, &r).await?.is_some() {
                    let asked = rights::require(state, auth, &room_id).await?;
                    keep_asked(state, &mut r, asked).await?;
                }
                Ok(())
            };
            if let Err(e) = let_go.await {
                return app_error_to_reject(&doc, e);
            }
        }
        let Some(list) = kept_list(&r) else {
            return app_error_to_reject(&doc, unreadable_list(&room_id));
        };
        // The request's hosts, and any a part-finished delivery left for the retry owner.
        let targets = with_undelivered(&hosts, &r);
        // A host whose retain failed is answered `unreachable`, as the spec answers a repeat
        // from the record: nothing here is deactivated or signed, so nothing waits for it.
        let mut deliveries = deliver(state, &host_call, &targets, &list, &presentation, &mut r)
            .await
            .outcomes;
        deliveries.truncate(hosts.len());
        record(state, "rooms.owner.retire.repeat", auth, &room_id).await;
        return answer(&doc, &r, &list, deliveries);
    }

    // Item 2: `notDeactivatable`, before anything is signed.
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

    // What the DID asks for besides, before anything is written: nothing for a data room.
    let asked = match rights::require(state, auth, &room_id).await {
        Ok(asked) => asked,
        Err(e) => return app_error_to_reject(&doc, e),
    };

    // Item 3: the room's keys marked retiring and the retirement recorded, before anything
    // is signed. The pass is what lets the retirement's own signatures through the marks.
    // A mark held for another room refuses the whole batch, writing nothing: answered as any
    // key this agent will not use for the room. The hosts are kept with the record, so the
    // retry owner carries the retirement on to every one of them if this request stops.
    let (mut rec, pass) = match held {
        Some(_) => match retirement::resume(
            &state.room_groups_ks,
            PersonaStores::from_state(state),
            &state.collection,
            &room_id,
        )
        .await
        {
            Ok(Some((mut rec, pass))) => {
                if rec.add_hosts(&hosts)
                    && let Err(e) = retirement::keep(&state.room_groups_ks, &rec).await
                {
                    return app_error_to_reject(&doc, e);
                }
                if let Err(e) = keep_asked(state, &mut rec, asked).await {
                    return app_error_to_reject(&doc, e);
                }
                (rec, pass)
            }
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
            // The room's keys sign for the access-control entry its DID may have, so whoever
            // ends them must be able to write that entry, as for the DID's deletion.
            #[cfg(feature = "webvh")]
            if let Err(e) = crate::operations::subject_authority::require_authority_over_did(
                Some(crate::operations::subject_authority::Subjects::from_state(
                    state,
                )),
                &state.audit_sink,
                auth,
                &room_id,
                "a room's retirement",
                "trust-task",
            )
            .await
            {
                return app_error_to_reject(&doc, e);
            }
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
                hosts: Vec::new(),
                handed_off: Vec::new(),
                asked,
            };
            r.add_hosts(&hosts);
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

    // Items 4 – 8, as the retry owner carries on a retirement that stopped part way: the
    // request's hosts, then every kept host a part-finished delivery left undelivered, so a
    // repeat brings them all up to date. The answer reports the request's hosts alone.
    let targets = with_undelivered(&hosts, &rec);
    let carried = carry_on(
        state,
        Some(auth),
        &auth.did,
        &resolver,
        Some((&host_call, &presentation)),
        &targets,
        &mut rec,
        &pass,
    )
    .await;
    // The retirement is recorded and the room's keys refuse every other use: a failure from
    // here says so, and that this agent carries it on — never a code meaning nothing happened.
    let carried_on = |what: String, details: Option<Value>| {
        super::helpers::reject_with(
            &doc,
            trust_tasks_rs::RejectReason::TaskFailed {
                reason: format!(
                    "{what}. The retirement of room `{room_id}` is recorded and the room acts \
                     for nothing more; this agent carries it on, and a repeat resumes it too"
                ),
                details,
            },
        )
    };
    let (list, mut deliveries) = match carried {
        Ok(done) => done,
        Err(Stopped::List(e)) => {
            tracing::warn!(room = %room_id, error = %e,
                "the room's final revocation list could not be signed; the retirement is \
                 recorded and this agent carries it on");
            return carried_on(
                "this agent could not sign the room's final revocation list".into(),
                None,
            );
        }
        Err(Stopped::Undelivered { deliveries }) => {
            return undelivered_answer(&doc, &room_id, hosts.len(), deliveries);
        }
        Err(Stopped::Deactivation(why)) => {
            // Checked before the retirement was recorded, so not `notDeactivatable`, which
            // says nothing was signed and is not retried: the final list is signed and
            // delivered, and the retry owner, or a repeat, resumes from the record.
            tracing::warn!(room = %room_id, reason = %why,
                "the room's deactivating entry could not be signed; the retirement is \
                 recorded and this agent carries it on");
            return carried_on(
                format!(
                    "this agent could not deactivate the room's identifier ({why}); its final \
                     list is signed, and retained for every host"
                ),
                None,
            );
        }
        Err(Stopped::Store(e)) => {
            tracing::warn!(room = %room_id, error = %e,
                "a retirement step could not be read or kept; this agent carries it on");
            return carried_on(
                "a step of the retirement could not be read or kept".into(),
                None,
            );
        }
    };
    deliveries.truncate(hosts.len());

    // Item 9.
    record(state, "rooms.owner.retire", auth, &room_id).await;
    answer(&doc, &rec, &list, deliveries)
}

/// Keep in `rec` what its DID asked for of a request that held it, if that is more than the
/// record says.
async fn keep_asked(
    state: &AppState,
    rec: &mut Retirement,
    asked: rights::Asked,
) -> Result<(), AppError> {
    if asked <= rec.asked {
        return Ok(());
    }
    rec.asked = asked;
    retirement::keep(&state.room_groups_ks, rec).await
}

/// Why carrying a retirement on ([`carry_on`]) stopped. The record keeps what was done.
pub(super) enum Stopped {
    /// Item 4: the final list could not be signed — the stored key record gone, unreadable,
    /// or no longer one of the room's signing keys under the method kept, or the signature
    /// refused. No retry on a timer is known to end it.
    List(AppError),
    /// Item 5: a kept host's delivery could not be retained, so it was not sent, and the
    /// deactivation waits: a host verifies the list against the room's document, and one
    /// given it only after the deactivation may refuse it — never to be asked again. One
    /// outcome per host delivered to.
    Undelivered { deliveries: Vec<Value> },
    /// Item 6: the deactivating entry could not be signed.
    Deactivation(String),
    /// A read or a write that failed: transient.
    Store(AppError),
}

/// The answer to a retirement stopped at item 5 ([`Stopped::Undelivered`]: a host the
/// retirement keeps whose delivery could not be retained): `taskFailed`, the retirement
/// recorded and carried on, with `details.deliveries` — one outcome per host the request
/// named, then every other host delivered to whose outcome is `unreachable` (its retain
/// failed, or it did not answer).
fn undelivered_answer(
    doc: &TrustTask<Value>,
    room_id: &str,
    named: usize,
    deliveries: Vec<Value>,
) -> TrustTaskOutcome {
    let details: Vec<Value> = deliveries
        .into_iter()
        .enumerate()
        .filter(|(i, d)| *i < named || d["outcome"] == "unreachable")
        .map(|(_, d)| d)
        .collect();
    super::helpers::reject_with(
        doc,
        trust_tasks_rs::RejectReason::TaskFailed {
            reason: format!(
                "the final list's delivery to a host could not be retained, so it was not sent \
                 to that host (see `deliveries`) and room `{room_id}` is not deactivated before \
                 that host has it. The retirement is recorded and the room acts for nothing \
                 more; this agent carries it on, and a repeat resumes it too"
            ),
            details: Some(serde_json::json!({ "deliveries": details })),
        },
    )
}

/// `hosts`, then every host `rec` keeps undelivered that `hosts` does not name.
fn with_undelivered(hosts: &[String], rec: &Retirement) -> Vec<String> {
    let mut out = hosts.to_vec();
    for h in rec.undelivered() {
        if !out.contains(&h) {
            out.push(h);
        }
    }
    out
}

/// Items 4 – 8 of a recorded retirement, from wherever its record says it stopped — the one
/// implementation both the request ([`handle_retire`]) and the retry owner
/// (`room_list_delivery::resume_due`, which resumes a retirement that stopped part way with
/// no repeat) run, each under the room's [`retirement::lock`] and the
/// [`RetirementPass`](retirement::RetirementPass) of [`retirement::begin`] or
/// [`retirement::resume`]. Nothing kept is signed again: the list and the deactivating entry
/// are each signed only while the record lacks them, and kept before anything uses them.
///
/// - `signer` is the authority the final list is signed under, needed only while the
///   record lacks the list; `actor` is who the deactivation is recorded as;
/// - `hosts` are delivered to (item 5), each delivery retained first, through `deliverer` —
///   the owner persona's host call and its `admin` presentation — which only an empty
///   `hosts` may go without. A kept host whose delivery could not be retained stops it
///   before item 6 ([`Stopped::Undelivered`]).
///
/// Returns the kept list and one delivery outcome per host in `hosts`.
#[allow(clippy::too_many_arguments)]
pub(super) async fn carry_on(
    state: &AppState,
    signer: Option<&AuthClaims>,
    actor: &str,
    resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
    deliverer: Option<(&HostCall<'_>, &Value)>,
    hosts: &[String],
    rec: &mut Retirement,
    pass: &retirement::RetirementPass,
) -> Result<(RevocationList, Vec<Value>), Stopped> {
    let room_id = rec.room_id.clone();

    // Item 4: the final list, signed once and kept with the record before it goes anywhere.
    let list = sign_final_list(state, signer, rec, pass).await?;

    // Item 5: every host, before the deactivation is published.
    let delivered = match (deliverer, hosts.is_empty()) {
        (_, true) => Delivered::default(),
        (Some((host_call, presentation)), false) => {
            deliver(state, host_call, hosts, &list, presentation, rec).await
        }
        (None, false) => {
            return Err(Stopped::Store(AppError::Internal(format!(
                "room `{room_id}`'s final list has hosts to go to and no one to deliver it as"
            ))));
        }
    };

    // Every kept host handed its delivery before the deactivation (item 5's order).
    // A host past the cap whose retain failed does not stop it: nothing would carry it on,
    // so waiting would protect nothing; it is answered `unreachable` with a warning.
    let deliveries = delivered.outcomes;
    if hosts
        .iter()
        .any(|h| rec.hosts.contains(h) && !rec.handed_off.contains(h))
    {
        return Err(Stopped::Undelivered { deliveries });
    }

    // Item 6: the deactivating entry, kept before it is published.
    deactivate_and_publish(state, resolver, actor, rec, pass).await?;

    // Items 7 and 8.
    stop_and_retire_keys(state, actor, rec)
        .await
        .map_err(Stopped::Store)?;
    Ok((list, deliveries))
}

/// Item 4: the final list, signed once — only while the record lacks it — and kept in the
/// record before it goes anywhere. Returns the kept list.
pub(super) async fn sign_final_list(
    state: &AppState,
    signer: Option<&AuthClaims>,
    rec: &mut Retirement,
    pass: &retirement::RetirementPass,
) -> Result<RevocationList, Stopped> {
    if rec.list.is_none() {
        let Some(signer) = signer else {
            return Err(Stopped::List(AppError::Internal(format!(
                "no authority to sign room `{}`'s final list under",
                rec.room_id
            ))));
        };
        let list = pass.run(final_list(state, signer, rec)).await?;
        rec.list = Some(list.raw().clone());
        retirement::keep(&state.room_groups_ks, rec)
            .await
            .map_err(Stopped::Store)?;
    }
    kept_list(rec).ok_or_else(|| Stopped::Store(unreadable_list(&rec.room_id)))
}

/// Item 6: the deactivating entry, signed once — only while the record lacks it — and kept
/// before it is published; a hosted log is published once here, and then by the retry owner
/// until it is accepted.
pub(super) async fn deactivate_and_publish(
    state: &AppState,
    resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
    actor: &str,
    rec: &mut Retirement,
    pass: &retirement::RetirementPass,
) -> Result<(), Stopped> {
    let room_id = rec.room_id.clone();
    if rec.deactivation.is_none() {
        let d = pass
            .run(deactivate(state, resolver, &room_id, actor))
            .await?;
        rec.deactivation = Some(KeptDeactivation {
            method: did_method(&room_id),
            log_entry: Some(d.log_entry),
            serverless: d.serverless,
            published: false,
        });
        retirement::keep(&state.room_groups_ks, rec)
            .await
            .map_err(Stopped::Store)?;
    }
    if rec
        .deactivation
        .as_ref()
        .is_some_and(|d| !d.serverless && !d.published)
    {
        // One attempt here; `room_list_delivery` publishes it again until it is accepted.
        match publish(state, resolver, &room_id).await {
            Ok(()) => {
                if let Some(d) = rec.deactivation.as_mut() {
                    d.published = true;
                }
                retirement::keep(&state.room_groups_ks, rec)
                    .await
                    .map_err(Stopped::Store)?;
            }
            Err(e) => tracing::warn!(room = %room_id, error = %e,
                "the room's deactivation was not accepted by its hosting service yet; this \
                 agent publishes it again until it is"),
        }
    }
    Ok(())
}

/// Items 7 and 8, once the list and the deactivation are kept: stop acting for the room, then
/// retire its keys. A deactivated identifier is an answer, not a delivery failure: the
/// collector excludes it from here on.
pub(super) async fn stop_and_retire_keys(
    state: &AppState,
    actor: &str,
    rec: &mut Retirement,
) -> Result<(), AppError> {
    if rec.list.is_none() || rec.deactivation.is_none() {
        return Err(AppError::Internal(format!(
            "room `{}`'s keys are retired only once its final list and deactivation are kept",
            rec.room_id
        )));
    }
    retirement::stop_collection(&state.collection, &rec.room_id).await;
    retirement::stop_acting(&state.room_groups_ks, &state.room_key_watches, &rec.room_id).await?;
    if !rec.keys_retired {
        retirement::retire_keys(
            PersonaStores::from_state(state),
            crate::operations::keys::KeySecrets {
                imported_ks: &state.imported_ks,
                internal_ks: &state.internal_ks,
                engine: Some(&state.key_engine),
            },
            &state.audit_sink,
            actor,
            &rec.room_id,
            &rec.signing_key_record,
        )
        .await?;
        rec.keys_retired = true;
        retirement::keep(&state.room_groups_ks, rec).await?;
    }
    Ok(())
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
/// signing lock through the gated oracle, and kept as the room's list. Signed under `auth`'s
/// authority — the caller's, or the retry owner's confined to the key record's own context —
/// with the retirement's stored key record, checked again just before it signs. A list this agent
/// already signed for this retirement (kept, then the process stopped before the record
/// said so) is taken as it is: never a second final list.
async fn final_list(
    state: &AppState,
    auth: &AuthClaims,
    rec: &Retirement,
) -> Result<RevocationList, Stopped> {
    let room_id = rec.room_id.as_str();
    let _lock = revocation::signing_lock(room_id).await;
    let held = revocation::held(&state.room_groups_ks, room_id)
        .await
        .map_err(Stopped::Store)?;
    let retired_at = affinidi_time::parse_rfc3339(&rec.retired_at).map_err(|e| {
        Stopped::List(AppError::Internal(format!(
            "the retirement's own time: {e}"
        )))
    })?;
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
        return Err(Stopped::List(AppError::Internal(format!(
            "the retirement of room `{room_id}` names no verification method of the room's own \
             document for its signing key; its final list is not signed"
        ))));
    };
    // Signed with the key record the retirement began with, by its storage id — never by the
    // name the request gave, which resolves against whoever asks (a bare record of that name
    // made later, or the caller's own namespace) — and only while that record is still one
    // of the room's signing keys under that method.
    match retirement::method_of_record(
        PersonaStores::from_state(state),
        room_id,
        &rec.signing_key_record,
    )
    .await
    {
        Ok(Some(m)) if m == method => {}
        Ok(_) => {
            return Err(Stopped::List(AppError::Internal(format!(
                "key record `{}` is no longer room `{room_id}`'s signing key under `{method}`; \
                 its final list is not signed",
                rec.signing_key_record
            ))));
        }
        Err(e) => return Err(Stopped::Store(e)),
    }
    let signed_at = crate::clock::now();
    let list = revocation::sign_next_as(
        signing_context(state, auth),
        &rec.signing_key_record,
        method,
        room_id,
        held.as_ref(),
        &[Entry::Room {
            revoked_at: signed_at,
            until: None,
        }],
        signed_at,
    )
    .await
    .map_err(Stopped::List)?;
    revocation::keep(&state.room_groups_ks, &list)
        .await
        .map_err(Stopped::Store)?;
    Ok(list)
}

/// Item 5: deliver `list` to each host with `rooms/revocations/put`, presenting the owner's
/// `admin` grant, each delivery retained before it is attempted so the redelivery sweeper
/// carries on one that did not land, and the host then recorded in `rec` as handed off. One
/// outcome per host, in order.
///
/// Remote first (R2.1): a delivery whose record does not write is **not attempted** — a send
/// with no retained record would have no retry owner if it failed — and is answered
/// `unreachable` (its outcome unknown); the host stays undelivered in the record, and the
/// retry owner retains and attempts it when it next carries the retirement on.
pub(super) async fn deliver(
    state: &AppState,
    host_call: &HostCall<'_>,
    hosts: &[String],
    list: &RevocationList,
    presentation: &Value,
    rec: &mut Retirement,
) -> Delivered {
    let room_id = list.room_id().to_string();
    let mut out = Vec::with_capacity(hosts.len());
    for host in hosts {
        let outstanding = revocation::OutstandingDelivery {
            room_id: room_id.clone(),
            host: host.clone(),
            sequence: list.sequence(),
            persona: host_call.persona().to_string(),
        };
        // A host the retirement keeps is carried on by it if its retain fails. One past
        // `MAX_HOSTS` is not kept: its retained delivery is its own retry owner, so it is
        // attempted whenever that retain succeeds — and when it fails, nothing carries it on:
        // it is answered `unreachable` and warned of, and never holds the retirement back.
        // A host is kept only once durably kept: one added whose record did not write is
        // treated as one past the cap.
        let mut kept = rec.hosts.contains(host);
        if !kept && rec.add_hosts(std::slice::from_ref(host)) {
            match retirement::keep(&state.room_groups_ks, rec).await {
                Ok(()) => kept = true,
                Err(e) => {
                    tracing::warn!(room = %room_id, %host, error = %e,
                        "could not keep a host the final list goes to in the retirement");
                    rec.hosts.retain(|h| h != host);
                }
            }
        }
        if let Err(e) = revocation::retain_delivery(&state.room_groups_ks, &outstanding).await {
            if kept {
                tracing::warn!(room = %room_id, %host, error = %e,
                    "could not retain the final list's delivery, so it is not attempted; this \
                     agent retains and delivers it when it next carries the retirement on");
            } else {
                tracing::warn!(room = %room_id, %host, error = %e,
                    "the final list's delivery to a host the retirement does not keep was not \
                     retained, so it was not sent, and this agent does not carry it on; repeat \
                     the request naming it to deliver it");
            }
            out.push(serde_json::json!({ "host": host, "outcome": "unreachable" }));
            continue;
        }
        // Retained: the retry owner carries it from here. Recording that in the retirement
        // only spares a second delivery; one that fails to write is retained again and
        // delivered once more, which a host answers as a repeat.
        if kept && !rec.handed_off.contains(host) {
            rec.handed_off.push(host.clone());
            if let Err(e) = retirement::keep(&state.room_groups_ks, rec).await {
                tracing::warn!(room = %room_id, %host, error = %e,
                    "could not record the final list's retained delivery in the retirement; \
                     it may be delivered once more");
            }
        }
        out.push(
            match host_call.deliver_list(host, list, presentation).await {
                Delivery::Accepted { head, in_force_at } => serde_json::json!({
                    "host": host, "outcome": "accepted", "head": head, "inForceAt": in_force_at,
                }),
                Delivery::Refused { code, .. } => {
                    if let Err(e) =
                        revocation::drop_delivery(&state.room_groups_ks, &room_id, host).await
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
    Delivered { outcomes: out }
}

/// What [`deliver`] came to.
#[derive(Debug, Default)]
pub(super) struct Delivered {
    /// One outcome per host, in order.
    pub(super) outcomes: Vec<Value>,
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
) -> Result<crate::operations::did_webvh::deactivation::Deactivated, Stopped> {
    use crate::operations::did_webvh::WebvhDeps;
    use crate::operations::did_webvh::deactivation::{self, DeactivateFailure};
    let deps = WebvhDeps::from_app_state(state, resolver);
    // A store, seed or derivation that failed is retried on the backoff; an identifier
    // refused as it stands is a deactivation that cannot be signed.
    deactivation::deactivate_classified(&deps, room_id, actor, super::helpers::TRANSPORT_TRUST_TASK)
        .await
        .map_err(|e| match e {
            DeactivateFailure::Store(m) => Stopped::Store(AppError::Internal(m)),
            DeactivateFailure::Refused(m) => Stopped::Deactivation(m),
        })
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
) -> Result<Unbuilt, Stopped> {
    Err(Stopped::Deactivation(format!(
        "this build does not hold did:webvh identifiers, so it cannot deactivate `{room_id}`"
    )))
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
