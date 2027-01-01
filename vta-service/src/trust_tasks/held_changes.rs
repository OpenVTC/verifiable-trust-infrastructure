//! The notices of a change to keys a service holds, and the service's answers
//! (`vta/contexts/secrets/changed` and `vta/contexts/secrets/adopted`, 0.2 and,
//! for keys removed without waiting for the service, 0.3; VTI-KEY-228,
//! VTI-KEY-229, VTI-KEY-233). What a change is, and what an answer must prove,
//! is `operations::dids::held_change`; this module sends and receives.
//!
//! **Sending.** The push engine is the one retry owner
//! (`messaging::push`): [`send_due`], on its sweep, queues a notice that is
//! owed and that no push carries, and the engine repeats it, each time as a
//! new document with fresh challenges ([`reissue`]), until the holder answers
//! or the change moves on ([`still_owed`]). A restart loses nothing: the
//! change and the push are both stored, and a push lost to a restore is queued
//! again.
//!
//! **A notice never depends on the keys it is about.** It goes to the holder's
//! own credential, and is not sent to one that can be reached only through the
//! DID being changed.

use std::time::Duration;

use serde_json::Value;
use trust_tasks_rs::{RejectReason, TrustTask};
use vti_specs::vta::contexts::secrets::{
    adopted::{v0_2 as adopted, v0_3 as adopted_v0_3},
    changed::{v0_2 as changed, v0_3 as changed_v0_3},
};

use super::helpers::{
    TrustTaskOutcome, app_error_to_reject, reject_declared_as_declared, reject_with,
    success_response,
};
use crate::auth::AuthClaims;
use crate::operations::did_webvh::holder_guard;
use crate::operations::dids::held_change::{
    self, Answer, Gate, HeldChange, Outgoing, Proof, Refusal, Stores,
};
use crate::server::AppState;

/// How long the push engine repeats one notice. A change still waiting after
/// that gets a new one.
const DELIVER_FOR: Duration = Duration::from_secs(7 * 86_400);

fn stores<'a>(state: &'a AppState, mediator_did: Option<&'a str>) -> Stores<'a> {
    Stores {
        webvh_ks: &state.webvh_ks,
        acl_ks: &state.acl_ks,
        mediator_did,
        resolver: state.did_resolver.as_ref(),
        audit: Some(&state.audit_sink),
    }
}

async fn mediator_did(state: &AppState) -> Option<String> {
    holder_guard::mediator_did(&*state.config.read().await).map(str::to_owned)
}

// ── Answers ─────────────────────────────────────────────────────────────────

/// `vta/contexts/secrets/adopted/0.2` and `0.3`: a holder of record says it has done
/// what a notice asked, and proves it holds the new keys.
///
/// The dispatch spine has verified the document's proof, that its `issuer` is
/// the sender, its `issuedAt` and that it was not seen before. A repeat under
/// a new `id` is answered as the first was.
#[allow(deprecated)] // 0.4 adds what a holder declines, which is not served yet.
pub(super) async fn handle_adopted(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> TrustTaskOutcome {
    let at_0_3 =
        doc.type_uri.to_string() == vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_ADOPTED_0_3;
    let parsed = match at_0_3 {
        true => super::helpers::parse_payload::<adopted_v0_3::Payload>(&doc).map(drop),
        false => super::helpers::parse_payload::<adopted::Payload>(&doc).map(drop),
    };
    if let Err(resp) = parsed {
        return resp;
    }
    // As for the bundle this answers: a holder with an ML-DSA key signs with it.
    if let Err(why) = super::external::require_post_quantum_signer(state, &doc, &auth.did).await {
        return reject_with(&doc, RejectReason::PermissionDenied { reason: why });
    }
    // That resolved the caller's DID, and its entry may have changed since.
    if let Err(e) = crate::auth::standing::recheck(auth).await {
        return super::helpers::app_error_to_reject(&doc, e);
    }
    let Some(answer) = read_answer(&doc.payload) else {
        return refuse(&doc, &Refusal::ProofFailed);
    };
    let mediator = mediator_did(state).await;
    let channel = super::transport::audit_channel();
    match held_change::answer(
        stores(state, mediator.as_deref()),
        &state.audit_sink,
        &auth.did,
        channel,
        &answer,
    )
    .await
    {
        Ok(recorded) => {
            if recorded.new {
                tracing::info!(
                    did = %answer.did,
                    change = %answer.change_id,
                    phase = answer.gate.as_str(),
                    holder = %auth.did,
                    "a holder of record answered a key change"
                );
            }
            let mut payload = serde_json::json!({
                "changeId": answer.change_id,
                "phase": answer.gate.as_str(),
                "recordedAt": held_change::rfc3339(recorded.at),
            });
            if let Some(at) = recorded.next_notice_after {
                payload["nextNoticeAfter"] = held_change::rfc3339(at).into();
            }
            let answered = match at_0_3 {
                true => serde_json::from_value::<adopted_v0_3::Response>(payload)
                    .map(|r| success_response(&doc, r)),
                false => serde_json::from_value::<adopted::Response>(payload)
                    .map(|r| success_response(&doc, r)),
            };
            answered.unwrap_or_else(|e| {
                reject_with(
                    &doc,
                    RejectReason::InternalError {
                        reason: format!("the response does not match its schema: {e}"),
                    },
                )
            })
        }
        Err(Refusal::Failed(e)) => app_error_to_reject(&doc, e),
        Err(refusal) => {
            record_refused(state, auth, &answer, channel, &refusal).await;
            refuse(&doc, &refusal)
        }
    }
}

/// `None` for a proof no key could have made: a member of neither form, or a
/// value that is not base64url.
fn read_answer(v: &Value) -> Option<Answer> {
    use base64::Engine as _;
    let text = |v: &Value, m: &str| v.get(m).and_then(Value::as_str).map(str::to_owned);
    let mut proofs = Vec::new();
    for p in v
        .get("proofs")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
    {
        let proof = match (text(p, "signature"), text(p, "value")) {
            (Some(s), None) => Proof::Signature(s),
            (None, Some(v)) => Proof::Value(
                base64::engine::general_purpose::URL_SAFE_NO_PAD
                    .decode(v)
                    .ok()?,
            ),
            _ => return None,
        };
        proofs.push((text(p, "keyId")?, proof));
    }
    Some(Answer {
        change_id: text(v, "changeId")?,
        did: text(v, "did")?,
        gate: serde_json::from_value::<Gate>(v.get("phase")?.clone()).ok()?,
        bundle_digest: text(v, "bundleDigest")?,
        proofs,
    })
}

fn refuse(doc: &TrustTask<Value>, refusal: &Refusal) -> TrustTaskOutcome {
    use adopted::error_codes as code;
    let (code, message) = match refusal {
        Refusal::NotHolderOfRecord => (
            code::NOT_HOLDER_OF_RECORD,
            "the sender is not a holder of record of this DID here",
        ),
        Refusal::UnknownChange => (
            code::UNKNOWN_CHANGE,
            "no open change with this changeId waits for you; fetch your keys and use them as \
             their states say",
        ),
        Refusal::PhaseOutOfOrder => (
            code::PHASE_OUT_OF_ORDER,
            "the change does not wait for this answer",
        ),
        Refusal::ProofFailed => (
            code::PROOF_FAILED,
            "the proofs do not answer every challenge of one notice, or are not wanted in this \
             phase; fetch the keys again and answer the newest notice",
        ),
        Refusal::BundleMismatch => (
            code::BUNDLE_MISMATCH,
            "bundleDigest does not name a bundle released to you that holds this phase's keys in \
             the states it needs; fetch the keys again",
        ),
        Refusal::Failed(_) => {
            return reject_with(
                doc,
                RejectReason::InternalError {
                    reason: "the answer could not be recorded".into(),
                },
            );
        }
    };
    reject_declared_as_declared(doc, code, message)
}

/// An answer refused is on record too: one from a credential that is no
/// holder's, or whose proofs fail, may be somebody trying to have a key
/// published.
async fn record_refused(
    state: &AppState,
    auth: &AuthClaims,
    answer: &Answer,
    channel: &str,
    refusal: &Refusal,
) {
    let forged = matches!(refusal, Refusal::NotHolderOfRecord | Refusal::ProofFailed);
    tracing::warn!(
        security_alert = forged,
        did = %answer.did,
        change = %answer.change_id,
        phase = answer.gate.as_str(),
        sender = %auth.did,
        why = refusal.as_str(),
        "refused an answer to a key change"
    );
    if let Err(e) = vta_audit::record_with_detail(
        &state.audit_sink,
        held_change::ANSWERED_ACTION,
        &auth.did,
        Some(&answer.did),
        "denied",
        Some(channel),
        None,
        Some(&format!(
            "change={}; phase={}; refused={}",
            answer.change_id,
            answer.gate.as_str(),
            refusal.as_str()
        )),
    )
    .await
    {
        tracing::warn!(error = %e, "the refusal of an answer to a key change was not audited");
    }
}

// ── Notices ─────────────────────────────────────────────────────────────────

/// How long a request that revoked a key waits for its holders' notices to be
/// queued. What is not done by then the reconciler does.
const TELL_WITHIN: Duration = Duration::from_secs(5);

/// Held while notices are opened and queued: two passes at once would open,
/// audit and send the same ones.
static SENDING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Open the notice of every revocation whose holders are still to be told, and
/// queue it. Run after a revocation is applied and on every reconciler pass;
/// what fails is logged and tried again on the next. It may be stopped
/// anywhere.
pub(crate) async fn tell_revoked(state: &AppState) {
    use crate::operations::did_webvh::{key_role_append::AppendDeps, revocation_notices};
    let Some(resolver) = state.did_resolver.as_ref() else {
        return;
    };
    // A snapshot: finding whether a holder can be reached may use the network.
    let config = state.config.read().await.clone();
    let deps = AppendDeps::from_app_state(state, &config, resolver);
    let _sending = SENDING.lock().await;
    match revocation_notices::open_owed(&deps, &super::contexts::export_deps(state)).await {
        Ok(0) => {}
        Ok(_) => queue_due(state).await,
        Err(e) => {
            tracing::warn!(error = %e, "the revocations services are owed notice of could not be read");
        }
    }
}

/// [`tell_revoked`] for the request that revoked the key, which is applied
/// whatever becomes of this and is not held up by it.
pub(super) async fn tell_revoked_soon(state: &AppState) {
    if tokio::time::timeout(TELL_WITHIN, Box::pin(tell_revoked(state)))
        .await
        .is_err()
    {
        tracing::warn!("the holders of a revoked key are not told yet; the next pass goes on");
    }
}

/// [`send_due`] for the request that started a phase, which does not wait for
/// it longer than this: the sweep of the push engine is behind it.
pub(super) async fn send_due_soon(state: &AppState) {
    if tokio::time::timeout(TELL_WITHIN, Box::pin(send_due(state)))
        .await
        .is_err()
    {
        tracing::warn!("the holders of a changed key are not told yet; the next sweep goes on");
    }
}

/// Audit the revocations and removals [`held_change::prune`] stopped asking
/// about.
pub(crate) async fn record_unanswered(state: &AppState, ended: &[(String, HeldChange)]) {
    let actor = state.config.read().await.vta_did.clone();
    for (did, c) in ended {
        let silent: Vec<&str> = c
            .holders
            .iter()
            .filter(|h| h.left_at.is_none() && !h.has_met(c.phase.gate()))
            .map(|h| h.entry.as_str())
            .collect();
        let replaced = c.replaced.iter().map(|k| k.key_id.as_str());
        let keys: Vec<&str> = c
            .remove
            .iter()
            .map(|k| k.key_id.as_str())
            .chain(replaced)
            .collect();
        if let Err(e) = vta_audit::record_with_detail(
            &state.audit_sink,
            held_change::UNANSWERED_ACTION,
            actor.as_deref().unwrap_or("vta"),
            Some(did),
            "failure",
            None,
            Some(&c.context_id),
            Some(&format!(
                "change={}; {}={}; unanswered={}",
                c.change_id,
                if c.is_removal() { "removed" } else { "revoked" },
                keys.join(","),
                silent.join(",")
            )),
        )
        .await
        {
            tracing::warn!(error = %e, "an unanswered key change was not audited");
        }
    }
}

/// Put on record, once for each, the holders that have not answered a removal in
/// the time they were given: as far as this VTA can tell, they do not know of it
/// (`changed/0.3`, *Removal without the holder's switch*). A service that knows
/// 0.2 alone is one, and there is nothing to do about it here, so no alert.
pub(crate) async fn record_silent(state: &AppState) {
    let all = match held_change::all(&state.webvh_ks).await {
        Ok(all) => all,
        Err(e) => {
            tracing::warn!(error = %e, "key changes not read; who is not told is not on record");
            return;
        }
    };
    let now = crate::clock::now_secs();
    let actor = state.config.read().await.vta_did.clone();
    let mut silent = Vec::new();
    for (did, changes) in &all {
        for c in changes {
            silent.extend(c.silent(now).map(|entry| (did, c, entry)));
        }
    }
    for (did, c, entry) in silent {
        let audited = vta_audit::record_with_detail(
            &state.audit_sink,
            crate::operations::did_webvh::revocation_notices::TOLD_OF_REMOVAL_ACTION,
            actor.as_deref().unwrap_or("vta"),
            Some(did),
            "failure",
            None,
            Some(&c.context_id),
            Some(&format!(
                "change={}; notTold={entry}: no answer in time; it loads the right keys at \
                     its next fetch, and its operator can restart it for that",
                c.change_id
            )),
        )
        .await;
        let noted = match audited {
            Ok(()) => held_change::note_silent(&state.webvh_ks, did, &c.change_id, entry).await,
            Err(e) => Err(e),
        };
        if let Err(e) = noted {
            tracing::warn!(error = %e, "a holder that did not answer was not put on record");
        }
    }
}

/// Queue every notice that is owed and that no push carries. Run on the push
/// engine's sweep, and by the operation that starts a phase.
pub(crate) async fn send_due(state: &AppState) {
    let _sending = SENDING.lock().await;
    queue_due(state).await;
}

async fn queue_due(state: &AppState) {
    let (all, left) = match held_change::refresh(stores(state, None)).await {
        Ok((all, _)) if all.is_empty() => return,
        Ok(read) => read,
        Err(e) => {
            tracing::warn!(error = %e, "key changes not read; no notice queued");
            return;
        }
    };
    for l in &left {
        record_left(state, l).await;
    }
    let in_flight =
        match vti_common::trust_task_push::unsettled_threads(&state.trust_task_pushes_ks).await {
            Ok(threads) => threads,
            Err(e) => {
                tracing::warn!(error = %e, "push records not read; no key-change notice queued");
                return;
            }
        };
    let now = crate::clock::now_secs();
    for (did, changes) in &all {
        for (did, change, entry) in held_change::due(did, changes, &in_flight, now) {
            match send(state, &did, &change, &entry).await {
                Ok(Some(push)) => {
                    tracing::info!(did, change, entry, push, "key-change notice queued");
                }
                Ok(None) => {
                    tracing::debug!(
                        did,
                        change,
                        entry,
                        "no key-change notice sent: the holder left, or it answered"
                    );
                }
                Err(e) => tracing::warn!(
                    did,
                    change,
                    entry,
                    error = %e,
                    "key-change notice not queued; it is tried again"
                ),
            }
        }
    }
}

/// Whoever had the old keys left without saying that it uses the new ones, or
/// that it destroyed the old: an operator should know.
async fn record_left(state: &AppState, left: &held_change::Left) {
    tracing::warn!(
        did = %left.did,
        change = %left.change_id,
        entry = %left.entry,
        entirely = left.entirely,
        "a holder lost a DID's keys during a key change; it is not waited for"
    );
    let actor = state.config.read().await.vta_did.clone();
    if let Err(e) = vta_audit::record_with_detail(
        &state.audit_sink,
        held_change::LEFT_ACTION,
        actor.as_deref().unwrap_or("vta"),
        Some(&left.did),
        "success",
        None,
        Some(&left.context_id),
        Some(&left.detail()),
    )
    .await
    {
        tracing::warn!(error = %e, "a holder that left a key change was not audited");
    }
}

/// Make, sign and queue one notice. `Ok(None)` when it is no longer owed.
async fn send(
    state: &AppState,
    log_did: &str,
    change_id: &str,
    entry: &str,
) -> Result<Option<String>, String> {
    let Some(vta_did) = state.config.read().await.vta_did.clone() else {
        return Err("no VTA DID".into());
    };
    let mediator = mediator_did(state).await;
    let Some(notice) = held_change::make_notice(
        stores(state, mediator.as_deref()),
        log_did,
        change_id,
        entry,
    )
    .await
    .map_err(|e| e.to_string())?
    else {
        return Ok(None);
    };
    let sent = queue(state, &notice, mediator.as_deref(), &vta_did).await;
    // One that is queued and not noted is in flight, so not sent twice.
    let noted = held_change::noted(&state.webvh_ks, log_did, &notice.thread, sent.is_ok());
    if let Err(e) = noted.await {
        tracing::warn!(did = log_did, error = %e, "an attempt at a key-change notice was not noted");
    }
    sent.map(Some)
}

fn is_removed(payload: &Value) -> bool {
    payload["phase"] == "removed"
}

/// A removal's notice is 0.3's, which 0.2 has no phase for. Every other one is
/// the same in both, and goes in 0.2, which the services of today read. A
/// service that knows 0.2 alone ignores a removal's: nothing waits for it, and
/// it gets the right keys at its next fetch.
fn notice_type(payload: &Value) -> &'static str {
    match is_removed(payload) {
        true => vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_CHANGED_0_3,
        false => vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_CHANGED_0_2,
    }
}

async fn queue(
    state: &AppState,
    notice: &Outgoing,
    mediator_did: Option<&str>,
    vta_did: &str,
) -> Result<String, String> {
    check(state, notice, mediator_did).await?;
    let mut doc = serde_json::json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": notice_type(&notice.payload),
        "issuer": vta_did,
        "recipient": notice.recipient,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "threadId": notice.thread,
        "payload": notice.payload,
    });
    if !super::sign_outbound_request(state, &mut doc).await {
        return Err("the notice could not be signed".into());
    }
    crate::messaging::push::push_trust_task_until_answered(
        state,
        &notice.recipient,
        doc,
        DELIVER_FOR,
    )
    .await
    .map_err(|e| e.to_string())
}

/// What must hold of a notice about to be sent: it is one the specification
/// allows, and neither it nor its way to the holder depends on the DID whose
/// keys it is about.
#[allow(deprecated)] // 0.4 adds what a holder declines, which is not served yet.
async fn check(
    state: &AppState,
    notice: &Outgoing,
    mediator_did: Option<&str>,
) -> Result<(), String> {
    let did = if is_removed(&notice.payload) {
        serde_json::from_value::<changed_v0_3::Payload>(notice.payload.clone())
            .map(|p| p.did.to_string())
    } else {
        serde_json::from_value::<changed::Payload>(notice.payload.clone())
            .map(|p| p.did.to_string())
    }
    .map_err(|e| format!("the notice does not match its schema: {e}"))?;
    if mediator_did.is_some_and(|m| holder_guard::same_identity(&did, m)) {
        return Err(format!(
            "a notice about {did}'s keys cannot be sent with those keys"
        ));
    }
    held_change::check_reach(stores(state, mediator_did), &[did], &notice.recipient).await
}

/// `did`, `threadId` and `recipient` of a pushed notice; `None` for any other
/// document.
fn notice_of(document: &Value) -> Option<(&str, &str, &str)> {
    let types = [
        vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_CHANGED_0_2,
        vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_CHANGED_0_3,
    ];
    if !types.contains(&document.get("type")?.as_str()?) {
        return None;
    }
    Some((
        document.pointer("/payload/did")?.as_str()?,
        document.get("threadId")?.as_str()?,
        document.get("recipient")?.as_str()?,
    ))
}

/// Whether the push engine should go on sending `document`; `None` when it is
/// no key-change notice.
pub(crate) async fn still_owed(state: &AppState, document: &Value) -> Option<bool> {
    let (did, thread, recipient) = notice_of(document)?;
    match held_change::still_owed(stores(state, None), did, thread, recipient).await {
        // A change that is no longer kept is owed nothing.
        Ok(owed) => Some(owed.unwrap_or(false)),
        Err(e) => {
            // A store fault is not an answer: keep the notice going.
            tracing::warn!(did, error = %e, "key change not read");
            Some(true)
        }
    }
}

/// Give a repeated notice fresh challenges before it is signed. Nothing for
/// any other document.
pub(crate) async fn reissue(state: &AppState, next: &mut Value) -> Result<(), String> {
    let Some((did, thread, recipient)) = notice_of(next) else {
        return Ok(());
    };
    let change_id = next
        .pointer("/payload/changeId")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let mediator = mediator_did(state).await;
    let stores = stores(state, mediator.as_deref());
    let notice = held_change::renew_notice(stores, did, change_id, thread)
        .await
        .map_err(|e| e.to_string())?
        .filter(|n| n.recipient == recipient)
        .ok_or("the notice is no longer owed")?;
    check(state, &notice, mediator.as_deref()).await?;
    next["payload"] = notice.payload;
    Ok(())
}
