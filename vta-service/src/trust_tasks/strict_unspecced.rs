//! Fail-closed handling for the destructive and key tasks that have no
//! published specification (VTI-B104, VTI-B105).
//!
//! A task with a published spec gets two checks on the dispatch spine before
//! its handler runs: its payload is validated against the pinned schema, and
//! the spec's SPEC §7.2 flags (`proof`, `recipient`, `issuedAt` REQUIRED) are
//! enforced. A task in `UNSPECCED_DISPATCHED_URIS` gets neither unless the
//! operator sets `policy.require_payload_schema`, which refuses every one of
//! them. Most of that list is harmless to leave open. The tasks here are not:
//! each one destroys data or changes key material, so a dropped precondition
//! or an unsigned document must be refused rather than run.
//!
//! For these tasks only, and only while they have no spec:
//!
//! - **Unknown payload members are refused** ([`refuse_unknown_members`]). A
//!   member the handler does not read (a mis-cased precondition, a confirmation
//!   flag the handler never had) would otherwise be dropped by the typed parse
//!   and the operation would run without it.
//! - **The §7.2 envelope requirements apply as if a spec declared them**
//!   ([`fallback_spec_policy`]): `proof`, `recipient` and `issuedAt` REQUIRED,
//!   not bearer. The VTA's own SDK signs every document it sends and sets both
//!   members from its `ClientIdentity`, on every transport, so its clients are
//!   unaffected.
//!
//! Once a task here is specified upstream it leaves `UNSPECCED_DISPATCHED_URIS`
//! and its pinned schema and policy take over; the census test below then
//! requires its row here to go too.

use serde_json::Value;
use trust_tasks_rs::{RejectReason, SpecPolicy, TrustTask};
use vta_sdk::trust_tasks as t;

/// Members every Trust Task payload may carry: the framework's extension point.
const FRAMEWORK_MEMBERS: &[&str] = &["ext"];

/// The unspecced destructive / key tasks, each with the payload members its
/// handler reads. Every member the VTA's SDK and CLI send for the task is here.
const STRICT_UNSPECCED: &[(&str, &[&str])] = &[
    // Replaces the active seed. `mnemonic` is optional (null or absent mints a
    // fresh one); the SDK always sends the member.
    (t::TASK_SEEDS_ROTATE_1_0, &["mnemonic"]),
    // Shortening retention lets the sweeper delete audit records.
    // `retention_days` is the alias `UpdateRetentionBody` still accepts.
    (
        t::TASK_AUDIT_UPDATE_RETENTION_1_0,
        &["retentionDays", "retention_days"],
    ),
    // The vault archival lifecycle (`VaultLifecycleBody`).
    (
        t::TASK_VAULT_ARCHIVE_0_1,
        &["id", "expectedVersion", "reason"],
    ),
    (
        t::TASK_VAULT_UNARCHIVE_0_1,
        &["id", "expectedVersion", "reason"],
    ),
    (
        t::TASK_VAULT_RESTORE_0_1,
        &["id", "expectedVersion", "reason"],
    ),
    (
        t::TASK_VAULT_PURGE_0_1,
        &["id", "expectedVersion", "reason"],
    ),
];

fn members_for(type_uri: &str) -> Option<&'static [&'static str]> {
    STRICT_UNSPECCED
        .iter()
        .find(|(uri, _)| *uri == type_uri)
        .map(|(_, members)| *members)
}

/// The SPEC §7.2 policy applied to a strict unspecced task, which has no spec
/// to declare one. `None` for every other URI.
pub(super) fn fallback_spec_policy(type_uri: &str) -> Option<SpecPolicy> {
    members_for(type_uri)?;
    Some(SpecPolicy {
        is_bearer: false,
        is_proof_required: true,
        is_recipient_required: true,
        is_issued_at_required: true,
    })
}

/// Refuse a strict unspecced task whose payload carries a member its handler
/// does not read. `None` proceeds (including for every other URI, and for a
/// payload that is not an object, which the handler's typed parse refuses).
pub(super) fn refuse_unknown_members(
    type_uri: &str,
    doc: &TrustTask<Value>,
) -> Option<RejectReason> {
    let allowed = members_for(type_uri)?;
    let obj = doc.payload.as_object()?;
    let unknown = obj
        .keys()
        .any(|k| !allowed.contains(&k.as_str()) && !FRAMEWORK_MEMBERS.contains(&k.as_str()));
    if !unknown {
        return None;
    }
    // The member name is the caller's text: kept off the log, and not echoed.
    tracing::info!(
        type_uri,
        "unspecced destructive task refused: unknown payload member"
    );
    Some(RejectReason::MalformedRequest {
        reason: format!(
            "the payload for `{type_uri}` carries a member this VTA does not read; \
             it refuses unknown members on this task rather than ignore them"
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{build_signing_test_app_state, super_admin_claims};
    use crate::trust_tasks::transport::TransportConfidentiality;
    use serde_json::json;

    /// A row here is only meaningful while its task has no spec: once one is
    /// published, the pinned schema and policy replace it.
    #[test]
    fn every_strict_task_is_still_unspecced() {
        for (uri, _) in STRICT_UNSPECCED {
            assert!(
                super::super::UNSPECCED_DISPATCHED_URIS.contains(uri),
                "`{uri}` is no longer in UNSPECCED_DISPATCHED_URIS — its spec now \
                 governs it; remove its row from STRICT_UNSPECCED"
            );
            assert!(
                vti_specs::schema_index::spec_policy_for(uri).is_none(),
                "`{uri}` has a published policy now; remove its row"
            );
        }
    }

    /// The payload each task's SDK client method sends, plus a valid baseline
    /// for the refusal test.
    fn sdk_payloads() -> Vec<(&'static str, Value)> {
        vec![
            (t::TASK_SEEDS_ROTATE_1_0, json!({ "mnemonic": null })),
            (
                t::TASK_AUDIT_UPDATE_RETENTION_1_0,
                json!({ "retentionDays": 30 }),
            ),
            (
                t::TASK_VAULT_ARCHIVE_0_1,
                json!({ "id": "e1", "expectedVersion": 1, "reason": "r" }),
            ),
            (
                t::TASK_VAULT_UNARCHIVE_0_1,
                json!({ "id": "e1", "expectedVersion": 1, "reason": "r" }),
            ),
            (
                t::TASK_VAULT_RESTORE_0_1,
                json!({ "id": "e1", "expectedVersion": 1, "reason": "r" }),
            ),
            (
                t::TASK_VAULT_PURGE_0_1,
                json!({ "id": "e1", "expectedVersion": 1, "reason": "r" }),
            ),
        ]
    }

    fn doc_for(uri: &str, payload: Value) -> TrustTask<Value> {
        serde_json::from_value(json!({
            "id": "urn:uuid:00000000-0000-0000-0000-000000000001",
            "type": uri,
            "payload": payload,
        }))
        .expect("document parses")
    }

    #[test]
    fn the_members_the_sdk_sends_are_accepted() {
        for (uri, payload) in sdk_payloads() {
            assert!(
                refuse_unknown_members(uri, &doc_for(uri, payload.clone())).is_none(),
                "{uri} refused the SDK's own payload {payload}"
            );
        }
        let with_ext = doc_for(t::TASK_VAULT_PURGE_0_1, json!({ "id": "e1", "ext": {} }));
        assert!(refuse_unknown_members(t::TASK_VAULT_PURGE_0_1, &with_ext).is_none());
    }

    #[test]
    fn other_tasks_are_untouched() {
        let doc = doc_for(t::TASK_SEEDS_LIST_1_0, json!({ "anything": true }));
        assert!(refuse_unknown_members(t::TASK_SEEDS_LIST_1_0, &doc).is_none());
        assert!(fallback_spec_policy(t::TASK_SEEDS_LIST_1_0).is_none());
    }

    async fn dispatch(state: &crate::server::AppState, doc: TrustTask<Value>) -> Value {
        let body = serde_json::to_vec(&doc).expect("serialise");
        let outcome = super::super::dispatch_trust_task_core(
            state,
            &super_admin_claims(),
            &body,
            TransportConfidentiality::HopByHop,
        )
        .await;
        serde_json::from_slice(&outcome.body).expect("a response document")
    }

    async fn conforming(
        state: &crate::server::AppState,
        uri: &str,
        payload: Value,
    ) -> TrustTask<Value> {
        let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
        let mut doc: TrustTask<Value> = serde_json::from_value(json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": uri,
            "issuer": crate::test_support::test_admin_did().0,
            "recipient": vta_did,
            "issuedAt": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            "payload": payload,
        }))
        .expect("envelope deserialises");
        crate::test_support::sign_as_test_admin(&mut doc);
        doc
    }

    /// VTI-B104: on every strict task, a payload with an unknown member is
    /// refused on the wire as `malformedRequest` — through the full spine, as
    /// a super-admin with a signed, addressed document, so nothing but the
    /// unknown member stands between the request and the handler.
    #[tokio::test]
    async fn vti_b104_an_unknown_member_is_refused_on_every_strict_task() {
        let (state, _dir) = build_signing_test_app_state().await;
        for (uri, mut payload) in sdk_payloads() {
            payload["confirmPurge"] = json!(true);
            let doc = conforming(&state, uri, payload).await;
            let reply = dispatch(&state, doc).await;
            assert_eq!(
                reply["payload"]["code"], "malformedRequest",
                "{uri} must refuse an unknown member, got: {reply}"
            );
            assert!(
                reply["payload"]["message"]
                    .as_str()
                    .unwrap_or_default()
                    .contains("does not read")
                    || reply.to_string().contains("does not read"),
                "{uri} refused for another reason: {reply}"
            );
        }
    }

    /// VTI-B105: an unsigned document for a strict task is refused
    /// (`proofRequired`), and one with no in-band recipient is refused, though
    /// the task has no spec to declare either.
    #[tokio::test]
    async fn vti_b105_strict_tasks_require_a_proof_and_a_recipient() {
        let (state, _dir) = build_signing_test_app_state().await;
        for (uri, payload) in sdk_payloads() {
            let mut unsigned = conforming(&state, uri, payload.clone()).await;
            unsigned.proof = None;
            let reply = dispatch(&state, unsigned).await;
            assert_eq!(
                reply["payload"]["code"], "proofRequired",
                "{uri} must refuse an unsigned document, got: {reply}"
            );

            let vta_did = state.config.read().await.vta_did.clone().expect("vta_did");
            let mut no_recipient: TrustTask<Value> = serde_json::from_value(json!({
                "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                "type": uri,
                "issuer": crate::test_support::test_admin_did().0,
                "issuedAt": chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
                "payload": payload,
            }))
            .expect("envelope deserialises");
            crate::test_support::sign_as_test_admin(&mut no_recipient);
            let reply = dispatch(&state, no_recipient).await;
            assert_ne!(
                reply["type"],
                format!("{uri}#response"),
                "{uri} ran with no in-band recipient (VTA {vta_did}): {reply}"
            );
            assert_eq!(
                reply["payload"]["code"], "malformedRequest",
                "{uri} must refuse a document with no recipient, got: {reply}"
            );
        }
    }

    /// The SDK's own document — signed, addressed, issued now, carrying only
    /// the members its client method sends — still reaches the handler.
    #[tokio::test]
    async fn a_conforming_sdk_document_still_reaches_the_handler() {
        let (state, _dir) = build_signing_test_app_state().await;
        for (uri, payload) in sdk_payloads() {
            let doc = conforming(&state, uri, payload).await;
            let reply = dispatch(&state, doc).await;
            let code = reply["payload"]["code"].as_str().unwrap_or_default();
            assert!(
                !matches!(code, "malformedRequest" | "proofRequired" | "proofInvalid"),
                "{uri} refused the SDK's document at the envelope: {reply}"
            );
        }
    }
}
