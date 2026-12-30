//! Issued-credential lifecycle trust-task slice
//! (`spec/vta/credentials/{issue,revoke,list}`).
//!
//! Mints a VTA-signed, scoped, time-boxed W3C Verifiable Credential to a holder
//! DID and revokes it by id. Distinct from the credential-vault slice
//! ([`super::cred_vault`]), which stores credentials the holder *holds*; here the
//! VTA is the issuer and signs the VC with its own `{vta_did}#key-0` key (see
//! [`crate::operations::credentials`]).
//!
//! Both handlers are:
//! - **Super-admin only**, through
//!   `operations::key_custody::require_instance_authority`, which audits a
//!   refusal. The credential is signed with the VTA's own `#key-0` over
//!   caller-chosen claims, so issuing or revoking one is the VTA speaking as
//!   itself. No context's authority covers that, and a role-only check let a
//!   context-scoped admin do it (see `docs/05-design-notes/key-custody.md`).
//! - **Step-up-gated** — operator AAL2 via [`super::step_up::require_step_up`]
//!   with the `credentials/issue` / `credentials/revoke` op-classes, the exact
//!   pattern `acl::handle_create` (`op::ACL_GRANT`) uses.
//! - **Audited** — `credentials.issue` / `credentials.revoke` via
//!   [`crate::audit::record`].

use serde_json::{Value, json};
use trust_tasks_rs::TrustTask;
use vti_specs::vta::credentials::issue::v0_2::error_codes::VALIDITY_TOO_LONG;

use vta_sdk::protocols::credentials_issuance::{
    IssueCredentialBody, IssueCredentialResponse, ListCredentialsBody, RevokeCredentialBody,
    RevokeCredentialResponse,
};

use crate::audit;
use crate::auth::AuthClaims;
use crate::operations::credentials::{self, IssueParams, IssueRefusal};
use crate::server::AppState;

use super::helpers::{
    TRANSPORT_TRUST_TASK, app_error_to_reject, parse_payload, reject_declared_with_details,
    success_response,
};

/// Handler for `spec/vta/credentials/issue/0.2`.
pub(super) async fn handle_issue(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> super::helpers::TrustTaskOutcome {
    // 1. Authority gate (before the step-up gate, so a caller lacking it gets a
    //    permission error rather than a step-up prompt, the same ordering as
    //    `acl::handle_create`). Super-admin, not admin: the credential is signed
    //    with the VTA's own `#key-0` over caller-chosen claims for any holder, so
    //    it is the VTA vouching as itself, which no context's authority covers.
    //    A role-only check let a context-scoped admin mint VTA-signed VCs (key
    //    custody sweep after FTL-29904). The refusal is audited.
    if let Err(e) = crate::operations::key_custody::require_instance_authority(
        auth,
        "credentials.issue",
        &state.audit_sink,
        TRANSPORT_TRUST_TASK,
    )
    .await
    {
        return app_error_to_reject(&doc, e);
    }
    // 2. Operator step-up (credentials/issue floor) — enforced centrally by the PDP gate.
    // 3. Parse the request body.
    let req: IssueCredentialBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    // 4. Mint + store the credential.
    let origin_id = doc.id.to_string();
    let record = match credentials::issue_credential(
        state,
        auth,
        IssueParams {
            holder: &req.holder,
            claims: &req.claims,
            credential_type: req.credential_type.as_deref(),
            validity_seconds: req.validity_seconds,
        },
        Some(&origin_id),
    )
    .await
    {
        Ok(r) => r,
        Err(IssueRefusal::ValidityTooLong {
            requested_seconds,
            max_seconds,
            latest,
        }) => {
            let message = format!(
                "the credential may not outlast the caller's own access-control entry: \
                 validUntil no later than {latest}"
            );
            let details = json!({
                "requestedSeconds": requested_seconds,
                "maxSeconds": max_seconds,
            });
            return reject_declared_with_details(&doc, VALIDITY_TOO_LONG, message, details);
        }
        Err(IssueRefusal::App(e)) => return app_error_to_reject(&doc, e),
    };

    // 5. Audit (`detail` carries the operator-supplied purpose, like the vault
    //    slice records its `reason`).
    if let Err(e) = audit::record_with_detail(
        &state.audit_sink,
        "credentials.issue",
        &auth.did,
        Some(&record.id),
        "success",
        Some(TRANSPORT_TRUST_TASK),
        None,
        req.purpose.as_deref(),
    )
    .await
    {
        tracing::warn!(error = %e, "audit record failed for credentials.issue");
    }

    success_response(
        &doc,
        IssueCredentialResponse {
            credential_id: record.id,
            credential: record.credential,
            expires_at: record.expires_at,
            issued_at: Some(record.issued_at),
        },
    )
}

/// Handler for `spec/vta/credentials/revoke/0.1`.
pub(super) async fn handle_revoke(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> super::helpers::TrustTaskOutcome {
    // Super-admin: revocation takes a VTA-issued credential out of force for
    // every relying party, whichever context asked for it to be issued.
    if let Err(e) = crate::operations::key_custody::require_instance_authority(
        auth,
        "credentials.revoke",
        &state.audit_sink,
        TRANSPORT_TRUST_TASK,
    )
    .await
    {
        return app_error_to_reject(&doc, e);
    }
    // Step-up (credentials/revoke floor) is enforced centrally by the PDP gate.
    let req: RevokeCredentialBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let revoked_at = match credentials::revoke_credential(
        state,
        &req.credential_id,
        req.reason.as_deref(),
    )
    .await
    {
        Ok(ts) => ts,
        Err(e) => return app_error_to_reject(&doc, e),
    };

    if let Err(e) = audit::record_with_detail(
        &state.audit_sink,
        "credentials.revoke",
        &auth.did,
        Some(&req.credential_id),
        "success",
        Some(TRANSPORT_TRUST_TASK),
        None,
        req.reason.as_deref(),
    )
    .await
    {
        tracing::warn!(error = %e, "audit record failed for credentials.revoke");
    }

    success_response(
        &doc,
        RevokeCredentialResponse {
            credential_id: req.credential_id,
            revoked_at,
        },
    )
}

/// Handler for `spec/vta/credentials/list/0.2`.
///
/// ## Why this is gated the way it is
///
/// `issue` and `revoke` are super-admin plus a step-up floor, because each
/// changes what a holder can prove. This is a read, so it carries no step-up
/// (a gate that fires on every page of a list is a gate people learn to clear
/// without reading), but it takes the same **authority** gate as its siblings.
///
/// The records it returns are the VTA's own instance-level issuances: signed
/// with `#key-0`, belonging to no context, and carrying no context to filter on.
/// A role-only gate (`require_manage`) let a context-narrowed admin or initiator
/// read the holder DIDs, types and statuses of every one of them (VTI-B072), a
/// map of the issuer's holder set that no context's authority covers. Reading
/// the instance's issuance log therefore needs instance authority, and the
/// refusal is audited.
pub(super) async fn handle_list(
    state: &AppState,
    auth: &AuthClaims,
    doc: TrustTask<Value>,
) -> super::helpers::TrustTaskOutcome {
    if let Err(e) = crate::operations::key_custody::require_instance_authority(
        auth,
        "credentials.list",
        &state.audit_sink,
        TRANSPORT_TRUST_TASK,
    )
    .await
    {
        return app_error_to_reject(&doc, e);
    }
    let req: ListCredentialsBody = match parse_payload(&doc) {
        Ok(r) => r,
        Err(resp) => return resp,
    };

    let page = match credentials::list_issued(state, &req).await {
        Ok(p) => p,
        Err(e) => return app_error_to_reject(&doc, e),
    };

    // Audited like the mutating siblings. A read that maps the holder set is
    // worth a trail entry even though it changes nothing — "who enumerated the
    // issuance log, and when" is exactly the question an incident review asks,
    // and it cannot be answered afterwards if nothing recorded it.
    if let Err(e) = audit::record_with_detail(
        &state.audit_sink,
        "credentials.list",
        &auth.did,
        req.holder.as_deref(),
        "success",
        Some(TRANSPORT_TRUST_TASK),
        None,
        None,
    )
    .await
    {
        tracing::warn!(error = %e, "audit record failed for credentials.list");
    }

    success_response(&doc, page)
}

#[cfg(any(test, feature = "test-support"))]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::Role;
    use crate::test_support::{build_signing_test_app_state, super_admin_claims};
    use trust_tasks_rs::TypeUri;
    use vta_sdk::trust_tasks::{TASK_VTA_CREDENTIALS_ISSUE_0_2, TASK_VTA_CREDENTIALS_REVOKE_0_1};

    /// AAL2 (stepped-up) admin — passes both the capability + step-up gates.
    fn stepped_up_admin() -> AuthClaims {
        AuthClaims {
            acr: "aal2".to_string(),
            ..super_admin_claims()
        }
    }

    /// Build an `issue` trust-task document for the given payload.
    fn issue_doc(payload: Value) -> TrustTask<Value> {
        let uri: TypeUri = TASK_VTA_CREDENTIALS_ISSUE_0_2.parse().expect("issue uri");
        TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload)
    }

    fn revoke_doc(payload: Value) -> TrustTask<Value> {
        let uri: TypeUri = TASK_VTA_CREDENTIALS_REVOKE_0_1.parse().expect("revoke uri");
        TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload)
    }

    /// Extract the `payload` object of a success response document.
    fn response_payload(out: &super::super::helpers::TrustTaskOutcome) -> Value {
        let doc: Value = serde_json::from_slice(&out.body).expect("response is JSON");
        doc.get("payload").cloned().unwrap_or(Value::Null)
    }

    /// Write a rule demanding step-up for `credentials/issue`, and turn
    /// enforcement on.
    ///
    /// This used to push an `[auth.step_up]` config floor. The floors are gone;
    /// an operator who wants issuance gated says so as a rule, which is what
    /// this now asserts still works. The rule allows at `aal2` explicitly — an
    /// abstaining policy default-denies, which would pass the assertion below
    /// for the wrong reason.
    async fn require_issue_step_up(state: &AppState) {
        const STEPUP_ISSUE: &str = "package vta.policy\nimport rego.v1\n\
            decision := {\"decision\": \"requireStepUp\"} if input.consumer.acr != \"aal2\"\n\
            decision := {\"decision\": \"allow\"} if input.consumer.acr == \"aal2\"";
        state.config.write().await.policy.enforcement = true;
        crate::policy::storage::store_policy(
            &state.policy_ks,
            &crate::policy::types::PolicyModule {
                id: "issue-stepup".into(),
                name: "issue-stepup".into(),
                description: None,
                module: STEPUP_ISSUE.into(),
                applies_to: vec![],
                priority: 0,
                enabled: true,
                version: 1,
                created_at: "2026-01-01T00:00:00Z".into(),
                updated_at: "2026-01-01T00:00:00Z".into(),
                ext: Value::Null,
            },
        )
        .await
        .expect("store the step-up rule");
    }

    // Step-up is enforced by the central PDP gate, never inline in the handler.
    // This exercises the rule-driven step-up path through the gate for
    // credentials/issue.
    #[tokio::test]
    async fn issue_at_aal1_is_rejected_by_the_gate() {
        let (state, _dir) = build_signing_test_app_state().await;
        require_issue_step_up(&state).await;
        // AAL1 admin (acr empty) — capability passes, step-up gate must fire.
        let auth = super_admin_claims();
        let doc = issue_doc(json!({
            "holder": "did:key:zHolder",
            "claims": { "role": "member" },
            "validitySeconds": 3600u64,
        }));
        let out = super::super::policy_gate::policy_gate(
            &state,
            &auth,
            vta_sdk::trust_tasks::TASK_VTA_CREDENTIALS_ISSUE_0_2,
            &doc,
            &mut Vec::new(),
        )
        .await
        .expect("the credentials/issue floor must reject an AAL1 caller at the gate");
        assert!(!out.status.is_success(), "got {}", out.status);
        let body = String::from_utf8_lossy(&out.body);
        assert!(
            body.contains("step_up_required"),
            "rejection should carry the step-up code, got: {body}"
        );
    }

    #[tokio::test]
    async fn issue_non_admin_is_rejected() {
        let (state, _dir) = build_signing_test_app_state().await;
        let auth = AuthClaims {
            role: Role::Reader,
            acr: "aal2".to_string(),
            ..super_admin_claims()
        };
        let doc = issue_doc(json!({
            "holder": "did:key:zHolder",
            "claims": { "role": "member" },
            "validitySeconds": 3600u64,
        }));
        let out = handle_issue(&state, &auth, doc).await;
        assert!(
            !out.status.is_success(),
            "non-admin issue must be rejected by the capability gate"
        );
    }

    #[tokio::test]
    async fn issue_with_step_up_succeeds_and_binds_holder() {
        let (state, _dir) = build_signing_test_app_state().await;
        let holder = "did:key:zHolderBindMe";
        let doc = issue_doc(json!({
            "holder": holder,
            "claims": { "role": "member", "level": 2 },
            "credentialType": "MembershipCredential",
            "validitySeconds": 3600u64,
            "purpose": "tier-2 access",
        }));
        let out = handle_issue(&state, &stepped_up_admin(), doc).await;
        assert!(out.status.is_success(), "stepped-up issue should succeed");
        let payload = response_payload(&out);
        let cred_id = payload
            .get("credentialId")
            .and_then(Value::as_str)
            .expect("credentialId present");
        assert!(
            cred_id.starts_with("urn:uuid:"),
            "id is a urn:uuid: {cred_id}"
        );
        let credential = payload.get("credential").expect("credential present");
        // The signed VC binds the holder as the subject.
        assert_eq!(
            credential
                .get("credentialSubject")
                .and_then(|s| s.get("id"))
                .and_then(Value::as_str),
            Some(holder),
            "credentialSubject.id must equal the holder DID"
        );
        // And it carries a Data-Integrity proof + the extra type.
        assert!(credential.get("proof").is_some(), "VC has a proof");
        let types: Vec<&str> = credential
            .get("type")
            .and_then(Value::as_array)
            .map(|a| a.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        assert!(types.contains(&"VerifiableCredential"));
        assert!(types.contains(&"MembershipCredential"));
    }

    /// A credential reaches no further than the entry of the one who asks: it
    /// ends with the entry at the latest, and its key is one the entry covers.
    #[tokio::test]
    async fn a_credential_goes_no_further_than_the_callers_entry() {
        let (state, _dir) = build_signing_test_app_state().await;
        let caller = stepped_up_admin();
        let end = vti_common::auth::session::now_epoch() + 3600;
        let vta_did = state.config.read().await.vta_did.clone().unwrap();
        let signing = crate::self_keys::self_keys_from_state(&state, &vta_did)
            .await
            .signing
            .record_id;
        let issue = |seconds: u64| {
            let (state, caller) = (&state, &caller);
            async move {
                let out = handle_issue(
                    state,
                    caller,
                    issue_doc(json!({
                        "holder": "did:key:zHolder",
                        "claims": { "role": "member" },
                        "validitySeconds": seconds,
                    })),
                )
                .await;
                (out.status, response_payload(&out))
            }
        };
        let store = |expires: Option<u64>, keys: Option<Vec<String>>| {
            let mut entry = crate::acl::AclEntry::new(&caller.did, Role::Admin, "test");
            entry.expires_at = expires;
            entry.allowed_keys = keys.map(|k| k.into_iter().collect());
            let acl = state.acl_ks.clone();
            async move { crate::acl::store_acl_entry(&acl, &entry).await.unwrap() }
        };

        store(Some(end), None).await;
        let (status, payload) = issue(3000).await;
        assert!(status.is_success(), "{payload}");
        let (status, payload) = issue(3700).await;
        assert!(!status.is_success());
        assert_eq!(payload["code"], "vta/credentials/issue:validityTooLong");
        assert_eq!(payload["details"]["requestedSeconds"], 3700);
        let max = payload["details"]["maxSeconds"].as_u64().unwrap();
        assert!((3500..=3600).contains(&max), "{payload}");
        assert!(
            payload["message"]
                .as_str()
                .unwrap()
                .contains("no later than 20"),
            "{payload}"
        );

        store(None, Some(vec!["another-key".into()])).await;
        let (status, payload) = issue(3600).await;
        assert_eq!(status, axum::http::StatusCode::FORBIDDEN, "{payload}");
        store(None, Some(vec![signing])).await;
        let (status, payload) = issue(3600).await;
        assert!(status.is_success(), "{payload}");
        store(None, None).await;
        let (status, payload) = issue(1_000_000).await;
        assert!(status.is_success(), "{payload}");
    }

    #[tokio::test]
    async fn revoke_known_id_succeeds_then_double_revoke_conflicts() {
        let (state, _dir) = build_signing_test_app_state().await;
        // Issue first.
        let issue_out = handle_issue(
            &state,
            &stepped_up_admin(),
            issue_doc(json!({
                "holder": "did:key:zHolder",
                "claims": { "role": "member" },
                "validitySeconds": 3600u64,
            })),
        )
        .await;
        assert!(issue_out.status.is_success());
        let cred_id = response_payload(&issue_out)
            .get("credentialId")
            .and_then(Value::as_str)
            .expect("credentialId")
            .to_string();

        // Revoke it.
        let revoke_out = handle_revoke(
            &state,
            &stepped_up_admin(),
            revoke_doc(json!({ "credentialId": cred_id, "reason": "policy change" })),
        )
        .await;
        assert!(
            revoke_out.status.is_success(),
            "first revoke should succeed"
        );
        assert!(
            response_payload(&revoke_out).get("revokedAt").is_some(),
            "revoke response carries revokedAt"
        );

        // Revoke again → already_revoked (Conflict).
        let again = handle_revoke(
            &state,
            &stepped_up_admin(),
            revoke_doc(json!({ "credentialId": cred_id })),
        )
        .await;
        assert!(!again.status.is_success(), "double revoke must be rejected");
        let body = String::from_utf8_lossy(&again.body);
        assert!(
            body.contains("already revoked"),
            "second revoke should report already-revoked, got: {body}"
        );
    }

    #[tokio::test]
    async fn revoke_unknown_id_is_not_found() {
        let (state, _dir) = build_signing_test_app_state().await;
        let out = handle_revoke(
            &state,
            &stepped_up_admin(),
            revoke_doc(json!({ "credentialId": "urn:uuid:does-not-exist" })),
        )
        .await;
        assert!(!out.status.is_success(), "unknown id must be rejected");
        let body = String::from_utf8_lossy(&out.body);
        assert!(
            body.contains("not found"),
            "unknown id should report not-found, got: {body}"
        );
    }
    /// VTI-B072: the issuance log is instance-level, so a caller with
    /// `require_manage` but a context-narrowed scope cannot read it.
    #[tokio::test]
    async fn list_is_refused_to_a_context_scoped_manager() {
        let (state, _dir) = build_signing_test_app_state().await;
        handle_issue(
            &state,
            &stepped_up_admin(),
            issue_doc(json!({
                "holder": "did:key:zHolder",
                "claims": { "role": "member" },
                "validitySeconds": 3600u64,
            })),
        )
        .await;
        let list_doc = || {
            let uri: TypeUri = vta_sdk::trust_tasks::TASK_VTA_CREDENTIALS_LIST_0_2
                .parse()
                .expect("list uri");
            TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, json!({}))
        };

        let scoped_admin = crate::test_support::admin_claims_for_context("ctx-a");
        let scoped_initiator = AuthClaims {
            role: Role::Initiator,
            ..crate::test_support::admin_claims_for_context("ctx-a")
        };
        for caller in [scoped_admin, scoped_initiator] {
            let out = handle_list(&state, &caller, list_doc()).await;
            assert_eq!(
                out.status,
                axum::http::StatusCode::FORBIDDEN,
                "a {:?} confined to ctx-a must not read the instance issuance log",
                caller.role
            );
            let body = String::from_utf8_lossy(&out.body);
            assert!(!body.contains("zHolder"), "refusal leaked a holder: {body}");
        }

        let out = handle_list(&state, &super_admin_claims(), list_doc()).await;
        assert!(out.status.is_success(), "super-admin list: {}", out.status);
        assert!(String::from_utf8_lossy(&out.body).contains("zHolder"));
    }
}
