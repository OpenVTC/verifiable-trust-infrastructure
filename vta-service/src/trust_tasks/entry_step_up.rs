//! An access control entry's own step-up requirement (`stepUp.require`).
//!
//! VTI-ACL-002 lets an entry carry a step-up requirement, VTI-ACL-053 keeps a
//! writer from dropping it, and VTI-CTX-036 requires a node to apply the
//! entry's `stepUp` member. Applying it means: a subject whose entry carries
//! one does not act under that entry without satisfying it — on any transport,
//! whatever the approval rules say, and whether or not
//! `[policy] enforcement` is on. The rules are the operator's statement about
//! an *operation*; this is the entry's statement about a *subject*, and the one
//! must not be switched off by turning off the other.
//!
//! ## History
//!
//! The requirement used to be folded into the `[auth.step_up]` floors
//! (`resolve_step_up`, #329): the strictest of the floor for the operation's
//! class and the entry's override. #914 retired the floors and, with them, the
//! only code that read the entry's override; the field was left on the entry,
//! refused on new writes, and read by nothing. An entry that already carried it
//! — written before #914, or restored from a backup that did — kept its
//! requirement on every read and gated nothing. With the requirement enforced
//! here again, a write may set `self` once more
//! (`operations::acl::parse_step_up_require`); `delegated` and `delegated-any`
//! stay refused on every write.
//!
//! ## What satisfies it
//!
//! `self` is a re-authentication (VTI-APV-003): the subject raises its own
//! session for a bounded window with the step-up ceremony it already uses for
//! a `requireStepUp` rule. An unsatisfied request is refused with
//! `auth:step_up_required` carrying the VTA-signed
//! `auth/step-up/approve-request` to answer; the subject answers it with
//! `auth/step-up/approve-response`, or steps up with its passkey, and retries.
//! Satisfied means a **live** elevation on the session row
//! ([`AuthClaims::require_fresh_step_up`]) — never the token's `acr`, which a
//! passkey sign-in sets to `aal2` for the whole session.
//!
//! `delegated` and `delegated-any` asked a third party to ratify the subject's
//! elevation. Elevating one party's session on another's approval is exactly
//! what VTI-APV-005 forbids — the approver approves one thing and grants a
//! window — so this VTA does not do it. An entry still carrying either is
//! **refused outright** (fail closed) with an explanation naming the
//! replacement: a consent rule, which binds the approval to the one payload.
//!
//! ## What it does not gate
//!
//! The ceremony tasks (the step-up and consent answers — gating those would
//! make the requirement unsatisfiable), the person's unconditioned HCP
//! revocation, the public tasks any caller may send with no identity, signing
//! out, and `auth/whoami` (how a client learns its session's level).

use serde_json::Value;
use trust_tasks_rs::RejectReason;
use vti_common::acl::get_acl_entry;
use vti_common::auth::step_up::StepUpMode;

use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::server::AppState;

/// The rejection code a step-up refusal carries on both transports.
const STEP_UP_REQUIRED: &str = "auth:step_up_required";

/// What the caller's entry asks of this request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EntryStepUp {
    /// No requirement, or none this request is subject to.
    None,
    /// A live re-authentication of the caller's own session (`self`).
    Reauth,
    /// A mode this VTA will not satisfy (`delegated`, `delegated-any`):
    /// refused, never waved through.
    Unsatisfiable(StepUpMode),
}

/// Tasks an entry's step-up requirement does not apply to. See the module doc.
pub(crate) fn is_exempt(type_uri: &str) -> bool {
    use vta_sdk::trust_tasks as t;
    let bare = type_uri.split('#').next().unwrap_or(type_uri);
    super::ceremony::is_ceremony_task(bare)
        || super::is_unconditioned(bare)
        || super::is_public_task(bare)
        || bare == t::TASK_AUTH_REVOKE_SESSION_0_2
        || bare == t::TASK_AUTH_REVOKE_SESSION_0_3
        || bare == t::TASK_AUTH_REVOKE_SESSION_0_4
        || bare == t::TASK_AUTH_WHOAMI_0_1
}

/// The requirement `did`'s stored entry carries.
///
/// Read from the entry as it stands, never from a credential that summarises
/// it. No entry is no requirement: a caller without one is decided by the ACL
/// itself (a ceremony answer or a public task runs on a claim that reaches
/// nothing). A store error is an error — the caller fails closed on it.
pub(crate) async fn requirement(state: &AppState, did: &str) -> Result<EntryStepUp, AppError> {
    if did.is_empty() {
        return Ok(EntryStepUp::None);
    }
    let Some(entry) = get_acl_entry(&state.acl_ks, did).await? else {
        return Ok(EntryStepUp::None);
    };
    Ok(match entry.step_up_require {
        None | Some(StepUpMode::None) => EntryStepUp::None,
        Some(StepUpMode::SelfApprove) => EntryStepUp::Reauth,
        Some(m @ (StepUpMode::Delegated | StepUpMode::DelegatedAny)) => {
            EntryStepUp::Unsatisfiable(m)
        }
    })
}

/// The refusal for an entry whose mode this VTA will not satisfy.
fn unsatisfiable(did: &str, mode: StepUpMode) -> String {
    let token = match mode {
        StepUpMode::Delegated => "delegated",
        StepUpMode::DelegatedAny => "delegated-any",
        StepUpMode::SelfApprove => "self",
        StepUpMode::None => "none",
    };
    tracing::warn!(
        security_alert = true,
        actor = %did,
        mode = token,
        "refused: the caller's entry requires a {token} step-up, which elevates a session on \
         another party's approval (VTI-APV-005); this VTA does not satisfy it"
    );
    format!(
        "your access control entry requires a `{token}` step-up (stepUp.require), in which \
         another party ratifies your session's elevation. This VTA does not elevate a session \
         on another party's approval (VTI-APV-005), so it cannot satisfy that requirement and \
         refuses the request. An administrator replaces it with a consent rule, which binds the \
         approval to the one request (`pnm approvals require <task-uri> --consent --set \
         <approver-set>`), and clears the field (`pnm acl update {did} \
         --step-up-require ''`) — or sets `self` to require your own re-authentication"
    )
}

/// The pre-dispatch check for a Trust Task, on every transport (VTI-APV-002).
///
/// `None` → the entry's requirement is met, or it has none. `Some(reason)` →
/// refuse before dispatch: a step-up the caller can satisfy (`auth:step_up_required`
/// with the signed approve-request), a mode this VTA will not satisfy, or a
/// failure to read the entry or the session (fail closed).
pub(super) async fn check(
    state: &AppState,
    auth: &AuthClaims,
    type_uri: &str,
    payload: &Value,
) -> Option<RejectReason> {
    if is_exempt(type_uri) {
        return None;
    }
    match requirement(state, &auth.did).await {
        Ok(EntryStepUp::None) => None,
        Ok(EntryStepUp::Reauth) => {
            if auth.require_fresh_step_up(&state.sessions_ks).await.is_ok() {
                None
            } else {
                Some(super::step_up::initiate_self_step_up(state, auth, payload).await)
            }
        }
        Ok(EntryStepUp::Unsatisfiable(mode)) => Some(RejectReason::PermissionDenied {
            reason: unsatisfiable(&auth.did, mode),
        }),
        Err(e) => {
            tracing::error!(error = %e, actor = %auth.did, type_uri,
                "could not read the caller's entry for its step-up requirement — denying (fail-closed)");
            Some(RejectReason::PermissionDenied {
                reason: "the caller's step-up requirement could not be read".to_string(),
            })
        }
    }
}

/// The same check for a REST route kept as a declared exception
/// (`deprecation::REST_EXCEPTIONS`), which never reaches the Trust Task gate.
///
/// The refusal carries what the Trust Task refusal carries — the code
/// `auth:step_up_required` and the signed approve-request — as
/// [`AppError::ApprovalRequired`], so a client reads both with one parser.
pub(crate) async fn require_for_rest(state: &AppState, auth: &AuthClaims) -> Result<(), AppError> {
    match requirement(state, &auth.did).await? {
        EntryStepUp::None => Ok(()),
        EntryStepUp::Unsatisfiable(mode) => {
            Err(AppError::Forbidden(unsatisfiable(&auth.did, mode)))
        }
        EntryStepUp::Reauth => {
            if auth.require_fresh_step_up(&state.sessions_ks).await.is_ok() {
                return Ok(());
            }
            match super::step_up::initiate_self_step_up(state, auth, &Value::Null).await {
                RejectReason::TaskFailed { details, .. } => Err(AppError::ApprovalRequired {
                    code: STEP_UP_REQUIRED,
                    details: details.unwrap_or(Value::Null),
                }),
                _ => Err(AppError::Internal("failed to initiate step-up".into())),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::{build_signing_test_app_state, did_for_seed};
    use vti_common::acl::{AclEntry, Role, store_acl_entry};
    use vti_common::auth::session::{
        Session, SessionState, now_epoch, resolve_did_session, store_session,
    };

    /// A task no approval rule names, with `[policy] enforcement` left off —
    /// so the entry's requirement is the only thing that can refuse it.
    const TASK: &str = vta_sdk::trust_tasks::TASK_DID_TEMPLATES_LIST_3_1;

    async fn seed(state: &AppState, did: &str, require: Option<StepUpMode>) {
        let entry = AclEntry::new(did, Role::Admin, "did:key:zRoot").with_step_up_require(require);
        store_acl_entry(&state.acl_ks, &entry).await.unwrap();
    }

    fn claims(did: &str, session_id: &str) -> AuthClaims {
        AuthClaims {
            did: did.into(),
            role: Role::Admin,
            allowed_contexts: Vec::new(),
            session_id: session_id.into(),
            access_expires_at: 0,
            issued_at: 0,
            amr: vec!["did".into()],
            acr: "aal1".into(),
        }
    }

    /// A bearer session row, at `acr`, elevated until `elevated_until`.
    async fn bearer_session(
        state: &AppState,
        did: &str,
        id: &str,
        acr: &str,
        elevated_until: Option<u64>,
    ) {
        let now = now_epoch();
        store_session(
            &state.sessions_ks,
            &Session {
                session_id: id.into(),
                did: did.into(),
                challenge: String::new(),
                state: SessionState::Authenticated,
                created_at: now,
                last_seen: now,
                refresh_token: None,
                refresh_expires_at: Some(now + 3600),
                tee_attested: false,
                amr: vec!["did".into()],
                acr: acr.into(),
                acr_expires_at: elevated_until,
                token_id: None,
                session_pubkey_b58btc: None,
                not_after: None,
            },
        )
        .await
        .unwrap();
    }

    fn reason_code(r: &RejectReason) -> String {
        match r {
            RejectReason::TaskFailed { reason, .. } => reason.clone(),
            RejectReason::PermissionDenied { reason } => format!("permissionDenied: {reason}"),
            other => format!("{other:?}"),
        }
    }

    /// VTI-CTX-036 / VTI-ACL-002 at the pre-dispatch gate, with no approval
    /// rule and enforcement off: an entry requiring `self` cannot act without a
    /// live elevation, is handed the signed approve-request to satisfy it, and
    /// acts once it has.
    #[tokio::test]
    async fn vti_acl_002_an_entry_requiring_step_up_cannot_act_without_it_at_the_gate() {
        let (state, _dir) = build_signing_test_app_state().await;
        assert!(!state.config.read().await.policy.enforcement);
        let did = did_for_seed(41).0;
        seed(&state, &did, Some(StepUpMode::SelfApprove)).await;
        let auth = claims(&did, "sess-41");
        let doc = serde_json::json!({ "contextId": "default" });

        // A bearer session at aal1: refused, with the approve-request to answer.
        bearer_session(&state, &did, "sess-41", "aal1", None).await;
        let refused = check(&state, &auth, TASK, &doc).await.expect("refused");
        assert_eq!(reason_code(&refused), STEP_UP_REQUIRED);
        let RejectReason::TaskFailed {
            details: Some(details),
            ..
        } = &refused
        else {
            panic!("expected the approve-request: {refused:?}")
        };
        assert_eq!(details["requiredAcr"], "aal2");
        assert_eq!(details["approveRequest"]["recipient"], did.as_str());

        // An `aal2` token is not enough: a passkey sign-in is `aal2` for the
        // whole session and proves nothing about now.
        let mut aal2_token = auth.clone();
        aal2_token.acr = "aal2".into();
        bearer_session(&state, &did, "sess-41", "aal2", None).await;
        assert!(check(&state, &aal2_token, TASK, &doc).await.is_some());

        // A lapsed elevation is not enough.
        bearer_session(&state, &did, "sess-41", "aal2", Some(now_epoch() - 1)).await;
        assert!(check(&state, &aal2_token, TASK, &doc).await.is_some());

        // A live elevation satisfies it.
        bearer_session(&state, &did, "sess-41", "aal2", Some(now_epoch() + 600)).await;
        assert!(check(&state, &aal2_token, TASK, &doc).await.is_none());

        // The ceremony that satisfies it, and signing out, are never gated.
        bearer_session(&state, &did, "sess-41", "aal1", None).await;
        for exempt in [
            vta_sdk::trust_tasks::TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_8,
            vta_sdk::trust_tasks::TASK_AUTH_REVOKE_SESSION_0_4,
            vta_sdk::trust_tasks::TASK_AUTH_WHOAMI_0_1,
        ] {
            assert!(
                check(&state, &auth, exempt, &doc).await.is_none(),
                "{exempt}"
            );
        }
    }

    /// The intrinsic-sender session (DIDComm, TSP): its row is keyed by the
    /// sender's DID and elevated in place by the step-up ceremony.
    #[tokio::test]
    async fn vti_acl_002_an_intrinsic_sender_requiring_step_up_cannot_act_without_it() {
        let (state, _dir) = build_signing_test_app_state().await;
        let did = did_for_seed(42).0;
        seed(&state, &did, Some(StepUpMode::SelfApprove)).await;
        let session = resolve_did_session(&state.sessions_ks, &did, now_epoch())
            .await
            .unwrap();
        let auth = claims(&did, &session.session_id);
        let doc = serde_json::json!({});

        let refused = check(&state, &auth, TASK, &doc).await.expect("refused");
        assert_eq!(reason_code(&refused), STEP_UP_REQUIRED);

        bearer_session(
            &state,
            &did,
            &session.session_id,
            "aal2",
            Some(now_epoch() + 600),
        )
        .await;
        assert!(check(&state, &auth, TASK, &doc).await.is_none());
    }

    /// `delegated` and `delegated-any` are refused outright, even on an
    /// elevated session: satisfying them would elevate a session on another
    /// party's approval (VTI-APV-005).
    #[tokio::test]
    async fn vti_apv_005_a_delegated_entry_requirement_fails_closed() {
        let (state, _dir) = build_signing_test_app_state().await;
        for (seed_byte, mode) in [(43, StepUpMode::Delegated), (44, StepUpMode::DelegatedAny)] {
            let did = did_for_seed(seed_byte).0;
            seed(&state, &did, Some(mode)).await;
            bearer_session(&state, &did, "sess-d", "aal2", Some(now_epoch() + 600)).await;
            let auth = claims(&did, "sess-d");
            let refused = check(&state, &auth, TASK, &Value::Null)
                .await
                .expect("refused");
            assert!(reason_code(&refused).contains("VTI-APV-005"), "{refused:?}");
            assert!(matches!(
                require_for_rest(&state, &auth).await,
                Err(AppError::Forbidden(_))
            ));
        }
    }

    /// VTI-ACL-002 / VTI-CLT-029: a bootstrap entry carrying `self` is claimed,
    /// and the long-term entry it becomes is gated by the same requirement.
    #[tokio::test]
    async fn vti_acl_002_a_claimed_entry_keeps_its_step_up_and_is_gated() {
        let (state, _dir) = build_signing_test_app_state().await;
        let eph = did_for_seed(47).0;
        let long_term = did_for_seed(48).0;
        let bootstrap = AclEntry::new(&eph, Role::Admin, "did:key:zRoot")
            .with_step_up_require(Some(StepUpMode::SelfApprove))
            .with_claim_by(Some(now_epoch() + 600));
        store_acl_entry(&state.acl_ks, &bootstrap).await.unwrap();

        crate::operations::acl::rotate_claim_onto(
            &state.acl_ks,
            &state.audit_sink,
            &state.keys_ks,
            &state.contexts_ks,
            &claims(&eph, "sess-47"),
            crate::operations::acl::ClaimSuccessor {
                did: long_term.clone(),
                role: Role::Admin,
                label: None,
                allowed_contexts: Vec::new(),
                capabilities: Vec::new(),
            },
            "test",
            None,
        )
        .await
        .expect("the claim");
        assert_eq!(
            requirement(&state, &long_term).await.unwrap(),
            EntryStepUp::Reauth
        );

        bearer_session(&state, &long_term, "sess-48", "aal1", None).await;
        let auth = claims(&long_term, "sess-48");
        let refused = check(&state, &auth, TASK, &Value::Null)
            .await
            .expect("refused");
        assert_eq!(reason_code(&refused), STEP_UP_REQUIRED);
    }

    /// No requirement, or an explicit `none`, gates nothing.
    #[tokio::test]
    async fn an_entry_without_a_requirement_is_not_gated() {
        let (state, _dir) = build_signing_test_app_state().await;
        for (seed_byte, require) in [(45, None), (46, Some(StepUpMode::None))] {
            let did = did_for_seed(seed_byte).0;
            seed(&state, &did, require).await;
            bearer_session(&state, &did, "sess-n", "aal1", None).await;
            let auth = claims(&did, "sess-n");
            assert!(check(&state, &auth, TASK, &Value::Null).await.is_none());
            assert!(require_for_rest(&state, &auth).await.is_ok());
        }
    }

    async fn dispatch(
        state: &AppState,
        auth: &AuthClaims,
        type_uri: &str,
        payload: Value,
    ) -> Value {
        let vta_did = state.config.read().await.vta_did.clone().unwrap();
        let body = serde_json::to_vec(&serde_json::json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": type_uri,
            "issuer": auth.did,
            "recipient": vta_did,
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": payload,
        }))
        .unwrap();
        let out = super::super::dispatch_trust_task_core(
            state,
            auth,
            &body,
            super::super::transport::TransportConfidentiality::EndToEnd,
        )
        .await;
        serde_json::from_slice(&out.body).unwrap()
    }

    /// Through the dispatch spine every transport shares (DIDComm and TSP
    /// deliver here end to end): refused before, run after. And an
    /// administrator can clear a requirement this VTA refuses to satisfy with
    /// `acl/update/0.3` `stepUp.require: null`, which used to be dropped.
    #[tokio::test]
    async fn vti_acl_002_the_dispatch_spine_applies_the_entry_requirement() {
        let (state, _dir) = build_signing_test_app_state().await;
        let did = did_for_seed(48).0;
        seed(&state, &did, Some(StepUpMode::SelfApprove)).await;
        let session = resolve_did_session(&state.sessions_ks, &did, now_epoch())
            .await
            .unwrap();
        let auth = claims(&did, &session.session_id);

        let refused = dispatch(&state, &auth, TASK, serde_json::json!({})).await;
        assert_ne!(refused["type"], format!("{TASK}#response"), "{refused}");
        assert!(refused.to_string().contains(STEP_UP_REQUIRED), "{refused}");

        bearer_session(
            &state,
            &did,
            &session.session_id,
            "aal2",
            Some(now_epoch() + 600),
        )
        .await;
        let ran = dispatch(&state, &auth, TASK, serde_json::json!({})).await;
        assert_eq!(ran["type"], format!("{TASK}#response"), "{ran}");

        // A `delegated` requirement, cleared by an administrator.
        seed(&state, &did, Some(StepUpMode::Delegated)).await;
        let refused = dispatch(&state, &auth, TASK, serde_json::json!({})).await;
        assert!(refused.to_string().contains("VTI-APV-005"), "{refused}");
        let admin = crate::test_support::super_admin_claims();
        let body = crate::operations::acl_v0_3::UpdateBody::from_payload(
            &serde_json::json!({ "subject": did, "stepUp": { "require": null } }),
        )
        .unwrap();
        crate::operations::acl_v0_3::update(
            &state.acl_ks,
            &state.audit_sink,
            &state.contexts_ks,
            &admin,
            body,
            None,
            "test",
        )
        .await
        .expect("acl/update/0.3 clears the requirement");
        let entry = get_acl_entry(&state.acl_ks, &did).await.unwrap().unwrap();
        assert_eq!(entry.step_up_require, None);
        let ran = dispatch(&state, &auth, TASK, serde_json::json!({})).await;
        assert_eq!(ran["type"], format!("{TASK}#response"), "{ran}");
    }

    /// The REST form refuses with the same code and approve-request, and
    /// passes a live elevation.
    #[tokio::test]
    async fn vti_acl_002_rest_refusal_carries_the_approve_request() {
        let (state, _dir) = build_signing_test_app_state().await;
        let did = did_for_seed(47).0;
        seed(&state, &did, Some(StepUpMode::SelfApprove)).await;
        bearer_session(&state, &did, "sess-r", "aal1", None).await;
        let auth = claims(&did, "sess-r");
        match require_for_rest(&state, &auth).await {
            Err(AppError::ApprovalRequired { code, details }) => {
                assert_eq!(code, STEP_UP_REQUIRED);
                assert_eq!(details["approveRequest"]["recipient"], did.as_str());
            }
            other => panic!("expected ApprovalRequired, got {other:?}"),
        }
        bearer_session(&state, &did, "sess-r", "aal2", Some(now_epoch() + 600)).await;
        assert!(require_for_rest(&state, &auth).await.is_ok());
    }
}
