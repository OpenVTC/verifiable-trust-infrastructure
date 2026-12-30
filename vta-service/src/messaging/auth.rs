use crate::auth::AuthClaims;
use crate::auth::session::{now_epoch, resolve_did_session};
use crate::error::AppError;
use crate::store::KeyspaceHandle;

/// Resolve claims for a **Trust-Task envelope** arriving on an intrinsic-sender
/// transport (DIDComm authcrypt, raw TSP).
///
/// This is [`auth_from_did`] plus one carve-out, and it is the only entry point
/// the two transports should use for the trust-task surface.
///
/// ## The carve-out
///
/// A ceremony task — a `task-consent/decision`, a step-up `approve-response` —
/// is authorized by the **document**: the approver's Data-Integrity proof
/// establishes who signed, and the handler checks that signer against the
/// policy-named approver set (or the pending step-up it echoes). The submitting
/// peer's standing at this VTA decides nothing; `task_consent::handle_decision`
/// does not read its `AuthClaims` at all.
///
/// Yet the ACL lookup ran first and refused those senders outright, which meant
/// the least-privilege approver the `approve_scope` axis exists to serve — a
/// device that may *confer* a context and *act* in none, and which therefore has
/// no reason to hold an ACL entry — could never deliver its answer. The
/// surrounding consent code already assumes such an approver can appear:
/// `compute_delegated_contexts` and the gate's eligibility count both treat
/// "absent from the ACL" as *confers nothing*, not *cannot speak*. Only this
/// gate disagreed, and it disagreed first.
///
/// So when — and only when — the ACL turns a sender away (`Forbidden`: unknown
/// DID, or a lapsed grant) **and** the envelope names a ceremony task, dispatch
/// proceeds on [`ceremony_claims`]: the proven sender DID over a role and
/// context list that reach nothing. Every other failure, and every other task,
/// is refused exactly as before.
///
/// An expired grant falls through the same way on purpose. Approve-authority
/// comes from the approver set, not from an ACL row; and where a grant's
/// *delegation* does depend on live ACL state, `compute_delegated_contexts`
/// re-reads it and refuses the expired entry there — at the point where it
/// actually confers something.
///
/// The carve-out is additionally floored by
/// [`may_attempt_ceremony`](crate::trust_tasks::ceremony::may_attempt_ceremony),
/// so a consent decision only reaches the dispatcher from a DID the operator
/// actually named as an approver. That keeps the durable write a rejected
/// decision produces out of reach of anyone who merely found the mediator.
///
/// [`ceremony_claims`]: crate::trust_tasks::ceremony::ceremony_claims
pub async fn auth_for_trust_task_envelope(
    state: &crate::server::AppState,
    sender_did: &str,
    body: &[u8],
) -> Result<AuthClaims, AppError> {
    resolve_trust_task_sender(state, sender_did, body)
        .await
        .map(|(claims, _)| claims)
}

/// Where a sender's claims came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Standing {
    /// An ACL entry: the sender is one of this VTA's clients.
    Acl,
    /// No ACL entry: a public task, a credential-exchange counterparty or a
    /// ceremony, dispatched on a claim that reaches nothing. Such a sender is
    /// not charged to the operation budget, or a stranger could spend the
    /// budget this VTA's clients need.
    ZeroAuthority,
}

/// [`auth_for_trust_task_envelope`], also saying where the claims came from.
pub(crate) async fn resolve_trust_task_sender(
    state: &crate::server::AppState,
    sender_did: &str,
    body: &[u8],
) -> Result<(AuthClaims, Standing), AppError> {
    use crate::trust_tasks::ceremony;

    let denial = match auth_from_did(sender_did, &state.acl_ks, &state.sessions_ks).await {
        Ok(auth) => return Ok((auth, Standing::Acl)),
        // Only an authorization denial is eligible. A store or session failure
        // is an infrastructure fault, and quietly downgrading it to a
        // zero-authority dispatch would hide it behind a task that then fails
        // for some unrelated-looking reason.
        Err(AppError::Forbidden(why)) => why,
        Err(e) => return Err(e),
    };

    let type_uri = ceremony::peek_type_uri(body);
    match type_uri.as_deref() {
        // An issuer or verifier: a counterparty to this holder, not an operator
        // of it, so it holds no ACL entry by design. The handler acts with the
        // VTA's own authority under its own gate (an offer only with a
        // configured holder identity, a presentation only to a trusted verifier
        // or after approval) and reads the proven sender only as the party to
        // answer — the claim reaches nothing.
        // A public task (`vta_sdk::trust_tasks::PUBLIC_URIS`): anyone may ask,
        // so a sender the ACL does not know gets the same zero-authority claim
        // an anonymous HTTPS caller does.
        Some(uri) if crate::trust_tasks::is_public_task(uri) => Ok((
            ceremony::ceremony_claims(sender_did),
            Standing::ZeroAuthority,
        )),
        // An originator or relayer of a notification: a community, group or network,
        // which holds no ACL entry by design. The handler keeps nothing on the claim;
        // the acceptance policy decides (VTI-NTF-030).
        Some(uri) if crate::trust_tasks::notifications::is_counterparty_task(uri) => Ok((
            ceremony::ceremony_claims(sender_did),
            Standing::ZeroAuthority,
        )),
        // A room's host signalling a watch this VTA's member armed (`rooms/changed/0.1`):
        // a host holds no ACL entry, and the handler reads nothing on the claim.
        Some(uri) if crate::trust_tasks::room_changed::is_counterparty_task(uri) => Ok((
            ceremony::ceremony_claims(sender_did),
            Standing::ZeroAuthority,
        )),
        // The DID host this VTA self-registered with, warning of disable or purge
        // (`account/expiry-notice/0.1`): a host holds no ACL entry, and the handler
        // keeps the notice only from the host it registered with.
        #[cfg(feature = "webvh")]
        Some(uri) if crate::trust_tasks::hosting_account::is_counterparty_task(uri) => Ok((
            ceremony::ceremony_claims(sender_did),
            Standing::ZeroAuthority,
        )),
        // The HCP Context Client (`hcp::is_context_client_task`): the agent
        // client holds no ACL entry by design (an entry confers authority under
        // VTI-ACL-001, and its authority is the grant). Admitted only here,
        // after the ACL refused it, on a claim that reaches nothing; the
        // handler reads only the proven sender, and authority comes from the
        // grant token or the held request (docs/05-design-notes/hcp.md §4.3).
        #[cfg(feature = "hcp")]
        Some(uri) if crate::trust_tasks::hcp::is_context_client_task(uri) => Ok((
            ceremony::ceremony_claims(sender_did),
            Standing::ZeroAuthority,
        )),
        // The same client asking which `hcp/*` tasks are served (hcp.md §9.4,
        // decision 26): discovery, answered with only what a caller without an
        // ACL entry may invoke (`hcp::stranger_may_invoke`).
        #[cfg(feature = "hcp")]
        Some(uri) if crate::trust_tasks::hcp::is_context_client_discovery(uri) => Ok((
            ceremony::ceremony_claims(sender_did),
            Standing::ZeroAuthority,
        )),
        Some(uri) if crate::trust_tasks::credential_exchange::is_counterparty_task(uri) => {
            tracing::debug!(
                sender = %sender_did,
                type_uri = %uri,
                acl = %denial,
                "credential-exchange step from a counterparty with no ACL standing — \
                 dispatching on a zero-authority claim"
            );
            Ok((
                ceremony::ceremony_claims(sender_did),
                Standing::ZeroAuthority,
            ))
        }
        Some(uri)
            if ceremony::is_ceremony_task(uri)
                && ceremony::may_attempt_ceremony(state, uri, sender_did).await =>
        {
            tracing::info!(
                sender = %sender_did,
                type_uri = %uri,
                acl = %denial,
                "ceremony task from a sender with no ACL standing — dispatching on a \
                 zero-authority claim; the document's own proof is the authority"
            );
            Ok((
                ceremony::ceremony_claims(sender_did),
                Standing::ZeroAuthority,
            ))
        }
        // Named so the operator can tell a refused task from one that never
        // arrived. Without this the reply is a `permissionDenied` envelope the
        // peer may not surface, and the VTA logs nothing at all — which is how a
        // consent ceremony that was answered by a human looked, from both ends,
        // exactly like one that was never delivered.
        //
        // A ceremony task landing here means the sender is in neither the ACL
        // nor any approver set — most often an approver the operator added to
        // one and not the other. Say so, because from the wallet's side the two
        // are indistinguishable.
        other => {
            let uri = other.unwrap_or("<unparseable>");
            if ceremony::is_ceremony_task(uri) {
                tracing::warn!(
                    sender = %sender_did,
                    type_uri = %uri,
                    "refusing a ceremony task: this sender is in no configured approver set \
                     and has no ACL entry ({denial}). If this is an approver device, add it to \
                     the approver set the policy names"
                );
            } else {
                tracing::warn!(
                    sender = %sender_did,
                    type_uri = %uri,
                    "refusing trust task: {denial}"
                );
            }
            Err(AppError::Forbidden(denial))
        }
    }
}

/// Whether [`resolve_trust_task_sender`] admits `uri` from a sender with no
/// access-control entry, a ceremony task aside (the signing classification
/// gates those).
#[cfg(test)]
pub(crate) fn admits_without_entry(uri: &str) -> bool {
    use crate::trust_tasks as t;
    let admits = t::is_public_task(uri)
        || t::notifications::is_counterparty_task(uri)
        || t::room_changed::is_counterparty_task(uri)
        || t::credential_exchange::is_counterparty_task(uri);
    #[cfg(feature = "webvh")]
    let admits = admits || t::hosting_account::is_counterparty_task(uri);
    #[cfg(feature = "hcp")]
    let admits =
        admits || t::hcp::is_context_client_task(uri) || t::hcp::is_context_client_discovery(uri);
    // Without HCP, discovery is asked by a sender with an entry alone.
    admits || uri.contains("/trust-task-discovery/")
}

/// Resolve an envelope-authenticated sender DID into unified `AuthClaims`.
///
/// This is the DID-based core shared by every intrinsic-sender transport
/// (DIDComm, raw TSP). It performs ACL lookup + session resolution + claim
/// construction, never signature verification: the caller must already have
/// proven `did`. For TSP that is the verified `sender_vid`; for DIDComm it is
/// the document proof `trust_tasks::bind_document_to_sender` binds to the
/// sender — the DIDComm sender alone is not proof.
///
/// Routes through [`current_authority`](crate::auth::backend::current_authority),
/// the one rule sign-in and every bearer request use: a live, unexpired entry
/// whose device, if it has one, is neither disabled nor wiped (VTI-ACL-001,
/// VTI-ACL-004). A time-bounded grant stops working over every transport the
/// moment it lapses, and `device/disable` or `device/wipe` cuts a device off
/// DIDComm and TSP exactly as it does REST — not merely hides it from
/// `device/list`.
///
/// There is deliberately **no exception** for a disabled or wiped device.
/// Nothing it could send needs its standing: no answer tells a device its own
/// state (the `device/heartbeat` response carries none), and the tasks that
/// check device state themselves — `device/heartbeat`'s UV-key change and
/// `vault/sign-trust-task`'s wallet sign-in — only refuse it with a typed code,
/// which is now the uniform `permissionDenied`. Such a sender falls to the
/// zero-authority paths of [`resolve_trust_task_sender`], as any DID the ACL
/// does not know does (`disabled_device_has_no_standing_over_messaging`).
///
/// Resolves (get-or-creates) the caller's **canonical, DID-keyed session** via
/// [`resolve_did_session`] and returns the session's *persisted* `acr`/`amr`
/// rather than a hardcoded `aal1`. This is what makes intrinsic-sender callers
/// first-class in the step-up flow: a step-up elevation recorded on this
/// session while handling one message is observed by the caller's subsequent
/// messages, instead of being reset to `aal1` every time.
pub async fn auth_from_did(
    did: &str,
    acl_ks: &KeyspaceHandle,
    sessions_ks: &KeyspaceHandle,
) -> Result<AuthClaims, AppError> {
    // Strip any fragment (e.g. did:key:z6Mk...#z6Mk... → did:key:z6Mk...)
    let base_did = did.split('#').next().unwrap_or(did);

    let (role, allowed_contexts) =
        crate::auth::backend::current_authority(acl_ks, base_did).await?;

    // Get-or-create the persistent session keyed on the DID. The session_id
    // *is* the DID, so the delegated step-up records this id and elevates this
    // exact row; a later message resolves the same row and sees the raised acr
    // (or the post-window downgrade back to aal1, applied inside the resolver).
    let session = resolve_did_session(sessions_ks, base_did, now_epoch()).await?;

    Ok(AuthClaims {
        did: base_did.to_string(),
        role,
        allowed_contexts,
        session_id: session.session_id,
        // Intrinsic-sender auth carries no JWT, hence no access-token expiry.
        access_expires_at: 0,
        // The session's own creation, not "now". These sessions are persistent
        // and DID-keyed, so every message from a peer resolves the same row —
        // stamping the arrival time would make each message look like a fresh
        // login, which is the opposite of what this row exists to record.
        issued_at: session.created_at,
        // Trust the session's persisted assurance level. A freshly-created
        // session is `aal1` with a single `did` factor; an elevated one reports
        // `aal2` until its window lapses.
        amr: session.amr,
        acr: session.acr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acl::{AclEntry, Role, store_acl_entry};
    use crate::auth::session::now_epoch;
    use crate::store::Store;
    use vti_common::config::StoreConfig;

    async fn fresh_acl_ks() -> (Store, KeyspaceHandle, KeyspaceHandle, tempfile::TempDir) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().into(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let acl_ks = store.keyspace(crate::keyspaces::ACL).unwrap();
        let sessions_ks = store.keyspace(crate::keyspaces::SESSIONS).unwrap();
        (store, acl_ks, sessions_ks, dir)
    }

    /// An expired ACL entry must be rejected over DIDComm with the same
    /// `Forbidden` outcome the REST path (`current_authority`) produces. This
    /// pins the cross-transport invariant the previous direct-lookup
    /// implementation broke.
    #[tokio::test]
    async fn rejects_expired_entry() {
        let (_store, acl_ks, sessions_ks, _dir) = fresh_acl_ks().await;
        let did = "did:key:zExpired";
        store_acl_entry(
            &acl_ks,
            &AclEntry::new(did, Role::Admin, "test")
                .with_contexts(vec!["ctx-a".into()])
                .with_created_at(now_epoch().saturating_sub(7200))
                .with_expires_at(Some(now_epoch().saturating_sub(60))), // expired one minute ago
        )
        .await
        .unwrap();

        let err = auth_from_did(did, &acl_ks, &sessions_ks).await.unwrap_err();
        assert!(
            matches!(err, AppError::Forbidden(ref m) if m.contains("expired")),
            "expected Forbidden(expired), got {err:?}"
        );
    }

    fn device_entry(did: &str, state: &str) -> AclEntry {
        let mut binding = serde_json::json!({
            "deviceId": "dev-1",
            "displayName": "phone",
            "registeredAt": "2026-01-01T00:00:00Z",
        });
        match state {
            "disabled" => binding["disabledAt"] = "2026-01-02T00:00:00Z".into(),
            "wiped" => {
                binding["disabledAt"] = "2026-01-02T00:00:00Z".into();
                binding["wipedAt"] = "2026-01-02T00:00:00Z".into();
            }
            _ => {}
        }
        AclEntry::new(did, Role::Application, "test")
            .with_contexts(vec!["ctx-a".into()])
            .with_device(Some(serde_json::from_value(binding).unwrap()))
    }

    /// `device/disable` and `device/wipe` cut a device off DIDComm and TSP
    /// exactly as they do REST (VTI-ACL-001): the intrinsic-sender path reads
    /// the same rule as a bearer request, with no exception for any task.
    #[tokio::test]
    async fn disabled_or_wiped_device_has_no_standing_over_messaging() {
        let (_store, acl_ks, sessions_ks, _dir) = fresh_acl_ks().await;
        for (did, state, why) in [
            ("did:key:zDisabledDevice", "disabled", "device is disabled"),
            ("did:key:zWipedDevice", "wiped", "device has been wiped"),
        ] {
            store_acl_entry(&acl_ks, &device_entry(did, state))
                .await
                .unwrap();
            let err = auth_from_did(did, &acl_ks, &sessions_ks).await.unwrap_err();
            assert!(
                matches!(err, AppError::Forbidden(ref m) if m.contains(why)),
                "a {state} device must be refused, got {err:?}"
            );
        }
        let live = "did:key:zActiveDevice";
        store_acl_entry(&acl_ks, &device_entry(live, "active"))
            .await
            .unwrap();
        let claims = auth_from_did(live, &acl_ks, &sessions_ks).await.unwrap();
        assert_eq!(claims.role, Role::Application);
    }

    /// A current (non-expired) entry resolves to the right role + contexts.
    /// Ensures the refactor didn't accidentally break the happy path.
    #[tokio::test]
    async fn accepts_unexpired_entry_with_role_and_contexts() {
        let (_store, acl_ks, sessions_ks, _dir) = fresh_acl_ks().await;
        let did = "did:key:zLive";
        store_acl_entry(
            &acl_ks,
            &AclEntry::new(did, Role::Admin, "test")
                .with_contexts(vec!["ctx-a".into(), "ctx-b".into()])
                .with_expires_at(Some(now_epoch() + 3600)),
        )
        .await
        .unwrap();

        let claims = auth_from_did(did, &acl_ks, &sessions_ks).await.unwrap();
        assert_eq!(claims.did, did);
        assert_eq!(claims.role, Role::Admin);
        assert_eq!(claims.allowed_contexts, vec!["ctx-a", "ctx-b"]);
    }

    /// DID-fragment senders (e.g. `did:key:z…#z…`) must collapse to the
    /// base DID for the ACL lookup. Pre-existing behaviour preserved.
    #[tokio::test]
    async fn fragment_in_sender_collapses_to_base_did() {
        let (_store, acl_ks, sessions_ks, _dir) = fresh_acl_ks().await;
        let base = "did:key:zBase";
        store_acl_entry(&acl_ks, &AclEntry::new(base, Role::Reader, "test"))
            .await
            .unwrap();

        let claims = auth_from_did(&format!("{base}#zBase"), &acl_ks, &sessions_ks)
            .await
            .unwrap();
        assert_eq!(claims.did, base);
    }

    /// `auth_from_did` (the transport-neutral core) resolves a DID with a
    /// live ACL entry to the right role + contexts. This is the path the
    /// TSP inbound loop drives directly (sender DID, no DIDComm message).
    #[tokio::test]
    async fn auth_from_did_resolves_role_and_contexts() {
        let (_store, acl_ks, sessions_ks, _dir) = fresh_acl_ks().await;
        let did = "did:key:zDidCore";
        store_acl_entry(
            &acl_ks,
            &AclEntry::new(did, Role::Admin, "test")
                .with_contexts(vec!["ctx-a".into(), "ctx-b".into()])
                .with_expires_at(Some(now_epoch() + 3600)),
        )
        .await
        .unwrap();

        let claims = auth_from_did(did, &acl_ks, &sessions_ks).await.unwrap();
        assert_eq!(claims.did, did);
        assert_eq!(claims.role, Role::Admin);
        assert_eq!(claims.allowed_contexts, vec!["ctx-a", "ctx-b"]);
    }

    /// A DID with no ACL entry errors (peer not authorized) — the TSP loop
    /// relies on this to drop unknown senders.
    #[tokio::test]
    async fn auth_from_did_unknown_did_errors() {
        let (_store, acl_ks, sessions_ks, _dir) = fresh_acl_ks().await;
        let err = auth_from_did("did:key:zUnknownPeer", &acl_ks, &sessions_ks)
            .await
            .unwrap_err();
        // No ACL entry → current_authority surfaces a not-found / forbidden
        // class error; the exact variant is the ACL layer's, we just pin
        // that it is an error (never silently authorized).
        assert!(
            matches!(err, AppError::Forbidden(_) | AppError::NotFound(_)),
            "expected unauthorized-class error, got {err:?}"
        );
    }

    /// Fragmented DID collapses to base for the core too.
    #[tokio::test]
    async fn auth_from_did_fragment_collapses() {
        let (_store, acl_ks, sessions_ks, _dir) = fresh_acl_ks().await;
        let base = "did:key:zCoreBase";
        store_acl_entry(&acl_ks, &AclEntry::new(base, Role::Reader, "test"))
            .await
            .unwrap();

        let claims = auth_from_did(&format!("{base}#zCoreBase"), &acl_ks, &sessions_ks)
            .await
            .unwrap();
        assert_eq!(claims.did, base);
    }

    // ── The ceremony carve-out ───────────────────────────────────────────
    //
    // An approver device holds no authority to *act* — that is the entire point
    // of the `approve_scope` axis — so it has no reason to hold an ACL entry.
    // Before these, the transport gate refused it before any of the consent code
    // written to accommodate it could run, and the operator saw an approval that
    // a human gave, the wallet sent, and the VTA silently discarded.

    const DECISION: &str = vta_sdk::trust_tasks::TASK_TASK_CONSENT_DECISION_0_2;
    const STEP_UP: &str = vta_sdk::trust_tasks::TASK_AUTH_STEP_UP_APPROVE_RESPONSE_0_7;
    const ORDINARY: &str = "https://trusttasks.org/spec/vta/webvh/dids/update/1.0";
    const APPROVER: &str = "did:key:zApproverNotInAcl";

    fn envelope(type_uri: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "id": "urn:uuid:00000000-0000-0000-0000-000000000001",
            "type": type_uri,
            "issuer": APPROVER,
            "recipient": "did:example:vta",
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": { "challenge": "n", "payloadDigest": "d", "decision": "approve" },
        }))
        .unwrap()
    }

    /// State whose `webvh-approvers` set names `APPROVER` — the operator has
    /// declared it an approver, and has (correctly) given it no ACL entry.
    async fn state_with_named_approver() -> (crate::server::AppState, tempfile::TempDir) {
        let (state, dir) = crate::test_support::build_signing_test_app_state().await;
        state
            .config
            .write()
            .await
            .policy
            .approver_sets
            .insert("webvh-approvers".into(), vec![APPROVER.into()]);
        (state, dir)
    }

    /// The case from the field: an approver in the VTA's `approver_set` but not
    /// in its ACL. Its decision must reach the dispatcher.
    #[tokio::test]
    async fn a_ceremony_task_from_an_unenrolled_approver_is_dispatched() {
        let (state, _dir) = state_with_named_approver().await;

        let claims = auth_for_trust_task_envelope(&state, APPROVER, &envelope(DECISION))
            .await
            .expect("an unenrolled approver must be able to deliver its decision");

        // The proven DID rides through — replay dedup, the audit trail and
        // `handle_approve_response`'s issuer check all key on it.
        assert_eq!(claims.did, APPROVER);
        // …carrying no authority whatsoever.
        assert_eq!(claims.role, Role::Monitor);
        assert!(claims.allowed_contexts.is_empty());
        assert!(!claims.is_super_admin());
    }

    /// The floor on the carve-out. A DID in no approver set is refused before it
    /// can reach `handle_decision` — whose `denied:no_pending` audit row is a
    /// durable write, and audit retention is time-based, not size-capped. Only
    /// DIDs the operator actually named get to spend that write.
    #[tokio::test]
    async fn a_stranger_cannot_use_a_consent_decision_to_reach_the_handler() {
        let (state, _dir) = state_with_named_approver().await;
        let err = auth_for_trust_task_envelope(&state, "did:key:zPasserby", &envelope(DECISION))
            .await
            .expect_err("a DID in no approver set must not reach the consent handler");
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");
    }

    /// Step-up is deliberately unfiltered: its authorized signer is
    /// `pending.approver`, recorded at mint and not required to hold an ACL
    /// entry — the delegated phone-as-authorizer — and no cheap membership test
    /// covers it. It needs no floor either: `handle_approve_response` writes no
    /// audit row on an unknown challenge, so there is no durable write to spend.
    #[tokio::test]
    async fn a_step_up_approve_response_needs_no_approver_set_membership() {
        let (state, _dir) = state_with_named_approver().await;
        let claims =
            auth_for_trust_task_envelope(&state, "did:key:zHoldersPhone", &envelope(STEP_UP))
                .await
                .expect("a delegated step-up approver holds neither ACL entry nor set membership");
        assert_eq!(claims.role, Role::Monitor);
        assert!(claims.allowed_contexts.is_empty());
    }

    /// An issuer or verifier is a counterparty to this holder, not an operator
    /// of it: its `offer`, `issue` or `query` reaches the handler from a DID the
    /// ACL has never heard of, on a claim that reaches nothing. Before these
    /// were Trust Tasks they bypassed this gate by not being in the envelope at
    /// all — and skipped every document check with it.
    #[tokio::test]
    async fn a_credential_exchange_step_from_a_counterparty_is_dispatched_with_no_authority() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        for uri in [
            vta_sdk::protocols::credential_exchange::OFFER,
            vta_sdk::protocols::credential_exchange::ISSUE,
            vta_sdk::protocols::credential_exchange::QUERY,
        ] {
            let claims = auth_for_trust_task_envelope(&state, "did:key:zIssuer", &envelope(uri))
                .await
                .unwrap_or_else(|e| panic!("{uri} from a counterparty must dispatch: {e:?}"));
            assert_eq!(claims.did, "did:key:zIssuer", "{uri}");
            assert_eq!(claims.role, Role::Monitor, "{uri}");
            assert!(claims.allowed_contexts.is_empty(), "{uri}");
            assert!(!claims.is_super_admin(), "{uri}");
        }
    }

    /// A public task (`vta_sdk::trust_tasks::PUBLIC_URIS`) is answered to anyone:
    /// a sender the ACL has never heard of reaches it on a claim that reaches
    /// nothing, as an anonymous HTTPS caller does.
    #[tokio::test]
    async fn a_public_task_from_an_unknown_sender_is_dispatched_with_no_authority() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        for uri in vta_sdk::trust_tasks::PUBLIC_URIS {
            let claims = auth_for_trust_task_envelope(&state, "did:key:zVerifier", &envelope(uri))
                .await
                .unwrap_or_else(|e| panic!("{uri} is public: {e:?}"));
            assert_eq!(claims.role, Role::Monitor, "{uri}");
            assert!(claims.allowed_contexts.is_empty(), "{uri}");
            assert!(!claims.is_super_admin(), "{uri}");
        }
    }

    /// Only the three steps a counterparty *sends*. The operator's approval
    /// surface over deferred presentations stays behind the ACL, and so do the
    /// steps this VTA sends (`request`, `present`), which it never receives.
    #[tokio::test]
    async fn the_counterparty_carve_out_covers_no_other_credential_task() {
        let (state, _dir) = crate::test_support::build_signing_test_app_state().await;
        for uri in [
            vta_sdk::protocols::credential_exchange::PENDING_LIST,
            vta_sdk::protocols::credential_exchange::PENDING_APPROVE,
            vta_sdk::protocols::credential_exchange::PENDING_DENY,
            vta_sdk::protocols::credential_exchange::REQUEST,
            vta_sdk::protocols::credential_exchange::PRESENT,
        ] {
            let err = auth_for_trust_task_envelope(&state, "did:key:zIssuer", &envelope(uri))
                .await
                .expect_err(uri);
            assert!(matches!(err, AppError::Forbidden(_)), "{uri}: got {err:?}");
        }
    }

    /// The carve-out is for ceremony tasks and nothing else. The same
    /// named approver submitting the operation the ceremony *authorizes* is
    /// refused — otherwise this would be a hole, not a gate.
    #[tokio::test]
    async fn a_named_approver_still_cannot_submit_an_ordinary_task() {
        let (state, _dir) = state_with_named_approver().await;
        let err = auth_for_trust_task_envelope(&state, APPROVER, &envelope(ORDINARY))
            .await
            .expect_err("a webvh update from an unenrolled DID must still be refused");
        assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");
    }

    /// A body we cannot read is not a ceremony task. Nothing may talk its way
    /// past the ACL by being unparseable.
    #[tokio::test]
    async fn an_unreadable_envelope_from_an_unenrolled_sender_is_refused() {
        let (state, _dir) = state_with_named_approver().await;
        for body in [b"not json".as_slice(), b"{}".as_slice(), b"".as_slice()] {
            let err = auth_for_trust_task_envelope(&state, APPROVER, body)
                .await
                .expect_err("an unparseable body must not reach the carve-out");
            assert!(matches!(err, AppError::Forbidden(_)), "got {err:?}");
        }
    }

    /// The carve-out is a *fallback*, not an override. An approver that IS
    /// enrolled keeps the claims its ACL entry earns it — a co-located approver
    /// which is also an admin must not be silently downgraded.
    #[tokio::test]
    async fn an_enrolled_sender_keeps_its_real_claims_on_a_ceremony_task() {
        let (state, _dir) = state_with_named_approver().await;
        let did = "did:key:zEnrolledApprover";
        store_acl_entry(
            &state.acl_ks,
            &AclEntry::new(did, Role::Admin, "test").with_contexts(vec!["ctx-a".into()]),
        )
        .await
        .unwrap();

        let claims = auth_for_trust_task_envelope(&state, did, &envelope(DECISION))
            .await
            .unwrap();
        assert_eq!(claims.role, Role::Admin);
        assert_eq!(claims.allowed_contexts, vec!["ctx-a"]);
    }

    /// A lapsed ACL grant must not strand a decision either. Approve-authority
    /// comes from the approver set, not from an ACL row; where a grant's
    /// *delegation* does depend on live ACL state, `compute_delegated_contexts`
    /// re-reads it and refuses the expired entry at the point it would actually
    /// confer something.
    #[tokio::test]
    async fn an_expired_grant_still_lets_a_ceremony_task_through_with_nothing() {
        let (state, _dir) = state_with_named_approver().await;
        store_acl_entry(
            &state.acl_ks,
            &AclEntry::new(APPROVER, Role::Admin, "test")
                .with_contexts(vec!["ctx-a".into()])
                .with_created_at(now_epoch().saturating_sub(7200))
                .with_expires_at(Some(now_epoch().saturating_sub(60))),
        )
        .await
        .unwrap();

        let claims = auth_for_trust_task_envelope(&state, APPROVER, &envelope(DECISION))
            .await
            .expect("a lapsed grant must not strand an approval");
        assert_eq!(
            claims.role,
            Role::Monitor,
            "the lapsed entry's admin role must NOT be resurrected by the carve-out"
        );
        assert!(claims.allowed_contexts.is_empty());
    }

    /// No session row is minted for an unenrolled approver. Otherwise any DID
    /// that can reach the mediator could write one.
    #[tokio::test]
    async fn the_carve_out_does_not_mint_a_session_for_an_unenrolled_did() {
        use crate::auth::session::get_session;
        let (state, _dir) = state_with_named_approver().await;

        auth_for_trust_task_envelope(&state, APPROVER, &envelope(DECISION))
            .await
            .unwrap();

        assert!(
            get_session(&state.sessions_ks, APPROVER)
                .await
                .unwrap()
                .is_none(),
            "a ceremony dispatch must not create session state for an unenrolled DID"
        );
    }

    /// First contact reports `aal1`, keyed on the DID. After a step-up elevates
    /// that same `session:{did}` row, the *next* message reports the elevated
    /// acr — the whole point of a persistent, transport-agnostic session. Before
    /// this change `auth_from_did` hardcoded `aal1`, so a verified elevation was
    /// invisible and the caller could never clear a step-up gate over DIDComm.
    #[tokio::test]
    async fn auth_from_did_reports_persisted_elevated_acr() {
        use crate::auth::session::{get_session, update_session};

        let (_store, acl_ks, sessions_ks, _dir) = fresh_acl_ks().await;
        let did = "did:key:zElevatedCaller";
        store_acl_entry(
            &acl_ks,
            &AclEntry::new(did, Role::Admin, "test").with_expires_at(Some(now_epoch() + 3600)),
        )
        .await
        .unwrap();

        // First contact → aal1, session_id is the DID.
        let first = auth_from_did(did, &acl_ks, &sessions_ks).await.unwrap();
        assert_eq!(first.acr, "aal1");
        assert_eq!(first.session_id, did);

        // Elevate the row as the step-up handler does.
        let mut s = get_session(&sessions_ks, did).await.unwrap().unwrap();
        s.acr = "aal2".into();
        s.acr_expires_at = Some(now_epoch() + 900);
        update_session(&sessions_ks, &s).await.unwrap();

        // Next message observes the elevation.
        let next = auth_from_did(did, &acl_ks, &sessions_ks).await.unwrap();
        assert_eq!(next.acr, "aal2");
    }
}
