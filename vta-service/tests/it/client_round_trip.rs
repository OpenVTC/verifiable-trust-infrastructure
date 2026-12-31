//! Round-trip contract tests: the **real `VtaClient`** against the **real
//! router**, over a real socket.
//!
//! # Why this file exists
//!
//! Every other test in the workspace exercises one side of the wire and mocks
//! the other:
//!
//! - `vta-sdk/tests/client_rest.rs` drives the real client against a wiremock,
//!   so it proves the client agrees with a **hand-written fixture**.
//! - `tests/e2e/tests/client_didcomm.rs` drives the real client against a
//!   mocked responder — same shape, different transport.
//! - `vta-service/tests/api_integration.rs` drives the real router with
//!   hand-written JSON, so it proves the server agrees with **another
//!   hand-written fixture**.
//!
//! Nothing compares the two *real* implementations. When a wire type is
//! reshaped, both sides can be updated to disagree with each other and every
//! test still passes, because each is measured against its own fixture. That is
//! not hypothetical: folding the ACL surface onto canonical `acl/*` (#840 phase
//! A) changed the server's responses while the SDK client still parsed the old
//! shape. Nothing failed. The CLI would have broken in production, and the
//! defect was found by reading rather than by testing.
//!
//! These tests close that gap for the surfaces that fold has already reshaped.
//! **When you reshape a wire type, add a case here** — it is the only place a
//! client/server mismatch is a test failure rather than a runtime surprise.
//!
//! # What "round trip" means here
//!
//! Both directions, end to end:
//!
//! 1. the client **serialises** a request the server can deserialise, and
//! 2. the server **serialises** a response the client can deserialise,
//! 3. with the values intact in both directions.
//!
//! Step 3 is the part a smoke test misses. `create` returning `Ok` proves the
//! shapes are compatible; it does not prove `scopes` survived, and a dropped
//! scope list on an admin entry is a **permanent super-admin**.

use vta_test_support::MockVta;

use vta_sdk::client::{CreateAclRequest, UpdateAclRequest, VtaClient};

/// A client authenticated as an unrestricted admin against a live mock VTA.
async fn admin_client(mock: &MockVta) -> VtaClient {
    mock.signing_client(0x30, "admin", vec![]).await
}

// ── ACL ─────────────────────────────────────────────────────────────

/// The full ACL lifecycle through the real client: grant, show, list, update,
/// revoke.
///
/// Each step asserts the *values*, not just that the call succeeded. The fold
/// renamed `did`→`subject` and `allowedContexts`→`scopes` and moved expiry from
/// epoch seconds to RFC 3339; a mismatch on any of those deserialises to a
/// default rather than an error, so only checking the value catches it.
#[tokio::test]
async fn acl_lifecycle_round_trips_through_the_real_client() {
    let mock = MockVta::start().await;
    let client = admin_client(&mock).await;
    let subject = "did:key:z6MkRoundTripSubject";

    // ── grant ───────────────────────────────────────────────────────
    let created = client
        .create_acl(
            CreateAclRequest::new(subject, "application")
                .label("round trip")
                .contexts(vec!["ctx1".into()]),
        )
        .await
        .expect("grant round-trips");

    assert_eq!(created.did, subject);
    assert_eq!(created.role, "application");
    assert_eq!(
        created.allowed_contexts,
        vec!["ctx1".to_string()],
        "a dropped scope list on an admin entry is a permanent super-admin, so \
         the scopes must survive the round trip rather than defaulting to empty"
    );
    assert_eq!(created.label.as_deref(), Some("round trip"));

    // ── show ────────────────────────────────────────────────────────
    let fetched = client.get_acl(subject).await.expect("show round-trips");
    assert_eq!(fetched.did, subject);
    assert_eq!(fetched.allowed_contexts, vec!["ctx1".to_string()]);
    assert_eq!(
        fetched.role, created.role,
        "show and grant must describe the same entry"
    );

    // ── list ────────────────────────────────────────────────────────
    let listed = client.list_acl(None).await.expect("list round-trips");
    let found = listed
        .entries
        .iter()
        .find(|e| e.did == subject)
        .expect("the granted entry appears in the listing");
    assert_eq!(found.allowed_contexts, vec!["ctx1".to_string()]);

    // ── update ──────────────────────────────────────────────────────
    let updated = client
        .update_acl(
            subject,
            UpdateAclRequest {
                label: Some("renamed".into()),
                allowed_contexts: None,
                step_up_approver: None,
                step_up_require: None,
                approve_scope: None,
                allowed_keys: None,
                capabilities: None,
                purposes: None,
                attestation_grants: None,
            },
        )
        .await
        .expect("update round-trips");
    assert_eq!(updated.label.as_deref(), Some("renamed"));
    assert_eq!(
        updated.allowed_contexts,
        vec!["ctx1".to_string()],
        "an omitted member must leave the stored value alone, not clear it"
    );

    // ── revoke ──────────────────────────────────────────────────────
    client
        .delete_acl(subject)
        .await
        .expect("revoke round-trips");
    assert!(
        client.get_acl(subject).await.is_err(),
        "the entry is gone after revocation"
    );
}

/// Expiry crosses the wire as RFC 3339 and comes back as the same instant.
///
/// The fold changed this member's *representation* while leaving its Rust type
/// as epoch seconds, so a broken conversion yields `0` or `None` rather than a
/// parse error — a silent failure that would quietly make a time-boxed grant
/// permanent, or expire it immediately.
#[tokio::test]
async fn acl_expiry_survives_the_epoch_rfc3339_conversion() {
    let mock = MockVta::start().await;
    let client = admin_client(&mock).await;
    let subject = "did:key:z6MkExpiringSubject";
    let expires_at = 1_800_000_000u64;

    let created = client
        .create_acl(
            CreateAclRequest::new(subject, "application")
                .contexts(vec!["ctx1".into()])
                .expires_at(expires_at),
        )
        .await
        .expect("grant with expiry round-trips");

    assert_eq!(
        created.expires_at,
        Some(expires_at),
        "expiry must survive epoch → RFC 3339 → epoch unchanged; a broken \
         conversion reads as permanent or already-expired rather than failing"
    );

    let fetched = client.get_acl(subject).await.expect("show round-trips");
    assert_eq!(fetched.expires_at, Some(expires_at));
}

/// The step-up and approve members survive the round trip through their
/// canonical nesting.
///
/// These moved from five flat members into `stepUp{}` and `approve{}`. Both are
/// authority-bearing: a dropped `approve` silently confers nothing (safe but
/// wrong), and a dropped `stepUp.approver` loses a field a caller set.
///
/// `stepUp.require` has its own tests below: `self` round-trips, a delegated
/// mode is refused.
#[tokio::test]
async fn acl_step_up_and_approve_survive_their_canonical_nesting() {
    let mock = MockVta::start().await;
    let client = admin_client(&mock).await;
    let subject = "did:key:z6MkNestedSubject";

    let created = client
        .create_acl(
            CreateAclRequest::new(subject, "application")
                .contexts(vec!["ctx1".into()])
                .step_up_approver("did:key:z6MkTheApprover"),
        )
        .await
        .expect("grant with step-up round-trips");

    assert_eq!(
        created.step_up_approver(),
        Some("did:key:z6MkTheApprover"),
        "the approver field must survive the nesting"
    );

    // And again on the read path, which is a different response type.
    let fetched = client.get_acl(subject).await.expect("show round-trips");
    assert_eq!(fetched.step_up_approver(), Some("did:key:z6MkTheApprover"));
}

/// `stepUp.require: self` is written, read back and cleared through the real
/// client — the path `pnm acl create/update --step-up-require` takes.
///
/// #914 refused every value; with the requirement enforced again
/// (`trust_tasks::entry_step_up`, VTI-ACL-002), `self` is a requirement this
/// VTA satisfies, so a write may set it.
#[tokio::test]
async fn acl_step_up_require_self_round_trips_and_clears() {
    let mock = MockVta::start().await;
    let client = admin_client(&mock).await;
    let subject = "did:key:z6MkSelfStepUpSubject";

    let created = client
        .create_acl(
            CreateAclRequest::new(subject, "application")
                .contexts(vec!["ctx1".into()])
                .step_up_require("self"),
        )
        .await
        .expect("a `self` step-up requirement is accepted on create");
    assert_eq!(created.step_up_require(), Some("self"));
    let fetched = client.get_acl(subject).await.expect("show round-trips");
    assert_eq!(fetched.step_up_require(), Some("self"));

    for clear in ["", "none"] {
        client
            .update_acl(
                subject,
                UpdateAclRequest {
                    step_up_require: Some("self".into()),
                    ..Default::default()
                },
            )
            .await
            .expect("a `self` step-up requirement is accepted on update");
        assert_eq!(
            client.get_acl(subject).await.unwrap().step_up_require(),
            Some("self")
        );
        client
            .update_acl(
                subject,
                UpdateAclRequest {
                    step_up_require: Some(clear.into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap_or_else(|e| panic!("{clear:?} clears the requirement: {e}"));
        assert_eq!(
            client.get_acl(subject).await.unwrap().step_up_require(),
            None,
            "{clear:?} must clear the requirement"
        );
    }
}

/// A delegated `stepUp.require` is refused, not carried.
///
/// A third party ratifying the subject's elevation is what VTI-APV-005
/// forbids, and an entry carrying one is refused on every request
/// (`trust_tasks::entry_step_up`), so storing it would lock the subject out.
/// The refusal has to reach the client — a caller that sets the field and gets
/// a success has been told something false.
#[tokio::test]
async fn acl_step_up_require_is_refused_rather_than_stored() {
    let mock = MockVta::start().await;
    let client = admin_client(&mock).await;

    let err = client
        .create_acl(
            CreateAclRequest::new("did:key:z6MkOverrideSubject", "application")
                .contexts(vec!["ctx1".into()])
                .step_up_require("delegated"),
        )
        .await
        .expect_err("a per-entry step-up override must be refused");

    let msg = err.to_string();
    assert!(
        msg.contains("not accepted on a new write"),
        "the refusal must say the write is not accepted, got: {msg}"
    );
    assert!(
        msg.contains("pnm approvals require"),
        "and name what replaces it, got: {msg}"
    );
}

/// DID-qualified `sign-attestation` grants (Appendix C.2, VTI-ACL-035) round
/// trip through the real client: written by `acl/grant/0.3` on an
/// `application` entry, read back as grants and never as a name in the
/// narrowing, kept when another member of the entry changes — the narrowing
/// included, which travels in the same wire member — and removed only when
/// asked.
#[tokio::test]
async fn acl_attestation_grants_round_trip_through_the_real_client() {
    let mock = MockVta::start().await;
    let client = admin_client(&mock).await;
    let own = mock.vta_did().to_string();
    let service = "did:key:z6MkAttestingServiceProcess";

    // ── grant: a super-admin confers the VTA's own seal ────────────────
    let created = client
        .create_acl(
            CreateAclRequest::new(service, "application")
                .contexts(vec!["ctx1".into()])
                .attestation_grants(vec![own.clone()]),
        )
        .await
        .expect("a super-admin writes an own-identity grant");
    assert_eq!(created.attestation_grants(), std::slice::from_ref(&own));
    assert!(
        !created
            .capabilities()
            .iter()
            .any(|c| c == "sign-attestation"),
        "a qualified grant is not the unqualified capability: {:?}",
        created.capabilities()
    );

    // ── show and list read it the same way ─────────────────────────────
    let shown = client.get_acl(service).await.expect("show");
    assert_eq!(shown.attestation_grants(), std::slice::from_ref(&own));
    // Written by a stored entry, so not marked as having no writer
    // (VTI-ACL-112).
    assert!(shown.unbound_attestation_grants().is_empty());
    let listed = client.list_acl(None).await.expect("list");
    let row = listed
        .entries
        .iter()
        .find(|e| e.did == service)
        .expect("listed");
    assert_eq!(row.attestation_grants(), std::slice::from_ref(&own));

    // ── another member changes; the grant stays ────────────────────────
    let relabelled = client
        .update_acl(
            service,
            UpdateAclRequest {
                label: Some("community service".into()),
                ..Default::default()
            },
        )
        .await
        .expect("label update");
    assert_eq!(relabelled.attestation_grants(), std::slice::from_ref(&own));

    // The narrowing shares the wire member: changing it must not drop the
    // grant, which the client carries over from the stored entry.
    let narrowed = client
        .update_acl(
            service,
            UpdateAclRequest {
                capabilities: Some(vec!["sign".into(), "vault-read".into()]),
                ..Default::default()
            },
        )
        .await
        .expect("narrowing update");
    assert_eq!(narrowed.attestation_grants(), std::slice::from_ref(&own));
    let mut caps = narrowed.capabilities();
    caps.sort();
    assert_eq!(caps, ["sign".to_string(), "vault-read".to_string()]);

    // And changing the grants keeps the narrowing.
    let cleared = client
        .update_acl(
            service,
            UpdateAclRequest {
                attestation_grants: Some(Vec::new()),
                ..Default::default()
            },
        )
        .await
        .expect("clearing the grants");
    assert!(cleared.attestation_grants().is_empty());
    let mut caps = cleared.capabilities();
    caps.sort();
    assert_eq!(caps, ["sign".to_string(), "vault-read".to_string()]);

    let regranted = client
        .update_acl(
            service,
            UpdateAclRequest {
                attestation_grants: Some(vec![own.clone()]),
                ..Default::default()
            },
        )
        .await
        .expect("granting again by update");
    assert_eq!(regranted.attestation_grants(), std::slice::from_ref(&own));
}

/// A grant named in both spellings — `sign-attestation@<DID>` in
/// `capabilities` and `attestation_grants` — is refused before anything is
/// sent, and the entry is left as it was (#3358 review N2).
#[tokio::test]
async fn acl_attestation_grant_named_both_ways_is_refused() {
    let mock = MockVta::start().await;
    let client = admin_client(&mock).await;
    let own = mock.vta_did().to_string();
    let service = "did:key:z6MkGrantNamedTwice";
    client
        .create_acl(CreateAclRequest::new(service, "application").contexts(vec!["ctx1".into()]))
        .await
        .expect("entry without a grant");

    let err = client
        .update_acl(
            service,
            UpdateAclRequest {
                capabilities: Some(vec![format!("sign-attestation@{own}")]),
                attestation_grants: Some(vec![own.clone()]),
                ..Default::default()
            },
        )
        .await
        .expect_err("one spelling per update");
    assert!(
        matches!(&err, vta_sdk::error::VtaError::Validation(m) if m.contains("one form")),
        "{err:?}"
    );
    let shown = client.get_acl(service).await.expect("show");
    assert!(shown.attestation_grants().is_empty());

    #[cfg(feature = "cli-synthesis")]
    {
        let message = vta_cli_common::commands::acl::cmd_acl_update(
            &client,
            service,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            Some(vec![format!("sign-attestation@{own}")]),
            None,
            Some(vec![own.clone()]),
            None,
            false,
        )
        .await
        .expect_err("the CLI refuses both flags")
        .to_string();
        assert!(
            message.contains("--capabilities sign-attestation@<did>")
                && message.contains("--attestation-grant <did>"),
            "{message}"
        );
    }
}

/// A writer who may not confer the grant is refused `permissionDenied`, and
/// `pnm acl update` turns the refusal into the command a super-admin runs
/// (Appendix C.2, VTI-ACL-112; the operator-errors rule).
#[cfg(feature = "cli-synthesis")]
#[tokio::test]
async fn acl_attestation_grant_refusal_names_the_fix() {
    let mock = MockVta::start().await;
    let client = admin_client(&mock).await;
    let own = mock.vta_did().to_string();
    let service = "did:key:z6MkServiceWithoutSeal";
    client
        .create_acl(CreateAclRequest::new(service, "application").contexts(vec!["ctx1".into()]))
        .await
        .expect("entry without a grant");

    // A context administrator holds sign-attestation by role within its
    // scope, never for the VTA's own identity, and cannot confer that.
    let ctx_admin = mock
        .signing_client(0x31, "admin", vec!["ctx1".into()])
        .await;
    let err = ctx_admin
        .update_acl(
            service,
            UpdateAclRequest {
                attestation_grants: Some(vec![own.clone()]),
                ..Default::default()
            },
        )
        .await
        .expect_err("a context admin cannot hand out the VTA's seal");
    assert!(
        matches!(err, vta_sdk::error::VtaError::Forbidden(_))
            || err.rejection_code() == Some("permissionDenied"),
        "refused as permissionDenied, got {err:?}"
    );

    let message = vta_cli_common::commands::acl::cmd_acl_update(
        &ctx_admin,
        service,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        Some(vec![own.clone()]),
        None,
        false,
    )
    .await
    .expect_err("the CLI reports the refusal")
    .to_string();
    assert!(
        message.contains(&format!("acl update {service} --attestation-grant {own}")),
        "the refusal names the command to run: {message}"
    );
    assert!(message.contains("super-admin"), "{message}");

    // Nothing was written.
    let shown = client.get_acl(service).await.expect("show");
    assert!(shown.attestation_grants().is_empty());
}

// ── Config ──────────────────────────────────────────────────────────

/// The config registry round-trips, and identity is readable but not writable.
///
/// `config/*` moved from three named typed fields to a key registry in the same
/// phase, so it has the same client/server mismatch exposure as ACL.
#[tokio::test]
async fn config_registry_round_trips_and_identity_stays_read_only() {
    let mock = MockVta::start().await;
    let client = admin_client(&mock).await;

    // ── read ────────────────────────────────────────────────────────
    let cfg = client.get_config().await.expect("config/show round-trips");
    assert!(
        cfg.vta_did().is_some(),
        "the VTA DID must remain readable — nothing else exposes it, which is \
         why it is a registry key marked immutable rather than absent"
    );

    // ── patch a mutable key ─────────────────────────────────────────
    let mut overrides = std::collections::HashMap::new();
    overrides.insert("vta_name".to_string(), serde_json::json!("round tripped"));
    let patched = client
        .update_config(vta_sdk::client::UpdateConfigRequest {
            patch: vta_sdk::protocols::vta_management::update_config::UpdateConfigBody::new(
                overrides,
            ),
        })
        .await
        .expect("config/patch round-trips");
    assert_eq!(patched.applied, vec!["vta_name".to_string()]);
    assert!(patched.rejected.is_empty(), "{patched:?}");

    // …and the change is visible on the read path.
    let cfg = client.get_config().await.expect("config/show round-trips");
    assert_eq!(cfg.vta_name(), Some("round tripped"));

    // ── identity is refused, through the real client ────────────────
    let mut overrides = std::collections::HashMap::new();
    overrides.insert(
        "vta_did".to_string(),
        serde_json::json!("did:key:z6MkAttacker"),
    );
    let patched = client
        .update_config(vta_sdk::client::UpdateConfigRequest {
            patch: vta_sdk::protocols::vta_management::update_config::UpdateConfigBody::new(
                overrides,
            ),
        })
        .await
        .expect("a rejected key is a reported rejection, not a transport error");

    assert!(
        patched.applied.is_empty(),
        "identity must never be applied: {patched:?}"
    );
    assert_eq!(patched.rejected.len(), 1);
    assert_eq!(patched.rejected[0].key, "vta_did");
    assert!(
        !patched.rejected[0].reason.is_empty(),
        "the rejection must explain itself — an operator learns the rule, not \
         just the refusal"
    );
}

// ── Audit ───────────────────────────────────────────────────────────

/// Audit list through the real client: the canonical envelope survives
/// the trip, and cursor pagination actually advances.
///
/// The failure this catches is quiet in both directions. The stored row
/// keeps its snake_case storage shape (`id`, `timestamp`) while the wire
/// carries the canonical camelCase envelope (`eventId`, `recordedAt`),
/// so a mapping that drops a field yields `None`, not an error — the
/// client parses a row full of nulls and the CLI prints em-dashes. And
/// a cursor the client fails to send back is not an error either; the
/// server simply returns page one again, so a caller walking the log
/// loops forever on the newest entries and never sees the tail.
#[tokio::test]
async fn audit_list_round_trips_through_the_real_client() {
    let mock = MockVta::start().await;
    let client = admin_client(&mock).await;

    // Generate audit rows by doing auditable work through the client.
    for i in 0..5 {
        client
            .create_acl(
                CreateAclRequest::new(format!("did:key:z6MkAuditSubject{i}"), "application")
                    .contexts(vec!["ctx1".into()]),
            )
            .await
            .expect("grant round-trips");
    }

    let params = vta_sdk::protocols::audit_management::list::ListAuditLogsBody {
        limit: Some(2),
        ..Default::default()
    };
    let first = client
        .list_audit_logs(&params)
        .await
        .expect("audit/list round-trips");

    assert_eq!(first.entries.len(), 2, "limit must be honoured");
    assert!(
        first.next_cursor.is_some(),
        "more entries exist, so the page must carry a nextCursor"
    );

    // The envelope arrives populated — not a shape-compatible row of
    // nulls.
    let entry = &first.entries[0];
    assert!(
        !entry.event_id.is_empty(),
        "eventId must survive: {entry:?}"
    );
    assert!(
        affinidi_time::parse_rfc3339(&entry.recorded_at).is_ok(),
        "recordedAt must be RFC 3339, got {:?}",
        entry.recorded_at
    );
    assert!(!entry.action.is_empty(), "action must survive: {entry:?}");
    assert!(
        entry.actor.is_some(),
        "actor must survive — 'who did this' is the question a log answers: {entry:?}"
    );

    // Page two is *different* entries, not the same page again.
    let next = client
        .list_audit_logs(
            &vta_sdk::protocols::audit_management::list::ListAuditLogsBody {
                cursor: first.next_cursor.clone(),
                ..params.clone()
            },
        )
        .await
        .expect("continuation round-trips");

    let first_ids: Vec<&str> = first.entries.iter().map(|e| e.event_id.as_str()).collect();
    for entry in &next.entries {
        assert!(
            !first_ids.contains(&entry.event_id.as_str()),
            "the cursor must advance past page one, but {} repeated",
            entry.event_id
        );
    }
    assert!(!next.entries.is_empty(), "page two should hold entries");
}

/// The filters are bound into the cursor, so resuming a page under a
/// different filter set is refused rather than silently answered from a
/// position that belonged to another query.
#[tokio::test]
async fn audit_cursor_is_bound_to_its_filters() {
    let mock = MockVta::start().await;
    let client = admin_client(&mock).await;

    for i in 0..5 {
        client
            .create_acl(
                CreateAclRequest::new(format!("did:key:z6MkBoundSubject{i}"), "application")
                    .contexts(vec!["ctx1".into()]),
            )
            .await
            .expect("grant round-trips");
    }

    let first = client
        .list_audit_logs(
            &vta_sdk::protocols::audit_management::list::ListAuditLogsBody {
                limit: Some(1),
                ..Default::default()
            },
        )
        .await
        .expect("audit/list round-trips");
    let cursor = first.next_cursor.expect("more entries remain");

    let err = client
        .list_audit_logs(
            &vta_sdk::protocols::audit_management::list::ListAuditLogsBody {
                limit: Some(1),
                cursor: Some(cursor),
                // A filter that was not in force when the cursor was minted.
                action: Some("acl.create".into()),
                ..Default::default()
            },
        )
        .await;

    assert!(
        err.is_err(),
        "changing the filters while resuming must be refused, got {err:?}"
    );
}

// ── WebVH DID get ───────────────────────────────────────────────────

/// Both legacy client methods still work after `dids/get-log` folded
/// into `dids/get`.
///
/// This is the compatibility claim the fold rests on, and it is exactly
/// the kind that fails silently. The merged response flattened the
/// record and added an optional `log`, making it a superset of both old
/// shapes — but "superset" only helped because neither client type sets
/// `deny_unknown_fields`.
///
/// **The flatten has since been dropped for a nested `record`**, which is
/// the second failure this comment predicted, and it happened for a reason
/// the comment did not anticipate: a flattened record cannot satisfy a
/// response that is `additionalProperties: false`, so the shape that was a
/// superset of both *old* client types was readable by no *conforming* one.
/// Both client methods now project the envelope, and this test still asserts
/// what it always did — that values survive rather than merely parse, which
/// is what makes it catch the runtime break the comment warned of.
#[tokio::test]
async fn webvh_get_did_round_trips_after_the_get_log_fold() {
    use vta_sdk::webvh::WebvhDidRecord;

    let mock = MockVta::start().await;
    let client = mock.signing_client(0x30, "admin", vec![]).await;

    let did = "did:webvh:example.com:round-trip";
    let record = WebvhDidRecord {
        did: did.to_string(),
        server_id: "serverless".into(),
        mnemonic: "slot-one".into(),
        scid: "scid-round-trip".into(),
        context_id: "ctx1".into(),
        portable: false,
        log_entry_count: 1,
        pre_rotation_count: 0,
        next_fragment_id: 1,
        created_at: affinidi_time::now(),
        updated_at: affinidi_time::now(),
    };
    vta_service::webvh_store::store_did(&mock.ctx.webvh_ks, &record)
        .await
        .expect("seed DID record");
    vta_service::webvh_store::store_did_log(&mock.ctx.webvh_ks, did, "{\"state\":{}}")
        .await
        .expect("seed DID log");

    // The record read: values must survive, not merely parse.
    let got = client
        .get_did_webvh(did)
        .await
        .expect("get_did_webvh round-trips");
    assert_eq!(got.did, did);
    assert_eq!(got.scid, "scid-round-trip");
    assert_eq!(got.context_id, "ctx1");

    // The new flag: the log is present only when asked for. If
    // `includeLog` failed to bind, the log would come back on every
    // record read — the fold would look like it worked while quietly
    // making every `dids/get` pay for the log.
    //
    // `GET /webvh/dids/{did}?includeLog=` was the REST twin of this task; it's
    // gone (WebVH server/DID management is Trust Tasks only now), so the
    // binding is exercised the same way every other caller reaches it: a
    // signed `webvh/dids/get/1.0` document over `/trust-tasks`, read as the
    // raw envelope so the `record`/`log` shape itself is checked, not just
    // what the SDK's typed methods choose to project from it.
    let (issuer_did, _) = vta_test_support::did_for_seed(0x30);
    let issuer_token = mock.ctx.mint_token(&issuer_did, "admin", vec![]).await;
    let raw = |include_log: bool| {
        let url = format!("{}/trust-tasks", mock.base_url());
        let token = issuer_token.clone();
        let recipient = mock.ctx.vta_did.clone();
        let issuer = issuer_did.clone();
        async move {
            let mut doc: trust_tasks_rs::TrustTask<serde_json::Value> =
                serde_json::from_value(serde_json::json!({
                    "id": format!("urn:uuid:webvh-get-{include_log}"),
                    "type": vta_sdk::trust_tasks::TASK_WEBVH_DIDS_GET_1_0,
                    "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
                    "issuer": issuer,
                    "recipient": recipient,
                    "payload": { "did": did, "includeLog": include_log },
                }))
                .expect("envelope deserialises");
            vta_test_support::sign_as(0x30, &mut doc);
            reqwest::Client::new()
                .post(url)
                .bearer_auth(token)
                .json(&doc)
                .send()
                .await
                .expect("request")
                .json::<serde_json::Value>()
                .await
                .expect("json")
        }
    };
    let without = raw(false).await;
    // Under `payload.record`, not at the top level — the retired REST route
    // shared this response type with the Trust Task, and both moved together.
    assert_eq!(without["payload"]["record"]["did"], did, "{without}");
    assert!(
        without["payload"].get("log").is_none(),
        "the log must be omitted unless requested: {without}"
    );
    let with = raw(true).await;
    // `log` is a sibling of `record`, not a member of it: it is not part of
    // the record the VTA stores, it is the DID's own history.
    assert_eq!(
        with["payload"]["log"], "{\"state\":{}}",
        "includeLog=true must return the log: {with}"
    );

    // The log read, through the path whose Trust Task folded away.
    let log = client
        .get_did_webvh_log(did)
        .await
        .expect("get_did_webvh_log round-trips");
    assert_eq!(log.did, did);
    assert_eq!(
        log.log.as_deref(),
        Some("{\"state\":{}}"),
        "the log must survive the merge into the record envelope"
    );
}

/// A key-role identity that an earlier version stored with `nextFragmentId: 0`
/// is answered with the least the specification allows, 1: its record and its
/// log can be read.
#[tokio::test]
async fn a_did_stored_with_no_next_fragment_is_answered_with_the_first() {
    let mock = MockVta::start().await;
    let client = mock.signing_client(0x33, "admin", vec![]).await;
    let did = "did:webvh:example.com:stored-before";
    let record = vta_sdk::webvh::WebvhDidRecord {
        did: did.to_string(),
        server_id: "serverless".into(),
        mnemonic: String::new(),
        scid: "scid-stored-before".into(),
        context_id: "ctx1".into(),
        portable: false,
        log_entry_count: 1,
        pre_rotation_count: 1,
        next_fragment_id: 0,
        created_at: affinidi_time::now(),
        updated_at: affinidi_time::now(),
    };
    let webvh = &mock.ctx.webvh_ks;
    vta_service::webvh_store::store_did(webvh, &record)
        .await
        .expect("the record");
    vta_service::webvh_store::store_did_log(webvh, did, "{\"state\":{}}")
        .await
        .expect("the log");
    let row = webvh.get_raw(format!("did:{did}")).await.unwrap().unwrap();
    let row: serde_json::Value = serde_json::from_slice(&row).unwrap();
    assert_eq!(row["nextFragmentId"], 0, "stored as before: {row}");

    let got = client.get_did_webvh(did).await.expect("the record is read");
    assert_eq!(got.next_fragment_id, 1);
    let log = client
        .get_did_webvh_log(did)
        .await
        .expect("the log is read");
    assert_eq!(log.log.as_deref(), Some("{\"state\":{}}"));
}

// ── WebVH server registration ───────────────────────────────────────

/// The merged `servers/register` behaves correctly on every path the
/// two tasks it replaces used to cover, through the real client.
///
/// The one that matters is the last: an upsert keyed only on `id`
/// would happily re-point an existing registration at a different
/// host. That silently redirects every DID resolving through it, and
/// unwinding it needs coordinated teardown on the old host — so the
/// merge has to refuse it rather than treat it as an update.
#[tokio::test]
async fn webvh_server_register_upserts_but_refuses_a_repoint() {
    use vta_sdk::client::{AddWebvhServerRequest, UpdateWebvhServerRequest};

    let mock = MockVta::start().await;
    let client = admin_client(&mock).await;

    let host_did = "did:web:host-one.example";
    mock.seed_webvh_server("host1", host_did).await;

    // Label-only update, the path that was `servers/update`.
    let updated = client
        .update_webvh_server(
            "host1",
            UpdateWebvhServerRequest {
                label: Some("renamed".into()),
            },
        )
        .await
        .expect("relabel round-trips");
    assert_eq!(updated.label.as_deref(), Some("renamed"));
    assert_eq!(updated.did, host_did, "a relabel must not touch the DID");

    // Re-registering the same host is idempotent rather than a conflict.
    let again = client
        .add_webvh_server(AddWebvhServerRequest {
            id: "host1".into(),
            did: host_did.into(),
            label: Some("same host".into()),
        })
        .await
        .expect("re-registering an identical host is idempotent");
    assert_eq!(again.did, host_did);
    assert_eq!(again.label.as_deref(), Some("same host"));

    // Re-pointing at a different host is refused.
    let repoint = client
        .add_webvh_server(AddWebvhServerRequest {
            id: "host1".into(),
            did: "did:web:host-two.example".into(),
            label: None,
        })
        .await;
    assert!(
        repoint.is_err(),
        "re-pointing a registration at a different DID must be refused, got {repoint:?}"
    );

    // …and the stored record is untouched by the refused attempt.
    let servers = client.list_webvh_servers().await.expect("list round-trips");
    let host1 = servers
        .servers
        .iter()
        .find(|s| s.id == "host1")
        .expect("host1 still registered");
    assert_eq!(
        host1.did, host_did,
        "a refused re-point must leave the registration alone"
    );

    // A label-only patch against an unknown id is still NotFound, not a
    // silent registration.
    let missing = client
        .update_webvh_server(
            "nope",
            UpdateWebvhServerRequest {
                label: Some("x".into()),
            },
        )
        .await;
    assert!(
        missing.is_err(),
        "patching an unregistered server must fail, got {missing:?}"
    );
}

// ── ACL change-role ─────────────────────────────────────────────────

/// The role transition is compare-and-swapped, through the real client.
///
/// The defect this exists to prevent: two admins acting on the same
/// stale read — one demoting, one promoting — both "succeed" under a
/// blind write, and whichever lands second silently wins. The loser's
/// intent disappears with no error anywhere, which on a *demotion*
/// means someone stays an admin who was meant to be removed.
#[tokio::test]
async fn acl_change_role_compare_and_swaps() {
    use vta_sdk::client::ChangeAclRoleRequest;

    let mock = MockVta::start().await;
    let client = admin_client(&mock).await;
    let subject = "did:key:z6MkChangeRoleSubject";

    client
        .create_acl(CreateAclRequest::new(subject, "reader").contexts(vec!["ctx1".into()]))
        .await
        .expect("grant round-trips");

    // A transition from the role they actually hold succeeds.
    let changed = client
        .change_acl_role(
            subject,
            ChangeAclRoleRequest {
                from_role: "reader".into(),
                to_role: "application".into(),
                reason: Some("promoted for the integration".into()),
            },
        )
        .await
        .expect("change-role round-trips");
    assert_eq!(
        changed.role, "application",
        "the new role must come back on the entry: {changed:?}"
    );

    // A transition declaring a stale `from` is refused — this is the
    // whole point of the split.
    let stale = client
        .change_acl_role(
            subject,
            ChangeAclRoleRequest {
                // They are `application` now, not `reader`.
                from_role: "reader".into(),
                to_role: "admin".into(),
                reason: None,
            },
        )
        .await;
    assert!(
        stale.is_err(),
        "a stale fromRole must be refused, got {stale:?}"
    );

    // …and the refusal left the entry alone.
    let after = client.get_acl(subject).await.expect("show round-trips");
    assert_eq!(
        after.role, "application",
        "a refused change must not modify the entry"
    );

    // An unrecognized role is a caller error, not a 500.
    let bogus = client
        .change_acl_role(
            subject,
            ChangeAclRoleRequest {
                from_role: "application".into(),
                to_role: "superuser".into(),
                reason: None,
            },
        )
        .await;
    assert!(bogus.is_err(), "an unknown role must be refused");

    // `acl/update` no longer carries a role at all, so the only way to
    // move one is through the checked path above.
    let updated = client
        .update_acl(
            subject,
            vta_sdk::client::UpdateAclRequest {
                label: Some("still an application".into()),
                allowed_contexts: None,
                step_up_approver: None,
                step_up_require: None,
                approve_scope: None,
                allowed_keys: None,
                capabilities: None,
                purposes: None,
                attestation_grants: None,
            },
        )
        .await
        .expect("update round-trips");
    assert_eq!(
        updated.role, "application",
        "update must leave the role untouched"
    );
}

// ── App state ───────────────────────────────────────────────────────

/// A first pull of a namespace nothing has written to yet must be a valid
/// reply, in both modes.
///
/// The namespace counter starts at 0, but `highWatermark` is a `Version`, which
/// the schema bounds at 1 or more. Emitting the 0 made MockVta's response
/// conformance check answer `responseSchemaViolation`, so every consumer's
/// first sync against an empty namespace failed (#2029). With nothing written
/// there is no watermark to report, so the member is absent, and a consumer
/// keeps the `sinceVersion` it sent.
#[tokio::test]
async fn app_state_list_of_an_unwritten_namespace_is_a_valid_reply() {
    let mock = MockVta::start_provisionable().await;
    let client = admin_client(&mock).await;
    client
        .create_context(vta_sdk::client::CreateContextRequest {
            id: "ctx-empty".into(),
            name: "Empty".into(),
            description: None,
            parent: None,
        })
        .await
        .expect("create context");

    let feed = client
        .app_state_changes_since("ctx-empty", "fresh", 0, None, true, Some(100), None)
        .await
        .expect("a first change-feed pull of an empty namespace succeeds");
    assert_eq!(feed["records"], serde_json::json!([]));
    assert!(
        feed.get("highWatermark").is_none(),
        "no write yet, so no watermark: {feed}"
    );

    let snapshot = client
        .app_state_list("ctx-empty", Some("fresh"), None, true, Some(100), None)
        .await
        .expect("a snapshot of an empty namespace succeeds");
    assert!(snapshot.get("highWatermark").is_none(), "{snapshot}");

    // The first write gives the namespace a watermark, and it is reported.
    client
        .app_state_put("ctx-empty", "fresh", "k", serde_json::json!(1), None)
        .await
        .expect("put");
    let feed = client
        .app_state_changes_since("ctx-empty", "fresh", 0, None, true, Some(100), None)
        .await
        .expect("pull after a write");
    assert_eq!(feed["highWatermark"], serde_json::json!(1));
}

/// An entry suspended because its writer is gone is said to be so, also after
/// it is granted again, until an administrator re-establishes it; one in force
/// is not (`acl/show/0.6`, `acl/suspended/re-establish/0.1`).
#[tokio::test]
async fn a_suspended_entry_is_told_apart_and_lifted_through_the_real_client() {
    use vta_sdk::protocols::acl_management::revoke::RevokeDisposition;

    let mock = MockVta::start().await;
    let admin = admin_client(&mock).await;
    let writer = mock.signing_client(0x31, "admin", vec![]).await;
    let writer_did = writer.signer_did().expect("signs as itself").to_string();
    let subject = "did:key:z6MkRoundTripDependant";
    let grant = || CreateAclRequest::new(subject, "admin").contexts(vec!["ctx1".into()]);

    writer.create_acl(grant()).await.expect("grant");
    assert_eq!(admin.suspended_acl_entry(subject).await.unwrap(), None);
    let suspend = RevokeDisposition::Suspend;
    admin
        .revoke_acl_entry(&writer_did, Some(&suspend), false, None)
        .await
        .expect("the writer is removed");
    let before = admin.suspended_acl_entry(subject).await.unwrap();
    let before = before.expect("suspended");
    admin.create_acl(grant()).await.expect("granted again");

    let suspended = admin.suspended_acl_entry(subject).await.unwrap();
    let suspended = suspended.expect("still suspended");
    assert_eq!(suspended.suspension.departed, writer_did);
    assert_eq!(suspended.suspension.cause, "revoked");
    assert_eq!(suspended.act["contexts"], serde_json::json!(["ctx1"]));

    // Only what the administrator looked at is lifted.
    assert!(admin.reestablish_acl_entry(&before, None).await.is_err());
    admin
        .reestablish_acl_entry(&suspended, Some("still in use"))
        .await
        .expect("re-established");
    assert_eq!(admin.suspended_acl_entry(subject).await.unwrap(), None);
    let entry = admin.get_acl(subject).await.expect("in force again");
    assert_eq!(entry.allowed_contexts, vec!["ctx1".to_string()]);
    // A second time there is nothing to lift, nor for a DID without an entry.
    assert!(admin.reestablish_acl_entry(&suspended, None).await.is_err());
    let nobody = admin.suspended_acl_entry("did:key:z6MkNobody").await;
    assert_eq!(nobody.unwrap(), None);
}

/// A setup key without a claim window, asking for a new administrator and for
/// its context to be created, is refused with nothing left behind; the same
/// request from one that has the window creates both.
#[tokio::test]
async fn a_setup_key_without_a_claim_window_leaves_no_context_behind() {
    use vta_sdk::provision_integration::http::{AdminScope, ProvisionIntegrationRequest};
    use vta_sdk::provision_integration::{
        AdminRotationAsk, BootstrapAsk, BootstrapRequest, DidTemplateRef,
    };
    const SEED: u8 = 0x32;

    let mock = MockVta::start_provisionable().await;
    let admin = admin_client(&mock).await;
    for (context, window) in [("without", false), ("with", true)] {
        let setup = mock.signing_client(SEED, "admin", vec![]).await;
        let did = setup.signer_did().expect("signs as itself").to_string();
        if window {
            mock.authorize_setup_key(&did, Vec::new()).await;
        }
        let ask = BootstrapAsk::AdminRotation(AdminRotationAsk {
            context_hint: Some(context.into()),
            admin_template: DidTemplateRef {
                name: "vta-admin".into(),
                vars: Default::default(),
            },
            note: None,
        });
        let ttl = std::time::Duration::from_secs(600);
        let request = BootstrapRequest::sign(&[SEED; 32], &did, [1; 16], ttl, None, ask)
            .await
            .expect("sign");
        let answer = setup
            .provision_integration(ProvisionIntegrationRequest {
                request: request.to_signed_wire_value().unwrap(),
                context: Some(context.into()),
                assertion: None,
                vc_validity_seconds: None,
                create_context: true,
                admin_scope: AdminScope::default(),
            })
            .await;
        match &answer {
            Ok(_) => assert!(window),
            Err(e) => assert!(!window && e.to_string().contains("--claim-by 1h"), "{e}"),
        }
        let created = admin.get_context(context).await;
        assert_eq!(created.is_ok(), window, "{created:?}");
    }
}

/// `pnm acl delete` of a suspended entry removes it, as of any other, and says
/// first what that means for the DID; of a DID without an entry it is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_suspended_entry_is_deleted_by_the_command() {
    use vta_cli_common::commands::acl::cmd_acl_delete;
    use vta_sdk::protocols::acl_management::revoke::RevokeDisposition;

    let mock = MockVta::start().await;
    let admin = admin_client(&mock).await;
    let writer = mock.signing_client(0x31, "admin", vec![]).await;
    let writer_did = writer.signer_did().expect("signs as itself").to_string();
    let subject = "did:key:z6MkRoundTripDependant";
    let grant = CreateAclRequest::new(subject, "admin").contexts(vec!["ctx1".into()]);
    writer.create_acl(grant).await.expect("grant");
    let suspend = RevokeDisposition::Suspend;
    admin
        .revoke_acl_entry(&writer_did, Some(&suspend), false, None)
        .await
        .expect("the writer is removed");
    assert!(admin.suspended_acl_entry(subject).await.unwrap().is_some());

    let told = tokio::task::block_in_place(|| {
        vta_cli_common::render::overheard(|| {
            tokio::runtime::Handle::current()
                .block_on(cmd_acl_delete(&admin, subject, None, None, true))
                .expect("deleted")
        })
    });
    assert!(told.contains("Suspended ACL entry"), "{told}");
    assert!(told.contains("cannot be granted again"), "{told}");
    assert!(told.contains("re-establish"), "{told}");
    assert_eq!(admin.suspended_acl_entry(subject).await.unwrap(), None);
    let again = cmd_acl_delete(&admin, subject, None, None, true).await;
    assert!(again.is_err());
}
