use super::*;
use serde_json::json;
use vta_key_roles::plan::{
    DEFAULT_PLAN_TTL_SECS, PendingKey, PlanSubject, request_digest, step_up_binding,
};
use vta_key_roles::role_keys::{KeySlot, PendingMaterial};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::specs::vta::dids::create::v1_3::IdentityKeyRole;
use vta_sdk::specs::vta::dids::create::v1_3::KeyType;

const CREATE: &str = "https://trusttasks.org/spec/vta/dids/create/1.2";
const ROTATE: &str = "https://trusttasks.org/spec/vta/dids/keys/rotate/1.1";
const NOW: i64 = 1_800_000_000;
const ALICE: &str = "did:key:z6MkAliceAdmin";
const BOB: &str = "did:key:z6MkBobAdmin";
const VTA: &str = "did:webvh:QmVta:vta.example";
const VTC: &str = "did:webvh:QmVtc:vtc.example";

fn store() -> (tempfile::TempDir, KeyspaceHandle) {
    let (dir, ks, _keys) = stores();
    (dir, ks)
}

/// The plans keyspace and the keys keyspace the sweep checks custodian
/// records in.
fn stores() -> (tempfile::TempDir, KeyspaceHandle, KeyspaceHandle) {
    let dir = tempfile::tempdir().unwrap();
    let store = vti_common::store::test_fixture::open_with_keyspaces(
        dir.path(),
        &[crate::keyspaces::DIDS_PLANS, crate::keyspaces::KEYS],
    )
    .unwrap()
    .with_layouts(crate::keyspaces::layouts::LAYOUTS);
    let ks = store.keyspace(crate::keyspaces::DIDS_PLANS).unwrap();
    let keys = store.keyspace(crate::keyspaces::KEYS).unwrap();
    (dir, ks, keys)
}

fn no_audit() -> vta_audit::SharedAuditSink {
    struct Discard;
    #[async_trait::async_trait]
    impl vta_audit::AuditSink for Discard {
        async fn record(
            &self,
            _entry: &vta_sdk::protocols::audit_management::list::AuditLogEntry,
        ) -> Result<(), AppError> {
            Ok(())
        }
    }
    std::sync::Arc::new(Discard)
}

fn payload(var: &str) -> serde_json::Value {
    json!({
        "contextId": "vtc-example",
        "method": "webvh",
        "template": "vtc-host-key-roles",
        "templateVars": { "VTC_URL": var },
        "assuranceLevel": 2,
        "dryRun": true
    })
}

fn create_draft(caller: &str, var: &str) -> PlanDraft {
    PlanDraft {
        type_uri: CREATE.into(),
        subject: PlanSubject::Creation {
            context_id: "vtc-example".into(),
        },
        caller: caller.into(),
        roles: vec![
            IdentityKeyRole::Attestation,
            IdentityKeyRole::Operational,
            IdentityKeyRole::Update,
        ],
        assurance_level: KeyAssuranceLevel::RoleSeparated,
        request_digest: request_digest(CREATE, &payload(var)).unwrap(),
        base_version_id: None,
        identity_keys: vec![],
        preview: json!({}),
        pending_keys: vec![],
    }
}

fn rotate_draft(caller: &str, role: IdentityKeyRole, version: &str) -> PlanDraft {
    let p = json!({ "did": VTC, "role": role.to_string() });
    PlanDraft {
        type_uri: ROTATE.into(),
        subject: PlanSubject::Identity { did: VTC.into() },
        caller: caller.into(),
        roles: vec![role],
        assurance_level: KeyAssuranceLevel::RoleSeparated,
        request_digest: request_digest(ROTATE, &p).unwrap(),
        base_version_id: Some(version.into()),
        identity_keys: vec!["z6MkVtcAttestation".into()],
        preview: json!({}),
        pending_keys: vec![],
    }
}

fn apply_create<'a>(caller: &'a str, digest: &'a str) -> ApplyRequest<'a> {
    ApplyRequest {
        type_uri: CREATE,
        caller,
        request_digest: digest,
        current_version_id: None,
    }
}

/// CONVENTIONS §6.1: a dry run writes the plan and nothing else, under its
/// `previewId`, and the previewed request spends it once.
#[tokio::test]
async fn conventions_6_1_a_previewed_plan_is_held_and_spent_once() {
    let (_dir, ks) = store();
    let plans = PlanStore::new(&ks);
    let plan = plans
        .preview(
            create_draft(ALICE, "https://vtc.example"),
            NOW,
            DEFAULT_PLAN_TTL_SECS,
        )
        .await
        .unwrap();
    assert_eq!(
        plans.get(&plan.preview_id).await.unwrap().as_ref(),
        Some(&plan)
    );

    let digest = plan.request_digest.clone();
    let claimed = plans
        .claim(&plan.preview_id, &apply_create(ALICE, &digest), NOW + 5)
        .await
        .unwrap();
    // While it is being applied, a second request is refused.
    let again = plans
        .claim(&plan.preview_id, &apply_create(ALICE, &digest), NOW + 6)
        .await;
    assert!(matches!(
        again,
        Err(ClaimError::Refused(ApplyRefusal::Stale(
            StaleReason::Applied
        )))
    ));
    plans.complete(claimed).await.unwrap();
    // And once applied, it is gone: the same request is stale.
    let after = plans
        .claim(&plan.preview_id, &apply_create(ALICE, &digest), NOW + 7)
        .await;
    assert!(matches!(
        after,
        Err(ClaimError::Refused(ApplyRefusal::Stale(
            StaleReason::Unknown
        )))
    ));
    assert!(ks.prefix_keys("open:").await.unwrap().is_empty());
}

/// CONVENTIONS §6.1 item 1 (adversarial): two apply requests racing on one
/// plan — exactly one claims it.
#[tokio::test]
async fn conventions_6_1_racing_applies_spend_a_plan_once() {
    let (_dir, ks) = store();
    let plans = PlanStore::new(&ks);
    let plan = plans
        .preview(
            create_draft(ALICE, "https://vtc.example"),
            NOW,
            DEFAULT_PLAN_TTL_SECS,
        )
        .await
        .unwrap();
    let digest = plan.request_digest.clone();
    let req = apply_create(ALICE, &digest);
    let (a, b) = tokio::join!(
        plans.claim(&plan.preview_id, &req, NOW + 1),
        plans.claim(&plan.preview_id, &req, NOW + 1)
    );
    assert_eq!(
        [a.is_ok(), b.is_ok()].iter().filter(|ok| **ok).count(),
        1,
        "{a:?} {b:?}"
    );
}

/// CONVENTIONS §6.1: at most one outstanding plan per subject, role and
/// caller. A second preview by the same caller supersedes the first, which can
/// no longer be spent.
#[tokio::test]
async fn conventions_6_1_one_outstanding_plan_per_subject_role_and_caller() {
    let (_dir, ks) = store();
    let plans = PlanStore::new(&ks);
    let first = plans
        .preview(
            create_draft(ALICE, "https://one.example"),
            NOW,
            DEFAULT_PLAN_TTL_SECS,
        )
        .await
        .unwrap();
    let second = plans
        .preview(
            create_draft(ALICE, "https://two.example"),
            NOW + 1,
            DEFAULT_PLAN_TTL_SECS,
        )
        .await
        .unwrap();
    let digest = first.request_digest.clone();
    let refused = plans
        .claim(&first.preview_id, &apply_create(ALICE, &digest), NOW + 2)
        .await;
    assert!(matches!(
        refused,
        Err(ClaimError::Refused(ApplyRefusal::Stale(
            StaleReason::Superseded
        )))
    ));
    // The index names the second, once per role.
    for (_, held) in ks.prefix_iter_raw("open:").await.unwrap() {
        assert_eq!(held, second.preview_id.as_bytes());
    }

    // Another caller's preview of the same context holds its own plan and
    // replaces nothing of Alice's.
    plans
        .preview(
            create_draft(BOB, "https://two.example"),
            NOW + 2,
            DEFAULT_PLAN_TTL_SECS,
        )
        .await
        .unwrap();
    let digest = second.request_digest.clone();
    assert!(
        plans
            .claim(&second.preview_id, &apply_create(ALICE, &digest), NOW + 3)
            .await
            .is_ok()
    );
}

/// A preview of one role leaves a plan for another role of the same identity
/// alone.
#[tokio::test]
async fn conventions_6_1_plans_for_different_roles_coexist() {
    let (_dir, ks) = store();
    let plans = PlanStore::new(&ks);
    let att = plans
        .preview(
            rotate_draft(ALICE, IdentityKeyRole::Attestation, "3-Qm"),
            NOW,
            3600,
        )
        .await
        .unwrap();
    plans
        .preview(
            rotate_draft(ALICE, IdentityKeyRole::Operational, "3-Qm"),
            NOW,
            3600,
        )
        .await
        .unwrap();
    assert_eq!(
        plans.get(&att.preview_id).await.unwrap().unwrap().state,
        PlanState::Pending
    );
}

/// CONVENTIONS §6.4: while a plan of the same caller, subject and role is
/// being applied, a new preview is `rotationInProgress`, not a supersession.
#[tokio::test]
async fn conventions_6_4_a_plan_being_applied_holds_its_role() {
    let (_dir, ks) = store();
    let plans = PlanStore::new(&ks);
    let plan = plans
        .preview(
            rotate_draft(ALICE, IdentityKeyRole::Attestation, "3-Qm"),
            NOW,
            3600,
        )
        .await
        .unwrap();
    let digest = plan.request_digest.clone();
    let claimed = plans
        .claim(
            &plan.preview_id,
            &ApplyRequest {
                type_uri: ROTATE,
                caller: ALICE,
                request_digest: &digest,
                current_version_id: Some("3-Qm"),
            },
            NOW + 1,
        )
        .await
        .unwrap();
    let refused = plans
        .preview(
            rotate_draft(ALICE, IdentityKeyRole::Attestation, "3-Qm"),
            NOW + 2,
            3600,
        )
        .await;
    assert!(matches!(refused, Err(PreviewError::RotationInProgress)));
    // Handed back unapplied, the role is free again.
    plans.release(claimed).await.unwrap();
    plans
        .preview(
            rotate_draft(ALICE, IdentityKeyRole::Attestation, "3-Qm"),
            NOW + 3,
            3600,
        )
        .await
        .unwrap();
}

/// VTI-KEY-180, CONVENTIONS §6.2: the answer to a step-up bound to a plan
/// marks that plan and nothing else; an answer for a lapsed plan marks
/// nothing.
#[tokio::test]
async fn vti_key_180_an_approval_marks_its_own_plan_only() {
    let (_dir, ks) = store();
    let plans = PlanStore::new(&ks);
    let mine = plans
        .preview(
            rotate_draft(ALICE, IdentityKeyRole::Attestation, "3-Qm"),
            NOW,
            3600,
        )
        .await
        .unwrap();
    let other = plans
        .preview(
            rotate_draft(ALICE, IdentityKeyRole::Operational, "3-Qm"),
            NOW,
            3600,
        )
        .await
        .unwrap();
    let marked = plans
        .answer_step_up(&mine.preview_id, ALICE, true, &[VTA], NOW + 1)
        .await
        .unwrap();
    let MarkOutcome::Marked(marked) = marked else {
        panic!("{marked:?}")
    };
    assert!(marked.is_approved());
    assert!(
        !plans
            .get(&other.preview_id)
            .await
            .unwrap()
            .unwrap()
            .is_approved()
    );

    // A second answer to the same plan changes nothing.
    assert_eq!(
        plans
            .answer_step_up(&mine.preview_id, ALICE, true, &[VTA], NOW + 2)
            .await
            .unwrap(),
        MarkOutcome::Gone
    );
    // Nor does one that arrives after its plan lapsed.
    assert_eq!(
        plans
            .answer_step_up(&other.preview_id, ALICE, true, &[VTA], NOW + 3600)
            .await
            .unwrap(),
        MarkOutcome::Gone
    );
    assert_eq!(
        plans
            .answer_step_up("pv_no-such-plan-at-all", ALICE, true, &[VTA], NOW)
            .await
            .unwrap(),
        MarkOutcome::Gone
    );
}

/// CONVENTIONS §6.3 (adversarial): the identity being changed, a key of it,
/// and the node itself cannot answer the step-up, and their answer leaves the
/// plan unapproved.
#[tokio::test]
async fn conventions_6_3_an_ineligible_approver_marks_nothing() {
    let (_dir, ks) = store();
    let plans = PlanStore::new(&ks);
    let plan = plans
        .preview(
            rotate_draft(ALICE, IdentityKeyRole::Attestation, "3-Qm"),
            NOW,
            3600,
        )
        .await
        .unwrap();
    for (approver, refusal) in [
        (VTC, ApproverRefusal::KeyOfTheIdentity),
        (
            "did:key:z6MkVtcAttestation",
            ApproverRefusal::KeyOfTheIdentity,
        ),
        (VTA, ApproverRefusal::NodeIdentity),
        (BOB, ApproverRefusal::NotTheInitiator),
    ] {
        assert_eq!(
            plans
                .answer_step_up(&plan.preview_id, approver, true, &[VTA], NOW + 1)
                .await
                .unwrap(),
            MarkOutcome::Refused(refusal),
            "{approver}"
        );
    }
    assert!(
        !plans
            .get(&plan.preview_id)
            .await
            .unwrap()
            .unwrap()
            .is_approved()
    );
}

/// `vta/dids/create/1.2`, *A step-up hold is a next step*, item 3: a declined
/// step-up ends the hold — the previewed request is then refused as declined.
#[tokio::test]
async fn create_1_2_a_declined_step_up_refuses_the_request() {
    let (_dir, ks) = store();
    let plans = PlanStore::new(&ks);
    let plan = plans
        .preview(create_draft(ALICE, "https://vtc.example"), NOW, 3600)
        .await
        .unwrap();
    plans
        .answer_step_up(&plan.preview_id, ALICE, false, &[VTA], NOW + 1)
        .await
        .unwrap();
    let digest = plan.request_digest.clone();
    assert!(matches!(
        plans
            .claim(&plan.preview_id, &apply_create(ALICE, &digest), NOW + 2)
            .await,
        Err(ClaimError::Refused(ApplyRefusal::Declined))
    ));
}

/// CONVENTIONS §6.1 and §12 (`did.keys.expired`): the sweep reaps a lapsed
/// plan, and a superseded one at once, with its outstanding-plan rows — and
/// never a plan an apply holds.
#[tokio::test]
async fn conventions_6_1_the_sweep_reaps_lapsed_and_superseded_plans() {
    let (_dir, ks, keys) = stores();
    let plans = PlanStore::new(&ks);
    let superseded = plans
        .preview(create_draft(ALICE, "https://one.example"), NOW, 3600)
        .await
        .unwrap();
    let current = plans
        .preview(create_draft(ALICE, "https://two.example"), NOW + 1, 3600)
        .await
        .unwrap();
    let applying = plans
        .preview(
            rotate_draft(BOB, IdentityKeyRole::Attestation, "3-Qm"),
            NOW,
            3600,
        )
        .await
        .unwrap();
    let digest = applying.request_digest.clone();
    let _claimed = plans
        .claim(
            &applying.preview_id,
            &ApplyRequest {
                type_uri: ROTATE,
                caller: BOB,
                request_digest: &digest,
                current_version_id: Some("3-Qm"),
            },
            NOW + 1,
        )
        .await
        .unwrap();

    let early = sweep(&ks, &keys, &no_audit(), NOW + 2).await.unwrap();
    assert_eq!(early.reaped, vec![(superseded.preview_id.clone(), false)]);
    assert!(plans.get(&current.preview_id).await.unwrap().is_some());

    let late = sweep(&ks, &keys, &no_audit(), NOW + 1 + 3600)
        .await
        .unwrap();
    assert_eq!(late.reaped, vec![(current.preview_id.clone(), true)]);
    assert_eq!(late.stuck_applying, vec![applying.preview_id.clone()]);
    assert!(plans.get(&applying.preview_id).await.unwrap().is_some());
    // Only the applying plan's own index row is left.
    let open = ks.prefix_iter_raw("open:").await.unwrap();
    assert_eq!(open.len(), 1);
    assert_eq!(open[0].1, applying.preview_id.as_bytes());
}

/// CONVENTIONS §6.1: a lapsed plan naming pending keys is reaped once its
/// keys are destroyed (the derived key's only handle is the plan's row).
#[tokio::test]
async fn conventions_6_1_a_lapsed_plans_pending_keys_are_destroyed_with_it() {
    let (_dir, ks, keys) = stores();
    let plans = PlanStore::new(&ks);
    let mut draft = create_draft(ALICE, "https://vtc.example");
    draft.pending_keys = vec![PendingKey {
        role: "attestation".into(),
        slot: KeySlot::Current,
        key_type: KeyType::Ed25519,
        public_key_multibase: vta_key_roles::public_key_multibase(KeyType::Ed25519, &[9; 32])
            .unwrap(),
        material: PendingMaterial::Derived {
            context_id: "vtc-example".into(),
            derivation_path: "m/26'/2'/0'/0'".into(),
            seed_id: 0,
        },
        label: None,
        switch: None,
    }];
    let plan = plans.preview(draft, NOW, 3600).await.unwrap();
    let report = sweep(&ks, &keys, &no_audit(), NOW + 3600).await.unwrap();
    assert!(report.kept.is_empty());
    assert_eq!(report.reaped, vec![(plan.preview_id.clone(), true)]);
    assert!(plans.get(&plan.preview_id).await.unwrap().is_none());
}

/// A row the sweep cannot read is no plan anyone can spend: it is removed.
#[tokio::test]
async fn an_unreadable_plan_row_is_swept() {
    let (_dir, ks, keys) = stores();
    ks.insert_raw("plan:pv_garbage", b"not json".to_vec())
        .await
        .unwrap();
    sweep(&ks, &keys, &no_audit(), NOW).await.unwrap();
    assert!(ks.get_raw("plan:pv_garbage").await.unwrap().is_none());
}

/// The binding the approver sees is the plan's own: computed from the plan's
/// task and `previewId`, never from the request in hand.
#[tokio::test]
async fn the_binding_is_computed_from_the_stored_plan() {
    let (_dir, ks) = store();
    let plans = PlanStore::new(&ks);
    let plan = plans
        .preview(create_draft(ALICE, "https://vtc.example"), NOW, 3600)
        .await
        .unwrap();
    let stored = plans.get(&plan.preview_id).await.unwrap().unwrap();
    assert_eq!(
        step_up_binding(&stored.type_uri, &stored.preview_id, "c").unwrap(),
        step_up_binding(CREATE, &plan.preview_id, "c").unwrap()
    );
}
