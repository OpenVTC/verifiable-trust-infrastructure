use super::*;
use serde_json::json;

const CREATE: &str = "https://trusttasks.org/spec/vta/dids/create/1.2";
const ROTATE: &str = "https://trusttasks.org/spec/vta/dids/keys/rotate/1.1";
const NOW: i64 = 1_800_000_000;
const ALICE: &str = "did:key:z6MkAliceAdmin";
const MALLORY: &str = "did:key:z6MkMallory";

fn create_payload() -> Value {
    json!({
        "contextId": "vtc-example",
        "method": "webvh",
        "template": "vtc-host-key-roles",
        "templateVars": { "VTC_URL": "https://vtc.example" },
        "assuranceLevel": 2,
        "dryRun": true
    })
}

fn draft(type_uri: &str, payload: &Value) -> PlanDraft {
    PlanDraft {
        type_uri: type_uri.into(),
        subject: PlanSubject::Creation {
            context_id: "vtc-example".into(),
        },
        caller: ALICE.into(),
        roles: vec![IdentityKeyRole::Attestation, IdentityKeyRole::Update],
        assurance_level: KeyAssuranceLevel::RoleSeparated,
        request_digest: request_digest(type_uri, payload).unwrap(),
        base_version_id: None,
        identity_keys: vec!["z6MkIdentityAttestation".into()],
        preview: json!({ "previewId": "pv_x" }),
        pending_keys: vec![],
    }
}

fn plan() -> Plan {
    Plan::new(
        draft(CREATE, &create_payload()),
        new_preview_id(),
        NOW,
        DEFAULT_PLAN_TTL_SECS,
    )
}

fn apply<'a>(digest: &'a str, version: Option<&'a str>) -> ApplyRequest<'a> {
    ApplyRequest {
        type_uri: CREATE,
        caller: ALICE,
        request_digest: digest,
        current_version_id: version,
    }
}

fn digest_of(payload: &Value) -> String {
    request_digest(CREATE, payload).unwrap()
}

/// CONVENTIONS §6.1 item 2: the apply request may differ from its preview
/// only in `dryRun`, `previewId` and `recoveryProof` — and in the recovery
/// commitment's proof of possession, which signs the `previewId` and so cannot
/// exist before it (`vta/dids/create/1.2`, *Request*).
#[test]
fn conventions_6_1_the_apply_request_may_add_only_what_needs_the_preview_id() {
    let preview = create_payload();
    let mut apply = preview.clone();
    apply.as_object_mut().unwrap().remove("dryRun");
    apply["previewId"] = json!("pv_0123456789abcdef");
    apply["recoveryProof"] = json!({ "proofValue": "z..." });
    assert_eq!(digest_of(&preview), digest_of(&apply));

    let mut l3 = create_payload();
    l3["assuranceLevel"] = json!(3);
    l3["recoveryCommitment"] = json!({
        "threshold": 2,
        "members": [
            { "keyType": "ed25519", "publicKeyMultibase": "z6MkA" },
            { "keyType": "ed25519", "publicKeyMultibase": "z6MkB" }
        ]
    });
    let mut l3_apply = l3.clone();
    l3_apply["recoveryCommitment"]["members"][0]["proofOfPossession"] = json!("zSigA");
    l3_apply["recoveryCommitment"]["members"][1]["proofOfPossession"] = json!("zSigB");
    assert_eq!(digest_of(&l3), digest_of(&l3_apply));

    let mut single = create_payload();
    single["recoveryCommitment"] = json!({ "keyType": "ed25519", "publicKeyMultibase": "z6MkR" });
    let mut single_apply = single.clone();
    single_apply["recoveryCommitment"]["proofOfPossession"] = json!("zSig");
    assert_eq!(digest_of(&single), digest_of(&single_apply));
}

/// CONVENTIONS §6.1 item 2 (adversarial): any other difference is a
/// different request — a template variable, the level, the recovery key
/// itself, or the operator's reason.
#[test]
fn conventions_6_1_any_other_difference_is_a_different_request() {
    let base = digest_of(&create_payload());
    for (member, value) in [
        ("templateVars", json!({ "VTC_URL": "https://evil.example" })),
        ("assuranceLevel", json!(3)),
        ("template", json!("vtc-host-other")),
        ("reason", json!("a reason the approver never saw")),
        ("methodParameters", json!({ "witnesses": null })),
    ] {
        let mut changed = create_payload();
        changed[member] = value;
        assert_ne!(base, digest_of(&changed), "{member}");
    }

    let mut a = create_payload();
    a["recoveryCommitment"] = json!({ "keyType": "ed25519", "publicKeyMultibase": "z6MkR1" });
    let mut b = create_payload();
    b["recoveryCommitment"] = json!({ "keyType": "ed25519", "publicKeyMultibase": "z6MkR2" });
    assert_ne!(
        digest_of(&a),
        digest_of(&b),
        "the recovery key itself is compared"
    );
}

/// The digest names the task: the same payload under another task is another
/// request. The fragment does not matter.
#[test]
fn the_request_digest_is_bound_to_the_task_type() {
    let p = create_payload();
    assert_ne!(
        request_digest(CREATE, &p).unwrap(),
        request_digest(ROTATE, &p).unwrap()
    );
    assert_eq!(
        request_digest(CREATE, &p).unwrap(),
        request_digest(&format!("{CREATE}#request"), &p).unwrap()
    );
    assert!(request_digest(CREATE, &json!([1, 2])).is_err());
}

/// CONVENTIONS §6.1 items 1 and 2: the previewed request, by the previewing
/// caller, against the same version, before the plan lapses, may spend it.
#[test]
fn conventions_6_1_the_previewed_request_spends_its_plan() {
    let p = plan();
    let d = digest_of(&create_payload());
    assert_eq!(p.check_apply(&apply(&d, None), NOW + 10), Ok(()));
}

/// CONVENTIONS §6.1 item 2: a lapsed plan is stale.
#[test]
fn conventions_6_1_an_expired_plan_is_stale() {
    let p = plan();
    let d = digest_of(&create_payload());
    assert_eq!(
        p.check_apply(&apply(&d, None), NOW + DEFAULT_PLAN_TTL_SECS),
        Err(ApplyRefusal::Stale(StaleReason::Expired))
    );
}

/// CONVENTIONS §6.1 item 2: a plan computed against a version the identity
/// has moved past is stale.
#[test]
fn conventions_6_1_a_plan_for_a_superseded_version_is_stale() {
    let payload = json!({ "did": "did:webvh:Qm:vtc.example", "role": "attestation" });
    let mut d = draft(ROTATE, &payload);
    d.subject = PlanSubject::Identity {
        did: "did:webvh:Qm:vtc.example".into(),
    };
    d.base_version_id = Some("3-Qm3".into());
    let p = Plan::new(d, new_preview_id(), NOW, DEFAULT_PLAN_TTL_SECS);
    let digest = request_digest(ROTATE, &payload).unwrap();
    let req = |v| ApplyRequest {
        type_uri: ROTATE,
        caller: ALICE,
        request_digest: &digest,
        current_version_id: v,
    };
    assert_eq!(p.check_apply(&req(Some("3-Qm3")), NOW), Ok(()));
    assert_eq!(
        p.check_apply(&req(Some("4-Qm4")), NOW),
        Err(ApplyRefusal::Stale(StaleReason::VersionMovedPast))
    );
}

/// CONVENTIONS §6.1 item 2 (adversarial): a request whose payload differs —
/// the classic substitution of one change for the change approved (T6) — is
/// stale, approved or not.
#[test]
fn conventions_6_1_a_substituted_request_is_stale_even_once_approved() {
    let mut p = plan();
    p.approve(ALICE, NOW + 1).unwrap();
    let mut evil = create_payload();
    evil["templateVars"] = json!({ "VTC_URL": "https://evil.example" });
    let d = digest_of(&evil);
    assert_eq!(
        p.check_apply(&apply(&d, None), NOW + 2),
        Err(ApplyRefusal::Stale(StaleReason::DifferentRequest))
    );
    let approved_digest = p.request_digest.clone();
    let rotate = ApplyRequest {
        type_uri: ROTATE,
        ..apply(&approved_digest, None)
    };
    assert_eq!(
        p.check_apply(&rotate, NOW + 2),
        Err(ApplyRefusal::Stale(StaleReason::DifferentRequest)),
        "a plan previewed for one task never applies as another"
    );
}

/// Adversarial: a `previewId` is not a bearer token. Another caller who
/// learns it is answered as though it named nothing.
#[test]
fn a_preview_id_is_not_a_bearer_token() {
    let mut p = plan();
    p.approve(ALICE, NOW + 1).unwrap();
    let d = p.request_digest.clone();
    let req = ApplyRequest {
        caller: MALLORY,
        ..apply(&d, None)
    };
    assert_eq!(
        p.check_apply(&req, NOW + 2),
        Err(ApplyRefusal::Stale(StaleReason::Unknown))
    );
}

/// CONVENTIONS §6.1 item 3: a plan is consumed once applied — a second apply
/// request, even the same one, finds it stale.
#[test]
fn conventions_6_1_a_plan_is_spent_once() {
    let mut p = plan();
    let d = p.request_digest.clone();
    p.begin_apply(NOW + 1).unwrap();
    assert_eq!(
        p.check_apply(&apply(&d, None), NOW + 2),
        Err(ApplyRefusal::Stale(StaleReason::Applied))
    );
    assert_eq!(p.begin_apply(NOW + 2), Err(TransitionRefusal::NotPending));
}

/// An apply that fails before it publishes hands the plan back with its
/// approval, so the same request can try again without a second gesture.
#[test]
fn a_released_plan_keeps_its_approval() {
    let mut p = plan();
    p.approve(ALICE, NOW + 1).unwrap();
    p.begin_apply(NOW + 2).unwrap();
    assert!(!p.is_approved());
    p.release().unwrap();
    assert!(p.is_approved());
    let d = p.request_digest.clone();
    assert_eq!(p.check_apply(&apply(&d, None), NOW + 3), Ok(()));
}

/// R1.1, R2.1: a change to an identity whose plan holds its signed entry may
/// already be published — a failed or timed-out publish can still land — so
/// the plan is never handed back, set aside or reaped, and counts as in flight
/// whatever its state: its successor key is committed in that entry. A
/// creation's `prepared` is its preview's first entry, signed before any
/// approval and publishing nothing by itself, so it does not count.
#[test]
fn a_plan_holding_a_signed_entry_is_never_released_aborted_or_reaped() {
    let mut p = plan();
    p.subject = PlanSubject::Identity {
        did: "did:webvh:QmScid:vtc.example".into(),
    };
    p.approve(ALICE, NOW + 1).unwrap();
    p.begin_apply(NOW + 2).unwrap();
    assert!(p.is_in_flight() && !p.holds_signed_entry());
    p.prepared = Some(json!({ "versionId": "2-QmEntry" }));
    assert!(p.holds_signed_entry());
    assert_eq!(p.release(), Err(TransitionRefusal::NotPending));
    assert!(!p.is_reapable(NOW + 10 * DEFAULT_PLAN_TTL_SECS));
    assert!(p.is_in_flight());
    // Resuming is the only way on.
    p.resume_apply(NOW + 3).unwrap();

    // Even a stored plan that reads `Pending` with an entry held is in flight.
    p.state = PlanState::Pending;
    assert!(p.is_in_flight());
    assert_eq!(
        p.abort(AbortReason::Superseded, NOW + 4),
        Err(TransitionRefusal::NotPending)
    );
    assert!(!p.is_reapable(NOW + 10 * DEFAULT_PLAN_TTL_SECS));

    // A creation's prepared first entry is not a held change.
    let mut c = plan();
    c.prepared = Some(json!({ "versionId": "1-QmFirst" }));
    assert!(!c.holds_signed_entry() && !c.is_in_flight());
    assert!(c.is_reapable(NOW + DEFAULT_PLAN_TTL_SECS));
}

/// `vta/dids/create/1.2`, *A step-up hold is a next step*, item 3: a declined
/// step-up ends the hold — the request is refused, not held again.
#[test]
fn create_1_2_a_declined_step_up_ends_the_hold() {
    let mut p = plan();
    p.decline(ALICE, NOW + 1).unwrap();
    let d = p.request_digest.clone();
    assert_eq!(
        p.check_apply(&apply(&d, None), NOW + 2),
        Err(ApplyRefusal::Declined)
    );
    assert_eq!(
        p.approve(ALICE, NOW + 3),
        Err(TransitionRefusal::NotPending)
    );
}

/// VTI-KEY-180: an approval marks only a live, unapproved plan. One that
/// arrives after the plan lapsed, or for a plan replaced or already approved,
/// authorizes nothing.
#[test]
fn vti_key_180_an_approval_marks_only_a_live_plan() {
    let mut late = plan();
    assert_eq!(
        late.approve(ALICE, NOW + DEFAULT_PLAN_TTL_SECS),
        Err(TransitionRefusal::Expired)
    );
    assert!(!late.is_approved());

    let mut replaced = plan();
    replaced.abort(AbortReason::Superseded, NOW + 1).unwrap();
    assert_eq!(
        replaced.approve(ALICE, NOW + 2),
        Err(TransitionRefusal::NotPending)
    );

    let mut twice = plan();
    twice.approve(ALICE, NOW + 1).unwrap();
    assert_eq!(
        twice.approve(ALICE, NOW + 2),
        Err(TransitionRefusal::NotPending)
    );
}

/// CONVENTIONS §6.3 item 2: no key of the identity being changed, in any role,
/// and none of the node's own identities, approves the change.
#[test]
fn conventions_6_3_no_key_of_the_identity_and_no_node_identity_approves() {
    let mut d = draft(ROTATE, &json!({}));
    d.subject = PlanSubject::Identity {
        did: "did:webvh:Qm:vtc.example".into(),
    };
    let p = Plan::new(d, new_preview_id(), NOW, DEFAULT_PLAN_TTL_SECS);
    let vta = "did:webvh:QmVta:vta.example";
    assert_eq!(
        p.check_approver("did:webvh:Qm:vtc.example", &[vta]),
        Err(ApproverRefusal::KeyOfTheIdentity)
    );
    assert_eq!(
        p.check_approver("did:webvh:Qm:vtc.example#attestation-1", &[vta]),
        Err(ApproverRefusal::KeyOfTheIdentity)
    );
    assert_eq!(
        p.check_approver("did:key:z6MkIdentityAttestation", &[vta]),
        Err(ApproverRefusal::KeyOfTheIdentity)
    );
    assert_eq!(
        p.check_approver(
            "did:key:z6MkIdentityAttestation#z6MkIdentityAttestation",
            &[vta]
        ),
        Err(ApproverRefusal::KeyOfTheIdentity)
    );
    assert_eq!(
        p.check_approver(vta, &[vta]),
        Err(ApproverRefusal::NodeIdentity)
    );
    assert_eq!(
        p.check_approver(MALLORY, &[vta]),
        Err(ApproverRefusal::NotTheInitiator)
    );
    assert_eq!(p.check_approver(ALICE, &[vta]), Ok(()));
}

/// A plan being applied is neither reaped nor set aside: whether its keys
/// were published is the applying request's to say. Every other plan is
/// reaped once it lapses, and a set-aside one at once.
#[test]
fn conventions_6_1_reaping_never_takes_a_plan_being_applied() {
    let mut applying = plan();
    applying.begin_apply(NOW + 1).unwrap();
    assert!(!applying.is_reapable(NOW + 10 * DEFAULT_PLAN_TTL_SECS));
    assert_eq!(
        applying.abort(AbortReason::Withdrawn, NOW + 2),
        Err(TransitionRefusal::NotPending)
    );

    let pending = plan();
    assert!(!pending.is_reapable(NOW + 1));
    assert!(pending.is_reapable(NOW + DEFAULT_PLAN_TTL_SECS));

    let mut aborted = plan();
    aborted.abort(AbortReason::Superseded, NOW + 1).unwrap();
    assert!(aborted.is_reapable(NOW + 1));
    assert!(!aborted.is_outstanding(NOW + 1));
}

/// The stored form round-trips, and an unknown role name or level is kept as
/// written rather than guessed at.
#[test]
fn a_plan_round_trips_through_its_stored_form() {
    let mut p = plan();
    p.approve(ALICE, NOW + 1).unwrap();
    let stored = serde_json::to_value(&p).unwrap();
    assert_eq!(
        stored["subject"],
        json!({ "kind": "creation", "contextId": "vtc-example" })
    );
    assert_eq!(stored["state"], json!({ "state": "pending" }));
    assert_eq!(stored["roles"], json!(["attestation", "update"]));
    assert_eq!(stored["assuranceLevel"], json!(2));
    let back: Plan = serde_json::from_value(stored).unwrap();
    assert_eq!(back, p);
    assert_eq!(back.level(), Some(KeyAssuranceLevel::RoleSeparated));
}

/// The subject index keys of a creation and an identity never collide.
#[test]
fn subject_index_keys_do_not_collide() {
    let c = PlanSubject::Creation {
        context_id: "webvh:Qm:x".into(),
    };
    let i = PlanSubject::Identity {
        did: "did:webvh:Qm:x".into(),
    };
    assert_ne!(c.index_key(), i.index_key());
}

/// A `previewId` is unguessable and long enough for the schema (`minLength`
/// 16).
#[test]
fn preview_ids_are_fresh_and_long_enough() {
    let a = new_preview_id();
    let b = new_preview_id();
    assert_ne!(a, b);
    assert!(a.starts_with("pv_") && a.len() >= 16 + 3, "{a}");
}

/// CONVENTIONS §6.2: `boundTo` names the task type and the `previewId`,
/// salted with the challenge — so a different plan, a different task or a
/// different step-up each give a different value, and the same three give
/// the same one (an approver's agent recomputes it).
#[test]
fn conventions_6_2_the_binding_names_type_and_preview_salted_with_the_challenge() {
    let b = step_up_binding(CREATE, "pv_aaaaaaaaaaaaaaaa", "challenge-1").unwrap();
    assert!(b.starts_with('z'), "{b}");
    assert!(b.len() <= 256);
    assert_eq!(
        b,
        step_up_binding(
            &format!("{CREATE}#request"),
            "pv_aaaaaaaaaaaaaaaa",
            "challenge-1"
        )
        .unwrap()
    );
    for other in [
        step_up_binding(ROTATE, "pv_aaaaaaaaaaaaaaaa", "challenge-1").unwrap(),
        step_up_binding(CREATE, "pv_bbbbbbbbbbbbbbbb", "challenge-1").unwrap(),
        step_up_binding(CREATE, "pv_aaaaaaaaaaaaaaaa", "challenge-2").unwrap(),
    ] {
        assert_ne!(b, other);
    }
    // Never the plan's own request digest: two domains.
    assert_ne!(
        b,
        request_digest(CREATE, &json!("pv_aaaaaaaaaaaaaaaa")).unwrap_or_default()
    );
}

/// VTI-KEY-180 and CONVENTIONS §6.5: the floor, row by row.
#[test]
fn vti_key_180_the_approval_floor_by_change_and_level() {
    use KeyAssuranceLevel::{Recoverable as L3, RoleSeparated as L2};
    use KeyChange::*;
    use Requirement::*;
    let rows: &[(KeyChange, KeyAssuranceLevel, Requirement, Requirement)] = &[
        (Create, L2, Should, May),
        (Create, L3, Must, May),
        (Upgrade, L2, Must, Should),
        (Upgrade, L3, Must, Must),
        (
            AddRotateRetire(IdentityKeyRole::Operational),
            L2,
            Should,
            May,
        ),
        (AddRotateRetire(IdentityKeyRole::Messaging), L3, Should, May),
        (
            AddRotateRetire(IdentityKeyRole::Attestation),
            L2,
            Must,
            Should,
        ),
        (AddRotateRetire(IdentityKeyRole::Update), L3, Must, Should),
        (ReplaceRecoveryCommitment, L3, Must, MustNotBeRequired),
        (ReplaceLostRecoveryCommitment, L3, Must, Must),
        (
            Revoke(IdentityKeyRole::Operational),
            L2,
            Must,
            MustNotBeRequired,
        ),
        (Revoke(IdentityKeyRole::Update), L3, Must, MustNotBeRequired),
        (Recover, L3, Must, MustNotBeRequired),
        (Update, L2, Should, May),
    ];
    for &(change, level, step_up, quorum) in rows {
        assert_eq!(
            approval_floor(change, level),
            ApprovalFloor {
                bound_step_up: step_up,
                quorum
            },
            "{change:?} at {level}"
        );
    }
}

/// VTI-KEY-180: this VTA holds every change in §6.5 for a bound step-up — the
/// MUST rows and the SHOULD rows, a level-2 creation among them.
#[test]
fn vti_key_180_every_change_is_held_for_a_bound_step_up() {
    use KeyAssuranceLevel::{Recoverable as L3, RoleSeparated as L2};
    for change in [
        KeyChange::Create,
        KeyChange::Upgrade,
        KeyChange::AddRotateRetire(IdentityKeyRole::Operational),
        KeyChange::AddRotateRetire(IdentityKeyRole::Attestation),
        KeyChange::Revoke(IdentityKeyRole::Messaging),
        KeyChange::Update,
    ] {
        for level in [L2, L3] {
            assert!(
                requires_bound_step_up(change, level),
                "{change:?} at {level}"
            );
        }
    }
}

/// VTI-KEY-180: a decline ends an earlier claim's grant with the hold.
#[test]
fn vti_key_180_a_decline_clears_the_service_grant() {
    let mut p = plan();
    p.service_entry = Some("entry-1".into());
    p.decline(&p.caller.clone(), p.created_at).unwrap();
    assert_eq!(p.service_entry, None);
}
