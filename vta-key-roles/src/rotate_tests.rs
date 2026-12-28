//! The pure half of `vta/dids/keys/rotate` (VTI-KEY-122, VTI-KEY-134,
//! VTI-KEY-184; CONVENTIONS §8, §10).

use serde_json::{Value, json};
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};

use super::*;
use crate::{Assurance, RoleKey, check_key_role_identity, render};

const DID: &str = "did:webvh:QmScid:vtc.example";
const HOUR: i64 = 3600;

fn key(role: IdentityKeyRole, key_type: KeyType, fill: u8) -> RoleKey {
    let len = match key_type {
        KeyType::Mldsa44 => 1312,
        _ => 32,
    };
    RoleKey {
        role,
        key_type,
        public_key: vec![fill; len],
    }
}

fn rendered() -> Value {
    render(
        &json!({ "@context": ["https://www.w3.org/ns/did/v1"], "id": DID }),
        &[
            key(IdentityKeyRole::Attestation, KeyType::Ed25519, 1),
            key(IdentityKeyRole::Attestation, KeyType::Mldsa44, 4),
            key(IdentityKeyRole::Operational, KeyType::Ed25519, 2),
            key(IdentityKeyRole::Messaging, KeyType::X25519, 3),
        ],
        &[],
        &Assurance::RoleSeparated,
    )
    .unwrap()
}

#[test]
fn authenticator_keys_are_not_rotated() {
    assert!(rotatable(IdentityKeyRole::Update).is_ok());
    assert!(rotatable(IdentityKeyRole::Attestation).is_ok());
    let e = rotatable(IdentityKeyRole::Authenticator).unwrap_err();
    assert_eq!(e.code(), Some("vta/dids:notApplicableToRole"));
}

/// CONVENTIONS §10.1, VTI-KEY-134: the horizon is the longer of the document's
/// validity period and the 24 h verifier cache cap — never shorter than it.
#[test]
fn vti_key_134_the_horizon_is_never_shorter_than_the_verifier_cache_cap() {
    assert_eq!(horizon_secs(None), 86_400);
    assert_eq!(horizon_secs(Some(3600)), 86_400);
    assert_eq!(horizon_secs(Some(200_000)), 200_000);
}

/// CONVENTIONS §10.2: `activatesAt` no earlier than the horizon, and
/// `overlapUntil` after the switch, or `overlapTooShort`.
#[test]
fn an_early_switch_or_an_empty_overlap_is_overlap_too_short() {
    let now = 1_000_000;
    let h = horizon_secs(None);
    assert!(check_requested_schedule(now, h, None, None).is_ok());
    assert!(check_requested_schedule(now, h, Some(now + h), Some(now + h + 1)).is_ok());
    let e = check_requested_schedule(now, h, Some(now + h - 1), None).unwrap_err();
    assert_eq!(e.code(), Some(OVERLAP_TOO_SHORT));
    let e = check_requested_schedule(now, h, Some(now + 2 * h), Some(now + 2 * h)).unwrap_err();
    assert_eq!(e.code(), Some(OVERLAP_TOO_SHORT));
    // With no activatesAt, the overlap is judged against the horizon.
    let e = check_requested_schedule(now, h, None, Some(now + h)).unwrap_err();
    assert_eq!(e.code(), Some(OVERLAP_TOO_SHORT));
}

/// CONVENTIONS §10.2: a late apply defers the switch to its own horizon; it
/// never brings the switch inside it.
#[test]
fn a_late_apply_defers_the_switch_never_advances_it() {
    let s = Switch {
        replaces: format!("{DID}#k"),
        activates_at: Some(10 * HOUR + 86_400),
        overlap_until: Some(12 * HOUR + 86_400),
        horizon_secs: 86_400,
        auto_retire: true,
    };
    assert_eq!(s.effective_activation(10 * HOUR), 10 * HOUR + 86_400);
    // Published two hours later than the preview assumed.
    assert_eq!(s.effective_activation(12 * HOUR), 12 * HOUR + 86_400);
    assert_eq!(
        s.effective_overlap_until(12 * HOUR + 86_400),
        12 * HOUR + 86_401
    );
    let default = Switch {
        activates_at: None,
        overlap_until: None,
        ..s
    };
    assert_eq!(default.effective_activation(0), 86_400);
    assert_eq!(default.effective_overlap_until(86_400), 2 * 86_400);
}

/// VTI-KEY-184: each successor keeps its predecessor's algorithm unless the
/// request names one; a named one the role does not take is refused, never
/// substituted.
#[test]
fn vti_key_184_successors_keep_their_predecessors_algorithm() {
    let doc = rendered();
    let active = role_keys(&doc, IdentityKeyRole::Attestation).unwrap();
    assert_eq!(active.len(), 2);
    assert_eq!(
        successor_types(IdentityKeyRole::Attestation, &active, None).unwrap(),
        [KeyType::Ed25519, KeyType::Mldsa44]
    );
    assert_eq!(
        successor_types(
            IdentityKeyRole::Attestation,
            &active,
            Some(KeyType::Mldsa65)
        )
        .unwrap(),
        [KeyType::Mldsa65, KeyType::Mldsa65]
    );
    let e =
        successor_types(IdentityKeyRole::Attestation, &active, Some(KeyType::X25519)).unwrap_err();
    assert_eq!(e.code(), Some("vta/dids:unsupportedKeyType"));
}

#[test]
fn replace_names_active_keys_of_the_role_or_key_not_found() {
    let doc = rendered();
    let active = role_keys(&doc, IdentityKeyRole::Attestation).unwrap();
    let all = choose_predecessors(IdentityKeyRole::Attestation, &active, None).unwrap();
    assert_eq!(all, active);
    let one = vec![active[1].verification_method.clone()];
    let chosen = choose_predecessors(IdentityKeyRole::Attestation, &active, Some(&one)).unwrap();
    assert_eq!(chosen, [active[1].clone()]);
    // A fragment alone names the same key.
    let fragment = active[0]
        .verification_method
        .split_once('#')
        .map(|(_, f)| format!("#{f}"))
        .unwrap();
    let chosen =
        choose_predecessors(IdentityKeyRole::Attestation, &active, Some(&[fragment])).unwrap();
    assert_eq!(chosen, [active[0].clone()]);
    // An operational key is not an attestation key.
    let operational = role_keys(&doc, IdentityKeyRole::Operational).unwrap();
    let e = choose_predecessors(
        IdentityKeyRole::Attestation,
        &active,
        Some(&[operational[0].verification_method.clone()]),
    )
    .unwrap_err();
    assert_eq!(e.code(), Some(KEY_NOT_FOUND));
    let e = choose_predecessors(IdentityKeyRole::Attestation, &[], None).unwrap_err();
    assert_eq!(e.code(), Some(KEY_NOT_FOUND));
}

/// A key named twice — relatively and absolutely, which `uniqueItems` cannot
/// see, or twice alike — would mint two successors for one predecessor; it
/// is refused as malformed, with no family code.
#[test]
fn replace_naming_one_key_twice_is_refused() {
    let doc = rendered();
    let active = role_keys(&doc, IdentityKeyRole::Attestation).unwrap();
    let absolute = active[0].verification_method.clone();
    let fragment = absolute
        .split_once('#')
        .map(|(_, f)| format!("#{f}"))
        .unwrap();
    for named in [
        vec![fragment.clone(), absolute.clone()],
        vec![absolute.clone(), absolute.clone()],
    ] {
        let e =
            choose_predecessors(IdentityKeyRole::Attestation, &active, Some(&named)).unwrap_err();
        assert!(matches!(e, RotateError::DuplicateReplace(_)), "{named:?}");
        assert_eq!(e.code(), None);
    }
}

/// CONVENTIONS §10.2 phase 1: the successor joins the role beside its
/// predecessor, which stays; the update role is never staged.
#[test]
fn phase_1_publishes_the_successor_beside_the_predecessor() {
    let doc = rendered();
    let successor = key(IdentityKeyRole::Operational, KeyType::Ed25519, 9);
    let staged = stage_successors(
        &doc,
        IdentityKeyRole::Operational,
        &[(KeyType::Ed25519, successor.public_key.clone())],
    )
    .unwrap();
    let ops = role_keys(&staged, IdentityKeyRole::Operational).unwrap();
    assert_eq!(ops.len(), 2);
    assert_eq!(
        ops[0],
        role_keys(&doc, IdentityKeyRole::Operational).unwrap()[0]
    );
    assert_eq!(
        check_key_role_identity(&staged)
            .unwrap()
            .methods("operational")
            .len(),
        2
    );
    let e = stage_successors(&doc, IdentityKeyRole::Update, &[]).unwrap_err();
    assert_eq!(e.code(), Some("vta/dids:notApplicableToRole"));
}

fn schedule(role: &str, side: ScheduleSide) -> KeySchedule {
    KeySchedule {
        key_id: format!("{DID}#k"),
        did: DID.into(),
        role: role.into(),
        rotation_id: "pv_0123456789abcdef".into(),
        side,
        counterpart: format!("{DID}#other"),
        started_in_version_id: "2-Qm".into(),
        cache_horizon_at: 100,
        switch_at: 100,
        overlap_until: 200,
        auto_retire: true,
        initiated_by: Some("did:key:z6MkInitiator".into()),
    }
}

/// VTI-KEY-122, CONVENTIONS §10.2 phase 3: a staged successor signs nothing
/// before the switch; from the switch the predecessor signs nothing again.
#[test]
fn vti_key_122_staged_keys_wait_and_retiring_keys_stop_signing() {
    let sign = KeyUse::GeneralSigning;
    let artefact = KeyUse::AttestationArtefact { did: DID };
    let messaging = KeyUse::IdentityMessaging { did: DID };

    let s = schedule("operational", ScheduleSide::Successor);
    assert_eq!(s.state_at(99), ScheduledState::Staged);
    assert!(matches!(
        check_schedule(&s, sign, 99),
        Err(KeyUseRefusal::NotInUse {
            state: "staged",
            ..
        })
    ));
    assert!(check_schedule(&s, messaging, 99).is_err());
    assert!(check_schedule(&s, sign, 100).is_ok());

    let p = schedule("operational", ScheduleSide::Predecessor);
    assert!(check_schedule(&p, sign, 99).is_ok());
    assert!(matches!(
        check_schedule(&p, sign, 100),
        Err(KeyUseRefusal::NotInUse {
            state: "retiring",
            ..
        })
    ));

    let a = schedule("attestation", ScheduleSide::Predecessor);
    assert!(check_schedule(&a, artefact, 99).is_ok());
    assert!(check_schedule(&a, artefact, 150).is_err());
    assert!(a.holds_role_at(150));
    assert!(!a.holds_role_at(200));
}

/// VTI-KEY-122: a retiring `messaging` key "MUST NOT be used to encrypt",
/// and a staged one is not used before the switch. The VTA's messaging
/// session uses one secret set to encrypt, authcrypt as the sender and
/// decrypt, so a messaging key is loaded into it only while it is the key in
/// use: the staged successor from the switch, the predecessor until it.
#[test]
fn vti_key_122_a_messaging_key_is_used_only_while_active() {
    let messaging = KeyUse::IdentityMessaging { did: DID };
    let successor = schedule("messaging", ScheduleSide::Successor);
    let predecessor = schedule("messaging", ScheduleSide::Predecessor);
    for now in [0, 99] {
        assert!(check_schedule(&successor, messaging, now).is_err(), "{now}");
        assert!(
            check_schedule(&predecessor, messaging, now).is_ok(),
            "{now}"
        );
    }
    for (now, state) in [(100, "retiring"), (150, "retiring"), (250, "retired")] {
        assert!(check_schedule(&successor, messaging, now).is_ok(), "{now}");
        assert_eq!(
            check_schedule(&predecessor, messaging, now),
            Err(KeyUseRefusal::NotInUse {
                role: "messaging".into(),
                did: DID.into(),
                state,
                switch_at: "1970-01-01T00:01:40Z".into(),
            }),
            "{now}"
        );
    }
}

/// VTI-KEY-125: from its `overlapUntil` a predecessor is `retired` — whether
/// or not the entry removing it has been published — and used for nothing,
/// whatever is asked.
#[test]
fn vti_key_125_past_overlap_until_the_predecessor_is_retired() {
    let p = schedule("operational", ScheduleSide::Predecessor);
    assert_eq!(p.state_at(199), ScheduledState::Retiring);
    assert_eq!(p.state_at(200), ScheduledState::Retired);
    assert_eq!(p.state_at(10_000), ScheduledState::Retired);
    for requested in [
        KeyUse::GeneralSigning,
        KeyUse::IdentityMessaging { did: DID },
        KeyUse::HistoryEntry { did: DID },
        KeyUse::AttestationArtefact { did: DID },
    ] {
        assert!(matches!(
            check_schedule(&p, requested, 200),
            Err(KeyUseRefusal::NotInUse {
                state: "retired",
                ..
            })
        ));
    }
    // The successor stays the key in use.
    let s = schedule("operational", ScheduleSide::Successor);
    assert_eq!(s.state_at(10_000), ScheduledState::Active);
}

/// CONVENTIONS §10.2 phase 4, VTI-KEY-125: the VTA retires a predecessor
/// itself only once its `overlapUntil` has passed, only when the rotation
/// asked for `autoRetire`, and never a successor.
#[test]
fn vti_key_125_auto_retire_is_due_for_the_predecessor_from_overlap_until() {
    let p = schedule("operational", ScheduleSide::Predecessor);
    assert!(!p.auto_retire_due(150), "inside the overlap");
    assert!(p.auto_retire_due(200), "at overlapUntil");
    assert!(p.auto_retire_due(10_000));
    let manual = KeySchedule {
        auto_retire: false,
        ..p.clone()
    };
    assert!(!manual.auto_retire_due(10_000), "autoRetire: false");
    let s = schedule("operational", ScheduleSide::Successor);
    assert!(
        !s.auto_retire_due(10_000),
        "a successor is never auto-retired"
    );
}

/// A schedule row an earlier build wrote has no `initiatedBy`, and still
/// reads (its absence is "no initiator known", never a default one).
#[test]
fn a_schedule_without_an_initiator_still_reads() {
    let mut v = serde_json::to_value(schedule("operational", ScheduleSide::Predecessor)).unwrap();
    assert_eq!(v["initiatedBy"], "did:key:z6MkInitiator");
    v.as_object_mut().unwrap().remove("initiatedBy");
    let s: KeySchedule = serde_json::from_value(v).unwrap();
    assert_eq!(s.initiated_by, None);
}

/// VTI-KEY-074: a schedule naming a role this build does not know refuses
/// every use.
#[test]
fn an_unknown_role_in_a_schedule_refuses_everything() {
    let s = schedule("seal", ScheduleSide::Successor);
    assert_eq!(
        check_schedule(&s, KeyUse::GeneralSigning, 1000),
        Err(KeyUseRefusal::Unrecognised)
    );
}

/// No key material in what a plan or the keys keyspace keeps of a rotation:
/// identifiers and times only.
#[test]
fn a_switch_and_a_schedule_carry_no_key_material() {
    let s = Switch {
        replaces: format!("{DID}#k"),
        activates_at: None,
        overlap_until: None,
        horizon_secs: 86_400,
        auto_retire: true,
    };
    let v = serde_json::to_value(&s).unwrap();
    assert_eq!(
        v.as_object().unwrap().keys().collect::<Vec<_>>(),
        ["autoRetire", "horizonSecs", "replaces"]
    );
    let v = serde_json::to_value(schedule("operational", ScheduleSide::Successor)).unwrap();
    for k in v.as_object().unwrap().keys() {
        assert!(
            !k.to_lowercase().contains("secret") && !k.to_lowercase().contains("private"),
            "{k}"
        );
    }
}

/// CONVENTIONS §8, "The delivery wait": seven days wherever a mediator is or
/// may be named, and none only where no document names one.
#[test]
fn the_delivery_wait_is_zero_only_without_a_mediator() {
    let with = |service: Value| json!({ "id": DID, "service": service });
    let wait = |d: &Value| delivery_wait_secs([Some(d)]);
    let didcomm = |endpoint: Value| {
        with(json!([{ "id": "#m", "type": "DIDCommMessaging", "serviceEndpoint": endpoint }]))
    };

    for direct in [
        json!({ "id": DID }),
        with(json!([])),
        didcomm(json!("https://vtc.example/didcomm")),
        didcomm(
            json!([{ "uri": "wss://vtc.example/ws", "accept": ["didcomm/v2"], "routingKeys": [] }]),
        ),
        with(
            json!([{ "id": "#w", "type": "LinkedDomains", "serviceEndpoint": "did:web:other.example" }]),
        ),
    ] {
        assert_eq!(wait(&direct), 0, "{direct}");
    }
    for waits in [
        didcomm(json!("did:web:mediator.example")),
        didcomm(json!({ "uri": "did:web:mediator.example" })),
        didcomm(json!([{ "uri": "https://a.example" }, { "uri": "did:web:mediator.example" }])),
        didcomm(json!([{ "uri": "https://a.example", "routingKeys": ["did:web:m.example#k"] }])),
        with(
            json!([{ "id": "#t", "type": ["TSPTransport"], "serviceEndpoint": "did:web:mediator.example" }]),
        ),
        // Forms this cannot read count as a mediator.
        didcomm(json!([])),
        didcomm(json!({ "url": "https://a.example" })),
        with(json!([{ "id": "#m", "type": "DIDCommMessaging" }])),
        with(json!({ "id": "#m", "type": "DIDCommMessaging" })),
    ] {
        assert_eq!(wait(&waits), UNKNOWN_DELIVERY_WAIT_SECS, "{waits}");
    }

    let (none, some) = (json!({ "id": DID }), didcomm(json!("did:web:m.example")));
    assert_eq!(
        delivery_wait_secs([Some(&none), Some(&some)]),
        UNKNOWN_DELIVERY_WAIT_SECS
    );
    assert_eq!(delivery_wait_secs([None]), UNKNOWN_DELIVERY_WAIT_SECS);
}
