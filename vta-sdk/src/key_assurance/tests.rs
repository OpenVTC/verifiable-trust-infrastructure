//! VTI-KEY-191, VTI-KEY-197 – VTI-KEY-201, one test per rule.

use serde_json::{Value, json};

use super::persona::{PersonaDocumentError, PersonaKeyUse, persona_key_use};
use super::*;

const DID: &str = "did:webvh:QmScid:example.com";
const ATT_KEY: &str = "z6MkAttestationKeyAAAA";
const OP_KEY: &str = "z6MkOperationalKeyBBBB";
const R1: &str = "QmRoutineSuccessor1";
const K: &str = "QmRecoveryKeyCommitment";
const K2: &str = "QmRecoveryKeyCommitment2";

/// A level-2 shaped document: `attestation` and `operational` keys, each in
/// its own relationship, and `keyRoles`.
fn level2_doc() -> Value {
    json!({
        "id": DID,
        "verificationMethod": [
            { "id": format!("{DID}#att"), "type": "Multikey", "controller": DID, "publicKeyMultibase": ATT_KEY },
            { "id": format!("{DID}#op"), "type": "Multikey", "controller": DID, "publicKeyMultibase": OP_KEY },
        ],
        "assertionMethod": [format!("{DID}#att")],
        "authentication": ["#op"],
        "keyRoles": { "attestation": [format!("{DID}#att")], "operational": [format!("{DID}#op")] },
        "keyAssurance": { "level": 2 },
    })
}

fn level3_doc(rc: Value) -> Value {
    let mut d = level2_doc();
    d["keyAssurance"] = json!({ "level": 3, "recoveryCommitment": rc });
    d
}

fn version(id: &str, document: Value, nkh: &[&str], witness: WitnessFact) -> VersionFacts {
    VersionFacts {
        version_id: id.to_string(),
        document,
        next_key_hashes: Some(nkh.iter().map(|s| s.to_string()).collect()),
        witness,
        authorizing_commitments: Vec::new(),
        witness_set: None,
        witness_approvals: None,
        quorum_evidence: false,
    }
}

fn history(versions: Vec<VersionFacts>) -> History {
    History {
        versions,
        threshold_stands_in_for_witness: false,
    }
}

fn levels(h: &History) -> Vec<KeyAssuranceLevel> {
    establish_levels(h)
        .iter()
        .map(EstablishedLevel::level)
        .collect()
}

use KeyAssuranceLevel::{Recoverable as L3, RoleSeparated as L2, SingleKey as L1};

// ── VTI-KEY-197: the declaration ────────────────────────────────────────

#[test]
fn vti_key_197_a_document_without_key_assurance_is_level_1() {
    let d = read_declaration(&json!({ "id": DID })).unwrap();
    assert_eq!(d.level, L1);
    assert_eq!(d.recovery_commitment, None);
}

#[test]
fn vti_key_197_key_assurance_carries_nothing_else() {
    let mut doc = level2_doc();
    doc["keyAssurance"]["custodian"] = json!("hsm");
    assert_eq!(
        read_declaration(&doc),
        Err(DeclarationError::UnknownMember("custodian".into()))
    );
    doc["keyAssurance"] = json!({ "level": 2, "recoveryCommitment": K });
    assert_eq!(
        read_declaration(&doc),
        Err(DeclarationError::CommitmentBelowLevel3)
    );
    doc["keyAssurance"] = json!({ "level": 4 });
    assert_eq!(read_declaration(&doc), Err(DeclarationError::BadLevel));
}

#[test]
fn vti_key_197_reads_both_recovery_commitment_forms() {
    let one = read_declaration(&level3_doc(json!(K))).unwrap();
    assert_eq!(
        one.recovery_commitment,
        Some(RecoveryCommitment::Single(K.into()))
    );
    let t = read_declaration(&level3_doc(
        json!({ "threshold": 2, "commitments": [K, K2, "QmThird"] }),
    ))
    .unwrap();
    assert_eq!(t.recovery_commitment.unwrap().required(), 2);
}

/// A malformed declaration is level 1 — never the level it seems to say.
#[test]
fn vti_key_199_a_malformed_declaration_is_level_1() {
    let mut doc = level2_doc();
    doc["keyAssurance"] = json!({ "level": 2, "extra": true });
    let h = history(vec![version("1-a", doc, &[R1], WitnessFact::Witnessed)]);
    let est = establish_levels(&h);
    assert_eq!(est[0].level(), L1);
    assert!(matches!(est[0].caps()[0], Cap::MalformedDeclaration(_)));
}

// ── VTI-KEY-199 items 1 and 2 ───────────────────────────────────────────

#[test]
fn vti_key_199_item_1_a_supported_declaration_is_the_level() {
    let h = history(vec![version(
        "1-a",
        level2_doc(),
        &[R1],
        WitnessFact::NotWitnessed,
    )]);
    assert_eq!(levels(&h), vec![L2]);
}

/// The adversarial case the requirement exists for: a document that claims
/// level 2 (or 3) is judged by its structure, never by the claim.
#[test]
fn vti_key_199_item_2_a_claim_without_key_roles_is_level_1() {
    let mut doc = level2_doc();
    doc.as_object_mut().unwrap().remove("keyRoles");
    let h = history(vec![version(
        "1-a",
        doc.clone(),
        &[R1],
        WitnessFact::Witnessed,
    )]);
    assert_eq!(levels(&h), vec![L1]);

    doc["keyAssurance"] = json!({ "level": 3, "recoveryCommitment": K });
    let h = history(vec![version("1-a", doc, &[R1, K], WitnessFact::Witnessed)]);
    let est = establish_levels(&h);
    assert_eq!(est[0].declared(), L3);
    assert_eq!(est[0].level(), L1);
    assert!(est[0].caps().contains(&Cap::NoKeyRoles));
}

#[test]
fn vti_key_199_item_2_a_method_in_two_relationships_is_level_1() {
    let mut doc = level2_doc();
    // The attestation key also in `authentication`, by relative reference.
    doc["authentication"] = json!(["#op", "#att"]);
    let h = history(vec![version("1-a", doc, &[R1], WitnessFact::Witnessed)]);
    let est = establish_levels(&h);
    assert_eq!(est[0].level(), L1);
    assert_eq!(
        est[0].caps(),
        &[Cap::MethodInTwoRelationships(format!("{DID}#att"))]
    );
}

// ── VTI-KEY-199 item 3: level 3 ─────────────────────────────────────────

#[test]
fn vti_key_199_item_3_a_witnessed_committed_recovery_key_is_level_3() {
    let h = history(vec![version(
        "1-a",
        level3_doc(json!(K)),
        &[R1, K],
        WitnessFact::Witnessed,
    )]);
    assert_eq!(levels(&h), vec![L3]);
}

#[test]
fn vti_key_199_item_3_each_missing_piece_caps_level_3_at_2() {
    let cases: Vec<(&str, VersionFacts, Cap)> = vec![
        (
            "no recovery commitment",
            version(
                "1-a",
                {
                    let mut d = level2_doc();
                    d["keyAssurance"] = json!({ "level": 3 });
                    d
                },
                &[R1, K],
                WitnessFact::Witnessed,
            ),
            Cap::NoRecoveryCommitment,
        ),
        (
            "commitment not among the next-key commitments",
            version("1-a", level3_doc(json!(K)), &[R1], WitnessFact::Witnessed),
            Cap::CommitmentNotCommitted(K.into()),
        ),
        (
            "the commitment is every commitment",
            version("1-a", level3_doc(json!(K)), &[K], WitnessFact::Witnessed),
            Cap::CommitmentIsEveryCommitment,
        ),
        (
            "threshold below 2",
            version(
                "1-a",
                level3_doc(json!({ "threshold": 1, "commitments": [K, K2] })),
                &[R1, K, K2],
                WitnessFact::Witnessed,
            ),
            Cap::BadThreshold,
        ),
        (
            "threshold equal to the number of commitments",
            version(
                "1-a",
                level3_doc(json!({ "threshold": 2, "commitments": [K, K2] })),
                &[R1, K, K2],
                WitnessFact::Witnessed,
            ),
            Cap::BadThreshold,
        ),
        (
            "not witnessed",
            version(
                "1-a",
                level3_doc(json!(K)),
                &[R1, K],
                WitnessFact::NotWitnessed,
            ),
            Cap::NotWitnessed,
        ),
        (
            "commitments the method cannot show",
            VersionFacts {
                next_key_hashes: None,
                ..version("1-a", level3_doc(json!(K)), &[], WitnessFact::Witnessed)
            },
            Cap::CommitmentsNotShown,
        ),
    ];
    for (name, v, cap) in cases {
        let est = establish_levels(&history(vec![v]));
        assert_eq!(est[0].level(), L2, "{name}");
        assert!(est[0].caps().contains(&cap), "{name}: {:?}", est[0].caps());
    }
}

#[test]
fn vti_key_199_item_3_a_next_key_threshold_may_stand_in_for_the_witness() {
    let mut h = history(vec![version(
        "1-a",
        level3_doc(json!(K)),
        &[R1, K],
        WitnessFact::NotWitnessed,
    )]);
    h.threshold_stands_in_for_witness = true;
    assert_eq!(levels(&h), vec![L3]);
}

/// A compromised VTA swapping the recovery commitment for one of its own, in
/// an entry neither the old recovery key authorized nor a witness saw, does
/// not keep level 3.
#[test]
fn vti_key_199_item_3_a_changed_commitment_needs_the_old_recovery_key_or_a_witness() {
    const K_NEW: &str = "QmAttackerRecovery";
    let first = version(
        "1-a",
        level3_doc(json!(K)),
        &[R1, K],
        WitnessFact::Witnessed,
    );
    let swapped = |witness, by: &[&str]| VersionFacts {
        authorizing_commitments: by.iter().map(|s| s.to_string()).collect(),
        ..version("2-b", level3_doc(json!(K_NEW)), &["QmR2", K_NEW], witness)
    };

    let mut h = history(vec![
        first.clone(),
        swapped(WitnessFact::MethodHasNone, &[R1]),
    ]);
    let est = establish_levels(&h);
    assert_eq!(est[1].level(), L2);
    assert!(est[1].caps().contains(&Cap::CommitmentChangedUnauthorized));

    // Authorized by the previous recovery key K.
    h.versions[1] = swapped(WitnessFact::MethodHasNone, &[K]);
    assert_eq!(levels(&h), vec![L3, L3]);

    // Witnessed.
    h.versions[1] = swapped(WitnessFact::Witnessed, &[R1]);
    assert_eq!(levels(&h), vec![L3, L3]);
}

/// A threshold custodian's commitment changes only with t of its members.
#[test]
fn vti_key_199_item_3_a_threshold_commitment_changes_only_with_t_members() {
    let rc = json!({ "threshold": 2, "commitments": [K, K2, "QmK3"] });
    let first = version(
        "1-a",
        level3_doc(rc),
        &[R1, K, K2, "QmK3"],
        WitnessFact::Witnessed,
    );
    let rc2 = json!({ "threshold": 2, "commitments": ["QmN1", "QmN2", "QmN3"] });
    let next = |by: &[&str]| VersionFacts {
        authorizing_commitments: by.iter().map(|s| s.to_string()).collect(),
        ..version(
            "2-b",
            level3_doc(rc2.clone()),
            &["QmR2", "QmN1", "QmN2", "QmN3"],
            WitnessFact::MethodHasNone,
        )
    };
    // One member: not enough. The same member twice: still one.
    let h = history(vec![first.clone(), next(&[K, K])]);
    assert_eq!(levels(&h), vec![L3, L2]);
    let h = history(vec![first, next(&[K, K2])]);
    assert_eq!(levels(&h), vec![L3, L3]);
}

/// Reordering the commitments is not a change.
#[test]
fn vti_key_199_item_3_an_unchanged_commitment_needs_no_authorization() {
    let rc = |c: [&str; 3]| json!({ "threshold": 2, "commitments": c });
    let h = history(vec![
        version(
            "1-a",
            level3_doc(rc([K, K2, "QmK3"])),
            &[R1, K, K2, "QmK3"],
            WitnessFact::Witnessed,
        ),
        version(
            "2-b",
            level3_doc(rc(["QmK3", K, K2])),
            &["QmR2", K, K2, "QmK3"],
            WitnessFact::MethodHasNone,
        ),
    ]);
    assert_eq!(levels(&h), vec![L3, L3]);
}

// ── VTI-KEY-199 item 3 (witness set), item 5 ────────────────────────────

const W1: &str = "did:key:zWitnessOne";
const W2: &str = "did:key:zWitnessTwo";
const EVIL: &str = "did:key:zAttackerWitness";

fn set(threshold: u64, ws: &[&str]) -> Option<WitnessSet> {
    Some(WitnessSet {
        threshold,
        witnesses: ws.iter().map(|w| w.to_string()).collect(),
    })
}

/// A witnessed level-3 version with witness set `ws`, approved by `approvers`
/// against `threshold`, and authorized by `by`.
fn witnessed_l3(
    id: &str,
    ws: Option<WitnessSet>,
    approvers: &[&str],
    threshold: u64,
    by: &[&str],
) -> VersionFacts {
    VersionFacts {
        authorizing_commitments: by.iter().map(|s| s.to_string()).collect(),
        witness_set: ws,
        witness_approvals: Some(WitnessApprovals {
            threshold,
            witnesses: approvers.iter().map(|s| s.to_string()).collect(),
        }),
        ..version(id, level3_doc(json!(K)), &[R1, K], WitnessFact::Witnessed)
    }
}

/// Item 3, last condition: a compromised VTA swapping in a witness of its own
/// (or lowering the threshold) under routine authority does not keep level 3,
/// unless the previous recovery key or the VTI-KEY-181 quorum authorized it.
#[test]
fn vti_key_199_item_3_an_altered_witness_set_needs_the_recovery_key_or_a_quorum() {
    let genesis = witnessed_l3("1-a", set(1, &[W1]), &[W1], 1, &[]);
    let cases: Vec<(&str, VersionFacts, KeyAssuranceLevel)> = vec![
        (
            "a witness swapped in under routine authority",
            witnessed_l3("2-b", set(1, &[EVIL]), &[W1], 1, &[R1]),
            L2,
        ),
        (
            "a witness added",
            witnessed_l3("2-b", set(1, &[W1, EVIL]), &[W1], 1, &[R1]),
            L2,
        ),
        (
            "every witness removed",
            witnessed_l3("2-b", None, &[W1], 1, &[R1]),
            L2,
        ),
        (
            "authorized by the previous recovery key",
            witnessed_l3("2-b", set(1, &[EVIL]), &[W1], 1, &[K]),
            L3,
        ),
        (
            "accompanied by quorum evidence",
            VersionFacts {
                quorum_evidence: true,
                ..witnessed_l3("2-b", set(1, &[EVIL]), &[W1], 1, &[R1])
            },
            L3,
        ),
        (
            "the set unchanged",
            witnessed_l3("2-b", set(1, &[W1]), &[W1], 1, &[R1]),
            L3,
        ),
    ];
    for (name, second, want) in cases {
        let est = establish_levels(&history(vec![genesis.clone(), second]));
        assert_eq!(est[1].level(), want, "{name}");
        assert_eq!(
            est[1].caps().contains(&Cap::WitnessChangeUnauthorized),
            want == L2,
            "{name}: {:?}",
            est[1].caps()
        );
    }

    // The threshold: lowered is a weakening, raised is not.
    let two = witnessed_l3("1-a", set(2, &[W1, W2]), &[W1, W2], 2, &[]);
    let lowered = witnessed_l3("2-b", set(1, &[W1, W2]), &[W1, W2], 2, &[R1]);
    assert_eq!(levels(&history(vec![two.clone(), lowered])), vec![L3, L2]);
    let one = witnessed_l3("1-a", set(1, &[W1, W2]), &[W1], 1, &[]);
    let raised = witnessed_l3("2-b", set(2, &[W1, W2]), &[W1], 1, &[R1]);
    assert_eq!(levels(&history(vec![one, raised])), vec![L3, L3]);
}

/// Item 5: after an unauthorized witness change every later version stays at
/// most level 2, and the witness it admitted does not count as witnessing,
/// until a version the recovery key authorizes restores the set.
#[test]
fn vti_key_199_item_5_an_unauthorized_witness_change_caps_every_later_version() {
    let genesis = witnessed_l3("1-a", set(1, &[W1]), &[W1], 1, &[]);
    let swapped = witnessed_l3("2-b", set(1, &[EVIL]), &[W1], 1, &[R1]);
    // Later versions witnessed only by the admitted witness, and otherwise
    // flawless: still level 2.
    let by_evil = |id| witnessed_l3(id, set(1, &[EVIL]), &[EVIL], 1, &[R1]);
    let h = history(vec![
        genesis.clone(),
        swapped.clone(),
        by_evil("3-c"),
        by_evil("4-d"),
    ]);
    let est = establish_levels(&h);
    assert_eq!(
        est.iter().map(EstablishedLevel::level).collect::<Vec<_>>(),
        vec![L3, L2, L2, L2]
    );
    for e in &est[2..] {
        assert!(
            e.caps().contains(&Cap::WitnessChangeUnrestored),
            "{:?}",
            e.caps()
        );
        // The admitted witness does not witness it.
        assert!(e.caps().contains(&Cap::NotWitnessed), "{:?}", e.caps());
    }

    // The recovery key restores the set: that version, approved by a witness
    // the change did not admit, and every later one are level 3 again.
    let restored = witnessed_l3("3-c", set(1, &[W1]), &[W1], 1, &[K]);
    let after = witnessed_l3("4-d", set(1, &[W1]), &[W1], 1, &[R1]);
    let h = history(vec![genesis.clone(), swapped.clone(), restored, after]);
    assert_eq!(levels(&h), vec![L3, L2, L3, L3]);

    // A restoring version approved only by the admitted witness is not
    // witnessed (item 5 still disregards it when judging that version).
    let restored_by_evil = witnessed_l3("3-c", set(1, &[W1]), &[EVIL], 1, &[K]);
    let est = establish_levels(&history(vec![
        genesis.clone(),
        swapped.clone(),
        restored_by_evil,
    ]));
    assert_eq!(est[2].level(), L2);
    assert!(est[2].caps().contains(&Cap::NotWitnessed));
    assert!(!est[2].caps().contains(&Cap::WitnessChangeUnrestored));

    // A method that cannot attribute approvals cannot show the disregarded
    // witness was not the one that witnessed: not witnessed.
    let unattributed = VersionFacts {
        witness_approvals: None,
        ..witnessed_l3("3-c", set(1, &[W1]), &[W1], 1, &[K])
    };
    let est = establish_levels(&history(vec![
        genesis.clone(),
        swapped.clone(),
        unattributed,
    ]));
    assert!(est[2].caps().contains(&Cap::NotWitnessed));

    // Only the recovery key in force before the change restores: a new one the
    // admitted witness let through does not.
    const K_EVIL: &str = "QmAttackerRecovery";
    let new_rc = VersionFacts {
        document: level3_doc(json!(K_EVIL)),
        next_key_hashes: Some(vec!["QmR3".into(), K_EVIL.into()]),
        ..witnessed_l3("3-c", set(1, &[EVIL]), &[EVIL], 1, &[R1])
    };
    let by_new_key = VersionFacts {
        document: level3_doc(json!(K_EVIL)),
        next_key_hashes: Some(vec!["QmR4".into(), K_EVIL.into()]),
        ..witnessed_l3("4-d", set(1, &[EVIL]), &[EVIL], 1, &[K_EVIL])
    };
    let est = establish_levels(&history(vec![genesis, swapped, new_rc, by_new_key]));
    assert!(
        est[2].caps().contains(&Cap::CommitmentChangedUnauthorized),
        "{:?}",
        est[2].caps()
    );
    assert_eq!(est[3].level(), L2);
    assert!(est[3].caps().contains(&Cap::WitnessChangeUnrestored));
}

/// VTI-KEY-201 with item 5: an attestation key bound across an unauthorized
/// witness change is judged at the lowest level among those versions.
#[test]
fn vti_key_201_an_unrestored_witness_change_lowers_an_artefact_s_level() {
    let genesis = witnessed_l3("1-a", set(1, &[W1]), &[W1], 1, &[]);
    let swapped = witnessed_l3("2-b", set(1, &[EVIL]), &[W1], 1, &[R1]);
    let h = history(vec![genesis.clone(), swapped]);
    let est = establish_levels(&h);
    let key = SigningKey {
        method_id: format!("{DID}#att"),
        public_key_multibase: ATT_KEY.into(),
    };
    assert_eq!(artefact_level(&h, &est, &key).unwrap().level(), L2);
    let only_genesis = history(vec![genesis]);
    let est = establish_levels(&only_genesis);
    assert_eq!(
        artefact_level(&only_genesis, &est, &key).unwrap().level(),
        L3
    );
}

// ── VTI-KEY-199 item 4 ──────────────────────────────────────────────────

/// Lowering the level is the change a compromised VTA would make to disarm
/// recovery; every version from it on is level 1, even one that declares 3
/// again.
#[test]
fn vti_key_199_item_4_a_lowered_level_makes_every_later_version_level_1() {
    let mut no_ka = level2_doc();
    no_ka.as_object_mut().unwrap().remove("keyAssurance");
    let h = history(vec![
        version(
            "1-a",
            level3_doc(json!(K)),
            &[R1, K],
            WitnessFact::Witnessed,
        ),
        version("2-b", level2_doc(), &["QmR2"], WitnessFact::Witnessed),
        version(
            "3-c",
            level3_doc(json!(K2)),
            &["QmR3", K2],
            WitnessFact::Witnessed,
        ),
        version("4-d", no_ka, &["QmR4"], WitnessFact::Witnessed),
    ]);
    let est = establish_levels(&h);
    assert_eq!(
        est.iter().map(EstablishedLevel::level).collect::<Vec<_>>(),
        vec![L3, L1, L1, L1]
    );
    assert!(est[2].caps().contains(&Cap::LevelLowered));
}

#[test]
fn vti_key_199_raising_a_level_is_not_lowering_it() {
    let mut l1 = level2_doc();
    l1.as_object_mut().unwrap().remove("keyAssurance");
    l1.as_object_mut().unwrap().remove("keyRoles");
    let h = history(vec![
        version("1-a", l1, &[], WitnessFact::NotWitnessed),
        version("2-b", level2_doc(), &[R1], WitnessFact::NotWitnessed),
    ]);
    assert_eq!(levels(&h), vec![L1, L2]);
}

// ── VTI-KEY-200: policy ─────────────────────────────────────────────────

/// The default changes no decision: level 1 is accepted for every use.
#[test]
fn vti_key_200_the_default_policy_accepts_level_1_everywhere() {
    let h = history(vec![version(
        "1-a",
        json!({ "id": DID }),
        &[],
        WitnessFact::NotWitnessed,
    )]);
    let est = establish_levels(&h);
    let p = KeyAssurancePolicy::default();
    for usage in [
        AssuranceUse::Operational,
        AssuranceUse::Attestation("VerifiableCredential"),
    ] {
        p.check_version(&est[0], usage, DID)
            .expect("level 1 accepted by default");
    }
}

#[test]
fn vti_key_200_the_strictest_applicable_minimum_applies() {
    let p: KeyAssurancePolicy = serde_json::from_value(json!({
        "attestation": { "statusList": 3 },
        "operational": 1,
        "issuers": { DID: 2 },
    }))
    .unwrap();
    assert_eq!(
        p.minimum_for(AssuranceUse::Operational, "did:example:other"),
        L1
    );
    assert_eq!(p.minimum_for(AssuranceUse::Operational, DID), L2);
    assert_eq!(
        p.minimum_for(AssuranceUse::Attestation("statusList"), DID),
        L3
    );

    let h = history(vec![version(
        "1-a",
        level2_doc(),
        &[R1],
        WitnessFact::Witnessed,
    )]);
    let est = establish_levels(&h);
    p.check_version(&est[0], AssuranceUse::Operational, DID)
        .unwrap();
    let err = p
        .check_version(&est[0], AssuranceUse::Attestation("statusList"), DID)
        .unwrap_err();
    assert_eq!((err.level, err.minimum), (L2, L3));
}

#[test]
fn vti_key_200_a_policy_names_only_levels_1_to_3() {
    assert!(serde_json::from_value::<KeyAssurancePolicy>(json!({ "default_minimum": 4 })).is_err());
    assert!(serde_json::from_value::<KeyAssurancePolicy>(json!({ "minimum": 2 })).is_err());
}

// ── VTI-KEY-201: the artefact's level ───────────────────────────────────

fn att_key() -> SigningKey {
    SigningKey {
        method_id: format!("{DID}#att"),
        public_key_multibase: ATT_KEY.into(),
    }
}

/// An artefact signed while the identity was at level 2 stays level 2 after
/// the identity rises to 3 with a fresh attestation key.
#[test]
fn vti_key_201_an_artefact_is_judged_by_the_versions_binding_its_key() {
    let mut raised = level3_doc(json!(K));
    raised["verificationMethod"][0]["id"] = json!(format!("{DID}#att2"));
    raised["verificationMethod"][0]["publicKeyMultibase"] = json!("z6MkFreshAttestation");
    raised["assertionMethod"] = json!([format!("{DID}#att2")]);
    raised["keyRoles"]["attestation"] = json!([format!("{DID}#att2")]);
    let h = history(vec![
        version("1-a", level2_doc(), &[R1], WitnessFact::Witnessed),
        version("2-b", raised, &["QmR2", K], WitnessFact::Witnessed),
    ]);
    let est = establish_levels(&h);
    assert_eq!(est[1].level(), L3);
    let a = artefact_level(&h, &est, &att_key()).expect("bound in 1-a");
    assert_eq!(a.level(), L2);

    let p: KeyAssurancePolicy =
        serde_json::from_value(json!({ "attestation": { "statusList": 3 } })).unwrap();
    assert!(p.check_artefact(a, "statusList", DID).is_err());
}

/// The same method id under a different key is not the artefact's key.
#[test]
fn vti_key_201_a_method_id_reused_with_another_key_does_not_bind() {
    let h = history(vec![version(
        "1-a",
        level2_doc(),
        &[R1],
        WitnessFact::Witnessed,
    )]);
    let est = establish_levels(&h);
    let forged = SigningKey {
        public_key_multibase: "z6MkSomeoneElse".into(),
        ..att_key()
    };
    assert_eq!(artefact_level(&h, &est, &forged), None);
}

/// At level 2 only `keyRoles.attestation` binds; an operational key is never
/// an attestation key. At level 1, `assertionMethod` does.
#[test]
fn vti_key_201_binding_is_by_role_at_level_2_and_by_assertion_method_at_level_1() {
    let h = history(vec![version(
        "1-a",
        level2_doc(),
        &[R1],
        WitnessFact::Witnessed,
    )]);
    let est = establish_levels(&h);
    let op = SigningKey {
        method_id: format!("{DID}#op"),
        public_key_multibase: OP_KEY.into(),
    };
    assert_eq!(artefact_level(&h, &est, &op), None);

    let mut l1 = level2_doc();
    l1.as_object_mut().unwrap().remove("keyAssurance");
    l1.as_object_mut().unwrap().remove("keyRoles");
    let h = history(vec![version("1-a", l1, &[], WitnessFact::NotWitnessed)]);
    let est = establish_levels(&h);
    assert_eq!(artefact_level(&h, &est, &att_key()).unwrap().level(), L1);
}

/// A key bound in versions of different levels is judged at the lowest.
#[test]
fn vti_key_201_a_key_bound_at_two_levels_is_judged_at_the_lower() {
    let h = history(vec![
        version("1-a", level2_doc(), &[R1], WitnessFact::Witnessed),
        version(
            "2-b",
            level3_doc(json!(K)),
            &["QmR2", K],
            WitnessFact::Witnessed,
        ),
    ]);
    let est = establish_levels(&h);
    assert_eq!(artefact_level(&h, &est, &att_key()).unwrap().level(), L2);
}

// ── VTI-KEY-191: persona DIDs ───────────────────────────────────────────

fn persona() -> Value {
    json!({
        "id": "did:webvh:QmP:example.com:alice",
        "verificationMethod": [
            { "id": "#key-0", "type": "Multikey", "publicKeyMultibase": "z6MkPersona" },
            { "id": "#passkey-1", "type": "Multikey", "publicKeyMultibase": "zDnPasskey" },
        ],
        "authentication": ["#key-0", "#passkey-1"],
        "assertionMethod": ["#key-0"],
        "keyRoles": { "authenticator": ["#passkey-1"] },
    })
}

#[test]
fn vti_key_191_an_authenticator_key_accepts_webauthn_and_never_data_integrity() {
    let u = persona_key_use(&persona(), "did:webvh:QmP:example.com:alice#passkey-1").unwrap();
    assert_eq!(u, PersonaKeyUse::Authenticator);
    assert!(u.accepts_webauthn());
    assert!(!u.accepts_data_integrity("authentication"));
    assert!(!u.accepts_data_integrity("assertionMethod"));
}

#[test]
fn vti_key_191_every_other_key_is_read_by_its_relationships() {
    let u = persona_key_use(&persona(), "did:webvh:QmP:example.com:alice#key-0").unwrap();
    assert_eq!(
        u,
        PersonaKeyUse::ByRelationships(vec!["authentication", "assertionMethod"])
    );
    assert!(u.accepts_data_integrity("assertionMethod"));
    assert!(!u.accepts_data_integrity("keyAgreement"));
    assert!(!u.accepts_webauthn());
}

#[test]
fn vti_key_191_a_persona_binds_no_role_but_authenticator() {
    let mut doc = persona();
    doc["keyRoles"]["attestation"] = json!(["#key-0"]);
    assert_eq!(
        persona_key_use(&doc, "did:webvh:QmP:example.com:alice#key-0"),
        Err(PersonaDocumentError::OtherRole("attestation".into()))
    );
}

#[test]
fn vti_key_191_an_authenticator_must_be_in_authentication() {
    let mut doc = persona();
    doc["authentication"] = json!(["#key-0"]);
    assert!(matches!(
        persona_key_use(&doc, "did:webvh:QmP:example.com:alice#passkey-1"),
        Err(PersonaDocumentError::AuthenticatorNotInAuthentication(_))
    ));
}

#[test]
fn vti_key_191_a_method_the_document_does_not_publish_is_refused() {
    assert!(matches!(
        persona_key_use(&persona(), "did:webvh:QmP:example.com:alice#key-9"),
        Err(PersonaDocumentError::UnknownMethod(_))
    ));
}
