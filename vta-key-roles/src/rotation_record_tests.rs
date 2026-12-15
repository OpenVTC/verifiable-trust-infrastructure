//! A planned rotation's durable record (step 10f): built from the rows one
//! activation writes, and closed by `KeyChangeState`'s definitions.

use super::*;

const DID: &str = "did:webvh:QmScid:vtc.example";
const OLD: &str = "did:webvh:QmScid:vtc.example#old";
const NEW: &str = "did:webvh:QmScid:vtc.example#new";
const SWITCH: i64 = 1_000;
const OVERLAP_END: i64 = 1_100;

fn row(key_id: &str, side: ScheduleSide, counterpart: &str) -> KeySchedule {
    KeySchedule {
        key_id: key_id.into(),
        did: DID.into(),
        role: "operational".into(),
        rotation_id: "prv-1".into(),
        side,
        counterpart: counterpart.into(),
        started_in_version_id: "2-Qb".into(),
        cache_horizon_at: SWITCH - 10,
        switch_at: SWITCH,
        overlap_until: OVERLAP_END,
        auto_retire: true,
        initiated_by: Some("did:key:zInitiator".into()),
    }
}

fn record() -> KeyRotationRecord {
    KeyRotationRecord::from_rows(
        &[
            row(NEW, ScheduleSide::Successor, OLD),
            row(OLD, ScheduleSide::Predecessor, NEW),
        ],
        Some(500),
    )
    .unwrap()
}

fn s(v: &[&str]) -> Vec<String> {
    v.iter().map(|x| x.to_string()).collect()
}

#[test]
fn a_record_pairs_the_rows_of_one_activation() {
    let r = record();
    assert_eq!(r.did, DID);
    assert_eq!(r.rotation_id, "prv-1");
    assert_eq!(r.predecessors, s(&[OLD]));
    assert_eq!(r.successors, s(&[NEW]));
    assert_eq!(r.started_at, Some(500));
    assert_eq!(r.started_in_version_id, "2-Qb");
    assert_eq!(r.overlap_until, OVERLAP_END);
    assert!(r.ended.is_none());

    // Rows of two rotations are not one record.
    let mut other = row(OLD, ScheduleSide::Predecessor, NEW);
    other.rotation_id = "prv-2".into();
    assert!(
        KeyRotationRecord::from_rows(&[row(NEW, ScheduleSide::Successor, OLD), other], Some(500))
            .is_none()
    );
    assert!(KeyRotationRecord::from_rows(&[], Some(500)).is_none());

    // It round-trips, and an unknown member is refused.
    let json = serde_json::to_value(&r).unwrap();
    assert_eq!(
        serde_json::from_value::<KeyRotationRecord>(json.clone()).unwrap(),
        r
    );
    let mut extra = json;
    extra["surprise"] = serde_json::json!(1);
    assert!(serde_json::from_value::<KeyRotationRecord>(extra).is_err());
}

#[test]
fn each_end_is_classified_by_key_change_state() {
    let r = record();
    let none = |_: &str| false;
    // Predecessor retired by request inside the overlap: completed there.
    let c = r.ending(&s(&[OLD]), &[], none, SWITCH + 50, false).unwrap();
    assert_eq!(c, EndCause::PredecessorsRetired);
    let end = RotationEnd::new(SWITCH + 50, Some("3-Qc".into()), "prv-r".into(), c);
    assert_eq!(end.state(OVERLAP_END), ChangeState::Completed);
    assert_eq!(end.ended_at(OVERLAP_END), SWITCH + 50);

    // By the VTA past the overlap: completed at `overlapUntil`.
    let c = r
        .ending(&s(&[OLD]), &[], none, OVERLAP_END + 5, true)
        .unwrap();
    assert_eq!(c, EndCause::PredecessorsAutoRetired);
    let end = RotationEnd::new(OVERLAP_END + 5, None, "prv-a".into(), c);
    assert_eq!(end.state(OVERLAP_END), ChangeState::Completed);
    assert_eq!(end.ended_at(OVERLAP_END), OVERLAP_END);

    // The successor retired instead: aborted, at its entry.
    let c = r
        .ending(&s(&[NEW]), &[], none, SWITCH - 100, false)
        .unwrap();
    assert_eq!(c, EndCause::SuccessorRetired);
    let end = RotationEnd::new(SWITCH - 100, None, "prv-x".into(), c);
    assert_eq!(end.state(OVERLAP_END), ChangeState::Aborted);
    assert_eq!(end.ended_at(OVERLAP_END), SWITCH - 100);

    // Revoked for compromise: either side, before the overlap ends, aborts.
    assert_eq!(
        r.ending(&s(&[NEW]), &s(&[NEW]), none, SWITCH, false),
        Some(EndCause::SuccessorRevoked)
    );
    let c = r
        .ending(&s(&[OLD]), &s(&[OLD]), none, SWITCH - 1, false)
        .unwrap();
    assert_eq!(c, EndCause::PredecessorRevoked);
    assert_eq!(
        RotationEnd::new(SWITCH - 1, None, "p".into(), c).state(OVERLAP_END),
        ChangeState::Aborted
    );
    // `keys/revoke` of a predecessor retires its staged successor in the same
    // change: the revocation is the cause.
    assert_eq!(
        r.ending(&s(&[OLD, NEW]), &s(&[OLD]), none, SWITCH - 1, false),
        Some(EndCause::PredecessorRevoked)
    );
    // A predecessor revoked past the overlap: the change had completed.
    let c = r
        .ending(&s(&[OLD]), &s(&[OLD]), none, OVERLAP_END + 1, false)
        .unwrap();
    assert_eq!(
        RotationEnd::new(OVERLAP_END + 1, None, "p".into(), c).state(OVERLAP_END),
        ChangeState::Completed
    );

    // #3290 review S1: a successor out at or after `overlapUntil` was the
    // key in use for the whole overlap; it ends nothing of this rotation.
    assert_eq!(r.ending(&s(&[NEW]), &[], none, OVERLAP_END, false), None);
    // A key of no part of it ends nothing.
    assert_eq!(r.ending(&s(&["#other"]), &[], none, SWITCH, false), None);
    // A closed record is never closed again.
    let mut closed = r.clone();
    closed.close(RotationEnd::new(
        1,
        None,
        "prv-r".into(),
        EndCause::PredecessorsRetired,
    ));
    assert_eq!(closed.ending(&s(&[OLD]), &[], none, SWITCH, false), None);
}

#[test]
fn a_rotation_with_two_predecessors_ends_once_both_are_out() {
    let other = "did:webvh:QmScid:vtc.example#old2";
    let r = KeyRotationRecord::from_rows(
        &[
            row(NEW, ScheduleSide::Successor, OLD),
            row(OLD, ScheduleSide::Predecessor, NEW),
            row(other, ScheduleSide::Predecessor, NEW),
        ],
        Some(500),
    )
    .unwrap();
    assert_eq!(r.predecessors.len(), 2);
    assert_eq!(
        r.ending(&s(&[OLD]), &[], |_| false, SWITCH + 1, false),
        None
    );
    assert_eq!(
        r.ending(&s(&[OLD]), &[], |k| k == other, SWITCH + 1, false),
        Some(EndCause::PredecessorsRetired)
    );
}

/// #3323 review L3: a predecessor revoked past the overlap by a change that
/// ends nothing (another predecessor still in force) is noted, and the
/// retirement that later ends the rotation records the revocation as its
/// cause.
#[test]
fn a_revocation_past_the_overlap_is_the_cause_of_the_later_end() {
    let other = "did:webvh:QmScid:vtc.example#old2";
    let mut r = KeyRotationRecord::from_rows(
        &[
            row(NEW, ScheduleSide::Successor, OLD),
            row(OLD, ScheduleSide::Predecessor, NEW),
            row(other, ScheduleSide::Predecessor, NEW),
        ],
        Some(500),
    )
    .unwrap();
    // Past the overlap, `old` revoked, `other` still in force: nothing ends.
    assert_eq!(
        r.ending(&s(&[OLD]), &s(&[OLD]), |_| false, OVERLAP_END + 1, false),
        None
    );
    assert!(r.note_revocations(&s(&[OLD])));
    assert!(!r.note_revocations(&s(&[OLD])), "noted once");
    assert!(!r.note_revocations(&s(&["#not-a-predecessor"])));
    // The later retirement of `other` ends it, with the revocation the cause.
    let c = r
        .ending(&s(&[other]), &[], |k| k == OLD, OVERLAP_END + 50, false)
        .unwrap();
    assert_eq!(c, EndCause::PredecessorRevoked);
    let end = RotationEnd::new(OVERLAP_END + 50, None, "p".into(), c);
    assert_eq!(end.state(OVERLAP_END), ChangeState::Completed);
    assert_eq!(end.ended_at(OVERLAP_END), OVERLAP_END);
    // A record with an unknown start round-trips without one.
    let unknown =
        KeyRotationRecord::from_rows(&[row(NEW, ScheduleSide::Successor, OLD)], None).unwrap();
    let json = serde_json::to_value(&unknown).unwrap();
    assert!(json.get("startedAt").is_none(), "{json}");
    assert_eq!(
        serde_json::from_value::<KeyRotationRecord>(json).unwrap(),
        unknown
    );
}
