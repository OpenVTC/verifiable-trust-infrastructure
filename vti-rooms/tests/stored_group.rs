//! A group stored by an earlier OpenMLS still opens, and goes on.
//!
//! A member's group is at rest as OpenMLS's own store (`GroupSnapshot`), so an OpenMLS
//! that no longer reads what its predecessor wrote locks every member out of every room
//! they are in. No other test sees that: they all write and read with one version.
//!
//! `fixtures/openmls-0.9.2-group.json` was written by this crate on openmls 0.9.2. Keep it
//! when OpenMLS moves on, and add one for the version left behind. Never write it anew
//! with the current version: the test would then prove nothing.
#![cfg(feature = "mls")]

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use serde::Deserialize;
use vti_rooms::mls::{GroupSnapshot, IdentitySnapshot, RoomGroup};
use vti_rooms::sealed::SealedRoom;
use vti_rooms::wire::{EpochLink, SealedContent};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stored {
    room_id: String,
    /// Bob, one commit behind Alice.
    bob: GroupSnapshot,
    bob_epoch: u64,
    bob_storage_key: String,
    /// Sealed at Bob's epoch.
    record: SealedContent,
    /// Alice's renewal, which Bob has yet to apply, and its link.
    commit: String,
    links: Vec<EpochLink>,
    alice: GroupSnapshot,
    alice_epoch: u64,
    alice_storage_key: String,
    /// Minted, and waiting for a Welcome.
    carol: IdentitySnapshot,
    carol_key_package: String,
}

fn stored() -> Stored {
    serde_json::from_str(include_str!("fixtures/openmls-0.9.2-group.json")).expect("the fixture")
}

fn key(group: &RoomGroup) -> String {
    B64.encode(group.storage_key().expect("a storage key"))
}

/// The group comes back at its epoch, with the key its records are sealed under.
#[test]
fn a_group_stored_by_0_9_2_opens_with_the_same_key() {
    let s = stored();
    let bob = RoomGroup::restore(&s.bob).expect("restore Bob");
    assert_eq!((bob.epoch(), key(&bob)), (s.bob_epoch, s.bob_storage_key));
    let alice = RoomGroup::restore(&s.alice).expect("restore Alice");
    assert_eq!(
        (alice.epoch(), key(&alice)),
        (s.alice_epoch, s.alice_storage_key)
    );

    let mut bob = SealedRoom::new(&s.room_id, bob);
    assert_eq!(
        bob.open_record("k1", 1, &s.record).expect("open"),
        b"sealed under 0.9.2"
    );
    let mut alice = SealedRoom::new(&s.room_id, alice);
    alice.add_links(s.links);
    assert_eq!(
        alice.open_record("k1", 1, &s.record).expect("open"),
        b"sealed under 0.9.2"
    );
}

/// It goes on: a commit made by 0.9.2 applies, a key package and a pending identity from
/// 0.9.2 still join, and everybody agrees after an add, a renewal and a removal.
#[test]
fn a_group_stored_by_0_9_2_goes_on() {
    let s = stored();
    let mut alice = RoomGroup::restore(&s.alice).expect("restore Alice");
    let mut bob = RoomGroup::restore(&s.bob).expect("restore Bob");
    bob.apply_commit(&B64.decode(&s.commit).unwrap())
        .expect("a commit made by 0.9.2");
    assert_eq!(key(&bob), key(&alice));

    let added = bob
        .add_member_from_bytes(&B64.decode(&s.carol_key_package).unwrap())
        .expect("a key package made by 0.9.2");
    alice.apply_commit(&added.commit).expect("the add");
    let mut carol = RoomGroup::join_from_identity(&s.carol, &added.welcome.unwrap())
        .expect("an identity stored by 0.9.2");
    assert_eq!((key(&bob), key(&carol)), (key(&alice), key(&alice)));

    let renewed = carol.self_update().expect("renew");
    alice.apply_commit(&renewed.commit).expect("the renewal");
    bob.apply_commit(&renewed.commit).expect("the renewal");
    assert_eq!((key(&bob), key(&carol)), (key(&alice), key(&alice)));

    let leaf = alice.leaf_of("did:example:bob").expect("Bob's leaf");
    let removed = alice.remove_member(leaf).expect("remove");
    carol.apply_commit(&removed.commit).expect("the removal");
    assert_eq!(key(&carol), key(&alice));
    assert!(bob.apply_commit(&removed.commit).is_err(), "Bob is out");
    assert_eq!(alice.member_count(), 2);
}
