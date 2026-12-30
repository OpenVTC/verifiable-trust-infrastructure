//! Lowering an epoch floor that keeps a member from reading at all: the one exception to "a floor only rises",
//! and an operator's alone (`vta room-floors repair`; no task reaches it).
//!
//! Earlier versions raised a member's floor on a number its client relayed. One at or above
//! the epoch the member's group is at refuses the member's own current records, for good:
//! it can write and not read. No host accepts a prune that sets a floor at or above its
//! room's epoch (`rooms/epoch/prune`: `notAhead`), and this key holder applies none at or
//! above the epoch it holds. The number relayed to a member that was behind its room may
//! still have been the room's own: lowered here, it is learnt again from the host.

use super::*;

/// A floor at or above the epoch the member's own group is at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StrandingFloor {
    pub member: Member,
    pub floor: u32,
    /// The room epoch the member's group is at.
    pub epoch: u32,
}

/// The floor held for `member` and the epoch its group is at; `None` where it holds no group.
async fn standing(
    groups: &KeyspaceHandle,
    member: &Member,
) -> Result<Option<(u32, u32)>, AppError> {
    let Some(record) = load(groups, member).await? else {
        return Ok(None);
    };
    let group = RoomGroup::restore(&record.snapshot)
        .map_err(|e| AppError::Internal(format!("restore the group: {e}")))?;
    let epoch = u32::try_from(group.epoch().saturating_add(1)).unwrap_or(u32::MAX);
    Ok(Some((epoch_floor(groups, member).await?, epoch)))
}

/// Every member held here whose floor is at or above its own group's epoch, and what could
/// not be read, named: one unreadable group hides no other.
pub async fn stranding_floors(
    groups: &KeyspaceHandle,
) -> Result<(Vec<StrandingFloor>, Vec<(Member, AppError)>), AppError> {
    let (mut found, mut unread) = (Vec::new(), Vec::new());
    for member in held_members(groups).await? {
        match standing(groups, &member).await {
            Ok(Some((floor, epoch))) if floor >= epoch => found.push(StrandingFloor {
                member,
                floor,
                epoch,
            }),
            Ok(_) => {}
            Err(e) => unread.push((member, e)),
        }
    }
    Ok((found, unread))
}

/// What a repair of `member`'s floor to `to` would change; refused where the floor may be
/// the room's own decision (below the epoch the group is at), and where `to` is no floor a
/// room at that epoch can have.
pub async fn check_floor_repair(
    groups: &KeyspaceHandle,
    member: &Member,
    to: u32,
) -> Result<StrandingFloor, AppError> {
    let Some((floor, epoch)) = standing(groups, member).await? else {
        return Err(AppError::NotFound(format!(
            "no group is held here for {} in the room {}",
            member.persona(),
            member.room_id()
        )));
    };
    if floor < epoch {
        return Err(AppError::Conflict(format!(
            "the epoch floor held is {floor} and the group is at epoch {epoch}: the member reads \
             its current records, and the floor may be the room administrator's decision, which \
             is not undone here"
        )));
    }
    if to >= epoch {
        return Err(AppError::Validation(format!(
            "a floor of {to} is not below epoch {epoch}, which the group is at"
        )));
    }
    Ok(StrandingFloor {
        member: member.clone(),
        floor,
        epoch,
    })
}

/// Lower the floor `checked` found to `to`, `0` for none. Written only over the floor it
/// found. The links and earlier memberships the floor discarded are not brought back: the
/// host may still serve the links (`rooms/keys/backfill`).
pub async fn repair_floor(
    groups: &KeyspaceHandle,
    checked: &StrandingFloor,
    to: u32,
) -> Result<(), AppError> {
    let member = &checked.member;
    let now = check_floor_repair(groups, member, to).await?;
    let key = member.key(EPOCH_FLOOR);
    let raw = groups.get_raw(key.clone()).await?;
    let (Some(raw), true) = (raw, now == *checked) else {
        return Err(AppError::Conflict(
            "the epoch floor or the group changed meanwhile; look again".into(),
        ));
    };
    let mut batch = vti_common::store::Batch::new();
    batch.require_unchanged(key.clone(), raw);
    if to == 0 {
        batch.remove(key);
    } else {
        batch.insert(key, &to)?;
    }
    if groups.apply_batch(batch).await?.is_applied() {
        return Ok(());
    }
    Err(AppError::Conflict(
        "the epoch floor changed meanwhile; look again".into(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    const ROOM: &str = "did:webvh:example.com:rooms:northwind";
    const ID: [u8; 32] = [7; 32];

    fn member(persona: &str) -> Member {
        Member::new(ROOM, persona).unwrap()
    }

    /// `persona`'s group at epoch 4, with every link back to 1.
    async fn hold(ks: &KeyspaceHandle, persona: &str) -> Vec<EpochLink> {
        let mut room = SealedRoom::new(ROOM, RoomGroup::create(persona).unwrap());
        for joiner in ["did:key:zBob", "did:key:zCarol", "did:key:zDave"] {
            let (_s, kp) = IdentitySnapshot::mint(joiner).unwrap();
            room.add_member(&kp).unwrap();
        }
        let links = room.links();
        store(ks, &member(persona), room.group(), links.clone(), 0)
            .await
            .unwrap();
        links
    }

    fn open() -> (tempfile::TempDir, KeyspaceHandle) {
        let dir = tempfile::tempdir().unwrap();
        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let ks = store.keyspace(crate::keyspaces::ROOM_GROUPS).unwrap();
        (dir, ks)
    }

    /// The member writes and cannot read; after the repair it reads its current epoch at
    /// once, and the earlier ones when the links come back. A floor learnt later still holds.
    #[tokio::test]
    async fn a_repaired_member_reads_again_and_a_later_floor_still_holds() {
        for high in [4u32, 5, u32::MAX] {
            let (_d, ks) = open();
            let alice = member("did:key:zAlice");
            let links = hold(&ks, "did:key:zAlice").await;
            apply_epoch_floor(&ks, &alice, high, 1).await.unwrap();
            assert!(file_key(&ks, &alice, &ID, None).await.is_ok(), "it writes");
            if high > 4 {
                assert!(file_key(&ks, &alice, &ID, Some(4)).await.is_err());
            }

            let checked = check_floor_repair(&ks, &alice, 0).await.unwrap();
            assert_eq!((checked.floor, checked.epoch), (high, 4));
            repair_floor(&ks, &checked, 0).await.unwrap();
            assert_eq!(epoch_floor(&ks, &alice).await.unwrap(), 0);
            assert!(file_key(&ks, &alice, &ID, Some(4)).await.is_ok(), "{high}");
            assert!(
                file_key(&ks, &alice, &ID, Some(1)).await.is_err(),
                "the discarded links are not brought back by the repair"
            );
            store_links(&ks, &alice, links, 2).await.unwrap();
            assert!(file_key(&ks, &alice, &ID, Some(1)).await.is_ok());

            assert_eq!(apply_epoch_floor(&ks, &alice, 3, 3).await.unwrap(), 3);
            assert!(file_key(&ks, &alice, &ID, Some(2)).await.is_err());
        }
    }

    #[tokio::test]
    async fn a_floor_the_room_can_have_is_not_lowered() {
        let (_d, ks) = open();
        let alice = member("did:key:zAlice");
        hold(&ks, "did:key:zAlice").await;
        for floor in [0, 1, 3] {
            apply_epoch_floor(&ks, &alice, floor, 1).await.unwrap();
            let refused = check_floor_repair(&ks, &alice, 0).await;
            assert!(matches!(refused, Err(AppError::Conflict(_))), "{floor}");
            let forced = StrandingFloor {
                member: alice.clone(),
                floor,
                epoch: 4,
            };
            assert!(repair_floor(&ks, &forced, 0).await.is_err());
            assert_eq!(epoch_floor(&ks, &alice).await.unwrap(), floor);
        }
        let nobody = check_floor_repair(&ks, &member("did:key:zEve"), 0).await;
        assert!(matches!(nobody, Err(AppError::NotFound(_))));
    }

    /// `to` stays below the group's epoch, and a floor that moved since is left alone.
    #[tokio::test]
    async fn a_repair_sets_only_a_floor_a_room_can_have_over_the_one_it_found() {
        let (_d, ks) = open();
        let alice = member("did:key:zAlice");
        hold(&ks, "did:key:zAlice").await;
        apply_epoch_floor(&ks, &alice, 9, 1).await.unwrap();
        for to in [4, 5, 9, 10] {
            let refused = check_floor_repair(&ks, &alice, to).await;
            assert!(matches!(refused, Err(AppError::Validation(_))), "{to}");
        }
        let checked = check_floor_repair(&ks, &alice, 2).await.unwrap();
        apply_epoch_floor(&ks, &alice, 10, 1).await.unwrap();
        assert!(repair_floor(&ks, &checked, 2).await.is_err());
        assert_eq!(epoch_floor(&ks, &alice).await.unwrap(), 10);

        let checked = check_floor_repair(&ks, &alice, 2).await.unwrap();
        repair_floor(&ks, &checked, 2).await.unwrap();
        assert_eq!(epoch_floor(&ks, &alice).await.unwrap(), 2);
    }

    /// One member's repair leaves another's floor in the same room alone, and the list names
    /// only members that cannot read, past a row that cannot be read.
    #[tokio::test]
    async fn the_list_names_the_stranded_and_a_repair_touches_one_member() {
        let (_d, ks) = open();
        let (alice, erin, fay) = (
            member("did:key:zAlice"),
            member("did:key:zErin"),
            member("did:key:zFay"),
        );
        for m in [&alice, &erin, &fay] {
            hold(&ks, m.persona()).await;
        }
        apply_epoch_floor(&ks, &alice, 7, 1).await.unwrap();
        apply_epoch_floor(&ks, &erin, 8, 1).await.unwrap();
        apply_epoch_floor(&ks, &fay, 3, 1).await.unwrap();
        let bad = member("did:key:zBad");
        ks.insert(bad.key(GROUP), &"not a group").await.unwrap();

        let (found, unread) = stranding_floors(&ks).await.unwrap();
        let named: Vec<_> = found
            .iter()
            .map(|f| (f.member.persona(), f.floor))
            .collect();
        assert_eq!(named, [(alice.persona(), 7), (erin.persona(), 8)]);
        assert_eq!(unread.len(), 1);
        assert_eq!(unread[0].0, bad);

        repair_floor(&ks, &found[0], 0).await.unwrap();
        assert_eq!(epoch_floor(&ks, &alice).await.unwrap(), 0);
        assert_eq!(epoch_floor(&ks, &erin).await.unwrap(), 8);
        assert_eq!(epoch_floor(&ks, &fay).await.unwrap(), 3);
    }
}
