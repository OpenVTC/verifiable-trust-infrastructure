//! The record indexes (#2595): every head, trace and page they answer is the one a scan of
//! the records answers, byte for byte — existing members verify these roots and traces.

use super::*;
use crate::Visibility;
use vti_common::config::StoreConfig;
use vti_common::store::Store;

async fn open() -> (tempfile::TempDir, KeyspaceHandle, KeyspaceHandle) {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::open(&StoreConfig {
        data_dir: dir.path().to_path_buf(),
    })
    .unwrap();
    let rooms = store.keyspace(crate::ROOMS_KEYSPACE).unwrap();
    let records = store.keyspace(crate::ROOM_RECORDS_KEYSPACE).unwrap();
    (dir, rooms, records)
}

fn room(id: &str) -> Room {
    Room {
        room_id: id.into(),
        owner_did: "did:key:zOwner".into(),
        visibility: Visibility::Open,
        retention_policy: crate::RetentionPolicy::Chained,
        anchor_cadence: Default::default(),
        epoch: 1,
        next_version: 1,
        retention_days: 90,
        epoch_expires_at: None,
        created_at: 0,
        updated_at: 0,
        mirror_of: None,
        record_retention: None,
        last_prune: None,
        signal_delay: Default::default(),
        epoch_floor: None,
        frozen_at: None,
    }
}

fn record(key: &str, body: &str) -> Record {
    Record {
        key: key.into(),
        version: 0,
        epoch: None,
        status: RecordStatus::Active,
        pinned: false,
        sealed: None,
        nonce: None,
        sealed_version: None,
        cleartext: Some(serde_json::json!({ "body": body })),
        author: Some("did:key:zBob".into()),
        updated_at: 0,
        created_at: None,
        created_by: None,
        body_stored_at: None,
    }
}

/// The head and every trace, as computed before the index: a scan of every record.
async fn by_scan(
    records: &KeyspaceHandle,
    room_id: &str,
) -> (
    crate::merkle::TreeHead,
    Vec<(String, crate::merkle::InclusionProof)>,
) {
    let mut all = list_records(records, room_id, None, None).await.unwrap();
    let head = crate::merkle::tree_head(&mut all).unwrap();
    let leaves: Vec<_> = all
        .iter()
        .map(|r| crate::merkle::leaf_hash(&r.committed()).unwrap())
        .collect();
    let traces = all
        .iter()
        .enumerate()
        .map(|(i, r)| {
            (
                r.key.clone(),
                crate::merkle::inclusion_proof(&leaves, i).unwrap(),
            )
        })
        .collect();
    (head, traces)
}

async fn assert_matches_scan(records: &KeyspaceHandle, room_id: &str) {
    let (head, traces) = by_scan(records, room_id).await;
    // Twice: computed, then from the cached head.
    assert_eq!(tree_head(records, room_id).await.unwrap(), head);
    assert_eq!(tree_head(records, room_id).await.unwrap(), head);
    for (key, trace) in traces {
        let (h, t) = tree_head_with_trace(records, room_id, &key).await.unwrap();
        assert_eq!(h, head, "the head beside `{key}`'s trace");
        assert_eq!(t.as_ref(), Some(&trace), "`{key}`'s trace");
    }
    let (h, t) = tree_head_with_trace(records, room_id, "absent")
        .await
        .unwrap();
    assert_eq!(h, head);
    assert!(t.is_none());
}

/// Every page of `order`, walked to the end with the cursor.
async fn walk(
    records: &KeyspaceHandle,
    room_id: &str,
    prefix: Option<&str>,
    since: Option<u64>,
    order: RecordOrder,
    limit: usize,
) -> Vec<(String, u64)> {
    let mut out = Vec::new();
    let mut cursor = None;
    loop {
        let page = list_records_page_in(
            records,
            room_id,
            prefix,
            since,
            cursor.as_deref(),
            Some(limit),
            order,
        )
        .await
        .unwrap();
        assert!(page.records.len() <= limit);
        out.extend(page.records.iter().map(|r| (r.key.clone(), r.version)));
        match page.cursor {
            Some(c) => cursor = Some(c),
            None => break,
        }
    }
    out
}

async fn assert_pages_match_scan(records: &KeyspaceHandle, room_id: &str) {
    for prefix in [None, Some("a/")] {
        for since in [None, Some(0), Some(3), Some(7)] {
            let mut expected: Vec<(String, u64)> = list_records(records, room_id, prefix, since)
                .await
                .unwrap()
                .into_iter()
                .map(|r| (r.key, r.version))
                .collect();
            for limit in [1, 2, 5, 500] {
                let oldest = walk(
                    records,
                    room_id,
                    prefix,
                    since,
                    RecordOrder::OldestFirst,
                    limit,
                )
                .await;
                assert_eq!(
                    oldest, expected,
                    "oldest first, {prefix:?} {since:?} {limit}"
                );
            }
            expected.reverse();
            for limit in [1, 3, 500] {
                let newest = walk(
                    records,
                    room_id,
                    prefix,
                    since,
                    RecordOrder::NewestFirst,
                    limit,
                )
                .await;
                assert_eq!(
                    newest, expected,
                    "newest first, {prefix:?} {since:?} {limit}"
                );
            }
        }
    }
}

#[tokio::test]
async fn heads_traces_and_pages_match_a_scan_through_every_kind_of_write() {
    let (_d, rooms, records) = open().await;
    let id = "did:web:example.com:r";
    create_room(&rooms, &room(id)).await.unwrap();
    assert_matches_scan(&records, id).await;

    for (i, key) in ["a/1", "b/1", "a/2", "c", "a/3", "b/2"].iter().enumerate() {
        put_record(&rooms, &records, id, record(key, "v1"), None, i as u64)
            .await
            .unwrap();
        assert_matches_scan(&records, id).await;
    }
    // Rewrites move a key to a new version.
    put_record(&rooms, &records, id, record("a/1", "v2"), None, 10)
        .await
        .unwrap();
    put_record(&rooms, &records, id, record("c", "v2"), None, 11)
        .await
        .unwrap();
    assert_matches_scan(&records, id).await;
    assert_pages_match_scan(&records, id).await;

    // Curation: a retraction and a pin.
    curate_record(
        &rooms,
        &records,
        id,
        "b/1",
        Curation {
            status: Some(RecordStatus::Retracted),
            ..Default::default()
        },
        12,
    )
    .await
    .unwrap();
    curate_record(
        &rooms,
        &records,
        id,
        "a/2",
        Curation {
            pinned: Some(true),
            ..Default::default()
        },
        13,
    )
    .await
    .unwrap();
    assert_matches_scan(&records, id).await;
    assert_pages_match_scan(&records, id).await;

    // A prune and an erasure.
    remove_pruned(&rooms, &records, id, &["a/3".into(), "b/2".into()], 14)
        .await
        .unwrap();
    purge_record(&records, id, "c").await.unwrap();
    assert_matches_scan(&records, id).await;
    assert_pages_match_scan(&records, id).await;
}

/// A room written before the index existed has no index rows: the first read builds them,
/// and answers what a scan answers — and a first write builds them before it writes.
#[tokio::test]
async fn a_room_without_an_index_is_indexed_on_first_use() {
    let (_d, rooms, records) = open().await;
    let id = "did:web:example.com:old";
    create_room(&rooms, &room(id)).await.unwrap();
    for (i, key) in ["k1", "k2", "k3", "a/1"].iter().enumerate() {
        put_record(&rooms, &records, id, record(key, "x"), None, i as u64)
            .await
            .unwrap();
    }
    // As the store stood before #2595: records, and nothing else.
    index::purge(&records, id).await.unwrap();
    assert!(
        records
            .get_raw(index::head_key(id))
            .await
            .unwrap()
            .is_none()
    );
    assert_matches_scan(&records, id).await;
    assert_pages_match_scan(&records, id).await;

    index::purge(&records, id).await.unwrap();
    put_record(&rooms, &records, id, record("k2", "y"), None, 9)
        .await
        .unwrap();
    assert_matches_scan(&records, id).await;
    assert_pages_match_scan(&records, id).await;
}

/// A head computed before a write is never cached after it: the reader's cache write is
/// conditional on the stale marker it read, and every write replaces the marker.
#[tokio::test]
async fn a_head_is_not_cached_over_a_later_write() {
    let (_d, rooms, records) = open().await;
    let id = "did:web:example.com:race";
    create_room(&rooms, &room(id)).await.unwrap();
    put_record(&rooms, &records, id, record("k1", "x"), None, 1)
        .await
        .unwrap();
    let marker = records.get_raw(index::head_key(id)).await.unwrap().unwrap();
    put_record(&rooms, &records, id, record("k2", "x"), None, 2)
        .await
        .unwrap();
    let mut batch = vti_common::store::Batch::new();
    batch
        .require_unchanged(index::head_key(id), marker)
        .insert_raw(index::head_key(id), b"{}".to_vec());
    assert!(!records.apply_batch(batch).await.unwrap().is_applied());
    assert_matches_scan(&records, id).await;
}

/// VTI-B158: a build whose listing a write has overtaken writes nothing. A reader with no
/// record lock found a new room unindexed and listed its records; a writer then indexed
/// the room and wrote one; the reader's build went on to remove that record's leaf and
/// version rows as strays, and every later head left the record out.
#[tokio::test]
async fn a_build_overtaken_by_a_write_writes_nothing() {
    let (_d, rooms, records) = open().await;
    let id = "did:web:example.com:overtaken";
    create_room(&rooms, &room(id)).await.unwrap();

    let marker = index::claim(&records, id)
        .await
        .unwrap()
        .expect("unindexed");
    let listing = list_records(&records, id, None, None).await.unwrap();
    // The writer finishes the build under the same marker, then writes.
    put_record(&rooms, &records, id, record("k1", "x"), None, 1)
        .await
        .unwrap();

    assert!(
        !index::build_over(&records, id, marker, listing)
            .await
            .unwrap()
    );
    assert_matches_scan(&records, id).await;
    assert_pages_match_scan(&records, id).await;
}

/// A build marker left behind (the builder stopped mid-build) is not an index: the next
/// caller finishes the build, and reads answer what a scan answers.
#[tokio::test]
async fn an_interrupted_build_is_finished_by_the_next_caller() {
    let (_d, rooms, records) = open().await;
    let id = "did:web:example.com:interrupted";
    create_room(&rooms, &room(id)).await.unwrap();
    for (i, key) in ["k1", "k2", "k3"].iter().enumerate() {
        put_record(&rooms, &records, id, record(key, "x"), None, i as u64)
            .await
            .unwrap();
    }
    index::purge(&records, id).await.unwrap();
    index::claim(&records, id)
        .await
        .unwrap()
        .expect("unindexed");

    assert_matches_scan(&records, id).await;
    assert_pages_match_scan(&records, id).await;
}

/// A record row rewritten around the index is caught up by `reindex_room`.
#[tokio::test]
async fn reindex_room_rebuilds_from_the_records() {
    let (_d, rooms, records) = open().await;
    let id = "did:web:example.com:raw";
    create_room(&rooms, &room(id)).await.unwrap();
    let mut r = put_record(&rooms, &records, id, record("k", "x"), None, 1)
        .await
        .unwrap();
    r.updated_at = 99;
    records
        .insert(record_storage_key(id, "k"), &r)
        .await
        .unwrap();
    reindex_room(&records, id).await.unwrap();
    assert_matches_scan(&records, id).await;
}

/// Removing a room removes its index rows with it.
#[tokio::test]
async fn a_purged_room_leaves_no_index_rows() {
    let (_d, rooms, records) = open().await;
    let id = "did:web:example.com:gone";
    create_room(&rooms, &room(id)).await.unwrap();
    put_record(&rooms, &records, id, record("k", "x"), None, 1)
        .await
        .unwrap();
    tree_head(&records, id).await.unwrap();
    // The links and revocations keyspaces hold nothing for this room; any handle serves.
    purge_room_rows(&rooms, &records, &records, &rooms, id)
        .await
        .unwrap();
    for prefix in index::prefixes(id) {
        assert!(records.prefix_keys(prefix).await.unwrap().is_empty());
    }
    assert!(
        records
            .get_raw(index::head_key(id))
            .await
            .unwrap()
            .is_none()
    );
}

/// Two records at one version, as a host left them that stopped between storing the first
/// and moving the room's counter. `b`, written second, holds the version's row.
async fn sharing_a_version(rooms: &KeyspaceHandle, records: &KeyspaceHandle, id: &str) {
    create_room(rooms, &room(id)).await.unwrap();
    put_record(rooms, records, id, record("z", "x"), None, 1)
        .await
        .unwrap();
    let a = put_record(rooms, records, id, record("a", "x"), None, 2)
        .await
        .unwrap();
    let mut b = record("b", "x");
    b.version = a.version;
    write_record(records, id, None, &b).await.unwrap();
}

async fn listed(records: &KeyspaceHandle, id: &str, since: Option<u64>) -> Vec<(String, u64)> {
    walk(records, id, None, since, RecordOrder::OldestFirst, 2).await
}

fn at(rows: &[(&str, u64)]) -> Vec<(String, u64)> {
    rows.iter().map(|(k, v)| (k.to_string(), *v)).collect()
}

fn files(dir: &tempfile::TempDir, blobs: KeyspaceHandle) -> crate::blobs::BlobHost {
    crate::blobs::BlobHost::new(
        blobs.clone(),
        blobs,
        dir.path().join("staging"),
        std::sync::Arc::new(crate::blobs::FixedStore::new(
            "local",
            std::sync::Arc::new(vti_common::blob_store::local::LocalDirStore::new(
                dir.path().join("files"),
            )),
        )),
        crate::blobs::HostLimits::default(),
    )
}

/// A room holding two records at one version can be indexed again: read, written, curated
/// and pruned.
#[tokio::test]
async fn a_room_with_two_records_at_one_version_opens() {
    let (_d, rooms, records) = open().await;
    let id = "did:web:example.com:shared";
    sharing_a_version(&rooms, &records, id).await;

    reindex_room(&records, id).await.unwrap();
    assert_eq!(listed(&records, id, None).await, at(&[("z", 1), ("b", 2)]));
    assert_eq!(tree_head(&records, id).await.unwrap().record_count, 3);

    reindex_room(&records, id).await.unwrap();
    put_record(&rooms, &records, id, record("c", "x"), None, 3)
        .await
        .unwrap();
    reindex_room(&records, id).await.unwrap();
    let pin = Curation {
        status: None,
        pinned: Some(true),
        expected_version: None,
    };
    curate_record(&rooms, &records, id, "z", pin, 4)
        .await
        .unwrap();
    reindex_room(&records, id).await.unwrap();
    remove_pruned(&rooms, &records, id, &["b".into()], 5)
        .await
        .unwrap();
    assert_matches_scan(&records, id).await;
}

/// Records that share a version each get one of their own, whether or not the index is
/// there; so does one left without its row after the other moved on. A second run finds
/// nothing.
#[tokio::test]
async fn records_that_share_a_version_are_given_their_own() {
    for (reindex, move_on) in [(true, false), (false, false), (false, true)] {
        let (d, rooms, records) = open().await;
        let files = files(&d, rooms.clone());
        let id = "did:web:example.com:shared";
        sharing_a_version(&rooms, &records, id).await;
        let (mut watermark, mut keys) = (2, vec!["a", "b"]);
        if move_on {
            put_record(&rooms, &records, id, record("b", "y"), None, 3)
                .await
                .unwrap();
            (watermark, keys) = (3, vec!["a"]);
        }
        if reindex {
            reindex_room(&records, id).await.unwrap();
        }
        let mut expected = Vec::new();
        for (key, to) in keys.iter().zip(watermark + 1..) {
            let before = get_record(&records, id, key).await.unwrap();
            expected.push(Record {
                version: to,
                ..before
            });
        }

        let out = repair_shared_versions(&rooms, &records, &files)
            .await
            .unwrap();
        assert!(out.failed.is_empty(), "{:?}", out.failed);
        let moved: Vec<_> = expected
            .iter()
            .map(|r| Reversioned {
                room_id: id.into(),
                key: r.key.clone(),
                from: 2,
                to: r.version,
            })
            .collect();
        assert_eq!(out.moved, moved);
        for expected in &expected {
            let after = get_record(&records, id, &expected.key).await.unwrap();
            assert_eq!(
                serde_json::to_value(&after).unwrap(),
                serde_json::to_value(expected).unwrap(),
                "only its version changed"
            );
        }
        let news: Vec<_> = expected
            .iter()
            .map(|r| (r.key.clone(), r.version))
            .collect();
        assert_eq!(
            listed(&records, id, Some(watermark)).await,
            news,
            "a member who had listed everything learns of them"
        );
        assert_eq!(listed(&records, id, None).await.len(), 3);
        assert_matches_scan(&records, id).await;
        assert_pages_match_scan(&records, id).await;
        assert_eq!(
            get_room(&rooms, id).await.unwrap().next_version,
            watermark + 1 + keys.len() as u64
        );
        assert_eq!(
            repair_shared_versions(&rooms, &records, &files)
                .await
                .unwrap(),
            SharedVersionRepair::default()
        );
    }
}

/// A member who listed the room between the two writes and since asks only for what is new
/// learns of the record written second, whichever of the two the index names.
#[tokio::test]
async fn a_member_who_asks_only_for_news_learns_of_both_records() {
    for reindex in [false, true] {
        for (first, second) in [("a", "b"), ("b", "a")] {
            let (d, rooms, records) = open().await;
            let files = files(&d, rooms.clone());
            let id = "did:web:example.com:shared";
            create_room(&rooms, &room(id)).await.unwrap();
            let one = put_record(&rooms, &records, id, record(first, "x"), None, 1)
                .await
                .unwrap();
            let mut two = record(second, "x");
            two.version = one.version;
            write_record(&records, id, None, &two).await.unwrap();
            if reindex {
                reindex_room(&records, id).await.unwrap();
            }
            repair_shared_versions(&rooms, &records, &files)
                .await
                .unwrap();
            let news = listed(&records, id, Some(one.version)).await;
            assert!(
                news.iter().any(|(k, _)| k == second),
                "{reindex} {first}: {news:?}"
            );
        }
    }
}

/// A write to one of two records at one version leaves the other in the listings.
#[tokio::test]
async fn a_write_leaves_the_other_record_at_its_version_listed() {
    for key in ["a", "b"] {
        let (_d, rooms, records) = open().await;
        let id = "did:web:example.com:shared";
        sharing_a_version(&rooms, &records, id).await;
        reindex_room(&records, id).await.unwrap();
        put_record(&rooms, &records, id, record(key, "new"), None, 3)
            .await
            .unwrap();
        let listed = listed(&records, id, None).await;
        // `b` holds the row. Once it has moved on, `a` waits for the next start.
        let expected = if key == "a" {
            at(&[("z", 1), ("b", 2), ("a", 3)])
        } else {
            at(&[("z", 1), ("b", 3)])
        };
        assert_eq!(listed, expected);
        remove_pruned(&rooms, &records, id, &[key.into()], 4)
            .await
            .unwrap();
        assert_eq!(tree_head(&records, id).await.unwrap().record_count, 2);
    }
}

/// A counter that is not above every record, left by a host that stopped after a write, is
/// moved there at start, also in an archived room; nothing else of the room changes.
#[tokio::test]
async fn a_counter_behind_the_records_is_moved_past_them() {
    for frozen_at in [None, Some(5)] {
        let (d, rooms, records) = open().await;
        let files = files(&d, rooms.clone());
        let id = "did:web:example.com:behind";
        let mut before = room(id);
        before.frozen_at = frozen_at;
        create_room(&rooms, &before).await.unwrap();
        let mut a = record("a", "x");
        a.version = 1;
        write_record(&records, id, None, &a).await.unwrap();
        for _ in 0..2 {
            let out = repair_shared_versions(&rooms, &records, &files)
                .await
                .unwrap();
            assert_eq!(out, SharedVersionRepair::default());
            before.next_version = 2;
            assert_eq!(
                serde_json::to_value(get_room(&rooms, id).await.unwrap()).unwrap(),
                serde_json::to_value(&before).unwrap()
            );
        }
        assert_eq!(listed(&records, id, None).await, at(&[("a", 1)]));
    }
}

/// The new version is above the room's last prune, which took a version no record holds,
/// and above a counter that is behind the records.
#[tokio::test]
async fn a_repaired_version_is_above_the_prune_mark_and_every_record() {
    let (d, rooms, records) = open().await;
    let files = files(&d, rooms.clone());
    let id = "did:web:example.com:shared";
    sharing_a_version(&rooms, &records, id).await;
    let mark = remove_pruned(&rooms, &records, id, &["z".into()], 3)
        .await
        .unwrap();
    let out = repair_shared_versions(&rooms, &records, &files)
        .await
        .unwrap();
    assert!(out.moved[0].to > mark.version);

    let behind = "did:web:example.com:behind";
    sharing_a_version(&rooms, &records, behind).await;
    let mut r = get_room(&rooms, behind).await.unwrap();
    r.next_version = 1;
    rooms.insert(room_key(behind), &r).await.unwrap();
    let out = repair_shared_versions(&rooms, &records, &files)
        .await
        .unwrap();
    let moved: Vec<_> = out.moved.iter().map(|m| (m.from, m.to)).collect();
    assert_eq!(moved, [(2, 3), (2, 4)]);
}

/// Stopped after the counter moved but before the records did, the repair is finished by
/// running it again.
#[tokio::test]
async fn an_interrupted_repair_is_finished_by_the_next_run() {
    let (d, rooms, records) = open().await;
    let files = files(&d, rooms.clone());
    let id = "did:web:example.com:shared";
    sharing_a_version(&rooms, &records, id).await;
    let mut c = record("c", "x");
    c.version = 2;
    write_record(&records, id, None, &c).await.unwrap();
    let mut r = get_room(&rooms, id).await.unwrap();
    r.next_version = 6;
    rooms.insert(room_key(id), &r).await.unwrap();

    let out = repair_shared_versions(&rooms, &records, &files)
        .await
        .unwrap();
    assert_eq!(out.moved.len(), 3);
    assert_eq!(
        listed(&records, id, None).await,
        at(&[("z", 1), ("a", 6), ("b", 7), ("c", 8)])
    );
    assert_matches_scan(&records, id).await;
}

/// Store `key`'s body as sealed, with or without the version it was sealed at.
async fn seal(records: &KeyspaceHandle, id: &str, key: &str, sealed_version: Option<u64>) {
    let mut r = get_record(records, id, key).await.unwrap();
    r.cleartext = None;
    r.sealed = Some("c2VhbGVk".into());
    r.nonce = Some("bm9uY2U".into());
    r.epoch = Some(1);
    r.sealed_version = sealed_version;
    records
        .insert(record_storage_key(id, key), &r)
        .await
        .unwrap();
}

/// A sealed body that does not say where it was sealed stays at its version and is listed
/// there once the other has moved; one that does say it is moved and keeps saying it.
#[tokio::test]
async fn a_body_of_unknown_sealing_version_is_not_moved() {
    for sealed_version in [None, Some(2)] {
        let (d, rooms, records) = open().await;
        let files = files(&d, rooms.clone());
        let id = "did:web:example.com:shared";
        sharing_a_version(&rooms, &records, id).await;
        seal(&records, id, "a", sealed_version).await;
        reindex_room(&records, id).await.unwrap();

        let out = repair_shared_versions(&rooms, &records, &files)
            .await
            .unwrap();
        assert_eq!(out.left, []);
        let after = get_record(&records, id, "a").await.unwrap();
        assert_eq!(after.sealed_version, sealed_version);
        let expected = if sealed_version.is_some() {
            at(&[("z", 1), ("a", 3), ("b", 4)])
        } else {
            at(&[("z", 1), ("a", 2), ("b", 3)])
        };
        assert_eq!(listed(&records, id, None).await, expected);
        assert_matches_scan(&records, id).await;
        assert_eq!(
            repair_shared_versions(&rooms, &records, &files)
                .await
                .unwrap(),
            SharedVersionRepair::default()
        );
    }
}

/// Of two such bodies at one version one stays listed and the other is reported at every
/// start, until it is written again. That lists both.
#[tokio::test]
async fn two_bodies_of_unknown_sealing_version_are_both_listed_after_a_write() {
    let (d, rooms, records) = open().await;
    let files = files(&d, rooms.clone());
    let id = "did:web:example.com:shared";
    sharing_a_version(&rooms, &records, id).await;
    seal(&records, id, "a", None).await;
    seal(&records, id, "b", None).await;
    reindex_room(&records, id).await.unwrap();
    for _ in 0..2 {
        let out = repair_shared_versions(&rooms, &records, &files)
            .await
            .unwrap();
        assert!(out.moved.is_empty());
        assert_eq!(out.left, [(id.to_string(), "a".to_string(), 2)]);
        assert_eq!(listed(&records, id, None).await, at(&[("z", 1), ("b", 2)]));
    }
    let pin = Curation {
        status: None,
        pinned: Some(true),
        expected_version: None,
    };
    curate_record(&rooms, &records, id, "a", pin, 9)
        .await
        .unwrap();
    assert_eq!(
        listed(&records, id, None).await,
        at(&[("z", 1), ("b", 2), ("a", 3)])
    );
    assert_eq!(
        repair_shared_versions(&rooms, &records, &files)
            .await
            .unwrap(),
        SharedVersionRepair::default()
    );
}

/// A mirror opens but keeps its versions: they are the primary's. The primary's own repair
/// reaches it as a record at a new version.
#[tokio::test]
async fn a_mirror_is_not_given_versions_of_its_own() {
    let (d, rooms, records) = open().await;
    let files = files(&d, rooms.clone());
    let id = "did:web:example.com:shared";
    sharing_a_version(&rooms, &records, id).await;
    let mut r = get_room(&rooms, id).await.unwrap();
    r.mirror_of = Some("https://primary.example.org".into());
    rooms.insert(room_key(id), &r).await.unwrap();
    reindex_room(&records, id).await.unwrap();

    assert_eq!(
        repair_shared_versions(&rooms, &records, &files)
            .await
            .unwrap(),
        SharedVersionRepair::default()
    );
    assert_eq!(listed(&records, id, None).await, at(&[("z", 1), ("b", 2)]));

    let mut a = get_record(&records, id, "a").await.unwrap();
    a.version = 3;
    store_mirrored_record(&rooms, &records, id, a, 10)
        .await
        .unwrap();
    assert_eq!(
        listed(&records, id, None).await,
        at(&[("z", 1), ("b", 2), ("a", 3)])
    );
    let mut b = get_record(&records, id, "b").await.unwrap();
    b.version = 4;
    store_mirrored_record(&rooms, &records, id, b, 11)
        .await
        .unwrap();
    assert_eq!(
        listed(&records, id, None).await,
        at(&[("z", 1), ("a", 3), ("b", 4)])
    );
    assert_matches_scan(&records, id).await;
}

/// An archived room opens, and nothing in it changes until it is unarchived.
#[tokio::test]
async fn an_archived_room_is_repaired_once_it_is_unarchived() {
    let (d, rooms, records) = open().await;
    let files = files(&d, rooms.clone());
    let id = "did:web:example.com:shared";
    sharing_a_version(&rooms, &records, id).await;
    let mut r = get_room(&rooms, id).await.unwrap();
    for (frozen_at, moved) in [(Some(5), 0), (None, 2)] {
        r.frozen_at = frozen_at;
        rooms.insert(room_key(id), &r).await.unwrap();
        reindex_room(&records, id).await.unwrap();
        let out = repair_shared_versions(&rooms, &records, &files)
            .await
            .unwrap();
        assert_eq!(out.moved.len(), moved);
        let room = get_room(&rooms, id).await.unwrap();
        assert_eq!(room.updated_at, r.updated_at, "not an act of a member");
    }
}

/// Unarchiving one room repairs that one, not another; a room not held here is no failure.
#[tokio::test]
async fn one_room_is_repaired_when_it_is_unarchived() {
    let (d, rooms, records) = open().await;
    let files = files(&d, rooms.clone());
    let (id, other) = ("did:web:example.com:shared", "did:web:example.com:other");
    for id in [id, other] {
        sharing_a_version(&rooms, &records, id).await;
    }
    set_frozen(&rooms, id, Some(5)).await.unwrap();
    let archived = repair_shared_versions_in(&rooms, &records, &files, id).await;
    assert_eq!(archived, SharedVersionRepair::default());
    set_frozen(&rooms, id, None).await.unwrap();
    let out = repair_shared_versions_in(&rooms, &records, &files, id).await;
    assert_eq!(out.moved.len(), 2);
    assert!(out.moved.iter().all(|m| m.room_id == id));
    assert_eq!(listed(&records, id, Some(2)).await.len(), 2);
    let unknown = repair_shared_versions_in(&rooms, &records, &files, "did:web:none").await;
    assert_eq!(unknown, SharedVersionRepair::default());
}

/// One room that cannot be read does not keep the others from being repaired.
#[tokio::test]
async fn a_room_that_cannot_be_read_does_not_stop_the_repair() {
    let (d, rooms, records) = open().await;
    let files = files(&d, rooms.clone());
    let id = "did:web:example.com:shared";
    sharing_a_version(&rooms, &records, id).await;
    rooms
        .insert_raw(room_key("did:web:a"), b"{}".to_vec())
        .await
        .unwrap();
    let out = repair_shared_versions(&rooms, &records, &files)
        .await
        .unwrap();
    assert_eq!((out.moved.len(), out.failed.len()), (2, 1));
}
