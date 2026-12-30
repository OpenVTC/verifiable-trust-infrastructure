//! `vta room-floors`, driven as an operator drives it: the real `vta` binary, a real config
//! file and a real store on disk.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use vta_service::operations::room_groups::{self, Member};
use vti_common::config::StoreConfig;
use vti_common::store::Store;
use vti_rooms::mls::{IdentitySnapshot, RoomGroup};
use vti_rooms::sealed::SealedRoom;

const SEED: [u8; 64] = [0x42; 64];
const ROOM: &str = "did:webvh:QmRoom:rooms.example:northwind";
const ALICE: &str = "did:key:zAlice";
const FAY: &str = "did:key:zFay";
const GUS: &str = "did:key:zGus";
const HAL: &str = "did:key:zHal";
const IDA: &str = "did:key:zIda";

fn write_config(dir: &Path) -> PathBuf {
    let data_dir = dir.join("data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let path = dir.join("config.toml");
    let seed: String = SEED.iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(
        &path,
        format!(
            "vta_did = \"did:key:z6MkfMo6gxqdBhaHMNnmfhgZFBjpCDTkmJMJLoypsBZS9PwD\"\n[store]\n\
             data_dir = \"{}\"\n[auth]\njwt_signing_key = \
             \"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\"\n[secrets]\nseed = \"{seed}\"\n",
            data_dir.display()
        ),
    )
    .unwrap();
    path
}

fn vta(config: &Path, args: &[&str]) -> (bool, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_vta"))
        .arg("--config")
        .arg(config)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("run vta");
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    (out.status.success(), text)
}

fn open(dir: &Path) -> Store {
    let store = Store::open(&StoreConfig {
        data_dir: dir.join("data"),
    })
    .expect("open store")
    .with_layouts(vta_service::keyspaces::layouts::LAYOUTS);
    let key = *vta_service::hardened_bootstrap::derive_storage_key(&SEED, "vta-storage-v1");
    store.seal(key, &[vta_keyspaces::BOOTSTRAP]).expect("seal");
    store
}

/// `(outcome, resource, detail)` of every repair in the audit log.
async fn repairs(dir: &Path) -> Vec<(String, String, String)> {
    let ks = open(dir).keyspace(vta_keyspaces::AUDIT).unwrap();
    let mut rows = Vec::new();
    for (_, value) in ks.prefix_iter_raw("log:").await.unwrap() {
        let Ok(env) = serde_json::from_slice::<vta_audit::VtaAuditEnvelope>(&value) else {
            continue;
        };
        let vta_audit::VtaAuditEvent::VtaOperation(op) = env.event else {
            continue;
        };
        if op.action == "rooms.keys.floorRepaired" {
            rows.push((
                op.outcome,
                op.resource.or(env.target_did_plain).unwrap_or_default(),
                op.detail.unwrap_or_default(),
            ));
        }
    }
    rows.sort();
    rows
}

#[tokio::test]
async fn an_operator_finds_and_repairs_a_floor_that_keeps_a_member_from_reading() {
    let dir = tempfile::tempdir().unwrap();
    let config = write_config(dir.path());
    // The binary formats the store.
    let (ok, out) = vta(&config, &["contexts", "create", "--id", "rooms"]);
    assert!(ok, "{out}");
    let (alice, fay, gus, hal, ida) = (
        Member::new(ROOM, ALICE).unwrap(),
        Member::new(ROOM, FAY).unwrap(),
        Member::new(ROOM, GUS).unwrap(),
        Member::new(ROOM, HAL).unwrap(),
        Member::new(ROOM, IDA).unwrap(),
    );
    let (ok, out) = vta(&config, &["room-floors", "list"]);
    assert!(ok && out.contains("No member's epoch floor"), "{out}");
    {
        let store = open(dir.path());
        let groups = store.keyspace(vta_keyspaces::ROOM_GROUPS).unwrap();
        for (member, floor) in [
            (&alice, u32::MAX),
            (&fay, 3),
            (&gus, 8),
            (&hal, 7),
            (&ida, u32::MAX),
        ] {
            let mut room = SealedRoom::new(ROOM, RoomGroup::create(member.persona()).unwrap());
            for joiner in ["did:key:zBob", "did:key:zCarol"] {
                let (_s, kp) = IdentitySnapshot::mint(joiner).unwrap();
                room.add_member(&kp).unwrap();
            }
            let record = room_groups::RoomGroupRecord {
                snapshot: room.group().snapshot().unwrap(),
                member_did: member.persona().into(),
                links: room.links(),
                updated_at: 0,
            };
            let key = format!("room-group/{}/{}", member.room_id(), member.persona());
            groups.insert(key, &record).await.unwrap();
            room_groups::apply_epoch_floor(&groups, member, floor, 1)
                .await
                .unwrap();
        }
        // Gus and Ida were removed at epoch 4, and the room went on.
        let removal = serde_json::json!({ "epoch": 4, "removedAt": 1 });
        for gone in [GUS, IDA] {
            let key = format!("room-removed/{ROOM}/{gone}");
            groups.insert(key, &removal).await.unwrap();
        }
        store.persist().await.unwrap();
    }

    let (ok, out) = vta(&config, &["room-floors", "list"]);
    assert!(ok && out.contains(ALICE) && !out.contains(FAY), "{out}");
    // What is said of each member, from its own block.
    let of = |member: &str| {
        let block = out.split("room:    ").find(|b| b.contains(member));
        block
            .unwrap_or_else(|| panic!("{member}: {out}"))
            .to_owned()
    };
    let catch_up =
        format!("pnm rooms keys commit --room {ROOM} --host <host URL> --host-did <host DID>\n");
    assert!(of(HAL).contains(&catch_up), "{out}");
    assert!(!of(HAL).contains("No room reaches"), "{out}");
    // No room is at 4294967295: nothing to catch up with, and no administrator's decision.
    assert!(!of(ALICE).contains("rooms keys commit"), "{out}");
    assert!(of(ALICE).contains("ask the room's administrator before"));
    assert!(of(GUS).contains("removed: at epoch 4; the floor may be the room administrator's"));
    assert!(of(IDA).contains("removed: at epoch 4; no room reaches"));

    let repair = |member: &'static str, more: &[&'static str]| {
        let mut args = vec!["room-floors", "repair", "--room", ROOM, "--member", member];
        args.extend(more);
        vta(&config, &args)
    };
    // A reason, a yes, and a floor that is wrong for certain.
    assert!(!repair(ALICE, &["--yes"]).0);
    assert!(!repair(ALICE, &["--yes", "--reason", " "]).0);
    let (ok, out) = repair(ALICE, &["--reason", "client bug"]);
    assert!(
        !ok && out.contains("Warning") && out.contains("--yes"),
        "{out}"
    );
    assert!(out.contains("ask the room's administrator first"), "{out}");
    assert!(!out.contains("administrator's own"), "{out}");
    let (_, out) = repair(HAL, &["--reason", "client bug"]);
    assert!(out.contains("administrator's own"), "{out}");
    let (ok, out) = repair(FAY, &["--yes", "--reason", "client bug"]);
    assert!(!ok && out.contains("not undone here"), "{out}");
    let (ok, out) = repair(GUS, &["--yes", "--reason", "client bug"]);
    assert!(!ok && out.contains("was removed from the room"), "{out}");
    assert!(out.contains("administrator's decision"), "{out}");
    let (ok, out) = repair(IDA, &["--yes", "--reason", "client bug"]);
    assert!(!ok && out.contains("was removed from the room"), "{out}");
    assert!(!out.contains("administrator's decision"), "{out}");
    let (ok, out) = repair(ALICE, &["--yes", "--to", "3", "--reason", "client bug"]);
    assert!(!ok && out.contains("not below epoch 3"), "{out}");
    assert!(repairs(dir.path()).await.is_empty());

    // While the VTA has its store open, neither command does anything.
    {
        let running = open(dir.path());
        assert!(!vta(&config, &["room-floors", "list"]).0);
        let (ok, out) = repair(ALICE, &["--yes", "--reason", "client bug"]);
        assert!(!ok && !out.contains("Done"), "{out}");
        let groups = running.keyspace(vta_keyspaces::ROOM_GROUPS).unwrap();
        let floor = room_groups::epoch_floor(&groups, &alice).await.unwrap();
        assert_eq!(floor, u32::MAX);
    }
    assert!(repairs(dir.path()).await.is_empty());

    // A sealed VTA lists, and repairs nothing.
    {
        let store = open(dir.path());
        let acl = store.keyspace(vta_keyspaces::ACL).unwrap();
        vta_service::seal::seal(&acl, "did:key:zAdmin")
            .await
            .unwrap();
        store.persist().await.unwrap();
    }
    let (ok, out) = vta(&config, &["room-floors", "list"]);
    assert!(ok && out.contains(ALICE), "{out}");
    let (ok, out) = repair(ALICE, &["--yes", "--reason", "client bug"]);
    assert!(!ok && out.contains("sealed"), "{out}");
    assert!(repairs(dir.path()).await.is_empty());
    {
        let store = open(dir.path());
        let acl = store.keyspace(vta_keyspaces::ACL).unwrap();
        acl.remove("vta:sealed").await.unwrap();
        store.persist().await.unwrap();
    }

    let (ok, out) = repair(ALICE, &["--yes", "--reason", "client bug"]);
    assert!(ok, "{out}");
    assert!(out.contains("Warning") && out.contains("backfill"), "{out}");
    let rows = repairs(dir.path()).await;
    let outcomes: Vec<_> = rows.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(outcomes, ["pending", "success"]);
    for (_, resource, detail) in &rows {
        assert_eq!(resource, ROOM);
        assert_eq!(
            detail,
            "member=did:key:zAlice; floor=4294967295; to=0; groupEpoch=3; reason=client bug"
        );
    }
    let groups = open(dir.path())
        .keyspace(vta_keyspaces::ROOM_GROUPS)
        .unwrap();
    assert_eq!(room_groups::epoch_floor(&groups, &alice).await.unwrap(), 0);
    assert_eq!(room_groups::epoch_floor(&groups, &fay).await.unwrap(), 3);
    assert_eq!(room_groups::epoch_floor(&groups, &gus).await.unwrap(), 8);
    room_groups::file_key(&groups, &alice, &[7; 32], Some(3))
        .await
        .expect("the member reads the current epoch");
}
