//! A member behind its room catches up from a community's own host, with the command
//! `vta room-floors list` prints: `pnm rooms keys commit --room … --host … --host-did …`.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::json;
use vta_cli_common::commands::rooms::RoomTarget;
use vta_cli_common::commands::rooms_custody::cmd_rooms_keys_commit_from_host;
use vta_sdk::client::VtaClient;
use vta_test_support::{MockVta, seed_holder_key, seed_room_membership};
use vti_rooms::Visibility;
use vti_rooms::mls::{IdentitySnapshot, RoomGroup};
use vti_rooms_dtg::test_support::{Party, RoomFixture};

use vtc_service::credentials::LocalSigner;
use vtc_service::test_support::{MockVtc, TestVtc};

async fn epoch_at_the_vta(client: &VtaClient, room: &str) -> u64 {
    let held = client.room_list(false).await.unwrap();
    let mut rooms = held.rooms.iter();
    let found = rooms.find(|r| r.room_id.as_str() == room);
    found.expect("the room").epoch.get()
}

#[tokio::test]
async fn a_member_behind_its_room_catches_up_from_a_vtc_named_by_its_did() {
    let vta = MockVta::start_provisionable().await;
    let client = vta.signing_client(0x61, "admin", Vec::new()).await;
    let state = &vta.ctx.state;
    let member = seed_holder_key(state, "m/44'/0'/7'/0'/3'", None).await;
    let room = Party::new();
    seed_room_membership(state, &room.did, &room.secret, &member, &["read", "write"]).await;

    // The member joins at epoch 2; the owner's next commit, to epoch 3, passes it by.
    let mut owner = RoomGroup::create("did:key:zOwner").unwrap();
    let (identity, package) = IdentitySnapshot::mint(&member).unwrap();
    let welcome = owner.add_member_from_bytes(&package).unwrap().welcome;
    let group = RoomGroup::join_from_identity(&identity, &welcome.unwrap()).unwrap();
    let record = json!({
        "snapshot": group.snapshot().unwrap(), "memberDid": member, "updatedAt": 0,
    });
    let key = format!("room-group/{}/{member}", room.did);
    state.room_groups_ks.insert(key, &record).await.unwrap();
    let (_, package) = IdentitySnapshot::mint("did:key:zCarol").unwrap();
    let commit = owner.add_member_from_bytes(&package).unwrap().commit;

    // A community under a `did:key`, so its signed answers verify without a network.
    let community = Party::new();
    let signer = LocalSigner::new(community.did.clone(), community.secret.clone());
    let vtc = TestVtc::builder()
        .vtc_did(community.did.clone())
        .with_credential_signer(std::sync::Arc::new(signer))
        .build()
        .await;
    let vtc = MockVtc::start_with(vtc).await;
    let host = &vtc.vtc.state;
    let mut hosted = RoomFixture::new(Visibility::Attributed).await.room;
    hosted.room_id = room.did.clone();
    hosted.owner_did = "did:key:zOwner".into();
    hosted.epoch = 3;
    vti_rooms::storage::create_room(&host.rooms_ks, &hosted)
        .await
        .unwrap();
    host.room_storage.assign_new_room(&room.did).await.unwrap();
    let commit = URL_SAFE_NO_PAD.encode(commit);
    vti_rooms::storage::put_commit(&host.room_epoch_links_ks, &room.did, 3, &commit)
        .await
        .unwrap();

    let url = format!("{}/v1", vtc.base_url());
    let catch_up = |host_did| {
        let (client, url, room) = (&client, &url, &room.did);
        async move {
            let target = RoomTarget {
                host_url: url,
                host_did,
                room_id: room,
            };
            cmd_rooms_keys_commit_from_host(client, target)
                .await
                .map_err(|e| e.to_string())
        }
    };
    // Without the host's DID the request is for another recipient, and is refused.
    let refused = catch_up(None).await.unwrap_err();
    assert!(refused.contains("HTTP 422"), "{refused}");
    assert_eq!(epoch_at_the_vta(&client, &room.did).await, 2);

    catch_up(Some(community.did.as_str())).await.unwrap();
    assert_eq!(epoch_at_the_vta(&client, &room.did).await, 3);
    vtc.shutdown().await;
}
