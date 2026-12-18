// `rooms/owner/retire/0.1` (VTI-VTA-021, VTI-KEY-064) against the stub room host: a room
// whose identifier is a serverless `did:webvh` this VTA minted and holds the keys of, owned
// by a persona holding the room's `admin` grant.

use super::*;
use crate::operations::room_retirement;

/// An owner's VTA holding a `did:webvh` room.
struct Retiring {
    state: AppState,
    _dir: tempfile::TempDir,
    member: String,
    room: String,
    room_key: String,
    host: StubHost,
}

/// A room minted as a serverless `did:webvh` in context `rooms` with `pre_rotation` keys
/// committed, and — when `admin` — the owner persona's `admin` grant and membership in the
/// vault.
async fn retiring(pre_rotation: u32, admin: bool) -> Retiring {
    let (mut state, dir) = crate::test_support::build_signing_test_app_state().await;
    let member = crate::test_support::seed_holder_key(&state, OWNER_KEY_PATH, None).await;
    crate::contexts::create_context(&state.contexts_ks, "rooms", "Rooms")
        .await
        .expect("create context");

    let vta_did = state.config.read().await.vta_did.clone().unwrap();
    let (host, host_doc) = start_host(vta_did).await;
    let mut resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
        affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
    )
    .await
    .unwrap();
    resolver
        .add_did_document(&host.did, serde_json::from_value(host_doc).unwrap())
        .await;

    let created = {
        let config = state.config.read().await.clone();
        let deps =
            crate::operations::did_webvh::CreateDidWebvhDeps::from_app_state(&state, &config, &resolver);
        crate::operations::did_webvh::create_did_webvh(
            &deps,
            &crate::test_support::super_admin_claims(),
            crate::operations::did_webvh::CreateDidWebvhParams {
                context_id: "rooms".into(),
                server_id: None,
                url: Some("https://example.com/rooms/northwind/did.jsonl".into()),
                path_mode: vta_sdk::protocols::did_management::create::WebvhPathMode::default(),
                domain: None,
                label: Some("room".into()),
                portable: false,
                add_mediator_service: false,
                add_tsp_service: Some(false),
                additional_services: None,
                pre_rotation_count: pre_rotation,
                did_document: None,
                did_log: None,
                set_primary: false,
                pre_derived: None,
                signing_key_id: None,
                ka_key_id: None,
                template: None,
                template_context: None,
                template_vars: Default::default(),
                is_vta_identity: false,
                did_method: None,
                scid_also_known_as: None,
            },
            "test",
        )
        .await
        .expect("mint the room's did:webvh")
    };
    state.did_resolver = Some(resolver);
    let room = created.did.clone();

    if admin {
        let issuer = vti_rooms_dtg::test_support::Party::new();
        let now = crate::clock::now();
        let mut vac = DTGCredential::new_vac(
            room.clone(),
            dtg_credentials::IssuerScope::Public,
            member.clone(),
            room.clone(),
            vec!["read".into(), "write".into(), "admin".into()],
            now - std::time::Duration::from_mins(1),
            now + crate::clock::days(30),
        )
        .unwrap()
        .with_id("urn:uuid:vac-owner");
        vac.sign(&issuer.secret, None).await.unwrap();
        let mut vmc = DTGCredential::new_vmc(
            room.clone(),
            dtg_credentials::IssuerScope::Public,
            member.clone(),
            now - std::time::Duration::from_mins(1),
            Some(now + crate::clock::days(30)),
            false,
        );
        vmc.sign(&issuer.secret, None).await.unwrap();
        vault(&state, AUTHORITY_TYPE, &room, &vac).await;
        vault(&state, MEMBERSHIP_TYPE, &room, &vmc).await;
    }

    Retiring {
        state,
        _dir: dir,
        member,
        room,
        room_key: created.signing_key_id,
        host,
    }
}

async fn retire_with(r: &Retiring, key: &str) -> Value {
    body(
        crate::trust_tasks::room_owner_retire::handle_retire(
            &r.state,
            &crate::test_support::super_admin_claims(),
            request(
                vta_sdk::trust_tasks::TASK_ROOMS_OWNER_RETIRE_0_1,
                serde_json::json!({
                    "roomId": r.room, "signingKeyId": key, "hosts": [r.host.did],
                    "reason": "the deal closed",
                }),
            ),
        )
        .await,
    )
}

async fn retire(r: &Retiring) -> Value {
    retire_with(r, &r.room_key).await
}

/// The last line of the room's log as this VTA keeps it.
async fn log_head(r: &Retiring) -> Value {
    let log = crate::webvh_store::get_did_log(&r.state.webvh_ks, &r.room)
        .await
        .unwrap()
        .unwrap();
    serde_json::from_str(log.lines().rfind(|l| !l.trim().is_empty()).unwrap()).unwrap()
}

async fn record(r: &Retiring) -> Option<room_retirement::Retirement> {
    room_retirement::get(&r.state.room_groups_ks, &r.room)
        .await
        .unwrap()
}

/// VTI-VTA-021, VTI-KEY-064, `rooms/owner/retire/0.1` items 3 – 9: the final list withdraws
/// the room and is in force at the host, the log ends in a deactivation (pre-rotation ended
/// first), the group state is forgotten, and the room's keys are gone for good.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_retires_the_room_end_to_end() {
    let r = retiring(1, true).await;
    // Group state the retirement must forget.
    let created = body(
        handle_create(
            &r.state,
            &crate::test_support::super_admin_claims(),
            request(
                vta_sdk::trust_tasks::TASK_ROOMS_OWNER_GROUP_CREATE_0_1,
                serde_json::json!({
                    "roomId": r.room, "signingKeyId": r.room_key, "member": r.member,
                }),
            ),
        )
        .await,
    );
    assert!(created["type"].as_str().unwrap().ends_with("#response"), "{created}");
    assert!(
        !crate::operations::room_groups::holders(&r.state.room_groups_ks, &r.room)
            .await
            .unwrap()
            .is_empty()
    );
    let scid_record = crate::webvh_store::get_did(&r.state.webvh_ks, &r.room)
        .await
        .unwrap()
        .unwrap();

    let out = retire(&r).await;
    assert!(out["type"].as_str().unwrap().ends_with("#response"), "{out}");
    let p = &out["payload"];
    assert_eq!(p["roomId"], r.room);
    // Item 4: one `room` withdrawal on the final list.
    let entries = p["list"]["entries"].as_array().unwrap();
    assert!(
        entries.iter().any(|e| e["kind"] == "room" && e.get("until").is_none()),
        "{p}"
    );
    // Item 5: delivered and in force at the host.
    assert_eq!(p["deliveries"][0]["host"], r.host.did);
    assert_eq!(p["deliveries"][0]["outcome"], "accepted", "{p}");
    assert_eq!(p["deliveries"][0]["head"], p["head"]);
    let at_host = r.host.state.lock().unwrap().lists.last().cloned().unwrap();
    assert_eq!(at_host, p["list"]);
    // Item 6: the log is deactivated, with pre-rotation ended before it.
    let head = log_head(&r).await;
    assert_eq!(head["parameters"]["deactivated"], true, "{head}");
    assert_eq!(p["deactivation"]["method"], "webvh");
    let entry: Value =
        serde_json::from_str(p["deactivation"]["logEntry"].as_str().unwrap()).unwrap();
    assert_eq!(entry, head);
    // Pre-rotation was on: the teardown entry, then the deactivation.
    assert!(head["versionId"].as_str().unwrap().starts_with("3-"), "{head}");
    // The identifier's record and log stay: withdrawing them is an administrator's act.
    assert!(
        crate::webvh_store::get_did(&r.state.webvh_ks, &r.room)
            .await
            .unwrap()
            .is_some()
    );
    // Item 7: the group state is forgotten.
    assert!(
        crate::operations::room_groups::holders(&r.state.room_groups_ks, &r.room)
            .await
            .unwrap()
            .is_empty()
    );
    // Item 8: the room key's record is gone, no handle of the log is live, and the key's
    // derivation path is refused.
    assert!(
        r.state
            .keys_ks
            .get_raw(crate::keys::store_key(&r.room_key))
            .await
            .unwrap()
            .is_none()
    );
    let live = r
        .state
        .keys_ks
        .prefix_keys(format!("webvh:{}:", scid_record.scid).into_bytes())
        .await
        .unwrap();
    assert!(live.is_empty(), "a handle of the retired log is still live");
    let handles =
        crate::operations::did_webvh::webvh_keys::all_handles(&r.state.keys_ks, &scid_record.scid)
            .await
            .unwrap();
    assert!(!handles.is_empty());
    for h in &handles {
        let refused = crate::operations::key_custody::refuse_retired_path(
            &r.state.keys_ks,
            &crate::test_support::super_admin_claims(),
            &h.derivation_path,
            None,
            &r.state.audit_sink,
            "test",
        )
        .await;
        assert!(refused.is_err(), "the path of `{}` is not retired", h.label);
    }
    let rec = record(&r).await.unwrap();
    assert!(rec.complete());
}

/// *Repeats*: the same `retiredAt`, list, head and deactivation; nothing signed again; the
/// kept list delivered to the request's hosts once more.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_a_repeat_answers_from_the_record() {
    let r = retiring(0, true).await;
    let first = retire(&r).await;
    assert!(first["type"].as_str().unwrap().ends_with("#response"), "{first}");
    let log_before = crate::webvh_store::get_did_log(&r.state.webvh_ks, &r.room)
        .await
        .unwrap();
    let delivered_before = r.host.state.lock().unwrap().lists.len();

    let again = retire(&r).await;
    assert!(again["type"].as_str().unwrap().ends_with("#response"), "{again}");
    for field in ["roomId", "retiredAt", "list", "head", "deactivation"] {
        assert_eq!(first["payload"][field], again["payload"][field], "{field}");
    }
    assert_eq!(
        crate::webvh_store::get_did_log(&r.state.webvh_ks, &r.room)
            .await
            .unwrap(),
        log_before,
        "a repeat appended to the log"
    );
    assert_eq!(again["payload"]["deliveries"][0]["outcome"], "accepted");
    assert_eq!(
        r.host.state.lock().unwrap().lists.len(),
        delivered_before + 1,
        "the kept list was not delivered again"
    );
}

/// Item 6, serverless: the deactivating entry is returned to publish, unpublished.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_key_064_a_serverless_room_returns_its_entry() {
    let r = retiring(0, true).await;
    let out = retire(&r).await;
    let d = &out["payload"]["deactivation"];
    assert_eq!(d["serverless"], true, "{out}");
    assert_eq!(d["published"], false);
    let entry: Value = serde_json::from_str(d["logEntry"].as_str().unwrap()).unwrap();
    assert_eq!(entry["parameters"]["deactivated"], true, "{entry}");
    assert_eq!(entry["state"]["id"], r.room);
    // Nothing for the retry owner to publish.
    assert!(
        room_retirement::unpublished(&r.state.room_groups_ks)
            .await
            .unwrap()
            .is_empty()
    );
}

/// Item 2: `noSigningKey` before anything is signed or recorded.
#[tokio::test]
async fn rooms_owner_retire_0_1_refuses_a_key_it_will_not_name() {
    let r = retiring(0, true).await;
    let out = retire_with(&r, "no-such-key").await;
    assert_eq!(
        out["payload"]["code"], "rooms/owner/retire:noSigningKey",
        "{out}"
    );
    assert!(record(&r).await.is_none());
    assert_ne!(log_head(&r).await["parameters"]["deactivated"], true);
    assert!(r.host.state.lock().unwrap().lists.is_empty());
}

/// Item 2, VTI-VTA-021: a caller for whom this VTA holds no `admin` grant of the room is not
/// its owner, whatever authority it holds over identifiers — `noAuthority`, nothing signed.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_refuses_a_caller_who_is_not_the_owner() {
    let r = retiring(0, false).await;
    let out = retire(&r).await;
    assert_eq!(
        out["payload"]["code"], "rooms/owner/retire:noAuthority",
        "{out}"
    );
    assert!(record(&r).await.is_none());
    assert_ne!(log_head(&r).await["parameters"]["deactivated"], true);
    assert!(
        r.state
            .keys_ks
            .get_raw(crate::keys::store_key(&r.room_key))
            .await
            .unwrap()
            .is_some()
    );
}

/// Item 3: from the retirement on, every other owner act for the room is refused as a request
/// naming a key this VTA does not hold.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_refuses_every_other_owner_act_afterwards() {
    let r = retiring(0, true).await;
    let out = retire(&r).await;
    assert!(out["type"].as_str().unwrap().ends_with("#response"), "{out}");

    let revoked = body(
        crate::trust_tasks::room_owner_revoke::handle_revoke(
            &r.state,
            &crate::test_support::super_admin_claims(),
            request(
                vta_sdk::trust_tasks::TASK_ROOMS_OWNER_REVOKE_0_2,
                serde_json::json!({
                    "roomId": r.room, "signingKeyId": r.room_key, "hosts": [r.host.did],
                }),
            ),
        )
        .await,
    );
    assert_eq!(
        revoked["payload"]["code"], "rooms/owner/revoke:noSigningKey",
        "{revoked}"
    );
    let created = body(
        handle_create(
            &r.state,
            &crate::test_support::super_admin_claims(),
            request(
                vta_sdk::trust_tasks::TASK_ROOMS_OWNER_GROUP_CREATE_0_1,
                serde_json::json!({
                    "roomId": r.room, "signingKeyId": r.room_key, "member": r.member,
                }),
            ),
        )
        .await,
    );
    assert!(
        !created["type"].as_str().unwrap().ends_with("#response"),
        "group/create ran for a retired room: {created}"
    );
}

/// Item 3 holds from the moment the retirement is recorded, before anything is signed: a
/// retirement cut off there still refuses every other act, and a repeat resumes it.
#[tokio::test]
async fn rooms_owner_retire_0_1_a_recorded_retirement_refuses_and_resumes() {
    let r = retiring(0, true).await;
    let key = crate::operations::keys::require_key_nameable(
        &r.state.keys_ks,
        &r.state.acl_ks,
        &crate::test_support::super_admin_claims(),
        &r.room_key,
    )
    .await
    .unwrap();
    room_retirement::keep(
        &r.state.room_groups_ks,
        &room_retirement::Retirement {
            room_id: r.room.clone(),
            retired_at: vta_sdk::tt_time::now_rfc3339_secs(),
            signing_key_id: r.room_key.clone(),
            signing_key_record: key.key_id.clone(),
            key_context: key.context_id.clone(),
            persona: r.member.clone(),
            list: None,
            deactivation: None,
            keys_retired: false,
        },
    )
    .await
    .unwrap();
    let revoked = body(
        crate::trust_tasks::room_owner_revoke::handle_revoke(
            &r.state,
            &crate::test_support::super_admin_claims(),
            request(
                vta_sdk::trust_tasks::TASK_ROOMS_OWNER_REVOKE_0_2,
                serde_json::json!({
                    "roomId": r.room, "signingKeyId": r.room_key, "hosts": [r.host.did],
                }),
            ),
        )
        .await,
    );
    assert_eq!(revoked["payload"]["code"], "rooms/owner/revoke:noSigningKey");

    let out = retire(&r).await;
    assert!(out["type"].as_str().unwrap().ends_with("#response"), "{out}");
    assert!(record(&r).await.unwrap().complete());
    assert_eq!(log_head(&r).await["parameters"]["deactivated"], true);
}

/// Item 2, VTI-KEY-064: a room whose identifier this VTA cannot deactivate — here a `did:key`,
/// which has no log — is `notDeactivatable`, refused before anything is signed or recorded.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_key_064_refuses_a_room_it_cannot_deactivate() {
    let o = owner().await;
    let out = body(
        crate::trust_tasks::room_owner_retire::handle_retire(
            &o.state,
            &crate::test_support::super_admin_claims(),
            request(
                vta_sdk::trust_tasks::TASK_ROOMS_OWNER_RETIRE_0_1,
                serde_json::json!({
                    "roomId": o.room.did, "signingKeyId": o.room_key, "hosts": [o.host.did],
                }),
            ),
        )
        .await,
    );
    assert_eq!(
        out["payload"]["code"], "rooms/owner/retire:notDeactivatable",
        "{out}"
    );
    assert!(
        room_retirement::get(&o.state.room_groups_ks, &o.room.did)
            .await
            .unwrap()
            .is_none()
    );
    assert!(held_list(&o).await.is_none());
    assert!(o.host.state.lock().unwrap().lists.is_empty());
}
