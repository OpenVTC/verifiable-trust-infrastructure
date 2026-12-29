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
    retiring_with(pre_rotation, admin, false).await
}

/// [`retiring`], the owner's key in the room's context, or in none.
async fn retiring_with(pre_rotation: u32, admin: bool, owner_in_context: bool) -> Retiring {
    let (mut state, dir) = crate::test_support::build_signing_test_app_state().await;
    let context = crate::contexts::create_context(&state.contexts_ks, "rooms", "Rooms")
        .await
        .expect("create context");
    let member = if owner_in_context {
        let path = format!("{}/900'", context.base_path);
        crate::test_support::seed_holder_key(&state, &path, Some("rooms")).await
    } else {
        crate::test_support::seed_holder_key(&state, OWNER_KEY_PATH, None).await
    };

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

    let created = mint(&state, &resolver, "northwind", pre_rotation, Some("room")).await;
    state.did_resolver = Some(resolver);
    let room = created.did.clone();

    if admin {
        grant(&state, &room, &member).await;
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

/// A serverless `did:webvh` of this VTA in context `rooms`, a data room with the `room`
/// template and a plain DID with none.
async fn mint(
    state: &AppState,
    resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
    path: &str,
    pre_rotation: u32,
    template: Option<&str>,
) -> vta_sdk::protocols::did_management::create::CreateDidWebvhResultBody {
    let template_vars = match template {
        None => Default::default(),
        Some(_) => serde_json::from_value(serde_json::json!({
            "WEBVH_SERVER": "https://example.com",
            "MEDIATOR_DID": "did:web:mediator.example.com",
        }))
        .unwrap(),
    };
    let config = state.config.read().await.clone();
    let deps =
        crate::operations::did_webvh::CreateDidWebvhDeps::from_app_state(state, &config, resolver);
    crate::operations::did_webvh::create_did_webvh(
        &deps,
        &crate::test_support::super_admin_claims(),
        crate::operations::did_webvh::CreateDidWebvhParams {
            context_id: "rooms".into(),
            server_id: None,
            url: Some(format!("https://example.com/rooms/{path}/did.jsonl")),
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
            template: template.map(str::to_string),
            template_context: None,
            template_vars,
            is_vta_identity: false,
            did_method: None,
            scid_also_known_as: None,
        },
        "test",
    )
    .await
    .expect("mint the room's did:webvh")
}

/// `member` as the owner of `room`: its `admin` grant and membership in the vault.
async fn grant(state: &AppState, room: &str, member: &str) {
    let issuer = vti_rooms_dtg::test_support::Party::new();
    let now = crate::clock::now();
    let mut vac = DTGCredential::new_vac(
        room.to_string(),
        dtg_credentials::IssuerScope::Public,
        member.to_string(),
        room.to_string(),
        vec!["read".into(), "write".into(), "admin".into()],
        now - std::time::Duration::from_mins(1),
        now + crate::clock::days(30),
    )
    .unwrap()
    .with_id("urn:uuid:vac-owner");
    vac.sign(&issuer.secret, None).await.unwrap();
    let mut vmc = DTGCredential::new_vmc(
        room.to_string(),
        dtg_credentials::IssuerScope::Public,
        member.to_string(),
        now - std::time::Duration::from_mins(1),
        Some(now + crate::clock::days(30)),
        false,
    );
    vmc.sign(&issuer.secret, None).await.unwrap();
    vault(state, AUTHORITY_TYPE, room, &vac).await;
    vault(state, MEMBERSHIP_TYPE, room, &vmc).await;
}

async fn retire_with(r: &Retiring, key: &str) -> Value {
    retire_as(r, &crate::test_support::super_admin_claims(), key).await
}

async fn retire_as(r: &Retiring, caller: &crate::auth::AuthClaims, key: &str) -> Value {
    body(
        crate::trust_tasks::room_owner_retire::handle_retire(
            &r.state,
            caller,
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
/// the room and is in force at the host, the log ends in a deactivation, the group state is
/// forgotten, and the room's keys are gone for good.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_retires_the_room_end_to_end() {
    let r = retiring(0, true).await;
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
    // One entry: the deactivation after the genesis entry.
    assert!(head["versionId"].as_str().unwrap().starts_with("2-"), "{head}");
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
    let document = held_document(&r).await;
    // A record as kept before the record named its verification method: resuming it
    // re-derives the method from the key and the held document while the key exists.
    room_retirement::keep(
        &r.state.room_groups_ks,
        &room_retirement::Retirement {
            room_id: r.room.clone(),
            retired_at: vta_sdk::tt_time::now_rfc3339_secs(),
            signing_key_id: r.room_key.clone(),
            signing_key_record: key.key_id.clone(),
            key_context: key.context_id.clone(),
            persona: r.member.clone(),
            verification_method: None,
            list: None,
            deactivation: None,
            keys_retired: false,
            // Kept before retirements kept their hosts: only a repeat names them.
            hosts: Vec::new(),
            handed_off: Vec::new(),
            asked: Default::default(),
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
    let rec = record(&r).await.unwrap();
    assert!(rec.complete());
    assert_eq!(
        rec.verification_method.as_deref(),
        Some(assertion_method_of(&r, &document).as_str())
    );
    assert_eq!(log_head(&r).await["parameters"]["deactivated"], true);
    assert_list_verifies(&r, &document, &out["payload"]["list"]).await;
}

/// The room's document as this VTA holds it, before anything is retired.
async fn held_document(r: &Retiring) -> Value {
    crate::operations::persona::own_document(
        crate::operations::persona::PersonaStores::from_state(&r.state),
        &r.room,
    )
    .await
    .unwrap()
    .expect("the room's document is held")
}

/// The id of the method `document` lists the room's signing key under `assertionMethod`.
fn assertion_method_of(r: &Retiring, document: &Value) -> String {
    let methods = vta_signing::did_methods::signer_methods(&r.room, document);
    methods
        .iter()
        .find(|m| m.purposes.contains(&"assertionMethod"))
        .map(|m| m.id.clone())
        .expect("the room's document lists an assertionMethod key")
}

/// The keys of the room's document as held before the retirement — what a host resolves the
/// room's DID to when it verifies a list.
struct HeldDocumentKeys(String, Value);

#[async_trait::async_trait]
impl vti_rooms_dtg::VerificationKeys for HeldDocumentKeys {
    async fn public_key(
        &self,
        vm: &str,
        purpose: vti_common::auth::ProofPurpose,
    ) -> Result<Vec<u8>, vti_common::error::AppError> {
        let methods = vta_signing::did_methods::signer_methods(&self.0, &self.1);
        match methods
            .into_iter()
            .find(|m| m.id == vm && m.purposes.contains(&purpose.as_str()))
            .map(|m| m.key)
        {
            Some(vta_signing::PublicKey::Ed25519(k)) => Ok(k.to_vec()),
            _ => Err(vti_common::error::AppError::NotFound(format!(
                "`{vm}` is not listed for {}",
                purpose.as_str()
            ))),
        }
    }
}

/// `list` verifies as the room's — the host's own check (`verify_room_signed`) against the
/// room's document.
async fn assert_list_verifies(r: &Retiring, document: &Value, list: &Value) {
    vti_rooms_dtg::verify_room_signed(
        list,
        &r.room,
        &HeldDocumentKeys(r.room.clone(), document.clone()),
    )
    .await
    .unwrap_or_else(|e| panic!("the final list does not verify against the room's document: {e}: {list}"));
}

/// #3406 third review, S1: the final list's proof names the method the room's own document
/// lists the signing key under — here `#key-0`, not the `room` template's `#key-1` — so a host
/// verifying it against that document accepts it, and the record keeps that method.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_the_final_list_names_the_rooms_own_method() {
    let r = owned(Kind::Plain).await;
    let document = held_document(&r).await;
    let method = assertion_method_of(&r, &document);
    assert!(
        !method.ends_with("#key-1"),
        "the fixture must name its assertionMethod key other than #key-1: {method}"
    );
    let out = retire(&r).await;
    assert!(out["type"].as_str().unwrap().ends_with("#response"), "{out}");
    let list = &out["payload"]["list"];
    assert_eq!(list["proof"]["verificationMethod"], method, "{list}");
    assert_list_verifies(&r, &document, list).await;
    let at_host = r.host.state.lock().unwrap().lists.last().cloned().unwrap();
    assert_list_verifies(&r, &document, &at_host).await;
    assert_eq!(
        record(&r).await.unwrap().verification_method.as_deref(),
        Some(method.as_str())
    );
}

/// #3406 final review: `rooms/owner/revoke` names the method the room's held document lists
/// the signing key under (`revocation::list_method`) — here not `#key-1` — so the list a host
/// verifies against that document is accepted.
#[tokio::test]
async fn rooms_owner_revoke_0_2_names_the_rooms_own_method() {
    let r = owned(Kind::Plain).await;
    let document = held_document(&r).await;
    let method = assertion_method_of(&r, &document);
    assert!(!method.ends_with("#key-1"), "{method}");
    let out = body(
        crate::trust_tasks::room_owner_revoke::handle_revoke(
            &r.state,
            &crate::test_support::super_admin_claims(),
            request(
                vta_sdk::trust_tasks::TASK_ROOMS_OWNER_REVOKE_0_2,
                serde_json::json!({
                    "roomId": r.room, "signingKeyId": r.room_key, "hosts": [r.host.did],
                    "withdraw": [{ "kind": "subject",
                        "subject": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK" }],
                }),
            ),
        )
        .await,
    );
    assert!(out["type"].as_str().unwrap().ends_with("#response"), "{out}");
    let list = &out["payload"]["list"];
    assert_eq!(list["proof"]["verificationMethod"], method, "{list}");
    assert_list_verifies(&r, &document, list).await;
}

/// Item 2, VTI-KEY-064: a room whose identifier this VTA cannot deactivate — here a `did:key`
/// whose one key it holds, which has no log — is `notDeactivatable`, refused before anything
/// is signed or recorded.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_key_064_refuses_a_room_it_cannot_deactivate() {
    let o = owner().await;
    // The room is the did:key of the key this VTA holds, owned by the persona.
    let room = o.room_key.split('#').next().unwrap().to_string();
    let issuer = vti_rooms_dtg::test_support::Party::new();
    let now = crate::clock::now();
    let mut vac = DTGCredential::new_vac(
        room.clone(),
        dtg_credentials::IssuerScope::Public,
        o.member.clone(),
        room.clone(),
        vec!["read".into(), "write".into(), "admin".into()],
        now - std::time::Duration::from_mins(1),
        now + crate::clock::days(30),
    )
    .unwrap()
    .with_id("urn:uuid:vac-did-key-room");
    vac.sign(&issuer.secret, None).await.unwrap();
    let mut vmc = DTGCredential::new_vmc(
        room.clone(),
        dtg_credentials::IssuerScope::Public,
        o.member.clone(),
        now - std::time::Duration::from_mins(1),
        Some(now + crate::clock::days(30)),
        false,
    );
    vmc.sign(&issuer.secret, None).await.unwrap();
    vault(&o.state, AUTHORITY_TYPE, &room, &vac).await;
    vault(&o.state, MEMBERSHIP_TYPE, &room, &vmc).await;

    let out = body(
        crate::trust_tasks::room_owner_retire::handle_retire(
            &o.state,
            &crate::test_support::super_admin_claims(),
            request(
                vta_sdk::trust_tasks::TASK_ROOMS_OWNER_RETIRE_0_1,
                serde_json::json!({
                    "roomId": room, "signingKeyId": o.room_key, "hosts": [o.host.did],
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
        room_retirement::get(&o.state.room_groups_ks, &room)
            .await
            .unwrap()
            .is_none()
    );
    assert!(o.host.state.lock().unwrap().lists.is_empty());
}

/// #3406 re-review, M1 (VTI-VTA-021, VTI-KEY-125): a key the caller may name that is not one
/// of the room's own — here the owner persona's key, and a key whose name looks like the
/// room's — is `noSigningKey`, with nothing marked, recorded, signed or destroyed: the key
/// still signs afterwards.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_refuses_a_key_that_is_not_the_rooms() {
    let r = retiring(0, true).await;
    let persona_key = format!(
        "{}#{}",
        r.member,
        r.member.strip_prefix("did:key:").unwrap()
    );
    assert!(
        crate::operations::keys::require_key_nameable(
            &r.state.keys_ks,
            &r.state.acl_ks,
            &crate::test_support::super_admin_claims(),
            &persona_key,
        )
        .await
        .is_ok(),
        "the caller may name the persona's key"
    );
    let out = retire_with(&r, &persona_key).await;
    assert_eq!(
        out["payload"]["code"], "rooms/owner/retire:noSigningKey",
        "{out}"
    );
    assert!(record(&r).await.is_none());
    assert!(
        r.state
            .keys_ks
            .prefix_keys(room_retirement::MARK_PREFIX.as_bytes().to_vec())
            .await
            .unwrap()
            .is_empty(),
        "a retiring mark was written for a refused key"
    );
    assert!(
        crate::operations::key_custody::key_out_of_force(&r.state.keys_ks, &persona_key)
            .await
            .is_none()
    );
    assert!(
        r.state
            .keys_ks
            .get_raw(crate::keys::store_key(&persona_key))
            .await
            .unwrap()
            .is_some()
    );
    assert_ne!(log_head(&r).await["parameters"]["deactivated"], true);
    assert!(r.host.state.lock().unwrap().lists.is_empty());
    // The room's own key still signs: nothing of the room was marked either.
    assert!(sign_as_the_room(&r).await.is_ok());
}

/// #3406 re-review, M1: a retiring mark another room's retirement holds is never taken over —
/// the whole batch is refused, nothing written, answered `noSigningKey`.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_never_takes_over_another_rooms_mark() {
    let r = retiring(0, true).await;
    let mark = format!("{}key:{}", room_retirement::MARK_PREFIX, r.room_key);
    r.state
        .keys_ks
        .insert(
            mark.clone(),
            &serde_json::json!({ "roomId": "did:example:another-room" }),
        )
        .await
        .unwrap();
    let out = retire(&r).await;
    assert_eq!(
        out["payload"]["code"], "rooms/owner/retire:noSigningKey",
        "{out}"
    );
    assert!(record(&r).await.is_none());
    let held: Value = r.state.keys_ks.get(mark).await.unwrap().unwrap();
    assert_eq!(held["roomId"], "did:example:another-room");
    assert!(
        r.state
            .keys_ks
            .get_raw(format!("{}did:{}", room_retirement::MARK_PREFIX, r.room))
            .await
            .unwrap()
            .is_none(),
        "the room was marked despite the refusal"
    );
}

/// #3406 re-review, L1: a legacy key record stored under a bare id, whose `owner_handle` is the
/// room DID's owner namespace, is refused once the room is retiring.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_key_125_refuses_a_legacy_record_in_the_room_namespace() {
    let r = retiring(0, true).await;
    let handle = vta_keys::owner::ensure_handle(&r.state.keys_ks, &r.room, None)
        .await
        .unwrap();
    let mut record: crate::keys::KeyRecord = r
        .state
        .keys_ks
        .get(crate::keys::store_key(&r.room_key))
        .await
        .unwrap()
        .unwrap();
    record.key_id = "legacy-room-key".into();
    record.owner_handle = Some(handle);
    r.state
        .keys_ks
        .insert(crate::keys::store_key("legacy-room-key"), &record)
        .await
        .unwrap();
    assert!(
        crate::operations::key_custody::key_out_of_force(&r.state.keys_ks, "legacy-room-key")
            .await
            .is_none()
    );
    let _pass = begin_retirement(&r).await;
    let refused =
        crate::operations::key_custody::key_out_of_force(&r.state.keys_ks, "legacy-room-key")
            .await;
    assert!(
        refused.as_deref().is_some_and(|w| w.contains("being retired")),
        "{refused:?}"
    );
}

/// #3406 re-review, S1: the collection session held for the room's identifier is closed as
/// soon as the room's keys are marked — before anything is signed — so a retirement that
/// fails at its final list leaves no session decrypting for the room.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_closes_collection_even_when_the_retirement_fails() {
    let r = retiring(0, true).await;
    let closed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    r.state
        .collection
        .insert(
            &r.room,
            std::sync::Arc::new(ClosedFlag {
                closed: closed.clone(),
            }),
        )
        .unwrap();
    // A held list that does not read: the final list cannot be made.
    r.state
        .room_groups_ks
        .insert(
            format!("room-revocations/{}", r.room),
            &serde_json::json!({ "list": "not a list" }),
        )
        .await
        .unwrap();
    let out = retire(&r).await;
    assert!(
        !out["type"].as_str().unwrap().ends_with("#response"),
        "the retirement succeeded: {out}"
    );
    assert!(record(&r).await.is_some(), "the retirement was not recorded");
    assert!(closed.load(std::sync::atomic::Ordering::SeqCst), "the session was not closed");
    assert!(!r.state.collection.is_collecting(&r.room));
    assert!(
        !crate::operations::collection::candidates(&r.state, None)
            .await
            .unwrap()
            .iter()
            .any(|c| c.log_did == r.room),
        "a room being retired is still a candidate for collection"
    );
}

/// Item 2, VTI-KEY-064: a serverless room whose log uses pre-rotation would take two entries
/// to deactivate, and the answer carries one `logEntry` — the party serving the log could not
/// append a valid chain from it. `notDeactivatable`, before anything is signed or recorded.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_key_064_refuses_a_serverless_room_under_pre_rotation() {
    let r = retiring(1, true).await;
    let out = retire(&r).await;
    assert_eq!(
        out["payload"]["code"], "rooms/owner/retire:notDeactivatable",
        "{out}"
    );
    assert!(
        out["payload"]["message"]
            .as_str()
            .unwrap()
            .contains("pre-rotation"),
        "{out}"
    );
    assert!(record(&r).await.is_none());
    assert_ne!(log_head(&r).await["parameters"]["deactivated"], true);
    assert!(r.host.state.lock().unwrap().lists.is_empty());
    // Nothing marked: the room's key still signs.
    assert!(
        crate::operations::key_custody::key_out_of_force(&r.state.keys_ks, &r.room_key)
            .await
            .is_none()
    );
}

/// A credential as the room, signed through the gated oracle — what every `rooms/owner/*`
/// issuing task does once past its gate.
async fn sign_as_the_room(r: &Retiring) -> Result<(String, String), vti_common::error::AppError> {
    let auth = crate::test_support::super_admin_claims();
    let mut vic = DTGCredential::new_vic(
        r.room.clone(),
        dtg_credentials::IssuerScope::Public,
        r.member.clone(),
        std::time::SystemTime::now(),
        None,
    );
    crate::operations::room_issuance::sign_as_room(
        crate::operations::room_issuance::SigningContext::of(&r.state, &auth),
        &r.room_key,
        &r.room,
        &mut vic,
    )
    .await
}

async fn begin_retirement(r: &Retiring) -> room_retirement::RetirementPass {
    begun(r).await.1
}

/// The retirement begun — the room's keys marked and the record kept with the request's
/// host — and stopped there, as a process that died after item 3 leaves it.
async fn begun(r: &Retiring) -> (room_retirement::Retirement, room_retirement::RetirementPass) {
    begun_with(r, vec![r.host.did.clone()]).await
}

/// [`begun`], the record keeping `hosts`.
async fn begun_with(
    r: &Retiring,
    hosts: Vec<String>,
) -> (room_retirement::Retirement, room_retirement::RetirementPass) {
    let key = crate::operations::keys::require_key_nameable(
        &r.state.keys_ks,
        &r.state.acl_ks,
        &crate::test_support::super_admin_claims(),
        &r.room_key,
    )
    .await
    .unwrap();
    let mut rec = room_retirement::Retirement {
        room_id: r.room.clone(),
        retired_at: vta_sdk::tt_time::now_rfc3339_secs(),
        signing_key_id: r.room_key.clone(),
        signing_key_record: key.key_id.clone(),
        key_context: key.context_id.clone(),
        persona: r.member.clone(),
        verification_method: None,
        list: None,
        deactivation: None,
        keys_retired: false,
        hosts,
        handed_off: Vec::new(),
        asked: Default::default(),
    };
    let pass = room_retirement::begin(
        &r.state.room_groups_ks,
        crate::operations::persona::PersonaStores::from_state(&r.state),
        &r.state.collection,
        &mut rec,
    )
    .await
    .unwrap();
    (rec, pass)
}

/// VTI-VTA-021, VTI-KEY-125: from the retirement's first write the room's keys are refused
/// at every door — a signature as the room, the generic oracle, an export, any key under the
/// room's DID (one made after the marks included) — and only the retirement's own pass
/// signs with them.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_the_room_keys_refuse_every_door_while_retiring() {
    let r = retiring(0, true).await;
    assert!(sign_as_the_room(&r).await.is_ok());
    let pass = begin_retirement(&r).await;
    let auth = crate::test_support::super_admin_claims();

    // A credential as the room: refused.
    let refused = sign_as_the_room(&r).await;
    assert!(refused.is_err(), "the room signed a credential while retiring");
    // The generic oracle.
    let oracle = crate::operations::keys::sign_payload(
        &r.state.keys_ks,
        &r.state.imported_ks,
        &r.state.internal_ks,
        &r.state.contexts_ks,
        &r.state.acl_ks,
        &r.state.key_engine,
        &r.state.audit_sink,
        &auth,
        &r.room_key,
        b"anything",
        &vta_sdk::protocols::key_management::sign::SignAlgorithm::EdDSA,
        vta_sdk::protocols::key_management::sign::SigningDomain::Opaque,
        "test",
    )
    .await;
    let e = oracle.expect_err("keys/sign signed with a retiring room key");
    assert!(e.to_string().contains("being retired"), "{e}");
    // An export.
    let export = crate::operations::keys::get_key_secret(
        &r.state.keys_ks,
        &r.state.imported_ks,
        &r.state.contexts_ks,
        &r.state.acl_ks,
        crate::operations::persona::PersonaStores::from_state(&r.state),
        &r.state.key_engine,
        &r.state.audit_sink,
        &auth,
        &r.room_key,
        crate::operations::keys::ExportChannel::Local("test"),
    )
    .await;
    let e = export.expect_err("a retiring room key was exported");
    assert!(e.to_string().contains("being retired"), "{e}");
    // Every key under the room's DID, whatever its name — and the derivation every door
    // passes refuses it.
    for id in [format!("{}#key-0", r.room), format!("{}#later-key", r.room)] {
        assert!(
            crate::operations::key_custody::key_out_of_force(&r.state.keys_ks, &id)
                .await
                .is_some(),
            "{id} is not refused"
        );
    }
    let record: crate::keys::KeyRecord = r
        .state
        .keys_ks
        .get(crate::keys::store_key(&r.room_key))
        .await
        .unwrap()
        .unwrap();
    assert!(
        crate::operations::key_custody::derive_record_key(
            &r.state.contexts_ks,
            &r.state.keys_ks,
            &r.state.key_engine,
            &r.state.audit_sink,
            &auth.did,
            &record,
            "test",
        )
        .await
        .is_err()
    );

    // The retirement's own pass signs; outside it, nothing does.
    assert!(pass.run(sign_as_the_room(&r)).await.is_ok());
    assert!(sign_as_the_room(&r).await.is_err());
}

/// MUST-FIX race (VTI-VTA-021, `rooms/owner/retire/0.1` item 3): an owner task that passed
/// the room's gate before the retirement began cannot sign as the room after it — the
/// chokepoint refuses the marked key, so no credential postdates the final list.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_an_owner_task_past_the_gate_signs_nothing_after() {
    let r = retiring(0, true).await;
    let doc = request(
        vta_sdk::trust_tasks::TASK_ROOMS_OWNER_INVITE_0_1,
        serde_json::json!({ "roomId": r.room, "signingKeyId": r.room_key, "subject": r.member }),
    );
    // The gate, as the task runs it before signing: passed.
    assert!(
        crate::trust_tasks::room_owner::refuse_retired_room(&r.state, &doc, &r.room)
            .await
            .is_ok()
    );
    // The retirement begins between the gate and the signature.
    let _pass = begin_retirement(&r).await;
    assert!(
        sign_as_the_room(&r).await.is_err(),
        "an owner task signed as the room after its retirement began"
    );
    // And a task arriving now is refused at the gate.
    assert!(
        crate::trust_tasks::room_owner::refuse_retired_room(&r.state, &doc, &r.room)
            .await
            .is_err()
    );
}

/// Item 8 (#3406 review, S4): every key record under the room's DID is destroyed, whatever
/// its name or number — not only `#key-N` / `#pre-rotation-N` / `#mlkem1024-N` below a cap.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_key_125_destroys_every_key_under_the_room_did() {
    let r = retiring(0, true).await;
    let mut record: crate::keys::KeyRecord = r
        .state
        .keys_ks
        .get(crate::keys::store_key(&r.room_key))
        .await
        .unwrap()
        .unwrap();
    let extra = [format!("{}#key-2000", r.room), format!("{}#odd-name", r.room)];
    for id in &extra {
        record.key_id = id.clone();
        r.state
            .keys_ks
            .insert(crate::keys::store_key(id), &record)
            .await
            .unwrap();
    }
    let out = retire(&r).await;
    assert!(out["type"].as_str().unwrap().ends_with("#response"), "{out}");
    for id in &extra {
        assert!(
            r.state
                .keys_ks
                .get_raw(crate::keys::store_key(id))
                .await
                .unwrap()
                .is_none(),
            "{id} survived the retirement"
        );
    }
    let left: Vec<String> = r
        .state
        .keys_ks
        .prefix_iter_raw("key:")
        .await
        .unwrap()
        .into_iter()
        .filter_map(|(k, _)| String::from_utf8(k).ok())
        .filter(|k| k.starts_with(&format!("key:{}#", r.room)))
        .collect();
    assert!(left.is_empty(), "keys of the room survived: {left:?}");
}

/// A held collection session that records whether it was closed.
struct ClosedFlag {
    closed: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl crate::operations::collection::CollectingSession for ClosedFlag {
    fn close(&self) -> std::pin::Pin<Box<dyn std::future::Future<Output = ()> + Send + '_>> {
        self.closed.store(true, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async {})
    }
    fn fingerprint(&self) -> &str {
        "test"
    }
}

/// Item 7: the VTA stops acting for the room — the collection session it held for the room's
/// identifier is closed and the identifier is no candidate for another, every watch on the
/// room is forgotten, and every member's read marker goes with the group state.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_stops_collection_watches_and_read_markers() {
    let r = retiring(0, true).await;
    let closed = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    r.state
        .collection
        .insert(
            &r.room,
            std::sync::Arc::new(ClosedFlag {
                closed: closed.clone(),
            }),
        )
        .unwrap();
    // Group state, and a read marker in it.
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
    let members = crate::operations::room_groups::holders(&r.state.room_groups_ks, &r.room)
        .await
        .unwrap();
    let member = members.first().expect("the group is held").clone();
    crate::operations::room_groups::set_read_marker(
        &r.state.room_groups_ks,
        &member,
        &crate::operations::room_groups::ReadMarker::new(3, None).unwrap(),
        false,
    )
    .await
    .unwrap();
    assert!(
        crate::operations::room_groups::read_marker(&r.state.room_groups_ks, &member)
            .await
            .unwrap()
            .is_some()
    );
    // A watch armed on the room, and one on another room.
    let watch = crate::operations::room_key_watch::RoomKeyWatches::new_record(
        "did:key:zClient",
        &r.member,
        &r.room,
        &r.host.did,
        "did:example:mediator",
        affinidi_time::unix_seconds(crate::clock::now()) + 3600,
    )
    .unwrap();
    r.state.room_key_watches.put(&watch).await.unwrap();
    let other = crate::operations::room_key_watch::RoomKeyWatches::new_record(
        "did:key:zClient",
        &r.member,
        "did:example:another-room",
        &r.host.did,
        "did:example:mediator",
        affinidi_time::unix_seconds(crate::clock::now()) + 3600,
    )
    .unwrap();
    r.state.room_key_watches.put(&other).await.unwrap();

    let out = retire(&r).await;
    assert!(out["type"].as_str().unwrap().ends_with("#response"), "{out}");

    assert!(!r.state.collection.is_collecting(&r.room));
    assert!(closed.load(std::sync::atomic::Ordering::SeqCst), "the session was not closed");
    assert!(
        !crate::operations::collection::candidates(&r.state, None)
            .await
            .unwrap()
            .iter()
            .any(|c| c.log_did == r.room),
        "the retired room is still a candidate for collection"
    );
    let watches = r.state.room_key_watches.all().await.unwrap();
    assert!(!watches.iter().any(|w| w.room_id == r.room), "a watch on the room survived");
    assert!(watches.iter().any(|w| w.room_id == "did:example:another-room"));
    assert!(
        crate::operations::room_groups::read_marker(&r.state.room_groups_ks, &member)
            .await
            .unwrap()
            .is_none(),
        "the read marker survived"
    );
}

/// One pass of the retry owner over the unfinished retirements, as `redelivery_loop` runs it
/// at boot and on each sweep.
async fn sweep(r: &Retiring) -> Vec<(String, crate::trust_tasks::room_list_delivery::Resumed)> {
    crate::trust_tasks::room_list_delivery::resume_due(
        &r.state,
        &mut crate::trust_tasks::room_list_delivery::ResumeSchedule::default(),
        tokio::time::Instant::now(),
    )
    .await
    .unwrap()
}

/// What a retirement carried on to its end leaves: the record complete with its one host
/// handed its delivery; one final list, signed once, in force at the host; one deactivating
/// entry after the genesis entry; the room's keys gone. Returns the final list's sequence.
async fn assert_retired_once(r: &Retiring) -> u64 {
    let rec = record(r).await.unwrap();
    assert!(rec.complete(), "{rec:?}");
    assert!(!rec.unfinished(), "{rec:?}");
    assert_eq!(rec.handed_off, vec![r.host.did.clone()]);
    let kept = rec.list.as_ref().unwrap();
    let sequence = kept["sequence"].as_u64().unwrap();
    // Signed once: the room's held list is the record's.
    let held = crate::operations::room_revocation::held(&r.state.room_groups_ks, &r.room)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(held.raw(), kept, "a second final list was signed");
    {
        let host = r.host.state.lock().unwrap();
        assert!(!host.lists.is_empty(), "the final list never reached the host");
        for l in &host.lists {
            assert_eq!(l, kept, "the host was given a list other than the one kept");
        }
    }
    let head = log_head(r).await;
    assert_eq!(head["parameters"]["deactivated"], true, "{head}");
    assert!(
        head["versionId"].as_str().unwrap().starts_with("2-"),
        "more than one deactivating entry: {head}"
    );
    let entry: Value = serde_json::from_str(
        rec.deactivation
            .as_ref()
            .unwrap()
            .log_entry
            .as_deref()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(entry, head);
    assert!(
        r.state
            .keys_ks
            .get_raw(crate::keys::store_key(&r.room_key))
            .await
            .unwrap()
            .is_none(),
        "the room's key survived"
    );
    sequence
}

/// A second sweep over a finished retirement finds nothing and signs and sends nothing.
async fn assert_sweep_is_idle(r: &Retiring) {
    let lists = r.host.state.lock().unwrap().lists.len();
    let log = crate::webvh_store::get_did_log(&r.state.webvh_ks, &r.room)
        .await
        .unwrap();
    assert!(sweep(r).await.is_empty());
    assert_eq!(r.host.state.lock().unwrap().lists.len(), lists);
    assert_eq!(
        crate::webvh_store::get_did_log(&r.state.webvh_ks, &r.room)
            .await
            .unwrap(),
        log
    );
}

/// VTI-VTA-021, R2.1: a retirement that stopped right after it was recorded — keys marked,
/// record kept, nothing signed — is carried on to its end by the retry owner, with no repeat.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_the_sweep_resumes_a_retirement_stopped_when_recorded()
{
    let r = retiring(0, true).await;
    let (_, pass) = begun(&r).await;
    drop(pass);
    assert!(r.host.state.lock().unwrap().lists.is_empty());

    let out = sweep(&r).await;
    assert_eq!(
        out,
        vec![(
            r.room.clone(),
            crate::trust_tasks::room_list_delivery::Resumed::Done
        )]
    );
    assert_retired_once(&r).await;
    assert_eq!(r.host.state.lock().unwrap().lists.len(), 1);
    assert_sweep_is_idle(&r).await;
}

/// VTI-VTA-021, R2.1: a retirement that stopped once its final list was kept, before any
/// delivery was retained, is delivered and carried on by the retry owner — the kept list,
/// never a second one.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_the_sweep_resumes_a_retirement_stopped_after_its_list()
{
    let r = retiring(0, true).await;
    let (mut rec, pass) = begun(&r).await;
    let list = crate::trust_tasks::room_owner_retire::sign_final_list(
        &r.state,
        Some(&crate::test_support::super_admin_claims()),
        &mut rec,
        &pass,
    )
    .await
    .unwrap_or_else(|_| panic!("the final list was not signed"));
    drop(pass);
    assert!(record(&r).await.unwrap().list.is_some());
    assert!(r.host.state.lock().unwrap().lists.is_empty());

    let out = sweep(&r).await;
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].1,
        crate::trust_tasks::room_list_delivery::Resumed::Done
    );
    assert_eq!(assert_retired_once(&r).await, list.sequence());
    assert_eq!(r.host.state.lock().unwrap().lists.len(), 1);
    assert_sweep_is_idle(&r).await;
}

/// VTI-VTA-021, R2.1: a retirement that stopped once every host was handed the final list,
/// before the deactivating entry was signed, is deactivated and its keys retired by the retry
/// owner — the host not delivered to again, nothing signed twice.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_the_sweep_resumes_a_retirement_stopped_before_deactivation()
 {
    let r = retiring(0, true).await;
    let (mut rec, pass) = begun(&r).await;
    let auth = crate::test_support::super_admin_claims();
    let list = crate::trust_tasks::room_owner_retire::sign_final_list(
        &r.state,
        Some(&auth),
        &mut rec,
        &pass,
    )
    .await
    .unwrap_or_else(|_| panic!("the final list was not signed"));
    let resolver = r.state.did_resolver.clone().unwrap();
    let host_call = HostCall::for_persona(&r.state, &auth, &resolver, &r.room, Some(&r.member))
        .await
        .unwrap_or_else(|_| panic!("no host call as the owner persona"));
    let presentation = host_call.presentation_as_admin().await.unwrap();
    let delivered = crate::trust_tasks::room_owner_retire::deliver(
        &r.state,
        &host_call,
        std::slice::from_ref(&r.host.did),
        &list,
        &presentation,
        &mut rec,
    )
    .await;
    assert_eq!(delivered.outcomes[0]["outcome"], "accepted", "{delivered:?}");
    drop(pass);
    let rec = record(&r).await.unwrap();
    assert!(rec.deactivation.is_none());
    assert_eq!(rec.handed_off, vec![r.host.did.clone()]);
    assert_ne!(log_head(&r).await["parameters"]["deactivated"], true);

    let out = sweep(&r).await;
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].1,
        crate::trust_tasks::room_list_delivery::Resumed::Done
    );
    assert_eq!(assert_retired_once(&r).await, list.sequence());
    assert_eq!(
        r.host.state.lock().unwrap().lists.len(),
        1,
        "the host was delivered to again"
    );
    assert_sweep_is_idle(&r).await;
}

/// R2.1, item 5's order: a delivery whose record does not write is not attempted — no send
/// with no retry owner behind it — and is reported `unreachable`; the room is not deactivated
/// before that host has the list, so the request answers the retirement carried on, not done.
/// The retry owner retains and delivers it once the record writes, and only then deactivates.
#[tokio::test]
async fn rooms_owner_retire_0_1_r2_1_an_unretained_delivery_is_not_sent_and_the_sweep_delivers_it()
{
    let r = retiring(0, true).await;
    crate::operations::room_revocation::test_faults::fail_retain(&r.room, true);
    let out = retire(&r).await;
    assert!(
        !out["type"].as_str().unwrap().ends_with("#response"),
        "the retirement answered done with a host not handed the list: {out}"
    );
    let deliveries = &out["payload"]["details"]["deliveries"];
    assert_eq!(deliveries[0]["host"], r.host.did, "{out}");
    assert_eq!(deliveries[0]["outcome"], "unreachable", "{out}");
    assert!(
        r.host.state.lock().unwrap().lists.is_empty(),
        "the list was sent with no retained delivery record"
    );
    let not_deactivated = |rec: &room_retirement::Retirement| {
        assert!(rec.list.is_some());
        assert!(rec.deactivation.is_none(), "deactivated before the host had the list");
        assert!(!rec.keys_retired);
        assert!(rec.handed_off.is_empty());
        assert_eq!(rec.undelivered(), vec![r.host.did.clone()]);
    };
    not_deactivated(&record(&r).await.unwrap());
    assert_ne!(log_head(&r).await["parameters"]["deactivated"], true);

    // Still failing: still not sent, not deactivated, kept for the next sweep.
    let out = sweep(&r).await;
    assert!(
        matches!(
            out.as_slice(),
            [(_, crate::trust_tasks::room_list_delivery::Resumed::Pending { .. })]
        ),
        "{out:?}"
    );
    assert!(r.host.state.lock().unwrap().lists.is_empty());
    not_deactivated(&record(&r).await.unwrap());
    assert_ne!(log_head(&r).await["parameters"]["deactivated"], true);

    crate::operations::room_revocation::test_faults::fail_retain(&r.room, false);
    let out = sweep(&r).await;
    assert_eq!(out.len(), 1);
    assert_eq!(
        out[0].1,
        crate::trust_tasks::room_list_delivery::Resumed::Done
    );
    assert_retired_once(&r).await;
    assert_eq!(r.host.state.lock().unwrap().lists.len(), 1);
    assert_sweep_is_idle(&r).await;
}

/// A repeat delivers to the hosts it names and to every kept host a part-finished retirement
/// left undelivered; its answer reports the hosts it names.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_a_repeat_delivers_to_every_undelivered_host() {
    let mut r = retiring(0, true).await;
    let vta_did = r.state.config.read().await.vta_did.clone().unwrap();
    let (mirror, mirror_doc) = start_host(vta_did).await;
    r.state
        .did_resolver
        .as_mut()
        .unwrap()
        .add_did_document(&mirror.did, serde_json::from_value(mirror_doc).unwrap())
        .await;
    let (_, pass) = begun_with(&r, vec![r.host.did.clone(), mirror.did.clone()]).await;
    drop(pass);

    let out = retire(&r).await;
    assert!(out["type"].as_str().unwrap().ends_with("#response"), "{out}");
    let deliveries = out["payload"]["deliveries"].as_array().unwrap();
    assert_eq!(deliveries.len(), 1, "{out}");
    assert_eq!(deliveries[0]["host"], r.host.did);
    let at_mirror = mirror.state.lock().unwrap().lists.clone();
    assert_eq!(at_mirror, vec![out["payload"]["list"].clone()], "the mirror was left out");
    let rec = record(&r).await.unwrap();
    assert!(rec.complete());
    assert!(rec.undelivered().is_empty(), "{rec:?}");
}

/// The room's signing key held in its original caller's owner namespace — a storage id
/// `<handle>/<name>` the request named by `<name>` — resolves for no one else by that name.
/// Returns the key's name and storage id.
async fn namespaced_room_key(r: &Retiring) -> (String, String) {
    let handle = vta_keys::owner::ensure_handle(&r.state.keys_ks, "did:key:z6MkOriginalCaller", None)
        .await
        .unwrap();
    let name = "room-signing".to_string();
    let storage_id = vta_keys::owner::storage_id(&handle, &name);
    let mut record: crate::keys::KeyRecord = r
        .state
        .keys_ks
        .get(crate::keys::store_key(&r.room_key))
        .await
        .unwrap()
        .unwrap();
    record.key_id = storage_id.clone();
    record.owner_handle = Some(handle);
    r.state
        .keys_ks
        .insert(crate::keys::store_key(&storage_id), &record)
        .await
        .unwrap();
    (name, storage_id)
}

/// Begun with the room's namespaced key, as a request by its original caller would.
async fn begun_namespaced(r: &Retiring, name: &str, storage_id: &str) {
    let record: crate::keys::KeyRecord = r
        .state
        .keys_ks
        .get(crate::keys::store_key(storage_id))
        .await
        .unwrap()
        .unwrap();
    let pass = room_retirement::begin(
        &r.state.room_groups_ks,
        crate::operations::persona::PersonaStores::from_state(&r.state),
        &r.state.collection,
        &mut room_retirement::Retirement {
            room_id: r.room.clone(),
            retired_at: vta_sdk::tt_time::now_rfc3339_secs(),
            signing_key_id: name.to_string(),
            signing_key_record: storage_id.to_string(),
            key_context: record.context_id.clone(),
            persona: r.member.clone(),
            verification_method: None,
            list: None,
            deactivation: None,
            keys_retired: false,
            hosts: vec![r.host.did.clone()],
            handed_off: Vec::new(),
            asked: Default::default(),
        },
    )
    .await
    .unwrap();
    drop(pass);
}

/// #3447 review, S1: the sweep signs the final list with the key record the retirement began
/// with, by its storage id — so a key named in its original caller's owner namespace, which
/// the sweep's own authority has none of, resumes rather than parks for good.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_the_sweep_resumes_with_a_namespaced_key() {
    let r = retiring(0, true).await;
    let document = held_document(&r).await;
    let (name, storage_id) = namespaced_room_key(&r).await;
    begun_namespaced(&r, &name, &storage_id).await;

    let out = sweep(&r).await;
    assert_eq!(
        out,
        vec![(
            r.room.clone(),
            crate::trust_tasks::room_list_delivery::Resumed::Done
        )]
    );
    assert_retired_once(&r).await;
    let kept = record(&r).await.unwrap().list.unwrap();
    assert_list_verifies(&r, &document, &kept).await;
    assert!(
        r.state
            .keys_ks
            .get_raw(crate::keys::store_key(&storage_id))
            .await
            .unwrap()
            .is_none(),
        "the namespaced room key survived"
    );
}

/// #3447 review, S1: a bare key record of the same name in the same context — made later,
/// or restored — is never used for the final list: the list is signed with the room's own
/// key record, and verifies against the room's document.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_a_same_named_bare_key_is_never_used() {
    let r = retiring(0, true).await;
    let document = held_document(&r).await;
    let (name, storage_id) = namespaced_room_key(&r).await;
    begun_namespaced(&r, &name, &storage_id).await;
    // A bare `key:room-signing` in the room's context, holding a key that is not the room's.
    let persona_key = format!(
        "{}#{}",
        r.member,
        r.member.strip_prefix("did:key:").unwrap()
    );
    let mut impostor: crate::keys::KeyRecord = r
        .state
        .keys_ks
        .get(crate::keys::store_key(&persona_key))
        .await
        .unwrap()
        .unwrap();
    let room_ctx: crate::keys::KeyRecord = r
        .state
        .keys_ks
        .get(crate::keys::store_key(&storage_id))
        .await
        .unwrap()
        .unwrap();
    impostor.key_id = name.clone();
    impostor.context_id = room_ctx.context_id.clone();
    impostor.owner_handle = None;
    r.state
        .keys_ks
        .insert(crate::keys::store_key(&name), &impostor)
        .await
        .unwrap();

    let out = sweep(&r).await;
    assert_eq!(
        out,
        vec![(
            r.room.clone(),
            crate::trust_tasks::room_list_delivery::Resumed::Done
        )]
    );
    assert_retired_once(&r).await;
    let kept = record(&r).await.unwrap().list.unwrap();
    assert_list_verifies(&r, &document, &kept).await;
    // The same-named bare record is not the room's: it was neither used nor destroyed.
    assert!(
        r.state
            .keys_ks
            .get_raw(crate::keys::store_key(&name))
            .await
            .unwrap()
            .is_some()
    );
}

/// The retirement lock serializes a repeat request and the retry owner: the sweep skips a
/// room whose lock is held (never stalling the rest of its pass), a request waits for it, and
/// between them one final list and one deactivating entry are signed.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_a_repeat_racing_the_sweep_is_serialized() {
    let r = retiring(0, true).await;
    let (_, pass) = begun(&r).await;
    drop(pass);

    let held = room_retirement::lock(&r.room).await;
    // The sweep skips the room, taking no step.
    assert_eq!(
        sweep(&r).await,
        vec![(
            r.room.clone(),
            crate::trust_tasks::room_list_delivery::Resumed::Busy
        )]
    );
    // A request waits for the lock, taking no step.
    let request = retire(&r);
    tokio::pin!(request);
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(500), &mut request)
            .await
            .is_err(),
        "a request took a retirement step without the room's retirement lock"
    );
    assert!(record(&r).await.unwrap().list.is_none());
    assert!(r.host.state.lock().unwrap().lists.is_empty());
    drop(held);

    // Released: the request and a sweep race, and whichever is second finds the steps kept.
    let (out, swept) = tokio::join!(request, sweep(&r));
    assert!(out["type"].as_str().unwrap().ends_with("#response"), "{out}");
    assert!(
        matches!(
            swept.as_slice(),
            [] | [(
                _,
                crate::trust_tasks::room_list_delivery::Resumed::Done
                    | crate::trust_tasks::room_list_delivery::Resumed::Busy
            )]
        ),
        "{swept:?}"
    );
    let sequence = assert_retired_once(&r).await;
    assert_eq!(out["payload"]["list"]["sequence"], sequence);
    assert_sweep_is_idle(&r).await;
}

/// #3447 re-reviews: a host past the retirement's host limit is still delivered to when its
/// delivery is retained — that retained delivery is its own retry owner. When the retain fails
/// it is not sent, and the repeat of the complete retirement answers from the record as the
/// spec does — success, that host `unreachable` — and is audited as a repeat: nothing waits
/// for a host no one carries on.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_a_host_past_the_cap_is_delivered_when_retained() {
    let mut r = retiring(0, true).await;
    let vta_did = r.state.config.read().await.vta_did.clone().unwrap();
    let (mirror, mirror_doc) = start_host(vta_did).await;
    r.state
        .did_resolver
        .as_mut()
        .unwrap()
        .add_did_document(&mirror.did, serde_json::from_value(mirror_doc).unwrap())
        .await;
    let out = retire(&r).await;
    assert!(out["type"].as_str().unwrap().ends_with("#response"), "{out}");
    // The retirement keeps as many hosts as it may, every one handed its delivery.
    let mut rec = record(&r).await.unwrap();
    for i in rec.hosts.len()..room_retirement::MAX_HOSTS {
        let h = format!("did:example:kept-host-{i}");
        rec.hosts.push(h.clone());
        rec.handed_off.push(h);
    }
    room_retirement::keep(&r.state.room_groups_ks, &rec)
        .await
        .unwrap();
    let repeat = || async {
        body(
            crate::trust_tasks::room_owner_retire::handle_retire(
                &r.state,
                &crate::test_support::super_admin_claims(),
                request(
                    vta_sdk::trust_tasks::TASK_ROOMS_OWNER_RETIRE_0_1,
                    serde_json::json!({
                        "roomId": r.room, "signingKeyId": r.room_key, "hosts": [mirror.did],
                    }),
                ),
            )
            .await,
        )
    };

    // The retain fails: not sent, answered `unreachable` from the record, audited.
    let repeats = |r: &Retiring| {
        let ks = r.state.audit_ks.clone();
        async move {
            ks.prefix_iter_raw("log:")
                .await
                .unwrap()
                .into_iter()
                .filter(|(_, v)| String::from_utf8_lossy(v).contains("rooms.owner.retire.repeat"))
                .count()
        }
    };
    let audited_before = repeats(&r).await;
    crate::operations::room_revocation::test_faults::fail_retain(&r.room, true);
    let before = record(&r).await.unwrap();
    let failed = repeat().await;
    assert!(
        failed["type"].as_str().unwrap().ends_with("#response"),
        "{failed}"
    );
    assert_eq!(failed["payload"]["deliveries"][0]["host"], mirror.did);
    assert_eq!(
        failed["payload"]["deliveries"][0]["outcome"], "unreachable",
        "{failed}"
    );
    assert!(mirror.state.lock().unwrap().lists.is_empty());
    assert_eq!(record(&r).await.unwrap(), before, "the record changed");
    assert_eq!(repeats(&r).await, audited_before + 1, "the repeat was not audited");

    // The retain succeeds: delivered, though the retirement keeps no more hosts.
    crate::operations::room_revocation::test_faults::fail_retain(&r.room, false);
    let ok = repeat().await;
    assert!(ok["type"].as_str().unwrap().ends_with("#response"), "{ok}");
    assert_eq!(ok["payload"]["deliveries"][0]["outcome"], "accepted", "{ok}");
    assert_eq!(mirror.state.lock().unwrap().lists.len(), 1);
    let rec = record(&r).await.unwrap();
    assert_eq!(rec.hosts.len(), room_retirement::MAX_HOSTS);
    assert!(!rec.hosts.contains(&mirror.did));
    assert!(rec.handed_off.iter().all(|h| rec.hosts.contains(h)));
}

/// #3447 re-review, L2: a stopped item 5 reports, beyond the hosts the request named, the
/// `unreachable` outcome of a host kept from an earlier request whose retain failed.
#[tokio::test]
async fn rooms_owner_retire_0_1_r2_1_details_name_an_earlier_host_left_undelivered() {
    let mut r = retiring(0, true).await;
    let vta_did = r.state.config.read().await.vta_did.clone().unwrap();
    let (mirror, mirror_doc) = start_host(vta_did).await;
    r.state
        .did_resolver
        .as_mut()
        .unwrap()
        .add_did_document(&mirror.did, serde_json::from_value(mirror_doc).unwrap())
        .await;
    let (_, pass) = begun_with(&r, vec![r.host.did.clone(), mirror.did.clone()]).await;
    drop(pass);
    crate::operations::room_revocation::test_faults::fail_retain(&r.room, true);
    let out = retire(&r).await;
    assert!(!out["type"].as_str().unwrap().ends_with("#response"), "{out}");
    let details = out["payload"]["details"]["deliveries"].as_array().unwrap();
    assert_eq!(details.len(), 2, "{out}");
    assert_eq!(details[0]["host"], r.host.did);
    assert_eq!(details[1]["host"], mirror.did);
    assert!(details.iter().all(|d| d["outcome"] == "unreachable"));
    crate::operations::room_revocation::test_faults::fail_retain(&r.room, false);
}

/// A key record `key_id` in `context`, otherwise as the room's signing key's.
async fn named_for_the_room(r: &Retiring, key_id: &str, context: &str) {
    let mut record = key_record(r, &r.room_key).await.unwrap();
    record.key_id = key_id.into();
    record.context_id = Some(context.into());
    r.state
        .keys_ks
        .insert(crate::keys::store_key(key_id), &record)
        .await
        .unwrap();
}

async fn key_record(r: &Retiring, key_id: &str) -> Option<crate::keys::KeyRecord> {
    r.state
        .keys_ks
        .get(crate::keys::store_key(key_id))
        .await
        .unwrap()
}

/// A key named for the room and kept in another context is that context's: retiring the room
/// neither destroys it nor stops its use. One in the room's own context goes.
#[tokio::test]
async fn rooms_owner_retire_0_1_keeps_a_key_of_another_context() {
    let r = retiring(0, true).await;
    let (theirs, ours) = (format!("{}#theirs", r.room), format!("{}#ours", r.room));
    named_for_the_room(&r, &theirs, "elsewhere").await;
    named_for_the_room(&r, &ours, "rooms").await;
    let out = retire(&r).await;
    assert!(out["type"].as_str().unwrap().ends_with("#response"), "{out}");
    assert!(key_record(&r, &ours).await.is_none());
    assert!(
        key_record(&r, &theirs).await.is_some(),
        "another context's key was destroyed"
    );
    assert_eq!(
        crate::operations::key_custody::key_out_of_force(&r.state.keys_ks, &theirs).await,
        None
    );
    assert!(record(&r).await.unwrap().complete());
}

/// The room's keys sign for the access-control entry its DID may have: only one who could
/// write that entry ends them.
#[tokio::test]
async fn rooms_owner_retire_0_1_needs_authority_over_the_rooms_own_entry() {
    use vti_common::acl::{AclEntry, store_acl_entry};
    let r = retiring_with(0, true, true).await;
    let owner = crate::test_support::admin_claims_for_context("rooms");
    let entry = |did: &str, contexts: &[&str]| {
        AclEntry::new(did, crate::acl::Role::Admin, "test")
            .with_contexts(contexts.iter().map(|c| c.to_string()).collect())
    };
    let acl_ks = &r.state.acl_ks;
    store_acl_entry(acl_ks, &entry(&owner.did, &["rooms"])).await.unwrap();
    store_acl_entry(acl_ks, &entry(&r.room, &["rooms", "elsewhere"])).await.unwrap();
    let out = retire_as(&r, &owner, &r.room_key).await;
    assert_eq!(out["payload"]["code"], "permissionDenied", "{out}");
    assert!(record(&r).await.is_none());
    assert!(key_record(&r, &r.room_key).await.is_some());
    assert!(r.host.state.lock().unwrap().lists.is_empty());

    // The same caller, once the entry reaches no further than its own.
    store_acl_entry(acl_ks, &entry(&r.room, &["rooms"])).await.unwrap();
    let out = retire_as(&r, &owner, &r.room_key).await;
    assert!(out["type"].as_str().unwrap().ends_with("#response"), "{out}");
    assert!(key_record(&r, &r.room_key).await.is_none());
}

/// The secret of an internal or an imported key goes with its record; one of another
/// context's key stays.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_key_125_destroys_the_stored_secrets_of_the_rooms_keys() {
    let r = retiring(0, true).await;
    let (inside, brought, theirs) = (
        format!("{}#inside", r.room),
        format!("{}#brought", r.room),
        format!("{}#theirs", r.room),
    );
    crate::test_support::seed_stored_keys(&r.state, "rooms", &inside, &brought).await;
    crate::test_support::seed_stored_keys(&r.state, "elsewhere", &theirs, "unrelated").await;
    let out = retire(&r).await;
    assert!(out["type"].as_str().unwrap().ends_with("#response"), "{out}");
    assert!(key_record(&r, &inside).await.is_none());
    assert!(key_record(&r, &brought).await.is_none());
    assert_eq!(
        crate::test_support::stored_secrets(&r.state).await,
        [format!("internal:{theirs}"), "secret:unrelated".to_string()]
    );
}

/// A retirement stopped once the room is deactivated, its list and its entry kept.
async fn deactivated(r: &Retiring) -> room_retirement::Retirement {
    let (mut rec, pass) = begun(r).await;
    let auth = crate::test_support::super_admin_claims();
    crate::trust_tasks::room_owner_retire::sign_final_list(&r.state, Some(&auth), &mut rec, &pass)
        .await
        .unwrap_or_else(|_| panic!("the final list was not signed"));
    let resolver = r.state.did_resolver.clone().unwrap();
    crate::trust_tasks::room_owner_retire::deactivate_and_publish(
        &r.state, &resolver, &auth.did, &mut rec, &pass,
    )
    .await
    .unwrap_or_else(|_| panic!("the room was not deactivated"));
    rec
}

async fn retire_keys_with(
    r: &Retiring,
    engine: Option<&crate::keys::engine::KeyEngine>,
) -> Result<(), vti_common::error::AppError> {
    room_retirement::retire_keys(
        crate::operations::persona::PersonaStores::from_state(&r.state),
        crate::operations::keys::KeySecrets {
            imported_ks: &r.state.imported_ks,
            internal_ks: &r.state.internal_ks,
            engine,
        },
        &r.state.audit_sink,
        "did:key:zTest",
        &r.room,
        &r.room_key,
    )
    .await
}

/// The room's context stays known when its DID is deleted before the retirement is resumed:
/// another context's key and its secret are kept, and stay usable.
#[tokio::test]
async fn rooms_owner_retire_0_1_resumed_after_the_did_is_gone_keeps_another_contexts_keys() {
    let r = retiring(0, true).await;
    let (inside, brought) = (format!("{}#inside", r.room), format!("{}#brought", r.room));
    crate::test_support::seed_stored_keys(&r.state, "elsewhere", &inside, &brought).await;
    drop(deactivated(&r).await);
    let resolver = r.state.did_resolver.as_ref().unwrap();
    let deps = crate::operations::did_webvh::WebvhDeps::from_app_state(&r.state, resolver);
    let operator = crate::test_support::super_admin_claims();
    crate::operations::did_webvh::delete_did_webvh(&deps, &operator, &r.room, None, "test")
        .await
        .unwrap();
    assert!(key_record(&r, &r.room_key).await.is_none());

    sweep(&r).await;
    assert!(record(&r).await.unwrap().keys_retired);
    for theirs in [&inside, &brought] {
        assert!(key_record(&r, theirs).await.is_some(), "{theirs} was destroyed");
        let refusal =
            crate::operations::key_custody::key_out_of_force(&r.state.keys_ks, theirs).await;
        assert_eq!(refusal, None);
    }
    assert_eq!(
        crate::test_support::stored_secrets(&r.state).await,
        [format!("internal:{inside}"), format!("secret:{brought}")]
    );
}

/// The room's keys are those of its DID's context and of its signing key's, and those of no
/// context: none of them outlives the room.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_key_125_destroys_the_rooms_keys_in_every_context_of_its_own() {
    let r = retiring(0, true).await;
    drop(deactivated(&r).await);
    // Its record says another context than its keys, as a repair of either may leave it.
    let webvh_ks = &r.state.webvh_ks;
    let mut did = crate::webvh_store::get_did(webvh_ks, &r.room).await.unwrap().unwrap();
    did.context_id = "vault".into();
    crate::webvh_store::store_did(webvh_ks, &did).await.unwrap();
    let ours = ["with-the-signing-key", "with-the-did", "in-none"].map(|n| format!("{}#{n}", r.room));
    named_for_the_room(&r, &ours[0], "rooms").await;
    named_for_the_room(&r, &ours[1], "vault").await;
    named_for_the_room(&r, &ours[2], "rooms").await;
    let mut in_none = key_record(&r, &ours[2]).await.unwrap();
    in_none.context_id = None;
    let row = crate::keys::store_key(&ours[2]);
    r.state.keys_ks.insert(row, &in_none).await.unwrap();

    sweep(&r).await;
    assert!(record(&r).await.unwrap().keys_retired);
    for key in &ours {
        assert!(key_record(&r, key).await.is_none(), "{key} outlived the room");
    }
}

/// A key in the owner namespace of the room's DID, kept in another context, is that
/// context's: it is kept, and it stays usable.
#[tokio::test]
async fn rooms_owner_retire_0_1_keeps_a_namespace_key_of_another_context_usable() {
    let r = retiring(0, true).await;
    let handle = vta_keys::owner::ensure_handle(&r.state.keys_ks, &r.room, None)
        .await
        .unwrap();
    let theirs = [vta_keys::owner::storage_id(&handle, "theirs"), "legacy".to_string()];
    for id in &theirs {
        named_for_the_room(&r, id, "elsewhere").await;
        let mut record = key_record(&r, id).await.unwrap();
        record.owner_handle = Some(handle.clone());
        let row = crate::keys::store_key(id);
        r.state.keys_ks.insert(row, &record).await.unwrap();
    }
    let out = retire(&r).await;
    assert!(out["type"].as_str().unwrap().ends_with("#response"), "{out}");
    for id in &theirs {
        assert!(key_record(&r, id).await.is_some());
        let refusal = crate::operations::key_custody::key_out_of_force(&r.state.keys_ks, id).await;
        assert_eq!(refusal, None, "{id}");
    }
}

/// Where the room's mark cannot be read, no key is destroyed.
#[tokio::test]
async fn rooms_owner_retire_0_1_destroys_nothing_under_a_mark_it_cannot_read() {
    let r = retiring(0, true).await;
    let theirs = format!("{}#theirs", r.room);
    named_for_the_room(&r, &theirs, "elsewhere").await;
    drop(deactivated(&r).await);
    let mark = format!("{}did:{}", room_retirement::MARK_PREFIX, r.room);
    r.state.keys_ks.insert_raw(mark, b"unreadable".to_vec()).await.unwrap();
    assert!(retire_keys_with(&r, Some(&r.state.key_engine)).await.is_err());
    assert!(key_record(&r, &theirs).await.is_some());
    assert!(key_record(&r, &r.room_key).await.is_some());
}

/// While a stored secret cannot be told to be a key's, its record stays, and the retirement
/// goes on when it can: the record is all that names the secret.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_key_125_destroys_a_secret_once_it_can_be_read() {
    let r = retiring(0, true).await;
    let (inside, brought) = (format!("{}#inside", r.room), format!("{}#brought", r.room));
    crate::test_support::seed_stored_keys(&r.state, "rooms", &inside, &brought).await;
    drop(deactivated(&r).await);
    // No seed at hand, as when its store does not answer.
    assert!(retire_keys_with(&r, None).await.is_err());
    assert!(key_record(&r, &brought).await.is_some());
    assert!(!record(&r).await.unwrap().keys_retired);

    sweep(&r).await;
    assert!(record(&r).await.unwrap().complete());
    assert!(key_record(&r, &brought).await.is_none());
    let left = crate::test_support::stored_secrets(&r.state).await;
    assert!(left.is_empty(), "{left:?}");
}

/// A key whose stored secret is missing, damaged, or perhaps another record's does not hold
/// the retirement up: its record goes, and that its secret was not found is audited.
#[tokio::test]
async fn rooms_owner_retire_0_1_completes_where_a_stored_secret_is_missing_or_damaged() {
    let r = retiring(0, true).await;
    let named = |n: &str| format!("{}#{n}", r.room);
    let (missing_in, missing) = (named("missing-inside"), named("missing"));
    let (damaged_in, damaged) = (named("damaged-inside"), named("damaged"));
    let (renamed, brought) = (named("renamed"), named("brought"));
    crate::test_support::seed_stored_keys(&r.state, "rooms", &missing_in, &missing).await;
    crate::test_support::seed_stored_keys(&r.state, "rooms", &damaged_in, &damaged).await;
    crate::test_support::seed_stored_keys(&r.state, "rooms", "old-name", &brought).await;
    let (internal_ks, imported_ks) = (&r.state.internal_ks, &r.state.imported_ks);
    let keys_ks = &r.state.keys_ks;
    internal_ks.remove(format!("internal:{missing_in}")).await.unwrap();
    imported_ks.remove(format!("secret:{missing}")).await.unwrap();
    let garbage = || b"damaged".to_vec();
    internal_ks.insert_raw(format!("internal:{damaged_in}"), garbage()).await.unwrap();
    imported_ks.insert_raw(format!("secret:{damaged}"), garbage()).await.unwrap();
    // Renamed by an earlier version, and the record that has its old name does not read.
    let mut record = key_record(&r, "old-name").await.unwrap();
    record.key_id = renamed.clone();
    keys_ks.insert(crate::keys::store_key(&renamed), &record).await.unwrap();
    keys_ks.insert_raw(crate::keys::store_key("old-name"), garbage()).await.unwrap();

    let out = retire(&r).await;
    assert!(out["type"].as_str().unwrap().ends_with("#response"), "{out}");
    let rows = r.state.audit_ks.prefix_iter_raw("").await.unwrap();
    for key in [&missing_in, &missing, &damaged_in, &damaged, &renamed] {
        assert!(key_record(&r, key).await.is_none(), "{key} is still there");
        assert!(
            rows.iter().map(|(_, row)| String::from_utf8_lossy(row)).any(|row| {
                row.contains("key.secret_destroy") && row.contains("failure") && row.contains(key)
            }),
            "no alert for {key}"
        );
    }
    assert!(key_record(&r, &brought).await.is_none());
}

/// A room as [`retiring`] makes it, its owner a persona in the room's own context, so that an
/// administrator of that context acts as it.
async fn owned_in_context() -> Retiring {
    let mut r = retiring(0, false).await;
    let context = crate::contexts::get_context(&r.state.contexts_ks, "rooms")
        .await
        .unwrap()
        .unwrap();
    let path = format!("{}/900'", context.base_path);
    r.member = crate::test_support::seed_holder_key(&r.state, &path, Some("rooms")).await;
    grant(&r.state, &r.room, &r.member).await;
    r
}

/// The DIDs that ask for more than to be the room's owner.
#[derive(Debug, Clone, Copy, PartialEq)]
enum Kind {
    /// Made without the `room` template.
    Plain,
    /// A data room that a context acts as.
    OfAContext,
    /// One that a context acts as under the `did:scid` form of its DID.
    OfAContextByScid,
    /// A data room that is this VTA's own DID.
    Own,
}

async fn owned(kind: Kind) -> Retiring {
    let mut r = owned_in_context().await;
    match kind {
        Kind::Plain => {
            let resolver = r.state.did_resolver.clone().unwrap();
            let created = mint(&r.state, &resolver, "plain", 0, None).await;
            r.room = created.did;
            r.room_key = created.signing_key_id;
            grant(&r.state, &r.room, &r.member).await;
        }
        Kind::OfAContext | Kind::OfAContextByScid => {
            let named = match kind {
                Kind::OfAContext => r.room.clone(),
                _ => vta_sdk::did_scid::scid_forms(&r.room).unwrap().0,
            };
            let mut context = crate::contexts::get_context(&r.state.contexts_ks, "rooms")
                .await
                .unwrap()
                .unwrap();
            context.did = Some(named);
            crate::contexts::store_context(&r.state.contexts_ks, &context)
                .await
                .unwrap();
        }
        Kind::Own => r.state.config.write().await.vta_did = Some(r.room.clone()),
    }
    r
}

/// Retire as the administrator of `context`, or of the whole VTA, whose entry carries what the
/// role does but for `without`.
async fn retire_holding(
    r: &Retiring,
    context: Option<&str>,
    without: &[vti_common::acl::Capability],
) -> Value {
    use crate::auth::standing::{ClaimsSource, with_dispatch};
    let caller = administrator(r, context, without).await;
    let doc = request(
        vta_sdk::trust_tasks::TASK_ROOMS_OWNER_RETIRE_0_1,
        serde_json::json!({
            "roomId": r.room, "signingKeyId": r.room_key, "hosts": [r.host.did],
        }),
    );
    let ask = crate::trust_tasks::room_owner_retire::handle_retire(&r.state, &caller, doc);
    body(with_dispatch(&r.state, ClaimsSource::Entry, &caller, Vec::new(), ask).await)
}

/// The claims of that administrator, whose entry is stored.
async fn administrator(
    r: &Retiring,
    context: Option<&str>,
    without: &[vti_common::acl::Capability],
) -> crate::auth::AuthClaims {
    use vti_common::acl::{AclEntry, Role};
    let did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    let contexts: Vec<String> = context.map(str::to_string).into_iter().collect();
    let mut entry = AclEntry::new(did, Role::Admin, "test").with_contexts(contexts.clone());
    if !without.is_empty() {
        entry = entry.with_capabilities(
            vti_common::acl::derived_capabilities_for_role(&Role::Admin)
                .into_iter()
                .filter(|c| !without.contains(c))
                .collect(),
        );
    }
    vti_common::acl::store_acl_entry(&r.state.acl_ks, &entry)
        .await
        .unwrap();
    crate::auth::AuthClaims {
        did: did.into(),
        allowed_contexts: contexts,
        session_id: "session".into(),
        amr: vec!["did".into()],
        ..crate::test_support::super_admin_claims()
    }
}

fn answered(out: &Value) -> bool {
    out["type"].as_str().unwrap().ends_with("#response")
}

/// Refused for what the caller may do, with `says` in the answer, and nothing done.
async fn assert_refused(r: &Retiring, out: &Value, says: &str) {
    assert_eq!(
        out["payload"]["code"], "permissionDenied",
        "{says}: {out}"
    );
    assert!(out.to_string().contains(says), "{says}: {out}");
    assert_ne!(log_head(r).await["parameters"]["deactivated"], true);
    assert!(r.host.state.lock().unwrap().lists.is_empty());
}

const NO_MINT: &[vti_common::acl::Capability] = &[
    vti_common::acl::Capability::KeyMint,
    vti_common::acl::Capability::KeyExport,
];
const NO_EXPORT: &[vti_common::acl::Capability] = &[vti_common::acl::Capability::KeyExport];

/// VTI-VTA-021: a data room is its owner's to retire, with no right over the identifiers of
/// its context.
#[tokio::test]
async fn rooms_owner_retire_0_1_vti_vta_021_a_data_room_asks_for_no_key_mint() {
    let r = owned_in_context().await;
    let out = retire_holding(&r, Some("rooms"), NO_MINT).await;
    assert!(answered(&out), "{out}");
    assert_eq!(record(&r).await.unwrap().asked, Default::default());
    assert_retired_once(&r).await;
}

/// A DID that is not recognised as a data room, and one that a context acts as, are retired
/// with `key-mint`, and the answer says so.
#[tokio::test]
async fn rooms_owner_retire_0_1_another_did_asks_for_key_mint() {
    for (kind, says) in [
        (Kind::Plain, "does not recognise as a data room"),
        (Kind::OfAContext, "which is the DID of context `rooms`"),
        (Kind::OfAContextByScid, "which is the DID of context `rooms`"),
    ] {
        let r = owned(kind).await;
        let out = retire_holding(&r, Some("rooms"), NO_MINT).await;
        assert_refused(&r, &out, says).await;
        assert_refused(&r, &out, "key-mint").await;
        assert!(record(&r).await.is_none(), "{kind:?}");
        let out = retire_holding(&r, Some("rooms"), NO_EXPORT).await;
        assert!(answered(&out), "{kind:?}: {out}");
        assert_retired_once(&r).await;
    }
}

/// This VTA's own DID is retired by an administrator of the whole VTA with every right only.
#[tokio::test]
async fn rooms_owner_retire_0_1_the_own_did_asks_for_the_whole_vta() {
    let r = owned(Kind::Own).await;
    for (context, without) in [(Some("rooms"), NO_MINT), (Some("rooms"), &[]), (None, NO_EXPORT)] {
        let out = retire_holding(&r, context, without).await;
        assert_refused(&r, &out, "the VTA's own DID").await;
        assert!(record(&r).await.is_none());
    }
    let out = retire_holding(&r, None, &[]).await;
    assert!(answered(&out), "{out}");
    assert_retired_once(&r).await;
}

/// A recorded retirement asks again when it is resumed, and the retry owner carries it on only
/// where the record says that what the DID asks for was held.
#[tokio::test]
async fn rooms_owner_retire_0_1_a_resumed_retirement_asks_again() {
    use crate::operations::room_retirement_rights::Asked;
    use crate::trust_tasks::room_list_delivery::Resumed;
    for kind in [Kind::Plain, Kind::OfAContext, Kind::Own] {
        for listed in [false, true] {
            let r = owned(kind).await;
            let (mut rec, pass) = begun(&r).await;
            if listed {
                crate::trust_tasks::room_owner_retire::sign_final_list(
                    &r.state,
                    Some(&crate::test_support::super_admin_claims()),
                    &mut rec,
                    &pass,
                )
                .await
                .unwrap_or_else(|_| panic!("the final list was not signed"));
            }
            drop(pass);
            let out = retire_holding(&r, Some("rooms"), NO_MINT).await;
            assert_refused(&r, &out, "is not open to").await;
            let swept = sweep(&r).await;
            assert!(
                matches!(&swept[0].1, Resumed::Unsignable { why } if why.contains("repeats the request")),
                "{kind:?}: {swept:?}"
            );
            assert_eq!(record(&r).await.unwrap(), rec, "{kind:?}");
            assert_ne!(log_head(&r).await["parameters"]["deactivated"], true);

            // Held for less than it asks for now, still not; for as much, carried on.
            rec.asked = match kind {
                Kind::Own => Asked::OwnDid,
                _ => Asked::KeyMint,
            };
            if kind == Kind::Own {
                let less = room_retirement::Retirement {
                    asked: Asked::KeyMint,
                    ..rec.clone()
                };
                room_retirement::keep(&r.state.room_groups_ks, &less)
                    .await
                    .unwrap();
                assert!(matches!(sweep(&r).await[0].1, Resumed::Unsignable { .. }));
            }
            room_retirement::keep(&r.state.room_groups_ks, &rec)
                .await
                .unwrap();
            assert_eq!(sweep(&r).await[0].1, Resumed::Done, "{kind:?}");
            assert_retired_once(&r).await;
        }
    }
}

/// A repeat by somebody who holds what the DID asks for carries a recorded retirement on.
#[tokio::test]
async fn rooms_owner_retire_0_1_a_repeat_with_key_mint_carries_it_on() {
    use crate::operations::room_retirement_rights::Asked;
    let r = owned(Kind::Plain).await;
    drop(begun(&r).await);
    let out = retire_holding(&r, Some("rooms"), NO_EXPORT).await;
    assert!(answered(&out), "{out}");
    assert_eq!(record(&r).await.unwrap().asked, Asked::KeyMint);
    assert_retired_once(&r).await;
}

/// A deactivation that is signed and not yet published goes out only where the record covers
/// it, which a repeat by somebody who holds the right brings about.
#[tokio::test]
async fn rooms_owner_retire_0_1_a_signed_deactivation_is_published_only_where_covered() {
    use crate::operations::room_retirement_rights::{Asked, uncovered};
    let r = owned(Kind::Plain).await;
    assert!(answered(&retire_holding(&r, Some("rooms"), NO_EXPORT).await));
    let mut rec = record(&r).await.unwrap();
    rec.deactivation.as_mut().unwrap().serverless = false;
    rec.asked = Asked::Owner;
    room_retirement::keep(&r.state.room_groups_ks, &rec)
        .await
        .unwrap();
    assert!(uncovered(&r.state, &rec).await.unwrap().is_some());

    // Withheld, and said so as an alert.
    let logged = Captured::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer({
            let logged = logged.clone();
            move || logged.clone()
        })
        .with_ansi(false)
        .finish();
    {
        let _guard = tracing::subscriber::set_default(subscriber);
        let mut schedule = Default::default();
        let sent = crate::trust_tasks::room_list_delivery::republish_due(
            &r.state,
            &mut schedule,
            tokio::time::Instant::now(),
        )
        .await
        .unwrap();
        assert!(sent.is_empty());
    }
    let logged = String::from_utf8(logged.0.lock().unwrap().clone()).unwrap();
    assert!(
        logged.lines().any(|l| l.contains("signed and not published")
            && l.contains("security_alert=true")
            && l.contains(&r.room)),
        "{logged}"
    );

    // The step is left to do, so a repeat without the right is refused, not answered.
    let out = retire_holding(&r, Some("rooms"), NO_MINT).await;
    assert_eq!(out["payload"]["code"], "permissionDenied", "{out}");
    assert_eq!(record(&r).await.unwrap().asked, Asked::Owner);
    assert!(answered(&retire_holding(&r, Some("rooms"), NO_EXPORT).await));
    let rec = record(&r).await.unwrap();
    assert_eq!(rec.asked, Asked::KeyMint);
    assert!(uncovered(&r.state, &rec).await.unwrap().is_none());
    // Let go, and so answered from the record for anybody who may ask.
    assert!(answered(&retire_holding(&r, Some("rooms"), NO_MINT).await));
}

#[derive(Clone, Default)]
struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl std::io::Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// A DID with an access-control entry is retired by one who could write that entry, as it is
/// deleted: at the start, and when the retirement is resumed.
#[tokio::test]
async fn rooms_owner_retire_0_1_a_dids_entry_counts_for_its_retirement() {
    use vti_common::acl::{AclEntry, Role, store_acl_entry};
    for kind in [Kind::Plain, Kind::OfAContext] {
        for begun_already in [false, true] {
            let r = owned(kind).await;
            if begun_already {
                drop(begun(&r).await);
            }
            store_acl_entry(&r.state.acl_ks, &AclEntry::new(&r.room, Role::Admin, "test"))
                .await
                .unwrap();
            let out = retire_holding(&r, Some("rooms"), &[]).await;
            assert_refused(&r, &out, "beyond administration of its context").await;
            assert_eq!(record(&r).await.is_some(), begun_already, "{kind:?}");
            let out = retire_holding(&r, None, &[]).await;
            assert!(answered(&out), "{kind:?}: {out}");
            assert_retired_once(&r).await;
        }
    }
}

/// An administrator may be made the owner of a context's DID by its own signatures: a grant
/// signed with that DID's key and stored for its persona. The retirement still asks for the
/// rights over the DID.
#[tokio::test]
async fn rooms_owner_retire_0_1_an_owners_grant_is_not_the_right_over_the_did() {
    use crate::auth::standing::{ClaimsSource, with_dispatch};
    use vta_sdk::trust_tasks as tasks;
    for kind in [Kind::Plain, Kind::OfAContext, Kind::Own] {
        let mut r = owned(kind).await;
        // No grant is held yet.
        for (key, _) in r.state.vault_ks.prefix_iter_raw("").await.unwrap() {
            r.state.vault_ks.remove(key).await.unwrap();
        }
        let context = crate::contexts::get_context(&r.state.contexts_ks, "rooms")
            .await
            .unwrap()
            .unwrap();
        let path = format!("{}/901'", context.base_path);
        r.member = crate::test_support::seed_holder_key(&r.state, &path, Some("rooms")).await;
        let own_document = held_document(&r).await;
        r.state
            .did_resolver
            .as_mut()
            .unwrap()
            .add_did_document(&r.room, serde_json::from_value(own_document).unwrap())
            .await;
        let caller = administrator(&r, Some("rooms"), NO_MINT).await;
        let until =
            vta_sdk::tt_time::rfc3339_secs(crate::clock::now() + crate::clock::days(5)).unwrap();
        for task in [
            tasks::TASK_ROOMS_OWNER_ISSUE_AUTHORITY_0_2,
            tasks::TASK_ROOMS_OWNER_ISSUE_MEMBERSHIP_0_1,
        ] {
            let mut ask = serde_json::json!({ "roomId": r.room, "signingKeyId": r.room_key,
                "subject": r.member, "validUntil": until });
            let authority = task == tasks::TASK_ROOMS_OWNER_ISSUE_AUTHORITY_0_2;
            if authority {
                ask["actions"] = serde_json::json!(["read", "write", "admin"]);
            }
            let doc = request(task, ask);
            let issued = with_dispatch(&r.state, ClaimsSource::Entry, &caller, Vec::new(), async {
                use crate::trust_tasks::room_owner;
                match authority {
                    true => room_owner::handle_issue_authority(&r.state, &caller, doc).await,
                    false => room_owner::handle_issue_membership(&r.state, &caller, doc).await,
                }
            });
            let issued = body(issued.await);
            assert!(answered(&issued), "{kind:?}: {issued}");
            let mut unsigned: Value =
                serde_json::from_str(issued["payload"]["credential"].as_str().unwrap()).unwrap();
            unsigned.as_object_mut().unwrap().remove("proof");
            let sign = crate::trust_tasks::keys::handle_sign_document(
                &r.state,
                &caller,
                request(
                    tasks::TASK_KEYS_SIGN_DOCUMENT_0_6,
                    serde_json::json!({ "keyId": r.room_key, "document": unsigned }),
                ),
            );
            let signed =
                body(with_dispatch(&r.state, ClaimsSource::Entry, &caller, Vec::new(), sign).await);
            assert!(answered(&signed), "{kind:?}: {signed}");
            let keep = crate::trust_tasks::cred_vault::handle_receive(
                &r.state,
                &caller,
                request(
                    tasks::TASK_VAULT_CREDENTIALS_RECEIVE_0_1,
                    serde_json::json!({ "contextId": "rooms",
                        "credential": signed["payload"]["document"] }),
                ),
            );
            let kept = body(with_dispatch(&r.state, ClaimsSource::Entry, &caller, Vec::new(), keep).await);
            assert!(answered(&kept), "{kind:?}: {kept}");
        }
        let out = retire_holding(&r, Some("rooms"), NO_MINT).await;
        assert_refused(&r, &out, "is not open to").await;
        assert!(record(&r).await.is_none(), "{kind:?}");
    }
}

/// The words of a record kept before it said what was asked: nothing more.
#[tokio::test]
async fn rooms_owner_retire_0_1_an_earlier_record_reads_as_asking_nothing_more() {
    let r = owned_in_context().await;
    let (rec, _pass) = begun(&r).await;
    let kept = serde_json::to_value(&rec).unwrap();
    assert!(kept.get("asked").is_none(), "{kept}");
    let read: room_retirement::Retirement = serde_json::from_value(kept).unwrap();
    assert_eq!(read.asked, Default::default());
}

/// A room whose DID was deleted before its retirement ended has no document left to change:
/// what is left is done without a caller. The deletion asked for the rights itself.
#[tokio::test]
async fn rooms_owner_retire_0_1_a_deleted_did_asks_for_nothing_more() {
    let r = retiring(0, true).await;
    assert!(answered(&retire(&r).await));
    let mut rec = record(&r).await.unwrap();
    rec.keys_retired = false;
    room_retirement::keep(&r.state.room_groups_ks, &rec)
        .await
        .unwrap();
    crate::operations::did_webvh::delete_did_webvh(
        &crate::operations::did_webvh::WebvhDeps::from_app_state(
            &r.state,
            r.state.did_resolver.as_ref().unwrap(),
        ),
        &crate::test_support::super_admin_claims(),
        &r.room,
        None,
        "test",
    )
    .await
    .unwrap();
    assert_eq!(
        sweep(&r).await[0].1,
        crate::trust_tasks::room_list_delivery::Resumed::Done
    );
    assert!(record(&r).await.unwrap().complete());
}
