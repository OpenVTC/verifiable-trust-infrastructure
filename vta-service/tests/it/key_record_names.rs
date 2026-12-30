//! A key record is stored under the verification method it signs as. So a new
//! DID's keys take only method ids of that DID, a record is stored only where
//! none is, and a record that does not match its DID is reported.
#![cfg(feature = "webvh")]

use std::collections::BTreeMap;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;
use vta_sdk::keys::KeyRecord;
use vta_sdk::trust_tasks as t;
use vta_service::keys::store_key;
use vta_service::operations::key_record_check::{Problem, check_key_records};
use vta_service::test_support::{
    TestAppContext, build_provisionable_test_app, did_for_seed, sign_as_for, sign_as_test_admin,
    super_admin_claims,
};
use vti_common::acl::{AclEntry, Role, store_acl_entry};

pub(crate) const OWN: &str = "own";
pub(crate) const OTHER: &str = "other";
pub(crate) const CALLER: u8 = 0x61;

pub(crate) struct World {
    router: axum::Router,
    pub(crate) ctx: TestAppContext,
    pub(crate) vta: String,
}

impl World {
    pub(crate) async fn new(role: Role) -> Self {
        let (router, ctx) = build_provisionable_test_app().await;
        let vta = ctx.config.read().await.vta_did.clone().expect("a VTA DID");
        // `first` takes the key hierarchy the test app gave its own context.
        for id in ["first", OWN, OTHER] {
            vta_service::contexts::create_context(&ctx.contexts_ks, id, id)
                .await
                .expect("context");
        }
        for (did, role, contexts) in [
            (did_for_seed(CALLER).0, role, vec![OWN.to_string()]),
            (super_admin_claims().did, Role::Admin, vec![]),
        ] {
            let entry = AclEntry::new(did, role, "test").with_contexts(contexts);
            store_acl_entry(&ctx.acl_ks, &entry).await.expect("entry");
        }
        Self { router, ctx, vta }
    }

    pub(crate) async fn post(&self, token: &str, document: &Value) -> (StatusCode, Value) {
        loop {
            let request = Request::builder()
                .method("POST")
                .uri("/trust-tasks")
                .header("content-type", "application/json")
                .header("x-forwarded-for", "203.0.113.9")
                .header("authorization", format!("Bearer {token}"))
                .body(Body::from(serde_json::to_vec(document).expect("json")))
                .expect("request");
            let response = self.router.clone().oneshot(request).await.expect("sent");
            let status = response.status();
            if status == StatusCode::TOO_MANY_REQUESTS {
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                continue;
            }
            let body = response
                .into_body()
                .collect()
                .await
                .expect("body")
                .to_bytes();
            return (status, serde_json::from_slice(&body).unwrap_or(Value::Null));
        }
    }

    fn task(&self, ty: &str, issuer: &str, payload: Value) -> Value {
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": ty,
            "issuer": issuer,
            "recipient": self.vta,
            "issuedAt": now(),
            "payload": payload,
        })
    }

    /// The caller, whose role is only in the context `own`.
    pub(crate) async fn as_caller(
        &self,
        role: &str,
        ty: &str,
        payload: Value,
    ) -> (StatusCode, Value) {
        let did = did_for_seed(CALLER).0;
        let token = self.ctx.mint_token(&did, role, vec![OWN.into()]).await;
        let mut task = serde_json::from_value(self.task(ty, &did, payload)).expect("task");
        sign_as_for(CALLER, "authentication", &mut task);
        self.post(&token, &serde_json::to_value(&task).expect("json"))
            .await
    }

    pub(crate) async fn as_operator(&self, ty: &str, payload: Value) -> (StatusCode, Value) {
        let did = super_admin_claims().did;
        let token = self.ctx.mint_token(&did, "admin", vec![]).await;
        let mut task = serde_json::from_value(self.task(ty, &did, payload)).expect("task");
        sign_as_test_admin(&mut task);
        self.post(&token, &serde_json::to_value(&task).expect("json"))
            .await
    }

    /// A DID made by the operator in the context `other`.
    pub(crate) async fn others_did(&self) -> String {
        let (status, body) = self
            .as_operator(
                t::TASK_WEBVH_DIDS_CREATE_1_2,
                json!({ "contextId": OTHER, "url": "https://other.example/", "setPrimary": false }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["payload"]["did"].as_str().expect("a DID").to_string()
    }

    pub(crate) async fn create(&self, role: &str, mut more: Value) -> (StatusCode, Value) {
        let payload = more.as_object_mut().expect("object");
        payload.insert("contextId".into(), json!(OWN));
        payload.insert("setPrimary".into(), json!(false));
        payload.insert("scidAlsoKnownAs".into(), json!(false));
        payload
            .entry("url")
            .or_insert(json!("https://own.example/"));
        self.as_caller(role, t::TASK_WEBVH_DIDS_CREATE_1_2, more)
            .await
    }

    /// A key of the caller's own: its id and public half.
    pub(crate) async fn own_key(&self, role: &str) -> (String, String) {
        let (status, body) = self.create(role, json!({})).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let id = body["payload"]["signingKeyId"].as_str().expect("a key");
        (id.into(), self.key(id).await.expect("recorded").public_key)
    }

    pub(crate) async fn key(&self, id: &str) -> Option<KeyRecord> {
        self.ctx.keys_ks.get(store_key(id)).await.expect("read")
    }

    /// Every row of the keys keyspace: records, path counters and the rest.
    pub(crate) async fn rows(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        self.ctx
            .keys_ks
            .prefix_iter_raw("")
            .await
            .expect("rows")
            .into_iter()
            .map(|(k, v)| (k.to_vec(), v.to_vec()))
            .collect()
    }

    pub(crate) async fn findings(&self, own: Option<&str>) -> Vec<(String, Vec<Problem>)> {
        check_key_records(
            &self.ctx.keys_ks,
            &self.ctx.webvh_ks,
            Some(&self.ctx.state.webs_ks),
            own,
        )
        .await
        .expect("checked")
        .into_iter()
        .map(|f| (f.key_id, f.problems))
        .collect()
    }

    pub(crate) async fn sign(&self, key_id: &str) -> (StatusCode, Value) {
        let payload = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b"hello");
        self.as_operator(
            t::TASK_KEYS_SIGN_0_1,
            json!({ "keyId": key_id, "payload": payload, "algorithm": "EdDSA" }),
        )
        .await
    }

    /// Leave the record `id` as a version without these checks could have: as
    /// the caller's own key `key`.
    pub(crate) async fn overwritten(&self, id: &str, key: &str) {
        let mut record = self.key(key).await.expect("the caller's key");
        record.key_id = id.into();
        self.ctx
            .keys_ks
            .insert(store_key(id), &record)
            .await
            .expect("written");
    }

    /// The audit rows of `action`, as stored.
    pub(crate) async fn audit_rows(&self, action: &str) -> Vec<String> {
        self.ctx
            .state
            .audit_ks
            .prefix_iter_raw("log:")
            .await
            .expect("rows")
            .into_iter()
            .map(|(_, row)| String::from_utf8(row.to_vec()).expect("json"))
            .filter(|row| row.contains(&format!("\"{action}\"")))
            .collect()
    }
}

/// An administrator of `context` alone.
pub(crate) fn admin_of(context: &str, seed: u8) -> vti_common::auth::AuthClaims {
    let mut claims = super_admin_claims();
    claims.did = did_for_seed(seed).0;
    claims.allowed_contexts = vec![context.into()];
    claims
}

fn now() -> String {
    vta_sdk::tt_time::now_rfc3339_secs()
}

fn document(method: &str, public_key: &str) -> Value {
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": "{DID}",
        "verificationMethod": [{
            "id": method, "type": "Multikey", "controller": "{DID}",
            "publicKeyMultibase": public_key,
        }],
        "authentication": [method],
        "assertionMethod": [method],
    })
}

/// A template that takes the id of its signing method from a variable.
fn template(name: &str) -> Value {
    json!({
        "schemaVersion": 1, "name": name, "kind": "vtc-host", "requiredVars": ["VM"],
        "document": {
            "id": "{DID}",
            "verificationMethod": [
                { "id": "{VM}", "type": "Multikey", "controller": "{DID}",
                  "publicKeyMultibase": "{SIGNING_KEY_MB}" },
                { "id": "{DID}#key-1", "type": "Multikey", "controller": "{DID}",
                  "publicKeyMultibase": "{KA_KEY_MB}" },
            ],
            "authentication": ["{VM}"], "assertionMethod": ["{VM}"],
            "keyAgreement": ["{DID}#key-1"],
        },
    })
}

/// Method ids that are not the new DID's, `did` being another DID held here.
fn not_the_new_dids(did: &str) -> Vec<String> {
    let scid = did.split(':').nth(2).expect("a SCID");
    vec![
        format!("{did}#key-0"),
        format!("{did}#{{DID}}"),
        format!("{did}#{{SCID}}"),
        format!("did:scid:vh:1:{scid}#key-0"),
        format!("did:scid:vh:1:{scid}?src=other.example#key-0"),
        "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK#key-0".into(),
        "{DID}.example#key-0".into(),
        "{DID}:more#key-0".into(),
        "{DID}/path#key-0".into(),
        "{DID}?q=1#key-0".into(),
        "{DID}#key-0#key-1".into(),
        "{DID}#key-0@1-Qm".into(),
        "{DID}#key 0".into(),
        "{DID}#k\u{435}y-0".into(),
        "{DID}#key-0\n".into(),
        "{DID}#".into(),
        "{DID}".into(),
        "key-0".into(),
        "did:scid:vh:1:{SCID}?src=own.example&more=1#key-0".into(),
        "did:webvh:{SCID}#key-0".into(),
        String::new(),
    ]
}

#[tokio::test]
async fn a_new_did_takes_no_method_id_of_another() {
    for role in [Role::Admin, Role::Initiator] {
        // A document of its own takes the right to give a key out, which an
        // initiator does not have (`operations::key_authority`).
        let a_document = match role {
            Role::Admin => StatusCode::BAD_REQUEST,
            _ => StatusCode::FORBIDDEN,
        };
        let w = World::new(role.clone()).await;
        let role = role.to_string();
        let did = w.others_did().await;
        let (own_key, public_key) = w.own_key(&role).await;
        let (status, body) = w
            .as_operator(
                t::TASK_DID_TEMPLATES_CREATE_3_1,
                json!({ "contextId": OWN, "template": template("named") }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");

        let before = w.rows().await;
        let templated = |id: &str| {
            json!({
                "template": "named", "templateContext": OWN, "templateVars": { "VM": id },
            })
        };
        for id in not_the_new_dids(&did) {
            for (request, refusal) in [
                (
                    json!({ "didDocument": document(&id, &public_key), "signingKeyId": own_key }),
                    a_document,
                ),
                (templated(&id), StatusCode::BAD_REQUEST),
            ] {
                let (status, body) = w.create(&role, request).await;
                assert_eq!(status, refusal, "{id:?}: {body}");
                assert_eq!(w.rows().await, before, "{id:?}");
            }
        }
        // Nor where the method is only embedded, or carries the key as a JWK
        // or in another base.
        let foreign = format!("{did}#key-0");
        let mut embedded = document("{DID}#key-0", "zUnrelated");
        embedded["authentication"] = json!([{
            "id": foreign, "type": "Multikey", "controller": "{DID}",
            "publicKeyMultibase": public_key,
        }]);
        let (_, raw) = multibase::decode(&public_key).expect("multibase");
        let hex = multibase::encode(multibase::Base::Base16Lower, &raw);
        let mut jwk = document(&foreign, &public_key);
        let method = jwk["verificationMethod"][0].as_object_mut().unwrap();
        method.remove("publicKeyMultibase");
        let x = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(&raw[2..]);
        method.insert(
            "publicKeyJwk".into(),
            json!({ "kty": "OKP", "crv": "Ed25519", "x": x, "alg": "EdDSA" }),
        );
        for document in [embedded, document(&foreign, &hex), jwk] {
            let (status, body) = w
                .create(
                    &role,
                    json!({ "didDocument": document, "signingKeyId": own_key }),
                )
                .await;
            assert_eq!(status, a_document, "{document}: {body}");
            assert_eq!(w.rows().await, before);
        }
        assert!(w.findings(None).await.is_empty());
        assert_eq!(w.sign(&foreign).await.0, StatusCode::OK);
    }
}

#[tokio::test]
async fn a_new_did_names_its_own_methods_as_it_likes() {
    let w = World::new(Role::Admin).await;
    let (own_key, public_key) = w.own_key("admin").await;
    for (id, name) in [
        ("{DID}#key-0", "{}#key-0"),
        ("{DID}#key-7", "{}#key-7"),
        ("{DID}#sign.in_1-a~%20b", "{}#sign.in_1-a~%20b"),
        ("did:webvh:{SCID}:own.example#auth", "{}#auth"),
    ] {
        let (status, body) = w
            .create(
                "admin",
                json!({ "didDocument": document(id, &public_key), "signingKeyId": own_key }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{id}: {body}");
        let did = body["payload"]["did"].as_str().unwrap();
        let key_id = name.replace("{}", did);
        assert_eq!(body["payload"]["signingKeyId"], json!(key_id));
        let record = w.key(&key_id).await.expect("recorded as published");
        assert_eq!(record.public_key, public_key);
        assert_eq!(
            body["payload"]["didDocument"]["verificationMethod"][0]["id"],
            json!(key_id)
        );
    }
    // With the DID in its did:scid spelling, and relative.
    for id in ["did:scid:vh:1:{SCID}?src=own.example#auth", "#auth"] {
        let (status, body) = w
            .create(
                "admin",
                json!({ "didDocument": document(id, &public_key), "signingKeyId": own_key }),
            )
            .await;
        if status == StatusCode::OK {
            let key_id = body["payload"]["signingKeyId"].as_str().unwrap();
            let scid = body["payload"]["scid"].as_str().unwrap();
            assert!(
                key_id.contains(scid) && key_id.ends_with("#auth"),
                "{key_id}"
            );
            assert!(w.key(key_id).await.is_some());
        } else {
            assert_eq!(status, StatusCode::BAD_REQUEST, "{id}: {body}");
        }
    }
    assert!(w.findings(None).await.is_empty());
}

#[tokio::test]
async fn two_keys_of_a_new_did_never_take_one_name() {
    let w = World::new(Role::Admin).await;
    let (own_key, public_key) = w.own_key("admin").await;
    let before = w.rows().await.len();
    let (status, body) = w
        .create(
            "admin",
            json!({
                "didDocument": document("{DID}#pre-rotation-0", &public_key),
                "signingKeyId": own_key, "preRotationCount": 1,
            }),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert!(
        w.rows().await.len() <= before + 1,
        "at most a path counter is new"
    );
}

/// Who may store a template a new DID takes its method ids from: the context's
/// own administrators, and for every context a super administrator.
#[tokio::test]
async fn a_template_is_stored_by_an_administrator_of_its_scope() {
    for (role, scope, allowed) in [
        (Role::Admin, Some(OWN), true),
        (Role::Admin, Some(OTHER), false),
        (Role::Admin, None, false),
        (Role::Initiator, Some(OWN), false),
        (Role::Application, Some(OWN), false),
        (Role::Reader, Some(OWN), false),
    ] {
        let w = World::new(role.clone()).await;
        let mut payload = json!({ "template": template("named") });
        if let Some(context) = scope {
            payload["contextId"] = json!(context);
        }
        let (status, body) = w
            .as_caller(&role.to_string(), t::TASK_DID_TEMPLATES_CREATE_3_1, payload)
            .await;
        assert_eq!(
            status == StatusCode::OK,
            allowed,
            "{role} {scope:?}: {status} {body}"
        );
    }
}

/// A record left wrong by an earlier version: reported, never changed, and
/// not carried on by a rotation.
#[tokio::test]
async fn a_record_that_does_not_match_its_did_is_reported_and_left() {
    let w = World::new(Role::Admin).await;
    let did = w.others_did().await;
    let id = format!("{did}#key-0");
    assert!(w.findings(None).await.is_empty());

    let (own_key, public_key) = w.own_key("admin").await;
    w.overwritten(&id, &own_key).await;
    let expected = vec![(
        id.clone(),
        vec![
            Problem::OtherContext {
                recorded: OWN.into(),
                did_is_in: OTHER.into(),
            },
            Problem::OtherKey {
                recorded: public_key.clone(),
            },
        ],
    )];
    let before = w.rows().await;
    assert_eq!(w.findings(None).await, expected);
    assert_eq!(w.findings(Some(&did)).await, expected);

    // The log is unchanged as well as the records.
    let log = |w: &World| {
        let (ks, did) = (w.ctx.webvh_ks.clone(), did.clone());
        async move {
            vta_service::webvh_store::get_did_log(&ks, &did)
                .await
                .unwrap()
        }
    };
    let logged = log(&w).await;
    let (status, body) = w
        .as_operator(t::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0, json!({ "did": did }))
        .await;
    assert!(!status.is_success(), "{status} {body}");
    assert_eq!(log(&w).await, logged);
    for (key, value) in before {
        if key.starts_with(b"key:") {
            assert_eq!(w.rows().await.get(&key), Some(&value));
        }
    }

    // In the DID's own context, only the key is wrong.
    let mut record = w.key(&id).await.unwrap();
    record.context_id = Some(OTHER.into());
    w.ctx.keys_ks.insert(store_key(&id), &record).await.unwrap();
    assert_eq!(
        w.findings(None).await,
        vec![(
            id.clone(),
            vec![Problem::OtherKey {
                recorded: public_key
            }]
        )]
    );
    let (status, _) = w
        .as_operator(t::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0, json!({ "did": did }))
        .await;
    assert!(!status.is_success());
    assert_eq!(log(&w).await, logged);
}

/// A rotated DID has its replaced keys on record, and nothing to report.
#[tokio::test]
async fn a_rotated_did_is_not_reported() {
    let w = World::new(Role::Admin).await;
    let did = w.others_did().await;
    let id = format!("{did}#key-0");
    let old = w.key(&id).await.unwrap();
    let (status, body) = w
        .as_operator(t::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0, json!({ "did": did }))
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_ne!(w.key(&id).await.unwrap().public_key, old.public_key);
    assert!(w.findings(Some(&did)).await.is_empty());
    let kept = w
        .rows()
        .await
        .into_keys()
        .filter(|k| k.starts_with(store_key(&format!("{id}@")).as_bytes()))
        .count();
    assert_eq!(kept, 1);
}

/// The repair without a backup: a new key in the DID's context, published
/// under a new method, and its record named after it.
///
/// `#key-0` is also the key that authorizes the DID's next log entry. The VTA
/// keeps that one apart from the records, so the update is still signed.
#[tokio::test]
async fn a_did_whose_record_was_replaced_is_given_a_new_key() {
    for (own, name, key_type) in [
        (false, "key-0", "ed25519"),
        (true, "key-0", "ed25519"),
        (false, "key-1", "x25519"),
    ] {
        let mut w = World::new(Role::Admin).await;
        let did = w.others_did().await;
        if own {
            w.ctx.config.write().await.vta_did = Some(did.clone());
            w.vta = did.clone();
        }
        let (own_key, _) = w.own_key("admin").await;
        let id = format!("{did}#{name}");
        w.overwritten(&id, &own_key).await;
        assert_eq!(w.findings(Some(&did)).await.len(), 1);

        let (status, body) = published_new_key(&w, &did, name, key_type).await;
        assert_eq!(status, StatusCode::OK, "own={own}: {body}");
        let new = format!("{did}#key-2");
        assert!(w.key(&new).await.is_none());
        let (status, body) = w
            .as_operator(
                t::TASK_WEBVH_DIDS_REALIGN_KEYS_1_0,
                json!({ "did": did, "dryRun": false }),
            )
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(w.key(&new).await.is_some());
        if key_type == "ed25519" {
            assert_eq!(w.sign(&new).await.0, StatusCode::OK);
        }

        // The record that replaced the DID's is no method's now, and is still
        // reported until it can sign nothing.
        assert_eq!(w.findings(Some(&did)).await.len(), 1);
        let (status, body) = w
            .as_operator(t::TASK_KEYS_REVOKE_0_1, json!({ "keyId": id }))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(w.findings(Some(&did)).await, vec![]);

        let (status, body) = w
            .as_operator(t::TASK_WEBVH_DIDS_ROTATE_KEYS_1_0, json!({ "did": did }))
            .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(w.findings(Some(&did)).await, vec![]);
        // The caller's own key is as it was.
        assert_eq!(w.sign(&own_key).await.0, StatusCode::OK);
    }
}

/// Also where the replaced record was all that said where the key is that
/// authorizes the DID's log (a DID made before the VTA kept that key apart):
/// it is derived again from the seed.
#[tokio::test]
async fn the_update_key_of_a_did_is_found_without_its_record() {
    let w = World::new(Role::Admin).await;
    let did = w.others_did().await;
    let mut removed = 0;
    for key in w.rows().await.into_keys() {
        if key.starts_with(b"webvh:") {
            w.ctx.keys_ks.remove(key).await.expect("removed");
            removed += 1;
        }
    }
    assert!(removed > 0);
    let (own_key, _) = w.own_key("admin").await;
    w.overwritten(&format!("{did}#key-0"), &own_key).await;
    let (status, body) = published_new_key(&w, &did, "key-0", "ed25519").await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// Publish a new key of the context `other` as `#key-2` of `did`, in place of
/// `name`.
async fn published_new_key(
    w: &World,
    did: &str,
    name: &str,
    key_type: &str,
) -> (StatusCode, Value) {
    let (status, body) = w
        .as_operator(
            t::TASK_KEYS_CREATE_0_1,
            json!({ "keyType": key_type, "contextId": OTHER, "label": "replacement" }),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let key = &body["payload"];
    let public_key = key
        .pointer("/publicKey")
        .or(key.pointer("/key/publicKey"))
        .and_then(Value::as_str)
        .unwrap_or_else(|| panic!("{body}"))
        .to_string();

    let log = vta_service::webvh_store::get_did_log(&w.ctx.webvh_ks, did)
        .await
        .unwrap()
        .unwrap();
    let last: Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    let renamed = last["state"]
        .to_string()
        .replace(&format!("#{name}"), "#key-2");
    let mut document: Value = serde_json::from_str(&renamed).unwrap();
    for method in document["verificationMethod"].as_array_mut().unwrap() {
        if method["id"] == json!(format!("{did}#key-2")) {
            method["publicKeyMultibase"] = json!(public_key);
        }
    }
    w.as_operator(
        t::TASK_WEBVH_DIDS_UPDATE_1_0,
        json!({ "did": did, "document": document }),
    )
    .await
}

/// The public key the DID resolves to for its method `id`, its multicodec
/// prefix left off.
async fn resolved_key(w: &World, did: &str, id: &str) -> Vec<u8> {
    let resolver = w.ctx.state.did_resolver.as_ref().expect("a resolver");
    let resolved = resolver.resolve(did).await.expect("the DID resolves");
    let document = serde_json::to_value(&resolved.doc).expect("json");
    let method = document["verificationMethod"]
        .as_array()
        .expect("methods")
        .iter()
        .find(|m| m["id"] == json!(id))
        .expect("the method");
    let key = method["publicKeyMultibase"].as_str().expect("a multikey");
    multibase::decode(key).expect("multibase").1[2..].to_vec()
}

/// The X25519 secret this VTA uses for `record`.
async fn x25519_secret(
    w: &World,
    record: &KeyRecord,
) -> affinidi_tdk::secrets_resolver::secrets::Secret {
    use vta_service::keys::derivation::Bip32Extension;
    let seed = vta_service::keys::seeds::load_seed_bytes(
        &w.ctx.keys_ks,
        &**w.ctx.state.key_engine.instance_seed_store(),
        record.seed_id,
    )
    .await
    .expect("the seed");
    vti_common::slip10::ExtendedSigningKey::from_seed(&seed)
        .expect("a root")
        .derive_x25519(&record.derivation_path)
        .expect("the key")
}

/// What a replaced record does to what others see: a signature under the DID's
/// method does not verify with the key the DID resolves to, and a message
/// encrypted to the DID is not opened.
#[tokio::test]
async fn a_replaced_record_neither_signs_nor_decrypts_for_the_did() {
    use affinidi_tdk::affinidi_crypto::jose::key_agreement::{Curve, PublicKeyAgreement};
    use vta_sdk::protocols::key_management::sign::opaque_signing_input;
    use vti_common::auth::authcrypt_test_support::{
        DidKeyParty, authenticate_plaintext, genuine_authcrypt, offline_atm_with,
    };

    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let w = World::new(Role::Admin).await;
    let did = w.others_did().await;
    let (signing, agreement) = (format!("{did}#key-0"), format!("{did}#key-1"));
    let verifies = async || {
        let key: [u8; 32] = resolved_key(&w, &did, &signing)
            .await
            .try_into()
            .expect("32 bytes");
        let (status, body) = w.sign(&signing).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let signature = b64
            .decode(body["payload"]["signature"].as_str().expect("a signature"))
            .expect("base64url");
        ed25519_dalek::VerifyingKey::from_bytes(&key)
            .expect("a key")
            .verify_strict(
                &opaque_signing_input(b"hello"),
                &ed25519_dalek::Signature::from_slice(&signature).expect("a signature"),
            )
            .is_ok()
    };
    let sender = DidKeyParty::from_seed([9; 32]);
    let recipient = PublicKeyAgreement::from_raw_bytes(
        Curve::X25519,
        &resolved_key(&w, &did, &agreement).await,
    )
    .expect("an X25519 key");
    let message = genuine_authcrypt(
        &authenticate_plaintext(&sender.did, &did, "c", "s"),
        &sender,
        (&agreement, &recipient),
    );
    let opens = async || {
        let record = w.key(&agreement).await.expect("a record");
        let mut secret = x25519_secret(&w, &record).await;
        secret.id = agreement.clone();
        let atm = offline_atm_with(&[secret]).await;
        atm.unpack(&message).await.is_ok()
    };
    assert!(verifies().await);
    assert!(opens().await);

    let (own_key, _) = w.own_key("admin").await;
    w.overwritten(&signing, &own_key).await;
    w.overwritten(&agreement, &own_key.replace("#key-0", "#key-1"))
        .await;
    assert!(!verifies().await);
    assert!(!opens().await);
    assert_eq!(w.findings(None).await.len(), 2);
}

/// A new DID is one way to another DID's records; importing its log and
/// deleting it are two more. Neither reaches them from another context.
#[tokio::test]
async fn no_import_or_deletion_reaches_another_contexts_records() {
    let w = World::new(Role::Admin).await;
    let did = w.others_did().await;
    let records = async || {
        let mut rows = w.rows().await;
        rows.retain(|key, _| key.starts_with(b"key:"));
        rows
    };
    let before = records().await;
    assert!(before.len() >= 2);
    let log = vta_service::webvh_store::get_did_log(&w.ctx.webvh_ks, &did)
        .await
        .unwrap()
        .expect("a log");

    let (status, body) = w.create("admin", json!({ "didLog": log })).await;
    assert!(!status.is_success(), "{body}");
    let stored = vta_service::webvh_store::get_did(&w.ctx.webvh_ks, &did)
        .await
        .unwrap()
        .expect("a record");
    assert_eq!(stored.context_id, OTHER);
    assert_eq!(records().await, before);

    let delete = json!({ "did": did });
    let (status, body) = w
        .as_caller("admin", t::TASK_WEBVH_DIDS_DELETE_1_0, delete.clone())
        .await;
    assert!(!status.is_success(), "{body}");

    // As an import by an earlier version left it: the DID's record in the
    // caller's context, its keys in their own.
    let mut taken = stored;
    taken.context_id = OWN.into();
    vta_service::webvh_store::store_did(&w.ctx.webvh_ks, &taken)
        .await
        .unwrap();
    let (status, body) = w
        .as_caller("admin", t::TASK_WEBVH_DIDS_DELETE_1_0, delete)
        .await;
    assert!(!status.is_success(), "{body}");
    assert_eq!(records().await, before);
    assert_eq!(w.sign(&format!("{did}#key-0")).await.0, StatusCode::OK);
}
