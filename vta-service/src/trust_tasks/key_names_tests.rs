//! VTI-B084: free-standing key names are unique per owner
//! (`keys/_shared/0.2` CONVENTIONS §6). One test per requirement.

use serde_json::{Value, json};
use trust_tasks_rs::{TrustTask, TypeUri};

use crate::acl::Role;
use crate::auth::AuthClaims;
use crate::server::AppState;
use crate::test_support::build_signing_test_app_state;

use crate::trust_tasks::keys;

const ALICE: &str = "did:key:z6MkAliceOwnerNamespaceTest";
const BOB: &str = "did:key:z6MkBobOwnerNamespaceTest";

/// A super-admin: reaches every key, so only naming decides what it finds.
fn super_admin(did: &str) -> AuthClaims {
    AuthClaims {
        did: did.into(),
        role: Role::Admin,
        allowed_contexts: vec![],
        session_id: "internal:test".into(),
        amr: vec!["internal".into()],
        ..Default::default()
    }
}

/// An admin of one context, who cannot reach a key outside it.
fn context_admin(did: &str) -> AuthClaims {
    AuthClaims {
        did: did.into(),
        role: Role::Admin,
        allowed_contexts: vec!["elsewhere".into()],
        session_id: "internal:test".into(),
        amr: vec!["internal".into()],
        ..Default::default()
    }
}

/// A fresh derivation path for each key a test mints.
fn next_index() -> u32 {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(100);
    NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
}

/// A refusal's code and message: what a producer could compare between two
/// answers (`inResponseTo` names each request, so it differs by design).
fn refusal(v: &Value) -> (Value, Value) {
    (
        v["payload"]["code"].clone(),
        v["payload"]["message"].clone(),
    )
}

fn doc(uri: &str, payload: Value) -> TrustTask<Value> {
    let uri: TypeUri = uri.parse().expect("a type URI");
    TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload)
}

fn body(out: &crate::trust_tasks::helpers::TrustTaskOutcome) -> Value {
    serde_json::from_slice(&out.body).expect("a JSON document")
}

async fn create(state: &AppState, auth: &AuthClaims, name: &str) -> Value {
    body(
        &keys::handle_create(
            state,
            auth,
            doc(
                vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_2,
                json!({
                    "keyId": name,
                    "keyType": "ed25519",
                    "derivationPath": format!("m/26'/2'/0'/{}'", next_index()),
                }),
            ),
        )
        .await,
    )
}

async fn show(state: &AppState, auth: &AuthClaims, name: &str, owner: Option<&str>) -> Value {
    let mut payload = json!({ "keyId": name });
    if let Some(owner) = owner {
        payload["keyOwner"] = owner.into();
    }
    body(
        &keys::handle_get(
            state,
            auth,
            doc(vta_sdk::trust_tasks::TASK_KEYS_SHOW_0_2, payload),
        )
        .await,
    )
}

async fn sign(state: &AppState, auth: &AuthClaims, name: &str, owner: Option<&str>) -> Value {
    let mut payload = json!({ "keyId": name, "payload": "aGVsbG8", "algorithm": "EdDSA" });
    if let Some(owner) = owner {
        payload["keyOwner"] = owner.into();
    }
    body(
        &keys::handle_sign(
            state,
            auth,
            doc(vta_sdk::trust_tasks::TASK_KEYS_SIGN_0_2, payload),
        )
        .await,
    )
}

async fn revoke(state: &AppState, auth: &AuthClaims, name: &str, owner: Option<&str>) -> Value {
    let mut payload = json!({ "keyId": name });
    if let Some(owner) = owner {
        payload["keyOwner"] = owner.into();
    }
    body(
        &keys::handle_revoke(
            state,
            auth,
            doc(vta_sdk::trust_tasks::TASK_KEYS_REVOKE_0_2, payload),
        )
        .await,
    )
}

fn code(v: &Value) -> Option<&str> {
    v.pointer("/payload/code").and_then(Value::as_str)
}

/// §6.1 item 2: a name another owner took first does not refuse mine, and
/// each owner's name resolves to its own key.
#[tokio::test]
async fn vti_b084_squatting_by_another_owner_no_longer_blocks_a_name() {
    let (state, _dir) = build_signing_test_app_state().await;
    let a = create(&state, &super_admin(ALICE), "signing").await;
    let b = create(&state, &super_admin(BOB), "signing").await;
    let a_key = a.pointer("/payload/key").expect("alice's key");
    let b_key = b.pointer("/payload/key").expect("bob's key");
    assert_eq!(a_key["keyId"], "signing", "{a}");
    assert_eq!(b_key["keyId"], "signing", "{b}");
    assert_eq!(a_key["owner"], ALICE, "{a}");
    assert_eq!(b_key["owner"], BOB, "{b}");
    assert_ne!(a_key["publicKey"], b_key["publicKey"]);

    let mine = show(&state, &super_admin(BOB), "signing", None).await;
    assert_eq!(
        mine["payload"]["key"]["publicKey"], b_key["publicKey"],
        "{mine}"
    );
    assert!(
        mine["payload"]["key"].get("ownerHandle").is_none(),
        "the storage handle never leaves the VTA: {mine}"
    );
}

/// §6.4 last paragraph: `alreadyExists` answers only a name taken in the
/// caller's own namespace.
#[tokio::test]
async fn vti_b084_already_exists_only_within_the_callers_own_namespace() {
    let (state, _dir) = build_signing_test_app_state().await;
    let first = create(&state, &super_admin(ALICE), "signing").await;
    assert!(first.pointer("/payload/key").is_some(), "{first}");
    let again = create(&state, &super_admin(ALICE), "signing").await;
    assert!(again.pointer("/payload/key").is_none(), "{again}");
    assert_eq!(code(&again), Some("keys:alreadyExists"), "{again}");
    let message = again["payload"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("signing"), "{again}");
    assert!(
        !message.contains('/'),
        "no storage id in the refusal: {again}"
    );

    let other = create(&state, &super_admin(BOB), "signing").await;
    assert!(other.pointer("/payload/key").is_some(), "{other}");
}

/// §6.4: a key that exists but is out of the caller's reach is answered
/// exactly as one that does not exist — on `keys/show`, `keys/sign` and
/// `keys/revoke`.
#[tokio::test]
async fn vti_b084_out_of_reach_is_answered_as_absent() {
    let (state, _dir) = build_signing_test_app_state().await;
    create(&state, &super_admin(ALICE), "signing").await;
    let bob = context_admin(BOB);
    // A name in an owner namespace that does not exist, and one in Alice's
    // that does but that Bob, an admin of another context, may not act on.
    let nobody = "did:key:z6MkNobodyOwnsThisNamespace";

    let (seen, absent) = (
        show(&state, &bob, "signing", Some(ALICE)).await,
        show(&state, &bob, "signing", Some(nobody)).await,
    );
    assert_eq!(seen["payload"], json!({ "key": null }), "{seen}");
    assert_eq!(seen["payload"], absent["payload"]);

    let (seen, absent) = (
        sign(&state, &bob, "signing", Some(ALICE)).await,
        sign(&state, &bob, "signing", Some(nobody)).await,
    );
    assert_eq!(code(&seen), Some("keys:notFound"), "{seen}");
    assert_eq!(refusal(&seen), refusal(&absent));

    let (seen, absent) = (
        revoke(&state, &bob, "signing", Some(ALICE)).await,
        revoke(&state, &bob, "signing", Some(nobody)).await,
    );
    assert_eq!(code(&seen), Some("keys:notFound"), "{seen}");
    assert_eq!(refusal(&seen), refusal(&absent));

    // And the key is still there: the refusal changed nothing.
    let still = show(&state, &super_admin(ALICE), "signing", None).await;
    assert_eq!(still["payload"]["key"]["status"], "active", "{still}");
}

/// §6.3 item 2: `keyOwner` reaches another owner's key where policy lets the
/// caller act on it; §6.3 item 1: without it, a name never falls back to
/// another namespace.
#[tokio::test]
async fn vti_b084_key_owner_reaches_another_owners_key_under_policy() {
    let (state, _dir) = build_signing_test_app_state().await;
    create(&state, &super_admin(ALICE), "signing").await;
    let bob = super_admin(BOB);

    let signed = sign(&state, &bob, "signing", Some(ALICE)).await;
    assert!(signed["payload"]["signature"].is_string(), "{signed}");
    assert_eq!(signed["payload"]["keyId"], "signing", "{signed}");

    let own = sign(&state, &bob, "signing", None).await;
    assert_eq!(code(&own), Some("keys:notFound"), "no fallback: {own}");
}

/// §6.3 item 3: a DID URL names its key on its own; `keyOwner` beside it is
/// refused.
#[tokio::test]
async fn vti_b084_a_did_url_with_key_owner_is_invalid() {
    let (state, _dir) = build_signing_test_app_state().await;
    let out = show(
        &state,
        &super_admin(ALICE),
        "did:key:z6MkSomething#key-0",
        Some(BOB),
    )
    .await;
    assert_eq!(code(&out), Some("keys:invalidArgument"), "{out}");
}

/// §6.2 item 3: when an owner's DID rotates, its namespace moves with it, and
/// the old DID no longer names it.
#[tokio::test]
async fn vti_b084_did_rotation_moves_the_namespace() {
    let (state, _dir) = build_signing_test_app_state().await;
    let created = create(&state, &super_admin(ALICE), "signing").await;
    let public_key = created["payload"]["key"]["publicKey"].clone();
    let rotated = "did:key:z6MkAliceAfterRotation";

    crate::operations::keys::owners::carry_owner_namespace(&state.keys_ks, ALICE, rotated).await;

    let after = show(&state, &super_admin(rotated), "signing", None).await;
    assert_eq!(after["payload"]["key"]["publicKey"], public_key, "{after}");
    assert_eq!(after["payload"]["key"]["owner"], rotated, "{after}");

    let old = show(&state, &super_admin(ALICE), "signing", None).await;
    assert_eq!(old["payload"], json!({ "key": null }), "{old}");
    let by_old = show(&state, &super_admin(BOB), "signing", Some(ALICE)).await;
    assert_eq!(by_old["payload"], json!({ "key": null }), "{by_old}");
}

/// The boot migration, the user's option (b): a legacy record goes to the
/// creator the audit log names, and to the VTA where it names none. Records
/// keep their ids; a second run changes nothing.
#[tokio::test]
async fn vti_b084_migration_attributes_legacy_keys_to_their_creator_else_the_vta() {
    use crate::operations::keys::owners::{legacy_owner, migrate_legacy_owners};
    use vta_sdk::keys::{KeyOrigin, KeyRecord, KeyStatus, KeyType};

    // The owner choice, on its own.
    assert_eq!(legacy_owner(Some(ALICE)).as_deref(), Some(ALICE));
    assert_eq!(legacy_owner(None), None);
    assert_eq!(legacy_owner(Some("")), None);

    let (state, _dir) = build_signing_test_app_state().await;
    // `build_signing_test_app_state` has booted no migration; the VTA's own
    // provisioning keys are DID-bound or already the VTA's.
    let now = crate::clock::now();
    for id in ["legacy-alice", "legacy-unknown"] {
        let record = KeyRecord {
            owner: None,
            owner_handle: None,
            key_id: id.into(),
            derivation_path: "m/26'/0'/0'/9'".into(),
            key_type: KeyType::Ed25519,
            status: KeyStatus::Active,
            public_key: format!("z6Mk{id}"),
            label: None,
            context_id: None,
            seed_id: None,
            exportable: None,
            origin: KeyOrigin::Derived,
            purpose: None,
            created_at: now,
            updated_at: now,
        };
        state
            .keys_ks
            .insert(crate::keys::store_key(id), &record)
            .await
            .unwrap();
    }
    let row = vta_sdk::protocols::audit_management::list::AuditLogEntry {
        id: "a1".into(),
        timestamp: 1,
        action: "key.create".into(),
        actor: ALICE.into(),
        resource: Some("legacy-alice".into()),
        outcome: "success".into(),
        channel: None,
        context_id: None,
        detail: None,
    };
    state
        .audit_ks
        .insert(format!("log:{:020}:a1", 1), &row)
        .await
        .unwrap();

    let vta_did = state.config.read().await.vta_did.clone();
    let report = migrate_legacy_owners(&state.keys_ks, &state.audit_ks, vta_did.as_deref())
        .await
        .unwrap();
    assert_eq!(report.to_creator, 1, "{report:?}");
    assert!(report.to_vta >= 1, "{report:?}");

    let alice_view = show(&state, &super_admin(ALICE), "legacy-alice", None).await;
    assert_eq!(alice_view["payload"]["key"]["owner"], ALICE, "{alice_view}");
    assert_eq!(alice_view["payload"]["key"]["keyId"], "legacy-alice");
    let not_bobs = show(&state, &super_admin(BOB), "legacy-alice", None).await;
    assert_eq!(not_bobs["payload"], json!({ "key": null }), "{not_bobs}");

    let vta = vta_did.expect("the test VTA has a DID");
    let vta_view = show(&state, &super_admin(BOB), "legacy-unknown", Some(&vta)).await;
    assert_eq!(vta_view["payload"]["key"]["owner"], vta, "{vta_view}");

    let again = migrate_legacy_owners(&state.keys_ks, &state.audit_ks, Some(&vta))
        .await
        .unwrap();
    assert!(again.already_done, "{again:?}");
}

/// `keys/sign-jws/0.1` from `caller`, naming `name` bare, as the VTC's
/// OpenID4VP verifier names the key it was attached to.
async fn sign_jws_0_1(state: &AppState, caller: &AuthClaims, name: &str) -> Value {
    body(
        &keys::handle_sign_jws(
            state,
            caller,
            doc(
                vta_sdk::trust_tasks::TASK_KEYS_SIGN_JWS_0_1,
                json!({ "keyId": name, "payload": { "aud": "wallet" } }),
            ),
        )
        .await,
    )
}

/// Make `owner`'s namespaced key `name` look as the boot-time migration
/// leaves a key written before owner namespaces: stored under its bare name,
/// with its owner's handle.
async fn as_legacy(state: &AppState, owner: &str, name: &str) {
    let vta_did = state.config.read().await.vta_did.clone();
    let handle = vta_keys::owner::handle_of(&state.keys_ks, owner, vta_did.as_deref())
        .await
        .unwrap()
        .expect("the owner has a namespace");
    let namespaced = vta_keys::owner::storage_id(&handle, name);
    let mut record: vta_sdk::keys::KeyRecord = state
        .keys_ks
        .get(crate::keys::store_key(&namespaced))
        .await
        .unwrap()
        .expect("the key was created");
    record.key_id = name.into();
    record.owner_handle = Some(handle);
    state
        .keys_ks
        .remove(crate::keys::store_key(&namespaced))
        .await
        .unwrap();
    state
        .keys_ks
        .insert(crate::keys::store_key(name), &record)
        .await
        .unwrap();
}

/// The user's decision for VTI-B084 (option (2)): a `keys/*` 0.1 request still
/// reaches a key written before owner namespaces by its bare id, whoever owns
/// it — an administrator's key that the VTC's OpenID4VP verifier signs with
/// over `keys/sign-jws/0.1` — and the ACL and scope checks still decide. A key
/// created under owner namespaces is not reached this way: it needs 0.2 and
/// `keyOwner`.
#[tokio::test]
async fn vti_b084_a_0_1_request_reaches_a_pre_migration_key_of_another_owner_under_the_acl() {
    let (state, _dir) = build_signing_test_app_state().await;
    let admin = super_admin(ALICE);

    // An administrator's key from before owner namespaces.
    let created = create(&state, &admin, "verifier-key").await;
    assert!(code(&created).is_none(), "{created}");
    as_legacy(&state, ALICE, "verifier-key").await;

    // A different caller the ACL lets reach it signs with it over 0.1.
    let signed = sign_jws_0_1(&state, &super_admin(BOB), "verifier-key").await;
    assert!(
        signed["payload"]["jws"]
            .as_str()
            .is_some_and(|j| j.split('.').count() == 3),
        "{signed}"
    );

    // One the ACL keeps out of the key's scope is still refused.
    let out_of_scope = sign_jws_0_1(&state, &context_admin(BOB), "verifier-key").await;
    assert!(out_of_scope["payload"]["jws"].is_null(), "{out_of_scope}");
    assert!(code(&out_of_scope).is_some(), "{out_of_scope}");

    // A key created under owner namespaces is not reached by a bare 0.1 name
    // from another caller, however wide its reach.
    let created = create(&state, &admin, "new-verifier-key").await;
    assert!(code(&created).is_none(), "{created}");
    let not_legacy = sign_jws_0_1(&state, &super_admin(BOB), "new-verifier-key").await;
    assert!(not_legacy["payload"]["jws"].is_null(), "{not_legacy}");

    // The caller's own key of the same name wins over the legacy one.
    let bobs = create(&state, &super_admin(BOB), "verifier-key").await;
    assert!(code(&bobs).is_none(), "{bobs}");
    // Ed25519 is deterministic: the same header and claims give the same JWS
    // exactly when the key is the same.
    let own = sign_jws_0_1(&state, &super_admin(BOB), "verifier-key").await;
    let own = own["payload"]["jws"].as_str().expect("a JWS").to_string();
    let legacy = signed["payload"]["jws"].as_str().unwrap();
    assert_ne!(
        own, legacy,
        "the caller's own key signed, not the legacy one"
    );
}

/// `keys/sign/0.2` and `keys/sign-jws/0.1` end to end with an ML-DSA-65 key
/// minted over `keys/create/0.2`: each answer conforms to its pinned response
/// schema (whose algorithm enums list `ML-DSA-65`), and its signature verifies
/// under the key the VTA published for it.
#[tokio::test]
async fn an_ml_dsa_key_signs_over_keys_sign_and_keys_sign_jws() {
    use base64::Engine as _;
    let (state, _dir) = build_signing_test_app_state().await;
    let admin = super_admin(ALICE);
    let created = body(
        &keys::handle_create(
            &state,
            &admin,
            doc(
                vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_2,
                json!({
                    "keyId": "pq-key",
                    "keyType": "mldsa65",
                    "derivationPath": format!("m/26'/2'/0'/{}'", next_index()),
                }),
            ),
        )
        .await,
    );
    let public = created["payload"]["key"]["publicKey"]
        .as_str()
        .unwrap_or_else(|| panic!("the created key's public key: {created}"));
    let key = vta_sdk::jws::JwsKey::from_did_key(&format!("did:key:{public}")).unwrap();
    assert!(matches!(key, vta_sdk::jws::JwsKey::MlDsa65(_)), "{key:?}");

    let outcome = keys::handle_sign(
        &state,
        &admin,
        doc(
            vta_sdk::trust_tasks::TASK_KEYS_SIGN_0_2,
            json!({ "keyId": "pq-key", "payload": "aGVsbG8", "algorithm": "ML-DSA-65" }),
        ),
    )
    .await;
    assert_eq!(
        crate::test_support::response_conformance::observe(outcome.status, &outcome.body)
            .map(|b| String::from_utf8_lossy(&b).into_owned()),
        None,
        "keys/sign conforms to its response schema"
    );
    let signed = body(&outcome);
    assert_eq!(signed["payload"]["algorithm"], "ML-DSA-65", "{signed}");
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(signed["payload"]["signature"].as_str().unwrap())
        .unwrap();
    key.verify_signature(
        &vta_sdk::protocols::key_management::sign::opaque_signing_input(b"hello"),
        &signature,
    )
    .expect("the keys/sign signature verifies");

    let outcome = keys::handle_sign_jws(
        &state,
        &admin,
        doc(
            vta_sdk::trust_tasks::TASK_KEYS_SIGN_JWS_0_1,
            json!({ "keyId": "pq-key", "payload": { "aud": "wallet" } }),
        ),
    )
    .await;
    assert_eq!(
        crate::test_support::response_conformance::observe(outcome.status, &outcome.body)
            .map(|b| String::from_utf8_lossy(&b).into_owned()),
        None,
        "keys/sign-jws conforms to its response schema"
    );
    let signed = body(&outcome);
    assert_eq!(signed["payload"]["alg"], "ML-DSA-65", "{signed}");
    let claims = key
        .verify_compact(signed["payload"]["jws"].as_str().unwrap())
        .expect("the JWS verifies under the key");
    assert_eq!(claims["aud"], "wallet");
}

/// The key-type refusals ML-DSA support moved: an ML-DSA key now signs a JWS,
/// so `keys/sign-jws:keyTypeUnsupported` is what a key-agreement key gets; and
/// `keys/sign-csr`, whose pinned versions certify Ed25519 and P-256 only,
/// still refuses an ML-DSA key with `keys/sign-csr:keyTypeUnsupported` rather
/// than certifying it under a wrong `subjectPublicKeyInfo`.
#[tokio::test]
async fn sign_jws_and_sign_csr_answer_key_type_unsupported_for_a_key_they_cannot_use() {
    let (state, _dir) = build_signing_test_app_state().await;
    let admin = super_admin(ALICE);
    for (name, key_type) in [("pq-csr", "mldsa44"), ("agreement", "x25519")] {
        let created = body(
            &keys::handle_create(
                &state,
                &admin,
                doc(
                    vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_2,
                    json!({
                        "keyId": name,
                        "keyType": key_type,
                        "derivationPath": format!("m/26'/2'/0'/{}'", next_index()),
                    }),
                ),
            )
            .await,
        );
        assert!(code(&created).is_none(), "{created}");
    }

    let csr = body(
        &keys::handle_sign_csr(
            &state,
            &admin,
            doc(
                vta_sdk::trust_tasks::TASK_KEYS_SIGN_CSR_0_1,
                json!({ "keyId": "pq-csr", "subject": [{ "type": "CN", "value": "PQ" }] }),
            ),
        )
        .await,
    );
    assert_eq!(
        code(&csr),
        Some("keys/sign-csr:keyTypeUnsupported"),
        "{csr}"
    );

    let jws = body(
        &keys::handle_sign_jws(
            &state,
            &admin,
            doc(
                vta_sdk::trust_tasks::TASK_KEYS_SIGN_JWS_0_1,
                json!({ "keyId": "agreement", "payload": { "aud": "wallet" } }),
            ),
        )
        .await,
    );
    assert_eq!(
        code(&jws),
        Some("keys/sign-jws:keyTypeUnsupported"),
        "{jws}"
    );
}

/// `keys/_shared/0.3` (tt-tf #1531): an ML-DSA-87 key is created at
/// `keys/create/0.3`, signs at `keys/sign/0.3` and `keys/sign-jws/0.3`, and is
/// listed by `keys/list/0.4` and shown by `keys/show/0.3`. A version before
/// `keys/_shared/0.3` cannot name `mldsa87` or carry an `ML-DSA-87` signature:
/// `keys/list/0.3` leaves the key out, `keys/show/0.2` answers it absent,
/// `keys/export-secret/0.2` and `keys/set-exportability/0.2` refuse it
/// `notFound` before acting, and `keys/sign-jws/0.2` refuses it
/// `keyTypeUnsupported`. Every answer conforms to its pinned response schema.
#[tokio::test]
#[allow(deprecated)] // the superseded versions, still served
async fn an_ml_dsa_87_key_is_served_only_over_keys_shared_0_3() {
    use base64::Engine as _;
    use vta_sdk::trust_tasks as t;
    let (state, _dir) = build_signing_test_app_state().await;
    let admin = super_admin(ALICE);
    let conforms = |out: &crate::trust_tasks::helpers::TrustTaskOutcome, what: &str| {
        assert_eq!(
            crate::test_support::response_conformance::observe(out.status, &out.body)
                .map(|b| String::from_utf8_lossy(&b).into_owned()),
            None,
            "{what} conforms to its response schema"
        );
    };

    let out = keys::handle_create(
        &state,
        &admin,
        doc(
            t::TASK_KEYS_CREATE_0_3,
            json!({
                "keyId": "pq87",
                "keyType": "mldsa87",
                "derivationPath": format!("m/26'/2'/0'/{}'", next_index()),
            }),
        ),
    )
    .await;
    conforms(&out, "keys/create/0.3");
    let created = body(&out);
    assert_eq!(created["payload"]["key"]["keyType"], "mldsa87", "{created}");
    let public = created["payload"]["key"]["publicKey"].as_str().unwrap();
    let key = vta_sdk::jws::JwsKey::from_did_key(&format!("did:key:{public}")).unwrap();

    // keys/sign/0.3.
    let out = keys::handle_sign(
        &state,
        &admin,
        doc(
            t::TASK_KEYS_SIGN_0_3,
            json!({ "keyId": "pq87", "payload": "aGVsbG8", "algorithm": "ML-DSA-87" }),
        ),
    )
    .await;
    conforms(&out, "keys/sign/0.3");
    let signed = body(&out);
    assert_eq!(signed["payload"]["algorithm"], "ML-DSA-87", "{signed}");
    let signature = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(signed["payload"]["signature"].as_str().unwrap())
        .unwrap();
    key.verify_signature(
        &vta_sdk::protocols::key_management::sign::opaque_signing_input(b"hello"),
        &signature,
    )
    .expect("the keys/sign signature verifies");

    // keys/sign-jws: 0.3 signs, 0.2 cannot carry the `alg`.
    let jws_at = |uri: &'static str| {
        keys::handle_sign_jws(
            &state,
            &admin,
            doc(
                uri,
                json!({ "keyId": "pq87", "payload": { "aud": "wallet" } }),
            ),
        )
    };
    let out = jws_at(t::TASK_KEYS_SIGN_JWS_0_3).await;
    conforms(&out, "keys/sign-jws/0.3");
    let signed = body(&out);
    assert_eq!(signed["payload"]["alg"], "ML-DSA-87", "{signed}");
    key.verify_compact(signed["payload"]["jws"].as_str().unwrap())
        .expect("the JWS verifies under the key");
    let refused = body(&jws_at(t::TASK_KEYS_SIGN_JWS_0_2).await);
    assert_eq!(
        code(&refused),
        Some("keys/sign-jws:keyTypeUnsupported"),
        "{refused}"
    );

    // keys/list: 0.4 lists it, 0.3 leaves it out.
    let listed = |uri: &'static str| {
        let state = &state;
        let admin = &admin;
        async move {
            let out = keys::handle_list(state, admin, doc(uri, json!({}))).await;
            conforms(&out, uri);
            body(&out)["payload"]["keys"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k["keyId"] == "pq87")
        }
    };
    assert!(listed(t::TASK_KEYS_LIST_0_4).await);
    assert!(!listed(t::TASK_KEYS_LIST_0_3).await);

    // keys/show: 0.3 shows it, 0.2 answers absent.
    let out = keys::handle_get(
        &state,
        &admin,
        doc(t::TASK_KEYS_SHOW_0_3, json!({ "keyId": "pq87" })),
    )
    .await;
    conforms(&out, "keys/show/0.3");
    assert_eq!(body(&out)["payload"]["key"]["keyType"], "mldsa87");
    let out = keys::handle_get(
        &state,
        &admin,
        doc(t::TASK_KEYS_SHOW_0_2, json!({ "keyId": "pq87" })),
    )
    .await;
    conforms(&out, "keys/show/0.2");
    assert!(body(&out)["payload"]["key"].is_null(), "{}", body(&out));

    // keys/set-exportability/0.2 and keys/export-secret/0.2: not found, and
    // nothing changed.
    let out = keys::handle_set_exportability(
        &state,
        &admin,
        doc(
            t::TASK_KEYS_SET_EXPORTABILITY_0_2,
            json!({ "keyId": "pq87", "exportable": true }),
        ),
    )
    .await;
    assert_eq!(code(&body(&out)), Some("keys:notFound"), "{}", body(&out));
    let out = keys::handle_export_secret(
        &state,
        &admin,
        doc(t::TASK_KEYS_EXPORT_SECRET_0_2, json!({ "keyId": "pq87" })),
    )
    .await;
    assert_eq!(code(&body(&out)), Some("keys:notFound"), "{}", body(&out));
}

/// `keys/_shared/0.4`: an ML-KEM-1024 key is created at `keys/create/0.4`,
/// listed by `keys/list/0.5` and shown by `keys/show/0.4`. A version before it
/// cannot name `mlkem1024`: `keys/create/0.3` refuses it, `keys/list/0.4`
/// leaves the key out, `keys/show/0.3` answers it absent, and
/// `keys/export-secret/0.3` and `keys/set-exportability/0.3` refuse it
/// `notFound`. It never signs. Every answer conforms to its pinned schema.
#[tokio::test]
#[allow(deprecated)] // the superseded versions, still served
async fn an_ml_kem_1024_key_is_served_only_over_keys_shared_0_4() {
    use vta_sdk::trust_tasks as t;
    let (state, _dir) = build_signing_test_app_state().await;
    let admin = super_admin(ALICE);
    let conforms = |out: &crate::trust_tasks::helpers::TrustTaskOutcome, what: &str| {
        assert_eq!(
            crate::test_support::response_conformance::observe(out.status, &out.body)
                .map(|b| String::from_utf8_lossy(&b).into_owned()),
            None,
            "{what} conforms to its response schema"
        );
    };
    let create = |uri: &'static str, key_id: &'static str| {
        keys::handle_create(
            &state,
            &admin,
            doc(
                uri,
                json!({
                    "keyId": key_id,
                    "keyType": "mlkem1024",
                    "derivationPath": format!("m/26'/2'/0'/{}'", next_index()),
                }),
            ),
        )
    };

    let refused = body(&create(t::TASK_KEYS_CREATE_0_3, "kem-early").await);
    assert_eq!(code(&refused), Some("keys:invalidArgument"), "{refused}");

    let out = create(t::TASK_KEYS_CREATE_0_4, "kem").await;
    conforms(&out, "keys/create/0.4");
    let created = body(&out);
    assert_eq!(
        created["payload"]["key"]["keyType"], "mlkem1024",
        "{created}"
    );

    let out = keys::handle_sign(
        &state,
        &admin,
        doc(
            t::TASK_KEYS_SIGN_0_3,
            json!({ "keyId": "kem", "payload": "aGVsbG8" }),
        ),
    )
    .await;
    assert!(
        code(&body(&out)).is_some(),
        "an ML-KEM key signed: {}",
        body(&out)
    );

    let listed = |uri: &'static str| {
        let state = &state;
        let admin = &admin;
        async move {
            let out = keys::handle_list(state, admin, doc(uri, json!({}))).await;
            conforms(&out, uri);
            body(&out)["payload"]["keys"]
                .as_array()
                .unwrap()
                .iter()
                .any(|k| k["keyId"] == "kem")
        }
    };
    assert!(listed(t::TASK_KEYS_LIST_0_5).await);
    assert!(!listed(t::TASK_KEYS_LIST_0_4).await);

    let show =
        |uri: &'static str| keys::handle_get(&state, &admin, doc(uri, json!({ "keyId": "kem" })));
    let out = show(t::TASK_KEYS_SHOW_0_4).await;
    conforms(&out, "keys/show/0.4");
    assert_eq!(body(&out)["payload"]["key"]["keyType"], "mlkem1024");
    let out = show(t::TASK_KEYS_SHOW_0_3).await;
    conforms(&out, "keys/show/0.3");
    assert!(body(&out)["payload"]["key"].is_null(), "{}", body(&out));

    let out = keys::handle_set_exportability(
        &state,
        &admin,
        doc(
            t::TASK_KEYS_SET_EXPORTABILITY_0_3,
            json!({ "keyId": "kem", "exportable": true }),
        ),
    )
    .await;
    assert_eq!(code(&body(&out)), Some("keys:notFound"), "{}", body(&out));
    let out = keys::handle_export_secret(
        &state,
        &admin,
        doc(t::TASK_KEYS_EXPORT_SECRET_0_3, json!({ "keyId": "kem" })),
    )
    .await;
    assert_eq!(code(&body(&out)), Some("keys:notFound"), "{}", body(&out));
}

// ── keys/rename/0.2 consumer item 3a ────────────────────────────────────

/// A `keys/rename` request at `uri` from `caller`.
async fn rename(
    state: &AppState,
    caller: &AuthClaims,
    uri: &str,
    key_id: &str,
    owner: Option<&str>,
    new_key_id: &str,
) -> Value {
    let mut payload = json!({ "keyId": key_id, "newKeyId": new_key_id });
    if let Some(owner) = owner {
        payload["keyOwner"] = owner.into();
    }
    body(&keys::handle_rename(state, caller, doc(uri, payload)).await)
}

/// Store a key record at `key_id` with `purpose`, in context `test-ctx`.
async fn plant(state: &AppState, key_id: &str, purpose: vta_sdk::keys::KeyPurpose) {
    vta_keys::save_key_record(
        &state.keys_ks,
        key_id,
        &format!("m/26'/2'/0'/{}'", next_index()),
        vta_sdk::keys::KeyType::Ed25519,
        "z6MkPlantedRenameKey",
        key_id,
        Some("test-ctx"),
        None,
        purpose,
    )
    .await
    .unwrap();
}

const RENAME_0_2: &str = vta_sdk::trust_tasks::TASK_KEYS_RENAME_0_2;
const DID_VM: &str = "did:webvh:QmScid:example.com#key-0";

/// Item 3a, first case: a verification method or an update key of a DID
/// document the VTA maintains is refused `keys:invalidArgument` with the fix
/// in the message, and stays where it is.
#[tokio::test]
async fn keys_rename_0_2_refuses_a_did_documents_key_as_invalid_argument() {
    use vta_sdk::keys::KeyPurpose;
    let (state, _dir) = build_signing_test_app_state().await;
    for (id, purpose) in [
        (DID_VM, KeyPurpose::DidVerificationMethod),
        (
            "did:webvh:QmScid:example.com#pre-rotation-0",
            KeyPurpose::DidUpdate,
        ),
    ] {
        plant(&state, id, purpose).await;
        let out = rename(&state, &super_admin(ALICE), RENAME_0_2, id, None, "bare").await;
        assert_eq!(code(&out), Some("keys:invalidArgument"), "{out}");
        assert!(
            out["payload"]["message"]
                .as_str()
                .is_some_and(|m| m.contains("realign-keys")),
            "the refusal names the fix: {out}"
        );
        let still: Option<vta_sdk::keys::KeyRecord> =
            state.keys_ks.get(crate::keys::store_key(id)).await.unwrap();
        assert!(still.is_some(), "{id} stays at its DID URL");
    }
}

/// Item 3a: the DID-bound check is decided only for a key within the caller's
/// reach. One out of reach is `keys:notFound`, the same answer as a key that
/// does not exist.
#[tokio::test]
async fn keys_rename_0_2_answers_an_unreachable_did_documents_key_as_absent() {
    let (state, _dir) = build_signing_test_app_state().await;
    plant(
        &state,
        DID_VM,
        vta_sdk::keys::KeyPurpose::DidVerificationMethod,
    )
    .await;
    let bob = context_admin(BOB);
    let seen = rename(&state, &bob, RENAME_0_2, DID_VM, None, "bare").await;
    let absent = rename(
        &state,
        &bob,
        RENAME_0_2,
        "did:webvh:QmScid:example.com#key-9",
        None,
        "bare",
    )
    .await;
    assert_eq!(code(&seen), Some("keys:notFound"), "{seen}");
    assert_eq!(code(&absent), Some("keys:notFound"), "{absent}");
}

/// Item 3a, second case: a `newKeyId` that is a DID URL is
/// `keys:invalidArgument`, whatever key `keyId` names.
#[tokio::test]
async fn keys_rename_0_2_refuses_a_did_url_new_key_id_as_invalid_argument() {
    let (state, _dir) = build_signing_test_app_state().await;
    create(&state, &super_admin(ALICE), "signing").await;
    for key_id in ["signing", "no-such-key"] {
        let out = rename(
            &state,
            &super_admin(ALICE),
            RENAME_0_2,
            key_id,
            None,
            "did:web:example.com#key-0",
        )
        .await;
        assert_eq!(code(&out), Some("keys:invalidArgument"), "{out}");
    }
}

/// Item 3a, third case: a DID URL `keyId` with `keyOwner`
/// (CONVENTIONS §6.3 item 3).
#[tokio::test]
async fn keys_rename_0_2_refuses_a_did_url_key_id_with_key_owner_as_invalid_argument() {
    let (state, _dir) = build_signing_test_app_state().await;
    let out = rename(
        &state,
        &super_admin(ALICE),
        RENAME_0_2,
        "did:key:z6MkSomething#key-0",
        Some(BOB),
        "bare",
    )
    .await;
    assert_eq!(code(&out), Some("keys:invalidArgument"), "{out}");
}

/// Item 2: `permissionDenied` is decided first, before any of item 3a.
#[tokio::test]
async fn keys_rename_0_2_permission_denied_comes_first() {
    let (state, _dir) = build_signing_test_app_state().await;
    plant(
        &state,
        DID_VM,
        vta_sdk::keys::KeyPurpose::DidVerificationMethod,
    )
    .await;
    let reader = AuthClaims {
        did: BOB.into(),
        role: Role::Reader,
        allowed_contexts: vec!["test-ctx".into()],
        session_id: "internal:test".into(),
        amr: vec!["internal".into()],
        ..Default::default()
    };
    for (key_id, owner, new) in [
        (DID_VM, None, "bare"),
        ("signing", None, "did:web:example.com#key-0"),
        ("did:key:z6MkSomething#key-0", Some(ALICE), "bare"),
    ] {
        let out = rename(&state, &reader, RENAME_0_2, key_id, owner, new).await;
        assert_eq!(code(&out), Some("permissionDenied"), "{out}");
    }
}

/// A `did:key` document is derived from its key and maintained by no one, so
/// its key is still renamed.
#[tokio::test]
async fn keys_rename_0_2_still_renames_a_did_key_identity_key() {
    let (state, _dir) = build_signing_test_app_state().await;
    let id = "did:key:z6MkIdentity#z6MkIdentity";
    plant(&state, id, vta_sdk::keys::KeyPurpose::DidKeyIdentity).await;
    let out = rename(
        &state,
        &super_admin(ALICE),
        RENAME_0_2,
        id,
        None,
        "identity",
    )
    .await;
    assert_eq!(out["payload"]["keyId"], "identity", "{out}");
}

/// `keys/rename/0.1` declares no `keys:invalidArgument`, so the same refusal
/// stays `malformedRequest` there.
#[tokio::test]
async fn keys_rename_0_1_keeps_malformed_request_for_a_did_documents_key() {
    let (state, _dir) = build_signing_test_app_state().await;
    plant(
        &state,
        DID_VM,
        vta_sdk::keys::KeyPurpose::DidVerificationMethod,
    )
    .await;
    let out = rename(
        &state,
        &super_admin(ALICE),
        vta_sdk::trust_tasks::TASK_KEYS_RENAME_0_1,
        DID_VM,
        None,
        "bare",
    )
    .await;
    assert_eq!(code(&out), Some("malformedRequest"), "{out}");
}

/// `keys/sign-http-message/0.1` end to end at the handler: an Ed25519 key's
/// answer is the generated response (the base ends with its
/// `@signature-params` line), and each declared refusal reaches the wire under
/// its own code — `componentInvalid` with the component's index.
#[tokio::test]
async fn sign_http_message_answers_and_refuses_under_its_declared_codes() {
    let (state, _dir) = build_signing_test_app_state().await;
    let admin = super_admin(ALICE);
    for (name, key_type) in [("agent-ed", "ed25519"), ("pq-http", "mldsa44")] {
        let created = body(
            &keys::handle_create(
                &state,
                &admin,
                doc(
                    vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_2,
                    json!({
                        "keyId": name,
                        "keyType": key_type,
                        "derivationPath": format!("m/26'/2'/0'/{}'", next_index()),
                    }),
                ),
            )
            .await,
        );
        assert!(code(&created).is_none(), "{created}");
    }
    let sign = |key: &'static str, components: Value| {
        let state = &state;
        let admin = &admin;
        async move {
            body(
                &keys::handle_sign_http_message(
                    state,
                    admin,
                    doc(
                        vta_sdk::trust_tasks::TASK_KEYS_SIGN_HTTP_MESSAGE_0_1,
                        json!({
                            "keyId": key,
                            "messageType": "request",
                            "components": components,
                            "lifetime": 60,
                        }),
                    ),
                )
                .await,
            )
        }
    };
    let origin = json!([
        { "component": "@method", "value": "GET" },
        { "component": "@authority", "value": "example.com" },
    ]);

    let signed = sign("agent-ed", origin.clone()).await;
    assert!(code(&signed).is_none(), "{signed}");
    assert_eq!(signed["payload"]["algorithm"], "ed25519");
    assert_eq!(signed["payload"]["keyId"], "agent-ed");
    let base = signed["payload"]["signatureBase"].as_str().unwrap();
    assert!(
        base.starts_with("\"@method\": GET\n\"@authority\": example.com\n\"@signature-params\": "),
        "{base}"
    );
    assert!(
        signed["payload"]["signature"]
            .as_str()
            .unwrap()
            .starts_with("sig1=:"),
        "{signed}"
    );

    let refused = sign("pq-http", origin).await;
    assert_eq!(
        code(&refused),
        Some("keys/sign-http-message:keyTypeUnsupported"),
        "{refused}"
    );

    let refused = sign(
        "agent-ed",
        json!([{ "component": "@method", "value": "GET" }]),
    )
    .await;
    assert_eq!(
        code(&refused),
        Some("keys/sign-http-message:originNotCovered"),
        "{refused}"
    );

    let refused = sign(
        "agent-ed",
        json!([
            { "component": "@authority", "value": "example.com" },
            { "component": "@authority", "value": "example.com" },
        ]),
    )
    .await;
    assert_eq!(
        code(&refused),
        Some("keys/sign-http-message:componentInvalid"),
        "{refused}"
    );
    assert_eq!(refused["payload"]["details"]["index"], 1, "{refused}");

    // A revoked key signs nothing.
    let revoked = revoke(&state, &admin, "agent-ed", None).await;
    assert!(code(&revoked).is_none(), "{revoked}");
    let refused = sign(
        "agent-ed",
        json!([{ "component": "@authority", "value": "example.com" }]),
    )
    .await;
    assert_eq!(
        code(&refused),
        Some("keys/sign-http-message:failedPrecondition"),
        "{refused}"
    );
}
