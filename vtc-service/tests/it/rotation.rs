//! Integration coverage for `POST /v1/members/me/rotate/*`
//! (Phase 2 M2.15.1, `did:key` path only).

use std::sync::Arc;
use vtc_service::clock;

use affinidi_status_list::StatusPurpose;
use axum::http::StatusCode;
use ed25519_dalek::{Signer, SigningKey};
use serde::Serialize;
use serde_json::{Value, json};
use vti_common::auth::session::{Session, SessionState, list_sessions, store_session};

use vtc_service::acl::{VtcAclEntry, VtcRole, get_acl_entry, store_acl_entry};
use vtc_service::credentials::LocalSigner;
use vtc_service::members::{Member, get_member, store_member};
// `ROTATION_DOMAIN_TAG` from the rotate module is `pub(crate)`;
// duplicate the literal here so the integration test doesn't
// have to peek through the route layer's private modules.
const ROTATION_DOMAIN_TAG: &[u8] = b"vtc-did-rotation/v1\0";
use vtc_service::status_list;
use vtc_service::test_support::TestVtc;

const VTC_DID: &str = "did:webvh:vtc.example.com:abc";
const PUBLIC_URL: &str = "https://vtc.example.com";
const CHALLENGE_TASK: &str = "https://trusttasks.org/spec/vtc/members/rotate-challenge/0.1";
const ROTATE_TASK: &str = "https://trusttasks.org/spec/vtc/members/rotate/0.1";

struct Fixture {
    /// The trust-task document signer — same key as `member_signing`, so it
    /// can sign both the enclosing document and the rotation payload.
    member: vti_rooms_dtg::test_support::Party,
    member_signing: SigningKey,
    member_did: String,
    members_ks: vti_common::store::KeyspaceHandle,
    acl_ks: vti_common::store::KeyspaceHandle,
    sessions_ks: vti_common::store::KeyspaceHandle,
    audit_ks: vti_common::store::KeyspaceHandle,
    signer: Arc<LocalSigner>,
    // Owns the temp data dir + serves the router; must outlive them.
    _vtc: TestVtc,
}

/// A [`Party`](vti_rooms_dtg::test_support::Party) for `seed`'s Ed25519 key —
/// the fixed key `member_signing`/`member_did` also use, so this Party signs
/// the trust-task document with the same key that signs its rotation payload.
fn party_from_seed(seed: [u8; 32]) -> vti_rooms_dtg::test_support::Party {
    let did = affinidi_crypto::did_key::ed25519_pub_to_did_key(
        &SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
    );
    vti_rooms_dtg::test_support::Party {
        secret: vta_sdk::did_key::secrets_from_did_key(&did, &seed)
            .expect("build secrets")
            .signing,
        secret_multibase: multibase::encode(multibase::Base::Base58Btc, seed),
        did,
    }
}

async fn build_fixture() -> Fixture {
    build_fixture_with_resolver(false).await
}

/// The fixture, with a local DID resolver attached when `resolver` is set: a
/// test puts the documents it needs into its cache, so nothing is fetched.
async fn build_fixture_with_resolver(resolver: bool) -> Fixture {
    // The fixture verifies re-issued VMC/VAC against this signer, so the
    // AppState must issue with this exact instance.
    let signer = Arc::new(LocalSigner::from_ed25519_seed(VTC_DID.into(), &[0xCC; 32]));
    let vtc = TestVtc::builder()
        .with_did_resolver(resolver)
        .with_audit(true)
        .with_public_url(PUBLIC_URL)
        .with_credential_signer(signer.clone())
        .build()
        .await;

    vtc_service::policy::default::install_defaults(
        &vtc.state.policies_ks,
        &vtc.state.active_policies_ks,
    )
    .await
    .unwrap();
    for purpose in [StatusPurpose::Revocation, StatusPurpose::Suspension] {
        let url = format!("{PUBLIC_URL}/v1/status-lists/{purpose}");
        status_list::ensure_initial(&vtc.state.status_lists_ks, purpose, url)
            .await
            .unwrap();
    }
    // Pre-allocate a slot for the member so rotation can
    // reuse it during credential re-issuance.
    let mut state_row =
        status_list::get_state(&vtc.state.status_lists_ks, StatusPurpose::Revocation)
            .await
            .unwrap()
            .unwrap();
    let slot = status_list::allocate(&mut state_row).unwrap();
    status_list::store_state(&vtc.state.status_lists_ks, &state_row)
        .await
        .unwrap();

    // Build a member with a deterministic Ed25519 key + matching did:key.
    let member_signing = SigningKey::from_bytes(&[0xAA; 32]);
    let member_pub = member_signing.verifying_key().to_bytes();
    let member_did = affinidi_crypto::did_key::ed25519_pub_to_did_key(&member_pub);

    let now = vtc_service::auth::session::now_epoch();
    store_acl_entry(
        &vtc.state.acl_ks,
        &VtcAclEntry {
            did: member_did.clone(),
            role: VtcRole::Member,
            label: None,
            admin: VtcRole::Member.implied_authority(),
            delegated_by: None,
            created_at: now,
            created_by: "did:key:vtc-install".into(),
            updated_at: None,
            updated_by: None,
            expires_at: None,
            resource_grants: Vec::new(),
            group_grants: Vec::new(),
            label_set_by_subject: false,
            lineage: Default::default(),
            suspension: None,
        },
    )
    .await
    .unwrap();
    let mut m = Member::fresh(&member_did);
    m.status_list_index = Some(slot);
    store_member(&vtc.state.members_ks, &m).await.unwrap();

    let session_id = "test-rot-session";
    store_session(
        &vtc.state.sessions_ks,
        &Session {
            session_id: session_id.into(),
            did: member_did.clone(),
            challenge: "test".into(),
            state: SessionState::Authenticated,
            created_at: now,
            last_seen: now,
            refresh_token: None,
            refresh_expires_at: None,
            tee_attested: false,
            amr: Vec::new(),
            acr: String::new(),
            acr_expires_at: None,
            token_id: None,
            session_pubkey_b58btc: None,
            not_after: None,
        },
    )
    .await
    .unwrap();

    let member = party_from_seed([0xAA; 32]);
    assert_eq!(
        member.did, member_did,
        "party_from_seed must agree with the did:key helper above"
    );

    let members_ks = vtc.state.members_ks.clone();
    let acl_ks = vtc.state.acl_ks.clone();
    let sessions_ks = vtc.state.sessions_ks.clone();
    let audit_ks = vtc.state.audit_ks.clone();

    Fixture {
        member,
        member_signing,
        member_did,
        members_ks,
        acl_ks,
        sessions_ks,
        audit_ks,
        signer,
        _vtc: vtc,
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct CanonicalPayload<'a> {
    rotation_id: String,
    old_did: &'a str,
    new_did: &'a str,
    expires_at: i64,
}

fn signing_bytes(rotation_id: &str, old_did: &str, new_did: &str, expires_at: i64) -> Vec<u8> {
    let json = serde_json::to_vec(&CanonicalPayload {
        rotation_id: rotation_id.to_string(),
        old_did,
        new_did,
        expires_at,
    })
    .unwrap();
    let mut buf = Vec::with_capacity(ROTATION_DOMAIN_TAG.len() + json.len());
    buf.extend_from_slice(ROTATION_DOMAIN_TAG);
    buf.extend_from_slice(&json);
    buf
}

async fn mint_challenge(fix: &Fixture) -> (String, i64) {
    mint_challenge_with_reason(fix, None).await
}

/// `reason` mirrors the optional `ChallengeBody`. `None` sends an empty
/// payload — the pre-existing wire shape, which must keep working.
async fn mint_challenge_with_reason(fix: &Fixture, reason: Option<&str>) -> (String, i64) {
    let payload = match reason {
        Some(r) => json!({ "reason": r }),
        None => json!({}),
    };
    let (status, doc) =
        crate::common::signed::call(&fix._vtc, &fix.member, CHALLENGE_TASK, payload).await;
    assert_eq!(status, StatusCode::OK, "{doc}");
    let body = &doc["payload"];
    let id = body["rotationId"].as_str().unwrap().to_string();
    // expiresAt is RFC3339 — convert to epoch for the canonical
    // payload.
    let expires_at = clock::unix_secs(
        affinidi_time::parse_rfc3339(body["expiresAt"].as_str().unwrap()).unwrap(),
    );
    (id, expires_at)
}

/// `vtc/members/rotate/0.1`, signed by `fix.member`: the reply's status and
/// `#response` payload (or a refusal's `{code, message}`).
async fn finish_rotate(fix: &Fixture, payload: Value) -> (StatusCode, Value) {
    let (status, doc) =
        crate::common::signed::call(&fix._vtc, &fix.member, ROTATE_TASK, payload).await;
    (status, doc["payload"].clone())
}

#[tokio::test]
async fn rotation_happy_path_swaps_acl_and_member() {
    let fix = build_fixture().await;

    // Pick a fresh did:key for the new identity.
    let new_signing = SigningKey::from_bytes(&[0xBB; 32]);
    let new_did =
        affinidi_crypto::did_key::ed25519_pub_to_did_key(&new_signing.verifying_key().to_bytes());

    let (rotation_id, expires_at) = mint_challenge(&fix).await;
    let payload = signing_bytes(&rotation_id, &fix.member_did, &new_did, expires_at);

    let old_sig = hex::encode(fix.member_signing.sign(&payload).to_bytes());
    let new_sig = hex::encode(new_signing.sign(&payload).to_bytes());

    let (status, body) = finish_rotate(
        &fix,
        json!({
            "rotationId": rotation_id,
            "oldDid": fix.member_did,
            "newDid": new_did,
            "oldSignature": old_sig,
            "newSignature": new_sig,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["newDid"], new_did);
    assert_eq!(body["method"], "did:key");

    // ACL + Member rows moved.
    assert!(
        get_acl_entry(&fix.acl_ks, &fix.member_did)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        get_acl_entry(&fix.acl_ks, &new_did)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        get_member(&fix.members_ks, &fix.member_did)
            .await
            .unwrap()
            .is_none()
    );
    let new_member = get_member(&fix.members_ks, &new_did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(new_member.did, new_did);
    assert!(new_member.status_list_index.is_some(), "slot reused");

    // Sessions for the old DID revoked.
    let sessions = list_sessions(&fix.sessions_ks).await.unwrap();
    assert!(
        sessions.iter().all(|s| s.did != fix.member_did),
        "old-DID sessions must be revoked"
    );

    // VMC + VAC inline + verifying.
    let vmc: affinidi_vc::VerifiableCredential =
        serde_json::from_value(body["vmc"].clone()).unwrap();
    let role_vac: affinidi_vc::VerifiableCredential =
        serde_json::from_value(body["roleVac"].clone()).unwrap();
    fix.signer.verify(&vmc).expect("VMC verifies");
    fix.signer.verify(&role_vac).expect("VAC verifies");
}

/// #1988: a member rotates onto a P-256 `did:key` (`zDn…`) — a secure-enclave
/// or EUDI-wallet key — with the new key's signature in ES256 over the same
/// canonical bytes, and the membership moves with it.
#[tokio::test]
async fn rotation_onto_a_p256_did_key() {
    let fix = build_fixture().await;

    let kp = affinidi_crypto::p256::generate(Some(&[0xCC; 32])).unwrap();
    let mut jwk = serde_json::to_value(&kp.jwk).unwrap();
    jwk.as_object_mut().unwrap().remove("d");
    let new_did = vta_sdk::jws::JwsKey::from_jwk(&jwk).unwrap().did_key();
    assert!(new_did.starts_with("did:key:zDn"), "{new_did}");

    let (rotation_id, expires_at) = mint_challenge(&fix).await;
    let payload = signing_bytes(&rotation_id, &fix.member_did, &new_did, expires_at);
    let old_sig = hex::encode(fix.member_signing.sign(&payload).to_bytes());

    // An ES256 signature by some other P-256 key is refused.
    let other = affinidi_crypto::p256::generate(Some(&[0xCD; 32])).unwrap();
    let wrong_sig =
        hex::encode(affinidi_crypto::p256::sign(&other.private_bytes, &payload).unwrap());
    let (status, body) = finish_rotate(
        &fix,
        json!({
            "rotationId": rotation_id,
            "oldDid": fix.member_did,
            "newDid": new_did,
            "oldSignature": old_sig,
            "newSignature": wrong_sig,
        }),
    )
    .await;
    assert_ne!(status, StatusCode::OK, "{body}");

    // A refused attempt spends its challenge; start again.
    let (rotation_id, expires_at) = mint_challenge(&fix).await;
    let payload = signing_bytes(&rotation_id, &fix.member_did, &new_did, expires_at);
    let old_sig = hex::encode(fix.member_signing.sign(&payload).to_bytes());
    let new_sig = hex::encode(affinidi_crypto::p256::sign(&kp.private_bytes, &payload).unwrap());
    let (status, body) = finish_rotate(
        &fix,
        json!({
            "rotationId": rotation_id,
            "oldDid": fix.member_did,
            "newDid": new_did,
            "oldSignature": old_sig,
            "newSignature": new_sig,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["newDid"], new_did);
    assert!(
        get_acl_entry(&fix.acl_ks, &new_did)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        get_member(&fix.members_ks, &new_did)
            .await
            .unwrap()
            .is_some()
    );

    // Now a member under the P-256 identity, it signs its Trust Tasks with
    // `ecdsa-jcs-2019`, and the VTC's spine accepts them as from `new_did`.
    let mut prefixed = vec![0x86, 0x26]; // p256-priv
    prefixed.extend_from_slice(&kp.private_bytes);
    let p256_member = vti_rooms_dtg::test_support::Party {
        secret: affinidi_tdk::secrets_resolver::secrets::Secret::generate_p256(
            None,
            Some(&kp.private_bytes),
        )
        .unwrap(),
        secret_multibase: multibase::encode(multibase::Base::Base58Btc, prefixed),
        did: new_did.clone(),
    };
    let doc =
        crate::common::signed::signed_to(&p256_member, VTC_DID, CHALLENGE_TASK, json!({})).await;
    assert_eq!(doc["proof"]["cryptosuite"], "ecdsa-jcs-2019", "{doc}");
    let (status, reply) =
        crate::common::signed::call(&fix._vtc, &p256_member, CHALLENGE_TASK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert!(reply["payload"]["rotationId"].is_string(), "{reply}");
}

/// M2.15.2: did:webvh rotation works, but only when the
/// daemon was booted with a DID resolver wired into
/// `AppState`. The rotation-test fixture leaves
/// `did_resolver: None` (no internet at test time), so a
/// did:webvh new-DID hits the "resolver not configured" 500
/// path. That's the realistic failure mode for daemons
/// running offline / in CI; the actual resolver walk is
/// exercised end-to-end by the recognition unit tests
/// (`recognition::verify::tests`), which share the same
/// `VerificationMethod::get_public_key_bytes()` upstream
/// helper.
#[tokio::test]
async fn rotation_did_webvh_requires_did_resolver() {
    let fix = build_fixture().await;
    let (rotation_id, expires_at) = mint_challenge(&fix).await;
    let new_did = "did:webvh:peer.example.com:abc";
    let payload = signing_bytes(&rotation_id, &fix.member_did, new_did, expires_at);
    let old_sig = hex::encode(fix.member_signing.sign(&payload).to_bytes());
    let new_signing = SigningKey::from_bytes(&[0xBB; 32]);
    let new_sig = hex::encode(new_signing.sign(&payload).to_bytes());

    let (status, body) = finish_rotate(
        &fix,
        json!({
            "rotationId": rotation_id,
            "oldDid": fix.member_did,
            "newDid": new_did,
            "oldSignature": old_sig,
            "newSignature": new_sig,
        }),
    )
    .await;
    // 500 (Internal) because the daemon is misconfigured —
    // not 400 (caller's fault).
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{body}");
}

/// A did:webs document as the resolver hands it over (`affinidi-did-webs`'
/// `into_document`): each key of the key state a `JsonWebKey` whose id is the
/// subject plus the key's CESR fragment, all of them in `authentication`, and
/// the `ConditionalProof2022` that states the threshold.
fn did_webs_document(did: &str, keys: &[&SigningKey]) -> Value {
    use base64::Engine as _;
    let methods: Vec<Value> = keys
        .iter()
        .enumerate()
        .map(|(i, key)| {
            json!({
                "id": format!("{did}#DKey{i}"),
                "type": "JsonWebKey",
                "controller": did,
                "publicKeyJwk": {
                    "kty": "OKP",
                    "crv": "Ed25519",
                    "x": base64::engine::general_purpose::URL_SAFE_NO_PAD
                        .encode(key.verifying_key().to_bytes()),
                },
            })
        })
        .collect();
    let mut referenced: Vec<Value> = methods.iter().map(|m| m["id"].clone()).collect();
    let proof_id = format!("{did}#EAid");
    referenced.push(json!(proof_id));
    let mut all = methods;
    all.push(json!({
        "id": proof_id,
        "type": "ConditionalProof2022",
        "controller": did,
        "threshold": 1,
        "conditionThreshold": referenced[..keys.len()].to_vec(),
    }));
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": all,
        "authentication": referenced,
        "assertionMethod": referenced,
    })
}

/// Rotate onto `did`, whose document is `doc`, signing the new side with
/// `signer`.
async fn rotate_onto_did_webs(
    fix: &Fixture,
    did: &str,
    doc: Value,
    signer: &SigningKey,
) -> (StatusCode, Value) {
    let mut resolver = fix
        ._vtc
        .state
        .did_resolver
        .clone()
        .expect("resolver attached");
    resolver
        .add_did_document(did, serde_json::from_value(doc).expect("a DID document"))
        .await;

    let (rotation_id, expires_at) = mint_challenge(fix).await;
    let payload = signing_bytes(&rotation_id, &fix.member_did, did, expires_at);
    let old_sig = hex::encode(fix.member_signing.sign(&payload).to_bytes());
    let new_sig = hex::encode(signer.sign(&payload).to_bytes());
    finish_rotate(
        fix,
        json!({
            "rotationId": rotation_id,
            "oldDid": fix.member_did,
            "newDid": did,
            "oldSignature": old_sig,
            "newSignature": new_sig,
        }),
    )
    .await
}

const WEBS_DID: &str = "did:webs:members.example.com:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe";

/// A member rotates onto a did:webs (VTI-KEY-003). Its document has no
/// `#key-0`: any key of its current key state proves control (VTI-MEM-041),
/// here the second of two, and the membership moves with it.
#[tokio::test]
async fn rotation_onto_a_did_webs_with_any_current_key() {
    let fix = build_fixture_with_resolver(true).await;
    let first = SigningKey::from_bytes(&[0xB1; 32]);
    let second = SigningKey::from_bytes(&[0xB2; 32]);
    let doc = did_webs_document(WEBS_DID, &[&first, &second]);

    let (status, body) = rotate_onto_did_webs(&fix, WEBS_DID, doc, &second).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["newDid"], WEBS_DID);
    assert_eq!(body["method"], "did:webs");
    assert!(
        get_acl_entry(&fix.acl_ks, WEBS_DID)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        get_member(&fix.members_ks, WEBS_DID)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        get_member(&fix.members_ks, &fix.member_did)
            .await
            .unwrap()
            .is_none()
    );
}

/// A member who rotated off did:key can rotate again: the old DID's signature
/// is verified by its own method, here by a key of the did:webs's key state,
/// and the member signs the request as the did:webs it now is.
#[tokio::test]
async fn a_member_on_a_did_webs_can_rotate_again() {
    let fix = build_fixture_with_resolver(true).await;
    let webs_seed = [0xB2; 32];
    let webs_key = SigningKey::from_bytes(&webs_seed);
    let doc = did_webs_document(WEBS_DID, &[&webs_key]);
    let (status, body) = rotate_onto_did_webs(&fix, WEBS_DID, doc, &webs_key).await;
    assert_eq!(status, StatusCode::OK, "{body}");

    // The member now signs as the did:webs, with the key its document lists.
    let webs_member = vti_rooms_dtg::test_support::Party {
        secret: affinidi_secrets_resolver::secrets::Secret::generate_ed25519(
            Some(&format!("{WEBS_DID}#DKey0")),
            Some(&webs_seed),
        ),
        secret_multibase: multibase::encode(multibase::Base::Base58Btc, webs_seed),
        did: WEBS_DID.to_string(),
    };
    let (status, challenge) =
        crate::common::signed::call(&fix._vtc, &webs_member, CHALLENGE_TASK, json!({})).await;
    assert_eq!(status, StatusCode::OK, "{challenge}");
    let rotation_id = challenge["payload"]["rotationId"]
        .as_str()
        .unwrap()
        .to_string();
    let expires_at = clock::unix_secs(
        affinidi_time::parse_rfc3339(challenge["payload"]["expiresAt"].as_str().unwrap()).unwrap(),
    );

    let next_key = SigningKey::from_bytes(&[0xB3; 32]);
    let next_did =
        affinidi_crypto::did_key::ed25519_pub_to_did_key(&next_key.verifying_key().to_bytes());
    let payload = signing_bytes(&rotation_id, WEBS_DID, &next_did, expires_at);
    let (status, reply) = crate::common::signed::call(
        &fix._vtc,
        &webs_member,
        ROTATE_TASK,
        json!({
            "rotationId": rotation_id,
            "oldDid": WEBS_DID,
            "newDid": next_did,
            "oldSignature": hex::encode(webs_key.sign(&payload).to_bytes()),
            "newSignature": hex::encode(next_key.sign(&payload).to_bytes()),
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reply}");
    assert!(
        get_member(&fix.members_ks, &next_did)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        get_member(&fix.members_ks, WEBS_DID)
            .await
            .unwrap()
            .is_none()
    );
}

/// A signature by a key the did:webs document does not list proves nothing.
#[tokio::test]
async fn rotation_onto_a_did_webs_refuses_a_key_outside_its_document() {
    let fix = build_fixture_with_resolver(true).await;
    let listed = SigningKey::from_bytes(&[0xB1; 32]);
    let outsider = SigningKey::from_bytes(&[0xDE; 32]);
    let doc = did_webs_document(WEBS_DID, &[&listed]);

    let (status, body) = rotate_onto_did_webs(&fix, WEBS_DID, doc, &outsider).await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert!(
        get_member(&fix.members_ks, &fix.member_did)
            .await
            .unwrap()
            .is_some(),
        "the membership stays where it was"
    );
}

#[tokio::test]
async fn rotation_rejects_unknown_did_method() {
    let fix = build_fixture().await;
    let (rotation_id, expires_at) = mint_challenge(&fix).await;
    // did:example isn't a method the rotation route knows
    // about — should 400 cleanly before any signature check.
    let new_did = "did:example:abc";
    let payload = signing_bytes(&rotation_id, &fix.member_did, new_did, expires_at);
    let old_sig = hex::encode(fix.member_signing.sign(&payload).to_bytes());
    let new_signing = SigningKey::from_bytes(&[0xBB; 32]);
    let new_sig = hex::encode(new_signing.sign(&payload).to_bytes());

    let (status, body) = finish_rotate(
        &fix,
        json!({
            "rotationId": rotation_id,
            "oldDid": fix.member_did,
            "newDid": new_did,
            "oldSignature": old_sig,
            "newSignature": new_sig,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
}

#[tokio::test]
async fn rotation_rejects_bad_new_signature() {
    let fix = build_fixture().await;
    let new_signing = SigningKey::from_bytes(&[0xBB; 32]);
    let new_did =
        affinidi_crypto::did_key::ed25519_pub_to_did_key(&new_signing.verifying_key().to_bytes());

    let (rotation_id, expires_at) = mint_challenge(&fix).await;
    let payload = signing_bytes(&rotation_id, &fix.member_did, &new_did, expires_at);
    let old_sig = hex::encode(fix.member_signing.sign(&payload).to_bytes());
    // Sign with a DIFFERENT key than the one whose pubkey is in
    // the new_did — verifier must reject.
    let wrong = SigningKey::from_bytes(&[0xDE; 32]);
    let bad_sig = hex::encode(wrong.sign(&payload).to_bytes());

    // `signatureInvalid` is a declared code, so it rides the framework's flat
    // 422 bucket for extended codes over the signed door (not the REST
    // route's old 400).
    let (status, body) = finish_rotate(
        &fix,
        json!({
            "rotationId": rotation_id,
            "oldDid": fix.member_did,
            "newDid": new_did,
            "oldSignature": old_sig,
            "newSignature": bad_sig,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
}

#[tokio::test]
async fn rotation_id_is_single_use() {
    let fix = build_fixture().await;
    let new_signing = SigningKey::from_bytes(&[0xBB; 32]);
    let new_did =
        affinidi_crypto::did_key::ed25519_pub_to_did_key(&new_signing.verifying_key().to_bytes());

    let (rotation_id, expires_at) = mint_challenge(&fix).await;
    let payload = signing_bytes(&rotation_id, &fix.member_did, &new_did, expires_at);
    let old_sig = hex::encode(fix.member_signing.sign(&payload).to_bytes());
    let new_sig = hex::encode(new_signing.sign(&payload).to_bytes());

    let finish_payload = || {
        json!({
            "rotationId": rotation_id,
            "oldDid": fix.member_did,
            "newDid": new_did,
            "oldSignature": old_sig,
            "newSignature": new_sig,
        })
    };

    let (status, body) = finish_rotate(&fix, finish_payload()).await;
    assert_eq!(status, StatusCode::OK, "first call succeeds: {body}");

    // Second call: rotation_id is consumed — the old DID's ACL row is also
    // gone by now, but `self_signer` admits an absent row regardless, so the
    // refusal is the operation's own `rotationExpired`, not an auth failure.
    let (status, body) = finish_rotate(&fix, finish_payload()).await;
    assert!(
        !status.is_success(),
        "second call must not succeed, got {status}: {body}"
    );
}

/// The reason is declared at challenge time and must survive to the
/// `DidRotated` envelope — it is collected there, rather than on the
/// finish request, because the rotation signatures do not cover it.
#[tokio::test]
async fn rotation_reason_reaches_the_audit_envelope() {
    use vtc_audit::{AuditEnvelope, AuditEvent, DidRotationReason};

    let fix = build_fixture().await;

    let new_signing = SigningKey::from_bytes(&[0xCC; 32]);
    let new_did =
        affinidi_crypto::did_key::ed25519_pub_to_did_key(&new_signing.verifying_key().to_bytes());

    let (rotation_id, expires_at) = mint_challenge_with_reason(&fix, Some("compromise")).await;
    let payload = signing_bytes(&rotation_id, &fix.member_did, &new_did, expires_at);
    let old_sig = hex::encode(fix.member_signing.sign(&payload).to_bytes());
    let new_sig = hex::encode(new_signing.sign(&payload).to_bytes());

    let (status, body) = finish_rotate(
        &fix,
        json!({
            "rotationId": rotation_id,
            "oldDid": fix.member_did,
            "newDid": new_did,
            "oldSignature": old_sig,
            "newSignature": new_sig,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let raw = fix
        .audit_ks
        .prefix_iter_raw(Vec::new())
        .await
        .expect("read audit keyspace");
    let rotated: Vec<AuditEnvelope> = raw
        .iter()
        .filter_map(|(_, v)| serde_json::from_slice::<AuditEnvelope>(v).ok())
        .filter(|e| matches!(e.event, AuditEvent::DidRotated(_)))
        .collect();
    assert_eq!(rotated.len(), 1, "one DidRotated envelope");
    let AuditEvent::DidRotated(data) = &rotated[0].event else {
        unreachable!()
    };
    assert_eq!(
        data.rotation_reason,
        Some(DidRotationReason::Compromise),
        "the reason declared at challenge time survives to the audit row"
    );
}

/// Omitting the body leaves the reason unset rather than defaulting to
/// something that reads as a claim the member never made.
#[tokio::test]
async fn rotation_without_a_reason_records_none() {
    use vtc_audit::{AuditEnvelope, AuditEvent};

    let fix = build_fixture().await;

    let new_signing = SigningKey::from_bytes(&[0xDD; 32]);
    let new_did =
        affinidi_crypto::did_key::ed25519_pub_to_did_key(&new_signing.verifying_key().to_bytes());

    let (rotation_id, expires_at) = mint_challenge(&fix).await;
    let payload = signing_bytes(&rotation_id, &fix.member_did, &new_did, expires_at);
    let old_sig = hex::encode(fix.member_signing.sign(&payload).to_bytes());
    let new_sig = hex::encode(new_signing.sign(&payload).to_bytes());

    let (status, body) = finish_rotate(
        &fix,
        json!({
            "rotationId": rotation_id,
            "oldDid": fix.member_did,
            "newDid": new_did,
            "oldSignature": old_sig,
            "newSignature": new_sig,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");

    let raw = fix.audit_ks.prefix_iter_raw(Vec::new()).await.unwrap();
    let rotated: Vec<AuditEnvelope> = raw
        .iter()
        .filter_map(|(_, v)| serde_json::from_slice::<AuditEnvelope>(v).ok())
        .filter(|e| matches!(e.event, AuditEvent::DidRotated(_)))
        .collect();
    assert_eq!(rotated.len(), 1);
    let AuditEvent::DidRotated(data) = &rotated[0].event else {
        unreachable!()
    };
    assert_eq!(data.rotation_reason, None);
}

// ---------------------------------------------------------------------------
// #1600 — the codes `rotate-challenge/0.1` and `rotate/0.1` declare, read from
// the generated bindings.
// ---------------------------------------------------------------------------

use vti_specs::vtc::members::{rotate, rotate_challenge};

const ROTATE_CHALLENGE_ERR_NOT_MEMBER: &str = rotate_challenge::v0_1::error_codes::NOT_MEMBER.code;
const ROTATE_ERR_ROTATION_EXPIRED: &str = rotate::v0_1::error_codes::ROTATION_EXPIRED.code;
const ROTATE_ERR_SIGNATURE_INVALID: &str = rotate::v0_1::error_codes::SIGNATURE_INVALID.code;

/// The extended error code carried by a REST error body (`{"error", "code"}`).
fn rest_error_code(body: &Value) -> &str {
    body["code"].as_str().unwrap_or_default()
}

#[tokio::test]
async fn a_rotation_challenge_for_a_non_member_is_the_declared_not_member() {
    let fix = build_fixture().await;
    vtc_service::acl::delete_acl_entry(&fix.acl_ks, &fix.member_did)
        .await
        .unwrap();
    let (status, doc) =
        crate::common::signed::call(&fix._vtc, &fix.member, CHALLENGE_TASK, json!({})).await;
    let body = doc["payload"].clone();
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        rest_error_code(&body),
        ROTATE_CHALLENGE_ERR_NOT_MEMBER,
        "{body}"
    );
}

/// `rotationExpired` covers a rotation id the community never issued (or has
/// already spent); `signatureInvalid` covers either key failing to sign. Both
/// are declared codes, so both ride the framework's flat 422 bucket over the
/// signed door (not the REST route's old 400).
#[tokio::test]
async fn the_rotate_task_answers_with_the_codes_its_spec_declares() {
    let fix = build_fixture().await;
    let new_signing = SigningKey::from_bytes(&[0xBB; 32]);
    let new_did =
        affinidi_crypto::did_key::ed25519_pub_to_did_key(&new_signing.verifying_key().to_bytes());

    let (status, body) = finish_rotate(
        &fix,
        json!({
            "rotationId": uuid::Uuid::new_v4().to_string(),
            "oldDid": fix.member_did,
            "newDid": new_did,
            "oldSignature": "00",
            "newSignature": "00",
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        rest_error_code(&body),
        ROTATE_ERR_ROTATION_EXPIRED,
        "{body}"
    );

    let (rotation_id, expires_at) = mint_challenge(&fix).await;
    let payload = signing_bytes(&rotation_id, &fix.member_did, &new_did, expires_at);
    let new_sig = hex::encode(new_signing.sign(&payload).to_bytes());
    // The *old* key's signature is the one that fails this time.
    let wrong = SigningKey::from_bytes(&[0xDE; 32]);
    let bad_old_sig = hex::encode(wrong.sign(&payload).to_bytes());
    let (status, body) = finish_rotate(
        &fix,
        json!({
            "rotationId": rotation_id,
            "oldDid": fix.member_did,
            "newDid": new_did,
            "oldSignature": bad_old_sig,
            "newSignature": new_sig,
        }),
    )
    .await;
    assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY, "{body}");
    assert_eq!(
        rest_error_code(&body),
        ROTATE_ERR_SIGNATURE_INVALID,
        "{body}"
    );
}

// ---------------------------------------------------------------------------
// A DID that cannot be looked up now, and the one use of a challenge.
// ---------------------------------------------------------------------------

use affinidi_did_resolver_cache_sdk::{
    AsyncResolver, DIDCacheClient, MethodName, Resolution, ResolverError,
    config::DIDCacheConfigBuilder, errors::NetworkFetchError,
};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

const WEBVH_DID: &str = "did:webvh:QmSCID:members.example.com";

/// How a [`Host`] answers.
type Answer = Arc<dyn Fn(&str) -> Result<Value, ResolverError> + Send + Sync>;

/// The host of every did:webvh: it answers once `together` requests wait.
struct Host {
    answer: Answer,
    together: tokio::sync::Barrier,
    asked: Arc<AtomicUsize>,
}

impl AsyncResolver for Host {
    fn name(&self) -> &str {
        "test-host"
    }

    fn resolve<'a>(
        &'a self,
        did: &'a affinidi_tdk::did_common::DID,
    ) -> std::pin::Pin<Box<dyn Future<Output = Resolution> + Send + 'a>> {
        Box::pin(async move {
            self.asked.fetch_add(1, Ordering::SeqCst);
            self.together.wait().await;
            Some(
                (self.answer)(&did.to_string())
                    .map(|doc| serde_json::from_value(doc).expect("a DID document")),
            )
        })
    }
}

/// Have `fix` look every did:webvh up at a [`Host`]; how often it was asked.
async fn with_host(fix: &mut Fixture, together: usize, answer: Answer) -> Arc<AtomicUsize> {
    let asked = Arc::new(AtomicUsize::new(0));
    let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .unwrap();
    resolver.set_resolver(
        MethodName::Webvh,
        Box::new(Host {
            answer,
            together: tokio::sync::Barrier::new(together),
            asked: asked.clone(),
        }),
    );
    fix._vtc.state.did_resolver = Some(resolver);
    fix._vtc.router = vtc_service::routes::router().with_state(fix._vtc.state.clone());
    asked
}

fn webvh_document(did: &str, key: &SigningKey) -> Value {
    let multikey =
        affinidi_crypto::did_key::ed25519_pub_to_did_key(&key.verifying_key().to_bytes())
            .trim_start_matches("did:key:")
            .to_string();
    let vm = format!("{did}#key-0");
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "verificationMethod": [{
            "id": vm, "type": "Multikey", "controller": did, "publicKeyMultibase": multikey,
        }],
        "authentication": [vm],
        "assertionMethod": [vm],
    })
}

/// The request that moves `fix`'s member to `new_did`, signed by these two keys.
fn rotation(
    fix: &Fixture,
    (id, expires_at): &(String, i64),
    new_did: &str,
    old: &SigningKey,
    new: &SigningKey,
) -> Value {
    let payload = signing_bytes(id, &fix.member_did, new_did, *expires_at);
    json!({
        "rotationId": id,
        "oldDid": fix.member_did,
        "newDid": new_did,
        "oldSignature": hex::encode(old.sign(&payload).to_bytes()),
        "newSignature": hex::encode(new.sign(&payload).to_bytes()),
    })
}

fn no_answer(status: Option<u16>) -> ResolverError {
    let e = NetworkFetchError::new("failed");
    ResolverError::NetworkFetch(match status {
        Some(status) => e.with_status(status),
        None => e,
    })
}

async fn has_entry(fix: &Fixture, did: &str) -> bool {
    get_acl_entry(&fix.acl_ks, did).await.unwrap().is_some()
}

/// A new DID that cannot be fetched at the moment is no bad signature: the
/// member is told to try again, and the same challenge is good for that.
#[tokio::test]
async fn a_rotation_to_a_did_that_cannot_be_fetched_keeps_its_challenge() {
    for status in [None, Some(503)] {
        let mut fix = build_fixture().await;
        let new = SigningKey::from_bytes(&[0xBB; 32]);
        let down = Arc::new(AtomicUsize::new(1));
        let (key, left) = (new.clone(), down.clone());
        with_host(
            &mut fix,
            1,
            Arc::new(move |did| {
                if left.load(Ordering::SeqCst) > 0 {
                    return Err(no_answer(status));
                }
                Ok(webvh_document(did, &key))
            }),
        )
        .await;
        let challenge = mint_challenge(&fix).await;
        let request = rotation(&fix, &challenge, WEBVH_DID, &fix.member_signing, &new);

        for _ in 0..2 {
            let (_, body) = finish_rotate(&fix, request.clone()).await;
            assert_eq!(body["code"], "indeterminate", "{status:?}: {body}");
            assert_eq!(body["details"], json!({ "reference": "didDocument" }));
            assert_eq!(body["retryable"], true, "{status:?}: {body}");
            assert!(has_entry(&fix, &fix.member_did).await, "{status:?}");
            assert!(!has_entry(&fix, WEBVH_DID).await, "{status:?}");
        }

        down.store(0, Ordering::SeqCst);
        let (status, body) = finish_rotate(&fix, request.clone()).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert!(has_entry(&fix, WEBVH_DID).await);
        let (_, body) = finish_rotate(&fix, request).await;
        assert_eq!(rest_error_code(&body), ROTATE_ERR_ROTATION_EXPIRED);
    }
}

/// An answer about the DID itself, or a signature that does not verify, is
/// final and uses the challenge up.
#[tokio::test]
async fn a_final_answer_uses_the_challenge_up() {
    let new = SigningKey::from_bytes(&[0xBB; 32]);
    let wrong = SigningKey::from_bytes(&[0xDE; 32]);
    let found = {
        let new = new.clone();
        move |did: &str| Ok(webvh_document(did, &new))
    };
    let cases: [(&str, Answer, &SigningKey); 4] = [
        ("404", Arc::new(|_| Err(no_answer(Some(404)))), &new),
        ("410", Arc::new(|_| Err(no_answer(Some(410)))), &new),
        (
            "a log that does not verify",
            Arc::new(|_| Err(ResolverError::ResolutionFailed("bad log".into()))),
            &new,
        ),
        ("a wrong signature", Arc::new(found), &wrong),
    ];
    for (what, answer, signer) in cases {
        let mut fix = build_fixture().await;
        with_host(&mut fix, 1, answer).await;
        let challenge = mint_challenge(&fix).await;
        let request = rotation(&fix, &challenge, WEBVH_DID, &fix.member_signing, signer);

        let (_, body) = finish_rotate(&fix, request.clone()).await;
        assert_eq!(
            rest_error_code(&body),
            ROTATE_ERR_SIGNATURE_INVALID,
            "{what}"
        );
        let (_, body) = finish_rotate(&fix, request).await;
        assert_eq!(
            rest_error_code(&body),
            ROTATE_ERR_ROTATION_EXPIRED,
            "{what}"
        );
        assert!(has_entry(&fix, &fix.member_did).await, "{what}");
        assert!(!has_entry(&fix, WEBVH_DID).await, "{what}");
    }
}

/// Two requests with one challenge, each to a DID of its own and each properly
/// signed, both past the look-up at the same time: one gets the challenge.
#[tokio::test]
async fn of_two_rotations_at_once_with_one_challenge_one_is_made() {
    let mut fix = build_fixture().await;
    let new = SigningKey::from_bytes(&[0xBB; 32]);
    let key = new.clone();
    with_host(
        &mut fix,
        2,
        Arc::new(move |did| Ok(webvh_document(did, &key))),
    )
    .await;
    let dids = [
        "did:webvh:QmSCID:one.example.com",
        "did:webvh:QmSCID:two.example.com",
    ];
    let challenge = mint_challenge(&fix).await;
    let [one, two] = dids.map(|did| {
        finish_rotate(
            &fix,
            rotation(&fix, &challenge, did, &fix.member_signing, &new),
        )
    });

    let answers = tokio::time::timeout(Duration::from_secs(60), async { tokio::join!(one, two) })
        .await
        .expect("both are looked up before the challenge is used");
    let answers = [answers.0, answers.1];

    let made = answers.iter().filter(|(s, _)| *s == StatusCode::OK).count();
    assert_eq!(made, 1, "{answers:?}");
    for ((status, body), did) in answers.iter().zip(dids) {
        let won = *status == StatusCode::OK;
        if !won {
            assert_eq!(rest_error_code(body), ROTATE_ERR_ROTATION_EXPIRED, "{body}");
        }
        assert_eq!(has_entry(&fix, did).await, won, "{did}");
    }
    assert!(!has_entry(&fix, &fix.member_did).await);
}

/// Nothing is looked up without a challenge of the member's own that has not
/// expired and the old key's signature, and another member's challenge stays
/// good for its owner.
#[tokio::test]
async fn nothing_is_looked_up_without_a_challenge_and_the_old_keys_signature() {
    let mut fix = build_fixture().await;
    let new = SigningKey::from_bytes(&[0xBB; 32]);
    let key = new.clone();
    let asked = with_host(
        &mut fix,
        1,
        Arc::new(move |did| Ok(webvh_document(did, &key))),
    )
    .await;

    // None.
    let unknown = (uuid::Uuid::new_v4().to_string(), 0);
    let request = rotation(&fix, &unknown, WEBVH_DID, &fix.member_signing, &new);
    let (_, body) = finish_rotate(&fix, request).await;
    assert_eq!(rest_error_code(&body), ROTATE_ERR_ROTATION_EXPIRED);

    // One that has expired.
    let (id, _) = mint_challenge(&fix).await;
    let row = format!("rotation_chal:{id}");
    let ks = &fix._vtc.state.passkey_ks;
    let mut stored: Value = ks.get(row.clone()).await.unwrap().unwrap();
    stored["expiresAt"] = json!("2026-01-01T00:00:00Z");
    ks.insert(row, &stored).await.unwrap();
    let request = rotation(
        &fix,
        &(id, 1_767_225_600),
        WEBVH_DID,
        &fix.member_signing,
        &new,
    );
    let (_, body) = finish_rotate(&fix, request).await;
    assert_eq!(rest_error_code(&body), ROTATE_ERR_ROTATION_EXPIRED);

    // The old key did not sign.
    let challenge = mint_challenge(&fix).await;
    let request = rotation(&fix, &challenge, WEBVH_DID, &new, &new);
    let (_, body) = finish_rotate(&fix, request).await;
    assert_eq!(rest_error_code(&body), ROTATE_ERR_SIGNATURE_INVALID);

    // Another member's.
    let seed = [0xA7; 32];
    let other = party_from_seed(seed);
    let other_key = SigningKey::from_bytes(&seed);
    let challenge = mint_challenge(&fix).await;
    let payload = signing_bytes(&challenge.0, &other.did, WEBVH_DID, challenge.1);
    let (_, doc) = crate::common::signed::call(
        &fix._vtc,
        &other,
        ROTATE_TASK,
        json!({
            "rotationId": challenge.0,
            "oldDid": other.did,
            "newDid": WEBVH_DID,
            "oldSignature": hex::encode(other_key.sign(&payload).to_bytes()),
            "newSignature": hex::encode(new.sign(&payload).to_bytes()),
        }),
    )
    .await;
    assert_eq!(doc["payload"]["code"], "permissionDenied", "{doc}");
    assert_eq!(asked.load(Ordering::SeqCst), 0, "nothing was looked up");

    let request = rotation(&fix, &challenge, WEBVH_DID, &fix.member_signing, &new);
    let (status, body) = finish_rotate(&fix, request).await;
    assert_eq!(status, StatusCode::OK, "{body}");
}

/// The document held does not have the key, and the host does not answer when it
/// is asked for a newer one: the key may be in that, so nothing is final.
#[tokio::test]
async fn a_newer_document_that_does_not_come_in_time_keeps_the_challenge() {
    let mut fix = build_fixture().await;
    let new = SigningKey::from_bytes(&[0xBB; 32]);
    let key = new.clone();
    // It waits for a second request, which never comes.
    let asked = with_host(
        &mut fix,
        2,
        Arc::new(move |did| Ok(webvh_document(did, &key))),
    )
    .await;
    let did = "did:webvh:QmSCID:slow.example.com";
    let held = webvh_document(did, &new)
        .to_string()
        .replace("#key-0", "#key-old");
    let mut resolver = fix._vtc.state.did_resolver.clone().unwrap();
    resolver
        .add_did_document(did, serde_json::from_str(&held).unwrap())
        .await;
    let challenge = mint_challenge(&fix).await;
    let request = rotation(&fix, &challenge, did, &fix.member_signing, &new);

    let (_, body) = finish_rotate(&fix, request).await;
    assert_eq!(body["code"], "indeterminate", "{body}");
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    let row = format!("rotation_chal:{}", challenge.0);
    let left: Option<Value> = fix._vtc.state.passkey_ks.get(row).await.unwrap();
    assert!(left.is_some(), "the challenge is still there");
}

/// The newer document came, and does not have the key either: that is final.
#[tokio::test]
async fn a_newer_document_without_the_key_is_final() {
    let mut fix = build_fixture().await;
    let new = SigningKey::from_bytes(&[0xBB; 32]);
    let without = |did: &str, key: &SigningKey| -> Value {
        let doc = webvh_document(did, key).to_string();
        serde_json::from_str(&doc.replace("#key-0", "#key-old")).unwrap()
    };
    let key = new.clone();
    let asked = with_host(&mut fix, 1, Arc::new(move |did| Ok(without(did, &key)))).await;
    let did = "did:webvh:QmSCID:keyless.example.com";
    let mut resolver = fix._vtc.state.did_resolver.clone().unwrap();
    resolver
        .add_did_document(did, serde_json::from_value(without(did, &new)).unwrap())
        .await;
    let challenge = mint_challenge(&fix).await;
    let request = rotation(&fix, &challenge, did, &fix.member_signing, &new);

    let (_, body) = finish_rotate(&fix, request.clone()).await;
    assert_eq!(rest_error_code(&body), ROTATE_ERR_SIGNATURE_INVALID);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    let (_, body) = finish_rotate(&fix, request).await;
    assert_eq!(rest_error_code(&body), ROTATE_ERR_ROTATION_EXPIRED);
}
