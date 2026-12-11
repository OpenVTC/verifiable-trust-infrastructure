//! `keys/sign-document/0.1` through its handler: proofs made as the DID a
//! document names — a `did:key` and a `did:peer` persona this VTA holds — that a
//! Data Integrity verifier accepts, and every refusal the specification
//! declares, asserted by its wire code.

use super::*;
use crate::acl::Role;
use crate::operations::persona::test_fixture::{did_key_persona, mint_key};
use crate::test_support::build_signing_test_app_state;
use trust_tasks_rs::TypeUri;
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::trust_task_proof::proof_set::{proof_set, verify_one};
use vti_common::auth::ProofPurpose;

const CTX: &str = "personal";
const TASK: &str = "https://trusttasks.org/spec/keys/sign-document/0.1";

fn claims(role: Role) -> AuthClaims {
    AuthClaims {
        did: "did:key:z6MkClientWalletExample".to_string(),
        role,
        allowed_contexts: vec![CTX.to_string()],
        session_id: "test-session".into(),
        access_expires_at: 0,
        issued_at: 0,
        amr: Vec::new(),
        acr: String::new(),
    }
}

fn body(out: &TrustTaskOutcome) -> Value {
    serde_json::from_slice(&out.body).expect("response is JSON")
}

fn code(out: &TrustTaskOutcome) -> String {
    body(out)
        .pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn details(out: &TrustTaskOutcome) -> Value {
    body(out)
        .pointer("/payload/details")
        .cloned()
        .unwrap_or_default()
}

struct Fixture {
    state: AppState,
    _dir: tempfile::TempDir,
    auth: AuthClaims,
    /// A `did:key` persona in `CTX`.
    did: String,
    key_id: String,
}

impl Fixture {
    async fn new() -> Self {
        let (state, dir) = build_signing_test_app_state().await;
        crate::contexts::create_context(&state.contexts_ks, CTX, CTX)
            .await
            .expect("create context");
        let persona = did_key_persona(
            &state.keys_ks,
            &state.internal_ks,
            &state.contexts_ks,
            &state.acl_ks,
            &state.key_engine,
            &state.audit_sink,
            CTX,
            "member-key",
        )
        .await;
        // The persona's key is minted through an operation, into the VTA's
        // namespace; the member it is for names it by its bare id, so it is
        // the member's (VTI-B084).
        let auth = claims(Role::Admin);
        crate::test_support::give_key_to(&state, &persona.key_id, &auth.did).await;
        Self {
            state,
            _dir: dir,
            auth,
            did: persona.did,
            key_id: persona.key_id,
        }
    }

    async fn sign_as(&self, auth: &AuthClaims, payload: Value) -> TrustTaskOutcome {
        let uri: TypeUri = TASK.parse().expect("task uri");
        let doc = TrustTask::new(format!("urn:uuid:{}", uuid::Uuid::new_v4()), uri, payload);
        handle_sign_document(&self.state, auth, doc).await
    }

    async fn sign(&self, payload: Value) -> TrustTaskOutcome {
        self.sign_as(&self.auth, payload).await
    }

    /// `document`, with this persona's key.
    async fn sign_document(&self, document: Value) -> TrustTaskOutcome {
        self.sign(serde_json::json!({ "keyId": self.key_id, "document": document }))
            .await
    }

    fn credential(&self) -> Value {
        serde_json::json!({
            "@context": ["https://www.w3.org/ns/credentials/v2"],
            "id": "urn:uuid:7c0e9a44-2b1d-4f6e-9a35-1d2c3b4a5e60",
            "type": ["VerifiableCredential"],
            "issuer": self.did,
            "validFrom": "2026-10-18T09:00:00Z",
            "credentialSubject": { "id": "did:example:subject" },
        })
    }
}

/// The proof on `secured` verifies over the document without it, for `purpose`.
async fn verifies(secured: &Value, purpose: ProofPurpose) {
    let proofs = proof_set(&secured["proof"]).expect("one proof");
    let mut unsecured = secured.clone();
    unsecured.as_object_mut().unwrap().remove("proof");
    verify_one(
        &proofs[0],
        &unsecured,
        &TrustTaskVmResolver::did_key_only(),
        purpose,
    )
    .await
    .expect("the proof verifies");
}

#[tokio::test]
async fn a_credential_is_signed_as_the_did_it_names_and_verifies() {
    let f = Fixture::new().await;
    let out = f
        .sign(serde_json::json!({ "keyId": f.key_id, "document": f.credential() }))
        .await;
    let b = body(&out);
    assert!(out.status.is_success(), "{b:#}");
    let p = &b["payload"];
    assert_eq!(p["signerDid"], f.did);
    assert_eq!(p["keyId"], f.key_id);
    assert_eq!(p["document"]["proof"], p["proof"]);
    assert_eq!(p["proof"]["cryptosuite"], "eddsa-jcs-2022");
    assert_eq!(p["proof"]["proofPurpose"], "assertionMethod");
    // The document's `@context` is the proof configuration's, as the cryptosuite says.
    assert_eq!(p["proof"]["@context"], f.credential()["@context"]);
    let id = f.did.trim_start_matches("did:key:");
    assert_eq!(p["proof"]["verificationMethod"], format!("{}#{id}", f.did));
    verifies(&p["document"], ProofPurpose::AssertionMethod).await;
}

/// A member's external directory card (`vtc/directory/card/publish`): it names
/// the membership DID as `issuer` so that a custodian holding the key can sign
/// it, and every other member is carried exactly as sent.
#[tokio::test]
async fn a_members_external_card_is_signed_as_its_issuer() {
    let f = Fixture::new().await;
    let card = serde_json::json!({
        "@type": "Card",
        "version": "1.0",
        "uid": "urn:vtc-directory:dir_Q2xhcmFRMmxoY21GUk1t",
        "issuer": f.did,
        "name": { "full": "Carol Example" },
        "notes": { "n1": { "note": "Rust, decentralised identity, and long walks." } },
    });
    let out = f
        .sign(serde_json::json!({ "keyId": f.key_id, "document": card }))
        .await;
    let b = body(&out);
    assert!(out.status.is_success(), "{b:#}");
    let secured = &b["payload"]["document"];
    let mut without = secured.clone();
    without.as_object_mut().unwrap().remove("proof");
    assert_eq!(without, card, "nothing added or changed");
    assert!(secured["proof"].get("@context").is_none());
    verifies(secured, ProofPurpose::AssertionMethod).await;
}

/// A `did:peer:2` relationship DID is read from its identifier: its `V` key
/// signs for `authentication` (and `assertionMethod`); the same key published
/// as an `A` key is listed under `assertionMethod` only, so a proof for
/// `authentication` is refused.
#[tokio::test]
async fn a_relationship_did_signs_only_for_what_its_document_grants() {
    let f = Fixture::new().await;
    let raw = mint_key(
        &f.state.keys_ks,
        &f.state.internal_ks,
        &f.state.contexts_ks,
        &f.state.acl_ks,
        &f.state.key_engine,
        &f.state.audit_sink,
        CTX,
        "relationship-key",
    )
    .await;
    crate::test_support::give_key_to(&f.state, "relationship-key", &f.auth.did).await;
    let peer = format!(
        "did:peer:2.V{}",
        vta_sdk::did_key::ed25519_multibase_pubkey(&raw)
    );
    let document = serde_json::json!({ "controller": peer, "id": "urn:uuid:1" });

    let ok = f
        .sign(serde_json::json!({
            "keyId": "relationship-key",
            "document": document,
            "proofPurpose": "authentication",
            "challenge": "c-1",
            "domain": "example.org",
        }))
        .await;
    let b = body(&ok);
    assert!(ok.status.is_success(), "{b:#}");
    assert_eq!(b["payload"]["proof"]["challenge"], "c-1");
    assert_eq!(b["payload"]["proof"]["domain"], "example.org");
    assert!(
        b["payload"]["proof"]["verificationMethod"]
            .as_str()
            .unwrap()
            .starts_with(&format!("{peer}#"))
    );

    let asserting = format!(
        "did:peer:2.A{}",
        vta_sdk::did_key::ed25519_multibase_pubkey(&raw)
    );
    let refused = f
        .sign(serde_json::json!({
            "keyId": "relationship-key",
            "document": { "controller": asserting },
            "proofPurpose": "authentication",
        }))
        .await;
    assert_eq!(code(&refused), "keys/sign-document:purposeNotAuthorized");
    assert_eq!(details(&refused)["proofPurpose"], "authentication");
}

#[tokio::test]
async fn sign_document_refuses_what_its_specification_declares() {
    let f = Fixture::new().await;

    // The document's own checks, before any key is looked up.
    let mut proved = f.credential();
    proved["proof"] = serde_json::json!({});
    assert_eq!(
        code(&f.sign_document(proved).await),
        "keys/sign-document:proofPresent"
    );
    let mut anonymous = f.credential();
    anonymous.as_object_mut().unwrap().remove("issuer");
    let out = f.sign_document(anonymous).await;
    assert_eq!(code(&out), "keys/sign-document:documentInvalid");
    assert_eq!(details(&out)["reason"], "noSigner");
    let mut url = f.credential();
    url["issuer"] = format!("{}#key-1", f.did).into();
    let out = f.sign_document(url).await;
    assert_eq!(code(&out), "keys/sign-document:documentInvalid");
    assert_eq!(details(&out)["reason"], "signerMalformed");
    let mut big = f.credential();
    big["credentialSubject"]["n"] = serde_json::json!(9_007_199_254_740_993u64);
    let out = f.sign_document(big).await;
    assert_eq!(code(&out), "keys/sign-document:documentInvalid");
    assert_eq!(details(&out)["reason"], "notCanonicalizable");

    // Somebody else's DID, with this key.
    let mut theirs = f.credential();
    theirs["issuer"] = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into();
    let out = f.sign_document(theirs).await;
    assert_eq!(code(&out), "keys/sign-document:issuerMismatch");
    assert_eq!(details(&out)["member"], "issuer");

    // The key. Said to a super-admin: for anyone else a missing key and one
    // outside their scope are one refusal.
    let unknown = f
        .sign_as(
            &crate::test_support::super_admin_claims(),
            serde_json::json!({ "keyId": "no-such-key", "document": f.credential() }),
        )
        .await;
    assert_eq!(code(&unknown), "keys:notFound");
    let created = f
        .sign(serde_json::json!({
            "keyId": f.key_id,
            "document": f.credential(),
            "created": "2020-01-01T00:00:00Z",
        }))
        .await;
    assert_eq!(code(&created), "keys:invalidArgument");

    p256_key(&f, "p256-key").await;
    let p256 = f
        .sign(serde_json::json!({ "keyId": "p256-key", "document": f.credential() }))
        .await;
    assert_eq!(code(&p256), "keys/sign-document:keyTypeUnsupported");
    assert_eq!(details(&p256)["keyType"], "p256");

    let mut record: vta_sdk::keys::KeyRecord = f
        .state
        .keys_ks
        .get(crate::keys::store_key(&f.key_id))
        .await
        .unwrap()
        .unwrap();
    record.status = vta_sdk::keys::KeyStatus::Revoked;
    f.state
        .keys_ks
        .insert(crate::keys::store_key(&f.key_id), &record)
        .await
        .unwrap();
    assert_eq!(
        code(&f.sign_document(f.credential()).await),
        "keys/sign-document:failedPrecondition"
    );
}

/// `sign` is not `sign-document`: a holder narrowed to the general oracle is
/// refused, and one narrowed to `sign-document` alone signs.
#[tokio::test]
async fn sign_document_needs_its_own_capability() {
    let f = Fixture::new().await;
    for (caps, allowed) in [
        (vec![crate::acl::Capability::Sign], false),
        (vec![crate::acl::Capability::SignDocument], true),
    ] {
        let auth = AuthClaims {
            did: format!("did:key:z6MkNarrowed{}", caps.len() + usize::from(allowed)),
            ..claims(Role::Application)
        };
        let mut entry = crate::acl::AclEntry::new(&auth.did, Role::Application, "did:key:zRoot");
        entry.allowed_contexts = vec![CTX.into()];
        entry.capabilities = caps;
        crate::acl::store_acl_entry(&f.state.acl_ks, &entry)
            .await
            .unwrap();
        // Another subject's key, so named by its owner (`keys/sign-document/0.2`,
        // VTI-B084): a bare id names only the caller's own.
        let uri: TypeUri = vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_2
            .parse()
            .expect("task uri");
        let doc = TrustTask::new(
            format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            uri,
            serde_json::json!({
                "keyId": f.key_id,
                "keyOwner": f.auth.did,
                "document": f.credential(),
            }),
        );
        let out = handle_sign_document(&f.state, &auth, doc).await;
        if allowed {
            assert!(out.status.is_success(), "{:#}", body(&out));
        } else {
            assert_eq!(code(&out), "permissionDenied", "{:#}", body(&out));
        }
    }
}

/// Hold a `did:webvh` log naming `public_key` as the update key in its genesis
/// entry, followed by `later` entries (each a `parameters` object) — the state a
/// VTA-built `did:webvh` is in, whose signing key is its update key. Only the log
/// is written: the check reads what a verifier reads, not the key-handle index.
#[cfg(feature = "webvh")]
async fn hold_log(state: &AppState, did: &str, public_key: &str, later: &[serde_json::Value]) {
    let entry = |n: usize, parameters: serde_json::Value| {
        serde_json::json!({
            "versionId": format!("{n}-QmEntry{n}"),
            "versionTime": "2026-11-17T12:00:00Z",
            "parameters": parameters,
            "state": {
                "id": did,
                "verificationMethod": [{
                    "id": format!("{did}#key-0"), "type": "Multikey",
                    "controller": did, "publicKeyMultibase": public_key,
                }],
                "assertionMethod": [format!("{did}#key-0")],
            },
        })
        .to_string()
    };
    let mut lines = vec![entry(1, serde_json::json!({ "updateKeys": [public_key] }))];
    for (n, p) in later.iter().enumerate() {
        lines.push(entry(n + 2, p.clone()));
    }
    vta_webvh::webvh_store::store_did_log(&state.webvh_ks, did, &lines.join("\n"))
        .await
        .expect("hold the log");
}

#[cfg(feature = "webvh")]
const HELD_DID: &str = "did:webvh:QmUpdateKeyTest:example.com";

#[cfg(feature = "webvh")]
async fn mark_as_update_key(state: &AppState, public_key: &str) {
    hold_log(state, HELD_DID, public_key, &[]).await;
}

#[cfg(feature = "webvh")]
fn refused_as_log_key(out: &TrustTaskOutcome) -> bool {
    let b = body(out);
    !out.status.is_success() && b.to_string().contains("authorizes the log of")
}

/// A key that authorizes a `did:webvh` log does not sign a caller's document as
/// its own `did:key`: that proof is exactly a log entry's, so it would let any
/// holder of `sign-document` in the context rewrite the DID.
#[cfg(feature = "webvh")]
#[tokio::test]
async fn an_update_key_does_not_sign_as_its_own_did_key() {
    let f = Fixture::new().await;
    mark_as_update_key(&f.state, f.did.trim_start_matches("did:key:")).await;

    let out = f.sign_document(f.credential()).await;
    let b = body(&out);
    assert!(
        !out.status.is_success(),
        "an update key must not sign as its did:key: {b:#}"
    );
    assert!(
        b.to_string().contains("authorizes the log of"),
        "refused for the wrong reason: {b:#}"
    );
    assert!(
        b.to_string().contains("failedPrecondition"),
        "keys/sign-document item 6's code: {b:#}"
    );
}

/// The forged log entry a holder of `sign-document` would need: the DID's next
/// version adding the holder's key, naming the update key's `did:key` so the
/// proof is by that key. Refused.
#[cfg(feature = "webvh")]
#[tokio::test]
async fn a_forged_log_entry_is_not_signed_by_the_update_key() {
    let f = Fixture::new().await;
    mark_as_update_key(&f.state, f.did.trim_start_matches("did:key:")).await;
    let forged = serde_json::json!({
        "versionId": "2-QmForged",
        "versionTime": "2026-11-17T12:00:00Z",
        "parameters": {},
        "state": {
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": "did:webvh:QmUpdateKeyTest:example.com",
            "verificationMethod": [{
                "id": "did:webvh:QmUpdateKeyTest:example.com#attacker",
                "type": "Multikey",
                "controller": "did:webvh:QmUpdateKeyTest:example.com",
                "publicKeyMultibase": "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"
            }],
            "assertionMethod": ["did:webvh:QmUpdateKeyTest:example.com#attacker"]
        },
        "controller": f.did,
    });

    let out = f.sign_document(forged).await;
    assert!(
        refused_as_log_key(&out),
        "a forged log entry must be refused as a log key's: {:#}",
        body(&out)
    );
}

/// An update that declares no keys (`"parameters": {}`, a metadata-only update)
/// leaves the update key in force. The key-handle index lost it at that point;
/// the log does not.
#[cfg(feature = "webvh")]
#[tokio::test]
async fn an_update_key_stays_refused_after_an_update_that_declares_no_keys() {
    let f = Fixture::new().await;
    let key = f.did.trim_start_matches("did:key:").to_string();
    hold_log(&f.state, HELD_DID, &key, &[serde_json::json!({})]).await;
    let out = f.sign_document(f.credential()).await;
    assert!(refused_as_log_key(&out), "{:#}", body(&out));
}

/// A key committed by hash for the next entry (pre-rotation) authorizes that
/// entry, so it is refused before it is ever revealed.
#[cfg(feature = "webvh")]
#[tokio::test]
async fn a_committed_next_key_is_refused_before_it_is_revealed() {
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    let f = Fixture::new().await;
    let key = f.did.trim_start_matches("did:key:").to_string();
    let hash = Secret::base58_hash_string(&key).unwrap();
    hold_log(
        &f.state,
        HELD_DID,
        "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH",
        &[serde_json::json!({ "nextKeyHashes": [hash] })],
    )
    .await;
    let out = f.sign_document(f.credential()).await;
    assert!(refused_as_log_key(&out), "{:#}", body(&out));
}

/// A key a held log only lists as a verification method authorizes no entry,
/// and still signs as its did:key.
#[cfg(feature = "webvh")]
#[tokio::test]
async fn a_key_a_log_only_lists_as_a_method_still_signs() {
    let f = Fixture::new().await;
    let key = f.did.trim_start_matches("did:key:").to_string();
    // The fixture's key only in the document; another key updates the log.
    let other = "z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
    let log = serde_json::json!({
        "versionId": "1-QmOnly",
        "parameters": { "updateKeys": [other] },
        "state": { "id": HELD_DID, "verificationMethod": [{
            "id": format!("{HELD_DID}#key-0"), "type": "Multikey",
            "controller": HELD_DID, "publicKeyMultibase": key }] },
    })
    .to_string();
    vta_webvh::webvh_store::store_did_log(&f.state.webvh_ks, HELD_DID, &log)
        .await
        .unwrap();
    let out = f.sign_document(f.credential()).await;
    assert!(out.status.is_success(), "{:#}", body(&out));
}

/// The same key still signs as the `did:webvh` it serves: that proof names the
/// DID's own method, which no log verifier reads as a log entry proof.
#[cfg(feature = "webvh")]
#[tokio::test]
async fn an_update_key_still_signs_as_the_did_webvh_it_serves() {
    let f = Fixture::new().await;
    let persona = crate::operations::persona::test_fixture::webvh_persona(
        &f.state.keys_ks,
        &f.state.internal_ks,
        &f.state.contexts_ks,
        &f.state.acl_ks,
        &f.state.webvh_ks,
        &f.state.key_engine,
        &f.state.audit_sink,
        CTX,
        "webvh-member-key",
    )
    .await;
    crate::test_support::give_key_to(&f.state, &persona.key_id, &f.auth.did).await;
    mark_as_update_key(
        &f.state,
        &vta_sdk::did_key::ed25519_multibase_pubkey(&persona.public_key),
    )
    .await;

    let mut credential = f.credential();
    credential["issuer"] = serde_json::json!(persona.did);
    let out = f
        .sign(serde_json::json!({ "keyId": persona.key_id, "document": credential }))
        .await;
    let b = body(&out);
    assert!(out.status.is_success(), "{b:#}");
    assert_eq!(
        b["payload"]["proof"]["verificationMethod"],
        format!("{}#key-1", persona.did)
    );
}

/// A document that carries the member's authority is never signed here, only
/// through `vault/sign-trust-task`, which holds it to the member's approval: a
/// wallet sign-in's `identify` and `grant`, and the authorization that enrols a
/// console key, in any version or registry spelling. A Trust Task of another
/// family, issued by the same persona, is still signed.
#[tokio::test]
async fn documents_carrying_the_members_authority_are_refused() {
    let f = Fixture::new().await;
    let gated = [
        "https://trusttasks.org/spec/auth/oob/grant/0.3",
        "https://trusttasks.org/spec/auth/oob/identify/0.1",
        "https://trusttasks.org/spec/auth/signing-key/authorize/0.1",
        "https://registry.example/spec/auth/signing-key/authorize/0.1",
    ];
    for type_uri in gated {
        let document = serde_json::json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": type_uri,
            "issuer": f.did,
            "recipient": "did:web:vtc.example",
            "issuedAt": "2026-12-03T00:00:00Z",
            "payload": {
                "signingKeyDid": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
                "identityDid": f.did,
                "scope": "console",
            },
        });
        let out = f.sign_document(document).await;
        let b = body(&out);
        assert!(!out.status.is_success(), "{type_uri} was signed: {b:#}");
        assert!(b.pointer("/payload/document").is_none(), "{b:#}");
        assert!(
            code(&out).ends_with("permissionDenied"),
            "{type_uri}: {b:#}"
        );
    }

    let other = serde_json::json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": "https://trusttasks.org/spec/vtc/directory/card/publish/0.1",
        "issuer": f.did,
        "recipient": "did:web:vtc.example",
        "issuedAt": "2026-12-03T00:00:00Z",
        "payload": {},
    });
    let out = f.sign_document(other).await;
    assert!(out.status.is_success(), "{:#}", body(&out));
}

/// VTI-VTA-009 on the wire: a key bound to an identity's `attestation` role is
/// refused by `keys/sign-document` and by the generic `keys/sign`, with each
/// task's own `failedPrecondition` — the key exists and is the caller's to
/// reach, and cannot sign there — never `keys:notFound`.
#[tokio::test]
async fn vti_vta_009_an_attestation_key_is_refused_failed_precondition_on_the_wire() {
    use vta_key_roles::role_keys::{ExportPolicy, KeySlot, RoleBinding};
    let f = Fixture::new().await;
    let binding = RoleBinding {
        key_id: f.key_id.clone(),
        did: f.did.clone(),
        role: "attestation".into(),
        slot: KeySlot::Current,
        assurance_level: 2,
        export: ExportPolicy {
            never_exportable: true,
            in_backups: true,
        },
        preview_id: "p".into(),
        bound_at: 0,
    };
    f.state
        .keys_ks
        .insert(
            format!(
                "{}{}",
                crate::operations::dids::role_keys::BINDING_PREFIX,
                f.key_id
            ),
            &binding,
        )
        .await
        .unwrap();

    let out = f.sign_document(f.credential()).await;
    assert_eq!(code(&out), "keys/sign-document:failedPrecondition");

    let uri: TypeUri = "https://trusttasks.org/spec/keys/sign/0.1"
        .parse()
        .expect("task uri");
    let doc = TrustTask::new(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        uri,
        serde_json::json!({
            "keyId": f.key_id,
            "payload": "aGVsbG8",
            "algorithm": "EdDSA",
        }),
    );
    let out = handle_sign(&f.state, &f.auth, doc).await;
    assert_eq!(code(&out), "keys/sign:failedPrecondition", "{}", body(&out));
}

/// A P-256 key in `CTX`, the caller's: a type `keys/sign-document` defines no
/// suite for.
async fn p256_key(f: &Fixture, name: &str) {
    crate::operations::keys::create_key(
        &f.state.keys_ks,
        &f.state.internal_ks,
        &f.state.contexts_ks,
        &f.state.key_engine,
        &f.state.audit_sink,
        &f.state.acl_ks,
        &crate::test_support::super_admin_claims(),
        crate::operations::keys::CreateKeyParams {
            owner_handle: None,
            key_type: vta_keys::KeyType::P256,
            internal: true,
            derivation_path: None,
            key_id: Some(name.into()),
            mnemonic: None,
            label: None,
            context_id: Some(CTX.into()),
        },
        "test",
    )
    .await
    .expect("mint a P-256 key");
    crate::test_support::give_key_to(&f.state, name, &f.auth.did).await;
}

/// An ML-DSA-87 key in `CTX`, the caller's, minted over `keys/create/0.3`;
/// its `publicKeyMultibase`.
async fn ml_dsa_87_key(f: &Fixture, name: &str) -> String {
    let uri: TypeUri = vta_sdk::trust_tasks::TASK_KEYS_CREATE_0_3
        .parse()
        .expect("task uri");
    let doc = TrustTask::new(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        uri,
        serde_json::json!({ "keyId": name, "keyType": "mldsa87", "contextId": CTX }),
    );
    let created = body(&crate::trust_tasks::keys::handle_create(&f.state, &f.auth, doc).await);
    created["payload"]["key"]["publicKey"]
        .as_str()
        .unwrap_or_else(|| panic!("the created key: {created:#}"))
        .to_string()
}

/// `keys/sign-document/0.3`, `uri`, signing `document` with `key_id`.
async fn sign_at(f: &Fixture, uri: &str, key_id: &str, document: Value) -> TrustTaskOutcome {
    let uri: TypeUri = uri.parse().expect("task uri");
    let doc = TrustTask::new(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        uri,
        serde_json::json!({ "keyId": key_id, "document": document }),
    );
    handle_sign_document(&f.state, &f.auth, doc).await
}

/// `keys/sign-document/0.3` (tt-tf #1531): an ML-DSA-87 key signs
/// `mldsa87-jcs-2024` as a DID whose document lists it — the key decides the
/// suite — and the proof verifies under that key. 0.2 defines no suite for it,
/// so the same request there is `keyTypeUnsupported`.
#[cfg(feature = "webvh")]
#[tokio::test]
async fn an_ml_dsa_87_key_signs_mldsa87_jcs_2024_at_0_3_only() {
    const PQ_DID: &str = "did:webvh:QmMlDsa87Test:example.com";
    let f = Fixture::new().await;
    let public = ml_dsa_87_key(&f, "pq-attestation").await;
    let log = serde_json::json!({
        "versionId": "1-QmPq",
        "versionTime": "2026-11-17T12:00:00Z",
        "parameters": { "updateKeys": ["z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"] },
        "state": {
            "id": PQ_DID,
            "verificationMethod": [{
                "id": format!("{PQ_DID}#attestation"), "type": "Multikey",
                "controller": PQ_DID, "publicKeyMultibase": public,
            }],
            "assertionMethod": [format!("{PQ_DID}#attestation")],
        },
    })
    .to_string();
    vta_webvh::webvh_store::store_did_log(&f.state.webvh_ks, PQ_DID, &log)
        .await
        .unwrap();
    let mut credential = f.credential();
    credential["issuer"] = serde_json::json!(PQ_DID);

    #[allow(deprecated)] // superseded by 0.3, still served
    let before = vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_2;
    let out = sign_at(&f, before, "pq-attestation", credential.clone()).await;
    assert_eq!(
        code(&out),
        "keys/sign-document:keyTypeUnsupported",
        "{:#}",
        body(&out)
    );

    let out = sign_at(
        &f,
        vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_3,
        "pq-attestation",
        credential,
    )
    .await;
    assert_eq!(
        crate::test_support::response_conformance::observe(out.status, &out.body)
            .map(|b| String::from_utf8_lossy(&b).into_owned()),
        None,
        "keys/sign-document/0.3 conforms to its response schema"
    );
    let b = body(&out);
    assert!(out.status.is_success(), "{b:#}");
    let p = &b["payload"];
    assert_eq!(p["signerDid"], PQ_DID);
    assert_eq!(p["proof"]["cryptosuite"], "mldsa87-jcs-2024");
    assert_eq!(
        p["proof"]["verificationMethod"],
        format!("{PQ_DID}#attestation")
    );
    let key = vta_signing::PublicKey::from_did_key(&public).unwrap();
    vta_signing::di::verify_document(&p["document"], &key)
        .expect("the mldsa87-jcs-2024 proof verifies under the key");
}

/// `keys/sign-document/0.3` keeps 0.2's Ed25519 proof, and still refuses a key
/// type it defines no suite for.
#[tokio::test]
async fn sign_document_0_3_keeps_eddsa_and_refuses_a_key_type_without_a_suite() {
    let f = Fixture::new().await;
    let task = vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_3;
    let ed = sign_at(&f, task, &f.key_id, f.credential()).await;
    let b = body(&ed);
    assert!(ed.status.is_success(), "{b:#}");
    assert_eq!(b["payload"]["proof"]["cryptosuite"], "eddsa-jcs-2022");
    verifies(&b["payload"]["document"], ProofPurpose::AssertionMethod).await;

    p256_key(&f, "p256-key").await;
    let p256 = sign_at(&f, task, "p256-key", f.credential()).await;
    assert_eq!(code(&p256), "keys/sign-document:keyTypeUnsupported");
    assert_eq!(details(&p256)["keyType"], "p256");
}

/// The audit rows that record a `keys/sign-document` signature.
async fn signed_rows(state: &AppState) -> usize {
    state
        .audit_ks
        .prefix_iter_raw("log:")
        .await
        .unwrap()
        .into_iter()
        .filter(|(_, v)| String::from_utf8_lossy(v).contains("keys.sign-document"))
        .count()
}

/// `keys/sign-document/0.3` item 6: a signer DID longer than the 2,048
/// characters the response's `signerDid` admits — an ML-DSA-87 key's own
/// `did:key` — is `failedPrecondition`, before anything is signed.
#[tokio::test]
async fn a_signer_did_too_long_for_the_response_is_failed_precondition() {
    let f = Fixture::new().await;
    let public = ml_dsa_87_key(&f, "pq-did-key").await;
    let did = format!("did:key:{public}");
    assert!(did.len() > crate::operations::keys::SIGNER_DID_MAX_CHARS);
    let mut credential = f.credential();
    credential["issuer"] = serde_json::json!(did);
    let out = sign_at(
        &f,
        vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_3,
        "pq-did-key",
        credential,
    )
    .await;
    assert_eq!(
        code(&out),
        "keys/sign-document:failedPrecondition",
        "{:#}",
        body(&out)
    );
    assert_eq!(signed_rows(&f.state).await, 0, "nothing was signed");

    // A signature is audited, so the count above saw none.
    let ed = sign_at(
        &f,
        vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_3,
        &f.key_id,
        f.credential(),
    )
    .await;
    assert!(ed.status.is_success(), "{:#}", body(&ed));
    assert_eq!(signed_rows(&f.state).await, 1);
}

/// The 2,048-character bound is the pinned schema's: `keys/sign-document/0.3`'s
/// response caps `signerDid` at it.
#[test]
fn signer_did_bound_is_the_pinned_schemas() {
    let bundle: Value = serde_json::from_str(include_str!(
        "../../../vti-specs-core/trust-tasks/keys/sign-document/0.3.bundle.json"
    ))
    .unwrap();
    assert_eq!(
        bundle
            .pointer("/responseSchema/$defs/Did/maxLength")
            .and_then(Value::as_u64),
        Some(crate::operations::keys::SIGNER_DID_MAX_CHARS as u64),
        "the 0.3 response schema bounds signerDid at SIGNER_DID_MAX_CHARS"
    );
}
