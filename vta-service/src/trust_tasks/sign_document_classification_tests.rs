//! `keys/sign-document` and `keys/derive-and-sign-document` refuse every
//! document type that carries a person's decision
//! (`crate::operations::signing_classification::GATED`), in every version and
//! fragment, as `permissionDenied` (VTI-KEY-089); and `keys/sign-document`
//! refuses an expired document.

use super::*;
use crate::acl::Role;
use crate::operations::persona::test_fixture::did_key_persona;
use crate::operations::signing_classification::GATED;
use crate::test_support::build_signing_test_app_state;
use trust_tasks_rs::TypeUri;

const CTX: &str = "personal";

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

fn claims(did: &str, role: Role, contexts: Vec<String>) -> AuthClaims {
    AuthClaims {
        did: did.to_string(),
        role,
        allowed_contexts: contexts,
        session_id: "internal:test".into(),
        access_expires_at: 0,
        issued_at: 0,
        amr: vec!["internal".into()],
        acr: String::new(),
    }
}

/// Every spelling of `slug` a general signer must refuse: each pinned version,
/// bare and as `#request` and `#response`, and a version this build does not
/// know, under the registry and under a private authority.
fn spellings(slug: &str) -> Vec<String> {
    let mut out: Vec<String> = vti_specs::schema_index::type_uris()
        .filter_map(|u| u.parse::<TypeUri>().ok())
        .filter(|u| u.slug() == slug)
        .flat_map(|u| {
            let bare = u.bare().to_string();
            [
                bare.clone(),
                format!("{bare}#request"),
                format!("{bare}#response"),
            ]
        })
        .collect();
    out.push(format!("https://trusttasks.org/spec/{slug}/0.99"));
    out.push(format!("https://trusttasks.org/spec/{slug}/7.0#request"));
    out.push(format!("https://registry.example/spec/{slug}/0.1"));
    out.sort();
    out.dedup();
    out
}

fn now_plus(secs: i64) -> String {
    (chrono::Utc::now() + chrono::Duration::seconds(secs))
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

/// A document of `type_uri`, issued by `issuer`, that an approver would sign.
fn approval(type_uri: &str, issuer: &str) -> Value {
    serde_json::json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuer": issuer,
        "recipient": "did:web:vta.example",
        "issuedAt": now_plus(0),
        "payload": {
            "decision": "approve",
            "challenge": "z6MkChallengeChallengeChallenge",
            "payloadDigest": "zQmPayloadDigest",
        },
    })
}

struct Fixture {
    state: AppState,
    _dir: tempfile::TempDir,
    /// An admin of `CTX`.
    admin: AuthClaims,
    /// A `did:key` persona in `CTX` — the approver.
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
            &state.seed_store,
            &state.audit_sink,
            CTX,
            "approver-key",
        )
        .await;
        Self {
            state,
            _dir: dir,
            admin: claims(
                "did:key:z6MkClientWalletExample",
                Role::Admin,
                vec![CTX.into()],
            ),
            did: persona.did,
            key_id: persona.key_id,
        }
    }

    /// `keys/sign-document/0.1` of `document` with the approver's key, as
    /// `auth`.
    async fn sign_document_as(&self, auth: &AuthClaims, document: Value) -> TrustTaskOutcome {
        let uri: TypeUri = vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_1
            .parse()
            .expect("task uri");
        let doc = TrustTask::new(
            format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            uri,
            serde_json::json!({
                "keyId": self.key_id,
                "document": document,
                "proofPurpose": "authentication",
            }),
        );
        handle_sign_document(&self.state, auth, doc).await
    }

    /// `keys/derive-and-sign-document/0.1` of `document`, as a super-admin,
    /// inside `m/26'/9'`.
    async fn derive_and_sign_document(&self, document: Value) -> TrustTaskOutcome {
        let uri: TypeUri = "https://trusttasks.org/spec/keys/derive-and-sign-document/0.1"
            .parse()
            .expect("task uri");
        let doc = TrustTask::new(
            format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            uri,
            serde_json::json!({
                "keyType": "ed25519",
                "derivationPath": "m/26'/9'/0'",
                "document": document,
            }),
        );
        let super_admin = claims("did:key:z6MkTestSuperAdmin", Role::Admin, vec![]);
        handle_derive_and_sign_document(&self.state, &super_admin, doc).await
    }
}

fn assert_refused(out: &TrustTaskOutcome, what: &str) {
    let b = body(out);
    assert!(!out.status.is_success(), "{what} was signed: {b:#}");
    assert!(b.pointer("/payload/document").is_none(), "{what}: {b:#}");
    assert_eq!(code(out), "permissionDenied", "{what}: {b:#}");
}

/// For each gated slug, one test per door: every pinned version and fragment,
/// and an unknown version, is refused `permissionDenied` after the capability
/// gate.
macro_rules! gated_slug_tests {
    ($($name:ident => $slug:literal,)*) => {
        mod keys_sign_document {
            use super::*;
            $(
                #[tokio::test]
                async fn $name() {
                    let f = Fixture::new().await;
                    for type_uri in spellings($slug) {
                        let out = f
                            .sign_document_as(&f.admin, approval(&type_uri, &f.did))
                            .await;
                        assert_refused(&out, &type_uri);
                    }
                }
            )*
        }
        mod keys_derive_and_sign_document {
            use super::*;
            $(
                #[tokio::test]
                async fn $name() {
                    let f = Fixture::new().await;
                    for type_uri in spellings($slug) {
                        let out = f
                            .derive_and_sign_document(approval(&type_uri, "did:key:z6MkAny"))
                            .await;
                        assert_refused(&out, &type_uri);
                    }
                }
            )*
        }
        /// Every gated slug has its tests above.
        #[test]
        fn every_gated_slug_has_a_test_per_door() {
            let tested = [$($slug),*];
            for (slug, _) in GATED {
                assert!(tested.contains(slug), "{slug} has no door test");
            }
        }
    };
}

gated_slug_tests! {
    vti_key_089_step_up_approve_response => "auth/step-up/approve-response",
    vti_key_089_task_consent_decision => "task-consent/decision",
    oob_grant => "auth/oob/grant",
    oob_identify => "auth/oob/identify",
    signing_key_authorize => "auth/signing-key/authorize",
    step_up_approver_attest => "auth/step-up/approver/attest",
    consent_decision => "consent/decision",
    confirm_response => "confirm/response",
    git_ns_right_ratify => "git-ns/right/ratify",
}

/// Controls: the same callers sign an unguarded type at each door, so every
/// refusal in this file is the document type's.
#[tokio::test]
async fn an_unguarded_type_still_signs_at_both_doors() {
    let f = Fixture::new().await;
    let free = "https://trusttasks.org/spec/vtc/directory/card/publish/0.1";
    let out = f.sign_document_as(&f.admin, approval(free, &f.did)).await;
    assert!(out.status.is_success(), "{:#}", body(&out));
    let out = f
        .derive_and_sign_document(approval(
            "https://trusttasks.org/spec/auth/authenticate/0.3",
            "did:key:z6MkAny",
        ))
        .await;
    assert!(out.status.is_success(), "{:#}", body(&out));
}

/// VTI-KEY-089: an entry holding only the
/// application role in the approver's context, with `sign-document`, asks for
/// a `task-consent/decision` or step-up approval signed as the approver. It is
/// refused `permissionDenied`; the same entry still signs a credential as that
/// DID, so the refusal is the document type's.
#[tokio::test]
async fn vti_key_089_an_application_entry_cannot_sign_a_consent_decision_as_an_approver() {
    let f = Fixture::new().await;
    let agent = claims(
        "did:key:z6MkApplicationAgent",
        Role::Application,
        vec![CTX.into()],
    );
    let mut entry = crate::acl::AclEntry::new(&agent.did, Role::Application, "did:key:zRoot");
    entry.allowed_contexts = vec![CTX.into()];
    entry.capabilities = vec![crate::acl::Capability::SignDocument];
    crate::acl::store_acl_entry(&f.state.acl_ks, &entry)
        .await
        .unwrap();

    for type_uri in [
        "https://trusttasks.org/spec/task-consent/decision/0.2",
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
    ] {
        let out = f.sign_document_as(&agent, approval(type_uri, &f.did)).await;
        assert_refused(&out, type_uri);
    }

    let credential = serde_json::json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "id": "urn:uuid:7c0e9a44-2b1d-4f6e-9a35-1d2c3b4a5e60",
        "type": ["VerifiableCredential"],
        "issuer": f.did,
        "validFrom": "2026-10-18T09:00:00Z",
        "credentialSubject": { "id": "did:example:subject" },
    });
    let out = f.sign_document_as(&agent, credential).await;
    assert!(out.status.is_success(), "{:#}", body(&out));
}

/// `keys/sign-document` refuses a document whose `expiresAt` has passed, or is
/// not a time, as `vault/sign-trust-task` does; one that has not passed signs.
#[tokio::test]
async fn sign_document_refuses_an_expired_document() {
    let f = Fixture::new().await;
    let document = |expires: Value| {
        serde_json::json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": "https://trusttasks.org/spec/vtc/directory/card/publish/0.1",
            "issuer": f.did,
            "recipient": "did:web:vtc.example",
            "issuedAt": "2026-12-03T00:00:00Z",
            "expiresAt": expires,
            "payload": {},
        })
    };
    for expires in [
        Value::from("2020-01-01T00:00:00Z"),
        Value::from("next tuesday"),
        Value::from(1_700_000_000),
    ] {
        let out = f
            .sign_document_as(&f.admin, document(expires.clone()))
            .await;
        let b = body(&out);
        assert!(!out.status.is_success(), "{expires}: {b:#}");
        assert!(b.pointer("/payload/document").is_none(), "{expires}: {b:#}");
    }
    let out = f
        .sign_document_as(&f.admin, document(Value::from(now_plus(3600))))
        .await;
    assert!(out.status.is_success(), "{:#}", body(&out));
}
