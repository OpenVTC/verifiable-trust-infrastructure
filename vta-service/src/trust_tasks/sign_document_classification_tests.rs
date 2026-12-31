//! `keys/sign-document` and `keys/derive-and-sign-document` refuse every
//! document type the signing classification keeps to `vault/sign-trust-task`
//! (`crate::operations::signing_classification`), in every version and
//! fragment, as `permissionDenied` (VTI-KEY-089, `vault/sign-trust-task/0.4`
//! item 7a); and `keys/sign-document` refuses an expired document.

use super::*;
use crate::acl::Role;
use crate::operations::persona::test_fixture::did_key_persona;
use crate::operations::signing_classification::{REGISTRY, SigningClass};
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

fn gated(slug: &str) -> bool {
    REGISTRY
        .iter()
        .any(|r| r.slug == slug && r.class.refused_by_general_signers())
}

/// A document of `type_uri`, issued by `issuer`, that an approver would sign.
fn approval(type_uri: &str, issuer: &str) -> Value {
    serde_json::json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuer": issuer,
        "recipient": "did:web:vta.example",
        "issuedAt": crate::clock::rfc3339_secs(crate::clock::now()),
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
    /// The key's owner: an admin of `CTX`.
    owner: AuthClaims,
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
            &state.key_engine,
            &state.audit_sink,
            CTX,
            "approver-key",
        )
        .await;
        let owner = claims(
            "did:key:z6MkClientWalletExample",
            Role::Admin,
            vec![CTX.into()],
        );
        crate::test_support::give_key_to(&state, &persona.key_id, &owner.did).await;
        Self {
            state,
            _dir: dir,
            owner,
            did: persona.did,
            key_id: persona.key_id,
        }
    }

    /// `keys/sign-document/0.6` of `document` with the approver's key, as
    /// `auth`.
    async fn sign_document_as(&self, auth: &AuthClaims, document: Value) -> TrustTaskOutcome {
        let uri: TypeUri = vta_sdk::trust_tasks::TASK_KEYS_SIGN_DOCUMENT_0_6
            .parse()
            .expect("task uri");
        let doc = TrustTask::new(
            format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            uri,
            serde_json::json!({
                "keyId": self.key_id,
                "keyOwner": self.owner.did,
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
    // Refused by the classification, not by some other gate on the way.
    let text = b.to_string();
    assert!(
        text.contains("does not sign") && text.contains(" documents"),
        "{what} refused for another reason: {b:#}"
    );
}

/// For each gated slug, one test per door: every pinned version and fragment,
/// and an unknown version, is refused `permissionDenied` after the capability
/// gate (the caller holds `sign-document` / is a super-admin).
macro_rules! gated_slug_tests {
    ($($name:ident => $slug:literal,)*) => {
        mod keys_sign_document {
            use super::*;
            $(
                #[tokio::test]
                async fn $name() {
                    assert!(gated($slug), "{} is not gated", $slug);
                    let f = Fixture::new().await;
                    for type_uri in spellings($slug) {
                        let out = f
                            .sign_document_as(&f.owner, approval(&type_uri, &f.did))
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
                    assert!(gated($slug), "{} is not gated", $slug);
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
        /// Every gated row has its tests above.
        #[test]
        fn every_gated_slug_has_a_test_per_door() {
            let tested = [$($slug),*];
            for r in REGISTRY.iter().filter(|r| r.class.refused_by_general_signers()) {
                assert!(tested.contains(&r.slug), "{} has no door test", r.slug);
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
    hcp_entries_confirm => "hcp/entries/confirm",
    hcp_grants_elect => "hcp/grants/elect",
    hcp_grants_vta_answer => "hcp/grants/vta-answer",
}

/// A registry type this build does not classify — an unpinned slug — is
/// refused at both doors: a new approval type is not signable by default.
#[tokio::test]
async fn an_unclassified_registry_type_is_refused_at_both_doors() {
    let f = Fixture::new().await;
    // Assembled, so the produced-URI source census does not read it as a
    // document this service sends.
    let type_uri = &format!(
        "{}/spec/approvals/some-new-kind/0.1",
        "https://trusttasks.org"
    );
    let out = f
        .sign_document_as(&f.owner, approval(type_uri, &f.did))
        .await;
    assert_refused(&out, type_uri);
    let out = f
        .derive_and_sign_document(approval(type_uri, "did:key:z6MkAny"))
        .await;
    assert_refused(&out, type_uri);

    // Controls: the same callers sign a pinned, unguarded type at each door,
    // so every refusal in this file is the document type's.
    let free = "https://trusttasks.org/spec/vtc/directory/card/publish/0.1";
    let out = f.sign_document_as(&f.owner, approval(free, &f.did)).await;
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
/// a `task-consent/decision` signed as the approver — the decision that would
/// satisfy a consent rule with no user verification. Each pinned version is
/// refused `permissionDenied`, and nothing signed comes back; the same entry
/// still signs a credential as that DID, so the refusal is the document type's,
/// not a lack of authority over the key.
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
        "https://trusttasks.org/spec/task-consent/decision/0.3",
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.7",
        "https://trusttasks.org/spec/auth/step-up/approve-response/0.8",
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
            .sign_document_as(&f.owner, document(expires.clone()))
            .await;
        let b = body(&out);
        assert!(!out.status.is_success(), "{expires}: {b:#}");
        assert!(b.pointer("/payload/document").is_none(), "{expires}: {b:#}");
    }
    let future =
        crate::clock::rfc3339_secs(crate::clock::now() + std::time::Duration::from_secs(3600));
    let out = f
        .sign_document_as(&f.owner, document(Value::from(future)))
        .await;
    assert!(out.status.is_success(), "{:#}", body(&out));
}

/// `keys/derive-and-sign-document` refuses an expired document too.
#[tokio::test]
async fn derive_and_sign_document_refuses_an_expired_document() {
    let f = Fixture::new().await;
    let document = |expires: Value| {
        serde_json::json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": "https://trusttasks.org/spec/vtc/directory/card/publish/0.1",
            "issuer": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            "recipient": "did:web:vtc.example",
            "issuedAt": "2026-12-03T00:00:00Z",
            "expiresAt": expires,
            "payload": {},
        })
    };
    for expires in [
        Value::from("2020-01-01T00:00:00Z"),
        Value::from("next tuesday"),
    ] {
        let out = f.derive_and_sign_document(document(expires.clone())).await;
        let b = body(&out);
        assert!(!out.status.is_success(), "{expires}: {b:#}");
        assert!(b.pointer("/payload/document").is_none(), "{expires}: {b:#}");
    }
    let future =
        crate::clock::rfc3339_secs(crate::clock::now() + std::time::Duration::from_secs(3600));
    let out = f
        .derive_and_sign_document(document(Value::from(future)))
        .await;
    assert!(out.status.is_success(), "{:#}", body(&out));
}

/// Item 7a's declining values are the registry's, so the vault and the general
/// signers read one table.
#[test]
fn the_vault_reads_the_same_table() {
    use crate::operations::vault::user_verification::declining_value;
    for r in REGISTRY {
        let uri: TypeUri = format!("https://trusttasks.org/spec/{}/0.1", r.slug)
            .parse()
            .unwrap();
        let expected = match r.class {
            SigningClass::UserVerified { declining } => Some(declining),
            SigningClass::MemberOnly { declining, .. } => declining,
            _ => None,
        };
        assert_eq!(declining_value(&uri), expected, "{}", r.slug);
    }
}
