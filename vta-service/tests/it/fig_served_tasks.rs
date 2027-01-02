//! The SDK client against a VTA of VTI-Fig, the supported release.
//!
//! A client method asks a task at its newest version first and older ones after
//! it. When the oldest one it asks is newer than what the release serves, the
//! method is dead against that VTA, and nothing in this workspace notices: here
//! the client and the VTA are always the same age. `keys/*` was lost that way
//! when the 0.1 versions went from the client (VTI-B084).
//!
//! `fixtures/fig_served_tasks.txt` is the list of Type URIs that VTA serves.
//! [`every_call_openvtc_and_did_git_sign_make_reaches_a_fig_vta`] runs each
//! client method those two programs call and fails when a method asks for
//! nothing on the list. When either starts to call another method, add it there;
//! when the supported release changes, replace the list.
//!
//! The other tests hold the condition under which `keys/*` may be asked at the
//! version from before keys had owners: only of a VTA that knows no owners.

use std::collections::BTreeSet;
use std::num::NonZeroU64;
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};
use vta_sdk::acl::ContextDirection;
use vta_sdk::client::loopback::LoopbackSink;
use vta_sdk::client::{CreateKeyRequest, ImportKeyRequest, VtaClient};
use vta_sdk::error::VtaError;
use vta_sdk::keys::{KeyRef, KeyType};
use vta_sdk::protocols::key_management::sign::SignAlgorithm;

type Answer = Box<dyn Fn(&str) -> Result<Value, VtaError> + Send + Sync>;

/// A VTA that serves the tasks of `served` and no other, and refuses the rest as
/// a VTA does.
struct Vta {
    served: BTreeSet<String>,
    /// Whether a refusal names the versions that are served
    /// (`details.servedVersions`).
    names_versions: bool,
    answer: Answer,
    /// Every task asked, with whether it is served.
    asked: Mutex<Vec<(String, bool)>>,
    /// Requests that do not fit the schema of the version they were asked at.
    malformed: Mutex<Vec<String>>,
}

impl Drop for Vta {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            let wrong = self.malformed.get_mut().unwrap();
            assert!(wrong.is_empty(), "{}", wrong.join("\n"));
        }
    }
}

impl LoopbackSink for Vta {
    fn dispatch(&self, type_uri: &str, payload: &Value) -> Result<Value, VtaError> {
        let served = self.served.contains(type_uri);
        self.asked
            .lock()
            .unwrap()
            .push((type_uri.to_string(), served));
        if served {
            if let Some(schema) = vti_specs::schema_index::schema_for(type_uri)
                && let Err(e) = trust_tasks_rs::validate::against_schema(schema, payload)
            {
                let wrong = format!("{type_uri}: {e}\n{payload:#}");
                self.malformed.lock().unwrap().push(wrong);
            }
            return (self.answer)(type_uri);
        }
        let family = |u: &str| u.rsplit_once('/').map(|(f, _)| f.to_string());
        Err(VtaError::UnsupportedTaskType {
            type_uri: type_uri.to_string(),
            served_versions: self
                .served
                .iter()
                .filter(|u| self.names_versions && family(u) == family(type_uri))
                .cloned()
                .collect(),
        })
    }
}

impl Vta {
    fn new(served: impl IntoIterator<Item = String>, answer: Answer) -> Self {
        Self {
            served: served.into_iter().collect(),
            names_versions: true,
            answer,
            asked: Mutex::default(),
            malformed: Mutex::default(),
        }
    }

    fn client(self: &Arc<Self>) -> VtaClient {
        VtaClient::loopback(self.clone())
    }

    /// What was asked since the last call, oldest first.
    fn take_asked(&self) -> Vec<(String, bool)> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }
}

fn fig_tasks() -> BTreeSet<String> {
    include_str!("fixtures/fig_served_tasks.txt")
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_string)
        .collect()
}

fn keys(task: &str) -> String {
    format!("https://trusttasks.org/spec/keys/{task}")
}

/// Every `keys/*` task that changed its meaning of a bare name, with the version
/// from before owners and the first one after it.
const BEFORE_AND_AFTER_OWNERS: &[(&str, &str, &str)] = &[
    ("create", "0.1", "0.2"),
    ("export-secret", "0.1", "0.2"),
    ("import", "0.1", "0.2"),
    ("import-wrapping-key", "0.1", "0.2"),
    ("list", "0.2", "0.3"),
    ("rename", "0.1", "0.2"),
    ("revoke", "0.1", "0.2"),
    ("set-exportability", "0.1", "0.2"),
    ("show", "0.1", "0.2"),
    ("sign", "0.1", "0.2"),
    ("sign-csr", "0.1", "0.2"),
    ("sign-document", "0.1", "0.2"),
    ("sign-jws", "0.1", "0.2"),
    ("sign-sshsig", "0.1", "0.2"),
];

/// A key record as a VTA without owners answers it.
fn old_record() -> Value {
    json!({
        "keyId": "k",
        "derivationPath": "m/26'/2'/0'/0'",
        "keyType": "ed25519",
        "status": "active",
        "publicKey": "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        "createdAt": "2026-11-01T00:00:00Z",
        "updatedAt": "2026-11-01T00:00:00Z",
    })
}

fn import(key_type: KeyType, jwe: bool) -> ImportKeyRequest {
    let sealed = Some("AAAA".to_string());
    ImportKeyRequest {
        key_type,
        private_key_sealed: sealed.clone().filter(|_| !jwe),
        private_key_jwe: sealed.filter(|_| jwe),
        private_key_multibase: None,
        label: None,
        context_id: Some("ctx".into()),
    }
}

/// Run every `keys/*` call of the client that changed its meaning, naming the
/// key as `key`, and hand `check` the task, the call's error and what was asked.
async fn each_keys_call(
    vta: &Arc<Vta>,
    key: KeyRef<'_>,
    mut check: impl FnMut(&str, Option<VtaError>, Vec<(String, bool)>),
) {
    use vta_sdk::protocols::key_management::{sign_csr, sign_sshsig};
    let c = vta.client();
    macro_rules! call {
        ($task:literal, $call:expr) => {
            let err = $call.await.err();
            check($task, err, vta.take_asked());
        };
    }
    if key.owner.is_none() {
        call!(
            "create",
            c.create_key(CreateKeyRequest::new(KeyType::Ed25519))
        );
        call!("import", c.import_key(import(KeyType::Ed25519, false)));
        call!("import", c.import_key(import(KeyType::Ed25519, true)));
        call!("import-wrapping-key", c.get_wrapping_key());
    }
    call!("list", c.list_keys_of(None, 50, None, None, key.owner));
    call!("show", c.get_key(key));
    call!("export-secret", c.get_key_secret(key));
    call!("rename", c.rename_key(key, "k2"));
    call!("revoke", c.invalidate_key(key));
    call!("revoke", c.invalidate_key_reporting(key, Some("left")));
    call!("set-exportability", c.set_key_exportability(key, false));
    call!("sign", c.sign(key, b"bytes", SignAlgorithm::EdDSA));
    let claims = json!({ "sub": "x" }).as_object().unwrap().clone();
    call!("sign-jws", c.sign_jws(key, Default::default(), claims));
    call!(
        "sign-document",
        c.sign_document(key, json!({ "issuer": "did:web:a.example" }), None)
    );
    let subject: Vec<sign_csr::SignCsrRdnAttribute> =
        serde_json::from_value(json!([{ "type": "CN", "value": "a.example" }])).unwrap();
    call!("sign-csr", c.sign_csr(key, subject, None));
    call!(
        "sign-sshsig",
        c.sign_sshsig(
            key,
            serde_json::from_value::<sign_sshsig::SignSshsigAlgorithm>(json!("EdDSA")).unwrap(),
            "git",
            serde_json::from_value::<sign_sshsig::SshsigHashAlgorithm>(json!("sha512")).unwrap(),
            &[7; 64],
        )
    );
}

/// Each client method OpenVTC and did-git-sign call (did-git-sign 0.48 and the
/// bridge beside it) asks for at least one version a VTI-Fig VTA serves.
#[tokio::test]
async fn every_call_openvtc_and_did_git_sign_make_reaches_a_fig_vta() {
    use vta_sdk::protocols::app_state::{AppStateWrite, PutManyMode};
    use vta_sdk::protocols::backup_management::descriptors::IdentityChange;
    use vta_sdk::protocols::persona::{Provenance, ValueType};

    let vta = Arc::new(Vta::new(fig_tasks(), Box::new(|_| Ok(Value::Null))));
    let c = vta.client();
    let mut dead = Vec::new();
    macro_rules! calls {
        ($($method:ident ( $($arg:expr),* $(,)? );)+) => {$(
            // The answer is `null`, so most methods end in a decode error; what
            // was asked is the subject.
            let outcome = c.$method($($arg),*).await.err();
            let asked = vta.take_asked();
            if !asked.iter().any(|(_, served)| *served) {
                dead.push(format!("{}: {asked:?} {outcome:?}", stringify!($method)));
            }
        )+};
    }
    let did = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
    let id = "01JH0000000000000000000000";
    let webvh = "did:webvh:QmScid:a.example";
    let invitation = "invitation";
    let new_did = vta_sdk::client::CreateDidWebvhRequest {
        context_id: "ctx".into(),
        server_id: None,
        url: Some("https://a.example".into()),
        path: None,
        path_mode: None,
        domain: None,
        label: None,
        portable: true,
        add_mediator_service: false,
        add_tsp_service: false,
        additional_services: None,
        pre_rotation_count: 0,
        did_document: None,
        did_log: None,
        set_primary: false,
        signing_key_id: None,
        ka_key_id: None,
        template: None,
        template_context: None,
        template_vars: Default::default(),
    };
    let some = |n: u64| NonZeroU64::new(n);

    calls! {
        // keys
        create_key(CreateKeyRequest::new(KeyType::Ed25519));
        import_key(import(KeyType::Ed25519, false));
        get_key("k");
        get_key_secret("k");
        list_keys(None, 50, None, None);
        list_all_keys(Some("active"), Some("ctx"));
        sign("k", b"bytes", SignAlgorithm::EdDSA);
        fetch_did_secrets_bundle("ctx");
        // app state
        app_state_changes_since("ctx", "ns", 0, None, false, None, None);
        app_state_delete("ctx", "ns", "key", None);
        app_state_get("ctx", "ns", "key", false);
        app_state_list("ctx", None, None, false, None, None);
        app_state_put("ctx", "ns", "key", json!(1), None);
        app_state_put_many(
            "ctx",
            "ns",
            vec![{
                let mut w = AppStateWrite::new("key".into());
                w.value = Some(json!(1));
                w
            }],
            PutManyMode::Atomic
        );
        backup_import_with_identity(
            b"bytes",
            "a long enough password",
            false,
            IdentityChange::Keep,
            &mut |_| {}
        );
        // access, contexts, DIDs
        create_acl(vta_sdk::client::CreateAclRequest::new(did, "reader"));
        get_acl(did);
        list_acl(None);
        list_acl_in_direction(None, ContextDirection::Subtree);
        update_acl(did, Default::default());
        delete_acl(did);
        create_context(vta_sdk::client::CreateContextRequest::new("ctx", "Context"));
        get_context("ctx");
        list_contexts();
        preview_delete_context("ctx");
        delete_context("ctx", false);
        create_did_webvh_presented(
            new_did,
            Default::default()
        );
        get_did_webvh_log(webvh);
        delete_did_webvh(webvh);
        list_webvh_servers();
        list_dids(&Default::default());
        // devices, notifications, the agent itself
        device_register(
            json!({ "kind": "companion", "formFactor": "desktop" }),
            "laptop",
            None,
            None
        );
        device_heartbeat_named(None, Some("laptop"));
        device_list(json!({}));
        notifications_list_json(json!({ "contextId": "ctx" }));
        notifications_deposit_json(json!({ "contextId": "ctx", "document": { "id": "urn:uuid:1" } }));
        collection_claim_json(json!({ "contextId": "ctx", "identifier": did }));
        collection_release_json(json!({ "contextId": "ctx", "identifier": did }));
        restore_status();
        supported_trust_tasks(&[]);
        // credentials
        cred_vault_archive(id, None);
        cred_vault_delete(id, false, None);
        cred_vault_get(id);
        cred_vault_purge(id, None);
        cred_vault_query(json!({}));
        cred_vault_receive(json!({ "id": "urn:uuid:vc-1" }), None);
        cred_vault_restore(id, None);
        cred_vault_unarchive(id, None);
        // personas
        persona_attribute_delete(id, false, None);
        persona_attribute_get(id, false, false, None);
        persona_attribute_list(None, false, false, None, some(10), None);
        persona_attribute_purge_version(id, Some(&[1]));
        persona_attribute_put(
            "email",
            json!("a@a.example"),
            ValueType::String,
            Provenance::SelfAsserted,
            None,
            vec![],
            None,
            None
        );
        persona_binding_get("ctx", did);
        persona_binding_list("ctx", None, None);
        persona_binding_set("ctx", Some(did), Some(id), vec![], None, None, None);
        persona_contact_delete("ctx", id);
        persona_contact_get("ctx", id, None, false);
        persona_contact_list("ctx", None, None, None, None);
        persona_contact_put(
            "ctx",
            did,
            did,
            serde_json::from_value(json!({ "claims": [] })).unwrap(),
            vec![],
            None
        );
        persona_correlation_analyze(Some(id), None, None);
        persona_disclosure_history(None, None, None, None, None, None);
        persona_disclosure_present("ctx", id, None, None);
        persona_disclosure_preview("ctx", did, did, vec!["email".into()], None, None);
        persona_local_binding_set("ctx", did, Some(id), None, None, None);
        persona_local_profile_delete("ctx", id, false);
        persona_local_profile_get("ctx", id);
        persona_local_profile_list("ctx", None, None);
        persona_local_profile_put("ctx", "Work", vec![], None, None);
        persona_profile_delete(id, false, None);
        persona_profile_get(id, false);
        persona_profile_list(None, None, false);
        persona_profile_put("Work", vec![], vec![], None, None, None);
        persona_profile_reinstate(id, None, None);
        persona_profile_retire(id, None, None);
        persona_profile_timeline(id, None, None, None, None);
        persona_profile_usage(id, None);
        persona_renderers_list();
        // rooms
        room_key_package(did, invitation);
        room_list(false);
        room_welcome(did, invitation, "AAEAAgADAAQ", None);
    }
    dead.append(&mut vta.malformed.lock().unwrap());
    assert!(
        dead.is_empty(),
        "a VTA of the supported release serves no version these methods ask for, or they asked nothing:\n{}",
        dead.join("\n")
    );
}

/// A VTI-Fig VTA is asked every `keys/*` task at the version it serves, last.
#[tokio::test]
async fn keys_calls_end_at_the_version_a_fig_vta_serves() {
    let vta = Arc::new(Vta::new(fig_tasks(), Box::new(|_| Ok(Value::Null))));
    let mut seen = BTreeSet::new();
    each_keys_call(&vta, KeyRef::from("k"), |task, _, asked| {
        let (_, old, new) = BEFORE_AND_AFTER_OWNERS
            .iter()
            .find(|(t, ..)| *t == task)
            .unwrap();
        let at = |v: &str| keys(&format!("{task}/{v}"));
        let uris: Vec<_> = asked.iter().map(|(u, _)| u.clone()).collect();
        assert_eq!(uris.last(), Some(&at(old)), "{task}: {uris:?}");
        assert!(uris.contains(&at(new)), "{task}: {uris:?}");
        seen.insert(task.to_string());
    })
    .await;
    assert_eq!(seen.len(), BEFORE_AND_AFTER_OWNERS.len(), "{seen:?}");
}

/// A VTA that knows owners is never asked the version from before them, whatever
/// it answers: that version does not promise that a bare name is the caller's own.
#[tokio::test]
async fn a_vta_that_knows_owners_is_never_asked_the_version_before_them() {
    // The oldest VTA that knows owners still serves the versions before them too.
    let served = || {
        BEFORE_AND_AFTER_OWNERS
            .iter()
            .flat_map(|(task, old, new)| [old, new].map(|v| keys(&format!("{task}/{v}"))))
    };
    let answers: [Answer; 4] = [
        Box::new(|_| Ok(Value::Null)),
        Box::new(|_| Err(VtaError::Forbidden("permissionDenied".into()))),
        Box::new(|_| Err(VtaError::NotFound("keys:notFound".into()))),
        Box::new(|_| Err(VtaError::Validation("malformedRequest".into()))),
    ];
    for answer in answers {
        let vta = Arc::new(Vta::new(served(), answer));
        each_keys_call(&vta, KeyRef::from("k"), |task, _, asked| {
            let new = BEFORE_AND_AFTER_OWNERS
                .iter()
                .find(|(t, ..)| *t == task)
                .map(|(_, _, new)| keys(&format!("{task}/{new}")));
            assert_eq!(asked.last().map(|(u, _)| u.clone()), new, "{asked:?}");
        })
        .await;
    }
}

/// A refusal that names a newer version as served, or versions without the old
/// one, does not lead to the old one either.
#[tokio::test]
async fn a_refusal_that_names_other_versions_does_not_lead_to_the_old_one() {
    struct Refuses(Vec<String>, Mutex<Vec<String>>);
    impl LoopbackSink for Refuses {
        fn dispatch(&self, type_uri: &str, _: &Value) -> Result<Value, VtaError> {
            self.1.lock().unwrap().push(type_uri.to_string());
            Err(VtaError::UnsupportedTaskType {
                type_uri: type_uri.to_string(),
                served_versions: self.0.clone(),
            })
        }
    }
    for (named, old_is_asked) in [
        (vec![], true),
        (vec!["show/0.1"], true),
        (vec!["show/0.1", "show/0.2"], false),
        (vec!["show/0.9"], false),
    ] {
        let vta = Arc::new(Refuses(
            named.iter().map(|v| keys(v)).collect(),
            Mutex::default(),
        ));
        let r = VtaClient::loopback(vta.clone()).get_key("k").await;
        assert!(matches!(r, Err(VtaError::UnsupportedTaskType { .. })));
        let asked = vta.1.lock().unwrap().clone();
        assert_eq!(asked.contains(&keys("show/0.1")), old_is_asked, "{named:?}");
    }
}

/// A request that names an owner cannot be put at the old version: the owner is
/// not dropped, and the error says that the VTA is the older side.
#[tokio::test]
async fn a_named_owner_is_never_dropped_for_an_older_vta() {
    for names_versions in [true, false] {
        let mut vta = Vta::new(fig_tasks(), Box::new(|_| Ok(Value::Null)));
        vta.names_versions = names_versions;
        let vta = Arc::new(vta);
        let key = KeyRef::with_owner("k", Some("did:web:owner.example"));
        each_keys_call(&vta, key, |task, err, asked| {
            assert!(asked.iter().all(|(_, served)| !served), "{task}: {asked:?}");
            let err = err.expect("no version was served");
            assert!(
                matches!(err, VtaError::UnsupportedTaskType { .. }),
                "{task}: {err}"
            );
            if names_versions {
                assert!(
                    err.to_string()
                        .contains("the peer is older than this client"),
                    "{task}: {err}"
                );
            }
        })
        .await;
    }
}

/// A key type or algorithm the old versions do not list is not asked there, and
/// is reported as the VTA's age rather than as an invalid request.
#[tokio::test]
async fn a_key_type_the_old_version_does_not_list_is_not_asked_there() {
    let vta = Arc::new(Vta::new(fig_tasks(), Box::new(|_| Ok(Value::Null))));
    let c = vta.client();
    let mut errors = Vec::new();
    for key_type in [KeyType::MlDsa87, KeyType::MlKem1024] {
        errors.push(
            c.create_key(CreateKeyRequest::new(key_type.clone()))
                .await
                .err(),
        );
        errors.push(c.import_key(import(key_type, false)).await.err());
    }
    errors.push(c.sign("k", b"bytes", SignAlgorithm::MlDsa87).await.err());
    for err in errors {
        let err = err.expect("no version lists it").to_string();
        assert!(err.contains("the peer is older than this client"), "{err}");
    }
    let asked = vta.take_asked();
    assert!(asked.iter().all(|(_, served)| !served), "{asked:?}");
}

/// The old versions' answers read: a record has no `owner`, a wrapping key no
/// post-quantum half.
#[tokio::test]
async fn the_answers_of_a_fig_vta_are_read() {
    let answer: Answer = Box::new(|uri| {
        Ok(match uri.rsplit('/').nth(1).unwrap() {
            "list" => json!({ "keys": [old_record()] }),
            "show" | "create" | "import" => json!({ "key": old_record() }),
            "import-wrapping-key" => json!({
                "keyId": "wrap-1",
                "wrappingKey": "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
                "expiresAt": "2026-11-01T00:05:00Z",
            }),
            other => panic!("no answer written for {other}"),
        })
    });
    let vta = Arc::new(Vta::new(fig_tasks(), answer));
    let c = vta.client();
    let key = c.get_key("k").await.expect("keys/show/0.1");
    assert_eq!((key.key_id.as_str(), key.owner), ("k", None));
    let all = c.list_all_keys(None, None).await.expect("keys/list/0.2");
    assert_eq!(all.len(), 1);
    let made = c
        .create_key(CreateKeyRequest::new(KeyType::Ed25519))
        .await
        .expect("keys/create/0.1");
    assert_eq!(made.key_id, "k");
    c.import_key(import(KeyType::Ed25519, false))
        .await
        .expect("keys/import/0.1");
    c.get_wrapping_key()
        .await
        .expect("keys/import-wrapping-key/0.1");
}
