use std::sync::Mutex;

use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
use affinidi_did_webs::{DidWebs, Kels, resolve_from_artifacts};

use super::*;
use crate::acl::Role;
use crate::keys::seed_store::PlaintextSeedStore;
use crate::test_support::{
    TestStore, admin_claims_for_context, bootstrap_test_vta, open_test_store, seed_acl_entry,
    seed_webvh_server, test_admin_did,
};

const MEDIATOR: &str = "did:peer:2.Vz6MkMediator.Ez6LSMediator";

/// A host that records what it was given and answers as a did-hosting
/// service does: the DID built from the domain and the slot.
#[derive(Default)]
struct RecordingHost {
    published: Mutex<Vec<(String, String, Option<String>)>>,
    /// Answer with this DID instead of the one the slot names.
    lie: Option<String>,
    /// Refuse every publication while set, as an unreachable host would.
    down: std::sync::atomic::AtomicBool,
    /// Refuse every publication while set, as a host that declines it does.
    refuse: std::sync::atomic::AtomicBool,
    /// Take every publication, then answer a refusal, as a host does to a
    /// redelivery of a publication whose first reply was lost.
    refuse_after_taking: std::sync::atomic::AtomicBool,
    deleted: Mutex<Vec<(String, Option<String>)>>,
}

impl WebsHost for RecordingHost {
    async fn resolve_domain(&self, requested: Option<&str>) -> Result<String, AppError> {
        Ok(requested.unwrap_or("hosting.example").to_string())
    }

    async fn publish(
        &self,
        mnemonic: &str,
        keri_cesr: &str,
        domain: Option<&str>,
    ) -> Result<RequestUriResponse, AppError> {
        if self.down.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(AppError::Internal("hosting server unreachable".into()));
        }
        if self.refuse.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(AppError::Conflict(
                "the hosting server refused the publication".into(),
            ));
        }
        self.published.lock().unwrap().push((
            mnemonic.to_string(),
            keri_cesr.to_string(),
            domain.map(str::to_string),
        ));
        if self
            .refuse_after_taking
            .load(std::sync::atomic::Ordering::SeqCst)
        {
            return Err(AppError::Conflict(
                "the hosting server refused the publication".into(),
            ));
        }
        let label = domain.unwrap_or("hosting.example").replace(':', "%3A");
        let did = format!("did:webs:{label}:{}", mnemonic.replace('/', ":"));
        Ok(RequestUriResponse {
            // As the host answers (`DidRecord`): the log's URL, and the
            // identifier it derived. `lie` makes the identifier another one.
            did_url: format!(
                "https://{}/{mnemonic}/keri.cesr",
                domain.unwrap_or("hosting.example")
            ),
            mnemonic: mnemonic.to_string(),
            did_id: Some(self.lie.clone().unwrap_or(did)),
        })
    }

    async fn delete(&self, mnemonic: &str, domain: Option<&str>) -> Result<(), AppError> {
        self.deleted
            .lock()
            .unwrap()
            .push((mnemonic.to_string(), domain.map(str::to_string)));
        Ok(())
    }

    /// What it last took for the slot.
    async fn served_stream(
        &self,
        mnemonic: &str,
        _domain: Option<&str>,
    ) -> Result<Option<String>, AppError> {
        Ok(self
            .published
            .lock()
            .unwrap()
            .iter()
            .rev()
            .find(|(m, ..)| m == mnemonic)
            .map(|(_, stream, _)| stream.clone()))
    }
}

impl RecordingHost {
    fn last_stream(&self) -> String {
        self.published
            .lock()
            .unwrap()
            .last()
            .expect("published")
            .1
            .clone()
    }

    fn publications(&self) -> usize {
        self.published.lock().unwrap().len()
    }
}

struct Fixture {
    ts: TestStore,
    config: AppConfig,
    audit: vta_audit::SharedAuditSink,
    key_engine: crate::keys::engine::KeyEngine,
    resolver: DIDCacheClient,
    /// The live secrets of this VTA's own identity, where a test has some.
    identity_secrets: Option<Vec<affinidi_tdk::secrets_resolver::ThreadedSecretsResolver>>,
}

impl Fixture {
    async fn new() -> Self {
        let ts = open_test_store().await;
        let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
        let mut config = deps.config.read().await.clone();
        config.dids.webs_enabled = true;
        config.messaging = Some(
            serde_json::from_value(json!({ "mediator_did": MEDIATOR })).expect("messaging config"),
        );
        crate::contexts::create_context(&ts.contexts_ks, "acme", "Acme")
            .await
            .expect("context");
        seed_webvh_server(&ts.webvh_ks, "host-1", "did:web:hosting.example").await;
        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("resolver");
        Self {
            audit: vta_audit::shared_keyspace_sink(ts.audit_ks.clone()),
            key_engine: crate::keys::engine::KeyEngine::new(std::sync::Arc::new(
                PlaintextSeedStore::new(&ts.data_dir),
            )),
            ts,
            config,
            resolver,
            identity_secrets: None,
        }
    }

    fn deps(&self) -> WebsDeps<'_> {
        WebsDeps {
            keys_ks: &self.ts.keys_ks,
            contexts_ks: &self.ts.contexts_ks,
            webvh_ks: &self.ts.webvh_ks,
            webs_ks: &self.ts.webs_ks,
            did_templates_ks: Some(&self.ts.did_templates_ks),
            acl_ks: Some(&self.ts.acl_ks),
            approvers: Some(&self.ts.approvers),
            audit: &self.audit,
            key_engine: &self.key_engine,
            config: &self.config,
            did_resolver: &self.resolver,
            identity_secrets: self
                .identity_secrets
                .as_ref()
                .map(|v| v as &dyn crate::operations::own_identity::OwnSecretHolders),
        }
    }

    fn params(&self) -> CreateDidWebsParams {
        let mut p = CreateDidWebsParams::new("acme", "host-1");
        p.path = Some("people/alice".into());
        p.add_mediator_service = true;
        p.add_tsp_service = Some(false);
        p
    }
}

#[test]
fn the_did_label_percent_encodes_the_port_and_joins_the_path() {
    assert_eq!(did_host_label("example.com", None), "example.com");
    assert_eq!(
        did_host_label("localhost:8534", Some("people/alice")),
        "localhost%3A8534:people:alice"
    );
}

#[test]
fn a_path_that_would_make_the_did_and_the_slot_disagree_is_refused() {
    for bad in ["", "/a", "a/", "a//b", "a:b", "a%3Ab"] {
        assert!(check_path(bad).is_err(), "{bad:?}");
    }
    check_path("people/alice").unwrap();
}

#[test]
fn a_signer_signs_as_the_key_its_public_half_names() {
    let signer = ed25519_signer(&[7u8; 32]).unwrap();
    let message = b"an event";
    let signature = KeySigner::sign(&signer, message).unwrap();
    let verfer = Verfer::from_qb64(&KeySigner::public_key(&signer).unwrap()).unwrap();
    assert!(verfer.verify(message, &signature).unwrap());
    assert!(ed25519_signer(&[7u8; 31]).is_err());
}

#[tokio::test]
async fn a_created_did_webs_is_published_resolves_and_is_recorded() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = create_did_webs(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        f.params(),
        &host,
        "test",
    )
    .await
    .expect("created");

    assert_eq!(
        created.did,
        format!("did:webs:hosting.example:people:alice:{}", created.aid)
    );
    assert_eq!(created.mnemonic, format!("people/alice/{}", created.aid));

    // Exactly what was published: the slot, the stream and the domain.
    let published = host.published.lock().unwrap().clone();
    let [(mnemonic, stream, domain)] = published.as_slice() else {
        panic!("one publish: {published:?}");
    };
    assert_eq!(mnemonic, &created.mnemonic);
    assert_eq!(domain.as_deref(), Some("hosting.example"));

    // The stream verifies, and the document a resolver derives from it has
    // the signing key, the key agreement key and the designated #didcomm.
    let kels = Kels::parse(stream.as_bytes()).expect("parses");
    let state = kels.key_state(&created.aid).expect("the KEL verifies");
    assert_eq!(state.next_keys.len(), 1, "one committed successor");
    let did = DidWebs::parse(&created.did).expect("a did:webs");
    let doc = serde_json::to_value(
        resolve_from_artifacts(&did, stream.as_bytes(), None).expect("resolves"),
    )
    .unwrap();
    let signing_fragment = created.signing_key_id.split_once('#').unwrap().1;
    let ka_fragment = created.key_agreement_key_id.split_once('#').unwrap().1;
    let text = doc.to_string();
    assert!(text.contains(signing_fragment), "{doc}");
    assert!(
        doc["keyAgreement"].to_string().contains(ka_fragment),
        "{doc}"
    );
    // A designated service's `type` is rendered as an array; peers match a
    // string or an array of them.
    let typed = |s: &serde_json::Value, t: &str| {
        s["type"] == t
            || s["type"]
                .as_array()
                .is_some_and(|a| a.iter().any(|x| x == t))
    };
    let services = doc["service"].as_array().cloned().unwrap_or_default();
    assert!(
        services
            .iter()
            .any(|s| typed(s, "DIDCommMessaging")
                && s["serviceEndpoint"].to_string().contains(MEDIATOR)),
        "{doc}"
    );
    assert!(
        !services.iter().any(|s| typed(s, "TSPTransport")),
        "TSP was not asked for: {doc}"
    );

    // The row continues the log, and the key records are in the context.
    let record = webs_store::get(&f.ts.webs_ks, &created.did)
        .await
        .unwrap()
        .expect("recorded");
    assert_eq!(record.keri_cesr, stream.as_bytes());
    assert_eq!(record.state.prefix, created.aid);
    assert_eq!(record.state.sn, created.sn);
    assert_eq!(record.context_id, "acme");
    for key_id in [
        &created.signing_key_id,
        &created.next_key_id,
        &created.key_agreement_key_id,
    ] {
        let key: crate::keys::KeyRecord =
            f.ts.keys_ks
                .get(crate::keys::store_key(key_id))
                .await
                .unwrap()
                .unwrap_or_else(|| panic!("no key record {key_id}"));
        assert_eq!(key.context_id.as_deref(), Some("acme"));
    }

    // get and list answer within the context, and not outside it.
    let admin = admin_claims_for_context("acme");
    assert_eq!(
        get_did_webs(&f.ts.webs_ks, &admin, &created.did)
            .await
            .unwrap()
            .did,
        created.did
    );
    assert_eq!(
        list_did_webs(&f.ts.webs_ks, &admin, "acme")
            .await
            .unwrap()
            .len(),
        1
    );
    let other = admin_claims_for_context("other");
    assert!(matches!(
        get_did_webs(&f.ts.webs_ks, &other, &created.did).await,
        Err(AppError::NotFound(_))
    ));
}

#[tokio::test]
async fn creation_is_refused_while_did_webs_is_off() {
    let mut f = Fixture::new().await;
    f.config.dids.webs_enabled = false;
    let host = RecordingHost::default();
    let err = create_did_webs(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        f.params(),
        &host,
        "test",
    )
    .await
    .expect_err("off");
    assert!(
        err.refusal() == Some(WebsRefusal::MethodDisabled)
            && err.to_string().contains("webs_enabled"),
        "{err:?}"
    );
    assert!(host.published.lock().unwrap().is_empty());
}

#[tokio::test]
async fn creation_needs_key_mint() {
    let f = Fixture::new().await;
    // An entry with a role that does not carry KeyMint.
    let (did, _) = test_admin_did();
    let reader = "did:key:z6MkReaderWithoutKeyMint";
    seed_acl_entry(&f.ts.acl_ks, reader, Role::Reader, vec!["acme".into()]).await;
    let mut auth = admin_claims_for_context("acme");
    auth.did = reader.into();
    auth.role = Role::Reader;
    let host = RecordingHost::default();
    let err = create_did_webs(&f.deps(), &auth, f.params(), &host, "test")
        .await
        .expect_err("no KeyMint");
    assert!(
        matches!(err, WebsError::App(AppError::Forbidden(_))),
        "{err:?} ({did})"
    );
    assert!(host.published.lock().unwrap().is_empty());
}

#[tokio::test]
async fn a_host_that_serves_another_did_leaves_nothing_recorded() {
    let f = Fixture::new().await;
    let host = RecordingHost {
        lie: Some("did:webs:elsewhere.example:EOther".into()),
        ..RecordingHost::default()
    };
    let err = create_did_webs(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        f.params(),
        &host,
        "test",
    )
    .await
    .expect_err("mismatch");
    assert!(
        matches!(err, WebsError::App(AppError::Internal(_))),
        "{err:?}"
    );
    assert!(webs_store::list(&f.ts.webs_ks).await.unwrap().is_empty());
}

#[tokio::test]
async fn tsp_asked_for_is_designated_through_the_mediator() {
    let f = Fixture::new().await;
    let mut params = f.params();
    params.path = None;
    params.add_mediator_service = false;
    params.add_tsp_service = Some(true);
    let host = RecordingHost::default();
    let created = create_did_webs(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        params,
        &host,
        "test",
    )
    .await
    .expect("created");
    assert_eq!(
        created.mnemonic, created.aid,
        "no path: the slot is the AID"
    );
    let stream = host.published.lock().unwrap()[0].1.clone();
    let did = DidWebs::parse(&created.did).unwrap();
    let doc = serde_json::to_value(resolve_from_artifacts(&did, stream.as_bytes(), None).unwrap())
        .unwrap();
    let services = doc["service"].as_array().cloned().unwrap_or_default();
    assert_eq!(services.len(), 1, "{doc}");
    assert!(
        services[0]["id"].as_str().unwrap().ends_with("#tsp"),
        "{doc}"
    );
    assert_eq!(services[0]["serviceEndpoint"], MEDIATOR, "{doc}");
}

/// S6, decision 2: a key-role did:webs — what a node's durable identity is —
/// has distinct attestation, operational and messaging keys, each on its own
/// path and recorded under the id its document gives it, and the key event
/// log's key in no relationship (VTI-KEY-071, VTI-KEY-072, VTI-KEY-173).
#[tokio::test]
async fn a_key_role_did_webs_has_distinct_role_keys_found_by_role() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let mut params = f.params();
    params.key_roles = true;
    let created = create_did_webs(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        params,
        &host,
        "test",
    )
    .await
    .expect("created");
    let attestation = created.attestation_key_id.clone().expect("attestation key");
    let operational = created.operational_key_id.clone().expect("operational key");

    let published = host.published.lock().unwrap().clone();
    let [(_, stream, _)] = published.as_slice() else {
        panic!("one publish: {published:?}");
    };
    let doc = document(&created.did, stream);
    assert!(doc.get("keyRoles").is_some(), "{doc}");

    // By role, the ids the creation recorded.
    let ids = vta_sdk::node_keys::NodeKeyIds::from_document(&created.did, &doc).unwrap();
    assert_eq!(ids.signing, attestation);
    assert_eq!(ids.authentication, operational);
    assert_eq!(
        ids.key_agreement.as_deref(),
        Some(created.key_agreement_key_id.as_str())
    );
    // The key event log's key signs no relationship.
    assert!(
        !doc["authentication"]
            .to_string()
            .contains(created.signing_key_id.split_once('#').unwrap().1)
            && !doc["assertionMethod"]
                .to_string()
                .contains(created.signing_key_id.split_once('#').unwrap().1),
        "{doc}"
    );

    // Every key is recorded, in the context, each on its own path.
    let mut paths = std::collections::BTreeSet::new();
    for key_id in [
        &created.signing_key_id,
        &created.next_key_id,
        &created.key_agreement_key_id,
        &attestation,
        &operational,
    ] {
        let record = key(&f, key_id).await;
        assert_eq!(record.context_id.as_deref(), Some("acme"));
        assert!(
            paths.insert(record.derivation_path.clone()),
            "{key_id} reuses a path"
        );
    }

    // And the VTA would read the same keys off its own record.
    let stored = record(&f, &created.did).await;
    assert_eq!(
        stored.attestation_key_id.as_deref(),
        Some(attestation.as_str())
    );
    assert_eq!(
        stored.operational_key_id.as_deref(),
        Some(operational.as_str())
    );
    let keys = crate::self_keys::self_keys(&created.did, None, Some(&f.ts.webs_ks)).await;
    assert_eq!(keys.signing.record_id, attestation);
    assert_eq!(keys.authentication.record_id, operational);
    // Its summary's level is the key-role identity's, read off its document
    // (VTI-KEY-194), not level 1.
    assert_eq!(
        super::bindings::assurance_level(&stored).unwrap(),
        vta_sdk::key_assurance::KeyAssuranceLevel::RoleSeparated
    );
}

/// S6 decision 3: setup mints a VTA's did:webs without its host, and the
/// first boot publishes it once — the stream setup minted, at its slot and
/// domain — after which nothing more is sent.
#[tokio::test]
async fn setup_mints_offline_and_the_first_boot_publishes_once() {
    let f = Fixture::new().await;
    let mut params = f.params();
    params.key_roles = true;
    params.defer_publish = true;
    params.domain = Some("hosting.example".into());
    let created = create_did_webs(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        params,
        &NoHost,
        "setup",
    )
    .await
    .expect("minted offline");
    let stored = record(&f, &created.did).await;
    assert!(!stored.published);
    assert_eq!(stored.domain.as_deref(), Some("hosting.example"));

    let host = RecordingHost::default();
    assert!(
        publish_own_identity(&f.ts.webs_ks, &created.did, &host)
            .await
            .expect("published")
    );
    let published = host.published.lock().unwrap().clone();
    let [(mnemonic, stream, domain)] = published.as_slice() else {
        panic!("one publish: {published:?}");
    };
    assert_eq!(mnemonic, &created.mnemonic);
    assert_eq!(stream.as_bytes(), stored.keri_cesr.as_slice());
    assert_eq!(domain.as_deref(), Some("hosting.example"));
    assert!(record(&f, &created.did).await.published);

    // Published: the next boot sends nothing.
    assert!(
        !publish_own_identity(&f.ts.webs_ks, &created.did, &host)
            .await
            .unwrap()
    );
    assert_eq!(host.published.lock().unwrap().len(), 1);
}

/// A deferred create must be told its domain: setup cannot ask the host.
#[tokio::test]
async fn a_deferred_create_names_its_domain() {
    let f = Fixture::new().await;
    let mut params = f.params();
    params.defer_publish = true;
    params.domain = None;
    let err = create_did_webs(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        params,
        &NoHost,
        "setup",
    )
    .await
    .expect_err("refused");
    assert!(
        matches!(err, WebsError::App(AppError::Validation(_))),
        "{err:?}"
    );
}

/// A key-role did:webs, as a node's identity is made.
async fn key_role(f: &Fixture, host: &RecordingHost) -> CreateDidWebsResult {
    let mut params = f.params();
    params.key_roles = true;
    create_did_webs(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        params,
        host,
        "test",
    )
    .await
    .expect("created")
}

/// S6: planned rotation of a role key replaces that key and no other; the
/// retired key signs nothing more, while a replaced messaging key stays held
/// to decrypt what was sent to it (VTI-KEY-072).
#[tokio::test]
async fn rotating_a_role_key_replaces_it_alone() {
    use affinidi_did_webs::key_roles::KeyRole;
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    let before = record(&f, &created.did).await;

    let rotated = rotate_did_webs_role_keys(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        &created.did,
        &[KeyRole::Operational, KeyRole::Messaging],
        None,
        &host,
        "test",
    )
    .await
    .expect("rotated");
    assert_eq!(rotated.rotated, ["operational", "messaging"]);
    assert!(!rotated.own_identity);
    assert_eq!(
        Some(rotated.attestation_key_id.clone()),
        before.attestation_key_id
    );
    assert_ne!(
        Some(rotated.operational_key_id.clone()),
        before.operational_key_id
    );
    assert_ne!(rotated.key_agreement_key_id, before.key_agreement_key_id);

    // What the host now serves gives the new keys by role.
    let published = host.published.lock().unwrap().clone();
    let doc = document(&created.did, &published.last().unwrap().1);
    let ids = vta_sdk::node_keys::NodeKeyIds::from_document(&created.did, &doc).unwrap();
    assert_eq!(ids.signing, rotated.attestation_key_id);
    assert_eq!(ids.authentication, rotated.operational_key_id);
    assert_eq!(
        ids.key_agreement.as_deref(),
        Some(rotated.key_agreement_key_id.as_str())
    );

    // The retired operational key is revoked; the old messaging key is held.
    let old_operational = key(&f, before.operational_key_id.as_deref().unwrap()).await;
    assert_eq!(old_operational.status, vta_sdk::keys::KeyStatus::Revoked);
    let old_messaging = key(&f, &before.key_agreement_key_id).await;
    assert_eq!(old_messaging.status, vta_sdk::keys::KeyStatus::Active);
    let new_operational = key(&f, &rotated.operational_key_id).await;
    assert_eq!(new_operational.context_id.as_deref(), Some("acme"));
    assert_ne!(
        new_operational.derivation_path,
        old_operational.derivation_path
    );

    // The record agrees, and the VTA would read the same keys off it.
    let after = record(&f, &created.did).await;
    assert_eq!(
        after.operational_key_id.as_deref(),
        Some(rotated.operational_key_id.as_str())
    );
    assert_eq!(after.state.sn, rotated.sequence_number);
}

/// Rotating this VTA's own role keys tells the caller to restart it, so every
/// component loads the keys under their new ids.
#[tokio::test]
async fn rotating_this_vtas_own_role_keys_asks_for_a_restart() {
    use affinidi_did_webs::key_roles::KeyRole;
    use affinidi_tdk::secrets_resolver::SecretsResolver as _;
    for role in [
        KeyRole::Attestation,
        KeyRole::Operational,
        KeyRole::Messaging,
    ] {
        let mut f = Fixture::new().await;
        let host = RecordingHost::default();
        let created = key_role(&f, &host).await;
        f.config.vta_did = Some(created.did.clone());
        // The VTA's live secrets as boot loaded them, in both holders: the
        // shared resolver and the messaging session's own copy
        // (`connect_once`).
        let before = record(&f, &created.did).await;
        let old_attestation = before.attestation_key_id.clone().unwrap();
        let old_operational = before.operational_key_id.clone().unwrap();
        let old_messaging = before.key_agreement_key_id.clone();
        let mut holders = Vec::new();
        for _ in 0..2 {
            let (live, _task) =
                affinidi_tdk::secrets_resolver::ThreadedSecretsResolver::new(None).await;
            for id in [&old_attestation, &old_operational, &old_messaging] {
                live.insert(
                    affinidi_secrets_resolver::secrets::Secret::generate_ed25519(Some(id), None),
                )
                .await;
            }
            holders.push(live);
        }
        f.identity_secrets = Some(holders);
        let rotated = rotate_did_webs_role_keys(
            &f.deps(),
            &crate::test_support::super_admin_claims(),
            &created.did,
            &[role],
            None,
            &host,
            "test",
        )
        .await
        .expect("rotated");
        assert!(rotated.own_identity);
        // #3244 reviews, VTI-KEY-122 / VTI-KEY-125: the replaced key is out
        // of every live holder before the rotation returns — the session
        // neither signs nor encrypts with it — and the others stay.
        let replaced = match role {
            KeyRole::Attestation => &old_attestation,
            KeyRole::Operational => &old_operational,
            _ => &old_messaging,
        };
        for live in f.identity_secrets.as_ref().unwrap() {
            for id in [&old_attestation, &old_operational, &old_messaging] {
                assert_eq!(
                    live.get_secret(id).await.is_some(),
                    id != replaced,
                    "{}: {id}",
                    role.name()
                );
            }
        }
        if role != KeyRole::Messaging {
            assert_eq!(
                key(&f, replaced).await.status,
                vta_sdk::keys::KeyStatus::Revoked
            );
        }
    }
}

/// A running VTA's holders: the shared resolver and its messaging session's
/// copy, its live ids, and a count of the sessions ended.
struct LiveHolders {
    resolvers: Vec<affinidi_tdk::secrets_resolver::ThreadedSecretsResolver>,
    live: crate::operations::own_identity::LiveOwnKeys,
    ended: std::sync::atomic::AtomicUsize,
}

impl crate::operations::own_identity::OwnSecretHolders for LiveHolders {
    fn holders(&self) -> Vec<affinidi_tdk::secrets_resolver::ThreadedSecretsResolver> {
        self.resolvers.clone()
    }

    fn end_sessions(&self) -> crate::operations::own_identity::EndSessions<'_> {
        self.ended.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(async { true })
    }

    fn live_keys(&self) -> Option<crate::operations::own_identity::LiveOwnKeys> {
        Some(self.live.clone())
    }
}

impl Fixture {
    fn own_stores(&self) -> crate::operations::own_key_switch::OwnKeyStores<'_> {
        crate::operations::own_key_switch::OwnKeyStores {
            keys_ks: &self.ts.keys_ks,
            contexts_ks: &self.ts.contexts_ks,
            webvh_ks: Some(&self.ts.webvh_ks),
            webs_ks: Some(&self.ts.webs_ks),
            engine: &self.key_engine,
            audit: &self.audit,
        }
    }

    /// The live keys of this VTA's own identity, loaded as boot loads them,
    /// in a shared resolver and a session's copy.
    async fn boot_live_holders(&self, did: &str) -> LiveHolders {
        use affinidi_tdk::secrets_resolver::SecretsResolver as _;
        let boot =
            crate::operations::own_key_switch::load_own_live_keys(did, &self.own_stores(), "boot")
                .await
                .expect("boot loads the keys its document lists");
        let mut resolvers = Vec::new();
        for _ in 0..2 {
            let (r, _t) = affinidi_tdk::secrets_resolver::ThreadedSecretsResolver::new(None).await;
            for s in &boot.secrets {
                r.insert(s.clone()).await;
            }
            resolvers.push(r);
        }
        LiveHolders {
            resolvers,
            live: crate::operations::own_identity::LiveOwnKeys::new(boot.ids),
            ended: Default::default(),
        }
    }
}

/// VTI-KEY-125, VTI-KEY-147, VTI-KEY-150: a role rotation of this VTA's own
/// did:webs changes the ids of its authentication and key-agreement keys,
/// and the running VTA switches to them in process, once the event is
/// published (remote first): every holder holds the new keys and none of the
/// old, the live ids name the new keys, a document signed with them verifies
/// against what the host serves, the replaced keys are refused (a copy a
/// request in flight took included), and the session the old keys
/// authenticated is ended rather than a second one opened.
#[tokio::test]
async fn rotating_this_vtas_own_role_keys_switches_to_the_new_ids_in_process() {
    use affinidi_did_webs::key_roles::KeyRole;
    use affinidi_tdk::secrets_resolver::SecretsResolver as _;
    let mut f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    f.config.vta_did = Some(created.did.clone());
    let holders = f.boot_live_holders(&created.did).await;
    let before = holders.live.snapshot();
    let old_signing = before.signing.clone().unwrap();
    let old_ka = before.key_agreement.clone().unwrap();
    let in_flight = holders.resolvers[0]
        .get_secret(&old_signing)
        .await
        .expect("held");

    let mut deps = f.deps();
    deps.identity_secrets = Some(&holders);
    let rotated = rotate_did_webs_role_keys(
        &deps,
        &crate::test_support::super_admin_claims(),
        &created.did,
        &[KeyRole::Operational, KeyRole::Messaging],
        None,
        &host,
        "test",
    )
    .await
    .expect("rotated");
    assert!(rotated.own_identity);

    let now = holders.live.snapshot();
    assert_eq!(
        now.signing.as_deref(),
        Some(rotated.operational_key_id.as_str())
    );
    assert_eq!(
        now.key_agreement.as_deref(),
        Some(rotated.key_agreement_key_id.as_str())
    );
    assert_ne!(now.signing, before.signing);
    for live in &holders.resolvers {
        for id in [&old_signing, &old_ka] {
            assert!(live.get_secret(id).await.is_none(), "{id} still held");
        }
        for id in &now.held {
            assert!(live.get_secret(id).await.is_some(), "{id} not held");
        }
    }
    // #3340 review, L2: ended once, by the switch, not also by the drop.
    assert_eq!(
        holders.ended.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the session the replaced keys authenticated is ended, once"
    );

    // Signed with the live key, a document verifies against the document
    // the host now serves.
    let published = host.published.lock().unwrap().clone();
    let served = document(&created.did, &published.last().unwrap().1);
    let signer = crate::operations::own_identity::own_secret(
        &holders.resolvers[0],
        now.signing.as_deref().unwrap(),
    )
    .await
    .unwrap()
    .expect("held");
    let listed = served["verificationMethod"]
        .as_array()
        .unwrap()
        .iter()
        .find(|vm| vm["id"].as_str() == Some(signer.id.as_str()))
        .unwrap_or_else(|| panic!("{} is not in the served document: {served}", signer.id));
    // A did:webs document gives the key as a JWK.
    use base64::Engine as _;
    assert_eq!(
        listed["publicKeyJwk"]["x"].as_str(),
        Some(
            base64::engine::general_purpose::URL_SAFE_NO_PAD
                .encode(signer.get_public_bytes())
                .as_str()
        ),
        "{listed}"
    );
    let mut doc = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": "https://example.org/t/0.1#request",
        "issuer": created.did,
        "recipient": "did:example:peer",
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "payload": {},
    });
    assert!(
        crate::trust_tasks::sign_as_authentication(
            &signer,
            &mut doc,
            vti_common::trust_task::envelope::EnvelopeRole::Request
        )
        .await
    );
    let proof: affinidi_data_integrity::DataIntegrityProof =
        serde_json::from_value(doc.as_object_mut().unwrap().remove("proof").unwrap()).unwrap();
    proof
        .verify_with_public_key(
            &doc,
            signer.get_public_bytes(),
            affinidi_data_integrity::VerifyOptions::new(),
        )
        .expect("verifies against the served document's key");

    // The replaced key signs nothing, from a copy taken before the switch too.
    assert!(crate::operations::own_identity::own_secret_retired(
        &in_flight
    ));
    let mut doc = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": "https://example.org/t/0.1#request",
        "issuer": created.did,
        "recipient": "did:example:peer",
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "payload": {},
    });
    assert!(
        !crate::trust_tasks::sign_as_authentication(
            &in_flight,
            &mut doc,
            vti_common::trust_task::envelope::EnvelopeRole::Request
        )
        .await
    );
}

/// #3340 review, S1 (VTI-KEY-125): the VTA's own document cannot be read
/// when the switch after a published rotation runs. No convention stands in
/// for it: every key the VTA held is retired and leaves every holder, so the
/// old keys are refused at every door — `own_secret`, the messaging SDK's
/// gated resolver, `sign_as_authentication` (a copy a request in flight took
/// included) — even put back under their ids; the session is ended once; and
/// the switch is owed, which `/readyz` reports. Once the document reads, a
/// retry switches to the new keys, readiness clears, and the old keys stay
/// refused.
#[tokio::test]
async fn an_unreadable_own_document_after_a_rotation_leaves_the_old_keys_refused_everywhere() {
    use crate::operations::{own_identity, own_key_switch};
    use affinidi_did_webs::key_roles::KeyRole;
    use affinidi_tdk::secrets_resolver::SecretsResolver as _;
    let mut f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    f.config.vta_did = Some(created.did.clone());
    let holders = f.boot_live_holders(&created.did).await;
    let before = holders.live.snapshot();
    let mut old_secrets = Vec::new();
    for id in &before.held {
        old_secrets.push(holders.resolvers[0].get_secret(id).await.expect("held"));
    }
    let old_signing = before.signing.clone().unwrap();

    crate::operations::key_custody::test_hooks::fail("own-document", &created.did);
    let mut deps = f.deps();
    deps.identity_secrets = Some(&holders);
    let rotated = rotate_did_webs_role_keys(
        &deps,
        &crate::test_support::super_admin_claims(),
        &created.did,
        &[KeyRole::Operational, KeyRole::Messaging],
        None,
        &host,
        "test",
    )
    .await
    .expect("the rotation is published and committed");

    // Nothing held: no key the document does not provably list stays.
    assert!(own_key_switch::switch_owed(&created.did));
    assert!(own_key_switch::any_switch_owed(), "/readyz answers 503");
    assert!(
        holders.live.snapshot().held.is_empty(),
        "{:?}",
        holders.live
    );
    assert_eq!(
        holders.ended.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the session is ended once"
    );
    for live in &holders.resolvers {
        for id in &before.held {
            assert!(live.get_secret(id).await.is_none(), "{id} still held");
        }
    }
    let request = || {
        json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": "https://example.org/t/0.1#request",
            "issuer": created.did,
            "recipient": "did:example:peer",
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": {},
        })
    };
    // Every old key refused at every door, even put back under its id.
    for old in &old_secrets {
        assert!(
            own_identity::own_secret_retired(old),
            "{} not retired",
            old.id
        );
        holders.resolvers[0].insert(old.clone()).await;
    }
    let sdk = own_identity::gated_sdk_resolver(holders.resolvers[0].clone()).await;
    for old in &old_secrets {
        assert!(sdk.get_secret(&old.id).await.is_none(), "{}", old.id);
        assert!(
            own_identity::own_secret(&holders.resolvers[0], &old.id)
                .await
                .is_err(),
            "{}",
            old.id
        );
    }
    let in_flight = old_secrets.iter().find(|s| s.id == old_signing).unwrap();
    let mut doc = request();
    assert!(
        !crate::trust_tasks::sign_as_authentication(
            in_flight,
            &mut doc,
            vti_common::trust_task::envelope::EnvelopeRole::Request
        )
        .await
    );
    assert!(doc.get("proof").is_none());
    for old in &old_secrets {
        holders.resolvers[0].remove_secret(&old.id).await;
    }

    // The document reads again: a retry switches to the new keys.
    let switched = own_key_switch::switch_to_own_document(
        &created.did,
        &f.own_stores(),
        &holders,
        "own-key-switch-retry",
    )
    .await
    .expect("the retry switches")
    .expect("a switch was owed");
    assert!(switched.ids_changed);
    assert!(!own_key_switch::switch_owed(&created.did), "ready again");
    let now = holders.live.snapshot();
    assert_eq!(
        now.signing.as_deref(),
        Some(rotated.operational_key_id.as_str())
    );
    for live in &holders.resolvers {
        for id in &now.held {
            assert!(live.get_secret(id).await.is_some(), "{id} not held");
        }
        for id in &before.held {
            assert!(live.get_secret(id).await.is_none(), "{id} resurrected");
        }
    }
    for old in &old_secrets {
        assert!(own_identity::own_secret_retired(old));
    }
}

/// A crash between the publish and the switch: the rotation committed with
/// no running VTA to switch, and the next boot loads exactly the keys the
/// document lists now — the new ids — and none of the replaced ones, whose
/// records are revoked (VTI-KEY-125).
#[tokio::test]
async fn a_boot_after_an_own_rotation_loads_the_new_ids_and_not_the_old() {
    use affinidi_did_webs::key_roles::KeyRole;
    let mut f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    f.config.vta_did = Some(created.did.clone());
    let before = f.boot_live_holders(&created.did).await.live.snapshot();
    let rotated = rotate_did_webs_role_keys(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        &created.did,
        &[KeyRole::Operational, KeyRole::Messaging],
        None,
        &host,
        "test",
    )
    .await
    .expect("rotated");
    let boot = crate::operations::own_key_switch::load_own_live_keys(
        &created.did,
        &f.own_stores(),
        "boot",
    )
    .await
    .expect("boot");
    assert_eq!(
        boot.ids.signing.as_deref(),
        Some(rotated.operational_key_id.as_str())
    );
    assert_eq!(
        boot.ids.key_agreement.as_deref(),
        Some(rotated.key_agreement_key_id.as_str())
    );
    for id in &before.held {
        assert!(!boot.ids.held.contains(id), "{id} resurrected");
        assert!(boot.secrets.iter().all(|s| &s.id != id));
    }
    assert_eq!(
        key(&f, before.signing.as_deref().unwrap()).await.status,
        vta_sdk::keys::KeyStatus::Revoked
    );
}

/// A did:webs without key roles has no role keys to rotate.
#[tokio::test]
async fn a_did_webs_without_key_roles_has_no_role_keys_to_rotate() {
    use affinidi_did_webs::key_roles::KeyRole;
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = created(&f, &host).await;
    let err = rotate_did_webs_role_keys(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        &created.did,
        &[KeyRole::Operational],
        None,
        &host,
        "test",
    )
    .await
    .expect_err("refused");
    assert!(
        matches!(err, WebsError::App(AppError::Validation(_))),
        "{err:?}"
    );
}

/// The VTA's own DID cannot be deleted through the DID operations.
#[tokio::test]
async fn this_vtas_own_did_is_not_deleted() {
    let mut f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = created(&f, &host).await;
    f.config.vta_did = Some(created.did.clone());
    let err = delete_did_webs(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        &created.did,
        None,
        &host,
        "test",
    )
    .await
    .expect_err("refused");
    assert!(
        matches!(err, WebsError::App(AppError::Forbidden(_))),
        "{err:?}"
    );
    assert!(!record(&f, &created.did).await.deactivated);
}

/// Without key roles a did:webs is as it was: no `keyRoles`, no role keys.
#[tokio::test]
async fn a_did_webs_without_key_roles_has_no_role_keys() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = created(&f, &host).await;
    assert!(created.attestation_key_id.is_none() && created.operational_key_id.is_none());
    let published = host.published.lock().unwrap().clone();
    let doc = document(&created.did, &published[0].1);
    assert!(doc.get("keyRoles").is_none(), "{doc}");
    assert_eq!(
        super::bindings::assurance_level(&record(&f, &created.did).await).unwrap(),
        vta_sdk::key_assurance::KeyAssuranceLevel::SingleKey
    );
}

// ── Update, rotate, delete ────────────────────────────────────────────────

async fn created(f: &Fixture, host: &RecordingHost) -> CreateDidWebsResult {
    create_did_webs(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        f.params(),
        host,
        "test",
    )
    .await
    .expect("created")
}

fn document(did: &str, stream: &str) -> serde_json::Value {
    let did = DidWebs::parse(did).unwrap();
    serde_json::to_value(resolve_from_artifacts(&did, stream.as_bytes(), None).expect("resolves"))
        .unwrap()
}

async fn record(f: &Fixture, did: &str) -> WebsDidRecord {
    webs_store::get(&f.ts.webs_ks, did)
        .await
        .unwrap()
        .expect("record")
}

async fn key(f: &Fixture, key_id: &str) -> crate::keys::KeyRecord {
    f.ts.keys_ks
        .get(crate::keys::store_key(key_id))
        .await
        .unwrap()
        .unwrap_or_else(|| panic!("no key record {key_id}"))
}

#[tokio::test]
async fn an_update_replaces_designations_and_keeps_the_keys() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let c = created(&f, &host).await;
    let before = record(&f, &c.did).await;

    let mut params = UpdateDidWebsParams::new(&c.did);
    params.services = Some(WebsServices::new(false, true, Vec::new()));
    params.rotate_key_agreement_key = true;
    params.expected_version_id = Some(lifecycle::version_id(&before.state));
    let updated = update_did_webs(
        &f.deps(),
        &admin_claims_for_context("acme"),
        params,
        &host,
        "test",
    )
    .await
    .expect("updated");
    assert_eq!(updated.replaced, vec!["keyAgreement", "services"]);
    assert_ne!(updated.key_agreement_key_id, c.key_agreement_key_id);

    let doc = document(&c.did, &host.last_stream());
    let services = doc["service"].as_array().cloned().unwrap_or_default();
    assert_eq!(services.len(), 1, "{doc}");
    assert!(
        services[0]["id"].as_str().unwrap().ends_with("#tsp"),
        "{doc}"
    );
    let ka = doc["keyAgreement"].to_string();
    let new_ka = updated.key_agreement_key_id.split_once('#').unwrap().1;
    let old_ka = c.key_agreement_key_id.split_once('#').unwrap().1;
    assert!(ka.contains(new_ka) && !ka.contains(old_ka), "{doc}");

    let after = record(&f, &c.did).await;
    assert_eq!(after.state.keys, before.state.keys, "no key changed");
    assert_eq!(after.state.next_digests, before.state.next_digests);
    assert!(after.state.sn > before.state.sn);
    assert_eq!(after.key_agreement_key_id, updated.key_agreement_key_id);
    assert_eq!(
        key(&f, &updated.key_agreement_key_id)
            .await
            .context_id
            .as_deref(),
        Some("acme")
    );

    // The same services again change nothing, and nothing is published.
    let published = host.publications();
    let mut again = UpdateDidWebsParams::new(&c.did);
    again.services = Some(WebsServices::new(false, true, Vec::new()));
    let err = update_did_webs(
        &f.deps(),
        &admin_claims_for_context("acme"),
        again,
        &host,
        "test",
    )
    .await
    .expect_err("noChange");
    assert!(err.refusal() == Some(WebsRefusal::NoChange), "{err:?}");
    assert_eq!(host.publications(), published);
}

#[tokio::test]
async fn a_write_based_on_another_version_is_refused() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let c = created(&f, &host).await;
    let mut params = UpdateDidWebsParams::new(&c.did);
    params.services = Some(WebsServices::new(false, true, Vec::new()));
    params.expected_version_id = Some("0:Ewrong".into());
    let err = update_did_webs(
        &f.deps(),
        &admin_claims_for_context("acme"),
        params,
        &host,
        "test",
    )
    .await
    .expect_err("conflict");
    assert!(
        err.refusal() == Some(WebsRefusal::VersionConflict),
        "{err:?}"
    );
    let err = rotate_did_webs_keys(
        &f.deps(),
        &admin_claims_for_context("acme"),
        &c.did,
        Some("0:Ewrong"),
        &host,
        "test",
    )
    .await
    .expect_err("conflict");
    assert!(
        err.refusal() == Some(WebsRefusal::VersionConflict),
        "{err:?}"
    );
    assert_eq!(host.publications(), 1, "only the creation");

    // A caller outside the context does not find it.
    let err = rotate_did_webs_keys(
        &f.deps(),
        &admin_claims_for_context("other"),
        &c.did,
        None,
        &host,
        "test",
    )
    .await
    .expect_err("not found");
    assert_eq!(err.refusal(), Some(WebsRefusal::NotFound), "{err:?}");
}

#[tokio::test]
async fn a_rotation_installs_the_committed_successor() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let c = created(&f, &host).await;
    let successor_public = key(&f, &c.next_key_id).await.public_key;
    let successor_qb64 = ed25519_qb64(&successor_public).unwrap();

    let rotated = rotate_did_webs_keys(
        &f.deps(),
        &admin_claims_for_context("acme"),
        &c.did,
        None,
        &host,
        "test",
    )
    .await
    .expect("rotated");
    assert!(!rotated.resumed);
    assert_eq!(rotated.signing_public_key, successor_qb64);
    assert_eq!(
        rotated.signing_key_id,
        format!("{}#{successor_qb64}", c.did)
    );
    assert_eq!(rotated.retired_key_id, c.signing_key_id);

    // keripy's rule, as our reader applies it: the stream verifies, and the
    // key state names the successor and a fresh commitment.
    let stream = host.last_stream();
    let kels = Kels::parse(stream.as_bytes()).unwrap();
    let state = kels.key_state(&c.aid).expect("the rotation verifies");
    assert_eq!(state.keys, vec![successor_qb64.clone()]);
    assert_eq!(state.next_keys.len(), 1);
    let doc = document(&c.did, &stream);
    let old = c.signing_key_id.split_once('#').unwrap().1;
    assert!(doc.to_string().contains(&successor_qb64), "{doc}");
    assert!(
        !doc["verificationMethod"].to_string().contains(old),
        "{doc}"
    );

    // Key records: the successor is the signing key, the old one revoked,
    // and the new successor recorded in the context.
    assert_eq!(
        key(&f, &rotated.signing_key_id).await.status,
        vta_sdk::keys::KeyStatus::Active
    );
    assert_eq!(
        key(&f, &c.signing_key_id).await.status,
        vta_sdk::keys::KeyStatus::Revoked
    );
    assert_eq!(
        key(&f, &rotated.next_key_id).await.context_id.as_deref(),
        Some("acme")
    );
    let r = record(&f, &c.did).await;
    assert!(r.staged.is_none());
    assert_eq!(r.signing_key_id, rotated.signing_key_id);

    // A second rotation signs with the new successor.
    let again = rotate_did_webs_keys(
        &f.deps(),
        &admin_claims_for_context("acme"),
        &c.did,
        Some(&rotated.version_id),
        &host,
        "test",
    )
    .await
    .expect("rotated again");
    let kels = Kels::parse(host.last_stream().as_bytes()).unwrap();
    assert_eq!(
        kels.key_state(&c.aid).unwrap().keys,
        vec![again.signing_public_key.clone()]
    );
}

#[tokio::test]
async fn a_rotation_the_host_did_not_take_is_resumed_not_repeated() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let c = created(&f, &host).await;
    let before = record(&f, &c.did).await;

    host.down.store(true, std::sync::atomic::Ordering::SeqCst);
    rotate_did_webs_keys(
        &f.deps(),
        &admin_claims_for_context("acme"),
        &c.did,
        None,
        &host,
        "test",
    )
    .await
    .expect_err("the host is down");
    let staged = record(&f, &c.did).await;
    let pending = staged.staged.clone().expect("staged");
    assert_eq!(staged.state, before.state, "nothing committed");
    assert_eq!(staged.signing_key_id, before.signing_key_id);

    // Every other write completes it first; while the host is down, none can.
    let mut params = UpdateDidWebsParams::new(&c.did);
    params.services = Some(WebsServices::new(false, true, Vec::new()));
    update_did_webs(
        &f.deps(),
        &admin_claims_for_context("acme"),
        params,
        &host,
        "test",
    )
    .await
    .expect_err("the staged rotation is not yet published");

    host.down.store(false, std::sync::atomic::Ordering::SeqCst);
    let resumed = rotate_did_webs_keys(
        &f.deps(),
        &admin_claims_for_context("acme"),
        &c.did,
        None,
        &host,
        "test",
    )
    .await
    .expect("resumed");
    assert!(resumed.resumed);
    assert_eq!(
        resumed.sequence_number, pending.state.sn,
        "the same rotation, once"
    );
    assert_eq!(host.last_stream().as_bytes(), pending.keri_cesr.as_slice());
    let after = record(&f, &c.did).await;
    assert!(after.staged.is_none());
    assert_eq!(after.state, pending.state);
}

/// #3268 third review (VTI-KEY-125): an interrupted commit from before the
/// next key's move was one write left an `active` copy at the signing id; the
/// next-key record was revoked since. Committing again keeps the more
/// restrictive status: the signing id ends `revoked`, never `active`.
#[tokio::test]
async fn a_resumed_commit_keeps_a_revocation_of_the_next_key() {
    use crate::keys::store_key;
    use vta_sdk::keys::{KeyRecord, KeyStatus};
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let c = created(&f, &host).await;
    let before = record(&f, &c.did).await;

    host.down.store(true, std::sync::atomic::Ordering::SeqCst);
    rotate_did_webs_keys(
        &f.deps(),
        &admin_claims_for_context("acme"),
        &c.did,
        None,
        &host,
        "test",
    )
    .await
    .expect_err("the host is down");
    let pending = record(&f, &c.did).await.staged.clone().expect("staged");

    // The old two-write commit's first write: an active copy at the signing id.
    let mut next: KeyRecord =
        f.ts.keys_ks
            .get(store_key(&before.next_key_id))
            .await
            .unwrap()
            .unwrap();
    let mut copy = next.clone();
    copy.key_id = pending.signing_key_id.clone();
    copy.status = KeyStatus::Active;
    f.ts.keys_ks
        .insert(store_key(&pending.signing_key_id), &copy)
        .await
        .unwrap();
    // Then the next-key record is revoked.
    next.status = KeyStatus::Revoked;
    f.ts.keys_ks
        .insert(store_key(&before.next_key_id), &next)
        .await
        .unwrap();

    host.down.store(false, std::sync::atomic::Ordering::SeqCst);
    rotate_did_webs_keys(
        &f.deps(),
        &admin_claims_for_context("acme"),
        &c.did,
        None,
        &host,
        "test",
    )
    .await
    .expect("resumed");
    let at_signing: KeyRecord =
        f.ts.keys_ks
            .get(store_key(&pending.signing_key_id))
            .await
            .unwrap()
            .expect("the material stays recorded");
    assert_eq!(
        at_signing.status,
        KeyStatus::Revoked,
        "the revocation is kept"
    );
    assert!(
        f.ts.keys_ks
            .get_raw(store_key(&before.next_key_id))
            .await
            .unwrap()
            .is_none()
    );
}

/// An access-control subject is ended by one who could write its entry, or by
/// itself; nothing is published for anyone else.
#[tokio::test]
async fn a_subjects_did_webs_is_deleted_with_authority_over_its_entry() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let c = created(&f, &host).await;
    let published = host.publications();
    let give = |contexts: Vec<String>| {
        let entry = crate::acl::AclEntry::new(&c.did, crate::acl::Role::Admin, "test")
            .with_contexts(contexts);
        let acl_ks = f.ts.acl_ks.clone();
        async move { crate::acl::store_acl_entry(&acl_ks, &entry).await.unwrap() }
    };
    let deps = f.deps();
    let acme = admin_claims_for_context("acme");
    crate::acl::store_acl_entry(
        &f.ts.acl_ks,
        &crate::acl::AclEntry::new(&acme.did, crate::acl::Role::Admin, "test")
            .with_contexts(vec!["acme".into()]),
    )
    .await
    .unwrap();
    let delete = || delete_did_webs(&deps, &acme, &c.did, None, &host, "test");
    for contexts in [vec![], vec!["elsewhere".into()]] {
        give(contexts).await;
        let err = delete().await.expect_err("not its to end");
        assert!(matches!(err, WebsError::App(AppError::Forbidden(_))));
        assert_eq!(host.publications(), published);
        assert!(!record(&f, &c.did).await.deactivated);
    }
    give(vec!["acme".into()]).await;
    assert!(delete().await.expect("deleted").deactivated);
}

/// A record keeps its present document alone; what the ones before it listed is
/// kept beside it, and stays when the record goes with its context.
#[tokio::test]
async fn what_a_did_webs_listed_before_is_kept() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let c = created(&f, &host).await;
    let first = webs_store::document_of(&record(&f, &c.did).await).unwrap();
    rotate_did_webs_keys(
        &f.deps(),
        &admin_claims_for_context("acme"),
        &c.did,
        None,
        &host,
        "test",
    )
    .await
    .expect("rotated");
    let now = webs_store::document_of(&record(&f, &c.did).await).unwrap();
    let stated = || async {
        let mut all = vta_support::ties::Stated::default();
        for tie in vta_support::ties::all(&f.ts.webs_ks).await.unwrap() {
            assert_eq!((&tie.did, tie.context.as_deref()), (&c.did, Some("acme")));
            all.merge(&tie.stated);
        }
        all
    };
    let mut both = vta_support::ties::Stated::default();
    both.add_document(&first);
    let before = both.keys.len();
    both.add_document(&now);
    assert!(both.keys.len() > before, "the rotation lists another key");
    for _ in 0..2 {
        let kept = stated().await;
        assert!(both.keys.iter().all(|key| kept.keys.contains(key)));
        assert!(!kept.unreadable);
        webs_store::purge_context(&f.ts.webs_ks, "acme")
            .await
            .unwrap();
    }
}

/// The end of a DID is on record first, or does not happen.
#[tokio::test]
async fn an_unrecorded_deletion_ends_nothing() {
    let mut f = Fixture::new().await;
    let host = RecordingHost::default();
    let c = created(&f, &host).await;
    let published = host.publications();
    let sink = crate::test_support::refusing_audit_sink();
    f.audit = sink.clone();

    let auth = admin_claims_for_context("acme");
    delete_did_webs(&f.deps(), &auth, &c.did, None, &host, "test")
        .await
        .expect_err("not recorded");
    assert_eq!(sink.refused(), ["did.delete.webs requested"]);
    assert_eq!(host.publications(), published);
    assert!(host.deleted.lock().unwrap().is_empty());
    assert!(!record(&f, &c.did).await.deactivated);
}

#[tokio::test]
async fn a_deletion_deactivates_removes_the_slot_and_keeps_the_record() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let c = created(&f, &host).await;

    let deleted = delete_did_webs(
        &f.deps(),
        &admin_claims_for_context("acme"),
        &c.did,
        None,
        &host,
        "test",
    )
    .await
    .expect("deleted");
    assert!(deleted.deactivated && deleted.newly_deactivated && deleted.slot_removed);
    assert!(deleted.host_cleanup_error.is_none());
    assert_eq!(
        host.deleted.lock().unwrap().as_slice(),
        &[(c.mnemonic.clone(), Some("hosting.example".to_string()))]
    );

    let did = DidWebs::parse(&c.did).unwrap();
    let stream = host.last_stream();
    let resolution = affinidi_did_webs::resolve_with_metadata(&did, stream.as_bytes(), None)
        .expect("a deactivated identifier still resolves");
    assert!(resolution.metadata.deactivated);

    let r = record(&f, &c.did).await;
    assert!(r.deactivated && r.slot_removed);
    assert_eq!(r.keri_cesr, stream.as_bytes(), "the final stream is kept");

    // Again: nothing published, nothing removed twice.
    let published = host.publications();
    let again = delete_did_webs(
        &f.deps(),
        &admin_claims_for_context("acme"),
        &c.did,
        None,
        &host,
        "test",
    )
    .await
    .expect("idempotent");
    assert!(!again.newly_deactivated);
    assert_eq!(host.publications(), published);
    assert_eq!(host.deleted.lock().unwrap().len(), 1);

    // And nothing more is signed as it.
    let err = rotate_did_webs_keys(
        &f.deps(),
        &admin_claims_for_context("acme"),
        &c.did,
        None,
        &host,
        "test",
    )
    .await
    .expect_err("deactivated");
    assert!(err.refusal() == Some(WebsRefusal::Deactivated), "{err:?}");
}

// ── Personas ──────────────────────────────────────────────────────────────

fn standing(f: &Fixture) -> crate::operations::standing_documents::StandingGate<'_> {
    crate::operations::standing_documents::StandingGate::new(
        f.config.vta_did.clone(),
        &f.ts.contexts_ks,
        &f.ts.acl_ks,
        &f.audit,
        persona_stores(f),
    )
}

fn persona_stores(f: &Fixture) -> crate::operations::persona::PersonaStores<'_> {
    crate::operations::persona::PersonaStores {
        approvers: Some(&f.ts.approvers),
        keys_ks: &f.ts.keys_ks,
        #[cfg(feature = "webvh")]
        webvh_ks: &f.ts.webvh_ks,
        webs_ks: &f.ts.webs_ks,
    }
}

/// A key-role identity publishes a different key for each relationship, so the
/// key it signs with is the relationship's: `operational` for `authentication`,
/// `attestation` for `assertionMethod`, never the key event log's own key
/// (VTI-KEY-072). A sign-in signs one document for each purpose
/// (`auth/oob/identify`, `auth/oob/grant`), so one key for both is refused by
/// the community at one step or the other (VTI-KEY-022).
#[tokio::test]
async fn a_key_role_did_webs_is_a_persona_signing_with_the_key_of_the_relationship() {
    use crate::operations::persona::{
        Relationship, own_document, persona_key_for, role_key_id_for,
    };
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let mut params = f.params();
    params.key_roles = true;
    let created = create_did_webs(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        params,
        &host,
        "test",
    )
    .await
    .expect("created");
    let attestation = created.attestation_key_id.clone().expect("attestation key");
    let operational = created.operational_key_id.clone().expect("operational key");
    assert_ne!(attestation, operational);
    let acme = admin_claims_for_context("acme");
    let doc = own_document(persona_stores(&f), &created.did)
        .await
        .unwrap()
        .expect("its own document");

    for (relationship, role_key) in [
        (Relationship::AssertionMethod, &attestation),
        (Relationship::Authentication, &operational),
    ] {
        let key = persona_key_for(persona_stores(&f), &acme, &created.did, relationship)
            .await
            .unwrap()
            .expect("a persona the caller may act as");
        assert_eq!(&key.key_id, role_key, "{relationship:?}");
        assert_eq!(&key.verification_method, role_key, "{relationship:?}");
        assert_ne!(key.key_id, created.signing_key_id, "{relationship:?}");
        // The method a proof names is the one the document lists for the purpose.
        let fragment = role_key.split_once('#').unwrap().1;
        assert!(
            doc[relationship.as_str()].to_string().contains(fragment),
            "{relationship:?}: {doc}"
        );
        // And the purpose alone decides the key record, whoever asks.
        assert_eq!(
            role_key_id_for(persona_stores(&f), &created.did, relationship)
                .await
                .unwrap()
                .as_ref(),
            Some(role_key)
        );
    }

    // Outside its context it is still no one's persona.
    let other = admin_claims_for_context("other");
    assert!(
        persona_key_for(
            persona_stores(&f),
            &other,
            &created.did,
            Relationship::Authentication
        )
        .await
        .unwrap()
        .is_none()
    );
}

/// An identity without key roles has one signing key, which the caller already
/// holds: the relationship decides nothing.
#[tokio::test]
async fn a_did_webs_without_key_roles_names_no_role_key() {
    use crate::operations::persona::{Relationship, role_key_id_for};
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let c = created(&f, &host).await;
    for relationship in [Relationship::AssertionMethod, Relationship::Authentication] {
        assert!(
            role_key_id_for(persona_stores(&f), &c.did, relationship)
                .await
                .unwrap()
                .is_none()
        );
    }
    assert!(
        role_key_id_for(
            persona_stores(&f),
            "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
            Relationship::Authentication
        )
        .await
        .unwrap()
        .is_none()
    );
}

#[tokio::test]
async fn a_did_webs_is_a_persona_signing_as_its_key_state_key() {
    use crate::operations::persona::{Relationship, own_document, persona_key_for};
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let c = created(&f, &host).await;
    let acme = admin_claims_for_context("acme");

    let doc = own_document(persona_stores(&f), &c.did)
        .await
        .unwrap()
        .expect("its own document, from its own stream");
    assert_eq!(doc["id"], c.did);

    for relationship in [Relationship::AssertionMethod, Relationship::Authentication] {
        let key = persona_key_for(persona_stores(&f), &acme, &c.did, relationship)
            .await
            .unwrap()
            .expect("a persona the caller may act as");
        assert_eq!(key.key_id, c.signing_key_id);
        assert_eq!(key.verification_method, c.signing_key_id);
        // The method a proof names is the one the document lists for it.
        let fragment = format!("#{}", c.signing_key_id.split_once('#').unwrap().1);
        let listed = doc[relationship.as_str()].to_string();
        assert!(
            listed.contains(&fragment) || listed.contains(&c.signing_key_id),
            "{relationship:?}: {doc}"
        );
    }

    // Outside its context it is no one's persona, and a DID URL is not a DID.
    let other = admin_claims_for_context("other");
    assert!(
        persona_key_for(
            persona_stores(&f),
            &other,
            &c.did,
            Relationship::AssertionMethod
        )
        .await
        .unwrap()
        .is_none()
    );
    assert!(
        persona_key_for(
            persona_stores(&f),
            &acme,
            &c.signing_key_id,
            Relationship::AssertionMethod
        )
        .await
        .unwrap()
        .is_none()
    );

    // After a rotation it signs with the installed key.
    let rotated = rotate_did_webs_keys(&f.deps(), &acme, &c.did, None, &host, "test")
        .await
        .expect("rotated");
    let key = persona_key_for(
        persona_stores(&f),
        &acme,
        &c.did,
        Relationship::AssertionMethod,
    )
    .await
    .unwrap()
    .expect("still a persona");
    assert_eq!(key.key_id, rotated.signing_key_id);

    // Deactivated, it signs nothing.
    delete_did_webs(&f.deps(), &acme, &c.did, None, &host, "test")
        .await
        .expect("deleted");
    assert!(
        persona_key_for(
            persona_stores(&f),
            &acme,
            &c.did,
            Relationship::AssertionMethod
        )
        .await
        .unwrap()
        .is_none()
    );
}

/// A signature a did:webs persona makes, through the same gated signer every
/// persona path uses, verifies at an independent verifier that knows nothing but
/// the document the host would serve: the VTA names its key by the method the
/// did:webs document renders for it, under the relationship the proof claims.
/// Checked again after a rotation, against the rotated document.
#[tokio::test]
async fn a_did_webs_persona_signs_a_trust_task_a_verifier_accepts() {
    use crate::operations::persona::{Relationship, persona_key_for};
    use crate::operations::room_issuance::{SigningContext, VtaKeySigner};
    use serde_json::Value;
    use trust_tasks_rs::TrustTask;
    use vta_sdk::trust_task_proof::{TrustTaskVmResolver, verify_trust_task_proof_with};

    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let c = created(&f, &host).await;
    let acme = admin_claims_for_context("acme");
    let engine = crate::keys::engine::KeyEngine::new(std::sync::Arc::new(PlaintextSeedStore::new(
        &f.ts.data_dir,
    )));

    // What a verifier sees: the document derived from the stream the host holds.
    async fn verifier_for(did: &str, stream: &str) -> TrustTaskVmResolver {
        let mut cache = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("resolver");
        cache
            .add_did_document(did, serde_json::from_value(document(did, stream)).unwrap())
            .await;
        TrustTaskVmResolver::new(cache)
    }

    async fn sign_and_verify(
        f: &Fixture,
        engine: &crate::keys::engine::KeyEngine,
        acme: &AuthClaims,
        did: &str,
        verifier: &TrustTaskVmResolver,
        id: &str,
    ) -> Result<String, String> {
        let key = persona_key_for(persona_stores(f), acme, did, Relationship::Authentication)
            .await
            .unwrap()
            .expect("a persona the caller may act as");
        let mut task: TrustTask<Value> = TrustTask::new(
            id.to_string(),
            "https://trusttasks.org/spec/rooms/create/0.2"
                .parse()
                .expect("a type URI"),
            json!({ "roomId": "room-1", "ownerDid": did, "epoch": 1 }),
        );
        task.issuer = Some(did.to_string());
        task.recipient = Some("did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into());
        task.issued_at = Some(vta_sdk::tt_time::stamp(crate::clock::now()));
        let mut doc = serde_json::to_value(&task).unwrap();
        let signer = VtaKeySigner::new(
            SigningContext {
                keys_ks: &f.ts.keys_ks,
                imported_ks: &f.ts.imported_ks,
                internal_ks: &f.ts.internal_ks,
                contexts_ks: &f.ts.contexts_ks,
                acl_ks: &f.ts.acl_ks,
                engine,
                audit: &f.audit,
                auth: acme,
            },
            key.key_id,
            key.verification_method,
        );
        let proof = affinidi_data_integrity::DataIntegrityProof::sign(
            &doc,
            &signer,
            affinidi_data_integrity::SignOptions::new()
                .with_proof_purpose(Relationship::Authentication.as_str()),
        )
        .await
        .expect("the persona signs");
        doc["proof"] = serde_json::to_value(proof).unwrap();
        let typed: TrustTask<Value> = serde_json::from_value(doc).unwrap();
        verify_trust_task_proof_with(&typed, verifier)
            .await
            .map_err(|e| e.to_string())
    }

    let verifier = verifier_for(&c.did, &host.last_stream()).await;
    let signer = sign_and_verify(
        &f,
        &engine,
        &acme,
        &c.did,
        &verifier,
        "urn:uuid:aaaaaaaa-0000-4000-8000-000000000001",
    )
    .await
    .expect("a verifier accepts the persona's proof");
    assert_eq!(signer, c.did);

    // After a rotation the persona signs with the installed key, and the
    // rotated document is what a verifier holds it to.
    rotate_did_webs_keys(&f.deps(), &acme, &c.did, None, &host, "test")
        .await
        .expect("rotated");
    let rotated = verifier_for(&c.did, &host.last_stream()).await;
    assert_eq!(
        sign_and_verify(
            &f,
            &engine,
            &acme,
            &c.did,
            &rotated,
            "urn:uuid:aaaaaaaa-0000-4000-8000-000000000002",
        )
        .await
        .expect("a verifier accepts the proof after rotation"),
        c.did
    );
    // A verifier still holding the pre-rotation document refuses the new key:
    // the signature really is under the rotated key, not the old one.
    assert!(
        sign_and_verify(
            &f,
            &engine,
            &acme,
            &c.did,
            &verifier,
            "urn:uuid:aaaaaaaa-0000-4000-8000-000000000003",
        )
        .await
        .is_err()
    );
}

/// A secrets bundle exported for a did:webs (an integration running its own
/// messaging) names each key by the id its published document gives it: a
/// mediator matches a JWE recipient kid against these, and a kid the document
/// does not list is a secret no message can reach (`select_secret_kid`).
#[tokio::test]
async fn the_kids_a_did_webs_exports_are_the_ids_its_document_lists() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let c = created(&f, &host).await;
    let doc = document(&c.did, &host.last_stream());

    // Every id a relationship lists, absolute.
    let listed = |relationship: &str| -> Vec<String> {
        doc[relationship]
            .as_array()
            .unwrap_or_else(|| panic!("{relationship}: {doc}"))
            .iter()
            .map(|e| {
                let id = e.as_str().or_else(|| e["id"].as_str()).expect("an id");
                if id.starts_with('#') {
                    format!("{}{id}", c.did)
                } else {
                    id.to_string()
                }
            })
            .collect()
    };

    for (key_id, relationship) in [
        (&c.signing_key_id, "authentication"),
        (&c.signing_key_id, "assertionMethod"),
        (&c.key_agreement_key_id, "keyAgreement"),
    ] {
        let record = key(&f, key_id).await;
        let kid = vta_sdk::did_secrets::select_secret_kid(
            &c.did,
            &record.key_id,
            record.label.as_deref(),
        )
        .unwrap_or_else(|| panic!("{key_id} is exported under no kid"));
        assert!(
            listed(relationship).contains(&kid),
            "{kid} is not listed under {relationship}: {doc}"
        );
    }
}

/// A TSP peer can reach a did:webs persona: TSP's own VID resolver reads its
/// document for an Ed25519 `authentication` key, an X25519 `keyAgreement` key
/// and the `#tsp` route, and finds the keys the VTA holds and the mediator it
/// designated.
#[cfg(feature = "tsp")]
#[tokio::test]
async fn a_tsp_peer_resolves_a_did_webs_persona_to_its_keys_and_mediator() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let mut params = f.params();
    params.add_tsp_service = Some(true);
    let c = create_did_webs(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        params,
        &host,
        "test",
    )
    .await
    .expect("created");

    let mut cache = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .expect("resolver");
    cache
        .add_did_document(
            &c.did,
            serde_json::from_value(document(&c.did, &host.last_stream())).unwrap(),
        )
        .await;
    let vid = affinidi_tdk::tsp::DidVidResolver::new(cache)
        .resolve_did(&c.did)
        .await
        .expect("a TSP VID");

    // A multikey: the two-byte multicodec prefix, then the key.
    let public = |record: &crate::keys::KeyRecord| {
        let (_, bytes) = multibase::decode(&record.public_key).expect("multibase");
        bytes[2..].to_vec()
    };
    let signing = key(&f, &c.signing_key_id).await;
    let agreement = key(&f, &c.key_agreement_key_id).await;
    assert_eq!(vid.signing_key.to_vec(), public(&signing));
    assert_eq!(vid.encryption_key.to_vec(), public(&agreement));
    assert_eq!(vid.mediators, vec![MEDIATOR.to_string()]);
}

/// DIDComm both ways with a did:webs persona, through its mediator.
///
/// A peer reads only the published document: it authcrypts to the persona's
/// key agreement key, wraps the message in a forward to the mediator its
/// `#didcomm` service names, and the mediator finds the persona as `next`. The
/// VTA unpacks the inner message with the persona's secrets as it exports them
/// (`build_did_secrets_bundle`, the kids a mediator matches recipients on), and
/// authcrypts back from the persona to a peer that authenticates the sender.
#[cfg(feature = "didcomm")]
#[tokio::test]
async fn a_did_webs_persona_sends_and_receives_didcomm_through_its_mediator() {
    use affinidi_secrets_resolver::SecretsResolver as _;
    use affinidi_secrets_resolver::secrets::Secret;
    use affinidi_tdk::common::TDKSharedState;
    use affinidi_tdk::common::config::TDKConfig;
    use affinidi_tdk::didcomm::Message;
    use affinidi_tdk::dids::{DID, KeyType, PeerKeyRole};
    use affinidi_tdk::messaging::ATM;
    use affinidi_tdk::messaging::config::ATMConfig;
    use affinidi_tdk::messaging::profiles::ATMProfile;
    use base64::Engine as _;
    use std::sync::Arc;

    fn peer_identity() -> (String, Vec<Secret>) {
        DID::generate_did_peer(
            vec![
                (PeerKeyRole::Verification, KeyType::Ed25519),
                (PeerKeyRole::Encryption, KeyType::X25519),
            ],
            None,
        )
        .expect("a did:peer")
    }

    /// An ATM that holds `secrets` and knows `documents` (everything else, a
    /// did:peer, resolves from the identifier).
    async fn agent(
        secrets: &[Secret],
        documents: &[(&str, &serde_json::Value)],
        unpack_forwards: bool,
    ) -> ATM {
        let mut resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .unwrap();
        for (did, doc) in documents {
            resolver
                .add_did_document(did, serde_json::from_value((*doc).clone()).unwrap())
                .await;
        }
        let tdk = TDKSharedState::new(
            TDKConfig::builder()
                .with_did_resolver(resolver)
                .build()
                .unwrap(),
        )
        .await
        .unwrap();
        for s in secrets {
            tdk.secrets_resolver().insert(s.clone()).await;
        }
        ATM::new(
            ATMConfig::builder()
                .with_unpack_forwards(unpack_forwards)
                .build()
                .unwrap(),
            Arc::new(tdk),
        )
        .await
        .unwrap()
    }

    // The persona, routed through a mediator that exists.
    let (mediator, mediator_secrets) = peer_identity();
    let mut f = Fixture::new().await;
    f.config.messaging =
        Some(serde_json::from_value(json!({ "mediator_did": mediator })).expect("messaging"));
    let host = RecordingHost::default();
    let mut params = f.params();
    params.set_primary = true;
    let c = create_did_webs(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        params,
        &host,
        "test",
    )
    .await
    .expect("created");
    let doc = document(&c.did, &host.last_stream());

    // The persona's secrets, as the VTA exports them for the DID's context.
    let engine =
        crate::keys::engine::KeyEngine::new(Arc::new(PlaintextSeedStore::new(&f.ts.data_dir)));
    let bundle = crate::operations::export::build_did_secrets_bundle(
        &crate::operations::export::ExportDeps {
            approvers: Some(&f.ts.approvers),
            keys_ks: &f.ts.keys_ks,
            contexts_ks: &f.ts.contexts_ks,
            imported_ks: &f.ts.imported_ks,
            audit: &f.audit,
            acl_ks: &f.ts.acl_ks,
            plans_ks: &f.ts.dids_plans_ks,
            #[cfg(feature = "webvh")]
            webvh_ks: &f.ts.webvh_ks,
            webs_ks: &f.ts.webs_ks,
            engine: &engine,
        },
        &crate::test_support::super_admin_claims(),
        "acme",
        crate::operations::keys::ExportChannel::Local("test"),
    )
    .await
    .expect("the persona's secrets");
    assert_eq!(bundle.did, c.did, "the context's DID is the persona");
    // Exactly the keys the document lists, led by its authentication key: the
    // pre-rotated successor stays with the VTA (it controls the next rotation),
    // and is never what a reader of the first Ed25519 key signs with.
    let ids: Vec<&str> = bundle.secrets.iter().map(|e| e.key_id.as_str()).collect();
    assert_eq!(
        ids,
        vec![c.signing_key_id.as_str(), c.key_agreement_key_id.as_str()],
        "{ids:?}"
    );
    assert!(!ids.contains(&c.next_key_id.as_str()));
    assert_eq!(
        bundle.trust_task_signing_key().map(|e| e.key_id.as_str()),
        Some(c.signing_key_id.as_str())
    );
    let persona_secrets: Vec<Secret> = bundle
        .secrets
        .iter()
        .map(|e| Secret::from_multibase(&e.private_key_multibase, Some(&e.key_id)).unwrap())
        .collect();

    let (peer, peer_secrets) = peer_identity();
    let persona_atm = agent(&persona_secrets, &[(&c.did, &doc)], true).await;
    let peer_atm = agent(&peer_secrets, &[(&c.did, &doc)], true).await;
    let mediator_atm = agent(&mediator_secrets, &[(&c.did, &doc)], false).await;

    // (a) Peer → persona, through the mediator its document names.
    let route = doc["service"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["id"].as_str().is_some_and(|id| id.ends_with("#didcomm")))
        .unwrap_or_else(|| panic!("a #didcomm service: {doc}"))["serviceEndpoint"][0]["uri"]
        .as_str()
        .expect("a mediator uri")
        .to_string();
    assert_eq!(route, mediator);

    let to_persona = Message::build(
        "urn:uuid:7e1b1e1a-0000-4000-8000-000000000001".to_string(),
        "https://didcomm.org/basicmessage/2.0/message".to_string(),
        json!({ "content": "hello, did:webs" }),
    )
    .from(peer.clone())
    .to(c.did.clone())
    .finalize();
    let (packed, _) = peer_atm
        .pack_encrypted(&to_persona, &c.did, Some(&peer), None)
        .await
        .expect("authcrypt to the persona");
    let peer_profile = Arc::new(
        ATMProfile::new(&peer_atm, None, peer.clone(), Some(mediator.clone()))
            .await
            .unwrap(),
    );
    let (_, envelope) = peer_atm
        .routing()
        // Authcrypted, as room-host and the VTA send their forwards.
        .forward_message(&peer_profile, false, &packed, &route, &c.did, None, None)
        .await
        .expect("a forward to the mediator");

    let (forward, _) = mediator_atm
        .unpack(&envelope)
        .await
        .expect("the mediator opens the forward");
    assert_eq!(forward.typ, "https://didcomm.org/routing/2.0/forward");
    assert_eq!(
        forward.body["next"], c.did,
        "the mediator delivers to the persona"
    );
    let attachment = &forward.attachments.as_ref().unwrap()[0];
    let inner = String::from_utf8(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(
                attachment
                    .data
                    .base64
                    .as_ref()
                    .expect("a base64 attachment"),
            )
            .unwrap(),
    )
    .unwrap();
    // The mediator cannot read what it carries.
    assert!(mediator_atm.unpack(&inner).await.is_err());

    let (received, meta) = persona_atm
        .unpack(&inner)
        .await
        .expect("the persona's exported secrets open it");
    assert_eq!(received.body["content"], "hello, did:webs");
    assert!(meta.encrypted && meta.authenticated, "{meta:?}");
    assert!(
        meta.encrypted_from_kid
            .as_deref()
            .is_some_and(|kid| kid.starts_with(&format!("{peer}#"))),
        "{meta:?}"
    );
    assert!(
        meta.encrypted_to_kids
            .iter()
            .all(|kid| kid.starts_with(&format!("{}#", c.did))),
        "{meta:?}"
    );

    // (b) Persona → peer: the peer authenticates the persona from its document.
    let reply = Message::build(
        "urn:uuid:7e1b1e1a-0000-4000-8000-000000000002".to_string(),
        "https://didcomm.org/basicmessage/2.0/message".to_string(),
        json!({ "content": "hello back" }),
    )
    .from(c.did.clone())
    .to(peer.clone())
    .finalize();
    let (packed, _) = persona_atm
        .pack_encrypted(&reply, &peer, Some(&c.did), None)
        .await
        .expect("authcrypt from the persona");
    let (received, meta) = peer_atm.unpack(&packed).await.expect("the peer opens it");
    assert_eq!(received.body["content"], "hello back");
    assert!(meta.authenticated, "{meta:?}");
    assert!(
        meta.encrypted_from_kid
            .as_deref()
            .is_some_and(|kid| kid.starts_with(&format!("{}#", c.did))),
        "{meta:?}"
    );
}

/// A publication is checked against the identifier the host derived
/// (`DidRecord.didId`), not against `didUrl`, which the specification defines
/// as the URL of the slot's log document. Checking `didUrl` refused every real
/// host's answer: a did:webs VTA's first boot published its identity and then
/// refused to record it.
#[test]
fn a_publication_is_checked_against_the_hosts_did_id_not_its_url() {
    let did = "did:webs:webvh.example:nodes:EJdeTq8v1SPknlbBkCXjSphLhP_N2D_9-IvFzBCYPxh5";
    let mnemonic = "nodes/EJdeTq8v1SPknlbBkCXjSphLhP_N2D_9-IvFzBCYPxh5";
    let answer = |did_id: Option<&str>| RequestUriResponse {
        did_url: format!("https://webvh.example/{mnemonic}/did.jsonl"),
        mnemonic: mnemonic.to_string(),
        did_id: did_id.map(str::to_string),
    };

    check_published(&answer(Some(did)), did, mnemonic)
        .expect("the host's answer names the identifier: its didUrl is only where the log is");
    assert!(
        check_published(
            &answer(Some("did:webs:webvh.example:nodes:EOther")),
            did,
            mnemonic
        )
        .is_err(),
        "another identifier is refused"
    );
    assert!(
        check_published(&answer(None), did, mnemonic).is_err(),
        "an answer naming no identifier is refused"
    );
}

/// Holders that change while a test runs, as the bridge's installed session
/// does on a reconnect.
struct InstalledHolders(
    std::sync::Mutex<Vec<affinidi_tdk::secrets_resolver::ThreadedSecretsResolver>>,
    crate::didcomm_bridge::DIDCommBridge,
);

impl crate::operations::own_identity::OwnSecretHolders for InstalledHolders {
    fn holders(&self) -> Vec<affinidi_tdk::secrets_resolver::ThreadedSecretsResolver> {
        self.0.lock().unwrap().clone()
    }

    fn end_sessions(&self) -> crate::operations::own_identity::EndSessions<'_> {
        Box::pin(self.1.end_session())
    }

    fn live_keys(&self) -> Option<crate::operations::own_identity::LiveOwnKeys> {
        None
    }
}

/// #3253 review: a rotation of this VTA's own keys that starts while a
/// messaging connect is between copying the secrets and installing its
/// session waits for it (`OWN_SECRETS_LOCK`), then reaches the installed
/// session — so the new session never holds the retired key once the
/// rotation returns, and holds it at no point after the rotation removes it.
#[tokio::test]
async fn a_rotation_waits_for_a_connect_in_progress_and_reaches_its_session() {
    use affinidi_did_webs::key_roles::KeyRole;
    use affinidi_tdk::secrets_resolver::SecretsResolver as _;
    let mut f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    f.config.vta_did = Some(created.did.clone());
    let old_operational = record(&f, &created.did)
        .await
        .operational_key_id
        .clone()
        .unwrap();
    let secret =
        |id: &str| affinidi_secrets_resolver::secrets::Secret::generate_ed25519(Some(id), None);
    let (shared, _t1) = affinidi_tdk::secrets_resolver::ThreadedSecretsResolver::new(None).await;
    shared.insert(secret(&old_operational)).await;
    let installed = InstalledHolders(
        std::sync::Mutex::new(vec![shared.clone()]),
        crate::didcomm_bridge::DIDCommBridge::placeholder(),
    );
    let session_end = std::sync::OnceLock::new();
    let published_before = host.published.lock().unwrap().len();

    // The connect: it holds the lock while it copies the secrets and builds
    // its session.
    let connecting = crate::operations::own_identity::OWN_SECRETS_LOCK
        .lock()
        .await;
    let (session, _t2) = affinidi_tdk::secrets_resolver::ThreadedSecretsResolver::new(None).await;
    session.insert(secret(&old_operational)).await;

    let mut deps = f.deps();
    deps.identity_secrets = Some(&installed);
    let claims = crate::test_support::super_admin_claims();
    let rotation = rotate_did_webs_role_keys(
        &deps,
        &claims,
        &created.did,
        &[KeyRole::Operational],
        None,
        &host,
        "test",
    );
    let connect = async {
        // The rotation has published, and now waits on the lock: it has
        // taken the key out of nothing yet.
        for _ in 0..200 {
            if host.published.lock().unwrap().len() > published_before {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert!(host.published.lock().unwrap().len() > published_before);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
        assert!(
            shared.get_secret(&old_operational).await.is_some(),
            "the rotation waits for the connect in progress"
        );
        // The session is installed (`set_messaging`), then the lock released.
        installed.0.lock().unwrap().push(session.clone());
        session_end.set(installed.1.begin_session()).unwrap();
        drop(connecting);
    };
    let (rotated, ()) = tokio::join!(rotation, connect);
    assert!(rotated.expect("rotated").own_identity);
    // Authenticated to its mediator by a retired key: ended, and with no
    // successor loaded it does not connect again until the restart
    // (key-roles step 10d).
    assert!(session_end.get().unwrap().is_cancelled());
    assert!(
        crate::operations::own_identity::session_secrets(&shared, Some(&old_operational), None)
            .await
            .is_err()
    );
    assert!(shared.get_secret(&old_operational).await.is_none());
    assert!(
        session.get_secret(&old_operational).await.is_none(),
        "the session installed during the rotation is reached"
    );
}

// ── Custodian bindings (VTI-VTA-009) ───────────────────────────────────────

/// `keys/sign-document` as a super-admin, with `key_id`, for a credential
/// `did` issues, under `purpose`.
async fn sign_document_with(
    f: &Fixture,
    did: &str,
    key_id: &str,
    purpose: &str,
) -> Result<crate::operations::keys::SignedDocument, crate::operations::keys::ProtocolSignRefusal> {
    let document = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": did,
        "credentialSubject": { "id": "did:example:subject" },
    });
    crate::operations::keys::sign_document(
        &f.ts.keys_ks,
        &f.ts.imported_ks,
        &f.ts.internal_ks,
        &f.ts.contexts_ks,
        &f.ts.acl_ks,
        &f.key_engine,
        &f.audit,
        persona_stores(f),
        Some(&f.resolver),
        &crate::test_support::super_admin_claims(),
        key_id,
        &document,
        Some(purpose),
        None,
        None,
        None,
        crate::operations::keys::KeysVocabulary::Shared0_4,
        vta_signing::di::DocumentSuites::From0_4,
        crate::operations::keys::SIGNER_DID_MAX_CHARS,
        &standing(f),
        "test",
    )
    .await
}

async fn binding_of(f: &Fixture, key_id: &str) -> Option<vta_key_roles::role_keys::RoleBinding> {
    crate::operations::dids::role_keys::binding(&f.ts.keys_ks, key_id)
        .await
        .unwrap()
}

async fn unbind(f: &Fixture, key_id: &str) {
    f.ts.keys_ks
        .remove(format!(
            "{}{key_id}",
            crate::operations::dids::role_keys::BINDING_PREFIX
        ))
        .await
        .unwrap();
}

/// VTI-VTA-009: a key-role did:webs binds its `attestation` and `operational`
/// keys to their roles when minted, so `keys/sign-document` and the internal
/// loaders refuse its attestation key — `vta/dids/attest` is the only door
/// that signs with it — while its operational key still signs.
#[tokio::test]
async fn vti_vta_009_a_did_webs_attestation_key_is_bound_and_refused_by_the_general_doors() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    let attestation = created.attestation_key_id.clone().unwrap();
    let operational = created.operational_key_id.clone().unwrap();

    let bound = binding_of(&f, &attestation).await.expect("bound");
    assert_eq!(bound.did, created.did);
    assert_eq!(bound.role, "attestation");
    assert!(bound.export.never_exportable);
    let bound = binding_of(&f, &operational).await.expect("bound");
    assert_eq!(bound.did, created.did);
    assert_eq!(bound.role, "operational");

    // keys/sign-document refuses the attestation key, though the document
    // lists it under assertionMethod.
    let refused = sign_document_with(&f, &created.did, &attestation, "assertionMethod").await;
    assert!(refused.is_err(), "the attestation key signed a document");
    // The operational key, bound to `operational`, still signs.
    sign_document_with(&f, &created.did, &operational, "authentication")
        .await
        .expect("the operational key signs");

    // The internal loaders refuse it.
    assert!(
        crate::operations::key_custody::require_internally_loadable(
            &f.ts.keys_ks,
            &f.audit,
            "test",
            &attestation,
            "test",
        )
        .await
        .is_err()
    );
}

/// VTI-VTA-009, R2.1: an identity minted before mint bound its keys (or
/// whose mint died between the record and the bindings) is bound at boot,
/// and from then on `keys/sign-document` refuses its attestation key.
#[tokio::test]
async fn vti_vta_009_boot_binds_a_did_webs_minted_without_bindings() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    let attestation = created.attestation_key_id.clone().unwrap();
    let operational = created.operational_key_id.clone().unwrap();
    unbind(&f, &attestation).await;
    unbind(&f, &operational).await;
    // As it stood before: unbound, the general door signs with it.
    sign_document_with(&f, &created.did, &attestation, "assertionMethod")
        .await
        .expect("unbound, the attestation key signs: the hole the backfill closes");

    bindings::bind_held_role_keys(&f.ts.keys_ks, &f.ts.webs_ks, None)
        .await
        .expect("bound at boot");
    assert_eq!(
        binding_of(&f, &attestation).await.expect("bound").role,
        "attestation"
    );
    assert_eq!(
        binding_of(&f, &operational).await.expect("bound").role,
        "operational"
    );
    assert!(
        sign_document_with(&f, &created.did, &attestation, "assertionMethod")
            .await
            .is_err()
    );
    // Running it again changes nothing.
    let before = binding_of(&f, &attestation).await;
    bindings::bind_held_role_keys(&f.ts.keys_ks, &f.ts.webs_ks, None)
        .await
        .unwrap();
    assert_eq!(binding_of(&f, &attestation).await, before);
}

/// The signing oracle's gate for a general signature with `key_id`.
async fn general_signing(f: &Fixture, key_id: &str) -> Result<(), AppError> {
    crate::operations::key_custody::require_key_use(
        &f.ts.keys_ks,
        &f.audit,
        "test",
        key_id,
        vta_key_roles::key_use::KeyUse::GeneralSigning,
        "test",
    )
    .await
}

/// The multibase Ed25519 key `did`'s own document publishes as `key_id`.
async fn published_public(f: &Fixture, did: &str, key_id: &str) -> String {
    let rec = record(f, did).await;
    let doc = document(did, std::str::from_utf8(&rec.keri_cesr).unwrap());
    let raw = vta_sdk::node_keys::ed25519_public_key(did, &doc, key_id).unwrap();
    let mut bytes = vec![0xed, 0x01];
    bytes.extend_from_slice(&raw);
    multibase::encode(multibase::Base::Base58Btc, bytes)
}

/// VTI-VTA-009: a key record whose public key is not the one the identity's
/// own document publishes under that id is never bound to the role, and is
/// given a binding that refuses it for every use instead — unbound never
/// means usable. Once it matches, the next boot binds it to its role.
#[tokio::test]
async fn vti_vta_009_a_record_not_matching_the_document_is_refused_not_bound() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    let attestation = created.attestation_key_id.clone().unwrap();
    unbind(&f, &attestation).await;
    let mut held = key(&f, &attestation).await;
    held.public_key = key(&f, created.operational_key_id.as_deref().unwrap())
        .await
        .public_key;
    f.ts.keys_ks
        .insert(crate::keys::store_key(&attestation), &held)
        .await
        .unwrap();
    general_signing(&f, &attestation)
        .await
        .expect("unbound, the oracle admits it: what the refusing binding closes");

    let unbound = bindings::bind_role_keys(&f.ts.keys_ks, &record(&f, &created.did).await)
        .await
        .unwrap();
    assert_eq!(
        unbound,
        vec![(attestation.clone(), bindings::Unbound::PublicKeyMismatch)]
    );
    let refusing = binding_of(&f, &attestation)
        .await
        .expect("a refusing binding");
    assert!(refusing.did.is_empty() && refusing.role.is_empty());
    assert!(general_signing(&f, &attestation).await.is_err());
    assert!(
        crate::operations::key_custody::require_internally_loadable(
            &f.ts.keys_ks,
            &f.audit,
            "test",
            &attestation,
            "test",
        )
        .await
        .is_err()
    );

    held.public_key = published_public(&f, &created.did, &attestation).await;
    f.ts.keys_ks
        .insert(crate::keys::store_key(&attestation), &held)
        .await
        .unwrap();
    bindings::bind_held_role_keys(&f.ts.keys_ks, &f.ts.webs_ks, None)
        .await
        .unwrap();
    let bound = binding_of(&f, &attestation).await.unwrap();
    assert_eq!(bound.role, "attestation");
    assert_eq!(bound.did, created.did);
}

/// VTI-VTA-009 (L-B): role keys are bound before their records are written
/// (mint and role-key rotation). A key that does not match the document it
/// is minted under is refused with nothing bound, and the caller then writes
/// no record of it — so a failed binding never leaves a usable, unbound key.
#[tokio::test]
async fn vti_vta_009_a_minted_key_is_bound_before_it_is_recorded_or_not_at_all() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    let rec = record(&f, &created.did).await;
    let attestation = created.attestation_key_id.clone().unwrap();
    let operational = created.operational_key_id.clone().unwrap();
    unbind(&f, &attestation).await;
    unbind(&f, &operational).await;
    let operational_public = key(&f, &operational).await.public_key;
    let attestation_public = key(&f, &attestation).await.public_key;

    // One mismatch refuses the whole set: neither key is bound.
    assert!(
        bindings::bind_minted_role_keys(
            &f.ts.keys_ks,
            &rec,
            &[
                (operational.clone(), operational_public.clone()),
                (attestation.clone(), operational_public.clone()),
            ],
        )
        .await
        .is_err()
    );
    assert!(binding_of(&f, &attestation).await.is_none());
    assert!(binding_of(&f, &operational).await.is_none());

    // As minted, both are bound.
    bindings::bind_minted_role_keys(
        &f.ts.keys_ks,
        &rec,
        &[
            (attestation.clone(), attestation_public),
            (operational.clone(), operational_public),
        ],
    )
    .await
    .expect("bound");
    assert_eq!(
        binding_of(&f, &attestation).await.unwrap().role,
        "attestation"
    );
    assert_eq!(
        binding_of(&f, &operational).await.unwrap().role,
        "operational"
    );
}

/// VTI-VTA-009 (L-A): an identity whose document cannot be derived does not
/// stop boot unless it is the VTA's own; its role keys are refused for every
/// use instead.
#[tokio::test]
async fn vti_vta_009_an_underivable_identity_is_refused_and_stops_boot_only_if_own() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    let attestation = created.attestation_key_id.clone().unwrap();
    unbind(&f, &attestation).await;
    let mut rec = record(&f, &created.did).await;
    rec.keri_cesr = b"not a key event stream".to_vec();
    webs_store::put(&f.ts.webs_ks, &rec).await.unwrap();
    general_signing(&f, &attestation)
        .await
        .expect("unbound, the oracle admits it");

    // The VTA's own identity: boot stops, and nothing is written.
    assert!(
        bindings::bind_held_role_keys(&f.ts.keys_ks, &f.ts.webs_ks, Some(&created.did))
            .await
            .is_err()
    );
    assert!(binding_of(&f, &attestation).await.is_none());

    // Any other identity: boot goes on, and its keys are refused.
    bindings::bind_held_role_keys(
        &f.ts.keys_ks,
        &f.ts.webs_ks,
        Some("did:webs:other.example:EOther"),
    )
    .await
    .expect("boot goes on");
    let refusing = binding_of(&f, &attestation).await.expect("refused");
    assert!(refusing.did.is_empty());
    assert!(general_signing(&f, &attestation).await.is_err());
    // The operational key, already bound to its role, is left as it is.
    assert_eq!(
        binding_of(&f, created.operational_key_id.as_deref().unwrap())
            .await
            .unwrap()
            .role,
        "operational"
    );
}

/// VTI-VTA-009: a rotated role key's successor is bound as the key it
/// replaces was.
#[tokio::test]
async fn vti_vta_009_a_rotated_did_webs_attestation_key_is_bound() {
    use affinidi_did_webs::key_roles::KeyRole;
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    let rotated = rotate_did_webs_role_keys(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        &created.did,
        &[KeyRole::Attestation],
        None,
        &host,
        "test",
    )
    .await
    .expect("rotated");
    assert_ne!(
        Some(rotated.attestation_key_id.clone()),
        created.attestation_key_id
    );
    let bound = binding_of(&f, &rotated.attestation_key_id)
        .await
        .expect("the successor is bound");
    assert_eq!(bound.role, "attestation");
    assert_eq!(bound.did, created.did);
}

// ── A role-key rotation cut short (VTI-KEY-125, VTI-VTA-009) ───────────────

/// `vta/dids/attest` of a credential `did` issues, as a super-admin.
async fn attest_as(
    f: &Fixture,
    did: &str,
) -> Result<crate::operations::did_attest::Attested, crate::operations::did_attest::AttestRefusal> {
    let deps = crate::operations::did_attest::AttestDeps {
        keys_ks: &f.ts.keys_ks,
        imported_ks: &f.ts.imported_ks,
        internal_ks: &f.ts.internal_ks,
        contexts_ks: &f.ts.contexts_ks,
        acl_ks: &f.ts.acl_ks,
        #[cfg(feature = "webvh")]
        webvh_ks: &f.ts.webvh_ks,
        webs_ks: &f.ts.webs_ks,
        issued_credentials_ks: &f.ts.issued_credentials_ks,
        engine: &f.key_engine,
        audit: &f.audit,
        own_dids: Vec::new(),
    };
    let document = json!({
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": did,
        "credentialSubject": { "id": "did:example:subject" },
    });
    crate::operations::did_attest::attest(
        &deps,
        &crate::test_support::super_admin_claims(),
        did,
        vti_specs::vta::dids::attest::v0_1::ArtefactKind::Credential,
        document.as_object().unwrap().clone(),
        None,
        "test",
    )
    .await
}

/// The gate every derivation and internal loader goes through.
async fn in_force(f: &Fixture, key_id: &str) -> bool {
    crate::operations::key_custody::require_key_in_force(
        &f.ts.keys_ks,
        &f.audit,
        "test",
        key_id,
        "test",
    )
    .await
    .is_ok()
}

async fn marked(f: &Fixture, key_id: &str) -> bool {
    crate::operations::dids::role_keys::retirement_pending(&f.ts.keys_ks, key_id)
        .await
        .unwrap()
}

/// Every door a replaced role key must be refused at: the attest door (no
/// active attestation key is left), `keys/sign-document`, the signing
/// oracle's gate, and the gate the internal loaders and every derivation
/// read.
async fn assert_replaced_keys_refused(
    f: &Fixture,
    did: &str,
    attestation: &str,
    operational: &str,
) {
    assert!(
        matches!(
            attest_as(f, did).await,
            Err(crate::operations::did_attest::AttestRefusal::NoAttestationKey)
        ),
        "the attest door signed with a replaced attestation key"
    );
    assert!(
        sign_document_with(f, did, operational, "authentication")
            .await
            .is_err(),
        "keys/sign-document signed with a replaced operational key"
    );
    assert!(general_signing(f, operational).await.is_err());
    assert!(!in_force(f, operational).await);
    assert!(!in_force(f, attestation).await);
}

/// VTI-KEY-125, VTI-VTA-009 (#3337 review, L-D): a role-key rotation that
/// fails after its publish — here its commit — leaves the keys it replaced
/// refused at the attest door, at `keys/sign-document` and at the internal
/// loaders; a restart's binding pass does not bring them back; and the next
/// write to the DID commits the staged rotation, revoking them.
#[tokio::test]
async fn vti_key_125_a_role_rotation_failing_after_its_publish_leaves_the_replaced_keys_refused() {
    use affinidi_did_webs::key_roles::KeyRole;
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    let attestation = created.attestation_key_id.clone().unwrap();
    let operational = created.operational_key_id.clone().unwrap();
    attest_as(&f, &created.did)
        .await
        .expect("before the rotation, the attestation key attests");
    sign_document_with(&f, &created.did, &operational, "authentication")
        .await
        .expect("before the rotation, the operational key signs");

    let published = host.publications();
    crate::operations::key_custody::test_hooks::fail("webs-role-commit", &created.did);
    rotate_did_webs_role_keys(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        &created.did,
        &[KeyRole::Attestation, KeyRole::Operational],
        None,
        &host,
        "test",
    )
    .await
    .expect_err("the commit fails after the publish");
    assert_eq!(host.publications(), published + 1, "the host has the event");
    let held = record(&f, &created.did).await;
    assert!(held.staged_roles.is_some(), "the rotation stays staged");
    assert_eq!(
        held.attestation_key_id.as_deref(),
        Some(attestation.as_str())
    );
    assert!(marked(&f, &attestation).await && marked(&f, &operational).await);
    assert_replaced_keys_refused(&f, &created.did, &attestation, &operational).await;

    // A restart's binding pass leaves them refused; nothing rebinds or
    // reloads a key its mark holds out of force.
    bindings::bind_held_role_keys(&f.ts.keys_ks, &f.ts.webs_ks, None)
        .await
        .unwrap();
    assert_replaced_keys_refused(&f, &created.did, &attestation, &operational).await;

    // The next write publishes the staged event again and commits it.
    let rotated = rotate_did_webs_role_keys(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        &created.did,
        &[KeyRole::Messaging],
        None,
        &host,
        "test",
    )
    .await
    .expect("the next write completes the staged rotation first");
    let staged = held.staged_roles.unwrap();
    let successor = |role: &str| {
        staged
            .successors
            .iter()
            .find(|k| k.role == role)
            .unwrap()
            .key_id
            .clone()
    };
    assert_eq!(rotated.attestation_key_id, successor("attestation"));
    assert_eq!(rotated.operational_key_id, successor("operational"));
    for old in [&attestation, &operational] {
        assert_eq!(key(&f, old).await.status, vta_sdk::keys::KeyStatus::Revoked);
        assert!(!marked(&f, old).await, "the commit spends its mark");
    }
    assert!(record(&f, &created.did).await.staged_roles.is_none());
    assert_eq!(
        binding_of(&f, &rotated.attestation_key_id)
            .await
            .unwrap()
            .role,
        "attestation"
    );
    attest_as(&f, &created.did)
        .await
        .expect("the successor attests");
    assert_replaced_keys_refused_by_record(&f, &attestation, &operational).await;
}

async fn assert_replaced_keys_refused_by_record(f: &Fixture, attestation: &str, operational: &str) {
    assert!(general_signing(f, operational).await.is_err());
    assert!(!in_force(f, operational).await);
    assert!(!in_force(f, attestation).await);
}

/// VTI-KEY-125 (#3337 review, L-D): for this VTA's own identity, the restart
/// after a role-key rotation cut short after its publish commits the staged
/// rotation before it loads its keys — so the keys it loads are the
/// successors, never the replaced ones the held stream still named — and
/// publishes the committed stream again at its first-boot publish.
#[tokio::test]
async fn vti_key_125_a_restart_completes_an_own_role_rotation_and_never_loads_the_replaced_key() {
    use affinidi_did_webs::key_roles::KeyRole;
    let mut f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    f.config.vta_did = Some(created.did.clone());
    let attestation = created.attestation_key_id.clone().unwrap();
    let operational = created.operational_key_id.clone().unwrap();

    crate::operations::key_custody::test_hooks::fail("webs-role-commit", &created.did);
    rotate_did_webs_role_keys(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        &created.did,
        &[KeyRole::Operational],
        None,
        &host,
        "test",
    )
    .await
    .expect_err("the commit fails after the publish");
    assert!(!in_force(&f, &operational).await);
    // Before the restart commits, the boot would read the held stream's
    // keys, and the replaced operational key is refused at the gate it loads
    // through.
    let before =
        crate::self_keys::self_keys(&created.did, Some(&f.ts.webvh_ks), Some(&f.ts.webs_ks)).await;
    assert_eq!(before.authentication.record_id, operational);
    assert!(!in_force(&f, &before.authentication.record_id).await);

    // The restart: committed before the keys load.
    assert!(
        commit_own_staged_role_rotation(&f.ts.keys_ks, &f.ts.webs_ks, Some(&created.did))
            .await
            .unwrap()
    );
    let after = record(&f, &created.did).await;
    assert!(after.staged_roles.is_none());
    assert!(!after.published, "the first boot publishes it again");
    assert_eq!(
        key(&f, &operational).await.status,
        vta_sdk::keys::KeyStatus::Revoked
    );
    assert!(!marked(&f, &operational).await);
    let loaded =
        crate::self_keys::self_keys(&created.did, Some(&f.ts.webvh_ks), Some(&f.ts.webs_ks)).await;
    assert_ne!(loaded.authentication.record_id, operational);
    assert_eq!(
        Some(loaded.authentication.record_id.as_str()),
        after.operational_key_id.as_deref()
    );
    assert!(in_force(&f, &loaded.authentication.record_id).await);
    // The attestation key was not replaced and is untouched.
    assert_eq!(
        after.attestation_key_id.as_deref(),
        Some(attestation.as_str())
    );
    assert!(in_force(&f, &attestation).await);
    bindings::bind_held_role_keys(&f.ts.keys_ks, &f.ts.webs_ks, Some(&created.did))
        .await
        .unwrap();
    assert!(!in_force(&f, &operational).await);

    // The first boot's publish gives the host the committed stream.
    assert!(
        publish_own_identity(&f.ts.webs_ks, &created.did, &host)
            .await
            .unwrap()
    );
    assert_eq!(host.last_stream().as_bytes(), after.keri_cesr.as_slice());
    // A second restart has nothing to commit.
    assert!(
        !commit_own_staged_role_rotation(&f.ts.keys_ks, &f.ts.webs_ks, Some(&created.did))
            .await
            .unwrap()
    );
}

/// VTI-KEY-125 (#3337 review, L-D, L-F): a host that refuses the event and
/// still serves the old log never took it, so the rotation never happened:
/// its stage goes, its marks lift, and the keys it would have replaced are in
/// force again — as a did:webvh plan's marks lift when its host never took
/// the entry.
#[tokio::test]
async fn vti_key_125_a_role_rotation_refused_while_the_old_log_is_served_lifts_its_marks() {
    use affinidi_did_webs::key_roles::KeyRole;
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    let before = record(&f, &created.did).await;
    let operational = created.operational_key_id.clone().unwrap();
    host.refuse.store(true, std::sync::atomic::Ordering::SeqCst);
    let refused = rotate_did_webs_role_keys(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        &created.did,
        &[KeyRole::Operational],
        None,
        &host,
        "test",
    )
    .await
    .expect_err("the host refused");
    assert!(matches!(refused, WebsError::Refused(..)), "{refused:?}");
    let after = record(&f, &created.did).await;
    assert!(after.staged_roles.is_none());
    assert_eq!(after.operational_key_id, before.operational_key_id);
    assert_eq!(after.keri_cesr, before.keri_cesr);
    assert!(!marked(&f, &operational).await);
    general_signing(&f, &operational)
        .await
        .expect("the rotation never happened: the key is in force");
}

/// VTI-KEY-125 (#3337 review, L-D): a publish whose fate is unknown (an
/// unreachable host) keeps the replaced keys out of force and the rotation
/// staged — availability given up, never the rule — and the next write, once
/// the host is back, commits it.
#[tokio::test]
async fn vti_key_125_a_role_rotation_of_unknown_fate_stays_staged_and_refused() {
    use affinidi_did_webs::key_roles::KeyRole;
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    let attestation = created.attestation_key_id.clone().unwrap();
    host.down.store(true, std::sync::atomic::Ordering::SeqCst);
    rotate_did_webs_role_keys(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        &created.did,
        &[KeyRole::Attestation],
        None,
        &host,
        "test",
    )
    .await
    .expect_err("the host is unreachable");
    assert!(record(&f, &created.did).await.staged_roles.is_some());
    assert!(marked(&f, &attestation).await);
    assert!(matches!(
        attest_as(&f, &created.did).await,
        Err(crate::operations::did_attest::AttestRefusal::NoAttestationKey)
    ));
    assert!(
        staged_webs_rotations(&f.ts.webs_ks)
            .await
            .unwrap()
            .contains(&created.did)
    );

    host.down.store(false, std::sync::atomic::Ordering::SeqCst);
    let rotated = rotate_did_webs_role_keys(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        &created.did,
        &[KeyRole::Messaging],
        None,
        &host,
        "test",
    )
    .await
    .expect("completed on the next write");
    assert_ne!(rotated.attestation_key_id, attestation);
    assert_eq!(
        key(&f, &attestation).await.status,
        vta_sdk::keys::KeyStatus::Revoked
    );
    attest_as(&f, &created.did)
        .await
        .expect("the successor attests");
}

/// VTI-KEY-125 (#3337 review, L-E): `keys/revoke` revokes a role key whose
/// binding names no identity (a refusing binding), so its compromise can be
/// recorded; and a later boot that could bind it — its record now matching
/// the document — leaves it refused, never back in a role.
#[tokio::test]
async fn vti_key_125_keys_revoke_revokes_a_refused_role_key_and_boot_never_rebinds_it() {
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    let attestation = created.attestation_key_id.clone().unwrap();
    unbind(&f, &attestation).await;
    let mut held = key(&f, &attestation).await;
    let published = held.public_key.clone();
    held.public_key = key(&f, created.operational_key_id.as_deref().unwrap())
        .await
        .public_key;
    f.ts.keys_ks
        .insert(crate::keys::store_key(&attestation), &held)
        .await
        .unwrap();
    bindings::bind_held_role_keys(&f.ts.keys_ks, &f.ts.webs_ks, None)
        .await
        .unwrap();
    assert!(binding_of(&f, &attestation).await.unwrap().did.is_empty());

    crate::operations::keys::revoke_key(
        &f.ts.keys_ks,
        &f.ts.imported_ks,
        &f.audit,
        &crate::test_support::super_admin_claims(),
        &attestation,
        Some("compromised"),
        "test",
    )
    .await
    .expect("a refused role key is revocable");
    assert_eq!(
        key(&f, &attestation).await.status,
        vta_sdk::keys::KeyStatus::Revoked
    );

    // The record matches the document again; the next boot could bind it.
    let mut held = key(&f, &attestation).await;
    held.public_key = published;
    f.ts.keys_ks
        .insert(crate::keys::store_key(&attestation), &held)
        .await
        .unwrap();
    let unbound = bindings::bind_role_keys(&f.ts.keys_ks, &record(&f, &created.did).await)
        .await
        .unwrap();
    assert_eq!(
        unbound,
        vec![(attestation.clone(), bindings::Unbound::OutOfForce)]
    );
    assert!(binding_of(&f, &attestation).await.unwrap().did.is_empty());
    assert!(general_signing(&f, &attestation).await.is_err());
    assert!(!in_force(&f, &attestation).await);

    // A key bound to a role is still refused by keys/revoke.
    let operational = created.operational_key_id.clone().unwrap();
    assert!(
        crate::operations::keys::revoke_key(
            &f.ts.keys_ks,
            &f.ts.imported_ks,
            &f.audit,
            &crate::test_support::super_admin_claims(),
            &operational,
            None,
            "test",
        )
        .await
        .is_err()
    );
}

/// VTI-KEY-125 (#3337 review, L-F): a refusal from a host that serves the
/// staged event — a publication that landed and lost its reply, refused when
/// it came again — is no proof the rotation never happened. The stage and
/// the marks stay, the replaced keys stay refused, and the next write
/// commits the rotation.
#[tokio::test]
async fn vti_key_125_a_role_rotation_refused_while_its_event_is_served_keeps_its_marks() {
    use affinidi_did_webs::key_roles::KeyRole;
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let created = key_role(&f, &host).await;
    let attestation = created.attestation_key_id.clone().unwrap();
    let operational = created.operational_key_id.clone().unwrap();
    host.refuse_after_taking
        .store(true, std::sync::atomic::Ordering::SeqCst);
    let refused = rotate_did_webs_role_keys(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        &created.did,
        &[KeyRole::Attestation, KeyRole::Operational],
        None,
        &host,
        "test",
    )
    .await
    .expect_err("the host refused after taking it");
    assert!(matches!(refused, WebsError::Refused(..)), "{refused:?}");
    let held = record(&f, &created.did).await;
    let staged = held
        .staged_roles
        .clone()
        .expect("the rotation stays staged");
    assert_eq!(host.last_stream().as_bytes(), staged.keri_cesr.as_slice());
    assert!(marked(&f, &attestation).await && marked(&f, &operational).await);
    assert_replaced_keys_refused(&f, &created.did, &attestation, &operational).await;

    host.refuse_after_taking
        .store(false, std::sync::atomic::Ordering::SeqCst);
    rotate_did_webs_role_keys(
        &f.deps(),
        &crate::test_support::super_admin_claims(),
        &created.did,
        &[KeyRole::Messaging],
        None,
        &host,
        "test",
    )
    .await
    .expect("the next write commits it");
    for old in [&attestation, &operational] {
        assert_eq!(key(&f, old).await.status, vta_sdk::keys::KeyStatus::Revoked);
    }
}

/// VTI-KEY-125 / VTI-KEY-022: a vault entry acting as a level-1 did:webs and
/// naming its key follows the identity's rotation. The did:webs document
/// publishes its keys as `publicKeyJwk`, matched to the key record by key
/// bytes; afterwards an operational document and a grant (signed for
/// `assertionMethod`) are signed with the installed key, the persona's
/// document lists that key under `assertionMethod` where it no longer lists
/// the old one, and the old key, named directly, is refused.
#[tokio::test]
async fn a_vault_entry_follows_a_level_one_did_webs_rotation() {
    use crate::operations::persona::Relationship;
    use vti_common::vault::{
        SecretKind, SiteTarget, StoredVaultEntry, VaultEntry, VaultSecret, VaultStatus,
    };
    let f = Fixture::new().await;
    let host = RecordingHost::default();
    let c = created(&f, &host).await;
    let acme = admin_claims_for_context("acme");
    let stamp = "2026-01-01T00:00:00Z".to_string();
    let entry = StoredVaultEntry {
        entry: VaultEntry {
            id: "webs-entry".into(),
            context_id: "acme".into(),
            targets: vec![SiteTarget::WebOrigin {
                origin: "https://rp.example".into(),
            }],
            label: "webs".into(),
            secret_kind: SecretKind::DidSelfIssued,
            tags: Vec::new(),
            notes: None,
            favicon: None,
            selectors: Vec::new(),
            custom_field_names: Vec::new(),
            attachments: Vec::new(),
            expires_at: None,
            breached_at: None,
            password_changed_at: None,
            created_at: stamp.clone(),
            created_by: None,
            updated_at: stamp,
            updated_by: None,
            last_used_at: None,
            version: 1,
            principal_did: Some(c.did.clone()),
            status: VaultStatus::Active,
            archived_at: None,
            deleted_at: None,
            grace_until: None,
        },
        secret: VaultSecret::DidSelfIssued {
            did: c.did.clone(),
            signing_key_id: c.signing_key_id.clone(),
            secure_notes: None,
        },
    };
    let sign = async |type_uri: &str| {
        let envelope = json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": type_uri,
            "issuer": c.did,
            "recipient": "did:web:rp.example",
            "issuedAt": vta_sdk::tt_time::now_rfc3339_offset(),
            "payload": {},
        });
        let signed = crate::operations::vault::sign_trust_task::sign_envelope(
            &f.ts.keys_ks,
            &f.ts.imported_ks,
            &f.ts.contexts_ks,
            &f.audit,
            &f.key_engine,
            persona_stores(&f),
            "acme",
            &crate::test_support::super_admin_claims(),
            &standing(&f),
            &entry.secret,
            &envelope,
        )
        .await
        .unwrap_or_else(|_| panic!("{type_uri} is signed"));
        let proof = signed.signed["proof"].clone();
        (
            proof["verificationMethod"].as_str().unwrap().to_string(),
            proof["proofPurpose"].as_str().unwrap().to_string(),
        )
    };
    const OPERATIONAL: &str = "https://trusttasks.org/spec/auth/authenticate/0.3";
    const GRANT: &str = "https://trusttasks.org/spec/auth/oob/grant/0.4";
    assert_eq!(sign(OPERATIONAL).await.0, c.signing_key_id);

    let rotated = rotate_did_webs_keys(&f.deps(), &acme, &c.did, None, &host, "test")
        .await
        .expect("rotated");
    assert_ne!(rotated.signing_key_id, c.signing_key_id);

    for relationship in [Relationship::Authentication, Relationship::AssertionMethod] {
        let chosen = crate::operations::vault::entry_signing_key(
            persona_stores(&f),
            &c.did,
            &c.signing_key_id,
            relationship,
        )
        .await
        .unwrap();
        assert_eq!(chosen.key_id, rotated.signing_key_id, "{relationship:?}");
        assert_eq!(chosen.verification_method, rotated.signing_key_id);
        assert!(chosen.replaced_entry_key);
    }
    assert_eq!(
        sign(OPERATIONAL).await,
        (rotated.signing_key_id.clone(), "authentication".to_string())
    );
    assert_eq!(
        sign(GRANT).await,
        (
            rotated.signing_key_id.clone(),
            "assertionMethod".to_string()
        )
    );
    let doc = crate::operations::persona::own_document(persona_stores(&f), &c.did)
        .await
        .unwrap()
        .expect("its document");
    use crate::operations::vault::oob_sign_in::check_document_assertion_method;
    assert!(check_document_assertion_method(doc.clone(), &c.did, &rotated.signing_key_id).is_ok());
    assert!(check_document_assertion_method(doc, &c.did, &c.signing_key_id).is_err());

    let Err(err) = crate::operations::vault::load_entry_signer(
        &f.ts.keys_ks,
        &f.ts.imported_ks,
        &f.ts.contexts_ks,
        &f.key_engine,
        &f.audit,
        &c.signing_key_id,
        "acme",
        crate::operations::vault::EntrySigningPurpose::SignTrustTask,
    )
    .await
    else {
        panic!("the retired key must be refused");
    };
    assert!(matches!(err, AppError::Forbidden(_)), "{err:?}");
}
