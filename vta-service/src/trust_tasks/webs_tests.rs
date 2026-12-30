//! `vta/webs/dids/*/0.1` end to end through the slice: create → get → list →
//! update → rotate-keys → delete, against a recording host, and every declared
//! refusal by its wire code.

use std::sync::Mutex;

use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
use trust_tasks_rs::TypeUri;
use vta_sdk::trust_tasks as uris;

use super::*;
use crate::test_support::{
    admin_claims_for_context, build_signing_test_app_state, seed_webvh_server,
};
use crate::webvh_host::{RequestUriResponse, host_refusal};

const MEDIATOR: &str = "did:peer:2.Vz6MkMediator.Ez6LSMediator";
const CTX: &str = "acme";

/// A did-hosting server that records what it is sent, and refuses with
/// `refuse` (a host error code) when set.
#[derive(Default)]
struct RecordingHost {
    published: Mutex<Vec<(String, String)>>,
    deleted: Mutex<Vec<String>>,
    refuse: Mutex<Option<&'static str>>,
    /// The caller's entry goes as the deletion of a context reaches this host.
    withdraws: bool,
}

impl RecordingHost {
    fn refuse_with(&self, code: Option<&'static str>) {
        *self.refuse.lock().unwrap() = code;
    }
}

impl engine::WebsHost for RecordingHost {
    async fn resolve_domain(&self, requested: Option<&str>) -> Result<String, AppError> {
        match requested {
            Some("elsewhere.example") => Err(AppError::Validation(
                "the hosting server does not serve the domain elsewhere.example".into(),
            )),
            Some(d) => Ok(d.to_string()),
            None => Ok("hosting.example".into()),
        }
    }

    async fn publish(
        &self,
        mnemonic: &str,
        keri_cesr: &str,
        domain: Option<&str>,
    ) -> Result<RequestUriResponse, AppError> {
        if let Some(code) = *self.refuse.lock().unwrap() {
            return Err(if code == "method-webs" {
                AppError::Validation(
                    "the DID hosting service refused the request: this host does not host \
                     did:webs: it was built without the `method-webs` feature [validationError]"
                        .into(),
                )
            } else {
                host_refusal(code, "refused")
            });
        }
        self.published
            .lock()
            .unwrap()
            .push((mnemonic.to_string(), keri_cesr.to_string()));
        let label = domain.unwrap_or("hosting.example").replace(':', "%3A");
        Ok(RequestUriResponse {
            did_url: format!(
                "https://{}/{mnemonic}/keri.cesr",
                domain.unwrap_or("hosting.example")
            ),
            mnemonic: mnemonic.to_string(),
            did_id: Some(format!("did:webs:{label}:{}", mnemonic.replace('/', ":"))),
        })
    }

    async fn delete(&self, mnemonic: &str, _domain: Option<&str>) -> Result<(), AppError> {
        self.deleted.lock().unwrap().push(mnemonic.to_string());
        Ok(())
    }
}

struct Fake<'f>(&'f RecordingHost);

impl<'f> HostSource for Fake<'f> {
    type Host = &'f RecordingHost;

    fn host(
        &self,
        _server_id: &str,
    ) -> impl std::future::Future<Output = Result<&'f RecordingHost, WebsError>> + Send {
        let host = self.0;
        async move { Ok(host) }
    }
}

struct Rig {
    state: AppState,
    _dir: tempfile::TempDir,
    host: RecordingHost,
    resolver: DIDCacheClient,
    auth: AuthClaims,
}

impl Rig {
    async fn new() -> Self {
        let (state, dir) = build_signing_test_app_state().await;
        {
            let mut config = state.config.write().await;
            config.dids.webs_enabled = true;
            config.messaging = Some(vti_common::config::MessagingConfig {
                mediator_url: String::new(),
                mediator_did: MEDIATOR.into(),
                mediator_host: None,
                setup_acl: false,
                drain_inbox_on_start: false,
            });
        }
        crate::contexts::create_context(&state.contexts_ks, CTX, "Acme")
            .await
            .expect("context");
        seed_webvh_server(&state.webvh_ks, "host-1", "did:web:hosting.example").await;
        let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("resolver");
        Self {
            state,
            _dir: dir,
            host: RecordingHost::default(),
            resolver,
            auth: admin_claims_for_context(CTX),
        }
    }

    /// The handler as a dispatch runs it, on claims used as given.
    async fn run(&self, uri: &str, payload: Value) -> TrustTaskOutcome {
        use crate::auth::standing::{ClaimsSource, with_dispatch};
        let handled = self.handle(uri, payload);
        with_dispatch(
            &self.state,
            ClaimsSource::Unbacked,
            &self.auth,
            Vec::new(),
            handled,
        )
        .await
    }

    async fn handle(&self, uri: &str, payload: Value) -> TrustTaskOutcome {
        let type_uri: TypeUri = uri.parse().expect("uri");
        let doc = TrustTask::new(
            format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            type_uri,
            payload,
        );
        let hosts = Fake(&self.host);
        let (s, a, r) = (&self.state, &self.auth, &self.resolver);
        if uri == uris::TASK_VTA_WEBS_DIDS_CREATE_0_1 || uri == uris::TASK_VTA_WEBS_DIDS_CREATE_0_2
        {
            #[allow(deprecated)] // 0.1 is superseded by 0.2, still served
            let (parsed, version) = if uri == uris::TASK_VTA_WEBS_DIDS_CREATE_0_1 {
                (
                    parse_payload::<spec::create::v0_1::Payload>(&doc).map(|_| ()),
                    CreateVersion::V0_1,
                )
            } else {
                (
                    parse_payload::<spec::create::v0_2::Payload>(&doc).map(|_| ()),
                    CreateVersion::V0_2,
                )
            };
            if let Err(out) = parsed {
                return out;
            }
            return create_outcome(s, a, &doc, version, r, &hosts).await;
        }
        if uri == uris::TASK_VTA_WEBS_DIDS_UPDATE_0_1 {
            use spec::update::v0_1 as t;
            if let Err(out) = parse_payload::<t::Payload>(&doc) {
                return out;
            }
            let codes = Codes {
                not_found: Some(t::error_codes::NOT_FOUND),
                version_conflict: Some(t::error_codes::VERSION_CONFLICT),
                no_change: Some(t::error_codes::NO_CHANGE),
                service_id_conflict: Some(t::error_codes::SERVICE_ID_CONFLICT),
                deactivated: Some(t::error_codes::DEACTIVATED),
                publish_refused: Some(t::error_codes::PUBLISH_REFUSED),
                ..Codes::default()
            };
            return match update(s, a, &doc.payload, r, &hosts).await {
                Ok(v) => respond::<t::Response>(&doc, v),
                Err(e) => refuse(&doc, e, &codes),
            };
        }
        if uri == uris::TASK_VTA_WEBS_DIDS_ROTATE_KEYS_0_1 {
            return rotate_keys(s, a, &doc, r, &hosts).await;
        }
        if uri == uris::TASK_VTA_WEBS_DIDS_DELETE_0_1 {
            return delete(s, a, &doc, r, &hosts).await;
        }
        if uri == uris::TASK_VTA_WEBS_DIDS_GET_0_1 {
            return handle_get(s, a, doc).await;
        }
        if uri == uris::TASK_VTA_DIDS_GET_0_1 {
            return super::super::dids::handle_get(s, a, doc).await;
        }
        // Listing is method-neutral (`vta/dids/list`): a did:webs is found
        // there, beside every other method's identities.
        super::super::dids::handle_list(s, a, doc).await
    }
}

fn body(out: &TrustTaskOutcome) -> Value {
    serde_json::from_slice(&out.body).expect("response is JSON")
}

fn ok(out: &TrustTaskOutcome) -> Value {
    let b = body(out);
    assert!(out.status.is_success(), "expected success, got {b:#}");
    b["payload"].clone()
}

fn code(out: &TrustTaskOutcome) -> String {
    body(out)
        .pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string()
}

fn create_payload() -> Value {
    json!({ "contextId": CTX, "serverId": "host-1", "path": "people", "addMediatorService": true,
            "addTspService": false })
}

#[tokio::test]
async fn a_did_webs_lives_its_whole_life_through_the_slice() {
    let rig = Rig::new().await;

    // create
    let created = ok(&rig
        .run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, create_payload())
        .await);
    let did = created["did"].as_str().unwrap().to_string();
    assert!(did.starts_with("did:webs:hosting.example:people:"), "{did}");
    assert_eq!(created["serviceIds"], json!(["#didcomm"]));
    assert_eq!(
        created["alsoKnownAs"][0], did,
        "the DID designates itself first"
    );
    assert!(
        created["signingKeyId"]
            .as_str()
            .unwrap()
            .ends_with(created["signingKey"].as_str().unwrap())
    );
    assert_eq!(rig.host.published.lock().unwrap().len(), 1);

    // get, with its stream
    let got = ok(&rig
        .run(
            uris::TASK_VTA_WEBS_DIDS_GET_0_1,
            json!({ "did": did, "includeKeriCesr": true }),
        )
        .await);
    assert_eq!(got["record"]["did"], did);
    assert_eq!(got["record"]["services"][0]["id"], "#didcomm");
    assert!(
        got["keriCesr"].as_str().unwrap().starts_with("-_AAACAA"),
        "a 2.0 stream"
    );
    let version = got["record"]["versionId"].as_str().unwrap().to_string();

    // list
    let listed = ok(&rig
        .run(
            uris::TASK_VTA_DIDS_LIST_0_1,
            json!({ "contextId": CTX, "methods": ["webs"] }),
        )
        .await);
    assert_eq!(listed["dids"].as_array().unwrap().len(), 1);

    // update: swap #didcomm for #tsp, and add a service
    let updated = ok(&rig
        .run(
            uris::TASK_VTA_WEBS_DIDS_UPDATE_0_1,
            json!({ "did": did, "expectedVersionId": version,
                    "services": { "mediator": false, "tsp": true,
                      "additional": [{ "id": "#files", "type": "LinkedDomains",
                                       "serviceEndpoint": "https://files.example" }] } }),
        )
        .await);
    assert_eq!(updated["replaced"], json!(["services"]));
    let mut ids: Vec<&str> = updated["serviceIds"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    ids.sort();
    assert_eq!(ids, ["#files", "#tsp"]);

    // the same update again changes nothing
    let out = rig
        .run(
            uris::TASK_VTA_WEBS_DIDS_UPDATE_0_1,
            json!({ "did": did, "services": { "mediator": false, "tsp": true,
                      "additional": [{ "id": "#files", "type": "LinkedDomains",
                                       "serviceEndpoint": "https://files.example" }] } }),
        )
        .await;
    assert_eq!(code(&out), "vta/webs/dids/update:noChange");

    // an update based on the old version is refused
    let out = rig
        .run(
            uris::TASK_VTA_WEBS_DIDS_UPDATE_0_1,
            json!({ "did": did, "expectedVersionId": version, "rotateKeyAgreementKey": true }),
        )
        .await;
    assert_eq!(code(&out), "vta/webs/dids/update:versionConflict");

    // two services may not share an id
    let out = rig
        .run(
            uris::TASK_VTA_WEBS_DIDS_UPDATE_0_1,
            json!({ "did": did, "services": { "mediator": false, "tsp": false, "additional": [
                { "id": "#files", "type": "LinkedDomains", "serviceEndpoint": "https://a.example" },
                { "id": "#files", "type": "LinkedDomains", "serviceEndpoint": "https://b.example" }
            ] } }),
        )
        .await;
    assert_eq!(code(&out), "vta/webs/dids:serviceIdConflict");

    // rotate-keys: the committed successor is installed
    let before = got["record"]["signingKey"].as_str().unwrap().to_string();
    let rotated = ok(&rig
        .run(
            uris::TASK_VTA_WEBS_DIDS_ROTATE_KEYS_0_1,
            json!({ "did": did }),
        )
        .await);
    assert_ne!(rotated["signingKey"], before);
    assert_eq!(rotated["resumed"], false);
    let out = rig
        .run(
            uris::TASK_VTA_WEBS_DIDS_ROTATE_KEYS_0_1,
            json!({ "did": did, "expectedVersionId": version }),
        )
        .await;
    assert_eq!(code(&out), "vta/webs/dids/rotate-keys:versionConflict");

    // a refused publication of a rotation
    rig.host.refuse_with(Some("did/register:invalidLog"));
    let out = rig
        .run(
            uris::TASK_VTA_WEBS_DIDS_ROTATE_KEYS_0_1,
            json!({ "did": did }),
        )
        .await;
    assert_eq!(code(&out), "vta/webs/dids:publishRefused");
    rig.host.refuse_with(None);
    let resumed = ok(&rig
        .run(
            uris::TASK_VTA_WEBS_DIDS_ROTATE_KEYS_0_1,
            json!({ "did": did }),
        )
        .await);
    assert_eq!(
        resumed["resumed"], true,
        "the staged rotation is completed, not repeated"
    );

    // delete: a stale version is refused, then it deactivates for good
    let out = rig
        .run(
            uris::TASK_VTA_WEBS_DIDS_DELETE_0_1,
            json!({ "did": did, "expectedVersionId": version }),
        )
        .await;
    assert_eq!(code(&out), "vta/webs/dids/delete:versionConflict");
    let deleted = ok(&rig
        .run(uris::TASK_VTA_WEBS_DIDS_DELETE_0_1, json!({ "did": did }))
        .await);
    assert_eq!(deleted["newlyDeactivated"], true);
    assert_eq!(deleted["slotRemoved"], true);
    let again = ok(&rig
        .run(uris::TASK_VTA_WEBS_DIDS_DELETE_0_1, json!({ "did": did }))
        .await);
    assert_eq!(again["newlyDeactivated"], false);

    // nothing more changes it
    let out = rig
        .run(
            uris::TASK_VTA_WEBS_DIDS_UPDATE_0_1,
            json!({ "did": did, "rotateKeyAgreementKey": true }),
        )
        .await;
    assert_eq!(code(&out), "vta/webs/dids:deactivated");

    // it leaves the default listing
    let listed = ok(&rig
        .run(
            uris::TASK_VTA_DIDS_LIST_0_1,
            json!({ "contextId": CTX, "methods": ["webs"] }),
        )
        .await);
    assert!(listed["dids"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn an_unknown_did_is_not_found_on_every_task() {
    let rig = Rig::new().await;
    let did = "did:webs:hosting.example:EUnknown0000000000000000000000000000000000";
    let out = rig
        .run(uris::TASK_VTA_WEBS_DIDS_GET_0_1, json!({ "did": did }))
        .await;
    assert_eq!(code(&out), "vta/webs/dids/get:notFound");
    let out = rig
        .run(
            uris::TASK_VTA_WEBS_DIDS_UPDATE_0_1,
            json!({ "did": did, "rotateKeyAgreementKey": true }),
        )
        .await;
    assert_eq!(code(&out), "vta/webs/dids/update:notFound");
    let out = rig
        .run(
            uris::TASK_VTA_WEBS_DIDS_ROTATE_KEYS_0_1,
            json!({ "did": did }),
        )
        .await;
    assert_eq!(code(&out), "vta/webs/dids/rotate-keys:notFound");
    let out = rig
        .run(uris::TASK_VTA_WEBS_DIDS_DELETE_0_1, json!({ "did": did }))
        .await;
    assert_eq!(code(&out), "vta/webs/dids/delete:notFound");
}

#[tokio::test]
async fn create_refuses_as_the_specification_declares() {
    let rig = Rig::new().await;

    // the host's refusals, sorted by its code
    rig.host.refuse_with(Some("method-webs"));
    let out = rig
        .run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, create_payload())
        .await;
    assert_eq!(code(&out), "vta/webs/dids/create:hostDoesNotHostWebs");
    rig.host.refuse_with(Some("did/register:invalidPath"));
    let out = rig
        .run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, create_payload())
        .await;
    assert_eq!(code(&out), "vta/webs/dids/create:pathRefused");
    rig.host.refuse_with(Some("did/register:invalidLog"));
    let out = rig
        .run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, create_payload())
        .await;
    assert_eq!(code(&out), "vta/webs/dids:publishRefused");
    rig.host.refuse_with(None);
    assert!(
        crate::webs_store::list(&rig.state.webs_ks)
            .await
            .unwrap()
            .is_empty(),
        "a refused publication leaves no DID"
    );

    // a domain the host does not serve, before anything is derived
    let mut p = create_payload();
    p["domain"] = json!("elsewhere.example");
    let out = rig.run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, p).await;
    assert_eq!(code(&out), "vta/webs/dids/create:domainNotServed");

    // an unregistered server
    let mut p = create_payload();
    p["serverId"] = json!("no-such-host");
    let out = rig.run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, p).await;
    assert_eq!(code(&out), "vta/webs/dids/create:serverNotFound");

    // two services with one id
    let mut p = create_payload();
    p["additionalServices"] = json!([
        { "id": "#files", "type": "LinkedDomains", "serviceEndpoint": "https://a.example" },
        { "id": "#files", "type": "LinkedDomains", "serviceEndpoint": "https://b.example" }
    ]);
    let out = rig.run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, p).await;
    assert_eq!(code(&out), "vta/webs/dids:serviceIdConflict");

    // the context holding this VTA's own DID cannot take a did:webs as primary
    let vta_did = rig.state.config.read().await.vta_did.clone().unwrap();
    let mut ctx = crate::contexts::get_context(&rig.state.contexts_ks, CTX)
        .await
        .unwrap()
        .unwrap();
    ctx.did = Some(vta_did);
    crate::contexts::store_context(&rig.state.contexts_ks, &ctx)
        .await
        .unwrap();
    let mut p = create_payload();
    p["setPrimary"] = json!(true);
    let out = rig.run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, p).await;
    assert_eq!(code(&out), "vta/webs/dids/create:serviceDidNotPermitted");

    // and with creation off, nothing else is looked at
    rig.state.config.write().await.dids.webs_enabled = false;
    let out = rig
        .run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, create_payload())
        .await;
    assert_eq!(code(&out), "vta/webs/dids/create:methodDisabled");
}

// ─── create/0.2 ────────────────────────────────────────────────────────

const C02: &str = uris::TASK_VTA_WEBS_DIDS_CREATE_0_2;

fn create_02(class: &str) -> Value {
    json!({ "contextId": CTX, "serverId": "host-1", "didClass": class, "path": "people",
            "addMediatorService": true })
}

/// The aliases every did:webs designates before the caller's: the DID, its
/// did:web twin and its did:keri form.
fn equivalents(did: &str) -> Vec<String> {
    let rest = did.strip_prefix("did:webs:").expect("a did:webs");
    let aid = rest.rsplit(':').next().unwrap();
    vec![
        did.to_string(),
        format!("did:web:{rest}"),
        format!("did:keri:{aid}"),
    ]
}

fn details(out: &TrustTaskOutcome) -> Value {
    body(out)
        .pointer("/payload/details")
        .cloned()
        .unwrap_or(Value::Null)
}

impl Rig {
    async fn record(&self, did: &str) -> WebsDidRecord {
        crate::webs_store::get(&self.state.webs_ks, did)
            .await
            .unwrap()
            .expect("recorded")
    }

    async fn nothing_created(&self) {
        assert!(
            crate::webs_store::list(&self.state.webs_ks)
                .await
                .unwrap()
                .is_empty(),
            "no record"
        );
        assert!(
            self.host.published.lock().unwrap().is_empty(),
            "nothing published"
        );
    }

    async fn set_primary_did(&self, did: Option<&str>) {
        let mut ctx = crate::contexts::get_context(&self.state.contexts_ks, CTX)
            .await
            .unwrap()
            .unwrap();
        ctx.did = did.map(str::to_string);
        crate::contexts::store_context(&self.state.contexts_ks, &ctx)
            .await
            .unwrap();
    }

    /// Every row of the keys keyspace: key records and derivation counters.
    async fn key_rows(&self) -> usize {
        self.state.keys_ks.prefix_iter_raw("").await.unwrap().len()
    }
}

/// VTI-KEY-190, VTI-KEY-191: a relationship and a persona DID are created in
/// their class, which the record keeps and the response returns.
#[tokio::test]
async fn create_0_2_makes_a_relationship_and_a_persona_did_in_their_class() {
    let rig = Rig::new().await;
    for class in ["relationship", "persona"] {
        let created = ok(&rig.run(C02, create_02(class)).await);
        assert_eq!(created["didClass"], class);
        assert_eq!(created["serviceIds"], json!(["#didcomm"]));
        assert!(created.get("template").is_none(), "no template was named");
        assert!(created.get("templateScope").is_none());
        let did = created["did"].as_str().unwrap();
        assert_eq!(
            rig.record(did).await.did_class.map(WebsDidClass::as_str),
            Some(class)
        );
    }
}

/// create/0.2 Changes from 0.1: a 0.1 request records no class, and none is
/// inferred.
#[tokio::test]
async fn create_0_1_records_no_class() {
    let rig = Rig::new().await;
    let created = ok(&rig
        .run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, create_payload())
        .await);
    assert!(created.get("didClass").is_none());
    let record = rig.record(created["did"].as_str().unwrap()).await;
    assert_eq!(record.did_class, None);
    assert_eq!(record.template, None);
}

/// CONVENTIONS.md 0.2 §1.1 item 1: a service DID is refused unless
/// `[dids] webs_service_dids` enables it, separately from `webs_enabled`.
#[tokio::test]
async fn a_service_did_needs_its_own_switch() {
    let rig = Rig::new().await;
    let out = rig.run(C02, create_02("service")).await;
    assert_eq!(code(&out), "vta/webs/dids/create:serviceDidNotPermitted");
    assert!(
        body(&out)["payload"]["message"]
            .as_str()
            .unwrap()
            .contains("webs_service_dids"),
        "the message names the switch"
    );
    rig.nothing_created().await;

    rig.state.config.write().await.dids.webs_service_dids = true;
    let created = ok(&rig.run(C02, create_02("service")).await);
    assert_eq!(created["didClass"], "service");
    assert_eq!(
        rig.record(created["did"].as_str().unwrap()).await.did_class,
        Some(WebsDidClass::Service)
    );

    // Creation off still answers first.
    rig.state.config.write().await.dids.webs_enabled = false;
    let out = rig.run(C02, create_02("service")).await;
    assert_eq!(code(&out), "vta/webs/dids/create:methodDisabled");
}

/// CONVENTIONS.md 0.2 §1.2 items 1 and 2 (VTI-KEY-193).
#[tokio::test]
async fn a_class_that_disagrees_with_the_primary_it_would_replace_is_a_did_class_conflict() {
    let rig = Rig::new().await;
    rig.state.config.write().await.dids.webs_service_dids = true;

    // Item 1: a persona or relationship DID cannot become the primary of a
    // context whose primary is a service DID — here this VTA's own.
    let vta_did = rig.state.config.read().await.vta_did.clone().unwrap();
    rig.set_primary_did(Some(&vta_did)).await;
    for class in ["persona", "relationship"] {
        let mut p = create_02(class);
        p["setPrimary"] = json!(true);
        let out = rig.run(C02, p).await;
        assert_eq!(
            code(&out),
            "vta/webs/dids/create:didClassConflict",
            "{class}"
        );
        assert_eq!(details(&out), json!({ "requiredClass": "service" }));
    }
    // A service DID agrees with the class, but a create still never
    // re-identifies this VTA: 0.2 has no code of its own for that.
    let mut p = create_02("service");
    p["setPrimary"] = json!(true);
    let out = rig.run(C02, p).await;
    assert_eq!(code(&out), "permissionDenied");
    // 0.1 answers the same as it always has.
    let mut p = create_payload();
    p["setPrimary"] = json!(true);
    let out = rig.run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, p).await;
    assert_eq!(code(&out), "vta/webs/dids/create:serviceDidNotPermitted");
    rig.nothing_created().await;

    // Item 1 again, where the primary is a service did:webs this VTA made.
    rig.set_primary_did(None).await;
    let mut p = create_02("service");
    p["setPrimary"] = json!(true);
    let service = ok(&rig.run(C02, p).await);
    assert_eq!(service["primary"], true);
    let mut p = create_02("persona");
    p["setPrimary"] = json!(true);
    let out = rig.run(C02, p).await;
    assert_eq!(code(&out), "vta/webs/dids/create:didClassConflict");

    // Item 2: a service DID does not replace a persona primary.
    rig.set_primary_did(None).await;
    let mut p = create_02("persona");
    p["setPrimary"] = json!(true);
    let persona = ok(&rig.run(C02, p).await);
    let mut p = create_02("service");
    p["setPrimary"] = json!(true);
    let out = rig.run(C02, p).await;
    assert_eq!(code(&out), "vta/webs/dids/create:didClassConflict");
    assert_eq!(
        details(&out),
        Value::Null,
        "persona and relationship would both be accepted"
    );
    // ... and a persona replacing a persona is no conflict.
    let mut p = create_02("persona");
    p["setPrimary"] = json!(true);
    ok(&rig.run(C02, p).await);
    assert!(persona["did"].is_string());
}

/// CONVENTIONS.md 0.2 §9: a built-in whose every member the derivation
/// expresses (`ai-agent`) shapes the DID whole, and the response names it.
#[tokio::test]
async fn a_representable_builtin_template_shapes_the_did() {
    let rig = Rig::new().await;
    rig.state.config.write().await.dids.webs_service_dids = true;
    let created = ok(&rig
        .run(
            C02,
            json!({ "contextId": CTX, "serverId": "host-1", "didClass": "service",
                    "path": "agents", "template": "ai-agent",
                    "templateVars": { "MEDIATOR_DID": "did:web:mediator.example" } }),
        )
        .await);
    assert_eq!(created["template"], "ai-agent");
    assert_eq!(created["templateScope"], "builtin");
    assert_eq!(created["templateKind"], "ai-agent");
    let did = created["did"].as_str().unwrap().to_string();
    // The template lists no alias; the DID designates itself first, then the
    // did:web twin and the did:keri form the did:webs derivation always
    // designates (affinidi-did-webs `attestation::designation`, as for 0.1).
    assert_eq!(created["alsoKnownAs"], json!(equivalents(&did)));

    // The designations are the template's, ids reduced to fragments.
    let got = ok(&rig
        .run(uris::TASK_VTA_WEBS_DIDS_GET_0_1, json!({ "did": did }))
        .await);
    let services = got["record"]["services"].as_array().unwrap();
    let by_id = |id: &str| {
        services
            .iter()
            .find(|s| s["id"] == id)
            .unwrap_or_else(|| panic!("{id} in {services:?}"))
            .clone()
    };
    assert_eq!(by_id("#tsp")["type"], "TSPTransport");
    assert_eq!(by_id("#tsp")["serviceEndpoint"], "did:web:mediator.example");
    assert_eq!(by_id("#vta-didcomm")["type"], "DIDCommMessaging");
    assert_eq!(
        by_id("#vta-didcomm")["serviceEndpoint"][0]["uri"],
        "did:web:mediator.example"
    );
    assert_eq!(services.len(), 2);
    let record = rig.record(&did).await;
    assert_eq!(
        record.template,
        Some(crate::webs_store::WebsTemplateUse {
            name: "ai-agent".into(),
            scope: "builtin".into(),
            kind: "ai-agent".into(),
        })
    );
}

/// A context's own template resolves before the global scope and the
/// built-ins, and the response names the context as its scope.
#[tokio::test]
async fn a_context_template_resolves_in_its_scope() {
    let rig = Rig::new().await;
    let template = vta_sdk::did_templates::DidTemplate::from_json(json!({
        "schemaVersion": 1, "name": "webs-persona", "kind": "custom",
        "document": {
            "id": "{DID}",
            "verificationMethod": [
                { "id": "{DID}#key-0", "type": "Multikey", "controller": "{DID}",
                  "publicKeyMultibase": "{SIGNING_KEY_MB}" },
                { "id": "{DID}#key-1", "type": "Multikey", "controller": "{DID}",
                  "publicKeyMultibase": "{KA_KEY_MB}" }
            ],
            "authentication": ["{DID}#key-0"],
            "assertionMethod": ["{DID}#key-0"],
            "keyAgreement": ["{DID}#key-1"],
            "service": [{ "id": "{DID}#files", "type": "LinkedDomains",
                          "serviceEndpoint": "https://files.example" }],
            "alsoKnownAs": ["did:web:alice.example"]
        }
    }))
    .unwrap();
    crate::did_templates::store_context_template(
        &rig.state.did_templates_ks,
        CTX,
        &vta_sdk::did_templates::DidTemplateRecord {
            template,
            scope: vta_sdk::did_templates::Scope::Context {
                context_id: CTX.into(),
            },
            created_at: 0,
            updated_at: 0,
            created_by: "did:key:test".into(),
        },
    )
    .await
    .unwrap();
    let created = ok(&rig
        .run(
            C02,
            json!({ "contextId": CTX, "serverId": "host-1", "didClass": "persona",
                    "template": "webs-persona", "templateContext": CTX }),
        )
        .await);
    let did = created["did"].as_str().unwrap();
    assert_eq!(created["templateScope"], CTX);
    assert_eq!(created["templateKind"], "custom");
    assert_eq!(created["serviceIds"], json!(["#files"]));
    let mut aliases = equivalents(did);
    aliases.push("did:web:alice.example".into());
    assert_eq!(created["alsoKnownAs"], json!(aliases));
}

/// The specification's own example — a witness from `dtg-witness` — is
/// created as a did:webs service DID, with the template's services.
#[tokio::test]
async fn a_node_template_is_representable() {
    let rig = Rig::new().await;
    rig.state.config.write().await.dids.webs_service_dids = true;
    let created = ok(&rig
        .run(
            C02,
            json!({ "contextId": CTX, "serverId": "host-1", "didClass": "service",
                    "path": "witnesses", "template": "dtg-witness",
                    "templateVars": { "MEDIATOR_DID": "did:web:mediator.example" } }),
        )
        .await);
    assert_eq!(created["template"], "dtg-witness");
    assert_eq!(created["didClass"], "service");
}

/// A template the derivation cannot reproduce is refused before any key is
/// derived or anything published.
#[tokio::test]
async fn a_template_the_derivation_cannot_reproduce_is_refused_before_any_key() {
    let rig = Rig::new().await;
    rig.state.config.write().await.dids.webs_service_dids = true;
    let keys_before = rig.key_rows().await;
    // The specification's own example: swiyu-verifier's keys.
    let out = rig
        .run(
            C02,
            json!({ "contextId": CTX, "serverId": "host-1", "didClass": "service",
                    "template": "swiyu-verifier" }),
        )
        .await;
    assert_eq!(code(&out), "vta/webs/dids/create:templateNotRepresentable");
    assert_eq!(
        details(&out),
        json!({ "reason": "keyAlgorithm", "members": ["/keys/signing", "/keys/verifier"] })
    );
    rig.nothing_created().await;
    assert_eq!(
        keys_before,
        rig.key_rows().await,
        "no key record, and no derivation path allocated"
    );
}

#[tokio::test]
async fn template_names_and_variables_are_checked() {
    let rig = Rig::new().await;
    rig.state.config.write().await.dids.webs_service_dids = true;
    let out = rig
        .run(
            C02,
            json!({ "contextId": CTX, "serverId": "host-1", "didClass": "service",
                    "template": "no-such-template" }),
        )
        .await;
    assert_eq!(code(&out), "vta/webs/dids/create:templateNotFound");
    assert_eq!(details(&out), json!({ "template": "no-such-template" }));

    let out = rig
        .run(
            C02,
            json!({ "contextId": CTX, "serverId": "host-1", "didClass": "service",
                    "template": "ai-agent" }),
        )
        .await;
    assert_eq!(code(&out), "vta/webs/dids/create:templateVarsInvalid");
    assert_eq!(details(&out), json!({ "missing": ["MEDIATOR_DID"] }));

    let out = rig
        .run(
            C02,
            json!({ "contextId": CTX, "serverId": "host-1", "didClass": "service",
                    "template": "ai-agent",
                    "templateVars": { "MEDIATOR_DID": "did:web:m.example", "BOGUS": "x",
                                      "DID": "did:web:mine" } }),
        )
        .await;
    assert_eq!(code(&out), "vta/webs/dids/create:templateVarsInvalid");
    assert_eq!(details(&out), json!({ "unknown": ["BOGUS", "DID"] }));
    rig.nothing_created().await;
}

/// CONVENTIONS.md 0.2 §9.2 MAY: a node's template under a class other than
/// `service` is a class conflict.
#[tokio::test]
async fn a_node_template_under_a_persona_class_is_a_did_class_conflict() {
    let rig = Rig::new().await;
    let out = rig
        .run(
            C02,
            json!({ "contextId": CTX, "serverId": "host-1", "didClass": "persona",
                    "template": "dtg-witness",
                    "templateVars": { "MEDIATOR_DID": "did:web:mediator.example" } }),
        )
        .await;
    assert_eq!(code(&out), "vta/webs/dids/create:didClassConflict");
    assert_eq!(details(&out), json!({ "requiredClass": "service" }));
    rig.nothing_created().await;
}

/// The bundle's `payload.invalid-examples.json`, each refused by the payload
/// schema the dispatch spine validates against; the response example by the
/// generated response type.
#[test]
fn create_0_2_invalid_examples_are_refused() {
    use trust_tasks_rs::validate::ValidatedPayload;
    let payloads = [
        json!({ "contextId": "alice", "serverId": "prod", "path": "people/alice" }),
        json!({ "contextId": "bridge", "serverId": "prod", "didClass": "integration" }),
        json!({ "contextId": "alice", "didClass": "persona", "path": "people/alice" }),
        json!({ "contextId": "alice", "serverId": "prod", "didClass": "persona",
                "path": "people/ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe" }),
        json!({ "contextId": "alice", "serverId": "prod", "didClass": "persona",
                "signingKeyId": "my-key" }),
        json!({ "contextId": "witness-1", "serverId": "prod", "didClass": "service",
                "template": "dtg-witness",
                "templateVars": { "MEDIATOR_DID": "did:webvh:QmMediatorScid:mediator.example" },
                "addTspService": true }),
        json!({ "contextId": "witness-1", "serverId": "prod", "didClass": "service",
                "template": "dtg-witness",
                "alsoKnownAs": ["did:webvh:QmWitnessScid:example.com:w1"] }),
        json!({ "contextId": "witness-1", "serverId": "prod", "didClass": "service",
                "templateVars": { "MEDIATOR_DID": "did:webvh:QmMediatorScid:mediator.example" } }),
        json!({ "contextId": "witness-1", "serverId": "prod", "didClass": "service",
                "templateContext": "witness-1" }),
        json!({ "contextId": "witness-1", "serverId": "prod", "didClass": "service",
                "template": "DTG Witness" }),
        json!({ "contextId": "alice", "serverId": "prod", "didClass": "persona",
                "additionalServices": [{ "id": "did:webs:other.example:EAbc#files",
                  "type": "FileStore", "serviceEndpoint": "https://files.example.com" }] }),
    ];
    for p in &payloads {
        assert!(
            spec::create::v0_2::Payload::validate_value(p).is_err(),
            "the schema accepts {p}"
        );
    }
    let response = json!({
        "did": "did:webs:example.com:people:alice:ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
        "aid": "ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
        "contextId": "alice", "serverId": "prod", "domain": "example.com",
        "slot": "people/alice/ENro7uf0ePmiK3jdTo2YCdXLqW7z7xoP6qhhBou6gBLe",
        "keriCesrUrl": "https://example.com/people/alice/E/keri.cesr",
        "didJsonUrl": "https://example.com/people/alice/E/did.json",
        "signingKeyId": "webs-alice-sign-0", "signingKey": "DKxy",
        "nextKeyId": "webs-alice-sign-1", "keyAgreementKeyId": "webs-alice-ka-0",
        "keyAgreementKey": "CBwO", "sequenceNumber": 1, "versionId": "1:EHmL",
        "alsoKnownAs": ["did:webs:example.com:people:alice:E"],
        "createdAt": "2026-11-11T10:00:02Z"
    });
    assert!(serde_json::from_value::<spec::create::v0_2::Response>(response).is_err());
    // And a valid one is accepted, so the refusals above are the examples'.
    assert!(
        spec::create::v0_2::Payload::validate_value(&json!({
            "contextId": "witness-1", "serverId": "prod", "didClass": "service",
            "template": "dtg-witness",
            "templateVars": { "MEDIATOR_DID": "did:webvh:QmMediatorScid:mediator.example" }
        }))
        .is_ok()
    );
}

// ─── Method-neutral: the summary, and deleting the context ─────────────

#[tokio::test]
async fn a_did_webs_is_summarised_as_every_identity_is() {
    let rig = Rig::new().await;
    let created = ok(&rig
        .run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_2, create_02("persona"))
        .await);
    let did = created["did"].as_str().unwrap().to_string();

    let got = ok(&rig
        .run(uris::TASK_VTA_DIDS_GET_0_1, json!({ "did": did }))
        .await)["did"]
        .clone();
    assert_eq!(got["method"], "webs");
    assert_eq!(got["contextId"], CTX);
    assert_eq!(got["class"], "persona");
    assert_eq!(got["level"], 1);
    assert_eq!(got["deactivated"], false);
    assert_eq!(got["signingKeyId"], created["signingKeyId"]);
    assert_eq!(
        got["methodDetails"]["webs"]["aid"],
        did.rsplit(':').next().unwrap()
    );

    // In the unfiltered listing, beside whatever else the agent holds.
    let listed = ok(&rig.run(uris::TASK_VTA_DIDS_LIST_0_1, json!({})).await);
    assert!(
        listed["dids"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["did"] == did.as_str()),
        "{listed:#}"
    );
}

#[tokio::test]
async fn a_did_webs_in_a_context_nobody_may_reach_is_not_found() {
    let rig = Rig::new().await;
    let created = ok(&rig
        .run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, create_payload())
        .await);
    let did = created["did"].as_str().unwrap();
    let stranger = admin_claims_for_context("elsewhere");
    let doc = TrustTask::new(
        "urn:uuid:00000000-0000-4000-8000-0000000000aa".to_string(),
        uris::TASK_VTA_DIDS_GET_0_1.parse::<TypeUri>().unwrap(),
        json!({ "did": did }),
    );
    let out = super::super::dids::handle_get(&rig.state, &stranger, doc).await;
    assert_eq!(code(&out), "vta/dids/get:notFound");
}

/// Ends a did:webs on the rig's recording host, by the operation a context
/// deletion runs in production (`ContextWebsSettler`).
struct RigSettler<'r>(&'r Rig);

#[async_trait::async_trait]
impl crate::operations::contexts::WebsDidSettler for RigSettler<'_> {
    async fn settle(
        &self,
        auth: &AuthClaims,
        did: &str,
    ) -> Result<Option<(Option<String>, String)>, AppError> {
        if self.0.host.withdraws {
            vti_common::acl::delete_acl_entry(&self.0.state.acl_ks, &auth.did).await?;
        }
        let config = self.0.state.config.read().await;
        let deps = WebsDeps::from_app_state(&self.0.state, &config, &self.0.resolver);
        Ok(
            match engine::delete_did_webs(&deps, auth, did, None, &&self.0.host, "test").await {
                Ok(r) if r.slot_removed => None,
                Ok(r) => Some((None, r.host_cleanup_error.unwrap_or_default())),
                Err(e) => Some((None, e.to_string())),
            },
        )
    }
}

impl Rig {
    async fn delete_context(
        &self,
        force: bool,
        host_copies: crate::operations::contexts::HostCopies,
    ) -> Result<
        vta_sdk::protocols::context_management::delete::DeleteContextResultBody,
        crate::operations::contexts::ContextError,
    > {
        let ks = crate::operations::keyspaces_from_app_state(&self.state);
        let deps =
            crate::operations::did_webvh::WebvhDeps::from_app_state(&self.state, &self.resolver);
        let settler = RigSettler(self);
        let cleanup = crate::operations::contexts::ContextDidCleanup {
            deps: &deps,
            vta_did: None,
            host_copies,
            webs: Some(&settler),
        };
        #[cfg(feature = "hcp")]
        let hcp = crate::operations::contexts::hcp_guard_for_tests(&self.state);
        let deletion = crate::operations::contexts::delete_context(
            &ks,
            &self.auth,
            CTX,
            force,
            "test",
            Some(&cleanup),
            #[cfg(feature = "hcp")]
            &hcp,
        );
        use crate::auth::standing::{ClaimsSource, with_dispatch};
        let source = match self.host.withdraws {
            true => ClaimsSource::Sender,
            false => ClaimsSource::Unbacked,
        };
        with_dispatch(&self.state, source, &self.auth, Vec::new(), deletion).await
    }
}

/// The defect: a context's did:webs was purged with its other rows, its key
/// event log left published as a live identity, and neither the preview, the
/// `notEmpty` count nor the leftovers report mentioned it.
#[tokio::test]
async fn deleting_its_context_ends_a_did_webs_and_removes_its_slot() {
    use crate::operations::contexts::{ContextError, HostCopies};
    let rig = Rig::new().await;
    let created = ok(&rig
        .run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, create_payload())
        .await);
    let did = created["did"].as_str().unwrap().to_string();

    // The preview names it.
    let preview = crate::operations::contexts::preview_delete_context(
        &rig.state.contexts_ks,
        &rig.state.keys_ks,
        &rig.state.acl_ks,
        &rig.state.did_templates_ks,
        &rig.state.webvh_ks,
        &rig.state.webs_ks,
        &rig.auth,
        CTX,
        "test",
    )
    .await
    .expect("preview");
    assert_eq!(preview.dids, vec![did.clone()]);

    // Without force, the refusal counts it.
    match rig.delete_context(false, HostCopies::RequireRemoved).await {
        Err(ContextError::NotEmpty(holds)) => assert_eq!(holds.dids, 1),
        other => panic!("expected notEmpty, got {other:?}"),
    }

    // With force: the deactivation published, then the slot removed.
    let published_before = rig.host.published.lock().unwrap().len();
    let deleted = rig
        .delete_context(true, HostCopies::RequireRemoved)
        .await
        .expect("deleted");
    assert!(deleted.deleted);
    assert!(deleted.daemon_cleanup_errors.is_empty());
    assert_eq!(
        rig.host.published.lock().unwrap().len(),
        published_before + 1,
        "the deactivation is published to the host"
    );
    let slot = created["slot"]
        .as_str()
        .map(str::to_string)
        .unwrap_or_else(|| {
            did.strip_prefix("did:webs:hosting.example:")
                .unwrap()
                .replace(':', "/")
        });
    assert_eq!(*rig.host.deleted.lock().unwrap(), vec![slot]);
    assert!(
        crate::webs_store::get(&rig.state.webs_ks, &did)
            .await
            .unwrap()
            .is_none()
    );
}

/// A context is not deleted with a did:webs that is a subject the caller could
/// not write the entry of, and nothing of it is ended first.
#[tokio::test]
async fn a_context_keeps_a_did_webs_that_is_anothers_subject() {
    use crate::operations::contexts::{ContextError, HostCopies};
    let mut rig = Rig::new().await;
    let created = ok(&rig
        .run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, create_payload())
        .await);
    let did = created["did"].as_str().unwrap().to_string();
    rig.auth = AuthClaims {
        did: "did:key:z6MkContextAdmin".into(),
        role: vti_common::acl::Role::Admin,
        allowed_contexts: vec![CTX.into()],
        ..Default::default()
    };
    for (subject, contexts) in [(&rig.auth.did, vec![CTX.to_string()]), (&did, vec![])] {
        crate::acl::store_acl_entry(
            &rig.state.acl_ks,
            &crate::acl::AclEntry::new(subject, vti_common::acl::Role::Admin, "test")
                .with_contexts(contexts),
        )
        .await
        .unwrap();
    }
    let published = rig.host.published.lock().unwrap().len();
    match rig.delete_context(true, HostCopies::Abandon).await {
        Err(ContextError::Other(AppError::Forbidden(_))) => {}
        other => panic!("expected a refusal, got {other:?}"),
    }
    assert_eq!(rig.host.published.lock().unwrap().len(), published);
    assert!(rig.host.deleted.lock().unwrap().is_empty());
    let record = crate::webs_store::get(&rig.state.webs_ks, &did)
        .await
        .unwrap();
    assert!(!record.expect("kept").deactivated);
}

#[tokio::test]
async fn a_host_that_refuses_holds_the_deletion_unless_its_copy_is_abandoned() {
    use crate::operations::contexts::{ContextError, HostCopies};
    let rig = Rig::new().await;
    let created = ok(&rig
        .run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, create_payload())
        .await);
    let did = created["did"].as_str().unwrap().to_string();
    rig.host.refuse_with(Some("unavailable"));

    match rig.delete_context(true, HostCopies::RequireRemoved).await {
        Err(ContextError::HostCleanupFailed(failures)) => {
            assert_eq!(failures.len(), 1);
            assert_eq!(failures[0].did, did);
        }
        other => panic!("expected hostCleanupFailed, got {other:?}"),
    }
    assert!(
        crate::webs_store::get(&rig.state.webs_ks, &did)
            .await
            .unwrap()
            .is_some(),
        "nothing local goes while a host copy is unconfirmed"
    );

    let deleted = rig
        .delete_context(true, HostCopies::Abandon)
        .await
        .expect("deleted, its copy abandoned");
    assert_eq!(deleted.daemon_cleanup_errors.len(), 1);
    assert!(deleted.daemon_cleanup_errors[0].starts_with(&did));
}

/// `update-did/1.2`: a persona DID cannot become the DID of a context whose
/// DID is this node's own — the one-class rule (VTI-KEY-193), now applied to
/// every path that sets a context's DID, not only a did:webs create.
#[tokio::test]
async fn a_persona_did_cannot_become_a_node_identity_context_did() {
    let rig = Rig::new().await;
    let created = ok(&rig
        .run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_2, create_02("persona"))
        .await);
    let persona = created["did"].as_str().unwrap().to_string();
    let node = rig
        .state
        .config
        .read()
        .await
        .vta_did
        .clone()
        .expect("vta_did");
    let mut ctx = crate::contexts::get_context(&rig.state.contexts_ks, CTX)
        .await
        .unwrap()
        .unwrap();
    ctx.did = Some(node.clone());
    crate::contexts::store_context(&rig.state.contexts_ks, &ctx)
        .await
        .unwrap();

    let doc = TrustTask::new(
        "urn:uuid:00000000-0000-4000-8000-0000000000bb".to_string(),
        uris::TASK_CONTEXTS_UPDATE_DID_1_2
            .parse::<TypeUri>()
            .unwrap(),
        json!({ "id": CTX, "did": persona }),
    );
    let out = super::super::contexts::handle_update_did(&rig.state, &rig.auth, doc).await;
    assert_eq!(code(&out), "vta/contexts/update-did:didClassConflict");
    assert_eq!(
        body(&out).pointer("/payload/details/requiredClass"),
        Some(&json!("service"))
    );
    let after = crate::contexts::get_context(&rig.state.contexts_ks, CTX)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(after.did.as_deref(), Some(node.as_str()));
}

/// VTI-CTX-028: minting a did:webs is not naming the context. An initiator
/// holds `key-mint`, so it mints, but `setPrimary: true` is refused before any
/// key or record exists, the context keeps the DID it had, and the refusal is
/// audited as `context.primary_did_denied`.
#[tokio::test]
async fn vti_ctx_028_an_initiator_may_not_set_a_did_webs_primary() {
    let mut rig = Rig::new().await;
    rig.auth = AuthClaims {
        did: "did:key:z6MkInitiatorWebs".into(),
        role: vti_common::acl::Role::Initiator,
        allowed_contexts: vec![CTX.into()],
        ..Default::default()
    };
    crate::test_support::seed_acl_entry(
        &rig.state.acl_ks,
        &rig.auth.did,
        rig.auth.role.clone(),
        rig.auth.allowed_contexts.clone(),
    )
    .await;
    let keys_before = rig.key_rows().await;
    let mut payload = create_payload();
    payload["setPrimary"] = json!(true);
    let out = rig.run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, payload).await;
    assert_eq!(out.status.as_u16(), 403, "{:#}", body(&out));
    assert!(
        body(&out).to_string().contains("VTI-CTX-028"),
        "{:#}",
        body(&out)
    );
    rig.nothing_created().await;
    assert_eq!(rig.key_rows().await, keys_before, "no key was minted");
    let ctx = crate::contexts::get_context(&rig.state.contexts_ks, CTX)
        .await
        .unwrap()
        .unwrap();
    assert!(ctx.did.is_none(), "the context is not named");
    // The chained sink stores envelopes; the action is read from them as text.
    let denied: Vec<_> = rig
        .state
        .audit_ks
        .prefix_iter_raw("log:")
        .await
        .unwrap()
        .iter()
        .map(|(_, v)| String::from_utf8_lossy(v).into_owned())
        .filter(|row| {
            row.contains(crate::operations::dids::primary::PRIMARY_DID_DENIED_ACTION)
                && row.contains("denied")
        })
        .collect();
    assert_eq!(denied.len(), 1, "one audited refusal");

    // Without `setPrimary` the same caller mints, and names nothing.
    let created = ok(&rig
        .run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, create_payload())
        .await);
    assert!(created["did"].as_str().unwrap().starts_with("did:webs:"));
}

/// A narrowed administrator changes and deletes a did:webs with `key-mint` only
/// (`operations::key_authority`).
#[tokio::test]
async fn a_change_to_a_did_webs_needs_key_mint() {
    use vti_common::acl::{AclEntry, Capability, Role, store_acl_entry};
    let mut rig = Rig::new().await;
    let created = ok(&rig
        .run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, create_payload())
        .await);
    let did = created["did"].as_str().unwrap().to_string();
    let before = serde_json::to_value(rig.record(&did).await).unwrap();
    // From here on, on its entry rather than on claims of the node's own.
    rig.auth.session_id = "session-1".into();
    let hold = |rights: &[Capability]| {
        let mut entry =
            AclEntry::new(&rig.auth.did, Role::Admin, "test").with_contexts(vec![CTX.into()]);
        entry.capabilities = [&[Capability::RoomPresent], rights].concat();
        let acl = rig.state.acl_ks.clone();
        async move { store_acl_entry(&acl, &entry).await.unwrap() }
    };
    let asks = [
        (
            uris::TASK_VTA_WEBS_DIDS_UPDATE_0_1,
            json!({ "did": did, "services": { "mediator": false, "tsp": true } }),
        ),
        (
            uris::TASK_VTA_WEBS_DIDS_ROTATE_KEYS_0_1,
            json!({ "did": did }),
        ),
        (uris::TASK_VTA_WEBS_DIDS_DELETE_0_1, json!({ "did": did })),
    ];
    hold(&[Capability::KeyExport]).await;
    for (uri, payload) in &asks {
        let b = body(&rig.run(uri, payload.clone()).await).to_string();
        assert!(b.contains("is not open to"), "{uri}: {b}");
        assert!(b.contains("key-mint"), "{uri}: {b}");
    }
    assert_eq!(
        serde_json::to_value(rig.record(&did).await).unwrap(),
        before
    );
    assert!(rig.host.deleted.lock().unwrap().is_empty());
    hold(&[Capability::KeyMint]).await;
    for (uri, payload) in &asks {
        ok(&rig.run(uri, payload.clone()).await);
    }
}

fn own_entry(contexts: &[&str]) -> crate::acl::AclEntry {
    let admin = vti_common::acl::Role::Admin;
    crate::acl::AclEntry::new("did:key:z6MkContextAdmin", admin, "test")
        .with_contexts(contexts.iter().map(|c| c.to_string()).collect())
}

/// `rig`, asked by an administrator of the context whose entry stands behind it.
async fn asked_by_an_entry(rig: &mut Rig) {
    let (entry, acl_ks) = (own_entry(&[CTX]), &rig.state.acl_ks);
    crate::acl::store_acl_entry(acl_ks, &entry).await.unwrap();
    rig.auth = crate::messaging::auth::auth_from_did(&entry.did, acl_ks, &rig.state.sessions_ks)
        .await
        .unwrap();
}

/// A did:webs is rotated, and deleted, also where only its slot is left, for a
/// caller whose access is as it was once its host is looked up.
#[tokio::test]
async fn keys_change_and_dids_end_only_for_a_caller_who_still_stands() {
    use crate::auth::standing::{ClaimsSource, with_dispatch};
    let (rotate, delete) = (
        uris::TASK_VTA_WEBS_DIDS_ROTATE_KEYS_0_1,
        uris::TASK_VTA_WEBS_DIDS_DELETE_0_1,
    );
    for (uri, ended) in [(rotate, false), (delete, false), (delete, true)] {
        for changed in [true, false] {
            let mut rig = Rig::new().await;
            asked_by_an_entry(&mut rig).await;
            let created = ok(&rig
                .run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, create_payload())
                .await);
            let did = created["did"].as_str().unwrap().to_string();
            let read = || crate::webs_store::get(&rig.state.webs_ks, &did);
            if ended {
                let mut record = read().await.unwrap().unwrap();
                record.deactivated = true;
                crate::webs_store::put(&rig.state.webs_ks, &record)
                    .await
                    .unwrap();
            }
            let published = rig.host.published.lock().unwrap().len();
            let ask = async {
                if changed {
                    let wider = own_entry(&[CTX, "another"]);
                    crate::acl::store_acl_entry(&rig.state.acl_ks, &wider)
                        .await
                        .unwrap();
                }
                rig.handle(uri, json!({ "did": did })).await
            };
            let out =
                with_dispatch(&rig.state, ClaimsSource::Sender, &rig.auth, Vec::new(), ask).await;
            let out = String::from_utf8_lossy(&out.body).to_string();
            let case = format!("{uri} ended={ended} changed={changed}: {out}");
            assert_eq!(out.contains("permissionDenied"), changed, "{case}");
            let sent = rig.host.published.lock().unwrap().len() - published;
            assert_eq!(sent, usize::from(!changed && !ended), "{case}");
            let removed = rig.host.deleted.lock().unwrap().len();
            assert_eq!(removed, usize::from(!changed && uri == delete), "{case}");
        }
    }
}

/// A deletion that has begun ends, whatever becomes of its caller's access.
#[tokio::test]
async fn a_context_deletion_that_has_begun_ends() {
    use crate::operations::contexts::HostCopies;
    let mut rig = Rig::new().await;
    ok(&rig
        .run(uris::TASK_VTA_WEBS_DIDS_CREATE_0_1, create_payload())
        .await);
    asked_by_an_entry(&mut rig).await;
    rig.host.withdraws = true;
    let deleted = rig
        .delete_context(true, HostCopies::RequireRemoved)
        .await
        .expect("deleted");
    assert!(deleted.daemon_cleanup_errors.is_empty(), "{deleted:?}");
    assert_eq!(rig.host.deleted.lock().unwrap().len(), 1);
    let left = crate::contexts::get_context(&rig.state.contexts_ks, CTX).await;
    assert!(left.unwrap().is_none());
}
