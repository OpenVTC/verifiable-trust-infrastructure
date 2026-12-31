//! Access withdrawn while a request is under way counts (VTI-ACL-001), where
//! the request does not come over HTTPS (for that, `tests/it/access_withdrawn_*`)
//! and where the wait is inside the handler.

use std::sync::Arc;

use serde_json::{Value, json};
use vti_common::acl::{
    AclEntry, Capability, DeviceBinding, Role, delete_acl_entry, get_acl_entry, store_acl_entry,
};

use super::*;
use crate::auth::standing::{ClaimsSource, with_dispatch};
use crate::test_support::{
    ResolutionHold, TestAppContext, TestAppOptions, build_test_app_holding, did_for_seed,
    sign_with_vm,
};

const HOSTED: &str = "did:web:hosted.example";
/// Another DID that resolves, not in the cache either.
const ELSEWHERE: &str = "did:web:elsewhere.example";
const KEY: u8 = 0x51;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Nothing,
    Revoked,
    Expired,
    DeviceDisabled,
    Reader,
    /// The rest of what the entry says.
    Capabilities,
    NamedKeys,
    Sooner,
}

const CHANGES: [Change; 5] = [
    Change::Nothing,
    Change::Revoked,
    Change::Expired,
    Change::DeviceDisabled,
    Change::Reader,
];

/// Those a step that waited is held to besides, its claims being the same.
const WITHIN_THE_ENTRY: [Change; 3] = [Change::Capabilities, Change::NamedKeys, Change::Sooner];

fn all_changes() -> impl Iterator<Item = Change> {
    CHANGES.into_iter().chain(WITHIN_THE_ENTRY)
}

async fn apply(ctx: &TestAppContext, change: Change) {
    apply_to(ctx, HOSTED, change).await;
}

async fn apply_to(ctx: &TestAppContext, did: &str, change: Change) {
    change_entry(&ctx.acl_ks, did, change).await;
}

async fn change_entry(acl_ks: &vti_common::store::KeyspaceHandle, did: &str, change: Change) {
    let mut entry = get_acl_entry(acl_ks, did).await.unwrap().unwrap();
    match change {
        Change::Nothing => return,
        Change::Revoked => {
            delete_acl_entry(acl_ks, did).await.unwrap();
            return;
        }
        Change::Expired => entry.expires_at = Some(1),
        Change::Capabilities => entry.capabilities = vec![Capability::VaultRead],
        Change::NamedKeys => entry.allowed_keys = Some(["another".to_string()].into()),
        Change::Sooner => entry.expires_at = Some(vti_common::auth::session::now_epoch() + 600),
        Change::Reader => entry.role = Role::Reader,
        Change::DeviceDisabled => {
            let device: DeviceBinding = serde_json::from_value(json!({
                "deviceId": "dev-1", "displayName": "laptop",
                "registeredAt": "2026-01-01T00:00:00Z",
                "disabledAt": "2026-01-02T00:00:00Z",
            }))
            .unwrap();
            entry.device = Some(device);
        }
    }
    store_acl_entry(acl_ks, &entry).await.unwrap();
}

/// An unrestricted administrator with a did:web of its own, not in the cache,
/// whose resolution `hold` controls.
async fn world(hold: Arc<ResolutionHold>) -> TestAppContext {
    let mb = did_for_seed(KEY)
        .0
        .strip_prefix("did:key:")
        .unwrap()
        .to_string();
    let vm = format!("{HOSTED}#k");
    let document = json!({
        "@context": ["https://www.w3.org/ns/did/v1"], "id": HOSTED,
        "verificationMethod": [{ "id": vm, "type": "Multikey",
            "controller": HOSTED, "publicKeyMultibase": mb }],
        "authentication": [vm], "assertionMethod": [vm],
        "service": [{ "id": format!("{HOSTED}#host"), "type": "WebVHHosting",
            "serviceEndpoint": "https://hosted.example" }],
    });
    let (_, ctx) = build_test_app_holding(
        TestAppOptions {
            provisionable_vta: true,
            preseed_did_docs: vec![
                (HOSTED.into(), document),
                (
                    ELSEWHERE.into(),
                    json!({ "@context": ["https://www.w3.org/ns/did/v1"], "id": ELSEWHERE }),
                ),
            ],
            ..Default::default()
        },
        hold,
    )
    .await;
    store_acl_entry(&ctx.acl_ks, &AclEntry::new(HOSTED, Role::Admin, "test"))
        .await
        .unwrap();
    let resolver = ctx.state.did_resolver.as_ref().unwrap();
    resolver.remove(HOSTED).await;
    resolver.remove(ELSEWHERE).await;
    ctx
}

async fn document(ctx: &TestAppContext, uri: &str, payload: Value) -> TrustTask<Value> {
    let vta = ctx.config.read().await.vta_did.clone().unwrap();
    let mut doc = serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()), "type": uri,
        "issuer": HOSTED, "recipient": vta,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(), "payload": payload,
    }))
    .unwrap();
    sign_with_vm(KEY, &format!("{HOSTED}#k"), "authentication", &mut doc);
    doc
}

/// DIDComm and TSP hand the sender they proved to the same function.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_is_decided_by_the_entry_as_it_stands_once_its_signer_is_looked_up() {
    for binding in ["didcomm", "tsp"] {
        for change in CHANGES {
            let hold = ResolutionHold::new(HOSTED);
            let ctx = Arc::new(world(hold.clone()).await);
            let new = did_for_seed(0x75).0;
            let grant = json!({ "entry": {
                "subject": new, "role": "admin", "purposes": { "scope": "any" },
                "act": { "scope": "all" }, "keys": { "scope": "all" },
                "capabilities": { "scope": "ceiling" },
            } });
            let doc = document(&ctx, vta_sdk::trust_tasks::TASK_ACL_GRANT_0_3, grant).await;
            let body = serde_json::to_vec(&doc).unwrap();
            // On a task of its own: a held resolution blocks the one it runs on.
            let request = tokio::spawn({
                let ctx = ctx.clone();
                async move {
                    transport::with_binding(
                        binding,
                        accept_from_proven_sender(
                            &ctx.state,
                            HOSTED,
                            &body,
                            transport::TransportConfidentiality::EndToEnd,
                        ),
                    )
                    .await
                }
            });
            hold.reached().await;
            apply(&ctx, change).await;
            hold.release();
            let outcome = request.await.unwrap();

            let text = String::from_utf8_lossy(&outcome.body).to_string();
            let granted = get_acl_entry(&ctx.acl_ks, &new).await.unwrap().is_some();
            assert_eq!(
                granted,
                change == Change::Nothing,
                "{binding} {change:?}: {text}"
            );
            if change != Change::Nothing {
                assert!(
                    text.contains("permissionDenied"),
                    "{binding} {change:?}: {text}"
                );
            }
        }
    }
}

/// The answer to a held key change looks its signer up inside the handler.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_to_a_held_change_needs_access_once_its_signer_is_looked_up() {
    for change in all_changes() {
        let hold = ResolutionHold::new(HOSTED);
        let ctx = Arc::new(world(hold.clone()).await);
        let auth =
            crate::messaging::auth::auth_from_did(HOSTED, &ctx.acl_ks, &ctx.state.sessions_ks)
                .await
                .unwrap();
        let answer = json!({
            "changeId": "none", "did": HOSTED, "phase": "loaded",
            "bundleDigest": "0".repeat(64),
            "proofs": [{ "keyId": format!("{HOSTED}#k"), "signature": "z1111111" }],
        });
        let uri = vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_ADOPTED_0_2;
        let doc = document(&ctx, uri, answer).await;
        let request = tokio::spawn({
            let ctx = ctx.clone();
            async move {
                with_dispatch(
                    &ctx.state,
                    ClaimsSource::Sender,
                    &auth,
                    Vec::new(),
                    held_changes::handle_adopted(&ctx.state, &auth, doc),
                )
                .await
            }
        });
        hold.reached().await;
        apply(&ctx, change).await;
        hold.release();
        let text = String::from_utf8_lossy(&request.await.unwrap().body).to_string();
        // With its access as it was, the answer is refused for what it says.
        assert_eq!(
            text.contains("permissionDenied"),
            change != Change::Nothing,
            "{change:?}: {text}"
        );
        assert!(!text.contains("malformedRequest"), "{change:?}: {text}");
    }
}

/// What a handler does once it has looked another party up.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Step {
    Send,
    SendAs,
    #[cfg(feature = "webvh")]
    Register,
}

async fn take(step: Step, state: &AppState, auth: &AuthClaims) -> Result<(), AppError> {
    let resolver = state.did_resolver.as_ref().unwrap();
    let request = json!({ "id": "urn:uuid:1", "issuer": auth.did, "recipient": HOSTED });
    match step {
        Step::Send => crate::operations::outbound::Outbound::from_app_state(state, resolver, auth)
            .send(
                HOSTED,
                request,
                crate::operations::outbound::ReplyTrust::SignedByRecipient,
            )
            .await
            .map(|_| ()),
        Step::SendAs => {
            crate::operations::send_as::send_as(state, auth, "none", &auth.did, HOSTED, &request)
                .await
                .map(|_| ())
        }
        #[cfg(feature = "webvh")]
        Step::Register => crate::operations::did_webvh::register_webvh_server(
            &state.webvh_ks,
            auth,
            "host",
            Some(HOSTED),
            None,
            Some(resolver),
            "test",
        )
        .await
        .map(|_| ()),
    }
}

/// The caller is asked about again once the other party is looked up, before
/// anything is sent to it or stored about it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_step_that_waited_for_another_party_needs_access_afterwards() {
    let steps = [
        Step::Send,
        Step::SendAs,
        #[cfg(feature = "webvh")]
        Step::Register,
    ];
    for step in steps {
        for change in all_changes() {
            let hold = ResolutionHold::new(HOSTED);
            let ctx = Arc::new(world(hold.clone()).await);
            let caller = did_for_seed(0x76).0;
            store_acl_entry(&ctx.acl_ks, &AclEntry::new(&caller, Role::Admin, "test"))
                .await
                .unwrap();
            let auth =
                crate::messaging::auth::auth_from_did(&caller, &ctx.acl_ks, &ctx.state.sessions_ks)
                    .await
                    .unwrap();
            let request = tokio::spawn({
                let ctx = ctx.clone();
                async move {
                    let step = take(step, &ctx.state, &auth);
                    with_dispatch(&ctx.state, ClaimsSource::Sender, &auth, Vec::new(), step).await
                }
            });
            hold.reached().await;
            apply_to(&ctx, &caller, change).await;
            hold.release();
            let done = request.await.unwrap();

            // With its access as it was, a send goes on to choose a transport,
            // and this party offers none.
            assert_eq!(
                matches!(done, Err(AppError::Forbidden(_))),
                change != Change::Nothing,
                "{step:?} {change:?}: {done:?}"
            );
            #[cfg(feature = "webvh")]
            if step == Step::Register {
                let held = crate::webvh_store::get_server(&ctx.state.webvh_ks, "host")
                    .await
                    .unwrap();
                assert_eq!(held.is_some(), change == Change::Nothing, "{change:?}");
            }
        }
    }
}

/// A host registered under an id while another was being looked up for that id stays.
#[cfg(feature = "webvh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_host_registered_meanwhile_is_kept() {
    let hold = ResolutionHold::new(HOSTED);
    let ctx = Arc::new(world(hold.clone()).await);
    let caller = did_for_seed(0x76).0;
    store_acl_entry(&ctx.acl_ks, &AclEntry::new(&caller, Role::Admin, "test"))
        .await
        .unwrap();
    let auth = crate::messaging::auth::auth_from_did(&caller, &ctx.acl_ks, &ctx.state.sessions_ks)
        .await
        .unwrap();
    let request = tokio::spawn({
        let ctx = ctx.clone();
        async move {
            let step = take(Step::Register, &ctx.state, &auth);
            with_dispatch(&ctx.state, ClaimsSource::Sender, &auth, Vec::new(), step).await
        }
    });
    hold.reached().await;
    crate::test_support::seed_webvh_server(&ctx.state.webvh_ks, "host", ELSEWHERE).await;
    hold.release();
    let done = request.await.unwrap();
    assert!(matches!(done, Err(AppError::Conflict(_))), "{done:?}");
    let held = crate::webvh_store::get_server(&ctx.state.webvh_ks, "host").await;
    assert_eq!(held.unwrap().unwrap().did, ELSEWHERE);
}

/// A DID is created only while its caller is known to stand: on a task that was
/// not given its handler's dispatch, nothing is recorded.
#[cfg(feature = "webvh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_did_is_created_only_within_its_callers_dispatch() {
    use crate::operations::did_webvh::{CreateDidWebvhDeps, create_did_webvh};
    let ctx = world(ResolutionHold::new("did:web:other.example")).await;
    let state = &ctx.state;
    crate::contexts::create_context(&state.contexts_ks, "made", "made")
        .await
        .unwrap();
    let auth = crate::messaging::auth::auth_from_did(HOSTED, &ctx.acl_ks, &state.sessions_ks)
        .await
        .unwrap();
    let config = state.config.read().await.clone();
    let deps =
        CreateDidWebvhDeps::from_app_state(state, &config, state.did_resolver.as_ref().unwrap());
    let params = || {
        serde_json::from_value::<vta_sdk::protocols::did_management::create::CreateDidWebvhBody>(
            json!({ "contextId": "made", "url": "https://made.example" }),
        )
        .unwrap()
        .into()
    };
    let count = async || {
        crate::webvh_store::list_dids(&state.webvh_ks)
            .await
            .unwrap()
            .len()
    };
    let before = count().await;

    let refused = create_did_webvh(&deps, &auth, params(), "test").await;
    assert!(matches!(refused, Err(AppError::Internal(_))), "{refused:?}");
    assert_eq!(count().await, before);

    let create = create_did_webvh(&deps, &auth, params(), "test");
    with_dispatch(state, ClaimsSource::Sender, &auth, Vec::new(), create)
        .await
        .unwrap();
    assert_eq!(count().await, before + 1);
}

/// A DID is registered with a host, and so published there, only for a caller who
/// still has access once the host is looked up.
#[cfg(feature = "webvh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_did_is_registered_with_a_host_only_for_a_caller_who_still_stands() {
    use crate::operations::did_webvh as ops;
    for change in all_changes() {
        let hold = ResolutionHold::new(HOSTED);
        let ctx = Arc::new(world(hold.clone()).await);
        let state = &ctx.state;
        crate::contexts::create_context(&state.contexts_ks, "made", "made")
            .await
            .unwrap();
        let caller = did_for_seed(0x76).0;
        store_acl_entry(&ctx.acl_ks, &AclEntry::new(&caller, Role::Admin, "test"))
            .await
            .unwrap();
        let auth = crate::messaging::auth::auth_from_did(&caller, &ctx.acl_ks, &state.sessions_ks)
            .await
            .unwrap();
        let config = state.config.read().await.clone();
        let resolver = state.did_resolver.as_ref().unwrap();
        let deps = ops::CreateDidWebvhDeps::from_app_state(state, &config, resolver);
        let made: vta_sdk::protocols::did_management::create::CreateDidWebvhBody =
            serde_json::from_value(json!({ "contextId": "made", "url": "https://made.example" }))
                .unwrap();
        let create = ops::create_did_webvh(&deps, &auth, made.into(), "test");
        let did = with_dispatch(state, ClaimsSource::Sender, &auth, Vec::new(), create)
            .await
            .unwrap()
            .did;
        crate::test_support::seed_webvh_server(&state.webvh_ks, "host", HOSTED).await;

        let request = tokio::spawn({
            let (ctx, auth, did) = (ctx.clone(), auth.clone(), did.clone());
            async move {
                let state = &ctx.state;
                let deps =
                    ops::WebvhDeps::from_app_state(state, state.did_resolver.as_ref().unwrap());
                let params = ops::RegisterDidWithServerParams {
                    did,
                    server_id: "host".into(),
                    force: false,
                    domain: None,
                    admission: None,
                    referral: None,
                };
                let vta = state.config.read().await.vta_did.clone();
                let ask =
                    ops::register_did_with_server(&deps, &auth, params, vta.as_deref(), "test");
                with_dispatch(state, ClaimsSource::Sender, &auth, Vec::new(), ask).await
            }
        });
        hold.reached().await;
        apply_to(&ctx, &caller, change).await;
        hold.release();
        // With its access as it was, the host is asked, and does not answer.
        let done = request.await.unwrap();
        assert_eq!(
            matches!(
                done,
                Err(ops::RegisterDidWithServerError::Publish(
                    AppError::Forbidden(_)
                ))
            ),
            change != Change::Nothing,
            "{change:?}: {done:?}"
        );
    }
}

/// A step run to its end is answered by what was asked before it, for the DIDs it
/// was asked for and no other, and nothing outside it is.
#[tokio::test]
async fn a_step_run_to_its_end_covers_the_dids_it_was_asked_for() {
    use crate::auth::standing::{to_its_end, under_way};
    let covered = || ["did:web:a", "did:web:b"].map(under_way);
    let inside = to_its_end(vec!["did:web:a".into()], async { covered() }).await;
    assert_eq!(inside, [true, false]);
    assert_eq!(covered(), [false; 2]);
}

/// A context, and the DIDs in it, are deleted only for a caller whose access is as
/// it was once the hosts of its DIDs are looked up.
#[cfg(feature = "webvh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_context_is_deleted_only_for_a_caller_who_still_stands() {
    use crate::operations::did_webvh as ops;
    // `None`: a DID of the context is given an entry that the caller could not write.
    for change in all_changes().map(Some).chain([None]) {
        let hold = ResolutionHold::new(HOSTED);
        let ctx = Arc::new(world(hold.clone()).await);
        let state = &ctx.state;
        crate::contexts::create_context(&state.contexts_ks, "made", "made")
            .await
            .unwrap();
        let caller = did_for_seed(0x76).0;
        store_acl_entry(
            &ctx.acl_ks,
            &AclEntry::new(&caller, Role::Admin, "test").with_contexts(vec!["made".into()]),
        )
        .await
        .unwrap();
        let auth = crate::messaging::auth::auth_from_did(&caller, &ctx.acl_ks, &state.sessions_ks)
            .await
            .unwrap();
        let config = state.config.read().await.clone();
        let resolver = state.did_resolver.as_ref().unwrap();
        let deps = ops::CreateDidWebvhDeps::from_app_state(state, &config, resolver);
        let made: vta_sdk::protocols::did_management::create::CreateDidWebvhBody =
            serde_json::from_value(json!({ "contextId": "made", "url": "https://made.example" }))
                .unwrap();
        let create = ops::create_did_webvh(&deps, &auth, made.into(), "test");
        let did = with_dispatch(state, ClaimsSource::Sender, &auth, Vec::new(), create)
            .await
            .unwrap()
            .did;
        crate::test_support::seed_webvh_server(&state.webvh_ks, "host", HOSTED).await;
        let mut record = crate::webvh_store::get_did(&state.webvh_ks, &did)
            .await
            .unwrap()
            .unwrap();
        record.server_id = "host".into();
        crate::webvh_store::store_did(&state.webvh_ks, &record)
            .await
            .unwrap();

        let doc: TrustTask<Value> = serde_json::from_value(json!({
            "id": "urn:uuid:7c0e9a44-2b1d-4f6e-9a35-1d2c3b4a5e61",
            "type": vta_sdk::trust_tasks::TASK_CONTEXTS_DELETE_1_2,
            "issuer": caller, "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
            "payload": { "id": "made", "force": true, "abandonHostCopies": true },
        }))
        .unwrap();
        let request = tokio::spawn({
            let (ctx, auth) = (ctx.clone(), auth.clone());
            async move {
                let delete = contexts::handle_delete(&ctx.state, &auth, doc);
                with_dispatch(&ctx.state, ClaimsSource::Sender, &auth, Vec::new(), delete).await
            }
        });
        hold.reached().await;
        match change {
            Some(change) => apply_to(&ctx, &caller, change).await,
            None => store_acl_entry(&ctx.acl_ks, &AclEntry::new(&did, Role::Admin, "test"))
                .await
                .unwrap(),
        }
        hold.release();
        let out = request.await.unwrap();
        let text = String::from_utf8_lossy(&out.body).to_string();
        let left = crate::contexts::get_context(&state.contexts_ks, "made")
            .await
            .unwrap();
        assert_eq!(
            left.is_some(),
            change != Some(Change::Nothing),
            "{change:?}: {text}"
        );
    }
}

/// An unclaimed caller deletes a context in which only it acts, and not one in which
/// another entry acts once the hosts of its DIDs are looked up (VTI-ACL-053).
#[cfg(feature = "webvh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unclaimed_caller_deletes_no_context_in_which_another_acts_by_then() {
    for joined in [false, true] {
        let hold = ResolutionHold::new(HOSTED);
        let ctx = Arc::new(world(hold.clone()).await);
        let state = &ctx.state;
        let did = context_with_a_hosted_did(state).await;
        let caller = did_for_seed(0x76).0;
        let until = vti_common::auth::session::now_epoch() + 600;
        let entry = AclEntry::new(&caller, Role::Admin, "test")
            .with_contexts(vec!["made".into()])
            .with_claim_by(Some(until));
        store_acl_entry(&ctx.acl_ks, &entry).await.unwrap();
        let auth = crate::messaging::auth::auth_from_did(&caller, &ctx.acl_ks, &state.sessions_ks)
            .await
            .unwrap();
        let doc = deletion_of_made(&caller);
        let request = tokio::spawn({
            let ctx = ctx.clone();
            async move {
                let delete = contexts::handle_delete(&ctx.state, &auth, doc);
                with_dispatch(&ctx.state, ClaimsSource::Sender, &auth, Vec::new(), delete).await
            }
        });
        hold.reached().await;
        if joined {
            let other = AclEntry::new(did_for_seed(0x77).0, Role::Reader, "test")
                .with_contexts(vec!["made".into()]);
            store_acl_entry(&ctx.acl_ks, &other).await.unwrap();
        }
        hold.release();
        let text = String::from_utf8_lossy(&request.await.unwrap().body).to_string();
        let left = crate::contexts::get_context(&state.contexts_ks, "made").await;
        assert_eq!(left.unwrap().is_some(), joined, "{did}: {text}");
    }
}

/// The context `made`, with a DID that the host `HOSTED` serves.
#[cfg(feature = "webvh")]
async fn context_with_a_hosted_did(state: &AppState) -> String {
    use crate::operations::did_webvh as ops;
    crate::contexts::create_context(&state.contexts_ks, "made", "made")
        .await
        .unwrap();
    let config = state.config.read().await.clone();
    let resolver = state.did_resolver.as_ref().unwrap();
    let deps = ops::CreateDidWebvhDeps::from_app_state(state, &config, resolver);
    let made: vta_sdk::protocols::did_management::create::CreateDidWebvhBody =
        serde_json::from_value(json!({ "contextId": "made", "url": "https://made.example" }))
            .unwrap();
    let node = crate::test_support::super_admin_claims();
    let did = ops::create_did_webvh(&deps, &node, made.into(), "test")
        .await
        .unwrap()
        .did;
    crate::test_support::seed_webvh_server(&state.webvh_ks, "host", HOSTED).await;
    let mut record = crate::webvh_store::get_did(&state.webvh_ks, &did)
        .await
        .unwrap()
        .unwrap();
    record.server_id = "host".into();
    crate::webvh_store::store_did(&state.webvh_ks, &record)
        .await
        .unwrap();
    did
}

#[cfg(feature = "webvh")]
fn deletion_of_made(caller: &str) -> TrustTask<Value> {
    serde_json::from_value(json!({
        "id": "urn:uuid:7c0e9a44-2b1d-4f6e-9a35-1d2c3b4a5e61",
        "type": vta_sdk::trust_tasks::TASK_CONTEXTS_DELETE_1_2,
        "issuer": caller, "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "payload": { "id": "made", "force": true, "abandonHostCopies": true },
    }))
    .unwrap()
}

/// A status list whose host does not answer, and whose look-up changes the entry
/// of the caller meanwhile.
struct ChangesTheCaller {
    acl_ks: vti_common::store::KeyspaceHandle,
    caller: String,
    change: Change,
}

#[async_trait::async_trait]
impl crate::vault::status::StatusListResolver for ChangesTheCaller {
    async fn resolve(
        &self,
        _url: &str,
        _issuer: Option<&str>,
    ) -> Result<crate::vault::status::ResolvedStatusList, AppError> {
        change_entry(&self.acl_ks, &self.caller, self.change).await;
        Err(AppError::Internal("the list's host does not answer".into()))
    }
}

/// A presentation, one that was approved or one asked for by the credential's
/// name, is given only if its caller still has access once the credential's status
/// list was asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_presentation_is_given_only_for_a_caller_who_still_stands() {
    use crate::operations::credential_exchange as cx;
    const VERIFIER: &str = "did:web:verifier.example";
    let asks = [false, true].into_iter();
    for (named, change) in asks.flat_map(|n| all_changes().map(move |c| (n, c))) {
        let mut ctx = world(ResolutionHold::new("did:web:none.example")).await;
        let caller = did_for_seed(0x76).0;
        store_acl_entry(&ctx.acl_ks, &AclEntry::new(&caller, Role::Admin, "test"))
            .await
            .unwrap();
        ctx.state.status_list_resolver = Some(Arc::new(ChangesTheCaller {
            acl_ks: ctx.acl_ks.clone(),
            caller: caller.clone(),
            change,
        }));
        let state = &ctx.state;
        let holder = crate::test_support::seed_holder_key(state, "m/44'/0'/7'/0'/1'", None).await;
        let key = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let issuer =
            affinidi_crypto::did_key::ed25519_pub_to_did_key(key.verifying_key().as_bytes());
        let vct = "https://openvtc.org/credentials/MembershipCredential";
        let compact = crate::vault::mint::mint_sd_jwt_vc(
            &crate::vault::mint::MintRequest {
                vct,
                issuer_did: &issuer,
                subject_did: &holder,
                claims: &json!({ "givenName": "Alice", "credentialStatus": {
                    "type": "BitstringStatusListEntry", "statusPurpose": "revocation",
                    "statusListIndex": "3",
                    "statusListCredential": "https://issuer.example/status/1" } }),
                disclosable: &["givenName"],
                iat: 1_700_000_000,
                exp: Some(1_900_000_000),
            },
            &IssuerKey(key, format!("{issuer}#key-0")),
        )
        .unwrap();
        let issue =
            serde_json::from_value(json!({ "credential_response": { "credential": compact } }))
                .unwrap();
        let held =
            cx::receive_issued_credential(&state.vault_ks, &issue, None, None, crate::clock::now())
                .await
                .unwrap();
        if named {
            let auth =
                crate::messaging::auth::auth_from_did(&caller, &ctx.acl_ks, &state.sessions_ks)
                    .await
                    .unwrap();
            let names = ["givenName", "credentialStatus"].map(String::from);
            let deps = cx::PresentDeps::of(state);
            let present = cx::present_to_audience(
                &deps,
                &auth,
                &held.id,
                VERIFIER,
                "n-1",
                &names,
                None,
                crate::clock::now(),
            );
            let done = with_dispatch(state, ClaimsSource::Sender, &auth, Vec::new(), present).await;
            assert_eq!(
                done.is_ok(),
                change == Change::Nothing,
                "{change:?}: {done:?}"
            );
            continue;
        }
        let query: vta_sdk::protocols::credential_exchange::QueryBody =
            serde_json::from_value(json!({
                "dcql_query": { "credentials": [{ "id": "membership", "format": "dc+sd-jwt",
                    "meta": { "vct_values": [vct] }, "claims": [{ "path": ["givenName"] }] }] },
                "nonce": "n-1", "purpose": "join" }))
            .unwrap();
        let own = crate::operations::internal_authority::claims_everywhere("internal:test");
        let shown = cx::present_query(
            &state.vault_ks,
            &state.keys_ks,
            &state.contexts_ks,
            &state.key_engine,
            &state.audit_sink,
            &own,
            &query,
            VERIFIER,
            &cx::ConsentPolicy::default(),
            None,
            crate::clock::now(),
        )
        .await
        .unwrap();
        let cx::PresentOutcome::ConsentRequired { requested, .. } = shown else {
            panic!("it asks for consent");
        };
        let waiting = cx::defer_presentation(
            &state.vault_ks,
            "thread-1",
            VERIFIER,
            requested,
            &query,
            crate::clock::now(),
        )
        .await
        .unwrap();
        let vta = ctx.config.read().await.vta_did.clone().unwrap();
        let mut doc = serde_json::from_value(json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": vta_sdk::protocols::credential_exchange::PENDING_APPROVE,
            "issuer": caller, "recipient": vta,
            "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(), "payload": { "id": waiting.id },
        }))
        .unwrap();
        crate::test_support::sign_as_for(0x76, "authentication", &mut doc);
        let bytes = serde_json::to_vec(&doc).unwrap();
        let out = transport::with_binding(
            "didcomm",
            accept_from_proven_sender(
                state,
                &caller,
                &bytes,
                transport::TransportConfidentiality::EndToEnd,
            ),
        )
        .await;
        let text = String::from_utf8_lossy(&out.body).to_string();
        assert_eq!(
            text.contains("vp_token"),
            change == Change::Nothing,
            "{change:?}: {text}"
        );
        if change != Change::Nothing {
            assert!(text.contains("permissionDenied"), "{change:?}: {text}");
            // It still waits, for somebody who may approve it.
            let left = cx::pending::get(&state.vault_ks, &waiting.id)
                .await
                .unwrap();
            assert_eq!(left.unwrap().status, cx::pending::PendingStatus::Pending);
        }
    }
}

struct IssuerKey(ed25519_dalek::SigningKey, String);

impl affinidi_sd_jwt::signer::JwtSigner for IssuerKey {
    fn algorithm(&self) -> &str {
        "EdDSA"
    }
    fn key_id(&self) -> Option<&str> {
        Some(&self.1)
    }
    fn sign_jwt(
        &self,
        header: &Value,
        payload: &Value,
    ) -> Result<String, affinidi_sd_jwt::error::SdJwtError> {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
        use ed25519_dalek::Signer;
        let input = format!(
            "{}.{}",
            B64.encode(header.to_string()),
            B64.encode(payload.to_string())
        );
        let signature = B64.encode(self.0.sign(input.as_bytes()).to_bytes());
        Ok(format!("{input}.{signature}"))
    }
}

/// What a task that only reads answers is handed to a caller whose access is as it was
/// once the answer is there. The one question for every such task is the dispatcher's:
/// this handler asks none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reading_is_answered_only_to_a_caller_who_still_stands() {
    for change in all_changes() {
        let hold = ResolutionHold::new(ELSEWHERE);
        let ctx = Arc::new(world(hold.clone()).await);
        let uri = vta_sdk::trust_tasks::TASK_VTA_DIDS_RESOLVE_0_2;
        let doc = document(&ctx, uri, json!({ "did": ELSEWHERE })).await;
        let body = serde_json::to_vec(&doc).unwrap();
        let request = tokio::spawn({
            let ctx = ctx.clone();
            async move {
                let sealed = transport::TransportConfidentiality::EndToEnd;
                transport::with_binding(
                    "didcomm",
                    accept_from_proven_sender(&ctx.state, HOSTED, &body, sealed),
                )
                .await
            }
        });
        hold.reached().await;
        apply(&ctx, change).await;
        hold.release();
        let out: Value = serde_json::from_slice(&request.await.unwrap().body).unwrap();
        let expected = change == Change::Nothing;
        assert_eq!(
            out["type"].as_str().unwrap().ends_with("#response"),
            expected,
            "{change:?}: {out}"
        );
        assert_eq!(
            out["payload"]["code"] == "permissionDenied",
            !expected,
            "{change:?}: {out}"
        );
    }
}

/// A task that acts and is stopped because its caller's access changed says so, and
/// what its handler reported with it. One that was not stopped by that, or that did
/// what it was asked, is answered as its handler has it.
/// A task that only reads hands nothing to a caller that no longer stands.
#[tokio::test]
async fn a_task_stopped_by_changed_access_says_so_and_keeps_its_report() {
    use trust_tasks_rs::{StandardCode, TrustTaskCode};
    let acts = vta_sdk::trust_tasks::TASK_CONTEXTS_DELETE_1_2;
    let reads = vta_sdk::trust_tasks::TASK_VTA_DIDS_LIST_0_1;
    for (task, asked, fails) in [
        (acts, true, true),
        (acts, true, false),
        (acts, false, true),
        (reads, false, false),
        (reads, false, true),
    ] {
        let ctx = world(ResolutionHold::new("did:web:none.example")).await;
        let state = &ctx.state;
        let auth = crate::messaging::auth::auth_from_did(HOSTED, &ctx.acl_ks, &state.sessions_ks)
            .await
            .unwrap();
        let doc = document(&ctx, task, json!({})).await;
        let run = async {
            apply(&ctx, Change::Revoked).await;
            if asked {
                crate::auth::standing::recheck(&auth).await.unwrap_err();
            }
            let outcome = if fails {
                helpers::reject_with_code(
                    &doc,
                    TrustTaskCode::Standard(StandardCode::TaskFailed),
                    "the host did not answer",
                    Some(json!({ "sent": true })),
                )
            } else {
                helpers::success_response(&doc, json!({ "done": true }))
            };
            answer_for(&auth, &doc, task, outcome).await
        };
        let out = with_dispatch(state, ClaimsSource::Sender, &auth, Vec::new(), run).await;
        let out: Value = serde_json::from_slice(&out.body).unwrap();
        let p = &out["payload"];
        if task == reads {
            assert_eq!(p["code"], "permissionDenied", "{out}");
            continue;
        }
        if !fails {
            assert_eq!(p["done"], true, "{out}");
            continue;
        }
        assert_eq!(p["code"] == "permissionDenied", asked, "{out}");
        let says = p["message"].as_str().unwrap();
        assert!(says.contains("the host did not answer"), "{out}");
        assert_eq!(p["details"]["sent"], true, "{out}");
    }
}

/// A context is deleted with the DIDs whose hosts were looked up, and no other: one that
/// came or left meanwhile refuses the deletion, and nothing goes.
#[cfg(feature = "webvh")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_context_whose_dids_changed_meanwhile_is_not_deleted() {
    let cases = [
        "",
        "did",
        "sub-context",
        #[cfg(feature = "webs")]
        "did:webs",
    ];
    for changes in cases {
        let hold = ResolutionHold::new(HOSTED);
        let ctx = Arc::new(world(hold.clone()).await);
        let state = &ctx.state;
        let did = context_with_a_hosted_did(state).await;
        let caller = did_for_seed(0x76).0;
        store_acl_entry(&ctx.acl_ks, &AclEntry::new(&caller, Role::Admin, "test"))
            .await
            .unwrap();
        let auth = crate::messaging::auth::auth_from_did(&caller, &ctx.acl_ks, &state.sessions_ks)
            .await
            .unwrap();
        let doc = deletion_of_made(&caller);
        let request = tokio::spawn({
            let ctx = ctx.clone();
            async move {
                let delete = contexts::handle_delete(&ctx.state, &auth, doc);
                with_dispatch(&ctx.state, ClaimsSource::Sender, &auth, Vec::new(), delete).await
            }
        });
        hold.reached().await;
        match changes {
            "did" => {
                let held = crate::webvh_store::get_did(&state.webvh_ks, &did).await;
                let mut record = held.unwrap().unwrap();
                record.did = format!("{did}:another");
                crate::webvh_store::store_did(&state.webvh_ks, &record)
                    .await
                    .unwrap();
            }
            #[cfg(feature = "webs")]
            "did:webs" => {
                let (_, mut record) = crate::self_keys::tests::key_role_webs_record();
                record.context_id = "made".into();
                crate::webs_store::put(&state.webs_ks, &record)
                    .await
                    .unwrap();
            }
            "sub-context" => {
                crate::operations::contexts::create_context(
                    &state.contexts_ks,
                    &ctx.acl_ks,
                    &crate::test_support::super_admin_claims(),
                    "sub",
                    "sub".into(),
                    None,
                    Some("made".into()),
                    "test",
                )
                .await
                .unwrap();
            }
            _ => {}
        }
        hold.release();
        let text = String::from_utf8_lossy(&request.await.unwrap().body).to_string();
        let left = crate::contexts::get_context(&state.contexts_ks, "made").await;
        assert_eq!(
            left.unwrap().is_some(),
            !changes.is_empty(),
            "{changes}: {text}"
        );
        let left = crate::webvh_store::get_did(&state.webvh_ks, &did).await;
        assert_eq!(
            left.unwrap().is_some(),
            !changes.is_empty(),
            "{changes}: {text}"
        );
    }
}

/// The context `made`, and a persona in it.
async fn context_with_a_persona(state: &AppState) -> String {
    crate::contexts::create_context(&state.contexts_ks, "made", "made")
        .await
        .unwrap();
    crate::operations::persona::test_fixture::did_key_persona(
        &state.keys_ks,
        &state.internal_ks,
        &state.contexts_ks,
        &state.acl_ks,
        &state.key_engine,
        &state.audit_sink,
        "made",
        "the-persona",
    )
    .await
    .did
}

/// A principal's answer to a request for free times is recorded, and stops the agent, only
/// for a caller whose access is as it was once the request's host is looked up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_with_free_times_is_kept_only_for_a_caller_who_still_stands() {
    use crate::operations::findtime as ftop;
    use crate::operations::notifications::{HeldRecord, HeldState};
    const REQUEST: &str = "ftr_AskedMeanwhile0000001";
    for change in all_changes() {
        let hold = ResolutionHold::new(HOSTED);
        let ctx = Arc::new(world(hold.clone()).await);
        let state = &ctx.state;
        let persona = context_with_a_persona(state).await;
        let caller = did_for_seed(0x76).0;
        store_acl_entry(&ctx.acl_ks, &AclEntry::new(&caller, Role::Admin, "test"))
            .await
            .unwrap();
        let auth = crate::messaging::auth::auth_from_did(&caller, &ctx.acl_ks, &state.sessions_ks)
            .await
            .unwrap();
        let held = HeldRecord {
            record_id: "rec_asked".into(),
            context_id: "made".into(),
            addressee: persona,
            originator: HOSTED.into(),
            relayed_by: Vec::new(),
            delivered_by: HOSTED.into(),
            notification: json!({ "subject": { "heldBy": HOSTED, "id": REQUEST } }),
            revision: 1,
            kind: "findTime".into(),
            held_by: HOSTED.into(),
            withdrawn: false,
            valid_until: None,
            state: HeldState::Active,
            received_at: crate::clock::now(),
            dismissed_at: None,
            lapsed_at: None,
            document: json!({}),
        };
        state
            .notifications_ks
            .insert("held:made\0rec_asked", &held)
            .await
            .unwrap();
        let recorded = async || {
            let kept = ["ftrun:made\0", "ftout:made\0"];
            let mut n = 0;
            for prefix in kept {
                n += state
                    .calendar_ks
                    .prefix_iter_raw(prefix)
                    .await
                    .unwrap()
                    .len();
            }
            n
        };
        let request = tokio::spawn({
            let ctx = ctx.clone();
            async move {
                let answers = json!([{ "slotId": "sat-am", "choice": "yes" }]);
                let answer = ftop::answer(
                    &ctx.state, &auth, "made", HOSTED, REQUEST, &answers, None, "key",
                );
                with_dispatch(&ctx.state, ClaimsSource::Sender, &auth, Vec::new(), answer)
                    .await
                    .map_err(|e| format!("{e:?}"))
            }
        });
        hold.reached().await;
        assert_eq!(recorded().await, 0);
        apply_to(&ctx, &caller, change).await;
        hold.release();
        // With its access as it was, the host is asked, and cannot be reached.
        let refused = request.await.unwrap().unwrap_err();
        let stands = change == Change::Nothing;
        assert_eq!(
            refused.contains("Forbidden"),
            !stands,
            "{change:?}: {refused}"
        );
        assert_eq!(recorded().await == 0, !stands, "{change:?}: {refused}");
        let by = &ftop::held(state, "made").await.unwrap()[0].answered_by;
        assert_eq!(by, if stands { "invitee" } else { "none" }, "{change:?}");
    }
}

/// What a caller asks of a community is signed by the agent, and sent only while the caller
/// itself has the access it had, once the community is looked up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_community_is_asked_only_for_a_caller_who_still_stands() {
    use crate::operations::agenda::{Asked, SEAT_RESERVE_TYPE, acting_as, ask_for};
    for change in all_changes() {
        let hold = ResolutionHold::new(HOSTED);
        let ctx = Arc::new(world(hold.clone()).await);
        let identifier = context_with_a_persona(&ctx.state).await;
        let caller = did_for_seed(0x76).0;
        store_acl_entry(&ctx.acl_ks, &AclEntry::new(&caller, Role::Admin, "test"))
            .await
            .unwrap();
        let auth =
            crate::messaging::auth::auth_from_did(&caller, &ctx.acl_ks, &ctx.state.sessions_ks)
                .await
                .unwrap();
        let request = tokio::spawn({
            let ctx = ctx.clone();
            async move {
                let member = crate::operations::calendar::Membership {
                    community: HOSTED.into(),
                    identifier,
                };
                let own = acting_as("made");
                let seat = json!({ "sessionId": "ses_AskedMeanwhile0000001" });
                let ask = ask_for(&ctx.state, &own, &auth, &member, SEAT_RESERVE_TYPE, seat);
                with_dispatch(&ctx.state, ClaimsSource::Sender, &auth, Vec::new(), ask).await
            }
        });
        hold.reached().await;
        apply_to(&ctx, &caller, change).await;
        hold.release();
        // With its access as it was, a transport is chosen, and this community offers none.
        let Asked::Unreachable(why) = request.await.unwrap() else {
            panic!("{change:?}: nobody answers");
        };
        assert_eq!(
            why.starts_with("forbidden"),
            change != Change::Nothing,
            "{change:?}: {why}"
        );
    }
}
