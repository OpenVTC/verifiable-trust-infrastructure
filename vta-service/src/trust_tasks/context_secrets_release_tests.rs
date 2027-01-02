//! `vta/contexts/secrets` under `context-secrets-release` (VTI-CTX-030 –
//! VTI-CTX-037), against real identities: the grant, its one context, the
//! derivation-base bound, the key conditions, the one refusal, the binding, the
//! holder of record and the audit trail.
//!
//! Most conditions are driven through the 2.0 handler's authorization and
//! delivery layers ([`authorize`], [`deliver`]); the `vta/contexts/secrets/2.0`
//! handler itself is driven at the end of the file (the seal, `sealingKey`'s
//! single use, `bundleVersion`, the declared codes). The 1.x route refuses
//! every request under the capability.

use super::*;
use crate::error::AppError;
use crate::operations::context_secrets_release::{AUTHORITY, RequestVersion, authorize, deliver};
use crate::operations::export::{ExportDeps, get_context_secrets};
use crate::operations::keys::ExportChannel;
use vti_common::acl::Capability;

const HOLDER: &str = "did:key:zContextSecretsHolder";
/// The node's own configured DID in these tests: never a context's.
const NODE_DID: &str = "did:webvh:QmNodeOwn:node.example";

fn deps(h: &H) -> ExportDeps<'_> {
    ExportDeps {
        approvers: Some(&h.state.approvers),
        keys_ks: &h.state.keys_ks,
        contexts_ks: &h.state.contexts_ks,
        imported_ks: &h.state.imported_ks,
        audit: &h.state.audit_sink,
        acl_ks: &h.state.acl_ks,
        plans_ks: &h.state.dids_plans_ks,
        #[cfg(feature = "webvh")]
        webvh_ks: &h.state.webvh_ks,
        webs_ks: &h.state.webs_ks,
        engine: &h.state.key_engine,
    }
}

/// A level-1 did:webvh in [`CONTEXT`] with `pre_rotation_count` pre-rotation keys.
async fn level1(h: &H, pre_rotation_count: u32) -> String {
    level1_created(h, pre_rotation_count).await.did
}

/// [`level1`], with everything its creation answered (its document included).
async fn level1_created(
    h: &H,
    pre_rotation_count: u32,
) -> vta_sdk::protocols::did_management::create::CreateDidWebvhResultBody {
    level1_with_services(h, pre_rotation_count, None).await
}

/// [`level1_created`], with `services` in its document.
async fn level1_with_services(
    h: &H,
    pre_rotation_count: u32,
    services: Option<Vec<Value>>,
) -> vta_sdk::protocols::did_management::create::CreateDidWebvhResultBody {
    use crate::operations::did_webvh::{
        CreateDidWebvhDeps, CreateDidWebvhParams, create_did_webvh,
    };
    let sa = Caller::super_admin();
    let config = h.state.config.read().await;
    let resolver = h.state.did_resolver.as_ref().unwrap();
    let deps = CreateDidWebvhDeps::from_app_state(&h.state, &config, resolver);
    create_did_webvh(
        &deps,
        &sa.auth,
        CreateDidWebvhParams {
            context_id: CONTEXT.into(),
            server_id: None,
            url: Some("https://holder.example/".into()),
            path_mode: Default::default(),
            domain: None,
            label: Some("holder".into()),
            portable: false,
            add_mediator_service: false,
            add_tsp_service: Some(false),
            additional_services: services,
            pre_rotation_count,
            did_document: None,
            did_log: None,
            set_primary: false,
            pre_derived: None,
            signing_key_id: None,
            ka_key_id: None,
            template: None,
            template_context: None,
            template_vars: std::collections::HashMap::new(),
            is_vta_identity: false,
            did_method: None,
            scid_also_known_as: Some(false),
        },
        "test",
    )
    .await
    .expect("a level-1 identity")
}

/// Record `did` as [`CONTEXT`]'s DID.
async fn set_context_did(h: &H, did: &str) {
    let mut record = crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
        .await
        .unwrap()
        .unwrap();
    record.did = Some(did.to_string());
    crate::contexts::store_context(&h.state.contexts_ks, &record)
        .await
        .unwrap();
}

/// Store an `Initiator` entry for `subject` acting in `contexts` with `caps`.
async fn entry(
    h: &H,
    subject: &str,
    contexts: &[&str],
    caps: Vec<Capability>,
) -> Result<(), AppError> {
    vti_common::acl::store_acl_entry(
        &h.state.acl_ks,
        &crate::acl::AclEntry::new(subject, Role::Initiator, "did:key:zRoot")
            .with_contexts(contexts.iter().map(|c| c.to_string()).collect())
            .with_capabilities(caps),
    )
    .await
}

/// [`CONTEXT`]'s DID set to `did`, and [`HOLDER`] granted the capability for
/// exactly [`CONTEXT`].
async fn holder_of(h: &H, did: &str) -> AuthClaims {
    set_context_did(h, did).await;
    entry(
        h,
        HOLDER,
        &[CONTEXT],
        vec![Capability::ContextSecretsRelease],
    )
    .await
    .unwrap();
    auth_as(HOLDER, Role::Initiator, &[CONTEXT])
}

/// Keeps every audit row it is given.
#[derive(Default)]
struct Rows(tokio::sync::Mutex<Vec<vta_sdk::protocols::audit_management::list::AuditLogEntry>>);

#[async_trait::async_trait]
impl vta_audit::AuditSink for Rows {
    async fn record(
        &self,
        entry: &vta_sdk::protocols::audit_management::list::AuditLogEntry,
    ) -> Result<(), AppError> {
        self.0.lock().await.push(entry.clone());
        Ok(())
    }
}

impl Rows {
    /// `(resource, outcome, detail)` of every `key.secret_export` row.
    async fn exports(&self) -> Vec<(String, String, String)> {
        self.0
            .lock()
            .await
            .iter()
            .filter(|r| r.action == "key.secret_export")
            .map(|r| {
                (
                    r.resource.clone().unwrap_or_default(),
                    r.outcome.clone(),
                    r.detail.clone().unwrap_or_default(),
                )
            })
            .collect()
    }

    /// Key ids with a per-key success row.
    async fn released(&self) -> Vec<String> {
        let mut ids: Vec<String> = self
            .exports()
            .await
            .into_iter()
            .filter(|(_, o, d)| o == "success" && !d.contains("digest="))
            .map(|(r, _, _)| r)
            .collect();
        ids.sort();
        ids
    }

    /// The `condition=` of the one refusal row.
    async fn condition(&self) -> String {
        let rows = self.exports().await;
        let denied: Vec<&(String, String, String)> =
            rows.iter().filter(|(_, o, _)| o == "denied").collect();
        assert_eq!(denied.len(), 1, "one refusal row: {rows:?}");
        let detail = &denied[0].2;
        assert!(
            detail.contains(&format!("authority={AUTHORITY}")),
            "{detail}"
        );
        detail
            .split("; ")
            .find_map(|p| p.strip_prefix("condition="))
            .unwrap_or_default()
            .to_string()
    }
}

/// The caller's own `key-export` refusal: what every `permissionDenied` under
/// the capability says (VTI-CTX-034).
async fn answer(h: &H, auth: &AuthClaims) -> String {
    match crate::operations::keys::ensure_may_export(&h.state.acl_ks, auth, "vta/contexts/secrets")
        .await
    {
        Err(AppError::Forbidden(m)) => m,
        other => panic!("the caller holds no key-export: {other:?}"),
    }
}

fn ids_of(b: vta_sdk::did_secrets::DidSecretsBundle) -> Vec<String> {
    let mut ids: Vec<String> = b.secrets.iter().map(|s| s.key_id.clone()).collect();
    ids.sort();
    ids
}

/// A 2.0 release of `context` to `auth` — [`authorize`] then [`deliver`], the
/// layers the 2.0 handler calls — auditing into a fresh [`Rows`].
async fn fetch_in(
    h: &H,
    auth: &AuthClaims,
    context: &str,
    channel: ExportChannel<'_>,
) -> (Result<Vec<String>, AppError>, std::sync::Arc<Rows>) {
    fetch_as_node(h, auth, context, channel, NODE_DID).await
}

/// [`fetch_in`] on a node whose configured DID is `node_did`.
async fn fetch_as_node(
    h: &H,
    auth: &AuthClaims,
    context: &str,
    channel: ExportChannel<'_>,
    node_did: &str,
) -> (Result<Vec<String>, AppError>, std::sync::Arc<Rows>) {
    let rows = std::sync::Arc::new(Rows::default());
    let sink: vta_audit::SharedAuditSink = rows.clone();
    let mut d = deps(h);
    d.audit = &sink;
    let answer = answer(h, auth).await;
    let out = async {
        let plan = authorize(
            &d,
            auth,
            context,
            channel,
            RequestVersion::V2,
            answer,
            node_did,
        )
        .await?;
        let released = deliver(&d, auth, plan).await?;
        let mut ids = released.key_ids();
        ids.sort();
        let crate::operations::context_secrets_release::Released {
            did,
            digest,
            commit,
            ..
        } = released;
        crate::operations::context_secrets_release::commit(&d, auth, &did, &digest, commit).await?;
        Ok::<_, crate::operations::context_secrets_release::Refused>(ids)
    }
    .await
    .map_err(AppError::from);
    (out, rows)
}

/// `vta/contexts/secrets` 1.x (`get_context_secrets`), auditing into a fresh
/// [`Rows`].
async fn fetch_v1(
    h: &H,
    auth: &AuthClaims,
) -> (Result<Vec<String>, AppError>, std::sync::Arc<Rows>) {
    let rows = std::sync::Arc::new(Rows::default());
    let sink: vta_audit::SharedAuditSink = rows.clone();
    let mut d = deps(h);
    d.audit = &sink;
    let out = get_context_secrets(&d, auth, CONTEXT, ExportChannel::EndToEnd("didcomm"))
        .await
        .map(ids_of);
    (out, rows)
}

async fn fetch(h: &H, auth: &AuthClaims) -> (Result<Vec<String>, AppError>, std::sync::Arc<Rows>) {
    fetch_in(h, auth, CONTEXT, ExportChannel::EndToEnd("didcomm")).await
}

/// The uniform refusal (VTI-CTX-034), with nothing released and the reason
/// `condition` in the audit row alone.
async fn assert_refused(
    h: &H,
    auth: &AuthClaims,
    out: (Result<Vec<String>, AppError>, std::sync::Arc<Rows>),
    condition: &str,
) {
    let (out, rows) = out;
    // The answer a caller without the capability receives: the caller's own
    // `key-export` refusal, whatever failed (VTI-CTX-034).
    let want = answer(h, auth).await;
    match out {
        Err(AppError::Forbidden(m)) => {
            assert_eq!(m, want, "one answer for every refusal");
            assert!(!m.contains(condition), "the answer names no condition");
        }
        other => panic!("expected the uniform refusal ({condition}), got {other:?}"),
    }
    assert!(
        rows.released().await.is_empty(),
        "{condition}: nothing released"
    );
    assert_eq!(rows.condition().await, condition);
}

/// One of the task's own refusals, said only to an entitled entry
/// (VTI-CTX-034 item 3), with nothing released and the reason audited.
async fn assert_task(
    out: (Result<Vec<String>, AppError>, std::sync::Arc<Rows>),
    condition: &str,
    is_code: impl FnOnce(&AppError) -> bool,
) {
    let (out, rows) = out;
    match out {
        Err(e) => assert!(is_code(&e), "{condition}: {e:?}"),
        Ok(ids) => panic!("expected the task's refusal ({condition}), got {ids:?}"),
    }
    assert!(
        rows.released().await.is_empty(),
        "{condition}: nothing released"
    );
    assert_eq!(rows.condition().await, condition);
}

fn vm(did: &str, fragment: &str) -> String {
    format!("{did}#{fragment}")
}

async fn edit_key(h: &H, key_id: &str, edit: impl FnOnce(&mut vta_sdk::keys::KeyRecord)) {
    let mut record = h
        .state
        .keys_ks
        .get::<vta_sdk::keys::KeyRecord>(crate::keys::store_key(key_id))
        .await
        .unwrap()
        .unwrap();
    edit(&mut record);
    h.state
        .keys_ks
        .insert(crate::keys::store_key(key_id), &record)
        .await
        .unwrap();
}

async fn key(h: &H, key_id: &str) -> vta_sdk::keys::KeyRecord {
    h.state
        .keys_ks
        .get(crate::keys::store_key(key_id))
        .await
        .unwrap()
        .unwrap()
}

async fn acl_subject(h: &H, did: &str) {
    vti_common::acl::store_acl_entry(
        &h.state.acl_ks,
        &crate::acl::AclEntry::new(did, Role::Admin, "did:key:zRoot"),
    )
    .await
    .unwrap();
}

/// A context stored beside [`CONTEXT`]: its child (`parent` true) under its
/// base, or an unrelated top-level one.
async fn add_context(h: &H, id: &str, child: bool) -> String {
    let base = crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
        .await
        .unwrap()
        .unwrap();
    if child {
        let mut record = base.clone();
        record.id = id.to_string();
        record.parent = Some(CONTEXT.to_string());
        record.base_path = format!("{}/77'", base.base_path);
        record.did = None;
        assert!(
            crate::contexts::store_new_context(&h.state.contexts_ks, &record)
                .await
                .unwrap()
        );
        record.base_path
    } else {
        crate::contexts::create_context(&h.state.contexts_ks, id, id)
            .await
            .unwrap()
            .base_path
    }
}

// ── the release ─────────────────────────────────────────────────────────────

/// VTI-CTX-030, VTI-CTX-036: the holder gets the DID's verification-method keys
/// (never the pre-rotation key), each released with a row naming this
/// authority and the entry, and one summary row naming the DID, the binding,
/// the key ids and the bundle's digest — never key material.
#[tokio::test]
async fn vti_ctx_030_the_holder_gets_the_dids_keys_and_every_row_names_the_authority() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let (out, rows) = fetch(&h, &holder).await;
    let want = vec![vm(&did, "key-0"), vm(&did, "key-1")];
    assert_eq!(out.unwrap(), want);
    assert_eq!(rows.released().await, want);
    let exports = rows.exports().await;
    for (resource, outcome, detail) in &exports {
        assert_eq!(outcome, "success", "{resource}");
        assert!(
            detail.contains(&format!("authority={AUTHORITY}")),
            "{resource}: {detail}"
        );
        assert!(detail.contains("entry="), "{resource}: {detail}");
        assert!(
            !detail.contains("z3u2"),
            "no private key in a row: {detail}"
        );
    }
    let summary = exports
        .iter()
        .find(|(_, _, d)| d.contains("digest=sha256:"))
        .expect("a summary row");
    assert_eq!(summary.0, did);
    assert!(summary.2.contains(&format!("did={did}")), "{}", summary.2);
    assert!(summary.2.contains("binding=didcomm"), "{}", summary.2);
    assert!(summary.2.contains(&want.join(",")), "{}", summary.2);
    // VTI-CTX-035: the holder of record is the entry, by its id, beside any
    // other holder.
    let entry_id = vti_common::acl::get_acl_entry(&h.state.acl_ks, HOLDER)
        .await
        .unwrap()
        .unwrap()
        .entry_id
        .unwrap();
    let recorded = vti_common::acl::secrets_holders(&h.state.acl_ks, &did)
        .await
        .unwrap();
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(recorded[0].entry, entry_id);
    assert_eq!(recorded[0].subject, HOLDER);
}

/// VTI-CTX-034: an `attestation` or `update` key of a level-2 identity is left
/// out without refusing; the holder gets what an administrator gets.
#[tokio::test]
async fn vti_ctx_034_a_level_2_identitys_attestation_and_update_keys_are_left_out() {
    let h = H::new().await;
    let (did, _) = h.create(&Caller::super_admin()).await;
    let holder = holder_of(&h, &did).await;
    let (admin, _) = fetch_v1(&h, &Caller::super_admin().auth).await;
    let admin = admin.unwrap();
    let (out, rows) = fetch(&h, &holder).await;
    assert!(!admin.is_empty());
    assert_eq!(out.unwrap(), admin);
    assert_eq!(rows.released().await, admin);
}

// ── the grant and its one context (S1) ──────────────────────────────────────

/// VTI-CTX-030: an entry that does not hold the capability — an initiator with
/// `context-create`, which implies nothing here — gets the uniform refusal.
#[tokio::test]
async fn vti_ctx_030_an_entry_without_the_capability_is_refused() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    set_context_did(&h, &did).await;
    entry(&h, HOLDER, &[CONTEXT], vec![Capability::ContextCreate])
        .await
        .unwrap();
    let auth = auth_as(HOLDER, Role::Initiator, &[CONTEXT]);
    assert_refused(&h, &auth, fetch(&h, &auth).await, "capability-not-held").await;
}

/// VTI-CTX-031: a removed entry holds nothing, and an entry written later for
/// the same subject holds the capability only by a grant of its own.
#[tokio::test]
async fn vti_ctx_031_a_removed_entry_holds_nothing_and_a_new_one_does_not_revive_it() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    vti_common::acl::delete_acl_entry(&h.state.acl_ks, HOLDER)
        .await
        .unwrap();
    assert_refused(&h, &holder, fetch(&h, &holder).await, "no-entry").await;
    // Re-granted without naming it: not revived.
    entry(&h, HOLDER, &[CONTEXT], vec![]).await.unwrap();
    assert_refused(&h, &holder, fetch(&h, &holder).await, "capability-not-held").await;
}

/// VTI-CTX-031: an expired entry holds nothing.
#[tokio::test]
async fn vti_ctx_031_an_expired_entry_is_refused() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    set_context_did(&h, &did).await;
    vti_common::acl::store_acl_entry(
        &h.state.acl_ks,
        &crate::acl::AclEntry::new(HOLDER, Role::Initiator, "did:key:zRoot")
            .with_contexts(vec![CONTEXT.into()])
            .with_capabilities(vec![Capability::ContextSecretsRelease])
            .with_expires_at(Some(1)),
    )
    .await
    .unwrap();
    let auth = auth_as(HOLDER, Role::Initiator, &[CONTEXT]);
    assert_refused(&h, &auth, fetch(&h, &auth).await, "entry-expired").await;
}

/// VTI-CTX-031 item 1: the capability reaches its one context alone — not a
/// descendant, which the entry's other authority reaches (VTI-CTX-017), and
/// not the parent of the context it names. Each is the uniform refusal, said
/// before the context is looked up (VTI-CTX-034): a context that does not
/// exist is no `notFound` to an entry that does not name it.
#[tokio::test]
async fn vti_ctx_031_the_capability_reaches_exactly_its_one_context() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let child = format!("{CONTEXT}/sub");
    add_context(&h, &child, true).await;

    // Held for the parent: not the child.
    let holder = holder_of(&h, &did).await;
    assert_refused(
        &h,
        &holder,
        fetch_in(&h, &holder, &child, ExportChannel::EndToEnd("didcomm")).await,
        "capability-for-another-context",
    )
    .await;
    // Nor a context that does not exist.
    assert_refused(
        &h,
        &holder,
        fetch_in(&h, &holder, "nowhere", ExportChannel::EndToEnd("didcomm")).await,
        "capability-for-another-context",
    )
    .await;

    // Held for the child: not the parent, whose reach is wider.
    entry(
        &h,
        HOLDER,
        &[&child],
        vec![Capability::ContextSecretsRelease],
    )
    .await
    .unwrap();
    let in_child = auth_as(HOLDER, Role::Initiator, &[&child]);
    assert_refused(
        &h,
        &in_child,
        fetch(&h, &in_child).await,
        "capability-for-another-context",
    )
    .await;
}

/// VTI-CTX-034: `notFound` is said only to an entry whose act scope names the
/// context asked for.
#[tokio::test]
async fn vti_ctx_034_not_found_only_for_the_context_the_entry_names() {
    let h = H::new().await;
    entry(
        &h,
        HOLDER,
        &["gone"],
        vec![Capability::ContextSecretsRelease],
    )
    .await
    .unwrap();
    let auth = auth_as(HOLDER, Role::Initiator, &["gone"]);
    let (out, _) = fetch_in(&h, &auth, "gone", ExportChannel::EndToEnd("didcomm")).await;
    assert!(matches!(out, Err(AppError::NotFound(_))), "{out:?}");
}

/// VTI-CTX-031 item 1: a grant to an entry whose act scope is `all`, `none` or
/// more than one context is refused when written; so is a later change that
/// would widen the holder; a change removing the capability with it is not.
#[tokio::test]
async fn vti_ctx_031_a_write_that_would_widen_the_holder_is_refused() {
    let h = H::new().await;
    let release = vec![Capability::ContextSecretsRelease];
    for (role, contexts) in [
        (Role::Initiator, vec![CONTEXT, "other"]),
        (Role::Initiator, vec![]),
        (Role::Admin, vec![]),
    ] {
        let e = crate::acl::AclEntry::new(HOLDER, role.clone(), "did:key:zRoot")
            .with_contexts(contexts.iter().map(|c| c.to_string()).collect())
            .with_capabilities(release.clone());
        let err = vti_common::acl::store_acl_entry(&h.state.acl_ks, &e)
            .await
            .expect_err("refused when written");
        assert!(
            matches!(&err, AppError::Validation(m) if m.contains("VTI-CTX-031")),
            "{role:?} {contexts:?}: {err:?}"
        );
        let err = vti_common::acl::create_acl_entry_if_absent(&h.state.acl_ks, &e, None)
            .await
            .expect_err("refused on create");
        assert!(matches!(err, AppError::Validation(_)), "{err:?}");
    }

    entry(&h, HOLDER, &[CONTEXT], release.clone())
        .await
        .unwrap();
    let err = vti_common::acl::modify_acl_entry(&h.state.acl_ks, HOLDER, |e| {
        e.allowed_contexts.push("other".into());
        Ok(())
    })
    .await
    .expect_err("a widening is refused");
    assert!(matches!(err, AppError::Validation(_)), "{err:?}");
    // Removing the capability in the same change is not refused.
    vti_common::acl::modify_acl_entry(&h.state.acl_ks, HOLDER, |e| {
        e.allowed_contexts.push("other".into());
        e.capabilities.clear();
        Ok(())
    })
    .await
    .expect("the capability goes with the widening");
}

/// VTI-CTX-031 item 4: a hand-off rollover never carries the capability.
#[test]
fn vti_ctx_031_a_hand_off_never_carries_the_capability() {
    assert!(vti_common::acl::is_additive(
        Capability::ContextSecretsRelease
    ));
    assert!(!vti_common::acl::is_carried_by_handoff(
        Capability::ContextSecretsRelease
    ));
    assert!(vti_common::acl::is_carried_by_handoff(
        Capability::ContextCreate
    ));
}

/// VTI-CTX-030: the capability satisfies no other operation — not
/// `keys/export-secret` on any channel.
#[tokio::test]
async fn vti_ctx_030_the_capability_opens_no_per_key_export() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let err = crate::operations::keys::get_key_secret(
        &h.state.keys_ks,
        &h.state.imported_ks,
        &h.state.contexts_ks,
        &h.state.acl_ks,
        crate::operations::persona::PersonaStores::from_state(&h.state),
        &h.state.key_engine,
        &h.state.audit_sink,
        &holder,
        &vm(&did, "key-0"),
        ExportChannel::EndToEnd("didcomm"),
    )
    .await
    .expect_err("keys/export-secret stays key-export alone");
    assert!(
        matches!(&err, AppError::Forbidden(m) if m.contains("key-export")),
        "{err:?}"
    );
}

// ── the binding and step-up ─────────────────────────────────────────────────

/// VTI-CTX-035: never over HTTPS.
#[tokio::test]
async fn vti_ctx_035_https_is_refused() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    assert_refused(
        &h,
        &holder,
        fetch_in(&h, &holder, CONTEXT, ExportChannel::HopByHop("rest")).await,
        "binding-not-end-to-end",
    )
    .await;
}

/// VTI-CTX-036: the entry's `stepUp` applies to the release.
#[tokio::test]
async fn vti_ctx_036_the_entrys_step_up_applies() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    set_context_did(&h, &did).await;
    vti_common::acl::store_acl_entry(
        &h.state.acl_ks,
        &crate::acl::AclEntry::new(HOLDER, Role::Initiator, "did:key:zRoot")
            .with_contexts(vec![CONTEXT.into()])
            .with_capabilities(vec![Capability::ContextSecretsRelease])
            .with_step_up_require(Some(vti_common::auth::step_up::StepUpMode::SelfApprove)),
    )
    .await
    .unwrap();
    let mut auth = auth_as(HOLDER, Role::Initiator, &[CONTEXT]);
    let (out, rows) = fetch(&h, &auth).await;
    assert!(matches!(out, Err(AppError::StepUpRequired(_))), "{out:?}");
    assert!(rows.released().await.is_empty());
    auth.acr = "aal2".into();
    let (out, _) = fetch(&h, &auth).await;
    assert_eq!(out.unwrap().len(), 2);
}

// ── the task's own refusals (VTI-CTX-034 item 3) ────────────────────────────

/// A context with no DID: the task's `failedPrecondition`, to an entitled entry.
#[tokio::test]
async fn vti_ctx_034_a_context_without_a_did_is_failed_precondition() {
    let h = H::new().await;
    entry(
        &h,
        HOLDER,
        &[CONTEXT],
        vec![Capability::ContextSecretsRelease],
    )
    .await
    .unwrap();
    let auth = auth_as(HOLDER, Role::Initiator, &[CONTEXT]);
    assert_task(fetch(&h, &auth).await, "context-has-no-did", |e| {
        matches!(e, AppError::Validation(_))
    })
    .await;
}

/// A DID whose every held key is withdrawn: `failedPrecondition`, said before
/// any condition of the capability (2.0 Conformance item 4).
#[tokio::test]
async fn vti_ctx_034_a_did_whose_every_key_is_withdrawn_is_failed_precondition() {
    let h = H::new().await;
    // Without pre-rotation the node holds exactly `#key-0` and `#key-1` for it
    // (a pre-rotation commitment would be a further held key, not withdrawn).
    let did = level1(&h, 0).await;
    let holder = holder_of(&h, &did).await;
    for fragment in ["key-0", "key-1"] {
        edit_key(&h, &vm(&did, fragment), |k| {
            k.status = vta_sdk::keys::KeyStatus::Revoked
        })
        .await;
    }
    assert_task(fetch(&h, &holder).await, "every-key-withdrawn", |e| {
        matches!(e, AppError::Validation(_))
    })
    .await;
}

/// A DID for which the node holds no key material at all is not a failure:
/// 2.0 answers it with an empty `secrets` array, never `failedPrecondition`,
/// which would tell a holder to destroy its keys.
#[tokio::test]
async fn vti_ctx_034_a_did_with_no_key_held_is_an_empty_answer() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    for fragment in ["key-0", "key-1"] {
        h.state
            .keys_ks
            .remove(crate::keys::store_key(&vm(&did, fragment)))
            .await
            .unwrap();
    }
    let (out, rows) = fetch(&h, &holder).await;
    assert_eq!(out.unwrap(), Vec::<String>::new());
    assert!(rows.released().await.is_empty());
}

/// Item 5: a key marked non-exportable is `notReleasable`, refusing the whole
/// request — never left out.
#[tokio::test]
async fn vti_ctx_033_a_non_exportable_key_is_not_releasable() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    edit_key(&h, &vm(&did, "key-1"), |k| k.exportable = Some(false)).await;
    assert_task(fetch(&h, &holder).await, "non-exportable", |e| {
        matches!(e, AppError::Conflict(_))
    })
    .await;
}

/// Item 5: a level-1 DID without pre-rotation signs its log with `#key-0`, its
/// update authority: `notReleasable`, while an administrator holding
/// `key-export` is unaffected.
#[tokio::test]
async fn vti_ctx_033_the_logs_update_authority_is_not_releasable() {
    let h = H::new().await;
    let did = level1(&h, 0).await;
    let holder = holder_of(&h, &did).await;
    assert_task(fetch(&h, &holder).await, "update-authority", |e| {
        matches!(e, AppError::Conflict(_))
    })
    .await;
    let (admin, _) = fetch_v1(&h, &Caller::super_admin().auth).await;
    assert_eq!(admin.unwrap(), vec![vm(&did, "key-0"), vm(&did, "key-1")]);
}

// ── the DID (VTI-CTX-033 items 1, 6) ────────────────────────────────────────

/// Item 1: a `did:key` context DID is never released under the capability,
/// even with a key record of its own.
#[tokio::test]
async fn vti_ctx_033_a_did_key_did_is_refused() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let mut k = key(&h, &vm(&did, "key-0")).await;
    let did_key = format!("did:key:{}", k.public_key);
    k.key_id = format!("{did_key}#{}", k.public_key);
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&k.key_id), &k)
        .await
        .unwrap();
    let holder = holder_of(&h, &did_key).await;
    assert_refused(&h, &holder, fetch(&h, &holder).await, "did-key").await;
}

/// Item 1: the DID the node presents as itself is never released, even when
/// another context records it.
#[tokio::test]
async fn vti_ctx_033_the_nodes_own_did_is_refused() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let mut own = crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
        .await
        .unwrap()
        .unwrap();
    own.id = "vta".into();
    own.base_path = "m/26'/2'/900'".into();
    own.did = Some(did.clone());
    crate::contexts::store_context(&h.state.contexts_ks, &own)
        .await
        .unwrap();
    let holder = holder_of(&h, &did).await;
    assert_refused(&h, &holder, fetch(&h, &holder).await, "node-own-did").await;
}

/// Item 6: the DID, under any identifier the set names — itself, its bare
/// `did:webvh` form, its `did:web` form, an `alsoKnownAs` — an ACL subject:
/// refused.
#[tokio::test]
async fn vti_ctx_033_a_did_that_is_an_acl_subject_is_refused() {
    for form in ["did", "bare", "web"] {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let holder = holder_of(&h, &did).await;
        let subject = match form {
            "did" => did.clone(),
            "bare" => vta_sdk::did_scid::scid_forms(&did).unwrap().0,
            _ => {
                let rest = did.strip_prefix("did:webvh:").unwrap();
                format!("did:web:{}", rest.split_once(':').unwrap().1)
            }
        };
        acl_subject(&h, &subject).await;
        assert_refused(&h, &holder, fetch(&h, &holder).await, "did-is-acl-subject").await;
    }
}

// ── the keys (VTI-CTX-033 items 2 – 7) ──────────────────────────────────────

/// The key's raw public key, and its X25519 form for an Ed25519 key.
fn raw_forms(k: &vta_sdk::keys::KeyRecord) -> (Vec<u8>, Option<Vec<u8>>) {
    let (_, bytes) = multibase::decode(&k.public_key).unwrap();
    let raw = bytes[2..].to_vec();
    let x = (k.key_type == vta_sdk::keys::KeyType::Ed25519).then(|| {
        let pk: [u8; 32] = raw.as_slice().try_into().unwrap();
        affinidi_crypto::did_key::ed25519_pub_to_x25519_bytes(&pk)
            .unwrap()
            .to_vec()
    });
    (raw, x)
}

fn multikey(codec: [u8; 2], raw: &[u8]) -> String {
    let mut b = codec.to_vec();
    b.extend_from_slice(raw);
    multibase::encode(multibase::Base::Base58Btc, b)
}

/// A `did:jwk` for raw key material, its members in either order, as any
/// writer may write it.
fn did_jwk_of(raw: &[u8], kind: &str, reversed: bool) -> String {
    use base64::Engine as _;
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let mut members = match kind {
        "akp" => vec![
            ("kty", "AKP".to_string()),
            ("alg", "ML-DSA-44".to_string()),
            ("pub", b64(raw)),
        ],
        crv => vec![
            ("crv", crv.to_string()),
            ("kty", "OKP".to_string()),
            ("x", b64(raw)),
        ],
    };
    if reversed {
        members.reverse();
    }
    let body: Vec<String> = members
        .iter()
        .map(|(n, v)| format!(r#""{n}":"{v}""#))
        .collect();
    format!(
        "did:jwk:{}",
        b64(format!("{{{}}}", body.join(",")).as_bytes())
    )
}

/// Item 6 as written (vti-spec #211): a key is refused when it is an ACL
/// subject by lookup — each `did:key` of it, the X25519 `did:key` of an
/// Ed25519 key included — or by decoding — a `did:jwk`, `did:peer:0`,
/// `did:peer:2` or `did:peer:4` naming its material, in any form, the X25519
/// one included. The whole request is refused, with no row for a key before
/// it.
#[tokio::test]
async fn vti_ctx_033_a_key_that_is_an_acl_subject_is_refused() {
    let cases = [
        "did:key",
        "did:key-x25519",
        "did:peer:0",
        "did:peer:2",
        "did:peer:2-x25519",
        "did:peer:4",
        "did:jwk",
        "did:jwk-reversed",
        "did:jwk-akp",
        "did:jwk-x25519",
    ];
    for case in cases {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let holder = holder_of(&h, &did).await;
        let k = key(&h, &vm(&did, "key-0")).await;
        let (raw, x) = raw_forms(&k);
        let x = x.expect("key-0 is Ed25519");
        let ed = multikey([0xed, 0x01], &raw);
        let xk = multikey([0xec, 0x01], &x);
        let form = match case {
            "did:key" => format!("did:key:{ed}"),
            "did:key-x25519" => format!("did:key:{xk}"),
            "did:peer:0" => format!("did:peer:0{ed}"),
            "did:peer:2" => {
                format!("did:peer:2.Vz6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH.E{ed}")
            }
            "did:peer:2-x25519" => format!("did:peer:2.E{xk}"),
            "did:peer:4" => {
                let doc = serde_json::json!({
                    "verificationMethod": [{"type": "Multikey", "publicKeyMultibase": ed}]
                });
                let mut b = vec![0x80, 0x04]; // the JSON multicodec
                b.extend_from_slice(doc.to_string().as_bytes());
                format!(
                    "did:peer:4zQmHash:{}",
                    multibase::encode(multibase::Base::Base58Btc, b)
                )
            }
            "did:jwk" => did_jwk_of(&raw, "Ed25519", false),
            "did:jwk-reversed" => did_jwk_of(&raw, "Ed25519", true),
            "did:jwk-akp" => did_jwk_of(&raw, "akp", false),
            _ => did_jwk_of(&x, "X25519", false),
        };
        acl_subject(&h, &form).await;
        let (out, rows) = fetch(&h, &holder).await;
        assert!(out.is_err(), "{case}: {form}");
        assert_refused(&h, &holder, (out, rows), "key-is-acl-subject").await;
    }
}

/// Item 6 fails closed: a subject that cannot be decoded — a `did:jwk` with
/// no key in it, a short-form `did:peer:4`, a `did:peer:2` element that is not
/// a key — counts as naming the key, and a subject that is not a DID at all
/// (stored hashed) refuses every release. One naming another key does not.
#[tokio::test]
async fn vti_ctx_033_an_undecodable_acl_subject_refuses() {
    use crate::operations::context_secrets_release::{KeyMaterial, subject_names_key};
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let k = key(&h, &vm(&did, "key-1")).await;
    let other = key(&h, &vm(&did, "key-0")).await;
    let m = KeyMaterial::of(&k).unwrap();
    let (other_raw, _) = raw_forms(&other);
    assert!(!subject_names_key(
        &did_jwk_of(&other_raw, "akp", false),
        &m
    ));
    assert!(!subject_names_key("did:key:zSomethingElse", &m));
    for undecodable in [
        "did:jwk:e30",
        "did:jwk:!!",
        "did:peer:4zQmShortForm",
        "did:peer:2.X123",
    ] {
        assert!(subject_names_key(undecodable, &m), "{undecodable}");
    }

    for (subject, condition) in [
        ("did:jwk:e30", "key-is-acl-subject"),
        ("hashed:9f86d081884c7d65", "acl-subject-undecodable"),
    ] {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let holder = holder_of(&h, &did).await;
        acl_subject(&h, subject).await;
        assert_refused(&h, &holder, fetch(&h, &holder).await, condition).await;
    }
}

/// Item 3, the key-copy record (review M1): a record of the context naming a
/// path under a sibling's base, a descendant's base, no context's at all, the
/// context's base itself, or its ancestor's path beside it is never released,
/// whatever else it states.
#[tokio::test]
async fn vti_ctx_033_a_record_naming_a_path_outside_the_contexts_own_base_is_refused() {
    for case in ["sibling", "descendant", "unowned", "at-base", "ancestor"] {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let holder = holder_of(&h, &did).await;
        let own = crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
            .await
            .unwrap()
            .unwrap()
            .base_path;
        let foreign = match case {
            // The base itself is not strictly under it.
            "at-base" => own.clone(),
            // A path under the base's ancestor, beside the base.
            "ancestor" => {
                let (parent, _) = own.rsplit_once('/').unwrap();
                format!("{parent}/4242'/0'")
            }
            "sibling" => format!("{}/0'", add_context(&h, "sibling", false).await),
            "descendant" => format!(
                "{}/0'",
                add_context(&h, &format!("{CONTEXT}/sub"), true).await
            ),
            _ => "m/26'/2'/999'/0'".to_string(),
        };
        edit_key(&h, &vm(&did, "key-1"), |k| k.derivation_path = foreign).await;
        assert_refused(
            &h,
            &holder,
            fetch(&h, &holder).await,
            "path-outside-context-base",
        )
        .await;
    }
}

/// VTI-CTX-037: a deleted child's base stays attributed to it. Child bases are
/// `{base}/<n>'` from the context's per-parent counter, so a record naming a
/// path under a base the counter has handed out is refused even though no
/// context record holds that base any more; a path under an index the counter
/// has not reached is the context's own, and goes on to the material check.
#[tokio::test]
async fn vti_ctx_037_a_path_under_a_deleted_childs_base_is_refused() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let own = crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
        .await
        .unwrap()
        .unwrap()
        .base_path;
    // A child was created at `{own}/0'` and has since been deleted: the
    // counter moved on, the record is gone.
    let n = vti_common::store::counter::allocate_u32(
        &h.state.contexts_ks,
        &format!("ctx_counter:{CONTEXT}"),
    )
    .await
    .unwrap();
    edit_key(&h, &vm(&did, "key-1"), |k| {
        k.derivation_path = format!("{own}/{n}'/0'")
    })
    .await;
    assert_refused(
        &h,
        &holder,
        fetch(&h, &holder).await,
        "path-under-child-base",
    )
    .await;
}

/// VTI-CTX-037 below the branches restores drew: a child created in either
/// branch and since deleted keeps its base, whether or not a counter still
/// says so. This context's own key below a branch goes on to the next check.
#[tokio::test]
async fn vti_ctx_037_a_deleted_childs_path_below_a_restores_branch_is_refused() {
    use vti_common::store::branch::{CONTEXT_BRANCH_ROW, FIRST};
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let own = crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
        .await
        .unwrap()
        .unwrap()
        .base_path;
    let counter = format!("ctx_counter:{CONTEXT}");
    let mut children = Vec::new();
    for b in [FIRST + 1, FIRST + 2] {
        h.state
            .contexts_ks
            .insert_raw(CONTEXT_BRANCH_ROW, b.to_le_bytes().to_vec())
            .await
            .unwrap();
        // Allocated as a create does; with no record it reads as deleted.
        let (_, base) =
            crate::contexts::allocate_context_index(&h.state.contexts_ks, &own, &counter)
                .await
                .unwrap();
        assert_eq!(base, format!("{own}/{b}'/0'"));
        children.push(base);
    }
    h.state
        .contexts_ks
        .remove(format!("{counter}~{}", FIRST + 1))
        .await
        .unwrap();
    for base in children {
        for path in [format!("{base}/0'"), format!("{base}/{}'/0'", FIRST + 9)] {
            edit_key(&h, &vm(&did, "key-1"), |k| k.derivation_path = path).await;
            assert_refused(
                &h,
                &holder,
                fetch(&h, &holder).await,
                "path-under-child-base",
            )
            .await;
        }
    }
    // A plain child counter that came back unreadable is written anew above
    // every index, so that a deleted child's key stays a child's.
    h.state
        .contexts_ks
        .insert_raw(counter.clone(), vec![1])
        .await
        .unwrap();
    vta_support::key_counters::raise(
        &h.state.keys_ks,
        &h.state.contexts_ks,
        &Default::default(),
        &[],
    )
    .await
    .unwrap();
    edit_key(&h, &vm(&did, "key-1"), |k| {
        k.derivation_path = format!("{own}/3'/1'")
    })
    .await;
    assert_refused(
        &h,
        &holder,
        fetch(&h, &holder).await,
        "path-under-child-base",
    )
    .await;
    // Its own path, so the refusal is of the material, which is another key's.
    edit_key(&h, &vm(&did, "key-1"), |k| {
        k.derivation_path = format!("{own}/{}'/0'", FIRST + 2)
    })
    .await;
    let (_, rows) = fetch(&h, &holder).await;
    assert_eq!(rows.condition().await, "material-does-not-match-record");
}

/// VTI-CTX-033 item 2: the material derived from a record's path must be the
/// public key the record holds. A record whose path is the context's own but
/// names other material releases nothing.
#[tokio::test]
async fn vti_ctx_033_material_that_does_not_match_its_record_is_refused() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let own = crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
        .await
        .unwrap()
        .unwrap()
        .base_path;
    edit_key(&h, &vm(&did, "key-1"), |k| {
        k.derivation_path = format!("{own}/4242'")
    })
    .await;
    let (out, rows) = fetch(&h, &holder).await;
    assert!(
        matches!(out, Err(AppError::Forbidden(_))),
        "the uniform refusal, got {out:?}"
    );
    assert_eq!(rows.condition().await, "material-does-not-match-record");
}

/// VTI-CTX-033: a context base this build cannot parse leaves attribution
/// unestablished, so the release is refused rather than decided without it.
#[tokio::test]
async fn vti_ctx_033_an_unparseable_context_base_refuses() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let mut odd = crate::contexts::get_context(&h.state.contexts_ks, CONTEXT)
        .await
        .unwrap()
        .unwrap();
    odd.id = "odd".into();
    odd.parent = None;
    odd.did = None;
    odd.base_path = "not a path".into();
    assert!(
        crate::contexts::store_new_context(&h.state.contexts_ks, &odd)
            .await
            .unwrap()
    );
    assert_refused(
        &h,
        &holder,
        fetch(&h, &holder).await,
        "context-base-unreadable",
    )
    .await;
}

/// VTI-CTX-037: a context row this build cannot read refuses the release: the
/// owning-context check never runs over a listing short of a context.
#[tokio::test]
async fn vti_ctx_037_an_unreadable_context_row_refuses() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    h.state
        .contexts_ks
        .insert_raw("ctx:broken".to_string(), b"not json".to_vec())
        .await
        .unwrap();
    assert_refused(&h, &holder, fetch(&h, &holder).await, "contexts-unreadable").await;
}

/// Item 3: material that is not derived — here imported — is never released.
#[tokio::test]
async fn vti_ctx_033_an_imported_key_is_refused() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    edit_key(&h, &vm(&did, "key-1"), |k| {
        k.origin = vta_sdk::keys::KeyOrigin::Imported;
    })
    .await;
    assert_refused(&h, &holder, fetch(&h, &holder).await, "not-derived").await;
}

/// Item 4, VTI-CTX-034: a revoked key is left out without refusing; the rest
/// is released.
#[tokio::test]
async fn vti_ctx_034_revoked_keys_are_left_out() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    edit_key(&h, &vm(&did, "key-1"), |k| {
        k.status = vta_sdk::keys::KeyStatus::Revoked;
    })
    .await;
    let (out, _) = fetch(&h, &holder).await;
    assert_eq!(out.unwrap(), vec![vm(&did, "key-0")]);
}

/// Item 2: a record naming the method's id with material other than the
/// published key backs nothing.
#[tokio::test]
async fn vti_ctx_033_a_record_whose_public_key_is_not_the_published_one_is_refused() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let other = key(&h, &vm(&did, "key-0")).await.public_key;
    edit_key(&h, &vm(&did, "key-1"), |k| k.public_key = other).await;
    assert_refused(&h, &holder, fetch(&h, &holder).await, "method-not-backed").await;
}

/// Item 7: the entry's key narrowing applies; `none` releases nothing, and a
/// narrowing short of a key refuses.
#[tokio::test]
async fn vti_ctx_033_the_entrys_key_narrowing_applies() {
    for (case, keys) in [("none", vec![]), ("short", vec!["key-0"])] {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        set_context_did(&h, &did).await;
        let allowed = keys.iter().map(|k| vm(&did, k)).collect();
        let mut e = crate::acl::AclEntry::new(HOLDER, Role::Initiator, "did:key:zRoot")
            .with_contexts(vec![CONTEXT.into()])
            .with_capabilities(vec![Capability::ContextSecretsRelease]);
        e.allowed_keys = Some(allowed);
        vti_common::acl::store_acl_entry(&h.state.acl_ks, &e)
            .await
            .unwrap();
        let auth = auth_as(HOLDER, Role::Initiator, &[CONTEXT]);
        let condition = if case == "none" {
            "key-narrowing-none"
        } else {
            "key-outside-narrowing"
        };
        assert_refused(&h, &auth, fetch(&h, &auth).await, condition).await;
    }
}

// ── the holder of record (VTI-CTX-035, VTI-CTX-032) ─────────────────────────

async fn held(h: &H, did: &str) -> Vec<vti_common::acl::SecretsHolder> {
    vti_common::acl::secrets_holders(&h.state.acl_ks, did)
        .await
        .unwrap()
}

async fn guard_holds(h: &H, did: &str) -> bool {
    let stores =
        crate::operations::did_webvh::holder_guard::GuardStores::from_app_state(&h.state, None);
    crate::operations::did_webvh::holder_guard::holding(stores, did, did)
        .await
        .unwrap()
        .is_held()
}

/// A row for an entry other than the holder's: `subject`'s entry, recorded
/// under `entry_id`, written as a delivery would (bound to the entry's bytes).
async fn other_holder(h: &H, did: &str, subject: &str, entry_id: &str) {
    let mut e = vti_common::acl::AclEntry::new(subject, Role::Initiator, "test");
    e.allowed_contexts = vec![CONTEXT.into()];
    e.entry_id = Some(entry_id.into());
    vti_common::acl::store_acl_entry(&h.state.acl_ks, &e)
        .await
        .unwrap();
    let (_, bytes) = vti_common::acl::get_acl_entry_with_bytes(&h.state.acl_ks, subject)
        .await
        .unwrap()
        .unwrap();
    assert!(
        vti_common::acl::mark_secrets_holder(
            &h.state.acl_ks,
            &vti_common::acl::SecretsHolder::new(entry_id, subject, did),
            bytes,
        )
        .await
        .unwrap()
    );
}

/// The entry's rows go in the same write that removes its capability — no
/// sweep in between — and only its own; the backstop then takes a row whose
/// entry never held the capability.
#[tokio::test]
async fn vti_ctx_032_the_capabilitys_removal_removes_the_holder_in_the_same_write() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    other_holder(&h, &did, "did:key:zOther", "other-entry").await;
    fetch(&h, &holder).await.0.unwrap();
    assert_eq!(held(&h, &did).await.len(), 2);

    vti_common::acl::modify_acl_entry(&h.state.acl_ks, HOLDER, |e| {
        e.capabilities.clear();
        Ok(())
    })
    .await
    .unwrap();
    let left = held(&h, &did).await;
    assert_eq!(left.len(), 1, "{left:?}");
    assert_eq!(left[0].entry, "other-entry");

    crate::operations::context_secrets_release::prune_holders(&h.state.acl_ks, &h.state.audit_sink)
        .await
        .unwrap();
    assert!(held(&h, &did).await.is_empty());
}

/// Every way an entry goes takes its rows with it in the same batch: a delete,
/// a revocation, the expiry sweep. The held-key guard stops waiting at once.
#[tokio::test]
async fn vti_ctx_032_every_removal_of_the_entry_removes_the_holder_in_the_same_write() {
    for way in ["delete", "revoke", "sweep"] {
        let revoke_rows = std::sync::Arc::new(Rows::default());
        let revoke_rows_sink: vta_audit::SharedAuditSink = revoke_rows.clone();
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let holder = holder_of(&h, &did).await;
        fetch(&h, &holder).await.0.unwrap();
        assert_eq!(held(&h, &did).await.len(), 1, "{way}");
        assert!(guard_holds(&h, &did).await, "{way}");
        match way {
            "delete" => vti_common::acl::delete_acl_entry(&h.state.acl_ks, HOLDER)
                .await
                .unwrap(),
            "revoke" => {
                let root = Caller::super_admin().auth;
                seed_caller(&h, &root, Vec::new()).await;
                crate::operations::acl::delete_acl(
                    &h.state.acl_ks,
                    &revoke_rows_sink,
                    &root,
                    HOLDER,
                    "test",
                )
                .await
                .unwrap()
            }
            _ => {
                vti_common::acl::modify_acl_entry(&h.state.acl_ks, HOLDER, |e| {
                    e.expires_at = Some(1);
                    Ok(())
                })
                .await
                .unwrap();
                crate::acl_sweeper::sweep_expired(&h.state.acl_ks, &h.state.audit_sink)
                    .await
                    .unwrap();
            }
        }
        assert!(
            vti_common::acl::get_acl_entry(&h.state.acl_ks, HOLDER)
                .await
                .unwrap()
                .is_none(),
            "{way}"
        );
        assert!(held(&h, &did).await.is_empty(), "{way}");
        assert!(!guard_holds(&h, &did).await, "{way}");
        if way == "revoke" {
            // acl/delete audited it at once, naming the remover.
            let root = Caller::super_admin().auth.did;
            let rows = revoke_rows.0.lock().await;
            let removed: Vec<String> = rows
                .iter()
                .filter(|r| r.action == "acl.context_secrets_release.removed")
                .map(|r| r.detail.clone().unwrap_or_default())
                .collect();
            assert_eq!(removed.len(), 1, "{removed:?}");
            assert!(
                removed[0].contains(&format!("remover={root}")),
                "{}",
                removed[0]
            );
            assert!(
                vti_common::acl::list_capability_removals(&h.state.acl_ks)
                    .await
                    .unwrap()
                    .is_empty()
            );
        } else {
            assert_removal_audited(&h, "entry-removed", true, way).await;
        }
    }
}

/// VTI-CTX-032: the removal is audited — entry, context, granter — on every
/// path, from the record the entry write made, and only once.
async fn assert_removal_audited(h: &H, how: &str, held: bool, why: &str) {
    let rows = std::sync::Arc::new(Rows::default());
    let sink: vta_audit::SharedAuditSink = rows.clone();
    crate::operations::context_secrets_release::audit_capability_removals(
        &h.state.acl_ks,
        &sink,
        None,
    )
    .await
    .unwrap();
    let removed: Vec<String> = rows
        .0
        .lock()
        .await
        .iter()
        .filter(|r| r.action == "acl.context_secrets_release.removed")
        .map(|r| r.detail.clone().unwrap_or_default())
        .collect();
    assert_eq!(removed.len(), 1, "{why}: {removed:?}");
    let d = &removed[0];
    assert!(d.contains(&format!("subject={HOLDER}")), "{why}: {d}");
    assert!(d.contains(&format!("context={CONTEXT}")), "{why}: {d}");
    assert!(d.contains("granter="), "{why}: {d}");
    assert!(d.contains(&format!("how={how}")), "{why}: {d}");
    assert!(d.contains("record="), "{why}: {d}");
    assert_eq!(d.contains("recommend=rotate"), held, "{why}: {d}");
    assert!(
        vti_common::acl::list_capability_removals(&h.state.acl_ks)
            .await
            .unwrap()
            .is_empty(),
        "{why}: cleared once audited"
    );
}

/// VTI-CTX-033 item 1: the node's configured DID is its own, whatever context
/// holds it; and a node with no configured DID releases nothing.
#[tokio::test]
async fn vti_ctx_033_the_configured_node_did_is_never_released() {
    for (case, condition) in [("configured", "node-own-did"), ("unset", "node-did-unset")] {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let holder = holder_of(&h, &did).await;
        let node_did = if case == "configured" {
            did.as_str()
        } else {
            ""
        };
        let out = fetch_as_node(
            &h,
            &holder,
            CONTEXT,
            ExportChannel::EndToEnd("didcomm"),
            node_did,
        )
        .await;
        assert_refused(&h, &holder, out, condition).await;
    }
}

/// An entry that never released anything is audited too, when its capability
/// is removed by a path that is not `acl/update` (here a store-level write, as
/// a context's deletion or a hand-off makes).
#[tokio::test]
async fn vti_ctx_032_a_removal_from_an_entry_that_released_nothing_is_audited() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    holder_of(&h, &did).await;
    vti_common::acl::modify_acl_entry(&h.state.acl_ks, HOLDER, |e| {
        e.capabilities.clear();
        Ok(())
    })
    .await
    .unwrap();
    assert_removal_audited(&h, "removed", false, "modify").await;
}

/// A row is written only while the entry is exactly as authorized: an entry
/// changed between the decision and the delivery takes nothing and leaves no
/// row (VTI-CTX-035).
#[tokio::test]
async fn vti_ctx_035_an_entry_changed_before_delivery_takes_nothing() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let d = deps(&h);
    let plan = authorize(
        &d,
        &holder,
        CONTEXT,
        ExportChannel::EndToEnd("didcomm"),
        RequestVersion::V2,
        answer(&h, &holder).await,
        NODE_DID,
    )
    .await
    .unwrap();
    vti_common::acl::modify_acl_entry(&h.state.acl_ks, HOLDER, |e| {
        e.capabilities.clear();
        Ok(())
    })
    .await
    .unwrap();
    let out = deliver(&d, &holder, plan).await;
    assert!(
        matches!(
            out,
            Err(crate::operations::context_secrets_release::Refused::PermissionDenied(_))
        ),
        "{out:?}"
    );
    assert!(held(&h, &did).await.is_empty());
}

/// An entry given the capability again starts with no rows: a row its entry
/// kept from before (a write by a build without the in-batch removal) goes in
/// the grant's own write, so a stale row never counts for a new grant.
#[tokio::test]
async fn vti_ctx_032_a_new_grant_starts_with_no_holder_rows() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let _ = holder_of(&h, &did).await;
    // The capability gone, and a stale row for the entry written after.
    vti_common::acl::modify_acl_entry(&h.state.acl_ks, HOLDER, |e| {
        e.capabilities.clear();
        Ok(())
    })
    .await
    .unwrap();
    let (entry, bytes) = vti_common::acl::get_acl_entry_with_bytes(&h.state.acl_ks, HOLDER)
        .await
        .unwrap()
        .unwrap();
    let id = entry.entry_id.clone().unwrap();
    assert!(
        vti_common::acl::mark_secrets_holder(
            &h.state.acl_ks,
            &vti_common::acl::SecretsHolder::new(id, HOLDER, did.clone()),
            bytes,
        )
        .await
        .unwrap()
    );
    assert_eq!(held(&h, &did).await.len(), 1);
    vti_common::acl::modify_acl_entry(&h.state.acl_ks, HOLDER, |e| {
        e.capabilities = vec![Capability::ContextSecretsRelease];
        Ok(())
    })
    .await
    .unwrap();
    assert!(held(&h, &did).await.is_empty());
}

/// VTI-CTX-031 item 2: a change to the entry's act scope, expiry, `stepUp`,
/// key narrowing or role needs unrestricted act authority unless it drops the
/// capability.
#[test]
fn vti_ctx_031_a_change_to_the_holders_entry_is_held_to_the_grants_authority() {
    use crate::operations::acl::require_context_secrets_release_change_authority as check;
    let before = crate::acl::AclEntry::new(HOLDER, Role::Initiator, "did:key:zRoot")
        .with_contexts(vec![CONTEXT.into()])
        .with_capabilities(vec![Capability::ContextSecretsRelease])
        .with_expires_at(Some(100));
    let admin = Caller::context_admin().auth;
    let root = Caller::super_admin().auth;
    let changes: Vec<Box<dyn Fn(&mut crate::acl::AclEntry)>> = vec![
        Box::new(|e| e.allowed_contexts = vec!["other".into()]),
        Box::new(|e| e.expires_at = Some(200)),
        Box::new(|e| e.expires_at = None),
        Box::new(|e| e.step_up_require = Some(vti_common::auth::step_up::StepUpMode::SelfApprove)),
        Box::new(|e| e.role = Role::Application),
        Box::new(|e| e.step_up_approver = Some("did:key:zOtherApprover".into())),
    ];
    for change in &changes {
        let mut after = before.clone();
        change(&mut after);
        assert!(check(&admin, &before, &after).is_err());
        assert!(check(&root, &before, &after).is_ok());
        // Dropping the capability in the same change is not refused here.
        after.capabilities.clear();
        assert!(check(&admin, &before, &after).is_ok());
    }
    // A shorter expiry narrows: not refused.
    let mut after = before.clone();
    after.expires_at = Some(50);
    assert!(check(&admin, &before, &after).is_ok());
}

/// The caller's own entry, as `auth` describes it, so a write is bounded by it.
async fn seed_caller(h: &H, auth: &AuthClaims, capabilities: Vec<Capability>) {
    let mut e = crate::acl::AclEntry::new(&auth.did, Role::Admin, "did:key:zRoot")
        .with_contexts(auth.allowed_contexts.clone());
    if !capabilities.is_empty() {
        e = e.with_capabilities(capabilities);
    }
    vti_common::acl::store_acl_entry(&h.state.acl_ks, &e)
        .await
        .unwrap();
}

/// VTI-CTX-031 item 2 on `acl/change-role` (and every `acl/*/0.3` writer
/// routed through it): a context administrator who could grant the
/// capability still may not change the holder's role; an unrestricted one
/// may.
#[tokio::test]
async fn vti_ctx_031_a_role_change_of_the_holders_entry_needs_unrestricted_authority() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let _ = holder_of(&h, &did).await;
    let admin = Caller::context_admin().auth;
    seed_caller(&h, &admin, vec![Capability::ContextSecretsRelease]).await;
    let refused = crate::operations::acl::change_role_by_subject(
        &h.state.acl_ks,
        &h.state.audit_sink,
        &admin,
        HOLDER,
        "initiator",
        "application",
        None,
        None,
        "test",
    )
    .await
    .unwrap_err();
    assert!(
        refused.to_string().contains("VTI-CTX-031 item 2"),
        "{refused}"
    );
    let root = Caller::super_admin().auth;
    seed_caller(&h, &root, Vec::new()).await;
    crate::operations::acl::change_role_by_subject(
        &h.state.acl_ks,
        &h.state.audit_sink,
        &root,
        HOLDER,
        "initiator",
        "application",
        None,
        None,
        "test",
    )
    .await
    .unwrap();
}

// ── the route ───────────────────────────────────────────────────────────────

/// 1.x carries keys in the clear, so under the capability it is refused on
/// every binding (VTI-CTX-030 item 2): `get_context_secrets` with the one
/// answer, and the route end to end (`dispatch_trust_task_core`: schema,
/// proof, the policy gate, then `handle_secrets`) with `permissionDenied`
/// saying nothing about why.
#[tokio::test]
async fn vti_ctx_030_version_1x_is_refused_to_the_capability() {
    use crate::trust_tasks::transport::TransportConfidentiality as C;
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    assert_refused(&h, &holder, fetch_v1(&h, &holder).await, "version-1x").await;

    let sk = SigningKey::from_bytes(&[0x74; 32]);
    let subject = did_key(&sk).0;
    entry(
        &h,
        &subject,
        &[CONTEXT],
        vec![Capability::ContextSecretsRelease],
    )
    .await
    .unwrap();
    let auth = auth_as(&subject, Role::Initiator, &[CONTEXT]);

    let route = |confidentiality: C| {
        let (h, auth, sk) = (&h, &auth, &sk);
        async move {
            let vta_did = h
                .state
                .config
                .read()
                .await
                .vta_did
                .clone()
                .expect("vta_did");
            let mut doc: TrustTask<Value> = serde_json::from_value(json!({
                "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                "type": vta_sdk::trust_tasks::TASK_CONTEXTS_SECRETS_1_0,
                "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
                "issuer": auth.did,
                "recipient": vta_did,
                "payload": { "id": CONTEXT },
            }))
            .unwrap();
            let (issuer, mb) = did_key(sk);
            let mut di = DataIntegrityProof::new(
                CryptoSuite::EddsaJcs2022,
                format!("{issuer}#{mb}"),
                "authentication".to_string(),
                None,
                Some(vta_sdk::tt_time::now_rfc3339_secs()),
                None,
            );
            let input = prepare_sign_input(&doc, &di, CryptoSuite::EddsaJcs2022).unwrap();
            di.proof_value = Some(multibase::encode(
                Base::Base58Btc,
                sk.sign(&input).to_bytes(),
            ));
            doc.proof = Some(
                serde_json::from_value::<Proof>(serde_json::to_value(&di).unwrap())
                    .unwrap()
                    .into(),
            );
            let body = serde_json::to_vec(&doc).unwrap();
            let outcome = crate::trust_tasks::dispatch_trust_task_core(
                &h.state,
                auth,
                &body,
                confidentiality,
            )
            .await;
            serde_json::from_slice::<Value>(&outcome.body).expect("a response document")
        }
    };

    for confidentiality in [C::EndToEnd, C::HopByHop] {
        let refused = route(confidentiality).await;
        assert_eq!(refused["payload"]["code"], "permissionDenied", "{refused}");
        assert!(!refused.to_string().contains("version"), "{refused}");
        assert!(refused["payload"].get("secrets").is_none(), "{refused}");
    }
}

// ── The `vta/contexts/secrets/2.0` handler ──

const SECRETS_2_0: &str = "https://trusttasks.org/spec/vta/contexts/secrets/2.0";

/// A 2.0 request for `context` sealed to `sealing_key`.
fn v2_doc(caller: &str, context: &str, sealing_key: &str) -> TrustTask<Value> {
    doc_with(
        caller,
        SECRETS_2_0,
        json!({ "id": context, "sealingKey": sealing_key }),
    )
}

/// The 2.0 handler on `doc`, carried end to end over DIDComm (or over HTTPS
/// when `e2e` is false), on a node whose configured DID is set.
async fn serve_v2(h: &H, auth: &AuthClaims, doc: TrustTask<Value>, e2e: bool) -> Value {
    serve_v2_from(
        h,
        auth,
        crate::auth::standing::ClaimsSource::Unbacked,
        doc,
        e2e,
    )
    .await
}

/// [`serve_v2`], for claims that rest on what `source` names.
async fn serve_v2_from(
    h: &H,
    auth: &AuthClaims,
    source: crate::auth::standing::ClaimsSource,
    doc: TrustTask<Value>,
    e2e: bool,
) -> Value {
    {
        let mut config = h.state.config.write().await;
        if config.vta_did.is_none() {
            config.vta_did = Some(NODE_DID.to_string());
        }
    }
    let (level, binding) = if e2e {
        (
            crate::trust_tasks::transport::TransportConfidentiality::EndToEnd,
            "didcomm",
        )
    } else {
        (
            crate::trust_tasks::transport::TransportConfidentiality::HopByHop,
            "https",
        )
    };
    let out = crate::trust_tasks::transport::with_confidentiality(
        level,
        crate::trust_tasks::transport::with_binding(
            binding,
            crate::auth::standing::with_dispatch(
                &h.state,
                source,
                auth,
                Vec::new(),
                Box::pin(crate::trust_tasks::context_secrets_v2::handle_secrets(
                    &h.state, auth, doc,
                )),
            ),
        ),
    )
    .await;
    body(&out)
}

/// Open a 2.0 response's `sealedSecrets` with `secret`.
fn open_v2(
    response: &Value,
    secret: &vta_sdk::sealed_transfer::MlKem1024Secret,
) -> vta_sdk::sealed_transfer::ContextSecretsSealed {
    use vta_sdk::sealed_transfer::{PinnedOnlyPolicy, SealedPayloadV1, armor, open_bundle_v3};
    let armored = response["payload"]["sealedSecrets"]
        .as_str()
        .unwrap_or_else(|| panic!("a sealed bundle: {response}"));
    let bundles = armor::decode(armored).unwrap();
    let [bundle] = bundles.as_slice() else {
        panic!("one bundle")
    };
    let opened = open_bundle_v3(
        secret,
        bundle,
        None,
        PinnedOnlyPolicy::CallerHasIndependentTrustAnchor,
    )
    .expect("v3, to the request's key");
    match opened.payload {
        SealedPayloadV1::ContextSecrets(p) => *p,
        _ => panic!("not a context-secrets bundle"),
    }
}

fn v2_key_ids(p: &impl serde::Serialize) -> Vec<String> {
    let v = serde_json::to_value(p).unwrap();
    let mut ids: Vec<String> = v["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["keyId"].as_str().unwrap().to_string())
        .collect();
    ids.sort();
    ids
}

/// 2.0 Conformance items 8 – 10: the keys are sealed v3 to the request's key
/// alone, and `did`, `bundleVersion` and `bundleDigest` (SHA-256 over the JCS
/// form of `secrets`) agree with the cleartext.
#[tokio::test]
async fn vti_ctx_035_v2_seals_the_keys_to_the_requests_key() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let (secret, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = serve_v2(
        &h,
        &holder,
        v2_doc(HOLDER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(code(&b), "", "{b}");
    let payload = &b["payload"];
    assert_eq!(payload["did"], json!(did));
    assert_eq!(payload["bundleVersion"], json!(1));
    let opened = open_v2(&b, &secret);
    assert_eq!(
        v2_key_ids(&opened),
        vec![vm(&did, "key-0"), vm(&did, "key-1")]
    );
    let cleartext = serde_json::to_value(&opened).unwrap();
    assert_eq!(cleartext["did"], json!(did));
    assert_eq!(cleartext["bundleVersion"], json!(1));
    let jcs = serde_json_canonicalizer::to_vec(&cleartext["secrets"]).unwrap();
    use sha2::Digest;
    assert_eq!(
        payload["bundleDigest"],
        json!(hex::encode(sha2::Sha256::digest(&jcs)))
    );
    assert!(
        !b.to_string().contains("privateKeyMultibase"),
        "no key in the clear"
    );
    let (other, _) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let armored = payload["sealedSecrets"].as_str().unwrap();
    let bundles = vta_sdk::sealed_transfer::armor::decode(armored).unwrap();
    assert!(
        vta_sdk::sealed_transfer::open_bundle_v3(
            &other,
            &bundles[0],
            None,
            vta_sdk::sealed_transfer::PinnedOnlyPolicy::CallerHasIndependentTrustAnchor,
        )
        .is_err(),
        "no other ML-KEM-1024 key opens it"
    );
}

/// 2.0 Conformance item 1: a `sealingKey` that is not an ML-KEM-1024
/// encapsulation key is `sealingKeyInvalid` before anything about the context
/// — a caller without the capability learns that, not `permissionDenied`.
#[tokio::test]
async fn vti_ctx_034_v2_refuses_a_bad_sealing_key_first() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let stranger = auth_as("did:key:zStranger", Role::Initiator, &[CONTEXT]);
    let short = multibase::encode(Base::Base58Btc, vec![7u8; 1567]);
    let off_modulus = multibase::encode(Base::Base58Btc, vec![0xffu8; 1568]);
    for bad in [&short, &off_modulus] {
        for who in [&holder, &stranger] {
            let b = serve_v2(&h, who, v2_doc(&who.did, CONTEXT, bad), true).await;
            assert_eq!(code(&b), "vta/contexts/secrets:sealingKeyInvalid", "{b}");
        }
    }
}

/// 2.0 Conformance items 1 and 9, *Retries*: a `sealingKey` presented with a
/// second request is `sealingKeyInvalid`; a duplicate of the first is
/// evaluated again and answered with the DID's current keys, sealed to the
/// same key, under a `bundleVersion` that moves only when they change.
#[tokio::test]
async fn vti_ctx_035_v2_a_sealing_key_serves_one_request_and_its_duplicates() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let (secret, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let first = v2_doc(HOLDER, CONTEXT, &pk.to_multibase());
    let b = serve_v2(&h, &holder, first.clone(), true).await;
    assert_eq!(b["payload"]["bundleVersion"], json!(1), "{b}");

    let again = serve_v2(
        &h,
        &holder,
        v2_doc(HOLDER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(
        code(&again),
        "vta/contexts/secrets:sealingKeyInvalid",
        "{again}"
    );

    // The duplicate, unchanged keys: the same version.
    let dup = serve_v2(&h, &holder, first.clone(), true).await;
    assert_eq!(dup["payload"]["bundleVersion"], json!(1), "{dup}");
    assert_eq!(dup["payload"]["bundleDigest"], b["payload"]["bundleDigest"]);

    // A key withdrawn since: the duplicate carries the current set, and the
    // version rises.
    edit_key(&h, &vm(&did, "key-1"), |k| {
        k.status = vta_sdk::keys::KeyStatus::Revoked;
    })
    .await;
    let dup = serve_v2(&h, &holder, first.clone(), true).await;
    assert_eq!(dup["payload"]["bundleVersion"], json!(2), "{dup}");
    assert_eq!(v2_key_ids(&open_v2(&dup, &secret)), vec![vm(&did, "key-0")]);

    // The entitlement is checked again: a holder whose capability was removed
    // is refused the duplicate.
    vti_common::acl::delete_acl_entry(&h.state.acl_ks, HOLDER)
        .await
        .unwrap();
    let dup = serve_v2(&h, &holder, first, true).await;
    assert_eq!(code(&dup), "permissionDenied", "{dup}");
}

/// VTI-CTX-035 through the handler: HTTPS is refused with the one answer.
#[tokio::test]
async fn vti_ctx_035_v2_https_is_refused() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = serve_v2(
        &h,
        &holder,
        v2_doc(HOLDER, CONTEXT, &pk.to_multibase()),
        false,
    )
    .await;
    assert_eq!(code(&b), "permissionDenied", "{b}");
    assert!(
        b.get("payload")
            .and_then(|p| p.get("sealedSecrets"))
            .is_none()
    );
}

/// The task's own refusals carry its declared codes.
#[tokio::test]
async fn vti_ctx_034_v2_answers_the_declared_codes() {
    let h = H::new().await;
    entry(
        &h,
        HOLDER,
        &["gone"],
        vec![Capability::ContextSecretsRelease],
    )
    .await
    .unwrap();
    let auth = auth_as(HOLDER, Role::Initiator, &["gone"]);
    let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = serve_v2(&h, &auth, v2_doc(HOLDER, "gone", &pk.to_multibase()), true).await;
    assert_eq!(code(&b), "vta/contexts/secrets:notFound", "{b}");

    let h = H::new().await;
    let holder = {
        entry(
            &h,
            HOLDER,
            &[CONTEXT],
            vec![Capability::ContextSecretsRelease],
        )
        .await
        .unwrap();
        auth_as(HOLDER, Role::Initiator, &[CONTEXT])
    };
    let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = serve_v2(
        &h,
        &holder,
        v2_doc(HOLDER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(code(&b), "vta/contexts/secrets:failedPrecondition", "{b}");

    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    edit_key(&h, &vm(&did, "key-1"), |k| k.exportable = Some(false)).await;
    let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = serve_v2(
        &h,
        &holder,
        v2_doc(HOLDER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(code(&b), "vta/contexts/secrets:notReleasable", "{b}");
}

// ── 2.0 under `key-export`, the state of each key, and the spine ──

/// An `Admin` of exactly [`CONTEXT`] (which derives `key-export`), holding
/// `extra` capabilities besides; [`CONTEXT`]'s DID set to `did`.
async fn exporter_of(h: &H, did: &str, subject: &str, extra: Vec<Capability>) -> AuthClaims {
    set_context_did(h, did).await;
    vti_common::acl::store_acl_entry(
        &h.state.acl_ks,
        &crate::acl::AclEntry::new(subject, Role::Admin, "did:key:zRoot")
            .with_contexts(vec![CONTEXT.to_string()])
            .with_capabilities(extra),
    )
    .await
    .unwrap();
    auth_as(subject, Role::Admin, &[CONTEXT])
}

/// Route `h`'s audit rows into a fresh [`Rows`].
fn capture_audit(h: &mut H) -> std::sync::Arc<Rows> {
    let rows = std::sync::Arc::new(Rows::default());
    h.state.audit_sink = rows.clone();
    rows
}

/// What 2.0 answers an entry `key-export` entitles: an export under
/// `key-export`, audited as one, with no holder of record by the entry.
async fn assert_answered_under_key_export(extra: Vec<Capability>) {
    const EXPORTER: &str = "did:key:zContextExporter";
    let mut h = H::new().await;
    let did = level1(&h, 1).await;
    let auth = exporter_of(&h, &did, EXPORTER, extra).await;
    let rows = capture_audit(&mut h);
    let (secret, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = serve_v2(
        &h,
        &auth,
        v2_doc(EXPORTER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(code(&b), "", "{b}");
    assert_eq!(b["payload"]["did"], json!(did));
    assert_eq!(
        v2_key_ids(&open_v2(&b, &secret)),
        vec![vm(&did, "key-0"), vm(&did, "key-1")]
    );
    let exports = rows.exports().await;
    assert!(!exports.is_empty());
    for (resource, outcome, detail) in &exports {
        assert_eq!(outcome, "success", "{resource}: {detail}");
        assert!(
            detail.contains("authority=key-export"),
            "{resource}: {detail}"
        );
        assert!(
            !detail.contains(&format!("authority={AUTHORITY}")),
            "{detail}"
        );
    }
    let summary = exports
        .iter()
        .find(|(_, _, d)| d.contains("digest=sha256:"))
        .expect("a summary row");
    assert!(summary.2.contains(&format!("did={did}")), "{}", summary.2);
    // No holder of record by an entry: that is the capability's alone.
    assert!(
        vti_common::acl::secrets_holders(&h.state.acl_ks, &did)
            .await
            .unwrap()
            .is_empty()
    );

    // Sealed, so a binding confidential hop by hop is not refused here.
    let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = serve_v2(
        &h,
        &auth,
        v2_doc(EXPORTER, CONTEXT, &pk.to_multibase()),
        false,
    )
    .await;
    assert_eq!(code(&b), "", "{b}");
}

/// VTI-CTX-030 item 3: an entry holding `key-export` for the context is
/// answered under `key-export`, as a VTI-VTA-003 export over 2.0.
#[tokio::test]
async fn vti_ctx_030_v2_a_key_export_holder_is_answered_under_key_export() {
    assert_answered_under_key_export(Vec::new()).await;
}

/// VTI-CTX-030 item 3: an entry holding both is answered under `key-export`.
#[tokio::test]
async fn vti_ctx_030_v2_an_entry_holding_both_is_answered_under_key_export() {
    assert_answered_under_key_export(vec![Capability::ContextSecretsRelease]).await;
}

/// A copy of `did#key-1`'s record as `did#key-9`, bound to `did` as an
/// `operational` role key and in no document: `staged`.
async fn stage_key(h: &H, did: &str) -> String {
    stage_copy(h, did, "key-1", "key-9", "operational").await
}

/// A copy of `did#from`'s record as `did#to`, bound to `did` as a `role` key
/// and in no document: `staged`.
async fn stage_copy(h: &H, did: &str, from: &str, to: &str, role: &str) -> String {
    let staged = vm(did, to);
    let mut record = key(h, &vm(did, from)).await;
    record.key_id = staged.clone();
    h.state
        .keys_ks
        .insert(crate::keys::store_key(&staged), &record)
        .await
        .unwrap();
    h.state
        .keys_ks
        .insert_raw(
            format!(
                "{}{staged}",
                crate::operations::dids::role_keys::BINDING_PREFIX
            ),
            serde_json::to_vec(&json!({
                "keyId": staged,
                "did": did,
                "role": role,
                "slot": "current",
                "assuranceLevel": 2,
                "export": { "neverExportable": false, "inBackups": true },
                "previewId": "plan-staged",
                "boundAt": 0,
            }))
            .unwrap(),
        )
        .await
        .unwrap();
    staged
}

/// The `state` of each key in an opened bundle, by key id.
fn states(opened: &impl serde::Serialize) -> std::collections::BTreeMap<String, String> {
    let v = serde_json::to_value(opened).unwrap();
    v["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            assert_eq!(
                s.get("holdUntil").is_some(),
                s["state"] == "retiring",
                "holdUntil exactly when retiring: {s}"
            );
            (
                s["keyId"].as_str().unwrap().to_string(),
                s["state"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// The `holdUntil` of each `retiring` key in an opened bundle, by key id.
fn hold_untils(opened: &impl serde::Serialize) -> std::collections::BTreeMap<String, String> {
    let v = serde_json::to_value(opened).unwrap();
    v["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|s| {
            Some((
                s["keyId"].as_str()?.to_string(),
                s["holdUntil"].as_str()?.to_string(),
            ))
        })
        .collect()
}

/// 2.0 Conformance item 8, VTI-CTX-033 item 4: a staged key goes to the
/// holder of record alone, as `state: staged`; the first release (before the
/// entry is a holder) and an export under `key-export` carry `active` keys
/// alone.
#[tokio::test]
async fn vti_ctx_034_v2_a_staged_key_goes_to_the_holder_of_record_only() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let staged = stage_key(&h, &did).await;

    let (secret, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let first = serve_v2(
        &h,
        &holder,
        v2_doc(HOLDER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(code(&first), "", "{first}");
    let got = states(&open_v2(&first, &secret));
    assert!(!got.contains_key(&staged), "not yet the holder: {got:?}");

    let (secret, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let second = serve_v2(
        &h,
        &holder,
        v2_doc(HOLDER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(code(&second), "", "{second}");
    let got = states(&open_v2(&second, &secret));
    assert_eq!(
        got.get(&staged).map(String::as_str),
        Some("staged"),
        "{got:?}"
    );
    assert_eq!(got[&vm(&did, "key-0")], "active");
    // One state for the DID, whoever asks: the version did not move.
    assert_eq!(
        first["payload"]["bundleVersion"],
        second["payload"]["bundleVersion"]
    );

    const EXPORTER: &str = "did:key:zContextExporter";
    let auth = exporter_of(&h, &did, EXPORTER, Vec::new()).await;
    let (secret, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = serve_v2(
        &h,
        &auth,
        v2_doc(EXPORTER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(code(&b), "", "{b}");
    let got = states(&open_v2(&b, &secret));
    assert!(
        !got.contains_key(&staged),
        "key-export takes active keys: {got:?}"
    );
    assert!(got.values().all(|s| s == "active"), "{got:?}");
    // 2.0 `bundleVersion` (tf#1686): kept over the DID's whole key set, so a
    // caller given the active keys alone is told the holder's version.
    assert_eq!(
        b["payload"]["bundleVersion"], second["payload"]["bundleVersion"],
        "{b}"
    );
}

/// 2.0 Conformance item 7 through the handler, after entitlement: a DID whose
/// keys cannot fit one response is `responseTooLarge`, nothing is loaded and
/// `bundleVersion` is not raised.
#[tokio::test]
async fn vti_ctx_034_v2_response_too_large_through_the_handler() {
    const EXPORTER: &str = "did:key:zContextExporter";
    let mut h = H::new().await;
    let did = level1(&h, 1).await;
    let auth = exporter_of(&h, &did, EXPORTER, Vec::new()).await;
    let template = key(&h, &vm(&did, "key-1")).await;
    for i in 0..40 {
        let mut record = template.clone();
        record.key_id = vm(&did, &format!("kem-{i}"));
        record.key_type = vta_sdk::keys::KeyType::MlKem1024;
        h.state
            .keys_ks
            .insert(crate::keys::store_key(&record.key_id), &record)
            .await
            .unwrap();
    }
    let rows = capture_audit(&mut h);
    let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = serve_v2(
        &h,
        &auth,
        v2_doc(EXPORTER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(code(&b), "vta/contexts/secrets:responseTooLarge", "{b}");
    assert!(rows.released().await.is_empty(), "nothing loaded");
    assert!(
        h.state
            .contexts_ks
            .get_raw(format!("ctx-bundle:{did}"))
            .await
            .unwrap()
            .is_none(),
        "bundleVersion not raised by a refused release"
    );
}

/// 2.0 Conformance item 1: a caller whose DID document lists ML-DSA
/// authentication methods must sign with one — refused `permissionDenied`
/// before the `sealingKey` is even decoded (L1 of #3476's review).
#[tokio::test]
async fn vti_ctx_035_v2_an_ml_dsa_caller_must_sign_with_ml_dsa() {
    use affinidi_did_common::{DID, PeerCreateKey, PeerKeyPurpose};
    use vta_signing::Signer as _;
    let h = H::new().await;
    let did = level1(&h, 1).await;
    set_context_did(&h, &did).await;
    let key = PeerCreateKey::from_multibase(
        PeerKeyPurpose::Verification,
        vta_signing::SigningSecret::ml_dsa_from_seed(vta_signing::Algorithm::MlDsa65, &[0x65; 32])
            .unwrap()
            .public_key()
            .to_multibase(),
    );
    let (peer, _) = DID::generate_peer(&[key], None).unwrap();
    let peer = peer.to_string();
    entry(
        &h,
        &peer,
        &[CONTEXT],
        vec![Capability::ContextSecretsRelease],
    )
    .await
    .unwrap();
    let auth = auth_as(&peer, Role::Initiator, &[CONTEXT]);
    // Unsigned, and with a sealingKey that would be refused: the signer
    // decides first.
    let bad = multibase::encode(Base::Base58Btc, vec![7u8; 10]);
    let b = serve_v2(&h, &auth, v2_doc(&peer, CONTEXT, &bad), true).await;
    assert_eq!(code(&b), "permissionDenied", "{b}");
    assert!(b.to_string().contains("ML-DSA"), "{b}");
}

/// A 2.0 document from `sk`'s `did:key` for [`CONTEXT`], signed, as bytes.
async fn signed_v2(h: &H, sk: &SigningKey, sealing_key: &str) -> Vec<u8> {
    let payload = json!({ "id": CONTEXT, "sealingKey": sealing_key });
    signed(h, sk, SECRETS_2_0, payload).await
}

/// A document from `sk`'s `did:key` to this VTA, signed, as bytes.
async fn signed(h: &H, sk: &SigningKey, type_uri: &str, payload: Value) -> Vec<u8> {
    let (issuer, mb) = did_key(sk);
    let vta_did = h
        .state
        .config
        .read()
        .await
        .vta_did
        .clone()
        .expect("vta_did");
    let mut doc: TrustTask<Value> = serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": type_uri,
        "issuedAt": vta_sdk::tt_time::now_rfc3339_secs(),
        "issuer": issuer,
        "recipient": vta_did,
        "payload": payload,
    }))
    .unwrap();
    let mut di = DataIntegrityProof::new(
        CryptoSuite::EddsaJcs2022,
        format!("{issuer}#{mb}"),
        "authentication".to_string(),
        None,
        Some(vta_sdk::tt_time::now_rfc3339_secs()),
        None,
    );
    let input = prepare_sign_input(&doc, &di, CryptoSuite::EddsaJcs2022).unwrap();
    di.proof_value = Some(multibase::encode(
        Base::Base58Btc,
        sk.sign(&input).to_bytes(),
    ));
    doc.proof = Some(
        serde_json::from_value::<Proof>(serde_json::to_value(&di).unwrap())
            .unwrap()
            .into(),
    );
    serde_json::to_vec(&doc).unwrap()
}

/// [`CONTEXT`] given a level-1 DID and a `did:key` holder of the capability,
/// for the spine tests.
async fn spine_holder(h: &H, seed: u8) -> (String, SigningKey, AuthClaims) {
    let did = level1(h, 1).await;
    set_context_did(h, &did).await;
    let sk = SigningKey::from_bytes(&[seed; 32]);
    let subject = did_key(&sk).0;
    entry(
        h,
        &subject,
        &[CONTEXT],
        vec![Capability::ContextSecretsRelease],
    )
    .await
    .unwrap();
    let auth = auth_as(&subject, Role::Initiator, &[CONTEXT]);
    (did, sk, auth)
}

async fn through_spine(h: &H, auth: &AuthClaims, body: &[u8]) -> Value {
    let out = crate::trust_tasks::dispatch_trust_task_core(
        &h.state,
        auth,
        body,
        crate::trust_tasks::transport::TransportConfidentiality::EndToEnd,
    )
    .await;
    serde_json::from_slice::<Value>(&out.body).expect("a response document")
}

/// 2.0 Conformance item 1 through the spine: a caller with an ML-DSA
/// authentication key is answered when that key made the proof, alone or as
/// one proof of a set (what `vta-sdk` sends), and refused when it made none or
/// its proof does not verify.
#[tokio::test]
async fn vti_ctx_035_v2_through_the_spine_an_ml_dsa_proof_may_be_one_of_a_set() {
    use vta_sdk::did_peer::{PqSignatureLevel, mint_pq_client_peer_with, pq_client_holder_key};
    for level in [PqSignatureLevel::MlDsa65, PqSignatureLevel::MlDsa87] {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        set_context_did(&h, &did).await;
        let peer = mint_pq_client_peer_with(None, level, false).unwrap();
        entry(
            &h,
            &peer.did,
            &[CONTEXT],
            vec![Capability::ContextSecretsRelease],
        )
        .await
        .unwrap();
        let auth = auth_as(&peer.did, Role::Initiator, &[CONTEXT]);
        let holder = pq_client_holder_key(&peer).unwrap();
        let vta_did = h.state.config.read().await.vta_did.clone().unwrap();
        // The answer to a fresh request whose proof set `edit` changed.
        let ask = async |edit: fn(&mut Vec<Value>)| {
            let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
            let mut doc = v2_doc(&peer.did, CONTEXT, &pk.to_multibase());
            doc.recipient = Some(vta_did.clone());
            vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &holder)
                .await
                .unwrap();
            let mut doc = serde_json::to_value(&doc).unwrap();
            let proofs = doc["proof"].as_array_mut().expect("a proof set");
            assert_eq!(proofs.len(), 2);
            assert_eq!(proofs[0]["cryptosuite"], "eddsa-jcs-2022");
            edit(proofs);
            through_spine(&h, &auth, &serde_json::to_vec(&doc).unwrap()).await
        };

        let set = ask(|_| {}).await;
        assert_eq!(code(&set), "", "{level:?}: {set}");
        assert!(set["payload"]["sealedSecrets"].is_string(), "{set}");

        let ml_dsa_alone = ask(|p| drop(p.remove(0))).await;
        assert_eq!(code(&ml_dsa_alone), "", "{level:?}: {ml_dsa_alone}");

        let classical_alone = ask(|p| p.truncate(1)).await;
        assert_eq!(code(&classical_alone), "permissionDenied");
        assert!(classical_alone.to_string().contains("ML-DSA"));

        // The Ed25519 proof still verifies; the ML-DSA one is over other bytes.
        let forged = ask(|p| p[1]["created"] = json!("2020-01-01T00:00:00Z")).await;
        assert_eq!(code(&forged), "proofInvalid", "{level:?}: {forged}");
        assert!(forged["payload"].get("sealedSecrets").is_none());
    }
}

/// 2.0 *Retries* through the spine: a duplicate is dispatched again
/// ([`reissued_on_redelivery`]) and answered from the DID's current keys, and
/// no response — no sealed bundle — is kept in the accepted-document record.
#[tokio::test]
async fn vti_ctx_035_v2_through_the_spine_a_duplicate_is_evaluated_again() {
    let h = H::new().await;
    let (did, sk, auth) = spine_holder(&h, 0x75).await;
    let (secret, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let body = signed_v2(&h, &sk, &pk.to_multibase()).await;
    let first = through_spine(&h, &auth, &body).await;
    assert_eq!(code(&first), "", "{first}");
    assert_eq!(first["payload"]["bundleVersion"], json!(1), "{first}");

    edit_key(&h, &vm(&did, "key-1"), |k| {
        k.status = vta_sdk::keys::KeyStatus::Revoked;
    })
    .await;
    let dup = through_spine(&h, &auth, &body).await;
    assert_eq!(code(&dup), "", "re-dispatched, not absorbed: {dup}");
    assert_eq!(dup["payload"]["bundleVersion"], json!(2), "{dup}");
    assert_eq!(v2_key_ids(&open_v2(&dup, &secret)), vec![vm(&did, "key-0")]);

    for (key, raw) in h.state.accepted_ids_ks.prefix_iter_raw("").await.unwrap() {
        assert!(
            !String::from_utf8_lossy(&raw).contains("sealedSecrets")
                && !String::from_utf8_lossy(&raw).contains("VTA SEALED BUNDLE"),
            "a response kept under {}",
            String::from_utf8_lossy(&key)
        );
    }
}

/// 2.0 Conformance item 1 through the spine, for a caller that signs with
/// Ed25519 alone: refused when its document also lists an ML-DSA JWK, or an
/// `AKP` JWK that cannot be read, under `authentication`, and the refusal
/// names that method. The same caller without that method is answered.
#[tokio::test]
async fn vti_ctx_035_v2_through_the_spine_a_jwk_authentication_key_is_read() {
    use affinidi_crypto::ml_dsa::{ParameterSet, public_jwk};
    let h = H::new().await;
    let did = level1(&h, 1).await;
    set_context_did(&h, &did).await;
    let vta_did = h.state.config.read().await.vta_did.clone().unwrap();
    let key = ParameterSet::MlDsa87.generate(Some(&[0x5a; 32]));
    let ml_dsa = json!(public_jwk(ParameterSet::MlDsa87, &key.public_bytes).unwrap());
    let mut without_pub = ml_dsa.clone();
    without_pub.as_object_mut().unwrap().remove("pub");
    let mut unknown_alg = ml_dsa.clone();
    unknown_alg["alg"] = json!("ML-DSA-99");

    for (host, jwk) in [
        ("classical", None),
        ("ml-dsa", Some(ml_dsa)),
        ("without-pub", Some(without_pub)),
        ("unknown-alg", Some(unknown_alg)),
    ] {
        let caller = format!("did:web:{host}.example");
        let (seed_did, seed, _) = vta_sdk::did_key::generate_did_key().unwrap();
        let mut document = json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": caller,
            "verificationMethod": [{
                "id": format!("{caller}#key-0"), "type": "Multikey", "controller": caller,
                "publicKeyMultibase": seed_did.strip_prefix("did:key:").unwrap(),
            }],
            "authentication": [format!("{caller}#key-0")],
        });
        if let Some(jwk) = &jwk {
            let pq = json!({
                "id": format!("{caller}#pq"), "type": "JsonWebKey", "controller": caller,
                "publicKeyJwk": jwk,
            });
            document["verificationMethod"]
                .as_array_mut()
                .unwrap()
                .push(pq);
            document["authentication"]
                .as_array_mut()
                .unwrap()
                .push(json!(format!("{caller}#pq")));
        }
        let mut resolver = h.state.did_resolver.clone().unwrap();
        resolver
            .add_did_document(&caller, serde_json::from_value(document).unwrap())
            .await;
        entry(
            &h,
            &caller,
            &[CONTEXT],
            vec![Capability::ContextSecretsRelease],
        )
        .await
        .unwrap();

        let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
        let mut doc = v2_doc(&caller, CONTEXT, &pk.to_multibase());
        doc.recipient = Some(vta_did.clone());
        let holder =
            vta_sdk::trust_task_sign::HolderKey::new(format!("{caller}#key-0"), seed).unwrap();
        vta_sdk::trust_task_sign::sign_in_place_with(&mut doc, &holder)
            .await
            .unwrap();
        let auth = auth_as(&caller, Role::Initiator, &[CONTEXT]);
        let answer = through_spine(&h, &auth, &serde_json::to_vec(&doc).unwrap()).await;
        if jwk.is_none() {
            assert_eq!(code(&answer), "", "{host}: {answer}");
            assert!(answer["payload"]["sealedSecrets"].is_string(), "{answer}");
        } else {
            assert_eq!(code(&answer), "permissionDenied", "{host}: {answer}");
            assert!(answer.to_string().contains(&format!("{caller}#pq")));
        }
    }
}

/// The policy gate applies to 2.0 dispatched through the spine: a rule that
/// denies is answered before the handler, and nothing is released.
#[tokio::test]
async fn vti_ctx_036_v2_through_the_spine_the_policy_gate_applies() {
    let h = H::new().await;
    let (_, sk, auth) = spine_holder(&h, 0x76).await;
    h.state.config.write().await.policy.enforcement = true;
    crate::policy::storage::store_policy(
        &h.state.policy_ks,
        &crate::policy::types::PolicyModule {
            id: "deny".into(),
            name: "deny".into(),
            description: None,
            module: "package vta.policy\nimport rego.v1\ndecision := {\"decision\": \"deny\", \
                     \"explanation\": \"blocked\"}"
                .into(),
            applies_to: vec![],
            priority: 0,
            enabled: true,
            version: 1,
            created_at: "2026-01-01T00:00:00Z".into(),
            updated_at: "2026-01-01T00:00:00Z".into(),
            ext: serde_json::Value::Null,
        },
    )
    .await
    .unwrap();
    let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = through_spine(&h, &auth, &signed_v2(&h, &sk, &pk.to_multibase()).await).await;
    assert_ne!(code(&b), "", "the gate refused: {b}");
    assert!(b["payload"].get("sealedSecrets").is_none(), "{b}");
}

/// S1 of #3476's review: a `sealingKey` record, and the nonce rows of the
/// bundles sealed to it, are kept while its document can be accepted, and
/// swept once it cannot.
#[tokio::test]
async fn vti_ctx_035_v2_sealing_key_records_are_swept_after_acceptance() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let doc = v2_doc(HOLDER, CONTEXT, &pk.to_multibase());
    assert_eq!(code(&serve_v2(&h, &holder, doc.clone(), true).await), "");
    assert_eq!(code(&serve_v2(&h, &holder, doc, true).await), "");
    let ks = &h.state.sealed_nonces_ks;
    let count =
        |prefix: &'static str| async move { ks.prefix_iter_raw(prefix).await.unwrap().len() };
    assert_eq!(count("sealing-key:").await, 1);
    let nonces = count("sealed-nonce:").await;
    assert!(nonces >= 2, "one nonce row per seal: {nonces}");

    let now = crate::clock::now_secs();
    assert_eq!(
        crate::trust_tasks::sweep_sealing_keys(ks, now)
            .await
            .unwrap(),
        0,
        "kept while the document can be accepted"
    );
    assert_eq!(
        crate::trust_tasks::sweep_sealing_keys(ks, now + 31 * 24 * 3600)
            .await
            .unwrap(),
        1
    );
    assert_eq!(count("sealing-key:").await, 0);
    assert_eq!(count("sealed-nonce:").await, nonces - 2);
}

/// L3, L4 of #3476's review: `bundleVersion` is raised only by `commit`, after
/// the seal, and only for the key state the release was decided on — a state
/// that changed meanwhile discards the release and raises nothing.
#[tokio::test]
async fn vti_ctx_035_v2_a_state_changed_before_commit_raises_nothing() {
    use crate::operations::context_secrets_release::{Refused, Released, commit};
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    assert!(fetch(&h, &holder).await.0.is_ok());

    let d = deps(&h);
    let answer = answer(&h, &holder).await;
    let plan = authorize(
        &d,
        &holder,
        CONTEXT,
        ExportChannel::EndToEnd("didcomm"),
        RequestVersion::V2,
        answer,
        NODE_DID,
    )
    .await
    .unwrap();
    assert_eq!(plan.bundle_version(), 1);
    // The DID's key state changes after the decision (a key is staged), in a
    // way that leaves the planned keys deliverable: the commit re-reads the
    // state and refuses.
    stage_key(&h, &did).await;
    let Released {
        did: released_did,
        digest,
        commit: c,
        ..
    } = deliver(&d, &holder, plan)
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));
    assert!(matches!(
        commit(&d, &holder, &released_did, &digest, c).await,
        Err(Refused::Internal)
    ));
    // The next release is the first to raise it.
    let (secret, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = serve_v2(
        &h,
        &holder,
        v2_doc(HOLDER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(b["payload"]["bundleVersion"], json!(2), "{b}");
    assert!(v2_key_ids(&open_v2(&b, &secret)).contains(&vm(&did, "key-9")));
}

/// Write `key_id`'s place in a planned rotation of `did`.
async fn schedule(h: &H, did: &str, key_id: &str, side: &str, switch_at: i64, overlap_until: i64) {
    h.state
        .keys_ks
        .insert_raw(
            format!(
                "{}{key_id}",
                crate::operations::dids::role_keys::SCHEDULE_PREFIX
            ),
            serde_json::to_vec(&json!({
                "keyId": key_id,
                "did": did,
                "role": "operational",
                "rotationId": "rotation-1",
                "side": side,
                "counterpart": vm(did, "key-0"),
                "startedInVersionId": "1-Qm",
                "cacheHorizonAt": switch_at,
                "switchAt": switch_at,
                "overlapUntil": overlap_until,
                "autoRetire": false,
            }))
            .unwrap(),
        )
        .await
        .unwrap();
}

/// A planned rotation in progress refuses nothing (CONVENTIONS §10.2, §22.3):
/// its `staged` successor goes to the holder of record as `state: staged`, its
/// `retiring` predecessor — not a `messaging` key, so it has no decryption hold
/// (CONVENTIONS §8) — is withheld, and an
/// export under `key-export` takes the `active` keys alone, never an internal
/// error.
#[tokio::test]
async fn vti_ctx_034_v2_a_planned_rotation_in_progress_refuses_nothing() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let staged = stage_key(&h, &did).await;
    let now = crate::clock::now_secs();
    schedule(
        &h,
        &did,
        &staged,
        "successor",
        now + 86_400,
        now + 2 * 86_400,
    )
    .await;
    schedule(
        &h,
        &did,
        &vm(&did, "key-1"),
        "predecessor",
        now - 60,
        now + 86_400,
    )
    .await;

    let (secret, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let first = serve_v2(
        &h,
        &holder,
        v2_doc(HOLDER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(code(&first), "", "{first}");
    let got = states(&open_v2(&first, &secret));
    assert_eq!(
        got.keys().cloned().collect::<Vec<_>>(),
        vec![vm(&did, "key-0")]
    );

    let (secret, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let second = serve_v2(
        &h,
        &holder,
        v2_doc(HOLDER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(code(&second), "", "{second}");
    let got = states(&open_v2(&second, &secret));
    assert_eq!(
        got.get(&staged).map(String::as_str),
        Some("staged"),
        "{got:?}"
    );
    assert!(
        !got.contains_key(&vm(&did, "key-1")),
        "retiring withheld: {got:?}"
    );

    const EXPORTER: &str = "did:key:zContextExporter";
    let auth = exporter_of(&h, &did, EXPORTER, Vec::new()).await;
    let (secret, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = serve_v2(
        &h,
        &auth,
        v2_doc(EXPORTER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(code(&b), "", "{b}");
    assert_eq!(v2_key_ids(&open_v2(&b, &secret)), vec![vm(&did, "key-0")]);

    // Past the predecessor's `overlapUntil` it is `retired`: withdrawn.
    schedule(
        &h,
        &did,
        &vm(&did, "key-1"),
        "predecessor",
        now - 120,
        now - 60,
    )
    .await;
    let (secret, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = serve_v2(
        &h,
        &holder,
        v2_doc(HOLDER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(code(&b), "", "{b}");
    assert!(!states(&open_v2(&b, &secret)).contains_key(&vm(&did, "key-1")));
}

/// Mark `keys` of `did` as removed by the unfinished plan `plan`.
async fn mark_leaving(h: &H, did: &str, plan: &str, keys: &[&str]) {
    crate::operations::dids::role_keys::mark_keys_pending_retirement(
        &h.state.keys_ks,
        plan,
        did,
        keys,
        crate::clock::now_secs(),
    )
    .await
    .unwrap();
}

/// 2.0 *Conformance* item 8: while a change that removes keys the DID's
/// document still lists is unfinished, and no active key serves their use, the
/// release is the framework's `unavailable` — never a bundle without them, to
/// the holder of record and under `key-export` alike. No `bundleVersion` is
/// used, and once the change is given up the same keys are released again.
#[tokio::test]
async fn an_unfinished_change_answers_unavailable_never_an_incomplete_bundle() {
    for leaving in [&["key-0", "key-1"][..], &["key-0"], &["key-1"]] {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let holder = holder_of(&h, &did).await;
        const EXPORTER: &str = "did:key:zContextExporter";
        let exporter = exporter_of(&h, &did, EXPORTER, Vec::new()).await;
        let before = opened_by(&h, &holder, HOLDER).await;
        let ids: Vec<String> = leaving.iter().map(|k| vm(&did, k)).collect();
        let ids: Vec<&str> = ids.iter().map(String::as_str).collect();
        hold_plan(&h, &did, "plan-unfinished", "removeKey", ids[0]).await;
        mark_leaving(&h, &did, "plan-unfinished", &ids).await;
        for (auth, subject) in [(&holder, HOLDER), (&exporter, EXPORTER)] {
            let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
            let b = serve_v2(&h, auth, v2_doc(subject, CONTEXT, &pk.to_multibase()), true).await;
            assert_eq!(code(&b), "unavailable", "{leaving:?} {subject}: {b}");
        }
        for id in &ids {
            h.state
                .keys_ks
                .remove(format!(
                    "{}{id}",
                    crate::operations::dids::role_keys::RETIRE_PENDING_PREFIX
                ))
                .await
                .unwrap();
        }
        let after = opened_by(&h, &holder, HOLDER).await;
        assert_eq!(states(&after), states(&before));
        assert_eq!(after["bundleVersion"], before["bundleVersion"]);
    }
}

/// 2.0 *Conformance* item 8: one of several keys counts too. The identity has
/// two key-agreement keys and the document lists both, so a bundle without one
/// would read as "destroy it": while a change removes it nobody is answered.
/// An `attestation` key is released to no one, so a change to it stops nobody.
#[tokio::test]
async fn an_unfinished_change_to_one_of_several_keys_answers_unavailable() {
    let h = H::new().await;
    let sa = Caller::super_admin();
    let did = h.with_didcomm(&sa).await;
    h.set(&sa, json!({ "did": did, "posture": "hybrid" })).await;
    let document = h.document(&did).await;
    let agreement = listed(&document, "keyAgreement");
    assert_eq!(agreement.len(), 2, "{document}");
    let holder = holder_of(&h, &did).await;
    const EXPORTER: &str = "did:key:zContextExporter";
    let exporter = exporter_of(&h, &did, EXPORTER, Vec::new()).await;
    let callers = [(&holder, HOLDER), (&exporter, EXPORTER)];
    let before = states(&opened_by(&h, &holder, HOLDER).await);
    assert!(
        agreement.iter().all(|k| before.contains_key(k)),
        "{before:?}"
    );

    let attestation = document["keyRoles"]["attestation"][0].as_str().unwrap();
    assert!(!before.contains_key(attestation), "{before:?}");
    hold_plan(&h, &did, "plan-attestation", "removeKey", attestation).await;
    mark_leaving(&h, &did, "plan-attestation", &[attestation]).await;
    for (auth, subject) in callers {
        assert_eq!(states(&opened_by(&h, auth, subject).await), before);
    }

    hold_plan(&h, &did, "plan-unfinished", "removeKey", &agreement[0]).await;
    mark_leaving(&h, &did, "plan-unfinished", &[&agreement[0]]).await;
    for (auth, subject) in callers {
        let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
        let b = serve_v2(&h, auth, v2_doc(subject, CONTEXT, &pk.to_multibase()), true).await;
        assert_eq!(code(&b), "unavailable", "{subject}: {b}");
    }
}

/// A key a revocation removes is withheld without refusing the rest: the
/// holder must stop using it, whatever its document still lists.
#[tokio::test]
async fn a_key_a_revocation_is_removing_is_withheld_and_the_rest_released() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let key_id = vm(&did, "key-1");
    mark_leaving(&h, &did, "plan-removal", &[&key_id]).await;
    hold_revocation(&h, &did, &key_id).await;
    let got = states(&opened_by(&h, &holder, HOLDER).await);
    assert_eq!(got.keys().collect::<Vec<_>>(), vec![&vm(&did, "key-0")]);
}

/// A mark no plan owns — a revocation that lapsed, or marks a restore brought
/// back without their plans — does not end by itself, so it stops nobody else:
/// the marked key is withheld, the rest is released, and the operator is told
/// what to do. Lifted, the key is released again.
#[tokio::test]
async fn an_orphaned_mark_withholds_its_key_and_releases_the_rest() {
    use crate::operations::dids::{plans::PlanStore, role_keys::RETIRE_PENDING_PREFIX};
    for readable in [true, false] {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let holder = holder_of(&h, &did).await;
        let key_id = vm(&did, "key-1");
        let mark = format!("{RETIRE_PENDING_PREFIX}{key_id}");
        if readable {
            hold_revocation(&h, &did, &key_id).await;
            mark_leaving(&h, &did, "plan-removal", &[&key_id]).await;
            let plans = PlanStore::new(&h.state.dids_plans_ks);
            assert!(plans.get("plan-removal").await.unwrap().is_some());
            let rows = h.state.dids_plans_ks.prefix_iter_raw("").await.unwrap();
            for (row, _) in rows {
                h.state.dids_plans_ks.remove(row).await.unwrap();
            }
        } else {
            let raw = b"{}".to_vec();
            h.state.keys_ks.insert_raw(mark.clone(), raw).await.unwrap();
        }
        let got = states(&opened_by(&h, &holder, HOLDER).await);
        assert_eq!(got.keys().collect::<Vec<_>>(), vec![&vm(&did, "key-0")]);
        let rows = h.state.audit_ks.prefix_iter_raw("").await.unwrap();
        let audited: String = rows
            .iter()
            .map(|(_, raw)| String::from_utf8_lossy(raw).into_owned())
            .collect();
        assert!(audited.contains("did.keys.retirementKept"), "{audited}");
        assert!(
            audited.contains(&format!("vta key-roles marks lift {key_id}")),
            "{audited}"
        );

        h.state.keys_ks.remove(mark).await.unwrap();
        assert_eq!(states(&opened_by(&h, &holder, HOLDER).await).len(), 2);
    }
}

/// The plan `plan-removal`: a revocation of `key_id`.
async fn hold_revocation(h: &H, did: &str, key_id: &str) {
    hold_plan(h, did, "plan-removal", "revokeKey", key_id).await;
}

/// The plan `plan`, whose change does `op` to `key_id`.
async fn hold_plan(h: &H, did: &str, plan: &str, op: &str, key_id: &str) {
    crate::operations::dids::plans::PlanStore::new(&h.state.dids_plans_ks)
        .preview_with_id(
            vta_key_roles::plan::PlanDraft {
                type_uri: vta_sdk::trust_tasks::TASK_VTA_DIDS_KEYS_REVOKE_1_5.into(),
                subject: vta_key_roles::plan::PlanSubject::Identity {
                    did: did.to_string(),
                },
                caller: "did:key:z6MkInitiator".into(),
                roles: vec![vta_sdk::specs::vta::dids::create::v1_5::IdentityKeyRole::Messaging],
                assurance_level: vta_sdk::key_assurance::KeyAssuranceLevel::RoleSeparated,
                request_digest: "sha256:revocation".into(),
                base_version_id: None,
                identity_keys: Vec::new(),
                preview: json!({ "changes": [{ "op": op, "verificationMethod": key_id }] }),
                pending_keys: Vec::new(),
            },
            plan.into(),
            None,
            crate::clock::now_secs(),
            3_600,
        )
        .await
        .unwrap();
}

// ── The decryption hold (VTI-KEY-236, VTI-CTX-033 item 4) ──

/// Bind `key_id` to the `messaging` role of `did`.
async fn bind_messaging(h: &H, did: &str, key_id: &str) {
    h.state
        .keys_ks
        .insert_raw(
            format!(
                "{}{key_id}",
                crate::operations::dids::role_keys::BINDING_PREFIX
            ),
            serde_json::to_vec(&json!({
                "keyId": key_id,
                "did": did,
                "role": "messaging",
                "slot": "current",
                "assuranceLevel": 2,
                "export": { "neverExportable": false, "inBackups": true },
                "previewId": "plan-messaging",
                "boundAt": 0,
            }))
            .unwrap(),
        )
        .await
        .unwrap();
}

/// A level-1 identity whose `key-1` is a `messaging` key, [`HOLDER`] its
/// holder of record (after one release), and `key-1` then removed by a
/// published entry: its record out of force and, when `hold_until` is given,
/// its decryption hold recorded for `holders` (`None`: the holder's own
/// entry). Returns the DID, the holder's claims and its `entryId`.
async fn removed_messaging_key(
    h: &H,
    hold_until: Option<i64>,
    holders: Option<Vec<String>>,
) -> (String, AuthClaims, String) {
    removed_messaging_key_in(h, 1, hold_until, holders).await
}

/// [`removed_messaging_key`] on an identity with `pre_rotation_count`
/// pre-rotation keys.
async fn removed_messaging_key_in(
    h: &H,
    pre_rotation_count: u32,
    hold_until: Option<i64>,
    holders: Option<Vec<String>>,
) -> (String, AuthClaims, String) {
    let did = level1(h, pre_rotation_count).await;
    let holder = holder_of(h, &did).await;
    if pre_rotation_count == 0 {
        // Without pre-rotation `#key-0` is the log's update authority, which
        // is never released: withdrawn here, so `#key-1` is the DID's only
        // releasable key.
        edit_key(h, &vm(&did, "key-0"), |k| {
            k.status = vta_sdk::keys::KeyStatus::Revoked
        })
        .await;
    }
    let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let first = serve_v2(
        h,
        &holder,
        v2_doc(HOLDER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(code(&first), "", "{first}");
    let entry_id = held(h, &did).await[0].entry.clone();
    let key_id = vm(&did, "key-1");
    bind_messaging(h, &did, &key_id).await;
    let public_key = key(h, &key_id).await.public_key;
    edit_key(h, &key_id, |k| k.status = vta_sdk::keys::KeyStatus::Revoked).await;
    if let Some(hold_until) = hold_until {
        let hold = crate::operations::dids::role_keys::DecryptionHold {
            key_id: key_id.clone(),
            did: did.clone(),
            public_key,
            preview_id: "plan-removal".into(),
            published_at: hold_until - 86_400,
            hold_until,
            holders: holders.unwrap_or_else(|| vec![entry_id.clone()]),
        };
        h.state
            .keys_ks
            .insert(
                format!(
                    "{}{key_id}",
                    crate::operations::dids::role_keys::HOLD_PREFIX
                ),
                &hold,
            )
            .await
            .unwrap();
    }
    (did, holder, entry_id)
}

/// Serve `auth` a 2.0 release and open it.
async fn opened_by(h: &H, auth: &AuthClaims, subject: &str) -> serde_json::Value {
    let (secret, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = serve_v2(h, auth, v2_doc(subject, CONTEXT, &pk.to_multibase()), true).await;
    assert_eq!(code(&b), "", "{b}");
    serde_json::to_value(open_v2(&b, &secret)).unwrap()
}

/// VTI-KEY-236 item 2, VTI-CTX-033 item 4: before its `holdUntil`, a removed
/// `messaging` key goes to its holder of record, as `retiring`, with the
/// `holdUntil` recorded when the removing entry was published.
#[tokio::test]
async fn vti_key_236_vti_ctx_033_the_hold_is_released_to_the_holder_before_hold_until() {
    let h = H::new().await;
    let hold_until = crate::clock::now_secs() + 3_600;
    let (did, holder, _) = removed_messaging_key(&h, Some(hold_until), None).await;
    let opened = opened_by(&h, &holder, HOLDER).await;
    let got = states(&opened);
    assert_eq!(got[&vm(&did, "key-1")], "retiring", "{got:?}");
    assert_eq!(got[&vm(&did, "key-0")], "active", "{got:?}");
    assert_eq!(
        hold_untils(&opened)[&vm(&did, "key-1")],
        crate::clock::unix_rfc3339_secs(hold_until),
        "the recorded holdUntil, read from the live record"
    );
}

/// VTI-KEY-236, 2.0 Conformance item 4: at and after its `holdUntil` the key
/// is `retired`, withdrawn, and released to no one, the holder of record
/// included — through the release and at the custody door alike.
#[tokio::test]
async fn vti_key_236_vti_ctx_033_the_hold_is_refused_after_hold_until() {
    let h = H::new().await;
    let (did, holder, _) = removed_messaging_key(&h, Some(crate::clock::now_secs()), None).await;
    let got = states(&opened_by(&h, &holder, HOLDER).await);
    assert!(
        !got.contains_key(&vm(&did, "key-1")),
        "past its hold: {got:?}"
    );
    let record = key(&h, &vm(&did, "key-1")).await;
    assert!(
        !crate::operations::key_custody::in_decryption_hold(
            &h.state.keys_ks,
            &record,
            crate::clock::now_secs()
        )
        .await
    );
}

/// VTI-KEY-236 item 2, VTI-CTX-033 item 4: during the hold the key goes to a
/// holder of record the hold names and to no other party, whatever its
/// authority: not to a holder of record the hold does not name (it became one
/// after the removal), not to an entitled entry that is not a holder of
/// record, and not under `key-export`.
#[tokio::test]
async fn vti_key_236_vti_ctx_033_the_hold_is_refused_to_a_non_holder() {
    let h = H::new().await;
    let hold_until = crate::clock::now_secs() + 3_600;
    let (did, holder, _) =
        removed_messaging_key(&h, Some(hold_until), Some(vec!["another-entry".into()])).await;
    let got = states(&opened_by(&h, &holder, HOLDER).await);
    assert!(
        !got.contains_key(&vm(&did, "key-1")),
        "a holder the hold does not name: {got:?}"
    );

    // An entitled entry not (yet) a holder of record: the first release.
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let key_id = vm(&did, "key-1");
    bind_messaging(&h, &did, &key_id).await;
    let public_key = key(&h, &key_id).await.public_key;
    edit_key(&h, &key_id, |k| {
        k.status = vta_sdk::keys::KeyStatus::Revoked
    })
    .await;
    h.state
        .keys_ks
        .insert(
            format!(
                "{}{key_id}",
                crate::operations::dids::role_keys::HOLD_PREFIX
            ),
            &crate::operations::dids::role_keys::DecryptionHold {
                key_id: key_id.clone(),
                did: did.clone(),
                public_key,
                preview_id: "plan-removal".into(),
                published_at: hold_until - 86_400,
                hold_until,
                holders: vec!["some-entry".into()],
            },
        )
        .await
        .unwrap();
    let got = states(&opened_by(&h, &holder, HOLDER).await);
    assert!(
        !got.contains_key(&key_id),
        "not a holder of record: {got:?}"
    );

    // Under `key-export`: active keys alone.
    let h = H::new().await;
    let (did, _, _) = removed_messaging_key(&h, Some(hold_until), None).await;
    const EXPORTER: &str = "did:key:zContextExporter";
    let auth = exporter_of(&h, &did, EXPORTER, Vec::new()).await;
    let got = states(&opened_by(&h, &auth, EXPORTER).await);
    assert!(!got.contains_key(&vm(&did, "key-1")), "key-export: {got:?}");
    assert!(got.values().all(|s| s == "active"), "{got:?}");
}

/// VTI-KEY-236: a key revoked for compromise has no hold and is released to
/// no party, the holder of record included, ever. A revocation records no
/// hold row (`role_keys`' activation tests); with none, the revoked
/// `messaging` key is never in a bundle and the custody door never admits it.
#[tokio::test]
async fn vti_key_236_a_revoked_key_is_refused_always() {
    let h = H::new().await;
    let (did, holder, _) = removed_messaging_key(&h, None, None).await;
    let got = states(&opened_by(&h, &holder, HOLDER).await);
    assert!(!got.contains_key(&vm(&did, "key-1")), "revoked: {got:?}");
    let record = key(&h, &vm(&did, "key-1")).await;
    assert!(
        !crate::operations::key_custody::in_decryption_hold(
            &h.state.keys_ks,
            &record,
            crate::clock::now_secs()
        )
        .await
    );
    // Nor a hold row recorded for other material (the key a revocation for
    // compromise took out at the same id is not the one the hold was for).
    let h = H::new().await;
    let (did, holder, entry) =
        removed_messaging_key(&h, Some(crate::clock::now_secs() + 3_600), None).await;
    edit_key(&h, &vm(&did, "key-1"), |k| {
        k.public_key = "z6LSother".into()
    })
    .await;
    let _ = entry;
    let got = states(&opened_by(&h, &holder, HOLDER).await);
    assert!(!got.contains_key(&vm(&did, "key-1")), "{got:?}");
}

/// VTI-KEY-236 items 3 and 4: the hold is decryption only, and only through
/// `vta/contexts/secrets/2.0`. During it the key is released as `retiring`
/// (which 2.0 defines as decrypt-only: the holder MUST NOT sign or encrypt
/// with it), and every other door treats it as retired: an export, a signing
/// use, and the VTA's own derivation for use (its own decryption).
#[tokio::test]
async fn vti_key_236_the_hold_is_decrypt_only() {
    use crate::operations::key_custody;
    let h = H::new().await;
    let (did, holder, _) =
        removed_messaging_key(&h, Some(crate::clock::now_secs() + 3_600), None).await;
    let key_id = vm(&did, "key-1");
    assert_eq!(
        states(&opened_by(&h, &holder, HOLDER).await)[&key_id],
        "retiring"
    );
    let record = key(&h, &key_id).await;
    assert!(
        key_custody::in_decryption_hold(&h.state.keys_ks, &record, crate::clock::now_secs()).await
    );
    let sa = Caller::super_admin();
    // Every use but the release refuses it, whatever the caller's authority.
    assert!(
        key_custody::require_key_in_force(
            &h.state.keys_ks,
            &h.state.audit_sink,
            &sa.auth.did,
            &key_id,
            "test"
        )
        .await
        .is_err(),
        "in force for nothing"
    );
    assert!(
        key_custody::require_key_use(
            &h.state.keys_ks,
            &h.state.audit_sink,
            &sa.auth.did,
            &key_id,
            vta_key_roles::key_use::KeyUse::GeneralSigning,
            "test"
        )
        .await
        .is_err(),
        "signs nothing"
    );
    assert!(
        key_custody::derive_record_key(
            &h.state.contexts_ks,
            &h.state.keys_ks,
            &h.state.key_engine,
            &h.state.audit_sink,
            &sa.auth.did,
            &record,
            "test"
        )
        .await
        .is_err(),
        "the VTA does not decrypt with it"
    );
    assert!(
        crate::operations::keys::release_key_secret(
            &h.state.keys_ks,
            &h.state.imported_ks,
            &h.state.contexts_ks,
            &h.state.key_engine,
            &h.state.audit_sink,
            &sa.auth,
            &key_id,
            "test",
            None,
            None,
            key_custody::InForce::Strict,
        )
        .await
        .is_err(),
        "no export releases it"
    );
}

/// CONVENTIONS §8 "`holdUntil`" items 2 and 3, VTI-CTX-033 item 4: a
/// `messaging` predecessor past its switch whose removal is not yet published
/// is `retiring`, released to the holder of record with its planned hold
/// (`overlapUntil` plus the cache horizon) — past that planned hold too, while
/// no removal is published — and withheld from everyone else.
#[tokio::test]
async fn vti_key_236_a_retiring_messaging_predecessor_carries_its_planned_hold() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let _ = opened_by(&h, &holder, HOLDER).await;
    let key_id = vm(&did, "key-1");
    bind_messaging(&h, &did, &key_id).await;
    let now = crate::clock::now_secs();
    for overlap_until in [now + 600, now - 60] {
        schedule(&h, &did, &key_id, "predecessor", now - 120, overlap_until).await;
        let opened = opened_by(&h, &holder, HOLDER).await;
        assert_eq!(states(&opened)[&key_id], "retiring");
        assert_eq!(
            hold_untils(&opened)[&key_id],
            crate::clock::unix_rfc3339_secs(
                overlap_until + vta_key_roles::rotate::VERIFIER_CACHE_CAP_SECS
            )
        );
    }
    const EXPORTER: &str = "did:key:zContextExporter";
    let auth = exporter_of(&h, &did, EXPORTER, Vec::new()).await;
    assert!(!states(&opened_by(&h, &auth, EXPORTER).await).contains_key(&key_id));
}

/// CONVENTIONS §8 "`holdUntil`" item 2: where the document names a mediator,
/// the planned hold also covers the messages that can still wait there.
#[tokio::test]
async fn vti_key_236_a_planned_hold_covers_messages_waiting_at_a_mediator() {
    let h = H::new().await;
    let did = level1_with_services(
        &h,
        1,
        Some(vec![json!({
            "id": "#didcomm", "type": "DIDCommMessaging",
            "serviceEndpoint": [{ "uri": "did:web:mediator.example", "accept": ["didcomm/v2"] }],
        })]),
    )
    .await
    .did;
    let holder = holder_of(&h, &did).await;
    let _ = opened_by(&h, &holder, HOLDER).await;
    let key_id = vm(&did, "key-1");
    bind_messaging(&h, &did, &key_id).await;
    let now = crate::clock::now_secs();
    schedule(&h, &did, &key_id, "predecessor", now - 120, now + 600).await;
    assert_eq!(
        hold_untils(&opened_by(&h, &holder, HOLDER).await)[&key_id],
        crate::clock::unix_rfc3339_secs(
            now + 600
                + vta_key_roles::rotate::VERIFIER_CACHE_CAP_SECS
                + vta_key_roles::rotate::UNKNOWN_DELIVERY_WAIT_SECS
        )
    );
}

/// 2.0 *Conformance* item 4, VTI-CTX-033: a DID whose only key not withdrawn is
/// in a decryption hold the requester is not named in is answered with an
/// empty `secrets` array — no releasable material — never
/// `failedPrecondition`, which would tell a working holder to destroy its keys.
#[tokio::test]
async fn vti_ctx_033_a_hold_for_another_holder_is_an_empty_answer_not_failed_precondition() {
    let h = H::new().await;
    let (_, holder, _) = removed_messaging_key_in(
        &h,
        0,
        Some(crate::clock::now_secs() + 3_600),
        Some(vec!["another-entry".into()]),
    )
    .await;
    let got = states(&opened_by(&h, &holder, HOLDER).await);
    assert!(got.is_empty(), "{got:?}");

    // Once the hold has passed, every key is withdrawn: `failedPrecondition`.
    let h = H::new().await;
    let (_, holder, _) =
        removed_messaging_key_in(&h, 0, Some(crate::clock::now_secs()), None).await;
    let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = serve_v2(
        &h,
        &holder,
        v2_doc(HOLDER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(code(&b), "vta/contexts/secrets:failedPrecondition", "{b}");
}

/// 2.0 *Conformance* item 4, VTI-CTX-033 (#3476 review, L5): a `messaging`
/// predecessor past its `overlapUntil` whose removal is being published (its
/// retirement pending) is withheld, not counted withdrawn: a DID whose only
/// other key is withdrawn is answered `unavailable` until the change is
/// finished, never `failedPrecondition` — its hold is recorded only once the
/// change is.
#[tokio::test]
async fn vti_ctx_033_a_pending_messaging_retirement_past_overlap_is_not_withdrawn() {
    let h = H::new().await;
    let did = level1(&h, 0).await;
    let holder = holder_of(&h, &did).await;
    // `#key-0` is the log's update authority, never released: withdrawn.
    edit_key(&h, &vm(&did, "key-0"), |k| {
        k.status = vta_sdk::keys::KeyStatus::Revoked
    })
    .await;
    let _ = opened_by(&h, &holder, HOLDER).await;
    let key_id = vm(&did, "key-1");
    bind_messaging(&h, &did, &key_id).await;
    let now = crate::clock::now_secs();
    schedule(&h, &did, &key_id, "predecessor", now - 600, now - 60).await;
    hold_plan(&h, &did, "plan-routine", "removeKey", &key_id).await;
    mark_leaving(&h, &did, "plan-routine", &[&key_id]).await;
    let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = serve_v2(
        &h,
        &holder,
        v2_doc(HOLDER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(code(&b), "unavailable", "withheld, not released: {b}");

    // A revocation's pending removal records no hold (#3476 re-review,
    // LOW-4): the key is withdrawn, and with every other key withdrawn the
    // DID answers `failedPrecondition`.
    hold_revocation(&h, &did, &key_id).await;
    mark_leaving(&h, &did, "plan-removal", &[&key_id]).await;
    let (_, pk) = vta_sdk::sealed_transfer::generate_mlkem1024_keypair();
    let b = serve_v2(
        &h,
        &holder,
        v2_doc(HOLDER, CONTEXT, &pk.to_multibase()),
        true,
    )
    .await;
    assert_eq!(code(&b), "vta/contexts/secrets:failedPrecondition", "{b}");
}

// ── The SDK's 2.0 client against the handler ──

/// A `did:key` party: its DID and its multibase seed.
fn sdk_party() -> (String, String) {
    let (did, seed, _) = vta_sdk::did_key::generate_did_key().unwrap();
    (did, seed)
}

/// The SDK's detached client, signing as a fresh `did:key` and taking replies
/// only from `vta`.
fn sdk_tasks(vta: &(String, String)) -> vta_sdk::client::detached::DetachedTrustTasks {
    let (client_did, client_seed) = sdk_party();
    vta_sdk::client::detached::DetachedTrustTasks::new(vta_sdk::client::ClientIdentity {
        client_did,
        private_key_multibase: client_seed,
        vta_did: vta.0.clone(),
        verification_method: None,
        ml_dsa_65: None,
    })
}

/// The handler's answer `body` (a `#response` or a `trust-task-error`) as the
/// VTA's signed reply to `request`, signed by `vta`.
async fn signed_reply_to(
    request: &vta_sdk::client::detached::DetachedRequest,
    vta: &(String, String),
    body: &Value,
) -> Value {
    let req: TrustTask<Value> = serde_json::from_value(request.document().clone()).unwrap();
    let mut resp = req.respond_with(
        format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        body["payload"].clone(),
    );
    if let Some(t) = body["type"].as_str()
        && !t.ends_with("#response")
    {
        resp.type_uri = t.parse().unwrap();
    }
    resp.issuer = Some(vta.0.clone());
    resp.recipient = req.issuer.clone();
    let fragment = vta.0.trim_start_matches("did:key:");
    let key =
        vta_sdk::trust_task_sign::HolderKey::new(format!("{}#{fragment}", vta.0), vta.1.clone())
            .unwrap();
    vta_sdk::trust_task_sign::sign_in_place_with(&mut resp, &key)
        .await
        .unwrap();
    serde_json::to_value(&resp).unwrap()
}

/// A release asked for through `vta_sdk`'s public detached client — its own
/// sealing key in the request, the handler's answer signed back as the VTA's
/// reply — and opened by the SDK's producer-side checks: #3476's handler and
/// its client, end to end but for the transport.
async fn sdk_release(
    h: &H,
    auth: &AuthClaims,
    did: &str,
) -> Result<vta_sdk::client::ContextSecretsRelease, vta_sdk::error::VtaError> {
    let vta = sdk_party();
    let tasks = sdk_tasks(&vta);
    let mut request = tasks.context_secrets_sealed_request(CONTEXT).await.unwrap();
    let b = serve_v2(
        h,
        auth,
        v2_doc(HOLDER, CONTEXT, request.sealing_key()),
        true,
    )
    .await;
    assert_eq!(code(&b), "", "{b}");
    // Another request's key opens nothing of it.
    let mut other = tasks.context_secrets_sealed_request(CONTEXT).await.unwrap();
    let misdirected = signed_reply_to(other.request(), &vta, &b).await;
    assert!(
        tasks
            .open_context_secrets_sealed_reply(&mut other, misdirected, Some(did))
            .await
            .is_err()
    );
    let reply = signed_reply_to(request.request(), &vta, &b).await;
    tasks
        .open_context_secrets_sealed_reply(&mut request, reply, Some(did))
        .await
}

/// 2.0 producer rules over what the handler seals: the SDK opens the v3
/// bundle with the request's key, binds it to the DID it expects and to
/// `bundleVersion` / `bundleDigest`, and reports each key's state — a
/// `messaging` predecessor in its hold as `retiring` with its `holdUntil`.
#[tokio::test]
async fn vti_ctx_035_the_sdk_client_opens_what_the_handler_seals() {
    use vta_sdk::client::ReleasedKeyState;
    let h = H::new().await;
    let created = level1_created(&h, 1).await;
    let did = created.did.clone();
    let holder = holder_of(&h, &did).await;

    let first = sdk_release(&h, &holder, &did).await.expect("opens");
    assert_eq!(first.did(), did);
    // Producer item 6 against the document the VTA published: each released
    // key's public half, derived from what was released, is its method's.
    let document = created.did_document.expect("the created document");
    first
        .check_against(&document)
        .expect("the released keys are the published ones");
    let mut ids: Vec<String> = first.keys().map(|k| k.key_id().to_string()).collect();
    ids.sort();
    assert_eq!(ids, vec![vm(&did, "key-0"), vm(&did, "key-1")]);
    assert!(first.keys().all(|k| k.state() == ReleasedKeyState::Active));

    // Now the holder of record: a `messaging` predecessor past its switch is
    // released to it `retiring`, with its planned hold.
    let key_id = vm(&did, "key-1");
    bind_messaging(&h, &did, &key_id).await;
    let now = crate::clock::now_secs();
    let overlap_until = now + 600;
    schedule(&h, &did, &key_id, "predecessor", now - 120, overlap_until).await;
    let held = sdk_release(&h, &holder, &did).await.expect("opens");
    assert!(held.bundle_version() > first.bundle_version());
    let retiring = held
        .keys()
        .find(|k| k.key_id() == key_id)
        .expect("released to the holder of record");
    let hold_until = std::time::UNIX_EPOCH
        + std::time::Duration::from_secs(
            (overlap_until + vta_key_roles::rotate::VERIFIER_CACHE_CAP_SECS) as u64,
        );
    assert_eq!(retiring.state(), ReleasedKeyState::Retiring { hold_until });
    assert!(!retiring.state().may_sign());

    // A DID other than the one expected is refused, keys and all.
    assert!(
        sdk_release(&h, &holder, "did:webvh:QmOther:other.example")
            .await
            .is_err()
    );
}

/// Checking the signer resolves its DID; the release is decided by the entry as
/// it stands afterwards.
#[cfg(any(feature = "didcomm", feature = "tsp"))]
#[tokio::test]
async fn a_release_follows_the_entry_as_it_stands_once_its_signer_is_checked() {
    use crate::auth::standing::ClaimsSource;
    let h = H::new().await;
    let did = Box::pin(level1_created(&h, 1)).await.did;
    holder_of(&h, &did).await;
    let auth = crate::messaging::auth::auth_from_did(HOLDER, &h.state.acl_ks, &h.state.sessions_ks)
        .await
        .unwrap();
    let ask = async || {
        let request = sdk_tasks(&sdk_party())
            .context_secrets_sealed_request(CONTEXT)
            .await
            .unwrap();
        let doc = v2_doc(HOLDER, CONTEXT, request.sealing_key());
        Box::pin(serve_v2_from(&h, &auth, ClaimsSource::Sender, doc, true)).await
    };
    let b = ask().await;
    assert_eq!(code(&b), "", "{b}");

    let mut now = vti_common::acl::get_acl_entry(&h.state.acl_ks, HOLDER)
        .await
        .unwrap()
        .unwrap();
    now.allowed_contexts = vec!["another".into()];
    vti_common::acl::store_acl_entry(&h.state.acl_ks, &now)
        .await
        .unwrap();
    let b = ask().await;
    assert_eq!(code(&b), "permissionDenied", "{b}");
    assert!(
        b.to_string().contains("while this request was under way"),
        "{b}"
    );
}

/// What the SDK makes of the handler's empty answer: a release with no keys,
/// not an error — distinct from `failedPrecondition`, which the handler's
/// signed refusal becomes `ContextKeysWithdrawn`.
#[tokio::test]
async fn vti_ctx_033_the_sdk_client_reads_an_empty_answer_as_a_release() {
    let h = H::new().await;
    let (did, holder, _) = removed_messaging_key_in(
        &h,
        0,
        Some(crate::clock::now_secs() + 3_600),
        Some(vec!["another-entry".into()]),
    )
    .await;
    let release = sdk_release(&h, &holder, &did).await.expect("an answer");
    assert!(release.is_empty());

    let h = H::new().await;
    let (_, holder, _) =
        removed_messaging_key_in(&h, 0, Some(crate::clock::now_secs()), None).await;
    let vta = sdk_party();
    let tasks = sdk_tasks(&vta);
    let mut request = tasks.context_secrets_sealed_request(CONTEXT).await.unwrap();
    let b = serve_v2(
        &h,
        &holder,
        v2_doc(HOLDER, CONTEXT, request.sealing_key()),
        true,
    )
    .await;
    assert_eq!(code(&b), "vta/contexts/secrets:failedPrecondition", "{b}");
    let reply = signed_reply_to(request.request(), &vta, &b).await;
    let err = tasks
        .open_context_secrets_sealed_reply(&mut request, reply, None)
        .await
        .expect_err("refused");
    assert!(
        matches!(err, vta_sdk::error::VtaError::ContextKeysWithdrawn(_)),
        "{err:?}"
    );
}

// ── When a writer departs (VTI-ACL-074 – 077) ────────────────────────────

/// A stored administrator entry for `caller`, returned as stored.
async fn admin_entry(h: &H, caller: &Caller) -> crate::acl::AclEntry {
    let e = crate::acl::AclEntry::new(&caller.auth.did, Role::Admin, "did:key:zRoot")
        .with_contexts(caller.auth.allowed_contexts.clone());
    vti_common::acl::store_acl_entry(&h.state.acl_ks, &e)
        .await
        .unwrap();
    e
}

/// [`HOLDER`] granted the capability for [`CONTEXT`] by `writer`'s entry, and
/// `did` released to it once, so it is a holder of record.
async fn holder_written_by(h: &H, did: &str, writer: &crate::acl::AclEntry) -> AuthClaims {
    set_context_did(h, did).await;
    vti_common::acl::store_acl_entry(
        &h.state.acl_ks,
        &crate::acl::AclEntry::new(HOLDER, Role::Initiator, &writer.did)
            .with_contexts(vec![CONTEXT.into()])
            .with_capabilities(vec![Capability::ContextSecretsRelease])
            .written_by(writer),
    )
    .await
    .unwrap();
    let holder = auth_as(HOLDER, Role::Initiator, &[CONTEXT]);
    assert!(fetch(h, &holder).await.0.is_ok(), "released before");
    holder
}

async fn holder_rows(h: &H) -> usize {
    vti_common::acl::list_secrets_holders(&h.state.acl_ks)
        .await
        .unwrap()
        .into_iter()
        .filter(|r| r.subject == HOLDER)
        .count()
}

async fn stored(h: &H, did: &str) -> crate::acl::AclEntry {
    crate::acl::get_acl_entry(&h.state.acl_ks, did)
        .await
        .unwrap()
        .expect("stored")
}

/// Revoke `writer` naming `adopter`, as the super-admin.
async fn revoke_adopting(
    h: &H,
    writer: &str,
    adopter: &str,
) -> Vec<vti_common::acl::DependantOutcome> {
    let sa = Caller::super_admin();
    crate::operations::acl::revoke_entry(
        &h.state.acl_ks,
        &h.state.audit_sink,
        &sa.auth,
        writer,
        crate::operations::acl::RevokeRequest {
            disposition: crate::operations::acl::Disposition::Adopt(adopter.into()),
            ..Default::default()
        },
        None,
        "test",
    )
    .await
    .expect("revoked")
}

async fn reestablish_holder(
    h: &H,
    by: &Caller,
    departed: &str,
) -> Result<serde_json::Value, crate::operations::acl_departure::SuspendedError> {
    let grants = crate::operations::acl_v0_3::AttestationGrantWriter::from_state(&h.state).await;
    crate::operations::acl_departure::reestablish(
        &h.state.acl_ks,
        &h.state.audit_sink,
        &by.auth,
        &grants,
        &vti_common::acl::Dependant::entry(HOLDER),
        departed,
        None,
        None,
        "test",
    )
    .await
}

/// VTI-ACL-075 item 1 with VTI-ACL-033: an adopter that could not itself
/// grant `context-secrets-release` (an administrator of the one context, not
/// unrestricted) is ineligible, so the holder is suspended `adopterIneligible`
/// with the capability and its holder-of-record rows kept; while suspended a
/// `vta/contexts/secrets/2.0` release is refused; the same scoped
/// administrator cannot re-establish it, and an unrestricted one can, after
/// which the same release succeeds.
#[tokio::test]
async fn vti_acl_075_a_holder_whose_adopter_cannot_grant_the_capability_is_suspended_and_refused() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let sa = Caller::super_admin();
    admin_entry(&h, &sa).await;
    let scoped = Caller::context_admin();
    admin_entry(&h, &scoped).await;
    let writer_sk = SigningKey::from_bytes(&[0x74; 32]);
    let writer = Caller {
        auth: auth_as(&did_key(&writer_sk).0, Role::Admin, &[]),
        sk: writer_sk,
    };
    let writer_entry = admin_entry(&h, &writer).await;
    let holder = holder_written_by(&h, &did, &writer_entry).await;
    let rows_before = holder_rows(&h).await;
    assert!(rows_before > 0, "a holder of record");

    let outcomes = revoke_adopting(&h, &writer.auth.did, &scoped.auth.did).await;
    assert_eq!(outcomes.len(), 1);
    let vti_common::acl::Outcome::Suspended(s) = &outcomes[0].outcome else {
        panic!("suspended, not transferred: {outcomes:?}");
    };
    assert_eq!(s.cause, vti_common::acl::SuspensionCause::AdopterIneligible);
    assert_eq!(s.departed, writer.auth.did);

    let e = stored(&h, HOLDER).await;
    assert!(e.is_suspended());
    assert!(
        e.capabilities.contains(&Capability::ContextSecretsRelease),
        "the capability is kept, not dropped"
    );
    assert_eq!(holder_rows(&h).await, rows_before, "holder rows kept");
    assert_refused(&h, &holder, fetch(&h, &holder).await, "entry-suspended").await;

    // The scoped administrator could not write it, so cannot re-establish it.
    match reestablish_holder(&h, &scoped, &writer.auth.did).await {
        Err(crate::operations::acl_departure::SuspendedError::AdopterIneligible(_)) => {}
        other => panic!("adopterIneligible, got {other:?}"),
    }
    assert!(stored(&h, HOLDER).await.is_suspended());

    let out = reestablish_holder(&h, &sa, &writer.auth.did)
        .await
        .expect("an unrestricted administrator re-establishes it");
    assert_eq!(out["adopter"], sa.auth.did);
    let e = stored(&h, HOLDER).await;
    assert!(!e.is_suspended());
    assert_eq!(
        e.writer_entry,
        stored(&h, &sa.auth.did).await.entry_id,
        "the re-establishing administrator is its writer"
    );
    assert!(fetch(&h, &holder).await.0.is_ok(), "released again");
}

/// VTI-ACL-075 item 1: an adopter with unrestricted act authority could write
/// the holder as it stands, so it is transferred with the capability, and its
/// release goes on succeeding.
#[tokio::test]
async fn vti_acl_075_an_unrestricted_adopter_takes_over_a_holder_with_the_capability() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let sa = Caller::super_admin();
    let sa_entry = admin_entry(&h, &sa).await;
    let writer_sk = SigningKey::from_bytes(&[0x74; 32]);
    let writer = Caller {
        auth: auth_as(&did_key(&writer_sk).0, Role::Admin, &[]),
        sk: writer_sk,
    };
    let writer_entry = admin_entry(&h, &writer).await;
    let holder = holder_written_by(&h, &did, &writer_entry).await;
    let rows_before = holder_rows(&h).await;

    let outcomes = revoke_adopting(&h, &writer.auth.did, &sa.auth.did).await;
    assert!(
        matches!(outcomes[0].outcome, vti_common::acl::Outcome::Transferred),
        "{outcomes:?}"
    );
    let e = stored(&h, HOLDER).await;
    assert!(!e.is_suspended());
    assert_eq!(e.writer_entry, sa_entry.entry_id);
    assert!(e.capabilities.contains(&Capability::ContextSecretsRelease));
    assert_eq!(holder_rows(&h).await, rows_before, "holder rows kept");
    assert!(fetch(&h, &holder).await.0.is_ok(), "still released");
}

// ── context-messaging-release (VTI-CTX-044) ─────────────────────────────────

/// [`CONTEXT`]'s DID set to `did`, and [`HOLDER`] granted `caps` for exactly
/// [`CONTEXT`].
async fn granted(h: &H, did: &str, caps: Vec<Capability>) -> AuthClaims {
    set_context_did(h, did).await;
    entry(h, HOLDER, &[CONTEXT], caps).await.unwrap();
    auth_as(HOLDER, Role::Initiator, &[CONTEXT])
}

/// VTI-CTX-044 items 1, 2 and 4: under `context-messaging-release` a level-2
/// identity's `messaging` keys alone are released — every `operational`,
/// `attestation` and `update` key left out without refusing — the rows name
/// that authority, and the entry is the DID's holder of record.
#[tokio::test]
async fn vti_ctx_044_only_messaging_keys_are_released() {
    use crate::operations::context_secrets_release::MESSAGING_AUTHORITY;
    let h = H::new().await;
    let (did, _) = h.create(&Caller::super_admin()).await;
    let holder = granted(&h, &did, vec![Capability::ContextMessagingRelease]).await;
    let (admin, _) = fetch_v1(&h, &Caller::super_admin().auth).await;
    let admin = admin.unwrap();
    let (out, rows) = fetch(&h, &holder).await;
    let out = out.unwrap();
    assert!(!out.is_empty(), "a level-2 identity has messaging keys");
    assert!(out.len() < admin.len(), "{out:?} vs {admin:?}");
    assert_eq!(rows.released().await, out);
    // Exactly the active `messaging` role keys of the identity, by method.
    let mut messaging: Vec<String> = Vec::new();
    for (_, raw) in h.state.keys_ks.prefix_iter_raw("key:").await.unwrap() {
        let r: vta_sdk::keys::KeyRecord = serde_json::from_slice(&raw).unwrap();
        if r.context_id.as_deref() != Some(CONTEXT) || r.status != vta_sdk::keys::KeyStatus::Active
        {
            continue;
        }
        let role = crate::operations::dids::role_keys::binding(&h.state.keys_ks, &r.key_id)
            .await
            .unwrap()
            .map(|b| b.role);
        if role.as_deref() == Some("messaging")
            && let Some(kid) = vta_sdk::did_secrets::select_secret_kid(&did, &r.key_id, None)
            && admin.contains(&kid)
        {
            messaging.push(kid);
        }
    }
    messaging.sort();
    assert_eq!(out, messaging);
    for (resource, _, detail) in rows.exports().await {
        assert!(
            detail.contains(&format!("authority={MESSAGING_AUTHORITY}")),
            "{resource}: {detail}"
        );
    }
    let recorded = vti_common::acl::secrets_holders(&h.state.acl_ks, &did)
        .await
        .unwrap();
    assert_eq!(recorded.len(), 1, "{recorded:?}");
    assert_eq!(recorded[0].subject, HOLDER);
}

/// VTI-CTX-043, VTI-CTX-044: a service holding both capabilities opens a
/// context unattended — it creates the context's level-2 primary DID and takes
/// that DID's `messaging` keys, and no other, with no administrator or step-up.
#[tokio::test]
async fn vti_ctx_044_a_service_takes_the_messaging_keys_of_the_did_it_created() {
    let h = H::new().await;
    entry(
        &h,
        HOLDER,
        &[CONTEXT],
        vec![
            Capability::ServiceOwner,
            Capability::ContextDidCreate,
            Capability::ContextMessagingRelease,
        ],
    )
    .await
    .unwrap();
    let service = auth_as(HOLDER, Role::Initiator, &[CONTEXT]);
    let create = |payload: Value| async {
        body(
            &crate::trust_tasks::dids_create::handle_create(
                &h.state,
                &service,
                doc_with(HOLDER, CREATE, payload),
            )
            .await,
        )
    };
    let mut payload = json!({
        "contextId": CONTEXT,
        "method": "webvh",
        "template": "vtc-key-roles",
        "templateVars": { "URL": "https://vtc.example" },
        "assuranceLevel": 2,
        "methodParameters": { "url": "https://vtc.example/" },
    });
    let b = create(payload.clone()).await;
    payload["previewId"] = b["payload"]["preview"]["previewId"].clone();
    let b = create(payload).await;
    assert_eq!(b["payload"]["outcome"], "applied", "{b}");
    let did = b["payload"]["did"].as_str().unwrap();

    let (out, rows) = fetch(&h, &service).await;
    let out = out.unwrap();
    assert!(!out.is_empty(), "the DID has messaging keys");
    assert_eq!(rows.released().await, out);

    let document = h.document(did).await;
    let ids = |relationship: &str| -> Vec<String> {
        document[relationship]
            .as_array()
            .into_iter()
            .flatten()
            .map(|id| id.as_str().unwrap().rsplit('#').next().unwrap().to_string())
            .collect()
    };
    for kid in &out {
        assert!(kid.starts_with(did), "{kid}");
        let fragment = kid.rsplit('#').next().unwrap().to_string();
        assert!(ids("keyAgreement").contains(&fragment), "{kid}");
        for signing in ["authentication", "assertionMethod", "capabilityInvocation"] {
            assert!(!ids(signing).contains(&fragment), "{kid} in {signing}");
        }
    }
}

/// VTI-CTX-044 item 2: a DID with no key the capability releases — a level-1
/// identity, which has no key-role record — is answered empty, never
/// `failedPrecondition` (which would tell the holder to destroy its keys) and
/// never `notReleasable` for a key it would not release anyway.
#[tokio::test]
async fn vti_ctx_044_a_did_with_no_messaging_key_is_an_empty_answer() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = granted(&h, &did, vec![Capability::ContextMessagingRelease]).await;
    let (out, _) = fetch(&h, &holder).await;
    assert_eq!(out.unwrap(), Vec::<String>::new());
}

/// VTI-CTX-044 item 4: an entry holding both release capabilities is answered
/// under `context-secrets-release`, with every key that one releases.
#[tokio::test]
async fn vti_ctx_044_context_secrets_release_takes_precedence() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = granted(
        &h,
        &did,
        vec![
            Capability::ContextMessagingRelease,
            Capability::ContextSecretsRelease,
        ],
    )
    .await;
    let (out, rows) = fetch(&h, &holder).await;
    assert_eq!(out.unwrap(), vec![vm(&did, "key-0"), vm(&did, "key-1")]);
    for (resource, _, detail) in rows.exports().await {
        assert!(
            detail.contains(&format!("authority={AUTHORITY};")),
            "{resource}: {detail}"
        );
    }
}

/// VTI-CTX-044 applies VTI-CTX-031 item 1 and item 4: held only on an entry
/// acting in one context, and never carried by a hand-off.
#[tokio::test]
async fn vti_ctx_044_the_capability_is_bound_like_context_secrets_release() {
    let h = H::new().await;
    add_context(&h, "second", false).await;
    let wide = entry(
        &h,
        HOLDER,
        &[CONTEXT, "second"],
        vec![Capability::ContextMessagingRelease],
    )
    .await;
    assert!(matches!(wide, Err(AppError::Validation(_))), "{wide:?}");
    assert!(!vti_common::acl::is_carried_by_handoff(
        Capability::ContextMessagingRelease
    ));
}

/// VTI-CTX-044 with VTI-CTX-030: without either capability, the one refusal.
#[tokio::test]
async fn vti_ctx_044_messaging_release_needs_its_grant() {
    let h = H::new().await;
    let (did, _) = h.create(&Caller::super_admin()).await;
    let auth = granted(&h, &did, vec![Capability::ContextCreate]).await;
    assert_refused(&h, &auth, fetch(&h, &auth).await, "capability-not-held").await;
}

/// Key changes that wait for the holder of record.
#[path = "held_changes_tests.rs"]
mod held_changes_tests;
