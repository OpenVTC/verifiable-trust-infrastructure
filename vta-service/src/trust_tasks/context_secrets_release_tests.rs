//! `vta/contexts/secrets` under `context-secrets-release` (VTI-CTX-030 –
//! VTI-CTX-037), against real identities: the grant, its one context, the
//! derivation-base bound, the key conditions, the one refusal, the binding, the
//! holder of record and the audit trail.
//!
//! 2.0 is not pinned yet, so the 2.0 path is driven through its authorization
//! and delivery layers ([`authorize`], [`deliver`]); the 1.x route, which is
//! served, refuses every request under the capability.

use super::*;
use crate::error::AppError;
use crate::operations::context_secrets_release::{AUTHORITY, RequestVersion, authorize, deliver};
use crate::operations::export::{ExportDeps, get_context_secrets};
use crate::operations::keys::ExportChannel;
use vti_common::acl::Capability;

const HOLDER: &str = "did:key:zContextSecretsHolder";

fn deps(h: &H) -> ExportDeps<'_> {
    ExportDeps {
        keys_ks: &h.state.keys_ks,
        contexts_ks: &h.state.contexts_ks,
        imported_ks: &h.state.imported_ks,
        audit: &h.state.audit_sink,
        acl_ks: &h.state.acl_ks,
        #[cfg(feature = "webvh")]
        webvh_ks: &h.state.webvh_ks,
        webs_ks: &h.state.webs_ks,
        engine: &h.state.key_engine,
    }
}

/// A level-1 did:webvh in [`CONTEXT`] with `pre_rotation_count` pre-rotation keys.
async fn level1(h: &H, pre_rotation_count: u32) -> String {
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
            additional_services: None,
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
    .did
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
    let rows = std::sync::Arc::new(Rows::default());
    let sink: vta_audit::SharedAuditSink = rows.clone();
    let mut d = deps(h);
    d.audit = &sink;
    let answer = answer(h, auth).await;
    let out = async {
        let plan = authorize(&d, auth, context, channel, RequestVersion::V2, answer).await?;
        deliver(&d, auth, plan).await
    }
    .await
    .map_err(AppError::from)
    .map(ids_of);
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

/// VTI-CTX-031 item 3: a hand-off rollover never carries the capability.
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

/// A DID with no key in force (none held for it here): `failedPrecondition`,
/// said before any condition of the capability.
#[tokio::test]
async fn vti_ctx_034_a_did_with_no_key_held_is_failed_precondition() {
    let h = H::new().await;
    let holder = holder_of(&h, "did:peer:2.Vz6Mkabc").await;
    assert_task(fetch(&h, &holder).await, "every-key-withdrawn", |e| {
        matches!(e, AppError::Validation(_))
    })
    .await;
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

/// A `did:jwk` for `k` with its members in `order`, as any writer may.
fn did_jwk_of(k: &vta_sdk::keys::KeyRecord, akp: bool, reversed: bool) -> String {
    use base64::Engine as _;
    let b64 = |b: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b);
    let (_, bytes) = multibase::decode(&k.public_key).unwrap();
    let raw = &bytes[2..];
    let mut members = if akp {
        vec![
            ("kty", "AKP".to_string()),
            ("alg", "ML-DSA-44".to_string()),
            ("pub", b64(raw)),
        ]
    } else {
        vec![
            ("crv", "Ed25519".to_string()),
            ("kty", "OKP".to_string()),
            ("x", b64(raw)),
        ]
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

/// Item 6: a key that is an ACL subject under any identifier of the set — its
/// `did:key`, its `did:peer:0` or a `did:jwk` of it in any member order or key
/// type (an AKP JWK, as ML-DSA keys are written, included) — refuses the whole
/// request, with no row for a key before it.
#[tokio::test]
async fn vti_ctx_033_a_key_that_is_an_acl_subject_is_refused() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let k = key(&h, &vm(&did, "key-0")).await;
    let forms = crate::operations::context_secrets_release::key_identifiers(&k).unwrap();
    for prefix in ["did:key:", "did:peer:0"] {
        assert!(
            forms.iter().any(|f| f.starts_with(prefix)),
            "{prefix}: {forms:?}"
        );
    }
    let cases = ["did:key:", "did:peer:0", "okp", "okp-reversed", "akp"];
    for case in cases {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let holder = holder_of(&h, &did).await;
        let k = key(&h, &vm(&did, "key-1")).await;
        let form = match case {
            "okp" => did_jwk_of(&k, false, false),
            "okp-reversed" => did_jwk_of(&k, false, true),
            "akp" => did_jwk_of(&k, true, false),
            prefix => crate::operations::context_secrets_release::key_identifiers(&k)
                .unwrap()
                .into_iter()
                .find(|f| f.starts_with(prefix))
                .unwrap(),
        };
        acl_subject(&h, &form).await;
        assert_refused(&h, &holder, fetch(&h, &holder).await, "key-is-acl-subject").await;
    }
}

/// Item 6 fails closed: a `did:jwk` subject this node cannot read cannot be
/// ruled out, and refuses; one naming another key does not.
#[tokio::test]
async fn vti_ctx_033_an_unreadable_did_jwk_subject_refuses() {
    use crate::operations::context_secrets_release::jwk_names_key;
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let k = key(&h, &vm(&did, "key-1")).await;
    let other = key(&h, &vm(&did, "key-0")).await;
    assert_eq!(
        jwk_names_key(&k, &did_jwk_of(&other, true, false)),
        Some(false)
    );
    assert_eq!(jwk_names_key(&k, "did:jwk:!!"), None);
    assert_eq!(jwk_names_key(&k, "did:jwk:e30"), None); // `{}`

    let holder = holder_of(&h, &did).await;
    acl_subject(&h, "did:jwk:e30").await;
    assert_refused(
        &h,
        &holder,
        fetch(&h, &holder).await,
        "key-jwk-subject-unestablished",
    )
    .await;
}

/// Item 3, the key-copy record (review M1): a record of the context naming a
/// path under a sibling's base, a descendant's base, or no context's at all is
/// never released, whatever else it states.
#[tokio::test]
async fn vti_ctx_033_a_record_naming_a_path_outside_the_contexts_own_base_is_refused() {
    for case in ["sibling", "descendant", "unowned"] {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let holder = holder_of(&h, &did).await;
        let foreign = match case {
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

/// Item 4, VTI-CTX-034: a revoked key, and a key a pending retirement holds
/// (retiring), are left out without refusing; the rest is released.
#[tokio::test]
async fn vti_ctx_034_revoked_and_retiring_keys_are_left_out() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    edit_key(&h, &vm(&did, "key-1"), |k| {
        k.status = vta_sdk::keys::KeyStatus::Revoked;
    })
    .await;
    let (out, _) = fetch(&h, &holder).await;
    assert_eq!(out.unwrap(), vec![vm(&did, "key-0")]);

    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    h.state
        .keys_ks
        .insert_raw(
            format!(
                "{}{}",
                crate::operations::dids::role_keys::RETIRE_PENDING_PREFIX,
                vm(&did, "key-1")
            ),
            b"{}".to_vec(),
        )
        .await
        .unwrap();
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
                    &h.state.audit_sink,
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
    }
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
