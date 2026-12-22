//! `vta/contexts/secrets/1.0` released under `context-secrets-release`
//! (VTI-CTX-030 – VTI-CTX-036), against real identities: the grant, its one
//! context, the derivation-base bound, the key conditions, the one refusal, the
//! binding and the audit trail.

use super::*;
use crate::error::AppError;
use crate::operations::context_secrets_release::AUTHORITY;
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

/// `get_context_secrets` for `context` as `auth`, auditing into a fresh [`Rows`].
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
    let out = get_context_secrets(&d, auth, context, channel)
        .await
        .map(|b| {
            let mut ids: Vec<String> = b.secrets.iter().map(|s| s.key_id.clone()).collect();
            ids.sort();
            ids
        });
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
    let want = match crate::operations::keys::ensure_may_export(
        &h.state.acl_ks,
        auth,
        "vta/contexts/secrets",
    )
    .await
    {
        Err(AppError::Forbidden(m)) => m,
        other => panic!("the caller holds no key-export: {other:?}"),
    };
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
    // VTI-CTX-035: the holder of record is the entry's subject, written first.
    let recorded = crate::webvh_store::secrets_holder(&h.state.webvh_ks, &did)
        .await
        .unwrap()
        .expect("a holder of record");
    assert_eq!(recorded.subject, HOLDER);
}

/// VTI-CTX-034: an `attestation` or `update` key of a level-2 identity is left
/// out without refusing; the holder gets what an administrator gets.
#[tokio::test]
async fn vti_ctx_034_a_level_2_identitys_attestation_and_update_keys_are_left_out() {
    let h = H::new().await;
    let (did, _) = h.create(&Caller::super_admin()).await;
    let holder = holder_of(&h, &did).await;
    let (admin, _) = fetch(&h, &Caller::super_admin().auth).await;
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

// ── the DID (VTI-CTX-033 items 1, 6) ────────────────────────────────────────

/// A `did:key` context DID is never released under the capability.
#[tokio::test]
async fn vti_ctx_033_a_did_key_did_is_refused() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let k = key(&h, &vm(&did, "key-0")).await;
    let holder = holder_of(&h, &format!("did:key:{}", k.public_key)).await;
    assert_refused(&h, &holder, fetch(&h, &holder).await, "did-key").await;
}

/// Any other method this node holds no log for is refused.
#[tokio::test]
async fn vti_ctx_033_a_did_of_another_method_is_refused() {
    let h = H::new().await;
    let holder = holder_of(&h, "did:peer:2.Vz6Mkabc").await;
    assert_refused(
        &h,
        &holder,
        fetch(&h, &holder).await,
        "method-not-node-owned-durable",
    )
    .await;
}

/// The DID, under any name it is known by, an ACL subject: refused.
#[tokio::test]
async fn vti_ctx_033_a_did_that_is_an_acl_subject_is_refused() {
    for alias in [false, true] {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let holder = holder_of(&h, &did).await;
        let subject = if alias {
            vta_sdk::did_scid::scid_forms(&did).unwrap().0
        } else {
            did.clone()
        };
        acl_subject(&h, &subject).await;
        assert_refused(&h, &holder, fetch(&h, &holder).await, "did-is-acl-subject").await;
    }
}

// ── the keys (VTI-CTX-033 items 2 – 6) ──────────────────────────────────────

/// Item 6: a key that is an ACL subject as its `did:key` refuses the whole
/// request, with no row for a key before it.
#[tokio::test]
async fn vti_ctx_033_a_key_that_is_an_acl_subject_is_refused() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    let k = key(&h, &vm(&did, "key-1")).await;
    acl_subject(&h, &format!("did:key:{}", k.public_key)).await;
    assert_refused(&h, &holder, fetch(&h, &holder).await, "key-is-acl-subject").await;
}

/// Item 3, the key-copy record (review M1): a record of the context naming a
/// path under a sibling's base, a descendant's base, or no context's at all is
/// never released, whatever else it states.
#[tokio::test]
async fn vti_ctx_033_a_record_naming_a_path_outside_the_contexts_own_base_is_refused() {
    for (case, path) in [
        ("sibling", None),
        ("descendant", Some(true)),
        ("unowned", Some(false)),
    ] {
        let h = H::new().await;
        let did = level1(&h, 1).await;
        let holder = holder_of(&h, &did).await;
        let foreign = match path {
            None => format!("{}/0'", add_context(&h, "sibling", false).await),
            Some(true) => format!(
                "{}/0'",
                add_context(&h, &format!("{CONTEXT}/sub"), true).await
            ),
            Some(false) => "m/26'/2'/999'/0'".to_string(),
        };
        edit_key(&h, &vm(&did, "key-1"), |k| k.derivation_path = foreign).await;
        assert_refused(
            &h,
            &holder,
            fetch(&h, &holder).await,
            "path-outside-context-base",
        )
        .await;
        let _ = case;
    }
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

/// Item 4: a revoked (retired) key backs no method, and refuses the request;
/// so does a key a retirement holds out of use.
#[tokio::test]
async fn vti_ctx_033_a_retired_or_revoked_key_is_refused() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    edit_key(&h, &vm(&did, "key-1"), |k| {
        k.status = vta_sdk::keys::KeyStatus::Revoked;
    })
    .await;
    assert_refused(&h, &holder, fetch(&h, &holder).await, "method-not-backed").await;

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
    assert_refused(&h, &holder, fetch(&h, &holder).await, "key-not-in-force").await;
}

/// Item 5: a key marked non-exportable is never released.
#[tokio::test]
async fn vti_ctx_033_a_non_exportable_key_is_refused() {
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let holder = holder_of(&h, &did).await;
    edit_key(&h, &vm(&did, "key-1"), |k| k.exportable = Some(false)).await;
    assert_refused(&h, &holder, fetch(&h, &holder).await, "non-exportable").await;
}

/// Item 5: a level-1 DID without pre-rotation signs its log with `#key-0`, its
/// update authority: refused, while an administrator holding `key-export` is
/// unaffected.
#[tokio::test]
async fn vti_ctx_033_the_logs_update_authority_is_refused() {
    let h = H::new().await;
    let did = level1(&h, 0).await;
    let holder = holder_of(&h, &did).await;
    assert_refused(&h, &holder, fetch(&h, &holder).await, "update-authority").await;
    let (admin, _) = fetch(&h, &Caller::super_admin().auth).await;
    assert_eq!(admin.unwrap(), vec![vm(&did, "key-0"), vm(&did, "key-1")]);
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

// ── the route ───────────────────────────────────────────────────────────────

/// The Trust Task route end to end (`dispatch_trust_task_core`: schema, proof,
/// the policy gate, then `handle_secrets`) serves an `Initiator` holding the
/// capability over an end-to-end binding, and refuses HTTPS with
/// `permissionDenied` saying nothing about why.
#[tokio::test]
async fn vti_ctx_035_the_route_serves_end_to_end_and_refuses_https() {
    use crate::trust_tasks::transport::TransportConfidentiality as C;
    let h = H::new().await;
    let did = level1(&h, 1).await;
    let sk = SigningKey::from_bytes(&[0x74; 32]);
    let subject = did_key(&sk).0;
    set_context_did(&h, &did).await;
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

    let ok = route(C::EndToEnd).await;
    let ids: Vec<&str> = ok["payload"]["secrets"]
        .as_array()
        .unwrap_or_else(|| panic!("{ok}"))
        .iter()
        .map(|e| e["keyId"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![vm(&did, "key-0"), vm(&did, "key-1")]);

    let refused = route(C::HopByHop).await;
    assert_eq!(refused["payload"]["code"], "permissionDenied", "{refused}");
    assert!(!refused.to_string().contains("binding"), "{refused}");
}
