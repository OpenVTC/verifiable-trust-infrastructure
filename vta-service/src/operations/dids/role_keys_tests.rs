use std::pin::Pin;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::json;
use vta_key_roles::plan::{ApplyRequest, PlanDraft, PlanSubject, request_digest};
use vta_key_roles::role_keys::{KeySlot, PendingMaterial, RoleKeyRefusal, RoleKeyRequest};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::protocols::audit_management::list::AuditLogEntry;
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};
use vti_common::acl::Role;

use super::*;
use crate::auth::AuthClaims;
use crate::keys::seed_store::SeedStore;
use crate::operations::dids::plans::{ClaimError, sweep};
use crate::operations::keys::{
    ExportChannel, KeyBoundRefusal, KeyExportError, KeyExportRefusal, KeyOpError,
};

const CREATE: &str = "https://trusttasks.org/spec/vta/dids/create/1.2";
const CONTEXT: &str = "vtc-example";
const ALICE: &str = "did:key:z6MkAliceAdmin";
const BOB: &str = "did:key:z6MkBobAdmin";
const VTC: &str = "did:webvh:QmVtc:vtc.example";
const NOW: i64 = 1_800_000_000;

struct Seed(Vec<u8>);

impl SeedStore for Seed {
    fn get(
        &self,
    ) -> Pin<Box<dyn std::future::Future<Output = Result<Option<Vec<u8>>, AppError>> + Send + '_>>
    {
        let seed = self.0.clone();
        Box::pin(async move { Ok(Some(seed)) })
    }
    fn set(
        &self,
        _seed: &[u8],
    ) -> Pin<Box<dyn std::future::Future<Output = Result<(), AppError>> + Send + '_>> {
        Box::pin(async { Ok(()) })
    }
}

#[derive(Default)]
struct Recording(Mutex<Vec<AuditLogEntry>>);

#[async_trait]
impl vta_audit::AuditSink for Recording {
    async fn record(&self, entry: &AuditLogEntry) -> Result<(), AppError> {
        self.0.lock().unwrap().push(entry.clone());
        Ok(())
    }
}

impl Recording {
    fn actions(&self, action: &str) -> Vec<AuditLogEntry> {
        self.0
            .lock()
            .unwrap()
            .iter()
            .filter(|e| e.action == action)
            .cloned()
            .collect()
    }
}

struct H {
    keys_ks: KeyspaceHandle,
    contexts_ks: KeyspaceHandle,
    plans_ks: KeyspaceHandle,
    imported_ks: KeyspaceHandle,
    acl_ks: KeyspaceHandle,
    sessions_ks: KeyspaceHandle,
    approvers: crate::operations::approvers::Approvers,
    #[cfg(feature = "webvh")]
    webvh_ks: KeyspaceHandle,
    #[cfg(feature = "webs")]
    webs_ks: KeyspaceHandle,
    engine: KeyEngine,
    recording: Arc<Recording>,
    audit: vta_audit::SharedAuditSink,
    base: String,
    _dir: tempfile::TempDir,
}

impl H {
    fn stores(&self) -> crate::operations::persona::PersonaStores<'_> {
        crate::operations::persona::PersonaStores {
            approvers: Some(&self.approvers),
            keys_ks: &self.keys_ks,
            #[cfg(feature = "webvh")]
            webvh_ks: &self.webvh_ks,
            #[cfg(feature = "webs")]
            webs_ks: &self.webs_ks,
        }
    }

    async fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let ks = crate::keyspaces::layouts::LAYOUTS;
        let store = vti_common::store::test_fixture::open_with_keyspaces(
            dir.path(),
            &[
                crate::keyspaces::KEYS,
                crate::keyspaces::CONTEXTS,
                crate::keyspaces::DIDS_PLANS,
                crate::keyspaces::IMPORTED_SECRETS,
                crate::keyspaces::ACL,
                crate::keyspaces::SESSIONS,
                #[cfg(feature = "webvh")]
                crate::keyspaces::WEBVH,
                #[cfg(feature = "webs")]
                crate::keyspaces::WEBS,
            ],
        )
        .unwrap()
        .with_layouts(ks);
        let contexts_ks = store.keyspace(crate::keyspaces::CONTEXTS).unwrap();
        let ctx = crate::contexts::create_context(&contexts_ks, CONTEXT, "VTC")
            .await
            .unwrap();
        let recording = Arc::new(Recording::default());
        Self {
            keys_ks: store.keyspace(crate::keyspaces::KEYS).unwrap(),
            contexts_ks,
            plans_ks: store.keyspace(crate::keyspaces::DIDS_PLANS).unwrap(),
            imported_ks: store.keyspace(crate::keyspaces::IMPORTED_SECRETS).unwrap(),
            acl_ks: store.keyspace(crate::keyspaces::ACL).unwrap(),
            sessions_ks: store.keyspace(crate::keyspaces::SESSIONS).unwrap(),
            approvers: crate::test_support::stored_approvers(&store),
            #[cfg(feature = "webvh")]
            webvh_ks: store.keyspace(crate::keyspaces::WEBVH).unwrap(),
            #[cfg(feature = "webs")]
            webs_ks: store.keyspace(crate::keyspaces::WEBS).unwrap(),
            engine: KeyEngine::new(Arc::new(Seed(vec![0x5Au8; 32]))),
            audit: recording.clone() as vta_audit::SharedAuditSink,
            recording,
            base: ctx.base_path,
            _dir: dir,
        }
    }

    async fn mint(
        &self,
        level: KeyAssuranceLevel,
        requests: &[RoleKeyRequest],
    ) -> Result<Vec<PendingKey>, MintError> {
        self.mint_as(&super_admin(), CONTEXT, level, requests).await
    }

    async fn mint_as(
        &self,
        auth: &AuthClaims,
        context_id: &str,
        level: KeyAssuranceLevel,
        requests: &[RoleKeyRequest],
    ) -> Result<Vec<PendingKey>, MintError> {
        mint_pending(
            &self.contexts_ks,
            &self.keys_ks,
            &self.engine,
            &self.audit,
            auth,
            context_id,
            level,
            requests,
        )
        .await
    }

    async fn key_records(&self) -> usize {
        self.keys_ks.prefix_iter_raw("key:").await.unwrap().len()
    }

    async fn bindings(&self) -> usize {
        self.keys_ks
            .prefix_iter_raw(BINDING_PREFIX)
            .await
            .unwrap()
            .len()
    }

    fn plans(&self) -> PlanStore<'_> {
        PlanStore::new(&self.plans_ks)
    }
}

fn req(role: IdentityKeyRole, key_type: KeyType) -> RoleKeyRequest {
    RoleKeyRequest {
        role,
        key_type,
        slot: KeySlot::Current,
    }
}

/// The keys of a level-2 service identity: one per role, and the routine
/// successor of its update key (VTI-KEY-116).
fn level_2_set() -> Vec<RoleKeyRequest> {
    vec![
        req(IdentityKeyRole::Attestation, KeyType::Ed25519),
        req(IdentityKeyRole::Operational, KeyType::P256),
        req(IdentityKeyRole::Messaging, KeyType::X25519),
        req(IdentityKeyRole::Update, KeyType::Ed25519),
        RoleKeyRequest {
            role: IdentityKeyRole::Update,
            key_type: KeyType::Ed25519,
            slot: KeySlot::Successor,
        },
    ]
}

fn payload(var: &str) -> serde_json::Value {
    json!({ "contextId": CONTEXT, "method": "webvh", "assuranceLevel": 2, "templateVars": { "V": var } })
}

fn draft(caller: &str, var: &str, pending_keys: Vec<PendingKey>) -> PlanDraft {
    PlanDraft {
        type_uri: CREATE.into(),
        subject: PlanSubject::Creation {
            context_id: CONTEXT.into(),
        },
        caller: caller.into(),
        roles: vec![
            IdentityKeyRole::Attestation,
            IdentityKeyRole::Operational,
            IdentityKeyRole::Messaging,
            IdentityKeyRole::Update,
        ],
        assurance_level: KeyAssuranceLevel::RoleSeparated,
        request_digest: request_digest(CREATE, &payload(var)).unwrap(),
        base_version_id: None,
        identity_keys: pending_keys
            .iter()
            .map(|k| k.public_key_multibase.clone())
            .collect(),
        preview: json!({}),
        pending_keys,
    }
}

fn apply<'a>(caller: &'a str, digest: &'a str) -> ApplyRequest<'a> {
    ApplyRequest {
        type_uri: CREATE,
        caller,
        request_digest: digest,
        current_version_id: None,
    }
}

fn path_of(key: &PendingKey) -> &str {
    match &key.material {
        PendingMaterial::Derived {
            derivation_path, ..
        } => derivation_path,
        _ => unreachable!("level 2 derives"),
    }
}

/// An admin of the identity's context — every key operation below runs with
/// the authority that reaches the key, so a refusal is about the key alone.
fn super_admin() -> AuthClaims {
    AuthClaims {
        did: "did:key:z6MkTestAdmin".to_string(),
        role: Role::Admin,
        allowed_contexts: vec![],
        session_id: "internal:test".into(),
        access_expires_at: 0,
        issued_at: 0,
        amr: vec!["internal".into()],
        acr: String::new(),
    }
}

/// Mint the level-2 set, preview it, claim it as ALICE and activate it as
/// VTC's: the keys as published.
async fn published(h: &H) -> (Vec<PendingKey>, Vec<String>) {
    let pending = h
        .mint(KeyAssuranceLevel::RoleSeparated, &level_2_set())
        .await
        .unwrap();
    let plan = h
        .plans()
        .preview(draft(ALICE, "a", pending.clone()), NOW, 3600)
        .await
        .unwrap();
    let digest = plan.request_digest.clone();
    let claimed = h
        .plans()
        .claim(&plan.preview_id, &apply(ALICE, &digest), NOW + 1)
        .await
        .unwrap();
    let ids = activate_and_complete(&h.plans(), &h.keys_ks, claimed, VTC)
        .await
        .unwrap();
    (pending, ids)
}

/// VTI-KEY-110, VTI-KEY-116, CONVENTIONS §5.1: a level-2 identity's keys are
/// derived, each at a fresh path the VTA allocated strictly under the
/// context's base, each a distinct key (§2.1 item 3), and each reproducible
/// from the seed at its path — which is what a restore relies on.
#[tokio::test]
async fn vti_key_110_level_2_keys_are_derived_at_fresh_paths_under_the_context() {
    let h = H::new().await;
    let pending = h
        .mint(KeyAssuranceLevel::RoleSeparated, &level_2_set())
        .await
        .unwrap();
    assert_eq!(pending.len(), 5);
    let base: vti_common::slip10::DerivationPath = h.base.parse().unwrap();
    let mut paths = std::collections::BTreeSet::new();
    let mut publics = std::collections::BTreeSet::new();
    for key in &pending {
        let path: vti_common::slip10::DerivationPath = path_of(key).parse().unwrap();
        assert!(
            crate::keys::custody::is_strictly_within(&base, &path),
            "{} is not under {}",
            path_of(key),
            h.base
        );
        assert!(paths.insert(path_of(key).to_string()));
        assert!(publics.insert(key.public_key_multibase.clone()));
        let PendingMaterial::Derived { seed_id, .. } = &key.material else {
            unreachable!()
        };
        let again = h
            .engine
            .public_key_at(
                &h.keys_ks,
                *seed_id,
                path_of(key),
                &sdk_key_type(key.key_type).unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(again, key.public_key_multibase);
        // The public key is the algorithm asked for, not a substitute
        // (VTI-KEY-184).
        assert!(key.raw_public_key().is_ok(), "{}", key.role);
    }
}

/// CONVENTIONS §6.1: a pending key is unusable and unpublished — minting it
/// writes no key record and no custodian record, so no `keys/*` door, signing
/// door or resolver can reach it.
#[tokio::test]
async fn conventions_6_1_a_pending_key_has_no_record_any_door_can_reach() {
    let h = H::new().await;
    let before = h.key_records().await;
    h.mint(KeyAssuranceLevel::RoleSeparated, &level_2_set())
        .await
        .unwrap();
    assert_eq!(h.key_records().await, before);
    assert_eq!(h.bindings().await, 0);
}

/// VTI-KEY-118: a level-3 request mints nothing — refused before any path is
/// allocated, never minted derived in place of generated.
#[tokio::test]
async fn vti_key_118_a_level_3_request_mints_nothing() {
    let h = H::new().await;
    let before = crate::keys::paths::peek_path_counter(&h.keys_ks, &h.base)
        .await
        .unwrap();
    let err = h
        .mint(KeyAssuranceLevel::Recoverable, &level_2_set())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        MintError::Refused(RoleKeyRefusal::LevelNotMintable)
    ));
    assert_eq!(
        crate::keys::paths::peek_path_counter(&h.keys_ks, &h.base)
            .await
            .unwrap(),
        before
    );
}

/// FTL-29904: the caller names a context, never a path; a context that does
/// not exist mints nothing anywhere.
#[tokio::test]
async fn ftl_29904_a_role_key_is_minted_only_under_a_context_that_exists() {
    let h = H::new().await;
    let err = h
        .mint_as(
            &super_admin(),
            "no-such-context",
            KeyAssuranceLevel::RoleSeparated,
            &level_2_set(),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, MintError::Store(AppError::NotFound(_))));
}

fn admin_of(context: &str) -> AuthClaims {
    AuthClaims {
        did: "did:key:z6MkOtherAdmin".to_string(),
        role: Role::Admin,
        allowed_contexts: vec![context.to_string()],
        session_id: "internal:test".into(),
        access_expires_at: 0,
        issued_at: 0,
        amr: vec!["internal".into()],
        acr: String::new(),
    }
}

/// FTL-29904 (defense in depth): the custody door holds the gate itself. A
/// caller whose authority is another context's is refused — audited as a
/// custody violation under its own DID — and nothing is minted: no path is
/// allocated under the context's base.
#[tokio::test]
async fn ftl_29904_a_caller_of_another_context_mints_nothing() {
    let h = H::new().await;
    crate::contexts::create_context(&h.contexts_ks, "elsewhere", "Elsewhere")
        .await
        .unwrap();
    let before = crate::keys::paths::peek_path_counter(&h.keys_ks, &h.base)
        .await
        .unwrap();
    let outsider = admin_of("elsewhere");
    let err = h
        .mint_as(
            &outsider,
            CONTEXT,
            KeyAssuranceLevel::RoleSeparated,
            &level_2_set(),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, MintError::Store(AppError::Forbidden(_))),
        "{err:?}"
    );
    assert_eq!(
        crate::keys::paths::peek_path_counter(&h.keys_ks, &h.base)
            .await
            .unwrap(),
        before,
        "a refused caller allocated a path"
    );
    let refusals = h.recording.actions(key_custody::CUSTODY_VIOLATION_ACTION);
    assert_eq!(refusals.len(), 1);
    assert_eq!(refusals[0].actor, outsider.did);
    assert_eq!(refusals[0].outcome, "denied");
    assert_eq!(refusals[0].context_id.as_deref(), Some(CONTEXT));
}

/// The gate admits the callers it should: a super-admin, and an admin of the
/// context itself.
#[tokio::test]
async fn ftl_29904_a_super_admin_and_the_contexts_admin_may_mint() {
    let h = H::new().await;
    let set = [req(IdentityKeyRole::Operational, KeyType::Ed25519)];
    for auth in [super_admin(), admin_of(CONTEXT)] {
        let minted = h
            .mint_as(&auth, CONTEXT, KeyAssuranceLevel::RoleSeparated, &set)
            .await
            .unwrap();
        assert_eq!(minted.len(), 1, "{}", auth.did);
    }
    assert!(
        h.recording
            .actions(key_custody::CUSTODY_VIOLATION_ACTION)
            .is_empty()
    );
}

/// CONVENTIONS §6.1 items 1 – 3, §2.1 item 6, §5.5 item 1: applying the plan
/// records each key as the identity's with its custodian record, `attestation`
/// and `update` explicitly non-exportable, and spends the plan.
#[tokio::test]
async fn conventions_6_1_applying_activates_every_pending_key_and_spends_the_plan() {
    let h = H::new().await;
    let (pending, ids) = published(&h).await;
    assert_eq!(ids.len(), pending.len());
    for (key, id) in pending.iter().zip(&ids) {
        assert_eq!(id, &format!("{VTC}#{}", key.fragment().unwrap()));
        let record: KeyRecord = h
            .keys_ks
            .get(crate::keys::store_key(id))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.derivation_path, path_of(key));
        assert_eq!(record.public_key, key.public_key_multibase);
        assert_eq!(record.status, KeyStatus::Active);
        let bound = binding(&h.keys_ks, id).await.unwrap().unwrap();
        assert_eq!(bound.did, VTC);
        assert_eq!(bound.role, key.role);
        let sealed = matches!(key.role.as_str(), "attestation" | "update");
        assert_eq!(bound.export.never_exportable, sealed, "{}", key.role);
        assert!(
            bound.export.in_backups,
            "level 2 is in the VTA's own backup"
        );
        assert_eq!(
            record.exportable,
            sealed.then_some(false),
            "{}: exportable",
            key.role
        );
        // VTI-KEY-021: a role key is its identity's, never a credential.
        let purpose = if key.role == "update" {
            vta_sdk::keys::KeyPurpose::DidUpdate
        } else {
            vta_sdk::keys::KeyPurpose::DidVerificationMethod
        };
        assert_eq!(record.purpose, Some(purpose), "{}: purpose", key.role);
    }
    assert!(
        h.plans_ks
            .prefix_iter_raw("plan:")
            .await
            .unwrap()
            .is_empty()
    );
}

/// CONVENTIONS §6.1 item 1, §6.3: another caller cannot activate a plan's
/// keys — the plan cannot be claimed for them, and only a claimed plan
/// activates.
#[tokio::test]
async fn conventions_6_1_another_caller_cannot_activate_a_plans_keys() {
    let h = H::new().await;
    let pending = h
        .mint(KeyAssuranceLevel::RoleSeparated, &level_2_set())
        .await
        .unwrap();
    let plan = h
        .plans()
        .preview(draft(ALICE, "a", pending), NOW, 3600)
        .await
        .unwrap();
    let digest = plan.request_digest.clone();
    let refused = h
        .plans()
        .claim(&plan.preview_id, &apply(BOB, &digest), NOW + 1)
        .await;
    assert!(matches!(refused, Err(ClaimError::Refused(_))));
    assert_eq!(h.bindings().await, 0);
    assert_eq!(h.key_records().await, 0);
}

/// CONVENTIONS §6.1: a plan for an identity activates as that identity only.
#[tokio::test]
async fn conventions_6_1_a_plan_activates_only_as_its_own_identity() {
    let h = H::new().await;
    let pending = h
        .mint(
            KeyAssuranceLevel::RoleSeparated,
            &[req(IdentityKeyRole::Attestation, KeyType::Ed25519)],
        )
        .await
        .unwrap();
    let p = json!({ "did": VTC, "role": "attestation" });
    let rotate = "https://trusttasks.org/spec/vta/dids/keys/rotate/1.1";
    let plan = h
        .plans()
        .preview(
            PlanDraft {
                type_uri: rotate.into(),
                subject: PlanSubject::Identity { did: VTC.into() },
                caller: ALICE.into(),
                roles: vec![IdentityKeyRole::Attestation],
                assurance_level: KeyAssuranceLevel::RoleSeparated,
                request_digest: request_digest(rotate, &p).unwrap(),
                base_version_id: Some("2-Qm".into()),
                identity_keys: vec![],
                preview: json!({}),
                pending_keys: pending,
            },
            NOW,
            3600,
        )
        .await
        .unwrap();
    let digest = plan.request_digest.clone();
    let claimed = h
        .plans()
        .claim(
            &plan.preview_id,
            &ApplyRequest {
                type_uri: rotate,
                caller: ALICE,
                request_digest: &digest,
                current_version_id: Some("2-Qm"),
            },
            NOW + 1,
        )
        .await
        .unwrap();
    let err = activate_and_complete(&h.plans(), &h.keys_ks, claimed, "did:webvh:QmOther:x")
        .await
        .unwrap_err();
    assert!(matches!(err, ActivateError::WrongIdentity));
    assert_eq!(h.bindings().await, 0);
}

/// CONVENTIONS §2.1 item 3: activation never overwrites a record another key
/// already holds under the same id.
#[tokio::test]
async fn conventions_2_1_activation_never_overwrites_an_existing_record() {
    let h = H::new().await;
    let pending = h
        .mint(
            KeyAssuranceLevel::RoleSeparated,
            &[req(IdentityKeyRole::Operational, KeyType::Ed25519)],
        )
        .await
        .unwrap();
    let squatter = format!("{VTC}#{}", pending[0].fragment().unwrap());
    crate::keys::save_key_record(
        &h.keys_ks,
        &squatter,
        &format!("{}/999'", h.base),
        crate::keys::KeyType::Ed25519,
        &pending[0].public_key_multibase,
        "squatter",
        Some(CONTEXT),
        None,
        vta_sdk::keys::KeyPurpose::DidVerificationMethod,
    )
    .await
    .unwrap();
    let plan = h
        .plans()
        .preview(draft(ALICE, "a", pending), NOW, 3600)
        .await
        .unwrap();
    let digest = plan.request_digest.clone();
    let claimed = h
        .plans()
        .claim(&plan.preview_id, &apply(ALICE, &digest), NOW + 1)
        .await
        .unwrap();
    let err = activate_and_complete(&h.plans(), &h.keys_ks, claimed, VTC)
        .await
        .unwrap_err();
    assert!(matches!(err, ActivateError::AlreadyRecorded(_)));
    assert_eq!(h.bindings().await, 0);
    // The plan is still claimed: never reapable, and never spent unapplied.
    assert!(h.plans().get(&plan.preview_id).await.unwrap().is_some());
}

/// CONVENTIONS §6.1, §12: a lapsed plan's pending keys are destroyed with it
/// — audited by public key, never by path — and nothing of them remains.
#[tokio::test]
async fn conventions_6_1_an_expired_plans_keys_are_destroyed() {
    let h = H::new().await;
    let pending = h
        .mint(KeyAssuranceLevel::RoleSeparated, &level_2_set())
        .await
        .unwrap();
    let plan = h
        .plans()
        .preview(draft(ALICE, "a", pending.clone()), NOW, 3600)
        .await
        .unwrap();
    let report = sweep(&h.plans_ks, &h.keys_ks, &h.audit, NOW + 3600)
        .await
        .unwrap();
    assert_eq!(report.reaped, vec![(plan.preview_id.clone(), true)]);
    assert!(report.kept.is_empty());
    assert!(h.plans().get(&plan.preview_id).await.unwrap().is_none());
    assert_eq!(h.key_records().await, 0);
    let destroyed = h
        .recording
        .actions(key_custody::PENDING_KEY_DESTROYED_ACTION);
    assert_eq!(destroyed.len(), pending.len());
    for row in &destroyed {
        let detail = row.detail.as_deref().unwrap_or_default();
        assert!(
            pending
                .iter()
                .any(|k| detail.contains(&k.public_key_multibase)),
            "{detail}"
        );
        assert!(
            pending.iter().all(|k| !detail.contains(path_of(k))),
            "a path is a handle to the key: {detail}"
        );
    }
}

/// CONVENTIONS §6.1: a superseded plan's keys are destroyed at the next
/// sweep, without waiting for it to lapse; the plan that replaced it keeps
/// its own.
#[tokio::test]
async fn conventions_6_1_a_replaced_plans_keys_are_destroyed() {
    let h = H::new().await;
    let first = h
        .mint(KeyAssuranceLevel::RoleSeparated, &level_2_set())
        .await
        .unwrap();
    let old = h
        .plans()
        .preview(draft(ALICE, "a", first), NOW, 3600)
        .await
        .unwrap();
    let second = h
        .mint(KeyAssuranceLevel::RoleSeparated, &level_2_set())
        .await
        .unwrap();
    let new = h
        .plans()
        .preview(draft(ALICE, "b", second.clone()), NOW + 1, 3600)
        .await
        .unwrap();
    let report = sweep(&h.plans_ks, &h.keys_ks, &h.audit, NOW + 2)
        .await
        .unwrap();
    assert_eq!(report.reaped, vec![(old.preview_id.clone(), false)]);
    let kept = h.plans().get(&new.preview_id).await.unwrap().unwrap();
    assert_eq!(kept.pending_keys, second);
}

/// CONVENTIONS §6.1, §12: the entry that publishes a key delivered to a holder
/// has a plan of its own, which names that key. Such a plan that lapsed or was
/// replaced goes, with the key only it had. The delivered key stays, published
/// or not, and no audit row says it was destroyed.
#[tokio::test]
async fn conventions_6_1_a_key_recorded_by_another_plan_is_not_audited_as_destroyed() {
    let of_vtc = |var: &str, pending: Vec<PendingKey>| PlanDraft {
        subject: PlanSubject::Identity { did: VTC.into() },
        base_version_id: Some("1-QmBase".into()),
        ..draft(ALICE, var, pending)
    };
    for (replaced, live) in [(false, false), (false, true), (true, false), (true, true)] {
        let case = format!("replaced={replaced} live={live}");
        let h = H::new().await;
        let requests = [req(IdentityKeyRole::Messaging, KeyType::X25519)];
        let level = KeyAssuranceLevel::RoleSeparated;
        let mut delivered = h.mint(level, &requests).await.unwrap();
        delivered[0].switch = Some(vta_key_roles::rotate::Switch {
            replaces: format!("{VTC}#zOld"),
            activates_at: None,
            overlap_until: None,
            horizon_secs: 3600,
            auto_retire: true,
        });
        let rotation = h
            .plans()
            .preview(of_vtc("rotation", delivered.clone()), NOW, 3600)
            .await
            .unwrap();
        let key_id = stage_for_holder(&h.keys_ks, &rotation, VTC).await.unwrap()[0]
            .key_id
            .clone();
        if live {
            let mut row = schedule(&h.keys_ks, &key_id).await.unwrap().unwrap();
            row.started_in_version_id = "2-QmPublished".into();
            row.cache_horizon_at = NOW;
            row.switch_at = NOW;
            row.overlap_until = NOW + 3600;
            h.keys_ks.insert(schedule_key(&key_id), &row).await.unwrap();
        }

        // Beside the rotation's plan, as another caller's: its own is spent
        // when the change is opened.
        let mut pending = delivered.clone();
        pending.extend(h.mint(level, &requests).await.unwrap());
        let before = h.keys_ks.prefix_iter_raw("").await.unwrap();
        let publishing = |var: &str, pending| PlanDraft {
            caller: BOB.into(),
            ..of_vtc(var, pending)
        };
        let entry = h
            .plans()
            .preview(publishing("entry", pending.clone()), NOW, 1800)
            .await
            .unwrap();
        let at = if replaced {
            h.plans()
                .preview(publishing("next", delivered.clone()), NOW + 1, 1800)
                .await
                .unwrap();
            NOW + 2
        } else {
            NOW + 1800
        };
        let report = sweep(&h.plans_ks, &h.keys_ks, &h.audit, at).await.unwrap();
        assert_eq!(report.reaped, [(entry.preview_id, !replaced)], "{case}");
        assert!(report.kept.is_empty(), "{case}: {report:?}");
        let rows = h
            .recording
            .actions(key_custody::PENDING_KEY_DESTROYED_ACTION);
        let details: Vec<_> = rows.iter().map(|r| r.detail.as_deref().unwrap()).collect();
        assert_eq!(details.len(), 1, "{case}: {details:?}");
        assert_eq!(rows[0].outcome, "success", "{case}");
        assert!(
            details[0].contains(&pending[1].public_key_multibase),
            "{case}: {details:?}"
        );
        let after = h.keys_ks.prefix_iter_raw("").await.unwrap();
        assert!(after == before, "{case}: the delivered key was changed");
    }
}

/// CONVENTIONS §6.1, R2.1: a plan an apply holds is never reaped, even past
/// its lapse — whether its keys were published is the applying request's to
/// say — and its keys are not destroyed.
#[tokio::test]
async fn conventions_6_1_a_plan_mid_apply_is_never_reaped() {
    let h = H::new().await;
    let pending = h
        .mint(KeyAssuranceLevel::RoleSeparated, &level_2_set())
        .await
        .unwrap();
    let plan = h
        .plans()
        .preview(draft(ALICE, "a", pending), NOW, 3600)
        .await
        .unwrap();
    let digest = plan.request_digest.clone();
    let _claimed = h
        .plans()
        .claim(&plan.preview_id, &apply(ALICE, &digest), NOW + 1)
        .await
        .unwrap();
    let report = sweep(&h.plans_ks, &h.keys_ks, &h.audit, NOW + 7200)
        .await
        .unwrap();
    assert!(report.reaped.is_empty());
    assert_eq!(report.stuck_applying, vec![plan.preview_id.clone()]);
    assert!(
        h.recording
            .actions(key_custody::PENDING_KEY_DESTROYED_ACTION)
            .is_empty()
    );
}

/// CONVENTIONS §6.1 (fail closed): a plan whose keys a custodian record
/// already binds was applied; the sweep keeps it rather than destroy keys an
/// identity publishes.
#[tokio::test]
async fn conventions_6_1_bound_keys_are_never_destroyed() {
    let h = H::new().await;
    let pending = h
        .mint(KeyAssuranceLevel::RoleSeparated, &level_2_set())
        .await
        .unwrap();
    let plan = h
        .plans()
        .preview(draft(ALICE, "a", pending), NOW, 3600)
        .await
        .unwrap();
    let forged = vta_key_roles::role_keys::RoleBinding {
        key_id: format!("{VTC}#zKey"),
        did: VTC.into(),
        role: "attestation".into(),
        slot: KeySlot::Current,
        assurance_level: 2,
        export: vta_key_roles::role_keys::ExportPolicy::of(
            IdentityKeyRole::Attestation,
            KeyAssuranceLevel::RoleSeparated,
        ),
        preview_id: plan.preview_id.clone(),
        bound_at: NOW,
    };
    h.keys_ks
        .insert(binding_key(&forged.key_id), &forged)
        .await
        .unwrap();
    let report = sweep(&h.plans_ks, &h.keys_ks, &h.audit, NOW + 3600)
        .await
        .unwrap();
    assert_eq!(report.kept, vec![plan.preview_id.clone()]);
    assert!(h.plans().get(&plan.preview_id).await.unwrap().is_some());
}

/// CONVENTIONS §5.5 item 2; VTI-KEY-110, VTI-KEY-113: an `attestation` or
/// `update` key is never exported and never made exportable, whatever the
/// caller's authority — a super-admin included — while an `operational` key
/// is not sealed by its role.
#[tokio::test]
async fn conventions_5_5_attestation_and_update_keys_never_leave() {
    let h = H::new().await;
    let (pending, ids) = published(&h).await;
    let auth = super_admin();
    for (key, id) in pending.iter().zip(&ids) {
        let sealed = matches!(key.role.as_str(), "attestation" | "update");
        let export = crate::operations::keys::export_key_secret(
            &h.keys_ks,
            &h.imported_ks,
            &h.contexts_ks,
            &h.acl_ks,
            h.stores(),
            &h.engine,
            &h.audit,
            &auth,
            id,
            ExportChannel::Local("test"),
        )
        .await;
        let lift = crate::operations::keys::set_key_exportability(
            &h.keys_ks,
            &h.sessions_ks,
            &h.audit,
            &auth,
            id,
            true,
            "test",
        )
        .await;
        if sealed {
            assert!(
                matches!(
                    export,
                    Err(KeyExportError::Refused(
                        KeyExportRefusal::NeverExportable,
                        _
                    ))
                ),
                "{}: {export:?}",
                key.role
            );
            assert!(
                matches!(
                    lift,
                    Err(KeyOpError::Refused(
                        KeyBoundRefusal::NotPermittedForThisKey,
                        _
                    ))
                ),
                "{}: {lift:?}",
                key.role
            );
        } else {
            assert!(lift.is_ok(), "{}: {lift:?}", key.role);
        }
    }
}

/// CONVENTIONS §5.5 item 3: a key published in a role of an identity is not
/// withdrawn under the identity by `keys/revoke`, by any authority, and stays
/// active.
#[tokio::test]
async fn conventions_5_5_keys_revoke_refuses_a_key_bound_to_an_identity() {
    let h = H::new().await;
    let (_pending, ids) = published(&h).await;
    for id in &ids {
        let err = crate::operations::keys::revoke_key(
            &h.keys_ks,
            &h.imported_ks,
            &h.audit,
            &super_admin(),
            id,
            None,
            "test",
        )
        .await
        .unwrap_err();
        assert!(
            matches!(
                err,
                KeyOpError::Refused(KeyBoundRefusal::BoundToIdentifier, _)
            ),
            "{err:?}"
        );
        let record: KeyRecord = h
            .keys_ks
            .get(crate::keys::store_key(id))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(record.status, KeyStatus::Active);
    }
    assert_eq!(
        h.recording
            .actions("key.revoke")
            .iter()
            .filter(|e| e.outcome == "denied")
            .count(),
        ids.len()
    );
}

/// VTI-KEY-021: a key published in a role of an identity keeps its DID URL —
/// `keys/rename` refuses it, as `keys:invalidArgument` (`keys/rename/0.2`
/// item 3a), by the purpose activation recorded, so its custodian record, keyed
/// by that id, is never orphaned.
#[tokio::test]
async fn vti_key_021_keys_rename_refuses_a_key_bound_to_an_identity() {
    let h = H::new().await;
    let (_pending, ids) = published(&h).await;
    for id in &ids {
        let err = crate::operations::keys::rename_key_typed(
            &h.keys_ks,
            &h.audit,
            &super_admin(),
            id,
            "a-bare-name",
            "test",
        )
        .await
        .unwrap_err();
        assert!(
            matches!(&err, crate::operations::keys::KeyRenameError::InvalidArgument(m)
                if m.contains(id.as_str())),
            "{id}: {err:?}"
        );
        assert!(
            h.keys_ks
                .get::<KeyRecord>(crate::keys::store_key(id))
                .await
                .unwrap()
                .is_some(),
            "{id}: the record stays at its DID URL"
        );
        assert!(binding(&h.keys_ks, id).await.unwrap().is_some(), "{id}");
    }
    assert_eq!(
        h.recording
            .actions("key.rename")
            .iter()
            .filter(|e| e.outcome == "denied")
            .count(),
        ids.len()
    );
}

/// Absence is most restrictive: a custodian record this build cannot read
/// still seals its key.
#[tokio::test]
async fn an_unreadable_custodian_record_still_seals_its_key() {
    let h = H::new().await;
    h.keys_ks
        .insert_raw(binding_key("did:example:1#k"), b"{\"garbage\":1}".to_vec())
        .await
        .unwrap();
    let b = binding(&h.keys_ks, "did:example:1#k")
        .await
        .unwrap()
        .unwrap();
    assert!(b.export.never_exportable);
    assert!(plan_has_bound_keys(&h.keys_ks, "any").await.unwrap());
}

#[path = "role_keys_use_tests.rs"]
mod use_tests;

// ── Step 10f: closing a rotation's record (#3323 review) ─────────────────

const ROT_OLD: &str = "did:webvh:QmVtc:vtc.example#old";
const ROT_OLD2: &str = "did:webvh:QmVtc:vtc.example#old2";
const ROT_NEW: &str = "did:webvh:QmVtc:vtc.example#new";
const ROT_OVERLAP_END: i64 = NOW + 100;

/// A rotation of two predecessors to one successor, stored open.
async fn stored_rotation(h: &H) -> KeyRotationRecord {
    let row = |key_id: &str, side: ScheduleSide, counterpart: &str| KeySchedule {
        key_id: key_id.into(),
        did: VTC.into(),
        role: "operational".into(),
        rotation_id: "prv-rot".into(),
        side,
        counterpart: counterpart.into(),
        started_in_version_id: "2-Qb".into(),
        cache_horizon_at: NOW - 20,
        switch_at: NOW - 10,
        overlap_until: ROT_OVERLAP_END,
        auto_retire: true,
        initiated_by: Some(ALICE.into()),
    };
    let record = KeyRotationRecord::from_rows(
        &[
            row(ROT_NEW, ScheduleSide::Successor, ROT_OLD),
            row(ROT_OLD, ScheduleSide::Predecessor, ROT_NEW),
            row(ROT_OLD2, ScheduleSide::Predecessor, ROT_NEW),
        ],
        Some(NOW - 30),
    )
    .unwrap();
    h.keys_ks
        .insert(rotation_record_key(VTC, "prv-rot"), &record)
        .await
        .unwrap();
    record
}

/// A plan whose published change takes `key` out (`op`), its entry at
/// `version_time` (none: an entry whose time cannot be read).
fn ending_plan(op: &str, key: &str, version_time: Option<&str>) -> Plan {
    let mut plan = Plan::new(
        draft(ALICE, &format!("end-{op}-{key}"), Vec::new()),
        format!("prv-end-{op}-{key}"),
        NOW,
        600,
    );
    // A document that names no mediator, so nothing waits past the horizon.
    plan.preview = json!({
        "changes": [{ "op": op, "verificationMethod": key }],
        "document": { "id": VTC },
    });
    let mut prepared = json!({ "versionId": "3-Qc" });
    if let Some(t) = version_time {
        prepared["logEntry"] = json!(json!({ "versionTime": t }).to_string());
    }
    plan.prepared = Some(prepared);
    plan
}

async fn end_with(h: &H, plan: &Plan) -> Result<(), ActivateError> {
    let mut batch = Batch::new();
    end_rotation_records(
        &h.keys_ks,
        plan,
        VTC,
        &std::collections::HashSet::new(),
        &mut batch,
    )
    .await?;
    if !batch.is_empty() {
        assert!(h.keys_ks.apply_batch(batch).await.unwrap().is_applied());
    }
    Ok(())
}

async fn stored(h: &H) -> KeyRotationRecord {
    rotation_records_for(&h.keys_ks, VTC)
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.rotation_id == "prv-rot")
        .unwrap()
}

fn rfc3339(secs: i64) -> String {
    crate::clock::rfc3339_offset(crate::clock::from_unix_secs(secs).unwrap())
}

/// #3323 review L1: a change whose entry's `versionTime` cannot be read
/// closes nothing — the activation time, always later, is never put in its
/// place (it would read a revocation inside the overlap as one after it). The
/// record stays open, for the history and the clock to read; with the time,
/// the same change closes it at exactly that time.
#[tokio::test]
async fn step_10f_no_readable_version_time_closes_nothing() {
    use vta_key_roles::rotation_record::EndCause;
    let h = H::new().await;
    stored_rotation(&h).await;
    // Both predecessors' key records are gone (out); the successor's revoked.
    end_with(&h, &ending_plan("revokeKey", ROT_OLD, None))
        .await
        .unwrap();
    assert!(stored(&h).await.ended.is_none(), "left open, never guessed");

    let at = ROT_OVERLAP_END - 1;
    end_with(&h, &ending_plan("revokeKey", ROT_OLD, Some(&rfc3339(at))))
        .await
        .unwrap();
    let end = stored(&h).await.ended.expect("closed with its time");
    assert_eq!(end.at, at);
    assert_eq!(end.cause, EndCause::PredecessorRevoked);
    assert_eq!(
        end.state(ROT_OVERLAP_END),
        vta_key_roles::listing::ChangeState::Aborted
    );
}

/// #3323 review L2: a predecessor whose key record cannot be read is read as
/// still in force, never "out": the activation goes on (it never stalls on the
/// row), and a rotation of two predecessors is not closed while one may still
/// be in use — its record stays open, for the history to read.
#[tokio::test]
async fn step_10f_an_unreadable_predecessor_record_is_read_as_in_force() {
    let h = H::new().await;
    stored_rotation(&h).await;
    h.keys_ks
        .insert_raw(
            crate::keys::store_key(ROT_OLD2),
            b"not a key record".to_vec(),
        )
        .await
        .unwrap();
    let plan = ending_plan("retireKey", ROT_OLD, Some(&rfc3339(NOW + 10)));
    end_with(&h, &plan)
        .await
        .expect("the activation is not stalled");
    assert!(stored(&h).await.ended.is_none(), "left open");
}

/// #3323 review L3: a predecessor revoked past the overlap by a change that
/// ends nothing is noted on the record, and the retirement that later ends
/// the rotation records the revocation as its cause.
#[tokio::test]
async fn step_10f_a_revocation_past_the_overlap_is_the_later_ends_cause() {
    use vta_key_roles::rotation_record::EndCause;
    let h = H::new().await;
    stored_rotation(&h).await;
    // `old2` is still in force while `old` is revoked past the overlap.
    let mut live = KeyRecord {
        owner: None,
        owner_handle: None,
        key_id: ROT_OLD2.into(),
        derivation_path: "m/26'/2'/0'/9'".into(),
        key_type: vta_sdk::keys::KeyType::Ed25519,
        status: KeyStatus::Active,
        public_key: "z6MkOld2".into(),
        label: None,
        context_id: None,
        seed_id: None,
        exportable: None,
        origin: KeyOrigin::Derived,
        purpose: None,
        created_at: std::time::SystemTime::UNIX_EPOCH,
        updated_at: std::time::SystemTime::UNIX_EPOCH,
    };
    h.keys_ks
        .insert(crate::keys::store_key(ROT_OLD2), &live)
        .await
        .unwrap();
    let past = ROT_OVERLAP_END + 5;
    end_with(&h, &ending_plan("revokeKey", ROT_OLD, Some(&rfc3339(past))))
        .await
        .unwrap();
    let rec = stored(&h).await;
    assert!(rec.ended.is_none(), "another predecessor is in force");
    assert_eq!(rec.revoked_predecessors, vec![ROT_OLD.to_string()]);

    // Then `old2` is retired: the rotation ends, the revocation its cause.
    live.status = KeyStatus::Revoked;
    h.keys_ks
        .insert(crate::keys::store_key(ROT_OLD2), &live)
        .await
        .unwrap();
    end_with(
        &h,
        &ending_plan("retireKey", ROT_OLD2, Some(&rfc3339(past + 50))),
    )
    .await
    .unwrap();
    let end = stored(&h).await.ended.expect("closed");
    assert_eq!(end.cause, EndCause::PredecessorRevoked);
    assert_eq!(
        end.state(ROT_OVERLAP_END),
        vta_key_roles::listing::ChangeState::Completed
    );
}

// ── The decryption hold (VTI-KEY-236, CONVENTIONS §8) ──

const HELD_KEY: &str = "did:webvh:QmVtc:vtc.example#messaging-old";

/// An active key record of `VTC` at `key_id`, bound to `role`.
async fn bound_record(h: &H, key_id: &str, role: &str) {
    let record = KeyRecord {
        owner: None,
        owner_handle: None,
        key_id: key_id.into(),
        derivation_path: "m/26'/2'/0'/7'".into(),
        key_type: vta_sdk::keys::KeyType::X25519,
        status: KeyStatus::Active,
        public_key: "z6LSheld".into(),
        label: None,
        context_id: Some(CONTEXT.into()),
        seed_id: None,
        exportable: None,
        origin: KeyOrigin::Derived,
        purpose: None,
        created_at: std::time::SystemTime::UNIX_EPOCH,
        updated_at: std::time::SystemTime::UNIX_EPOCH,
    };
    h.keys_ks
        .insert(crate::keys::store_key(key_id), &record)
        .await
        .unwrap();
    h.keys_ks
        .insert_raw(
            format!("{BINDING_PREFIX}{key_id}"),
            serde_json::to_vec(&json!({
                "keyId": key_id,
                "did": VTC,
                "role": role,
                "slot": "current",
                "assuranceLevel": 2,
                "export": { "neverExportable": false, "inBackups": true },
                "previewId": "plan-held",
                "boundAt": 0,
            }))
            .unwrap(),
        )
        .await
        .unwrap();
}

fn holds_for(holders: &[&str]) -> RemovalHolds {
    RemovalHolds {
        holders: holders.iter().map(|h| h.to_string()).collect(),
        ttl: Some(172_800),
        delivery_wait: 0,
    }
}

/// The `versionTime` the [`ending_plan`]s of these tests publish at.
const PUBLISHED: &str = "2026-12-01T00:00:00Z";
const PUBLISHED_SECS: i64 = 1_796_083_200;

/// Snapshot `holds` for `plan` as its apply does before publishing, then
/// activate it against `VTC`, applying the batch.
async fn activate_with(h: &H, plan: &Plan, holds: &RemovalHolds) {
    snapshot_holders(&h.keys_ks, plan, VTC, holds)
        .await
        .unwrap();
    activate(h, plan).await;
}

/// Activate `plan` against `VTC` from what was snapshot for it, as the apply
/// or the reconciler does after publishing.
async fn activate(h: &H, plan: &Plan) {
    let (batch, _, _) = activation_batch(&h.keys_ks, plan, VTC, KeyAssuranceLevel::RoleSeparated)
        .await
        .unwrap();
    assert!(h.keys_ks.apply_batch(batch).await.unwrap().is_applied());
}

/// Record `entry` as a holder of record of `VTC` in the ACL keyspace.
async fn holder_of_record(h: &H, entry: &str) {
    h.acl_ks
        .insert(
            format!("{}{entry}\0{VTC}", vti_common::acl::SECRETS_HOLDER_PREFIX),
            &vti_common::acl::SecretsHolder::new(entry, "did:key:z6MkHolder", VTC),
        )
        .await
        .unwrap();
}

/// VTI-KEY-236 item 1: the change that retires a `messaging` key of an
/// identity with a holder of record records its `holdUntil` — the change's
/// cache horizon, from the document's validity period — beside the key, in
/// the batch that retires its record, naming the holders.
#[tokio::test]
async fn vti_key_236_a_retired_messaging_keys_hold_until_is_recorded_at_publish() {
    let h = H::new().await;
    bound_record(&h, HELD_KEY, "messaging").await;
    activate_with(
        &h,
        &ending_plan("retireKey", HELD_KEY, Some(PUBLISHED)),
        &holds_for(&["entry-1"]),
    )
    .await;
    let record: KeyRecord = h
        .keys_ks
        .get(crate::keys::store_key(HELD_KEY))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        record.status,
        KeyStatus::Revoked,
        "out of force at every door"
    );
    let hold = decryption_hold(&h.keys_ks, HELD_KEY)
        .await
        .unwrap()
        .expect("the hold is recorded");
    assert_eq!(hold.did, VTC);
    assert_eq!(hold.public_key, "z6LSheld");
    assert_eq!(hold.holders, vec!["entry-1".to_string()]);
    assert_eq!(hold.published_at, PUBLISHED_SECS, "the entry's versionTime");
    assert_eq!(
        hold.hold_until,
        hold.published_at + 172_800,
        "the cache horizon"
    );
    assert!(hold.stands_at(hold.hold_until - 1));
    assert!(!hold.stands_at(hold.hold_until));
    assert!(
        h.keys_ks
            .get_raw(format!("{HOLD_HOLDERS_PREFIX}prv-end-retireKey-{HELD_KEY}"))
            .await
            .unwrap()
            .is_none(),
        "the snapshot is spent by the activation"
    );
}

/// VTI-KEY-236 item 1 (#3476 review, S1): the reconciler completing a
/// published change hours later records the hold from the publication — the
/// entry's `versionTime`, and the holders of record snapshot before the entry
/// was published — never from the activation's clock, and never naming an
/// entry that became a holder after publication.
#[tokio::test]
async fn vti_key_236_a_delayed_activation_records_the_hold_as_of_publication() {
    let h = H::new().await;
    bound_record(&h, HELD_KEY, "messaging").await;
    holder_of_record(&h, "entry-1").await;
    // Published five hours ago; the apply snapshot its holders before that.
    let published = crate::clock::now_secs() - 5 * 3_600;
    let version_time = crate::clock::unix_rfc3339_secs(published);
    let plan = ending_plan("retireKey", HELD_KEY, Some(&version_time));
    let before = RemovalHolds::read(&h.acl_ks, VTC, Some(86_400), &json!({ "id": VTC }))
        .await
        .unwrap();
    assert_eq!(before.holders(), ["entry-1".to_string()]);
    snapshot_holders(&h.keys_ks, &plan, VTC, &before)
        .await
        .unwrap();
    // A holder recorded after publication, before the reconciler runs.
    holder_of_record(&h, "entry-2").await;
    activate(&h, &plan).await;
    let hold = decryption_hold(&h.keys_ks, HELD_KEY)
        .await
        .unwrap()
        .expect("the hold is recorded");
    assert_eq!(hold.published_at, published, "the entry's versionTime");
    assert_eq!(hold.hold_until, published + 86_400);
    assert_eq!(
        hold.holders,
        vec!["entry-1".to_string()],
        "only the holders of record at publication"
    );
}

/// VTI-KEY-236 item 1 (#3476 re-review, LOW-1): a `versionTime` ahead of the
/// VTA's clock — an imported chain, a clock stepped back — does not stretch
/// `holdUntil`: publication is read as no later than the activation.
#[tokio::test]
async fn vti_key_236_a_future_version_time_does_not_stretch_the_hold() {
    let h = H::new().await;
    bound_record(&h, HELD_KEY, "messaging").await;
    let before = crate::clock::now_secs();
    let future = crate::clock::unix_rfc3339_secs(before + 30 * 86_400);
    activate_with(
        &h,
        &ending_plan("retireKey", HELD_KEY, Some(&future)),
        &holds_for(&["entry-1"]),
    )
    .await;
    let after = crate::clock::now_secs();
    let hold = decryption_hold(&h.keys_ks, HELD_KEY)
        .await
        .unwrap()
        .expect("the hold is recorded");
    assert!(
        (before..=after).contains(&hold.published_at),
        "clamped to now: {}",
        hold.published_at
    );
    assert_eq!(hold.hold_until, hold.published_at + 172_800);
}

/// CONVENTIONS §8, "The delivery wait": a hold outlasts the cache horizon by
/// the time a message can wait at a mediator — one the document named before
/// the change, or one it names after it. A snapshot written before the wait
/// was recorded counts as an unknown expiry, not as none.
#[tokio::test]
async fn vti_key_236_the_hold_covers_messages_waiting_at_a_mediator() {
    let at_mediator = json!({ "id": VTC, "service": [{
        "id": "#didcomm", "type": "DIDCommMessaging",
        "serviceEndpoint": [{ "uri": "did:web:mediator.example" }],
    }] });
    let direct = json!({ "id": VTC });
    let wait = vta_key_roles::rotate::UNKNOWN_DELIVERY_WAIT_SECS;
    for (before, after) in [
        (&at_mediator, &direct),
        (&direct, &at_mediator),
        (&at_mediator, &at_mediator),
    ] {
        let h = H::new().await;
        bound_record(&h, HELD_KEY, "messaging").await;
        holder_of_record(&h, "entry-1").await;
        let holds = RemovalHolds::read(&h.acl_ks, VTC, None, before)
            .await
            .unwrap();
        let mut plan = ending_plan("retireKey", HELD_KEY, Some(PUBLISHED));
        plan.preview["document"] = after.clone();
        activate_with(&h, &plan, &holds).await;
        let hold = decryption_hold(&h.keys_ks, HELD_KEY)
            .await
            .unwrap()
            .expect("the hold is recorded");
        assert_eq!(hold.hold_until, PUBLISHED_SECS + 86_400 + wait);
    }

    let h = H::new().await;
    bound_record(&h, HELD_KEY, "messaging").await;
    let plan = ending_plan("retireKey", HELD_KEY, Some(PUBLISHED));
    h.keys_ks
        .insert(
            format!("{HOLD_HOLDERS_PREFIX}{}", plan.preview_id),
            &json!({ "did": VTC, "holders": ["entry-1"] }),
        )
        .await
        .unwrap();
    activate(&h, &plan).await;
    let hold = decryption_hold(&h.keys_ks, HELD_KEY)
        .await
        .unwrap()
        .expect("the hold is recorded");
    assert_eq!(hold.hold_until, PUBLISHED_SECS + 86_400 + wait);
}

/// VTI-KEY-236: a change with no snapshot (no holder of record before it
/// was published) records no hold, whoever holds the identity's keys when it
/// is activated; a snapshot of another identity is not this one's.
#[tokio::test]
async fn vti_key_236_no_snapshot_no_hold() {
    let h = H::new().await;
    bound_record(&h, HELD_KEY, "messaging").await;
    holder_of_record(&h, "entry-late").await;
    activate(&h, &ending_plan("retireKey", HELD_KEY, Some(PUBLISHED))).await;
    assert!(
        decryption_hold(&h.keys_ks, HELD_KEY)
            .await
            .unwrap()
            .is_none()
    );
}

/// VTI-KEY-236 item 1: a hold is kept until its `holdUntil` and swept after
/// it, or once its key record is gone with its context; a holder snapshot is
/// swept once its plan is gone (#3476 review, L3).
#[tokio::test]
async fn vti_key_236_holds_are_swept_after_hold_until() {
    let h = H::new().await;
    bound_record(&h, HELD_KEY, "messaging").await;
    activate_with(
        &h,
        &ending_plan("retireKey", HELD_KEY, Some(PUBLISHED)),
        &holds_for(&["entry-1"]),
    )
    .await;
    let hold = decryption_hold(&h.keys_ks, HELD_KEY)
        .await
        .unwrap()
        .unwrap();
    let plans = h.plans();
    assert_eq!(
        sweep_holds(&h.keys_ks, &plans, hold.hold_until - 1)
            .await
            .unwrap(),
        0,
        "kept while it stands"
    );
    assert_eq!(
        sweep_holds(&h.keys_ks, &plans, hold.hold_until)
            .await
            .unwrap(),
        1
    );
    assert!(
        decryption_hold(&h.keys_ks, HELD_KEY)
            .await
            .unwrap()
            .is_none()
    );

    // Its key record gone with its context: swept while it would stand.
    let h = H::new().await;
    bound_record(&h, HELD_KEY, "messaging").await;
    activate_with(
        &h,
        &ending_plan("retireKey", HELD_KEY, Some(PUBLISHED)),
        &holds_for(&["entry-1"]),
    )
    .await;
    h.keys_ks
        .remove(crate::keys::store_key(HELD_KEY))
        .await
        .unwrap();
    assert_eq!(
        sweep_holds(&h.keys_ks, &h.plans(), PUBLISHED_SECS)
            .await
            .unwrap(),
        1
    );

    // A snapshot whose plan is gone.
    let h = H::new().await;
    let plan = ending_plan("retireKey", HELD_KEY, Some(PUBLISHED));
    snapshot_holders(&h.keys_ks, &plan, VTC, &holds_for(&["entry-1"]))
        .await
        .unwrap();
    assert_eq!(
        sweep_holds(&h.keys_ks, &h.plans(), PUBLISHED_SECS)
            .await
            .unwrap(),
        1
    );
}

/// VTI-KEY-236: a revoked key has no hold, so a change revoking for
/// compromise records none; nor does a signing key (nothing to decrypt), nor
/// a key no holder of record held.
#[tokio::test]
async fn vti_key_236_no_hold_for_a_revoked_or_signing_or_unheld_key() {
    let h = H::new().await;
    bound_record(&h, HELD_KEY, "messaging").await;
    activate_with(
        &h,
        &ending_plan("revokeKey", HELD_KEY, Some(PUBLISHED)),
        &holds_for(&["entry-1"]),
    )
    .await;
    assert!(
        decryption_hold(&h.keys_ks, HELD_KEY)
            .await
            .unwrap()
            .is_none(),
        "a revoked key is never held"
    );

    let h = H::new().await;
    bound_record(&h, HELD_KEY, "operational").await;
    activate_with(
        &h,
        &ending_plan("retireKey", HELD_KEY, Some(PUBLISHED)),
        &holds_for(&["entry-1"]),
    )
    .await;
    assert!(
        decryption_hold(&h.keys_ks, HELD_KEY)
            .await
            .unwrap()
            .is_none()
    );

    let h = H::new().await;
    bound_record(&h, HELD_KEY, "messaging").await;
    activate_with(
        &h,
        &ending_plan("retireKey", HELD_KEY, Some(PUBLISHED)),
        &RemovalHolds::default(),
    )
    .await;
    assert!(
        decryption_hold(&h.keys_ks, HELD_KEY)
            .await
            .unwrap()
            .is_none()
    );
}

/// The `ttl` an entry states, when it states one.
#[test]
fn vti_key_236_an_entrys_own_ttl_is_read() {
    assert_eq!(
        entry_ttl(r#"{"parameters":{"ttl":3600},"state":{}}"#),
        Some(3600)
    );
    assert_eq!(entry_ttl(r#"{"parameters":{}}"#), None);
    assert_eq!(entry_ttl("not json"), None);
}
