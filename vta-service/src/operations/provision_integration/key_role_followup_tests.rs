//! The #3378 re-review's follow-ups: a committed identity answers only the
//! request that created it (L-C), a sealed answer is kept and given again
//! (L-A), copies of one request racing (L-B), the holder retired only after
//! the seal (L-D), and stalled creations reconciled or discarded (S2).

use super::*;
use crate::operations::did_webvh::key_role_reconcile::{
    CREATION_GRACE_SECS, DiscardRefusal, DiscardStores, Discarded, Observation, Reconciled,
    creation_discardable, discard,
};
use crate::operations::did_webvh::key_roles::{
    APPLY_LEASE_SECS, RecordedSeal, SealedProvision, record_sealed_provision,
    sweep_sealed_provisions,
};
use vta_key_roles::plan::{Plan, PlanState};

/// The `provision:` row: its holder and request id, and its JSON.
async fn provision_row(ts: &crate::test_support::TestStore) -> (String, String, Value) {
    let rows = ts
        .dids_plans_ks
        .prefix_iter_raw("provision:")
        .await
        .unwrap();
    assert_eq!(rows.len(), 1, "one record per request");
    let key = String::from_utf8(rows[0].0.clone()).unwrap();
    let (holder, request_id) = key
        .strip_prefix("provision:")
        .unwrap()
        .split_once('\0')
        .unwrap();
    (
        holder.to_string(),
        request_id.to_string(),
        serde_json::from_slice(&rows[0].1).unwrap(),
    )
}

/// Whether the `provision:` record holds a sealed answer.
pub(super) async fn answer_recorded(ts: &crate::test_support::TestStore) -> bool {
    provision_row(ts).await.2["sealed"].is_object()
}

/// Whether the request's nonce (`[0; 16]`) is spent.
async fn nonce_spent(ts: &crate::test_support::TestStore) -> bool {
    crate::sealed_nonce_store::PersistentNonceStore::new(ts.sealed_nonces_ks.clone())
        .is_spent(&[0u8; 16])
        .await
        .unwrap()
}

/// The holder's claims as an admin of every context in `contexts`.
async fn holder_claims_in(ts: &crate::test_support::TestStore, contexts: &[&str]) -> AuthClaims {
    let holder = affinidi_crypto::did_key::ed25519_pub_to_did_key(
        &SigningKey::from_bytes(&SEED).verifying_key().to_bytes(),
    );
    let contexts: Vec<String> = contexts.iter().map(|c| c.to_string()).collect();
    crate::test_support::seed_acl_entry(
        &ts.acl_ks,
        &holder,
        crate::acl::Role::Admin,
        contexts.clone(),
    )
    .await;
    AuthClaims {
        did: holder,
        allowed_contexts: contexts,
        ..super_admin_claims()
    }
}

/// The holder's request (nonce `[0; 16]`) for `context`, rolling the admin
/// over to a VTA-minted DID from `admin_template` when one is named.
async fn request_with(context: &str, admin_template: Option<&str>) -> VerifiedBootstrapRequest {
    let pub_bytes = SigningKey::from_bytes(&SEED).verifying_key().to_bytes();
    let client_did = affinidi_crypto::did_key::ed25519_pub_to_did_key(&pub_bytes);
    let ask = BootstrapAsk::TemplateBootstrap(TemplateBootstrapAsk {
        context_hint: Some(context.into()),
        template: DidTemplateRef {
            name: "vtc-key-roles".into(),
            vars: vtc_vars(),
        },
        admin_template: admin_template.map(|name| DidTemplateRef {
            name: name.into(),
            vars: BTreeMap::new(),
        }),
        note: None,
    });
    BootstrapRequest::sign(
        &SEED,
        &client_did,
        [0u8; 16],
        Duration::from_secs(600),
        None,
        ask,
    )
    .await
    .expect("sign bootstrap request")
    .verify()
    .expect("verify bootstrap request")
}

async fn community(ts: &crate::test_support::TestStore) {
    crate::contexts::create_context(&ts.contexts_ks, "community", "Community")
        .await
        .expect("create context");
}

fn is_preview_stale(err: &AppError) -> bool {
    matches!(err, AppError::Validation(m) if m.contains("previewStale"))
}

/// L-C: a committed identity is returned only to the request that created it.
/// The same nonce reused for another context the holder acts in is refused
/// `previewStale`, before and after the answer is sealed: no bundle, and
/// nothing bound to that context.
#[tokio::test]
async fn l_c_a_committed_identity_is_never_returned_to_another_request() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    crate::contexts::create_context(&ts.contexts_ks, "other", "Other")
        .await
        .expect("create context");
    let holder = holder_claims_in(&ts, &["community", "other"]).await;

    submit_crashing_at(&deps, &holder, Stage::Committed).await;
    let (_, did) = recorded(&ts).await;

    let other = || async {
        provision_integration(
            &deps,
            &holder,
            params(request_with("other", None).await, "other"),
        )
        .await
    };
    let err = other()
        .await
        .err()
        .expect("another request, the same nonce");
    assert!(is_preview_stale(&err), "{err:?}");
    let ctx = crate::contexts::get_context(&ts.contexts_ks, "other")
        .await
        .unwrap()
        .unwrap();
    assert!(ctx.did.is_none(), "nothing is bound to the other context");
    assert!(!nonce_spent(&ts).await, "nothing was sealed");
    assert_eq!(webvh_dids(&ts).await, vec![did.clone()]);

    let output = submit(&deps, &holder).await.expect("the original request");
    assert_eq!(
        output.summary.integration_did.as_deref(),
        Some(did.as_str())
    );

    let err = other().await.err().expect("not the request answered");
    assert!(is_preview_stale(&err), "{err:?}");
    assert_eq!(webvh_dids(&ts).await, vec![did]);
}

/// L-A: a response lost after the bundle was recorded — the process dying
/// before the nonce is spent — is answered on resubmission with that same
/// bundle; the nonce is spent then, and no second DID is minted.
#[tokio::test]
async fn l_a_a_lost_response_is_answered_with_the_recorded_bundle() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = holder_claims(&ts, "community").await;

    submit_crashing_at(&deps, &holder, Stage::AnswerRecorded).await;
    let (_, did) = recorded(&ts).await;
    let (_, _, row) = provision_row(&ts).await;
    let armored = row["sealed"]["answer"]["armored"]
        .as_str()
        .expect("the recorded bundle")
        .to_string();
    assert!(
        !nonce_spent(&ts).await,
        "recorded before the nonce is spent"
    );

    let output = submit(&deps, &holder).await.expect("answered");
    assert_eq!(output.armored, armored, "the bundle recorded, not another");
    assert!(nonce_spent(&ts).await);
    let SealedPayloadV1::TemplateBootstrapKeyRoles(p) =
        open_raw_for_test(&output.armored, &output.digest, &SEED)
    else {
        panic!("a key-role bundle");
    };
    assert_eq!(p.integration.did, did);
    assert_eq!(webvh_dids(&ts).await, vec![did]);
}

/// L-A, R2.1: dying after the seal and before the record leaves the nonce
/// unspent, so the same request is answered — the same DID — and never
/// refused as spent with no bundle kept anywhere.
#[tokio::test]
async fn l_a_a_seal_never_recorded_leaves_the_request_answerable() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = holder_claims(&ts, "community").await;

    submit_crashing_at(&deps, &holder, Stage::Sealed).await;
    let (_, did) = recorded(&ts).await;
    assert!(!answer_recorded(&ts).await);
    assert!(!nonce_spent(&ts).await);

    let output = submit(&deps, &holder).await.expect("answered");
    assert_eq!(
        output.summary.integration_did.as_deref(),
        Some(did.as_str())
    );
    assert!(nonce_spent(&ts).await);
    assert!(answer_recorded(&ts).await);
    assert_eq!(webvh_dids(&ts).await, vec![did]);
}

/// L-A: the recorded answer expires. After that the request is refused, and
/// once the sweep drops the record it is refused as spent — never minted
/// again.
#[tokio::test]
async fn l_a_an_expired_answer_is_refused_and_swept() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = holder_claims(&ts, "community").await;
    let output = submit(&deps, &holder).await.expect("provisioned");
    let did = output.summary.integration_did.clone().unwrap();

    let now = crate::clock::now_secs();
    assert_eq!(
        sweep_sealed_provisions(&ts.dids_plans_ks, &ts.sealed_nonces_ks, now)
            .await
            .unwrap(),
        0,
        "nothing is swept before it expires"
    );

    let (holder_did, request_id, mut row) = provision_row(&ts).await;
    row["sealed"]["expiresAt"] = json!(1);
    ts.dids_plans_ks
        .insert_raw(
            format!("provision:{holder_did}\0{request_id}"),
            serde_json::to_vec(&row).unwrap(),
        )
        .await
        .unwrap();

    let err = submit(&deps, &holder).await.err().expect("expired");
    assert!(
        matches!(err, AppError::Conflict(ref m) if m.contains("no longer kept")),
        "{err:?}"
    );
    assert_eq!(
        sweep_sealed_provisions(&ts.dids_plans_ks, &ts.sealed_nonces_ks, now)
            .await
            .unwrap(),
        1
    );
    assert!(
        ts.dids_plans_ks
            .prefix_keys("provision:")
            .await
            .unwrap()
            .is_empty()
    );
    let err = submit(&deps, &holder).await.err().expect("spent");
    assert!(matches!(err, AppError::Conflict(_)), "{err:?}");
    assert_eq!(webvh_dids(&ts).await, vec![did]);
}

/// L-B: two copies of one request sent at once mint one DID, and every copy
/// answered gets the one bundle recorded for it.
#[tokio::test]
async fn l_b_concurrent_copies_of_a_request_mint_once_and_answer_one_bundle() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = holder_claims(&ts, "community").await;

    let (a, b) = tokio::join!(submit(&deps, &holder), submit(&deps, &holder));
    let refusals: Vec<String> = [&a, &b]
        .iter()
        .filter_map(|r| r.as_ref().err().map(|e| format!("{e:?}")))
        .collect();
    let answered: Vec<_> = [a, b].into_iter().filter_map(Result::ok).collect();
    assert!(!answered.is_empty(), "a copy is answered: {refusals:?}");
    assert!(
        answered.iter().all(|o| o.armored == answered[0].armored),
        "one bundle for the request"
    );
    assert_eq!(webvh_dids(&ts).await.len(), 1, "one DID");
    let late = submit(&deps, &holder).await.expect("answered again");
    assert_eq!(late.armored, answered[0].armored);
}

/// L-B: a copy that passed the early checks before another copy recorded its
/// answer is handed that answer at the record; a second answer is never
/// written over the first.
#[tokio::test]
async fn l_b_a_second_answer_is_never_recorded_over_the_first() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = holder_claims(&ts, "community").await;
    let first = submit(&deps, &holder).await.expect("provisioned");
    let (holder_did, request_id, _) = provision_row(&ts).await;

    let other = SealedProvision {
        expires_at: i64::MAX,
        answer: json!({ "armored": "another bundle" }),
    };
    let out = record_sealed_provision(&ts.dids_plans_ks, &holder_did, &request_id, other, None)
        .await
        .unwrap();
    let RecordedSeal::AlreadySealed(kept) = out else {
        panic!("{out:?}");
    };
    assert_eq!(
        kept.answer["armored"].as_str(),
        Some(first.armored.as_str())
    );
    let again = submit(&deps, &holder).await.expect("answered again");
    assert_eq!(again.armored, first.armored);
}

/// L-D: with an admin rollover, the holder's grant is retired only once the
/// bundle is sealed. A failure before that leaves the holder able to send
/// the same request again, which is answered and then retires it.
#[tokio::test]
async fn l_d_a_rollover_retires_the_holder_only_after_the_seal() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = bootstrap_holder(&deps).await;
    let rollover = || async {
        provision_integration(
            &deps,
            &holder,
            params(
                request_with("community", Some("vta-admin")).await,
                "community",
            ),
        )
        .await
    };

    CRASH_AT
        .scope(Stage::Sealed, rollover())
        .await
        .err()
        .expect("the injected crash");
    assert!(
        crate::acl::get_acl_entry(&ts.acl_ks, &holder.did)
            .await
            .unwrap()
            .is_some(),
        "the holder keeps its grant until a bundle is sealed"
    );

    let output = rollover().await.expect("answered");
    assert!(output.summary.admin_rolled_over);
    assert_ne!(output.summary.admin_did, holder.did);
    assert!(
        crate::acl::get_acl_entry(&ts.acl_ks, &holder.did)
            .await
            .unwrap()
            .is_none(),
        "retired once the bundle is sealed"
    );
    assert_eq!(webvh_dids(&ts).await.len(), 1);
}

/// VTI-ACL-074, VTI-ACL-075: an admin rollover retires the holder's entry
/// as a departure — what the holder wrote is transferred to the admin entry
/// it rolled over to where that entry could write it, and suspended
/// otherwise; never left standing on the retired entry.
#[tokio::test]
async fn a_rollover_retires_the_holder_as_a_departure() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = bootstrap_holder(&deps).await;
    let holder_entry = crate::acl::get_acl_entry(&ts.acl_ks, &holder.did)
        .await
        .unwrap()
        .expect("the holder's entry");
    let dep_did = "did:key:zWrittenByTheHolder";
    crate::acl::store_acl_entry(
        &ts.acl_ks,
        &crate::acl::AclEntry::new(dep_did, crate::acl::Role::Application, &holder.did)
            .with_contexts(vec!["community".into()])
            .written_by(&holder_entry),
    )
    .await
    .unwrap();

    let output = provision_integration(
        &deps,
        &holder,
        params(
            request_with("community", Some("vta-admin")).await,
            "community",
        ),
    )
    .await
    .expect("answered");
    assert!(output.summary.admin_rolled_over);
    assert!(
        crate::acl::get_acl_entry(&ts.acl_ks, &holder.did)
            .await
            .unwrap()
            .is_none()
    );
    let admin = crate::acl::get_acl_entry(&ts.acl_ks, &output.summary.admin_did)
        .await
        .unwrap()
        .expect("the admin entry");
    let dep = crate::acl::get_acl_entry(&ts.acl_ks, dep_did)
        .await
        .unwrap()
        .unwrap();
    assert!(
        dep.is_suspended() || dep.writer_entry == admin.entry_id,
        "taken over by the admin entry or suspended: {dep:?}"
    );
    // A rollover is a removal, not a revocation: suspended, it says so
    // (VTI-ACL-078, `acl/_shared/0.6` CONVENTIONS §15 item 8).
    if let Some(s) = &dep.suspension {
        assert_eq!(
            s.cause,
            vti_common::acl::SuspensionCause::Removed,
            "{dep:?}"
        );
    }
}

/// Run the reconciler over `deps` at the wall clock.
async fn reconcile(deps: &ProvisionIntegrationDeps) -> Vec<(String, Reconciled)> {
    let config = deps.config.read().await;
    let append = crate::operations::did_webvh::key_role_append::AppendDeps {
        keys_ks: &deps.keys_ks,
        imported_ks: &deps.imported_ks,
        internal_ks: &deps.internal_ks,
        contexts_ks: &deps.contexts_ks,
        acl_ks: &deps.acl_ks,
        webvh_ks: &deps.webvh_ks,
        plans_ks: &deps.dids_plans_ks,
        // The reconciler sets no posture and never runs the held-key guard,
        // which alone read these three; these deps carry none of them.
        vault_ks: &deps.webvh_ks,
        collection_ks: &deps.webvh_ks,
        audit_ks: &deps.webvh_ks,
        audit: &deps.audit,
        key_engine: &deps.key_engine,
        config: &config,
        did_resolver: deps.did_resolver.as_ref().unwrap(),
        didcomm_bridge: &deps.didcomm_bridge,
        own_keys: None,
        #[cfg(feature = "tsp")]
        tsp: None,
    };
    crate::operations::did_webvh::key_role_reconcile::reconcile_stalled(
        &append,
        &crate::clock::now_secs,
    )
    .await
    .unwrap()
}

async fn plan_of(ts: &crate::test_support::TestStore, preview_id: &str) -> Option<Plan> {
    ts.dids_plans_ks
        .get(format!("plan:{preview_id}"))
        .await
        .unwrap()
}

/// Age a claimed plan by `secs`.
async fn age_claim_by(ts: &crate::test_support::TestStore, preview_id: &str, secs: i64) {
    let mut plan = plan_of(ts, preview_id).await.unwrap();
    let PlanState::Applying { since } = plan.state else {
        panic!("the plan is claimed: {:?}", plan.state);
    };
    plan.state = PlanState::Applying {
        since: since - secs,
    };
    ts.dids_plans_ks
        .insert(format!("plan:{preview_id}"), &plan)
        .await
        .unwrap();
}

/// S2: a creation whose request stopped after its claim and was never sent
/// again is left alone within the lease and the grace, then set aside
/// unpublished (self-published: nothing left the VTA), and the plan sweep
/// destroys its pending keys. The request, sent after all, mints afresh.
#[tokio::test]
async fn s2_an_abandoned_unpublished_creation_is_set_aside_and_its_keys_destroyed() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = holder_claims(&ts, "community").await;

    submit_crashing_at(&deps, &holder, Stage::Claimed).await;
    let (preview_id, did) = recorded(&ts).await;
    assert!(
        !plan_of(&ts, &preview_id)
            .await
            .unwrap()
            .pending_keys
            .is_empty()
    );

    age_claim_by(&ts, &preview_id, APPLY_LEASE_SECS + 1).await;
    assert!(reconcile(&deps).await.is_empty(), "within the grace");

    age_claim_by(&ts, &preview_id, CREATION_GRACE_SECS).await;
    assert_eq!(
        reconcile(&deps).await,
        vec![(preview_id.clone(), Reconciled::Abandoned)]
    );
    let plan = plan_of(&ts, &preview_id).await.unwrap();
    assert!(
        matches!(plan.state, PlanState::Aborted { .. }),
        "{:?}",
        plan.state
    );

    let report = crate::operations::dids::plans::sweep(
        &ts.dids_plans_ks,
        &ts.keys_ks,
        &deps.audit,
        crate::clock::now_secs(),
    )
    .await
    .unwrap();
    assert_eq!(report.reaped, vec![(preview_id.clone(), false)]);
    assert!(report.kept.is_empty(), "every pending key was destroyed");
    assert!(plan_of(&ts, &preview_id).await.is_none());

    let output = submit(&deps, &holder).await.expect("minted afresh");
    assert_ne!(
        output.summary.integration_did.as_deref(),
        Some(did.as_str())
    );
    assert_eq!(webvh_dids(&ts).await.len(), 1);
}

/// S2: a creation whose commit stopped after writing its DID record was
/// published (it commits only after its publish): the reconciler finishes
/// it, never drops it, and the request sent again seals that DID.
#[tokio::test]
async fn s2_a_creation_committed_here_is_finished_not_dropped() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = holder_claims(&ts, "community").await;

    submit_crashing_at(&deps, &holder, Stage::Published).await;
    let (preview_id, did) = recorded(&ts).await;
    let prepared = plan_of(&ts, &preview_id).await.unwrap().prepared.unwrap();
    let now = crate::clock::now();
    crate::webvh_store::store_did(
        &ts.webvh_ks,
        &vta_sdk::webvh::WebvhDidRecord {
            did: did.clone(),
            server_id: "serverless".into(),
            mnemonic: String::new(),
            scid: prepared["scid"].as_str().unwrap().to_string(),
            context_id: "community".into(),
            portable: false,
            log_entry_count: 1,
            pre_rotation_count: 1,
            next_fragment_id: 0,
            created_at: now,
            updated_at: now,
        },
    )
    .await
    .unwrap();

    age_claim_by(&ts, &preview_id, APPLY_LEASE_SECS + CREATION_GRACE_SECS + 1).await;
    let done = reconcile(&deps).await;
    assert!(
        matches!(done.as_slice(), [(id, Reconciled::Completed { .. })] if *id == preview_id),
        "{done:?}"
    );
    assert!(
        plan_of(&ts, &preview_id).await.is_none(),
        "the plan is spent"
    );

    let output = submit(&deps, &holder).await.expect("sealed");
    assert_eq!(
        output.summary.integration_did.as_deref(),
        Some(did.as_str())
    );
    assert_eq!(webvh_dids(&ts).await, vec![did]);
}

/// S2: the operator discard takes a stalled creation nothing can have
/// published — self-published, not committed — and refuses one within the
/// lease, one committed here, a hosted one its host was read serving, and a
/// hosted one with no reading of its host.
#[tokio::test]
async fn s2_the_operator_discard_judges_creations_by_what_can_have_been_published() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = holder_claims(&ts, "community").await;

    submit_crashing_at(&deps, &holder, Stage::Claimed).await;
    let (preview_id, _) = recorded(&ts).await;
    let plan = plan_of(&ts, &preview_id).await.unwrap();
    let now = crate::clock::now_secs();
    let later = now + APPLY_LEASE_SECS + 1;
    let version = plan.prepared.as_ref().unwrap()["versionId"]
        .as_str()
        .unwrap()
        .to_string();
    let none = Observation::default();

    assert!(matches!(
        creation_discardable(&plan, false, &none, now),
        Err(DiscardRefusal::WithinLease(..))
    ));
    assert_eq!(
        creation_discardable(&plan, true, &none, later),
        Err(DiscardRefusal::EntryCommitted(version.clone()))
    );
    assert_eq!(creation_discardable(&plan, false, &none, later), Ok(()));

    let mut hosted = plan.clone();
    hosted.prepared.as_mut().unwrap()["publish"] =
        json!({ "mode": "server", "serverId": "host", "pathLabel": "p" });
    assert!(matches!(
        creation_discardable(&hosted, false, &none, later),
        Err(DiscardRefusal::NoHostEvidence(_))
    ));
    let served = Observation {
        host_version_id: Some(version.clone()),
        host_read_at: Some(later),
        ..Observation::default()
    };
    assert_eq!(
        creation_discardable(&hosted, false, &served, later),
        Err(DiscardRefusal::CreationPublished(version))
    );

    age_claim_by(&ts, &preview_id, APPLY_LEASE_SECS + 1).await;
    let stores = DiscardStores {
        plans_ks: &ts.dids_plans_ks,
        webvh_ks: &ts.webvh_ks,
        keys_ks: &ts.keys_ks,
        audit: &deps.audit,
    };
    let out = discard(&stores, &preview_id, "test", "abandoned", now, false)
        .await
        .expect("discarded");
    assert!(matches!(out, Discarded::CreationSetAside(_)), "{out:?}");
    assert!(matches!(
        plan_of(&ts, &preview_id).await.unwrap().state,
        PlanState::Aborted { .. }
    ));
}

// ---------------------------------------------------------------------------
// The #3387 review: positive evidence of absence before a creation's keys go
// (M1, L2), the claim rotation after the recorded answer (S1), a failed rollover
// retried (L1), and the nonce spent before an expired answer goes (L3).
// ---------------------------------------------------------------------------

use crate::operations::did_webvh::key_role_reconcile::{
    CreationVerdict, SlotEvidence, judge_creation, slot_evidence,
};
use crate::operations::dids::plans::PlanStore;
use crate::webvh_host::{ServedLog, SlotReading};

/// A reading whose host record URL and resolution URL answer alike.
fn reading(head: Option<&str>, served: ServedLog) -> Result<SlotReading, AppError> {
    Ok(SlotReading::new(
        head.map(str::to_string),
        served.clone(),
        served,
    ))
}

fn log_of(version_id: &str) -> ServedLog {
    ServedLog::Log(format!("{}\n", json!({ "versionId": version_id })))
}

/// Make the claimed creation `preview_id` publish through a hosting service
/// this VTA has no record of, so every read of its host fails; its
/// `versionId`.
async fn make_hosted(ts: &crate::test_support::TestStore, preview_id: &str) -> String {
    let mut plan = plan_of(ts, preview_id).await.unwrap();
    let prepared = plan.prepared.as_mut().unwrap();
    prepared["publish"] = json!({ "mode": "server", "serverId": "host", "pathLabel": "p" });
    let version = prepared["versionId"].as_str().unwrap().to_string();
    ts.dids_plans_ks
        .insert(format!("plan:{preview_id}"), &plan)
        .await
        .unwrap();
    version
}

async fn sweep_plans(
    ts: &crate::test_support::TestStore,
    deps: &ProvisionIntegrationDeps,
) -> crate::operations::dids::plans::SweepReport {
    crate::operations::dids::plans::sweep(
        &ts.dids_plans_ks,
        &ts.keys_ks,
        &deps.audit,
        crate::clock::now_secs(),
    )
    .await
    .unwrap()
}

/// M1: only "no head named" **and** "the public log URL answers not-found"
/// reads as absent. A host that names no head while it serves the log, a
/// head beside a not-found log, a missing URL, an unreadable log and an error
/// tell nothing, or tell it is published.
#[test]
fn m1_only_a_head_and_a_log_both_absent_read_as_absent() {
    let v = "1-zTarget";
    assert_eq!(
        slot_evidence(&reading(None, ServedLog::NotFound), v),
        SlotEvidence::Absent
    );
    assert_eq!(
        slot_evidence(&reading(None, log_of(v)), v),
        SlotEvidence::Serves(v.into()),
        "a host omitting its head while serving the entry"
    );
    assert_eq!(
        slot_evidence(&reading(None, log_of("1-zOther")), v),
        SlotEvidence::Other("1-zOther".into())
    );
    assert_eq!(
        slot_evidence(&reading(Some(v), ServedLog::NotFound), v),
        SlotEvidence::Serves(v.into()),
        "a head beside a not-found log is a disagreement, never absence"
    );
    assert_eq!(
        slot_evidence(&reading(None, ServedLog::NoUrl), v),
        SlotEvidence::Unknown
    );
    assert_eq!(
        slot_evidence(&reading(None, ServedLog::Log("not json".into())), v),
        SlotEvidence::Unknown
    );
    assert_eq!(
        slot_evidence(&Err(AppError::Internal("timeout".into())), v),
        SlotEvidence::Unknown
    );
}

/// M1: a creation is unpublished only after two empty reads at least
/// `CREATION_GRACE_SECS` apart, with nothing else read between them; a host
/// that omits its head while serving the log is never judged unpublished,
/// and an error starts the wait again.
#[tokio::test]
async fn m1_unpublished_needs_two_empty_reads_apart_and_nothing_between() {
    let ts = open_test_store().await;
    let plans = PlanStore::new(&ts.dids_plans_ks);
    let (id, v) = ("pv_m1", "1-zTarget");
    let t = 1_000_000;
    let empty = || reading(None, ServedLog::NotFound);

    assert_eq!(
        judge_creation(&plans, id, empty(), v, t).await.unwrap(),
        CreationVerdict::Waiting
    );
    assert_eq!(
        judge_creation(&plans, id, empty(), v, t + CREATION_GRACE_SECS - 1)
            .await
            .unwrap(),
        CreationVerdict::Waiting,
        "within the grace"
    );
    // The host omits its head but serves the entry: published, and the
    // earlier empty read is forgotten.
    assert_eq!(
        judge_creation(
            &plans,
            id,
            reading(None, log_of(v)),
            v,
            t + CREATION_GRACE_SECS
        )
        .await
        .unwrap(),
        CreationVerdict::Published(v.into())
    );
    assert_eq!(
        judge_creation(&plans, id, empty(), v, t + 2 * CREATION_GRACE_SECS)
            .await
            .unwrap(),
        CreationVerdict::Waiting,
        "the wait starts again"
    );
    // A transient error is Waiting, and starts the wait again too.
    assert_eq!(
        judge_creation(
            &plans,
            id,
            Err(AppError::Internal("timeout".into())),
            v,
            t + 3 * CREATION_GRACE_SECS
        )
        .await
        .unwrap(),
        CreationVerdict::Waiting
    );
    assert_eq!(
        judge_creation(&plans, id, empty(), v, t + 4 * CREATION_GRACE_SECS)
            .await
            .unwrap(),
        CreationVerdict::Waiting
    );
    assert!(!plans.absence_confirmed(id).await.unwrap());
    assert_eq!(
        judge_creation(&plans, id, empty(), v, t + 5 * CREATION_GRACE_SECS)
            .await
            .unwrap(),
        CreationVerdict::Unpublished
    );
    assert!(plans.absence_confirmed(id).await.unwrap());
}

/// M1: a hosted creation whose host cannot be read is never abandoned: the
/// reconciler waits, the plan stays claimed and the sweep keeps its keys.
#[tokio::test]
async fn m1_a_hosted_creation_whose_host_cannot_be_read_waits() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = holder_claims(&ts, "community").await;

    submit_crashing_at(&deps, &holder, Stage::Claimed).await;
    let (preview_id, _) = recorded(&ts).await;
    make_hosted(&ts, &preview_id).await;
    age_claim_by(&ts, &preview_id, APPLY_LEASE_SECS + CREATION_GRACE_SECS + 1).await;

    let done = reconcile(&deps).await;
    assert!(
        matches!(done.as_slice(), [(id, Reconciled::Waiting { .. })] if *id == preview_id),
        "{done:?}"
    );
    let plan = plan_of(&ts, &preview_id).await.unwrap();
    assert!(
        matches!(plan.state, PlanState::Applying { .. }),
        "{:?}",
        plan.state
    );
    let report = sweep_plans(&ts, &deps).await;
    assert!(report.reaped.is_empty());
    assert!(
        !plan_of(&ts, &preview_id)
            .await
            .unwrap()
            .pending_keys
            .is_empty()
    );
}

/// Hand the claimed creation `preview_id` back after a publish attempt, as a
/// publish that errored on this side does, and let it lapse.
async fn release_after_attempt(ts: &crate::test_support::TestStore, preview_id: &str) {
    let plans = PlanStore::new(&ts.dids_plans_ks);
    plans
        .record_publish_attempt(preview_id, crate::clock::now_secs())
        .await
        .unwrap();
    let mut plan = plan_of(ts, preview_id).await.unwrap();
    plan.state = PlanState::Pending;
    plan.expires_at = crate::clock::now_secs() - 1;
    ts.dids_plans_ks
        .insert(format!("plan:{preview_id}"), &plan)
        .await
        .unwrap();
}

/// L2: a creation handed back after a publish attempt and lapsed keeps its
/// keys until its host is read serving nothing at its slot on two reads
/// apart: never on the lapse alone, nor while its host cannot be read.
#[tokio::test]
async fn l2_a_lapsed_creation_whose_publish_was_attempted_waits_for_its_host() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = holder_claims(&ts, "community").await;

    submit_crashing_at(&deps, &holder, Stage::Claimed).await;
    let (preview_id, _) = recorded(&ts).await;
    let version = make_hosted(&ts, &preview_id).await;
    release_after_attempt(&ts, &preview_id).await;

    let report = sweep_plans(&ts, &deps).await;
    assert!(report.reaped.is_empty(), "never on the lapse alone");
    assert_eq!(report.kept, vec![preview_id.clone()]);

    // Its host cannot be read: the reconciler waits, the keys stay.
    let done = reconcile(&deps).await;
    assert!(
        matches!(done.as_slice(), [(id, Reconciled::Waiting { .. })] if *id == preview_id),
        "{done:?}"
    );
    assert!(sweep_plans(&ts, &deps).await.reaped.is_empty());

    // Two empty reads apart: confirmed unpublished, and only then reaped.
    let plans = PlanStore::new(&ts.dids_plans_ks);
    let now = crate::clock::now_secs();
    let empty = || reading(None, ServedLog::NotFound);
    assert_eq!(
        judge_creation(&plans, &preview_id, empty(), &version, now)
            .await
            .unwrap(),
        CreationVerdict::Waiting
    );
    assert!(sweep_plans(&ts, &deps).await.reaped.is_empty());
    assert_eq!(
        judge_creation(
            &plans,
            &preview_id,
            empty(),
            &version,
            now + CREATION_GRACE_SECS
        )
        .await
        .unwrap(),
        CreationVerdict::Unpublished
    );
    let report = sweep_plans(&ts, &deps).await;
    assert_eq!(report.reaped, vec![(preview_id.clone(), true)]);
    assert!(report.kept.is_empty(), "every pending key was destroyed");
}

/// L2: a lapsed creation whose host serves its entry is held again as a
/// stalled claim, its keys kept and never reaped, for the same request to
/// commit.
#[tokio::test]
async fn l2_a_lapsed_creation_its_host_serves_is_held_again() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = holder_claims(&ts, "community").await;

    submit_crashing_at(&deps, &holder, Stage::Claimed).await;
    let (preview_id, _) = recorded(&ts).await;
    let version = make_hosted(&ts, &preview_id).await;
    release_after_attempt(&ts, &preview_id).await;

    let plans = PlanStore::new(&ts.dids_plans_ks);
    let now = crate::clock::now_secs();
    assert_eq!(
        judge_creation(
            &plans,
            &preview_id,
            reading(None, log_of(&version)),
            &version,
            now
        )
        .await
        .unwrap(),
        CreationVerdict::Published(version.clone())
    );
    let plan = plan_of(&ts, &preview_id).await.unwrap();
    assert!(plans.hold_published_creation(&plan, now).await.unwrap());
    assert!(matches!(
        plan_of(&ts, &preview_id).await.unwrap().state,
        PlanState::Applying { .. }
    ));
    let report = sweep_plans(&ts, &deps).await;
    assert!(report.reaped.is_empty());
    assert!(
        !plan_of(&ts, &preview_id)
            .await
            .unwrap()
            .pending_keys
            .is_empty()
    );
}

/// L3: an answer recorded by a process that died before spending its nonce,
/// and never asked for again, has its nonce spent by the sweep before the
/// row goes; a later submission is refused as spent, never minted again.
#[tokio::test]
async fn l3_the_sweep_spends_the_nonce_before_dropping_the_answer() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = holder_claims(&ts, "community").await;

    submit_crashing_at(&deps, &holder, Stage::AnswerRecorded).await;
    let (_, did) = recorded(&ts).await;
    assert!(!nonce_spent(&ts).await);

    let (holder_did, request_id, mut row) = provision_row(&ts).await;
    row["sealed"]["expiresAt"] = json!(1);
    ts.dids_plans_ks
        .insert_raw(
            format!("provision:{holder_did}\0{request_id}"),
            serde_json::to_vec(&row).unwrap(),
        )
        .await
        .unwrap();
    let now = crate::clock::now_secs();
    assert_eq!(
        sweep_sealed_provisions(&ts.dids_plans_ks, &ts.sealed_nonces_ks, now)
            .await
            .unwrap(),
        1
    );
    assert!(nonce_spent(&ts).await, "spent before the row went");
    assert!(
        ts.dids_plans_ks
            .prefix_keys("provision:")
            .await
            .unwrap()
            .is_empty()
    );
    let err = submit(&deps, &holder).await.err().expect("spent");
    assert!(matches!(err, AppError::Conflict(_)), "{err:?}");
    assert_eq!(webvh_dids(&ts).await, vec![did]);
}

/// The holder as an operator grants it for a level-2 provisioning: admin of
/// `community`, a bootstrap entry whose claim window closes in an hour
/// (`--claim-by 1h`).
async fn bootstrap_holder(deps: &ProvisionIntegrationDeps) -> AuthClaims {
    let holder = affinidi_crypto::did_key::ed25519_pub_to_did_key(
        &SigningKey::from_bytes(&SEED).verifying_key().to_bytes(),
    );
    crate::operations::acl::create_acl(
        &deps.acl_ks,
        &deps.audit,
        &deps.keys_ks,
        &deps.contexts_ks,
        &super_admin_claims(),
        crate::operations::acl::CreateAclParams {
            attestation_grants: Vec::new(),
            did: holder.clone(),
            role: crate::acl::Role::Admin,
            allowed_contexts: vec!["community".into()],
            claim_by: Some(vti_common::auth::session::now_epoch() + 3600),
            ..Default::default()
        },
        "test",
    )
    .await
    .expect("the operator enrols the bootstrap holder");
    AuthClaims {
        did: holder,
        allowed_contexts: vec!["community".into()],
        ..super_admin_claims()
    }
}

/// The claim rotation's audit rows (`acl.swap`) with `outcome`.
async fn claim_rows(ts: &crate::test_support::TestStore, outcome: &str) -> usize {
    use vta_sdk::protocols::audit_management::list::AuditLogEntry;
    ts.audit_ks
        .prefix_iter_raw("log:")
        .await
        .unwrap()
        .iter()
        .filter_map(|(_, v)| serde_json::from_slice::<AuditLogEntry>(v).ok())
        .filter(|e| e.action == "acl.swap" && e.outcome == outcome)
        .count()
}

async fn rollover_rows(ts: &crate::test_support::TestStore) -> Vec<(Vec<u8>, Vec<u8>)> {
    ts.dids_plans_ks.prefix_iter_raw("rollover:").await.unwrap()
}

async fn submit_rollover(
    deps: &ProvisionIntegrationDeps,
    holder: &AuthClaims,
) -> Result<ProvisionIntegrationOutput, AppError> {
    provision_integration(
        deps,
        holder,
        params(
            request_with("community", Some("vta-admin")).await,
            "community",
        ),
    )
    .await
}

/// S1: a real `--claim-by 1h` holder. Its response lost after the answer is
/// recorded (the process dying before the claim rotation), it still
/// authenticates, sends the same request again, gets the same bundle, and the
/// rotation completes then, once.
#[tokio::test]
async fn s1_a_bootstrap_holder_whose_response_was_lost_is_answered_and_handed_off_once() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = bootstrap_holder(&deps).await;

    CRASH_AT
        .scope(Stage::AnswerRecorded, submit_rollover(&deps, &holder))
        .await
        .err()
        .expect("the injected crash");
    let entry = crate::acl::get_acl_entry(&ts.acl_ks, &holder.did)
        .await
        .unwrap()
        .expect("the holder keeps its entry until its answer is handed over");
    assert!(entry.is_unclaimed(), "its bootstrap entry unclaimed");
    assert_eq!(rollover_rows(&ts).await.len(), 1, "the claim is owed");
    let (_, _, row) = provision_row(&ts).await;
    let armored = row["sealed"]["answer"]["armored"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(claim_rows(&ts, "success").await, 0);

    let output = submit_rollover(&deps, &holder).await.expect("answered");
    assert_eq!(output.armored, armored, "the recorded bundle");
    assert!(output.summary.admin_rolled_over);
    let successor = crate::acl::get_acl_entry(&ts.acl_ks, &output.summary.admin_did)
        .await
        .unwrap()
        .expect("the successor is written");
    assert_eq!(successor.claim_by, None);
    assert!(
        crate::acl::get_acl_entry(&ts.acl_ks, &holder.did)
            .await
            .unwrap()
            .is_none(),
        "the holder's entry is consumed"
    );
    assert!(rollover_rows(&ts).await.is_empty());
    assert_eq!(claim_rows(&ts, "success").await, 1);

    // Nothing is owed any more: the reconciler changes nothing.
    let later = crate::clock::now_secs() + 10 * super::rollover::ROLLOVER_GRACE_SECS;
    assert_eq!(
        super::rollover::settle_pending(&deps, later).await.unwrap(),
        0
    );
    assert_eq!(claim_rows(&ts, "success").await, 1, "once");
    assert_eq!(webvh_dids(&ts).await.len(), 1);
}

/// S1: dying between the admin's registration and the seal leaves the
/// bootstrap holder its entry (nothing was written for the successor), so the
/// same request is answered and claimed then.
#[tokio::test]
async fn s1_a_bootstrap_holder_keeps_its_entry_until_the_answer_is_recorded() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = bootstrap_holder(&deps).await;

    CRASH_AT
        .scope(Stage::Sealed, submit_rollover(&deps, &holder))
        .await
        .err()
        .expect("the injected crash");
    assert!(
        crate::acl::get_acl_entry(&ts.acl_ks, &holder.did)
            .await
            .unwrap()
            .is_some_and(|e| e.is_unclaimed())
    );
    assert!(
        rollover_rows(&ts).await.is_empty(),
        "no answer, nothing owed"
    );

    let output = submit_rollover(&deps, &holder).await.expect("answered");
    assert!(
        crate::acl::get_acl_entry(&ts.acl_ks, &output.summary.admin_did)
            .await
            .unwrap()
            .is_some()
    );
    assert!(
        crate::acl::get_acl_entry(&ts.acl_ks, &holder.did)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(claim_rows(&ts, "success").await, 1);
}

/// L1: a rollover owed after the answer is retried by the reconciler from
/// its record: never before its grace when nobody attempted it, at once
/// after an attempt failed, until it is done.
#[tokio::test]
async fn l1_a_failed_rollover_is_retried_from_its_record() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = bootstrap_holder(&deps).await;

    CRASH_AT
        .scope(Stage::AnswerRecorded, submit_rollover(&deps, &holder))
        .await
        .err()
        .expect("the injected crash");
    let rows = rollover_rows(&ts).await;
    let (key, raw) = rows[0].clone();
    let good: Value = serde_json::from_slice(&raw).unwrap();
    let admin_did = good["adminDid"].as_str().unwrap().to_string();
    let recorded_at = good["recordedAt"].as_i64().unwrap();

    // Nobody attempted it: left for a resubmission within the grace.
    assert_eq!(
        super::rollover::settle_pending(&deps, recorded_at)
            .await
            .unwrap(),
        0
    );

    // A successor the bootstrap entry does not admit: the attempt fails, is alerted
    // and recorded, and the holder keeps its entry.
    let mut bad = good.clone();
    bad["handoff"]["capabilities"] = json!(["persona-holder"]);
    ts.dids_plans_ks
        .insert_raw(key.clone(), serde_json::to_vec(&bad).unwrap())
        .await
        .unwrap();
    let due = recorded_at + super::rollover::ROLLOVER_GRACE_SECS;
    assert_eq!(
        super::rollover::settle_pending(&deps, due).await.unwrap(),
        0
    );
    let held: Value = serde_json::from_slice(&rollover_rows(&ts).await[0].1).unwrap();
    assert!(
        held["attemptedAt"].is_i64(),
        "the failed attempt is recorded"
    );
    assert!(
        crate::acl::get_acl_entry(&ts.acl_ks, &holder.did)
            .await
            .unwrap()
            .is_some()
    );

    // Corrected, a failed rollover is retried on the next pass, grace or not.
    let mut fixed = good.clone();
    fixed["attemptedAt"] = held["attemptedAt"].clone();
    ts.dids_plans_ks
        .insert_raw(key, serde_json::to_vec(&fixed).unwrap())
        .await
        .unwrap();
    assert_eq!(
        super::rollover::settle_pending(&deps, recorded_at)
            .await
            .unwrap(),
        1
    );
    assert!(rollover_rows(&ts).await.is_empty());
    assert!(
        crate::acl::get_acl_entry(&ts.acl_ks, &holder.did)
            .await
            .unwrap()
            .is_none()
    );
    assert!(
        crate::acl::get_acl_entry(&ts.acl_ks, &admin_did)
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(claim_rows(&ts, "success").await, 1);
}

/// L1: a retirement rollover — one an earlier release recorded for a holder
/// entry without a claim window — left owed by a process that died after the
/// answer is performed by the reconciler after its grace: the holder is retired.
#[tokio::test]
async fn l1_an_owed_retirement_is_performed_after_its_grace() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = bootstrap_holder(&deps).await;

    CRASH_AT
        .scope(Stage::AnswerRecorded, submit_rollover(&deps, &holder))
        .await
        .err()
        .expect("the injected crash");
    let rows = rollover_rows(&ts).await;
    assert_eq!(rows.len(), 1);
    let mut owed: Value = serde_json::from_slice(&rows[0].1).unwrap();
    owed.as_object_mut()
        .unwrap()
        .remove("handoff")
        .expect("a claim rotation, recorded here as a retirement");
    ts.dids_plans_ks
        .insert_raw(rows[0].0.clone(), serde_json::to_vec(&owed).unwrap())
        .await
        .unwrap();
    let recorded_at = owed["recordedAt"].as_i64().unwrap();
    assert!(
        crate::acl::get_acl_entry(&ts.acl_ks, &holder.did)
            .await
            .unwrap()
            .is_some()
    );

    let due = recorded_at + super::rollover::ROLLOVER_GRACE_SECS;
    assert_eq!(
        super::rollover::settle_pending(&deps, due).await.unwrap(),
        1
    );
    assert!(
        crate::acl::get_acl_entry(&ts.acl_ks, &holder.did)
            .await
            .unwrap()
            .is_none(),
        "retired"
    );
    assert!(rollover_rows(&ts).await.is_empty());
}

// ---------------------------------------------------------------------------
// The #3388 review: the creation lock keyed per holder and context (S1),
// absence read at the DID's own resolution URL too (L1), a rollover that can
// never succeed dropped once (L2), and a rollover bound to the bootstrap entry
// it was checked against (L3).
// ---------------------------------------------------------------------------

/// S1: a provisioning waiting on its host holds the creation lock of its own
/// holder and context only. Another context's provisioning goes ahead; a copy
/// in the same holder and context waits for it.
#[tokio::test]
async fn s1_3388_the_creation_lock_holds_one_holder_and_context_only() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    crate::contexts::create_context(&ts.contexts_ks, "other", "Other")
        .await
        .expect("create context");
    let holder = holder_claims_in(&ts, &["community", "other"]).await;

    // A preview stalled on a slow host, holding the community's lock.
    let stalled =
        crate::operations::did_webvh::key_roles::hold_provision_lock(&holder.did, "community")
            .await;

    let blocked = tokio::time::timeout(Duration::from_millis(500), async {
        provision_integration(
            &deps,
            &holder,
            params(request_with("community", None).await, "community"),
        )
        .await
    })
    .await;
    assert!(blocked.is_err(), "the same holder and context waits");
    assert!(
        webvh_dids(&ts).await.is_empty(),
        "nothing was minted behind the lock"
    );

    let other = tokio::time::timeout(Duration::from_secs(60), async {
        provision_integration(
            &deps,
            &holder,
            params(request_with("other", None).await, "other"),
        )
        .await
    })
    .await
    .expect("another context does not wait on the stalled host")
    .expect("provisioned");
    assert!(other.summary.integration_did.is_some());
    drop(stalled);
    assert_eq!(webvh_dids(&ts).await.len(), 1);
}

fn reading_at(served: ServedLog, resolved: ServedLog) -> Result<SlotReading, AppError> {
    Ok(SlotReading::new(None, served, resolved))
}

/// L1: absence needs the DID's own resolution URL to answer not-found too.
/// The host's record URL answering 404 while the resolution URL serves the
/// entry is published; while it serves another log, diverged; while it
/// cannot be told, nothing is concluded.
#[test]
fn l1_3388_absence_needs_the_resolution_url_to_answer_not_found_too() {
    let v = "1-zTarget";
    assert_eq!(
        slot_evidence(&reading_at(ServedLog::NotFound, ServedLog::NotFound), v),
        SlotEvidence::Absent
    );
    assert_eq!(
        slot_evidence(&reading_at(ServedLog::NotFound, log_of(v)), v),
        SlotEvidence::Serves(v.into()),
        "the host's record names a wrong path; resolvers read the entry"
    );
    assert_eq!(
        slot_evidence(&reading_at(log_of(v), ServedLog::NotFound), v),
        SlotEvidence::Serves(v.into())
    );
    assert_eq!(
        slot_evidence(&reading_at(ServedLog::NotFound, log_of("1-zOther")), v),
        SlotEvidence::Other("1-zOther".into())
    );
    assert_eq!(
        slot_evidence(&reading_at(ServedLog::NotFound, ServedLog::NoUrl), v),
        SlotEvidence::Unknown,
        "a DID with no resolution URL tells nothing"
    );
    assert_eq!(
        slot_evidence(
            &reading_at(ServedLog::NotFound, ServedLog::Log("not json".into())),
            v
        ),
        SlotEvidence::Unknown
    );
}

/// L1: the resolution URL is the method's, derived from the DID, never the
/// host's record.
#[test]
fn l1_3388_the_resolution_url_is_derived_from_the_did() {
    assert_eq!(
        crate::webvh_host::did_log_url("did:webvh:QmScid:example.com:dids:alice").unwrap(),
        "https://example.com/dids/alice/did.jsonl"
    );
    assert!(crate::webvh_host::did_log_url("did:key:z6Mk").is_err());
}

/// L2: a claim whose bootstrap entry has lapsed can never be made. The
/// reconciler alerts and audits it once, drops the row, and writes nothing:
/// no successor, no second attempt.
#[tokio::test]
async fn l2_3388_a_lapsed_claim_is_dropped_once_not_retried() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = bootstrap_holder(&deps).await;

    CRASH_AT
        .scope(Stage::AnswerRecorded, submit_rollover(&deps, &holder))
        .await
        .err()
        .expect("the injected crash");
    let owed: Value = serde_json::from_slice(&rollover_rows(&ts).await[0].1).unwrap();
    let admin_did = owed["adminDid"].as_str().unwrap().to_string();
    let recorded_at = owed["recordedAt"].as_i64().unwrap();

    // The entry lapses before anything settles it.
    let mut entry = crate::acl::get_acl_entry(&ts.acl_ks, &holder.did)
        .await
        .unwrap()
        .unwrap();
    entry.claim_by = Some(1);
    vti_common::acl::store_acl_entry(&ts.acl_ks, &entry)
        .await
        .unwrap();

    let due = recorded_at + super::rollover::ROLLOVER_GRACE_SECS;
    assert_eq!(
        super::rollover::settle_pending(&deps, due).await.unwrap(),
        0
    );
    assert!(rollover_rows(&ts).await.is_empty(), "dropped, not retried");
    assert_eq!(claim_rows(&ts, "failure").await, 1, "audited once");
    assert!(
        crate::acl::get_acl_entry(&ts.acl_ks, &admin_did)
            .await
            .unwrap()
            .is_none()
    );

    assert_eq!(
        super::rollover::settle_pending(&deps, due + 60)
            .await
            .unwrap(),
        0
    );
    assert_eq!(claim_rows(&ts, "failure").await, 1, "no second alert");
}

/// L2: for the pure rule, a claim window past its deadline is terminal; a
/// live one is not, and an entry with none is not a claim at all.
#[tokio::test]
async fn l2_3388_a_lapsed_claim_window_is_never_exercisable() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = bootstrap_holder(&deps).await;
    let mut entry = crate::acl::get_acl_entry(&ts.acl_ks, &holder.did)
        .await
        .unwrap()
        .unwrap();
    let binding = super::rollover::ClaimBinding::of(&entry).expect("unclaimed");
    let now = vti_common::auth::session::now_epoch();
    assert!(super::rollover::never_exercisable(&entry, Some(&binding), now).is_none());
    entry.claim_by = Some(now - 1);
    assert!(
        super::rollover::never_exercisable(&entry, Some(&binding), now)
            .unwrap()
            .contains("lapsed")
    );
    entry.claim_by = None;
    assert!(super::rollover::ClaimBinding::of(&entry).is_none());
    assert!(super::rollover::never_exercisable(&entry, Some(&binding), now).is_none());
}

/// L3: the rollover row names the bootstrap entry it was checked against, and
/// a row whose holder now holds another — a later re-grant of the same DID —
/// never claims it: dropped, the new grant left alone.
#[tokio::test]
async fn l3_3388_a_rollover_never_exercises_a_later_regrant() {
    let ts = open_test_store().await;
    let (_vta_did, deps) = bootstrap_test_vta(&ts).await;
    community(&ts).await;
    let holder = bootstrap_holder(&deps).await;

    CRASH_AT
        .scope(Stage::AnswerRecorded, submit_rollover(&deps, &holder))
        .await
        .err()
        .expect("the injected crash");
    let rows = rollover_rows(&ts).await;
    let owed: Value = serde_json::from_slice(&rows[0].1).unwrap();
    let admin_did = owed["adminDid"].as_str().unwrap().to_string();
    let entry = crate::acl::get_acl_entry(&ts.acl_ks, &holder.did)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        owed["marker"],
        json!({
            "grantedBy": entry.created_by,
            "grantedAt": entry.created_at,
            "entryCreatedAt": entry.created_at,
        }),
        "bound to the bootstrap entry checked before the seal"
    );

    // The holder DID re-granted since, as a bootstrap entry written later.
    let mut regrant = entry.clone();
    regrant.created_at += 30;
    vti_common::acl::store_acl_entry(&ts.acl_ks, &regrant)
        .await
        .unwrap();

    let due = owed["recordedAt"].as_i64().unwrap() + super::rollover::ROLLOVER_GRACE_SECS;
    assert_eq!(
        super::rollover::settle_pending(&deps, due).await.unwrap(),
        0
    );
    assert!(rollover_rows(&ts).await.is_empty());
    let kept = crate::acl::get_acl_entry(&ts.acl_ks, &holder.did)
        .await
        .unwrap()
        .expect("the later grant is untouched");
    assert_eq!(kept.claim_by, regrant.claim_by);
    assert_eq!(kept.created_at, regrant.created_at);
    assert!(
        crate::acl::get_acl_entry(&ts.acl_ks, &admin_did)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(claim_rows(&ts, "success").await, 0);
}
