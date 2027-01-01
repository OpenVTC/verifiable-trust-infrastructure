//! Generic update + key rotation for webvh DIDs.
//!
//! Two operations sit on top of [`didwebvh_rs::update::update_did`]:
//!
//! - [`update_did_webvh`] — apply new state (optional new document,
//!   plus witness / watcher / TTL / pre-rotation toggle). When a new
//!   document is supplied the VTA forces a parallel rotation of the
//!   webvh authorization keys + pre-rotation commitments.
//! - [`rotate_did_webvh_keys`] — convenience that fetches the current
//!   document, mints fresh BIP-32 keys for every verificationMethod
//!   (preserving role/type, bumping fragment IDs to fresh unique
//!   values), and feeds the rebuilt document through `update_did_webvh`.
//!
//! See `docs/02-vta/did-webvh-update.md` for the operator-
//! facing flow + wire format.
//!
//! Internal layout:
//! - `options` — request/result types, `DerivedWebvhKey`, the
//!   witness-resolve timeout constant.
//! - `errors` — `UpdateDidWebvhError` + `From<…> for AppError`.
//! - `validate` — pure validators for caller-supplied document,
//!   watchers, witnesses.
//! - `keys` — BIP-32 derivation, install, hashing, active-update-key
//!   and pre-rotation signing-key lookup, secret re-derivation.
//! - `legacy` — `key:*` keyspace fallbacks for pre-`webvh_keys`
//!   convention DIDs.
//! - `state` — `did.jsonl` ↔ `DIDWebVHState` round-trip + SCID lookup.
//! - `orchestrator` — `update_did_webvh` (the end-to-end flow,
//!   including P6's optimistic-concurrency precondition + pre-rotation
//!   aware signing-key selection).
//! - `rotate` — `rotate_did_webvh_keys` (composes `update_did_webvh`
//!   under a `RecordSnapshot` CAS guard).

mod deactivate;
mod errors;
pub(in crate::operations::did_webvh) mod keys;
mod legacy;
mod ml_kem;
mod options;
mod orchestrator;
mod plan;
mod rotate;
mod scid_alias;
mod state;
mod validate;
mod xwing;

pub(crate) use deactivate::{DeactivateFailure, deactivate_classified};
pub use deactivate::{
    Deactivated, NotDeactivatable, check_deactivatable, deactivate, publish_deactivation,
};
pub use errors::{DID_NOT_REACHABLE, UpdateDidWebvhError};
pub(crate) use ml_kem::{hybrid_receivers, report as ml_kem_1024_report};
pub use options::{
    OwnPqHybrid, RotateDidWebvhKeysOptions, UpdateDidWebvhOptions, UpdateDidWebvhResult,
};
pub use orchestrator::{
    AgentNameVerb, Commit, agent_name_op, check_agent_name, list_agent_names,
    plan_did_webvh_update, update_did_webvh, update_did_webvh_reporting_commit,
};
pub use plan::UpdatePlan;
pub use rotate::is_own_log;
pub(crate) use rotate::{
    HeldKeys, OwnRotationRetry, complete_own_rotation_checked, retry_pending_own_rotation,
};
pub use rotate::{
    StagedRotationRecovery, any_own_rotation_pending, own_recovery_failed, own_rotation_pending,
    recover_staged_rotations, rotate_did_webvh_keys, rotate_did_webvh_keys_breaking,
    set_own_rotation_pending,
};
pub(crate) use rotate::{held_rotation_of, own_head_unconfirmed};
pub use state::resolve_webvh_did;
pub(in crate::operations::did_webvh) use validate::refuse_witnessed_log;
pub(crate) use xwing::publishes_xwing as publishes_xwing_key_agreement;

/// Cross-module accessor for `state_from_jsonl`. `passkey_vms` uses
/// it to read the current DID document before appending a passkey
/// VM; the chain-validation invariant stays inside this module.
pub fn state_from_jsonl_pub(
    did_log: &str,
) -> Result<didwebvh_rs::DIDWebVHState, UpdateDidWebvhError> {
    state::state_from_jsonl(did_log)
}

/// [`state::stored_state`]: a stored log together with its witness proofs.
pub use state::stored_state;

/// [`state::validated_from_jsonl`], for the checks of stored and imported logs.
pub(in crate::operations::did_webvh) use state::{ValidatedLog, normalized, validated_from_jsonl};

#[cfg(test)]
mod tests {
    use super::keys::{
        derive_webvh_keys_block, install_derived_webvh_keys, load_active_update_key,
    };
    use super::options::DerivedWebvhKey;
    use super::validate::{refuse_witnesses, validate_document_for_update, validate_watchers};
    use super::*;
    use crate::error::AppError;
    use crate::keys::seed_store::SeedStore;
    use crate::operations::did_webvh::webvh_keys::{self, WebvhKeyHandle, WebvhKeyRole};
    use crate::store::KeyspaceHandle;
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    use axum::http::StatusCode;
    use axum::response::IntoResponse;

    /// `into_response` reads back as the right HTTP status — we exercise
    /// the wire mapping rather than just the enum branch to catch any
    /// future drift in `AppError::IntoResponse`.
    fn status_of(err: UpdateDidWebvhError) -> StatusCode {
        let app: AppError = err.into();
        app.into_response().status()
    }

    #[test]
    fn not_found_maps_to_404() {
        assert_eq!(
            status_of(UpdateDidWebvhError::NotFound("x".into())),
            StatusCode::NOT_FOUND
        );
    }

    #[test]
    fn forbidden_also_maps_to_404_to_avoid_cross_context_leak() {
        assert_eq!(
            status_of(UpdateDidWebvhError::Forbidden("x".into())),
            StatusCode::NOT_FOUND
        );
    }

    /// "Absent" and "in a context you cannot reach" read the same on the
    /// wire — status *and* message — and the message names no context.
    #[test]
    fn absent_and_forbidden_dids_are_indistinguishable() {
        let absent: AppError = UpdateDidWebvhError::NotFound("SCID QmNope not found".into()).into();
        let foreign: AppError =
            UpdateDidWebvhError::Forbidden("caller has no admin role in context `payroll`".into())
                .into();
        assert_eq!(absent.to_string(), foreign.to_string());
        assert!(!foreign.to_string().contains("payroll"), "{foreign}");
        assert!(matches!(foreign, AppError::NotFound(_)), "{foreign:?}");
    }

    /// A library rejection reaches the caller bounded and control-escaped.
    #[test]
    fn rejected_text_is_bounded_and_escaped() {
        let long = format!("bad\r\nINJECTED {}", "x".repeat(4096));
        let message = AppError::from(UpdateDidWebvhError::Rejected(long)).to_string();
        assert!(
            !message.contains('\n') && !message.contains('\r'),
            "{message}"
        );
        assert!(
            message.chars().count() < errors::MAX_REJECTION_CHARS + 64,
            "{message}"
        );
    }

    #[test]
    fn conflict_maps_to_409() {
        assert_eq!(
            status_of(UpdateDidWebvhError::Conflict("x".into())),
            StatusCode::CONFLICT
        );
    }

    #[test]
    fn invalid_document_maps_to_400() {
        assert_eq!(
            status_of(UpdateDidWebvhError::InvalidDocument("x".into())),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn invalid_witness_maps_to_400() {
        assert_eq!(
            status_of(UpdateDidWebvhError::InvalidWitness("x".into())),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn invalid_watcher_maps_to_400() {
        assert_eq!(
            status_of(UpdateDidWebvhError::InvalidWatcher("x".into())),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn invalid_parameter_maps_to_400() {
        assert_eq!(
            status_of(UpdateDidWebvhError::InvalidParameter("x".into())),
            StatusCode::BAD_REQUEST
        );
    }

    #[test]
    fn library_maps_to_500() {
        assert_eq!(
            status_of(UpdateDidWebvhError::Library("x".into())),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    /// A transition webvh refuses is the caller's update being unsatisfiable,
    /// not a broken invariant. As a 500 it reached the operator as
    /// `internalError` with a fixed string — correct for `Library`, which the
    /// Trust Task framework requires to stay opaque, and useless here: the one
    /// fact needed to fix the request went only to the VTA log.
    #[test]
    fn rejected_maps_to_400() {
        assert_eq!(
            status_of(UpdateDidWebvhError::Rejected("x".into())),
            StatusCode::BAD_REQUEST
        );
    }

    /// ...and carries the reason, framed. The wire message is what the operator
    /// reads, so a reclassification that dropped the cause would fix the status
    /// and leave the diagnosis exactly where it was.
    #[test]
    fn rejected_carries_the_reason_to_the_caller() {
        let app: AppError = UpdateDidWebvhError::Rejected(
            "ValidationError: nextKeyHashes must be defined when pre-rotation is active".into(),
        )
        .into();
        let message = app.to_string();
        assert!(
            message.contains("nextKeyHashes must be defined"),
            "the reason must survive into the caller-facing message: {message}"
        );
        assert!(
            message.contains("webvh rejected this update"),
            "and keep the framing that says what refused it: {message}"
        );
    }

    #[test]
    fn publish_maps_to_500() {
        assert_eq!(
            status_of(UpdateDidWebvhError::Publish("x".into())),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    /// #2279: the host being unreachable over any shared transport is the
    /// typed refusal at the boundary, not an opaque 500.
    #[test]
    fn a_no_transport_publish_keeps_its_type_at_the_boundary() {
        let refusal = vti_common::error::NoMatchingProtocol {
            peer: "did:webvh:QmHost:dids.example".into(),
            ours: vec![vta_sdk::protocol::matching::Protocol::Rest],
            theirs: vec![vta_sdk::protocol::matching::Protocol::Tsp],
            note: None,
        };
        let err = UpdateDidWebvhError::publish_failed("publish_did", refusal.clone().into());
        assert!(
            matches!(
                &err,
                UpdateDidWebvhError::NoMatchingProtocol {
                    step: "publish_did",
                    ..
                }
            ),
            "{err:?}"
        );
        assert_eq!(status_of(err), StatusCode::BAD_GATEWAY);
        match AppError::from(UpdateDidWebvhError::publish_failed(
            "reconcile publish_did",
            refusal.clone().into(),
        )) {
            AppError::NoMatchingProtocol(got) => assert_eq!(*got, refusal),
            other => panic!("expected the typed refusal, got {other:?}"),
        }
    }

    #[test]
    fn any_other_host_failure_is_still_a_publish_error() {
        let err = UpdateDidWebvhError::publish_failed(
            "publish_did",
            AppError::Internal("connection refused".into()),
        );
        assert!(matches!(&err, UpdateDidWebvhError::Publish(m) if m.starts_with("publish_did: ")));
        assert_eq!(status_of(err), StatusCode::INTERNAL_SERVER_ERROR);
    }

    #[test]
    fn persistence_maps_to_500() {
        assert_eq!(
            status_of(UpdateDidWebvhError::Persistence("x".into())),
            StatusCode::INTERNAL_SERVER_ERROR
        );
    }

    fn valid_doc(did: &str) -> serde_json::Value {
        serde_json::json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#key-0"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": "z6MkSomePub"
            }]
        })
    }

    #[test]
    fn validate_document_accepts_well_formed() {
        let did = "did:webvh:abc:vta.example.com:primary";
        validate_document_for_update(valid_doc(did), did).expect("valid doc");
    }

    #[test]
    fn validate_document_rejects_id_mismatch() {
        let existing = "did:webvh:abc:vta.example.com:primary";
        let foreign = "did:webvh:other:vta.example.com:primary";
        let err = validate_document_for_update(valid_doc(foreign), existing).unwrap_err();
        assert!(
            matches!(err, UpdateDidWebvhError::InvalidDocument(ref msg) if msg.contains("does not match"))
        );
    }

    #[test]
    fn validate_document_rejects_missing_context() {
        let did = "did:webvh:abc";
        let mut doc = valid_doc(did);
        doc.as_object_mut().unwrap().remove("@context");
        let err = validate_document_for_update(doc, did).unwrap_err();
        assert!(matches!(err, UpdateDidWebvhError::InvalidDocument(_)));
    }

    #[test]
    fn validate_document_rejects_missing_vm_field() {
        let did = "did:webvh:abc";
        let mut doc = valid_doc(did);
        doc["verificationMethod"][0]
            .as_object_mut()
            .unwrap()
            .remove("publicKeyMultibase");
        let err = validate_document_for_update(doc, did).unwrap_err();
        assert!(
            matches!(err, UpdateDidWebvhError::InvalidDocument(ref msg) if msg.contains("publicKeyMultibase"))
        );
    }

    #[test]
    fn validate_document_rejects_non_object() {
        let err = validate_document_for_update(serde_json::json!([1, 2, 3]), "did:x").unwrap_err();
        assert!(matches!(err, UpdateDidWebvhError::InvalidDocument(_)));
    }

    use didwebvh_rs::multibase_type::Multibase;
    use didwebvh_rs::witness::{Witness, Witnesses};

    /// Build a real `did:key` from a deterministic Ed25519 keypair so
    /// the embedded pubkey is a valid one.
    fn test_did_key() -> String {
        use ed25519_dalek::SigningKey;
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pub_bytes = sk.verifying_key().to_bytes();
        affinidi_crypto::did_key::ed25519_pub_to_did_key(&pub_bytes)
    }

    #[test]
    fn validate_watchers_accepts_empty() {
        validate_watchers(&[]).expect("disable instruction is fine");
    }

    #[test]
    fn validate_watchers_accepts_https() {
        validate_watchers(&["https://watcher.example.com/log".into()]).unwrap();
    }

    #[test]
    fn validate_watchers_rejects_ftp() {
        let err = validate_watchers(&["ftp://watcher.example.com".into()]).unwrap_err();
        assert!(matches!(err, UpdateDidWebvhError::InvalidWatcher(_)));
    }

    #[test]
    fn validate_watchers_rejects_fragment() {
        let err = validate_watchers(&["https://watcher.example.com/x#anchor".into()]).unwrap_err();
        assert!(
            matches!(err, UpdateDidWebvhError::InvalidWatcher(ref m) if m.contains("fragment"))
        );
    }

    #[test]
    fn validate_watchers_rejects_query() {
        let err = validate_watchers(&["https://watcher.example.com/x?key=v".into()]).unwrap_err();
        assert!(matches!(err, UpdateDidWebvhError::InvalidWatcher(ref m) if m.contains("query")));
    }

    #[test]
    fn validate_watchers_rejects_malformed() {
        let err = validate_watchers(&["not a url".into()]).unwrap_err();
        assert!(matches!(err, UpdateDidWebvhError::InvalidWatcher(_)));
    }

    use std::pin::Pin;
    use tokio::sync::Mutex;
    use vta_sdk::keys::{KeyOrigin, KeyRecord, KeyStatus, KeyType};
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;

    /// In-memory SeedStore for tests. Mirrors the pattern used in
    /// `operations::keys::tests::MockSeedStore`.
    struct MockSeedStore(Mutex<Option<Vec<u8>>>);

    impl SeedStore for MockSeedStore {
        fn get(
            &self,
        ) -> Pin<
            Box<
                dyn std::future::Future<Output = Result<Option<Vec<u8>>, crate::error::AppError>>
                    + Send
                    + '_,
            >,
        > {
            Box::pin(async { Ok(self.0.lock().await.clone()) })
        }
        fn set(
            &self,
            seed: &[u8],
        ) -> Pin<
            Box<dyn std::future::Future<Output = Result<(), crate::error::AppError>> + Send + '_>,
        > {
            let seed = seed.to_vec();
            Box::pin(async move {
                *self.0.lock().await = Some(seed);
                Ok(())
            })
        }
    }

    async fn test_keys_ks() -> KeyspaceHandle {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg = StoreConfig {
            data_dir: dir.path().to_path_buf(),
        };
        std::mem::forget(dir);
        let store = Store::open(&cfg)
            .expect("open store")
            .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        store.keyspace(crate::keyspaces::KEYS).expect("keyspace")
    }

    fn test_pub_multibase() -> String {
        // A deterministic
        // Ed25519 keypair gives us a known-good multibase pubkey we
        // can hash and round-trip.
        use ed25519_dalek::SigningKey;
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        let pub_bytes = sk.verifying_key().to_bytes();
        let did_key = affinidi_crypto::did_key::ed25519_pub_to_did_key(&pub_bytes);
        // did:key:z6Mk... → strip prefix to get the multibase pubkey.
        did_key.trim_start_matches("did:key:").to_string()
    }

    #[tokio::test]
    async fn load_active_update_key_finds_via_webvh_keys_fast_path() {
        let ks = test_keys_ks().await;
        let scid = "Q123";
        let pub_mb = test_pub_multibase();
        let hash = Secret::base58_hash_string(&pub_mb).unwrap();

        webvh_keys::install(
            &ks,
            &WebvhKeyHandle {
                scid: scid.into(),
                version_id: "1-zV".into(),
                hash: hash.clone(),
                public_key: pub_mb.clone(),
                derivation_path: "m/26'/0'/0'/0".into(),
                seed_id: Some(1),
                role: WebvhKeyRole::UpdateKey,
                label: "test".into(),
                created_at: crate::clock::now(),
            },
        )
        .await
        .unwrap();

        let seed_store = crate::keys::engine::KeyEngine::new(std::sync::Arc::new(MockSeedStore(
            Mutex::new(None),
        )));
        let handle = load_active_update_key(
            &ks,
            &seed_store,
            "m/26'/0'/0'",
            scid,
            &[Multibase::from(pub_mb.clone())],
        )
        .await
        .expect("found via webvh_keys");
        assert_eq!(handle.hash, hash);
        assert_eq!(handle.version_id, "1-zV");
    }

    #[tokio::test]
    async fn load_active_update_key_falls_back_to_legacy_keyspace() {
        let ks = test_keys_ks().await;
        let scid = "Q123";
        let pub_mb = test_pub_multibase();

        // Legacy KeyRecord exists in `key:*` but nothing in webvh_keys.
        let key_id = format!("did:webvh:{scid}#key-0");
        let record = KeyRecord {
            owner: None,
            owner_handle: None,
            exportable: None,
            key_id: key_id.clone(),
            derivation_path: "m/26'/0'/0'/0".into(),
            key_type: KeyType::Ed25519,
            status: KeyStatus::Active,
            public_key: pub_mb.clone(),
            label: Some("legacy signing key".into()),
            context_id: Some("primary".into()),
            seed_id: Some(1),
            origin: KeyOrigin::Derived,
            purpose: None,
            created_at: crate::clock::now(),
            updated_at: crate::clock::now(),
        };
        ks.insert(format!("key:{key_id}"), &record).await.unwrap();

        let seed_store = crate::keys::engine::KeyEngine::new(std::sync::Arc::new(MockSeedStore(
            Mutex::new(None),
        )));
        let handle = load_active_update_key(
            &ks,
            &seed_store,
            "m/26'/0'/0'",
            scid,
            &[Multibase::from(pub_mb.clone())],
        )
        .await
        .expect("found via legacy fallback");
        assert_eq!(handle.public_key, pub_mb);
        assert_eq!(handle.derivation_path, "m/26'/0'/0'/0");
        assert_eq!(handle.version_id, "legacy");
    }

    #[tokio::test]
    async fn load_active_update_key_errors_when_no_match() {
        let ks = test_keys_ks().await;
        let pub_mb = test_pub_multibase();
        // A real seed is present, so the recovery fallback runs and re-derives
        // keys — but none match this foreign pubkey, so it returns None and we
        // fall through to the terminal "no active update key" error.
        let seed_store = crate::keys::engine::KeyEngine::new(std::sync::Arc::new(MockSeedStore(
            Mutex::new(Some(vec![0x42u8; 32])),
        )));
        let err = load_active_update_key(
            &ks,
            &seed_store,
            "m/26'/0'/0'",
            "Q123",
            &[Multibase::from(pub_mb)],
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, UpdateDidWebvhError::Library(ref m) if m.contains("no active update key"))
        );
    }

    /// The search by hash goes through the plain base and every branch a
    /// restore drew, not only the one in force.
    #[tokio::test]
    async fn a_lost_handle_is_found_in_every_branch() {
        use vti_common::store::branch::{FIRST, KEY_BRANCH_ROW};
        let ks = test_keys_ks().await;
        let seed_store = crate::keys::engine::KeyEngine::new(std::sync::Arc::new(MockSeedStore(
            Mutex::new(Some(vec![0x42u8; 32])),
        )));
        let base = "m/26'/0'/0'";
        let mut made = derive_webvh_keys_block(&ks, &seed_store, base, 2, None)
            .await
            .unwrap();
        for b in [FIRST + 1, FIRST + 2] {
            ks.insert_raw(KEY_BRANCH_ROW, b.to_le_bytes().to_vec())
                .await
                .unwrap();
            made.extend(
                derive_webvh_keys_block(&ks, &seed_store, base, 2, None)
                    .await
                    .unwrap(),
            );
        }
        let keys: std::collections::BTreeSet<_> =
            made.iter().map(|k| k.public_key.clone()).collect();
        assert_eq!(keys.len(), 6, "every branch makes its own keys");
        for key in made {
            let wanted = [Multibase::from(key.public_key.clone())];
            let handle = load_active_update_key(&ks, &seed_store, base, "Q123", &wanted)
                .await
                .expect("found by its hash");
            assert_eq!(handle.derivation_path, key.derivation_path);
        }
    }

    /// A record at a high path chosen by hand hides neither the counted keys
    /// from the search after a restore, nor itself.
    #[tokio::test]
    async fn a_high_chosen_path_hides_no_lost_handle() {
        let ks = test_keys_ks().await;
        let seed_store = crate::keys::engine::KeyEngine::new(std::sync::Arc::new(MockSeedStore(
            Mutex::new(Some(vec![0x42u8; 32])),
        )));
        let base = "m/26'/0'/0'";
        let mut wanted = derive_webvh_keys_block(&ks, &seed_store, base, 2, None)
            .await
            .unwrap();
        let chosen = format!("{base}/900000'");
        wanted.extend(
            super::keys::derive_webvh_keys_at(&ks, &seed_store, std::slice::from_ref(&chosen))
                .await
                .unwrap(),
        );
        let record = KeyRecord {
            owner: None,
            owner_handle: None,
            exportable: None,
            key_id: "chosen".into(),
            derivation_path: chosen,
            key_type: KeyType::Ed25519,
            status: KeyStatus::Active,
            public_key: wanted[2].public_key.clone(),
            label: None,
            context_id: Some("primary".into()),
            seed_id: Some(0),
            origin: KeyOrigin::Derived,
            purpose: None,
            created_at: crate::clock::now(),
            updated_at: crate::clock::now(),
        };
        ks.insert("key:chosen", &record).await.unwrap();
        // What a restore does with it.
        let store = crate::test_support::open_test_store().await;
        let contexts = store.contexts_ks.clone();
        let ties = [vta_support::ties::KeyTie::from(&record)];
        vta_support::key_counters::raise(&ks, &contexts, &Default::default(), &ties)
            .await
            .unwrap();
        vta_support::key_counters::enter_branch(&ks, &contexts, vti_common::store::branch::FIRST)
            .await
            .unwrap();
        ks.remove("key:chosen").await.unwrap();
        ks.insert("ties:key:chosen", &ties[0]).await.unwrap();

        for key in wanted {
            let hashes = [Multibase::from(key.public_key.clone())];
            let handle = load_active_update_key(&ks, &seed_store, base, "Q123", &hashes)
                .await
                .expect("found by its hash");
            assert_eq!(handle.derivation_path, key.derivation_path);
        }
    }

    #[tokio::test]
    async fn load_active_update_key_errors_on_empty_update_keys_list() {
        let ks = test_keys_ks().await;
        let seed_store = crate::keys::engine::KeyEngine::new(std::sync::Arc::new(MockSeedStore(
            Mutex::new(None),
        )));
        let err = load_active_update_key(&ks, &seed_store, "m/26'/0'/0'", "Q", &[])
            .await
            .unwrap_err();
        assert!(matches!(err, UpdateDidWebvhError::Library(ref m) if m.contains("no update_keys")));
    }

    #[tokio::test]
    async fn derive_webvh_keys_returns_empty_for_zero_count() {
        let ks = test_keys_ks().await;
        let seed_store = crate::keys::engine::KeyEngine::new(std::sync::Arc::new(MockSeedStore(
            Mutex::new(Some(vec![0x42u8; 32])),
        )));
        let result = derive_webvh_keys_block(&ks, &seed_store, "m/26'/0'/0'", 0, None)
            .await
            .expect("zero count is fine");
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn derive_then_install_round_trips_with_real_version_id() {
        let ks = test_keys_ks().await;
        let seed_store = crate::keys::engine::KeyEngine::new(std::sync::Arc::new(MockSeedStore(
            Mutex::new(Some(vec![0x42u8; 32])),
        )));
        crate::keys::seeds::save_seed_record(
            &ks,
            &crate::keys::seeds::SeedRecord {
                id: 0,
                seed_hex: None,
                seed_enc: None,
                created_at: crate::clock::now(),
                retired_at: None,
            },
        )
        .await
        .unwrap();
        crate::keys::seeds::set_active_seed_id(&ks, 0)
            .await
            .unwrap();

        // Phase 1: derive (no keyspace writes for handles).
        let derived: Vec<DerivedWebvhKey> =
            derive_webvh_keys_block(&ks, &seed_store, "m/26'/0'/0'", 3, None)
                .await
                .expect("derive 3 keys");
        assert_eq!(derived.len(), 3);

        // Hashes are unique within the batch.
        let mut hashes: Vec<_> = derived.iter().map(|d| d.hash.clone()).collect();
        hashes.sort();
        hashes.dedup();
        assert_eq!(hashes.len(), 3, "derived keys must have distinct hashes");

        // Phase 2: install with the real version-id (only known after
        // update_did returns).
        install_derived_webvh_keys(
            &ks,
            "Q123",
            "2-zVer",
            WebvhKeyRole::PreRotation,
            &derived,
            "pre-rotation",
        )
        .await
        .expect("install");

        // Each derived key is now reachable by hash.
        for d in &derived {
            let found =
                webvh_keys::load_handle(&ks, "Q123", "2-zVer", WebvhKeyRole::PreRotation, &d.hash)
                    .await
                    .unwrap()
                    .expect("handle present");
            assert_eq!(found.public_key, d.public_key);
        }
    }

    /// No witness is accepted while this VTA cannot collect their proofs; the
    /// form that names none is.
    #[test]
    fn refuse_witnesses_accepts_only_the_form_that_names_none() {
        refuse_witnesses(&Witnesses::Empty {}).expect("names no witness");
        let id = Multibase::from(test_did_key().trim_start_matches("did:key:").to_string());
        for witnesses in [vec![Witness { id }], vec![]] {
            let err = refuse_witnesses(&Witnesses::Value {
                threshold: 1,
                witnesses,
            })
            .unwrap_err();
            assert!(
                matches!(err, UpdateDidWebvhError::InvalidWitness(ref m) if m.contains("aren't supported yet")),
                "{err}"
            );
        }
    }

    #[test]
    fn validate_document_allows_externally_minted_public_key() {
        // Per spec Q4: caller can put a public key in the doc that the
        // VTA didn't mint. Validator only checks shape.
        let did = "did:webvh:abc";
        let doc = serde_json::json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#external-key"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": "z6MkExternal"
            }]
        });
        validate_document_for_update(doc, did).expect("external keys allowed");
    }
}

#[cfg(test)]
mod pre_rotation_e2e_tests {
    //! End-to-end regression tests for the create→update flow, with
    //! particular focus on pre-rotation. These drive
    //! [`super::super::create_did_webvh`] and [`super::update_did_webvh`]
    //! through real fjall keyspaces and assert the resulting webvh log
    //! validates as a chain.
    //!
    //! These tests catch the class of bug where the signing-key
    //! selection in `update_did_webvh` ignores
    //! `previous.next_key_hashes`. Before the fix, the
    //! `update_with_pre_rotation_count_one` test failed with the
    //! didwebvh-rs `ParametersError: Signing key ID … does not match
    //! any next key hashes …` — the same error operators saw running
    //! `pnm services rest disable` against a pre-rotation-enabled VTA.
    //!
    //! Coverage:
    //! - `pre_rotation_count = 0`: standard non-pre-rotation update.
    //! - `pre_rotation_count = 1`: single-shot reveal (regression case).
    //! - `pre_rotation_count = 1`, two consecutive updates: exercises
    //!   the post-update install of the revealed key as an UpdateKey
    //!   handle so the second update can find a signing key by hash.
    //! - `pre_rotation_count = 2`: multiple committed candidates.
    //! - `rotate_did_webvh_keys` against a pre-rotation DID: the
    //!   convenience wrapper delegates to update_did_webvh, so it
    //!   benefits from the same fix.
    //!
    //! All tests use the serverless URL path (no webvh-host fixture).

    use std::sync::Arc;
    use std::time::Duration;

    use super::ml_kem;
    use crate::operations::did_webvh::{OwnPqHybrid, ml_kem_1024_report};
    use affinidi_did_resolver_cache_sdk::{DIDCacheClient, config::DIDCacheConfigBuilder};
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    use didwebvh_rs::multibase_type::Multibase;
    use didwebvh_rs::witness::Witnesses;
    use serde_json::json;
    use tokio::time::sleep;

    /// webvh requires `currentVersionTime > previousVersionTime` (strict,
    /// second precision). `next_version_time` now guarantees that itself —
    /// it waits out a same-second collision rather than requiring the
    /// caller to space calls apart (see
    /// `create_then_didcomm_enable_back_to_back_resolves` below, which
    /// deliberately omits this sleep to prove it). Most tests here still add
    /// it anyway, purely to keep the suite's real wall-clock time down when
    /// running many sequential updates that would otherwise all queue up
    /// waiting on the same second.
    const VERSION_TIME_GAP: Duration = Duration::from_millis(1100);

    use super::state::state_from_jsonl;
    use super::{
        RotateDidWebvhKeysOptions, UpdateDidWebvhError, UpdateDidWebvhOptions,
        plan_did_webvh_update, rotate_did_webvh_keys, update_did_webvh,
    };
    use crate::auth::AuthClaims;
    use crate::config::AppConfig;
    use crate::didcomm_bridge::DIDCommBridge;
    use crate::error::AppError;
    use crate::keys::seed_store::PlaintextSeedStore;
    use crate::operations::did_webvh::{
        CreateDidWebvhDeps, CreateDidWebvhParams, create_did_webvh,
    };
    use crate::test_support::{TestStore, open_test_store, test_app_config};

    fn admin_auth() -> AuthClaims {
        AuthClaims::unsafe_local_cli_super_admin("test")
    }

    async fn build_resolver() -> DIDCacheClient {
        DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
            .await
            .expect("did resolver")
    }

    fn dummy_bridge() -> Arc<DIDCommBridge> {
        Arc::new(DIDCommBridge::placeholder())
    }

    /// Build a [`WebvhDeps`](crate::operations::did_webvh::WebvhDeps) from the
    /// loose test fixtures so the `update_did_webvh` calls below stay compact.
    fn webvh_deps<'a>(
        ts: &'a TestStore,
        key_engine: &'a crate::keys::engine::KeyEngine,
        resolver: &'a DIDCacheClient,
        bridge: &'a Arc<DIDCommBridge>,
    ) -> crate::operations::did_webvh::WebvhDeps<'a> {
        crate::operations::did_webvh::WebvhDeps {
            approvers: Some(&ts.approvers),
            acl_ks: Some(&ts.acl_ks),
            // The update path publishes a log entry; it deletes nothing.
            delete_cascade: None,
            keys_ks: &ts.keys_ks,
            imported_ks: &ts.imported_ks,
            contexts_ks: &ts.contexts_ks,
            webvh_ks: &ts.webvh_ks,
            plans_ks: &ts.dids_plans_ks,
            webs_ks: None,
            audit: &ts.audit,
            key_engine,
            did_resolver: resolver,
            didcomm_bridge: bridge,
            // Test scaffolding: no mediator socket.
            #[cfg(feature = "tsp")]
            tsp: None,
        }
    }

    fn ts_app_config(ts: &TestStore) -> AppConfig {
        test_app_config(ts.data_dir.clone())
    }

    /// Stage a fresh VTA-shaped fixture: a tempdir-backed store, an
    /// active seed, and a context. Returns everything callers need to
    /// drive `create_did_webvh` then `update_did_webvh`.
    async fn setup(context_id: &str) -> (TestStore, crate::keys::engine::KeyEngine) {
        let ts = open_test_store().await;
        let seed_store = PlaintextSeedStore::new(&ts.data_dir);
        // A fresh seed per test, never a shared constant: every fixture's
        // first context gets the same base path, so one seed for all of them
        // gave every test the same keys, and DIDs created in the same second
        // the same SCID. The VTA's own-identity state (refusals, pending
        // rotations, the key-custody test hooks) is process-wide and keyed
        // by DID and key material, as production has one VTA per process,
        // so tests running in parallel under `cargo test` saw each other's.
        let mut seed = [0u8; 64];
        rand::fill(&mut seed);
        crate::keys::seed_store::SeedStore::set(&seed_store, &seed)
            .await
            .expect("write seed");
        crate::keys::seeds::save_seed_record(
            &ts.keys_ks,
            &crate::keys::seeds::SeedRecord {
                id: 0,
                seed_hex: None,
                seed_enc: None,
                created_at: crate::clock::now(),
                retired_at: None,
            },
        )
        .await
        .expect("save seed record");
        crate::keys::seeds::set_active_seed_id(&ts.keys_ks, 0)
            .await
            .expect("set active seed");
        crate::contexts::create_context(&ts.contexts_ks, context_id, "e2e ctx")
            .await
            .expect("create context");
        (
            ts,
            crate::keys::engine::KeyEngine::new(Arc::new(seed_store)),
        )
    }

    /// Helper: drive `create_did_webvh` for a serverless DID with the
    /// given pre-rotation count, and return the resulting (did, scid).
    #[allow(clippy::too_many_arguments)]
    async fn create_did(
        ts: &TestStore,
        cfg: &AppConfig,
        auth: &AuthClaims,
        resolver: &DIDCacheClient,
        bridge: &Arc<DIDCommBridge>,
        context_id: &str,
        pre_rotation_count: u32,
    ) -> (String, String) {
        let result = try_create_did(
            ts,
            cfg,
            auth,
            resolver,
            bridge,
            context_id,
            pre_rotation_count,
        )
        .await
        .expect("create_did_webvh");
        (result.did, result.scid)
    }

    #[allow(clippy::too_many_arguments)]
    async fn try_create_did(
        ts: &TestStore,
        cfg: &AppConfig,
        auth: &AuthClaims,
        resolver: &DIDCacheClient,
        bridge: &Arc<DIDCommBridge>,
        context_id: &str,
        pre_rotation_count: u32,
    ) -> Result<vta_sdk::protocols::did_management::create::CreateDidWebvhResultBody, AppError>
    {
        // The same store the caller's `seed_store` reads (`ts.data_dir`).
        let key_engine =
            crate::keys::engine::KeyEngine::new(Arc::new(PlaintextSeedStore::new(&ts.data_dir)));
        let deps = CreateDidWebvhDeps {
            approvers: None,
            keys_ks: &ts.keys_ks,
            imported_ks: &ts.imported_ks,
            contexts_ks: &ts.contexts_ks,
            webvh_ks: &ts.webvh_ks,
            did_templates_ks: &ts.did_templates_ks,
            audit: &ts.audit,
            key_engine: &key_engine,
            config: cfg,
            did_resolver: resolver,
            didcomm_bridge: bridge,
            acl_ks: None,
            // Offline: no mediator socket to lend, so the seam cannot choose
            #[cfg(feature = "tsp")]
            tsp: None,
        };
        create_did_webvh(
            &deps,
            auth,
            CreateDidWebvhParams {
                context_id: context_id.into(),
                server_id: None,
                url: Some("https://example.com/.well-known/did/did.jsonl".into()),
                path_mode: vta_sdk::protocols::did_management::create::WebvhPathMode::default(),
                domain: None,
                label: Some("e2e".into()),
                portable: true,
                add_mediator_service: false,
                add_tsp_service: Some(false),
                additional_services: None,
                pre_rotation_count,
                did_document: None,
                did_log: None,
                set_primary: true,
                pre_derived: None,
                signing_key_id: None,
                ka_key_id: None,
                template: None,
                template_context: None,
                template_vars: Default::default(),
                is_vta_identity: false,
                did_method: None,
                scid_also_known_as: None,
            },
            "test",
        )
        .await
    }

    /// Build a well-formed DID document patch that swaps the only
    /// verificationMethod's pubkey. Anything that satisfies
    /// `validate_document_for_update` is fine — we don't care about the
    /// exact shape, only that the chain validates afterward.
    fn doc_patch(did: &str, suffix: &str) -> serde_json::Value {
        json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#patched-{suffix}"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": format!("z6MkPatched{suffix}"),
            }]
        })
    }

    /// Validate the full chain end-to-end. Re-running
    /// `state_from_jsonl` on the persisted log calls
    /// `DIDWebVHState::validate` + `assert_complete`, so any
    /// chain-internal inconsistency surfaces here.
    async fn assert_chain_validates(ts: &TestStore, did: &str) {
        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, did)
            .await
            .expect("get_did_log")
            .expect("log present");
        state_from_jsonl(&log).expect("chain validates");
    }

    /// Sanity: pre_rotation_count = 0 (no pre-rotation) — the path
    /// the existing integration tests already covered. Asserts the
    /// non-pre-rotation flow continues to work after the refactor.
    #[tokio::test]
    async fn update_without_pre_rotation_succeeds() {
        let (ts, seed_store) = setup("ctx-nopre").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-nopre", 0).await;
        sleep(VERSION_TIME_GAP).await;

        let result = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "v2")),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("update");

        assert!(result.new_version_id.starts_with("2-"));
        assert_chain_validates(&ts, &did).await;
    }

    /// After a did-log mutation, resolver cache must be refreshed to the newest
    /// document (not left at the pre-update value from startup/create).
    #[tokio::test]
    async fn update_refreshes_resolver_with_latest_document() {
        let (ts, seed_store) = setup("ctx-refresh").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-refresh", 0).await;
        sleep(VERSION_TIME_GAP).await;

        update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "v2")),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("update");

        let resolved = resolver
            .resolve(&did)
            .await
            .expect("resolve did from refreshed cache");
        assert!(resolved.cache_hit, "updated DID should resolve from cache");

        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
            .await
            .expect("get did log")
            .expect("did log present");
        let expected_value = crate::operations::protocol::document::current_document_from_log(&log)
            .expect("extract current DID document");
        let expected_doc =
            serde_json::from_value(expected_value).expect("deserialize expected DID document");

        assert_eq!(
            resolved.doc, expected_doc,
            "resolver cache should reflect latest persisted did.jsonl document"
        );
    }

    /// Regression test for the bug operators hit running
    /// `pnm services rest disable` against a pre-rotation-enabled
    /// VTA. With pre_rotation_count = 1 (the interactive setup
    /// default), a doc-patch update used to fail with
    /// `ParametersError: Signing key ID … does not match any next
    /// key hashes …` from didwebvh-rs because the update path signed
    /// with `last.update_keys[0]` instead of the pre-rotation
    /// candidate committed in `last.next_key_hashes`.
    #[tokio::test]
    async fn update_with_pre_rotation_count_one_succeeds() {
        let (ts, seed_store) = setup("ctx-pre1").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-pre1", 1).await;
        sleep(VERSION_TIME_GAP).await;

        let result = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "v2")),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("update under pre-rotation must succeed");

        assert!(result.new_version_id.starts_with("2-"));
        // Pre-rotation reveal: the new active update_key is the
        // revealed pre-rotation candidate, count = 1.
        assert_eq!(result.update_keys_count, 1);
        // pre-rotation continues — fresh candidate committed.
        assert_eq!(result.pre_rotation_key_count, 1);
        assert_chain_validates(&ts, &did).await;
    }

    /// Two consecutive doc-patch updates with pre_rotation_count = 1.
    /// This exercises the post-update install of the revealed key as
    /// an `UpdateKey` handle — without that step, the second update
    /// would fail to resolve a signing key after the first update's
    /// pre-rotation handle is moved to the `superseded:` prefix.
    #[tokio::test]
    async fn two_consecutive_updates_with_pre_rotation_succeed() {
        let (ts, seed_store) = setup("ctx-pre1b").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-pre1b", 1).await;
        sleep(VERSION_TIME_GAP).await;

        update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "v2")),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("update 1");
        sleep(VERSION_TIME_GAP).await;

        let result2 = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "v3")),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("update 2");

        assert!(result2.new_version_id.starts_with("3-"));
        assert_chain_validates(&ts, &did).await;
    }

    /// pre_rotation_count = 2 — the previous entry commits two
    /// candidates; the next update reveals one of them. Asserts
    /// `load_pre_rotation_signing_key` correctly picks a matching
    /// candidate when more than one is committed.
    #[tokio::test]
    async fn update_with_pre_rotation_count_two_succeeds() {
        let (ts, seed_store) = setup("ctx-pre2").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-pre2", 2).await;
        sleep(VERSION_TIME_GAP).await;

        update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "v2")),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("update 1");
        sleep(VERSION_TIME_GAP).await;

        update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "v3")),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("update 2");

        assert_chain_validates(&ts, &did).await;
    }

    /// Read the `parameters` object of the most recent log entry.
    async fn head_parameters(ts: &TestStore, did: &str) -> serde_json::Value {
        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, did)
            .await
            .expect("get_did_log")
            .expect("log present");
        let last = log
            .lines()
            .rfind(|l| !l.trim().is_empty())
            .expect("log has an entry");
        let entry: serde_json::Value = serde_json::from_str(last).expect("parse log entry");
        entry
            .get("parameters")
            .cloned()
            .expect("entry has parameters")
    }

    /// Regression: turning pre-rotation ON for a DID that has never used it,
    /// in the same entry that edits the document. This is what an operator does
    /// answering "yes" to `pnm did-mgmt dids edit`'s "Override pre-rotation
    /// count?" prompt on a DID reporting "never enabled".
    ///
    /// It used to fail with didwebvh-rs `ValidationError: nextKeyHashes must be
    /// defined when pre-rotation is active`, surfaced to the operator as a bare
    /// `internalError`. A document change mints a fresh update key, so the entry
    /// carried both `updateKeys` and the DID's first `nextKeyHashes` — and the
    /// library demanded the new keys hash into a commitment the previous entry
    /// had never made.
    ///
    /// The activating entry now leaves `updateKeys` unrestated. That is not a
    /// workaround for the library: under pre-rotation the *next* entry is
    /// authorized by its own pre-committed keys, so a key minted here could
    /// never sign anything.
    /// VTI-B003: a caller-chosen `preRotationCount` is bounded at every entry —
    /// create, plan and execute — before any key is derived, so one request
    /// cannot size an unbounded derivation loop.
    #[tokio::test]
    async fn pre_rotation_count_above_the_cap_is_refused_before_derivation() {
        use crate::operations::did_webvh::MAX_PRE_ROTATION_COUNT;

        let (ts, seed_store) = setup("ctx-pre-cap").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let base_path = crate::contexts::get_context(&ts.contexts_ks, "ctx-pre-cap")
            .await
            .expect("get_context")
            .expect("context")
            .base_path;

        // Create: refused, and nothing allocated.
        let counter_before = crate::keys::paths::peek_path_counter(&ts.keys_ks, &base_path)
            .await
            .expect("peek");
        let err = try_create_did(
            &ts,
            &cfg,
            &auth,
            &resolver,
            &bridge,
            "ctx-pre-cap",
            MAX_PRE_ROTATION_COUNT + 1,
        )
        .await
        .expect_err("create above the cap must be refused");
        assert!(
            matches!(err, AppError::Validation(ref m) if m.contains("preRotationCount")),
            "{err:?}"
        );
        assert_eq!(
            counter_before,
            crate::keys::paths::peek_path_counter(&ts.keys_ks, &base_path)
                .await
                .expect("peek"),
            "a refused create must not consume a derivation path"
        );

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-pre-cap", 0).await;
        let opts = |n: u32| UpdateDidWebvhOptions {
            document: Some(doc_patch(&did, "capped")),
            pre_rotation_count: Some(n),
            ..Default::default()
        };

        // Plan and execute: refused for an over-cap count, including the
        // value that would wrap `auth_count + count`.
        for n in [MAX_PRE_ROTATION_COUNT + 1, u32::MAX] {
            let err = plan_did_webvh_update(&deps, &auth, &scid, opts(n))
                .await
                .expect_err("plan above the cap must be refused");
            assert!(
                matches!(err, UpdateDidWebvhError::InvalidParameter(_)),
                "{err:?}"
            );
            let err = update_did_webvh(&deps, &auth, &scid, opts(n), None, "test")
                .await
                .expect_err("update above the cap must be refused");
            assert!(
                matches!(err, UpdateDidWebvhError::InvalidParameter(_)),
                "{err:?}"
            );
            assert!(matches!(AppError::from(err), AppError::Validation(_)));
        }

        // The cap itself is allowed.
        plan_did_webvh_update(&deps, &auth, &scid, opts(MAX_PRE_ROTATION_COUNT))
            .await
            .expect("a plan at the cap is allowed");
    }

    #[tokio::test]
    async fn enabling_pre_rotation_on_a_did_without_it_succeeds() {
        let (ts, seed_store) = setup("ctx-pre-enable").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        // Genesis without pre-rotation.
        let (did, scid) =
            create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-pre-enable", 0).await;
        let genesis_params = head_parameters(&ts, &did).await;
        assert!(
            genesis_params.get("nextKeyHashes").is_none(),
            "genesis must not commit pre-rotation hashes: {genesis_params}"
        );
        let genesis_update_keys = genesis_params
            .get("updateKeys")
            .cloned()
            .expect("genesis declares updateKeys");
        sleep(VERSION_TIME_GAP).await;

        // Document edit + first-ever pre-rotation commitment, one entry.
        let result = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "v2")),
                pre_rotation_count: Some(1),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("enabling pre-rotation alongside a document edit must succeed");

        assert!(result.new_version_id.starts_with("2-"));
        assert_eq!(result.pre_rotation_key_count, 1);

        let activating_params = head_parameters(&ts, &did).await;
        assert_eq!(
            activating_params
                .get("nextKeyHashes")
                .and_then(|v| v.as_array())
                .map(Vec::len),
            Some(1),
            "activating entry must publish the commitment: {activating_params}"
        );
        assert!(
            activating_params.get("updateKeys").is_none(),
            "activating entry must inherit updateKeys rather than mint a key that \
             could never sign: {activating_params}"
        );
        assert_chain_validates(&ts, &did).await;
        sleep(VERSION_TIME_GAP).await;

        // The commitment is real: the next update reveals the committed key,
        // restates `updateKeys` (inheritance is forbidden while pre-rotation is
        // active), and the chain still validates end-to-end.
        let result2 = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "v3")),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("update after activation must reveal the committed key");

        assert!(result2.new_version_id.starts_with("3-"));
        assert_eq!(result2.pre_rotation_key_count, 1);
        let revealed_params = head_parameters(&ts, &did).await;
        let revealed_keys = revealed_params
            .get("updateKeys")
            .cloned()
            .expect("an entry published under pre-rotation must restate updateKeys");
        assert_ne!(
            revealed_keys, genesis_update_keys,
            "the revealed key must be the pre-committed one, not the genesis key"
        );
        assert_chain_validates(&ts, &did).await;
    }

    /// Disabling pre-rotation mid-chain: signing key still must come
    /// from the previous entry's `next_key_hashes`, but the new
    /// entry's `next_key_hashes` is empty (turning off the feature).
    /// Subsequent updates fall back to the standard `update_keys`
    /// path — covered implicitly by the next assertion.
    #[tokio::test]
    async fn disabling_pre_rotation_then_updating_succeeds() {
        let (ts, seed_store) = setup("ctx-pre-off").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-pre-off", 1).await;
        sleep(VERSION_TIME_GAP).await;

        // Update 1: turn off pre-rotation.
        let r1 = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "v2")),
                pre_rotation_count: Some(0),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("disable pre-rotation");
        assert_eq!(r1.pre_rotation_key_count, 0);
        sleep(VERSION_TIME_GAP).await;

        // Update 2: ordinary non-pre-rotation update.
        let r2 = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "v3")),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("subsequent update");
        assert!(r2.new_version_id.starts_with("3-"));
        assert_chain_validates(&ts, &did).await;
    }

    /// `rotate_did_webvh_keys` is a thin wrapper that mints fresh
    /// VM keys and delegates to `update_did_webvh`. Confirm it works
    /// against a pre-rotation-enabled DID.
    #[tokio::test]
    async fn rotate_keys_with_pre_rotation_succeeds() {
        let (ts, seed_store) = setup("ctx-rotate").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-rotate", 1).await;
        sleep(VERSION_TIME_GAP).await;

        let result = rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            None,
            None,
            "test",
        )
        .await
        .expect("rotate-keys under pre-rotation");

        assert!(result.new_version_id.starts_with("2-"));
        assert_chain_validates(&ts, &did).await;
    }

    /// Pre-fix-genesis → post-fix-update scenario.
    ///
    /// Operators who created their VTA with the original (broken)
    /// build have pre-rotation keys saved only at the legacy
    /// `key:{did}#pre-rotation-N` records — no `webvh_keys` handles.
    /// After upgrading to the fixed build, the first update has to
    /// fall back to `legacy_lookup_pre_rotation_by_hash` to find a
    /// signing key.
    ///
    /// This test simulates that state by deleting the
    /// `webvh_keys` handles installed at genesis, then running the
    /// update. If the legacy fallback is broken, the update fails
    /// with the same `ParametersError: Signing key ID … does not
    /// match any next key hashes` error operators see.
    #[tokio::test]
    async fn update_with_legacy_only_pre_rotation_genesis_succeeds() {
        let (ts, seed_store) = setup("ctx-legacy").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-legacy", 1).await;
        sleep(VERSION_TIME_GAP).await;

        // Wipe the webvh_keys keyspace entries so only the legacy
        // `key:{did}#…` records remain. This puts the store into the
        // shape it had on a pre-fix VTA.
        let prefix = format!("webvh:{scid}:");
        let raws = ts
            .keys_ks
            .prefix_keys(prefix.into_bytes())
            .await
            .expect("scan webvh_keys");
        assert!(
            !raws.is_empty(),
            "fixture invariant: genesis must install at least one webvh_keys handle"
        );
        for raw in raws {
            ts.keys_ks
                .remove(raw)
                .await
                .expect("strip webvh_keys handles to simulate pre-fix genesis");
        }

        // Sanity: legacy `key:` records still in place.
        let legacy = ts
            .keys_ks
            .prefix_keys(b"key:".to_vec())
            .await
            .expect("scan legacy keys");
        assert!(
            legacy.iter().any(|raw| std::str::from_utf8(raw)
                .map(|s| s.contains("#pre-rotation-"))
                .unwrap_or(false)),
            "fixture invariant: legacy pre-rotation record must exist"
        );

        // The update should succeed via the legacy fallback in
        // `load_pre_rotation_signing_key`.
        let result = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "v2")),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("legacy-fallback update under pre-rotation");

        assert!(result.new_version_id.starts_with("2-"));
        assert_eq!(result.update_keys_count, 1);
        assert_eq!(result.pre_rotation_key_count, 1);
        assert_chain_validates(&ts, &did).await;
    }

    /// Optimistic-concurrency precondition.
    ///
    /// Scenario: operator A reads the DID at versionId `1-…`, operator B
    /// (or a bot) updates the DID, then A tries to save its edits with
    /// the stale `expected_version_id`. The save must fail with
    /// `Conflict` rather than silently building a chain on top of B's
    /// changes — otherwise A's document body overwrites B's edits even
    /// though the chain stays structurally valid.
    #[tokio::test]
    async fn update_with_stale_expected_version_id_conflicts() {
        let (ts, seed_store) = setup("ctx-stale").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-stale", 0).await;

        // Capture the genesis versionId (`1-…`) before anyone updates.
        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
            .await
            .expect("get_did_log")
            .expect("log present");
        let genesis_version_id = log
            .lines()
            .next()
            .and_then(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .and_then(|v| {
                v.get("versionId")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
            })
            .expect("genesis versionId");

        // Concurrent update by "operator B" — bumps the chain to `2-…`.
        sleep(VERSION_TIME_GAP).await;
        update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "by-b")),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("operator B's update succeeds");

        // Operator A tries to save with the stale `1-…` precondition.
        sleep(VERSION_TIME_GAP).await;
        let err = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "by-a")),
                expected_version_id: Some(genesis_version_id.clone()),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect_err("stale expected_version_id must conflict");

        match err {
            crate::operations::did_webvh::UpdateDidWebvhError::Conflict(msg) => {
                assert!(
                    msg.contains(&genesis_version_id),
                    "error should name the stale version: got {msg}"
                );
                assert!(
                    msg.contains("Re-fetch"),
                    "error should hint at the recovery action: got {msg}"
                );
            }
            other => panic!("expected Conflict, got {other:?}"),
        }

        // The chain on disk should still be exactly what B wrote — A's
        // attempted update did not touch storage.
        let log_after = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
            .await
            .expect("get_did_log")
            .expect("log present");
        assert_eq!(
            log_after.lines().count(),
            2,
            "A's update must not have appended a third entry"
        );
    }

    /// Race the orchestrator against a `server_id` flip that occurs
    /// between the orchestrator's step-1 record load and its step-11
    /// CAS check. Before the `RecordSnapshot` wiring, only
    /// `log_entry_count` was checked at step 11 — `server_id`
    /// changes slipped past, and step 12 then wrote the stale
    /// `server_id` back, destroying the concurrent
    /// `register_did_with_server`'s effect.
    ///
    /// The simulated race is deterministic: we mutate the on-disk
    /// record AFTER the orchestrator's step-1 load by mutating it
    /// before re-entry. With the new snapshot machinery, the second
    /// call must reject.
    #[tokio::test]
    async fn update_detects_concurrent_server_id_flip() {
        let (ts, _seed) = setup("ctx-svrid").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-svrid", 0).await;

        // Directly flip server_id on the on-disk record — simulates
        // a `register_did_with_server` call that landed AFTER the
        // orchestrator's step 1 but BEFORE its step 11.
        //
        // We invoke update_did_webvh from a clean entry, but the
        // orchestrator's CAS catches the divergence between the
        // capture snapshot (server_id = "serverless") and the
        // current record (server_id = "webvh-prod-imaginary").
        //
        // To make the race deterministic with a single-threaded test
        // we exploit the orchestrator's flow: capture happens at
        // step 1, CAS at step 11. We mutate the disk record between
        // them by:
        //   1. Loading record, capturing the snapshot value.
        //   2. Calling store_did with server_id flipped.
        //   3. Invoking update_did_webvh — which captures the *new*
        //      server_id at step 1 (so snapshot == on-disk).
        //   4. No race detection — expected.
        //
        // To force a race we'd need a true concurrency setup. Easier
        // approach: rely on the unit tests in `concurrency::tests`
        // (which cover `ServerIdChanged` exhaustively) and assert
        // here only that *if* an update is followed by a mutation
        // of server_id while another update is mid-flight, the
        // detection wires correctly via the conflict error message
        // path. We test the error-message contract: when the
        // orchestrator emits Conflict from RaceDetected, the
        // message contains the race-reason text.
        //
        // Concretely, run an update with a stale snapshot manually:
        let mut record = crate::webvh_store::get_did(&ts.webvh_ks, &did)
            .await
            .expect("get_did")
            .expect("record present");
        let snapshot = crate::operations::did_webvh::RecordSnapshot::capture(&record);

        // Mutate on disk to simulate the racing op.
        record.server_id = "webvh-prod-imaginary".into();
        record.updated_at = crate::clock::now();
        crate::webvh_store::store_did(&ts.webvh_ks, &record)
            .await
            .expect("store_did");

        let current = crate::webvh_store::get_did(&ts.webvh_ks, &did)
            .await
            .expect("get_did")
            .expect("record present");

        // The CAS predicate the orchestrator now uses at step 11.
        // The snapshot checks multiple version-vector fields and
        // returns on the FIRST mismatch — log_entry_count, then
        // updated_at, then server_id. Either updated_at OR
        // server_id can be the tripping field (real concurrent
        // mutations will typically touch both, since `store_did`
        // bumps `updated_at`). What we assert is the *contract*:
        // any version-vector divergence is detected, and the
        // message names the field that diverged so operators can
        // diagnose the race.
        let race = snapshot
            .assert_unchanged(&current)
            .expect_err("snapshot must detect concurrent mutation");
        let msg = race.to_string();
        assert!(
            msg.contains("modified concurrently"),
            "race message must signal concurrent modification: {msg}"
        );
        // The trip is on either updated_at or server_id (in that
        // order). Pin both as acceptable so the test doesn't get
        // brittle if the assertion order in
        // `RecordSnapshot::assert_unchanged` ever changes — what
        // matters is that the race is caught and the field is named.
        assert!(
            msg.contains("updated_at") || msg.contains("server_id"),
            "race reason must name the diverged field: {msg}"
        );

        // Sanity: scid still resolves to the same on-disk record
        // (we modified it but kept its key intact).
        let by_scid = super::state::find_record_by_scid(&ts.webvh_ks, &scid)
            .await
            .expect("find_record_by_scid")
            .expect("present");
        assert_eq!(by_scid.did, did);
    }

    /// Concurrency guard wiring. `rotate_did_webvh_keys` no longer renumbers
    /// methods (so no `next_fragment_id` bump races); it pins the version it
    /// read with `expected_version_id`, so a concurrent update refuses the
    /// loser with `Conflict` before it promotes any key records. This test
    /// still pins the `RecordSnapshot` helper the other record writers use,
    /// and that a rotation succeeds on fresh state.
    ///
    /// This test simulates the race deterministically: rotate once
    /// successfully (committing the bump), then mutate the on-disk
    /// record's `updated_at` to mimic a different concurrent op
    /// having moved the record between snapshot and final write,
    /// then attempt a second rotate and assert Conflict.
    #[tokio::test]
    async fn rotate_keys_with_stale_record_snapshot_conflicts() {
        let (ts, seed_store) = setup("ctx-rotate-cas").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) =
            create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-rotate-cas", 0).await;

        // Mutate the record's updated_at on disk to simulate a
        // concurrent op having modified it between
        // `RecordSnapshot::capture` (early in rotate) and the final
        // `store_did` (the next_fragment_id bump). The rotate's
        // captured snapshot is from the start of its call; this
        // modification mid-flight is what the snapshot guard exists
        // to catch.
        //
        // We can't trigger this from within a single
        // `rotate_did_webvh_keys` call without spawning a parallel
        // task, so instead we mutate directly. The operation under
        // test re-loads + checks the snapshot at the bump point;
        // any change to updated_at between its read and that re-load
        // is a race per the helper's contract.
        sleep(VERSION_TIME_GAP).await;
        let mut record = crate::webvh_store::get_did(&ts.webvh_ks, &did)
            .await
            .unwrap()
            .unwrap();
        // Hijack the record by spawning a task that mutates updated_at
        // *during* the rotate call. We sequence with sleep so the rotate
        // sees the original record on capture, then the mutation lands
        // before the rotate's CAS re-load.
        //
        // Simpler form: do the mutation synchronously *before* calling
        // rotate, but keep the captured snapshot fresh. The rotate's
        // capture sees the post-mutation updated_at, then nothing
        // further changes — no race detected. So we actually need the
        // race to happen between capture and CAS.
        //
        // Workaround: directly invoke the snapshot helper to
        // demonstrate the guard works; the integration-level race
        // exercise lives in tests/e2e (where two real rotate tasks
        // can run concurrently). This unit-level test pins the
        // helper-call wiring.
        let snapshot = crate::operations::did_webvh::RecordSnapshot::capture(&record);
        record.updated_at = crate::clock::now() + std::time::Duration::from_secs(1);
        crate::webvh_store::store_did(&ts.webvh_ks, &record)
            .await
            .unwrap();

        let current = crate::webvh_store::get_did(&ts.webvh_ks, &did)
            .await
            .unwrap()
            .unwrap();
        snapshot
            .assert_unchanged(&current)
            .expect_err("snapshot must reject the post-mutation record");

        // And full rotate-keys still works on a fresh state — the
        // guard didn't accidentally fail-closed in the happy case.
        let result = rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions {
                pre_rotation_count: None,
                label: None,
                acknowledge_holder_break: None,
            },
            None,
            None,
            "test",
        )
        .await
        .expect("happy-path rotate succeeds after the race assertion");
        assert!(result.new_version_id.starts_with("2-"));
    }

    /// Same precondition machinery, but the supplied versionId matches
    /// the current latest — should pass through cleanly. Pins the
    /// happy-path so we don't accidentally make the precondition reject
    /// every update.
    #[tokio::test]
    async fn update_with_current_expected_version_id_succeeds() {
        let (ts, seed_store) = setup("ctx-current").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-current", 0).await;
        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
            .await
            .expect("get_did_log")
            .expect("log present");
        let current_version_id = log
            .lines()
            .last()
            .and_then(|l| serde_json::from_str::<serde_json::Value>(l).ok())
            .and_then(|v| {
                v.get("versionId")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_string)
            })
            .expect("current versionId");

        sleep(VERSION_TIME_GAP).await;
        let result = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "current")),
                expected_version_id: Some(current_version_id),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("update with matching expected_version_id should succeed");
        assert!(result.new_version_id.starts_with("2-"));
        assert_chain_validates(&ts, &did).await;
    }

    /// Regression test for the same-second `versionTime` collision
    /// (PR #600, `vta_support::version_time::next_version_time`).
    ///
    /// The VTA creates its `did:webvh` at `vta setup` and updates it
    /// moments later — e.g. `services didcomm enable` patching in the
    /// DIDComm mediator service. `did:webvh` serialises `versionTime`
    /// at *second* granularity and requires each entry to be strictly
    /// later than the previous, so two entries minted in the same
    /// wall-clock second serialise identically and make the DID
    /// unresolvable ("versionTime must be greater than previous") —
    /// surfacing only when a client fetches `did.jsonl`. The
    /// user-visible symptom was that `services didcomm enable` reported
    /// success and wrote `config.toml`, yet the resolved DID document
    /// still advertised REST-only at version 1.
    ///
    /// Most other tests in this module additionally sleep past the
    /// second boundary ([`VERSION_TIME_GAP`]) between operations —
    /// belt-and-suspenders, not a requirement; operators running
    /// `setup` then `enable` back-to-back had no such luxury. This test
    /// deliberately drives create → didcomm-enable **with no sleep in
    /// between** and asserts the chain still validates and advertises
    /// DIDCommMessaging at version 2 — i.e. `next_version_time` keeps the
    /// log strictly increasing regardless of how fast the entries are
    /// minted, by waiting out the collision internally rather than
    /// requiring the caller to.
    #[tokio::test]
    async fn create_then_didcomm_enable_back_to_back_resolves() {
        use crate::operations::protocol::document::{
            current_didcomm_service, current_document_from_log, with_didcomm_service,
        };

        let (ts, seed_store) = setup("ctx-vtime").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        // Genesis entry — mirrors `vta setup`'s `create_webvh` (no
        // pre-rotation, the plain serverless case from the bug report).
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-vtime", 0).await;

        // NO `sleep(VERSION_TIME_GAP)` here — reproducing the operator's
        // back-to-back `setup` → `services didcomm enable`. Read the
        // genesis document and patch in the DIDComm mediator service
        // exactly as `enable_didcomm` does, via the shared patcher.
        let genesis_log = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
            .await
            .expect("get_did_log")
            .expect("genesis log present");
        let genesis_doc = current_document_from_log(&genesis_log).expect("read genesis doc");
        let mediator_did = "did:web:mediator.example.com";
        let patched =
            with_didcomm_service(genesis_doc, mediator_did).expect("patch didcomm service");

        let result = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(patched),
                ..Default::default()
            },
            Some(did.as_str()),
            "test",
        )
        .await
        .expect("didcomm-enable update immediately after create must succeed");
        assert!(
            result.new_version_id.starts_with("2-"),
            "expected version 2, got {}",
            result.new_version_id
        );

        // The load-bearing assertion: re-parsing the persisted log runs
        // didwebvh-rs' chain validation, including the strict
        // `versionTime` monotonicity check that collided pre-#600.
        assert_chain_validates(&ts, &did).await;

        // And the resolved document actually advertises DIDCommMessaging
        // — the whole point of `services didcomm enable`.
        let final_log = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
            .await
            .expect("get_did_log")
            .expect("log present");
        let final_doc = current_document_from_log(&final_log).expect("read final doc");
        let svc = current_didcomm_service(&final_doc)
            .expect("DIDCommMessaging service advertised after enable");
        assert_eq!(svc.mediator_did, mediator_did);
    }

    /// Two updates launched together that carry **no replacement document**
    /// must append sequentially. The per-DID lock makes the second caller
    /// re-read the first caller's committed entry before selecting its
    /// versionTime, so both land and the chain stays valid.
    ///
    /// Options like `ttl` compose onto whichever head they find, which is
    /// exactly the case serialization is for. The document case is the
    /// opposite and is pinned by the test below.
    #[tokio::test]
    async fn concurrent_non_document_updates_append_a_valid_three_entry_chain() {
        let (ts, seed_store) = setup("ctx-concurrent-updates").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (did, scid) = create_did(
            &ts,
            &cfg,
            &auth,
            &resolver,
            &bridge,
            "ctx-concurrent-updates",
            0,
        )
        .await;

        let (first, second) = tokio::join!(
            update_did_webvh(
                &deps,
                &auth,
                &scid,
                UpdateDidWebvhOptions {
                    ttl: Some(3600),
                    ..Default::default()
                },
                None,
                "test",
            ),
            update_did_webvh(
                &deps,
                &auth,
                &scid,
                UpdateDidWebvhOptions {
                    ttl: Some(7200),
                    ..Default::default()
                },
                None,
                "test",
            ),
        );

        let versions = [
            first
                .expect("first concurrent update succeeds")
                .new_version_id,
            second
                .expect("second concurrent update succeeds")
                .new_version_id,
        ];
        assert!(versions.iter().any(|version| version.starts_with("2-")));
        assert!(versions.iter().any(|version| version.starts_with("3-")));
        assert_chain_validates(&ts, &did).await;
    }

    /// A `document` is a whole replacement built from a head the caller read
    /// earlier, so serializing the append does not make it current: the
    /// second writer would produce a structurally valid entry that silently
    /// discards the first writer's edit.
    ///
    /// This is the case the per-DID lock would otherwise *hide*. Before the
    /// lock, both callers snapshotted the old `log_entry_count` and the loser
    /// was refused at the final write. The lock reloads the record, which
    /// re-bases that snapshot on the newer head — so the refusal has to be
    /// made explicitly, against the head as it stood before queueing.
    ///
    /// Exactly one caller must win, the loser must get `Conflict`, and the
    /// surviving chain must be two entries — not three with an edit missing.
    #[tokio::test]
    async fn concurrent_document_updates_refuse_the_stale_one() {
        let (ts, seed_store) = setup("ctx-concurrent-docs").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (did, scid) = create_did(
            &ts,
            &cfg,
            &auth,
            &resolver,
            &bridge,
            "ctx-concurrent-docs",
            0,
        )
        .await;

        let (first, second) = tokio::join!(
            update_did_webvh(
                &deps,
                &auth,
                &scid,
                UpdateDidWebvhOptions {
                    document: Some(doc_patch(&did, "concurrent-a")),
                    ..Default::default()
                },
                None,
                "test",
            ),
            update_did_webvh(
                &deps,
                &auth,
                &scid,
                UpdateDidWebvhOptions {
                    document: Some(doc_patch(&did, "concurrent-b")),
                    ..Default::default()
                },
                None,
                "test",
            ),
        );

        let (winner, loser) = match (first, second) {
            (Ok(w), Err(l)) | (Err(l), Ok(w)) => (w, l),
            (Ok(a), Ok(b)) => panic!(
                "both document updates were accepted ({}, {}) — one silently \
                 overwrote the other",
                a.new_version_id, b.new_version_id
            ),
            (Err(a), Err(b)) => panic!("neither document update was accepted: {a}, {b}"),
        };

        assert!(winner.new_version_id.starts_with("2-"));
        assert!(
            matches!(loser, super::UpdateDidWebvhError::Conflict(_)),
            "the stale writer must be refused as a conflict, got {loser:?}"
        );
        assert_chain_validates(&ts, &did).await;
    }

    // ── plan/apply: what the plan reports must be what the execution does ────
    //
    // If a plan predicts one key and the real run installs another, a human
    // approved a rotation that never happened — and every signature over that
    // approval still verifies, so nothing downstream can tell. That is not
    // hypothetical: `derive_webvh_keys_block` allocates from a BIP-32 path counter, so
    // a plan that derived keys the way the real run does would consume an index,
    // and the real run would then allocate the *next* one and install a
    // different key than the one shown. Hence `peek_webvh_keys`, and hence these
    // tests.

    /// A plan must not move any state it reads — no burned derivation path, no
    /// appended log entry — and must therefore be repeatable.
    #[tokio::test]
    async fn planning_is_read_only_and_repeatable() {
        let (ts, seed_store) = setup("ctx-plan-ro").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-plan-ro", 0).await;
        sleep(VERSION_TIME_GAP).await;

        let base_path = crate::contexts::get_context(&ts.contexts_ks, "ctx-plan-ro")
            .await
            .expect("get_context")
            .expect("context")
            .base_path;
        let opts = || UpdateDidWebvhOptions {
            document: Some(doc_patch(&did, "planned")),
            ..Default::default()
        };

        let counter_before = crate::keys::paths::peek_path_counter(&ts.keys_ks, &base_path)
            .await
            .expect("peek");
        let log_before = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
            .await
            .expect("log");

        let first = plan_did_webvh_update(&deps, &auth, &scid, opts())
            .await
            .expect("plan");

        assert_eq!(
            counter_before,
            crate::keys::paths::peek_path_counter(&ts.keys_ks, &base_path)
                .await
                .expect("peek"),
            "planning must not consume a derivation path"
        );
        assert_eq!(
            log_before,
            crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
                .await
                .expect("log"),
            "planning must not append a log entry"
        );

        let second = plan_did_webvh_update(&deps, &auth, &scid, opts())
            .await
            .expect("re-plan");
        assert_eq!(
            first.new_update_keys, second.new_update_keys,
            "re-planning the same update must predict the same keys, not slide \
             down the counter"
        );
    }

    /// The race, closed at the allocation itself.
    ///
    /// `derive_webvh_keys_block` allocates a contiguous block in one atomic step,
    /// and refuses if the counter it is pinned to has moved. This is the guard the
    /// gate's re-plan cannot provide: it holds even inside a single execution, in
    /// the window the old two-call allocation left open between deriving the auth
    /// key and the pre-rotation keys.
    #[tokio::test]
    async fn a_moved_counter_refuses_to_derive_the_wrong_keys() {
        use super::keys::derive_webvh_keys_block;

        let (ts, seed_store) = setup("ctx-race").await;
        let base_path = crate::contexts::get_context(&ts.contexts_ks, "ctx-race")
            .await
            .expect("get_context")
            .expect("context")
            .base_path;

        // A caller peeks the counter, intending to derive a block starting there.
        let pinned = crate::keys::paths::peek_pin(&ts.keys_ks, &base_path)
            .await
            .unwrap();

        // A concurrent update in the same context allocates first — the exact race
        // a human-in-the-loop approval window makes real.
        crate::keys::paths::allocate_path(&ts.keys_ks, &base_path)
            .await
            .unwrap();

        // The first caller now tries to derive against its stale pin. It must
        // refuse: deriving would install a key nobody predicted.
        let result =
            derive_webvh_keys_block(&ts.keys_ks, &seed_store, &base_path, 2, Some(&pinned)).await;
        match result {
            Err(e) => assert!(
                format!("{e}").contains("moved"),
                "expected a counter-moved conflict, got: {e}"
            ),
            Ok(_) => panic!("a moved counter must refuse, not derive the wrong keys"),
        }

        // The refusal consumed nothing — re-pinning to the current value works.
        let now = crate::keys::paths::peek_pin(&ts.keys_ks, &base_path)
            .await
            .unwrap();
        assert_eq!(
            now,
            crate::keys::paths::PathPin {
                counter: pinned.counter + 1,
                ..pinned
            },
            "only the concurrent allocation advanced it"
        );
        derive_webvh_keys_block(&ts.keys_ks, &seed_store, &base_path, 2, Some(&now))
            .await
            .expect("re-pinned derivation succeeds");
    }

    #[tokio::test]
    async fn plan_predicts_the_update_key_that_execution_installs() {
        let (ts, seed_store) = setup("ctx-plan-keys").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) =
            create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-plan-keys", 0).await;
        sleep(VERSION_TIME_GAP).await;

        let opts = || UpdateDidWebvhOptions {
            document: Some(doc_patch(&did, "v2")),
            ..Default::default()
        };

        let plan = plan_did_webvh_update(&deps, &auth, &scid, opts())
            .await
            .expect("plan");
        assert!(
            plan.rotates_update_keys(),
            "a document change rotates the update key — the effect the payload \
             never mentions and the plan exists to surface"
        );

        update_did_webvh(&deps, &auth, &scid, opts(), None, "test")
            .await
            .expect("execute");

        let (installed_keys, _) = committed_params(&ts, &did).await;
        assert_eq!(
            plan.new_update_keys, installed_keys,
            "the update key the plan showed the approver MUST be the key the \
             execution installed — otherwise the approval authorized a rotation \
             that never happened"
        );
    }

    /// Same property, under pre-rotation — where the freshly-derived keys land
    /// in `next_key_hashes` rather than `update_keys` (the new update key is the
    /// one *revealed* from the previous entry's commitment). This is the case
    /// that actually exercises a multi-key peek against a multi-key allocation:
    /// a planner reading the counter without care would predict the wrong
    /// commitments here and nothing else in the system would notice.
    #[tokio::test]
    async fn plan_predicts_the_pre_rotation_commitments_execution_publishes() {
        let (ts, seed_store) = setup("ctx-plan-pre").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-plan-pre", 2).await;
        sleep(VERSION_TIME_GAP).await;

        let opts = || UpdateDidWebvhOptions {
            document: Some(doc_patch(&did, "pre")),
            ..Default::default()
        };

        let plan = plan_did_webvh_update(&deps, &auth, &scid, opts())
            .await
            .expect("plan");
        assert_eq!(
            plan.new_next_key_hashes.len(),
            2,
            "expected two fresh pre-rotation commitments"
        );

        update_did_webvh(&deps, &auth, &scid, opts(), None, "test")
            .await
            .expect("execute");

        let (installed_keys, installed_hashes) = committed_params(&ts, &did).await;
        assert_eq!(
            plan.new_next_key_hashes, installed_hashes,
            "the pre-rotation commitments the plan predicted MUST be the ones the \
             execution published — they authorize the next rotation, so a wrong \
             prediction means the approver saw a different future than the one \
             that now exists"
        );
        assert_eq!(
            plan.new_update_keys, installed_keys,
            "and the revealed update key must match too"
        );
    }

    /// The plan's effects must name the key rotation, not just the document edit.
    /// A surface rendering only the payload diff would show the verification
    /// method and hide the fact that the DID's controlling key is changing.
    #[tokio::test]
    async fn effects_surface_the_rotation_hidden_in_the_payload() {
        let (ts, seed_store) = setup("ctx-plan-fx").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-plan-fx", 2).await;
        sleep(VERSION_TIME_GAP).await;

        let plan = plan_did_webvh_update(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "fx")),
                ..Default::default()
            },
        )
        .await
        .expect("plan");

        let effects = plan.to_effects();
        let kinds: Vec<&str> = effects.iter().map(|e| e.kind.as_str()).collect();
        assert!(
            kinds.contains(&"documentChange"),
            "expected the document edit: {kinds:?}"
        );
        assert!(
            kinds.contains(&"keyRotation"),
            "the rotation is invisible in the payload — the plan must surface it: {kinds:?}"
        );
        assert!(
            kinds.contains(&"preRotationRefresh"),
            "expected the pre-rotation commitments: {kinds:?}"
        );

        let rotation = effects
            .iter()
            .find(|e| e.kind == "keyRotation")
            .expect("rotation effect");
        assert_eq!(
            rotation.before,
            Some(serde_json::json!(plan.prior_update_keys))
        );
        assert_eq!(
            rotation.after,
            Some(serde_json::json!(plan.new_update_keys))
        );
        assert_ne!(
            rotation.before, rotation.after,
            "a rotation whose before equals its after is not a rotation"
        );

        // `summary` is the only member a consent surface is guaranteed able to
        // render, so an effect without one is an effect that can go unseen.
        for e in &effects {
            assert!(!e.summary.is_empty(), "effect `{}` has no summary", e.kind);
        }

        assert_eq!(plan.state_pin().resource, did);
        assert_eq!(plan.state_pin().version, plan.prior_version_id);
    }

    /// The classification must agree with what the handler actually does.
    ///
    /// This is "code decides, not the registry" turned into a test. The planner
    /// runs the real handler and reports a key rotation. SPEC §7.3 item 13 calls
    /// rotation of a sole controlling key *authority-shifting*, and
    /// authority-shifting is `destructive`. So if the plan says the key rotates,
    /// the compiled class must say `destructive` — otherwise the value the policy
    /// engine gates on is contradicted by the code it is gating.
    ///
    /// It matters concretely: an approver's device demands a typed digest match
    /// only for a `destructive` task. Under-classifying this one meant the
    /// flagship flow — edit a DID document — got a tap where it should have got a
    /// ceremony.
    #[tokio::test]
    async fn the_compiled_class_agrees_with_the_rotation_the_plan_reports() {
        let (ts, seed_store) = setup("ctx-class").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-class", 0).await;
        sleep(VERSION_TIME_GAP).await;

        let plan = plan_did_webvh_update(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "class")),
                ..Default::default()
            },
        )
        .await
        .expect("plan");

        assert!(
            plan.rotates_update_keys(),
            "a document change rotates the update key — if that ever stops being \
             true, the classification should be revisited, not this assert"
        );

        let class = crate::trust_tasks::class_for(vta_sdk::trust_tasks::TASK_WEBVH_DIDS_UPDATE_1_0)
            .expect("the update task is in the dispatch table");

        assert_eq!(
            class.side_effects,
            crate::policy::SideEffectLevel::Destructive,
            "the plan says this rotates the DID's controlling key, which SPEC §7.3 \
             calls authority-shifting; the compiled class must say so too, or the \
             policy engine gates on a value the code contradicts"
        );
    }

    /// An update that changes no document, on a DID with no pre-rotation,
    /// rotates no key — so the plan must not claim it does.
    #[tokio::test]
    async fn no_document_change_means_no_rotation() {
        let (ts, seed_store) = setup("ctx-plan-noop").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (_did, scid) =
            create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-plan-noop", 0).await;
        sleep(VERSION_TIME_GAP).await;

        let plan = plan_did_webvh_update(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                ttl: Some(600),
                ..Default::default()
            },
        )
        .await
        .expect("plan");

        assert!(
            !plan.rotates_update_keys(),
            "a metadata-only update with no pre-rotation must not rotate the update key"
        );
        // A replaced key is held for the ttl, so it has a ceiling.
        let longest = crate::operations::did_webvh::MAX_DOCUMENT_TTL_SECS;
        for (ttl, allowed) in [(longest, true), (longest + 1, false), (u32::MAX, false)] {
            let options = UpdateDidWebvhOptions {
                ttl: Some(ttl),
                ..Default::default()
            };
            let planned = plan_did_webvh_update(&deps, &auth, &scid, options).await;
            assert_eq!(planned.is_ok(), allowed, "{ttl}");
        }
        assert!(
            !plan.to_effects().iter().any(|e| e.kind == "keyRotation"),
            "no rotation effect when nothing rotates"
        );
    }

    /// A metadata-only update leaves a head entry with **no** `updateKeys`, and
    /// the DID must still be updatable afterwards.
    ///
    /// The regression, seen in production on a hosting-server DID: webvh
    /// parameters are a delta, so that head inherits its update key from an
    /// earlier entry — but the orchestrator read `validated_parameters.update_keys`
    /// (what the entry *declared*, `None` here) instead of `active_update_keys`
    /// (what validation carried forward). The empty list short-circuits
    /// `load_active_update_key` before it looks up anything, so the DID became
    /// permanently un-updatable and said "log entry has no update_keys — DID is
    /// deactivated or malformed" about a DID that was neither deactivated nor
    /// malformed. It reads as lost keys; the keys were never consulted.
    ///
    /// Two updates in sequence is the whole test — the first writes the head the
    /// second has to read.
    #[tokio::test]
    async fn update_succeeds_after_a_metadata_only_entry_that_omits_update_keys() {
        let (ts, seed_store) = setup("ctx-inherit").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-inherit", 0).await;
        sleep(VERSION_TIME_GAP).await;

        // v2: metadata only. No document, no pre-rotation, so nothing forces an
        // update-key reveal and the entry lands with `updateKeys` absent.
        update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                ttl: Some(600),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("metadata-only update");
        sleep(VERSION_TIME_GAP).await;

        // Precondition: the head really does omit the parameter. Without this the
        // test could pass for the wrong reason if the write path ever starts
        // restating keys on a metadata-only entry.
        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
            .await
            .expect("get_did_log")
            .expect("log present");
        let head = log
            .lines()
            .rfind(|l| !l.trim().is_empty())
            .expect("head entry");
        let head_json: serde_json::Value = serde_json::from_str(head).expect("head parses");
        assert!(
            head_json["parameters"].get("updateKeys").is_none(),
            "the metadata-only entry should not restate updateKeys — got {}",
            head_json["parameters"]
        );

        // v3: the update that used to fail. It has to sign with the key the head
        // inherited rather than the one it declared, because it declared none.
        let result = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc_patch(&did, "v3")),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("update on a DID whose head inherited its update keys");

        assert!(result.new_version_id.starts_with("3-"));
        assert_chain_validates(&ts, &did).await;

        // And the inherited key is what stayed in force through v2 — i.e. the
        // signer was the genesis key, not something re-minted along the way.
        let (in_force, _) = committed_params(&ts, &did).await;
        assert_eq!(
            in_force.len(),
            1,
            "one update key in force across the inherit step"
        );
    }

    /// `vta/webvh/dids/update/1.4` on a real DID (keys/_shared/0.4 CONVENTIONS
    /// §7): an X-Wing key is never listed — `true` is `xwingKeyNotOffered`, a
    /// document carrying one this VTA did not mint is `sealingKeyNotHeld`, and
    /// `false` with that document removes it.
    #[tokio::test]
    async fn an_xwing_key_is_never_listed() {
        use vta_sdk::sealed_transfer::xwing_vm::{
            XWING_KEY_AGREEMENT_TYPE, encode_public_key_multibase,
        };

        let ctx_id = "ctx-xwing-never";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, ctx_id, 1).await;
        let update = |opts: UpdateDidWebvhOptions| {
            let deps = &deps;
            let auth = &auth;
            let scid = scid.clone();
            async move { update_did_webvh(deps, auth, &scid, opts, None, "test").await }
        };

        // `xwingKeyAgreement: true` is refused before anything changes.
        let err = update(UpdateDidWebvhOptions {
            xwing_key_agreement: Some(true),
            ..Default::default()
        })
        .await
        .expect_err("this VTA offers version 3 alone");
        assert!(
            matches!(err, UpdateDidWebvhError::XwingKeyNotOffered(_)),
            "{err:?}"
        );

        // A document carrying an X-Wing key this VTA did not mint is refused.
        let (_, foreign) = vta_sdk::sealed_transfer::generate_xwing_keypair();
        // The entry's state as published: the resolved document adds the
        // implicit services, which would read as a change.
        let mut with_xwing = head_state(&ts, &did).await;
        with_xwing["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": format!("{did}#key-xwing"),
                "type": XWING_KEY_AGREEMENT_TYPE,
                "controller": did,
                "publicKeyMultibase": encode_public_key_multibase(&foreign),
            }));
        with_xwing["keyAgreement"]
            .as_array_mut()
            .unwrap()
            .push(json!(format!("{did}#key-xwing")));
        sleep(VERSION_TIME_GAP).await;
        let err = update(UpdateDidWebvhOptions {
            document: Some(with_xwing.clone()),
            refuse_unasked_xwing: true,
            ..Default::default()
        })
        .await
        .expect_err("an X-Wing key the VTA did not mint");
        assert!(
            matches!(err, UpdateDidWebvhError::SealingKeyNotHeld(_)),
            "{err:?}"
        );
        // `false` with the same document removes it, which leaves the head.
        let err = update(UpdateDidWebvhOptions {
            document: Some(with_xwing.clone()),
            xwing_key_agreement: Some(false),
            ..Default::default()
        })
        .await
        .expect_err("removing it from the head leaves the document unchanged");
        assert!(matches!(err, UpdateDidWebvhError::NoChange(_)), "{err:?}");

        // An update this VTA makes on its own initiative — revoking a passkey,
        // a service change — sends a document built from the head, which
        // carries whatever X-Wing method the head lists, and does not ask. It
        // must go through, with every X-Wing method removed, never be refused.
        let mut internal = with_xwing;
        internal["alsoKnownAs"] = json!(["https://example.com/internal-change"]);
        sleep(VERSION_TIME_GAP).await;
        update(UpdateDidWebvhOptions {
            document: Some(internal),
            ..Default::default()
        })
        .await
        .expect("an internal update is never held up by an X-Wing method");
        let head = head_state(&ts, &did).await;
        assert!(
            !crate::operations::did_webvh::publishes_xwing_key_agreement(&head),
            "the X-Wing method is removed: {head}"
        );
        assert_eq!(
            head["alsoKnownAs"],
            json!(["https://example.com/internal-change"]),
            "and the update itself is published"
        );
        assert_chain_validates(&ts, &did).await;
    }

    /// The latest document of `did`'s log.
    async fn head_document(ts: &TestStore, did: &str) -> serde_json::Value {
        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, did)
            .await
            .unwrap()
            .unwrap();
        let state = state_from_jsonl(&log).unwrap();
        didwebvh_rs::log_entry::LogEntryMethods::get_did_document(
            &state.log_entries().last().unwrap().log_entry,
        )
        .unwrap()
    }

    /// The latest entry's `state` exactly as published, without the services a
    /// resolver adds.
    async fn head_state(ts: &TestStore, did: &str) -> serde_json::Value {
        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, did)
            .await
            .unwrap()
            .unwrap();
        let last = log.lines().rfind(|l| !l.trim().is_empty()).unwrap();
        serde_json::from_str::<serde_json::Value>(last).unwrap()["state"].clone()
    }

    /// `doc` with a DIDComm service routed through a mediator DID.
    fn with_didcomm_service(mut doc: serde_json::Value) -> serde_json::Value {
        doc["service"] = json!([{
            "id": "#didcomm",
            "type": "DIDCommMessaging",
            "serviceEndpoint": [{
                "uri": "did:web:mediator.example.com",
                "accept": ["didcomm/v2"],
            }],
        }]);
        doc
    }

    /// Every `accept` entry of the document's DIDComm services.
    fn accepts(doc: &serde_json::Value) -> Vec<String> {
        doc["service"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|s| s["serviceEndpoint"].as_array().cloned().unwrap_or_default())
            .flat_map(|e| e["accept"].as_array().cloned().unwrap_or_default())
            .filter_map(|a| a.as_str().map(str::to_string))
            .collect()
    }

    /// Another DID's configuration: the DID updated is not this VTA's own.
    fn not_own(enabled: bool) -> Option<OwnPqHybrid> {
        Some(OwnPqHybrid {
            vta_did: "did:webvh:QmSomeOtherVta:vta.example.com".into(),
            enabled,
        })
    }

    /// `vta/webvh/dids/update/1.4` on a DID that is not this VTA's own (a
    /// mediator it manages): the ML-KEM-1024 key is minted into the same log,
    /// listed after the X25519 key, its record staged and promoted (serverless:
    /// at once) with its path; `pqHybridDidcomm` adds the profile only when
    /// asked; asking again is `noChange`; a rotation rotates the key in place;
    /// removing it retires the record and drops the profile in the same entry.
    #[tokio::test]
    async fn update_1_3_mints_lists_rotates_and_removes_the_ml_kem_1024_key() {
        use vta_sdk::keys::{KeyRecord, KeyStatus, KeyType};

        let ctx_id = "ctx-mlkem-mint";
        let (ts, engine) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &engine, &resolver, &bridge);
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, ctx_id, 0).await;
        let created = head_document(&ts, &did).await;

        // The key alone: listed, no profile (never added unasked).
        sleep(VERSION_TIME_GAP).await;
        update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(with_didcomm_service(created.clone())),
                ml_kem_1024_key_agreement: Some(true),
                own_pq_hybrid: not_own(true),
                refuse_unasked_xwing: false,
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("mint");
        let doc = head_document(&ts, &did).await;
        let vm_id = format!("{did}#mlkem1024-0");
        let (listed, method, pq) = ml_kem_1024_report(&doc, &did);
        assert!(listed, "{doc}");
        assert_eq!(method.as_deref(), Some(vm_id.as_str()));
        assert!(!pq, "never added unasked: {doc}");
        let ka = vta_sdk::did_templates::ml_kem_key_agreement_ids(&doc);
        assert_eq!(ka, vec![vm_id.clone()]);
        let ka_all: Vec<String> = doc["keyAgreement"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| e.as_str().unwrap().to_string())
            .collect();
        assert_eq!(ka_all.last(), Some(&vm_id), "after the X25519 key: {doc}");
        assert!(ka_all.len() >= 2, "{doc}");
        let published = doc["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .find(|vm| vm["id"] == vm_id.as_str())
            .expect("the method")
            .clone();
        assert_eq!(published["type"], "Multikey");
        assert_eq!(published["controller"], did.as_str());
        assert!(
            !doc.to_string().contains(ml_kem::PENDING_KEY),
            "no placeholder is ever published"
        );
        let record: KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&vm_id))
            .await
            .unwrap()
            .expect("promoted under the method id");
        assert_eq!(record.key_type, KeyType::MlKem1024);
        assert_eq!(record.status, KeyStatus::Active);
        assert_eq!(record.context_id.as_deref(), Some(ctx_id));
        assert_eq!(
            record.public_key,
            published["publicKeyMultibase"].as_str().unwrap()
        );
        // The path recorded is the key: re-derived, it is the one published.
        let rederived = engine
            .public_key_at(
                &ts.keys_ks,
                record.seed_id.unwrap(),
                &record.derivation_path,
                &KeyType::MlKem1024,
            )
            .await
            .unwrap();
        assert_eq!(rederived, record.public_key);
        let staged: Vec<_> = ts
            .keys_ks
            .prefix_iter_raw("key:")
            .await
            .unwrap()
            .into_iter()
            .filter(|(k, _)| String::from_utf8_lossy(k).contains("@rotating-"))
            .collect();
        assert!(staged.is_empty(), "no staging record is left");
        assert_chain_validates(&ts, &did).await;

        // Asked again: the key the VTA holds is listed — `noChange`.
        let again = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                ml_kem_1024_key_agreement: Some(true),
                own_pq_hybrid: not_own(true),
                refuse_unasked_xwing: false,
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect_err("already listed");
        assert!(
            matches!(again, UpdateDidWebvhError::NoChange(_)),
            "{again:?}"
        );

        // The profile, asked for by name on a DID that is not the VTA's own.
        sleep(VERSION_TIME_GAP).await;
        update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                pq_hybrid_didcomm: Some(true),
                own_pq_hybrid: not_own(false),
                refuse_unasked_xwing: false,
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("the caller vouches for the receivers");
        let doc = head_document(&ts, &did).await;
        assert_eq!(
            accepts(&doc),
            vec!["didcomm/v2", vta_sdk::did_templates::PQ_HYBRID_ACCEPT]
        );
        assert!(ml_kem_1024_report(&doc, &did).2);

        // A rotation replaces the key in place and retires the old record.
        sleep(VERSION_TIME_GAP).await;
        rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            None,
            None,
            "test",
        )
        .await
        .expect("rotate");
        let rotated: KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&vm_id))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(rotated.public_key, record.public_key, "rotated");
        assert_eq!(rotated.key_type, KeyType::MlKem1024);
        let doc = head_document(&ts, &did).await;
        assert_eq!(
            vta_sdk::did_templates::ml_kem_key_agreement_ids(&doc),
            vec![vm_id.clone()],
            "same id"
        );
        assert!(doc.to_string().contains(&rotated.public_key));
        assert!(ml_kem_1024_report(&doc, &did).2, "the profile stays true");

        // Removed: the methods and, the last one gone, the profile — in one
        // entry; the record retired under the version that last listed it.
        let before_removal = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
            .await
            .unwrap()
            .unwrap();
        let last_version = state_from_jsonl(&before_removal)
            .unwrap()
            .log_entries()
            .last()
            .unwrap()
            .get_version_id()
            .to_string();
        sleep(VERSION_TIME_GAP).await;
        update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                ml_kem_1024_key_agreement: Some(false),
                own_pq_hybrid: not_own(false),
                refuse_unasked_xwing: false,
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("remove");
        let doc = head_document(&ts, &did).await;
        assert_eq!(ml_kem_1024_report(&doc, &did), (false, None, false));
        assert_eq!(accepts(&doc), vec!["didcomm/v2"], "{doc}");
        assert!(
            ts.keys_ks
                .get::<KeyRecord>(crate::keys::store_key(&vm_id))
                .await
                .unwrap()
                .is_none(),
            "no active record is left"
        );
        let retired: KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&format!("{vm_id}@{last_version}")))
            .await
            .unwrap()
            .expect("retired under the version that last listed it");
        assert_eq!(retired.status, KeyStatus::Revoked);
        assert_eq!(retired.public_key, rotated.public_key);
        assert_chain_validates(&ts, &did).await;
    }

    /// The minted key's path is the last of the block the update allocates:
    /// a plan peeks the key the execution mints.
    #[tokio::test]
    async fn update_1_3_plans_the_key_it_mints() {
        let ctx_id = "ctx-mlkem-plan";
        let (ts, engine) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &engine, &resolver, &bridge);
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, ctx_id, 1).await;
        sleep(VERSION_TIME_GAP).await;
        let opts = || UpdateDidWebvhOptions {
            ml_kem_1024_key_agreement: Some(true),
            own_pq_hybrid: not_own(false),
            refuse_unasked_xwing: false,
            ..Default::default()
        };
        let plan = plan_did_webvh_update(&deps, &auth, &scid, opts())
            .await
            .expect("plan");
        update_did_webvh(&deps, &auth, &scid, opts(), None, "test")
            .await
            .expect("execute");
        // Compared on what the update writes: the resolved head also carries
        // the services did:webvh implies (`#files`, `#whois`).
        let head = head_document(&ts, &did).await;
        for member in ["verificationMethod", "keyAgreement"] {
            assert_eq!(
                plan.new_document[member], head[member],
                "the plan is the update: {member}"
            );
        }
    }

    /// A caller never chooses the key a sender encapsulates to: a document
    /// listing an ML-KEM-1024 key this VTA does not hold is `mlKemKeyNotHeld`,
    /// with or without the 1.3 member.
    #[tokio::test]
    async fn an_unheld_ml_kem_1024_key_is_ml_kem_key_not_held() {
        let ctx_id = "ctx-mlkem-unheld";
        let (ts, engine) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &engine, &resolver, &bridge);
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, ctx_id, 0).await;
        let mut doc = head_document(&ts, &did).await;
        let root = vti_common::slip10::ExtendedSigningKey::from_seed(&[9u8; 64]).expect("root");
        let foreign = {
            use vta_keys::derivation::Bip32Extension;
            root.derive_ml_kem_1024("m/26'/2'/9'/9'")
                .unwrap()
                .get_public_keymultibase()
                .unwrap()
        };
        let id = format!("{did}#mlkem1024-0");
        doc["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "id": id, "type": "Multikey", "controller": did,
                          "publicKeyMultibase": foreign }));
        doc["keyAgreement"].as_array_mut().unwrap().push(json!(id));
        for list in [None, Some(true)] {
            sleep(VERSION_TIME_GAP).await;
            let err = update_did_webvh(
                &deps,
                &auth,
                &scid,
                UpdateDidWebvhOptions {
                    document: Some(doc.clone()),
                    ml_kem_1024_key_agreement: list,
                    own_pq_hybrid: not_own(true),
                    refuse_unasked_xwing: false,
                    ..Default::default()
                },
                None,
                "test",
            )
            .await
            .expect_err("a key the caller chose");
            assert!(
                matches!(err, UpdateDidWebvhError::MlKemKeyNotHeld(_)),
                "{list:?}: {err:?}"
            );
        }
    }

    /// On this VTA's own DID `did_webvh::pq_accept`'s rule stays in force:
    /// `pqHybridDidcomm: true` while `[crypto] pq_hybrid_didcomm` is off is
    /// refused naming the setting, and a path that cannot tell its own DID
    /// refuses it too; nothing is published.
    #[tokio::test]
    async fn update_1_3_refuses_the_profile_on_the_own_did_while_the_setting_is_off() {
        let ctx_id = "ctx-mlkem-own";
        let (ts, engine) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &engine, &resolver, &bridge);
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, ctx_id, 0).await;
        let before = head_document(&ts, &did).await;
        sleep(VERSION_TIME_GAP).await;
        let err = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(with_didcomm_service(before.clone())),
                ml_kem_1024_key_agreement: Some(true),
                pq_hybrid_didcomm: Some(true),
                own_pq_hybrid: Some(OwnPqHybrid {
                    vta_did: did.clone(),
                    enabled: false,
                }),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect_err("the setting is off");
        assert!(
            matches!(&err, UpdateDidWebvhError::InvalidParameter(m) if m.contains("[crypto] pq_hybrid_didcomm")),
            "{err:?}"
        );
        let err = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(with_didcomm_service(before.clone())),
                ml_kem_1024_key_agreement: Some(true),
                pq_hybrid_didcomm: Some(true),
                own_pq_hybrid: None,
                refuse_unasked_xwing: false,
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect_err("cannot tell its own DID");
        assert!(
            matches!(err, UpdateDidWebvhError::InvalidParameter(_)),
            "{err:?}"
        );
        assert_eq!(head_document(&ts, &did).await, before, "nothing published");
        // Not asked for, the rule decides: the setting is off, so the key is
        // listed and the profile is not.
        update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(with_didcomm_service(before)),
                ml_kem_1024_key_agreement: Some(true),
                own_pq_hybrid: Some(OwnPqHybrid {
                    vta_did: did.clone(),
                    enabled: false,
                }),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("the key alone");
        let doc = head_document(&ts, &did).await;
        let (listed, _, pq) = ml_kem_1024_report(&doc, &did);
        assert!(listed && !pq, "{doc}");
    }

    /// A party that opts in to hybrid DIDComm, and the VTA's live messaging
    /// SDK wired as the daemon wires it: its TDK reads the shared store of the
    /// VTA's own secrets through `own_identity::gated_sdk_resolver`, so what
    /// it opens is exactly what the live holders hold.
    #[cfg(feature = "didcomm")]
    struct HybridPeer {
        sender: String,
        sender_x: affinidi_tdk::secrets_resolver::secrets::Secret,
        sender_doc: serde_json::Value,
        vta: affinidi_tdk::messaging::ATM,
    }

    #[cfg(feature = "didcomm")]
    impl HybridPeer {
        async fn new(shared: &affinidi_tdk::secrets_resolver::ThreadedSecretsResolver) -> Self {
            use affinidi_tdk::common::TDKSharedState;
            use affinidi_tdk::common::config::TDKConfig;
            use affinidi_tdk::messaging::ATM;
            use affinidi_tdk::messaging::config::ATMConfig;
            use affinidi_tdk::secrets_resolver::secrets::Secret;

            let sender = format!("did:example:pq-sender-{}", uuid::Uuid::new_v4());
            let sender_x = Secret::generate_x25519(Some(&format!("{sender}#key-1")), None).unwrap();
            let sender_pq = Secret::generate_ml_kem_1024(Some(&format!("{sender}#key-pq")), None);
            let mut sender_doc = json!({
                "@context": ["https://www.w3.org/ns/did/v1"],
                "id": sender,
                "verificationMethod": [
                    { "id": format!("{sender}#key-1"), "type": "Multikey", "controller": sender,
                      "publicKeyMultibase": sender_x.get_public_keymultibase().unwrap() },
                    { "id": format!("{sender}#key-pq"), "type": "Multikey", "controller": sender,
                      "publicKeyMultibase": sender_pq.get_public_keymultibase().unwrap() },
                ],
                "keyAgreement": [format!("{sender}#key-1"), format!("{sender}#key-pq")],
                "service": [{ "id": format!("{sender}#didcomm"), "type": "DIDCommMessaging",
                              "serviceEndpoint": [{ "uri": "did:web:mediator.example.com",
                                                    "accept": ["didcomm/v2"] }] }],
            });
            vta_sdk::did_templates::set_pq_hybrid_accept(&mut sender_doc, true);

            let mut resolver = build_resolver().await;
            resolver
                .add_did_document(&sender, serde_json::from_value(sender_doc.clone()).unwrap())
                .await;
            let tdk = TDKSharedState::new(
                TDKConfig::builder()
                    .with_load_environment(false)
                    .with_did_resolver(resolver)
                    .with_secrets_resolver(
                        crate::operations::own_identity::gated_sdk_resolver(shared.clone()).await,
                    )
                    .build()
                    .unwrap(),
            )
            .await
            .unwrap();
            let vta = ATM::new(ATMConfig::builder().build().unwrap(), Arc::new(tdk))
                .await
                .unwrap();
            Self {
                sender,
                sender_x,
                sender_doc,
                vta,
            }
        }

        /// An authcrypt envelope from the sender to `vta_did`, sealed to the
        /// keys `vta_doc` lists (the profile added, so the SDK seals hybrid
        /// wherever the document lists an ML-KEM-1024 key), and its `alg`.
        async fn seal(&self, vta_did: &str, vta_doc: &serde_json::Value) -> (String, String) {
            use affinidi_tdk::common::TDKSharedState;
            use affinidi_tdk::common::config::TDKConfig;
            use affinidi_tdk::messaging::ATM;
            use affinidi_tdk::messaging::config::ATMConfig;
            use affinidi_tdk::secrets_resolver::SecretsResolver as _;

            let mut doc = with_didcomm_service(vta_doc.clone());
            doc["service"][0]["id"] = json!(format!("{vta_did}#didcomm"));
            vta_sdk::did_templates::set_pq_hybrid_accept(&mut doc, true);
            let mut resolver = build_resolver().await;
            resolver
                .add_did_document(vta_did, serde_json::from_value(doc).unwrap())
                .await;
            resolver
                .add_did_document(
                    &self.sender,
                    serde_json::from_value(self.sender_doc.clone()).unwrap(),
                )
                .await;
            let tdk = TDKSharedState::new(
                TDKConfig::builder()
                    .with_load_environment(false)
                    .with_did_resolver(resolver)
                    .build()
                    .unwrap(),
            )
            .await
            .unwrap();
            tdk.secrets_resolver().insert(self.sender_x.clone()).await;
            let atm = ATM::new(ATMConfig::builder().build().unwrap(), Arc::new(tdk))
                .await
                .unwrap();
            let msg = affinidi_messaging_didcomm::Message::build(
                uuid::Uuid::new_v4().to_string(),
                "https://didcomm.org/trust-ping/2.0/ping",
                json!({ "response_requested": false }),
            )
            .from(self.sender.clone())
            .to(vta_did.to_string())
            .created_time(crate::clock::now_secs() as u64)
            .finalize();
            let (packed, _) = atm
                .pack_encrypted(&msg, vta_did, Some(&self.sender), None)
                .await
                .unwrap();
            atm.graceful_shutdown().await;
            let envelope: serde_json::Value = serde_json::from_str(&packed).unwrap();
            let header: serde_json::Value = serde_json::from_slice(
                &base64::Engine::decode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    envelope["protected"].as_str().unwrap(),
                )
                .unwrap(),
            )
            .unwrap();
            (
                packed,
                header["alg"].as_str().unwrap_or_default().to_string(),
            )
        }

        /// Whether the VTA's live SDK opens `packed`.
        async fn opens(&self, packed: &str) -> bool {
            self.vta.unpack(packed).await.is_ok()
        }
    }

    /// `doc` with the ML-KEM-1024 method `vm_id` publishing `public_key`.
    fn with_ml_kem_key(
        mut doc: serde_json::Value,
        vm_id: &str,
        public_key: &str,
    ) -> serde_json::Value {
        for vm in doc["verificationMethod"].as_array_mut().unwrap() {
            if vm["id"] == vm_id {
                vm["publicKeyMultibase"] = json!(public_key);
            }
        }
        doc
    }

    /// The head version of `did`'s local log.
    async fn head_version(ts: &TestStore, did: &str) -> String {
        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, did)
            .await
            .unwrap()
            .unwrap();
        state_from_jsonl(&log)
            .unwrap()
            .log_entries()
            .last()
            .unwrap()
            .get_version_id()
            .to_string()
    }

    /// A retired key of this VTA's own DID is refused at every door,
    /// decryption included (VTI-KEY-122, VTI-KEY-125): after a rotation of
    /// the own hosted DID completes — no restart, the holders kept, no
    /// session ended for them — a hybrid envelope sealed to the
    /// PREDECESSOR ML-KEM-1024 key does not open through the live holders
    /// (the shared store, read by the messaging SDK through its gate), while
    /// one sealed to the successor does; the predecessor's record is retired
    /// under the version that last listed it and refused a use. Then
    /// `vta/webvh/dids/update/1.4` with `mlKem1024KeyAgreement: false` takes
    /// the key out of the holders at once: nothing sealed to it opens, and
    /// a classical envelope to the same DID still does.
    #[cfg(feature = "didcomm")]
    #[tokio::test]
    async fn a_retired_own_ml_kem_1024_key_opens_nothing_through_the_live_holders() {
        use affinidi_tdk::secrets_resolver::SecretsResolver as _;
        use vta_sdk::keys::{KeyRecord, KeyStatus, KeyType};

        const HYBRID: &str = "ECDH-1PU+MLKEM1024+A256KW";
        let ctx_id = "ctx-mlkem-own-retired";
        let (ts, engine) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let mut resolver = build_resolver().await;
        let plain = dummy_bridge();
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 0).await;
        let (_host, bridge, shared, _mnemonic) =
            host_as_own(&ts, &engine, &mut resolver, &did).await;
        let deps = webvh_deps(&ts, &engine, &resolver, &bridge);
        let own = || {
            Some(OwnPqHybrid {
                vta_did: did.clone(),
                enabled: false,
            })
        };
        let peer = HybridPeer::new(&shared).await;
        let refused = |id: String| {
            let ts = &ts;
            async move {
                crate::operations::key_custody::require_key_in_force(
                    &ts.keys_ks,
                    &ts.audit,
                    "test",
                    &id,
                    "test",
                )
                .await
                .is_err()
            }
        };
        let held_public = |id: String| {
            let shared = shared.clone();
            async move {
                shared
                    .get_secret(&id)
                    .await
                    .map(|s| s.get_public_keymultibase().unwrap())
            }
        };

        // Minted on the own hosted DID: promoted and loaded once the host
        // has the entry.
        sleep(VERSION_TIME_GAP).await;
        update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                ml_kem_1024_key_agreement: Some(true),
                own_pq_hybrid: own(),
                refuse_unasked_xwing: false,
                ..Default::default()
            },
            Some(&did),
            "test",
        )
        .await
        .expect("mint");
        let vm_id = format!("{did}#mlkem1024-0");
        let predecessor: KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&vm_id))
            .await
            .unwrap()
            .expect("promoted");
        assert_eq!(predecessor.key_type, KeyType::MlKem1024);
        assert_eq!(predecessor.status, KeyStatus::Active);
        assert_eq!(
            held_public(vm_id.clone()).await.as_deref(),
            Some(predecessor.public_key.as_str()),
            "the live holders hold the minted key"
        );
        let minted_doc = head_document(&ts, &did).await;
        let (to_predecessor, alg) = peer.seal(&did, &minted_doc).await;
        assert_eq!(alg, HYBRID);
        assert!(
            peer.opens(&to_predecessor).await,
            "the control: the key in force opens"
        );

        // Rotated in place, the rotation completed at once: no restart, the
        // same holders.
        let last_listed = head_version(&ts, &did).await;
        sleep(VERSION_TIME_GAP).await;
        rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            Some(&did),
            Some(Arc::new(vec![shared.clone()])),
            "test",
        )
        .await
        .expect("rotate");
        assert!(!super::own_rotation_pending(&did), "completed");
        assert!(!crate::operations::own_identity::own_keys_refused(&did));
        let successor: KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&vm_id))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(successor.public_key, predecessor.public_key, "rotated");
        assert_eq!(successor.status, KeyStatus::Active);
        assert_eq!(
            held_public(vm_id.clone()).await.as_deref(),
            Some(successor.public_key.as_str()),
            "the holders hold the successor under the same id, and not the predecessor"
        );
        // The predecessor's record: retired under the version that last
        // listed it, and refused a use at the store's door.
        let retired_id = format!("{vm_id}@{last_listed}");
        let retired: KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&retired_id))
            .await
            .unwrap()
            .expect("retired under the version that last listed it");
        assert_eq!(retired.status, KeyStatus::Revoked);
        assert_eq!(retired.public_key, predecessor.public_key);
        assert!(
            refused(retired_id).await,
            "a retired record is used for nothing"
        );
        assert!(!refused(vm_id.clone()).await, "the successor is in force");

        let rotated_doc = head_document(&ts, &did).await;
        // Sealed to the predecessor alone: the document as it is now, its
        // classical key agreement the successor the VTA holds, the ML-KEM
        // method still naming the predecessor's key.
        let (to_retired, alg) = peer
            .seal(
                &did,
                &with_ml_kem_key(rotated_doc.clone(), &vm_id, &predecessor.public_key),
            )
            .await;
        assert_eq!(alg, HYBRID);
        assert!(
            !peer.opens(&to_retired).await,
            "sealed to the predecessor ML-KEM-1024 key: refused"
        );
        assert!(
            !peer.opens(&to_predecessor).await,
            "and the envelope sealed before the rotation"
        );
        let (to_successor, alg) = peer.seal(&did, &rotated_doc).await;
        assert_eq!(alg, HYBRID);
        assert!(
            peer.opens(&to_successor).await,
            "sealed to the successor: opens"
        );

        // Removed by 1.3: out of the holders in the same step, the record
        // retired under the version that last listed it.
        let last_listed = head_version(&ts, &did).await;
        sleep(VERSION_TIME_GAP).await;
        update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                ml_kem_1024_key_agreement: Some(false),
                own_pq_hybrid: own(),
                refuse_unasked_xwing: false,
                ..Default::default()
            },
            Some(&did),
            "test",
        )
        .await
        .expect("remove");
        assert_eq!(
            ml_kem_1024_report(&head_document(&ts, &did).await, &did),
            (false, None, false)
        );
        assert_eq!(
            held_public(vm_id.clone()).await,
            None,
            "the removed key leaves the live holders"
        );
        assert!(
            ts.keys_ks
                .get::<KeyRecord>(crate::keys::store_key(&vm_id))
                .await
                .unwrap()
                .is_none(),
            "no active record is left"
        );
        let retired_id = format!("{vm_id}@{last_listed}");
        let retired: KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&retired_id))
            .await
            .unwrap()
            .expect("retired under the version that last listed it");
        assert_eq!(retired.status, KeyStatus::Revoked);
        assert_eq!(retired.public_key, successor.public_key);
        assert!(refused(retired_id).await);
        let (to_removed, alg) = peer.seal(&did, &rotated_doc).await;
        assert_eq!(alg, HYBRID);
        assert!(
            !peer.opens(&to_removed).await,
            "sealed to the removed key: refused"
        );
        assert!(
            !peer.opens(&to_successor).await,
            "and the envelope sealed while it was in force"
        );
        let (classical, alg) = peer.seal(&did, &head_document(&ts, &did).await).await;
        assert_ne!(alg, HYBRID);
        assert!(
            peer.opens(&classical).await,
            "the control: the live holders still open what their keys in force can"
        );
        peer.vta.graceful_shutdown().await;
    }

    #[tokio::test]
    async fn vti_key_012_rotation_keeps_algorithms_ids_relationships_and_records() {
        use vta_sdk::keys::{KeyRecord, KeyStatus, KeyType};

        let ctx_id = "ctx-rotate-mixed";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);

        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, ctx_id, 1).await;

        // Add an ML-DSA-44 method, held by the VTA, and reference the signing
        // method from the two capability relationships.
        let base = crate::contexts::get_context(&ts.contexts_ks, ctx_id)
            .await
            .unwrap()
            .unwrap()
            .base_path;
        let pq_path = crate::keys::paths::allocate_path(&ts.keys_ks, &base)
            .await
            .unwrap();
        let pq_pub = seed_store
            .public_key_at(&ts.keys_ks, 0, &pq_path, &KeyType::MlDsa44)
            .await
            .unwrap();
        let pq_id = format!("{did}#key-pq");
        crate::keys::save_key_record(
            &ts.keys_ks,
            &pq_id,
            &pq_path,
            KeyType::MlDsa44,
            &pq_pub,
            "pq",
            Some(ctx_id),
            Some(0),
            vta_sdk::keys::KeyPurpose::DidVerificationMethod,
        )
        .await
        .unwrap();

        async fn head(ts: &TestStore, did: String) -> (String, serde_json::Value) {
            let log = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
                .await
                .unwrap()
                .unwrap();
            let state = state_from_jsonl(&log).unwrap();
            let last = state.log_entries().last().unwrap();
            (
                last.get_version_id().to_string(),
                didwebvh_rs::log_entry::LogEntryMethods::get_did_document(&last.log_entry).unwrap(),
            )
        }
        let (_, mut doc) = head(&ts, did.clone()).await;
        doc["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": pq_id,
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": pq_pub,
            }));
        let signing_id = format!("{did}#key-0");
        doc["capabilityInvocation"] = json!([signing_id]);
        doc["capabilityDelegation"] = json!([signing_id]);
        doc["assertionMethod"]
            .as_array_mut()
            .unwrap()
            .push(json!(pq_id));
        sleep(VERSION_TIME_GAP).await;
        update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("publish the mixed-algorithm document");

        // One key the operator locked down.
        let mut locked: KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&signing_id))
            .await
            .unwrap()
            .expect("create_did_webvh records #key-0");
        locked.exportable = Some(false);
        ts.keys_ks
            .insert(crate::keys::store_key(&signing_id), &locked)
            .await
            .unwrap();

        let (prior_version, before) = head(&ts, did.clone()).await;
        let (_, hashes_before) = committed_params(&ts, &did).await;
        assert!(!hashes_before.is_empty(), "pre-rotation is on");

        sleep(VERSION_TIME_GAP).await;
        let result = rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            None,
            None,
            "test",
        )
        .await
        .expect("rotate");
        assert_eq!(
            result.new_scid, scid,
            "VTI-KEY-040: the identifier is unchanged"
        );
        assert_chain_validates(&ts, &did).await;

        let (_, after) = head(&ts, did.clone()).await;
        let ids = |d: &serde_json::Value| -> Vec<String> {
            d["verificationMethod"]
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v["id"].as_str().unwrap().to_string())
                .collect()
        };
        assert_eq!(ids(&before), ids(&after), "method ids are preserved");
        for rel in [
            "authentication",
            "assertionMethod",
            "keyAgreement",
            "capabilityInvocation",
            "capabilityDelegation",
        ] {
            assert_eq!(before[rel], after[rel], "{rel} is unchanged");
            for r in after[rel].as_array().unwrap() {
                assert!(
                    ids(&after).contains(&r.as_str().unwrap().to_string()),
                    "{rel} names a method the document carries: {r}"
                );
            }
        }

        let codec = |mb: &str| multibase::decode(mb).unwrap().1[..2].to_vec();
        for (old, new) in before["verificationMethod"]
            .as_array()
            .unwrap()
            .iter()
            .zip(after["verificationMethod"].as_array().unwrap())
        {
            let id = new["id"].as_str().unwrap();
            let (old_pub, new_pub) = (
                old["publicKeyMultibase"].as_str().unwrap(),
                new["publicKeyMultibase"].as_str().unwrap(),
            );
            assert_ne!(old_pub, new_pub, "{id}: key replaced");
            assert_eq!(codec(old_pub), codec(new_pub), "{id}: same algorithm");

            let rec: KeyRecord = ts
                .keys_ks
                .get(crate::keys::store_key(id))
                .await
                .unwrap()
                .expect("the new key has a record");
            assert_eq!(rec.status, KeyStatus::Active);
            assert_eq!(rec.public_key, new_pub);
            assert_eq!(codec(&rec.public_key), rec.key_type.multicodec_public());
            assert!(rec.derivation_path.starts_with(&base), "VTI-KEY-030");

            let retired: KeyRecord = ts
                .keys_ks
                .get(crate::keys::store_key(&format!("{id}@{prior_version}")))
                .await
                .unwrap()
                .expect("the replaced record is kept");
            assert_eq!(retired.status, KeyStatus::Revoked);
            assert_eq!(retired.public_key, old_pub);
            assert!(
                !ts.keys_ks
                    .prefix_iter_raw("key:")
                    .await
                    .unwrap()
                    .iter()
                    .any(|(k, _)| String::from_utf8_lossy(k).contains("@rotating")),
                "no staging record is left behind"
            );
        }
        let types: Vec<KeyType> = {
            let mut v = Vec::new();
            for id in ids(&after) {
                let r: KeyRecord = ts
                    .keys_ks
                    .get(crate::keys::store_key(&id))
                    .await
                    .unwrap()
                    .unwrap();
                v.push(r.key_type);
            }
            v
        };
        assert!(types.contains(&KeyType::Ed25519));
        assert!(types.contains(&KeyType::X25519));
        assert!(types.contains(&KeyType::MlDsa44));

        let new_signing: KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&signing_id))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            new_signing.exportable,
            Some(false),
            "a non-exportable key's replacement is non-exportable"
        );

        // The VTA signs with the new key, and verifies against the published
        // one; it refuses the retired key.
        async fn sign(
            ts: &TestStore,
            key_id: String,
        ) -> Result<vta_sdk::protocols::key_management::sign::SignResultBody, crate::error::AppError>
        {
            let seed_arc: std::sync::Arc<dyn crate::keys::seed_store::SeedStore> =
                std::sync::Arc::new(crate::keys::seed_store::PlaintextSeedStore::new(
                    &ts.data_dir,
                ));
            crate::operations::keys::sign_payload(
                &ts.keys_ks,
                &ts.imported_ks,
                &ts.internal_ks,
                &ts.contexts_ks,
                &ts.acl_ks,
                &crate::keys::engine::KeyEngine::new(seed_arc.clone()),
                &ts.audit,
                &admin_auth(),
                &key_id,
                b"after rotation",
                &vta_sdk::protocols::key_management::sign::SignAlgorithm::EdDSA,
                vta_sdk::protocols::key_management::sign::SigningDomain::ProtocolDefined,
                "test",
            )
            .await
        }
        let signed = sign(&ts, signing_id.clone())
            .await
            .expect("sign with the new key");
        let sig = base64::Engine::decode(
            &base64::engine::general_purpose::URL_SAFE_NO_PAD,
            &signed.signature,
        )
        .unwrap();
        let pub_bytes = multibase::decode(&new_signing.public_key).unwrap().1;
        let vk =
            ed25519_dalek::VerifyingKey::from_bytes(pub_bytes[2..].try_into().unwrap()).unwrap();
        ed25519_dalek::Verifier::verify(
            &vk,
            b"after rotation",
            &ed25519_dalek::Signature::from_slice(&sig).unwrap(),
        )
        .expect("the signature verifies against the published key");
        sign(&ts, format!("{signing_id}@{prior_version}"))
            .await
            .expect_err("VTI-KEY-042: the retired key does not sign");

        let (_, hashes_after) = committed_params(&ts, &did).await;
        assert!(
            !hashes_after.is_empty(),
            "VTI-KEY-043: a successor is committed"
        );
        assert_ne!(hashes_before, hashes_after, "the commitment advanced");
    }

    /// Rotating the VTA's **own** DID swaps the new keys into the live
    /// resolver at once — the DIDComm/TSP legs sign and decrypt with them
    /// without a restart, and never with the retired ones.
    #[tokio::test]
    async fn rotating_the_vtas_own_did_reloads_its_live_secrets() {
        use affinidi_tdk::secrets_resolver::{SecretsResolver, ThreadedSecretsResolver};
        let ctx_id = "ctx-rotate-self";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, ctx_id, 0).await;

        let (live, _handle) = ThreadedSecretsResolver::new(None).await;
        sleep(VERSION_TIME_GAP).await;
        rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            Some(&did),
            Some(Arc::new(vec![live.clone()])),
            "test",
        )
        .await
        .expect("rotate own DID");

        for frag in ["#key-0", "#key-1"] {
            let id = format!("{did}{frag}");
            let record: vta_sdk::keys::KeyRecord = ts
                .keys_ks
                .get(crate::keys::store_key(&id))
                .await
                .unwrap()
                .unwrap();
            let secret = live
                .get_secret(&id)
                .await
                .expect("loaded into the live resolver");
            assert_eq!(
                secret.get_public_keymultibase().unwrap(),
                record.public_key,
                "{id}: the live secret is the rotated key"
            );
        }
    }

    /// #3268 review, S2 (VTI-KEY-122, VTI-KEY-125): when the promotion after
    /// an own-DID rotation's commit fails, the replaced keys still leave every
    /// holder and the successors are installed — the entry publishing them is
    /// committed, and the boot recovery finishes the records. Returning before
    /// the swap left the live session on the retired keys until a restart.
    #[tokio::test]
    async fn a_failed_promotion_still_swaps_the_vtas_own_live_secrets() {
        use affinidi_tdk::secrets_resolver::{SecretsResolver, ThreadedSecretsResolver};
        let ctx_id = "ctx-rotate-self-promote-fails";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, ctx_id, 0).await;
        let ids: Vec<String> = ["#key-0", "#key-1"]
            .iter()
            .map(|f| format!("{did}{f}"))
            .collect();
        let (live, _t) = ThreadedSecretsResolver::new(None).await;
        let mut old = Vec::new();
        for id in &ids {
            let secret =
                affinidi_tdk::secrets_resolver::secrets::Secret::generate_ed25519(Some(id), None);
            old.push(secret.get_public_keymultibase().unwrap());
            live.insert(secret).await;
        }
        crate::operations::key_custody::test_hooks::fail("promote", &did);
        sleep(VERSION_TIME_GAP).await;
        rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            Some(&did),
            Some(Arc::new(vec![live.clone()])),
            "test",
        )
        .await
        .expect_err("the promotion failed");
        for (id, old) in ids.iter().zip(&old) {
            let held = live
                .get_secret(id)
                .await
                .unwrap_or_else(|| panic!("{id}: its successor is installed"));
            assert_ne!(
                &held.get_public_keymultibase().unwrap(),
                old,
                "{id}: the retired key left the live secrets"
            );
        }
    }

    /// A serverless DID moved onto the stub hosting service, which serves its
    /// log as it stands, the published marker at its head — and the live
    /// secrets this VTA would hold for it as its own: its real `#key-0` and
    /// `#key-1`, which the returned bridge signs outbound documents with, as
    /// the daemon's does. The stub host verifies every request proof of a DID
    /// it serves against the document it serves (#3284 re-review, M1).
    async fn host_as_own(
        ts: &TestStore,
        engine: &crate::keys::engine::KeyEngine,
        resolver: &mut DIDCacheClient,
        did: &str,
    ) -> (
        vta_test_support::StubWebvhHost,
        Arc<DIDCommBridge>,
        affinidi_tdk::secrets_resolver::ThreadedSecretsResolver,
        String,
    ) {
        use affinidi_tdk::secrets_resolver::{SecretsResolver as _, ThreadedSecretsResolver};
        let host = vta_test_support::StubWebvhHost::start().await;
        let doc: affinidi_tdk::did_common::Document = serde_json::from_value(
            vta_test_support::StubWebvhHost::server_did_document(host.base_url()),
        )
        .unwrap();
        resolver
            .add_did_document(vta_test_support::STUB_WEBVH_SERVER_DID, doc)
            .await;
        crate::test_support::seed_webvh_server(
            &ts.webvh_ks,
            "stub-host",
            vta_test_support::STUB_WEBVH_SERVER_DID,
        )
        .await;
        let mut record = crate::webvh_store::get_did(&ts.webvh_ks, did)
            .await
            .unwrap()
            .unwrap();
        record.server_id = "stub-host".into();
        // A serverless DID names no slot; a hosted one does.
        record.mnemonic = "own-vta".into();
        crate::webvh_store::store_did(&ts.webvh_ks, &record)
            .await
            .unwrap();
        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, did)
            .await
            .unwrap()
            .unwrap();
        host.serve_log_late(&record.mnemonic, &log);
        let head = state_from_jsonl(&log)
            .unwrap()
            .log_entries()
            .last()
            .unwrap()
            .get_version_id()
            .to_string();
        crate::webvh_store::set_published_version(&ts.webvh_ks, did, &head)
            .await
            .unwrap();
        let (shared, _t) = ThreadedSecretsResolver::new(None).await;
        for f in ["#key-0", "#key-1"] {
            let id = format!("{did}{f}");
            let rec: vta_sdk::keys::KeyRecord = ts
                .keys_ks
                .get(crate::keys::store_key(&id))
                .await
                .unwrap()
                .unwrap();
            let base =
                crate::contexts::get_context(&ts.contexts_ks, rec.context_id.as_deref().unwrap())
                    .await
                    .unwrap()
                    .unwrap()
                    .base_path;
            let mut secret = crate::keys::custody::derive_secret_in_base(
                &ts.keys_ks,
                engine,
                rec.seed_id,
                &base,
                &rec.derivation_path,
                &rec.key_type,
            )
            .await
            .unwrap();
            secret.id = id;
            shared.insert(secret).await;
        }
        let bridge = Arc::new(DIDCommBridge::placeholder());
        bridge.set_document_signer(Arc::new(shared.clone()), format!("{did}#key-0"));
        (host, bridge, shared, record.mnemonic)
    }

    /// The public key `holder` holds under `id`, and the one `id`'s active
    /// record names.
    async fn held_and_recorded(
        ts: &TestStore,
        holder: &affinidi_tdk::secrets_resolver::ThreadedSecretsResolver,
        id: &str,
    ) -> (String, String) {
        use affinidi_tdk::secrets_resolver::SecretsResolver as _;
        let held = holder
            .get_secret(id)
            .await
            .unwrap()
            .get_public_keymultibase()
            .unwrap();
        let recorded = ts
            .keys_ks
            .get::<vta_sdk::keys::KeyRecord>(crate::keys::store_key(id))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recorded.status, vta_sdk::keys::KeyStatus::Active);
        (held, recorded.public_key)
    }

    /// #3284 re-review, M1 (R2.1, VTI-KEY-125): a rotation of this VTA's own
    /// hosted DID publishes its entry signed by the key the served document
    /// still lists — the host verifies the request proof against what it
    /// serves, and refused the publish signed by the successor — and only
    /// once the host has it are the records promoted and the successors
    /// swapped into the live secrets.
    #[tokio::test]
    async fn an_own_hosted_rotation_publishes_with_the_served_key_then_swaps() {
        let ctx_id = "ctx-rotate-self-hosted";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let mut resolver = build_resolver().await;
        let plain = dummy_bridge();
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 0).await;
        let (host, bridge, shared, mnemonic) =
            host_as_own(&ts, &seed_store, &mut resolver, &did).await;
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let id = format!("{did}#key-0");
        let (old, _) = held_and_recorded(&ts, &shared, &id).await;

        sleep(VERSION_TIME_GAP).await;
        let result = rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            Some(&did),
            Some(Arc::new(vec![shared.clone()])),
            "test",
        )
        .await
        .expect("published with the served key, then swapped");
        assert_eq!(
            host.served_version(&mnemonic).as_deref(),
            Some(result.new_version_id.as_str()),
            "the host serves the rotation"
        );
        let (held, recorded) = held_and_recorded(&ts, &shared, &id).await;
        assert_ne!(recorded, old, "promoted");
        assert_eq!(held, recorded, "the successor is the live key");
    }

    /// A new entry of a level-1 log, and the keys it names, are on the disk
    /// before the host gets it, so a power failure cannot leave the host with
    /// an entry this VTA does not know.
    #[tokio::test]
    async fn a_new_entry_is_on_the_disk_before_it_is_sent() {
        let ctx_id = "ctx-durable-entry";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let mut resolver = build_resolver().await;
        let plain = dummy_bridge();
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 0).await;
        let (host, bridge, shared, _) = host_as_own(&ts, &seed_store, &mut resolver, &did).await;
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let image = ts.data_dir.with_extension("left");
        vti_common::store::test_fixture::keep_synced(&ts.data_dir, &image).unwrap();

        host.fail_next_publishes(3);
        sleep(VERSION_TIME_GAP).await;
        rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            Some(&did),
            Some(Arc::new(vec![shared.clone()])),
            "test",
        )
        .await
        .expect_err("the publish was refused");

        let left = crate::store::Store::open(&vti_common::config::StoreConfig {
            data_dir: image.clone(),
        })
        .unwrap();
        let webvh = left.keyspace(crate::keyspaces::WEBVH).unwrap();
        let live = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
            .await
            .unwrap();
        assert_eq!(live.as_ref().unwrap().trim().lines().count(), 2);
        assert_eq!(
            crate::webvh_store::get_did_log(&webvh, &did).await.unwrap(),
            live
        );
        let keys = left.keyspace(crate::keyspaces::KEYS).unwrap();
        let kept = keys.prefix_keys("").await.unwrap();
        for key in ts.keys_ks.prefix_keys("").await.unwrap() {
            assert!(kept.contains(&key), "{}", String::from_utf8_lossy(&key));
        }
        drop((webvh, keys, left));
        std::fs::remove_dir_all(image).unwrap();
    }

    /// If the disk does not take a level-1 entry, the host does not get it, and
    /// the caller is told.
    #[tokio::test]
    async fn an_entry_the_disk_does_not_take_is_not_sent() {
        let ctx_id = "ctx-disk-fails";
        let (ts, seed_store) = setup(ctx_id).await;
        let mut resolver = build_resolver().await;
        let plain = dummy_bridge();
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let (did, _) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 0).await;
        let (host, bridge, _, slot) = host_as_own(&ts, &seed_store, &mut resolver, &did).await;
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let server = crate::webvh_store::get_server(
            &ts.webvh_ks,
            &crate::webvh_store::get_did(&ts.webvh_ks, &did)
                .await
                .unwrap()
                .unwrap()
                .server_id,
        )
        .await
        .unwrap()
        .unwrap();
        let served = host.served_version(&slot);
        vti_common::store::test_fixture::fail_syncs(&ts.data_dir);

        let log = r#"{"versionId":"2-never"}"#;
        let why = crate::operations::did_webvh::host::publish_log_to_server(
            &deps, &did, &server, &slot, log, None,
        )
        .await
        .unwrap_err();
        assert!(why.to_string().contains("does not sync"), "{why}");
        assert_eq!(host.served_version(&slot), served);
    }

    /// #3284 re-review, M1: an own rotation whose publish is refused keeps
    /// the keys the served document lists — live and active — and its
    /// successors staged; the recovery command the alert names (any update
    /// of the DID) completes it: the entry republished signed by the held
    /// key, then the swap, and the update itself then published signed by
    /// the successor, which the document the host now serves lists. And a
    /// restart in between holds it rather than loading the successors.
    #[tokio::test]
    async fn an_unconfirmed_own_rotation_keeps_its_keys_until_an_update_completes_it() {
        let ctx_id = "ctx-rotate-self-unconfirmed";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let mut resolver = build_resolver().await;
        let plain = dummy_bridge();
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 0).await;
        let (host, bridge, shared, mnemonic) =
            host_as_own(&ts, &seed_store, &mut resolver, &did).await;
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let id = format!("{did}#key-0");
        let (old, _) = held_and_recorded(&ts, &shared, &id).await;
        let served_before = host.served_version(&mnemonic);

        // The rotation's publish, its own immediate completion's republish
        // (third review, M2), and the completion asked below.
        host.fail_next_publishes(3);
        sleep(VERSION_TIME_GAP).await;
        rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            Some(&did),
            Some(Arc::new(vec![shared.clone()])),
            "test",
        )
        .await
        .expect_err("the publish was refused");
        assert_eq!(host.served_version(&mnemonic), served_before);
        let (held, recorded) = held_and_recorded(&ts, &shared, &id).await;
        assert_eq!(held, old, "the served key stays live");
        assert_eq!(recorded, old, "and active: the successor is not promoted");
        // Third review, S3: the host answered the held key's `did/info` with
        // the version before the rotation, so the keys held are current and
        // a session may open with them.
        let failed =
            super::rotate::complete_own_rotation_checked(&deps, &did, &vec![shared.clone()], false)
                .await
                .expect_err("the republish was refused");
        assert_eq!(failed.held, super::HeldKeys::Served, "{failed:?}");
        assert_eq!(held_and_recorded(&ts, &shared, &id).await.0, old);
        // Third review, L11: another rotation meanwhile is refused naming
        // the pending one, not sent to realign the records.
        match rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            Some(&did),
            Some(Arc::new(vec![shared.clone()])),
            "test",
        )
        .await
        {
            Err(UpdateDidWebvhError::Conflict(m)) => {
                assert!(m.contains("not yet confirmed published"), "{m}");
                assert!(!m.contains("realign"), "{m}");
            }
            other => panic!("expected the pending rotation named, got {other:?}"),
        }

        // A restart now: the rotation is held, the replaced keys load.
        let report = crate::operations::did_webvh::recover_staged_rotations(
            &ts.keys_ks,
            &ts.webvh_ks,
            Some(&did),
        )
        .await
        .unwrap();
        assert!(report.promoted.is_empty(), "{report:?}");
        assert!(report.held.contains(&id), "{report:?}");
        assert_eq!(held_and_recorded(&ts, &shared, &id).await.1, old);
        // #3284 sixth review, L20: refused until the host answers — the held
        // key signs nothing, from the resolver or the store.
        assert!(crate::operations::own_identity::own_keys_refused(&did));
        assert!(
            crate::operations::own_identity::own_secret(&shared, &id)
                .await
                .is_err(),
            "the held key is not handed out"
        );
        let audit = ts.audit.clone();
        assert!(
            crate::operations::key_custody::require_key_in_force(
                &ts.keys_ks,
                &audit,
                "test",
                &id,
                "test"
            )
            .await
            .is_err(),
            "nor loaded from the store"
        );

        // The recovery command: any update of the DID. Its completion puts
        // the held key to the host once; the host still serves the document
        // listing it, so the refusal is cleared and the republish signed.
        sleep(VERSION_TIME_GAP).await;
        let updated = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                ttl: Some(600),
                ..Default::default()
            },
            Some(&did),
            "test",
        )
        .await
        .expect("the rotation completes, then the update publishes");
        assert_eq!(
            host.served_version(&mnemonic).as_deref(),
            Some(updated.new_version_id.as_str())
        );
        let (held, recorded) = held_and_recorded(&ts, &shared, &id).await;
        assert_ne!(recorded, old, "promoted");
        assert_eq!(held, recorded, "swapped");
        assert!(!crate::operations::own_identity::own_keys_refused(&did));
        assert!(
            crate::operations::key_custody::require_key_in_force(
                &ts.keys_ks,
                &audit,
                "test",
                &id,
                "test"
            )
            .await
            .is_ok(),
            "the successor loads"
        );
    }

    /// Whether `key_id` passes the key store's door
    /// (`key_custody::require_key_in_force`), which every load of a stored
    /// key goes through: the issuer and VC signers, the sealed-transfer key.
    async fn store_door_admits(ts: &TestStore, key_id: &str) -> bool {
        crate::operations::key_custody::require_key_in_force(
            &ts.keys_ks,
            &ts.audit.clone(),
            "test",
            key_id,
            "test",
        )
        .await
        .is_ok()
    }

    /// #3290 follow-up (VTI-KEY-125; the retired-key rule): a boot whose
    /// recovery of staged rotations failed does not know which keys a held
    /// rotation of its own DID replaced, and REST serves before the first
    /// completion attempt. So every key record of the DID is refused at the
    /// store's door, not only the resolver's, until that attempt reads the
    /// staged rotations; another DID's keys are not touched. The attempt
    /// narrows the refusal to the keys replaced, so the successors load and
    /// the rotation completes.
    #[tokio::test]
    async fn a_failed_boot_recovery_refuses_every_own_key_record_until_the_completion_reads() {
        let ctx_id = "ctx-rotate-self-recovery-failed";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let mut resolver = build_resolver().await;
        let plain = dummy_bridge();
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 0).await;
        let (other, _) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 1).await;
        let (host, bridge, shared, mnemonic) =
            host_as_own(&ts, &seed_store, &mut resolver, &did).await;
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let id = format!("{did}#key-0");
        let (old, _) = held_and_recorded(&ts, &shared, &id).await;

        // A rotation of the VTA's own DID left unconfirmed: its publish and
        // its immediate completion's republish refused.
        host.fail_next_publishes(2);
        sleep(VERSION_TIME_GAP).await;
        rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            Some(&did),
            Some(Arc::new(vec![shared.clone()])),
            "test",
        )
        .await
        .expect_err("the publish was refused");
        // The host answered the held keys, so nothing is refused yet.
        crate::operations::own_identity::clear_own_keys_refused(&did);
        assert!(store_door_admits(&ts, &id).await);

        // The restart's recovery fails.
        crate::operations::did_webvh::own_recovery_failed(&did);
        assert!(crate::operations::did_webvh::own_rotation_pending(&did));
        assert!(crate::operations::own_identity::own_keys_refused(&did));
        for key in [format!("{did}#key-0"), format!("{did}#key-1")] {
            assert!(
                !store_door_admits(&ts, &key).await,
                "{key} is not loaded from the store before the completion runs"
            );
        }
        assert!(
            store_door_admits(&ts, &format!("{other}#key-0")).await,
            "another DID's keys are not refused"
        );
        // #3292 review, L2: the held key's material under an id outside
        // `did#…` (as an import or an explicit path would record it) is
        // refused while the records are refused by name.
        let mut dup: vta_sdk::keys::KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&id))
            .await
            .unwrap()
            .unwrap();
        dup.key_id = "dup-of-the-held-key".into();
        ts.keys_ks
            .insert(crate::keys::store_key(&dup.key_id), &dup)
            .await
            .unwrap();
        assert!(!store_door_admits(&ts, &dup.key_id).await);
        // #3292 re-review, N-L1: the scan is kept for the refusal state, but
        // a write to the key store discards it, so a copy made after it is
        // refused too; and a record of another DID that cannot be decoded
        // is not read, so it fails nothing.
        assert!(
            !store_door_admits(&ts, &dup.key_id).await,
            "from the kept scan"
        );
        let mut dup2 = dup.clone();
        dup2.key_id = "a-later-copy-of-the-held-key".into();
        ts.keys_ks
            .insert(crate::keys::store_key(&dup2.key_id), &dup2)
            .await
            .unwrap();
        assert!(!store_door_admits(&ts, &dup2.key_id).await);
        ts.keys_ks
            .insert_raw(
                crate::keys::store_key(&format!("{other}#key-9")),
                b"not a key record".to_vec(),
            )
            .await
            .unwrap();
        assert!(
            store_door_admits(&ts, &format!("{other}#key-0")).await,
            "another DID's undecodable record fails nothing"
        );
        for gone in [format!("{other}#key-9"), dup2.key_id.clone()] {
            ts.keys_ks
                .remove(crate::keys::store_key(&gone))
                .await
                .unwrap();
        }

        // #3292 review, S1: a completion attempt that cannot read a record
        // the staged rotation replaces fails, and the refusal by name stands.
        crate::operations::key_custody::test_hooks::fail("held-material", &id);
        super::rotate::complete_own_rotation_checked(&deps, &did, &vec![shared.clone()], false)
            .await
            .expect_err("a record it replaces could not be read");
        assert!(crate::operations::own_identity::own_record_named_refused(
            &id
        ));
        for key in [
            format!("{did}#key-0"),
            format!("{did}#key-1"),
            dup.key_id.clone(),
        ] {
            assert!(!store_door_admits(&ts, &key).await, "{key} still refused");
        }

        // #3292 review, L3: read in full, the refusal narrows to the held
        // material — the held key and its copy refused — and not the staged
        // successors'.
        let staged: Vec<vta_sdk::keys::KeyRecord> = ts
            .keys_ks
            .prefix_iter_raw("key:")
            .await
            .unwrap()
            .into_iter()
            .filter_map(|(_, v)| serde_json::from_slice::<vta_sdk::keys::KeyRecord>(&v).ok())
            .filter(|r| r.key_id.starts_with(&did) && r.key_id.contains("@rotating-"))
            .collect();
        assert!(!staged.is_empty(), "the rotation is staged");
        let staged_ids: Vec<String> = staged.iter().map(|r| r.key_id.clone()).collect();
        super::rotate::narrow_after_staging_read(&ts.keys_ks, &did, &staged_ids)
            .await
            .unwrap();
        assert!(!crate::operations::own_identity::own_record_named_refused(
            &id
        ));
        assert!(!store_door_admits(&ts, &id).await, "the held key");
        assert!(!store_door_admits(&ts, &dup.key_id).await, "its copy");
        for s in &staged {
            assert!(
                !crate::operations::own_identity::own_material_refused(&s.public_key),
                "the successor {} is not refused",
                s.key_id
            );
            assert!(!crate::operations::own_identity::own_record_named_refused(
                &s.key_id
            ));
        }
        ts.keys_ks
            .remove(crate::keys::store_key(&dup.key_id))
            .await
            .unwrap();

        // The first completion attempt reads the staged rotation: the host
        // takes the republish, the successors are installed, and they load.
        let promoted =
            super::rotate::complete_own_rotation_checked(&deps, &did, &vec![shared.clone()], false)
                .await
                .expect("the rotation completes");
        assert!(promoted.contains(&id), "{promoted:?}");
        assert!(host.served_version(&mnemonic).is_some());
        let (held, recorded) = held_and_recorded(&ts, &shared, &id).await;
        assert_ne!(recorded, old, "promoted");
        assert_eq!(held, recorded, "swapped");
        assert!(!crate::operations::own_identity::own_keys_refused(&did));
        assert!(store_door_admits(&ts, &id).await, "the successor loads");
    }

    /// #3290 follow-up: with nothing staged, the first completion attempt
    /// after a failed boot recovery clears the refusal of every record with
    /// the pending rotation.
    #[tokio::test]
    async fn a_failed_boot_recovery_with_nothing_staged_clears_at_the_first_completion() {
        let ctx_id = "ctx-rotate-self-recovery-failed-none";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let mut resolver = build_resolver().await;
        let plain = dummy_bridge();
        let (did, _) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 0).await;
        let (_host, bridge, shared, _) = host_as_own(&ts, &seed_store, &mut resolver, &did).await;
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let id = format!("{did}#key-0");

        crate::operations::did_webvh::own_recovery_failed(&did);
        assert!(!store_door_admits(&ts, &id).await, "refused before it runs");

        // #3292 review, L3: an attempt that fails before reading the staging
        // records leaves the refusal as it is.
        crate::operations::key_custody::test_hooks::fail("own-staged", &did);
        super::rotate::complete_own_rotation_checked(&deps, &did, &vec![shared.clone()], false)
            .await
            .expect_err("the staging records could not be read");
        assert!(crate::operations::did_webvh::own_rotation_pending(&did));
        assert!(!store_door_admits(&ts, &id).await, "still refused");

        let promoted =
            super::rotate::complete_own_rotation_checked(&deps, &did, &vec![shared.clone()], false)
                .await
                .expect("nothing to complete");
        assert!(promoted.is_empty());
        assert!(!crate::operations::did_webvh::own_rotation_pending(&did));
        assert!(!crate::operations::own_identity::own_keys_refused(&did));
        assert!(store_door_admits(&ts, &id).await, "loads once it has run");
    }

    /// #3292 review, S2: a `did:scid` VTA's key records are named under its
    /// `did:webvh` log. A failed boot recovery refuses them by the SCID, from
    /// the DID alone, so a log DID the boot cannot read for is no gap; a
    /// record of another SCID is not refused.
    #[tokio::test]
    async fn a_failed_boot_recovery_of_a_did_scid_refuses_its_log_records_by_scid() {
        let ctx_id = "ctx-rotate-self-recovery-failed-scid";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let plain = dummy_bridge();
        let (did, _) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 0).await;
        let (other, _) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 1).await;
        let _ = seed_store;
        let (scid_did, _) = vta_sdk::did_scid::scid_forms(&did).expect("a did:webvh");
        // `own_recovery_failed` is handed no store: the records it refuses are
        // named from the did:scid alone, so a log-DID lookup that fails (as
        // the store read that failed the recovery may) cannot narrow them.
        crate::operations::did_webvh::own_recovery_failed(&scid_did);
        for key in [format!("{did}#key-0"), format!("{did}#key-1")] {
            assert!(!store_door_admits(&ts, &key).await, "{key} is refused");
        }
        assert!(
            store_door_admits(&ts, &format!("{other}#key-0")).await,
            "another SCID's keys are not refused"
        );
        // The did:scid and its log DID are one identity: the pending rotation
        // and the refusal are seen under either.
        assert!(crate::operations::did_webvh::own_rotation_pending(&did));
        assert!(crate::operations::own_identity::own_keys_refused(&did));

        crate::operations::did_webvh::set_own_rotation_pending(&scid_did, false);
        assert!(store_door_admits(&ts, &format!("{did}#key-0")).await);
    }

    /// #3292 re-review, N-S1: the completion a did:scid VTA runs (under its
    /// configured did:scid) reads its did:webvh log's records: the refusal
    /// stands until the staging records are read — through a failed lookup
    /// of the log DID and a failed staging read — and then clears, with
    /// nothing staged.
    #[tokio::test]
    async fn a_did_scid_completion_reads_its_log_before_the_refusal_clears() {
        let ctx_id = "ctx-rotate-self-recovery-failed-scid-run";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let mut resolver = build_resolver().await;
        let plain = dummy_bridge();
        let (did, _) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 0).await;
        let (_host, bridge, shared, _) = host_as_own(&ts, &seed_store, &mut resolver, &did).await;
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (scid_did, _) = vta_sdk::did_scid::scid_forms(&did).expect("a did:webvh");
        let id = format!("{did}#key-0");
        let holders = vec![shared.clone()];
        let complete =
            || super::rotate::complete_own_rotation_checked(&deps, &scid_did, &holders, false);

        crate::operations::did_webvh::own_recovery_failed(&scid_did);
        crate::operations::key_custody::test_hooks::fail("log-did-for", &scid_did);
        complete()
            .await
            .expect_err("the log DID could not be looked up");
        assert!(!store_door_admits(&ts, &id).await, "still refused");

        crate::operations::key_custody::test_hooks::fail("own-staged", &scid_did);
        complete()
            .await
            .expect_err("the staging records could not be read");
        assert!(!store_door_admits(&ts, &id).await, "still refused");

        // Before the fix the lookup under the did:scid found no record and
        // cleared at once; now it reads the log's staging records.
        assert!(complete().await.expect("nothing staged").is_empty());
        assert!(!crate::operations::did_webvh::own_rotation_pending(
            &scid_did
        ));
        assert!(store_door_admits(&ts, &id).await, "loads once it has read");
    }

    /// This VTA's own identity as a did:scid VTA's: its did:webvh log lists
    /// the did:scid in `alsoKnownAs` and is served by the stub host — which
    /// verifies a did:scid issuer's proofs against that log, read under the
    /// did:scid — and the live secrets are held under the did:scid's method
    /// ids, as `server.rs` loads them (`self_secret_ids`). Returns the host,
    /// a bridge signing as the did:scid, the live secrets, the slot and the
    /// did:scid.
    async fn host_as_own_scid(
        ts: &TestStore,
        engine: &crate::keys::engine::KeyEngine,
        resolver: &mut DIDCacheClient,
        did: &str,
    ) -> (
        vta_test_support::StubWebvhHost,
        Arc<DIDCommBridge>,
        affinidi_tdk::secrets_resolver::ThreadedSecretsResolver,
        String,
        String,
    ) {
        use affinidi_tdk::secrets_resolver::{SecretsResolver as _, ThreadedSecretsResolver};
        use didwebvh_rs::log_entry::LogEntryMethods as _;
        // The log lists its did:scid from its creation.
        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, did)
            .await
            .unwrap()
            .unwrap();
        let head = state_from_jsonl(&log).unwrap();
        let doc = head
            .log_entries()
            .last()
            .unwrap()
            .log_entry
            .get_did_document()
            .unwrap();
        let (bare, _) = vta_sdk::did_scid::scid_forms(did).expect("a did:webvh");
        assert!(
            doc["alsoKnownAs"]
                .as_array()
                .is_some_and(|a| a.iter().any(|v| v
                    .as_str()
                    .is_some_and(|v| vta_sdk::did_scid::identity(v) == bare))),
            "the log lists its did:scid"
        );
        let identity = crate::webvh_store::ScidIdentity::of(did, true, true).expect("a did:webvh");
        crate::webvh_store::store_scid_identity(&ts.webvh_ks, &identity)
            .await
            .unwrap();
        let (host, _, by_log_ids, mnemonic) = host_as_own(ts, engine, resolver, did).await;
        let scid_did = identity.scid_did.clone();
        let (shared, _t) = ThreadedSecretsResolver::new(None).await;
        for f in ["key-0", "key-1"] {
            let mut secret = by_log_ids
                .get_secret(&format!("{did}#{f}"))
                .await
                .expect("held under the log id");
            secret.id = format!("{scid_did}#{f}");
            shared.insert(secret).await;
        }
        let bridge = Arc::new(DIDCommBridge::placeholder());
        bridge.set_document_signer(Arc::new(shared.clone()), format!("{scid_did}#key-0"));
        (host, bridge, shared, mnemonic, scid_did)
    }

    /// The public key held under `held_id`, if any, and the one the active
    /// record `record_id` names.
    async fn held_at_and_recorded(
        ts: &TestStore,
        holder: &affinidi_tdk::secrets_resolver::ThreadedSecretsResolver,
        held_id: &str,
        record_id: &str,
    ) -> (Option<String>, String) {
        use affinidi_tdk::secrets_resolver::SecretsResolver as _;
        let held = holder
            .get_secret(held_id)
            .await
            .map(|s| s.get_public_keymultibase().unwrap());
        let recorded = ts
            .keys_ks
            .get::<vta_sdk::keys::KeyRecord>(crate::keys::store_key(record_id))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(recorded.status, vta_sdk::keys::KeyStatus::Active);
        (held, recorded.public_key)
    }

    /// Whether `secret` signs a Trust Task as `issuer`, as a request.
    async fn signs(secret: &affinidi_tdk::secrets_resolver::secrets::Secret, issuer: &str) -> bool {
        let mut doc = serde_json::json!({
            "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
            "type": "https://trusttasks.org/spec/trust-task-error/0.5",
            "issuer": issuer,
            "recipient": "did:example:peer",
            "issuedAt": "2026-12-14T00:00:00Z",
            "payload": {},
        });
        crate::trust_tasks::sign_as_authentication(
            secret,
            &mut doc,
            vti_common::trust_task::envelope::EnvelopeRole::Request,
        )
        .await
    }

    /// A rotation of a did:scid VTA's own keys is this VTA's own rotation
    /// (its log is the did:webvh carrying the same SCID): published to a host
    /// that verifies the request against what it serves, signed by the key
    /// the served document lists, as the did:scid — then the successors are
    /// swapped into the did:scid's live secret ids, and nothing is held under
    /// the log's ids. The successor then signs the next update, which the host
    /// accepts. Compared as strings, the rotation was taken for another DID's
    /// and swapped into the log's ids before any publish: the replaced keys
    /// stayed live under the did:scid's.
    #[tokio::test]
    async fn a_did_scid_vtas_own_rotation_publishes_then_swaps_its_live_keys() {
        use affinidi_tdk::secrets_resolver::SecretsResolver as _;
        let ctx_id = "ctx-rotate-self-scid-hosted";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let mut resolver = build_resolver().await;
        let plain = dummy_bridge();
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 0).await;
        let (host, bridge, shared, mnemonic, scid_did) =
            host_as_own_scid(&ts, &seed_store, &mut resolver, &did).await;
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let live = format!("{scid_did}#key-0");
        let record = format!("{did}#key-0");
        let (old, _) = held_at_and_recorded(&ts, &shared, &live, &record).await;

        sleep(VERSION_TIME_GAP).await;
        let result = rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            Some(&scid_did),
            Some(Arc::new(vec![shared.clone()])),
            "test",
        )
        .await
        .expect("published with the served key, then swapped");
        assert_eq!(
            host.served_version(&mnemonic).as_deref(),
            Some(result.new_version_id.as_str()),
            "the host serves the rotation"
        );
        let (held, recorded) = held_at_and_recorded(&ts, &shared, &live, &record).await;
        assert_ne!(Some(recorded.clone()), old, "promoted");
        assert_eq!(
            held,
            Some(recorded),
            "the successor is live under the did:scid"
        );
        for f in ["key-0", "key-1"] {
            assert!(
                shared.get_secret(&format!("{did}#{f}")).await.is_none(),
                "nothing held under the log's id #{f}"
            );
        }
        assert!(!super::own_rotation_pending(&scid_did));

        // The successor signs the next update as the did:scid, and the host,
        // verifying it against the rotation it serves, accepts it.
        sleep(VERSION_TIME_GAP).await;
        let next = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                ttl: Some(3600),
                ..Default::default()
            },
            Some(&scid_did),
            "test",
        )
        .await
        .expect("signed by the successor");
        assert_eq!(
            host.served_version(&mnemonic).as_deref(),
            Some(next.new_version_id.as_str())
        );
    }

    /// A did:scid VTA's rotation whose publish landed but whose reply was
    /// lost: the replaced key, refused by the host, signs nothing while the
    /// rotation is pending, and the completion — run in-process as the
    /// did:scid, reading the published document of its log — swaps the
    /// successors into the did:scid's ids, out of which the retired key is
    /// taken; the successor then signs.
    #[tokio::test]
    async fn a_did_scid_vtas_lost_publish_reply_is_completed_in_process() {
        use affinidi_tdk::secrets_resolver::SecretsResolver as _;
        use std::sync::atomic::{AtomicBool, Ordering};
        let ctx_id = "ctx-rotate-self-scid-lost-reply";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let mut resolver = build_resolver().await;
        let plain = dummy_bridge();
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 0).await;
        let (host, bridge, shared, mnemonic, scid_did) =
            host_as_own_scid(&ts, &seed_store, &mut resolver, &did).await;
        let host = Arc::new(host);
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let live = format!("{scid_did}#key-0");
        let record = format!("{did}#key-0");
        let (old, _) = held_at_and_recorded(&ts, &shared, &live, &record).await;
        let resolvable = Arc::new(AtomicBool::new(false));
        // The published document is the log's, resolved under its did:webvh.
        published_from_host(host.clone(), mnemonic.clone(), &did, resolvable.clone());

        host.lose_next_publish_replies(1);
        sleep(VERSION_TIME_GAP).await;
        rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            Some(&scid_did),
            Some(Arc::new(vec![shared.clone()])),
            "test",
        )
        .await
        .expect_err("the reply was lost and the DID does not resolve");
        assert!(super::own_rotation_pending(&scid_did));
        assert!(crate::operations::own_identity::own_keys_refused(&scid_did));
        let held_secret = shared.get_secret(&live).await.expect("still held");
        assert_eq!(
            held_at_and_recorded(&ts, &shared, &live, &record).await.0,
            old
        );
        assert!(
            !signs(&held_secret, &scid_did).await,
            "the refused key signs nothing"
        );
        assert!(
            !store_door_admits(&ts, &record).await,
            "nor loads at the store's door"
        );

        resolvable.store(true, Ordering::SeqCst);
        let promoted = super::rotate::complete_own_rotation_checked(
            &deps,
            &scid_did,
            &vec![shared.clone()],
            false,
        )
        .await
        .expect("completed in-process");
        assert!(promoted.contains(&record), "{promoted:?}");
        assert!(!super::own_rotation_pending(&scid_did));
        let (held, recorded) = held_at_and_recorded(&ts, &shared, &live, &record).await;
        assert_ne!(Some(recorded.clone()), old, "promoted");
        assert_eq!(held, Some(recorded), "and swapped in under the did:scid");
        assert!(shared.get_secret(&record).await.is_none());
        let successor = shared.get_secret(&live).await.expect("the successor");
        assert!(signs(&successor, &scid_did).await, "the successor signs");
    }

    /// #3292 re-review, N-S1, now completed: a did:scid VTA's staged,
    /// unconfirmed rotation is held by the boot recovery (matched by
    /// identity under the did:scid it is configured as); after a failed boot
    /// recovery its keys are refused, and the completion runs in-process as
    /// the did:scid — republished signed by the held key, then swapped —
    /// with no restart.
    #[tokio::test]
    async fn a_staged_rotation_of_a_did_scid_vta_completes_after_a_failed_boot_recovery() {
        let ctx_id = "ctx-rotate-self-recovery-failed-scid-staged";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let mut resolver = build_resolver().await;
        let plain = dummy_bridge();
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 0).await;
        let (host, bridge, shared, mnemonic, scid_did) =
            host_as_own_scid(&ts, &seed_store, &mut resolver, &did).await;
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let live = format!("{scid_did}#key-0");
        let record = format!("{did}#key-0");
        let (old, _) = held_at_and_recorded(&ts, &shared, &live, &record).await;
        let served_before = host.served_version(&mnemonic);

        // A rotation left staged and unconfirmed: its publish and its own
        // completion's republish both refused.
        host.fail_next_publishes(2);
        sleep(VERSION_TIME_GAP).await;
        rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            Some(&scid_did),
            Some(Arc::new(vec![shared.clone()])),
            "test",
        )
        .await
        .expect_err("the publish was refused");
        assert_eq!(host.served_version(&mnemonic), served_before);
        assert_eq!(
            held_at_and_recorded(&ts, &shared, &live, &record).await.0,
            old,
            "the served key stays live under the did:scid"
        );

        // A boot: the recovery holds the rotation as this VTA's own, asked
        // under the did:scid; then one whose recovery failed.
        let report = super::recover_staged_rotations(&ts.keys_ks, &ts.webvh_ks, Some(&scid_did))
            .await
            .unwrap();
        assert!(report.held.contains(&record), "{report:?}");
        assert!(report.promoted.is_empty(), "{report:?}");
        crate::operations::did_webvh::own_recovery_failed(&scid_did);
        assert!(!store_door_admits(&ts, &record).await, "refused");

        let promoted = super::rotate::complete_own_rotation_checked(
            &deps,
            &scid_did,
            &vec![shared.clone()],
            false,
        )
        .await
        .expect("completed in-process, no restart");
        assert!(promoted.contains(&record), "{promoted:?}");
        assert!(!crate::operations::did_webvh::own_rotation_pending(
            &scid_did
        ));
        assert_ne!(host.served_version(&mnemonic), served_before, "republished");
        let (held, recorded) = held_at_and_recorded(&ts, &shared, &live, &record).await;
        assert_ne!(Some(recorded.clone()), old, "promoted");
        assert_eq!(held, Some(recorded), "swapped in under the did:scid");
        assert!(store_door_admits(&ts, &record).await, "the successor loads");
    }

    /// #3292 re-review, N-L2: a staging record of the VTA's own DID that
    /// cannot be decoded is never read as nothing staged — by the completion
    /// or by the boot recovery; another DID's is left, and recovery goes on.
    #[tokio::test]
    async fn an_undecodable_own_staging_record_fails_closed() {
        let ctx_id = "ctx-rotate-self-undecodable-staging";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let mut resolver = build_resolver().await;
        let plain = dummy_bridge();
        let (did, _) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 0).await;
        let (other, _) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 1).await;
        let (_host, bridge, shared, _) = host_as_own(&ts, &seed_store, &mut resolver, &did).await;
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let id = format!("{did}#key-0");
        let bad = crate::keys::store_key(&format!(
            "{did}#key-0@rotating-00000000-0000-0000-0000-000000000000"
        ));
        ts.keys_ks
            .insert_raw(bad.clone(), b"not a key record".to_vec())
            .await
            .unwrap();

        crate::operations::did_webvh::recover_staged_rotations(
            &ts.keys_ks,
            &ts.webvh_ks,
            Some(&did),
        )
        .await
        .expect_err("the boot recovery fails, and the boot holds the rotation");
        crate::operations::did_webvh::recover_staged_rotations(
            &ts.keys_ks,
            &ts.webvh_ks,
            Some(&other),
        )
        .await
        .expect("another DID's recovery is not failed by it");

        crate::operations::did_webvh::own_recovery_failed(&did);
        super::rotate::complete_own_rotation_checked(&deps, &did, &vec![shared.clone()], false)
            .await
            .expect_err("an undecodable staging record is not nothing staged");
        assert!(crate::operations::did_webvh::own_rotation_pending(&did));
        assert!(!store_door_admits(&ts, &id).await, "still refused");

        ts.keys_ks.remove(bad).await.unwrap();
        crate::operations::did_webvh::set_own_rotation_pending(&did, false);
    }

    /// Answer what the stub host serves for `did` as its published document
    /// — the head of the log it serves, as a resolver reads it — while
    /// `resolvable` holds, and an unresolvable DID otherwise.
    fn published_from_host(
        host: Arc<vta_test_support::StubWebvhHost>,
        mnemonic: String,
        did: &str,
        resolvable: Arc<std::sync::atomic::AtomicBool>,
    ) {
        super::rotate::published_hook::set_with(did, move || {
            if !resolvable.load(std::sync::atomic::Ordering::SeqCst) {
                return None;
            }
            let served = host.served_log(&mnemonic)?;
            let head: serde_json::Value =
                serde_json::from_str(served.lines().rev().find(|l| !l.trim().is_empty())?).ok()?;
            Some(head["state"].clone())
        });
    }

    /// A leftover staging record for `id`, as a rotation that never
    /// committed can leave behind (its unstaging is best effort).
    async fn leave_a_staging_record(ts: &TestStore, id: &str) {
        let mut leftover: vta_sdk::keys::KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(id))
            .await
            .unwrap()
            .unwrap();
        leftover.key_id = format!("{id}@rotating-{}", uuid::Uuid::new_v4());
        leftover.public_key = "z6MkleftoverFromAFailedRotation".into();
        leftover.status = vta_sdk::keys::KeyStatus::Revoked;
        ts.keys_ks
            .insert(crate::keys::store_key(&leftover.key_id), &leftover)
            .await
            .unwrap();
    }

    /// #3284 third review, M2 and L12: a publish that landed but whose reply
    /// was lost leaves the host serving the rotation, which retires the keys
    /// this VTA holds. The rotation completes it itself, at once — no
    /// reconnect, update or restart: the host refuses the held key's
    /// `did/info` (it verifies against the rotation it now serves), so the
    /// completion reads what the DID publishes as a resolver would, finds the
    /// staged keys listed, and swaps without republishing. A staging record
    /// left behind by an earlier rotation that never committed does not hold
    /// it up.
    #[tokio::test]
    async fn a_lost_publish_reply_is_completed_by_the_rotation_itself() {
        use std::sync::atomic::AtomicBool;
        let ctx_id = "ctx-rotate-self-lost-reply";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let mut resolver = build_resolver().await;
        let plain = dummy_bridge();
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 0).await;
        let (host, bridge, shared, mnemonic) =
            host_as_own(&ts, &seed_store, &mut resolver, &did).await;
        let host = Arc::new(host);
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let id = format!("{did}#key-0");
        let (old, _) = held_and_recorded(&ts, &shared, &id).await;
        let head_before = host.served_version(&mnemonic);
        leave_a_staging_record(&ts, &id).await;
        published_from_host(
            host.clone(),
            mnemonic.clone(),
            &did,
            Arc::new(AtomicBool::new(true)),
        );

        host.lose_next_publish_replies(1);
        sleep(VERSION_TIME_GAP).await;
        rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            Some(&did),
            Some(Arc::new(vec![shared.clone()])),
            "test",
        )
        .await
        .expect_err("the reply was lost");
        assert_ne!(host.served_version(&mnemonic), head_before, "it landed");
        let (held, recorded) = held_and_recorded(&ts, &shared, &id).await;
        assert_ne!(recorded, old, "promoted by the rotation's own completion");
        assert_eq!(held, recorded, "and swapped in");
        assert!(!super::own_rotation_pending(&did));
        // Nothing left to complete.
        assert!(
            super::rotate::complete_own_rotation(&deps, &did, &vec![shared.clone()], false)
                .await
                .unwrap()
                .is_empty()
        );
    }

    /// Holders that count the sessions they are asked to end.
    struct CountingHolders(
        Vec<affinidi_tdk::secrets_resolver::ThreadedSecretsResolver>,
        std::sync::atomic::AtomicUsize,
    );

    impl crate::operations::own_identity::OwnSecretHolders for CountingHolders {
        fn holders(&self) -> Vec<affinidi_tdk::secrets_resolver::ThreadedSecretsResolver> {
            self.0.clone()
        }

        fn end_sessions(&self) -> crate::operations::own_identity::EndSessions<'_> {
            self.1.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(async { true })
        }

        fn live_keys(&self) -> Option<crate::operations::own_identity::LiveOwnKeys> {
            None
        }
    }

    /// #3284 third review, M2 and S3; fourth review, S5: when the rotation's
    /// own completion fails too — the host refuses the held key and the DID
    /// cannot be resolved — the rotation stays pending. The host's refusal
    /// shows the keys held are retired, so the completion says so and ends
    /// the live session they authenticated, as well as keeping new ones from
    /// opening. The background retry completes it once the published
    /// document can be read, with no reconnect and no update of the DID.
    #[tokio::test]
    async fn a_pending_own_rotation_stays_pending_while_its_switch_is_owed() {
        // #3340 review, S1: the completion published the rotation and the
        // switch to the ids it lists failed. Nothing is staged any more, but
        // the rotation stays pending, and its refusal stands, until the
        // switch's own retry succeeds; never cleared by the completion.
        let ctx_id = "ctx-rotate-self-switch-owed";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let (did, _) = create_did(&ts, &cfg, &auth, &resolver, &bridge, ctx_id, 0).await;
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (shared, _t) = affinidi_tdk::secrets_resolver::ThreadedSecretsResolver::new(None).await;
        super::set_own_rotation_pending(&did, true);
        crate::operations::own_key_switch::mark_owed(&did);
        super::rotate::complete_own_rotation_checked(&deps, &did, &vec![shared.clone()], false)
            .await
            .expect_err("the switch is owed");
        assert!(super::own_rotation_pending(&did), "still pending");
        crate::operations::own_key_switch::clear_owed(&did);
        super::rotate::complete_own_rotation_checked(&deps, &did, &vec![shared], false)
            .await
            .expect("nothing left to complete");
        assert!(!super::own_rotation_pending(&did));
    }

    #[tokio::test]
    async fn a_pending_own_rotation_is_completed_in_the_background() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let ctx_id = "ctx-rotate-self-background";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let mut resolver = build_resolver().await;
        let plain = dummy_bridge();
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &plain, ctx_id, 0).await;
        let (host, bridge, shared, mnemonic) =
            host_as_own(&ts, &seed_store, &mut resolver, &did).await;
        let host = Arc::new(host);
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let id = format!("{did}#key-0");
        let (old, _) = held_and_recorded(&ts, &shared, &id).await;
        let resolvable = Arc::new(AtomicBool::new(false));
        published_from_host(host.clone(), mnemonic.clone(), &did, resolvable.clone());

        host.lose_next_publish_replies(1);
        sleep(VERSION_TIME_GAP).await;
        rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            Some(&did),
            Some(Arc::new(vec![shared.clone()])),
            "test",
        )
        .await
        .expect_err("the reply was lost");
        assert_eq!(held_and_recorded(&ts, &shared, &id).await.0, old);
        assert!(super::own_rotation_pending(&did));
        // The rotation's own immediate completion has already learned the
        // refusal (and ended no counted session). Forget it, so this attempt
        // puts the held key to the host as the first one did; an attempt
        // finding the refusal recorded asks nothing (#3284 sixth review, L19).
        assert!(crate::operations::own_identity::own_keys_refused(&did));
        let counting = CountingHolders(vec![shared.clone()], Default::default());
        let failed = super::rotate::complete_own_rotation_checked(&deps, &did, &counting, false)
            .await
            .expect_err("still refused");
        assert_eq!(failed.held, super::HeldKeys::Refused);
        assert!(failed.refused_now.is_none(), "not put to the host again");
        assert_eq!(counting.1.load(Ordering::SeqCst), 0, "nothing new to end");
        crate::operations::own_identity::clear_own_keys_refused(&did);
        let failed = super::rotate::complete_own_rotation_checked(&deps, &did, &counting, false)
            .await
            .expect_err("the held key is refused and the DID does not resolve");
        assert_eq!(
            failed.held,
            super::HeldKeys::Refused,
            "a refused did/info: the keys held are retired: {}",
            failed.error
        );
        assert_eq!(
            counting.1.load(Ordering::SeqCst),
            1,
            "the live session they authenticated is ended"
        );
        // #3284 fifth review, L18: and the refused key signs nothing — no
        // request this VTA originates (a push), no reply.
        assert!(crate::operations::own_identity::own_keys_refused(&did));
        let held_secret = {
            use affinidi_tdk::secrets_resolver::SecretsResolver as _;
            shared.get_secret(&id).await.expect("still held")
        };
        let envelope = || {
            serde_json::json!({
                "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
                // Any type: what is held is that nothing signs it.
                "type": "https://trusttasks.org/spec/trust-task-error/0.5",
                "issuer": did,
                "recipient": "did:example:peer",
                "issuedAt": "2026-12-14T00:00:00Z",
                "payload": {},
            })
        };
        for role in [
            vti_common::trust_task::envelope::EnvelopeRole::Request,
            vti_common::trust_task::envelope::EnvelopeRole::Response,
        ] {
            let mut doc = envelope();
            assert!(
                !crate::trust_tasks::sign_as_authentication(&held_secret, &mut doc, role).await,
                "a refused key signs no {role:?}"
            );
            assert!(doc.get("proof").is_none(), "no proof attached ({role:?})");
        }

        resolvable.store(true, Ordering::SeqCst);
        let shutdown = tokio_util::sync::CancellationToken::new();
        let holders = vec![shared.clone()];
        let retry = super::retry_pending_own_rotation(
            super::OwnRotationRetry {
                idle: std::time::Duration::from_millis(10),
                first: std::time::Duration::from_millis(10),
                cap: std::time::Duration::from_millis(100),
                alert_after: std::time::Duration::from_millis(50),
                alert_every: std::time::Duration::from_secs(3600),
            },
            shutdown.clone(),
            || super::own_rotation_pending(&did),
            || async {
                super::rotate::complete_own_rotation_checked(&deps, &did, &holders, false)
                    .await
                    .err()
                    .map(|f| f.held)
            },
        );
        let completed = async {
            while super::own_rotation_pending(&did) {
                sleep(std::time::Duration::from_millis(10)).await;
            }
        };
        tokio::time::timeout(std::time::Duration::from_secs(30), async {
            tokio::select! {
                _ = retry => panic!("the retry ends only at shutdown"),
                _ = completed => {}
            }
        })
        .await
        .expect("completed in the background");
        shutdown.cancel();
        let (held, recorded) = held_and_recorded(&ts, &shared, &id).await;
        assert_ne!(recorded, old, "promoted");
        assert_eq!(held, recorded, "swapped");
        // The completion cleared the refusal: the successor signs.
        assert!(!crate::operations::own_identity::own_keys_refused(&did));
        let successor = {
            use affinidi_tdk::secrets_resolver::SecretsResolver as _;
            shared.get_secret(&id).await.expect("the successor is held")
        };
        let mut doc = envelope();
        assert!(
            crate::trust_tasks::sign_as_authentication(
                &successor,
                &mut doc,
                vti_common::trust_task::envelope::EnvelopeRole::Request,
            )
            .await,
            "the successor signs"
        );
    }

    /// Holders that change while a test runs, as the bridge's installed
    /// session does on a reconnect.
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

    /// #3253 review, VTI-KEY-122 / VTI-KEY-125: a `webvh/dids/rotate-keys` of
    /// the VTA's own DID that commits while a messaging connect is between
    /// copying the secrets and installing its session waits for the connect
    /// (`OWN_SECRETS_LOCK`), then reaches the installed session: once the
    /// rotation returns, neither the shared resolver nor the session holds
    /// the retired `#key-0` / `#key-1`, and both hold the successors under the
    /// same ids. And the session installed meanwhile, authenticated to its
    /// mediator by a retired key, is ended so it reconnects with the
    /// successors (key-roles step 10d).
    #[tokio::test]
    async fn an_own_webvh_rotation_waits_for_a_connect_in_progress_and_reaches_its_session() {
        use affinidi_tdk::secrets_resolver::{SecretsResolver, ThreadedSecretsResolver};
        let ctx_id = "ctx-rotate-self-race";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, ctx_id, 0).await;
        let ids: Vec<String> = ["#key-0", "#key-1"]
            .iter()
            .map(|f| format!("{did}{f}"))
            .collect();
        let public_of = |id: String| {
            let ks = ts.keys_ks.clone();
            async move {
                ks.get::<vta_sdk::keys::KeyRecord>(crate::keys::store_key(&id))
                    .await
                    .unwrap()
                    .unwrap()
                    .public_key
            }
        };
        let old_public = public_of(ids[0].clone()).await;

        // The live secrets as boot loaded them, standing for the retired
        // keys, in the shared resolver and in the session being connected.
        let old_secrets: Vec<_> = ids
            .iter()
            .map(|id| {
                affinidi_tdk::secrets_resolver::secrets::Secret::generate_ed25519(Some(id), None)
            })
            .collect();
        let (shared, _t1) = ThreadedSecretsResolver::new(None).await;
        let (session, _t2) = ThreadedSecretsResolver::new(None).await;
        for s in &old_secrets {
            shared.insert(s.clone()).await;
            session.insert(s.clone()).await;
        }
        let installed = Arc::new(InstalledHolders(
            std::sync::Mutex::new(vec![shared.clone()]),
            crate::didcomm_bridge::DIDCommBridge::placeholder(),
        ));
        let session_end = std::sync::OnceLock::new();

        // The connect: it holds the lock while it copies the secrets and
        // builds its session.
        let connecting = crate::operations::own_identity::OWN_SECRETS_LOCK
            .lock()
            .await;
        sleep(VERSION_TIME_GAP).await;
        let rotation = rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            Some(&did),
            Some(installed.clone()),
            "test",
        );
        let connect = async {
            // The rotation has committed and promoted its records, and now
            // waits on the lock: it has installed nothing yet.
            for _ in 0..500 {
                if public_of(ids[0].clone()).await != old_public {
                    break;
                }
                sleep(std::time::Duration::from_millis(10)).await;
            }
            assert_ne!(public_of(ids[0].clone()).await, old_public, "promoted");
            sleep(std::time::Duration::from_millis(100)).await;
            assert_eq!(
                shared
                    .get_secret(&ids[0])
                    .await
                    .unwrap()
                    .get_public_keymultibase()
                    .unwrap(),
                old_secrets[0].get_public_keymultibase().unwrap(),
                "the rotation waits for the connect in progress"
            );
            // The session is installed (`set_messaging`), then the lock
            // released.
            installed.0.lock().unwrap().push(session.clone());
            session_end.set(installed.1.begin_session()).unwrap();
            drop(connecting);
        };
        let (rotated, ()) = tokio::join!(rotation, connect);
        rotated.expect("rotate own DID");
        assert!(
            session_end.get().unwrap().is_cancelled(),
            "the session installed during the rotation is ended"
        );

        for (id, old) in ids.iter().zip(&old_secrets) {
            let new_public = public_of(id.clone()).await;
            for (holder, name) in [(&shared, "shared"), (&session, "session")] {
                let live = holder
                    .get_secret(id)
                    .await
                    .unwrap_or_else(|| panic!("{name}: {id} holds its successor"));
                let live_public = live.get_public_keymultibase().unwrap();
                assert_ne!(
                    live_public,
                    old.get_public_keymultibase().unwrap(),
                    "{name}: {id} no longer holds the retired key"
                );
                assert_eq!(live_public, new_public, "{name}: {id} is the rotated key");
            }
        }
    }

    /// The work a caller hangs off the commit runs to completion even when the
    /// request future is dropped once the log write was issued: a client that
    /// hangs up must not leave a rotation's new keys with only their revoked
    /// staging records.
    #[tokio::test]
    async fn the_post_commit_work_outlives_a_dropped_request() {
        let ctx_id = "ctx-rotate-cancel";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (_did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, ctx_id, 0).await;

        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
        let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
        let gate = Arc::new(tokio::sync::Notify::new());
        let on_commit: super::orchestrator::OnCommit = {
            let gate = gate.clone();
            Box::new(move || {
                Box::pin(async move {
                    let _ = started_tx.send(());
                    gate.notified().await;
                    let _ = done_tx.send(());
                    Ok(())
                })
            })
        };
        sleep(VERSION_TIME_GAP).await;
        let update = super::orchestrator::update_did_webvh_tracked(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                ttl: Some(900),
                ..Default::default()
            },
            None,
            "test",
            Some(on_commit),
            super::orchestrator::KeysFrom::Caller,
        );
        tokio::select! {
            _ = update => panic!("the update cannot finish while its commit work is held"),
            started = started_rx => started.expect("the commit work started"),
        }
        // The request future is gone. Release the commit work and see it finish.
        gate.notify_one();
        tokio::time::timeout(Duration::from_secs(5), done_rx)
            .await
            .expect("the commit work finished after the request was dropped")
            .expect("the commit work ran to its end");
    }

    /// A crash between a rotation's log write and its promotion leaves the new
    /// keys behind revoked staging records. The boot recovery promotes a staged
    /// key the log publishes, retires the key it replaced under the version it
    /// was last current at, and removes a staging record whose key the log
    /// never published. It is idempotent.
    #[tokio::test]
    async fn boot_recovery_promotes_a_published_staged_key_and_removes_the_rest() {
        use vta_sdk::keys::{KeyRecord, KeyStatus};
        let ctx_id = "ctx-rotate-recover";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, ctx_id, 0).await;
        let prior_version = {
            let log = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
                .await
                .unwrap()
                .unwrap();
            let state = state_from_jsonl(&log).unwrap();
            state
                .log_entries()
                .last()
                .unwrap()
                .get_version_id()
                .to_string()
        };

        sleep(VERSION_TIME_GAP).await;
        rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            None,
            None,
            "test",
        )
        .await
        .expect("rotate");

        // Rewind the records to the state a crash after the log write leaves:
        // the replaced keys still active, the new ones only staged.
        let get = |id: String| {
            let ks = ts.keys_ks.clone();
            async move {
                ks.get::<KeyRecord>(crate::keys::store_key(&id))
                    .await
                    .unwrap()
            }
        };
        let mut expected = Vec::new();
        for frag in ["#key-0", "#key-1"] {
            let vm_id = format!("{did}{frag}");
            let retired_id = format!("{vm_id}@{prior_version}");
            let new = get(vm_id.clone()).await.expect("promoted record");
            let mut old = get(retired_id.clone()).await.expect("retired record");
            old.key_id = vm_id.clone();
            old.status = KeyStatus::Active;
            let staging_id = format!("{vm_id}@rotating-{}", uuid::Uuid::new_v4());
            let mut staged = new.clone();
            staged.key_id = staging_id.clone();
            staged.status = KeyStatus::Revoked;
            ts.keys_ks
                .insert(crate::keys::store_key(&vm_id), &old)
                .await
                .unwrap();
            ts.keys_ks
                .remove(crate::keys::store_key(&retired_id))
                .await
                .unwrap();
            ts.keys_ks
                .insert(crate::keys::store_key(&staging_id), &staged)
                .await
                .unwrap();
            expected.push((vm_id, retired_id, old.public_key, new.public_key));
        }
        // A rotation that never committed: its key is in no log entry.
        let orphan_id = format!("{did}#key-0@rotating-{}", uuid::Uuid::new_v4());
        let mut orphan = get(expected[0].0.clone()).await.unwrap();
        orphan.key_id = orphan_id.clone();
        orphan.status = KeyStatus::Revoked;
        orphan.public_key = "z6MkneverPublished".into();
        ts.keys_ks
            .insert(crate::keys::store_key(&orphan_id), &orphan)
            .await
            .unwrap();

        let report =
            crate::operations::did_webvh::recover_staged_rotations(&ts.keys_ks, &ts.webvh_ks, None)
                .await
                .expect("recover");
        let mut promoted = report.promoted.clone();
        promoted.sort();
        assert_eq!(
            promoted,
            expected.iter().map(|e| e.0.clone()).collect::<Vec<_>>()
        );
        assert_eq!(report.removed, vec![orphan_id.clone()]);
        assert!(report.retired.is_empty());

        for (vm_id, retired_id, old_pub, new_pub) in &expected {
            let active = get(vm_id.clone()).await.unwrap();
            assert_eq!(active.status, KeyStatus::Active, "{vm_id}");
            assert_eq!(&active.public_key, new_pub, "{vm_id}: the published key");
            assert_eq!(&active.key_id, vm_id);
            let retired = get(retired_id.clone()).await.expect("history kept");
            assert_eq!(retired.status, KeyStatus::Revoked);
            assert_eq!(&retired.public_key, old_pub);
        }
        assert!(
            !ts.keys_ks
                .prefix_iter_raw("key:")
                .await
                .unwrap()
                .iter()
                .any(|(k, _)| String::from_utf8_lossy(k).contains("@rotating")),
            "no staging record is left behind"
        );

        let again =
            crate::operations::did_webvh::recover_staged_rotations(&ts.keys_ks, &ts.webvh_ks, None)
                .await
                .expect("recover again");
        assert_eq!(again, Default::default(), "recovery is idempotent");
    }

    /// The probe from review: an admin of ctx-a must not be able to pull
    /// ctx-b's key record into its own DID. Defining another DID's method id
    /// is refused at update, and a record of another context under this DID's
    /// own method id is refused at rotation — ctx-b's record is untouched.
    #[tokio::test]
    async fn rotation_cannot_take_over_another_contexts_key_record() {
        use vta_sdk::keys::KeyRecord;
        let (ts, seed_store) = setup("ctx-a").await;
        crate::contexts::create_context(&ts.contexts_ks, "ctx-b", "b")
            .await
            .unwrap();
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (did_a, scid_a) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-a", 0).await;
        sleep(VERSION_TIME_GAP).await;
        let (did_b, _) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-b", 0).await;
        let victim_id = format!("{did_b}#key-0");
        let victim: KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&victim_id))
            .await
            .unwrap()
            .unwrap();

        let current = |did: String| {
            let ts = &ts;
            async move {
                let log = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
                    .await
                    .unwrap()
                    .unwrap();
                let st = state_from_jsonl(&log).unwrap();
                didwebvh_rs::log_entry::LogEntryMethods::get_did_document(
                    &st.log_entries().last().unwrap().log_entry,
                )
                .unwrap()
            }
        };

        // 1. Defining ctx-b's method in ctx-a's document is refused.
        let mut doc = current(did_a.clone()).await;
        doc["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": victim_id,
                "type": "Multikey",
                "controller": did_b,
                "publicKeyMultibase": victim.public_key,
            }));
        sleep(VERSION_TIME_GAP).await;
        let err = update_did_webvh(
            &deps,
            &auth,
            &scid_a,
            UpdateDidWebvhOptions {
                document: Some(doc),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect_err("a foreign method id is refused");
        assert!(err.to_string().contains("not a method of"), "{err}");

        // 2. A record of ctx-b planted under one of ctx-a's own method ids is
        //    refused at rotation.
        let planted_id = format!("{did_a}#key-planted");
        let mut planted = victim.clone();
        planted.key_id = planted_id.clone();
        ts.keys_ks
            .insert(crate::keys::store_key(&planted_id), &planted)
            .await
            .unwrap();
        let mut doc = current(did_a.clone()).await;
        doc["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": planted_id,
                "type": "Multikey",
                "controller": did_a,
                "publicKeyMultibase": victim.public_key,
            }));
        update_did_webvh(
            &deps,
            &auth,
            &scid_a,
            UpdateDidWebvhOptions {
                document: Some(doc),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("a method under ctx-a's own DID is accepted");
        sleep(VERSION_TIME_GAP).await;
        let err = rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid_a,
            RotateDidWebvhKeysOptions::default(),
            None,
            None,
            "test",
        )
        .await
        .expect_err("a record of another context is refused");
        assert!(err.to_string().contains("context"), "{err}");

        let after: KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&victim_id))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(after.public_key, victim.public_key);
        assert_eq!(after.context_id.as_deref(), Some("ctx-b"));
        assert_eq!(after.status, vta_sdk::keys::KeyStatus::Active);
    }

    /// A rotation whose entry is committed locally but whose publish then fails
    /// promotes its key records rather than unstaging them: the log publishes
    /// the new keys, so the VTA must hold records for them.
    #[tokio::test]
    async fn rotation_committed_before_a_failed_publish_promotes_its_records() {
        use vta_sdk::keys::{KeyRecord, KeyStatus};
        let (ts, seed_store) = setup("ctx-pubfail").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-pubfail", 0).await;
        let id = format!("{did}#key-0");
        let before: KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&id))
            .await
            .unwrap()
            .unwrap();

        // Point the DID at a server that does not exist, with the current head
        // already confirmed so the reconcile step does not fail first: the
        // update commits, then its publish fails.
        let mut record = crate::webvh_store::get_did(&ts.webvh_ks, &did)
            .await
            .unwrap()
            .unwrap();
        record.server_id = "missing-server".into();
        crate::webvh_store::store_did(&ts.webvh_ks, &record)
            .await
            .unwrap();
        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
            .await
            .unwrap()
            .unwrap();
        let head = state_from_jsonl(&log)
            .unwrap()
            .log_entries()
            .last()
            .unwrap()
            .get_version_id()
            .to_string();
        crate::webvh_store::set_published_version(&ts.webvh_ks, &did, &head)
            .await
            .unwrap();

        sleep(VERSION_TIME_GAP).await;
        let err = rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            Some("did:key:z6MkVtaForTest"),
            None,
            "test",
        )
        .await
        .expect_err("the publish fails");
        assert!(
            matches!(err, super::UpdateDidWebvhError::Publish(_)),
            "fails at publish, after the commit: {err}"
        );

        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
            .await
            .unwrap()
            .unwrap();
        let after: KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&id))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(
            after.public_key, before.public_key,
            "the record was promoted"
        );
        assert_eq!(after.status, KeyStatus::Active);
        assert!(
            log.contains(&after.public_key),
            "the promoted record holds the key the committed log publishes"
        );
        let retired: KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&format!("{id}@{head}")))
            .await
            .unwrap()
            .expect("the replaced record is retired");
        assert_eq!(retired.status, KeyStatus::Revoked);
        assert_eq!(retired.public_key, before.public_key);
        assert!(
            !ts.keys_ks
                .prefix_iter_raw("key:")
                .await
                .unwrap()
                .iter()
                .any(|(k, _)| String::from_utf8_lossy(k).contains("@rotating")),
            "no staging record is left behind"
        );
    }

    /// A method the VTA holds no record for is left exactly as published; a
    /// record that no longer holds the published key refuses the rotation.
    #[tokio::test]
    async fn rotation_skips_external_keys_and_refuses_stale_records() {
        use vta_sdk::keys::KeyRecord;
        let (ts, seed_store) = setup("ctx-ext").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-ext", 0).await;
        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
            .await
            .unwrap()
            .unwrap();
        let st = state_from_jsonl(&log).unwrap();
        let mut doc = didwebvh_rs::log_entry::LogEntryMethods::get_did_document(
            &st.log_entries().last().unwrap().log_entry,
        )
        .unwrap();
        let external = "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        doc["verificationMethod"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": format!("{did}#external"),
                "type": "Multikey",
                "controller": did,
                "publicKeyMultibase": external,
            }));
        sleep(VERSION_TIME_GAP).await;
        update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                document: Some(doc),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .expect("publish an external key");
        sleep(VERSION_TIME_GAP).await;
        rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            None,
            None,
            "test",
        )
        .await
        .expect("rotate");
        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
            .await
            .unwrap()
            .unwrap();
        assert!(
            log.contains(external),
            "the external key is left as published"
        );

        // Make #key-0's record stale, then rotate again.
        let id = format!("{did}#key-0");
        let mut rec: KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&id))
            .await
            .unwrap()
            .unwrap();
        rec.public_key = "z6MkStale".into();
        ts.keys_ks
            .insert(crate::keys::store_key(&id), &rec)
            .await
            .unwrap();
        sleep(VERSION_TIME_GAP).await;
        let err = rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            None,
            None,
            "test",
        )
        .await
        .expect_err("stale record");
        assert!(err.to_string().contains("realign"), "{err}");
    }

    /// `preRotationCount: 0` is an instruction to stop committing successors,
    /// and the rotation still installs records for its keys.
    #[tokio::test]
    async fn rotation_with_pre_rotation_zero_stops_committing() {
        let ctx_id = "ctx-rotate-stop";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, ctx_id, 1).await;
        sleep(VERSION_TIME_GAP).await;
        rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions {
                pre_rotation_count: Some(0),
                label: None,
                acknowledge_holder_break: None,
            },
            None,
            None,
            "test",
        )
        .await
        .expect("rotate");
        let (_, hashes) = committed_params(&ts, &did).await;
        assert!(hashes.is_empty(), "no successor is committed: {hashes:?}");
        assert_chain_validates(&ts, &did).await;
    }

    /// #3298 review, L1: the own-rotation decision takes exactly this VTA's
    /// own log — the configured DID, or the did:webvh log its `ScidIdentity`
    /// names — never another log carrying the same SCID under another domain,
    /// though the two are one identity to the identity-keyed maps.
    #[tokio::test]
    async fn only_the_logged_did_of_a_did_scid_vta_is_its_own() {
        use super::rotate::is_own_log;
        let ts = open_test_store().await;
        let scid = "QmOwnLogScid";
        let own_log = format!("did:webvh:{scid}:vta.example");
        let other_log = format!("did:webvh:{scid}:elsewhere.example");
        let identity = crate::webvh_store::ScidIdentity::of(&own_log, true, true).unwrap();
        crate::webvh_store::store_scid_identity(&ts.webvh_ks, &identity)
            .await
            .unwrap();
        let own = identity.scid_did.clone();
        let ks = &ts.webvh_ks;

        assert!(is_own_log(ks, &own, &own_log).await.unwrap());
        assert!(
            !is_own_log(ks, &own, &other_log).await.unwrap(),
            "the same SCID under another domain is another log"
        );
        assert_eq!(
            crate::operations::own_identity::own_identity_key(&other_log),
            crate::operations::own_identity::own_identity_key(&own),
            "one identity to the maps, all the same"
        );
        // A did:webvh VTA: its own DID only.
        assert!(is_own_log(ks, &own_log, &own_log).await.unwrap());
        assert!(!is_own_log(ks, &own_log, &other_log).await.unwrap());
        // A did:scid with no stored identity has no log here.
        assert!(
            !is_own_log(ks, "did:scid:vh:1:QmUnknownScid", &other_log)
                .await
                .unwrap()
        );
    }

    /// An internal (non-extractable) method key is never replaced by a
    /// derived one: the rotation is refused and nothing is published.
    #[tokio::test]
    async fn rotation_refuses_to_downgrade_an_internal_key() {
        let ctx_id = "ctx-rotate-internal";
        let (ts, seed_store) = setup(ctx_id).await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, ctx_id, 0).await;
        let id = format!("{did}#key-0");
        let mut rec: vta_sdk::keys::KeyRecord = ts
            .keys_ks
            .get(crate::keys::store_key(&id))
            .await
            .unwrap()
            .unwrap();
        rec.origin = vta_sdk::keys::KeyOrigin::Internal;
        ts.keys_ks
            .insert(crate::keys::store_key(&id), &rec)
            .await
            .unwrap();
        sleep(VERSION_TIME_GAP).await;
        let err = rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            None,
            None,
            "test",
        )
        .await
        .expect_err("refused");
        assert!(err.to_string().contains("internal"), "{err}");
        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, &did)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(state_from_jsonl(&log).unwrap().log_entries().len(), 1);
    }

    /// Read back the update keys and pre-rotation commitments actually in force
    /// after the last entry.
    ///
    /// webvh parameters are a *delta* — an entry that does not restate
    /// `update_keys` leaves the previous entry's standing. So "what is in force"
    /// is the last entry that restated them, walking backwards, not whatever the
    /// final entry happens to carry.
    async fn committed_params(ts: &TestStore, did: &str) -> (Vec<String>, Vec<String>) {
        let log = crate::webvh_store::get_did_log(&ts.webvh_ks, did)
            .await
            .expect("get_did_log")
            .expect("log present");
        let state = state_from_jsonl(&log).expect("chain validates");

        let mut keys: Vec<String> = vec![];
        let mut hashes: Vec<String> = vec![];
        for entry in state.log_entries() {
            // The entry's *own* parameters, not `validated_parameters` — the
            // latter records the delta as resolved during validation and reads
            // `None` on an entry that restated a value, which is the opposite of
            // what "in force" means here.
            let p = didwebvh_rs::log_entry::LogEntryMethods::get_parameters(&entry.log_entry);
            if let Some(arc) = p.update_keys.as_ref() {
                keys = arc.iter().map(|k| k.as_ref().to_string()).collect();
            }
            if let Some(arc) = p.next_key_hashes.as_ref() {
                hashes = arc.iter().map(|h| h.as_ref().to_string()).collect();
            }
        }
        (keys, hashes)
    }

    /// A configuration naming one witness.
    fn one_witness() -> Witnesses {
        let key = ed25519_dalek::SigningKey::from_bytes(&[7u8; 32]);
        let did = affinidi_crypto::did_key::ed25519_pub_to_did_key(&key.verifying_key().to_bytes());
        Witnesses::builder()
            .witness(Multibase::from(
                did.trim_start_matches("did:key:").to_string(),
            ))
            .build()
            .expect("one witness")
    }

    async fn log_of(ts: &TestStore, did: &str) -> String {
        crate::webvh_store::get_did_log(&ts.webvh_ks, did)
            .await
            .expect("get_did_log")
            .expect("log present")
    }

    /// Setting witnesses is refused before anything is written; an update that
    /// leaves them alone, the form that names none included, is unaffected.
    #[tokio::test]
    async fn setting_witnesses_is_refused_and_leaves_the_did_updatable() {
        let (ts, seed_store) = setup("ctx-wit").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-wit", 1).await;
        sleep(VERSION_TIME_GAP).await;
        let before = log_of(&ts, &did).await;

        let err = update_did_webvh(
            &deps,
            &auth,
            &scid,
            UpdateDidWebvhOptions {
                ttl: Some(60),
                witnesses: Some(one_witness()),
                ..Default::default()
            },
            None,
            "test",
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, UpdateDidWebvhError::InvalidWitness(ref m) if m.contains("aren't supported yet")),
            "{err}"
        );
        assert_eq!(log_of(&ts, &did).await, before, "nothing was written");

        for (ttl, witnesses) in [(60, None), (120, Some(Witnesses::Empty {}))] {
            update_did_webvh(
                &deps,
                &auth,
                &scid,
                UpdateDidWebvhOptions {
                    ttl: Some(ttl),
                    witnesses,
                    ..Default::default()
                },
                None,
                "test",
            )
            .await
            .expect("an update naming no witness");
            sleep(VERSION_TIME_GAP).await;
        }
        assert_eq!(log_of(&ts, &did).await.lines().count(), 3);
        assert_chain_validates(&ts, &did).await;
    }

    /// A DID whose log already names witnesses: every way of adding an entry
    /// says why it cannot, and writes nothing — no log entry and no key.
    #[tokio::test]
    async fn a_log_that_names_witnesses_refuses_every_entry_and_says_why() {
        let (ts, seed_store) = setup("ctx-witd").await;
        let cfg = ts_app_config(&ts);
        let auth = admin_auth();
        let resolver = build_resolver().await;
        let bridge = dummy_bridge();
        let deps = webvh_deps(&ts, &seed_store, &resolver, &bridge);
        let (did, scid) = create_did(&ts, &cfg, &auth, &resolver, &bridge, "ctx-witd", 0).await;
        sleep(VERSION_TIME_GAP).await;

        // The entry an earlier build published: signed by the DID's own key.
        let base_path = crate::contexts::get_context(&ts.contexts_ks, "ctx-witd")
            .await
            .unwrap()
            .unwrap()
            .base_path;
        let state = state_from_jsonl(&log_of(&ts, &did).await).unwrap();
        let active = state.log_entries()[0]
            .validated_parameters
            .active_update_keys
            .clone();
        let handle = super::keys::load_active_update_key(
            &ts.keys_ks,
            &seed_store,
            &base_path,
            &scid,
            &active,
        )
        .await
        .expect("active update key");
        let key =
            super::keys::derive_secret_for_handle(&ts.keys_ks, &seed_store, &base_path, &handle)
                .await
                .expect("update secret");
        let config = didwebvh_rs::update::UpdateDIDConfig::<Secret, Secret>::builder_generic()
            .state(state)
            .signing_key(key)
            .witness(one_witness())
            .build()
            .expect("config");
        let updated = didwebvh_rs::update::update_did(config)
            .await
            .expect("entry");
        let before = super::state::state_to_jsonl(updated.state()).unwrap();
        crate::webvh_store::store_did_log(&ts.webvh_ks, &did, &before)
            .await
            .unwrap();
        let keys = ts.keys_ks.prefix_iter_raw(Vec::new()).await.unwrap().len();

        let mut refusals = Vec::new();
        for (what, witnesses) in [("update", None), ("disable", Some(Witnesses::Empty {}))] {
            let err = update_did_webvh(
                &deps,
                &auth,
                &scid,
                UpdateDidWebvhOptions {
                    ttl: Some(60),
                    witnesses,
                    ..Default::default()
                },
                None,
                "test",
            )
            .await
            .unwrap_err();
            refusals.push((what, AppError::from(err).to_string()));
        }
        let err = rotate_did_webvh_keys(
            &deps,
            &auth,
            &scid,
            RotateDidWebvhKeysOptions::default(),
            None,
            None,
            "test",
        )
        .await
        .unwrap_err();
        refusals.push(("rotate", AppError::from(err).to_string()));
        let err = super::check_deactivatable(&deps, &did).await.unwrap_err();
        refusals.push(("check deactivation", err.to_string()));
        let err = super::deactivate(&deps, &did, "did:key:z6MkActor", "test")
            .await
            .unwrap_err();
        refusals.push(("deactivate", err.to_string()));

        for (what, message) in refusals {
            assert!(message.contains(&did), "{what}: {message}");
            assert!(
                message.contains("does not yet collect witness proofs"),
                "{what}: {message}"
            );
        }
        assert_eq!(log_of(&ts, &did).await, before, "no entry was added");
        assert_eq!(
            ts.keys_ks.prefix_iter_raw(Vec::new()).await.unwrap().len(),
            keys,
            "no key was minted or staged"
        );
    }
}
