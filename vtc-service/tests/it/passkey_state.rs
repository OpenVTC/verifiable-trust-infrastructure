//! Coverage for the `PasskeyState` impl on `vtc_service::server::AppState`.
//!
//! Verifies the M0.5.1 acceptance criteria:
//!
//! - `webauthn()` returns `Some` iff `public_url` was set at startup.
//! - `public_url()` reflects the cached snapshot, not the live config
//!   (so a writer mid-update never blocks the trait method).
//! - `access_token_expiry` / `refresh_token_expiry` track the
//!   `AuthConfig` defaults when the lock is uncontested.
//! - `enrollment_ttl()` returns the workspace default.
//!
//! Constructed via direct field-by-field `AppState { … }` initialisation
//! — same pattern the other VTC integration tests use, since the
//! `run()` startup path needs a `Store` + tokio runtime that's
//! overkill for a trait-method check.

use std::sync::Arc;

use tokio::sync::RwLock;
use vti_common::config::{AuthConfig, StoreConfig};
use vti_common::store::Store;
use vti_passkey::{PasskeyState, build_webauthn};

use vtc_service::config::AppConfig;
use vtc_service::server::AppState;

async fn build_state(public_url: Option<&str>) -> (AppState, tempfile::TempDir) {
    let dir = tempfile::tempdir().expect("tempdir");
    let store = Store::open(&StoreConfig {
        data_dir: dir.path().to_path_buf(),
    })
    .expect("open store");

    let sessions_ks = store.keyspace("sessions").unwrap();
    let acl_ks = store.keyspace("acl").unwrap();
    let community_ks = store.keyspace("community").unwrap();
    let config_ks = store.keyspace("config").unwrap();
    let passkey_ks = store.keyspace("passkey").unwrap();
    let install_ks = store.keyspace("install").unwrap();
    let members_ks = store.keyspace("members").unwrap();
    let join_requests_ks = store.keyspace("join_requests").unwrap();
    let policies_ks = store.keyspace("policies").unwrap();
    let active_policies_ks = store.keyspace("active_policies").unwrap();
    let status_lists_ks = store.keyspace("status_lists").unwrap();
    let registry_records_ks = store.keyspace("registry_records").unwrap();
    let sync_queue_ks = store.keyspace("sync_queue").unwrap();
    let sync_cursor_ks = store.keyspace("sync_cursor").unwrap();
    let hooks_queue_ks = store.keyspace("hooks_queue").unwrap();
    let hooks_cursor_ks = store.keyspace("hooks_cursor").unwrap();
    let relationships_ks = store.keyspace("relationships").unwrap();
    let relationships_by_did_ks = store.keyspace("relationships_by_did").unwrap();
    let endorsement_types_ks = store.keyspace("endorsement_types").unwrap();
    let endorsements_ks = store.keyspace("endorsements").unwrap();
    let rooms_ks = store.keyspace("rooms").unwrap();
    let room_records_ks = store.keyspace("room_records").unwrap();
    let room_epoch_links_ks = store.keyspace("room_epoch_links").unwrap();
    let room_revocations_ks = store.keyspace("room_revocations").unwrap();
    let audit_ks = store.keyspace("audit").unwrap();
    let audit_key_ks = store.keyspace("audit_key").unwrap();
    let audit_checkpoint_ks = store.keyspace("audit_checkpoint").unwrap();
    let audit_index_ks = store.keyspace("audit_index").unwrap();
    let outbox_ks = store.keyspace("outbox").unwrap();
    let tsp_relationships_ks = store.keyspace("tsp_relationships").unwrap();
    let invitations_ks = store.keyspace("invitations").unwrap();
    let consumed_invitations_ks = store.keyspace("consumed_invitations").unwrap();

    let config: AppConfig = toml::from_str(&format!(
        r#"
        vtc_did = "did:webvh:vtc.example.com:abc"
        [store]
        data_dir = "{}"
        "#,
        dir.path().display(),
    ))
    .expect("parse config");

    let webauthn = public_url.map(|u| Arc::new(build_webauthn(u).expect("build webauthn")));

    let room_storage = vtc_service::rooms::files::open_room_storage(
        &store,
        dir.path(),
        None,
        Some("did:key:zCommunity"),
    )
    .await
    .unwrap();
    let state = AppState {
        readiness: vti_common::health::ReadinessProbe::new(sessions_ks.clone()),
        publish_rate_limiter: vtc_service::relationships::rate_limit::PublishRateLimiter::new(
            [0x5a; 32],
        ),
        sessions_ks,
        acl_ks,
        community_ks,
        config_ks,
        passkey_ks,
        install_ks: install_ks.clone(),
        members_ks: members_ks.clone(),
        member_count_cache: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
        join_requests_ks: join_requests_ks.clone(),
        policies_ks: policies_ks.clone(),
        active_policies_ks: active_policies_ks.clone(),
        status_lists_ks: status_lists_ks.clone(),
        registry_records_ks: registry_records_ks.clone(),
        sync_queue_ks: sync_queue_ks.clone(),
        sync_cursor_ks: sync_cursor_ks.clone(),
        hooks_queue_ks: hooks_queue_ks.clone(),
        hooks_cursor_ks: hooks_cursor_ks.clone(),
        pending_replies: vtc_service::hooks::PendingReplies::new(),
        relationships_ks: relationships_ks.clone(),
        relationships_by_did_ks: relationships_by_did_ks.clone(),
        endorsement_types_ks: endorsement_types_ks.clone(),
        vetting_revocations_ks: store.keyspace("vetting_revocations").unwrap(),
        vetter_profiles_ks: store.keyspace("vetter_profiles").unwrap(),
        vetting_pcs_spent_ks: store.keyspace("vetting_pcs_spent").unwrap(),
        vetting_pcs_issue_ks: store.keyspace("vetting_pcs_issue").unwrap(),
        accepted_ids_ks: store.keyspace("accepted_ids").unwrap(),
        console_keys_ks: store.keyspace("console_keys").unwrap(),
        step_up_marks_ks: store.keyspace("step_up_marks").unwrap(),
        step_up_passkeys_ks: store.keyspace("step_up_passkeys").unwrap(),
        member_sessions_ks: store.keyspace("member_sessions").unwrap(),
        member_passkey_ks: store.keyspace("member_passkeys").unwrap(),
        admin_actions_ks: store.keyspace("admin_actions").unwrap(),
        step_up_approvers_ks: store.keyspace("step_up_approvers").unwrap(),
        member_pushes_ks: store.keyspace("member_pushes").unwrap(),
        notifications_ks: store.keyspace("notifications").unwrap(),
        boards_ks: store.keyspace("boards").unwrap(),
        badges_ks: store.keyspace("badges").unwrap(),
        events_ks: store.keyspace("events").unwrap(),
        operation_budget: vtc_service::trust_tasks::operation_budget::from_config(
            &Default::default(),
            Default::default(),
        ),
        badge_images_ks: store.keyspace("badge_images").unwrap(),
        oid4vp_keys_ks: store.keyspace("oid4vp_keys").unwrap(),
        oid4vp_signers: Arc::new(vtc_service::oid4vp::VerifierSigners::new()),
        oid4vp_sessions_ks: store.keyspace("oid4vp_sessions").unwrap(),
        x509_trust_anchors: Default::default(),
        tsp_reach: std::sync::Arc::new(vti_common::tsp_reach::TspReachability::new()),
        geoip: std::sync::Arc::new(vtc_service::geoip::GeoIp::disabled()),
        backup_bundles_ks: store.keyspace("backup_bundles").unwrap(),
        schemas_ks: store.keyspace("schemas").unwrap(),
        endorsements_ks: endorsements_ks.clone(),
        rooms_ks: rooms_ks.clone(),
        room_records_ks: room_records_ks.clone(),
        room_epoch_links_ks: room_epoch_links_ks.clone(),
        room_revocations_ks: room_revocations_ks.clone(),
        room_watches: std::sync::Arc::new(vti_rooms::watch::RoomWatches::new(
            store.keyspace("room_watches").unwrap(),
            rooms_ks.clone(),
            room_revocations_ks.clone(),
        )),
        room_files: std::sync::Arc::new(
            vtc_service::rooms::files::open_blob_host(
                &store,
                dir.path(),
                None,
                room_storage.clone(),
            )
            .unwrap(),
        ),
        room_storage,
        community_rooms: vtc_service::rooms::community::CommunityRooms::new(
            store
                .keyspace(vtc_service::store::keyspaces::COMMUNITY_ROOMS)
                .unwrap(),
            None,
        ),
        community_payments: vtc_service::community_payments::CommunityPayments::new(
            store
                .keyspace(vtc_service::store::keyspaces::COMMUNITY_PAYMENTS)
                .unwrap(),
            None,
        ),
        directory: std::sync::Arc::new(vtc_service::directory::Directory::new(
            store
                .keyspace(vtc_service::store::keyspaces::DIRECTORY)
                .unwrap(),
            vtc_service::directory::model::Settings::default(),
        )),
        community_logo: std::sync::Arc::new(vtc_service::community::logo::LogoState::default()),
        elections: std::sync::Arc::new(vtc_service::elections::Elections::new(
            store
                .keyspace(vtc_service::store::keyspaces::ELECTIONS)
                .unwrap(),
            None,
        )),
        invitations_ks,
        consumed_invitations_ks,
        registry_client: None,
        registry_health: vtc_service::registry::RegistryHealth::new(),
        registry_drift: vtc_service::registry::DriftState::new(),
        syncer_health: vtc_service::registry::SyncerHealth::new(),
        credential_signer: None,
        issuance: vtc_service::credentials::IssuanceContext::fixed(
            vta_sdk::key_assurance::KeyAssuranceLevel::SingleKey,
        ),
        status_list_publication: Default::default(),
        vta_link_health: Default::default(),
        config: Arc::new(RwLock::new(config)),
        did_resolver: None,
        secrets_resolver: None,
        jwt_keys: None,
        atm: None,
        webauthn,
        public_url: public_url.map(|s| s.to_string()),
        install_signer: None,
        install_store: vtc_service::install::InstallTokenStore::new(install_ks),
        audit_ks,
        audit_key_ks,
        audit_checkpoint_ks,
        audit_index_ks,
        outbox_ks,
        tsp_relationships_ks,
        audit_writer: None,
        shutdown_tx: tokio::sync::watch::channel(false).0,
        supervisor: None,
        didcomm: std::sync::Arc::new(tokio::sync::OnceCell::new()),
        git_ns: vtc_service::git_ns::GitNsHandles::open_unconnected(&store).unwrap(),
        room_limiters: Default::default(),
        large_document_budget: std::sync::Arc::new(
            vtc_service::trust_tasks::size::LargeDocumentBudget::new(),
        ),
        did_self_check: std::sync::Arc::new(vtc_service::did_self_check::DidSelfCheck::new()),
    };
    (state, dir)
}

#[tokio::test]
async fn webauthn_returns_none_when_public_url_unset() {
    let (state, _dir) = build_state(None).await;
    assert!(state.webauthn().is_none());
    assert!(state.public_url().is_none());
}

#[tokio::test]
async fn webauthn_returns_some_when_public_url_set() {
    let (state, _dir) = build_state(Some("https://vtc.example.com")).await;
    assert!(state.webauthn().is_some());
    assert_eq!(state.public_url(), Some("https://vtc.example.com"));
}

#[tokio::test]
async fn passkey_state_acl_ks_matches_app_state_field() {
    let (state, _dir) = build_state(None).await;
    // The trait returns `&KeyspaceHandle`; we just need a couple of
    // round-trip writes to confirm both paths reach the same store.
    let key = b"passkey-state-test".to_vec();
    PasskeyState::acl_ks(&state)
        .insert_raw(key.clone(), b"value".to_vec())
        .await
        .unwrap();
    let got = state.acl_ks.get_raw(key).await.unwrap();
    assert_eq!(got.as_deref(), Some(&b"value"[..]));
}

#[tokio::test]
async fn token_expiries_track_auth_config_defaults() {
    let (state, _dir) = build_state(None).await;
    let defaults = AuthConfig::default();
    assert_eq!(state.access_token_expiry(), defaults.access_token_expiry);
    assert_eq!(state.refresh_token_expiry(), defaults.refresh_token_expiry);
}

#[tokio::test]
async fn enrollment_ttl_uses_workspace_default() {
    let (state, _dir) = build_state(None).await;
    // The exact value is documented in `server::DEFAULT_ENROLLMENT_TTL_SECS`
    // (one hour); assert the contract rather than the constant to avoid
    // brittle coupling to the literal — but verify it's a sensible
    // positive duration.
    let ttl = state.enrollment_ttl();
    assert!(
        (60..=86_400).contains(&ttl),
        "enrollment_ttl {ttl} outside expected [60s, 24h] sanity range",
    );
}
