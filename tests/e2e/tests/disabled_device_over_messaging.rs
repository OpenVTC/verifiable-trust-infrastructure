//! A disabled or wiped device is cut off DIDComm and TSP, not only REST.
//!
//! `device/disable` and `device/wipe` are kill switches: they must revoke
//! access, not merely hide the device from `device/list`. Sign-in and refresh
//! read the device state from the stored entry
//! (`auth::backend::current_authority`); the intrinsic-sender path
//! (`messaging::auth::auth_from_did`) reads the same rule, so the next task a disabled device sends over either transport is
//! refused for lack of authority (VTI-ACL-001).
//!
//! Each client is served while its device is active, then refused once the
//! stored entry marks the device disabled or wiped — the same socket, the same
//! session, nothing else changed. Hermetic: `MockVta::start_with_transports`.

use ed25519_dalek::SigningKey;
use vta_sdk::client::{SurfaceTransport, VtaClient};
use vta_sdk::did_key::ed25519_multibase_pubkey;
use vta_service::acl::{get_acl_entry, store_acl_entry};
use vta_test_support::MockVta;

mod common;

fn did_key_from_seed(seed_byte: u8) -> (String, String) {
    let seed = [seed_byte; 32];
    let sk = SigningKey::from_bytes(&seed);
    let pk = sk.verifying_key().to_bytes();
    let did = format!("did:key:{}", ed25519_multibase_pubkey(&pk));
    let mut buf = vec![0x80, 0x26];
    buf.extend_from_slice(&seed);
    let priv_mb = multibase::encode(multibase::Base::Base58Btc, &buf);
    (did, priv_mb)
}

fn run(fut: impl std::future::Future<Output = ()>) {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .thread_stack_size(8 * 1024 * 1024)
        .enable_all()
        .build()
        .expect("test runtime")
        .block_on(fut);
}

/// Give `did`'s administrator entry an active device binding.
async fn bind_device(mock: &MockVta, did: &str) {
    let mut entry = get_acl_entry(&mock.ctx.acl_ks, did)
        .await
        .unwrap()
        .expect("granted entry");
    entry.device = Some(
        serde_json::from_value(serde_json::json!({
            "deviceId": format!("dev-{}", &did[did.len() - 8..]),
            "displayName": "phone",
            "registeredAt": "2026-01-01T00:00:00Z",
        }))
        .unwrap(),
    );
    store_acl_entry(&mock.ctx.acl_ks, &entry).await.unwrap();
}

/// Mark `did`'s device disabled, and wiped too when `wipe`, as `device/disable`
/// and `device/wipe` do.
async fn kill_device(mock: &MockVta, did: &str, wipe: bool) {
    let mut entry = get_acl_entry(&mock.ctx.acl_ks, did)
        .await
        .unwrap()
        .expect("granted entry");
    let binding = entry.device.as_mut().expect("bound device");
    binding.disabled_at = Some("2026-01-02T00:00:00Z".into());
    if wipe {
        binding.wiped_at = Some("2026-01-02T00:00:00Z".into());
    }
    entry.version = entry.version.saturating_add(1);
    store_acl_entry(&mock.ctx.acl_ks, &entry).await.unwrap();
}

async fn client(mock: &MockVta, seed: u8, tsp: bool) -> (String, VtaClient) {
    let (did, priv_mb) = did_key_from_seed(seed);
    mock.register_mediator_account(&did).await;
    mock.grant_super_admin(&did).await;
    bind_device(mock, &did).await;
    let client = if tsp {
        VtaClient::connect_tsp(&did, &priv_mb, mock.vta_did(), mock.mediator_did(), None)
            .await
            .expect("client connects over TSP")
    } else {
        VtaClient::connect_didcomm(&did, &priv_mb, mock.vta_did(), mock.mediator_did(), None)
            .await
            .expect("client connects over DIDComm")
    };
    let expected = if tsp {
        SurfaceTransport::Tsp
    } else {
        SurfaceTransport::Didcomm
    };
    assert_eq!(client.trust_task_transport(), expected);
    (did, client)
}

/// Served while active; refused once disabled (or wiped), on the same socket.
async fn served_then_refused(mock: &MockVta, seed: u8, tsp: bool, wipe: bool) {
    let label = match (tsp, wipe) {
        (true, false) => "tsp/disabled",
        (true, true) => "tsp/wiped",
        (false, false) => "didcomm/disabled",
        (false, true) => "didcomm/wiped",
    };
    let (did, client) = client(mock, seed, tsp).await;
    client
        .restore_status()
        .await
        .unwrap_or_else(|e| panic!("{label}: an active device must be served: {e}"));

    kill_device(mock, &did, wipe).await;
    let err = client
        .restore_status()
        .await
        .expect_err("a disabled or wiped device must not be served");
    assert!(
        err.is_auth(),
        "{label}: refused for lack of authority, got {err}"
    );
    client.shutdown().await;
}

#[test]
fn a_disabled_device_is_refused_over_didcomm_and_tsp() {
    run(async {
        common::init_tracing();
        let mock = MockVta::start_with_transports().await;
        served_then_refused(&mock, 0xD1, false, false).await;
        served_then_refused(&mock, 0xD2, true, false).await;
        mock.shutdown().await;
    });
}

#[test]
fn a_wiped_device_is_refused_over_didcomm_and_tsp() {
    run(async {
        common::init_tracing();
        let mock = MockVta::start_with_transports().await;
        served_then_refused(&mock, 0xD5, false, true).await;
        served_then_refused(&mock, 0xD6, true, true).await;
        mock.shutdown().await;
    });
}
