//! `vtc personhood {list,release}` against a stopped VTC's store.

use vtc_service::install::InstallTokenStore;
use vtc_service::members::pseudonym;
use vtc_service::personhood_cli::{run_list, run_release};
use vtc_service::store::Store;
use vtc_service::test_support::TestVtc;
use vti_common::config::StoreConfig;

const COMMUNITY: &str = "did:key:zCommunity";
const ALICE: &str = "did:key:zAlice";
const BOB: &str = "did:key:zBob";
const FORMER: &str = "did:key:zBobBefore";

async fn audit_rows(vtc: &TestVtc) -> Vec<vtc_audit::BreakGlassAclData> {
    vtc.state
        .audit_ks
        .prefix_iter_raw(Vec::new())
        .await
        .unwrap()
        .iter()
        .filter_map(|(_, v)| {
            let row: vtc_audit::AuditEnvelope = serde_json::from_slice(v).ok()?;
            match row.event {
                vtc_audit::AuditEvent::AclBreakGlassWritten(d) => Some(d),
                _ => None,
            }
        })
        .collect()
}

/// A binding is released only for the member named, only as asked, and the
/// daemon audits it at its next start without asking anyone to acknowledge it.
#[tokio::test]
async fn a_released_binding_frees_the_person_and_is_audited() {
    let dir = tempfile::tempdir().unwrap();
    let store_config = StoreConfig {
        data_dir: dir.path().join("data"),
    };
    let config = dir.path().join("config.toml");
    std::fs::write(
        &config,
        format!(
            "[store]\ndata_dir = \"{}\"\n",
            store_config.data_dir.display()
        ),
    )
    .unwrap();
    {
        let store = Store::open(&store_config).unwrap();
        let members = store.keyspace("members").unwrap();
        for (person, member) in [
            ("a-1", ALICE),
            ("a-2", ALICE),
            ("b-1", BOB),
            ("b-2", FORMER),
        ] {
            pseudonym::claim(&members, COMMUNITY, person, member)
                .await
                .unwrap();
        }
        store.persist().await.unwrap();
    }
    run_list(Some(config.clone())).await.expect("list");

    let release = |did: &str, binding: Option<&str>, all| {
        run_release(
            Some(config.clone()),
            did.into(),
            binding.map(Into::into),
            all,
        )
    };
    release(ALICE, None, false)
        .await
        .expect_err("which one is not said");
    release(ALICE, Some("000000000000"), false)
        .await
        .expect_err("no such binding");
    release("did:key:zNobody", None, true)
        .await
        .expect_err("holds none");
    release(ALICE, None, true).await.expect("release");
    // Left with a DID its member moved from, and has no record under now.
    release(FORMER, None, true).await.expect("release");

    let store = Store::open(&store_config).unwrap();
    let members = store.keyspace("members").unwrap();
    assert!(!pseudonym::is_bound(&members, ALICE).await.unwrap());
    assert!(pseudonym::is_bound(&members, BOB).await.unwrap());
    pseudonym::claim(&members, COMMUNITY, "a-1", BOB)
        .await
        .expect("free again");
    pseudonym::claim(&members, COMMUNITY, "b-2", BOB)
        .await
        .expect("bound to the DID the member has now");

    let queued = InstallTokenStore::new(store.keyspace("install").unwrap())
        .take_break_glass()
        .await
        .unwrap();
    assert_eq!(queued.len(), 2, "two releases, no refusal: {queued:?}");

    let vtc = TestVtc::builder().with_audit(true).build().await;
    vtc.state
        .install_store
        .record_break_glass(&queued[0])
        .await
        .unwrap();
    for _boot in 0..2 {
        vtc_service::server::audit_offline_break_glass(&vtc.state).await;
    }
    let rows = audit_rows(&vtc).await;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].command, "vtc personhood release");
    assert_eq!(rows[0].did, ALICE);
    assert_eq!(rows[0].contexts, ["identity provider", "identity provider"]);
    assert!(
        vtc.state
            .admin_actions_ks
            .prefix_iter_raw(Vec::new())
            .await
            .unwrap()
            .is_empty(),
        "nothing to acknowledge"
    );
}

/// Without an audit writer the record waits for a start that has one.
#[tokio::test]
async fn an_unaudited_release_is_kept_for_the_next_start() {
    let vtc = TestVtc::builder().build().await;
    let pending = serde_json::from_value(serde_json::json!({
        "command": "vtc personhood release",
        "action": "releasePersonhoodBinding",
        "did": ALICE,
        "operatorHostname": "host",
        "invokedAt": "2026-01-01T00:00:00Z",
    }))
    .unwrap();
    let install = &vtc.state.install_store;
    install.record_break_glass(&pending).await.unwrap();
    vtc_service::server::audit_offline_break_glass(&vtc.state).await;
    assert_eq!(install.pending_break_glass().await.unwrap().len(), 1);
}
