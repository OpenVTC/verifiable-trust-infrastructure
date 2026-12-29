//! `pnm vta tasks` (`vta_cli_common::commands::tasks`) against a real VTA:
//! discovery reaches the VTA's own dispatch table through an authenticated
//! client, and `--check` reports served, missing and bare-slug queries with
//! the exit codes a script reads.

use vta_cli_common::commands::tasks::{self, TasksMissing};
use vta_cli_common::exit::{NOT_FOUND, exit_code_for};
use vta_sdk::client::VtaClient;
use vta_test_support::MockVta;

/// An authenticated client — discovery answers any caller the VTA knows.
async fn client(mock: &MockVta) -> VtaClient {
    let vta_did = mock.vta_did().to_string();
    let (identity, token) = mock
        .ctx
        .mint_signing_identity(0x31, "admin", vec![], &vta_did)
        .await;
    let client = VtaClient::new(mock.base_url()).with_identity(identity);
    client.set_token_async(token).await;
    client
}

#[tokio::test]
async fn vta_tasks_lists_and_checks_what_the_vta_serves() {
    let mock = MockVta::start().await;
    let client = client(&mock).await;

    // The listing: every served URI indexes under a slug, and discovery is
    // among them.
    let answer = client.supported_trust_tasks(&[]).await.expect("discovery");
    let catalog = tasks::Catalog::from_uris(&answer.supported_types);
    assert!(catalog.type_count() > 50, "{catalog:?}");
    assert!(
        catalog.slugs["trust-task-discovery"].contains(&"0.3".to_string()),
        "{catalog:?}"
    );
    assert!(catalog.families().contains_key("acl"));

    // Plain listing succeeds.
    tasks::cmd_vta_tasks(&client, &[]).await.expect("list");

    // Served: a versioned URI in either form, and a bare slug.
    tasks::cmd_vta_tasks(
        &client,
        &[
            "trust-task-discovery/0.3".into(),
            "https://trusttasks.org/spec/trust-task-discovery/0.4".into(),
            "acl/list".into(),
        ],
    )
    .await
    .expect("served checks pass");

    // Missing: a version the VTA does not serve, and a slug it has never heard of.
    let err = tasks::cmd_vta_tasks(
        &client,
        &[
            "trust-task-discovery/0.3".into(),
            "trust-task-discovery/0.1".into(),
            "nothing/here".into(),
        ],
    )
    .await
    .expect_err("a missing check fails");
    let missing = err.downcast_ref::<TasksMissing>().expect("typed failure");
    assert_eq!((missing.missing, missing.total), (2, 3));
    assert_eq!(exit_code_for(err.as_ref()), NOT_FOUND);
}
