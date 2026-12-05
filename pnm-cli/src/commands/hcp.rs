//! `pnm hcp …` dispatch — thin shim over the shared HCP commands
//! (`vta_cli_common::commands::hcp`).

use vta_cli_common::commands::hcp::{self, Change};
use vta_sdk::client::VtaClient;

use crate::cli::{HcpCommands, HcpManagementClientCommands as C};

pub(crate) async fn run(
    client: &VtaClient,
    command: HcpCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    let HcpCommands::ManagementClient { command } = command;
    let (did, change) = match command {
        C::Get => return hcp::cmd_management_client_get(client).await,
        C::Set { did, replace } => (did, Change::Set { replace }),
        C::Add { did } => (did, Change::Add),
        C::Remove {
            did,
            compromised,
            since,
        } => (
            did,
            Change::Remove {
                compromised: compromised.then_some(since),
            },
        ),
        C::Primary { did } => (did, Change::Primary),
        C::CancelRemoval { did } => (did, Change::CancelRemoval),
    };
    hcp::cmd_management_client_change(client, &did, change).await
}
