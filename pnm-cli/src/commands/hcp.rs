//! `pnm hcp …` dispatch — thin shim over the shared HCP commands
//! (`vta_cli_common::commands::hcp`).

use vta_cli_common::commands::hcp;
use vta_sdk::client::VtaClient;

use crate::cli::{HcpCommands, HcpManagementClientCommands};

pub(crate) async fn run(
    client: &VtaClient,
    command: HcpCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        HcpCommands::ManagementClient { command } => match command {
            HcpManagementClientCommands::Get => hcp::cmd_management_client_get(client).await,
            HcpManagementClientCommands::Set { did, replace } => {
                hcp::cmd_management_client_set(client, &did, replace).await
            }
        },
    }
}
