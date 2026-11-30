//! `pnm findtime …` dispatch — thin shim over the shared commands
//! (`vta_cli_common::commands::findtime`).

use vta_cli_common::commands::findtime::{self as ft, CreateOptions};
use vta_sdk::client::VtaClient;

use crate::cli::{FindtimeAutoCommands, FindtimeCommands};

pub(crate) async fn run(
    client: &VtaClient,
    command: FindtimeCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        FindtimeCommands::Create {
            context,
            host,
            title,
            description,
            voters,
            slots,
            time_zone,
            duration,
            invitees,
            closes_at,
        } => {
            ft::cmd_findtime_create(
                client,
                &CreateOptions {
                    context,
                    host,
                    title,
                    description,
                    voters,
                    slots,
                    time_zone,
                    duration,
                    invitees,
                    closes_at,
                },
            )
            .await
        }
        FindtimeCommands::Show {
            context,
            request_id,
        } => ft::cmd_findtime_show(client, &context, &request_id).await,
        FindtimeCommands::List { context, state } => {
            ft::cmd_findtime_list(client, &context, state.as_deref()).await
        }
        FindtimeCommands::Close {
            context,
            request_id,
            chosen,
        } => ft::cmd_findtime_close(client, &context, &request_id, chosen.as_deref()).await,
        FindtimeCommands::Delete {
            context,
            request_id,
        } => ft::cmd_findtime_delete(client, &context, &request_id).await,
        FindtimeCommands::Invited { context, status } => {
            ft::cmd_findtime_invited(client, &context, status.as_deref()).await
        }
        FindtimeCommands::Read {
            context,
            host,
            request_id,
        } => ft::cmd_findtime_read(client, &context, &host, &request_id).await,
        FindtimeCommands::Answer {
            context,
            host,
            request_id,
            answers,
            display_name,
        } => {
            ft::cmd_findtime_answer(
                client,
                &context,
                &host,
                &request_id,
                &answers,
                display_name.as_deref(),
            )
            .await
        }
        FindtimeCommands::Auto { command } => match command {
            FindtimeAutoCommands::Show { context } => {
                ft::cmd_findtime_auto_show(client, &context).await
            }
            FindtimeAutoCommands::Set {
                context,
                host,
                on,
                off: _,
                also_count,
            } => ft::cmd_findtime_auto_set(client, &context, &host, on, &also_count).await,
        },
    }
}
