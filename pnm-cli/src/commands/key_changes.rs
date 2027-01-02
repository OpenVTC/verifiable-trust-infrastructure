//! `pnm did-mgmt key-changes …` dispatch.

use vta_cli_common::commands::did_key_changes as changes;
use vta_sdk::prelude::*;

pub async fn run(
    client: &VtaClient,
    command: crate::cli::DidMgmtKeyChangeCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::cli::DidMgmtKeyChangeCommands as C;
    match command {
        C::Rotate {
            did,
            role,
            keys,
            key_type,
            keep_old_key,
            reason,
            yes,
            approve,
        } => {
            let mut request = vta_sdk::client::RotateRoleRequest::new(did, role);
            request.replace = keys;
            request.key_type = key_type;
            request.keep_old_key = keep_old_key;
            request.reason = reason;
            changes::cmd_key_rotate(client, request, yes, approve).await
        }
        C::List { did, context, all } => {
            changes::cmd_key_changes_list(client, did, context, all).await
        }
        C::Advance {
            did,
            change_id,
            holder,
            gate,
            reason,
            approve,
        } => {
            changes::cmd_key_change_advance(
                client, &did, &change_id, &holder, &gate, &reason, approve,
            )
            .await
        }
        C::Abort {
            did,
            change_id,
            reason,
            yes,
        } => {
            if !vta_cli_common::confirm::confirm_or_cancel(
                &format!("end the key change {change_id} and destroy its new keys"),
                yes,
            )? {
                return Ok(());
            }
            changes::cmd_key_change_abort(client, &did, &change_id, reason.as_deref()).await
        }
    }
}
