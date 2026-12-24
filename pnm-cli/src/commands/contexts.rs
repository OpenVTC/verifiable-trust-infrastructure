//! Dispatch for `pnm contexts …`.

use vta_cli_common::commands::contexts;
use vta_cli_common::sealed_producer::resolve_recipient;
use vta_sdk::client::VtaClient;

use crate::cli::ContextCommands;

pub(crate) async fn run(
    client: &VtaClient,
    command: ContextCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        ContextCommands::List => contexts::cmd_context_list(client).await,
        ContextCommands::Get { id } => contexts::cmd_context_get(client, &id).await,
        ContextCommands::Create {
            id,
            name,
            description,
            admin_did,
            admin_label,
            admin_expires,
            admin_holder,
            admin_claim_by,
            admin_handoff,
        } => match resolve_admin_acl_options(
            admin_did,
            admin_label,
            admin_expires.as_deref(),
            admin_holder,
            admin_claim_by.as_deref(),
            admin_handoff,
        ) {
            Ok(admin) => contexts::cmd_context_create(client, &id, &name, description, admin).await,
            Err(e) => Err(e),
        },
        ContextCommands::Update {
            id,
            name,
            did,
            clear_did,
            description,
        } => {
            // The identity change goes through update-did, never
            // `contexts/update` — which cannot clear and needs super-admin.
            if clear_did {
                if name.is_some() || description.is_some() {
                    contexts::cmd_context_update(client, &id, name, None, description).await?;
                }
                contexts::cmd_context_clear_did(client, &id).await
            } else {
                contexts::cmd_context_update(client, &id, name, did, description).await
            }
        }
        ContextCommands::UpdateDid { id, did, clear } => match did {
            Some(did) if !clear => contexts::cmd_context_update_did(client, &id, &did).await,
            _ => contexts::cmd_context_clear_did(client, &id).await,
        },
        ContextCommands::Delete {
            id,
            yes,
            abandon_host_copies,
        } => contexts::cmd_context_delete(client, &id, yes, abandon_host_copies).await,
        ContextCommands::Bootstrap {
            id,
            name,
            description,
            admin_label,
            recipient,
            recipient_did,
            recipient_nonce,
        } => match resolve_recipient(
            recipient.as_deref(),
            recipient_did.as_deref(),
            recipient_nonce.as_deref(),
        ) {
            Ok(recipient) => {
                contexts::cmd_context_bootstrap(
                    client,
                    &id,
                    &name,
                    description,
                    admin_label,
                    recipient,
                )
                .await
            }
            Err(e) => Err(e),
        },
        ContextCommands::Provision {
            id,
            name,
            description,
            admin_label,
            server,
            did_url,
            did_path,
            portable,
            mediator_service,
            pre_rotation,
            recipient,
            recipient_did,
            recipient_nonce,
        } => {
            if server.is_some() && did_url.is_some() {
                Err("--server and --did-url are mutually exclusive".into())
            } else if did_path.is_some() && server.is_none() && did_url.is_none() {
                // No DID is minted without --server/--did-url, so a path
                // label would be silently discarded. Say so rather than
                // provisioning a context the operator thinks is hosted
                // at their chosen path.
                Err("--did-path requires --server or --did-url".into())
            } else {
                let recipient_spec = resolve_recipient(
                    recipient.as_deref(),
                    recipient_did.as_deref(),
                    recipient_nonce.as_deref(),
                );
                match recipient_spec {
                    Ok(recipient) => {
                        let did_opts = match (&server, &did_url) {
                            (None, None) => None,
                            _ => Some(contexts::ProvisionDidOptions {
                                server_id: server,
                                did_url,
                                did_path,
                                portable,
                                add_mediator_service: mediator_service,
                                pre_rotation_count: pre_rotation,
                            }),
                        };
                        contexts::cmd_context_provision(
                            client,
                            &id,
                            &name,
                            description,
                            admin_label,
                            did_opts,
                            recipient,
                        )
                        .await
                    }
                    Err(e) => Err(e),
                }
            }
        }
        ContextCommands::Reprovision {
            id,
            grant,
            admin_key,
            mint_admin_key,
            admin_label,
            admin_expires,
            revoke_previous,
            keep_previous,
            recipient,
            recipient_did,
            recipient_nonce,
        } => {
            let opts = match contexts::ReprovisionOptions::from_flags(
                grant,
                admin_key,
                mint_admin_key,
                admin_label,
                admin_expires.as_deref(),
                revoke_previous,
                keep_previous,
            ) {
                Ok(o) => o,
                Err(e) => return Err(e),
            };
            match resolve_recipient(
                recipient.as_deref(),
                recipient_did.as_deref(),
                recipient_nonce.as_deref(),
            ) {
                Ok(recipient) => {
                    contexts::cmd_context_reprovision(client, &id, opts, recipient).await
                }
                Err(e) => Err(e),
            }
        }
    }
}

/// Parse `pnm contexts create`'s `--admin-did` / `--admin-label` /
/// `--admin-expires` flags into [`contexts::AdminAclOptions`]. Resolves
/// the duration string to an absolute unix-epoch `expires_at` on the
/// client side so the server just stores the value verbatim.
fn resolve_admin_acl_options(
    admin_did: Option<String>,
    admin_label: Option<String>,
    admin_expires: Option<&str>,
    admin_holder: bool,
    admin_claim_by: Option<&str>,
    admin_handoff: bool,
) -> Result<contexts::AdminAclOptions, Box<dyn std::error::Error>> {
    let (expires_at, claim_by) = vta_cli_common::duration::claim_window(
        admin_expires,
        admin_claim_by,
        admin_handoff,
        ("--admin-expires", "--admin-claim-by", "--admin-handoff"),
    )?;
    // The deprecated `--admin-handoff` moves `--admin-expires` onto the claim
    // deadline, so the raw duration is the claim's, not the expiry's.
    let (expires_duration, claim_by_duration) = if admin_handoff {
        (None, admin_expires.map(str::to_string))
    } else {
        (
            admin_expires.map(str::to_string),
            admin_claim_by.map(str::to_string),
        )
    };
    Ok(contexts::AdminAclOptions {
        did: admin_did,
        label: admin_label,
        expires_at,
        expires_duration,
        holder: admin_holder,
        claim_by,
        claim_by_duration,
    })
}
