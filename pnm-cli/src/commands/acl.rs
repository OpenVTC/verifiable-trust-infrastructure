//! Dispatch for `pnm acl …`.

use vta_cli_common::commands::acl;
use vta_sdk::client::VtaClient;

use crate::cli::AclCommands;

pub(crate) async fn run(
    client: &VtaClient,
    command: AclCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        AclCommands::List { context, direction } => {
            acl::cmd_acl_list(client, context.as_deref(), direction.as_deref()).await
        }
        AclCommands::Get { did } => acl::cmd_acl_get(client, &did).await,
        AclCommands::Create {
            did,
            did_flag,
            role,
            label,
            contexts,
            expires,
            claim_by,
            handoff,
            step_up_approver,
            step_up_require,
            approve_all,
            approve_contexts,
            allowed_keys,
            capabilities,
            purposes,
            attestation_grants,
            yes,
        } => match vta_cli_common::duration::claim_window(
            expires.as_deref(),
            claim_by.as_deref(),
            handoff,
            ("--expires", "--claim-by", "--handoff"),
        ) {
            Ok((expires_at, claim_by)) => {
                let purposes = match acl::purposes_from_flags(purposes, false) {
                    Ok(p) => p,
                    Err(e) => return Err(e),
                };
                acl::cmd_acl_create(
                    client,
                    did.or(did_flag).ok_or("a DID is required")?,
                    role,
                    label,
                    contexts,
                    expires_at,
                    step_up_approver,
                    step_up_require,
                    approve_all,
                    approve_contexts,
                    allowed_keys,
                    capabilities,
                    claim_by,
                    purposes,
                    attestation_grants,
                    yes,
                )
                .await
            }
            Err(e) => Err(e.into()),
        },
        AclCommands::Update {
            did,
            vouch: true,
            reason,
            yes,
            ..
        } => acl::cmd_acl_vouch(client, &did, reason.as_deref(), yes).await,
        AclCommands::Update {
            did,
            role,
            vouch: _,
            label,
            contexts,
            step_up_approver,
            step_up_require,
            approve_all,
            approve_contexts,
            approve_none,
            allowed_keys,
            allowed_keys_unrestricted,
            capabilities,
            capabilities_all,
            purposes,
            purposes_any,
            attestation_grants,
            clear_attestation_grants,
            remove_attestation_grants,
            reason,
            yes,
        } => {
            let purposes = acl::purposes_from_flags(purposes, purposes_any)?;
            let approve_scope =
                acl::approve_scope_from_flags(approve_all, approve_contexts, approve_none);
            let allowed_keys =
                acl::allowed_keys_from_flags(allowed_keys, allowed_keys_unrestricted);
            let capabilities = acl::capabilities_from_flags(capabilities, capabilities_all);
            let attestation_grants = if remove_attestation_grants.is_empty() {
                acl::attestation_grants_from_flags(attestation_grants, clear_attestation_grants)?
            } else {
                Some(
                    acl::attestation_grants_without(client, &did, &remove_attestation_grants)
                        .await?,
                )
            };
            acl::cmd_acl_update(
                client,
                &did,
                role,
                label,
                contexts,
                step_up_approver,
                step_up_require,
                approve_scope,
                allowed_keys,
                capabilities,
                purposes,
                attestation_grants,
                reason.as_deref(),
                yes,
            )
            .await
        }
        AclCommands::ChangeRole {
            did,
            did_flag,
            from_role,
            to_role,
            reason,
        } => {
            let did = did.or(did_flag).ok_or("a DID is required")?;
            acl::cmd_acl_change_role(client, &did, &from_role, &to_role, reason).await
        }
        AclCommands::Rooms {
            did,
            rooms,
            rooms_none,
            rooms_all,
            until,
            leaf_lifetime,
            leaf_lifetime_none,
        } => {
            let scope = match (rooms, rooms_none, rooms_all) {
                (Some(rooms), false, false) => Some(acl::RoomScope::Only(rooms)),
                (None, true, false) => Some(acl::RoomScope::Only(Vec::new())),
                (None, false, true) => Some(acl::RoomScope::Every),
                (None, false, false) => None,
                _ => {
                    return Err(
                        "name at most one of --rooms <ids>, --rooms-none or --rooms-all".into(),
                    );
                }
            };
            let leaf_lifetime_secs = match (leaf_lifetime, leaf_lifetime_none) {
                (Some(d), false) => Some(Some(vta_cli_common::duration::parse_duration_secs(&d)?)),
                (None, true) => Some(None),
                (None, false) => None,
                (Some(_), true) => {
                    return Err("name one of --leaf-lifetime or --leaf-lifetime-none".into());
                }
            };
            let change = acl::RoomsChange {
                scope,
                until: until.as_deref().map(acl::parse_until).transpose()?,
                leaf_lifetime_secs,
            };
            acl::cmd_acl_rooms(client, &did, change).await
        }
        AclCommands::Delete {
            did,
            reason,
            adopt,
            suspend_dependants,
            yes,
        } => {
            use vta_sdk::protocols::acl_management::revoke::RevokeDisposition;
            let disposition = match (adopt, suspend_dependants) {
                (Some(a), false) => Some(RevokeDisposition::Adopt(a)),
                (None, true) => Some(RevokeDisposition::Suspend),
                (None, false) => None,
                (Some(_), true) => {
                    return Err("name one of --adopt or --suspend-dependants".into());
                }
            };
            acl::cmd_acl_delete(client, &did, reason.as_deref(), disposition, yes).await
        }
        AclCommands::Reestablish { did, reason, yes } => {
            acl::cmd_acl_reestablish(client, &did, reason.as_deref(), yes).await
        }
    }
}
