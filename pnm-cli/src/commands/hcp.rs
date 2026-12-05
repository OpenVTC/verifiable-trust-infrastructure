//! `pnm hcp …` dispatch — thin shim over the shared HCP commands
//! (`vta_cli_common::commands::{hcp, hcp_governance}`).

use vta_cli_common::commands::hcp::{self, Change};
use vta_cli_common::commands::hcp_governance::{
    self as gov, EntryChange, ExportOptions, ReadFilter,
};
use vta_sdk::client::VtaClient;

use crate::cli::{
    HcpCommands, HcpContextSourcesCommands as Cs, HcpDirectivesCommands as D,
    HcpEntriesCommands as E, HcpGrantsCommands as G, HcpManagementClientCommands as C,
    HcpReadFilter, HcpRulesCommands as R,
};

fn filter(f: HcpReadFilter) -> ReadFilter {
    ReadFilter {
        category: f.category,
        client: f.client,
        from: f.from,
        to: f.to,
        limit: f.limit,
        cursor: f.cursor,
    }
}

pub(crate) async fn run(
    client: &VtaClient,
    command: HcpCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    let command = match command {
        HcpCommands::ManagementClient { command } => command,
        HcpCommands::Grants { command } => {
            return match command {
                G::List {
                    status,
                    limit,
                    cursor,
                } => gov::cmd_grants_list(client, status, limit, cursor).await,
                G::Revoke { grant_id } => gov::cmd_grants_revoke(client, &grant_id).await,
            };
        }
        HcpCommands::Audit {
            filter: f,
            event_type,
        } => return gov::cmd_audit_read(client, filter(f), event_type).await,
        HcpCommands::Disclosures { filter: f } => {
            return gov::cmd_disclosures_summary(client, filter(f)).await;
        }
        HcpCommands::Directives { command } => {
            return match command {
                D::List => gov::cmd_directives_list(client).await,
                D::Remove { directive_id } => {
                    gov::cmd_directives_remove(client, &directive_id).await
                }
            };
        }
        HcpCommands::Rules { command } => {
            return match command {
                R::Set {
                    operators,
                    categories,
                    requires,
                } => gov::cmd_rules_set(client, &operators, &categories, &requires).await,
                R::List => gov::cmd_rules_list(client).await,
                R::Remove { rule_id } => gov::cmd_rules_remove(client, &rule_id).await,
            };
        }
        HcpCommands::Entries { command } => {
            let (entry_id, change) = match command {
                E::HardDelete { entry_id } => (entry_id, EntryChange::HardDelete),
                E::Confirm {
                    entry_id,
                    version,
                    reject,
                } => (entry_id, EntryChange::Confirm { version, reject }),
                E::SetCategories {
                    entry_id,
                    version,
                    categories,
                } => (
                    entry_id,
                    EntryChange::SetCategories {
                        version,
                        categories,
                    },
                ),
                E::RestrictPurposes {
                    entry_id,
                    version,
                    purposes,
                } => (
                    entry_id,
                    EntryChange::RestrictPurposes { version, purposes },
                ),
            };
            return gov::cmd_entry_change(client, &entry_id, change).await;
        }
        HcpCommands::Export {
            out,
            include_versions,
            include_audit,
            exclude_deleted,
            chunked,
        } => {
            let options = ExportOptions {
                include_versions,
                include_audit,
                exclude_deleted,
                chunked,
            };
            return gov::cmd_export(client, &out, options).await;
        }
        HcpCommands::Import {
            file,
            dry_run,
            chunked,
        } => return gov::cmd_import(client, &file, dry_run, chunked).await,
        HcpCommands::ContextSources { command } => {
            return match command {
                Cs::Get => gov::cmd_context_sources_get(client).await,
                Cs::Set {
                    context,
                    default_category,
                    maps,
                    excluded,
                    clear: _,
                } => {
                    gov::cmd_context_sources_set(
                        client,
                        context,
                        default_category,
                        &maps,
                        &excluded,
                    )
                    .await
                }
            };
        }
    };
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
