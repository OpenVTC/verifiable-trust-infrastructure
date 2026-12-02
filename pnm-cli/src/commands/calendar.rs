//! `pnm calendar …` dispatch — thin shim over the shared calendar commands
//! (`vta_cli_common::commands::calendar`).

use vta_cli_common::commands::calendar::{
    self as cal, FeedCreate, ListOptions, RespondOptions, SettingsUpdate,
};
use vta_sdk::client::VtaClient;

use vta_cli_common::commands::calendar_connectors::{
    self as conn, ConnectorCreate, ConnectorUpdate,
};

use crate::cli::{
    CalendarAlertsCommands, CalendarCommands, CalendarConnectorContextsCommands,
    CalendarConnectorsCommands, CalendarFeedsCommands, CalendarInvitedCommands,
    CalendarPollsCommands, CalendarSettingsCommands,
};

pub(crate) async fn run(
    client: &VtaClient,
    command: CalendarCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        CalendarCommands::List {
            contexts,
            from,
            to,
            tiers,
            limit,
            cursor,
        } => {
            let opts = ListOptions {
                contexts,
                from,
                to,
                tiers,
                limit,
                cursor,
            };
            cal::cmd_calendar_list(client, &opts).await
        }
        CalendarCommands::Sync { context } => {
            cal::cmd_calendar_sync(client, context.as_deref()).await
        }
        CalendarCommands::Settings { command } => match command {
            CalendarSettingsCommands::Show { context } => {
                cal::cmd_calendar_settings_show(client, &context).await
            }
            CalendarSettingsCommands::Update {
                context,
                sync,
                default_reminders,
                quiet,
                time_zone,
            } => {
                let upd = SettingsUpdate {
                    sync,
                    default_reminders,
                    quiet,
                    time_zone,
                };
                cal::cmd_calendar_settings_update(client, &context, &upd).await
            }
        },
        CalendarCommands::Alerts { command } => match command {
            CalendarAlertsCommands::Set {
                event_id,
                community,
                context,
                minutes,
            } => {
                cal::cmd_calendar_alerts_set(client, &context, &community, &event_id, &minutes)
                    .await
            }
            CalendarAlertsCommands::Clear {
                event_id,
                community,
                context,
            } => cal::cmd_calendar_alerts_clear(client, &context, &community, &event_id).await,
        },
        CalendarCommands::Invited { command } => match command {
            CalendarInvitedCommands::List { context, states } => {
                cal::cmd_calendar_invited_list(client, &context, &states).await
            }
            CalendarInvitedCommands::Show {
                event_id,
                host,
                context,
            } => cal::cmd_calendar_invited_show(client, &context, &host, &event_id).await,
            CalendarInvitedCommands::Respond {
                event_id,
                answer,
                host,
                context,
                guests,
                display_name,
            } => {
                cal::cmd_calendar_invited_respond(
                    client,
                    &RespondOptions {
                        context,
                        host,
                        event_id,
                        answer,
                        guests,
                        display_name,
                    },
                )
                .await
            }
        },
        CalendarCommands::Feeds { command } => match command {
            CalendarFeedsCommands::Create {
                contexts,
                label,
                detail,
                tiers,
                expires,
            } => {
                let opts = FeedCreate {
                    contexts,
                    label,
                    detail,
                    tiers,
                    expires,
                };
                cal::cmd_calendar_feeds_create(client, &opts).await
            }
            CalendarFeedsCommands::List { include_revoked } => {
                cal::cmd_calendar_feeds_list(client, include_revoked).await
            }
            CalendarFeedsCommands::Revoke { feed_id } => {
                cal::cmd_calendar_feeds_revoke(client, &feed_id).await
            }
        },
        CalendarCommands::Polls { command } => match command {
            CalendarPollsCommands::Show { context } => {
                cal::cmd_calendar_polls_show(client, &context).await
            }
            CalendarPollsCommands::Set {
                context,
                community,
                on,
                off: _,
                also_count,
            } => cal::cmd_calendar_polls_set(client, &context, &community, on, &also_count).await,
        },
        CalendarCommands::Connect {
            provider,
            context,
            label,
            write,
            no_busy,
            flow,
            username,
            endpoint,
            non_interactive,
            also_contexts,
            calendar_name,
            help_operator,
        } => {
            let mut opts = vta_cli_common::commands::calendar_connect::ConnectOptions::new();
            opts.also_contexts = also_contexts;
            opts.calendar_name = calendar_name;
            opts.help_operator = help_operator;
            opts.provider = provider;
            opts.context = context;
            opts.label = label;
            opts.write = write;
            opts.no_busy = no_busy;
            opts.flow = flow;
            opts.username = username;
            opts.endpoint = endpoint;
            opts.non_interactive = non_interactive;
            vta_cli_common::commands::calendar_connect::cmd_calendar_connect(client, &opts).await
        }
        CalendarCommands::Connectors { command } => match command {
            CalendarConnectorsCommands::Create {
                context,
                provider,
                device_code,
                label,
                write,
                read_busy,
                busy_contexts,
                busy_calendars,
                redirect_uri,
                endpoint,
                username,
                calendar_name,
            } => {
                let opts = ConnectorCreate {
                    calendar_name,
                    context,
                    provider,
                    label,
                    write,
                    busy: read_busy,
                    busy_contexts,
                    busy_calendars,
                    redirect_uri,
                    endpoint,
                    username,
                    device_code,
                };
                conn::cmd_connectors_create(client, &opts).await
            }
            CalendarConnectorsCommands::Complete {
                connector_id,
                state,
                code,
                error,
            } => {
                conn::cmd_connectors_complete(
                    client,
                    &connector_id,
                    &state,
                    code.as_deref(),
                    error.as_deref(),
                )
                .await
            }
            CalendarConnectorsCommands::Contexts { command } => {
                use vta_cli_common::commands::calendar_connectors::ContextChange;
                let (id, change, yes) = match command {
                    CalendarConnectorContextsCommands::Add {
                        connector_id,
                        context,
                        write,
                        calendar_name,
                        no_busy,
                        yes,
                    } => (
                        connector_id,
                        ContextChange::Add {
                            context,
                            write,
                            calendar_name,
                            count_busy: !no_busy,
                        },
                        yes,
                    ),
                    CalendarConnectorContextsCommands::Remove {
                        connector_id,
                        context,
                    } => (connector_id, ContextChange::Remove { context }, true),
                    CalendarConnectorContextsCommands::Set {
                        connector_id,
                        context,
                        write,
                        calendar_name,
                    } => (
                        connector_id,
                        ContextChange::Set {
                            context,
                            write,
                            calendar_name,
                        },
                        true,
                    ),
                };
                conn::cmd_connectors_contexts(client, &id, &change, yes).await
            }
            CalendarConnectorsCommands::List { context } => {
                conn::cmd_connectors_list(client, context.as_deref()).await
            }
            CalendarConnectorsCommands::Show { connector_id } => {
                conn::cmd_connectors_show(client, &connector_id).await
            }
            CalendarConnectorsCommands::Update {
                connector_id,
                label,
                write,
                read_busy,
                busy_contexts,
                reauthorize,
                redirect_uri,
                device_code,
                ics_address,
                password,
                endpoint,
                username,
            } => {
                let password_for = match (password, endpoint, username) {
                    (true, Some(e), Some(u)) => Some((e, u)),
                    _ => None,
                };
                let opts = ConnectorUpdate {
                    label,
                    write,
                    busy: read_busy,
                    busy_contexts,
                    reauthorize,
                    redirect_uri,
                    password_for,
                    device_code,
                    ics_address,
                };
                conn::cmd_connectors_update(client, &connector_id, &opts).await
            }
            CalendarConnectorsCommands::Remove {
                connector_id,
                keep_calendar,
            } => conn::cmd_connectors_remove(client, &connector_id, keep_calendar).await,
        },
        CalendarCommands::Export {
            contexts,
            out,
            receipts,
        } => cal::cmd_calendar_export(client, &contexts, &out, receipts.as_deref()).await,
    }
}
