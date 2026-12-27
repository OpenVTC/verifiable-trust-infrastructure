//! `pnm payments …` dispatch — thin shim over the shared payments commands in
//! `vta_cli_common::commands::payments`.

use vta_cli_common::commands::payments as pay;
use vta_sdk::client::VtaClient;

use crate::cli::{
    PaymentCardCommands as Cards, PaymentCredentialCommands as Credentials,
    PaymentHistoryCommands as History, PaymentMandateCommands as Mandates, PaymentsCommands,
};

pub(crate) async fn run(
    client: &VtaClient,
    command: PaymentsCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    pay::held_for_approval(dispatch(client, command).await)
}

async fn dispatch(
    client: &VtaClient,
    command: PaymentsCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    use PaymentsCommands as C;
    match command {
        C::Providers => pay::cmd_providers(client).await,
        C::Cards { command } => cards(client, command).await,
        C::Mandates { command } => match command {
            Mandates::Create { card, agent, terms } => {
                pay::cmd_mandates_create(client, &card, &agent, &terms).await
            }
            Mandates::List { card } => pay::cmd_mandates_list(client, &card).await,
            Mandates::Revoke { card, mandate } => {
                pay::cmd_mandates_revoke(client, &card, &mandate).await
            }
        },
        C::Pay {
            card,
            reference,
            context,
            target,
            mandate,
            max_amount,
            currency,
        } => {
            pay::cmd_pay(
                client,
                &card,
                &reference,
                &context,
                &target,
                mandate.as_deref(),
                max_amount.zip(currency.as_deref()),
            )
            .await
        }
        C::Status { card, reference } => pay::cmd_status(client, &card, &reference).await,
        C::Cancel { card, reference } => pay::cmd_cancel(client, &card, &reference).await,
        C::History { command } => match command {
            History::List {
                card,
                state,
                limit,
                cursor,
            } => {
                pay::cmd_history_list(client, &card, state.as_deref(), limit, cursor.as_deref())
                    .await
            }
            History::Export {
                card,
                from,
                to,
                limit,
                cursor,
            } => {
                pay::cmd_history_export(
                    client,
                    &card,
                    from.as_deref(),
                    to.as_deref(),
                    limit,
                    cursor.as_deref(),
                )
                .await
            }
            History::Receipt { card, reference } => {
                pay::cmd_history_receipt(client, &card, &reference).await
            }
            History::Note {
                card,
                reference,
                note,
            } => pay::cmd_history_note(client, &card, &reference, &note).await,
            History::Flag {
                card,
                reference,
                flag,
            } => pay::cmd_history_flag(client, &card, &reference, &flag).await,
        },
        C::Credentials { command } => match command {
            Credentials::List { card } => pay::cmd_credentials_list(client, &card).await,
            Credentials::Revoke { card, reference } => {
                pay::cmd_credentials_revoke(client, &card, &reference).await
            }
        },
    }
}

async fn cards(client: &VtaClient, command: Cards) -> Result<(), Box<dyn std::error::Error>> {
    match command {
        Cards::List { context } => pay::cmd_cards_list(client, context.as_deref()).await,
        Cards::Show { card } => pay::cmd_cards_show(client, &card).await,
        Cards::Authorize { card, address_file } => {
            pay::cmd_cards_authorize(client, &card, address_file.as_deref()).await
        }
        Cards::Enrol {
            label,
            rail,
            scope,
            limits,
            approval,
            return_url,
            redirect_uri,
            community,
            approvals,
            payment_approvals,
        } => {
            let governance = community.then_some(pay::Governance {
                approvals,
                payment_approvals,
            });
            pay::cmd_cards_enrol(
                client,
                &label,
                &rail,
                &scope,
                &limits,
                approval.as_deref(),
                return_url.as_deref(),
                redirect_uri.as_deref(),
                governance,
            )
            .await
        }
        Cards::Limits {
            card,
            limits,
            approval,
        } => pay::cmd_cards_limits(client, &card, &limits, approval.as_deref()).await,
        Cards::Move { card, scope } => pay::cmd_cards_move(client, &card, &scope).await,
        Cards::Governance {
            card,
            community,
            mine: _,
            approvals,
            payment_approvals,
        } => {
            let governance = community.then_some(pay::Governance {
                approvals,
                payment_approvals,
            });
            pay::cmd_cards_governance(client, &card, governance).await
        }
        Cards::Usage { card, currency } => pay::cmd_cards_usage(client, &card, &currency).await,
        Cards::Freeze {
            card,
            reason,
            context,
        } => pay::cmd_cards_freeze(client, &card, reason.as_deref(), context.as_deref()).await,
        Cards::Unfreeze { card } => pay::cmd_cards_unfreeze(client, &card).await,
        Cards::Suspend { card } => pay::cmd_cards_suspend(client, &card).await,
        Cards::Resume { card } => pay::cmd_cards_resume(client, &card).await,
        Cards::Delete { card } => pay::cmd_cards_delete(client, &card).await,
        Cards::Retention {
            card,
            receipt_days,
            keep,
        } => pay::cmd_cards_retention(client, &card, receipt_days, keep).await,
    }
}
