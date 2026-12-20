//! `pnm payments …` — agent payments (`payments/*/0.1`; guide
//! `docs/02-vta/payments.md`).
//!
//! Every request is built as the task's generated payload type, so a value the
//! schema refuses is caught here, with the schema's own words, before anything
//! is sent. Answers print as JSON.
//!
//! No command takes a card number: a card is enrolled at the provider, in the
//! provider's own page, and this VTA only ever holds a reference to it.

use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use vta_sdk::prelude::*;
use vti_specs::affinidi::payments as pay;

use crate::render::print_json;

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// Build a generated payload from JSON, refusing what its schema refuses.
fn payload<P: DeserializeOwned>(task: &str, v: Value) -> Result<P, Box<dyn std::error::Error>> {
    serde_json::from_value(v).map_err(|e| format!("{task}: the request is not valid: {e}").into())
}

/// A JSON argument, or `@path` to read it from a file.
fn json_arg(flag: &str, raw: &str) -> Result<Value, Box<dyn std::error::Error>> {
    let text = match raw.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?,
        None => raw.to_string(),
    };
    serde_json::from_str(&text).map_err(|e| format!("{flag} is not JSON: {e}").into())
}

/// A scope as typed: `vta`, `context:<path>` or `tree:<path>`.
fn scope_arg(raw: &str) -> Result<Value, Box<dyn std::error::Error>> {
    match raw.split_once(':') {
        None if raw == "vta" => Ok(json!({"kind": "vta"})),
        Some(("context", path)) if !path.is_empty() => Ok(json!({"kind": "context", "path": path})),
        Some(("tree", path)) if !path.is_empty() => {
            Ok(json!({"kind": "contextTree", "path": path}))
        }
        _ => Err(format!(
            "--scope {raw:?} is not a scope: use `vta`, `context:<path>` (that context only) \
             or `tree:<path>` (that context and everything beneath it)"
        )
        .into()),
    }
}

fn show<T: serde::Serialize>(v: &T) -> CliResult {
    print_json(v)?;
    Ok(())
}

fn card(id: &str) -> Value {
    json!({ "instrumentId": id })
}

fn payment(id: &str, reference: &str) -> Value {
    json!({ "instrumentId": id, "reference": reference })
}

/// `providers`.
pub async fn cmd_providers(client: &VtaClient) -> CliResult {
    let req =
        payload::<pay::providers::status::v0_1::Payload>("payments/providers/status", json!({}))?;
    show(&client.payments_providers_status(&req).await?)
}

/// `cards list`.
pub async fn cmd_cards_list(client: &VtaClient, context: Option<&str>) -> CliResult {
    let mut v = json!({});
    if let Some(context) = context {
        v["context"] = json!(context);
    }
    let req = payload::<pay::instruments::list::v0_1::Payload>("payments/instruments/list", v)?;
    show(&client.payments_instruments_list(&req).await?)
}

/// `cards show`.
pub async fn cmd_cards_show(client: &VtaClient, id: &str) -> CliResult {
    let req =
        payload::<pay::instruments::get::v0_1::Payload>("payments/instruments/get", card(id))?;
    show(&client.payments_instruments_get(&req).await?)
}

/// A community card's governance, as `cards enrol --community` gives it.
/// `None` leaves a number to the VTA's default.
#[derive(Debug, Clone, Copy, Default)]
pub struct Governance {
    /// Administrators who must approve a change that can widen spending.
    pub approvals: Option<u32>,
    /// Administrators who must approve a waiting payment.
    pub payment_approvals: Option<u32>,
}

/// A change to a community card held for its other administrators is not a
/// failure: say what happens next, and how to finish it.
pub fn held_for_approval(result: CliResult) -> CliResult {
    let Err(error) = result else {
        return Ok(());
    };
    match error.downcast_ref::<vta_sdk::error::VtaError>() {
        Some(vta_sdk::error::VtaError::NextStep(step)) => {
            eprintln!(
                "Not done yet: other administrators of this card must approve the change.\n\
                 They have been asked on their devices. Once they approve, run the same \
                 command again to make it."
            );
            if let Some(why) = &step.message {
                eprintln!("\nThe VTA said: {why}");
            }
            Ok(())
        }
        _ => Err(error),
    }
}

/// `cards enrol`.
#[allow(clippy::too_many_arguments)]
pub async fn cmd_cards_enrol(
    client: &VtaClient,
    label: &str,
    rail: &str,
    scope: &str,
    limits: &str,
    approval: Option<&str>,
    return_url: Option<&str>,
    governance: Option<Governance>,
) -> CliResult {
    let mut v = json!({
        "label": label, "railId": rail,
        "scope": scope_arg(scope)?, "policy": json_arg("--limits", limits)?,
    });
    if let Some(approval) = approval {
        v["approval"] = json_arg("--approval", approval)?;
    }
    if let Some(url) = return_url {
        v["returnUrl"] = json!(url);
    }
    if let Some(governance) = governance {
        let mut g = json!({"kind": "administrators"});
        if let Some(n) = governance.approvals {
            g["approvals"] = json!(n);
        }
        if let Some(n) = governance.payment_approvals {
            g["paymentApprovals"] = json!(n);
        }
        v["governance"] = g;
    }
    let req = payload::<pay::instruments::enrol::v0_1::Payload>("payments/instruments/enrol", v)?;
    show(&client.payments_instruments_enrol(&req).await?)
}

/// `cards suspend`.
pub async fn cmd_cards_suspend(client: &VtaClient, id: &str) -> CliResult {
    let req = payload::<pay::instruments::suspend::v0_1::Payload>(
        "payments/instruments/suspend",
        card(id),
    )?;
    show(&client.payments_instruments_suspend(&req).await?)
}

/// `cards resume`.
pub async fn cmd_cards_resume(client: &VtaClient, id: &str) -> CliResult {
    let req = payload::<pay::instruments::resume::v0_1::Payload>(
        "payments/instruments/resume",
        card(id),
    )?;
    show(&client.payments_instruments_resume(&req).await?)
}

/// `cards delete`.
pub async fn cmd_cards_delete(client: &VtaClient, id: &str) -> CliResult {
    let req = payload::<pay::instruments::delete::v0_1::Payload>(
        "payments/instruments/delete",
        card(id),
    )?;
    show(&client.payments_instruments_delete(&req).await?)
}

/// `cards move`.
pub async fn cmd_cards_move(client: &VtaClient, id: &str, scope: &str) -> CliResult {
    let mut v = card(id);
    v["scope"] = scope_arg(scope)?;
    let req = payload::<pay::scope::set::v0_1::Payload>("payments/scope/set", v)?;
    show(&client.payments_scope_set(&req).await?)
}

/// `cards governance` — make a card a community card (`Some`), or yours
/// alone again (`None`).
pub async fn cmd_cards_governance(
    client: &VtaClient,
    id: &str,
    governance: Option<Governance>,
) -> CliResult {
    let mut v = card(id);
    v["governance"] = match governance {
        Some(governance) => {
            let mut g = json!({"kind": "administrators"});
            if let Some(n) = governance.approvals {
                g["approvals"] = json!(n);
            }
            if let Some(n) = governance.payment_approvals {
                g["paymentApprovals"] = json!(n);
            }
            g
        }
        None => json!({"kind": "owner"}),
    };
    let req = payload::<pay::governance::set::v0_1::Payload>("payments/governance/set", v)?;
    show(&client.payments_governance_set(&req).await?)
}

/// `cards limits`.
pub async fn cmd_cards_limits(
    client: &VtaClient,
    id: &str,
    limits: &str,
    approval: Option<&str>,
) -> CliResult {
    let mut v = card(id);
    v["policy"] = json_arg("--limits", limits)?;
    if let Some(approval) = approval {
        v["approval"] = json_arg("--approval", approval)?;
    }
    let req = payload::<pay::policy::set::v0_1::Payload>("payments/policy/set", v)?;
    show(&client.payments_policy_set(&req).await?)
}

/// `cards freeze`.
pub async fn cmd_cards_freeze(
    client: &VtaClient,
    id: &str,
    reason: Option<&str>,
    context: Option<&str>,
) -> CliResult {
    let mut v = card(id);
    if let Some(reason) = reason {
        v["reason"] = json!(reason);
    }
    if let Some(context) = context {
        v["context"] = json!(context);
    }
    let req = payload::<pay::freeze::v0_1::Payload>("payments/freeze", v)?;
    show(&client.payments_freeze(&req).await?)
}

/// `cards unfreeze`.
pub async fn cmd_cards_unfreeze(client: &VtaClient, id: &str) -> CliResult {
    let req = payload::<pay::unfreeze::v0_1::Payload>("payments/unfreeze", card(id))?;
    let answer = client.payments_unfreeze(&req).await?;
    show(&answer)?;
    if serde_json::to_value(&answer)?["next"] == "ownerVerification" {
        eprintln!(
            "\nThe card is still frozen. Its rules ask for proof that you are present, so the \
             request was sent to your device: approve it there (passkey, device key or PIN). \
             Then check with:\n\n  pnm payments cards show {id}"
        );
    }
    Ok(())
}

/// `cards usage`.
pub async fn cmd_cards_usage(client: &VtaClient, id: &str, currency: &str) -> CliResult {
    let mut v = card(id);
    v["currency"] = json!(currency);
    let req = payload::<pay::budget::usage::v0_1::Payload>("payments/budget/usage", v)?;
    show(&client.payments_budget_usage(&req).await?)
}

/// `cards retention` — show it, or set it with `days` / `keep`.
pub async fn cmd_cards_retention(
    client: &VtaClient,
    id: &str,
    receipt_days: Option<u16>,
    keep: bool,
) -> CliResult {
    if receipt_days.is_none() && !keep {
        let req =
            payload::<pay::retention::get::v0_1::Payload>("payments/retention/get", card(id))?;
        return show(&client.payments_retention_get(&req).await?);
    }
    let mut v = card(id);
    // `--keep`: no member, which is "for as long as the card is".
    v["retention"] = match receipt_days {
        Some(days) => json!({ "receiptDays": days }),
        None => json!({}),
    };
    let req = payload::<pay::retention::set::v0_1::Payload>("payments/retention/set", v)?;
    show(&client.payments_retention_set(&req).await?)
}

/// `mandates create`.
pub async fn cmd_mandates_create(
    client: &VtaClient,
    id: &str,
    agent: &str,
    terms: &str,
) -> CliResult {
    let mut v = card(id);
    v["agent"] = json!(agent);
    v["terms"] = json_arg("--terms", terms)?;
    let req = payload::<pay::mandates::create::v0_1::Payload>("payments/mandates/create", v)?;
    show(&client.payments_mandates_create(&req).await?)
}

/// `mandates list`.
pub async fn cmd_mandates_list(client: &VtaClient, id: &str) -> CliResult {
    let req = payload::<pay::mandates::list::v0_1::Payload>("payments/mandates/list", card(id))?;
    show(&client.payments_mandates_list(&req).await?)
}

/// `mandates revoke`.
pub async fn cmd_mandates_revoke(client: &VtaClient, id: &str, mandate: &str) -> CliResult {
    let mut v = card(id);
    v["mandateId"] = json!(mandate);
    let req = payload::<pay::mandates::revoke::v0_1::Payload>("payments/mandates/revoke", v)?;
    show(&client.payments_mandates_revoke(&req).await?)
}

/// `pay`. Sending it again with the same reference carries the same payment
/// forward; it never pays twice.
pub async fn cmd_pay(
    client: &VtaClient,
    id: &str,
    reference: &str,
    context: &str,
    target: &str,
    mandate: Option<&str>,
    max_amount: Option<(u64, &str)>,
) -> CliResult {
    let mut v = payment(id, reference);
    v["context"] = json!(context);
    v["target"] = json!(target);
    if let Some(mandate) = mandate {
        v["mandateId"] = json!(mandate);
    }
    // A ceiling, never the amount: the seller's price is read from the seller.
    if let Some((amount, currency)) = max_amount {
        v["maxAmount"] = json!({ "amount": amount, "currency": currency.to_ascii_uppercase() });
    }
    let req = payload::<pay::pay::v0_1::Payload>("payments/pay", v)?;
    show(&client.payments_pay(&req).await?)
}

/// `status`.
pub async fn cmd_status(client: &VtaClient, id: &str, reference: &str) -> CliResult {
    let req = payload::<pay::status::v0_1::Payload>("payments/status", payment(id, reference))?;
    show(&client.payments_status(&req).await?)
}

/// `cancel`.
pub async fn cmd_cancel(client: &VtaClient, id: &str, reference: &str) -> CliResult {
    let req = payload::<pay::cancel::v0_1::Payload>("payments/cancel", payment(id, reference))?;
    match client.payments_cancel(&req).await {
        Ok(answer) => show(&answer),
        // Once a token is issued a payment is stopped another way.
        Err(e) if matches!(&e, VtaError::Rejected { code, .. } if code == "payments:notCancellable") => {
            Err(format!(
                "{e}\n\nA payment token has already been issued for this payment, so it cannot be \
             cancelled. As the card's owner, revoke the token instead:\n\n  \
             pnm payments credentials revoke {id} {reference}"
            )
            .into())
        }
        Err(e) => Err(e.into()),
    }
}

/// `history list`.
pub async fn cmd_history_list(
    client: &VtaClient,
    id: &str,
    state: Option<&str>,
    limit: Option<u32>,
    cursor: Option<&str>,
) -> CliResult {
    let mut v = card(id);
    if let Some(state) = state {
        v["state"] = json!(state);
    }
    if let Some(limit) = limit {
        v["limit"] = json!(limit);
    }
    if let Some(cursor) = cursor {
        v["cursor"] = json!(cursor);
    }
    let req = payload::<pay::transactions::list::v0_1::Payload>("payments/transactions/list", v)?;
    show(&client.payments_transactions_list(&req).await?)
}

/// `history export`.
pub async fn cmd_history_export(
    client: &VtaClient,
    id: &str,
    from: Option<&str>,
    to: Option<&str>,
    limit: Option<u32>,
    cursor: Option<&str>,
) -> CliResult {
    let mut v = card(id);
    for (name, value) in [("from", from), ("to", to), ("cursor", cursor)] {
        if let Some(value) = value {
            v[name] = json!(value);
        }
    }
    if let Some(limit) = limit {
        v["limit"] = json!(limit);
    }
    let req =
        payload::<pay::transactions::export::v0_1::Payload>("payments/transactions/export", v)?;
    show(&client.payments_transactions_export(&req).await?)
}

/// `history receipt`.
pub async fn cmd_history_receipt(client: &VtaClient, id: &str, reference: &str) -> CliResult {
    let req = payload::<pay::receipts::get::v0_1::Payload>(
        "payments/receipts/get",
        payment(id, reference),
    )?;
    show(&client.payments_receipts_get(&req).await?)
}

/// `history note`. An empty note removes it.
pub async fn cmd_history_note(
    client: &VtaClient,
    id: &str,
    reference: &str,
    note: &str,
) -> CliResult {
    let mut v = payment(id, reference);
    v["note"] = json!(note);
    let req =
        payload::<pay::transactions::annotate::v0_1::Payload>("payments/transactions/annotate", v)?;
    show(&client.payments_transactions_annotate(&req).await?)
}

/// `history flag`. `none` removes it.
pub async fn cmd_history_flag(
    client: &VtaClient,
    id: &str,
    reference: &str,
    flag: &str,
) -> CliResult {
    let mut v = payment(id, reference);
    v["flag"] = json!(flag);
    let req = payload::<pay::transactions::flag::v0_1::Payload>("payments/transactions/flag", v)?;
    show(&client.payments_transactions_flag(&req).await?)
}

/// `credentials list`.
pub async fn cmd_credentials_list(client: &VtaClient, id: &str) -> CliResult {
    let req =
        payload::<pay::credentials::list::v0_1::Payload>("payments/credentials/list", card(id))?;
    show(&client.payments_credentials_list(&req).await?)
}

/// `credentials revoke`.
pub async fn cmd_credentials_revoke(client: &VtaClient, id: &str, reference: &str) -> CliResult {
    let req = payload::<pay::credentials::revoke::v0_1::Payload>(
        "payments/credentials/revoke",
        payment(id, reference),
    )?;
    show(&client.payments_credentials_revoke(&req).await?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_scope_is_typed_in_three_ways_and_nothing_else() {
        assert_eq!(scope_arg("vta").unwrap(), json!({"kind": "vta"}));
        assert_eq!(
            scope_arg("context:home/shopping").unwrap(),
            json!({"kind": "context", "path": "home/shopping"})
        );
        assert_eq!(
            scope_arg("tree:home").unwrap(),
            json!({"kind": "contextTree", "path": "home"})
        );
        for wrong in ["", "home", "context:", "tree:", "vta:home", "all"] {
            assert!(scope_arg(wrong).is_err(), "{wrong:?}");
        }
    }

    /// Every request a command builds from its flags is one its schema takes,
    /// so a flag never reaches the VTA as a member the task does not have.
    #[test]
    fn a_held_change_is_not_a_failure() {
        let step = vta_sdk::next_step::NextStep {
            thread_id: None,
            continuation: vta_sdk::next_step::Continuation::Resubmit,
            expects: Vec::new(),
            retry_after: None,
            message: Some("1 more administrator(s) must approve".into()),
            approve_request: None,
        };
        let held: CliResult = Err(Box::new(vta_sdk::error::VtaError::NextStep(Box::new(step))));
        assert!(held_for_approval(held).is_ok());
        let refused: CliResult = Err("refused".into());
        assert!(held_for_approval(refused).is_err());
    }

    #[test]
    fn the_requests_the_commands_build_pass_their_schemas() {
        let limits = r#"{"lines":[{"currency":"USD","perPayment":5000,
            "day":{"amount":10000,"count":10},"week":{"amount":50000,"count":40},
            "month":{"amount":100000,"count":120}}]}"#;
        let mut enrol = json!({
            "label": "Everyday", "railId": "org.openvtc.payments.simulated",
            "scope": scope_arg("tree:home").unwrap(),
            "policy": json_arg("--limits", limits).unwrap(),
            "returnUrl": "https://example.com/done",
        });
        enrol["approval"] = json!({"lines": [{"currency": "USD", "proof": "never"}]});
        payload::<pay::instruments::enrol::v0_1::Payload>("enrol", enrol.clone()).unwrap();
        let mut community = enrol.clone();
        community["governance"] =
            json!({"kind": "administrators", "approvals": 3, "paymentApprovals": 2});
        payload::<pay::instruments::enrol::v0_1::Payload>("enrol", community).unwrap();

        let mut retention = card("id_1");
        retention["retention"] = json!({"receiptDays": 90});
        payload::<pay::retention::set::v0_1::Payload>("retention", retention).unwrap();
        let mut keep = card("id_1");
        keep["retention"] = json!({});
        payload::<pay::retention::set::v0_1::Payload>("retention", keep).unwrap();

        let mut pay_now = payment("id_1", "order-1");
        pay_now["context"] = json!("home");
        pay_now["target"] = json!("https://seller.example/forecast");
        payload::<pay::pay::v0_1::Payload>("pay", pay_now).unwrap();

        // The guide's `mandate.json`.
        let mut mandate = card("id_1");
        mandate["agent"] = json!("did:example:agent");
        mandate["terms"] = json!({
            "kind": "open", "notAfter": "2027-01-31T00:00:00Z",
            "policy": json_arg("--limits", limits).unwrap(),
            "sellers": {"kind": "anyVerified"},
        });
        payload::<pay::mandates::create::v0_1::Payload>("mandate", mandate).unwrap();

        // A member no task has is refused here, not sent.
        let mut wrong = card("id_1");
        wrong["cardNumber"] = json!("4242424242424242");
        assert!(payload::<pay::instruments::get::v0_1::Payload>("get", wrong).is_err());
    }
}
