//! `cnm payments …` — the community's payment cards (`payments/community/*`, served by a VTC
//! built with `payments`; payments design note, *Community cards in a VTC*).
//!
//! **Read `docs/03-vtc/payments.md` first.** A card shared by a community is spent by people
//! other than whoever pays its bill; who is liable for what they spend is not settled, and no
//! liability is taken on by this software. A legal review is pending.
//!
//! - `limits-init` writes a starting set of limits (a JSON `Policy`), offline. Edit it.
//! - `cards enrol|authorize|list|limits|freeze|unfreeze|delete` and `groups open|close` govern
//!   a card; `transactions` reads its payments and `decide` approves or declines one waiting for a
//!   governor.
//! - A change that can start or widen spending (enrol, limits, open, unfreeze, delete) waits
//!   for the other administrators' approval (`cnm actions`). A stop (freeze, close) is at once.
//!
//! Sent as `cnm access` sends ([`vtc_target::connect_for_tasks`]), signed with this profile's
//! own key. Members pay through the community (`payments/community/pay`), from their own
//! agent or `vtc-mcp`. No card number is ever typed here: enrolling answers the provider's
//! page where it is entered.

use std::path::PathBuf;

use clap::Subcommand;
use serde_json::{Value, json};
use vta_cli_common::render::{
    BOLD, DIM, GREEN, RED, RESET, YELLOW, bin_name, is_json_output, print_json,
};
use vta_sdk::session::TransportChoice;
use vtc_client::VtcError;
use vtc_client::payments::{self as wire, GroupOpening};

use crate::git::terminal_safe;
use crate::vtc::{self as vtc_target, Connected, VtcTarget};

type CliResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

#[derive(Subcommand)]
pub enum PaymentsCommands {
    /// Write a starting set of limits (the `Policy` a card or a group takes), offline. Every
    /// limit is required: there is no unlimited. Amounts are in minor units (cents).
    LimitsInit {
        #[arg(long, default_value = "USD")]
        currency: String,
        /// The most one payment may be, in minor units.
        #[arg(long, default_value_t = 5_000)]
        per_payment: u64,
        /// The most in a day, in minor units. A week is five days' worth and a month twenty.
        #[arg(long, default_value_t = 20_000)]
        per_day: u64,
        /// The most payments in a day. A week is five days' worth and a month twenty.
        #[arg(long, default_value_t = 10)]
        count_per_day: u64,
        /// Where to write it. Default: standard output.
        #[arg(long, short)]
        out: Option<PathBuf>,
        /// Replace `--out` if it exists.
        #[arg(long)]
        force: bool,
    },
    /// The community's cards.
    Cards {
        #[command(subcommand)]
        command: CardsCommands,
    },
    /// Which groups' members may spend with a card.
    Groups {
        #[command(subcommand)]
        command: GroupsCommands,
    },
    /// A card's payments, each with the member and group it was for.
    Transactions {
        card_id: String,
        /// Only this group's.
        #[arg(long)]
        group: Option<String>,
    },
    /// Approve or decline a payment waiting for a governor. Takes your step-up, bound to this
    /// one decision.
    Decide {
        card_id: String,
        /// The payment's reference, as `transactions` shows it.
        reference: String,
        #[arg(value_parser = ["approve", "decline"])]
        decision: String,
    },
}

#[derive(Subcommand)]
pub enum CardsCommands {
    /// The cards you govern.
    List,
    /// Enrol a card at the community's VTA, its owner the community. Answers the provider's
    /// page where the card is entered: the number goes there, never here. Waits for approval.
    Enrol {
        #[arg(long)]
        label: String,
        /// The rail that holds the card (for example `dev.simulated`, or a provider's).
        #[arg(long)]
        rail: String,
        /// The card's limits, a JSON file (`limits-init` writes one).
        #[arg(long)]
        limits: PathBuf,
        /// Where the provider returns the cardholder, for a rail that links an account
        /// (Stripe Link). It must equal an address the VTA's operator listed, exactly. Needed
        /// when the VTA lists several.
        #[arg(long)]
        redirect_uri: Option<String>,
    },
    /// Finish a card that links an account at its provider (Stripe Link). Only the governor
    /// who enrolled it can: they choose the account. Open the page `cards enrol` (or `cards
    /// list`) gave you, approve there, and your browser is sent to another page. Give this
    /// command that page's whole address: it is asked for without showing it, because it
    /// carries a one-time code. Do it at once, the code soon expires. Takes your step-up.
    Authorize {
        card_id: String,
        /// Read the address from a file, or `-` for stdin, not a prompt.
        #[arg(long, value_name = "PATH|-")]
        address_file: Option<PathBuf>,
    },
    /// Replace a card's limits. Waits for approval.
    Limits {
        card_id: String,
        limits: PathBuf,
        /// Whether a member paying as themselves (their wallet or agent) is asked for their
        /// approval device: `off`, `always`, or `above:<minor units>:<currency>` (for
        /// example `above:2500:USD`). Absent leaves the card's setting as it is.
        #[arg(long, value_parser = parse_member_step_up)]
        member_step_up: Option<serde_json::Value>,
    },
    /// Stop a card at once: no payment from this moment, and its unused credentials revoked.
    Freeze {
        card_id: String,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Lift a freeze. Waits for approval.
    Unfreeze { card_id: String },
    /// Remove a card, and every group's use of it. Waits for approval.
    Delete { card_id: String },
}

#[derive(Subcommand)]
pub enum GroupsCommands {
    /// Open a card to a group's members, or replace the terms of a group it is open to. Waits
    /// for approval.
    Open {
        card_id: String,
        group_id: String,
        /// The group's limits, a JSON file. They count only this group's payments; the card's
        /// own limits still count everything.
        #[arg(long)]
        limits: PathBuf,
        /// Sellers the group may pay. Repeat for several; absent, any seller whose identity
        /// verified.
        #[arg(long = "seller")]
        sellers: Vec<String>,
        /// How many days the group may use the card.
        #[arg(long, default_value_t = 90)]
        days: i64,
        /// Whether the group's members paying as themselves are asked for their approval
        /// device: `off` (the default), `always`, or `above:<minor units>:<currency>`. The
        /// card's own setting applies as well.
        #[arg(long, value_parser = parse_member_step_up)]
        member_step_up: Option<serde_json::Value>,
    },
    /// End a group's use of a card at once.
    Close { card_id: String, group_id: String },
}

pub fn run_limits_init(command: PaymentsCommands) -> CliResult {
    let PaymentsCommands::LimitsInit {
        currency,
        per_payment,
        per_day,
        count_per_day,
        out,
        force,
    } = command
    else {
        unreachable!("only `limits-init` is answered offline");
    };
    let policy = starting_limits(&currency, per_payment, per_day, count_per_day)?;
    let text = serde_json::to_string_pretty(&policy)? + "\n";
    match out {
        None => print!("{text}"),
        Some(path) => {
            if path.exists() && !force {
                return Err(
                    format!("{} exists; pass --force to replace it", path.display()).into(),
                );
            }
            std::fs::write(&path, text)?;
            eprintln!("wrote {}", path.display());
        }
    }
    Ok(())
}

/// One currency's limits: a week five days' worth and a month twenty.
fn starting_limits(
    currency: &str,
    per_payment: u64,
    per_day: u64,
    count_per_day: u64,
) -> CliResult<Value> {
    let currency = currency.to_ascii_uppercase();
    if currency.len() != 3 || !currency.chars().all(|c| c.is_ascii_uppercase()) {
        return Err(format!("{currency} is not an ISO 4217 code (three letters)").into());
    }
    if per_payment > per_day {
        return Err("one payment may not be more than a day allows".into());
    }
    Ok(json!({ "lines": [{
        "currency": currency,
        "perPayment": per_payment,
        "day": { "amount": per_day, "count": count_per_day },
        "week": { "amount": per_day * 5, "count": count_per_day * 5 },
        "month": { "amount": per_day * 20, "count": count_per_day * 20 },
    }] }))
}

fn read_json(path: &PathBuf) -> CliResult<Value> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    Ok(serde_json::from_str(&text).map_err(|e| format!("{} is not JSON: {e}", path.display()))?)
}

pub async fn run(
    command: PaymentsCommands,
    keyring_key: &str,
    target: &VtcTarget,
    transport: TransportChoice,
) -> CliResult {
    if matches!(command, PaymentsCommands::LimitsInit { .. }) {
        return run_limits_init(command);
    }
    let vtc = vtc_target::connect_for_tasks(keyring_key, target, transport).await?;
    let outcome = run_command(command, &vtc, &target.base, keyring_key).await;
    vtc.client.shutdown().await;
    outcome
}

// ── Rendering ───────────────────────────────────────────────────────────────

fn money(amount: &Value) -> String {
    let minor = amount["amount"].as_u64().unwrap_or(0);
    let currency = amount["currency"].as_str().unwrap_or("");
    format!("{}.{:02} {currency}", minor / 100, minor % 100)
}

fn print_card(card: &Value) {
    let status = card["status"].as_str().unwrap_or("");
    let status = match status {
        "active" => format!("{GREEN}{status}{RESET}"),
        "frozen" | "removed" => format!("{RED}{status}{RESET}"),
        _ => format!("{YELLOW}{status}{RESET}"),
    };
    let number = match (card["brand"].as_str(), card["lastFour"].as_str()) {
        (Some(b), Some(l)) => format!("{b} ···· {l}"),
        (None, Some(l)) => format!("···· {l}"),
        _ => "not yet entered".into(),
    };
    println!(
        "{BOLD}{}{RESET}  {DIM}{}{RESET}  {number}  {status}",
        card["label"].as_str().unwrap_or(""),
        card["cardId"].as_str().unwrap_or("")
    );
    for line in card["policy"]["lines"].as_array().into_iter().flatten() {
        let c = line["currency"].as_str().unwrap_or("");
        let m = |v: &Value| money(&json!({ "amount": v, "currency": c }));
        println!(
            "    {c}: {} a payment, {} / {} a day, {} a month",
            m(&line["perPayment"]),
            m(&line["day"]["amount"]),
            line["day"]["count"],
            m(&line["month"]["amount"]),
        );
    }
    if let Some(url) = card["ownerActionUrl"].as_str() {
        println!(
            "    {YELLOW}not linked yet{RESET}: approve at the provider's page:\n      {}\n{}",
            terminal_safe(url),
            finish_words(card["cardId"].as_str().unwrap_or(""))
        );
    }
    for g in card["groups"].as_array().into_iter().flatten() {
        println!(
            "    open to {BOLD}{}{RESET} until {}",
            g["groupId"].as_str().unwrap_or(""),
            g["notAfter"].as_str().unwrap_or("")
        );
    }
    if let Some(f) = card["freeze"].as_object() {
        println!(
            "    {RED}frozen{RESET} by {} at {}",
            f.get("by").and_then(Value::as_str).unwrap_or(""),
            f.get("at").and_then(Value::as_str).unwrap_or("")
        );
    }
}

fn print_payment(row: &Value) {
    let p = &row["payment"];
    let state = p["state"].as_str().unwrap_or("");
    let state = if state == "awaitingApproval" {
        format!("{YELLOW}waiting for a governor{RESET}")
    } else {
        state.to_string()
    };
    println!(
        "{}  {BOLD}{}{RESET}  {}  {state}",
        p["requestedAt"].as_str().unwrap_or(""),
        p.get("amount").map(money).unwrap_or_default(),
        p["seller"]["displayName"]
            .as_str()
            .or(p["seller"]["id"].as_str())
            .unwrap_or("")
    );
    println!(
        "    {DIM}{} · group {} · member's reference {} · {}{RESET}",
        row["member"].as_str().unwrap_or(""),
        row["groupId"].as_str().unwrap_or(""),
        row["memberReference"].as_str().unwrap_or(""),
        p["reference"].as_str().unwrap_or("")
    );
}

fn card_of<R: serde::Serialize>(reply: &R) -> CliResult<Value> {
    Ok(serde_json::to_value(reply)?["card"].clone())
}

// ── Commands ────────────────────────────────────────────────────────────────

async fn run_command(
    command: PaymentsCommands,
    vtc: &Connected,
    base: &str,
    keyring_key: &str,
) -> CliResult {
    let key = crate::access::signing_key(keyring_key)?;
    let c = &vtc.client;
    let fail = |e| refusal(vtc, e);
    match command {
        PaymentsCommands::LimitsInit { .. } => unreachable!("answered offline in `run`"),
        PaymentsCommands::Cards { command } => match command {
            CardsCommands::List => {
                let listed = c.payments_cards_list(&key).await.map_err(fail)?;
                if is_json_output() {
                    return Ok(print_json(&listed)?);
                }
                let v = serde_json::to_value(&listed)?;
                let cards = v["cards"].as_array().cloned().unwrap_or_default();
                if cards.is_empty() {
                    println!(
                        "no cards you govern. Enrol one with `{} payments cards enrol`.",
                        bin_name()
                    );
                }
                cards.iter().for_each(print_card);
                Ok(())
            }
            CardsCommands::Enrol {
                label,
                rail,
                limits,
                redirect_uri,
            } => {
                let policy = read_json(&limits)?;
                let enrolled = c
                    .payments_cards_enrol(&label, &rail, policy, redirect_uri.as_deref(), &key)
                    .await
                    .map_err(fail)?;
                if is_json_output() {
                    return Ok(print_json(&enrolled)?);
                }
                let v = serde_json::to_value(&enrolled)?;
                print_card(&v["card"]);
                if let Some(url) = v["ownerActionUrl"].as_str() {
                    println!(
                        "\nEnter the card at the provider's page — the number goes there, \
                         never to the community:\n  {url}"
                    );
                    if v["card"]["status"] == "pending" {
                        println!(
                            "{}",
                            finish_words(v["card"]["cardId"].as_str().unwrap_or(""))
                        );
                    }
                }
                Ok(())
            }
            CardsCommands::Authorize {
                card_id,
                address_file,
            } => authorize(vtc, base, &card_id, address_file.as_deref(), &key).await,
            CardsCommands::Limits {
                card_id,
                limits,
                member_step_up,
            } => {
                let policy = read_json(&limits)?;
                let r = c
                    .payments_cards_limits(&card_id, policy, member_step_up, &key)
                    .await
                    .map_err(fail)?;
                show(&r, "limits changed")
            }
            CardsCommands::Freeze { card_id, reason } => {
                let r = c
                    .payments_cards_freeze(&card_id, reason.as_deref(), &key)
                    .await
                    .map_err(fail)?;
                if is_json_output() {
                    return Ok(print_json(&r)?);
                }
                let v = serde_json::to_value(&r)?;
                println!(
                    "{RED}frozen{RESET}: {} unused credential(s) revoked",
                    v["credentialsRevoked"]
                );
                print_card(&v["card"]);
                Ok(())
            }
            CardsCommands::Unfreeze { card_id } => {
                let r = c
                    .payments_cards_unfreeze(&card_id, &key)
                    .await
                    .map_err(fail)?;
                show(&r, "freeze lifted")
            }
            CardsCommands::Delete { card_id } => {
                let r = c
                    .payments_cards_delete(&card_id, &key)
                    .await
                    .map_err(fail)?;
                show(&r, "card removed")
            }
        },
        PaymentsCommands::Groups { command } => match command {
            GroupsCommands::Open {
                card_id,
                group_id,
                limits,
                sellers,
                days,
                member_step_up,
            } => {
                if !(1..=366).contains(&days) {
                    return Err("--days is 1 to 366".into());
                }
                // `days` is 1 to 366 (checked above), so the cast cannot wrap.
                let span = std::time::Duration::from_secs(days.unsigned_abs() * 86_400);
                let not_after =
                    affinidi_time::format_rfc3339_secs(std::time::SystemTime::now() + span)
                        .map_err(|e| e.to_string())?;
                let sellers = if sellers.is_empty() {
                    json!({ "kind": "anyVerified" })
                } else {
                    json!({ "kind": "only", "sellers": sellers })
                };
                let r = c
                    .payments_groups_open(
                        GroupOpening {
                            card_id: &card_id,
                            group_id: &group_id,
                            policy: read_json(&limits)?,
                            sellers,
                            not_after: &not_after,
                            member_step_up,
                        },
                        &key,
                    )
                    .await
                    .map_err(fail)?;
                show(&r, "open to the group")
            }
            GroupsCommands::Close { card_id, group_id } => {
                let r = c
                    .payments_groups_close(&card_id, &group_id, &key)
                    .await
                    .map_err(fail)?;
                show(&r, "closed to the group")
            }
        },
        PaymentsCommands::Transactions { card_id, group } => {
            let mut rows = Vec::new();
            let mut cursor: Option<String> = None;
            loop {
                let page = c
                    .payments_transactions_list(
                        &card_id,
                        group.as_deref(),
                        cursor.as_deref(),
                        Some(100),
                        &key,
                    )
                    .await
                    .map_err(fail)?;
                let v = serde_json::to_value(&page)?;
                rows.extend(v["payments"].as_array().cloned().unwrap_or_default());
                match v["nextCursor"].as_str() {
                    Some(next) => cursor = Some(next.to_string()),
                    None => break,
                }
            }
            if is_json_output() {
                return Ok(print_json(&json!({ "payments": rows }))?);
            }
            if rows.is_empty() {
                println!("no payments");
            }
            rows.iter().for_each(print_payment);
            Ok(())
        }
        PaymentsCommands::Decide {
            card_id,
            reference,
            decision,
        } => {
            let r = c
                .payments_decide(&card_id, &reference, decision == "approve", &key)
                .await
                .map_err(fail)?;
            if is_json_output() {
                return Ok(print_json(&r)?);
            }
            print_payment(&serde_json::to_value(&r)?["payment"]);
            Ok(())
        }
    }
}

fn finish_words(card_id: &str) -> String {
    format!(
        "\nIf it links an account (Stripe Link), your browser is then sent to another page. \
         Copy that page's whole address and finish at once:\n  {} payments cards authorize {}",
        bin_name(),
        terminal_safe(card_id)
    )
}

/// `cards authorize`: hand the community what the provider returned to the governor's browser.
/// The gesture is made and the same request sent again within the one command, so the address
/// is asked for once and kept nowhere.
async fn authorize(
    vtc: &Connected,
    base: &str,
    card_id: &str,
    address_file: Option<&std::path::Path>,
    key: &vtc_client::HolderKey,
) -> CliResult {
    use vta_cli_common::commands::payments::{read_returned_address, returned_authorization};
    // Standard input cannot give both the address and the gesture's answer code.
    if address_file == Some(std::path::Path::new("-"))
        && !std::io::IsTerminal::is_terminal(&std::io::stdin())
    {
        return Err(
            "your step-up is answered on standard input: give the address with \
                    `--address-file <path>`, or at the prompt"
                .into(),
        );
    }
    let address = read_returned_address(address_file)?;
    let (state, code) = returned_authorization(&address)?;
    for attempt in 0..2 {
        match vtc
            .client
            .payments_cards_authorize(card_id, &state, &code, key)
            .await
        {
            Ok(r) => {
                let linked = card_of(&r)?["status"] == "active";
                return show(
                    &r,
                    if linked {
                        "card linked"
                    } else {
                        "not linked yet"
                    },
                );
            }
            Err(e) => match vtc_client::git_ns::step_up_request(&e) {
                Some(req) if attempt == 0 => {
                    crate::git::make_gesture(&vtc.client, base, &req, key).await?;
                }
                _ => return Err(refusal(vtc, e)),
            },
        }
    }
    Err("the step-up was not completed; nothing was sent to the provider".into())
}

fn show<R: serde::Serialize>(reply: &R, done: &str) -> CliResult {
    if is_json_output() {
        return Ok(print_json(reply)?);
    }
    println!("{GREEN}{done}{RESET}");
    print_card(&card_of(reply)?);
    Ok(())
}

/// The code a refusal carries, when it is one of the community card tasks' own.
fn declared_code(err: &VtcError) -> Option<&'static str> {
    let text = match err {
        VtcError::Http { body, .. } => body.as_str(),
        VtcError::Refused { document } => document.as_str(),
        VtcError::NotFound { code, .. } => code.as_str(),
        _ => return None,
    };
    [
        wire::task::CARDS_ENROL,
        wire::task::CARDS_AUTHORIZE,
        wire::task::GROUPS_OPEN,
        wire::task::DECIDE,
        wire::task::PAY,
    ]
    .into_iter()
    .flat_map(wire::declared)
    .map(|d| d.code)
    .find(|c| text.contains(&format!("\"{c}\"")) || text == *c)
}

fn suggested_fix(code: &str) -> Option<String> {
    let bin = bin_name();
    Some(match code {
        "payments:walletUnavailable" => format!(
            "the community's VTA was not reached, or `[payments]` is not configured on the \
             VTC. A freeze or a close still holds at the community; send it again once the VTA \
             answers. Check the link with:\n  {bin} status"
        ),
        "payments:instrumentNotFound" => format!(
            "no card you govern has this identifier. List the ones you do:\n  {bin} payments \
             cards list"
        ),
        "payments:groupNotFound" => {
            "no group of this community has this identifier: find it on the console's Groups \
             page."
                .into()
        }
        "payments:notApprovable" => format!(
            "that payment is not waiting for a decision. See where it stands:\n  {bin} \
             payments transactions <card-id>"
        ),
        "payments:cardDataRefused" => "the request carried what reads as a card number, and \
             nothing was stored or sent. A card number is only ever entered at the provider's \
             page that enrolling answers."
            .into(),
        "payments:authorizationRefused" | "payments:railUnavailable" => format!(
            "the account was not linked, and that code cannot be used again. If the card is still \
             pending, this shows the provider's page to approve at again:\n  {bin} payments cards \
             list"
        ),
        "payments:redirectRequired" => "the community's VTA lists several return addresses for \
             this rail. Ask its operator which one to use, and name it with `--redirect-uri`."
            .into(),
        "payments:redirectNotAllowed" => "`--redirect-uri` must equal an address the VTA's \
             operator listed for this rail, character for character. A rail that links no \
             account takes none."
            .into(),
        _ => return None,
    })
}

fn refusal(vtc: &Connected, err: VtcError) -> Box<dyn std::error::Error> {
    if let VtcError::Parked { action_id, message } = &err {
        return format!(
            "{message}\n  This change takes another administrator's approval. Nothing more to \
             send: it runs when the approval lands. Follow it with `{bin} actions show \
             {action_id}`.",
            bin = bin_name()
        )
        .into();
    }
    let text = err.to_string();
    if let Some(fix) = declared_code(&err).and_then(suggested_fix) {
        return format!("{fix}\n({text})").into();
    }
    if text.contains("stepUpRequest") || text.contains("passkey gesture") {
        return format!(
            "{YELLOW}the VTC needs a passkey gesture from {} first{RESET}: approve it in the admin \
             console, then run the same command again.\n({text})",
            vtc.client_did
        )
        .into();
    }
    format!("the VTC refused {}: {text}", vtc.client_did).into()
}

/// `--member-step-up`: `off`, `always`, or `above:<minor units>:<currency>`, as the
/// `MemberStepUp` the community reads (CONVENTIONS rule 11).
fn parse_member_step_up(s: &str) -> Result<serde_json::Value, String> {
    match s {
        "off" | "always" => Ok(json!({ "mode": s })),
        _ => {
            let mut parts = s.splitn(3, ':');
            let (Some("above"), Some(amount), Some(currency)) =
                (parts.next(), parts.next(), parts.next())
            else {
                return Err("off, always, or above:<minor units>:<currency>".into());
            };
            let amount: u64 = amount
                .parse()
                .map_err(|_| "the amount is whole minor units (2500 is 25.00 USD)".to_string())?;
            let currency = currency.to_ascii_uppercase();
            if currency.len() != 3 || !currency.bytes().all(|b| b.is_ascii_uppercase()) {
                return Err("the currency is a three-letter code, such as USD".into());
            }
            Ok(json!({ "mode": "above", "above": { "amount": amount, "currency": currency } }))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn member_step_up_reads_the_three_modes() {
        assert_eq!(
            parse_member_step_up("off").unwrap(),
            json!({ "mode": "off" })
        );
        assert_eq!(
            parse_member_step_up("above:2500:usd").unwrap(),
            json!({ "mode": "above", "above": { "amount": 2500, "currency": "USD" } })
        );
        assert!(parse_member_step_up("above:25.00:USD").is_err());
        assert!(parse_member_step_up("sometimes").is_err());
    }

    #[test]
    fn starting_limits_are_a_policy_the_schema_admits() {
        let policy = starting_limits("usd", 5_000, 20_000, 10).unwrap();
        assert_eq!(policy["lines"][0]["currency"], "USD");
        assert_eq!(policy["lines"][0]["month"]["amount"], 400_000);
        let body = json!({ "label": "Team", "railId": "dev.simulated", "policy": policy });
        assert!(wire::checked(wire::task::CARDS_ENROL, body).is_ok());
    }

    #[test]
    fn a_payment_larger_than_a_day_is_refused_offline() {
        assert!(starting_limits("USD", 30_000, 20_000, 10).is_err());
        assert!(starting_limits("US", 1, 2, 1).is_err());
    }

    #[test]
    fn a_wallet_refusal_names_what_to_do() {
        let err = VtcError::Refused {
            document: json!({ "payload": { "code": "payments:instrumentNotFound" } }).to_string(),
        };
        let code = declared_code(&err).unwrap();
        assert!(suggested_fix(code).unwrap().contains("payments cards list"));
    }
}
