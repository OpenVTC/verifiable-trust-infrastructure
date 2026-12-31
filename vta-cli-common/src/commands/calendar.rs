//! `pnm calendar …` — the member's calendar the VTA keeps (`vta/calendar/*/0.1`,
//! VTI-CAL-001 – 071).
//!
//! `list` shows the events you registered for (`mine`, read from each community as your
//! membership identifier there) and those you hold only a notification of (`notified`), across
//! every trust context you have standing in. `sync` reads the communities now; `settings`
//! turns reading on or off per context and sets default reminders and quiet hours; `alerts`
//! sets one event's own reminders; `feeds` manages private iCalendar subscriptions; `export`
//! writes an `.ics` file and the receipts kept; `polls` lets the VTA answer a community's
//! scheduling polls from your calendar — find-a-time (VTI-CAL-062 – 066).
//!
//! A refusal whose fix is another command prints that command (workspace rule: operator
//! errors suggest the fix).

use serde_json::{Value, json};
use vta_sdk::error::VtaError;
use vta_sdk::prelude::*;
use vta_sdk::trust_tasks as tt;

use crate::render::{
    BOLD, CYAN, DIM, GREEN, RESET, YELLOW, is_json_output, print_json, shown_json,
};

type CmdResult = Result<(), Box<dyn std::error::Error>>;

/// The local part of a declared refusal's code (`…:eventNotHeld` → `eventNotHeld`).
fn local_code(e: &VtaError) -> Option<&str> {
    e.rejection_code()
        .map(|c| c.rsplit_once(':').map_or(c, |(_, l)| l))
}

/// The command that fixes a refusal, when the operator's intent maps to one.
fn fix_for(code: &str, context: Option<&str>) -> Option<String> {
    let ctx = context.unwrap_or("<context>");
    Some(match code {
        "syncOff" => format!(
            "Busy times and poll answers come from the synced calendar. Turn reading on first:\n    \
             pnm calendar settings update --context {ctx} --sync on"
        ),
        "eventNotHeld" => format!(
            "The calendar does not hold that event yet. Read your communities, then list:\n    \
             pnm calendar sync --context {ctx}\n    pnm calendar list --context {ctx}"
        ),
        "limitReached" => "Revoke a feed you no longer use first:\n    \
             pnm calendar feeds list\n    pnm calendar feeds revoke <feed-id>"
            .to_string(),
        "expiryInvalid" => {
            "A feed expires after now and within a year, e.g. --expires 90d".to_string()
        }
        "alreadyRevoked" => {
            "Nothing to do; `pnm calendar feeds create` makes a new one.".to_string()
        }
        "feedNotFound" => {
            "List the feeds you may see:\n    pnm calendar feeds list --include-revoked".to_string()
        }
        "quietHoursInvalid" => "Quiet hours take HH:MM times and an IANA zone, e.g.\n    \
             --quiet 22:00-07:00 --time-zone Europe/Berlin"
            .to_string(),
        "rangeInvalid" => "`--to` must come after `--from` (at most 400 days later).".to_string(),
        "contextUnknown" => "`--also-count` names only contexts this VTA holds that you have \
             standing in:\n    pnm contexts list"
            .to_string(),
        _ => return None,
    })
}

/// Pass `r` through, adding the fix to a refusal that has one.
fn explain<T>(
    r: Result<T, VtaError>,
    context: Option<&str>,
) -> Result<T, Box<dyn std::error::Error>> {
    match r {
        Ok(v) => Ok(v),
        Err(e) => {
            if let Some(fix) = local_code(&e).and_then(|c| fix_for(c, context)) {
                Err(format!("{e}\n  {fix}").into())
            } else {
                Err(Box::new(e))
            }
        }
    }
}

async fn call(
    client: &VtaClient,
    uri: &str,
    payload: Value,
    context: Option<&str>,
) -> Result<Value, Box<dyn std::error::Error>> {
    let timeout = if uri == tt::TASK_VTA_CALENDAR_SYNC_0_1 {
        120
    } else {
        20
    };
    explain(
        client.dispatch_trust_task(uri, payload, timeout).await,
        context,
    )
}

/// A duration such as `90d`, `12h` or `30m`, in seconds. Signed, as it always
/// was: a negative span is sent (an expiry already past) for the VTA to refuse.
fn parse_span(s: &str) -> Result<i64, String> {
    let (n, unit) = s.split_at(s.len().saturating_sub(1));
    let n: i64 = n
        .parse()
        .map_err(|_| format!("`{s}` is not a duration like 90d, 12h or 30m"))?;
    let unit = match unit {
        "d" => 86_400,
        "h" => 3_600,
        "m" => 60,
        _ => return Err(format!("`{s}` is not a duration like 90d, 12h or 30m")),
    };
    n.checked_mul(unit)
        .ok_or_else(|| format!("`{s}` is too long"))
}

/// `expiresAt` for a span from `now`, as chrono's
/// `to_rfc3339_opts(SecondsFormat::Secs, true)` wrote it.
fn expires_at(now: std::time::SystemTime, span: &str) -> Result<String, String> {
    crate::time_fmt::shift(now, parse_span(span)?)
        .and_then(|at| vta_sdk::tt_time::rfc3339_secs(at).ok())
        .ok_or_else(|| format!("`{span}` is too long"))
}

/// Options for `calendar list`.
#[derive(Debug, Clone, Default)]
pub struct ListOptions {
    pub contexts: Vec<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub tiers: Vec<String>,
    pub limit: Option<u32>,
    pub cursor: Option<String>,
}

/// `list` → `vta/calendar/list/0.4`.
pub async fn cmd_calendar_list(client: &VtaClient, opts: &ListOptions) -> CmdResult {
    let mut req = json!({});
    if !opts.contexts.is_empty() {
        req["contextIds"] = json!(opts.contexts);
    }
    if let Some(f) = &opts.from {
        req["from"] = json!(f);
    }
    if let Some(t) = &opts.to {
        req["to"] = json!(t);
    }
    if !opts.tiers.is_empty() {
        req["tiers"] = json!(opts.tiers);
    }
    if let Some(l) = opts.limit {
        req["limit"] = json!(l);
    }
    if let Some(c) = &opts.cursor {
        req["cursor"] = json!(c);
    }
    let ctx = opts.contexts.first().map(String::as_str);
    let resp = call(client, tt::TASK_VTA_CALENDAR_LIST_0_4, req, ctx).await?;
    if is_json_output() {
        return Ok(print_json(&resp)?);
    }
    let resp = shown_json(&resp);
    let items = resp["items"].as_array().cloned().unwrap_or_default();
    if items.is_empty() {
        println!("Nothing in the calendar for this range.");
        if opts.tiers.is_empty() || opts.tiers.iter().any(|t| t == "mine") {
            println!(
                "{DIM}Registered events appear once the communities are read: \
                 `pnm calendar sync`.{RESET}"
            );
        }
    } else {
        println!();
        for item in &items {
            println!("  {}", entry_line(item));
        }
        println!();
    }
    if let Some(c) = resp["nextCursor"].as_str() {
        println!("{DIM}More remain: pass --cursor {c}{RESET}");
    }
    Ok(())
}

fn entry_line(item: &Value) -> String {
    let tier = item["tier"].as_str().unwrap_or("?");
    let start = item
        .pointer("/period/startsAt")
        .and_then(Value::as_str)
        .unwrap_or("?");
    let title = item
        .pointer("/event/title")
        .or_else(|| item.pointer("/actionItem/title"))
        .and_then(Value::as_str)
        .unwrap_or("(notified)");
    let mut flags = Vec::new();
    if item["hosting"].as_bool() == Some(true) {
        flags.push("hosting".into());
    }
    if let Some(s) = item.pointer("/actionItem/status").and_then(Value::as_str) {
        flags.push(format!("action item, {s}"));
    }
    if item["overlaps"].as_bool() == Some(true) {
        flags.push(format!("{YELLOW}overlaps{RESET}"));
    }
    if let Some(s) = item["registrationStatus"].as_str() {
        flags.push(s.to_string());
    }
    if item["withdrawn"].as_bool() == Some(true) {
        flags.push("withdrawn".into());
    }
    format!(
        "{CYAN}{start}{RESET}  {BOLD}{title}{RESET}  {DIM}[{tier}] {} · {} · {}{}{RESET}",
        item["contextId"].as_str().unwrap_or("?"),
        item["community"]
            .as_str()
            .or_else(|| item["host"].as_str())
            .unwrap_or("?"),
        item["eventId"].as_str().unwrap_or("?"),
        if flags.is_empty() {
            String::new()
        } else {
            format!(" · {}", flags.join(", "))
        },
    )
}

/// `sync` → `vta/calendar/sync/0.1`.
pub async fn cmd_calendar_sync(client: &VtaClient, context: Option<&str>) -> CmdResult {
    let mut req = json!({});
    if let Some(c) = context {
        req["contextId"] = json!(c);
    }
    let resp = call(client, tt::TASK_VTA_CALENDAR_SYNC_0_1, req, context).await?;
    if is_json_output() {
        return Ok(print_json(&resp)?);
    }
    let resp = shown_json(&resp);
    let results = resp["results"].as_array().cloned().unwrap_or_default();
    if results.is_empty() {
        println!(
            "No community was read: no context with reading on holds a membership credential.\n\
             {DIM}Turn reading on with `pnm calendar settings update --context <id> --sync on`.{RESET}"
        );
    }
    for r in &results {
        println!(
            "  {} {}  {DIM}{}{}{}{RESET}",
            r["status"].as_str().unwrap_or("?"),
            r["community"].as_str().unwrap_or("?"),
            r["contextId"].as_str().unwrap_or("?"),
            r["changed"]
                .as_u64()
                .map_or(String::new(), |n| format!(" · {n} changed")),
            r["code"]
                .as_str()
                .map_or(String::new(), |c| format!(" · {c}")),
        );
    }
    Ok(())
}

/// `settings show` → `vta/calendar/settings/show/0.1`.
pub async fn cmd_calendar_settings_show(client: &VtaClient, context: &str) -> CmdResult {
    let resp = call(
        client,
        tt::TASK_VTA_CALENDAR_SETTINGS_SHOW_0_1,
        json!({ "contextId": context }),
        Some(context),
    )
    .await?;
    if is_json_output() {
        return Ok(print_json(&resp)?);
    }
    let resp = shown_json(&resp);
    print_settings(&resp["settings"]);
    Ok(())
}

fn print_settings(s: &Value) {
    println!();
    println!(
        "  {BOLD}{}{RESET}  sync {}",
        s["contextId"].as_str().unwrap_or("?"),
        if s["sync"].as_bool() == Some(true) {
            "on"
        } else {
            "off"
        }
    );
    println!(
        "  default reminders (minutes before): {}",
        s["defaultReminderMinutes"]
    );
    match s.get("quietHours") {
        Some(q) if !q.is_null() => println!(
            "  quiet hours {}–{} {}",
            q["startsAt"].as_str().unwrap_or("?"),
            q["endsAt"].as_str().unwrap_or("?"),
            q["timeZone"].as_str().unwrap_or("?")
        ),
        _ => println!("  {DIM}no quiet hours{RESET}"),
    }
    println!();
}

/// Options for `calendar settings update`.
#[derive(Debug, Clone, Default)]
pub struct SettingsUpdate {
    pub sync: Option<bool>,
    pub default_reminders: Option<Vec<u32>>,
    /// `HH:MM-HH:MM`; `Some("")` or `Some("none")` clears quiet hours.
    pub quiet: Option<String>,
    pub time_zone: Option<String>,
}

/// `settings update` → `vta/calendar/settings/update/0.1`.
pub async fn cmd_calendar_settings_update(
    client: &VtaClient,
    context: &str,
    upd: &SettingsUpdate,
) -> CmdResult {
    let mut req = json!({ "contextId": context });
    if let Some(s) = upd.sync {
        req["sync"] = json!(s);
    }
    if let Some(d) = &upd.default_reminders {
        req["defaultReminderMinutes"] = json!(d);
    }
    if let Some(q) = &upd.quiet {
        if q.is_empty() || q == "none" {
            req["quietHours"] = Value::Null;
        } else {
            let (a, b) = q
                .split_once('-')
                .ok_or("--quiet takes HH:MM-HH:MM, or `none` to clear")?;
            let Some(tz) = &upd.time_zone else {
                return Err(
                    "--quiet needs --time-zone (an IANA zone such as Europe/Berlin)".into(),
                );
            };
            req["quietHours"] = json!({ "startsAt": a, "endsAt": b, "timeZone": tz });
        }
    }
    let resp = call(
        client,
        tt::TASK_VTA_CALENDAR_SETTINGS_UPDATE_0_1,
        req,
        Some(context),
    )
    .await?;
    if is_json_output() {
        return Ok(print_json(&resp)?);
    }
    let resp = shown_json(&resp);
    println!("{GREEN}\u{2713}{RESET} Settings saved.");
    print_settings(&resp["settings"]);
    Ok(())
}

/// `polls show` → `vta/calendar/polls/settings/show/0.1`: the communities whose scheduling
/// polls the VTA answers for you in `context`.
pub async fn cmd_calendar_polls_show(client: &VtaClient, context: &str) -> CmdResult {
    let resp = call(
        client,
        tt::TASK_VTA_CALENDAR_POLLS_SETTINGS_SHOW_0_1,
        json!({ "contextId": context }),
        Some(context),
    )
    .await?;
    if is_json_output() {
        return Ok(print_json(&resp)?);
    }
    let resp = shown_json(&resp);
    let choices = resp["choices"].as_array().cloned().unwrap_or_default();
    println!();
    if choices.is_empty() {
        println!(
            "  {DIM}Your VTA answers no community's polls in {context}. Turn it on with\n    \
             pnm calendar polls set --context {context} --community <did> --on{RESET}"
        );
    }
    for c in &choices {
        print_poll_choice(c);
    }
    println!();
    Ok(())
}

fn print_poll_choice(c: &Value) {
    let on = c["enabled"].as_bool() == Some(true);
    println!(
        "  {}{}{RESET}  {}",
        if on { GREEN } else { DIM },
        if on { "answers" } else { "off" },
        c["community"].as_str().unwrap_or("?")
    );
    if let Some(also) = c["alsoCount"].as_array().filter(|a| !a.is_empty()) {
        let names: Vec<&str> = also.iter().filter_map(Value::as_str).collect();
        println!("        {DIM}also counting {}{RESET}", names.join(", "));
    }
}

/// `polls set` → `vta/calendar/polls/settings/set/0.1`: let the VTA answer `community`'s
/// scheduling polls from your calendar, or stop it (VTI-CAL-062). Only one answer per time
/// leaves the VTA, and your own answer always wins.
pub async fn cmd_calendar_polls_set(
    client: &VtaClient,
    context: &str,
    community: &str,
    enabled: bool,
    also_count: &[String],
) -> CmdResult {
    let mut req = json!({ "contextId": context, "community": community, "enabled": enabled });
    if !also_count.is_empty() {
        req["alsoCount"] = json!(also_count);
    }
    let resp = call(
        client,
        tt::TASK_VTA_CALENDAR_POLLS_SETTINGS_SET_0_1,
        req,
        Some(context),
    )
    .await?;
    if is_json_output() {
        return Ok(print_json(&resp)?);
    }
    let resp = shown_json(&resp);
    if enabled {
        println!(
            "{GREEN}\u{2713}{RESET} Your VTA will answer this community's scheduling polls from \
             your calendar. Answering one yourself always wins."
        );
    } else {
        println!(
            "{GREEN}\u{2713}{RESET} Your VTA no longer answers this community's polls; answers \
             already given stand."
        );
    }
    print_poll_choice(&resp["choice"]);
    Ok(())
}

/// `alerts set` → `vta/calendar/alerts/set/0.1`. An empty `minutes` means no reminders.
pub async fn cmd_calendar_alerts_set(
    client: &VtaClient,
    context: &str,
    community: &str,
    event_id: &str,
    minutes: &[u32],
) -> CmdResult {
    let resp = call(
        client,
        tt::TASK_VTA_CALENDAR_ALERTS_SET_0_1,
        json!({
            "contextId": context,
            "community": community,
            "eventId": event_id,
            "reminderMinutes": minutes,
        }),
        Some(context),
    )
    .await?;
    if is_json_output() {
        return Ok(print_json(&resp)?);
    }
    if minutes.is_empty() {
        println!("{GREEN}\u{2713}{RESET} No reminders for {BOLD}{event_id}{RESET}.");
    } else {
        println!(
            "{GREEN}\u{2713}{RESET} Reminders for {BOLD}{event_id}{RESET}: {minutes:?} minutes before."
        );
    }
    Ok(())
}

/// `alerts clear` → `vta/calendar/alerts/clear/0.1`.
pub async fn cmd_calendar_alerts_clear(
    client: &VtaClient,
    context: &str,
    community: &str,
    event_id: &str,
) -> CmdResult {
    let resp = call(
        client,
        tt::TASK_VTA_CALENDAR_ALERTS_CLEAR_0_1,
        json!({ "contextId": context, "community": community, "eventId": event_id }),
        Some(context),
    )
    .await?;
    if is_json_output() {
        return Ok(print_json(&resp)?);
    }
    let resp = shown_json(&resp);
    if resp["changed"].as_bool() == Some(true) {
        println!(
            "{GREEN}\u{2713}{RESET} {event_id} follows the context's default reminders again."
        );
    } else {
        println!("{event_id} had no reminders of its own.");
    }
    Ok(())
}

/// Options for `calendar feeds create`.
#[derive(Debug, Clone, Default)]
pub struct FeedCreate {
    pub contexts: Vec<String>,
    pub label: Option<String>,
    pub detail: Option<String>,
    pub tiers: Vec<String>,
    pub expires: String,
}

/// `feeds create` → `vta/calendar/feeds/create/0.1`. The URL is printed once.
pub async fn cmd_calendar_feeds_create(client: &VtaClient, opts: &FeedCreate) -> CmdResult {
    let expires = expires_at(affinidi_time::now(), &opts.expires)?;
    let mut req = json!({ "contextIds": opts.contexts, "expiresAt": expires });
    if let Some(l) = &opts.label {
        req["label"] = json!(l);
    }
    if let Some(d) = &opts.detail {
        req["detail"] = json!(d);
    }
    if !opts.tiers.is_empty() {
        req["tiers"] = json!(opts.tiers);
    }
    let ctx = opts.contexts.first().map(String::as_str);
    let resp = call(client, tt::TASK_VTA_CALENDAR_FEEDS_CREATE_0_1, req, ctx).await?;
    if is_json_output() {
        return Ok(print_json(&resp)?);
    }
    let resp = shown_json(&resp);
    println!(
        "{GREEN}\u{2713}{RESET} Feed {BOLD}{}{RESET} expires {}.",
        resp["feed"]["feedId"].as_str().unwrap_or("?"),
        resp["feed"]["expiresAt"].as_str().unwrap_or("?")
    );
    println!();
    println!("  {}", resp["url"].as_str().unwrap_or("?"));
    println!();
    println!(
        "{YELLOW}This address is the credential and is shown only now.{RESET} Give it to your \
         calendar application and keep it nowhere else; anyone holding it reads the feed until \
         `pnm calendar feeds revoke`."
    );
    Ok(())
}

/// `feeds list` → `vta/calendar/feeds/list/0.1`.
pub async fn cmd_calendar_feeds_list(client: &VtaClient, include_revoked: bool) -> CmdResult {
    let resp = call(
        client,
        tt::TASK_VTA_CALENDAR_FEEDS_LIST_0_1,
        json!({ "includeRevoked": include_revoked }),
        None,
    )
    .await?;
    if is_json_output() {
        return Ok(print_json(&resp)?);
    }
    let resp = shown_json(&resp);
    let items = resp["items"].as_array().cloned().unwrap_or_default();
    if items.is_empty() {
        println!("No feeds. `pnm calendar feeds create --context <id>` makes one.");
    }
    for f in &items {
        println!(
            "  {CYAN}{}{RESET}  {BOLD}{}{RESET}  {DIM}{} · expires {} · last read {} ({} reads){}{RESET}",
            f["feedId"].as_str().unwrap_or("?"),
            f["label"].as_str().unwrap_or(""),
            f["detail"].as_str().unwrap_or("?"),
            f["expiresAt"].as_str().unwrap_or("?"),
            f["lastFetchedAt"].as_str().unwrap_or("never"),
            f["fetchCount"].as_u64().unwrap_or(0),
            if f.get("revokedAt").is_some_and(|v| !v.is_null()) {
                " · revoked"
            } else {
                ""
            },
        );
    }
    Ok(())
}

/// `feeds revoke` → `vta/calendar/feeds/revoke/0.1`.
pub async fn cmd_calendar_feeds_revoke(client: &VtaClient, feed_id: &str) -> CmdResult {
    let resp = call(
        client,
        tt::TASK_VTA_CALENDAR_FEEDS_REVOKE_0_1,
        json!({ "feedId": feed_id }),
        None,
    )
    .await?;
    if is_json_output() {
        return Ok(print_json(&resp)?);
    }
    println!(
        "{GREEN}\u{2713}{RESET} Feed {BOLD}{feed_id}{RESET} revoked; its address reads nothing from now on."
    );
    Ok(())
}

/// `export` → `vta/calendar/export/0.1`: the iCalendar object to `out` (`-` for stdout), and
/// the receipts, exactly as received, to `receipts_out` when given.
pub async fn cmd_calendar_export(
    client: &VtaClient,
    contexts: &[String],
    out: &str,
    receipts_out: Option<&str>,
) -> CmdResult {
    let mut req = json!({ "includeReceipts": receipts_out.is_some() });
    if !contexts.is_empty() {
        req["contextIds"] = json!(contexts);
    }
    let ctx = contexts.first().map(String::as_str);
    let resp = call(client, tt::TASK_VTA_CALENDAR_EXPORT_0_1, req, ctx).await?;
    if is_json_output() {
        return Ok(print_json(&resp)?);
    }
    let ics = resp["ics"].as_str().unwrap_or_default();
    if out == "-" {
        crate::render::print_data(ics);
    } else {
        std::fs::write(out, ics)?;
        println!("{GREEN}\u{2713}{RESET} Wrote {out}.");
    }
    if let Some(path) = receipts_out {
        // As received: the receipts' proofs cover these bytes (VTI-CAL-030).
        std::fs::write(path, serde_json::to_vec_pretty(&resp["receipts"])?)?;
        println!("{GREEN}\u{2713}{RESET} Wrote the receipts to {path}.");
        if let Some(c) = resp["nextCursor"].as_str() {
            println!(
                "{DIM}More receipts remain (cursor {c}); pass `--json` to `pnm calendar export` to see them.{RESET}"
            );
        }
    }
    Ok(())
}

// ─── invitations from people hosting events (`vta/events/invited/*`, VTI-PEV-032 – 036) ──

/// The command that fixes a refusal of an invited task, when there is one.
fn invited_fix(code: &str, context: &str) -> Option<String> {
    Some(match code {
        "notFound" => format!(
            "No invitation from that host for that event is held here. List what is held:\n    \
             pnm calendar invited list --context {context}"
        ),
        "invitationWithdrawn" => {
            "The host withdrew this invitation; there is nothing to open or answer.".to_string()
        }
        "noMatchingProtocol" => "The invited identifier and the host share no transport, so \
             nothing was sent. The identifier's DID document has to advertise a transport \
             the host also does."
            .to_string(),
        "hostUnreachable" => "The host did not answer. Run the same command again: an answer \
             resends the same document, so the host sees it once."
            .to_string(),
        _ => return None,
    })
}

async fn invited_call(
    client: &VtaClient,
    uri: &str,
    payload: Value,
    context: &str,
) -> Result<Value, Box<dyn std::error::Error>> {
    match client.dispatch_trust_task(uri, payload, 60).await {
        Ok(v) => Ok(v),
        Err(e) => match local_code(&e).and_then(|c| invited_fix(c, context)) {
            Some(fix) => Err(format!("{e}\n  {fix}").into()),
            None => Err(Box::new(e)),
        },
    }
}

/// `invited list` → `vta/events/invited/list/0.1`: the invitations held in `context`. Sends
/// nothing to any host.
pub async fn cmd_calendar_invited_list(
    client: &VtaClient,
    context: &str,
    states: &[String],
) -> CmdResult {
    let mut req = json!({ "contextId": context });
    if !states.is_empty() {
        req["states"] = json!(states);
    }
    let resp = invited_call(client, tt::TASK_VTA_EVENTS_INVITED_LIST_0_1, req, context).await?;
    if is_json_output() {
        return Ok(print_json(&resp)?);
    }
    let resp = shown_json(&resp);
    let items = resp["items"].as_array().cloned().unwrap_or_default();
    if items.is_empty() {
        println!("{DIM}No invitations held in {context}.{RESET}");
        return Ok(());
    }
    for i in items {
        let opened = if i["opened"] == true {
            ""
        } else {
            " (unopened)"
        };
        let reg = i["registration"]
            .as_str()
            .map(|r| format!(" {GREEN}{r}{RESET}"))
            .unwrap_or_default();
        println!(
            "{BOLD}{}{RESET} from {CYAN}{}{RESET} — {}{opened}{reg}",
            i["eventId"].as_str().unwrap_or_default(),
            i["host"].as_str().unwrap_or_default(),
            i["state"].as_str().unwrap_or_default(),
        );
        println!(
            "  {DIM}to {}{RESET}",
            i["invitee"].as_str().unwrap_or_default()
        );
    }
    if let Some(c) = resp["nextCursor"].as_str() {
        println!("{DIM}More remain (cursor {c}).{RESET}");
    }
    Ok(())
}

/// `invited show` → `vta/events/invited/show/0.1`: open an invitation. The VTA reads the event
/// from its host as the invited identifier, so the host learns it was opened.
pub async fn cmd_calendar_invited_show(
    client: &VtaClient,
    context: &str,
    host: &str,
    event_id: &str,
) -> CmdResult {
    let req = json!({ "contextId": context, "host": host, "eventId": event_id });
    let resp = invited_call(client, tt::TASK_VTA_EVENTS_INVITED_SHOW_0_1, req, context).await?;
    if is_json_output() {
        return Ok(print_json(&resp)?);
    }
    let resp = shown_json(&resp);
    let e = &resp["event"];
    println!("{BOLD}{}{RESET}", e["title"].as_str().unwrap_or_default());
    println!(
        "  {} {}",
        e["when"]["start"].as_str().unwrap_or_default(),
        e["when"]["timeZone"].as_str().unwrap_or_default()
    );
    if let Some(s) = resp["registration"]["status"].as_str() {
        println!("  {GREEN}You are {s}.{RESET}");
    } else {
        println!(
            "  {YELLOW}Not answered.{RESET} Answer with:\n    pnm calendar invited respond \
             --context {context} --host {host} {event_id} going"
        );
    }
    Ok(())
}

/// Options for `invited respond`.
#[derive(Debug, Clone, Default)]
pub struct RespondOptions {
    pub context: String,
    pub host: String,
    pub event_id: String,
    /// `going`, `maybe` or `withdraw`.
    pub answer: String,
    pub guests: Option<u32>,
    pub display_name: Option<String>,
}

/// `invited respond` → `vta/events/invited/respond/0.1`: answer as the invited identifier. Run
/// under one idempotency key, so a retry after a lost reply sends the same document.
pub async fn cmd_calendar_invited_respond(client: &VtaClient, o: &RespondOptions) -> CmdResult {
    let mut req = json!({ "contextId": o.context, "host": o.host, "eventId": o.event_id,
                          "answer": o.answer });
    if let Some(g) = o.guests {
        req["guests"] = json!(g);
    }
    if let Some(n) = &o.display_name {
        req["displayName"] = json!(n);
    }
    let resp = client
        .idempotent(|| {
            client.dispatch_trust_task(tt::TASK_VTA_EVENTS_INVITED_RESPOND_0_1, req.clone(), 60)
        })
        .await;
    let resp = match resp {
        Ok(v) => v,
        Err(e) => {
            return match local_code(&e).and_then(|c| invited_fix(c, &o.context)) {
                Some(fix) => Err(format!("{e}\n  {fix}").into()),
                None => Err(Box::new(e)),
            };
        }
    };
    if is_json_output() {
        return Ok(print_json(&resp)?);
    }
    let resp = shown_json(&resp);
    println!(
        "{GREEN}\u{2713}{RESET} {} — you are {}. The host's reply is kept as a receipt.",
        resp["event"]["title"].as_str().unwrap_or_default(),
        resp["registration"]["status"].as_str().unwrap_or_default()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, UNIX_EPOCH};

    /// `feeds create --expires` writes `expiresAt` as chrono's
    /// `to_rfc3339_opts(Secs, true)` did: whole seconds, `Z`.
    #[test]
    fn expires_at_writes_chronos_form() {
        // 2026-12-13T05:00:00.750Z
        let now = UNIX_EPOCH + Duration::new(1_797_138_000, 750_000_000);
        assert_eq!(expires_at(now, "90d").unwrap(), "2027-03-13T05:00:00Z");
        assert_eq!(expires_at(now, "12h").unwrap(), "2026-12-13T17:00:00Z");
        assert_eq!(expires_at(now, "30m").unwrap(), "2026-12-13T05:30:00Z");
        // Signed, as chrono's spans were: sent, and the VTA refuses it.
        assert_eq!(expires_at(now, "-1h").unwrap(), "2026-12-13T04:00:00Z");
        assert_eq!(expires_at(now, "+1h").unwrap(), "2026-12-13T06:00:00Z");
        for bad in ["", "d", "90", "90w", "1.5h", "x1d"] {
            assert!(expires_at(now, bad).is_err(), "{bad:?}");
        }
        // chrono panicked here; now it is refused.
        assert!(expires_at(now, &format!("{}d", i64::MAX)).is_err());
        assert!(expires_at(now, "99999999d").is_err());
    }
}
