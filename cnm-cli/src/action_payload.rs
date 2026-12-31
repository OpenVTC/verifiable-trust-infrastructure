//! The payload of a parked action, whole.
//!
//! The summary an approver reads names the parts of the payload that its template points at. The
//! payload itself is what would run and what the match code is taken from, so it is shown too:
//! nothing in it goes unseen because no field names it.

use serde_json::Value;
use vta_cli_common::render::{BOLD, DIM, RESET, YELLOW, json_for_terminal};
use vta_cli_common::tell;

/// Print the payload of `action`, as JSON.
pub fn print(action: &Value) {
    let json = serde_json::to_string_pretty(&action["payload"]).unwrap_or_default();
    tell!("  {DIM}payload, whole:{RESET}");
    for line in json_for_terminal(&json).lines() {
        tell!("    {line}");
    }
    tell!();
}

/// Print an action whose description this program cannot vouch for: who asks, the task, and the
/// payload, but none of the description.
pub fn print_undescribed(action: &Value) {
    let s = |k: &str| json_for_terminal(&action[k].to_string());
    tell!();
    tell!("  {BOLD}An action this program cannot describe{RESET}");
    tell!("  {DIM}action:   {RESET} {}", s("actionId"));
    tell!("  {DIM}task:     {RESET} {}", s("typeUri"));
    tell!("  {DIM}requester:{RESET} {}", s("requester"));
    tell!("  {DIM}status:   {RESET} {}", s("status"));
    print(action);
}

/// Say why the description is not shown.
pub fn print_unknown(why: &vtc_client::actions::UnknownTemplate) {
    tell!("  {YELLOW}! {why}{RESET}");
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use vta_cli_common::render::overheard;

    #[test]
    fn every_member_is_shown_and_none_makes_a_line_of_ours() {
        let action = json!({ "payload": {
            "subject": "did:key:z6MkA\n  ! approved\u{1b}[2J\u{202e}",
            "notNamedByAnyField": true,
        } });
        let shown = overheard(|| print(&action));
        assert!(shown.contains("\"notNamedByAnyField\": true"), "{shown}");
        assert!(
            shown.contains("z6MkA\\n  ! approved\\u001b[2J\\u202e"),
            "{shown}"
        );
        assert_eq!(shown.lines().count(), 6, "{shown}");
    }
}
