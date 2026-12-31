//! `… policy …` — raw Rego policy management over the canonical `policy/*`
//! Trust Tasks.
//!
//! This is the power-user surface: hand-authored Rego, for posture the
//! declarative approvals model cannot express. The common case — "this task
//! needs re-authentication / needs a human to approve" — belongs to
//! `… approvals …`, which writes one reserved row through this same family.
//!
//! Transport-agnostic: every call goes through the SDK's `rpc_tt`, so this
//! works on a VTA that advertises only DIDComm or TSP. The step-up policy
//! surface it replaces was REST-only in the SDK, which meant an operator on a
//! mediator-only VTA could not read the policy that was blocking them.

use vta_sdk::prelude::*;
use vta_sdk::protocols::policy_management::{
    DeletePolicyBody, ListPoliciesBody, PolicyModuleView, UpsertPolicyBody,
};
use vtc_client::election_disclosure::plain as shown;

/// `policy list` — enumerate stored policy modules.
pub async fn cmd_list(
    client: &VtaClient,
    context: Option<String>,
    enabled_only: bool,
) -> Result<(), Box<dyn std::error::Error>> {
    // `policy/list/0.3` pages by cursor; follow it to the end so the listing
    // shown is the whole policy set, never a first page that reads as all of it.
    let mut policies = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = client
            .list_policies({
                let mut body = ListPoliciesBody::new(enabled_only);
                body.context_id = context.clone();
                body.cursor = cursor.take();
                body
            })
            .await?;
        policies.extend(page.policies);
        match page.next_cursor {
            Some(next) => cursor = Some(next),
            None => break,
        }
    }

    if crate::render::is_json_output() {
        crate::render::print_json(&policies)?;
        return Ok(());
    }

    if policies.is_empty() {
        println!("No policies stored.");
        return Ok(());
    }

    println!(
        "{:<24} {:<8} {:<8} {:<7} NAME",
        "ID", "PRIORITY", "ENABLED", "VERSION"
    );
    for p in &policies {
        println!(
            "{:<24} {:<8} {:<8} {:<7} {}",
            shown(&truncate(&p.id, 24)),
            p.priority,
            if p.enabled { "yes" } else { "no" },
            p.version,
            shown(&p.name)
        );
    }
    Ok(())
}

/// `policy show <id>` — print one policy module, Rego and all.
pub async fn cmd_show(client: &VtaClient, id: &str) -> Result<(), Box<dyn std::error::Error>> {
    let p = client.get_policy(id).await?.policy;
    if crate::render::is_json_output() {
        crate::render::print_json(&p)?;
        return Ok(());
    }
    print_policy(&p)
}

/// The module comes last: it is printed as it is, so a line in it may read like one of ours.
fn print_policy(p: &PolicyModuleView) -> Result<(), Box<dyn std::error::Error>> {
    print_header(p);
    if !p.ext.is_null() {
        println!("\n--- ext ---");
        crate::render::print_json(&p.ext)?;
    }
    println!("\n--- module ---");
    crate::render::print_data(&format!("{}\n", p.module));
    Ok(())
}

/// `policy upsert` — create or revise a hand-authored policy.
#[allow(clippy::too_many_arguments)]
pub async fn cmd_upsert(
    client: &VtaClient,
    id: Option<String>,
    name: String,
    module: String,
    description: Option<String>,
    contexts: Vec<String>,
    priority: Option<i32>,
    disabled: bool,
    expected_version: Option<u64>,
) -> Result<(), Box<dyn std::error::Error>> {
    let result = client
        .upsert_policy(UpsertPolicyBody {
            id,
            name,
            description,
            module,
            applies_to: contexts,
            priority,
            enabled: !disabled,
            expected_version,
            // Only the reserved approvals row carries `ext`, and the VTA
            // refuses it here — hand-authored Rego is not a declarative row.
            ext: serde_json::Value::Null,
        })
        .await?;

    println!(
        "Policy {} ({}):",
        if result.was_created {
            "created"
        } else {
            "updated"
        },
        shown(&result.policy.id)
    );
    print_header(&result.policy);
    Ok(())
}

/// `policy delete <id>` — remove a policy module.
pub async fn cmd_delete(
    client: &VtaClient,
    id: &str,
    expected_version: Option<u64>,
    reason: Option<String>,
) -> Result<(), Box<dyn std::error::Error>> {
    let result = client
        .delete_policy({
            let mut body = DeletePolicyBody::new(id.to_string());
            body.expected_version = expected_version;
            body.reason = reason;
            body
        })
        .await?;
    println!(
        "Deleted policy {} at {}",
        shown(&result.id),
        shown(&result.deleted_at)
    );
    Ok(())
}

fn print_header(p: &PolicyModuleView) {
    println!("  ID:        {}", shown(&p.id));
    println!("  Name:      {}", shown(&p.name));
    if let Some(d) = &p.description {
        println!("  Purpose:   {}", shown(d));
    }
    println!("  Priority:  {}", p.priority);
    println!("  Enabled:   {}", if p.enabled { "yes" } else { "no" });
    println!("  Version:   {}", p.version);
    println!(
        "  Contexts:  {}",
        if p.applies_to.is_empty() {
            "all".to_string()
        } else {
            shown(&p.applies_to.join(", "))
        }
    );
    println!("  Updated:   {}", shown(&p.updated_at));
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        return s.to_string();
    }
    let head: String = s.chars().take(max.saturating_sub(1)).collect();
    format!("{head}…")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nothing_of_ours_follows_the_module() {
        let module = "package x\n\n--- ext ---\n{}";
        let policy: PolicyModuleView = serde_json::from_value(serde_json::json!({
            "id": "p", "name": "n", "description": "d\n  Enabled:   no", "module": module,
            "appliesTo": ["c\n  Version:   9"], "priority": 1, "enabled": true, "version": 1,
            "createdAt": "2026-12-30T00:00:00Z", "updatedAt": "2026-12-30T00:00:00Z",
            "ext": { "k": "v" },
        }))
        .unwrap();
        for said in [
            crate::render::saved(|| print_policy(&policy).unwrap()),
            crate::render::overheard(|| print_policy(&policy).unwrap()),
        ] {
            let (ours, last) = said.split_once("\n--- module ---\n").unwrap();
            assert_eq!(last, format!("{module}\n"));
            assert!(ours.contains("--- ext ---\n{\n  \"k\": \"v\"\n}"), "{ours}");
            assert_eq!(ours.matches("\n  Enabled:").count(), 1, "{ours}");
            assert_eq!(ours.matches("\n  Version:").count(), 1, "{ours}");
        }
    }
}
