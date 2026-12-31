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
        println!(
            "{}",
            crate::render::json_for_terminal(&serde_json::to_string_pretty(&policies)?)
        );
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
        println!(
            "{}",
            crate::render::json_for_terminal(&serde_json::to_string_pretty(&p)?)
        );
        return Ok(());
    }
    print_header(&p);
    println!("\n--- module ---\n{}", p.module);
    if !p.ext.is_null() {
        println!("--- ext ---");
        crate::render::print_json(&p.ext)?;
    }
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
        println!("  Purpose:   {d}");
    }
    println!("  Priority:  {}", p.priority);
    println!("  Enabled:   {}", if p.enabled { "yes" } else { "no" });
    println!("  Version:   {}", p.version);
    println!(
        "  Contexts:  {}",
        if p.applies_to.is_empty() {
            "all".to_string()
        } else {
            p.applies_to.join(", ")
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
