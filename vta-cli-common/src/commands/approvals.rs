//! `… approvals …` — which tasks need an additional human decision.
//!
//! One surface over the reserved declarative policy row: the rules, the named
//! approver sets, and what a given task actually requires. Everything here is a
//! read-modify-write of that one row through the canonical `policy/{get,upsert}`
//! tasks, carrying `expectedVersion` so two operators editing at once get a
//! conflict rather than a silent last-writer-wins.
//!
//! # The Rego is generated here
//!
//! Canonical `policy/upsert` treats `module` as client-authored, so these
//! commands run [`vta_sdk::approvals::synthesize_rego`] over the rules and send
//! the result alongside them. The VTA re-derives and byte-compares. That is why
//! there is no `--module` escape hatch on this surface: a declarative row whose
//! Rego said something other than its rules would make everything printed here
//! a lie. Hand-authored Rego belongs to `… policy upsert`.

use crate::render::shown;
use std::collections::BTreeMap;

use vta_sdk::approvals::same_act::{SameAct, When, contained_elsewhere};
use vta_sdk::approvals::versions::{
    ConsentTerms, IrreconcilableRules, first_irreconcilable, irreconcilable_rules, is_same_task,
    rules_holding, strictest_consent,
};
use vta_sdk::approvals::{
    ApprovalRule, ApproverSets, DECLARATIVE_POLICY_ID, DECLARATIVE_POLICY_NAME,
    DECLARATIVE_POLICY_PRIORITY, EXT_KEY_APPROVER_SETS, EXT_KEY_RULES, Requires,
    is_compromise_revocation, synthesize_rego, validate,
};
use vta_sdk::error::VtaError;
use vta_sdk::prelude::*;
use vta_sdk::protocols::policy_management::{ListPoliciesBody, PolicyModuleView, UpsertPolicyBody};

type CmdResult = Result<(), Box<dyn std::error::Error>>;

/// The declarative row as the CLI holds it: the model plus the version it was
/// read at, so a write can be conditional on nothing having moved underneath.
struct Model {
    rules: Vec<ApprovalRule>,
    approver_sets: ApproverSets,
    /// Version of the stored row; `0` when there is no row yet.
    version: u64,
    /// Pairs of rules that already conflicted when the row was read.
    conflicts: Vec<IrreconcilableRules>,
}

async fn load(client: &VtaClient) -> Result<Model, Box<dyn std::error::Error>> {
    match client.get_policy(DECLARATIVE_POLICY_ID).await {
        Ok(resp) => {
            let ext = &resp.policy.ext;
            let rules: Vec<ApprovalRule> = ext
                .get(EXT_KEY_RULES)
                .cloned()
                .map(serde_json::from_value)
                .transpose()?
                .unwrap_or_default();
            let approver_sets: ApproverSets = ext
                .get(EXT_KEY_APPROVER_SETS)
                .cloned()
                .map(serde_json::from_value)
                .transpose()?
                .unwrap_or_default();
            Ok(Model {
                conflicts: irreconcilable_rules(&rules, &approver_sets),
                rules,
                approver_sets,
                version: resp.policy.version,
            })
        }
        // No row yet: an empty model, which is also the shipping default (a VTA
        // that has never had an approval rule gates nothing).
        //
        // This surface is Trust-Task-only, and the framework defines no
        // `notFound` code — the absent row arrives as `taskFailed` carrying
        // `details.reason: "not_found"`, which the SDK maps back to this
        // variant. Before it did, this arm could not fire and *every* command
        // here failed on a fresh VTA, `require` included: the first rule was
        // uncreatable because `require` reads the row before writing it. If a
        // change to that mapping strands this arm again, the same lockout
        // returns silently.
        Err(VtaError::NotFound(_)) => Ok(Model {
            rules: Vec::new(),
            approver_sets: BTreeMap::new(),
            version: 0,
            conflicts: Vec::new(),
        }),
        Err(e) => Err(e.into()),
    }
}

/// Validate locally, then write the row back conditionally on `version`.
///
/// Validating client-side first is not a shortcut around the server's check —
/// the VTA validates too, and its answer is the one that counts. It is so an
/// operator sees the same sentence without a round trip, and so a mistyped set
/// name is caught before it is sent.
async fn save(client: &VtaClient, model: Model) -> CmdResult {
    validate(&model.rules, &model.approver_sets)?;
    refuse_new_conflicts(&model)?;
    let module = synthesize_rego(&model.rules);
    client
        .upsert_policy(UpsertPolicyBody {
            id: Some(DECLARATIVE_POLICY_ID.to_string()),
            name: DECLARATIVE_POLICY_NAME.to_string(),
            description: None,
            module,
            applies_to: vec![],
            priority: Some(DECLARATIVE_POLICY_PRIORITY),
            enabled: true,
            expected_version: Some(model.version),
            ext: serde_json::json!({
                EXT_KEY_RULES: model.rules,
                EXT_KEY_APPROVER_SETS: model.approver_sets,
            }),
        })
        .await?;
    Ok(())
}

/// Refuse a change that leaves two rules holding one task which no one approval
/// can satisfy: the VTA would refuse that task from then on.
///
/// Only a pair the change brings about. One that was there before must not stand
/// in the way of the edits that resolve it.
fn refuse_new_conflicts(model: &Model) -> CmdResult {
    match irreconcilable_rules(&model.rules, &model.approver_sets)
        .into_iter()
        .find(|pair| !model.conflicts.contains(pair))
    {
        Some(pair) => Err(shown(&pair.to_string()).into()),
        None => Ok(()),
    }
}

/// `approvals list` — the rules and the sets they draw on.
pub async fn cmd_list(client: &VtaClient) -> CmdResult {
    let model = load(client).await?;
    render_model(&model.rules, &model.approver_sets)
}

/// Print the declarative model — the rules and the sets they draw on.
///
/// Shared with the **offline** `vta approvals list` break-glass, which reads the
/// same row straight from fjall when the wire path is unreachable. One renderer
/// on purpose: an operator diagnosing a lockout is comparing what the offline
/// command prints against what they remember `pnm approvals list` printing, and
/// two implementations of "what does this VTA require" would eventually disagree
/// at exactly the moment that comparison matters most.
pub fn render_model(rules: &[ApprovalRule], approver_sets: &ApproverSets) -> CmdResult {
    if crate::render::is_json_output() {
        crate::render::print_json(&serde_json::json!({
            "rules": rules,
            "approverSets": approver_sets,
        }))?;
        return Ok(());
    }

    if rules.is_empty() {
        println!("No approval rules — every task runs on the caller's own authority.");
    } else {
        println!("Approval rules (each holds every version of its task):");
        for rule in rules {
            println!("  {}", shown(&rule.task_type));
            match rule.requires {
                Requires::Reauth => {
                    println!("      requires  re-authentication (AAL2) by the caller");
                }
                Requires::Consent => {
                    println!(
                        "      requires  consent — {} approval(s) from set `{}`{}",
                        rule.effective_min_approvals(),
                        shown(rule.approver_set.as_deref().unwrap_or("?")),
                        if rule.effective_exclude_requester() {
                            ", requester excluded"
                        } else {
                            ""
                        }
                    );
                }
            }
            if !rule.contexts.is_empty() {
                println!("      contexts  {}", shown(&rule.contexts.join(", ")));
            }
        }
        for pair in irreconcilable_rules(rules, approver_sets) {
            println!(
                "\n  The task is refused where both apply: {}",
                shown(&pair.to_string())
            );
        }
    }

    if !approver_sets.is_empty() {
        println!("\nApprover sets:");
        for (name, members) in approver_sets {
            println!("  {name}", name = shown(name));
            for did in members {
                println!("      {did}", did = shown(did));
            }
        }
    }
    Ok(())
}

/// `approvals require <task-uri> …` — add or replace the rule for a task type.
///
/// Replaces rather than appends when a rule with the same task type and the same
/// scope already exists: an operator saying "acl/grant needs consent" after
/// saying "acl/grant needs reauth" means the second, and appending would produce
/// two overlapping guards that `validate` refuses anyway.
pub async fn cmd_require(
    client: &VtaClient,
    task_type: String,
    requires: Requires,
    approver_set: Option<String>,
    min_approvals: Option<u32>,
    exclude_requester: bool,
    contexts: Vec<String>,
) -> CmdResult {
    let mut model = load(client).await?;

    let rule = ApprovalRule {
        task_type: task_type.clone(),
        requires,
        approver_set,
        min_approvals,
        // Only send the flag when set: `Some(false)` and `None` mean the same
        // thing, and the rule shape refuses consent-only members on a reauth
        // rule, so an unconditional `Some(false)` would make `--reauth` fail.
        exclude_requester: exclude_requester.then_some(true),
        contexts: contexts.clone(),
    };

    model
        .rules
        .retain(|r| !(r.task_type == task_type && r.contexts == contexts));
    model.rules.push(rule);

    save(client, model).await?;
    println!(
        "Approval rule set for {task_type}.",
        task_type = shown(&task_type)
    );
    Ok(())
}

/// `approvals remove <task-uri>` — drop the rule(s) for a task type.
pub async fn cmd_remove(
    client: &VtaClient,
    task_type: String,
    contexts: Option<Vec<String>>,
) -> CmdResult {
    let mut model = load(client).await?;
    let before = model.rules.len();
    model.rules.retain(|r| {
        r.task_type != task_type || contexts.as_ref().is_some_and(|c| &r.contexts != c)
    });
    if model.rules.len() == before {
        return Err(format!("no approval rule for {task_type}").into());
    }
    let still: Vec<String> = model
        .rules
        .iter()
        .filter(|r| is_same_task(&r.task_type, &task_type))
        .map(|r| r.task_type.clone())
        .collect();
    save(client, model).await?;
    println!(
        "Approval rule removed for {task_type}.",
        task_type = shown(&task_type)
    );
    if !still.is_empty() {
        println!(
            "The task is still held by the rule(s) for {}: a rule holds every version of its task.",
            shown(&still.join(", "))
        );
    }
    Ok(())
}

/// `approvals approvers add <set> <did>`.
pub async fn cmd_approver_add(client: &VtaClient, set: String, did: String) -> CmdResult {
    let mut model = load(client).await?;
    let members = model.approver_sets.entry(set.clone()).or_default();
    if members.contains(&did) {
        println!(
            "{did} is already in `{set}`.",
            did = shown(&did),
            set = shown(&set)
        );
        return Ok(());
    }
    members.push(did.clone());
    save(client, model).await?;
    println!(
        "Added {did} to approver set `{set}`.",
        did = shown(&did),
        set = shown(&set)
    );
    Ok(())
}

/// `approvals approvers remove <set> <did>`.
///
/// Refuses a removal that would leave a rule unsatisfiable, rather than letting
/// the set quietly fall below a threshold and discovering it at the next gated
/// request. Server-side `validate` refuses it too; this is the same rule stated
/// early and in the operator's own terms.
pub async fn cmd_approver_remove(client: &VtaClient, set: String, did: String) -> CmdResult {
    let mut model = load(client).await?;
    let Some(members) = model.approver_sets.get_mut(&set) else {
        return Err(format!("no approver set `{set}`").into());
    };
    let before = members.len();
    members.retain(|m| m != &did);
    if members.len() == before {
        return Err(format!("{did} is not in approver set `{set}`").into());
    }
    if members.is_empty() {
        model.approver_sets.remove(&set);
    }
    save(client, model).await?;
    println!(
        "Removed {did} from approver set `{set}`.",
        did = shown(&did),
        set = shown(&set)
    );
    Ok(())
}

/// `approvals explain <task-uri>` — what does this task require, and can it be
/// satisfied?
///
/// The question that made this whole surface necessary: a `pnm contexts create`
/// failed with `auth:step_up_required`, and the policy the operator was reading
/// was not the policy that fired. This answers from the rules that decide.
pub async fn cmd_explain(
    client: &VtaClient,
    task_type: String,
    context: Option<String>,
) -> CmdResult {
    let model = load(client).await?;
    let ctx = context.as_deref().unwrap_or("default");

    // What the VTA decides by (VTI-APV-001, VTI-APV-010): for every version of
    // the task, the rule that applies in `ctx`, and the strictest of those.
    let held = Held::by(&model, &task_type, ctx);
    // Under which other names it is held only sometimes, and where not at all.
    let sometimes = held_sometimes(&model, &task_type, ctx);
    let elsewhere = match held.rules.is_empty() {
        true => Vec::new(),
        false => contained_elsewhere(&task_type, model.rules.iter().map(|r| r.task_type.as_str())),
    };
    // A caller that may read the rules may read the policies; if not, say so.
    let by_name = policies_naming(client, &task_type).await;

    // JSON under --json or off a terminal, like every read (#2588).
    if crate::render::is_json_output() {
        crate::render::print_json(&serde_json::json!({
            "taskType": task_type,
            "context": ctx,
            "requires": held.requires(),
            "rules": held.rules,
            "conflict": held.conflict.as_ref().map(ToString::to_string),
            // Another version asks for a re-authentication: see `REAUTH_TOO`.
            "reauthUnlessApprovedByAnother": held.reauth_too,
            "sameAct": sometimes.iter().map(|(act, rules)| serde_json::json!({
                "task": act.also,
                "when": act.when.to_string(),
                "rules": rules,
            })).collect::<Vec<_>>(),
            "notHeldIn": elsewhere,
            // `null`: the policies could not be read.
            "decidedByName": by_name.as_ref().ok().map(|named| named.iter().map(|p| {
                serde_json::json!({ "policy": p.id, "priority": p.priority })
            }).collect::<Vec<_>>()),
        }))?;
        return Ok(());
    }
    println!("{task_type}", task_type = shown(&task_type));
    println!("  context: {ctx}", ctx = shown(ctx));
    match &held.requirement {
        None if held.conflict.is_some() => {}
        None => {
            println!("  requires: nothing — no rule names this task");
            println!(
                "\n  (a hand-authored policy could still gate it; `{} policy list` shows those)",
                crate::render::bin_name()
            );
        }
        Some(Requirement::Reauth) => {
            println!("  requires: re-authentication (AAL2) by the caller");
        }
        Some(Requirement::Consent(terms)) => {
            let set = &terms.approver_set;
            let min = terms.min_approvals;
            println!(
                "  requires: consent — {min} approval(s) from set `{set}`{}",
                if terms.exclude_requester {
                    ", requester excluded"
                } else {
                    ""
                },
                set = shown(set)
            );
            if held.reauth_too {
                println!("  {REAUTH_TOO}");
            }
            match model.approver_sets.get(set) {
                None => println!(
                    "  approvers: set `{set}` is NOT DEFINED — this task can never run",
                    set = shown(set)
                ),
                Some(m) if (m.len() as u32) < min => println!(
                    "  approvers: {} member(s) — fewer than the {min} required, so this task \
                     can never run",
                    m.len()
                ),
                Some(m) => {
                    println!("  approvers:");
                    for did in m {
                        println!("      {did}", did = shown(did));
                    }
                }
            }
        }
    }
    if let Some(conflict) = &held.conflict {
        println!(
            "  requires: what nobody can give, so this task is refused — {}",
            shown(&conflict.to_string())
        );
    }
    let bare = task_type.split('#').next().unwrap_or(&task_type);
    if held.rules.iter().any(|r| r.task_type != bare) {
        println!("  held by the rule(s) for:");
        for rule in &held.rules {
            println!("      {}", shown(&rule.task_type));
        }
        println!(
            "    A rule holds every version of its task, whichever it names, and other tasks that \
             always do the\n    same. A VTA older than this {} may hold only the version named.",
            crate::render::bin_name()
        );
    }
    for (act, rules) in &sometimes {
        println!("  {}, also held by the rule(s) for:", act.when);
        for rule in rules {
            println!("      {} ({})", shown(&rule.task_type), one_rule(rule));
        }
    }
    for task in &elsewhere {
        println!(
            "  not held: `{task}{}` does this too, on the way to its own work, and no rule holds it",
            if task.ends_with('/') { "*" } else { "" }
        );
    }
    match &by_name {
        Ok(named) => {
            for policy in named {
                println!(
                    "  policy `{}` (priority {}) names this task: where it decides a request, it is \
                     taken at its\n    word. No policy or rule below it is asked, nor about \
                     another version or another name of the task",
                    shown(&policy.id),
                    policy.priority
                );
            }
        }
        Err(e) => println!(
            "  policies: could not be read ({}), so one that decides this task by name is not shown",
            shown(&e.to_string())
        ),
    }
    if matches!(held.requirement, Some(Requirement::Reauth)) {
        println!(
            "\n  Satisfy it by elevating this session, then re-running the command.\n  \
             Remove the requirement with:"
        );
        for rule in &held.rules {
            println!(
                "    {} approvals remove {}",
                crate::render::bin_name(),
                shown(&rule.task_type)
            );
        }
    }
    Ok(())
}

/// What a consent requirement becomes beside a rule that asks for a
/// re-authentication ([`vta_sdk::approvals::versions::beside_reauth`]).
const REAUTH_TOO: &str = "and re-authentication (AAL2), which another rule for this task asks \
     for: an approval by somebody else\n            stands in for it, the caller's own does not. \
     Where too few others are in the set,\n            the caller approves and re-authenticates";

/// The other names under which `task_type` is held only sometimes, with the
/// rules that then apply.
fn held_sometimes<'a>(
    model: &'a Model,
    task_type: &str,
    context: &str,
) -> Vec<(&'static SameAct, Vec<&'a ApprovalRule>)> {
    SameAct::of(task_type)
        .filter(|act| act.when != When::Always)
        .map(|act| (act, act.rules(&model.rules, context)))
        .filter(|(_, rules)| !rules.is_empty())
        .collect()
}

/// What `rule` asks for, in a few words.
fn one_rule(rule: &ApprovalRule) -> String {
    match ConsentTerms::of(rule) {
        Some(terms) => format!(
            "{} approval(s) from set `{}`",
            terms.min_approvals,
            shown(&terms.approver_set)
        ),
        None => "re-authentication".into(),
    }
}

/// The enabled hand-written policies whose source names `task_type` in this
/// version: any of them may decide it by name.
async fn policies_naming(
    client: &VtaClient,
    task_type: &str,
) -> Result<Vec<PolicyModuleView>, VtaError> {
    let mut out = Vec::new();
    let mut req = ListPoliciesBody::new(true);
    loop {
        let page = client.list_policies(req.clone()).await?;
        out.extend(
            page.policies
                .into_iter()
                .filter(|p| p.id != DECLARATIVE_POLICY_ID && names(&p.module, task_type)),
        );
        match page.next_cursor {
            Some(next) if req.cursor.as_ref() != Some(&next) => req.cursor = Some(next),
            _ => break,
        }
    }
    out.sort_by_key(|p| std::cmp::Reverse(p.priority));
    Ok(out)
}

/// Whether `source` writes out the Type URI `task_type`, and not a longer one.
fn names(source: &str, task_type: &str) -> bool {
    let bare = task_type.split('#').next().unwrap_or(task_type);
    source
        .match_indices(bare)
        .any(|(at, _)| !source[at + bare.len()..].starts_with(|c: char| c.is_ascii_digit()))
}

/// What a task requires, over every rule that holds it.
enum Requirement {
    Reauth,
    Consent(ConsentTerms),
}

/// The rules that hold a task in a context, and what they come to.
struct Held<'a> {
    rules: Vec<&'a ApprovalRule>,
    /// `None` when nothing holds it, or when two rules conflict.
    requirement: Option<Requirement>,
    /// Beside a consent the caller itself could give, a rule for another version
    /// asks for a re-authentication.
    reauth_too: bool,
    conflict: Option<IrreconcilableRules>,
}

impl<'a> Held<'a> {
    fn by(model: &'a Model, task_type: &str, context: &str) -> Self {
        let mut rules = rules_holding(&model.rules, task_type, context);
        for act in SameAct::of(task_type).filter(|act| act.when == When::Always) {
            rules.extend(act.rules(&model.rules, context));
        }
        let members = |name: &str| model.approver_sets.get(name).map(Vec::as_slice);
        // Held by its own step-up, and never by anybody's approval.
        let waits_on_nobody = is_compromise_revocation(task_type);
        let (consents, terms): (Vec<&ApprovalRule>, Vec<ConsentTerms>) = rules
            .iter()
            .filter(|_| !waits_on_nobody)
            .filter_map(|r| ConsentTerms::of(r).map(|t| (*r, t)))
            .unzip();
        let strictest = strictest_consent(&terms, members);
        let reauth_too = strictest.as_ref().is_some_and(|t| !t.exclude_requester)
            && rules.iter().any(|r| r.requires == Requires::Reauth);
        let conflict = match strictest {
            Some(_) => None,
            None => first_irreconcilable(&terms, members).map(|(a, b)| IrreconcilableRules {
                first: consents[a].clone(),
                second: consents[b].clone(),
            }),
        };
        let requirement = match strictest {
            Some(terms) => Some(Requirement::Consent(terms)),
            None if conflict.is_none() && !rules.is_empty() => Some(Requirement::Reauth),
            None => None,
        };
        Self {
            rules,
            requirement,
            reauth_too,
            conflict,
        }
    }

    fn requires(&self) -> Option<Requires> {
        match &self.requirement {
            Some(Requirement::Reauth) => Some(Requires::Reauth),
            Some(Requirement::Consent(_)) => Some(Requires::Consent),
            None if self.conflict.is_some() => Some(Requires::Consent),
            None => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const V3: &str = "https://trusttasks.org/spec/acl/grant/0.3";
    const V4: &str = "https://trusttasks.org/spec/acl/grant/0.4";

    fn model(rules: Vec<ApprovalRule>) -> Model {
        let approver_sets = ApproverSets::from([
            ("both".to_string(), vec!["did:a".into(), "did:b".into()]),
            ("one".to_string(), vec!["did:a".into()]),
            ("other".to_string(), vec!["did:c".into()]),
        ]);
        Model {
            conflicts: irreconcilable_rules(&rules, &approver_sets),
            rules,
            approver_sets,
            version: 1,
        }
    }

    #[test]
    fn a_change_that_makes_two_rules_conflict_is_refused() {
        let mut m = model(vec![ApprovalRule::consent(V3, "one")]);
        m.rules.push(ApprovalRule::consent(V4, "both"));
        assert!(refuse_new_conflicts(&m).is_ok(), "`one` meets `both`");
        m.rules.push(ApprovalRule::consent(V4, "other"));
        m.rules.remove(1);
        let why = refuse_new_conflicts(&m).unwrap_err().to_string();
        assert!(why.contains(V3) && why.contains(V4), "{why}");

        // A change to a set's members brings one about just as well.
        let mut m = model(vec![
            ApprovalRule::consent(V3, "one"),
            ApprovalRule::consent(V4, "both"),
        ]);
        m.approver_sets
            .insert("one".into(), vec!["did:a".into(), "did:c".into()]);
        assert!(refuse_new_conflicts(&m).is_err());
    }

    #[test]
    fn a_conflict_that_was_there_does_not_stand_in_the_way() {
        let mut m = model(vec![
            ApprovalRule::consent(V3, "one"),
            ApprovalRule::consent(V4, "other"),
        ]);
        assert_eq!(m.conflicts.len(), 1);
        m.rules.push(ApprovalRule::reauth(
            "https://trusttasks.org/spec/acl/show/0.3",
        ));
        assert!(refuse_new_conflicts(&m).is_ok());
    }

    #[test]
    fn explain_answers_for_the_same_act_under_another_name() {
        const GRANT: &str = "https://trusttasks.org/spec/acl/grant/0.3";
        const UPDATE: &str = "https://trusttasks.org/spec/acl/update/0.3";
        const PURGE: &str = "https://trusttasks.org/spec/vault/purge/0.1";
        const DELETE: &str = "https://trusttasks.org/spec/vault/delete/0.1";
        let model = model(vec![
            ApprovalRule::reauth(GRANT),
            ApprovalRule::reauth(DELETE),
        ]);
        let sometimes = |task: &str| -> Vec<String> {
            held_sometimes(&model, task, "default")
                .iter()
                .map(|(act, _)| format!("{} {}", act.also, act.when))
                .collect()
        };
        assert_eq!(sometimes(UPDATE), ["acl/grant when the change adds rights"]);
        assert!(Held::by(&model, UPDATE, "default").rules.is_empty());
        // A purge always deletes; a deletion does not always purge.
        assert!(sometimes(PURGE).is_empty());
        assert_eq!(
            Held::by(&model, PURGE, "default").requires(),
            Some(Requires::Reauth)
        );
        assert!(sometimes(GRANT).is_empty(), "no rule for acl/update");
    }

    #[test]
    fn a_policy_names_a_task_only_in_full() {
        let uri = "https://trusttasks.org/spec/acl/grant/0.3";
        assert!(names(&format!("typeUri == \"{uri}\""), uri));
        assert!(names(
            &format!("typeUri == \"{uri}\""),
            &format!("{uri}#request")
        ));
        assert!(!names(&format!("typeUri == \"{uri}1\""), uri));
        assert!(!names(
            "typeUri == \"https://trusttasks.org/spec/acl/grant/0.4\"",
            uri
        ));
    }

    #[test]
    fn explain_answers_for_every_version() {
        let m = model(vec![
            ApprovalRule::reauth(V3),
            ApprovalRule::consent(V4, "one"),
        ]);
        for asked in [V3, V4, "https://trusttasks.org/spec/acl/grant/0.9"] {
            let held = Held::by(&m, asked, "default");
            assert_eq!(held.rules.len(), 2, "{asked}");
            assert_eq!(held.requires(), Some(Requires::Consent), "{asked}");
        }
        assert!(Held::by(&m, V3, "default").reauth_too);
        let m = model(vec![
            ApprovalRule::reauth(V3),
            ApprovalRule {
                exclude_requester: Some(true),
                ..ApprovalRule::consent(V4, "both")
            },
        ]);
        assert!(!Held::by(&m, V3, "default").reauth_too);

        // A revocation for compromise waits on nobody's approval.
        let revoke = |v: &str| format!("https://trusttasks.org/spec/vta/dids/keys/revoke/{v}");
        let m = model(vec![
            ApprovalRule::reauth(revoke("1.3")),
            ApprovalRule::consent(revoke("1.5"), "one"),
        ]);
        for asked in ["1.3", "1.5"] {
            let held = Held::by(&m, &revoke(asked), "default");
            assert_eq!(held.requires(), Some(Requires::Reauth), "{asked}");
        }

        let m = model(vec![ApprovalRule::reauth(V3)]);
        assert_eq!(
            Held::by(&m, V4, "default").requires(),
            Some(Requires::Reauth)
        );
        let show = "https://trusttasks.org/spec/acl/show/0.3";
        assert_eq!(Held::by(&m, show, "default").requires(), None);
        let m = model(vec![
            ApprovalRule::consent(V3, "one"),
            ApprovalRule::consent(V4, "other"),
        ]);
        let held = Held::by(&m, V3, "default");
        assert!(held.conflict.is_some() && held.requirement.is_none());
    }
}
