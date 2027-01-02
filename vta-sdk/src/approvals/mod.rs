//! The declarative **approvals** model — one answer to "does this operation
//! need an additional human decision?".
//!
//! A VTA used to answer that question three ways: `[auth.step_up]` floors keyed
//! by a closed list of op-class slugs, `[[policy.require_consent]]` rules keyed
//! by task type URI, and the messaging-consent approver registry. Two config
//! languages over two identifier spaces, only one of which was reachable at
//! runtime. This module is the single replacement: a list of [`ApprovalRule`]s
//! keyed on task type URI, plus the named [`ApproverSets`] a `consent` rule
//! draws its approvers from.
//!
//! # Where it lives
//!
//! The rules are **not** config. They are carried in the `ext` members of one
//! reserved row in the VTA's policy keyspace ([`DECLARATIVE_POLICY_ID`]),
//! managed at runtime through the canonical `policy/*` Trust Tasks — so they
//! are editable over DIDComm/TSP, not just REST, and they survive without a
//! config-file edit or a restart. Config carries the same shape only as a
//! **seed**, applied once when the row is absent (a fresh install or an
//! IaC-provisioned VTA).
//!
//! # Why the module is client-authored
//!
//! Canonical `policy/upsert` declares `module` (the Rego source) as
//! `minLength: 1` and authoritative — the maintainer validates it, it does not
//! invent it. So a declarative row does not ask the VTA to synthesize on the
//! caller's behalf: the **caller** runs [`synthesize_rego`] over its rules and
//! sends the result as `module`, with the rules themselves in
//! `ext["openvtc.approvals"]`. The VTA re-derives from `ext` and **byte-compares**
//! against the submitted module, rejecting a mismatch.
//!
//! That keeps three properties at once: the canonical contract is unbroken
//! (module stays client-authored and authoritative), nothing a caller sent is
//! silently overwritten, and no hand-edited Rego can ride in under a
//! declarative row's `ext` claiming to be something it isn't.
//!
//! Because both sides derive through this one function, its output is a wire
//! compatibility surface: changing the generated text changes what an older
//! client's row byte-compares against. Treat edits to [`synthesize_rego`] as
//! wire changes.

pub mod same_act;
pub mod versions;

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

/// Reserved id of the policy row carrying the declarative approvals model.
///
/// Owned by the approvals surface. An operator's hand-authored Rego uses its
/// own ids and is never touched by it.
pub const DECLARATIVE_POLICY_ID: &str = "approvals";

/// `name` on the reserved row (canonical `policy/upsert` requires one).
pub const DECLARATIVE_POLICY_NAME: &str = "Declarative approvals";

/// Priority of the reserved row: above the permissive baseline (0) so it fires
/// first for the task types it names, with headroom left for an operator's own
/// higher-priority Rego.
///
/// Specifically **above** the legacy config-synthesized consent row (100), which
/// still exists during the migration window. A task named by both would
/// otherwise tie, and `decide()` breaks ties by keyspace iteration order — so
/// which requirement applied would depend on how the rows happened to be laid
/// out on disk. The declarative row is the source of truth, so it wins
/// deterministically.
pub const DECLARATIVE_POLICY_PRIORITY: i32 = 200;

/// `ext` member carrying the [`ApprovalRule`] list (SPEC §4.5.1 reverse-DNS).
///
/// The canonical `ExtKey` pattern is `^[a-z][a-z0-9-]*(\.[a-z0-9-]+)+$` — lower
/// case and dashes only, which is why the sibling key below is
/// `approver-sets` and not `approverSets`.
pub const EXT_KEY_RULES: &str = "openvtc.approvals";

/// `ext` member carrying the [`ApproverSets`] map.
pub const EXT_KEY_APPROVER_SETS: &str = "openvtc.approver-sets";

/// What a gated task requires before it may run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Requires {
    /// The caller re-authenticates: an AAL2 elevation of its **own** session,
    /// proven with a second factor it already holds.
    ///
    /// This is the whole of what step-up is now. The former `delegated` /
    /// `delegated-any` modes — a *different* party ratifying, which then
    /// elevated the caller's session for a 15-minute window — are gone: that is
    /// consent with weaker binding, and [`Requires::Consent`] does it properly.
    Reauth,
    /// Named approvers sign off on **this exact payload** (digest-bound,
    /// N-of-M, optionally excluding the requester), and the decision is
    /// re-asserted against the world at execution time.
    Consent,
}

/// One declarative rule: "this task type needs this kind of approval".
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApprovalRule {
    /// The Trust Task Type URI to gate, e.g.
    /// `https://trusttasks.org/spec/acl/grant/0.3`.
    ///
    /// Any URI — unlike the step-up floors this replaces, which could only name
    /// one of eleven hardcoded op-classes.
    pub task_type: String,
    /// Which kind of approval the task requires.
    pub requires: Requires,
    /// Named set the approvers must belong to. Required for
    /// [`Requires::Consent`], refused for [`Requires::Reauth`] (which has no
    /// third party).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approver_set: Option<String>,
    /// Distinct approvals needed. Defaults to 1; consent only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_approvals: Option<u32>,
    /// When true the requester's own DID cannot count toward the threshold,
    /// forcing a genuinely second party. Defaults to false; consent only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exclude_requester: Option<bool>,
    /// Contexts this rule applies in, each with every descendant of it (the
    /// segment-wise ancestry of [`crate::context_path::is_ancestor_or_self`]).
    /// Empty ⇒ unscoped.
    ///
    /// Several rules may name one `taskType`: at most one unscoped, and no
    /// context named by two of them. Which one applies in a context is the
    /// precedence of VTI-APV-001 ([`applicable_rule`]): the rule naming the
    /// deepest context that is the context itself or an ancestor of it, and
    /// the unscoped rule only where no scoped rule does. [`validate`] enforces
    /// the uniqueness that makes that choice unambiguous.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub contexts: Vec<String>,
}

impl ApprovalRule {
    /// A `reauth` rule for `task_type`, applying in every context.
    pub fn reauth(task_type: impl Into<String>) -> Self {
        Self {
            task_type: task_type.into(),
            requires: Requires::Reauth,
            approver_set: None,
            min_approvals: None,
            exclude_requester: None,
            contexts: Vec::new(),
        }
    }

    /// A `consent` rule for `task_type`, satisfied by `approver_set`.
    pub fn consent(task_type: impl Into<String>, approver_set: impl Into<String>) -> Self {
        Self {
            task_type: task_type.into(),
            requires: Requires::Consent,
            approver_set: Some(approver_set.into()),
            min_approvals: None,
            exclude_requester: None,
            contexts: Vec::new(),
        }
    }

    /// Distinct approvals needed — the declared value floored at 1, so a rule
    /// can never be satisfiable by zero approvals.
    pub fn effective_min_approvals(&self) -> u32 {
        self.min_approvals.unwrap_or(1).max(1)
    }

    /// Whether the requester is barred from counting toward the threshold.
    pub fn effective_exclude_requester(&self) -> bool {
        self.exclude_requester.unwrap_or(false)
    }
}

/// Named approver sets: set name → the DIDs permitted to approve.
///
/// `BTreeMap` for a deterministic iteration order — the synthesized module is
/// byte-compared, so nothing that feeds it may be hash-ordered.
pub type ApproverSets = BTreeMap<String, Vec<String>>;

/// Why a declarative approvals model was refused.
///
/// Every variant is a **write-time** refusal. The point is that an
/// unsatisfiable rule is caught when an operator writes it, not discovered by
/// the first caller it blocks — which is how a `delegated` step-up floor with
/// no approver used to fail.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
pub enum ApprovalsError {
    #[error(
        "rule for `{task_type}` is not a Trust Task Type URI: expected \
         `https://trusttasks.org/spec/<slug>/<major>.<minor>`"
    )]
    MalformedTaskType { task_type: String },

    #[error("rule for `{task_type}` requires consent but names no approverSet")]
    MissingApproverSet { task_type: String },

    #[error(
        "rule for `{task_type}` requires reauth but names approverSet `{approver_set}`: \
         reauth elevates the caller's own session and has no third-party approver — \
         use requires = \"consent\" if another party must sign off"
    )]
    ApproverSetOnReauth {
        task_type: String,
        approver_set: String,
    },

    #[error(
        "rule for `{task_type}` names approver set `{approver_set}`, which is not defined; \
         define it before referencing it, or the rule could never be satisfied"
    )]
    UnknownApproverSet {
        task_type: String,
        approver_set: String,
    },

    #[error(
        "approver set `{approver_set}` is empty: a consent rule naming it could never reach \
         its threshold, so every task it gates would be permanently refused"
    )]
    EmptyApproverSet { approver_set: String },

    #[error(
        "rule for `{task_type}` needs {min_approvals} approvals but set `{approver_set}` has \
         only {members} member(s)"
    )]
    ThresholdExceedsSet {
        task_type: String,
        approver_set: String,
        min_approvals: u32,
        members: usize,
    },

    /// Two unscoped rules for one task type (VTI-APV-009).
    #[error(
        "two unscoped rules name `{task_type}`: a task type may have one unscoped rule, \
         beside any number of context-scoped ones"
    )]
    OverlappingRules { task_type: String },

    /// Two rules for one task type both name one context (VTI-APV-009).
    #[error(
        "two rules for `{task_type}` both name context `{context}`: a context may be named by \
         one rule per task type (rules naming nested contexts do not conflict — the deepest \
         applies)"
    )]
    ContextNamedTwice { task_type: String, context: String },

    /// A rule that would hold a revocation for compromise for more than one
    /// approval (VTI-APV-009, VTI-KEY-182).
    #[error(
        "rule for `{task_type}` requires {min_approvals} approvals, but `{task_type}` is a \
         revocation for compromise, which must never wait on more than one approval \
         (VTI-KEY-182): use minApprovals = 1 or a reauth rule"
    )]
    QuorumOnCompromiseRevocation {
        task_type: String,
        min_approvals: u32,
    },

    #[error(
        "`{field}` is a consent-only field and cannot be set on the reauth rule for `{task_type}`"
    )]
    ConsentFieldOnReauth {
        task_type: String,
        field: &'static str,
    },
}

/// Structural check that `uri` is a canonical Trust Task Type URI.
///
/// Deliberately structural, not a registry lookup: a VTA may legitimately gate
/// a task the SDK's own catalogue does not name (a newer service, a private
/// namespace). The strict parse belongs to whatever routes the URI; here the
/// job is only to keep an obvious typo out of a policy that would then silently
/// gate nothing.
fn is_task_type_uri(uri: &str) -> bool {
    const PREFIX: &str = "https://trusttasks.org/spec/";
    let Some(rest) = uri.strip_prefix(PREFIX) else {
        return false;
    };
    let Some((slug, version)) = rest.rsplit_once('/') else {
        return false;
    };
    if slug.is_empty() {
        return false;
    }
    // `<major>.<minor>`, digits only.
    let Some((major, minor)) = version.split_once('.') else {
        return false;
    };
    !major.is_empty()
        && !minor.is_empty()
        && major.bytes().all(|b| b.is_ascii_digit())
        && minor.bytes().all(|b| b.is_ascii_digit())
}

/// Type URI prefix of the revocation for compromise (`vta/dids/keys/revoke`,
/// every version).
const COMPROMISE_REVOCATION_PREFIX: &str = "https://trusttasks.org/spec/vta/dids/keys/revoke/";

/// Whether `task_type` is a revocation for compromise, which no rule may hold
/// for more than one approval (VTI-KEY-182, VTI-APV-009).
///
/// Every version of `vta/dids/keys/revoke`, including ones this SDK does not
/// name yet: a rule written against a newer version is held to the same limit.
pub fn is_compromise_revocation(task_type: &str) -> bool {
    task_type
        .split('#')
        .next()
        .is_some_and(|bare| bare.starts_with(COMPROMISE_REVOCATION_PREFIX))
}

/// The rule that applies to `task_type` in `context` (VTI-APV-001).
///
/// A scoped rule applies in each context it names and in every descendant of
/// one; among the scoped rules that apply, the one naming the **deepest**
/// context that is `context` itself or an ancestor of it wins. The unscoped
/// rule applies only where no scoped rule does. A model that passed
/// [`validate`] makes this unambiguous; on one that did not, the first rule in
/// order wins a tie.
///
/// This is the precedence [`synthesize_rego`] encodes, so it answers what the
/// node decides (VTI-APV-010).
pub fn applicable_rule<'a>(
    rules: &'a [ApprovalRule],
    task_type: &str,
    context: &str,
) -> Option<&'a ApprovalRule> {
    let mut unscoped = None;
    let mut deepest: Option<(usize, &ApprovalRule)> = None;
    for rule in rules.iter().filter(|r| r.task_type == task_type) {
        if rule.contexts.is_empty() {
            unscoped = unscoped.or(Some(rule));
            continue;
        }
        let depth = rule
            .contexts
            .iter()
            .filter(|c| crate::context_path::is_ancestor_or_self(c, context))
            .map(|c| crate::context_path::depth(c))
            .max();
        if let Some(depth) = depth
            && deepest.is_none_or(|(d, _)| depth > d)
        {
            deepest = Some((depth, rule));
        }
    }
    deepest.map(|(_, r)| r).or(unscoped)
}

/// The distinct rules an operation reaching every context in `contexts` must
/// satisfy: the one [`applicable_rule`] picks in each (VTI-APV-001).
pub fn applicable_rules<'a>(
    rules: &'a [ApprovalRule],
    task_type: &str,
    contexts: &[&str],
) -> Vec<&'a ApprovalRule> {
    let mut out: Vec<&ApprovalRule> = Vec::new();
    for c in contexts {
        if let Some(rule) = applicable_rule(rules, task_type, c)
            && !out.iter().any(|r| std::ptr::eq(*r, rule))
        {
            out.push(rule);
        }
    }
    out
}

/// Validate a complete declarative model.
///
/// Called by the CLI before it sends and by the VTA before it persists — the
/// same function, so a rule that the server would refuse is refused locally
/// first, with the same words.
pub fn validate(rules: &[ApprovalRule], sets: &ApproverSets) -> Result<(), ApprovalsError> {
    for rule in rules {
        if !is_task_type_uri(&rule.task_type) {
            return Err(ApprovalsError::MalformedTaskType {
                task_type: rule.task_type.clone(),
            });
        }
        match rule.requires {
            Requires::Reauth => {
                if let Some(set) = &rule.approver_set {
                    return Err(ApprovalsError::ApproverSetOnReauth {
                        task_type: rule.task_type.clone(),
                        approver_set: set.clone(),
                    });
                }
                // Silently ignoring these would let an operator write a rule
                // that reads as N-of-M and behaves as a self-elevation.
                for (present, field) in [
                    (rule.min_approvals.is_some(), "minApprovals"),
                    (rule.exclude_requester.is_some(), "excludeRequester"),
                ] {
                    if present {
                        return Err(ApprovalsError::ConsentFieldOnReauth {
                            task_type: rule.task_type.clone(),
                            field,
                        });
                    }
                }
            }
            Requires::Consent => {
                let Some(set_name) = rule.approver_set.as_deref() else {
                    return Err(ApprovalsError::MissingApproverSet {
                        task_type: rule.task_type.clone(),
                    });
                };
                let Some(members) = sets.get(set_name) else {
                    return Err(ApprovalsError::UnknownApproverSet {
                        task_type: rule.task_type.clone(),
                        approver_set: set_name.to_string(),
                    });
                };
                if members.is_empty() {
                    return Err(ApprovalsError::EmptyApproverSet {
                        approver_set: set_name.to_string(),
                    });
                }
                let min = rule.effective_min_approvals();
                if min as usize > members.len() {
                    return Err(ApprovalsError::ThresholdExceedsSet {
                        task_type: rule.task_type.clone(),
                        approver_set: set_name.to_string(),
                        min_approvals: min,
                        members: members.len(),
                    });
                }
                if min > 1 && is_compromise_revocation(&rule.task_type) {
                    return Err(ApprovalsError::QuorumOnCompromiseRevocation {
                        task_type: rule.task_type.clone(),
                        min_approvals: min,
                    });
                }
            }
        }
    }

    // VTI-APV-009: one unscoped rule per task type, and no context named by two
    // rules for it. Nothing else conflicts: an unscoped rule beside scoped ones,
    // and scoped rules naming nested contexts, are resolved by the precedence of
    // VTI-APV-001 ([`applicable_rule`]), which these two conditions keep
    // unambiguous — and which keeps the synthesized guards mutually exclusive.
    for (i, rule) in rules.iter().enumerate() {
        for other in &rules[i + 1..] {
            if other.task_type != rule.task_type {
                continue;
            }
            if rule.contexts.is_empty() && other.contexts.is_empty() {
                return Err(ApprovalsError::OverlappingRules {
                    task_type: rule.task_type.clone(),
                });
            }
            if let Some(context) = rule.contexts.iter().find(|c| other.contexts.contains(c)) {
                return Err(ApprovalsError::ContextNamedTwice {
                    task_type: rule.task_type.clone(),
                    context: context.clone(),
                });
            }
        }
    }

    // An approver set nothing references is harmless (an operator staging one
    // before the rule that uses it), so it is deliberately not an error.
    Ok(())
}

/// Encode `s` as a Rego string literal.
///
/// Escapes the characters that would otherwise let operator-supplied text break
/// out of the literal and alter the generated policy's meaning — an approver
/// set named `", "decision": "allow` must not be able to rewrite the rule it
/// appears in.
fn rego_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            _ => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Header of every generated module. Explains to whoever opens the stored row
/// why hand-editing it will be rejected.
const GENERATED_HEADER: &str = "\
# Generated from the declarative approvals rules — do not hand-edit.
#
# The VTA re-derives this module from ext[\"openvtc.approvals\"] on every upsert
# and refuses the write if the two disagree, so an edit here is not a way to
# change behaviour: change the rules instead.
";

/// Name of the helper the generated module defines when a rule is scoped:
/// whether `input.contextId` is the given context or a descendant of it.
const IN_CONTEXT: &str = "vti_in_context";

/// The helper's definition: segment-aware ancestry (`acme` covers `acme/eng`,
/// never `acme-evil`), as [`crate::context_path::is_ancestor_or_self`] decides
/// it.
const IN_CONTEXT_DEF: &str = "\
vti_in_context(c) if input.contextId == c

vti_in_context(c) if startswith(input.contextId, concat(\"\", [c, \"/\"]))
";

/// Render `rules` as a `vta.policy` Rego module.
///
/// One complete `decision` rule per entry — one body per context a scoped
/// entry names — each guarded on `input.request.typeUri`, so the module is
/// *undefined* — it abstains — for every task it does not name, letting the
/// permissive baseline underneath decide.
///
/// The guards encode VTI-APV-001, the precedence [`applicable_rule`] states: a
/// scoped body fires in its context and every descendant, except where a
/// deeper context named by another rule for the task also contains the input's;
/// the unscoped rule fires only outside every context a scoped rule names. On a
/// model that passed [`validate`] at most one body fires for any input, so the
/// complete rules never conflict.
///
/// A module whose rules are all unscoped is byte-identical to the one earlier
/// releases generated; one with a scoped rule is not (it once matched the named
/// contexts exactly), so a client older than this one has its row refused until
/// it is regenerated, and a stored row is re-derived at boot
/// (`vta_policy::approvals::resynthesize_stale_module`).
///
/// **Deterministic**: same rules in, byte-identical module out. That is what
/// makes the server's re-derive-and-compare check meaningful.
pub fn synthesize_rego(rules: &[ApprovalRule]) -> String {
    let mut out = String::from("package vta.policy\n\nimport rego.v1\n\n");
    out.push_str(GENERATED_HEADER);

    if rules.iter().any(|r| !r.contexts.is_empty()) {
        out.push('\n');
        out.push_str(IN_CONTEXT_DEF);
    }

    let in_context = |c: &str| format!("{IN_CONTEXT}({})", rego_string(c));

    for rule in rules {
        out.push('\n');
        let guard_type = format!("input.request.typeUri == {}", rego_string(&rule.task_type));

        let head = match rule.requires {
            Requires::Reauth => "decision := {\n\t\"decision\": \"requireStepUp\",\n}".to_string(),
            Requires::Consent => format!(
                "decision := {{\n\t\"decision\": \"requireConsent\",\n\t\"requireConsent\": \
                 {{\"approverSet\": {set}, \"minApprovals\": {min}, \"excludeRequester\": \
                 {exclude}}},\n}}",
                set = rego_string(rule.approver_set.as_deref().unwrap_or_default()),
                min = rule.effective_min_approvals(),
                exclude = rule.effective_exclude_requester(),
            ),
        };

        // Contexts named by the *other* rules for this task type, ordered so
        // the output is deterministic.
        let others: BTreeSet<&str> = rules
            .iter()
            .filter(|r| r.task_type == rule.task_type && !std::ptr::eq(*r, rule))
            .flat_map(|r| r.contexts.iter().map(String::as_str))
            .collect();

        if rule.contexts.is_empty() {
            if others.is_empty() {
                out.push_str(&format!("{head} if {guard_type}\n"));
            } else {
                let mut body = format!("{head} if {{\n\t{guard_type}\n");
                for c in &others {
                    body.push_str(&format!("\tnot {}\n", in_context(c)));
                }
                body.push_str("}\n");
                out.push_str(&body);
            }
            continue;
        }

        let own: BTreeSet<&str> = rule.contexts.iter().map(String::as_str).collect();
        for (i, c) in own.iter().enumerate() {
            if i > 0 {
                out.push('\n');
            }
            let mut body = format!("{head} if {{\n\t{guard_type}\n\t{}\n", in_context(c));
            for deeper in others
                .iter()
                .filter(|d| **d != *c && crate::context_path::is_ancestor_or_self(c, d))
            {
                body.push_str(&format!("\tnot {}\n", in_context(deeper)));
            }
            body.push_str("}\n");
            out.push_str(&body);
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const ACL_GRANT: &str = "https://trusttasks.org/spec/acl/grant/0.3";
    const WEBVH_UPDATE: &str = "https://trusttasks.org/spec/vta/webvh/dids/update/1.0";

    fn sets(name: &str, members: &[&str]) -> ApproverSets {
        let mut m = ApproverSets::new();
        m.insert(
            name.to_string(),
            members.iter().map(|s| s.to_string()).collect(),
        );
        m
    }

    #[test]
    fn synthesis_is_deterministic() {
        let rules = vec![
            ApprovalRule::reauth(ACL_GRANT),
            ApprovalRule::consent(WEBVH_UPDATE, "ops"),
        ];
        assert_eq!(synthesize_rego(&rules), synthesize_rego(&rules));
    }

    /// The generated shape is a wire contract (the server byte-compares it), so
    /// it is pinned rather than merely exercised.
    #[test]
    fn synthesis_shape_is_pinned() {
        let mut consent = ApprovalRule::consent(WEBVH_UPDATE, "webvh-approvers");
        consent.exclude_requester = Some(true);
        consent.contexts = vec!["openvtc".into()];
        let rego = synthesize_rego(&[ApprovalRule::reauth(ACL_GRANT), consent]);

        assert!(rego.starts_with("package vta.policy\n\nimport rego.v1\n\n"));
        assert!(rego.contains(
            "decision := {\n\t\"decision\": \"requireStepUp\",\n} if input.request.typeUri == \
             \"https://trusttasks.org/spec/acl/grant/0.3\"\n"
        ));
        assert!(rego.contains(
            "\t\"requireConsent\": {\"approverSet\": \"webvh-approvers\", \"minApprovals\": 1, \
             \"excludeRequester\": true},\n"
        ));
        assert!(rego.contains(
            "\tinput.request.typeUri == \"https://trusttasks.org/spec/vta/webvh/dids/update/1.0\"\n\
             \tvti_in_context(\"openvtc\")\n}"
        ));
        assert!(rego.contains(IN_CONTEXT_DEF));
    }

    /// A module of unscoped rules alone is what earlier releases generated, so
    /// a row written by an older client still byte-compares.
    #[test]
    fn an_unscoped_only_module_is_unchanged_from_earlier_releases() {
        let rego = synthesize_rego(&[ApprovalRule::reauth(ACL_GRANT)]);
        assert!(!rego.contains(IN_CONTEXT));
        assert!(rego.ends_with(
            "\ndecision := {\n\t\"decision\": \"requireStepUp\",\n} if input.request.typeUri == \
             \"https://trusttasks.org/spec/acl/grant/0.3\"\n"
        ));
    }

    /// VTI-APV-001: the unscoped rule abstains inside every scoped context, and
    /// a scoped rule abstains inside a deeper context another rule names.
    #[test]
    fn vti_apv_001_guards_encode_the_deepest_scope() {
        let mut outer = ApprovalRule::reauth(ACL_GRANT);
        outer.contexts = vec!["acme".into()];
        let mut inner = ApprovalRule::consent(ACL_GRANT, "ops");
        inner.contexts = vec!["acme/eng".into()];
        let rego = synthesize_rego(&[ApprovalRule::reauth(ACL_GRANT), outer, inner]);
        assert!(
            rego.contains("\tnot vti_in_context(\"acme\")\n\tnot vti_in_context(\"acme/eng\")\n}")
        );
        assert!(rego.contains("\tvti_in_context(\"acme\")\n\tnot vti_in_context(\"acme/eng\")\n}"));
        assert!(rego.contains("\tvti_in_context(\"acme/eng\")\n}"));
    }

    /// An approver-set name is operator-supplied text that lands inside a Rego
    /// literal. If it could close the string it could rewrite the decision.
    #[test]
    fn injection_through_an_approver_set_name_is_escaped() {
        let injected = "x\", \"decision\": \"allow";
        let rego = synthesize_rego(&[ApprovalRule::consent(WEBVH_UPDATE, injected)]);
        assert!(rego.contains("\\\""), "quote was not escaped: {rego}");
        // The only `"decision":` keys are the two this generator wrote.
        assert_eq!(rego.matches("\"decision\": \"require").count(), 1);
        assert!(!rego.contains("\"decision\": \"allow\""));
    }

    #[test]
    fn empty_rules_produce_an_abstaining_module() {
        let rego = synthesize_rego(&[]);
        assert!(!rego.contains("decision :="));
    }

    #[test]
    fn consent_without_a_set_is_refused() {
        let rule = ApprovalRule {
            approver_set: None,
            ..ApprovalRule::consent(WEBVH_UPDATE, "ops")
        };
        assert!(matches!(
            validate(&[rule], &ApproverSets::new()),
            Err(ApprovalsError::MissingApproverSet { .. })
        ));
    }

    #[test]
    fn unknown_and_empty_approver_sets_are_refused_at_write_time() {
        let rule = ApprovalRule::consent(WEBVH_UPDATE, "ops");
        assert!(matches!(
            validate(std::slice::from_ref(&rule), &ApproverSets::new()),
            Err(ApprovalsError::UnknownApproverSet { .. })
        ));
        assert!(matches!(
            validate(&[rule], &sets("ops", &[])),
            Err(ApprovalsError::EmptyApproverSet { .. })
        ));
    }

    #[test]
    fn a_threshold_no_set_could_meet_is_refused() {
        let mut rule = ApprovalRule::consent(WEBVH_UPDATE, "ops");
        rule.min_approvals = Some(3);
        assert!(matches!(
            validate(&[rule], &sets("ops", &["did:key:a", "did:key:b"])),
            Err(ApprovalsError::ThresholdExceedsSet { .. })
        ));
    }

    /// `reauth` has no third party. Accepting these fields and ignoring them
    /// would let a rule read as two-person control and behave as one.
    #[test]
    fn consent_only_fields_are_refused_on_a_reauth_rule() {
        let mut rule = ApprovalRule::reauth(ACL_GRANT);
        rule.min_approvals = Some(2);
        assert!(matches!(
            validate(&[rule], &ApproverSets::new()),
            Err(ApprovalsError::ConsentFieldOnReauth {
                field: "minApprovals",
                ..
            })
        ));

        let mut rule = ApprovalRule::reauth(ACL_GRANT);
        rule.approver_set = Some("ops".into());
        assert!(matches!(
            validate(&[rule], &sets("ops", &["did:key:a"])),
            Err(ApprovalsError::ApproverSetOnReauth { .. })
        ));
    }

    #[test]
    fn overlapping_rules_for_one_task_type_are_refused() {
        // Two unscoped rules: the generated module would have two complete
        // rules firing on the same input.
        let dup = vec![
            ApprovalRule::reauth(ACL_GRANT),
            ApprovalRule::reauth(ACL_GRANT),
        ];
        assert!(matches!(
            validate(&dup, &ApproverSets::new()),
            Err(ApprovalsError::OverlappingRules { .. })
        ));

        // Two rules naming one context (VTI-APV-009).
        let mut a = ApprovalRule::reauth(ACL_GRANT);
        a.contexts = vec!["x".into(), "y".into()];
        let mut b = ApprovalRule::reauth(ACL_GRANT);
        b.contexts = vec!["y".into()];
        assert_eq!(
            validate(&[a, b], &ApproverSets::new()),
            Err(ApprovalsError::ContextNamedTwice {
                task_type: ACL_GRANT.into(),
                context: "y".into(),
            })
        );
    }

    /// VTI-APV-009: an unscoped rule beside a scoped one, and scoped rules
    /// naming nested contexts, do not conflict — VTI-APV-001 decides.
    #[test]
    fn vti_apv_009_unscoped_beside_scoped_and_nested_scopes_are_allowed() {
        let mut scoped = ApprovalRule::consent(ACL_GRANT, "ops");
        scoped.contexts = vec!["acme".into()];
        let mut nested = ApprovalRule::reauth(ACL_GRANT);
        nested.contexts = vec!["acme/eng".into()];
        assert_eq!(
            validate(
                &[ApprovalRule::reauth(ACL_GRANT), scoped, nested],
                &sets("ops", &["did:key:a"])
            ),
            Ok(())
        );
    }

    /// VTI-APV-009, VTI-KEY-182: a rule holding a revocation for compromise for
    /// a second approval is refused when written; one approval is not.
    #[test]
    fn vti_key_182_a_quorum_on_a_compromise_revocation_is_refused() {
        let ops = sets("ops", &["did:key:a", "did:key:b"]);
        for version in ["1.3", "1.5", "9.0"] {
            let uri = format!("https://trusttasks.org/spec/vta/dids/keys/revoke/{version}");
            let mut rule = ApprovalRule::consent(&uri, "ops");
            rule.min_approvals = Some(2);
            rule.contexts = vec!["acme".into()];
            assert_eq!(
                validate(&[rule.clone()], &ops),
                Err(ApprovalsError::QuorumOnCompromiseRevocation {
                    task_type: uri.clone(),
                    min_approvals: 2,
                })
            );
            rule.min_approvals = Some(1);
            assert_eq!(validate(&[rule], &ops), Ok(()));
            assert_eq!(validate(&[ApprovalRule::reauth(&uri)], &ops), Ok(()));
        }
        // Retire is not a revocation for compromise.
        let mut retire = ApprovalRule::consent(
            "https://trusttasks.org/spec/vta/dids/keys/retire/1.5",
            "ops",
        );
        retire.min_approvals = Some(2);
        assert_eq!(validate(&[retire], &ops), Ok(()));
    }

    /// VTI-APV-001: descendants are covered, segment-wise; the deepest scope
    /// wins; the unscoped rule applies only where no scoped one does.
    #[test]
    fn vti_apv_001_the_deepest_applicable_scope_wins() {
        let unscoped = ApprovalRule::reauth(ACL_GRANT);
        let mut outer = ApprovalRule::consent(ACL_GRANT, "outer");
        outer.contexts = vec!["acme".into(), "globex".into()];
        let mut inner = ApprovalRule::consent(ACL_GRANT, "inner");
        inner.contexts = vec!["acme/eng".into()];
        let rules = [unscoped.clone(), outer.clone(), inner.clone()];
        let set_of =
            |ctx: &str| applicable_rule(&rules, ACL_GRANT, ctx).map(|r| r.approver_set.clone());
        assert_eq!(set_of("acme"), Some(Some("outer".into())));
        assert_eq!(set_of("acme/ops"), Some(Some("outer".into())));
        assert_eq!(set_of("globex/a/b"), Some(Some("outer".into())));
        assert_eq!(set_of("acme/eng"), Some(Some("inner".into())));
        assert_eq!(set_of("acme/eng/team-a"), Some(Some("inner".into())));
        // Segment-aware: `acme` does not cover `acme-evil`.
        assert_eq!(set_of("acme-evil"), Some(None));
        assert_eq!(set_of("default"), Some(None));
        assert!(applicable_rule(&rules, WEBVH_UPDATE, "acme").is_none());
        // Order of the rules does not matter.
        let reversed = [inner, outer, unscoped];
        assert_eq!(
            applicable_rule(&reversed, ACL_GRANT, "acme/eng/x")
                .and_then(|r| r.approver_set.clone()),
            Some("inner".into())
        );
        // An operation reaching several contexts meets the rule of each.
        let each = applicable_rules(&rules, ACL_GRANT, &["acme/eng", "acme/ops", "other"]);
        assert_eq!(each.len(), 3);
        assert_eq!(
            applicable_rules(&rules, ACL_GRANT, &["acme", "acme/x"]).len(),
            1
        );
    }

    #[test]
    fn disjoint_scoped_rules_for_one_task_type_are_allowed() {
        let mut a = ApprovalRule::reauth(ACL_GRANT);
        a.contexts = vec!["x".into()];
        let mut b = ApprovalRule::consent(ACL_GRANT, "ops");
        b.contexts = vec!["y".into()];
        assert!(validate(&[a, b], &sets("ops", &["did:key:a"])).is_ok());
    }

    #[test]
    fn a_malformed_task_type_is_refused() {
        // Assembled rather than written out: a complete, version-terminated
        // `trusttasks.org/spec/…` literal anywhere under a binding site is read
        // by vtc-service's registry census as a claim that the registry serves
        // that task. This one is a negative fixture — an empty slug — and the
        // scanner has no way to tell the difference, so don't hand it one.
        let empty_slug = format!("{}{}", "https://trusttasks.org/spec/", "0.1");
        for bad in [
            "acl/grant/0.1",
            "https://trusttasks.org/acl/grant/0.1",
            "https://trusttasks.org/spec/acl/grant",
            "https://trusttasks.org/spec/acl/grant/v1",
            &empty_slug,
        ] {
            let rule = ApprovalRule::reauth(bad);
            assert!(
                matches!(
                    validate(&[rule], &ApproverSets::new()),
                    Err(ApprovalsError::MalformedTaskType { .. })
                ),
                "{bad} should be refused"
            );
        }
        assert!(validate(&[ApprovalRule::reauth(ACL_GRANT)], &ApproverSets::new()).is_ok());
    }

    #[test]
    fn rules_round_trip_as_camel_case_json() {
        let mut rule = ApprovalRule::consent(WEBVH_UPDATE, "ops");
        rule.min_approvals = Some(2);
        rule.exclude_requester = Some(true);
        rule.contexts = vec!["openvtc".into()];
        let json = serde_json::to_value(&rule).unwrap();
        assert_eq!(json["taskType"], WEBVH_UPDATE);
        assert_eq!(json["requires"], "consent");
        assert_eq!(json["approverSet"], "ops");
        assert_eq!(json["minApprovals"], 2);
        assert_eq!(json["excludeRequester"], true);
        assert_eq!(serde_json::from_value::<ApprovalRule>(json).unwrap(), rule);
    }

    /// Absent optional fields must not serialize — a stored row that grew empty
    /// members would byte-compare differently after a round-trip.
    #[test]
    fn absent_optionals_are_omitted() {
        let json = serde_json::to_value(ApprovalRule::reauth(ACL_GRANT)).unwrap();
        assert_eq!(
            json.as_object().unwrap().keys().collect::<BTreeSet<_>>(),
            BTreeSet::from([&"requires".to_string(), &"taskType".to_string()])
        );
    }

    #[test]
    fn unknown_rule_fields_are_refused() {
        let json = serde_json::json!({
            "taskType": ACL_GRANT,
            "requires": "reauth",
            "approverSets": ["typo-for-approverSet"],
        });
        assert!(serde_json::from_value::<ApprovalRule>(json).is_err());
    }
}
