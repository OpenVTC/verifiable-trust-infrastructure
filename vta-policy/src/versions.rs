//! What the policies say of a task, whichever version of it is asked for
//! (VTI-APV-001).
//!
//! A policy names a task by a versioned Type URI, and the same operation is
//! usually served under several versions at once. A policy written for one of
//! them must not stop applying because the caller names another. So a request is
//! decided as itself **and** as every other version of its task that an active
//! policy names, and is held to the strictest of the answers.
//!
//! The versions to ask about come from the policies in force, never from a list
//! of what is or was served: a version withdrawn years ago and one this release
//! has never heard of are both asked about, simply because a policy names them
//! together with their task. A policy that names only a version
//! (`endswith(uri, "/0.1")`) speaks of that version alone, whatever the task. The
//! caller may add versions no policy has to name (`floor`).
//!
//! - **Another version's answer only tightens.** Its `allow` never relaxes what
//!   the requested version needs.
//! - **A policy that speaks of the requested version itself is taken at its
//!   word.** When the policy that decides the request names that version, what it
//!   (and any policy below it) says of other versions is not asked: that is how
//!   an operator says that versions differ. The declarative approval rules are
//!   the exception: a rule cannot say `allow`, so there is nothing for it to
//!   contradict. All of a task's rules apply, and so do the policies below them,
//!   down to one that names the requested version.
//! - **Two consents** are met by one approval when one of them covers the other
//!   ([`vta_sdk::approvals::versions::strictest_consent`]); otherwise the
//!   request is refused, naming both.
//! - **A consent and a re-authentication** are met by somebody else's approval,
//!   or by the caller's own together with its re-authentication
//!   ([`vta_sdk::approvals::versions::beside_reauth`]).
//! - **An error for another version** refuses this task, whose requirement is
//!   then unknown, and no other.
//! - **`policy/upsert` and `policy/delete`** are decided as the version asked for
//!   and nothing else, so that no policy written for another version stands
//!   between an administrator and the policies.

use std::collections::HashMap;
use std::sync::Arc;

use vta_sdk::approvals::DECLARATIVE_POLICY_ID;
use vta_sdk::approvals::versions::{
    ConsentTerms, beside_reauth, first_irreconcilable, is_same_task, strictest_consent,
    task_and_version, versions_stand_alone,
};

use super::engine::{self, CompiledPolicy};
use super::types::{Disposition, PolicyDecision, PolicyInput, RequireConsent};
use vti_common::error::AppError;

/// A task version named in a policy's source: the version, and as much of the
/// task's name as stands before it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct NamedVersion {
    /// `https://trusttasks.org/spec/acl/grant`, or a tail of it (`acl/grant`).
    task: String,
    version: String,
    /// Whether a literal holds it that is not a sentence. One in a sentence
    /// (an explanation: "use …/grant/0.4") is no sign that the policy decides
    /// that version.
    compared: bool,
}

impl NamedVersion {
    /// Whether this may name a version of `task`.
    fn is_of(&self, task: &str) -> bool {
        task.strip_suffix(self.task.as_str())
            .is_some_and(|head| head.is_empty() || head.ends_with('/'))
    }
}

/// A [`CompiledPolicy`] with the task versions its source names, which the
/// compiled form no longer tells.
#[derive(Debug, Clone)]
pub struct VersionedPolicy {
    compiled: CompiledPolicy,
    named: Arc<[NamedVersion]>,
}

impl VersionedPolicy {
    /// [`engine::compile`], keeping the versions named.
    pub fn compile(rego_source: &str, id: &str) -> Result<Self, AppError> {
        Ok(Self {
            compiled: engine::compile(rego_source, id)?,
            named: named_versions(rego_source).into(),
        })
    }

    /// The policy itself.
    pub fn compiled(&self) -> &CompiledPolicy {
        &self.compiled
    }
}

/// Every task version named in a string literal of `source`, once.
///
/// Literals only, so a comment names nothing. A version is `<major>.<minor>`
/// after the last segment of a task's name at least, so `endswith(uri,
/// "grant/0.3")` and a pattern that writes both out (`/acl/grant/0\.3$`) are seen
/// as well as a whole Type URI. A version alone or behind a wildcard
/// (`acl/*/0.3`) names no task, and one a pattern describes (`0\.[34]`) or the
/// policy assembles is not seen.
pub(crate) fn named_versions(source: &str) -> Vec<NamedVersion> {
    let mut out: Vec<NamedVersion> = Vec::new();
    for literal in string_literals(source) {
        let compared = !literal.contains(char::is_whitespace);
        // What is left of an escape is a regular expression's own (`0\.3`).
        let literal = literal.replace('\\', "");
        for word in literal.split(|c: char| !(c.is_ascii_alphanumeric() || "-_./:".contains(c))) {
            let Some((task, version)) = task_and_version(word) else {
                continue;
            };
            let task = task.trim_start_matches('/');
            if task.is_empty() {
                continue;
            }
            match out
                .iter_mut()
                .find(|n| n.task == task && n.version == version)
            {
                Some(named) => named.compared |= compared,
                None => out.push(NamedVersion {
                    task: task.to_string(),
                    version: version.to_string(),
                    compared,
                }),
            }
        }
    }
    out
}

/// The contents of `source`'s string literals, `"…"` and `` `…` ``, comments
/// skipped. An escaped character stands for itself, which is enough to read a
/// Type URI (`\/`).
fn string_literals(source: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut chars = source.chars();
    while let Some(c) = chars.next() {
        match c {
            '#' => {
                chars.by_ref().find(|c| *c == '\n');
            }
            '"' => {
                let mut literal = String::new();
                while let Some(c) = chars.next() {
                    match c {
                        '"' => break,
                        '\\' => literal.extend(chars.next()),
                        c => literal.push(c),
                    }
                }
                out.push(literal);
            }
            '`' => out.push(chars.by_ref().take_while(|c| *c != '`').collect()),
            _ => {}
        }
    }
    out
}

/// The other versions of `type_uri`'s task that `policies` name, as Type URIs.
/// None where its versions stand alone ([`versions_stand_alone`]).
pub fn other_versions(policies: &[(i32, VersionedPolicy)], type_uri: &str) -> Vec<String> {
    let Some((task, requested)) = task_and_version(type_uri) else {
        return Vec::new();
    };
    if versions_stand_alone(type_uri) {
        return Vec::new();
    }
    let mut out: Vec<String> = Vec::new();
    for named in policies.iter().flat_map(|(_, p)| p.named.iter()) {
        if named.version != requested && named.is_of(task) {
            let uri = format!("{task}/{}", named.version);
            if !out.contains(&uri) {
                out.push(uri);
            }
        }
    }
    out
}

/// The versions of `task_type`'s task that `policy` names, as versions, also of
/// a task whose versions stand alone.
pub fn versions_named(policy: &VersionedPolicy, task_type: &str) -> Vec<String> {
    let Some((task, _)) = task_and_version(task_type) else {
        return Vec::new();
    };
    let mut out: Vec<String> = Vec::new();
    for named in policy.named.iter().filter(|n| n.is_of(task)) {
        if !out.contains(&named.version) {
            out.push(named.version.clone());
        }
    }
    out
}

/// Whether `policy`'s source names the version `type_uri` asks for, other than in
/// a sentence. It may do so for a case that did not arise (another context,
/// another payload), and still counts.
pub fn names_version(policy: &VersionedPolicy, type_uri: &str) -> bool {
    task_and_version(type_uri).is_some_and(|(task, version)| {
        policy
            .named
            .iter()
            .any(|n| n.compared && n.version == version && n.is_of(task))
    })
}

/// How much a disposition asks before the task may run. `consent_holds` is false
/// for a task no quorum may hold, where a consent requirement asks for nothing.
fn strictness(d: Disposition, consent_holds: bool) -> u8 {
    match d {
        Disposition::Allow => 0,
        Disposition::RequireConsent if !consent_holds => 0,
        Disposition::RequireStepUp => 1,
        Disposition::RequireConsent => 2,
        Disposition::Deny => 3,
    }
}

/// What a request has to meet.
#[derive(Debug, Clone)]
pub struct HeldDecision {
    pub decision: PolicyDecision,
    /// The caller re-authenticates as well: its approval may be the one that
    /// meets a consent requirement, and another rule asks for a
    /// re-authentication. Only ever set beside `requireConsent`.
    pub reauth: bool,
}

impl From<PolicyDecision> for HeldDecision {
    fn from(decision: PolicyDecision) -> Self {
        Self {
            decision,
            reauth: false,
        }
    }
}

/// [`crate::decide`] for every version of the requested task that a policy
/// names, the strictest answer winning (see the module docs; on a tie the
/// requested version's own).
///
/// `floor` are Type URIs to ask about whether or not a policy names them: other
/// versions, and other tasks that do what this request does
/// ([`vta_sdk::approvals::same_act`]). `sets`
/// are the approver sets as they stand, needed only when there is another
/// version to ask about. `consent_holds` is false for a task that is never held
/// for a quorum: its consent requirements neither tighten nor conflict.
pub fn decide_every_version(
    policies: &[(i32, VersionedPolicy)],
    input: &PolicyInput,
    floor: &[&str],
    sets: &HashMap<String, Vec<String>>,
    consent_holds: bool,
) -> HeldDecision {
    let requested = input.request.type_uri.as_str();
    let by_priority = crate::by_priority(policies);
    let ordered: Vec<&CompiledPolicy> = by_priority.iter().map(|p| p.compiled()).collect();
    let own = crate::first_opinion(&ordered, input);
    let decided_at = match &own {
        Some((at, Ok(d))) if d.decision != Disposition::Deny => *at,
        // Refused already, or undecided, which is refused.
        _ => return crate::settle(&ordered, own).into(),
    };
    let own = crate::settle(&ordered, own);
    let mut others = other_versions(policies, requested);
    for version in floor {
        if !others.iter().any(|o| o == version) {
            others.push(version.to_string());
        }
    }
    if others.is_empty() {
        return own.into();
    }

    // A policy that speaks of this version by name decides it: it, and what
    // stands below it, is not asked about the others. The approval rules do not
    // end the question, only their place in the order: a rule for this version
    // must not take away what a policy below them asks.
    let names = |at: &usize| names_version(by_priority[*at], requested);
    let asked_up_to = if ordered[decided_at].id() == DECLARATIVE_POLICY_ID {
        (decided_at + 1..ordered.len())
            .find(names)
            .unwrap_or(ordered.len())
    } else if names(&decided_at) {
        decided_at
    } else {
        ordered.len()
    };

    // Which version and which policy gave each answer.
    let mut given = vec![(requested, ordered[decided_at].id())];
    let mut answers = vec![HeldDecision::from(own)];
    let mut as_other = input.clone();
    for other in &others {
        as_other.request.type_uri.clone_from(other);
        let Some((at, opinion)) = crate::first_opinion(&ordered[..asked_up_to], &as_other) else {
            continue;
        };
        let policy = ordered[at].id();
        match opinion {
            Err(e) => {
                return PolicyDecision::default_deny(format!(
                    "policy `{policy}` could not be evaluated for {other} ({e}), so what it \
                     requires of the task is unknown and {}. Correct the policy, or add a rule to \
                     it that decides {requested} by name",
                    match is_same_task(other, requested) {
                        true => "every version is refused",
                        false => "this request, which does the same, is refused",
                    }
                ))
                .into();
            }
            Ok(d) if d.decision == Disposition::Deny => {
                return PolicyDecision {
                    explanation: Some(format!(
                        "policy `{policy}` refuses {other}, and {}, add a rule to the policy that \
                         decides {requested} by name{}",
                        match is_same_task(other, requested) {
                            true => {
                                "a refusal holds every version of the task. If it was meant for \
                                 that version alone"
                            }
                            false => {
                                "this request does the same. If it was meant for that task alone"
                            }
                        },
                        d.explanation
                            .as_deref()
                            .map(|e| format!(" (its explanation: {e})"))
                            .unwrap_or_default()
                    )),
                    ..d
                }
                .into();
            }
            Ok(decision) => {
                given.push((other, policy));
                answers.push(decision.into());
            }
        }
    }
    strictest(&answers, &input.consumer.did, sets, consent_holds).unwrap_or_else(|(a, b)| {
        let one = |i: usize| {
            let (version, policy) = given[i];
            let rc = answers[i].decision.require_consent.as_ref();
            format!(
                "{version} needs {} approval(s) from set `{}` (policy `{policy}`)",
                rc.map_or(1, |rc| rc.min_approvals),
                rc.map_or("?", |rc| rc.approver_set.as_str()),
            )
        };
        PolicyDecision::default_deny(format!(
            "two rules hold this task and no one approval satisfies both: {}; {}. Remove one of them, or give both the same approver set",
            one(a),
            one(b)
        ))
        .into()
    })
}

/// What meets every one of `answers` when `requester` asks: the strictest of
/// them, the first on a tie. `Err` names two whose consent no one approval can
/// give, by position. No answers at all are refused.
pub fn strictest(
    answers: &[HeldDecision],
    requester: &str,
    sets: &HashMap<String, Vec<String>>,
    consent_holds: bool,
) -> Result<HeldDecision, (usize, usize)> {
    let rank = |a: &HeldDecision| strictness(a.decision.decision, consent_holds);
    let top = answers.iter().map(rank).max();
    let Some(first) = answers.iter().find(|a| Some(rank(a)) == top) else {
        return Ok(PolicyDecision::default_deny("no policy decision was reached").into());
    };
    if !consent_holds || first.decision.decision != Disposition::RequireConsent {
        return Ok(first.clone());
    }

    let mut at = Vec::new();
    let mut terms = Vec::new();
    for (i, answer) in answers.iter().enumerate() {
        if answer.decision.decision != Disposition::RequireConsent {
            continue;
        }
        let Some(rc) = &answer.decision.require_consent else {
            // Names no set, which nobody can satisfy: the gate refuses it.
            return Ok(answer.clone());
        };
        at.push(i);
        terms.push(ConsentTerms {
            approver_set: rc.approver_set.clone(),
            min_approvals: rc.min_approvals,
            exclude_requester: rc.exclude_requester,
        });
    }
    let members = |name: &str| sets.get(name).map(Vec::as_slice);
    let Some(met) = strictest_consent(&terms, members) else {
        let (a, b) = first_irreconcilable(&terms, members).unwrap_or((0, terms.len() - 1));
        return Err((at[a], at[b]));
    };
    let from = terms
        .iter()
        .position(|t| t.approver_set == met.approver_set && t.min_approvals == met.min_approvals)
        .unwrap_or(0);

    let asked = answers
        .iter()
        .any(|a| a.reauth || a.decision.decision == Disposition::RequireStepUp);
    let (met, reauth) = match asked {
        true => {
            let in_set = members(&met.approver_set).unwrap_or_default();
            beside_reauth(met, in_set, requester)
        }
        false => (met, false),
    };
    Ok(HeldDecision {
        decision: PolicyDecision {
            require_consent: Some(RequireConsent {
                approver_set: met.approver_set,
                exclude_requester: met.exclude_requester,
                min_approvals: met.min_approvals,
            }),
            ..answers[at[from]].decision.clone()
        },
        reauth,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use vta_sdk::approvals::{ApprovalRule, synthesize_rego};

    const V2: &str = "https://trusttasks.org/spec/acl/grant/0.2";
    const V3: &str = "https://trusttasks.org/spec/acl/grant/0.3";
    const V4: &str = "https://trusttasks.org/spec/acl/grant/0.4";
    /// Named by nobody, served by nobody.
    const LATER: &str = "https://trusttasks.org/spec/acl/grant/7.0";
    const OTHER_TASK: &str = "https://trusttasks.org/spec/acl/revoke/0.4";

    /// [`crate::decide`]: the version asked for alone.
    fn alone(policies: &[(i32, VersionedPolicy)], input: &PolicyInput) -> PolicyDecision {
        let plain: Vec<_> = policies
            .iter()
            .map(|(priority, p)| (*priority, p.compiled().clone()))
            .collect();
        crate::decide(&plain, input)
    }

    fn input(type_uri: &str) -> PolicyInput {
        crate::build_policy_input(type_uri, &serde_json::json!({}), "did:x", "aal1", &[], None)
    }

    fn policy(id: &str, priority: i32, body: &str) -> (i32, VersionedPolicy) {
        let source = format!("package vta.policy\nimport rego.v1\n{body}");
        (priority, VersionedPolicy::compile(&source, id).unwrap())
    }

    fn baseline() -> (i32, VersionedPolicy) {
        policy("default", 0, r#"decision := {"decision": "allow"}"#)
    }

    fn rules(rules: &[ApprovalRule]) -> (i32, VersionedPolicy) {
        (
            200,
            VersionedPolicy::compile(&synthesize_rego(rules), DECLARATIVE_POLICY_ID).unwrap(),
        )
    }

    fn consent(uri: &str, set: &str, min: u32) -> ApprovalRule {
        ApprovalRule {
            min_approvals: Some(min),
            ..ApprovalRule::consent(uri, set)
        }
    }

    fn sets() -> HashMap<String, Vec<String>> {
        let dids = |names: &[&str]| names.iter().map(|n| n.to_string()).collect();
        HashMap::from([
            ("all".to_string(), dids(&["a", "b", "c"])),
            ("some".to_string(), dids(&["a", "b"])),
            ("apart".to_string(), dids(&["d"])),
        ])
    }

    fn decided(policies: &[(i32, VersionedPolicy)], uri: &str) -> PolicyDecision {
        decide_every_version(policies, &input(uri), &[], &sets(), true).decision
    }

    #[test]
    fn a_policy_s_literals_name_versions() {
        let named = |source: &str| {
            named_versions(source)
                .into_iter()
                .map(|n| (n.task, n.version))
                .collect::<Vec<_>>()
        };
        let of = |task: &str, version: &str| (task.to_string(), version.to_string());
        let task = "https://trusttasks.org/spec/acl/grant";
        assert_eq!(
            named(&format!("x == \"{V3}\" # not \"{V4}\"")),
            [of(task, "0.3")]
        );
        assert_eq!(
            named(&format!("{{\"{V3}#request\", `{V4}`}}")),
            [of(task, "0.3"), of(task, "0.4"),]
        );
        assert_eq!(
            named(r#"endswith(u, "/acl/grant/0.3"); u == "https:\/\/x\/acl\/grant\/0.4""#),
            [of("acl/grant", "0.3"), of("https://x/acl/grant", "0.4")]
        );
        // No task before the version, or not one written out.
        for alone in [
            r#"endswith(u, "/0.3"); v == "0.3""#,
            r#"glob.match("https://trusttasks.org/spec/acl/*/0.3", [], u)"#,
            r#"regex.match("^.*/acl/grant/0\\.[34]$", u)"#,
            r#"startswith(u, "https://trusttasks.org/spec/acl/")"#,
        ] {
            assert_eq!(named(alone), [], "{alone}");
        }
        for regex in [r#""^.*/acl/grant/0\\.3$""#, r"`/acl/grant/0\.3$`"] {
            assert_eq!(named(regex), [of("acl/grant", "0.3")], "{regex}");
        }
        assert_eq!(
            named(r#"unterminated "acl/grant/0.3"#),
            [of("acl/grant", "0.3")]
        );
    }

    #[test]
    fn only_whole_segments_name_a_task() {
        let p = [policy(
            "p",
            1,
            r#"decision := {"decision": "deny"} if endswith(input.request.typeUri, "grant/0.3")"#,
        )];
        assert_eq!(other_versions(&p, V4), [V3]);
        assert!(other_versions(&p, V3).is_empty(), "itself");
        assert!(other_versions(&p, OTHER_TASK).is_empty());
        assert!(other_versions(&p, "https://trusttasks.org/spec/x/regrant/0.4").is_empty());
        assert!(other_versions(&p, "not a type uri").is_empty());
    }

    #[test]
    fn a_rule_for_one_version_holds_them_all() {
        for named in [V2, V3, V4] {
            let p = [baseline(), rules(&[ApprovalRule::reauth(named)])];
            for asked in [V2, V3, V4, LATER] {
                assert_eq!(
                    decided(&p, asked).decision,
                    Disposition::RequireStepUp,
                    "{named} holds {asked}"
                );
            }
            assert_eq!(decided(&p, OTHER_TASK).decision, Disposition::Allow);
        }
    }

    #[test]
    fn the_strictest_rule_wins_in_either_direction() {
        let p = [
            baseline(),
            rules(&[ApprovalRule::reauth(V3), consent(V4, "all", 2)]),
        ];
        for asked in [V3, V4, LATER] {
            let d = decided(&p, asked);
            assert_eq!(d.decision, Disposition::RequireConsent, "{asked}");
            assert_eq!(d.require_consent.unwrap().min_approvals, 2);
        }
    }

    #[test]
    fn two_consents_one_approval_satisfies() {
        let p = [
            baseline(),
            rules(&[
                ApprovalRule {
                    exclude_requester: Some(true),
                    ..consent(V3, "all", 1)
                },
                consent(V4, "some", 2),
            ]),
        ];
        for asked in [V3, V4, LATER] {
            let rc = decided(&p, asked).require_consent.expect("consent");
            assert_eq!(
                (
                    rc.approver_set.as_str(),
                    rc.min_approvals,
                    rc.exclude_requester
                ),
                ("some", 2, true),
                "{asked}"
            );
        }
    }

    #[test]
    fn two_consents_no_one_approval_satisfies_are_refused_by_name() {
        let p = [
            baseline(),
            rules(&[consent(V3, "some", 1), consent(V4, "apart", 1)]),
        ];
        for asked in [V3, V4, LATER] {
            let d = decided(&p, asked);
            assert_eq!(d.decision, Disposition::Deny, "{asked}");
            let why = d.explanation.unwrap();
            for part in [V3, V4, "`some`", "`apart`", "`approvals`"] {
                assert!(why.contains(part), "{part} in {why}");
            }
        }
        // A task no quorum may hold is not refused for it.
        let d = decide_every_version(&p, &input(V3), &[], &sets(), false).decision;
        assert_eq!(d.decision, Disposition::RequireConsent);
    }

    /// Where a consent requirement holds nothing, it must not hide a step-up.
    #[test]
    fn a_consent_that_holds_nothing_does_not_outrank_a_step_up() {
        let p = [
            baseline(),
            rules(&[ApprovalRule::reauth(V3), consent(V4, "all", 1)]),
        ];
        for asked in [V3, V4] {
            assert_eq!(
                decide_every_version(&p, &input(asked), &[], &sets(), false)
                    .decision
                    .decision,
                Disposition::RequireStepUp,
                "{asked}"
            );
        }
    }

    #[test]
    fn a_hand_written_refusal_holds_the_other_versions() {
        let abstains = format!(
            r#"decision := {{"decision": "deny", "explanation": "frozen"}} if input.request.typeUri == "{V3}""#
        );
        let allows_the_rest = format!(
            r#"decision := {{"decision": "allow"}} if input.request.typeUri != "{V3}"
            decision := {{"decision": "deny", "explanation": "frozen"}} if input.request.typeUri == "{V3}""#
        );
        for body in [abstains, allows_the_rest] {
            for priority in [-5, 10, 300] {
                // Below the baseline it decides nothing, for any version.
                let p = [baseline(), policy("mine", priority, &body)];
                let d = decided(&p, V4);
                if priority < 0 {
                    assert_eq!(d.decision, Disposition::Allow);
                    continue;
                }
                assert_eq!(d.decision, Disposition::Deny, "{body}");
                let why = d.explanation.unwrap();
                for part in ["`mine`", V3, V4, "frozen", "by name"] {
                    assert!(why.contains(part), "{part} in {why}");
                }
                assert_eq!(decided(&p, OTHER_TASK).decision, Disposition::Allow);
            }
        }
    }

    #[test]
    fn a_policy_that_names_the_version_is_taken_at_its_word() {
        let p = [
            baseline(),
            policy(
                "mine",
                300,
                &format!(
                    r#"decision := {{"decision": "deny"}} if input.request.typeUri == "{V3}"
                    decision := {{"decision": "allow"}} if input.request.typeUri == "{V4}""#
                ),
            ),
            rules(&[ApprovalRule::reauth(V2)]),
        ];
        assert_eq!(decided(&p, V3).decision, Disposition::Deny);
        assert_eq!(decided(&p, V4).decision, Disposition::Allow);
        assert_eq!(decided(&p, LATER).decision, Disposition::Deny);
    }

    /// A policy that names the version speaks for what stands below it, not for a
    /// policy above it that refuses, or asks more of, another version.
    #[test]
    fn a_policy_that_names_the_version_does_not_answer_for_those_above_it() {
        let above = |decision: &str| {
            let p = [
                baseline(),
                policy(
                    "above",
                    300,
                    &format!(r#"decision := {decision} if input.request.typeUri == "{V3}""#),
                ),
                policy(
                    "below",
                    100,
                    &format!(
                        r#"decision := {{"decision": "allow"}} if input.request.typeUri == "{V4}""#
                    ),
                ),
            ];
            decided(&p, V4).decision
        };
        let asks = r#"{"decision": "requireConsent", "requireConsent": {"approverSet": "all", "minApprovals": 1, "excludeRequester": true}}"#;
        assert_eq!(above(asks), Disposition::RequireConsent);
        assert_eq!(
            above(r#"{"decision": "requireStepUp"}"#),
            Disposition::RequireStepUp
        );
        assert_eq!(above(r#"{"decision": "deny"}"#), Disposition::Deny);
    }

    /// A re-authentication one of the answers already carries is not lost when
    /// they are put together once more, as over several contexts.
    #[test]
    fn a_reauth_beside_a_consent_survives_the_next_combination() {
        let of = |set: &str, reauth: bool| HeldDecision {
            decision: PolicyDecision {
                decision: Disposition::RequireConsent,
                require_consent: Some(RequireConsent {
                    approver_set: set.into(),
                    exclude_requester: false,
                    min_approvals: 1,
                }),
                ..PolicyDecision::default_deny("")
            },
            reauth,
        };
        for answers in [
            [of("apart", true), of("apart", false)],
            [of("apart", false), of("apart", true)],
        ] {
            let held = strictest(&answers, "d", &sets(), true).expect("one approval meets both");
            assert!(held.reauth, "d alone is in the set: {held:?}");
        }
    }

    /// A rule for the requested version does not take away what a policy below the
    /// rules asks of another, unless that policy names the requested one too.
    #[test]
    fn a_rule_does_not_hide_the_policies_below_it() {
        let asks = |rest: &str| {
            format!(
                r#"decision := {{"decision": "requireConsent", "requireConsent": {{"approverSet": "all", "minApprovals": 1, "excludeRequester": true}}}} if input.request.typeUri == "{V3}"
                {rest}"#
            )
        };
        let named = asks(&format!(
            r#"decision := {{"decision": "allow"}} if input.request.typeUri == "{V4}""#
        ));
        for priority in [100, 300] {
            let of = |body: &str, asked: &str| {
                let p = [
                    baseline(),
                    policy("mine", priority, body),
                    rules(&[ApprovalRule::reauth(V4)]),
                ];
                decided(&p, asked).decision
            };
            for asked in [V2, V3, V4, LATER] {
                assert_eq!(
                    of(&asks(""), asked),
                    Disposition::RequireConsent,
                    "{asked} at {priority}"
                );
            }
            // Below the rules, the rule for 0.4 decides; above them, it does.
            let by_name = match priority {
                100 => Disposition::RequireStepUp,
                _ => Disposition::Allow,
            };
            assert_eq!(of(&named, V4), by_name, "{priority}");
            assert_eq!(of(&named, V3), Disposition::RequireConsent, "{priority}");
        }
    }

    /// The caller's own approval does not replace the re-authentication another
    /// version asks for.
    #[test]
    fn the_caller_does_not_approve_its_way_past_a_reauth() {
        let held = |set: &str, min: u32, who: &str| {
            let p = [
                baseline(),
                rules(&[ApprovalRule::reauth(V3), consent(V4, set, min)]),
            ];
            let mut input = input(V3);
            input.consumer.did = who.into();
            let held = decide_every_version(&p, &input, &[], &sets(), true);
            let rc = held.decision.require_consent.expect("consent");
            (rc.exclude_requester, held.reauth)
        };
        assert_eq!(held("all", 1, "a"), (true, false), "b or c approves");
        assert_eq!(held("some", 2, "a"), (false, true), "a and b, and a's own");
        assert_eq!(held("apart", 1, "d"), (false, true), "nobody else is in it");
        assert_eq!(held("apart", 1, "a"), (true, false), "never counted");
    }

    /// A policy that names a version and no task speaks of that version alone,
    /// also when it fails, and never comes between an administrator and the
    /// policies.
    #[test]
    fn a_version_without_a_task_holds_that_version_alone() {
        let upsert = |v: &str| format!("https://trusttasks.org/spec/policy/upsert/{v}");
        let delete = "https://trusttasks.org/spec/policy/delete/0.1";
        let lone = r#"endswith(input.request.typeUri, "/0.3")"#;
        let deny = format!(r#"decision := {{"decision": "deny"}} if {lone}"#);
        let fails = format!("{deny}\ndecision := {{\"decision\": \"allow\"}} if {lone}");
        for body in [deny, fails] {
            let p = [baseline(), policy("mine", 10, &body)];
            assert_eq!(decided(&p, V3).decision, Disposition::Deny);
            for open in [V2, V4, &upsert("0.4"), delete] {
                assert_eq!(decided(&p, open).decision, Disposition::Allow, "{open}");
            }
        }
        // By name, a refusal of one version of them leaves the others as well.
        for old in [upsert("0.2"), delete.replace("0.1", "0.0")] {
            let is = format!(r#"input.request.typeUri == "{old}""#);
            let deny = format!(r#"decision := {{"decision": "deny"}} if {is}"#);
            let fails = format!("{deny}\ndecision := {{\"decision\": \"allow\"}} if {is}");
            for body in [deny, fails] {
                let p = [
                    baseline(),
                    policy("mine", 300, &body),
                    rules(&[consent(&old, "apart", 1)]),
                ];
                for open in [upsert("0.3").as_str(), delete] {
                    assert_eq!(decided(&p, open).decision, Disposition::Allow, "{open}");
                }
                assert_eq!(decided(&p, &old).decision, Disposition::Deny);
            }
        }
    }

    /// Below the approval rules it would not have decided the version it names
    /// either.
    #[test]
    fn an_allow_below_the_rules_relaxes_nothing() {
        let mine =
            format!(r#"decision := {{"decision": "allow"}} if input.request.typeUri == "{V4}""#);
        let p = [
            baseline(),
            policy("mine", 10, &mine),
            rules(&[ApprovalRule::reauth(V3)]),
        ];
        assert_eq!(
            decided(&p, V4).decision,
            Disposition::RequireStepUp,
            "the rules stand above it"
        );
    }

    #[test]
    fn a_version_elsewhere_in_the_source_is_not_an_answer() {
        for mention in [
            r#"note := "0.4""#,
            r#"note := "acl/*/0.4""#,
            &format!("# {V4} is fine"),
            &format!("note := \"{OTHER_TASK}\""),
            &format!("note := \"use {V4} instead\""),
        ] {
            let body = format!(
                r#"{mention}
                decision := {{"decision": "deny"}} if input.request.typeUri == "{V3}"
                decision := {{"decision": "allow"}} if input.request.typeUri != "{V3}""#
            );
            assert_eq!(
                decided(&[policy("mine", 1, &body)], V4).decision,
                Disposition::Deny,
                "{mention}"
            );
        }
    }

    #[test]
    fn another_version_s_allow_relaxes_nothing() {
        let mine =
            format!(r#"decision := {{"decision": "allow"}} if input.request.typeUri == "{V3}""#);
        let p = [
            baseline(),
            policy("mine", 300, &mine),
            rules(&[ApprovalRule::reauth(V4)]),
        ];
        assert_eq!(decided(&p, V3).decision, Disposition::Allow);
        assert_eq!(decided(&p, V4).decision, Disposition::RequireStepUp);
        // And with nothing at all for the version asked, there is no decision.
        assert_eq!(
            decided(&[policy("mine", 300, &mine)], V4).decision,
            Disposition::Deny
        );
    }

    /// A policy that fails for another version leaves unknown what that version
    /// requires: the gate stays shut for this task, and only for it.
    #[test]
    fn an_evaluation_error_for_another_version_refuses_that_task_only() {
        // Two complete rules that disagree for 0.3 are an evaluation error.
        let body = format!(
            r#"decision := {{"decision": "allow"}} if input.request.typeUri == "{V3}"
            decision := {{"decision": "deny"}} if input.request.typeUri == "{V3}""#
        );
        let p = [baseline(), policy("broken", 10, &body)];
        assert_eq!(decided(&p, V3).decision, Disposition::Deny, "as before");
        let d = decided(&p, V4);
        assert_eq!(d.decision, Disposition::Deny);
        let why = d.explanation.unwrap();
        for part in ["`broken`", V3, V4] {
            assert!(why.contains(part), "{part} in {why}");
        }
        assert_eq!(decided(&p, OTHER_TASK).decision, Disposition::Allow);
        // The way out it names works.
        let p = [
            baseline(),
            policy(
                "broken",
                10,
                &format!(
                    "{body}\ndecision := {{\"decision\": \"allow\"}} if input.request.typeUri == \"{V4}\""
                ),
            ),
        ];
        assert_eq!(decided(&p, V4).decision, Disposition::Allow);
    }

    #[test]
    fn scoped_rules_apply_per_version_and_the_strictest_wins() {
        let scoped = |rule: ApprovalRule, contexts: &[&str]| ApprovalRule {
            contexts: contexts.iter().map(|c| c.to_string()).collect(),
            ..rule
        };
        let p = [
            baseline(),
            rules(&[
                scoped(ApprovalRule::reauth(V3), &["acme", "corp"]),
                scoped(consent(V4, "all", 2), &["corp"]),
            ]),
        ];
        let at = |uri: &str, context: &str| {
            let mut input = input(uri);
            input.context_id = context.into();
            decide_every_version(&p, &input, &[], &sets(), true)
                .decision
                .decision
        };
        for uri in [V3, V4] {
            assert_eq!(at(uri, "acme"), Disposition::RequireStepUp);
            assert_eq!(at(uri, "corp"), Disposition::RequireConsent);
            assert_eq!(at(uri, "elsewhere"), Disposition::Allow);
        }
    }

    /// What the caller brings: a re-authentication, and who approved.
    #[derive(Debug, Clone, Copy)]
    struct Brought {
        reauth: bool,
        approvers: &'static [&'static str],
    }

    const PEOPLE: [&str; 5] = ["a", "b", "c", "d", "x"];

    /// Everything a caller could bring: each group of the people the sets know.
    fn everything() -> Vec<Brought> {
        let mut out = Vec::new();
        for group in 0..1usize << PEOPLE.len() {
            let approvers: Vec<&str> = (0..PEOPLE.len())
                .filter(|i| group & (1 << i) != 0)
                .map(|i| PEOPLE[i])
                .collect();
            let approvers: &'static [&'static str] = approvers.leak();
            for reauth in [false, true] {
                out.push(Brought { reauth, approvers });
            }
        }
        out
    }

    /// Whether `held` lets `who` through with `brought`. Somebody else's approval
    /// stands in for a re-authentication; the caller's own never does.
    fn lets_through(held: &HeldDecision, who: &str, brought: &Brought, holds: bool) -> bool {
        match held.decision.decision {
            Disposition::Allow => true,
            // A task no quorum may hold: the consent asks for nothing.
            Disposition::RequireConsent if !holds => brought.reauth || !held.reauth,
            Disposition::RequireStepUp => {
                brought.reauth || brought.approvers.iter().any(|a| *a != who)
            }
            Disposition::RequireConsent => {
                let rc = held.decision.require_consent.as_ref().expect("terms");
                let sets = sets();
                let counted = brought
                    .approvers
                    .iter()
                    .filter(|a| sets[&rc.approver_set].iter().any(|m| m == *a))
                    .filter(|a| !(rc.exclude_requester && **a == who))
                    .count();
                counted >= rc.min_approvals.max(1) as usize && (brought.reauth || !held.reauth)
            }
            Disposition::Deny => false,
        }
    }

    /// The decision before versions were decided together: the version asked for,
    /// and down a fixed chain the ones it follows, the stricter of each two.
    fn before(
        policies: &[(i32, VersionedPolicy)],
        input: &PolicyInput,
        chain: &[&str],
        holds: bool,
    ) -> PolicyDecision {
        let own = alone(policies, input);
        let Some((next, rest)) = chain.split_first() else {
            return own;
        };
        let mut as_next = input.clone();
        as_next.request.type_uri = next.to_string();
        let next = before(policies, &as_next, rest, holds);
        match strictness(next.decision, holds) > strictness(own.decision, holds) {
            true => next,
            false => own,
        }
    }

    /// The first policy of `ordered` that decides `uri`, and its decision.
    fn first_to_decide(
        ordered: &[&VersionedPolicy],
        input: &PolicyInput,
        uri: &str,
    ) -> Option<(usize, PolicyDecision)> {
        let mut input = input.clone();
        input.request.type_uri = uri.into();
        ordered.iter().enumerate().find_map(|(at, p)| {
            match crate::engine::evaluate_decision(p.compiled(), &input) {
                Ok(decision) => decision.map(|d| (at, d)),
                Err(e) => Some((at, PolicyDecision::default_deny(e.to_string()))),
            }
        })
    }

    /// How many of `ordered`, from the top, may still be heard about the other
    /// versions of `asked`: those above the policy that speaks for it by name.
    /// That is the policy that decides it or, where the approval rules do, the
    /// first below them that names it. All of them where none does.
    fn above_the_speaker(
        ordered: &[&VersionedPolicy],
        rules_at: usize,
        input: &PolicyInput,
        asked: &str,
    ) -> usize {
        let names = |at: &usize| *at != rules_at && names_version(ordered[*at], asked);
        let speaker = match first_to_decide(ordered, input, asked) {
            Some((at, _)) if at == rules_at => (at + 1..ordered.len()).find(names),
            Some((at, _)) => Some(at).filter(names),
            None => None,
        };
        speaker.unwrap_or(ordered.len())
    }

    /// A small generator, so a failure is found again from its number.
    struct Dice(u64);

    impl Dice {
        fn roll(&mut self, sides: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % sides as u64) as usize
        }

        fn pick<T: Copy>(&mut self, from: &[T]) -> T {
            from[self.roll(from.len())]
        }

        /// A decision as Rego.
        fn decision(&mut self) -> String {
            match self.roll(4) {
                0 => r#"{"decision": "allow"}"#.into(),
                1 => r#"{"decision": "deny"}"#.into(),
                2 => r#"{"decision": "requireStepUp"}"#.into(),
                _ => format!(
                    r#"{{"decision": "requireConsent", "requireConsent": {{"approverSet": "{}", "minApprovals": {}, "excludeRequester": {}}}}}"#,
                    self.pick(&["all", "some", "apart"]),
                    1 + self.roll(2),
                    self.roll(2) == 0
                ),
            }
        }

        /// A policy with one to three branches, some of which may contradict each
        /// other, and whether it names each of the versions.
        fn policy(&mut self, id: &str) -> (i32, VersionedPolicy) {
            let mut body = String::new();
            for _ in 0..1 + self.roll(3) {
                let uri = self.pick(&[V2, V3, V4]);
                let version = &uri[uri.len() - 3..];
                let when = match self.roll(6) {
                    0 => format!(r#"endswith(input.request.typeUri, "/{version}")"#),
                    1 => format!(r#"endswith(input.request.typeUri, "grant/{version}")"#),
                    2 => format!(r#"input.request.typeUri != "{uri}""#),
                    3 => format!(
                        r#"input.request.typeUri == concat("/", ["https://trusttasks.org/spec/acl/grant", "{version}"])"#
                    ),
                    _ => format!(r#"input.request.typeUri == "{uri}""#),
                };
                body += &format!("decision := {} if {when}\n", self.decision());
            }
            let priority = self.pick(&[-1, 10, 100, 199, 201, 300]);
            policy(id, priority, &body)
        }

        fn rule(&mut self) -> ApprovalRule {
            let uri = self.pick(&[V2, V3, V4, OTHER_TASK]);
            if self.roll(2) == 0 {
                return ApprovalRule::reauth(uri);
            }
            ApprovalRule {
                exclude_requester: Some(self.roll(2) == 0),
                ..consent(
                    uri,
                    self.pick(&["all", "some", "apart"]),
                    1 + self.roll(2) as u32,
                )
            }
        }
    }

    /// Deciding the versions together never asks less than deciding them as
    /// before, whatever rules and policies are in force. Two exceptions, both
    /// meant: a hand-written policy that names the version asked for speaks for
    /// it, so only the policies above that one are measured for the others; and somebody
    /// else's approval stands in for a re-authentication (`lets_through`).
    #[test]
    fn never_less_than_before_over_random_policies() {
        let everything = everything();
        let (mut stricter, mut by_name, mut above, mut both, mut let_in) = (0, 0, 0, 0, 0);
        for seed in 1..=4000u64 {
            let mut dice = Dice(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
            let mut p = vec![baseline()];
            let mut hand_written = vec![];
            for i in 0..dice.roll(4) {
                hand_written.push(dice.policy(&format!("mine-{i}")));
            }
            p.extend(hand_written.iter().cloned());
            let mut declared: Vec<ApprovalRule> = Vec::new();
            for _ in 0..dice.roll(4) {
                let rule = dice.rule();
                if !declared.iter().any(|r| r.task_type == rule.task_type) {
                    declared.push(rule);
                }
            }
            p.push(rules(&declared));
            let mut ordered: Vec<(usize, &(i32, VersionedPolicy))> = p.iter().enumerate().collect();
            ordered.sort_by_key(|(_, (priority, _))| std::cmp::Reverse(*priority));
            let rules_at = ordered.iter().position(|(i, _)| *i == p.len() - 1).unwrap();
            let ordered: Vec<&VersionedPolicy> = ordered.into_iter().map(|(_, (_, p))| p).collect();
            // Some tasks are never held for a quorum.
            let holds = dice.roll(4) != 0;

            let who = dice.pick(&["a", "d", "x"]);
            // 0.4 follows 0.3, which follows 0.2, as the gate's table has it.
            for (asked, chain) in [(V2, &[][..]), (V3, &[V2][..]), (V4, &[V3, V2][..])] {
                let mut input = input(asked);
                input.consumer.did = who.into();
                let now = decide_every_version(&p, &input, chain, &sets(), holds);
                let heard = above_the_speaker(&ordered, rules_at, &input, asked);
                let mut measures = vec![alone(&p, &input)];
                let spoken_for = heard < ordered.len();
                by_name += usize::from(spoken_for);
                if !spoken_for {
                    measures.push(before(&p, &input, chain, holds));
                }
                // And no version a policy names is a way around another.
                for other in other_versions(&p, asked) {
                    if let Some((_, d)) = first_to_decide(&ordered[..heard], &input, &other) {
                        above += usize::from(spoken_for && d.decision != Disposition::Allow);
                        measures.push(d);
                    }
                }
                both += usize::from(now.reauth);
                for measure in measures {
                    let measure = HeldDecision::from(measure);
                    for brought in &everything {
                        let passes = lets_through(&now, who, brought, holds);
                        let passed = lets_through(&measure, who, brought, holds);
                        let_in += usize::from(passes);
                        stricter += usize::from(passed && !passes);
                        assert!(
                            passed || !passes,
                            "seed {seed}, {asked} by {who}: {brought:?} meets {now:?}, not \
                             {measure:?}\nrules {declared:?}\npolicies {hand_written:?}"
                        );
                    }
                }
            }
        }
        // Not vacuous: each case came up.
        assert!(
            stricter > 1000 && by_name > 1000 && above > 100 && both > 10 && let_in > 1000,
            "{stricter} {by_name} {above} {both} {let_in}"
        );
    }

    /// Not a threshold, which a loaded machine would trip over: run it with
    /// `--run-ignored only --no-capture` to see what a request costs.
    #[test]
    #[ignore = "prints timings"]
    fn cost_with_fifty_rules() {
        let fifty: Vec<ApprovalRule> = (0..50)
            .map(|i| match i {
                0 => consent(V2, "all", 1),
                1 => consent(V3, "all", 2),
                _ => ApprovalRule::reauth(format!("https://trusttasks.org/spec/some/task-{i}/0.1")),
            })
            .collect();
        let p = [baseline(), rules(&fifty)];
        for (what, uri) in [
            ("no rule for the task", OTHER_TASK),
            ("a rule for this version and one other", V3),
            ("rules for two other versions", V4),
        ] {
            let input = input(uri);
            let sets = sets();
            let time = |f: &dyn Fn() -> PolicyDecision| {
                let start = std::time::Instant::now();
                for _ in 0..500 {
                    std::hint::black_box(f());
                }
                start.elapsed() / 500
            };
            println!(
                "{what}: this version alone {:?}, every version {:?}",
                time(&|| alone(&p, &input)),
                time(&|| decide_every_version(&p, &input, &[], &sets, true).decision),
            );
        }
    }
}
