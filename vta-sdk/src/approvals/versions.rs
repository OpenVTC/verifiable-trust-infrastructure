//! One rule, every version of its task (VTI-APV-001).
//!
//! A rule names one versioned Type URI, and the module [`super::synthesize_rego`]
//! renders compares it for equality. The operation it was written for does not
//! change with the version a caller names, so the VTA asks its rules about every
//! version of the requested task and holds the request to the strictest answer.
//! What several rules for one task come to is decided here, once, for the VTA
//! that enforces it and the CLI that explains it.

use super::same_act::SameAct;
use super::{ApprovalRule, ApproverSets, Requires, applicable_rule, is_compromise_revocation};

/// `task_type` as its task and its version: `…/spec/acl/grant/0.3` is
/// (`…/spec/acl/grant`, `0.3`). A `#request` / `#response` fragment is dropped.
/// `None` when it ends in no `<major>.<minor>`.
pub fn task_and_version(task_type: &str) -> Option<(&str, &str)> {
    let bare = task_type.split('#').next().unwrap_or(task_type);
    let (task, version) = bare.rsplit_once('/')?;
    let (major, minor) = version.split_once('.')?;
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    (!task.is_empty() && digits(major) && digits(minor)).then_some((task, version))
}

/// Whether two Type URIs name one task, in whatever version.
pub fn is_same_task(a: &str, b: &str) -> bool {
    match (task_and_version(a), task_and_version(b)) {
        (Some((a, _)), Some((b, _))) => a == b,
        _ => a == b,
    }
}

/// The tasks that manage the policies themselves, each version of which stands
/// alone: a policy written for another version, or one that fails, must not
/// close the way to correcting or removing it.
const POLICY_MANAGEMENT: [&str; 2] = [
    "https://trusttasks.org/spec/policy/upsert",
    "https://trusttasks.org/spec/policy/delete",
];

/// Whether each version of `task_type`'s task is decided by itself, never by
/// what is said of another: `policy/upsert` and `policy/delete` alone.
pub fn versions_stand_alone(task_type: &str) -> bool {
    task_and_version(task_type).is_some_and(|(task, _)| POLICY_MANAGEMENT.contains(&task))
}

/// What a consent requirement asks for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsentTerms {
    pub approver_set: String,
    pub min_approvals: u32,
    pub exclude_requester: bool,
}

impl ConsentTerms {
    /// The terms of `rule`, when it requires consent and names a set.
    pub fn of(rule: &ApprovalRule) -> Option<Self> {
        (rule.requires == Requires::Consent).then_some(())?;
        Some(Self {
            approver_set: rule.approver_set.clone()?,
            min_approvals: rule.effective_min_approvals(),
            exclude_requester: rule.effective_exclude_requester(),
        })
    }
}

/// Whether any approvals that meet `a` also meet `b`, the requester's exclusion
/// aside: at least as many approvals, all from parties `b` accepts too.
///
/// A set that is unknown or empty is comparable only with itself: nothing is
/// known of who is in it.
fn covers<'m>(
    a: &ConsentTerms,
    b: &ConsentTerms,
    members: &impl Fn(&str) -> Option<&'m [String]>,
) -> bool {
    if a.min_approvals.max(1) < b.min_approvals.max(1) {
        return false;
    }
    if a.approver_set == b.approver_set {
        return true;
    }
    match (members(&a.approver_set), members(&b.approver_set)) {
        (Some(a), Some(b)) if !a.is_empty() => a.iter().all(|did| b.contains(did)),
        _ => false,
    }
}

/// The one requirement that satisfies every one of `terms`, if one of them does:
/// the terms whose approvals would meet all the others', excluding the requester
/// if any of them does. `None` when no one of them covers the rest, or when
/// `terms` is empty.
pub fn strictest_consent<'m>(
    terms: &[ConsentTerms],
    members: impl Fn(&str) -> Option<&'m [String]>,
) -> Option<ConsentTerms> {
    let strictest = terms
        .iter()
        .find(|a| terms.iter().all(|b| covers(a, b, &members)))?;
    Some(ConsentTerms {
        exclude_requester: terms.iter().any(|t| t.exclude_requester),
        ..strictest.clone()
    })
}

/// `terms` where another version of the task asks for re-authentication: whether
/// the requester has to re-authenticate as well, and the terms with the requester
/// excluded where it does not.
///
/// An approval stands in for the re-authentication only when it is somebody
/// else's, so the requester's own does not count. Where the others in the set
/// (`members`) are too few for that, it counts, and the re-authentication is
/// asked for too: the caller's own approval alone never carries the task.
pub fn beside_reauth(
    terms: ConsentTerms,
    members: &[String],
    requester: &str,
) -> (ConsentTerms, bool) {
    let others = members.iter().filter(|m| *m != requester).count();
    if terms.exclude_requester || others >= terms.min_approvals.max(1) as usize {
        let terms = ConsentTerms {
            exclude_requester: true,
            ..terms
        };
        return (terms, false);
    }
    (terms, true)
}

/// The first two of `terms` neither of which covers the other, by position.
pub fn first_irreconcilable<'m>(
    terms: &[ConsentTerms],
    members: impl Fn(&str) -> Option<&'m [String]>,
) -> Option<(usize, usize)> {
    (0..terms.len())
        .flat_map(|i| (i + 1..terms.len()).map(move |j| (i, j)))
        .find(|&(i, j)| {
            !covers(&terms[i], &terms[j], &members) && !covers(&terms[j], &terms[i], &members)
        })
}

/// Every rule that holds `task_type` in `context`: for each version of the task
/// that a rule names, the one [`applicable_rule`] picks. The rule for the
/// version asked about comes first. Where versions stand alone
/// ([`versions_stand_alone`]), that rule and no other.
pub fn rules_holding<'a>(
    rules: &'a [ApprovalRule],
    task_type: &str,
    context: &str,
) -> Vec<&'a ApprovalRule> {
    let bare = task_type.split('#').next().unwrap_or(task_type);
    let alone = versions_stand_alone(bare);
    let mut named: Vec<&str> = Vec::new();
    for rule in rules {
        let holds = match alone {
            true => rule.task_type == bare,
            false => is_same_task(&rule.task_type, bare),
        };
        if holds && !named.contains(&rule.task_type.as_str()) {
            named.push(&rule.task_type);
        }
    }
    named.sort_by_key(|n| *n != bare);
    named
        .into_iter()
        .filter_map(|n| applicable_rule(rules, n, context))
        .collect()
}

/// Two rules for versions of one task, or for two names of one act
/// ([`super::same_act`]), that no one approval can satisfy, so the VTA refuses
/// the task wherever both apply.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrreconcilableRules {
    pub first: ApprovalRule,
    pub second: ApprovalRule,
}

impl std::fmt::Display for IrreconcilableRules {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let one = |r: &ApprovalRule| {
            format!(
                "`{}`{} needs {} approval(s) from set `{}`",
                r.task_type,
                if r.contexts.is_empty() {
                    String::new()
                } else {
                    format!(" (contexts {})", r.contexts.join(", "))
                },
                r.effective_min_approvals(),
                r.approver_set.as_deref().unwrap_or("?"),
            )
        };
        write!(
            f,
            "{}, and no one approval satisfies both of these: {}; {}. Remove one of them, or give \
             both the same approver set",
            match is_same_task(&self.first.task_type, &self.second.task_type) {
                true => "a rule holds every version of its task",
                false => "a rule holds what it is for under its other task names too",
            },
            one(&self.first),
            one(&self.second),
        )
    }
}

/// Every pair of rules that hold one task in one context and that no one
/// approval can satisfy, where no third rule there covers both.
///
/// Never for a revocation for compromise, which waits on nobody's approval
/// ([`is_compromise_revocation`]).
///
/// Which rules apply changes only at a context some rule names, so each of those
/// and "anywhere else" are all there is to look at.
pub fn irreconcilable_rules(
    rules: &[ApprovalRule],
    sets: &ApproverSets,
) -> Vec<IrreconcilableRules> {
    let members = |name: &str| sets.get(name).map(Vec::as_slice);
    let mut out: Vec<IrreconcilableRules> = Vec::new();
    for (i, rule) in rules.iter().enumerate() {
        // Once per task, from the first rule that names it.
        if is_compromise_revocation(&rule.task_type)
            || rules[..i]
                .iter()
                .any(|r| is_same_task(&r.task_type, &rule.task_type))
        {
            continue;
        }
        // Under its own name, and with each other name of the same act.
        let acts = std::iter::once(None).chain(SameAct::of(&rule.task_type).map(Some));
        for (act, context) in acts.flat_map(|act| {
            let all = std::iter::once("").chain(
                rules
                    .iter()
                    .filter(move |r| {
                        is_same_task(&r.task_type, &rule.task_type)
                            || act.is_some_and(|a| a.is_also(&r.task_type))
                    })
                    .flat_map(|r| r.contexts.iter().map(String::as_str)),
            );
            all.map(move |context| (act, context))
        }) {
            let (holding, terms): (Vec<_>, Vec<_>) = rules_holding(rules, &rule.task_type, context)
                .into_iter()
                .chain(act.into_iter().flat_map(|a| a.rules(rules, context)))
                .filter_map(|r| ConsentTerms::of(r).map(|t| (r, t)))
                .unzip();
            if terms.is_empty() || strictest_consent(&terms, members).is_some() {
                continue;
            }
            for a in 0..terms.len() {
                for b in a + 1..terms.len() {
                    let pair = IrreconcilableRules {
                        first: holding[a].clone(),
                        second: holding[b].clone(),
                    };
                    if first_irreconcilable(&[terms[a].clone(), terms[b].clone()], members)
                        .is_some()
                        && !out.iter().any(|p| {
                            *p == pair || (p.first == pair.second && p.second == pair.first)
                        })
                    {
                        out.push(pair);
                    }
                }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const V3: &str = "https://trusttasks.org/spec/acl/grant/0.3";
    // In two parts: no such version is published, and the pin census of the VTC
    // takes every whole address for a bound task.
    const V4: &str = concat!("https://", "trusttasks.org/spec/acl/grant/0.4");
    const OTHER: &str = "https://trusttasks.org/spec/acl/revoke/0.4";

    fn sets() -> ApproverSets {
        let dids = |names: &[&str]| names.iter().map(|n| format!("did:key:z{n}")).collect();
        ApproverSets::from([
            ("all".to_string(), dids(&["A", "B", "C"])),
            ("some".to_string(), dids(&["A", "B"])),
            ("apart".to_string(), dids(&["B", "D"])),
            ("none".to_string(), vec![]),
        ])
    }

    fn terms(set: &str, min: u32, exclude: bool) -> ConsentTerms {
        ConsentTerms {
            approver_set: set.into(),
            min_approvals: min,
            exclude_requester: exclude,
        }
    }

    fn strictest(terms: &[ConsentTerms]) -> Option<ConsentTerms> {
        let sets = sets();
        strictest_consent(terms, |n| sets.get(n).map(Vec::as_slice))
    }

    fn consent(task: &str, set: &str, min: u32, contexts: &[&str]) -> ApprovalRule {
        ApprovalRule {
            min_approvals: Some(min),
            contexts: contexts.iter().map(|c| c.to_string()).collect(),
            ..ApprovalRule::consent(task, set)
        }
    }

    #[test]
    fn a_type_uri_is_a_task_and_a_version() {
        let task = "https://trusttasks.org/spec/acl/grant";
        assert_eq!(task_and_version(V3), Some((task, "0.3")));
        assert_eq!(
            task_and_version(&format!("{V3}#request")),
            Some((task, "0.3"))
        );
        for not_one in ["", "acl", "/0.3", "acl/grant", "acl/grant/0.3.1", "acl/x.y"] {
            assert_eq!(task_and_version(not_one), None, "{not_one}");
        }
        assert!(is_same_task(V3, V4));
        assert!(!is_same_task(V4, OTHER));
    }

    #[test]
    fn the_requirement_that_meets_the_others_is_the_strictest() {
        // One set: more approvals, and the exclusion of either.
        assert_eq!(
            strictest(&[terms("all", 1, true), terms("all", 2, false)]),
            Some(terms("all", 2, true))
        );
        // A set inside the other, with at least as many approvals.
        for min in [1, 2] {
            assert_eq!(
                strictest(&[terms("all", 1, false), terms("some", min, false)]),
                Some(terms("some", min, false))
            );
        }
        // Inside the other, but fewer approvals: neither meets the other.
        assert_eq!(
            strictest(&[terms("all", 2, false), terms("some", 1, false)]),
            None
        );
        // Sets that only overlap.
        assert_eq!(
            strictest(&[terms("some", 1, false), terms("apart", 2, false)]),
            None
        );
        // A set nobody is in, or nobody defined, says nothing about the other.
        for unknown in ["none", "undefined"] {
            assert_eq!(
                strictest(&[terms("all", 1, false), terms(unknown, 1, false)]),
                None,
                "{unknown}"
            );
        }
        // A third that meets both settles two that do not meet each other.
        assert!(
            strictest(&[
                terms("all", 2, false),
                terms("some", 1, false),
                terms("some", 2, false),
            ])
            .is_some_and(|t| t == terms("some", 2, false))
        );
        assert_eq!(strictest(&[]), None);
    }

    #[test]
    fn every_version_s_rule_holds_the_task() {
        let rules = [
            consent(V3, "all", 1, &[]),
            consent(V4, "all", 2, &["acme"]),
            consent(OTHER, "all", 1, &[]),
        ];
        let named = |task: &str, ctx: &str| {
            rules_holding(&rules, task, ctx)
                .iter()
                .map(|r| r.task_type.clone())
                .collect::<Vec<_>>()
        };
        assert_eq!(named(V4, "acme/eng"), [V4, V3], "its own rule first");
        assert_eq!(named(V4, "other"), [V3], "the 0.4 rule is scoped");
        assert_eq!(
            named(
                concat!("https://", "trusttasks.org/spec/acl/grant/9.9"),
                "other"
            ),
            [V3],
            "a version nobody has heard of"
        );
        assert!(named("https://trusttasks.org/spec/acl/show/0.3", "acme").is_empty());
    }

    #[test]
    fn the_policy_tasks_stand_alone() {
        let upsert = |v: &str| format!("https://trusttasks.org/spec/policy/upsert/{v}");
        let rules = [
            consent(&upsert("0.2"), "some", 1, &[]),
            consent(&upsert("0.3"), "apart", 1, &[]),
        ];
        let held = |v: &str| rules_holding(&rules, &upsert(v), "acme").len();
        assert_eq!((held("0.3"), held("0.4")), (1, 0));
        assert!(irreconcilable_rules(&rules, &sets()).is_empty());
        assert!(versions_stand_alone(
            "https://trusttasks.org/spec/policy/delete/0.1#request"
        ));
        assert!(!versions_stand_alone(V3));
        assert!(!versions_stand_alone(concat!(
            "https://",
            "trusttasks.org/spec/policy/list/0.1"
        )));
    }

    /// The caller's own approval never replaces its re-authentication.
    #[test]
    fn beside_a_reauth_somebody_else_approves_or_the_caller_does_both() {
        let sets = sets();
        let beside = |t: ConsentTerms, who: &str| {
            let members = sets[&t.approver_set].clone();
            beside_reauth(t, &members, who)
        };
        let in_it = "did:key:zA";
        for (set, min, reauth) in [
            ("all", 1, false),
            ("all", 2, false),
            ("all", 3, true),
            ("some", 1, false),
            ("some", 2, true),
            ("none", 1, true),
        ] {
            assert_eq!(
                beside(terms(set, min, false), in_it),
                (terms(set, min, !reauth), reauth),
                "{set} {min}"
            );
        }
        // Excluded by the rule itself: as it was.
        assert_eq!(
            beside(terms("some", 2, true), in_it),
            (terms("some", 2, true), false)
        );
        // Not in the set: its approval would not have counted.
        assert_eq!(
            beside(terms("some", 2, false), "did:key:zX"),
            (terms("some", 2, true), false)
        );
    }

    #[test]
    fn rules_that_no_one_approval_satisfies_are_named_once() {
        let clash = [
            consent(V3, "some", 1, &[]),
            consent(V4, "apart", 1, &["acme", "corp"]),
        ];
        let found = irreconcilable_rules(&clash, &sets());
        assert_eq!(found.len(), 1);
        let text = found[0].to_string();
        for part in [V3, V4, "`some`", "`apart`", "acme"] {
            assert!(text.contains(part), "{part} in {text}");
        }
        // One contained in the other, different tasks, scopes that never meet,
        // and a task that waits on no approval.
        let revocation = |v: &str| format!("{}{v}", super::super::COMPROMISE_REVOCATION_PREFIX);
        for fine in [
            vec![consent(V3, "all", 1, &[]), consent(V4, "some", 1, &[])],
            vec![consent(V3, "some", 1, &[]), consent(OTHER, "apart", 1, &[])],
            vec![
                consent(V3, "some", 1, &["acme"]),
                consent(V4, "apart", 1, &["corp"]),
            ],
            vec![ApprovalRule::reauth(V3), consent(V4, "apart", 1, &[])],
            vec![
                consent(&revocation("1.3"), "some", 1, &[]),
                consent(&revocation("1.5"), "apart", 1, &[]),
            ],
        ] {
            assert!(irreconcilable_rules(&fine, &sets()).is_empty(), "{fine:?}");
        }
        // Scopes that meet only below: `acme/eng` is held by both.
        assert_eq!(
            irreconcilable_rules(
                &[
                    consent(V3, "some", 1, &["acme"]),
                    consent(V4, "apart", 1, &["acme/eng"]),
                ],
                &sets()
            )
            .len(),
            1
        );
    }
}
