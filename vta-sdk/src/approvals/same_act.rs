//! One act under several task names (VTI-APV-001).
//!
//! Some tasks can do what another task is named for: `acl/update` gives an
//! existing entry more rights, as `acl/grant` does. A rule for one of the names
//! was meant for the act, so a request is held to the rules for the other names
//! of what it does as well, as it is to those for the other versions of its own
//! ([`super::versions`]). An approval stays bound to the request that was sent.
//!
//! The list is short and fixed. A task that merely *contains* another
//! ([`CONTAINS`]) is not on it: the VTA and `pnm approvals explain` say so, and
//! the rule for the containing task is the operator's to write.

use super::versions::task_and_version;
use super::{ApprovalRule, applicable_rule};

const SPEC: &str = "https://trusttasks.org/spec/";

/// When a request does the other task's act.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum When {
    /// Whatever it says.
    Always,
    /// The payload states this member.
    Member(&'static str),
    /// This member of the payload is true.
    Flag(&'static str),
    /// The access entry it names exists already.
    EntryExists,
    /// It gives the access entry more rights than it has.
    AddsRights,
    /// It moves the access entry to a role with more rights.
    RaisesRole,
}

impl std::fmt::Display for When {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Always => f.write_str("always"),
            Self::Member(m) => write!(f, "when the request states `{m}`"),
            Self::Flag(m) => write!(f, "when the request sets `{m}`"),
            Self::EntryExists => f.write_str("when the entry exists already"),
            Self::AddsRights => f.write_str("when the change adds rights"),
            Self::RaisesRole => f.write_str("when the new role has more rights"),
        }
    }
}

/// A request for `request` is also asked about as `also`. Both are tasks
/// without their origin and version (`acl/grant`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct SameAct {
    pub request: &'static str,
    pub also: &'static str,
    pub when: When,
}

const fn act(request: &'static str, also: &'static str, when: When) -> SameAct {
    SameAct {
        request,
        also,
        when,
    }
}

/// The tasks that do one act under several names.
pub const SAME_ACTS: &[SameAct] = &[
    act("acl/grant", "acl/update", When::EntryExists),
    act("acl/update", "acl/grant", When::AddsRights),
    act("acl/change-role", "acl/grant", When::RaisesRole),
    act("acl/change-role", "acl/update", When::RaisesRole),
    act("vault/delete", "vault/purge", When::Flag("force")),
    act("vault/purge", "vault/delete", When::Always),
    act(
        "vault/credentials/delete",
        "vault/credentials/purge",
        When::Flag("force"),
    ),
    act(
        "vault/credentials/purge",
        "vault/credentials/delete",
        When::Always,
    ),
    act(
        "vta/contexts/update",
        "vta/contexts/update-did",
        When::Member("did"),
    ),
    act(
        "vta/contexts/update-did",
        "vta/contexts/update",
        When::Always,
    ),
    act("vta/app-state/put", "vta/app-state/put-many", When::Always),
    act("vta/app-state/put-many", "vta/app-state/put", When::Always),
    act("vta/dids/update", "vta/webvh/dids/update", When::Always),
    act("vta/webvh/dids/update", "vta/dids/update", When::Always),
];

/// Tasks that do another task's work on the way to their own: `(the task, what
/// it contains)`. A name ending in `/` is every task below it. A rule for the
/// contained task does not hold the other, which is only said.
pub const CONTAINS: &[(&str, &str)] = &[
    ("vta/passkey-vms/enroll-submit", "vta/webvh/dids/update"),
    ("vta/passkey-vms/revoke", "vta/webvh/dids/update"),
    ("vta/services/", "vta/webvh/dids/update"),
    ("provision/integration", "vta/webvh/dids/create"),
    ("provision/integration", "keys/export-secret"),
    ("vta/contexts/secrets", "keys/export-secret"),
    ("device/wipe", "device/disable"),
    ("rooms/owner/anchor", "vta/webvh/dids/update"),
    ("provision/integration", "acl/grant"),
    ("acl/suspended/re-establish", "acl/grant"),
    // Puts the entries of the backup in the place of those here.
    ("vta/backup/finalize-import", "acl/grant"),
];

/// `task_type` without its origin and version, when it is one of the registry's.
fn slug(task_type: &str) -> Option<&str> {
    task_and_version(task_type)?.0.strip_prefix(SPEC)
}

impl SameAct {
    /// The rows for a request of type `task_type`, in whatever version.
    pub fn of(task_type: &str) -> impl Iterator<Item = &'static SameAct> + use<> {
        let request = slug(task_type).map(str::to_string);
        SAME_ACTS
            .iter()
            .filter(move |row| Some(row.request) == request.as_deref())
    }

    /// The Type URI of `also` in `version`.
    pub fn also_uri(&self, version: &str) -> String {
        format!("{SPEC}{}/{version}", self.also)
    }

    /// Whether `task_type` is `also`, in whatever version.
    pub fn is_also(&self, task_type: &str) -> bool {
        slug(task_type) == Some(self.also)
    }

    /// The rules for `also` that apply in `context`, one for each version named.
    pub fn rules<'a>(&self, rules: &'a [ApprovalRule], context: &str) -> Vec<&'a ApprovalRule> {
        let mut named: Vec<&str> = Vec::new();
        for rule in rules {
            if self.is_also(&rule.task_type) && !named.contains(&rule.task_type.as_str()) {
                named.push(&rule.task_type);
            }
        }
        named
            .into_iter()
            .filter_map(|n| applicable_rule(rules, n, context))
            .collect()
    }
}

/// The tasks that contain `task_type`'s, where nothing in `also_held` holds
/// them: what a rule or policy for `task_type` leaves open. `also_held` are the
/// Type URIs of the tasks held in the same way.
pub fn contained_elsewhere<'a>(
    task_type: &str,
    also_held: impl IntoIterator<Item = &'a str> + Clone,
) -> Vec<&'static str> {
    let Some(contained) = slug(task_type) else {
        return Vec::new();
    };
    let is = |container: &str, held: &str| match container.ends_with('/') {
        true => held.starts_with(container),
        false => held == container,
    };
    CONTAINS
        .iter()
        .filter(|(_, c)| *c == contained)
        .map(|(container, _)| *container)
        .filter(|container| {
            !also_held
                .clone()
                .into_iter()
                .filter_map(slug)
                .any(|held| is(container, held))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn uri(task: &str) -> String {
        format!("{SPEC}{task}/0.3")
    }

    /// Every row but the changes of an entry's role has its way back, so a rule
    /// for either name holds the act.
    #[test]
    fn each_act_is_listed_both_ways() {
        for row in SAME_ACTS {
            let back = SAME_ACTS
                .iter()
                .any(|r| r.request == row.also && r.also == row.request);
            assert!(back || row.request == "acl/change-role", "{row:?}");
        }
    }

    #[test]
    fn a_request_is_asked_about_under_its_other_names() {
        let of = |task: &str| -> Vec<&str> { SameAct::of(&uri(task)).map(|r| r.also).collect() };
        assert_eq!(of("acl/grant"), ["acl/update"]);
        assert_eq!(of("acl/change-role"), ["acl/grant", "acl/update"]);
        assert!(of("acl/revoke").is_empty());
        assert!(of("vta/contexts/update-did/more").is_empty());
        assert_eq!(
            SameAct::of("https://example.org/spec/acl/grant/0.3").count(),
            0
        );
        assert_eq!(
            SameAct::of(&uri("acl/update"))
                .next()
                .unwrap()
                .also_uri("0.4"),
            format!("{SPEC}acl/grant/0.4")
        );
    }

    #[test]
    fn a_containing_task_is_named_until_it_is_held_itself() {
        let wipe = uri("device/wipe");
        let disable = uri("device/disable");
        assert_eq!(contained_elsewhere(&disable, []), ["device/wipe"]);
        assert!(contained_elsewhere(&disable, [wipe.as_str()]).is_empty());
        assert!(
            contained_elsewhere(&wipe, []).is_empty(),
            "never the reverse"
        );
        let update = uri("vta/webvh/dids/update");
        let one = uri("vta/services/rest/enable");
        assert!(contained_elsewhere(&update, []).contains(&"vta/services/"));
        assert!(!contained_elsewhere(&update, [one.as_str()]).contains(&"vta/services/"));
    }
}
