//! `pnm vta tasks` / `cnm community tasks` — which Trust Tasks a node serves.
//!
//! Both ask the node itself, through the framework's `trust-task-discovery`
//! task (0.3 to a VTA, 0.4 to a VTC), which each answers from its own dispatch
//! table — so the answer is what is actually routed, not what someone listed.
//! Discovery is answered to any caller the node can identify: a VTA session, or
//! a document signed by a DID the VTC's ACL knows. An identity the VTA's ACL
//! does not know, when the VTA runs its HCP provider, is told only the tasks it
//! may invoke.
//!
//! Two modes:
//!
//! - **list** — every served Type URI, grouped by family (the slug's parent:
//!   `rooms/owner` for `rooms/owner/retire`), with the versions served for each
//!   slug.
//! - **check** — `--check <uri>`, repeatable. A versioned query
//!   (`rooms/owner/retire/0.1`) is served or missing; a bare slug
//!   (`rooms/owner/retire`) reports the versions served and is missing only
//!   when none is. Any missing check makes the command fail, so it can gate a
//!   script: `pnm vta tasks --check vta/dids/attest/0.1 && …`.
//!
//! A query may be the full Type URI (`https://trusttasks.org/spec/…`, a
//! `#response` fragment is ignored) or the short form after `spec/`.
//!
//! Discovery says whether the node knows a task at a version. It is not a
//! wire-compatibility check: two ends serving the same version can still
//! disagree about a payload's spelling.

use std::collections::{BTreeMap, BTreeSet};

use vta_sdk::client::VtaClient;
use vtc_client::VtcClient;

use crate::render::{BOLD, DIM, GREEN, OwnText, RED, RESET, own_text, print_own};

/// The prefix every Trust Task Type URI shares; the short form is what follows.
pub const SPEC_PREFIX: &str = "https://trusttasks.org/spec/";

type CliResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// One `--check` query, normalised.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaskQuery {
    /// What the operator typed, for the report.
    pub input: String,
    /// The slug: `rooms/owner/retire`.
    pub slug: String,
    /// The version, when the query named one: `0.1`.
    pub version: Option<String>,
}

/// Whether `s` reads as a Trust Task version: `<major>.<minor>`, digits only.
fn is_version(s: &str) -> bool {
    s.split_once('.').is_some_and(|(major, minor)| {
        !major.is_empty()
            && !minor.is_empty()
            && major.bytes().all(|b| b.is_ascii_digit())
            && minor.bytes().all(|b| b.is_ascii_digit())
    })
}

/// Split a served Type URI into slug and version.
///
/// `None` for anything that is not under `https://trusttasks.org/spec/` (a
/// served URI elsewhere is listed as it is, never guessed at).
fn split_uri(uri: &str) -> Option<(String, Option<String>)> {
    let uri = uri.split('#').next().unwrap_or(uri);
    split_short(uri.strip_prefix(SPEC_PREFIX)?)
}

/// Split the part of a Type URI after `spec/` into slug and version.
fn split_short(short: &str) -> Option<(String, Option<String>)> {
    let short = short.trim_matches('/');
    if short.is_empty() {
        return None;
    }
    match short.rsplit_once('/') {
        Some((slug, last)) if is_version(last) && !slug.is_empty() => {
            Some((slug.to_string(), Some(last.to_string())))
        }
        _ => Some((short.to_string(), None)),
    }
}

/// Split an operator's `--check` into slug and version: the full Type URI, or
/// the short form after `spec/` (a leading `/` or `spec/` is accepted).
///
/// Stricter than [`split_uri`]: a slug never contains a `.`, so a host without
/// a scheme (`trusttasks.org/spec/…`) or a bare version (`0.1`) is refused as
/// malformed rather than reported missing.
fn split_query(input: &str) -> Option<(String, Option<String>)> {
    let input = input.split('#').next().unwrap_or(input);
    let short = match input.strip_prefix(SPEC_PREFIX) {
        Some(rest) => rest,
        None if input.contains("://") => return None,
        None => {
            let trimmed = input.trim_matches('/');
            // `spec`, `spec/` and `/spec/` name the namespace with no task in
            // it: malformed, not a missing task called `spec`.
            if trimmed == "spec" {
                return None;
            }
            trimmed.strip_prefix("spec/").unwrap_or(trimmed)
        }
    };
    let (slug, version) = split_short(short)?;
    if slug.contains('.') || slug.split('/').any(str::is_empty) {
        return None;
    }
    Some((slug, version))
}

/// A `--check` argument that is not a Trust Task type: a usage fault, exit
/// [`crate::exit::CONFIG`].
#[derive(Debug, thiserror::Error)]
#[error(
    "'{0}' is not a Trust Task type: give the short form (`rooms/owner/retire/0.1`, or \
     `rooms/owner/retire` for every version) or the full URI under {SPEC_PREFIX}"
)]
pub struct BadTaskQuery(pub String);

/// Normalise a `--check` argument.
pub fn parse_query(input: &str) -> Result<TaskQuery, BadTaskQuery> {
    let trimmed = input.trim();
    match split_query(trimmed) {
        Some((slug, version)) => Ok(TaskQuery {
            input: trimmed.to_string(),
            slug,
            version,
        }),
        None => Err(BadTaskQuery(trimmed.to_string())),
    }
}

/// Order versions numerically (`0.10` after `0.9`), unreadable ones last.
fn version_key(v: &str) -> (u8, u64, u64, String) {
    match v.split_once('.') {
        Some((a, b)) => match (a.parse(), b.parse()) {
            (Ok(a), Ok(b)) => (0, a, b, String::new()),
            _ => (1, 0, 0, v.to_string()),
        },
        None => (1, 0, 0, v.to_string()),
    }
}

/// What a node serves, indexed by slug.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Catalog {
    /// Slug → the versions served for it, in order.
    pub slugs: BTreeMap<String, Vec<String>>,
    /// Served URIs that are not versioned Trust Task types, as given.
    pub other: Vec<String>,
}

impl Catalog {
    /// Index a discovery answer's Type URIs.
    pub fn from_uris<S: AsRef<str>>(uris: &[S]) -> Self {
        let mut slugs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut other = BTreeSet::new();
        for uri in uris {
            let uri = uri.as_ref();
            match split_uri(uri) {
                Some((slug, Some(version))) => {
                    slugs.entry(slug).or_default().insert(version);
                }
                _ => {
                    other.insert(uri.to_string());
                }
            }
        }
        Catalog {
            slugs: slugs
                .into_iter()
                .map(|(slug, versions)| {
                    let mut v: Vec<String> = versions.into_iter().collect();
                    v.sort_by_key(|v| version_key(v));
                    (slug, v)
                })
                .collect(),
            other: other.into_iter().collect(),
        }
    }

    /// The number of served Type URIs indexed by slug.
    pub fn type_count(&self) -> usize {
        self.slugs.values().map(Vec::len).sum()
    }

    /// Slugs grouped by family — the slug's parent, or the slug itself when it
    /// has a single segment (`trust-task-discovery`).
    pub fn families(&self) -> BTreeMap<&str, Vec<(&str, &[String])>> {
        let mut out: BTreeMap<&str, Vec<(&str, &[String])>> = BTreeMap::new();
        for (slug, versions) in &self.slugs {
            let (family, task) = match slug.rsplit_once('/') {
                Some((family, task)) => (family, task),
                None => (slug.as_str(), ""),
            };
            out.entry(family)
                .or_default()
                .push((task, versions.as_slice()));
        }
        out
    }
}

/// The answer to one `--check`.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CheckResult {
    /// What the operator typed.
    pub query: String,
    /// The full Type URI asked about (without a version for a bare slug).
    pub type_uri: String,
    /// The version asked about, if any.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// The asked version is served — for a bare slug, any version is.
    pub served: bool,
    /// Every version of the slug the node serves.
    pub served_versions: Vec<String>,
}

/// Answer each query from the catalog.
pub fn check(catalog: &Catalog, queries: &[TaskQuery]) -> Vec<CheckResult> {
    queries
        .iter()
        .map(|q| {
            let served_versions = catalog.slugs.get(&q.slug).cloned().unwrap_or_default();
            let served = match &q.version {
                Some(v) => served_versions.contains(v),
                None => !served_versions.is_empty(),
            };
            let type_uri = match &q.version {
                Some(v) => format!("{SPEC_PREFIX}{}/{v}", q.slug),
                None => format!("{SPEC_PREFIX}{}", q.slug),
            };
            CheckResult {
                query: q.input.clone(),
                type_uri,
                version: q.version.clone(),
                served,
                served_versions,
            }
        })
        .collect()
}

/// The list, as the terminal shows it. `subject` is `VTA` or `VTC`.
pub fn render_list(catalog: &Catalog, subject: &str, framework: Option<&str>) -> OwnText {
    let families = catalog.families();
    let mut out = own_text!(
        "{BOLD}The {subject} serves {} Trust Task types{RESET} \
         {DIM}({} tasks in {} families{}){RESET}\n",
        catalog.type_count(),
        catalog.slugs.len(),
        families.len(),
        framework
            .map(|f| format!(", framework {f}"))
            .unwrap_or_default(),
    );
    for (family, tasks) in &families {
        // Versions line up within a family; one long name elsewhere does not
        // push every column across the screen.
        let width = tasks
            .iter()
            .map(|(task, _)| task.len().max(1))
            .max()
            .unwrap_or(1);
        out.add(&own_text!("\n{BOLD}{family}{RESET}\n"));
        for (task, versions) in tasks {
            let name = if task.is_empty() { "-" } else { task };
            out.add(&own_text!("  {name:<width$}  {}\n", versions.join(", ")));
        }
    }
    if !catalog.other.is_empty() {
        out.add(&own_text!("\n{BOLD}other{RESET}\n"));
        for uri in &catalog.other {
            out.add(&own_text!("  {uri}\n"));
        }
    }
    out
}

/// The check results, as the terminal shows them.
pub fn render_checks(results: &[CheckResult], subject: &str) -> OwnText {
    let mut out = OwnText::default();
    for r in results {
        let short = r.type_uri.strip_prefix(SPEC_PREFIX).unwrap_or(&r.type_uri);
        out.add(&match (&r.version, r.served) {
            (Some(_), true) => own_text!("{GREEN}✓{RESET} {short}  served"),
            (None, true) => own_text!(
                "{GREEN}✓{RESET} {short}  served at {}",
                r.served_versions.join(", ")
            ),
            (_, false) if r.served_versions.is_empty() => {
                own_text!("{RED}✗{RESET} {short}  not served by this {subject} at any version")
            }
            (_, false) => own_text!(
                "{RED}✗{RESET} {short}  not served {DIM}(this {subject} serves {}){RESET}",
                r.served_versions.join(", ")
            ),
        });
        out.add(&own_text!("\n"));
    }
    out
}

/// The `--json` form of the list. `other` is always present: served URIs that
/// are not versioned Trust Task types, usually empty. `frameworkVersion` is
/// always present too, `null` when the node states none (it is optional in
/// discovery), so the shape is the same for every node.
pub fn list_json(catalog: &Catalog, subject: &str, framework: Option<&str>) -> serde_json::Value {
    let tasks: Vec<serde_json::Value> = catalog
        .slugs
        .iter()
        .map(|(slug, versions)| {
            serde_json::json!({
                "slug": slug,
                "family": slug.rsplit_once('/').map_or(slug.as_str(), |(f, _)| f),
                "versions": versions,
            })
        })
        .collect();
    serde_json::json!({
        "node": subject,
        "tasks": tasks,
        "other": catalog.other,
        "frameworkVersion": framework,
    })
}

/// The `--json` form of the checks. `frameworkVersion` is always present,
/// `null` when the node states none.
pub fn checks_json(
    results: &[CheckResult],
    subject: &str,
    framework: Option<&str>,
) -> serde_json::Value {
    serde_json::json!({
        "node": subject,
        "checks": results,
        "frameworkVersion": framework,
    })
}

/// A `--check` that came back missing: the command's failure, exit
/// [`crate::exit::NOT_FOUND`].
#[derive(Debug, thiserror::Error)]
#[error("{missing} of {total} checked Trust Task type(s) not served by this {subject}")]
pub struct TasksMissing {
    /// Queries not served.
    pub missing: usize,
    /// Queries asked.
    pub total: usize,
    /// `VTA` or `VTC`.
    pub subject: &'static str,
}

/// Parse every `--check`, so a typo fails before a round trip.
fn parse_queries(checks: &[String]) -> Result<Vec<TaskQuery>, BadTaskQuery> {
    checks.iter().map(|c| parse_query(c)).collect()
}

/// Validate every `--check` without reaching the node. The CLIs call this
/// before connecting, so a malformed check exits [`crate::exit::CONFIG`]
/// whatever the state of the session.
pub fn validate_checks(checks: &[String]) -> Result<(), BadTaskQuery> {
    parse_queries(checks).map(|_| ())
}

/// Print the list or the checks for a discovery answer — JSON when `json` —
/// and fail when a check is missing.
pub fn report<S: AsRef<str>>(
    served: &[S],
    framework: Option<&str>,
    checks: &[String],
    subject: &'static str,
    json: bool,
) -> CliResult {
    let queries = parse_queries(checks)?;
    let catalog = Catalog::from_uris(served);

    if queries.is_empty() {
        if json {
            crate::render::print_json(&list_json(&catalog, subject, framework))?;
        } else {
            print_own(&render_list(&catalog, subject, framework));
        }
        return Ok(());
    }

    let results = check(&catalog, &queries);
    if json {
        crate::render::print_json(&checks_json(&results, subject, framework))?;
    } else {
        print_own(&render_checks(&results, subject));
    }
    let missing = results.iter().filter(|r| !r.served).count();
    if missing > 0 {
        return Err(Box::new(TasksMissing {
            missing,
            total: results.len(),
            subject,
        }));
    }
    Ok(())
}

/// `pnm vta tasks [--check <uri>…]` — what the connected VTA serves
/// (`trust-task-discovery/0.3`, any authenticated caller).
///
/// 0.3 because that is what `VtaClient::supported_trust_tasks` asks: the VTA
/// serves 0.3 and 0.4 alike, the two answer the same served list, and 0.4 adds
/// only the expiry horizon this command does not show. Moving the SDK method
/// to 0.4 moves this command with it.
pub async fn cmd_vta_tasks(client: &VtaClient, checks: &[String]) -> CliResult {
    parse_queries(checks)?;
    let answer = client.supported_trust_tasks(&[]).await?;
    report(
        &answer.supported_types,
        answer.framework_version.as_deref(),
        checks,
        "VTA",
        crate::render::is_json_output(),
    )
}

/// `cnm community tasks [--check <uri>…]` — what the community's VTC serves
/// (`trust-task-discovery/0.4`, to a caller it can identify). The caller
/// connects and shuts the client down.
pub async fn cmd_vtc_tasks(client: &VtcClient, checks: &[String]) -> CliResult {
    parse_queries(checks)?;
    let answer = client.discover(&[]).await?;
    let served = vtc_client::supported_type_uris(&answer);
    let framework = vtc_framework_version(&answer);
    report(
        &served,
        framework.as_deref(),
        checks,
        "VTC",
        crate::render::is_json_output(),
    )
}

/// The framework version a VTC's discovery answer states, if any.
#[allow(deprecated)] // trust-task-discovery/0.4; see `VtcClient::discover`
fn vtc_framework_version(
    answer: &trust_tasks_rs::specs::trust_task_discovery::v0_4::Response,
) -> Option<String> {
    answer.framework_version.as_ref().map(|v| v.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn served() -> Vec<String> {
        [
            "rooms/owner/retire/0.1",
            "rooms/owner/retire/0.2",
            "acl/list/0.4",
            "acl/list/0.3",
            "acl/list/0.10",
            "trust-task-discovery/0.3",
            "trust-task-discovery/0.4",
            "vta/dids/attest/0.2",
        ]
        .iter()
        .map(|s| format!("{SPEC_PREFIX}{s}"))
        .collect()
    }

    fn strip_ansi(s: &str) -> String {
        let mut out = String::new();
        let mut chars = s.chars();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                for c in chars.by_ref() {
                    if c == 'm' {
                        break;
                    }
                }
            } else {
                out.push(c);
            }
        }
        out
    }

    #[test]
    fn a_query_is_normalised_from_either_form() {
        for input in [
            "rooms/owner/retire/0.1",
            "https://trusttasks.org/spec/rooms/owner/retire/0.1",
            "https://trusttasks.org/spec/rooms/owner/retire/0.1#response",
            "spec/rooms/owner/retire/0.1",
            " /rooms/owner/retire/0.1/ ",
        ] {
            let q = parse_query(input).unwrap();
            assert_eq!(q.slug, "rooms/owner/retire", "{input}");
            assert_eq!(q.version.as_deref(), Some("0.1"), "{input}");
        }
        let bare = parse_query("https://trusttasks.org/spec/rooms/owner/retire").unwrap();
        assert_eq!(bare.slug, "rooms/owner/retire");
        assert_eq!(bare.version, None);
    }

    #[test]
    fn a_query_outside_the_spec_namespace_is_refused() {
        for bad in [
            "https://example.com/spec/x/0.1",
            "",
            "/",
            // A host without its scheme, and a bare version: malformed, not missing.
            "trusttasks.org/spec/acl/list/0.4",
            "0.1",
            "acl//list/0.4",
            // The namespace with no task in it: malformed, not a missing `spec`.
            "spec",
            "spec/",
            "/spec/",
            "https://trusttasks.org/spec/",
        ] {
            assert!(parse_query(bad).is_err(), "{bad:?} should be refused");
        }
        assert!(validate_checks(&["acl/list/0.4".into(), "0.1".into()]).is_err());
        assert!(validate_checks(&["acl/list/0.4".into(), "acl/list".into()]).is_ok());
    }

    #[test]
    fn a_leading_slash_before_spec_is_accepted() {
        let q = parse_query("/spec/acl/list/0.4").unwrap();
        assert_eq!(
            (q.slug.as_str(), q.version.as_deref()),
            ("acl/list", Some("0.4"))
        );
    }

    #[test]
    fn the_catalog_orders_versions_numerically_and_groups_by_family() {
        let catalog = Catalog::from_uris(&served());
        assert_eq!(catalog.slugs["acl/list"], ["0.3", "0.4", "0.10"]);
        assert_eq!(catalog.type_count(), 8);
        let families = catalog.families();
        assert_eq!(
            families.keys().copied().collect::<Vec<_>>(),
            ["acl", "rooms/owner", "trust-task-discovery", "vta/dids"]
        );
        assert!(catalog.other.is_empty());
    }

    #[test]
    fn an_unversioned_served_uri_is_listed_as_given() {
        let catalog = Catalog::from_uris(&["urn:example:x", "https://trusttasks.org/spec/a/b"]);
        assert!(catalog.slugs.is_empty());
        assert_eq!(
            catalog.other,
            ["https://trusttasks.org/spec/a/b", "urn:example:x"]
        );
    }

    #[test]
    fn the_list_renders_families_tasks_and_versions() {
        let text = strip_ansi(&render_list(
            &Catalog::from_uris(&served()),
            "VTA",
            Some("0.3.0"),
        ));
        assert!(
            text.starts_with(
                "The VTA serves 8 Trust Task types (4 tasks in 4 families, framework 0.3.0)"
            ),
            "{text}"
        );
        assert!(
            text.contains("\nrooms/owner\n  retire  0.1, 0.2\n"),
            "{text}"
        );
        assert!(text.contains("\nacl\n  list  0.3, 0.4, 0.10\n"), "{text}");
        assert!(
            text.contains("\ntrust-task-discovery\n  -  0.3, 0.4\n"),
            "{text}"
        );
    }

    #[test]
    fn a_versioned_check_is_served_or_missing() {
        let catalog = Catalog::from_uris(&served());
        let r = check(
            &catalog,
            &[
                parse_query("rooms/owner/retire/0.1").unwrap(),
                parse_query("vta/dids/attest/0.1").unwrap(),
                parse_query("vtc/nothing/0.1").unwrap(),
            ],
        );
        assert!(r[0].served);
        assert_eq!(
            r[0].type_uri,
            "https://trusttasks.org/spec/rooms/owner/retire/0.1"
        );
        assert!(!r[1].served);
        assert_eq!(r[1].served_versions, ["0.2"]);
        assert!(!r[2].served);
        assert!(r[2].served_versions.is_empty());

        let text = strip_ansi(&render_checks(&r, "VTA"));
        assert!(
            text.contains("✓ rooms/owner/retire/0.1  served\n"),
            "{text}"
        );
        assert!(
            text.contains("✗ vta/dids/attest/0.1  not served (this VTA serves 0.2)"),
            "{text}"
        );
        assert!(
            text.contains("✗ vtc/nothing/0.1  not served by this VTA at any version"),
            "{text}"
        );
    }

    #[test]
    fn a_bare_slug_check_lists_the_served_versions() {
        let catalog = Catalog::from_uris(&served());
        let r = check(
            &catalog,
            &[
                parse_query("rooms/owner/retire").unwrap(),
                parse_query("rooms/owner/purge").unwrap(),
            ],
        );
        assert!(r[0].served);
        assert_eq!(r[0].served_versions, ["0.1", "0.2"]);
        assert!(!r[1].served);
        let text = strip_ansi(&render_checks(&r, "VTC"));
        assert!(
            text.contains("✓ rooms/owner/retire  served at 0.1, 0.2"),
            "{text}"
        );
        assert!(
            text.contains("✗ rooms/owner/purge  not served by this VTC at any version"),
            "{text}"
        );
    }

    #[test]
    fn the_report_fails_only_when_a_check_is_missing() {
        let served = served();
        assert!(
            report(
                &served,
                None,
                &["rooms/owner/retire/0.2".into()],
                "VTA",
                false
            )
            .is_ok()
        );
        assert!(report(&served, None, &[], "VTA", false).is_ok());
        assert!(report(&served, None, &["rooms/owner/retire".into()], "VTA", true).is_ok());

        let err = report(
            &served,
            None,
            &["acl/list/0.4".into(), "vta/dids/attest/0.1".into()],
            "VTA",
            false,
        )
        .unwrap_err();
        let missing = err.downcast_ref::<TasksMissing>().expect("typed");
        assert_eq!((missing.missing, missing.total), (1, 2));
        assert_eq!(
            crate::exit::exit_code_for(err.as_ref()),
            crate::exit::NOT_FOUND
        );
    }

    #[test]
    fn a_bare_spec_check_is_a_configuration_error_not_missing() {
        for bad in ["spec", "spec/", "/spec/"] {
            let err = report(&served(), None, &[bad.into()], "VTA", false).unwrap_err();
            assert_eq!(
                crate::exit::exit_code_for(err.as_ref()),
                crate::exit::CONFIG,
                "{bad:?}"
            );
        }
        assert!(validate_checks(&["spec/".into()]).is_err());
    }

    #[test]
    fn the_json_forms_carry_a_null_framework_version_when_none_is_stated() {
        let catalog = Catalog::from_uris(&served());
        let body = list_json(&catalog, "VTA", None);
        assert!(body["frameworkVersion"].is_null());
        assert!(body.as_object().unwrap().contains_key("frameworkVersion"));
        let r = check(&catalog, &[parse_query("acl/list").unwrap()]);
        let body = checks_json(&r, "VTA", None);
        assert!(body["frameworkVersion"].is_null());
        assert!(body.as_object().unwrap().contains_key("frameworkVersion"));
    }

    #[test]
    fn a_malformed_check_fails_as_a_configuration_error() {
        let err = report(
            &served(),
            None,
            &["https://example.com/x/0.1".into()],
            "VTA",
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("not a Trust Task type"), "{err}");
        assert_eq!(
            crate::exit::exit_code_for(err.as_ref()),
            crate::exit::CONFIG
        );
    }

    #[test]
    fn the_json_forms_carry_slug_family_versions_and_verdicts() {
        let catalog = Catalog::from_uris(&served());
        let body = list_json(&catalog, "VTA", Some("0.3.0"));
        assert_eq!(body["frameworkVersion"], "0.3.0");
        assert_eq!(body["node"], "VTA");
        assert_eq!(body["other"], serde_json::json!([]), "always present");
        let retire = body["tasks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["slug"] == "rooms/owner/retire")
            .unwrap();
        assert_eq!(retire["family"], "rooms/owner");
        assert_eq!(retire["versions"], serde_json::json!(["0.1", "0.2"]));

        let r = check(&catalog, &[parse_query("vta/dids/attest/0.1").unwrap()]);
        let body = checks_json(&r, "VTC", Some("0.6.0"));
        assert_eq!(body["node"], "VTC");
        assert_eq!(body["frameworkVersion"], "0.6.0");
        assert_eq!(body["checks"][0]["served"], false);
        let v = serde_json::to_value(&r[0]).unwrap();
        assert_eq!(v["served"], false);
        assert_eq!(v["servedVersions"], serde_json::json!(["0.2"]));
        assert_eq!(
            v["typeUri"],
            "https://trusttasks.org/spec/vta/dids/attest/0.1"
        );
    }

    /// `cnm community tasks` against a VTC that answers discovery 0.4 with
    /// both entry forms — a bare URI and an object carrying its own window —
    /// and a framework version: every entry is indexed, and checks fail on
    /// what is missing.
    #[tokio::test]
    async fn vtc_tasks_reads_both_entry_forms_of_a_discovery_answer() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        // The fake community signs its replies as this did:key.
        const VTC_DID: &str = vtc_client::test_support::CLASSICAL_DID;

        let signing = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        let did = format!(
            "did:key:{}",
            vta_sdk::did_key::ed25519_multibase_pubkey(&signing.verifying_key().to_bytes())
        );
        let private = multibase::encode(multibase::Base::Base58Btc, signing.to_bytes());
        let key = vtc_client::HolderKey::from_did_key(&did, private).unwrap();

        // A VTC that answers each request with the same discovery response.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let reply = serde_json::json!({
            "id": "urn:uuid:4d2c3f4e-1b2a-4c3d-8e9f-0a1b2c3d4e5f",
            "type": "https://trusttasks.org/spec/trust-task-discovery/0.4#response",
            "issuer": VTC_DID,
            "issuedAt": "2026-12-20T00:00:00Z",
            "payload": {
                "frameworkVersion": "0.6.0",
                "supportedTypes": [
                    "https://trusttasks.org/spec/vtc/members/list/0.2",
                    {
                        "type": "https://trusttasks.org/spec/rooms/owner/retire/0.1",
                        "acceptanceWindow": { "clockSkewSeconds": 30, "maxAgeSeconds": 300 }
                    }
                ]
            },
        })
        .to_string();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    return;
                };
                // Read the head and the declared body, then answer.
                let mut buf = Vec::new();
                loop {
                    let mut chunk = [0u8; 4096];
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        let head = String::from_utf8_lossy(&buf[..i]).to_ascii_lowercase();
                        let len: usize = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse().ok())
                            .unwrap_or(0);
                        if buf.len() >= i + 4 + len {
                            break;
                        }
                    }
                }
                let body_at = buf
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                    .map_or(buf.len(), |i| i + 4);
                let reply = vtc_client::test_support::FakeVtc::classical()
                    .await
                    .seal(&buf[body_at..], &reply)
                    .await;
                let _ = sock
                    .write_all(
                        format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
                             Content-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                            reply.len()
                        )
                        .as_bytes(),
                    )
                    .await;
                let _ = sock.shutdown().await;
            }
        });

        let client =
            vtc_client::VtcClient::with_key(&format!("http://127.0.0.1:{port}/v1"), VTC_DID, key);

        let answer = client.discover(&[]).await.expect("discovery");
        let served = vtc_client::supported_type_uris(&answer);
        let catalog = Catalog::from_uris(&served);
        assert_eq!(catalog.slugs["rooms/owner/retire"], ["0.1"], "object form");
        assert_eq!(catalog.slugs["vtc/members/list"], ["0.2"], "bare form");
        assert_eq!(vtc_framework_version(&answer).as_deref(), Some("0.6.0"));

        cmd_vtc_tasks(&client, &["rooms/owner/retire/0.1".into()])
            .await
            .expect("served");
        let err = cmd_vtc_tasks(&client, &["rooms/owner/retire/0.2".into()])
            .await
            .expect_err("missing");
        assert_eq!(
            crate::exit::exit_code_for(err.as_ref()),
            crate::exit::NOT_FOUND
        );
        server.abort();
    }
}
