//! Answering `trust-task-discovery` — shared by the VTA and the VTC so the two
//! node types answer it the same way.
//!
//! A node supplies the Type URIs it dispatches; this module applies the
//! pattern grammar and builds the answer. The answer carries the node's
//! [`VTI_ACCEPTANCE_WINDOW`] at response level (VTI-TRN-047), read from the same
//! value the node's consumer applies, so what is advertised cannot drift from
//! what is enforced.
//!
//! 0.4 is the current answer: it adds the expiry horizon up to which a stated
//! `expiresAt` is honoured. The superseded 0.3 is still answered, for clients
//! that ask it, with the same list and a window without the horizon.
//!
//! The window goes at response level only. Both VTI nodes apply one window to
//! every document they dispatch, so a per-entry window would state the same
//! value again for every task, and discovery's *Correlation* section notes
//! that per-entry windows add to a deployment's fingerprint.

#![allow(deprecated)] // `v0_3` is superseded, and still answered.

use trust_tasks_rs::specs::trust_task_discovery::{v0_3, v0_4};

use super::acceptance::VTI_ACCEPTANCE_WINDOW;

/// `trust-task-discovery/0.4`: which Trust Tasks a node serves, and the
/// responder's acceptance window with its expiry horizon.
pub const DISCOVERY_V0_4: &str = <v0_4::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// `trust-task-discovery/0.3`, superseded by 0.4 and still answered for the
/// clients that ask it. 0.1 is no longer answered.
pub const DISCOVERY_V0_3: &str = <v0_3::Payload as trust_tasks_rs::Payload>::TYPE_URI;

/// The Trust Tasks framework release (SPEC.md) a VTI node targets, in the
/// three-part form discovery 0.2 onward writes. It is the release
/// `trust-tasks-rs` 0.24 implements and `trust-task-discovery/0.3` declares as
/// its target.
pub const FRAMEWORK_VERSION: &str = "0.6.0";

/// The slug of a Type URI — everything after the registry prefix
/// (`https://<authority>/spec/`).
///
/// `https://trusttasks.org/spec/acl/grant/0.2` → `acl/grant/0.2`, and a family
/// under another authority the same way
/// (`https://trust-tasks.affinidi.com/spec/payments/pay/0.1` → `payments/pay/0.1`),
/// so `payments/*` finds it. A URI that does not carry such a prefix is
/// returned whole, so a non-conforming entry can still be matched exactly
/// rather than silently dropping out of every response.
pub fn slug_of(uri: &str) -> &str {
    if let Some(slug) = uri.strip_prefix("https://trusttasks.org/spec/") {
        return slug;
    }
    uri.strip_prefix("https://")
        .and_then(|rest| {
            let (authority, path) = rest.split_once('/')?;
            let slug = path.strip_prefix("spec/")?;
            (!authority.is_empty() && !slug.is_empty()).then_some(slug)
        })
        .unwrap_or(uri)
}

/// Whether `uri` matches at least one of `patterns`, per the discovery pattern
/// grammar (unchanged from 0.1 to 0.4): `*` matches everything, `<prefix>/*`
/// any slug under that prefix, anything else exactly. An empty list means
/// everything — the responder **MUST** treat it as `['*']`.
///
/// Patterns are matched against the URI's **slug**, not the whole URI, so a
/// caller writes `acl/*` rather than repeating the registry origin.
pub fn matches_any<S: AsRef<str>>(uri: &str, patterns: &[S]) -> bool {
    if patterns.is_empty() {
        return true;
    }
    let slug = slug_of(uri);
    patterns
        .iter()
        .any(|p| trust_tasks_rs::discovery::match_slug(p.as_ref(), slug))
}

/// The served URIs matching `patterns`, sorted and without duplicates (the
/// specification forbids a repeated Type URI; a dispatch table legitimately
/// reaches one handler by several routes).
pub fn matching<'a, S: AsRef<str>>(
    served: impl IntoIterator<Item = &'a str>,
    patterns: &[S],
) -> Vec<String> {
    let mut matched: Vec<String> = served
        .into_iter()
        .filter(|uri| matches_any(uri, patterns))
        .map(str::to_string)
        .collect();
    matched.sort_unstable();
    matched.dedup();
    matched
}

/// Answer a `trust-task-discovery/0.4` query, advertising
/// [`VTI_ACCEPTANCE_WINDOW`] at response level (VTI-TRN-047): the window this
/// node applies to every Type URI it lists, with its expiry horizon.
pub fn respond_v0_4<'a>(
    served: impl IntoIterator<Item = &'a str>,
    query: &v0_4::Payload,
) -> v0_4::Response {
    let patterns: Vec<&str> = query
        .patterns
        .iter()
        .flatten()
        .map(|p| p.as_str())
        .collect();
    v0_4::Response::builder()
        .acceptance_window(VTI_ACCEPTANCE_WINDOW.advertised())
        .supported_types(
            matching(served, &patterns)
                .into_iter()
                .map(v0_4::ResponseSupportedTypesItem::Uri)
                .collect::<Vec<_>>(),
        )
        .framework_version(FRAMEWORK_VERSION.parse().ok())
        .try_into()
        .expect("every member of a 0.4 response is set")
}

/// Answer a superseded `trust-task-discovery/0.3` query: the same list as
/// [`respond_v0_4`], and the window without the horizon 0.3 cannot state.
pub fn respond_v0_3<'a>(
    served: impl IntoIterator<Item = &'a str>,
    query: &v0_3::Payload,
) -> v0_3::Response {
    let patterns: Vec<&str> = query
        .patterns
        .iter()
        .flatten()
        .map(|p| p.as_str())
        .collect();
    v0_3::Response::builder()
        .acceptance_window(VTI_ACCEPTANCE_WINDOW.advertised_v0_3())
        .supported_types(
            matching(served, &patterns)
                .into_iter()
                .map(v0_3::ResponseSupportedTypesItem::Uri)
                .collect::<Vec<_>>(),
        )
        .framework_version(FRAMEWORK_VERSION.parse().ok())
        .try_into()
        .expect("every member of a 0.3 response is set")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trust_task::acceptance::AcceptanceWindow;
    use trust_tasks_rs::validate::ValidatedPayload;

    const GRANT: &str = "https://trusttasks.org/spec/acl/grant/0.2";

    /// Patterns match the **slug**, not the whole URI. If this regressed to
    /// matching the full URI, `acl/*` would match nothing and every narrowed
    /// query would come back empty — wrong in the safe-looking direction.
    #[test]
    fn a_family_under_another_authority_has_a_slug_too() {
        assert_eq!(
            slug_of("https://trust-tasks.affinidi.com/spec/payments/community/pay/0.1"),
            "payments/community/pay/0.1"
        );
        assert!(matches_any(
            "https://trust-tasks.affinidi.com/spec/payments/community/pay/0.1",
            &["payments/community/*"]
        ));
        // Not a Type URI: matched only whole.
        assert_eq!(slug_of("urn:example:x"), "urn:example:x");
        assert_eq!(
            slug_of("https://example.com/other/x"),
            "https://example.com/other/x"
        );
    }

    #[test]
    fn patterns_match_the_slug_not_the_whole_uri() {
        assert!(matches_any(GRANT, &["acl/*"]));
        assert!(matches_any(GRANT, &["acl/grant/0.2"]));
        assert!(!matches_any(GRANT, &["vta/acl/*"]));
        assert!(!matches_any(GRANT, &["keys/*"]));
    }

    /// An empty pattern list means everything.
    #[test]
    fn no_patterns_means_everything() {
        assert!(matches_any::<&str>(GRANT, &[]));
        assert!(matches_any(GRANT, &["*"]));
    }

    /// Interior wildcards are literal, so they never match.
    #[test]
    fn interior_wildcards_are_not_globs() {
        assert!(!matches_any(GRANT, &["*/grant/0.2"]));
    }

    /// A URI without the registry prefix is still matchable exactly.
    #[test]
    fn a_prefixless_uri_is_returned_whole() {
        assert_eq!(slug_of("urn:example:odd"), "urn:example:odd");
        assert!(matches_any("urn:example:odd", &["urn:example:odd"]));
    }

    /// Duplicates collapse and the order is stable.
    #[test]
    fn matching_is_sorted_and_deduplicated() {
        let served = [GRANT, "https://trusttasks.org/spec/acl/list/0.3", GRANT];
        assert_eq!(
            matching(served, &["acl/*"]),
            vec![
                GRANT.to_string(),
                "https://trusttasks.org/spec/acl/list/0.3".to_string()
            ]
        );
    }

    /// The 0.4 answer validates against the published response schema and
    /// states, at response level, exactly the window the consumer applies,
    /// horizon included (VTI-TRN-047).
    #[test]
    fn vti_trn_047_the_v0_4_answer_advertises_the_applied_window() {
        let response = respond_v0_4([GRANT], &v0_4::Payload::default());
        let json = serde_json::to_value(&response).expect("serialise");
        v0_4::Response::validate_value(&json).expect("schema-valid 0.4 response");
        assert_eq!(json["frameworkVersion"], FRAMEWORK_VERSION);
        assert_eq!(json["acceptanceWindow"]["expiryHorizonSeconds"], 2_592_000);
        let advertised = response.acceptance_window.expect("advertised");
        assert_eq!(
            AcceptanceWindow::from_advertised(&advertised),
            VTI_ACCEPTANCE_WINDOW
        );
    }

    /// The superseded 0.3 answer validates against its own schema, lists the
    /// same URIs, and states the maximum age and skew without a horizon.
    #[test]
    fn vti_trn_047_the_v0_3_answer_omits_the_horizon() {
        let response = respond_v0_3([GRANT], &v0_3::Payload::default());
        let json = serde_json::to_value(&response).expect("serialise");
        v0_3::Response::validate_value(&json).expect("schema-valid 0.3 response");
        assert_eq!(json["supportedTypes"], serde_json::json!([GRANT]));
        assert_eq!(json["acceptanceWindow"]["maxAgeSeconds"], 600);
        assert_eq!(json["acceptanceWindow"]["clockSkewSeconds"], 60);
        assert!(
            json["acceptanceWindow"]
                .get("expiryHorizonSeconds")
                .is_none()
        );
    }
}
