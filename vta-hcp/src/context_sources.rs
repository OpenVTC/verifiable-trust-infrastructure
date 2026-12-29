//! The person's HCP context over the VTA's agent memory
//! (`hcp/context-sources/{set,get}/0.1`; design
//! `docs/05-design-notes/hcp-memory-one-store.md` §4, §5).
//!
//! The setting names which VTA context is the person's HCP context (a
//! **source**), and how the keys of its memory items map to HCP categories: a
//! prefix map, excluded prefixes and a default category. This module holds the
//! setting's checks, its storage record and the classification of an item,
//! with no I/O beyond the [`HcpStores`](crate::HcpStores) row it is kept in.
//!
//! Requirements held here:
//! - The checks run in the specification's order and refuse the first failure,
//!   changing nothing (`hcp/context-sources/set`, "Checks"):
//!   [`check_sources`].
//! - An item is classified by the **longest** mapped prefix its key begins
//!   with, byte for byte; the order of the map never decides it; an excluded
//!   prefix takes the item out ("Classifying items"): [`classify`].
//! - **Provider exclusions** (trust-tasks-tf #1504). Whatever the person's
//!   setting says, a key under one of [`PROVIDER_EXCLUDED_PREFIXES`]
//!   (`credential/`) is never an HCP entry: credential material an agent keeps
//!   in memory is not the person's context, and no grant may reach it. This is
//!   checked first and fails closed; `hcp/context-sources/get` reports the
//!   list as `providerExcludedPrefixes`, and a set mapping a prefix under one
//!   is refused `prefixExcluded`, `excludedBy: provider`. None is `hcp/` or a
//!   prefix of it, so the fallback key prefix always stays usable.
//! - An entry created through HCP takes the key `<prefix><entryId>`, from the
//!   first row mapped to its first category, else [`FALLBACK_KEY_PREFIX`]:
//!   [`created_key`].
//! - Who stated an item decides whether it may be disclosed before the Memory
//!   Manager profile (design §5): only a version one of the person's
//!   Management Client keys wrote while listed, and not after a compromise
//!   mark reaching back to it, is `person-declared` (the key history,
//!   trust-tasks-tf #1505); any other writer, and an unknown one, is
//!   `model-inferred` and withheld ([`provenance`]).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::SystemTime;

use crate::ctx::Vid;
use crate::error::HcpError;
use crate::management_client;
use crate::model::KeyPeriod;

/// The most sources this provider accepts in one setting (every 0.1 provider
/// accepts one).
pub const MAX_SOURCES: usize = 1;

/// The key prefix of an entry created through HCP in a category no row of the
/// prefix map names (`hcp/context-sources/set`, "Classifying items").
pub const FALLBACK_KEY_PREFIX: &str = "hcp/";

/// The provider exclusions: key prefixes whose items are never HCP entries,
/// whatever the person's setting says (`hcp/context-sources/set`,
/// "Definitions"). Applied before the person's own exclusions by [`classify`],
/// refused under a mapped prefix by [`check_sources`], and reported by
/// `hcp/context-sources/get` as `providerExcludedPrefixes`. None may be `hcp/`
/// or a prefix of it ("The provider exclusions and the fallback prefix"; a
/// test holds it).
///
/// `credential/` holds credential material an agent keeps in memory. It is not
/// the person's context, and disclosing it to a Context Client would hand a
/// third party a secret, so the VTA keeps it out of HCP unconditionally.
pub const PROVIDER_EXCLUDED_PREFIXES: &[&str] = &["credential/"];

/// One row of a source's prefix map.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrefixMapping {
    /// The key prefix, compared byte for byte.
    pub prefix: String,
    /// The HCP category an item under it is classified in.
    pub category: String,
}

/// A context of the store that is part of the person's HCP context, as the
/// `ContextSource` of `hcp/_shared/0.2/context-source` names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ContextSource {
    /// The VTA context.
    pub context_id: String,
    /// The prefix map, in the order set.
    pub prefixes: Vec<PrefixMapping>,
    /// Prefixes whose items are never entries. Absent means none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub excluded_prefixes: Option<Vec<String>>,
    /// The category of an item no mapped or excluded prefix covers.
    pub default_category: String,
}

impl ContextSource {
    fn excluded(&self) -> &[String] {
        self.excluded_prefixes.as_deref().unwrap_or(&[])
    }

    /// Equal as a setting: an absent `excludedPrefixes` and an empty one
    /// exclude the same.
    fn same_as(&self, other: &Self) -> bool {
        self.context_id == other.context_id
            && self.prefixes == other.prefixes
            && self.excluded() == other.excluded()
            && self.default_category == other.default_category
    }
}

/// The setting in effect, as stored (`hcp_directives`, `ctxsrc:setting`):
/// the sources, who set them, when, and the signed request that set them
/// (`hcp/context-sources/set`, "Retention").
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ContextSourcesRecord {
    /// The sources, in the order set. Empty when cleared.
    pub sources: Vec<ContextSource>,
    /// The Management Client DID that set them.
    pub set_by: String,
    /// When.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub set_at: SystemTime,
    /// The request document that set them, as received (with its proof).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<Value>,
}

/// Why a map cannot be applied (`hcp/context-sources/set:invalidMap`'s
/// `details.reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum InvalidMapReason {
    /// A prefix appears twice in `prefixes`.
    DuplicatePrefix,
    /// A mapped prefix begins with an excluded prefix, so it could never apply.
    PrefixExcluded,
    /// The fallback key prefix `hcp/` begins with an excluded prefix.
    FallbackExcluded,
}

/// Whose exclusion a mapped prefix (or the fallback prefix) falls under
/// (`hcp/context-sources/set:invalidMap`'s `details.excludedBy`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExcludedBy {
    /// The request's `excludedPrefixes`.
    Source,
    /// The provider exclusions; named where both apply.
    Provider,
}

impl ExcludedBy {
    /// The wire value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::Provider => "provider",
        }
    }
}

impl InvalidMapReason {
    /// The wire value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::DuplicatePrefix => "duplicatePrefix",
            Self::PrefixExcluded => "prefixExcluded",
            Self::FallbackExcluded => "fallbackExcluded",
        }
    }
}

/// Parse the sources of a request (or of a stored setting) from the generated
/// payload's JSON.
pub fn sources_from_json(sources: &Value) -> Result<Vec<ContextSource>, HcpError> {
    serde_json::from_value(sources.clone())
        .map_err(|_| HcpError::Malformed("sources are not well formed"))
}

/// Check a setting in the specification's order, refusing the first failure
/// (`hcp/context-sources/set`, "Checks"). `holds_context` answers whether the
/// VTA holds a context of that id.
pub fn check_sources(
    sources: &[ContextSource],
    holds_context: impl Fn(&str) -> bool,
) -> Result<(), HcpError> {
    // 1. More sources than accepted.
    if sources.len() > MAX_SOURCES {
        return Err(HcpError::TooManySources {
            max_sources: MAX_SOURCES,
        });
    }
    // 2. A context the VTA does not hold.
    if let Some(s) = sources.iter().find(|s| !holds_context(&s.context_id)) {
        return Err(HcpError::UnknownContext {
            context_id: s.context_id.clone(),
        });
    }
    // 3. A map that cannot be applied.
    for s in sources {
        let invalid =
            |reason, prefix: &str, excluded: Option<(&str, ExcludedBy)>| HcpError::InvalidMap {
                context_id: s.context_id.clone(),
                reason,
                prefix: prefix.to_owned(),
                excluded_prefix: excluded.map(|(x, _)| x.to_owned()),
                excluded_by: excluded.map(|(_, by)| by),
            };
        let mut seen = BTreeSet::new();
        for row in &s.prefixes {
            if !seen.insert(row.prefix.as_bytes()) {
                return Err(invalid(
                    InvalidMapReason::DuplicatePrefix,
                    &row.prefix,
                    None,
                ));
            }
        }
        for row in &s.prefixes {
            // The provider's first: where both exclude it, `provider`.
            let by_provider = PROVIDER_EXCLUDED_PREFIXES
                .iter()
                .copied()
                .find(|x| starts_with(&row.prefix, x))
                .map(|x| (x, ExcludedBy::Provider));
            let by_source = || {
                s.excluded()
                    .iter()
                    .find(|x| starts_with(&row.prefix, x))
                    .map(|x| (x.as_str(), ExcludedBy::Source))
            };
            if let Some(excluded) = by_provider.or_else(by_source) {
                return Err(invalid(
                    InvalidMapReason::PrefixExcluded,
                    &row.prefix,
                    Some(excluded),
                ));
            }
        }
        // Only a source's exclusion can cover `hcp/`: no provider exclusion
        // is `hcp/` or a prefix of it.
        if let Some(x) = s
            .excluded()
            .iter()
            .find(|x| starts_with(FALLBACK_KEY_PREFIX, x))
        {
            return Err(invalid(
                InvalidMapReason::FallbackExcluded,
                FALLBACK_KEY_PREFIX,
                Some((x, ExcludedBy::Source)),
            ));
        }
    }
    // 4. A category not accepted.
    for s in sources {
        let categories = s
            .prefixes
            .iter()
            .map(|r| r.category.as_str())
            .chain(std::iter::once(s.default_category.as_str()));
        for c in categories {
            if !category_accepted(c) {
                return Err(HcpError::CategoryNotAccepted {
                    category: c.to_owned(),
                });
            }
        }
    }
    Ok(())
}

/// Whether the VTA accepts `category` in a prefix map: a slug of HCP's
/// registry form (any, as `hcp/entries/create` accepts any; the VTA declares
/// no `supported_categories`, HCP 19), or a custom category that is a
/// well-formed absolute URI (HCP 4.5, A.3), which the schema's pattern only
/// outlines.
#[must_use]
pub fn category_accepted(category: &str) -> bool {
    let slug = category
        .bytes()
        .next()
        .is_some_and(|b| b.is_ascii_lowercase())
        && category
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    slug || url::Url::parse(category).is_ok()
}

/// `key` begins with `prefix`, compared byte for byte over UTF-8.
fn starts_with(key: &str, prefix: &str) -> bool {
    key.as_bytes().starts_with(prefix.as_bytes())
}

/// Whether `key` is under one of [`PROVIDER_EXCLUDED_PREFIXES`].
#[must_use]
pub fn provider_excluded(key: &str) -> bool {
    PROVIDER_EXCLUDED_PREFIXES
        .iter()
        .any(|p| starts_with(key, p))
}

/// The category an item at `(context_id, key)` takes when it becomes an
/// entry, or `None` when it is not an entry: its context is not a source, its
/// key is under a provider-fixed or a person's excluded prefix
/// (`hcp/context-sources/set`, "Classifying items").
#[must_use]
pub fn classify<'a>(sources: &'a [ContextSource], context_id: &str, key: &str) -> Option<&'a str> {
    // Fail closed: the provider's own exclusions first, whatever the setting.
    if provider_excluded(key) {
        return None;
    }
    let source = sources.iter().find(|s| s.context_id == context_id)?;
    if source.excluded().iter().any(|x| starts_with(key, x)) {
        return None;
    }
    let longest = source
        .prefixes
        .iter()
        .filter(|r| starts_with(key, &r.prefix))
        .max_by_key(|r| r.prefix.len());
    Some(longest.map_or(source.default_category.as_str(), |r| r.category.as_str()))
}

/// The key of an entry created through HCP in `source` with `first_category`:
/// the first row of the map, in order, mapped to that category, else
/// [`FALLBACK_KEY_PREFIX`], followed by the entry id. A row under a provider
/// exclusion (a setting recorded before the exclusion was added) is passed
/// over, so a created entry's key never begins with one.
#[must_use]
pub fn created_key(source: &ContextSource, first_category: &str, entry_id: &str) -> String {
    let prefix = source
        .prefixes
        .iter()
        .find(|r| r.category == first_category && !provider_excluded(&r.prefix))
        .map_or(FALLBACK_KEY_PREFIX, |r| r.prefix.as_str());
    format!("{prefix}{entry_id}")
}

/// Who stated a version of an item, judged from its recorded writer (design
/// §5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// Written by one of the person's Management Client keys while it was
    /// listed and not marked compromised: the person.
    PersonDeclared,
    /// Written by any other identity (an agent, the plugin, another admin),
    /// or by an unknown writer: withheld from HCP until the Memory Manager
    /// profile (H3).
    ModelInferred,
}

/// The provenance of a version `writer` (`None`: unknown) wrote at
/// `written_at` (`None`: unknown), judged by the Management Client key
/// history (trust-tasks-tf #1505, "Provenance"; design §10). The person wrote
/// it when a period of `writer` on the list covers the write and is not
/// marked compromised from at or before it. `unstored` is the key in effect
/// when no list is stored (`config` or `soleAdmin`), which has no period: its
/// writes are the person's unless a mark on an earlier period covers them.
/// Any other writer (an agent, the plugin, an admin that was never listed, a
/// key after it left) is not the person.
#[must_use]
pub fn provenance(
    writer: Option<&str>,
    written_at: Option<SystemTime>,
    history: &[KeyPeriod],
    unstored: Option<&str>,
) -> Provenance {
    let Some(writer) = writer else {
        return Provenance::ModelInferred;
    };
    let key = Vid::new(writer);
    let sound = |at: SystemTime| !management_client::compromised_at(history, &key, at);
    let listed = written_at
        .is_some_and(|at| history.iter().any(|p| p.did == key && p.covers(at)) && sound(at));
    let in_effect = unstored == Some(writer) && written_at.is_none_or(sound);
    if listed || in_effect {
        Provenance::PersonDeclared
    } else {
        Provenance::ModelInferred
    }
}

/// What a set changes: whether the setting differs from `current`, and the
/// contexts that leave it, in their old order
/// (`hcp/context-sources/set`, "Changing the setting").
#[must_use]
pub fn change(current: &[ContextSource], next: &[ContextSource]) -> (bool, Vec<String>) {
    let same = current.len() == next.len() && current.iter().zip(next).all(|(a, b)| a.same_as(b));
    let previous = current
        .iter()
        .filter(|c| !next.iter().any(|n| n.context_id == c.context_id))
        .map(|c| c.context_id.clone())
        .collect();
    (!same, previous)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn source() -> ContextSource {
        ContextSource {
            context_id: "general".into(),
            prefixes: vec![
                PrefixMapping {
                    prefix: "user/".into(),
                    category: "general_preferences".into(),
                },
                PrefixMapping {
                    prefix: "user/health/".into(),
                    category: "health_context".into(),
                },
                PrefixMapping {
                    prefix: "project/".into(),
                    category: "goals_and_constraints".into(),
                },
            ],
            excluded_prefixes: Some(vec!["archive/".into()]),
            default_category: "general_preferences".into(),
        }
    }

    #[test]
    fn the_longest_prefix_wins_whatever_the_order() {
        let mut s = source();
        let sources = [s.clone()];
        assert_eq!(
            classify(&sources, "general", "user/health/allergy"),
            Some("health_context")
        );
        s.prefixes.reverse();
        let sources = [s];
        assert_eq!(
            classify(&sources, "general", "user/health/allergy"),
            Some("health_context")
        );
        assert_eq!(
            classify(&sources, "general", "user/tz"),
            Some("general_preferences")
        );
        assert_eq!(
            classify(&sources, "general", "misc"),
            Some("general_preferences")
        );
    }

    #[test]
    fn excluded_prefixes_and_other_contexts_are_not_entries() {
        let sources = [source()];
        assert_eq!(classify(&sources, "general", "archive/old"), None);
        assert_eq!(classify(&sources, "work", "user/tz"), None);
        assert_eq!(classify(&[], "general", "user/tz"), None);
    }

    #[test]
    fn credential_keys_are_never_entries_whatever_the_setting() {
        let mut s = source();
        s.prefixes.push(PrefixMapping {
            prefix: "credential/".into(),
            category: "general_preferences".into(),
        });
        s.excluded_prefixes = None;
        let sources = [s];
        assert_eq!(classify(&sources, "general", "credential/github"), None);
        assert_eq!(classify(&sources, "general", "credential/"), None);
        // Byte for byte: a look-alike is not under it.
        assert_eq!(
            classify(&sources, "general", "credentials-note"),
            Some("general_preferences")
        );
    }

    #[test]
    fn the_checks_refuse_in_order() {
        let holds = |c: &str| c == "general";
        let two = [source(), source()];
        assert!(matches!(
            check_sources(&two, holds),
            Err(HcpError::TooManySources { max_sources: 1 })
        ));
        let mut s = source();
        s.context_id = "nope".into();
        assert!(matches!(
            check_sources(&[s], holds),
            Err(HcpError::UnknownContext { .. })
        ));
        let mut s = source();
        s.prefixes.push(s.prefixes[0].clone());
        assert!(matches!(
            check_sources(&[s], holds),
            Err(HcpError::InvalidMap { reason: InvalidMapReason::DuplicatePrefix, ref prefix, .. }) if prefix == "user/"
        ));
        let mut s = source();
        s.excluded_prefixes = Some(vec!["user/".into()]);
        assert!(matches!(
            check_sources(&[s], holds),
            Err(HcpError::InvalidMap {
                reason: InvalidMapReason::PrefixExcluded,
                excluded_by: Some(ExcludedBy::Source),
                ..
            })
        ));
        // Under a provider exclusion, and named `provider` where the source
        // excludes it too.
        let mut s = source();
        s.prefixes.push(PrefixMapping {
            prefix: "credential/github/".into(),
            category: "general_preferences".into(),
        });
        s.excluded_prefixes = Some(vec!["credential/".into()]);
        assert!(matches!(
            check_sources(&[s], holds),
            Err(HcpError::InvalidMap {
                reason: InvalidMapReason::PrefixExcluded,
                ref prefix,
                ref excluded_prefix,
                excluded_by: Some(ExcludedBy::Provider),
                ..
            }) if prefix == "credential/github/" && excluded_prefix.as_deref() == Some("credential/")
        ));
        let mut s = source();
        s.excluded_prefixes = Some(vec!["h".into()]);
        assert!(matches!(
            check_sources(&[s], holds),
            Err(HcpError::InvalidMap {
                reason: InvalidMapReason::FallbackExcluded,
                ref prefix,
                ref excluded_prefix,
                excluded_by: Some(ExcludedBy::Source),
                ..
            }) if prefix == "hcp/" && excluded_prefix.as_deref() == Some("h")
        ));
        // A source may repeat a provider exclusion, and exclude under a
        // mapped prefix.
        let mut s = source();
        s.excluded_prefixes = Some(vec!["credential/".into(), "user/secrets/".into()]);
        assert!(check_sources(&[s], holds).is_ok());
        let mut s = source();
        s.default_category = "https://[bad".into();
        assert!(matches!(
            check_sources(&[s], holds),
            Err(HcpError::CategoryNotAccepted { .. })
        ));
        assert!(check_sources(&[source()], holds).is_ok());
        assert!(check_sources(&[], holds).is_ok());
    }

    #[test]
    fn no_provider_exclusion_is_hcp_or_a_prefix_of_it() {
        for x in PROVIDER_EXCLUDED_PREFIXES {
            assert!(!x.is_empty());
            assert!(!starts_with(FALLBACK_KEY_PREFIX, x), "{x}");
        }
    }

    #[test]
    fn a_created_entry_never_takes_a_provider_excluded_key() {
        let mut s = source();
        s.prefixes.insert(
            0,
            PrefixMapping {
                prefix: "credential/".into(),
                category: "contacts".into(),
            },
        );
        assert_eq!(created_key(&s, "contacts", "e3"), "hcp/e3".to_string());
    }

    #[test]
    fn a_created_entry_takes_the_first_row_of_its_category_or_hcp() {
        let s = source();
        assert_eq!(
            created_key(&s, "general_preferences", "e1"),
            "user/e1".to_string()
        );
        assert_eq!(created_key(&s, "contacts", "e2"), "hcp/e2".to_string());
    }

    #[test]
    fn only_the_management_client_in_effect_declares_for_the_person() {
        let none: &[KeyPeriod] = &[];
        assert_eq!(
            provenance(Some("did:key:mc"), None, none, Some("did:key:mc")),
            Provenance::PersonDeclared
        );
        assert_eq!(
            provenance(Some("did:key:agent"), None, none, Some("did:key:mc")),
            Provenance::ModelInferred
        );
        assert_eq!(
            provenance(None, None, none, Some("did:key:mc")),
            Provenance::ModelInferred
        );
        assert_eq!(
            provenance(Some("did:key:mc"), None, none, None),
            Provenance::ModelInferred
        );
    }

    /// A listed key's write is the person's while its period covers the
    /// write and no compromise mark reaches back to it; after the key leaves,
    /// or before it was added, it is not.
    #[test]
    fn the_key_history_decides_who_wrote_for_the_person() {
        // 2026-12-01T00:00:00Z, plus `h` hours.
        let t = |h: u32| {
            std::time::UNIX_EPOCH
                + std::time::Duration::from_secs(1_796_083_200 + u64::from(h) * 3600)
        };
        let mut phone = KeyPeriod::open(Vid::new("did:key:phone"), t(2), Vid::new("did:key:mc"));
        phone.until = Some(t(8));
        let laptop = KeyPeriod::open(Vid::new("did:key:mc"), t(1), Vid::new("did:key:mc"));
        let history = vec![laptop, phone.clone()];
        let p = |w: &str, h: u32, hist: &[KeyPeriod]| provenance(Some(w), Some(t(h)), hist, None);
        assert_eq!(p("did:key:phone", 3, &history), Provenance::PersonDeclared);
        assert_eq!(p("did:key:mc", 9, &history), Provenance::PersonDeclared);
        assert_eq!(
            p("did:key:phone", 1, &history),
            Provenance::ModelInferred,
            "before added"
        );
        assert_eq!(
            p("did:key:phone", 9, &history),
            Provenance::ModelInferred,
            "after it left"
        );
        assert_eq!(p("did:key:agent", 3, &history), Provenance::ModelInferred);
        assert_eq!(
            provenance(Some("did:key:phone"), None, &history, None),
            Provenance::ModelInferred,
            "no write time, no period to match"
        );
        phone.mark_compromised(Some(t(5)));
        let marked = vec![history[0].clone(), phone];
        assert_eq!(
            p("did:key:phone", 4, &marked),
            Provenance::PersonDeclared,
            "before the mark"
        );
        assert_eq!(
            p("did:key:phone", 6, &marked),
            Provenance::ModelInferred,
            "after the mark"
        );
    }

    #[test]
    fn a_change_names_the_contexts_that_left() {
        let a = source();
        let mut b = source();
        b.context_id = "personal".into();
        assert_eq!(
            change(std::slice::from_ref(&a), std::slice::from_ref(&b)),
            (true, vec!["general".into()])
        );
        let mut a2 = a.clone();
        a2.excluded_prefixes = Some(vec!["archive/".into()]);
        assert_eq!(change(std::slice::from_ref(&a), &[a2]), (false, vec![]));
        let mut none = a.clone();
        none.excluded_prefixes = None;
        let mut empty = a;
        empty.excluded_prefixes = Some(vec![]);
        assert_eq!(change(&[none], &[empty]), (false, vec![]));
        assert_eq!(change(&[b], &[]), (true, vec!["personal".into()]));
    }
}
