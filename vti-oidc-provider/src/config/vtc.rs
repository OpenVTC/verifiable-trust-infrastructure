//! `[admission] source` and `[vtc]` (design note `oidc-provider-vtc-admission.md` §10).
//!
//! No I/O here: the rules that need the VTC (`check --online`, plan task 6e) or a
//! file live elsewhere. The VTC DID's syntax is checked; that it resolves is the
//! online check's.

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Which source decides who may sign in. One per provider.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AdmissionSource {
    /// The allow-list file (`[admission] allow_file`).
    #[default]
    AllowList,
    /// The members of one community, read from its VTC (`[vtc]`).
    Vtc,
}

/// How the provider reaches the VTC (note §7).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum VtcTransportChoice {
    /// TSP, then DIDComm, then HTTPS: what the VTC's DID advertises.
    #[default]
    Auto,
    /// TSP only.
    Tsp,
    /// DIDComm only.
    Didcomm,
    /// HTTPS only.
    Https,
}

/// `[vtc]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VtcConfig {
    /// The community's DID.
    pub did: String,
    /// The HTTPS base (with its mount), when the transport needs it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rest_url: Option<String>,
    /// `auto` (default), `tsp`, `didcomm` or `https`.
    #[serde(default)]
    pub transport: VtcTransportChoice,
    /// How often the member list is read.
    #[serde(default = "default_refresh")]
    pub refresh_secs: u64,
    /// How old the list may be before `known` is false for everyone.
    #[serde(default = "default_max_age")]
    pub max_age_secs: u64,
    /// Bound on one `members/show`.
    #[serde(default = "default_request_timeout")]
    pub request_timeout_secs: u64,
    /// Bound on one whole list walk.
    #[serde(default = "default_refresh_timeout")]
    pub refresh_timeout_secs: u64,
    /// The roles admitted. Unset: every role but `application`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admit_roles: Option<Vec<String>>,
    /// The operator's continuity file (note §5). Optional.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuity_file: Option<PathBuf>,
    /// A positive `decide` answer is reused for this many seconds. `0`: ask every time.
    #[serde(default)]
    pub decide_cache_secs: u64,
    /// Role to group name; an empty name drops the role from `groups`.
    #[serde(default)]
    pub group_map: BTreeMap<String, String>,
}

fn default_refresh() -> u64 {
    60
}
fn default_max_age() -> u64 {
    600
}
fn default_request_timeout() -> u64 {
    5
}
fn default_refresh_timeout() -> u64 {
    30
}

/// The longest `decide_cache_secs` accepted.
pub const MAX_DECIDE_CACHE_SECS: u64 = 300;

/// Whether `role` is a role string the VTC can send: `admin`, `moderator`,
/// `issuer`, `member`, or `custom:<name>` (lowercase alphanumerics, `-`, `_`,
/// 1 to 64 characters). `application` is a role the VTC has, but never a
/// membership, so it is not a role to admit.
pub fn is_role(role: &str) -> bool {
    match role.strip_prefix("custom:") {
        Some(name) => {
            (1..=64).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        }
        None => matches!(role, "admin" | "moderator" | "issuer" | "member"),
    }
}

impl super::ProviderConfig {
    pub(super) fn check_admission(&self, errors: &mut Vec<String>) {
        match (self.admission.source, &self.vtc) {
            (AdmissionSource::AllowList, Some(_)) => errors.push(
                "[vtc] is set but admission.source is \"allow_list\"; set admission.source = \
                 \"vtc\" or remove [vtc] (one admission source per provider)"
                    .to_string(),
            ),
            (AdmissionSource::Vtc, None) => errors.push(
                "admission.source = \"vtc\" needs a [vtc] table with the community's `did`"
                    .to_string(),
            ),
            (AdmissionSource::Vtc, Some(_)) if self.admission.allow_file.is_some() => errors.push(
                "admission.allow_file and admission.source = \"vtc\" are both set; one \
                     admission source per provider (the allow file is not read)"
                    .to_string(),
            ),
            _ => {}
        }
        if let Some(vtc) = &self.vtc {
            vtc.check(errors);
        }
    }
}

impl VtcConfig {
    fn check(&self, errors: &mut Vec<String>) {
        if !self.did.starts_with("did:") || self.did.trim() != self.did || self.did.len() < 8 {
            errors.push(format!("vtc.did must be a DID (got {:?})", self.did));
        }
        if let Some(url) = &self.rest_url
            && !matches!(url::Url::parse(url), Ok(u) if matches!(u.scheme(), "http" | "https"))
        {
            errors.push(format!("vtc.rest_url must be an http(s) URL (got {url:?})"));
        }
        if self.transport == VtcTransportChoice::Https && self.rest_url.is_none() {
            errors.push("vtc.transport = \"https\" needs vtc.rest_url".to_string());
        }
        for (name, value, max) in [
            ("refresh_secs", self.refresh_secs, 86_400),
            ("max_age_secs", self.max_age_secs, 7 * 86_400),
            ("request_timeout_secs", self.request_timeout_secs, 120),
            ("refresh_timeout_secs", self.refresh_timeout_secs, 600),
        ] {
            if value == 0 || value > max {
                errors.push(format!("vtc.{name} must be 1 to {max} (got {value})"));
            }
        }
        if self.max_age_secs < self.refresh_secs.saturating_mul(2) {
            errors.push(format!(
                "vtc.max_age_secs ({}) must be at least twice vtc.refresh_secs ({}), or one slow \
                 refresh makes every sign-in refuse",
                self.max_age_secs, self.refresh_secs
            ));
        }
        if self.decide_cache_secs > MAX_DECIDE_CACHE_SECS {
            errors.push(format!(
                "vtc.decide_cache_secs must be 0 (ask every time) to {MAX_DECIDE_CACHE_SECS} (got {})",
                self.decide_cache_secs
            ));
        }
        if let Some(roles) = &self.admit_roles {
            for role in roles {
                if role == "application" {
                    errors.push(
                        "vtc.admit_roles: \"application\" is not a membership and cannot be admitted"
                            .to_string(),
                    );
                } else if !is_role(role) {
                    errors.push(format!(
                        "vtc.admit_roles: {role:?} is not a role (admin, moderator, issuer, \
                         member or custom:<name>)"
                    ));
                }
            }
        }
        for (role, group) in &self.group_map {
            if !is_role(role) {
                errors.push(format!("vtc.group_map: {role:?} is not a role"));
            }
            if group.len() > 128 || group.chars().any(char::is_control) {
                errors.push(format!(
                    "vtc.group_map: the group for {role:?} must be at most 128 characters \
                     without control characters (empty drops the role)"
                ));
            }
        }
    }
}
