//! `config.toml`: where the service keeps its data, where it listens, and who it is.
//!
//! ```toml
//! data_dir = "/var/lib/vti-voting"
//! listen = "127.0.0.1:8740"          # the HTTPS cast door (terminate TLS in front of it)
//! operator_vta_did = "did:webvh:…"   # the VTA that minted the identity
//!
//! [secrets]                           # where the identity's keys are kept
//! backend = "keyring"
//!
//! [identity]                          # written by `vti-voting-service setup`
//! did = "did:webvh:…"
//! mediator_did = "did:webvh:…"
//!
//! [communities]                       # whose elections this box registers
//! allowed = ["did:webvh:…"]           # or `allow_any = true` for an open ballot box
//! max_unfinished = 20                 # per community: elections not yet tallied or cancelled
//! max_awaiting_count = 100            # per community: closed, their ticket count not yet stated
//!
//! trust_xff_cidrs = ["10.0.0.0/8"]     # optional: the reverse proxies whose X-Forwarded-For the
//!                                     # rate limits read; none by default
//!
//! [rate_limits]                       # optional: `POST /trust-tasks`, these are the defaults
//! address_burst = 120                 # per client address: back-to-back requests,
//! address_interval_ms = 250           #   then one per interval
//! total_per_sec = 200                 # every client together: the flood backstop
//! total_burst = 400
//! ```
//!
//! With no `[communities]` the box registers no election: which communities it serves is the
//! operator's decision, never a default.
//!
//! With no `[identity]` the service runs as a `did:key` minted into `data_dir`, over HTTPS only:
//! enough for a test, and nothing a community could reach over TSP or DIDComm.

use std::num::{NonZeroU32, NonZeroU64};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use vti_secrets::{SecretBackend, SecretsConfig};

/// The service's configuration.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct VotingConfig {
    /// The journal, and (with no `[identity]`) the test identity's seed.
    pub data_dir: PathBuf,
    /// The address the HTTPS binding is served on.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// The reverse proxies in front of `listen` whose `X-Forwarded-For` the cast door's
    /// per-address limit reads ([`crate::http`]), as the VTA's and VTC's `trust_xff_cidrs`.
    /// Empty by default: every request is charged to its TCP peer. A request is charged to
    /// the address its chain names only when its TCP peer is inside one of these ranges, and
    /// the chain is walked from the right past every listed proxy. A range covering every
    /// address (`0.0.0.0/0`, `::/0`) is refused at load. Name only proxies that overwrite or
    /// append to the header, never a layer-4 forwarder.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "vti_common::rate_limit::deserialize_trusted_proxy_cidrs"
    )]
    pub trust_xff_cidrs: Vec<ipnetwork::IpNetwork>,
    /// The VTA that minted `[identity]`. The service answers as an identity of its own, never as
    /// this one (VTI-KEY-007).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operator_vta_did: Option<String>,
    /// A DID resolver sidecar to resolve through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver_url: Option<String>,
    /// Where `[identity]`'s keys are kept.
    #[serde(default)]
    pub secrets: SecretsConfig,
    /// The provisioned identity, reached over TSP and DIDComm at its mediator.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity: Option<ServiceIdentity>,
    /// Whose elections this box registers, and how many each may hold open.
    #[serde(default)]
    pub communities: CommunitiesConfig,
    /// How many requests the HTTPS door takes ([`crate::http`]).
    #[serde(default, skip_serializing_if = "RateLimitsConfig::is_default")]
    pub rate_limits: RateLimitsConfig,
}

/// The HTTPS door's rate limits (`POST /trust-tasks`): one per client address, then one across
/// every client. Each value is at least 1, so neither limit can be turned off by configuration.
///
/// The client is the TCP peer, unless that peer is a proxy named in
/// [`VotingConfig::trust_xff_cidrs`], when it is the client the proxy's `X-Forwarded-For` names.
/// Behind a reverse proxy (which terminates TLS in front of `listen`) that is not named there,
/// every client is charged to the proxy's address.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RateLimitsConfig {
    /// Requests one address may send back to back.
    #[serde(default = "default_address_burst")]
    pub address_burst: NonZeroU32,
    /// Then one request per this many milliseconds.
    #[serde(default = "default_address_interval_ms")]
    pub address_interval_ms: NonZeroU64,
    /// Requests a second across every client, sustained: a backstop against a flood.
    #[serde(default = "default_total_per_sec")]
    pub total_per_sec: NonZeroU32,
    /// Requests across every client admitted at once after a quiet spell.
    #[serde(default = "default_total_burst")]
    pub total_burst: NonZeroU32,
}

/// The per-address burst unless configured: the VTC's per-address ceiling on its own Trust Task
/// door before anything is verified (a burst of 120, then one every 250 ms).
pub const DEFAULT_ADDRESS_BURST: NonZeroU32 = NonZeroU32::new(120).expect("non-zero");
/// The per-address interval unless configured, in milliseconds.
pub const DEFAULT_ADDRESS_INTERVAL_MS: NonZeroU64 = NonZeroU64::new(250).expect("non-zero");

fn default_address_burst() -> NonZeroU32 {
    DEFAULT_ADDRESS_BURST
}

fn default_address_interval_ms() -> NonZeroU64 {
    DEFAULT_ADDRESS_INTERVAL_MS
}

fn default_total_per_sec() -> NonZeroU32 {
    vti_trust_task_server::http::RequestLimit::DEFAULT.per_sec
}

fn default_total_burst() -> NonZeroU32 {
    vti_trust_task_server::http::RequestLimit::DEFAULT.burst
}

impl Default for RateLimitsConfig {
    fn default() -> Self {
        Self {
            address_burst: DEFAULT_ADDRESS_BURST,
            address_interval_ms: DEFAULT_ADDRESS_INTERVAL_MS,
            total_per_sec: default_total_per_sec(),
            total_burst: default_total_burst(),
        }
    }
}

impl RateLimitsConfig {
    fn is_default(&self) -> bool {
        *self == Self::default()
    }
}

/// Whose elections the box registers. Every registration is otherwise refused: a box anyone can
/// register with is a store anyone can fill.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CommunitiesConfig {
    /// The communities, by DID, whose elections this box registers.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed: Vec<String>,
    /// Register any community's elections: an open ballot box. Never with `allowed`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_any: bool,
    /// The most elections one community may hold here that are neither tallied nor cancelled,
    /// those [`Self::max_awaiting_count`] bounds left out.
    /// A registration past it is `unavailable`, and succeeds once one finishes.
    #[serde(default = "default_max_unfinished")]
    pub max_unfinished: usize,
    /// The most elections one community may hold here that have closed and wait for its ticket
    /// count (VTI-VOT-066). Nothing obliges it to state one by any time, so these are bounded
    /// apart: a registration past it is `unavailable`, and succeeds once a count arrives.
    #[serde(default = "default_max_awaiting_count")]
    pub max_awaiting_count: usize,
}

/// A community's unfinished elections unless configured.
pub const DEFAULT_MAX_UNFINISHED: usize = 20;

fn default_max_unfinished() -> usize {
    DEFAULT_MAX_UNFINISHED
}

/// A community's closed elections waiting for its ticket count unless configured.
pub const DEFAULT_MAX_AWAITING_COUNT: usize = 100;

fn default_max_awaiting_count() -> usize {
    DEFAULT_MAX_AWAITING_COUNT
}

impl Default for CommunitiesConfig {
    fn default() -> Self {
        Self {
            allowed: Vec::new(),
            allow_any: false,
            max_unfinished: DEFAULT_MAX_UNFINISHED,
            max_awaiting_count: DEFAULT_MAX_AWAITING_COUNT,
        }
    }
}

impl CommunitiesConfig {
    /// An open ballot box: any community's elections, with the default quota.
    #[must_use]
    pub fn any() -> Self {
        Self {
            allow_any: true,
            ..Self::default()
        }
    }

    /// Whether this box registers `community`'s elections.
    #[must_use]
    pub fn admits(&self, community: &str) -> bool {
        self.allow_any || self.allowed.iter().any(|c| c == community)
    }
}

/// The identity a VTA provisioned from the `ballot-box` template.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceIdentity {
    /// The service's DID: what communities name as `ballotBox`.
    pub did: String,
    /// The mediator its DID document names, and its socket connects to.
    pub mediator_did: String,
}

/// The address the HTTPS binding listens on unless configured.
pub const DEFAULT_LISTEN: &str = "127.0.0.1:8740";

fn default_listen() -> String {
    DEFAULT_LISTEN.to_string()
}

impl VotingConfig {
    /// Read, parse and validate `path`.
    ///
    /// # Errors
    /// If it cannot be read, carries a key this binary does not know, or breaks a rule.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("read {}: {e}", path.display()))?;
        Self::from_toml_str(&raw).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))
    }

    /// Parse and validate, refusing an unknown key at any depth: a misspelt setting would
    /// otherwise take its default in silence.
    ///
    /// # Errors
    /// As [`Self::load`].
    pub fn from_toml_str(raw: &str) -> anyhow::Result<Self> {
        let mut ignored = Vec::new();
        let de = toml::Deserializer::parse(raw)?;
        let config: Self = serde_ignored::deserialize(de, |path| ignored.push(path.to_string()))?;
        if !ignored.is_empty() {
            anyhow::bail!("unknown key(s): {}", ignored.join(", "));
        }
        config.validate()?;
        Ok(config)
    }

    /// Every rule, reported together.
    ///
    /// # Errors
    /// Listing each rule broken.
    pub fn validate(&self) -> anyhow::Result<()> {
        let mut errors = Vec::new();
        if matches!(self.secrets.backend, Some(SecretBackend::ConfigSeed)) {
            errors.push(
                "secrets.backend = \"config_seed\" would keep the identity's keys in config.toml"
                    .to_string(),
            );
        }
        if let Some(vta) = &self.operator_vta_did
            && !vta.starts_with("did:")
        {
            errors.push(format!("operator_vta_did must be a DID (got {vta:?})"));
        }
        if let Some(id) = &self.identity {
            for (what, did) in [
                ("identity.did", &id.did),
                ("identity.mediator_did", &id.mediator_did),
            ] {
                if !did.starts_with("did:") {
                    errors.push(format!("{what} must be a DID (got {did:?})"));
                }
            }
            // VTI-KEY-007: a receipt or a head is signed as the service, which is public by
            // design, so it must never be the operator's own durable DID.
            if self.operator_vta_did.as_deref() == Some(id.did.as_str()) {
                errors.push(
                    "identity.did is the operator VTA's own DID; provision one with \
                     `vti-voting-service setup`"
                        .to_string(),
                );
            }
            if id.mediator_did == id.did {
                errors.push("identity.mediator_did is the identity itself, not a mediator".into());
            }
        }
        let c = &self.communities;
        if c.allow_any && !c.allowed.is_empty() {
            errors.push(
                "communities: allow_any registers every community; drop it or the allowed list"
                    .into(),
            );
        }
        for did in &c.allowed {
            if !did.starts_with("did:") {
                errors.push(format!("communities.allowed: {did:?} is not a DID"));
            }
        }
        if c.max_unfinished == 0 {
            errors.push("communities.max_unfinished of 0 registers nothing".into());
        }
        if c.max_awaiting_count == 0 {
            errors.push("communities.max_awaiting_count of 0 registers nothing".into());
        }
        if errors.is_empty() {
            Ok(())
        } else {
            anyhow::bail!(
                "{} configuration error(s):\n  - {}",
                errors.len(),
                errors.join("\n  - ")
            )
        }
    }

    /// Serialise for writing.
    ///
    /// # Errors
    /// If TOML cannot express it.
    pub fn to_toml_string(&self) -> anyhow::Result<String> {
        Ok(toml::to_string_pretty(self)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_provisioned_configuration_round_trips() {
        let raw = r#"
            data_dir = "/var/lib/vti-voting"
            operator_vta_did = "did:webvh:QmVTA:vta.example.com"

            [secrets]
            backend = "plaintext"

            [identity]
            did = "did:webvh:QmBBX:votes.example.net:b1"
            mediator_did = "did:webvh:QmMED:mediator.example.org:mediator"
        "#;
        let config = VotingConfig::from_toml_str(raw).unwrap();
        assert_eq!(config.listen, DEFAULT_LISTEN);
        let again = VotingConfig::from_toml_str(&config.to_toml_string().unwrap()).unwrap();
        assert_eq!(
            again.identity.unwrap().did,
            "did:webvh:QmBBX:votes.example.net:b1"
        );
    }

    #[test]
    fn trusted_proxies_default_to_none_and_refuse_a_catch_all() {
        let config = VotingConfig::from_toml_str("data_dir = \"d\"\n").unwrap();
        assert!(config.trust_xff_cidrs.is_empty());
        assert!(
            !config.to_toml_string().unwrap().contains("trust_xff_cidrs"),
            "none is not written out"
        );
        let config = VotingConfig::from_toml_str(
            "data_dir = \"d\"\ntrust_xff_cidrs = [\"10.0.0.0/8\", \"::1/128\"]\n",
        )
        .unwrap();
        assert_eq!(config.trust_xff_cidrs.len(), 2);
        let again = VotingConfig::from_toml_str(&config.to_toml_string().unwrap()).unwrap();
        assert_eq!(again.trust_xff_cidrs, config.trust_xff_cidrs);
        for catch_all in ["0.0.0.0/0", "::/0"] {
            let err = VotingConfig::from_toml_str(&format!(
                "data_dir = \"d\"\ntrust_xff_cidrs = [\"10.0.0.0/8\", \"{catch_all}\"]\n"
            ))
            .unwrap_err();
            assert!(format!("{err}").contains("trust_xff_cidrs"), "{err}");
        }
    }

    #[test]
    fn rate_limits_default_and_refuse_zero() {
        let config = VotingConfig::from_toml_str("data_dir = \"d\"\n").unwrap();
        assert_eq!(config.rate_limits, RateLimitsConfig::default());
        assert_eq!(config.rate_limits.address_burst.get(), 120);
        assert_eq!(config.rate_limits.address_interval_ms.get(), 250);
        assert_eq!(config.rate_limits.total_per_sec.get(), 200);
        assert_eq!(config.rate_limits.total_burst.get(), 400);
        assert!(
            !config.to_toml_string().unwrap().contains("rate_limits"),
            "defaults are not written out"
        );

        let config = VotingConfig::from_toml_str(
            "data_dir = \"d\"\n[rate_limits]\naddress_burst = 600\naddress_interval_ms = 50\n",
        )
        .unwrap();
        assert_eq!(config.rate_limits.address_burst.get(), 600);
        assert_eq!(config.rate_limits.address_interval_ms.get(), 50);
        assert_eq!(config.rate_limits.total_burst.get(), 400);
        let again = VotingConfig::from_toml_str(&config.to_toml_string().unwrap()).unwrap();
        assert_eq!(again.rate_limits, config.rate_limits);

        for zero in [
            "address_burst",
            "address_interval_ms",
            "total_per_sec",
            "total_burst",
        ] {
            let raw = format!("data_dir = \"d\"\n[rate_limits]\n{zero} = 0\n");
            assert!(VotingConfig::from_toml_str(&raw).is_err(), "{zero} = 0");
        }
        assert!(
            VotingConfig::from_toml_str("data_dir = \"d\"\n[rate_limits]\nburst = 5\n").is_err()
        );
    }

    #[test]
    fn with_no_communities_section_the_box_registers_nobody() {
        let config = VotingConfig::from_toml_str("data_dir = \"d\"\n").unwrap();
        assert!(!config.communities.admits("did:webvh:QmC:c.example.org"));
        assert_eq!(config.communities.max_unfinished, DEFAULT_MAX_UNFINISHED);
        assert_eq!(
            config.communities.max_awaiting_count,
            DEFAULT_MAX_AWAITING_COUNT
        );
    }

    #[test]
    fn the_quota_of_elections_awaiting_a_count_is_set_and_never_zero() {
        let of = |n: usize| {
            VotingConfig::from_toml_str(&format!(
                "data_dir = \"d\"\n[communities]\nallow_any = true\nmax_awaiting_count = {n}\n"
            ))
        };
        let config = of(7).unwrap();
        assert_eq!(config.communities.max_awaiting_count, 7);
        assert_eq!(config.communities.max_unfinished, DEFAULT_MAX_UNFINISHED);
        assert!(of(0).is_err());
        let config = VotingConfig::from_toml_str(
            "data_dir = \"d\"\n[communities]\nallowed = [\"did:webvh:QmC:c.example.org\"]\n",
        )
        .unwrap();
        assert!(config.communities.admits("did:webvh:QmC:c.example.org"));
        assert!(!config.communities.admits("did:webvh:QmD:d.example.org"));
        let err = VotingConfig::from_toml_str(
            "data_dir = \"d\"\n[communities]\nallow_any = true\nallowed = [\"did:webvh:QmC:c\"]\n",
        )
        .unwrap_err();
        assert!(err.to_string().contains("allow_any"), "{err}");
    }

    #[test]
    fn an_unknown_key_is_refused_not_ignored() {
        let err = VotingConfig::from_toml_str("data_dir = \"d\"\nlisten_on = \"x\"\n").unwrap_err();
        assert!(err.to_string().contains("listen_on"), "{err}");
    }

    #[test]
    fn the_operators_own_did_is_never_the_service_identity() {
        let raw = r#"
            data_dir = "d"
            operator_vta_did = "did:webvh:QmVTA:vta.example.com"
            [identity]
            did = "did:webvh:QmVTA:vta.example.com"
            mediator_did = "did:webvh:QmMED:m.example.org"
        "#;
        let err = VotingConfig::from_toml_str(raw).unwrap_err();
        assert!(
            err.to_string().contains("VTI-KEY-007")
                || err.to_string().contains("operator VTA's own DID"),
            "{err}"
        );
    }
}
