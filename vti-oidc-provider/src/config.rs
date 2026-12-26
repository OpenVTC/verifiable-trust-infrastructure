//! `provider.toml`: the provider's configuration (plan §1.2).
//!
//! Every rule the file must hold is checked by [`ProviderConfig::validate`] (no
//! I/O) and, for the files it names, by [`ProviderConfig::validate_files`].
//! Both collect every problem rather than stopping at the first, so an operator
//! fixes the file in one pass. Every table refuses an unknown key
//! (`deny_unknown_fields`), and [`ProviderConfig::from_toml_str`] reads the
//! whole file through `serde_ignored` as well, because
//! `vti_secrets::SecretsConfig` accepts unknown keys itself: a typo in a
//! secret-store setting would otherwise select a different backend in silence.
//!
//! Nothing secret lives here: the DID's keys, the retired public keys and the
//! subject secret are in the `[secrets]` store ([`crate::keys`]), and a client
//! holds only the SHA-256 of its secret.

use std::collections::BTreeSet;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use url::{Host, Url};
use vti_secrets::{KekSource, SecretBackend, SecretsConfig};

mod vtc;
pub use vtc::{AdmissionSource, MAX_DECIDE_CACHE_SECS, VtcConfig, VtcTransportChoice, is_role};

/// The ID-token algorithms a client may ask for (plan §1.2, note §3.8). Never
/// `RS256`: there is no RSA in this workspace.
pub const OFFERED_ID_TOKEN_ALGS: &[&str] = &["ES256", "EdDSA", "Ed25519"];

/// The token-endpoint authentication methods a client may register.
pub const AUTH_METHODS: &[&str] = &["client_secret_basic", "client_secret_post", "none"];

/// The longest authorization-code lifetime a configuration may set: RFC 6749
/// §4.1.2 says a code is short-lived and recommends at most 10 minutes.
pub const MAX_CODE_TTL_SECS: u64 = 600;
/// The longest ID-token and access-token lifetime a configuration may set.
pub const MAX_TOKEN_TTL_SECS: u64 = 3600;
/// The longest a refresh-token family may live (plan §1.3: at most 8 hours).
pub const MAX_REFRESH_SECS: u64 = 8 * 3600;
/// The longest a provider session may last (note §3.7).
pub const MAX_SESSION_SECS: u64 = 24 * 3600;
/// The longest `app_name`, in characters.
pub const MAX_APP_NAME_CHARS: usize = 80;
/// The longest `backchannel_logout_session_secs`: 30 days.
pub const MAX_LOGOUT_SESSION_SECS: u64 = 30 * 24 * 3600;

/// The whole `provider.toml`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderConfig {
    /// The listener and the public URL.
    pub server: ServerConfig,
    /// The provider's own DID and the resolver it uses.
    pub identity: IdentityConfig,
    /// Where the provider's local state lives.
    pub store: StoreSection,
    /// Where the DID's keys, retired public keys and subject secret live.
    /// Required: there is no safe implicit default, and `config_seed` is refused
    /// because it would put key material in this file.
    pub secrets: SecretsConfig,
    /// The allow list.
    #[serde(default)]
    pub admission: AdmissionConfig,
    /// The community whose members are admitted (`admission.source = "vtc"`,
    /// plan step 6).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vtc: Option<VtcConfig>,
    /// Token and session lifetimes.
    #[serde(default)]
    pub tokens: TokensConfig,
    /// The metrics listener (step 4a). Off unless an address is set.
    #[serde(default)]
    pub metrics: MetricsConfig,
    /// The registered apps, as `[[clients]]` tables.
    #[serde(default, rename = "clients", skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<ClientConfig>,
}

/// `[server]`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// `https`, a DNS host, no port, no path. It is the issuer exactly, and its
    /// origin is the `SignInPortal` origin of the DID document.
    pub public_url: String,
    /// The address the HTTP listener binds.
    pub listen: String,
    /// Networks whose `X-Forwarded-For` is honoured (`10.0.0.0/8`, `::1/128`).
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// The trigger-link host (note §3.10).
    #[serde(default = "default_link_host")]
    pub link_host: String,
}

fn default_link_host() -> String {
    vti_oob_server::DEFAULT_LINK_HOST.to_string()
}

/// `[identity]`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    /// The provider's `did:webvh`, written by `setup --from` (note §3.9).
    pub service_did: String,
    /// What the wallet shows for the provider.
    pub service_name: String,
    /// The DID resolver to use. Unset resolves locally.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did_resolver: Option<DidResolverConfig>,
}

/// `[identity.did_resolver]`: a resolver sidecar, as the other host services
/// configure theirs.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DidResolverConfig {
    /// The sidecar to resolve through (network mode).
    pub url: String,
}

/// `[store]`.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StoreSection {
    /// The data directory: the embedded store lives under `<data_dir>/store`,
    /// and the plaintext secret store, if one is chosen, under it too.
    pub data_dir: PathBuf,
}

/// `[admission]`.
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdmissionConfig {
    /// Where admission comes from: `allow_list` (default) or `vtc`.
    #[serde(default)]
    pub source: AdmissionSource,
    /// The allow-list file (note §3.4). Unset, absent or empty means nobody.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_file: Option<PathBuf>,
}

/// `[metrics]`: the Prometheus listener, a socket of its own that is not the
/// public one (step 4a). Absent, nothing is served.
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    /// The address to bind, such as `127.0.0.1:9464`. It must differ from
    /// `server.listen`: the public port never serves `/metrics`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub listen: Option<String>,
}

/// `[tokens]`: lifetimes, in seconds.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TokensConfig {
    /// How long an authorization code works.
    #[serde(default = "default_code_ttl")]
    pub code_ttl_secs: u64,
    /// How long an ID token is valid.
    #[serde(default = "default_id_token_ttl")]
    pub id_token_ttl_secs: u64,
    /// How long an access token is valid.
    #[serde(default = "default_access_token_ttl")]
    pub access_token_ttl_secs: u64,
    /// The longest a refresh-token family lives.
    #[serde(default = "default_refresh_max")]
    pub refresh_token_max_secs: u64,
    /// The longest a provider session lasts. `0` turns the session off.
    #[serde(default = "default_session_max")]
    pub session_max_secs: u64,
}

fn default_code_ttl() -> u64 {
    60
}
fn default_id_token_ttl() -> u64 {
    300
}
fn default_access_token_ttl() -> u64 {
    600
}
fn default_refresh_max() -> u64 {
    28_800
}
fn default_session_max() -> u64 {
    3600
}

impl Default for TokensConfig {
    fn default() -> Self {
        Self {
            code_ttl_secs: default_code_ttl(),
            id_token_ttl_secs: default_id_token_ttl(),
            access_token_ttl_secs: default_access_token_ttl(),
            refresh_token_max_secs: default_refresh_max(),
            session_max_secs: default_session_max(),
        }
    }
}

/// One `[[clients]]` table: an app that signs its people in through the
/// provider.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// The client's id.
    pub client_id: String,
    /// The SHA-256 of the client secret, lowercase hex, from `clients
    /// new-secret`. Absent for a public client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_secret_sha256: Option<String>,
    /// `client_secret_basic` (default), `client_secret_post`, or `none`
    /// (a public client).
    #[serde(default = "default_auth_method")]
    pub token_endpoint_auth_method: String,
    /// Absolute `https` URLs without a fragment.
    pub redirect_uris: Vec<String>,
    /// PKCE required. Default `true`; `false` only for a confidential client
    /// that needs it, and never for a public one.
    #[serde(default = "default_true")]
    pub require_pkce: bool,
    /// The sector identifier (OIDC Core §8.1). Default: the host of the first
    /// redirect URI.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sector_identifier: Option<String>,
    /// `ES256` (default), `EdDSA` or `Ed25519`. Never `RS256`.
    #[serde(default = "default_alg")]
    pub id_token_signed_response_alg: String,
    /// Whether the client gets refresh tokens.
    #[serde(default)]
    pub refresh_tokens: bool,
    /// Whether the client gets the allow list's static groups.
    #[serde(default)]
    pub groups: bool,
    /// `none` (default) or `synthetic`.
    #[serde(default = "default_email")]
    pub email: String,
    /// The domain of the synthetic email address; required when `email =
    /// "synthetic"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synthetic_email_domain: Option<String>,
    /// Where the provider `POST`s a logout token when it withdraws access
    /// (OpenID Connect Back-Channel Logout 1.0, plan step 5): an absolute
    /// `https` URL on a public host. Absent: the client is sent nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_uri: Option<String>,
    /// Registration parity with the specification's metadata. The provider
    /// always puts `sid` in ID tokens and logout tokens, so either value is met.
    #[serde(default = "default_true")]
    pub backchannel_logout_session_required: bool,
    /// The longest session the app keeps, in seconds (1 to
    /// [`MAX_LOGOUT_SESSION_SECS`]). Required with a URI: the provider keeps the
    /// record of what the app was given for this long.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backchannel_logout_session_secs: Option<u64>,
    /// The application's name as a person knows it ("Lakeside School"), shown
    /// on the sign-in and confirmation pages. Absent: the page shows the
    /// client id. 1 to [`MAX_APP_NAME_CHARS`] characters, no control
    /// characters. Display only: it is never a claim and never an identifier.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_name: Option<String>,
}

fn default_auth_method() -> String {
    "client_secret_basic".to_string()
}
fn default_true() -> bool {
    true
}
fn default_alg() -> String {
    "ES256".to_string()
}
fn default_email() -> String {
    "none".to_string()
}

/// `Debug` names the client and its shape, never the digest: a digest of a
/// 256-bit random secret is not a secret, but a log line has no use for it.
impl std::fmt::Debug for ClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientConfig")
            .field("client_id", &self.client_id)
            .field(
                "token_endpoint_auth_method",
                &self.token_endpoint_auth_method,
            )
            .field("redirect_uris", &self.redirect_uris)
            .field("require_pkce", &self.require_pkce)
            .field(
                "id_token_signed_response_alg",
                &self.id_token_signed_response_alg,
            )
            .finish_non_exhaustive()
    }
}

impl ClientConfig {
    /// Whether the client holds no secret.
    pub fn is_public(&self) -> bool {
        self.token_endpoint_auth_method == "none"
    }

    /// What a person is told they are signing in to: `app_name`, else the
    /// client id.
    pub fn display_name(&self) -> &str {
        self.app_name.as_deref().unwrap_or(&self.client_id)
    }

    /// The origin (with a trailing `/`) of the first registered redirect URI:
    /// where a page may send a person back to this application. Taken from the
    /// registration, never from a request.
    pub fn origin(&self) -> Option<String> {
        let url = self
            .redirect_uris
            .first()
            .and_then(|u| Url::parse(u).ok())?;
        Some(format!("{}/", url.origin().ascii_serialization()))
    }

    /// The sector identifier: as configured, or the host of the first redirect
    /// URI.
    pub fn sector(&self) -> Option<String> {
        if let Some(s) = &self.sector_identifier {
            return Some(s.clone());
        }
        self.redirect_uris
            .first()
            .and_then(|u| Url::parse(u).ok())
            .and_then(|u| u.host_str().map(str::to_string))
    }
}

impl ProviderConfig {
    /// Parse and validate a configuration, refusing unknown keys at any depth.
    /// No file is read: see [`Self::validate_files`].
    pub fn from_toml_str(raw: &str) -> anyhow::Result<Self> {
        let mut ignored = Vec::new();
        let de = toml::Deserializer::parse(raw)?;
        let config: Self = serde_ignored::deserialize(de, |path| ignored.push(path.to_string()))?;
        if !ignored.is_empty() {
            anyhow::bail!(
                "unknown key(s) in the configuration: {}",
                ignored.join(", ")
            );
        }
        let errors = config.validate();
        if !errors.is_empty() {
            anyhow::bail!(
                "the configuration has {} error(s):\n  - {}",
                errors.len(),
                errors.join("\n  - ")
            );
        }
        Ok(config)
    }

    /// Read, parse and validate `path`, then check the files it names.
    pub fn load(path: &Path) -> anyhow::Result<Self> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("read {}: {e}", path.display()))?;
        let config =
            Self::from_toml_str(&raw).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
        let errors = config.validate_files();
        if !errors.is_empty() {
            anyhow::bail!(
                "{}: {} error(s):\n  - {}",
                path.display(),
                errors.len(),
                errors.join("\n  - ")
            );
        }
        Ok(config)
    }

    /// Serialise for `setup`.
    pub fn to_toml_string(&self) -> anyhow::Result<String> {
        toml::to_string_pretty(self)
            .map_err(|e| anyhow::anyhow!("serialise the configuration: {e}"))
    }

    /// Every rule that needs no I/O. Empty means valid.
    pub fn validate(&self) -> Vec<String> {
        let mut errors = Vec::new();
        let portal_host = self.check_server(&mut errors);
        self.check_identity(&mut errors);
        self.check_secrets(&mut errors);
        self.check_tokens(&mut errors);
        self.check_metrics(&mut errors);
        self.check_clients(&mut errors);
        self.check_admission(&mut errors);

        if let Some(host) = &portal_host
            && let Err(e) =
                vti_oob_server::check_link_host(&self.server.link_host, Some(host.as_str()))
        {
            errors.push(format!("server.link_host: {e}"));
        }
        errors
    }

    fn check_metrics(&self, errors: &mut Vec<String>) {
        let Some(listen) = &self.metrics.listen else {
            return;
        };
        match listen.parse::<SocketAddr>() {
            Err(_) => errors.push(format!(
                "metrics.listen must be an address such as 127.0.0.1:9464 (got {listen:?})"
            )),
            Ok(addr) => {
                if self.server.listen.parse::<SocketAddr>().ok() == Some(addr) {
                    errors.push(
                        "metrics.listen must not be server.listen: metrics are never served on the public port"
                            .into(),
                    );
                }
                if addr.port() == 0 {
                    errors.push("metrics.listen needs a port".into());
                }
            }
        }
    }

    /// The `public_url` host, when it is valid; pushes the errors otherwise.
    fn check_server(&self, errors: &mut Vec<String>) -> Option<String> {
        let server = &self.server;
        let host = match check_public_url(&server.public_url) {
            Ok(host) => Some(host),
            Err(e) => {
                errors.push(format!("server.public_url: {e}"));
                None
            }
        };
        if server.listen.parse::<SocketAddr>().is_err() {
            errors.push(format!(
                "server.listen must be an address such as 0.0.0.0:8443 (got {:?})",
                server.listen
            ));
        }
        for proxy in &server.trusted_proxies {
            if let Err(e) = check_cidr(proxy) {
                errors.push(format!("server.trusted_proxies {proxy:?}: {e}"));
            }
        }
        host
    }

    fn check_identity(&self, errors: &mut Vec<String>) {
        let id = &self.identity;
        if !id.service_did.starts_with("did:webvh:") {
            errors.push(format!(
                "identity.service_did must be a did:webvh, which `setup --from` writes (got {:?})",
                id.service_did
            ));
        }
        if id.service_name.trim().is_empty() {
            errors.push("identity.service_name must not be empty".to_string());
        }
        if let Some(resolver) = &id.did_resolver
            && !matches!(Url::parse(&resolver.url), Ok(u) if matches!(u.scheme(), "http" | "https"))
        {
            errors.push(format!(
                "identity.did_resolver.url must be an http(s) URL (got {:?})",
                resolver.url
            ));
        }
    }

    fn check_secrets(&self, errors: &mut Vec<String>) {
        if self.store.data_dir.as_os_str().is_empty() {
            errors.push("store.data_dir must not be empty".to_string());
        }
        if matches!(self.secrets.backend, Some(SecretBackend::ConfigSeed))
            || self.secrets.seed.is_some()
        {
            errors.push(
                "secrets.backend = \"config_seed\" (or a secrets.seed) would keep the provider's \
                 keys in provider.toml; choose another backend"
                    .to_string(),
            );
        }
    }

    fn check_tokens(&self, errors: &mut Vec<String>) {
        let t = &self.tokens;
        for (name, value, max) in [
            ("code_ttl_secs", t.code_ttl_secs, MAX_CODE_TTL_SECS),
            ("id_token_ttl_secs", t.id_token_ttl_secs, MAX_TOKEN_TTL_SECS),
            (
                "access_token_ttl_secs",
                t.access_token_ttl_secs,
                MAX_TOKEN_TTL_SECS,
            ),
            (
                "refresh_token_max_secs",
                t.refresh_token_max_secs,
                MAX_REFRESH_SECS,
            ),
        ] {
            if value == 0 || value > max {
                errors.push(format!("tokens.{name} must be 1 to {max} (got {value})"));
            }
        }
        if t.session_max_secs > MAX_SESSION_SECS {
            errors.push(format!(
                "tokens.session_max_secs must be 0 (off) to {MAX_SESSION_SECS} (got {})",
                t.session_max_secs
            ));
        }
    }

    fn check_clients(&self, errors: &mut Vec<String>) {
        let mut seen = BTreeSet::new();
        for c in &self.clients {
            let who = format!("client {:?}", c.client_id);
            if c.client_id.is_empty()
                || !c.client_id.bytes().all(|b| b.is_ascii_graphic())
                || c.client_id.contains(':')
            {
                errors.push(format!(
                    "{who}: client_id must be non-empty visible ASCII without ':'"
                ));
            }
            if !seen.insert(c.client_id.as_str()) {
                errors.push(format!("{who}: client_id appears twice"));
            }
            if !AUTH_METHODS.contains(&c.token_endpoint_auth_method.as_str()) {
                errors.push(format!(
                    "{who}: token_endpoint_auth_method must be one of {} (got {:?})",
                    AUTH_METHODS.join(", "),
                    c.token_endpoint_auth_method
                ));
            }
            match (&c.client_secret_sha256, c.is_public()) {
                (None, false) => errors.push(format!(
                    "{who}: a confidential client needs client_secret_sha256 (from `clients new-secret`)"
                )),
                (Some(_), true) => errors.push(format!(
                    "{who}: a public client (token_endpoint_auth_method = \"none\") holds no secret"
                )),
                (Some(digest), false) if !is_sha256_hex(digest) => errors.push(format!(
                    "{who}: client_secret_sha256 must be 64 lowercase hex characters"
                )),
                _ => {}
            }
            if c.is_public() && !c.require_pkce {
                errors.push(format!("{who}: a public client always requires PKCE"));
            }
            self.check_alg(c, &who, errors);
            check_logout(c, &who, errors);
            check_app_name(c, &who, errors);
            let hosts = check_redirects(c, &who, errors);
            if hosts.len() > 1 && c.sector_identifier.is_none() {
                errors.push(format!(
                    "{who}: redirect URIs on more than one host ({}) need a sector_identifier \
                     (OIDC Core 1.0 section 8.1)",
                    hosts.iter().cloned().collect::<Vec<_>>().join(", ")
                ));
            }
            if let Some(s) = &c.sector_identifier
                && (s.is_empty()
                    || s.contains("://")
                    || s.contains('/')
                    || s.contains(char::is_whitespace))
            {
                errors.push(format!(
                    "{who}: sector_identifier must be a host name such as app.example.org (got {s:?})"
                ));
            }
            match c.email.as_str() {
                "none" => {}
                "synthetic" => match &c.synthetic_email_domain {
                    Some(d) if is_domain(d) => {
                        // Never a domain the app's own people have real
                        // addresses in: its host, or a parent of it.
                        let d = d.to_ascii_lowercase();
                        if let Some(host) = hosts.iter().find(|h| {
                            let h = h.to_ascii_lowercase();
                            h == d || h.ends_with(&format!(".{d}"))
                        }) {
                            errors.push(format!(
                                "{who}: synthetic_email_domain {d:?} is the domain of the app ({host}) \
                                 or a parent of it; use a domain of its own, such as users.<issuer host>"
                            ));
                        }
                    }
                    Some(d) => errors.push(format!(
                        "{who}: synthetic_email_domain must be a domain name (got {d:?})"
                    )),
                    None => errors.push(format!(
                        "{who}: email = \"synthetic\" needs synthetic_email_domain"
                    )),
                },
                other => errors.push(format!(
                    "{who}: email must be \"none\" or \"synthetic\" (got {other:?})"
                )),
            }
        }
    }

    fn check_alg(&self, c: &ClientConfig, who: &str, errors: &mut Vec<String>) {
        let alg = c.id_token_signed_response_alg.as_str();
        if OFFERED_ID_TOKEN_ALGS.contains(&alg) {
            return;
        }
        if alg.eq_ignore_ascii_case("RS256") {
            errors.push(format!(
                "{who}: id_token_signed_response_alg RS256 is not offered: there is no RSA in this \
                 workspace (note section 3.8). Use {}",
                OFFERED_ID_TOKEN_ALGS.join(", ")
            ));
        } else {
            errors.push(format!(
                "{who}: id_token_signed_response_alg must be one of {} (got {alg:?})",
                OFFERED_ID_TOKEN_ALGS.join(", ")
            ));
        }
    }

    /// Every rule that reads a file: the secret files must not be readable by
    /// anyone but their owner. (The allow file and the secret store are opened
    /// by [`crate::check`], which needs the runtime.)
    pub fn validate_files(&self) -> Vec<String> {
        let mut errors = Vec::new();
        let mut files: Vec<PathBuf> = Vec::new();
        if let Some(enc) = &self.secrets.encrypted_file
            && let KekSource::Passphrase { file: Some(p), .. } = &enc.kek
        {
            files.push(p.clone());
        }
        if matches!(self.secrets.backend, Some(SecretBackend::Plaintext)) {
            files.push(self.store.data_dir.join("seed.plaintext"));
        }
        for file in files {
            if let Some(problem) = world_readable(&file) {
                errors.push(problem);
            }
        }
        errors
    }
}

/// A secret file that group or others can read, or `None`.
#[cfg(unix)]
fn world_readable(path: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).ok()?;
    let mode = meta.permissions().mode() & 0o777;
    (mode & 0o077 != 0).then(|| {
        format!(
            "{} is readable by others (mode {mode:03o}); run `chmod 600` on it",
            path.display()
        )
    })
}

#[cfg(not(unix))]
fn world_readable(_path: &Path) -> Option<String> {
    None
}

/// Validate a public URL (the issuer) and return its host. Used by `setup` too.
pub fn check_public_url(raw: &str) -> Result<String, String> {
    let url = Url::parse(raw).map_err(|e| format!("not a URL ({e})"))?;
    if url.scheme() != "https" {
        return Err(format!("must be https (got {:?})", url.scheme()));
    }
    let host = match url.host() {
        Some(Host::Domain(d)) => d.to_string(),
        _ => return Err("must name a DNS host, not an IP address".to_string()),
    };
    if url.port().is_some() || raw.trim_start_matches("https://").contains(':') {
        return Err("must not carry a port".to_string());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("must carry no credentials".to_string());
    }
    if url.query().is_some() || url.fragment().is_some() || url.path() != "/" || raw.ends_with('/')
    {
        return Err(
            "must be the bare origin, such as https://signin.example.org: the issuer is this \
             string exactly"
                .to_string(),
        );
    }
    if raw != format!("https://{host}") {
        return Err(format!("must be written as https://{host}"));
    }
    Ok(host)
}

fn check_cidr(raw: &str) -> Result<(), String> {
    let (addr, prefix) = raw
        .split_once('/')
        .ok_or_else(|| "must be an address and a prefix length, such as 10.0.0.0/8".to_string())?;
    let ip: IpAddr = addr.parse().map_err(|_| "not an IP address".to_string())?;
    let max = if ip.is_ipv4() { 32 } else { 128 };
    match prefix.parse::<u8>() {
        Ok(p) if p <= max => Ok(()),
        _ => Err(format!("the prefix length must be 0 to {max}")),
    }
}

/// Validate a client's redirect URIs; return the set of hosts they name.
fn check_redirects(c: &ClientConfig, who: &str, errors: &mut Vec<String>) -> BTreeSet<String> {
    let mut hosts = BTreeSet::new();
    if c.redirect_uris.is_empty() {
        errors.push(format!("{who}: redirect_uris must not be empty"));
    }
    for raw in &c.redirect_uris {
        if raw.contains('*') {
            errors.push(format!(
                "{who}: redirect URI {raw:?} must not be a wildcard"
            ));
            continue;
        }
        match Url::parse(raw) {
            Err(_) => errors.push(format!(
                "{who}: redirect URI {raw:?} is not an absolute URL"
            )),
            Ok(u) if u.scheme() != "https" => errors.push(format!(
                "{who}: redirect URI {raw:?} must be https (RFC 9700 section 2.6 forbids http \
                 outside native loopback, which the core does not serve)"
            )),
            Ok(u) if u.fragment().is_some() => errors.push(format!(
                "{who}: redirect URI {raw:?} must carry no fragment"
            )),
            Ok(u) if !u.username().is_empty() || u.password().is_some() => errors.push(format!(
                "{who}: redirect URI {raw:?} must carry no credentials"
            )),
            Ok(u) => match u.host_str() {
                Some(h) => {
                    hosts.insert(h.to_string());
                }
                None => errors.push(format!("{who}: redirect URI {raw:?} has no host")),
            },
        }
    }
    hosts
}

/// A client's display name: shown to people, so bounded and free of control
/// characters (the page escapes it too).
fn check_app_name(c: &ClientConfig, who: &str, errors: &mut Vec<String>) {
    let Some(name) = &c.app_name else {
        return;
    };
    let chars = name.chars().count();
    if name.trim().is_empty()
        || chars > MAX_APP_NAME_CHARS
        || name.chars().any(char::is_control)
        || name.trim() != name
    {
        errors.push(format!(
            "{who}: app_name must be 1 to {MAX_APP_NAME_CHARS} characters, with no control \
             characters and no space at either end"
        ));
    }
}

/// A client's back-channel logout settings.
fn check_logout(c: &ClientConfig, who: &str, errors: &mut Vec<String>) {
    let Some(raw) = &c.backchannel_logout_uri else {
        if c.backchannel_logout_session_secs.is_some() {
            errors.push(format!(
                "{who}: backchannel_logout_session_secs needs backchannel_logout_uri"
            ));
        }
        return;
    };
    match Url::parse(raw) {
        Err(_) => errors.push(format!(
            "{who}: backchannel_logout_uri {raw:?} is not an absolute URL"
        )),
        Ok(u) if u.fragment().is_some() => errors.push(format!(
            "{who}: backchannel_logout_uri {raw:?} must carry no fragment"
        )),
        // `https`, no credentials, and a host that is not private, loopback or
        // a local name (unless the process opted in, as for every outbound call).
        Ok(_) => {
            if let Err(e) = vta_sdk::http::guard_foreign_url(
                raw,
                vta_sdk::http::EndpointPolicy::process_default(),
            ) {
                errors.push(format!("{who}: backchannel_logout_uri {raw:?}: {e}"));
            }
        }
    }
    match c.backchannel_logout_session_secs {
        Some(s) if (1..=MAX_LOGOUT_SESSION_SECS).contains(&s) => {}
        Some(s) => errors.push(format!(
            "{who}: backchannel_logout_session_secs must be 1 to {MAX_LOGOUT_SESSION_SECS} (got {s})"
        )),
        None => errors.push(format!(
            "{who}: backchannel_logout_uri needs backchannel_logout_session_secs, the longest \
             session the app keeps"
        )),
    }
}

fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_domain(s: &str) -> bool {
    !s.is_empty()
        && s.contains('.')
        && s.split('.').all(|l| {
            !l.is_empty()
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                && !l.starts_with('-')
                && !l.ends_with('-')
        })
}

#[cfg(test)]
mod tests;
