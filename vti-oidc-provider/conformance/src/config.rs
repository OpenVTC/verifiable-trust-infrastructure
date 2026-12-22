//! The harness configuration (`harness.toml`): where to listen, the issuer, the
//! static clients the suite's plan registers.

use serde::Deserialize;
use vti_oidc_provider::config::ClientConfig;
use vti_oidc_provider::op::rows::digest_hex;

/// `harness.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessConfig {
    /// Address to listen on (plain HTTP; a TLS terminator sits in front, as
    /// the issuer is `https`).
    #[serde(default = "default_listen")]
    pub listen: String,
    /// The issuer: `https://<lowercase host>`, no port, no path.
    pub issuer: String,
    /// The host of the trigger link the sign-in page's QR carries. The harness
    /// never shows a QR to anyone; any host will do.
    #[serde(default = "default_link_host")]
    pub link_host: String,
    /// The name the sign-in page shows.
    #[serde(default = "default_name")]
    pub service_name: String,
    /// The suite's static clients.
    pub clients: Vec<HarnessClient>,
    /// DIDs to admit besides the generated ones. Exists so a test can show the
    /// harness refuses to start for a DID it did not generate; the binary's
    /// own file never needs it and the start-up check rejects any entry.
    #[serde(default)]
    pub extra_allow_dids: Vec<String>,
    /// Back-channel logout run (plan step 5): the harness-only stand-in for an
    /// `end_session_endpoint`. Absent, the harness adds no route and the
    /// provider's discovery document is served unchanged.
    #[serde(default)]
    pub logout_trigger: Option<LogoutTrigger>,
    /// PEM files the sweeper trusts, besides the system roots, when it posts a
    /// logout token (the suite's self-signed certificate). Naming any also
    /// permits private-network endpoints for this process, as the suite is
    /// reached over the docker network.
    #[serde(default)]
    pub logout_trust_roots: Vec<std::path::PathBuf>,
}

/// The harness-only logout trigger (never a provider route): a GET on
/// `/harness/end-session` removes the generated DID from the allow file, waits
/// for the provider's sweeper to deliver the logout tokens, then redirects.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogoutTrigger {
    /// The `post_logout_redirect_uri` values the trigger will redirect to.
    pub post_logout_redirect_uris: Vec<String>,
    /// How long the trigger waits for delivery before answering `504`.
    #[serde(default = "default_wait")]
    pub wait_secs: u64,
}

fn default_wait() -> u64 {
    90
}

fn default_listen() -> String {
    "0.0.0.0:8080".into()
}
fn default_link_host() -> String {
    "link.invalid".into()
}
fn default_name() -> String {
    "Conformance harness".into()
}

/// A static client, with the secret in clear (the harness hashes it, as
/// `clients new-secret` would; the secret is a test value in a test file).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessClient {
    pub client_id: String,
    #[serde(default)]
    pub client_secret: Option<String>,
    #[serde(default = "default_method")]
    pub token_endpoint_auth_method: String,
    pub redirect_uris: Vec<String>,
    /// The suite's Basic plan sends no PKCE, so its clients set `false`.
    #[serde(default = "default_true")]
    pub require_pkce: bool,
    #[serde(default = "default_alg")]
    pub id_token_signed_response_alg: String,
    #[serde(default)]
    pub refresh_tokens: bool,
    /// Back-channel logout (plan step 5): where the sweeper posts the token.
    #[serde(default)]
    pub backchannel_logout_uri: Option<String>,
    /// The longest session the app keeps, in seconds.
    #[serde(default)]
    pub backchannel_logout_session_secs: Option<u64>,
}

// `Debug` is written by hand: the secret is a test value, but a derived `Debug`
// would still print it into any log line or failure message that formats the
// client.
impl std::fmt::Debug for HarnessClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HarnessClient")
            .field("client_id", &self.client_id)
            .field(
                "client_secret",
                &self.client_secret.as_ref().map(|_| "<redacted>"),
            )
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
            .field("refresh_tokens", &self.refresh_tokens)
            .field("backchannel_logout_uri", &self.backchannel_logout_uri)
            .field(
                "backchannel_logout_session_secs",
                &self.backchannel_logout_session_secs,
            )
            .finish()
    }
}

fn default_method() -> String {
    "client_secret_basic".into()
}
fn default_true() -> bool {
    true
}
fn default_alg() -> String {
    "ES256".into()
}

impl HarnessClient {
    /// The production client row.
    pub fn to_client(&self) -> ClientConfig {
        ClientConfig {
            client_id: self.client_id.clone(),
            client_secret_sha256: self.client_secret.as_deref().map(digest_hex),
            token_endpoint_auth_method: self.token_endpoint_auth_method.clone(),
            redirect_uris: self.redirect_uris.clone(),
            require_pkce: self.require_pkce,
            sector_identifier: None,
            id_token_signed_response_alg: self.id_token_signed_response_alg.clone(),
            refresh_tokens: self.refresh_tokens,
            groups: false,
            email: "none".into(),
            synthetic_email_domain: None,
            backchannel_logout_uri: self.backchannel_logout_uri.clone(),
            backchannel_logout_session_required: true,
            backchannel_logout_session_secs: self.backchannel_logout_session_secs,
            app_name: None,
        }
    }
}

impl HarnessConfig {
    /// Parse `harness.toml`.
    pub fn parse(raw: &str) -> anyhow::Result<Self> {
        Ok(toml::from_str(raw)?)
    }

    /// The issuer's host.
    pub fn host(&self) -> anyhow::Result<String> {
        let url = url::Url::parse(&self.issuer)?;
        anyhow::ensure!(
            url.scheme() == "https" && url.port().is_none() && url.path() == "/",
            "the issuer must be https://<host>, no port, no path"
        );
        Ok(url
            .host_str()
            .ok_or_else(|| anyhow::anyhow!("the issuer has no host"))?
            .to_string())
    }
}
