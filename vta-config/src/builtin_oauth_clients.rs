//! The OAuth clients **OpenVTC publishes** for calendar connectors (VTI-CAL-100 – 118), shipped
//! in the VTA the way a desktop mail or calendar application ships its publisher's client — so a
//! principal only signs in, and no operator has to register an application with Google or
//! Microsoft first.
//!
//! An operator's own clients (`[calendar.connectors.<provider>]`) always come first and override
//! these; `[calendar.connectors] builtin_clients = false` turns these off altogether.
//!
//! **Empty until the clients are registered.** Filling them in is the reviewed change described
//! in `docs/04-reference/openvtc-oauth-clients.md`: paste each client id (and, for Google's
//! Desktop client, the installed-application secret Google issues with it) into the entries
//! below. Nothing else changes.
//!
//! A client id is public by design, and the "secret" Google issues to a Desktop (installed
//! application) client is not confidential: it ships inside every copy of the application, and
//! the protection is PKCE and the redirect, not the secret (RFC 8252 §8.5; Google's OAuth 2.0 for
//! installed applications). It is still redacted from logs and stripped from the configuration
//! attestation view, like every client secret.
//!
//! **Google's Web client is different.** The browser extension's `chromiumapp.org` redirect needs
//! a Google *Web application* client, and Google's token endpoint requires that client's secret,
//! which Google treats as confidential. Publishing it in this open-source table would expose it.
//! So the table carries a built-in Google Web client only if the maintainers decide to accept
//! that (`docs/04-reference/openvtc-oauth-clients.md`); otherwise the extension signs in to
//! Google through an operator's own Web client, while `pnm` uses the built-in Desktop client.
//! Microsoft has no such problem: its app is a public client for both redirects.

/// A client OpenVTC registered with a calendar provider.
#[derive(Clone, Copy)]
#[non_exhaustive]
pub struct BuiltinClient {
    /// The client id the provider issued.
    pub client_id: &'static str,
    /// Google's installed-application secret for a Desktop client — not confidential (above).
    pub client_secret: Option<&'static str>,
    /// The redirect addresses registered for this client. A loopback address admits any port
    /// (RFC 8252 §7.3).
    pub redirect_uris: &'static [&'static str],
    /// Microsoft only: the tenant. `common` admits work, school and personal accounts.
    pub tenant: Option<&'static str>,
    /// Microsoft only: the app registration allows public client flows, so the client may
    /// sign in with a device code (VTI-CAL-119, 120).
    pub device_code: bool,
}

impl BuiltinClient {
    /// A client with this id and these redirects, no secret and no tenant.
    #[must_use]
    pub const fn new(client_id: &'static str, redirect_uris: &'static [&'static str]) -> Self {
        Self {
            client_id,
            client_secret: None,
            redirect_uris,
            tenant: None,
            device_code: false,
        }
    }

    /// The same client with Google's installed-application secret.
    #[must_use]
    pub const fn with_secret(mut self, secret: &'static str) -> Self {
        self.client_secret = Some(secret);
        self
    }

    /// The same client, allowed to sign in with a device code — Microsoft, after **Allow
    /// public client flows** is enabled on the app registration.
    #[must_use]
    pub const fn with_device_code(mut self) -> Self {
        self.device_code = true;
        self
    }

    /// The same client with a Microsoft tenant.
    #[must_use]
    pub const fn with_tenant(mut self, tenant: &'static str) -> Self {
        self.tenant = Some(tenant);
        self
    }
}

/// Written by hand so even the non-confidential installed-application secret stays out of logs.
impl std::fmt::Debug for BuiltinClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuiltinClient")
            .field("client_id", &self.client_id)
            .field("client_secret", &self.client_secret.map(|_| "<redacted>"))
            .field("redirect_uris", &self.redirect_uris)
            .field("tenant", &self.tenant)
            .field("device_code", &self.device_code)
            .finish()
    }
}

/// The built-in clients, per provider.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct BuiltinClients {
    /// Google Calendar: a Desktop client (loopback, for `pnm`) and a Web client (the browser
    /// extension's redirect).
    pub google: &'static [BuiltinClient],
    /// Microsoft Graph: one multi-tenant app with both redirects.
    pub microsoft: &'static [BuiltinClient],
}

impl BuiltinClients {
    /// No built-in clients — a VTA built with these offers Google and Microsoft only through the
    /// operator's own clients.
    pub const NONE: Self = Self {
        google: &[],
        microsoft: &[],
    };

    /// A table with these clients (tests, and [`OPENVTC`]).
    #[must_use]
    pub const fn new(
        google: &'static [BuiltinClient],
        microsoft: &'static [BuiltinClient],
    ) -> Self {
        Self { google, microsoft }
    }
}

impl Default for BuiltinClients {
    fn default() -> Self {
        OPENVTC
    }
}

/// The loopback redirect `pnm` uses (any port, RFC 8252 §7.3).
pub const LOOPBACK_REDIRECT: &str = "http://127.0.0.1/callback";

/// The browser extension's redirect: `chrome.identity.getRedirectURL("connectors")` for the
/// extension key committed in `vta-browser-plugin` (check it against the Web Store item id).
pub const EXTENSION_REDIRECT: &str =
    "https://dbjgfkjlgfamanmbiihldgncpjeknphl.chromiumapp.org/connectors";

/// **The clients OpenVTC publishes.** Empty until registered; to fill in, replace each `&[]`
/// with the entries shown in the comment (docs/04-reference/openvtc-oauth-clients.md):
///
/// ```text
/// google: &[
///     BuiltinClient::new("<desktop-client-id>.apps.googleusercontent.com", &[LOOPBACK_REDIRECT])
///         .with_secret("<installed-application secret>"),
///     // Only if the maintainers accept publishing a Web client's secret (see the module docs):
///     // BuiltinClient::new("<web-client-id>.apps.googleusercontent.com", &[EXTENSION_REDIRECT])
///     //     .with_secret("<web client secret>"),
/// ],
/// microsoft: &[
///     BuiltinClient::new("<application-id>", &[LOOPBACK_REDIRECT, EXTENSION_REDIRECT])
///         .with_tenant("common")
///         .with_device_code(), // after enabling "Allow public client flows" in Entra
/// ],
/// ```
pub const OPENVTC: BuiltinClients = BuiltinClients {
    google: &[],
    microsoft: &[],
};
