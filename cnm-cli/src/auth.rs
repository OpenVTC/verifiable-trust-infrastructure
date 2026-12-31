use vta_cli_common::render::shown;
use vta_sdk::credentials::CredentialBundle;
use vta_sdk::session::{SessionStore, TokenStatus};

pub use vta_sdk::session::SessionInfo;

const SERVICE_NAME: &str = "cnm-cli";
/// Legacy keyring key (pre multi-community).
const LEGACY_KEYRING_KEY: &str = "session";

pub(crate) fn store() -> SessionStore {
    SessionStore::new(
        SERVICE_NAME,
        crate::config::config_dir().expect("could not determine config directory"),
    )
}

/// Returns true if the legacy single-session keyring entry exists.
pub fn has_legacy_session() -> bool {
    store().has_session(LEGACY_KEYRING_KEY)
}

/// Store a credential bundle and authenticate.
pub async fn login(
    credential: &CredentialBundle,
    base_url: &str,
    keyring_key: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    // Names the file the SDK's file backend actually writes (`config_dir()`
    // differs per OS, so a hard-coded `~/.config/...` was wrong on macOS).
    #[cfg(all(feature = "config-session", not(feature = "keyring")))]
    eprintln!(
        "Warning: this build stores sessions, including the admin private key, as plaintext \
         JSON on disk ({}, mode 0600 in a 0700 directory).\n         \
         Anyone who can read your account's files can read the key. Do not use \
         config-session in production; build with the default `keyring` feature.",
        crate::config::sessions_path()?.display()
    );

    let result = store().login(credential, base_url, keyring_key).await?;

    println!("Credential imported:");
    println!("  Client DID: {}", shown(&result.client_did));
    println!(
        "  VTA DID:    {}",
        shown(result.vta_did.as_deref().unwrap_or("(unset)"))
    );
    println!("\nAuthentication successful.");
    Ok(())
}

/// Store a session directly (without performing authentication).
///
/// The VTA's REST URL is not persisted — the SDK resolves it from the
/// VTA DID document at runtime on every command. `--url` overrides at
/// the CLI layer remain ephemeral.
pub fn store_session_direct(
    keyring_key: &str,
    did: &str,
    private_key: &str,
    vta_did: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    store().store_direct(keyring_key, did, private_key, vta_did)
}

/// Clear stored credentials and cached tokens.
pub fn logout(keyring_key: &str) {
    store().logout(keyring_key);
    println!("Logged out. Credentials and tokens removed.");
}

/// Load the stored session for diagnostics (DID resolution, etc.).
pub fn loaded_session(keyring_key: &str) -> Option<SessionInfo> {
    store().loaded_session(keyring_key)
}

/// Show current authentication status.
///
/// The VTA's REST URL isn't shown here — it's derived from the VTA DID
/// at runtime, not stored. Use `cnm health` or `cnm community status` to
/// see the resolved URL.
pub fn status(keyring_key: &str) {
    match store().session_status(keyring_key) {
        Some(status) => {
            println!("Client DID: {}", shown(&status.client_did));
            println!(
                "VTA DID:    {}",
                shown(status.vta_did.as_deref().unwrap_or("(pending setup)"))
            );
            match status.token_status {
                TokenStatus::Valid { expires_in_secs } => {
                    println!("Token:      valid (expires in {expires_in_secs}s)");
                }
                TokenStatus::Expired => {
                    println!("Token:      expired");
                }
                TokenStatus::None => {
                    println!("Token:      none (will authenticate on next request)");
                }
            }
        }
        None => {
            println!("Not authenticated.");
            println!(
                "\nTo authenticate, import a sealed credential bundle from your VTA administrator:"
            );
            println!("  cnm auth login --credential-bundle <bundle.armored>");
            println!("    [--expect-digest <sha256-hex>]   # recommended; OOB-supplied digest");
        }
    }
}

// There is deliberately no "give me a token for this base URL" here. The stored
// session is bound to the community VTA: `SessionStore::ensure_authenticated`
// signs for the VTA's DID as the audience, whatever URL it is handed. A wrapper
// taking a bare URL is how `cnm vetting`, `cnm audit` and `cnm backup` came to
// authenticate to a VTC with the VTA's DID, which the VTC cannot accept. The
// VTC is reached through `crate::vtc`, which names the VTC's DID explicitly.

/// An authenticated client for the session's **VTA** that can also *sign* what
/// it sends.
///
/// A bearer token alone authenticates the connection and nothing else. SPEC
/// §7.2 item 7a makes a per-document proof mandatory for most tasks, so a
/// client built from the token alone has every call refused. This carries the
/// session's DID and key across too.
pub async fn authenticated_client(
    base_url: &str,
    keyring_key: &str,
) -> Result<vta_sdk::client::VtaClient, Box<dyn std::error::Error>> {
    store().rest_client(base_url, keyring_key).await
}

/// Connect to the VTA using the preferred transport (DIDComm or REST).
///
/// If `url_override` is provided, always uses REST.
/// Otherwise resolves the VTA DID and prefers DIDComm when available.
///
/// `transport` overrides that: [`TransportChoice::Rest`] forces REST even when
/// the VTA advertises DIDComm (the recovery path for an unreachable mediator).
pub async fn connect(
    url_override: Option<&str>,
    transport: vta_sdk::session::TransportChoice,
    keyring_key: &str,
) -> Result<vta_sdk::client::VtaClient, Box<dyn std::error::Error>> {
    store()
        .connect_with_transport(keyring_key, url_override, None, transport)
        .await
}
