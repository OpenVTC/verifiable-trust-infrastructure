//! Non-interactive setup (`vta setup --from <file>`).
//!
//! [`WizardInputs`] is the canonical TOML schema. Field-level doc
//! comments are the source of truth for the schema — there is no
//! separate spec doc, by design. [`run_setup_from_file`] reads a TOML
//! file into `WizardInputs` and hands off to [`apply_inputs`], which
//! mirrors [`super::interactive::run_setup_wizard`] step-for-step but
//! with no prompts and no display of generated key material.
//!
//! Design choices (stable; change with care):
//! - Mnemonic input is intentionally absent. Setup always generates
//!   fresh. Operators who need a known seed should run
//!   `vta keys rotate-seed --mnemonic <phrase>` post-setup.
//! - VTA DID and mediator DID creation only support "simple mode"
//!   (operations layer with VTA-managed keys). The interactive
//!   wizard's advanced options (template-from-file, pre-signed log
//!   import, user-specified key IDs) are out of scope here —
//!   operators who need those should use interactive setup.
//! - `admin_did`, when set, runs the same logic as `vta
//!   bootstrap-admin` at the end of apply: writes a super-admin ACL
//!   row and seals the VTA atomically with the rest of setup.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as BASE64;
use chrono::Utc;
use didwebvh_rs::url::WebVHURL;
use rand::Rng;
use serde::{Deserialize, Serialize};
use serde_json::json;
use url::Url;

use vta_sdk::protocol::matching::Protocol;

use crate::config::{
    AppConfig, AuditConfig, AuthConfig, LogConfig, MessagingConfig, SecretBackend, SecretsConfig,
    ServerConfig, ServicesConfig, StoreConfig,
};
use crate::contexts::store_context;
use crate::keys::seed_store::{SeedStore, create_seed_store};
use crate::keys::seeds::{SeedRecord, get_seed_record, save_seed_record, set_active_seed_id};
use crate::operations;
use crate::operations::did_webvh::CreateDidWebvhParams;
use crate::store::{KeyspaceHandle, Store};

use super::{SetupUi, SilentUi, create_seed_context, generate_mnemonic_silent};

/// A progress line through the setup's [`SetupUi`], so an application running
/// setup under its own interface gets it instead of stderr.
macro_rules! say {
    ($ui:expr) => {
        $ui.progress("")
    };
    ($ui:expr, $($arg:tt)+) => {
        $ui.progress(&format!($($arg)+))
    };
}

/// TOML schema for `vta setup --from <file>`.
///
/// `Serialize` is derived (alongside `Deserialize`) so the interactive wizard's
/// golden test can assert that prompt-gathered inputs and the equivalent TOML
/// deserialize to structurally-identical `WizardInputs` (compared via
/// `serde_json::to_value`). Production never serializes this type.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WizardInputs {
    /// Output path for the generated `config.toml`. The setup wizard refuses
    /// to overwrite an existing file unless `overwrite_config` is set.
    pub config_path: PathBuf,

    /// Permit overwriting an existing `config_path`.
    ///
    /// The file is not touched until the engine writes the finished config at
    /// the very end, so a setup run that fails — or that the operator
    /// cancels — leaves the existing config intact.
    #[serde(default)]
    pub overwrite_config: bool,

    /// Optional human-readable name for this VTA. Surfaced in `vta config
    /// show` and `pnm setup`.
    #[serde(default)]
    pub vta_name: Option<String>,

    /// Public URL the VTA will advertise (e.g. `https://trust.example.com`).
    /// Used as the `VTARest` service endpoint when minting the VTA's DID.
    /// Optional — omit if this VTA is DIDComm-only or behind a private
    /// network.
    #[serde(default)]
    pub public_url: Option<String>,

    /// Serve REST to this machine only, and advertise no REST endpoint: for a
    /// VTA an application runs in its own process (`embedded::EmbeddedVta`),
    /// whose REST listener is a loopback port picked at each start. With it,
    /// `services.rest` needs no `public_url`; peers reach the VTA over its
    /// mediator (DIDComm / TSP). Default false.
    #[serde(default)]
    pub rest_local_only: bool,

    /// Where the on-disk fjall store lives.
    pub data_dir: PathBuf,

    /// What to do if `data_dir` already exists. Defaults to `error` (fail
    /// fast); set to `delete` for CI re-run patterns.
    #[serde(default)]
    pub data_dir_exists: ExistingDataDirPolicy,

    /// Which services to enable. Defaults to REST, DIDComm and — where this
    /// build can serve it — TSP, whether the block is omitted or only some of
    /// its keys are given (see [`SetupServices`]).
    #[serde(
        default = "default_services",
        deserialize_with = "deserialize_setup_services"
    )]
    pub services: ServicesConfig,

    /// How the DIDs this VTA creates are presented (`[dids]`), its own included:
    /// `default_did_method = "scid"` presents the VTA DID minted here as its
    /// `did:scid:vh:1` DID (VTI-VTA-034). Defaults to `did:webvh`, with the
    /// did:scid alias listed (VTI-VTA-035).
    #[serde(default)]
    pub dids: crate::config::DidsConfig,

    /// HTTP server bind. Defaults to `0.0.0.0:8100`.
    #[serde(default)]
    pub server: ServerConfig,

    /// Logging. Defaults to text format at info level.
    #[serde(default)]
    pub log: LogConfig,

    /// Seed-store backend. Required — there is no implicit default because
    /// the choice is security-sensitive (each backend has different threat
    /// model and durability guarantees).
    pub secrets: SecretsBackendInput,

    /// DIDComm mediator configuration. Defaults to `skip`. Only meaningful
    /// when `services.didcomm = true`.
    #[serde(default)]
    pub messaging: MessagingInput,

    /// VTA DID configuration. Defaults to `skip`. A VTA without a DID can
    /// still serve REST traffic but cannot participate in DIDComm or sign
    /// VCs.
    #[serde(default)]
    pub vta_did: VtaDidInput,

    /// If set, after base setup completes the wizard runs the equivalent of
    /// `vta bootstrap-admin --did <X>` — writes a super-admin ACL row and
    /// seals the VTA atomically. Failure here aborts setup before declaring
    /// success.
    #[serde(default)]
    pub admin_did: Option<String>,

    /// Optional label attached to the seeded admin's ACL row.
    #[serde(default)]
    pub admin_label: Option<String>,

    /// WebSocket URL of a remote DID resolver (e.g.
    /// `ws://resolver.example.com/did/v1/ws`). When set, the VTA uses
    /// the remote resolver instead of resolving DIDs locally. Required
    /// for TEE network mode where DID resolution is bridged to a parent-
    /// side `affinidi-did-resolver-cache-server` over vsock; useful for
    /// any deployment that wants to share a resolver-cache across VTAs.
    #[serde(default)]
    pub resolver_url: Option<String>,

    /// Audit-log retention. Defaults to 28 days; compliance-driven
    /// deployments often want 90 or 365.
    #[serde(default)]
    pub audit: AuditConfig,

    /// Enterprise staff provisioning. For each entry the wizard creates a
    /// context, applies its initial `ContextPolicy`, and seeds a
    /// context-scoped ACL row — the VTA *user*, bounded by the policy. The
    /// *owner* is the super-admin `admin_did` above. Empty by default (a
    /// personal VTA where owner and user are the same DID).
    #[serde(default)]
    pub staff: Vec<StaffProvision>,

    /// Hardened-mode configuration. When `enabled = true`:
    /// - The setup wizard skips generating `jwt_signing_key` and does **not**
    ///   write it to `config.toml`.
    /// - A `[hardened]` section is written to `config.toml` with
    ///   `enabled = true` and `storage_key_salt`.
    /// - At every daemon boot, the JWT signing key is derived/sealed from the
    ///   master seed (never stored on disk).
    /// - All fjall keyspaces are encrypted with a key derived from the seed.
    ///
    /// Requires the `[secrets]` backend to be a real secret store (OS keyring,
    /// AWS SM, GCP SM, …) — the plaintext file fallback defeats the protection.
    #[serde(default)]
    pub hardened: crate::config::HardenedConfig,
}

/// One enterprise staff member to provision at setup: a context, its initial
/// policy, and a context-scoped ACL entry scoped to it (separation of duty —
/// the owner sets the guardrail, the staff member works within it).
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StaffProvision {
    /// The staff member's DID (the VTA *user*) — gets a context-scoped ACL row.
    pub did: String,
    /// Context to create and scope the staff member to (a kebab-case slug,
    /// e.g. `staff` or `sales`).
    pub context: String,
    /// Human label for the context and the ACL row.
    #[serde(default)]
    pub label: Option<String>,
    /// Role for the staff entry (admin / initiator / application / reader /
    /// monitor). Defaults to `application` — use keys, present, and vault
    /// within the context, but never manage it.
    #[serde(default)]
    pub role: Option<String>,
    /// Initial `ContextPolicy` guardrail for the context (trusted verifiers,
    /// presentable types, signable keys, export, quotas). Omit for an
    /// unrestricted context the owner tightens later.
    #[serde(default)]
    pub context_policy: Option<vta_sdk::context_policy::ContextPolicy>,
}

fn default_services() -> ServicesConfig {
    ServicesConfig {
        rest: true,
        didcomm: true,
        // WebAuthn defaults off — operators flip this on via
        // `services webauthn enable`, and the existing `services.rest`
        // continues to be the discoverable HTTP surface until they do.
        webauthn: false,
        tsp: default_setup_tsp(),
    }
}

/// TSP is on by default in a new VTA wherever the build can serve it, riding
/// the same mediator as DIDComm. A build without the `tsp` feature defaults it
/// off, rather than into the refusal `validate_inputs` gives a `tsp = true`
/// that build cannot honour.
fn default_setup_tsp() -> bool {
    cfg!(feature = "tsp")
}

/// `[services]` as a setup file states it.
///
/// The runtime [`ServicesConfig`] defaults `tsp` to `false`, and has to: a VTA
/// started from a hand-written config that never mentions TSP must not begin
/// claiming it, and on a build without the feature it would refuse to start.
/// A setup file is different — it mints a new VTA, where TSP is on by default —
/// so a block that names `rest` and `didcomm` but not `tsp` gets TSP too, not
/// the runtime's `false`.
#[derive(Deserialize)]
struct SetupServices {
    #[serde(default = "setup_true")]
    rest: bool,
    #[serde(default = "setup_true")]
    didcomm: bool,
    #[serde(default)]
    webauthn: bool,
    #[serde(default = "default_setup_tsp")]
    tsp: bool,
}

fn setup_true() -> bool {
    true
}

fn deserialize_setup_services<'de, D>(d: D) -> Result<ServicesConfig, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let s = SetupServices::deserialize(d)?;
    Ok(ServicesConfig {
        rest: s.rest,
        didcomm: s.didcomm,
        webauthn: s.webauthn,
        tsp: s.tsp,
    })
}

/// What to do when `data_dir` already holds a store.
///
/// Only consulted when [`vti_common::store::local_store_exists`] reports a
/// store — an existing-but-storeless directory (a mounted volume, a PVC, an
/// operator's `mkdir`) is initialized into without asking, because it carries
/// nothing to lose.
#[derive(Debug, Deserialize, Serialize, Default, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExistingDataDirPolicy {
    /// Refuse to proceed if `data_dir` already holds a store.
    #[default]
    Error,
    /// Delete the *contents* of `data_dir` before initializing the store.
    ///
    /// The directory itself is kept: `data_dir` is routinely a mount point
    /// (Docker volume, K8s PVC), and `rmdir` on a mount point fails with
    /// `EBUSY` no matter how empty it is.
    Delete,
    /// Initialize into `data_dir` as-is, keeping whatever is already there.
    ///
    /// Setup still refuses to run over a store that already holds an
    /// initialized VTA — that would mint a fresh master seed on top of the
    /// existing one and orphan every key derived from it.
    Reuse,
}

/// Delete everything *inside* `dir`, leaving `dir` itself in place.
///
/// `remove_dir_all` is wrong here: it removes the directory too, and
/// `data_dir` is commonly a mount point, where the final `rmdir` fails with
/// `EBUSY` (Linux) or a sharing violation (Windows) — after the contents are
/// already gone. Clearing entry-by-entry is destructive in exactly the same
/// way but succeeds on a mounted target.
fn clear_dir_contents(dir: &Path) -> std::io::Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let entry = entry?;
        // `DirEntry::file_type` does not follow symlinks, so a symlinked
        // directory is unlinked (remove_file) rather than recursed into.
        if entry.file_type()?.is_dir() {
            std::fs::remove_dir_all(entry.path())?;
        } else {
            std::fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

/// Per-backend seed-store config. The `backend` discriminator selects the
/// variant; required fields per variant are validated at deserialization
/// time via `serde(deny_unknown_fields)`.
///
/// `large_enum_variant` is suppressed deliberately: the `Vault` arm
/// carries ~14 KV-v2 + auth-method fields, which dominates the
/// stack size of an `Option<SecretsBackendInput>`. The enum is
/// parsed exactly once at setup time from a TOML file and never
/// stored on a hot path, so the per-variant size footprint isn't
/// load-bearing — boxing just to mollify the lint would add
/// indirection for no operational benefit.
#[allow(clippy::large_enum_variant)]
#[derive(Deserialize, Serialize)]
#[serde(tag = "backend", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretsBackendInput {
    /// OS keyring (libsecret / Keychain / Credential Vault). The
    /// `service` field defaults to `"vta"` but should be unique per VTA
    /// instance running on the same host.
    Keyring {
        #[serde(default = "default_keyring_service")]
        service: String,
    },
    /// Hex-encoded seed embedded in `config.toml`. **Not recommended** —
    /// the config file becomes a secret. Compiled in only when the
    /// `config-seed` feature is enabled.
    ConfigSeed,
    /// AWS Secrets Manager. `region` defaults to the SDK's default
    /// resolution chain.
    Aws {
        #[serde(default)]
        region: Option<String>,
        secret_name: String,
    },
    /// GCP Secret Manager.
    Gcp {
        project: String,
        secret_name: String,
    },
    /// Azure Key Vault.
    Azure {
        vault_url: String,
        secret_name: String,
    },
    /// HashiCorp Vault (KV v2). Authenticates via Kubernetes (default),
    /// AppRole, or a static token. The seed is stored at
    /// `<kv_mount>/<secret_path>` in the configured field (default
    /// `seed`). See `docs/02-vta/secret-backends.md` for the
    /// auth-method matrix.
    Vault {
        /// Vault server URL (e.g. `https://vault.example.com:8200`).
        addr: String,
        /// KV v2 secret path under the mount, e.g. `vta/master-seed`.
        secret_path: String,
        /// KV v2 mount path. Defaults to `secret`.
        #[serde(default = "default_vault_kv_mount")]
        kv_mount: String,
        /// Field name within the KV v2 secret holding the hex-encoded
        /// seed. Defaults to `seed`.
        #[serde(default = "default_vault_secret_key")]
        secret_key: String,
        /// Vault Enterprise namespace, if any.
        #[serde(default)]
        namespace: Option<String>,
        /// Auth method: `kubernetes` (default), `token`, or `approle`.
        #[serde(default = "default_vault_auth_method")]
        auth_method: String,
        /// Kubernetes auth role name (when `auth_method = "kubernetes"`).
        #[serde(default)]
        k8s_role: Option<String>,
        /// Kubernetes auth mount path. Defaults to `kubernetes`.
        #[serde(default = "default_vault_k8s_mount")]
        k8s_mount: String,
        /// File holding the ServiceAccount JWT presented to Vault.
        /// Defaults to the kubelet-mounted projected volume path.
        #[serde(default = "default_vault_k8s_jwt_path")]
        k8s_jwt_path: String,
        /// Static token (when `auth_method = "token"`). Prefer the
        /// `VAULT_TOKEN` env var over hard-coding here.
        #[serde(default)]
        token: Option<String>,
        /// AppRole role_id (when `auth_method = "approle"`).
        #[serde(default)]
        approle_role_id: Option<String>,
        /// AppRole secret_id (when `auth_method = "approle"`).
        #[serde(default)]
        approle_secret_id: Option<String>,
        /// AppRole mount path. Defaults to `approle`.
        #[serde(default = "default_vault_approle_mount")]
        approle_mount: String,
        /// Skip TLS certificate verification — dev/test only.
        #[serde(default)]
        skip_verify: bool,
    },
    /// Kubernetes `Secret`. The seed is stored hex-encoded under
    /// `secret_key` (default `seed`) in a namespaced `Secret`.
    /// Credentials come from the in-cluster ServiceAccount or a local
    /// kubeconfig. Compiled in only when the `k8s-secrets` feature is
    /// enabled.
    Kubernetes {
        /// Name of the `Secret` resource.
        secret_name: String,
        /// Namespace the `Secret` lives in. When omitted, the
        /// in-cluster ServiceAccount namespace (or kubeconfig context
        /// namespace) is used, falling back to `default`.
        #[serde(default)]
        namespace: Option<String>,
        /// Key within the `Secret`'s `data` map. Defaults to `seed`.
        #[serde(default = "default_k8s_secret_key")]
        secret_key: String,
    },
    /// Plaintext file under `data_dir`. **Not recommended** — for dev only.
    Plaintext,
    /// AEAD-encrypted file (`<data_dir>/seed.enc` unless `path` is set),
    /// keyed by an explicit key-encryption key source — the secure local
    /// option for a host with no OS keyring. Same shape as the generated
    /// `[secrets.encrypted_file]` table:
    ///
    /// ```toml
    /// [secrets]
    /// backend = "encrypted_file"
    /// kek = { source = "passphrase", file = "/etc/vta/seed-passphrase" }
    /// ```
    ///
    /// The KEK must be readable when `vta setup` runs, because setup writes
    /// the seed.
    EncryptedFile {
        /// Envelope location. Defaults to `<data_dir>/seed.enc`.
        #[serde(default)]
        path: Option<PathBuf>,
        /// Key-encryption key source.
        kek: vti_secrets::KekSource,
    },
}

/// Written by hand so the Vault token never reaches a log: a derived `Debug` would print it.
impl std::fmt::Debug for SecretsBackendInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Keyring { service } => {
                f.debug_struct("Keyring").field("service", service).finish()
            }
            Self::ConfigSeed => f.write_str("ConfigSeed"),
            Self::Aws {
                region,
                secret_name,
            } => f
                .debug_struct("Aws")
                .field("region", region)
                .field("secret_name", secret_name)
                .finish(),
            Self::Gcp {
                project,
                secret_name,
            } => f
                .debug_struct("Gcp")
                .field("project", project)
                .field("secret_name", secret_name)
                .finish(),
            Self::Azure {
                vault_url,
                secret_name,
            } => f
                .debug_struct("Azure")
                .field("vault_url", vault_url)
                .field("secret_name", secret_name)
                .finish(),
            Self::Vault {
                addr,
                secret_path,
                kv_mount,
                secret_key,
                namespace,
                auth_method,
                k8s_role,
                k8s_mount,
                k8s_jwt_path,
                token,
                approle_role_id,
                approle_secret_id,
                approle_mount,
                skip_verify,
            } => f
                .debug_struct("Vault")
                .field("addr", addr)
                .field("secret_path", secret_path)
                .field("kv_mount", kv_mount)
                .field("secret_key", secret_key)
                .field("namespace", namespace)
                .field("auth_method", auth_method)
                .field("k8s_role", k8s_role)
                .field("k8s_mount", k8s_mount)
                .field("k8s_jwt_path", k8s_jwt_path)
                .field("token", &token.as_ref().map(|_| "<redacted>"))
                .field("approle_role_id", approle_role_id)
                .field(
                    "approle_secret_id",
                    &approle_secret_id.as_ref().map(|_| "<redacted>"),
                )
                .field("approle_mount", approle_mount)
                .field("skip_verify", skip_verify)
                .finish(),
            Self::Kubernetes {
                secret_name,
                namespace,
                secret_key,
            } => f
                .debug_struct("Kubernetes")
                .field("secret_name", secret_name)
                .field("namespace", namespace)
                .field("secret_key", secret_key)
                .finish(),
            Self::Plaintext => f.write_str("Plaintext"),
            Self::EncryptedFile { path, kek } => f
                .debug_struct("EncryptedFile")
                .field("path", path)
                .field("kek", kek)
                .finish(),
        }
    }
}

// The secrets defaults are `vti_secrets`'s own, so the wizard's input and the
// `SecretsConfig` it writes cannot disagree (#2572).
pub(crate) use vti_secrets::config::{
    default_k8s_secret_key, default_keyring_service, default_vault_approle_mount,
    default_vault_auth_method, default_vault_k8s_jwt_path, default_vault_k8s_mount,
    default_vault_kv_mount, default_vault_secret_key,
};

#[derive(Debug, Deserialize, Serialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum MessagingInput {
    /// No DIDComm mediator. The VTA will not participate in DIDComm flows.
    #[default]
    Skip,
    /// Point at a mediator DID that already exists. ATM resolves the
    /// endpoint from the DID document.
    ///
    /// `mediator_host` is the *external* hostname the VTA should resolve
    /// to when dialling the mediator's DIDComm endpoint. Used in TEE
    /// network mode where outbound traffic is bridged via a vsock proxy
    /// on the parent EC2 instance and the proxy needs the real upstream
    /// hostname for SNI / TLS validation. Leave unset for the standard
    /// case where the URL in the resolved DID document is reachable
    /// directly.
    Existing {
        did: String,
        #[serde(default)]
        mediator_host: Option<String>,
        /// Automatically provision a per-DID allow-all ACL on the mediator
        /// after the DIDComm connection is established. Defaults to `false`.
        #[serde(default)]
        setup_acl: bool,
    },
    /// Mint a new mediator DID using the built-in `didcomm-mediator`
    /// template. The mediator gets its own trust context (default name
    /// `"mediator"`).
    ///
    /// `url` is the DIDComm service endpoint — what clients dial to send
    /// messages. It becomes the `URL` template var and lands in the
    /// rendered DID document's `serviceEndpoint.uri`.
    ///
    /// `webvh_url` is where the mediator's `did.jsonl` is published; it
    /// determines the `did:webvh:<scid>:host:path` identifier itself.
    /// Optional — defaults to `url` for the common case where DIDComm
    /// traffic and DID hosting share a host. Specify it explicitly when
    /// the mediator endpoint and the DID document live on different
    /// hosts (e.g. DIDComm at `https://mediator.example.com`, DID doc
    /// at `https://trust.example.com/dids/mediator`).
    ///
    /// `mediator_host` — see `Existing::mediator_host`.
    ///
    /// `ws_url` — the mediator's WebSocket endpoint, advertised in the
    /// `didcomm-mediator` template's `#service` block alongside the HTTP
    /// DIDComm endpoint. Optional: when omitted the wizard derives it
    /// from `url` (`http`→`ws` / `https`→`wss`, trailing slash trimmed,
    /// `/ws` appended) — the canonical mediator convention. Set it
    /// explicitly only when your reverse proxy routes the WS upgrade to a
    /// different host or path; an explicit value is used verbatim. This
    /// mirrors the interactive wizard's overridable WS prompt.
    ///
    /// `template_vars` is an escape hatch for overriding optional
    /// `didcomm-mediator` template variables (`ROUTING_KEYS`, `ACCEPT`,
    /// `WEBVH_SERVER`). The `URL` var is always set by the wizard from
    /// `url` and cannot be overridden here; `WS_URL` comes from the
    /// `ws_url` field above (or its `url`-derived default), so setting
    /// `WS_URL` in `template_vars` has no effect.
    ///
    /// `setup_acl` — when `true`, the VTA automatically provisions a
    /// per-DID allow-all ACL on the mediator after connecting. Required
    /// when the mediator uses `ExplicitAllow` mode. Defaults to `false`.
    CreateMediator {
        #[serde(default = "default_mediator_context")]
        context: String,
        url: String,
        #[serde(default)]
        ws_url: Option<String>,
        #[serde(default)]
        webvh_url: Option<String>,
        #[serde(default)]
        mediator_host: Option<String>,
        #[serde(default)]
        template_vars: HashMap<String, serde_json::Value>,
        #[serde(default)]
        setup_acl: bool,
        /// Which transports this mediator will serve, rendered into the
        /// mediator's own DID document.
        ///
        /// Omitted — the normal case — means "whatever this VTA advertises":
        /// DIDComm always, TSP when `services.tsp` is on. We are minting the
        /// mediator, so its capability is a choice rather than a discovery,
        /// and the only choice that keeps the VTA reachable is one that
        /// covers what the VTA advertises.
        ///
        /// Set it explicitly to mint a mediator that serves *more* than this
        /// VTA uses — e.g. a shared mediator carrying TSP for other clients
        /// while this VTA stays on DIDComm. Serving *less* is refused: it
        /// would publish a VTA `#tsp` pointing at a mediator whose own
        /// document says it doesn't carry TSP.
        ///
        /// `rest` is not a mediator transport and is refused here.
        #[serde(default)]
        protocols: Option<Vec<Protocol>>,
    },
}

fn default_mediator_context() -> String {
    "mediator".into()
}

/// Which transports a mediator minted by setup will serve.
///
/// Explicit `messaging.protocols` wins. Omitted — the normal case — it is
/// whatever this VTA advertises: DIDComm always (the `didcomm-mediator`
/// template renders that entry unconditionally), plus TSP when the VTA
/// advertises TSP. Deriving is not a convenience here: the two must agree for
/// the VTA to be reachable, and the operator has no information setup lacks.
///
/// `validate_inputs` refuses an explicit list that serves *less* than the VTA
/// advertises; serving more is legitimate (a shared mediator).
fn mediator_protocols(explicit: Option<&[Protocol]>, services: &ServicesConfig) -> Vec<Protocol> {
    match explicit {
        Some(list) => list.to_vec(),
        None => {
            let mut derived = vec![Protocol::Didcomm];
            if services.tsp {
                derived.push(Protocol::Tsp);
            }
            derived
        }
    }
}

/// Self-registration of the VTA's `did:webvh` with a third-party DID hosting
/// service (`VtaDidInput::CreateWebvh::hosting`).
#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct HostingRegistrationInput {
    /// The hosting service's DID — its control plane, which signs its replies.
    pub server_did: String,
    /// The id this VTA records the server under. Default `vta-host`.
    #[serde(default)]
    pub server_id: Option<String>,
    /// The invite's token, from the host's operator.
    pub invite_token: String,
    /// The invite's claim code, delivered separately from the token.
    pub claim_code: String,
    /// Where this VTA came from, e.g. the community that invited its user
    /// (attribution only; the host never authorises on it).
    #[serde(default)]
    pub referral_via: Option<String>,
    /// Free-text referral label, at most 128 characters.
    #[serde(default)]
    pub referral_label: Option<String>,
}

impl std::fmt::Debug for HostingRegistrationInput {
    // The invite halves are a bearer credential: never in a log line or a
    // `{:?}` of the setup inputs.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostingRegistrationInput")
            .field("server_did", &self.server_did)
            .field("server_id", &self.server_id)
            .field("invite_token", &"<redacted>")
            .field("claim_code", &"<redacted>")
            .field("referral_via", &self.referral_via)
            .field("referral_label", &self.referral_label)
            .finish()
    }
}

/// The id setup records a self-registration host under by default.
const DEFAULT_HOSTING_SERVER_ID: &str = "vta-host";

#[derive(Debug, Deserialize, Serialize, Default)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum VtaDidInput {
    /// No VTA DID. REST works; DIDComm and VC issuance do not.
    #[default]
    Skip,
    /// Use a DID that already exists.
    Existing { did: String },
    /// Mint a new `did:key` for the VTA. Uses BIP-32-derived Ed25519
    /// keys from the active seed — same derivation scheme as `did:webvh`
    /// but no external hosting needed. Ideal for local development and
    /// deployments that don't need webvh's portability/rotation.
    CreateDidKey,
    /// Mint a new `did:webvh` for the VTA. Defaults to the operations
    /// layer's "simple mode" (VTA generates keys + document); the optional
    /// `did_document_file` / `did_log_file` / `signing_key_id` fields select
    /// the advanced modes the interactive wizard exposes (see their docs).
    CreateWebvh {
        /// Hosting URL for the DID document, e.g.
        /// `https://trust.example.com/dids/vta`.
        url: String,
        /// Whether the DID is portable (can move to a different domain
        /// later). Level 1 only: unset means true there. Ignored when
        /// `did_log_file` is set (the pre-signed log already fixes
        /// portability). At level 2, `Some(true)` is refused: a level-2
        /// identity is not portable.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        portable: Option<bool>,
        /// Number of pre-rotation keys to publish (defence against key
        /// compromise). Default 1; recommended 1–3. Ignored when
        /// `did_log_file` is set. At level 2 anything but 1 is refused: a
        /// level-2 identity commits exactly one successor update key.
        #[serde(default = "default_pre_rotation_count")]
        pre_rotation_count: u32,
        /// Advanced: path to a DID-document JSON template file. The VTA still
        /// mints the keys and fills the document's key material; this only
        /// supplies the document *shape*. Mutually exclusive with
        /// `did_log_file` and `signing_key_id`.
        #[serde(default)]
        did_document_file: Option<PathBuf>,
        /// Advanced: path to a complete, pre-signed `did.jsonl` log to import
        /// verbatim. Mutually exclusive with `did_document_file` and
        /// `signing_key_id`; `portable` / `pre_rotation_count` are ignored.
        #[serde(default)]
        did_log_file: Option<PathBuf>,
        /// Advanced: id of an existing imported key to use as the signing
        /// verification method instead of minting a fresh one. Mutually
        /// exclusive with `did_document_file` and `did_log_file`.
        #[serde(default)]
        signing_key_id: Option<String>,
        /// Advanced: id of an existing imported key to use as the
        /// key-agreement verification method. Requires `signing_key_id`.
        #[serde(default)]
        ka_key_id: Option<String>,
        /// Register the new DID with a third-party DID hosting service this
        /// VTA is a stranger to (`did-management/account/register`), during
        /// setup. `url` must then be `https://{domain}/{path}` with `path`
        /// under one of the domain's self-registration prefixes; setup checks
        /// both against the host's `server/info` before it mints anything.
        /// Without it the DID is serverless: this VTA serves its own log.
        #[serde(default)]
        hosting: Option<HostingRegistrationInput>,
        /// The key assurance level of the VTA's own identity: `2` (the
        /// default for a new VTA, by the user's decision of 2026-12-16) or
        /// `1` (VTI-KEY-196).
        ///
        /// Level 1 is one key: `#key-0` signs and updates the log, `#key-1`
        /// agrees keys. Level 2 mints a key-role identity from the built-in
        /// `vta-key-roles` template: separate `attestation` (Ed25519 +
        /// ML-DSA-44), `operational`, `messaging` (X25519, plus ML-KEM-1024
        /// when DIDComm is advertised and `[crypto] pq_hybrid_didcomm` is on)
        /// and `update` keys, pre-rotation on, and `keyAssurance: {level: 2}`
        /// in the document (VTI-KEY-197, VTI-KEY-223, VTI-KEY-224). Level 2
        /// fixes `portable = false` and one committed update key, and refuses
        /// the advanced modes (`did_document_file`, `did_log_file`,
        /// `signing_key_id`, `ka_key_id`) when asked for explicitly.
        ///
        /// Left out of a `vta setup --from` file, the level is 2 unless the
        /// file sets an advanced mode, which keeps level 1
        /// ([`parse_setup_inputs`]); `portable = true` or a
        /// `pre_rotation_count` other than 1 with the level left out is
        /// refused, naming both fixes. Deserialized any other way, an unset
        /// level is 2.
        ///
        /// A level-2 VTA signs its credentials and attestations with every
        /// attestation key, an ML-DSA-44 + Ed25519 proof set, which a peer
        /// verifies only with vta-sdk 0.112.0 or later (#3328) — the
        /// mediator included. `key_assurance_level = 1` keeps the single-key
        /// layout every SDK verifies. Provisioning an integration from a
        /// level-2 VTA also needs a super-admin, who alone holds
        /// `sign-attestation` for the VTA's own identity.
        #[serde(default = "default_key_assurance_level")]
        key_assurance_level: u8,
    },
    /// Mint a new `did:webs` for the VTA (alpha; VTI-KEY-001): a key-role
    /// identity — distinct attestation, operational and messaging keys
    /// (VTI-KEY-173) — at `did:webs:{domain}[:{path}]:{AID}` on a did-hosting
    /// server. Needs `[dids] webs_enabled = true`.
    ///
    /// Setup is offline, so it only mints: the first boot registers the
    /// identifier at its host on its own authority, which the host's operator
    /// must allow for `domain` (`[[hosting.webs_self_register]]`). Every node
    /// resolves did:webs (VTI-KEY-003), so this identity reaches any peer.
    CreateWebs {
        /// The did-hosting server's DID (`did:webvh:…`).
        server_did: String,
        /// The domain the host serves it on, e.g. `did.example.com`.
        domain: String,
        /// Slot path before the AID, `/`-separated (`nodes`); absent puts it
        /// at the top of the domain. Must be under one of the host's
        /// self-registration prefixes when it lists any.
        #[serde(default)]
        path: Option<String>,
        /// The id this VTA registers the server under. Default `vta-host`.
        #[serde(default)]
        server_id: Option<String>,
    },
}

/// The interactive wizard's advanced webvh-DID options, lifted into the
/// shared engine. All-`None` (`Default`) is the common "simple mode" where the
/// VTA mints keys and renders the document itself — the only mode the mediator
/// DID path uses. The `CreateDidWebvhParams` layer enforces that
/// `did_document` / `did_log` / `template` are mutually exclusive; setup
/// validation (`validate_inputs`) rejects conflicting combinations up front.
#[derive(Default)]
struct AdvancedWebvhOptions {
    /// Caller-supplied DID-document template (parsed from `did_document_file`).
    did_document: Option<serde_json::Value>,
    /// Pre-signed did.jsonl log (read from `did_log_file`).
    did_log: Option<String>,
    /// Existing signing-key id to reuse.
    signing_key_id: Option<String>,
    /// Existing key-agreement-key id to reuse.
    ka_key_id: Option<String>,
}

/// Level 2: a new VTA's own did:webvh holds role-separated keys (the user's
/// decision of 2026-12-16; vta-sdk 0.112.0 verifies its proof sets).
/// `key_assurance_level = 1` is the opt-out.
fn default_key_assurance_level() -> u8 {
    2
}

fn default_pre_rotation_count() -> u32 {
    1
}

/// Parse a `vta setup --from` file, refusing what serde would silently
/// ignore in `[vta_did]` (#3344 review, L1).
///
/// `deny_unknown_fields` does not reach the unit variants of an internally
/// tagged enum, so `kind = "create_did_key"` with `key_assurance_level = 2`
/// parses and mints a single-key `did:key` VTA: a silent downgrade of an
/// explicit choice. Likewise `portable` and `pre_rotation_count` have no
/// effect at level 2 (the identity is not portable and commits one successor
/// update key), and their defaults make an explicit value invisible after
/// parsing. So the raw table is read first.
///
/// The same raw read tells an unset `key_assurance_level` from an explicit
/// one. Unset, a file that sets an advanced mode keeps level 1 (those modes
/// cannot be level 2, and say so in their own fields); a file that sets
/// `portable = true` or a `pre_rotation_count` other than 1 is refused,
/// naming both fixes — a file written before level 2 became the default
/// must choose (#3349 review, S1). An explicit 2 beside any of them is
/// refused.
pub(crate) fn parse_setup_inputs(raw: &str) -> Result<WizardInputs, String> {
    let table: toml::Table = toml::from_str(raw).map_err(|e| e.to_string())?;
    let level_one_by_settings = match table.get("vta_did").and_then(toml::Value::as_table) {
        Some(vta_did) => {
            refuse_ignored_vta_did_keys(vta_did)?;
            unset_level_means_one(vta_did)
        }
        None => false,
    };
    let mut inputs: WizardInputs = toml::from_str(raw).map_err(|e| e.to_string())?;
    if level_one_by_settings
        && let VtaDidInput::CreateWebvh {
            key_assurance_level,
            ..
        } = &mut inputs.vta_did
    {
        *key_assurance_level = 1;
    }
    Ok(inputs)
}

/// The advanced-mode fields: each supplies a document, a log or a key that a
/// level-2 identity, minted whole from the `vta-key-roles` template, cannot
/// take.
const ADVANCED_MODE_FIELDS: [&str; 4] = [
    "did_document_file",
    "did_log_file",
    "signing_key_id",
    "ka_key_id",
];

/// Why a `create_webvh` identity is at level 1, for setup's notice: every
/// advanced-mode field that is set, in [`ADVANCED_MODE_FIELDS`] order (`set`
/// lines up with it), else the explicit level. `ka_key_id` is named with the
/// rest, though it never stands alone here: `validate_inputs` refuses it
/// without `signing_key_id`.
fn level_one_cause(set: [bool; 4]) -> String {
    let names: Vec<&str> = ADVANCED_MODE_FIELDS
        .iter()
        .zip(set)
        .filter_map(|(name, set)| set.then_some(*name))
        .collect();
    match names.as_slice() {
        [] => "key_assurance_level = 1".to_string(),
        [one] => format!("{one} is set, and an advanced mode is level 1 only"),
        many => format!(
            "{} are set, and an advanced mode is level 1 only",
            many.join(" and ")
        ),
    }
}

/// Whether a `create_webvh` table that leaves `key_assurance_level` out sets
/// an advanced mode, so the level it gets is 1, not the default 2.
fn unset_level_means_one(vta_did: &toml::Table) -> bool {
    vta_did.get("kind").and_then(toml::Value::as_str) == Some("create_webvh")
        && !vta_did.contains_key("key_assurance_level")
        && ADVANCED_MODE_FIELDS
            .iter()
            .any(|k| vta_did.contains_key(*k))
}

fn refuse_ignored_vta_did_keys(vta_did: &toml::Table) -> Result<(), String> {
    let kind = vta_did.get("kind").and_then(toml::Value::as_str);
    match kind {
        Some(kind @ ("skip" | "create_did_key")) => {
            let extra: Vec<&str> = vta_did
                .keys()
                .map(String::as_str)
                .filter(|k| *k != "kind")
                .collect();
            if extra.is_empty() {
                return Ok(());
            }
            let level = if kind == "create_did_key" && extra.contains(&"key_assurance_level") {
                " A did:key VTA is always key assurance level 1; for level 2 use \
                 kind = \"create_webvh\"."
            } else {
                ""
            };
            Err(format!(
                "vta_did: {} has no meaning for kind = \"{kind}\" and would be ignored; \
                 remove it.{level}",
                extra.join(", ")
            ))
        }
        Some("create_webvh") => {
            let level = vta_did
                .get("key_assurance_level")
                .and_then(toml::Value::as_integer);
            // Level 2: stated, or the default (an advanced mode keeps an
            // unset level at 1, and level 1 takes both settings).
            let level_two = match level {
                Some(n) => n == 2,
                None => !unset_level_means_one(vta_did),
            };
            if !level_two {
                return Ok(());
            }
            let mut found = Vec::new();
            if vta_did.get("portable").and_then(toml::Value::as_bool) == Some(true) {
                found.push((
                    "portable = true".to_string(),
                    "portable",
                    "a portable single-key identity",
                ));
            }
            if let Some(n) = vta_did
                .get("pre_rotation_count")
                .and_then(toml::Value::as_integer)
                .filter(|n| *n != 1)
            {
                found.push((
                    format!("pre_rotation_count = {n}"),
                    "pre_rotation_count",
                    "a single-key identity with that many pre-rotated successor keys",
                ));
            }
            if found.is_empty() {
                return Ok(());
            }
            let settings: Vec<&str> = found.iter().map(|(s, _, _)| s.as_str()).collect();
            let fields: Vec<&str> = found.iter().map(|(_, f, _)| *f).collect();
            let keeps: Vec<&str> = found.iter().map(|(_, _, k)| *k).collect();
            let stated = if level.is_some() {
                "key_assurance_level = 2"
            } else {
                "key assurance level 2 (the default when key_assurance_level is left out)"
            };
            Err(format!(
                "vta_did: {} has no effect at {stated}: a level-2 identity is not portable \
                 and commits exactly one successor update key. Either add \
                 `key_assurance_level = 1` to keep {}, or remove {} to get level 2.",
                settings.join(" and "),
                keeps.join(" and "),
                fields.join(" and ")
            ))
        }
        _ => Ok(()),
    }
}

/// Entry point for `vta setup --from <file>`.
pub async fn run_setup_from_file(file_path: PathBuf) -> Result<(), Box<dyn std::error::Error>> {
    let raw = std::fs::read_to_string(&file_path)
        .map_err(|e| format!("read setup file {}: {e}", file_path.display()))?;
    let inputs = parse_setup_inputs(&raw)
        .map_err(|e| format!("parse setup file {}: {e}", file_path.display()))?;

    eprintln!(
        "Running non-interactive setup from {} ...",
        file_path.display()
    );
    apply_inputs(inputs, &SilentUi).await
}

/// Run the setup wizard from a [`WizardInputs`] (the canonical schema for
/// both `vta setup` and `vta setup --from <file>`).
///
/// This is the single setup engine: it owns all the work (store init, seed
/// persistence, mnemonic generation, mediator + VTA DID minting, config write,
/// optional admin seal). The two operator-input points the TOML schema can't
/// carry — confirming the displayed mnemonic and choosing where to write a
/// DID's `did.jsonl` — are delegated to `ui` ([`SetupUi`]). The non-interactive
/// path passes [`SilentUi`] (no display, canonical log path); the interactive
/// wizard passes an impl that prompts.
/// Setup refused over a store that already holds a VTA.
fn already_initialized(data_dir: &Path) -> String {
    format!(
        "data directory {} already holds an initialized VTA (master seed generation 0) — \
         refusing to re-run setup over it, which would mint a new master seed and orphan \
         every existing key. Use the existing install, or set data_dir_exists = \"delete\" \
         to start over.",
        data_dir.display()
    )
}

pub async fn apply_inputs(
    inputs: WizardInputs,
    ui: &dyn SetupUi,
) -> Result<(), Box<dyn std::error::Error>> {
    // 1. Refuse to overwrite an existing config unless the operator asked
    //    for it. Note this only *checks* — the file is not written (and so
    //    not destroyed) until step 13, so a failure or a cancel anywhere in
    //    between leaves the operator's existing install untouched.
    if inputs.config_path.exists() && !inputs.overwrite_config {
        return Err(format!(
            "config file {} already exists — set overwrite_config = true (or delete it) to re-run setup",
            inputs.config_path.display()
        )
        .into());
    }

    // 2. Validate cross-field constraints. `messaging.create_mediator`
    //    needs `services.didcomm = true`, and so on.
    validate_inputs(&inputs)?;

    // A new hardened install gets a salt of its own (VTI-B169). The constant
    // `HardenedConfig` falls back to exists so configs written before per-VTA
    // salts can still re-derive their storage key; a fresh install has no such
    // data, so an omitted salt is replaced with a random one, which step 13
    // writes into config.toml.
    let mut inputs = inputs;
    if inputs.hardened.enabled
        && inputs.hardened.storage_key_salt
            == crate::config::HardenedConfig::default().storage_key_salt
    {
        inputs.hardened.storage_key_salt = crate::hardened_bootstrap::generate_storage_key_salt();
        say!(
            ui,
            "  Hardened configuration: generated a random per-VTA storage_key_salt (written to \
             config.toml; never change it)."
        );
    }

    // 2.5. A mediator the operator brings must carry the TSP this VTA would
    //      advertise through it (Keyring VTI-33). Checked before anything is
    //      minted, so a refusal leaves nothing half-built. One that does not
    //      resolve is not refused: setup runs offline, and before a mediator's
    //      log is published, and the operator named it deliberately.
    if inputs.services.tsp
        && let MessagingInput::Existing { did, .. } = &inputs.messaging
    {
        match super::existing_mediator_tsp(did, inputs.resolver_url.as_deref()).await {
            super::MediatorTsp::Carried => {}
            super::MediatorTsp::NotCarried => return Err(mediator_lacks_tsp(did).into()),
            super::MediatorTsp::Unknown(why) => say!(
                ui,
                "  Warning: {why}. Could not confirm that mediator {did} carries TSP; \
                 `#tsp` will be advertised through it regardless. If it does not route \
                 TSP, run `pnm services tsp disable` once the VTA is up."
            ),
        }
    }

    // 3. Handle data_dir conflict per policy. The gate is "does this
    //    directory hold a *store*", not "does this directory exist" — a
    //    Docker volume, a K8s PVC, and an operator's `mkdir` all pre-create
    //    an empty data_dir, and refusing those makes containerized
    //    first-boot impossible.
    if vti_common::store::local_store_exists(&inputs.data_dir) {
        match inputs.data_dir_exists {
            ExistingDataDirPolicy::Error => {
                return Err(format!(
                    "data directory {} already holds a store — set data_dir_exists = \"delete\" \
                     to wipe it, or \"reuse\" to initialize into it",
                    inputs.data_dir.display()
                )
                .into());
            }
            ExistingDataDirPolicy::Delete => {
                clear_dir_contents(&inputs.data_dir)
                    .map_err(|e| format!("clear {}: {e}", inputs.data_dir.display()))?;
                say!(ui, "  Deleted existing data directory contents.");
            }
            ExistingDataDirPolicy::Reuse => {
                say!(ui, "  Reusing existing data directory.");
            }
        }
    }

    // 3.4. Open the store, and fail closed if it already holds an initialized
    //      VTA — before anything below generates a seed and stores it in the
    //      secrets backend, where it would replace the existing VTA's seed.
    //      Any row in `keys` means initialized: the check reads raw rows, so
    //      it holds whether the store is plain, encrypted or hidden (step 4a
    //      keeps the generation-0 check as well).
    let store = Store::open(&StoreConfig {
        data_dir: inputs.data_dir.clone(),
    })?
    .with_layouts(crate::keyspaces::layouts::LAYOUTS);
    if !store
        .keyspace(crate::keyspaces::KEYS)?
        .scan_raw(vti_common::store::ScanOpts::new(Vec::<u8>::new(), 1))
        .await?
        .is_empty()
    {
        return Err(already_initialized(&inputs.data_dir).into());
    }

    // 3.5. Hardened configuration: generate the mnemonic + store the seed BEFORE the fjall
    //     store is opened. Deriving the storage key requires the seed, and having
    //     the key before the first store write means all keyspace handles are
    //     wrapped with encryption from the start — there is no plaintext window.
    //
    //     For non-hardened configuration, seed generation stays in steps 5–7 as before.
    let setup_storage_key: Option<[u8; 32]>;
    let pre_generated_seed: Option<[u8; 64]>;
    let early_secrets_config: Option<SecretsConfig>;

    // A VTA's store is always encrypted (D8).
    inputs.hardened.check()?;
    if inputs.hardened.enabled {
        let mnemonic = generate_mnemonic_silent()?;
        ui.confirm_mnemonic(&mnemonic)?;
        let seed = mnemonic.to_seed("");

        let mut sc = secrets_config_from_input(&inputs.secrets, ui)?;
        if matches!(inputs.secrets, SecretsBackendInput::ConfigSeed) {
            sc.seed = Some(hex::encode(seed));
        } else {
            let scratch = scratch_config_for_seed_store(
                inputs.data_dir.clone(),
                sc.clone(),
                inputs.config_path.clone(),
            );
            let seed_store = create_seed_store(&scratch).map_err(|e| format!("{e}"))?;
            seed_store.set(&seed).await.map_err(|e| format!("{e}"))?;
        }

        let key = *crate::hardened_bootstrap::derive_storage_key(
            &seed,
            &inputs.hardened.storage_key_salt,
        );
        setup_storage_key = Some(key);
        pre_generated_seed = Some(seed);
        early_secrets_config = Some(sc);
        say!(
            ui,
            "  Hardened configuration: seed stored, storage key derived (store will be encrypted from first write)."
        );
    } else {
        setup_storage_key = None;
        pre_generated_seed = None;
        early_secrets_config = None;
    }

    // 4. Wrap every keyspace with encryption when in hardened configuration.
    //    In hardened configuration all writes are encrypted from the first byte — no
    //    plaintext window exists on disk.
    // A new store starts in the hidden form (or, re-run over an existing
    // one, finishes moving it): no key is ever written in clear.
    // The store then holds the key: every handle below comes out encrypted.
    if let Some(key) = setup_storage_key {
        vta_support::store_format::migrate(&store, key).await?;
        store.seal(key, vta_keyspaces::UNENCRYPTED)?;
    }

    let keys_ks = store.keyspace(crate::keyspaces::KEYS)?;

    // 4a. Fail closed if the store already holds an initialized VTA. Setup
    //     mints a fresh master seed and writes it as generation 0 (step 8),
    //     which on top of an existing seed silently orphans every key
    //     derived from it. Reachable via `reuse`, and as a backstop for a
    //     `delete` that did not actually clear (an odd mount, a partial
    //     failure) — so the check guards every policy, not just `reuse`.
    if get_seed_record(&keys_ks, 0).await?.is_some() {
        return Err(already_initialized(&inputs.data_dir).into());
    }
    let imported_ks = store.keyspace(crate::keyspaces::IMPORTED_SECRETS)?;
    let contexts_ks = store.keyspace(crate::keyspaces::CONTEXTS)?;
    let webvh_ks = store.keyspace(crate::keyspaces::WEBVH)?;
    let audit_ks = store.keyspace(crate::keyspaces::AUDIT)?;
    let audit: vta_audit::SharedAuditSink = vta_audit::shared_keyspace_sink(audit_ks.clone());
    let did_templates_ks = store.keyspace(crate::keyspaces::DID_TEMPLATES)?;

    let mut vta_ctx = create_seed_context(&contexts_ks, "vta", "Verifiable Trust Agent").await?;
    say!(ui, "  Created application context: vta");

    // 5–7. Mnemonic generation, secrets config, and seed persistence.
    //     For hardened configuration these were already completed in step 3.5 — skip them
    //     here to avoid regenerating a different seed.
    let (_seed, secrets_config) =
        if let (Some(s), Some(sc)) = (pre_generated_seed, early_secrets_config) {
            (s, sc)
        } else {
            // 5. Mnemonic
            let mnemonic = generate_mnemonic_silent()?;
            ui.confirm_mnemonic(&mnemonic)?;
            let seed = mnemonic.to_seed("");

            // 6. Translate backend choice.
            let mut sc = secrets_config_from_input(&inputs.secrets, ui)?;

            // 7. Persist seed via the chosen backend.
            if matches!(inputs.secrets, SecretsBackendInput::ConfigSeed) {
                sc.seed = Some(hex::encode(seed));
            } else {
                let scratch_config = scratch_config_for_seed_store(
                    inputs.data_dir.clone(),
                    sc.clone(),
                    inputs.config_path.clone(),
                );
                let seed_store = create_seed_store(&scratch_config).map_err(|e| format!("{e}"))?;
                seed_store.set(&seed).await.map_err(|e| format!("{e}"))?;
            }
            (seed, sc)
        };

    // 8. Initial seed record + JWT signing key.
    let initial_seed_record = SeedRecord {
        id: 0,
        seed_hex: None,
        seed_enc: None,
        created_at: Utc::now().into(),
        retired_at: None,
    };
    save_seed_record(&keys_ks, &initial_seed_record).await?;
    set_active_seed_id(&keys_ks, 0).await?;

    // In hardened configuration the JWT signing key is derived from the master seed at
    // boot and sealed in the bootstrap keyspace — it is never written to
    // config.toml. In standard mode we generate a random key here and write it.
    let jwt_signing_key: Option<String> = if inputs.hardened.enabled {
        None
    } else {
        let mut jwt_key_bytes = [0u8; 32];
        rand::rng().fill_bytes(&mut jwt_key_bytes);
        Some(BASE64.encode(jwt_key_bytes))
    };

    // 9. Build a scratch AppConfig the messaging/DID builders can use to
    //    open the seed store. The real AppConfig is constructed at the end
    //    once we have the VTA DID.
    let mut wizard_config = scratch_config_for_seed_store(
        inputs.data_dir.clone(),
        secrets_config.clone(),
        inputs.config_path.clone(),
    );
    // `[dids]` decides how the DIDs minted below are presented, the VTA's own
    // among them (VTI-VTA-034).
    wizard_config.dids = inputs.dids.clone();
    let wizard_seed_store: Arc<dyn SeedStore> =
        Arc::from(create_seed_store(&wizard_config).map_err(|e| format!("{e}"))?);
    let wizard_engine = crate::keys::engine::KeyEngine::new(wizard_seed_store.clone());

    // 10. Messaging.
    let messaging = match &inputs.messaging {
        MessagingInput::Skip => None,
        MessagingInput::Existing {
            did,
            mediator_host,
            setup_acl,
        } => Some(MessagingConfig {
            mediator_url: String::new(),
            mediator_did: did.clone(),
            mediator_host: mediator_host.clone(),
            setup_acl: *setup_acl,
            drain_inbox_on_start: false,
        }),
        MessagingInput::CreateMediator {
            context,
            url,
            ws_url,
            webvh_url,
            mediator_host,
            template_vars,
            setup_acl,
            protocols,
        } => {
            let _med_ctx =
                create_seed_context(&contexts_ks, context, "DIDComm Messaging Mediator").await?;
            // Operator-supplied vars first; then `URL` and `WS_URL` so the
            // wizard's notion of the endpoint always wins even if an
            // operator typo'd it under template_vars. Both are required by
            // the `didcomm-mediator` template since it started advertising
            // HTTP + WSS in a single `#service` block.
            let mut effective_vars: HashMap<String, serde_json::Value> = template_vars.clone();
            effective_vars.insert("URL".into(), json!(url));
            // `WS_URL`: an explicit `ws_url` is used verbatim (for reverse
            // proxies that route the WS upgrade elsewhere); otherwise derive
            // it from `url` via the shared helper — same `{base}/ws`
            // convention the interactive wizard offers as its prompt
            // default, so the two paths agree. Shape of an explicit value is
            // already checked in `validate_inputs`.
            let ws_url = match ws_url {
                Some(explicit) => explicit.trim().to_string(),
                None => super::derive_ws_url(url).ok_or_else(|| {
                    format!(
                        "messaging.url '{url}' must start with http:// or https:// so the \
                         wizard can derive WS_URL (or set messaging.ws_url explicitly)"
                    )
                })?,
            };
            effective_vars.insert("WS_URL".into(), json!(ws_url));

            // TSP: fill the template's `{SERVICE_TSP}` null-pruning slot when
            // this mediator serves TSP. Omitted, the slot prunes and the
            // mediator advertises DIDComm only — which is what happened to
            // every TSP-enabled VTA before this, leaving the VTA's `#tsp`
            // pointing at a mediator whose own document said it didn't carry
            // TSP (transport-neutral-mediator.md §2).
            //
            // The mediator's own entry names its **URL**, the inverse of the
            // VTA's, which names the mediator's DID. The indirection has to
            // terminate at the node that actually serves the transport.
            if mediator_protocols(protocols.as_deref(), &inputs.services).contains(&Protocol::Tsp) {
                let entry = vta_sdk::did_templates::tsp_transport_service(url)
                    .map_err(|e| format!("build the mediator's TSP service entry: {e}"))?;
                effective_vars.insert(vta_sdk::did_templates::TSP_SERVICE_VAR.into(), entry);
                say!(ui, "  Mediator will advertise: TSP + DIDComm");
            }

            // `url` is the DIDComm endpoint; `webvh_url` is the DID-document
            // hosting URL. They are usually the same host but are semantically
            // distinct, so we let operators specify them separately. Default to
            // the DIDComm endpoint when no explicit hosting URL is set.
            let did_hosting_url = webvh_url.as_deref().unwrap_or(url);

            let mediator_did = create_simple_webvh_did(
                context,
                context,
                did_hosting_url,
                /* portable */ true,
                /* pre_rotation_count */ 1,
                /* additional_services */ None,
                /* add_mediator_service */ false,
                /* template */ Some("didcomm-mediator".into()),
                effective_vars,
                /* is_vta_identity */ false,
                // The mediator is its own service and presents its own DID;
                // whether it can be addressed as a did:scid is the mediator's
                // to support, so it stays did:webvh (with the alias, per
                // `[dids]`).
                Some(vta_sdk::did_scid::DidMethod::Webvh),
                AdvancedWebvhOptions::default(),
                ui,
                &keys_ks,
                &imported_ks,
                &contexts_ks,
                &webvh_ks,
                &audit,
                &did_templates_ks,
                &wizard_engine,
                &wizard_config,
            )
            .await?;

            Some(MessagingConfig {
                mediator_url: url.clone(),
                mediator_did,
                mediator_host: mediator_host.clone(),
                setup_acl: *setup_acl,
                drain_inbox_on_start: false,
            })
        }
    };

    // Propagate the resolved mediator into the scratch config so the VTA DID
    // builder can embed `DIDCommMessaging` in the DID document. Without this,
    // `build_did_document_inner` sees `config.messaging == None` and silently
    // drops the service even when `add_mediator_service == true`.
    wizard_config.messaging = messaging.clone();

    // 11. VTA DID.
    let vta_did = match &inputs.vta_did {
        VtaDidInput::Skip => None,
        VtaDidInput::Existing { did } => Some(did.clone()),
        VtaDidInput::CreateDidKey => {
            let did =
                create_vta_did_key("vta", &keys_ks, &contexts_ks, &*wizard_seed_store, ui).await?;
            Some(did)
        }
        #[cfg(feature = "webs")]
        VtaDidInput::CreateWebs {
            server_did,
            domain,
            path,
            server_id,
        } => {
            let services = super::build_vta_additional_services(
                &inputs.services,
                inputs.public_url.as_deref(),
                messaging.as_ref().map(|m| m.mediator_did.as_str()),
            );
            let did = create_vta_did_webs(
                server_did,
                domain,
                path.as_deref(),
                server_id.as_deref().unwrap_or(DEFAULT_WEBS_SERVER_ID),
                services.unwrap_or_default(),
                messaging.is_some() && inputs.services.didcomm,
                &keys_ks,
                &contexts_ks,
                &webvh_ks,
                &store.keyspace(crate::keyspaces::WEBS)?,
                &audit,
                &wizard_engine,
                &wizard_config,
                ui,
            )
            .await?;
            Some(did)
        }
        #[cfg(not(feature = "webs"))]
        VtaDidInput::CreateWebs { .. } => {
            return Err(
                "vta_did kind = \"create_webs\" needs a VTA built with the `webs` \
                        feature"
                    .into(),
            );
        }
        VtaDidInput::CreateWebvh {
            url,
            portable,
            pre_rotation_count,
            did_document_file,
            did_log_file,
            signing_key_id,
            ka_key_id,
            hosting,
            key_assurance_level,
        } => {
            // Before minting anything: the path is part of what the SCID
            // commits to, so a host that would refuse it must be found out
            // now, not after the DID exists.
            if let Some(h) = hosting {
                check_host_admits(url, h).await?;
            }
            let did = if *key_assurance_level == 2 {
                // VTI-KEY-196: a key-role identity, minted through the
                // creation path on first-boot authority. The advanced modes
                // were refused in `validate_inputs`.
                let didcomm = messaging.is_some() && inputs.services.didcomm;
                let services = own_level2_services(
                    &inputs.services,
                    inputs.public_url.as_deref(),
                    messaging.as_ref().map(|m| m.mediator_did.as_str()),
                    didcomm,
                    didcomm && wizard_config.crypto.own_pq_hybrid_didcomm(),
                );
                let plans_ks = store.keyspace(crate::keyspaces::DIDS_PLANS)?;
                create_vta_did_webvh_level2(
                    url,
                    services,
                    didcomm,
                    &keys_ks,
                    &imported_ks,
                    &contexts_ks,
                    &webvh_ks,
                    &plans_ks,
                    &did_templates_ks,
                    &audit,
                    &wizard_engine,
                    &wizard_config,
                    ui,
                )
                .await?
            } else {
                let because = level_one_cause([
                    did_document_file.is_some(),
                    did_log_file.is_some(),
                    signing_key_id.is_some(),
                    ka_key_id.is_some(),
                ]);
                say!(
                    ui,
                    "\n  The VTA's own did:webvh is at key assurance level 1 (one key signs and \
                     updates its log): {because}."
                );
                // Resolve the advanced-mode inputs (validated mutually exclusive in
                // `validate_inputs`): a DID-document template file is parsed as
                // JSON, a pre-signed log file is read verbatim.
                let did_document = match did_document_file {
                    Some(path) => {
                        let raw = std::fs::read_to_string(path).map_err(|e| {
                            format!("read vta_did.did_document_file {}: {e}", path.display())
                        })?;
                        Some(
                            serde_json::from_str::<serde_json::Value>(&raw).map_err(|e| {
                                format!("parse vta_did.did_document_file {}: {e}", path.display())
                            })?,
                        )
                    }
                    None => None,
                };
                let did_log = match did_log_file {
                    Some(path) => Some(std::fs::read_to_string(path).map_err(|e| {
                        format!("read vta_did.did_log_file {}: {e}", path.display())
                    })?),
                    None => None,
                };
                let advanced = AdvancedWebvhOptions {
                    did_document,
                    did_log,
                    signing_key_id: signing_key_id.clone(),
                    ka_key_id: ka_key_id.clone(),
                };
                let services = super::build_vta_additional_services(
                    &inputs.services,
                    inputs.public_url.as_deref(),
                    // `#tsp` points at the DIDComm mediator resolved above.
                    // `None` when messaging was skipped — then there is no
                    // endpoint to advertise and the entry is dropped rather
                    // than published empty.
                    messaging.as_ref().map(|m| m.mediator_did.as_str()),
                );
                create_simple_webvh_did(
                    "VTA",
                    "vta",
                    url,
                    portable.unwrap_or(true),
                    *pre_rotation_count,
                    services,
                    // `#vta-didcomm` is published only when this VTA actually
                    // speaks DIDComm. A mediator alone is no longer sufficient
                    // grounds: a TSP-only VTA configures one too (for `#tsp`),
                    // and advertising DIDComm off the back of it would publish a
                    // transport with no dispatcher behind it.
                    /* add_mediator_service */
                    messaging.is_some() && inputs.services.didcomm,
                    /* template */ None,
                    HashMap::new(),
                    /* is_vta_identity */ true,
                    /* did_method: `[dids]` */ None,
                    advanced,
                    ui,
                    &keys_ks,
                    &imported_ks,
                    &contexts_ks,
                    &webvh_ks,
                    &audit,
                    &did_templates_ks,
                    &wizard_engine,
                    &wizard_config,
                )
                .await?
            };
            if let Some(h) = hosting {
                let service_state_ks = store.keyspace(crate::keyspaces::SERVICE_STATE)?;
                let plans_ks = store.keyspace(crate::keyspaces::DIDS_PLANS)?;
                register_vta_did_on_host(
                    &did,
                    url,
                    h,
                    &keys_ks,
                    &imported_ks,
                    &contexts_ks,
                    &webvh_ks,
                    &plans_ks,
                    &service_state_ks,
                    &audit,
                    &wizard_engine,
                    ui,
                )
                .await?;
            }
            Some(did)
        }
    };
    if let Some(ref did) = vta_did {
        vta_ctx.did = Some(did.clone());
        vta_ctx.updated_at = std::time::SystemTime::from(Utc::now());
        store_context(&contexts_ks, &vta_ctx)
            .await
            .map_err(|e| format!("{e}"))?;
    }

    // 13. Flush store and release the directory lock before any later step
    //     that re-opens it. fjall holds an exclusive lock per data dir, so
    //     the admin-seeding step (which reopens the store) would deadlock
    //     if these handles were still alive.
    store.persist().await?;
    drop(wizard_engine);
    drop(wizard_seed_store);
    drop(keys_ks);
    drop(imported_ks);
    drop(contexts_ks);
    drop(webvh_ks);
    drop(audit);
    drop(audit_ks);
    drop(did_templates_ks);
    drop(store);

    // 14. Save AppConfig.
    let config = AppConfig {
        trusted_presentation_verifiers: Vec::new(),
        credential_holder_did: None,
        vta_did: vta_did.clone(),
        vta_name: inputs.vta_name.clone(),
        public_url: inputs.public_url.clone(),
        server: inputs.server.clone(),
        log: inputs.log.clone(),
        store: StoreConfig {
            data_dir: inputs.data_dir.clone(),
        },
        fjall: Default::default(),
        services: inputs.services.clone(),
        webauthn: Default::default(),
        dids: inputs.dids.clone(),
        messaging: messaging.clone(),
        mediator_readiness: Default::default(),
        auth: {
            let mut c = AuthConfig::default();
            c.jwt_signing_key = jwt_signing_key;
            c
        },
        audit: inputs.audit.clone(),
        vault: Default::default(),
        app_state: Default::default(),
        witness: Default::default(),
        notifications: Default::default(),
        collection: Default::default(),
        calendar: Default::default(),
        hcp: Default::default(),
        policy: Default::default(),
        secrets: secrets_config,
        tee: Default::default(),
        hardened: inputs.hardened.clone(),
        resolver_url: inputs.resolver_url.clone(),
        did_cache: Default::default(),
        crypto: Default::default(),
        config_path: inputs.config_path.clone(),
        unknown_keys: Vec::new(),
        retired: Vec::new(),
        effective_config_digest: None,
        effective_config_view: None,
    };
    config.save()?;

    // 15. Optional admin seeding + seal. Atomic from the operator's
    //    perspective — if seeding fails, setup as a whole fails (config is
    //    on disk but the VTA is not declared "ready").
    if let Some(ref admin_did) = inputs.admin_did {
        seed_initial_admin(
            &inputs.data_dir,
            admin_did,
            inputs.admin_label.clone(),
            setup_storage_key,
        )
        .await?;
    }

    // 15b. Enterprise staff provisioning (context + policy + scoped ACL row).
    //     Runs after the owner is seeded; no-op for a personal VTA.
    seed_staff(&inputs.data_dir, &inputs.staff, setup_storage_key, ui).await?;

    // 15. Summary.
    say!(ui);
    say!(ui, "\x1b[1;32mSetup complete.\x1b[0m");
    say!(ui, "  Config:   {}", config.config_path.display());
    say!(ui, "  Data dir: {}", config.store.data_dir.display());
    if let Some(ref name) = config.vta_name {
        say!(ui, "  Name:     {name}");
    }
    if let Some(ref url) = config.public_url {
        say!(ui, "  URL:      {url}");
    }
    if let Some(ref did) = config.vta_did {
        say!(ui, "  VTA DID:  {did}");
    }
    if let Some(ref msg) = config.messaging {
        say!(ui, "  Mediator: {}", msg.mediator_did);
    }
    if let Some(admin) = &inputs.admin_did {
        say!(ui, "  Admin:    {admin} (sealed)");
    } else {
        say!(ui);
        say!(ui, "  ACL is empty. Seed the first admin:");
        say!(ui);
        say!(
            ui,
            "    Option A (recommended, reversible) — grant admin access to an"
        );
        say!(
            ui,
            "    existing DID without sealing the VTA. Lets you add more admins"
        );
        say!(ui, "    later and re-run offline CLI commands:");
        say!(
            ui,
            "      vta import-did --did <did:...> --role admin [--label <name>]"
        );
        say!(ui);
        say!(
            ui,
            "    Option B (one-time, seals the VTA) — for immutable-image"
        );
        say!(
            ui,
            "    deployments that should refuse any further offline CLI writes"
        );
        say!(
            ui,
            "    after first admin. Disables `acl`, `keys`, `import-did`,"
        );
        say!(ui, "    `export-admin` until you run `vta unseal`:");
        say!(
            ui,
            "      vta bootstrap-admin --did <did:...> [--label <name>]"
        );
    }
    say!(ui);
    say!(
        ui,
        "  Mnemonic was generated and stored in the configured backend."
    );
    say!(
        ui,
        "  Capture an encrypted backup after the first admin connects:"
    );
    say!(ui, "    pnm backup export --output vta-backup.vtabak");
    say!(ui);

    Ok(())
}

/// The refusal for a `services.tsp = true` VTA whose existing mediator
/// advertises no `TSPTransport`: every peer that prefers TSP would pick `#tsp`
/// and fail, rather than fall back to DIDComm.
pub fn mediator_lacks_tsp(did: &str) -> String {
    format!(
        "services.tsp = true, but mediator {did} advertises no TSPTransport service, \
         so it does not route TSP and the VTA's `#tsp` would lead peers nowhere. Use a \
         mediator built with TSP (the mediator's `tsp` feature, on by default), or set \
         services.tsp = false"
    )
}

fn validate_inputs(inputs: &WizardInputs) -> Result<(), Box<dyn std::error::Error>> {
    let mut errors: Vec<String> = Vec::new();

    // A mediator is configured *for* a transport, and either transport rides
    // it — so what `[messaging]` requires is that one of them is enabled, not
    // DIDComm specifically. Configuring a mediator no VTA transport uses is
    // still refused: it would mint (or bind) one and advertise nothing.
    let mediator_transport = inputs.services.didcomm || inputs.services.tsp;
    if matches!(inputs.messaging, MessagingInput::CreateMediator { .. }) && !mediator_transport {
        errors.push(
            "messaging.kind = \"create_mediator\" requires services.didcomm = true or \
             services.tsp = true — a mediator no transport rides is minted and never used"
                .into(),
        );
    }
    if matches!(inputs.messaging, MessagingInput::Existing { .. }) && !mediator_transport {
        errors.push(
            "messaging.kind = \"existing\" requires services.didcomm = true or \
             services.tsp = true"
                .into(),
        );
    }
    // REST requires a public URL — without it the VTA DID document
    // ends up with no `VTARest` service entry, leaving downstream
    // resolvers no way to reach the REST API. The interactive wizard
    // blocks this at prompt time; this rule does the same for the
    // `--from <toml>` path.
    if inputs.services.rest
        && !inputs.rest_local_only
        && inputs.public_url.as_deref().is_none_or(str::is_empty)
    {
        errors.push(
            "services.rest = true requires `public_url` to be set (e.g. \
             `public_url = \"https://vta.example.com\"`); without it the VTA DID \
             document has no REST service endpoint to publish"
                .into(),
        );
    }
    // TSP no longer requires DIDComm. `[messaging]` is transport-neutral —
    // both protocols arrive on the same mediator socket — and the DIDComm
    // dispatcher is simply absent from a `--features tsp` build. What TSP
    // requires is a *mediator*, since `#tsp` names one; without `[messaging]`
    // the transport is enabled in config and no service entry is published,
    // exactly as DIDComm has always degraded.
    // A binary built without the `tsp` feature has no TSP dispatcher (the
    // inbound half lives behind that flag), so `services.tsp = true` would
    // advertise `#tsp` — the *first* entry a peer matching on transport
    // preference picks — for a transport this VTA cannot answer on. The
    // interactive wizard handles this by not offering the option; the
    // declarative path has to say it out loud.
    #[cfg(not(feature = "tsp"))]
    if inputs.services.tsp {
        errors.push(
            "services.tsp = true, but this VTA was built without the `tsp` feature and has \
             no TSP dispatcher — advertising `#tsp` would publish a transport it cannot \
             serve, and TSP-preferring peers would fail rather than fall back to DIDComm. \
             Rebuild with `--features tsp`, or set services.tsp = false"
                .into(),
        );
    }
    if let MessagingInput::CreateMediator {
        context,
        webvh_url,
        ws_url,
        protocols,
        ..
    } = &inputs.messaging
    {
        if context.trim().is_empty() {
            errors.push("messaging.context cannot be empty".into());
        }
        if let Some(protocols) = protocols {
            if protocols.is_empty() {
                errors.push(
                    "messaging.protocols = [] — a mediator that carries nothing is not a \
                     mediator. Remove the key to serve what this VTA advertises, or list \
                     the transports it should serve"
                        .into(),
                );
            }
            if protocols.contains(&Protocol::Rest) {
                errors.push(
                    "messaging.protocols contains \"rest\" — REST is not a mediator transport \
                     (a REST peer is reached directly, with no mediator). Use \"tsp\" and/or \
                     \"didcomm\""
                        .into(),
                );
            }
            // Duplicates would render one service entry twice. Always a
            // mistake, and refused rather than de-duplicated (same call as
            // the VTC's `transports`, #929).
            let mut seen = Vec::new();
            for p in protocols {
                if seen.contains(p) {
                    errors.push(format!(
                        "messaging.protocols lists \"{p}\" more than once; each transport is \
                         advertised exactly once"
                    ));
                } else {
                    seen.push(*p);
                }
            }
            // The `didcomm-mediator` template renders its DIDComm `#service`
            // block unconditionally — only `{SERVICE_TSP}` is a pruning slot.
            // So a `protocols` omitting DIDComm describes a document setup
            // does not mint, and would be believed by nothing.
            if !protocols.contains(&Protocol::Didcomm) {
                errors.push(
                    "messaging.protocols omits \"didcomm\", but the `didcomm-mediator` \
                     template always advertises a DIDComm endpoint — a minted mediator \
                     cannot be TSP-only today. Include \"didcomm\", or point at a TSP-only \
                     mediator with kind = \"existing\""
                        .into(),
                );
            }
        }
        // §3's invariant, on the slice setup can enforce today: the VTA must
        // not advertise a transport its own mediator doesn't carry. Since we
        // are the ones minting that mediator, an explicit `protocols` that
        // omits TSP while the VTA advertises it is a contradiction the
        // operator has to resolve, not something to silently widen.
        if inputs.services.tsp
            && protocols
                .as_ref()
                .is_some_and(|p| !p.contains(&Protocol::Tsp))
        {
            errors.push(
                "services.tsp = true but messaging.protocols omits \"tsp\" — the VTA would \
                 advertise `#tsp` pointing at a mediator whose own DID document says it \
                 does not carry TSP. Add \"tsp\" to messaging.protocols, or set \
                 services.tsp = false"
                    .into(),
            );
        }
        if webvh_url.as_deref().is_some_and(str::is_empty) {
            errors.push(
                "messaging.webvh_url is set to an empty string; either remove the key to default \
                 to messaging.url, or provide a hosting URL"
                    .into(),
            );
        }
        // An explicit `ws_url` is used verbatim (reverse proxies that
        // route the WS upgrade elsewhere); validate its shape here so the
        // failure surfaces at parse time, alongside `webvh_url`, rather
        // than mid-`apply_inputs`. An absent `ws_url` is derived from
        // `url` and validated there.
        if let Some(ws) = ws_url {
            let trimmed = ws.trim();
            if trimmed.is_empty() {
                errors.push(
                    "messaging.ws_url is set to an empty string; either remove the key to \
                     derive it from messaging.url, or provide a ws:// or wss:// endpoint"
                        .into(),
                );
            } else if !(trimmed.starts_with("ws://") || trimmed.starts_with("wss://")) {
                errors.push(format!(
                    "messaging.ws_url '{trimmed}' must start with ws:// or wss://"
                ));
            }
        }
    }
    if let VtaDidInput::CreateWebs { domain, path, .. } = &inputs.vta_did {
        if !inputs.dids.webs_enabled {
            errors.push(
                "vta_did kind = \"create_webs\" needs did:webs turned on: set \
                 `webs_enabled = true` under `[dids]` (did:webs is alpha)"
                    .into(),
            );
        }
        if domain.trim().is_empty() || domain.contains('/') {
            errors.push(format!(
                "vta_did.domain '{domain}' must be a bare domain, e.g. did.example.com"
            ));
        }
        // Without the `webs` feature setup refuses `create_webs` outright.
        #[cfg(feature = "webs")]
        if let Some(path) = path
            && crate::operations::did_webs::check_path(path).is_err()
        {
            errors.push(format!(
                "vta_did.path '{path}' must be `/`-separated segments with no `:` (e.g. nodes)"
            ));
        }
        #[cfg(not(feature = "webs"))]
        let _ = path;
    }
    if let VtaDidInput::CreateWebvh {
        portable,
        pre_rotation_count,
        did_document_file,
        did_log_file,
        signing_key_id,
        ka_key_id,
        key_assurance_level,
        ..
    } = &inputs.vta_did
    {
        match key_assurance_level {
            1 => {}
            2 => {
                // A level-2 identity is not portable and commits exactly one
                // successor update key: refused rather than ignored, for
                // inputs a setup file did not carry too (#3349 review).
                if *portable == Some(true) {
                    errors.push(
                        "vta_did.portable = true has no effect at key_assurance_level = 2 \
                         (the default): add `key_assurance_level = 1` to keep a portable \
                         single-key identity, or remove portable to get level 2"
                            .into(),
                    );
                }
                if *pre_rotation_count != 1 {
                    errors.push(format!(
                        "vta_did.pre_rotation_count = {pre_rotation_count} has no effect at \
                         key_assurance_level = 2 (the default): add `key_assurance_level = 1` \
                         to keep a single-key identity with that many pre-rotated successor \
                         keys, or remove pre_rotation_count to get level 2"
                    ));
                }
                // VTI-KEY-196: a level-2 identity is minted whole from the
                // `vta-key-roles` template; nothing the advanced modes supply
                // (a document shape, a pre-signed log, an existing key) has a
                // place in it.
                for (set, name) in [
                    (did_document_file.is_some(), "did_document_file"),
                    (did_log_file.is_some(), "did_log_file"),
                    (signing_key_id.is_some(), "signing_key_id"),
                    (ka_key_id.is_some(), "ka_key_id"),
                ] {
                    if set {
                        errors.push(format!(
                            "vta_did.{name} cannot be used with key_assurance_level = 2 (the \
                             default): a level-2 VTA's keys and document come from the \
                             `vta-key-roles` template; remove {name}, or set \
                             key_assurance_level = 1"
                        ));
                    }
                }
            }
            n => errors.push(format!(
                "vta_did.key_assurance_level = {n}: a VTA's own did:webvh is created at level 1 \
                 or 2"
            )),
        }
        if *pre_rotation_count > crate::operations::did_webvh::MAX_PRE_ROTATION_COUNT {
            errors.push(format!(
                "vta_did.pre_rotation_count = {pre_rotation_count} is unreasonably large (max {})",
                crate::operations::did_webvh::MAX_PRE_ROTATION_COUNT
            ));
        }
        // The advanced modes are mutually exclusive — each selects a different
        // way of supplying the DID document / keys, and the operations layer
        // rejects more than one of `did_document` / `did_log` / existing-key
        // anyway. Surface the conflict at parse time with a clear message.
        let advanced_modes = usize::from(did_document_file.is_some())
            + usize::from(did_log_file.is_some())
            + usize::from(signing_key_id.is_some());
        if advanced_modes > 1 {
            errors.push(
                "vta_did: at most one of `did_document_file`, `did_log_file`, `signing_key_id` \
                 may be set — they select mutually-exclusive advanced DID-creation modes"
                    .into(),
            );
        }
        if ka_key_id.is_some() && signing_key_id.is_none() {
            errors.push(
                "vta_did.ka_key_id requires vta_did.signing_key_id (the key-agreement key pairs \
                 with an existing signing key)"
                    .into(),
            );
        }
    }
    if let Some(did) = &inputs.admin_did
        && !did.starts_with("did:")
    {
        errors.push(format!(
            "admin_did = {did:?} must be a DID (starts with `did:`)"
        ));
    }
    for s in &inputs.staff {
        if !s.did.starts_with("did:") {
            errors.push(format!(
                "staff.did = {:?} must be a DID (starts with `did:`)",
                s.did
            ));
        }
        if s.context.trim().is_empty() {
            errors.push("staff.context must be a non-empty context id".into());
        }
        if let Some(role) = &s.role
            && crate::acl::Role::parse(role).is_err()
        {
            errors.push(format!(
                "staff.role = {role:?} is not a valid role \
                 (admin/initiator/application/reader/monitor)"
            ));
        }
    }
    if inputs.resolver_url.as_deref().is_some_and(str::is_empty) {
        errors.push(
            "resolver_url is set to an empty string; either remove the key or provide a \
             WebSocket URL (e.g. `ws://resolver.example.com/did/v1/ws`)"
                .into(),
        );
    }
    // `retention_days = 0` would silently disable retention. Reject it
    // so an operator who meant "keep forever" has to think about it
    // explicitly (we don't currently support unbounded retention; the
    // sweeper assumes a positive window).
    if inputs.audit.retention_days == 0 {
        errors.push("audit.retention_days must be > 0 (default is 28)".into());
    }

    // Hardened mode derives the storage key and the JWT key from the master
    // seed; a seed kept in clear beside them gives both away. Refused unless
    // the operator opts in for development, as at boot (SEC-4254, VTI-B067).
    if inputs.hardened.enabled
        && matches!(
            inputs.secrets,
            SecretsBackendInput::ConfigSeed | SecretsBackendInput::Plaintext
        )
        && !std::env::var(crate::hardened_bootstrap::ALLOW_INSECURE_SEED_BACKEND_ENV)
            .is_ok_and(|v| v == "1")
    {
        errors.push(format!(
            "hardened.enabled = true needs a secret-store backend for the master seed \
             (keyring, encrypted_file, aws, gcp, azure, vault, kubernetes), not config_seed or \
             plaintext: anyone who can read a cleartext seed re-derives the storage and JWT \
             keys. For local development only, set {}=1",
            crate::hardened_bootstrap::ALLOW_INSECURE_SEED_BACKEND_ENV
        ));
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "setup file has {} validation error(s):\n  - {}",
            errors.len(),
            errors.join("\n  - ")
        )
        .into())
    }
}

/// The explicit `[secrets] backend` selector matching an operator's wizard
/// choice. Every generated config states its backend outright rather than
/// leaving `create_seed_store` to infer one from which fields are populated
/// — inference cannot express "plaintext" at all on a build with `keyring`
/// compiled in, so the wizard's plaintext option used to silently produce a
/// keyring-backed VTA.
fn backend_selector(input: &SecretsBackendInput) -> SecretBackend {
    match input {
        SecretsBackendInput::Keyring { .. } => SecretBackend::Keyring,
        SecretsBackendInput::ConfigSeed => SecretBackend::ConfigSeed,
        SecretsBackendInput::Aws { .. } => SecretBackend::Aws,
        SecretsBackendInput::Gcp { .. } => SecretBackend::Gcp,
        SecretsBackendInput::Azure { .. } => SecretBackend::Azure,
        SecretsBackendInput::Vault { .. } => SecretBackend::Vault,
        SecretsBackendInput::Kubernetes { .. } => SecretBackend::Kubernetes,
        SecretsBackendInput::Plaintext => SecretBackend::Plaintext,
        SecretsBackendInput::EncryptedFile { .. } => SecretBackend::EncryptedFile,
    }
}

fn secrets_config_from_input(
    input: &SecretsBackendInput,
    ui: &dyn SetupUi,
) -> Result<SecretsConfig, Box<dyn std::error::Error>> {
    let selector = backend_selector(input);
    let mut config = match input {
        SecretsBackendInput::Keyring { service } => {
            #[cfg(not(feature = "keyring"))]
            {
                let _ = service;
                return Err(
                    "keyring backend requested but vta-service was built without the `keyring` feature"
                        .into(),
                );
            }
            #[cfg(feature = "keyring")]
            {
                let mut c = SecretsConfig::default();
                c.keyring_service = service.clone();
                c
            }
        }
        SecretsBackendInput::ConfigSeed => {
            #[cfg(not(feature = "config-seed"))]
            {
                return Err(
                    "config_seed backend requested but vta-service was built without the `config-seed` feature"
                        .into(),
                );
            }
            #[cfg(feature = "config-seed")]
            {
                let mut c = SecretsConfig::default();
                c.seed = Some(String::new()); // populated with hex(seed) by caller
                c
            }
        }
        SecretsBackendInput::Aws {
            region,
            secret_name,
        } => {
            #[cfg(not(feature = "aws-secrets"))]
            {
                let _ = (region, secret_name);
                return Err(
                    "aws backend requested but vta-service was built without the `aws-secrets` feature"
                        .into(),
                );
            }
            #[cfg(feature = "aws-secrets")]
            {
                let mut c = SecretsConfig::default();
                c.aws_secret_name = Some(secret_name.clone());
                c.aws_region = region.clone();
                c
            }
        }
        SecretsBackendInput::Gcp {
            project,
            secret_name,
        } => {
            #[cfg(not(feature = "gcp-secrets"))]
            {
                let _ = (project, secret_name);
                return Err(
                    "gcp backend requested but vta-service was built without the `gcp-secrets` feature"
                        .into(),
                );
            }
            #[cfg(feature = "gcp-secrets")]
            {
                let mut c = SecretsConfig::default();
                c.gcp_project = Some(project.clone());
                c.gcp_secret_name = Some(secret_name.clone());
                c
            }
        }
        SecretsBackendInput::Azure {
            vault_url,
            secret_name,
        } => {
            #[cfg(not(feature = "azure-secrets"))]
            {
                let _ = (vault_url, secret_name);
                return Err(
                    "azure backend requested but vta-service was built without the `azure-secrets` feature"
                        .into(),
                );
            }
            #[cfg(feature = "azure-secrets")]
            {
                let mut c = SecretsConfig::default();
                c.azure_vault_url = Some(vault_url.clone());
                c.azure_secret_name = Some(secret_name.clone());
                c
            }
        }
        SecretsBackendInput::Vault {
            addr,
            secret_path,
            kv_mount,
            secret_key,
            namespace,
            auth_method,
            k8s_role,
            k8s_mount,
            k8s_jwt_path,
            token,
            approle_role_id,
            approle_secret_id,
            approle_mount,
            skip_verify,
        } => {
            #[cfg(not(feature = "vault-secrets"))]
            {
                let _ = (
                    addr,
                    secret_path,
                    kv_mount,
                    secret_key,
                    namespace,
                    auth_method,
                    k8s_role,
                    k8s_mount,
                    k8s_jwt_path,
                    token,
                    approle_role_id,
                    approle_secret_id,
                    approle_mount,
                    skip_verify,
                );
                return Err(
                    "vault backend requested but vta-service was built without the `vault-secrets` feature"
                        .into(),
                );
            }
            #[cfg(feature = "vault-secrets")]
            {
                let mut c = SecretsConfig::default();
                c.vault_addr = Some(addr.clone());
                c.vault_secret_path = Some(secret_path.clone());
                c.vault_kv_mount = kv_mount.clone();
                c.vault_secret_key = secret_key.clone();
                c.vault_namespace = namespace.clone();
                c.vault_auth_method = auth_method.clone();
                c.vault_k8s_role = k8s_role.clone();
                c.vault_k8s_mount = k8s_mount.clone();
                c.vault_k8s_jwt_path = k8s_jwt_path.clone();
                c.vault_token = token.clone();
                c.vault_approle_role_id = approle_role_id.clone();
                c.vault_approle_secret_id = approle_secret_id.clone();
                c.vault_approle_mount = approle_mount.clone();
                c.vault_skip_verify = *skip_verify;
                c
            }
        }
        SecretsBackendInput::Kubernetes {
            secret_name,
            namespace,
            secret_key,
        } => {
            #[cfg(not(feature = "k8s-secrets"))]
            {
                let _ = (secret_name, namespace, secret_key);
                return Err(
                    "kubernetes backend requested but vta-service was built without the `k8s-secrets` feature"
                        .into(),
                );
            }
            #[cfg(feature = "k8s-secrets")]
            {
                let mut c = SecretsConfig::default();
                c.k8s_secret_name = Some(secret_name.clone());
                c.k8s_namespace = namespace.clone();
                c.k8s_secret_key = secret_key.clone();
                c
            }
        }
        SecretsBackendInput::Plaintext => {
            say!(ui);
            say!(
                ui,
                "\x1b[1;33mWARNING: plaintext seed storage selected. NOT for production.\x1b[0m"
            );
            say!(ui);
            // The plaintext fallback in `create_seed_store` is an explicit
            // opt-in (P0.9) — without `allow_plaintext = true` it errors
            // rather than silently writing the master seed in clear. Since
            // the operator deliberately chose plaintext here, set the flag so
            // the seed store can be created during setup *and* the booted VTA
            // can re-open it. The flag is serialized into `[secrets]` in the
            // generated config.toml, so plaintext deployments stay runnable.
            //
            // `allow_plaintext` is only the *permission*; `backend` below is
            // what actually selects plaintext over the compiled-in keyring.
            let mut c = SecretsConfig::default();
            c.allow_plaintext = true;
            c
        }
        SecretsBackendInput::EncryptedFile { path, kek } => {
            let mut encrypted = vti_secrets::EncryptedFileConfig::new(kek.clone());
            encrypted.path = path.clone();
            let mut c = SecretsConfig::default();
            c.encrypted_file = Some(encrypted);
            c
        }
    };
    config.backend = Some(selector);
    Ok(config)
}

fn scratch_config_for_seed_store(
    data_dir: PathBuf,
    secrets: SecretsConfig,
    config_path: PathBuf,
) -> AppConfig {
    AppConfig {
        trusted_presentation_verifiers: Vec::new(),
        credential_holder_did: None,
        vta_did: None,
        vta_name: None,
        public_url: None,
        server: ServerConfig::default(),
        log: LogConfig::default(),
        store: StoreConfig { data_dir },
        fjall: Default::default(),
        services: ServicesConfig::default(),
        webauthn: Default::default(),
        dids: Default::default(),
        messaging: None,
        mediator_readiness: Default::default(),
        auth: AuthConfig::default(),
        audit: Default::default(),
        vault: Default::default(),
        app_state: Default::default(),
        witness: Default::default(),
        notifications: Default::default(),
        collection: Default::default(),
        calendar: Default::default(),
        hcp: Default::default(),
        policy: Default::default(),
        secrets,
        tee: Default::default(),
        hardened: Default::default(),
        resolver_url: None,
        did_cache: Default::default(),
        crypto: Default::default(),
        config_path,
        unknown_keys: Vec::new(),
        retired: Vec::new(),
        effective_config_digest: None,
        effective_config_view: None,
    }
}

/// Mint a `did:key` for the VTA identity using a BIP-32-derived Ed25519
/// key from the active seed. Stores only the Ed25519 signing record at
/// `{did}#key-0`; the X25519 key-agreement secret is curve-converted
/// from Ed25519 at runtime (per the `did:key` spec) so a separate
/// `#key-1` record would be a misleading second source of truth. No
/// external hosting needed — `did:key` is self-resolving.
pub(crate) async fn create_vta_did_key(
    context_id: &str,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    seed_store: &dyn SeedStore,
    ui: &dyn SetupUi,
) -> Result<String, Box<dyn std::error::Error>> {
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    use vti_common::slip10::{DerivationPath, ExtendedSigningKey};

    use crate::keys;
    use crate::keys::seeds::{get_active_seed_id, load_seed_bytes};
    use vta_sdk::keys::KeyType as SdkKeyType;

    let active_seed_id = get_active_seed_id(keys_ks).await?;
    let seed = load_seed_bytes(keys_ks, seed_store, Some(active_seed_id)).await?;

    // Load context to get base derivation path
    let ctx = crate::contexts::get_context(contexts_ks, context_id)
        .await
        .map_err(|e| format!("{e}"))?
        .ok_or_else(|| format!("context '{context_id}' not found"))?;

    // Allocate a single BIP-32 path for the Ed25519 signing key. Unlike
    // did:webvh we do NOT allocate a second path for X25519 — it is
    // derived from the Ed25519 key at runtime.
    let signing_path = keys::paths::allocate_path(keys_ks, &ctx.base_path)
        .await
        .map_err(|e| format!("{e}"))?;

    let root = ExtendedSigningKey::from_seed(&seed)
        .map_err(|e| format!("Failed to create BIP-32 root key: {e}"))?;
    let derivation_path: DerivationPath = signing_path
        .parse()
        .map_err(|e| format!("Invalid derivation path: {e}"))?;
    let derived = root
        .derive(&derivation_path)
        .map_err(|e| format!("Key derivation failed: {e}"))?;

    let signing_secret = Secret::generate_ed25519(None, Some(derived.signing_key.as_bytes()));
    let signing_pub = signing_secret
        .get_public_keymultibase()
        .map_err(|e| format!("{e}"))?;

    let did = format!("did:key:{signing_pub}");

    keys::save_key_record(
        keys_ks,
        &format!("{did}#key-0"),
        &signing_path,
        SdkKeyType::Ed25519,
        &signing_pub,
        "VTA signing key",
        Some(context_id),
        Some(active_seed_id),
        vta_sdk::keys::KeyPurpose::DidVerificationMethod,
    )
    .await?;

    // Derive and store sealed-transfer key for bootstrap assertions
    let st = keys::derive_sealed_transfer_key(
        &seed,
        &ctx.base_path,
        "VTA sealed-transfer producer-assertion key",
        keys_ks,
    )
    .await?;
    keys::save_sealed_transfer_key_record(
        &did,
        &st,
        keys_ks,
        Some(context_id),
        Some(active_seed_id),
    )
    .await?;

    say!(ui, "  Created DID: {did}");

    Ok(did)
}

/// Where a self-registering VTA's DID goes on its host: the domain, and the
/// did-management path (`/`-separated, no surrounding slashes).
fn hosting_slot(url: &str) -> Result<(String, String), Box<dyn std::error::Error>> {
    let parsed = Url::parse(url).map_err(|e| format!("invalid DID URL {url:?}: {e}"))?;
    // https, or http to a loopback host (a local DID hosting service in
    // development) — the same rule the outbound transport applies.
    if parsed.scheme() != "https" && !vta_sdk::protocol::matching::is_https_or_loopback(url) {
        return Err(format!(
            "vta_did.url {url:?} must be https:// (or http:// to a loopback host) to register \
             with a DID hosting service"
        )
        .into());
    }
    let domain = parsed
        .host_str()
        .ok_or_else(|| format!("vta_did.url {url:?} has no host"))?;
    let domain = match parsed.port() {
        Some(port) => format!("{domain}:{port}"),
        None => domain.to_string(),
    };
    let path = parsed
        .path()
        .trim_matches('/')
        .trim_end_matches("did.jsonl")
        .trim_matches('/')
        .to_string();
    if path.is_empty() {
        return Err(format!(
            "vta_did.url {url:?} needs a path under one of the host's self-registration \
             prefixes (e.g. https://{domain}/agents/my-vta)"
        )
        .into());
    }
    Ok((domain, path))
}

/// Whether `path` sits under `prefix`, on whole `/`-separated segments: `agents`
/// admits `agents/vta-1`, never `agentsx/vta-1` or `agents` itself.
fn path_under_prefix(path: &str, prefix: &str) -> bool {
    let prefix = prefix.trim_matches('/');
    path.strip_prefix(prefix)
        .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1)
}

/// Refuse, before minting, a registration the host has said it would refuse:
/// a domain it does not open to invite holders, or a path outside the
/// domain's prefixes. Reads the host's `server/info/0.2`.
async fn check_host_admits(
    url: &str,
    hosting: &HostingRegistrationInput,
) -> Result<(), Box<dyn std::error::Error>> {
    let (domain, path) = hosting_slot(url)?;
    let resolver = vta_sdk::resolver::shared_did_resolver_from_env().await?;
    let bridge = crate::didcomm_bridge::DIDCommBridge::placeholder();
    // Nothing is signed yet, so the issuer is only the `recipient` a reply is
    // checked against; there is no identity to claim before the DID exists.
    let client = crate::webvh_host::WebvhHostClient::for_server_offline(
        &hosting.server_did,
        &hosting.server_did,
        &resolver,
        &bridge,
    )
    .await?;
    let info = serde_json::to_value(client.server_info_unsigned().await?)?;
    let terms = info
        .get("selfRegistration")
        .and_then(serde_json::Value::as_array)
        .and_then(|domains| {
            domains
                .iter()
                .find(|d| d.get("domain").and_then(serde_json::Value::as_str) == Some(&domain))
        })
        .ok_or_else(|| {
            format!(
                "the DID hosting service {} does not open {domain} to self-registration",
                hosting.server_did
            )
        })?;
    let admits_invites = terms
        .get("admissions")
        .and_then(serde_json::Value::as_array)
        .is_some_and(|a| a.iter().any(|m| m.as_str() == Some("invite")));
    if !admits_invites {
        return Err(format!("{domain} on this DID hosting service does not admit invites").into());
    }
    if let Some(prefixes) = terms
        .get("pathPrefixes")
        .and_then(serde_json::Value::as_array)
    {
        let prefixes: Vec<&str> = prefixes
            .iter()
            .filter_map(serde_json::Value::as_str)
            .collect();
        if !prefixes.is_empty() && !prefixes.iter().any(|p| path_under_prefix(&path, p)) {
            return Err(format!(
                "path {path:?} is not under any of {domain}'s self-registration prefixes \
                 ({}); use https://{domain}/<prefix>/<name>",
                prefixes.join(", ")
            )
            .into());
        }
    }
    Ok(())
}

/// Register the VTA's freshly minted, serverless `did:webvh` with its host as
/// a stranger admitted by invite: the host opens an account for it and
/// publishes the log, and the local record becomes server-managed, so every
/// later update publishes there.
#[allow(clippy::too_many_arguments)]
async fn register_vta_did_on_host(
    vta_did: &str,
    url: &str,
    hosting: &HostingRegistrationInput,
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    webvh_ks: &KeyspaceHandle,
    plans_ks: &KeyspaceHandle,
    service_state_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    key_engine: &crate::keys::engine::KeyEngine,
    ui: &dyn SetupUi,
) -> Result<(), Box<dyn std::error::Error>> {
    let (domain, _) = hosting_slot(url)?;
    let server_id = hosting
        .server_id
        .clone()
        .unwrap_or_else(|| DEFAULT_HOSTING_SERVER_ID.to_string());

    let now = Utc::now();
    crate::webvh_store::store_server(
        webvh_ks,
        &vta_sdk::webvh::WebvhServerRecord {
            id: server_id.clone(),
            did: hosting.server_did.clone(),
            label: Some("DID hosting (self-registered)".into()),
            created_at: std::time::SystemTime::from(now),
            updated_at: std::time::SystemTime::from(now),
        },
    )
    .await?;

    // The VTA signs as the DID it presents — its did:scid when `[dids]` says
    // so — with the key its own log names for `authentication`.
    let bridge = Arc::new(
        crate::didcomm_bridge::DIDCommBridge::signing_only(
            Some(vta_did),
            keys_ks,
            imported_ks,
            contexts_ks,
            Some(webvh_ks),
            None,
            key_engine,
            audit,
        )
        .await
        .map_err(|e| format!("load the VTA's signing key to register it: {e}"))?,
    );
    let resolver = vta_sdk::resolver::shared_did_resolver_from_env().await?;
    let deps = operations::did_webvh::WebvhDeps {
        delete_cascade: None,
        keys_ks,
        imported_ks,
        contexts_ks,
        webvh_ks,
        plans_ks,
        webs_ks: None,
        audit,
        key_engine,
        did_resolver: &resolver,
        didcomm_bridge: &bridge,
        #[cfg(feature = "tsp")]
        tsp: None,
    };
    // The local record is keyed by the log's did:webvh, whichever form the
    // VTA presents.
    let record_did = if vta_sdk::did_scid::is_scid(vta_did) {
        vta_sdk::did_scid::webvh_did(vta_did)
            .ok_or_else(|| format!("{vta_did} names no did:webvh log"))?
    } else {
        vta_did.to_string()
    };
    let referral =
        (hosting.referral_via.is_some() || hosting.referral_label.is_some()).then(|| {
            crate::webvh_host::AccountReferral {
                via: hosting.referral_via.clone(),
                label: hosting.referral_label.clone(),
            }
        });
    let auth = vti_common::auth::AuthClaims::unsafe_local_cli_super_admin("setup");
    let result = operations::did_webvh::register_did_with_server(
        &deps,
        &auth,
        operations::did_webvh::RegisterDidWithServerParams {
            did: record_did,
            server_id: server_id.clone(),
            force: false,
            domain: Some(domain.clone()),
            admission: Some(crate::webvh_host::AccountAdmission::Invite {
                token: hosting.invite_token.clone(),
                claim_code: hosting.claim_code.clone(),
            }),
            referral,
        },
        Some(vta_did),
        "setup",
    )
    .await
    .map_err(|e| format!("register the VTA DID with {}: {e}", hosting.server_did))?;
    // What the running VTA renews from (`hosting_account`). Written only once
    // the host has committed the account.
    crate::hosting_account::store(
        service_state_ks,
        &crate::hosting_account::HostingAccountRecord::registered(
            &server_id,
            &hosting.server_did,
            &domain,
            result
                .account
                .as_ref()
                .map(serde_json::to_value)
                .transpose()?,
        ),
    )
    .await?;
    say!(
        ui,
        "  Registered with DID hosting service {} on {domain}{}",
        hosting.server_did,
        match result.account.as_ref().map(|a| &a.state) {
            Some(state) => format!(" (account {state:?})"),
            None => String::new(),
        }
    );
    Ok(())
}

/// Mint a `did:webvh` via the operations layer with no interactive
/// prompts. Equivalent to the interactive `build_wizard_did` in "simple
/// mode" with all advanced options off.
#[allow(clippy::too_many_arguments)]
async fn create_simple_webvh_did(
    label: &str,
    context_id: &str,
    url: &str,
    portable: bool,
    pre_rotation_count: u32,
    additional_services: Option<Vec<serde_json::Value>>,
    add_mediator_service: bool,
    template: Option<String>,
    template_vars: HashMap<String, serde_json::Value>,
    is_vta_identity: bool,
    did_method: Option<vta_sdk::did_scid::DidMethod>,
    advanced: AdvancedWebvhOptions,
    ui: &dyn SetupUi,
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    webvh_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    did_templates_ks: &KeyspaceHandle,
    key_engine: &crate::keys::engine::KeyEngine,
    config: &AppConfig,
) -> Result<String, Box<dyn std::error::Error>> {
    let parsed = Url::parse(url).map_err(|e| format!("invalid DID URL {url:?}: {e}"))?;
    let webvh_url =
        WebVHURL::parse_url(&parsed).map_err(|e| format!("invalid webvh URL {url:?}: {e}"))?;
    let url_str = webvh_url
        .get_http_url(None)
        .map_err(|e| format!("{e}"))?
        .to_string();

    // Setup runs before any caller exists to authenticate: the process that
    // holds the store and the seed is the operator (see the trust model on
    // `unsafe_local_cli_super_admin`). The `setup` feature carries
    // `vti-common/cli-synthesis` for exactly this, and enclave builds leave it off.
    let auth = vti_common::auth::AuthClaims::unsafe_local_cli_super_admin("setup");
    let did_resolver = vta_sdk::resolver::shared_did_resolver_from_env().await?;
    let no_bridge: Arc<crate::didcomm_bridge::DIDCommBridge> =
        Arc::new(crate::didcomm_bridge::DIDCommBridge::placeholder());

    let params = CreateDidWebvhParams {
        context_id: context_id.to_string(),
        server_id: None,
        url: Some(url_str),
        // Serverless (`server_id: None`) ignores `path_mode`.
        path_mode: vta_sdk::protocols::did_management::create::WebvhPathMode::default(),
        domain: None,
        label: Some(label.to_string()),
        portable,
        add_mediator_service,
        // The setup path builds its own `#tsp` entry into
        // `additional_services` (`build_vta_additional_services`), which is
        // where the REST entry comes from too. Asking for a second one here
        // would be redundant — and `with_tsp_service` would decline it anyway,
        // since a caller-supplied `TSPTransport` wins.
        add_tsp_service: Some(false),
        additional_services,
        pre_rotation_count,
        did_document: advanced.did_document,
        did_log: advanced.did_log,
        set_primary: true,
        // The wizard passes a template name, not a pre-rendered document,
        // so the operation derives and renders in one place.
        pre_derived: None,
        signing_key_id: advanced.signing_key_id,
        ka_key_id: advanced.ka_key_id,
        template,
        template_context: None,
        template_vars,
        is_vta_identity,
        did_method,
        scid_also_known_as: None,
    };

    let deps = operations::did_webvh::CreateDidWebvhDeps {
        keys_ks,
        imported_ks,
        contexts_ks,
        webvh_ks,
        did_templates_ks,
        audit,
        key_engine,
        config,
        did_resolver: &did_resolver,
        didcomm_bridge: &no_bridge,
        acl_ks: None,
        // Offline: no mediator socket to lend, so the seam cannot choose
        #[cfg(feature = "tsp")]
        tsp: None,
    };
    let result = operations::did_webvh::create_did_webvh(&deps, &auth, params, "setup")
        .await
        .map_err(|e| format!("{e}"))?;

    // A DID presented as its did:scid is given out — as `vta_did`, as a
    // mediator DID — with the `src` a recipient needs to resolve it
    // (VTI-KEY-163); its identity is the bare DID before `?src=`.
    let final_did = match (&result.did_method, &result.scid_did_url) {
        (Some(vta_sdk::did_scid::DidMethod::Scid), Some(url)) => url.clone(),
        _ => result.did.clone(),
    };
    say!(ui, "  Created DID: {final_did}");
    if let Some(ref webvh_did) = result.webvh_did
        && *webvh_did != final_did
    {
        say!(ui, "  Log:         {webvh_did}");
    }

    // Persist the did.jsonl so operators can re-publish or audit later. The UI
    // picks the destination: `--from` (SilentUi) writes the canonical in-store
    // location (`<data_dir>/did-logs/<label>-did.jsonl`); the interactive
    // wizard prompts. `None` skips the write entirely.
    if let Some(ref log_entry) = result.log_entry {
        let canonical = config
            .store
            .data_dir
            .join("did-logs")
            .join(format!("{label}-did.jsonl"));
        if let Some(log_path) = ui.did_log_path(label, &canonical) {
            if let Some(parent) = log_path.parent() {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(&log_path, log_entry)?;
            say!(ui, "  DID log:     {}", log_path.display());
        }
    }

    Ok(final_did)
}

/// The services a level-2 VTA's own document advertises: exactly a level-1
/// VTA's (`#tsp` and `#vta-rest` from [`super::build_vta_additional_services`],
/// `#vta-didcomm` at the mediator when this VTA speaks DIDComm), in the
/// canonical order (TSP > DIDComm > REST), with the hybrid post-quantum
/// DIDComm profile accepted when `pq_hybrid` (the VTA holds the ML-KEM-1024
/// key it is minted with, loaded at boot; `did_webvh::pq_accept`).
pub(crate) fn own_level2_services(
    services: &crate::config::ServicesConfig,
    public_url: Option<&str>,
    mediator_did: Option<&str>,
    didcomm: bool,
    pq_hybrid: bool,
) -> Vec<serde_json::Value> {
    let mut list = super::build_vta_additional_services(services, public_url, mediator_did)
        .unwrap_or_default();
    if didcomm && let Some(mediator) = mediator_did {
        list.push(json!({
            "id": "{DID}#vta-didcomm",
            "type": "DIDCommMessaging",
            "serviceEndpoint": [{
                "accept": ["didcomm/v2"],
                "uri": mediator,
            }],
        }));
    }
    let mut doc = json!({ "service": list });
    crate::operations::protocol::document::sort_services_canonical(&mut doc);
    if pq_hybrid {
        vta_sdk::did_templates::set_pq_hybrid_accept(&mut doc, true);
    }
    match doc["service"].take() {
        serde_json::Value::Array(list) => list,
        _ => Vec::new(),
    }
}

/// What setup tells the operator about a level-2 VTA's peers: shown, never
/// a refusal (the default is level 2 by the user's decision of 2026-12-16).
pub(crate) const LEVEL_TWO_PEER_WARNING: &str = "  \
    Note: this VTA's credentials and attestations carry an ML-DSA-44 + Ed25519 proof set,\n  \
    which a peer verifies only with vta-sdk 0.112.0 or later (#3328). Its mediator must\n  \
    run such an SDK too. key_assurance_level = 1 (in the wizard: Level 1) keeps the\n  \
    single-key layout older peers verify. Provisioning an integration from a level-2\n  \
    VTA needs a super-admin.";

/// Mint this VTA's own did:webvh at key assurance level 2 (VTI-KEY-196)
/// through `did_webvh::key_roles::create_own_identity`, on the first-boot
/// authority only setup holds (VTI-VTA-008), and keep its log as level 1's
/// is kept.
#[allow(clippy::too_many_arguments)]
async fn create_vta_did_webvh_level2(
    url: &str,
    services: Vec<serde_json::Value>,
    ml_kem: bool,
    keys_ks: &KeyspaceHandle,
    imported_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    webvh_ks: &KeyspaceHandle,
    plans_ks: &KeyspaceHandle,
    did_templates_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    key_engine: &crate::keys::engine::KeyEngine,
    config: &AppConfig,
    ui: &dyn SetupUi,
) -> Result<String, Box<dyn std::error::Error>> {
    use crate::operations::did_webvh::key_roles::{OwnKeyRoleIdentity, create_own_identity};

    say!(
        ui,
        "\n  Creating the VTA's own did:webvh at key assurance level 2..."
    );
    let did_resolver = vta_sdk::resolver::shared_did_resolver_from_env().await?;
    let no_bridge: Arc<crate::didcomm_bridge::DIDCommBridge> =
        Arc::new(crate::didcomm_bridge::DIDCommBridge::placeholder());
    let deps = operations::did_webvh::CreateDidWebvhDeps {
        keys_ks,
        imported_ks,
        contexts_ks,
        webvh_ks,
        did_templates_ks,
        audit,
        key_engine,
        config,
        did_resolver: &did_resolver,
        didcomm_bridge: &no_bridge,
        acl_ks: None,
        #[cfg(feature = "tsp")]
        tsp: None,
    };
    let authority = super::FirstBootAuthority::setup();
    let created = create_own_identity(
        &deps,
        plans_ks,
        &authority,
        OwnKeyRoleIdentity::new(url, services, ml_kem),
    )
    .await
    .map_err(|e| format!("create the VTA's level-2 did:webvh: {e}"))?;

    say!(ui, "  Created DID: {}", created.did);
    if created.webvh_did != created.did {
        say!(ui, "  Log:         {}", created.webvh_did);
    }
    say!(
        ui,
        "  Key assurance level 2: separate attestation, operational, messaging and update keys."
    );
    say!(ui, "{}", LEVEL_TWO_PEER_WARNING);

    let canonical = config.store.data_dir.join("did-logs").join("VTA-did.jsonl");
    if let Some(log_path) = ui.did_log_path("VTA", &canonical) {
        if let Some(parent) = log_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&log_path, &created.log_entry)?;
        say!(ui, "  DID log:     {}", log_path.display());
    }
    Ok(created.did)
}

/// The id setup registers a did:webs VTA's hosting server under.
#[cfg(feature = "webs")]
use crate::operations::did_webs::DEFAULT_OWN_IDENTITY_SERVER_ID as DEFAULT_WEBS_SERVER_ID;

/// Mint this VTA's own did:webs at setup (`operations::did_webs::
/// create_own_identity`): register its hosting server, then create a key-role
/// identity in the `vta` context, its primary DID, recorded unpublished — the
/// first boot registers it at the host on its own authority
/// (`operations::did_webs::publish_own_identity`).
#[cfg(feature = "webs")]
#[allow(clippy::too_many_arguments)]
async fn create_vta_did_webs(
    server_did: &str,
    domain: &str,
    path: Option<&str>,
    server_id: &str,
    additional_services: Vec<serde_json::Value>,
    add_mediator_service: bool,
    keys_ks: &KeyspaceHandle,
    contexts_ks: &KeyspaceHandle,
    webvh_ks: &KeyspaceHandle,
    webs_ks: &KeyspaceHandle,
    audit: &vta_audit::SharedAuditSink,
    key_engine: &crate::keys::engine::KeyEngine,
    config: &AppConfig,
    ui: &dyn SetupUi,
) -> Result<String, Box<dyn std::error::Error>> {
    use crate::operations::did_webs::{OwnWebsIdentity, WebsDeps, create_own_identity};

    let did_resolver = vta_sdk::resolver::shared_did_resolver_from_env().await?;
    let deps = WebsDeps {
        keys_ks,
        contexts_ks,
        webvh_ks,
        webs_ks,
        did_templates_ks: None,
        acl_ks: None,
        audit,
        key_engine,
        config,
        did_resolver: &did_resolver,
        identity_secrets: None,
    };
    // The same create a TEE VTA's first boot runs (`tee_webs`).
    let mut spec = OwnWebsIdentity::new(server_did, domain, "cli:setup");
    spec.server_id = server_id.to_string();
    spec.path = path.map(str::to_string);
    spec.additional_services = additional_services;
    spec.add_mediator_service = add_mediator_service;
    let created = create_own_identity(&deps, spec, "setup")
        .await
        .map_err(|e| format!("{e}"))?;
    say!(
        ui,
        "  Created DID: {} (published at first boot)",
        created.did
    );
    Ok(created.did)
}

/// Refuse a setup-seeded ACL subject whose key is a DID document's key this
/// VTA already holds (the VTA's own DID is minted before the admin is seeded).
async fn refuse_a_did_documents_key(
    store: &Store,
    subject: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let keys_ks = store.keyspace(crate::keyspaces::KEYS)?;
    let audit = vta_audit::shared_keyspace_sink(store.keyspace(crate::keyspaces::AUDIT)?);
    crate::operations::acl_subject::refuse_a_did_documents_key(
        &keys_ks,
        &audit,
        "cli:setup-from-file",
        subject,
        "setup",
    )
    .await?;
    Ok(())
}

/// Seed the first super-admin and seal the VTA. Library counterpart to
/// `vta bootstrap-admin --did <X>`.
///
/// Refuses to proceed if a seal or any super-admin already exists — for the
/// non-interactive setup flow this should never trip (we just initialised
/// the store), and tripping it indicates a bug or a corrupt re-run.
async fn seed_initial_admin(
    data_dir: &Path,
    did: &str,
    label: Option<String>,
    storage_key: Option<[u8; 32]>,
) -> Result<(), Box<dyn std::error::Error>> {
    use crate::{acl, seal};

    let store = Store::open(&StoreConfig {
        data_dir: data_dir.to_path_buf(),
    })?
    .with_layouts(crate::keyspaces::layouts::LAYOUTS);
    if let Some(key) = storage_key {
        vta_support::store_format::seal(&store, key).await?;
    }
    let acl_ks = store.keyspace(crate::keyspaces::ACL)?;

    if let Some(existing) = seal::get_seal(&acl_ks).await? {
        return Err(format!(
            "VTA is already sealed (by {} on {}); cannot seed admin during setup",
            existing.sealed_by,
            vta_sdk::tt_time::display_utc(existing.sealed_at)
        )
        .into());
    }

    let entries = acl::list_acl_entries(&acl_ks).await?;
    let existing_super_admins: Vec<_> = entries.iter().filter(|e| e.is_super_admin()).collect();
    if !existing_super_admins.is_empty() {
        return Err(format!(
            "found {} existing super admin(s); refusing to seed another during setup",
            existing_super_admins.len()
        )
        .into());
    }

    // Never a DID document's key as the admin's credential (VTI-KEY-021).
    refuse_a_did_documents_key(&store, did).await?;
    let entry = acl::AclEntry::new(did, acl::Role::Admin, "cli:setup-from-file").with_label(label);
    if acl::create_acl_entry_if_absent(&acl_ks, &entry, None)
        .await?
        .is_err()
    {
        return Err(format!(
            "an ACL entry already exists for {did}; refusing to replace it during setup"
        )
        .into());
    }
    let _seal_record = seal::seal(&acl_ks, did).await?;
    store.persist().await?;
    Ok(())
}

/// Provision enterprise staff: for each entry, create its context (+ initial
/// `ContextPolicy`) and seed a context-scoped ACL row. Separation of duty — the
/// owner (super-admin) sets the guardrail; the staff entry is bounded by it.
/// No-op when no staff are configured. Setup runs once on a fresh store, so this
/// does not attempt idempotency: a duplicate context id surfaces as an error.
async fn seed_staff(
    data_dir: &Path,
    staff: &[StaffProvision],
    storage_key: Option<[u8; 32]>,
    ui: &dyn SetupUi,
) -> Result<(), Box<dyn std::error::Error>> {
    if staff.is_empty() {
        return Ok(());
    }
    use crate::acl;

    let store = Store::open(&StoreConfig {
        data_dir: data_dir.to_path_buf(),
    })?
    .with_layouts(crate::keyspaces::layouts::LAYOUTS);
    if let Some(key) = storage_key {
        vta_support::store_format::seal(&store, key).await?;
    }
    let contexts_ks = store.keyspace(crate::keyspaces::CONTEXTS)?;
    let acl_ks = store.keyspace(crate::keyspaces::ACL)?;

    for s in staff {
        let name = s.label.clone().unwrap_or_else(|| s.context.clone());
        let mut record = crate::contexts::create_context(&contexts_ks, &s.context, &name).await?;
        if let Some(policy) = &s.context_policy {
            record.context_policy = Some(policy.clone());
            crate::contexts::store_context(&contexts_ks, &record).await?;
        }

        let role = match s.role.as_deref() {
            Some(r) => acl::Role::parse(r)?,
            None => acl::Role::Application,
        };
        say!(
            ui,
            "  Staff:    {} → context `{}` ({role:?})",
            s.did,
            s.context
        );
        // Never a DID document's key as the staff member's credential (VTI-KEY-021).
        refuse_a_did_documents_key(&store, &s.did).await?;
        let entry = acl::AclEntry::new(&s.did, role, "cli:setup-from-file")
            .with_contexts(vec![s.context.clone()])
            .with_label(s.label.clone());
        if acl::create_acl_entry_if_absent(&acl_ks, &entry, None)
            .await?
            .is_err()
        {
            return Err(format!(
                "an ACL entry already exists for {}; refusing to replace it during setup",
                s.did
            )
            .into());
        }
    }
    store.persist().await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse as `vta setup --from` does (`parse_setup_inputs`), so an unset
    /// `key_assurance_level` beside a level-1 setting reads as level 1.
    fn parse(toml_str: &str) -> Result<WizardInputs, Box<dyn std::error::Error>> {
        Ok(parse_setup_inputs(toml_str)?)
    }

    #[test]
    fn staff_section_parses_with_inline_context_policy() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"

            [secrets]
            backend = "keyring"

            [[staff]]
            did     = "did:key:z6MkStaff"
            context = "sales"
            label   = "Sales"
            role    = "application"

            [staff.context_policy]
            export_allowed    = false
            trusted_verifiers = ["did:web:partner.example"]
        "#;
        let inputs = parse(raw).expect("parse staff");
        assert_eq!(inputs.staff.len(), 1);
        let s = &inputs.staff[0];
        assert_eq!(s.did, "did:key:z6MkStaff");
        assert_eq!(s.context, "sales");
        assert_eq!(s.role.as_deref(), Some("application"));
        let pol = s.context_policy.as_ref().unwrap();
        assert!(!pol.allows_export());
        assert!(pol.allows_verifier("did:web:partner.example"));
        assert!(!pol.allows_verifier("did:web:other"));
    }

    #[tokio::test]
    async fn seed_staff_creates_context_policy_and_scoped_entry() {
        let dir = tempfile::tempdir().unwrap();
        let staff = vec![StaffProvision {
            did: "did:key:z6MkStaff".into(),
            context: "sales".into(),
            label: Some("Sales".into()),
            role: Some("application".into()),
            context_policy: Some(vta_sdk::context_policy::ContextPolicy {
                export_allowed: false,
                ..vta_sdk::context_policy::ContextPolicy::unrestricted()
            }),
        }];
        seed_staff(dir.path(), &staff, None, &super::SilentUi)
            .await
            .expect("seed_staff");

        let store = Store::open(&StoreConfig {
            data_dir: dir.path().to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        let contexts_ks = store.keyspace(crate::keyspaces::CONTEXTS).unwrap();
        let acl_ks = store.keyspace(crate::keyspaces::ACL).unwrap();

        // The context exists and carries the initial policy (export disabled).
        let ctx = crate::contexts::get_context(&contexts_ks, "sales")
            .await
            .unwrap()
            .unwrap();
        assert!(!ctx.context_policy.unwrap().allows_export());

        // The staff member has a context-scoped Application entry — not a
        // super-admin (allowed_contexts is non-empty).
        let entries = crate::acl::list_acl_entries(&acl_ks).await.unwrap();
        let e = entries
            .iter()
            .find(|e| e.did == "did:key:z6MkStaff")
            .expect("staff entry seeded");
        assert_eq!(e.role, crate::acl::Role::Application);
        assert_eq!(e.allowed_contexts, vec!["sales".to_string()]);
        assert!(!e.allowed_contexts.is_empty(), "staff must be scoped");
    }

    /// Seeding never replaces an entry already stored for the DID: the seed is
    /// refused and the existing entry is left exactly as it was.
    #[tokio::test]
    async fn seeding_refuses_to_replace_an_existing_entry() {
        let dir = tempfile::tempdir().unwrap();
        let open = || {
            Store::open(&StoreConfig {
                data_dir: dir.path().to_path_buf(),
            })
            .unwrap()
            .with_layouts(crate::keyspaces::layouts::LAYOUTS)
        };
        let existing = crate::acl::AclEntry::new("did:key:z6MkTaken", crate::acl::Role::Admin, "x")
            .with_contexts(vec!["ops".into()]);
        {
            let store = open();
            let acl_ks = store.keyspace(crate::keyspaces::ACL).unwrap();
            crate::acl::store_acl_entry(&acl_ks, &existing)
                .await
                .unwrap();
            store.persist().await.unwrap();
        }

        let staff = vec![StaffProvision {
            did: "did:key:z6MkTaken".into(),
            context: "sales".into(),
            label: None,
            role: Some("reader".into()),
            context_policy: None,
        }];
        let err = seed_staff(dir.path(), &staff, None, &super::SilentUi)
            .await
            .expect_err("an existing entry is not replaced");
        assert!(err.to_string().contains("already exists"), "{err}");
        let err = seed_initial_admin(dir.path(), "did:key:z6MkTaken", None, None)
            .await
            .expect_err("an existing entry is not replaced");
        assert!(err.to_string().contains("already exists"), "{err}");

        let store = open();
        let acl_ks = store.keyspace(crate::keyspaces::ACL).unwrap();
        let row = crate::acl::get_acl_entry(&acl_ks, "did:key:z6MkTaken")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(
            serde_json::to_vec(&row).unwrap(),
            serde_json::to_vec(&existing).unwrap()
        );
        assert!(crate::seal::get_seal(&acl_ks).await.unwrap().is_none());
    }

    #[test]
    fn minimal_keyring_inputs_round_trip() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"

            [secrets]
            backend = "keyring"
        "#;
        let inputs = parse(raw).expect("minimal inputs should parse");
        assert!(matches!(
            inputs.secrets,
            SecretsBackendInput::Keyring { .. }
        ));
        assert!(matches!(inputs.messaging, MessagingInput::Skip));
        assert!(matches!(inputs.vta_did, VtaDidInput::Skip));
        assert!(inputs.admin_did.is_none());
    }

    #[test]
    fn plaintext_backend_sets_allow_plaintext_and_selects_itself() {
        // Selecting the plaintext backend must opt in to the plaintext
        // seed-store fallback (P0.9). Otherwise `create_seed_store` errors
        // during setup and the booted VTA can't re-open the seed. The flag
        // is serialized into `[secrets]` in the generated config.toml.
        let secrets = secrets_config_from_input(&SecretsBackendInput::Plaintext, &super::SilentUi)
            .expect("plaintext backend should convert");
        assert!(
            secrets.allow_plaintext,
            "plaintext backend must set allow_plaintext = true"
        );
        // …and `allow_plaintext` alone is not enough. It is a *permission*
        // to fall back, not a request: with `keyring` compiled in (the
        // default) the implicit chain hits the keyring arm first, so an
        // operator who chose "Plaintext file" in the wizard used to get a
        // keyring-backed VTA. The explicit selector is what makes it stick.
        assert_eq!(
            secrets.backend,
            Some(SecretBackend::Plaintext),
            "the wizard must state the backend it was asked for"
        );

        // Both round-trip into the written config.
        let toml_out = toml::to_string(&secrets).expect("secrets config serializes");
        assert!(
            toml_out.contains("allow_plaintext = true"),
            "generated config must carry the flag, got:\n{toml_out}"
        );
        assert!(
            toml_out.contains("backend = \"plaintext\""),
            "generated config must carry the selector, got:\n{toml_out}"
        );
    }

    #[test]
    fn encrypted_file_input_parses_and_lands_in_its_own_table() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"

            [secrets]
            backend = "encrypted_file"
            path = "/var/lib/vta/seed.enc"
            kek = { source = "passphrase", file = "/etc/vta/seed-passphrase" }
        "#;
        let inputs = parse(raw).expect("encrypted_file inputs should parse");
        let secrets =
            secrets_config_from_input(&inputs.secrets, &super::SilentUi).expect("converts");
        assert_eq!(secrets.backend, Some(SecretBackend::EncryptedFile));
        assert!(!secrets.allow_plaintext);
        let toml_out = toml::to_string(&secrets).expect("serializes");
        assert!(
            toml_out.contains("backend = \"encrypted_file\"")
                && toml_out.contains("[encrypted_file")
                && toml_out.contains("/etc/vta/seed-passphrase"),
            "generated config must carry the table, got:\n{toml_out}"
        );
        let back: SecretsConfig = toml::from_str(&toml_out).expect("re-parses");
        assert_eq!(back.encrypted_file, secrets.encrypted_file);

        // An inline passphrase is not a field.
        let inline = raw.replace(
            r#"kek = { source = "passphrase", file = "/etc/vta/seed-passphrase" }"#,
            r#"kek = { source = "passphrase", passphrase = "hunter2" }"#,
        );
        assert!(parse(&inline).is_err());
    }

    #[test]
    fn every_wizard_backend_choice_states_its_selector() {
        // No wizard choice may lean on implicit resolution — that is how
        // plaintext silently became keyring.
        let cases: Vec<(SecretsBackendInput, SecretBackend)> = vec![
            #[cfg(feature = "keyring")]
            (
                SecretsBackendInput::Keyring {
                    service: "vta".into(),
                },
                SecretBackend::Keyring,
            ),
            (SecretsBackendInput::Plaintext, SecretBackend::Plaintext),
            (
                SecretsBackendInput::EncryptedFile {
                    path: None,
                    kek: vti_secrets::KekSource::SystemdCreds {
                        credential: "vta-kek".into(),
                    },
                },
                SecretBackend::EncryptedFile,
            ),
        ];
        for (input, expected) in cases {
            let secrets = secrets_config_from_input(&input, &super::SilentUi).expect("converts");
            assert_eq!(secrets.backend, Some(expected), "for {input:?}");
        }
    }

    /// Register an in-memory keyring so the seed-store step works without an
    /// OS credential store. `set_default_store` is process-global, so it is
    /// installed exactly once for the whole test binary.
    ///
    /// The plaintext backend can't stand in here: with the `keyring` feature
    /// compiled in (the default), `create_seed_store` returns a keyring store
    /// before it ever reaches the plaintext arm.
    #[cfg(feature = "keyring")]
    fn install_mock_keyring() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            let store = keyring_core::mock::Store::new().expect("build mock keyring store");
            keyring_core::set_default_store(store);
        });
    }

    /// The smallest `WizardInputs` that drives `apply_inputs` end-to-end with
    /// no network and no operator interaction: no services, no mediator, no
    /// DID. Each caller gets a distinct keyring service name so concurrent
    /// tests don't share a seed entry.
    #[cfg(feature = "keyring")]
    fn offline_inputs(root: &Path, keyring_service: &str) -> WizardInputs {
        install_mock_keyring();
        WizardInputs {
            config_path: root.join("config.toml"),
            overwrite_config: false,
            vta_name: None,
            public_url: None,
            rest_local_only: false,
            data_dir: root.join("data"),
            data_dir_exists: ExistingDataDirPolicy::default(),
            dids: Default::default(),
            services: ServicesConfig {
                rest: false,
                didcomm: false,
                webauthn: false,
                tsp: false,
            },
            server: ServerConfig::default(),
            log: LogConfig::default(),
            secrets: SecretsBackendInput::Keyring {
                service: keyring_service.to_string(),
            },
            messaging: MessagingInput::Skip,
            vta_did: VtaDidInput::Skip,
            admin_did: None,
            admin_label: None,
            resolver_url: None,
            audit: AuditConfig::default(),
            staff: Vec::new(),
            hardened: Default::default(),
        }
    }

    /// The store a setup under `root` wrote, as the CLI opens it: the storage
    /// key from the configured seed backend (the mock keyring), and the
    /// store's format applied. A VTA's store is always encrypted (D8).
    #[cfg(feature = "keyring")]
    async fn open_setup_store(root: &Path) -> (Store, [u8; 32]) {
        let config = AppConfig::load(Some(root.join("config.toml"))).expect("config");
        let key = crate::cli_store::load_storage_key_for_cli(&config)
            .await
            .expect("storage key")
            .expect("always encrypted");
        let store = Store::open(&config.store)
            .expect("open store")
            .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        vta_support::store_format::apply(&store)
            .await
            .expect("store format");
        (store, key)
    }

    /// The master seed as the store on disk sees it — the seed *record* for
    /// generation 0. Used to prove a wipe produced fresh key material and
    /// that a refusal left the existing material alone.
    #[cfg(feature = "keyring")]
    async fn seed_record_created_at(data_dir: &Path) -> chrono::DateTime<Utc> {
        let (store, key) = open_setup_store(data_dir.parent().expect("setup root")).await;
        let keys_ks = store
            .keyspace(crate::keyspaces::KEYS)
            .expect("keys keyspace")
            .with_encryption(key);
        get_seed_record(&keys_ks, 0)
            .await
            .expect("read seed record")
            .expect("generation 0 must exist after setup")
            .created_at
            .into()
    }

    /// S6: setup makes a did:webs VTA — a key-role identity in the `vta`
    /// context, its primary DID and `vta_did`, with its hosting server
    /// registered — and publishes nothing: first boot does (decision 3).
    #[cfg(all(feature = "keyring", feature = "webs"))]
    #[tokio::test]
    async fn setup_mints_a_key_role_did_webs_vta_for_its_first_boot_to_publish() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut inputs = offline_inputs(dir.path(), "vta-test-webs-identity");
        inputs.dids.webs_enabled = true;
        inputs.vta_did = VtaDidInput::CreateWebs {
            server_did: "did:webvh:QmHost:host.example".into(),
            domain: "did.example.com".into(),
            path: Some("nodes".into()),
            server_id: None,
        };
        apply_inputs(inputs, &SilentUi).await.expect("setup");

        let config = AppConfig::load(Some(dir.path().join("config.toml"))).expect("config");
        let vta_did = config.vta_did.clone().expect("vta_did");
        assert!(
            vta_did.starts_with("did:webs:did.example.com:nodes:"),
            "{vta_did}"
        );
        assert!(config.dids.webs_enabled);

        let (store, key) = open_setup_store(dir.path()).await;
        let webs_ks = store
            .keyspace(crate::keyspaces::WEBS)
            .unwrap()
            .with_encryption(key);
        let webvh_ks = store
            .keyspace(crate::keyspaces::WEBVH)
            .unwrap()
            .with_encryption(key);
        let contexts_ks = store
            .keyspace(crate::keyspaces::CONTEXTS)
            .unwrap()
            .with_encryption(key);
        let record = crate::webs_store::get(&webs_ks, &vta_did)
            .await
            .unwrap()
            .expect("recorded");
        assert!(!record.published, "setup is offline; first boot publishes");
        assert_eq!(record.domain.as_deref(), Some("did.example.com"));
        assert!(record.attestation_key_id.is_some() && record.operational_key_id.is_some());
        let server = crate::webvh_store::get_server(&webvh_ks, &record.server_id)
            .await
            .unwrap()
            .expect("the host is registered");
        assert_eq!(server.did, "did:webvh:QmHost:host.example");
        let ctx = crate::contexts::get_context(&contexts_ks, "vta")
            .await
            .unwrap()
            .expect("vta context");
        assert_eq!(ctx.did.as_deref(), Some(vta_did.as_str()));

        // The VTA would authenticate with its operational key.
        let keys = crate::self_keys::self_keys(&vta_did, Some(&webvh_ks), Some(&webs_ks)).await;
        assert_eq!(
            Some(keys.authentication.record_id.as_str()),
            record.operational_key_id.as_deref()
        );
    }

    /// A setup that names a mediator this VTA speaks DIDComm through and a
    /// REST URL, with the VTA's own did:webvh at `level` (None: the setting
    /// left out).
    #[cfg(feature = "keyring")]
    fn own_webvh_inputs(root: &Path, keyring: &str, level: Option<u8>) -> WizardInputs {
        let mut inputs = offline_inputs(root, keyring);
        inputs.public_url = Some("https://vta.example.com".into());
        inputs.services.rest = true;
        inputs.services.didcomm = true;
        inputs.messaging = MessagingInput::Existing {
            did: "did:webvh:QmMediator:mediator.example.com".into(),
            mediator_host: None,
            setup_acl: false,
        };
        let mut vta_did = json!({
            "kind": "create_webvh",
            "url": "https://vta.example.com/dids/vta",
        });
        if let Some(level) = level {
            vta_did["key_assurance_level"] = json!(level);
        }
        inputs.vta_did = serde_json::from_value(vta_did).expect("vta_did input");
        inputs
    }

    /// The stored first log entry's document and parameters of `did`.
    #[cfg(feature = "keyring")]
    async fn own_log_entry(webvh_ks: &KeyspaceHandle, did: &str) -> serde_json::Value {
        let log_did = crate::webvh_store::log_did_for(webvh_ks, did)
            .await
            .unwrap()
            .unwrap_or_else(|| did.to_string());
        let log = crate::webvh_store::get_did_log(webvh_ks, &log_did)
            .await
            .unwrap()
            .expect("the log is stored");
        let first = log.lines().next().expect("one entry");
        serde_json::from_str(first).expect("a JSON log entry")
    }

    /// VTI-KEY-196, VTI-KEY-197, VTI-KEY-223, VTI-KEY-224, VTI-VTA-008:
    /// `key_assurance_level = 2` mints the VTA's own did:webvh from the
    /// `vta-key-roles` template through the key-role creation path —
    /// attestation (Ed25519 + ML-DSA-44), operational, messaging (X25519 +
    /// ML-KEM-1024, DIDComm being advertised with the hybrid profile) and
    /// update keys, each bound to its role, pre-rotation on, `keyAssurance`
    /// level 2 declared — marks it raised so it is read strictly from the
    /// first boot, and leaves the in-memory own keys the role keys:
    /// operational authenticates, messaging agrees keys.
    #[cfg(feature = "keyring")]
    #[tokio::test]
    async fn setup_mints_a_level_two_did_webvh_vta() {
        let dir = tempfile::tempdir().expect("tempdir");
        let inputs = own_webvh_inputs(dir.path(), "vta-test-level2-webvh", Some(2));
        validate_inputs(&inputs).expect("validates");
        apply_inputs(inputs, &SilentUi).await.expect("setup");

        let config = AppConfig::load(Some(dir.path().join("config.toml"))).expect("config");
        let vta_did = config.vta_did.clone().expect("vta_did");
        assert!(vta_did.starts_with("did:webvh:"), "{vta_did}");

        let (store, key) = open_setup_store(dir.path()).await;
        let webvh_ks = store
            .keyspace(crate::keyspaces::WEBVH)
            .unwrap()
            .with_encryption(key);
        let keys_ks = store
            .keyspace(crate::keyspaces::KEYS)
            .unwrap()
            .with_encryption(key);
        let contexts_ks = store
            .keyspace(crate::keyspaces::CONTEXTS)
            .unwrap()
            .with_encryption(key);

        let entry = own_log_entry(&webvh_ks, &vta_did).await;
        let doc = &entry["state"];
        assert_eq!(doc["keyAssurance"]["level"], 2, "{doc:#}");
        assert!(
            entry["parameters"]["nextKeyHashes"]
                .as_array()
                .is_some_and(|h| h.len() == 1),
            "pre-rotation is on: {entry:#}"
        );
        assert_eq!(entry["parameters"]["portable"], false);
        assert!(
            !doc.to_string().contains("#key-0"),
            "no level-1 convention in a level-2 document: {doc:#}"
        );
        // Linked to its did:scid as `[dids]` says by default (VTI-KEY-166).
        assert!(
            doc["alsoKnownAs"].as_array().is_some_and(|a| a
                .iter()
                .any(|v| v.as_str().is_some_and(|s| s.starts_with("did:scid:")))),
            "{doc:#}"
        );

        // Every key is bound to its role.
        let role_of = |vm: &str| {
            let keys_ks = keys_ks.clone();
            let vm = vm.to_string();
            async move {
                crate::operations::dids::role_keys::binding(&keys_ks, &vm)
                    .await
                    .unwrap()
                    .unwrap_or_else(|| panic!("{vm} is bound"))
                    .role
            }
        };
        let ids = |rel: &str| -> Vec<String> {
            doc[rel]
                .as_array()
                .unwrap_or_else(|| panic!("{rel}: {doc:#}"))
                .iter()
                .map(|v| v.as_str().expect("a reference").to_string())
                .collect()
        };
        let auth = ids("authentication");
        assert_eq!(auth.len(), 1, "{doc:#}");
        assert_eq!(role_of(&auth[0]).await, "operational");
        let assertion = ids("assertionMethod");
        assert_eq!(assertion.len(), 2, "Ed25519 + ML-DSA-44: {doc:#}");
        for vm in &assertion {
            assert_eq!(role_of(vm).await, "attestation");
        }
        let agreement = ids("keyAgreement");
        assert_eq!(agreement.len(), 2, "X25519 + ML-KEM-1024: {doc:#}");
        for vm in &agreement {
            assert_eq!(role_of(vm).await, "messaging");
        }

        // DIDComm with the hybrid profile, then REST, in canonical order.
        let services: Vec<&str> = doc["service"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["type"].as_str().unwrap())
            .collect();
        assert_eq!(services, ["DIDCommMessaging", "VTARest"], "{doc:#}");
        let accept = doc["service"][0]["serviceEndpoint"][0]["accept"].to_string();
        assert!(accept.contains("didcomm/v2;env=pq-hybrid"), "{accept}");

        // Read strictly from the first boot (#3342), and the context holds
        // the identity.
        assert!(
            crate::webvh_store::own_raised(&webvh_ks, &vta_did)
                .await
                .unwrap()
        );
        let ctx = crate::contexts::get_context(&contexts_ks, "vta")
            .await
            .unwrap()
            .expect("vta context");
        assert_eq!(ctx.did.as_deref(), Some(vta_did.as_str()));

        // The own keys the VTA loads: operational authenticates and seals,
        // messaging agrees keys, attestation signs.
        let keys = crate::self_keys::self_keys(&vta_did, Some(&webvh_ks), None).await;
        assert_eq!(keys.authentication.vm_id, auth[0]);
        assert_eq!(keys.key_agreement.expect("messaging").vm_id, agreement[0]);
        assert_eq!(keys.signing.vm_id, assertion[0]);
        let (strict, _) = crate::self_keys::self_keys_strict(&vta_did, Some(&webvh_ks), None)
            .await
            .expect("a strict read of the stored document");
        assert_eq!(strict.authentication.vm_id, auth[0]);
    }

    /// The user's decision of 2026-12-16: the setting left out is level 2 —
    /// a key-role identity, `keyAssurance` declared, the raise marker set.
    #[cfg(feature = "keyring")]
    #[tokio::test]
    async fn the_default_setup_is_level_two() {
        let dir = tempfile::tempdir().expect("tempdir");
        let inputs = own_webvh_inputs(dir.path(), "vta-test-level2-default", None);
        validate_inputs(&inputs).expect("validates");
        apply_inputs(inputs, &SilentUi).await.expect("setup");

        let config = AppConfig::load(Some(dir.path().join("config.toml"))).expect("config");
        let vta_did = config.vta_did.clone().expect("vta_did");
        let (store, key) = open_setup_store(dir.path()).await;
        let webvh_ks = store
            .keyspace(crate::keyspaces::WEBVH)
            .unwrap()
            .with_encryption(key);
        let entry = own_log_entry(&webvh_ks, &vta_did).await;
        let doc = &entry["state"];
        assert_eq!(doc["keyAssurance"]["level"], 2, "{doc:#}");
        assert!(!doc.to_string().contains("#key-0"), "{doc:#}");
        assert!(
            crate::webvh_store::own_raised(&webvh_ks, &vta_did)
                .await
                .unwrap()
        );
    }

    /// `key_assurance_level = 1` is the opt-out: the single-key document
    /// every released SDK verifies, no `keyAssurance`, no raise marker.
    #[cfg(feature = "keyring")]
    #[tokio::test]
    async fn level_one_is_the_explicit_opt_out() {
        let dir = tempfile::tempdir().expect("tempdir");
        let inputs = own_webvh_inputs(dir.path(), "vta-test-level1-optout", Some(1));
        apply_inputs(inputs, &SilentUi).await.expect("setup");

        let config = AppConfig::load(Some(dir.path().join("config.toml"))).expect("config");
        let vta_did = config.vta_did.clone().expect("vta_did");
        let (store, key) = open_setup_store(dir.path()).await;
        let webvh_ks = store
            .keyspace(crate::keyspaces::WEBVH)
            .unwrap()
            .with_encryption(key);
        let entry = own_log_entry(&webvh_ks, &vta_did).await;
        let doc = &entry["state"];
        assert!(doc.get("keyAssurance").is_none(), "{doc:#}");
        assert!(doc.to_string().contains("#key-0"), "{doc:#}");
        assert!(
            !crate::webvh_store::own_raised(&webvh_ks, &vta_did)
                .await
                .unwrap()
        );
    }

    /// A did:key dev VTA stays level 1: the level is a setting of
    /// `create_webvh` only, and a did:key VTA's own keys are its one key,
    /// with no raise marker and nothing read from a log.
    #[cfg(feature = "keyring")]
    #[tokio::test]
    async fn a_did_key_vta_stays_level_one() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut inputs = own_webvh_inputs(dir.path(), "vta-test-didkey-level1", Some(2));
        inputs.vta_did = VtaDidInput::CreateDidKey;
        apply_inputs(inputs, &SilentUi).await.expect("setup");

        let config = AppConfig::load(Some(dir.path().join("config.toml"))).expect("config");
        let vta_did = config.vta_did.clone().expect("vta_did");
        assert!(vta_did.starts_with("did:key:z6Mk"), "{vta_did}");
        let (store, key) = open_setup_store(dir.path()).await;
        let webvh_ks = store
            .keyspace(crate::keyspaces::WEBVH)
            .unwrap()
            .with_encryption(key);
        assert!(
            !crate::webvh_store::own_raised(&webvh_ks, &vta_did)
                .await
                .unwrap()
        );
        let keys = crate::self_keys::self_keys(&vta_did, Some(&webvh_ks), None).await;
        assert_eq!(keys.signing.vm_id, keys.authentication.vm_id, "one key");
    }

    /// #3344 review L1: what serde would silently ignore in `[vta_did]` is
    /// refused at parse time, never dropped.
    #[test]
    fn setup_files_refuse_settings_that_would_be_ignored() {
        fn raw_check(raw: &str) -> Result<(), String> {
            let table: toml::Table = toml::from_str(raw).unwrap();
            refuse_ignored_vta_did_keys(table["vta_did"].as_table().unwrap())
        }
        let base = "[vta_did]\n";
        let err = parse_setup_inputs(&format!(
            "{base}kind = \"create_did_key\"\nkey_assurance_level = 2\n"
        ))
        .expect_err("a level on a did:key VTA is refused");
        assert!(err.contains("key_assurance_level"), "{err}");
        assert!(err.contains("always key assurance level 1"), "{err}");
        let err = parse_setup_inputs(&format!("{base}kind = \"skip\"\nurl = \"x\"\n"))
            .expect_err("a field on skip is refused");
        assert!(err.contains("url"), "{err}");
        // What level 2 honours, stated or not, passes the raw check (the rest
        // of the file is the schema's to judge).
        for level in ["", "key_assurance_level = 2\n"] {
            for ok in ["", "portable = false", "pre_rotation_count = 1"] {
                raw_check(&format!(
                    "{base}kind = \"create_webvh\"\nurl = \"https://v.example/\"\n\
                     {level}{ok}\n"
                ))
                .unwrap_or_else(|e| panic!("{level}{ok}: {e}"));
            }
        }
        // Level 1 keeps its settings, stated or by an advanced mode, and a
        // bare did:key passes.
        raw_check(&format!(
            "{base}kind = \"create_webvh\"\nurl = \"https://v.example/\"\nportable = true\n\
             pre_rotation_count = 3\nkey_assurance_level = 1\n"
        ))
        .expect("level 1");
        raw_check(&format!(
            "{base}kind = \"create_webvh\"\nurl = \"https://v.example/\"\nportable = true\n\
             pre_rotation_count = 3\nsigning_key_id = \"k\"\n"
        ))
        .expect("an advanced mode keeps an unset level at 1");
        raw_check(&format!("{base}kind = \"create_did_key\"\n")).expect("bare did:key");
    }

    /// #3349 review S1: `portable = true` or a `pre_rotation_count` other
    /// than 1 has no effect at level 2, so it is refused — whether the level
    /// is stated or the default — and the refusal names both fixes verbatim:
    /// `key_assurance_level = 1` to keep the setting, or removing it for
    /// level 2. A file copied from the old example must choose; it never
    /// quietly becomes level 1, nor quietly loses the setting.
    #[test]
    fn level_one_settings_at_level_two_are_refused_naming_both_fixes() {
        for level in ["", "key_assurance_level = 2\n"] {
            for (extra, field) in [
                ("portable = true", "portable"),
                ("pre_rotation_count = 3", "pre_rotation_count"),
                ("pre_rotation_count = 0", "pre_rotation_count"),
            ] {
                let err = parse_setup_inputs(&format!(
                    "[vta_did]\nkind = \"create_webvh\"\nurl = \"https://v.example/\"\n\
                     {level}{extra}\n"
                ))
                .expect_err(extra);
                assert!(err.contains(extra), "{level}{extra}: {err}");
                assert!(
                    err.contains("add `key_assurance_level = 1` to keep"),
                    "{level}{extra}: {err}"
                );
                assert!(
                    err.contains(&format!("or remove {field} to get level 2")),
                    "{level}{extra}: {err}"
                );
                if level.is_empty() {
                    assert!(err.contains("the default"), "{extra}: {err}");
                }
            }
        }
        // Both at once: one refusal naming both.
        let err = parse_setup_inputs(
            "[vta_did]\nkind = \"create_webvh\"\nurl = \"https://v.example/\"\n\
             portable = true\npre_rotation_count = 2\n",
        )
        .expect_err("both");
        assert!(
            err.contains("portable = true and pre_rotation_count = 2")
                && err.contains("remove portable and pre_rotation_count to get level 2"),
            "{err}"
        );
    }

    /// The refusal reads as a sentence whether the level is stated or the
    /// default: no stray comma before the colon (#3349 review nit).
    #[test]
    fn the_level_two_refusal_reads_exactly() {
        let unset = parse_setup_inputs(
            "[vta_did]\nkind = \"create_webvh\"\nurl = \"https://v.example/\"\n\
             portable = true\n",
        )
        .expect_err("unset level");
        assert_eq!(
            unset,
            "vta_did: portable = true has no effect at key assurance level 2 (the default \
             when key_assurance_level is left out): a level-2 identity is not portable and \
             commits exactly one successor update key. Either add `key_assurance_level = 1` \
             to keep a portable single-key identity, or remove portable to get level 2."
        );
        let stated = parse_setup_inputs(
            "[vta_did]\nkind = \"create_webvh\"\nurl = \"https://v.example/\"\n\
             key_assurance_level = 2\npre_rotation_count = 3\n",
        )
        .expect_err("stated level");
        assert_eq!(
            stated,
            "vta_did: pre_rotation_count = 3 has no effect at key_assurance_level = 2: a \
             level-2 identity is not portable and commits exactly one successor update key. \
             Either add `key_assurance_level = 1` to keep a single-key identity with that \
             many pre-rotated successor keys, or remove pre_rotation_count to get level 2."
        );
    }

    /// Setup's level-1 notice names every advanced-mode field that is set,
    /// `ka_key_id` included (#3349 review nit). `ka_key_id` alone never gets
    /// this far — `validate_inputs` refuses it without `signing_key_id` — so
    /// in practice it is named beside `signing_key_id`.
    #[test]
    fn the_level_one_cause_names_every_advanced_mode_field_set() {
        assert_eq!(
            level_one_cause([false, false, false, false]),
            "key_assurance_level = 1"
        );
        assert_eq!(
            level_one_cause([true, false, false, false]),
            "did_document_file is set, and an advanced mode is level 1 only"
        );
        assert_eq!(
            level_one_cause([false, true, false, false]),
            "did_log_file is set, and an advanced mode is level 1 only"
        );
        assert_eq!(
            level_one_cause([false, false, true, false]),
            "signing_key_id is set, and an advanced mode is level 1 only"
        );
        assert_eq!(
            level_one_cause([false, false, true, true]),
            "signing_key_id and ka_key_id are set, and an advanced mode is level 1 only"
        );
        assert_eq!(
            level_one_cause([false, false, false, true]),
            "ka_key_id is set, and an advanced mode is level 1 only"
        );
    }

    /// The level left out of a setup file is 2, unless the file sets an
    /// advanced mode, which keeps level 1 (those modes cannot be level 2).
    /// An explicit level always wins.
    #[test]
    fn an_unset_level_is_two_unless_an_advanced_mode_asks_for_level_one() {
        let level_of = |extra: &str| -> u8 {
            let raw = format!(
                "config_path = \"/tmp/vta-l/config.toml\"\n\
                 data_dir = \"/tmp/vta-l/data\"\n\
                 [secrets]\nbackend = \"keyring\"\n\
                 [vta_did]\nkind = \"create_webvh\"\n\
                 url = \"https://t.example.com/dids/vta\"\n{extra}\n"
            );
            let inputs = parse_setup_inputs(&raw).unwrap_or_else(|e| panic!("{extra}: {e}"));
            match inputs.vta_did {
                VtaDidInput::CreateWebvh {
                    key_assurance_level,
                    ..
                } => key_assurance_level,
                other => panic!("{other:?}"),
            }
        };
        for (extra, level) in [
            ("", 2),
            ("portable = false", 2),
            ("pre_rotation_count = 1", 2),
            ("did_log_file = \"did.jsonl\"", 1),
            ("did_document_file = \"doc.json\"", 1),
            ("signing_key_id = \"k\"", 1),
            ("signing_key_id = \"k\"\nka_key_id = \"a\"", 1),
            (
                "signing_key_id = \"k\"\nportable = true\npre_rotation_count = 3",
                1,
            ),
            ("key_assurance_level = 1", 1),
            (
                "key_assurance_level = 1\nportable = true\npre_rotation_count = 3",
                1,
            ),
            ("key_assurance_level = 2", 2),
        ] {
            assert_eq!(level_of(extra), level, "{extra}");
        }
    }

    /// The example file as shipped sets up a level-2 VTA.
    #[test]
    fn the_shipped_example_is_level_two() {
        let raw = include_str!("../../../docs/02-vta/examples/vta-setup.example.toml");
        let inputs = parse_setup_inputs(raw).expect("the example parses");
        match inputs.vta_did {
            VtaDidInput::CreateWebvh {
                key_assurance_level,
                portable,
                pre_rotation_count,
                ..
            } => {
                assert_eq!(key_assurance_level, 2);
                assert_eq!(portable, None);
                assert_eq!(pre_rotation_count, 1);
            }
            other => panic!("the example mints a did:webvh: {other:?}"),
        }
    }

    /// Level 2 takes nothing from the advanced modes, and there is no level 3
    /// or 0 for a VTA's own identity. Asked for by default (inputs built
    /// without the setup file's raw read) or explicitly, level 2 with an
    /// advanced mode is refused, naming the opt-out; so are `portable = true`
    /// and a `pre_rotation_count` other than 1, never ignored (#3349 review).
    #[cfg(feature = "keyring")]
    #[test]
    fn level_two_refuses_the_advanced_modes_and_other_levels() {
        let dir = tempfile::tempdir().expect("tempdir");
        for level in [None, Some(2)] {
            let mut inputs = own_webvh_inputs(dir.path(), "vta-test-level2-advanced", level);
            if let VtaDidInput::CreateWebvh { did_log_file, .. } = &mut inputs.vta_did {
                *did_log_file = Some("did.jsonl".into());
            }
            let err = validate_inputs(&inputs).expect_err("refused").to_string();
            assert!(
                err.contains("did_log_file")
                    && err.contains("key_assurance_level = 2")
                    && err.contains("set key_assurance_level = 1"),
                "{err}"
            );

            let mut inputs = own_webvh_inputs(dir.path(), "vta-test-level2-portable", level);
            if let VtaDidInput::CreateWebvh {
                portable,
                pre_rotation_count,
                ..
            } = &mut inputs.vta_did
            {
                *portable = Some(true);
                *pre_rotation_count = 3;
            }
            let err = validate_inputs(&inputs).expect_err("refused").to_string();
            assert!(
                err.contains("portable = true")
                    && err.contains("or remove portable to get level 2")
                    && err.contains("pre_rotation_count = 3")
                    && err.contains("or remove pre_rotation_count to get level 2")
                    && err.contains("add `key_assurance_level = 1`"),
                "{err}"
            );
        }
        for level in [0u8, 3] {
            let inputs = own_webvh_inputs(dir.path(), "vta-test-level-n", Some(level));
            let err = validate_inputs(&inputs).expect_err("refused").to_string();
            assert!(err.contains("key_assurance_level"), "{err}");
        }
    }

    /// did:webs is alpha and off by default: setup names the switch.
    #[cfg(all(feature = "keyring", feature = "webs"))]
    #[test]
    fn a_did_webs_vta_needs_webs_enabled() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mut inputs = offline_inputs(dir.path(), "vta-test-webs-off");
        inputs.vta_did = VtaDidInput::CreateWebs {
            server_did: "did:webvh:QmHost:host.example".into(),
            domain: "did.example.com".into(),
            path: None,
            server_id: None,
        };
        let err = validate_inputs(&inputs).expect_err("refused").to_string();
        assert!(err.contains("webs_enabled"), "{err}");
    }

    #[cfg(feature = "keyring")]
    #[tokio::test]
    async fn a_pre_created_empty_data_dir_is_not_a_conflict() {
        // The reported failure: a Docker volume / K8s PVC / hand-created
        // `mkdir` makes data_dir exist before setup ever runs, and the old
        // `data_dir.exists()` gate turned that into "delete everything or
        // abort" — with no third answer. An empty directory carries nothing
        // to lose, so the default (fail-closed) policy must sail past it.
        let dir = tempfile::tempdir().expect("tempdir");
        let inputs = offline_inputs(dir.path(), "vta-test-precreated");
        std::fs::create_dir_all(&inputs.data_dir).expect("pre-create the mount point");

        apply_inputs(inputs, &SilentUi)
            .await
            .expect("setup must initialize into a pre-created empty data directory");

        assert!(
            vti_common::store::local_store_exists(&dir.path().join("data")),
            "the store must have been created in the pre-existing directory"
        );
        assert!(dir.path().join("config.toml").is_file(), "config written");
    }

    /// Hardened: re-running setup over an initialized VTA is refused before a
    /// new seed is generated, so the existing VTA's seed in the secrets
    /// backend is left as it was. It used to be replaced first, and the
    /// refusal came after — leaving a VTA whose store no seed could open.
    #[cfg(feature = "keyring")]
    #[tokio::test]
    async fn a_hardened_rerun_leaves_the_backend_seed_alone() {
        let dir = tempfile::tempdir().expect("tempdir");
        let hardened = || {
            let mut inputs = offline_inputs(dir.path(), "vta-test-hardened-rerun");
            inputs.hardened = crate::config::HardenedConfig {
                enabled: true,
                storage_key_salt: "rerun-salt".into(),
            };
            inputs
        };
        apply_inputs(hardened(), &SilentUi)
            .await
            .expect("first setup succeeds");
        let config = AppConfig::load(Some(dir.path().join("config.toml"))).expect("config");
        let seed_store = crate::keys::seed_store::create_seed_store(&config).expect("seed store");
        let before = seed_store.get().await.expect("get").expect("seed");

        let mut again = hardened();
        again.data_dir_exists = ExistingDataDirPolicy::Reuse;
        again.overwrite_config = true;
        let err = apply_inputs(again, &SilentUi)
            .await
            .expect_err("re-running setup over an initialized VTA must fail");
        assert!(
            err.to_string().contains("already holds an initialized VTA"),
            "got: {err}"
        );
        assert_eq!(
            seed_store.get().await.expect("get").expect("seed"),
            before,
            "the refusal must come before a new seed reaches the backend"
        );
    }

    #[cfg(feature = "keyring")]
    #[tokio::test]
    async fn setup_refuses_to_run_over_an_initialized_vta() {
        // `reuse` must not become a foot-gun: re-running setup mints a fresh
        // master seed as generation 0, which on top of an existing seed
        // orphans every key derived from the original.
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("data");
        apply_inputs(
            offline_inputs(dir.path(), "vta-test-initialized"),
            &SilentUi,
        )
        .await
        .expect("first setup succeeds");
        let seed_before = seed_record_created_at(&data_dir).await;

        let mut again = offline_inputs(dir.path(), "vta-test-initialized");
        again.data_dir_exists = ExistingDataDirPolicy::Reuse;
        again.overwrite_config = true;
        let err = apply_inputs(again, &SilentUi)
            .await
            .expect_err("re-running setup over an initialized VTA must fail");
        assert!(
            err.to_string().contains("already holds an initialized VTA"),
            "got: {err}"
        );

        assert_eq!(
            seed_record_created_at(&data_dir).await,
            seed_before,
            "the refusal must leave the existing master seed generation untouched"
        );
    }

    #[cfg(feature = "keyring")]
    #[tokio::test]
    async fn a_failed_run_leaves_the_existing_config_intact() {
        // The config file is only written once everything else has
        // succeeded (step 13), so a run that dies mid-flight — or an
        // operator who backs out — never destroys a working install.
        let dir = tempfile::tempdir().expect("tempdir");
        apply_inputs(
            offline_inputs(dir.path(), "vta-test-config-intact"),
            &SilentUi,
        )
        .await
        .expect("first setup succeeds");

        let config_path = dir.path().join("config.toml");
        let config_before = std::fs::read_to_string(&config_path).expect("config written");

        let mut again = offline_inputs(dir.path(), "vta-test-config-intact");
        again.overwrite_config = true; // permitted to overwrite …
        again.data_dir_exists = ExistingDataDirPolicy::Error; // … but this aborts first
        let err = apply_inputs(again, &SilentUi)
            .await
            .expect_err("`error` policy over an existing store must fail");
        assert!(
            err.to_string().contains("already holds a store"),
            "got: {err}"
        );

        assert_eq!(
            std::fs::read_to_string(&config_path).unwrap(),
            config_before,
            "a failed run must not have touched the existing config"
        );
    }

    #[cfg(feature = "keyring")]
    #[tokio::test]
    async fn delete_policy_wipes_a_store_without_removing_the_directory() {
        let dir = tempfile::tempdir().expect("tempdir");
        let data_dir = dir.path().join("data");
        apply_inputs(offline_inputs(dir.path(), "vta-test-delete"), &SilentUi)
            .await
            .expect("first setup succeeds");
        let seed_before = seed_record_created_at(&data_dir).await;

        // Record the directory's creation stamp so we can prove it was
        // cleared in place rather than removed and recreated — the
        // difference between working and failing with EBUSY on a mount point.
        let created_before = std::fs::metadata(&data_dir)
            .expect("metadata")
            .created()
            .ok();

        let mut again = offline_inputs(dir.path(), "vta-test-delete");
        again.data_dir_exists = ExistingDataDirPolicy::Delete;
        again.overwrite_config = true;
        apply_inputs(again, &SilentUi)
            .await
            .expect("`delete` policy must wipe and re-init");

        assert_ne!(
            seed_record_created_at(&data_dir).await,
            seed_before,
            "a wipe must produce a fresh master seed generation"
        );
        if let (Some(before), Ok(after)) = (created_before, std::fs::metadata(&data_dir)) {
            assert_eq!(
                Some(before),
                after.created().ok(),
                "the data directory must be cleared in place, not recreated"
            );
        }
    }

    #[test]
    fn data_dir_policy_defaults_to_error_and_parses_every_variant() {
        let base = |extra: &str| {
            format!(
                r#"
                config_path = "/tmp/vta-test/config.toml"
                data_dir    = "/tmp/vta-test/data"
                {extra}

                [secrets]
                backend = "keyring"
                "#
            )
        };

        assert_eq!(
            parse(&base("")).unwrap().data_dir_exists,
            ExistingDataDirPolicy::Error,
            "omitting the policy must stay fail-closed"
        );
        assert_eq!(
            parse(&base(r#"data_dir_exists = "delete""#))
                .unwrap()
                .data_dir_exists,
            ExistingDataDirPolicy::Delete
        );
        assert_eq!(
            parse(&base(r#"data_dir_exists = "reuse""#))
                .unwrap()
                .data_dir_exists,
            ExistingDataDirPolicy::Reuse,
            "`reuse` is what lets an operator point setup at existing state"
        );
    }

    #[test]
    fn overwrite_config_defaults_to_false_and_round_trips() {
        let base = |extra: &str| {
            format!(
                r#"
                config_path = "/tmp/vta-test/config.toml"
                data_dir    = "/tmp/vta-test/data"
                {extra}

                [secrets]
                backend = "keyring"
                "#
            )
        };

        assert!(
            !parse(&base("")).unwrap().overwrite_config,
            "clobbering an operator's config must be opt-in"
        );
        assert!(
            parse(&base("overwrite_config = true"))
                .unwrap()
                .overwrite_config
        );
    }

    #[test]
    fn clear_dir_contents_empties_the_dir_but_keeps_it() {
        // The distinction that makes a mounted data_dir work: `rmdir` on a
        // mount point fails with EBUSY no matter how empty it is, so the
        // directory itself must survive the wipe.
        let dir = tempfile::tempdir().expect("tempdir");
        let root = dir.path();

        std::fs::write(root.join("version"), b"fjall").expect("file");
        std::fs::create_dir_all(root.join("keyspaces/0/segments")).expect("nested dirs");
        std::fs::write(root.join("keyspaces/0/segments/1.sst"), b"data").expect("nested file");

        clear_dir_contents(root).expect("clearing contents should succeed");

        assert!(root.is_dir(), "the directory itself must survive");
        assert_eq!(
            std::fs::read_dir(root).unwrap().count(),
            0,
            "every entry must be gone"
        );
        assert!(
            !vti_common::store::local_store_exists(root),
            "a cleared directory must no longer look like a store"
        );
    }

    #[test]
    fn unknown_field_rejected() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            bogus_field = "no"

            [secrets]
            backend = "keyring"
        "#;
        let err = parse(raw).expect_err("unknown top-level field should fail");
        assert!(err.to_string().contains("bogus_field"), "got: {err}");
    }

    #[test]
    fn create_mediator_webvh_url_optional_defaults_to_none() {
        // Back-compat: TOML without `webvh_url` parses; the runtime falls
        // back to `url` when none is set.
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [messaging]
            kind = "create_mediator"
            url  = "https://mediator.example.com"
        "#;
        let inputs = parse(raw).expect("parses");
        match &inputs.messaging {
            MessagingInput::CreateMediator { webvh_url, .. } => assert!(webvh_url.is_none()),
            other => panic!("expected CreateMediator, got {other:?}"),
        }
        validate_inputs(&inputs).expect("absent webvh_url should validate");
    }

    #[test]
    fn create_mediator_webvh_url_can_be_set() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [messaging]
            kind      = "create_mediator"
            url       = "https://mediator.example.com"
            webvh_url = "https://trust.example.com/dids/mediator"
        "#;
        let inputs = parse(raw).expect("parses");
        match &inputs.messaging {
            MessagingInput::CreateMediator { webvh_url, .. } => {
                assert_eq!(
                    webvh_url.as_deref(),
                    Some("https://trust.example.com/dids/mediator")
                );
            }
            other => panic!("expected CreateMediator, got {other:?}"),
        }
        validate_inputs(&inputs).expect("explicit webvh_url should validate");
    }

    #[test]
    fn create_mediator_empty_webvh_url_rejected() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [messaging]
            kind      = "create_mediator"
            url       = "https://mediator.example.com"
            webvh_url = ""
        "#;
        let inputs = parse(raw).expect("parses");
        let err = validate_inputs(&inputs).expect_err("empty webvh_url must be rejected");
        assert!(
            err.to_string().contains("messaging.webvh_url"),
            "got: {err}"
        );
    }

    #[test]
    fn create_mediator_ws_url_optional_defaults_to_none() {
        // Back-compat: TOML without `ws_url` parses; `apply_inputs`
        // derives `WS_URL` from `url`.
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [messaging]
            kind = "create_mediator"
            url  = "https://mediator.example.com"
        "#;
        let inputs = parse(raw).expect("parses");
        match &inputs.messaging {
            MessagingInput::CreateMediator { ws_url, .. } => assert!(ws_url.is_none()),
            other => panic!("expected CreateMediator, got {other:?}"),
        }
        validate_inputs(&inputs).expect("absent ws_url should validate");
    }

    #[test]
    fn create_mediator_explicit_ws_url_round_trips() {
        // An operator whose reverse proxy routes WS to a different host
        // can express it; the value is taken verbatim, not derived.
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [messaging]
            kind   = "create_mediator"
            url    = "https://mediator.example.com"
            ws_url = "wss://ws.example.com/mediator/socket"
        "#;
        let inputs = parse(raw).expect("parses");
        match &inputs.messaging {
            MessagingInput::CreateMediator { ws_url, .. } => {
                assert_eq!(
                    ws_url.as_deref(),
                    Some("wss://ws.example.com/mediator/socket")
                );
            }
            other => panic!("expected CreateMediator, got {other:?}"),
        }
        validate_inputs(&inputs).expect("explicit ws:// ws_url should validate");
    }

    #[test]
    fn create_mediator_empty_ws_url_rejected() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [messaging]
            kind   = "create_mediator"
            url    = "https://mediator.example.com"
            ws_url = ""
        "#;
        let inputs = parse(raw).expect("parses");
        let err = validate_inputs(&inputs).expect_err("empty ws_url must be rejected");
        assert!(err.to_string().contains("messaging.ws_url"), "got: {err}");
    }

    #[test]
    fn create_mediator_non_ws_scheme_ws_url_rejected() {
        // A `ws_url` that isn't a ws(s) URL (e.g. an https typo) must be
        // rejected — the template advertises it as a WebSocket endpoint.
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [messaging]
            kind   = "create_mediator"
            url    = "https://mediator.example.com"
            ws_url = "https://mediator.example.com/ws"
        "#;
        let inputs = parse(raw).expect("parses");
        let err = validate_inputs(&inputs).expect_err("non-ws scheme must be rejected");
        assert!(err.to_string().contains("ws:// or wss://"), "got: {err}");
    }

    #[test]
    fn create_mediator_mediator_host_round_trips() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [messaging]
            kind          = "create_mediator"
            url           = "https://mediator.example.com"
            mediator_host = "mediator.example.com"
        "#;
        let inputs = parse(raw).expect("parses");
        match &inputs.messaging {
            MessagingInput::CreateMediator { mediator_host, .. } => {
                assert_eq!(mediator_host.as_deref(), Some("mediator.example.com"));
            }
            other => panic!("expected CreateMediator, got {other:?}"),
        }
        validate_inputs(&inputs).expect("mediator_host should validate");
    }

    #[test]
    fn existing_mediator_mediator_host_round_trips() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [messaging]
            kind          = "existing"
            did           = "did:webvh:scid:mediator.example.com:mediator"
            mediator_host = "mediator.example.com"
        "#;
        let inputs = parse(raw).expect("parses");
        match &inputs.messaging {
            MessagingInput::Existing { mediator_host, .. } => {
                assert_eq!(mediator_host.as_deref(), Some("mediator.example.com"));
            }
            other => panic!("expected Existing, got {other:?}"),
        }
        validate_inputs(&inputs).expect("Existing+mediator_host should validate");
    }

    /// `setup_acl` is optional and defaults to `false` when absent — back-compat
    /// for existing configs that predate the field.
    #[test]
    fn setup_acl_defaults_to_false() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [messaging]
            kind = "create_mediator"
            url  = "https://mediator.example.com"
        "#;
        let inputs = parse(raw).expect("parses");
        match &inputs.messaging {
            MessagingInput::CreateMediator { setup_acl, .. } => {
                assert!(!setup_acl, "setup_acl must default to false");
            }
            other => panic!("expected CreateMediator, got {other:?}"),
        }
        validate_inputs(&inputs).expect("absent setup_acl should validate");
    }

    /// `setup_acl = true` is preserved through parsing and carried into
    /// `MessagingConfig` — the value in TOML must appear in the final config.
    #[test]
    fn setup_acl_true_is_preserved_and_propagates() {
        use crate::config::MessagingConfig;

        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [messaging]
            kind      = "existing"
            did       = "did:webvh:scid:mediator.example.com:mediator"
            setup_acl = true
        "#;
        let inputs = parse(raw).expect("parses");
        let (did, mediator_host, setup_acl) = match &inputs.messaging {
            MessagingInput::Existing {
                did,
                mediator_host,
                setup_acl,
            } => (did.clone(), mediator_host.clone(), *setup_acl),
            other => panic!("expected Existing, got {other:?}"),
        };
        assert!(setup_acl, "setup_acl must be true after parsing");
        validate_inputs(&inputs).expect("setup_acl = true should validate");

        let cfg = MessagingConfig {
            mediator_url: String::new(),
            mediator_did: did,
            mediator_host,
            setup_acl,
            drain_inbox_on_start: false,
        };
        assert!(
            cfg.setup_acl,
            "setup_acl must propagate into MessagingConfig"
        );
    }

    #[test]
    fn create_mediator_template_vars_round_trip() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [messaging]
            kind = "create_mediator"
            url  = "https://mediator.example.com"

            [messaging.template_vars]
            ROUTING_KEYS = ["did:key:zUpstream"]
            ACCEPT       = ["didcomm/v2"]
        "#;
        let inputs = parse(raw).expect("parses");
        match &inputs.messaging {
            MessagingInput::CreateMediator { template_vars, .. } => {
                assert!(template_vars.contains_key("ROUTING_KEYS"));
                assert!(template_vars.contains_key("ACCEPT"));
            }
            other => panic!("expected CreateMediator, got {other:?}"),
        }
    }

    #[test]
    fn resolver_url_round_trips() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"
            resolver_url = "ws://resolver.example.com/did/v1/ws"

            [secrets]
            backend = "keyring"
        "#;
        let inputs = parse(raw).expect("parses");
        assert_eq!(
            inputs.resolver_url.as_deref(),
            Some("ws://resolver.example.com/did/v1/ws")
        );
        validate_inputs(&inputs).expect("resolver_url should validate");
    }

    /// Keyring VTI-33: TSP is on by default in a new VTA — when `[services]` is
    /// omitted, and when it is given without a `tsp` key. Only a build that can
    /// serve it defaults it on; `tsp = false` still turns it off.
    #[test]
    fn a_setup_file_defaults_tsp_on_where_the_build_serves_it() {
        let head = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"
        "#;
        let omitted = parse(head).expect("parses");
        assert_eq!(omitted.services.tsp, cfg!(feature = "tsp"));

        let partial = parse(&format!(
            "{head}\n[services]\nrest = true\ndidcomm = true\n"
        ))
        .expect("parses");
        assert_eq!(partial.services.tsp, cfg!(feature = "tsp"));
        assert!(partial.services.rest && partial.services.didcomm);
        assert!(!partial.services.webauthn);

        let off = parse(&format!("{head}\n[services]\ntsp = false\n")).expect("parses");
        assert!(!off.services.tsp);
    }

    #[test]
    fn empty_resolver_url_rejected() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"
            resolver_url = ""

            [secrets]
            backend = "keyring"
        "#;
        let inputs = parse(raw).expect("parses");
        let err = validate_inputs(&inputs).expect_err("empty resolver_url must be rejected");
        assert!(err.to_string().contains("resolver_url"), "got: {err}");
    }

    #[test]
    fn audit_retention_days_round_trips() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [audit]
            retention_days = 365
        "#;
        let inputs = parse(raw).expect("parses");
        assert_eq!(inputs.audit.retention_days, 365);
        validate_inputs(&inputs).expect("retention_days = 365 should validate");
    }

    #[test]
    fn audit_retention_days_zero_rejected() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [audit]
            retention_days = 0
        "#;
        let inputs = parse(raw).expect("parses");
        let err = validate_inputs(&inputs).expect_err("retention_days = 0 must be rejected");
        assert!(
            err.to_string().contains("audit.retention_days"),
            "got: {err}"
        );
    }

    #[test]
    fn vault_backend_round_trips() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend     = "vault"
            addr        = "https://vault.example.com:8200"
            secret_path = "vta/master-seed"
            auth_method = "kubernetes"
            k8s_role    = "vta"
        "#;
        let inputs = parse(raw).expect("parses");
        match &inputs.secrets {
            SecretsBackendInput::Vault {
                addr,
                secret_path,
                auth_method,
                k8s_role,
                kv_mount,
                secret_key,
                ..
            } => {
                assert_eq!(addr, "https://vault.example.com:8200");
                assert_eq!(secret_path, "vta/master-seed");
                assert_eq!(auth_method, "kubernetes");
                assert_eq!(k8s_role.as_deref(), Some("vta"));
                // Defaults applied.
                assert_eq!(kv_mount, "secret");
                assert_eq!(secret_key, "seed");
            }
            other => panic!("expected Vault, got {other:?}"),
        }
        validate_inputs(&inputs).expect("vault backend should validate");
    }

    #[test]
    fn create_mediator_without_didcomm_rejected() {
        // `tsp = false` stated: TSP is on by default and rides the mediator
        // too, so without it this is no longer a mediator no transport uses.
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"

            [services]
            rest    = true
            didcomm = false
            tsp     = false

            [secrets]
            backend = "keyring"

            [messaging]
            kind = "create_mediator"
            url  = "http://localhost:8000"
        "#;
        let inputs = parse(raw).expect("parses");
        let err = validate_inputs(&inputs).expect_err("validation should fail");
        assert!(
            err.to_string().contains("services.didcomm = true"),
            "got: {err}"
        );
    }

    #[test]
    fn services_rest_without_public_url_rejected() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"

            [services]
            rest    = true
            didcomm = false

            [secrets]
            backend = "keyring"
        "#;
        let inputs = parse(raw).expect("parses");
        let err = validate_inputs(&inputs).expect_err("validation should fail");
        let msg = err.to_string();
        assert!(
            msg.contains("services.rest = true requires `public_url`"),
            "got: {err}"
        );
    }

    #[test]
    fn services_rest_with_empty_public_url_rejected() {
        // Operators sometimes leave the value as an empty string rather
        // than removing the key entirely; treat that as not-set.
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = ""

            [services]
            rest    = true
            didcomm = false

            [secrets]
            backend = "keyring"
        "#;
        let inputs = parse(raw).expect("parses");
        let err = validate_inputs(&inputs).expect_err("empty public_url must be rejected");
        assert!(
            err.to_string()
                .contains("services.rest = true requires `public_url`"),
            "got: {err}"
        );
    }

    #[test]
    fn services_rest_with_public_url_passes() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://vta.example.com"

            [services]
            rest    = true
            didcomm = false

            [secrets]
            backend = "keyring"
        "#;
        let inputs = parse(raw).expect("parses");
        validate_inputs(&inputs).expect("rest + public_url should pass");
    }

    #[test]
    fn services_rest_disabled_does_not_require_public_url() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"

            [services]
            rest    = false
            didcomm = true

            [secrets]
            backend = "keyring"
        "#;
        let inputs = parse(raw).expect("parses");
        validate_inputs(&inputs).expect("rest disabled means public_url is optional");
    }

    /// A minted mediator serves what the VTA advertises, unless the operator
    /// says otherwise. This is what decides whether `{SERVICE_TSP}` gets
    /// filled, so it is the difference between a reachable `#tsp` and one
    /// pointing at a mediator that doesn't carry TSP.
    #[test]
    fn minted_mediator_protocols_follow_the_vtas_services() {
        let didcomm_only = ServicesConfig {
            rest: true,
            didcomm: true,
            webauthn: false,
            tsp: false,
        };
        let with_tsp = ServicesConfig {
            tsp: true,
            ..didcomm_only
        };

        // Derived: DIDComm always (the template renders it unconditionally),
        // TSP iff the VTA advertises TSP.
        assert_eq!(
            mediator_protocols(None, &didcomm_only),
            vec![Protocol::Didcomm]
        );
        assert_eq!(
            mediator_protocols(None, &with_tsp),
            vec![Protocol::Didcomm, Protocol::Tsp]
        );

        // Explicit wins, including serving more than this VTA uses — a
        // shared mediator carrying TSP for other clients.
        assert_eq!(
            mediator_protocols(Some(&[Protocol::Didcomm, Protocol::Tsp]), &didcomm_only),
            vec![Protocol::Didcomm, Protocol::Tsp]
        );
    }

    /// The mint-time slice of the §3 invariant: a VTA that advertises TSP
    /// cannot mint itself a mediator that doesn't carry it.
    #[test]
    fn a_minted_mediator_may_not_serve_less_than_the_vta_advertises() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"

            [services]
            rest    = false
            didcomm = true
            tsp     = true

            [secrets]
            backend = "keyring"

            [messaging]
            kind      = "create_mediator"
            url       = "https://mediator.example.com"
            protocols = ["didcomm"]
        "#;
        let inputs = parse(raw).expect("parses");
        let err = validate_inputs(&inputs).expect_err("must refuse a TSP-less mediator");
        assert!(
            err.to_string()
                .contains("messaging.protocols omits \"tsp\""),
            "got: {err}"
        );
    }

    /// The other ways `messaging.protocols` can be wrong. Each is refused by
    /// name rather than normalised — a config that means something other than
    /// it says is how the `#tsp`-at-a-DIDComm-mediator state arose.
    #[test]
    fn messaging_protocols_rejects_malformed_lists() {
        let cases = [
            (r#"protocols = []"#, "a mediator that carries nothing"),
            (
                r#"protocols = ["didcomm", "rest"]"#,
                "REST is not a mediator transport",
            ),
            (r#"protocols = ["didcomm", "didcomm"]"#, "more than once"),
            (r#"protocols = ["tsp"]"#, "always advertises a DIDComm"),
        ];
        for (line, expected) in cases {
            let raw = format!(
                r#"
                config_path = "/tmp/vta-test/config.toml"
                data_dir    = "/tmp/vta-test/data"

                [services]
                rest    = false
                didcomm = true
                tsp     = false

                [secrets]
                backend = "keyring"

                [messaging]
                kind = "create_mediator"
                url  = "https://mediator.example.com"
                {line}
            "#
            );
            let inputs = parse(&raw).unwrap_or_else(|e| panic!("{line} should parse: {e}"));
            let err = validate_inputs(&inputs)
                .expect_err(&format!("{line} must be refused"))
                .to_string();
            assert!(err.contains(expected), "{line}: got {err}");
        }
    }

    // Only where TSP can be served: a build without the feature refuses
    // `tsp = true` for that reason instead, asserted by its own test below.
    #[cfg(feature = "tsp")]
    #[test]
    fn services_tsp_without_didcomm_is_accepted() {
        // The combination this change exists to permit: a VTA that speaks TSP
        // and nothing else. It was refused on the theory that `#tsp` could only
        // name the DIDComm mediator — `[messaging]` is transport-neutral now,
        // and the DIDComm dispatcher is simply absent from such a build.
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"

            [services]
            rest    = false
            didcomm = false
            tsp     = true

            [secrets]
            backend = "keyring"

            [messaging]
            kind = "existing"
            did  = "did:webvh:mediator.example.com:mediator"
        "#;
        let inputs = parse(raw).expect("parses");
        validate_inputs(&inputs).expect("a TSP-only VTA is a valid setup");
        assert!(inputs.services.tsp && !inputs.services.didcomm);
    }

    /// A `[services] tsp = true` + DIDComm setup file, whose fate depends
    /// on whether this binary can serve TSP. Both outcomes are asserted
    /// below — one per build.
    #[cfg(test)]
    const TSP_WITH_DIDCOMM_TOML: &str = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"

            [services]
            rest    = false
            didcomm = true
            tsp     = true

            [secrets]
            backend = "keyring"
        "#;

    #[cfg(feature = "tsp")]
    #[test]
    fn services_tsp_with_didcomm_passes_and_carries_through() {
        // The declarative TSP path: `[services] tsp = true` (with DIDComm)
        // parses, validates, and the flag is carried on `WizardInputs.services`
        // (which `apply` writes verbatim to `config.services`).
        let inputs = parse(TSP_WITH_DIDCOMM_TOML).expect("parses");
        validate_inputs(&inputs).expect("tsp + didcomm should validate");
        assert!(inputs.services.tsp, "tsp flag must be carried through");
    }

    #[cfg(not(feature = "tsp"))]
    #[test]
    fn services_tsp_is_refused_when_the_binary_cannot_serve_it() {
        // Same file, a binary with no TSP dispatcher: refused by name
        // rather than minting a DID document that advertises `#tsp` and
        // then never answering on it.
        let inputs = parse(TSP_WITH_DIDCOMM_TOML).expect("parses");
        let err = validate_inputs(&inputs)
            .expect_err("tsp must be refused without the compiled transport");
        assert!(
            err.to_string().contains("built without the `tsp` feature"),
            "got: {err}"
        );
    }

    #[test]
    fn admin_did_validation_rejects_non_did() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            admin_did   = "not-a-did"

            [secrets]
            backend = "keyring"
        "#;
        let inputs = parse(raw).expect("parses");
        let err = validate_inputs(&inputs).expect_err("validation should fail");
        assert!(err.to_string().contains("admin_did"), "got: {err}");
    }

    /// Catch drift between `WizardInputs` and the operator-facing example
    /// file at `docs/02-vta/examples/vta-setup.example.toml`. If you
    /// change the schema and forget to update the example, this test fails.
    #[test]
    fn shipped_example_parses() {
        let raw = include_str!("../../../docs/02-vta/examples/vta-setup.example.toml");
        let inputs = parse(raw).expect(
            "docs/02-vta/examples/vta-setup.example.toml must be valid against WizardInputs",
        );
        validate_inputs(&inputs)
            .expect("docs/02-vta/examples/vta-setup.example.toml must pass cross-field validation");
    }

    #[test]
    fn full_inputs_parse() {
        let raw = r#"
            config_path = "/srv/vta/config.toml"
            data_dir    = "/srv/vta/data"
            vta_name    = "trust-prod-1"
            public_url  = "https://trust.example.com"
            admin_did   = "did:key:z6MkABC"
            admin_label = "ops-bootstrap"

            [services]
            rest    = true
            didcomm = true

            [server]
            host = "0.0.0.0"
            port = 7080

            [log]
            level  = "info"
            format = "json"

            [secrets]
            backend     = "aws"
            region      = "us-east-1"
            secret_name = "vta/prod/seed"

            [messaging]
            kind    = "create_mediator"
            context = "mediator"
            url     = "https://mediator.example.com"

            [vta_did]
            kind               = "create_webvh"
            url                = "https://trust.example.com/dids/vta"
            portable           = true
            pre_rotation_count = 2
            key_assurance_level = 1
        "#;
        let inputs = parse(raw).expect("full inputs should parse");
        assert_eq!(inputs.vta_name.as_deref(), Some("trust-prod-1"));
        assert!(matches!(inputs.secrets, SecretsBackendInput::Aws { .. }));
        validate_inputs(&inputs).expect("full inputs should validate");
    }

    // ── Advanced webvh-DID options (P1.2a) ──────────────────────────────

    /// Back-compat: a `create_webvh` block without any advanced field parses
    /// with all advanced options absent (plain simple-mode).
    #[test]
    fn create_webvh_advanced_fields_default_absent() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [vta_did]
            kind = "create_webvh"
            url  = "https://trust.example.com/dids/vta"
        "#;
        let inputs = parse(raw).expect("simple create_webvh should parse");
        match &inputs.vta_did {
            VtaDidInput::CreateWebvh {
                did_document_file,
                did_log_file,
                signing_key_id,
                ka_key_id,
                portable,
                pre_rotation_count,
                ..
            } => {
                assert!(did_document_file.is_none());
                assert!(did_log_file.is_none());
                assert!(signing_key_id.is_none());
                assert!(ka_key_id.is_none());
                assert_eq!(*portable, None, "portable unset: true at level 1");
                assert_eq!(*pre_rotation_count, 1, "pre_rotation_count defaults 1");
            }
            other => panic!("expected CreateWebvh, got {other:?}"),
        }
        validate_inputs(&inputs).expect("simple create_webvh should validate");
    }

    /// `rest_local_only` lets REST run with no `public_url`: an embedded VTA's
    /// REST is a loopback port nothing advertises.
    #[test]
    fn rest_local_only_needs_no_public_url() {
        let raw = r#"
            config_path     = "/tmp/vta-test/config.toml"
            data_dir        = "/tmp/vta-test/data"
            rest_local_only = true

            [services]
            rest = true

            [secrets]
            backend = "keyring"
        "#;
        let inputs = parse(raw).expect("parses");
        validate_inputs(&inputs).expect("REST with rest_local_only needs no public_url");
    }

    /// A self-registering VTA's slot comes from its URL: the domain (with any
    /// port) and the `/`-separated path, with `did.jsonl` and slashes trimmed.
    #[test]
    fn hosting_slot_reads_domain_and_path_from_the_url() {
        assert_eq!(
            hosting_slot("https://did.example.com/agents/my-vta").unwrap(),
            ("did.example.com".into(), "agents/my-vta".into())
        );
        assert_eq!(
            hosting_slot("https://did.example.com:8443/agents/my-vta/did.jsonl").unwrap(),
            ("did.example.com:8443".into(), "agents/my-vta".into())
        );
        assert!(hosting_slot("http://did.example.com/agents/my-vta").is_err());
        assert_eq!(
            hosting_slot("http://localhost:8634/agents/my-vta").unwrap(),
            ("localhost:8634".into(), "agents/my-vta".into())
        );
        assert!(hosting_slot("https://did.example.com/").is_err());
    }

    /// Prefixes match whole segments, and a prefix alone is not a slot.
    #[test]
    fn path_under_prefix_matches_whole_segments() {
        assert!(path_under_prefix("agents/vta-1", "agents"));
        assert!(path_under_prefix("agents/vta-1", "/agents/"));
        assert!(!path_under_prefix("agentsx/vta-1", "agents"));
        assert!(!path_under_prefix("agents", "agents"));
        assert!(!path_under_prefix("agents/", "agents"));
    }

    /// The `hosting` block parses, and its invite never shows in `{:?}`.
    #[test]
    fn create_webvh_hosting_parses_and_redacts_the_invite() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://vta.example.com"

            [secrets]
            backend = "keyring"

            [vta_did]
            kind = "create_webvh"
            url  = "https://did.example.com/agents/my-vta"

            [vta_did.hosting]
            server_did     = "did:webvh:Qm:did.example.com"
            invite_token   = "SECRET-TOKEN-0123456789"
            claim_code     = "SECRET-CLAIM"
            referral_via   = "did:webvh:Qc:community.example.com"
        "#;
        let inputs = parse(raw).expect("create_webvh with hosting parses");
        let VtaDidInput::CreateWebvh {
            hosting: Some(h), ..
        } = &inputs.vta_did
        else {
            panic!("expected CreateWebvh with hosting");
        };
        assert_eq!(h.server_did, "did:webvh:Qm:did.example.com");
        assert_eq!(h.server_id, None);
        let shown = format!("{inputs:?}");
        assert!(!shown.contains("SECRET-TOKEN"), "token leaked: {shown}");
        assert!(
            !shown.contains("SECRET-CLAIM"),
            "claim code leaked: {shown}"
        );
        validate_inputs(&inputs).expect("validates");
    }

    /// Each advanced mode parses and, on its own, validates.
    #[test]
    fn create_webvh_single_advanced_mode_validates() {
        for (field, value) in [
            ("did_document_file", "\"/tmp/doc.json\""),
            ("did_log_file", "\"/tmp/did.jsonl\""),
            ("signing_key_id", "\"did:key:z6MkSigner#key-0\""),
        ] {
            let raw = format!(
                r#"
                config_path = "/tmp/vta-test/config.toml"
                data_dir    = "/tmp/vta-test/data"
                public_url  = "https://trust.example.com"

                [secrets]
                backend = "keyring"

                [vta_did]
                kind = "create_webvh"
                url  = "https://trust.example.com/dids/vta"
                {field} = {value}
            "#
            );
            let inputs = parse(&raw).unwrap_or_else(|e| panic!("{field} should parse: {e}"));
            validate_inputs(&inputs)
                .unwrap_or_else(|e| panic!("{field} alone should validate: {e}"));
        }
    }

    /// Two advanced modes at once is rejected (they're mutually exclusive).
    #[test]
    fn create_webvh_conflicting_advanced_modes_rejected() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [vta_did]
            kind              = "create_webvh"
            url               = "https://trust.example.com/dids/vta"
            did_document_file = "/tmp/doc.json"
            signing_key_id    = "did:key:z6MkSigner#key-0"
        "#;
        let inputs = parse(raw).expect("conflicting advanced modes should still parse");
        let err =
            validate_inputs(&inputs).expect_err("conflicting advanced modes must be rejected");
        assert!(err.to_string().contains("mutually-exclusive"), "got: {err}");
    }

    /// `ka_key_id` without `signing_key_id` is rejected.
    #[test]
    fn create_webvh_ka_key_without_signing_key_rejected() {
        let raw = r#"
            config_path = "/tmp/vta-test/config.toml"
            data_dir    = "/tmp/vta-test/data"
            public_url  = "https://trust.example.com"

            [secrets]
            backend = "keyring"

            [vta_did]
            kind      = "create_webvh"
            url       = "https://trust.example.com/dids/vta"
            ka_key_id = "did:key:z6MkKA#key-1"
        "#;
        let inputs = parse(raw).expect("ka_key_id alone should parse");
        let err = validate_inputs(&inputs)
            .expect_err("ka_key_id without signing_key_id must be rejected");
        assert!(err.to_string().contains("ka_key_id requires"), "got: {err}");
    }

    /// SilentUi preserves the `--from` behaviour: never display the mnemonic,
    /// always write the canonical did.jsonl path.
    #[test]
    fn silent_ui_behaviour() {
        let ui = super::super::SilentUi;
        let mnemonic = super::super::generate_mnemonic_silent().expect("mnemonic");
        ui.confirm_mnemonic(&mnemonic)
            .expect("SilentUi must never block on mnemonic confirmation");
        let canonical = std::path::Path::new("/data/did-logs/vta-did.jsonl");
        assert_eq!(
            ui.did_log_path("vta", canonical),
            Some(canonical.to_path_buf()),
            "SilentUi must echo the canonical did.jsonl path"
        );
    }
}
