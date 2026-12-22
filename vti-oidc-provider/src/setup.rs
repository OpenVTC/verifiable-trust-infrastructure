//! `vti-oidc-provider setup`: the two-phase, VTA-provisioned setup every
//! integration uses (the VTC, the mediator, the witness), over
//! `provision-integration` (note §3.9). It follows `vti-witness`'s `setup`.
//!
//! 0. *(once, at the VTA)* the operator uploads the DID template this crate
//!    ships: `vti-oidc-provider template > oidc-provider.json`, then
//!    `pnm did-templates create --file oidc-provider.json`. It is not a
//!    `vta-sdk` built-in.
//! 1. `vti-oidc-provider setup --setup-key-out <path> [--context <id>]` mints an
//!    ephemeral `did:key`, stores it (0600) and prints the `pnm` grant the
//!    operator runs at their VTA ([`run_phase1`]).
//! 2. *(out of band)* the operator grants that DID admin of the provider's
//!    context. The provider never holds a VTA admin credential of its own.
//! 3. `vti-oidc-provider setup --from <toml>` provisions the DID from the
//!    operator's VTA with that template, opens the sealed bundle, keeps the keys
//!    and the new subject secret in the `[secrets]` store and writes
//!    `provider.toml` ([`run_from_file`]).
//!
//! # No admin-DID hand-off
//!
//! The provider administers nothing at the VTA: its VTA is a key custodian. So
//! the ask sets no admin template, no long-term admin DID is minted and no VTA
//! credential reaches this host. The setup DID's grant simply runs out at its
//! `--admin-expires`.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::mpsc;
use vta_sdk::did_templates::{
    DIDCOMM_SERVICE_VAR, TSP_SERVICE_VAR, TemplateError, didcomm_service, tsp_service,
};
use vta_sdk::provision_client::{
    EphemeralSetupKey, OperatorMessages, ProvisionAsk, ProvisionResultV2, VtaEvent, VtaIntent,
    VtaReply, run_connection_test, run_provision_flight,
};
use vti_secrets::{SecretBackend, SecretsConfig};

use crate::config::{
    AdmissionConfig, DidResolverConfig, IdentityConfig, ProviderConfig, ServerConfig, StoreSection,
    TokensConfig, check_public_url,
};
use crate::keys::ProviderKeyring;

/// The VTA context the provider is provisioned into unless the operator names
/// another.
pub const DEFAULT_CONTEXT: &str = "oidc-provider";

/// The name the DID template is uploaded under and `setup` asks for.
pub const TEMPLATE_NAME: &str = "oidc-provider";

/// The DID template the operator uploads to their VTA (note §3.9).
pub const TEMPLATE_JSON: &str = include_str!("../templates/oidc-provider.json");

/// The `OperatorMessages` for the provider: how setup names itself, and the
/// grant it asks the operator to run.
pub struct ProviderMessages;

impl OperatorMessages for ProviderMessages {
    fn integration_label(&self) -> &str {
        "OIDC provider"
    }
    fn integration_label_lower(&self) -> &str {
        "OIDC provider"
    }
    fn pnm_admin_command_hint(&self, context_id: &str, setup_did: &str) -> String {
        format!(
            "pnm contexts create --id {context_id} --name \"OIDC provider\" \\\n  \
             --admin-did {setup_did} --admin-expires 1h --admin-handoff"
        )
    }
}

/// Phase 1: mint and store the ephemeral setup key, and print the grant.
pub async fn run_phase1(out_path: &Path, context: &str) -> anyhow::Result<()> {
    eprintln!(
        "First, if your VTA does not hold the `{TEMPLATE_NAME}` DID template yet:\n  \
         vti-oidc-provider template > oidc-provider.json\n  \
         pnm did-templates create --file oidc-provider.json\n"
    );
    let finalise = format!(
        "vti-oidc-provider setup --from <your-setup.toml>   (with setup_key_file = \"{}\")",
        out_path.display()
    );
    vta_sdk::provision_client::driver::run_phase1_init(
        &mut std::io::stderr(),
        out_path,
        context,
        &ProviderMessages,
        Some(&finalise),
    )
    .await
    .map_err(|e| anyhow::anyhow!("mint the setup key: {e}"))
}

/// The setup file for `vti-oidc-provider setup --from <toml>`.
#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SetupInputs {
    /// Where to write `provider.toml`. Setup refuses to overwrite one.
    pub config_path: PathBuf,
    /// The provider's data directory. Defaults to `data/` beside `config_path`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_dir: Option<PathBuf>,
    /// The operator's VTA, which mints the DID.
    pub vta_did: String,
    /// The VTA context to provision into. Defaults to `oidc-provider`.
    #[serde(default = "default_context")]
    pub context: String,
    /// The DID template to ask for. Defaults to `oidc-provider`.
    #[serde(default = "default_template")]
    pub template: String,
    /// The phase-1 key file, whose DID has been granted admin of `context`.
    pub setup_key_file: PathBuf,
    /// The provider's public URL: `https`, a DNS host, no port. The DID's
    /// services are published under it.
    pub public_url: String,
    /// What the wallet shows for the provider.
    pub service_name: String,
    /// The address the listener binds. Default `0.0.0.0:8443`.
    #[serde(default = "default_listen")]
    pub listen: String,
    /// The allow-list file. Default `allow.toml` beside `config_path`; setup
    /// writes an empty one (nobody admitted) when there is none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_file: Option<PathBuf>,
    /// A DID resolver sidecar for `serve` to resolve through.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolver_url: Option<String>,
    /// Where the DID's keys are kept. Same table as `provider.toml`'s.
    pub secrets: SecretsConfig,
    /// A registered DID-hosting server to publish the DID log to.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webvh_server: Option<String>,
    /// A tenant domain on that server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webvh_domain: Option<String>,
    /// A path on that server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub webvh_path: Option<String>,
    /// The DID method: `webvh` (the default) or `scid`. Without
    /// `webvh_server` the DID is serverless: its log is served from
    /// `public_url`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub did_method: Option<String>,
    /// The DID of the mediator the provider receives TSP and DIDComm
    /// messages through. With it, the DID document advertises a `TSPTransport`
    /// and a `DIDCommMessaging` service naming this one mediator, so a client
    /// that picks "the best transport both documents advertise" can reach the
    /// provider over them. Without it the document advertises HTTPS only, and
    /// a VTC client on `transport = "auto"` that checks the provider's own
    /// document finds no messaging transport in common. Set it only for a
    /// mediator that routes both protocols to this provider.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mediator_did: Option<String>,
}

fn default_context() -> String {
    DEFAULT_CONTEXT.to_string()
}
fn default_template() -> String {
    TEMPLATE_NAME.to_string()
}
fn default_listen() -> String {
    "0.0.0.0:8443".to_string()
}

impl SetupInputs {
    /// Parse and validate a setup file, refusing unknown keys at any depth.
    pub fn from_toml_str(raw: &str) -> anyhow::Result<Self> {
        let mut ignored = Vec::new();
        let de = toml::Deserializer::parse(raw)?;
        let inputs: Self = serde_ignored::deserialize(de, |path| ignored.push(path.to_string()))?;
        if !ignored.is_empty() {
            anyhow::bail!("unknown key(s) in the setup file: {}", ignored.join(", "));
        }
        inputs.validate()?;
        Ok(inputs)
    }

    fn validate(&self) -> anyhow::Result<()> {
        let mut errors = Vec::new();
        if let Err(e) = check_public_url(&self.public_url) {
            errors.push(format!("public_url: {e}"));
        }
        if !self.vta_did.starts_with("did:") {
            errors.push(format!("vta_did must be a DID (got {:?})", self.vta_did));
        }
        if self.context.trim().is_empty() {
            errors.push("context must not be empty".to_string());
        }
        if self.service_name.trim().is_empty() {
            errors.push("service_name must not be empty".to_string());
        }
        if self.listen.parse::<std::net::SocketAddr>().is_err() {
            errors.push(format!(
                "listen must be an address such as 0.0.0.0:8443 (got {:?})",
                self.listen
            ));
        }
        if matches!(self.secrets.backend, Some(SecretBackend::ConfigSeed)) {
            errors.push(
                "secrets.backend = \"config_seed\" would keep the provider's keys in provider.toml"
                    .to_string(),
            );
        }
        match self.did_method.as_deref() {
            None | Some("webvh" | "scid") => {}
            Some(other) => errors.push(format!("did_method must be webvh or scid (got {other:?})")),
        }
        if let Some(mediator) = &self.mediator_did
            && !mediator.starts_with("did:")
        {
            errors.push(format!("mediator_did must be a DID (got {mediator:?})"));
        }
        if self.webvh_server.is_none() && (self.webvh_domain.is_some() || self.webvh_path.is_some())
        {
            errors.push("webvh_domain and webvh_path need webvh_server".to_string());
        }
        if errors.is_empty() {
            Ok(())
        } else {
            anyhow::bail!(
                "the setup file has {} error(s):\n  - {}",
                errors.len(),
                errors.join("\n  - ")
            )
        }
    }

    fn config_dir(&self) -> &Path {
        self.config_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
    }

    /// The data directory: as given, or `data/` beside `provider.toml`.
    pub fn data_dir(&self) -> PathBuf {
        self.data_dir
            .clone()
            .unwrap_or_else(|| self.config_dir().join("data"))
    }

    /// The allow-list file: as given, or `allow.toml` beside `provider.toml`.
    pub fn allow_file(&self) -> PathBuf {
        self.allow_file
            .clone()
            .unwrap_or_else(|| self.config_dir().join("allow.toml"))
    }
}

/// The provisioning ask: the `oidc-provider` template with `URL` set to the
/// public URL, where its log is published, and no admin hand-off. With a
/// `mediator_did`, `SERVICE_TSP` and `SERVICE_DIDCOMM` carry the two messaging
/// entries (both name that mediator); without one they are left out and the
/// template prunes them.
///
/// # Errors
///
/// A `mediator_did` the entries cannot be built for.
pub fn provider_ask(inputs: &SetupInputs) -> Result<ProvisionAsk, TemplateError> {
    let mut ask = ProvisionAsk::for_template(
        inputs.template.clone(),
        BTreeMap::from([("URL".to_string(), Value::String(inputs.public_url.clone()))]),
        inputs.context.clone(),
    )
    .with_label("vti-oidc-provider".to_string());
    let vars: &mut BTreeMap<String, Value> = &mut ask.integration_template_vars;
    for (key, value) in [
        // Sideband hints the VTA reads before rendering: where the log goes.
        ("WEBVH_SERVER", &inputs.webvh_server),
        ("WEBVH_DOMAIN", &inputs.webvh_domain),
        ("WEBVH_PATH", &inputs.webvh_path),
        ("DID_METHOD", &inputs.did_method),
    ] {
        if let Some(value) = value {
            vars.insert(key.to_string(), Value::String(value.clone()));
        }
    }
    if let Some(mediator) = &inputs.mediator_did {
        vars.insert(TSP_SERVICE_VAR.to_string(), tsp_service(mediator)?);
        vars.insert(DIDCOMM_SERVICE_VAR.to_string(), didcomm_service(mediator)?);
    }
    // See the module docs: the provider takes no VTA admin credential.
    ask.admin_template = None;
    ask.admin_template_vars.clear();
    Ok(ask)
}

/// The configuration setup writes for a provisioned DID.
pub fn config_for(inputs: &SetupInputs, service_did: &str) -> ProviderConfig {
    ProviderConfig {
        server: ServerConfig {
            public_url: inputs.public_url.clone(),
            listen: inputs.listen.clone(),
            trusted_proxies: Vec::new(),
            link_host: vti_oob_server::DEFAULT_LINK_HOST.to_string(),
        },
        identity: IdentityConfig {
            service_did: service_did.to_string(),
            service_name: inputs.service_name.clone(),
            did_resolver: inputs
                .resolver_url
                .clone()
                .map(|url| DidResolverConfig { url }),
        },
        store: StoreSection {
            data_dir: inputs.data_dir(),
        },
        secrets: inputs.secrets.clone(),
        admission: AdmissionConfig {
            source: Default::default(),
            allow_file: Some(inputs.allow_file()),
        },
        vtc: None,
        tokens: TokensConfig::default(),
        metrics: Default::default(),
        clients: Vec::new(),
    }
}

/// Phase 2: provision the DID, then keep the keys and write the config.
pub async fn run_from_file(path: &Path) -> anyhow::Result<()> {
    let raw = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("read {}: {e}", path.display()))?;
    let inputs =
        SetupInputs::from_toml_str(&raw).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;

    if inputs.config_path.exists() {
        anyhow::bail!(
            "{} already exists. Setup does not overwrite a provider configuration; move it aside \
             to provision a new one.",
            inputs.config_path.display()
        );
    }
    let setup_key = EphemeralSetupKey::load_from(&inputs.setup_key_file).map_err(|e| {
        anyhow::anyhow!(
            "load the setup key {}: {e}. Run `vti-oidc-provider setup --setup-key-out <path>` \
             first and grant the DID it prints.",
            inputs.setup_key_file.display()
        )
    })?;

    // The store first: a misconfigured backend fails here, before anything is
    // minted at the VTA. And it must be empty: these keys are the only copy
    // this host has, and overwriting another setup's would orphan it.
    let data_dir = inputs.data_dir();
    std::fs::create_dir_all(&data_dir)
        .map_err(|e| anyhow::anyhow!("create {}: {e}", data_dir.display()))?;
    let store = vti_secrets::create_seed_store(&inputs.secrets, &data_dir)
        .map_err(|e| anyhow::anyhow!("open the secret store: {e}"))?;
    if ProviderKeyring::load(&*store).await?.is_some() {
        anyhow::bail!(
            "the configured secret store already holds provider keys. Setup does not overwrite \
             them; point [secrets] at an empty entry (e.g. another keyring_service)."
        );
    }

    eprintln!("Provisioning the provider from {} ...", inputs.vta_did);
    let result = provision(&inputs.vta_did, &setup_key, provider_ask(&inputs)?)
        .await
        .map_err(|e| e.context("provision the OIDC provider"))?;
    let (Some(did), Some(bundle)) = (
        result.integration_did().map(str::to_string),
        result.integration_secrets_bundle(),
    ) else {
        anyhow::bail!("the VTA's bundle carries no integration DID or keys");
    };
    let did_log = result.webvh_log().map(str::to_string);

    let keyring = ProviderKeyring::new(bundle).map_err(|e| {
        e.context(format!(
            "the VTA minted {did} but its keys are unusable, so nothing was saved on this host; \
             remove it at the VTA (`pnm did-mgmt dids …`) and check that the `{}` template was \
             uploaded from `vti-oidc-provider template`",
            inputs.template
        ))
    })?;
    let config = config_for(&inputs, &did);
    let problems = config.validate();
    if !problems.is_empty() {
        anyhow::bail!(
            "the configuration for {did} would be invalid, so nothing was saved:\n  - {}",
            problems.join("\n  - ")
        );
    }

    // Keys first, then the config that names them: a provider.toml never names a
    // DID whose keys were not kept.
    keyring.save(&*store).await?;
    if !store.set_persists_across_restart() {
        eprintln!(
            "warning: the configured secret store does not survive a restart; the provider keys \
             will be lost with this process"
        );
    }

    let did_log_path = match &did_log {
        Some(log) => Some(write_did_log(&data_dir, log)?),
        None => None,
    };
    let allow_written = write_allow_stub(&inputs.allow_file())?;
    write_config(&inputs.config_path, &config)?;

    print_summary(
        &inputs,
        &setup_key,
        &config,
        did_log_path.as_deref(),
        allow_written,
    );
    Ok(())
}

/// Drive one `provision-integration` to its reply, honouring the explicit webvh
/// choice in `ask`, as `vti-witness setup` does.
async fn provision(
    vta_did: &str,
    setup_key: &EphemeralSetupKey,
    ask: ProvisionAsk,
) -> anyhow::Result<ProvisionResultV2> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    tokio::spawn(run_connection_test(
        VtaIntent::FullSetup,
        vta_did.to_string(),
        setup_key.did.clone(),
        setup_key.private_key_multibase().to_string(),
        ask.clone(),
        None,
        tx,
    ));

    let reply = 'outer: loop {
        match rx.recv().await {
            // TSP and REST complete here.
            Some(VtaEvent::Connected { reply, .. }) => break reply,
            Some(VtaEvent::Failed(msg)) => return Err(provision_failed(&msg)),
            // DIDComm: the preflight is done; fly the ask as written.
            Some(VtaEvent::PreflightDone {
                rest_url,
                mediator_did,
                ..
            }) => {
                let (ftx, mut frx) = mpsc::unbounded_channel();
                tokio::spawn(run_provision_flight(
                    vta_did.to_string(),
                    setup_key.did.clone(),
                    setup_key.private_key_multibase().to_string(),
                    mediator_did,
                    rest_url,
                    ask.clone(),
                    None,
                    None,
                    Arc::new(ProviderMessages),
                    ftx,
                ));
                loop {
                    match frx.recv().await {
                        Some(VtaEvent::Connected { reply, .. }) => break 'outer reply,
                        Some(VtaEvent::Failed(msg)) => return Err(provision_failed(&msg)),
                        Some(_) => {}
                        None => {
                            return Err(provision_failed(
                                "provisioning ended without a terminal event",
                            ));
                        }
                    }
                }
            }
            Some(_) => {}
            None => {
                return Err(provision_failed(
                    "provisioning ended without a terminal event",
                ));
            }
        }
    };
    match reply {
        VtaReply::Full(result) => Ok(*result),
        VtaReply::AdminOnly(_) => Err(anyhow::anyhow!(
            "the VTA answered with an admin credential only; the oidc-provider template needs a \
             full provisioning reply"
        )),
    }
}

fn provision_failed(msg: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "VTA provisioning failed: {msg}. Check the VTA DID, that the `{TEMPLATE_NAME}` template \
         is uploaded (`vti-oidc-provider template`), and that the setup DID was granted admin of \
         the provider's context (`pnm contexts create … --admin-did <setup DID>`, or `pnm acl \
         create` if the context already exists)."
    )
}

fn write_did_log(data_dir: &Path, log: &str) -> anyhow::Result<PathBuf> {
    let dir = data_dir.join("did");
    std::fs::create_dir_all(&dir).map_err(|e| anyhow::anyhow!("create {}: {e}", dir.display()))?;
    let path = dir.join("provider.jsonl");
    std::fs::write(&path, log).map_err(|e| anyhow::anyhow!("write {}: {e}", path.display()))?;
    Ok(path)
}

/// The allow-list stub: it admits nobody until an entry is added.
const ALLOW_STUB: &str = "\
# The people who may sign in through this provider. Closed by default: with no
# entry below, nobody can sign in. Re-read when the file's modification time
# changes; a file that does not parse refuses every sign-in until it is fixed.
#
# [[allow]]
# did = \"did:webvh:…:alice\"           # the DID that signs in now
# groups = [\"editors\"]                # optional, static
# previous_dids = [\"did:key:z6Mk…\"]   # optional, oldest first
";

/// Write the stub if there is no allow file yet. `true` when it wrote one.
fn write_allow_stub(path: &Path) -> anyhow::Result<bool> {
    if path.exists() {
        return Ok(false);
    }
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| anyhow::anyhow!("create {}: {e}", parent.display()))?;
    }
    std::fs::write(path, ALLOW_STUB)
        .map_err(|e| anyhow::anyhow!("write {}: {e}", path.display()))?;
    vti_common::secure_file::restrict_file_to_owner(path)
        .map_err(|e| anyhow::anyhow!("restrict {}: {e}", path.display()))?;
    Ok(true)
}

fn write_config(path: &Path, config: &ProviderConfig) -> anyhow::Result<()> {
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        std::fs::create_dir_all(parent)
            .map_err(|e| anyhow::anyhow!("create {}: {e}", parent.display()))?;
    }
    std::fs::write(path, config.to_toml_string()?)
        .map_err(|e| anyhow::anyhow!("write {}: {e}", path.display()))?;
    // It names the secret store; owner-only, as every service config here is.
    vti_common::secure_file::restrict_file_to_owner(path)
        .map_err(|e| anyhow::anyhow!("restrict {}: {e}", path.display()))?;
    Ok(())
}

fn print_summary(
    inputs: &SetupInputs,
    setup_key: &EphemeralSetupKey,
    config: &ProviderConfig,
    did_log: Option<&Path>,
    allow_written: bool,
) {
    println!("OIDC provider setup complete.");
    println!("config_path={}", inputs.config_path.display());
    println!("data_dir={}", config.store.data_dir.display());
    println!("service_did={}", config.identity.service_did);
    println!("issuer={}", config.server.public_url);
    if let Some(path) = did_log {
        println!(
            "did_log path={}: the VTA returned this log; if the DID is serverless, serve it where \
             the DID resolves",
            path.display()
        );
    }
    println!(
        "setup_did={}: never handed off, the provider holds no VTA credential. Its grant ends at \
         its --admin-expires; remove it sooner with `pnm acl delete {}`.",
        setup_key.did, setup_key.did
    );
    let allow = inputs.allow_file();
    if allow_written {
        println!(
            "allow_file={}: written empty, so nobody can sign in yet; add `[[allow]]` entries",
            allow.display()
        );
    } else {
        println!("allow_file={}: kept as it was", allow.display());
    }
    println!(
        "next: add [[clients]] to {} and run `vti-oidc-provider check --config {}`",
        inputs.config_path.display(),
        inputs.config_path.display()
    );
}

#[cfg(test)]
mod tests;
