//! `vtc setup` interactive wizard.
//!
//! Drives the VTA-provisioned bootstrap of a fresh VTC daemon per
//! `tasks/vtc-mvp/vta-driven-keys.md` §3:
//!
//! 1. Prompt the operator for the four configuration knobs (config
//!    path, VTC base URL, VTA DID, context).
//! 2. Mint an ephemeral `did:key` for the round-trip.
//! 3. Pause for the operator to create the target context at the VTA
//!    and grant the ephemeral DID admin access in one step
//!    (`pnm contexts create --id <ctx> --name "VTC" --admin-did <…>
//!    --admin-claim-by 1h`). Matches the canonical
//!    `MediatorMessages` / `WebvhServerMessages` shape so all
//!    template-driven integration setups read the same.
//! 4. Drive `vta_sdk::provision_client::run_provision` with
//!    `VtaIntent::FullSetup` + `ProvisionAsk::for_template
//!    ("vtc-host", { URL = base_url }, ctx)`. `URL` is the daemon's
//!    host base — the template's default `STATUS_LIST_PATH` is
//!    `/v1/status-lists`, so the rendered status-list endpoint is
//!    `{base_url}/v1/status-lists`. Passing the API base with `/v1`
//!    here renders a double-`/v1` endpoint in the DID doc.
//! 5. Open the sealed bundle; extract the `DidKeyMaterial` into a
//!    [`crate::setup::VtcKeyBundle`].
//! 6. Write the bundle into the chosen secret-store backend; the
//!    `did.jsonl` to `<data_dir>/did/<scid>.jsonl`; the config to
//!    `config.toml`. Mint an install token, print the URL.
//!
//! Refuses to re-run on an already-set-up daemon (config or seed
//! present).

use crate::clock;
use crate::store::keyspaces;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use dialoguer::{Confirm, Input};
use serde_json::Value as JsonValue;
use tokio::sync::mpsc;
use tracing::warn;
use vta_sdk::client::VtaClient;
use vta_sdk::did_templates::{
    DIDCOMM_SERVICE_VAR, TRUST_REGISTRY_SERVICE_VAR, TSP_SERVICE_VAR, didcomm_service,
    referral_service, tsp_service,
};
use vta_sdk::key_assurance::KeyAssuranceLevel;
use vta_sdk::provision_client::{
    EphemeralSetupKey, OperatorMessages, Protocol, ProvisionAsk, ProvisionResultV2, ResolvedVta,
    VtaEvent, VtaIntent, VtaReply, resolve_vta, run_connection_test, run_provision_flight,
};

use vti_common::config::StoreConfig;
use vti_common::error::AppError;
use vti_common::own_text;
use vti_common::setup::secrets_prompt::{
    BackendResolvers, SecretsBackendChoice, SecretsPromptError,
};
use vti_common::store::Store;
use vti_common::terminal::{OwnText, print_own};
use vti_common::terminal::{one_word, shown_short};
use vti_secrets::setup::SetupPrompter;

use crate::config::{AppConfig, AuthConfig, LogConfig, MessagingConfig, SecretsConfig};
use crate::install::{
    INSTALL_TOKEN_DEFAULT_TTL_SECS, InstallTokenSigner, InstallTokenStore,
    mint_passkey_install_token,
};
use crate::keys::seed_store::{create_secret_store, secret_is_in_config, variable_supplies_keys};
use crate::setup::VtcKeyBundle;

/// Entry point bound to `Commands::Setup` in `main.rs`.
///
/// `single_admin` (`--single-admin`) answers the single-administrator-mode
/// question in advance, and `key_assurance` (`--key-assurance`) the key
/// assurance question: `None` asks, defaulting to level 2.
pub async fn run_setup_wizard(
    config_path: Option<PathBuf>,
    single_admin: bool,
    key_assurance: Option<KeyAssuranceLevel>,
) -> Result<(), AppError> {
    require_terminal(std::io::IsTerminal::is_terminal(&std::io::stdin()))?;
    intro_banner();
    let plan = collect_interactive(config_path, single_admin, key_assurance).await?;
    let outcome = apply(plan).await?;
    print_setup_summary_interactive(&outcome)?;
    Ok(())
}

/// Refuse the interactive wizard without a terminal on stdin, naming the
/// unattended path (#2593).
///
/// Without this, `vtc setup` in a Dockerfile, a systemd unit or CI dies at
/// its first prompt with a terminal I/O error that says nothing about the
/// two-phase `--setup-key-out` / `--from` flow that exists for exactly that.
fn require_terminal(stdin_is_terminal: bool) -> Result<(), AppError> {
    if stdin_is_terminal {
        return Ok(());
    }
    Err(AppError::Config(
        "`vtc setup` is interactive and stdin is not a terminal. For unattended setup run it \
         in two phases: `vtc setup --setup-key-out <key-file>` (then authorise the printed DID \
         at the VTA), and `vtc setup --from <setup.toml>`. See \
         docs/03-vtc/non-interactive-setup.md."
            .into(),
    ))
}

/// Gather every operator decision interactively and assemble a
/// fully-resolved [`WizardPlan`]. This is the TTY half — prompts plus
/// the live VTA round-trips (DID resolution, the ACL-grant pause, the
/// did-hosting picker). The non-interactive `setup --from <toml>` path
/// builds the same plan from a file and feeds it to the same [`apply`],
/// so the two never drift.
async fn collect_interactive(
    config_path: Option<PathBuf>,
    single_admin: bool,
    key_assurance: Option<KeyAssuranceLevel>,
) -> Result<WizardPlan, AppError> {
    let config_path = prompt_config_path(config_path)?;
    refuse_if_already_set_up(&config_path)?;

    let inputs = prompt_inputs(single_admin)?;

    // 1. Resolve the VTA DID once, up front. This doubles as an early
    //    "is the VTA DID valid?" check — bail-fast on a typo rather than
    //    after the operator has gone off to grant the ACL — and feeds
    //    both the mediator suggestion below and the REST URL the
    //    did-hosting picker needs later. A resolution failure isn't fatal:
    //    the operator can still supply a mediator by hand and the picker
    //    degrades to the VTA's own server auto-selection.
    let resolved: Option<ResolvedVta> = match resolve_vta(&inputs.vta_did).await {
        Ok(r) => Some(r),
        Err(e) => {
            warn!(
                error = %e,
                vta_did = %inputs.vta_did,
                "could not resolve VTA DID — mediator suggestion + did-hosting picker unavailable"
            );
            None
        }
    };

    // 2. Mediator choice, then which transports to advertise over it. Both
    //    happen before the mint below, because the answers become service
    //    entries in the document being minted and cannot be added afterwards.
    let messaging = prompt_messaging(resolved.as_ref().and_then(vta_mediator))?;
    let transports = match messaging.as_ref() {
        Some(m) => prompt_transports(&m.mediator_did)?,
        // No mediator, nothing to advertise. The document carries REST only.
        None => Vec::new(),
    };
    let provision_transport = prompt_provision_transport(resolved.as_ref())?;
    let vta_leg = messaging_leg(resolved.as_ref(), &transports);

    // An explicit `--key-assurance 2` is checked against everything known so
    // far before the operator is sent to grant anything at the VTA: messaging,
    // the shared leg, the did:scid choices. The method and the attest probe
    // come after the grant (they need it), and are checked there.
    if let Some(level @ KeyAssuranceLevel::RoleSeparated) = key_assurance {
        let known = LevelFacts {
            // Not chosen yet: did:webvh, the method level 2 needs, so only the
            // other facts can refuse here.
            identity_method: IdentityMethod::Webvh,
            has_messaging: messaging.is_some(),
            did_method: inputs.did_method,
            scid_also_known_as: inputs.scid_also_known_as,
            vta_leg,
        };
        let why = level_refusals(&known, level);
        if !why.is_empty() {
            return Err(AppError::Validation(format!(
                "cannot set the community up at key assurance level 2 (nothing was granted or \
                 minted): {}",
                why.join("; ")
            )));
        }
    }

    // 3. Mint the ephemeral DID first so we can show it to the
    //    operator before they pick a secret-store backend (the
    //    pause for the ACL step is the slow part — get the
    //    decision-needed-from-the-operator instructions on screen
    //    before asking them anything else).
    let setup_key = EphemeralSetupKey::generate()
        .map_err(|e| AppError::Internal(format!("failed to generate ephemeral setup key: {e}")))?;
    // A VTA whose own identity is at key assurance level 2 provisions only
    // for a super-admin (VTI-VTA-009): read it off its DID document so the
    // grant printed is one that can pass. Unknown (the document did not
    // resolve) prints the scoped form, and the VTA's refusal names the fix.
    let needs_super_admin =
        vta_sdk::provision_client::grant::vta_provisioning_needs_super_admin(&inputs.vta_did)
            .await
            .unwrap_or(false);
    print_acl_step(&inputs, &setup_key, needs_super_admin);
    if !Confirm::new()
        .with_prompt("Has the ACL grant been created at the VTA?")
        .default(false)
        .interact()
        .map_err(prompt_err)?
    {
        return Err(AppError::Validation("setup aborted".into()));
    }

    // 4. Choose where the VTC DID is published. The ACL grant just
    //    landed, so the ephemeral key can now authenticate to the VTA and
    //    enumerate its did-hosting servers + tenant domains for an
    //    interactive picker. Done before the secrets prompt so any auth /
    //    listing failure surfaces while the operator is still engaged.
    let (identity_method, webvh) = select_webvh_target(resolved.as_ref(), &setup_key).await?;

    // 4a. The community's key assurance level (VTI-KEY-070 onward): level 2
    //     by default, level 1 as an explicit opt-out. Asked once the method
    //     and messaging are known, since a did:webs and a community without
    //     messaging cannot be at level 2, and after the grant, since whether
    //     the VTA serves `vta/dids/attest/0.1` is asked with the setup key.
    let key_assurance = decide_key_assurance_interactive(
        key_assurance,
        &LevelFacts {
            identity_method,
            has_messaging: messaging.is_some(),
            did_method: inputs.did_method,
            scid_also_known_as: inputs.scid_also_known_as,
            vta_leg,
        },
        resolved.as_ref(),
        &setup_key,
        provision_transport,
    )
    .await?;

    // 5. Pick a secrets-store backend. We delay this until after
    //    the ACL pause because the operator may want to interrupt
    //    setup at this point (e.g. realise they typed the VTA URL
    //    wrong); resolving the keyring path before the VTA
    //    round-trip avoids burning a useful slot at the storage
    //    layer.
    let secrets = super::secrets_prompt::prompt_secrets_config(&config_path)?;

    Ok(WizardPlan {
        config_path,
        // The transport choice is gathered at step 2 (it needs the mediator),
        // long after `prompt_inputs` built the rest. Folded in here rather than
        // threaded through every intervening prompt.
        inputs: WizardInputs {
            transports,
            provision_transport,
            identity_method,
            key_assurance,
            ..inputs
        },
        webvh,
        secrets,
        messaging,
        setup_key,
    })
}

/// Provision the VTC against the VTA and write every piece of on-disk
/// state (did.jsonl, config.toml, the sealed key bundle, the install
/// token). Deliberately free of prompts — both the interactive wizard
/// and `setup --from <toml>` drive this identical effect path, so the
/// non-interactive flow can't diverge from the interactive one. Returns
/// the facts the caller presents; it does not print.
pub(crate) async fn apply(plan: WizardPlan) -> Result<SetupOutcome, AppError> {
    let WizardPlan {
        config_path,
        inputs,
        webvh,
        secrets,
        messaging,
        setup_key,
    } = plan;

    // Before the VTA is asked: its answer spends the setup key.
    check_keys_last(
        &secrets,
        crate::config::SecretVar::KeyBundle.value().as_deref(),
    )?;

    // Drive the provision-integration round-trip. Capture and discard
    // event traffic so the setup UX stays terse — long-form progress UX
    // is for `pnm`, not the daemon setup flow.
    let provision = run_provision_quietly(&inputs, &webvh, messaging.as_ref(), &setup_key).await?;

    persist_then_grant(
        config_path,
        inputs,
        secrets,
        messaging,
        provision,
        write_attestation_grant,
    )
    .await
}

/// How long one transport may take to connect to the VTA during setup
/// before the next is tried ([`connect_client`]).
const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

/// How long the VTA may take to answer one request once connected (the
/// attest question, the community's entry) before setup gives up on it.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);

/// A connected setup client: what [`bounded_request`] shuts down.
pub(crate) trait SetupSession {
    fn close(&self) -> impl std::future::Future<Output = ()> + Send;
}

impl SetupSession for VtaClient {
    async fn close(&self) {
        self.shutdown().await;
    }
}

/// Await `request` (made on the connected `client`) for at most `timeout`,
/// then shut the client down on every path, a timeout included.
///
/// A connect cut off part way is the SDK's to clean up (see
/// [`connect_client`]); a connected client is this function's.
///
/// The client lives outside the timed future, so a request that never answers
/// is abandoned without dropping a live session: a dropped DIDComm or TSP
/// session keeps reconnecting, and its next connect for the same DID (the
/// provisioning, after a probe) fights it for the mediator's one socket per
/// DID, which can lose the provisioning's reply after its grant is spent.
pub(crate) async fn bounded_request<C, T>(
    client: &C,
    timeout: Duration,
    request: impl std::future::Future<Output = T>,
) -> Result<T, String>
where
    C: SetupSession,
{
    // `request` is consumed here, finished or abandoned, before the close.
    let answer = tokio::time::timeout(timeout, request).await;
    client.close().await;
    answer.map_err(|_| format!("no answer from the VTA within {}s", timeout.as_secs()))
}

/// What [`apply`] does once the VTA has answered: persist everything first,
/// then, for a community delivered at level 2, write its entry at the VTA.
///
/// The order matters (R2.1). Until [`persist_provisioned`] returns, the only
/// copy of the minted community's keys is in this process: its DID is
/// published, the setup DID's grant is spent and the sealed bundle cannot be
/// fetched again. So nothing remote runs in between. The entry is a separate
/// remote effect nothing local depends on: when it fails or times out (each
/// connection and the write are bounded inside `write`, which shuts its
/// client down on every path), setup still completes and reports it
/// unwritten, with the `pnm` command to run instead.
pub(crate) async fn persist_then_grant<W, Fut>(
    config_path: PathBuf,
    inputs: WizardInputs,
    secrets: SecretsConfig,
    messaging: Option<MessagingConfig>,
    provision: ProvisionResultV2,
    write: W,
) -> Result<SetupOutcome, AppError>
where
    W: FnOnce(GrantTarget) -> Fut,
    Fut: std::future::Future<Output = AttestationGrant>,
{
    let target = provisioned_level_of(&provision)
        .is_some_and(|l| l >= KeyAssuranceLevel::RoleSeparated)
        .then(|| GrantTarget::of(&inputs, &provision));

    let mut outcome =
        persist_provisioned(config_path, inputs, secrets, messaging, provision).await?;

    if let Some(target) = target {
        // stderr: `setup --from` keeps stdout for its key=value block.
        eprintln!("Writing the community's sign-attestation grant at the VTA...");
        outcome.attestation_grant = Some(write(target).await);
    }
    Ok(outcome)
}

/// Refuse where the service would not start with the keys setup is about to
/// get: `variable`, the value of [`crate::config::SecretVar::KeyBundle`], would
/// supply others.
fn check_keys_last(secrets: &SecretsConfig, variable: Option<&str>) -> Result<(), AppError> {
    if !variable_supplies_keys(secrets, variable) {
        return Ok(());
    }
    Err(AppError::Config(format!(
        "{name} is set, and this VTC would take its keys from it and not use those that setup \
         creates. Nothing was changed. Unset {name} and run setup again",
        name = crate::config::SecretVar::KeyBundle.name()
    )))
}

/// Everything [`apply`] does once the VTA has answered: the VTC's DID log (a
/// did:webvh's) or nothing (a did:webs's), `config.toml`, the key bundle, the
/// keyspaces and the install token. Split from the round-trip so a test can
/// hand it what a VTA returns.
pub(crate) async fn persist_provisioned(
    config_path: PathBuf,
    inputs: WizardInputs,
    secrets: SecretsConfig,
    messaging: Option<MessagingConfig>,
    provision: ProvisionResultV2,
) -> Result<SetupOutcome, AppError> {
    let integration_did = provision
        .integration_did()
        .ok_or_else(|| {
            AppError::Internal(
                "VTA returned a bundle with no integration DID — vtc-host template should mint \
                 one"
                .into(),
            )
        })?
        .to_string();
    let integration_key = provision.integration_key().ok_or_else(|| {
        AppError::Internal(
            "VTA returned a bundle with no integration key material — vtc-host bundle is \
             malformed"
                .into(),
        )
    })?;
    let mut bundle =
        VtcKeyBundle::from_did_key_material_v2(integration_did.clone(), integration_key);
    // The level the bundle declares: its role keys, its document, its log.
    let level = provisioned_level_of(&provision);
    // At level 2 the bundle's Ed25519 key is the `operational` key. Without a
    // root of its own every long-lived local key — the at-rest storage key,
    // the install-token signer, the audit key, the hidden-vetting and voting
    // keys — would derive from it (VTI-KEY-079, VTI-KEY-114): generate an
    // independent one, stored with the bundle in the chosen secret store.
    if level.is_some_and(|l| l >= KeyAssuranceLevel::RoleSeparated) {
        bundle.generate_derivation_root()?;
    }

    // 5. Persist the did.jsonl log so the daemon's `GET
    //    /.well-known/did.jsonl` route can serve it after restart.
    //
    //    A did:webs has no log for the VTC to keep: its VTA published the key
    //    event stream (`keri.cesr`) at the did-hosting server, which derives
    //    `did.json` from it, and every later change to it is the VTA's
    //    (`vta/webs/dids/update`). So nothing is written, and the bundle must
    //    carry the stream instead — proof the VTA minted what was asked.
    let data_dir = default_data_dir_for(&config_path);
    check_identity_matches(inputs.identity_method, &integration_did)?;
    match inputs.identity_method {
        IdentityMethod::Webvh => {
            let did_log = provision.webvh_log().ok_or_else(|| {
                AppError::Internal(format!(
                    "the VTA did not return a did.jsonl for the VTC's DID {integration_did}"
                ))
            })?;
            let label = did_log_label_or_err(&integration_did)?;
            write_did_log(&data_dir, &label, did_log)?;
        }
        IdentityMethod::Webs => {
            provision.webs_keri_cesr().ok_or_else(|| {
                AppError::Internal(format!(
                    "the VTA returned no key event stream (keri.cesr) for the VTC's DID \
                     {integration_did}: a VTA older than did:webs provisioning (#2695) \
                     cannot mint a did:webs VTC"
                ))
            })?;
        }
    }

    // 6. Materialise the config. We hold off writing it to disk until
    //    step 7 because the config-secret backend stores the key bundle
    //    *inside* the config file itself.
    let mut app_config = build_app_config(
        config_path.clone(),
        integration_did.clone(),
        inputs.vta_did.clone(),
        inputs.base_url.clone(),
        data_dir.clone(),
        secrets,
        messaging,
    )?;
    // VTI-APV-022: written only when chosen (`skip_serializing_if`), so a
    // config.toml that does not mention it is a community without it.
    app_config.acl.single_admin_mode = inputs.single_admin_mode;
    app_config.dids.default_did_method = inputs.did_method;
    app_config.dids.scid_also_known_as = inputs.scid_also_known_as;
    // Where the VTC's DID lives at its VTA: what its entry there must cover for the VTA
    // to act as the community (`rooms::vta_access`).
    app_config.vta_context = Some(inputs.context.clone());

    // 7. Persist the key bundle via the chosen backend.
    //
    //    Every backend except config-secret is a writable store the
    //    daemon reads back at runtime: write the config first (so
    //    `create_secret_store` resolves the right backend), then `.set()`
    //    the bundle.
    //
    //    The config-secret backend is read-only at runtime by design — its
    //    bytes live inline in `[secrets] secret` in config.toml, and
    //    `ConfigSecretStore::set` deliberately errors. For that backend we
    //    hex-encode the bundle into the config and let the config write
    //    carry it to disk instead of calling `.set()`.
    //    Which one it is, `secret_is_in_config` says as the factory does:
    //    `secrets_choice_to_config` seeds `secret = Some("")` when the
    //    interactive operator picks the inline backend, and a setup file names
    //    `backend = "config"` and leaves `secret` empty. A `secret` beside
    //    another backend is not read, and gets no keys. Mirrors the VTA
    //    wizard's config-seed handling in `vta-service/src/setup/interactive.rs`.
    let bundle_bytes = bundle.to_secret_store_bytes()?;
    if secret_is_in_config(&app_config.secrets) {
        app_config.secrets.secret = Some(hex::encode(&bundle_bytes));
        write_config_toml(&config_path, &app_config)?;
    } else {
        write_config_toml(&config_path, &app_config)?;
        let secret_store = create_secret_store(&app_config)
            .map_err(|e| AppError::Config(format!("failed to construct secret store: {e}")))?;
        secret_store
            .set(&bundle_bytes)
            .await
            .map_err(|e| AppError::SecretStore(format!("failed to store VTC key bundle: {e}")))?;
    }

    // 8. Materialise the keyspaces so a `vtc` start doesn't have
    //    to pay the partition-create cost.
    open_keyspaces(&app_config)?;

    // 8a. Seed the key assurance floor from what the bundle declares (L-D):
    //     a community provisioned at level 2 is then never assumed to be at
    //     level 1 when nothing can read its document — not even on its first
    //     boot, before any document has been read.
    if let Some(level) = level.filter(|l| *l >= KeyAssuranceLevel::RoleSeparated) {
        seed_key_assurance_floor(&app_config, &integration_did, &bundle_bytes, level).await?;
    }

    // 8b. Hand the long-term admin key over as an owner-only file in the data
    // directory — never on a terminal (#2703). The integration key doesn't
    // contain the admin private key; it comes from the provision result.
    let admin_key_file = provision
        .admin_key()
        .map(|key| write_admin_key_file(&data_dir, key))
        .transpose()?;

    // 9. Mint a one-shot install token. The operator claims the community
    //    with a passkey on the running daemon; the founder is that passkey's
    //    own `did:key`. The admin DID below — the rotated long-term DID the
    //    VTA returned from the bootstrap — is not named by the token: an
    //    operator who wants it to administer the VTC too (CLI access) grants
    //    it with `offline_acl_add_command`, printed in the summary.
    let admin_did = provision.admin_did().to_string();
    if let Some(warning) = single_admin_warning(&inputs) {
        eprintln!("{warning}");
    }
    if inputs.co_admin_did.as_deref() == Some(admin_did.as_str()) {
        return Err(AppError::Config(format!(
            "the second administrator ({admin_did}) is the first one; name a different DID, \
             or leave it out"
        )));
    }
    let (install_url, claim_code) = mint_initial_install_token(
        &app_config,
        &bundle,
        inputs.co_admin_did.as_deref(),
        &inputs.base_url,
    )
    .await?;

    Ok(SetupOutcome {
        vtc_did: integration_did,
        admin_did,
        config_path,
        data_dir,
        install_url,
        claim_code,
        admin_key_file,
        single_admin_mode: inputs.single_admin_mode,
        key_assurance: level,
        requested_key_assurance: inputs.key_assurance,
        attestation_grant: None,
    })
}

/// The key assurance level a provisioning delivered: the highest its role keys,
/// its document and its log declare (`credentials::issuer::provisioned_level`).
fn provisioned_level_of(provision: &ProvisionResultV2) -> Option<KeyAssuranceLevel> {
    crate::credentials::issuer::provisioned_level(
        provision.integration_role_keys().map(|k| k.assurance_level),
        &provision.payload.config.did_document,
        provision.webvh_log(),
    )
}

/// The warning for single-administrator mode chosen beside a second
/// administrator: allowed, but the mode should be on only where every
/// administrator is the same person (VTI-APV-022 item 2).
pub(crate) fn single_admin_warning(inputs: &WizardInputs) -> Option<String> {
    (inputs.single_admin_mode && inputs.co_admin_did.is_some()).then(|| {
        "warning: single-administrator mode is set, and a second administrator \
         (co_admin_did) is installed too. The mode waives another administrator's consent \
         whether or not other administrators exist, so neither administrator's operations will \
         wait for the other. Keep it only if co_admin_did is another of your own identifiers \
         (VTI-APV-022)."
            .to_string()
    })
}

/// Print the rich, interactive completion summary. The admin private key is
/// never printed, only the owner-only file holding it (#2703).
fn print_setup_summary_interactive(outcome: &SetupOutcome) -> Result<(), AppError> {
    println!();
    println!("\x1b[1;32m✅ VTC setup complete.\x1b[0m");
    println!();
    println!(
        "VTC DID:       {}",
        vti_common::terminal::shown(&outcome.vtc_did)
    );
    println!(
        "Admin DID:     {}",
        vti_common::terminal::shown(&outcome.admin_did)
    );
    println!("Config:        {}", outcome.config_path.display());
    println!("Data dir:      {}", outcome.data_dir.display());
    if outcome.single_admin_mode {
        println!(
            "Single-administrator mode: on ([acl] single_admin_mode in config.toml; \
             VTI-APV-022)"
        );
    }
    if let Some(level) = outcome.key_assurance {
        println!("Key assurance: {}", key_assurance_summary(level));
    }
    if let Some(shortfall) = level_shortfall(outcome) {
        println!();
        println!("\x1b[1;31mWARNING:\x1b[0m {shortfall}");
    }
    println!();
    match &outcome.attestation_grant {
        Some(AttestationGrant::Written { writer }) => {
            println!(
                "The VTC's entry at the VTA is written (initiator, with its seal: a \
                 sign-attestation grant for its own DID, VTI-ACL-111)."
            );
            println!("{}", grant_writer_note(writer));
            println!();
        }
        Some(AttestationGrant::NotWritten { reason, command }) => {
            println!(
                "\x1b[1;33mThe VTC's entry at the VTA was not written\x1b[0m ({reason}).",
                reason = vti_common::terminal::shown(reason)
            );
            println!("Until it is, the community can issue no credential, invitation or status");
            println!(
                "list: at level 2 the VTA signs them, and only for an entry holding its seal."
            );
            println!("Run, as an administrator of this context at the VTA:");
            println!(
                "  {command}",
                command = vti_common::terminal::shown(command)
            );
            println!(
                "(If the entry may already exist, `pnm acl get <vtc-did>` says; then use \
                 `pnm acl update <vtc-did> --attestation-grant <vtc-did>` instead.)"
            );
            println!(
                "The grant lasts only while the entry of the administrator who writes it does \
                 (VTI-ACL-112)."
            );
            println!();
        }
        None => {}
    }
    if let Some(key_file) = outcome.admin_key_file.as_deref() {
        // Only the path: a key printed to a terminal lands in scrollback
        // and any session recording (#2703).
        println!(
            "\x1b[1;33mAdmin key:\x1b[0m     {} (owner-only; needed for CLI access as the admin \
             DID — move it to where that client keeps its keys, then delete this copy)",
            key_file.display()
        );
        println!();
    }
    println!("\x1b[1mInstall URL (one-shot, 15 min TTL):\x1b[0m");
    println!("  {}", outcome.install_url);
    println!();
    println!("\x1b[1mClaim code (required at claim time):\x1b[0m");
    println!("  {}", outcome.claim_code);
    println!();
    println!("Both URL and code are needed to claim the community. The code is shown");
    println!("only once and not persisted — copy it before continuing.");
    println!();
    println!("Next steps:");
    println!("  1. Run `vtc` to start the daemon.");
    println!("  2. Open the install URL in your browser.");
    println!("  3. Enter the claim code when prompted, then register your passkey.");
    println!("     The first administrator is the passkey's own did:key.");
    println!();
    // VTI-11: nothing is in the ACL until the install is claimed. The admin
    // DID above is not the passkey's, so say how to grant it — for CLI access,
    // or instead of the browser claim (docs/03-vtc/bootstrap-runbook.md,
    // Path B).
    println!("The admin DID above is not made an administrator by the install URL.");
    println!("To grant it (CLI access, or instead of a browser), with the daemon stopped:");
    println!("  {}", offline_acl_add_command(outcome));
    println!();
    Ok(())
}

/// Write the long-term admin key the VTA returned to
/// `<data_dir>/keys/admin-key.json` (directory `0700`, file `0600`, created
/// new) and return the path. The file is the [`DidKeyMaterialV2`] JSON the VTA
/// sealed to the setup key.
///
/// This is the hand-over the rest of setup already uses for key material
/// that must outlive the run (`--setup-key-out`, `vtc keys request`): an
/// owner-only file, never a terminal (#2703). An existing `admin-key.json`
/// (a re-run against the same data directory) is never overwritten — it may
/// be the only copy of an earlier admin key — so the new one gets a
/// timestamped name beside it.
///
/// [`DidKeyMaterialV2`]: vta_sdk::sealed_transfer::DidKeyMaterialV2
pub(crate) fn write_admin_key_file(
    data_dir: &std::path::Path,
    key: &vta_sdk::sealed_transfer::DidKeyMaterialV2,
) -> Result<PathBuf, AppError> {
    let io_err = |what: &str, path: &std::path::Path, e: std::io::Error| {
        AppError::Io(std::io::Error::new(
            e.kind(),
            format!("{what} {}: {e}", path.display()),
        ))
    };
    let dir = data_dir.join("keys");
    std::fs::create_dir_all(&dir).map_err(|e| io_err("create key dir", &dir, e))?;
    crate::secure_file::restrict_dir_to_owner(&dir)
        .map_err(|e| io_err("harden key dir perms", &dir, e))?;

    let json = zeroize::Zeroizing::new(
        serde_json::to_vec_pretty(key)
            .map_err(|e| AppError::Internal(format!("serialise admin key: {e}")))?,
    );
    let path = dir.join("admin-key.json");
    match vti_common::secure_file::write_secret_file(&path, &json) {
        Ok(()) => Ok(path),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let path = dir.join(format!("admin-key.{}.json", clock::ical(SystemTime::now())));
            vti_common::secure_file::write_secret_file(&path, &json)
                .map_err(|e| io_err("write admin key", &path, e))?;
            Ok(path)
        }
        Err(e) => Err(io_err("write admin key", &path, e)),
    }
}

/// One line on the level the community was set up at.
pub(crate) fn key_assurance_summary(level: KeyAssuranceLevel) -> &'static str {
    match level {
        KeyAssuranceLevel::SingleKey => "level 1 (one signing key, held by this VTC)",
        _ => {
            "level 2 (separated key roles: the VTA signs the community's credentials, \
             invitations and status lists, vta/dids/attest/0.1)"
        }
    }
}

/// The offline command that grants the setup's admin DID without the
/// install claim — the runbook's "Path B".
pub(crate) fn offline_acl_add_command(outcome: &SetupOutcome) -> String {
    format!(
        "vtc --config {} acl add --did {} --role admin --label \"first admin\"",
        outcome.config_path.display(),
        outcome.admin_did
    )
}

// ---------------------------------------------------------------------------
// Input collection
// ---------------------------------------------------------------------------

pub(crate) struct WizardInputs {
    /// Daemon's host base URL (e.g. `https://vtc.example.com`). The
    /// three surfaces — API, admin UX, public website — all mount
    /// under this in path mode (the default). Stored verbatim as
    /// `public_url` in the config and passed as the `vtc-host`
    /// template's `URL` var.
    pub(crate) base_url: String,
    pub(crate) vta_did: String,
    pub(crate) context: String,
    /// DID of the trust registry authoritative for this community, when it
    /// has one. Renders a `TrustRegistry` referral into the VTC's DID
    /// document so a client holding only the community's DID can resolve one
    /// hop to its registry instead of being configured with both.
    ///
    /// Optional: a community with no registry omits it and the service entry
    /// is pruned. The VTC cannot re-sign its own log, so changing it after
    /// mint is a VTA-side `pnm did-mgmt dids edit` — then, for a VTC serving
    /// its own `did.jsonl`, `cnm did-log install` with the extended log.
    pub(crate) registry_did: Option<String>,
    /// Messaging transports to advertise in the community's DID document.
    ///
    /// Empty when the operator skipped messaging — the document then carries
    /// REST only, and nothing can be delivered to this community over a
    /// mediator by any route a DID-driven client would find.
    ///
    /// Changeable after mint the same way as [`Self::registry_did`] — a
    /// VTA-side `dids edit`, then `cnm did-log install` for a self-hosted VTC
    /// — but that is a second, manual step, so setup is the moment to say how
    /// this community can be reached.
    pub(crate) transports: Vec<Transport>,
    /// A second unrestricted admin to install beside the first (VTI-APV-014).
    ///
    /// Making anyone an unrestricted admin needs another unrestricted admin's
    /// consent, and a community installed with one has nobody to give it — it
    /// could only add a second through the offline break-glass. Naming one here
    /// lets the community grant remotely from its first day. The install
    /// bootstrap writes it alongside the first admin; it needs no passkey to
    /// consent, since a decision is a document its DID signs.
    pub(crate) co_admin_did: Option<String>,
    /// Run the community in **single-administrator mode** (VTI-APV-022):
    /// every administrator is one person, so an operation that ordinarily
    /// needs another administrator's consent is authorized by the requester's
    /// passkey gesture bound to it, audited at `Critical`. Host
    /// configuration — written to `config.toml` as `[acl] single_admin_mode =
    /// true`, only when chosen, and never settable online.
    pub(crate) single_admin_mode: bool,
    /// The transport to provision over, or `None` for the runner's automatic
    /// TSP > DIDComm > REST. Automatic moves on only when a transport fails to
    /// connect; a reply lost after the VTA acted on the request is final,
    /// because the setup DID's bootstrap entry is claimed by then. Forcing one
    /// up front is the way round a mediator that drops replies (OpenVTC #501).
    /// Not persisted: it only decides how setup reaches the VTA.
    pub(crate) provision_transport: Option<ProvisionTransport>,
    /// How the community's own DID, and those it mints later, are presented:
    /// `webvh` or `scid` (VTI-VTC-004). `None` → the VTA's `[dids]`. Sent with
    /// the `vtc-host` provisioning and written to `[dids]`.
    pub(crate) did_method: Option<vta_sdk::did_scid::DidMethod>,
    /// Whether the community's logs list their did:scid alias. `None` → the
    /// VTA's `[dids]`.
    pub(crate) scid_also_known_as: Option<bool>,
    /// The method of the community's **own** DID: a `did:webvh` (the
    /// default, presented per `did_method`) or a level-1 `did:webs`
    /// (VTI-KEY-001, VTI-KEY-146). Distinct from `did_method`, which also
    /// decides how the DIDs the community mints later are presented, and which
    /// only a did:webvh log has.
    pub(crate) identity_method: IdentityMethod,
    /// The key assurance level of the community's own DID (VTI-KEY-070
    /// onward, D3: new communities only). Level 2, the default, is minted from
    /// `vtc-key-roles`: the VTA keeps its `attestation` and `update` keys, the
    /// VTC holds only its `operational` and `messaging` keys, and every
    /// credential, invitation and status list it issues is signed through its
    /// VTA (`vta/dids/attest/0.1`, VTI-KEY-080, VTI-KEY-111). Level 1 is the
    /// explicit opt-out (`vtc-host`), and a did:webs is always level 1.
    pub(crate) key_assurance: KeyAssuranceLevel,
}

/// The method of the VTC's own durable DID (VTI-KEY-001).
///
/// A `did:webs` VTC is provisioned from `vtc-host-classical` — `vtc-host`
/// without its post-quantum second signing key, which a level-1 did:webs cannot
/// hold (CONVENTIONS.md 0.2 §9.2) — with `DID_METHOD=webs`, and published by the
/// VTA at a did-hosting server: it has no serverless mode and no `did.jsonl`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum IdentityMethod {
    /// `did:webvh` (or its `did:scid` presentation), from `vtc-host`.
    #[default]
    Webvh,
    /// A level-1 `did:webs`, from `vtc-host-classical`.
    Webs,
}

impl IdentityMethod {
    /// The DID template the VTC's identity is provisioned from at `level`:
    /// `vtc-key-roles` for a did:webvh at level 2, `vtc-host` at level 1, and
    /// `vtc-host-classical` for a did:webs, which is always level 1 (a level-2
    /// did:webs is refused before this is asked, [`level_refusals`]).
    pub(crate) fn template(self, level: KeyAssuranceLevel) -> &'static str {
        match (self, level) {
            (Self::Webs, _) => "vtc-host-classical",
            (Self::Webvh, KeyAssuranceLevel::SingleKey) => "vtc-host",
            (Self::Webvh, _) => "vtc-key-roles",
        }
    }
}

/// The transport `vtc setup` provisions over, when the operator forces one.
///
/// Distinct from [`Transport`], which selects what the community *advertises*:
/// this is how setup reaches the *VTA*, and REST is a choice here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum ProvisionTransport {
    Tsp,
    Didcomm,
    Rest,
}

impl ProvisionTransport {
    /// The runner's `force_transport` vocabulary.
    pub(crate) fn protocol(self) -> Protocol {
        match self {
            ProvisionTransport::Tsp => Protocol::Tsp,
            ProvisionTransport::Didcomm => Protocol::DidComm,
            ProvisionTransport::Rest => Protocol::Rest,
        }
    }

    /// The transports `resolved` advertises, in the runner's preference order.
    fn advertised(resolved: &ResolvedVta) -> Vec<Self> {
        [
            (resolved.tsp_mediator_did.is_some(), ProvisionTransport::Tsp),
            (resolved.mediator_did.is_some(), ProvisionTransport::Didcomm),
            (resolved.rest_url.is_some(), ProvisionTransport::Rest),
        ]
        .into_iter()
        .filter_map(|(on, t)| on.then_some(t))
        .collect()
    }

    fn label(self) -> &'static str {
        match self {
            ProvisionTransport::Tsp => "TSP",
            ProvisionTransport::Didcomm => "DIDComm",
            ProvisionTransport::Rest => "REST",
        }
    }
}

/// Ask which transport to provision over, when the VTA advertises more than
/// one. `None` (automatic) without asking otherwise — including when the DID
/// did not resolve, where the runner reports that itself.
fn prompt_provision_transport(
    resolved: Option<&ResolvedVta>,
) -> Result<Option<ProvisionTransport>, AppError> {
    use dialoguer::Select;

    let advertised = resolved
        .map(|r| leg_order(r, None, None))
        .unwrap_or_default();
    if advertised.len() < 2 {
        return Ok(None);
    }
    let order: Vec<&str> = advertised.iter().map(|t| t.label()).collect();
    let mut labels = vec![format!("Automatic ({})", order.join(" → "))];
    labels.extend(advertised.iter().map(|t| format!("{} only", t.label())));

    println!();
    println!("  How should setup reach the VTA?");
    println!("  Automatic tries the next transport only if one fails to connect. A reply");
    println!("  lost after the VTA acted is final — its one-time grant is spent — so pick");
    println!("  a transport here if your mediator is known to drop replies.");
    println!();
    let picked = Select::new()
        .with_prompt("Provisioning transport")
        .items(&labels)
        .default(0)
        .interact()
        .map_err(prompt_err)?;
    Ok(picked.checked_sub(1).map(|i| advertised[i]))
}

/// A messaging transport a community can advertise.
///
/// Both bind the *same* mediator DID — one dual-protocol mediator serves both
/// (`docs/05-design-notes/tsp-enablement.md` §14 Q2) — so this enum selects
/// which service entries are rendered, never which mediator.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, serde::Deserialize, serde::Serialize,
)]
#[serde(rename_all = "lowercase")]
pub(crate) enum Transport {
    /// `TSPTransport`. Listed first: the workspace prefers TSP over DIDComm
    /// over REST, and array order is what encodes that to a resolver.
    Tsp,
    /// `DIDCommMessaging`.
    Didcomm,
}

impl Transport {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Transport::Tsp => "tsp",
            Transport::Didcomm => "didcomm",
        }
    }
}

/// A fully-resolved setup plan: every operator decision gathered, no
/// further prompts needed. Both front-ends produce one of these — the
/// interactive [`collect_interactive`] (TTY prompts + the live VTA
/// round-trips) and the non-interactive `from_toml::parse_from_toml`
/// (`setup --from <toml>`) — and both feed it to the same [`apply`]
/// effect driver. That shared seam is what keeps the two paths from
/// drifting.
pub(crate) struct WizardPlan {
    pub(crate) config_path: PathBuf,
    pub(crate) inputs: WizardInputs,
    pub(crate) webvh: WebvhTarget,
    pub(crate) secrets: SecretsConfig,
    pub(crate) messaging: Option<MessagingConfig>,
    /// The ephemeral `did:key` that authenticates the provision-
    /// integration round-trip. Its DID must already be ACL-authorised
    /// at the VTA: the interactive path generates it and pauses for the
    /// operator to grant the ACL; the `--from` path loads a key the
    /// operator persisted + granted out of band (the two-phase bridge
    /// `EphemeralSetupKey::persist_to`/`load_from` exists for).
    pub(crate) setup_key: EphemeralSetupKey,
}

/// The facts [`apply`] produces once the VTC is provisioned and all
/// on-disk state is written. The caller decides how to present them
/// (the interactive wizard prints a rich summary; `setup --from` prints a
/// terse, scrape-friendly block).
pub(crate) struct SetupOutcome {
    pub(crate) vtc_did: String,
    pub(crate) admin_did: String,
    pub(crate) config_path: PathBuf,
    pub(crate) data_dir: PathBuf,
    pub(crate) install_url: String,
    pub(crate) claim_code: String,
    /// The owner-only file holding the long-term admin key, when the VTA
    /// returned one ([`write_admin_key_file`]). Both front-ends print only
    /// this path, never the key (#2703).
    pub(crate) admin_key_file: Option<PathBuf>,
    /// Whether the community was set up in single-administrator mode
    /// (VTI-APV-022).
    pub(crate) single_admin_mode: bool,
    /// The key assurance level the provisioning delivered.
    pub(crate) key_assurance: Option<KeyAssuranceLevel>,
    /// The key assurance level setup asked for; compared with the delivered
    /// one by [`level_shortfall`].
    pub(crate) requested_key_assurance: KeyAssuranceLevel,
    /// At level 2, whether the community's entry at its VTA, with its seal,
    /// was written ([`write_attestation_grant`]); `None` at level 1.
    pub(crate) attestation_grant: Option<AttestationGrant>,
}

/// Where the VTC's `did:webvh` is published, as chosen by the operator
/// after the ACL grant (when the ephemeral key can authenticate to the
/// VTA and enumerate its did-hosting catalogue). All three fields are
/// optional; a fully-`None` target reproduces the serverless default
/// (self-hosted at the VTC base URL, server-assigned path).
#[derive(Default, Debug, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WebvhTarget {
    /// Registered did-hosting server id (the `WEBVH_SERVER` var).
    /// `None` → serverless: the VTC publishes its own `did.jsonl` at
    /// the base URL.
    #[serde(default)]
    pub(crate) server_id: Option<String>,
    /// Tenant domain on a multi-domain hosting server (the
    /// `WEBVH_DOMAIN` var). `None` → the server resolves its default.
    #[serde(default)]
    pub(crate) domain: Option<String>,
    /// Path component of `did:webvh:<scid>:<host>:<path>` (the
    /// `WEBVH_PATH` var). `None` → the server auto-assigns.
    #[serde(default)]
    pub(crate) path: Option<String>,
}

fn prompt_config_path(initial: Option<PathBuf>) -> Result<PathBuf, AppError> {
    let default = initial
        .map(|p| p.to_string_lossy().into_owned())
        .or_else(|| std::env::var("VTC_CONFIG_PATH").ok())
        .unwrap_or_else(|| "config.toml".into());
    let path: String = Input::new()
        .with_prompt("Config file path")
        .default(default)
        .interact_text()
        .map_err(prompt_err)?;
    Ok(PathBuf::from(path))
}

pub(crate) fn refuse_if_already_set_up(config_path: &std::path::Path) -> Result<(), AppError> {
    if !config_path.exists() {
        return Ok(());
    }
    // Try parsing — if vtc_did is set, the VTC is already configured.
    if let Ok(existing) = AppConfig::load(Some(config_path.to_path_buf()))
        && existing.vtc_did.is_some()
    {
        return Err(AppError::Config(format!(
            "VTC already configured at {} (vtc_did = {:?}). \
             Move the config aside or pass `--config <other-path>` to set up a fresh community.",
            config_path.display(),
            existing.vtc_did
        )));
    }
    Ok(())
}

fn prompt_inputs(single_admin: bool) -> Result<WizardInputs, AppError> {
    println!();
    println!("Provisioning a fresh VTC requires the daemon's base URL, the VTA's DID,");
    println!("and the context name. The VTA's transport endpoints are resolved from");
    println!("its DID document — no separate VTA URL is needed.");
    println!();
    println!("The VTC daemon serves three surfaces — API, admin UX, public website —");
    println!("all mounted under one base URL by default:");
    println!();
    println!("  Base URL      https://vtc.example.com");
    println!("    API         https://vtc.example.com/v1/...");
    println!("    Admin UX    https://vtc.example.com/admin");
    println!("    Website     https://vtc.example.com/");
    println!();
    println!("If you want separate subdomains per surface (e.g. api.vtc.example.com,");
    println!("admin.vtc.example.com), keep the base URL as the public-website host");
    println!("here and add [routing.api].host / [routing.admin_ui].host to config.toml");
    println!("after setup. See docs/03-vtc/website-and-admin.md.");
    println!();
    let base_url: String = Input::new()
        .with_prompt("VTC base URL (no trailing slash, no /v1, e.g. https://vtc.example.com)")
        .interact_text()
        .map_err(prompt_err)?;
    let base_url = base_url.trim_end_matches('/').to_string();
    let vta_did: String = Input::new()
        .with_prompt("VTA DID (e.g. did:webvh:vta.example.com:abc)")
        .interact_text()
        .map_err(prompt_err)?;
    let context: String = Input::new()
        .with_prompt("Context name at the VTA for this community")
        .default("default".into())
        .interact_text()
        .map_err(prompt_err)?;

    println!();
    println!("If this community has a trust registry, naming it here publishes a");
    println!("TrustRegistry referral in the VTC's DID document, so a client that");
    println!("holds only this community's DID can resolve one hop to the registry");
    println!("rather than being configured with both DIDs.");
    println!();
    println!("You can change it later, at the VTA: for a did:webvh `pnm did-mgmt dids");
    println!("edit`, then, if this VTC serves its own DID log, `cnm did-log install`;");
    println!("for a did:webs `vta/webs/dids/update` with `services.additional`. Leave");
    println!("blank if the community has no registry, or if you don't know it yet.");
    println!();
    let registry_did: String = Input::new()
        .with_prompt("Trust registry DID (blank for none)")
        .allow_empty(true)
        .interact_text()
        .map_err(prompt_err)?;
    let registry_did = normalize_registry_did(&registry_did)?;

    println!();
    println!("Making anyone an unrestricted administrator of this community needs");
    println!("the consent of another unrestricted administrator. With only one, there");
    println!("is nobody to give it: a second could then only be added offline, with");
    println!("the daemon stopped. Name a second administrator's DID here to install");
    println!("both. They need no passkey to approve — an approval is a document their");
    println!("DID signs. Leave blank to install one.");
    println!();
    let co_admin_did: String = Input::new()
        .with_prompt("Second administrator DID (blank for none)")
        .allow_empty(true)
        .interact_text()
        .map_err(prompt_err)?;
    let co_admin_did = normalize_co_admin_did(&co_admin_did)?;

    let single_admin_mode = if single_admin {
        true
    } else {
        println!();
        println!("A community run by one person has nobody to give that consent. In");
        println!("single-administrator mode, your own passkey gesture bound to the");
        println!("operation authorizes it instead — even if you administer from several");
        println!("identifiers, one per device — audited at the highest severity, and");
        println!("shown to every administrator in every session. Turn it on only if every");
        println!("administrator is you. It can be changed only on this host, in");
        println!("config.toml (VTI-APV-022).");
        println!();
        Confirm::new()
            .with_prompt("Run as a single-administrator community?")
            .default(false)
            .interact()
            .map_err(prompt_err)?
    };

    // The VTC DID's hosting target (did-hosting server, domain, path) is
    // collected later, in `select_webvh_target`, after the ACL grant — at
    // that point the ephemeral key can authenticate to the VTA and
    // enumerate the available servers/domains so the operator picks from a
    // live list rather than typing blind.

    Ok(WizardInputs {
        co_admin_did,
        single_admin_mode,
        base_url,
        vta_did,
        context,
        registry_did,
        // Gathered later, once the mediator is known (see `collect_interactive`
        // step 2) — there is nothing to advertise before then.
        transports: Vec::new(),
        provision_transport: None,
        // The VTA's `[dids]` decides; `vtc setup --from` can state them.
        did_method: None,
        scid_also_known_as: None,
        identity_method: IdentityMethod::Webvh,
        // Decided once the method and messaging are known
        // (`decide_key_assurance_interactive`).
        key_assurance: KeyAssuranceLevel::RoleSeparated,
    })
}

/// Trim an operator-supplied registry DID, mapping blank to "no registry".
///
/// Rejects a non-DID early, at the prompt or at TOML-parse time, rather than
/// letting it surface as a template-render failure several VTA round-trips
/// later. A referral's `uri` is tested for a `did:` prefix by consumers, so an
/// https URL here would render an entry that reads as this community serving
/// TRQP itself.
/// A co-admin DID as entered: blank is none, anything else must be a DID.
pub(crate) fn normalize_co_admin_did(raw: &str) -> Result<Option<String>, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !trimmed.starts_with("did:") {
        return Err(AppError::Config(format!(
            "the second administrator must be named by DID, got '{trimmed}'"
        )));
    }
    Ok(Some(trimmed.to_string()))
}

pub(crate) fn normalize_registry_did(raw: &str) -> Result<Option<String>, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if !trimmed.starts_with("did:") {
        return Err(AppError::Config(format!(
            "trust registry must be named by DID, got '{trimmed}'. The referral published in \
             the VTC's DID document names the registry by DID, not by URL."
        )));
    }
    Ok(Some(trimmed.to_string()))
}

/// The mediator a VTA's own DID document routes its messaging through, and
/// the transports it advertises over it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct VtaMediator {
    did: String,
    transports: Vec<Transport>,
}

/// The mediator to suggest from a resolved VTA: the `TSPTransport` entry's
/// first, then the `DIDCommMessaging` entry's.
///
/// A VTA may advertise either transport, or both. Reading only the DIDComm
/// entry told the operator of a TSP-only VTA that it had no mediator. Each
/// entry is read on its own (matched on service `type`, not on `#id`), and
/// when both name the same mediator it is reported for both.
fn vta_mediator(resolved: &ResolvedVta) -> Option<VtaMediator> {
    match (
        resolved.tsp_mediator_did.as_deref(),
        resolved.mediator_did.as_deref(),
    ) {
        (Some(tsp), Some(didcomm)) if tsp == didcomm => Some(VtaMediator {
            did: tsp.to_string(),
            transports: vec![Transport::Tsp, Transport::Didcomm],
        }),
        (Some(tsp), _) => Some(VtaMediator {
            did: tsp.to_string(),
            transports: vec![Transport::Tsp],
        }),
        (None, Some(didcomm)) => Some(VtaMediator {
            did: didcomm.to_string(),
            transports: vec![Transport::Didcomm],
        }),
        (None, None) => None,
    }
}

/// Ask the operator which mediator the VTC should route its TSP and DIDComm
/// traffic through. Three paths:
///
/// 1. Use the same mediator the VTA advertises in its DID document.
///    This is the dominant choice for single-operator deployments —
///    one mediator serves both the VTA and its VTCs.
/// 2. Specify a different mediator DID (e.g. the operator runs a
///    per-VTC mediator, or the VTA's mediator is overloaded).
/// 3. Skip messaging entirely. The daemon logs a one-line warning at
///    startup ("messaging not configured — inbound message handling
///    disabled") but otherwise stays healthy on the REST surface.
///
/// `vta_mediator` is the mediator resolved from the VTA's DID document
/// ([`vta_mediator`]; the caller resolves the VTA once, up front). `None`
/// means the document advertised neither a TSP nor a DIDComm mediator (or
/// didn't resolve) — the wizard then falls through to options 2 + 3, letting
/// the operator supply one or skip messaging.
fn prompt_messaging(
    vta_mediator: Option<VtaMediator>,
) -> Result<Option<MessagingConfig>, AppError> {
    use dialoguer::Select;

    println!();
    let mut labels: Vec<String> = Vec::new();
    let mut tags: Vec<&str> = Vec::new();
    if let Some(med) = vta_mediator.as_ref() {
        labels.push(format!(
            "Use the VTA's mediator ({}, {})",
            one_word(&med.did),
            transport_names(&med.transports)
        ));
        tags.push("vta-mediator");
    } else {
        println!("  Note: the VTA's DID document advertises no mediator (no TSP or DIDComm");
        println!("        service); you'll need to supply one yourself or skip messaging.");
        println!();
    }
    labels.push("Specify a different mediator DID".to_string());
    tags.push("custom");
    labels.push("Skip messaging (no TSP or DIDComm)".to_string());
    tags.push("skip");

    let idx = Select::new()
        .with_prompt("Messaging mediator (TSP / DIDComm)")
        .items(&labels)
        .default(0)
        .interact()
        .map_err(prompt_err)?;

    let mediator_did = match tags[idx] {
        "vta-mediator" => vta_mediator.expect("present when tag was inserted").did,
        "custom" => Input::new()
            .with_prompt("Mediator DID (must start with `did:`)")
            .validate_with(|input: &String| -> Result<(), String> {
                if input.starts_with("did:") {
                    Ok(())
                } else {
                    Err("DID must start with 'did:' (e.g. did:webvh:... or did:key:...)".into())
                }
            })
            .interact_text()
            .map_err(prompt_err)?,
        "skip" => return Ok(None),
        other => {
            return Err(AppError::Internal(format!(
                "internal: unknown messaging tag '{other}'"
            )));
        }
    };

    // An explicit-allow mediator refuses every message forwarded to an account
    // it has not been told to open, so the VTC would receive nothing from its
    // members. Asked here because nothing else in setup can know the
    // mediator's default; written as `[messaging] setup_acl`.
    println!();
    println!("A mediator in explicit-allow mode refuses messages forwarded to an account");
    println!("that has not been opened. The VTC can open its own account each time it");
    println!("connects. Harmless on an explicit-deny mediator.");
    let setup_acl = dialoguer::Confirm::new()
        .with_prompt("Open the VTC's own account on the mediator when it connects?")
        .default(true)
        .interact()
        .map_err(prompt_err)?;

    Ok(Some(MessagingConfig {
        mediator_url: String::new(),
        mediator_did,
        mediator_host: None,
        setup_acl,
        drain_inbox_on_start: false,
    }))
}

/// `TSP + DIDComm`, in the order given — how a transport list reads in a prompt.
fn transport_names(transports: &[Transport]) -> String {
    transports
        .iter()
        .map(|t| match t {
            Transport::Tsp => "TSP",
            Transport::Didcomm => "DIDComm",
        })
        .collect::<Vec<_>>()
        .join(" + ")
}

/// Ask which transports the community's DID document should advertise.
///
/// Only reached when the operator configured a mediator: with no mediator there
/// is no endpoint to advertise, and the document carries REST alone.
///
/// **Both are pre-selected**, matching §12 Phase A ("advertise TSP + DIDComm").
/// Advertising TSP alone strands every peer that does not speak it; advertising
/// DIDComm alone forgoes the preferred transport. Neither is wrong, so both are
/// offered — but the default is the one that strands nobody.
///
/// The warning is not decoration. Both entries name the operator's mediator,
/// and nothing here can check that the mediator actually routes the protocol
/// being advertised — its services belong to its own controller
/// (`docs/05-design-notes/tsp-enablement.md` §14 Q3). Advertising a transport
/// the mediator cannot carry produces an entry every conforming client will
/// choose and none can use, which is the same failure shape as advertising one
/// the binary cannot serve.
fn prompt_transports(mediator_did: &str) -> Result<Vec<Transport>, AppError> {
    use dialoguer::MultiSelect;

    println!();
    println!("  Which transports should this community advertise in its DID document?");
    println!();
    println!("  Both entries point at your mediator:");
    println!(
        "    {mediator_did}",
        mediator_did = vti_common::terminal::shown(mediator_did)
    );
    println!();
    println!("  ⚠ Advertising a transport your mediator does not route makes this");
    println!("    community unreachable on it — clients will prefer it and fail.");
    println!("    Check your mediator advertises the matching service before enabling.");
    println!();
    println!("  To change this later: `pnm did-mgmt dids edit` at the VTA, then, if this");
    println!("  VTC serves its own DID log, `cnm did-log install`.");
    println!();

    // Order matches the workspace preference (TSP > DIDComm), so the list reads
    // the way a resolver walks it.
    let options = [
        (
            "TSP     (TSPTransport)   — preferred transport",
            Transport::Tsp,
        ),
        (
            "DIDComm (DIDCommMessaging) — supported fallback",
            Transport::Didcomm,
        ),
    ];
    let labels: Vec<&str> = options.iter().map(|(label, _)| *label).collect();

    loop {
        let picked = MultiSelect::new()
            .with_prompt("Transports (space to toggle, enter to confirm)")
            .items(&labels)
            .defaults(&[true, true])
            .interact()
            .map_err(prompt_err)?;

        if picked.is_empty() {
            // A mediator with no advertised transport is almost certainly a
            // mis-toggle: the operator just chose a mediator, and this leaves
            // the VTC connected to it while telling nobody. Re-ask rather than
            // silently minting an unreachable community.
            println!();
            println!("  No transport selected — this community would connect to the mediator");
            println!("  but advertise no way to reach it. Select at least one, or restart");
            println!("  setup and choose \"Skip messaging\" if that is what you want.");
            println!();
            continue;
        }

        let chosen: Vec<Transport> = picked.into_iter().map(|i| options[i].1).collect();

        // Echo the decision in the terms the document will carry, so the
        // operator sees what is about to be minted rather than which
        // checkboxes they ticked. This is their last chance to notice it.
        println!();
        println!(
            "  Advertising: {}",
            chosen
                .iter()
                .map(|t| t.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        if chosen.len() == 1 && chosen[0] == Transport::Tsp {
            println!(
                "  Note: TSP only — peers that do not speak TSP will have no way to reach this"
            );
            println!("        community over a mediator.");
        }
        println!();

        return Ok(chosen);
    }
}

// ---------------------------------------------------------------------------
// did:webvh hosting-target selection
// ---------------------------------------------------------------------------

/// Collect the VTC DID's hosting target — did-hosting server, tenant
/// domain, and path — after the ACL grant.
///
/// The freshly-authorized ephemeral key connects to the VTA (REST when
/// advertised, otherwise DIDComm) and enumerates the registered
/// did-hosting servers + their tenant domains so the operator picks from a
/// live list. If the VTA didn't resolve or the connection fails, the
/// picker degrades gracefully: only the path is collected and the VTA's
/// own 0-or-1-server auto-selection applies.
async fn select_webvh_target(
    resolved: Option<&ResolvedVta>,
    setup_key: &EphemeralSetupKey,
) -> Result<(IdentityMethod, WebvhTarget), AppError> {
    println!();
    println!("\x1b[1mDID hosting\x1b[0m");
    println!("  Your community is identified by one DID, which every member, credential");
    println!("  and trust-registry entry will reference — choose its method, host and");
    println!("  path deliberately. It takes one of two forms:");
    println!();
    println!("    did:webvh:<scid>:<host>[:<path>]   (default)");
    println!("    did:webs:<host>[:<path>]:<AID>     (alpha)");
    println!();
    println!("  <host> is the did-hosting server's domain and <path> an optional label");
    println!("  under it. A did:webvh's <scid> is a self-certifying id the VTA generates;");
    println!("  it can instead be serverless — no <path>, its did.jsonl self-hosted by");
    println!("  this daemon at <host>/.well-known/did.jsonl.");
    println!();
    println!("  A did:webs's <AID> is a KERI identifier the VTA generates. It has one");
    println!("  signing key (no post-quantum key), no serverless mode, and its services");
    println!("  change only through the VTA. See docs/02-vta/did-webs.md.");
    println!();

    // Connect over whichever transport the VTA advertises so we can offer
    // live server/domain pickers. Any failure here is non-fatal: we fall
    // back to the path-only prompt and the VTA's own server auto-pick.
    let client = match resolved {
        Some(r) => match connect_setup_client(r, setup_key).await {
            Ok(c) => Some(c),
            Err(e) => {
                warn!(error = %e, "could not connect to the VTA to list did-hosting servers");
                println!(
                    "  Could not reach the VTA to list did-hosting servers ({e}); for a \
                     did:webvh the VTA will auto-select one (or self-host).",
                    e = vti_common::terminal::shown(&e.to_string())
                );
                None
            }
        },
        None => {
            println!(
                "  The VTA DID didn't resolve, so an interactive server/domain picker isn't \
                 available; for a did:webvh the VTA will auto-select a server (or \
                 self-host)."
            );
            None
        }
    };

    let Some(client) = client else {
        // No live catalogue. The method is still the operator's to choose:
        // answering it here for them minted a did:webvh for an operator who
        // wanted a did:webs, with nothing but a printed line to say so.
        return without_catalogue(prompt_identity_method()?);
    };

    // A DIDComm-connected client holds a live, auto-reconnecting session for
    // the setup key. Shut it down on every path — success or a `?` out of a
    // prompt — before returning: left to drop, it keeps the mediator's one
    // socket for that DID and fights the provision round-trip's own session
    // (and trips `vta-sdk`'s leak guard, a panic in debug builds).
    let target = prompt_webvh_target(&client).await;
    client.shutdown().await;
    target
}

/// The hosting target when the VTA's did-hosting catalogue could not be read.
///
/// A did:webvh leaves server selection to the VTA (it auto-picks a registered
/// did-hosting server, or self-hosts). No path is asked for: it means something
/// only once a hosting server is in play, and a serverless DID ignores it (it
/// always resolves at `<host>/.well-known/`). A did:webs has no serverless mode
/// and needs a named server, which only the catalogue offers here — so it is a
/// refusal naming `vtc setup --from`, which names the server directly, never a
/// did:webvh in its place.
fn without_catalogue(method: IdentityMethod) -> Result<(IdentityMethod, WebvhTarget), AppError> {
    match method {
        IdentityMethod::Webvh => Ok((IdentityMethod::Webvh, WebvhTarget::default())),
        IdentityMethod::Webs => Err(AppError::Validation(
            "a did:webs VTC needs a did-hosting server picked from the VTA's catalogue, \
             which could not be read (above). Set it up with `vtc setup --from <file>` \
             naming the server: identity_method = \"webs\" and [webvh] server_id = \"<id \
             from `pnm did-mgmt servers list`>\" (see docs/03-vtc/non-interactive-setup.md)"
                .into(),
        )),
    }
}

/// The server, tenant-domain and path prompts, against a connected client.
/// Split out of [`select_webvh_target`] so the client is shut down however
/// these end.
async fn prompt_webvh_target(
    client: &VtaClient,
) -> Result<(IdentityMethod, WebvhTarget), AppError> {
    let method = prompt_identity_method()?;
    let server_id = prompt_webvh_server(client, method).await?;
    let (domain, path) = match server_id.as_deref() {
        // A hosting server is selected: the `<path>` is a real label
        // under that server, so offer it (and the tenant-domain picker).
        Some(sid) => {
            let domain = prompt_webvh_domain(client, sid).await?;
            let path = prompt_hosted_path(method, sid)?;
            (domain, path)
        }
        // Serverless: the VTC self-hosts its `did.jsonl`, and the DID
        // `did:webvh:<scid>:<host>` always resolves at
        // `<host>/.well-known/did.jsonl`. There's no meaningful path to
        // pick, so we don't ask.
        None => (None, None),
    };

    Ok((
        method,
        WebvhTarget {
            server_id,
            domain,
            path,
        },
    ))
}

/// did:webvh (the default) or a level-1 did:webs for the VTC's own DID.
fn prompt_identity_method() -> Result<IdentityMethod, AppError> {
    let idx = dialoguer::Select::new()
        .with_prompt("DID method of the community's own DID")
        .items([
            "did:webvh (recommended; can carry a post-quantum key)",
            "did:webs (alpha, KERI; one signing key; hosted only)",
        ])
        .default(0)
        .interact()
        .map_err(prompt_err)?;
    Ok(if idx == 1 {
        IdentityMethod::Webs
    } else {
        IdentityMethod::Webvh
    })
}

/// Connect the ephemeral setup key to the VTA and return a client capable
/// of reading the did-hosting catalogue.
///
/// Prefers REST — the lightweight challenge-response flow (`auth_light`)
/// reads the catalogue without spinning up a mediator session. Without REST
/// it connects over whichever messaging transport the VTA advertises, TSP
/// before DIDComm, so the picker works against a TSP-only VTA too. The choice of listing transport is independent of the
/// transport the later provision round-trip uses.
async fn connect_setup_client(
    resolved: &ResolvedVta,
    setup_key: &EphemeralSetupKey,
) -> Result<VtaClient, AppError> {
    let order: Vec<_> = [
        ProvisionTransport::Rest,
        ProvisionTransport::Tsp,
        ProvisionTransport::Didcomm,
    ]
    .into_iter()
    .filter(|t| leg_order(resolved, None, None).contains(t))
    .collect();
    connect_client(
        resolved,
        &setup_key.did,
        setup_key.private_key_multibase(),
        &order,
    )
    .await
}

/// Connect to the VTA as `did` (a `did:key`), whose private key is
/// `private_key_multibase` (the setup key, or the admin DID it hands off to),
/// over the first of `order` that connects. A failure to connect moves to the
/// next; nothing has been sent by then, so this is never a resend. REST uses
/// the SDK's configured client (finite timeouts, same-origin redirects, R1.2).
///
/// An attempt cut off by [`CONNECT_TIMEOUT`] drops a half-built DIDComm or TSP
/// connect. That is safe: vta-sdk's connects are cancel-safe (its
/// `connect_teardown`), tearing down whatever the dropped connect had started
/// and making the next connect for the same DID (the next attempt, or the
/// provisioning) wait until that teardown has ended and the dropped connect's
/// websocket transport has exited, so it never meets a leftover socket. That
/// wait is bounded by the transport's own dial timeouts (75s at most), and
/// a next attempt still under its own `CONNECT_TIMEOUT` may spend it there.
async fn connect_client(
    resolved: &ResolvedVta,
    did: &str,
    private_key_multibase: &str,
    order: &[ProvisionTransport],
) -> Result<VtaClient, AppError> {
    let mut failures = Vec::new();
    for transport in order {
        let attempt = tokio::time::timeout(
            CONNECT_TIMEOUT,
            connect_one(resolved, did, private_key_multibase, *transport),
        )
        .await
        .unwrap_or_else(|_| {
            Err(AppError::Internal(format!(
                "{} did not connect within {}s",
                transport.label(),
                CONNECT_TIMEOUT.as_secs()
            )))
        });
        match attempt {
            Ok(client) => return Ok(client),
            Err(e) => {
                warn!(
                    transport = transport.label(),
                    vta_did = %resolved.vta_did,
                    error = %e,
                    "could not connect to the VTA over this transport; trying the next"
                );
                failures.push(e.to_string());
            }
        }
    }
    Err(AppError::Internal(if failures.is_empty() {
        "the VTA advertises no transport this build can use (TSP, DIDComm or REST), or none \
         the chosen provisioning transport allows"
            .into()
    } else {
        failures.join("; ")
    }))
}

/// [`connect_client`] over one transport.
async fn connect_one(
    resolved: &ResolvedVta,
    did: &str,
    private_key_multibase: &str,
    transport: ProvisionTransport,
) -> Result<VtaClient, AppError> {
    let missing =
        || AppError::Internal(format!("the VTA does not advertise {}", transport.label()));
    match transport {
        ProvisionTransport::Rest => {
            let rest_url = resolved.rest_url.as_deref().ok_or_else(missing)?;
            let http = vta_sdk::http::rest_client();
            let auth = vta_sdk::auth_light::challenge_response_light(
                &http,
                rest_url,
                did,
                private_key_multibase,
                &resolved.vta_did,
            )
            .await
            .map_err(|e| AppError::Internal(format!("VTA REST authentication failed: {e}")))?;
            // The key is this client's identity — it is what just
            // authenticated, and the tasks dispatched are proof-REQUIRED like
            // any other.
            Ok(VtaClient::authenticated(
                rest_url,
                vta_sdk::client::ClientIdentity {
                    client_did: did.to_string(),
                    private_key_multibase: private_key_multibase.to_string(),
                    vta_did: resolved.vta_did.clone(),
                    verification_method: None,
                    ml_dsa_65: None,
                },
                auth.access_token,
            )
            .await)
        }
        ProvisionTransport::Tsp => {
            #[cfg(feature = "tsp")]
            {
                let mediator_did = resolved.tsp_mediator_did.as_deref().ok_or_else(missing)?;
                VtaClient::connect_tsp(
                    did,
                    private_key_multibase,
                    &resolved.vta_did,
                    mediator_did,
                    resolved.rest_url.clone(),
                )
                .await
                .map_err(|e| AppError::Internal(format!("VTA TSP connection failed: {e}")))
            }
            #[cfg(not(feature = "tsp"))]
            {
                let _ = missing;
                Err(AppError::Internal(
                    "this build of vtc has no `tsp` feature".into(),
                ))
            }
        }
        ProvisionTransport::Didcomm => {
            let mediator_did = resolved.mediator_did.as_deref().ok_or_else(missing)?;
            VtaClient::connect_didcomm(
                did,
                private_key_multibase,
                &resolved.vta_did,
                mediator_did,
                resolved.rest_url.clone(),
            )
            .await
            .map_err(|e| AppError::Internal(format!("VTA DIDComm connection failed: {e}")))
        }
    }
}

/// List the VTA's registered did-hosting servers and let the operator
/// pick one — or choose serverless (self-hosted at the base URL). An
/// empty catalogue or a listing error falls back to serverless (`None`).
async fn prompt_webvh_server(
    client: &VtaClient,
    method: IdentityMethod,
) -> Result<Option<String>, AppError> {
    use dialoguer::Select;

    // A did:webs has no serverless mode: no server is a refusal, with the fix.
    let no_webs_server = |why: String| {
        AppError::Validation(format!(
            "{why}; a did:webs VTC is published by one of the VTA's did-hosting servers, which \
             must be built with did:webs hosting (`method-webs`). Register one (`pnm \
             did-mgmt servers add`) and set up again, or choose did:webvh."
        ))
    };
    let servers = match client.list_webvh_servers().await {
        Ok(body) => body.servers,
        Err(e) if method == IdentityMethod::Webs => {
            return Err(no_webs_server(format!(
                "could not list the VTA's did-hosting servers ({e})"
            )));
        }
        Err(e) => {
            println!(
                "  Could not list did-hosting servers ({e}); defaulting to serverless.",
                e = vti_common::terminal::shown(&e.to_string())
            );
            return Ok(None);
        }
    };

    if servers.is_empty() && method == IdentityMethod::Webs {
        return Err(no_webs_server(
            "no did-hosting servers are registered with this VTA".into(),
        ));
    }
    if servers.is_empty() {
        println!("  No did-hosting servers are registered with this VTA — the VTC will");
        println!("  self-host its `did.jsonl` at the base URL (serverless).");
        return Ok(None);
    }

    let mut labels: Vec<String> = servers
        .iter()
        .map(|s| hosting_choice(&s.id, s.label.as_deref(), &s.did))
        .collect();
    if method == IdentityMethod::Webvh {
        labels.push("Serverless — self-host did.jsonl at the VTC base URL".to_string());
    }

    let idx = Select::new()
        .with_prompt("Where should the VTC DID be published?")
        .items(&labels)
        .default(0)
        .interact()
        .map_err(prompt_err)?;

    if idx == servers.len() {
        Ok(None)
    } else {
        Ok(Some(servers[idx].id.clone()))
    }
}

/// A hosting server as the operator chooses it. The VTA's administrators wrote its name and label.
fn hosting_choice(id: &str, label: Option<&str>, did: &str) -> String {
    let (id, did) = (shown_short(id), one_word(did));
    match label.map(shown_short).filter(|l| !l.is_empty()) {
        Some(label) => format!("{id} — {label}  ({did})"),
        None => format!("{id}  ({did})"),
    }
}

/// A hosting server's domain as the operator chooses it. The server wrote its name and label.
fn domain_choice(name: &str, default: bool, disabled: bool, label: Option<&str>) -> String {
    let name = one_word(name);
    let default = if default { " (default)" } else { "" };
    let disabled = if disabled { " [disabled]" } else { "" };
    match label.map(shown_short).filter(|l| !l.is_empty()) {
        Some(label) => format!("{name}{default}{disabled} — {label}"),
        None => format!("{name}{default}{disabled}"),
    }
}

/// On a multi-domain hosting server, let the operator pick the tenant
/// domain the DID is allocated under. A 0-or-1-domain server (or a
/// listing error) returns `None` so the server resolves its own default.
/// Mirrors `pnm did-mgmt`'s `prompt_domain_if_interactive`.
async fn prompt_webvh_domain(
    client: &VtaClient,
    server_id: &str,
) -> Result<Option<String>, AppError> {
    use dialoguer::Select;

    let domains = match client.list_webvh_server_domains(server_id).await {
        Ok(d) => d,
        Err(e) => {
            warn!(error = %e, server_id, "could not list hosting domains");
            println!(
                "  Could not list hosting domains on `{server_id}` ({e}); using the \
                 server's default domain.",
                server_id = vti_common::terminal::shown(server_id),
                e = vti_common::terminal::shown(&e.to_string())
            );
            return Ok(None);
        }
    };

    // 0 or 1 domain → nothing meaningful to choose; let the server resolve
    // its default.
    if domains.domains.len() < 2 {
        return Ok(None);
    }

    let mut labels: Vec<String> = domains
        .domains
        .iter()
        .map(|d| {
            domain_choice(
                &d.name,
                d.default_domain,
                d.status == "disabled",
                d.label.as_deref(),
            )
        })
        .collect();
    labels.push("Use the server's default domain".to_string());

    // Default the cursor to the server's flagged default domain, falling
    // back to the "use default" sentinel when none is flagged.
    let default_idx = domains
        .domains
        .iter()
        .position(|d| d.default_domain)
        .unwrap_or(domains.domains.len());

    let idx = Select::new()
        .with_prompt(format!("Tenant domain on `{}`", shown_short(server_id)))
        .items(&labels)
        .default(default_idx)
        .interact()
        .map_err(prompt_err)?;

    if idx == domains.domains.len() {
        Ok(None)
    } else {
        Ok(Some(domains.domains[idx].name.clone()))
    }
}

/// Prompt for the optional `<path>` of the VTC DID under the selected hosting
/// server, worded for the chosen method. Blank input → `None`. Only called in
/// hosted mode: serverless self-hosting always resolves at
/// `<host>/.well-known/did.jsonl`, so it has no path to pick.
fn prompt_hosted_path(method: IdentityMethod, server_id: &str) -> Result<Option<String>, AppError> {
    let (explanation, prompt) = hosted_path_text(method, &shown_short(server_id));
    println!();
    for line in explanation.lines() {
        println!("{line}");
    }
    let raw: String = Input::new()
        .with_prompt(vti_common::terminal::shown(prompt))
        .default(String::new())
        .allow_empty(true)
        .validate_with(|s: &String| check_hosted_path(method, s))
        .interact_text()
        .map_err(prompt_err)?;
    let trimmed = raw.trim();
    Ok(if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    })
}

/// What the path prompt says. A did:webvh's path is the DID's trailing label,
/// and blank lets the server assign one; a did:webs's sits before the AID, and
/// blank publishes at the domain's top level (`CreateDidWebsParams::path`).
fn hosted_path_text(method: IdentityMethod, server_id: &str) -> (String, &'static str) {
    match method {
        IdentityMethod::Webvh => (
            format!(
                "  Optional path label under the hosting server `{server_id}`. It becomes the\n  \
                 trailing `<path>` of the VTC DID — e.g. `acme` yields\n  \
                 `did:webvh:<scid>:<host>:acme`. Operators with a naming convention\n  \
                 (community slug, env) can pin it; leave blank to let the server assign one."
            ),
            "did:webvh path (blank → server-assigned)",
        ),
        IdentityMethod::Webs => (
            format!(
                "  Optional path under the hosting server `{server_id}`. It sits between the\n  \
                 host and the AID — e.g. `acme` yields `did:webs:<host>:acme:<AID>`; `/`\n  \
                 separates nested segments. Leave blank to publish at the domain's top level."
            ),
            "did:webs path (blank → domain top level)",
        ),
    }
}

/// `.well-known` names a did:webvh root DID; a did:webs is always
/// `did:webs:<host>[:<path>]:<AID>`, so it is refused here as `vtc setup
/// --from` and the VTA refuse it.
fn check_hosted_path(method: IdentityMethod, raw: &str) -> Result<(), String> {
    if method == IdentityMethod::Webs && raw.trim() == ".well-known" {
        return Err("`.well-known` names a did:webvh root DID; a did:webs is \
             did:webs:<host>[:<path>]:<AID>. Leave it blank, or give a slot path"
            .into());
    }
    Ok(())
}

/// The cloud backends' listing resolvers (list existing secrets so the
/// operator can pick one), for the shared prompt
/// ([`super::secrets_prompt`] decides which backend is asked).
pub(super) fn cloud_resolvers() -> BackendResolvers<'static> {
    #[cfg_attr(
        not(any(
            feature = "aws-secrets",
            feature = "gcp-secrets",
            feature = "azure-secrets"
        )),
        allow(unused_mut)
    )]
    let mut resolvers = BackendResolvers::empty();
    #[cfg(feature = "aws-secrets")]
    {
        resolvers.aws = Some(Box::new(aws_resolver));
    }
    #[cfg(feature = "gcp-secrets")]
    {
        resolvers.gcp = Some(Box::new(gcp_resolver));
    }
    #[cfg(feature = "azure-secrets")]
    {
        resolvers.azure = Some(Box::new(azure_resolver));
    }
    resolvers
}

/// AWS Secrets Manager: prompt for region, list existing secrets,
/// let the operator pick one or type a name for a new secret.
///
/// Bridges to async AWS SDK calls via `tokio::task::block_in_place`
/// because `configure_secrets` is sync. Safe under the wizard's
/// multi-thread `#[tokio::main]` runtime; would panic on a
/// current-thread runtime (no test takes this path).
#[cfg(feature = "aws-secrets")]
fn aws_resolver() -> Result<(String, Option<String>), SecretsPromptError> {
    let region: String = dialoguer::Input::new()
        .with_prompt("AWS region (leave empty for SDK default)")
        .allow_empty(true)
        .interact_text()?;
    let region_opt = if region.is_empty() {
        None
    } else {
        Some(region)
    };

    let listing = tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current().block_on(vti_secrets::discovery::list_aws_secrets(
            region_opt.as_deref(),
        ))
    });

    let default_name = "vtc-master-seed";
    let secret_name = match listing {
        Ok(names) if !names.is_empty() => {
            let mut items: Vec<String> = names;
            items.push("Create new secret".into());
            let pick = dialoguer::Select::new()
                .with_prompt("Select an existing secret or create a new one")
                .items(items.iter().map(|item| shown_short(item)))
                .default(0)
                .interact()?;
            if pick == items.len() - 1 {
                dialoguer::Input::new()
                    .with_prompt("AWS Secrets Manager secret name")
                    .default(default_name.into())
                    .interact_text()?
            } else {
                items.swap_remove(pick)
            }
        }
        Ok(_) => {
            eprintln!("  No existing secrets found in this region.");
            dialoguer::Input::new()
                .with_prompt("AWS Secrets Manager secret name")
                .default(default_name.into())
                .interact_text()?
        }
        Err(e) => {
            warn!(error = %e, "could not list AWS secrets");
            eprintln!(
                "  Warning: could not list secrets ({e}).",
                e = vti_common::terminal::shown(&e.to_string())
            );
            dialoguer::Input::new()
                .with_prompt("AWS Secrets Manager secret name")
                .default(default_name.into())
                .interact_text()?
        }
    };

    Ok((secret_name, region_opt))
}

/// GCP Secret Manager: prompt for project, list existing secrets,
/// let the operator pick one or type a name. Same async-from-sync
/// bridging as [`aws_resolver`]; same pagination cap.
#[cfg(feature = "gcp-secrets")]
fn gcp_resolver() -> Result<(String, String), SecretsPromptError> {
    let project: String = dialoguer::Input::new()
        .with_prompt("GCP project ID")
        .interact_text()?;

    let listing = tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current()
            .block_on(vti_secrets::discovery::list_gcp_secrets(&project))
    });

    let default_name = "vtc-master-seed";
    let secret_name = match listing {
        Ok(names) if !names.is_empty() => {
            let mut items: Vec<String> = names;
            items.push("Create new secret".into());
            let pick = dialoguer::Select::new()
                .with_prompt("Select an existing secret or create a new one")
                .items(items.iter().map(|item| shown_short(item)))
                .default(0)
                .interact()?;
            if pick == items.len() - 1 {
                dialoguer::Input::new()
                    .with_prompt("GCP Secret Manager secret name")
                    .default(default_name.into())
                    .interact_text()?
            } else {
                items.swap_remove(pick)
            }
        }
        Ok(_) => {
            eprintln!("  No existing secrets found in this project.");
            dialoguer::Input::new()
                .with_prompt("GCP Secret Manager secret name")
                .default(default_name.into())
                .interact_text()?
        }
        Err(e) => {
            warn!(error = %e, "could not list GCP secrets");
            eprintln!(
                "  Warning: could not list secrets ({e}).",
                e = vti_common::terminal::shown(&e.to_string())
            );
            dialoguer::Input::new()
                .with_prompt("GCP Secret Manager secret name")
                .default(default_name.into())
                .interact_text()?
        }
    };

    Ok((project, secret_name))
}

/// Azure Key Vault: prompt for vault URL, list existing secrets,
/// let the operator pick one or type a name. Credentials come from
/// `DeveloperToolsCredential` (Azure CLI / Developer CLI / VS Code),
/// mirroring the runtime credential resolution used by
/// [`crate::keys::seed_store::AzureSecretStore`].
///
/// Note: vta-service's wizard does not currently have an Azure picker
/// (it falls back to a plain input). vtc-service is intentionally
/// ahead — both crates use the same `azure_security_keyvault_secrets`
/// client at runtime, so listing at setup is a strict UX improvement.
#[cfg(feature = "azure-secrets")]
fn azure_resolver() -> Result<(String, String), SecretsPromptError> {
    let vault_url: String = dialoguer::Input::new()
        .with_prompt("Azure Key Vault URL (e.g. https://my-vault.vault.azure.net)")
        .interact_text()?;

    let listing = tokio::task::block_in_place(|| {
        tokio::runtime::Handle::current()
            .block_on(vti_secrets::discovery::list_azure_secrets(&vault_url))
    });

    let default_name = "vtc-master-seed";
    let secret_name = match listing {
        Ok(names) if !names.is_empty() => {
            let mut items: Vec<String> = names;
            items.push("Create new secret".into());
            let pick = dialoguer::Select::new()
                .with_prompt("Select an existing secret or create a new one")
                .items(items.iter().map(|item| shown_short(item)))
                .default(0)
                .interact()?;
            if pick == items.len() - 1 {
                dialoguer::Input::new()
                    .with_prompt("Azure Key Vault secret name")
                    .default(default_name.into())
                    .interact_text()?
            } else {
                items.swap_remove(pick)
            }
        }
        Ok(_) => {
            eprintln!("  No existing secrets found in this vault.");
            dialoguer::Input::new()
                .with_prompt("Azure Key Vault secret name")
                .default(default_name.into())
                .interact_text()?
        }
        Err(e) => {
            warn!(error = %e, "could not list Azure secrets");
            eprintln!(
                "  Warning: could not list secrets ({e}).",
                e = vti_common::terminal::shown(&e.to_string())
            );
            dialoguer::Input::new()
                .with_prompt("Azure Key Vault secret name")
                .default(default_name.into())
                .interact_text()?
        }
    };

    Ok((vault_url, secret_name))
}

pub(super) fn secrets_choice_to_config(choice: SecretsBackendChoice) -> SecretsConfig {
    let mut config = SecretsConfig::default();
    match choice {
        SecretsBackendChoice::Keyring { service } => config.keyring_service = service,
        SecretsBackendChoice::Aws {
            secret_name,
            region,
        } => {
            config.aws_secret_name = Some(secret_name);
            config.aws_region = region;
        }
        SecretsBackendChoice::Gcp {
            project,
            secret_name,
        } => {
            config.gcp_project = Some(project);
            config.gcp_secret_name = Some(secret_name);
        }
        SecretsBackendChoice::Azure {
            vault_url,
            secret_name,
        } => {
            config.azure_vault_url = Some(vault_url);
            config.azure_secret_name = Some(secret_name);
        }
        SecretsBackendChoice::Kubernetes {
            secret_name,
            namespace,
            secret_key,
        } => {
            config.k8s_secret_name = Some(secret_name);
            config.k8s_namespace = namespace;
            // A blank key from the prompt means "use the default" — keep the
            // `SecretsConfig::default()` value rather than overwriting it with
            // an empty string.
            if !secret_key.is_empty() {
                config.k8s_secret_key = secret_key;
            }
        }
        SecretsBackendChoice::InlineConfig => {
            // The bundle bytes go into `secret` via the
            // `inline_secret:` wrapper on first `set`.
            config.secret = Some(String::new());
        }
        SecretsBackendChoice::Plaintext => {
            // The store reads from `store.data_dir`, so no fields to
            // populate — but the selector must be explicit. Left `None`,
            // `create_secret_store` walks its implicit chain and picks the
            // keyring whenever it is compiled in, ignoring this choice.
            config.backend = Some(crate::config::SecretBackend::Plaintext);
        }
    }
    config
}

// ---------------------------------------------------------------------------
// Key assurance level (VTI-KEY-070 onward)
// ---------------------------------------------------------------------------

/// What the operator answers to stay at key assurance level 1, in both
/// front-ends' words.
const LEVEL_ONE_OPT_OUT: &str =
    "key_assurance_level = 1 in the setup file, or `vtc setup --key-assurance 1`";

/// The interactive level choice: level 2, the default, first.
pub(crate) const LEVEL_TWO_LABEL: &str =
    "Level 2: separated key roles; the VTA signs as the community (recommended)";
/// The interactive level choice's opt-out.
pub(crate) const LEVEL_ONE_LABEL: &str = "Level 1: one signing key, held by this VTC";

/// The choices a key assurance level depends on.
#[derive(Debug, Clone, Copy)]
pub(crate) struct LevelFacts {
    pub(crate) identity_method: IdentityMethod,
    /// Whether the community has a mediator to reach its VTA through.
    pub(crate) has_messaging: bool,
    pub(crate) did_method: Option<vta_sdk::did_scid::DidMethod>,
    pub(crate) scid_also_known_as: Option<bool>,
    /// The leg the community's link to its VTA would use ([`messaging_leg`]).
    pub(crate) vta_leg: MessagingLeg,
}

impl LevelFacts {
    /// The facts the inputs alone state; the VTA's leg is not known from them
    /// ([`MessagingLeg::Unknown`]), and is checked where the VTA is resolved.
    pub(crate) fn of(inputs: &WizardInputs, messaging: Option<&MessagingConfig>) -> Self {
        Self {
            identity_method: inputs.identity_method,
            has_messaging: messaging.is_some(),
            did_method: inputs.did_method,
            scid_also_known_as: inputs.scid_also_known_as,
            vta_leg: MessagingLeg::Unknown,
        }
    }
}

/// The transport a level-2 community's link to its VTA would use at runtime
/// (`crate::vta_link`): TSP > DIDComm, never REST, the highest one both the
/// VTA's DID document (matched on service `type`) and the community's chosen
/// transports offer, TSP only in a build with the `tsp` feature.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum MessagingLeg {
    /// The VTA's DID document was not read.
    Unknown,
    /// Both sides speak this one.
    Shared(ProvisionTransport),
    /// Nothing in common: what each side offers, for the refusal.
    NoneShared {
        vta_tsp: bool,
        vta_didcomm: bool,
        vta_rest: bool,
        ours_tsp: bool,
        ours_didcomm: bool,
        tsp_compiled: bool,
    },
}

impl MessagingLeg {
    /// The shared leg, if there is one.
    pub(crate) fn shared(self) -> Option<ProvisionTransport> {
        match self {
            Self::Shared(t) => Some(t),
            _ => None,
        }
    }
}

/// [`MessagingLeg`] for the VTA `resolved` and the community's `transports`.
pub(crate) fn messaging_leg(
    resolved: Option<&ResolvedVta>,
    transports: &[Transport],
) -> MessagingLeg {
    let Some(resolved) = resolved else {
        return MessagingLeg::Unknown;
    };
    let tsp_compiled = cfg!(feature = "tsp");
    let vta_tsp = resolved.tsp_mediator_did.is_some();
    let vta_didcomm = resolved.mediator_did.is_some();
    let ours_tsp = transports.contains(&Transport::Tsp);
    let ours_didcomm = transports.contains(&Transport::Didcomm);
    if tsp_compiled && vta_tsp && ours_tsp {
        MessagingLeg::Shared(ProvisionTransport::Tsp)
    } else if vta_didcomm && ours_didcomm {
        MessagingLeg::Shared(ProvisionTransport::Didcomm)
    } else {
        MessagingLeg::NoneShared {
            vta_tsp,
            vta_didcomm,
            vta_rest: resolved.rest_url.is_some(),
            ours_tsp,
            ours_didcomm,
            tsp_compiled,
        }
    }
}

/// Which transports to reach the VTA over during setup, in order: the
/// operator's provisioning choice alone when there is one, and nothing where the
/// VTA does not advertise it ([`require_chosen_transport`]); otherwise `first`
/// (the leg the community's link will use, so a probe tests the road it will
/// travel), then the rest of what the VTA advertises, TSP > DIDComm > REST.
/// TSP only in a build with the `tsp` feature.
pub(crate) fn leg_order(
    resolved: &ResolvedVta,
    only: Option<ProvisionTransport>,
    first: Option<ProvisionTransport>,
) -> Vec<ProvisionTransport> {
    let usable = |t: &ProvisionTransport| cfg!(feature = "tsp") || *t != ProvisionTransport::Tsp;
    let advertised: Vec<_> = ProvisionTransport::advertised(resolved)
        .into_iter()
        .filter(usable)
        .collect();
    if let Some(only) = only {
        return advertised.into_iter().filter(|t| *t == only).collect();
    }
    let first = first.filter(|f| advertised.contains(f));
    first
        .into_iter()
        .chain(advertised.into_iter().filter(|t| Some(*t) != first))
        .collect()
}

/// Refuse a provisioning transport the operator chose and setup cannot use,
/// before anything is sent: a chosen transport is the only one tried. A DID that
/// did not resolve says nothing about it, and the provisioning reports that.
pub(crate) fn require_chosen_transport(
    resolved: Option<&ResolvedVta>,
    chosen: Option<ProvisionTransport>,
) -> Result<(), AppError> {
    let (Some(resolved), Some(chosen)) = (resolved, chosen) else {
        return Ok(());
    };
    if !leg_order(resolved, Some(chosen), None).is_empty() {
        return Ok(());
    }
    let label = chosen.label();
    let advertised = ProvisionTransport::advertised(resolved);
    let (why, or) = if advertised.contains(&chosen) {
        (format!("this build of vtc has no {label}"), "")
    } else {
        let others: Vec<&str> = advertised.iter().map(|t| t.label()).collect();
        let others = if others.is_empty() {
            "none".into()
        } else {
            others.join(", ")
        };
        (
            format!(
                "the VTA's DID document advertises no {label} endpoint (it advertises: {others})"
            ),
            ", or publish the endpoint at the VTA",
        )
    };
    Err(AppError::Validation(format!(
        "provision_transport asks for {label}, and {why}. Drop provision_transport to let setup \
         choose{or}. Nothing was sent, and the setup key's grant \
         is unspent"
    )))
}

/// What setup said it would ask for and what the VTA delivered, when they
/// differ downwards: a community asked for at level 2 and minted at level 1
/// (VTI-KEY-070). The interactive wizard warns; `setup --from` fails after
/// persisting, so a pipeline does not carry on as if it had level 2.
pub(crate) fn level_shortfall(outcome: &SetupOutcome) -> Option<String> {
    let delivered = outcome
        .key_assurance
        .unwrap_or(KeyAssuranceLevel::SingleKey);
    (delivered < outcome.requested_key_assurance).then(|| {
        format!(
            "setup asked the VTA for key assurance level {} and it minted {} at level {}. The \
             community is set up and saved at level {}: it holds its own signing key. A DID's \
             level is fixed when it is minted; to have level 2, set up a new community against a \
             VTA that serves the vtc-key-roles template",
            outcome.requested_key_assurance.number(),
            outcome.vtc_did,
            delivered.number(),
            delivered.number()
        )
    })
}

/// Why a community with these choices cannot be set up at `level`, each with
/// its fix; empty when it can. Only level 2 has any.
///
/// - **A did:webs stays at level 1**: the VTA does not create a key-role
///   did:webs yet (`vta_key_roles::require_eligible`, VTI-KEY-170 – 173).
/// - **Level 2 needs messaging**: a level-2 community has its credentials,
///   invitations and status lists signed through its VTA (VTI-KEY-080,
///   VTI-KEY-111), over its link to it, which runs on the community's mediator
///   (TSP > DIDComm). Without one it could sign nothing, and it never falls
///   back to a key of its own.
/// - **Level 2 needs a shared leg**: that link is TSP or DIDComm only, never
///   REST, so the VTA's DID document must advertise one the community does
///   (and TSP only counts in a build with it), or every signature would fail
///   with "no matching protocol" ([`messaging_leg`]).
/// - **A key-role identity is a did:webvh**: the VTA refuses the did:scid
///   presentation and its alias for one, so they are refused here, before the
///   setup DID's one-time grant is spent.
pub(crate) fn level_refusals(facts: &LevelFacts, level: KeyAssuranceLevel) -> Vec<String> {
    let mut why = Vec::new();
    if level < KeyAssuranceLevel::RoleSeparated {
        return why;
    }
    if level > KeyAssuranceLevel::RoleSeparated {
        why.push(format!(
            "key assurance level {} is not offered by vtc setup: level 2 is the highest a \
             community is set up at",
            level.number()
        ));
    }
    if facts.identity_method == IdentityMethod::Webs {
        why.push(format!(
            "a did:webs community stays at key assurance level 1: the VTA does not create a \
             key-role did:webs yet (VTI-KEY-170 – 173). Set {LEVEL_ONE_OPT_OUT}, or choose \
             did:webvh"
        ));
    }
    if !facts.has_messaging {
        why.push(format!(
            "a community at key assurance level 2 has its credentials, invitations and status \
             lists signed by its VTA (vta/dids/attest/0.1, VTI-KEY-080, VTI-KEY-111), over its \
             TSP or DIDComm link to the VTA through a mediator, and this setup has no mediator. \
             Configure one (a [messaging] table with mediator_did and transports; in the \
             wizard, the VTA's mediator or another), or set {LEVEL_ONE_OPT_OUT}"
        ));
    }
    if let (
        true,
        MessagingLeg::NoneShared {
            vta_tsp,
            vta_didcomm,
            vta_rest,
            ours_tsp,
            ours_didcomm,
            tsp_compiled,
        },
    ) = (facts.has_messaging, facts.vta_leg)
    {
        let list = |tsp: bool, didcomm: bool| {
            let v: Vec<&str> = [(tsp, "TSP"), (didcomm, "DIDComm")]
                .into_iter()
                .filter_map(|(on, n)| on.then_some(n))
                .collect();
            if v.is_empty() {
                "neither".to_string()
            } else {
                v.join(" and ")
            }
        };
        let vta = if !vta_tsp && !vta_didcomm && vta_rest {
            "only REST".to_string()
        } else {
            list(vta_tsp, vta_didcomm)
        };
        let unbuilt = if ours_tsp && vta_tsp && !tsp_compiled {
            " (TSP is chosen, but this build of vtc has no `tsp` feature)"
        } else {
            ""
        };
        why.push(format!(
            "a level-2 community reaches its VTA over TSP or DIDComm only, never REST, matched on \
             the service types of the VTA's DID document; the VTA advertises {vta} and this \
             community advertises {}{unbuilt}, so every signature it asked for would fail. \
             Advertise a transport the VTA does (transports = [\"tsp\", \"didcomm\"]), use a \
             VTA that advertises TSPTransport or DIDCommMessaging, or set {LEVEL_ONE_OPT_OUT}",
            list(ours_tsp, ours_didcomm)
        ));
    }
    if matches!(facts.did_method, Some(vta_sdk::did_scid::DidMethod::Scid)) {
        why.push(format!(
            "did_method = \"scid\": the VTA presents a key-role (level 2) identity as \
             did:webvh only, so far. Omit did_method, or set {LEVEL_ONE_OPT_OUT}"
        ));
    }
    if facts.scid_also_known_as == Some(true) {
        why.push(format!(
            "scid_also_known_as = true: the VTA does not list the did:scid alias of a \
             key-role (level 2) identity yet. Omit it, or set {LEVEL_ONE_OPT_OUT}"
        ));
    }
    why
}

/// Whether the VTA serves `vta/dids/attest/0.1`, which a level-2 community
/// signs every attestation artefact through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AttestSupport {
    Served,
    NotServed,
    /// The question could not be asked or answered, with why.
    Unknown(String),
}

impl AttestSupport {
    /// What is wrong, for a refusal or the opt-out question; `None` when
    /// served.
    pub(crate) fn problem(&self) -> Option<String> {
        let what = "through which a community at key assurance level 2 has its credentials, \
                    invitations and status lists signed (VTI-KEY-080, VTI-KEY-111)";
        match self {
            Self::Served => None,
            Self::NotServed => Some(format!(
                "this VTA does not serve vta/dids/attest/0.1, {what}; `pnm vta tasks --check \
                 vta/dids/attest/0.1` shows the same. Upgrade the VTA"
            )),
            Self::Unknown(e) => Some(format!(
                "could not confirm that this VTA serves vta/dids/attest/0.1 ({e}), {what}. \
                 Check with `pnm vta tasks --check vta/dids/attest/0.1`"
            )),
        }
    }
}

/// `vta/dids/attest/0.1` as a discovery pattern (the slug after
/// `https://trusttasks.org/spec/`).
fn attest_slug() -> &'static str {
    vta_sdk::trust_tasks::TASK_VTA_DIDS_ATTEST_0_1
        .strip_prefix("https://trusttasks.org/spec/")
        .unwrap_or(vta_sdk::trust_tasks::TASK_VTA_DIDS_ATTEST_0_1)
}

/// Read a `trust-task-discovery` answer for `vta/dids/attest/0.1`.
pub(crate) fn attest_support_of(
    answer: &vta_sdk::protocols::discovery::SupportedTasksResponse,
) -> AttestSupport {
    if answer
        .supported_types
        .iter()
        .any(|t| t == vta_sdk::trust_tasks::TASK_VTA_DIDS_ATTEST_0_1)
    {
        AttestSupport::Served
    } else {
        AttestSupport::NotServed
    }
}

/// Ask the VTA, as the authorised setup key, whether it serves
/// `vta/dids/attest/0.1` (`trust-task-discovery`), before anything is minted:
/// the setup DID's grant is spent by the provisioning, so this is the last
/// moment a level-2 setup can turn back for free.
///
/// Asked over the operator's provisioning transport if one was chosen,
/// otherwise over `leg`, the one the community's link will use, first
/// ([`leg_order`]); each connection bounded by [`CONNECT_TIMEOUT`] and the
/// question by [`REQUEST_TIMEOUT`]. Anything short of an answer
/// is [`AttestSupport::Unknown`], which refuses level 2 (fails closed).
pub(crate) async fn probe_attest(
    resolved: Option<&ResolvedVta>,
    setup_key: &EphemeralSetupKey,
    only: Option<ProvisionTransport>,
    leg: MessagingLeg,
) -> AttestSupport {
    let Some(resolved) = resolved else {
        return AttestSupport::Unknown("the VTA's DID did not resolve".into());
    };
    let order = leg_order(resolved, only, leg.shared());
    let client = match connect_client(
        resolved,
        &setup_key.did,
        setup_key.private_key_multibase(),
        &order,
    )
    .await
    {
        Ok(c) => c,
        Err(e) => return AttestSupport::Unknown(e.to_string()),
    };
    // A messaging client holds the setup DID's one socket: `bounded_request`
    // releases it on every path before the provisioning opens its own.
    let slug = [attest_slug()];
    match bounded_request(
        &client,
        REQUEST_TIMEOUT,
        client.supported_trust_tasks(&slug),
    )
    .await
    {
        Ok(Ok(answer)) => attest_support_of(&answer),
        Ok(Err(e)) => AttestSupport::Unknown(format!("trust-task-discovery: {e}")),
        Err(timed_out) => AttestSupport::Unknown(timed_out),
    }
}

/// The interactive level decision, over what is known: `preset` is
/// `--key-assurance`, `attest` the probe's answer, asked only when level 2 is
/// otherwise possible (`None` when it was not asked).
///
/// - `--key-assurance 1`: level 1, asking nothing.
/// - `--key-assurance 2`: level 2, or a refusal naming what stands in the way.
/// - Otherwise a did:webs is level 1, said and not asked; a setup that cannot
///   be at level 2 (no messaging, the VTA does not serve attest) says why and
///   asks whether to go on at level 1, default no — a level-1 community is a
///   decision, never a silent fallback; and one that can be is asked, level 2
///   first and the default.
pub(crate) fn key_assurance_answer<P: SetupPrompter + ?Sized>(
    p: &P,
    preset: Option<KeyAssuranceLevel>,
    facts: &LevelFacts,
    attest: Option<&AttestSupport>,
) -> Result<KeyAssuranceLevel, AppError> {
    let refusals = level_refusals(facts, KeyAssuranceLevel::RoleSeparated);
    let attest_problem = attest.and_then(AttestSupport::problem);
    match preset {
        Some(KeyAssuranceLevel::SingleKey) => return Ok(KeyAssuranceLevel::SingleKey),
        Some(level) => {
            let mut why = level_refusals(facts, level);
            why.extend(attest_problem);
            return if why.is_empty() {
                Ok(level)
            } else {
                Err(AppError::Validation(format!(
                    "cannot set the community up at key assurance level {}: {}",
                    level.number(),
                    why.join("; ")
                )))
            };
        }
        None => {}
    }
    if facts.identity_method == IdentityMethod::Webs {
        eprintln!();
        eprintln!(
            "  A did:webs community is set up at key assurance level 1: the VTA does not \
             create a key-role did:webs yet."
        );
        return Ok(KeyAssuranceLevel::SingleKey);
    }
    let why: Vec<String> = refusals.into_iter().chain(attest_problem).collect();
    eprintln!();
    eprintln!("\x1b[1mKey assurance\x1b[0m");
    eprintln!("  At level 2 the community's DID separates its keys by role: the VTA keeps the");
    eprintln!("  keys that sign its credentials and update its DID, and signs as the community");
    eprintln!("  when asked; this VTC holds only the keys it signs its own traffic with. At");
    eprintln!("  level 1 this VTC holds one key that does everything. Only a new community");
    eprintln!("  chooses: the level is part of the DID minted now.");
    if why.is_empty() {
        let idx = p
            .select(
                "Key assurance level of the community's DID",
                &[LEVEL_TWO_LABEL, LEVEL_ONE_LABEL],
                0,
            )
            .map_err(|e| AppError::Validation(format!("key assurance: {e}")))?;
        return Ok(if idx == 1 {
            KeyAssuranceLevel::SingleKey
        } else {
            KeyAssuranceLevel::RoleSeparated
        });
    }
    eprintln!();
    eprintln!("  This community cannot be set up at level 2:");
    for line in &why {
        eprintln!("  - {line}.");
    }
    eprintln!();
    let level_one = p
        .confirm(
            "Set the community up at key assurance level 1 instead?",
            false,
        )
        .map_err(|e| AppError::Validation(format!("key assurance: {e}")))?;
    if level_one {
        Ok(KeyAssuranceLevel::SingleKey)
    } else {
        Err(AppError::Validation(format!(
            "setup stopped before anything was minted: {}",
            why.join("; ")
        )))
    }
}

/// [`key_assurance_answer`] on the terminal, probing the VTA for
/// `vta/dids/attest/0.1` only when level 2 is otherwise possible.
async fn decide_key_assurance_interactive(
    preset: Option<KeyAssuranceLevel>,
    facts: &LevelFacts,
    resolved: Option<&ResolvedVta>,
    setup_key: &EphemeralSetupKey,
    provision_transport: Option<ProvisionTransport>,
) -> Result<KeyAssuranceLevel, AppError> {
    let wants_two = preset != Some(KeyAssuranceLevel::SingleKey)
        && facts.identity_method == IdentityMethod::Webvh
        && level_refusals(facts, KeyAssuranceLevel::RoleSeparated).is_empty();
    let attest = if wants_two {
        Some(probe_attest(resolved, setup_key, provision_transport, facts.vta_leg).await)
    } else {
        None
    };
    key_assurance_answer(
        &super::secrets_prompt::TerminalPrompter,
        preset,
        facts,
        attest.as_ref(),
    )
}

/// Whether a level-2 community's entry at its VTA, carrying its seal, was
/// written by setup (D6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum AttestationGrant {
    /// Written by `writer`, the admin DID this setup rolled over to.
    Written { writer: String },
    /// Not written: why, and the `pnm` command an administrator of the context
    /// runs instead.
    NotWritten { reason: String, command: String },
}

/// What writing the community's entry at its VTA needs, taken from the inputs
/// and the provisioning before [`persist_provisioned`] consumes them.
/// Not `Clone`: it holds the admin key (the secret census).
pub(crate) struct GrantTarget {
    vta_did: String,
    context: String,
    /// The community's DID; `None` when the VTA returned none (persisting then
    /// fails first, so this is only for the report).
    vtc_did: Option<String>,
    admin_did: String,
    /// The admin DID's private key, multibase; `None` when the VTA returned
    /// no admin key.
    admin_key: Option<zeroize::Zeroizing<String>>,
    transports: Vec<Transport>,
    provision_transport: Option<ProvisionTransport>,
}

/// Redacts the admin key: `Zeroizing` would print it.
impl std::fmt::Debug for GrantTarget {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GrantTarget")
            .field("vta_did", &self.vta_did)
            .field("context", &self.context)
            .field("vtc_did", &self.vtc_did)
            .field("admin_did", &self.admin_did)
            .field("admin_key", &self.admin_key.as_ref().map(|_| "<redacted>"))
            .field("transports", &self.transports)
            .field("provision_transport", &self.provision_transport)
            .finish()
    }
}

impl GrantTarget {
    pub(crate) fn of(inputs: &WizardInputs, provision: &ProvisionResultV2) -> Self {
        Self {
            vta_did: inputs.vta_did.clone(),
            context: inputs.context.clone(),
            vtc_did: provision.integration_did().map(str::to_string),
            admin_did: provision.admin_did().to_string(),
            admin_key: provision
                .admin_key()
                .map(|k| zeroize::Zeroizing::new(k.signing_key.private_key_multibase.clone())),
            transports: inputs.transports.clone(),
            provision_transport: inputs.provision_transport,
        }
    }

    /// The `pnm` command an administrator of the context runs instead.
    fn command(&self) -> String {
        crate::rooms::vta_access::community_entry_command(
            self.vtc_did.as_deref().unwrap_or("<the VTC's DID>"),
            &self.context,
        )
    }

    /// An unwritten report for `reason`, with the command to run instead.
    fn not_written_with(&self) -> impl Fn(String) -> AttestationGrant + use<> {
        let command = self.command();
        move |reason| AttestationGrant::NotWritten {
            reason,
            command: command.clone(),
        }
    }
}

/// Write the community's entry at its VTA (D6): `initiator` in the context
/// holding its DID, with the capabilities its rooms use and a `sign-attestation`
/// grant qualified by its own DID — its seal (Appendix C.2, VTI-ACL-111),
/// without which it can sign no attestation artefact at level 2.
///
/// Written as the admin DID the setup DID handed off to, whose key the VTA
/// returned in the sealed bundle: an administrator of that context, which
/// holds `sign-attestation` for the community's DID by its role, so the grant
/// it writes is honoured while that entry is (VTI-ACL-112). Reached over the
/// operator's provisioning transport if one was chosen, otherwise the leg the
/// community's link to its VTA will use first, then TSP > DIDComm > REST
/// ([`leg_order`]). Anything that stops it is reported with the `pnm` command
/// to run instead, never fatal: the community is minted and persisted by now.
pub(crate) async fn write_attestation_grant(target: GrantTarget) -> AttestationGrant {
    let not_written = target.not_written_with();
    let Some(vtc_did) = target.vtc_did.as_deref() else {
        return not_written("the VTA returned no community DID".into());
    };
    let Some(admin_key) = target.admin_key.as_deref() else {
        return not_written("the VTA returned no admin key to write it with".into());
    };
    let resolved = match resolve_vta(&target.vta_did).await {
        Ok(r) => r,
        Err(e) => return not_written(format!("the VTA's DID did not resolve: {e}")),
    };
    let order = leg_order(
        &resolved,
        target.provision_transport,
        messaging_leg(Some(&resolved), &target.transports).shared(),
    );
    let client = match connect_client(&resolved, &target.admin_did, admin_key, &order).await {
        Ok(c) => c,
        Err(e) => return not_written(e.to_string()),
    };
    let request = crate::rooms::vta_access::community_entry_request(vtc_did, &target.context);
    match bounded_request(&client, REQUEST_TIMEOUT, client.create_acl(request)).await {
        Ok(written) => grant_outcome(vtc_did, &target.admin_did, written, not_written),
        // The request was sent: it may have landed after all.
        Err(timed_out) => not_written(format!(
            "{timed_out}; the write may still have landed: check with `pnm acl get {vtc_did}` \
             first, and if the entry exists use `pnm acl update {vtc_did} --attestation-grant \
             {vtc_did}` instead of the create below"
        )),
    }
}

/// The one line both front-ends say about a written grant (VTI-ACL-112): it
/// lasts only while its writer's entry does, so retiring that DID stops all
/// issuance unless another administrator writes it again first.
pub(crate) fn grant_writer_note(writer: &str) -> String {
    format!(
        "The grant lasts only while {writer}, which wrote it, stays an administrator of this \
         context (VTI-ACL-112): before retiring that DID, have another administrator write the \
         grant again (`pnm acl update <vtc-did> --remove-attestation-grant <vtc-did>`, then \
         `--attestation-grant <vtc-did>`), or the community stops issuing."
    )
}

/// Read the VTA's answer to the community's entry: written only when the entry
/// carries the grant and the VTA does not mark it unhonoured (VTI-ACL-112).
fn grant_outcome(
    vtc_did: &str,
    writer: &str,
    written: Result<vta_sdk::client::AclEntryResponse, vta_sdk::error::VtaError>,
    not_written: impl Fn(String) -> AttestationGrant,
) -> AttestationGrant {
    match written {
        Ok(entry)
            if entry.attestation_grants().iter().any(|d| d == vtc_did)
                && !entry
                    .unbound_attestation_grants()
                    .iter()
                    .any(|d| d == vtc_did) =>
        {
            AttestationGrant::Written {
                writer: writer.to_string(),
            }
        }
        Ok(_) => not_written(
            "the VTA wrote the entry without an honoured sign-attestation grant for the \
             community's DID"
                .into(),
        ),
        Err(e) => not_written(e.to_string()),
    }
}

// ---------------------------------------------------------------------------
// Provision-integration drive
// ---------------------------------------------------------------------------

async fn run_provision_quietly(
    inputs: &WizardInputs,
    webvh: &WebvhTarget,
    // Supplies the mediator DID that `inputs.transports` advertise. Passed
    // separately rather than folded into `WizardInputs` because it is also the
    // daemon's *runtime* messaging config — the DID document and `config.toml`
    // read the same operator decision, and duplicating the DID into both
    // structs would let them drift.
    messaging: Option<&MessagingConfig>,
    setup_key: &EphemeralSetupKey,
) -> Result<ProvisionResultV2, AppError> {
    let ask = provision_ask(inputs, webvh, messaging)?;
    let reply = drive_provision(
        inputs.vta_did.clone(),
        setup_key,
        ask,
        inputs.provision_transport.map(ProvisionTransport::protocol),
    )
    .await?;

    match reply {
        VtaReply::Full(result) => Ok(*result),
        VtaReply::AdminOnly(_) => Err(AppError::Internal(
            "VTA returned an admin-only reply but the vtc-host template requires a \
             FullSetup reply"
                .into(),
        )),
    }
}

/// What setup asks the VTA to provision: the template for the identity method
/// and its variables.
pub(crate) fn provision_ask(
    inputs: &WizardInputs,
    webvh: &WebvhTarget,
    messaging: Option<&MessagingConfig>,
) -> Result<ProvisionAsk, AppError> {
    // Both front-ends refuse these before the grant is spent; refused here
    // too, so the shared seam never asks the VTA for what it cannot serve.
    let refusals = level_refusals(&LevelFacts::of(inputs, messaging), inputs.key_assurance);
    if !refusals.is_empty() {
        return Err(AppError::Validation(refusals.join("; ")));
    }
    let mut vars = BTreeMap::new();
    // The template appends both `REST_PATH` (default `/v1`) and
    // `STATUS_LIST_PATH` (default `/v1/status-lists`) to `URL`, so `URL` must
    // be the host base — passing the API base with `/v1` here renders a
    // double-`/v1` in both endpoints of the DID doc.
    vars.insert(
        "URL".to_string(),
        JsonValue::String(inputs.base_url.clone()),
    );
    // `WEBVH_SERVER` / `WEBVH_DOMAIN` / `WEBVH_PATH` are sideband hints
    // consumed VTA-side (see `provision_integration::webvh`) before the
    // template renders — they pin where the VTC's `did.jsonl` is published
    // and the `did:webvh:<scid>:<host>:<path>` shape. All come from the
    // operator's choices in `select_webvh_target`. They ride in the ask's
    // template vars and `drive_provision` forwards them verbatim on both
    // transports.
    if let Some(server) = webvh.server_id.as_deref() {
        vars.insert(
            "WEBVH_SERVER".to_string(),
            JsonValue::String(server.to_string()),
        );
    }
    if let Some(domain) = webvh.domain.as_deref() {
        vars.insert(
            "WEBVH_DOMAIN".to_string(),
            JsonValue::String(domain.to_string()),
        );
    }
    if let Some(path) = webvh.path.as_deref() {
        vars.insert(
            "WEBVH_PATH".to_string(),
            JsonValue::String(path.to_string()),
        );
    }
    // The whole `TrustRegistry` service entry rides as one var. The template
    // declares it in `optionalVars` with a `null` default and places it as a
    // bare array member, so leaving it out prunes the element — that
    // null-pruning slot is the only conditional the template format has, and
    // it is why `referral_service` builds the entry here rather than the
    // template spelling it out. Building it in the SDK keeps one owner for
    // the `TrustRegistry` type and the TRQP profile URI.
    if let Some(registry_did) = inputs.registry_did.as_deref() {
        vars.insert(
            TRUST_REGISTRY_SERVICE_VAR.to_string(),
            referral_service(registry_did)
                .map_err(|e| AppError::Config(format!("trust-registry referral: {e}")))?,
        );
    }
    // The messaging transports, same null-pruning slots. Both name the one
    // mediator the operator chose — TSP and DIDComm share it (§14 Q2), so this
    // renders one DID under two service types rather than two endpoints.
    //
    // A transport selected without a mediator is unrepresentable: the selection
    // prompt only runs when `messaging` is `Some`, and `from_toml` rejects the
    // combination. Guarding again here would be dead code that reads as if the
    // case were possible.
    if !inputs.transports.is_empty() {
        let mediator_did = messaging.map(|m| m.mediator_did.as_str()).ok_or_else(|| {
            AppError::Internal(
                "transports selected with no mediator configured — the setup front-ends must \
                     not produce this"
                    .into(),
            )
        })?;
        for transport in &inputs.transports {
            let (var, entry) = match transport {
                Transport::Tsp => (
                    TSP_SERVICE_VAR,
                    tsp_service(mediator_did)
                        .map_err(|e| AppError::Config(format!("TSP service entry: {e}")))?,
                ),
                Transport::Didcomm => (
                    DIDCOMM_SERVICE_VAR,
                    didcomm_service(mediator_did)
                        .map_err(|e| AppError::Config(format!("DIDComm service entry: {e}")))?,
                ),
            };
            vars.insert(var.to_string(), entry);
        }
    }
    // How the community's DID is presented (VTI-VTC-004, VTI-VTA-036): the
    // VTA's provisioning takes it as template vars, and its `[dids]` decides
    // what is not stated.
    //
    // A did:webs identity is chosen by the same var (`DID_METHOD=webs`, as
    // provision-integration reads it); `did_method` then only shapes the DIDs
    // the community mints later, and a key event log lists no did:scid alias.
    match inputs.identity_method {
        IdentityMethod::Webs => {
            vars.insert("DID_METHOD".to_string(), JsonValue::String("webs".into()));
        }
        IdentityMethod::Webvh => {
            if let Some(method) = inputs.did_method {
                vars.insert(
                    "DID_METHOD".to_string(),
                    JsonValue::String(method.as_str().to_string()),
                );
            }
            if let Some(alias) = inputs.scid_also_known_as {
                vars.insert("SCID_ALSO_KNOWN_AS".to_string(), JsonValue::Bool(alias));
            }
        }
    }
    let template = inputs.identity_method.template(inputs.key_assurance);
    Ok(
        ProvisionAsk::for_template(template, vars, inputs.context.clone())
            .with_label(format!("{template} integration")),
    )
}

/// Drive the provision-integration workflow to completion, honouring the
/// operator's explicit webvh choice already baked into `ask`.
///
/// This replicates `run_provision`'s orchestration but deliberately
/// bypasses its client-side webvh-server auto-pick. On the DIDComm
/// preflight we hand `run_provision_flight` `None`/`None` so the
/// `WEBVH_SERVER` / `WEBVH_PATH` / `WEBVH_DOMAIN` vars already present in
/// `ask` flow through verbatim. That makes an explicit server choice — or
/// an explicit *serverless* choice — work on both transports, including
/// against a VTA with 2+ registered hosting servers, where `run_provision`
/// refuses to guess and bails. The REST path needs no special handling:
/// its one-shot attempt already forwards the ask's vars unchanged.
///
/// Transport is auto-selected (DIDComm-first when both are advertised),
/// matching `run_provision`'s default. Events are consumed for control
/// flow only — the wizard keeps its own UX terse.
async fn drive_provision(
    vta_did: String,
    setup_key: &EphemeralSetupKey,
    ask: ProvisionAsk,
    force_transport: Option<Protocol>,
) -> Result<VtaReply, AppError> {
    let (tx, mut rx) = mpsc::unbounded_channel();
    tokio::spawn(run_connection_test(
        VtaIntent::FullSetup,
        vta_did.clone(),
        setup_key.did.clone(),
        setup_key.private_key_multibase().to_string(),
        ask.clone(),
        force_transport,
        tx,
    ));

    while let Some(ev) = rx.recv().await {
        match ev {
            // REST one-shot path completes here.
            VtaEvent::Connected { reply, .. } => return Ok(reply),
            VtaEvent::Failed(msg) => return Err(provision_failed(&msg)),
            // DIDComm FullSetup: preflight done — drive the flight with the
            // explicit choice baked into `ask` (None/None → no auto-pick).
            VtaEvent::PreflightDone {
                rest_url,
                mediator_did,
                ..
            } => {
                let (ftx, mut frx) = mpsc::unbounded_channel();
                tokio::spawn(run_provision_flight(
                    vta_did.clone(),
                    setup_key.did.clone(),
                    setup_key.private_key_multibase().to_string(),
                    mediator_did,
                    rest_url,
                    ask.clone(),
                    None,
                    None,
                    Arc::new(VtcHostMessages),
                    ftx,
                ));
                while let Some(fev) = frx.recv().await {
                    match fev {
                        VtaEvent::Connected { reply, .. } => return Ok(reply),
                        VtaEvent::Failed(msg) => return Err(provision_failed(&msg)),
                        _ => {}
                    }
                }
                return Err(provision_failed(
                    "provisioning ended without a terminal event",
                ));
            }
            _ => {}
        }
    }

    Err(provision_failed(
        "provisioning ended without a terminal event",
    ))
}

/// Wrap a terminal failure string with an actionable hint.
///
/// The ACL hint is the right guess for most failures — a missing or expired
/// grant on the setup DID is the common cause — but it is **wrong for a
/// transport failure**, and confidently wrong at that: a VTA that timed out
/// talking to its DID-hosting host reported "authorize the ephemeral DID",
/// sending operators to re-check an ACL that was never the problem while the
/// real fault was two hops away. A hint that names the wrong layer costs more
/// than no hint.
///
/// The classification is a heuristic over the rendered message because
/// [`VtaEvent::Failed`] carries a string, not a typed error. Threading a typed
/// variant through the event would let this switch on the cause instead of its
/// spelling; until then, match only unambiguous transport markers and fall
/// through to the ACL hint, so a message we don't recognise keeps the advice
/// that is usually right.
fn provision_failed(msg: &str) -> AppError {
    const TRANSPORT_MARKERS: &[&str] = &[
        "timed out",
        "request timed out",
        "bad gateway",
        "transport error",
        "failed to send message",
    ];
    let lower = msg.to_ascii_lowercase();
    let hint = if lower.contains("sign-attestation") {
        // A level-2 VTA's refusal (VTI-VTA-009): the SDK's message already
        // carries the corrected commands; the scoped hint below would
        // contradict them.
        "This VTA's own identity is at key assurance level 2, so it signs the community's \
         authorization credential as itself (VTI-VTA-009), which only a super-admin may ask \
         of it. The ephemeral DID needs the super-admin grant (`pnm acl create --did <did> \
         --role admin --claim-by 1h`, no --contexts), not one scoped to the context; \
         until it is claimed or its claim deadline passes, that key is a super-admin of the \
         whole VTA. (The \
         community's own key assurance level is separate: level 2 by default, \
         `--key-assurance 1` to opt out.)"
    } else if lower.contains("no other transport was tried") {
        // The SDK's refusal of a chosen transport: the grant is not in question.
        "Drop `provision_transport` to let setup choose, or publish the endpoint at the VTA."
    } else if TRANSPORT_MARKERS.iter().any(|m| lower.contains(m)) {
        "The VTA accepted the request but could not complete it — this is a transport failure \
         between the VTA and one of its peers (its DID-hosting server or mediator), not an \
         authorization problem. Check the VTA's own logs for the operation that stalled, and \
         that its DID-hosting server and mediator are reachable and version-compatible."
    } else {
        "Double-check the VTA URL/DID and that the ephemeral DID was authorized via \
         `pnm contexts create` (or `pnm acl create` if the context already exists)."
    };
    AppError::Internal(format!("VTA provisioning failed: {msg}. {hint}"))
}

#[cfg(test)]
mod provision_failed_tests {
    use super::provision_failed;

    /// The exact message that shipped the misleading hint: a 30s DIDComm
    /// timeout between the VTA and its DID-hosting host. It must NOT tell the
    /// operator to go fix an ACL.
    #[test]
    fn transport_timeout_does_not_blame_the_acl() {
        let err = provision_failed(
            "Provisioning failed. Details: provision-integration call failed: server error \
             (500): bad gateway: failed to send message: transport error: request timed out \
             after 30s",
        );
        let rendered = format!("{err:?}");
        assert!(
            !rendered.contains("pnm contexts create"),
            "a transport failure must not suggest an ACL grant: {rendered}"
        );
        assert!(
            rendered.contains("transport failure"),
            "a transport failure must be named as one: {rendered}"
        );
    }

    /// An unrecognised failure keeps the ACL hint — it is the common cause, and
    /// dropping it would make the usual case harder to diagnose.
    #[test]
    fn unclassified_failure_keeps_the_acl_hint() {
        let err = provision_failed("provisioning ended without a terminal event");
        let rendered = format!("{err:?}");
        assert!(
            rendered.contains("pnm contexts create"),
            "the default hint must survive: {rendered}"
        );
    }

    /// A level-2 VTA's refusal names the super-admin grant, never the scoped
    /// one it refused (VTI-VTA-009).
    #[test]
    fn a_level_two_refusal_names_the_super_admin_grant() {
        let err = provision_failed(
            "Provisioning failed after auth. (provision-integration call failed: forbidden: \
             provisioning an integration issues its authorization credential as this VTA's own \
             identity, which is at key assurance level 2 or 3, so the caller must hold \
             sign-attestation for it)",
        );
        let rendered = format!("{err:?}");
        assert!(
            rendered.contains("pnm acl create --did <did> --role admin --claim-by 1h"),
            "{rendered}"
        );
        assert!(!rendered.contains("pnm contexts create"), "{rendered}");
        assert!(rendered.contains("VTI-VTA-009"), "{rendered}");
        assert!(
            !rendered.contains("does not support"),
            "level 2 is supported now: {rendered}"
        );
    }

    /// A chosen transport the VTA does not advertise is no matter of grants.
    #[test]
    fn a_chosen_transport_that_is_not_advertised_names_the_option() {
        let rendered = provision_failed(
            "REST was asked for, and the VTA's DID document advertises no REST endpoint \
             (DIDComm: yes). No other transport was tried.",
        )
        .to_string();
        assert!(
            rendered.contains("Drop `provision_transport`"),
            "{rendered}"
        );
        assert!(!rendered.contains("pnm"), "{rendered}");
    }

    /// A genuine permission failure keeps the ACL hint too — "forbidden" is
    /// not a transport marker, so it must not be swallowed by the new branch.
    #[test]
    fn forbidden_keeps_the_acl_hint() {
        let err = provision_failed("provision-integration call failed: forbidden");
        let rendered = format!("{err:?}");
        assert!(rendered.contains("pnm acl create"), "{rendered}");
    }
}

/// `OperatorMessages` impl for the vtc-host integration kind.
///
/// Reused by the phase-1 `--setup-key-out` helper
/// ([`super::run_setup_phase1`]) so the printed grant command matches
/// the one the interactive/DIDComm provision paths reference.
pub(crate) struct VtcHostMessages;

impl OperatorMessages for VtcHostMessages {
    fn integration_label(&self) -> &str {
        "VTC"
    }
    fn integration_label_lower(&self) -> &str {
        "vtc"
    }
    fn pnm_admin_command_hint(&self, context_id: &str, setup_did: &str) -> String {
        // Matches the canonical `MediatorMessages` /
        // `WebvhServerMessages` shape: create the context AND grant
        // the admin ACL atomically. The previous `pnm acl create`
        // form failed against a fresh VTA where the target context
        // hadn't been created yet — the VTA returned "context not
        // found" and the wizard hung.
        context_command(context_id, setup_did).to_string()
    }
}

/// [`OperatorMessages::pnm_admin_command_hint`] of the VTC, as text of this program.
fn context_command(context_id: &str, setup_did: &str) -> OwnText {
    own_text!(
        "pnm contexts create --id {context_id} --name \"VTC\" \\\n  \
         --admin-did {setup_did} --admin-claim-by 1h"
    )
}

// ---------------------------------------------------------------------------
// Side outputs
// ---------------------------------------------------------------------------

fn write_did_log(data_dir: &std::path::Path, scid: &str, content: &str) -> Result<(), AppError> {
    let did_dir = data_dir.join("did");
    std::fs::create_dir_all(&did_dir).map_err(|e| {
        AppError::Io(std::io::Error::new(
            e.kind(),
            format!("create did dir {}: {e}", did_dir.display()),
        ))
    })?;
    let path = did_dir.join(format!("{scid}.jsonl"));
    std::fs::write(&path, content).map_err(|e| {
        AppError::Io(std::io::Error::new(
            e.kind(),
            format!("write did log {}: {e}", path.display()),
        ))
    })?;
    Ok(())
}

fn build_app_config(
    config_path: PathBuf,
    vtc_did: String,
    vta_did: String,
    public_url: String,
    data_dir: PathBuf,
    secrets: SecretsConfig,
    messaging: Option<MessagingConfig>,
) -> Result<AppConfig, AppError> {
    // Build the minimal config bones via a TOML `Table` (not
    // `format!`). The earlier `format!(r#"vtc_did = "{vtc_did}""#)`
    // round-trip would have produced malformed TOML if any of
    // `vtc_did` / `vta_did` / `public_url` / `data_dir` happened to
    // contain a `"` or `\` — `toml::Value::String` handles escaping
    // for us. `data_dir` is the only required field on `AppConfig`
    // (every other top-level setting has a `#[serde(default)]`),
    // so we seed `store.data_dir` and let serde fill the rest.
    use toml::Value;
    let mut store_table = toml::map::Map::new();
    store_table.insert(
        "data_dir".into(),
        Value::String(data_dir.to_string_lossy().into_owned()),
    );
    let mut root = toml::map::Map::new();
    root.insert("store".into(), Value::Table(store_table));
    let mut config: AppConfig = Value::Table(root)
        .try_into()
        .map_err(|e| AppError::Config(format!("config: {e}")))?;
    // The fields that are operator-controlled strings — fill from
    // arguments rather than the TOML literal so the values can't
    // affect parsing.
    config.vtc_did = Some(vtc_did);
    config.vta_did = Some(vta_did);
    config.public_url = Some(public_url);
    config.secrets = secrets;
    config.messaging = messaging;
    config.auth = {
        let mut c = AuthConfig::default();
        c.jwt_signing_key = Some(generate_jwt_signing_key());
        c
    };
    config.log = LogConfig::default();
    config.config_path = config_path;
    Ok(config)
}

fn generate_jwt_signing_key() -> String {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
    use rand::Rng;
    let mut bytes = [0u8; 32];
    rand::rng().fill_bytes(&mut bytes);
    B64.encode(bytes)
}

fn write_config_toml(path: &std::path::Path, config: &AppConfig) -> Result<(), AppError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            AppError::Io(std::io::Error::new(
                e.kind(),
                format!("create config dir {}: {e}", parent.display()),
            ))
        })?;
    }
    let serialised = toml::to_string_pretty(config)
        .map_err(|e| AppError::Config(format!("config serialise: {e}")))?;
    std::fs::write(path, serialised).map_err(|e| {
        AppError::Io(std::io::Error::new(
            e.kind(),
            format!("write config {}: {e}", path.display()),
        ))
    })?;
    // config.toml carries `auth.jwt_signing_key` and, under the config-secret
    // backend, the hex `VtcKeyBundle` — owner-only, never world-readable.
    crate::secure_file::restrict_file_to_owner(path).map_err(|e| {
        AppError::Io(std::io::Error::new(
            e.kind(),
            format!("harden config perms {}: {e}", path.display()),
        ))
    })?;
    Ok(())
}

fn open_keyspaces(config: &AppConfig) -> Result<(), AppError> {
    let store = Store::open(&StoreConfig {
        data_dir: config.store.data_dir.clone(),
    })?;
    // Pre-create *every* keyspace the daemon opens at boot, not a subset
    // (this used to open 8 of 21), so the first `vtc start` doesn't pay the
    // partition-creation cost. Iterating `keyspaces::ALL` keeps it in lockstep
    // with `server::run`.
    for ks in keyspaces::ALL {
        let _ = store.keyspace(ks)?;
    }
    Ok(())
}

/// Record `level` as the community DID's key assurance floor (L-D), in the
/// `community` keyspace opened under the storage key the daemon derives from
/// the bundle just stored (SEC-4254), so what this writes the daemon reads.
/// The key is derived from `bundle_bytes` in hand, not read back through the
/// secret store: the inline `config` backend is read-only at runtime.
async fn seed_key_assurance_floor(
    config: &AppConfig,
    did: &str,
    bundle_bytes: &[u8],
    level: KeyAssuranceLevel,
) -> Result<(), AppError> {
    let store = at_rest_store(config, did, bundle_bytes).await?;
    let community = store.keyspace(keyspaces::COMMUNITY)?;
    crate::credentials::issuer::seed_floor(&community, did, level)
        .await
        .map_err(AppError::Internal)?;
    store.persist().await
}

/// The store under the storage key the daemon derives from `bundle_bytes`.
async fn at_rest_store(
    config: &AppConfig,
    did: &str,
    bundle_bytes: &[u8],
) -> Result<crate::store::at_rest::AtRestStore, AppError> {
    let key = crate::server::storage_key_for_bundle(did, bundle_bytes)?;
    let store = Store::open(&StoreConfig {
        data_dir: config.store.data_dir.clone(),
    })?;
    Ok(crate::store::at_rest::AtRestStore::open(store, Some(key))
        .await?
        .0)
}

/// Mint the first install token: a **passkey** invitation. Its token names no
/// DID; the founder is the `did:key` of the passkey that claims it
/// (`vtc/install/claim/passkey/finish/0.1` item 5), written by
/// `vtc/admin/bootstrap`. The passkey install no longer attaches a passkey to
/// a DID the token names (`vtc/install/claim/{start,finish}/0.2`, retired) —
/// the setup's admin DID is granted separately (`offline_acl_add_command`).
async fn mint_initial_install_token(
    config: &AppConfig,
    bundle: &VtcKeyBundle,
    co_admin_did: Option<&str>,
    base_url: &str,
) -> Result<(String, String), AppError> {
    // The daemon derives the install-token key from the derivation root
    // (`server::init_auth`); a token minted under anything else never verifies.
    let root = bundle.derivation_root()?;
    let signer = InstallTokenSigner::from_master_seed(&*root)?;
    let minted = mint_passkey_install_token(
        &signer,
        &bundle.integration_did,
        INSTALL_TOKEN_DEFAULT_TTL_SECS,
    )?;
    let claim_code = crate::install::claim_secret::generate();
    let claim_code_hash = crate::install::claim_secret::hash(&claim_code)?;

    // Open the install keyspace to record the token. Open + close
    // in this short scope; the daemon opens its own at boot.
    let store = Store::open(&StoreConfig {
        data_dir: config.store.data_dir.clone(),
    })?;
    let install_ks = store.keyspace(keyspaces::INSTALL)?;
    let install_store = InstallTokenStore::new(install_ks);
    let exp = SystemTime::now() + clock::seconds(INSTALL_TOKEN_DEFAULT_TTL_SECS as i64);
    install_store
        .record_issued_passkey(
            &minted.jti,
            minted.cnonce_bytes,
            *minted.ephemeral_signing_key,
            exp,
            Some(claim_code_hash),
            crate::install::InvitedAuthority::community_admin("vtc setup", "first admin (install)"),
        )
        .await?;
    // The install bootstrap writes the co-admin beside the first admin, in
    // the same step, so the community never has one without the other.
    if let Some(co_admin) = co_admin_did {
        install_store.record_co_admin(co_admin).await?;
    }

    // `/admin/install` so the embedded admin SPA picks the request
    // up and runs the install-claim ceremony in-browser. The bare
    // `/install` path would hit the website fallback, which has no
    // install page. See `docs/03-vtc/getting-started.md` §"Step 3".
    let install_url = format!(
        "{}/admin/install?token={}",
        base_url.trim_end_matches('/'),
        minted.jwt
    );
    Ok((install_url, claim_code))
}

// ---------------------------------------------------------------------------
// UX helpers
// ---------------------------------------------------------------------------

fn intro_banner() {
    println!();
    println!("\x1b[1;36m`vtc setup` — provision a fresh Verifiable Trust Community.\x1b[0m");
    println!();
    println!(
        "This wizard provisions the VTC's DID + keys against a running VTA, then writes the\n\
         daemon's config and the one-shot URL you'll use to claim your admin passkey."
    );
    println!();
}

fn print_acl_step(inputs: &WizardInputs, setup_key: &EphemeralSetupKey, needs_super_admin: bool) {
    println!();
    println!("\x1b[1;33m── Operator action required ──\x1b[0m");
    print_own(&acl_step_text(
        &inputs.context,
        &inputs.vta_did,
        &setup_key.did,
        needs_super_admin,
    ));
}

/// What the wizard says first about a level-2 VTA, before any grant: the
/// VTA's own level is not the community's (which this setup asks separately,
/// level 2 by default), and it changes only who may provision from it.
const LEVEL_TWO_VTA_NOTE: [&str; 3] = [
    "This VTA's own identity is at key assurance level 2. That is the VTA's level, not the",
    "community's (asked later): it signs the community's authorization credential as itself",
    "(VTI-VTA-009), which only a super-admin grant may ask of it.",
];

/// What the operator runs at the VTA to authorize the ephemeral setup DID.
///
/// At level 1 that is the context-scoped grant. At level 2 the VTA signs the
/// community's authorization credential as its own identity (VTI-VTA-009),
/// which needs `sign-attestation` for it — a super-admin's — so a grant
/// scoped to the context can never pass: print the super-admin form, no
/// `--contexts`, with why and the level-1 alternative.
fn acl_step_text(
    context: &str,
    vta_did: &str,
    setup_did: &str,
    needs_super_admin: bool,
) -> OwnText {
    use vta_sdk::provision_client::grant;

    let mut out = OwnText::default();
    out.add(&own_text!("\n"));
    out.add(&own_text!(
        "Authorize this ephemeral DID at the VTA before continuing:\n"
    ));
    out.add(&own_text!("\n"));
    out.add(&own_text!("  DID:      {setup_did}\n"));
    out.add(&own_text!("  Context:  {context}\n"));
    out.add(&own_text!("\n"));
    out.add(&own_text!(
        "Run on a machine with PNM admin access to the VTA ({vta_did}):\n"
    ));
    out.add(&own_text!("\n"));
    if needs_super_admin {
        // Said first, before any command (#3382 review, L4): the operator must
        // not be walked into a super-admin grant without hearing why.
        for line in LEVEL_TWO_VTA_NOTE {
            out.add(&own_text!("  {line}\n"));
        }
        out.add(&own_text!("\n"));
        out.add(&own_text!(
            "  The ephemeral DID therefore needs a super-admin grant (no --contexts).\n"
        ));
        out.add(&own_text!(
            "  Create the context if it does not exist yet:\n"
        ));
        out.add(&own_text!("\n"));
        out.add(&own_text!(
            "  pnm contexts create --id {context} --name \"VTC\"\n"
        ));
        out.add(&own_text!("\n"));
        out.add(&own_text!("  then grant the ephemeral DID:\n"));
        out.add(&own_text!("\n"));
        out.add(&own_text!(
            "  {}\n",
            grant::super_admin_grant_command(setup_did, true, false)
        ));
        out.add(&own_text!("\n"));
        out.add(&own_text!("  Why: {}.\n", grant::SUPER_ADMIN_GRANT_WHY));
        out.add(&own_text!("  {}\n", grant::SUPER_ADMIN_GRANT_RISK));
    } else {
        out.add(&own_text!("  "));
        out.add(&context_command(context, setup_did));
        out.add(&own_text!(
            "
"
        ));
        out.add(&own_text!("\n"));
        out.add(&own_text!(
            "  If the context already exists, grant admin access to the ephemeral DID instead:\n"
        ));
        out.add(&own_text!("\n"));
        out.add(&own_text!(
            "  pnm acl create --did {setup_did} \\\n    --role admin --contexts {context} --claim-by 1h\n"
        ));
    }
    out.add(&own_text!("\n"));
    out
}

#[cfg(test)]
mod acl_step_tests {
    use super::acl_step_text;

    const SETUP: &str = "did:key:z6MkSetup";
    const VTA: &str = "did:webvh:QmVta:vta.example";

    /// A level-1 VTA: the context-scoped grant, as before.
    #[test]
    fn a_level_one_vta_gets_the_context_scoped_grant() {
        let text = acl_step_text("vtc", VTA, SETUP, false);
        assert!(text.contains("--admin-did did:key:z6MkSetup"), "{text}");
        assert!(text.contains("--role admin --contexts vtc"), "{text}");
    }

    /// VTI-VTA-009: against a level-2 VTA the hint prints the super-admin
    /// form — no `--contexts` anywhere — with why and the level-1
    /// alternative.
    #[test]
    fn a_level_two_vta_gets_the_super_admin_grant() {
        let text = acl_step_text("vtc", VTA, SETUP, true);
        assert!(
            text.contains("  pnm acl create --did did:key:z6MkSetup --role admin --claim-by 1h\n"),
            "{text}"
        );
        // No command carries `--contexts` (the why names the flag).
        assert!(
            text.lines()
                .filter(|l| l.trim_start().starts_with("pnm "))
                .all(|l| !l.contains("--contexts")),
            "{text}"
        );
        assert!(!text.contains("--admin-did"), "{text}");
        assert!(
            text.contains("pnm contexts create --id vtc --name \"VTC\"\n"),
            "{text}"
        );
        assert!(text.contains("VTI-VTA-009"), "{text}");
        assert!(text.contains("not the\n  community's"), "{text}");
        assert!(!text.contains("does not support"), "{text}");
        assert!(
            text.contains(vta_sdk::provision_client::grant::SUPER_ADMIN_GRANT_RISK),
            "{text}"
        );
        // #3382 review, L4: why is said before any command.
        let note = text
            .find("at key assurance level 2. That is the VTA's level")
            .expect("says what a level-2 VTA means");
        let first_command = text.find("  pnm ").expect("a command");
        assert!(note < first_command, "{text}");
    }
}

fn default_data_dir_for(config_path: &std::path::Path) -> PathBuf {
    config_path
        .parent()
        .map(|p| p.join("data"))
        .unwrap_or_else(|| PathBuf::from("data"))
}

/// The DID the VTA minted is of the method asked for. A VTA that does not read
/// `DID_METHOD=webs` would otherwise hand back a did:webvh the operator did not
/// choose, and a did:webs answer to a did:webvh ask is as wrong.
fn check_identity_matches(method: IdentityMethod, did: &str) -> Result<(), AppError> {
    let is_webs = did.starts_with("did:webs:");
    match (method, is_webs) {
        (IdentityMethod::Webs, false) => Err(AppError::Internal(format!(
            "asked the VTA for a did:webs VTC and it minted {did}: the VTA does not provision \
             did:webs integrations (it needs the `webs` feature, `[dids] webs_enabled` and \
             `webs_service_dids`). Fix the VTA and set up again, or set up as did:webvh."
        ))),
        (IdentityMethod::Webvh, true) => Err(AppError::Internal(format!(
            "asked the VTA for a did:webvh VTC and it minted the did:webs {did}"
        ))),
        _ => Ok(()),
    }
}

/// Derive the on-disk log label for the VTC's own `did:webvh` — the
/// final colon-separated component (for a serverless
/// `did:webvh:<scid>:<host>` that's the host). This is purely a
/// storage-key derivation: the daemon's `GET /.well-known/did.jsonl`
/// route (`routes::did_log`) reads the log back under the *same*
/// derivation, so the two must stay in lockstep. Not an SCID — the
/// SCID is the first label, and nothing here needs it.
fn did_log_label_or_err(did: &str) -> Result<String, AppError> {
    // A did:scid VTC DID: the label of the log its `src` names (VTI-KEY-160).
    let log_did = vta_sdk::did_scid::webvh_did(did);
    let did = log_did.as_deref().unwrap_or(did);
    did.strip_prefix("did:webvh:")
        .and_then(|suffix| suffix.split(':').next_back())
        .map(str::to_string)
        .ok_or_else(|| {
            AppError::Internal(format!(
                "the VTA returned {did}, which is not a did:webvh, for a did:webvh VTC"
            ))
        })
}

fn prompt_err(e: dialoguer::Error) -> AppError {
    AppError::Internal(format!("interactive prompt failed: {e}"))
}

pub(super) fn secrets_prompt_err(e: SecretsPromptError) -> AppError {
    match e {
        SecretsPromptError::Dialoguer(d) => prompt_err(d),
        other => {
            warn!(error = %other, "secrets prompt failed");
            AppError::Internal(format!("secrets prompt: {other}"))
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    /// #2593: without a terminal the wizard refuses before its first prompt,
    /// naming both phases of the unattended setup.
    #[test]
    fn a_hosting_choice_is_one_plain_line() {
        assert_eq!(
            hosting_choice("main", Some("Our host"), "did:web:host.example"),
            "main — Our host  (did:web:host.example)"
        );
        assert_eq!(
            domain_choice("dids.example", true, true, None),
            "dids.example (default) [disabled]"
        );
        let said = "x\u{1b}[2J\r\n\u{202e}          y";
        for choice in [
            hosting_choice(said, Some(said), said),
            domain_choice(said, false, false, Some(said)),
        ] {
            assert!(!choice.chars().any(char::is_control), "{choice:?}");
            assert!(
                !choice.contains('\u{202e}') && !choice.contains("   "),
                "{choice:?}"
            );
        }
    }

    #[test]
    fn without_a_terminal_the_wizard_names_the_unattended_setup() {
        assert!(require_terminal(true).is_ok());
        let message = require_terminal(false).unwrap_err().to_string();
        assert!(message.contains("vtc setup --setup-key-out"), "{message}");
        assert!(message.contains("vtc setup --from"), "{message}");
        assert!(
            message.contains("docs/03-vtc/non-interactive-setup.md"),
            "{message}"
        );
    }

    fn webs_inputs(method: IdentityMethod) -> WizardInputs {
        WizardInputs {
            base_url: "https://vtc.example".into(),
            vta_did: "did:webvh:QmVta:vta.example".into(),
            context: "community".into(),
            registry_did: None,
            transports: vec![Transport::Tsp, Transport::Didcomm],
            co_admin_did: None,
            single_admin_mode: false,
            provision_transport: None,
            did_method: Some(vta_sdk::did_scid::DidMethod::Webvh),
            scid_also_known_as: Some(true),
            identity_method: method,
            key_assurance: KeyAssuranceLevel::SingleKey,
        }
    }

    fn mediator() -> MessagingConfig {
        MessagingConfig {
            mediator_url: String::new(),
            mediator_did: "did:webvh:QmMediator:mediator.example".into(),
            mediator_host: None,
            setup_acl: false,
            drain_inbox_on_start: false,
        }
    }

    /// VTI-KEY-001: a did:webs VTC is asked for as `vtc-host-classical` with
    /// `DID_METHOD=webs` at the chosen server and slot, with its transports and
    /// no did:scid alias; a did:webvh VTC is asked for exactly as before.
    #[test]
    fn vti_key_001_setup_asks_the_vta_for_a_did_webs_vtc() {
        let target = WebvhTarget {
            server_id: Some("host-1".into()),
            domain: None,
            path: Some("communities".into()),
        };
        let m = mediator();
        let ask = provision_ask(&webs_inputs(IdentityMethod::Webs), &target, Some(&m)).unwrap();
        assert_eq!(
            ask.integration_template.as_deref(),
            Some("vtc-host-classical")
        );
        let vars = &ask.integration_template_vars;
        assert_eq!(vars["DID_METHOD"], "webs");
        assert_eq!(vars["WEBVH_SERVER"], "host-1");
        assert_eq!(vars["WEBVH_PATH"], "communities");
        assert_eq!(vars["URL"], "https://vtc.example");
        assert!(vars.contains_key(TSP_SERVICE_VAR) && vars.contains_key(DIDCOMM_SERVICE_VAR));
        assert!(!vars.contains_key("SCID_ALSO_KNOWN_AS"));

        let ask = provision_ask(&webs_inputs(IdentityMethod::Webvh), &target, Some(&m)).unwrap();
        assert_eq!(ask.integration_template.as_deref(), Some("vtc-host"));
        assert_eq!(ask.integration_template_vars["DID_METHOD"], "webvh");
        assert_eq!(ask.integration_template_vars["SCID_ALSO_KNOWN_AS"], true);
    }

    /// What a VTA returns for a did:webs `vtc-host-classical`: the key-state
    /// key and the designated key agreement key under the document's ids, the
    /// derived document, and the stream in place of a did.jsonl.
    fn webs_provision_result() -> (ProvisionResultV2, serde_json::Value) {
        use crate::setup::bundle::level_one_tests::{KA, SIGNING, level_one_vtc_with_stream};
        use affinidi_secrets_resolver::secrets::Secret;
        use vta_sdk::sealed_transfer::template_bootstrap::{
            DidKeyMaterialV2, SlotKeyPair, TemplateBootstrapConfig, TemplateBootstrapPayloadV2,
            TemplateOutput, VtaTrustBundle,
        };
        let (did, document, stream) = level_one_vtc_with_stream();
        let ids = vta_sdk::node_keys::NodeKeyIds::from_document(&did, &document).unwrap();
        let signing = Secret::generate_ed25519(None, Some(&SIGNING));
        let ka = Secret::generate_x25519(None, Some(&KA)).unwrap();
        let pair = |slot: &str, key_type, key_id: &str, s: &Secret| SlotKeyPair {
            slot: slot.into(),
            key_type,
            key_id: key_id.into(),
            public_key_multibase: s.get_public_keymultibase().unwrap(),
            private_key_multibase: s.get_private_keymultibase().unwrap(),
        };
        let material = DidKeyMaterialV2 {
            did: did.clone(),
            signing_key: pair(
                "signing",
                vta_sdk::keys::KeyType::Ed25519,
                &ids.signing,
                &signing,
            ),
            ka_key: pair(
                "ka",
                vta_sdk::keys::KeyType::X25519,
                ids.key_agreement.as_deref().unwrap(),
                &ka,
            ),
            additional_signing_keys: Vec::new(),
        };
        let summary = serde_json::from_value(serde_json::json!({
            "clientDid": "did:key:z6MkSetup",
            "adminDid": "did:key:z6MkAdmin",
            "adminRolledOver": true,
            "integrationDid": did,
            "templateName": "vtc-host-classical",
            "templateKind": "vtc-host",
            "bundleIdHex": "00".repeat(16),
            "secretCount": 1,
            "outputCount": 1,
            "webvhServerId": "host-1",
        }))
        .unwrap();
        let result = ProvisionResultV2 {
            bundle_id_hex: "00".repeat(16),
            digest: "sha256:test".into(),
            summary,
            payload: TemplateBootstrapPayloadV2 {
                authorization: serde_json::json!({}),
                secrets: [(did.clone(), material)].into_iter().collect(),
                config: TemplateBootstrapConfig {
                    template_name: "vtc-host-classical".into(),
                    template_kind: "vtc-host".into(),
                    did_document: document.clone(),
                    outputs: vec![TemplateOutput::WebsKeriCesr {
                        did: did.clone(),
                        keri_cesr: stream,
                    }],
                    vta_url: None,
                    vta_trust: VtaTrustBundle {
                        vta_did: "did:webvh:QmVta:vta.example".into(),
                        vta_did_document: serde_json::json!({}),
                        vta_did_log: None,
                    },
                },
            },
            role_keys: None,
        };
        (result, document)
    }

    fn inline_secrets() -> SecretsConfig {
        let mut secrets: SecretsConfig = toml::from_str("").unwrap();
        secrets.backend = Some(crate::config::SecretBackend::Config);
        secrets
    }

    /// VTI-KEY-001: first-boot setup of a did:webs VTC, against what a VTA
    /// returns. No did.jsonl is written (the VTA published the stream at its
    /// host); the stored bundle names each key by the document's own id, so
    /// the daemon signs and decrypts as its document says, with no `#key-0`.
    #[tokio::test]
    async fn vti_key_001_first_boot_setup_of_a_did_webs_vtc() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let (provision, document) = webs_provision_result();
        let did = document["id"].as_str().unwrap().to_string();
        let outcome = persist_provisioned(
            config_path.clone(),
            webs_inputs(IdentityMethod::Webs),
            inline_secrets(),
            Some(mediator()),
            provision,
        )
        .await
        .expect("setup completes");
        assert_eq!(outcome.vtc_did, did);
        assert!(
            !outcome.data_dir.join("did").exists(),
            "a did:webs VTC keeps no did.jsonl"
        );

        let config = AppConfig::load(Some(config_path)).unwrap();
        assert_eq!(config.vtc_did.as_deref(), Some(did.as_str()));
        let stored = hex::decode(config.secrets.secret.as_deref().unwrap()).unwrap();
        let own = crate::setup::bundle::own_key_material(&did, &stored).unwrap();
        let ids = vta_sdk::node_keys::NodeKeyIds::from_document(&did, &document).unwrap();
        assert_eq!(own.key_role_ids, Some(ids.clone()));
        let signer = crate::credentials::LocalSigner::for_own_keys(did.clone(), &own);
        assert_eq!(signer.assertion_method_id(), ids.signing);
        assert_eq!(signer.authentication_method_id(), ids.signing);
        assert_eq!(signer.key_count(), 1);
    }

    /// Services at level 2, slice 2: a VTC can consume a level-2
    /// (`TemplateBootstrapKeyRoles`) provisioning. The opener lifts the role
    /// keys to the pair this setup stores (operational → Ed25519, messaging →
    /// X25519), the did.jsonl is written, and the stored bundle holds those
    /// two keys under the document's ids and nothing else: no attestation or
    /// update key ever reaches the VTC (VTI-VTA-033). The default template is
    /// unchanged; what the VTC signs credentials with at level 2 is slice 3's.
    /// What a VTA returns for a level-2 community `did` minted from
    /// `vtc-key-roles`: its operational and messaging keys only, and the
    /// operational key's secret for the caller to compare against.
    fn level_two_provision(
        did: &str,
    ) -> (
        ProvisionResultV2,
        affinidi_secrets_resolver::secrets::Secret,
    ) {
        let did = did.to_string();
        use affinidi_secrets_resolver::secrets::Secret;
        use vta_sdk::sealed_transfer::template_bootstrap::{
            RoleKeyMaterial, RoleKeyPair, SealedPrivateKey, TemplateBootstrapConfig,
            TemplateBootstrapPayloadV2, TemplateOutput, VtaTrustBundle,
        };
        let operational = Secret::generate_ed25519(None, Some(&[0x51; 32]));
        let messaging = Secret::generate_x25519(None, Some(&[0x52; 32])).unwrap();
        let key = |role: &str, key_type, fragment: &str, s: &Secret| RoleKeyPair {
            role: role.into(),
            key_type,
            key_id: format!("{did}#{fragment}"),
            public_key_multibase: s.get_public_keymultibase().unwrap(),
            private_key_multibase: SealedPrivateKey::new(s.get_private_keymultibase().unwrap()),
        };
        let role_keys = RoleKeyMaterial {
            did: did.clone(),
            assurance_level: 2,
            keys: vec![
                key(
                    "operational",
                    vta_sdk::keys::KeyType::Ed25519,
                    "z6MkOp",
                    &operational,
                ),
                key(
                    "messaging",
                    vta_sdk::keys::KeyType::X25519,
                    "z6LSMsg",
                    &messaging,
                ),
            ],
        };
        role_keys.check_deliverable().unwrap();
        let pair = role_keys.as_pair().unwrap();
        let summary = serde_json::from_value(serde_json::json!({
            "clientDid": "did:key:z6MkSetup",
            "adminDid": "did:key:z6MkAdmin",
            "adminRolledOver": true,
            "integrationDid": did,
            "templateName": "vtc-key-roles",
            "templateKind": "vtc-host",
            "bundleIdHex": "00".repeat(16),
            "secretCount": 1,
            "outputCount": 1,
        }))
        .unwrap();
        let provision = ProvisionResultV2 {
            bundle_id_hex: "00".repeat(16),
            digest: "sha256:test".into(),
            summary,
            payload: TemplateBootstrapPayloadV2 {
                authorization: serde_json::json!({}),
                secrets: [(did.clone(), pair)].into_iter().collect(),
                config: TemplateBootstrapConfig {
                    template_name: "vtc-key-roles".into(),
                    template_kind: "vtc-host".into(),
                    did_document: serde_json::json!({ "id": did }),
                    outputs: vec![TemplateOutput::WebvhLog {
                        did: did.clone(),
                        log: "{}\n".into(),
                    }],
                    vta_url: None,
                    vta_trust: VtaTrustBundle {
                        vta_did: "did:webvh:QmVta:vta.example".into(),
                        vta_did_document: serde_json::json!({}),
                        vta_did_log: None,
                    },
                },
            },
            role_keys: Some(role_keys),
        };

        (provision, operational)
    }

    #[tokio::test]
    async fn a_vtc_consumes_a_level_2_key_role_bundle() {
        let did = "did:webvh:QmScid:vtc.example".to_string();
        let (provision, operational) = level_two_provision(&did);

        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let outcome = persist_provisioned(
            config_path.clone(),
            webs_inputs(IdentityMethod::Webvh),
            inline_secrets(),
            Some(mediator()),
            provision,
        )
        .await
        .expect("setup completes on a level-2 bundle");
        assert_eq!(outcome.vtc_did, did);

        let config = AppConfig::load(Some(config_path)).unwrap();
        let stored = hex::decode(config.secrets.secret.as_deref().unwrap()).unwrap();
        let bundle = crate::setup::bundle::VtcKeyBundle::from_secret_store_bytes(&stored).unwrap();
        assert_eq!(bundle.ed25519_key_id, format!("{did}#z6MkOp"));
        assert_eq!(
            bundle.ed25519_public_multibase,
            operational.get_public_keymultibase().unwrap()
        );
        assert_eq!(bundle.x25519_key_id, format!("{did}#z6LSMsg"));
        assert!(bundle.additional_signing_keys.is_empty());
        // VTI-KEY-079, VTI-KEY-114: a level-2 bundle stores a root generated
        // for it, never the operational key its Ed25519 slot holds.
        let root = bundle.derivation_root().unwrap();
        assert!(
            bundle.derivation_root_multibase.is_some(),
            "a root is stored"
        );
        assert_ne!(*root, *bundle.ed25519_private_bytes().unwrap());
        let own = crate::setup::bundle::own_key_material(&did, &stored).unwrap();
        assert_eq!(*own.derivation_root, *root, "the daemon derives from it");
        let ids = own.key_role_ids.expect("named by the document's ids");
        assert_eq!(ids.authentication, format!("{did}#z6MkOp"));
        assert_eq!(
            ids.key_agreement.as_deref(),
            Some(&*format!("{did}#z6LSMsg"))
        );

        // L-D: the floor is seeded from the bundle's declared level, under the
        // storage key the daemon derives, so its first boot reads level 2 even
        // with no readable document.
        let store = at_rest_store(&config, &did, &stored).await.unwrap();
        let floor = store
            .keyspace(keyspaces::COMMUNITY)
            .unwrap()
            .get_raw(format!("key_assurance_floor:{did}"))
            .await
            .unwrap()
            .expect("the floor is seeded at setup");
        assert_eq!(serde_json::from_slice::<u64>(&floor).unwrap(), 2);
    }

    /// A level-2 community set up against a VTA, as setup stores it: the VTA
    /// mints it from `vtc-key-roles` over the same request setup sends.
    struct SetUp {
        vta: vta_test_support::MockVta,
        dir: tempfile::TempDir,
        did: String,
        /// The key bundle in the config file.
        stored: crate::setup::bundle::VtcKeyBundle,
        /// The DID's document, from the log that setup wrote.
        document: JsonValue,
    }

    async fn set_up_at_level_2() -> SetUp {
        let vta = vta_test_support::MockVta::start_provisionable().await;
        let setup_key = EphemeralSetupKey::generate().unwrap();
        vta.authorize_setup_key(&setup_key.did, Vec::new()).await;
        vta.signing_client(0x21, "admin", vec![])
            .await
            .create_context(vta_sdk::client::CreateContextRequest::new(
                "community",
                "Community",
            ))
            .await
            .expect("the context is created");
        let inputs = WizardInputs {
            vta_did: vta.vta_did().into(),
            key_assurance: KeyAssuranceLevel::RoleSeparated,
            scid_also_known_as: None,
            ..webs_inputs(IdentityMethod::Webvh)
        };
        let target = WebvhTarget {
            server_id: None,
            domain: None,
            path: None,
        };
        let ask = provision_ask(&inputs, &target, Some(&mediator())).unwrap();
        let provision = vta_sdk::provision_client::provision_via_rest(
            vta.base_url(),
            vta.vta_did(),
            setup_key.did.clone(),
            setup_key.private_key_multibase().to_string(),
            ask,
        )
        .await
        .expect("the VTA provisions a level-2 community");
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let did = persist_provisioned(
            config_path.clone(),
            inputs,
            inline_secrets(),
            Some(mediator()),
            provision,
        )
        .await
        .expect("setup completes")
        .vtc_did;
        let config = AppConfig::load(Some(config_path)).unwrap();
        let bytes = hex::decode(config.secrets.secret.as_deref().unwrap()).unwrap();
        let stored = VtcKeyBundle::from_secret_store_bytes(&bytes).unwrap();
        let label = did_log_label_or_err(&did).unwrap();
        let log = std::fs::read_to_string(
            config
                .store
                .data_dir
                .join("did")
                .join(format!("{label}.jsonl")),
        )
        .unwrap();
        let last: JsonValue = serde_json::from_str(log.lines().last().unwrap()).unwrap();
        SetUp {
            document: last["state"].clone(),
            vta,
            dir,
            did,
            stored,
        }
    }

    /// The keys a level-2 community holds are the operational and the messaging
    /// key of its document, and they are what its VTA exports for it later.
    #[tokio::test]
    async fn a_level_2_community_holds_the_keys_its_vta_exports() {
        let c = set_up_at_level_2().await;
        let roles = &c.document["keyRoles"];
        let id = |v: &JsonValue| {
            let id = v.as_str().unwrap();
            id.strip_prefix('#')
                .map_or(id.to_string(), |f| format!("{}#{f}", c.did))
        };
        assert_eq!(c.stored.ed25519_key_id, id(&roles["operational"][0]));
        assert_eq!(c.stored.x25519_key_id, id(&roles["messaging"][0]));
        assert!(c.stored.additional_signing_keys.is_empty());
        assert!(c.stored.derivation_root_multibase.is_some());
        assert!(
            !c.stored.has_key_roles(),
            "one signing key, no attestation key"
        );

        let released = c
            .vta
            .signing_client(0x21, "admin", vec![])
            .await
            .fetch_context_secrets_sealed("community", Some(&c.did))
            .await
            .expect("the VTA exports the community's keys");
        let exported = vta_sdk::did_secrets::DidSecretsBundle {
            did: released.did().to_string(),
            secrets: released
                .keys()
                .map(|k| vta_sdk::did_secrets::SecretEntry {
                    key_id: k.key_id().to_string(),
                    key_type: k.sdk_key_type().unwrap(),
                    private_key_multibase: k.private_key_multibase().to_string(),
                })
                .collect(),
        };
        let mut held = [
            (
                &c.stored.ed25519_key_id,
                &c.stored.ed25519_private_multibase,
            ),
            (&c.stored.x25519_key_id, &c.stored.x25519_private_multibase),
        ];
        let mut sent: Vec<_> = exported
            .secrets
            .iter()
            .map(|s| (&s.key_id, &s.private_key_multibase))
            .collect();
        held.sort();
        sent.sort();
        assert!(sent == held, "the VTA exports other keys, or more");

        // So a refresh against its document has nothing to take over, and
        // neither key is stale.
        use crate::setup::refresh;
        assert!(matches!(
            refresh::successor_bundle(&c.stored, &exported, &c.document, refresh::Take::Newest)
                .unwrap(),
            refresh::Refresh::Current
        ));
        assert!(refresh::stale_bundle_findings(&c.stored, &c.document).is_empty());
        drop(c.dir);
        c.vta.shutdown().await;
    }

    /// The log a community serves itself answers for its document only while
    /// the whole of it verifies.
    #[tokio::test]
    async fn a_communitys_own_log_gives_its_document_only_if_it_verifies() {
        use crate::setup::own_document::own_log;
        let c = set_up_at_level_2().await;
        let config = AppConfig::load(Some(c.dir.path().join("config.toml"))).unwrap();
        assert_eq!(own_log(&config, &c.did).await.unwrap(), c.document);

        let label = did_log_label_or_err(&c.did).unwrap();
        let path = config
            .store
            .data_dir
            .join("did")
            .join(format!("{label}.jsonl"));
        let log = std::fs::read_to_string(&path).unwrap();
        let key = &c.stored.x25519_public_multibase;
        assert!(log.contains(key.as_str()));
        std::fs::write(&path, log.replace(key.as_str(), "z6LSother")).unwrap();
        assert!(own_log(&config, &c.did).await.is_err());
        std::fs::remove_file(&path).unwrap();
        assert!(own_log(&config, &c.did).await.is_err());
        c.vta.shutdown().await;
    }

    /// Review M1, R2.1: the community's keys are persisted before its entry at
    /// the VTA is written, and a write that fails leaves a
    /// completed, saved setup reporting the grant unwritten with the command
    /// to run — never a minted community whose only key copy died with the
    /// process.
    #[tokio::test]
    async fn the_bundle_is_persisted_before_the_grant_is_written() {
        let did = "did:webvh:QmScid:vtc.example";
        let level_two_inputs = || WizardInputs {
            transports: vec![Transport::Tsp, Transport::Didcomm],
            key_assurance: KeyAssuranceLevel::RoleSeparated,
            ..webs_inputs(IdentityMethod::Webvh)
        };
        let stored_bundle = |config_path: &std::path::Path| {
            let config = AppConfig::load(Some(config_path.to_path_buf())).unwrap();
            hex::decode(config.secrets.secret.as_deref().unwrap()).unwrap()
        };

        // A refused write: the writer sees the bundle already saved.
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let seen = config_path.clone();
        let (provision, _) = level_two_provision(did);
        let outcome = persist_then_grant(
            config_path.clone(),
            level_two_inputs(),
            inline_secrets(),
            Some(mediator()),
            provision,
            |target: GrantTarget| async move {
                assert!(
                    AppConfig::load(Some(seen)).is_ok(),
                    "config.toml and the bundle are written before the grant is tried"
                );
                target.not_written_with()("permissionDenied: no".into())
            },
        )
        .await
        .expect("setup completes though the grant was refused");
        assert!(!stored_bundle(&config_path).is_empty());
        match &outcome.attestation_grant {
            Some(AttestationGrant::NotWritten { reason, command }) => {
                assert!(reason.contains("permissionDenied"), "{reason}");
                assert!(
                    command.contains(&format!("--attestation-grant {did}")),
                    "{command}"
                );
                assert!(command.contains("--contexts community"), "{command}");
            }
            other => panic!("expected NotWritten, got {other:?}"),
        }

        assert_eq!(
            level_shortfall(&outcome),
            None,
            "level 2 asked, level 2 delivered"
        );
    }

    /// Review L1: a level-1 delivery for a level-2 ask is said, not swallowed;
    /// no grant is attempted for a level-1 community.
    #[tokio::test]
    async fn a_level_one_delivery_for_a_level_two_ask_is_reported() {
        let (mut provision, _) = level_two_provision("did:webvh:QmScid:vtc.example");
        provision.role_keys = None;
        let dir = tempfile::tempdir().unwrap();
        let outcome = persist_then_grant(
            dir.path().join("config.toml"),
            WizardInputs {
                key_assurance: KeyAssuranceLevel::RoleSeparated,
                ..webs_inputs(IdentityMethod::Webvh)
            },
            inline_secrets(),
            Some(mediator()),
            provision,
            |_target: GrantTarget| async { panic!("no grant for a level-1 community") },
        )
        .await;
        let outcome = outcome.expect("a level-1 delivery is persisted, not lost");
        {
            assert_eq!(outcome.key_assurance, Some(KeyAssuranceLevel::SingleKey));
            assert!(outcome.attestation_grant.is_none());
            let said = level_shortfall(&outcome).expect("the shortfall is said");
            assert!(
                said.contains("asked the VTA for key assurance level 2"),
                "{said}"
            );
            assert!(said.contains("at level 1"), "{said}");
        }
    }

    /// L-D: a level-1 bundle seeds nothing; the level a bundle declares is the
    /// highest of its role keys, its document and its log.
    #[test]
    fn the_provisioned_level_is_the_highest_the_bundle_declares() {
        use crate::credentials::issuer::provisioned_level;
        let doc = serde_json::json!({ "id": "did:webvh:Qm:x" });
        assert_eq!(
            provisioned_level(None, &doc, None),
            Some(KeyAssuranceLevel::SingleKey)
        );
        assert_eq!(
            provisioned_level(Some(2), &doc, None),
            Some(KeyAssuranceLevel::RoleSeparated)
        );
        let log = format!(
            "{}\n",
            serde_json::json!({ "state": { "id": "did:webvh:Qm:x", "keyAssurance": { "level": 2 } } })
        );
        assert_eq!(
            provisioned_level(None, &doc, Some(&log)),
            Some(KeyAssuranceLevel::RoleSeparated)
        );
    }

    /// End to end on the tester's host, a plain Linux VPS: take the secret
    /// backend's defaults (an encrypted file under a passphrase file setup
    /// creates), let setup write everything, then boot from what it wrote.
    /// The config names the encrypted file, the bundle reads back through the
    /// daemon's own factory, the at-rest storage key derives from it as the
    /// daemon derives it, and the boot's cleartext warning does not fire.
    #[tokio::test]
    async fn the_default_on_a_plain_linux_vps_sets_up_and_boots_without_a_cleartext_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let secrets = crate::setup::secrets_prompt::tests::vps_defaults(&config_path);
        let (provision, document) = webs_provision_result();
        let did = document["id"].as_str().unwrap().to_string();
        let outcome = persist_provisioned(
            config_path.clone(),
            webs_inputs(IdentityMethod::Webs),
            secrets,
            Some(mediator()),
            provision,
        )
        .await
        .expect("setup completes");

        let config = AppConfig::load(Some(config_path.clone())).unwrap();
        assert_eq!(
            config.secrets.backend,
            Some(crate::config::SecretBackend::EncryptedFile)
        );
        assert!(config.secrets.secret.is_none(), "no bundle in config.toml");
        let written = std::fs::read_to_string(&config_path).unwrap();
        assert!(written.contains("encrypted-file"), "{written}");
        assert!(
            !outcome.data_dir.join("secret.plaintext").exists(),
            "no cleartext bundle on disk"
        );
        assert!(outcome.data_dir.join("secret.enc").is_file());

        let store = create_secret_store(&config).expect("the daemon's factory builds it");
        assert!(
            crate::server::cleartext_storage_key_warning(true, &*store).is_none(),
            "no SECURITY warning at boot"
        );
        let stored = store.get().await.unwrap().expect("the bundle was written");
        crate::setup::bundle::own_key_material(&did, &stored).expect("it is this VTC's bundle");
        crate::server::offline_storage_key(&config)
            .await
            .expect("the at-rest storage key derives as at boot");
    }

    /// Setup stops where a variable would supply other keys: with the config
    /// backend, and where no backend is named.
    #[test]
    fn setup_stops_where_a_variable_supplies_the_keys() {
        let keyring = secrets_choice_to_config(SecretsBackendChoice::Keyring {
            service: "vtc".into(),
        });
        for read in [inline_secrets(), keyring] {
            let said = check_keys_last(&read, Some("aabb"))
                .unwrap_err()
                .to_string();
            assert!(said.contains("VTC_SECRETS_SECRET"), "{said}");
            assert!(!said.contains("aabb"), "{said}");
            assert!(check_keys_last(&read, None).is_ok());
        }
        let mut unread = inline_secrets();
        unread.backend = Some(crate::config::SecretBackend::EncryptedFile);
        assert!(check_keys_last(&unread, Some("aabb")).is_ok());
    }

    /// The minted keys go to the backend that is named, not into the file because
    /// it also holds a `secret`.
    #[tokio::test]
    async fn setup_keeps_the_keys_in_the_backend_in_use() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let (provision, document) = webs_provision_result();
        let did = document["id"].as_str().unwrap().to_string();
        let mut secrets: SecretsConfig = toml::from_str("").unwrap();
        secrets.backend = Some(crate::config::SecretBackend::Plaintext);
        secrets.secret = Some("aa".into());
        persist_provisioned(
            config_path.clone(),
            webs_inputs(IdentityMethod::Webs),
            secrets,
            Some(mediator()),
            provision,
        )
        .await
        .expect("setup completes");
        let config = AppConfig::load(Some(config_path)).unwrap();
        assert_eq!(config.secrets.secret.as_deref(), Some("aa"));
        let store = create_secret_store(&config).unwrap();
        let stored = store.get().await.unwrap().expect("the bundle was written");
        crate::setup::bundle::own_key_material(&did, &stored).expect("it is this VTC's bundle");
    }

    /// A VTA that ignores `DID_METHOD=webs` and mints a did:webvh is refused,
    /// with what to fix, before anything is written.
    #[tokio::test]
    async fn a_did_webvh_minted_for_a_did_webs_ask_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        let (mut provision, _) = webs_provision_result();
        provision.summary.integration_did = Some("did:webvh:QmScid:vtc.example".into());
        let material = provision.payload.secrets.values().next().unwrap().clone();
        provision.payload.secrets = [("did:webvh:QmScid:vtc.example".to_string(), material)]
            .into_iter()
            .collect();
        let err = persist_provisioned(
            config_path.clone(),
            webs_inputs(IdentityMethod::Webs),
            inline_secrets(),
            None,
            provision,
        )
        .await
        .err()
        .expect("refused");
        assert!(err.to_string().contains("webs_service_dids"), "{err}");
        assert!(!config_path.exists());
    }

    #[test]
    fn did_log_label_is_the_final_component() {
        // Real did:webvh is `did:webvh:<scid>:<host>` — the wizard's
        // log label is the final component, i.e. the host. (The serve
        // route reads the file back under this same label.)
        let label = did_log_label_or_err("did:webvh:abc123:vtc.example.com").unwrap();
        assert_eq!(label, "vtc.example.com");
    }

    #[test]
    fn the_path_prompt_speaks_the_chosen_method() {
        let (text, prompt) = hosted_path_text(IdentityMethod::Webs, "vta-host");
        assert!(prompt.starts_with("did:webs path"), "{prompt}");
        assert!(prompt.contains("domain top level"), "{prompt}");
        assert!(text.contains("did:webs:<host>:acme:<AID>"), "{text}");
        assert!(!text.to_lowercase().contains("webvh"), "{text}");
        assert!(!text.contains("server assign"), "{text}");

        let (text, prompt) = hosted_path_text(IdentityMethod::Webvh, "vta-host");
        assert!(prompt.starts_with("did:webvh path"), "{prompt}");
        assert!(text.contains("did:webvh:<scid>:<host>:acme"), "{text}");
    }

    #[test]
    fn a_did_webs_path_refuses_the_webvh_root_slot() {
        assert!(check_hosted_path(IdentityMethod::Webs, " .well-known ").is_err());
        assert!(check_hosted_path(IdentityMethod::Webs, "communities/acme").is_ok());
        assert!(check_hosted_path(IdentityMethod::Webvh, ".well-known").is_ok());
    }

    #[test]
    fn did_log_label_refuses_non_webvh() {
        let err = did_log_label_or_err("did:key:z6Mk…").unwrap_err();
        let msg = format!("{err}");
        assert!(msg.contains("not a did:webvh"), "{msg}");
        assert!(msg.contains("for a did:webvh VTC"), "{msg}");
    }

    #[test]
    fn default_data_dir_sits_alongside_config() {
        let cfg = PathBuf::from("/etc/vtc/config.toml");
        assert_eq!(default_data_dir_for(&cfg), PathBuf::from("/etc/vtc/data"));
    }

    #[test]
    fn default_data_dir_falls_back_when_config_has_no_parent() {
        let cfg = PathBuf::from("config.toml");
        // PathBuf::parent() returns Some("") here on most platforms.
        let dir = default_data_dir_for(&cfg);
        assert!(dir.ends_with("data"));
    }

    #[test]
    fn secrets_choice_to_config_routes_keyring_to_keyring_service() {
        let choice = SecretsBackendChoice::Keyring {
            service: "custom-name".into(),
        };
        let config = secrets_choice_to_config(choice);
        assert_eq!(config.keyring_service, "custom-name");
    }

    #[test]
    fn secrets_choice_to_config_pins_plaintext_backend() {
        let config = secrets_choice_to_config(SecretsBackendChoice::Plaintext);
        assert_eq!(
            config.backend,
            Some(crate::config::SecretBackend::Plaintext)
        );
    }

    #[test]
    fn secrets_choice_to_config_routes_aws_to_aws_fields() {
        let choice = SecretsBackendChoice::Aws {
            secret_name: "my-secret".into(),
            region: Some("us-east-1".into()),
        };
        let config = secrets_choice_to_config(choice);
        assert_eq!(config.aws_secret_name.as_deref(), Some("my-secret"));
        assert_eq!(config.aws_region.as_deref(), Some("us-east-1"));
    }

    #[test]
    fn vtc_host_messages_use_pnm_contexts_create_command() {
        // Must match the canonical MediatorMessages / WebvhServerMessages
        // shape: one command that creates the context and grants the
        // admin ACL atomically. The previous `pnm acl create` form failed
        // against a fresh VTA where the target context didn't exist yet.
        let msg = VtcHostMessages.pnm_admin_command_hint("ctx-x", "did:key:zAbc");
        assert!(
            msg.contains("pnm contexts create"),
            "expected `pnm contexts create` form, got: {msg}"
        );
        assert!(msg.contains("--id ctx-x"));
        assert!(msg.contains("--name \"VTC\""));
        assert!(msg.contains("--admin-did did:key:zAbc"));
        assert!(msg.contains("--admin-claim-by 1h"));
    }

    fn sample_config(cfg_path: &std::path::Path) -> AppConfig {
        build_app_config(
            cfg_path.to_path_buf(),
            "did:webvh:scid:vtc.example.com".into(),
            "did:webvh:scid:vta.example.com".into(),
            "https://vtc.example.com".into(),
            cfg_path.parent().unwrap().join("data"),
            secrets_choice_to_config(SecretsBackendChoice::Keyring {
                service: "vtc".into(),
            }),
            None,
        )
        .unwrap()
    }

    /// VTI-APV-022: setup writes `[acl] single_admin_mode = true` only when it
    /// was chosen, and the daemon reads it back as on.
    #[test]
    fn vti_apv_022_setup_writes_single_admin_mode_only_when_chosen() {
        let tmp = tempfile::tempdir().unwrap();
        let cfg_path = tmp.path().join("config.toml");

        let config = sample_config(&cfg_path);
        assert!(!config.acl.single_admin_mode, "off by default");
        write_config_toml(&cfg_path, &config).unwrap();
        let written = std::fs::read_to_string(&cfg_path).unwrap();
        assert!(
            !written.contains("single_admin_mode"),
            "not written unless chosen:\n{written}"
        );

        let mut config = sample_config(&cfg_path);
        config.acl.single_admin_mode = true;
        write_config_toml(&cfg_path, &config).unwrap();
        let written = std::fs::read_to_string(&cfg_path).unwrap();
        let parsed: toml::Value = toml::from_str(&written).unwrap();
        assert_eq!(
            parsed["acl"]["single_admin_mode"].as_bool(),
            Some(true),
            "{written}"
        );
        let reloaded = AppConfig::load(Some(cfg_path.clone())).unwrap();
        assert!(reloaded.acl.single_admin_mode);
    }

    /// Chosen beside a second administrator: allowed, with a warning that it
    /// keep it only where that administrator is another of the same person's
    /// identifiers, since the mode waives consent regardless.
    #[test]
    fn vti_apv_022_single_admin_beside_a_co_admin_warns() {
        let inputs = |single, co: Option<&str>| WizardInputs {
            base_url: "https://vtc.example.com".into(),
            vta_did: "did:webvh:vta".into(),
            context: "default".into(),
            registry_did: None,
            transports: Vec::new(),
            co_admin_did: co.map(String::from),
            single_admin_mode: single,
            provision_transport: None,
            did_method: None,
            scid_also_known_as: None,
            identity_method: IdentityMethod::Webvh,
            key_assurance: KeyAssuranceLevel::SingleKey,
        };
        assert!(single_admin_warning(&inputs(true, None)).is_none());
        assert!(single_admin_warning(&inputs(false, Some("did:key:z6MkCo"))).is_none());
        let w = single_admin_warning(&inputs(true, Some("did:key:z6MkCo"))).unwrap();
        assert!(w.contains("another of your own identifiers"), "{w}");
        assert!(w.contains("VTI-APV-022"), "{w}");
    }

    /// Without the did-hosting catalogue a did:webvh is left to the VTA's own
    /// server pick, as before.
    #[test]
    fn without_the_catalogue_a_did_webvh_leaves_the_server_to_the_vta() {
        let (method, target) = without_catalogue(IdentityMethod::Webvh).unwrap();
        assert_eq!(method, IdentityMethod::Webvh);
        assert!(target.server_id.is_none() && target.domain.is_none() && target.path.is_none());
    }

    /// An operator who chose did:webs is never handed a did:webvh because the
    /// catalogue could not be read (seen against a TSP-only VTA): the refusal
    /// names `vtc setup --from`, which names the server directly.
    #[test]
    fn without_the_catalogue_a_did_webs_is_refused_with_the_fix_not_minted_as_webvh() {
        let err = without_catalogue(IdentityMethod::Webs).unwrap_err();
        let AppError::Validation(msg) = err else {
            panic!("expected a validation error, got {err:?}");
        };
        assert!(msg.contains("vtc setup --from"), "{msg}");
        assert!(msg.contains("identity_method = \"webs\""), "{msg}");
        assert!(msg.contains("server_id"), "{msg}");
    }

    fn resolved_with(tsp: Option<&str>, didcomm: Option<&str>) -> ResolvedVta {
        ResolvedVta {
            vta_did: "did:webvh:vta".into(),
            tsp_mediator_did: tsp.map(str::to_string),
            mediator_did: didcomm.map(str::to_string),
            rest_url: None,
        }
    }

    /// A TSP-only VTA has a mediator: its `TSPTransport` entry's. Reading only
    /// the DIDComm entry told the operator it advertised none.
    #[test]
    fn a_tsp_only_vta_suggests_its_tsp_mediator() {
        assert_eq!(
            vta_mediator(&resolved_with(Some("did:web:m"), None)),
            Some(VtaMediator {
                did: "did:web:m".into(),
                transports: vec![Transport::Tsp],
            })
        );
    }

    #[test]
    fn a_didcomm_only_vta_suggests_its_didcomm_mediator() {
        assert_eq!(
            vta_mediator(&resolved_with(None, Some("did:web:m"))),
            Some(VtaMediator {
                did: "did:web:m".into(),
                transports: vec![Transport::Didcomm],
            })
        );
    }

    /// One mediator for both is reported for both; two different ones
    /// suggest the TSP entry's (TSP > DIDComm).
    #[test]
    fn a_dual_transport_vta_suggests_tsp_first() {
        let same = vta_mediator(&resolved_with(Some("did:web:m"), Some("did:web:m"))).unwrap();
        assert_eq!(same.did, "did:web:m");
        assert_eq!(same.transports, vec![Transport::Tsp, Transport::Didcomm]);
        assert_eq!(transport_names(&same.transports), "TSP + DIDComm");

        let split = vta_mediator(&resolved_with(Some("did:web:t"), Some("did:web:d"))).unwrap();
        assert_eq!(split.did, "did:web:t");
        assert_eq!(split.transports, vec![Transport::Tsp]);
    }

    #[test]
    fn a_vta_advertising_no_mediator_suggests_none() {
        assert_eq!(vta_mediator(&resolved_with(None, None)), None);
    }

    /// #501: the provisioning transports on offer are the advertised ones, in
    /// the runner's order, and each maps to the runner's own vocabulary.
    #[test]
    fn the_provisioning_transports_on_offer_are_the_advertised_ones() {
        let resolved = ResolvedVta {
            vta_did: "did:webvh:vta".into(),
            tsp_mediator_did: Some("did:web:m".into()),
            mediator_did: None,
            rest_url: Some("https://vta.example".into()),
        };
        assert_eq!(
            ProvisionTransport::advertised(&resolved),
            vec![ProvisionTransport::Tsp, ProvisionTransport::Rest]
        );
        assert_eq!(ProvisionTransport::Rest.protocol(), Protocol::Rest);
        assert_eq!(ProvisionTransport::Didcomm.protocol(), Protocol::DidComm);
        // One transport is no choice, and an unresolved DID asks nothing.
        assert_eq!(prompt_provision_transport(None).unwrap(), None);
    }

    #[cfg(unix)]
    #[test]
    fn write_config_toml_produces_mode_0600() {
        use std::os::unix::fs::PermissionsExt;

        let tmp = std::env::temp_dir().join(format!("vtc-cfg-{}", rand::random::<u32>()));
        std::fs::create_dir_all(&tmp).unwrap();
        let cfg_path = tmp.join("config.toml");

        let config = build_app_config(
            cfg_path.clone(),
            "did:webvh:scid:vtc.example.com".into(),
            "did:webvh:scid:vta.example.com".into(),
            "https://vtc.example.com".into(),
            tmp.join("data"),
            secrets_choice_to_config(SecretsBackendChoice::Keyring {
                service: "vtc".into(),
            }),
            None,
        )
        .unwrap();

        write_config_toml(&cfg_path, &config).unwrap();

        // The serialized config carries `auth.jwt_signing_key` — must not be
        // world-readable.
        let mode = std::fs::metadata(&cfg_path).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "config.toml must be 0600, got {mode:o}"
        );
        let _ = std::fs::remove_dir_all(&tmp);
    }

    fn admin_key_material() -> vta_sdk::sealed_transfer::DidKeyMaterialV2 {
        use vta_sdk::keys::KeyType;
        use vta_sdk::sealed_transfer::{DidKeyMaterialV2, SlotKeyPair};
        let pair = |slot: &str, key_type: KeyType| SlotKeyPair {
            slot: slot.into(),
            key_type,
            key_id: format!("did:key:z6MkAdmin#{slot}"),
            public_key_multibase: "z6MkPublic".into(),
            private_key_multibase: "zPrivateSecretMaterial".into(),
        };
        DidKeyMaterialV2 {
            did: "did:key:z6MkAdmin".into(),
            signing_key: pair("signing", KeyType::Ed25519),
            ka_key: pair("ka", KeyType::X25519),
            additional_signing_keys: Vec::new(),
        }
    }

    /// #2703: setup hands the admin key over as an owner-only file in the
    /// data directory (never on a terminal), loadable as the material the VTA
    /// returned, and never overwrites an earlier one.
    #[test]
    fn admin_key_is_written_owner_only_and_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let key = admin_key_material();

        let first = write_admin_key_file(dir.path(), &key).expect("first write");
        assert_eq!(first, dir.path().join("keys").join("admin-key.json"));
        let read: vta_sdk::sealed_transfer::DidKeyMaterialV2 =
            serde_json::from_slice(&std::fs::read(&first).unwrap()).unwrap();
        assert_eq!(read.did, key.did);
        assert_eq!(
            read.signing_key.private_key_multibase,
            key.signing_key.private_key_multibase
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode =
                |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&first), 0o600, "admin key file must be 0600");
            assert_eq!(mode(first.parent().unwrap()), 0o700, "key dir must be 0700");
        }

        let before = std::fs::read(&first).unwrap();
        let second = write_admin_key_file(dir.path(), &key).expect("second write");
        assert_ne!(second, first, "an existing admin key is never overwritten");
        assert_eq!(std::fs::read(&first).unwrap(), before);
        assert!(second.exists());
    }
}

#[cfg(test)]
mod key_assurance_tests {
    use super::*;
    use crate::setup::secrets_prompt::tests::{Answer, Scripted};

    fn facts(method: IdentityMethod, has_messaging: bool) -> LevelFacts {
        LevelFacts {
            identity_method: method,
            has_messaging,
            did_method: None,
            scid_also_known_as: None,
            vta_leg: MessagingLeg::Unknown,
        }
    }

    const SERVED: Option<&AttestSupport> = Some(&AttestSupport::Served);

    /// Services slice 4: the wizard offers level 2 first and takes it by
    /// default.
    #[test]
    fn the_wizard_defaults_to_level_two() {
        let p = Scripted::new(vec![Answer::Label(LEVEL_TWO_LABEL)]);
        let level =
            key_assurance_answer(&p, None, &facts(IdentityMethod::Webvh, true), SERVED).unwrap();
        assert_eq!(level, KeyAssuranceLevel::RoleSeparated);
        assert_eq!(
            IdentityMethod::Webvh.template(level),
            "vtc-key-roles",
            "level 2 is minted from vtc-key-roles"
        );
    }

    /// Level 1 stays available as an explicit opt-out.
    #[test]
    fn the_wizard_offers_level_one_as_an_opt_out() {
        let p = Scripted::new(vec![Answer::Label(LEVEL_ONE_LABEL)]);
        let level =
            key_assurance_answer(&p, None, &facts(IdentityMethod::Webvh, true), SERVED).unwrap();
        assert_eq!(level, KeyAssuranceLevel::SingleKey);
        assert_eq!(IdentityMethod::Webvh.template(level), "vtc-host");
    }

    /// `--key-assurance` answers in advance: 1 asks nothing; 2 asks nothing
    /// and is refused, not downgraded, when the VTA does not serve attest.
    #[test]
    fn the_flag_answers_in_advance_and_a_level_two_flag_is_never_downgraded() {
        let none = Scripted::new(Vec::new());
        let f = facts(IdentityMethod::Webvh, true);
        assert_eq!(
            key_assurance_answer(&none, Some(KeyAssuranceLevel::SingleKey), &f, None).unwrap(),
            KeyAssuranceLevel::SingleKey
        );
        assert_eq!(
            key_assurance_answer(&none, Some(KeyAssuranceLevel::RoleSeparated), &f, SERVED)
                .unwrap(),
            KeyAssuranceLevel::RoleSeparated
        );
        let err = key_assurance_answer(
            &none,
            Some(KeyAssuranceLevel::RoleSeparated),
            &f,
            Some(&AttestSupport::NotServed),
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("vta/dids/attest/0.1"), "{err}");
    }

    /// A VTA that does not serve `vta/dids/attest/0.1`: the wizard says why
    /// and asks whether to go on at level 1, default no. No stops setup before
    /// anything is minted; yes is level 1.
    #[test]
    fn a_vta_without_attest_asks_before_level_one() {
        let f = facts(IdentityMethod::Webvh, true);
        let not_served = Some(&AttestSupport::NotServed);
        let p = Scripted::new(vec![Answer::Bool(true)]);
        assert_eq!(
            key_assurance_answer(&p, None, &f, not_served).unwrap(),
            KeyAssuranceLevel::SingleKey
        );
        let p = Scripted::new(vec![Answer::Bool(false)]);
        let err = key_assurance_answer(&p, None, &f, not_served)
            .unwrap_err()
            .to_string();
        assert!(err.contains("before anything was minted"), "{err}");
        assert!(err.contains("Upgrade the VTA"), "{err}");
    }

    /// Without a mediator a level-2 community could sign nothing: the wizard
    /// names the fix and asks before level 1.
    #[test]
    fn no_messaging_refuses_level_two_naming_the_fix() {
        let f = facts(IdentityMethod::Webvh, false);
        let why = level_refusals(&f, KeyAssuranceLevel::RoleSeparated);
        assert_eq!(why.len(), 1, "{why:?}");
        assert!(why[0].contains("no mediator"), "{why:?}");
        assert!(why[0].contains("--key-assurance 1"), "{why:?}");
        let p = Scripted::new(vec![Answer::Bool(false)]);
        let err = key_assurance_answer(&p, None, &f, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no mediator"), "{err}");
        let err = key_assurance_answer(
            &Scripted::new(Vec::new()),
            Some(KeyAssuranceLevel::RoleSeparated),
            &f,
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(err.contains("no mediator"), "{err}");
    }

    /// A did:webs community stays at level 1, said and not asked; a level-2
    /// flag for one is refused with the fix.
    #[test]
    fn a_did_webs_community_stays_at_level_one() {
        let f = facts(IdentityMethod::Webs, true);
        assert_eq!(
            key_assurance_answer(&Scripted::new(Vec::new()), None, &f, None).unwrap(),
            KeyAssuranceLevel::SingleKey
        );
        let err = key_assurance_answer(
            &Scripted::new(Vec::new()),
            Some(KeyAssuranceLevel::RoleSeparated),
            &f,
            None,
        )
        .unwrap_err()
        .to_string();
        assert!(
            err.contains("did:webs community stays at key assurance level 1"),
            "{err}"
        );
        assert_eq!(
            IdentityMethod::Webs.template(KeyAssuranceLevel::SingleKey),
            "vtc-host-classical"
        );
    }

    /// Level 1 has no refusals at all, whatever else is chosen.
    #[test]
    fn level_one_is_never_refused() {
        let mut f = facts(IdentityMethod::Webs, false);
        f.did_method = Some(vta_sdk::did_scid::DidMethod::Scid);
        f.scid_also_known_as = Some(true);
        assert!(level_refusals(&f, KeyAssuranceLevel::SingleKey).is_empty());
        assert_eq!(
            level_refusals(&f, KeyAssuranceLevel::RoleSeparated).len(),
            4
        );
    }

    /// The shared seam refuses what the front-ends refuse: a level-2 ask with
    /// no mediator never reaches the VTA.
    #[test]
    fn provision_ask_refuses_a_level_two_ask_without_messaging() {
        let inputs = WizardInputs {
            base_url: "https://vtc.example".into(),
            vta_did: "did:webvh:QmVta:vta.example".into(),
            context: "community".into(),
            registry_did: None,
            transports: Vec::new(),
            co_admin_did: None,
            single_admin_mode: false,
            provision_transport: None,
            did_method: None,
            scid_also_known_as: None,
            identity_method: IdentityMethod::Webvh,
            key_assurance: KeyAssuranceLevel::RoleSeparated,
        };
        let err = provision_ask(&inputs, &WebvhTarget::default(), None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("no mediator"), "{err}");
    }

    fn resolved(tsp: bool, didcomm: bool, rest: bool) -> ResolvedVta {
        ResolvedVta {
            vta_did: "did:webvh:QmVta:vta.example".into(),
            tsp_mediator_did: tsp.then(|| "did:web:mediator.example".into()),
            mediator_did: didcomm.then(|| "did:web:mediator.example".into()),
            rest_url: rest.then(|| "https://vta.example".into()),
        }
    }

    fn with_leg(leg: MessagingLeg) -> LevelFacts {
        LevelFacts {
            vta_leg: leg,
            ..facts(IdentityMethod::Webvh, true)
        }
    }

    /// Review S1: a level-2 community signs only over its link to the VTA,
    /// which speaks TSP or DIDComm and has no REST arm. A VTA advertising only
    /// REST is refused before anything is minted, naming the fix.
    #[test]
    fn a_rest_only_vta_refuses_level_two() {
        let leg = messaging_leg(
            Some(&resolved(false, false, true)),
            &[Transport::Tsp, Transport::Didcomm],
        );
        assert!(matches!(leg, MessagingLeg::NoneShared { .. }), "{leg:?}");
        let why = level_refusals(&with_leg(leg), KeyAssuranceLevel::RoleSeparated);
        assert_eq!(why.len(), 1, "{why:?}");
        assert!(why[0].contains("only REST"), "{why:?}");
        assert!(
            why[0].contains("TSPTransport or DIDCommMessaging"),
            "{why:?}"
        );
        assert!(why[0].contains("--key-assurance 1"), "{why:?}");
        assert!(level_refusals(&with_leg(leg), KeyAssuranceLevel::SingleKey).is_empty());
    }

    /// Review S1: a VTA and a community that share no messaging protocol (a
    /// DIDComm-only VTA, a TSP-only community) are refused.
    #[test]
    fn no_shared_messaging_protocol_refuses_level_two() {
        let leg = messaging_leg(Some(&resolved(false, true, true)), &[Transport::Tsp]);
        let why = level_refusals(&with_leg(leg), KeyAssuranceLevel::RoleSeparated);
        assert_eq!(why.len(), 1, "{why:?}");
        assert!(why[0].contains("the VTA advertises DIDComm"), "{why:?}");
        assert!(why[0].contains("this community advertises TSP"), "{why:?}");
        // Sharing DIDComm is enough.
        assert_eq!(
            messaging_leg(
                Some(&resolved(false, true, true)),
                &[Transport::Tsp, Transport::Didcomm]
            ),
            MessagingLeg::Shared(ProvisionTransport::Didcomm)
        );
        // Unknown (the DID did not resolve) is not refused here: the attest
        // probe fails closed on it.
        assert!(
            level_refusals(
                &with_leg(MessagingLeg::Unknown),
                KeyAssuranceLevel::RoleSeparated
            )
            .is_empty()
        );
    }

    /// Review S1: TSP counts only in a build that has it.
    #[test]
    fn tsp_is_shared_only_when_built_in() {
        let leg = messaging_leg(Some(&resolved(true, false, false)), &[Transport::Tsp]);
        if cfg!(feature = "tsp") {
            assert_eq!(leg, MessagingLeg::Shared(ProvisionTransport::Tsp));
        } else {
            let why = level_refusals(&with_leg(leg), KeyAssuranceLevel::RoleSeparated);
            assert!(why[0].contains("no `tsp` feature"), "{why:?}");
        }
    }

    /// Review S2: setup reaches the VTA over the operator's provisioning
    /// transport alone when one was chosen; otherwise the community's own leg
    /// first, then TSP > DIDComm > REST.
    #[test]
    fn the_setup_leg_order_honours_the_choice_and_the_preference() {
        let all = resolved(true, true, true);
        let tsp = cfg!(feature = "tsp");
        let mut expected = Vec::new();
        if tsp {
            expected.push(ProvisionTransport::Tsp);
        }
        expected.extend([ProvisionTransport::Didcomm, ProvisionTransport::Rest]);
        assert_eq!(leg_order(&all, None, None), expected);
        assert_eq!(
            leg_order(
                &all,
                Some(ProvisionTransport::Rest),
                Some(ProvisionTransport::Didcomm)
            ),
            vec![ProvisionTransport::Rest]
        );
        assert_eq!(
            leg_order(&all, None, Some(ProvisionTransport::Didcomm))[0],
            ProvisionTransport::Didcomm
        );
        // A chosen transport is the only one: where the VTA does not advertise
        // it there is no other.
        assert!(
            leg_order(
                &resolved(false, true, false),
                Some(ProvisionTransport::Rest),
                Some(ProvisionTransport::Didcomm)
            )
            .is_empty()
        );
    }

    #[test]
    fn a_chosen_transport_the_vta_does_not_advertise_is_refused() {
        let vta = resolved(false, true, false);
        let refused = require_chosen_transport(Some(&vta), Some(ProvisionTransport::Rest))
            .unwrap_err()
            .to_string();
        assert!(refused.contains("asks for REST"), "{refused}");
        assert!(refused.contains("(it advertises: DIDComm)"), "{refused}");
        assert!(refused.contains("Nothing was sent"), "{refused}");
        for (vta, chosen) in [
            (Some(&vta), Some(ProvisionTransport::Didcomm)),
            (Some(&vta), None),
            (None, Some(ProvisionTransport::Rest)),
        ] {
            require_chosen_transport(vta, chosen).unwrap();
        }
    }

    /// Review S3: the note on a written grant names its writer and what to do
    /// before retiring it.
    #[test]
    fn the_writer_note_names_the_writer_and_the_fix() {
        let note = grant_writer_note("did:key:z6MkAdmin");
        assert!(note.contains("did:key:z6MkAdmin"), "{note}");
        assert!(note.contains("VTI-ACL-112"), "{note}");
        assert!(note.contains("before retiring"), "{note}");
        assert!(note.contains("--attestation-grant"), "{note}");
    }

    /// A stand-in for a connected client that records its shutdown.
    #[derive(Default)]
    struct Recorded(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl SetupSession for Recorded {
        async fn close(&self) {
            self.0.store(true, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// Re-review SF1: a connected client whose request never answers is shut
    /// down when the timeout fires, not dropped live (a dropped DIDComm or TSP
    /// session keeps reconnecting and fights the next one for the DID).
    #[tokio::test]
    async fn a_hung_request_is_shut_down_on_timeout_not_dropped() {
        let client = Recorded::default();
        let closed = client.0.clone();
        let answer: Result<(), String> =
            bounded_request(&client, Duration::from_millis(20), std::future::pending()).await;
        let err = answer.unwrap_err();
        assert!(err.contains("no answer from the VTA"), "{err}");
        assert!(
            closed.load(std::sync::atomic::Ordering::SeqCst),
            "shut down on timeout"
        );

        // And on an answer.
        let client = Recorded::default();
        let closed = client.0.clone();
        let answer = bounded_request(&client, Duration::from_secs(5), async { 7 }).await;
        assert_eq!(answer, Ok(7));
        assert!(closed.load(std::sync::atomic::Ordering::SeqCst));
    }

    /// Re-review SF2: the admin key never reaches a `{:?}`.
    #[test]
    fn a_grant_target_debug_redacts_the_admin_key() {
        let target = GrantTarget {
            vta_did: "did:webvh:QmVta:vta.example".into(),
            context: "community".into(),
            vtc_did: Some("did:webvh:QmScid:vtc.example".into()),
            admin_did: "did:key:z6MkAdmin".into(),
            admin_key: Some(zeroize::Zeroizing::new("z3uSECRETADMINKEY".into())),
            transports: vec![Transport::Didcomm],
            provision_transport: None,
        };
        let shown = format!("{target:?}");
        assert!(!shown.contains("SECRETADMINKEY"), "{shown}");
        assert!(shown.contains("<redacted>"), "{shown}");
    }

    /// The discovery answer is read for the exact pinned URI.
    #[test]
    fn attest_support_is_read_from_discovery() {
        let answer = |types: &[&str]| {
            serde_json::from_value::<vta_sdk::protocols::discovery::SupportedTasksResponse>(
                serde_json::json!({ "supportedTypes": types }),
            )
            .unwrap()
        };
        assert_eq!(
            attest_support_of(&answer(&[vta_sdk::trust_tasks::TASK_VTA_DIDS_ATTEST_0_1])),
            AttestSupport::Served
        );
        assert_eq!(
            // Another version of the task is not this one (built, so no
            // unpinned URI is named in source).
            attest_support_of(&answer(&[
                &vta_sdk::trust_tasks::TASK_VTA_DIDS_ATTEST_0_1.replace("/0.1", "/0.2")
            ])),
            AttestSupport::NotServed
        );
        assert_eq!(attest_slug(), "vta/dids/attest/0.1");
        assert!(AttestSupport::Served.problem().is_none());
    }

    /// D6: the entry setup writes is `initiator` in the context holding the
    /// VTC's DID, with the room capabilities and the seal, and the fallback
    /// `pnm` command says the same. Written only when the VTA's answer carries
    /// an honoured grant.
    #[test]
    fn the_community_entry_and_its_fallback_command() {
        const VTC: &str = "did:webvh:QmScid:vtc.example";
        let req = crate::rooms::vta_access::community_entry_request(VTC, "community");
        assert_eq!(req.role, "initiator");
        assert_eq!(req.allowed_contexts, vec!["community".to_string()]);
        assert_eq!(req.attestation_grants, vec![VTC.to_string()]);
        assert_eq!(
            req.capabilities,
            ["key-mint", "credential-write", "vault-write", "room-open"]
        );
        assert_eq!(
            crate::rooms::vta_access::community_entry_command(VTC, "community"),
            format!(
                "pnm acl create --did {VTC} --role initiator --contexts community \
                 --capabilities key-mint,credential-write,vault-write,room-open \
                 --attestation-grant {VTC} --label \"community (rooms)\""
            )
        );

        let not_written = |reason: String| AttestationGrant::NotWritten {
            reason,
            command: "pnm acl create …".into(),
        };
        let entry = |ext: serde_json::Value, grant: bool| {
            let mut grants = vec![serde_json::json!({"capability": "room-open"})];
            if grant {
                grants.push(serde_json::json!({"capability": "sign-attestation", "resource": VTC}));
            }
            serde_json::from_value::<vta_sdk::client::AclEntryResponse>(serde_json::json!({
                "subject": VTC,
                "role": "initiator",
                "act": {"scope": "contexts", "contexts": ["community"]},
                "keys": {"scope": "all"},
                "capabilities": {"scope": "listed", "grants": grants},
                "ext": ext,
            }))
            .expect("an AclEntry 0.3")
        };
        const ADMIN: &str = "did:key:z6MkAdmin";
        assert_eq!(
            grant_outcome(
                VTC,
                ADMIN,
                Ok(entry(serde_json::json!({}), true)),
                not_written
            ),
            AttestationGrant::Written {
                writer: ADMIN.into()
            }
        );
        // Written without the grant: not written.
        let missing = grant_outcome(
            VTC,
            ADMIN,
            Ok(entry(serde_json::json!({}), false)),
            not_written,
        );
        assert!(
            matches!(&missing, AttestationGrant::NotWritten { reason, .. }
                if reason.contains("without an honoured")),
            "{missing:?}"
        );
        // Written with the grant marked unbound (VTI-ACL-112): not written.
        let unbound_entry = entry(
            serde_json::json!({ "org.openvtc.unbound-attestation-grants": [VTC] }),
            true,
        );
        assert_eq!(
            unbound_entry.unbound_attestation_grants(),
            vec![VTC.to_string()]
        );
        let unbound = grant_outcome(VTC, ADMIN, Ok(unbound_entry), not_written);
        assert!(
            matches!(&unbound, AttestationGrant::NotWritten { reason, .. }
                if reason.contains("without an honoured")),
            "{unbound:?}"
        );
        let refused = grant_outcome(
            VTC,
            ADMIN,
            Err(vta_sdk::error::VtaError::Forbidden("no".into())),
            not_written,
        );
        assert!(
            matches!(&refused, AttestationGrant::NotWritten { reason, command }
                if reason.contains("no") && command.starts_with("pnm acl create")),
            "{refused:?}"
        );
    }
}

#[cfg(test)]
mod copied_command_tests {
    #[test]
    fn the_commands_of_the_setup_can_be_copied() {
        let command = super::context_command("vtc", "did:key:z6MkSetup");
        assert!(
            command.contains("\\\n  --admin-did did:key:z6MkSetup"),
            "{command}"
        );
        vti_common::terminal::commands_can_be_copied(&command.to_print(true));
        for needs_super_admin in [false, true] {
            let text = super::acl_step_text(
                "vtc",
                "did:web:vta.example",
                "did:key:z6MkSetup",
                needs_super_admin,
            );
            vti_common::terminal::commands_can_be_copied(&text.to_print(true));
        }
    }
}
