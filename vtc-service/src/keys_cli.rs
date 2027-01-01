//! `vtc keys {request,refresh}` — take over the keys of a VTC after its VTA
//! rotated them: of a `did:webs` (`pnm webs rotate`), and of a `did:webvh` at key
//! assurance level 1 or 2.
//!
//! The VTC keeps no VTA credential, so the new keys reach it by the sealed
//! hand-off every other secret between these tools uses
//! (`crate::setup::refresh` says what is checked):
//!
//! 1. `vtc keys request` writes a sealed-transfer request and keeps its private
//!    half beside the store (0600).
//! 2. On the admin workstation: `pnm keys bundle <context> --recipient
//!    request.json > bundle.armor`. The digest is printed there; carry it here
//!    separately from the bundle.
//! 3. `vtc keys refresh --bundle bundle.armor --digest <hex>` opens the bundle,
//!    reads this VTC's document afresh, checks each key against it, and
//!    replaces the stored bundle, keeping its derivation root.
//! 4. Where the VTC signs credentials with its own key, those it signed before no
//!    longer verify. Except for a `did:webs`, which cannot start before the refresh,
//!    step 3 says so and changes nothing until it is given
//!    `--acknowledge-credential-break`. `vtc members reissue` is next; until it
//!    was run, `vtc status`, the log and the console say that it is missing.
//!
//! Offline: run on a **stopped** daemon, which loads the bundle at boot.
//!
//! The VTA is not asked for anything here. A refresh that stops at any point
//! leaves the old bundle or the new one, whole, and the request until the new one
//! has been read back: run the same command again.

use std::path::{Path, PathBuf};
use vti_common::terminal::{OwnText, print_own, shown};

use vta_sdk::sealed_transfer::{
    BootstrapRequest, SealedPayloadV1, armor, ed25519_seed_to_x25519_secret,
    generate_ed25519_keypair, open_bundle,
};

use crate::backup::config_copy;
use crate::config::{AppConfig, SecretVar, SecretsConfig};
use crate::error::AppError;
use crate::keys::seed_store::{
    SecretStore, create_secret_store, secret_is_in_config, variable_supplies_keys,
};
use crate::members::reissue;
use crate::setup::VtcKeyBundle;
use crate::setup::refresh::{Refresh, Take, publishes, signs_credentials, successor_bundle};
use crate::setup::retiring;
use crate::store::at_rest::AtRestStore;
use crate::store::keyspaces;
use crate::store::offline::open_offline;

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// What a key that is replaced at key assurance level 1 takes with it. The VTA has done
/// that already: whether the VTC takes the new key over makes no difference to it.
const CREDENTIAL_BREAK: &str = "\
WARNING: the VTA has replaced the key this VTC signs credentials with. Every credential \
signed before no longer verifies: the members' membership and role credentials, and the \
endorsements, invitations, badges and group and room credentials this VTC issued. Taking \
over the new key does not bring them back.";
const MESSAGES_LOST: &str = "\
Messages sent to the old key agreement key and not read before the new one is taken over \
cannot be read any more.";
const NEXT_STEPS: &str = "\
Next, before you start the VTC, run `vtc members reissue --yes`. Once the VTC runs, it \
gives every member a new membership and role credential. It does not cover endorsements, \
invitations, badges and group and room credentials: issue those again yourself.";

/// The file holding a pending request's private seed and nonce.
fn request_key_path(config: &AppConfig) -> PathBuf {
    config
        .store
        .data_dir
        .join("keys")
        .join("refresh.request-key")
}

/// `vtc keys request [--out <file>]`.
pub async fn run_request(config_path: Option<PathBuf>, out: Option<PathBuf>) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let did = config
        .vtc_did
        .clone()
        .ok_or("this VTC has no DID yet; run `vtc setup` first")?;
    let key_path = request_key_path(&config);
    if let Some(dir) = key_path.parent() {
        std::fs::create_dir_all(dir)?;
        crate::secure_file::restrict_dir_to_owner(dir)?;
    }

    let (seed, public) = generate_ed25519_keypair();
    let nonce: [u8; 16] = rand::random();
    // The seed and the nonce the bundle must be addressed to, together: a
    // bundle sealed to another request does not open with this key.
    let mut stored = seed.to_vec();
    stored.extend_from_slice(&nonce);
    std::fs::write(&key_path, &stored)?;
    crate::secure_file::restrict_file_to_owner(&key_path)?;

    let request = BootstrapRequest::new(public, nonce, Some("vtc keys refresh".into()));
    let json = serde_json::to_string_pretty(&request)?;
    match &out {
        Some(path) => std::fs::write(path, &json)?,
        None => print_own(&OwnText::json(&request)?),
    }

    let context = config.vta_context.as_deref().unwrap_or("<context>");
    eprintln!();
    eprintln!(
        "Request for the keys of {did} written{}.",
        match &out {
            Some(p) => format!(" to {}", p.display()),
            None => String::new(),
        },
        did = shown(&did)
    );
    eprintln!("Its private half stays here: {}", key_path.display());
    eprintln!();
    eprintln!("On the admin workstation, seal this VTC's current keys to it:");
    eprintln!(
        "  pnm keys bundle {context} --recipient <this request file> > bundle.armor",
        context = shown(context)
    );
    eprintln!();
    eprintln!("Then, with this VTC stopped:");
    eprintln!("  vtc keys refresh --bundle bundle.armor --digest <digest pnm printed>");
    Ok(())
}

/// What the operator chose for a refresh.
#[derive(Debug, Clone, Copy, Default)]
pub struct RefreshOptions {
    /// Take the key listed last where several are in use.
    pub take_newest: bool,
    /// Go on though credentials signed before no longer verify.
    pub credential_break: bool,
}

/// `vtc keys refresh --bundle <file> --digest <hex>`.
pub async fn run_refresh(
    config_path: Option<PathBuf>,
    bundle_path: PathBuf,
    digest: String,
    options: RefreshOptions,
) -> CliResult {
    let config = AppConfig::load(config_path)?;
    check_keys_last(&config.secrets, SecretVar::KeyBundle.value().as_deref())?;
    let did = config
        .vtc_did
        .clone()
        .ok_or("this VTC has no DID yet; run `vtc setup` first")?;
    let key_path = request_key_path(&config);
    let secrets = open_secrets(&key_path, &bundle_path, &digest)?;
    let document = own_document(&config, &did).await?;
    take_over(config, &did, &secrets, &document, options).await
}

/// What becomes of the messaging key that this VTC holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OldMessagingKey {
    InUse,
    /// Replaced, and kept beside the new one while the document lists it.
    Kept,
    /// Replaced, and nothing sealed to it can be read any more.
    Gone,
}

impl OldMessagingKey {
    fn after(current: &VtcKeyBundle, next: &VtcKeyBundle, document: &serde_json::Value) -> Self {
        let (id, public) = (&current.x25519_key_id, &current.x25519_public_multibase);
        // Two keys cannot be held under one id.
        if next.x25519_key_id != *id && publishes(document, &current.integration_did, id, public) {
            Self::Kept
        } else if next.x25519_public_multibase != *public {
            Self::Gone
        } else {
            Self::InUse
        }
    }
}

/// Replace the stored bundle by one of the keys in `secrets`, each checked against
/// `document`, this VTC's own.
async fn take_over(
    mut config: AppConfig,
    did: &str,
    secrets: &vta_sdk::did_secrets::DidSecretsBundle,
    document: &serde_json::Value,
    options: RefreshOptions,
) -> CliResult {
    let take_newest = options.take_newest;
    let key_path = request_key_path(&config);
    let secret_store = create_secret_store(&config)
        .map_err(|e| format!("failed to construct the secret store: {e}"))?;
    let stored = secret_store
        .get()
        .await
        .map_err(|e| format!("failed to read the stored key bundle: {e}"))?
        .ok_or("the secret store holds no key bundle; run `vtc setup` first")?;
    let current = VtcKeyBundle::from_secret_store_bytes(&stored)?;
    if current.integration_did != did {
        return Err(format!(
            "the stored bundle is for {}, not this VTC's {did}",
            current.integration_did
        )
        .into());
    }

    let take = if take_newest {
        Take::Newest
    } else {
        Take::Held
    };
    let next = match successor_bundle(&current, secrets, document, take)? {
        Refresh::Current => {
            let _ = std::fs::remove_file(&key_path);
            println!(
                "{did}: the stored keys are the ones its document publishes; nothing to do.",
                did = shown(did)
            );
            println!(
                "If the VTA has just begun a rotation, it hands over the new keys once it has \
                 switched to them: seal and refresh again then, before it retires the old ones."
            );
            println!(
                "If you added a key at the VTA to replace one, run `vtc keys request`, seal again, \
                 and refresh with --take-newest."
            );
            return Ok(());
        }
        Refresh::Successor(next) => next,
    };

    let old_messaging = OldMessagingKey::after(&current, &next, document);
    let keeps_old = old_messaging == OldMessagingKey::Kept;
    let breaks_credentials = signs_credentials(document)
        && next.ed25519_public_multibase != current.ed25519_public_multibase;
    if breaks_credentials && !did.starts_with("did:webs:") && !options.credential_break {
        println!("{CREDENTIAL_BREAK}");
        if old_messaging == OldMessagingKey::Gone {
            println!("{MESSAGES_LOST}");
        }
        println!();
        println!("{NEXT_STEPS}");
        return Err(
            "nothing was changed, and the request still works. To take over the new key, run \
             this again with --acknowledge-credential-break"
                .into(),
        );
    }

    // Also refuses while the daemon runs: it would go on with the old keys, and
    // may write its configuration, which can hold them, over the new ones.
    let store =
        AtRestStore::offline(open_offline(&config.store)?, &config, secret_store.as_ref()).await?;
    if keeps_old {
        // Before the bundle is replaced, so the key is never in neither place.
        retiring::keep(&store.keyspace(keyspaces::COMMUNITY)?, &current).await?;
    }
    if breaks_credentials {
        // Also before, so that a stop after the replacement leaves a trace of the next step.
        let community = store.keyspace(keyspaces::COMMUNITY)?;
        reissue::note_due(&community, &next.ed25519_public_multibase).await?;
    }
    if keeps_old || breaks_credentials {
        store.persist().await?;
    }
    drop(store);

    replace_bundle(&mut config, secret_store.as_ref(), &stored, &next).await?;
    // The request is spent: its key opened exactly this bundle.
    let _ = std::fs::remove_file(&key_path);

    println!("Took over the keys of {did}:", did = shown(did));
    println!(
        "  signing        {} (was {})",
        shown(&next.ed25519_key_id),
        shown(&current.ed25519_key_id)
    );
    println!("  key agreement  {}", shown(&next.x25519_key_id));
    if keeps_old {
        println!(
            "The old key agreement key still decrypts while the document lists it: {}",
            shown(&current.x25519_key_id)
        );
    }
    if old_messaging == OldMessagingKey::Gone {
        println!("{MESSAGES_LOST}");
    }
    println!("The at-rest storage, install-token and audit keys are unchanged.");
    if breaks_credentials {
        println!();
        println!("{CREDENTIAL_BREAK}");
        println!();
        println!("{NEXT_STEPS}");
    } else {
        println!("Start the VTC to load them.");
    }
    if take_newest {
        println!(
            "As soon as it runs, retire the old keys at the VTA: `pnm did-mgmt role-keys retire`. \
             Until the old signing key has left the document, others refuse what this VTC sends \
             over TSP. Use `role-keys revoke` instead only for a key that may have leaked: it \
             publishes that claim."
        );
    }
    Ok(())
}

/// Refuse where the new bundle could not be kept: the variable that supplies the
/// current one is not this command's to change, and overrides the file. Beside
/// another backend the variable is not read, and does not matter.
fn check_keys_last(secrets: &SecretsConfig, variable: Option<&str>) -> CliResult {
    if !variable_supplies_keys(secrets, variable) {
        return Ok(());
    }
    Err(format!(
        "this VTC takes its keys from {name}, which this command cannot change. Move the \
         variable's value to `secret` under [secrets] in the config file, unset {name}, and run \
         this again; the pending request still works.",
        name = SecretVar::KeyBundle.name()
    )
    .into())
}

/// [`store_bundle`], and read it back as the next start will. Whatever goes
/// wrong, the store holds the old bundle, `stored`, or the new one.
async fn replace_bundle(
    config: &mut AppConfig,
    secret_store: &dyn SecretStore,
    stored: &[u8],
    next: &VtcKeyBundle,
) -> CliResult {
    let path = config.config_path.clone();
    let in_config = secret_is_in_config(&config.secrets);
    if in_config {
        config_copy::keep(&path, &std::fs::read(&path)?)?;
    }
    let written = store_bundle(config, secret_store, next).await;
    // An error here does not say which keys the file holds: that is read below.
    let mut unsafe_on_disk = None;
    if in_config {
        if written.is_ok() {
            unsafe_on_disk = config_copy::config_written(&path).err();
        } else {
            config_copy::remove_if_untouched(&path);
        }
    }
    let wanted = next.to_secret_store_bytes()?;
    // An error does not say that nothing was written: a store may have taken the
    // bundle and lost the answer.
    let held = read_back(&path).await;
    match held {
        Ok(Some(held)) if held == wanted => {
            if let Some(e) = unsafe_on_disk {
                return Err(format!(
                    "{file} holds the new keys, but it could not be made safe on the disk ({e}), \
                     so a power failure could still lose them. Check the disk, then start the VTC: \
                     it uses the new keys. {advice}",
                    file = path.display(),
                    advice = config_copy::put_back_advice(&path)
                        .map(|a| format!("To go back to the old ones instead: {a}"))
                        .unwrap_or_default(),
                )
                .into());
            }
            if in_config {
                config_copy::remove(&path);
            }
            return Ok(());
        }
        Ok(Some(held)) if held == stored => {}
        // It names the command that puts the file back.
        Err(e) if in_config => {
            return Err(match unsafe_on_disk {
                Some(why) => format!("{e} (the file could not be made safe on the disk: {why})"),
                None => e.to_string(),
            }
            .into());
        }
        _ if in_config => {
            return Err(format!(
                "{file} holds neither the new keys nor the old ones. Do not start the VTC. {advice} \
                 Then run this command again; the request still works",
                file = path.display(),
                advice = config_copy::put_back_advice(&path).unwrap_or_default(),
            )
            .into());
        }
        _ => secret_store.set(stored).await.map_err(|e| {
            format!(
                "the secret store does not hold the new keys, and the old ones could not be put \
                 back ({e}). Do not start the VTC; make the store reachable and run this command \
                 again: it needs the store to hold a key bundle, so restore a backup if it holds \
                 none"
            )
        })?,
    }
    let why = match written {
        Err(e) => e.to_string(),
        Ok(()) => "the secret store did not keep them".to_string(),
    };
    Err(format!(
        "the new keys were not taken over: {why}. This VTC still has its old keys, and the \
         request still works: run this command again"
    )
    .into())
}

/// The key bundle as the next start reads it.
async fn read_back(config_path: &Path) -> Result<Option<Vec<u8>>, AppError> {
    let config = AppConfig::load(Some(config_path.to_path_buf()))?;
    create_secret_store(&config)?.get().await
}

/// Keep `bundle` where the service reads it at its next start: `secret_store`,
/// built from `config`, or the config file itself for the config-secret backend,
/// whose store takes no `set`. As setup and restore write it.
async fn store_bundle(
    config: &mut AppConfig,
    secret_store: &dyn SecretStore,
    bundle: &VtcKeyBundle,
) -> CliResult {
    let bytes = bundle.to_secret_store_bytes()?;
    if secret_is_in_config(&config.secrets) {
        config.secrets.secret = Some(hex::encode(&bytes));
        config.save()?;
    } else {
        secret_store
            .set(&bytes)
            .await
            .map_err(|e| format!("failed to store the new key bundle: {e}"))?;
    }
    Ok(())
}

/// Open the sealed bundle at `bundle_path` with the pending request's key.
fn open_secrets(
    key_path: &Path,
    bundle_path: &Path,
    digest: &str,
) -> Result<vta_sdk::did_secrets::DidSecretsBundle, Box<dyn std::error::Error>> {
    let stored = std::fs::read(key_path).map_err(|e| {
        format!(
            "no pending request at {} ({e}); run `vtc keys request` first",
            key_path.display()
        )
    })?;
    if stored.len() != 48 {
        return Err(format!("{} is not a request key", key_path.display()).into());
    }
    let seed: [u8; 32] = stored[..32].try_into().expect("length checked");
    let nonce: [u8; 16] = stored[32..].try_into().expect("length checked");

    let armored = std::fs::read_to_string(bundle_path)
        .map_err(|e| format!("read {}: {e}", bundle_path.display()))?;
    let bundles = armor::decode(&armored)?;
    let [bundle] = bundles.as_slice() else {
        return Err(format!("expected one sealed bundle, found {}", bundles.len()).into());
    };
    if bundle.bundle_id != nonce {
        return Err(
            "this bundle was sealed to a different request; run `vtc keys request` \
                    and seal to the request it writes"
                .into(),
        );
    }
    let opened = open_bundle(
        &ed25519_seed_to_x25519_secret(&seed),
        bundle,
        Some(digest.trim()),
    )?;
    match opened.payload {
        SealedPayloadV1::DidSecrets(secrets) => Ok(*secrets),
        _ => Err(
            "the bundle carries no DID secrets; seal it with `pnm keys bundle <context>`".into(),
        ),
    }
}

/// This VTC's document as it is now, through a resolver with nothing cached, or
/// from the log that this VTC serves itself.
pub(crate) async fn own_document(
    config: &AppConfig,
    did: &str,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let resolver = affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
        vta_sdk::resolver::build_verifier_did_cache_config(
            None,
            config.did_cache.ttl_secs,
            config.did_cache.capacity,
        ),
    )
    .await
    .map_err(|e| format!("failed to create a DID resolver: {e}"))?;
    crate::setup::own_document::read(config, &resolver, did)
        .await
        .map_err(|e| {
            format!(
                "{e}. Its keys can be checked only against its current document. Nothing was \
                 changed, and the request still works"
            )
            .into()
        })
}

#[cfg(test)]
mod tests {
    use super::*;
    use vta_sdk::did_secrets::DidSecretsBundle;
    use vta_sdk::sealed_transfer::{
        AssertionProof, InMemoryNonceStore, ProducerAssertion, bundle_digest, seal_payload,
    };

    const DID: &str = "did:webs:vtc.example:EAbc";

    /// A pending request's key file and a bundle sealed to it, as `request`
    /// and `pnm keys bundle` would leave them.
    async fn sealed(dir: &Path, payload: SealedPayloadV1) -> (PathBuf, PathBuf, String) {
        let (seed, public) = generate_ed25519_keypair();
        let nonce = [5u8; 16];
        let key_path = dir.join("refresh.request-key");
        let mut stored = seed.to_vec();
        stored.extend_from_slice(&nonce);
        std::fs::write(&key_path, &stored).unwrap();

        let request = BootstrapRequest::new(public, nonce, None);
        let (_p, producer_pk) = generate_ed25519_keypair();
        let bundle = seal_payload(
            &request.decode_client_x25519_pub().unwrap(),
            nonce,
            ProducerAssertion {
                producer_did: affinidi_crypto::did_key::ed25519_pub_to_did_key(&producer_pk),
                proof: AssertionProof::PinnedOnly,
            },
            &payload,
            &InMemoryNonceStore::new(),
        )
        .await
        .unwrap();
        let bundle_path = dir.join("bundle.armor");
        std::fs::write(&bundle_path, armor::encode(&bundle)).unwrap();
        (key_path, bundle_path, bundle_digest(&bundle))
    }

    fn secrets() -> SealedPayloadV1 {
        SealedPayloadV1::DidSecrets(Box::new(DidSecretsBundle {
            did: DID.into(),
            secrets: Vec::new(),
        }))
    }

    #[tokio::test]
    async fn the_sealed_secrets_open_with_the_request_key_and_digest() {
        let dir = tempfile::tempdir().unwrap();
        let (key, bundle, digest) = sealed(dir.path(), secrets()).await;
        let opened = open_secrets(&key, &bundle, &digest).unwrap();
        assert_eq!(opened.did, DID);
    }

    /// The variable stands in the way only where the service reads it.
    #[test]
    fn a_variable_refuses_a_refresh_only_where_it_supplies_the_keys() {
        use crate::config::SecretBackend;
        let named = |backend| SecretsConfig {
            backend,
            ..SecretsConfig::default()
        };
        let cloud = SecretsConfig {
            aws_secret_name: Some("vtc".into()),
            ..SecretsConfig::default()
        };
        for read in [named(None), named(Some(SecretBackend::Config))] {
            let said = check_keys_last(&read, Some("aabb"))
                .unwrap_err()
                .to_string();
            assert!(said.contains("VTC_SECRETS_SECRET"), "{said}");
            assert!(!said.contains("aabb"), "{said}");
            assert!(check_keys_last(&read, None).is_ok());
        }
        for unread in [
            named(Some(SecretBackend::Keyring)),
            named(Some(SecretBackend::EncryptedFile)),
            cloud,
        ] {
            assert!(check_keys_last(&unread, Some("aabb")).is_ok());
        }
    }

    /// The keys taken over are what the next start reads: in the backend that is
    /// named, whatever `[secrets] secret` still holds, and in the config file
    /// only where that is the backend.
    #[tokio::test]
    async fn refreshed_keys_go_to_the_backend_in_use() {
        use crate::config::SecretBackend;
        let did = "did:web:vtc.example";
        let old = crate::setup::bundle::bundle_from_raw(did, &[1; 32], &[2; 32]);
        let new = crate::setup::bundle::bundle_from_raw(did, &[3; 32], &[2; 32]);
        let left = hex::encode(old.to_secret_store_bytes().unwrap());
        let mut backends = vec![Some(SecretBackend::Plaintext)];
        if cfg!(feature = "config-secret") {
            backends.extend([Some(SecretBackend::Config), None]);
        }
        for backend in backends {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("config.toml");
            std::fs::write(
                &path,
                format!(
                    "[store]\ndata_dir = {:?}\n[secrets]\nsecret = \"{left}\"\n",
                    dir.path()
                ),
            )
            .unwrap();
            let mut config = AppConfig::load(Some(path.clone())).unwrap();
            config.secrets.backend = backend;
            config.save().unwrap();

            let store = create_secret_store(&config).unwrap();
            store_bundle(&mut config, store.as_ref(), &new)
                .await
                .unwrap();

            let reread = AppConfig::load(Some(path)).unwrap();
            let next_start = create_secret_store(&reread).unwrap().get().await.unwrap();
            assert_eq!(
                next_start.as_deref(),
                Some(new.to_secret_store_bytes().unwrap().as_slice()),
                "{backend:?}"
            );
            let untouched = backend == Some(SecretBackend::Plaintext);
            let in_file = reread.secrets.secret.as_deref() == Some(left.as_str());
            assert_eq!(in_file, untouched, "{backend:?}");
        }
    }

    #[tokio::test]
    async fn a_wrong_digest_opens_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let (key, bundle, _) = sealed(dir.path(), secrets()).await;
        assert!(open_secrets(&key, &bundle, &"00".repeat(32)).is_err());
    }

    #[tokio::test]
    async fn a_bundle_for_another_request_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (_, bundle, digest) = sealed(dir.path(), secrets()).await;
        let other = dir.path().join("other.request-key");
        let mut stored = vec![1u8; 32];
        stored.extend_from_slice(&[6u8; 16]);
        std::fs::write(&other, &stored).unwrap();
        let err = open_secrets(&other, &bundle, &digest).unwrap_err();
        assert!(err.to_string().contains("different request"), "{err}");
    }

    #[tokio::test]
    async fn without_a_request_the_error_names_the_command() {
        let dir = tempfile::tempdir().unwrap();
        let (_, bundle, digest) = sealed(dir.path(), secrets()).await;
        let err = open_secrets(&dir.path().join("missing"), &bundle, &digest).unwrap_err();
        assert!(err.to_string().contains("vtc keys request"), "{err}");
    }

    // ── Replacing the stored bundle ─────────────────────────────────────

    fn bundle(seed: u8) -> VtcKeyBundle {
        crate::setup::bundle::bundle_from_raw(DID, &[seed; 32], &[seed + 1; 32])
    }

    /// A VTC's configuration under `backend`, holding `bundle(1)`.
    async fn holding_old_keys(dir: &Path, backend: &str) -> (AppConfig, Vec<u8>) {
        let old = bundle(1).to_secret_store_bytes().unwrap();
        let path = dir.join("config.toml");
        let inline = if backend == "config" {
            format!("secret = \"{}\"\n", hex::encode(&old))
        } else {
            String::new()
        };
        std::fs::write(
            &path,
            format!(
                "vtc_did = \"{DID}\"\n[store]\ndata_dir = \"{}\"\n[secrets]\nbackend = \
                 \"{backend}\"\n{inline}",
                dir.join("data").display()
            ),
        )
        .unwrap();
        let config = AppConfig::load(Some(path)).unwrap();
        if backend != "config" {
            let store = create_secret_store(&config).unwrap();
            store.set(&old).await.unwrap();
        }
        (config, old)
    }

    type Answer<'a, T> =
        std::pin::Pin<Box<dyn std::future::Future<Output = Result<T, AppError>> + Send + 'a>>;

    /// A store that writes `first` in place of the first secret it is given,
    /// or nothing, and answers `refuses`.
    struct Faulty {
        real: Box<dyn SecretStore>,
        first: std::sync::Mutex<Option<Option<Vec<u8>>>>,
        refuses: bool,
    }

    impl SecretStore for Faulty {
        fn get(&self) -> Answer<'_, Option<Vec<u8>>> {
            self.real.get()
        }

        fn set(&self, secret: &[u8]) -> Answer<'_, ()> {
            let secret = secret.to_vec();
            Box::pin(async move {
                let first = self.first.lock().unwrap().take();
                match first {
                    Some(instead) => {
                        if let Some(bytes) = instead {
                            self.real.set(&bytes).await?;
                        }
                        if self.refuses {
                            return Err(AppError::SecretStore("no answer".into()));
                        }
                        Ok(())
                    }
                    None => self.real.set(&secret).await,
                }
            })
        }
    }

    #[tokio::test]
    async fn the_new_bundle_is_what_the_next_start_reads() {
        let backends: &[&str] = if cfg!(feature = "config-secret") {
            &["plaintext", "config"]
        } else {
            &["plaintext"]
        };
        for &backend in backends {
            let dir = tempfile::tempdir().unwrap();
            let (mut config, old) = holding_old_keys(dir.path(), backend).await;
            let path = config.config_path.clone();
            let store = create_secret_store(&config).unwrap();
            replace_bundle(&mut config, store.as_ref(), &old, &bundle(5))
                .await
                .unwrap();
            let held = read_back(&path).await.unwrap().unwrap();
            assert!(
                held == bundle(5).to_secret_store_bytes().unwrap(),
                "{backend}"
            );
            // No copy of the configuration file is left, it holds the old keys.
            let left = std::fs::read_dir(dir.path()).unwrap();
            let left: Vec<_> = left.map(|f| f.unwrap().file_name()).collect();
            assert!(
                !left.iter().any(|f| f.to_string_lossy().contains("before")),
                "{left:?}"
            );
        }
    }

    /// Whatever the store does with the new bundle, it ends up with a whole one.
    #[tokio::test]
    async fn a_store_that_fails_ends_with_the_old_bundle_or_the_new_one() {
        let new = bundle(5).to_secret_store_bytes().unwrap();
        let old = bundle(1).to_secret_store_bytes().unwrap();
        // What it writes, whether it refuses, whether the new keys are in place.
        for (written, refuses, taken) in [
            (None, false, false),
            (None, true, false),
            (Some(new[..20].to_vec()), false, false),
            (Some(new[..20].to_vec()), true, false),
            (Some(new.clone()), true, true),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (mut config, _) = holding_old_keys(dir.path(), "plaintext").await;
            let path = config.config_path.clone();
            let store = Faulty {
                real: create_secret_store(&config).unwrap(),
                first: std::sync::Mutex::new(Some(written)),
                refuses,
            };
            let done = replace_bundle(&mut config, &store, &old, &bundle(5)).await;
            assert_eq!(done.is_ok(), taken, "{done:?}");
            let held = read_back(&path).await.unwrap().unwrap();
            assert!(held == if taken { new.clone() } else { old.clone() });
        }
    }

    // ── A key whose id stays (did:webvh at level 1) ─────────────────────

    const WEBVH: &str = "did:webvh:QmX:vtc.example";

    /// A stopped VTC on `did` that holds the keys of `old`; the document that publishes
    /// those of `new`, and these as the VTA hands them over.
    async fn rotated(
        dir: &Path,
        did: &str,
    ) -> (AppConfig, VtcKeyBundle, DidSecretsBundle, serde_json::Value) {
        let bundle =
            |seed: u8| crate::setup::bundle::bundle_from_raw(did, &[seed; 32], &[seed + 1; 32]);
        let (old, new) = (bundle(1), bundle(5));
        let (mut config, _) = holding_old_keys(dir, "plaintext").await;
        config.vtc_did = Some(did.to_string());
        create_secret_store(&config)
            .unwrap()
            .set(&old.to_secret_store_bytes().unwrap())
            .await
            .unwrap();
        let method = |id: &str, key: &str| {
            serde_json::json!({
                "id": id, "type": "Multikey", "controller": did, "publicKeyMultibase": key,
            })
        };
        let document = serde_json::json!({
            "id": did,
            "verificationMethod": [
                method(&new.ed25519_key_id, &new.ed25519_public_multibase),
                method(&new.x25519_key_id, &new.x25519_public_multibase),
            ],
            "authentication": [new.ed25519_key_id],
            "assertionMethod": [new.ed25519_key_id],
            "keyAgreement": [new.x25519_key_id],
        });
        let entry = |id: &str, key_type, private: &str| vta_sdk::did_secrets::SecretEntry {
            key_id: id.to_string(),
            key_type,
            private_key_multibase: private.to_string(),
        };
        use vta_sdk::keys::KeyType;
        let secrets = DidSecretsBundle {
            did: did.to_string(),
            secrets: vec![
                entry(
                    &new.ed25519_key_id,
                    KeyType::Ed25519,
                    &new.ed25519_private_multibase,
                ),
                entry(
                    &new.x25519_key_id,
                    KeyType::X25519,
                    &new.x25519_private_multibase,
                ),
            ],
        };
        (config, new, secrets, document)
    }

    async fn held(config: &AppConfig) -> VtcKeyBundle {
        let stored = create_secret_store(config).unwrap().get().await.unwrap();
        VtcKeyBundle::from_secret_store_bytes(&stored.unwrap()).unwrap()
    }

    async fn reissue_is_due(config: &AppConfig) -> bool {
        let store = open_offline(&config.store).unwrap();
        let store = AtRestStore::offline_from_config(store, config)
            .await
            .unwrap();
        let community = store.keyspace(keyspaces::COMMUNITY).unwrap();
        let key = held(config).await.ed25519_public_multibase;
        reissue::is_due(&community, &key).await.unwrap()
    }

    #[tokio::test]
    async fn a_key_that_ends_credentials_is_taken_over_only_when_that_is_acknowledged() {
        for did in [WEBVH, "did:scid:vh:1:QmX"] {
            taken_over_only_when_acknowledged(did).await;
        }
    }

    /// It cannot start before the refresh, which worked without the option before.
    #[tokio::test]
    async fn a_did_webs_is_not_asked() {
        let dir = tempfile::tempdir().unwrap();
        let (config, new, secrets, document) = rotated(dir.path(), DID).await;
        take_over(
            config.clone(),
            DID,
            &secrets,
            &document,
            RefreshOptions::default(),
        )
        .await
        .unwrap();
        let now = held(&config).await;
        assert_eq!(now.ed25519_public_multibase, new.ed25519_public_multibase);
        assert!(reissue_is_due(&config).await);
    }

    #[test]
    fn a_replaced_messaging_key_is_gone_unless_the_document_lists_it_beside_the_new_one() {
        let key = |id: &str, seed: u8| {
            let mut bundle = crate::setup::bundle::bundle_from_raw(WEBVH, &[9; 32], &[seed; 32]);
            bundle.x25519_key_id = format!("{WEBVH}#{id}");
            bundle
        };
        let lists = |keys: &[&VtcKeyBundle]| {
            let methods = keys.iter().map(|k| {
                serde_json::json!({
                    "id": k.x25519_key_id, "type": "Multikey", "controller": WEBVH,
                    "publicKeyMultibase": k.x25519_public_multibase,
                })
            });
            serde_json::json!({
                "id": WEBVH,
                "verificationMethod": methods.collect::<Vec<_>>(),
                "keyAgreement": keys.iter().map(|k| &k.x25519_key_id).collect::<Vec<_>>(),
            })
        };
        let old = key("key-1", 1);
        let (same_id, other_id) = (key("key-1", 2), key("key-2", 2));
        for (next, document, expected) in [
            (&old, lists(&[&old]), OldMessagingKey::InUse),
            (&same_id, lists(&[&same_id]), OldMessagingKey::Gone),
            (&other_id, lists(&[&old, &other_id]), OldMessagingKey::Kept),
            (&other_id, lists(&[&other_id]), OldMessagingKey::Gone),
        ] {
            assert_eq!(OldMessagingKey::after(&old, next, &document), expected);
        }
    }

    async fn taken_over_only_when_acknowledged(did: &str) {
        let dir = tempfile::tempdir().unwrap();
        let (config, new, secrets, document) = rotated(dir.path(), did).await;
        let request = request_key_path(&config);
        std::fs::create_dir_all(request.parent().unwrap()).unwrap();
        std::fs::write(&request, [0; 48]).unwrap();
        let old = held(&config).await;

        let options = RefreshOptions::default();
        let err = take_over(config.clone(), did, &secrets, &document, options)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("--acknowledge-credential-break"),
            "{err}"
        );
        let public = |b: &VtcKeyBundle| b.ed25519_public_multibase.clone();
        assert_eq!(public(&held(&config).await), public(&old));
        assert!(request.exists(), "the request still works");
        assert!(!reissue_is_due(&config).await);

        let options = RefreshOptions {
            credential_break: true,
            ..options
        };
        take_over(config.clone(), did, &secrets, &document, options)
            .await
            .unwrap();
        assert_eq!(public(&held(&config).await), public(&new));
        assert!(!request.exists());
        // Until `vtc members reissue` is run, it is missing.
        assert!(reissue_is_due(&config).await);
    }

    /// A refresh that stops before the new key is in place leaves nothing to do.
    #[tokio::test]
    async fn a_reissue_is_due_only_once_the_new_key_is_in_place() {
        let dir = tempfile::tempdir().unwrap();
        let (config, new, ..) = rotated(dir.path(), WEBVH).await;
        {
            let store = open_offline(&config.store).unwrap();
            let store = AtRestStore::offline_from_config(store, &config)
                .await
                .unwrap();
            let community = store.keyspace(keyspaces::COMMUNITY).unwrap();
            reissue::note_due(&community, &new.ed25519_public_multibase)
                .await
                .unwrap();
            store.persist().await.unwrap();
        }
        assert!(!reissue_is_due(&config).await);

        // Nor does it hide what an earlier refresh left to do.
        let store = open_offline(&config.store).unwrap();
        let store = AtRestStore::offline_from_config(store, &config)
            .await
            .unwrap();
        let community = store.keyspace(keyspaces::COMMUNITY).unwrap();
        for key in ["taken over before", "not in place yet"] {
            reissue::note_due(&community, key).await.unwrap();
        }
        assert!(
            reissue::is_due(&community, "taken over before")
                .await
                .unwrap()
        );
    }

    /// At level 2 the VTA signs the credentials, and they stay valid.
    #[test]
    fn only_level_1_ends_credentials() {
        assert!(signs_credentials(&serde_json::json!({ "id": WEBVH })));
        let by_role = serde_json::json!({
            "id": WEBVH, "keyRoles": { "operational": [format!("{WEBVH}#key-0")] },
        });
        assert!(!signs_credentials(&by_role));
    }
}
