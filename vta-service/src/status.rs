use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use vti_common::terminal::shown;

use affinidi_tdk::common::TDKSharedState;
use affinidi_tdk::common::config::TDKConfig;
use affinidi_tdk::messaging::ATM;
use affinidi_tdk::messaging::config::ATMConfig;
use affinidi_tdk::messaging::profiles::ATMProfile;
use affinidi_tdk::messaging::protocols::trust_ping::TrustPing;
use affinidi_tdk::secrets_resolver::SecretsResolver;

use crate::acl::{self, Role};
use crate::auth::session::{self, SessionState};
use crate::cli_store::{CliStore, load_storage_key_for_cli};
use crate::config::AppConfig;
use crate::contexts;
use crate::keys::seed_store::create_seed_store;
use crate::keys::{KeyRecord, KeyStatus, KeyType};
use crate::store::Store;

const BOLD: &str = "\x1b[1m";
const DIM: &str = "\x1b[2m";
const GREEN: &str = "\x1b[32m";
const RED: &str = "\x1b[31m";
const CYAN: &str = "\x1b[36m";
const YELLOW: &str = "\x1b[33m";
const RESET: &str = "\x1b[0m";

fn section(title: &str) {
    let pad = 46usize.saturating_sub(title.len());
    eprintln!(
        "\n{DIM}──{RESET} {BOLD}{title}{RESET} {DIM}{}{RESET}",
        "─".repeat(pad),
        title = shown(title)
    );
}

pub async fn run_status(config_path: Option<PathBuf>) -> Result<(), Box<dyn std::error::Error>> {
    // 1. Check setup completion
    let config = match AppConfig::load(config_path) {
        Ok(c) => c,
        Err(e) => {
            section("VTA Status");
            eprintln!("  {CYAN}{:<13}{RESET} {RED}✗{RESET} not complete", "Setup");
            eprintln!("  {CYAN}{:<13}{RESET} {e}", "Error");
            eprintln!();
            eprintln!("Run `vta setup` to configure this instance.");
            return Ok(());
        }
    };

    section("VTA Status");
    let name = config.vta_name.as_deref().unwrap_or("(not set)");
    eprintln!(
        "  {CYAN}{:<13}{RESET} {}",
        "Name",
        if name == "(not set)" {
            format!("{DIM}{name}{RESET}")
        } else {
            shown(name)
        }
    );
    eprintln!("  {CYAN}{:<13}{RESET} {GREEN}✓{RESET} complete", "Setup");
    let mut svc_list = Vec::new();
    if config.services.rest {
        svc_list.push("REST");
    }
    if config.services.didcomm {
        svc_list.push("DIDComm");
    }
    let svc_display = if svc_list.is_empty() {
        format!("{DIM}(none){RESET}")
    } else {
        svc_list.join(", ")
    };
    eprintln!("  {CYAN}{:<13}{RESET} {svc_display}", "Services");
    eprintln!(
        "  {CYAN}{:<13}{RESET} {}",
        "Config",
        config.config_path.display()
    );

    // 2. DID resolver for resolution checks (created early, reused for contexts)
    let did_resolver = vta_sdk::resolver::shared_did_resolver_from_env().await.ok();

    // 3. VTA DID + resolution check → extract mediator DID from DIDCommMessaging
    let mut discovered_mediator: Option<String> = None;
    if let Some(ref did) = config.vta_did {
        eprintln!("  {CYAN}{:<13}{RESET} {did}", "VTA DID", did = shown(did));
        if let Some(ref resolver) = did_resolver {
            match resolver.resolve(did).await {
                Ok(resolved) => {
                    let method = did
                        .strip_prefix("did:")
                        .and_then(|s| s.split(':').next())
                        .unwrap_or("?");
                    eprintln!("                {GREEN}✓{RESET} resolves ({method})");

                    // Look for mediator DID in DIDCommMessaging service
                    for svc in &resolved.doc.service {
                        if svc.type_.iter().any(|t| t == "DIDCommMessaging")
                            && discovered_mediator.is_none()
                        {
                            // get_uris() wraps Map-sourced values in JSON quotes
                            discovered_mediator = svc
                                .service_endpoint
                                .get_uris()
                                .into_iter()
                                .map(|u| u.trim_matches('"').to_string())
                                .find(|u| u.starts_with("did:"));
                        }
                    }
                }
                Err(e) => eprintln!(
                    "                {RED}✗ resolution failed: {e}{RESET}",
                    e = shown(&e.to_string())
                ),
            }
        }
    } else {
        eprintln!("  {CYAN}{:<13}{RESET} {DIM}(not set){RESET}", "VTA DID");
    }

    // 4. URL + Store path
    let url = config.public_url.as_deref().unwrap_or("(not set)");
    eprintln!(
        "  {CYAN}{:<13}{RESET} {}",
        "URL",
        if url == "(not set)" {
            format!("{DIM}{url}{RESET}")
        } else {
            shown(url)
        }
    );
    eprintln!(
        "  {CYAN}{:<13}{RESET} {}",
        "Store",
        config.store.data_dir.display()
    );

    // 5. Mediator section (grouped: display + resolution + trust-ping)
    section("Mediator");
    let mediator_did = discovered_mediator
        .as_deref()
        .or(config.messaging.as_ref().map(|m| m.mediator_did.as_str()));

    if let Some(ref msg) = config.messaging {
        eprintln!("  {CYAN}{:<13}{RESET} {}", "URL", shown(&msg.mediator_url));
        eprintln!(
            "  {CYAN}{:<13}{RESET} {}",
            "DID",
            shown(mediator_did.unwrap_or("(unknown)"))
        );
        if let Some(ref resolver) = did_resolver
            && let Some(did) = mediator_did
        {
            match resolver.resolve(did).await {
                Ok(_) => {
                    let method = did
                        .strip_prefix("did:")
                        .and_then(|s| s.split(':').next())
                        .unwrap_or("?");
                    eprintln!("                {GREEN}✓{RESET} resolves ({method})");
                }
                Err(e) => eprintln!(
                    "                {RED}✗ resolution failed: {e}{RESET}",
                    e = shown(&e.to_string())
                ),
            }
        }
    } else {
        eprintln!("  {DIM}Not configured{RESET}");
    }

    // 6. Open store (may fail if VTA is already running)
    //
    // `status` is a diagnostic and degrades rather than exiting — it already
    // tolerates the store being locked by a running daemon. But it must not
    // silently treat "could not reach the secret store" as "encryption is off":
    // that reads every encrypted keyspace through a bare handle and reports
    // confident nonsense. Say what happened and carry on.
    let enc_key = match load_storage_key_for_cli(&config).await {
        Ok(k) => k,
        Err(e) => {
            eprintln!();
            eprintln!(
                "  {YELLOW}Note:{RESET} Could not derive the storage-encryption key ({e}). \
                 Encrypted keyspaces below will read as unavailable.",
                e = shown(&e.to_string())
            );
            None
        }
    };
    let store = match Store::open(&config.store) {
        Ok(s) => s.with_layouts(crate::keyspaces::layouts::LAYOUTS),
        Err(_) => {
            eprintln!();
            eprintln!(
                "  {YELLOW}Note:{RESET} Could not open the data store (is VTA already running?)."
            );
            eprintln!("        Stop the VTA service and re-run `vta status` for full diagnostics.");
            eprintln!();
            return Ok(());
        }
    };
    if enc_key.is_some()
        && let Err(e) = vta_support::store_format::apply(&store).await
    {
        eprintln!();
        eprintln!(
            "  {YELLOW}Note:{RESET} Could not read the store's format ({e}).",
            e = shown(&e.to_string())
        );
    }
    let cs = CliStore::from_store(store, enc_key)?;

    // 7. Trust-ping to mediator (needs key records from store)
    if let (Some(vta_did), Some(mediator)) = (&config.vta_did, mediator_did) {
        match tokio::time::timeout(
            Duration::from_secs(10),
            send_trust_ping(&config, &cs, vta_did, mediator),
        )
        .await
        {
            Ok(Ok(latency)) => {
                eprintln!("                {GREEN}✓{RESET} pong ({latency}ms)");
            }
            Ok(Err(e)) => {
                eprintln!(
                    "                {RED}✗{RESET} trust-ping failed: {e}",
                    e = shown(&e.to_string())
                );
            }
            Err(_) => {
                eprintln!("                {RED}✗{RESET} trust-ping timed out");
            }
        }
    }

    // A key change that waits for the operator.
    #[cfg(feature = "webvh")]
    {
        let plans_ks = cs.keyspace(crate::keyspaces::DIDS_PLANS)?;
        for w in crate::operations::did_webvh::offline_key_change::waiting(&plans_ks).await? {
            section("Key change not finished");
            eprintln!("  {YELLOW}!{RESET} {}", shown(&w.advice()));
        }
    }

    // 8. Gather stats from store
    let contexts_ks = cs.keyspace(crate::keyspaces::CONTEXTS)?;
    let keys_ks = cs.keyspace(crate::keyspaces::KEYS)?;
    let acl_ks = cs.keyspace(crate::keyspaces::ACL)?;
    let sessions_ks = cs.keyspace(crate::keyspaces::SESSIONS)?;

    // --- Contexts ---
    let ctx_records = contexts::list_contexts(&contexts_ks).await?;
    section(&format!("Contexts ({})", ctx_records.len()));

    for ctx in &ctx_records {
        let did_display = ctx.did.as_deref().unwrap_or("(no DID)");
        let resolution = if let Some(ref did) = ctx.did {
            if let Some(ref resolver) = did_resolver {
                match resolver.resolve(did).await {
                    Ok(_) => {
                        let method = did
                            .strip_prefix("did:")
                            .and_then(|s| s.split(':').next())
                            .unwrap_or("unknown");
                        format!("{GREEN}✓{RESET} {method}")
                    }
                    Err(e) => format!("{RED}✗{RESET} {e}"),
                }
            } else {
                format!("{DIM}skipped{RESET}")
            }
        } else {
            String::new()
        };

        if resolution.is_empty() {
            eprintln!(
                "  {CYAN}{:<16}{RESET} {DIM}{did_display}{RESET}",
                shown(&ctx.id)
            );
        } else {
            eprintln!(
                "  {CYAN}{:<16}{RESET} {did_display}   {resolution}",
                shown(&ctx.id)
            );
        }
    }

    // --- Keys ---
    let raw_keys = keys_ks.prefix_iter_raw("key:").await?;
    let mut total_keys = 0usize;
    let mut active = 0usize;
    let mut revoked = 0usize;
    let mut ed25519_count = 0usize;
    let mut x25519_count = 0usize;
    let mut p256_count = 0usize;
    let mut other_count = 0usize;

    for (_key, value) in &raw_keys {
        if let Ok(record) = serde_json::from_slice::<KeyRecord>(value) {
            total_keys += 1;
            match record.status {
                KeyStatus::Active => active += 1,
                KeyStatus::Revoked => revoked += 1,
                // `KeyStatus` is `#[non_exhaustive]`: a newer status is in
                // `total_keys` but neither column.
                _ => {}
            }
            match record.key_type {
                KeyType::Ed25519 => ed25519_count += 1,
                KeyType::X25519 => x25519_count += 1,
                KeyType::P256 => p256_count += 1,
                // Counted, not dropped. `KeyType` is `#[non_exhaustive]`, and a
                // wildcard that only fell through would leave the per-type
                // breakdown failing to add up to `total_keys` — with the
                // missing keys being exactly the new ones nobody is looking for
                // yet.
                _ => other_count += 1,
            }
        }
    }

    let other_note = if other_count > 0 {
        format!(", other: {other_count}")
    } else {
        String::new()
    };
    section(&format!("Keys ({total_keys})"));
    eprintln!(
        "  {CYAN}{:<13}{RESET} {active}  Ed25519: {ed25519_count}, X25519: {x25519_count}, P-256: {p256_count}{other_note}",
        "Active"
    );
    eprintln!("  {CYAN}{:<13}{RESET} {revoked}", "Revoked");

    // --- ACL ---
    let acl_entries = acl::list_acl_entries(&acl_ks).await?;
    let admin_count = acl_entries.iter().filter(|e| e.role == Role::Admin).count();
    let initiator_count = acl_entries
        .iter()
        .filter(|e| e.role == Role::Initiator)
        .count();
    let application_count = acl_entries
        .iter()
        .filter(|e| e.role == Role::Application)
        .count();

    section(&format!("ACL ({})", acl_entries.len()));
    eprintln!("  {CYAN}{:<13}{RESET} {admin_count}", "Admin");
    eprintln!("  {CYAN}{:<13}{RESET} {initiator_count}", "Initiator");
    eprintln!("  {CYAN}{:<13}{RESET} {application_count}", "Application");

    // --- Sessions ---
    let sessions = session::list_sessions(&sessions_ks).await?;
    let authenticated = sessions
        .iter()
        .filter(|s| s.state == SessionState::Authenticated)
        .count();
    let challenge_sent = sessions
        .iter()
        .filter(|s| s.state == SessionState::ChallengeSent)
        .count();

    section(&format!("Sessions ({})", sessions.len()));
    eprintln!("  {CYAN}{:<13}{RESET} {authenticated}", "Authenticated");
    eprintln!("  {CYAN}{:<13}{RESET} {challenge_sent}", "ChallengeSent");
    eprintln!();

    Ok(())
}

/// One of this VTA's own key records, through key custody's record door: under
/// the seed generation the record names, and held to its context's base.
async fn own_record_key(
    keys_ks: &crate::store::KeyspaceHandle,
    contexts_ks: &crate::store::KeyspaceHandle,
    engine: &crate::keys::engine::KeyEngine,
    record: &KeyRecord,
) -> Result<crate::keys::custody::RecordKey, Box<dyn std::error::Error>> {
    Ok(crate::operations::key_custody::derive_record_key_offline(
        contexts_ks,
        keys_ks,
        engine,
        record,
    )
    .await?)
}

/// Send a DIDComm trust-ping to the mediator and return latency in milliseconds.
async fn send_trust_ping(
    config: &AppConfig,
    store: &Store,
    vta_did: &str,
    mediator_did: &str,
) -> Result<u128, Box<dyn std::error::Error>> {
    let engine = crate::keys::engine::KeyEngine::new(Arc::from(create_seed_store(config)?));
    let keys_ks = store.keyspace(crate::keyspaces::KEYS)?;
    let contexts_ks = store.keyspace(crate::keyspaces::CONTEXTS)?;

    // Which keys are which, from this VTA's own document (VTI-KEY-150). A
    // did:key VTA stores only its signing record, at `#key-0`; its X25519 key
    // is converted from the Ed25519 one at runtime.
    #[cfg(feature = "webvh")]
    let webvh_ks = store.keyspace(crate::keyspaces::WEBVH).ok();
    #[cfg(not(feature = "webvh"))]
    let webvh_ks: Option<crate::store::KeyspaceHandle> = None;
    let webs_ks = store.keyspace(crate::keyspaces::WEBS).ok();
    let self_keys = crate::self_keys::self_keys(vta_did, webvh_ks.as_ref(), webs_ks.as_ref()).await;

    // The DIDComm sender's key: the authentication key (a key-role
    // identity's `operational` one; a webvh VTA's `#key-0`).
    let signing: KeyRecord = keys_ks
        .get(crate::keys::store_key(&self_keys.authentication.record_id))
        .await?
        .ok_or("VTA signing key record not found")?;

    let tdk = TDKSharedState::new(TDKConfig::builder().build()?).await?;

    if vta_did.starts_with("did:key:") {
        // did:key: X25519 is curve-converted from Ed25519, and verification method
        // IDs use multibase-encoded public key fragments, not #key-0/#key-1.
        let signing_key = own_record_key(&keys_ks, &contexts_ks, &engine, &signing).await?;
        let seed_bytes = signing_key.ed25519_signing_key_bytes()?;
        let secrets = vta_sdk::did_key::secrets_from_did_key(vta_did, &seed_bytes)?;
        tdk.secrets_resolver().insert(secrets.signing).await;
        tdk.secrets_resolver().insert(secrets.key_agreement).await;
    } else {
        // did:webvh, did:webs and other methods: independently derived keys,
        // under the ids this VTA's own document gives them.
        let ka_key = self_keys
            .key_agreement
            .clone()
            .ok_or("this VTA's DID document lists no key-agreement key")?;
        let ka: KeyRecord = keys_ks
            .get(crate::keys::store_key(&ka_key.record_id))
            .await?
            .ok_or("VTA key-agreement key record not found")?;

        let mut signing_secret = own_record_key(&keys_ks, &contexts_ks, &engine, &signing)
            .await?
            .ed25519_secret()?;
        signing_secret.id = self_keys.authentication.vm_id.clone();
        tdk.secrets_resolver().insert(signing_secret).await;

        let mut ka_secret = own_record_key(&keys_ks, &contexts_ks, &engine, &ka)
            .await?
            .x25519_secret()?;
        ka_secret.id = ka_key.vm_id;
        tdk.secrets_resolver().insert(ka_secret).await;
    }

    let atm = Arc::new(ATM::new(ATMConfig::builder().build()?, Arc::new(tdk)).await?);

    // Everything past the ATM runs inside the block so ONE path tears it down.
    // Both `?`s below used to return past `graceful_shutdown` entirely, and that
    // shutdown could not have stopped the socket anyway — it stops websockets by
    // iterating the ATM's profile map, and this profile was never registered
    // (vta-sdk #830). `vta status` exits straight after, so nothing was harmed;
    // the shape is the trap. Stringified before the teardown await: a boxed
    // error is not `Send`.
    let outcome = async {
        let profile = ATMProfile::new(
            &atm,
            None,
            vta_did.to_string(),
            Some(mediator_did.to_string()),
        )
        .await?;
        // Registered, so the teardown below can actually reach the socket.
        let profile = atm.profile_add(&profile, false).await?;

        // The mediator may only expose a wss:// endpoint (no REST/https).
        atm.profile_enable_websocket(&profile).await?;

        let start = Instant::now();
        TrustPing::default()
            .send_ping(&atm, &profile, mediator_did, true, true, true)
            .await?;
        Ok::<u128, Box<dyn std::error::Error>>(start.elapsed().as_millis())
    }
    .await
    .map_err(|e| e.to_string());

    atm.graceful_shutdown().await;
    outcome.map_err(Into::into)
}
