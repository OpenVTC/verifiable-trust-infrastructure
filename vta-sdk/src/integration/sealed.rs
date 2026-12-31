//! [`startup`](super::startup) with [`KeyRelease::Sealed`](super::KeyRelease::Sealed):
//! the holder's side of `vta/contexts/secrets/2.0` for a service that loads its
//! keys at boot.

use std::time::SystemTime;

use serde_json::Value;
use tokio::time::Instant;

use super::cache::{KeptSecrets, SecretCache, SetAside, SetAsideKey};
use super::{
    CLOSE_BOUND, DEFAULT_STARTUP_TIMEOUT, FallbackReason, LoadedRelease, SecretSource,
    StartupResult, VtaIntegrationError, VtaServiceConfig, auth, fallback_reason,
};
use crate::client::{
    ContextSecretsRelease, HeldKey, IncompleteRelease, ReleasedKey, ReleasedKeyState, VtaClient,
};
use crate::did_secrets::{DidSecretsBundle, SecretEntry};
use crate::error::VtaError;

/// A context's keys, sealed to a key made for the request.
struct SealedSecrets<'a> {
    context: &'a str,
    did: Option<&'a str>,
}

impl auth::Ask for SealedSecrets<'_> {
    type Answer = ContextSecretsRelease;

    async fn ask(&self, client: &VtaClient, _last: bool) -> Result<Self::Answer, VtaError> {
        client
            .fetch_context_secrets_sealed(self.context, self.did)
            .await
    }
}

pub(super) async fn startup(
    config: &VtaServiceConfig,
    cache: &(impl SecretCache + ?Sized),
) -> Result<(StartupResult, Option<FallbackReason>), VtaIntegrationError> {
    let context = config.context.id.as_str();
    let started = Instant::now();
    let deadline = started + config.auth.timeout.unwrap_or(DEFAULT_STARTUP_TIMEOUT);

    // Read first: what is held decides what the release means.
    let (held, readable) = match cache.load().await {
        Ok(held) => (held, true),
        Err(e) => {
            tracing::error!(
                context,
                error = %e,
                "The cached keys cannot be read. The VTA's release is used and not cached: it \
                 might lack a key that is only in the cache. Repair the cache, or empty it",
            );
            (None, false)
        }
    };

    let question = SealedSecrets {
        context,
        did: held.as_ref().map(|h| h.bundle.did.as_str()),
    };
    let (live, release) = match auth::first_to_answer(config, &question).await {
        Ok(answer) => answer,
        Err(e) if keys_withdrawn(&e) => {
            // The VTA's proof was verified before this error was made.
            if held.is_some() || !readable {
                tracing::error!(
                    context,
                    "The VTA says that no key of this service's DID may be used. The cached keys \
                     are destroyed",
                );
                destroy(cache, context).await;
            }
            return Err(VtaIntegrationError::KeysWithdrawn(context.to_string()));
        }
        Err(e) => {
            let e = VtaIntegrationError::from(e);
            let reason = fallback_reason(&e, started, config);
            return fall_back(held, e, reason, context);
        }
    };
    let client = live.close(Instant::now() + CLOSE_BOUND).await;

    if held.is_none() && release.is_empty() {
        return Err(VtaIntegrationError::EmptySecretsBundle(context.to_string()));
    }
    let until = deadline.max(Instant::now() + CLOSE_BOUND);
    let document = current_document(config, release.did(), until).await;
    let (mut result, reason) = install(
        cache,
        context,
        held,
        readable,
        &release,
        document,
        SystemTime::now(),
    )
    .await?;
    if result.source == SecretSource::Vta {
        result.client = Some(client);
    }
    Ok((result, reason))
}

/// Act on a release: what is held and what it brings, by the DID's `document`
/// (and whether that is surely the current one).
async fn install(
    cache: &(impl SecretCache + ?Sized),
    context: &str,
    mut held: Option<KeptSecrets>,
    readable: bool,
    release: &ContextSecretsRelease,
    document: Result<(Value, bool), VtaError>,
    now: SystemTime,
) -> Result<(StartupResult, Option<FallbackReason>), VtaIntegrationError> {
    let settled = match document {
        Ok((document, current)) => {
            let changed = held
                .as_mut()
                .is_some_and(|held| end_revoked(held, &document));
            let settled = settle(held.as_ref(), release, &document, current, now);
            // A revoked key goes even when the release is not installed.
            if changed
                && settled.is_err()
                && let Some(held) = &held
            {
                keep(cache, held).await;
            }
            settled
        }
        Err(e) => Err(e),
    };
    let Settled { kept, incomplete } = match settled {
        Ok(settled) => settled,
        Err(e) => return fall_back(held, e.into(), FallbackReason::NotInstalled, context),
    };

    if let Some(incomplete) = &incomplete {
        tracing::error!(
            event = "vta_release_incomplete",
            context,
            missing = %incomplete.missing.join(", "),
            "{incomplete}. The service keeps these keys; start or refresh again later. If they \
             are meant to be gone, empty the service's key cache",
        );
    }
    if readable {
        if kept.bundle.secrets.is_empty() && kept.set_aside.is_empty() {
            destroy(cache, context).await;
        } else {
            keep(cache, &kept).await;
        }
    }
    if kept.bundle.secrets.is_empty() {
        return Err(VtaIntegrationError::EmptySecretsBundle(context.to_string()));
    }
    tracing::info!(
        context,
        secrets = kept.bundle.secrets.len(),
        set_aside = kept.set_aside.len(),
        bundle_version = release.bundle_version(),
        "Loaded fresh secrets from VTA",
    );
    let (loaded, missing) = match incomplete {
        None => (
            Some(LoadedRelease {
                bundle_version: release.bundle_version(),
                bundle_digest: release.bundle_digest().to_string(),
            }),
            Vec::new(),
        ),
        Some(incomplete) => (None, incomplete.missing),
    };
    Ok((
        StartupResult {
            did: kept.bundle.did.clone(),
            bundle: kept.bundle,
            set_aside: kept.set_aside,
            missing,
            loaded,
            source: SecretSource::Vta,
            client: None,
        },
        None,
    ))
}

async fn keep(cache: &(impl SecretCache + ?Sized), kept: &KeptSecrets) {
    if let Err(e) = cache.store(kept).await {
        tracing::warn!("Failed to cache VTA secrets locally: {e}");
    }
}

/// Whether the VTA's proven answer is that the DID's keys are withdrawn.
///
/// Silence on another transport before it takes nothing from it: unlike other
/// refusals, this one is the same whatever carried the request.
fn keys_withdrawn(e: &VtaError) -> bool {
    match e {
        VtaError::ContextKeysWithdrawn(_) => true,
        VtaError::NotReached { attempts } => attempts
            .last()
            .is_some_and(|(_, e)| matches!(e, VtaError::ContextKeysWithdrawn(_))),
        _ => false,
    }
}

async fn destroy(cache: &(impl SecretCache + ?Sized), context: &str) {
    if let Err(e) = cache.clear().await {
        tracing::error!(
            context,
            error = %e,
            "The cached keys could not be destroyed; remove them by hand",
        );
    }
}

/// Go on with the keys held, or fail with `cause` when there are none.
fn fall_back(
    held: Option<KeptSecrets>,
    cause: VtaIntegrationError,
    reason: FallbackReason,
    context: &str,
) -> Result<(StartupResult, Option<FallbackReason>), VtaIntegrationError> {
    let Some(held) = held else {
        return Err(cause);
    };
    tracing::warn!(
        context,
        error = %cause,
        reason = ?reason,
        "No new keys from the VTA; starting on the cached ones",
    );
    let result = StartupResult::from_cache(held);
    if result.bundle.secrets.is_empty() {
        return Err(VtaIntegrationError::EmptySecretsBundle(context.to_string()));
    }
    Ok((result, Some(reason)))
}

/// `did`'s document, resolved past this client's cache, and whether it is
/// surely the current one: a cache server in between may answer with an older.
async fn current_document(
    config: &VtaServiceConfig,
    did: &str,
    until: Instant,
) -> Result<(Value, bool), VtaError> {
    let refuse = |why: String| {
        VtaError::Protocol(format!(
            "the keys the VTA released cannot be checked, because the document of `{did}` \
             could not be read: {why}"
        ))
    };
    let resolve = async {
        let shared;
        let resolver = match config.context.did_resolver.as_deref() {
            Some(resolver) => resolver,
            None => {
                shared = crate::resolver::shared_did_resolver_from_env()
                    .await
                    .map_err(|e| e.to_string())?;
                &shared
            }
        };
        let resolved = resolver.refresh(did).await.map_err(|e| e.to_string())?;
        let document = serde_json::to_value(&resolved.doc).map_err(|e| e.to_string())?;
        Ok::<_, String>((document, !resolver.answered_by_cache_server(did)))
    };
    tokio::time::timeout_at(until, resolve)
        .await
        .unwrap_or_else(|_| Err("timed out".to_string()))
        .map_err(refuse)
}

/// What to keep after a release, and what it lacked.
#[derive(Debug)]
struct Settled {
    kept: KeptSecrets,
    incomplete: Option<IncompleteRelease>,
}

/// Stop the use of every held key that `document` marks `revoked`, whatever a
/// release says of it. Whether there was one.
///
/// The DID's own log proves the mark, and the key is destroyed. A `did:web`
/// document proves nothing about who made it, so there the key is kept, unused.
fn end_revoked(held: &mut KeptSecrets, document: &Value) -> bool {
    let did = held.bundle.did.clone();
    if document.get("id").and_then(Value::as_str) != Some(did.as_str()) {
        return false;
    }
    let provable = !did.starts_with("did:web:");
    let revoked = |entry: &SecretEntry| {
        let revoked = as_held(entry, ReleasedKeyState::Active).revoked_in(&did, document);
        if revoked {
            tracing::error!(
                event = "vta_key_revoked",
                key_id = %entry.key_id,
                destroyed = provable,
                "The DID's document marks this key revoked. The service no longer uses it",
            );
        }
        revoked
    };
    let mut changed = false;
    let mut ended = Vec::new();
    held.bundle.secrets.retain(|entry| {
        let revoked = revoked(entry);
        if revoked && !provable {
            ended.push(SetAsideKey::new(entry.clone(), SetAside::Revoked));
        }
        changed |= revoked;
        !revoked
    });
    held.set_aside.retain_mut(|key| {
        if key.why == SetAside::Revoked || !revoked(&key.entry) {
            return true;
        }
        changed = true;
        key.why = SetAside::Revoked;
        !provable
    });
    held.set_aside.extend(ended);
    changed
}

/// Bring `held` and `release` together (2.0 producer items 6 and 7, and "An
/// incomplete bundle"). `document` is the DID's; `current` says that it is
/// surely the latest.
///
/// An error leaves everything as it was: the release is not installed.
fn settle(
    held: Option<&KeptSecrets>,
    release: &ContextSecretsRelease,
    document: &Value,
    current: bool,
    now: SystemTime,
) -> Result<Settled, VtaError> {
    release.check_against(document)?;
    let did = release.did();
    let version = held.and_then(|h| h.bundle_version);
    if let Some(version) = version
        && release.bundle_version() < version
    {
        return Err(VtaError::Protocol(format!(
            "the VTA released bundleVersion {}, older than the {version} this service has loaded. \
             If the VTA was restored from a backup, empty the service's key cache",
            release.bundle_version()
        )));
    }

    // Every key held, and why it is set aside, if it is.
    let (keys, whys): (Vec<HeldKey<'_>>, Vec<Option<SetAside>>) = held
        .into_iter()
        .flat_map(|h| {
            let in_use = h.bundle.secrets.iter().map(|_| None);
            let set_aside = h.set_aside.iter().map(|k| Some(k.why));
            h.held().zip(in_use.chain(set_aside))
        })
        .unzip();

    // A key marked revoked is never installed, whatever the VTA calls it.
    let released: Vec<ReleasedKey<'_>> = release
        .keys()
        .filter(|key| {
            entry_of(key)
                .is_none_or(|entry| !as_held(&entry, key.state()).revoked_in(did, document))
        })
        .collect();
    let active: Vec<SecretEntry> = released
        .iter()
        .filter(|k| matches!(k.state(), ReleasedKeyState::Active))
        .filter_map(entry_of)
        .collect();
    let mut secrets = active.clone();
    let mut set_aside = Vec::new();

    let (withdrawn, incomplete) = match release.withdrawn(&keys, current.then_some(document)) {
        // Only a higher version ends a key.
        Ok(_) if version == Some(release.bundle_version()) => (Vec::new(), None),
        Ok(withdrawn) => (withdrawn, None),
        Err(incomplete) => (Vec::new(), Some(incomplete)),
    };
    if incomplete.is_none() {
        for key in &released {
            let why = match key.state() {
                ReleasedKeyState::Active => continue,
                ReleasedKeyState::Staged => SetAside::Staged,
                ReleasedKeyState::Retiring { hold_until } => SetAside::Retiring { hold_until },
            };
            set_aside.extend(entry_of(key).map(|entry| SetAsideKey::new(entry, why)));
        }
    }
    for (key, why) in keys.iter().zip(whys) {
        // An incomplete release changes the state of no key, but a key it
        // carries as active is used.
        let settled_already = match &incomplete {
            // A did:web key marked revoked stays, unused, though carried.
            None => {
                release.carries(key) && !key.revoked_in(did, document)
                    || withdrawn.iter().any(|w| std::ptr::eq(*w, key))
            }
            Some(_) => released
                .iter()
                .any(|k| matches!(k.state(), ReleasedKeyState::Active) && k.is(key)),
        };
        if settled_already {
            continue;
        }
        // Another key under the same id takes its place too: the id can name
        // only one to the outside.
        let replaced = active.iter().any(|e| e.key_id == key.key_id)
            || incomplete.is_some()
                && !release.carries(key)
                && taken_over(did, key, document, &active);
        let entry = SecretEntry {
            key_id: key.key_id.to_string(),
            key_type: key.key_type.clone(),
            private_key_multibase: key.private_key_multibase.to_string(),
        };
        match why {
            None if replaced => set_aside.push(SetAsideKey::new(entry, SetAside::Superseded)),
            None => secrets.push(entry),
            Some(why) => set_aside.push(SetAsideKey::new(entry, why)),
        }
    }
    drop_ended(&mut set_aside, now);

    Ok(Settled {
        kept: KeptSecrets {
            bundle: DidSecretsBundle {
                did: did.to_string(),
                secrets,
            },
            bundle_version: match incomplete {
                None => Some(release.bundle_version()),
                Some(_) => version,
            },
            set_aside,
        },
        incomplete,
    })
}

/// Destroy the retiring keys whose hold has passed.
pub(super) fn drop_ended(set_aside: &mut Vec<SetAsideKey>, now: SystemTime) {
    set_aside.retain(|k| !matches!(k.why, SetAside::Retiring { hold_until } if hold_until <= now));
}

/// Whether `active` has, for every relationship `document` lists `key` under
/// for signing, authentication or key agreement, a key of the same type listed
/// there too. It then takes the place of `key`, which only decrypts.
///
/// The specification decides relationship by relationship. A bundle has no
/// place for that, so a key replaced under some of its relationships only
/// stays in use, after the new one.
fn taken_over(did: &str, key: &HeldKey<'_>, document: &Value, active: &[SecretEntry]) -> bool {
    let used = |r: &&str| matches!(*r, "authentication" | "assertionMethod" | "keyAgreement");
    let mut open: Vec<&str> = key
        .listed_under(did, document)
        .into_iter()
        .filter(used)
        .collect();
    if open.is_empty() {
        return false;
    }
    for entry in active.iter().filter(|e| e.key_type == *key.key_type) {
        let listed = as_held(entry, ReleasedKeyState::Active).listed_under(did, document);
        open.retain(|r| !listed.contains(r));
    }
    open.is_empty()
}

fn as_held(entry: &SecretEntry, state: ReleasedKeyState) -> HeldKey<'_> {
    HeldKey {
        key_id: &entry.key_id,
        key_type: &entry.key_type,
        private_key_multibase: &entry.private_key_multibase,
        state,
    }
}

/// `None`, with a warning, for a key type this SDK does not know.
fn entry_of(key: &ReleasedKey<'_>) -> Option<SecretEntry> {
    let Some(key_type) = key.sdk_key_type() else {
        tracing::warn!(
            key_id = %key.key_id(),
            "skipping a secret whose key type this SDK does not know"
        );
        return None;
    };
    Some(SecretEntry {
        key_id: key.key_id().to_string(),
        key_type,
        private_key_multibase: key.private_key_multibase().to_string(),
    })
}

#[cfg(test)]
mod tests;
