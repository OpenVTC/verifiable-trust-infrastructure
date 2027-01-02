//! When this VTC's own DID has ended.
//!
//! A deactivated DID is over for good: no key of it signs for anyone any more.
//! The VTC reads its DID's log at the start, every [`RECHECK_EVERY`] and when a
//! new log is installed here. Once the whole log verifies and ends in a
//! deactivation, it stops signing and messaging as the DID.
//!
//! **Only a verified end counts.** A log that cannot be reached or verified, or
//! that lacks the latest entry this VTC has seen, changes nothing
//! ([`continues`]). An end that was found is stored, so a restart does not sign
//! again while the log cannot be read. If what was stored cannot be read at a
//! start, nothing is signed until that or the log can be ([`Standing::Unclear`]).
//!
//! **Nothing is destroyed.** The keys stay in the secret store: the store's own
//! key may come from one of them.
//!
//! Covered are `did:webvh` and `did:webs` ([`covered`]). A `did:webs` ends in its
//! key event log, which its host may stop serving with the DID. Then it cannot
//! be read, and that proves nothing.

use std::sync::Arc;
use std::time::Duration;

use didwebvh_rs::DIDWebVHState;
use serde::{Deserialize, Serialize};
use tokio::sync::watch;
use tracing::{error, info, warn};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;

use crate::config::AppConfig;
use crate::server::AppState;
use crate::transport_capability::{Finding, FindingCode, Severity};

/// The rows of this module in the `community` keyspace.
pub(crate) const PREFIX: &str = "own_did:";
const ENDED: &str = "own_did:ended";
/// The latest version seen, twice: if one entry is damaged, the log is still
/// compared with the other before it takes its place.
const LATEST: &str = "own_did:latest_version";
const LATEST_COPY: &str = "own_did:latest_version_copy";

/// How often a running VTC reads the log.
const RECHECK_EVERY: Duration = Duration::from_secs(300);
/// The same while it does not know whether its DID has ended, and so signs nothing.
const RECHECK_UNCLEAR: Duration = Duration::from_secs(30);
/// How long one reading may take.
const READ_TIMEOUT: Duration = Duration::from_secs(15);

/// That this VTC's DID has ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Ended {
    did: String,
    /// The version of the DID's log that deactivates it.
    version_id: String,
}

impl std::fmt::Display for Ended {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} has ended: its verified log deactivates it (version {}). This VTC signs and \
             sends nothing as it any more: it issues and renews no credential, and `cnm` cannot \
             reach it, also not for a backup. Signing in to the console with a passkey and \
             reading there still work. To keep the data, stop the VTC and copy its data folder \
             and its keys",
            self.did, self.version_id
        )
    }
}

impl Ended {
    /// The same for the console and `vtc status`.
    pub(crate) fn finding(&self) -> Finding {
        Finding {
            code: FindingCode::IdentityEnded,
            severity: Severity::Error,
            protocol: None,
            summary: "this community's DID has ended, so this VTC no longer signs".into(),
            message: self.to_string(),
        }
    }
}

/// What is known of this VTC's DID.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) enum Standing {
    /// Nothing says that it has ended.
    #[default]
    Live,
    /// At the start, neither what this VTC has stored about an end nor the log
    /// could be read. It says why.
    Unclear(String),
    Ended(Ended),
}

impl Standing {
    /// Why nothing is signed, if so.
    pub(crate) fn refusal(&self) -> Option<String> {
        match self {
            Self::Live => None,
            Self::Unclear(why) => Some(format!(
                "{why}. This VTC signs nothing until it can read one of them, and tries again \
                 every {} seconds. Make sure that it can reach its DID's log. If its store is \
                 damaged, restore a backup into an empty data folder",
                RECHECK_UNCLEAR.as_secs()
            )),
            Self::Ended(ended) => Some(ended.to_string()),
        }
    }

    /// The same for the console.
    pub(crate) fn finding(&self) -> Option<Finding> {
        match self {
            Self::Live => None,
            Self::Unclear(_) => Some(Finding {
                code: FindingCode::IdentityUnclear,
                severity: Severity::Error,
                protocol: None,
                summary: "this VTC cannot tell whether its DID has ended, so it does not sign"
                    .into(),
                message: self.refusal()?,
            }),
            Self::Ended(ended) => Some(ended.finding()),
        }
    }
}

/// The [`Standing`] of the DID, shared by every copy of the signer.
#[derive(Debug, Clone)]
pub(crate) struct EndedSwitch(Arc<watch::Sender<Standing>>);

impl Default for EndedSwitch {
    fn default() -> Self {
        Self(Arc::new(watch::channel(Standing::Live).0))
    }
}

impl EndedSwitch {
    pub(crate) fn standing(&self) -> Standing {
        self.0.borrow().clone()
    }

    pub(crate) fn has_ended(&self) -> bool {
        matches!(*self.0.borrow(), Standing::Ended(_))
    }

    fn is_unclear(&self) -> bool {
        matches!(*self.0.borrow(), Standing::Unclear(_))
    }

    /// Whether this call changed it. An end is final.
    pub(crate) fn set(&self, standing: Standing) -> bool {
        self.0.send_if_modified(|now| {
            let changes = !matches!(now, Standing::Ended(_)) && *now != standing;
            if changes {
                *now = standing;
            }
            changes
        })
    }

    /// Returns once the DID has ended.
    pub(crate) async fn wait(&self) {
        // The sender is `self`'s, so the channel is open while this waits.
        let ended = |now: &Standing| matches!(now, Standing::Ended(_));
        let _ = self.0.subscribe().wait_for(ended).await;
    }

    /// Returns once it is known whether the DID has ended.
    pub(crate) async fn known(&self) {
        let known = |now: &Standing| !matches!(now, Standing::Unclear(_));
        let _ = self.0.subscribe().wait_for(known).await;
    }

    /// When a running VTC checks next.
    pub(crate) fn check_again_in(&self) -> Duration {
        if self.is_unclear() {
            RECHECK_UNCLEAR
        } else {
            RECHECK_EVERY
        }
    }
}

/// Whether the end of `did` can be read from its log here.
pub(crate) fn covered(did: &str) -> bool {
    did.starts_with("did:webvh:") || did.starts_with("did:webs:")
}

/// One verified reading of the DID's log.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Reading {
    /// Every version in the log, oldest first. A `did:webs` gives the sequence
    /// number of its last key event alone.
    versions: Vec<String>,
    ended: bool,
}

impl Reading {
    fn latest(&self) -> &str {
        self.versions.last().map_or("", String::as_str)
    }
}

/// Whether `reading` contains `seen`, the latest version this VTC has verified.
fn continues(did: &str, reading: &Reading, seen: &str) -> Result<(), String> {
    let ok = if did.starts_with("did:webs:") {
        match (reading.latest().parse::<u64>(), seen.parse::<u64>()) {
            (Ok(now), Ok(seen)) => now >= seen,
            _ => false,
        }
    } else {
        reading.versions.iter().any(|v| v == seen)
    };
    ok.then_some(()).ok_or_else(|| {
        format!(
            "the log of {did} that was read ends at version {} and does not contain version \
             {seen}, which this VTC has seen: it is an older or another copy",
            reading.latest()
        )
    })
}

fn webvh_reading(state: &DIDWebVHState) -> Reading {
    Reading {
        versions: state
            .log_entries()
            .iter()
            .map(|e| e.get_version_id().to_string())
            .collect(),
        ended: state.deactivated(),
    }
}

/// The log `text` of the did:webvh `did`, verified whole. Without witness proofs,
/// so a log that needs them is refused.
async fn read_text(did: &str, text: &str) -> Result<Reading, String> {
    let mut state = DIDWebVHState::default();
    state
        .resolve_log(did, text, None)
        .await
        .map_err(|e| e.to_string())?;
    Ok(webvh_reading(&state))
}

/// The log from where the DID says it is published, verified whole, its
/// witnesses included. Not from a cache.
async fn read_published(did: &str) -> Result<Reading, String> {
    use affinidi_did_resolver_cache_sdk::network_resolvers::HostPolicy;
    let private = matches!(
        vta_sdk::resolver::webvh_host_policy(),
        HostPolicy::AllowPrivate
    );
    if did.starts_with("did:webs:") {
        let policy = if private {
            affinidi_did_webs::HostPolicy::AllowPrivate
        } else {
            affinidi_did_webs::HostPolicy::PublicOnly
        };
        let resolution = affinidi_did_webs::WebsResolver::with_policy(policy)
            .resolve_with_metadata(did)
            .await
            .map_err(|e| e.to_string())?;
        return Ok(Reading {
            versions: vec![resolution.metadata.version_id.to_string()],
            ended: resolution.metadata.deactivated,
        });
    }
    let policy = if private {
        didwebvh_rs::resolve::HostPolicy::AllowPrivate
    } else {
        didwebvh_rs::resolve::HostPolicy::PublicOnly
    };
    let options = didwebvh_rs::resolve::ResolveOptions::default().with_host_policy(policy);
    let mut state = DIDWebVHState::default();
    state
        .resolve(did, options)
        .await
        .map_err(|e| e.to_string())?;
    Ok(webvh_reading(&state))
}

/// Every verified reading of the log that contains `seen`: the published one, and
/// the one this VTC serves itself. An error only where there is none.
async fn readings(
    config: &AppConfig,
    did: &str,
    seen: Option<&str>,
) -> Result<Vec<Reading>, String> {
    let published = match tokio::time::timeout(READ_TIMEOUT, read_published(did)).await {
        Ok(read) => read,
        Err(_) => Err("reading it took too long".into()),
    };
    let here = match crate::setup::own_document::served_log(config, did).await {
        Some(Ok(text)) => Some(read_text(did, &text).await),
        Some(Err(e)) => Some(Err(e)),
        None => None,
    };
    let mut good = Vec::new();
    let mut why = Vec::new();
    for read in std::iter::once(published).chain(here) {
        let checked = read.and_then(|r| match seen {
            Some(seen) => continues(did, &r, seen).map(|()| r),
            None => Ok(r),
        });
        match checked {
            Ok(r) => good.push(r),
            Err(e) => why.push(e),
        }
    }
    if good.is_empty() {
        return Err(why.join(", and "));
    }
    Ok(good)
}

/// A log of `did` that deactivates it, not yet compared with the latest version
/// this VTC has seen: for `vtc status`, which reads the log before the store.
pub(crate) struct Claimed {
    did: String,
    readings: Vec<Reading>,
}

/// `None` also where the log cannot be read.
pub(crate) async fn claimed(config: &AppConfig, did: &str) -> Option<Claimed> {
    if !covered(did) {
        return None;
    }
    let mut readings = readings(config, did, None).await.ok()?;
    readings.retain(|r| r.ended);
    (!readings.is_empty()).then(|| Claimed {
        did: did.to_string(),
        readings,
    })
}

impl Claimed {
    /// The end, if the log goes on from the latest version this VTC has seen.
    pub(crate) async fn confirm(&self, community: &KeyspaceHandle) -> Result<Ended, String> {
        let seen = latest_seen(community, &self.did).await?.version;
        let mut why = String::new();
        for reading in &self.readings {
            match seen
                .as_deref()
                .map_or(Ok(()), |seen| continues(&self.did, reading, seen))
            {
                Ok(()) => return Ok(end_of(&self.did, reading)),
                Err(e) => why = e,
            }
        }
        Err(why)
    }

    /// Said where it is not confirmed.
    pub(crate) fn unconfirmed(&self, why: &str) -> String {
        format!(
            "a verified log of {} deactivates it, but this could not be confirmed as the end of \
             this VTC's DID: {why}",
            self.did
        )
    }
}

fn end_in(did: &str, readings: &[Reading]) -> Option<Ended> {
    readings.iter().find(|r| r.ended).map(|r| end_of(did, r))
}

fn end_of(did: &str, reading: &Reading) -> Ended {
    Ended {
        did: did.to_string(),
        version_id: reading.latest().to_string(),
    }
}

/// The stored end of `did`, if one was found.
pub(crate) async fn stored(
    community: &KeyspaceHandle,
    did: &str,
) -> Result<Option<Ended>, AppError> {
    let row: Option<Ended> = community.get(ENDED).await?;
    Ok(row.filter(|e| e.did == did))
}

/// The latest version of a DID's log that this VTC has verified.
#[derive(Serialize, Deserialize)]
struct Latest {
    did: String,
    version_id: String,
}

/// What the store says of the latest version seen.
#[derive(Default)]
struct Seen {
    version: Option<String>,
    /// Why one of the two entries cannot be read.
    damaged: Option<String>,
}

/// # Errors
/// Neither entry can be read: then no log can be compared, and none is taken
/// for the reference.
async fn latest_seen(community: &KeyspaceHandle, did: &str) -> Result<Seen, String> {
    let read = async |entry: &str| -> Result<Option<String>, String> {
        let latest: Option<Latest> = community.get(entry).await.map_err(|e| e.to_string())?;
        Ok(latest.filter(|l| l.did == did).map(|l| l.version_id))
    };
    let (version, damaged) = match (read(LATEST).await, read(LATEST_COPY).await) {
        (Ok(version), Ok(copy)) => (version.or(copy), None),
        // The other entry may only be missing, and then nothing is known.
        (Ok(Some(version)), Err(e)) | (Err(e), Ok(Some(version))) => (Some(version), Some(e)),
        (Err(e), _) | (_, Err(e)) => {
            return Err(format!(
                "the latest version seen of {did}'s log cannot be read from this VTC's store \
                 ({e}), so it cannot notice the end of its DID. Restore a backup into an empty \
                 data folder"
            ));
        }
    };
    Ok(Seen { version, damaged })
}

/// Why it is not known whether the DID has ended.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Unknown {
    /// The log could not be read, or not be compared with the latest version seen.
    /// Nothing stored says that it has ended.
    Log(String),
    /// Nor could what is stored, which may be an end.
    Stored(String),
}

impl std::fmt::Display for Unknown {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (Self::Log(why) | Self::Stored(why)) = self;
        f.write_str(why)
    }
}

/// Whether `did` has ended: as stored, or as its log says now.
///
/// # Errors
/// Why that is not known.
pub(crate) async fn check(
    config: &AppConfig,
    community: &KeyspaceHandle,
    did: &str,
) -> Result<Option<Ended>, Unknown> {
    if !covered(did) {
        return Ok(None);
    }
    let unread = match stored(community, did).await {
        Ok(Some(ended)) => return Ok(Some(ended)),
        Ok(None) => None,
        Err(e) => Some(e),
    };
    let from_log = async {
        let seen = latest_seen(community, did).await?;
        let readings = readings(config, did, seen.version.as_deref()).await?;
        Ok(record(community, did, &seen, &readings).await)
    };
    match (from_log.await, unread) {
        (Ok(None), Some(_)) => {
            // The log goes on from the latest version seen, which after an end is
            // the one that deactivates: so what cannot be read is no end.
            if let Err(e) = community.remove(ENDED).await {
                warn!(error = %e, "an unreadable entry on the end of this VTC's DID stays");
            }
            Ok(None)
        }
        (Ok(ended), _) => Ok(ended),
        (Err(log), None) => Err(Unknown::Log(log)),
        (Err(log), Some(e)) => Err(Unknown::Stored(format!(
            "whether {did} has ended cannot be read from this VTC's store ({e}), nor from the \
             DID's log ({log})"
        ))),
    }
}

/// Store what `readings` say: the latest version, and then an end. An end counts
/// also where it cannot be stored: the next check finds it again.
async fn record(
    community: &KeyspaceHandle,
    did: &str,
    seen: &Seen,
    readings: &[Reading],
) -> Option<Ended> {
    let ended = end_in(did, readings);
    // Without an end, the log with the most entries. The others contain `seen` too,
    // so going on from the longest cannot step back.
    let version_id = match &ended {
        Some(ended) => ended.version_id.clone(),
        None => readings
            .iter()
            .max_by_key(|r| (r.versions.len(), r.latest().parse::<u64>().unwrap_or(0)))?
            .latest()
            .to_string(),
    };
    if let Some(e) = &seen.damaged {
        error!(
            error = %e,
            "one of the two entries with the latest version seen of this VTC's DID log cannot be \
             read. It is written anew from the verified log, which goes on from the other: \
             version {version_id}"
        );
    }
    if seen.damaged.is_some() || seen.version.as_deref() != Some(version_id.as_str()) {
        let latest = Latest {
            did: did.to_string(),
            version_id,
        };
        for entry in [LATEST_COPY, LATEST] {
            if let Err(e) = community.insert(entry, &latest).await {
                warn!(error = %e, "the latest version of this VTC's DID log could not be stored");
            }
        }
    }
    if let Some(ended) = &ended
        && let Err(e) = community.insert(ENDED, ended).await
    {
        error!(error = %e, "that this VTC's DID has ended could not be stored; trying again");
    }
    ended
}

/// [`check`] for a VTC that starts, with its outcome in the log.
pub(crate) async fn at_start(
    config: &AppConfig,
    community: &KeyspaceHandle,
    did: &str,
) -> Standing {
    if !covered(did) {
        info!(did, "{}", not_covered(did));
    }
    let standing = match check(config, community, did).await {
        Ok(Some(ended)) => Standing::Ended(ended),
        Ok(None) => Standing::Live,
        Err(Unknown::Log(e)) => {
            warn!(error = %e, "could not check whether this VTC's DID has ended");
            Standing::Live
        }
        Err(Unknown::Stored(e)) => Standing::Unclear(e),
    };
    if let Some(why) = standing.refusal() {
        error!("{why}");
    }
    standing
}

/// Said where the end of `did` cannot be noticed.
pub(crate) fn not_covered(did: &str) -> String {
    let method = did.split(':').nth(1).unwrap_or("unknown");
    format!("whether the DID has ended is not checked for did:{method}")
}

/// [`check`] for a running VTC. On an end it stops signing at once; what waits on
/// [`crate::credentials::LocalSigner::ended_switch`] stops with it.
pub(crate) async fn recheck(state: &AppState) {
    let Some(signer) = state.credential_signer.as_ref() else {
        return;
    };
    let config = state.config.read().await.clone();
    let switch = signer.ended_switch();
    match check(&config, &state.community_ks, signer.issuer_did()).await {
        Ok(Some(ended)) => {
            if switch.set(Standing::Ended(ended.clone())) {
                error!("{ended}");
            }
        }
        Ok(None) => {
            if switch.set(Standing::Live) {
                info!("this VTC's DID has not ended, as its log says: it signs from now on");
            }
        }
        // While it runs it knows what was stored, so only an unclear start stays so.
        Err(e) => warn!(error = %e, "could not check whether this VTC's DID has ended"),
    }
}

#[cfg(test)]
#[path = "did_ended_tests.rs"]
mod tests;
