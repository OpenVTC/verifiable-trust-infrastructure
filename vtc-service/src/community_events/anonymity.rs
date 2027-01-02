//! The community's half of anonymous and persona registration (VTI-EVT-210 – 218, 230 – 232):
//! its class key, the period, the classes a member holds and an audience's live classes, the
//! holder count, and the records the tasks keep.
//!
//! The cryptography is [`vti_vetting_pcs::events`] — new, unaudited protocol code over the
//! audited PCS primitives — so all of this is experimental and runs only behind
//! `[events] anonymous` (off by default).
//!
//! # Records (`events` keyspace)
//!
//! | Key | Value | Why |
//! |---|---|---|
//! | `pcs-id:<entryId>` | the member's PCS identifier | one identifier per member for life, so one member is one tag (VTI-EVT-213) |
//! | `pcs-class:<label>:<entryId>` | when it was issued | one credential per class and period (VTI-EVT-212), and the holder count (VTI-EVT-217) |
//! | `pcs-att:<sha256>` | when it was carried | an attestation is refused the second time (VTI-EVT-214) |
//! | `pcs-tag:<eventId>:<tag>[@<occurrence>]` | the persona DID | one persona registration per member per event (VTI-EVT-230) |
//!
//! An anonymous registration is a [`super::Registration`] whose key is `tag:<tag>` and which
//! names nobody: no DID, no directory entry (VTI-EVT-210). The enrolment records name the
//! member — the community knows who its members are — but nothing links them to a tag: the
//! credential they lead to is blind.

use crate::clock;
use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, LazyLock, Mutex};
use std::time::SystemTime;

use hkdf::Hkdf;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use vti_common::error::AppError;
use vti_common::store::KeyspaceHandle;
use vti_vetting_pcs::events::{ClassIssuer, group_class, member_class};

use super::EventRecord;
use crate::server::AppState;

pub use vti_vetting_pcs::events::{
    AttestationError, Binding, ClassLabel, EventAttestation, SUITE, VerifiedEventAttestation,
};

/// HKDF info for the class key's secret, from the credential signer's derivation root —
/// unrelated to hidden vetting's and voting's (VTI-EVT-212).
const KEY_INFO: &[u8] = b"vtc-events-pcs-secret/v1";

/// The key prefix an anonymous registration is kept under: its tag, never a member.
pub const ANON_PREFIX: &str = "tag:";

/// Whether `entry` is an anonymous registration's key.
#[must_use]
pub fn is_anonymous_key(entry: &str) -> bool {
    entry.starts_with(ANON_PREFIX)
}

/// The key of an anonymous registration with `tag`.
#[must_use]
pub fn anonymous_key(tag: &str) -> String {
    format!("{ANON_PREFIX}{tag}")
}

static ISSUERS: LazyLock<Mutex<HashMap<[u8; 32], Arc<ClassIssuer>>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// This community's class key, derived from the credential signer's derivation root (so it
/// survives a rotation of the attestation key), cached per community and root.
///
/// # Errors
/// [`AppError::Internal`] when the VTC holds no signing key yet, or the derivation fails.
pub async fn issuer(state: &AppState) -> Result<Arc<ClassIssuer>, AppError> {
    let community = state
        .config
        .read()
        .await
        .vtc_did
        .clone()
        .unwrap_or_default();
    let signer = state.credential_signer.as_ref().ok_or_else(|| {
        AppError::Internal(
            "credential signer not initialised — cannot derive the events class key (run setup \
             first)"
                .into(),
        )
    })?;
    let master = signer.derivation_root().ok_or_else(|| {
        AppError::Internal("the credential signer holds no derivation root".into())
    })?;
    let mut secret = zeroize::Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(None, master.as_bytes())
        .expand(KEY_INFO, secret.as_mut())
        .map_err(|e| AppError::Internal(format!("derive the events class secret: {e}")))?;
    let mut h = Sha256::new();
    h.update(community.as_bytes());
    h.update([0]);
    h.update(secret.as_ref());
    let cache_key: [u8; 32] = h.finalize().into();
    if let Some(i) = ISSUERS.lock().expect("issuer cache").get(&cache_key) {
        return Ok(i.clone());
    }
    let issuer = Arc::new(
        ClassIssuer::derive(&community, &secret)
            .map_err(|e| AppError::Internal(format!("events class key: {e}")))?,
    );
    ISSUERS
        .lock()
        .expect("issuer cache")
        .insert(cache_key, issuer.clone());
    Ok(issuer)
}

/// The current period (a calendar month, UTC) and when it ends (VTI-EVT-212, 218).
#[must_use]
pub fn period(now: SystemTime) -> (String, SystemTime) {
    let day = crate::clock::utc_day(now);
    let (year, month) = (i32::from(day.year()), day.month().unsigned_abs());
    let label = format!("{year:04}-{month:02}");
    let (y, m) = if month == 12 {
        (year + 1, 1)
    } else {
        (year, u32::from(month) + 1)
    };
    let ends = crate::clock::utc(y, m, 1, 0, 0, 0).unwrap_or(now);
    (label, ends)
}

/// Whether `audience` can be proven anonymously (VTI-EVT-211): the community's members or
/// named groups, and nothing a member cannot prove with a class credential.
#[must_use]
pub fn audience_provable(audience: &Value) -> bool {
    let names = |k: &str| {
        audience
            .get(k)
            .and_then(Value::as_array)
            .is_some_and(|v| !v.is_empty())
    };
    matches!(
        audience.get("scope").and_then(Value::as_str),
        Some("members" | "groups")
    ) && !names("roles")
        && audience.get("rule").is_none()
        && !names("partners")
}

/// The live classes of `audience` in `period` (VTI-EVT-213): the membership's, or each named
/// group's.
#[must_use]
pub fn live_classes(audience: &Value, period: &str) -> Vec<String> {
    match audience.get("scope").and_then(Value::as_str) {
        Some("members") => vec![member_class(period)],
        Some("groups") => audience
            .get("groups")
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .filter(|g| ClassLabel::parse(&group_class(g, period)).is_some())
                    .map(|g| group_class(g, period))
                    .collect()
            })
            .unwrap_or_default(),
        _ => Vec::new(),
    }
}

fn class_key(label: &str, entry: &str) -> String {
    format!("pcs-class:{label}:{entry}")
}

/// How many members hold a credential for a live class of `audience` in the current period
/// (VTI-EVT-217): distinct members, so one in two named groups counts once.
///
/// # Errors
/// A store failure.
pub async fn holders(state: &AppState, audience: &Value) -> Result<u64, AppError> {
    let (p, _) = period(SystemTime::now());
    let mut entries = BTreeSet::new();
    for label in live_classes(audience, &p) {
        let prefix = format!("pcs-class:{label}:");
        for (k, _) in state
            .events_ks
            .prefix_iter_raw(prefix.clone().into_bytes())
            .await?
        {
            if let Ok(k) = String::from_utf8(k) {
                entries.insert(k[prefix.len()..].to_string());
            }
        }
    }
    Ok(entries.len() as u64)
}

/// How many classes one `classes/show` answer, and one `classes/enrol` request, may name: the
/// specification's limit.
pub const CLASSES_PER_ANSWER: usize = 33;

/// The classes `entry` may hold in `period`: the membership's, where they are an active
/// member, then each group's they belong to now, by group identifier (VTI-EVT-212). All of
/// them: an answer names at most [`CLASSES_PER_ANSWER`].
///
/// # Errors
/// A store failure.
pub async fn classes_of(
    state: &AppState,
    entry: &str,
    active_member: bool,
    period: &str,
) -> Result<Vec<String>, AppError> {
    if !active_member {
        return Ok(Vec::new());
    }
    let mut out = vec![member_class(period)];
    let mut groups: Vec<String> = crate::groups::groups_of(state.directory.ks(), entry)
        .await?
        .into_iter()
        .filter(|m| m.state == "active")
        .map(|m| m.group_id)
        .collect();
    groups.sort();
    groups.dedup();
    out.extend(
        groups
            .iter()
            .map(|g| group_class(g, period))
            .filter(|l| ClassLabel::parse(l).is_some()),
    );
    Ok(out)
}

/// The PCS identifier `entry` is bound to, if any.
///
/// # Errors
/// A store failure.
pub async fn bound_identity(ks: &KeyspaceHandle, entry: &str) -> Result<Option<String>, AppError> {
    ks.get(format!("pcs-id:{entry}")).await
}

/// Bind `entry` to `identity` for life; `false` if it is bound to another.
///
/// # Errors
/// A store failure.
pub async fn bind_identity(
    ks: &KeyspaceHandle,
    entry: &str,
    identity: &str,
) -> Result<bool, AppError> {
    let key = format!("pcs-id:{entry}");
    if ks.insert_if_absent(key.clone(), &identity).await? {
        return Ok(true);
    }
    Ok(ks.get::<String>(key).await?.as_deref() == Some(identity))
}

/// Whether `entry` already holds a credential for `label`.
///
/// # Errors
/// A store failure.
pub async fn issued(ks: &KeyspaceHandle, label: &str, entry: &str) -> Result<bool, AppError> {
    Ok(ks.get::<String>(class_key(label, entry)).await?.is_some())
}

/// Record that `entry` was issued a credential for `label`; `false` if it already was.
///
/// # Errors
/// A store failure.
pub async fn record_issued(
    ks: &KeyspaceHandle,
    label: &str,
    entry: &str,
    at: SystemTime,
) -> Result<bool, AppError> {
    ks.insert_if_absent(class_key(label, entry), &clock::rfc3339_offset(at))
        .await
}

/// Record that an attestation was carried (VTI-EVT-214); `false` if it was carried before.
///
/// # Errors
/// A store failure.
pub async fn record_carried(
    ks: &KeyspaceHandle,
    att: &VerifiedEventAttestation,
    at: SystemTime,
) -> Result<bool, AppError> {
    ks.insert_if_absent(
        format!("pcs-att:{}", att.digest()),
        &clock::rfc3339_offset(at),
    )
    .await
}

fn tag_key(event_id: &str, tag: &str, occurrence: Option<&str>) -> String {
    match occurrence {
        Some(o) => format!("pcs-tag:{event_id}:{tag}@{o}"),
        None => format!("pcs-tag:{event_id}:{tag}"),
    }
}

/// The persona registered at `event_id` under `tag`, if any (VTI-EVT-230).
///
/// # Errors
/// A store failure.
pub async fn persona_of_tag(
    ks: &KeyspaceHandle,
    event_id: &str,
    tag: &str,
    occurrence: Option<&str>,
) -> Result<Option<String>, AppError> {
    ks.get(tag_key(event_id, tag, occurrence)).await
}

/// Record that `persona` registered at `event_id` under `tag`.
///
/// # Errors
/// A store failure.
pub async fn put_persona_tag(
    ks: &KeyspaceHandle,
    event_id: &str,
    tag: &str,
    occurrence: Option<&str>,
    persona: &str,
) -> Result<(), AppError> {
    ks.insert(tag_key(event_id, tag, occurrence), &persona)
        .await
}

/// The event's identity in the PCS (VTI-EVT-213): the one recorded at publish, else derived.
///
/// # Errors
/// As [`issuer`].
pub async fn event_identity(state: &AppState, ev: &EventRecord) -> Result<String, AppError> {
    if let Some(id) = ev
        .anonymity
        .as_ref()
        .and_then(|a| a.get("pcsIdentity"))
        .and_then(Value::as_str)
    {
        return Ok(id.to_string());
    }
    issuer(state)
        .await?
        .event_identity(&ev.event_id)
        .map_err(|e| AppError::Internal(format!("event identity: {e}")))
}

/// Whether a member may register for `ev` under a persona or anonymously at all: the
/// community runs anonymous registration, and the audience is provable (VTI-EVT-211, 232).
pub async fn provable_here(state: &AppState, ev: &EventRecord) -> bool {
    state.config.read().await.events.anonymous && audience_provable(&ev.audience)
}

/// What an event shows of its anonymous registration (`EventAnonymity`, VTI-EVT-213, 217,
/// 218): for an `anonymous` event, and for an event a member may register for under a persona
/// (VTI-EVT-230) — published, not `identified`, its audience provable. `None` otherwise.
///
/// # Errors
/// As [`issuer`], or a store failure.
pub async fn wire(state: &AppState, ev: &EventRecord) -> Result<Option<Value>, AppError> {
    let anonymous = ev.roster == super::Roster::Anonymous;
    if ev.status != super::Lifecycle::Published
        || !provable_here(state, ev).await
        || (!anonymous && ev.identified)
    {
        return Ok(None);
    }
    let (p, ends) = period(SystemTime::now());
    let classes = live_classes(&ev.audience, &p);
    if classes.is_empty() {
        return Ok(None);
    }
    Ok(Some(json!({
        "suite": SUITE,
        "pcsIdentity": event_identity(state, ev).await?,
        "classes": classes,
        "period": p,
        "periodEndsAt": clock::secs(ends),
        "holderCount": holders(state, &ev.audience).await?,
    })))
}

/// The deployment label `classes/show` answers.
#[must_use]
pub fn deployment(community: &str) -> String {
    String::from_utf8_lossy(&vti_vetting_pcs::events::deployment_label(community)).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn vti_evt_218_the_period_is_a_month_and_states_its_end() {
        let t = crate::clock::utc(2026, 12, 15, 10, 0, 0).unwrap();
        let (p, ends) = period(t);
        assert_eq!(p, "2026-12");
        assert_eq!(ends, crate::clock::utc(2027, 1, 1, 0, 0, 0).unwrap());
    }

    #[test]
    fn vti_evt_211_only_members_and_groups_are_provable() {
        assert!(audience_provable(&json!({"scope": "members"})));
        assert!(audience_provable(
            &json!({"scope": "groups", "groups": ["grp_abcd"]})
        ));
        assert!(!audience_provable(
            &json!({"scope": "roles", "roles": ["admin"]})
        ));
        assert!(!audience_provable(&json!({"scope": "members", "rule": {}})));
        assert!(!audience_provable(
            &json!({"scope": "members", "partners": ["did:x:y"]})
        ));
        assert_eq!(
            live_classes(
                &json!({"scope": "groups", "groups": ["grp_abcd", "x"]}),
                "2026-11"
            ),
            vec!["group/grp_abcd/2026-11".to_string()]
        );
    }
}
