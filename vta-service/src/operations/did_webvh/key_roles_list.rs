//! `vta/dids/keys/list/1.1` under the did:webvh profile (key-roles plan,
//! step 8; CONVENTIONS §7, §8, §11).
//!
//! The read every client shows before and after a key-role change: an
//! identity's keys, role by role, read from its **verified** log, in the
//! projection the caller's ACL entry decides.
//!
//! - **Who may ask** (CONVENTIONS §7): any ACL role reaching the identity's
//!   context gets the `public` projection; a context `admin` or `super-admin`
//!   the `custody` projection. A caller that cannot reach the context is
//!   answered `vta/dids:notFound`, exactly as for an identity this VTA does not
//!   hold, so the refusal confirms nothing. This VTA narrows the public cell to
//!   exclude the `monitor` role, which reads no business data
//!   (`permissionDenied`).
//! - **What is read**: the stored log, validated as a resolver validates it
//!   (`update::state_from_jsonl_pub`), its key roles through
//!   [`vta_key_roles::listing`] — which never guesses a role (CONVENTIONS
//!   §3.1, `vta/dids:notKeyRoleIdentity`) — and the level as a verifier would
//!   establish it ([`vta_sdk::key_assurance::establish_levels`], VTI-KEY-199),
//!   below the declaration where the history does not support it.
//! - **Custody** (custody projection only): each key's custodian record
//!   (`role_binding:<key id>`) and key record — `keyId`, `origin`, export
//!   policy, `inBackups`, and the protection class stated no stronger than this
//!   VTA can show. Nothing private, and no boundary label (none is assigned
//!   below level 3).
//!
//! - **Pending keys** (custody projection only): the keys a plan previewed
//!   against the identity holds `pending` (`keys/add`, and the update successor
//!   of every change), until it is published, lapses or is set aside; each
//!   names its plan as `rotationId`.
//! - **Rotations** (`includeHistory`): every change the verified history
//!   records, role by role, newest first ([`vta_key_roles::listing::rotations`]);
//!   in the custody projection, the plans not yet published before them, as
//!   `pendingApproval` with their initiator, and each planned rotation the
//!   schedules of the identity's keys record
//!   ([`vta_key_roles::listing::planned_rotations`]: `staged`, `overlapping`,
//!   or `completed` / `aborted` as the history and the clock show it ended)
//!   in place of its phase-1 entry, which the history alone reads as an
//!   addition. Since step 10f each rotation has a durable record
//!   (`role_keys::ROTATION_RECORD_PREFIX`), written at its activation and
//!   closed by the entry that ends it, so an ended rotation is one record —
//!   its sides paired, `startedAt` and `endedAt` exact — and the retirement
//!   that ended it is not stated beside it (a revocation for compromise
//!   still is). A rotation a VTA activated before records were kept is read
//!   from its schedule rows, which usually go when it ends
//!   (`end_schedules`), and with none left from the history alone, as an
//!   addition and a retirement.
//!
//! Every refusal is audited as `did.keys.list`, outcome `denied`, with its
//! code. A successful read is not: it changes nothing (CONVENTIONS §12 lists
//! no read).

use affinidi_tdk::secrets_resolver::secrets::Secret;
use didwebvh_rs::log_entry::LogEntryMethods;
use serde_json::{Value, json};
use vta_key_roles::KeyRoleRefusal;
use vta_key_roles::listing::{self, ListingError, UpdateKey, Version};
use vta_key_roles::plan::{Plan, PlanState, PlanSubject};
use vta_key_roles::registry::registration_by_name;
use vta_key_roles::role_keys::{ExportPolicy, PendingKey, RoleBinding};
use vta_sdk::key_assurance::establish_levels;
use vta_sdk::keys::{KeyOrigin, KeyRecord};
use vta_sdk::specs::vta::dids::create::v1_5::{IdentityKeyRole, KeyType};

use crate::acl::Role;
use crate::auth::AuthClaims;
use crate::error::AppError;
use crate::operations::dids::plans::PlanStore;
use crate::operations::dids::{self, DidStores};
use crate::webvh_store;

/// The audit action of a refused listing.
pub const KEYS_LIST_ACTION: &str = "did.keys.list";

const CHANNEL: &str = "trust-task";

/// `vta/dids:notFound`.
const NOT_FOUND: &str = "vta/dids:notFound";

/// What a listing needs from the running service.
pub struct KeysListDeps<'a> {
    pub stores: DidStores<'a>,
    /// The preview plans (`dids_plans`): a change previewed against the
    /// identity holds its keys `pending` there.
    pub plans_ks: &'a crate::store::KeyspaceHandle,
    pub audit: &'a vta_audit::SharedAuditSink,
    pub config: &'a crate::config::AppConfig,
}

/// What a listing was refused with.
#[derive(Debug)]
#[non_exhaustive]
pub enum KeysListError {
    /// A code `vta/dids/keys/list/1.1` declares.
    Refused {
        code: &'static str,
        message: String,
        details: Option<Value>,
    },
    /// `permissionDenied`: the caller reaches the context but not the cell.
    Denied(String),
    /// Anything else, mapped as every operation's errors are.
    App(AppError),
}

impl From<AppError> for KeysListError {
    fn from(e: AppError) -> Self {
        Self::App(e)
    }
}

impl From<KeyRoleRefusal> for KeysListError {
    fn from(r: KeyRoleRefusal) -> Self {
        Self::Refused {
            code: r.code(),
            message: r.to_string(),
            details: r.details(),
        }
    }
}

fn not_found(did: &str) -> KeysListError {
    KeysListError::Refused {
        code: NOT_FOUND,
        message: format!("no identity {did} is held here that you may see"),
        details: None,
    }
}

/// `vta/dids/keys/list/1.1` for `auth`. `payload` has already been read
/// against the task's schema.
pub async fn list_identity_keys(
    deps: &KeysListDeps<'_>,
    auth: &AuthClaims,
    payload: &Value,
) -> Result<Value, KeysListError> {
    let did = payload
        .get("did")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let outcome = list(deps, auth, did, payload).await;
    let code = match &outcome {
        Ok(_) | Err(KeysListError::App(_)) => None,
        Err(KeysListError::Refused { code, .. }) => Some(*code),
        Err(KeysListError::Denied(_)) => Some("permissionDenied"),
    };
    if let Some(code) = code {
        vta_audit::record_with_detail_best_effort(
            deps.audit,
            KEYS_LIST_ACTION,
            &auth.did,
            Some(did),
            "denied",
            Some(CHANNEL),
            None,
            Some(&format!("code={code}")),
        )
        .await;
    }
    outcome
}

async fn list(
    deps: &KeysListDeps<'_>,
    auth: &AuthClaims,
    did: &str,
    payload: &Value,
) -> Result<Value, KeysListError> {
    let roles: Option<Vec<IdentityKeyRole>> = payload
        .get("roles")
        .map(|r| serde_json::from_value(r.clone()))
        .transpose()
        .map_err(|e| AppError::Validation(format!("roles: {e}")))?;
    let flag = |k: &str| payload.get(k).and_then(Value::as_bool).unwrap_or(false);
    let (include_ended, include_history) = (flag("includeEnded"), flag("includeHistory"));

    // §7: held and reachable, or `notFound` — the two answered alike.
    let Some(summary) = dids::get(deps.stores, auth, did).await? else {
        return Err(not_found(did));
    };
    let Some(context_id) = summary.context_id.clone() else {
        return Err(not_found(did));
    };
    if auth.require_read().is_err() {
        return Err(KeysListError::Denied(
            "the monitor role reads no identity's keys".into(),
        ));
    }
    // CONVENTIONS §3.2: an identity under an ineligible method, or one this
    // VTA holds no profile for, carries no key roles to list.
    vta_key_roles::require_eligible(summary.method)?;
    if !matches!(summary.method, "webvh" | "scid:vh") {
        return Err(KeyRoleRefusal::MethodNotEligible {
            method: summary.method.to_string(),
            missing: None,
        }
        .into());
    }

    let webvh_ks = deps.stores.webvh_ks;
    let Some(log_did) = webvh_store::log_did_for(webvh_ks, did).await? else {
        return Err(not_found(did));
    };
    let log = webvh_store::get_did_log(webvh_ks, &log_did)
        .await?
        .ok_or_else(|| AppError::Internal(format!("the log of {log_did} is missing")))?;
    let state = super::update::state_from_jsonl_pub(&log)
        .map_err(|e| AppError::Internal(format!("read the log of {log_did}: {e}")))?;

    let mut versions = Vec::with_capacity(state.log_entries().len());
    let ids: Vec<String> = state
        .log_entries()
        .iter()
        .map(|e| e.get_version_id().to_string())
        .collect();
    for (entry, version_id) in state.log_entries().iter().zip(&ids) {
        let params = &entry.validated_parameters;
        let update_keys = params
            .active_update_keys
            .iter()
            .map(|k| {
                let mb = k.as_str().to_string();
                Secret::base58_hash_string(&mb)
                    .map(|commitment| UpdateKey {
                        public_key_multibase: mb,
                        commitment,
                    })
                    .map_err(|e| AppError::Internal(format!("hash an update key: {e}")))
            })
            .collect::<Result<Vec<_>, _>>()?;
        versions.push(Version {
            version_id,
            document: entry.get_state(),
            update_keys,
            next_key_hashes: params
                .next_key_hashes
                .as_ref()
                .map(|h| h.iter().map(|m| m.as_str().to_string()).collect())
                .unwrap_or_default(),
        });
    }

    let asked = listing::roles_asked(roles.as_deref());
    // did:webvh's update keys are Ed25519 (method profile §2), which a
    // commitment does not reveal.
    let roles =
        listing::list(&versions, &asked, include_ended, KeyType::Ed25519).map_err(|e| match e {
            ListingError::NotKeyRoleIdentity(reason) => {
                KeysListError::from(KeyRoleRefusal::NotKeyRoleIdentity(reason))
            }
            other => AppError::Internal(format!("list the keys of {log_did}: {other}")).into(),
        })?;

    // VTI-KEY-199: the level as a verifier establishes it, not as declared.
    let history = vta_sdk::key_assurance::webvh::history(&state)
        .map_err(|e| AppError::Internal(format!("read the history of {log_did}: {e}")))?;
    let level = establish_levels(&history)
        .last()
        .map(|l| l.level().number())
        .unwrap_or(1);

    // CONVENTIONS §7, §11: custody for a context administrator only. Read
    // through the act scope (`has_context_access`), never the context list.
    let custody = auth.role == Role::Admin && auth.has_context_access(&context_id);
    let mut roles = serde_json::to_value(&roles).map_err(AppError::from)?;
    // The plans previewed against the identity and not yet published: their
    // keys are `pending`, which only the custody projection states (§11).
    let plans = if custody {
        live_plans(deps.plans_ks, &log_did).await?
    } else {
        Vec::new()
    };
    // The identity's own custodian records, read for the custody projection
    // only.
    let held = if custody {
        crate::operations::dids::role_keys::bindings_for(deps.stores.keys_ks, &log_did).await?
    } else {
        Vec::new()
    };
    if custody {
        let protection = super::key_roles::derived_protection(deps.config);
        let now = crate::clock::now_secs();
        for summary in roles.as_array_mut().into_iter().flatten() {
            for key in summary["keys"].as_array_mut().into_iter().flatten() {
                add_custody(key, &held, protection)?;
                scheduled_state(deps.stores.keys_ks, key, now).await?;
            }
            let role = summary["role"].as_str().unwrap_or_default().to_string();
            if let Some(keys) = summary["keys"].as_array_mut() {
                for plan in &plans {
                    for key in plan.pending_keys.iter().filter(|k| k.role == role) {
                        keys.push(pending_view(&log_did, plan, key, protection)?);
                    }
                }
            }
        }
    }

    let mut response = json!({
        "did": did,
        "method": summary.method,
        "versionId": ids.last().cloned().unwrap_or_default(),
        "projection": if custody { "custody" } else { "public" },
        "assuranceLevel": level,
        "roles": roles,
    });
    if include_history {
        // The published changes, read from the verified history (newest
        // first); in the custody projection, the plans awaiting their
        // approval before them (§11: initiators are custody data), and each
        // planned rotation the schedules record in place of the phase-1
        // entry the history alone reads as an addition.
        let mut rotations: Vec<Value> = plans
            .iter()
            .filter_map(|p| pending_record(&log_did, p, &asked))
            .collect();
        let planned = if custody {
            let times: Vec<i64> = state
                .log_entries()
                .iter()
                .map(|e| crate::clock::unix_secs(e.log_entry.get_version_time()))
                .collect();
            planned_rotations(
                deps.stores.keys_ks,
                &held,
                &log_did,
                &versions,
                &times,
                &asked,
            )
            .await?
        } else {
            Vec::new()
        };
        let mut placed = vec![false; planned.len()];
        let mut published = Vec::new();
        for record in listing::rotations(&versions, &asked) {
            // The retirement an ended rotation's record names as its end is
            // stated by that rotation, not beside it (step 10f).
            if planned.iter().any(|p| p.absorbs(&record)) {
                continue;
            }
            if let Some(i) = planned.iter().position(|p| p.supersedes(&record)) {
                if !placed[i] {
                    placed[i] = true;
                    published.push(serde_json::to_value(&planned[i]).map_err(AppError::from)?);
                }
                continue;
            }
            published.push(serde_json::to_value(record).map_err(AppError::from)?);
        }
        // A rotation whose phase-1 entry the history does not show (its
        // start is not in this log) is stated before the published changes.
        for (p, _) in planned.iter().zip(&placed).filter(|(_, placed)| !**placed) {
            rotations.push(serde_json::to_value(p).map_err(AppError::from)?);
        }
        rotations.extend(published);
        response["rotations"] = Value::Array(rotations);
    }
    Ok(response)
}

/// The planned rotations of `asked` the identity's rotation records (step
/// 10f) and the schedules of its own keys record (custody projection only,
/// CONVENTIONS §11): a record wins over rows; each key `held` names is
/// looked up by its id, never by a caller's, and a row naming another identity
/// is not this one's. An unreadable row is an error, as everywhere a schedule
/// is read (VTI-KEY-074).
async fn planned_rotations(
    keys_ks: &crate::store::KeyspaceHandle,
    held: &[(RoleBinding, Option<KeyRecord>)],
    did: &str,
    versions: &[Version<'_>],
    version_times: &[i64],
    asked: &[IdentityKeyRole],
) -> Result<Vec<listing::PlannedRotation>, AppError> {
    // The rotations this VTA recorded (step 10f), read by the identity's own
    // DID; a rotation with none is read from its schedules, as before
    // records were kept.
    let records = crate::operations::dids::role_keys::rotation_records_for(keys_ks, did).await?;
    let mut rows = Vec::new();
    for (binding, _) in held {
        if let Some(row) =
            crate::operations::dids::role_keys::schedule(keys_ks, &binding.key_id).await?
            && row.did == did
        {
            rows.push(row);
        }
    }
    listing::planned_rotations_recorded(
        versions,
        version_times,
        asked,
        &rows,
        &records,
        crate::clock::now_secs(),
    )
    .map_err(|e| AppError::Internal(format!("read the rotations of {did}: {e}")))
}

/// The plans for `did` that still hold their keys `pending`: neither lapsed,
/// set aside nor declined — or in flight, which holds them whatever its
/// expiry (CONVENTIONS §6.1, §6.4). Newest first.
async fn live_plans(
    plans_ks: &crate::store::KeyspaceHandle,
    did: &str,
) -> Result<Vec<Plan>, AppError> {
    let now = crate::clock::now_secs();
    let subject = PlanSubject::Identity {
        did: did.to_string(),
    };
    let mut plans: Vec<Plan> = PlanStore::new(plans_ks)
        .for_subject(&subject)
        .await?
        .into_iter()
        .filter(|p| {
            p.is_in_flight()
                || (p.is_outstanding(now) && !matches!(p.state, PlanState::Declined { .. }))
        })
        .collect();
    plans.sort_by_key(|p| std::cmp::Reverse(p.created_at));
    Ok(plans)
}

/// A pending key of `plan`, as the custody projection states it: minted and
/// held by the VTA, published nowhere (CONVENTIONS §8, `pending`).
fn pending_view(
    did: &str,
    plan: &Plan,
    key: &PendingKey,
    protection: &'static str,
) -> Result<Value, AppError> {
    let reg = registration_by_name(&key.role)
        .ok_or_else(|| AppError::Internal(format!("unregistered role `{}`", key.role)))?;
    let level = plan
        .level()
        .ok_or_else(|| AppError::Internal("a plan at an unknown level".into()))?;
    let export = ExportPolicy::of(reg.role(), level);
    let mut view = json!({
        "role": key.role,
        "keyType": key.key_type,
        "state": "pending",
        "publicKeyMultibase": key.public_key_multibase,
        "rotationId": plan.preview_id,
        "custody": {
            "exportable": false,
            "neverExportable": export.never_exportable,
            "inBackups": export.in_backups,
            "protection": protection,
            "origin": "derived",
        },
    });
    match reg.relationship_name() {
        Some(rel) => {
            let fragment = key
                .fragment()
                .map_err(|e| AppError::Internal(format!("a pending key's fragment: {e}")))?;
            view["verificationMethod"] = json!(format!("{did}#{fragment}"));
            view["relationships"] = json!([rel]);
        }
        None => {
            view["relationships"] = json!([]);
            view["updateKeyClass"] = json!("routine");
        }
    }
    if let Some(label) = &key.label {
        view["label"] = json!(label);
    }
    Ok(view)
}

/// A plan awaiting its approval, as a change record (custody projection):
/// the role it was asked for (the update authority moves with every did:webvh
/// change, and is listed only when nothing else is), `pendingApproval`, and
/// who started it.
///
/// Only a `Pending` plan whose bound step-up is unanswered is awaiting
/// approval. An approved plan, or one being applied, is in none of
/// `KeyChangeState`'s states (`vta/dids/_shared/0.3`): it is not awaiting
/// approval, and nothing of it is published, so it is not `staged`. It is
/// left out of `rotations` until its entry is published, when the history
/// lists it; its keys stay listed `pending` under its `rotationId`.
fn pending_record(did: &str, plan: &Plan, asked: &[IdentityKeyRole]) -> Option<Value> {
    if !matches!(plan.state, PlanState::Pending) || plan.approval.is_some() {
        return None;
    }
    let role = plan
        .roles
        .iter()
        .find(|r| r.as_str() != "update")
        .or_else(|| plan.roles.first())?;
    if !asked.iter().any(|r| r.to_string() == *role) {
        return None;
    }
    let kind = if plan.type_uri.contains("/dids/keys/add/") {
        "addition"
    } else {
        "planned"
    };
    let successors: Vec<String> = plan
        .pending_keys
        .iter()
        .filter(|k| &k.role == role)
        // Verification-method identifiers; for `update`, public keys.
        .map(|k| match k.fragment() {
            Ok(f) if role != "update" => format!("{did}#{f}"),
            _ => k.public_key_multibase.clone(),
        })
        .collect();
    let mut record = json!({
        "rotationId": plan.preview_id,
        "role": role,
        "kind": kind,
        "state": "pendingApproval",
        "initiatedBy": plan.caller,
        "startedAt": crate::clock::unix_rfc3339_secs(plan.created_at),
    });
    if !successors.is_empty() {
        record["successors"] = json!(successors);
    }
    Some(record)
}

/// A published key's place in a planned rotation, which only the custody
/// projection states (CONVENTIONS §11: `staged` and `retiring` together tell
/// an observer which published key the VTA is not signing with): a `staged`
/// successor with its `activatesAt`, a `retiring` predecessor with its
/// `retireAfter`, each naming its `rotationId`.
async fn scheduled_state(
    keys_ks: &crate::store::KeyspaceHandle,
    key: &mut Value,
    now: i64,
) -> Result<(), AppError> {
    // A removed `messaging` key in its decryption hold is `retiring` until
    // its recorded `holdUntil`, which `retireAfter` states (VTI-KEY-236;
    // `vta/dids/keys/retire/1.5` *Conformance* item 4).
    if key["state"] == "retired" {
        if let Some(key_id) = key["custody"]["keyId"].as_str()
            && let Some(hold) =
                crate::operations::dids::role_keys::decryption_hold(keys_ks, key_id).await?
            && hold.stands_at(now)
        {
            key["state"] = json!("retiring");
            key["retireAfter"] = json!(crate::clock::unix_rfc3339_secs(hold.hold_until));
        }
        return Ok(());
    }
    if key["state"] != "active" {
        return Ok(());
    }
    let Some(key_id) = key["custody"]["keyId"].as_str().map(str::to_string) else {
        return Ok(());
    };
    let Some(schedule) = crate::operations::dids::role_keys::schedule(keys_ks, &key_id).await?
    else {
        return Ok(());
    };
    let at = |secs: i64| crate::clock::unix_rfc3339_secs(secs);
    match schedule.state_at(now) {
        vta_key_roles::rotate::ScheduledState::Staged => {
            key["state"] = json!("staged");
            key["activatesAt"] = json!(at(schedule.switch_at));
        }
        // Past `overlapUntil` the key is retired and used for nothing, but it
        // is still published until the entry removing it (step 10), so it is
        // listed as what a resolver still sees beside it: `retiring`, its
        // `retireAfter` passed.
        vta_key_roles::rotate::ScheduledState::Retiring
        | vta_key_roles::rotate::ScheduledState::Retired => {
            key["state"] = json!("retiring");
            key["retireAfter"] = json!(at(schedule.overlap_until));
        }
        _ => return Ok(()),
    }
    key["rotationId"] = json!(schedule.rotation_id);
    Ok(())
}

/// The custody of one listed key (`IdentityKeyCustody`), from the custodian
/// record and key record that hold it, or `externalCustodian` for a key this
/// VTA holds no record of.
fn add_custody(
    key: &mut Value,
    held: &[(RoleBinding, Option<KeyRecord>)],
    protection: &'static str,
) -> Result<(), AppError> {
    let public = key.get("publicKeyMultibase").and_then(Value::as_str);
    let commitment = key.get("commitment").and_then(Value::as_str);
    let found = held.iter().find_map(|(b, r)| {
        let r = r.as_ref()?;
        let matches = match (public, commitment) {
            (Some(p), _) => r.public_key == p,
            (None, Some(c)) => Secret::base58_hash_string(&r.public_key).is_ok_and(|h| h == c),
            _ => false,
        };
        matches.then_some((b, r))
    });
    let Some((binding, record)) = found else {
        key["custody"] = json!({
            "exportable": false,
            "neverExportable": true,
            "inBackups": false,
            "protection": "externalCustodian",
        });
        return Ok(());
    };
    let never = binding.export.never_exportable;
    key["custody"] = json!({
        "keyId": record.key_id,
        "origin": match record.origin {
            KeyOrigin::Derived => "derived",
            KeyOrigin::Imported => "imported",
            KeyOrigin::Internal => "internal",
        },
        "exportable": !never && record.exportable == Some(true),
        "neverExportable": never,
        "inBackups": binding.export.in_backups,
        "protection": protection,
    });
    if let Some(label) = &record.label {
        key["label"] = json!(label);
    }
    Ok(())
}
