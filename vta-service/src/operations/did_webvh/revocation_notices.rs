//! Telling the services that hold a key that it was revoked for compromise
//! (VTI-VTA-063; `vta/contexts/secrets/changed/0.2`, producer item 5).
//!
//! A revocation is published and committed whatever its holders do, and never
//! waits for this. Its activation records what the holders are owed in the
//! batch that revokes the keys ([`role_keys::OwedRevocation`]). [`open_owed`],
//! run by the request that revoked and by every reconciler pass, works that
//! off, in an order a stop at any point leaves whole:
//!
//! 1. the DID's `bundleVersion` is raised, which the notice must follow. Again
//!    for the same key state, it is the same version;
//! 2. the revocation is opened as a held change, once per plan
//!    ([`held_change::open_revocation`]);
//! 3. it is audited, with whom it is for and who cannot be told, and only then
//! 4. the owed row goes. A stop between the two audits it twice; each row
//!    names the change.
//!
//! One pass at a time runs it (`trust_tasks::held_changes`).
//!
//! From then on it is any other held change: who is told is read again for
//! every notice, the push engine repeats it, and it ends after
//! [`held_change::REVOCATION_WAITS_SECS`]. An owed row that cannot be worked
//! off is on record after an hour ([`REPORT_AFTER_SECS`]), and ends after the
//! same time.

use super::key_role_append::AppendDeps;
use super::key_roles_held::{context_name, is_transport, stores, under};
use crate::error::AppError;
use crate::keys::{KeyRecord, KeyStatus};
use crate::operations::dids::held_change::{self, AddedKey, HeldChange, NewChange, RemovedKey};
use crate::operations::dids::holder_record;
use crate::operations::dids::role_keys::{self, OwedRevocation};
use crate::operations::export::ExportDeps;

/// The audit action of a revocation its holders are told of, or are not, and
/// why.
pub const TOLD_ACTION: &str = "did.held_change.revocation";

/// How long a notice is held up before that is on record: past what a retry
/// clears.
const REPORT_AFTER_SECS: i64 = 3600;

/// How many attempts fail, past [`held_change::REVOCATION_WAITS_SECS`], before
/// an owed notice is given up: an hour of passes.
const LATE_ATTEMPTS: u32 = 60;

/// What became of one owed notice.
enum Told {
    Opened(Box<HeldChange>),
    /// No service has the keys.
    NotHeld,
    /// It is held, and this VTA tells nobody: why.
    Nobody(String),
}

/// Open the notice of every revocation still owed. How many were opened.
pub(crate) async fn open_owed(
    deps: &AppendDeps<'_>,
    export: &ExportDeps<'_>,
) -> Result<usize, AppError> {
    let mut opened = 0;
    for (owed, raw) in role_keys::owed_revocations(deps.keys_ks).await? {
        let done = match open(deps, export, &owed).await {
            Ok(told) => settle(deps, &owed, raw, &told).await.map(|()| {
                opened += usize::from(matches!(told, Told::Opened(_)));
            }),
            Err(e) => {
                tracing::warn!(
                    did = %owed.did,
                    preview_id = %owed.preview_id,
                    error = %e,
                    "the holders of a revoked key are not told yet"
                );
                put_off(deps, &owed, raw, &e).await
            }
        };
        if let Err(e) = done {
            tracing::warn!(
                did = %owed.did,
                preview_id = %owed.preview_id,
                error = %e,
                "a revocation services are owed notice of was not settled; it is tried again"
            );
        }
    }
    Ok(opened)
}

async fn open(
    deps: &AppendDeps<'_>,
    export: &ExportDeps<'_>,
    owed: &OwedRevocation,
) -> Result<Told, AppError> {
    let kept = held_change::changes(deps.webvh_ks, &owed.did).await?;
    if let Some(c) = kept
        .into_iter()
        .find(|c| c.revoked_in.as_deref() == Some(&owed.preview_id))
    {
        return Ok(Told::Opened(Box::new(c)));
    }
    let Some(record) = crate::webvh_store::get_did(deps.webvh_ks, &owed.did).await? else {
        return Ok(Told::NotHeld);
    };
    // Out of every other change first, whoever is told ([`held_change::open`]
    // does so again in the write that adds it).
    let revoked: Vec<&str> = owed.revoked.iter().map(|k| k.key_id.as_str()).collect();
    held_change::forget_revoked(deps.webvh_ks, &owed.did, &revoked, &owed.preview_id).await?;
    if !holder_record::read(deps.guard_stores(), &owed.did)
        .await?
        .is_held()
    {
        return Ok(Told::NotHeld);
    }
    if let Some(owner) = holder_record::other_owner(deps.webvh_ks, &owed.did).await? {
        return Ok(Told::Nobody(holder_record::not_owner(&owed.did, &owner)));
    }
    if is_transport(deps, &owed.did).await? {
        return Ok(Told::Nobody(
            "it is the mediator this VTA connects through".into(),
        ));
    }

    let did = context_name(deps, &record.context_id, &owed.did, &owed.did).await?;
    let version = crate::operations::context_secrets_release::raise_bundle_version(
        export,
        &record.context_id,
        &did,
    )
    .await?;
    let mut add = Vec::new();
    for k in &owed.added {
        // Only a replacement still in force: another revocation may have taken
        // it since.
        let key = crate::keys::store_key(&k.key_id);
        let Some(r) = deps.keys_ks.get::<KeyRecord>(key).await? else {
            continue;
        };
        if r.status != KeyStatus::Active
            || crate::operations::key_custody::key_out_of_force(deps.keys_ks, &k.key_id)
                .await
                .is_some()
        {
            continue;
        }
        add.push(AddedKey {
            key_id: under(&did, &k.key_id),
            key_type: r.key_type,
            public_key: r.public_key,
            messaging: k.messaging,
        });
    }
    let holders = held_change::known_holders(stores(deps), &did).await?;
    let change = held_change::open_revocation(
        stores(deps),
        NewChange {
            add,
            remove: owed
                .revoked
                .iter()
                .map(|k| RemovedKey {
                    key_id: under(&did, &k.key_id),
                    messaging: k.messaging,
                })
                .collect(),
            did,
            context_id: record.context_id,
            holders,
            started_by: owed.revoked_by.clone(),
            revoked_at_version: Some(version),
            terms: None,
        },
        &owed.preview_id,
    )
    .await?;
    Ok(Told::Opened(Box::new(change)))
}

/// Put `told` on record, then drop the owed row. What is on record of an opened
/// notice is whom it is for: none is queued yet.
async fn settle(
    deps: &AppendDeps<'_>,
    owed: &OwedRevocation,
    raw: Vec<u8>,
    told: &Told,
) -> Result<(), AppError> {
    match told {
        Told::NotHeld => {}
        Told::Nobody(why) => audit(deps, owed, "failure", &format!("toTell=nobody: {why}")).await?,
        Told::Opened(c) => {
            let who = held_change::audience(stores(deps), c).await?;
            let change = format!("change={}; ", c.change_id);
            for (entry, why) in &who.cannot {
                let said =
                    format!("{change}notTold={entry}: {why}; have its operator destroy them");
                audit(deps, owed, "failure", &said).await?;
            }
            let (outcome, whom) = if !who.to_tell.is_empty() {
                ("success", who.to_tell.join(","))
            } else if who.others && who.cannot.is_empty() {
                let why = "none: the services on record hold other keys of the DID";
                ("success", why.to_string())
            } else {
                let why = "nobody: no entry on record that took the keys can be told; have \
                           whoever has them destroy them";
                ("failure", why.to_string())
            };
            audit(deps, owed, outcome, &format!("{change}toTell={whom}")).await?;
        }
    }
    role_keys::settle_revocation(deps.keys_ks, &owed.preview_id, raw).await
}

/// Keep an owed notice that could not be opened for the next attempt: on record
/// once it has been held up for [`REPORT_AFTER_SECS`], and given up after
/// [`LATE_ATTEMPTS`] more once a holder's time to answer is over, so not for one
/// passing fault.
async fn put_off(
    deps: &AppendDeps<'_>,
    owed: &OwedRevocation,
    raw: Vec<u8>,
    e: &AppError,
) -> Result<(), AppError> {
    let mut next = owed.clone();
    let waited = crate::clock::now_secs() - owed.at;
    if waited > held_change::REVOCATION_WAITS_SECS {
        next.late_failures += 1;
        if next.late_failures >= LATE_ATTEMPTS {
            return settle(deps, owed, raw, &Told::Nobody(format!("given up: {e}"))).await;
        }
    }
    if !owed.delay_audited && waited >= REPORT_AFTER_SECS {
        audit(deps, owed, "failure", &format!("toTell=nobody yet: {e}")).await?;
        next.delay_audited = true;
    }
    if next != *owed {
        role_keys::note_owed_revocation(deps.keys_ks, &next, raw).await?;
    }
    Ok(())
}

async fn audit(
    deps: &AppendDeps<'_>,
    owed: &OwedRevocation,
    outcome: &'static str,
    said: &str,
) -> Result<(), AppError> {
    let keys: Vec<&str> = owed.revoked.iter().map(|k| k.key_id.as_str()).collect();
    let detail = format!(
        "previewId={}; revoked={}; {said}",
        owed.preview_id,
        keys.join(",")
    );
    if outcome == "failure" {
        tracing::warn!(did = %owed.did, detail, "a holder of a revoked key is not told of it");
    }
    let context = crate::webvh_store::get_did(deps.webvh_ks, &owed.did)
        .await
        .ok()
        .flatten()
        .map(|r| r.context_id);
    vta_audit::record_with_detail(
        deps.audit,
        TOLD_ACTION,
        &owed.revoked_by,
        Some(&owed.did),
        outcome,
        Some("scheduled"),
        context.as_deref(),
        Some(&detail),
    )
    .await
}
