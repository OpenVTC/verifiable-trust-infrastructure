//! Telling the services that hold a key that it was revoked for compromise
//! (VTI-KEY-229; `vta/contexts/secrets/changed/0.2`, phase `revoke`).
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
//! 3. it is audited, and only then
//! 4. the owed row goes. A stop between the two audits it twice; each row
//!    names the change.
//!
//! From then on it is any other held change: who is told is read again for
//! every notice, the push engine repeats it, and it ends after
//! [`held_change::REVOCATION_WAITS_SECS`]. An owed row that cannot be worked
//! off ends after the same time.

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
        let told = match open(deps, export, &owed).await {
            Err(e) if crate::clock::now_secs() - owed.at > held_change::REVOCATION_WAITS_SECS => {
                Ok(Told::Nobody(format!("given up: {e}")))
            }
            told => told,
        };
        let settled = match told {
            Ok(told) => settle(deps, &owed, raw, &told).await.map(|()| {
                opened += usize::from(matches!(told, Told::Opened(_)));
            }),
            Err(e) => Err(e),
        };
        if let Err(e) = settled {
            tracing::warn!(
                did = %owed.did,
                preview_id = %owed.preview_id,
                error = %e,
                "the holders of a revoked key are not told yet; it is tried again"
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

/// Put `told` on record, then drop the owed row.
async fn settle(
    deps: &AppendDeps<'_>,
    owed: &OwedRevocation,
    raw: Vec<u8>,
    told: &Told,
) -> Result<(), AppError> {
    let keys: Vec<&str> = owed.revoked.iter().map(|k| k.key_id.as_str()).collect();
    let keys = keys.join(",");
    let row = match told {
        Told::NotHeld => None,
        Told::Opened(c) if c.holders.is_empty() => Some((
            "failure",
            format!(
                "change={}; previewId={}; revoked={keys}; told=nobody: no entry of a service that \
                 took the keys is on record; have whoever has them destroy them",
                c.change_id, owed.preview_id
            ),
        )),
        Told::Opened(c) => {
            let entries: Vec<&str> = c.holders.iter().map(|h| h.entry.as_str()).collect();
            Some((
                "success",
                format!(
                    "change={}; previewId={}; revoked={keys}; told={}",
                    c.change_id,
                    owed.preview_id,
                    entries.join(",")
                ),
            ))
        }
        Told::Nobody(why) => Some((
            "failure",
            format!(
                "previewId={}; revoked={keys}; told=nobody: {why}",
                owed.preview_id
            ),
        )),
    };
    if let Some((outcome, detail)) = row {
        if outcome == "failure" {
            tracing::warn!(did = %owed.did, detail, "no holder of a revoked key is told of it");
        }
        let context = match told {
            Told::Opened(c) => Some(c.context_id.as_str()),
            _ => None,
        };
        vta_audit::record_with_detail(
            deps.audit,
            TOLD_ACTION,
            &owed.revoked_by,
            Some(&owed.did),
            outcome,
            Some("scheduled"),
            context,
            Some(&detail),
        )
        .await?;
    }
    role_keys::settle_revocation(deps.keys_ks, &owed.preview_id, raw).await
}
