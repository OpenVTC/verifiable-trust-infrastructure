//! `vta holders …`: the offline view and correction of holder records
//! (VTI-KEY-226, VTI-KEY-227; `operations::dids::holder_record`).
//!
//! With no running VTA and no operator authentication, as every `vta` offline
//! surface: whoever holds the filesystem holds this, and fjall's file lock
//! refuses it while the VTA is up. Not for TEE deployments.
//!
//! - `list [<did>]`: every DID held outside this VTA or owned by another
//!   party — its owner, each holder with what it last proved it loaded, the
//!   evidence that names nobody, and each revocation and each removal
//!   made without waiting that a holder has not answered.
//! - `clear <did> [--credential <did>] --reason <text>`: forget holders that
//!   are gone.
//! - `confirm <did> --change <id> --holder <did> --gate <gate> --reason <text>`:
//!   record that a holder did what a key change waits for, when it cannot say
//!   so itself. The only way for a revocation, whose `revoked` no online task
//!   takes from an administrator.
//! - `set-owner <did> --vta <did> | --service <did> | --this-vta --reason
//!   <text>`: hand the DID's key changes over, or take them back.

use std::path::PathBuf;
use vti_common::own_text;
use vti_common::terminal::{OwnText, print_own, shown};

use vta_key_roles::plan::PlanSubject;

use crate::cli_store::{BREAK_GLASS_ACTOR, BREAK_GLASS_CHANNEL, CliStore};
use crate::config::AppConfig;
use crate::operations::did_webvh::holder_guard::{self, Evidence, GuardStores};
use crate::operations::dids::held_change::{self, Advance, Gate, HeldChange, StepRefusal};
use crate::operations::dids::holder_record::{self, Correction, HolderRecord, Owner};
use crate::operations::dids::plans::PlanStore;
use crate::operations::dids::role_keys::{self, OwedRevocation};
use crate::store::KeyspaceHandle;

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// The keyspaces a holder record is read from and written to.
struct Stores {
    webvh: KeyspaceHandle,
    collection: KeyspaceHandle,
    audit_rows: KeyspaceHandle,
    acl: KeyspaceHandle,
    audit: vta_audit::SharedAuditSink,
}

impl Stores {
    fn open(cs: &CliStore) -> Result<Self, Box<dyn std::error::Error>> {
        Ok(Self {
            webvh: cs.keyspace(crate::keyspaces::WEBVH)?,
            collection: cs.keyspace(crate::keyspaces::COLLECTION)?,
            audit_rows: cs.keyspace(crate::keyspaces::AUDIT)?,
            acl: cs.keyspace(crate::keyspaces::ACL)?,
            audit: cs.audit_sink()?,
        })
    }

    fn guard<'a>(&'a self, config: &'a AppConfig) -> GuardStores<'a> {
        GuardStores::offline(
            &self.webvh,
            &self.collection,
            &self.acl,
            &self.audit_rows,
            &self.audit,
            holder_guard::mediator_did(config),
        )
    }
}

pub(crate) fn when(at: u64) -> String {
    i64::try_from(at)
        .ok()
        .and_then(affinidi_time::from_unix_seconds)
        .and_then(|t| vta_sdk::tt_time::rfc3339_offset(t).ok())
        .unwrap_or_else(|| "unknown".into())
}

/// One record, as `list` prints it.
fn describe(r: &HolderRecord) -> OwnText {
    let mut out = own_text!(
        "{}\n  owner:      {}",
        shown(&r.did),
        shown(&r.row.owner.to_string())
    );
    if let Some(at) = r.row.imported_at {
        out.add(&own_text!(
            " (assumed: its log was imported, signed elsewhere, at {}; record who owns it with \
             `vta holders set-owner`)",
            when(at)
        ));
    }
    for h in &r.entries {
        out.add(&own_text!(
            "\n  holder:     {} (ACL entry {}, context-secrets-release)",
            shown(&h.subject),
            shown(&h.entry)
        ));
        if let Some(at) = h.first_released_at {
            out.add(&own_text!("\n    since:    {}", when(at)));
        }
        out.add(&match &h.confirmed {
            Some(c) => own_text!(
                "\n    proved:   {} at {}",
                shown(&c.keys.join(", ")),
                when(c.at)
            ),
            None => own_text!("\n    proved:   nothing yet"),
        });
    }
    for t in &r.row.taken {
        out.add(&own_text!(
            "\n  took keys:  {}{} (through {}; first {}, last {})",
            shown(t.credential.as_deref().unwrap_or("an unnamed holder")),
            t.kind
                .as_deref()
                .map(|k| format!(", a {}", shown(k)))
                .unwrap_or_default(),
            shown(&t.through),
            when(t.first_at),
            when(t.last_at),
        ));
    }
    for e in &r.evidence {
        out.add(&own_text!("\n  evidence:   {}", shown(&e.describe())));
    }
    if !r.is_held() {
        out.add(&own_text!(
            "\n  held:       by nobody outside this VTA, as far as it is recorded"
        ));
    }
    if let Some(at) = r.row.cleared_at {
        out.add(&own_text!("\n  cleared:    by an operator at {}", when(at)));
    }
    out
}

/// The revocations of `r`'s keys, and the removals that did not wait, whose
/// holders have not all answered, and those they are still to be told of.
fn describe_revocations(did: &str, changes: &[HeldChange], owed: &[OwedRevocation]) -> OwnText {
    let mut out = OwnText::default();
    for c in changes
        .iter()
        .filter(|c| c.only_tells() && c.state.is_open())
    {
        let keys: Vec<&str> = c
            .remove
            .iter()
            .map(|k| k.key_id.as_str())
            .chain(c.replaced.iter().map(|k| k.key_id.as_str()))
            .collect();
        let what = if c.is_removal() { "removed" } else { "revoked" };
        out.add(&own_text!(
            "\n  {what}:    {} (change {}, since {})",
            shown(&keys.join(", ")),
            shown(&c.change_id),
            when(u64::try_from(c.started_at).unwrap_or_default())
        ));
        for h in &c.holders {
            let said = if h.has_met(c.phase.gate()) {
                match c.is_removal() {
                    true => "said that it no longer uses it",
                    false => "said that it destroyed it",
                }
            } else if h.left_at.is_some() {
                "left without an answer"
            } else if h.notices.iter().all(|n| n.last_at == 0) {
                "not told yet"
            } else {
                "told, has not answered"
            };
            out.add(&own_text!("\n    ACL entry {}: {said}", shown(&h.entry)));
        }
    }
    for o in owed.iter().filter(|o| o.did == did) {
        let keys: Vec<&str> = o.revoked.iter().map(|k| k.key_id.as_str()).collect();
        out.add(&own_text!(
            "\n  revoked:    {} ({}): its holders are still to be told",
            shown(&keys.join(", ")),
            when(u64::try_from(o.at).unwrap_or_default())
        ));
    }
    out
}

/// `vta holders list [<did>]`.
pub async fn run_list(config_path: Option<PathBuf>, did: Option<String>) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let stores = Stores::open(&cs)?;
    let records = match did {
        Some(did) => vec![holder_record::read(stores.guard(&config), &did).await?],
        None => holder_record::list(stores.guard(&config)).await?,
    };
    if records.is_empty() {
        println!("No DID is recorded as held outside this VTA.");
    }
    let keys = cs.keyspace(crate::keyspaces::KEYS)?;
    let owed = role_keys::owed_revocations(&keys).await?;
    for (row, why) in &owed.unread {
        eprintln!(
            "A key change whose holders are still to be told cannot be read ({}): {}",
            row.escape_debug(),
            why.escape_debug()
        );
    }
    let owed: Vec<OwedRevocation> = owed.rows.into_iter().map(|(o, _)| o).collect();
    for r in &records {
        let changes = held_change::changes(&stores.webvh, &r.did).await?;
        let mut text = describe(r);
        text.add(&describe_revocations(&r.did, &changes, &owed));
        print_own(&text);
    }
    Ok(())
}

/// `vta holders clear <did> [--credential <did>] --reason <text>`.
pub async fn run_clear(
    config_path: Option<PathBuf>,
    did: String,
    credential: Option<String>,
    reason: String,
) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let stores = Stores::open(&cs)?;
    let result = holder_record::clear(
        stores.guard(&config),
        &did,
        credential.as_deref(),
        Correction {
            actor: BREAK_GLASS_ACTOR,
            channel: BREAK_GLASS_CHANNEL,
            reason: &reason,
        },
    )
    .await;
    cs.persist().await?;
    let left = result?;
    println!("Cleared.");
    print_own(&describe(&left));
    if !left.entries.is_empty() {
        println!(
            "The holders listed by ACL entry stay: remove the entry's context-secrets-release \
             capability to end them."
        );
    }
    if left.evidence.contains(&Evidence::Transport) {
        println!("It is this VTA's own mediator, which always counts as a holder.");
    }
    Ok(())
}

/// The audit action of [`run_confirm`], written before it takes effect.
const CONFIRMED_ACTION: &str = "did.holder.confirmed";

/// `vta holders confirm <did> --change <id> --holder <did> --gate <gate>
/// --reason <text>`: an administrator's word in place of a holder's answer
/// (CONVENTIONS §22.8). It proves nothing, and is recorded as what it is.
pub async fn run_confirm(
    config_path: Option<PathBuf>,
    did: String,
    change: String,
    holder: String,
    gate: Gate,
    reason: String,
) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let stores = Stores::open(&cs)?;
    let log_did = crate::webvh_store::log_did_for(&stores.webvh, &did)
        .await?
        .unwrap_or_else(|| did.clone());
    let kept = held_change::changes(&stores.webvh, &log_did).await?;
    let found = kept
        .iter()
        .find(|c| c.change_id == change)
        .ok_or_else(|| format!("no key change {change} of {did} is kept"))?;
    let mut entry = None;
    for h in &found.holders {
        let now = held_change::credential_of(&stores.acl, &h.entry).await?;
        if h.entry == holder || now.as_deref() == Some(holder.as_str()) {
            entry = Some(h.entry.clone());
        }
    }
    let entry = entry.ok_or_else(|| {
        let all: Vec<&str> = found.holders.iter().map(|h| h.entry.as_str()).collect();
        format!(
            "{holder} is no holder in {change}; its holders, by ACL entry, are {}",
            all.join(", ")
        )
    })?;
    if !found.state.is_open() || found.phase.gate() != gate {
        return Err(format!("{change} does not wait for `{}`", gate.as_str()).into());
    }
    vta_audit::record_with_detail(
        &stores.audit,
        CONFIRMED_ACTION,
        BREAK_GLASS_ACTOR,
        Some(&log_did),
        "success",
        Some(BREAK_GLASS_CHANNEL),
        Some(&found.context_id),
        Some(&format!(
            "change={change}; entry={entry}; gate={}; reason={reason}",
            gate.as_str()
        )),
    )
    .await?;
    let result = held_change::advance(
        &stores.webvh,
        &log_did,
        Advance {
            change_id: &change,
            entry: &entry,
            gate,
            by: None,
            reason: Some(&reason),
        },
    )
    .await;
    cs.persist().await?;
    let after = result.map_err(|e| match e {
        StepRefusal::Failed(e) => e.to_string(),
        e => format!("{change} was not changed: {e:?}"),
    })?;
    println!(
        "Recorded as an operator's word, not as the holder's proof. The change is now {}.",
        serde_json::to_value(after.state)?
            .as_str()
            .unwrap_or_default()
    );
    if let Some(row) = &after.unread_entry {
        println!(
            "It stays open: the access entry of {row} cannot be read and may belong to another \
             holder."
        );
    }
    Ok(())
}

/// `vta holders set-owner <did> … --reason <text>`. Refused for this VTA's
/// own identity or with this VTA as the other party, and while a change to the DID is being applied: its entry may
/// be published already, and only this VTA can finish it.
pub async fn run_set_owner(
    config_path: Option<PathBuf>,
    did: String,
    owner: Owner,
    reason: String,
) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let stores = Stores::open(&cs)?;
    let log_did = crate::webvh_store::log_did_for(&stores.webvh, &did)
        .await?
        .unwrap_or_else(|| did.clone());
    if owner.other().is_some() {
        let plans_ks = cs.keyspace(crate::keyspaces::DIDS_PLANS)?;
        let plans = PlanStore::new(&plans_ks);
        let subject = PlanSubject::Identity {
            did: log_did.clone(),
        };
        if let Some(plan) = plans.in_flight_for(&subject).await?.first() {
            return Err(format!(
                "a change to {did} ({}) is being applied: start the VTA and let it finish, or \
                 see `vta key-roles plans list`, then hand it over",
                plan.preview_id
            )
            .into());
        }
    }
    let taken_back = owner.other().is_none();
    let held = crate::webvh_store::get_did(&stores.webvh, &log_did)
        .await?
        .is_some();
    let result = holder_record::set_owner(
        stores.guard(&config),
        config.vta_did.as_deref(),
        &did,
        owner,
        Correction {
            actor: BREAK_GLASS_ACTOR,
            channel: BREAK_GLASS_CHANNEL,
            reason: &reason,
        },
    )
    .await;
    cs.persist().await?;
    print_own(&describe(&result?));
    if taken_back && !held {
        println!(
            "Warning: this VTA holds no log of {log_did}, so it cannot sign for it, and cannot \
             tell whether another party still uses it. A slot that serves it now counts as an \
             orphan, which `vta/webvh/servers/retire-orphan` removes for good. If somebody \
             does use it, record the owner again."
        );
    }
    Ok(())
}
