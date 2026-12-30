//! `vta room-floors …`: find and repair a room epoch floor that keeps a member from reading
//! what it writes (`operations::room_groups::floor_repair`).
//!
//! Offline, with the VTA stopped, as every `vta` surface that opens the store: whoever holds
//! the filesystem holds this, and fjall's file lock refuses it while the VTA is up. `repair`
//! is refused on a sealed VTA. Not for TEE deployments, whose store cannot be opened here.

use std::io::IsTerminal as _;
use std::path::PathBuf;

use crate::cli_store::{BREAK_GLASS_ACTOR, BREAK_GLASS_CHANNEL, CliStore};
use crate::config::AppConfig;
use crate::operations::room_groups::{self, Member, StrandingFloor};

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// The audit action of a repair: `pending` before it, then what became of it.
const REPAIRED_ACTION: &str = "rooms.keys.floorRepaired";

fn describe(f: &StrandingFloor) -> String {
    format!(
        "room:    {}\n  member:  {}\n  floor:   {}\n  epoch:   {} (the member's group)",
        f.member.room_id().escape_debug(),
        f.member.persona().escape_debug(),
        f.floor,
        f.epoch
    )
}

/// `vta room-floors list`.
pub async fn run_list(config_path: Option<PathBuf>) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let groups = cs.keyspace(crate::keyspaces::ROOM_GROUPS)?;
    let (found, unread) = room_groups::stranding_floors(&groups).await?;
    for f in &found {
        println!("{}", describe(f));
    }
    if found.is_empty() {
        println!("No member's epoch floor is at or above the epoch its group is at.");
    }
    for (m, e) in &unread {
        eprintln!(
            "Not read: {} in {}: {}",
            m.persona().escape_debug(),
            m.room_id().escape_debug(),
            e.to_string().escape_debug()
        );
    }
    if !unread.is_empty() {
        return Err(format!("{} group(s) could not be read", unread.len()).into());
    }
    Ok(())
}

fn warning(to: u32) -> String {
    let forgets = if to == 0 {
        "This VTA forgets the floor. If the room's administrator did prune the room, the VTA \
         does not know it until it hears so from the host again, and until then it keeps and \
         uses any older key link it is sent."
            .to_string()
    } else {
        format!(
            "The floor becomes {to}. If the room's administrator pruned higher, this VTA does not \
             know it until it hears so from the host again, and until then it keeps and uses any \
             key link above {to} it is sent. Nothing at or below {to} comes back."
        )
    };
    format!(
        "Warning: a floor is what makes this VTA forget old room keys, and lowering it gives that \
         up.\n- {forgets}\n- The key links the floor discarded are not restored: only a host that \
         still has them can serve them. Earlier memberships it discarded are lost for good.\n- If this \
         VTA was behind the room when it was given the floor, it may be the administrator's own: \
         fetch from the host again as soon as the VTA runs."
    )
}

/// `vta room-floors repair --room <did> --member <did> [--to <epoch>] --reason <text> [--yes]`.
pub async fn run_repair(
    config_path: Option<PathBuf>,
    room: String,
    member: String,
    to: u32,
    reason: String,
    yes: bool,
) -> CliResult {
    if reason.trim().is_empty() {
        return Err("--reason is empty: say why, for the audit row".into());
    }
    let member = Member::new(&room, &member)?;
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let groups = cs.keyspace(crate::keyspaces::ROOM_GROUPS)?;
    let found = room_groups::check_floor_repair(&groups, &member, to).await?;
    println!("{}\n\n{}", describe(&found), warning(to));
    if !yes {
        if !std::io::stdin().is_terminal() {
            return Err("nothing was changed: no terminal to ask at; add --yes".into());
        }
        eprint!("Lower the floor to {to}? [y/N] ");
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            return Err("nothing was changed".into());
        }
    }

    let sink = cs.audit_sink()?;
    let detail = format!(
        "member={}; floor={}; to={to}; groupEpoch={}; reason={reason}",
        member.persona(),
        found.floor,
        found.epoch
    );
    let audited = |outcome: &'static str| {
        vta_audit::record_with_detail(
            &sink,
            REPAIRED_ACTION,
            BREAK_GLASS_ACTOR,
            Some(member.room_id()),
            outcome,
            Some(BREAK_GLASS_CHANNEL),
            None,
            Some(&detail),
        )
    };
    // On record, and on disk, before the floor is lowered.
    audited("pending").await?;
    cs.persist().await?;
    let result = room_groups::repair_floor(&groups, &found, to).await;
    let row = audited(if result.is_ok() { "success" } else { "failure" }).await;
    cs.persist().await?;
    result?;
    if let Err(e) = row {
        eprintln!("Warning: the floor was lowered, but only its start is in the audit log: {e}");
    }
    println!(
        "\nDone. The member reads from epoch {} on. Start the VTA, then fetch the older key \
         links, and the room's own floor if it has one, from the room's host:\n  \
         pnm rooms keys backfill --room {} --host-did <host DID>",
        found.epoch,
        member.room_id().escape_debug()
    );
    Ok(())
}
