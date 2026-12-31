//! `vta room-floors …`: find and repair a room epoch floor that keeps a member from reading
//! what it writes (`operations::room_groups::floor_repair`).
//!
//! Offline, with the VTA stopped, as every `vta` surface that opens the store: whoever holds
//! the filesystem holds this, and fjall's file lock refuses it while the VTA is up. `repair`
//! is refused on a sealed VTA. Not for TEE deployments, whose store cannot be opened here.

use std::io::IsTerminal as _;
use std::path::PathBuf;

use vti_common::own_text;
use vti_common::terminal::{OwnText, print_own};

use crate::cli_store::{BREAK_GLASS_ACTOR, BREAK_GLASS_CHANNEL, CliStore};
use crate::config::AppConfig;
use crate::operations::room_groups::{self, Member, StrandingFloor};

type CliResult = Result<(), Box<dyn std::error::Error>>;

/// The audit action of a repair: `pending` before it, then what became of it.
const REPAIRED_ACTION: &str = "rooms.keys.floorRepaired";

fn describe(f: &StrandingFloor) -> OwnText {
    let more = match f.removed_at {
        Some(epoch) if f.may_be_the_rooms() => own_text!(
            "\n  removed: at epoch {epoch}; the floor may be the room administrator's and is not \
             repaired"
        ),
        Some(epoch) => own_text!(
            "\n  removed: at epoch {epoch}; no room reaches such a floor, but that of a removed \
             member is not repaired"
        ),
        None if f.may_be_behind() => own_text!(
            "\n  The member may only be behind its room. Catch up first, with the VTA running, \
             and look again:\n    pnm rooms keys commit --room {} --host <host URL> \
             --host-did <host DID>\n  If the host refuses it under its right DID, the member may have been removed: ask the room's administrator before a \
             repair.",
            f.member.room_id().escape_debug()
        ),
        None => own_text!(
            "\n  No room reaches such a floor. If the member may have been removed from the \
             room, ask the room's administrator before a repair."
        ),
    };
    let mut out = own_text!(
        "room:    {}\n  member:  {}\n  floor:   {}\n  epoch:   {} (the member's group)",
        f.member.room_id().escape_debug(),
        f.member.persona().escape_debug(),
        f.floor,
        f.epoch
    );
    out.add(&more);
    out
}

/// `vta room-floors list`.
pub async fn run_list(config_path: Option<PathBuf>) -> CliResult {
    let config = AppConfig::load(config_path)?;
    let cs = CliStore::open(&config).await?;
    let groups = cs.keyspace(crate::keyspaces::ROOM_GROUPS)?;
    let (found, unread) = room_groups::stranding_floors(&groups).await?;
    for f in &found {
        print_own(&describe(f));
    }
    if found.is_empty() {
        println!("No member's epoch floor is above the epoch its group is at.");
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

fn warning(found: &StrandingFloor, to: u32) -> OwnText {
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
    let whose = if found.may_be_the_rooms() {
        "If this VTA was behind the room when it was given the floor, it may be the \
         administrator's own: fetch from the host again as soon as the VTA runs."
    } else {
        "If the member may have been removed from the room, ask the room's administrator first: \
         this VTA does not know of a removal it has not heard of."
    };
    own_text!(
        "Warning: a floor is what makes this VTA forget old room keys, and lowering it gives that \
         up.\n- {forgets}\n- The key links the floor discarded are not restored: only a host that \
         still has them can serve them. Earlier memberships it discarded are lost for good.\n- {whose}"
    )
}

/// What to do once the floor is lowered.
fn done(found: &StrandingFloor) -> OwnText {
    own_text!(
        "\nDone. The member reads from epoch {} on. Start the VTA, then fetch the older key \
         links, and the room's own floor if it has one, from the room's host:\n  \
         pnm rooms keys backfill --room {} --host-did <host DID>",
        found.epoch,
        found.member.room_id().escape_debug()
    )
}

/// Put one step of a repair on record, and on disk.
async fn audit(
    cs: &CliStore,
    found: &StrandingFloor,
    to: u32,
    reason: &str,
    outcome: &str,
) -> CliResult {
    let detail = format!(
        "member={}; floor={}; to={to}; groupEpoch={}; reason={reason}",
        found.member.persona(),
        found.floor,
        found.epoch
    );
    vta_audit::record_with_detail(
        &cs.audit_sink()?,
        REPAIRED_ACTION,
        BREAK_GLASS_ACTOR,
        Some(found.member.room_id()),
        outcome,
        Some(BREAK_GLASS_CHANNEL),
        None,
        Some(&detail),
    )
    .await?;
    Ok(cs.persist().await?)
}

/// Lower the floor `found` to `to`, on record before and after.
async fn repair(cs: &CliStore, found: &StrandingFloor, to: u32, reason: &str) -> CliResult {
    let groups = cs.keyspace(crate::keyspaces::ROOM_GROUPS)?;
    // On record, and on disk, before the floor is lowered.
    audit(cs, found, to, reason, "pending").await?;
    let result = room_groups::repair_floor(&groups, found, to).await;
    let outcome = if result.is_ok() { "success" } else { "failure" };
    let row = audit(cs, found, to, reason, outcome).await;
    cs.persist().await?;
    result?;
    if let Err(e) = row {
        eprintln!("Warning: the floor was lowered, but only its start is in the audit log: {e}");
    }
    Ok(())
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
    print_own(&describe(&found));
    println!();
    print_own(&warning(&found, to));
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

    repair(&cs, &found, to, &reason).await?;
    print_own(&done(&found));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::Future as _;
    use std::task::Poll;
    use vti_common::config::StoreConfig;
    use vti_common::store::Store;
    use vti_rooms::mls::RoomGroup;

    const ROOM: &str = "did:webvh:example.com:rooms:northwind";
    const ALICE: &str = "did:key:zAlice";

    fn open(dir: &std::path::Path) -> CliStore {
        let store = Store::open(&StoreConfig {
            data_dir: dir.to_path_buf(),
        })
        .unwrap()
        .with_layouts(crate::keyspaces::layouts::LAYOUTS);
        CliStore::from_store(store, Some([7; 32])).unwrap()
    }

    async fn outcomes(cs: &CliStore) -> Vec<String> {
        let ks = cs.keyspace(crate::keyspaces::AUDIT).unwrap();
        let mut out = Vec::new();
        for (_, value) in ks.prefix_iter_raw("log:").await.unwrap() {
            if let Ok(env) = serde_json::from_slice::<vta_audit::VtaAuditEnvelope>(&value)
                && let vta_audit::VtaAuditEvent::VtaOperation(op) = env.event
                && op.action == REPAIRED_ACTION
            {
                out.push(op.outcome);
            }
        }
        out.sort();
        out
    }

    /// On a terminal every line is ours, so none has the mark of a value's further line, and the
    /// commands can be copied. A line break in a DID starts no line.
    #[test]
    fn what_is_printed_has_no_marked_line() {
        let floor = |member, floor, removed_at| StrandingFloor {
            member,
            floor,
            epoch: 3,
            removed_at,
        };
        let alice = || Member::new(ROOM, ALICE).unwrap();
        let behind = floor(alice(), 5, None);
        assert!(behind.may_be_behind());
        for text in [describe(&behind), done(&behind)] {
            vti_common::terminal::commands_can_be_copied(&text.to_print(true));
        }
        for found in [
            behind,
            floor(alice(), u32::MAX, None),
            floor(alice(), 5, Some(3)),
            floor(alice(), u32::MAX, Some(3)),
        ] {
            for text in [
                describe(&found),
                warning(&found, 0),
                warning(&found, 4),
                done(&found),
            ] {
                let text = text.to_print(true);
                assert!(!text.contains("  | "), "{text}");
            }
        }
    }

    /// A stop after the repair was announced and before the floor was written: the attempt is
    /// on record, the floor is as it was, and the repair can be made again.
    #[tokio::test]
    async fn a_stop_before_the_write_leaves_the_attempt_on_record_and_the_floor_alone() {
        let dir = tempfile::tempdir().unwrap();
        let alice = Member::new(ROOM, ALICE).unwrap();
        {
            let cs = open(dir.path());
            let groups = cs.keyspace(crate::keyspaces::ROOM_GROUPS).unwrap();
            let record = room_groups::RoomGroupRecord {
                snapshot: RoomGroup::create(ALICE).unwrap().snapshot().unwrap(),
                member_did: ALICE.into(),
                links: Vec::new(),
                updated_at: 0,
            };
            let key = format!("room-group/{ROOM}/{ALICE}");
            groups.insert(key, &record).await.unwrap();
            room_groups::apply_epoch_floor(&groups, &alice, u32::MAX, 1)
                .await
                .unwrap();
            let found = room_groups::check_floor_repair(&groups, &alice, 0)
                .await
                .unwrap();
            // Step by step, and dropped as soon as the attempt is on record.
            let mut run = Box::pin(repair(&cs, &found, 0, "client bug"));
            loop {
                let step = std::future::poll_fn(|cx| Poll::Ready(run.as_mut().poll(cx))).await;
                assert!(step.is_pending(), "it ended with nothing on record");
                let floor = room_groups::epoch_floor(&groups, &alice).await.unwrap();
                let on_record = outcomes(&cs).await;
                if !on_record.is_empty() {
                    assert_eq!((on_record.len(), floor), (1, u32::MAX));
                    break;
                }
                assert_eq!(floor, u32::MAX, "lowered with nothing on record");
            }
        }

        let cs = open(dir.path());
        let groups = cs.keyspace(crate::keyspaces::ROOM_GROUPS).unwrap();
        assert_eq!(outcomes(&cs).await, ["pending"]);
        let floor = || room_groups::epoch_floor(&groups, &alice);
        assert_eq!(floor().await.unwrap(), u32::MAX);
        let found = room_groups::check_floor_repair(&groups, &alice, 0)
            .await
            .unwrap();
        repair(&cs, &found, 0, "client bug").await.unwrap();
        assert_eq!(floor().await.unwrap(), 0);
        assert_eq!(outcomes(&cs).await, ["pending", "pending", "success"]);
    }
}
