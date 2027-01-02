//! `pnm rooms …` dispatch — thin shim over the shared room commands.
//!
//! The implementations live in `vta_cli_common::commands::rooms`; this maps the
//! parsed subcommand onto them and supplies the one thing the shared layer
//! cannot obtain for itself: the operator's own signing identity.
//!
//! # Why the signer comes from the stored session
//!
//! A room request is signed by the party the presentation was minted **for**,
//! and the VTA mints for the DID the client authenticated as. `VtaClient` does
//! not expose its signing key — correctly; it is held in the session store —
//! so the identity is read from the same place authentication reads it. Taking
//! it from anywhere else would produce a presentation bound to one DID and a
//! signature by another, which the host refuses and which reads as a
//! credential problem rather than a wiring one.

use vta_cli_common::commands::rooms::{self, RoomSigner, RoomTarget};
use vta_cli_common::commands::rooms_custody as custody;
use vta_sdk::client::VtaClient;

use crate::cli::{
    RoomCommands, RoomFileCommands, RoomKeysCommands, RoomNameCommands, RoomOffersCommands,
    RoomOwnerCommands, RoomProfileCommands, RoomRecordsCommands, RoomRetentionCommands,
    RoomSignalDelayCommands,
};

/// The operator's DID and key, from the session this CLI authenticates with.
fn signer(keyring_key: &str) -> Result<vta_sdk::session::SessionInfo, Box<dyn std::error::Error>> {
    crate::auth::loaded_session(keyring_key).ok_or_else(|| -> Box<dyn std::error::Error> {
        "not authenticated — run `pnm setup` first. A room request is signed by the \
         DID your VTA minted the presentation for, so this needs your session."
            .into()
    })
}

/// `rooms read`'s `--limit`, `--pages` and `--cursor` read the head of a conversation, and
/// mean nothing beside named keys. Clap cannot refuse them there (`keys` conflicts with
/// `--newest`, which suppresses `requires`), so this does, naming the command meant.
pub(crate) fn read_newest_flags(
    newest: bool,
    limit: Option<usize>,
    pages: Option<u64>,
    cursor: Option<&str>,
) -> Result<(), String> {
    if newest || (limit.is_none() && pages.is_none() && cursor.is_none()) {
        return Ok(());
    }
    Err(
        "`--limit`, `--pages` and `--cursor` read the newest records of a conversation, not \
         named keys. Drop the keys and add --newest, e.g.\n  pnm rooms read --newest \
         --limit 20 --room <room-did> --host-did <host-did>"
            .into(),
    )
}

pub(crate) async fn run(
    client: &VtaClient,
    keyring_key: &str,
    command: RoomCommands,
) -> Result<(), Box<dyn std::error::Error>> {
    // Sealing and opening locally need no host and no signing identity of their
    // own: the VTA is the only party, and the client is already authenticated to it.
    let command = match command {
        RoomCommands::File {
            command:
                RoomFileCommands::Seal {
                    path,
                    room_id,
                    out,
                    pad,
                },
        } => return rooms::cmd_rooms_file_seal(client, &room_id, &path, &out, pad).await,
        RoomCommands::File {
            command: RoomFileCommands::Open { dir, room_id, out },
        } => return rooms::cmd_rooms_file_open(client, &room_id, &dir, &out).await,
        // Retiring is a call to this VTA alone, like the owner's group verbs.
        RoomCommands::Retire {
            room_id,
            signing_key_id,
            hosts,
            reason,
            yes,
        } => {
            return rooms::cmd_rooms_owner_retire(
                client,
                &room_id,
                &signing_key_id,
                &hosts,
                reason.as_deref(),
                yes,
            )
            .await;
        }
        // The owner's group verbs are calls to this VTA alone: it reaches the host
        // itself, as its principal, so they need no session key of their own.
        RoomCommands::Owner { command } => {
            return match command {
                RoomOwnerCommands::Register {
                    room_id,
                    host_did,
                    owner,
                    visibility,
                    retention_days,
                    retention_policy,
                    chat,
                    signal_delay,
                    tombstone_days,
                    record_days,
                } => {
                    // Remembered before the call: what the operator typed is
                    // what later commands should default to, whatever the
                    // host answers (#2590).
                    crate::rooms_profile::remember(
                        &room_id,
                        crate::rooms_profile::RoomEntry {
                            host_did: Some(host_did.clone()),
                            ..Default::default()
                        },
                        true,
                    );
                    custody::cmd_rooms_owner_register(
                        client,
                        &room_id,
                        &host_did,
                        &owner,
                        &visibility,
                        retention_days,
                        retention_policy.as_deref(),
                        custody::RoomSettings {
                            chat,
                            signal_delay: signal_delay.as_deref(),
                            tombstone_days,
                            record_days,
                        },
                    )
                    .await
                }
                RoomOwnerCommands::Invite {
                    room_id,
                    signing_key,
                    subject,
                    valid_until,
                    valid_for,
                    out,
                } => {
                    let until = custody::validity(valid_until.as_deref(), valid_for.as_deref())?;
                    custody::cmd_rooms_owner_invite(
                        client,
                        &room_id,
                        &signing_key,
                        &subject,
                        until,
                        &out,
                    )
                    .await
                }
                RoomOwnerCommands::IssueMembership {
                    room_id,
                    signing_key,
                    subject,
                    valid_until,
                    valid_for,
                    out,
                    store,
                } => {
                    let until = custody::validity(valid_until.as_deref(), valid_for.as_deref())?;
                    custody::cmd_rooms_owner_issue_membership(
                        client,
                        &room_id,
                        &signing_key,
                        &subject,
                        until,
                        custody::IssuedOutput {
                            out: out.as_deref(),
                            store,
                        },
                    )
                    .await
                }
                RoomOwnerCommands::IssueAuthority {
                    room_id,
                    signing_key,
                    subject,
                    actions,
                    valid_until,
                    valid_for,
                    out,
                    store,
                } => {
                    let until = custody::validity(valid_until.as_deref(), valid_for.as_deref())?;
                    custody::cmd_rooms_owner_issue_authority(
                        client,
                        &room_id,
                        &signing_key,
                        &subject,
                        &actions,
                        until,
                        custody::IssuedOutput {
                            out: out.as_deref(),
                            store,
                        },
                    )
                    .await
                }
                RoomOwnerCommands::GroupCreate {
                    room_id,
                    signing_key,
                    member,
                } => {
                    rooms::cmd_rooms_owner_group_create(
                        client,
                        &room_id,
                        &signing_key,
                        Some(&member),
                    )
                    .await
                }
                RoomOwnerCommands::GroupAdd {
                    room_id,
                    host_did,
                    member,
                    key_package,
                    reason,
                    out,
                } => {
                    rooms::cmd_rooms_owner_group_add(
                        client,
                        &room_id,
                        &host_did,
                        &member,
                        &key_package,
                        reason.as_deref(),
                        &out,
                    )
                    .await
                }
                RoomOwnerCommands::GroupRemove {
                    room_id,
                    host_did,
                    member,
                    signing_key_id,
                    mirrors,
                    until,
                    reason,
                } => {
                    rooms::cmd_rooms_owner_group_remove(
                        client,
                        &room_id,
                        &host_did,
                        &member,
                        signing_key_id.as_deref(),
                        &mirrors,
                        until,
                        reason.as_deref(),
                    )
                    .await
                }
                RoomOwnerCommands::Revoke {
                    room_id,
                    signing_key_id,
                    hosts,
                    subjects,
                    credentials,
                    reset,
                    until,
                    reason,
                } => {
                    rooms::cmd_rooms_owner_revoke(
                        client,
                        &room_id,
                        &signing_key_id,
                        &hosts,
                        &subjects,
                        &credentials,
                        reset,
                        until,
                        reason.as_deref(),
                    )
                    .await
                }
                RoomOwnerCommands::GroupRenew {
                    room_id,
                    host_did,
                    reason,
                } => {
                    rooms::cmd_rooms_owner_group_renew(
                        client,
                        &room_id,
                        &host_did,
                        reason.as_deref(),
                    )
                    .await
                }
            };
        }
        // A community's offers: this VTA signs each request as the member and this
        // client only carries it, so no session key of its own is used.
        RoomCommands::Offers { command } => {
            return match command {
                RoomOffersCommands::List {
                    vtc,
                    vtc_did,
                    member,
                } => {
                    rooms::cmd_rooms_offers_list(
                        client,
                        rooms::OfferTarget {
                            vtc_url: &vtc,
                            vtc_did: &vtc_did,
                            member: &member,
                        },
                    )
                    .await
                }
                RoomOffersCommands::Accept {
                    room_id,
                    vtc,
                    vtc_did,
                    member,
                    key_package,
                } => {
                    let accepted = rooms::cmd_rooms_offers_accept(
                        client,
                        rooms::OfferTarget {
                            vtc_url: &vtc,
                            vtc_did: &vtc_did,
                            member: &member,
                        },
                        &room_id,
                        key_package.as_deref(),
                    )
                    .await;
                    // A community's room is hosted by the community itself
                    // (#2590).
                    if accepted.is_ok() {
                        crate::rooms_profile::remember(
                            &room_id,
                            crate::rooms_profile::RoomEntry {
                                host: Some(vtc.clone()),
                                host_did: Some(vtc_did.clone()),
                                signing_key_id: None,
                            },
                            true,
                        );
                    }
                    accepted
                }
                RoomOffersCommands::Renew {
                    room_id,
                    vtc,
                    vtc_did,
                    member,
                } => {
                    rooms::cmd_rooms_offers_renew(
                        client,
                        rooms::OfferTarget {
                            vtc_url: &vtc,
                            vtc_did: &vtc_did,
                            member: &member,
                        },
                        &room_id,
                    )
                    .await
                }
            };
        }
        // The room's profile: calls to this VTA alone, which reaches the host as the member.
        RoomCommands::Profile { command } => {
            return match command {
                RoomProfileCommands::Show {
                    room_id,
                    host_did,
                    member,
                } => {
                    custody::cmd_rooms_profile_show(client, &room_id, &host_did, member.as_deref())
                        .await
                }
                RoomProfileCommands::Set {
                    room_id,
                    host_did,
                    name,
                    description,
                    no_description,
                    tags,
                    no_tags,
                    emoji,
                    no_emoji,
                    record_members,
                    no_record_members,
                    replace,
                    member,
                } => {
                    custody::cmd_rooms_profile_set(
                        client,
                        &room_id,
                        &host_did,
                        custody::ProfileEdit {
                            name,
                            description: match (description, no_description) {
                                (_, true) => custody::Change::Drop,
                                (Some(d), false) => custody::Change::Set(d),
                                (None, false) => custody::Change::Keep,
                            },
                            tags: match (tags.is_empty(), no_tags) {
                                (_, true) => custody::Change::Drop,
                                (false, false) => custody::Change::Set(tags),
                                (true, false) => custody::Change::Keep,
                            },
                            emoji: match (emoji, no_emoji) {
                                (_, true) => custody::Change::Drop,
                                (Some(e), false) => custody::Change::Set(e),
                                (None, false) => custody::Change::Keep,
                            },
                            record_members: match (record_members.is_empty(), no_record_members) {
                                (_, true) => custody::Change::Drop,
                                (false, false) => custody::Change::Set(
                                    record_members
                                        .into_iter()
                                        .map(|m| m.trim().to_string())
                                        .filter(|m| !m.is_empty())
                                        .collect(),
                                ),
                                (true, false) => custody::Change::Keep,
                            },
                        },
                        member.as_deref(),
                        replace,
                    )
                    .await
                }
                RoomProfileCommands::Clear {
                    room_id,
                    host_did,
                    member,
                } => {
                    custody::cmd_rooms_profile_clear(client, &room_id, &host_did, member.as_deref())
                        .await
                }
            };
        }
        RoomCommands::Memberships {
            vtc,
            vtc_did,
            member,
        } => {
            return rooms::cmd_rooms_memberships(
                client,
                rooms::OfferTarget {
                    vtc_url: &vtc,
                    vtc_did: &vtc_did,
                    member: &member,
                },
            )
            .await;
        }
        // The key holder's verbs are calls to this VTA alone, all but one: fetching
        // commits from a host signs a request there, so it needs the session below.
        RoomCommands::Keys { command } => match command {
            RoomKeysCommands::KeyPackage {
                room_id,
                invitation,
                out,
            } => {
                return custody::cmd_rooms_keys_key_package(client, &room_id, &invitation, &out)
                    .await;
            }
            RoomKeysCommands::Welcome {
                room_id,
                invitation,
                welcome,
            } => {
                let joined =
                    custody::cmd_rooms_keys_welcome(client, &room_id, &invitation, &welcome).await;
                if joined.is_ok() {
                    // The room just joined is the one the next command means
                    // (#2590); its host is learned from `rooms use`.
                    crate::rooms_profile::remember(&room_id, Default::default(), true);
                }
                return joined;
            }
            RoomKeysCommands::Commit {
                room_id,
                commit: Some(commit),
                epoch,
                ..
            } => {
                let epoch = epoch.ok_or("--commit needs --epoch: the room epoch it produces")?;
                return custody::cmd_rooms_keys_commit_file(client, &room_id, &commit, epoch).await;
            }
            RoomKeysCommands::Backfill { room_id, host_did } => {
                return custody::cmd_rooms_keys_backfill(client, &room_id, &host_did).await;
            }
            RoomKeysCommands::List { host_did } => {
                return custody::cmd_rooms_keys_list_named(client, host_did.as_deref()).await;
            }
            RoomKeysCommands::MarkRead {
                room_id,
                member,
                version,
                created_at,
                unread,
            } => {
                return custody::cmd_rooms_keys_mark_read(
                    client,
                    &room_id,
                    &member,
                    version.unwrap_or(0),
                    created_at.as_deref(),
                    unread,
                )
                .await;
            }
            RoomKeysCommands::Label {
                room_id,
                member,
                label,
                description,
                notes,
                tags,
                remove_label,
                remove_description,
                remove_notes,
                remove_tags,
            } => {
                let edit = vta_sdk::client::RoomLabelEdit {
                    label,
                    description,
                    notes,
                    tags: (!tags.is_empty()).then_some(tags),
                    remove_label,
                    remove_description,
                    remove_notes,
                    remove_tags,
                };
                return custody::cmd_rooms_keys_label(client, &room_id, &member, &edit).await;
            }
            command @ RoomKeysCommands::Commit { .. } => RoomCommands::Keys { command },
        },
        other => other,
    };

    let session = signer(keyring_key)?;
    // Room hosts are addressed through `vtc-client`, which signs as a did:key
    // alone; a post-quantum session's did:peer would sign there with its
    // Ed25519 key under a did:key that is not its DID. Refuse, rather than
    // send what the host refuses.
    if crate::auth::store().is_post_quantum(keyring_key) {
        return Err(format!(
            "`pnm rooms` cannot yet sign as a post-quantum session ({}): room hosts are \
             reached through a did:key signer. Use a did:key session for rooms for now.",
            session.client_did
        )
        .into());
    }
    let signer = RoomSigner {
        did: &session.client_did,
        key_multibase: &session.private_key_multibase,
    };

    match command {
        RoomCommands::Use { .. } => unreachable!("`rooms use` is handled before authenticating"),
        RoomCommands::File { command } => match command {
            RoomFileCommands::Put {
                path,
                room_id,
                host,
                host_did,
                title,
                description,
                tags,
                pad,
            } => {
                rooms::cmd_rooms_file_put(
                    client,
                    RoomTarget {
                        host_url: &host,
                        host_did: host_did.as_deref(),
                        room_id: &room_id,
                    },
                    &path,
                    title,
                    description,
                    tags,
                    pad,
                )
                .await
            }
            RoomFileCommands::Get {
                key,
                room_id,
                host,
                host_did,
                out,
            } => {
                rooms::cmd_rooms_file_get(
                    client,
                    RoomTarget {
                        host_url: &host,
                        host_did: host_did.as_deref(),
                        room_id: &room_id,
                    },
                    &key,
                    out.as_deref(),
                )
                .await
            }
            RoomFileCommands::Seal { .. } | RoomFileCommands::Open { .. } => {
                unreachable!("local file commands are dispatched before the signer is read")
            }
        },
        RoomCommands::List {
            room_id,
            host,
            host_did,
            prefix,
            since_version,
            limit,
            newest,
            pages,
            cursor,
            before_version,
        } => {
            let target = RoomTarget {
                host_url: &host,
                host_did: host_did.as_deref(),
                room_id: &room_id,
            };
            if newest {
                rooms::cmd_rooms_list_newest(
                    client,
                    target,
                    rooms::NewestPage {
                        prefix: prefix.as_deref(),
                        since_version,
                        limit,
                        pages,
                        cursor: cursor.as_deref(),
                        before_version,
                    },
                )
                .await
            } else {
                rooms::cmd_rooms_list(client, target, prefix.as_deref(), since_version, limit).await
            }
        }
        RoomCommands::Read {
            keys,
            newest,
            limit,
            pages,
            cursor,
            before_version,
            room_id,
            host,
            host_did,
        } => {
            read_newest_flags(newest, limit, pages, cursor.as_deref())?;
            let target = RoomTarget {
                // Unused by `read`, which reaches the host through the VTA; named in the
                // command a `--newest` read prints for the page before.
                host_url: host
                    .as_deref()
                    .unwrap_or(if newest { "<the host's URL>" } else { "" }),
                host_did: Some(&host_did),
                room_id: &room_id,
            };
            if newest {
                rooms::cmd_rooms_read_newest(
                    client,
                    target,
                    rooms::NewestPage {
                        limit,
                        pages,
                        cursor: cursor.as_deref(),
                        before_version,
                        ..Default::default()
                    },
                )
                .await
            } else {
                rooms::cmd_rooms_read(client, target, &keys).await
            }
        }
        RoomCommands::Get {
            key,
            room_id,
            host,
            host_did,
        } => {
            rooms::cmd_rooms_get(
                client,
                RoomTarget {
                    host_url: &host,
                    host_did: host_did.as_deref(),
                    room_id: &room_id,
                },
                &key,
            )
            .await
        }
        RoomCommands::Put {
            key,
            body,
            room_id,
            host,
            host_did,
            title,
            expected_version,
            basis,
            confidence,
            cite_records,
            cite_credentials,
            purposes,
            use_note,
            valid_until,
            kind,
            reply_to,
            react,
            to,
        } => {
            // A reaction is a record of kind `reaction` answering the record reacted to,
            // its body the reaction.
            let (body, thread) = match react {
                Some(value) => (
                    value,
                    rooms::RecordThread {
                        kind: Some("reaction".into()),
                        reply_to: to,
                    },
                ),
                None => (
                    body.ok_or("a record body is required unless --react is given")?,
                    rooms::RecordThread { kind, reply_to },
                ),
            };
            // `declared` unless named: what the operator typed is their own statement, which
            // is what a client relaying its member's words writes (`SealedRecordBody`).
            let (basis, basis_named) = match basis.as_deref() {
                None => (Some(rooms::RecordBasis::Declared), false),
                Some("unstated") => (None, true),
                Some(b) => (Some(b.parse::<rooms::RecordBasis>()?), true),
            };
            rooms::cmd_rooms_put(
                client,
                RoomTarget {
                    host_url: &host,
                    host_did: host_did.as_deref(),
                    room_id: &room_id,
                },
                &key,
                title,
                body,
                expected_version,
                rooms::RecordProvenance {
                    basis,
                    basis_named,
                    confidence,
                    cite_records,
                    cite_credentials,
                    purposes,
                    use_note,
                    valid_until,
                },
                thread,
            )
            .await
        }
        RoomCommands::Curate {
            key,
            room_id,
            host,
            host_did,
            status,
            pin,
            unpin,
            reason,
        } => {
            let pinned = rooms::pinned_from_flags(pin, unpin);
            rooms::cmd_rooms_curate(
                client,
                RoomTarget {
                    host_url: &host,
                    host_did: host_did.as_deref(),
                    room_id: &room_id,
                },
                &key,
                status,
                pinned,
                reason,
            )
            .await
        }
        RoomCommands::Renew {
            epoch,
            room_id,
            host,
            host_did,
            reason,
        } => {
            rooms::cmd_rooms_renew(
                client,
                RoomTarget {
                    host_url: &host,
                    host_did: host_did.as_deref(),
                    room_id: &room_id,
                },
                signer,
                epoch,
                reason,
            )
            .await
        }
        RoomCommands::Watch {
            room_ids,
            host,
            host_did,
            member,
            via_host,
            address,
            since,
            lease,
            cancel,
            live,
        } => {
            let lease_secs = lease
                .as_deref()
                .map(vta_cli_common::duration::parse_duration_secs)
                .transpose()?;
            if !via_host {
                let req = rooms::WatchThroughVta {
                    host_did: &host_did,
                    room_ids: &room_ids,
                    member: member.as_deref(),
                    host_url: host.as_deref(),
                    since,
                    lease_secs,
                    cancel,
                };
                if live {
                    return rooms::cmd_rooms_watch_live(client, req, session.vta_did.as_deref())
                        .await;
                }
                return rooms::cmd_rooms_watch(client, req).await;
            }
            let [room_id] = room_ids.as_slice() else {
                return Err("--via-host watches one room: name one --room".into());
            };
            let (Some(host), Some(address)) = (host, address) else {
                return Err("--via-host needs --host and --address".into());
            };
            rooms::cmd_rooms_watch_via_host(
                client,
                RoomTarget {
                    host_url: &host,
                    host_did: Some(&host_did),
                    room_id,
                },
                signer,
                session.vta_did.as_deref(),
                &address,
                since,
                lease_secs,
                cancel,
            )
            .await
        }
        RoomCommands::Name { command } => {
            let (name, room_id, host, host_did) = match command {
                RoomNameCommands::Set {
                    name,
                    room_id,
                    host,
                    host_did,
                } => (name, room_id, host, host_did),
                // An empty name withdraws it (`MemberName`).
                RoomNameCommands::Clear {
                    room_id,
                    host,
                    host_did,
                } => (String::new(), room_id, host, host_did),
            };
            rooms::cmd_rooms_name_set(
                client,
                RoomTarget {
                    host_url: &host,
                    host_did: host_did.as_deref(),
                    room_id: &room_id,
                },
                &name,
            )
            .await
        }
        RoomCommands::Prune {
            room_id,
            host,
            host_did,
            before_epoch,
            reason,
            yes,
        } => {
            rooms::cmd_rooms_prune(
                client,
                RoomTarget {
                    host_url: &host,
                    host_did: host_did.as_deref(),
                    room_id: &room_id,
                },
                signer,
                before_epoch,
                reason,
                yes,
            )
            .await
        }
        RoomCommands::Records { command } => match command {
            RoomRecordsCommands::Prune {
                room_id,
                host,
                host_did,
                kinds,
                reason,
                dry_run,
                yes,
            } => {
                rooms::cmd_rooms_records_prune(
                    client,
                    RoomTarget {
                        host_url: &host,
                        host_did: host_did.as_deref(),
                        room_id: &room_id,
                    },
                    signer,
                    kinds,
                    reason,
                    dry_run,
                    yes,
                )
                .await
            }
            RoomRecordsCommands::Retention { command } => match command {
                RoomRetentionCommands::Show {
                    room_id,
                    host,
                    host_did,
                } => {
                    rooms::cmd_rooms_retention_show(
                        client,
                        RoomTarget {
                            host_url: &host,
                            host_did: host_did.as_deref(),
                            room_id: &room_id,
                        },
                        signer,
                    )
                    .await
                }
                RoomRetentionCommands::Set {
                    room_id,
                    host,
                    host_did,
                    tombstone_days,
                    record_days,
                    clear,
                    reason,
                } => {
                    rooms::cmd_rooms_retention_set(
                        client,
                        RoomTarget {
                            host_url: &host,
                            host_did: host_did.as_deref(),
                            room_id: &room_id,
                        },
                        signer,
                        tombstone_days,
                        record_days,
                        clear,
                        reason,
                    )
                    .await
                }
            },
        },
        RoomCommands::SignalDelay { command } => match command {
            RoomSignalDelayCommands::Show {
                room_id,
                host,
                host_did,
            } => {
                rooms::cmd_rooms_signal_delay_show(
                    client,
                    RoomTarget {
                        host_url: &host,
                        host_did: host_did.as_deref(),
                        room_id: &room_id,
                    },
                    signer,
                )
                .await
            }
            RoomSignalDelayCommands::Set {
                room_id,
                host,
                host_did,
                none,
                randomised: _,
                reason,
            } => {
                rooms::cmd_rooms_signal_delay_set(
                    client,
                    RoomTarget {
                        host_url: &host,
                        host_did: host_did.as_deref(),
                        room_id: &room_id,
                    },
                    signer,
                    if none { "none" } else { "randomised" },
                    reason,
                )
                .await
            }
        },
        RoomCommands::Keys { command } => match command {
            RoomKeysCommands::Commit {
                room_id,
                host: Some(host),
                host_did,
                ..
            } => {
                custody::cmd_rooms_keys_commit_from_host(
                    client,
                    RoomTarget {
                        host_url: &host,
                        host_did: host_did.as_deref(),
                        room_id: &room_id,
                    },
                )
                .await
            }
            RoomKeysCommands::Commit { .. } => {
                Err("pass --host <url> to fetch the commits, or --commit <file> --epoch <n>".into())
            }
            _ => unreachable!("the key holder's local verbs are answered above"),
        },
        RoomCommands::Retire { .. } => {
            unreachable!("retiring a room is answered above, before the session is read")
        }
        RoomCommands::Owner { .. } => {
            unreachable!("the owner's group verbs are answered above, before the session is read")
        }
        RoomCommands::Offers { .. } | RoomCommands::Memberships { .. } => {
            unreachable!("the offer verbs are answered above, before the session is read")
        }
        RoomCommands::Profile { .. } => {
            unreachable!("the profile verbs are answered above, before the session is read")
        }
        RoomCommands::Create {
            room_id,
            host,
            host_did,
            visibility,
            retention_days,
        } => {
            rooms::cmd_rooms_create(
                RoomTarget {
                    host_url: &host,
                    host_did: host_did.as_deref(),
                    room_id: &room_id,
                },
                signer,
                &visibility,
                retention_days,
            )
            .await
        }
    }
}
