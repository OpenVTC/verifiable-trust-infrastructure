# When a writer departs, at a community

**Status:** implemented in the VTC (VTI-VTC-055, VTI-ACL-074 – 079). The VTA's
implementation, which this follows, is
[When a writer departs](acl-writer-departure.md).

An ACL entry, an appointment or a group binding written under an
administrator's authority stands on that administrator. When the
administrator **departs** — it is removed, its entry lapses at `expiresAt`,
or it is withdrawn after being suspended itself — what it wrote must not go
on standing. Each **dependant** is transferred to an adopting administrator
or suspended, in the same atomic write that removes the departing entry.

Code: `vtc-service/src/acl/lineage.rs` (what is recorded),
`acl/departure.rs` (the departure), `acl/suspended.rs` (the sweep, list and
re-establish), `trust_tasks/acl_departure_tasks.rs` (the tasks).

## What is recorded

| Field | Where | Meaning |
|---|---|---|
| `entryId` | ACL entry | Minted at the first write, kept across rewrites and rotations (`acl/swap-key`, a member's key rotation). |
| `version` | ACL entry | Counts up on every write; `acl/suspended/re-establish`'s `expectedVersion`. |
| `writerEntry` | ACL entry | The `entryId` of the administrator the entry is delegated from (`delegated_by`). |
| `delegatorEntry` | resource grant, group grant row | The `entryId` of the appointer, granter or binder. |
| `dependantSuspension` | ACL entry, resource grant | `{departed, departedEntry, cause, suspendedAt, withdrawAfter}` while suspended. |
| `acl-binder:<group>:<binding>` | ACL keyspace | A group binding's binder, once a departure or re-establishment has touched it: who it now stands on, and whether it is suspended or withdrawn. |
| `acl-departure:<uuid>` | ACL keyspace | One row per transfer, suspension, re-establishment and withdrawal, written in the same batch and moved into the audit log as `AclDependant`. |

All new fields are optional and default empty, so rows written before them
read as before. At boot (and after a backup is restored)
`departure::assign_entry_ids` gives every row an `entryId` and records, for
each entry, appointment and grant whose `delegated_by` names a stored entry,
that entry's id. A row whose writer is no longer stored at that point is left
without one and is unaffected.

### Who the writer is

The VTC's entries record their writer as `delegated_by`, and every write
re-judges the whole entry against the writer's authority
(`granting::check_write`). The recorded writer follows `delegated_by`:

- a write that keeps `delegated_by` keeps the writer (and any suspension);
- a write under another administrator's authority makes that administrator
  the writer, and ends a suspension — the entry has been written anew;
- a rotation that re-points `delegated_by` to the same writer's new subject
  keeps both.

VTI-ACL-074 says "An amendment by another writer MUST NOT change that
record; only a transfer does." The VTC does not follow that sentence: its
writes re-delegate (`delegated_by` has meant "the granter it is bounded by"
since the delegation review, vtc-admin-roles.md §6.3), and keeping the first
writer would leave an entry standing on an administrator whose authority no
longer bounds it.

## Departure paths

| Path | Code | Disposition |
|---|---|---|
| `acl/revoke/0.4` `{kind: entry}` | `acl::ops::remove_entry` | Stated: `adopt` (with `adopter`) or `suspend`; `compromised: true` suspends all. No disposition with dependants: `dispositionRequired`. A named adopter with no live, unsuspended administrative entry, or that is the revoked entry or one of its dependants: `adopterNotEntry`. |
| `acl/revoke/0.2` `{kind: entry}` | same | Cannot state one: refused (a conflict naming `acl/revoke/0.4`) when the entry has dependants. |
| A member's removal (`vtc/members/admin-remove`, leaving, a ceremony) | `ceremony::execute` | Suspend all (`revoked`). |
| An unclaimed invitation's withdrawal | `install::ops::invites::withdraw_invite_grant` | Suspend all (`revoked`). |
| `vtc acl remove`, the emergency bootstrap (offline) | `departure::remove_offline` | Suspend all (`revoked`); the events reach the audit log at the daemon's next sweep. Bindings are found by the rows they provisioned. |
| Lapse at `expiresAt` | `suspended::sweep` (every minute, with the admin-action sweeper) | The entry stays (it confers nothing); suspend all (`expired`). |
| Withdrawal of a suspended entry past `withdrawAfter` | same | A member keeps membership and loses the administrative authority; anything else is removed. Its own dependants are suspended (`withdrawn`): the cascade. |
| Withdrawal of a suspended appointment or grant | same | Removed from the entry carrying it. |
| Withdrawal of a suspended binding | same | Its binder record says withdrawn, and the directory's binding is put into removal. |

## Dependants

- **Entries** whose `writerEntry` is the departing entry's id.
- **Appointments** (VTI-VTC-053: a group's, board's or event's organiser,
  host, chair or secretary) and other non-git resource grants (door staff,
  a resource's manager) whose `delegatorEntry` is its id.
- **Group bindings** (`grants`, `role`) it was made under, with the group
  grant rows they provisioned onto members' entries. A suspended binding's
  rows are dropped in the departure's batch and provisioned again when it is
  re-established; a transferred one's rows are re-pointed.

Git rights keep the git namespace's own departed-granter lifecycle
(`git-namespaces.md`) and are not dependants here.

## Who may adopt

The adopter must be a live administrator that confers (not itself suspended,
not standing on a departed writer, not under a cooling-off), and could itself
write the dependant now:

- an entry: `granting::check_write`, the test every `acl/*` write is judged
  by, which also refuses an entry writing itself;
- an appointment or grant: the covering capability at its resource
  (VTI-VTC-053);
- a binding: `vtc.groups.manage` on the group and every capability the
  binding confers, held other than through a group (VTI-DIR-104).

A dependant the adopter could not write is suspended `adopterIneligible`.

## Suspension

A suspended entry confers nothing: `can`, `can_any`, `can_approve` and
`is_administrator` refuse it, so every authority check, approver count and
consent decision does; it cannot sign in (`auth_role_for`), and the
per-request capability checks refuse it with a message naming the departed
writer and the deadline. Its sessions are revoked when it is suspended.
Nothing it holds is removed. A suspended appointment or grant confers nothing
on the entry carrying it.

## Until the sweep

A lapse is a departure at `expiresAt`, but the sweep runs every minute.
Meanwhile every read (`resolve_writers`, through `get_acl_entry`,
`list_acl_entries` and the authority index) marks an entry, appointment,
grant or group grant row whose recorded writer is no longer stored or is past
its expiry, and it confers nothing. One level: a writer merely suspended has
not departed.

## Review on loss of covering authority

VTI-VTC-055: an appointer that keeps its entry but no longer holds the
covering capability puts the appointment under review (`appointment::sweep`,
unchanged), and **while under review it confers nothing**. It is withdrawn
at the review's deadline unless re-adopted. An appointer that departed is the
departure's to handle, not the review's: the review skips suspended
appointments and those whose recorded appointer has departed. The same holds
for the delegation review of entries (`delegation::sweep`,
`on_granter_changed`): an entry with a recorded writer is left to the
departure when its writer goes.

## Appointments on a deleted resource

Deleting a group, board or event withdraws the appointments on it
(`groups`, `badges`, `boards`, `events` handlers) and a member's departure
removes their entry with its appointments; both already held before this
change and are covered by tests.

## Re-establishment and withdrawal

`acl/suspended/list/0.1` lists the suspended dependants the caller could
adopt: entries its act scope covers, appointments and grants whose covering
capability it holds at the resource, bindings on groups it manages; earliest
`withdrawAfter` first, with a cursor bound to the filters.

`acl/suspended/re-establish/0.1` lets such a caller adopt one, unchanged but
for its writer. It is refused for a dependant past its own expiry
(`dependantExpired`), a stale `expectedVersion` (`versionConflict`) and an
adopter that could not write it (`adopterIneligible`). A dependant not
re-established is withdrawn after `withdrawAfter`: 30 days after the
departure, or its own expiry if sooner.

The VTC keeps no revocation records, so `subjectRevoked` is never answered.

## Atomicity

Each departure is one conditional batch in the ACL keyspace: the departing
row, the caller's row, the adopter's row, every dependant's row and every
binder record must be as read; the batch removes (or keeps, for a lapse) the
departing entry, rewrites every dependant, writes the binder records and the
event rows. A changed row writes nothing and the request reads again. An
unreadable ACL row found while looking for dependants refuses the departure
rather than leave one standing. A cascade is a chain of such batches.

The directory's own binding record (its `delegated_by`, for display) is
re-pointed after the batch; provisioning reads the binder record.

## Not done

- `acl/revoke/0.4` `{kind: act}` is not served: it answers with an AclEntry
  0.5, which the VTC does not render. Narrowing stays `acl/revoke/0.2`.
- `acl/suspended/list/0.1` omits `entry` (an AclEntry 0.5) from each item.
- Re-establishment is not raised as a consent action.
- Creator and owner records are not dependants at the VTC.
