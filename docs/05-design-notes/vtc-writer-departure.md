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
| `writerEntry` | ACL entry | The `entryId` of the administrator the entry was first written under; stable until a transfer or re-establishment (below). |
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

The writer is recorded when an entry is first written with administrative
authority — created, or granted authority while it held none — as the entry
of the administrator `delegated_by` names. After that the record is stable
(VTI-ACL-074: "An amendment by another writer MUST NOT change that record;
only a transfer does"):

- every write through the store (`storage::stamp`) carries the stored writer
  record and suspension over, whatever the write itself carries;
- only a transfer (a departure's batch) and a re-establishment change them,
  and both write the row in their own batch;
- `delegated_by` goes on following the latest administrator to write the
  entry, because the VTC re-judges each write against that administrator's
  authority (`granting::check_write`, the delegation review). Departure, the
  read-time check and the confers-nothing gate use the stable record, never
  `delegated_by`.

So another administrator's amendment of an entry leaves the entry depending
on its first writer, and that writer's departure still reaches it.

An entry holding no administrative authority has nothing anybody wrote — its
membership is the member's own — so it is not a dependant, and a departed
writer does not stop it signing in or holding its own appointments.

### A suspended entry is not amended

`acl/grant/0.2` and `acl/update/0.2` refuse to amend a suspended entry. The
0.2 tasks declare no code for it, so the refusal is a conflict whose message
begins `entrySuspended` (the VTA's `acl/update/0.6` declares one). Only
`acl/suspended/re-establish/0.1` lifts a suspension, with its eligibility
check and its event row. Removing the entry (`acl/revoke`) is still allowed.

### Renewal after a lapse

A lapse at `expiresAt` is a departure whether or not the sweep has run. A
write that renews an entry past its expiry (`acl/update` extending
`expiresAt`, an invitation claimed late) first carries out the lapse
(`departure::lapse_if_due`), suspending every dependant `expired`; the
renewal does not revive them. The store refuses any renewal of a lapsed
entry that still has a dependant standing on it (`storage::stamp`), so a
path that does not carry out the lapse itself fails closed until the sweep
has.

## Departure paths

| Path | Code | Disposition |
|---|---|---|
| `acl/revoke/0.4` `{kind: entry}` | `acl::ops::remove_entry` | Stated: `adopt` (with `adopter`) or `suspend`; `compromised: true` suspends all. No disposition with dependants: `dispositionRequired`. A named adopter with no live, unsuspended administrative entry, or that is the revoked entry or one of its dependants: `adopterNotEntry`. |
| `acl/revoke/0.2` `{kind: entry}` | same | Cannot state one: refused (a conflict naming `acl/revoke/0.4`) when the entry has dependants. |
| A member's removal (`vtc/members/admin-remove`, leaving, a ceremony) | `ceremony::execute` | Suspend all (`removed`). |
| An unclaimed invitation's withdrawal | `install::ops::invites::withdraw_invite_grant` | Suspend all (`removed`). |
| `vtc acl remove`, the emergency bootstrap (offline) | `departure::remove_offline` | Suspend all (`removed`); the events reach the audit log at the daemon's next sweep. Bindings are found by the rows they provisioned. |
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
at the review's deadline unless re-adopted. Re-affirming it is that
re-adoption, and records the re-affirming appointer as its `delegatorEntry`
— the one change to the record outside a departure's transfer and
`acl/suspended/re-establish`. An appointer that departed is the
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

A removal that is not a revocation suspends `removed` (AclEntry 0.6,
`acl/_shared/0.6` CONVENTIONS §15 item 8), and its `AclDependant` audit rows
say the same; only `acl/revoke` suspends `revoked`. The one mapping is
`acl::departure::DepartureKind::suspension_cause`. Suspensions stored before
this keep the cause they were written with.

`acl/suspended/list/0.2` lists the suspended dependants the caller could
adopt: entries its act scope covers, appointments and grants whose covering
capability it holds at the resource, bindings on groups it manages; earliest
`withdrawAfter` first, with a cursor bound to the filters.
`acl/suspended/list/0.1`, on AclEntry 0.5, omits a dependant suspended
`removed` or `authorityRemoved` rather than show it under another cause
(CONVENTIONS §17). `acl/revoke/0.5` is served beside `0.4`, for removals.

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

- `acl/revoke/0.4` and `0.5` `{kind: act}` are not served: they answer with
  an AclEntry 0.5 or 0.6, which the VTC does not render. Narrowing stays
  `acl/revoke/0.2`.
- `acl/suspended/list/0.1` and `0.2` omit `entry` from each item.
- Re-establishment is not raised as a consent action.
- Creator and owner records are not dependants at the VTC.
