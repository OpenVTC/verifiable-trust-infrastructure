# When a writer departs

**Status:** implemented in the VTA (VTI-ACL-074 – VTI-ACL-079). The VTC's
implementation is described separately; see [VTC](#vtc).

An ACL entry that writes another entry, or a `sign-attestation` grant on one,
stands behind it. When the writer **departs** — it is revoked, it lapses at
its `expiresAt` or an uncleared `claimBy`, or it is withdrawn after being
suspended itself — what it wrote must not go on standing on its authority.
Each such **dependant** is either transferred to an adopting administrator or
suspended, in the same atomic write that removes the departing entry.

## What is recorded

| Field | Where | Meaning |
|---|---|---|
| `writer_entry` | `AclEntry`, `AttestationGrant` | The `entryId` of the entry that wrote it. Absent for the first administrator, an offline (`vta acl`) write and rows written before this was recorded. |
| `writer_subject` | `AclEntry` | The writer's subject when it became the writer: where the writer is looked for first at each use (a grant uses `granted_by`). A hint; the writer is found by `entryId` once it has rotated away. |
| `suspension` | `AclEntry`, `AttestationGrant` | `{departed, departed_entry, cause, suspended_at, withdraw_after}` while suspended. |
| `acl-ctx-creator:<context>` | ACL keyspace | A context's creator record (VTI-CTX-029): the creating entry's `entryId`, the context's `base_path` it is bound to, and `suspension` while suspended. See [Creator records](#creator-records). |
| `acl-departure:<uuid>` | ACL keyspace | One row per transfer, suspension, re-establishment and withdrawal, written in the same batch and moved into the audit log (`acl.dependant.{transfer,suspend,reestablish,withdraw}`) by the storage pass or the request that made it. |

The writer is recorded by `entryId`, not by DID, so a rotation
(`acl/swap-key`, which keeps the `entryId`) needs no rewrite of what the
entry wrote, and a subject removed and enrolled again is a new writer.

## Departure paths

| Path | Code | Disposition |
|---|---|---|
| `acl/revoke/0.4` `{kind: entry}` | `operations::acl::revoke_entry` | Stated: `adopt` (with `adopter`) or `suspend`; `compromised: true` suspends all. No disposition with dependants: `dispositionRequired`. |
| `pnm acl delete --adopt <DID>` / `--suspend-dependants` | SDK `revoke_acl_entry` → `acl/revoke/0.4` | Stated by the flag. |
| `acl/revoke/0.3`, REST delete, `pnm acl delete` with neither flag | `delete_acl` → `revoke_entry` | Cannot state one: refused with `dispositionRequired` (a `Conflict`) when the entry has dependants; the refusal names `acl/revoke/0.4` and the pnm flags. |
| `vta acl delete` (offline) | `acl_cli::run_acl_delete` | `--suspend-dependants` required when there are dependants. |
| Lapse at `expiresAt` / `claimBy` | `vta_sweepers::acl_sweeper::sweep_expired` | Suspend all (`expired` / `claimLapsed`). |
| Withdrawal of a suspended entry past `withdraw_after` | same | Remove it (no revocation record) and suspend its own dependants (`withdrawn`): the cascade. |
| Withdrawal of a suspended grant past its deadline | same | Removed from its carrier. |
| A context's deletion taking an entry's last context | `contexts::drop_context_from_entry` → `acl::remove_entry_departing` | Suspend all (`removed`); no revocation record. |
| A deleted `did:webvh`'s cascade | `did_webvh::delete_did_webvh_with` → `remove_entry_departing` | Suspend all (`removed`). |
| A provisioning admin rollover retiring the ephemeral entry | `provision_integration::retire_ephemeral_after_rollover` → `remove_entry_departing` | Transfer to the admin entry where it could write them, suspend the rest (`removed`). |

The rollbacks of an entry written moments before (`routes/bootstrap.rs`'s
lost carve-out race, `bootstrap_cli`'s and `vta acl create`'s undo of an
unaudited create) remain plain deletes: nothing can have been written by an
entry in that window.

A removal that is not a revocation suspends `removed` (AclEntry 0.6,
`acl/_shared/0.6` CONVENTIONS §15 item 8), never `revoked`: no revocation was
made and no revocation record written (VTI-ACL-083). Their audit rows carry
the same cause and name the operation (`system:context-delete`,
`system:did-delete`, `system:provision-rollover`). The mapping from a
departure to its cause is one function,
`vti_common::acl::DepartureKind::suspension_cause`.

Suspensions stored before AclEntry 0.6 keep the `revoked` they were written
with: the stored rows and their audit events do not say which removal it was,
so they are not rewritten.

An entry renewed by `acl/update` after it expired gets a new `entryId`; if it
has dependants the renewal is refused until the sweep has performed its
departure, so nothing is left naming an entry that no longer wrote it.

The HCP revocation and context deletion are not departures in the spec's
sense and are unchanged.

## Who may adopt

VTI-ACL-075 item 1: a live entry, other than the departing one and the
dependant, that "holds an administrative role and could itself write the
dependant at that moment under VTI-ACL-052 and VTI-ACL-053".

- `operations::acl::could_write` (entries) and `could_write_grant` (grants)
  are the one eligibility test, used by revocation and by
  `acl/suspended/re-establish`.
- "Holds an administrative role" is its own condition,
  `holds_adopting_role`, so a later change to *who* may adopt extends it
  alone.
- "Could itself write the dependant" is `validate_entry_write` — the same
  function `create_acl` judges a create by. There is no second list of
  conditions: widening who may write an entry widens who may adopt one.
- A named adopter that holds no live administrative entry, is the revoked
  subject, or is itself a dependant of the revoked entry is refused up front
  (`adopterNotEntry`).

### `context-secrets-release`

A transfer must not otherwise change the dependant (VTI-ACL-075 item 1:
"A transfer MUST NOT otherwise change the dependant"). An entry holding
`context-secrets-release` can be written only under unrestricted act
authority (VTI-ACL-033), so an adopter scoped to contexts could not write it
as it stands and is **ineligible**: the entry is suspended `adopterIneligible`,
keeping the capability and its `acl-secrets-holder:` rows, and every
`vta/contexts/secrets/2.0` release is refused (`condition=entry-suspended`)
until an administrator with unrestricted act authority re-establishes it.
The capability is not dropped to make a transfer possible: that would change
the dependant.

## Creator records

A context created under `context-create` (VTI-CTX-026) records which
**entry** created it (VTI-CTX-028, VTI-CTX-029), and that record is a
dependant of the entry (VTI-ACL-074).

- **Where.** `acl-ctx-creator:<context id>` in the ACL keyspace
  (`vti_common::acl::CreatorRecord`), not the contexts keyspace. A departure
  is one batch in the ACL keyspace and a store batch reaches one keyspace, so
  this is what lets the record be transferred or suspended in the batch that
  removes its creator (VTI-ACL-075: "in the same atomic operation"), with its
  event row. `acl-secrets-holder:` sits there for the same reason.
- **What makes an entry the creator** (`CreatorRecord::makes_creator`, checked
  by `operations::contexts::is_provisioner_of`): the record names the caller's
  stored entry by `entryId`, is not suspended, and carries the `base_path` of
  the context as stored; the entry stands and still holds `context-create`. A
  rotation keeps the `entryId` (item 1); a subject removed and enrolled again
  is a new entry (item 2). A record naming a departed entry makes no one the
  creator even before the departure rewrites it, since that entry is no
  longer stored.
- **Creation and deletion** now write two keyspaces, ordered so the gap
  never makes anyone a creator. Creation claims the context row, then writes
  the record bound to the creator's ACL row as read: a crash or a creator
  changed meanwhile leaves the context with no creator, which only an
  administrator can then name (VTI-CTX-028). Deletion removes the record,
  then the context. The `base_path` binding makes a leftover record inert for a
  context later created under the same id (item 4).
- **Departure.** `acl_dependants_of` lists it (`creatorRecord`, `resource`:
  the context), so a revocation needs a disposition. It is transferred to an
  adopter that could have created the context now —
  `operations::acl::could_adopt_creator_record`: the adopting role
  (`holds_adopting_role`) and an act scope covering the context's **parent**
  (unrestricted for a root context, VTI-CTX-020) — and suspended otherwise.
  A lapse, withdrawal, compromise or removal suspends it.
- **Suspended.** Listed by `acl/suspended/list/0.1` to an administrator whose
  act scope covers the context, with no `entry`; re-established by
  `acl/suspended/re-establish/0.1` under the same eligibility test (no
  `expectedVersion`, expiry or revocation-record test applies: it has none);
  withdrawn by the sweep after the review period, leaving the context with no
  creator. The registry tasks carry all of this already (`kind:
  creatorRecord`, `entry` absent for other kinds).
- **Legacy rows.** `ctx_provisioner:<id>` → DID in the contexts keyspace is
  no longer read by the check. The boot migration
  (`vta_support::contexts::migrate_legacy_creator_records`) binds it to the
  entry stored under that DID only where that entry has an entry id, has not
  expired and was created strictly before the context; anything else is
  recorded suspended (`departed`: the DID; cause `revoked` where a revocation
  record for the DID shows one was made, `expired` for an expired entry, and
  `removed` otherwise), for an administrator to re-establish. The residual risk is the one
  `bind_attestation_grant_writers` states: a rotation, or a renewal after
  expiry, keeps `created_at`.

## Until the sweep

A lapse is a departure at the moment of `expiresAt` or `claimBy`, but the
sweep that performs it runs periodically. Meanwhile each use checks the direct
writer (`vti_common::acl::writer_departed`, through `check_acl_entry` and
`entry_stands`): an entry whose writer is past its expiry or `claimBy`, or is
no longer stored, confers nothing. One level only — a writer that is merely
suspended has not departed — and an entry with no recorded writer is
unaffected. The writer is read under `writer_subject` (one read); a writer
that rotated away is found by a scan for its `entryId`. An ACL row that
cannot be read during that scan refuses (it could be the writer).

## Suspension

A suspended entry confers nothing (`AclEntry::confers_authority`): the
per-request check (`vti_common::acl::check_acl_entry`, used by REST, DIDComm
and TSP), every stored-entry authority test, step-up approvers, task consent,
HCP administration, the `context-secrets-release` authorization and a
suspended grant's honouring all refuse it. Suspension is reversible; nothing
the entry holds is removed.

AclEntry 0.3 cannot say why an entry confers nothing, so `acl/show/0.3`
answers a suspended entry as not found and `acl/list/0.4` omits it
(`acl/_shared/0.5` CONVENTIONS §16). `acl/show/0.5` and `0.6` render it with
its `suspension` and `writer`, and `acl/list/0.7` lists it.

AclEntry 0.5 cannot state `removed` or `authorityRemoved`, and a 0.5 reader
must never be shown either under another cause (`acl/_shared/0.6`
CONVENTIONS §17). To a 0.5-era task such an entry is one that does not exist
(`operations::acl_departure::Reader`): `acl/show/0.5` answers `entry: null`,
`acl/suspended/list/0.1` omits the dependant (and the `entry` of a carrier it
cannot render), `acl/suspended/re-establish/0.1` omits the optional `entry`,
and an `acl/revoke/0.4` narrowing of it is refused `subjectNotPresent` before
anything changes. `acl/show/0.6`, `acl/list/0.7`, `acl/suspended/list/0.2`
and `acl/revoke/0.5` show it under its own cause.

## Re-establishment and withdrawal

`acl/suspended/list/0.2` (and, less what §17 omits, `0.1`) lists the
suspended dependants the caller's stored
act scope covers, earliest `withdrawAfter` first. `acl/suspended/re-establish/0.1`
lets a caller that could write the dependant adopt it unchanged; it is refused
for an expired dependant (`dependantExpired`) and a subject holding an
overlapping revocation record (`subjectRevoked`). A dependant not
re-established is withdrawn after `withdraw_after`: 30 days after the
departure, or its own expiry if sooner.

## Atomicity

Each departure is one conditional batch in the ACL keyspace: the departing
row, the caller's row, the adopter's row and every dependant's row must be as
read; the batch removes the departing entry, writes the revocation record
(for a revocation), rewrites every dependant and writes the event rows. A
changed row writes nothing and the request re-reads and re-decides. A cascade
is a chain of such batches; a crash between them leaves the next level
suspended, never standing.

## Not yet done

- `acl/grant/0.5`, `acl/update/0.6` (AclEntry 0.5 delegations,
  `expectedVersion`) and `acl/swap-key/0.3` / `0.4` (a single-use,
  audience-bound `linkProof`, `claimLapsed`) are not served. `acl/list/0.7`
  is served without 0.6: this VTA writes no delegation, so its entries render
  as ordinary ones.
- Between the creator check and the write of a provisioned primary DID the
  creator record is not bound to the write (the context row is in another
  keyspace): a departure landing in that window does not stop the write. The
  same window exists for every capability check made before a write.
- A dependant of a writer that rotated away costs an ACL scan per use, until
  it is transferred or re-established (which refreshes `writer_subject`).
- The VTA's `version` restarts when an entry is removed and granted anew; it
  is not the single counter ACL CONVENTIONS §13 item 2 asks for.

## VTC

VTI-VTC-055 applies these rules to the VTC's own ACL, appointments and group
bindings. The VTC keeps a separate ACL (`vtc-service/src/acl`); its
implementation is [When a writer departs, at a community](vtc-writer-departure.md).
