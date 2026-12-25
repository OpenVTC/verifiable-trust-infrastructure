# When a writer departs

**Status:** implemented in the VTA (VTI-ACL-074 – VTI-ACL-079). The VTC is
not yet covered; see [VTC](#vtc).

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
| `suspension` | `AclEntry`, `AttestationGrant` | `{departed, departed_entry, cause, suspended_at, withdraw_after}` while suspended. |
| `acl-departure:<uuid>` | ACL keyspace | One row per transfer, suspension, re-establishment and withdrawal, written in the same batch and moved into the audit log (`acl.dependant.{transfer,suspend,reestablish,withdraw}`) by the storage pass or the request that made it. |

The writer is recorded by `entryId`, not by DID, so a rotation
(`acl/swap-key`, which keeps the `entryId`) needs no rewrite of what the
entry wrote, and a subject removed and enrolled again is a new writer.

## Departure paths

| Path | Code | Disposition |
|---|---|---|
| `acl/revoke/0.4` `{kind: entry}` | `operations::acl::revoke_entry` | Stated: `adopt` (with `adopter`) or `suspend`; `compromised: true` suspends all. No disposition with dependants: `dispositionRequired`. |
| `acl/revoke/0.3`, REST delete, `pnm acl delete` | `delete_acl` → `revoke_entry` | Cannot state one: refused with `dispositionRequired` (a `Conflict`) when the entry has dependants. |
| `vta acl delete` (offline) | `acl_cli::run_acl_delete` | `--suspend-dependants` required when there are dependants. |
| Lapse at `expiresAt` / `claimBy` | `vta_sweepers::acl_sweeper::sweep_expired` | Suspend all (`expired` / `claimLapsed`). |
| Withdrawal of a suspended entry past `withdraw_after` | same | Remove it (no revocation record) and suspend its own dependants (`withdrawn`): the cascade. |
| Withdrawal of a suspended grant past its deadline | same | Removed from its carrier. |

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

## Suspension

A suspended entry confers nothing (`AclEntry::confers_authority`): the
per-request check (`vti_common::acl::check_acl_entry`, used by REST, DIDComm
and TSP), every stored-entry authority test, step-up approvers, task consent,
HCP administration, the `context-secrets-release` authorization and a
suspended grant's honouring all refuse it. Suspension is reversible; nothing
the entry holds is removed.

AclEntry 0.3 cannot say why an entry confers nothing, so `acl/show/0.3`
answers a suspended entry as not found and `acl/list/0.4` omits it
(`acl/_shared/0.5` CONVENTIONS §16). `acl/show/0.5` renders it with its
`suspension` and `writer`.

## Re-establishment and withdrawal

`acl/suspended/list/0.1` lists the suspended dependants the caller's stored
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

- `acl/list/0.6`, `acl/grant/0.5`, `acl/update/0.6` and `acl/swap-key/0.3`
  (AclEntry 0.5 delegations, `expectedVersion`) are not served.
- Creator records (`ctx_provisioner:` in the contexts keyspace, VTI-CTX-029)
  are keyed by DID, not by entry, so they are not yet treated as dependants.
- The VTA's `version` restarts when an entry is removed and granted anew; it
  is not the single counter ACL CONVENTIONS §13 item 2 asks for.
- Between an entry's expiry and the next sweep its dependants still stand.

## VTC

VTI-VTC-055 applies these rules to the VTC's own ACL, appointments and group
bindings. The VTC keeps a separate ACL (`vtc-service/src/acl`) and is not
changed here.
