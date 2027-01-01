# Backup & restore

The VTC holds a community's irreplaceable social state — members, ACL,
endorsements, relationships, policies, the audit log, and the bitstring
**status lists** whose loss bricks every issued VMC's `credentialStatus`.
A backup captures and restores that state in a single password-encrypted
artifact.

Backup and restore are **super-admin only**, and they travel **only over DIDComm
or TSP**. The request carries the backup password, and the backup carries the
community's signing key. Over REST both would exist in plaintext wherever TLS
terminates. So `POST /v1/backup/export` and `POST /v1/backup/import` always
answer 403, and the Trust Tasks are refused on the HTTPS binding. An export is
recorded in the audit log **before** it is released, and a VTC with no audit
trail refuses to export.

## What's in a backup

A backup is a JSON envelope (`format: "vtc-backup-v1"`) whose `ciphertext` is the
AES-256-GCM encryption of:

- **Community state** — every backed-up keyspace, dumped row-for-row: `acl`,
  `community`, `members`, `join_requests`, `policies`, `active_policies`,
  `status_lists`, `relationships`, `relationships_by_did`, `endorsement_types`,
  `schemas`, `endorsements`, `vetting_revocations`, `vetter_profiles`, and
  `audit_key`. The `audit` log is included only
  when you pass `include_audit: true` — and when it is, its signed checkpoints
  (`audit_checkpoint`) come with it. That pairing is not optional: a log
  restored without its checkpoints holds fewer entries than every signed
  checkpoint attests to, so `cnm audit verify` would report the restore as
  **truncation**.
- **The signing key bundle** — so the backup is a *complete* disaster-recovery
  artifact: a restore re-establishes the VTC's ability to sign (status-list
  re-issue, VMC minting), not just its data.
- **An identity/config snapshot** — `vtc_did`, `vtc_name`, `vta_did`,
  `public_url`, messaging, and the JWT signing key.

> **The backup contains the signing key.** Treat the exported file like a
> secret: it is encrypted with your password (Argon2id + AES-256-GCM), but
> anyone who learns the password can sign as this community. Store it
> accordingly and use a strong password (minimum 15 characters).

**Not** in a backup (re-established after a restore, not carried): live
`sessions`, browser `passkey` credentials, one-shot `install` tokens, the
re-syncable `registry_records`, the `sync_queue`/`sync_cursor`, the `config`
keyspace overlay (its meaningful values ride in the identity snapshot above),
`accepted_ids` — the Trust Task replay record, whose whole horizon is the
minutes-long acceptance window, so a restored row is expired before it is read —
and `console_keys`, the admin console's signing-key delegations.

That last exclusion is a security decision rather than a housekeeping one. A
delegation names a browser profile on a particular machine; a restore — into a
rebuilt host, a staging clone, or a different operator's hands — must not hand
that browser the ability to sign as an administrator again. Operators re-enrol
from the browser they are actually sitting at, behind the same passkey step-up
the first enrolment cost. Nothing else is lost: the ACL rows, the passkeys and
the bearer login all come back with the backup.

## Export

`cnm backup` signs in to the VTC as the community profile's own DID, which must
hold `vtc.backup.export` (a `community-admin` entry does) in the VTC's ACL, and needs the profile to name the VTC
(`cnm community set-vtc <vtc-did>`). See the
[bootstrap runbook](bootstrap-runbook.md#cnm-needs-its-own-administrator-entry).

```sh
# Prompts for the encryption password (min 15 chars), writes
# vtc-backup-<slug>-<timestamp>.vtcbak.
cnm backup export [--include-audit] [--output FILE] [--force]
```

The file is created readable by its owner only (`0600` on Unix, an owner-only
ACL on Windows). An existing file is never overwritten unless you pass
`--force`.

Under the hood `cnm` opens a TSP session to the VTC, or a DIDComm session when
the VTC advertises no TSP. It then runs the `backup/*` chunked transfer:
`initiate-export`, one `get-chunk` per chunk, and `complete-export`. Each chunk
is checked against the manifest, and the whole against its committed digest. A
VTC that advertises neither transport cannot be backed up this way.

## Restore

Restore is a two-step **preview → confirm** to prevent fat-finger overwrites.

```sh
# Shows the backup's metadata + per-keyspace row counts, then asks you to
# type "yes" before applying. `--preview` stops after the counts.
cnm backup import vtc-backup-<slug>-<timestamp>.vtcbak [--preview]
```

Under the hood this is the `backup/*` chunked upload over the same session:
`initiate-import`, then one `put-chunk` per chunk, then `finalize-import`.
`finalize-import` carries the password, with `confirm: false` for the preview
and `confirm: true` to apply.

A restore replaces the whole ACL, so the VTC asks for a step-up bound to this
upload. `cnm` prints the link where you confirm with your passkey (a console
passkey, or a step-up passkey an administrator invited you to enrol), takes the
answer code the page shows, and applies the backup it already uploaded. Confirm
within five minutes. Where the community has other administrators who can
restore, it then waits for their approval, and runs by itself once they have
given it: `cnm` prints the action to follow.

After a successful import, **restart the daemon** so it serves the restored
identity.

### Identity guard

- A **fresh install** (no `vtc_did` configured yet) accepts any backup — this is
  the disaster-recovery path.
- A **configured VTC** accepts a backup only if its `vtc_did` matches. A backup
  from a different community is refused with **409 Conflict**. To deliberately
  migrate identity, clear `vtc_did` from the running config first.

### Recovering admin access

Browser passkeys are not restored. After a restore, authenticate with your admin
DID key (the admin entry is in the restored `acl`) over the CLI / DIDComm path,
then re-enrol a passkey for browser SPA access. Members' step-up passkeys
(`step_up_passkeys`) are not restored either. An administrator invites each
member who needs one to enrol again (Members → the member → *Step-up
passkeys*).

### Elections stop issuing tickets

A restore closes ticket issuance, for good, on every election that could have
issued a ticket since the backup was taken: its registration has opened and its
voting has not closed. The tickets issued in that gap are not in the backup, so
their holders would otherwise be issued a second ticket and could vote twice
(VTI-VOT-022). Tickets already taken still vote. A member who took none before
the backup cannot take one now: to hold the vote for everyone, cancel the
election and create it again under another identifier. Each closed election is audited
(`ElectionChanged`, change `issuanceClosedByRestore`) and logged. An election
whose registration had not yet opened is left as it was.

**An election created after the backup** is not in it, but its ballot box still holds it, with the
votes cast in it. Create it again from the same manifest and identifier to take it back: the
community asks the ballot box first, finds the election there, and records it with ticket issuance
closed, because it cannot know who already took a ticket. The answer says so. You can then cancel
it, which tells the ballot box too, and hold the vote again under another identifier. One whose
tickets had not opened yet runs as it was created. Another manifest under that identifier is
refused, and so is an election that has ended. While the ballot box cannot be reached, no election
is created on it.

**If the ballot box lost data too**, or was itself restored from a backup, it cannot say what it
held. The community then creates the election as a new one and issues its tickets again, and a
member who took one before could cast twice. So after such a loss, never reuse the identifier of an
election created since the community's backup: create it under another one. Keep every manifest you
create an election from outside the community, so that you can tell which these are.

Nothing acts on an election while an import runs. It waits until what is under way is done, such as
a ticket or an election being created, and from then until it completes the community issues no
ticket, and creates, closes, cancels and certifies no election. Where the backup holds other keys
than the service runs with, this lasts until the restart: until then the service would register an
election under its earlier voting key. No backup can be exported from the community while an import
runs, or after one that did not complete.

### Signing keys from an environment variable

A backup restores the community's signing keys into the secret backend the service is configured
with. With the `config` backend they go into `config.toml`, and `VTC_SECRETS_SECRET` overrides that
file at every start. So where the variable is set and the backup holds other keys, the import is
refused before anything is changed. Move the variable's value to `secret` under `[secrets]`, unset
the variable, restart the service if it is running, and import again.

A command run on the host, such as `vtc admin import-backup` or `vtc keys refresh`, sees only the
environment it is started with. Give it the variables of the service: one that is set only in the
service's unit or container cannot be noticed.

### Interrupted imports

The import stamps a sentinel before it starts clearing and removes it once the restored state is
in place and its elections are marked. While one import runs, another is refused. An import that
stops before its end leaves the community partly restored: tickets stay refused as above, and a
service that is restarted **refuses to start**, naming the sentinel. The same steps complete it
whether the service still runs or not. Fix what stopped the import first; the cause is in the
service's log (a configuration file that cannot be written, a full disk). Then, on the community's
host, as the user the service runs as:

1. Stop the service.
2. `vtc admin import-backup vtc-backup-<slug>-<timestamp>.vtcbak`, with the service's `--config`.
   It asks for the backup password (or reads it from `--password-file <path>`, `-` for standard
   input), shows what the backup holds, and asks before it replaces anything.
3. Start the service.

`vtc admin import-backup` makes the checks the service's own import makes, closes ticket issuance
on the same elections, and writes the same audit entries, with `system:offline-backup-import` as
the actor. It also raises an item in the action list that every administrator of the restored
community is asked to acknowledge (VTI-VTC-023), since nobody approved the import there. It needs
what the service needs to start: its configuration, its data directory and its
secret store. It asks for no step-up, since whoever holds those already holds the community. Keep
the backup file until it has completed.

**The configuration file.** An import that changes `config.toml` first keeps a copy beside it,
`config.toml.before-import`, readable by its owner only, and removes it when it has completed. So
the service's user must be able to write to that folder, or the import stops before it changes
anything; in a container, mount the folder and not the file alone, or the copy is lost with the
container. `vtc keys refresh` does the same where the file holds the key bundle. If the import is stopped while it writes the file, the service and `vtc admin
import-backup` refuse the damaged file and print the command that puts the copy back
(`cp '…/config.toml.before-import' '…/config.toml'`). Run it, then import again.

**Without the backup**, `vtc admin discard-interrupted-import` empties the community, irreversibly,
and `vtc admin invite`, run before the service is started, prints the link a first administrator
starts from.

## When the community's DID has ended

A deactivated DID is over for good. The VTC reads its DID's log at the start, every five minutes and
when a new log is installed. Once the whole log verifies and ends in a deactivation, it signs and sends
nothing any more, also after a restart:

- It issues and renews no credential, and messaging stops. Its answers over HTTPS carry no signature.
- Signing in to the console with a passkey and reading there still work.
- `cnm` no longer reaches it, so there is no backup export. To keep the data, stop the VTC and copy its
  data folder, its configuration and the keys in its secret store.

Messages it is handling when it finds the end are still answered, for at most five seconds, without a
signature. One of them may be the delivery of the deactivation itself.

It deletes none of its keys. A log that cannot be reached or verified, or an older copy of it, changes
nothing: the VTC says so in its log and goes on. This covers `did:webvh` and `did:webs`; for another
method `vtc status` says that it is not checked. A host may stop serving the log of a `did:webs` once
it has ended, and then the VTC cannot notice it.

`vtc status`, the log and the diagnostics say when the DID has ended (`identityEnded`). `vtc status`
reports it only if the log goes on from the latest version the VTC has seen, and otherwise says that it
could not be confirmed.

If, at a start, the VTC can read neither the log nor what it has stored about an end, it signs and
sends nothing (`identityUnclear`) and tries again every 30 seconds. Make sure that it can reach its
DID's log. If its store is damaged, restore a backup into an empty data folder.

## Signed documents: the chunked `backup/*` transfer

Export and restore are signed Trust Task documents, sent over DIDComm or TSP and
authorized by the signer's ACL entry, which must be an unrestricted
administrator's. A backup is too large for one document, so it moves as a
**bundle**, in chunks (the node-neutral `backup/*` family, shared with the VTA):

| step | task | what it does |
|---|---|---|
| export | `backup/initiate-export/0.1` | encrypts the community, records the export in the audit log, and returns a manifest: chunk size, count, one digest per chunk, the whole bundle's SHA-256 |
| | `backup/get-chunk/0.1` | one chunk by index; repeatable until the bundle ends |
| | `backup/complete-export/0.1` | releases the bundle and deletes its staged bytes |
| restore | `backup/initiate-import/0.1` | commits to a manifest before any byte moves |
| | `backup/put-chunk/0.1` | one chunk, checked against its committed digest; a repeat is `stored: false` |
| | `backup/finalize-import/0.1` | checks every chunk is present and the assembled bytes are the committed ones, then previews (`confirm` absent) or applies (`confirm: true`) |
| either | `backup/abort/0.1` | cancels an open bundle |

Every request asks for `algorithm: chunkedTrustTask`; `stream` needs an HTTPS
blob endpoint this service does not publish and is refused
`transportUnavailable`. Chunks are at most **32 KiB** — the largest whose
`put-chunk` document fits what the door accepts before it checks a proof — so a
bundle may be up to 128 MiB. A bundle belongs to the administrator who opened it,
lives five minutes past its last use (never more than an hour), and at most three
may be open per administrator at once. Staged bytes live under
`<data_dir>/backups`, owner-only, and are swept when a bundle ends or expires.

**The channel is end to end.** `initiate-export`, `initiate-import` and
`finalize-import` carry the password, or open the bundle it unlocks, so the VTC
refuses them with `permissionDenied` when they arrive on the HTTPS binding
(`POST /v1/trust-tasks`). The refusal comes after the super-admin check and
before any state is serialized, a slot is opened or a key is derived. The chunks
themselves are ciphertext. Chunk requests are bounded per administrator (50 a
second).

## Limits

- A bundle is at most 4096 chunks of 32 KiB, so 128 MiB, and `cnm` accepts an
  export of at most 64 MiB. A community with a very large audit log may exceed
  that; export with `include_audit: false` (the community state itself is far
  smaller).
- Crypto: Argon2id (64 MiB / t=3 / p=4) + AES-256-GCM. A wrong password or a
  tampered envelope fails closed.

Design rationale + the keyspace partition: `docs/05-design-notes/vtc-backup-restore.md`.
