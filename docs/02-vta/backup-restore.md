# Backing up and restoring a VTA

A backup is the whole agent: its master seed, JWT signing key, and every row of
every keyspace that is the agent's state — keys and contexts, ACL, audit trail
and its keys, the holder's vault and credentials, persona, memory, application
state, room keys, policy, consents, DID templates, issued credentials, hosted-DID
records, the list of webvh witnesses with the proofs held, and service state. It is encrypted with a password you choose
(Argon2id + AES-256-GCM, at least 15 characters) and is useless without it.

A backup restores into **any** kind of VTA from **any** kind:

| from ╲ to | plain | hardened | Nitro enclave |
|---|---|---|---|
| plain | ✓ | ✓ | ✓ |
| hardened | ✓ | ✓ | ✓ |
| Nitro enclave | ✓ | ✓ | ✓ |

## What is not in a backup

- **Internal keys** (`pnm keys create --internal`). They are generated inside the
  VTA and never leave it — not in a backup, not in the mnemonic. That is their
  whole point. Their records are restored; their material is not. Preview and the
  import result name them, and restoring onto any VTA other than the one that took
  the backup leaves them unable to sign. See [internal-keys.md](internal-keys.md).
- Runtime state that is re-established on its own: sessions, caches, in-flight
  backup transfers and passkey enrolments, the messaging outbox, idempotency
  records, TSP relationships.

## Taking a backup

```bash
pnm backup export --include-audit -o vta-backup.vtabak
```

`--include-audit` carries the audit trail. The file is written `0600`. Store it
and its password separately.

## Restoring

```bash
pnm backup import vta-backup.vtabak --preview   # decrypt and count, change nothing
pnm backup import vta-backup.vtabak
```

The import is committed, then **the VTA restarts itself** to apply it. The
restore takes effect on that boot, not before; the store is untouched until then.
Once it is back, the `vta/restore/status/0.1` Trust Task (administrators only;
`pnm health` shows it) reports `restored`: when, from which DID
and kind of deployment, and anything that did not come back.

### Onto a freshly set-up VTA (disaster recovery)

A fresh VTA already has a DID of its own — `vta setup` mints one, and an enclave
with a DID template mints one at first boot. A backup of a *different* DID is
refused unless you say so:

```bash
pnm backup import vta-backup.vtabak --replace-identity
```

The restored VTA then runs as the backup's DID. DIDs it hosted on a DID-hosting
server are detached from that server (the registration belongs to the old
instance); re-attach each with `pnm did-mgmt dids register --did <did> --server <id>`.

The restored DID document advertises the public URL and mediator the backup's VTA
used. A plain or hardened VTA takes both from the backup. An enclave takes them
from its own configuration — if they differ, update the deployment (or the DID)
so the two agree.

### DIDs created after the backup

The restored VTA has no record of a DID created after its backup was made, while
the DID-hosting server still lists the DID's slot under this VTA. The DID may be
in use: another VTA or a service may have been given it.

So such slots are not orphans to a restored VTA. `pnm did-mgmt servers
reconcile` lists them apart, and `vta/webvh/servers/retire-orphan` refuses to
remove them. A slot counts when the server says it was reserved after the
backup, or up to a day before it, since the two clocks may differ. A backup from
a VTA that did not yet record when it was made says nothing of its time: then
every slot without a record counts.

Go through them:

1. Find out who uses each. Where another VTA or a service does, record that with
   the VTA stopped. It protects the DID for good:

   ```sh
   vta holders set-owner '<did>' --vta '<their did>' --reason 'handed over in March'
   ```

2. When every slot is accounted for, end the protection, also with the VTA
   stopped. Audited. The slots nobody uses can then be removed as orphans:

   ```sh
   vta did-mgmt servers end-restore-protection --reason 'all slots checked'
   ```

The protection does not end by itself, and covers slots created after the restore
too: a copy restored beside its source shares the server's listing with it. A
backup made while it is in force carries it, with the older time. In an enclave,
where the offline commands do not run, remove a slot nobody uses at the server.

### Keys made after a restore

A derived key is made from the seed and a path, and the path from a counter. A
backup holds the counters of the day it was taken. So that the restored VTA
never makes a key again that was made after that day, a restore

- draws a random **branch**: new keys and new contexts lie below it, at
  `<context base>/<branch>'/<n>'`. Every restore draws its own, also of the same
  backup on two machines;
- keeps each counter at the highest value it knows.

Keys from before keep their paths. A key path from before the restore can no
longer be chosen by hand (`derivationPath`), unless a key record already has it.
Leave it out, and the VTA allocates a path. For a key of no context, this covers
paths in the tree of the contexts (`m/26'/2'`); choose no other path twice.

Two things to observe:

- **Restore with `pnm backup import`.** A data folder or disk snapshot that is
  copied back draws no branch, so the VTA makes keys again that others may hold.
- **After a restore, don't go back to an older version of the VTA.** It does not
  know the branch.

### Into a Nitro enclave

Nothing extra. The restored seed and JWT key are sealed under the enclave's KMS
key at import, and the enclave re-executes itself to apply them. On the next boot
it:

- adopts the sealed secrets,
- writes the restored identity into its store (where it wins over the
  parent-delivered config),
- closes the single-use Mode-B carve-out — the restored ACL is the authority,
- re-baselines its integrity manifest at the anti-rollback version reserved when
  the import was committed. A copy of that restore replayed later is refused.

If KMS is unreachable on that boot, the enclave refuses to boot rather than drop
a committed restore; restore KMS reachability and boot again.

### If the backup or the VTA is damaged

A key counter or a `ties` row that cannot be read does not stop an import: the
backup may be the only one. `pnm backup import` names each such row, before you
confirm for those of the backup, and again in its answer. The audit row
`backup.restore.applied` names them too.

- **`path_counter`, `ctx_counter`:** the count is lost. No key is made twice
  through that, because new keys lie below a new branch. The VTA may not find a
  lost update key, or a lost member key of a private community, again. So check
  that you can still change each DID in these contexts and use each private
  community.
- **`ties`:** the row says whose a deleted, moved or changed key or DID was, and
  which one can no longer be told. While it is there, the VTA refuses to release
  any private key, except to its own command line on the host. What
  helps depends on where the row is:
  - **Only in the backup, not imported yet:** import a backup without the damage
    instead, if you have one. The import brings the row into the VTA.
  - **In this VTA:** another import removes the damage only if its backup holds
    the same row undamaged. Otherwise the row stays, and the VTA goes on
    refusing. Check with `pnm keys list` that every key your services hold is
    listed.

### If the restore is interrupted

- **Before it is committed:** nothing changed. The staged data cannot be opened
  without the restored seed, and the next boot discards it.
- **After:** every boot applies it until it has been applied completely.
- **The operating system gives no random number:** the restore stops before it
  changes anything, and the next boot tries again.

### If the restore fails because the disk cannot be read

The VTA does not start, and each start ends with this line in its log:

```
applying the committed backup restore failed: store error: … The restore is still staged and is applied again on the next start.
```

Nothing is lost by starting again. If the error stays, stop the VTA, move its data
folder aside, and keep it. There is no way to give up one damaged row and start
with the rest. Two ways were tried:

- **Put back a copy of the data folder** that was made while the VTA was stopped.
  The VTA then starts as it was at that time, without the restore, and its
  internal keys still sign. Do this only if both hold:
  - The backup was made by this same VTA, and its seed was not rotated between the
    backup and the copy. The import has already put the backup's seed into the
    secret store, and the copy opens only with the seed it was written under.
  - Nothing was changed since the copy: no key or DID created or changed, and no
    access withdrawn. The VTA does not know of it: it could use the path of a key
    again, and somebody whose access you removed would have it back.
- **Set up a new VTA and import the backup there** with `pnm backup import --move`.
  The VTA's identity and the keys derived from its seed come back. **Its internal
  keys are lost for good**, and `pnm health` names them. What changed after the
  backup is missing too, so withdraw again any access you have withdrawn since.
  Never start the old VTA again after that.

### Keys a change was retiring when the backup was taken

A key-role change (`vta/dids/upgrade`, `vta/dids/keys/retire`) marks the keys it
will retire before it publishes its entry, and those keys refuse every use from
then on. The marks are in the backup; the change's plan is not. So after
restoring a backup taken while such a change was in flight, the key stays
refused:

- if the restored document no longer lists it, the VTA retires its record on its
  own shortly after boot;
- if the restored document still lists it, the VTA cannot tell whether the entry
  removing it was already published, so the mark stays, alerted
  (`security_alert`) on every reconciler pass.

Check what the identity's host serves. If the key is still the identity's, stop
the VTA and lift the mark, which is audited:

```sh
vta key-roles marks list
vta key-roles marks lift '<key id>' --reason 'restored before the change; host log checked'
```

If the host serves the entry that removed the key, leave the mark: the key stays
out of use.

## Requirements

- `pnm` must reach the VTA over DIDComm or TSP. A backup export or import is
  refused over REST and over Trust Tasks on HTTPS, because the backup password
  would exist in plaintext wherever TLS terminates, next to the bundle it opens.
  Only the encrypted bundle bytes may move over HTTPS.
- A plain or hardened VTA must keep its seed in a store that survives a restart
  (keyring, a cloud secret manager, Vault, Kubernetes). A restore into one that
  cannot is refused before anything changes.
- A restore is applied only by the same kind of deployment it was committed on.
  Do not move to an enclave between the import and the restart.

Design and rationale: [backup-restore-portability.md](../05-design-notes/backup-restore-portability.md).
