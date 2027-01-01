# did:webvh — Update + Key Rotation

> **See also:** for the operator-facing surface that drives DIDComm
> protocol changes through this update primitive, see
> [DIDComm Protocol Management](didcomm-protocol-management.md).

Generic update + key-rotation operations for an existing webvh DID
managed by a VTA. Two operations sit on top of `didwebvh_rs::update_did`:

- **Update DID** — apply new state (optional new document, watchers, TTL,
  pre-rotation toggle). Witnesses [aren't supported yet](#witnesses).
- **Rotate keys** — convenience that mints fresh BIP-32 keys for every
  verificationMethod, rebuilds the document, and drives the update path.
  Auth keys + pre-rotation rotate as a consequence.

Both are exposed via three surfaces: REST, DIDComm, and `vta-sdk`'s
`VtaClient`. The caller is an administrator of the DID's context whose own
entry carries `key-mint`; an update whose document takes in a key, a
relationship or a controller the document did not have needs `key-export` too.
An entry limited to named keys (`allowed_keys`) changes no DID. The VTA's own
DID is changed by an administrator of the whole VTA only, one whose entry is not
narrowed in any way where the document takes in such a key. A caller without the
rights can still have one update approved
([task consent](task-consent.md#who-may-approve)).

## Coupling rules

- **Document update ⇒ key rotation.** Whenever you supply a new DID
  document, the VTA forces a parallel rotation of the webvh
  authorization keys (`update_keys`) and pre-rotation commitments
  (`next_key_hashes`). Doc keys and auth keys are not independent — a
  doc update without rotating auth would leave the chain inconsistent.
- **Metadata-only updates skip key rotation.** Watcher / TTL
  changes (and toggling pre-rotation on/off) all leave VM keys
  untouched.
- **The entry that turns pre-rotation on does not rotate `update_keys`,
  even when it carries a new document.** From that entry forward the
  next update is authorized by the key committed in `next_key_hashes`,
  not by anything minted alongside the document — so a fresh update key
  here would be published, stored, and never able to sign. The previous
  entry's `update_keys` stay in force (inheritance is legal because
  pre-rotation was not yet active on that entry), and the next update
  reveals the committed key as required. Later entries, with pre-rotation
  already active, restate `update_keys` on every update.
- **`rotate-keys`** is the explicit "rotate everything" entry point.
  Same effective state as `update` with a freshly rebuilt doc.

## Trust Tasks

Both operations are Trust Tasks keyed on the DID, reached the same way over
TSP, DIDComm or HTTPS (`POST /trust-tasks`):

- `https://trusttasks.org/spec/vta/webvh/dids/update/1.0`
- `https://trusttasks.org/spec/vta/webvh/dids/update/1.1` — 1.0 plus
  `scidAlsoKnownAs` (see *The did:scid alias* below). It extends 1.0, so the
  same handler serves both and an approval rule naming either holds both.
- `https://trusttasks.org/spec/vta/webvh/dids/rotate-keys/1.0`
- `https://trusttasks.org/spec/vta/webvh/dids/realign-keys/1.0` — the repair
  that renames a DID's key records onto the verification-method ids its
  published document declares (`dryRun` returns the plan without writing).

The earlier `POST /contexts/{ctx_id}/dids/{scid}/{update,rotate-keys}` and
`POST /webvh/dids/{did}/realign-keys` routes, and the `did-management/1.0`
`update-did-webvh` / `rotate-did-webvh-keys` messages, are removed.

### Update payload

```json
{
  "did":                "did:webvh:Q...:host:slug",
  "document":           { "id": "did:webvh:...", "@context": [...], ... },
  "preRotationCount":   2,
  "watchers":           ["https://watcher.example.com"],
  "ttl":                3600,
  "label":              "rotate after audit",
  "expectedVersionId":  "2-zMk..."
}
```

Every member but `did` is optional.

### Witnesses

The payload also has a `witnesses` member, and **naming witnesses in it is
refused** (`malformedRequest`, before anything is written). Once a log names
witnesses, every later entry must carry their proofs, the entry that removes them
included, and this VTA does not yet collect those proofs: a DID given witnesses
could never be updated or rotated here again. Leave the member out.
`{}`, which names none, is accepted.

A DID whose log already names witnesses, set by an earlier release, is refused
the same way for every update and key rotation, with a message that says so. Retrying does not help, and removing the witnesses is refused too.

### The did:scid alias (`update/1.1`)

Every did:webvh log is also `did:scid:vh:1:<scid>`, and the two forms are one
subject only while the did:webvh document lists
`did:scid:vh:1:<scid>?src=<source>` in `alsoKnownAs` (VTI-KEY-164).
`create/1.2` lists it at creation; `update/1.1` lists or removes it on a log
that already exists:

```json
{ "did": "did:webvh:Q...:host:slug", "scidAlsoKnownAs": true, "expectedVersionId": "3-Qm..." }
```

- The VTA derives `<source>` from the DID (the part after `did:webvh:<scid>:`,
  `:` → `/`, percent-encoding kept) with `vta_sdk::did_scid::scid_forms`; the
  caller never writes the URL. It applies to `document` when one is supplied,
  otherwise to the current document.
- `true` appends the URL after the existing entries unless it is listed; a
  did:scid entry for this SCID naming an older `src` is replaced in place.
  `false` removes every did:scid entry for this SCID, with or without `src`.
- An identity this VTA **presents** as its did:scid keeps its alias: `false`,
  or any `document` without it (1.0 or 1.1), is refused —
  `vta/webvh/dids/update:scidAliasRequired` under 1.1, and under 1.0 a
  validation refusal whose message leads with `scidAliasRequired`.
  "Presented" is the `presented` flag on the did:scid identity record
  `create/1.2` writes (`webvh_store::ScidIdentity`), or the VTA's configured
  `vta_did` being this log's did:scid DID.
- A request whose resulting document and parameters equal the latest entry's
  is `vta/webvh/dids/update:noChange`: nothing is published, no key rotates.
- Otherwise it is a document change: it publishes an entry and **rotates the
  update key**, like `document`. The response adds `scidAlsoKnownAs` (as
  published) and `scidDidUrl` (always).
- The did:scid identity record follows the published document, so a webvh/dids
  task takes the did:scid DID exactly while the alias is listed.

CLI: `pnm did-mgmt dids scid-alias --did <did> --list|--remove [--yes]` (`--no-confirm` is still accepted).
`VtaClient::update_did_webvh_by_did` sends 1.1 only when
`UpdateDidWebvhBody::scid_also_known_as` is set, and 1.0 otherwise.

### Rotate-keys payload

```json
{
  "did":              "did:webvh:Q...:host:slug",
  "preRotationCount": 2,
  "label":            "scheduled key rotation"
}
```

### Response

Both answer the same body:

```json
{
  "did":                 "did:webvh:Q...:host:slug",
  "newVersionId":        "3-zMk...",
  "newScid":             "Q...",
  "newLogEntry":         "{\"versionId\":\"3-...\",...}",
  "updateKeysCount":     1,
  "preRotationKeyCount": 2
}
```

Refusals: `malformedRequest` for an invalid document (id mismatch, missing
required fields) or watcher URL, and for
[witnesses](#witnesses); `taskFailed` with
`details.reason` `not_found` for an unknown DID or one outside the caller's
context (collapsed for cross-context privacy), and with `conflict` when
`expectedVersionId` no longer matches, so retry against the new head.

## SDK

```rust
use vta_sdk::client::VtaClient;
use vta_sdk::protocols::did_management::update::{
    UpdateDidWebvhBody, RotateDidWebvhKeysBody,
};

// Update
let result = client.update_did_webvh_by_did(
    "did:webvh:Q...:host:slug",
    UpdateDidWebvhBody {
        pre_rotation_count: Some(0),
        ..Default::default()
    },
).await?;

// Rotate keys
let result = client.rotate_did_webvh_keys_by_did(
    "did:webvh:Q...:host:slug",
    RotateDidWebvhKeysBody {
        label: Some("scheduled".into()),
        ..Default::default()
    },
).await?;
```

`UpdateDidWebvhBody.witnesses` is opaque JSON in the SDK wire types so
the SDK stays free of a `didwebvh-rs` dependency. The vta-service
intake handler deserializes into `didwebvh_rs::witness::Witnesses` and
refuses any that names a witness ([Witnesses](#witnesses)).

## Key-label convention

The VTA stores per-DID, per-log-version key handles in the keys
keyspace under:

```
webvh:<scid>:<version-id>:<hash>                         ← active update key
webvh:<scid>:<version-id>:pre-rotation:<hash>            ← committed pre-rotation key
webvh:<scid>:<version-id>:vm:<fragment-id>:<hash>        ← verificationMethod key
superseded:webvh:<scid>:<version-id>:...                 ← any of the above, retired
```

The hash is the `base58btc(sha256(public_key_multibase))` form that
webvh stores in the log entry's `update_keys` / `next_key_hashes`,
so a hash from any log entry maps directly to a stored handle.

### Lazy migration

DIDs created before this convention existed have their keys under the
legacy `key:{key_id}` records. The first call to `update_did_webvh`
falls back to scanning the legacy keyspace for a public-key match and
synthesising a `WebvhKeyHandle` with `version_id: "legacy"` so the
update can proceed. New keys allocated by the update are written under
the new convention; subsequent updates use the fast path.

## Behaviour notes

- **Rotate-keys replaces key material in place.** Each verification method
  keeps its id, `type` and algorithm (an X25519 key-agreement method gets a
  new X25519 key, an ML-DSA method a new ML-DSA key) and every relationship —
  all five, including `capabilityInvocation` / `capabilityDelegation` — keeps
  pointing at it. Consumers that address their own keys by id (the VTA's
  `{vta_did}#key-0` / `#key-1`, the VTC's `#key-0` / `#key-1`) keep working;
  `did:webvh`'s version history is what tells the key an id named before the
  rotation from the one it names now. **Changed:** earlier builds renumbered
  every method to a fresh `#key-N` (from `next_fragment_id`), minted Ed25519
  for every method whatever its algorithm, remapped only three relationships
  and wrote no key records for the new keys — so a rotated DID could not be
  signed or decrypted as. A DID rotated by such a build should be rotated
  again (or its document repaired with `update`) after upgrading.
- **Key records follow the rotation.** Each new key gets an active record
  under its method id, inheriting the old one's label and exportability (a
  non-exportable key's replacement is non-exportable). The replaced record is
  kept as `{method id}@{versionId}` with status `revoked`, so history is
  queryable and the VTA refuses to sign with it. A method backed by an
  internal (non-extractable) key is refused rather than downgraded to a
  derived one.
- **A rotation that published always promotes its records.** The new keys are
  staged as inert `{method id}@rotating-{uuid}` records before the log entry is
  written. Their promotion runs in the same spawned task as the log write, so a
  client that disconnects or a transport that times out after the write was
  issued cannot leave published keys behind only revoked staging records. A
  crash in that window is finished at the next boot, before the VTA loads its
  own keys: a staging record whose key the DID's stored log publishes is
  promoted (the key it replaces retired under the version it was last current
  at), and every other staging record is removed.
- **Old authorization keys are not deleted.** After a rotation, the previous
  version's handles move from `webvh:` to `superseded:webvh:` for
  audit / recovery.
- **Rotating the VTA's own DID reloads its live keys at once.** The new
  signing and key-agreement secrets replace the old ones in the resolver the
  DIDComm and TSP legs read, so the VTA signs with the new key from that moment
  and never with the retired one. Because method ids are preserved, the old and
  new key-agreement keys share one id and cannot both be held: a message
  encrypted to the retired key and still in transit fails to decrypt and must be
  resent.
- **Other services holding a rotated DID's keys must reload them.** A mediator
  or other integration that fetched its DID's secrets (`vta/contexts/secrets`)
  keeps using the old keys until it fetches again. **Do not rotate a VTC's
  `vtc-host` DID yet:** the VTC derives its at-rest storage key, audit key and
  install-token key from its DID's `#key-0` seed, so adopting rotated keys would
  leave it unable to read its own encrypted state.
- **Concurrent updates** are detected via optimistic concurrency on
  `WebvhDidRecord.log_entry_count`. Within one VTA process, updates to the
  same DID are serialized from log-head read through persistence and publish,
  so rapid callers append consecutive entries with distinct whole-second
  `versionTime` values. The VTA waits for the next valid second when needed,
  up to a few seconds; past that it stamps the entry anyway rather than
  parking the request, because a timestamp briefly ahead of a peer's clock
  self-heals whereas a non-increasing one bricks the DID. This process-local
  lock matches the VTA's single-process deployment model and does not
  coordinate replicas.
- **Serialization does not make a prebuilt document current.** `document` is a
  complete replacement, not a patch, so an update carrying one is refused with
  `409` if the chain moved while that update waited its turn — otherwise a
  later, structurally valid append would silently replace an intervening edit.
  A caller deriving `document` from an earlier read should send that entry's
  `expectedVersionId`, which pins the version explicitly and takes the richer
  precondition path. Updates that carry no document (key rotation,
  watchers, ttl) compose onto whichever head they find and are never refused
  on this ground.
- **Watchers** must be `https://` URLs in production builds (`http://`
  allowed under `cfg(debug_assertions)` for local dev), no fragment,
  no query string.
- **Out of scope for these endpoints**: deactivate, migrate-to-new-URL,
  portable toggle. The underlying `didwebvh-rs` library exposes them
  but the VTA reserves separate operations for those.

## Promoting a serverless DID to a server-managed one

If a DID was created with `server_id: "serverless"` (no webvh host
at the time) and the operator later wants it published to a host,
use:

```bash
pnm did-mgmt servers add --id primary --did did:web:webvh.example.com
pnm did-mgmt dids register --did <serverless-did> --server primary
```

The second command pushes the existing local `did.jsonl` to the
host and flips `server_id` so subsequent updates auto-publish.
The DID identifier is unchanged. See
`docs/02-vta/runtime-service-management.md` for the full
walkthrough. Refused if the DID is already server-managed.

## Checking and repairing stored logs

At each start the VTA verifies every `did:webvh` log it stores and reports what it
finds in its log output. To see the same list, stop the VTA and run
`vta did-mgmt dids check-logs`.

| Finding | What it means | What to do |
|---|---|---|
| The log does not verify | **A failure.** The VTA uses no document from it and does not serve it at `GET /did/{did}/log` or at its own `did.jsonl` path | Compare it with the `did.jsonl` its host publishes, and put the right one back with `vta did-mgmt dids restore-log <did> --file did.jsonl` |
| It lacks the version its host confirmed | **A failure.** It may be an old copy | As above |
| It was signed with a key of another context than its record's | **A failure.** An earlier version did not refuse such an entry. The log is not used at a start, served, registered at a server or updated, whatever its record says | Compare it with the `did.jsonl` its host publishes, entry by entry. Where the DID belongs to the context that keeps its keys, put the published log and the record there: `vta did-mgmt dids restore-log <did> --file did.jsonl --context <context>` |
| A key that signed it lies under no context's keys | To look at. Its context was deleted, or an old version kept the key elsewhere. The DID resolves from its host, except this VTA's own | Nothing, where the DID resolves from its host |
| Its witness proofs are not stored | To look at. The entries verify | Nothing, where the DID resolves from its host |
| Its record is in another context than its keys | To look at. Usual where the keys were moved on purpose | Find who imported the DID and who changed it ([below](#who-imported-or-changed-a-did)), and check that you expect them. The DID can't be updated until its record is in the context of its keys (below) |
| It lists, or once listed, a key only another context keeps | To look at. Usual where the DID was given that key on purpose | If the key was made for the DID, and was renamed or moved since, revoke it |

Run `check-logs` after an upgrade, and after you restore a backup made by an earlier
version: that backup holds logs as the earlier version kept them. A restore adds what
this VTA knew of its DIDs and keys to what the backup brings; it never drops it.

### Which stored logs a start uses

The VTA knows a DID's document at a start, without its host, where it can tell from its
own keys that the log is the DID's: the DID began with a key made in the context its
record is in, no key of another context signed the log, and only keys kept there can
sign the next entry. Every other DID resolves from its host, and the log output names
it. That covers these cases:

| DID | At a start |
|---|---|
| Made here, by any version, and in its own context | Known, as before |
| In a backup restored here | Known: the backup brings its keys and its context with it |
| Put in the context of its keys with `restore-log` | Known |
| Imported again into the context that made it | Known while its document lists only keys kept here |
| Made with a signing key of another context | Not used, and a failure in `check-logs`, until its record is in that context |
| Begun elsewhere, or its first key no longer recorded here | From its host |
| This VTA's own | Known, unless its record is in another context than `vta` or another context's key signed it. Even then, while its document lists only the VTA's own keys |

### A DID whose record is in the wrong context

Deleting a DID, or the context it is in, is refused while a key named for it is kept in
a context the caller does not administer. A deletion never removes such a key, whoever
asks. An operator settles whose the DID is, with the VTA stopped:

- **It belongs to the context that keeps its keys.** Put the record there:
  `vta did-mgmt dids restore-log <did> --file did.jsonl --context <context>`.
- **It belongs to neither, or its record is not wanted.** Delete it:
  `vta did-mgmt dids delete <did>`. The keys of other contexts stay. The DID's
  access-control entry goes with it; grant it again if the DID still needs one.

### A DID that another context imported first

`vta/webvh/dids/create` with a `didLog` keeps one record for each DID, in the context
that imported it. An import into a second context is refused, and the refusal tells the
second caller that this VTA already keeps the DID. A `did:webvh` log is public, so the
first importer need not be the DID's owner. An import gives its context no use of a key
this VTA keeps for the DID in another context, so that context can't update the DID: the
key that signs its log must be one of the context its record is in. If the wrong context
has it, delete the record as above, then import it into the right one.

Earlier versions did not make this check, and an upgrade does not change a stored log. So
compare the log of such a DID, as below, before you rely on its stored document.

### Before you grant a DID an access-control entry again

An entry admits whoever holds a key the DID's document lists. Before you grant one to a
`did:webvh` this VTA keeps, above all one that was deleted here or whose keys are
elsewhere:

1. Find who imported it and who changed it (below). Each must be one you expect, for the
   context the DID belongs to.
2. Compare its stored log with the `did.jsonl` its host publishes now. An entry the host
   does not have was added here. With no host, compare the keys in the document with the
   ones its owner gives you, by another way than this VTA.
3. If either is not as expected, don't grant the entry. Delete the record, and import the
   owner's log into the owner's context.

Granting an entry again to a DID that was deleted here is safe only from this version on.
Before you upgrade, don't do it.

### Who imported or changed a DID

| What happened | Where it is recorded |
|---|---|
| An import, by this version or a later one | The audit log: `did.create` with `source=didLog` names the caller, the context and the DID |
| An import refused, because the DID is kept here | The audit log: `did.create`, `denied`, `code=didKept source=didLog` |
| An import by an earlier version | No audit row. The service's own log, if you kept it, has the line `did:webvh created (final mode)` with the DID and the context, not the caller |
| An update or a rotation, by any version | The audit log: the `did.update:` and `did.webvh.rotate_keys` rows |

### Whose key a key is

A private key is released, or signs for a caller, only with authority over every
access-control entry it could act for ([`did-management`](../05-design-notes/did-management.md)
covers the DIDs themselves). The VTA remembers each name, key and context a DID ever
had here, and each name and context a key had, so a rename, a move or a deletion does not
change the answer. Three limits remain:

- A key released before its DID was given an entry is not taken back. Rotate the DID's
  keys before you give it an entry, if anyone exported them.
- An entry for a DID kept elsewhere, whose document lists a key kept here, holds that
  key back only where the entry reaches the key's context.
- A key stays out of another context's reach unless that context already holds its
  private key.

A service that fetches its own keys at start, and whose DID lists its former DID under
`alsoKnownAs`, also needs authority over the former DID's entry. Remove that entry when
the service has moved to its new DID.

## Key records

A key record is stored under the verification method it signs as.

- A new DID's keys take the method ids its document or template gives them. Each
  must be one of the new DID's own: `{DID}#name`, `#name`, or the DID with
  `{SCID}` in it. Any other is refused before a key is made.
- A new record is stored only where there is none. A change to one that is there
  (a rotation, a revocation) is made only to the key and context it was read for.

At every start the VTA compares its records with its DIDs and logs each one that
holds another key than the DID's document gives the method, or is in another
context than the DID. `vta keys check` lists them with the VTA stopped. Neither
changes anything. For each one:

1. Do not sign with, rotate or export the key yet.
2. `pnm did-mgmt dids realign-keys <did> --dry-run` says whether the DID's own
   records are only misnamed, as an old version left those of some templates. If
   so, run it without `--dry-run`.
3. Otherwise the record was written for another key. Look in the audit log at what
   the context it is in did, and when. Restore a backup made before that. A
   backup made after it holds the same record.

Without such a backup, give the DID a new key:

1. Create a key of the same type in the DID's context (`keys/create`).
2. Update the DID (`pnm did-mgmt dids edit`): put that key in the document under a method id
   the DID has not had, in place of the damaged one, and use the new id in every
   relationship that named the old one.
3. Run `pnm did-mgmt dids realign-keys <did>`: the new key takes the new method's
   name.
4. Revoke the damaged record (`keys/revoke`, by its key id). That revokes the
   record alone; the key it was copied from has its own.
5. For the VTA's own DID, restart it: it loads its keys at start.
6. `vta keys check` lists the DID no more.

The update in step 2 is signed as before, for the VTA's own DID too: the key that
signs a DID's log is kept apart from its key records, and if that entry is missing
it is derived again from the active seed. One case is not covered: the entry is
missing and the seed was rotated since the key was made. The VTA then holds no key
it can sign the update with, and only a backup made before the damage helps.

What was encrypted to a replaced key-agreement key stays unreadable, and what a
replaced key signed does not verify with the DID's document.

### Imported and internal keys

The secret of an imported key, and of one made with `--internal`, is stored under
the key's name. The VTA uses a stored secret only for the key it is the secret of,
which it tells by the public key, and never stores one over another.

- Such a key keeps its name. Earlier versions could rename it and left the secret
  under the old name; that key can be renamed back to it, and to no other name.
- Revoking such a key, or deleting its context, destroys its secret, under
  whatever name it is stored. Where the VTA does not find it or cannot tell whose
  it is, the reply says so, `pnm` prints it, and the audit log has a
  `key.secret_destroy` row with the outcome `failure`.
- Deleting a DID, alone or with its context, removes the records of the DID's keys
  and leaves a stored secret where it is. Such a key can have a DID's name where an
  earlier version realigned the DID's records. Revoke it before you delete the DID.
  Afterwards `vta keys check` lists the secret as no recorded key's.

`vta keys check` and the log at start also name these:

| It says | What to do |
|---|---|
| its secret is stored under another name | Others may have used the secret under that name. Replace the key where it is in use and revoke it, which destroys the secret. To use it until then, rename it back; if another key has the name now, first rename that one back to its own. |
| the secret under its name is another key's, and no secret that can be read is stored for it | The other key's secret stays. If the key was imported, restore a backup that holds its secret. If the check also names a stored secret that cannot be read, that may be this key's under an earlier name: do not revoke the key then, since that cannot be undone. Otherwise replace it where it is in use and revoke it. |
| its secret is stored, but no seed generation opens it | Do not revoke the key: that cannot be undone. Start the VTA once, which repairs the archive of old seeds, and check again. Keep the data folder and every backup. If the key was imported, a backup that holds its secret brings it back. Replace and revoke it only when no backup does. |
| no secret that can be read is stored for it | If the key was imported, restore a backup that holds its secret. If the check also names a stored secret that cannot be read, that may be this key's under an earlier name: do not revoke the key then, since that cannot be undone. Otherwise replace it where it is in use and revoke it. |
| revoked, but its secret is still stored | Revoke it again. The reply is that it is revoked, and the secret is destroyed. |
| a secret is no recorded key's, or cannot be read | Nothing uses it, and no key can be imported under that name. If it cannot be read, keep it: it may be a renamed key's. |

A restart is not needed after a repair.

## Open follow-ups

- `did.update` audit event emission.
- End-to-end integration test against `didwebvh_rs::resolve` (the
  log-entry-validity invariant).
