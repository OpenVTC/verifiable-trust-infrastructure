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
- `https://trusttasks.org/spec/vta/webvh/dids/update/1.4` — 1.1 plus
  `xwingKeyAgreement` (only to remove X-Wing methods),
  `mlKem1024KeyAgreement` and `pqHybridDidcomm` (see *No X-Wing key* and
  *The ML-KEM-1024 key-agreement key* below). It
  extends 1.1, the same handler serves it, and an approval rule naming any of
  1.0 – 1.4 holds it. 1.2 and 1.3 are not served: this VTA publishes no X-Wing
  key (below), and a caller asks 1.4.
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
could never be updated, rotated or deactivated here again. Leave the member out.
`{}`, which names none, is accepted.

A DID whose log already names witnesses, set by an earlier release, is refused
the same way for every update, key rotation and deactivation, with a message that
says so. Retrying does not help, and removing the witnesses is refused too.

#### The list of witnesses

Witnesses are being added in steps. The first is the VTA's list of the witnesses
it may use. A log names a witness only by its public key, so the list also says
which service holds that key. A witness here is one of a `webvh-witness` service,
or of a hosting daemon that runs one, not a `vti-witness`. With the VTA stopped:

```bash
vta witnesses add north --service 'did:webvh:…' --key z6Mk…
vta witnesses list
vta witnesses remove north
```

`add` needs the network. It first asks the service whether this VTA may use the
witness, and adds nothing if the answer is no. Nothing is signed by that. The
service's operator allows the VTA's DID there first:

```bash
webvh-witness add-acl --did '<the VTA DID>' --role service
```

The list changes no DID, and setting witnesses is still refused. It is in the
backup. No Trust Task changes it: whoever can run the offline command on the
VTA's host can.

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

### No X-Wing key, and no sealing key (`update/1.4`)

Earlier versions listed an X-Wing (sealed transfer version 2) key derived from
the DID's X25519 key-agreement secret. A key derived from a classical secret
gives no post-quantum protection — breaking the X25519 key yields it — so this
VTA no longer offers one, and `update/1.2` and `1.3` are not served:

- `xwingKeyAgreement: true` is refused `vta/webvh/dids/update:xwingKeyNotOffered`.
- `false` removes every X-Wing method, its references and its `@context` term;
  so does every rotation (`rotate-keys`, or a `document` update).
- A supplied `document` listing an X-Wing method without `xwingKeyAgreement` is
  refused `derivedXWingKey` when it is the key the DID's X25519 secret derives,
  else `sealingKeyNotHeld`. A DID still carrying a derived key must remove it
  (`xwingKeyAgreement: false`) before any other update publishes.
- The response reports `xwingKeyAgreement` as the published entry has it
  (always `false` from this VTA).

No DID this VTA manages publishes a sealing key either. A party that wants a
sealed-transfer version 3 answer (ML-KEM-1024, HKDF-SHA384, AES-256-GCM) names a
fresh ML-KEM-1024 key in the request that asks for it —
`external/credentials/issue/0.5`'s `sealingKey` — and the producer seals to that
key alone.

CLI: `pnm did-mgmt dids xwing-key --did <did> --remove [--yes]` (also
`pnm webvh xwing-key-did`). `VtaClient::update_did_webvh_by_did` sends 1.4
when any post-quantum member is set.

### The ML-KEM-1024 key-agreement key and the hybrid DIDComm profile (`update/1.4`)

A sender packs the hybrid post-quantum DIDComm envelope
(`ECDH-ES/1PU+MLKEM1024+A256KW`) to a DID only when its document lists an
ML-KEM-1024 key under `keyAgreement` **and** its `DIDCommMessaging` service
accepts `didcomm/v2;env=pq-hybrid`. `update/1.4` adds both to a log that
already exists — the same DID, in a new entry; no new DID is minted:

```json
{ "did": "did:webvh:Q...:host:slug", "mlKem1024KeyAgreement": true,
  "pqHybridDidcomm": true, "expectedVersionId": "3-Qm..." }
```

- **The key is minted by the VTA and kept by it.** `true` with no ML-KEM-1024
  method listed mints one from the seed under the DID's context (the
  derivation a template's `mlkem1024` slot uses), at the end of the block of
  paths the entry's update and pre-rotation keys take — so a plan peeks the
  path the execution allocates. It is listed as `#mlkem1024-0` (or the first
  unused `#mlkem1024-N`), `Multikey`, controller the DID, under
  `keyAgreement` only, after every X25519 method.
  Its record is kept under the method id with its derivation path; a document
  already listing one the VTA holds is left as it is. The caller never sends a
  key, and a supplied `document` (any version) with an ML-KEM-1024 method the
  VTA does not hold is refused `mlKemKeyNotHeld` — a method the latest entry
  already publishes unchanged is left alone, so a rotation or an older
  document still goes through.
- **Not in force before it is published.** The record is staged inert before
  the entry is committed and promoted only once the host has the entry (or at
  once, for a serverless DID); until then nothing exports or loads it. A crash
  in between is finished by the next update of the DID or at boot.
- `false` removes every ML-KEM-1024 method and its references and, when none
  is left, the `didcomm/v2;env=pq-hybrid` entries in the same entry; each
  removed key's record is retired to `{method id}@{versionId}` (revoked).
- `pqHybridDidcomm: true` adds `didcomm/v2;env=pq-hybrid` beside
  `didcomm/v2` on every `DIDCommMessaging` service (a bare endpoint becomes
  `[{ "uri", "accept" }]`); it needs an ML-KEM-1024 key the
  VTA holds (or mints in the same request) and a `DIDCommMessaging` service, else
  `pqHybridKeyUnavailable`. `false` removes it.
- `noChange`, the update-key rotation and the response follow the alias:
  the response adds `mlKem1024KeyAgreement`, `mlKem1024VerificationMethod` and
  `pqHybridDidcomm` as published.
- `vta/webvh/dids/rotate-keys` rotates the ML-KEM-1024 key with every other
  held key (same id, new key, the old record retired).

**Opting in the VTA's own DID.** The profile on the own DID follows
`did_webvh::pq_accept`'s rule: present exactly while `[crypto]
pq_hybrid_didcomm` is on, an ML-KEM-1024 key is listed and the VTA holds it.
Turn the setting on first (once the VTA's mediator is 0.64 or later), then:

```sh
pnm did-mgmt dids ml-kem-key --did <vta-did> --list --pq-hybrid
```

`--pq-hybrid` while the setting is off is refused naming it. Without
`--pq-hybrid`, the rule decides on any entry that changes the document. The
minted key is loaded into the VTA's live secrets when the entry is published
(the same completion a rotation of the own DID goes through), without ending
the session.

**Opting in a mediator DID the VTA manages.** The mediator receives with keys
it fetches from the VTA (`vta/contexts/secrets`), which exports the key once
it is in force:

```sh
pnm did-mgmt dids ml-kem-key --did <mediator-did> --list --pq-hybrid
```

On a DID that is not the VTA's own the profile is added **only** on this
explicit request: you vouch that whoever receives its DIDComm holds the key
and accepts the envelope (a mediator before 0.64 refuses
`ECDH-1PU+MLKEM1024` forwards), and the VTA records that as
`did.webvh.pq_hybrid_vouched`, naming the service endpoints. The mediator
picks the key up at its next secrets refresh (at most an hour) or restart;
send hybrid traffic after that. Resolvers that cached the previous document
keep packing classical DIDComm until their cache expires.

**When a service holds the DID's keys, do it in two steps.** Listing the key
changes nothing for senders; advertising the profile is what has them use it. The
VTA asks for an acknowledgement before either (`vta/webvh:heldElsewhere`,
VTI-KEY-228), and pnm prints the command again with `--acknowledge-holder-break`:

```sh
pnm did-mgmt dids ml-kem-key --did <did> --list --acknowledge-holder-break
# the service has loaded the key: after its next refresh, a restart, or
#   pnm contexts reprovision --id <context> <recipient flags>, installed there
pnm did-mgmt dids ml-kem-key --did <did> --pq-hybrid --acknowledge-holder-break
```

**The mediator this VTA connects through** takes the first command as well. The
second one is refused there (`vta/webvh:wouldStrandTransport`, VTI-KEY-231): once
the mediator has the key, stop the VTA and advertise the profile offline.

```sh
# VTA stopped; update.json: { "pqHybridDidcomm": true }
vta did-mgmt dids edit --did <mediator-did> --options-file update.json
```

- *It ended without an error:* start the VTA again.
- *It says that the hosting server has not received the entry.* The offline command
  reaches a host over HTTPS only. The entry is written and waits. Start the VTA and
  make any update that changes no key, for example `pnm did-mgmt dids edit --did
  <mediator-did> --ttl 3600 --no-confirm`: it publishes the waiting entry first. A
  key such an entry adds is not in force before that; `vta contexts reprovision`
  leaves it out and names it.
- *The DID is not on a hosting server you registered:* put the new `did.jsonl` on
  your web server yourself (`vta did-mgmt dids get-log`).
- *The mediator's DID is a key-role identity* (level 2): add the ML-KEM-1024 key with
  `vta/dids/keys/add` and the acknowledgement. The same offline command then
  advertises the profile, or takes it back (`{ "pqHybridDidcomm": false }`), and
  changes nothing else of such a DID. It says what senders cannot reach if the
  mediator has not loaded the key, and goes on when you type the DID (or with
  `--no-confirm`). If the hosting server cannot be reached, the signed entry waits
  and the VTA publishes it by itself after its start.
- *Raising its DID to level 2* is offline too: see "Raising the mediator this VTA
  connects through" below.
- *Still without a way on this mediator:* retiring one of its keys at level 2.

A key change of any other kind to that mediator, a removed or replaced key or one
taken out of a relationship, is offline in the same way, with the keys delivered
again (`vta contexts reprovision`) before both are started.

CLI: `pnm did-mgmt dids ml-kem-key --did <did> [--list|--remove]
[--pq-hybrid|--no-pq-hybrid] [--acknowledge-holder-break] [--yes]` (also `pnm webvh ml-kem-key-did`). `--pq-hybrid` without
`--remove` also lists the key, as `--list` does, so the profile always has one the VTA
holds; a refusal prints the command that fixes it.
`VtaClient::update_did_webvh_by_did` sends 1.4 when
`UpdateDidWebvhBody::ml_kem_1024_key_agreement` or `pq_hybrid_didcomm` is set.

### Raising a level-1 identity to level 2 (`vta/dids/upgrade/1.3`)

A single-key (level-1) DID has no key roles, so `dids posture` cannot give it
`hybrid` or `pq`: the VTA refuses with `vta/dids:postureUnsupported` and names
the raise to run first. `vta/dids/upgrade/1.3` (CONVENTIONS §3.5) raises it in
place, keeping its identifier: the VTA mints an `attestation`, an
`operational` and an `x25519` `messaging` key, settles the single key as
`previousKeys` says, moves the update authority to a level-2 key and declares
`keyAssurance: 2`, in one log entry, which also rotates the update key. A level
is never lowered.

```sh
pnm did-mgmt dids upgrade --did <did>          # level 2, previous keys kept
pnm did-mgmt dids posture --did <did> hybrid   # then the posture
```

#### Raising the mediator this VTA connects through

The running VTA refuses this raise (`vta/dids:wouldStrandTransport`): the mediator
could not fetch its new keys over the connection the raise cuts. It is made with the
VTA stopped, in this order:

1. On the mediator, make the key request: `mediator-setup`, phase 1, with
   `vta_mode = "sealed-export"`.
2. Stop the VTA, then the mediator. Offline commands need an unsealed VTA: run `vta
   unseal` first if it is sealed.

   If a hosting server has the mediator's DID, it checks this VTA's signature, so it
   must be able to fetch the VTA's own DID document while the VTA is stopped. A VTA
   that serves that document itself needs a stand-in: write its log with `vta
   did-mgmt dids get-log <vta-did> --out did.jsonl` and serve the file at the same
   address with another web server until step 5. Without it the raise is refused, and
   nothing is changed.
3. On the VTA:

   ```sh
   vta did-mgmt dids upgrade --did <mediator-did>   # [--previous-keys keep|retire]
   ```

   It shows every change and goes on when you type the DID (or with `--no-confirm`).
   It refuses before it signs anything if the DID's hosting server does not answer or
   is not at this VTA's version, if the DID's log needs witnesses, or if another
   change of the DID is in progress. If no registered hosting server has the DID, put
   the new `did.jsonl` where it is served (`vta did-mgmt dids get-log`). That can be
   the mediator itself.
4. Deliver the keys: `vta contexts reprovision --id <context> --recipient
   <request.json> --out <bundle>`, then install the bundle on the mediator
   (`mediator-setup`, phase 2). On a mediator that is already set up, phase 2 needs
   `--force-reprovision`. Do not install a bundle from before the raise again: it holds
   the old keys.
5. Take the stand-in from step 2 away, start the mediator, then the VTA.

Senders that hold the old document fail until their copy expires. The raise is
audited as `did.keys.holder_break` (`pending` before it is signed, then `success` or
`failure`) and `did.upgrade`.

#### If that command was interrupted

If the command stops after it has signed the new entry, the entry is kept. Nobody
knows then whether it was published, so from that moment the VTA hands out none of
the keys it removes, and the new keys are not in force. **The mediator and the VTA may
not connect until the command has been run again.** Run it again with the same DID,
before you start either of them. It publishes the same signed entry, and then you go
on with step 4. It may first wait up to two minutes for the earlier attempt to lapse.

If the VTA is started before that:

- It does not publish the entry. It logs a warning at each start and once a day, with
  the command that finishes the change.
- With the VTA stopped, `vta status` and `vta key-roles plans list` show the same.
- If the hosting server has the entry already, the VTA records the change as done.
  Go on with step 4.

To withdraw the entry instead, use `vta key-roles plans discard <previewId> --reason
<text>`. For a DID on a hosting server it is accepted only once the running VTA
has read that the server still has another version, at least ten minutes after the last
attempt. The signed entry has used the DID's update key, which
is accepted for one raise only, so a later raise needs a new update key first.

An identity that signs through the vault (an active entry of kind
`did-self-issued` or `didcomm-peer` names it) is not moved to `pq`:
`vault/sign-trust-task` attaches one classical proof, which every recipient
refuses from a `pq` signer. The VTA answers `vta/dids:postureUnsupported` and
names the entries. `hybrid` is allowed. An entry added after the identity became
`pq` signs nothing: the request is refused with `policyDeny`.

**A DID a service holds the keys of** (a mediator, a community node, a
registry, the did-hosting service) is not raised to `hybrid` or `pq` by
default: the document would list keys the service does not have, so messages
encrypted to them fail and recipients that require the ML-DSA proof refuse what
it signs. The VTA answers `vta/dids:heldElsewhere` and names the keys. To go
ahead, confirm that the service's software loads and uses each of them, stop
the service, run the command again with `--acknowledge-holder-break` (audited),
re-deliver the keys at once (`vta contexts reprovision`) and start the service.
The way back is `dids posture … classical --acknowledge-holder-break`, which
retires the new keys for good. For the mediator the VTA itself connects
through, the VTA refuses with `vta/dids:wouldStrandTransport` and no
acknowledgement is accepted.

`--previous-keys` is `keep` (default: the single key stays, bound as the
`operational` key only, so what it signed keeps verifying), `retire` (removed
from the document; what it signed stays valid) or `revoke` (it may have been
exposed: kept with `revoked` set to `--compromised-since`, which it then
requires, and everything it signed must be re-issued). Only level 2 is offered:
level 3 needs a recovery commitment the command does not take. `--reason` goes
to the audit trail; `--yes` skips the "Publish?" prompt.

Like `dids posture`, the command asks for the preview first (`dryRun`), prints
every change of the plan (`addKey`, `retireKey`, `rotateUpdateKey`,
`declareAssuranceLevel`, …) and its warnings, then applies that plan by its
`previewId`, resubmitting while the VTA holds it for approval and step-up (up
to ten minutes). A refusal is printed with its code. SDK:
`VtaClient::upgrade_did(&UpgradeRequest)`.

**Replacing a key a service holds itself.** A VTC at level 2 holds its
`operational` and its `messaging` key. Give it a second key before the first one
goes, so that it can always sign and read:

```sh
# Or: messaging --key-type x25519
pnm did-mgmt role-keys add --did <did> operational --key-type ed25519 --acknowledge-holder-break
# On the VTC host: `vtc keys request`, then `vtc keys refresh --take-newest`.
pnm did-mgmt role-keys retire --did <did> operational --key <old key id> --acknowledge-holder-break
```

`add` publishes the new key last in its role, so most senders go on using the
old one. The service cannot take the key before it is published, so the VTA asks
for the acknowledgement here too. Let the service take it right after. After each
change, give the new log to whoever serves it. `retire` takes the old key out of
the role and the document. The VTA cannot see which key the service uses, so
without `--acknowledge-holder-break` it refuses a DID whose keys are held
elsewhere (`vta/dids:heldElsewhere`), and `pnm` says what to do first. With the
flag, `pnm` asks whether the service already uses the new key and sends your
answer as the reason. In a script, give it with the flag:
`--acknowledge-holder-break=switched` or `=not-switched`.

Retire the old `operational` key as soon as the service runs with the new one.
Over TSP a receiver checks a signature against the first Ed25519 key the
document lists, so until the old key is gone others refuse what the service
sends over TSP. DIDComm is not affected.

Use `role-keys revoke --key <key id> --compromised-since <time>` instead of
`retire` only for a key that may have leaked. It publishes that claim: the
document keeps the key, marked as possibly in other hands since that time. It
cannot be undone.

All three show the preview first and wait for your approval. SDK:
`VtaClient::add_role_key`, `VtaClient::retire_role_key`,
`VtaClient::revoke_role_key`.

**The step-up, answered in pnm.** The apply is held for a step-up bound to
the plan (`auth/step-up/approve-request/0.6` in the next step's hint). When it
asks this client's own DID and accepts `didSigned`, `dids upgrade` and `dids
posture` answer it inline: pnm checks that `boundTo` is the binding of the plan
it showed (`vta_key_roles::plan::step_up_binding`), prints the step-up's
reason, asks `Approve this change as <did>? [y/N]`, sends
`auth/step-up/approve-response/0.7` (`decision: approved`, signed by the
client's key for `assertionMethod`) and resubmits the apply. `--yes` skips only
"Publish?"; `--approve` answers the step-up without asking. When the identity
has a passkey (`accepts: ["webauthn"]`), pnm says so and waits for the passkey
approval. SDK: `VtaClient::approve_step_up(&hint)`, the hint from
`NextStep::approve_request`. The VTA verifies a DID-signed approval against a
`did:key` signer.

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
