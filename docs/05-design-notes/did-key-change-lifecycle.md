# Changing a DID's keys without stranding whoever holds them

**Status:** draft for the maintainer's review, 2026-12-20. Nothing here is
implemented. The spec changes it proposes come first (see *Spec impact*). The
order of the phases, the form of the acknowledgement and how strict the interim
guard should be are open questions, listed at the end.

## The problem

The VTA mints and custodies the keys of DIDs it does not operate itself. A
mediator, a VTC, a witness, the voting service, the room host and a trust
registry each hold a working copy of their DID's `operational` and `messaging`
keys (VTI-VTA-033).

Every key-changing operation in the VTA assumes that **the VTA is the party
that signs and decrypts**. CONVENTIONS §10.3 says so in as many words for
`messaging`: "the VTA holds both private halves and decrypts with either." For
a DID held elsewhere that is false. The party that actually decrypts is not
told the document changed, and may have no way to find out.

### The incident (staging, 2026-12-20)

The mediator's DID is `did:webvh:QmR5xGk8…:webvh.storm.ws:mediator`. The VTA
holds it in context `mediator`. The mediator is self-mediated: the VTA reaches
the world through it.

The DID was raised from level 1 to level 2 with `vta/dids/upgrade/1.3` and
`previousKeys: keep`. One log entry (versionId `4-QmNgxR…`) did two things:

- it added the level-2 role keys (`attestation` ed25519, `messaging` x25519
  `#z6LSkCq…`, `operational` ed25519);
- it removed `#key-0`, `#key-1` (x25519) and `#mlkem1024-0` from every
  relationship.

Nothing told the mediator. What followed:

- **Inbound broke.** Every sender resolved the new document and encrypted to
  the new key. The mediator logged "No local secret matches any JWE recipient"
  for DIDComm, and "couldn't unpack TSP layer addressed to mediator: HPKE … tag
  mismatch" for TSP.
- **Outbound broke.** The mediator still authcrypted as `#key-1`. Recipients
  refused with "authcrypt sender key binding failed".
- **The mediator could not recover by itself.** Its hourly self-refresh could
  not complete, and a restart booted from the same cache.
- **pnm could not reach the VTA**, because its path also runs through that
  mediator.

Recovery was manual:

1. Stop the VTA.
2. Run `vta contexts reprovision --id mediator` offline, which sealed the
   current keys to a `mediator-setup` sealed-export request.
3. Run phase 2 of `mediator-setup` to install them.
4. Restart.

Even then, senders holding the old document in cache kept encrypting to
`#key-1` until their cache expired.

## What the code does today

Paths below are in this repository at `origin/main` (`982040c44`), and in
`affinidi-messaging-mediator` at `origin/main` (`c0eee538`, under
`crates/affinidi-messaging-mediator/`).

### 1. Operations that change a DID's keys, and what each does to the old keys in the same entry

Every key-role change is one did:webvh log entry, appended through
`vta-service/src/operations/did_webvh/key_role_append.rs`. Each entry also
moves the update authority to its committed successor and commits a fresh one.
The document is re-rendered wholesale from the role keys by
`vta-key-roles/src/render.rs`.

| Operation | Where | New keys | What happens to the old keys **in the same entry** | Safe for a key holder outside the VTA? |
|---|---|---|---|---|
| `vta/dids/upgrade/1.1–1.3` (raise from level 1 to 2) | `operations/did_webvh/key_roles_upgrade.rs`, `trust_tasks/dids_upgrade.rs` | Every role is minted: attestation, operational and messaging (default layout in `layout_to_mint`) | **Every level-1 method is replaced**, including the `keyAgreement` x25519 key and any ML-KEM key (`previous_keys`: "every one of which the raise replaces"). `retire` removes them. `revoke` keeps them listed but marked `revoked`, in no relationship. `keep` keeps only the single `authentication` key, as `operational`. `key-roles-implementation.md` §8c-iii already notes "`retire` is applied without an overlap period". | **No.** Whatever `previousKeys` says, the holder loses its keys before it has the new ones. |
| `vta/dids/posture/set/1.0`, moving up | `key_roles_posture.rs`, `vta-key-roles/src/posture.rs` | ML-DSA-65 operational, ML-DSA attestation, ML-KEM-1024 and MLKEM768-X25519 messaging, as the services require | Classical keys are carried over | Additive. But the holder gets the new PQ keys only at its next refresh, and senders may use them before then. |
| `vta/dids/posture/set/1.0`, moving down | same file (`posture.rs:451-456`) | — | **Every PQ key is retired**, and a retired key never comes back (CONVENTIONS §21.7 item 3) | **No.** |
| `vta/dids/keys/add/1.1–1.4` | `key_roles_add.rs`, `vta-key-roles/src/add.rs` | One role key | None | Additive, with the same refresh lag. |
| `vta/dids/keys/rotate/1.1–1.3` | `key_roles_rotate.rs`, `vta-key-roles/src/rotate.rs` | The successor is published **beside** the predecessor (phase 1 of CONVENTIONS §10.2) | None. The switch is a `KeySchedule` row, not an entry. The predecessor is removed by a later entry, from `keys/retire` or from auto-retire at `overlapUntil` (`key_roles_auto_retire.rs`). Default overlap is `DEFAULT_OVERLAP_SECS`, the 24 h verifier cache cap. | **In the document, yes.** But only the VTA's clock drives the switch and the retirement. Auto-retire publishes the removal whether or not the holder ever loaded the successor. |
| `vta/dids/keys/retire/1.1–1.3` | `key_roles_retire.rs` | — | The key leaves its relationship, `keyRoles` and `verificationMethod`. Its record is retired, so it is never again in a secrets bundle. | Planned, but the holder is never considered. |
| `vta/dids/keys/revoke/1.1–1.3` | `key_roles_revoke.rs` | An emergency replacement is minted if the role would otherwise be empty | The key leaves every relationship, with no overlap (VTI-KEY-123) | **No, by design** (compromise). |
| `vta/webvh/dids/update/1.0, 1.1, 1.4` (level 1 only) | `trust_tasks/webvh.rs`, `operations/did_webvh/update/` | Whatever the caller's document says. 1.4 can add or remove ML-KEM-1024 (`update/ml_kem.rs`) and X-Wing keys (`update/xwing.rs`). | Whatever the caller's document leaves out | Depends on the caller. Setting `pqHybridDidcomm: true` is the caller *vouching* that the holder "fetches the ML-KEM-1024 key … at its next refresh" (`did_webvh/pq_accept.rs:18-23`). |
| `vta/webvh/dids/rotate-keys/1.0` (level 1 only) | `operations/did_webvh/update/rotate.rs` | New material for every key held | **Same ids, new material**, in one entry. The old record is kept as `{id}@{versionId}`, revoked. | **No, and it is the worst case.** The holder cannot even tell from the key id that its key changed. |
| The VTA's own identity | `own_raise.rs`, `own_key_switch.rs`, `own_identity.rs` | — | — | Done carefully, in process. The VTA switches only once the host serves the new document, and retires the old material for good (`vta-service/CLAUDE.md` *Changed own key ids*; `docs/02-vta/mediator-connection.md`). It works because the holder *is* the VTA. |

pnm and `vta-sdk` have no typed client for `upgrade`, `keys/add`,
`keys/rotate`, `keys/retire` or `keys/revoke`. They are sent as raw Trust Tasks,
and appear only in `vta-sdk/src/retry_safety.rs`. The only key-role write with a
client is `pnm did-mgmt dids posture`.

**What the preview shows.** The preview (`IdentityChangePreview`) lists:

- the changes: `addKey`, `retireKey`, `revokeKey`, `rotateUpdateKey`,
  `commitUpdateKey`, `declareAssuranceLevel`;
- the warnings: `roleKeysInBackups`, `noWitnesses`, `singleKeyRole`,
  `attestationReissuanceRequired`, `selfPublish`, `keysRetiredForGood`.

**Nothing in it says that a key being removed is held by someone else.**

### 2. Who holds a VTA-managed DID's private keys, and how each learns of a change

| Holder | How it gets the keys | How it learns of a change |
|---|---|---|
| **Mediator** | At boot (`src/common/config/vta_bootstrap.rs`): when self-mediated and the cache is fresh, it boots from the cache without contacting the VTA. With an expired cache it tries REST, then falls back to the expired cache. The cache (`vta_cache.rs`) is an HMAC'd backend entry with `[secrets] cache_ttl` defaulting to 30 days. | **It polls.** `src/tasks/vta_refresh.rs` runs every `clamp(cache_ttl/4, 5 min, 1 h)`, which is 1 h by default and 6 h when `cache_ttl = 0`. When self-mediated, `src/tasks/vta_loopback.rs` signs `vta/contexts/secrets` as the mediator's VTA credential (a `did:key`), writes it straight into the VTA's queue, and polls the credential's own queue for 30 s. There is no push, no admin reload, and no handler for a notice from the VTA. |
| **VTC** (`vtc-service`) | A sealed bundle at setup. It keeps no VTA credential (`src/setup/refresh.rs`). `bundle_from_raw` hard-codes `#key-0`/`#key-1` (`src/setup/bundle.rs:515-518`). | It does not. An operator-driven `vtc keys request` → `pnm keys bundle` → `vtc keys refresh` exists, **for level-1 did:webs only** (`setup/refresh.rs`). Boot refuses a stale signing key (`stale_signing_key`), also did:webs only. Message key ids fall back to `#key-0`/`#key-1` when resolution fails (`src/messaging.rs:135-150`). |
| **Witness** (`vti-witness`) | A `DidSecretsBundle` per identity, opened once at setup (`src/keys.rs`, `src/setup.rs`). Signs with the first Ed25519 key. | It does not. |
| **Voting service** | Same pattern (`vti-voting-service/src/identity.rs`) | It does not. |
| **Room host** (`room-host`) | Fetches `vta/contexts/secrets` at boot through `vti_secrets::IntegrationOnboarding` (`src/onboarding.rs`), and falls back to its cache | Only at restart. |
| **Trust registry** (`affinidi-trust-registry-rs`) | `integration::startup` at boot, with an offline cache (`trust-registry/src/configs/vta.rs`) | Only at restart. |
| **webvh hosting service** | Uses the VTA only at setup. After that its keys live in its own `ServerSecrets`. | It manages its own **identity generations** (`did-hosting-common/src/server/identity.rs`). Retired key-agreement secrets stay loaded for `rotation_grace_period`. On reload it drops its own DID from the resolver cache. A periodic backstop also runs. This is the in-house model to copy. |
| **openvtc / did-git-sign** | did-git-sign signs through the VTA (`keys/sign-sshsig`) and holds no key. openvtc fetches persona keys when it loads. | No refresh. These are persona DIDs, not service DIDs. |
| **vgi-bridge** (`verifiable-git-infrastructure`) | Keys in memory. `refresh_keys` runs every `key_refresh_secs` and on SIGHUP. | It compares the keys the VTA lists with the keys its document lists, and holds "what its current DID document lists, through every step of a rotation". A second model to copy. |

#### Mediator details that matter for the design (all checked on `origin/main`)

- **Any key id is accepted.** The bundle's `key_id` becomes the secret id
  as-is (`common/config/security.rs`; `vta_refresh.rs::install_secrets`). There
  is no `#key-N` allow-list and no hard-coded `#key-1` outside tests, so level-2
  fragments such as `#z6LSkCq…` load fine.
  - The match is exact on the string. Whether a relative `#z6LS…` id in the
    document matches the absolute id in the bundle has not been checked:
    `find_key_agreement` returns ids as written.
- **Which key it encrypts as is chosen from its own document.**
  `didcomm_compat.rs::pack_encrypted` resolves the mediator's own document
  (300 s resolver cache). It takes the first `keyAgreement` key, in document
  order, that it holds a secret for, on a curve the recipient shares. Until a
  refresh, it can only ever be `#key-1`.
- **TSP and DIDComm v1 keep their boot-time keys until restart.**
  `SharedData.tsp_identity` and `didcomm_v1_identity` are
  `tokio::sync::OnceCell`s (`src/lib.rs:250-257`), filled on first use and
  never refreshed. This is true even after a successful refresh.
- **Old secrets stay in memory, but a restart loses them.** A refresh
  *inserts* (`insert_vec`) and never removes, so old decryption keys survive in
  memory. The cache is replaced with the newest bundle, so a restart loses
  them. There is no persisted grace window.
- **The bundle only carries `Active` key records**
  (`vta-service/src/operations/export.rs::build_did_secrets_bundle`).
  - A staged successor that has not been published is never delivered, nor is
    a retired predecessor.
  - The bundle says nothing about lifecycle, for example "this key is retiring;
    keep it to decrypt until T".
- **Boot guard.** `assert_operating_secrets_cover_key_agreement`
  (`common/config/helpers.rs`) aborts start-up when no loaded secret matches a
  published `keyAgreement` id.
  - So on `main`, a restart after the incident's entry should have *refused to
    start*, unless resolving its own DID failed.
  - Not checked against the staging build.
- **Why self-mediation deadlocks.**
  - The loopback refresh does *not* depend on the mediator DID's keys. Request
    and reply are addressed to the credential `did:key`
    (`vta_loopback.rs::credential_secrets`).
  - What breaks is everything addressed **to the mediator's DID**. That
    includes the VTA's own traffic to its mediator: session authentication, and
    the forward envelope around each outbound message.
  - Those are encrypted to the mediator's `keyAgreement`, which after the entry
    is the new key. So the VTA cannot bring its session up. The loopback request
    sits unread in the VTA's queue, and the refresh times out every hour.
  - *This is inferred from the code paths. It should be confirmed against the
    staging logs.*
- **Resolver TTL.** It is 300 s in the mediator (`conf/mediator.toml`,
  `[did_resolver] cache_ttl`) and in the TDK default. The VTI cache horizon
  that a removal must wait for is longer: `max(document TTL, 24 h)` (CONVENTIONS
  §10.1, VTI-KEY-134). `vta-sdk/src/did_refresh.rs` re-resolves once on an
  unknown key id, which helps a receiver meet a new *signing* key. It does
  nothing for a sender who encrypted to a key the holder lacks.

### 3. Notification and a record of who holds which keys

- **No notification exists.** Nothing in `vta-service`, `vta-sdk`,
  `vta-cli-common`, `vta-key-roles` or `vta-webvh` tells an integration its keys
  changed.
  - `vta/contexts/secrets/1.0` is a pull. Its spec says the holder may act as
    the DID "until those keys are rotated", and stops there.
  - The `vta/notifications/*` family (VTI-NTF) is for principals: a human's
    inbox at their VTA.
  - The closest precedent is the rooms pair `rooms/keys/watch/0.1` and
    `rooms/keys/changed/0.1`: a watch registration, then a push.
- **No durable record of holders exists.**
  - `mark_provisioned` (`operations/collection.rs:798`) stores
    `provisioned:<did> = true`. That means "minted for another party", but not
    which party.
  - The level-2 provisioning record `provision:<holder>\0<nonce>`
    (`did_webvh/key_roles.rs`) only lets a provisioning request resume and
    guards against replay, and it is swept.
  - The ACL entry of the integration's credential exists, and each
    `vta/contexts/secrets` export is audited (`key.secret_export`). So *who
    fetched a context's secrets* can be recovered, but only from the audit log.
- **No guard covers the VTA's own mediator.** Every existing guard is about the
  VTA's own identity (`is_own_identity`, `key_roles_rotate.rs:217`). A change
  to the DID of the mediator the VTA connects through is treated like any other
  DID.

## What the spec already says, and where it diverges

- **VTI-KEY-122 already requires the new key to be published before the old
  one goes.**
  - The new key is published, bound to the same role, before first use and at
    least the validity period earlier.
  - The retiring key may stay listed. "A retiring `messaging` key MAY remain
    listed for as long as messages encrypted to it can still be in transit."
  - But "the node first uses it" assumes the node knows when the *holder*
    starts using it.
- **VTI-KEY-147 conflicts with CONVENTIONS §3.5 on overlap.**
  - VTI-KEY-147 item 2 says a raise retires each replaced key "with overlap
    (VTI-KEY-122)". `upgrade/1.4` step 4 in the Trust Task spec says the same.
  - **CONVENTIONS §3.5 item 2 says the raise "removes every replaced key"** in
    the one change.
  - **The implementation follows CONVENTIONS.** `key-roles-implementation.md`
    §8c-iii lists this as a divergence candidate, but Appendix F does not record
    it yet.
- **VTI-KEY-147 and CONVENTIONS §3.5 talk about "the single key" of a level-1
  identity.**
  - Every VTA-minted service DID at level 1 has at least two: `#key-0`
    (ed25519) and `#key-1` (x25519), plus `#mlkem1024-0` where PQ is on.
  - `keep` has no meaning for the `keyAgreement` key, so a raise always removes
    the key an external holder decrypts with.
- **CONVENTIONS §10.3 (`messaging`)** says "the VTA holds both private halves
  and decrypts with either; senders … SHOULD prefer the later." When the holder
  is outside the VTA, "prefer the later" is exactly what breaks: senders move
  before the holder has the key.
- **CONVENTIONS §21.7 item 1:** a posture change is "one version of the
  document", retirements included.
- **VTI-VTA-030 to 033** (provisioning) describe delivering keys once. They say
  nothing about later changes.
- **VTI-KEY-094** says to select a key by role plus relationship, never by
  fragment. The VTC's `#key-0`/`#key-1` fallbacks (above) diverge from it, and
  a level-2 VTC DID will trip over them.

## The design: add first, holder confirms, remove last, over several entries

### Principles

1. **Every held DID has a holder of record.** For every DID whose `operational`
   or `messaging` keys leave the VTA, the VTA records who holds them. A change
   that removes or replaces a key the holder uses waits on that holder.
2. **The channel between the VTA and the holder must not depend on the keys
   being changed.** Notices and acknowledgements travel between the VTA and the
   holder's **VTA credential** (its `did:key`), not the DID being changed. The
   mediator's loopback already works this way, which is why it survives a
   change to the mediator's DID.
3. **Nothing is removed until two things are true:** the holder has proved it
   holds the replacement, and the cache horizon of the entry that published the
   replacement has passed.
4. **Breaking first is allowed only for compromise, and only deliberately.**
   The operator is told what will break, and how to recover, before applying.

### The holder record

There is one record per held DID, in the VTA store (a `dids` keyspace prefix,
for example `holder:<did>`):

```text
holder:<did> → {
  context,        // the context whose secrets the holder fetches
  holder,         // the integration's credential DID (did:key)
  kind,           // mediator | vtc | witness | voting | room-host | registry | other
  selfMediated,   // true when the VTA's own transport runs through it
  transport,      // how a notice reaches it: tsp | didcomm | none (poll only, or sealed bundle only)
  confirmed: { keys: [kid…], bundleDigest, at },   // last proven possession
  source,         // provision-integration | contexts-reprovision | first secrets fetch
}
```

**When it is written:**

- by `provision-integration`;
- by `vta contexts reprovision`;
- on the first `vta/contexts/secrets` fetch by a credential, since fetching is
  evidence that the credential operates the DID.

`selfMediated` is set when the DID equals the VTA's configured mediator DID. An
operator can list and correct the record with `pnm did-mgmt dids holders`.

### The phases

```mermaid
sequenceDiagram
    autonumber
    participant Op as Operator (pnm)
    participant VTA
    participant Host as webvh host / witness
    participant H as Holder (e.g. mediator)
    participant S as Senders / verifiers

    Op->>VTA: change request (upgrade / rotate / posture / ...)
    VTA-->>Op: preview: phases, holders affected, horizons, warnings
    Op->>VTA: apply (bound step-up)
    Note over VTA: mint new keys (pending)<br/>record the change, phase A
    VTA->>H: secrets/changed {changeId, add:[kids], state: staged}<br/>(to the holder's credential, old keys still work)
    H->>VTA: contexts/secrets 1.1 (pull; staged keys released to the holder of record)
    Note over H: load new secrets beside the old<br/>(can decrypt, not yet preferred)
    H->>VTA: secrets/adopted {changeId, proofs of possession}
    VTA->>Host: entry N: new keys published BESIDE the old, old first (Phase A)
    Host-->>S: document N (both listed)
    Note over VTA,S: wait for the cache horizon of entry N
    VTA->>H: secrets/changed {changeId, switch:[kids], at}
    Note over H: sign / authcrypt / seal TSP with the new keys<br/>keep decrypting with both
    H->>VTA: secrets/adopted {changeId, switched}
    VTA->>Host: entry N+1: new keys first in keyAgreement (Phase C, if order is published)
    Note over VTA,S: wait for the cache horizon of the last entry preferring the old keys
    VTA->>Host: entry N+2: old keys removed (Phase D)
    VTA->>H: secrets/changed {changeId, retire:[kids], holdUntil}
    Note over H: keep old decryption keys until holdUntil, then drop them
    H->>VTA: secrets/adopted {changeId, retired}
    VTA-->>Op: change complete (status)
```

**Phase A: add.**

- One entry publishes the new keys **beside** the old ones, in the same
  relationships (`authentication`, `assertionMethod`, `keyAgreement`, as the
  role requires).
- The old keys stay first in each relationship. Senders that pick the first key
  on a curve then keep using the one the holder already has. The mediator's own
  `pack_encrypted` behaves this way.
- **Recommended refinement:** the holder fetches the new keys and proves it
  holds them **before** the entry is published (steps 4–6 above). Then a sender
  that resolves fresh and picks the new key reaches a holder that can decrypt.
  - This means `vta/contexts/secrets` must release `staged` keys, which it does
    not today. It would release them only to the holder of record.
  - If the maintainer prefers the strict order (publish, then notify),
    CONVENTIONS §10.3's "SHOULD prefer the later" has to become "MUST NOT prefer
    a key until the holder has confirmed it". Senders cannot observe that. See
    open question 1.

**Phase B: notify and adopt.**

1. The VTA sends `secrets/changed` (a new Trust Task, below) to the holder's
   credential, over the transport that works now with the old keys.
2. The holder pulls the bundle and loads the new keys beside the old ones.
3. The holder acknowledges with proof that it holds each new key:
   - for each new signing key, a signature over `{changeId, did, kid, nonce}`;
   - for each new encryption key, the plaintext of a challenge the VTA sealed
     to that key in the notice (HPKE to the X25519 or X-Wing key; encapsulation
     for ML-KEM).
   - Authcrypt from the new `keyAgreement` key would prove an X25519 key, but
     not an ML-KEM one, so the challenge form is the general one.
4. The VTA records the acknowledgement on the holder record.

If the holder does not answer by the change's deadline, the change stays parked
in phase B. Nothing is removed, and the operator sees this in `status`.

**Phase C: switch.**

- Starts once the cache horizon of entry A has passed and the holder has
  adopted the keys.
- The VTA tells the holder to switch: sign, authcrypt and seal with the new
  keys, and keep decrypting with both. The holder confirms.
- **For `keyAgreement`**, this needs a log entry only where preference is
  published as order, which it is. That entry reorders the keys so the new ones
  come first.
- **For signing keys**, it is the existing `KeySchedule` switch (CONVENTIONS
  §10.2 phase 3), now gated on the holder's confirmation as well as the clock.

**Phase D: remove.**

- Only after two things: the holder has confirmed the switch, **and** the cache
  horizon has passed for the last entry that lists the old keys as preferred.
- One entry retires the old keys.
- The notice carries `holdUntil`, which is the removal time plus the horizon.
  Until then the holder keeps the old *decryption* keys, persisted rather than
  only in memory, because senders with a cached document can still encrypt to
  them. It never signs with them.
- This is the existing `keys/retire` and auto-retire, made to wait for the
  holder.

**Emergency path (compromise).**

- `keys/revoke`, and `upgrade` with `previousKeys: revoke`, stay
  break-before-make: VTI-KEY-123 forbids overlap. Revocation is never blocked
  (VTI-KEY-182), so here the guard below only informs.
- Before the apply, the preview states:
  - which holders lose which keys;
  - what fails until they reload: inbound decryption, signing, and TSP until a
    restart;
  - the recovery command for each holder. For a mediator:
    `vta contexts reprovision --id <ctx> --recipient <request.json>` on the VTA
    host, then `mediator-setup --from <bundle> --digest <d>`.
- After the apply, the VTA immediately sends `secrets/changed` with
  `urgent: true`.

**The self-mediated case.** This applies when `holder.selfMediated` is true,
meaning the DID is the mediator the VTA connects through.

- **The VTA refuses** any change that would remove, revoke or replace a
  `keyAgreement` or `authentication` key whose replacement the holder has not
  confirmed it holds. The error is `vta/dids:wouldStrandTransport`, and it names
  the safe sequence.
  - This applies to `revoke` too. It is the one place this design narrows
    VTI-KEY-182. For a compromised mediator key the safe answer is offline: stop
    the VTA, revoke with the offline CLI, reprovision. See open question 3.
- The VTA keeps using the old keys for its own session to the mediator until
  phase C is confirmed. It addresses the mediator by resolving the mediator's
  document, so the key order chosen in phase A matters here as well.
- A loopback refresh can complete while the change is in flight, because it is
  addressed to the credential `did:key`.

### How each existing operation maps onto the phases

| Operation | A: add | B: adopt | C: switch | D: remove | Change needed |
|---|---|---|---|---|---|
| `keys/add` | ✓ (today) | **new**: notify and adopt around the entry | n/a | n/a | Gate on the holder when the role is `messaging`, since senders may choose that key. |
| `keys/rotate` (attestation, operational, messaging) | ✓ (phase 1 today) | **new** | ✓ `KeySchedule`, now also gated on the holder | ✓ `keys/retire` / auto-retire, gated on the holder | Auto-retire waits for the holder's acknowledgement and `holdUntil`. The `messaging` successor is listed *after* its predecessor until C. |
| `keys/rotate` (update) | — | — | — | — | None. The update key never leaves the VTA (CONVENTIONS §5.5). |
| `upgrade` (raise) | **split**: the raise entry publishes the new role keys and the new level, and leaves `#key-1` / `#mlkem1024-0` in `keyAgreement` and `#key-0` in `authentication` as *retiring* | **new** | as for rotate | A later entry retires them, or under `keep` binds `#key-0` as `operational`. | `previousKeys` gains an overlap. The level is declared at A, because the new attestation and update keys are what make it level 2. The leftover keys are only messaging and operational custody, which level 2 permits. Needs CONVENTIONS §3.5 and VTI-KEY-147 aligned. |
| `posture/set` moving up | ✓ | **new** | n/a, or C for `keyAgreement` order | n/a | Gate on the holder for new `messaging` keys. |
| `posture/set` moving down | — | — | — | ✓, after the holder confirms it will stop using the keys | Treat it as a planned retire: notify, wait for confirmation and the horizon, then retire. Amend §21.7 item 1 so this can take two entries. |
| `keys/retire` | — | — | — | ✓ | Gated on the holder: refuse while a holder still needs the key (`vta/dids:heldElsewhere`). |
| `keys/revoke` | — | — | — | ✓ immediately | Inform, never block, except for a self-mediated holder (above). |
| `webvh/dids/update` (level 1, caller supplies the document) | caller's | — | — | caller's | Interim guard only: refuse dropping a held key without an override. The proper path is to raise and use key roles. |
| `webvh/dids/rotate-keys/1.0` (level 1) | ✗ (same ids) | — | — | ✗ | **Refuse on a held DID.** A same-id rotation cannot overlap. Offer instead: raise to level 2, then `keys/rotate`. |
| The VTA's own identity (`own_raise`, `own_key_switch`) | already safe *in process* | n/a (the holder is the VTA) | ✓ | ✓ | None. This is the model the others follow. |

### What the operator sees

The preview of a change on a held DID gains:

- **`holders`**: for each holder, its kind, its credential DID, whether it is
  self-mediated, and which of the keys it holds the change touches.
- **`phases`**: the entries the change will publish (A, C if needed, D), each
  with its earliest time (from the cache horizons) and its gate (the holder's
  acknowledgement).
- **New warnings**:
  - `holderMustAdopt`: names the holder and the transport the notice will use.
  - `holderUnreachable`: there is no way to send a notice, so the change parks
    at B until the operator confirms by hand.
  - `breaksHolder`: only on the emergency path, with the recovery command.
  - `wouldStrandTransport`: the self-mediated case; the change is refused.

### How pnm drives a change across several phases

The change is a durable record in the VTA, not state in pnm. It extends the
existing `KeySchedule` rows, rotation records and plan store
(`operations::dids::plans`, `vta-key-roles/src/rotate.rs`):

```text
change:<changeId> → { did, kind, phase, entries: [versionId…], holders: {credential → ack state},
                      horizons, deadline, initiatedBy, emergency }
```

- **Who moves it forward.** The reconciler that runs auto-retire today
  (`key_role_reconcile.rs`, `key_roles_auto_retire.rs`) advances the change
  when each gate is met. It acts under the initiator's authority, as auto-retire
  already does, so nothing new is authorised.
- **Resuming.** Each step can be resumed. Entries are keyed by `changeId`. After
  a restart the VTA re-reads the change and the host's log and continues, as the
  VTA's own raise already does (R2.1, *Remote-First*).
- **Commands:**
  - `pnm did-mgmt dids changes list [--did]`
  - `pnm did-mgmt dids changes status <changeId>`: the phase, the next gate,
    each holder's acknowledgement, and the earliest next step.
  - `pnm did-mgmt dids changes advance <changeId>`: confirms a manual gate, for
    example a holder that has no notice transport. Needs a step-up.
  - `pnm did-mgmt dids changes abort <changeId>`: allowed before D. It retires
    the successor, as `keys/retire` aborts a rotation today.
- **Transport.** Send these over REST when the DID is the VTA's own mediator,
  for the same reason `docs/02-vta/mediator-connection.md` gives for rotating
  the VTA's own keys.
- **Typed clients.** Add `vta-sdk` clients for `upgrade` and `keys/*` at the
  same time; today they have none.

### New Trust Tasks (spec first, in `dtgwg-trust-tasks-tf`)

- **`vta/contexts/secrets/changed/0.1`**, from the VTA to the holder's
  credential.
  - Carries `changeId`, `did`, `contextId`, `phase`, the `add`, `switch` and
    `retire` key-id lists, `holdUntil`, a deadline, `urgent`, and one challenge
    per new encryption key.
  - **Carries no private key material.** The holder pulls the keys.
  - Confers no authority, as with VTI-NTF-004.
  - Sent end to end to the credential, over TSP or DIDComm.
  - Precedent: `rooms/keys/changed/0.1`.
- **`vta/contexts/secrets/adopted/0.1`**, from the holder to the VTA.
  - Carries `changeId`, the phase reached, one proof of possession per key id,
    and the digest of the bundle loaded.
  - Signed by the credential, **and** each proof signed by its new key.
- **`vta/contexts/secrets/1.1`**: the existing pull, plus each key's lifecycle
  state (`staged`, `active`, or `retiring` with `holdUntil`) and a bundle
  version.
  - Releases `staged` and `retiring` keys only to the holder of record.
  - `1.0` keeps answering with active keys only.

Each new task is also classified in `vta_sdk::retry_safety`.

### Changes on the mediator side (`affinidi-messaging-mediator`)

1. **Handle `secrets/changed`.** Refresh at once (through the loopback when
   self-mediated), then answer `secrets/adopted` with the proofs.
2. **Make the TSP and DIDComm v1 identities reloadable.** Swap the `OnceCell`s
   for something that is re-derived on refresh, such as an `ArcSwap`, so TSP no
   longer needs a restart.
3. **Choose its own keys by lifecycle state, not document order.** Prefer the
   `active` key for the authcrypt `skid` and for TSP. Decrypt with any held key
   that is `staged`, `active` or `retiring`.
4. **Persist retiring decryption keys until `holdUntil`.** Keep them as a
   second generation in the cache (the model in the webvh service's
   `identity.rs`), so a restart during phase D does not drop them.
5. **Drop its own DID from the resolver cache** on refresh and on a notice, as
   the webvh service does.
6. **Boot guard.** When no loaded secret covers the published `keyAgreement`,
   try a REST or loopback refresh before refusing to start, and name the
   reprovision command in the refusal.
7. **Self-mediated boot.** When the cache is "fresh" but no longer covers the
   published document, treat it as expired rather than booting on it.

**Other holders need the same notice handler:** trust registry, room host,
VTC, witness and voting service.

- Until they have it, they are holders with no notice transport. Their changes
  park at phase B until the operator re-delivers the keys and runs `advance`.
- The VTC's `setup/refresh.rs` flow is that manual path today. It needs
  extending from did:webs to did:webvh, and its `#key-0`/`#key-1` fallbacks
  replaced by selection by role (VTI-KEY-094).

### Interim guard (ship first)

This is a small change inside the VTA, made before any of the above.

**Which DIDs count as held.** A DID is held if any of these is true:

- `provisioned:<did>` is set;
- its context's secrets have been exported (the audit `key.secret_export`
  names the context);
- it is the VTA's configured mediator DID.

**What the guard does.** It runs at preview and again at apply, on any plan
whose `retireKey`, `revokeKey` or key replacement touches a `keyAgreement` or
`authentication` key of a held DID:

- The preview warns `heldElsewhere`, naming the holder evidence and the safe
  sequence.
- The apply is refused with `vta/dids:heldElsewhere`, unless the request
  carries `acknowledgeHolderBreak: true`.
- For the VTA's own mediator DID the apply is **refused** outright. The override
  is honoured only from the offline `vta` CLI, with the VTA stopped.

**What the guard says, per operation:**

- **`upgrade`:** "This DID's keys are held by <holder>. A raise replaces its
  `keyAgreement` key in the same entry. Until upgrade supports overlap, raise it
  offline: stop the VTA, apply, `vta contexts reprovision --id <ctx> --recipient
  <req>`, install with `mediator-setup` phase 2, restart."
- **`rotate-keys/1.0`:** refused on a held DID, pointing to `upgrade` then
  `keys/rotate`.
- **`keys/rotate` auto-retire:** withheld unless the holder's last secrets
  fetch postdates the successor's publication. This is a cheap check against
  the fetch's audit record. Auto-retire is already withheld for other reasons
  in some cases.
- **`revoke`:** warns, never blocks (VTI-KEY-182), except on the VTA's own
  mediator (above).

**This guard alone would have prevented the incident.**

### Spec impact (spec first)

**VTI specification (`dtgwg-vti-spec`):**

- **§04 identity keys:**
  - **VTI-KEY-122:** define "the node first uses it" as the *holder's* use.
    Where the keys are held outside the VTA, require the holder's confirmation
    before removal.
  - **VTI-KEY-147:** make item 2 describe an overlap that actually happens.
    Cover a level-1 identity's `keyAgreement` key, not only "the single key".
  - **New requirement:** a VTA MUST NOT remove or replace a key held by a holder
    of record until the holder has proved it holds the successor and the cache
    horizon has passed. Revocation for compromise is the exception.
  - **New requirement:** a VTA MUST refuse a change that strands the transport
    it depends on.
- **§10 VTA, *Provisioning integrations*** (VTI-VTA-030 to 033): add the holder
  of record, the change notice and the acknowledgement. A VTA MUST tell the
  holder of every change to the keys it holds, over a channel that does not
  depend on those keys.
- **Appendix F (divergence register):** record now that the implementation of
  VTI-KEY-147 removes replaced keys with no overlap. Also record the VTC's
  fragment fallbacks against VTI-KEY-094.

**Trust Task conventions** (`dtgwg-trust-tasks-tf`,
`specs/vta/dids/_shared/0.5/CONVENTIONS.md`):

- **§3.5 Raising a level:** item 2's "removes every replaced key" becomes
  "retires it with overlap (§10), or revokes it".
- **§10.2 / §10.3:**
  - phases 3 and 4 gain the holder gate;
  - `messaging` during overlap reads "the VTA *or the holder of record* holds
    both halves";
  - sender preference must not run ahead of the holder (order in
    `keyAgreement`).
- **§11 What a caller sees:** the custody projection of `keys/list` adds the
  holder and the state of its acknowledgement.
- **§21.7 Changing posture:** "one change" becomes "one change, or, where a
  holder of record holds a key being retired, an add and a later retire".
- **§17 Family error codes:** add `heldElsewhere`, `wouldStrandTransport` and
  `holderNotConfirmed`.

**Task specs:**

- `vta/dids/upgrade/1.5`: overlap in `previousKeys`, and `holders` and
  `phases` in the preview.
- `vta/dids/keys/rotate/1.5` and `keys/retire/1.4`: the holder gate.
- `vta/dids/posture/set/1.1`: a downgrade in two entries.
- `vta/webvh/dids/rotate-keys`: refuse on a held DID.
- New tasks: `vta/contexts/secrets/1.1`, `vta/contexts/secrets/changed/0.1`,
  `vta/contexts/secrets/adopted/0.1`, and a
  `vta/dids/changes/{list,status,advance,abort}/0.1` family (or fold it into
  `keys/list`).

**Mediator:** no spec of its own. It implements the holder side of the three
tasks above.

## Open questions for the maintainer

1. **Publish first, or deliver first?** Your direction is A (publish) then B
   (notify and adopt).
   - With VTI-KEY-122's sender rule ("SHOULD prefer the later"), senders that
     resolve fresh would encrypt to a key the holder does not have yet, during
     the gap.
   - Recommendation: deliver the staged keys and get the acknowledgement
     *before* entry A, then publish with the old keys first.
   - Cost: `contexts/secrets` releases unpublished keys to the holder of
     record.
2. **Proof of holding an encryption key.** Is a challenge sealed to each key
   acceptable? Or is authcrypt from the new `keyAgreement` key enough? It is
   enough for X25519, but not for ML-KEM.
3. **A compromised key on a self-mediated mediator.** Refusing `revoke` there
   narrows VTI-KEY-182 ("revocation is never blocked"). Is an offline-only
   revoke an acceptable carve-out?
4. **How strict is the interim guard?** Refuse with an override, or warn only?
   And does "its secrets were ever exported" count as holder evidence, or only
   `provision-integration` and `reprovision`?
5. **Is the raise's level declared at phase A?** This note argues yes: the new
   attestation and update keys carry the level, and the old keys linger only in
   operational and messaging custody. Does the working group agree, including
   with VTI-KEY-201?
6. **Is a key-order entry (phase C for `keyAgreement`) worth having?** The
   alternative is to specify that senders choose by `keyRoles` lifecycle, which
   would need a published `staged` marker. That conflicts with CONVENTIONS §11,
   which deliberately withholds `staged` and `retiring`.
7. **The webvh hosting service manages its own identity generations.** If its
   DID is also VTA-managed, which side owns rotation? Today the two would
   diverge silently.
8. **Not verified:** the staging mediator's build. In particular, whether its
   boot guard fired on restart, and whether relative and absolute key ids match
   for level-2 fragments. Worth confirming from the incident logs before the
   mediator work is scoped.
