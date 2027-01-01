# Changing a DID's keys without stranding whoever holds them

**Status:** for review, 2026-12-20. The maintainer decided the open questions
the same day; they are recorded in *Decisions (2026-12-20)* at the end, and the
design below follows them. Nothing here is implemented yet except the interim
guard (*Interim guard*). The spec changes come first (see *Spec impact*).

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

#### What the recovery itself broke

Two further faults surfaced during and after the recovery. Neither is about the
order of the entries, but both are part of the same change and the design has
to cover them.

- **The re-export overwrote the mediator's configuration.** Phase 2 of
  `mediator-setup` (the sealed-export install) rewrote the live `mediator.toml`
  even though it was run with `--config` pointing at it. It reset
  `cors_allow_origin`, `mediator_acl_mode` / `global_acl_default`, `admin_did`,
  `functions_file` and `did_privacy_mode` to the wizard's defaults. CORS had to
  be fixed by hand afterwards; the ACL mode and privacy mode changes were silent.
  **A re-export of a holder's secrets must change only the secrets.** Re-delivery
  is the recovery path this design relies on, so it must be safe to run against
  a configured, live holder.
- **The published document still advertises a capability its keys cannot
  serve.** After the raise, the mediator's document still lists
  `didcomm/v2;env=pq-hybrid` in its `DIDCommMessaging` `accept`, but the raise
  dropped `#mlkem1024-0`, the ML-KEM-1024 key that envelope needs. A sender that
  honours the advertisement has no key to encapsulate to. **A key change must not
  leave a service advertising a capability the remaining keys cannot serve**: a
  raise carries the PQ KEM keys across (as `posture/set` already does when it
  raises a single-key identity: "`#mlkem1024-0` kept"), and any change that does
  remove the last key a service capability needs rewrites the service entry in
  the same entry.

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
| `vta/dids/keys/add/1.1–1.4` | `key_roles_add.rs`, `vta-key-roles/src/add.rs` | One role key | None | Additive, with the same refresh lag; on a held DID an `operational` or `messaging` key needs the acknowledgement (*Interim guard*). |
| `vta/dids/keys/rotate/1.1–1.3` | `key_roles_rotate.rs`, `vta-key-roles/src/rotate.rs` | The successor is published **beside** the predecessor (phase 1 of CONVENTIONS §10.2) | None. The switch is a `KeySchedule` row, not an entry. The predecessor is removed by a later entry, from `keys/retire` or from auto-retire at `overlapUntil` (`key_roles_auto_retire.rs`). Default overlap is `DEFAULT_OVERLAP_SECS`, the 24 h verifier cache cap. | **In the document, yes.** But only the VTA's clock drives the switch and the retirement. Auto-retire publishes the removal whether or not the holder ever loaded the successor. |
| `vta/dids/keys/retire/1.1–1.3` | `key_roles_retire.rs` | — | The key leaves its relationship, `keyRoles` and `verificationMethod`. Its record is retired, so it is never again in a secrets bundle. | Planned, but the holder is never considered. |
| `vta/dids/keys/revoke/1.1–1.3` | `key_roles_revoke.rs` | An emergency replacement is minted if the role would otherwise be empty | The key leaves every relationship, with no overlap (VTI-KEY-123) | **No, by design** (compromise). The holder is told at once (*Notices and answers*). |
| `vta/webvh/dids/update/1.0, 1.1, 1.4` (level 1 only) | `trust_tasks/webvh.rs`, `operations/did_webvh/update/` | Whatever the caller's document says. 1.4 can add or remove ML-KEM-1024 (`update/ml_kem.rs`) and X-Wing keys (`update/xwing.rs`). | Whatever the caller's document leaves out | Depends on the caller; on a held DID an added key needs the acknowledgement too (*Interim guard*). Setting `pqHybridDidcomm: true` is the caller *vouching* that the holder "fetches the ML-KEM-1024 key … at its next refresh" (`did_webvh/pq_accept.rs:18-23`). |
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
| **VTC** (`vtc-service`) | A sealed bundle at setup. It keeps no VTA credential (`src/setup/refresh.rs`). `bundle_from_raw` hard-codes `#key-0`/`#key-1` (`src/setup/bundle.rs:515-518`). | It does not. An operator-driven `vtc keys request` → `pnm keys bundle` → `vtc keys refresh` exists, for level-1 did:webs and for level-2 did:webvh (`setup/refresh.rs`). With a stale signing key a did:webs refuses to start (`stale_signing_key`); a did:webvh starts and reports it (`stale_key_findings`). To replace a key: add one at the VTA, `refresh --take-newest`, retire the old one (`pnm did-mgmt role-keys add` and `retire`); revoke it instead only if it may have leaked. Message key ids fall back to `#key-0`/`#key-1` when resolution fails (`src/messaging.rs:135-150`). |
| **Witness** (`vti-witness`) | A `DidSecretsBundle` per identity, opened once at setup (`src/keys.rs`, `src/setup.rs`). Signs with the first Ed25519 key. | It does not. |
| **Voting service** | Same pattern (`vti-voting-service/src/identity.rs`) | It does not. |
| **Room host** (`room-host`) | Fetches `vta/contexts/secrets` at boot through `vti_secrets::IntegrationOnboarding` (`src/onboarding.rs`), and falls back to its cache | Only at restart. |
| **Trust registry** (`affinidi-trust-registry-rs`) | `integration::startup` at boot, with an offline cache (`trust-registry/src/configs/vta.rs`) | Only at restart. |
| **webvh hosting service** (`[identity] mode = "vta"`, the default) | Provisioned by the VTA at setup (`provision-integration`, a `did-host-*` template). Its operating keys then live in its own `ServerSecrets`. The VTA keeps the update key's successors: the genesis entry commits `nextKeyHashes` to pre-rotation keys only the VTA holds (`operations/did_webvh/mod.rs`, `DEFAULT_PRE_ROTATION_COUNT`). | It keeps **identity generations** (`did-hosting-common/src/server/identity.rs`): retired key-agreement secrets stay loaded for `rotation_grace_period`, and on reload it drops its own DID from the resolver cache. A periodic backstop also runs. This is the in-house model to copy. It cannot publish a key change itself: an entry needs a pre-rotation key it does not hold, and its offline `identity-rotate-keys` refuses a key-role identity outright, deferring to `vta/dids/*`. |
| **webvh hosting service** (`[identity] mode = "self-managed"`, daemon only) | Not from a VTA. The daemon generates its own keys and signs its own log. | It is its own owner (see *The owner*). No VTA holds its keys. |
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

1. **Every DID has one owner of its rotation, and only the owner drives a key
   change.** The owner is not always this VTA (see *The owner* below). A party
   that is not the owner never publishes a key change for the DID; it refuses,
   naming the owner.
2. **Every held DID has a holder of record.** For every DID whose `operational`
   or `messaging` keys leave the owner, the owner records who holds them. A
   change that removes or replaces a key the holder uses waits on that holder.
3. **The holder has the new keys before the world does.** The owner delivers
   the new keys to the holder, and the holder proves it holds them, *before* the
   entry that publishes them (decision 1). A sender that resolves the new
   document can then only reach a holder that can already decrypt.
4. **The channel between the owner and the holder must not depend on the keys
   being changed.** Notices and acknowledgements travel between the VTA and the
   holder's **VTA credential** (its `did:key`), not the DID being changed. The
   mediator's loopback already works this way, which is why it survives a
   change to the mediator's DID.
5. **Nothing is removed until two things are true:** the holder has proved it
   holds the replacement, and the cache horizon of the entry that published the
   replacement has passed.
6. **It is hard to brick a held DID.** Breaking first is allowed only for
   compromise, and online only while another key the holder already holds
   remains in each role and relationship the revocation touches. Revoking the
   last such key, which cuts the holder off, is an offline-command-only action
   (decision 2, a carve-out from VTI-KEY-182). The operator is told what will
   break, and how to recover, before applying.
7. **A key change keeps the document's advertisements true.** A service entry
   never advertises a capability (an `accept` profile, a TSP or DIDComm
   transport) that the keys left after the entry cannot serve.

### The owner

Rotation is owned by the DID's **owner** (decision 4). There is no single
answer to who that is, so the owner is modelled explicitly, per DID:

| Owner | Example | Who drives the phases | What this VTA does |
|---|---|---|---|
| **This VTA** | A mediator, VTC, witness, voting service, room host, registry or did-hosting (webvh) service DID that this VTA minted and whose keys it delivers (VTI-VTA-033) | This VTA | Everything below: deliver, publish, switch, remove, gated on the holder. |
| **Another VTA** | A DID this VTA only resolves or holds a delegated copy of; or a service whose operator moved custody to a different VTA | That VTA | Never publishes a key change. Refuses `vta/dids:notOwner`, naming the owner. |
| **A service owner** | A service that rotates its own keys with no VTA: a did-hosting daemon in self-managed mode, which generates its keys and signs its own log | The service | Treats the DID as foreign for key changes (refuses `notOwner`). Such a DID stays at level 1: key roles need a VTA to hold the `attestation` and the routine `update` key (VTI-KEY-072, VTI-KEY-113). |

The owner is a field of the holder record (below), set when the DID is minted
or provisioned, and changed only by an explicit, audited hand-over (`vta
holders set-owner`, offline), never inferred from who last published
(VTI-KEY-226).

#### A VTA-provisioned service DID is owned by the VTA (2026-12-23)

An earlier draft of this note listed the webvh hosting service as the owner of
its own DID, on the reading that `provision-integration` hands the DID over
once the service has its keys. The code says otherwise, and the decision is
recorded here:

- **A service DID the VTA provisions is owned by the VTA**, whichever service
  it is. The VTA holds the update key and the pre-rotation keys its genesis
  entry commits to (`nextKeyHashes`), so only the VTA can author the next log
  entry; that is what owning the DID's key changes means (VTI-KEY-226: "the VTA
  that manages it"). The service is the **holder of record** of the
  `operational` and `messaging` keys delivered to it (VTI-KEY-227, which a
  service process may hold under VTI-KEY-114); for the
  did-hosting service that is the delivery `provision-integration` makes at
  setup.
- **The did-hosting service in its default `vta` identity mode is such a DID.**
  `provision-integration` is not a hand-over: no update authority leaves the
  VTA. Its generations (`identity.rs`) are how it, as holder, keeps old
  key-agreement secrets through an overlap, not a sign that it drives the
  change. Its offline `identity-rotate-keys` refuses a key-role identity and
  names `vta/dids/*` as the way to change one.
- **A self-managed did-hosting daemon owns its DID** (VTI-KEY-226: "the
  service itself where the service rotates its own keys"). No VTA holds it, so
  none publishes a change, and it stays at key assurance level 1.

So raising the did-hosting service's DID to level 2 (`vta/dids/upgrade`) and
then giving it hybrid keys (`vta/dids/posture/set`) are changes this VTA, as
owner, makes to a held DID. Until the delivery phase below exists
(VTI-KEY-228), the VTA refuses either one with `vta/dids:heldElsewhere` unless
the request acknowledges the holder break (VTI-KEY-233). The acknowledgement
accepts that the document changes *before* the service holds the new keys:
the operator, not the VTA, re-delivers them straight after the change, and
until they arrive the service cannot decrypt messages encrypted to the new
keys. `pnm did-mgmt dids upgrade --layout … --acknowledge-holder-break` and
`dids posture --acknowledge-holder-break` carry it; `--previous-keys revoke`
on a held DID is never acknowledged (VTI-KEY-230), and the CLI offers no
override for it.

The specification records this interim as a divergence: Appendix F.6's row
for VTI-KEY-147, VTI-KEY-229 and VTI-KEY-228 (raise with overlap, delivery
before publication), whose resolution is the refusal with an audited
acknowledgement, then delivery, acknowledgement and overlap
(`vta/contexts/secrets/changed`, `adopted`).

How the did-hosting service takes re-delivered keys today: in its `vta`
identity mode it installs a fresh bundle offline, with the service stopped
(`pnm contexts reprovision --id <context> --recipient <request.json>`, then
the service's `import-secrets --vta-bundle <bundle>`), and restarts. It does
not fetch its keys from the VTA at runtime; a runtime fetch, as the mediator
does (`vta_refresh.rs`), is a planned did-hosting follow-up.

The phases below are written for the owner. Where the owner is another VTA or a
service, that party plays "VTA" in the diagram, and this VTA, if it holds the
keys, plays the holder.

### The holder record

There is one record per held DID, in the owner's store. It is put together when
it is read (`operations::dids::holder_record`), so it cannot disagree with the
evidence each release already leaves:

```text
webvh ▸ holder:<log DID> → {
  owner,          // this VTA | another VTA | a service   (who drives rotation)
  taken: [ {      // credentials that took the keys outside context-secrets-release
    credential,   // absent for an offline export, sealed to a one-time key
    entry,        // its ACL entry's id, which survives a credential change
    kind,         // the template's kind, where provisioning said it
    through, firstAt, lastAt } ],
  clearedAt,      // an operator said nobody holds what was released until then
  importedAt,     // the log was imported, signed elsewhere: the owner is assumed
}
acl ▸ acl-secrets-holder:<entryId>\0<DID> → {   // context-secrets-release
  entry, subject, did, firstReleasedAt,
  confirmed: { keys: [kid…], bundleDigest, at },   // last proven possession
}
```

What the first draft also stored is derived instead: the context is the
identity's, `selfMediated` is the VTA's configured mediator, and the transport
to a holder is chosen when a notice is sent. Only a holder with an ACL row can
prove anything, because its row goes with its entry (VTI-CTX-032).

**When it is written:**

- by `provision-integration`;
- by `vta contexts reprovision`;
- on the first `vta/contexts/secrets` fetch by a credential, since fetching is
  evidence that the credential operates the DID.

A holder may replace its credential, so `credential` is read through `entry`:
the record answers the credential the entry has now. The `provisioned:` and
`secrets_exported:` markers are never deleted. `clearedAt` ends what they say
for key changes, and a release after it is in `taken`. The guard and the record
read them under every name of the log (its did:webvh DID and its did:scid).

An operator lists and corrects the record offline, with the VTA stopped:

- `vta holders list [<did>]`: owner, holders, what each last proved, and the
  evidence that names nobody.
- `vta holders clear <did> [--credential <did>] --reason <text>`: forget a
  holder that is gone. Audited. The next key change no longer allows for it, so
  a holder that is still running is cut off by that change.
- `vta holders confirm <did> --change <id> --holder <did> --gate <gate>
  --reason <text>`: an operator's word that a holder did what a key change waits
  for. Recorded and audited as that, never as a proof. For a revocation
  (`--gate revoked`) no online task takes that word; a revocation cannot be
  ended instead, being published already.
- `vta holders set-owner <did> --vta <did> | --service <did> | --this-vta
  --reason <text>`: record a hand-over. While another party owns the DID this
  VTA refuses to write its log (`vta/dids:notOwner`). Refused while a change is
  being applied, for this VTA's own identity, and with this VTA's own DID as
  the other party (use `--this-vta`). A restore from a backup made before the
  hand-over forgets it: record it again before starting the VTA, or two parties
  can write one log. That works for a did:webvh this VTA has no log of as well
  (created and handed over after the backup): name it as the host lists it.
  `--this-vta` for a DID whose log is not here warns: this VTA cannot sign for
  it, and its slot counts as an orphan again.

A DID deactivated here is not handed over: the deactivation may still be waiting
to be published. The record stays when the DID's log is deleted here, so a
hand-back can still be recorded.

While another party owns a DID, its published log is that party's too. This VTA
does not delete it from the host. `vta did-mgmt dids delete --local-only`, and
`vta/contexts/delete` with `abandonHostCopies`, forget the local log and leave
the host's. Its slot then looks like an orphan, and so it does after a restore:
`vta/webvh/servers/reconcile` names it in
`ext["org.openvtc.other-owner"]`, and `servers/retire-orphan` refuses it
(`notOrphaned`). Where the host names no DID at a slot and the DID is not listed
elsewhere on that domain, the slot counts as its. This VTA does not push the log
it holds either (`vta/webvh/dids/register-with-server`, what an operator runs
after a restore), publish a deactivation, or retire a key on schedule.
A did:webs identity has no holder record yet.

A DID this VTA holds is no orphan either, whatever server its record names: a
restore of another identity's backup detaches every record from its server.
`servers/reconcile` names such slots in `ext["org.openvtc.held-here"]`, and
`servers/retire-orphan` refuses them (`notOrphaned`).

Nor is a slot known to be one that was reserved after the backup this VTA was
restored from: the restore forgot any DID created since, and a hand-over of it.
A restore records when its backup was made (`webvh ▸ restored:gap`), the report
names such slots in `ext["org.openvtc.after-backup"]`, and `retire-orphan`
refuses them until an operator ends that. See
[Backup and restore](../02-vta/backup-restore.md#dids-created-after-the-backup).

### Notices and answers

What the VTA asked each holder, and what each answered, is kept in one row per
DID (`webvh ▸ held-changes:<log DID>`, `operations::dids::held_change`), so it
is in a backup. An ended change is kept 31 days.

- **Notice.** `vta/contexts/secrets/changed/0.2`, signed, to the holder's own
  credential as its ACL entry has it now. It is refused for the mediator this
  VTA connects through, and for a holder reached only through the DID that is
  changing. The push engine repeats it for seven days, each time with fresh
  challenges; a change still waiting then gets a new one. Only challenges'
  nonces and the digests of sealed values are kept.
- **Answer.** `vta/contexts/secrets/adopted/0.2`. It counts only from a holder
  of record that is one of the change's, for the phase the change is in, with
  a proof for every challenge of one of the last eight notices, and naming a
  bundle this VTA released to that entry with the keys in the right states
  (`webvh ▸ held-bundles:<log DID>\0<entryId>`, the last eight, written by
  every release). It is audited (`did.held_change.answered`), refused or not:
  as `pending` before it is recorded, as `success` after.
- **What an answer proves.** `loaded` proves possession of every new key. That a
  holder has `switched`, or has `retired` or destroyed the old keys, is its own
  word: the VTA checks only that it was given a bundle that lets it. A holder
  that lies, or was taken over, can say so while still using the old keys. What
  protects against that is the removal of the key from the document, not the
  answer.
- **A holder that left** (its entry removed or expired, or its release
  capability withdrawn) is told nothing more and not waited for. What an entry
  holds is read again for each notice and answer. The change records when it
  left and which answers are missing, and it is audited
  (`did.held_change.holder_left`): it had the old keys. One cut down to
  `context-messaging-release` counts as having left for the other keys. If
  nobody is left who holds the keys a step is about, a planned change waits for
  an administrator before it publishes or removes anything.
- **An access entry that cannot be read** may be a holder's, so it never counts
  as one that left. A planned change is refused, or waits. A revocation is opened
  all the same: the holders the VTA knows are told, the entry is named in the
  answer, the audit trail and `changes/list`, and the revocation stays open,
  whatever is confirmed, until the entry is repaired or removed, or 90 days have
  passed.
- **A repeat** of the last answer is told what was recorded. An earlier answer
  is `phaseOutOfOrder`, and one for a change that ended is `unknownChange`: the
  holder fetches its keys and follows their states.
- **A revocation** (`keys/revoke`) is published and committed first and never waits
  for a holder (VTI-VTA-063; `changed/0.2`, producer item 5). `upgrade` with
  `previousKeys: revoke` is refused online for an identity a service holds
  (VTI-KEY-230). Should a service take the keys between that check and the
  activation, the same rows and notices cover it. The batch that
  revokes the key's record also records that its holders are owed a notice
  (`keys ▸ role_revoked:<previewId>`, key ids only). The request itself, and
  after it every reconciler pass, raises the DID's `bundleVersion`, opens the
  change and removes that row (`operations::did_webvh::revocation_notices`); a
  VTA that stops in between goes on from there, and one plan opens one change.
  It is audited `did.held_change.revocation`, before a notice is queued:
  `toTell=` names the entries it is for, and each entry that cannot be told has a
  row of its own with outcome `failure` and the reason (`notTold=`): it is reached
  only through the DID, its entry cannot be read or has expired, or it is given
  messaging keys alone now and may have had the key. It may have had it when a
  bundle on record has the key, when it took the keys another way (provisioning
  or an export), when no bundle is on record for it, or when so many are that
  older ones were dropped. Whoever took the keys and has no access entry now has
  such a row too, also beside a holder that is told, and so has whatever the holder
  record does not account for (`holder_record::unnamed_takers`):
  - an audited export of a revoked key, or of one this VTA does not know, by its
    actor. It is accounted for when the actor is recorded as having taken the keys
    or is a holder named in the same record, or when the holder record has the
    release it was part of (provisioning, or an offline export on that channel).
    The actor may have passed the key on to a holder that is named;
  - the marker of an export or of provisioning made before it was recorded who
    took the keys (`notTold=unnamed`). It may be a holder that is named. Once every
    service that has the keys is listed by its access entry, `vta holders clear`,
    offline, ends such a row; without `--credential` it also forgets every
    credential recorded as having taken the keys.

  Known limits: a holder that changed its credential since it exported a key is
  reported by the old one, and an old export whose audit row was pruned can stay
  hidden. An expired entry that is renewed is not
  told later: it loses the key when it next fetches. `toTell=nobody` is a failure
  (another party changes the DID, or whoever took the keys has no entry);
  `toTell=none` is not: the record shows that no service had the key.
- **A notice that cannot be opened**, for example because a key record cannot be
  read, or that is open and cannot be put on record, is tried on every pass. It is audited once after an hour
  (`toTell=nobody yet`, with the cause) and given up after 90 days and 60 more
  failed attempts. For one that is open the row names the change instead
  (`change=…; toTell=unknown yet`): its holders are sent it all the same. An owed
  row that cannot itself be read does not say since when it is owed, so it is
  audited at once, by its key, and again after a restart; it is kept until it is
  repaired. One pass at a time opens and queues notices.
- **It closes** with the holder's answer, with `vta holders confirm` offline,
  when the holder's entry is removed, or after 90 days, which is audited
  (`did.held_change.unanswered`). It first ends every open change that adds a key
  it revoked, and takes the key out of every other, even when it can tell nobody.
  No step publishes a revoked key. It is closed only by a bundle at or after the
  `bundleVersion` it raised that no longer has the key, whatever became of the
  replacement. It does not hold up a hand-over to another owner.
- **Where to see it.** `pnm did-mgmt key-changes list`, and offline
  `vta holders list`. One that ended after 90 days is `unanswered` in
  `changes/list/0.3`. 0.1 has no word for that, nor for a `removal`, and leaves
  both out.
- **Not covered.** A key taken out by a planned removal that was forced with
  `acknowledgeHolderBreak`: `revoke` says a key was compromised, and `retire`
  may only follow an answered `switch`. Its holder finds out at its next fetch.
  The phase `removed` of `changed/0.3` is for it. The VTA can keep, send and
  show such a change, and nothing opens one yet.
- **A holder that has only `context-messaging-release`** is told of messaging
  keys alone, and a phase that gives it nothing to do does not wait for it.

Nothing here publishes or removes a key: the operation that runs the change
does, and asks for the next phase once every holder has answered.

### Who may add or retire a key of a held role

`keys/add` and `keys/retire` ask who the caller is, as a rotation does
(CONVENTIONS §7, §22.8). A caller that holds the keys under
`context-secrets-release`, and the identity itself, get `permissionDenied`. A
caller that was given the keys in another way, such as the administrator a
provisioning made, needs an approval that shows a person was there: a passkey.
This is for the `operational` and `messaging` roles. The keys of the others never
leave the VTA.

### Rotating a key a service holds, as built

`vta/dids/keys/rotate/1.6` runs the phases below for the `operational` and
`messaging` roles (`operations::did_webvh::key_roles_held`). Attestation and
update keys never leave the VTA, and an identity no service holds rotates in
one entry, as before.

- **Start.** Once approved, the new key is minted and staged, nothing is
  published, and the answer is `waitingForHolder` with the change. An earlier
  version of the task cannot say that, so it is refused (`heldElsewhere`). So is
  any version when somebody the VTA cannot ask has the keys: give them
  `context-secrets-release`, or clear a record that is wrong
  (`vta holders clear`).
- **A key made for a holder is nobody's until a change delivers it.** The
  approved plan is claimed before the key is made, and is the claim on the DID.
  A holder is given the key, and an entry is signed with it, only while an open
  change adds it. The pass destroys a key that neither a plan nor an open change
  has. So a VTA that stops before the change is recorded gives the key to
  nobody: the request sent again goes on, or the plan lapses and the key goes.
  The request sent again after the change ended is `previewStale`.
- **Publish** once every holder has answered `loaded`. The holders, the
  initiator's access and the approved key changes are read again first. A holder
  that appeared meanwhile is asked too; if the approved changes no longer fit
  the document, the change ends as `superseded` and its keys are destroyed.
- **Switch** no earlier than the cache horizon of that entry, and **remove** the
  old key at the end of the overlap, but only when every holder has answered
  `switched`. Until then `keys/retire` is refused, and no acknowledgement
  overrides that.
- **While a change is open**, another change of the same role is
  `rotationInProgress`. A revocation is never held up. A new key that is
  revoked, or that the published document lists as revoked, is not published or
  switched to: the change ends as `superseded`. An old key that is revoked is no
  longer named as one to keep.
- **Ending it** (`changes/abort`) is possible until an entry of it is signed, by
  any administrator who could have started it. This is decided under the
  identity's update lock, where entries are signed, so also where publishing was
  decided on and the administrator who started it has gone.
- **If every holder leaves**, the change stops before its next step until an
  administrator says what became of them, or ends it.
- **What moves it on** is the reconciler's pass, from what is stored alone, so a
  restart at any point continues where it stopped.
- **An administrator** follows changes with `vta/dids/changes/list`, says that a
  holder did its part with `changes/advance` (always with a step-up bound to that
  request, recorded as their word, never for the VTA's own mediator), and ends an
  unpublished change with `changes/abort`. A party to the change can do neither.
  A credential that was ever given the identity's private keys needs a passkey
  for both.

### The phases

The order is **deliver → acknowledge → publish beside the old → switch →
remove after the cache horizon** (decision 1).

```mermaid
sequenceDiagram
    autonumber
    participant Op as Operator (pnm)
    participant VTA as VTA (owner)
    participant Host as webvh host / witness
    participant H as Holder (e.g. mediator)
    participant S as Senders / verifiers

    Op->>VTA: change request (upgrade / rotate / posture / ...)
    VTA-->>Op: preview: owner, holders affected, phases, horizons, warnings
    Op->>VTA: apply (bound step-up)
    Note over VTA: mint new keys (staged, unpublished)<br/>record the change, phase A
    VTA->>H: secrets/changed {changeId, add:[kids], state: staged, challenges}<br/>(to the holder's credential; old keys still work)
    H->>VTA: contexts/secrets 1.1 (pull; staged keys released to the holder of record only)
    Note over H: load new secrets beside the old<br/>(can decrypt with both, signs with the old)
    H->>VTA: secrets/adopted {changeId, proofs of possession}
    Note over VTA: phase A gate met: holder holds every new key
    VTA->>Host: entry N: new keys published BESIDE the old, old first (phase B)
    Host-->>S: document N (both listed)
    Note over VTA,S: wait for the cache horizon of entry N
    VTA->>H: secrets/changed {changeId, switch:[kids], at}
    Note over H: sign / authcrypt / seal TSP with the new keys<br/>keep decrypting with both
    H->>VTA: secrets/adopted {changeId, switched}
    VTA->>Host: entry N+1: new keys first in keyAgreement (phase C)
    Note over VTA,S: wait for the cache horizon of the last entry preferring the old keys
    VTA->>Host: entry N+2: old keys removed (phase D)
    VTA->>H: secrets/changed {changeId, retire:[kids], holdUntil}
    Note over H: keep old decryption keys until holdUntil, then drop them
    H->>VTA: secrets/adopted {changeId, retired}
    VTA-->>Op: change complete (status)
```

**Phase A: deliver and acknowledge (no entry).**

1. The VTA mints the new keys as `staged`. Nothing is published.
2. It sends `secrets/changed` (a new Trust Task, below) to the holder's
   credential, over the transport that works now with the old keys. The notice
   names the new key ids and carries one challenge per new encryption key.
3. The holder pulls `vta/contexts/secrets/1.1`, which releases `staged` keys to
   the holder of record and to no one else, and loads them beside the old ones.
   It keeps signing with the old keys.
4. The holder acknowledges with `secrets/adopted`, proving it holds each new key:
   - for each new signing key, a signature over `{changeId, did, kid, nonce}`;
   - for each new encryption key, the plaintext of a challenge the VTA sealed
     to that key in the notice (HPKE to the X25519 or X-Wing key; encapsulation
     for ML-KEM). Authcrypt from the new `keyAgreement` key would prove an
     X25519 key but not an ML-KEM one, so the challenge form is the general one.
     *(The form of this proof is still open; see Decisions.)*
5. The VTA records the acknowledgement on the holder record.

If the holder does not answer by the change's deadline, the change stays parked
in phase A. Nothing has been published, so nothing is broken; the operator sees
it in `status`, and `abort` discards the staged keys.

**Phase B: publish beside the old.**

- Only once phase A's gate is met. One entry publishes the new keys **beside**
  the old ones, in the same relationships (`authentication`, `assertionMethod`,
  `keyAgreement`, as the role requires).
- The old keys stay first in each relationship. Senders that pick the first key
  on a curve keep using the one the holder has always had; a sender that picks
  the new one reaches a holder that can already decrypt it. The mediator's own
  `pack_encrypted` picks the first.
- CONVENTIONS §10.3's "senders … SHOULD prefer the later" is safe under this
  order, because the holder already holds the later.
- The entry keeps every service advertisement true (principle 7). A raise
  carries the PQ KEM keys across, so `didcomm/v2;env=pq-hybrid` stays served.

**Phase C: switch.**

- Starts once the cache horizon of entry B has passed.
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
  break-before-make: VTI-KEY-123 forbids overlap.
- **Online, a revocation on a held DID is allowed only where another key the
  holder already holds remains in each role and relationship the revocation
  empties** (decision 2). The holder then keeps working on the remaining key
  while the replacement goes through phases A to D. This is the case a
  well-run held DID is in when it carries two keys per role.
- **Revoking the last such key**, which fully cuts the holder off, is refused
  online with `vta/dids:lastKeyOfRole`. It is an offline-command-only action:
  stop the VTA, revoke with the offline `vta` CLI, re-deliver the keys to the
  holder (`vta contexts reprovision`), restart. This is recorded as a carve-out
  from VTI-KEY-182 ("revocation … MUST NOT be blocked"): it is not blocked, it is
  moved off the network, where a stolen administrator credential cannot use it to
  brick the service.
- Before an online revocation is applied, the preview states:
  - which holders lose which keys, and which key each keeps using;
  - what fails until they reload: inbound decryption to the revoked key,
    signing with it, and TSP until a restart;
  - the re-delivery command for each holder. For a mediator:
    `vta contexts reprovision --id <ctx> --recipient <request.json>` on the VTA
    host, then `mediator-setup --from <bundle> --digest <d>`.
- After the apply, the VTA immediately sends `secrets/changed` with
  `urgent: true`.

**The self-mediated case.** This applies when `holder.selfMediated` is true,
meaning the DID is the mediator the VTA connects through.

- **The VTA refuses online, with no override,** any change that would remove,
  revoke or replace a `keyAgreement` or `authentication` key whose replacement
  the holder has not confirmed it holds. The error is
  `vta/dids:wouldStrandTransport`, and it names the safe sequence.
  - This includes `revoke`, under the same carve-out: the offline CLI is the
    path for a compromised mediator key.
- The VTA keeps using the old keys for its own session to the mediator until
  phase C is confirmed. It addresses the mediator by resolving the mediator's
  document, so the key order chosen in phase B matters here as well.
- A loopback refresh can complete while the change is in flight, because it is
  addressed to the credential `did:key`.

### How each existing operation maps onto the phases

| Operation | A: deliver + adopt | B: publish beside | C: switch | D: remove | Change needed |
|---|---|---|---|---|---|
| `keys/add` | **new**: deliver before the entry | ✓ (today) | n/a | n/a | Gate on the holder when the role is `messaging`, since senders may choose that key. |
| `keys/rotate` (attestation, operational, messaging) | **new** | ✓ (phase 1 today) | ✓ `KeySchedule`, now also gated on the holder | ✓ `keys/retire` / auto-retire, gated on the holder | Auto-retire waits for the holder's acknowledgement and `holdUntil`. The `messaging` successor is listed *after* its predecessor until C. |
| `keys/rotate` (update) | — | — | — | — | None. The update key never leaves the VTA (CONVENTIONS §5.5). |
| `upgrade` (raise) | **new** | **split**: the raise entry publishes the new role keys and the new level, and leaves `#key-1` / `#mlkem1024-0` in `keyAgreement` and `#key-0` in `authentication` as *retiring*; carries the PQ KEM keys across | as for rotate | A later entry retires them, or under `keep` binds `#key-0` as `operational`. | `previousKeys` gains an overlap. The level is declared in the B entry, because the new attestation and update keys are what make it level 2. The leftover keys are only messaging and operational custody, which level 2 permits. Needs CONVENTIONS §3.5 and VTI-KEY-147 aligned. |
| `posture/set` moving up | **new** | ✓ | n/a, or C for `keyAgreement` order | n/a | Gate on the holder for new `messaging` keys. |
| `posture/set` moving down | — | — | — | ✓, after the holder confirms it will stop using the keys | Treat it as a planned retire: notify, wait for confirmation and the horizon, then retire. Amend §21.7 item 1 so this can take two entries. |
| `keys/retire` | — | — | — | ✓ | Gated on the holder: refuse while a holder still needs the key (`vta/dids:heldElsewhere`). |
| `keys/revoke` | — | — | — | ✓ immediately | Online only while another held key remains per role and relationship; the last one is offline only (`lastKeyOfRole`); refused online on the VTA's own mediator (`wouldStrandTransport`). |
| `webvh/dids/update` (level 1, caller supplies the document) | — | caller's | — | caller's | Interim guard only: refuse dropping a held key without an override. The proper path is to raise and use key roles. |
| `webvh/dids/rotate-keys/1.0` (level 1) | ✗ (same ids) | — | — | ✗ | **Refuse on a held DID.** A same-id rotation cannot overlap. Offer instead: raise to level 2, then `keys/rotate`. |
| The VTA's own identity (`own_raise`, `own_key_switch`) | already safe *in process* | n/a (the holder is the VTA) | ✓ | ✓ | None. This is the model the others follow. |

### What the operator sees

The preview of a change on a held DID gains:

- **`holders`**: for each holder, its kind, its credential DID, whether it is
  self-mediated, and which of the keys it holds the change touches.
- **`owner`**: who drives the change; a preview on a DID this VTA does not own
  is refused `notOwner`.
- **`phases`**: the delivery (A) and the entries the change will publish (B, C
  if needed, D), each with its earliest time (from the cache horizons) and its
  gate (the holder's acknowledgement).
- **New warnings**:
  - `holderMustAdopt`: names the holder and the transport the notice will use.
  - `holderUnreachable`: there is no way to send a notice, so the change parks
    at A until the operator re-delivers the keys and confirms by hand.
  - `breaksHolder`: only on the emergency path, with the recovery command.
  - `wouldStrandTransport`: the self-mediated case; the change is refused.
  - `lastKeyOfRole`: an online revocation that would leave the holder no key
    in a role; refused, with the offline command.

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
- **Commands:** `pnm did-mgmt key-changes`
  - `rotate --did <did> <role>`: preview, approve and start.
  - `list [--did] [--context] [--all]`: what each change waits for, each
    holder's answers and the earliest next step.
  - `advance --did <did> <changeId> --holder <credential> <gate> --reason <why>`:
    the operator's word for a holder that cannot answer.
  - `abort --did <did> <changeId>`: only before anything is published; the new
    keys are destroyed. After that the change can only be completed.
- **Transport.** Send these over REST when the DID is the VTA's own mediator,
  for the same reason `docs/02-vta/mediator-connection.md` gives for rotating
  the VTA's own keys.
- **Typed clients.** Add `vta-sdk` clients for `upgrade` and `keys/*` at the
  same time; today they have none.

### New Trust Tasks (spec first, in `dtgwg-trust-tasks-tf`)

- **`vta/contexts/secrets/changed/0.1`**, from the VTA to the holder's
  credential.
  - Carries `changeId`, `did`, `contextId`, `phase` (`deliver`, `switch`,
    `retire`), the `add`, `switch` and `retire` key-id lists, `holdUntil`,
    `adoptBefore` (the deadline), `urgent`, and one challenge per new key: a
    nonce to sign, or a value HPKE-sealed to the key (suites `x25519`, `xwing`,
    `mlkem1024`).
  - **Carries no private key material.** The holder pulls the keys.
  - Confers no authority, as with VTI-NTF-004.
  - Sent end to end to the credential, over TSP or DIDComm.
  - Precedent: `rooms/keys/changed/0.1`.
- **`vta/contexts/secrets/adopted/0.1`**, from the holder to the VTA.
  - Carries `changeId`, the phase reached (`loaded`, `switched`, `retired`),
    one proof of possession per challenge, and the digest of the bundle
    loaded. Refusals: `unknownChange`, `notHolderOfRecord`, `proofFailed`,
    `phaseOutOfOrder`, `bundleMismatch`.
  - Signed by the credential, **and** each proof signed by its new key.
- **`vta/contexts/secrets/1.1`**: the existing pull, plus each key's lifecycle
  state (`staged`, `active`, or `retiring` with `holdUntil`), a
  `bundleVersion` and a `bundleDigest`.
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
8. **A re-export changes only the secrets.** `mediator-setup`'s sealed-export
   install (phase 2) must not rewrite the live `mediator.toml`. With `--config`
   naming an existing file it installs the delivered secrets into the
   configured secrets backend and leaves every other setting as it was; it
   never resets `cors_allow_origin`, `mediator_acl_mode` /
   `global_acl_default`, `admin_did`, `functions_file` or `did_privacy_mode`.
   If a setting genuinely has to change (a new DID), it prints a diff and asks,
   or refuses under `--non-interactive` without an explicit flag. Re-delivery
   is the recovery path of every phase above, so it has to be safe against a
   configured, live mediator. A regression test runs phase 2 against a
   configured `mediator.toml` and compares every non-secret key.
9. **Advertise only what its keys serve.** On boot and on every refresh, the
   mediator checks its own document: an `accept` profile (for example
   `didcomm/v2;env=pq-hybrid`) whose key it does not hold, or that the document
   no longer lists, is logged as a misconfiguration and not offered in its own
   negotiation, rather than accepted and then failed per message.

**Other holders need the same notice handler:** trust registry, room host,
VTC, witness and voting service.

- Until they have it, they are holders with no notice transport. Their changes
  park at phase A until the operator re-delivers the keys and runs `advance`.
- The VTC's `setup/refresh.rs` flow is the VTC's half of that manual path. It
  takes over the keys of a did:webs, and of a did:webvh at level 2, where it
  selects them by role (VTI-KEY-094) among the keys the document lists and keeps
  the replaced `messaging` key to decrypt with. The VTA's half is missing: a VTC
  provisioned by the VTA has no entry that can be given keys, so a rotation of
  its `operational` or `messaging` key is refused (`heldElsewhere`) before a
  change is opened.

### Changes on the VTA side for capability advertisement

- **A raise carries the PQ KEM keys across.** `upgrade` treats the identity's
  `#mlkem1024-0` (and any X-Wing key) as `messaging` keys of the new level, as
  `posture/set` does when it raises a single-key identity, rather than
  replacing them with nothing. The incident's raise dropped `#mlkem1024-0` and
  left `didcomm/v2;env=pq-hybrid` advertised.
- **Every key-changing entry is checked against its services.** Before an entry
  is signed, the renderer's output is checked: every `accept` profile and
  transport service must be servable by a key the entry still lists. A change
  that removes the last such key either rewrites the service entry in the same
  entry (the operator sees it in the preview) or is refused
  (`vta/dids:capabilityStranded`).

### Interim guard (ship first)

This is a small change inside the VTA, made before any of the above. It is
decisions 2 and 3.

**Which DIDs count as held outside the VTA.** A DID is held if any of these is
true:

- `provisioned:<did>` is set;
- its context's secrets were ever exported or provisioned to someone (the audit
  `key.secret_export` names the context, or a sealed export or reprovision was
  made for it) — decision 3 counts "ever exported" as evidence;
- it is the VTA's configured mediator DID (its transport DID).

**What the guard does.** It runs at preview and again at apply, on every
operation that is break-before-make today: `upgrade`, `posture/set` lowering
and raising (which publishes keys the holder has never had, VTI-KEY-228),
`keys/add` of an `operational` or `messaging` key (for the same reason),
`webvh/dids/rotate-keys`, `keys/retire`, `keys/revoke`, and
`webvh/dids/update` dropping a key or listing a new one. An update is read by
key and relationship, so a key taken out of `keyAgreement` counts although its
method stays. A document that newly advertises the hybrid post-quantum DIDComm
profile counts too, there and in `vta/dids/update`: senders use a listed ML-KEM-1024
key only from then on. did:webs identities are outside the guard, having no holder
record yet.

- **Held DID, planned change** (`upgrade`, `posture/set` in either direction,
  `keys/add`, `rotate-keys`, `keys/retire`, an `update` that drops or adds a key): refused with
  `vta/dids:heldElsewhere`, naming the holder evidence and the safe sequence,
  unless the request carries the explicit override. Every use of the override
  is audited with the holder evidence it overrode, and logged `security_alert`.
  Its `did.keys.holder_break` rows say what became of the change: `pending`
  before the entry is signed or committed (without that row the change is not
  made), then `success` or `failure`. A change whose publish is not confirmed
  stays at `pending` until the reconciler finishes it. A dry run writes none.
- **The VTA's own mediator / transport DID:** refused outright with
  `vta/dids:wouldStrandTransport`. There is no online override. The safe
  sequence is offline.
- **`keys/revoke` on a held DID:** allowed online while another key the holder
  holds remains in each role and relationship the revocation empties. Revoking
  the last one is refused online with `vta/dids:lastKeyOfRole` (decision 2); no
  online override. On the VTA's own mediator, refused as above.

**The override on the wire.** The typed member (`acknowledgeHolderBreak: true`)
comes with the next versions of the tasks (see *Spec impact*). Until VTI pins
them, the VTA reads the override from the payload's framework extension point,
`ext["org.openvtc.holder-break"] = { "acknowledge": true }`, which every pinned
version of these tasks admits. The refusals use the existing conflict shape
(`taskFailed` with `details.reason: conflict`, read by the SDK as
`VtaError::Conflict`), with the code as the first word of the message, until
the codes are pinned. On the `vta/webvh/dids/*` tasks the codes are
`vta/webvh:heldElsewhere` and `vta/webvh:wouldStrandTransport` (framework SPEC
§8.5: a family code's namespace is a prefix of the emitting slug).

Implemented in [OpenVTC/verifiable-trust-infrastructure#3425](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3425).
Not yet guarded there: the scheduled auto-retire at the end of a rotation's
overlap.

**What the guard says, per operation:**

- **`upgrade`:** "This DID's keys are held by <holder evidence>. A raise
  replaces its `keyAgreement` key in the same entry, and the holder cannot
  decrypt until it reloads. Re-deliver the keys right after the raise
  (`vta contexts reprovision --id <ctx> --recipient <req>`, then install them at
  the holder), or wait for overlap support. To proceed, re-send with the
  override."
- **`rotate-keys/1.0`:** "a same-id rotation cannot overlap"; points to
  `upgrade` then `keys/rotate`.
- **`keys/retire`:** "the holder may still use <kid>; confirm it has loaded the
  successor, then re-send with the override."
- **`posture/set` lowering:** "retires the PQ keys the holder decrypts with";
  same re-delivery sequence.
- **`posture/set` raising:** names the new keys the holder does not have, and
  says to leave the posture until they can be delivered first, or, to go ahead,
  to confirm that the holder's software uses them, stop it, apply, re-deliver
  and start it again. Lowering the posture is the way back, and retires the new
  keys for good.
- **`webvh/dids/update`:** names the dropped and the added keys, with the
  relationship where the method stays.
- **A key nobody uses yet**, an ML-KEM-1024 key before the profile is advertised or
  a key the VTA does not hold: the acknowledgement counts on the VTA's own mediator
  too. VTI-KEY-231 forbids removing, revoking and replacing there, not listing.
- **`keys/revoke`, last key:** "this leaves the holder no key in <role>. Stop
  the VTA and revoke offline, then re-deliver its keys."
- **Mediator:** "this DID is the mediator this VTA connects through; applying
  it online would cut the VTA off. Stop the VTA and make the change offline,
  then reprovision the mediator (`vta contexts reprovision --id <ctx>
  --recipient <req>`, `mediator-setup` phase 2), then restart."

The offline commands the last two name (an offline revoke and an offline
apply) do not exist yet; the interim guard ships the refusal, and the offline
commands follow.

**This guard alone would have prevented the incident.**

### Spec impact (spec first)

The specification PRs are linked in *Spec PRs* below. Requirement identifiers
are those proposed there; they are final only when those PRs merge.

**VTI specification (`dtgwg-vti-spec`):**

- **§04 identity keys, *Rotation and revocation by role*:**
  - **VTI-KEY-122:** "the node first uses it" is the *holder's* first use;
    where a holder of record holds the key, publication waits for delivery
    (VTI-KEY-228) and removal for the holder (VTI-KEY-229).
  - **VTI-KEY-226 (new), the owner:** every identity has one owner of its key
    changes — its VTA, another VTA, or the service itself — recorded
    explicitly; only the owner publishes a key change, and any other node
    refuses one.
  - **VTI-KEY-227 (new), the holder of record:** the owner records who holds the
    `operational` and `messaging` keys it delivers, and treats any delivery of
    an identity's keys (provisioning, a secrets export, a re-delivery) as
    evidence of a holder.
  - **VTI-KEY-228 (new), deliver before publish:** a planned change delivers each
    new key to the holder of record, and obtains proof of possession, before the
    entry that publishes it.
  - **VTI-KEY-229 (new), overlap, no stranding:** a key a holder of record holds
    is not removed or replaced until the holder has proved it holds the
    successor and the cache horizon of the entry publishing the successor has
    passed.
  - **VTI-KEY-230 (new), revocation of a held key:** online only while another
    key the holder holds remains in each role and relationship it empties; the
    last one only by an offline command. **VTI-KEY-182** gains the carve-out.
  - **VTI-KEY-231 (new), the node's own transport:** a VTA refuses online, with
    no override, any change that would strand the transport it depends on.
  - **VTI-KEY-232 (new), advertisements stay true:** no entry leaves a service
    advertising a capability its remaining keys cannot serve; a raise carries
    post-quantum key-agreement keys across.
  - **VTI-KEY-147:** item 2 retires every replaced key with overlap under
    VTI-KEY-229, covering every key of a level-1 identity, not only "the single
    key"; the contradiction with CONVENTIONS §3.5 is resolved in favour of
    overlap.
- **§10 VTA, *Provisioning integrations*:** **VTI-VTA-063 (new)**, the change
  notice over a channel that does not depend on the keys being changed, and its
  acknowledgement; **VTI-VTA-064 (new)**, re-delivered key material changes the
  receiving service's key material and nothing else.
- **Appendix F (divergence register):** the implementation removes replaced
  keys with no overlap (VTI-KEY-147, VTI-KEY-229), has no holder record, owner or
  change notice (VTI-KEY-226 – 228, VTI-VTA-063), drops PQ KEM keys on a raise
  (VTI-KEY-232), and the mediator's re-delivery rewrites its configuration
  (VTI-VTA-064). Also the VTC's fragment fallbacks against VTI-KEY-094.

**Trust Task conventions** (`dtgwg-trust-tasks-tf`, a new
`specs/vta/dids/_shared/0.6/CONVENTIONS.md`, extending 0.5):

- **§3.5 Raising a level:** item 2's "removes every replaced key" becomes
  "retires it with overlap (§10), or revokes it"; PQ KEM keys are carried.
- **§10.2 / §10.3:** a phase 0 (deliver and acknowledge) before publication;
  phases 3 and 4 gain the holder gate; `messaging` during overlap reads "the VTA
  *or the holder of record* holds both halves".
- **§11 What a caller sees:** `keys/list` custody adds the owner and holder.
- **§17 Family error codes:** `heldElsewhere`, `wouldStrandTransport`,
  `lastKeyOfRole`, `notOwner`, `holderNotConfirmed`, `capabilityStranded`.
- **§21.7 Changing posture:** "one change" becomes "one change, or, where a
  holder of record holds a key being retired, an add and a later retire".
- **§22 (new) Owners and holders:** the owner model and the guard.

**Task specs:** `vta/dids/upgrade/1.5`, `keys/retire/1.5`, `keys/revoke/1.5`,
`posture/set/1.1` and `vta/webvh/dids/rotate-keys/1.1`, `update/1.5`: the
`acknowledgeHolderBreak` member and the new error codes. New tasks:
`vta/contexts/secrets/1.1`, `vta/contexts/secrets/changed/0.1`,
`vta/contexts/secrets/adopted/0.1`. A `vta/dids/changes/*` family follows once
the phases are implemented.

**Mediator:** no spec of its own. It implements the holder side of the three
tasks above.

### Spec PRs

- VTI specification: [trustoverip/dtgwg-vti-spec#202](https://github.com/trustoverip/dtgwg-vti-spec/pull/202):
  VTI-KEY-226 to VTI-KEY-233, VTI-VTA-063, VTI-VTA-064; VTI-KEY-122, 147 and 182
  amended; terms *key owner* and *holder of record*; six Appendix F.6 rows.
- Key-role conventions and task versions: [trustoverip/dtgwg-trust-tasks-tf#1646](https://github.com/trustoverip/dtgwg-trust-tasks-tf/pull/1646):
  `vta/dids/_shared/0.6` (§3.5, §10, §17, §21.7, new §22); `upgrade/1.5`,
  `keys/retire/1.5`, `keys/revoke/1.5`, `posture/set/1.1`,
  `vta/webvh/dids/rotate-keys/1.1`, `vta/webvh/dids/update/1.5`.
- Change-notice tasks: [trustoverip/dtgwg-trust-tasks-tf#1647](https://github.com/trustoverip/dtgwg-trust-tasks-tf/pull/1647):
  `vta/contexts/secrets/1.1`, `vta/contexts/secrets/changed/0.1`,
  `vta/contexts/secrets/adopted/0.1`.

## Decisions (2026-12-20)

1. **Order: deliver first.** The new keys are delivered to the holder and its
   proof of possession obtained *before* the entry publishing them: deliver →
   acknowledge → publish beside the old → switch → remove after the cache
   horizon. `vta/contexts/secrets/1.1` releases `staged` keys to the holder of
   record only.
2. **Revocation.** Online revocation is allowed only where other keys remain
   present for the role or relationship it empties: make it hard to brick the
   mediator or a service. Revoking the last key of a role, which fully cuts off a
   held DID, is an offline-command-only action. Recorded as a carve-out from
   VTI-KEY-182 (VTI-KEY-230).
3. **Interim guard.** Refuse, with an explicit, audited override, any change
   that retires or removes keys held outside the VTA; refuse outright, with no
   online override, for the VTA's own mediator / transport DID. "This DID's
   secrets were ever exported or provisioned to someone" counts as evidence of
   an outside holder.
4. **Ownership.** Rotation is owned by the DID's owner: this VTA, another VTA,
   or a service owner. Not one size fits all: the owner is modelled explicitly
   (*The owner*), and only the owner drives the phases. A self-managed webvh
   hosting daemon owns its DID; a VTA-managed DID is owned by the VTA,
   including the hosting service's DID when the VTA provisioned it (*A
   VTA-provisioned service DID is owned by the VTA*, 2026-12-23).

### Still open

1. **Proof of holding an encryption key.** A challenge sealed to each key (this
   note's assumption) or authcrypt from the new `keyAgreement` key? The latter
   is enough for X25519, but not for ML-KEM.
2. **Is the raise's level declared in the B entry?** This note argues yes: the
   new attestation and update keys carry the level, and the old keys linger only
   in operational and messaging custody. Does the working group agree,
   including with VTI-KEY-201?
3. **Is a key-order entry (phase C for `keyAgreement`) worth having?** The
   alternative is to specify that senders choose by `keyRoles` lifecycle, which
   would need a published `staged` marker. That conflicts with CONVENTIONS §11,
   which deliberately withholds `staged` and `retiring`.
4. **Not verified:** the staging mediator's build. In particular, whether its
   boot guard fired on restart, and whether relative and absolute key ids match
   for level-2 fragments. Worth confirming from the incident logs before the
   mediator work is scoped.
