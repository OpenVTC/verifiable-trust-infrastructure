# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.75.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.75.0...vta-keyspaces-v0.75.1) — 2027-01-02


### Fixed

- **vta**: Record what became of an acknowledged holder break ([#3713](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3713))

* fix(vta): ask before a key is added to a DID whose keys a service holds

  vta/dids/keys/add publishes a key at once, and a service that holds the
  identity's keys does not have it (VTI-KEY-228). An operational or messaging key
  for such a DID is refused at the preview and at the apply unless the request
  acknowledges it, as a raise of its posture is (VTI-KEY-233). An apply whose
  entry is already signed is finished as before.



## [0.75.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.74.0...vta-keyspaces-v0.75.0) — 2027-01-02


### Added

- **vta-service**: A list of did:webvh witnesses ([#3679](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3679))
- **vta**: Tell the services that hold a revoked key ([#3632](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3632))

* fix(vta): do not audit a delivered key as destroyed with a plan that names it

  The entry that publishes a key delivered to a holder has a plan of its own,
  which names that key. When such a plan lapsed or was replaced, the sweep wrote
  a `did.keys.pendingDestroyed` row with outcome `success` for the key, although
  the key was untouched and could be in use.

  Each pending key is now looked up by its key id. One that is recorded as a key
  of the identity, by whichever plan, is left alone and gets no such row. A key
  that only the plan had is destroyed and audited as before, and a plan whose own
  keys were applied is still kept with a security alert.



### Fixed

- Take the new messaging release, hold approval rules for every version of a task, and bound what a service reads ([#3710](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3710))

* fix!: take the new messaging release, hold approval rules for every version of a task, and bound what a service reads

  This change moves `main` to `affinidi-messaging-sdk` 0.63, `affinidi-tdk` 0.65 and the mediator crates of 0.74.1. With it come clearer limits on what a VTA and a VTC read and keep, approval rules that hold a task in all its versions, and fixes to backups, elections, rooms and key changes.

  The release notes have the steps for operators.

  ## What and why

  **Messaging and documents**
  - Senders that a service knows have places of their own among the messages it handles. When there is no room, a message stays at the mediator and is fetched later.
  - Ids, encoded keys, signatures, lists of keys and sign-in documents have a stated maximum length. The same size applies to a sign-in document on every transport.
  - At most 8 proofs are read on one document, and all of them have to name one signer.
  - A service waits at most 5 seconds when it reads a partner's DID document again. A refusal says that a DID could not be looked up, and the log has the reason.
  - A sender with a `did:scid` is recognised with and without its source.

  **Approval rules**
  - A rule for one version of a task holds every version, and the tasks that do the same. If several rules hold a task, the strictest applies.
  - The passkey routes that the browser uses follow the rules of their tasks.
  - `pnm approvals explain` shows every rule that holds a task.

  **Credentials that others send**
  - A credential counts as a relationship when the holder accepted it: deposited by a client, fetched by the VTA, or issued by a community that the VTA asked to join.

  **Backups and keys**
  - A restored VTA never gives out a key path again. A damaged backup restores as far as it can, and says what is damaged.
  - `keys rotate-seed` and the task `vta/seeds/rotate` are switched off, because a VTA may not start again after a rotation. Imported keys work again in a VTA whose seed was rotated before.

  **Elections**
  - `pnm elections verify` compares the election with the ticket, and says what the board shows of a vote whatever its receipt is worth.
  - The VTA reads the DID documents of the ballot box and the trustees when it takes the ticket.
  - If a vote was sent and its receipt could not be checked yet, the VTA and `pnm` say so.

  **Rooms**
  - A room's profile whose author cannot be looked up is shown as not known yet.

  **Hosted Contexts (`hcp`, off by default)**
  - `hcp/management-client/get`, `set` and `removal-notice` are served in version 0.3, which takes long DIDs.
  - A withdrawn entry is `deleted` in every status. Earlier withdrawals are corrected once.

  **Logs and metrics**
  - Requests are logged and counted under their route. `http_requests_total` now counts.

  **Dependencies**
  - `curve25519-dalek` 4.1.4, the fixed version of the 4.x line (RUSTSEC-2026-0620). The exception for it in `deny.toml` is gone.

  ## Upgrade

  - **Did you ever rotate the seed of this VTA, and has it run without a stop since then?** Do not stop it, not even for this update. Export a backup first (`pnm backup export`), import it into a new VTA (`pnm backup import --move`), and then stop the old one for good.
  - **Backup first.** After you have restored a backup with this version, do not go back to an older one.
  - **Order:** the mediator, the VTA, the VTC, then `pnm`, `cnm` and other clients.
  - **Elections:** update the VTA and the clients that vote together. In an election with trustees, the first vote can be refused once. The VTA says when to try again.
  - **DID documents:** one with more than 64 keys in a list, or more than 8 long ones such as post-quantum keys, is refused. Take old keys out before you update, and do not list more than that afterwards: this version does not stop you.
  - **Approval rules:** if `policy.enforcement` is on, read the section on them in the release notes before you update. A rule may now ask for an approval where it did not before.
  - **Logs and dashboards:** the field `uri=` of the request log is now `route=`, and the label `path` of the VTA's metrics holds the route. Change saved searches, alerts and dashboards.
  - **Communities, groups and contacts** whose credentials nobody deposited in the VTA: deposit the credential once, or add the party to `[notifications] accept_from`.
  - **Code that uses the crates:** raise `affinidi-tdk` and `affinidi-messaging-sdk` in the same step as `vta-sdk`. `CompiledPolicy` of `vta-policy` is a type of its own. `StoredCredential` of `vta-vault` has a new field, `accepted`.

  ## Requirements

  VTI-APV-001, VTI-APV-010, VTI-CTX-036, VTI-CTX-037, VTI-NTF-030, VTI-VOT-011, VTI-VOT-053

  ## Backport

  None from this pull request. `release/fig` gets its own, because the code differs.

  ## Checklist

  - [x] Targets `main` (or is a backport / `release-direct` PR into `release/<name>`)
  - [x] No `version =` edits in any `Cargo.toml`
  - [x] Tests cover the change; `cargo fmt` and `cargo clippy --all-targets -- -D warnings` are clean

- **vta**: Answer find-a-time and event tasks before telling the invitees ([#3693](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3693))

The VTA stores the change and answers, then sends the notifications in the
  background and without holding the store lock. What was not sent is still sent
  by the sweeper, also after a restart. A deleted request leaves only the
  withdrawals it owes, for at most seven days, and an invitation keeps the
  withdrawals of earlier notifications until they are sent.



## [0.74.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.73.0...vta-keyspaces-v0.74.0) — 2026-12-31


## [0.73.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.72.0...vta-keyspaces-v0.73.0) — 2026-12-30


### Added

- **vta-service**: Do not retire slots newer than the restored backup ([#3600](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3600))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.



### Fixed

- Hold DID and key changes, passkeys and rooms to the rights of the entry ([#3606](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3606))

* fix(vta-sdk): refuse a key its DID document marks as revoked or expired

  A key that a DID document marks as `revoked`, or gives an `expires` that has
  passed, verifies no proof (VTI-KEY-127), whatever `created` the proof states
  (VTI-KEY-135). `authorised_method` refuses it although the document lists it
  under the proof's purpose. This is a security fix.

  Any `revoked` counts, one still to come or not a time included, and so does
  an `expires` that is not a time. Such a key does not count among
  the algorithms an identity publishes either (VTI-KEY-222).



## [0.72.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.71.0...vta-keyspaces-v0.72.0) — 2026-12-29


### Added

- **vta-service**: Tell holders of a key change and take their answers ([#3586](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3586))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.

- **vta-service**: Keep a record of who holds and who owns each DID's keys ([#3575](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3575))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.



### Fixed

- **vta**: An access entry moves to a new key at most twice in ten minutes

- `acl/swap-key`, claiming a bootstrap entry and an administrator that
    provisioning mints in place of another count as moves. A further one is
    refused until the older of the last two is ten minutes old, and the refusal
    says when that is.
  - A request that names a DID whose entry has moved is refused. A caller who may
    read the entry is told the DID it has now, also by `vta acl` on the host.
  - A DID that an entry left holds no other entry while that entry exists. The
    entry itself may move back.
  - An administrator that provisioning mints in place of another carries over the
    capabilities of the one it replaces only when it is the first to replace it.
  - Disabling or wiping a device finds its entry again when it moved meanwhile.

  The moves are stored in rows of their own beside the entries, `moved-at:` and
  `moved-to:`. An entry without them has never moved.

- **vta-service**: A deferred presentation presents what its approval listed

- An approval presents the credentials and claims the operator's list named, or
    nothing. It counts once, and runs to its end whatever happens to the caller's
    connection.
  - The approval id is made by the VTA. Read it from
    `credential-exchange/pending/list`.
  - The number and the size of waiting requests are limited, and one answer of the
    list can be shortened. It then says how many more wait.

  Requests that wait from before the update are listed but can only be denied. The
  verifier asks again.

- **rooms**: Decide whether a room is sealed from what its members hold

- A VTA that holds keys for a room signs no cleartext write to it, and `pnm`
    takes no cleartext answer for it. Open rooms are read and written as before.
  - A room's group is founded only with the room's own key.
  - The clients show text from a room, its host or a community as plain text.
  - The console says whether the author signed a downloaded file's digest.

  Update the VTA before `pnm` and the browser plugin: with an older VTA they
  refuse files of open rooms.

- **vta**: Act for another DID only with authority over its entry

A caller signs a document that acts at this VTA as another DID, releases that
  DID's keys, changes its document or deletes it only if the caller could itself
  write that DID's access-control entry. The rule covers every task and every way
  in, and is audited.

  - A DID log is imported only once it verifies, and only for a DID this VTA does
    not keep yet. Stored logs are checked at every start.
  - A DID's log is signed only with keys of the context its record is in.
  - A new key record is stored only where none is, under a name of its own DID.
  - The stored secret of an imported or internal key is used only for that key.
    Such a key keeps its name.
  - A backup, a restore and what reaches the whole VTA need an administrator whose
    entry is not narrowed.
  - `keys/derive-and-sign` signs its payload framed, as `keys/sign` does. A program
    that checks such a signature must frame the payload too.

  For operators: with the VTA stopped, run `vta keys check` and
  `vta did-mgmt dids check-logs` after the update. docs/02-vta/did-webvh-update.md
  says what to do with each finding.

- **vta-service**: Sign requests with both proofs where the recipient needs them ([#3587](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3587))

* fix(vta-service): guard raising the posture of a DID whose keys a service holds

  `vta/dids/posture/set` refused to lower the posture of a DID whose keys are held outside the VTA, but raised one freely. A raise publishes keys the holder has never had: an ML-DSA-65 key under `authentication`, and ML-KEM keys that senders then encrypt to. The holder can't decrypt those messages, and a recipient that requires the ML-DSA proof refuses what it signs. A new key has to be delivered and acknowledged before it is published (VTI-KEY-228).

  The held-key guard now covers a raise as it covers a lowering, at the preview and at the apply: refused with `vta/dids:heldElsewhere`, naming the new keys and the safe sequence, unless the holder break is acknowledged, which is audited. For the mediator the VTA connects through it is `vta/dids:wouldStrandTransport`, with no online override. The VTA's own identity, and a posture that mints no key a holder uses, are unaffected.

  The comments on the operational ML-DSA-65 key said it signs TSP only, and that Trust Task requests keep one Ed25519 proof. CONVENTIONS §21.2 and §21.5 and VTI-KEY-223 say otherwise. They now quote the rule and say what is not done yet.



## [0.71.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.70.0...vta-keyspaces-v0.71.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.70.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.69.0...vta-keyspaces-v0.70.0) — 2026-12-27


## [0.69.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.68.0...vta-keyspaces-v0.69.0) — 2026-12-26


### Added

- **acl**: A context's creator record is a dependant of its creating entry (VTI-CTX-029, VTI-ACL-074 – 079) ([#3518](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3518))

A context created under `context-create` now records its creator by entry
  id, in the ACL keyspace (`acl-ctx-creator:<context>`, `vti_common::acl::
  CreatorRecord`), bound to the context's base path. Kept beside the entries,
  it is transferred or suspended in the same batch that removes its creator
  (VTI-ACL-075), with its departure event (VTI-ACL-079).

  - The creator check (`is_provisioner_of`) asks for the caller's stored entry
    by entry id, an unsuspended record bound to the context as stored, and a
    standing entry that still holds `context-create`. A rotation keeps the
    creator; a re-enrolled subject is not it; a departed creator is the creator
    of nothing even before its record is rewritten.
  - A departure lists the record as a `creatorRecord` dependant, transfers it
    to an adopter whose act scope covers the context's parent
    (`could_adopt_creator_record`), and suspends it otherwise.
  - `acl/suspended/list/0.1` discloses a suspended record to administrators
    covering the context; `acl/suspended/re-establish/0.1` re-establishes it;
    the sweep withdraws it after the review period.
  - Creation claims the context row, then writes the record bound to the
    creator's row as read; deletion removes the record, then the context. A
    gap between the two writes leaves a context with no creator, never a
    creator who should not be one.
  - Legacy `ctx_provisioner:` rows (creator by DID) are migrated at boot:
    bound to the entry under that DID only where it existed before the
    context, recorded suspended otherwise. Until migrated they confer nothing.
    `store_new_provisioned_context` and `context_provisioner` are deprecated.

- **acl**: Transfer or suspend what a departing writer wrote (VTI-ACL-074 – 079) ([#3515](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3515))

* build(vti-specs-core): pin acl/revoke 0.4, acl/show 0.5 and acl/suspended/* 0.1

  The When-a-writer-departs tasks (trustoverip/dtgwg-trust-tasks-tf#1663),
  fetched from the published registry with `trust-tasks update` for these
  slugs only. The registry also marks the older acl/list, acl/revoke and
  acl/show bundles superseded; those bundles are refreshed in place.

  acl/list 0.6, acl/grant 0.5, acl/update 0.6 and acl/swap-key 0.3 are not
  pinned: they need AclEntry 0.5 delegations and expectedVersion, which this
  VTA does not yet serve.

- **vta-service**: Context-secrets-release, the authorization layer for vta/contexts/secrets 2.0 (VTI-CTX-030 – 037) ([#3476](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3476))

Serves `vta/contexts/secrets/2.0` (trustoverip/dtgwg-trust-tasks-tf#1659, pinned here) and adds the additive capability `context-secrets-release` (trustoverip/dtgwg-vti-spec#211, VTI-CTX-030 – 037). With the capability, a provisioner can fetch the keys of one context's DID for the service that runs as that DID, without being an administrator and without `key-export`.

  This replaces the original "creator = owner" design.

  ## What 2.0 does

  - **Sealed keys.** The keys are sealed with sealed transfer v3 (ML-KEM-1024, HKDF-SHA384, AES-256-GCM) to the fresh `sealingKey` the request names, under `PinnedOnly`. They never travel in the clear. The response carries `did`, `bundleVersion`, `bundleDigest` (SHA-256 of the RFC 8785 form of the sealed `secrets`) and `sealedSecrets`.
  - **Recipient order (Conformance items 1 – 7).**
    1. The signer is checked first: a caller whose DID document lists ML-DSA authentication methods must sign with one of them. Then the `sealingKey` (FIPS 203 §7.2 check, single use).
    2. Entitlement and binding.
    3. `notFound`, `failedPrecondition`, `notReleasable`.
    4. The capability's own conditions.
    5. `responseTooLarge`, bounded from the planned keys' types before any key is loaded. If a key can't be measured, that is an internal error, not `responseTooLarge`.
  - **Single-use `sealingKey`.** Its SHA-256 is recorded (`sealing-key:` in `sealed_nonces`) against the first document `id` it arrives with. Any other document presenting the same key gets `sealingKeyInvalid`. The record also lists the bundle ids sealed to the key. The record and the matching `sealed-nonce:` rows are kept until the document can no longer be accepted (its `expiresAt`, or the freshness window, plus the skew), then the storage thread sweeps them.
  - **Duplicates.** A duplicate is dispatched again (`reissued_on_redelivery`). It re-checks entitlement and answers from the DID's current keys, sealed to the same key. No response is kept (`Discloses::Secret`).
  - **`bundleVersion`.**
    - The decision proposes a version, read-only.
    - It is raised only after the size check and the seal succeed.
    - At that point the DID's key state is read again and must match the state the decision read. The raise is a compare-and-set against the row that was read, so an older state can never take a higher version.
    - A release that loses the compare-and-set is discarded as an internal error, and the producer retries.
  - **Cleartext handling.** The cleartext (`ContextSecretsSealed`) zeroizes every private key when dropped. Each key is copied into it exactly once and moved into the seal, never cloned. The canonical form the digest is computed over is held in `Zeroizing`.
  - **Policy gate.** 2.0 goes through the policy gate, so an approval rule on its URI applies on top of the entry's `stepUp`.

  ## Two authorities (VTI-CTX-030 item 3)

  - **An entry `key-export` entitles for the context** gets a VTI-VTA-003 export over 2.0. This holds whether or not the entry also holds the capability.
    - Its scope must cover the context, and the task's own refusals apply in order.
    - Each key passes the export door, which checks `key-export` again. Each key's audit row and the summary row name `authority=key-export`.
    - The DID is recorded as exported, as 1.0 records it. No holder of record is recorded by the entry.
    - It gets the DID's `active` keys only.
    - It is not refused over HTTPS: the seal protects the keys (2.0 *Security*).
  - **An entry holding only `context-secrets-release`** is decided under the capability.

  ## The capability

  ### Granting and keeping it (VTI-CTX-031)
  - Granting it needs unrestricted act authority. No role, no `context-create` and no creator record implies it.
  - It is held only by an entry acting in exactly one context. A later change to that entry's act scope, expiry, `stepUp`, key narrowing or role also needs unrestricted authority, unless the change drops the capability.
  - It follows a rotation of the entry. A hand-off never carries it, and a new entry for the same DID does not get it back.

  ### Authorization (VTI-CTX-034 order)
  1. **Entitlement, before the context is looked up.** The check reads the stored entry. It must be live and identified, hold the capability and name exactly the context asked for. The request must be 2.0, and the binding must be end to end (TSP or DIDComm). Then the entry's `stepUp` applies.
  2. **The task's refusals.**
     - `notFound`.
     - `failedPrecondition`: no DID, the DID is deactivated, or every key is withdrawn.
     - `notReleasable`: a never-exportable, internal or non-exportable key, or the log's update authority.
  3. **The capability's conditions (VTI-CTX-033).** Each one is answered with the same `permissionDenied`, carrying the text of the caller's own `key-export` refusal.
     - The DID is durable (`did:webvh` or `did:scid`), its log is held by this node, and it is not the node's own DID.
     - Each key backs a method in this node's records, with the published public key.
     - Each key is derived strictly under this context's own base (VTI-CTX-037).
     - Each key is in force and within the entry's key narrowing.
     - No identifier of the DID or of any key is an ACL subject.

  The reason for every refusal goes only to the audit trail (`key.secret_export`, `denied`, `condition=…`) and the log.

  ### Accepted residual risk
  A released level-1 key is one of the head entry's `updateKeys`. It can't extend the log, but it could sign a replacement for the head. This is recorded in vti-spec, which recommends witnesses for a released DID.

  ### Holder of record (VTI-CTX-032, VTI-CTX-035)
  - Before any key is loaded, the entry is recorded as a holder of record by its `entryId`, beside any other holders. Staged keys go only to a holder of record, as `state: staged`.
  - Every write that removes the entry or the capability (update, delete, revocation, expiry, context deletion, hand-off) removes these records in the same batch. It also records the removal, which reaches the audit trail as `acl.context_secrets_release.removed`, and raises an alert recommending rotation.
  - The held-key guard counts these records. `prune_holders` is the backstop.

  ### 1.x
  1.x carries keys in the clear, so it is refused to an entry that holds the capability without `key-export`.

  ## Not done

  - **Decryption hold (VTI-KEY-236, VTI-CTX-033 item 4; trust-tasks-tf #1666, vti-spec #226).** A removed `messaging` key a holder of record holds stays `retiring` until the removing entry's cache horizon. The activation that retires its record records `role_hold:<key id>` (its `holdUntil` and the holders' entryIds at publication) in the same batch. Until `holdUntil` it goes to a holder of record named there, as `state: retiring`, for decryption only; never after, never to a later holder, never under `key-export`; a revoked key never. A rotation's `messaging` predecessor past its switch carries its planned hold (`overlapUntil` + horizon) until removal is published. Retiring signing keys and keys under a `retire_pending:` mark stay withheld. Custody admits the hold only under `InForce::DecryptionHoldToHolder`, pinned by `tests/it/decryption_hold_census.rs`. `vta/contexts/secrets/changed/0.2` is pinned but no notice is sent yet (phased change not implemented); `role_keys::decryption_hold` is the value its `retire` notice will state.
  - **Restore.** A restore rolls back `bundleVersion`, the holder-of-record records and the sealing-key records. The module docs say so and recommend rotating the keys of every DID released since the backup was taken.
  - **SHOULD items left out.** The SHOULD warning when a later ACL entry names a released key or DID identifier (VTI-CTX-033) is not implemented. Second-party consent on the grant is left to approval rules.

  ## Tests

  `vta-service/src/trust_tasks/context_secrets_release_tests.rs`, run against real identities:
  - **Every condition above**, through the decision and delivery layers.
  - **The 2.0 handler:**
    - the seal and digest;
    - the `sealingKey` checks and single use;
    - the declared codes;
    - HTTPS refused under the capability;
    - `key-export`-only and both-authority answers;
    - staged keys going to the holder of record only;
    - `responseTooLarge` after entitlement, with nothing loaded and no version raised;
    - the ML-DSA signer refused before the key is decoded;
    - sealing-key and nonce rows swept after acceptance;
    - a key state that changes before the commit raising nothing.
  - **Through the dispatch spine:** a duplicate dispatched again and answered from the current keys, with nothing kept in the accepted-document record; a denying policy rule applied before the handler.

  Results at b04f466cc:
  - **Workspace nextest:** 11214 of 11216 pass. Two tests timed out under full-suite load, `restore_tests::every_backed_up_keyspace_survives_a_round_trip` and `audit_coverage::every_consequential_task_records_an_audit_entry`. Both pass when run alone (63 s and 80 s).
  - **VTC:** 4353 of 4353 pass.
  - **Also clean:** doctests, clippy `-D warnings`, fmt, `check-docs`, and `cargo check -p vta-service --no-default-features --features rest,didcomm`.

  A held `messaging` key is not destroyed when its `holdUntil` passes; the divergence from `vta/dids/keys/retire` 1.5 Conformance item 4 is recorded in Appendix F (trustoverip/dtgwg-vti-spec#229).

- **acl**: Replace the withdrawn hand-off with claimBy bootstrap entries (VTI-ACL-004/053/059, CLT-014/029) ([#3503](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3503))

* fix(bootstrap): refuse the TEE first-boot claim once any administrator exists (VTI-ACL-059)

  VTI-ACL-059 item 3 says the node honours one claim only, "and none once
  any administrator entry exists, whether the claim wrote it or not".
  `enrol_mode_b` checked only the carve-out sentinel, so a host that
  deleted the sentinel (or a torn write that lost it) reopened the claim
  for the configured claim key on a node that already had an
  administrator.

  The claim is now also refused (410 Gone, as a consumed carve-out) when
  the ACL holds any administrator entry: `Role::Admin` or
  `Role::Initiator`, live or expired. The new
  `vti_common::acl::any_administrator_entry` fails closed: a row that does
  not deserialize counts as an administrator. The refusal is logged as a
  security alert and audited (`bootstrap.claim`, denied).

  A torn write that leaves {ACL entry, no sentinel} now stays closed; the
  claim DID still holds its bootstrap entry and can roll it over.



### Fixed

- **vta**: Harden ACL bootstrap, step-up writes and auth challenges (VTI-ACL-059, ACL-053, SES-005/007, AUD-001, LNK-145) ([#3499](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3499))

* fix(bootstrap): refuse the TEE first-boot claim once any administrator exists (VTI-ACL-059)

  VTI-ACL-059 item 3 says the node honours one claim only, "and none once
  any administrator entry exists, whether the claim wrote it or not".
  `enrol_mode_b` checked only the carve-out sentinel, so a host that
  deleted the sentinel (or a torn write that lost it) reopened the claim
  for the configured claim key on a node that already had an
  administrator.

  The claim is now also refused (410 Gone, as a consumed carve-out) when
  the ACL holds any administrator entry: `Role::Admin` or
  `Role::Initiator`, live or expired. The new
  `vti_common::acl::any_administrator_entry` fails closed: a row that does
  not deserialize counts as an administrator. The refusal is logged as a
  security alert and audited (`bootstrap.claim`, denied).

  A torn write that leaves {ACL entry, no sentinel} now stays closed; the
  claim DID still holds its bootstrap entry and can roll it over.



## [0.68.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.67.0...vta-keyspaces-v0.68.0) — 2026-12-23


### Added

- **vta-service**: Serve vault/sign-trust-task/0.4 with item-7a user verification ([#3467](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3467))

A principal at key assurance level 2 or 3 signs an approval (`auth/oob/grant`
  0.5, `auth/step-up/approve-response` 0.8, `task-consent/decision` 0.3) with its
  operational key, and only on its user verification bound to that exact document
  (VTI-KEY-089, `vault/sign-trust-task/0.4` item 7a). The VTA now serves 0.4.

  - Form 1: a `task-consent/decision` (0.2 or 0.3) from the requesting device,
    addressed to the VTA, fresh, approving, its `challenge` and `payloadDigest`
    the envelope's digest, issued by its signer: the device's enrolled UV key
    (which must not be the device's own key), or the device's key with `webauthn`
    or `pin` evidence. The decision id is spent once, after signing and before the
    signature is released; a lost race withholds it. Grant 0.5 also passes the oob
    gate (login only, enrolled device, entry target, grant id burned).
  - Refusals are `notSignable` with the 0.4 reasons (`assertionMethodVersion`,
    `userVerificationRequired` / `Invalid` / `Declined` / `Locked` /
    `FactorRefused` / `Spent`, `attemptsRemaining`), audited; invalid, spent and
    locked ones raise `security_alert`.
  - PIN evidence follows decision/0.3 item 7: refused unless the store is
    encrypted; the guess counter belongs to the signer and survives re-enrolment;
    a salt is unique to its enrolment (registry claimed once at boot, a shared
    older salt refused for both); the proof reaches no log, answer or record.
  - A device may not enrol its own key (compared by key bytes) as its UV key.
  - Spent decision records are swept after their acceptance window.

  Remote approval (form 2) and `approverSigned` evidence are refused for now.



## [0.67.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.66.0...vta-keyspaces-v0.67.0) — 2026-12-20


### Added

- **vta-service**: Refuse key changes that strand a holder outside the VTA (VTI-KEY-230, VTI-KEY-231, VTI-KEY-233) ([#3425](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3425))

The interim held-key guard from the did-key-change lifecycle design note
  ([#3422](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3422)). Every break-before-make key change on a DID whose keys a holder
  outside this VTA uses now checks that holder first, at the preview and
  again at the apply:

  - vta/dids/upgrade (all pinned versions), vta/dids/posture/set lowering
    (any retired key), vta/dids/keys/retire (by request), webvh
    rotate-keys/1.0 and a webvh update dropping or replacing a key:
    vta/dids:heldElsewhere (vta/webvh:heldElsewhere for the webvh tasks,
    SPEC 8.5) unless acknowledged with
    ext["org.openvtc.holder-break"] = {"acknowledge": true}; each
    acknowledged use is audited (did.keys.holder_break) with security_alert.
  - vta/dids/keys/revoke: allowed online only while the role keeps another
    key of the revoked key's type in force (VTI-KEY-182); the last one (and
    a raise with previousKeys: revoke) is vta/dids:lastKeyOfRole, no online
    override (VTI-KEY-230).
  - The VTA's configured mediator DID: vta/dids:wouldStrandTransport /
    vta/webvh:wouldStrandTransport, no online override (VTI-KEY-231).

  Held means: the provisioned: marker, a new durable secrets_exported:
  marker written on every release of a DID's secrets
  (build_did_secrets_bundle), a key.secret_export audit row naming one of
  its keys (releases before the marker), or the configured mediator DID.
  The VTA's own identity and attestation/update keys (never exported) are
  not guarded.

  The pinned task versions declare none of the codes, so each refusal is
  the existing conflict (taskFailed, details.reason: conflict, read by the
  SDK as VtaError::Conflict) with the code as the first word of the
  message; pnm/cnm print the fix. The typed acknowledgeHolderBreak member is
  read too, for the next task versions (dtgwg-trust-tasks-tf).



## [0.66.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.65.0...vta-keyspaces-v0.66.0) — 2026-12-18


### Added

- **vta-service**: Retire a data room through its owner (rooms/owner/retire/0.1, VTI-VTA-021) ([#3406](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3406))

The room's owner ends a data room for good through the VTA holding its keys
  (rooms/owner/retire/0.1, trust-tasks-tf #1638; VTI-VTA-021, VTI-KEY-064):
  the final revocation list (every live entry plus one room withdrawal)
  delivered to every host named, the room's did:webvh deactivated, collection,
  watches and group state ended, and every room key destroyed. Authority is the
  room's own chain, exactly as rooms/owner/revoke — never delete-identifier or
  context-admin authority over the room's DID.

  The named key must be the room's own (matched by key material against an
  assertionMethod method the room's held document lists), else noSigningKey.
  The room's keys are marked retiring as the first write and refused at every
  door from then on (signing of every kind, export, key agreement, derivation,
  the log's update keys; re-checked after signing); collection for the room DID
  stops the moment the marks are written. Only a crate-private RetirementPass
  admits the room's keys, for the final list and the deactivation alone. The
  retirement record makes every other rooms/owner/* act refuse; a repeat answers
  from the record, and a part-finished retirement resumes without signing a
  second list or entry. room_list_delivery is the one retry owner for the
  list's deliveries and a hosted deactivation's publish.

  The final list, rooms/owner/revoke and group/remove name the verification
  method the room's held document lists the key under (revocation::list_method,
  sign_next_as), no longer #key-1 by assumption; the released sign_next keeps
  its signature.



## [0.65.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.63.0...vta-keyspaces-v0.65.0) — 2026-12-17


### Added

- **vta-service**: Provision-integration mints key-role templates at level 2 ([#3378](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3378))

provision-integration accepts a schemaVersion 3 key-role template and
  mints a level-2 did:webvh integration through the VTA's own key-role
  creation (preview, claim, publish, commit). Authority is unchanged: an
  admin of the target context.

  The operator's out-of-band context grant stands as the step-up (decision
  D5, VTI-KEY-180 SHOULD) only when the caller is the holder the signed
  request names: a ProvisioningGrant made by ProvisioningGrant::for_holder,
  constructible only in provision-integration. A relayed request, by a
  super-admin or a context admin, is refused before anything is minted, as
  is a key-role template through the offline `vta bootstrap
  provision-integration`.

  The creation is recorded (dids_plans, provision:<holder>\0<nonce>) before
  its claim, so a resubmission of the same signed request resumes it -
  claims, re-publishes, commits or returns the committed identity - and
  never mints twice (R2.1). The record goes when the bundle is sealed; a
  spent nonce is refused before the mint. A failure between commit and
  seal is audited.

  The bundle is a new additive SealedPayloadV1 variant,
  template_bootstrap_key_roles, carrying only the operational and
  messaging keys (ML-KEM-1024 when the template has one), sealed at the
  version the request names. It never carries an attestation key, the
  update key or its successor (VTI-VTA-033, VTI-KEY-110/111/115); the
  producer and both openers check it (check_deliverable), and the bootstrap
  printers run the check before printing. The readback checks the published
  publicKeyMultibase against the key. The vta-sdk opener and the VTC setup
  accept it; the VTC default template is not switched. Level-1 templates
  are untouched.



### Fixed

- **vta-service**: Destroy a creation's keys only on proof of absence; hand off after the sealed answer is recorded ([#3388](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3388))

#3387 merged before its review fixes; this carries them.

  - M1: a hosted creation is abandoned (and its keys destroyed) only on
    positive evidence of absence: did/info names no head AND the log URL
    answers exactly 404 (no-cache, no redirects), on two reads at least
    CREATION_GRACE_SECS apart, the first kept as an `absent:<previewId>`
    row in dids_plans. Any other reading (a head, served content, an
    error, a missing URL) resets the evidence and the plan waits with its
    keys. A host omitting latestVersionId/logSummary is unknown, never
    absent.
  - S1: on the key-role path the hand-off (VTI-ACL-055/056) is checked in
    full before the seal (acl::check_handoff) and performed only after the
    answer is recorded, from a `rollover:` row written in the same batch;
    a resubmission (answer_again) settles it at most once, so a lost
    response can be fetched again under a --expires --handoff grant.
  - L1: a failed rollover is alerted, audited, recorded and retried by the
    reconciler.
  - L2: hosted publish attempts are counted before they are made; a lapsed
    or aborted creation with an attempt keeps its keys until the reconciler
    has read its host (vta/dids/create and provisioning alike).
  - L3: the sweep spends the nonce before dropping an expired sealed
    answer, so a late resubmission cannot mint a second identity.
  - Racing copies of one request no longer supersede each other's preview
    (PROVISION_CREATION_LOCK around record-through-claim).

- **vta-tee**: Refuse a level-1 mint over an interrupted level-2 first boot; state the level-2 grant's risk ([#3385](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3385))

Follow-up to #3382's review.

  - vta_tee::did_autogen's level-1 path refuses (security_alert) only when
    the vta context's DID carries the own-raise marker, read through
    vta_webvh::webvh_store::own_raised: an interrupted level-2 first boot
    is never re-minted at level 1, and is adopted at level 2. An interrupted
    level-1 first boot (no marker) mints again with a plain warning; nothing
    is published before tee:vta_did commits. tee:vta_did and the KEYS copy
    of tee:did_log are written in one batch (the context lives in another
    keyspace, so it is written first, as commented). vta-tee now depends on
    vta-webvh (layer 4); the crate map and the keyspace owner census are
    updated.
  - The printed level-2 provisioning grant stays a full super-admin
    (`pnm acl create --did <did> --role admin --expires 1h --handoff`):
    the hand-off successor is capped at the setup key's capabilities
    (VTI-ACL-055), so narrowing it would starve the integration's long-term
    admin, and super-admin authority is role plus scope, not capabilities.
    Every place that prints it now adds a one-line risk note
    (vta_sdk::provision_client::grant::SUPER_ADMIN_GRANT_RISK).
  - A vta-service test pins provisioning_refusal's text to the SDK's
    is_attestation_refusal recogniser.
  - The SDK's delete-then-create fix names its scope ("for a setup DID
    scoped to one context"), and vtc setup says first, at level 2, that the
    VTC does not support a level-2 VTA yet and recommends a level-1 VTA.



## [0.63.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.61.0...vta-keyspaces-v0.63.0) — 2026-12-16


### Added

- **vta-service**: Raise the VTA's own identity to key assurance level 2 in place (VTI-KEY-147, VTI-KEY-125, VTI-KEY-150, VTI-KEY-196) ([#3342](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3342))

vta/dids/upgrade/1.3 raises the VTA's own did:webvh or did:scid to key
  assurance level 2 in place, opt-in and without a restart (VTI-KEY-147,
  VTI-KEY-125, VTI-KEY-150). Before the publish a permanent raise marker is set
  and the level-1 keys (#key-0, #key-1, #sealed-transfer-0) are marked out of
  force; while the raise is in flight the own keys are refused and only the
  publish and an unsigned public-log read-back reach the host. The activation
  batch revokes the level-1 records and writes the role records and bindings,
  then the in-process switch moves every signer to the new ids. The own
  ML-KEM-1024 key is carried into the messaging role. A raise the host took but
  never confirmed is held and settled from the public log, republished with
  backoff, never withdrawn automatically; plans discard withdraws it only on a
  recorded read of the pre-raise log at least 600 s after the last publish, and
  a late landing is switched in. Once raised, boot refuses an unreadable own
  document. A failed switch withdraws keys (refused at every door, including
  the key store) and retires only material a successful read proves dropped.
  keys/add refuses the own identity except an ML-KEM-1024 key.

- Serve vta/dids/attest/0.1 and route attestation signing through it (VTI-VTA-009) ([#3337](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3337))

Serve vta/dids/attest/0.1 (tf#1568) and route every attestation signature
  the VTA makes through it (VTI-VTA-009, VTI-VTA-006, VTI-KEY-080, VTI-KEY-103):
  parse the artefact, sign with every active attestation key as one proof set,
  record and audit before answering. Register sign-attestation (vti-spec#189
  Appendix C.2). At key assurance level 2 or 3, credentials/issue and
  provisioning sign as their caller, so provisioning needs unrestricted act
  authority or a DID-qualified grant written by one. The internal key loaders
  refuse attestation and update keys.



## [0.61.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.60.0...vta-keyspaces-v0.61.0) — 2026-12-15


### Added

- **key-roles**: A durable record per planned rotation, so keys/list states an ended rotation as one change ([#3323](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3323))

* feat(key-roles): a durable record per planned rotation, so keys/list states an ended rotation as one change

  Key-roles plan step 10f, the open item of #3290's review. Once a planned
  rotation had ended its schedule rows were mostly gone and its plan deleted,
  so keys/list showed the retired key and its successor as two records (the
  phase-1 addition and the retirement), and with the start missing from the
  log endedAt was only an upper bound (L5).

  The VTA now keeps a KeyRotationRecord per rotation in the backed-up keys
  keyspace (rotation_record:<did>|<rotationId>, declared in KEYS_LAYOUT),
  written in the activation batch of its phase-1 entry and closed in the
  activation batch of the entry that ends it, compare-and-set, after the
  entry is durable (R2.1): retirement by request, auto-retire, abort and
  compromise revocation (VTI-KEY-182) all pass through that batch. The cause
  follows KeyChangeState's definitions, including #3290's S1.

  keys/list (custody) reads a rotation from its record where there is one:
  startedAt, endedAt and endedInVersionId exact, and the retirement it names
  as its end not listed beside it. A compromise stays its own record
  (VTI-KEY-120). A rotation with no record (a VTA from before this) is read
  as before. The pinned vta/dids/keys/list KeyChangeRecord has no member for
  why a rotation ended beyond completed/aborted, so the end cause stays
  internal until the specification adds one.

  Additive in vta-key-roles: rotation_record (non_exhaustive types),
  listing::planned_rotations_recorded, PlannedRotation::absorbs and its
  started_at.



## [0.60.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.59.0...vta-keyspaces-v0.60.0) — 2026-12-14


## [0.59.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.58.0...vta-keyspaces-v0.59.0) — 2026-12-13


### Added

- **acl**: Keep a revocation record and refuse to re-enrol a revoked subject ([#3263](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3263))

Revoking an ACL entry used to delete the row and nothing else, so the same
  DID could be enrolled again by any path that writes an entry. That is how
  #3248 happened: `pnm bootstrap open --out` reused a revoked key as the
  hand-off successor and `exercise_handoff` re-enrolled it.

  Revocation now writes a durable record (VTI-ACL-083 - VTI-ACL-089, spec
  trustoverip/dtgwg-vti-spec#186) under `acl-revoked:<DID>` in the ACL
  keyspace, in the same batch that removes the entry:

  - Scope: the contexts the revoked entry reached (act scope joined with
    approve scope; `all` when either is unrestricted, or when a non-admin
    entry names no context). Overlap is segment-aware in both directions. A
    second revocation widens the record.
  - Refusal: create, move (rotation, hand-off successor) and a widening update
    whose reach overlaps the record are refused with `AppError::SubjectRevoked`
    (403, REST `error: subjectRevoked`), audited as `refused`. A subject with a
    live entry is still a conflict. An unreadable record refuses (fail closed).
  - Only revocation writes a record: rollover, rotation, expiry, context
    deletion and an undo of one's own write do not.
  - Lift: offline `vta acl lift-revocation <did> --reason ...`, sealed like
    the other writes, audited before it commits, and writing no entry.
    `vta acl revoked` lists records. The offline delete writes the record too
    and its undo restores both.
  - Wire: the pinned acl/grant 0.3, acl/update 0.3 and acl/swap-key 0.1 answer
    `permissionDenied` with `details.reason: "subjectRevoked"`. The SDK reads
    that, the REST body, and a future `<slug>:subjectRevoked` code as
    `VtaError::SubjectRevoked`, with a suggested fix.

  Behaviour change for operators: after `acl delete` / `acl/revoke`, granting
  the same DID again in the same scope is refused until the record is lifted.
  `AppError` and `VtaError` are `#[non_exhaustive]`, so the new variants are
  additive.

  Blocked on the Trust Tasks release of trustoverip/dtgwg-trust-tasks-tf#1554:
  pinning acl/grant 0.4, acl/update 0.4, acl/swap-key 0.2 (declared
  `subjectRevoked` codes) and acl/lift-revocation 0.1 (the online lift).

- **key-roles**: Vta/dids/keys/rotate 1.1 and 1.2 at level 2 (key-roles step 9) ([#3244](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3244))

* feat(key-roles)!: vta/dids/keys/rotate 1.1 and 1.2 at level 2 (key-roles step 9)

  Rotating update (VTI-KEY-124) reveals the committed routine successor in one
  entry. Rotating attestation, operational and messaging (VTI-KEY-120,
  VTI-KEY-122) publishes each successor beside its predecessor; the successor
  keeps the predecessor's algorithm unless another is named (VTI-KEY-184).

  The switch is a key schedule (role_schedule:<key id> in keys), written in the
  batch that activates the plan once the entry is durable. It takes effect at
  activatesAt, never before the cache horizon (publication plus the longer of
  ttl and 24 h, VTI-KEY-134). key_custody::require_key_use enforces it: a staged
  key is used for nothing, and a retiring key signs nothing. keys/list's custody
  projection states staged and retiring.

  Authorization follows CONVENTIONS section 7, and a step-up bound to the plan
  is required.

  A rotation is a routine change, so a revocation for compromise is never
  blocked by it (VTI-KEY-182).

  Level 3, replacing the recovery commitment by the recovery key, and the
  lost-key quorum are refused, never accepted on one approval:
  - assuranceLevelMismatch below level 3;
  - unsupportedKeyType at level 3.

  Auto-retire at overlapUntil (VTI-KEY-125) is left to keys/retire (step 10).



### Security

- **key-roles**: Canonical derivation paths, no auto-lift of retirement marks, and the #3252 review's low items ([#3253](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3253))

* security(key-roles): retired paths compared parsed and tombstoned, orphaned marks never auto-lifted, own keys out before any write

  #3252 review (VTI-KEY-122, VTI-KEY-125: a retired key is used for nothing,
  at any door).

  - Retired derivation paths are compared parsed, never as strings
    (key_custody::same_derivation_path), in refuse_retired_path and in
    removal_scope's same-secret rule: 05', +5' and 005' derive the key 5'
    does. keys/create refuses an explicit path not in canonical form
    (malformedRequest, naming the canonical spelling).
  - resolve_orphaned_marks never lifts a listed key's mark, hosted or
    self-published: a host can hold the removing entry while serving exactly
    the stale restored log, and publish it later. The mark is kept and
    alerted on every pass; only the audited `vta key-roles marks lift`
    lifts it. MarkResolution::Lifted is gone.
  - connect_once, once its session is installed, drops any own key the shared
    resolver no longer holds, and the did:webs rotation reads the holders a
    second time after the shared removal: a reconnect racing a rotation
    installs no session holding a retired key.
  - The did:webs rotation takes replaced own keys out of every holder straight
    after the publish, before any record write.
  - The same-secret rule reads a record's missing seed generation as 0.
  - Deleting a did:webvh or purging a context leaves a
    retired_path:<canonical path> tombstone in keys (backed up) for each
    derived key record it deletes (key_custody::delete_key_record), and
    refuse_retired_path reads it.
  - Design note: no auto-lift, tombstones, canonical paths, the reconnect
    ordering, the replaced messaging key's lost decryption (availability
    only), and the stray phrase at the same-secret rule.



## [0.58.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.57.0...vta-keyspaces-v0.58.0) — 2026-12-12


### Added

- **key-roles**: Vta/dids/upgrade 1.1 and 1.2, a raise from level 1 to level 2, signed once by the level-1 key (KeyUse::RaiseEntry) ([#3238](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3238))

* feat(key-roles)!: vta/dids/upgrade 1.1 and 1.2, a raise from level 1 to level 2, signed once by the level-1 key (KeyUse::RaiseEntry)

  Key-roles plan step 8c-iii; CONVENTIONS section 3.5; VTI-KEY-147, 180.

  vta/dids/upgrade/1.1 and 1.2 (both already pinned) are served over the
  shared key-role log append. A super-admin raises a held single-key
  did:webvh identity to level 2:
  - Every role in the layout is minted pending at preview, with a routine
    Ed25519 successor.
  - previousKeys retire, revoke (revoked = compromisedSince) or keep (the
    single authentication key is bound as the operational key) settles
    the level-1 keys.
  - The previewed document is published after a step-up bound to the
    preview.

  Refused before anything is minted:
  - level 3: unsupportedKeyType, since there is no role-key KEK;
  - a non-raise, or a recovery commitment at level 2:
    assuranceLevelMismatch;
  - methodParameters: methodParameterUnsupported;
  - a layout naming update or authenticator, or omitting operational or
    messaging: notApplicableToRole;
  - an ineligible method: methodNotEligible;
  - a future compromise time: compromiseTimeInFuture.
  Each refusal is audited as did.upgrade.

  The raise's signer is a new KeyUse variant, RaiseEntry, checked in the
  signing chokepoint and never a bypass:
  - check_use refuses it to every role. require_key_use and
    require_bound_key_use refuse it to every key.
  - Only key_custody::require_raise_key_use admits a key to it, and only
    if:
    1. the key is bound to no role;
    2. the head declares level 1;
    3. the key is the head's own update authority (nextKeyHashes, or the
       active update keys);
    4. the key has never been admitted before. A compare-and-set
       raised:<did>\0<key> marker in dids_plans enforces this.
  - Only operations::keys::sign_raise_entry calls it. It derives the key
    through key custody and refuses a handle whose path derives another
    key.
  - Refusals and the admission are audited (key.role_use_refused,
    key.raise_use) and logged with security_alert.
  - The append asks for it explicitly (EntryAuthority::RaiseFromLevelOne).
    After the commit, every handle of the level-1 key is superseded.

  Breaking (vta-service): ApplyArgs gains an authority field,
  key_role_append::apply gains an authority argument, and IdentityHead
  gains active_update_keys. KeyUse is non_exhaustive, so its new variant
  is additive.

  Registered in retry_safety (Keyed), the dispatch table (Destructive),
  conformance and the dids_plans layout (raised family). The design note
  records the as-built design, two divergence candidates (followUp not
  reported; retire without overlap) and the level-1 update path not
  consulting key-role plans.

- **key-roles**: Finish or set aside a stalled key-role change (reconciler and offline escape) ([#3231](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3231))

* feat(key-roles): finish or set aside a stalled key-role change (reconciler and offline escape)

  Step 8c-ii of the key-roles plan (R2.1, R1.1; CONVENTIONS 6.4; VTI-KEY-182).

  A plan left Applying held its identity until its own request was resent.
  Two ways out, neither of which signs anything:

  - The reconciler (operations::did_webvh::key_role_reconcile, spawned at
    start, every minute) takes over each identity plan claimed longer ago than
    the apply lease, under the identity's update lock and by compare-and-set
    (PlanStore::take_over), and settles it against the local and the host's
    head: no signed entry, released with its approval; the entry committed
    here, served by the host, or self-published, committed and activated; the
    host serving the base, the same full log published again, at most five
    times in all; no answer, wait; anything else, left with a security_alert.
    Audited did.keys.reconcile.
  - The operator escape (offline: vta key-roles plans list | discard
    <previewId> --reason). Refused within the lease, when the identity's
    history holds the entry, when the local head is neither base nor entry,
    and (hosted) unless a read of the host serving the base was recorded at
    least 600 s after the last publish attempt. The discard is one
    compare-and-set (Plan::discard, AbortReason::Discarded), the audit row
    did.keys.discard (undone if it cannot be written), a security_alert, then
    the pending keys destroyed through key_custody and the plan dropped.

  Every publish attempt, the apply's included, is recorded before it is sent
  (obs:<previewId> in dids_plans, plans::Observation); dropped with the plan.

- **key-roles**: Level-2 role keys, pending in their plan (VTI-KEY-110, VTI-KEY-116) ([#3209](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3209))

* feat(key-roles)!: level-2 role keys, pending in their plan, activated on apply, destroyed with it (VTI-KEY-110, VTI-KEY-116, CONVENTIONS §5.5, §6.1)

  Key-roles plan step 5, the level-2 part.

  - vta_key_roles::role_keys: plan_mint decides what a change may mint at a
    level (level 2 derives every role; level 3 is refused with
    vta/dids:unsupportedKeyType, never minted derived in place of generated);
    PendingKey now carries its role, slot, algorithm, public key and handle
    (breaking: it replaces the step-4 placeholder); RoleBinding and
    ExportPolicy are a published key's custodian record (§2.1 item 6, §5.5).
  - key_custody::mint_role_key: the caller names a context and an algorithm,
    never a path (FTL-29904); the VTA allocates a fresh path under the
    context's base, re-checks it against every context, and returns only the
    public half. No new raw seed site.
  - operations::dids::role_keys: mint_pending at preview time (no key record,
    so a pending key is unusable); activate_and_complete takes only a
    ClaimedPlan and writes key records and custodian records in one batch
    before spending the plan, resumable without re-minting.
  - The plan sweep destroys a reaped plan's keys through
    key_custody::destroy_pending_role_keys (audited by public key, never by
    path) and keeps a plan whose keys are already bound.
  - keys/export-secret answers neverExportable, keys/set-exportability
    notPermittedForThisKey and keys/revoke boundToIdentifier for a bound key,
    whatever the caller's authority.

  The messaging key is the X25519 image of an Ed25519 key derived at its own
  path and published nowhere (VTI-KEY-184 permits it); the design note's
  decision 4 is narrowed. Nothing is served until vta/dids/create (step 7),
  which must also bring the use gates on bound attestation and update keys.

- **vta**: Preview plans and the step-up bound to them (VTI-KEY-180, VTI-APV-013) ([#3201](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3201))

Key-roles plan step 4 (docs/05-design-notes/key-roles-implementation.md).
  CONVENTIONS §6.1 - 6.3 and §6.5 of vta/dids/_shared/0.1, with the step-up
  hold of the pinned vta/dids/create/1.2.



### Fixed

- **key-roles**: A stuck plan never blocks a revocation for compromise; set a mismatched raise aside ([#3242](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3242))

* fix(key-roles): a stuck plan never blocks a revocation for compromise; set a mismatched raise aside

  A claimed key-role plan holding a signed entry could stick in three states
  that held the identity against every change, a VTI-KEY-182 compromise
  revocation included: the host naming a version that is neither the base nor
  the entry, the local head behind the base or the base missing from the local
  log, and a held entry this build cannot read ([#3240](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3240)).

  A revocation for compromise now supersedes them (key_role_append::
  ChangePurpose::CompromiseRevocation; today vta/dids/upgrade with
  previousKeys: revoke, and the base step 10's keys/revoke builds on).
  refuse_in_flight_for lets it through at preview, and preview_with_id_for
  holds it beside an applying plan of the same caller and role. Once its one
  approval is given, its apply, under the identity's update lock, calls
  key_role_reconcile::set_aside_for_compromise. That quarantines every other
  plan in flight with its entry and keys, audits it did.keys.discard with
  reason=compromiseRevocation, and logs security_alert. A plan whose entry is
  the local head is completed instead. If a stuck plan's base is missing from
  the local log, that log may be behind the published history: the revocation
  goes ahead only when the host serves exactly the local log, and is otherwise
  refused before anything is signed, so nothing forks.

  Keys a log the host serves commits to are never destroyed. A plan the
  identity moved past has its keys destroyed only once the host is read
  serving exactly the local log (served_log, the #3239 exact-log compare). This
  holds for quarantined and claimed plans alike.

  Each state also has an audited operator exit, and the reconciler records its
  evidence. discardable accepts a host read, taken DISCARD_QUIESCENCE_SECS
  after the last attempt, that serves anything but the entry. For an
  unreadable entry it accepts only a read serving exactly the local head. The
  reconciler reports an unreadable entry as Reconciled::Unreadable instead of
  erring on every pass. For it, and for a missing base, the reconciler reads
  and records the host.



### Security

- **keys**: Free-standing key names are unique per owner (VTI-B084) ([#3173](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3173))

* security(keys)!: free-standing key names are unique per owner (VTI-B084)

  keys/_shared/0.2 CONVENTIONS §6, served as keys/{create,import,show,rename,
  revoke,set-exportability,export-secret,sign,sign-sshsig,sign-jws,sign-csr,
  sign-document}/0.2 and keys/list/0.3 beside the earlier versions.

  - A key created or imported is stored in the authenticated caller's owner
    namespace, so another owner's name no longer refuses it, and
    keys:alreadyExists speaks only of the caller's own names.
  - A bare keyId resolves in the caller's namespace and nowhere else; keyOwner
    names another owner's; a DID URL names its key on its own (keyOwner beside
    it is keys:invalidArgument).
  - On every 0.2 door a key out of reach is answered exactly as an absent one
    (keys:notFound; keys/show answers key: null).
  - An owner's namespace moves with its ACL entry on acl/swap-key and on a
    hand-off rollover.
  - At boot, records written before owner namespaces are attributed to the
    creator the audit log names, else to the VTA (idempotent, marked done).
  - SDK: KeyRef (keyId + optional keyOwner), KeyRecord.owner, the 0.2 / 0.3
    URIs, retry-safety rows, keys:alreadyExists read as Conflict. CLIs: --owner.

  Pins are from the merged specification (trustoverip/dtgwg-trust-tasks-tf#1516).



## [0.57.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.56.0...vta-keyspaces-v0.57.0) — 2026-12-08


### Added

- **vta-keyspaces**: An owner per keyspace and a cross-owner census ([#3148](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3148))

The post-quantum-vta design note (§5.8.3) gives every keyspace one owning
  crate, so that a logic or authorization defect in one subsystem cannot
  quietly gain another's data.

- **hcp**: Tell the person's Management Client keys of each removal event ([#3138](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3138))

The VTA tells the person's Management Client keys and the target of each removal event (requested, held, resumed, cancelled, applied, lapsed) with hcp/management-client/removal-notice/0.1 (trustoverip/dtgwg-trust-tasks-tf#1512): best effort, a stable noticeId, TSP then DIDComm with the reconnect resend, re-queued by the sweep for 24 hours, settled only by the recipient's acknowledgement.



### Fixed

- **vta-persona**: Index disclosure reach so correlation reads no log (VTI-B046) ([#3150](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3150))

Every correlation analysis rebuilt its (context, persona, claim type) to
  verifiers map by reading the whole disclosure log across every context.
  The log is append-only and context actors drive it through preview and
  present, so each holder analysis grew slower without bound.

  Disclosure reach is now an index: one `pdx:<context>:<digest>` row per
  distinct (context, persona, claim type, verifier), written by
  `record_disclosure` under the same lock as the record. The analysis reads
  those rows, so its cost follows distinct reaches, not disclosures made.
  Disclosures from before the index are backfilled once by the first
  analysis, behind a `pdxv` marker, as the face-value index is. The family
  is context-scoped, so a context deletion purges its edges with its
  records, and declared in the persona keyspace layout.



### Security

- **hcp**: Cap the live entries one Context Client creates per context ([#3132](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3132))

A Context Client may hold at most [hcp] max_entries_per_client live HCP entries it created in one context (default 10000); a create past it is refused unavailable with retryAfter, counted under the one namespace lock.



## [0.56.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.55.0...vta-keyspaces-v0.56.0) — 2026-12-06


### Added

- **webauthn**: Verify and record FIDO passkey attestation ([#3075](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3075))

* feat(webauthn)!: verify and record FIDO passkey attestation

  Check attestation statements per WebAuthn L3 section 8 (packed, fido-u2f,
  tpm, android-key, apple; android-safetynet recorded unverified as
  deprecated), verify certificate chains against the FIDO Metadata Service
  (MDS3 BLOB verified to the embedded GlobalSign Root CA - R3) and
  operator-configured roots, and record the result beside each passkey.

  An invalid statement refuses the registration. Missing provenance (no
  trusted root, no metadata, MDS unavailable) registers the passkey and
  records it unverified. MDS compromise statuses record it untrusted and log
  a security alert.

  The VTC and VTA fetch the BLOB in the background through the hardened
  foreign-fetch client, cache it in the passkey keyspace, and fail open.
  Conveyance is configurable per VTC ceremony (admin and step-up default to
  direct, member to none). Results appear in the existing passkey listings.



### Fixed

- **hcp**: Refuse control characters in key-forming ids and name ids in row values ([#3077](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3077))

Refuse NUL and ASCII control characters where HCP ids form store keys (threadId, requestThreadId, imported and governed entry ids), name each entry in the erased:, consent: and hcp-transfer: row values with a key fallback for older rows, and run vta-hcp's tests under the key-layout census.



## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.54.0...vta-keyspaces-v0.55.0) — 2026-12-06


### Added

- **vta**: Move a hardened VTA's store to hidden keys at boot ([#3076](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3076))

* feat(vti-common): switch a store to hidden keys and migrate rows into the hidden form

- **vta-keyspaces**: Declare every VTA keyspace's key layout and attach it at store open ([#3068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3068))

* feat(vti-common): attach declared key layouts by keyspace name



### Changed

- **vta**: The offline CLI, setup and the hardened boot seal the store ([#3088](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3088))

Third step of "only the store holds the storage key" (post-quantum-vta
  design note §5.8.2): every non-TEE path that held the key to wrap keyspace
  handles now gives it to the store once and opens handles from it.

  - `vta_support::store_format::seal(store, key)`: read the store in its
    on-disk form, then seal it — what an offline command does before it
    opens a keyspace. `vta_keyspaces::UNENCRYPTED` names the keyspaces a
    sealed store leaves bare (`bootstrap`).
  - `CliStore` seals its store and keeps no copy of the key: `from_store`
    seals (and returns a `Result`), `enc_key()` and the wrapping `keyspace()`
    are gone (`Deref` gives the store's own), and the zeroize-on-drop moves
    with the key into the store.
  - `server::build_app_state` loses its key parameter: the store comes in
    sealed (`run_with`, `CliStore`) or plain (tests).
  - `hardened_bootstrap::load_boot_secrets` seals after the boot migration;
    `vta hardened rotate-jwt`, the seal check and `vta auth sign-challenge`,
    `vta setup` (and its admin and staff seeding), and seal/unseal all seal
    through `store_format::seal`.

  Setup's admin and staff seeding opened a fresh store without reading its
  format, so on a hidden store they wrote their ACL and context rows under
  clear keys, left for the next boot's migration to move. Sealing through
  `store_format::seal` reads the format first, so they are written hidden.



## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.53.0...vta-keyspaces-v0.54.0) — 2026-12-05


### Added

- **hcp**: Management Client tasks, request 0.3 and per-grant notice delivery ([#3029](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3029))

VTI support for dtgwg-trust-tasks-tf #1501 (the suite's questions 74, 76).

  - Pins hcp/management-client/{get,set}/0.1, hcp/grants/request/0.3 and
    hcp/disclosures/summary/0.2.
  - The Management Client in effect is [hcp] management_client, else the
    DID set through hcp/management-client/set while still an unrestricted
    admin (kept in the new backed-up hcp_settings keyspace), else the sole
    unrestricted admin, else none. get answers any admin with the source,
    per-transport sightings (vti_common::tsp_reach::sightings) and
    readiness; set follows the spec's rules (fixedByProvider, notEligible,
    unchanged, alreadySet unless the current one replaces itself) and is
    audited before a compare-and-set write.
  - grants/request 0.3 refuses a first submission with no Management
    Client as managementClientNotConfigured {reason, setWith}; 0.1 and 0.2
    keep unavailable. A hold awaiting election names electBy in the 0.3
    hint.
  - disclosures/summary 0.2 gives each revoked grant its notice delivery
    (status, attempts, lastAttemptAt, lastOutcome; notOwed with none). The
    push engine reports each settled attempt through
    PushReissuer::attempt_settled.
  - SDK methods, pnm hcp management-client get|set, census lists and docs.



## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.51.0...vta-keyspaces-v0.53.0) — 2026-12-03


### Added

- **hcp**: Chunked HCP export and import ([#3004](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3004))

* feat(hcp)!: chunked HCP export and import

  Serves the six tasks of trust-tasks-tf #1486, all 0.1, behind the `hcp`
  feature: `hcp/export/initiate`, `hcp/import/initiate`,
  `hcp/transfer/put-chunk`, `hcp/transfer/get-chunk`, `hcp/import/finalize`
  and `hcp/transfer/end`. An export or import too large for one Trust Task
  document moves in the backup family's `chunkedTrustTask` chunks, reusing
  `vti_common::backup_transfer::chunked` unchanged (staging, the manifest,
  digest checks, sliding expiry, the sweeper).

  - export/initiate is authorized as `hcp/export` and stages exactly the
    document `hcp/export/0.1` answers (`vta_hcp::export::export_document`),
    recording one `context.exported` before anything is staged; an export
    over the transfer's 64 MiB bound is `tooLarge` and records nothing.
  - import/initiate is authorized as `hcp/import` and commits the digest,
    size and per-chunk digests, `dryRun` and `categoryMap`; finalize
    assembles and verifies the upload, runs exactly `hcp/import`'s import
    (all or nothing, its outcomes and events, an erased entry never
    reinstated), discards the upload and stages the result; never twice.
  - A transfer belongs to the VID that opened it: anyone else gets the
    task's `notFound`. The opener's authority (still the enrolled
    Management Client, proven each request; the opening management token's
    expiry) is held for its life, and when it ends the transfer is ended
    (`terminalState`). The binding keeps the token's expiry, never the
    token or its hash.
  - Staged bytes live in the new `hcp_transfers` keyspace (excluded from
    backup) and `<data_dir>/hcp-transfers`; a hard delete ends every
    transfer whose bytes name the erased entry; `get-chunk` is classified
    `Secret`, so no chunk is kept in the duplicate-execution record.
  - `vti_common::backup_transfer::chunked::get_chunk_for` serves a chunk to
    an owner whose authority the caller established (additive).

  Breaking (vta-service): `HcpState` gains `transfers` and `transfer_dir`,
  and `HcpState::build` takes the transfer directory.

  The six pins come from a registry built from the #1486 branch, with the
  lock's registry reset to https://trusttasks.org; they must be refreshed
  from trusttasks.org once #1486 merges and publishes.



## [0.51.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.50.0...vta-keyspaces-v0.51.0) — 2026-12-02


### Added

- **vta**: Sign checkpoints over the audit log's hash chain ([#3001](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3001))

The VTA's audit log is a hash chain, and an unkeyed one: anyone who can
  write the store can restamp it after an edit, or cut its tail and leave a
  shorter chain that still verifies. The VTC already signs checkpoints over its
  log ([#708](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/708)); the VTA did not. Every HCP event is a row of this log, so the HCP
  audit log stood at HCP 8.7's `hash-chained` level.



## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.48.0...vta-keyspaces-v0.50.0) — 2026-12-01


### Added

- **vta**: Connector ways in — Microsoft device code, provider discovery and busy from a private iCal address (VTI-CAL-119 – 126) ([#2972](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2972))

Pins and serves vta/calendar/connectors/{create,list,show,update}/0.2 and
  providers/list/0.1 beside the 0.1 tasks the browser extension still sends,
  and adds `pnm calendar connect`, a guided wizard over them.

  - providers/list (VTI-CAL-119, 125): each provider, whether it is available
    and why not, its ways in in the order recommended (a Microsoft device code
    first where a client allows it), the redirect kinds an authorization code
    accepts, whether a built-in client stands behind a way, and CalDAV's hosts.
    Never a client id or secret. Never a device code for Google.
  - Microsoft device code (VTI-CAL-120 – 122): `flow: deviceCode` opens a
    device authorization for the connector scopes alone, only for a client with
    `device_code = true` (Entra "Allow public client flows"; vta-config
    `OAuthClientConfig::device_code`, `BuiltinClient::with_device_code`). The
    user code is answered once and never recorded — create/update 0.2 are in
    BEARER_RESPONSES — and the device code is wrapped at
    `cconn-device:<id>` in external_secrets (excluded from backups). The
    connector shows `awaitingUser` while the VTA polls the token endpoint
    itself, never sooner than its interval and five seconds slower after each
    `slow_down`, from a per-connector watcher and the sweeper's minute. A
    refused or lapsed first grant goes `reauthorizationRequired` with
    `authorizationDenied` / `authorizationExpired`; a refused renewal restores
    the earlier state and keeps the earlier grant.
  - icsBusy (VTI-CAL-123, 124): busy time from a private iCalendar address,
    writing nothing. The address arrives only sealed — new additive variant
    `SealedPayloadV1::CalendarIcsAddress`, `seal_calendar_ics_address` — is
    kept as the connector's credential, and is never answered, logged, audited,
    exported or backed up. HTTPS only (webcal:// read as https://, up to three
    redirects each checked); anything not an iCalendar object is
    `addressRejected`. A new reader (`calendar_connectors/ics.rs`) keeps only
    each event's times and free/cancelled marks and expands a bounded RRULE
    subset in the event's own zone (DAILY/WEEKLY/MONTHLY/YEARLY, INTERVAL,
    COUNT, UNTIL, BYDAY incl. monthly ordinals, BYMONTHDAY, EXDATE,
    RECURRENCE-ID overrides); any other rule counts its first instance only.
    `[calendar.connectors] ics_busy` (default on).
  - Audit (VTI-CAL-126): calendar.connector.device.open,
    calendar.connector.device.outcome and calendar.connector.address.replace,
    by connector id and provider only.
  - 0.1 compatibility: a 0.1 caller never sees an icsBusy connector, reads
    `awaitingUser` as `authorizing`, and reads the new fault classes as the
    nearest 0.1 has.
  - Divergence: there is no remove/0.2, and remove/0.1's connector cannot name
    `icsBusy`; such a connector is removed and answered in the 0.2 connector
    shape (checked against show/0.2's schema) until remove/0.2 is published.
    Recorded in the specification's divergence register.

- **hcp**: Serve hcp/directives/set (A7) ([#2956](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2956))

The VTA now serves hcp/directives/set/0.1 behind the `hcp` feature, pulled
  forward from V1 so Keyring can set "Answers on" against a real VTA.

  - Pins hcp/directives/set 0.1 in vti-specs-hcp.
  - vta-hcp: `directives::set` stores the directive the Management Client
    sets for the person (HCP 6.4). The provider sets `directiveId`, `setBy`
    (`context-subject`) and `createdAt`. Absent `categories` and `operators`
    stay absent. `directive.set` is recorded before the directive is stored,
    failing closed (VTI-AUD-003, HCP 8.4), with `directiveId`, `action`,
    `effect`, `categories`, `operators` and `setBy`, never the `text`
    (VTI-AUD-005); hcp/audit/read shows it.
  - Every hcp/entries/query result carries, as a list, each directive whose
    operators match the client's Client Operator (a DNS domain by host or
    subdomain, anything else exactly, as for standing rules, HCP 6.3) and
    whose categories include a disclosed entry's category, either absent
    meaning every (HCP 6.4, 5.2.1).
  - `HcpProvider::set_directive` has a default implementation, so adding it
    breaks no other implementation; `HcpStores::directives()` keeps its
    signature and `all_directives()` lists them.
  - Spine: governance like hcp/grants/revoke (the enrolled admin DID, no
    `accessToken`, HCP 6.1.9); a dispatch entry under the feature, the
    token-carrying list, the `directive.set` refusal event, a `Keyed`
    retry-safety row, a conformance witness, HCP_URIS, and the MCP guard
    census count.
  - Docs: hcp-plan.md, hcp-tasks.md (A7 done), hcp.md, the CLAUDE.md files.



## [0.48.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.47.0...vta-keyspaces-v0.48.0) — 2026-12-01


### Added

- **vta**: Calendar connectors — Google and CalDAV (VTI-CAL-100 – 118) ([#2949](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2949))

A principal's calendar at Google or a CalDAV server (iCloud, Fastmail,
  Nextcloud) that the VTA writes events into and reads busy time back from,
  over vta/calendar/connectors/{create,authorize/complete,list,show,update,remove}/0.1.
  The connection lives in the VTA; a client only starts the grant and relays the code.

  - Grant: PKCE S256, a 256-bit single-use state kept as its digest, 10 minutes;
    the client's loopback or registered redirect (VTI-CAL-101, 102).
  - Credentials wrapped under the imported-secret KEK in external_secrets,
    excluded from backups; a restored connector reports reauthorizationRequired.
    CalDAV passwords arrive only as the additive SealedPayloadV1::CalendarCredential
    (VTI-CAL-106). Nothing answers, logs or audits a credential or the account.
  - Writes only into a calendar the VTA created; off / busy / titles per context
    and community; per-connector UIDs; a diff outbox driven by the calendar
    sweeper with backoff (VTI-CAL-103, 104, 108, 109).
  - Busy pull through Google freeBusy or CalDAV free-busy-query, falling back to
    a calendar-query reading only times (VTI-CAL-110 - 113).
  - Remove deletes the calendar, revokes the grant, forgets (VTI-CAL-116); limit 8
    (VTI-CAL-115). Provider fetches use the foreign-fetch client only.
  - pnm calendar connectors {create,complete,list,show,update,remove} with a
    loopback redirect listener; MCP guard rows; docs with operator OAuth
    registration and the egress allowlist.

  Microsoft Graph is not yet implemented: create answers providerUnavailable
  (VTI-CAL-105 stays open).

- **vta**: Events hosted by a person — the event lifecycle (VTI-PEV-001 – 003, 043) ([#2885](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2885))

The member's VTA holds an event for its principal outside any community, under one of
  the principal's persona identifiers (the host), in that persona's trust context:
  `vta/events/{create,update,publish,cancel,delete,list,show}/0.1`, pinned in
  vti-specs-vta and served on the Trust Task spine.

  - The host must be an identifier this VTA holds in `contextId` (`hostUnknown`).
  - Every task needs standing in the host's context; an event held where the caller has
    none is answered as one that does not exist (VTI-PEV-001), and a listing never
    carries access details or says another context holds events.
  - The community events rules, read for a person: a draft at sequence 0; time zone and
    duration checked (VTI-EVT-005, at most 31 days); the roster is visible or hidden and
    fixed at publication (VTI-PEV-002, VTI-EVT-051); a published event's sequence rises
    when its time, access or kind changes and on cancellation (VTI-EVT-006, 063).
  - Creation, publication, cancellation and deletion are audited by reference only
    (VTI-PEV-043).
  - Records live in the `calendar` keyspace (`pev:` / `pevid:`), backed up and purged
    with their context.

  Invitations (VTI-PEV-010 – 013) and the invitees' operations (VTI-PEV-020 – 031) are not
  served: the VTA does not yet send as a persona, and VTI-NTF-087 refuses every operation
  collected for a persona identifier but a notification, which leaves no lawful path for
  an invitee's operation to reach the host. Both are recorded in the specification's
  divergence register (Appendix F.5f).

- **hcp**: Vta-hcp core, the per-request check and StubHcp (A2) ([#2862](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2862))

* feat(hcp): vta-hcp provider trait, context, errors and VerifiedGrant (A2, surface)

  The public surface of the vta-hcp core (docs/05-design-notes/hcp-tasks.md
  A2) that A3-A6 and A8 build against, with bodies still to come:

  - HcpProvider (object-safe, async-trait), one method per served hcp/* task
    plus the consent decision and the notice answer; StubHcp and its fixtures.
  - HcpCtx, RequestOrigin (what the spine proved, never authority),
    ManagementAuthority (sender == proven issuer == enrolled admin DID, hcp.md
    4.4) and HcpKeys, the key-custody port for the subject.id and ref secrets.
  - HcpError (non_exhaustive) and HcpError::refusal: hcp:invalidToken only as
    the answered task declares it, permissionDenied with one fixed message
    (HCP 5.5, SPEC 8.2.1), malformedRequest for HCP invalid request; never
    scope-denied or invalid-token on this wire.
  - VerifiedGrant, a typestate with private fields that only
    check::verify_grant builds; Demand.
  - AccessToken (256-bit, Zeroizing, redacting Debug) and TokenHash (SHA-256,
    the only stored form).
  - The stored records and HcpStores over the hcp_* keyspaces.
  - events: the HCP 8.1 vocabulary as hcp.* VtaOperation dotted actions, the
    single source the tasks record through (VTI-AUD-003, VTI-AUD-005).

  vta-keyspaces gains HCP_AUDIT_INDEX (hcp_audit_index), to be excluded from
  backup as rebuilt from the audit chain; like the other HCP names it joins ALL
  with the change that first writes it.



## [0.47.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.46.0...vta-keyspaces-v0.47.0) — 2026-11-28


### Added

- **hcp**: Skeleton vti-specs-hcp and vta-hcp crates behind the hcp feature (X0b) ([#2852](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2852))

HCP V0 task X0b (docs/05-design-notes/hcp-tasks.md):

  - vti-specs-hcp 0.1.0: the generated hcp/* wire-type crate on the
    vti-specs-vtn pattern (trust-tasks-build 0.2.2, empty trust-tasks.toml and
    lock); the hcp/* 0.1 pins and the vti-specs re-export are A1.
  - vta-hcp 0.1.0: an empty subsystem crate with no dependencies, never on
    vta-service.
  - vta-service feature `hcp` = ["dep:vta-hcp"], off by default; cargo-machete
    ignore until A2 uses it.
  - vta-keyspaces: the hcp.md §10 names (HCP_GRANTS … HCP_NOTICES) and an HCP
    slice, declared but not yet in ALL; each joins ALL with its backup,
    DID-deletion and context-deletion decisions when first written.
  - Workspace and default members, Dockerfile.nitro COPY lines, CLAUDE.md crate
    map and table, publish counts (42 of 53), semver-report.sh exclusion of
    vta-hcp, a feature-flags.md row and a `vta-service hcp` clippy step in
    Feature combos (vta-service builds).

- **vta**: The member's calendar — vta/calendar/* 0.1, sync, reminders, private feeds, receipts (VTI-CAL-001 – 071) ([#2853](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2853))

Phase 3 of the events design (docs/05-design-notes/vtc-events.md): the VTA keeps its
  principal's calendar across every trust context, per dtgwg-vti-spec#128
  (spec/10b-vta-calendar.md, VTI-CAL-001 – 071, VTI-OPS-111 – 113) and trust-tasks-tf#1409.

  - Pins the thirteen vta/calendar/*/0.1 tasks in vti-specs-vta (registry trusttasks.org).
  - `mine` entries read from each community with vtc/events/mine/list/0.2, signed as the
    context's membership identifier, HTTPS only; `notified` entries from held `event`
    notifications. Reading is per context and off until turned on (VTI-CAL-010).
  - A listing answers only for contexts with standing and never says another holds anything
    (VTI-CAL-002); overlaps marked (VTI-CAL-023).
  - Reminders: alert, else the context default; once per offset per sequence; quiet hours; a
    content-free device wake (VTI-CAL-040 – 043). One sweeper owns both retries (reminders each
    minute, reads each fifteen), selected against shutdown.
  - Private iCalendar feeds on GET /calendar/feeds/{token}: 256-bit token kept as a digest,
    uniform 404, last-read recorded, titles and times only, per-feed UIDs, coverage follows the
    creator's standing (VTI-CAL-050 – 055). A REST_EXCEPTIONS row (iCalendar subscription,
    VTI-OPS-111) on its own `calendar-feed` limiter.
  - Receipts deposited as received, verified as the issuer's, addressed to a held persona, kept
    once (VTI-CAL-030 – 032); export.
  - Audit of feeds, settings, sharing, alerts and reads, by reference only (VTI-CAL-071).
  - New keyspace `calendar` (backed up, purged on context deletion — `Keyspaces` gains a
    `calendar` field: breaking for vta-keyspaces); `Limiter::CalendarFeed`.
  - `VtaClient::calendar_*`; `pnm calendar list|sync|settings|alerts|feeds|export`, with refusals
    that print the fixing command.
  - MCP guard verbs: `export` read, `sync` mutating, `clear` destructive.

  Not met, recorded as divergences:
  - VTI-CAL-041: the event's own suggested reminders, and places in a `titlesAndPlaces` feed —
    `EventRef` from mine/list carries neither and VTI-CAL-011/021 forbid reading the event
    otherwise. Resolution: an EventRef carrying suggestedReminderMinutes and placeSummary.
  - VTI-CAL-060/061: busy/share records the choice; sending busy blocks needs the booking
    page's busy/put task (phase 7).
  - Reminders reach only devices with an ACL wake channel; others see them at their next read.



## [0.46.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.45.0...vta-keyspaces-v0.46.0) — 2026-11-28


## [0.45.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.39.0...vta-keyspaces-v0.45.0) — 2026-11-15


## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.38.0...vta-keyspaces-v0.39.0) — 2026-11-14


### Build & CI

- **deps**: Enforce cargo-deny bans/sources, drop unused deps, hoist shared deps, forbid unsafe ([#2708](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2708))

* build(deps): enforce cargo-deny bans/sources, drop unused deps, hoist shared deps, forbid unsafe

  pgp, openssl only via webauthn-rs 0.5, no wildcards, and
  multiple-versions = "deny" with a skip list of today's duplicates grouped by
  cause. The two advisory ignores cargo-deny reports as not detected
  (RUSTSEC-2026-0381, RUSTSEC-2024-0436) are removed, the stale [graph]
  comment rewritten, and the yanked crypto-bigint 0.7.6 moved to 0.7.11.

  ring leaves the VTA and VTC graphs; it stays only under attest-verify.

  removed from 19 crates; deliberate ones are listed under
  [package.metadata.cargo-machete] ignored. A tier-0 "manifest hygiene" CI job
  runs cargo-machete and the lint check.

  once in [workspace.dependencies]; vta-tee inherits aws-lc-rs. The five
  crypto crates carry real minimum-patch floors, enforced by
  check-workspace-version-reqs.py.

  (check-workspace-lints.py); unsafe_code = "forbid" workspace-wide, with
  the four crates that need unsafe restating the table at "deny" and
  rewritten safely. The two missing publish = false comments are added.



## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.37.0...vta-keyspaces-v0.38.0) — 2026-11-12


### Added

- **vta**: Update, rotate and delete did:webs DIDs, and act as one as a persona ([#2563](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2563))

* feat(vta)!: update, rotate and delete did:webs DIDs, and act as one as a persona

  Step 5 and 6 of docs/05-design-notes/did-webs-in-the-vta.md, operation layer
  (the vta/webs/dids wire is trustoverip/dtgwg-trust-tasks-tf#1082):

  - `update_did_webs`: replaces the designated services (`#didcomm` / `#tsp`
    through the mediator, plus any others), the further aliases, or the key
    agreement key (a freshly derived X25519 key, never the converted signing
    key), without touching `k` or `n`. `noChange` when nothing differs,
    `serviceIdConflict`, `versionConflict` on `expectedVersionId` (`<sn>:<said>`).
  - `rotate_did_webs_keys`: the committed successor signs a rotation committing a
    fresh successor; the event and the new successor's key record are staged in
    the record before publishing, then committed (successor active under its VM
    id, the replaced key revoked). A staged rotation is published again, never
    replaced: the next rotation answers it with `resumed`, and every other write
    completes it first.
  - `delete_did_webs`: a rotation to no next keys (`nt 0`), committed, then the
    host slot removed; the record is kept, deactivated, with the final stream. A
    repeat publishes nothing and retries the slot removal. A deactivated DID
    signs nothing more.
  - Personas: `persona_key_for` and `own_document` answer for a did:webs this VTA
    holds from its own stream (no resolution): the key state's signing key, as
    the document lists it under assertionMethod and authentication, and only its
    context's active Ed25519 record.

  Keys a record names are re-derived through `key_custody::derive_record_key`;
  the module's one raw seed access (`active_seed`) mints only fresh keys at paths
  allocated under the DID's context base. Startup lists staged did:webs
  rotations (finishing one needs its host). `WebsHost` gains `delete`.

- **vta**: Create, get and list did:webs DIDs (operation layer; no wire yet) ([#2561](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2561))

Step 4 of docs/05-design-notes/did-webs-in-the-vta.md, without the Trust Task
  handlers: the vta/webs/dids/* family is being specified, and the handlers will
  call these operations.

  - `webs` keyspace (vta-keyspaces): in ALL and BACKED_UP (a restored VTA must
    be able to continue the key event log); purged with its context
    (context_delete_effect Purged, and the purge is real:
    webs_store::purge_context, read on `contextId` alone so it runs without the
    feature); Orphaned for a DID deletion until vta/webs/dids/delete exists.
    `Keyspaces::webs` is not feature-gated, since a gated field changes the
    struct for every crate that builds one once any crate enables it.
  - `webs_store`: one WebsDidRecord per DID (the published keri.cesr, the
    ControllerState, the signing, successor and key agreement key ids).
  - `operations::did_webs::create_did_webs`: KeyMint and context gates; refused
    unless `[dids] webs_enabled` (new, default false, VTA_DIDS_WEBS_ENABLED);
    Ed25519 signing, X25519 key agreement and one pre-rotated successor derived
    under the context's base as did:webvh's are; KERI v2 inception (kt 1, nt 1)
    through affinidi-did-webs create_controlled; designated #didcomm and #tsp
    through this VTA's mediator; published to the did-hosting server as
    `method: "webs"` at slot `{path}/{AID}`, then (R2.1) key records and the
    row. The DID is computed as the host builds it, and a host that answers
    with another DID leaves nothing recorded. `get_did_webs` / `list_did_webs`.
  - `WebvhHostClient::publish_webs` and a `WebsHost` seam the operation is
    tested through.
  - vta-service feature `webs` (default on, not in vta-enclave), with
    affinidi-did-webs 0.12 (`create`), affinidi-keri 0.7, keri-core 0.7,
    keri-crypto 0.7. `affinidi-keri` brings LMDB (heed) that the controller
    path does not use; making it optional upstream is a follow-up.
  - Census entries: one raw seed access in did_webs/mod.rs (fresh keys at
    allocated paths), and two `mnemonic` slot paths that are not BIP-39.



## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.36.0...vta-keyspaces-v0.37.0) — 2026-11-10


## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.35.0...vta-keyspaces-v0.36.0) — 2026-11-09


## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.34.0...vta-keyspaces-v0.35.0) — 2026-11-05


### Added

- **collection**: Collection by default is a stored setting of each trust context, with an off-only operator suspension (VTI-NTF-094 – 098) ([#2467](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2467))


## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.33.0...vta-keyspaces-v0.34.0) — 2026-11-05


### Added

- **rooms**: The VTA watches rooms for its clients (rooms/keys/watch, rooms/keys/changed), act/0.12, and memberProfile's tie-break and rewrite near the head ([#2461](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2461))

* feat(rooms)!: the VTA watches rooms for its clients (rooms/keys/watch, rooms/keys/changed), act/0.12, and memberProfile's tie-break and rewrite near the head

  rooms/keys/watch/0.1, rooms/keys/changed/0.1 and rooms/keys/act/0.12
  (trust-tasks-tf #1040), pinned in vti-specs-rooms (act 0.8-0.11 are now
  marked superseded upstream, so their uses carry allow(deprecated)).

  The VTA serves rooms/keys/watch/0.1: up to 64 rooms at one host, one
  outcome per room. A delegate is refused permissionDenied, a member the
  VTA holds no authentication key for that the caller may act as is
  refused memberNotPrincipal (details.member), a room named twice is
  malformedRequest. Each room is its own rooms/watch/0.1 at the host,
  completed as act/0.12 completes one (presentation narrowed to read,
  granted to and signed by the member), with an address of the VTA's
  own: a did:peer:2 minted for that one watch from fresh keys, whose
  only service is DIDCommMessaging at the VTA's mediator. A re-arm of an
  unfired watch keeps its address; every other arming takes a new one.
  Per room: notAMember, actionNotHeld, limitReached (the VTA's own bound:
  64 per member, 64 per caller, 256 in all; a VTA with no mediator holds
  none), hostUnreachable, or hostRefused with the host's code unaltered.

  The record (operations::room_key_watch, keyspace room_key_watches,
  encrypted at rest, excluded from backup) is Recipient item 6's list and
  nothing else: caller, member, room, host, address and its keys, lapse.
  messaging::watch_addresses holds one mediator connection per address
  and runs the sweep. A rooms/changed at an address is passed on only
  when DIDComm authcrypt proved the watch's host as sender, it names the
  watch's room, and the watch has not lapsed; the watch is forgotten
  before the pass-on is sent. rooms/keys/changed carries roomId, member,
  host and latestVersion only, signed by the VTA, through the push path
  task-consent/granted uses, without a doorbell (Producer item 5) and
  with a deadline of one attempt window, so an accepted push is never
  re-sent (Producer item 4). A watch is also forgotten when cancelled,
  at its lapse (never later than the host's expiresAt, 30 days at most),
  when its caller loses standing to act as the member, and when the
  member's credentials for the room are gone. rooms/changed addressed to
  the VTA's own DID matches no watch and is dropped.

  rooms/keys/act/0.12 is served beside 0.8-0.11; its table adds
  rooms/watch/0.1 (read). A watch whose address is the caller's DID, the
  VTA's or the member's is refused malformedRequest (Producer item 6;
  Recipient item 6).



## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.30.0...vta-keyspaces-v0.33.0) — 2026-11-04


## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.29.0...vta-keyspaces-v0.30.0) — 2026-11-04


### Added

- **vta**: Collection for the principal's identifiers — claims, the collector, collection by default off (VTI-NTF-080 – 093) ([#2421](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2421))

* feat(vti-specs): pin vta/collection/{claim,release,list} 0.1

  From trustoverip/dtgwg-trust-tasks-tf#1023 and #1024: a client's
  collection claim on a persona DID, its release, and the listing of who
  collects for each of a context's identifiers (VTI-NTF-080 – VTI-NTF-093).



### Fixed

- **contexts**: Purge every context-scoped record on delete ([#2419](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2419))

vta/contexts/delete removed a context's keys, DIDs, ACL scope, DID
  templates, app state and memory ([#2415](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2415)), but every other store that holds
  data for a context kept its rows. Most are keyed by the context id, or by a
  digest of it, so a context later created under the same id inherited them.

  Seen with OpenVTC: a context deleted and recreated under the same id failed
  vta/pcs/root-request with memberMismatch. The vetter engine record
  (pcs_engine vetter:<sha256(ctx, community)>) had survived, still pinned to
  the old member DID and to a derivation path under the old context's base.

  delete_context now purges, for every context in the subtree:

  - pcs_engine: vetter, applicant, voter and trustee records whose contextId
    is the context, with the wrapped state beside each (secret:<key>, and a
    voter's secret:voter-casts:<digest>). The keys are digests, so the purge
    scans each record prefix and matches the record's own contextId.
  - persona: every context-scoped prefix (pb, pc, pcr, pca, pcl, pd, plp, plb),
    driven from PREFIX_SCOPES so a new context-scoped prefix is purged without
    anyone remembering to; and the agent-scoped face-value edges that name one
    of the context's local profiles.
  - vault: credentials in the context's custody (with their index rows) and
    vault entries, hard-deleted whatever their lifecycle state.
  - notifications: held records with their dedup and bound rows (the sweep's
    removal, factored out and shared).
  - consent: grants decided in, and pending requests scoped to, the context;
    consent_approvers: its approver bindings.
  - external_accounts / external_secrets: each live account deleted the way
    external/accounts/delete deletes one (secret gone, id retired).
  - contexts: the daily quota counters (quota:<ctx>:...).
  - imported_secrets / internal_keys: the material of each key record the
    purge removes, as revoke_key does for an imported key.

  Each store purges itself next to the code that writes it, and the counts go
  in the deletion's log line. As in #2415 none of this is in the not-empty
  gate: the gate must agree with preview-delete, whose wire shape has no
  member for these, so surfacing them needs a spec revision.

  Kept on purpose: the audit log; issued credentials (revoked through the DID
  cascade, never deleted); operator policy; room groups and invitations (keyed
  by persona DID / credential id, unreachable from a recreated context); and
  external accounts' retired: tombstones, which hold no data and stop a
  recreated context reusing an account id a provider-side trust policy may
  still name.

  The census is now a claim the code is held to:

  - vta_keyspaces::context_delete_effect classifies every keyspace for a
    context deletion (Purged / Retained / Lapses / Unrelated), and
    context_delete_labels_match_the_cascade ties the Purged set to the
    cascade's own list.
  - did_delete_effect labelled most keyspaces Cascade (and five Blocks) though
    the DID deletion reaches only keys, webvh, acl, sessions, issued
    credentials and contexts. Those labels are now Orphaned, with the intended
    effect beside each, and did_delete_labels_match_the_cascade holds
    Cascade / Blocks / Revoke to DID_DELETE_REACHES.



## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.28.0...vta-keyspaces-v0.29.0) — 2026-11-03


### Added

- **vta-service**: The accepted-document-id record in the store, shared with the VTC (VTI-OPS-026, VTI-OPS-027) ([#2417](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2417))

The VTA kept its record of accepted document ids (SPEC §7.2 item 11) in a
  process-local InMemoryReplayGuard, so a document accepted before a restart
  executed again when replayed after it, still inside its acceptance window
  (VTI-OPS-026).

  The VTC's store-backed record moves into vti-trust-task-server as
  StoreAcceptedIds (with its sweep and tests) and the VTA adopts it over a new
  `accepted_ids` keyspace: encrypted, excluded from backup, Unrelated to DID
  deletion, swept on the storage thread's timer. Rows keep the `accepted:<id>`
  shape, so the VTC needs no migration. admit_carried_document now returns the
  claim it took, and the deposit handler settles it.

  Also fixes a document refused after its claim (schema, spec policy, proof,
  idempotency) keeping its id spent as in-flight: the corrected resend under
  the same id was answered 202 and never ran. The post-claim work is now
  dispatch_claimed, and the caller settles the claim on every outcome.

  Retention is unchanged (issuedAt + max_age + skew); it moves to expiresAt when
  the nodes adopt trust-tasks-rs 0.37.



### Fixed

- **contexts**: Context deletion purges the context's app-state and agent memory ([#2415](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2415))

vta/contexts/delete removed a context's keys, DIDs, ACL entries and DID
  templates, but left its application state (app:/appv:/appc:/appt:<ctx>:…)
  and agent memory (mem:<ctx>:…) in place. Both are keyed by context id
  alone, so a context later created under the same id inherited them.

  Seen with OpenVTC: a profile wiped locally (config, keychain) and its VTA
  context deleted, then re-provisioned into a fresh context under the same
  id, synced the deleted profile's personas and communities straight back
  from vta/app-state — personas whose keys were gone, so every one failed to
  load with "not within the caller's scope".

  - operations::app_state::purge_context removes every record family for a
    context (records live and tombstoned, version index, write counters, reap
    watermarks), so a recreated context starts with an empty store and a
    change feed from zero.
  - operations::memory::purge_context removes the context's memory entries.
  - delete_context calls both for every context in the deleted subtree, and
    logs the counts.
  - Not added to the not-empty gate: the gate has to agree with
    preview-delete, whose wire shape has no member for either, and a refusal
    the preview cannot explain is the failure that function already warns
    about. Surfacing them in the preview needs a spec revision.



## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.27.0...vta-keyspaces-v0.28.0) — 2026-11-03


### Added

- **notifications**: Notify/relay, the VTA's held notifications and the election notice (VTI-NTF-001 – 063) ([#2397](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2397))

* feat(notifications)!: notifications/notify + relay, the VTA's held notifications, and the election notice to a member party (VTI-NTF-001 – 063)

  Implements the Notifications chapter of the VTI specification
  (dtgwg-vti-spec #91, VTI-NTF-001 – 063, Appendix G `election`) over the
  tasks pinned from dtgwg-trust-tasks-tf #1012: notifications/notify/0.1 and
  notifications/relay/0.1 (vti-specs-core), vta/notifications/{list,show,
  dismiss}/0.1 (vti-specs-vta).

  - vta-sdk: `notifications::verify_delivery` -> `VerifiedDelivery`, the one
    way to a notification's members: every layer's type and pinned schema,
    each proof over the JSON as received as its own issuer, each forwarded
    document addressed to the relay carrying it, at most four relays,
    `relayable` honoured (VTI-NTF-042). TASK_* constants, retry_safety
    (notify/relay/dismiss RetrySafe, list/show ReadOnly), typed and `_json`
    client methods for list/show/dismiss.
  - VTA: notify/relay are counterparty tasks (zero-authority claim for a
    sender the ACL does not know); the stated acceptance policy
    (`[notifications]`: an ACL entry, an issuer of a membership credential or
    a party of a relationship credential held in the context, `accept_from`,
    `accept_any`) counts the delivering relayer, never the originator
    (VTI-NTF-030/031); one record per (addressee, originator, notificationId),
    higher revision replaces, dismissal kept (VTI-NTF-022); the same receipt
    whatever was done (VTI-NTF-023); bounds per originator and deliverer
    (VTI-NTF-033); held per context in the new `notifications` keyspace
    (backed up), listed/read/dismissed only with standing there
    (VTI-NTF-050 – 052); lapsed records swept after `retain_lapsed_days`.
  - VTC as originator: an election under a credential roll naming a member
    party is notified to that party once registered and withdrawn (higher
    revision) if cancelled or closed before voting closes (VTI-NTF-060/061);
    the notice is recorded before it is sent and queued on the durable member
    push by the election sweeper, its one sender.
  - VTC as recipient and relayer: notify/relay on the open door, verified and
    held by its stated policy in its own `notifications` keyspace (backed up);
    a relay engine that refuses a decision which has not acknowledged what
    the relay discloses (VTI-NTF-046), relays the document exactly as
    received to every member, keeps whom it relayed to until the period ends
    (30 days without one) and relays every later revision, withdrawals
    included, to them (VTI-NTF-044). No remote surface for the relay decision
    yet: the specification defines no administrator task for it.
  - pnm: `pnm notifications list|show|dismiss`.



## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.26.0...vta-keyspaces-v0.27.0) — 2026-11-02


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.24.0...vta-keyspaces-v0.26.0) — 2026-10-30


## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.23.0...vta-keyspaces-v0.24.0) — 2026-10-28


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.22.0...vta-keyspaces-v0.23.0) — 2026-10-27


### Added

- **rooms**: Serve and send only the current rooms/keys and rooms/owner/group versions ([#2295](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2295))

The VTA stops serving the superseded member-key-holder and owner-group versions,
  and every sender (vta-sdk, vta-cli-common/pnm, the VTC as a community's owner)
  sends the current one with no fallback:

  - rooms/keys/open 0.1 -> 0.2, file-key 0.1 -> 0.2, seal 0.1 -> 0.2,
    key-package 0.1 -> 0.2, list 0.1 -> 0.2, chain 0.1 -> 0.2,
    backfill 0.1 -> 0.2 (fetching with rooms/epoch/chain/0.2 only)
  - rooms/owner/group/add 0.1, 0.2 -> 0.3; remove 0.2 -> 0.3; renew 0.1 -> 0.2

  rooms/owner/group/remove/0.1 is kept, served and sent: 0.3 refuses a private
  room (privateRoom) and names 0.1 as that tier's removal, so withdrawing 0.1
  would leave no way to remove a member of a private room.



## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.21.0...vta-keyspaces-v0.22.0) — 2026-10-26


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.19.0...vta-keyspaces-v0.21.0) — 2026-10-18


## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.18.0...vta-keyspaces-v0.19.0) — 2026-10-16


### Added

- **witness**: Witness 0.2 — the member presentation and personhood outcome evidence as spec members, and vta/witness/list ([#1068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1068)) ([#2147](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2147))

* feat(witness)!: witness 0.2 — the member presentation and personhood outcome evidence as spec members ([#1068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1068))

- **rooms**: Rooms/owner/group/add 0.2 — a repeated admission is answered with its Welcome ([#2146](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2146))

* feat(rooms)!: rooms/owner/group/add 0.2 — a repeated admission is answered with its Welcome

  Serve `rooms/owner/group/add/0.2` (trust-tasks-tf #795) beside 0.1, and
  raise the trust-tasks-rs floor to 0.31.11, which carries it.

  Under 0.1 a caller that lost an admission's answer and sent the identical
  request again was refused `alreadyMember`: the member had a leaf and no
  Welcome anyone could give them. 0.2 item 8:

  - The owner's VTA keeps the last admission it applied for a room —
    member, the KeyPackage's KeyPackageRef (RFC 9420 §5.2), epoch and
    Welcome — in `room_groups` (`room-admitted/<room>/<persona>`, beside the
    pending advance that already holds the same Welcome, under the same
    storage encryption and backup membership). It is discarded when the
    owner builds its next advance of the room, after 24 hours (checked on
    read, and swept by the storage thread), and with the member's group.
  - A request naming the same room, a string-equal member and a KeyPackage
    with the same KeyPackageRef is answered — after item 1 and the
    authorization checks — with that epoch and Welcome: the host is not
    contacted, the group not changed, no new Welcome built. Anything else
    for a member with a leaf stays `alreadyMember`.
  - Item 6 hands over to item 8: a pending admission settled by the
    identical request becomes the retained one and answers it.
  - 0.1 is unchanged.



## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.17.0...vta-keyspaces-v0.18.0) — 2026-10-15


### Added

- **vta**: Vta/witness/{open,present,accept} — the VTA is its principal's witnessed party, the client carries the documents ([#1068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1068)) ([#2123](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2123))

The VTA side of witnessing (P3), per trustoverip/dtgwg-trust-tasks-tf#779
  (rules in vta/_shared/0.5/CONVENTIONS.md). A witness checks that each
  document's transport-proven sender is its issuer and replies to that sender,
  and the relationship DID's one mediator socket belongs to the client holding
  the relationship, so the VTA builds, signs and verifies while the client
  carries every document. The VTA never contacts the witness and never signs as
  itself. vta/witness/request/0.1 is retired upstream and not implemented.

  - open: key custody for the relationship DID (and the member DID) in the
    caller's contexts, distinct DIDs, the VRC/VMC by vault handle, the
    member-link carriage and witness resolution, all checked before anything is
    disclosed. Returns the witness/session document signed as the relationship
    DID and opens a session record.
  - present: checks the handed-back session #response against the record (type,
    issuer = witness, recipient = relationship DID, thread, witness proof)
    through VerifiedWitnessAnswer, re-reads the bound credentials, and returns
    the signed witness/session/submit. Under the member link that carries a
    member presentation in ext["org.openvtc.witness"].memberPresentation.
  - accept: checks the submit #response the same way, then verifies the VWC as
    a VerifiedWitnessOutcome: witness issuer and assertionMethod proof,
    taskContext and task digest over the session document, subject and object
    digest, vwcDigestMultibase. Stores the VWC in the relationship key's context
    with both evidence documents (vault tags witness:session / witness:outcome).
    A repeated accept of the same outcome is answered again and stores nothing.

  The session record lives in a new keyspace, witness_sessions: encrypted,
  excluded from backup, cascades on DID delete, swept by the storage thread. It
  moves opened -> presented -> accepted with compare-and-set transitions.
  sessionUnknown is one answer for unknown, expired, out-of-scope and
  wrong-state sessions.

  Supporting changes:

  - Capability::WitnessRequest (witness-request) is derived by admin and
    initiator, never by application, and is not satisfied by sign.
  - persona_key_for gains a did:peer arm: the document is derived with no I/O,
    and its methods are matched against key records in the caller's contexts.
  - New [witness] config: session_ttl_secs and member_link_witnesses.
  - retry_safety: all three RetrySafe.
  - vta-mcp guard: open and present are Sensitive, accept is Mutating.
  - SDK: VtaClient::witness_{open,present,accept}.
  - trust-tasks-rs floor raised to 0.31.7.



### Fixed

- **pnm**: Rooms and setup messages say what happened and print the fix ([#2126](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2126))

Three operator-facing messages from a live run.

  A sealed-room write at a superseded epoch (after `pnm rooms owner
  group-renew`, before the member applied the commit) printed a raw HTTP 400
  body. The VTC and room-host now refuse it with the declared
  `rooms/records/put:epochMismatch` (vti_rooms::blob_tasks::record_epoch_refused,
  checked before the store, which keeps its own check as the backstop), and
  pnm matches that code to say the room moved on and print
  `pnm rooms keys commit --room <room> --host <url> [--host-did <did>]` with
  the real values.

  A member removed from a sealed room was told "a commit has not been
  delivered" when reading a newer record. The VTA now records the removal
  (`room-removed/<room>/<persona>`) when it applies the commit that removed
  its member, clears it on a fresh join, and `rooms/keys/open` answers the
  declared `unknownEpoch` with `details.reason` `removed` or `notDelivered`
  (as `rooms/keys/file-key` already does). `pnm rooms get` tells a removed
  member so, without suggesting `keys commit`; a member who is only behind
  gets the catch-up command with the real values.

  `pnm setup continue` always ended with the `vta import-did` advice. It now
  authenticates as the phase-1 identity (which is also the cold start's
  rotation) and prints the advice only when the VTA refused it or could not
  be reached; on success it reports the rotated DID, which is also what the
  non-interactive JSON line now carries as `admin_did`.

- **vta**: Room group state is per member (room, persona), so two personas on one VTA can share a room ([#2096](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2096))

One VTA serves several principals, and a person may hold several personas.
  Group state was keyed by room alone, so a VTA could hold only one member's
  group per room: with Alice (context alice) owning room R and Bob (context bob)
  admitted, Bob's rooms/keys/welcome failed with "this VTA already holds group
  state for room R". A family on one VTA, or a team on a company VTA, could not
  be in the same room.

  Everything the VTA keeps per room in `room_groups` is now keyed per member:
  `room-group/<roomId>/<persona>`, `room-kp/…`, `room-advance/…` and
  `room-roots/…` (DIDs carry no `/`, so the key is unambiguous; `Member::new`
  refuses anything that does). Consumed invitations stay keyed by credential id,
  which already names one subject.

  Which member a task acts as (`operations::room_member`):
  - key-package / welcome: the invitation's subject;
  - read / browse / backfill / owner anchor: the persona whose credentials are
    presented (`room_oracle::principal`), one resolution for both;
  - rooms/owner/group/*: the owner persona (`HostCall`), with noGroup / ownLeaf
    answered against the persona the caller holds the group as;
  - open / seal / file-key / commit / chain: exactly one persona the caller may
    act as holding the room, else Conflict "act from the context of the one you
    mean"; never the client DID;
  - list: every room held by a persona the caller may act as.
  A persona in a context the caller cannot act in is invisible: its group answers
  like a room nobody holds, and nothing of it is read, advanced or listed. Root
  memory is per member for the same reason. rooms/keys/commit now resolves its
  group this way (before, any authenticated caller reached the one group).

  rooms/keys/welcome answers the declared `rooms/keys/welcome:alreadyJoined` when
  the invitation's persona already holds the room's group; another persona on
  the VTA is no obstacle.



## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.16.0...vta-keyspaces-v0.17.0) — 2026-10-13


### Added

- **vta**: The VTA as hidden-vetting (PCS) engine — vta/pcs/* for clients that cannot run PCS ([#2056](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2056))

* feat(vta)!: the VTA as hidden-vetting (PCS) engine — vta/pcs/* for clients that cannot run PCS

  A community that runs hidden vetting admits an applicant on a zero-knowledge
  proof that distinct eligible vetters vetted them. Every vetter and applicant
  holds a PCS secret key, and until now the member side ran only in a client
  linking the PCS library, so a mobile wallet (Keyring) could not take part.

  The VTA now holds those keys and runs every member-side operation (design
  vetting-hidden-vetters-pcs.md §13 C7); the client carries messages and never
  holds a key. Twelve Trust Tasks (trust-tasks-tf #756):

  - applicant: applications/{create,show,delete}, verify-attestation, prove
  - vetter: root-request, root-accept, tokens/{request,accept,abandon}, attest,
    vetter/show



## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.13.0...vta-keyspaces-v0.16.0) — 2026-10-11


### Added

- **vta**: External accounts — short-lived provider credentials with no inbound surface ([#2016](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2016))

* feat(vta): external-accounts capabilities and keyspaces

  Adds the two capabilities the external/* family (trust-tasks-tf #740) gates on: external-accounts-manage, derived by admin alone, and external-auth-use, derived by every role that holds sign (the account's binding, not the role, bounds a consumer). Both are non-additive members of the non-exhaustive Capability enum.

  Registers two keyspaces: external_accounts (settings, bindings, state) in BACKED_UP, and external_secrets (wrapped provider secrets) in EXCLUDED_FROM_BACKUP, so a portable password-protected backup is never a way to take a provider secret away. DID deletion: an account's binding names its consumer, so external_accounts blocks; external_secrets is unrelated.

  The device-binding Capability registry (device/_shared 0.2) does not list the two yet, so device listings carry them under ext until it does.



## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.12.0...vta-keyspaces-v0.13.0) — 2026-10-06


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.11.0...vta-keyspaces-v0.12.0) — 2026-10-06


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.10.0...vta-keyspaces-v0.11.0) — 2026-10-05


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.9.0...vta-keyspaces-v0.10.0) — 2026-10-04


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.8.0...vta-keyspaces-v0.9.0) — 2026-10-02


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.7.0...vta-keyspaces-v0.8.0) — 2026-10-02


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.6.0...vta-keyspaces-v0.7.0) — 2026-10-01


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.5.0...vta-keyspaces-v0.6.0) — 2026-10-01


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.4.2...vta-keyspaces-v0.5.0) — 2026-09-30


## [0.4.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.4.1...vta-keyspaces-v0.4.2) — 2026-09-30


## [0.4.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.4.0...vta-keyspaces-v0.4.1) — 2026-09-27


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.3.4...vta-keyspaces-v0.4.0) — 2026-09-27


### Added

- **webvh**: Reach the DID hosting service with Trust Tasks only ([#1789](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1789))

* feat(webvh)!: reach the DID hosting service with Trust Tasks only

  Stage 2b of the webvh-service Trust Tasks plan (trust-tasks #661). The
  VTA's REST client to the hosting service and WebvhTransport::Rest are
  removed; one client, vta-service/src/webvh_host.rs, makes every call as a
  Trust Task typed with the generated did-management bindings, over the
  transport the seam picks (TSP > DIDComm > HTTPS POST {base}/trust-tasks).

  - The HTTPS base defaults to {WebVHHosting origin}/api, where the hosting
    service serves its binding; https:// only, or http:// to loopback.
  - Every reply must carry the host's proof (SignedByRecipient), thread to
    the request, be addressed to this VTA and have the asked-for type.
    Refusals are read from trust-task-error documents by spec code;
    did/problem-report is no longer read.
  - servers/domains reads me/domains; reconcile and retire-orphan read the
    paged did/list {records, total} and now work over Trust Tasks. A listing
    that disagrees with its total is refused.
  - The DID-auth handshake, the server-auth token cache, WebvhAuthLocks and
    the WebVHHostingService alias are gone. vta-webvh is the store only.

  The test hosting service is now a Trust-Task host that refuses unsigned
  requests and signs its answers; a forged answer is refused.

- **vta-service**: Remove the unused /cache and /acl/swap routes ([#1786](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1786))

* feat(vta-service)!: remove the unused /cache and /acl/swap routes

  Two REST routes with no client left, removed under the rule that every remote
  API is a transport-agnostic Trust Task.

  - `GET|PUT|DELETE /cache/{key}`: a per-DID key-value store nothing in the
    workspace, the CLIs or the browser clients called, and with no Trust Task.
    The route, `operations::cache`, `AppState::cache_ks` and the `cache`
    keyspace go with it (it was never backed up; no restore reads it).
  - `POST /acl/swap`: self-service key rotation is `acl/swap-key/0.1`, which
    the SDK already sends on every transport (`swap_acl_for`).



## [0.3.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.3.3...vta-keyspaces-v0.3.4) — 2026-09-26


### Added

- **vta**: Device pushes go through the durable Trust Task push engine ([#1767](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1767))

* feat(vtc): push to a member over TSP once it has spoken TSP here, when its DID document says nothing

  A member whose DID document advertises no transport — a `did:key` wallet,
  which cannot carry services — was always pushed to over DIDComm, even when it
  was demonstrably listening on TSP. The VTA already solved this for device
  push by learning from inbound (`tsp_reach`): a verified TSP frame proves the
  sender is on TSP now. The VTC had no equivalent.

  - `TspReachability` moves from vta-service to `vti_common::tsp_reach` so both
    nodes share one. The VTA re-exports it at its old path, unchanged.
  - The shared push engine (`vti_common::trust_task_push`) takes it through
    `PushContext::learned_tsp`. A recipient whose document advertises nothing
    is tried over TSP first while fresh, with DIDComm behind it. A peer that
    switched back gives no error on TSP, only silence, and escalation on
    missing evidence is what recovers. What a document does advertise still
    wins: learning only fills in for one that says nothing.
  - The VTC records the verified sender of every inbound TSP frame
    (`handle_tsp`) in `AppState::tsp_reach`, and `member_push` passes it to the
    engine.



## [0.3.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.3.2...vta-keyspaces-v0.3.3) — 2026-09-26


### Changed

- **vti-common**: Move the task-consent core out of vta-policy so the VTC can share it (VTI-APV-014) ([#1730](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1730))

VTI-APV-014 requires consent from a party other than the requester before
  anyone is granted unrestricted act scope. The VTC is to meet it with the same
  `task-consent/*` ceremony the VTA runs (VTI-VTC-020: one model, not a parallel
  one), but the ceremony's data layer lived in `vta-policy`, which the VTC cannot
  depend on. This moves it to `vti-common` first, so the VTC work that follows
  reuses it rather than copying it.

  - `vta-policy/src/consent.rs` -> `vti_common::task_consent` and
    `vta-policy/src/effects.rs` -> `vti_common::task_consent::effects`, moved
    with their history. `vta_policy::{consent, effects}` re-export them, so
    every existing path still resolves and the VTA's behaviour is unchanged.
  - `domain_digest(domain, type_uri, payload, salt)` exposes the digest
    construction for another domain tag. The VTC's operation-bound step-up
    carried a byte-for-byte copy of it under `vtc/step-up/v1\0`; it now calls
    this instead.
  - `digest_matches_its_pinned_vectors` pins both domains against vectors
    computed independently of this code, so the move provably changed no
    digest: a stored pending or grant, and a mark in flight, still resolve
    after an upgrade.
  - The `vta/task-consent/v1\0` tag is kept, since it keys the pendings and
    grants in flight. It separates this digest from others, not one node from
    another, because a pending never leaves the node that minted it.

  No wire change and no behaviour change.



## [0.3.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.3.1...vta-keyspaces-v0.3.2) — 2026-09-24


## [0.3.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.3.0...vta-keyspaces-v0.3.1) — 2026-09-23


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.2.12...vta-keyspaces-v0.3.0) — 2026-09-22


### Added

- **backup**: A backup is the whole agent, and restores between plain, hardened and TEE VTAs ([#1655](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1655))

A backup now carries every row of every keyspace in vta_keyspaces::BACKED_UP
  (format vta-backup-v2) and restores into a plain, hardened or Nitro-enclave
  VTA from any of them. VTI-VTA-001, VTI-VTA-050, VTI-VTA-051, VTI-KEY-033.



## [0.2.12](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.2.11...vta-keyspaces-v0.2.12) — 2026-09-22


## [0.2.11](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.2.10...vta-keyspaces-v0.2.11) — 2026-09-21


## [0.2.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.2.9...vta-keyspaces-v0.2.10) — 2026-09-20


## [0.2.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.2.8...vta-keyspaces-v0.2.9) — 2026-09-17


### Added

- **tsp**: Persist TSP relationship state across restarts ([#1531](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1531))

* feat(tsp): persist TSP relationship state across restarts

  Rev 3 §7.2.2 has an endpoint silently drop application traffic from a VID it holds no relationship with. Every VTA ATM::new builds ATMConfig::builder().build() with no relationship store, so it gets the SDK's in-memory default — wiped on restart. A restarted VTA therefore forgets every TSP peer and drops their traffic until each re-handshakes, with no visible error (the failure that started this workstream).

  This injects a durable RelationshipStore backed by an encrypted fjall keyspace:

  - vta-keyspaces: a 'relationships' keyspace, added to ALL, EXCLUDED_FROM_BACKUP (re-establishable and DID-scoped, like sessions) and classified Cascade for DID deletion (protocol state keyed by the VID, like cache/outbox). Both census tests pass.

  - KeyspaceRelationshipKv (messaging/tsp_relationship_store.rs): a RelationshipKv over one KeyspaceHandle. Encryption-at-rest is uniform — the handle is opened via the same apply_encryption(store.keyspace(..)) as every other keyspace.

  - build_messaging (the long-lived TSP listener) injects PersistentRelationshipStore over that adapter via with_relationship_store, #[cfg(feature = tsp)]. The keyspace is opened beside outbox_ks in server.rs and threaded through MessagingConnect; both build_messaging callers pass it.

  Blocked on an affinidi-messaging-sdk release carrying the durable-store types (RelationshipKv, PersistentRelationshipStore) — affinidi/affinidi-tdk-rs#814. cargo check -p vta-service --features tsp fails on exactly those two symbols; everything else type-checks. Draft until that release lands. Design: docs/05-design-notes/tsp-relationship-recovery.md.



## [0.2.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.2.7...vta-keyspaces-v0.2.8) — 2026-09-10


### Added

- **audit**: Give the VTA an audit key of its own ([#1419](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1419))

Two pieces, both inert until the sink uses them.

  ensure_initial_random establishes a key from the OS random source
  rather than from a seed. The key's job is to be a stable handle for
  actor and target identifiers — exist before the first write, stay
  retrievable while any envelope references it, be rotatable — and
  nothing about that requires it to be derivable. What derivation adds is
  a second copy of the key wherever the seed is, so a node whose recovery
  story is a mnemonic has an audit key that anyone holding the mnemonic
  can recompute. Since the commitment exists so an erasure can null the
  plaintext while the row stays correlatable, that makes the erasure
  reversible by brute force over the identifiers the node has seen.

  The cost is that the key is not regenerable, so the keyspace holding it
  joins the backed-up set. Without it a restored log still verifies as a
  chain and still says what happened, but no entry can be checked against
  a candidate identifier again.

  The keyspace is separate from the audit log because the two have
  opposite lifetimes: entries are erased when their retention expires,
  and a key must outlive every entry that references it. Neither cascades
  on a DID deletion, for the reason the audit log already does not.



## [0.2.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.2.6...vta-keyspaces-v0.2.7) — 2026-09-07


## [0.2.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.2.5...vta-keyspaces-v0.2.6) — 2026-09-07


## [0.2.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.2.4...vta-keyspaces-v0.2.5) — 2026-09-06


### Added

- **persona**: The holder's own identity, and a boundary a context cannot read across ([#1255](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1255))

* feat(persona): register the persona keyspace

  Fourth holder store, beside the vault, agent memory and application state.
  It is distinct because disclosure control is its point, and app-state
  promises never to interpret its records — so it cannot host something whose
  whole job is deciding which members may leave.

  Two scopes share the keyspace and the split is a control, not filing: the
  pool and profiles are agent-scoped so the correlation index can see the same
  value presented by two personas in two contexts, which a per-context index
  cannot see by construction.

  BACKED_UP, because a restore without the holder's identity returns an agent
  that no longer knows who its holder is.

  Cascade on DID deletion, with the nuance the per-keyspace enum cannot
  express: only the context-scoped half is DID-keyed. Bindings and contacts
  cascade; the pool survives, because a profile may be bound to several
  personas and deleting one must not destroy facts presented through another.

  * feat(persona): vta-persona crate — models, key layout, correlation index

  The fourth holder store. Distinct from app-state because disclosure control
  is its point, and a store that promises never to interpret its records cannot
  gate what leaves them.

  model.rs carries the shapes the specs made normative. Two choices are
  load-bearing. ProofRung derives Ord so that 'the highest rung this format
  supports' is a max() rather than a hand-written table that can disagree with
  itself. And ProfileEntry::referenced() returns None only for inline entries,
  which is what makes a context-local profile checkable: one is valid exactly
  when no entry references the pool.

  storage.rs builds every key in one place, because the agent-scoped and
  context-scoped prefixes are a security boundary and a call site that formats
  its own key can put a record on the wrong side of it. scope_of() returns
  Option rather than defaulting — a key nobody recognises must not be assumed
  safe to serve a context-scoped caller. Local profiles get their own prefix
  rather than a flag, so a context-scoped scan reaches a space that
  structurally cannot hold a pool profile; a filter is a line of code that can
  be got wrong, an address space cannot.

  correlation.rs is keyed by HMAC over a canonicalised value, so exact-match
  lookup works with no plaintext index over the holder's PII — and prefix and
  substring search are out of scope by construction, which is the trade.
  Canonicalisation sorts object members, or two serialisations of one fact
  would hash differently and the guard would miss the reuse it exists to catch.
  Comparison is constant-time, or an attacker submitting candidates could use
  timing to learn what the holder holds.

  severity() encodes the inversion that is easy to get backwards: a credential
  presented WHOLE correlates more than a self-asserted value, because the
  issuer signature is identical at every verifier, while a derived proof
  correlates less because it differs every presentation. Scoring on provenance
  alone would rank an attested claim safer than a typed one and push holders
  toward the riskier option.

  * feat(persona): pin trust-tasks-rs 0.17.9 and assert the contract in tests

  The persona family is published, so the generated payload types are now the
  contract this crate stores against. Taken as a dev-dependency rather than a
  real one: storage needs none of it, and depending on it only in tests means a
  spec change that lands upstream without a matching change here fails a test
  instead of a production dispatch.

  Two assertions earn their place. The proof and issuedAt constants are how a
  dispatcher learns those were declared REQUIRED, so a relaxation upstream
  surfaces as a failing test rather than as an accepted unsigned write. And our
  ValueType is compared to the published enum on the wire, because a variant
  added upstream without a matching arm here would silently reject a value the
  spec calls legal.

  * feat(persona): attribute store — versions, preconditions, tombstones, indexes

  Read-modify-write is serialised by a process-local lock rather than a CAS,
  following the conclusion app-state reached: there is no reachable multi-writer
  topology, and a CAS would be atomic exactly where the lock already suffices
  while staying non-atomic on the vsock proxy that would need it.

  The version counter is reserved BEFORE the write it belongs to. A crash
  between reserving and writing leaks a number, which is harmless because
  versions are opaque and monotonic and never an edit count. The opposite order
  would reuse one, which is not.

  Index maintenance runs before the record write, deliberately. A crash then
  leaves an index entry with no record — a false positive in the correlation
  guard — rather than a record with no index entry, which would read as a false
  ALL-CLEAR. Over-warning is recoverable; under-warning is the failure the
  guard exists to prevent.

  A tombstone is not a live record, so expectedVersion 0 succeeds over one and
  the new record takes a later counter value. A repeat delete returns
  existed: false and takes NO version: had it taken one, every consumer
  watching the store would see a change that did not happen and delete could
  not be safely retried — asserted by a test that measures the counter either
  side.

  correlation_count returns a count and never identifiers, because returning
  them on a write would disclose the holder's other compositions to whatever
  tool made it.

  * feat(persona): profiles, resolution, and the reverse index

  put_profile validates every reference before taking a version, so a refused
  write consumes nothing, and refuses the whole composition on a dangling
  reference — a partially-resolved profile would disclose less than the holder
  composed and tell them nothing about it.

  The reverse index drops its old edges before adding new ones. Without that an
  attribute removed from a profile keeps a stale referrer, and its delete is
  refused for a reference that no longer exists.

  An override replaces value and label only; provenance is inherited. A pin
  naming a version the store no longer holds resolves stale with no value
  rather than silently serving the current one, which would defeat the entire
  point of pinning.

  Deleting a profile leaves the pool untouched. A profile references rather
  than owns, so removing a composition destroys no facts — the asymmetry with
  attribute deletion, where removal does change what compositions present.

  **Fixes a real serde defect the tests caught.** ProfileEntry is untagged, and
  untagged tries variants in declaration order while serde ignores unknown
  fields — so the permissive Ref variant was matching {ref, override} and
  {ref, pinVersion}, silently degrading an override into a live reference and a
  pin into an unpinned one. A disclosure changing behind the holder's back.
  deny_unknown_fields is not available on a variant, so the fix is declaration
  order with Ref last, documented at the enum and pinned by a test.

  * feat(persona): bindings — the push across the context boundary

  Setting a binding is the moment a composition crosses from agent scope into a
  context, and the crossing has a direction: the holder pushes a materialised
  projection down, and a context never pulls.

  MaterialisedClaim is a distinct type from ResolvedClaim rather than the same
  one with a field left empty. The difference IS the security property — a
  function handed a MaterialisedClaim cannot obtain a pool identifier, so no
  future edit leaks one across the boundary by forgetting to clear it. The
  compiler enforces what a reviewer would otherwise have to notice. Asserted on
  the serialised bytes, because what crosses the boundary is what was written.

  rematerialise() keeps 'edit once, everywhere' working without opening a read
  path: it is a write initiated ABOVE the boundary, never a pull from below.

  Binding to a missing profile is refused rather than written — a binding that
  appears configured and presents nothing is a failure the holder discovers
  from the other side. Clearing is a first-class state, not an absence: a
  persona with no profile is legitimate and common.

  A second persona on one profile is counted and returned, because that act
  makes them the same person by construction and no later narrowing undoes it.
  A count, not identifiers — the association between the holder's personas is
  exactly what an attacker wants.

  BindingSummary is what a context-scoped caller may learn: whether bound, the
  label, a claim count. It has nowhere to put a value, which is the point.

  * feat(persona): contacts — revisions, diffs, and reference-counted retention

  A contact is what a peer disclosed, appended as a revision and never
  overwritten. An address book that silently replaces a payment address is a
  phishing surface; one that reports what changed and when is a defence — which
  is what changed_claims and has_unreviewed_change exist for. A revision
  history nobody is shown is an archive, not a defence.

  Keyed on (context, subject, knownByPersona): the same peer met through two
  personas is two contacts. Collapsing them would correlate the holder's own
  personas inside their own address book, which is the one place nobody would
  think to look for that linkage.

  The diff counts a claim that VANISHED as changed. A diff reporting only
  mutations stays quiet when a peer stops disclosing their payment address,
  which is exactly when it should speak up.

  A reaped revision returns Gone, never NotFound. A caller comparing a current
  value against history must tell 'never existed' from 'no longer kept' —
  only the second means their comparison is unsound rather than mistaken, and
  collapsing them lets a producer conclude 'nothing changed' from an absence
  that means the opposite.

  Retention counts references rather than days. A revision cited by a
  disclosure record is evidence of what the holder was shown before they
  presented; a flat TTL would delete it precisely when it mattered. Deletion
  reports what it retained, because an incomplete erasure the holder believes
  is complete is worse than one they know about.

  The outgoing revision is archived BEFORE the new one lands, so a crash leaves
  a duplicate rather than a gap — and a gap in a history that exists to prove
  what changed is worse than a repeat.

  * feat(persona): the disclosure record, and the caller retention was built for

  Append-only, and written BEFORE the artifact is returned. A crash between
  signing and recording would release data the holder could never afterwards
  discover they had released; recording first can only produce a record of a
  disclosure that did not happen, which is a false positive they can
  investigate. One of those is recoverable.

  Records name claim TYPES and rungs, never values. Re-storing the values would
  double the exposure the record exists to describe, and put a second plaintext
  copy of the holder's data in a structure whose whole purpose is to be read
  later. The rung is recorded because the same claim type at two rungs is two
  very different disclosures.

  contexts_reached_by() pays the debt the scope split incurred. Putting the
  pool above the context boundary bought a correlation check that sees across
  contexts; the cost is that a holder can no longer tell from one context where
  a fact has gone. This answers it directly.

  record_disclosure cites the contact revisions a disclosure relied on — the
  caller reference-counted retention was built for, and until now had none.
  Citation happens after the record lands: a citation with no record retains a
  revision nobody needs, while a record with no citation would let the evidence
  behind it be reaped. Only one of those loses something.

  * feat(persona): task URIs and retry-safety classification

  Adding the 24 URIs to ALL_URIS made every_uri_is_classified fail until each
  was classified, which is the census working: a task cannot join the catalogue
  without someone deciding what a lost reply costs it.

  Writes are Keyed following the app-state precedent — without a precondition a
  replay writes twice and bumps the counter twice, so a watcher sees a change
  that never happened. Deletes are RetrySafe because they converge: a repeat
  finds a tombstone, returns existed: false, and takes no counter value.

  Two entries are worth reading twice. disclosure/preview looks like a read and
  is Keyed, because it mints the single-use token present consumes — a replayed
  preview hands out a second authorisation to disclose. And disclosure/present
  is Keyed because a replay is a second release of personal data to a third
  party and a second permanent record of it: the one task in this family where
  a lost reply must never be retried blind.

  * feat(persona): the authorization boundary, enforced and pinned by census

  The pool and profiles are agent-scoped; bindings, contacts and disclosure
  records are context-scoped. Nothing inside a context may read the pool. That
  is a rule about direction rather than a permission — an access-control failure
  over a readable pool discloses everything, while a pool no context can address
  has nothing to disclose.

  The gate is require_super_admin (Admin AND unrestricted scope), not a role
  check. A guard written as 'is this caller an administrator' PASSES for an
  administrator scoped to a single context, who would then read and write
  identity data belonging to every other one. vti-common's own act_scope docs
  warn about the same edge from the other side: an empty context list means
  unrestricted for Admin and nothing at all for every other role, so a call site
  testing is_empty() without the role gets one of the two backwards. Both halves
  are asserted.

  REACH classifies all 24 tasks and is exhaustive by test, so a task cannot join
  the family without someone deciding which side it is on — and an unknown URI
  is refused rather than defaulted, because defaulting to Context is exactly how
  a pool read becomes reachable from inside one.

  The test that matters is a_context_scoped_admin_is_refused_every_holder_task:
  it iterates every holder-only task and asserts an admin scoped to ctx-work is
  turned away. That is the conformance witness the design asked for, and the
  test that would have caught the trap.

- **rooms**: A VTA joins a room, keeps up, and opens what it holds ([#1250](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1250))

Implements rooms/keys/{key-package,welcome,commit,open} - the delivery
  flow specified in dtgwg-trust-tasks-tf#355 and the decryption oracle from
  #349, on the custody layer from #1248. This is the piece that makes a
  data room readable by an agent that never holds a key.

  Four tasks, four different gates, and only one is a capability. The
  delivery three are inbound - a room's owner reaching this VTA - and an
  ACL of ours has no opinion about who a room's owner is. commit in
  particular is authorized INSIDE the group: MLS authenticates the
  committer as a member of the group we already hold, and a list we kept
  would be this service deciding who may commit to a room it is not part
  of. Only open is our own principal's agent asking us to decrypt, which is
  what a capability is for - RoomOpen, registered upstream in #351.

  The invitation is what makes a Welcome acceptable. A Welcome carries a
  group's secrets, so anyone able to reach a VTA could otherwise push group
  state into it. Joining a room is already a two-party act and the VIC is
  already the consent artefact; this is where that stops being ceremonial.
  Five checks, none optional - it parses as an invitation, its proof
  verifies, the issuer is the room, the subject is us, and it is live and
  unspent - and dropping any one leaves a way in. VerifiedInvitation is
  constructible only by the verifier, so a caller cannot reach consumption
  with something nobody checked.

  The invitation is consumed only AFTER the join succeeds. Burning it on a
  Welcome that then failed to process would strand the member: invitation
  spent, not in the room.

  Joining twice is refused rather than merged. Two group states for one
  room is a condition nothing downstream can resolve - open has no way to
  choose, and choosing wrong returns 'did not open' for a record the member
  can plainly see.

  open reports which epoch the VTA holds when a record is sealed under a
  later one. A member who missed a commit is stuck at their last epoch, and
  the raw symptom is 'this record does not open', which reads like
  corruption; naming the epoch turns it into 'a commit has not been
  delivered', which an operator can act on.

  Two keyspaces, both Cascade on DID deletion: room_groups holds group
  secrets and belongs at the same protection level as the key store, and
  room_invitations outlives the groups it admitted - while the member
  exists, a consumed invitation MUST survive leaving a room, or the same
  invitation would work twice.

  Four censuses had something to say. The MCP guard, where open and welcome
  are Sensitive (plaintext out, key material in) while key-package and
  commit are ordinary mutations. Retry safety, which produced four
  different answers and is the better for it: open is ReadOnly, commit is
  RetrySafe because the spec made replay a no-op precisely so delivery
  could retry, and key-package and welcome are Keyed - one leaves a second
  private half behind, the other cannot tell a lost reply from a completed
  join. Then the conformance witnesses and the namespace list.

  trust-tasks-rs 0.17.8 landed mid-build carrying #351, #354 and #355, so
  all four request types are generated rather than hand-written.



## [0.2.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.2.3...vta-keyspaces-v0.2.4) — 2026-08-29


### Added

- **vta**: Cascade, refuse and revoke when a DID is deleted ([#1198](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1198))

`dids delete` removed the daemon-side DID, the local webvh record and log, and
  the DID's keys. Nothing else. ACL entries, issued credentials, sessions and
  per-DID state were left behind.

  That is the VTC's ACL-revoke orphan (#1194, #1196) one level up: a surface
  owning part of a multi-part identity and knowing nothing about the rest. There
  it produced a live member row with no authorization and credentials that still
  verified for anyone holding them, found in production. The VTA had the same
  shape and had not been asked the question yet.

  Deleting a DID is four relationships, not one, and treating them alike gets one
  wrong in a way nobody notices until it matters:

  - what the DID **owns** goes with it;
  - what **names it as a subject of authorization** must go with it, or it
    becomes authority for an identity that can no longer be resolved or rotated;
  - what **depends on it to function** must stop the deletion, because cascading
    would silently break it;
  - what the VTA **issued** cannot be deleted at all, because third parties hold
    copies — so the only honest action is revocation.

  The fourth is the one most likely to be got wrong, because it looks most like a
  cascade. Deleting our record of an issued credential does not invalidate the
  copies; it destroys the only means of revoking them.

  This implements the three decisions taken on that model. A deletion revokes the
  credentials it cannot destroy. A dependency refuses the deletion and names the
  command that unpicks it, rather than cascading through something still in use.
  There is no `--force` — the same call as `would_violate_last_service`, for the
  same reason.

  Revocation runs first, before any deletion, remote or local. If a later step
  fails the credentials are already dead and the DID still exists, which is
  recoverable by re-running; the other order leaves live credentials for a DID
  nobody can revoke through any more. When a partial failure is possible, the
  state that survives should be the over-restrictive one. The preflight is
  read-only, so a refusal leaves the VTA exactly as it found it.



## [0.2.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.2.2...vta-keyspaces-v0.2.3) — 2026-08-29


## [0.2.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.2.1...vta-keyspaces-v0.2.2) — 2026-08-28


## [0.2.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.2.0...vta-keyspaces-v0.2.1) — 2026-08-26


### Added

- **app-state**: A third store for versioned, namespaced application state ([#1051](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1051))

Applications built on a VTA have had nowhere to keep versioned metadata.
  Adds `vta/app-state/{get,put,list,delete,get-many,put-many}/1.0` — a store
  beside the secrets vault and the credential vault, for JSON an application
  owns and the VTA does not interpret.

  Records are addressed `(contextId, namespace, key)`. The namespace scopes one
  application so several tools can share a context without colliding, and is the
  seam a per-namespace grant would later use — which is why it is part of the
  address rather than a prefix convention on the key. In 1.0 a namespace is
  collision avoidance and NOT a trust boundary: an application with write access
  to a context reaches every namespace in it, and the `put` and `delete` specs
  say so normatively. Isolation means separate contexts.

  Deliberately not built on `vta/memory/*`. `MemoryItem` is `{key, value}` with
  nothing to hang a precondition on, and its `list` returns the whole context —
  but the argument that settles it is that "forget everything" has to stay a safe
  thing to ask an agent, which it cannot be if account state lives there.

  Three properties are why this is a store rather than a field on an existing one.

  **One counter per `(contextId, namespace)`, not per record.** A record's
  `version` is the counter value its most recent write took, so one number is
  simultaneously the optimistic-concurrency token `expectedVersion` compares
  against and the watermark `sinceVersion` compares against. A per-record counter
  serves the first but cannot serve the second — two records' counters are not
  comparable, so no single number means "everything after this point" — and would
  have forced a second sequence kept consistent by hand. The cost is that a
  record's version jumps by whatever its neighbours consumed, which the wire
  contract states: versions are opaque and monotonic, never an edit count.

  **A failed precondition returns the current version AND value.** A bare
  rejection obliges a re-read, and the re-read races the next write; the pattern
  has no fixed point under contention. Returning the winner's view removes the
  race rather than narrowing it, and the spec makes it normative.

  **Delete leaves a versioned tombstone, and the tombstones are reaped.** Without
  one, a consumer pulling from a watermark learns of every create and update and
  never of a deletion, so deleted records resurrect on its next rebuild.
  Retention is `app_state.tombstone_retention_days` (default 30, matching the
  vault's `grace_days`) — a destructive window is an operator's choice, not a
  constant — and `list` advertises the configured value, since a consumer
  schedules against that number. The sweeper runs from the storage thread beside
  the ACL/consent/vault sweepers.

  The sweeper reaps a *prefix*, not a set: each namespace walks its tombstones in
  version order and stops at the first still inside the window. Reaping a later
  tombstone while leaving an earlier one would make the reap watermark
  unstateable — no single number would describe what survives, which is precisely
  what `watermarkTooOld` has to be able to say. `0` days disables reaping, and
  that is enforced at the call site rather than as a zero cutoff, which would mean
  the opposite.

  Version reservation is fsynced and re-seals the TEE integrity manifest, for the
  reason `vti_common::store::counter` gives for BIP-32 counters: a counter
  surviving only in the journal buffer can be re-derived after a crash and reissue
  a used value. Here a reused version means two records collide on one `appv:`
  index key, so one disappears from the change feed and every incremental consumer
  misses that change permanently, silently. A batch reserves a block and pays one
  fsync rather than N; writes that then fail leave gaps, which are safe and
  tested.

  Retry safety: reads are `ReadOnly`, `delete` is `RetrySafe` (a second delete
  finds a tombstone and deliberately takes no new version, so a watcher sees
  nothing), and `put`/`put-many` are `Keyed` — a `put` without `expectedVersion`
  does not converge, and the class is per URI, not per payload.

  Blobs are deliberately out of scope in 1.0; adding a `blobRef` is additive.

  Concurrency is a process-local lock per namespace, not a store-layer
  compare-and-swap. fjall takes an exclusive database lock so two processes cannot
  share a store, and the vsock protocol has no atomic opcode — its
  `insert_if_absent`/`swap` are already non-atomic fallbacks. A CAS today would be
  atomic exactly where the lock suffices and a warn-and-fallback exactly where it
  would need to be real. Recorded in the design note with what would change that.

  Schemas published upstream as trustoverip/dtgwg-trust-tasks-tf#252 and #253;
  this depends on the released trust-tasks-rs 0.11.2, pinned to a minimum patch so
  an older resolve fails as a stale dependency rather than as unspecced URIs.
  Conformance witnesses cover all six URIs, so nothing enters
  `UNSPECCED_DISPATCHED_URIS`.



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.1.5...vta-keyspaces-v0.2.0) — 2026-08-20


### Added

- **vta**: Dedup keyed Trust Tasks on an idempotency key ([#1011](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1011))

A client that retries a timed-out request is doing the right thing. The
  dangerous case is the one where the VTA processed it and only the reply
  was lost, because the retry then produces a second durable effect —
  `webvh/dids/create` being the sharp example, where auto-assigned paths
  mean the retry mints a *different* DID and the first stays published
  with nobody holding a reference to it.

  The existing `trust_tasks::replay` layer cannot catch that. It keys on
  `(actor, envelope-id)` and every SDK path mints a fresh `urn:uuid:` per
  attempt, so a genuine retry sails past it. Its own module docs name this
  work as the deliberate follow-up.

  ## Built on the store that was already here



## [0.1.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.1.4...vta-keyspaces-v0.1.5) — 2026-08-18


## [0.1.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.1.3...vta-keyspaces-v0.1.4) — 2026-08-17


### Added

- **vta-keys**: Add non-extractable internal signing keys ([#995](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/995))

An ordinary VTA key is BIP-32 derived, so anyone holding the 24-word mnemonic
  can reconstruct it offline. That is what makes the VTA recoverable, and equally
  what makes "the operator cannot obtain this key" false — the second limb of what
  eIDAS calls sole control.

  An internal key is generated from the system CSPRNG, has no derivation path, and
  is never returned by any surface. The VTA acts only as a signing oracle for it.

  Deliberately not a flag on the imported-key path. That path wraps its secrets
  under a KEK derived from the master seed (derive_kek(seed, salt)), so a
  non-extractable flag on it would be decorative: the boundary it claims to
  enforce has already been walked around. Internal keys get their own keyspace,
  INTERNAL_KEYS, with no seed involvement at any point, and that keyspace is in
  EXCLUDED_FROM_BACKUP by design — a backup carrying it would be an export of keys
  the VTA promises never to export, and restoring it elsewhere would clone a
  signer.

  Refused for did:webvh log entries, enforced in code rather than left to
  guidance. WebVH is append-only and each entry is authorised by the update key
  the previous entry named; an unrecoverable update key means that if storage is
  lost the DID can never be updated again by anyone, permanently, and every
  integration pinned to it is stranded. Credentials can be re-issued, an
  append-only identity log cannot. Internal keys remain fine as a signing
  verificationMethod inside a published document, where loss costs the ability to
  produce new signatures rather than control of the identity.

  The export refusal is not a permission check — admin is not a bypass, because
  the value of the origin is that no caller holds this power. There are two
  refusals (an early return and an in-match arm); removing either leaves the other,
  and removing both does not compile, since the match over KeyOrigin becomes
  non-exhaustive. An export path cannot silently reopen.

  Operator surfaces carry the cost prominently: `pnm keys create --internal`
  prints what is lost and requires the operator to type a confirmation phrase
  rather than mash y, the response repeats the warning, and docs/02-vta/
  internal-keys.md covers when to use one, what actually protects it (enclave
  measurement + KMS, not a mnemonic), and the two things that genuinely destroy
  it.



## [0.1.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.1.2...vta-keyspaces-v0.1.3) — 2026-08-16


## [0.1.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-keyspaces-v0.1.1...vta-keyspaces-v0.1.2) — 2026-08-13


### Added

- **release**: Publish vta-service and its closure again ([#962](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/962))

* feat(release): publish vta-service and its closure again

  #938 unpublished `vta-service` and the twelve subsystem crates behind it,
  on the finding that nothing external depended on them. The audit read
  normal dependencies. `openvtc-core` depends on `vta-service` as a
  **dev-dependency**, for `test_support::MockVta` — an in-process VTA its
  end-to-end tests run against. That harness boots the real service, so no
  client crate can stand in for it.

  Unpublishing did not merely freeze the crate. It broke it.

  `vti-common` re-exports `vta_sdk::acl::{ActScope, ApproveScope,
  ContextDirection}` as its own public API, so **a re-export makes the
  re-exported crate's version part of your public API**: any graph
  combining `vti-common` with another `vta-sdk` consumer must resolve one
  `vta-sdk`. The frozen `vta-service` 0.14.37 asks for `vta-sdk ^0.21`
  while `vti-common` has moved to `^0.23`. A downstream `cargo update`
  resolves both and `vta-service` fails to compile with

    expected `vti_common::acl::ApproveScope`,
       found `vta_sdk::acl::ApproveScope`

  at ten call sites — which is how this surfaced, in openvtc #213. Nothing
  downstream can fix that; only a release that moves the requirements
  together can.

  So the thirteen manifests go back to the workspace default. The cost is
  the closure — twelve subsystem crates return to crates.io, which is
  exactly what #938 set out to stop. Taken deliberately over the
  alternatives: yanking the published copies breaks OpenVTC's tests with no
  replacement, and leaving them up ships a crate on the registry that
  cannot be built.

  **On release ordering.** `cargo publish --dry-run -p vta-service` fails
  today, and will until the closure is on the registry: packaging strips
  path deps, so `vta-keys = "0.2"` resolves the *published* 0.2.1, which
  still asks for `vta-sdk ^0.21` — two nodes, same error. That resolves
  itself in the release, which publishes in dependency order: every
  subsystem crate in this workspace already requires `vta-sdk = "0.23"`, so
  once they upload, `vta-service` verifies against them. Crates whose
  dependencies are all published already dry-run clean (verified on
  `vta-keyspaces` and `vta-config`).

  Docs updated to match: CLAUDE.md, RELEASING.md and the release-plz.toml
  header all said 7-of-21. They now say 20-of-26, name the six that stay
  internal, and record the rule the audit missed — check dev-dependencies,
  in sibling repos, before unpublishing anything.



### Build & CI

- **release**: Adopt release-plz, publish 7 crates instead of 21 ([#938](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/938))

Merging and releasing were the same act. publish.yml fired on every push to
  main and shipped whatever versions were newly present, and a CI guard required
  the version bump to live in the feature PR — so every PR was a release
  decision, taken by whoever opened it, days before it merged. Two open PRs
  touching one crate wrote the same number into the same line of the same
  Cargo.toml, and the second to merge had to rebase, renumber, and fix a
  changelog entry that had gone stale. #932/#936/#937 hit it three times in one
  afternoon.


