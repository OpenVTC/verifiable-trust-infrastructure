# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.78.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.78.0...vta-backup-v0.78.1) — 2027-01-02


## [0.78.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.77.0...vta-backup-v0.78.0) — 2027-01-02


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



## [0.77.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.76.0...vta-backup-v0.77.0) — 2026-12-31


### Fixed

- **vta**: A restore that failed is not applied by the next boot

A restore is staged, sealed under the restored seed, before that seed is put
  in place. The stage goes with an import that failed. It stays where the seed
  store may have taken the seed: the store is read back after an error, and if it
  holds the restored seed the import has succeeded. If not, the error says that
  the restore is applied should the seed be in place after all. A boot under any
  other seed discards the stage, as before.

  - An import is refused while a committed restore waits for its boot, while a
    stage is there that the import's own seed does not open, and into a VTA whose
    seed store cannot be read. The same backup can be imported again without a
    restart.
  - A new stage replaces an earlier one in a single write, so a write that fails
    leaves one of the two whole.
  - A restored seed that is in place already is not written again.

  `RestoreCommitter::before_commit` is new and has a default that keeps the stage.
- **vta**: A committed import is reported as committed

Where the bundle's own record cannot be updated after the restore was
  committed, the answer says that the restore is committed, with a warning, and
  the VTA restarts.


## [0.76.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.75.0...vta-backup-v0.76.0) — 2026-12-30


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



## [0.75.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.74.0...vta-backup-v0.75.0) — 2026-12-29


### Added

- **vta-service**: Keep a record of who holds and who owns each DID's keys ([#3575](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3575))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.



### Fixed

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



## [0.74.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.73.0...vta-backup-v0.74.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.73.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.72.0...vta-backup-v0.73.0) — 2026-12-27


### Added

- **vta-service**: Services — service-owner, reach, sub-service delegations, context-messaging-release (VTI-CTX-039 – 042, 044, 045) ([#3509](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3509))

* feat(vta-service): context-messaging-release releases a context DID's messaging keys alone (VTI-CTX-044)

  Adds the additive capability `context-messaging-release` (spec #227,
  VTI-CTX-044): through `vta/contexts/secrets` 2.0, the private keys the
  key-role record gives the `messaging` role and whose only relationship is
  `keyAgreement` — never a key that signs, never the update authority.

  - Bound exactly as `context-secrets-release` (VTI-CTX-031 via VTI-CTX-044):
    `RELEASE_CAPABILITIES` drives the one-context scope check, the change
    authority, the hand-off exclusion, the holder-of-record lifecycle and the
    backup restore check for both.
  - Every other key is left out before any refusal reads it, so a DID with no
    messaging key (a level-1 identity) is answered with an empty `secrets`
    array, never `failedPrecondition` (VTI-CTX-044 item 2).
  - Precedence `key-export`, then `context-secrets-release`, then this
    (VTI-CTX-044 item 4); audit rows name the authority relied on.
  - Reuses the release path, the decryption hold and the holder rows.

  Service-owner reach (VTI-CTX-040) follows once writer departure
  (VTI-ACL-074 - 079) lands.



## [0.72.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.71.0...vta-backup-v0.72.0) — 2026-12-26


### Added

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



## [0.71.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.70.0...vta-backup-v0.71.0) — 2026-12-23


## [0.70.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.69.0...vta-backup-v0.70.0) — 2026-12-20


## [0.69.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.67.0...vta-backup-v0.69.0) — 2026-12-18


## [0.67.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.66.0...vta-backup-v0.67.0) — 2026-12-17


## [0.66.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.64.0...vta-backup-v0.66.0) — 2026-12-16


## [0.64.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.63.0...vta-backup-v0.64.0) — 2026-12-15


## [0.63.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.62.0...vta-backup-v0.63.0) — 2026-12-14


### Changed

- Affinidi-did-webs 0.17; drop chrono from vta-sdk and vti-common ([#3282](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3282))

* refactor!: affinidi-did-webs 0.17; drop chrono from vta-sdk and vti-common

  Moves the did:webs stack to affinidi-did-webs 0.17 (affinidi-keri 0.11,
  did-scid 0.8, affinidi-did-resolver-cache-sdk 0.11.1) and affinidi-vc 0.4,
  and removes chrono from vta-sdk and vti-common, so a consumer of those two
  (webvh-service, trust-registry) no longer needs the RUSTSEC-2026-0543 ignore
  on VTI's account. Time is std `SystemTime` / `Duration` and the first-party
  `affinidi-time` crate.

  affinidi-tdk stays at 0.55: 0.56 changes only the optional did-webs / did-scid
  dependencies VTI does not enable, and test-mediator 0.62 (a dev-dependency)
  needs ^0.55, so 0.56 would put two affinidi-tdk copies in the graph. VTI takes
  did-webs 0.17 directly; every crate above resolves to one copy, with no new
  cargo-deny skip. deploy/nitro/enclave-proxy moves with it.

  Wire formats are unchanged:
  - Trust Task `issuedAt` / `expiresAt` and every `_secs` stamp keep whole
    seconds with `Z`; serde timestamps keep chrono's form (`Z`, 0/3/6/9
    fractional digits).
  - Audit chain digests, checkpoint signatures, audit storage keys and the
    audit-log `recordedAt` keep chrono's `to_rfc3339` form (`+00:00`), so
    existing chains and checkpoints verify unchanged.
  - Response bodies built with `json!` (chunked backup and HCP transfer,
    room blob targets, website uploads, the MCP bridge's `retryAfter`) write
    RFC 3339, never `SystemTime`'s own serde form.
  - Expiry, freshness and window checks compare instants and refuse on
    overflow (fail closed): card and statement windows, auth retry windows,
    provisioning credential and request validity, the acceptance window,
    presigned-URL reuse, idempotency grace.

  Behaviour changes:
  - Timestamps are parsed as strict RFC 3339: chrono's lenient forms (a space
    for `T`) are refused. An HTTP-date `Retry-After` is read by a std parser
    (IMF-fixdate and `+hhmm` offsets; RFC 850 and asctime forms are refused).
  - A timestamp past year 9999 cannot be written: where a request states one,
    it is refused (`BadIssuedAt`, `Validation`) instead of formatted as
    `+10000-…`.
  - `VtaError::Unavailable` / `RateLimited` and `TaskConsentError::Expired`
    display their instant as RFC 3339 instead of chrono's `… UTC` form.
  - provision/integration refuses a `vcValiditySeconds` that is not positive
    rather than issuing an already-expired credential, and the VTA's
    `--vc-validity-hours` refuses one that is not positive and finite.

  Breaking API changes (vta-sdk, vti-common and the crates on them):
  - Every `chrono::DateTime<Utc>` in a public type, field or signature is
    `std::time::SystemTime`; every `chrono::Duration` is `std::time::Duration`.
    This includes the SDK's wire and client types, `VtaError::Unavailable` /
    `RateLimited` (`retry_after`), `TaskConsentError::Expired`,
    `vetting::card::{MAX_CARD_VALIDITY, CLOCK_SKEW}`,
    `vetting::max_statement_age` / `parse_iso8601_duration`,
    `provision_integration::{DEFAULT_VALIDITY, VtaAuthorizationParams::with_validity}`,
    `ProvisionRequestBuilder::validity`, `BootstrapRequest::sign`,
    `verify_template_bootstrap`, vti-common's `trust_task::ACCEPTANCE_WINDOW`,
    `AcceptanceWindow { max_age, clock_skew, expiry_horizon }`,
    `acceptance::retain_until`, `IdempotencyStore::claim_retained`'s grace,
    `blob_store` presigned requests, the telemetry filter and the backup
    bundle records.
  - `vta_sdk::tt_time`: `to_chrono`, `to_naive_date` and `to_rfc3339_date` are
    gone; `to_timestamp` / `stamp` take `impl Into<SystemTime>`; new
    `rfc3339_secs`, `stamp_secs`, `now_rfc3339_secs`, `rfc3339_offset`,
    `now_rfc3339_offset`, `truncate_to_seconds` and `parse_http_date`.
  - `vti_common::backup_transfer::sweeper::RETENTION_DURATION_HOURS` is `u64`.
  - vta-sdk's `vetting` feature still pulls chrono through dtg-credentials 0.18,
    whose API is chrono's; it is used only at that boundary. vti-common's
    `policy` (regorus) and `blob-s3` / `blob-gcs` (object_store) features pull it
    through those crates.
  - vta-audit, vti-trust-task-server, vti-oob-server, vta-test-support and
    vta-webvh drop chrono too. The other crates keep it internally and convert
    at the SDK boundary.



## [0.62.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.61.0...vta-backup-v0.62.0) — 2026-12-13


## [0.61.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.60.0...vta-backup-v0.61.0) — 2026-12-12


### Added

- **vta-config**: Upgrades tolerate retired config settings ([#3216](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3216))

An upgraded VTA no longer refuses to start over a config.toml line this
  version only ignores. `vta_config::retired::RETIRED_SETTINGS` is the one
  registry of retired settings. Each entry is either Ignore (no effect, or
  dropping it is as safe or safer: warn and continue) or Refuse (dropping it
  would weaken a control or change data silently: the load fails, naming the
  fix). `AppConfig::load` applies it before deserializing. Retiring a setting
  never turns a control off: `[hardened] enabled = false` loads as `true`.



### Security

- **vta-sdk**: Key records carry the purpose the VTA minted them for (VTI-KEY-021) ([#3205](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3205))

A KeyRecord said how a key was made and where it lives, never what it is
  for, so the VTA could not tell a DID's verification-method key from a
  free-standing admin credential ([#3198](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3198)). VTI-KEY-021: "A key authorized for
  one purpose MUST NOT be used for another."

  KeyRecord gains `purpose: Option<KeyPurpose>` (didVerificationMethod,
  didUpdate, adminCredential, didKeyIdentity, freeStanding), set by the VTA on
  the path that creates the key and never taken from a caller:
  `save_key_record` and `derive_and_store_did_key` / `KeyEngine::did_key` take
  the purpose; keys/create and keys/import write freeStanding; DID mints and
  updates write didVerificationMethod, pre-rotation and next keys didUpdate;
  provision-integration's admin mint writes adminCredential and its
  integration did:key didKeyIdentity; a committed did:webs next key becomes a
  verification method.

  Storage only: the keys/_shared KeyRecord has no such member
  (additionalProperties: false), so wire_record strips it beside
  owner_handle. It survives keys/rename, which a DID URL id does not.

  Records written before this are backfilled at boot from the id the VTA
  stored them under (a DID URL other than a did:key's own is that DID's key:
  keys/create, import and rename refuse such ids); `effective_purpose` reads
  the same inference until then. A did:key:<mb>#<mb> record stays unmarked.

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



## [0.60.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.59.0...vta-backup-v0.60.0) — 2026-12-08


### Added

- Retire a cryptosuite by configuration (VTI-KEY-013) ([#3099](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3099))


## [0.59.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.58.0...vta-backup-v0.59.0) — 2026-12-06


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



## [0.58.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.57.0...vta-backup-v0.58.0) — 2026-12-06


### Added

- **vta**: Move a hardened VTA's store to hidden keys at boot ([#3076](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3076))

* feat(vti-common): switch a store to hidden keys and migrate rows into the hidden form

- **vta-keyspaces**: Declare every VTA keyspace's key layout and attach it at store open ([#3068](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3068))

* feat(vti-common): attach declared key layouts by keyspace name



### Changed

- **vta**: Backup, restore and AppState stop carrying the storage key ([#3087](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3087))

Second step of "only the store holds the storage key" (post-quantum-vta
  design note §5.8.2).

  - `vta_backup::BackupTarget` loses `storage_key`: a target's store is
    sealed under the deployment's key, so its handles come out encrypted and
    the key never passes through the crate. A restore applied at boot seals
    the store first (`restore::apply_pending_restore`); the embedded VTA
    seals right after its boot preparation, so an export cannot race the
    server thread.
  - `AppState.storage_encryption_key` and `VtaState.storage_encryption_key`
    are removed; `BackupAccess` reads the environment off the store.
  - Keys derived from the storage key come from the store for one named
    purpose (`Store::derived_key(KeyPurpose::…)`): the persona correlation
    key and the TEE integrity-manifest MAC key, each derived exactly as
    before, so existing indexes and manifests verify unchanged.
  - `Store::unsealed_keyspace` is the one way to reach rows whatever key wrote
    them, for store maintenance only: a restore's wipe, and its reconcile of
    `internal_keys` rows a previous key sealed.



## [0.57.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.56.0...vta-backup-v0.57.0) — 2026-12-05


## [0.56.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.55.0...vta-backup-v0.56.0) — 2026-12-04


## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.54.0...vta-backup-v0.55.0) — 2026-12-03


## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.53.0...vta-backup-v0.54.0) — 2026-12-02


## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.52.0...vta-backup-v0.53.0) — 2026-12-02


## [0.52.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.51.0...vta-backup-v0.52.0) — 2026-12-01


## [0.51.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.50.0...vta-backup-v0.51.0) — 2026-12-01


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

- **vta**: Move a VTA — in-process export from an embedded VTA, and a move import ([#2901](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2901))

* feat(vta): move a VTA — in-process export from an embedded VTA, and a move import

  - EmbeddedVta::export_backup: the host application exports the running
    embedded VTA in-process (no transport, so the hop-by-hop refusal does not
    apply; the host is its operator, as the vta binary's offline commands).
  - A move import: finalize-import ext["org.openvtc"].move (implies
    replaceIdentity). The source is retired and this VTA holds the same keys,
    so hosted-DID registrations stay attached instead of being detached as a
    disaster-recovery copy's are. StageMeta and RestoreProvenance record
    moved. vta-sdk IdentityChange {Keep, Replace, Move} with
    backup_import_with_identity / backup_finalize_import_with_identity (the
    bool methods delegate). pnm backup import --move.

- **hcp**: Hold hcp/grants/request for the person's consent (A3) ([#2867](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2867))

HCP V0 task A3 (docs/05-design-notes/hcp-tasks.md; hcp.md §4.1, §5;
  decisions 3, 4, 10, 18, 19, 22; the suite's hcp/grants/request 0.1,
  "Holding while the person decides" and "After approval").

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



### Fixed

- **vta**: Vta/restore/status answers for a restore the offline operator staged ([#2932](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2932))

stagedBy is REQUIRED and must be a DID, but a restore committed by the
  offline operator (AuthClaims::unsafe_local_cli_super_admin) recorded its
  cli:<channel> sentinel, so restore/status failed its own schema
  (internalError) instead of answering. Staging now records the VTA's DID for
  that operator — it holds the keystore and acts as the VTA — falling back to
  the backup's DID on a VTA that had none; and restore/status reports the
  VTA's DID for a record written before this, rather than fail.



## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.49.0...vta-backup-v0.50.0) — 2026-11-28


### Added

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



## [0.49.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.48.0...vta-backup-v0.49.0) — 2026-11-28


## [0.48.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.46.0...vta-backup-v0.48.0) — 2026-11-24


## [0.46.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.45.0...vta-backup-v0.46.0) — 2026-11-24


## [0.45.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.44.0...vta-backup-v0.45.0) — 2026-11-24


## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.43.0...vta-backup-v0.44.0) — 2026-11-18


## [0.43.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.42.0...vta-backup-v0.43.0) — 2026-11-15


## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.41.0...vta-backup-v0.42.0) — 2026-11-14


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



### Documentation

- Operator guides, CLI remediation strings and the crate map match the tree, checked in CI ([#2706](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2706))

* fix(cli): operator-facing remediation strings name commands that parse

  Every error, hint and --help string that tells an operator what to run now
  names a command the current pnm / vta / cnm accepts ([#2631](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2631)): the retired
  `pnm webvh …` / `vta webvh …` surface becomes `did-mgmt servers|dids …`,
  `pnm auth login` (pnm has none) becomes `pnm setup`, `pnm acl delete`
  takes the DID positionally, `list-domains` sits under `dids`, the backup
  descriptor hints no longer name `pnm backup save|restore`, and stale doc
  comments (`pnm passkey-enroll-token`, `vta export-mnemonic`, `cnm community
  info`) are corrected. A pnm and a vta test parse each remediation command
  through Cli::try_parse_from.

  The --template help is derived from vta_sdk::did_templates::BUILTIN_NAMES
  and no longer lists the retired did-hosting-* template names ([#2635](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2635)). The
  `rooms keys key-package` help gives the 14-day KeyPackage lifetime the code
  holds ([#2632](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2632)), and `rooms prune` no longer says a prune reaches the host
  only: members' VTAs discard rungs at or below the epoch floor ([#2633](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2633)).



## [0.41.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.40.0...vta-backup-v0.41.0) — 2026-11-12


### Added

- **vta**: A TEE VTA can take a key-role did:webs as its own DID at first boot ([#2696](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2696))

A TEE operator asks for a key-role did:webs as the enclave's identity with
  `[tee.kms.vta_did_webs]` (server_did, domain, optional path / server_id), in an
  image built with vta-enclave's new `webs` feature and `[dids] webs_enabled`.
  Additive: absent, first boot is unchanged; exclusive with `vta_did_template`.

  First boot mints it inside the enclave from the KMS-bootstrapped seed through
  `operations::did_webs::create_own_identity` — the one create `vta setup`'s
  `create_webs` now calls too, on first-boot authority (no claims; refused once
  the VTA has an identity; no transport reaches it) — records it unpublished and
  persists the DID as `tee:vta_did`, so later boots restore it store-first. A
  boot that died before that adopts what it minted. Startup publishes it exactly
  as for a plain VTA (`publish_own_webs_identity`, self-certifying
  `did/register/0.1`). A refused mint is fatal on Nitro: never another
  identifier (VTI-KEY-001, VTI-KEY-009).

  The enclave proxy allowlists the identity's host and domain from the same
  table; `extract_host_from_did` reads did:webs and honours a `%3A` port for
  every method (it dropped the port before).

  A restore that replaces another identity now detaches did:webs slots as well
  as did:webvh ones: the record keeps its slot and loses its server, so nothing
  is published to the source's host.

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



### Fixed

- **vta-service**: Check a backup upload's token before reading its body, and read only its declared size ([#2692](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2692))

`POST /backup/blob/{bundle_id}` read the whole request body, up to the
  100 MB branch limit, before it looked the bundle up or checked the
  `X-Backup-Token`. Every request held its body in memory first, whatever
  its token.

  The upload now runs in this order:

  - `vta_backup::ops::blob::admit_import_upload` looks the bundle up and
    checks the token, the kind, the state and the expiry. No body is read.
  - A `Content-Length` that differs from the bundle's `expectedSizeBytes` is
    refused (400) without reading the body. So is a bundle whose declared
    size is over the 100 MB ceiling.
  - The body is then read chunk by chunk and refused (400) as soon as it
    passes the declared size. A client that sends nothing for 30 s is
    dropped (408).
  - At most two uploads are read at once, one per bundle: a second upload
    for the same bundle is 409, a third concurrent one is 503. The slot set
    is a plain mutex that is never held across an await.
  - `vta_backup::ops::blob::stage_import_blob` checks the size and SHA-256,
    then reads the record again and re-checks the state, expiry and token.
    So a bundle accepted, aborted or expired while the body was being read
    is not written over.

  `write_import_blob` remains as admit-then-stage for callers that already
  hold the bytes.



## [0.40.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.39.0...vta-backup-v0.40.0) — 2026-11-10


## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.38.0...vta-backup-v0.39.0) — 2026-11-09


## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.37.0...vta-backup-v0.38.0) — 2026-11-05


## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.36.0...vta-backup-v0.37.0) — 2026-11-05


## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.35.0...vta-backup-v0.36.0) — 2026-11-05


## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.34.0...vta-backup-v0.35.0) — 2026-11-04


## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.33.0...vta-backup-v0.34.0) — 2026-11-04


## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.32.0...vta-backup-v0.33.0) — 2026-11-04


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



## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.31.0...vta-backup-v0.32.0) — 2026-11-03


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



## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.30.0...vta-backup-v0.31.0) — 2026-11-03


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



## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.29.0...vta-backup-v0.30.0) — 2026-11-02


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.28.0...vta-backup-v0.29.0) — 2026-10-30


## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.27.0...vta-backup-v0.28.0) — 2026-10-30


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.26.0...vta-backup-v0.27.0) — 2026-10-28


### Added

- **vta**: Serve only the current vta/* and messaging/ping versions ([#2316](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2316))

The VTA and its clients move off superseded `vta/*` versions, and the VTA
  stops serving the old ones:

  - vta/did-templates/{list,create,get,update} 2.0/3.0 -> 3.1: the record's
    `createdAt`/`updatedAt` are RFC 3339 instants (`vta/_shared/0.7`). A record
    stored with integer seconds still reads.
  - vta/app-state/{put,put-many} 1.0 -> 1.1 (`created` -> `wasCreated`),
    vta/app-state/list 1.0 -> 1.1 (`limit`/`nextCursor`).
  - vta/attestation/mnemonic-export 1.0 -> 1.1, mnemonic-status 0.1 -> 0.2
    (`windowRemainingSecs` -> `windowRemainingSeconds`).
  - vta/credentials/list 0.1 -> 0.2 (`limit`/`nextCursor`).
  - vta/passkey-vms/enroll-submit 0.1 -> 0.2 (`clientDataJSON`; the REST twin
    still reads `clientDataJson`).
  - vta/services/{list,get,enable,disable,drain/list} 1.0 -> 1.1,
    {update,rollback} 1.0/1.1 -> 1.2, report 0.1 -> 0.2 (`drainTtlSeconds`,
    `handshakeTimeoutSeconds`, `drainEndsAt`, `firstSeenAt`/`lastSeenAt`).
  - vta/backup/{initiate-export,initiate-import,finalize-import} 1.0 -> 1.1,
    vta/contexts/update-did 1.0 -> 1.1, vta/webvh/dids/create 1.0/1.1 -> 1.2,
    vta/webvh/agent-name/list 1.0 -> 1.1, vta/witness/list 0.1 -> 0.2.
  - messaging/ping 0.1 -> 0.2 (`serverTime` -> `respondedAt`).



## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.25.0...vta-backup-v0.26.0) — 2026-10-27


## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.24.0...vta-backup-v0.25.0) — 2026-10-26


### Added

- **vta**: Did:scid:vh:1 identities, create/1.2, and VTA/VTC presentation config ([#2257](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2257))

* feat(vta-sdk): did:scid:vh:1 identity rules and did:scid secret kids (VTI-KEY-160 to VTI-KEY-164)



## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.23.0...vta-backup-v0.24.0) — 2026-10-18


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.22.0...vta-backup-v0.23.0) — 2026-10-18


## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.21.0...vta-backup-v0.22.0) — 2026-10-16


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.20.0...vta-backup-v0.21.0) — 2026-10-15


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



## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.19.0...vta-backup-v0.20.0) — 2026-10-13


## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.18.0...vta-backup-v0.19.0) — 2026-10-12


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.17.0...vta-backup-v0.18.0) — 2026-10-11


## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.16.0...vta-backup-v0.17.0) — 2026-10-11


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.15.0...vta-backup-v0.16.0) — 2026-10-06


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.14.0...vta-backup-v0.15.0) — 2026-10-06


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.13.0...vta-backup-v0.14.0) — 2026-10-05


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.12.0...vta-backup-v0.13.0) — 2026-10-04


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.11.0...vta-backup-v0.12.0) — 2026-10-02


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.10.0...vta-backup-v0.11.0) — 2026-10-02


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.9.0...vta-backup-v0.10.0) — 2026-10-01


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.8.0...vta-backup-v0.9.0) — 2026-10-01


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.7.1...vta-backup-v0.8.0) — 2026-09-30


### Fixed

- **vta-service, vta-backup**: Build when vta-config's tee feature is unified in ([#1853](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1853))

AppConfig.tee exists whenever vta-config/tee is on, which vta-tee turns
  on. vta-service and vta-backup gated their AppConfig literals on their
  own tee feature, so any build that unified vta-tee with a non-tee
  vta-service or vta-backup failed with a missing field. Always enable
  vta-config/tee in both (it only adds the field and its types) and set
  the field unconditionally; TEE behaviour stays behind each crate's own
  tee feature.



## [0.7.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.7.0...vta-backup-v0.7.1) — 2026-09-30


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.6.1...vta-backup-v0.7.0) — 2026-09-27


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

- **sdk**: Remove the last legacy backup and webvh surfaces; realign-keys is a Trust Task ([#1783](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1783))

* feat!: remove the last legacy backup and webvh surfaces; realign-keys is a Trust Task

  Every remote API is a spine-dispatched Trust Task over TSP, DIDComm and
  HTTPS. What was left off the spine on these two surfaces was deprecated,
  and most of it could no longer succeed anywhere. Test deployments carry no
  compat, so it is deleted rather than refused.

  Backup
  - SDK `backup_export`, `backup_import`, `backup_import_with` (deprecated
    since 0.21.3 / 0.49.0), the `backup-management/1.0` message constants, and
    `ExportRequest` / `ImportRequest`.
  - `pnm backup {export,import} --use-rest-legacy`. It could not work on any
    transport: the VTA answered 403 over REST (VTI-VTA-003), and the SDK's
    `rpc` refuses DIDComm and TSP. Its doc said "works only over DIDComm".
  - The VTA's `POST /backup/{export,import}` and the VTC's
    `POST /v1/backup/{export,import}`, which only ever answered 403. A backup
    is the `vta/backup/*` (VTA) or `vtc/backup/export` + `backup/*` (VTC) Trust
    Tasks, over an end-to-end transport only; that policy is unchanged.

  webvh
  - SDK `update_did_webvh` / `rotate_did_webvh_keys` (the `(context, scid)`
    forms, deprecated since 0.20.32) and their message constants. The by-DID
    `update_did_webvh_by_did` / `rotate_did_webvh_keys_by_did` are the only
    forms.
  - The VTA's `POST /contexts/{ctx}/dids/{scid}/{update,rotate-keys}` and
    `POST /webvh/dids/{did}/realign-keys`.
  - `realign_did_webvh_keys` was REST-only "deliberately". The reason was out of
    date: the VTA already dispatched `webvh/dids/realign-keys/1.0`. The SDK now
    sends the task, so `pnm did-mgmt dids realign-keys` works over TSP and
    DIDComm too.

  Tests
  - The REST behaviour tests for update and rotate (metadata-only update,
    document update, rotate, unknown DID, invalid document) are ported to
    `/trust-tasks`. The removed routes are held gone.
  - The webvh REST-parity consent test is dropped. The Trust Task consent path
    it compared against is covered by the rest of `delegated_consent_e2e`.
  - `mock_vta` drives the by-DID update.



## [0.6.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.6.0...vta-backup-v0.6.1) — 2026-09-26


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.5.3...vta-backup-v0.6.0) — 2026-09-26


### Changed

- **vti-common**: Move the node-neutral backup transfer core out of vta-backup ([#1641](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1641)) ([#1721](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1721))

The community node needs the backup transfer the agent already has. A VTC
  backup, like any real node's, is too large for one Trust Task document, and the
  node-neutral `backup/*` family (trustoverip/dtgwg-trust-tasks-tf#633, released
  in trust-tasks-rs 0.22.7) is how it moves: a bundle, a manifest committed before
  any byte moves, chunks pulled and pushed by index, a finalize that checks the
  assembled bytes before trusting them.

  `vta-backup` implements all of that for `vta/backup/*`, but the VTC cannot
  depend on it — it pulls `vta-config`, `vta-keys`, `vta-support` and `vta-webvh`.
  Only a thin layer of it is the agent's: serializing the agent's state into an
  envelope, and applying one. The rest never asked what a bundle contains.

  So that rest moves to `vti_common::backup_transfer`, which both nodes already
  depend on for storage and auth:

  - `bundle_store` — the `BundleRecord` state machine, token minting and the
    constant-time token check (was `vta_backup::backup_bundle_store`);
  - `sweeper` — TTL expiry and retention (was `vta_backup::backup_bundle_sweeper`);
  - `chunked` — staging, the chunk plan, `get_chunk`, `initiate_import`,
    `put_chunk`, `finalize_precheck` and the per-DID rate limiter (was
    `vta_backup::ops::chunked`), plus `check_initiate` and a node-neutral chunked
    `complete_export`;
  - the ownership, kind, TTL and open-bundle-cap rules, and `abort`, from
    `vta_backup::ops::descriptors`.

  Files moved with `git mv`, so their history follows them. `vta-backup`
  re-exports every moved module under its old path, keeps `initiate_export`
  (which serializes the agent's state and hands the bytes to `stage_export`), and
  routes `abort_bundle` through the shared `abort`. No behaviour changes, and no
  public path in `vta-backup` disappears.

  `vti-common` gains `subtle`, and now declares the tokio `fs` and `io-util`
  features the moved code uses. `vta-backup` had used `tokio::fs` without
  declaring `fs`, building only by feature unification.

  The 32 moved tests run in `vti-common`, and `vta-backup`'s own suite (54) is
  unchanged. The VTC's `backup/*` handlers follow in the next change.



### Fixed

- **vta-service**: Apply the key-export and sign capability checks on every transport ([#1733](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1733))

* fix(vta-service): apply the key-export and sign capability checks on every transport

  The KeyExport capability was checked only by the keys/export-secret
  Trust-Task handler, so GET /keys/{id}/secret and DIDComm get-key-secret
  released private keys to an admin whose entry was narrowed without
  key-export. Capability::Sign was checked nowhere.

  Both checks now live in the operation layer (VTI-VTA-003, VTI-VTA-007):

  - get_key_secret requires key-export before any lookup, refuses a
    hop-by-hop channel (keys/export-secret/0.1 requires a channel
    confidential to the two parties), keeps the internal-key and
    non-exportable refusals, and writes the key.secret_export audit row
    durably before releasing the material, refusing if it cannot.
  - The Trust-Task binding (https, didcomm, tsp) is recorded at the three
    entry points and named in the export's audit channel.
  - vta/contexts/secrets and provision-integration use the same gate.
  - sign_payload requires sign for opaque caller bytes; derive-and-sign
    and derive-and-sign-document require sign.
  - The legacy REST and DIDComm key routes now consult the policy gate
    with the matching Trust-Task URI.
  - The TEE mnemonic export writes a durable audit row before release.



### Security

- **resolver**: One bounded DID-document cache per node, re-resolved once before a verification fails (VTI-KEY-134) ([#1737](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1737))

* security(resolver)!: one bounded DID-document cache per node, re-resolved once before a verification fails (VTI-KEY-134)

  The VTC ran two DID-document caches: the app resolver built in
  `init_auth`, and a second one the messaging TDK built for itself
  because it was given none. Both used the SDK defaults of a 300 s TTL and
  100 entries. Every DIDComm and TSP message on the mediator socket was
  checked against a cache the REST and Trust Task paths could not see or
  evict. Neither cache was ever refreshed when a verification failed, so
  a peer that rotated was refused as a forger until its entry aged out.

  Bounded TTL (key-roles, dtgwg-vti-spec #42: VTI-KEY-060/062/122/123/134):

  - A new `[did_cache]` section (`vti_common::config::DidCacheConfig`)
    holds `ttl_secs` (default 60, refused outside 1..=300) and `capacity`
    (default 1000). The VTA and the VTC read the same type.
  - The TTL is what bounds how long a key revoked for compromise keeps
    verifying: VTI-KEY-123 allows no overlap, and nothing else notices a
    removal. A new key does not wait on the TTL, because of the refresh
    below. 60 s caps the revocation window at a minute, for one resolution
    per active DID per minute. 300 s, the SDK default and the old
    behaviour, is the ceiling.
  - `vta_sdk::resolver::build_verifier_did_cache_config` builds it, with
    the webvh host policy the VTA already used. The VTC now uses that
    policy too, so the private-host opt-in reaches it as well.

  One cache:

  - The VTC messaging TDK is handed the app resolver.
  - The VTA already shared its resolver. Its fallback when there is no
    app resolver now gets the same bounds, not the SDK defaults.

  Re-resolve once, then fail closed (`vta_sdk::did_refresh`):

  - `resolve_for_vm`: when a cached document does not list the method a
    proof names, re-resolve it fresh once. This covers every Trust Task
    proof on both nodes (`TrustTaskVmResolver`) and the VTC credential/VP
    resolver (`DidVmResolver`).
  - `verify_trust_task_proof_with`: when verification fails and the
    signer's document came from the cache, evict it and verify once more.
    This covers a key id kept with its material replaced.
  - `unpack_refreshing_sender`: when an authcrypt unpack fails, evict the
    sender named in the protected header (`skid`) and retry once. It is
    used on the REST DIDComm auth and refresh paths of both nodes.
  - Each forced refresh is rate-limited per DID (5 s, with at most 4096
    DIDs tracked). A failing proof is something anyone can send, and
    without the limit each one would make this node fetch a third party's
    document.



## [0.5.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.5.2...vta-backup-v0.5.3) — 2026-09-24


## [0.5.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.5.1...vta-backup-v0.5.2) — 2026-09-23


## [0.5.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.5.0...vta-backup-v0.5.1) — 2026-09-23


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.4.7...vta-backup-v0.5.0) — 2026-09-22


### Added

- **backup**: A backup is the whole agent, and restores between plain, hardened and TEE VTAs ([#1655](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1655))

A backup now carries every row of every keyspace in vta_keyspaces::BACKED_UP
  (format vta-backup-v2) and restores into a plain, hardened or Nitro-enclave
  VTA from any of them. VTI-VTA-001, VTI-VTA-050, VTI-VTA-051, VTI-KEY-033.



## [0.4.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.4.6...vta-backup-v0.4.7) — 2026-09-22


## [0.4.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.4.5...vta-backup-v0.4.6) — 2026-09-21


## [0.4.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.4.4...vta-backup-v0.4.5) — 2026-09-21


## [0.4.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.4.3...vta-backup-v0.4.4) — 2026-09-21


## [0.4.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.4.2...vta-backup-v0.4.3) — 2026-09-20


## [0.4.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.4.1...vta-backup-v0.4.2) — 2026-09-18


## [0.4.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.4.0...vta-backup-v0.4.1) — 2026-09-17


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.3.10...vta-backup-v0.4.0) — 2026-09-16


### Added

- **backup**: Back up a DIDComm/TSP-only VTA with the chunkedTrustTask algorithm ([#1522](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1522))

* build(deps): trust-tasks-rs 0.21.1, the release carrying the chunked backup specs

  0.21.1 is the first release with `vta/backup/get-chunk/1.0`,
  `put-chunk/1.0`, `initiate-{export,import}/1.1` and
  `finalize-import/1.1` (trustoverip/dtgwg-trust-tasks-tf#474). A
  dispatched URI the registry has no schema for fails
  `every_served_uri_has_a_published_spec_or_is_tracked_debt`, so the floor
  moves with the tasks that need it.



## [0.3.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.3.9...vta-backup-v0.3.10) — 2026-09-16


### Fixed

- **backup**: Typed refusals for backup on a DIDComm/TSP-only VTA ([#1516](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1516))

The descriptor flow (`pnm backup export|import`) is REST-only: its
  `stream` algorithm moves the bytes over the VTA's HTTPS blob endpoint.
  A DIDComm/TSP-only VTA could not be backed up remotely, and every layer
  reported that badly.

  - SDK: `post_trust_task` refused DIDComm/TSP clients with `Validation`
    ("your request is wrong") although the same request succeeds over
    REST. It now returns `VtaError::UnsupportedTransport` naming
    `--transport rest`, as do `download_blob`/`upload_blob` when a client
    has no REST leg (their 429 → `RateLimited` mapping is unchanged). A
    DIDComm client's `rest_url` is still not used: it can come from the
    caller rather than from an advertised `VTARest` service, and the flow
    must not downgrade past what the peer advertises.
  - Server: a VTA with no `public_url` answered `initiate-*` with an opaque
    `internalError`, after already staging the bundle. It now refuses up
    front with the code `vta/backup/initiate-{export,import}/1.0` declare,
    `<slug>:transportUnavailable`, and the client maps that to
    `UnsupportedTransport`.
  - CLI: `--use-rest-legacy` on a DIDComm client silently sent the whole
    envelope as one mediator message (refused above 1 MiB, seen as a
    timeout). It now warns with the size caveat and `--transport rest`.
    Import no longer uploads the bytes twice: the commit finalizes the
    previewed bundle (new `VtaClient::backup_finalize_import`), and
    re-uploads only when the slot was already collected (not-found). A
    conflict is surfaced rather than retried, because it may mean "already
    committed" and commit is not idempotent.
  - retry_safety: initiate-export's reply carries the secret
    `transportToken`, not complete-export's; the classifications were
    swapped to match (initiate-export → KeyedSecret, complete-export →
    Keyed) so the token is never cached in the dedup store.
  - Docs: stale status line, non-existent offline `vta backup` command,
    the appstate note's claim that blobs work for DIDComm clients, the SDK
    "works on every transport" claim, and an operator note on backup for a
    DIDComm/TSP-only VTA. The planned transfer algorithm is renamed
    `chunkedTrustTask` (SPEC §4.10 casing) and specified upstream in
    trustoverip/dtgwg-trust-tasks-tf#474.



## [0.3.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.3.8...vta-backup-v0.3.9) — 2026-09-16


## [0.3.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.3.7...vta-backup-v0.3.8) — 2026-09-12


## [0.3.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.3.6...vta-backup-v0.3.7) — 2026-09-10


## [0.3.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.3.4...vta-backup-v0.3.5) — 2026-09-09


## [0.3.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.3.3...vta-backup-v0.3.4) — 2026-09-07


## [0.3.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.3.2...vta-backup-v0.3.3) — 2026-09-07


## [0.3.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.3.1...vta-backup-v0.3.2) — 2026-09-01


## [0.3.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.3.0...vta-backup-v0.3.1) — 2026-08-29


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.2.0...vta-backup-v0.3.0) — 2026-08-28


### Chore

- **deps**: Aes-gcm 0.11, and stop the nonce conversions panicking ([#1173](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1173))
- **sdk**: Release vta-sdk 0.30.0 for the added CreateKeyBody field ([#1156](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1156))

`CreateKeyBody` gained a `key_id` field while the crate stayed at 0.29.0.
  The struct is exhaustively constructible through the public API, so an
  existing literal no longer compiles — a breaking change under 0.x rules,
  which the semver report has been flagging as its one real finding
  (195 pass, 1 fail) since the field landed.

  Bumps the crate and the nineteen intra-workspace requirements that pin it,
  so `cargo check --workspace` still resolves the path copy and a consumer
  resolving from the registry gets a version that admits the break.



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.1.14...vta-backup-v0.2.0) — 2026-08-26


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



### Fixed

- **vtc**: Follow the spec on every auth response, and close the conformance gate ([#1112](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1112))

* test(vtc)!: make response conformance fail the build

  Until now the layer reported and a green suite was not evidence of
  conformance — #1107's own memory note said to grep the run rather than trust
  the exit code, which is a signal nobody has to obey.

  A violation outside the allowlist now returns 500 with the schema error, so the
  test that provoked it fails on its own status assertion and prints the reason.
  Chosen over panicking in middleware, which surfaces at the call site as a
  transport error and says nothing about which task or why.

  The allowlist is eight `auth/*` tasks with ALLOWED_COUNT asserted beside them —
  the same discipline as KNOWN_DRIFT_COUNT, because the cheapest way to make a
  failing check pass is to add a line to a list nobody watches. An allowlisted
  violation is still reported, pinned by a test: a list that suppressed the
  evidence would mean rediscovering each entry before it could be closed.

  Two existing guards caught mistakes of mine on the first run. The allowlist
  named login/{start,finish}/0.1 where the service binds 0.2 — built from the
  violation output rather than the route mounts — and the manifest guard flagged a
  fake `trusttasks.org/spec/` URI in a new unit test, correctly, since binding
  such a URI asserts the registry serves it.

  Also retargets relationships/{list,graph} to the 0.2s from
  trustoverip/dtgwg-trust-tasks-tf#266, and fixes a seeder that wrote
  `seed-{uuid}` into `vrcDigestMultibase` — unique per row, and so a suite
  structurally blind to digest format.

  The VTC family is now clean; every remaining violation is `auth/*`.



## [0.1.14](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.1.13...vta-backup-v0.1.14) — 2026-08-22


## [0.1.13](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.1.12...vta-backup-v0.1.13) — 2026-08-21


## [0.1.12](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.1.11...vta-backup-v0.1.12) — 2026-08-20


### Fixed

- **tee**: Bootstrap 410 and vsock enotconn ([#1003](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1003))

* fix(tee): retry transient ENOTCONN on first vsock config-overlay read

  tokio-vsock can report a stream connected just before Nitro finishes the
  nonblocking handshake, so the very first read on a fresh vsock:5800
  connection to the parent config server can return ENOTCONN even though
  the parent is listening and ready. Retry only that specific transient
  error kind with a short delay; any other I/O error still fails closed
  immediately, and the existing overall READ_TIMEOUT deadline still
  bounds the whole fetch.

  Adds positive (retries ENOTCONN then succeeds) and negative (does not
  retry PermissionDenied) unit tests against the inner read loop.



## [0.1.11](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.1.10...vta-backup-v0.1.11) — 2026-08-18


## [0.1.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.1.9...vta-backup-v0.1.10) — 2026-08-17


## [0.1.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.1.8...vta-backup-v0.1.9) — 2026-08-16


## [0.1.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.1.7...vta-backup-v0.1.8) — 2026-08-16


## [0.1.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.1.6...vta-backup-v0.1.7) — 2026-08-14


### Added

- **nitro**: Un-bake tenant config, deliver to the enclave over vsock ([#939](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/939))

* feat(nitro): un-bake tenant config, deliver to the enclave over vsock

  The Nitro enclave image no longer bakes tenant config.toml into the EIF, so one image (one PCR0) serves every tenant. The entrypoint fetches a versioned config envelope from the parent over vsock:5800 (bounded connect/read timeouts, 1 MB size cap, version check), fails closed unless VTA_ALLOW_DEFAULT_CONFIG=true, and writes /etc/vta/config.toml before start. Adds jq to the runtime; documents the KMS-policy isolation requirement and the tee-mode enforcement floor.



## [0.1.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-backup-v0.1.5...vta-backup-v0.1.6) — 2026-08-13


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


