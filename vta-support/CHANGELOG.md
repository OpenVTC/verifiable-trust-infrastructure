# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.76.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.76.0...vta-support-v0.76.1) — 2027-01-02


## [0.76.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.75.0...vta-support-v0.76.0) — 2027-01-02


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

- Refuse a setup key without a claim window, and restore or delete a suspended entry ([#3631](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3631))

* fix: tell the operator to grant a new setup key, not the deleted one

  A DID whose entry was deleted cannot be granted again in the same scope
  (VTI-ACL-086). Three refusals during setup still advised `pnm acl delete`
  followed by `pnm acl create` for the same DID, which is refused. They now
  say to start the setup again with a new key and grant that one. A context
  reprovision to a request key that already has an entry no longer offers to
  reuse that key either.



## [0.75.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.74.0...vta-support-v0.75.0) — 2026-12-31


### Fixed

- **cli**: Mark every line break that a value brings, on a terminal alone

The print macros count the line breaks of their format string. If a finished
  line has more, a value brought one: each further line begins with a bar. Text of
  several lines of our own is built with `own_text!`.

  - What goes to a file or a pipe is the text as it is. Each of stdout and stderr
    is looked at by itself. A log is cleaned wherever it goes, and has no colours.
  - A signing request, a policy module, an event log and a DID log are written
    without the mark on a terminal as well, since a person copies them. So are the
    commands of `vta room-floors`.
  - The services report the error that ends them to their log. The exit code stays
    1.
  - The SDK refuses a bundled DID log if any entry names witnesses, in whatever
    form.
  - A test over the sources lists each place that goes around the macros, with its
    reason.

  BREAKING CHANGE: `vta_cli_common::commands::acl::format_entry_attestation_grants`
  is gone.
- **cli**: Keep a value in a listing on its line

The line-based listings of pnm, cnm, vta and vtc, the status of the services and
  the set-up dialogues show each name, label, DID and description on one line.
  Tables and JSON are unchanged. A report of an error keeps no colours, and its
  further lines begin with a bar.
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


## [0.74.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.73.0...vta-support-v0.74.0) — 2026-12-30


### Added

- **vta-service**: Do not retire slots newer than the restored backup ([#3600](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3600))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.



## [0.73.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.72.0...vta-support-v0.73.0) — 2026-12-29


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



## [0.72.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.71.0...vta-support-v0.72.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.71.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.70.0...vta-support-v0.71.0) — 2026-12-27


### Added

- **acl**: A removal that is not a revocation suspends under removed, never revoked (VTI-ACL-078) ([#3529](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3529))

* build(vti-specs-core): pin acl/show 0.6, acl/list 0.7, acl/revoke 0.5 and acl/suspended/list 0.2

  The AclEntry 0.6 versions (trustoverip/dtgwg-trust-tasks-tf#1685), fetched
  from the published registry with `trust-tasks update` for these slugs only,
  beside the versions already pinned. AclEntry 0.6 adds the suspension causes
  `removed` and `authorityRemoved` (acl/_shared/0.6 CONVENTIONS §15 item 8).
  The registry marks the older acl/list, acl/revoke, acl/show,
  acl/suspended/list and acl/swap-key bundles superseded; those bundles are
  refreshed in place.

  acl/swap-key/0.4 is not pinned: it extends 0.3, which this VTA does not
  serve (a single-use, audience-bound object or string `linkProof`, the
  `claimLapsed` refusal), and serving it would claim those.



## [0.70.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.69.0...vta-support-v0.70.0) — 2026-12-26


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



### Fixed

- **vta-service**: Refuse a non-admin's primary-DID change and a key copied across contexts ([#3485](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3485))

Two holes in DID creation, both found reviewing #3476.

  A context's primary DID is set only by an administrator (VTI-CTX-028).
  `webvh/dids/create` defaulted `setPrimary` to true and checked only the
  node-identity case, so any `key-mint` holder could repoint the primary DID of
  any context it reached; `did:webs` create honoured an explicit `setPrimary`
  the same way. Both now call `require_primary_authority` (administrator within
  act scope) before anything is minted; a refusal is audited as
  `context.primary_did_denied` with `security_alert` and names the fix
  (`--no-primary`, then `pnm contexts update-did`). The creator's `did:key`
  path through `vta/contexts/update-did` is unchanged.

  A key is recorded again only in its own context (custody rule 9,
  `check_key_of_context` / `require_key_of_context`). A caller-named
  `signingKeyId` / `kaKeyId` must belong to the target context and, if derived,
  lie on a path that context owns (the deepest base strictly above it); it is
  also held to the entry's `allowed_keys` (`require_key_nameable`). Release and
  export (`release_key_secret`) apply the same owner test to every derived
  record, closing a child's key copied into its parent, which rule 6 passed.
  The owner test reads contexts through a strict listing that refuses, audited,
  when any context row is unreadable; a release lists contexts once.



## [0.69.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.68.0...vta-support-v0.69.0) — 2026-12-23


## [0.68.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.67.0...vta-support-v0.68.0) — 2026-12-20


## [0.67.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.65.0...vta-support-v0.67.0) — 2026-12-18


## [0.65.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.64.0...vta-support-v0.65.0) — 2026-12-17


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



## [0.64.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.62.0...vta-support-v0.64.0) — 2026-12-16


## [0.62.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.61.0...vta-support-v0.62.0) — 2026-12-15


## [0.61.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.60.0...vta-support-v0.61.0) — 2026-12-14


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



## [0.60.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.59.0...vta-support-v0.60.0) — 2026-12-13


## [0.59.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.58.0...vta-support-v0.59.0) — 2026-12-12


## [0.58.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.57.0...vta-support-v0.58.0) — 2026-12-08


## [0.57.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.56.0...vta-support-v0.57.0) — 2026-12-06


## [0.56.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.55.0...vta-support-v0.56.0) — 2026-12-06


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



## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.54.0...vta-support-v0.55.0) — 2026-12-05


## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.53.0...vta-support-v0.54.0) — 2026-12-04


## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.52.0...vta-support-v0.53.0) — 2026-12-03


## [0.52.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.51.0...vta-support-v0.52.0) — 2026-12-02


## [0.51.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.50.0...vta-support-v0.51.0) — 2026-12-02


## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.49.0...vta-support-v0.50.0) — 2026-12-01


## [0.49.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.48.0...vta-support-v0.49.0) — 2026-12-01


### Added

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



## [0.48.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.47.0...vta-support-v0.48.0) — 2026-11-28


## [0.47.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.46.0...vta-support-v0.47.0) — 2026-11-28


## [0.46.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.44.0...vta-support-v0.46.0) — 2026-11-24


## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.43.0...vta-support-v0.44.0) — 2026-11-24


## [0.43.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.42.0...vta-support-v0.43.0) — 2026-11-24


## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.41.0...vta-support-v0.42.0) — 2026-11-18


## [0.41.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.40.0...vta-support-v0.41.0) — 2026-11-15


## [0.40.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.39.0...vta-support-v0.40.0) — 2026-11-14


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



## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.38.0...vta-support-v0.39.0) — 2026-11-12


## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.37.0...vta-support-v0.38.0) — 2026-11-10


## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.36.0...vta-support-v0.37.0) — 2026-11-09


### Added

- **contexts**: Context-create capability so an agent gateway can provision sub-contexts ([#2302](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2302))

* feat(keys): keys/sign-jws/0.1 — a VTA-built compact JWS walled off to JWT types

  Add a `keys/sign-jws/0.1` Trust Task that produces a compact JWS (a JWT) over
  a caller-supplied JOSE header and claims set, signed by a stored key. Unlike
  `keys/sign/0.1` it is not a general signing oracle: the VTA assembles the
  `b64url(header).b64url(payload)` signing input itself and signs it under
  `SigningDomain::ProtocolDefined`, so the result verifies as a JWS rather than
  as a VTA opaque-signing payload.

  The task is walled off so it can never be pointed at producing a credential or
  issuer artifact:

  - the finalized protected header's `typ` must be on a small allow-list of JWT
    profiles (`JWT`, `at+jwt`, `oauth-id-jag+jwt`, `dpop+jwt`, `logout+jwt`);
    anything else — e.g. a Verifiable Credential media type — is refused before
    the key is touched;
  - the VTA, not the caller, sets `alg` from the key, so a caller cannot request
    a signature under an algorithm the key does not implement or mislabel one;
  - the payload must be a JSON object (a JWT claims set); raw bytes still go
    through the opaque oracle, not here.

  Authorized exactly as `keys/sign` is — per the key's context — so the same
  context separation that walls off a signer's identities applies. Added to the
  dispatch table with the spec's (none / none / actsAsSubject) class, and
  acknowledged in `UNSPECCED_DISPATCHED_URIS` pending an upstream spec in
  trustoverip/dtgwg-trust-tasks-tf (dispatched unvalidated like any
  unknown-schema task until then).

  Enables the Agent Gateway to delegate JWT signing (STS access tokens, ID-JAG)
  to the VTA while keeping the JWT-signing path structurally separate from
  credential signing.



## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.35.0...vta-support-v0.36.0) — 2026-11-05


## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.34.0...vta-support-v0.35.0) — 2026-11-05


## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.33.0...vta-support-v0.34.0) — 2026-11-05


## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.32.0...vta-support-v0.33.0) — 2026-11-04


## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.31.0...vta-support-v0.32.0) — 2026-11-04


## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.30.0...vta-support-v0.31.0) — 2026-11-04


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



## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.29.0...vta-support-v0.30.0) — 2026-11-03


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.28.0...vta-support-v0.29.0) — 2026-11-03


## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.27.0...vta-support-v0.28.0) — 2026-11-02


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.26.0...vta-support-v0.27.0) — 2026-10-30


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.25.0...vta-support-v0.26.0) — 2026-10-30


## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.24.0...vta-support-v0.25.0) — 2026-10-28


## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.23.0...vta-support-v0.24.0) — 2026-10-27


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.22.0...vta-support-v0.23.0) — 2026-10-26


### Fixed

- **vta-support**: The versionTime wait budgets whole-millisecond sleeps ([#2262](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2262))

wait_until_not_future charged each sleep as the exact time remaining, but
  Tokio's timer sleeps in whole milliseconds. Once the clock sat microseconds
  short of the target, every pass slept 1ms and was charged microseconds, so the
  total sleep could run past MAX_WAIT_SECONDS. Under paused time this showed up
  as waits_for_rapid_back_to_back_calls failing intermittently with
  elapsed=5.252s against the 5s budget.

  Each sleep is now rounded up to a whole millisecond and counted as such, so
  the budget matches what is slept. A new test drives a clock that creeps by a
  microsecond per pass and fails on the old accounting.



## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.21.0...vta-support-v0.22.0) — 2026-10-18


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.20.0...vta-support-v0.21.0) — 2026-10-18


## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.19.0...vta-support-v0.20.0) — 2026-10-16


## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.18.0...vta-support-v0.19.0) — 2026-10-15


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.17.0...vta-support-v0.18.0) — 2026-10-13


## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.16.0...vta-support-v0.17.0) — 2026-10-12


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.15.0...vta-support-v0.16.0) — 2026-10-11


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.14.0...vta-support-v0.15.0) — 2026-10-11


### Performance

- **vta-service**: Fewer storage reads per keys/sign without widening key custody ([#2001](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2001))

* perf(vta-service): read the caller's ACL entry once per keys/sign

  sign_payload read the caller's ACL entry twice: once for the sign
  capability (gate 0) and again for the allowed-keys filter (gate 4). The
  entry from gate 0 is now passed to gate 4, which reads it itself only when
  gate 0 did not run (protocol-defined signing input). Both gates still run,
  in the same order, and now see the same version of the entry.

  One storage round trip fewer per keys/sign.



## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.13.0...vta-support-v0.14.0) — 2026-10-06


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.12.0...vta-support-v0.13.0) — 2026-10-06


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.11.0...vta-support-v0.12.0) — 2026-10-05


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.10.0...vta-support-v0.11.0) — 2026-10-04


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.9.0...vta-support-v0.10.0) — 2026-10-02


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.8.0...vta-support-v0.9.0) — 2026-10-02


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.7.0...vta-support-v0.8.0) — 2026-10-01


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.6.0...vta-support-v0.7.0) — 2026-10-01


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.5.8...vta-support-v0.6.0) — 2026-09-30


## [0.5.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.5.7...vta-support-v0.5.8) — 2026-09-30


## [0.5.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.5.6...vta-support-v0.5.7) — 2026-09-27


## [0.5.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.5.5...vta-support-v0.5.6) — 2026-09-27


## [0.5.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.5.4...vta-support-v0.5.5) — 2026-09-26


## [0.5.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.5.3...vta-support-v0.5.4) — 2026-09-26


## [0.5.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.5.2...vta-support-v0.5.3) — 2026-09-24


## [0.5.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.5.1...vta-support-v0.5.2) — 2026-09-23


## [0.5.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.5.0...vta-support-v0.5.1) — 2026-09-23


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.4.2...vta-support-v0.5.0) — 2026-09-22


### Added

- **backup**: A backup is the whole agent, and restores between plain, hardened and TEE VTAs ([#1655](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1655))

A backup now carries every row of every keyspace in vta_keyspaces::BACKED_UP
  (format vta-backup-v2) and restores into a plain, hardened or Nitro-enclave
  VTA from any of them. VTI-VTA-001, VTI-VTA-050, VTI-VTA-051, VTI-KEY-033.



## [0.4.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.4.1...vta-support-v0.4.2) — 2026-09-22


## [0.4.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.4.0...vta-support-v0.4.1) — 2026-09-21


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.3.15...vta-support-v0.4.0) — 2026-09-21


### Fixed

- **did-webvh**: Serialize versionTime log updates ([#1599](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1599))

* fix(did-webvh): serialize versionTime log updates

  Use one current-time policy for TEE genesis and runtime did:webvh
  updates. Wait for the next valid whole-second boundary, rechecking
  after wall-clock rollback, instead of backdating entries.

  Serialize same-DID log appends within a VTA process and add regression
  coverage for rapid updates, concurrent appends, legacy timestamps, and
  TEE genesis followed by an immediate validated update.



## [0.3.15](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.3.14...vta-support-v0.3.15) — 2026-09-21


## [0.3.14](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.3.13...vta-support-v0.3.14) — 2026-09-20


## [0.3.13](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.3.12...vta-support-v0.3.13) — 2026-09-18


## [0.3.12](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.3.11...vta-support-v0.3.12) — 2026-09-17


## [0.3.11](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.3.10...vta-support-v0.3.11) — 2026-09-16


## [0.3.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.3.9...vta-support-v0.3.10) — 2026-09-16


## [0.3.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.3.8...vta-support-v0.3.9) — 2026-09-16


## [0.3.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.3.7...vta-support-v0.3.8) — 2026-09-14


### Fixed

- **webvh**: Clamp versionTime against the previous log entry ([#1456](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1456))

* fix(tee): backdate WebVH genesis versionTime

  The TEE genesis path used the library's current-time default while
  runtime updates used PR #600's backdated timestamps. This caused the
  first update to have a lower versionTime than genesis, making the DID
  unresolvable.

  Apply the shared PR #600 backdating policy to TEE genesis and move the
  helper into vta-support so both TEE and service paths use one implementation.



## [0.3.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.3.6...vta-support-v0.3.7) — 2026-09-12


## [0.3.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.3.5...vta-support-v0.3.6) — 2026-09-10


## [0.3.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.3.3...vta-support-v0.3.4) — 2026-09-09


## [0.3.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.3.2...vta-support-v0.3.3) — 2026-09-07


## [0.3.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.3.1...vta-support-v0.3.2) — 2026-09-07


## [0.3.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.3.0...vta-support-v0.3.1) — 2026-08-29


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.2.12...vta-support-v0.3.0) — 2026-08-28


### Chore

- **sdk**: Release vta-sdk 0.30.0 for the added CreateKeyBody field ([#1156](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1156))

`CreateKeyBody` gained a `key_id` field while the crate stayed at 0.29.0.
  The struct is exhaustively constructible through the public API, so an
  existing literal no longer compiles — a breaking change under 0.x rules,
  which the semver report has been flagging as its one real finding
  (195 pass, 1 fail) since the field landed.

  Bumps the crate and the nineteen intra-workspace requirements that pin it,
  so `cargo check --workspace` still resolves the path copy and a consumer
  resolving from the registry gets a version that admits the break.



## [0.2.12](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.2.11...vta-support-v0.2.12) — 2026-08-26


## [0.2.11](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.2.10...vta-support-v0.2.11) — 2026-08-22


## [0.2.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.2.9...vta-support-v0.2.10) — 2026-08-21


## [0.2.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.2.8...vta-support-v0.2.9) — 2026-08-20


## [0.2.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.2.7...vta-support-v0.2.8) — 2026-08-18


## [0.2.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.2.6...vta-support-v0.2.7) — 2026-08-17


## [0.2.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.2.5...vta-support-v0.2.6) — 2026-08-16


## [0.2.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.2.4...vta-support-v0.2.5) — 2026-08-16


## [0.2.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-support-v0.2.3...vta-support-v0.2.4) — 2026-08-13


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


