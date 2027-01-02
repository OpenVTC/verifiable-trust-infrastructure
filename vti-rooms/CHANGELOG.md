# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.72.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.72.0...vti-rooms-v0.72.1) — 2027-01-02


## [0.72.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.71.0...vti-rooms-v0.72.0) — 2027-01-02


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

- **rooms**: Give a room's records a version each when it is unarchived ([#3704](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3704))

The repair of records that share a version runs at start and leaves archived
  rooms alone. A room unarchived later kept them until the next start, so a
  member who asks only for what is new could miss one of the two. Unarchiving
  now runs the repair on that room.

- **room-host**: A mirror no longer passes over records while its primary is written to ([#3672](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3672))

* fix(room-host): a mirror no longer passes over records while its primary is written to

  A pull lists what is new and then fetches each record. One rewritten in
  between was stored at its new version, so the mirror's watermark moved
  past the listed records after it and past any written meanwhile, and no
  later pull asked for them.

  A listed record is now stored only at the version the listing names; one
  that changed is listed again. After a start the host compares each
  mirrored room with its primary once and fetches what is missing below
  the watermark.

- **rooms**: Open a room that holds two records at one version ([#3650](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3650))

* fix(rooms): open a room that holds two records at one version

  A record write stores the record and then advances the room's version
  counter. A host that stopped between the two gave the next record the same
  version. Building the room's index from such records then wrote one version
  row twice in one batch, which is refused, so every listing, write, curation
  and prune of the room failed.

  The build now names one record per version, the last by key, and logs the
  other. `repair_shared_versions` gives that other record a version of its
  own; the VTC and room-host run it at start, after the room key migration,
  and the VTC after a backup import. It changes the version alone, moves the
  counter first and holds the room's record lock, so it can be stopped and
  run again.

  Left as they are: mirrors, whose versions are the primary's to assign,
  archived rooms, and sealed bodies that do not record the version they were
  sealed at, which a reader might no longer find.



## [0.71.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.70.0...vti-rooms-v0.71.0) — 2026-12-31


### Build & CI

- **deps**: Bump rust-toolchain from 1.100.1 to 1.101.0 ([#3539](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3539))

* build(deps): bump rust-toolchain from 1.100.1 to 1.101.0

  Bumps [rust-toolchain](https://github.com/rust-lang/rust) from 1.100.1 to 1.101.0.
  - [Release notes](https://github.com/rust-lang/rust/releases)
  - [Changelog](https://github.com/rust-lang/rust/blob/main/RELEASES.md)
  - [Commits](https://github.com/rust-lang/rust/compare/1.100.1...1.101.0)

  ---
  updated-dependencies:
  - dependency-name: rust-toolchain
    dependency-version: 1.101.0
    dependency-type: direct:production
    update-type: version-update:semver-minor
  ...



### Fixed

- **rooms**: Never reissue a record version after an interrupted write ([#3608](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3608))

A record write stores the record and then advances the room's version
  counter in a second write, in another keyspace. A host that stopped
  between the two gave the next change the same version. A put to another
  key then replaced the first record's row in the version index, so it
  dropped out of `rooms/records/list` while still counted in the tree head;
  a curation left the record at the version it already had, and a prune
  marked itself with a version a record held.

  Every allocation now takes the higher of the counter and one past the
  highest version a record holds, read with one seek on the version index.
  No wire or storage-format change. A store that already has a counter
  behind its records is put right by its next write; two records that
  already share a version are not repaired.



## [0.70.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.69.0...vti-rooms-v0.70.0) — 2026-12-30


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



## [0.69.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.67.0...vti-rooms-v0.69.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.67.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.66.0...vti-rooms-v0.67.0) — 2026-12-27


## [0.66.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.65.0...vti-rooms-v0.66.0) — 2026-12-26


## [0.65.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.64.0...vti-rooms-v0.65.0) — 2026-12-23


## [0.64.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.63.0...vti-rooms-v0.64.0) — 2026-12-20


## [0.63.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.61.0...vti-rooms-v0.63.0) — 2026-12-18


## [0.61.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.59.0...vti-rooms-v0.61.0) — 2026-12-17


## [0.59.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.58.0...vti-rooms-v0.59.0) — 2026-12-16


## [0.58.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.57.0...vti-rooms-v0.58.0) — 2026-12-15


## [0.57.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.56.0...vti-rooms-v0.57.0) — 2026-12-14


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



## [0.56.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.55.0...vti-rooms-v0.56.0) — 2026-12-13


## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.54.0...vti-rooms-v0.55.0) — 2026-12-12


## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.53.0...vti-rooms-v0.54.0) — 2026-12-08


### Fixed

- **rooms**: Validate index builds against writes; fix(store): flush only replayed bytes at start ([#3128](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3128))

Two intermittent CI failures.

  1. Journal-seqno tests saw one record too many (vti-common
     moves_commit_as_one_journal_record, vtc-service
     an_entry_and_its_index_commit_as_one_journal_record, vta-service
     a_write_commits_its_record_and_index_as_one_journal_record).

     The flusher measured "what the journal replay put back" on its own
     thread, after #3103's first disk-use report. A thread scheduled late
     counted the caller's own first writes as replayed and sealed them;
     when fjall's flush worker registers the new table it allocates a
     sequence number (lsm-tree upgrade_version), so the database seqno moved
     between a test's two reads of it. The startup figure is now read in
     Flusher::spawn, before the caller has the store. Every journal_seqno
     test opens a fresh store, so none sees a flush any more.

  2. vti-rooms vti_b158_an_unlocked_head_during_writes_is_over_one_state
     (a real bug in the VTI-B158 fix). An unlocked head() reaches ensure(),
     whose build() listed the records, then read the leaf keys in a later
     snapshot and removed every leaf the listing did not account for, with
     no precondition. A record written between the two (the writer having
     indexed the room itself) lost its leaf and version rows for good, and
     every later head left it out. A build now claims the head row with a
     `building` marker before listing, and every batch it writes requires
     that marker: a write (which always replaces the head row), a forget or
     a migration stops a stale build. Callers finding a build under way
     finish it under the same marker; readers treat the marker as unindexed.



### Security

- Close open low findings, slice 3 (SEC-4254) ([#3121](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3121))

* security: close open low findings, slice 3 (SEC-4254)

  Fix VTI-B093 (caught-host gate is now a read allowlist), B096 (durable
  audit row for passkey login), B101 (per-approver NoRoute warn throttle),
  B121 (retry invite revoke, report a live old invite), B122 (npm installs
  with --ignore-scripts), B135 (amortised limiter sweep), B153 (length bound
  before multibase decode), B165 (shell-quote pasteable command values).

  B107, B109, B115, B123, B133, B137, B138, B148, B150, B161 and B162 are
  rejected with reasons in the PR description.



## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.52.0...vti-rooms-v0.53.0) — 2026-12-06


## [0.52.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.51.0...vti-rooms-v0.52.0) — 2026-12-06


### Security

- Close remaining low findings in wipe, vault retry, room head, auth challenge and counters (SEC-4254) ([#3080](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3080))

- VTI-B029: memory wipe re-lists after each delete pass (at most 4 passes)
    and fails naming the survivors if the context is still not empty.
  - VTI-B062: vault/upsert/0.4 is classified Keyed, not RetrySafe, so it is
    never blind-resent after a lost reply and is deduped on the idempotency key.
  - VTI-B158: the room head scan is validated against the head row (the
    room's sequence lock) and rescanned if a write landed during it.
  - VTI-B142: the unenrolled-challenge warning is bounded by a process-wide
    windowed budget, with a summary line per window.
  - VTI-B143: unenrolled subjects take the per-DID cap lock, make the same
    pending-challenge read and an empty take_session claim, so both paths do
    equivalent store work. Nothing is persisted.
  - VTI-B191: counter allocation locks per counter key (weak-reference map)
    instead of one process-wide mutex, with concurrency tests.
  - cnm-cli: the config-session warning prints sessions_path(), which fixes
    the dead-code clippy failure and the wrong path on macOS.

- Close check-then-act races with atomic store writes (SEC-4254) ([#3074](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3074))

Replace read-then-write sequences with the store's existing atomic
  primitives (insert_if_absent, move_if_unchanged, conditional batches) or,
  where none fits, a per-key serialisation, and add concurrency tests that
  race the operations.

  - VTI-B083: internal key create. vta-keys `internal::generate` stores the
    secret with insert_raw_if_absent; the KeyRecord write is insert_if_absent.
    Concurrent creates of one id no longer overwrite the winner's secret.
  - VTI-B098: acl/swap-key checks newSubject against the verified holder
    inside the operation (new `swap_acl_to`) before anything is written, and
    the rotation is one move_acl_entry_if_unchanged instead of store+delete.
  - VTI-B173: acl create is one conditional batch: subject absent and the
    granter's own row unchanged since its authority was checked.
  - VTI-B064: the SDK's file session backend replaces sessions.json by
    temp file + fsync + rename under an exclusive lock file, and refuses to
    overwrite a file that does not parse.
  - VTI-B125: member departure re-checks "nothing left to remove" under the
    executor's lock, so a racing second removal is notFound rather than a
    second departure, audit row and notice.
  - VTI-B132 (and B183): join submit is serialised per applicant from the
    open-request check to the store, so one applicant cannot hold two open
    requests.
  - VTI-B147: every write of a room row is a compare-and-set (update_room),
    so an epoch prune and a record write cannot roll back each other's
    next_version / epoch_floor; advance_epoch is atomic too, and
    create_room uses insert_if_absent.
  - VTI-B155: put_record and curate_record make the record write
    conditional on the row they checked, so expected_version / create-only
    hold without relying on the caller's lock.
  - VTI-B091: room anchor publish pins expected_version_id to the log head
    its witness check read.

- Opaque internal errors with correlation ids, uniform not-found answers, capped listings (SEC-4254) ([#3069](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3069))

Fixes a batch of Low findings from the SEC-4254 review. Each falls under one of
  two themes.

  Errors and existence oracles
  - Every routed `internalError` passes through one funnel
    (vti-trust-task-server `reject_with`). The cause a handler wrote is logged
    under the error document's id. The wire carries the opaque sentence plus
    "(correlation id urn:uuid:...)" (B113 and every hand-built reason like it).
  - REST: `AppError`'s internal-fault variants (Internal, Config, Io, Store,
    Serialization, SecretStore, Secrets, Vsock) answer 500 with
    `{"error": "internal error (correlation id ...)", "correlationId": ...}`.
    The cause is logged under the same id.
  - The rooms signing and oracle paths keep source chains, serde errors and
    host-chosen reply types in the log, not the message (B094, B095, B176).
  - A body-parse refusal keeps the parser's verdict, which keyring VTI-09
    requires. It drops the line and column, is capped at 160 chars, escapes
    control characters and carries a correlation id (B103).
  - webvh: "absent" and "in a context you cannot reach" now give the same 404
    message, and that message names no context (B114, plus the agent-name
    lookup).
  - keys show, rename, revoke and set-exportable use
    `load_record_in_caller_scope`, so absent and out-of-scope keys get the same
    answer. The internal-key refusal comes after the scope check (B085).
  - persona/claim-types/list sends its operator report (rejected rows, file
    error) to super-admins only. The file error no longer names a path (B106).
  - Reflected peer text is bounded and control-escaped with the new
    `vti_common::error::quote_untrusted`. This covers webvh library rejections
    (B081) and vault format tags (B116).

  Caps
  - `vti_common::pagination::clamp_limit` (default and max, saturating).
    keys/list clamps to 200 instead of accepting a `u64::MAX` limit (B082).
  - rooms/epoch/chain applies `fromEpoch` and `limit` in a descending store
    scan. An absent limit means 500, the schema maximum (B149, B193).
  - vtc/rooms/list pages by keyset in the store
    (`vti_rooms::storage::list_rooms_page`) instead of loading and sorting
    every room per call. The cursor is now `k<base64url room id>`, and an old
    offset cursor is refused as foreign (B157, B199).
  - A presentation may carry at most 16 witness statements, because each one
    scans every relationship (B128, which also bounds B129).



## [0.51.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.50.0...vti-rooms-v0.51.0) — 2026-12-05


### Added

- **specs**: Pin the latest trust task versions ([#3024](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3024))

Re-resolve every pin against https://trusttasks.org and pin the newer
  versions of tasks VTI already speaks.

  - Drafts changed in place, re-pinned: the auth/oob request, claim,
    identify, prove, respond, grant and redeem versions served now,
    auth/step-up/approve-request 0.5, push/register 0.2, rooms/keys/list
    0.2 and rooms/records/put 0.1-0.5 (deprecation notes only), and
    rooms/{epoch,keys}/chain 0.3, whose EpochFloorAuthority text adds the
    notAhead check and states that its recipient and age are not checked.
    The key holder already does all three (room_group::verify_floor_authority).
  - Newly pinned beside the versions served: auth/oob claim 0.3, grant 0.4,
    identify 0.2, prove 0.4, redeem 0.3, request 0.3 and respond 0.4 (device
    enrolment, 4-digit match numbers); auth/step-up/approve-request 0.6;
    push/register 0.3 (selfControl); rooms/records/put 0.6 (2 MiB request
    documents); vta/did-templates/{create,get,list,update} 3.2 (keyRoles,
    schemaVersion 3). None is served or sent yet; the versions still
    served carry allow(deprecated) with the reason.
  - vta-sdk: room_list asks rooms/keys/list 0.3, falling back to 0.2 at a
    VTA without it, and answers the 0.3 response (readMarker under
    includePersonal).
  - vti-rooms holds an open record's members to put 0.6's schema, whose
    members are 0.5's.

  Not pinned: vta/webvh/dids/rotate-keys 2.0 and update 2.1, retired in the
  registry in favour of vta/dids/keys/rotate and vta/dids/update.



## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.49.0...vti-rooms-v0.50.0) — 2026-12-04


### Fixed

- **specs**: Require vti-specs-rooms 0.13.1, which the rooms chain 0.3 types first ship in ([#3021](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3021))

vti-specs 0.25 re-exports vti_specs_rooms::rooms, and vta-sdk 0.102 names rooms::keys::chain::v0_3 through it; vti-rooms names rooms::epoch::chain::v0_3 directly. Both modules first shipped in vti-specs-rooms 0.13.1 ([#2994](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2994)), but both crates required ^0.13, so a lock holding 0.13.0 satisfied the requirement and failed to compile (unresolved import chain::v0_3). Seen adopting vta-sdk 0.102 in the mediator, where the fix was a manual cargo update -p vti-specs-rooms. The workspace lock is already on 0.13.1 and does not change.



## [0.49.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.48.0...vti-rooms-v0.49.0) — 2026-12-03


## [0.48.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.47.0...vti-rooms-v0.48.0) — 2026-12-02


### Security

- **rooms**: Raise an epoch floor only on the room admin's prune ([#2994](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2994))

A floor makes a member's key holder discard keys for good, and until now it
  was raised on a bare number: relayed by the member's client on
  rooms/keys/chain/0.2, or served by whichever host the caller named on backfill
  and catch-up. Nothing maps a room to its host, so a host's number is not the
  room's decision (trust-tasks-tf #1477, EpochFloorAuthority).

  Hosts keep each prune request exactly as received and serve it as
  epochFloorAuthority on rooms/epoch/chain/0.3 (vti_rooms_host::dispatch_received).
  The VTA raises its floor only on a verified authority: a prune of this room,
  its proof made by its issuer, a chain from the room conferring admin at its
  issuedAt, not withdrawn (vti_rooms_dtg::floor, room_group::verified_floor).
  rooms/keys/chain/0.3 and rooms/keys/backfill/0.3 are served; 0.2 keeps rungs
  and raises no floor; #2947's cap is removed; backfill and catch-up fetch with
  epoch/chain 0.3, falling back to 0.2.



## [0.47.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.45.0...vti-rooms-v0.47.0) — 2026-12-01


## [0.45.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.44.0...vti-rooms-v0.45.0) — 2026-12-01


### Fixed

- **vtc-service**: Subscribe to unprocessable-frame reports before the mediator socket opens ([#2936](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2936))

The SDK reports a frame it could not unpack on a broadcast channel, which
  reaches only the receivers that exist when it is sent. The VTC subscribed
  after build_messaging had connected the websocket and after publishing its
  messaging handle, so a frame reported in between was never counted in
  unprocessable_seen. inbox_collection::an_unreadable_frame_is_deleted_by_the_sdk_and_counted
  hit exactly that window (SDK deleted 3, VTC counted 0). build_messaging now
  subscribes right after ATM::new and hands the receiver on.

  vti-rooms' watch tests waited a fixed 400 ms for a signal sent from a
  spawned task; on a loaded runner it had not run yet
  (vti_watch_v2_a_request_without_live_makes_the_watch_one_shot). Tests that
  expect a signal now wait for it (up to 10 s), then settle 400 ms so a
  signal too many still shows.



## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.42.0...vti-rooms-v0.44.0) — 2026-11-28


## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.38.0...vti-rooms-v0.42.0) — 2026-11-24


## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.36.0...vti-rooms-v0.38.0) — 2026-11-15


## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.35.0...vti-rooms-v0.36.0) — 2026-11-14


### Added

- **rooms**: Load older by version (records/list 0.8, keys/browse 0.6) and host limits in rooms/info 0.5 ([#2727](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2727))

* build(vti-specs-rooms): pin rooms/records/list 0.8, rooms/keys/browse 0.6, rooms/info 0.5

  trustoverip/dtgwg-trust-tasks-tf#1289, for #2294 points 3 and 4. Older versions
  stay pinned beside them while they are still served or sent. The registry's
  in-place refresh of rooms/records/put 0.1-0.5 and rooms/keys/list 0.2 (marking
  them superseded) is left out: adopting put/0.6 is separate work.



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



### Changed

- **rooms**: Share the rooms/* handlers between hosts and run every host receive path on Spine ([#2731](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2731))

* refactor(room-host): receive every document through vti_trust_task_server::Spine

  room-host re-implemented the receive pipeline inline: size, freshness,
  validate_basic and the accepted-id claim/settle, with no spec-policy step
  and the proof verified lazily inside each handler. It now runs the shared
  Spine the VTC runs ([#2576](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2576)): the size gate holds each task to its declared
  maxDocumentBytes, the spec policy comes from
  vti_specs::schema_index::spec_policy_for, the proof is verified once over
  the document as received and bound to its issuer, DIDComm and TSP frames
  carry their authenticated sender so the spine binds it (VTI-OPS-021/093),
  and the duplicate-id record is StoreAcceptedIds (VTI-OPS-025..029).

  A host without a DID still refuses an expired document: the spine skips
  the recipient binding then, so before_proof applies the expiry check.
  A proof made by someone other than the issuer is now proofInvalid, as at
  the VTC, rather than permissionDenied.



### Performance

- **rooms**: Indexed record reads, per-room locks, commits outside the host lock, per-election ballot boxes ([#2712](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2712))

* perf(vti-common): per-bundle chunk lock and a progress bitmap apart from the plan

  A chunked transfer's lock is striped by bundle id, so one bundle's finalize
  (a whole-file hash) no longer stalls every other transfer ([#2596](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2596)). Progress
  is a bitmap row beside the immutable plan, read from a per-process cache, so
  a chunk no longer re-reads and rewrites a plan of up to 4,096 digests ([#2597](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2597)).
  A bundle opened before the bitmap row existed keeps the progress its plan
  recorded; get_plan still returns the plan with its progress.



## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.34.0...vti-rooms-v0.35.0) — 2026-11-12


### Added

- **rooms**: A live watch while a conversation is open (rooms/watch 0.2, rooms/keys/watch 0.2) ([#2671](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2671))

* feat(rooms)!: a room may turn off its watch signals' randomised delay (rooms/signal-delay/set 0.1, info 0.4, create 0.3, owner/register 0.3)

  Implements trustoverip/dtgwg-trust-tasks-tf#1084. A room's signal delay (randomised, the default, or none) is stored on the host's room record (absent = randomised, no migration) and applied by RoomWatches::fire from the room, never the watch request. Both hosts serve rooms/signal-delay/set/0.1 (admin, idempotent, audited), rooms/create/0.3 and rooms/info/0.4 beside create 0.2 and info 0.3. The VTA serves rooms/owner/register/0.3, passing recordRetention and signalDelay through to create 0.3 and refusing hostRefused on a host that does not take it. pnm rooms signal-delay show|set, pnm rooms owner register --chat; the VTC console shows the setting.

- **rooms**: A room may turn off its watch signals' randomised delay (rooms/signal-delay/set 0.1, info 0.4, create 0.3, owner/register 0.3) ([#2667](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2667))

* feat(rooms)!: a room may turn off its watch signals' randomised delay (rooms/signal-delay/set 0.1, info 0.4, create 0.3, owner/register 0.3)

  Implements trustoverip/dtgwg-trust-tasks-tf#1084. A room's signal delay (randomised, the default, or none) is stored on the host's room record (absent = randomised, no migration) and applied by RoomWatches::fire from the room, never the watch request. Both hosts serve rooms/signal-delay/set/0.1 (admin, idempotent, audited), rooms/create/0.3 and rooms/info/0.4 beside create 0.2 and info 0.3. The VTA serves rooms/owner/register/0.3, passing recordRetention and signalDelay through to create 0.3 and refusing hostRefused on a host that does not take it. pnm rooms signal-delay show|set, pnm rooms owner register --chat; the VTC console shows the setting.

- **rooms**: Open a conversation at its newest records (rooms/records/list 0.7, rooms/keys/browse 0.5) ([#2668](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2668))

Implements trustoverip/dtgwg-trust-tasks-tf#1088.

  Pins rooms/records/list/0.7 and rooms/keys/browse/0.5 in vti-specs-rooms,
  beside the versions already pinned.

  Hosts (room-host and the VTC, through vti_rooms): rooms/records/list/0.7 is
  served beside 0.5 and 0.6. `order: newestFirst` returns rows in descending
  version, each cursor continuing downward; `sinceVersion` stays a lower bound,
  tombstones and `lastPrune` are as oldest first, and the commitment, count and
  head are over the whole room. A cursor is bound to its order (`v<N>` oldest
  first, `n<N>` newest first) and refused with the declared `invalidCursor`
  under the other (Order item 5). `vti_rooms::storage::list_records_page_in`
  takes a `RecordOrder`; `list_records_page` is unchanged (oldest first).
  Records are keyed by key, not version, so both orders sort the room in memory,
  which is no more than every page already pays for its uncached whole-room
  commitment; a version index belongs with a cached commitment.



## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.33.0...vti-rooms-v0.34.0) — 2026-11-10


### Added

- **rooms**: Room hosts hold every read to the purposes its chain grants (VTI-ACL-110) ([#2545](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2545))

A room's authority credential may now state purposes (dtg-credentials 0.14,
  DTG context v2), and a host serving a read holds the request to them
  (`rooms/records/get/0.4`, *Purpose of use*).

  - vti-rooms: `purpose::ChainPurposes` and `PurposeDecision`; `VerifiedChain.purposes`
    (a new public field), `AuthorizedAction::purposes` and `admit_purpose`; get/0.4 is
    dispatched, with `blob_tasks::get_v4_purpose` and `read_purpose_refused`.
  - vti-rooms-dtg: `DtgChainVerifier` fills `purposes` from the verified chain, whose
    chain rule (a link may not widen its parent's purposes, VTI-ACL-107) dtg-credentials
    applies. A scope this build does not know grants nothing.
  - room-host and vtc-service serve `rooms/records/get/0.4`. A purpose the chain does not
    grant, or none where it lists several, is refused with `purposeNotGranted` after the
    chain verifies and before any record is read. get/0.2 and 0.3 cannot name a purpose and
    are decided as naming none (`permissionDenied` where the chain lists several).
  - The served read's purpose, or `unstated`, is recorded: `RoomOperationData.purpose`
    (vti-common, a new public field) at the VTC, the room operation log line at room-host
    (VTI-ACL-106).

- **rooms**: The key holder holds every opening to the caller's purposes (VTI-ACL-102) ([#2541](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2541))

* feat(rooms): the key holder holds every opening to the caller's purposes (VTI-ACL-102)

  Implements trustoverip/dtgwg-trust-tasks-tf#1076 at the VTA, as #2539 did for
  agent memory.

  Opening a room record discloses it, so it is purpose-bound (VTI-ACL-102). New
  versions rooms/keys/open/0.3, read/0.3 and file-key/0.3 carry the purpose the
  caller will use what it opens for (`purposeOfUse` on file-key, where `purpose`
  already means seal or open). The purpose is judged against the caller's stored
  ACL entry before anything is decrypted or the host is asked; one not granted is
  `purposeNotGranted`, disclosing nothing (VTI-ACL-103, -104). The earlier
  versions, still served, name none: served under `any` or a single listed
  purpose, refused as `taskFailed` under an entry listing more. Only a key to
  open a file is held to a purpose; a sealing key discloses nothing. Every
  opening's audit row records its purpose, served or refused (VTI-ACL-106).

  read/0.3 passes a named purpose to the host as rooms/records/get/0.4's, and
  asks get/0.3 of a host that answers unsupportedType.

  Not yet: room authority credentials stating purposes (VTI-ACL-110). A VAC has
  no such member until trustoverip/dtgwg-cred-spec#84 defines one, and
  dtg-credentials 0.13 refuses a VAC that carries it, so a chain grants `any`
  and the caller's entry is what narrows. issue-authority/0.3 is not pinned, and
  no host serves get/0.4 yet.

  The purpose helpers move from the memory handlers to trust_tasks::helpers.
  The signing test state now seeds the super admin's ACL entry, as a running VTA
  always has one.



## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.32.0...vti-rooms-v0.33.0) — 2026-11-09


### Fixed

- Hash canonical JSON, so digests don't depend on serde_json's map order ([#2500](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2500))

Idempotency hashes, list cursors' filter digests, the election ticket
  digest, the git namespace role digest, the admin-events change digest and
  the collection fingerprint all hashed `serde_json::to_vec` output. That is
  sorted only while serde_json's `preserve_order` feature is off, and any
  dependency can turn it on for the whole build (cargo unifies features).
  With it on, the same request with its members in another order hashed
  differently: a retry was refused as a different request, and a page cursor
  failed against the filters it was minted for.

  Each now hashes RFC 8785 canonical JSON (serde_json_canonicalizer, already a
  workspace dependency). For these inputs — ASCII keys, compact, integer
  numbers — the canonical bytes equal today's sorted output, so stored
  idempotency records and open cursors stay valid across the upgrade.

  The room file vectors test compares JSON values rather than text, since key
  order is not part of the vectors.



## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.30.0...vti-rooms-v0.32.0) — 2026-11-05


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



## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.29.0...vti-rooms-v0.30.0) — 2026-11-05


### Added

- **rooms**: Members' names in a room (memberProfile), and rooms/watch with its rooms/changed signal on both hosts ([#2457](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2457))

A member's name in a room (trust-tasks-tf #1035, rooms/_shared/0.3
  member-profile): a record of kind `memberProfile` whose `title` is the
  name. `vti_rooms::member_profile` holds the writer's and reader's rules
  (MemberName: one line, no controls, at most 64 code points after NFC;
  empty or white space withdraws; MemberProfileRecord /
  MemberProfileCleartext shapes; `Names`, which takes per author the most
  recently stored version and refuses a rewrite by anyone but the original
  author). `record_members::used` names `memberProfile` for a body of that
  kind, so the writer's rule asks for `kind` and `memberProfile` listed;
  the SDK's copy (`RECORD_KIND_VALUES`, `MEMBER_PROFILE_KIND`) is pinned
  equal by the existing test. No host, seal or act change: a key holder
  seals the body unchanged, as the schema says. `pnm rooms name set|clear`
  writes the record (seal/0.3 + act/0.11 on sealed tiers, put/0.5 on open),
  over the member's existing name record when it holds one; `pnm rooms
  list|get|read` show a name record as a name, never a note, and an
  author's name beside their DID.

  rooms/watch/0.1 and rooms/changed/0.1 (trust-tasks-tf #1036), pinned in
  vti-specs-rooms. `vti_rooms::watch` is the host-neutral half both hosts
  call: authorized as a listing (`read`), with the task's chainTooDeep and
  subjectBindingMissing; one watch per room and address in its own
  keyspace (host state, never backed up, never consulted to authorize);
  lease 7 days by default, 30 at most, never past the presentation's
  first credential lapsing (`VerifiedChain::valid_until`, new);
  addressUnreachable when the address offers no transport the host
  speaks; limitReached past 1024 per room or 16 per member. After any
  successful room task the room's watches past their watermark are
  removed under one lock and signalled once, after a 2-6 s randomised
  delay, with the room and its latest version only; a watch whose
  presentation the held revocation list withdraws never fires. room-host
  signals over its mediator session (TSP before DIDComm, by service type);
  the VTC over `PeerTasks::send_one_way`, signed as the community. Neither
  sends REST or retries.



## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.28.0...vti-rooms-v0.29.0) — 2026-11-04


### Added

- **rooms**: Hosts serve put/0.5, list/0.6 and get/0.3 and record createdAt, createdBy, bodyStoredAt ([#2451](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2451))

Stage 2 of trustoverip/dtgwg-trust-tasks-tf#1027, the room host side, on room-host and
  the VTC's community room host.

  - Serve rooms/records/put/0.5 beside 0.3 and 0.4. An open room's cleartext may carry
    kind, inReplyTo, writtenAt and editedAt, and its file width, height and preview; each
    is held to its schema (vti_rooms::record_members::check) and stored as received
    (Host item 14).
  - Record the host's createdAt and createdBy (first version only, never moved; createdBy
    on open and attributed only) and bodyStoredAt (every put, never a curation) on every
    put version (Host items 16-17). Rows stored earlier read with all three absent.
  - Serve rooms/records/list/0.6 (RecordMetadataV3: kind on open only, absent on a
    tombstone) and rooms/records/get/0.3 beside list/0.5 and get/0.2. None of the new
    get/0.3 members is committed; the leaf is unchanged.
  - Host item 15 (a MAY): on an open room, refuse with permissionDenied a new version of
    a message or reaction by anyone but its original author. On by default; off with
    room-host --allow-rewrites-by-others or the VTC's [rooms] refuse_rewrites_by_others.
  - vtc-client asks get/0.3 and list/0.6 and falls back on unsupportedType; a mirror
    keeps its primary's record times.

- **rooms**: Record kinds, replies and image previews at the VTA — serve rooms/keys/seal/0.3 and act/0.11, carry recordMembers ([#2449](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2449))

The first stage of trust-tasks-tf #1027: a record says what it is to a
  reader (kind), what it answers (inReplyTo), when it was written and edited
  (writtenAt, editedAt), and a file can carry an image's width, height and
  preview. A room's profile lists which of these its writers may use
  (RoomProfile.recordMembers).

  Pinned in vti-specs-rooms beside the versions already pinned:
  rooms/keys/seal/0.3, rooms/keys/act/0.11, rooms/records/put/0.5,
  rooms/records/list/0.6, rooms/records/get/0.3, rooms/keys/browse/0.4 and
  rooms/keys/read/0.2. Every bundle referencing rooms/_shared was re-vendored:
  #1027 changed SealedRecordBody, RoomProfile and FileManifest in place.



### Fixed

- **rooms**: A member removed from a room can be admitted again ([#2441](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2441))

* fix(rooms): a member removed from a room can be admitted again

  Group state with a removal recorded is a prior membership, not a join
  (rooms/keys/welcome/0.1, rooms/keys/open/0.2; trust-tasks-tf #1031).
  `join` refused every Welcome once group state existed, and a removal
  keeps the group state, so a re-admitted member's VTA refused the new
  Welcome and nothing sealed after the removal ever opened for it.

  `join` now accepts a Welcome when a removal is recorded: the ended group,
  its join epoch and its removal epoch move into a `room-prior` list, the new
  group becomes current, its join epoch is kept in `room-joined`, and the
  removal row is cleared, in one conditional batch. `alreadyJoined` stays
  for current state with no removal.

  Opening goes by the record's epoch: at or above the current join epoch,
  the current group; within a prior membership's [join, removal), that
  membership's group and links; between a removal and the next join,
  `removed` with that removal's epoch; below the first join, `beyondChain`.
  This holds for open_record (and so keys/open, read, browse and act's
  opens), file-key, and the profile location and walk. A member removed and
  not yet re-admitted has no current epoch: sealing, file-key-to-seal and a
  profile write answer noGroup, and act answers notAMember.

  `forget` discards prior memberships and the join epoch; the epoch floor
  drops a prior membership wholly below it and the rest's rungs at or below
  it (rooms/epoch/prune/0.2). The welcome handler's spent-invitation check
  answers alreadyJoined only for a current membership.



## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.27.0...vti-rooms-v0.28.0) — 2026-11-04


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.26.0...vti-rooms-v0.27.0) — 2026-11-04


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.25.0...vti-rooms-v0.26.0) — 2026-11-03


## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.24.0...vti-rooms-v0.25.0) — 2026-11-02


### Added

- **vtc**: Archive, unarchive and remove a community-owned data room ([#2380](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2380))

A community could create, describe and staff a room it owns, but never close
  or remove one. This adds the owner's lifecycle beside the host's computed one,
  stored on the owner's record: active -> archived (readOnly | noAccess) ->
  removalScheduled -> purging -> removed
  (vtc/rooms/community/{archive,unarchive,remove}/0.1,
  vtc/rooms/community/removal/cancel/0.1).

  - readOnly freezes the host record (vti_rooms::Room::frozen_at): the host
    refuses every task but a read, except the owner's own Admin acts. Open
    offers are withdrawn.
  - noAccess, and every removal, resets the room: one `room` withdrawal through
    rooms/owner/revoke, the only withdrawal a private room's host applies.
    Admitted members become `suspended`. The community's own credentials are
    re-issued after the second the reset falls in, because a credential whose
    validFrom is before revokedAt is withdrawn. The reset is recorded as a
    pending change before it is asked for, and rooms::community_lifecycle (the
    one retry owner) finishes it; a reset the host accepted is never repeated.
  - Unarchiving restores suspended members with fresh credentials (same actions
    and expiry), delivered as an offers/list renewal.
  - Removal only from archived, with a grace period (default 30 days,
    `[rooms.community] removal_grace_days`) or at once. The purge deletes host
    rows, every blob (including moved copies), usage, the storage assignment,
    group bindings and the served DID log; it asks the VTA to delete the DID (a
    SHOULD, reported and never holding the purge); and it keeps a tombstone.
  - get/list 0.4 carry `status`, members/list 0.2 and memberships/list 0.2 the
    `suspended` state, and members/add 0.2 refuses `wrongState`. The 0.3 and 0.1
    reads stay served: purged rooms are hidden from them, and a suspended
    admission reads as admitted. members/add 0.1 is no longer served.
  - The VTA serves rooms/keys/act 0.10, which adds memberships/list 0.2.
    vta-sdk and pnm move to it.
  - cnm rooms archive|unarchive|remove|cancel-removal, list --state; the admin
    console's state chips, filter, Lifecycle card and dialogs (remove requires
    typing the room's label); the member portal's room-state wording.



### Fixed

- **rooms**: Key a room's rows by length-prefixed room ID, so no two rooms share a row ([#2386](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2386))

Room records, epoch links and relayed commits were stored at
  `<prefix><roomId>:<…>`. A room identifier is a DID and contains `:`, and a
  record key may too, so the key was ambiguous: `did:web:a`'s record `b:k` and
  `did:web:a:b`'s record `k` were one row, which either room could overwrite,
  and one room's scan prefix covered every room whose identifier extends it —
  its listing, tree head, chain and relay read the other's rows, and its prune
  deleted the other's epoch links.

  Rows are now stored at `<prefix>/v2:<len>:<roomId>:<…>`, where `<len>` is
  the identifier's length in bytes. The identifier is read by count, not by a
  separator it may contain, so two rooms never share a key or a scan prefix.
  `purge_room_rows` no longer needs to check each row against the room.



## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.23.0...vti-rooms-v0.24.0) — 2026-10-30


### Added

- **rooms**: Files in open rooms — serve rooms/records/put/0.4 and rooms/keys/act/0.9 ([#2348](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2348))

An open room could hold notes and nothing else: a file's manifest only
  travelled inside a sealed body, and its key could only be derived from a
  storage key an open room does not have. rooms/records/put/0.4
  (trust-tasks-tf #987) puts the manifest in cleartext.file, with the random
  key its blob is sealed under in fileKey; rooms/keys/act/0.9 ([#990](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/990)) adds put
  0.4 to the closed table a member's VTA completes.

  Hosts (room-host, vtc-service, through vti-rooms):
  - Serve rooms/records/put/0.4 beside 0.3. The cleartext, file included, is
    stored and served as received (Host item 13).
  - On an open room, refuse as malformedRequest a record whose blobs is not
    exactly [cleartext.file.blobRef], or whose file has no fileKey — before
    blobNotFound and before anything changes (Host item 12). 0.3 is unchanged.



## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.22.0...vti-rooms-v0.23.0) — 2026-10-30


### Changed

- **specs**: Take every Trust Task wire type from the generated vti-specs crates ([#2343](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2343))

Every `trust_tasks_rs::specs::<family>` path becomes `vti_specs::<family>`
  (`vti_specs_rooms::rooms` in vti-rooms, which stays wasm-light), and every
  `trust_tasks_rs::schema_index::*` call becomes `vti_specs::schema_index::*`,
  which answers for exactly the versions the vti-specs-* locks pin. The
  framework's own specs are re-exported from vti_specs unchanged.

  No crate turns a trust-tasks-rs spec family on any more: the workspace
  compiles none of the deprecated prebuilt modules, only `validate`.

  The generated types are the same generator's output at the same module paths,
  but they are distinct Rust types from the prebuilt ones: a downstream crate
  that passes a `trust_tasks_rs::specs` value into a vta-sdk API must move its
  import to `vta_sdk::specs` (a find-and-replace).

  CLAUDE.md's rule now points at the generated crates and says how to pin a
  version; the SPEC FAMILIES notes in Cargo.toml are replaced.

- **rooms**: Serve and send only the current rooms/* and vtc/rooms/* versions ([#2335](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2335))

The VTA serves rooms/keys/act 0.8 and rooms/keys/browse 0.3 only; the room
  hosts (room-host, vtc-service) serve rooms/records/put 0.3, records/list 0.5,
  info 0.3 and epoch/chain 0.2 only; the VTC serves vtc/rooms/offers/list 0.4
  only. The VTA's own requests to a host (browse, catch-up, anchor, the room's
  profile, group add/remove) send only those versions, with no fall-back for a
  host that predates them.

  pnm-browser-plugin sends only current versions since its cut-over
  (#384-#387); openvtc, vti-rooms-wasm and vta-mobile-core send no superseded
  room version.

  Kept, with a one-line #[allow(deprecated)] reason each:
  - rooms/owner/group/remove/0.1: 0.3 refuses a private room and points it at
    0.1; no successor yet (spec gap).
  - rooms/keys/act/0.8's own closed table (Recipient item 1) still names
    superseded host-bound versions and vtc/rooms/offers/list 0.1-0.3; the VTA
    completes them rather than diverge from the specification.

  Removed public API: vta-sdk TASK_ROOMS_KEYS_ACT_0_1, TASK_ROOMS_KEYS_ACT_0_5,
  TASK_ROOMS_KEYS_BROWSE_0_1; vti-rooms ROOMS_RECORDS_PUT_TYPE,
  ROOMS_RECORDS_PUT_V2_TYPE, ROOMS_RECORDS_LIST_TYPE, ROOMS_EPOCH_CHAIN_TYPE,
  ROOMS_INFO_TYPE, blob_tasks::{info, put_v2_blobs, INFO_TYPE, PUT_V2_TYPE} and
  the Payload impls of PutRecordBody, ListRecordsBody and ChainBody; vtc-client's
  re-export of ROOMS_RECORDS_LIST_TYPE.



## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.21.0...vti-rooms-v0.22.0) — 2026-10-28


### Added

- **rooms**: Serve and send only the current rooms tasks, keeping what pnm-browser-plugin sends ([#2315](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2315))

The rest of the `rooms` family, and `vtc/rooms/offers/list`, move off their superseded versions (part of the migration off the versions trust-tasks-rs 0.35 deprecates, trust-tasks-tf #921). Every sender in this workspace goes at the current version with no fallback. The versions `pnm-browser-plugin` still sends stay served (below).

  ## Old → current

  | Task | Was served | Now served | What changed on the wire |
  |---|---|---|---|
  | `rooms/keys/act` (VTA) | 0.1–0.6 | **0.8**, and 0.1 and 0.5 (kept) | 0.8's request and response schemas are 0.6's. Its closed table adds, from 0.7, `vtc/rooms/offers/list/0.4`, `rooms/records/put/0.3`, `rooms/records/list/0.3`–`0.5`, `rooms/info/0.2`–`0.3` and `rooms/epoch/chain/0.2`, and from 0.8 `rooms/records/prune/0.1`/`0.2` and `rooms/records/retention/set/0.1` as `admin`, with a presentation. 0.1 and 0.5 keep their own tables and refuse those `typeNotActable`. |
  | `rooms/keys/browse` (VTA) | 0.1, 0.2 | **0.3**, and 0.1 (kept) | `lastPrune` passed through from `rooms/records/list/0.5`, its instant named `prunedAt`. |
  | `rooms/owner/register` (VTA) | 0.1, 0.2 | **0.2** | Unchanged. The 0.1 refusal of a failed list delivery is gone. |
  | `rooms/info` (hosts) | 0.1, 0.2 | **0.3**, and 0.1 (kept) | `lastPrune.at` → `prunedAt` (`rooms/_shared/0.2`). |
  | `rooms/records/list` (hosts) | 0.1–0.3 | **0.5**, and 0.1 (kept) | `cursor` → `nextCursor` (0.4); `lastPrune.at` → `prunedAt` (0.5). |
  | `rooms/records/prune` (hosts) | 0.1 | **0.2** | `prune.at` → `prunedAt`. |
  | `vtc/rooms/offers/list` (VTC) | 0.1–0.3 | **0.4**, and 0.2 (kept) | `renewals[].renews` → `renewsAt`. |

  Hosts are `vtc-service` and `room-host` (through `vti-rooms`); the act and browse key holder is `vta-service`.

  Senders moved:
  - **vta-sdk:** `room_act` and `room_act_community` send `rooms/keys/act/0.8` only and return its types; `room_owner_register` sends 0.2 only. `is_offer_type` / `is_community_type` include `vtc/rooms/offers/list/0.4`. `TASK_ROOMS_KEYS_ACT_0_{2,3,4,6}`, `TASK_ROOMS_KEYS_BROWSE_0_2` and `TASK_ROOMS_OWNER_REGISTER_0_1` are removed; `TASK_ROOMS_KEYS_ACT_0_8` and `TASK_ROOMS_KEYS_BROWSE_0_3` are added.
  - **vtc-client:** `room_info` sends `rooms/info/0.3` (`room_info_v2` and `RoomInfoV2Response` are gone); `prune_records` sends `rooms/records/prune/0.2`; `list_records` sends `rooms/records/list/0.5`.
  - **pnm (vta-cli-common):** `rooms list`, `put` and the tier read go through act 0.8 at `records/list/0.5`, `records/put/0.3` and `info/0.3`; `rooms offers list|renew|accept` list at `vtc/rooms/offers/list/0.4` only.
  - **vti-rooms:** `RecordPrune::to_wire` writes `prunedAt`; `ROOMS_INFO_V3_TYPE`, `ROOMS_RECORDS_LIST_V5_TYPE`, `ROOMS_RECORDS_PRUNE_V2_TYPE` replace `ROOMS_INFO_V2_TYPE`, `ROOMS_RECORDS_LIST_V3_TYPE`, `ROOMS_RECORDS_PRUNE_TYPE`; `ROOMS_RECORDS_LIST_V2_TYPE`, `record_tasks::list_v3_response` and `blob_tasks::list_v2_response` are gone.

  `retry_safety`, `budget`, `ALL_URIS`, the policy gate's subject rule, both services' conformance tables and error-code censuses are updated. Docs are updated, except design-note version histories.

  ## Kept for a deployed peer

  `pnm-browser-plugin` (`@openvtc/pnm-core`, outside this workspace) sends these today, so they stay served until it moves:
  - `rooms/keys/act/0.1` and `rooms/keys/act/0.5`
  - act-wrapped `rooms/info/0.1`, `rooms/records/list/0.1`, `rooms/records/put/0.1` and `0.2`, `rooms/epoch/chain/0.1`
  - `rooms/keys/browse/0.1`
  - `vtc/rooms/offers/list/0.2`

  `rooms/owner/register/0.2`, which it also sends, is current.

  Also kept: `rooms/owner/group/remove/0.1`, the only task that removes a member of a `private` room from its group (the specification problem recorded in #2295).

  ## Breaking changes

  - **API:** the public `vta-sdk`, `vtc-client` and `vti-rooms` surfaces above change.
  - **Wire:** a client sending a dropped version gets `unsupportedType` / `unsupportedVersion`. The SDK and `pnm` no longer fall back: an agent or community that does not serve the current version is reported for upgrade.

  ## Not done here

  - `pnm rooms put` still refuses provenance on an `open` room. Act 0.8 now completes `rooms/records/put/0.3`, which `pnm` sends, but it does not yet write the provenance members into the cleartext.
  - `pnm-browser-plugin` needs a follow-up there to move to act 0.8, and the versions above can then go.



### Build & CI

- **deps**: Compile only the trust-tasks-rs spec families each crate uses ([#2326](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2326))

The workspace `trust-tasks-rs` entry enabled `all-specs`, so every crate that
  depends on it, and every consumer of a published VTI crate, compiled all 34
  generated spec families (~70 MB of Rust, 14 GB peak rustc RSS). The workspace
  entry now enables `validate` only, and each crate lists the families it names:
  a `trust_tasks_rs::specs::<family>` path, or a Type URI it sends, serves or
  looks up in `schema_index`.

  The workspace union is 29 families. The five dropped (chat, process-attestation,
  sync, vrc, webvh) appear nowhere in VTI: no path, no Type URI, no handler. A
  received document of one of those types was already refused as unsupported;
  it is now dispatched to that refusal without a schema check first.

  What shrinks: `vti-rooms-wasm` compiles `rooms` alone (trust-tasks-rs dev
  build 14.2 GB / 174 s -> 1.5 GB / 7 s). Everything that depends on vta-sdk
  still needs 23-29 families, so the workspace, service and mobile builds are
  roughly unchanged (mobile `check` 12.9 -> 11.1 GB); the swap safety nets stay.



## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.20.0...vti-rooms-v0.21.0) — 2026-10-27


### Added

- **rooms**: Room hosts serve only the current create, records/get, epoch/prune and blobs versions ([#2297](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2297))

Room hosts (vtc-service, room-host) stop serving rooms/create/0.1,
  rooms/records/get/0.1, rooms/epoch/prune/0.1, rooms/blobs/get/0.1 and
  rooms/blobs/upload/{begin,chunk,commit,abort}/0.1, and every sender in the
  workspace moves to the current version (trust-tasks-tf#921).

  A proxied upload's chunk, commit and abort are now always signed by the
  single-use uploadKey the begin names, never by the member
  (rooms/blobs/upload/begin/0.2 items 3, 14-15).

  rooms/records/put 0.1/0.2 and rooms/epoch/chain 0.1 stay served: rooms/keys/act
  0.6, the newest act VTI serves, completes no later version of either, so
  removing them would break every member write and chain read made through a
  VTA. Direct senders move to put 0.3 and chain 0.2 now.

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



### Chore

- **deps**: Trust-tasks-rs 0.35 (affinidi-messaging-sdk 0.41, affinidi-tdk 0.33, mediator 0.46) ([#2300](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2300))

* chore(deps)!: trust-tasks-rs 0.35 (affinidi-messaging-sdk 0.41, affinidi-tdk 0.33, mediator 0.46)

  trust-tasks-rs, -proof, -https, -didcomm, -tsp and -capability-client
  0.34 -> 0.35 (0.35.3), in lockstep with affinidi-messaging-sdk 0.41,
  affinidi-tdk 0.33 (affinidi-tdk-rs #975) and the mediator crates 0.46,
  which are built on them. One trust-tasks-rs in the graph.

  0.35 brings the lowerCamelCase registry/* versions with record validity
  windows (trust-tasks-tf #925), which the VTC's registry client needs
  ([#2287](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2287)), and marks every superseded spec version deprecated
  (trust-tasks-tf #921). VTI still names many superseded versions while it
  moves to the current ones, so `deprecated` is allowed for the workspace
  (and in room-host, vti-rooms, vti-voting and vti-witness, which do not
  inherit its lints), with a note to remove it when that move is done and
  before those versions are withdrawn.

  0.35's Type URI parser accepts any scheme but `http`, case-insensitively,
  for third-party registries (trust-tasks-tf #922, #934), and keeps the
  authority as written. `HTTPS://trusttasks.org/...` now parses, as a
  lookalike authority rather than an unparseable string; the proof-purpose
  classifier still gives it Authentication, never the attestation purpose.
  The classifier test moves it to the lookalike list.



## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.19.0...vti-rooms-v0.20.0) — 2026-10-26


### Added

- **rooms**: Record provenance, record retention and prune, and the epoch floor ([#2272](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2272))

* feat(rooms)!: a record says what kind of claim it is and when it lapses — rooms/records/put 0.3 and provenance in the sealed body

- **vtc**: Rooms/storage/migrate 0.2 and rooms/get 0.2 — fixed target, one retry owner, resume without consent, orphans, pause reporting, queueing ([#2273](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2273))

Serves vtc/rooms/storage/migrate/0.2 and vtc/rooms/get/0.2 (trust-tasks-tf
  engine and behave the 0.2 way. The migration is reported through
  vtc/_shared/0.1/room-migration.

- **vtc**: Move a room's files to another storage config (rooms/storage/migrate) ([#2261](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2261))

Serves vtc/rooms/storage/migrate/0.1 (data-rooms-files.md §7.3, phase P10):
  a holder of vtc.rooms.admin moves a hosted room's existing blobs onto the
  storage config it is assigned to. Each blob is copied, read back from the
  target and checked against every chunk digest and the whole-blob digest of its
  committed manifest, and only then switched; the old copy is deleted by the
  collection pass after the orphan grace window. No key is involved and readers
  notice nothing.

  The engine is vti_rooms::blobs::migrate, shared host code over the blob index:

  - the switch is one atomic store batch (entry, the old copy's `moved:` row,
    counters, plan row, migration record), applied only while the blob's entry
    is byte-for-byte what it was when the copy began; a blob orphaned,
    collected or rewritten meanwhile is skipped and its copy discarded;
  - the bytes to move are reserved on the target (and the host's storage) at
    start, so capacityExceeded is answered before anything is copied; each
    switch converts its reservation, and the old copy keeps counting against
    its config until it is actually deleted (§6.1), so a draining config does
    not retire early (ConfigHoldings counts pending old copies);
  - a pending old copy of the same blob on the target is reclaimed under the
    lock before the copy is written, so collection never deletes what a switch
    is about to name;
  - progress is persisted (record, plan rows, blob in flight and its copy), so
    a restart resumes; tests stop a step after choosing, copying and verifying
    and check the blob stays readable and the end state is exact.

  vtc-service runs one migration at a time (rooms::migration), the one retry
  owner: capped exponential backoff with full jitter on a failed copy, then
  `paused` after eight in a row. Re-issuing the task resumes a paused migration
  without parking again, and a running or paused one is always the answer
  (item 5). A copy that does not verify is `failed` (item 3). A new migration is
  parked as Act::ChangeStorage (kind rooms.storage.migrate, template pinned in
  the server and the console); single-administrator mode waives it as for
  assign. A room with nothing to move completes at once and parks nothing
  (item 7). Each start, resume, completion, pause and failure is a
  RoomStorageChanged audit row with the requester, approvers, room, configs and
  reason (item 8). A store error kept or audited is scrubbed of URL queries and
  long tokens.

  vtc/rooms/get reports storage.migration; the rooms live-channel fingerprint
  includes each migration's state, and the console polls a running one. A
  restored backup brings a running migration back paused; the blob in flight is
  verified again on resume. New optional config: [rooms.files]
  migration_max_bytes_per_second (default 8 MiB/s), which a request's
  maxBytesPerSecond can only lower.

- **rooms**: Pnm rooms prune sends rooms/epoch/prune, and both hosts audit it as a prune ([#2260](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2260))

* feat(rooms)!: pnm rooms prune sends rooms/epoch/prune, and both hosts audit it as a prune

  `rooms/epoch/prune/0.1` was served by both hosts but no client sent it.
  `pnm rooms prune --room --host --before-epoch --reason [--yes]` now does, the
  way `pnm rooms renew` sends a mint: the VTA presents `admin` for the CLI
  (`rooms/keys/present/0.2`) and the CLI signs. It cannot go through
  `rooms/keys/act`: every act version (0.1-0.6) excludes rooms/epoch/prune on
  purpose ("warrants a task of its own that states its consequences").

  - vtc-client: `VtcClient::prune_epoch` (payload checked against the
    generated `rooms::epoch::prune::v0_1::Payload`); never retried.
  - vta-cli-common: `cmd_rooms_prune` reads the room first (rooms/info),
    refuses a floor at/above the current epoch locally with the highest floor
    that works, prints the irreversibility warning the spec's Consent/purpose
    section asks for (what becomes unreadable; records stay; members' VTAs keep
    what they derived), and proceeds only on `--yes` or a `y` at a terminal —
    a pipe without `--yes` is refused with the command to run.
  - Hosts: a prune was audited as `RoomOperation::MintEpoch`
    (`room.epoch.mint`) in room-host and vtc-service. New
    `RoomOperation::PruneEpoch` (`room.epoch.prune`, admin). Hosts also now
    answer the spec's declared `rooms/epoch/prune:notAhead` with
    `details.epoch` (vti_rooms::blob_tasks::prune_floor_refused) instead of a
    generic validation error.
  - Docs: data-rooms.md (§2 status, §9, new §10.4, §11 refusals), X4.4 done.
    Prune erases the host's rungs only; members' VTAs keep their copies.

- Growth types in published crates are #[non_exhaustive] ([#2196](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2196))

A new variant on a public enum, or a new field on a public struct a consumer
  can build with a literal, is a breaking change in a published crate. It kept
  happening on types that were always going to grow (#1231, #1234, #1244, #1247,
  #1250); #1262 fixed it for Capability and AuditEvent only.

  This marks the rest once. 143 enums are marked: every error and refusal enum
  (VtaError, AppError, ...) and the growth vocabularies (kinds, statuses,
  reasons, codes, transports, SealedPayloadV1). 32 structs are marked: config
  and response bags that no caller builds with a literal. Adding the attribute
  is itself breaking, once. After it, additions to these types are minor
  changes.

  Left exhaustive on purpose, and pinned that way by the census:
  VerifiedAssertion, AssertionProof, ActScope, ApproveScope, ContextDirection,
  SigningDomain, TokenStatus and Role. For each of these, every arm must be
  considered, and a downstream wildcard would be the bug.

  Every downstream match in the workspace gets a `_ =>` arm that takes the most
  restrictive or most generic reading: an internal error, a hidden or refused
  entry, a stale attribute. None is unreachable!().

  vta-sdk/tests/non_exhaustive_census.rs fails on a public enum in a published
  library crate whose name ends in Error, Refusal, Violation, Kind, Event,
  Status, Capability, Reason or Code and that is not #[non_exhaustive], unless
  it is listed as deliberately exhaustive with a reason. It also fails when a
  listed enum gains the attribute or disappears.



### Changed

- **rooms**: Rooms/create's payload is the generated type, not a hand-written copy ([#2253](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2253))


### Fixed

- **rooms**: A room host's DID advertises TrustTaskHTTPS, and rooms/create accepts retentionPolicy ([#2247](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2247))

Found setting up a room from the wallet's console, which stopped at step 2 for
  a host minted from the room-host template.

  - The room-host template published its rooms/* surface as VTARest. A room host
    is not a VTA; the HTTPS binding's service type is TrustTaskHTTPS, which is
    what every Trust Task client — the wallet's console included — looks for, so
    the console found no endpoint and refused to continue. The VTA's own sender
    reads either; this makes the template say the right thing. Hosts minted from
    the old template need their DID updated.
  - rooms/create/0.1 declares retentionPolicy (and ext), and rooms/owner/register
    0.2 forwards retentionPolicy, but both hosts parsed rooms/create into a
    hand-written type with deny_unknown_fields that had neither — so any room
    registered with a retention policy was refused as malformed, and the policy
    was hard-coded to chained. CreateRoomBody gains both members and room-host
    and the VTC store the owner's choice (chained when absent); a fromJoin room
    then refuses epoch links, as it already would.
  - data-rooms §8.1: --listen is opt-in and when it is needed, enrolment and the
    scoped admin grant room-host prints, the TrustTaskHTTPS endpoint, and that a
    private room is not served yet.



## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.18.0...vti-rooms-v0.19.0) — 2026-10-18


### Fixed

- **rooms**: Record a sealed body's version when it is stored, never guess it at curation ([#2187](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2187))

#2185 recorded the sealed-at version at a record's first curation, taking the
  record's version then as the one its body was sealed at. That holds only if the
  record had never been curated — and a record stored by a host that predates
  `sealed_version` may already have been, with nothing recorded. Restoring such a
  record (archived by the old host) stamped the archived version as sealed-at; the
  VTA then opened it only there, and it opened for nobody, with the host now
  asserting the wrong answer instead of saying nothing.

  The spec already says when to record it: "A host MUST record the version a body
  was sealed at when it stores it" (rooms `_shared/0.1` `SealedRecord.version`).
  `put_record` now does, and `curate_record` leaves it alone, so an older record's
  stays unknown and is served without `sealed.version`, which is what tells readers
  to search earlier versions. `committed()` serves it only where it differs from the
  record's own version, so an uncurated record's wire form and commitment are
  unchanged.



## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.17.0...vti-rooms-v0.18.0) — 2026-10-18


### Added

- **rooms**: Rooms/revocations/{put,get} — a host refuses what the room withdrew, at once ([#2173](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2173))

A room had no way to take back a grant before it expired: a host authorizes from
  credentials the room issued and keeps no roster, so a removed member's VMC and
  VAC chain stayed good at the host until `validUntil`. trust-tasks-tf #804 adds
  the room's revocation list — signed by the room, cumulative, numbered — which an
  administrator delivers to each host serving the room. This is the host half.

- **rooms**: A room's own profile — rooms/keys/profile/{read,write}, sealed inside the room ([#2171](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2171))

Implements trustoverip/dtgwg-trust-tasks-tf#807 on the key holder's side. A
  room's name, description, tags and emoji (RoomProfile) now live inside the
  room: one record per epoch at profile_key(E) — HKDF-SHA256 over the epoch's
  storage key, info "openvtc/room/profile/v1" || roomId || u64be(E), 16 bytes,
  base64url — sealed like any record, so the host stores one more opaque record
  and cannot tell which one names the room. An open room's is the record at
  `room-profile`, its signed body in cleartext.body.

  VTA (vta-service):
  - rooms/keys/profile/read/0.1: walks from the current epoch down (bound 32),
    fetching each location as the member under their own `read` grant,
    verifying the host's reply as rooms/keys/read does, and takes the newest
    profile it accepts (`found`, `stale` below the current epoch), stops at a
    retraction (`cleared`), or answers `absent`, with `searched`.
  - Readers decide who may name the room
    (operations::room_profile::check_statement): the SealedRecordBody rules
    (1)-(4) — no unknown member, the author's assertionMethod proof, signed for
    the location read, the host-recorded author on attributed — plus
    RoomProfileStatement items 1-4: a profile and nothing a record carries,
    sealed under the epoch that located it, issuedAt within
    [updatedAt − 1h, updatedAt + 5m], and an authority chain conferring
    `curate` or `admin` on the author at the room's scope, every link valid at
    issuedAt (vti_rooms_dtg::profile::verify_profile_authority). Anything that
    fails is ignored and reported in `rejected` with its reason and author; a
    rename by a member holding only `write` is `noAuthority` and the room keeps
    the profile before it. This VTA holds no RevocationList, so item 5 never
    applies (revocation is not retroactive).
  - rooms/keys/profile/write/0.1: refuses `noAuthority` before contacting the
    host without `write` and `curate`/`admin` (`curate` to clear); signs the
    statement as the principal (assertionMethod, through the gated oracle) with
    the room-issued chain inside, pads the signed body to a 1 KiB multiple,
    seals it under the current epoch and puts it as the member under a `write`
    grant; re-seals for the version the host assigned, then `contended`.
    `clear` retracts the current location with a `curate` grant, storing a
    profile there first when it holds none. Delegates are refused.
  - The epoch-advance re-write: rooms/owner/group/{add,remove,renew} read the
    profile before the advance and write it again under the new epoch as the
    owner once the host accepts — never failing, delaying or undoing the
    advance (tried a few times, then logged), never for `absent`/`cleared`,
    never retracting the earlier one (add 0.1 and 0.2, remove, renew; the
    speaker is HostCall::profile_speaker, so a later version reuses it).
  - rooms/keys/read does not open a profile location (answers
    ext["org.openvtc.rooms"].roomProfile) and rooms/keys/browse leaves profile
    records out, counting against everything the host listed.
  - Both tasks dispatched ([None Secret true] / [Mutating Metadata true]),
    classified RetrySafe in vta_sdk::retry_safety, counted in budget, guarded in
    vta-mcp, with conformance entries.



### Fixed

- **rooms**: A curated sealed record opens again — keep the version its body was sealed at ([#2185](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2185))

* fix(rooms): a curated sealed record opens again — keep the version its body was sealed at

  Archiving, restoring or pinning a record on an `attributed` or `private` room
  left it unreadable to every member ("record did not open: it was sealed under
  a different key, epoch, or location"). `curate_record` keeps the body unless it
  retracts but moves the record to a new version, as rooms/records/curate/0.1
  requires; the body is bound — by the AEAD (`sealed.rs`, `room|key|version|epoch`)
  and by its author's signed location (`SealedRecordBody`) — to the version it was
  sealed at, and nothing remembered that version. Every reader opened at the new
  one. No test curated a sealed record and read it back.

  Rooms `_shared/0.1` `SealedRecord` gains `version` (dtgwg-trust-tasks-tf):

  Host (vti-rooms, both room-host and vtc-service):
  - `Record::sealed_version` keeps the version a kept body was sealed at, set at
    the first curation of a sealed body and never moved by a later one; a new
    body (`put_record`) or a retraction clears it. Stored rows without it load
    unchanged (`serde(default)`).
  - Served as `sealed.version` only where it differs from the record's own, so
    no record changes shape until a curation needs it; part of `sealed`, so the
    committed leaf covers it. Mirrors copy it (`Record::from_wire`).
  - `SealedContent::sealed_at` refuses a `sealed.version` above the record's.

  Agent (vta-service):
  - `room_groups::open_record_at` opens at a given version and, with
    `Search::Earlier`, searches earlier ones newest first — never later — and
    names the version that opened. For records curated by a host predating
    `sealed.version`: the AEAD makes a wrong guess fail rather than mislead.
  - rooms/keys/read and the profile reader open at `sealed.version` (searching
    where the host gave none) and check the profile's location there.
    rooms/keys/open searches from the version the caller passed. Both say where
    the body opened in `ext["org.openvtc.rooms"].sealedAt` when it is not the
    version asked, because the caller verifies the author's signature there.

  CLI (vta-cli-common): `open_and_verify` opens at the sealed-at version and
  verifies where the VTA says it opened (refusing a later one). `pnm rooms file
  get` parses the host's reply with a generated type that gains `version` with
  the next trust-tasks-rs; until then the VTA's search covers it.



## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.16.0...vti-rooms-v0.17.0) — 2026-10-16


### Added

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

- **vtc**: The `rooms` topic on the admin console's live channel (vtc/admin/events 0.2) ([#2136](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2136))

Serve `vtc/admin/events/subscribe/0.2` beside 0.1 (trust-tasks-tf #767, in
  trust-tasks-rs 0.31.2+). The topic set is closed per version: 0.2 adds `rooms`
  and nothing else, a 0.1 subscribe that names it is refused by its schema, and
  every stream answers — its `#response` and every hint — at the version it was
  opened with, so 0.1 consoles and `cnm actions watch` are unchanged.

  `rooms` is effective for holders of `vtc.rooms.admin` (subscribe 0.2
  §Authorization; `admin_events::read_capability`), who are answered on
  `vtc/rooms/list`, `vtc/rooms/usage` and `vtc/storage/configs/list`. It is a
  countless hint, sent per event 0.2 producer rule 4 when a room is registered or
  removed, a room's lifecycle state changes, a room's usage or a storage config's
  held bytes crosses 80/95/100 % of its limit or capacity in either direction, or
  a storage config is created, changed or changes state. The stream fingerprints
  exactly those facts, read as the rooms reads report them, so holdings moving
  inside a band or a live room renewing send nothing. Lifecycle is computed from
  the clock and never written, so a stream holding `rooms` also wakes itself at
  the next transition (`vti_rooms::Room::next_lifecycle_change`).



## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.15.0...vti-rooms-v0.16.0) — 2026-10-15


### Added

- **rooms**: Direct uploads — rooms/blobs 0.2 straight to storage, presigned by the VTA (trust-tasks-tf #775) ([#2121](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2121))

* build(deps): trust-tasks-rs 0.31.5 floor — external/credentials/issue 0.2 (trust-tasks-tf #775)

- **vta**: Rooms/owner/group/renew renews a sealed room; pnm rooms renew refuses a sealed room ([#2112](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2112))

Implements trustoverip/dtgwg-trust-tasks-tf#773.

  A sealed room's (`attributed` / `private`) epoch is its MLS group's epoch plus
  one, so a bare `rooms/epoch/mint` moves the host and no member: every write is
  then refused as sealed under a superseded epoch, and the owner's next
  group/{add,remove} fails epochConflict. Until now a sealed room with a stable
  membership had no correct way to renew, and one way to brick itself that
  looked like a renewal.

  The VTA now serves `rooms/owner/group/renew/0.1`, the third advance beside add
  and remove, on the same remote-first machinery:

  - Item 1: `noGroup` (an open room renews with rooms/epoch/mint), `noAuthority`
    before anything is settled or built.
  - Items 2, 3, 7: `vti_rooms::sealed::SealedRoom::renew` builds a self-update
    commit (no proposal adding or removing anyone) and the epoch link on a copy;
    `room_groups::prepare_renew` retains it durably as the room's one pending
    advance, of the new kind `AdvanceKind::Renewal`, before anything is sent.
  - Items 4, 5: `rooms/epoch/mint` (epoch, link, commit, the owner persona's
    `admin` presentation, reason), signed as the owner persona; applied on
    acceptance, discarded on refusal (`hostRefused`, or `epochConflict` with
    `details.hostEpoch` on `nonSequential`), kept on an unknown outcome
    (`hostUnreachable`).
  - Item 6: any pending advance — admission, removal or renewal — is settled
    through `rooms/info` before another is built.

- **rooms**: Rooms/blobs 0.2 — the single-use upload key, and reads straight from storage (trust-tasks-tf #771) ([#2108](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2108))

* build(deps): trust-tasks-rs 0.31.4 floor — rooms/blobs 0.2 and rooms/keys/act (trust-tasks-tf #771)

- **rooms**: Backfill from the CLI, and say plainly when a member was removed ([#2097](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2097))

Found in a live run of a two-VTA room on a VTC:

  - A member who had just joined could not read anything written before they
    joined from the CLI: the VTA's rooms/keys/backfill fetches the history from
    the host, but nothing called it. New `pnm rooms keys backfill --room
    --host-did` (VtaClient::room_backfill) walks the chain down until the whole
    retained history reads or the host has no more.
  - `pnm rooms get` told every member who could not open a record to ask for the
    latest commit, including one whose record was older than their group. It now
    names the remedy for each case: backfill for an older record, `keys commit
    --host` for a newer one.
  - A removed member applying their own removal got GroupStateError
    (UseAfterEviction) from the key export. vti-rooms now detects the eviction
    when the commit merges and returns RoomKeyError::Removed ("this commit
    removed this holder from the group…"), and the CLI says what it means.
  - Wording: "an authority credential"; group-create's next step no longer tells
    an owner to issue credentials they already issued.

- **vtc**: Console Storage page, moving a room's storage, and the rooms' defaults ([#2081](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2081))

P9 part 3b (docs/05-design-notes/data-rooms-files.md §7, §8.1).

  - Storage (/storage, vtc.rooms.admin): every storage config with what it
    holds against its capacity, its credential state (never a credential) and
    its health; configs whose credential is `required` — as after a restore —
    are listed first. A config's own page probes it (optionally writing,
    reading back and deleting a canary) and shows each step, changes its
    label, capacity or default, and retires it. "New storage" creates a
    `local` config or an `s3` config through an external account at the
    community's VTA, named by its context and identifier: the form asks for
    nothing secret. Kinds and auth modes this build does not serve (ambient,
    sealed, gcs, walrus) are not offered.
  - A room's page gains "Send new uploads to other storage"
    (vtc/rooms/storage/assign/0.1). Its existing files stay where they are.
  - Create, update, retire and assign take the requester's operation-bound
    step-up and are parked for another holder of vtc.rooms.admin (§7.4); the
    screens say "Sent for approval" and link the action, never "Saved".
    Retiring the default or a config with rooms is not offered, as the VTC
    refuses both.
  - Data rooms gains a Defaults card (the design's Settings ▸ Rooms; the
    console has no Settings area): each room's and each member's limits, the
    host-wide largest file, capacity and how long a deleted file is kept,
    read-only, with the configuration sections that change them.

  To carry those defaults, vtc/rooms/list's ext["org.openvtc"].roomFiles now
  holds, when files are on, `defaults.{room,member}` (each byte measure capped
  at the host ceiling, as reported limits are), `maxFileBytes`,
  `orphanGraceHours` and `storageCapacityBytes` when set. Files off still
  answers `{ enabled: false }` and nothing else. vti-rooms gains a read-only
  BlobHost::host_limits() accessor.

  The storage response shapes are rendered from the specification
  (vta_sdk::openapi wrappers → admin-ui/openapi.json → wire.ts). Census
  updates: the list-limit census and its Rust counterpart gain
  vtc/storage/configs/list (100), the sidebar census gains Storage, and the
  console document-type manifest gains the seven storage tasks.

- **vtc**: Room usage, room detail and limit overrides — vtc/rooms/{get,usage,limits/set} and rooms/usage ([#2077](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2077))

P9 part 2 (docs/05-design-notes/data-rooms-files.md §6.2–6.3, §8.1): the host
  tasks the console's room detail and Usage pages read, over the history and
  overrides #2073 put in vti-rooms.

  vtc/rooms/get (vtc.rooms.admin): one room's host record, assigned config and
  every earlier config still holding its blobs, effective limits with each scope's
  source and the host ceiling, usage and orphans, the ten largest blobs by size
  only, and on rooms that are not private a count of members with files — never
  their DIDs (item 5).

  vtc/rooms/usage (vtc.rooms.admin): rows grouped by room, member, storage config
  or day, filtered by room, member, config and an inclusive date range (default
  the last 30 days; invalidRange past 400 days, inverted, or before the oldest
  kept day), sorted, and paged by a cursor bound to its query (invalidCursor
  otherwise). Member figures only on rooms that are not private
  (memberUsageUnavailable when one is named). Activity by config is attributed to
  each room's current assignment.

  vtc/rooms/limits/set (vtc.rooms.admin): an override for the room, its members by
  default, or one member; refuses aboveCeiling, memberLimitsUnavailable and
  invalidCombination as declared, answers the effective limits, the target scope's
  usage and overLimit, and is audited (new RoomLimitsChanged event: room, target,
  previous, current, reason). Not parked, as the specification says: an allowance
  is reversible and loses nothing.

  rooms/usage (the room owner's read, an admin chain) on both hosts, through
  vti_rooms::blob_tasks::usage: one entry per member holding storage or an
  override, paged; notAvailable on a private room.

  vtc/rooms/list moves to vtc.rooms.admin, as §6.2 says it should: a community can
  hand room hosting to someone who is not a full administrator.

  Both censuses carry the new tasks: conformance witnesses for the three, and
  error-code witnesses for every code they declare.

- **rooms**: Daily usage history, member index and limit overrides for room files ([#2073](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2073))

The host-side data the console's room detail and Usage pages read
  (docs/05-design-notes/data-rooms-files.md §6.2–6.3, phase P9), in vti-rooms so
  a community and a standalone room host count the same way.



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

- **vtc**: Admit room traffic on what it proves, not the anonymous per-IP governor ([#2102](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2102))

Every `rooms/*` Trust Task reaches the VTC on the unauthenticated chain and
  was charged to the per-IP `unauth` governor: a burst of 10, then one request
  every 5 s, shared by everyone behind one address. Two members on one machine
  were refused within seconds, and `pnm rooms file get` of a 300 KB file 429'd
  every time. Upload chunks fared worse: above 64 KiB they also took the
  large-document budget, five a minute per address and sixty across the node.

  A `rooms/*` document (the closed set the rooms dispatcher serves) now leaves
  the anonymous governor and is charged, in `routing::trust_task_admission`:

  - before anything is verified, to its address's room ceiling
    (`room-address`, default burst 400 then one every 10 ms). A document that
    never verifies, or that its room never authorizes, costs that ceiling 25
    more, so an unverifiable flood from one address is held to about four a
    second once its burst is spent;
  - once the room has authorized it and before the work, to the presenter's
    budget in that room (`room-presenter`, burst 120, one every 100 ms), or for
    an upload/download chunk, once the presenter is shown to hold the transfer
    (`BlobHost::transfer_room`), to the transfer budget (`room-transfer`, burst
    200, one every 20 ms: a 100 MB file at 256 KiB chunks waits ~4 s past the
    burst). Keys are a hash of (room, presenter) under a per-process secret, and
    are charged only after the room's chain verifies, so two members behind one
    NAT have independent budgets and nobody drains a member's by naming them.

  An upload chunk charged to the room ceiling over HTTPS skips the
  large-document budget (`size::check_for_known_issuer_with`); over DIDComm/TSP
  it keeps it. Every refusal keeps the 429 contract (x-rate-limit-source: vtc,
  Retry-After, JSON body naming the limiter); the three limiter names join the
  table in `routing::rate_limit`.

  The budgets are an optional `[rooms.rate_limits]` section (address_*,
  presenter_*, transfer_* as `_burst` and `_interval_ms`); absent, the defaults
  above. Documented in docs/02-vta/data-rooms.md §8.2 and
  docs/03-vtc/website-and-admin.md.

  vtc-client's room calls now wait out a Retry-After of up to 30 s and retry
  (up to 5 attempts, re-signed each time) for reads only: records get/list,
  info, epoch chain/commits, blobs get and download chunks. Writes are never
  retried.

  vti-rooms gains `BlobHost::transfer_room` (additive).



## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.14.0...vti-rooms-v0.15.0) — 2026-10-13


### Added

- **vtc**: Storage configs — where a community keeps its rooms' files, changed only with consent ([#2052](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2052))

Phase P4 (first part) of docs/05-design-notes/data-rooms-files.md §7.



## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.13.0...vti-rooms-v0.14.0) — 2026-10-12


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.12.0...vti-rooms-v0.13.0) — 2026-10-11


### Added

- **vtc**: Serve room files — blobs, records 0.2 and rooms/info, off until enabled ([#2040](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2040))

A community VTC now hosts room files the way room-host does
  (data-rooms-files.md P5), so `pnm rooms file put/get` works against a VTC.

  One implementation for both hosts: vti_rooms::blob_tasks. room-host's file
  handlers mapped each task onto BlobHost, with the spec's declared codes and
  generated response types. That mapping moves into vti-rooms. Each function
  takes the room, the authenticated presenter and the chain's authorization,
  and returns a body checked against the generated response type, or a Refusal
  the host renders. room-host keeps only its transport, parsing and chain
  verification, and its 47 tests pass unchanged. The VTC renders the same
  results through its own reply helpers, so the two hosts cannot answer one task
  two ways.

  The VTC:
  - registers, by generated payload type: rooms/blobs/upload/{begin,chunk,
    commit,abort}, rooms/blobs/{get,chunk}, rooms/info and
    rooms/records/{put,get,list} 0.2, and adds them to the shared
    ROOMS_DISPATCHED_URIS, pinned against the registry;
  - uses the same record path as room-host. put (0.1 too, since a rewrite that
    names no blobs releases them) holds prepare_record across the write and
    applies it after. A curate that retracts releases the record's blobs.
    get/list 0.2 read under a snapshot;
  - holds a BlobHost in AppState and runs a GC sweeper;
  - adds the keyspaces room_blobs (backed up: the index and usage) and
    room_blob_transfers (excluded: transfers in flight);
  - has a new `[rooms.files]` section mirroring room-host's flags.

  **Uploads are off by default** on a VTC (`enabled = false`). Until storage
  configs exist, a file goes to a local directory under limits that apply to
  every room alike, and an operator should choose that. When off, `begin`
  answers filesDisabled, while stored files and records without files are still
  served. room-host, a standalone host, keeps its default.

  Size gate. Upload chunks (360 KiB) and begin (320 KiB) declare sizes above the
  64 KiB default, which the VTC granted only to issuers with an ACL entry, and
  room members hold none. Room tasks now count as served for sizes. A large
  upload/chunk is admitted only from a claimed issuer holding an open, unexpired
  upload here (BlobHost::holds_open_upload). A large begin is admitted only when
  uploads are on and its payload names a room hosted here. Both are charged to
  the same per-address LargeDocumentBudget, and a claim that fails verification
  doubles the address's cost, like any other.

  rooms/info's specification said RECOMMENDED for its proof, though the chain
  must bind to the signer. trustoverip/dtgwg-trust-tasks-tf#750 makes it
  REQUIRED. Until that reaches trust-tasks-rs, an interim
  DISPATCHED_WITHOUT_PROOF entry records why the rooms arm refuses an unsigned
  caller anyway. The census fails once the specification agrees, which forces
  the entry out with that bump.



## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.11.0...vti-rooms-v0.12.0) — 2026-10-11


### Added

- **rooms**: Room files on the host — blob store, uploads, downloads and limits ([#2018](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2018))

* feat(common): a BlobStore for room files, with local-directory, S3 and GCS backends

  Room files are a record plus a blob; the blob is the file's ciphertext, held outside the room's keyspaces. vti_common::blob_store is node-neutral, beside backup_transfer, so a standalone room host and a community share one store and one conformance suite (data-rooms-files.md §5.3).

  - BlobStore: put (idempotent on the key), get_range, delete (Deleted | Lapses | Unsupported), health.
  - LocalDirStore: plain files, written via a synced temp file and renamed, owner-only. Always compiled.
  - ObjectStoreBlobs over object_store 0.14: S3-compatible (feature blob-s3) and GCS (feature blob-gcs), credentials from the environment for now. object_store passes cargo deny (advisories, bans, licences, sources).
  - Keys are rooms/<first 32 hex of SHA-256(roomId)>/<blobRef>: the store never learns a room's identifier, and the per-room prefix is what a downscoped credential will name.
  - blob_ref_of_manifest: the BlobRef is the sha2-256 DigestMultibase of the manifest's JCS form, computed by the host.
  - conformance::run, which every backend's own test calls.

- **rooms**: Room files — file keys, STREAM sealing and rooms/keys/file-key ([#2017](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2017))

* feat(rooms): file keys, STREAM sealing and blob manifests in vti-rooms

  Adds vti_rooms::files, the construction rooms/_shared/0.1/blobs.schema.json FileManifest specifies (trust-tasks-tf #739): a per-file key, HKDF-SHA256 over the epoch storage key salted with the fileId and bound to the room and epoch; ChaCha20-Poly1305 STREAM segments whose nonce counts and whose associated data carries the final flag, so truncation, reordering and splicing fail to authenticate; one sealed segment per transfer chunk; the blob manifest and its BlobRef (sha2-256 over JCS); Padmé padding; and streaming sealer and opener that refuse a file whose plaintext digest is not the one its author signed. The manifest and digests build without the mls feature so a host can check them; the keyed half is behind mls with the rest of the member half. SealedRoom gains file_key_for_seal and file_key_for_open, walking the epoch chain as open_record does. Test vectors in vti-rooms/tests/fixtures/file-vectors.json.



## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.10.0...vti-rooms-v0.11.0) — 2026-10-06


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.9.0...vti-rooms-v0.10.0) — 2026-10-06


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.8.0...vti-rooms-v0.9.0) — 2026-10-05


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.7.0...vti-rooms-v0.8.0) — 2026-10-04


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.6.1...vti-rooms-v0.7.0) — 2026-10-02


## [0.6.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.6.0...vti-rooms-v0.6.1) — 2026-10-02


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.5.0...vti-rooms-v0.6.0) — 2026-10-02


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.4.0...vti-rooms-v0.5.0) — 2026-10-01


## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.3.0...vti-rooms-v0.4.0) — 2026-10-01


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.23...vti-rooms-v0.3.0) — 2026-09-30


## [0.2.23](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.22...vti-rooms-v0.2.23) — 2026-09-30


## [0.2.22](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.21...vti-rooms-v0.2.22) — 2026-09-27


## [0.2.21](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.20...vti-rooms-v0.2.21) — 2026-09-27


## [0.2.20](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.19...vti-rooms-v0.2.20) — 2026-09-26


## [0.2.19](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.18...vti-rooms-v0.2.19) — 2026-09-26


## [0.2.18](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.17...vti-rooms-v0.2.18) — 2026-09-24


## [0.2.17](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.16...vti-rooms-v0.2.17) — 2026-09-23


## [0.2.16](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.15...vti-rooms-v0.2.16) — 2026-09-23


## [0.2.15](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.14...vti-rooms-v0.2.15) — 2026-09-22


## [0.2.14](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.13...vti-rooms-v0.2.14) — 2026-09-22


## [0.2.13](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.12...vti-rooms-v0.2.13) — 2026-09-21


## [0.2.12](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.11...vti-rooms-v0.2.12) — 2026-09-21


## [0.2.11](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.10...vti-rooms-v0.2.11) — 2026-09-21


## [0.2.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.9...vti-rooms-v0.2.10) — 2026-09-20


## [0.2.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.8...vti-rooms-v0.2.9) — 2026-09-17


## [0.2.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.7...vti-rooms-v0.2.8) — 2026-09-17


## [0.2.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.6...vti-rooms-v0.2.7) — 2026-09-16


## [0.2.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.5...vti-rooms-v0.2.6) — 2026-09-16


## [0.2.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.4...vti-rooms-v0.2.5) — 2026-09-16


### Added

- **rooms**: The wire types name the task they are the payload of ([#1498](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1498))

Groundwork for keying dispatch on the **type** rather than on a URI written out
  at the registration site. `trust_tasks_rs::Payload` is the framework's statement
  that a Rust type *is* the payload of a task URI; with it, a dispatcher derives
  routing, `unsupportedType`-vs-`unsupportedVersion`, and its own served-URI list
  from the registrations themselves.

  The URI stops being an argument someone has to supply correctly. That matters
  here because this repo has already shipped the bug that a string-keyed router
  invites: `rooms/records/curate` was dispatched and named in neither URI list, so
  every version hint the service emitted was wrong about it. The list and the
  router were two descriptions of one fact, and they disagreed.

  ## This does not adopt the generated types

  `wire.rs`'s header argues at length for keeping these hand-written — the
  generated bindings use newtypes, `NonZeroU64`, `#[non_exhaustive]` and builders,
  which are right for a client constructing a request and friction for a crate
  whose types are also its storage records. Nothing here reverses that.

  `Payload` is a trait, not a type. Implementing it says what a type is *for* on
  the wire and leaves its Rust shape exactly as the storage layer needs it. The
  generated bindings stay the authority on the schema, which is what the new flags
  test reads them for.

  ## The flags test failed on its first run, against this commit's own impls

  `Payload`'s policy consts all default to `false`, so an omission is silent
  **and permissive**. Writing the impls with only `TYPE_URI` gave:

      rooms/create/0.1:  left: (false, false, false, false)
                        right: (false, true,  true,  true)

  Every `rooms/*` request declares `proof`, `recipient` and `issuedAt` REQUIRED in
  its published schema. A missing `IS_PROOF_REQUIRED` would mean unsigned requests
  accepted for a task whose specification demands a proof — and no round-trip test
  could see it, because both ends of the round trip are this same struct. That is
  the same shape as the defect `tests/schema_conformance.rs` exists to prevent, in
  a dimension that file does not cover: it checks what these types *serialise to*,
  not what the framework is told to *require* of them.

  So the flags are read from `schema_index::spec_policy_for` — the same published
  schemas — and pinned per type. A task with no published schema yet is skipped
  rather than failed, and becomes a check the moment one publishes.

  ## trust-tasks-rs becomes a normal dependency

  It was a dev-dependency. The impls are production API, and the orphan rule
  leaves no choice about where they live: `Payload` is foreign and these types are
  this crate's, so the impls belong here or nowhere — a consumer cannot add them.



## [0.2.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.3...vti-rooms-v0.2.4) — 2026-09-15


## [0.2.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.2...vti-rooms-v0.2.3) — 2026-09-12


## [0.2.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.2.1...vti-rooms-v0.2.2) — 2026-09-12


## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.1.3...vti-rooms-v0.2.0) — 2026-09-09


### Added

- **rooms**: Traces, and a response type for the single-record read ([#1368](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1368))

A commitment lets a reader catch a host that equivocates. A trace proves a
  particular record sits under the root that host just asserted. This serves
  them — and fixes the conformance defect that adding them uncovered.

  Implements trust-tasks-tf#419, released as trust-tasks-rs 0.19.1.

  `rooms/records/get` has never conformed to its published schema. Both hosts
  answered a read by serialising `vti_rooms::Record` — the *storage* record — and
  adding `dataCommitment` to whatever came out:

      "c2VhbGVk" is not of type "object";
      Additional properties are not allowed
      ('author','epoch','nonce','pinned','status','updatedAt' were unexpected)

  It survived because `vti_rooms::wire`'s rule — every wire type appears in
  tests/schema_conformance.rs — can only be applied to types that exist. A
  response that was never a type had no line to be missing from, and a storage
  record reached the wire because nothing stood between them. The consumer is not
  hypothetical: `@openvtc/pnm-core`'s `roomsRecordsGet` is typed on the generated
  payload, so a caller reading `sealed.ciphertext` got `undefined` from a live
  host, with a green type-check on both sides.

  The leaf preimage was not reproducible either. `leaf_hash` canonicalised the
  storage record, so every root it produced was unreachable by any reader:
  `updatedAt` is unix seconds in storage and RFC 3339 on the wire, `epoch` and
  `nonce` are flat in storage and inside `sealed` on the wire, and `epoch`
  serialises as `null` on an open room where the wire has it absent. Survivable
  while the only use was comparing two roots from the same build; not survivable
  once a trace has to be computable by someone else.

- **rooms**: Hosts compute and serve the data commitment ([#1351](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1351))

* fix(rooms): a commitment is a DigestMultibase, not bare hex

  Owed from #1346. The spec that landed with it
  (trustoverip/dtgwg-trust-tasks-tf#411) types `dataCommitment` as the
  framework's `DigestMultibase`, and the helper shipped emitting hex.

  Bare hex hard-codes SHA-256 into the wire contract, which is precisely what
  `DigestMultibase` exists to prevent: multihash names the algorithm in-band,
  so moving off SHA-256 later is a change of value rather than another schema
  revision. `0x12 0x20` then the digest, base58btc with the `z` prefix — the
  same shape `sealed_transfer::bundle_digest_multibase` already produces, so
  the two agree by construction rather than by memory.

  `from_multibase` refuses anything that is not a sha2-256 multihash. A
  commitment is what a comparison turns on, so silently accepting an algorithm
  this build cannot compute would turn "these two roots differ" into "these
  two roots are not comparable" without saying which.

  Two tests, both about the encoding being a contract rather than a detail: a
  commitment decodes to the 34-byte multihash and round-trips, and bare hex, a
  foreign algorithm, a truncated digest and non-multibase are each refused.

  The tree, the leaves and the proofs are untouched — this is the wire
  boundary only.

- **rooms**: A browser can be a room member ([#1347](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1347))

* feat(rooms): a `host` feature, so a room's member half reaches wasm

  `vti-rooms` already had two halves and no name for them: `vta-service`
  imports `mls`/`sealed`/`wire` and nothing else, while `vtc-service`,
  `room-host` and `vti-rooms-dtg` import `storage`/`authz`/`audit`. This
  names the second half `host`, on by default, and makes `vti-common`
  optional behind it.

  `vti-common` describes itself as server-side infrastructure and pulls
  axum, fjall and tokio, so it was the whole of what kept a room's member
  code off `wasm32-unknown-unknown`. With it optional,
  `--no-default-features --features mls` builds there — which is what lets
  a browser hold a room's keys itself rather than ask an agent to. See
  `docs/05-design-notes/data-rooms-demo-site.md`.

  The member half needed **no source changes** to get there. That is a
  property of `error.rs`, which deliberately does not use
  `vti_common::error::AppError` because key material is not a service's
  concern; a decision made for its own reasons that paid for itself here.

  `lifecycle` is deliberately left ungated: only hosts consume it today,
  but it needs nothing from `vti-common`, and a member computing a room's
  lifecycle state to explain it on screen should not need a host's
  dependencies.

  Three things about the wasm plumbing, each of which reports as a
  `compile_error!` that reads like an unsupported target:

  - OpenMLS 0.9 has a first-class `js` feature (`web-time` for the
    `SystemTime` wasm lacks, plus getrandom's JS backend). Declared
    per-target rather than as a feature of this crate, so building for
    wasm just works — verified wasm-only: `web-time` appears in the wasm
    tree and not the native one.
  - There are two getrandom majors in the graph. The 0.4 is ours; the 0.2
    arrives transitively under `openmls_rust_crypto` via RustCrypto's
    elliptic-curve stack, so no feature declared here could reach it.
    `getrandom_02` is a feature shim, not a dependency this crate calls.
  - With both declared per-target, **no `RUSTFLAGS` are needed** — the
    `wasm_js` feature alone selects the backend.

  CI gains two steps in the `features` job: clippy on the member half with
  no host, and a wasm32 `--lib` check, so neither property rots silently.

  `vta-service` now takes `default-features = false`: a VTA holds room keys
  and is never a room's host, so it no longer compiles one.

  * feat(rooms): vti-rooms-wasm — a data room's member half, in a browser

  The MLS group, record sealing and the epoch key chain, compiled to
  WebAssembly, so a tab can *be* a member rather than drive an agent that
  is one. `vti-rooms` supplies all of it; this crate is only the boundary,
  and its job is deciding what crosses.

  **Secrets do not cross.** Everything returned is public — a KeyPackage,
  ciphertext, an epoch number — with one deliberate exception: the
  snapshot, which is key material because OpenMLS persists a group through
  its provider rather than as a value. It goes in IndexedDB and nowhere
  else; the docs say so at the method, since it is the one thing here a
  caller could reasonably mishandle.

  ## Two layers, and why

  Every method appears twice: a plain Rust one with the logic, and a
  one-line `#[wasm_bindgen]` wrapper that converts the error. Not
  ceremony — `JsError` and `JsValue` are imported JS functions, so
  constructing one on a native target panics. A crate whose only entry
  points were wrapped would have no reachable native tests at all, and the
  tests worth having are exactly the ones asserting a *failure*.

  Both tests are of that kind, and both are round-trips rather than unit
  assertions, because everything worth catching happens between the steps:

  - a record must not open at a version or under a key it was not sealed
    for — the binding is in the AEAD's associated data, not merely
    alongside it;
  - a snapshot taken before a commit must *refuse* rather than return
    garbage, which is the failure mode a browser member will actually hit
    (a tab closed for a week, reopened after somebody else joined).

  ## Two API decisions

  - **JSON strings in and out**, not `serde-wasm-bindgen`. The structures
    crossing are the published `rooms/*` wire types and JSON is the form
    they already travel in, so the boundary speaks the transport's
    language and there is one fewer representation to get wrong.
  - **`applyCommit` returns `{ epoch, link }`**, not just the epoch. The
    rung is minted in the one moment any party knows both the outgoing and
    incoming keys; it is added to the member's own chain here, and
    returned because it is also what a host stores on their behalf. A
    member who never uploads one keeps their history only as long as this
    browser does.

  ## Size

  A `wasm-release` profile (`opt-level = "z"`, fat LTO, `panic = "abort"`)
  takes the artifact from 693 KB gzipped to **540 KB**. Separate from
  `release` because it trades compile time and native performance for
  bytes — right for one downloaded module, wrong for the services.
  `wasm-opt -Oz` is worth another slice and is not a cargo concern.

  CI reports both sizes rather than gating on a threshold: one picked today
  would be either slack enough to mean nothing or tight enough to fail on a
  dependency's patch release, and what a reviewer needs is the number in
  the log beside the diff that moved it.

  * feat(rooms): gate the browser member on a room invitation

  A VIC is the consent artefact: joining a room is a two-party act and the
  invitation is the other party's half. Ported from vta-service's
  operations::room_invitation, including its check order.

  The gate is on the MEMBER's side, which looks wrong until you ask what it
  defends. Not the room — this key holder. Minting retains a private key
  against a Welcome that may never come, so a key holder that minted for
  anyone is one anyone can fill; and a Welcome carries a group's secrets,
  so accepting an uninvited one holds keys for a room nobody agreed to
  join. The room's own protection is the owner refusing an uninvited key
  package. Two parties, two threats, neither substituting for the other.

  Verification is lexical: the proof is checked against raw public-key
  bytes and a did:key room carries its key in its own name, so a browser
  needs no resolver and cannot be offline. A did:webvh room would need real
  resolution, and that is the one thing this would grow.

  ## A check the original is missing

  Writing a test per clause — rather than one 'a bad invitation is refused'
  case, which passes with any four of five — showed the forgery clause did
  not bite. Nothing binds the proof's verification method to the ISSUER.
  verify_proof_with_public_key checks a signature against whatever bytes it
  is handed, so resolving the method the proof names and verifying against
  that proves somebody signed it, which is also true of a forgery: mint an
  invitation naming the room as issuer, sign it with your own key, point
  the proof at your own verification method, and every other check passes.

  Added here as its own clause. vta-service's copy has the same shape and
  needs the same fix — reported separately; this is a second copy of a gate
  that should live in vti-rooms where both can share it.

  * feat(rooms): the member's key and its authority presentation, in wasm

  Two halves of one thing: everything a member signs is signed in wasm, so
  the private key never crosses into JavaScript.

  The first cut minted the key with WebCrypto and kept the JWK in
  `localStorage` — a raw private key in a page's heap and in a string store
  any script on the origin can read, contradicting this crate's own rule
  that secrets do not cross. Minting it here costs nothing (`ed25519-dalek`
  already arrives through OpenMLS) and leaves JS holding two opaque
  snapshots and no key. `Debug` is hand-written to redact: the places a
  `Debug` reaches — a log line, a panic, a test failure — are exactly the
  places key material must not turn up.

  `present` mints the authority presentation every host task takes:
  attenuate the room's VAC to one action, sign as the member, and return
  `{membership, authority: [leaf, root], nonce}`. Attenuation refuses to
  widen, so asking for more than the room granted fails here — where the
  member can be told why — rather than as a refusal from a host worded as
  though they were at fault.

  ## It takes no `audience` parameter, and that is the point

  `audience` is not who the presentation is addressed to. `verify_chain`
  compares it to the PRESENTER — "the leaf must be presentable by whoever
  is presenting it" — so it is holder binding, and its job is to make a
  captured presentation worthless to anyone else. A browser member always
  presents its own, so the only correct value is its own DID, and offering
  the choice is offering a way to get it wrong.

  Not hypothetical: `vta-cli-common`'s `RoomTarget` passes the HOST's DID
  as the audience, so `pnm-cli rooms --host-did …` mints a leaf bound to an
  audience no presenter can match — refused as `WrongAudience` every time —
  while omitting the flag leaves the presentation bearer-shaped for four
  hours. Its doc states the intent exactly ("with it, a captured
  presentation is worthless to anyone else") and names the wrong party.
  Reported separately.

  Tests assert against `dtg_credentials::authority::verify_chain` itself,
  not a restatement of it: the presentation verifies, a narrowing to `read`
  does not authorise `curate`, over-asking is refused locally, and a
  captured presentation fails for the thief as `WrongAudience` rather than
  as a bad signature. Also pins the shape the server path never produces —
  a browser member is its own agent, so the leaf's subject and the chain
  root's are the same DID.

  * fix(rooms): a presentation travels as strings, not objects

  AuthorityPresentation types membership as a String and authority as a
  Vec<String>: the credential TEXT is the wire form, and vti-rooms-dtg
  decodes base64url or bare JSON on the way in. present() was emitting
  parsed objects, so room-host refused the whole request as "invalid type:
  map, expected a string" — which reads as a malformed payload rather than
  as the shape mismatch it is, and points at the wrong field.

  Found by sending one to a real host rather than by reading the type.

  The root is now passed through exactly as received instead of being
  re-serialised, so nothing on this side can touch the bytes its proof was
  made over. Both tests assert the wire form — that each authority link is
  a string and membership is one too — because a chain that verifies in a
  test and is refused on the wire is the failure this cost an hour to.

  * fix(rooms): the wasm member links a chain the way its hosts verify one

  dtg-credentials 0.7 changed how an authority chain links — a link's
  `parent` went from naming the parent's `id` to naming a *digest* of its
  claims — so a 0.7 `attenuate` and a 0.6 `verify_chain` cannot
  interoperate. The refusal reads as a broken chain rather than a version
  skew:

      chain link 0 names parent `zQmPvoS…`,
      but was presented after `urn:uuid:0647…`

  Found by pointing a browser member at `room-host` and watching a
  perfectly good presentation be refused. Pinned to what the workspace
  verifies with. Reported upstream as OpenVTC/dtg-credentials#22, which
  asks for ordering guidance and a hint in that error message.

- **rooms**: The record commitment — a Merkle tree over a room's records ([#1346](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1346))

* feat(rooms): the record commitment — a Merkle tree over a room's records

  First of the verified-reads pieces (#1343's build order: the store, then the
  commitment on read responses, then traces). Structure only — nothing serves
  it yet, and no wire shape changes.

  A room's records are signed and room-bound, so a host cannot forge, alter or
  relocate one. **Silence is free**: `rooms/records/list` returns a set and
  nothing says the set is complete, so a host serving nine records from a room
  holding ten is indistinguishable from a room holding nine. This is the
  structure that closes it.

  Three decisions worth stating, because each has a wrong version that looks
  identical from outside.

  **Leaves are sorted by key**, because completeness is a range property. An
  inclusion proof says "this record is here"; only the ordering lets a
  consumer say "and there is nothing between these two keys". A tree over
  unsorted leaves proves everything it contains and nothing about what it
  omits — which is the property being bought. The sort is inside
  `commit_records` rather than assumed of callers.

  **A leaf commits to the whole record**, as canonical JSON (RFC 8785), not to
  a chosen subset. A host that can flip `status` from active to retracted, or
  move `pinned`, or rewrite `author` on an attributed room, rewrites what the
  room means without touching a byte of ciphertext. Picking fields invites
  picking wrongly; a field added to `Record` later is committed automatically.
  The plaintext is never involved — on the sealed tiers the host holds
  ciphertext and commits to what it actually stores.

  **RFC 6962's domain separation and its odd-node rule.** Leaves are prefixed
  `0x00` and nodes `0x01`, without which an internal node's preimage can be
  offered as a leaf. An odd node is promoted rather than duplicated: promotion
  avoids a tree of n leaves colliding with one of n+1 whose last is repeated.
  `root_of` and `inclusion_proof` implement that rule twice and would drift
  silently, so the tests walk every leaf of every tree size 1..=9.

  Ten tests, each written against an attack rather than a mechanism: omitting
  a record moves the root, changing any one field moves the leaf, input order
  does not matter, a leaf and a node over the same bytes differ, a record the
  room does not hold does not prove, and a tampered sibling — or a flipped
  side — fails.



### Fixed

- **rooms**: A commitment is a DigestMultibase, not bare hex ([#1349](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1349))

Owed from #1346. The spec that landed with it
  (trustoverip/dtgwg-trust-tasks-tf#411) types `dataCommitment` as the
  framework's `DigestMultibase`, and the helper shipped emitting hex.

  Bare hex hard-codes SHA-256 into the wire contract, which is precisely what
  `DigestMultibase` exists to prevent: multihash names the algorithm in-band,
  so moving off SHA-256 later is a change of value rather than another schema
  revision. `0x12 0x20` then the digest, base58btc with the `z` prefix — the
  same shape `sealed_transfer::bundle_digest_multibase` already produces, so
  the two agree by construction rather than by memory.

  `from_multibase` refuses anything that is not a sha2-256 multihash. A
  commitment is what a comparison turns on, so silently accepting an algorithm
  this build cannot compute would turn "these two roots differ" into "these
  two roots are not comparable" without saying which.

  Two tests, both about the encoding being a contract rather than a detail: a
  commitment decodes to the 34-byte multihash and round-trips, and bare hex, a
  foreign algorithm, a truncated digest and non-multibase are each refused.

  The tree, the leaves and the proofs are untouched — this is the wire
  boundary only.

- **rooms**: A presentation is bound to its presenter — and dtg-credentials 0.6 → 0.9.1 ([#1356](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1356))

* fix(rooms): bind a presentation to its presenter, not to the host

  `pnm-cli rooms --host-did …` could never work. Every request it made was
  refused as `WrongAudience`, and omitting the flag "worked" only by
  skipping the check it exists to perform — so the flag's two states were
  broken and unprotected.

  `audience` is not who a presentation is addressed to.
  `dtg_credentials::authority::verify_chain` compares it to the PRESENTER —
  "the leaf must be presentable by whoever is presenting it" — so it is
  holder binding, and its whole job is to make a captured presentation
  worthless to whoever captured it. Filled with the host's DID it named a
  party no presenter can ever match.

  The value to bind to was already named a few lines away: `RoomSigner`'s
  doc says "a room request is signed by the party the presentation was
  minted for". This passes exactly that. There is no unbound case left, so
  the warning about one goes, and `--host-did` keeps its real job of naming
  the document's recipient.

  ## The spec says otherwise, and that is filed separately

  `rooms/keys/present/0.1` describes `audience` as "the party the
  presentation is for … a host's identifier, normally". The CLI implemented
  the spec faithfully; the spec and the credential library it runs on
  disagree, identically in dtg-credentials 0.6 and 0.7, so it is not
  version drift.

  This changes the CLI to match the verifier rather than the prose, because
  a presentation that cannot verify protects nobody while being wrong in
  the other direction. Which side should move is a working-group question —
  0.7's own notes point at upstream PR #41, "a key-control demonstration at
  invocation, which removes `audience` as redundant" — and is raised there.

  * fix(rooms)!: stop sending `audience` and `nonce` on rooms/keys/present

  Completes the previous commit, which repointed `audience` at the presenter so
  it would at least verify. It should not be sent at all, and neither should
  `nonce`. Both are removed from `rooms/keys/present` by spec 0.2.

  `audience` named the party that had to PRESENT a credential, not the one it was
  addressed to — so a host DID named somebody no presenter can ever be, and the
  host refused every request. That is now moot: dtg-credentials 0.8.0 removed the
  property and made the real rule explicit, which the VTA was already satisfying.
  The leaf grants to the DID this VTA authenticated, and a host refuses a chain
  whose leaf grants to anyone else. Who may present is established, not declared.

  `nonce` was written into the presentation object, which is closed and has no
  member for it — so a caller supplying one got a presentation the host rejects
  as malformed. It could not have been made to work: every signature in a
  presentation is an ISSUER's, never the presenter's, so a challenge inside it is
  unauthenticated and a replay copies it along with everything else. Freshness is
  the request's, via `issuedAt` and the duplicate-execution rule keyed on
  document `id`.

  ## A second live instance, found while doing this

  `rooms/keys/backfill` passed the caller-named host as the audience in
  `vta-service`, exactly as that spec's normative MUST instructed. Every backfill
  this VTA attempted was refused for the same reason. What actually makes a
  caller-named host safe is that the leaf grants to the VTA: naming a host
  transfers no standing. It does hand that host sight of the principal's
  credentials, which is a disclosure rather than an escalation, and the comment
  now says so.

  ## Nothing binds a presentation to a host, deliberately

  A chain is scoped to the ROOM. One rooted in a room confers nothing anywhere
  else, and any host serving that room would honour it — a room may have more
  than one host, and moving between them without reissuing credentials is the
  point. Binding a request to its destination is `recipient` on the document that
  carries the presentation, per SPEC.md §4.8.2, which its proof covers.



## [0.1.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.1.2...vti-rooms-v0.1.3) — 2026-09-08


### Added

- **vtc**: An operator can see the rooms their community hosts ([#1325](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1325))

* feat(vtc): an operator can see the rooms their community hosts

  A VTC stores rooms and had no way to show its operator which ones. That is not
  a small gap for a host: §9 obliges it to notify a room's owner before reclaiming
  storage, and an operator who cannot list their rooms cannot send that notice.

  `GET /v1/rooms`, admin-gated, plus `vti_rooms::storage::list_rooms` under it.

  ## What a host may honestly say about a room it cannot read

  The row, and nothing derived from the room's contents. Owner, tier, retention
  policy, epoch, lifecycle state, expiry, retention days, mirror-of, timestamps.

  Invariant I1 makes the owner visible at EVERY tier, including `private`,
  precisely so a host has a party it can reach about quota, abuse and lifecycle —
  so listing discloses nothing the design withheld. There is no records endpoint
  here and no member list to return, because no host has one.

  ## Plain REST, deliberately not a Trust Task

  Every `rooms/*` task is authorized by credentials the ROOM issued, verified
  against the room's own identifier — invariant I5, and what lets a room move
  hosts. This asks the opposite question: what is this OPERATOR storing. It is
  answered from the host's own admin authority, so pairing it with a room task
  would claim a room governs an answer it has no view of.

  ## Not paginated, and the comment says when that expires

  A host's room count is bounded by what its operator agreed to store, not by
  anything a caller controls. If that stops being true, `list_records` already has
  the cursor shape to copy.

- **rooms**: Serve the epoch key chain, so a joining member can read the room ([#1314](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1314))

* feat(rooms): serve the epoch key chain, so a joining member can read the room

  Completes the mechanism #1300 built and #1305 made conformant. Wires the two
  Trust Tasks published in dtgwg-trust-tasks-tf#387.

  `rooms/epoch/mint` now carries the rung the advance produced. Minting is the
  only moment one party holds both the outgoing and incoming epoch keys, so it is
  the only call that can carry it — and a room that advances without one keeps
  working while silently losing the ability to read everything written before.

  `rooms/epoch/chain` serves the accumulated rungs, gated on `read`: reading the
  room and reading the parts written earlier are the same act. What leaves is
  ciphertext, since the key that opens a rung is a storage key no host holds — a
  caller with the whole chain and no epoch key learns only how many epochs the
  room has had, which its epoch number told them. That property is what lets a
  *host* answer this at all, rather than requiring the owner to be online whenever
  somebody joins.

  Both hosts implement both. Two MUSTs from the spec are enforced: a rung whose
  epoch does not match the advance is refused outright, and a rung already held
  for an epoch is never replaced — a second one is either a replay or a
  re-pointing of the room's history at key material of somebody else's choosing.

  The keyspace is BACKED_UP, and not optionally: a restore that brings back a
  room's records without its chain hands the members a room they can see the shape
  of and cannot read.

  ## What this does not finish

  A joined member's *agent* still cannot read history. `rooms/keys/open` resolves
  from the chain the member's VTA accrued by applying commits, and a joiner's is
  empty; no task delivers rungs into a VTA. The mechanism, the storage and the
  wire all exist — what is missing is the leg from a member's client into their
  own VTA, which needs another spec round. Recorded in the design note §12.2 and
  the operator guide rather than left implied by a passing demo.



### Fixed

- **rooms**: Make the retention policy govern something ([#1318](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1318))

`RetentionPolicy` shipped in #1300 as a field that was set and never read, and
  `links_epochs()` was defined and never called. A room declared `FromJoin` would
  have had rungs stored for it anyway — the policy was documentation.

  ## The default was also wrong

  It defaulted to `FromJoin`, reasoning that a room stored before the chain
  existed "actually has no links". That confuses what a room *has* with what it
  will *do*. A pre-chain room holds no rungs and never can for the epochs it has
  already left behind — but it can chain from here, and because this policy is
  immutable, defaulting it the other way would condemn every legacy room to keep
  losing its history at every membership change. Which is the defect the chain
  exists to fix.

  So the default is `Chained`, and its unreachable early epochs are a fact about
  its past rather than a policy about its future.

  ## Enforced, not dropped

  Both hosts now refuse a rung for a room that does not chain, rather than
  silently discarding it. Storing it would give the room a chain it declared it
  would not have; discarding it quietly would let a client believe history was
  being retained when it was not.

  `FromJoin` is not reachable over the wire — `rooms/create` has no member for it
  until that spec lands — which is exactly why the guard is worth a test now. An
  unreachable branch is the kind that rots, and this one was inert code until the
  test existed. The room-host test writes the room straight to the store, the same
  technique its succession tests use for states no handler can produce.



## [0.1.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.1.1...vti-rooms-v0.1.2) — 2026-09-07


### Fixed

- **rooms**: Authorize registering a room, which nothing did ([#1274](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1274))

`rooms/create/0.1` was the one verb neither host authorized. The document's
  proof was never verified on that path and the signer was never compared to
  `ownerDid`, so anyone who could reach the endpoint could register a room row
  naming any party as its owner - filling a host's store with rooms attributed
  to people who never agreed to own them, and taking identifiers from under
  their real owners. Every other verb verifies the proof and the authority
  chain; this one fell through because it is the one operation no chain can
  authorize, and the check it needed instead was never written.

  Create cannot be authorized by a chain: at the moment it runs the room has
  issued nothing, so no credential in the world speaks for it. What a host does
  have is the proof on the request, and that is what makes `ownerDid` a fact
  rather than a field anyone can fill with anyone. So the presenter must be the
  party they name as owner, and the room is then written from the authorization
  rather than from the payload.

  The decision lives in `vti_rooms::authz::authorize_create`, beside the chain
  authorization it complements, because a room host and a VTC disagreeing about
  who may register a room is exactly the class of drift that crate exists to
  prevent. It returns an `AuthorizedCreate` with no public constructor, so a
  handler that skips the check does not compile - the same typestate the rest
  of the family uses.

  What this deliberately does not do is prove control of the identifier. A
  party can still register a `roomId` they do not control while naming
  themselves owner, denying that id to its real owner on that host. The row
  confers nothing - every later verb needs credentials the real room issued -
  so it is a nuisance rather than a takeover, and bounding it is quota and
  access control, which is the availability row of the trust model. Proving
  control would mean the room signing its own registration, which would exclude
  every owner whose room key cannot sign a request document.

  Behaviour change for any caller that relayed a registration on an owner's
  behalf: there were none in the workspace, and the two hosts, their tests and
  the `data_room` example all already signed as the owner.



## [0.1.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-rooms-v0.1.0...vti-rooms-v0.1.1) — 2026-09-07

