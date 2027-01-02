# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.37.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.37.0...vta-test-support-v0.37.1) — 2027-01-02


## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.36.0...vta-test-support-v0.37.0) — 2027-01-02


### Added

- **pnm-cli**: Add, retire and revoke a key of a role ([#3665](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3665))

`pnm did-mgmt role-keys add|retire|revoke`, and the client calls behind them.
  Together with a refresh at the service, `add` and `retire` replace a key of a
  service that holds its DID's keys itself. `revoke` is for a key that may have
  leaked: it publishes that claim, and its help says so.

  The VTA cannot see which key a service uses and refuses to retire one of a DID
  whose keys are held elsewhere until that is acknowledged. pnm says what to do
  first, asks whether the service already uses the new key, and sends the answer
  as the reason.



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

- **vta**: Ask before a key is added to a DID whose keys a service holds ([#3680](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3680))

* fix(vta): ask before a key is added to a DID whose keys a service holds

  vta/dids/keys/add publishes a key at once, and a service that holds the
  identity's keys does not have it (VTI-KEY-228). An operational or messaging key
  for such a DID is refused at the preview and at the apply unless the request
  acknowledges it, as a raise of its posture is (VTI-KEY-233). An apply whose
  entry is already signed is finished as before.

- Refuse a setup key without a claim window, and restore or delete a suspended entry ([#3631](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3631))

* fix: tell the operator to grant a new setup key, not the deleted one

  A DID whose entry was deleted cannot be granted again in the same scope
  (VTI-ACL-086). Three refusals during setup still advised `pnm acl delete`
  followed by `pnm acl create` for the same DID, which is refused. They now
  say to start the setup again with a new key and grant that one. A context
  reprovision to a request key that already has an entry no longer offers to
  reuse that key either.



## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.35.0...vta-test-support-v0.36.0) — 2026-12-31


## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.34.0...vta-test-support-v0.35.0) — 2026-12-30


### Added

- **vta-service**: Do not retire slots newer than the restored backup ([#3600](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3600))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.



## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.33.0...vta-test-support-v0.34.0) — 2026-12-29


### Added

- **vta-service**: Keep a record of who holds and who owns each DID's keys ([#3575](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3575))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.



### Fixed

- **auth**: A session answers only to its own token and subject

- An access token is accepted only for the subject of its session, and only
    while it is the token that session issued.
  - A login, and a refresh, store the session together with its token.
  - The assurance level is read from the session. A step-up counts only while its
    window is open.
  - A signed sign-in document must name its signer as the issuer.
  - A signed Trust Task is verified as its issuer's by default. The check that
    returns only the signer has a name that says so; the old name is deprecated.



## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.32.0...vta-test-support-v0.33.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.31.0...vta-test-support-v0.32.0) — 2026-12-27


### Added

- Receipts only to senders with standing, on messaging-sdk 0.60, affinidi-tdk 0.62 and delivery 0.4 (VTI-TRN-061) ([#3516](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3516))

Prerequisite for VTI-KEY-152 (signed-anoncrypt senders), split out by decision: this PR moves the stack and installs the receipt policy; KEY-152 builds on it.

  ## What

  `affinidi-messaging-delivery` 0.4 sends **no** delivery receipt until the node installs a `ReceiptPolicy` (VTI-TRN-061: a receipt goes only to a transport-authenticated sender holding an ACL entry or a relationship of the kind VTI-NTF-030 / NTF-034 counts, charged to its VTI-TRN-029 bound; allow-all is forbidden). Every messaging service now installs one.

  | Service | Policy | Standing |
  |---|---|---|
  | VTA main session, collector persona sessions, watch addresses | `messaging::receipt_policy::VtaReceiptPolicy` | live ACL entry by the sign-in rule (disabled/wiped device: none); membership or relationship credential in force, any context; `[notifications] accept_from`. **Not** `accept_any`. |
  | VTC | `notifications::inbox::VtcReceiptPolicy` | the NTF-034 policy: live ACL entry, acknowledged network membership, relationship in force with the community DID |
  | vta-sdk `DIDCommSession` | `PeerReceiptPolicy` | the peer node the session is for, compared as an identity |
  | VTA transient handshake | none | its only peer is the VTA itself |

  Budget (VTI-TRN-029): a sender with a live ACL entry, or (VTA) one named in `accept_from`, is answered without any lookup charge. The credential or relationship lookup for any other sender is charged to the bound of senders without standing *before* the lookup. A standing found that way is remembered for 60 s (`vti_common::standing_cache`, positive answers only, 4,096 parties at most), so a community pushing to a member's VTA is not charged to that shared bound on every receipt and strangers asking for receipts cannot starve it. The receipt itself is charged to the sender's own share. A refused charge declines the receipt.



## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.30.0...vta-test-support-v0.31.0) — 2026-12-26


## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.29.0...vta-test-support-v0.30.0) — 2026-12-23


### Added

- **vtc-service**: Watch the link to the community's VTA and say when it is down ([#3450](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3450))

The VTC watches the link to its community's VTA and says when it is down
  (slice 5, PR A). A prober checks that the VTA answers and serves
  `vta/dids/attest/0.1` to this community; the link reads reachable, unreachable,
  refusing or unknown, reported on the health diagnostics, the administrator action
  list and the dashboard, with alerts on each change of reported state.

  - Every exchange with a peer runs under one total deadline (VTI-TRN-050), owned by
    `PeerTasks::exchange_by`: selection, signing and the send are bounded by it and
    the reply wait gets the rest, so the reply-timeout path (abandon the waiter, and
    over TSP reset the relationship) always runs. A cut-off send is may-have-signed;
    a deadline spent before sending sends nothing.
  - Only a refusal of `vta/dids/attest` or of the probe makes the link refusing; a
    refusal is reported only on fresh evidence and reads unknown after 10 minutes
    without it (R6.2). Recovery is raised only on positive evidence, and its hooks
    wake the status-list publisher and the event and group-binding sweeps without
    resetting their backoff history.
  - A level-2 community whose level cannot be read is treated as level 2.



## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.28.0...vta-test-support-v0.29.0) — 2026-12-20


### Added

- **vta-cli-common**: Pnm vta tasks and cnm community tasks list and check served Trust Tasks ([#3421](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3421))

Operators had no way to confirm what a node supports before relying on a task such as `rooms/owner/retire/0.1` or `vta/dids/attest/0.1`. This adds a discovery command to both CLIs, implemented once in `vta-cli-common`.

  ## What it does

  - `pnm vta tasks` lists every Trust Task the VTA serves, grouped by family (the slug's parent, e.g. `rooms/owner`), with the versions served for each slug.
  - `pnm vta tasks --check <type>` can be repeated. A versioned query (`rooms/owner/retire/0.1`) reports served or missing. A bare slug (`rooms/owner/retire`) lists the versions served, and counts as missing only when no version is served. Any missing check exits `3` (`NOT_FOUND`); a malformed check exits `4` (`CONFIG`). Both CLIs validate checks before connecting, so the session state does not matter. A host without its scheme, or a bare version, counts as malformed.
  - Queries can be the short form or the full Type URI. A `#response` fragment and a leading `spec/` are ignored.
  - `--json`, or a stdout that is not a terminal (the existing global convention), prints `{"node","frameworkVersion","tasks":[{slug,family,versions}],"other":[]}` or `{"node","frameworkVersion","checks":[{query,typeUri,version,served,servedVersions}]}`. `other` is always present.
  - `cnm community tasks [--check …]` does the same for the community's VTC. Like `cnm audit` and `cnm access`, it signs as the profile's identity, addresses the VTC (`--vtc-did`, else the profile's), and uses the transport `--transport` picks.

  ## Discovery and authorization

  - **VTA:** the command reuses `VtaClient::supported_trust_tasks` (`trust-task-discovery/0.3`). The VTA answers any authenticated caller from its dispatch table, so `pnm vta tasks` uses the normal authenticated connection (`requires_auth` now includes it). With the HCP provider on, the VTA tells an identity its ACL does not know only the tasks that identity may invoke.
  - **VTC:** the command reuses `VtcClient::discover` (`trust-task-discovery/0.4`) and `vtc_client::supported_type_uris`. The VTC answers callers it can identify.
  - No wire types were written by hand.

  ## Operator-error pointers

  - When `pnm` gets a `VtaError::UnsupportedTaskType` (the VTA's `unsupportedType`/`unsupportedVersion`), it now prints `See which versions this VTA serves: pnm vta tasks --check <slug>`. `cnm` is unchanged, because it has no VTA-side command.
  - The refusal in `cnm rooms` for a task the VTC does not serve now points at `cnm community tasks`.

  ## Compatibility

  Additive only. The new module in `vta-cli-common` is public. The new enum variants are in the binaries' private CLI enums, so no published public enum changed.

  ## Tests

  - `vta-cli-common` `commands::tasks` (10 tests): query normalisation and refusal, catalog ordering (`0.10` after `0.9`), family grouping, list rendering, served/missing/bare-slug checks, JSON shapes, and exit codes. Plus `render` (hint wording) and `exit` (the new typed errors).
  - `vta-test-support/tests/cli_tasks.rs`: `cmd_vta_tasks` against a real `MockVta`. It lists, checks served queries in both URI forms and as a bare slug, and checks that missing queries fail with exit `3`.
  - Parse and auth tests for `pnm vta tasks` and `cnm community tasks`.

  ## Docs

  - `pnm-cli/README.md` (VTA Management)
  - `cnm-cli/README.md` (Communities)



## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.26.0...vta-test-support-v0.28.0) — 2026-12-18


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.25.0...vta-test-support-v0.26.0) — 2026-12-17


## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.24.0...vta-test-support-v0.25.0) — 2026-12-17


## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.23.0...vta-test-support-v0.24.0) — 2026-12-16


### Added

- **vta-service**: Switch the VTA to changed own key ids in process (VTI-KEY-125, VTI-KEY-147, VTI-KEY-150) ([#3340](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3340))

A running VTA switches to its own identity's changed verification-method ids
  in process, without a restart (VTI-KEY-125, VTI-KEY-147, VTI-KEY-150). The
  live ids sit in one swapped snapshot (AppState::own_keys) that every signer
  reads once per operation. The switch installs the new secrets beside the old,
  swaps the ids, retires the old material for the life of the process and
  removes it from every holder, then ends the mediator session once on its one
  socket. Retired material is refused by own_secret, the gated SDK resolver,
  sign_as_authentication and the checkpoint signer. It runs after a confirmed
  publish of an own did:webvh/did:scid rotation and after a did:webs own role
  rotation commits. A document that cannot be read strictly fails closed: every
  key it does not provably list is retired, the switch is owed, /readyz answers
  503 until a backed-off retry succeeds, and the own-rotation retry waits.



## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.22.0...vta-test-support-v0.23.0) — 2026-12-15


### Fixed

- **key-roles**: A did:scid VTA's own rotation is remote-first and completed in-process (VTI-KEY-125) ([#3298](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3298))

* fix(key-roles): a did:scid VTA's own rotation is remote-first and completed in-process (VTI-KEY-125)

  A did:scid VTA is configured as its did:scid; its records and log are
  named under the did:webvh log that carries the same SCID, and its live
  secrets are held under the did:scid's method ids.

  rotate_did_webvh_keys, the update's completion and the boot recovery
  compared the configured DID with the record's DID as strings, which
  never matched. As a result, the rotation was taken for another DID's.
  Its successors were swapped at the commit, before any publish, into the
  log's ids, which nothing signs under, so the replaced keys stayed live.
  An unconfirmed rotation was also promoted at boot unheld. #3292 made the
  completion refuse such a rotation until a restart.

  All three sites now compare own_identity_key. The completion is run as
  the configured DID: it finds the log, then locks it. It reads the log's
  published marker, staging records and published document under the
  log's DID, and signs as the did:scid.

  The swap and the completion map the log's method ids to the ids the VTA
  holds, through own_identity::live_secret_ids and as_live_secrets.
  self_secret_ids moved there from server.rs. With this mapping, the
  session end, the push re-issue and every gate reach the keys the
  signers read. The "stays refused until restart" fallback is removed.

  OWN_PUSH_REISSUE_DUE is keyed by identity. The named-material cache is
  keyed by the new KeyspaceHandle::cache_scope as well as the ticket, so
  two stores in one process never share a scan.

  The stub webvh host verifies a did:scid issuer against the log it
  serves, read under the did:scid. The new tests cover:
  - the hosted rotation, followed by an update the successor signs;
  - a lost reply: the refused key signs nothing, then the rotation is
    completed in-process;
  - a failed boot recovery, then completion in-process;
  - the id mapping and the identity-keyed re-issue.

- **vta**: Contexts/update sets only a DID the context holds ([#3293](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3293))

* fix(vta)!: contexts/update sets only a DID the context holds

  `vta/contexts/update-did/1.2` refuses an administrator's DID that the VTA
  does not hold in that context, or whose class may not be the context's
  identity (VTI-KEY-193). `vta/contexts/update/1.0` still stored any `did`
  it was sent, so `pnm contexts update <id> --did` bypassed that rule.

  A `did` sent through `contexts/update` now passes the same check
  (`require_held_identity`, shared with update-did). A refused request
  changes nothing, its other fields included. 1.0 declares only `notFound`,
  so the refusals are sent as the standard `malformedRequest` and
  `taskFailed` codes, with update-did's wording.



## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.21.0...vta-test-support-v0.22.0) — 2026-12-14


### Added

- **key-roles**: The live mediator session follows a rotation of this VTA's own keys, and no copy of it sends again (VTI-KEY-125, step 10d) ([#3284](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3284))

* feat(key-roles): the live mediator session follows a rotation of this VTA's own keys (VTI-KEY-125, step 10d)

  A rotation of this VTA's own keys (did:webs's, and the legacy
  webvh/dids/rotate-keys of its own did:webvh) takes the replaced keys out
  of every holder through own_identity::replace_own_secrets, but left the
  mediator connection authenticated by a replaced key until it next
  reconnected. A retired key is used for nothing, a session it opened
  included (VTI-KEY-125).

  replace_own_secrets now ends the live session once the replaced keys
  are gone, still under OWN_SECRETS_LOCK (OwnSecretHolders::end_sessions,
  DIDCommBridge::end_session): the session's wiring is unpublished and its
  end signal cancelled. connect_once starts that signal with the session's
  install under the same lock (DIDCommBridge::begin_session), so the
  session ended is the one installed. The supervisor's inbound loop
  (run_inbound_loop_until) returns on it and the supervisor tears the
  session down as for any ended session, stopping the old socket before it
  connects again: one socket per DID, one reconnect loop.

  A reconnect copies the own keys held then (own_identity::session_secrets):
  the successors after the did:webvh rotation; after a did:webs rotation,
  which loads none until the restart, the connect refuses rather than
  authenticate with nothing or come up unable to decrypt, retrying at the
  capped backoff until the restart.

  Across the gap sends fail fast and guaranteed sends wait in the outbox,
  as for any reconnect (R1.1); the connection state goes false with the
  socket (R6.2).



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



## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.20.0...vta-test-support-v0.21.0) — 2026-12-13


### Added

- **webvh**: Self-register with did-management/account/register/0.2 ([#3262](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3262))

* feat(webvh): self-register with did-management/account/register/0.2

  Pins did-management/account/register/0.2 (trust-tasks-tf #1552, under
  #1541): 0.1 with the request document cap raised from 64 KiB to 96 KiB and
  a HostingVoucher's DIDs and verificationMethod bounded at 4,096 / 8,192
  characters, so a log whose keys are ML-DSA, and the VTA's ML-DSA-signed
  request, fit.

  The VTA now asks 0.2 first. A host that answers `unsupportedType` ran
  nothing, so the same payload is asked once at 0.1 (narrower bounds, so
  anything 0.1 cannot carry is refused locally as any schema refusal is). 0.1's
  answer is read as 0.2's, whose schema it fits. `WebvhHostClient::call_via`
  is split so the reply can be inspected before a refusal is mapped.

  The stub host serves both versions, refuses 0.2 `unsupportedType` for one
  invite to stand in for a host that predates it, and now signs its refusals
  as it signs its answers, so the client reads them as the host's own
  (before, the wrong-invite 403 came from the unsigned-refusal guard rather
  than from `admissionRefused`).



### Fixed

- **vti-common**: Collect a missed live push on the mediator's resync signal ([#3245](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3245))

When the mediator cannot queue a live push to a connected socket it keeps
  the message in the inbox and sends the socket an unthreaded Message Pickup
  3.0 `status` reporting how many messages wait (mediator 0.52 onward,
  `deliver_live` -> `resync`). The messaging SDK hands it to the application,
  and the VTA's router, the VTC's dispatcher and the host-session services
  (witness, voting) all dropped it, so the message waited for the inbox
  watch.

  The inbox watch could not collect it either. It asked for redelivery by
  sending live-delivery-change `true`, and the mediator redelivers the
  stored inbox only when live delivery turns on: a `true` on a socket already
  live is ignored ("a client repeating it must not be able to re-dump its
  inbox each time"). So the VTI-50 catch-up asked for nothing, logged the
  backlog as frames this node cannot unpack, and a missed push waited for
  the next socket reconnect.

  - `redeliver_inbox` turns live delivery off and then on, on the one
    socket, which is what makes the mediator push the stored inbox again.
    Used by the periodic catch-up and by the resync path.
  - `InboxWatch::note_mediator_status` takes an inbound pickup status and,
    when `is_resync_signal` holds, asks `run_inbox_watch` to redeliver now.
    The signal is a hint only: it must be unthreaded (a threaded status
    answers a request of ours, the live-delivery change included), its
    transport-authenticated sender must be the profile's own configured
    mediator, `message_count` must be above zero and `recipient_did`, if
    present, must be this node's DID. Nothing else in it is used.
  - Requests coalesce (a flag and a wake-up, not a queue) and redeliveries on
    the signal are at least `RESYNC_MIN_INTERVAL` (5 s) apart, matching the
    mediator's own floor, so a burst of signals costs one redelivery and a
    congested socket cannot make the two chase each other.
  - Wired into the VTA (`messaging::service::handle_didcomm`), the VTC
    (`messaging::dispatch`) and `host_session`.

  Measured in the harness (`vta-test-support/tests/inbox_resync.rs`): a frame
  stored without its live push is collected about 6 ms after the resync
  signal. With the signal still dropped but redelivery fixed, the periodic
  check took 30 s; with the old redelivery it was not collected in 150 s.

  Follow-up for the messaging SDK: act on the unsolicited status in the
  websocket transport itself, so every SDK user collects a missed push.



## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.19.0...vta-test-support-v0.20.0) — 2026-12-12


### Added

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

- **vta**: The key-role log append and vta/dids/update/1.1 and 1.2 ([#3227](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3227))

* feat(vta): the key-role log append and vta/dids/update/1.1 and 1.2

  Key-roles plan, step 8b. Every did:webvh entry of a key-role identity
  reveals the update key the head committed, is signed by it, and commits a
  fresh routine successor (VTI-KEY-116, VTI-KEY-124). The shared step is
  operations::did_webvh::key_role_append; vta/dids/update is the first task
  over it (keys/add and upgrade follow in 8c).

  The committed key is found among the identity's own update custodian
  records by hash, never by a caller-named path or key id. The successor is
  minted pending at preview through key_custody::mint_role_key and held in a
  plan whose subject is the identity. The entry is signed at apply, after the
  plan-bound step-up is approved (VTI-KEY-180), through the signing
  chokepoint: sign_payload_bytes takes the KeyUse it checks, and
  sign_history_entry passes KeyUse::HistoryEntry so only an update key bound
  to that identity signs (VTI-KEY-113), audited before the signature leaves
  (VTI-VTA-006). Log proofs and update keys stay Ed25519 / eddsa-jcs-2022.



### Fixed

- **key-roles**: Supersede a claimed plan its identity moved past; keep an unreadable quarantined entry's keys ([#3239](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3239))

* fix(key-roles): supersede a claimed plan its identity moved past; keep an unreadable quarantined entry's keys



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



## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.18.0...vta-test-support-v0.19.0) — 2026-12-08


### Added

- **vta**: Ask for passkey attestation when enrolling a verification method (enroll-challenge 0.2) ([#3106](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3106))

The VTA verifies and records a passkey verification method's attestation
  ([#3075](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3075)), but could not ask for one: enroll-challenge 0.1's response has no
  conveyance member, so the wallet decided alone.

  vta/passkey-vms/enroll-challenge/0.2 (extends 0.1; pinned in vti-specs-vta)
  adds `attestation`, WebAuthn's AttestationConveyancePreference, to the
  response. The VTA states `[webauthn.attestation] passkey_vm` there:
  "direct" by default, "none" or "indirect" by configuration. It is what the
  relying party's own options request, and a preference only:
  finish_enrollment still verifies whatever statement comes back and enrols
  one that is weaker than asked, or none ("allow, record verified").

  0.1 is still served, superseded by 0.2 (a SUPERSEDED_TASKS row counts it
  and names the successor at document level). Its response never carries
  `attestation`: 0.1's schema is closed and its generated Response is
  deny_unknown_fields, so an older wallet would refuse the member. An older
  wallet keeps choosing its own conveyance and still enrols. The REST
  challenge route always carries the member, and the auth portal and
  examples/vta-auth-demo now pass it to navigator.credentials.create instead
  of a hard-coded "none".

- **webauthn**: Require passkey attestation per role ([#3105](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3105))

* feat(webauthn): require passkey attestation per role

  Operators can now require attested authenticators for specific passkey
  roles. The VTC reads [webauthn.attestation.require] (admin, step_up,
  member); the VTA reads [webauthn.require] (one key per ACL role). Levels
  are any (default), attested, configured and certified, with a
  configurable certification floor (L1 by default). Unknown levels fail
  config load, and so does conveyance "none" beside a requirement; a role
  with a requirement asks for direct conveyance automatically.

  Enforcement fails closed: registration, console sign-in, step-up
  (bound and passkey redeem), the install claim and member portal sign-in
  refuse a credential that does not meet its role's requirement, with one
  generic error naming only the requirement. Sign-in re-checks the stored
  record's AAGUID against the MDS blob held now, so a model revoked or a
  key compromised since registration stops qualifying. When no current
  metadata is available, the stored verified record stands, so an MDS
  outage cannot lock everyone out.

  The VTC refuses to start when an admin requirement would leave no
  administrator with a qualifying passkey, and otherwise warns with the
  count and DIDs of administrators who lack one. Passkey listings show
  whether each passkey meets its role's requirement. The reference doc
  covers config, levels, lockout and recovery.



### Fixed

- **did-webvh**: Ask the host its head before excusing a stale caller (VTI-B078) ([#3151](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3151))

An update pinned to an older versionId is excused when the local
  confirmed-published marker still names that version: the later publish
  never landed, and refusing would wedge the DID. But the marker is written
  after the publish, so a publish that landed with its marker write lost
  looks the same locally, and a caller the host has moved past was let
  through, losing an update.

  Only the host can tell the two apart. On that excused path, and only
  there, the update now reads the head the host serves (`did/info/0.1`'s
  `logSummary.latestVersionId`, from its stored log, no resolver cache):

  - at or before the caller's version, or no log: proceed, as before;
  - a later version of our chain: the caller is stale; refuse, and heal
    the marker to the host's head (Execute only);
  - a version our chain does not hold: refuse as a divergence.

  A host that cannot answer refuses the update (a retryable publish
  error) rather than excusing it. The stub hosting service answers
  `did/info` with the version last published to each slot.



## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.17.0...vta-test-support-v0.18.0) — 2026-12-06


## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.16.0...vta-test-support-v0.17.0) — 2026-12-06


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.15.0...vta-test-support-v0.16.0) — 2026-12-05


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.14.0...vta-test-support-v0.15.0) — 2026-12-04


### Build & CI

- **deps**: Re-enable the mediator-backed harnesses on mediator 0.60 ([#3014](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3014))

* build(deps): re-enable the mediator-backed harnesses on mediator 0.60

  affinidi-messaging-mediator 0.60.0 is the first release on the TDK 0.53
  generation (on vta-sdk 0.102), which closes the mediator <-> VTI cycle
  #3005 had to break. Everything it switched off under TEMP(tdk-0.53 cycle)
  comes back:

  - affinidi-messaging-test-mediator 0.60 as a workspace dependency, and the
    `transport-harness` features of vta-service, vta-test-support and
    vtc-service, and vta-mcp's `hcp-e2e`;
  - the full tests/e2e suite, room-host's carrier test, and the vtc-service
    join_didcomm, election and vetting tests gated on the harness;
  - `pnm messaging`, on mediator-admin and mediator-tui 0.60;
  - the mediator-backed CI steps and the join_didcomm soak workflow;
  - the `unexpected_cfgs` declarations that only existed for the gates.

  No TEMP(tdk-0.53 cycle) marker is left.



## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.13.0...vta-test-support-v0.14.0) — 2026-12-03


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.12.0...vta-test-support-v0.13.0) — 2026-12-03


### Build & CI

- **deps**: Move to the affinidi TDK 0.53 generation ([#3005](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3005))

* build(deps)!: move to the affinidi TDK 0.53 generation

  The workspace moves to the coordinated breaking TDK release that removed
  deprecated and dead API (affinidi-tdk-rs #1204): affinidi-tdk 0.53,
  affinidi-tdk-common 0.9, affinidi-messaging-sdk 0.54,
  affinidi-messaging-didcomm 0.17, affinidi-crypto 0.5, affinidi-did-common 0.6,
  affinidi-secrets-resolver 0.7, affinidi-data-integrity 0.10,
  affinidi-did-resolver-cache-sdk 0.10, affinidi-did-resolver-traits 0.3,
  affinidi-did-webs 0.15, agent-names 0.3, affinidi-oid4vc-core 0.2,
  affinidi-openid4vci 0.3, affinidi-openid4vp 0.2, affinidi-status-list 0.3,
  affinidi-messaging-delivery 0.3.5, affinidi-vc 0.3.4, affinidi-sd-jwt 0.2.3,
  affinidi-mdoc 0.6.4, with trust-tasks-didcomm 0.46, trust-tasks-https 0.45,
  trust-tasks-tsp 0.45, didwebvh-rs 0.8.5 and dtg-credentials 0.17.



## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.11.0...vta-test-support-v0.12.0) — 2026-12-02


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.10.0...vta-test-support-v0.11.0) — 2026-12-02


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.9.0...vta-test-support-v0.10.0) — 2026-12-01


### Fixed

- **vta-service**: Count unreadable frames from before the mediator socket opens ([#2952](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2952))

* fix(vta-service): count unreadable frames from before the mediator socket opens

  The SDK reports a frame it could not unpack on a broadcast channel, which
  reaches only the receivers that exist when it is sent. The VTA subscribed in
  run_inbound_loop, after build_messaging had opened the mediator socket, and
  the mediator flushes whatever waited for the listener as soon as the socket
  goes live: those frames were deleted by the SDK and never counted in the
  inbox health's unprocessable_seen. The VTC had the same ordering ([#2936](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2936)).

  build_messaging now creates the session's InboxWatch and starts the reporter
  right after ATM::new, before the socket opens. VtaMessaging keeps its shape.
  The reporter ends when the channel closes with the last handle on the ATM.

  vta-test-support (transport-harness) gains listener_identity, build_listener,
  send_unreadable_frames and inbox_health. tests/inbox_unprocessable.rs queues
  frames for a listener before it connects and asserts the listener
  build_messaging returns counts them; it fails on the old ordering (0 counted
  in 20 s).



## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.8.0...vta-test-support-v0.9.0) — 2026-12-01


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.7.0...vta-test-support-v0.8.0) — 2026-11-28


### Added

- **vta**: Self-register the VTA's DID with a DID hosting service and keep the account alive ([#2848](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2848))

* feat(vta): self-register the VTA's DID with a third-party DID hosting service

  Pins did-management/account/{register,renew,status,expiry-notice}/0.1 and
  server/info/0.2 (vti-specs-core) and adds the VTA side of guest
  self-registration:

  - WebvhHostClient: server_info (and an anonymous, unsigned form for a VTA
    with no identity yet), register_account (invite admission + optional
    referral, over HTTPS only), renew_account, account_status, and
    for_server_offline. The account tasks' refusal codes map to statuses an
    operator can act on. The invite halves never reach a Debug string.
  - Outbound::rest_only: a reply to an issuer whose DID does not resolve yet
    can only come back as the HTTPS response.
  - register_did_with_server takes an optional admission: with one it sends
    account/register instead of did/register, keeping the record flip,
    concurrency check and audit.
  - Setup: create_webvh gains an optional [vta_did.hosting] block. Before
    minting, setup checks the host's server/info (the domain admits invites,
    the path is under one of its prefixes, matched on whole segments); after
    minting it registers the DID, so a bad invite fails setup immediately.
  - The stub webvh host serves server/info/0.2 and account/register, renew
    and status, schema-checked; a round-trip test drives the real client.



## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.6.0...vta-test-support-v0.7.0) — 2026-11-24


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.5.0...vta-test-support-v0.6.0) — 2026-11-24


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.4.0...vta-test-support-v0.5.0) — 2026-11-24


### Build & CI

- **deps**: Affinidi-tdk 0.50 and affinidi-messaging-sdk 0.51 (trust-tasks-rs 0.41 across the SDK boundary) ([#2797](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2797))

* build(deps)!: affinidi-tdk 0.50 and affinidi-messaging-sdk 0.51 (trust-tasks-rs 0.41 across the SDK boundary)

  affinidi-messaging-sdk 0.51 and affinidi-tdk 0.50 move the messaging SDK onto
  trust-tasks-rs / trust-tasks-proof 0.41 (affinidi-tdk-rs #1189), the
  workspace's copy. Its generated Trust Task types are in the public API of
  vta-sdk and the crates that re-export it, so a consumer moves with it.

  - vta-sdk's TSP account/update document is built with
    `TrustTask::for_payload` again: the SDK's generated payload now implements
    the workspace's trust-tasks-rs `Payload` trait, so the named type URI the
    0.49 generation needed ([#2796](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2796)) is gone.
  - deny.toml: the mediator crates 0.55 (test-mediator, mediator-admin,
    mediator-tui) are now the only previous-generation crates in the graph.
    affinidi-tdk 0.49, affinidi-messaging-sdk 0.50, trust-tasks-rs and
    trust-tasks-proof 0.40 and jsonwebtoken 11 are listed only through them,
    and all drop together with mediator 0.56.



## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.3.0...vta-test-support-v0.4.0) — 2026-11-24


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.2.0...vta-test-support-v0.3.0) — 2026-11-18


### Added

- **vta**: Every DID the VTA holds through one method-neutral surface (vta/dids/*) ([#2763](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2763))

* feat(vta)!: every DID the VTA holds through one method-neutral surface (vta/dids/*)



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.1.0...vta-test-support-v0.2.0) — 2026-11-15


## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vta-test-support-v0.1.0) — 2026-11-14


### Changed

- **vta**: Decouple vta-cli-common, split key/room modules, extract vta-test-support, share reject helpers and service plumbing ([#2730](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2730))

* refactor(vta): put vta-cli-common and dialoguer behind cli-synthesis ([#2566](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2566))

  Only the `vta` binary's offline CLI modules and setup wizard use them,
  and the binary already requires `cli-synthesis`. The library — and so
  vta-enclave — no longer compiles vtc-client, ratatui, qrcode, dialoguer
  or crossterm: `cargo tree -p vta-enclave -e normal` drops from 981 to
  ~935 unique lines.

  The vti-rooms comment claimed `default-features = false` kept the host
  half out of the build; feature unification through vti-rooms-dtg (which
  verifies through `vti_rooms::authz`) turns `host` back on. Say so,
  and why it costs nothing new.


