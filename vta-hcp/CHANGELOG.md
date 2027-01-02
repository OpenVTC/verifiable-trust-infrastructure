# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.29.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.29.0...vta-hcp-v0.29.1) — 2027-01-02


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.28.0...vta-hcp-v0.29.0) — 2027-01-02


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

- **hcp**: The Management Client list follows a listed key's rotation ([#3695](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3695))

A phone named as the person's Management Client by the owner code it first
  shows stopped being it as soon as it connected: the wallet swaps that
  temporary did:key for a key it keeps, `acl/swap-key` moved the ACL entry,
  and the list went on naming a DID that was no longer an administrator. The
  next grant request dropped it and, with two unrestricted admins, was
  refused as `subject-unavailable`.

  A rotation is a change of name, not of authority (VTI-CLT-025), so the
  list now follows it. The new DID takes the old one's place, and is the
  primary where the old one was. The old key could already do as much by
  itself at once, by adding the new key and removing its own.

  - Only a rotation counts, read from the ACL's own `moved-to` row, which now
    says whether it is one. An entry that replaces another
    (`record_replacement`) and a DID granted afresh are not followed, nor is
    a move recorded before this change.
  - A pending removal of the old key stays pending against the new one with
    its times, and a pending compromise mark reaches both (VTI-HCP-022, 024).
    A key marked compromised, or that is no unrestricted admin, gains nothing.
  - Under `[hcp] management_client` nothing changes (VTI-HCP-023); a
    configured DID that rotates is logged as a warning.
  - The change is audited first, `rotated`, or not made (VTI-HCP-026).

  The ACL and the list are separate keyspaces, so every path that writes the
  list has it follow first: the swap, a grant request, governance, `set`, and
  the sweep with its pass at boot. A process that ends between the two
  finishes there, and no writer drops a key for having moved.

  A list that lost its key to a swap before this change is not repaired: name
  the Management Client once more.

- **hcp-client**: A refusal counts only when the VTA signed it ([#3660](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3660))

* fix(hcp-client): a refusal counts only when the VTA signed it

  The client checked who sent a refusal, not whether the VTA had signed it. A
  refusal without a valid proof by the VTA, or one that names another recipient,
  now changes nothing: the call fails with `UnexpectedReply` and the request
  counts as unanswered. One valid proof is enough, as for every other reply.

  Where a key's acknowledgement and its refusal of a removal notice arrive
  together, the first one recorded stands.



## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.27.0...vta-hcp-v0.28.0) — 2026-12-31


### Fixed

- **vta-hcp**: A revision keeps what the person changed while a credential was checked

An entry is compared as a whole once the credential of a revision is verified.
  If the person changed it meanwhile, a new category or narrower purposes for
  example, the revision is refused with `hcp:versionConflict` and nothing is
  changed; the client reads the entry again and sends its revision once more.
  The grant is asked about the categories the entry has by then, so that a
  standing rule on a new one counts.
- **vta-hcp**: Ask about the sender and the grant again once a credential is verified

An entry that carries a credential waits for the credential's issuer and for
  who serves its status. Before it is recorded and stored, its sender is asked
  about again, and so is the grant: held, not ended, with the access it was
  checked with, and no standing rule against it. A Management Client must still
  be on the list. An entry without a credential waits for nobody and is written
  as before.

  The spine says how the sender stands with the new `HcpCtx::with_standing`;
  without it a write that has to ask is refused.


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.26.0...vta-hcp-v0.27.0) — 2026-12-30


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.24.0...vta-hcp-v0.26.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.23.0...vta-hcp-v0.24.0) — 2026-12-27


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.22.0...vta-hcp-v0.23.0) — 2026-12-26


## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.21.0...vta-hcp-v0.22.0) — 2026-12-23


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.20.0...vta-hcp-v0.21.0) — 2026-12-20


## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.18.0...vta-hcp-v0.20.0) — 2026-12-18


### Build & CI

- **deps**: Trust-tasks-rs 0.48, trust-tasks-build 0.5, messaging-sdk 0.58 and tdk 0.60 ([#3403](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3403))

* build(deps)!: trust-tasks-rs 0.48, trust-tasks-build 0.5, messaging-sdk 0.58 and tdk 0.60

  Move the workspace to the trust-tasks-rs 0.48 generation:

  - affinidi-tdk 0.60 and affinidi-messaging-sdk 0.58
  - trust-tasks-rs 0.48, with its siblings on the same generation:
    trust-tasks-capability-client 0.48, trust-tasks-https 0.49,
    trust-tasks-didcomm 0.50, trust-tasks-tsp 0.50 (trust-tasks-proof 0.50
    follows through them)
  - trust-tasks-build 0.5



## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.17.0...vta-hcp-v0.18.0) — 2026-12-17


## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.16.0...vta-hcp-v0.17.0) — 2026-12-17


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.15.0...vta-hcp-v0.16.0) — 2026-12-16


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.14.0...vta-hcp-v0.15.0) — 2026-12-15


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.13.0...vta-hcp-v0.14.0) — 2026-12-14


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



## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.12.0...vta-hcp-v0.13.0) — 2026-12-13


### Added

- **hcp**: Serve management-client and fetch-request 0.2 for 4,096-character DIDs ([#3261](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3261))

Pins hcp/management-client/{get,set,removal-notice}/0.2 and
  hcp/grants/fetch-request/0.2 (trust-tasks-tf #1543, under #1541). Each is
  its 0.1 with every DID (`did`, the key lists, `sitePeerDid`) bounded at
  4,096 characters rather than 2,048, so an ML-DSA-65 or -87 `did:key` can
  be a Management Client key or a site's peer DID. Error codes are unchanged.

  The VTA serves get, set and fetch-request (leg A) at 0.1 and 0.2 through
  the same handlers; the spine checks each request against the version it
  asked. get and set at 0.1 check their answer against 0.1's response schema
  and, if a listed key is longer than 0.1 carries, refuse with taskFailed
  naming 0.2 rather than leave the key out, which would misreport who
  governs. A removal notice is sent at 0.1, which every Management Client
  reads, unless it names a DID only 0.2 carries; both acknowledgements are
  accepted. Leg B of the one-scan start stays at 0.1: its payload carries no
  DID and every site serves it.

  `managementClientNotConfigured`'s `details.setWith` now names set/0.2.

  Breaking (vta-sdk, vta-hcp): the SDK's management-client and
  fetch-request methods return the 0.2 generated types, and vta-hcp's
  `wire::management_client_{get,set}` re-exports move to 0.2. The SDK asks
  0.2 first and asks 0.1 once on unsupportedType from an older VTA.



## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.11.0...vta-hcp-v0.12.0) — 2026-12-12


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.10.0...vta-hcp-v0.11.0) — 2026-12-08


### Added

- **hcp**: Tell the person's Management Client keys of each removal event ([#3138](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3138))

The VTA tells the person's Management Client keys and the target of each removal event (requested, held, resumed, cancelled, applied, lapsed) with hcp/management-client/removal-notice/0.1 (trustoverip/dtgwg-trust-tasks-tf#1512): best effort, a stable noticeId, TSP then DIDComm with the reconnect resend, re-queued by the sweep for 24 hours, settled only by the recipient's acknowledgement.



### Documentation

- **hcp**: Bring the HCP plan, task list and design note up to date ([#3108](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3108))

Brings hcp-plan.md, hcp-tasks.md, hcp.md and feature-flags.md up to date with what is on main (C9, the Management Client and its keys, one-scan, context sources, the one store and its migration, VC Evidence and the status re-check, vta-hcp-client, the TSP and stack fixes), with every undecided item still marked open; and corrects the served count and import's evidence rule.



### Fixed

- **hcp**: Hold Management Client removals under config; notListed under none ([#3119](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3119))

Hold Management Client removals while [hcp] management_client names it, with a fresh delay once it no longer does; answer notListed for remove, primary and cancelRemoval where no list is in effect (trustoverip/dtgwg-trust-tasks-tf#1511).



### Security

- **hcp**: Cap the live entries one Context Client creates per context ([#3132](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3132))

A Context Client may hold at most [hcp] max_entries_per_client live HCP entries it created in one context (default 10000); a create past it is refused unavailable with retryAfter, counted under the one namespace lock.



## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.9.0...vta-hcp-v0.10.0) — 2026-12-06


### Fixed

- **hcp**: Box the spine's large futures so the hcp tests keep stack headroom ([#3097](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3097))

Boxes the largest futures on the Trust Task spine and the HCP request path so their state lives on the heap: the document once before dispatch_typed's match, accept_from_proven_sender's body, dispatch_claimed's call sites and policy gate, the hcp refusal recorder and consent push, and vta-hcp's request_grant steps. hcp_a_compromised_keys_writes_are_withheld_until_confirmed now needs about 616 KiB of stack, down from about 2003 KiB. Behaviour is unchanged.

- **hcp**: Refuse control characters in key-forming ids and name ids in row values ([#3077](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3077))

Refuse NUL and ASCII control characters where HCP ids form store keys (threadId, requestThreadId, imported and governed entry ids), name each entry in the erased:, consent: and hcp-transfer: row values with a key fallback for older rows, and run vta-hcp's tests under the key-layout census.



## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.8.0...vta-hcp-v0.9.0) — 2026-12-06


### Added

- **vta-sdk**: Require a proof under every published attestation algorithm (VTI-KEY-222) ([#3066](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3066))

* feat(vta-sdk)!: require a proof under every published attestation algorithm (VTI-KEY-222)

  Where a signer's DID document binds attestation keys of more than one
  algorithm, verify_proof_set now requires a verifying proof under each
  one whose cryptosuite this build implements. A hybrid Ed25519 +
  ML-DSA-44 set with either proof stripped is refused, although the
  remaining proof verifies.

  PurposeVmResolver gains a required `published_key_types` method (the
  breaking change): TrustTaskVmResolver reads it from the resolved DID
  document (did:key publishes one algorithm), and the vault, VTC and
  witness resolvers delegate to it. A single-algorithm signer is
  unaffected.

- **hcp**: HCP reads and writes the person's context through the one store ([#3051](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3051))

* feat(hcp)!: HCP reads and writes the person's context through the one store

  Phase 2 of docs/05-design-notes/hcp-memory-one-store.md. An HCP entry is a
  memory item of the source context with HCP's metadata in a sidecar in the
  memory keyspace, written in one batch under the namespace lock vta/memory
  takes. vta-hcp gains the EntryBackend seam behind the same HcpStores methods;
  vta-service's OneStore implements it, and vta/memory writes into a source go
  through the same path (an overwrite is a new HCP version, a delete a
  withdrawal). Categories freeze when an item becomes an entry; a vta/memory
  write by anyone but a Management Client key in effect is model-inferred and
  withheld from every Context Client and from export, marked for the
  Management Client in record.metadata.hiddenFromContextClients. A create with
  no source is permissionDenied. Entries in hcp_entries are still served until
  phase 3 migrates them.

- **hcp**: Re-check VC Evidence status before disclosure, credential states and import (H3) ([#3063](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3063))

HCP 14.7, 14.6, 5.4.3 on top of the H3 ingest verifier:

  - Every status list goes into one bounded process-wide cache. A disclosure to
    a Context Client (query and get) reads only that cache, never fetching, and
    withholds an entry whose lists are not cached within the policy's
    credential_status_interval ([hcp] credential_status_interval_secs, 60 to
    86400, default 3600; out of range refuses to start).
  - The HCP sweep re-reads each list in use at half the interval and moves
    entries to revoked (terminal for the sweep) or suspended and back, flipping
    revoked or suspended supporting credentials to failed. Each change records
    the new context.credentialStatus event before its compare-and-set. A revoked
    or suspended entry is left by the issuer's revision only with a new
    credential.
  - An active entry whose credential has expired reads expired to the
    Management Client and is kept from get as well as query.
  - Import re-verifies every credential; a failed content credential is rejected
    as credential invalid.
  - The vault's status-list resolver refuses a list credential outside its own
    validity period.

- **hcp**: Verify VC Evidence credentials on entry create and revise (H3) ([#3040](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3040))

* feat(hcp): verify VC Evidence credentials on entry create and revise (H3)

  The VC Evidence Profile's ingest (HCP 14.5-14.8). hcp/entries/create and
  hcp/entries/revise accept `evidence`. A content credential makes the entry
  issuer-attested and is accepted only from a Context Client authenticated as
  its issuer (HCP 3.7, 14.6), only once verified: an embedded
  eddsa-rdfc-2022 Data Integrity proof by the issuer DID's assertionMethod key
  (VTI-KEY-022), JSON-LD contexts pinned to the bundled VCDM 2.0 and Data
  Integrity 2.0 contexts (never fetched), its validity period, and a Bitstring
  Status List entry through the vault's hardened status-list resolver.
  Otherwise hcp:credentialInvalid naming the check, and nothing is stored.
  Supporting credentials are verified and kept as verified or failed. The
  provider sets each item's verification, a verified content credential records
  the entry cryptographically-verified with assertedBy the issuer, and evidence
  is disclosed under the grant. A revision replaces evidence whole.

  Uses existing workspace dependencies only (affinidi-data-integrity,
  affinidi-secrets-resolver, affinidi-status-list). Tested against the W3C
  vc-di-eddsa B.1 vector; adds fuzz_hcp_vc_evidence. Disclosure-time status,
  resting states, import re-verification and attestation authorizations
  remain, so the profile is not claimed.

- **hcp**: Keyring follow-ups: unverified requesting party in consent, configurable C9 windows, idempotent key sweep, revoke on unknownRequest, per-grant relinquish budget ([#3045](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3045))

- Consent: with no Client Operator configured, the hcpClient summary names
    the request's requestingParty, marked as stated by the agent and not
    verified; detail carries requestingParty and requestingPartyVerified=false.
  - [hcp] election_window_secs (60..=3600) and renewal_horizon_days (1..=365),
    refused at boot outside range; defaults unchanged.
  - pnm hcp: one shared print_json_or_human helper for --json output.
  - Management Client: writers serialised in-process; apply_due never
    re-audits a removal it already audited with the same outcome. Key history
    pruning documented as not safely possible here.
  - hcp/grants/issued:unknownRequest: the provider revokes the unused grant
    through the one revocation path ([#3030](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3030)).
  - hcp/grants/relinquish with a verifying token is budgeted per grant, never
    to the shared unauthenticated budget (question 62, trust-tasks-tf #1481).



## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.7.0...vta-hcp-v0.8.0) — 2026-12-05


### Added

- **hcp**: Management Client keys for several devices, with delayed removal ([#3034](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3034))

* feat(hcp)!: Management Client keys for several devices (trust-tasks-tf #1505)

  The Management Client becomes an ordered list of up to 8 keys with one
  primary. hcp/management-client/set gains action (set|add|remove|primary)
  and compromised/compromisedSince on remove, with tooManyKeys, notListed
  and lastKey; get reports keys, maxKeys and formerKeys.

  Any listed key governs, mints and presents a Management Client token,
  asks hcp/grants/fetch-request and answers the HCP task-consent decision;
  a held request is put to the primary. The stored record keeps a key
  history, never deleted, that decides provenance: a write by a key marked
  compromised from before it is withheld from Context Clients until the
  person confirms it from a sound key. The person's subject.id derives
  from the first key stored, so it is one id whichever key acts. A record
  holding one stored DID is read as a one-key list.

  pnm hcp management-client gains add, remove [--compromised [--since]]
  and primary; the SDK gains the matching calls. Both specs re-pinned.

- **hcp**: Context sources set/get 0.1; memory list 0.4 and get 0.3 name the writer ([#3031](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3031))

* feat(hcp): context sources set/get 0.1; memory list 0.4 and get 0.3 name the writer

  Serves dtgwg-trust-tasks-tf #1503 and #1504.

  - vta/memory/list 0.4 and get 0.3 return each item's read-only writer:
    the stored writer DID of that version, or null when none was recorded.
    A put carrying writer fails the closed schema; a writer in ext is
    ignored. Older versions are unchanged.
  - hcp/context-sources/set 0.1: only the Management Client in effect sets
    the person's HCP context over agent memory (one source). The checks run
    in the spec's order: tooManySources, unknownContext, invalidMap
    (duplicatePrefix, prefixExcluded, fallbackExcluded, with excludedPrefix
    and excludedBy), categoryNotAccepted. A changed setting is audited
    first, failing closed, then stored in one backed-up row with the signed
    request. Switching contexts deletes nothing.
  - hcp/context-sources/get 0.1: the Management Client or any proven admin
    reads the setting, maxSources and providerExcludedPrefixes.
  - Provider exclusions: credential/ is always kept out of HCP. Classification
    applies it first and fails closed, and a set mapping a prefix under it is
    refused prefixExcluded, excludedBy provider.
  - vta_hcp::context_sources holds the checks, longest-prefix classification,
    created-entry keys and provenance; operations::hcp::context_items is the
    classified, writer-attributed view HCP reads will build on.
  - SDK methods, census lists, retry classes, conformance witnesses, design
    note and CLAUDE.md updates.

- **hcp**: One-scan grant request (fetch-request 0.1, issued 0.1) ([#3030](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3030))

* feat(hcp)!: one-scan grant request (fetch-request 0.1, issued 0.1)

  The Management Client asks the VTA to fetch a site's signed
  hcp/grants/request (leg A); the VTA fetches it over the outbound path
  (leg B), verifies it over the document as received, holds it for the
  person's consent, and on approval pushes the grant to the site as
  hcp/grants/issued through the push engine (questions 77 and 78).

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

- **hcp**: Persistent grants by election, and renewal (C9) ([#3022](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3022))

* feat(hcp)!: persistent grants by election, and renewal (C9)

  Implements the hcp/grants/request 0.2, hcp/grants/elect 0.1 and
  hcp/grants/renew 0.1 pins (HCP 6.1.4, 13.4, 13.6).

  - A request asking for a persistent grant tells the person when the
    election closes: task-consent/request carries
    ext["vnd.trusttasks.hcp-carriage"].electBy (the hold's expiry plus the
    policy election window, 5 minutes by default).
  - Approving such a request issues nothing: the hold awaits the election.
    hcp/grants/elect, from the Management Client, issues the grant once,
    persistent or temporary; a second election is alreadyElected and one
    after electBy electionClosed, both naming the grant in details. Past
    electBy the grant is issued temporary with election none.
  - hcp/grants/request/0.2 answers with election (persistent, declined or
    none); 0.1 is still served, answering as before.
  - hcp/grants/renew issues a new 24 h token under a persistent grant to the
    client it was issued to, proven by its signature and presenting no token.
    Any other client is permissionDenied, recorded as a denied issuance;
    then grantRevoked, grantExpired and renewalLapsed (policy
    renewal_horizon, 30 days by default, at most a year), none retryable.
    The renewal is recorded before the token is minted.
  - Audit: hcp.grant.issued gains election and electionModality.
  - vta-sdk: hcp_grants_request sends request 0.2 and hcp_entries_create
    sends create 0.2 (a required purpose); new hcp_grants_elect and
    hcp_grants_renew; the three tasks are catalogued and classified for
    retry (request and renew retry-safe, elect keyed).
  - vta-mcp: requests are 0.2, and a persistent grant's token is renewed
    before a query once it has under a minute left; a refused renewal ends
    the handle.
  - The MCP guard classifies elect as sensitive and renew as mutating.



## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.6.1...vta-hcp-v0.7.0) — 2026-12-04


### Fixed

- **hcp**: The client team's A4/A6 review against HCP 324c4ee ([#2897](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2897)) ([#3012](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3012))

Every item of the client team's review of A4 and A6, checked against
  HCP 2.0-draft-3 at 324c4ee:

  - usableUntil is worked out per grant (HCP 6.2.4, 7.6, 8.6): a delivered
    notice ends only the copies disclosed under its own grant, and an
    abandoned notice no longer revives copies a delivered one ended.
  - A Context Client's person-declared write is recorded `unverified`
    (HCP 3.7), in `standing` and `assertedBy`; the person's own stays
    `authenticated`, an import keeps the exporting provider's assurance.
  - A row whose actor a redaction erased keeps its initiator's role and is
    named `redacted`, never shown as the provider's own act (HCP 3.9, 8.2);
    a client's relinquishment is marked so it is told apart from a revoke.
  - Every event concerning a grant names `authorizingPrincipal` and
    `requestingParty` from the grant (HCP 3.9, 3.4).
  - `data` carries HCP 8.2's members: context.created `version`,
    context.read `maxEntries` and `directives` (directive ids),
    grant.issued `access` (purposes by code only, VTI-AUD-005), `grantType`
    and `expiresAt`, context.shared `entries` (by id) and `purpose`,
    context.imported `outcomes` (`entries` kept as an alias).
  - An entry's `assertion.validUntil` applies first to its `useUntil`
    (HCP 7.6 item 1), per entry, on query, get, create and revise.
  - A retrieval that disclosed nothing counts toward no summary member.
  - The query and get responses are built before `context.read` is
    recorded, so the log holds no disclosure that could not be sent.
  - A client's create records its copy's `useUntil` on context.created, so
    `lastUseUntil` and the summary count it (found while fixing item 1).
  - The VTA warns at startup when `[hcp.client_operator]` is unset
    (HCP 3.2.8).
  - `audit/verify` is run over a chain holding the hcp.* and audit.read
    rows (VTI-AUD-005, VTI-AUD-006).

  Item 9 was fixed by #2905. Item 11 is kept as designed and documented:
  the provider's relevance criteria are the grant's categories, the purpose
  and validity; a zero lexical score means no shared word, not irrelevance.



## [0.6.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.6.0...vta-hcp-v0.6.1) — 2026-12-03


### Added

- **hcp**: Serve HCP 324c4ee's create 0.2, revise and withdraw 0.3, import 0.2 ([#3008](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3008))

The VTA side of dtgwg-trust-tasks-tf #1492. A required write purpose,
  checked against a client's grant (HCP 6.1.5.2) and recorded for the
  Management Client (question 70); the completion-only result (HCP 5.6),
  including a redelivered create or revise at or after its useUntil, at
  create's own redelivery path and the spine's duplicate-execution record
  (question 71). Import 0.2 is 0.1 read both ways; chunked finalize stages a
  valid 0.2 result. The superseded versions are served unchanged.



## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.5.0...vta-hcp-v0.6.0) — 2026-12-03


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

- **hcp**: A listed grant names the request it was approved from ([#3003](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3003))


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.4.0...vta-hcp-v0.5.0) — 2026-12-02


### Added

- **hcp**: Grant.issued names the request it was approved from ([#2998](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2998))

A Management Client could not tell which grant an approval produced: neither
  the consent request nor grant.issued named the other, so Keyring matched by
  client and a time window and refused when two approvals overlapped.

  grant.issued now records the held request's threadId (requestThreadId in
  hcp/audit/read's data; HCP 8.2 lets a provider add members). That thread is
  the consent request's parentThreadId, so each approval matches its grant
  exactly. The generated Grant type keeps no added members, so hcp/grants/list
  cannot carry it until the suite adds it.

- **hcp**: Serve hcp/import for the Management Client ([#2997](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2997))

* feat(hcp)!: serve hcp/import for the Management Client

  The Management Client loads an HCP export into the person's instance
  (HCP 5.4.3), the counterpart of hcp/export ([#2979](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2979)), pulled forward from V2.

  - Management Client only: DID-proven with no token, or a Management Client
    token; a Context Client's token and a caller without the admin role are
    permissionDenied.
  - The whole export is read first, from the payload as received: a standing
    rule with neither operators nor requires refuses the import with
    malformedRequest and nothing written.
  - One outcome per entry: a deleted entry (never reinstated) and an exact
    duplicate are skipped; an id held with other content (never overwritten),
    or an entry this VTA does not accept (entry 2.0, person-declared, no
    evidence or relationships, and a record that renders as a complete Entry),
    is rejected; the rest are imported with their version, assertion and
    exported provenance (EntryAuthorRecord::Imported).
  - categoryMap replacements record context.recategorized; standing rules and
    directives are applied as the person's own under their own ids (rule.set,
    directive.set), and a rule may end a grant as hcp/rules/set does.
  - context.imported lists each entry's id and outcome; every event is recorded
    before anything is written, failing closed. A dry run records and writes
    nothing.

  Breaking for vta-hcp: HcpEventKind::ContextImported changes the type of
  HcpEventKind::ALL. HcpProvider::import has a default; EntryAuthorRecord and
  HcpEvent are #[non_exhaustive].

- **hcp**: Serve hcp/rules/{set,list,remove} and enforce standing rules ([#2992](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2992))

The Management Client sets, lists and removes standing rules (HCP 6.3), by
  its proof alone or with a Management Client token; a Context Client's token
  is permissionDenied. ruleId, effect, setBy and createdAt are the provider's;
  rule.set and rule.removed are recorded before the change, failing closed; an
  unknown or removed ruleId is permissionDenied (question 27).

  A rule binds from the moment it is set: the per-request check refuses a named
  category it denies the grant's Client Operator and drops denied ones from a
  query naming none; an entry any category of which is denied is withheld from
  query, get, revise and withdraw; a live grant every category of which is
  denied is revoked, grant.revoked recorded and its notice pushed. A new grant
  never reaches a denied category, the consent checklist marks each excluded
  one (HCP 6.1.6), and a request every category of which is denied is never
  issued. The export now carries the rules.

  The VTA records no client conformance claim (HCP 18.1), so a rule with
  requires applies to every client of its operators; it issues no detail
  carrying onwardSharing, so no notTo to extend. Rules live in hcp_directives
  under rule:.

  Breaking for vta-hcp: HcpEventKind::{RuleSet,RuleRemoved} change the type of
  HcpEventKind::ALL.

- **hcp**: Serve hcp/grants/list and hcp/directives/{list,remove} ([#2991](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2991))

Pulled forward from V2 for Keyring, the Management Client.

  hcp/grants/list/0.1 (HCP 9.4.6): the Management Client, DID-proven with no
  token or with a Management Client token, is listed the person's grants with
  the status asked for (active when none is), each with its status now
  (revoked once tombstoned, expired past expiresAt), paged by an opaque cursor
  bound to the status. A Context Client presenting its own token is listed its
  own grant alone, delegation withheld (the suite's question 19), so the agent
  is admitted to this task beside its others. Reading a list records no event.

  hcp/directives/list/0.1 and hcp/directives/remove/0.1 (HCP 6.4, 9.4.15):
  governance, the Management Client's. The list is every directive held,
  oldest first. A removal records directive.removed (id, action, effect,
  categories, operators, setBy; never the text) before the directive is
  forgotten, failing closed; an unknown or already-removed directiveId is
  permissionDenied (question 27).

  Breaking for vta-hcp: HcpEventKind::DirectiveRemoved changes the type of
  HcpEventKind::ALL. The new HcpProvider methods have defaults and
  NotPermittedCause (non_exhaustive) gains UnknownDirective.

- **hcp**: Serve hcp/entries/{hard-delete,confirm,set-categories,restrict-purposes} for the Management Client ([#2990](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2990))

* feat(hcp)!: serve hcp/entries/{hard-delete,confirm,set-categories,restrict-purposes} for the Management Client

  Pulled forward from V2 so Keyring can govern an entry it names by entryId:

  - hard-delete (HCP 5.4.2): erases the entry and every version in one
    compare-and-set batch; nothing returns it again (get, query, export); a
    second hard delete is the same permissionDenied as an unknown entry.
  - confirm (HCP 3.8, 4.7.3): appends a confirmation record (the person's own
    subject.id as confirmedBy) to the current version; rejected sets the entry
    deleted, confirmed sets it active; a Context Client's disclosure carries the
    standing; a revision starts with none.
  - set-categories (HCP 4.2.1, 4.5): replaces the categories whole; the grants
    that reach the entry follow at once.
  - restrict-purposes (HCP 4.2.6, 9.4.10): sets or removes the person's
    narrowing (an empty list permits nothing, null removes it), honoured with
    the asserter's list by query and get, and kept by a revision.

  None of the three makes a new version; a stale expectedVersion is
  hcp:versionConflict after the authorization checks. Each records
  context.hardDeleted, context.confirmed, context.recategorized or
  context.restricted before the change, failing closed. Governance: Keyring,
  DID-proven with no token or with a management token; a Context Client's
  token, a caller without the admin role and the agent are permissionDenied.

  Breaking for vta-hcp: four HcpEventKind variants change the type of
  HcpEventKind::ALL, and EntryRecord gains confirmations and
  restricted_purposes (both default when absent, so stored rows read
  unchanged). The provider methods have defaults.



### Fixed

- **hcp**: A hard delete survives a restore and a redelivery ([#2996](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2996))

* fix(hcp): a hard delete survives a restore and a redelivery

  HCP 5.4.2: a hard delete is permanent and the entry is never returned again,
  by any operation. Two ways it came back, both recorded as divergences in
  hcp.md §12 by #2990:

  - A restore of a backup taken before the delete brought the entry back. The
    delete now writes an `erased:<entryId>` marker (id only) in the same batch as
    the erasure. A restore carries every marker id across its wipe in
    `bootstrap` (the one keyspace it never wipes, so a crash after the wipe
    re-runs with the ids in hand) and erases each restored copy again before the
    store is read; the carry is dropped once the restore finishes.
  - The duplicate-execution record kept, for the acceptance window, responses
    that carried the entry. The delete now strips every stored hcp/* response
    that names the entry, and every stored hcp/entries/query response (which
    names entries only by a grant-scoped ref), keeping the record so nothing runs
    twice: a redelivery is absorbed with no body. hcp/export is included;
    erasure wins over its answer-the-original rule, recorded in §12.

  vti-trust-task-server gains StoreAcceptedIds::forget_responses.



## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.3.0...vta-hcp-v0.4.0) — 2026-12-02


### Added

- **hcp**: Serve hcp/entries/get/0.3, purpose optional for the Management Client ([#2982](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2982))

Pins hcp/entries/get 0.3 (dtgwg-trust-tasks-tf #1473) beside 0.1 and 0.2,
  which the re-pin marks superseded, and serves it behind `hcp`.

  - With no accessToken (the enrolled Management Client, DID-proven, by
    entryId, through `tokenless_management`), `purpose` may be left out: it is
    recorded on the context.read event when stated and never checked; absent,
    the event carries no purpose (the suite's question 60).
  - With a token, `purpose` is still required: a token request without one is
    malformedRequest (`entry_ops::PURPOSE_WITH_TOKEN`); with one, 0.3 is 0.1.
  - `HcpProvider::get_entry_managed` and `entry_ops::get_managed` take the 0.3
    payload (purpose optional); 0.1 (by a management token) and 0.2 payloads
    read as 0.3 and are answered in their own version's shape. These methods are
    unreleased since #2969, so no `!`.
  - Wiring: TASK_HCP_ENTRIES_GET_0_3, dispatch, KNOWN_FEATURE_GATED_URIS,
    agent admission, event mapping, RETRY_SAFETY (ReadOnly), a conformance
    witness, HCP_URIS and the guard's pinned count (19).
  - Docs: hcp.md (the question-60 departure from HCP 5.2.2), hcp-plan.md,
    hcp-tasks.md, the three CLAUDE.md files.



## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.2.0...vta-hcp-v0.3.0) — 2026-12-01


### Added

- **hcp**: Serve entries/{get,revise,withdraw} 0.2 for the Management Client ([#2977](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2977))

* feat(hcp): serve entries/{get,revise,withdraw} 0.2 for the Management Client

  Pins hcp/entries/{get,revise,withdraw}/0.2 beside 0.1 (dtgwg-trust-tasks-tf
  `accessToken` being optional: with none, the request is the Management
  Client's, proven by its request as the enrolled admin DID with the admin role,
  the same gate as the governance tasks (question 56). It must name the entry by
  `entryId` (a `ref` is permissionDenied), and reaches the Management Client's
  entry operations from #2969: any state, the whole Entry, `directives` null,
  the person's write under no grant, events with no client. A tokenless request
  from anyone else is permissionDenied. With a token, 0.2 is handled as 0.1.

  Keyring can now edit and delete entries without a management token, which no
  HCP operation issues. The `*_managed` provider methods take the 0.2 payloads
  (a 0.1 payload always fits them); they are unreleased since #2969, so this is
  not a break. The hcp.md §12 divergence about Keyring having no `entryId` path
  is removed.

- **hcp**: Serve hcp/export for the Management Client ([#2979](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2979))

Pulls hcp/export/0.1 (HCP 5.4.1) forward from V2 so a Management Client
  (Keyring) can find the id of every entry it reads, revises or withdraws by
  entryId. HCP keeps entries/query a Context Client operation (HCP 5.1); the
  suite's path for the Management Client to list entries is export.

  - Governance: the enrolled Management Client, DID-proven with no token or
    with a Management Client token; a Context Client's token is
    permissionDenied, and the agent is refused at the ACL (export is not on
    its zero-authority hook).
  - Content: every entry the VTA holds, in every state, with its id;
    excludeDeleted, superseded versions and the audit log only where asked,
    options always naming includeVersions and includeAudit (question 42);
    the directives; rules and delegations [] (the VTA holds neither yet).
  - Size: one document under the task's 14 MiB response bound; beyond it
    hcp/export:tooLarge, never truncated, recording nothing.
  - Audit: context.exported with the options used, recorded before the answer,
    failing closed (HCP 8.1, 8.4).
  - Repeated requests: Keyed, so a re-delivered document is answered with the
    original response and no second event.

  Breaking for vta-hcp: HcpEventKind::ContextExported changes the type of
  HcpEventKind::ALL ([Self; 10]). HcpProvider::export has a default.

- **hcp**: Management Client tokens and the Management Client's entries by entryId ([#2969](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2969))

HCP makes the capacity a property of the credentials presented (HCP 3.2.3),
  and hcp/entries/{get,revise,withdraw} require accessToken: a Management
  Client names an entry there by its id (HCP 5.2.2, 9.4.2) only by presenting
  a Management Client's credential. The VTA now keeps one (H0, hcp.md §4.4):

  - vta_hcp::management: opaque 256-bit tokens, only the SHA-256 kept in
    hcp_tokens under mgmt: (never restored), minted only for a
    ManagementAuthority, for one hour, swept with the grant tokens. Checked
    like a grant token: proof, token, binding before expiry (another VID is
    permissionDenied and a security alert, question 49), expiry
    (hcp:invalidToken), then the holder must still be the enrolled Management
    Client. A grant token is never found as one, and the reverse (HCP 6.1.9).
  - entry_ops::{get,revise,withdraw}_managed: by entryId only (a ref is
    permissionDenied), any state, the whole Entry, directives null, writes
    authored by the person under no grant, same compare-and-set and audit; a
    get is a context.read for no client, so the disclosure summary never
    counts it.
  - The spine (trust_tasks::hcp::management_by_token): the three entry tasks,
    every governance task and entries/create accept a Management Client token
    beside the proof-only path (question 56), with the admin role through
    act_scope(); a Context Client's token on governance is still refused.
    ManagementAuthority::by_management_token lets revoke and directives/set
    accept the verified token.

  No suite task issues a Management Client token (question 56: "no HCP
  operation issues a Management Client token"), so issuance is not reachable
  over the wire yet and no wire member is invented; hcp.md §12 records the gap
  and the two specification routes that close it. Provider methods have
  defaults; the new cause and record are additions.

- **hcp**: Serve the H1 context plane: entries get/revise/withdraw, grants read-own/relinquish, shares/report ([#2963](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2963))

The VTA now serves six more hcp/* 0.1 tasks behind the `hcp` feature, all
  sent by the agent client under its grant token over TSP or DIDComm, admitted
  like hcp/entries/query on the zero-authority hook (hcp-plan.md §3.4, H1).

  - Pins hcp/entries/{get,revise,withdraw}, hcp/grants/{read-own,relinquish}
    and hcp/shares/report 0.1 in vti-specs-hcp.
  - hcp/entries/get (HCP 5.2.2): one entry the client was disclosed under the
    same grant, by its `ref`, any version it has; `minimization.method` `none`;
    the directives as a list; `context.read` recorded first. A ref never given
    under the grant, a withdrawn entry, a version it lacks, or a purpose the
    entry's `permittedPurposes` exclude answer the one permissionDenied.
  - hcp/entries/revise (HCP 5.1, 5.2.4): needs `write` on every category of the
    entry; a compare-and-set writes `expectedVersion + 1` and keeps the
    replaced version whole (entry version history in hcp_entries,
    `version:<id>\0<n>`); a stale `expectedVersion` is hcp:versionConflict
    after the authorization checks and changes nothing; schema, subject and
    classification never change; the create write rules hold
    (person-declared only); `context.revised` carries the version and reason.
  - hcp/entries/withdraw (HCP 5.2.5, question 10): the entry becomes
    `deleted`, never hard-deleted; a repeat succeeds and is audited again; a
    withdrawn entry is never queried, got or revised again.
  - hcp/grants/read-own (HCP 5.2.6, question 18): the client's own grant and
    the directives that apply to it.
  - hcp/grants/relinquish (HCP 5.2.7): tombstones only the token's own grant
    (another grantId is permissionDenied), records one grant.revoked best
    effort, sends no notice; on UNCONDITIONED_URIS beside grants/revoke.
  - hcp/shares/report (HCP 5.2.8): `context.shared` recorded with `permitted`
    either way; a share no `onwardSharing` detail allowed (purpose, domains,
    notTo, every entry disclosed and active) is then permissionDenied.
  - Every caller holds a Context Client's token (the VTA issues no Management
    Client token yet), so `entryId` is permissionDenied (question 6).

  BREAKING CHANGE (vta-hcp): `HcpEventKind` gains `ContextRevised` and
  `ContextWithdrawn`, so `HcpEventKind::ALL` is now `[Self; 9]`, and
  `EntryRecord` gains `status` and `version_recorded_at` (serde defaults, so
  stored rows read unchanged). The new `HcpProvider` methods have defaults.

  Divergences recorded in hcp.md §12: a relinquishment from the agent, which
  has no standing, stays bounded by the budget for senders without standing
  (VTI-TRN-029), so it can be refused `unavailable` when throttled, against
  hcp/grants/relinquish's MUST NOT; the Management Client's `entryId` path
  waits on management tokens (H0). The HTTP carriage waits on A10.

- **hcp**: Alert the operator when a revocation notice is abandoned ([#2958](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2958))

HCP 6.2.4: a revoked grant's client that was not told is the person's to
  know (hcp/disclosures/summary, the revocation.notified row) and the
  operator's. A notice that ends abandoned, refused by the client or
  unanswered for 24 hours, now raises one alert from whichever end reached
  it: a warn! with hcp_alert = "notice_abandoned", the cause, notice, grant,
  client, attempts and the last disclosed copy's useUntil, and the counter
  hcp_notices_abandoned_total{cause}. Neither carries a token or content.

  The retry schedule itself already meets the suite (A5): a backoff doubling
  from one minute, at least five attempts in the first hour, none after 24
  hours, held by hcp_9_9_an_answered_push_makes_five_attempts_within_the_first_hour.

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



### Build & CI

- Trust-tasks 0.44, trust-tasks-build 0.3.1, affinidi-messaging-sdk 0.53, mediator 0.59 ([#2975](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2975))

Moves the workspace to trust-tasks-rs / -https / -didcomm / -tsp /
  -capability-client 0.44, trust-tasks-build 0.3.1, affinidi-tdk 0.52,
  affinidi-messaging-sdk 0.53 (affinidi-tdk-rs #1197) and the mediator 0.59
  crates (affinidi-messaging-mediator #339: test-mediator, and the admin and
  TUI crates pnm-cli takes). One trust-tasks-rs across the graph again.

  trust-tasks-build 0.3.1 reads each branch of an anyOf of objects from its own
  copy of the value and refuses a value no branch reads (trust-tasks-tf #1421).
  The managed hcp/entries/get and revise answers were read from a placeholder
  `"entry": {}` and filled in afterwards; that placeholder is now refused, so
  each answer is read once with its Entry in place. The SDK now reads a whole
  Entry from hcp/entries/{create,get,revise,query}.

  The library's replay exclusion (#1423, Delivery::withhold_response) acts only
  inside its own consume pipelines. The VTA's spine keeps its own
  duplicate-execution record, and A8's wiring (response_carries_token,
  reissued_on_redelivery) already gives it the same semantics, so that stays the
  mechanism; hcp.rs and hcp-plan.md say so.

  0.44 drops the prebuilt vtc/vta spec modules; the workspace enables only
  trust-tasks-rs's validate feature and generates its own.



### Fixed

- **hcp**: A restore that ends a grant records grant.revoked ([#2968](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2968))

#2959 made a restore tombstone every grant it brought back live, so a
  revocation made after the backup survives it, but recorded no hcp.* event:
  hcp/audit/read and hcp/disclosures/summary did not show the client as
  disconnected.

  The restore runs before the VTA has an audit sink (the trail is part of
  what it replaced), so the event is recorded by the first boot that has one:
  vta_hcp::revoke::record_restore_revocations records one grant.revoked, as
  the VTA, for each grant whose tombstone names urn:openvtc:hcp:restore and
  has none in the index yet. It goes through events::record rather than the
  best-effort door: the revocation already took effect, so there is no act
  for a failed row to refuse, and record indexes a row only once the chain
  has it - a failed write stops the pass and the next boot records what is
  missing, never twice. Still no revocation notice.

- **hcp**: A restore ends every restored grant, so a later revocation survives it ([#2959](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2959))

A backup is a snapshot: a grant the person revoked after it was taken came
  back with no tombstone. No restored grant could be used (token hashes and
  holds are never restored), but its state read active, and a revocation was
  only as durable as the newest backup.

  The restore now tombstones every grant it brings back that is neither
  tombstoned nor expired (vta_hcp::revoke::end_restored_grants, run by
  operations::hcp::end_grants_after_restore before the stage is dropped, so a
  crash re-runs it; idempotent). The revoker is urn:openvtc:hcp:restore; no
  notice and no hcp.* event, since it is not the person's act and the restore
  writes its own backup.restore.applied row. The client asks again.



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-hcp-v0.1.0...vta-hcp-v0.2.0) — 2026-12-01


### Added

- **hcp**: Audit read and the disclosure summary (A6) ([#2882](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2882))

`VtaHcp` now answers `hcp/audit/read` and `hcp/disclosures/summary`
  from `vta-hcp`'s own `audit`, `disclosures` and `cursor` modules, and no
  longer delegates any method to `StubHcp` (task A6 of
  docs/05-design-notes/hcp-tasks.md). `StubHcp` stays, unchanged, as the
  clients' fakes and for tests; `VtaHcp` is now a unit struct.

  Both reads answer only the Management Client (HCP 8.3, 8.6, 6.1.9): the
  spine's governance gate builds the ManagementAuthority only for the
  enrolled admin DID with no token, so a Context Client is refused both,
  at the ACL with no entry, and with `task.refused` holding one and its
  token. Both read hcp_audit_index (the chain's projection) and append no
  HCP event (HCP 8.1); the spine records a successful read as an
  `audit.read` VTA operation (VTI-AUD-006), and records the provider's
  refusals of these two tasks (a cursor it cannot honour) as
  `task.refused`, since they have no HCP event.

- **hcp**: Entries query and create (A4) ([#2880](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2880))

* feat(hcp): entries query and create (A4)

  `VtaHcp` now answers `hcp/entries/query` and `hcp/entries/create` from
  `vta-hcp`'s own `query`, `entries` and `refs` modules instead of
  `StubHcp`'s fixtures (task A4 of docs/05-design-notes/hcp-tasks.md).

  Query (HCP 5.2.1, 7.2-7.6; the demo contract, items 2 and 5): at most
  min(maxEntries (default 5), 20) entries, never padded, only from the
  categories the per-request check allowed for the purpose (an entry whose
  permittedPurposes excludes it, or whose validUntil has passed, is not a
  candidate); ordered by a lexical match on the query text with recency
  breaking ties, ordering and never filtering; minimization.method
  `lexical` (question 58). Each entry is a Disclosure under a grant-scoped
  ref (HcpKeys::disclosure_ref), with useUntil = min(retrieval + 1 h, the
  grant's expiresAt), classified only under the categories the grant reads.
  directives is an empty list for a Context Client. context.read is
  recorded before anything is disclosed, failing closed (VTI-AUD-003), with
  each entry's id, version and useUntil, the refs and the retrievalId,
  never the query text (HCP 8.2).

  Create (HCP 5.2.3, 9.6, 15.1): person-declared only. model-inferred is
  refused malformedRequest with a message naming HCP 15.1; issuer-attested,
  a non-null confidence, evidence items and relationships are refused too,
  and classification.permittedPurposes is refused by the spine on the
  document as received (question 7). A tokenless create stays the enrolled
  Management Client's (the spine); under a token every category needs
  write access and the subject must be the grant's. Entries are version 1
  (linear, no revise in V0); the stored record keeps no accessToken;
  context.created is recorded first, failing closed. The Management Client
  gets the whole Entry, a Context Client a Disclosure. An entry's id is
  derived from its author and the writing document's id, so a re-delivered
  document gets the original ref/id and version and no second event, and
  the same id with other content is idConflict (new HcpError::IdConflict).

  HcpEvent gains entry_id, disclosed and retrieval_id (non_exhaustive,
  serde defaults, so a rebuild from older chain rows still reads them);
  OutsideGrantCause gains Subject.

  The demo's section 5 now has Keyring write the entry the agent queries
  (the transcript is re-blessed: that section, directives [] for the
  Context Client, and the ids renumbered after it). Test fixtures build the
  HCP policy with the VTA's DID, as the server does.

- **hcp**: Revoke a grant and notify the client (A5) ([#2871](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2871))

HCP V0 task A5 (docs/05-design-notes/hcp-tasks.md; hcp.md §8; decisions 8
  and 21; the suite's hcp/grants/revoke 0.1 "Repeated requests" and
  hcp/grants/revoked 0.1 "Delivery rules carried from HCP").

- **hcp**: Hold hcp/grants/request for the person's consent (A3) ([#2867](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2867))

HCP V0 task A3 (docs/05-design-notes/hcp-tasks.md; hcp.md §4.1, §5;
  decisions 3, 4, 10, 18, 19, 22; the suite's hcp/grants/request 0.1,
  "Holding while the person decides" and "After approval").

- **hcp**: Wire the hcp/* tasks into the VTA spine behind the hcp feature (A8) ([#2864](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2864))

With the `hcp` feature the spine serves the six `hcp/*` 0.1 tasks through
  `AppState.hcp` (StubHcp until A3-A6) and discovery lists them; without it
  nothing changes. `hcp/grants/revoked` gets a TASK_* constant and is not
  served; its acknowledgement is dispatched to `notice_answered`.

  - The agent client (no ACL entry) is admitted only through
    `hcp::is_context_client_task` (grants/request, entries/query, the notice
    acknowledgement), after an ACL refusal, on a zero-authority claim.
  - Governance tasks and a tokenless entries/create need an unrestricted admin
    (act_scope) and ManagementAuthority::from_enrolled_admin; a governance task
    carrying a token is permissionDenied. hcp/* over REST is permissionDenied
    (new NotPermittedCause::UnboundTransport). Token-carrying requests run
    verify_grant first.
  - HcpError reaches the wire only through HcpError::refusal: declared codes
    with their declared retryable (reject_declared_as_declared), standard
    codes through the standard path. The spine's own refusals leave rows
    through vta_hcp::events (the governance reads as task.refused).
  - No token is retained: grants/request's response is never in the
    duplicate-execution record, a re-delivered copy reaches the handler and
    gets a new token for the same grant, retry_safety never keys it, and no
    schema-error log quotes a token-carrying payload. New hcp_token_census.
  - vta_call refuses hcp/* whatever its flags (guard::never_bridged), and the
    catalog omits them (hcp.md §9.4).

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



### Documentation

- **hcp**: V0 docs with the code and the merge gate (X3, X4) ([#2877](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2877))


### Fixed

- **hcp**: Check the token's binding before its status and expiry ([#2939](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2939))

verify_grant checked a token's tombstone and expiry before the client
  binding, so a token presented from another VID answered hcp:invalidToken once
  dead and permissionDenied while live: whoever held a stolen token could tell
  whether it was still worth using. The binding now comes first (proof, token,
  grant, binding, tombstone, expiry, scope), so another VID gets
  permissionDenied whatever state the token is in, matching the suite's reference
  providers (trust-tasks-tf #1427). The owner still gets hcp:invalidToken for a
  dead token. Questions 22 and 49.

- **hcp**: Revocation.notified carries attempts and lastUseUntil ([#2935](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2935))

HCP 8.2 and 6.2.4 give the revocation.notified event's data outcome,
  attempts and lastUseUntil. The row carried the outcome only, so the person's
  app, which trust-tasks-tf #1408 (question 59) now points at this event for one
  grant's notice outcome, found neither count nor bound.

- **hcp**: The person's own subject id on a Management Client's create ([#2905](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2905))

A tokenless hcp/entries/create (the person's own write through the
  Management Client) stored whatever subject.id it was sent, asserted it as
  the person, and left the audit row naming the person only by the admin DID.

  Under HCP 3.4 each party sees the Context Subject only through its own
  pseudonym. The person's id, as the Management Client sees it, is now
  HcpKeys::pairwise_subject_id of the resolved Management Client's DID, the
  same construction every client gets (stable across restores, equal to no
  client's):

  - the entry is stored under that id, whatever subject.id was sent (ignored,
    not checked: Keyring cannot compute it and learns it from the first
    create's Entry); assertedBy and the Management Client's operator are that
    id, never the admin DID;
  - the context.created row names the person by it (HcpEvent::subject), and
    hcp/audit/read answers it as participants.authorizingPrincipal;
  - a client's create under a grant is checked exactly as before.

  The id is substituted before the re-delivery comparison, so a re-delivered
  document still gets the original answer. Verified that the answer path and
  the duplicate-execution record keep the JSON sent (trust-tasks-tf #1421):
  a re-delivered create is replayed byte for byte.

- **vta-hcp**: Re-queue unsent revocation notices, prune ended token hashes, name the leaked grant ([#2899](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2899))

* fix(vta-hcp): re-queue unsent revocation notices, prune ended token hashes, name the leaked grant

  The three findings of the HCP independent review accepted for V1
  (docs/05-design-notes/hcp-demo-contract.md §5.2).

  L5. A notice whose first attempt could not be queued (no VTA DID yet, a
  signing failure, no transport) had no push carrying it and was never
  retried. The push sweep's HCP hook (trust_tasks::hcp::requeue_notices) now
  queues again, through the same push engine, every notice still pending
  inside its 24 hours that no unsettled push carries
  (vta_hcp::notify::unsent; vti_common::trust_task_push::unsettled_threads,
  new), after a one-minute grace (policy::NOTICE_REQUEUE_AFTER) so the
  revoke's own attempt is never doubled. The engine stays the one retry
  owner; the 24 hours still run from first_attempt_at (NoticePlan gains
  gives_up_at, non_exhaustive); acknowledgement and abandonment are
  unchanged.

  I2. hcp_tokens rows were never removed. vta_hcp::check::sweep_ended_tokens,
  on operations::hcp::sweep_loop, forgets the hash of a token whose grant is
  tombstoned or not active, past expiresAt (a persistent grant's token past
  its own 24 hours), or not stored, using the check's own rules. A pruned
  token answers hcp:invalidToken, as an unknown token does.

  I1. A wrong-VID refusal's row named the presenter only. The per-request
  check's refusal row is now built by vta_hcp::check::denied_event, which
  adds the presented token's grant to a WrongClient row and its
  security_alert log line. HcpError is unchanged, so the wire answer is
  still permissionDenied with the fixed message and names no grant.

  No published type changes shape: new functions, a new const, and a field
  on the non_exhaustive NoticePlan.

- **hcp**: Sweep ended holds and tie governance to the Management Client ([#2875](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2875))

Ended holds and their consent: rows were kept in hcp_holds forever. The VTA
  now forgets a hold once no resubmission on its thread can be answered with
  anything but a refusal (hcp.md §5.2, §10; the suite's rule 6 and "After
  approval"): vta_hcp::request::remembered_until is the hold's expiry, the
  600-second window in which an approval is collected
  (policy::APPROVAL_COLLECT_WINDOW, the single-use consent grant's life, pinned
  by a test) and the one-hour resubmission window. sweep_ended_holds removes
  those holds and every consent: row whose hold is gone; vta-service runs it
  every minute (operations::hcp::sweep_loop), off the startup path.

  Governance (hcp/grants/revoke, hcp/audit/read, hcp/disclosures/summary) and a
  tokenless hcp/entries/create accepted any unrestricted admin, while a held
  request went to the one resolved Management Client. They now accept only that
  DID (hcp.md §4.4, "the enrolled admin DID"): another unrestricted admin is
  permissionDenied (NotPermitted(NotManagementClient)) with an audit row, and
  while no Management Client resolves (none configured and not exactly one
  unrestricted admin) nobody governs.



## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vta-hcp-v0.1.0) — 2026-11-28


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


