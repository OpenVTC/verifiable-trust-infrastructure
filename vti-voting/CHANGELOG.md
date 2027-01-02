# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.23.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.23.2...vti-voting-v0.23.3) — 2027-01-02


### Fixed

- Take the new messaging release, hold approval rules for every version of a task, and bound what a service reads (#3709)

* fix: take the new messaging release, hold approval rules for every version of a task, and bound what a service reads

  This change moves `release/fig` to `affinidi-messaging-sdk` 0.51.1 and `affinidi-messaging-delivery` 0.3.6. With it come clearer limits on what a VTA and a VTC read and keep, approval rules that hold a task in all its versions, and fixes to backups, elections and rooms. The published interface of the crates stays compatible.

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
  - `pnm elections verify` compares the election with the ticket.
  - The VTA reads the DID documents of the ballot box and the trustees when it takes the ticket.
  - If a vote was sent and its receipt could not be checked yet, the VTA and `pnm` say so.

  **Rooms**
  - A room's profile whose author cannot be looked up is shown as not known yet.

  **Logs and metrics**
  - Requests are logged and counted under their route. `http_requests_total` now counts.

  ## Upgrade

  - **Did you ever rotate the seed of this VTA, and has it run without a stop since then?** If its `config.toml` has `enabled = true` under `[hardened]`, or if you cannot tell, do not stop it, not even for this update. Export a backup first (`pnm backup export`), import it into a new VTA (`pnm backup import --replace-identity`), and then stop the old one for good. The release notes have every step.
  - **Backup first.** After you have restored a backup with this version, do not go back to an older one.
  - **Order:** the mediator, the VTA, the VTC, then `pnm`, `cnm` and other clients.
  - **Elections:** update the VTA and the clients that vote together. In an election with trustees, the first vote can be refused once. The VTA says when to try again.
  - **DID documents:** one with more than 64 keys in a list, or more than 8 long ones such as post-quantum keys, is refused. Take old keys out before you update, and do not list more than that afterwards: this version does not stop you.
  - **Approval rules:** if `policy.enforcement` is on, read the section on them in the release notes before you update. A rule may now ask for an approval where it did not before.
  - **Logs and dashboards:** the field `uri=` of the request log is now `route=`, and the label `path` of the VTA's metrics holds the route. Change saved searches, alerts and dashboards.
  - **Communities, groups and contacts** whose credentials nobody deposited in the VTA: deposit the credential once, or add the party to `[notifications] accept_from`.
  - **Code that uses the crates:** run `cargo update` and build again. `affinidi-tdk` stays at 0.50.

  ## Requirements

  VTI-APV-001, VTI-APV-010, VTI-NTF-030, VTI-VOT-011, VTI-VOT-053

  ## Backport


## [0.23.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.23.1...vti-voting-v0.23.2) — 2026-11-30


## [0.23.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.23.0...vti-voting-v0.23.1) — 2026-11-27


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.20.0...vti-voting-v0.23.0) — 2026-11-24


## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.19.0...vti-voting-v0.20.0) — 2026-11-18


## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.18.0...vti-voting-v0.19.0) — 2026-11-15


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.17.0...vti-voting-v0.18.0) — 2026-11-14


### Build & CI

- Harden CI and the build: pinned toolchain, image digests, release-token checks, advisories, fuzzing, tooling lint ([#2709](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2709))

* build: pin the Rust toolchain to 1.95.0 and pass clippy 1.95 ([#2658](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2658))

  rust-toolchain.toml pins 1.95.0, the workspace rust-version and the Dockerfiles' Rust image. CI jobs install it with scripts/install-rust-toolchain.sh instead of a floating stable, so a new Rust release's lints can no longer turn main red with no code change; Dependabot proposes the next one as a PR. scripts/check-toolchain-pins.sh keeps the pin at or above the MSRV and the Dockerfiles in line.

  Clippy 1.95 is stricter than the stable CI ran in nonminimal_bool and collapsible_match: De Morgan rewrites at eleven call sites (behaviour unchanged), Option::take().map in vta-persona, and one allow on vti_voting::audit::check_order, where a match guard would fall through to later arms.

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



### Performance

- **rooms**: Indexed record reads, per-room locks, commits outside the host lock, per-election ballot boxes ([#2712](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2712))

* perf(vti-common): per-bundle chunk lock and a progress bitmap apart from the plan

  A chunked transfer's lock is striped by bundle id, so one bundle's finalize
  (a whole-file hash) no longer stalls every other transfer ([#2596](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2596)). Progress
  is a bitmap row beside the immutable plan, read from a per-process cache, so
  a chunk no longer re-reads and rewrites a plan of up to 4,096 digests ([#2597](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2597)).
  A bundle opened before the bitmap row existed keeps the progress its plan
  recorded; get_plan still returns the plan with its progress.



## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.16.0...vti-voting-v0.17.0) — 2026-11-12


### Fixed

- **voting-service**: Resolve a signer on the HTTPS door only where the box knows it ([#2676](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2676))

The HTTPS binding proves no sender, and verifying a request's proof resolves
  the DID its verification method names. Only casts were held to a did:key, so
  a signed read or trustee step could name any DID and have the box fetch it,
  per request.

  - The proof's verification method must be the issuer's before anything is
    resolved (it was compared after verifying).
  - A did:key or did:peer signer resolves with no I/O, on any binding.
  - Any other signer is resolved on the HTTPS door only when `[communities]
    allowed` names it, or the election the request names, held here, lists it
    as its community, an auditor or a trustee. Otherwise `permissionDenied`,
    before any fetch. TSP and DIDComm are unchanged: the transport proved the
    sender, which must be the issuer.
  - A community's or a trustee's request (register, close, cancel, trustee
    steps, authorize) is refused `expired` once older than the VTI acceptance
    window (VTI-OPS-024: ten minutes plus a minute's skew). Casts keep their
    current rule.



## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.9.0...vti-voting-v0.16.0) — 2026-11-04


## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.8.0...vti-voting-v0.9.0) — 2026-11-04


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.7.0...vti-voting-v0.8.0) — 2026-11-03


### Added

- **voting**: Credential rolls proven at the ticket claim, and elections shown only to whom they concern (VTI-VOT-015 – 018, VTI-VOT-025 – 029) ([#2395](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2395))

* build(specs): pin the credential-roll and election-privacy task versions

  voting/_shared/0.4 and every task carrying it (dtgwg-trust-tasks-tf #1008,
  #1010, #1011): voting/election/register/0.4, show/0.4;
  vtc/elections/create/0.5, show/0.6, list/0.5, tickets/issue/0.3;
  vta/pcs/voter/register/0.5, voter/read/0.6, vote/0.4, vote-encrypted/0.5,
  trustee/{deal,justify,keys}/0.5, enrol/0.4, read/0.4. Older versions stay
  pinned.



## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.6.1...vti-voting-v0.7.0) — 2026-11-02


### Added

- **voting**: TextReleaseThreshold may be as low as 1, disclosed below 10 (VTI-VOT-065) ([#2379](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2379))

* build(specs): pin voting/election register+show 0.3, vta/pcs voter/vote/trustee next versions, vtc/elections create 0.4 + show 0.3

  The voting/_shared/0.3 manifest lets textReleaseThreshold be as low as 1
  (VTI-VOT-065); every task carrying the manifest moves a version. The old
  versions stay pinned; their bundles take the registry's deprecation note.



## [0.6.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.6.0...vti-voting-v0.6.1) — 2026-11-01


### Added

- **cnm**: Offline election manifest init and check ([#2365](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2365))

`cnm elections manifest init --ballot-box <DID>` writes a starting manifest
  for the community (one yes/no question, open voting by its members for a
  week from tomorrow); `cnm elections manifest check <file>` checks one as the
  community will and prints its digest. Neither opens a session: the
  community's DID comes from --vtc-did or the profile.

  check validates against the pinned vtc/elections/create/0.3 schema, then
  runs vti_voting::rules::check_new_manifest, a new shared entry point for
  everything a community checks that needs only the manifest and the clock:
  the current 0.2 shape, check_manifest's cross-field rules (VTI-VOT-010,
  VTI-VOT-060 – 064) and voting not already closed. The VTC's check_create now
  calls the same function, so the offline check and the community cannot
  drift; a 0.1-shaped manifest is refused by name at create instead of as a
  missing field. What needs the community itself (trusted ballot box,
  VTI-VOT-082; unused identifier) still waits for create.

  An invalidManifest refusal from create now suggests the offline check.



## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.4.0...vti-voting-v0.6.0) — 2026-10-30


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



### Fixed

- **voting,witness,persona**: Board read at voting/board/read 0.2, witness evidence at witness/session 0.2 only, the persona timeline answer at 1.1 ([#2334](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2334))

trust-tasks-rs marks voting/board/read/0.1, witness/session/0.1,
  witness/session/submit/0.1 and persona/profile/timeline/1.0 superseded.
  Every party to each is in this workspace or has already moved, so each moves
  to its current version alone.

  voting/board/read 0.1 -> 0.2. A lifecycle entry's (opened, closed,
  closedEarly, cancelled) instant is `occurredAt`, as voting/_shared/0.2 and
  its CONVENTIONS §1 name it, not `at`.
  - The ballot box writes lifecycle entries with `occurredAt`, serves
    board/read at 0.2 only (0.1 is `unsupportedVersion`), and reads
    `occurredAt` when it replays its journal.
  - The VTC sends board/read at 0.2; the auditor (vti_voting::audit and its
    encrypted levels) reads `occurredAt`.
  - A leaf hash is over the entry's member names, so an entry journalled with
    `at` cannot be renamed without changing the board. Like a 0.1 manifest
    ([#2317](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2317)) it is refused by name: the ballot box will not restore a journal
    holding one, and the auditor reports it as unreadable rather than as
    "voting opened before votingOpensAt". Finish or cancel open elections
    before upgrading.

  witness/session 0.1 and submit 0.1. vti-witness and the VTA already serve
  only 0.2 ([#2147](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2147)), and openvtc main sends 0.2. The VTC no longer pairs outcome
  evidence from a 0.1 session with a submit/0.1 response: such evidence pairs
  with nothing.

  persona/profile/timeline 1.0 -> 1.1. The SDK already sent 1.1 but parsed the
  answer as the 1.0 response, whose events require `at`; a 1.1 answer names it
  `occurredAt`, so it failed to parse. `VtaClient::persona_profile_timeline`
  now returns the 1.1 response.



## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.3.0...vti-voting-v0.4.0) — 2026-10-28


### Added

- **voting**: Register and show elections at voting/election 0.2, and serve vtc/elections create 0.3, list 0.3, show 0.2 ([#2317](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2317))

* feat(voting)!: register and show elections at voting/election 0.2, and serve vtc/elections create 0.3, list 0.3, show 0.2

  trust-tasks-rs 0.35 deprecates every superseded Trust Task version and
  withdraws each about 90 days later. Every party to an election is in this
  workspace, so all of them move to the current versions together, and the old
  ones are refused `unsupportedVersion`. Every current version is already in
  trust-tasks-rs 0.35.3.

  | Task | Was | Now | What changed on the wire |
  |---|---|---|---|
  | voting/election/register | 0.1 | 0.2 | the manifest (voting/_shared/0.2) names its instants `registrationOpensAt`, `votingOpensAt`, `votingClosesAt` |
  | voting/election/show | 0.1 | 0.2 | the same manifest in the answer |
  | vtc/elections/create | 0.1 | 0.3 | the 0.2 manifest; a parked binding election's next step expects `vtc/admin/actions/show/0.3` |
  | vtc/elections/list | 0.1 | 0.3 | `next` is `nextCursor` (0.2); items' `votingOpens`/`votingCloses` are `votingOpensAt`/`votingClosesAt` (0.3) |
  | vtc/elections/show | 0.1 | 0.2 | the 0.2 manifest |
  | vta/pcs/voter/register | 0.1 | 0.2 | the 0.2 manifest |
  | vta/pcs/voter/read | 0.1 | 0.2 | signs `vtc/elections/list/0.3` or `show/0.2` |
  | vta/pcs/vote | 0.1 | 0.2 | the 0.2 manifest |
  | vta/pcs/vote-encrypted | 0.2 | 0.3 | the 0.2 manifest |
  | vta/pcs/trustee/enrol | 0.1 | 0.2 | the 0.2 manifest |
  | vta/pcs/trustee/{deal,keys,justify} | 0.2 | 0.3 | the 0.2 manifest |
  | vta/pcs/trustee/read | 0.1 | 0.2 | an `election` read signs `voting/election/show/0.2` |

  - vti-voting reads the 0.2 manifest throughout (rules, tally, audit, the
    encrypted levels, the voter's checks).
  - vti-voting-service (the ballot box) dispatches by version: register and show
    at 0.2, every other voting/* task at 0.1, its current version. A known task
    at another version is refused `unsupportedVersion` naming the one served
    (was `unsupportedType`).
  - The VTC sends register 0.2 and serves the elections tasks above. The VTA's
    voter and trustee tasks (`vta/pcs/*`) carry the manifest too, so they move
    in the same change: a 0.2 manifest does not parse in the 0.1 task. `cnm`,
    `pnm`, vta-sdk, vta-mobile-core, vtc-client and the admin console move with
    them.
  - Action summaries: a template for `vtc/elections/create/0.3` (pointers
    `/manifest/votingOpensAt` and `/manifest/votingClosesAt`), pinned in the
    build and in the console. The 0.1 template stays so a binding election
    parked under it still renders in the history.

  **Elections registered before this build are not carried over.** A manifest's
  digest — which every ticket, cast and certification is bound to — is over its
  member names, so a 0.1 manifest cannot be re-read as 0.2 without becoming a
  different election. Rather than fail as a manifest "missing
  registrationOpensAt", every reader refuses it by name with
  `vti_voting::rules::require_current_manifest`:

  - the ballot box will not start while its journal holds such an election
    (restore fails, as for any journal entry that no longer parses), with
    "election <id> was registered under voting/election/register/0.1 … this
    build reads only the 0.2 manifest and cannot carry it over. Finish or cancel
    it on the previous release, or remove it";
  - the VTC's `vtc/elections/show` answers that election with the same message
    and its audit and decryption steps fail it the same way.
    `vtc/elections/list` still lists it.

  Finish or cancel open elections before upgrading.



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



## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.2.0...vti-voting-v0.3.0) — 2026-10-27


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



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.1.0...vti-voting-v0.2.0) — 2026-10-26


### Fixed

- **voting**: The ballot box registers only the communities it serves, checks casts off its lock, and pages reads by size ([#2283](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2283))

Three gaps from the community-voting threat model:

  - Registrations: any DID could register elections until the box's store was full. The service
    config gains `[communities]` — `allowed` community DIDs, or `allow_any = true` for an open box;
    without it nothing registers — and `max_unfinished` (default 20) elections per community not
    yet tallied or cancelled. Another community's registration is `permissionDenied`; one past the
    quota is `unavailable`, which the VTC delivers again until one finishes. A repeat of a
    registration already held is never refused.
  - Locking: a cast's costly checks (the attestation's pairing, a tallied ballot's proofs) ran
    under the one lock over every box, so a flood of casts stalled every other community.
    `BallotBox::cast_check` / `cast_encrypted_check` take the cheap checks and what the costly ones
    need; `CastCheck::run` proves the cast without the box, on a blocking thread (at most one per
    core); `cast_verified` / `cast_encrypted_verified` re-run the cheap checks under the lock and
    admit that one cast. `cast` and `cast_encrypted` still do it all in place.
  - Board reads: a `voting/board/read` page carries at most 256 KiB of entries (always at least
    one), fewer than `limit` where entries are large (read item 4).


