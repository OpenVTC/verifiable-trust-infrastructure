# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.55.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.55.0...vti-voting-v0.55.1) — 2027-01-02


## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.54.0...vti-voting-v0.55.0) — 2027-01-02


### Added

- **vta-service**: Read an election at vta/pcs/voter/read/0.9, and keep what the member was shown ([#3659](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3659))

* feat(vta-service): read an election at vta/pcs/voter/read/0.9, and keep what the member was shown

  - `voter/read/0.9` signs `vtc/elections/show/0.9`, the first version that can
    say a vote is a small group vote and not secret (VTI-VOT-067). Every earlier
    version is served as before.
  - `voter/register/0.6`, `vote/0.6` and `vote-encrypted/0.6` refuse a manifest
    with a digest in place of a text: it has the digest of the whole one, and
    only the whole one says what the member votes on (VTI-VOT-014).
  - Registering keeps the crowd floor the member was shown, where the client says
    it, and refuses another later. `voter/receipts/list` answers the digest and
    the floor the ticket was taken for (VTI-VOT-011, VTI-VOT-066).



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



## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.53.0...vti-voting-v0.54.0) — 2026-12-31


## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.50.0...vti-voting-v0.53.0) — 2026-12-27


### Added

- **vta-service**: Voters and trustees take part in voting/election/register/0.5 elections ([#3554](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3554))


## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.49.0...vti-voting-v0.50.0) — 2026-12-27


### Added

- **voting-service**: Serve voting/election/register/0.5 and every task it needs ([#3550](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3550))

All pinned `voting/*` versions are now served: register and show 0.5,
  ticket-count 0.1, close, cast, board/head, board/consistency, result/show,
  trustees/decrypt and trustees/status 0.2, and board/read 0.3. The version an
  election was registered under decides its rules; a request's version decides
  only the form of its answer (CONVENTIONS §10). Elections registered earlier are
  answered as before.

  - `BallotBox` gains `board_head_at`, `board_consistency_at`, `result_at` and
    `trustees_decrypt_at`, each answering in the form of the version asked.
  - `voting/trustees/status/0.1` is refused `unsupportedVersion` once the board
    holds a ticket count: a trustee has to check it (VTI-VOT-066), and 0.1 has
    no member for it.
  - The ticket count is the community's own signed request and goes on the board
    as received. Nobody else learns from it whether an election is held.
  - A refused cast, or a refused question about a receipt, is logged without its
    reason or its signer: a schema error can quote the ballot, the attestation or
    the receipt token (VTI-VOT-004).
  - A request that waited for its election across the hour is taken after the
    hour's batch, which so holds no entry of the hour it opens (VTI-VOT-054).

- **voting**: An auditor verifies a register/0.5 election for itself, whatever its end ([#3535](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3535))
- **voting**: Hidden votes, the ticket count and one path to disclosure for register/0.5 elections ([#3533](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3533))

* feat(voting)!: a register/0.5 election is committed, counted and disclosed or withheld for good

  `BallotBox` runs an election under voting/election/register/0.5 to its end.

  An open election's casts go on the board as a tag and a commitment
  (VTI-VOT-061, CONVENTIONS §10.2). What opens each, the cast and its nonce, is
  journalled first. At restore each is checked against its commitment, and an
  election that lacks one it needs is not served.

- **voting**: The ballot box holds a register/0.5 election and publishes it hourly ([#3526](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3526))

`BallotBox` registers, keeps, restores and shows an election under
  voting/election/register/0.5 (VTI-VOT-012, VTI-VOT-013). It keeps the rules it
  was registered under: an older register naming it is `alreadyRegistered`, an
  older show `unsupportedVersion`. No service accepts the new versions yet.

  Until its voting closes, or it is cancelled, readers see such an election's
  board as it stood when the hour began (VTI-VOT-054): its head, entries, proofs
  and ballot count, in every answer that carries them. The first request in an
  hour of UTC fixes that hour's batch before it appends or answers, and the batch
  is journalled before it is used, so a restart shows no more and takes nothing
  back. An election whose batch is lost or damaged is not served.

  Casts, the ticket count, decryption and results are not run under these rules
  yet and are refused: the election closes and stays closed, never tallied under
  the earlier rules. Elections registered before 0.5 are kept, answered and
  published as they were.



### Fixed

- **voting**: A trustee's step or a decryption approval typed #request no longer strands an election ([#3537](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3537))

* fix(voting): a trustee's step whose type ends in #request survives a restart

  A request's type may carry the `#request` fragment (framework SPEC §4.4.1), and
  the ballot box accepts a trustee's step sent so and enters it as received.
  Reading it back refused it as "not a trustee step": after a restart the whole
  election could not be rebuilt, and an auditor or another trustee refused its
  board. `steps::read` now takes both forms, as the ticket count's reader does
  (CONVENTIONS §9.6). A journal that holds such a step is served again.

- **voting**: Results list written answers in board order, and none follows a cancellation ([#3528](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3528))

The ballot box and the audit each listed an open election's written answers in
  hash-map order, so the audit of an honest election that releases them failed
  with ResultMismatch and it could not be certified. Both now go by board order,
  as voting/result/show says (VTI-VOT-065, VTI-VOT-070).

  The audit also took a `cancelled` entry for a close, so a ballot box could
  append a result to a cancelled election and have it verify. It is refused
  (VTI-VOT-071).



## [0.49.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.48.0...vti-voting-v0.49.0) — 2026-12-26


### Added

- **voting**: Shared privacy rules for elections registered under register/0.5 ([#3519](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3519))

* build(specs): pin the crowd-floor voting task versions, not yet served

  voting/election/register/0.5, show/0.5, close/0.2, ticket-count/0.1;
  ballot/cast/0.2; board/{read/0.3,head/0.2,consistency/0.2}; result/show/0.2;
  trustees/{decrypt,status}/0.2 (VTI-VOT-054, VTI-VOT-061, VTI-VOT-065 – 067).
  Every older version stays pinned at the bytes it had: the registry changed
  those only to mark them superseded, which would deprecate types every voting
  service still serves.

  The ballot box's routing test names the versions pinned and not served, each
  to be removed as it is routed.



### Fixed

- **voting**: Receipt evidence, a trustee's early close, and resending a held cast ([#3514](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3514))

`vta/pcs/voter/receipt/0.1` (VTI-VOT-053):

  - An inclusion path of the wrong length for the leaf and tree is refused
    `evidenceInvalid`, the receipt still kept. It was answered `notIncluded`,
    which accuses the ballot box of omitting a cast on a proof that says nothing
    either way. `vti_voting::board::inclusion_path_len` gives the length. A head
    whose tree size cannot be read is refused the same way.
  - The checkpoint and inclusion behind a `notIncluded` are kept with the
    receipt, wrapped like it and swept with it: at most 8 a cast, the oldest
    going first, and 64 KiB each.
  - `notFound` until a ticket was accepted, not only until one was asked for.

  `vta/pcs/trustee/decrypt/0.2` item 4: an authorization whose `closedAt` is
  before the manifest's voting opens is refused `authorizationInvalid`. The
  trustee's record now keeps the opening time; one enrolled earlier gets it when
  `trustee/keys` forms the key share, and one that already holds its share
  decrypts as before.

  `vta/pcs/voter/read/0.6` signs `vtc/elections/list/0.5`, as its specification
  says. It signed 0.3, which its own response type refused, so every list read
  at 0.6 was answered `internalError`.

  `pnm elections vote`: when the ballot box's answer is lost (no answer, a 5xx,
  or a receipt that cannot be read) the same cast document is sent again, up to
  three more times (VTI-VOT-042), open and encrypted casts alike. A refusal is
  never retried. The cast is never written to disk; if every attempt is lost the
  member is told the vote may or may not have arrived, and what voting again does
  under the election's revote rule. It used to say that running the command again
  resends the same cast, which it does not.

- **voting**: A revote and its replacement are one journal write, unknown board entries are refused, an election past its close is not registered ([#3512](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3512))

A replacing cast and its `replaced` entry (VTI-VOT-041) were two journal
  writes. A crash or a failed write between them left a board the audit refuses
  (`ReplacementInvalid`), so the election could never be certified. At both the
  open and the encrypted levels they are now one write, and nothing changes in
  memory until it has succeeded. A board that ends with the cast alone (the
  write torn by a crash, or an earlier release's journal) gets its `replaced`
  entry on restore, before anything else can follow. A board that already went
  on past such a cast cannot be mended by appending: it is served unchanged,
  and the service names the election and the entry in an error log line.

  The trustees' steps had the same fault: a step whose write failed stayed in
  memory and its retry was answered as a repeat without ever reaching the board,
  and a crash between the last confirmation and the election key lost the key's
  entry. Both now follow the same rule.

  The file journal no longer appends after a failed write it could not cut off.

  Replaying a board refuses an entry of a kind this build does not know, by name,
  instead of passing over it.

  `voting/election/register` refuses a new election whose `votingClosesAt` has
  passed with `invalidManifest` (consumer item 5). A repeat of an election
  registered in time, and a restart, are answered as before.



## [0.48.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.44.0...vti-voting-v0.48.0) — 2026-12-18


## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.42.0...vti-voting-v0.44.0) — 2026-12-17


## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.39.0...vti-voting-v0.42.0) — 2026-12-14


## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.37.0...vti-voting-v0.39.0) — 2026-12-12


### Fixed

- **voting**: Name a journal written in an earlier key format, and how to move past it ([#3202](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3202))

Upgrading the voting service across the PCS 0.2 move ([#3007](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3007)) failed at
  startup with "restoring the journal: votingKey: pcs: serialization error:
  the input buffer contained invalid data (malformedRequest)": no election
  named, a refusal code that belongs to a request, and no way forward.



## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.36.0...vti-voting-v0.37.0) — 2026-12-08


## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.31.0...vti-voting-v0.36.0) — 2026-12-03


### Added

- Hidden vetting, voting and events on PCS 0.2 (pcreds) ([#3007](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3007))

* feat!: port hidden vetting and voting to the pcreds API of PCS

  Upstreams the VTI port from OpenVTC/openvti-pcs-mono-repo commit 13998c5
  ("vti: port vetting, voting, VTA and VTC to the pcreds API of pcs/"),
  code changes only (the snapshot's CHANGELOG/CLAUDE.md deletions are not
  carried over). It targets the pcreds API as it stood before PCS 0.2's
  curve swap; the next commit moves it to PCS 0.2.



## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.27.0...vti-voting-v0.31.0) — 2026-12-01


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.24.0...vti-voting-v0.27.0) — 2026-11-28


### Build & CI

- Trust-tasks 0.43, trust-tasks-build 0.3.0, affinidi-messaging-sdk 0.52, mediator 0.57 ([#2849](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2849))

* build!: trust-tasks 0.43, trust-tasks-build 0.3.0, affinidi-messaging-sdk 0.52, mediator 0.57

  Moves the workspace to trust-tasks-rs / -capability-client / -https /
  -didcomm / -tsp 0.43 and trust-tasks-build 0.3.0, the first releases
  carrying the hcp/* Trust Task suite (HCP V0 needs them; hcp-plan.md §5),
  with affinidi-tdk 0.51 / affinidi-messaging-sdk 0.52 and the mediator 0.57
  crates in lockstep, so the graph keeps one trust-tasks-rs.

  trust-tasks-build 0.3.0 keeps member presence in generated payload types
  (trust-tasks-tf #1385): an optional array or object is now Option<_> and an
  optional nullable member Option<Option<_>>. Every reader keeps its previous
  meaning (an absent array is read as the empty one was, and null as absent).
  Three silent changes the compiler did not flag are handled:

  - A builder given an empty Vec now sends `[]` where the member used to be
    left out. The senders that can be empty leave it out again: the mobile
    engine's and the SDK's auth `scope`, WebAuthn `clientExtensionResults`,
    and the invitation `offer` of a `message` delivery.
  - `.iter()` over a member that became Option<Vec<_>> yields the whole Vec
    once when the closure is generic. rooms/owner/revoke read its withdrawals
    this way and refused every one ("a withdrawal of no known kind"); it now
    flattens.
  - A typed consume validates the payload as received (trust-tasks-tf #1398):
    a forbidden `null` on an optional member is refused malformedRequest.

  Two readers still treat `null` as absent where the specification makes it
  clear the value (vtc/members/update `label`, persona/binding/set
  `profileId`); fixing them is a behaviour change, left to its own PR.

  Cargo.lock stays on the published 0.41 graph: it is regenerated once
  affinidi-tdk-rs publishes messaging-sdk 0.52 / affinidi-tdk 0.51 and the
  mediator publishes 0.57.



## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-voting-v0.20.0...vti-voting-v0.24.0) — 2026-11-24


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


