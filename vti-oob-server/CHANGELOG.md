# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.15.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.15.2...vti-oob-server-v0.15.3) — 2027-01-02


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


## [0.15.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.15.1...vti-oob-server-v0.15.2) — 2026-11-30


## [0.15.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.15.0...vti-oob-server-v0.15.1) — 2026-11-27


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.12.0...vti-oob-server-v0.15.0) — 2026-11-24


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.10.0...vti-oob-server-v0.12.0) — 2026-11-15


## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.9.0...vti-oob-server-v0.10.0) — 2026-11-14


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



## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.8.0...vti-oob-server-v0.9.0) — 2026-11-12


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.7.0...vti-oob-server-v0.8.0) — 2026-11-10


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.6.0...vti-oob-server-v0.7.0) — 2026-11-09


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-oob-server-v0.1.0...vti-oob-server-v0.6.0) — 2026-11-04


## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vti-oob-server-v0.1.0) — 2026-11-04


### Changed

- **vtc-service**: Wallet sign-in (auth/oob/*) as the vti-oob-server crate ([#2425](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2425))

* refactor(vtc-service): wallet sign-in (auth/oob/*) as the vti-oob-server crate

  The auth/oob key-grant flow (a wallet approving a browser's key K_b)
  moves out of vtc-service into a new workspace crate, so the VTN service
  can serve the same flow instead of a copy.

  The crate owns the request store and compare-and-set, the claim and
  decision clocks, the redeem long poll and its caps, the did:key precheck
  (T21), the carried-document checks (T7, T15) and the check order of
  request, claim, prove, respond, redeem and cancel. A host implements
  OobHost: records keyspace, DID, origin and name, step signer,
  carried-proof verifiers, accepted-id record, a per-audience gate at three
  fixed points, signingScope, audit, and redeem's completion. Audiences
  are the host's associated type, and the default is never stored or
  signed, so VTC rows and signatures are byte for byte unchanged. The
  generic half of delegated signing (scope match, exclusions, record,
  armed over the host's row and liveness) moves too.

  vtc-service keeps SessionAudience, the member and admin gates,
  PORTAL_SIGNING_SCOPE, the audit events, session and cookie minting, its
  delegation row, the session liveness check, and the DID-document checks.
  Behaviour is unchanged. Every existing test passes unmodified.


