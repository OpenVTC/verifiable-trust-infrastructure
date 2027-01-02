# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.6.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.6.2...vta-test-support-v0.6.3) — 2027-01-02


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


## [0.6.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.6.1...vta-test-support-v0.6.2) — 2026-11-30


## [0.6.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-test-support-v0.6.0...vta-test-support-v0.6.1) — 2026-11-24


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


