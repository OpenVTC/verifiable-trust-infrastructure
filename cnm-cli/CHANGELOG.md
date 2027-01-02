# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.92.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.92.0...cnm-cli-v0.92.1) — 2027-01-02


## [0.92.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.91.0...cnm-cli-v0.92.0) — 2027-01-02


### Added

- **elections**: Vote, check and serve as a trustee in elections with a crowd floor ([#3668](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3668))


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

- **vtc-service**: Act on no election while a backup is restored ([#3687](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3687))
- **vtc**: Keep an approved election open while its ballot box is silent, and small fixes ([#3638](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3638))

* fix(vtc): hint the rooms on every resumed admin event stream

  A room's state moves with the clock, so no history says that it changed while
  the console was away: a resumed stream now always hints both room topics. A
  change to any topic made while the stream was being opened is hinted too.



## [0.91.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.90.0...cnm-cli-v0.91.0) — 2026-12-31


### Fixed

- **vtc-client,cnm-cli,vtc-mcp,vtc-service**: Check an action's description against the released ones

A client takes the digest of the description it received and compares it with
  those of the released descriptions. One that it does not know is named as such:
  the client asks for an upgrade, shows the payload as it is and does not approve.
  `cnm` can still decline, and prints the whole payload under every summary.

  A test in vtc-service holds the client's list to the templates it renders.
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
- **cli**: Say first what `bootstrap open` verified

`pnm bootstrap open` and `vta bootstrap open` share one check and say its result
  before the contents of the bundle.

  - With a pinned VTA DID, the bundle's producer has to be that VTA, and its
    signature has to verify under the sealed-transfer key of the VTA's DID
    document. A bundle that is refused, also with `--out`, is not shown.
  - `verify_template_bootstrap` of `vta-sdk` works the VTA's DID document out from
    its DID: it replays the did:webvh log that the bundle carries, and derives the
    document of a did:key. It refuses a DID method whose document cannot be
    checked offline.
  - Where the producer cannot be checked offline, as for a did:key VTA or a DID
    with witnesses, the commands say so, and only the checked digest vouches for
    the bundle. Without the digest there is a warning first and nothing is called
    verified.
  - `cnm bootstrap open` says first when a bundle's credential or digest was not
    checked, and names a digest to install with only if it was checked.

  The documentation says what an offline check covers.
- **cli**: Print text from others as plain text

pnm, cnm, vta and vtc print through one filter. The crate roots define
  `println!` and its kin, and clippy refuses the standard ones, so a new command
  uses the filter without asking for it.

  - The screens on which somebody approves or confirms, those of the offline
    commands too, also clean each value (`shown`, `shown_json`) and are printed
    with `tell!`, which marks the rows a long line goes on in. A row is measured
    so that it fits terminals that draw a ligature or an emoji with a modifier as
    separate characters.
  - `vta_sdk::untrusted_text` holds the one list of characters, with the line and
    paragraph separators and the characters that show nothing or look blank.
    Running text keeps the two joiners and the emoji selector.
  - JSON on stdout stays valid JSON, one-line events and starter files included.
    A DID log or a calendar file is written to a file or a pipe as it is.
  - `shown` cuts a value after 8192 characters and says how many more there are.
    Names in the questions of the prompt library have at most 60.


## [0.90.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.89.0...cnm-cli-v0.90.0) — 2026-12-30


## [0.89.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.88.0...cnm-cli-v0.89.0) — 2026-12-29


### Fixed

- **rooms**: Decide whether a room is sealed from what its members hold

- A VTA that holds keys for a room signs no cleartext write to it, and `pnm`
    takes no cleartext answer for it. Open rooms are read and written as before.
  - A room's group is founded only with the room's own key.
  - The clients show text from a room, its host or a community as plain text.
  - The console says whether the author signed a downloaded file's digest.

  Update the VTA before `pnm` and the browser plugin: with an older VTA they
  refuse files of open rooms.

- **elections**: Show an election by its manifest

The command lines and the console show an election's questions, options, ballot
  box and rules from the manifest a ballot is bound to, and refuse an answer that
  contradicts it (VTI-VOT-011, VTI-VOT-090). The member portal does not have the
  manifest, so it shows how an election is run as what the community says.

  `pnm elections vote` shows the answers by their wording and asks before it sends
  anything. With `--yes`, `--json` or without a terminal it needs
  `--manifest-digest`.

- **cnm**: Answer the step-up a backup import needs ([#3572](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3572))

A restore needs a passkey step-up bound to the uploaded backup. The VTC
  refused without passing that request on, cnm could not have answered it, and
  each run uploaded another backup, so `cnm backup import` never completed.

  The refusal now carries the request. cnm uploads once, previews, asks for the
  step-up and restores the same upload; where other administrators have to
  approve, it names the action that waits for them. vtc-client gains
  `upload_backup` and `finalize_backup_import`.



## [0.88.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.87.0...cnm-cli-v0.88.0) — 2026-12-27

### Changed

- No functional change. Moves to the new versions of the workspace crates it depends on.

## [0.87.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.86.0...cnm-cli-v0.87.0) — 2026-12-27


### Added

- **vta-cli-common**: Confirm a service-owner grant before sending it (VTI-CTX-045 item 3) ([#3534](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3534))

pnm and cnm acl create/update print what a service-owner grant reaches and ask
  Proceed? [y/N], default no. --yes answers for scripts and still prints the
  notice; with no terminal and no --yes the command refuses. vta-mcp vta_call
  asks the operator before any acl/grant or acl/update naming service-owner,
  whatever --confirm says, and refuses where the host cannot ask.



### Security

- **vtc-client**: Verify the proof on every HTTPS reply ([#3488](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3488))

## What and why

  HTTPS replies were not verified before this change. `VtcClient` posted a signed Trust Task document to `{base}/trust-tasks` and believed whatever came back: a body with no proof, a proof by another DID, or a genuine answer to a different request was parsed and used. Anyone able to answer on the wire (a TLS-terminating proxy, a hostile or misdirected endpoint, a replay) could forge a community's answer, including the refusals the client reads as "not found" or "not supported". The DIDComm and TSP session paths were not affected: `VtaClient` already verifies the reply proof there. Until this lands, do not use VTC admission over HTTPS for a real community.

  Every document posted over HTTPS now has its reply checked before it is read:

  - a proof must be present (absent, null or empty is refused);
  - every proof member must use `eddsa-jcs-2022`, `mldsa44-jcs-2024`, `mldsa65-jcs-2024` or `mldsa87-jcs-2024` (the four `vta-mobile-core`'s `REPLY_CRYPTOSUITES` accepts; which one a signer must carry for its posture stays the SDK's rule), purpose `authentication`, and a verification method belonging to the community DID the client was built with. This runs before any DID is resolved, so a server cannot make the client resolve a DID of its choosing;
  - `threadId` must equal the id of the document sent (a genuine answer to another request is refused);
  - the proof, or every member of a set, must verify against the key the method resolves to, via `vta_sdk::trust_task_proof::verify_trust_task_proof_value` (no new cryptography; the SDK's proof-set, key-purpose and post-quantum-posture rules apply), and the proven signer must be the community DID.

  `eddsa-jcs-2022` alone and a hybrid set with ML-DSA-44, -65 or -87 are accepted. Everything else fails closed with the new `VtcError::UnverifiedReply { vtc_did, status, reason }`, `reason` being a `ReplyRefusal` (Unsigned, Malformed, UnsupportedSuite, WrongPurpose, WrongSigner, BadProof, KeyUnavailable, NotThisRequest, NotADocument). A 2xx reply, and any refusal that carries a proof, is held to the same rule, so a forged refusal cannot steer a fallback. A non-2xx reply with no proof (a proxy's 502 page, the VTC's own unsigned rate-limit `429` or `client_address` `403` / `400`, which it cannot sign before admission) is the new `VtcError::HttpStatus { status, body: UnsignedBody }`: the status is believed, and the body is kept for display only (escaped, bounded, no accessor), so no refusal reader (`task_error`, `step_up_request`, `is_unsupported_type`, cnm's `declared_code`) can take a code from it. `verify_https_reply` returns a verified type (`HttpsReply::Verified(VerifiedReply)` or `HttpsReply::NonDocumentFailure`), constructed nowhere else, and every HTTPS call site reads the answer's payload from it rather than re-parsing the text. `cnm storage`'s step-down from ML-KEM-1024 / X-Wing sealing to v1 X25519 now branches on the verified refusal document's `payload.code` (`task_error`), never on a substring of a body. The check is wired into every HTTPS call site: `post_document`, git-ns (its one-off signer comparison, on one path only, is replaced), elections, wallet sign-in `oob_post`, and the room posts.

  New public API: `VtcError::UnverifiedReply`, `VtcError::HttpStatus` (with `UnsignedBody` and `VtcError::http_status()`), `ReplyRefusal`, `ACCEPTED_SUITES`, `VtcClient::with_reply_resolver` (default is the SDK's shared resolver), and, behind the `test-support` feature, `vtc_client::test_support::FakeVtc` (a community that signs replies; no production code uses it). `VtcError` and `ReplyRefusal` are `#[non_exhaustive]`.

  Behaviour change for callers: a community that answers HTTPS without a proof is now refused. That includes a VTC that is not yet provisioned, which answers unsigned: it is now refused over HTTPS. In `room-host`, a mirror pull now needs the primary's DID and a primary that signs its answers (the primary already signs when it has an identity); a mirror configured with no `primary_did` refuses the pull with a message naming the setting, instead of checking against a placeholder DID.

  Not covered, left for follow-ups: a room read refused `429` is retried on its status and `Retry-After` before the body is verified (`rooms/mod.rs`, `room_task` / `send_signed_room_document`); nothing in the body is read, the retry is bounded (5 attempts, at most 30 s each), and the final answer is verified as usual. Also the role the signing key holds (VTI-KEY-087/088; the SDK exposes it only for approvals), the `member/sign-in/config` GET (no proof exists on it) and the challenge-response in `connect()`. `VtaClient`'s own REST path does not check `threadId`; separate change.

  Tests (fake community signs its replies): good Ed25519 accepted; good hybrid accepted; tampered body, signer by another DID, no proof, answer to another request, tampered ML-DSA-44 member, tampered Ed25519 member of a set, unsupported suite and wrong purpose each refused. Written first and run red against a stub (11 passed, 12 failed), then green: `vtc-client` 92 passed (95 with `--features tsp`); `vtc-service` live pairs (real VTC router, real client, 6 test files) 27 passed; `room-host` 114 + 5, `vtc-mcp` 62, `vta-cli-common` 306, `cnm-cli` 161, all passed after their fakes were made to sign. Doc tests pass. Clippy `--workspace --all-targets -D warnings` and `cargo fmt --check` are clean; the CI scripts pass.

  Not run: `cargo nextest`, `cargo deny`, `machete`, `semver-checks`, shellcheck/actionlint, `check-branch-rules.py`, the whole-workspace test run. The `vti-oidc-provider` tests ran in CI's `Test (workspace)`.


  ## Requirements

  VTI-KEY-022 (key purpose binding), VTI-KEY-106 (replies signed with the authentication key). VTI-KEY-087/088 (role by level) not checked here, see above.

  ## Backport

  none for now; a maintainer should decide whether the supported releases need it, since it is a security fix.

  ## Checklist

  - [x] Targets `main` (or is a backport / `release-direct` PR into `release/<name>`)
  - [x] No `version =` edits in any `Cargo.toml`
  - [x] Tests cover the change; `cargo fmt` and `cargo clippy --all-targets -- -D warnings` are clean

  ## Review fixes (maintainer)

  - Merged `origin/main`; the `vti-oidc-provider` dev-dependency on `vtc-client` now says `0.74` like its normal one, so `cargo metadata --locked` resolves.
  - `ACCEPTED_SUITES` is a `&[&str]` of the four suites above; tests sign Ed25519 + ML-DSA-65 and Ed25519 + ML-DSA-87 sets and both verify.
  - `vtc_client::test_support::FakeVtc` now signs with `vta-signing` (no hand-rolled or second signing stack), and gains `hybrid_ml_dsa_65` / `hybrid_ml_dsa_87`; `seal` signs any JSON object.
  - An unsigned `400 {"error":"unsupportedType"}` is never read as a code (now `HttpStatus`, see the second round below); tests in `vtc-client` and in `cnm-cli` (`storage`) show neither that body nor a plain-text `unsupportedType` steps the seal down, and the community's own signed `unsupportedType` still does.
  - Typestate: `verify_https_reply` returns `HttpsReply`; `post_document`, `elections`, `git_ns`, `signin` (`oob_post`) and `rooms` read through `VerifiedReply`.


  ## Review fixes, second round (maintainer)

  - **The VTC's own throttle reads as a 429 again.** Its rate-limit body (and its `client_address` 403 / 400) is unsigned JSON, because the VTC refuses before admission. `verify_https_reply` now returns a non-2xx reply with no proof (not JSON, or JSON without a `proof`) as `HttpsReply::NonDocumentFailure`, which becomes the new `VtcError::HttpStatus { status, body: UnsignedBody }`. `UnsignedBody` has no accessor, and its `Display` is escaped and bounded to 200 characters, so `refusal_document` / `task_error` / `step_up_request` / `is_unsupported_type` never see it. A non-2xx reply that does carry a proof is still held to it (another signer, a bad proof or another request's answer is still `UnverifiedReply`). `VtcError::http_status()` gives either variant's status. cnm's rate-limit and super-admin messages, the vetting guidance, `vtc-mcp`'s `httpError` and health signal, and the OIDC provider's 403 classification read `HttpStatus` too. Tests: an unsigned 429 JSON body gives cnm's throttle message, and an unsigned 400 `{"error":"unsupportedType"}` still steps nothing down.
  - **Parked is matched by type, not text.** `cnm rooms` decided "scheduled, exit 0" by checking whether the error text contained `sent for approval as action`. That text can come from a body someone else wrote, and the genuine case never reached it: `git_ns_send_signed` returned a `trust-task-next-step` payload as though it were the answer. git-ns now returns a verified next-step as `VtcError::Parked` over both HTTPS and a session. cnm's `explain` / `change` keep it typed, and `is_parked` downcasts to `VtcError::Parked`. `cnm storage credentials set` handles a parked set the same way and still exits 0. Tests: a signed next-step over HTTPS is `Parked`, and a failure whose text or body contains the phrase is not parked. Side effect: a parked `cnm git …` change now exits non-zero with "sent for approval as action …" instead of printing the next-step payload as a result.
  - The wallet sign-in config GET (unsigned by design) returns a non-2xx as `HttpStatus`, not as `Http` with a parseable body.
  - `ReplyRefusal`'s `UnsupportedSuite`, `WrongPurpose`, `WrongSigner` and `BadProof` show the reply-supplied string with `{:?}`, and every such string is cut to 200 characters when the refusal is built.
  - `test_support` module docs: test-only, never enable in production, fixed public seeds.
  - New `verify_https_reply`-level test: an unsigned 2xx JSON body is refused (`UnverifiedReply { reason: Unsigned }`).
  - Room-host mirrors now require `primary_did` (`room-host/src/mirror.rs:156`). A mirror configured without it refuses to pull.



## [0.86.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.85.0...cnm-cli-v0.86.0) — 2026-12-26


### Added

- **acl**: Transfer or suspend what a departing writer wrote (VTI-ACL-074 – 079) ([#3515](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3515))

* build(vti-specs-core): pin acl/revoke 0.4, acl/show 0.5 and acl/suspended/* 0.1

  The When-a-writer-departs tasks (trustoverip/dtgwg-trust-tasks-tf#1663),
  fetched from the published registry with `trust-tasks update` for these
  slugs only. The registry also marks the older acl/list, acl/revoke and
  acl/show bundles superseded; those bundles are refreshed in place.

  acl/list 0.6, acl/grant 0.5, acl/update 0.6 and acl/swap-key 0.3 are not
  pinned: they need AclEntry 0.5 delegations and expectedVersion, which this
  VTA does not yet serve.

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



## [0.85.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.84.0...cnm-cli-v0.85.0) — 2026-12-23


### Added

- **vtc-service**: Show administrators whether an election's ballot box is answering (vtc/elections/show/0.7, list/0.6, VTI-VOT-051) ([#3445](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3445))

The community already watched each election's ballot box ([#3441](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3441)), but said so
  only in its logs and the action list: the election itself read `registered` or
  `voting` throughout. trust-tasks-tf #1649 adds the members that carry it, and
  this serves them.

  - Pins vtc/elections/show/0.7 and list/0.6; show/0.6 and list/0.5 stay served,
    answered without them.
  - show/0.7 carries `ballotBox` to a holder of vtc.elections.manage only
    (`store::ballot_box_view`): when the box last answered, the outage it is in
    (the registration's delivery while that is pending), when it said it holds
    no such election, the last probe, and under `attention` the trouble
    `store::box_trouble` finds — the same function the action list raises
    `elections.ballotBox.review` from, so the two cannot disagree. Text members
    are bounded to the schema.
  - list/0.6 carries `ballotBoxAttention` per election, for the same callers.
  - vtc-client moves to show/0.7 and list/0.6; cnm `elections show` prints the
    ballot box and what to do, `elections list` flags the election; vtc-mcp's
    workflow reads show/0.7.
  - The console shows a Ballot box card on the election (with the remedy per
    reason) and a warning in the list.



### Fixed

- **cnm**: --valid-until reads the time formats the other CLIs read ([#3481](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3481))


## [0.84.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.83.0...cnm-cli-v0.84.0) — 2026-12-20


### Added

- **vta-sdk**: 8,192-character DID task versions (trust-tasks-tf #1648) ([#3439](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3439))

* feat(vti-specs): pin the 8,192-character DID versions (trust-tasks-tf #1648)

  Pins auth/authenticate 0.5, auth/revoke-session 0.4 and keys/sign-document
  0.6 in vti-specs-core, and vta/dids/get 0.3 and vta/dids/resolve 0.3 in
  vti-specs-vta. Each raises its DID members to 8,192 characters;
  authenticate 0.5 keeps sessionKey at 4,096. The older bundles gain only
  their 'superseded by' deprecation notes.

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



### Fixed

- **vta-cli-common**: Stable frameworkVersion in tasks --json; refuse a bare spec check ([#3429](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3429))

Follow-up to the LOW review items on #3421 (`pnm vta tasks` / `cnm community tasks`, `vta-cli-common/src/commands/tasks.rs`).

  - **`frameworkVersion` always present in `--json`.** It is optional in trust-task-discovery, so a node may omit it; `list_json` / `checks_json` dropped the key in that case, while the READMEs showed it as always there. It is now emitted as `null` when the node states none, so the shape is stable. `pnm-cli/README.md` and `cnm-cli/README.md` say what `null` means. Test: `the_json_forms_carry_a_null_framework_version_when_none_is_stated`.
  - **`--check spec` / `spec/` / `/spec/`** normalised to a slug `spec` and exited 3 (missing). They name the namespace with no task, so they are now malformed and exit 4 before connecting. Tests: extended `a_query_outside_the_spec_namespace_is_refused`, new `a_bare_spec_check_is_a_configuration_error_not_missing`.
  - **Misplaced `use`** in `pnm-cli/src/commands/vta.rs` `mod tests` moved to the top of the module.

  No public API change (signatures unchanged; the JSON gains a key only where it was missing).

  Checked locally: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run -p vta-cli-common -p pnm-cli -p cnm-cli -p vta-test-support` (668 passed), `cargo test -p vta-cli-common --doc`, `python3 scripts/check-docs.py`.



## [0.83.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.82.0...cnm-cli-v0.83.0) — 2026-12-19


### Added

- **vtc-service**: Retire removed community rooms through rooms/owner/retire, with purge guardrails (remove/0.2, VTI-APV-025) ([#3410](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3410))

Purging a removed community room now has the community's VTA retire it as
  its owner through rooms/owner/retire/0.1 (VTI-VTA-021, VTI-KEY-064) instead of
  deleting its DID. The community verifies the deactivating did:webvh entry
  (did_log_install::check) before appending it to the log it keeps serving,
  idempotently. There is no fallback to DID delete for a VTA that lacks retire.
  Authority over the room is renewed until the retirement is recorded.

  Removal guardrails (vtc/rooms/community/remove/0.2, removal/cancel/0.2,
  removal/settings/{show,update}/0.1, get/0.7, list/0.5; VTI-APV-025):
  - A stored, backed-up removal minimum (default 7 days, 0 allowed for instant
    removal) and default grace (30 days). The minimum is stamped at a removal's
    first request; rescheduling later is free, earlier only down to it.
  - Sooner than the minimum takes another vtc.rooms.manage holder's agreement
    (a parked approval, tied to the removal by expediteActionId), or in
    single-administrator mode the requester's operation-bound step-up, audited
    Critical. With nobody else it is refused graceBelowMinimum. remove/0.1 is
    held to the minimum.
  - Lowering the minimum takes agreement, step-up in single-administrator mode,
    or waits out the old minimum (pendingMinimum). A change judged on a stale
    minimum is refused.
  - Every other holder is told of a removal scheduled, moved, cancelled or
    expedited, and any holder may cancel. An expedite is credited to its own
    requester.
  - Consent is spent only with the write it authorises, after the re-check under
    the room lock; the purge worker re-checks the removal before beginning a
    purge.

  Console and cnm (cancel-removal, removal-settings show|update) follow.



## [0.82.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.81.0...cnm-cli-v0.82.0) — 2026-12-18


### Added

- **vta-sdk**: Post-quantum client did:peer, hybrid holder proofs and pq sessions ([#3399](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3399))

* feat(vta-sdk): post-quantum client did:peer and hybrid holder proofs

  A pq VTA requires a request that changes a posture or creates an
  identity to carry a verifying ML-DSA proof from the issuer's own DID
  (vta/dids/_shared/0.5 §21.5, pqRequired). A did:key holds one key, so a
  client on one cannot sign that request.

  - HolderKey::with_ml_dsa_65: the holder also signs with an ML-DSA-65
    key of the same DID (VTI-KEY-103), and every proof it makes becomes a
    proof set of its classical proof and an mldsa65-jcs-2024 one
    (framework SPEC §4.7.4). signs_post_quantum says which.
  - did_peer::mint_pq_client_peer: a did:peer:2 with an Ed25519
    verification key (#key-1), an X25519 key-agreement key (#key-2) and an
    ML-DSA-65 verification key (#key-3), no service; about 2,700
    characters, inside auth/authenticate/0.4's 4,096.
    pq_client_holder_key builds its hybrid holder key.

  The set verifies all or nothing through the resolver that resolves
  did:peer with no I/O. Sessions and pnm move onto it in follow-ups.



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



## [0.81.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.80.0...cnm-cli-v0.81.0) — 2026-12-17


## [0.80.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.79.0...cnm-cli-v0.80.0) — 2026-12-17


## [0.79.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.78.0...cnm-cli-v0.79.0) — 2026-12-16


### Added

- **sealed-transfer**: Trust Tasks carry the v3 ML-KEM-1024 recipient key ([#3327](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3327))

The follow-ups to sealed transfer v3 (#3270, trust-tasks-tf #1558): every
  Trust Task that names a sealed-transfer recipient now carries an ML-KEM-1024
  key at its new version, so v3 is reachable end to end.

  - provision/integration/0.5: the holder's VP carries `mlKem1024Key` under its
    proof; the VTA seals v3 to it, and the holder refuses any other version. A
    VP naming both `kemKey` and `mlKem1024Key` is refused.
  - vta/attestation/mnemonic-export/1.3: a request may carry `mlKem1024Key`
    (at most one KEM key); the seed is sealed v3 to it.
  - keys/import-wrapping-key/0.3: the wrapping key publishes `mlKem1024Key`
    beside `kemKey`; the custodian opens v1, v2 and v3. Producers seal v3 when
    it is present (`Recipient::for_published_key`), and the DidSigned v3
    assertion binds the wrapping key's ML-KEM key.
  - vtc/storage/credentials/recipient/0.4: the community publishes an
    ML-KEM-1024 key derived from its signing seed and opens v3 blocks; `cnm`
    asks 0.4, then 0.3, then 0.2.
  - `RequestedSuite::V3`, and v3 in `open_bundle_by_version`.
  - `--suite v1|v2|v3` on `vta`/`pnm bootstrap provision-request` and
    `bootstrap request` (`cnm` too); `ProvisionRequestBuilder::sealed_transfer_v3`.
    Requests stay v2 by default: v3 is opt-in.
  - `[crypto] min_sealed_transfer_version = 3` is accepted, with a boot warning
    naming what it refuses (every external credential among them: no DID
    publishes an ML-KEM-1024 key to seal to).
  - Docs: the floor (security model, post-quantum design note), the suite
    choice in provision-integration, and the VTC note on storage credentials:
    the floor that matters for a `vta` config is the community's VTA's, which
    at 2 refuses a community whose DID publishes no X-Wing key.



## [0.78.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.77.0...cnm-cli-v0.78.0) — 2026-12-15


### Added

- **keys**: ML-KEM-1024 key-agreement keys ([#3265](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3265))

* feat(keys)!: ML-KEM-1024 key-agreement keys

  Add KeyType::MlKem1024 (FIPS 203), derived from the full 64-byte HMAC-SHA512
  output under `ml-kem-1024-key-derivation`. An ML-KEM key only agrees keys:
  the messaging role admits it beside X25519, a second (non-`ka`) template
  key-agreement slot may name it, and it never signs.

  Pin the Trust Task versions over keys/_shared/0.4 (keys list/0.5,
  create/0.4, import/0.5, show/0.4, set-exportability/0.4, export-secret/0.4;
  vta/dids create/1.4, keys/list/1.2, keys/add/1.4, update/1.3,
  keys/rotate/1.3, upgrade/1.3; vta/did-templates 3.4). Earlier versions
  leave such a key out, answer it absent or refuse it. The SDK client asks
  the newest version first and falls back. Add `didcomm_service_post_quantum`
  for the `didcomm/v2;env=pq-hybrid` accept profile, and `--key-type
  mlkem1024` to the CLIs.

  affinidi-tdk-rs is patched to a git rev until its ML-KEM-1024 release.



### Fixed

- **vta-sdk**: Own keys by role: sealed transfer on the operational key, every attestation key listed (VTI-VTA-009, VTI-KEY-082) ([#3308](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3308))

* fix(vta-sdk)!: own keys by role: sealed transfer on the operational key, every attestation key listed (VTI-VTA-009, VTI-KEY-082)

  A key-role identity's sealed-transfer producer assertion was signed with
  its attestation key: NodeKeyIds::from_document mapped `sealed_transfer`
  to `keyRoles.attestation[0]`. The assertion tells the bundle's one
  recipient which node sealed it and asserts no decision about anyone's
  membership, standing, authority or status, so under VTI-KEY-082 it is
  operational material, and VTI-VTA-009 forbids an attestation key from
  signing anything but attestation artefacts. This reached running VTAs:
  a did:webs VTA's own identity is minted with key roles, and its role keys
  carry no custodian record, so no key-use gate noticed.

  - vta-sdk `node_keys`: a key-role document maps `sealed_transfer` to its
    `operational` key (the authentication key), lists every
    `keyRoles.attestation` key in document order in the new
    `NodeKeyIds::attestation` (the ML-DSA-44 sibling included; VTI-KEY-080,
    VTI-KEY-103), and refuses, with the new `NodeKeyError::NoOperationalKey`,
    a key-role document whose only authentication candidate is an
    attestation key, rather than authenticating and sealing with it
    (VTI-KEY-081). Both types are `#[non_exhaustive]`.
  - vta-key-roles: `KeyUse::OperationalMaterial { did }`, served only by
    `did`'s own `operational` key; attestation, update and messaging keys
    are refused it.
  - vta-service: `SelfKeys` gains `attestation` (every attestation key) and
    `is_attestation`; `is_own_record` covers them. The producer-assertion
    signer goes through the new `key_custody::require_own_operational_key`
    before its key is loaded: a key the own document binds to
    `attestation` is refused whether or not a custodian record binds it,
    and a bound key is held to `KeyUse::OperationalMaterial`. Refusals are
    audited as `key.role_use_refused` with `security_alert`.
  - vtc-service: a key-role VTC bundle's ids mirror the document the same
    way.



## [0.77.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.76.0...cnm-cli-v0.77.0) — 2026-12-14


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



## [0.76.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.75.0...cnm-cli-v0.76.0) — 2026-12-13


### Added

- **git-ns**: Serve the git-ns/_shared 0.7 versions whose DIDs admit 4,096 characters ([#3260](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3260))

* feat(git-ns)!: serve the git-ns/_shared 0.7 versions whose DIDs admit 4,096 characters

- **vtc**: Serve vtc/storage/credentials/recipient/0.3 for long verification methods ([#3258](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3258))

Pins and serves `vtc/storage/credentials/recipient/0.3` (trust-tasks-tf
  #1552, under #1541's DID URL rule): 0.2's answer with `verificationMethod`
  bounded at 8,192 characters instead of 1,200.

  - 0.1 and 0.2 stay served. A verification method longer than 1,200
    characters is refused there (`taskFailed`, naming 0.3) rather than
    answered outside the version's own schema.
  - `cnm` asks 0.3 first, then 0.2 from a community that does not serve 0.3,
    then seals under v1 as before.
  - Conformance row (a 2,000-character method at 0.3), spine proof row, and
    `the_recipient_method_bounds_are_the_pinned_schemas`, which holds the
    handler's 1,200 to the 0.1 / 0.2 schemas and 8,192 to 0.3's.

  The console still asks 0.1 (`admin-ui/src/lib/storage-api.ts`); it moves
  with the next wire regeneration.



### Fixed

- **common**: Admit 4,096-character DIDs (post-quantum did:key) ([#3266](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3266))

* fix(common): admit 4,096-character DIDs (post-quantum did:key)



## [0.75.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.74.0...cnm-cli-v0.75.0) — 2026-12-12


### Added

- **keys**: ML-DSA-87 keys, keys/* over keys/_shared/0.3 and keys/sign-document/0.3 with mldsa87-jcs-2024 ([#3223](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3223))

Pin the Trust Task versions tt-tf #1531 published for ML-DSA-87 and the
  mldsa87-jcs-2024 suite, beside the versions they supersede, and serve them:

  - keys/{create,show,set-exportability,export-secret,sign,sign-jws,
    sign-document}/0.3, keys/{import,list}/0.4
  - vta/dids/create/1.3, and vta/did-templates/{create,get,list,update}/3.3
  - vta/dids/keys/*, recover, update and upgrade at their new versions are
    pinned but not served: no version of them has a handler yet.

  A version that cannot name mldsa87 never answers with it:

  - keys/list < 0.4 leaves an mldsa87 key out.
  - keys/show < 0.3 answers it absent.
  - keys/export-secret and keys/set-exportability < 0.3 refuse it as not found
    before acting.
  - keys/sign-jws and keys/sign-document < 0.3 refuse it keyTypeUnsupported.
  - vta/dids/create/1.2 refuses an mldsa87 layout with unsupportedKeyType.
  - vta/did-templates < 3.3 neither accepts nor returns a template naming
    mldsa87.

- **sealed-transfer**: Trust Tasks carry the post-quantum v2 recipient key ([#3184](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3184))

* feat(sealed-transfer): Trust Tasks carry the post-quantum v2 recipient key

  Pins provision/integration/0.4, vta/attestation/mnemonic-export/1.2,
  keys/import-wrapping-key/0.2, keys/import/0.3 and
  vtc/storage/credentials/recipient/0.2 from trustoverip/dtgwg-trust-tasks-tf#1518's
  branch, and serves the VTA's four:

  - provision/integration/0.4: the holder's VP carries kemKey (derived from its
    seed), the VTA seals v2 to it, and the holder refuses a v1 bundle.
  - vta/attestation/mnemonic-export/1.2: a kemKey is sealed v2 to.
  - keys/import-wrapping-key/0.2: an X-Wing key pair is generated with every
    wrapping key and held like its private half; every opener opens v1 or v2
    by the armor's version, and clients seal v2 when kemKey is present.
  - keys/import/0.3: served without privateKeyJwe; 0.1/0.2 and their JWE
    opener stay until they are unpinned.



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



## [0.74.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.73.0...cnm-cli-v0.74.0) — 2026-12-08


### Security

- Close open low findings, slice 1 (SEC-4254) ([#3126](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3126))


## [0.73.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.72.0...cnm-cli-v0.73.0) — 2026-12-06


## [0.72.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.71.0...cnm-cli-v0.72.0) — 2026-12-06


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

- **secrets**: Refuse argv keys and cleartext seed backends (SEC-4254) ([#3071](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3071))

Secrets at rest and key handling batch (VTI-B008, B011, B016, B019, B023,
  B039, B040, B067, B159, B169, B184).

  - vta-mcp / vtc-mcp refuse key material on argv (--agent-key, --holder-key,
    --hcp-client-key, inline --agent-secrets / --hcp-client-secrets JSON) and
    name the env var or file path to use instead.
  - A hardened VTA refuses to set up or start over a plaintext or config-seed
    master seed; VTA_HARDENED_ALLOW_INSECURE_SEED_BACKEND=1 is the dev opt-in.
  - Non-interactive hardened setup mints a random storage_key_salt when omitted.
  - The VTC no longer falls back to a plaintext secret file implicitly; set
    backend = "plaintext" explicitly.
  - room-host needs --secrets, or --allow-plaintext-identity, when it holds an
    identity; the mirror config is refused unless owner-only
    (vti_common::secure_file::ensure_file_owner_only).
  - The SDK file session backend re-hardens sessions.json before reading it and
    refuses one it cannot make owner-only.
  - The seed cache wipes an expired seed at expiry, not at the next read.
  - .gitignore excepts only /deploy/nitro/config.toml, not deploy/**.

- Sanitize untrusted text before printing or logging (SEC-4254) ([#3064](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3064))

Add one shared helper, vta_sdk::untrusted_text::sanitize_display (and
  sanitize_display_bounded / is_unsafe_display_char): escapes control
  characters (C0, DEL, C1, so ANSI CSI/OSC and CR/LF) and Unicode format
  characters (bidi overrides and isolates, zero-width) visibly, and bounds
  the length with a marker naming what was dropped. It lives in vta-sdk so
  the SDK, vti-common, the CLIs, vta-service and vta-mobile-core all reach it.

  Applied at every print and tracing field the report flagged:
  - VTI-B012 cnm backup import/export: envelope fields, VTC message and
    keyspace counts (counts list capped at 64 lines).
  - VTI-B030 pnm memory recall/plant output.
  - VTI-B032 consent approval prompt (approver set, fallback digest).
  - VTI-B054 trust-task error message bounded and escaped on parse.
  - VTI-B043 consent display_hint escaped and bounded in the mobile core.
  - VTI-B074 device rename log; a heartbeat display name carrying control or
    format characters is now ignored like any other malformed name.
  - VTI-B100 consent.revoke / consent.approver-set audit detail recorded as a
    JSON object instead of key=value text a value could extend.
  - VTI-B144 unauthenticated DID in the auth-challenge warning (128 chars).
  - VTI-B178 approver VIDs with whitespace or control characters are refused
    at approver-set; consent and step-up push logs escape approver/mediator.
  - VTI-B017 enclave-proxy escapes and bounds enclave log lines before
    printing them on the parent (local mirror: the crate is standalone).
  cnm's terminal_safe now uses the shared character predicate.

  Plaintext hops to DID- or operator-named hosts:
  - VTI-B018 pnm refuses a ws:// resolver URL to a non-loopback host, at
    `pnm config resolver-url` and when loading a hand-edited config.
  - VTI-B163 enclave-proxy refuses a ws:// or http:// mediator endpoint from
    a DID document unless the host is loopback.



## [0.71.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.70.0...cnm-cli-v0.71.0) — 2026-12-05


## [0.70.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.69.0...cnm-cli-v0.70.0) — 2026-12-04


## [0.69.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.68.0...cnm-cli-v0.69.0) — 2026-12-03


## [0.68.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.67.0...cnm-cli-v0.68.0) — 2026-12-03


## [0.67.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.66.0...cnm-cli-v0.67.0) — 2026-12-02


## [0.66.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.65.0...cnm-cli-v0.66.0) — 2026-12-02


## [0.65.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.64.0...cnm-cli-v0.65.0) — 2026-12-01


## [0.64.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.63.0...cnm-cli-v0.64.0) — 2026-12-01


## [0.63.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.62.0...cnm-cli-v0.63.0) — 2026-11-28


## [0.62.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.61.0...cnm-cli-v0.62.0) — 2026-11-28


## [0.61.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.60.2...cnm-cli-v0.61.0) — 2026-11-27


### Added

- **vtc**: Administrators set a community room's record members — replies and reactions ([#2824](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2824))

* feat(vtc): administrators set a community room's record members — replies and reactions

  A community-owned room's profile was written with its label and description
  only, so a room meant as a conversation started with replies and reactions
  off, and turning them on took a member holding `curate`. The community holds
  `admin` in every room it owns; its administrators now set them.

  Serves vtc/rooms/community create/0.6, update/0.5 and get/0.6 beside the
  earlier versions (trustoverip/dtgwg-trust-tasks-tf#1373):

  - create/0.6 `recordMembers` is written into the profile with the label and
    description (item 12), echoed and audited; absent is none.
  - update/0.5 `recordMembers` (the whole set) or `removeRecordMembers`; a set
    compares as a set, and a record-members-only change re-writes the profile.
    Neither given, the read-back's set is carried over as before.
  - get/0.6 answers what the profile listed at the community's last write —
    never a pending request's set (item 6).
  - `rooms::community_profile` keeps a requested set in a new
    `RecordMembersRecord` (`room-record-members:<room>`) until a write carries
    it; a set requested while a write is in flight keeps the room pending.
    Unknown values are never refused.

  The console's room form gains a "Replies and reactions" box beside Watch
  signals: ticked on create (sends kind, inReplyTo, writtenAt), shown and
  editable on a room's page, sent on edit only when it changed and keeping any
  other member a curator listed, with a note about members on an older reader.
  `cnm rooms create|update` take `--replies-and-reactions`, `--record-member`
  and (update) `--no-record-members`; `cnm rooms get` prints them.



## [0.60.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.60.1...cnm-cli-v0.60.2) — 2026-11-25


## [0.60.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.60.0...cnm-cli-v0.60.1) — 2026-11-24


## [0.60.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.59.0...cnm-cli-v0.60.0) — 2026-11-24


## [0.59.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.58.0...cnm-cli-v0.59.0) — 2026-11-24


## [0.58.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.57.0...cnm-cli-v0.58.0) — 2026-11-24


## [0.57.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.56.0...cnm-cli-v0.57.0) — 2026-11-18


### Added

- **vtc-service**: Serve vtc/storage/credentials/recipient/0.1 so the console seals for any DID method ([#2762](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2762))

* feat(vtc-service): serve vtc/storage/credentials/recipient/0.1 so the console seals for any DID method

  The console sealed a storage credential to the key it read from the
  community's same-origin /.well-known/did.jsonl. A did:webs community
  serves no log, so sealing always failed and the console fell back to
  `cnm`. A did:webvh community on a DID host failed the same way.

  The community now answers vtc/storage/credentials/recipient/0.1
  (trustoverip/dtgwg-trust-tasks-tf#1329):
  - It returns the Ed25519 key it opens sealed blocks with, as a did:key,
    plus the verification method that publishes it (item 2).
  - When its own DID resolves, the answer is checked against that
    document. If the document publishes a different signing key, the
    answer is `notPublished` (retryable) and carries no key, so nothing
    is sealed to a key that has rotated away (item 3).
  - It requires `vtc.rooms.admin`, the same authority as credentials/set
    (item 1).

  The console asks this task instead of reading did.jsonl. It accepts the
  answer only when it names the community's own DID (item 4) and seals to
  it as given (item 5).



## [0.56.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.55.0...cnm-cli-v0.56.0) — 2026-11-15


## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.54.0...cnm-cli-v0.55.0) — 2026-11-14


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



### Fixed

- **cli**: CLI and MCP operator UX sweep (confirmations, secrets off argv, JSON everywhere, room defaults, tool-level MCP errors) ([#2726](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2726))

* fix(cli): a corrupt profile is fatal, saves are atomic, one start-up for pnm and cnm, --version and completions



## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.53.0...cnm-cli-v0.54.0) — 2026-11-12


### Added

- **vtc**: A VTC can take a level-1 did:webs as its own DID ([#2698](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2698))

* feat(vta-sdk): vtc-host-classical, the VTC template a level-1 did:webs can carry

  A level-1 did:webs holds one key-state signing key, and CONVENTIONS.md 0.2
  §9.2 refuses vtc-host's second (post-quantum) signing slot as keyAlgorithm and
  forbids a VTA to drop what a template describes; the template keys block has no
  optional slot (vta/did-templates/* 3.1). So a did:webs VTC (VTI-KEY-001) names a
  template that does not ask for the key: vtc-host-classical, vtc-host less the
  pq-signing slot, its verification method and its assertionMethod reference.
  It is derived from vtc-host when loaded, not shipped as a second file, so the
  two cannot drift (pinned by a test rendering both). The §9.2 check is
  unchanged: vtc-host stays refused, every other refusal stands.

  The §9.2 service rule reads a `{DID}#…` id as the DID's own fragment: a
  service supplied whole as a variable (SERVICE_TSP, SERVICE_DIDCOMM) keeps the
  placeholder, because a whole-value substitution is not substituted again, and
  was refused under did:webs as "not a fragment".



## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.52.0...cnm-cli-v0.53.0) — 2026-11-10


### Added

- **acl**: Purpose of use on ACL entries and memory reads (VTI-ACL-100 – 110) ([#2539](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2539))


## [0.52.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.51.0...cnm-cli-v0.52.0) — 2026-11-09


### Added

- **vtc-mcp**: Act as yourself — wallet sign-in for members, a signing-key delegation for administrators ([#2483](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2483))

* feat(vtc-mcp): sign the bridge in as yourself through your wallet

  The bridge becomes the starter of the trigger-link wallet sign-in the member portal and the operator console use (auth/oob/request, redeem, cancel), so a person's own assistant acts with their standing instead of an enrolled agent entry: no new ACL row, no duplicate member. vtc-client gains the starter side (signin: the portal's sign-in config, the trigger link, request, redeem polls with the match number, cancel; always over the HTTPS door, presenting the portal's origin and naming the starter; VtcError::SignIn), and a session client now keeps its own key for that door. vtc-mcp gains vtc_sign_in, vtc_sign_in_finish (answers with the match number for the person to compare in their wallet, then the session) and vtc_sign_in_cancel; vtc_status reports signedInAs. A member sign-in arms the portal's delegation for the bridge's key; an admin sign-in is a console session only, and administrative writes still need a signing-key delegation the bridge cannot obtain yet (operator page section 11). The starter's three auth/oob steps are ReadOnly in the shared table: nothing happens without the person's approval. Also fixes a phase 3 defect: the bridge now enables the SDK's acl-setup, as cnm and vta-mcp do, so a freshly minted did:key's mediator ACL is set on connect instead of the mediator silently dropping its messages.



## [0.51.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.50.0...cnm-cli-v0.51.0) — 2026-11-05


## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.49.0...cnm-cli-v0.50.0) — 2026-11-05


### Added

- **vtc-service**: Preview a network before joining it — vtc/networks/preview/0.1, the console's join form and cnm networks preview ([#2464](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2464))
- **boards**: Appoint a board's facilitators (VTI-BRD-090 – 093) ([#2459](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2459))

Serves vtc/boards/facilitators/{add,remove,list}/0.1. Any facilitator of a board
  appoints an active member to facilitate it: a resource grant of vtc.boards.manage
  at board:<boardId> on the member's own entry, beside their role, delegated by and
  bounded to the signer's own holding, so a member with no administrative role can
  run one board and nothing else. A facilitator steps down; only a holder of
  vtc.boards.manage unqualified ends someone else's appointment. When the appointer
  departs or stops facilitating the board, the appointment goes to an
  acl.grants.review item (boardGrants) and is withdrawn on decline or at the
  deadline; deleting the board withdraws every appointment to it. Every change is
  audited as BoardChanged by entry, never DID.

  The grant/review/withdraw machinery of group managers moves to
  acl::appointment and now serves both kinds; ResourceGrant::confers answers
  vtc.boards.manage for the exact board only.



## [0.49.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.48.0...cnm-cli-v0.49.0) — 2026-11-05


### Added

- **vtc-service**: Join a network from the console's Networks page or cnm networks ([#2458](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2458))

The community side of Verifiable Trust Network membership (vtc/networks/*/0.2) had no
  caller: no console page and no cnm command sent join, leave or repudiate.

  - Console: Community → Networks (/admin/networks, vtc.config.admin) lists the
    memberships with their credentials (the network's listing and grant, the community's
    acknowledgement or repudiation, the registered groups), and joins, leaves or rejects a
    listing through the console's operation-bound step-up. A network's invitation links to
    /admin/networks?join=<network url>&network=<network DID>. A roleUnassigned refusal adds
    a row for the role; only groups with a DID of their own are offered.
  - cnm networks list | show | join <url> --network <did> [--group role=groupId]... |
    leave | repudiate, through cnm's step-up hand-off.
  - join, repudiate and leave now run every check that would refuse them before asking for
    the step-up (join_preflight, repudiate_preflight, leave_preflight), so a join that
    cannot succeed costs the administrator no passkey gesture (VTI-APV-015).
  - vta-sdk exposes the vtc/networks/{list,show,join,leave,repudiate}/0.2 schemas to the
    OpenAPI document, so the console's wire types are generated, not written by hand.

- **elections**: Read a deleted board's election tombstone (VTI-BRD-009) ([#2455](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2455))

A deleted board's elections each keep a tombstone (VTI-BRD-007/008),
  but nothing served it, so no voter could check a receipt against the
  community's kept heads once the board was gone (VTI-VOT-053).



## [0.48.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.47.0...cnm-cli-v0.48.0) — 2026-11-04


## [0.47.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.46.0...cnm-cli-v0.47.0) — 2026-11-04


### Added

- **boards**: Closing a board ends its voting; delete closed boards, keeping tombstones for a set retention (VTI-BRD-005 – 008) ([#2444](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2444))

Closing a board (open → closed, or straight to archived) now ends the
  voting on it (VTI-BRD-006): each idea's election open for voting is
  closed early, so its count is final; one not yet open, or not yet
  registered, is cancelled and its idea not selected; one whose manifest
  does not allow closing early runs on, and the close answers which
  (`closing.runningToClose`). The board is stored closed first; each end
  is recorded on its election (`ElectionRecord::pending_end`) before the
  ballot box is asked, asked at once in the background, and retried by
  the elections sweeper — its one retry owner — until answered. The
  facilitator's request never waits for the ballot box. A closed board
  opens no election (VTI-BRD-005). Every board election is opened with
  `allowEarlyClose: true`, and a template stating `false` is
  `templateInvalid` (VTI-BRD-030); the console and `cnm boards init`
  starter templates allow it.

  `vtc/boards/delete/0.1` (VTI-BRD-007, VTI-BRD-008): vtc.boards.manage
  unqualified and a step-up bound to the request, spent only after every
  check passed; a board that is open is `notClosed`, one with an election
  still running `electionsRunning`. Audited before anything goes. Removes
  the board, its ideas and notes, and each election's record and ticket
  rows; each election keeps a `Tombstone` — identifier, manifest digest,
  kept board heads, never title, roll or tickets — for
  `[boards] tombstone_retention` (days, default 365; 0 keeps none;
  "forever"). The sweeper removes tombstones past their retention.

  - cnm: `boards delete <id> --reason`, `boards close` prints how the
    voting ended; refusals print the fix (close first, which elections
    run, the passkey gesture).
  - console: "Close and end voting", the closing summary in the toast,
    and "Delete board" (closed boards, board managers only) with the
    title typed, a reason, and the bound passkey gesture.
  - vtc-client: `boards_delete`. vta-sdk: the delete schemas in OpenAPI.
  - Pins vtc/boards/delete/0.1 and the updated vtc/boards/update/0.1.
  - docs/03-vtc/boards.md: closing, archiving, deleting, retention.



## [0.46.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.45.0...cnm-cli-v0.46.0) — 2026-11-04


### Added

- **cli**: `pnm boards` and `cnm boards` for community boards ([#2431](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2431))

Members and facilitators can now work a community board from the
  command line (VTI-BRD-001 – 080), as the portal and console already do.

  - vtc-client: `boards` — every `vtc/boards/*` task, each request read
    against its pinned schema before it is sent (`checked`), and each
    task's declared error codes (`declared`).
  - vta-cli-common: `commands::boards` — a member's acts signed by their
    own VTA (`vault/sign-trust-task`), never a key the CLI holds, and
    checked to be the same document, proof aside, before sending.
    `take-tickets` takes each open idea's ticket in its own request, a
    random pause apart, so tickets do not arrive together (VTI-BRD-034).
  - pnm: `boards list|show|propose|update|withdraw|notes|note|
    withdraw-note|take-tickets`.
  - cnm: `boards init` (offline starter board, valid against
    `vtc/boards/create` as written), `create|list|show|update|close|
    archive|decide|select|notes|hide|unhide`. Refusals print the command
    that fixes them.
  - docs/03-vtc/boards.md: *From the command line*.



## [0.45.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.44.0...cnm-cli-v0.45.0) — 2026-11-03


### Added

- **voting**: Credential rolls proven at the ticket claim, and elections shown only to whom they concern (VTI-VOT-015 – 018, VTI-VOT-025 – 029) ([#2395](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2395))

* build(specs): pin the credential-roll and election-privacy task versions

  voting/_shared/0.4 and every task carrying it (dtgwg-trust-tasks-tf #1008,
  #1010, #1011): voting/election/register/0.4, show/0.4;
  vtc/elections/create/0.5, show/0.6, list/0.5, tickets/issue/0.3;
  vta/pcs/voter/register/0.5, voter/read/0.6, vote/0.4, vote-encrypted/0.5,
  trustee/{deal,justify,keys}/0.5, enrol/0.4, read/0.4. Older versions stay
  pinned.



## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.43.1...cnm-cli-v0.44.0) — 2026-11-02


### Added

- **voting**: TextReleaseThreshold may be as low as 1, disclosed below 10 (VTI-VOT-065) ([#2379](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2379))

* build(specs): pin voting/election register+show 0.3, vta/pcs voter/vote/trustee next versions, vtc/elections create 0.4 + show 0.3

  The voting/_shared/0.3 manifest lets textReleaseThreshold be as low as 1
  (VTI-VOT-065); every task carrying the manifest moves a version. The old
  versions stay pinned; their bundles take the registry's deprecation note.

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



## [0.43.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.43.0...cnm-cli-v0.43.1) — 2026-11-01


### Added

- **vtc**: List the trusted ballot boxes, and choose one in the manifest builder ([#2370](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2370))

Pins and serves vtc/elections/ballot-boxes/list/0.1 (trustoverip/dtgwg-trust-tasks-tf#998):
  an elections manager reads the voting services the community trusts (VTI-VOT-082), each
  with the operator and sameOperator that members are told when an election names it
  (VTI-VOT-090). The answer is read from the same live [voting] configuration create checks
  ballotBox against, so the two cannot disagree; a holder without vtc.elections.manage is
  refused with permissionDenied (VTI-VOT-080).

  - vtc-service: the handler (behind `voting`), the spine registration, a conformance
    witness, and the proof census entry (the specification recommends a proof; the
    capability check refuses an unsigned caller regardless).
  - vtc-client: `elections_ballot_boxes`.
  - cnm: `cnm elections ballot-boxes`, and the ballotBoxNotTrusted fix now points at it.
  - Console: the manifest builder's ballot-box field is a choice from the list, noting when
    the community's own operator runs the box; "Another DID…" keeps typing available, and a
    VTC that does not serve the task falls back to the typed field. A typed DID the list
    does not hold is flagged before create, since create would refuse it.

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



## [0.43.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.42.0...cnm-cli-v0.43.0) — 2026-10-30


## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.41.0...cnm-cli-v0.42.0) — 2026-10-30


### Added

- **vtc**: Move a community role with vtc/members/role/set/0.1 and stop serving acl/change-role/0.1 ([#2347](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2347))

* feat(vtc)!: move a community role with vtc/members/role/set/0.1 and stop serving acl/change-role/0.1

  The community-role move (member, moderator, issuer, admin, custom roles) is
  now `vtc/members/role/set/0.1`; `acl/change-role/0.1` is no longer served,
  sent or pinned. `acl/change-role/0.2` still moves the administrative role.

  The handler makes the specification's checks 1-7 in order, each with its
  declared code: vtc.roles.assign (permissionDenied), no self-move in either
  direction (VTI-OPS-050, VTI-ACL-052), notFound, roleNotRecognized
  (details.offendingRole) / roleNotAssignable (`application` onto or off),
  stateMismatch (details.currentRole), the requester covering the entry
  (VTI-ACL-050), and fromRole == toRole answered `changed: false` with no
  gesture and no write (SPEC 7.2).

  The role-change ceremony carries items 8-18: authority follows the role
  only where it is exactly the one the current role implies;
  delegationExceedsGranter (axes); lastRoleAssigner checked before the policy
  and again under the write's lock (VTI-APV-009); the policy sees whether the
  move confers or withdraws authority and may not choose a different role
  (deniedByPolicy); the bound step-up and parked consent (VTI-OPS-051,
  VTI-APV-018/019); the compare-and-swap re-checked under LAST_ADMIN_LOCK
  (item 14); the role credential returned as roleVac; and a new
  CommunityRoleSet audit event (from/to, authority before/after, approval,
  action id, reason).

  The response is the generated type: subject, role, previousRole, changed,
  approval, entry (AclEntry 0.2) and roleVac. vtc-client's acl_change_role
  becomes members_role_set; `cnm access change-role` and the admin console
  send the new task. Approver summary templates are added for the new task
  (server and console pins); the 0.1 templates stay for history.

- **auth**: Answer step-ups with auth/step-up/approve-response/0.7, and stop serving 0.4 and 0.6 ([#2346](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2346))

Every step-up answer moves to approve-response 0.7
  (trustoverip/dtgwg-trust-tasks-tf#983). A user-verified WebAuthn assertion
  by the approver's own registered passkey is evidence on its own, so the admin
  console answers unsigned. A delegated key's proof never counts as the
  approver's. A didSigned or approverSigned answer, and every denial, still
  needs the approver's own proof.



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

- **git-ns**: Speak only the current git-ns bridge versions (job 0.6, event 0.5, result 0.2) ([#2331](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2331))

The VTC sent `git-ns/bridge/job` 0.4 and 0.5 beside 0.6, and served
  `git-ns/bridge/event` 0.1 to 0.4 and `git-ns/bridge/result` 0.1 beside the
  current versions, for the released bridge. `vgi-bridge` has sent only job
  0.6, event 0.5 and result 0.2 since v0.26.0, and nothing outside VTI speaks
  the older versions, so they go:

  - Jobs go out as `git-ns/bridge/job/0.6` only, and only to a bridge that
    lists 0.6 in its `trust-task-discovery` answer. `bridge_job_support` no
    longer records or picks 0.4 / 0.5 (`BridgeJobSupport::job_type`), and the
    downgrade to an older job version is gone. A bridge that lists only 0.4
    and 0.5 is sent nothing: in-line jobs are refused with "upgrade the
    bridge", queued jobs wait, and a queued `closePullRequest` is dropped and
    the namespace's administrators told the gate is not enforced. A discovery
    record stored by an earlier VTC still reads.
  - `git-ns/bridge/event` 0.1-0.4 and `git-ns/bridge/result` 0.1 are no
    longer served (refused `unsupportedVersion`); the read-as-0.5 and
    read-as-0.2 conversion shims are removed.
  - The VTC asks bridges with `trust-task-discovery/0.3` instead of 0.2. 0.3
    only adds the optional `acceptanceWindow` to the response; the request is
    unchanged, and `vgi-bridge` answers 0.3 since v0.26.0.

  Docs, vtc-service/CLAUDE.md, the cnm `notRevertible` guidance, the admin
  console's gate-unenforced label and the default git_ns.rego comments now
  name job 0.6.



## [0.41.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.40.0...cnm-cli-v0.41.0) — 2026-10-28


### Added

- **vtc**: Serve acl/*/0.2 and acl/list/0.3, keeping change-role/0.1 for the community role ([#2323](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2323))

* feat(vtc)!: serve acl/*/0.2 and acl/list/0.3, keeping change-role/0.1 for the community role

  The VTC stops serving the superseded `acl/*` versions:

  - `acl/{grant,show,update,revoke}/0.1` are gone; `acl/*/0.2` (AclEntry 0.2, every authority axis explicit) is the only form.
  - `acl/list/0.2` → `acl/list/0.3`: `pageSize` → `limit`, response `cursor` → `nextCursor` (absent on the last page), `truncated` removed. The cursor stays bound to the filters and direction it was minted under (`acl/list:cursorMismatch`).
  - `acl/change-role/0.2` moves the **administrative** role.

  **Kept on 0.1: `acl/change-role/0.1`.** It is still the only door onto the **community**-role ceremony (member ↔ admin, role-VAC re-mint, promotion serialisation, the bound step-up and VTI-APV-018/019 consent). `acl/change-role/0.2` moves the administrative role only, and the community role has no 0.2 task of its own, so dropping 0.1 would remove the operation outright. It is served beside 0.2 as `ACL_CHANGE_COMMUNITY_ROLE_TYPE`; the consent gate, the summary templates and the bound step-up now name it explicitly rather than through the 0.2 constant.

- **vta**: Finish deleting a context whose DID host is gone (vta/contexts/delete/1.1) ([#2320](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2320))

* chore(deps)!: trust-tasks-rs 0.36, affinidi-tdk 0.36, affinidi-messaging-sdk 0.44, mediator 0.48

  One trust-tasks-rs in the graph again, at 0.36.1 — the first release
  carrying vta/contexts/delete/1.1 (trust-tasks-tf #967). TDK moved in
  lockstep (affinidi-tdk-rs #978: affinidi-tdk 0.36, affinidi-messaging-sdk
  0.44) and so did the mediator (affinidi-messaging-mediator #46, released as
  0.48.0: test-mediator, mediator-admin, mediator-tui).

  trust-tasks-rs 0.36 emits trust-task-error/0.6, which adds the
  unsupportedExtension and indeterminate standard codes (framework 0.7,
  SPEC §8.3). Both services' framework_error_type_uri() move to 0.6 so an
  unrouted refusal speaks the same version as a routed one — the drift
  unrouted_and_routed_errors_agree_on_the_type_uri exists to catch — and the
  fixtures standing in for this workspace's own refusals follow, keeping
  one error version in vtc-service's binding census. Fixtures for foreign
  peers (a DID host) keep 0.5: a consumer still accepts it (SPEC §5.2).
  vta-sdk and the admin console recognise any trust-task-error/ version.

  0.36 also marks every prebuilt spec module deprecated in favour of
  trust-tasks-build. The workspace already allows `deprecated`;
  vta-external, vti-vetting-pcs and vta-persona did not inherit the
  workspace lints, and now do.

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

- **auth**: Serve only the current auth, audit/list, policy, task-consent and discovery versions ([#2313](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2313))

The VTA, the VTC and every client in the workspace move off superseded Trust
  Task versions of these families, and the services stop serving the old ones:

  - auth/authenticate 0.1/0.2 -> 0.3 (proxied-login members; a `principal` that
    is not the signer is refused `delegationNotRecognized`), auth/refresh 0.1 ->
    0.2, auth/revoke-session -> 0.2, auth/signing-key/enroll 0.1 -> 0.2.
  - auth/step-up/approve-response 0.1/0.2/0.3 -> 0.6 on the VTA (one typed
    handler; vta-mobile-core builds 0.6, a bound approval may carry no
    `sessionId`).
  - auth/oob/{request,redeem,claim} 0.1 -> 0.2, grant 0.1/0.2 -> 0.3, respond
    0.1 -> 0.3 (`claimClosesAt`, `decisionClosesAt`, `sessionEndsAt` as RFC 3339
    instants rather than epoch seconds), on the VTC and the member portal.
  - audit/list 0.1 -> 0.2 and policy/list 0.2 -> 0.3 (`limit`/`nextCursor`),
    policy/upsert 0.1/0.2 -> 0.3 (`created` -> `wasCreated`), on both services
    and their clients.
  - task-consent/decision 0.1 -> 0.2, trust-task-discovery 0.1 -> 0.3.

  An approval rule names its task by exact versioned Type URI, so a stored rule
  naming a version the VTA no longer serves would never match again and the task
  it gated would run ungated. `vta_policy::approvals::RETIRED_TASK_TYPES` maps
  each retired version to its successor; boot moves stored rules onto it, and the
  policy write path refuses a new rule naming a retired type.

  Deliberately not moved, because a peer outside this workspace pins them:

  - auth/step-up/approve-request stays at 0.2 on the VTA: the fielded approvers
    (vta-mobile-agent-ios, which routes by a hard-coded 0.1/0.2 type list, and the
    browser plugin) accept only 0.1 and 0.2.
  - the VTC still serves auth/step-up/approve-response/0.4 beside 0.6, for the
    console's unsigned session-passkey answer, which 0.5 onward forbids.

- **vta**: Serve only the current keys/list, consent/list, persona and did-management versions ([#2318](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2318))

The VTA and its clients move off these superseded versions, and the VTA stops
  serving the old ones:

  - keys/list 0.1 -> 0.2: paging moves from `offset`/`total` to `cursor` +
    `limit` -> `nextCursor`. The VTA pages by key id under a cursor bound to the
    filters it was minted for, and refuses one it did not issue. The did-secrets
    bundle export, `fetch_context_secrets` and pnm's mediator console follow the
    cursor; `pnm`/`cnm keys list` take `--cursor` in place of `--offset` and print
    the next one.
  - consent/list 1.0 -> 1.1 (`since` -> `syncToken`, `cursor` ->
    `nextSyncToken`; the VTA offers neither yet, so only the version moves).
  - persona/correlation/analyze 1.0 (retired) and 1.1 -> 1.2 (a finding's `why`
    -> `reason`), persona/profile/timeline 1.0 -> 1.1 (an event's `at` ->
    `occurredAt`; an event stored as `at` still reads). The retired
    persona/facet/{put,list,delete}/1.0 aliases are no longer routed: use
    persona/world/*.
  - The VTA's outbound did-management vocabulary: did/list 0.1 -> 0.2, which the
    hosting service already serves (`cursor`/`nextCursor` in place of
    `offset`/`total`; the reconcile reads until no cursor is offered),
    server/register and registry/admin-register 0.1 -> 0.2, and the retired
    did/{publish,enable,disable} and domain/disable replaced by did/set-state and
    domain/set-state.

- **git-ns**: Serve and send only the current git-ns/* versions ([#2314](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2314))

trust-tasks-rs 0.35 deprecates every superseded Trust Task version and
  withdraws each about 90 days later. Every current git-ns version is already
  in 0.35, so the VTC moves to it and stops serving the old ones (refused
  `unsupportedVersion`).

  Served now, at the current version only:
  - git-ns/namespace/bind 0.2 (from 0.1), namespace/reseat 0.4 (from 0.3)
  - git-ns/repo/adopt 0.3, repo/archive 0.3, repo/transfer 0.3 (from 0.1),
    repo/create 0.4 (from 0.3)
  - git-ns/right/grant 0.4 and right/revoke 0.4 (from 0.3),
    right/break-glass 0.2 and right/ratify 0.2 (from 0.1)
  - git-ns/drift/resolve 0.4 (from 0.1 revert-only and 0.3)
  - git-ns/roles/reproject 0.2 (from 0.1)
  - git-ns/view 0.6 (from 0.1, 0.2, 0.4 and 0.5): one handler for the member's
    view and `scope: administrator`
  - the administrator's reads: namespace/list 0.2, repo/list 0.2,
    right/list 0.3, right/issued-by-departed 0.3, bridge/job/list 0.4 (from
    0.1 and 0.2), projection/show 0.3, account/list 0.2, activity/list 0.3
  - git-ns/right/break-glass-notice is sent at 0.2 (from 0.1)

  On the wire: a record's `breakGlass.at` is `recordedAt`
  (git-ns/_shared/0.6), a break-glass notice's `at` is `occurredAt`, an
  activity item's `at` is `occurredAt`, and a repository's `lastCheck.at` is
  `concludedAt`. Ratifying names `breakGlassAt` as before, read from
  `breakGlass.recordedAt`.

  Nested repository paths (git-ns/_shared/0.6): a repository resource is
  `<forge-host>/<owner>/<repo-path>` with 1 to 21 path segments of up to 255
  characters, so `gitlab.com/acme/platform/tools/cli` is one repository of the
  namespace `gitlab.com/acme`. A repository contains only itself: a right on
  `gitlab.com/acme/platform` is no right on `gitlab.com/acme/platform/tools/cli`.

  The bridge's own tasks keep their older versions beside the current ones,
  because the released bridge (OpenVTC/verifiable-git-infrastructure
  `vgi-bridge` v0.25.0) still speaks only them: it sends `git-ns/bridge/event`
  0.3 by default (0.1, 0.2 or 0.4 as configured) and `git-ns/bridge/result`
  0.1, and takes `git-ns/bridge/job` 0.4 and 0.5. So the VTC now accepts
  bridge/event 0.1 to 0.5 and bridge/result 0.1 and 0.2, and sends each job
  as the newest bridge/job version the bridge lists in `trust-task-discovery`
  — 0.6, else 0.5, else 0.4 — and a job naming a repository only 0.6 can
  carry to no bridge without 0.6 (bridge/job 0.6, *Changes from 0.5*). Those
  older bridge versions go once a bridge release speaking the current ones is
  deployed.

  One divergence kept, not introduced here: git-ns/drift/resolve 0.3 and 0.4
  read an unreported role map as the default one; this VTC still refuses an
  adopt with `git-ns:roleMapUnknown` until the bridge reports its map,
  failing closed.

  Clients move with it: the admin console (Repos plugin, member portal,
  openapi.json and wire.ts regenerated, list-limits.json), `cnm git`, and
  vtc-client, whose `git_ns_view` now takes `administrator` and `break_glass`
  and replaces `git_ns_view_v2`, `git_ns_view_v4` and `git_ns_view_v5`;
  `git_ns_drift_resolve` (0.4) replaces `git_ns_drift_resolve_v3` and the
  deprecated 0.1 form, and `GIT_NS_DRIFT_RESOLVE_TYPE` replaces
  `GIT_NS_DRIFT_RESOLVE_V3_TYPE`. vta_sdk::openapi's `GitNsView01*` wrappers
  are `GitNsView06*`.

- **vtc**: Serve only the current action list, live channel, storage, website, relationship-lifecycle and step-up notice versions ([#2310](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2310))

trust-tasks-rs 0.35 deprecates every superseded Trust Task version and
  withdraws each about 90 days later. The VTC moves to the current version of
  each task below and stops serving the old ones, which are now refused
  `unsupportedVersion`. Every current version is already in trust-tasks-rs
  0.35.3.

  | Task | Was served | Now |
  |---|---|---|
  | vtc/admin/actions/{list,show,cancel,acknowledge} | 0.1, 0.2 | 0.3 |
  | vtc/admin/events/subscribe (stream of event) | 0.1–0.4 (event 0.1–0.4) | 0.6 (event 0.5) |
  | vtc/operator/offline-write (record type) | 0.1 | 0.2 |
  | vtc/storage/configs/{create,update} | 0.1, 0.2 | 0.3 |
  | vtc/storage/configs/retire | 0.1 | 0.3 |
  | vtc/storage/credentials/set | 0.2 | 0.3 |
  | vtc/rooms/storage/assign | 0.1 | 0.2 |
  | vtc/rooms/storage/migrate | 0.1, 0.2 | 0.3 |
  | vtc/website/files/list | 0.1 | 0.3 |
  | vtc/relationships/{suspend,restore} | 0.1 | 0.2 |
  | vtc/members/step-up-passkey-notice (sent) | 0.1 | 0.2 |

  On the wire:
  - An action's approvals name their instant `decidedAt` (was `at`,
    actions/_shared/0.3). A cooling-off is always category `coolingOff` with
    `landsAt` and `cancellableBy`; 0.1's `ext.coolingOff` rendering is gone.
  - An operator's offline write is raised under `offline-write/0.2`, its record
    naming the instant `writtenAt`. Items raised before this build are stored
    under 0.1 and shown as 0.2 (`at` read as `writtenAt`), so no stored action
    needs a migration.
  - The live channel's request names its resume token `resumeToken` (was
    `since`), and its hints name their instant `observedAt` (was `at`). The
    topic set is 0.4's; there is no per-version topic set any more.
  - Every parked storage operation's next step expects
    `vtc/admin/actions/show/0.3`.
  - storage/configs/retire 0.3 item 3: a config is refused `migrationsInbound`
    (with `details.migrations`) while a migration of room files onto it is
    queued, running or paused — including one that kept its target after the
    room was reassigned. The check is made again when a parked retirement
    executes, under the storage lock, and a fresh migration's target is
    re-checked under the same lock, so no migration onto a config starts between
    the check and the config leaving `active`. 0.1 had no such refusal.
  - website/files/list 0.3: an item's `modifiedAt` is `updatedAt`, and
    `nextCursor` is absent on the last page, never `null`.
  - relationships suspend/restore 0.2: a superseded or withdrawn edge's
    `state.at` is `endedAt` (vtc/_shared/0.4/relationship-lifecycle).
  - step-up-passkey-notice 0.2: the notice names its instant `occurredAt`.

  Action summaries: templates are added for the current storage task versions
  (pinned in the build and in the console). The templates for the versions no
  longer served stay, so an action recorded under one still renders in the
  history. A parked storage operation recorded under a version no longer served
  cannot execute after an upgrade; it fails its recheck and must be asked again.

  Clients move with it: the admin console (live channel at 0.6 with no
  discovery-based version choice, the action list and storage at the current
  versions; openapi.json and wire.ts regenerated), vtc-client (`list_actions`,
  `show_action`, `cancel_action` at 0.3) and `cnm actions watch` (subscribe
  0.6, event 0.5), `cnm storage` (credentials/set 0.3).

- **vtc**: Serve only the current vtc/rooms, storage, groups, directory, registry and relationships tasks ([#2308](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2308))

trust-tasks-rs 0.35 deprecates every superseded Trust Task version and
  withdraws each about 90 days later. Every current version below is already
  in 0.34, so the VTC moves to it now and stops serving the old one.

  Served now (old versions refused `unsupportedVersion`):
  - vtc/directory/entries/list 0.2, vtc/directory/export 0.2,
    vtc/directory/notes/list 0.2 (from 0.1)
  - vtc/groups/list, vtc/groups/members/list, vtc/groups/requests/list 0.2
    (from 0.1)
  - vtc/registry/records/list 0.2, vtc/registry/sync-jobs/list 0.2,
    vtc/registry/sync-jobs/retry 0.2 (from 0.1)
  - vtc/relationships/list 0.3 (from 0.2), vtc/relationships/revoke 0.2
    (from 0.1)
  - vtc/rooms/community/create 0.4 (from 0.1-0.3), get 0.3 and list 0.3
    (from 0.1-0.2), update 0.3 (from 0.1-0.2), members/remove 0.2 (from 0.1)
  - vtc/rooms/get 0.3 (from 0.1-0.2), vtc/rooms/list 0.2 (from 0.1)
  - vtc/storage/configs/get and list 0.2 (from 0.1)

  On the wire: a paged response's `nextCursor` is absent on the last page,
  never null; a hosted room's `createdAt`, `updatedAt` and `epochExpiresAt`
  are RFC 3339 strings (vtc/_shared/0.3/room-storage); sync-jobs/retry
  reports an in-flight job `inFlight` (was `notFailed`). A community room is
  always created with its profile written into it, and a removal always
  withdraws the member at an open or attributed room's host.

  Clients move with it: the admin console (openapi.json and wire.ts
  regenerated), vtc-client, and `cnm rooms`, which no longer falls back to
  older versions and tells the operator to upgrade a VTC that does not
  serve the current one. vta_sdk::openapi drops the superseded wrappers.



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



### Chore

- **deps**: Trust-tasks-rs 0.36, affinidi-tdk 0.36, affinidi-messaging-sdk 0.44, mediator 0.48 ([#2319](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2319))

One trust-tasks-rs in the graph again, at 0.36.1 — the first release
  carrying vta/contexts/delete/1.1 (trust-tasks-tf #967). TDK moved in
  lockstep (affinidi-tdk-rs #978: affinidi-tdk 0.36, affinidi-messaging-sdk
  0.44) and so did the mediator (affinidi-messaging-mediator #46, released as
  0.48.0: test-mediator, mediator-admin, mediator-tui).

  trust-tasks-rs 0.36 emits trust-task-error/0.6, which adds the
  unsupportedExtension and indeterminate standard codes (framework 0.7,
  SPEC §8.3). Both services' framework_error_type_uri() move to 0.6 so an
  unrouted refusal speaks the same version as a routed one — the drift
  unrouted_and_routed_errors_agree_on_the_type_uri exists to catch — and the
  fixtures standing in for this workspace's own refusals follow, keeping
  one error version in vtc-service's binding census. Fixtures for foreign
  peers (a DID host) keep 0.5: a consumer still accepts it (SPEC §5.2).
  vta-sdk and the admin console recognise any trust-task-error/ version.

  0.36 also marks every prebuilt spec module deprecated in favour of
  trust-tasks-build. The workspace already allows `deprecated`;
  vta-external, vti-vetting-pcs and vta-persona did not inherit the
  workspace lints, and now do.



## [0.40.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.39.0...cnm-cli-v0.40.0) — 2026-10-27


### Added

- **vtc**: Serve the current vtc/auth, list, manifest and resend versions only ([#2298](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2298))

The VTC stops serving superseded Trust Task versions in the vtc/auth,
  join-requests, members, endorsements, endorsement-types and vetting
  families, and every in-repo sender (admin console, member portal,
  vtc-client, cnm-cli) moves to the current version:

  - vtc/auth/admin-session 0.1 -> 0.2: `expiresAt` is an RFC 3339
    date-time, not Unix seconds.
  - vtc/auth/recognise/challenge 0.1 -> 0.2: `expiresAt` RFC 3339.
  - vtc/auth/recognise 0.2 -> 0.3: `data.accessExpiresAt` RFC 3339.
  - vtc/{members,join-requests,endorsements,endorsement-types}/list
    0.1 -> 0.2: `nextCursor` is absent on the last page, never `null`.
    Fixed at the cause: `vti_common::pagination::Paginated` now omits a
    `None` cursor (no list schema requires the member, so 0.1 lists
    still conform).
  - vtc/join-requests/manifest: 0.3 no longer served (0.4 only); the
    0.2/0.3 generated vocabulary types (VettingRequirements,
    CommunityBranding, RequestedAttribute, Criterion) are replaced by
    0.4's throughout, including vta_sdk::openapi wrappers
    (JoinManifest04*), vtc-client and cnm-cli.
  - vtc/vetting/vetters/resend 0.1 no longer served (0.2 only);
    VETTING_VETTER_RESEND_TYPE now names 0.2 and the *_0_2_* constants
    are removed. A non-administrator naming `memberDid` is refused
    permissionDenied (0.2 Conformance item 2).

  vtc/install/claim/{start,finish} 0.2 is deliberately left served: 0.3
  is a different ceremony (claim under a DID the founder already holds,
  with a step-up approver), and its own specification says "a passkey
  install keeps using 0.2". Retiring 0.2 would remove passkey install.

  admin-ui openapi.json and wire.ts regenerated.



## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.38.0...cnm-cli-v0.39.0) — 2026-10-26


### Added

- **vtc**: Ambient and sealed storage auth, GCS, and vtc/storage/* 0.2 ([#2271](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2271))

Implements trustoverip/dtgwg-trust-tasks-tf#866 on the VTC.

  - Serves vtc/storage/configs/{list,get,create,update}/0.2 beside 0.1, each
    version answered at its own (a 0.1 reader is shown a config without its
    `roleArn`, and `notAllowed` as `required`), and
    vtc/storage/credentials/set/0.2.
  - `ambient` and `sealed` authentication for `s3` and `gcs`, gated by the host
    operator (`[rooms.files.auth]`, absent = off; create/0.2 item 9). A refusal
    is `authNotAllowed` with `details.reason` (doesNotFitKind,
    roleArnNotApplicable, disabledByHost); a config whose mode the host
    withdrew reports `notAllowed` and can be moved off it (update/0.2 item 8).
  - Room-scoped credentials (create/0.2, "Room-scoped credentials"): one per
    (config, room or probe scope, read/write/delete), never the bucket, at most
    15 minutes, memory only, never used unscoped. S3 ambient: STS AssumeRole of
    `roleArn` (else the host's role, else the identity's own) with a session
    policy written by a JSON encoder, optional `aws:SourceIp`; sealed AWS keys:
    GetFederationToken; R2/B2/MinIO keys presign single objects. Requests are
    SigV4-presigned here (aws-sigv4) and go through the existing PresignedBlobs.
    GCS (new backend, object_store): ADC or an operator-named service account
    impersonated for 900 s, or a sealed service-account key minted at Google's
    own token endpoint, exchanged at Google STS under a Credential Access
    Boundary whose condition a CEL builder quotes.
  - Sealed credentials (credentials/set/0.2): opened with the community's key
    (new additive `SealedPayloadV1::StorageCredential` in vta-sdk), checked as
    received against `SealedStorageCredential`, kind and configId, stored
    encrypted in a new `storage_credentials` keyspace excluded from backup and
    cleared on import, reported by an HMAC fingerprint, never returned, logged
    or audited, destroyed when replaced or when `auth` leaves `sealed`; the
    parked action drops the sealed block when it closes.
  - Console: storage forms speak 0.2 (S3/GCS, VTA account/ambient/sealed,
    roleArn, moving auth), sealed configs labelled as no protection against the
    machine's operator. `cnm storage {list,get,credentials set}` seals the
    credential to the community's DID.
  - Docs: docs/03-vtc/room-storage.md, data-rooms-files.md §7.4.

- **voting**: Community voting — polls, surveys and elections with blind tickets, a separate ballot box and trustee-encrypted levels (VTI-VOT-001 – 100) ([#2239](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2239))

* feat(voting): vti-voting, PCS voting tickets, casts and the ballot box

  Phase 0 of community voting (design: community voting, draft VTI-VOT-*):
  the cryptographic core on the Predicate Credential System, no wire types
  until the voting/* Trust Task family is specified.

  - registrar: the community's voting helper key, under its own deployment
    label (`<community>#voting-pcs`) and key-derivation info, so it is never
    the vetting key. Issues tickets blind under `voter/<election>`,
    sequentially under one lock.
  - voter: a fresh key per election, the blinded ticket request, the cast:
    `attest_in_context` for a hash-to-curve election point, with the
    community, election, manifest digest and ballot bytes bound into the
    context (VOT-012).
  - ballot_box: verifies on the published `hvk` alone (VOT-007); the tag is
    the per-election nullifier, recorded once under the revote rule
    (VOT-002) through an atomic NullifierStore.

  Measured (examples/scale.rs, 500 voters, release, M5 Max): issuance
  2.0 ms (~500/s per VTC), cast 3.2 ms, admit 3.0 ms (~330/s per core),
  recount 0.21 ms per ballot on 18 threads (~1 min for 300,000); a cast's
  attestation is 248 bytes compressed.

  publish = false until its first published consumer.



### Fixed

- **cnm**: Build the step-up and enrol links on the console's origin, not the API base ([#2267](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2267))

`cnm git` printed the operation-bound step-up link (and the step-up passkey enrolment link) by appending `/admin/step-up` to the profile's VTC base. That base is the `VTCRest` endpoint the DID document advertises, which carries the API mount: `https://vtc.example/v1`. The console is a sibling mount on the same host, so the link landed on `/v1/admin/step-up`, which a VTC serving a community website answers with its home page, and an operator following the printed link saw no step-up form.

  `console_url` now keeps the base's origin and sets the path to `/admin/<page>`, dropping the API mount, any query and any fragment. A base that does not parse as a URL falls back to the old appending behaviour. Both `step_up_url` and `enrol_url` go through it; a test pins that a `/v1` base yields `https://vtc.example/admin/step-up#request=…`.

  Seen on a single-administrator community while recording `git.repo.own` under the VTI-APV-022 waiver: the printed link showed the website, and the console's step-up page at `/admin/step-up` with the same fragment worked.



## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.37.0...cnm-cli-v0.38.0) — 2026-10-18


## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.36.0...cnm-cli-v0.37.0) — 2026-10-18


### Added

- **vtc**: Vtc/rooms/community/members/remove 0.2 — a removed member is refused at the room's host at once ([#2175](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2175))

* feat(vtc): vtc/rooms/community/members/remove 0.2 — a removed member is refused at the room's host at once

  The community half of trust-tasks-tf #804. A member removed from a room the
  community owns kept every credential the room gave them, honoured at the host
  until `validUntil`; on an `open` room removal withdrew nothing at all.

  `vtc/rooms/community/members/remove/0.2` (0.1 still served, unchanged):
  - item 2, admitted member: `open` — the community's VTA withdraws them
    (`rooms/owner/revoke`, one `subject` withdrawal, delivered to this community
    as the room's host); `attributed` — `rooms/owner/group/remove/0.2`,
    withdrawing first and then advancing (a member with no leaf is withdrawn
    alone); `private` — `group/remove/0.1`, the group alone;
  - item 3: an open offer is withdrawn, and on `open` and `attributed` its
    credentials at the host too;
  - recorded only once the VTA answered and, on `open`/`attributed`, the host
    accepted the withdrawal; a refused delivery is `keyHolderRefused`, an
    unconfirmed one `keyHolderUnavailable`;
  - item 4: the answer carries `revocation` (the list's head) and `revokedAt`
    beside `member` and, on a sealed tier, `epoch`; the `ext` notice says what
    the tier's removal does.

  The removal is one function (`rooms::departures::remove_member`) used by the
  administrator's request and by the departure worker ([#2156](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2156)), so a member who
  leaves the community is withdrawn at the host of every room it owns too. Every
  departure removal now asks the VTA, so a pass stops at the first silent VTA.

- **vtc**: Community rooms carry their own name — create 0.3 and update 0.2 write the label and description into the room ([#2179](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2179))

Implements the community side of trustoverip/dtgwg-trust-tasks-tf#807:
  vtc/rooms/community/create/0.3 and vtc/rooms/community/update/0.2, on top
  of the community-room details ([#805](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/805)).

  - create 0.3 (step 5, items 8-9): once the room is stored, the community's
    own VTA is asked (rooms/keys/profile/write, as the community, with this
    VTC as host) to write the label as the profile's `name` and the
    description as its `description` — never the tags. The answer's
    `roomProfile` is `written` only when the VTA answered written, otherwise
    `pending`; the room stands either way.
  - update 0.2 (items 10-12): a change of label or description writes the
    profile again, first reading the current one and carrying over the tags,
    emoji and ext a curator set in the room; a room made before create 0.3 (or
    one still pending) is written even when nothing changed, and that is not
    audited as a change; a tags-only change answers `unchanged`. The change to
    the owner's record never depends on the write. Update 0.1 still never
    reaches the VTA.
  - rooms::community_profile: the one retry owner for `pending` profiles — a
    record per room (`room-profile:<room>`, beside the owner's record),
    written pending before the VTA is asked and written only after it
    answered, one attempt per due room per pass with a capped backoff and
    jitter (1 min to 6 h), always writing the room's label and description as
    they are at the attempt, so a later update supersedes a pending one.
  - get/list carry ext["org.openvtc"].roomProfile (written / pending with the
    retry state / none); the console shows it on a room's page and creates at
    0.3 and updates at 0.2, toasting a `pending`; cnm rooms create/update use
    0.3/0.2 (falling back to 0.2/0.1 against an older VTC) and get/list show
    the state.
  - The community's entry at its VTA needs `room-open` for the profile tasks:
    added to the capabilities the VTA-access fix commands name, and to the
    docs. The community's own authority already confers admin, write and
    curate (create item 6), so item 12's re-issue is never needed here.
  - Both new versions dispatched, with conformance entries, OpenAPI wrappers
    (openapi.json and wire.ts regenerated) and the console manifest.

- **vtc**: Community-room details administrators can see, edit and track (trust-tasks-tf #805) ([#2170](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2170))

* build: raise the trust-tasks-rs floor to 0.31.14 (trust-tasks-tf #805)

  0.31.14 carries vtc/rooms/community/update/0.1, the 0.2 community-room
  create/get/list and vtc/rooms/offers/list/0.2.

- **vtc**: A VTA permission refusal shows the pnm commands that fix it ([#2160](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2160))

When the community's VTA refuses a community-room step for lack of
  permission, the console and `cnm rooms` show the `pnm acl` commands that
  fix the VTC's entry at its VTA, filled in with the VTC's DID and contexts.

  The entry must cover the context holding the VTC's own DID, not only the
  `[rooms.community]` context: the VTA acts as the community only for a DID
  in a context the entry covers, and a scope covers descendants, never a
  parent. An entry scoped to `vtc-test/rooms` with the DID in `vtc-test` is
  refused "... is not a persona you may act as".

  The fixes ride `vtc/rooms/community/list`
  (`ext["org.openvtc"].communityRooms.vtaAccess`), answered to holders of
  `vtc.rooms.manage`, not the refusal: a trust-task-error message may not
  carry consumer-internal state such as VTA contexts, and keyHolderRefused's
  details admit only the VTA's code and message. Each fix names the refusals
  it answers, so clients apply one rule set as data. The list also warns
  when the rooms context is outside the DID's context or `vta_context` is
  unknown.

  New optional config key `vta_context` (written by `vtc setup`) records the
  VTA context holding the VTC's DID; absent, the commands use a placeholder.
  Docs gain a troubleshooting section; quickstart §12 now passes
  `--contexts vtc`.



## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.35.0...cnm-cli-v0.36.0) — 2026-10-16


### Added

- **cnm**: Cnm rooms — run the rooms the community owns; docs ([#2142](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2142))

* feat(cnm): cnm rooms — run the rooms the community owns; docs

  `cnm rooms {create,list,get}` and `cnm rooms members {add,remove,list}` over
  vtc/rooms/community/*, signed as the profile's administrator identity, changes
  through the bound passkey gesture as `cnm git` changes are. vtc-client
  re-exports the community_rooms / room_offers spec modules.

- **vtc**: Direct admission on the generated vtc/members types (trust-tasks-rs 0.31.9) ([#2138](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2138))

* build(deps): trust-tasks-rs 0.31.9 — vtc/members/admit and make-membership (trust-tasks-tf #784)



## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.34.0...cnm-cli-v0.35.0) — 2026-10-15


## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.33.0...cnm-cli-v0.34.0) — 2026-10-13


## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.32.0...cnm-cli-v0.33.0) — 2026-10-12


## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.31.1...cnm-cli-v0.32.0) — 2026-10-11


## [0.31.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.31.0...cnm-cli-v0.31.1) — 2026-10-11


## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.30.0...cnm-cli-v0.31.0) — 2026-10-11


### Changed

- **vtc**: Drop vtc-client's unused bearer token and the uncalled persona REST route ([#2023](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2023))

* refactor(vtc-client): keep no bearer token, and say what the VTC's REST surface now is

  Every verb `vtc-client` sends is a signed Trust Task, and the last bearer
  routes it called are gone, but the client still stored the access token
  `connect` obtained and its docs still described verbs "on bearer REST until
  they have a Trust Task".

  - `VtcClient` no longer holds a token. `connect` still runs the
    challenge-response login: it is the up-front access check, so a DID the VTC
    does not know is refused where `cnm` can print the fix rather than on the
    first verb. Its token was read by nothing but `Debug`, which now reports
    whose signing key is held.
  - Docs: the vetting-admin "stays on bearer REST" note,
    `VtcError::NoRestTransport` (now: no REST base and no session to carry a
    Trust Task), `with_key`, and the `self.token` mentions in `git_ns` and
    `rooms`.
  - vtc-service: the surface-task and join-discovery comments no longer say
    those verbs keep a REST route; the persona route's exception rows say what
    is true — `vtc/relationships/persona/0.1` has no upstream specification,
    which is why the spine cannot dispatch it.
  - cnm: the withdrawal hint pointed at `GET /v1/join-requests/<id>/vetting`,
    which is not mounted; it now points at the join request in the console.
  - admin-ui: a comment named `POST /v1/schemas/accepts` for what is
    `vtc/schemas/accepts/register`.



## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.29.0...cnm-cli-v0.30.0) — 2026-10-06


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.28.0...cnm-cli-v0.29.0) — 2026-10-06


## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.27.1...cnm-cli-v0.28.0) — 2026-10-05


## [0.27.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.27.0...cnm-cli-v0.27.1) — 2026-10-04


### Added

- **vtc**: A cooling-off suspends its subject, and single-administrator mode can remove now (VTI-APV-019, VTI-APV-022) ([#1944](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1944))

* feat(vtc): a cooling-off suspends its subject, and single-administrator mode can remove now (VTI-APV-019, VTI-APV-022)

  Removing another unrestricted administrator when nobody else can consent
  waits out a cooling-off (acl.removal_cooling_off, default 24 h). Until now
  the subject kept full authority for that whole window, and in
  single-administrator mode there was no way past it.

  Suspension (vtc-action-list.md §8.2). From the moment a cooling-off
  reduction is raised until it lands or is cancelled, the subject's entry
  authorizes nothing. The suspension is set on the entry wherever it is read
  (acl::storage::get_acl_entry / list_acl_entries), and VtcAclEntry::can,
  can_any and can_approve answer false for it, so every gate refuses without a
  per-handler check. The signed administrative door (resolve_admin_claims,
  console keys included), the git-ns door (acting_as), require_capability and
  ACL reads refuse with a message naming the action and when it lands. The
  subject can still sign in, read the action list (callerRole: subject) and
  cancel a request of its own; its event stream carries only actions and the
  mode banner. It approves and decides nothing, acknowledges nothing, and is no
  role assigner for the attrition guard; raising a cooling-off checks the guard
  as though the subject were already gone, and only one cooling-off runs on a
  subject at a time. Its sessions are revoked at suspension, as any reduction's
  are. The row is never changed, so cancelling restores it exactly. A
  suspended subject cannot raise a counter-removal, so the first to act wins
  outright; refuse_if_reduced_first stays as a backstop.

  The suspension is derived from the open action and kept beside the entry as
  a marker (suspended:<did> in the ACL keyspace). admin_actions::save writes
  it before an action that suspends and lifts it after one that no longer does
  (R2.1), so a crash can only over-restrict, and reconcile_suspensions settles
  either half at start (before serving), on every sweep, and after a restore.

  Remove now (vtc-action-list.md §8.5, single-administrator mode only). No new
  task: a reduction's payload carries ext["org.openvtc"].immediate =
  {confirm, actionId?}. confirm must be the subject's DID (or the action id
  being landed), checked before any gesture; the gesture is bound to the
  payload digest, which includes `immediate`, so a gesture for the delayed
  removal is never spent on the immediate one or the reverse (VTI-APV-015).
  Sending the same operation with `immediate` naming an open cooling-off lands
  it now. Refused without the mode (naming the cooling-off and that the mode
  is host-set), on a mismatched confirmation, without the gesture, and by the
  attrition guard. Audited Critical as SingleAdminMode reductionImmediate
  before the write, then AuthorityReducedUnopposed, and the subject is told.
  The landed cooling-off closes landedAfterCoolingOff with ext landedNow; a
  reduction that never waited enters the history with the same marker.

- **vtc**: A subject may relabel its own entry; single-administrator mode is one person under many identifiers (VTI-ACL-052, VTI-APV-022) ([#1941](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1941))

Implements trustoverip/dtgwg-vti-spec#54 and #55 (both merged).

  VTI-ACL-052 item 2 — a subject may change its own entry's label and
  nothing else, on every door that writes it (acl/update 0.1 and 0.2,
  acl/grant re-stating the same entry, vtc/members/update). No step-up: the
  label confers no authority (VTI-ACL-001). The change is audited as a
  MemberUpdated row naming the old and new label and `labelSetBySubject`,
  and the entry carries `label_set_by_subject` (serde-default false,
  cleared when anyone else sets the label), shown to other parties as
  `ext["org.openvtc"].labelSetBySubject` on acl/list and acl/show 0.2 — an
  ext member, so the published response schemas are untouched. A request
  that changes the label and anything else is refused whole. A subject's
  own write never re-affirms a delegation under review.

  VTI-ACL-052 item 3 (as widened by #55) — in single-administrator mode a
  subject whose entry has unrestricted act scope (granting::is_unrestricted:
  a community-admin acting everywhere with its full ceiling) may modify its
  own entry on acl/update/0.2 and acl/change-role/0.2. It takes the
  subject's step-up bound to the operation (VTI-APV-015) and a Critical
  SingleAdminMode{event: selfEditWaived} row written before the write
  (acl::single_admin::authorize_self_edit), and is refused if it would leave
  no live unrestricted entry (narrowing, demoting or shortening the life of
  the only one). Ending the subject's vtc.roles.assign is attrition-checked
  like any removal. Every other self-edit is refused as before, and the
  refusals now say what the subject may do instead.

  VTI-APV-022 ([#55](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/55)) — single-administrator mode waives second-party consent
  whether or not other administrators' entries exist: one person may hold
  an administrator entry per device, and the node cannot tell one person's
  identifiers from two people's. gesture_then_consent_for and the session
  door's require() no longer test for an empty approver set; git-ns rule 7
  is waived the same way (others_eligible is gone). A reduction of another
  administrator (VTI-APV-019) is not parked for a third party's consent in
  the mode: it takes the unopposed path — step-up, notice to the subject,
  Critical row — and keeps its cooling-off, which now lands in the mode even
  with a third administrator present (recheck_cooling_off and the sweeper's
  invalidation skip the "a third party can now consent" check).



## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.26.0...cnm-cli-v0.27.0) — 2026-10-04


### Added

- **vtc/git-ns**: PR-open gate — close pull requests from openers the policy does not allow ([#1937](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1937))

* feat(vtc/git-ns): PR-open gate — close pull requests from openers the policy does not allow

  The VTC side of git-ns/bridge/event 0.4 (pullRequestOpened) and
  git-ns/bridge/job 0.5 (closePullRequest), trustoverip/dtgwg-trust-tasks-tf#723,
  published in trust-tasks-rs 0.27.3 (now the workspace floor).

  - bridge/event 0.4 is served (and so listed in trust-task-discovery) beside
    0.1-0.3, which are read as 0.4; every earlier event kind is unchanged.
  - On pullRequestOpened for a repository recorded active in a bridge-mode
    namespace, the author (matched by forge + id through account links) is
    checked against the gitNamespace policy's new settings: pr_open
    ("anyone" default | members | committers | maintainers | {"roles": [...]}),
    pr_open_overrides (per namespace / repository), pr_exempt (default
    ["dependabot[bot]"]), pr_close_message and pr_join_hint. Owners and
    maintainers (explicit or implied), the bridge's app account and exempt
    logins are always allowed; unlinked accounts only under "anyone". A reopen
    by an owner, maintainer or the bridge is an override; anyone else's
    re-checks the author.
  - A disallowed pull request gets a queued closePullRequest job whose message
    renders only {author} (login), {repo}, {community} and {join_hint}.
  - Jobs go as 0.5 to a bridge that lists 0.5 and as 0.4 to a 0.4-only bridge;
    closePullRequest never goes to a bridge without 0.5, whose namespace's
    administrators are told once (gitNs.pullRequest.gateUnenforced).
  - Only closes are recorded: the job (activity gitNs.job.closePullRequest) and,
    on a succeeded close, the audit row gitNs.pullRequest.closed
    {number, author login, level}. bridge/job/list 0.1 omits closePullRequest
    jobs, whose kind its JobKind enum does not yet name.

  Hygiene, not the merge gate: the required commit-trust check is unchanged and
  the gate fails open.

- **vtc/git-ns**: Single-administrator mode waives git self-grant separation of duties ([#1936](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1936))

* feat(vtc/git-ns): single-administrator mode waives git self-grant separation of duties

  A community in single-administrator mode (VTI-APV-022, #1925) has one
  administrator. Fixed rule 7 of git-ns/right/grant/0.3 still refused every
  elevated self-grant, so `cnm git adopt <repo> --owner <own DID>` failed with
  git-ns:selfGrantNotAllowed. Break-glass left records nobody could ever ratify.

  Single-administrator mode now reaches rule 7. It uses the same discipline as
  the consent waiver (`git_ns::single_admin`):

  - Only where nobody else is eligible. `others_eligible` reuses
    `admin_consent::approvers_for` over the namespace's `git.ns.admin`. That
    covers the break-glass deciders and any approve scope reaching them. It also
    counts any other member whose git rights could make this grant (rules 1 and
    2). One eligible party, or the mode off, and the refusal stands.
  - Every path the rule covers: right/grant, repo/create (implied repo.create
    naming self as owner), repo/adopt naming self, namespace/reseat to self, and
    drift/resolve adopt for one's own account. The rules accept a `Waivable`
    token only for that exact actor, right and resource. Rules 1, 2 and 5, the
    granter-covers floor, the consent-class gate and policy all still apply.
  - Requires the requester's operation-bound step-up. This is the break-glass
    mechanism (`bound_step_up`), bound to the document actually signed (for an
    adoption, the drift/resolve document).
  - Writes a Critical `SingleAdminMode { event: selfGrantWaived }` audit row
    before the write. It names the rule, task, digest, git-ns action, right and
    resource. If the audit write fails, the operation is refused and nothing is
    recorded.
  - Marks the result. The record carries `singleAdmin { at, task }`, which is
    never published. The answer carries `ext.org.openvtc.selfGrantWaived`.
    git-ns/view 0.4/0.5 lists waived records under the same ext member. The ACL
    resource grant shows `selfGrantWaived: true`. A `gitNs.right.selfGrantWaived`
    activity item is written.
  - Counts for invariants. Waived records count toward the last-owner and
    last-admin invariants, unlike unratified break-glass.

- **vtc**: Live admin console — a hint-only event stream over HTTPS (binding 0.3 streamed responses) ([#1932](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1932))

* feat(vtc): live admin console — a hint-only event stream over HTTPS (binding 0.3 streamed responses)

  An open admin console now holds one live channel per session:
  `vtc/admin/events/subscribe/0.1` POSTed as a signed document to the ordinary
  `/v1/trust-tasks` door with `Accept: text/event-stream, application/json;q=0.5`,
  answered as an HTTPS binding 0.3 §2.1 streamed response — the signed
  `#response` as the first SSE event, `vtc/admin/events/event/0.1` hints after it
  (one document per `data:` line, no `event:` field, SSE `id` = resume token,
  heartbeats as comments). No new route; every other task is unchanged.

  Hints only: `topic`, `at`, `resumeToken`, and `count` on actions /
  acknowledgements / joinRequests. Never a record, an id or a DID. The console
  reacts only by re-reading the topic's own signed read, so authorization stays
  on every read.

  VTC (`vtc-service/src/admin_events`, `trust_tasks/event_tasks.rs`):
  - a process-wide broadcast bus fed from the storage seams (action save/delete,
    join-request store/delete, member store/delete, ACL store/delete, config
    overrides, community profile); no row data travels on it;
  - effective topics = requested ∩ readable (joinRequests needs vtc.join.decide,
    config needs vtc.config.admin); standing re-checked on every ACL change,
    before every hint and once a heartbeat — a shrink ends the stream;
  - per-recipient digests so a change the caller's read would not show sends no
    hint; at most one hint per topic per second;
  - refusals stay JSON and open no stream (notAdministrator, streamUnavailable,
    tooManyStreams, permissionDenied, malformedRequest for a Last-Event-ID that
    disagrees with `since`); 5-minute issuedAt window; a replayed subscribe
    answers 204 (its response is never recorded for redelivery);
  - resume tokens are MAC'd, per-caller masked positions under a per-process
    key; unknown/foreign/expired `since` → `resumed: false`, never an error;
    in-memory history 10 min / 4096 changes;
  - the stream ends with the client, at shutdown, when the signer's ACL entry,
    console-key delegation or document expiresAt lapses, after an hour, or on a
    write stalled for 2× heartbeat; never a trust-task-error after the response;
  - caps: 5 concurrent streams per administrator, 256 in all;
  - hints are signed with the VTC key (proof RECOMMENDED);
  - no lock held across an await (R1.3).

- **vtc**: Custom roles, capability approver sets, admin-key rollover and capability-driven console (VTI-CLT-025 – 032, VTI-APV-018) ([#1927](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1927))

Phase C2 of role-based administration (docs/05-design-notes/vtc-admin-roles.md).

  Single-administrator mode (VTI-APV-022, #1925): ChangeRoles and RestoreBackup
  go through gesture_then_consent_for, so with the mode on and nobody else
  eligible they run on the requester's bound gesture, the waiver audited
  Critical; both are tested. A restore replaces the audit log, so its waiver row
  is written again into the restored log after the commit.

  Custom roles (§6.2). vtc/roles/{define,list,show,delete}/0.1 are served on the
  signed-document spine with the generated types. A role is a record in the acl
  keyspace (role:<name>, carried by a backup), resolved onto every entry read
  from its stored definition; an entry naming an undefined role confers nothing,
  sign-in included (VTI-ACL-011). define/delete take vtc.roles.assign +
  vtc.approvals.admin, the requester's bound gesture and the N-of-M consent of the
  other holders (new Act::ChangeRoles). A ceiling is bounded by what the requester
  and every approver hold and may approve (exceedsDefinerAuthority, VTI-ACL-042,
  -071); git.commit.sign is additive and never in a ceiling. delete is refused
  while any entry (expired ones too) or pending grant holds the role (inUse),
  counted and removed under the admin-set lock a custom-role grant commits under.

  Approver sets (§7). may_approve reads approve authority alone (VTI-ACL-040), so
  the least-privilege approver counts for every act (VTI-ACL-041); a test covers
  every Act.

  Departed-granter review (§6.3). A removed, narrowed or expired granter's
  grants become one acl.grants.review action for the holders who may approve
  vtc.roles.assign (the subjects excluded): approve re-affirms each grant the
  approver covers, decline withdraws at once, a lapse is withdrawn by the
  delegation sweeper (kept as the backstop; it now also notices expired
  granters).

  Key rollover. acl/swap-key/0.1 rolls the signer's own entry to a new key with
  exactly its authority (VTI-CLT-025 – 032, VTI-ACL-052): no console key, a
  required short-lived VP-JWT link proof from the new key addressed to the VTC,
  AclKeyRotated audited before one atomic move_if_unchanged, the member row and
  delegatedBy pointers following the key, old sessions revoked. A member's own
  rotation now re-points delegations too. cnm community continue rotates the
  granted key this way; cnm community rotate rotates a configured one
  (vtc-client: VtcClient::acl_swap_key). Note: VTI-ACL-054 – 058 (hand-off
  markers) are a different mechanism and are not implemented here.

  Backup restore. backup/finalize-import with confirm: true is previewed, then
  parked (Act::RestoreBackup) for the holders of vtc.backup.restore; approvers see
  the payload without its password, and the staged bundle is kept alive for the
  action's lifetime.

  Console. auth/whoami returns the caller's live capabilities (the published
  member) and ext["org.openvtc"].{adminRole, approves}; navigation and action
  buttons render per capability; a Roles page lists, defines and deletes roles
  through the action list; the new action kinds have pinned summary templates.

- **vtc**: Single-administrator mode, set at install, for communities with one administrator (VTI-APV-022) ([#1925](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1925))

A community run by one person has nobody to give second-party consent
  (VTI-APV-014, -018 - 020). Without this, its administrator could add a
  colleague or change an authority rule only through the offline break-glass.
  VTI-APV-022 lets a node run in single-administrator mode instead. This
  implements it at the VTC.

  - Config: `[acl] single_admin_mode` (default false). Host configuration
    only (item 1). It is read at start, kept out of the runtime registry,
    and refused by name by `config/patch` and `vtc/config/import`, with the
    host-side fix in the refusal. It is written to config.toml only when on.
  - Setup: `vtc setup --single-admin` (interactive and `--from`),
    `single_admin_mode = true` in the setup TOML, and an interactive
    "Run as a single-administrator community?" (default No). Setup warns when
    it is chosen beside `co_admin_did`, because the mode has no effect while
    that administrator is eligible.
  - Gate: where the approver set is empty and the mode is on, the consent
    gate neither refuses nor parks. The requester's operation-bound step-up
    (VTI-APV-015) stands in for the consent. Spending it writes a Critical
    `SingleAdminMode{consentWaived}` audit row naming the requirement, task,
    kind and digest. The row is written before the write, and a failure to
    audit refuses the operation. Once the write lands, the operation enters
    the action history marked `ext.org.openvtc.consentWaived`. A non-empty
    approver set parks exactly as before (item 2).
  - Reductions (VTI-APV-019) are unchanged and keep their cooling-off.
    Removing the subject at once would let one credential first remove the
    only other eligible party and then act on the waiver
    (vtc-action-list.md section 8.5).
  - Boot (item 4): Critical `inEffect` at every start with the mode on, and
    `enabled`/`disabled` when the value differs from the last start (stored in
    the install keyspace). A start that cannot audit does not proceed.
  - Visibility (item 3): `vtc/admin/actions/list` carries
    `ext.org.openvtc.singleAdminMode`. The console shows a permanent,
    non-dismissable banner on every page and a dashboard tile, and marks
    waived operations in Actions. `cnm actions list` prints a notice and marks
    waived operations.
  - Docs: admin-access section 2.1a, bootstrap runbook, non-interactive setup
    and example TOML, vtc-action-list section 8.5, vtc-admin-roles section 7,
    the infographic, and CLAUDE.md.

  Adds the `AuditEvent::SingleAdminMode` variant to vti-common. The enum is
  `#[non_exhaustive]`, so this is additive.

- **vtc**: Trust-tasks 0.27 — cooling-off actions, the reduction-pending notice, offline-write records, and approver-device approvals ([#1922](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1922))

trust-tasks-rs 0.27.1 (trust-tasks-tf #719) specifies what the action list's
  A2 phase had to express by workaround. This adopts it.

  - trust-tasks-rs and its sibling crates move to 0.27.1, in lockstep with the
    TDK release built on it: affinidi-tdk 0.23, affinidi-messaging-sdk 0.33,
    affinidi-messaging-test-mediator 0.18 (mediator 0.37), and
    affinidi-messaging-mediator-{admin,tui} 0.8. The graph holds one
    trust-tasks-rs (and one trust-tasks-proof), so the mediator `MediatorAcl` is
    one type and no bridge is needed. 0.27.0's typed git-ns
    `ActivityItem.source` needed no change: the VTC builds that response from
    JSON, and its wire is unchanged.
  - `vtc/admin/actions/{list,show,cancel,acknowledge}/0.2` are served beside 0.1.
    At 0.2 a cooling-off (VTI-APV-019) is category `coolingOff` with `landsAt`
    and `cancellableBy: requester`, no threshold, expiry or approvers remaining,
    closes `landedAfterCoolingOff`, and its subject sees it as `callerRole:
    subject` in `all` and `history`, never `waitingForMe`. 0.1 keeps answering
    as before (`ext["org.openvtc"].coolingOff`, `thresholdMet`). A parked
    operation's next step expects show/0.2. vtc-client, cnm and the console use
    0.2; cnm and the console count down to `landsAt`.
  - A reduction parked for its cooling-off sends the subject
    `vtc/members/authority-reduction-pending-notice/0.1` (durable push). The
    landing still sends the authority-reduced notice (`unopposed`); a cancelled
    one reduces and sends nothing more. Landing never waits on delivery.
  - An operator's offline write (VTI-VTC-023), the emergency bootstrap
    included, is raised with `typeUri` the record type
    `vtc/operator/offline-write/0.1` and the record `{command, dids, host, at}`
    as payload, replacing the URN placeholder and four per-command templates
    with one pinned template. The emergency marker now records the recovery DID
    and the administrators it wiped. A document of the record type answers
    `unsupportedType`; the manifest census lists it as embedded-only.
  - The console approves with the admin's approver device through the plugin's
    `approveDecision` (vta-browser-plugin #293): the device signs a
    decision-purpose statement over the per-approver salted wire digest, and
    the wallet signs `task-consent/decision/0.2` carrying it as `approverSigned`
    evidence. Precedence: approver device, passkey, wallet signature alone,
    then the `cnm consent approve` guidance.
  - A crash between a `policy/upsert` revision write and its effect marker was
    reconciled `failed` although the revision existed, because the upsert moves
    no state pin (CLAUDE.md R2.1). An executing action's revision is now stored
    under an id derived from the action and execution
    (`admin_actions::policy_revision_id`), so the row is its own evidence.

- **vtc**: Administration is role-based — capabilities, built-in roles and explicit act scope (VTI-ACL-030 – 037, VTI-APV-018) ([#1924](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1924))

Phase C1 of docs/05-design-notes/vtc-admin-roles.md. A VTC ACL entry no longer
  reads "admin with an empty context list" as unrestricted: it carries explicit
  administrative authority beside its community role.

  Model (vtc-service/src/acl/capability.rs, entry.rs)
  - VtcAclEntry gains adminRole (seven built-ins: community-admin, moderator,
    vetting-lead, repo-manager, credential-officer, auditor, approver; custom
    roles are a C2 placeholder), act all|none, capabilities ceiling|none|listed
    with resource qualifiers (git-ns, git-repo, policy, criterion) and additive
    grants, approve and approveCapabilities. Absent means none.
  - A typed registry of 20 capabilities with authority-conferring flags. The
    effective set is ceiling ∩ listed (plus additive), and every gate asks one
    question: entry.can(capability, resource). No authority list is tested
    with is_empty().

  Gates (§4)
  - Every require_super_admin / is_super_admin / "any admin" gate is replaced
    by the specific capability. Reads need any administrative role; writes need
    their capability. Console sign-in admits every administrative role. git-ns
    community-admin standing is git.ns.admin unqualified.
  - vtc/members/update refuses a move to or from a community role that implies
    an administrative role (moderator, issuer, admin) with adminRoleForbidden;
    acl/change-role carries the bound gesture for it.

  Consent (VTI-APV-018, -019, -009)
  - APV-014 generalises to any authority-conferring capability: approvers are
    holders of the same capability at a covering qualifier who may approve it;
    the requester (and, for a reduction, the subject) is excluded. A2's
    after_reduction, agreements, cooling-off, record_effect and notices are
    kept; actions record the capabilities at stake. An expiry put on or brought
    forward is a reduction of everything the entry holds. The last holder of
    vtc.roles.assign is never removed.

  Granting bounds (§6.3; VTI-ACL-031, -033, -042, -050, -053, -071)
  - A granter must hold each capability and vtc.roles.assign at a qualifier at
    least as wide, may confer approve only within its own, never past its own
    expiry, never to itself. delegatedBy is recorded. A departed or narrowed
    granter's grants go under review and are withdrawn after the action
    lifetime unless re-affirmed (review listing + sweeper, not an action-list
    item).

  Wire
  - acl/{grant,update,show,list,revoke,change-role}/0.2 are served with the
    generated trust_tasks_rs types beside 0.1, mapped per acl/_shared/0.2
    CONVENTIONS §8; an entry 0.1 cannot express is refused at 0.1. Six 0.2
    summary templates are pinned (Rust and console).

  Migration (§9)
  - At boot, before anything is authorized, every ACL row in the pre-role shape
    is rewritten in place with the same mapping a backup import uses. All rows
    are mapped before any is written, and each is one put, so a refusal or a
    crash leaves no half-migrated row. A second boot is a no-op. The run is
    audited once (new AuditEvent::AclMigrated, Critical: counts plus the
    context-scoped admins left with no administrative role), and those losses
    are raised as an acknowledge item for the remaining community-admins
    (VTI-VTC-023; new pinned template, urn:openvtc:vtc:operator:acl-migration).
    A row that cannot be mapped refuses the boot, naming the DID and the
    offline fix (vtc acl remove, which now removes an undecodable row, then
    vtc acl add). It is never dropped.
  - Backup import maps legacy rows: unrestricted admin -> community-admin,
    context-scoped admin -> no administrative role (listed for re-grant in the
    import report), moderator / issuer -> the matching role, custom -> none.
  - Install bootstrap and the co-admin are community-admins; offline
    `vtc acl add --role admin` writes a community-admin, and gains
    --admin-role and --capability cap[@resource]; --contexts is refused.

  Clients
  - vtc-client gains the 0.2 calls; cnm access list/show/grant/update use 0.2
    with --admin-role / --capability / --approve.
  - The console's Access control shows each entry's administrative role and
    capabilities, adds and edits with role and capability narrowing, and no
    longer calls a least-privilege entry "all" ([#746](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/746)).

- **cnm**: Setup onboards the personal VTA the way pnm does — self-minted key, grant, rotate ([#1923](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1923))

`cnm setup` used to require a sealed bundle from an administrator before cnm
  could touch the personal VTA. It now follows pnm's admin cold start: mint an
  ephemeral did:key, park it, print the grant routes (`vta import-did`,
  `admin_did` in setup.toml, `pnm acl create`), and on
  `cnm setup continue [<name>] [--vta-did <did>] [--vta-url <url>]` authenticate,
  which rotates to a fresh did:key over `acl/swap-key` and removes the temp DID's
  entry. A continue before the grant prints the routes and stays resumable.
  Non-interactive mode mirrors pnm ([#1753](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1753)): `cnm setup --name <name>
  [--overwrite]` and `continue --vta-did` each print one `{slug, admin_did,
  state}` line.

  Alternatives in the wizard:
  - "Bootstrap from your existing pnm session" when a pnm profile on this
    machine ($PNM_HOME honoured) is bound to the same VTA DID. pnm's config and
    session store are read only; pnm's key authenticates in memory once, over
    REST (so no mediator socket is taken from a running pnm), to grant cnm's
    own freshly minted key, which then rotates as above. The grant is an
    unrestricted admin: cnm creates a top-level context per community on the
    personal VTA, which the VTA gates on super-admin.
  - "I have a sealed bundle from an admin" — unchanged, digest pinned.

  Communities now get an admin identity each, so one operator's communities
  share no key. `cnm community add <name> [--vtc-did] [--vta-did] [--slug]
  [--overwrite]` mints a did:key for that community, parks it in
  `pending_communities` (not selectable by --community or as default until
  confirmed), and prints the VTC grant routes: `co_admin_did` in vtc setup,
  `vtc acl add` offline, or an existing admin's `cnm access grant` / console,
  noting the second-administrator approval an online unrestricted grant waits
  for. `cnm community continue <slug> [--vtc-did] [--vta-did]` confirms with a
  DI-signed authenticate to the VTC (VTC audience) before promoting the
  profile. The VTC has no key-rotation task (no acl/swap-key; a successor admin
  entry is itself an unrestricted grant needing a second admin's consent,
  VTI-APV-014), so the minted key is kept rather than a rotation invented.
  Reusing another community's key takes `--reuse-identity <community>` (or an
  explicit, warned choice in the wizard). `cnm community list` shows each
  community's identity and the pending ones; `delete` drops a pending one.
  Holding a community identity as a persona on the personal VTA is a follow-up.

- **vtc**: Consent-gated operations wait in an action list and complete on the N-th approval (VTI-APV-017) ([#1918](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1918))

A VTC operation that needs other administrators' approval -- an unrestricted
  grant (VTI-APV-014), a reduction of another unrestricted admin (VTI-APV-019),
  a lowered consent threshold (VTI-APV-020), an authority-policy change
  (VTI-VTC-022) -- is no longer refused with `auth:consent_required` and re-sent.
  Phase A1 of docs/05-design-notes/vtc-action-list.md.

  Once every other check passes and the requester's operation-bound step-up is
  spent (VTI-APV-015), the operation is parked as an action in the new
  `admin_actions` keyspace (excluded from backup: it binds the ACL as it stood on
  this host). The record keeps the requester's signed document verbatim, the
  payload, requester, step-up evidence, approver set, threshold, one challenge
  per approver, a state pin and its lifetime. The requester is answered
  `trust-task-next-step/0.1` (202, continuation `proceed`, expecting
  `vtc/admin/actions/show/0.1` with the action id) and never sends it again.

  Approvers decide with `task-consent/decision/0.1` or `/0.2`, signed by their
  own DID (a delegated console key is refused). The approval that reaches the
  threshold moves the action out of `open` under a lock -- so concurrent final
  approvals execute it once -- and dispatches the stored document through the
  handler it was submitted to, re-running every check against the community as
  it is then; the consent gate re-checks approver eligibility, threshold and
  state pin. It closes `completed`, or `failed` with nothing written. One deny
  closes it for everyone; the requester can cancel; it expires; it is
  invalidated when the requester loses authority, the pinned state moves, or the
  eligible approvers can no longer reach the threshold (VTI-APV-004/-005/-006/
  -007/-008/-009/-017). Freshness and replay are held once, at submission
  (VTI-OPS-024..027).

  decision/0.2 `webauthn` evidence is verified against the approver's passkeys
  with user verification required, as an additional factor. `approverSigned`
  evidence is refused (evidenceInvalid, approverSignedUnsupported) until the
  approver store lands.

  New config keys, runtime-patchable: acl.action_lifetime (72 h, 15 min-14 d),
  acl.action_max_open_per_requester (5, 1-20), acl.action_max_open (50,
  10-500), acl.action_decline_cooldown (1 h, 0-24 h). More than three actions by
  one requester in ten minutes writes a Critical `AdminActionBurst` audit row
  and flags approvers' cards; an approver may decide at most ten a minute
  (VTI-APV-021, section 7a.1).

  Summaries are templates as data (title/effect prose, JSON Pointer fields, a
  closed format set) keyed by (kind, typeUri), each pinned by digest in the
  build, with shared vectors run by the service and the console (VTI-APV-011,
  -013).

  Served on the signed-document spine: vtc/admin/actions/{list,show,cancel,
  acknowledge}/0.1 (acknowledge answers notAcknowledgeable until A2 raises
  acknowledge items), with conformance witnesses and declared-code witnesses.



### Fixed

- **cnm**: The community grant hint names the --admin-role flag that exists ([#1934](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1934))

`cnm community add` printed `cnm access grant <did> --role admin` for an
  existing administrator to run, but `cnm access grant` takes
  `--admin-role <role>` (role-based administration, #1924); `--role` does
  not exist, so the printed command failed. It now prints
  `--admin-role community-admin`, and the console hint names the admin role.



## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.25.1...cnm-cli-v0.26.0) — 2026-10-02


## [0.25.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.25.0...cnm-cli-v0.25.1) — 2026-10-02


## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.24.0...cnm-cli-v0.25.0) — 2026-10-02


## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.23.0...cnm-cli-v0.24.0) — 2026-10-01


## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.22.0...cnm-cli-v0.23.0) — 2026-10-01


## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.21.0...cnm-cli-v0.22.0) — 2026-10-01


### Added

- **vtc**: Bind the community's own check to a uniqueness pseudonym server-side ([#1876](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1876))

A community enforcing `personhood.singleMembership` could not satisfy it with
  its own `vetted/1` identity check, because the statement has no member for a
  pseudonym. The binding now happens server-side, at issue.

  - `vtc/endorsements/issue/0.1` under `vetted/1` reads the payload extension
    `ext["org.openvtc.uniqueness"] = { "pseudonym": "<value>" }`. It is never
    written into the credential. The pseudonym is bound to the subject in the
    existing pseudonym store (`members::pseudonym::claim_for_statement`), which
    stores only the community-scoped salted digest. The claim row is tagged
    with the statement's endorsement id. The binding is made before anything is
    minted, and released again if minting fails.
  - A pseudonym already bound to another member refuses the issue with
    `AppError::Conflict`: `taskFailed` with `details.reason` `conflict`, the
    same collision semantics personhood assert already has. Nothing is minted.
    No declared `endorsements/issue` code fits a duplicate person, and
    `claimSchemaViolation` would tell the caller to fix a claim that is valid.
  - The extension is read only under `vetted/1`, and only as
    `{ "pseudonym": "<non-empty string>" }`. Anything else is
    `malformedRequest`.
  - At personhood assert under `singleMembership`, the community's own
    `vetted/1` statement about the member satisfies uniqueness only when the
    community holds a binding for that member DID (`pseudonym::is_bound`).
    Credentials from an accepted IDVP still use `credentialSubject.pseudonym`.
  - `vtc/endorsements/revoke/0.1` on a `vetted/1` row releases the binding it
    made (`pseudonym::release_for_statement`). A binding an outside provider's
    credential made is untagged and is kept. Purge still releases every binding
    of the member.
  - vtc-client gains `issue_endorsement_with_ext` (additive).
    `cnm member endorse` gains `--uniqueness-pseudonym`.

- Record the community's own identity check as a vetted/1 statement ([#1874](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1874))

* feat(vta-sdk)!: vetted/1 vetter-only members are optional and all-or-nothing

  Registry `vetted/1` (trustoverip/dtgwg-vsc-registry#24) admits the community
  itself as issuer of a statement recording its own identity check. Such a
  statement carries none of the three vetter-only members; a vetter's statement
  carries all three. The schema makes them all-or-nothing (`dependentRequired`).



### Fixed

- Keyring findings round — proof sets, verify-as-received, VTC delivery (VTI-44, VTI-45, VTI-50, VTI-56) ([#1868](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1868))

* fix(vta-cli-common): opening a bundle to inspect it keeps the request seed

  pnm, cnm and vta `bootstrap open` consumed the single-use request seed
  right after decrypting, even when they wrote nothing. The seed is the only
  key that opens the bundle, so inspecting a template bundle destroyed the
  integration's keys, and cnm's own follow-up hint (`cnm auth login
  --credential-bundle`) could never succeed (VTI-53).

  Inspection now opens with the seed kept and says where it is. pnm consumes
  it only after a successful --out write, so a refused bundle no longer costs
  a fresh request cycle either. open_armored_bundle_keeping_secret and
  consume_request_secret are now public.



## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.20.0...cnm-cli-v0.21.0) — 2026-09-30


### Added

- **vta-service**: Retire superseded REST routes; pre-session auth moves to Trust Tasks ([#1858](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1858))

* feat(vta-service)!: retire superseded REST routes; auth family moves to Trust Tasks

  Deletes the ~56 REST routes `deprecation::SUPERSEDED` marked as superseded
  by a Trust Task (acl, audit, config, contexts, did_templates, keys, webvh
  servers/dids, POST /vta/restart, the /api/trust-tasks alt spelling) and the
  always-403 POST /attestation/mnemonic stub. The REST-route half of
  `deprecation.rs` (the SUPERSEDED table, mark_superseded middleware) is
  removed now that it's empty; the unrelated SUPERSEDED_TASKS (Trust-Task URI
  supersession) table is untouched.

  Pre-session auth (auth/challenge/0.1, auth/authenticate/{0.2,0.3},
  auth/refresh/0.2) moves onto `/trust-tasks`, dispatched by a new
  family-owned bypass (`trust_tasks::auth::owns`/`dispatch_pre_session`) that
  runs ahead of the ACL-gated pipeline on all three transports (REST,
  DIDComm, TSP) — mirroring affinidi-webvh-service's `trust_tasks_auth`
  pattern. The document's own proof (required on authenticate, absent on
  challenge/refresh) is the whole of the authority these four carry, so
  there is no session and no ACL pre-filter to apply. authenticate/refresh
  0.1 are retired outright (this is a test deployment); 0.2/0.3 add
  sessionKey and delegation fields this VTA declines with a typed refusal
  rather than silently ignoring.

  Kept as tested REST_EXCEPTIONS: POST /bootstrap/request, GET+POST
  /backup/blob/{bundle_id}, GET /openapi.json, GET /attestation/mnemonic,
  GET /metrics.

  Client-side (vta-sdk, vta-mobile-core) callers move onto the Trust-Task
  form; cnm-cli/pnm-cli/vta-mcp needed no changes (already Trust-Task only).

- DTG Credentials v1 — role VACs, vetted/1 and witnessed/1 statements, IDVCs, issuerScope ([#1859](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1859))

* feat(vta-sdk)!: vetting statements are vetted/1 VSCs; role credentials are VACs

  Conform the SDK's vetting artifacts to the DTG Credentials Core
  Specification (v1 context, `issuerScope`) and the DTG VSC predicate
  registry, following the regenerated vetting specifications
  (dtgwg-trust-tasks-tf feat/dtg-vsc-conformance).

  Vetting Statement (vetting/session/0.1): no longer an
  EndorsementCredential. `sign_statement` builds a StatementCredential with
  `new_vetted_vsc` under `https://registry.trustoverip.org/dtg/vsc/vetted/1`;
  the body is `credentialSubject.object.value`, with no `type` member.
  `taskContext` and `taskDigestMultibase` are both read from the
  `vetting/session` document, which `StatementDraft::session` now carries
  in place of `task_context`, and `StatementDraft::issuer_scope` is
  `directed` or `public` (pairwise is refused by the profile).
  `verify_statement` parses through `dtg-credentials`, so the v1 context,
  the one-subtype rule and the profile are checked by the code that issues
  them; `VerifiedVettingStatement::check_against_session` binds a statement
  to the session document by id and task digest.

  - `IdentityVettingEndorsement` -> `VettedObjectValue` (no `type`; digests
    and commitment must be base58btc, as the registry schema requires).
  - `IDENTITY_VETTING_ENDORSEMENT_TYPE` -> `VETTED_PREDICATE`.
  - `VerifiedVettingStatement::endorsement()` -> `value()`; new
    `issuer_scope()`, `task_digest_multibase()`.

  Vetter role credential (vtc/vetting/vetters/grant/0.1, vetting/request/0.1):
  a community-issued VAC, `issuerScope` public, `authority` { scope:
  <community DID>, actions: ["role:vetter"], maxAttenuation: 0 }.
  `eligibility::community_role` -> `community_roles`, returning every
  `role:<name>` of a VAC the community issued in its own scope with no
  parent; `verify_eligibility_vp` parses the VAC strictly and refuses a
  non-public scope or an attenuation.

  - `COMMUNITY_ROLE_ENDORSEMENT_TYPE` removed; new `ROLE_ACTION_PREFIX`,
    `VETTER_ROLE_ACTION`, `role_action`, `role_of_action`.
  - `protocols::members::ENDORSEMENT_CREDENTIAL_TYPE` removed; new
    `AUTHORITY_CREDENTIAL_TYPE` and `STATEMENT_CREDENTIAL_TYPE`.
  - `VerdictWith::role_vec` -> `role_vac` (wire `roleVac`).



## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.19.3...cnm-cli-v0.20.0) — 2026-09-30


### Added

- **vtc**: Member verbs served as signed Trust Tasks — callers wired, REST retired ([#1845](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1845))

* feat(vtc-client): member verbs — renew, rotate, personhood, relationships, endorsement issue

  Adds signed-door client methods for the batch-1 member-facing verbs
  vtc-service already dispatches on the spine (trust_tasks::member_tasks,
  #1809): renew, rotate-challenge/rotate, personhood/revoke,
  relationships/{list,publish,revoke}, and endorsements/issue. Every call
  rides POST /trust-tasks, matching the pattern vtc-client already uses for
  its other admin verbs.

- **vtc-client**: Every VTC call is a signed Trust Task ([#1840](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1840))

* feat(vtc-client)!: every VTC call is a signed Trust Task

- **vta**: Clear a context's DID with vta/contexts/update-did/1.1 ([#1828](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1828))

* feat(vta): clear a context's DID with vta/contexts/update-did/1.1

  Once a context had a DID it could be replaced but never removed:
  update-did/1.0 requires a non-empty `did`, and contexts/update only sets
  one. `webvh/dids/delete` refuses a DID a context still acts as and says
  "reassign it first", so a context's last DID could not be retired short
  of assigning another the operator did not want.

  Serve update-did/1.1 (trust-tasks `feat(vta/contexts/update-did): 1.1`)
  beside 1.0 through one handler. `did: null` clears — the record comes
  back with `did` absent, and clearing a context with no DID succeeds. A
  string `did` must be a DID; 1.1 is parsed into the generated
  `update_did::v1_1::Payload`, whose `PayloadDid` holds the pattern, and
  1.0 keeps its original body. 1.0 is listed as superseded by 1.1, and the
  legacy `PUT /contexts/{id}/did` now names 1.1 as its successor.

  - vta-sdk: `TASK_CONTEXTS_UPDATE_DID_1_1` (retry-safe);
    `update_context_did` sends 1.1; new `clear_context_did`.
  - pnm / cnm: `contexts update-did <id> --clear`, and
    `contexts update <id> --clear-did` (conflicts with `--did`), both on
    update-did so a context admin can do it.
  - The delete blocker offers both fixes and names update-did rather than
    contexts/update (super-admin only); its text also carried a run of
    literal spaces from an unjoined line wrap.

  Needs a trust-tasks-rs release carrying update_did::v1_1; see the TODO
  on the floor in Cargo.toml.



### Fixed

- **cnm-cli**: Send consent decisions over the resolved transport ([#1847](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1847))

cnm consent approve/deny authenticated to the VTC with a bearer-token
  REST session (vtc::connect), unlike every other signed Trust Task verb.
  Route it through vtc::connect_for_tasks instead, so a decision goes
  over TSP or DIDComm when the VTC advertises it, falling back to a
  signed document over HTTPS only when it doesn't (--transport pins one,
  same as cnm access/member/git/audit/did-log).



## [0.19.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.19.2...cnm-cli-v0.19.3) — 2026-09-28


## [0.19.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.19.1...cnm-cli-v0.19.2) — 2026-09-28


## [0.19.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.19.0...cnm-cli-v0.19.1) — 2026-09-27


## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.18.0...cnm-cli-v0.19.0) — 2026-09-27


### Added

- **vtc-service**: Git-ns administrator reads as signed Trust Tasks ([#1781](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1781))

* feat(cnm,vtc-client): send cnm git Trust Tasks over TSP, DIDComm or HTTPS

  Every signed `cnm git` command now reaches the VTC over TSP when it
  advertises it, else DIDComm, else as a signed document over HTTPS, through
  one shared connect helper (`vtc::connect_for_tasks`, which `cnm backup`'s
  end-to-end connect now also uses). The global `--transport` flag pins a
  transport; the session is closed on every path out.

  vtc-client's git-ns calls go over the session when the client holds one.
  The document is signed and bound to its sender the same way on every
  transport: over a session the key must be the session's own DID, and a key
  naming another DID is refused before anything is sent. A session refusal
  comes back as `VtcError::Refused` carrying the trust-task-error document,
  so `task_error` and `step_up_request` read the code and details alike on
  every transport (VTI-OPS-021/093).

  vta-sdk gains `VtaClient::dispatch_trust_task_document`, which answers the
  whole reply document (refusals included) rather than its payload.

  The admin listings (namespace list, repos, view --admin, break-glass-list)
  are console projections with no git-ns Trust Task and stay HTTPS admin reads.

- **cnm**: Send cnm access Trust Tasks over TSP, DIDComm or HTTPS ([#1780](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1780))

* feat(cnm,vtc-client): send cnm git Trust Tasks over TSP, DIDComm or HTTPS

  Every signed `cnm git` command now reaches the VTC over TSP when it
  advertises it, else DIDComm, else as a signed document over HTTPS, through
  one shared connect helper (`vtc::connect_for_tasks`, which `cnm backup`'s
  end-to-end connect now also uses). The global `--transport` flag pins a
  transport; the session is closed on every path out.

  vtc-client's git-ns calls go over the session when the client holds one.
  The document is signed and bound to its sender the same way on every
  transport: over a session the key must be the session's own DID, and a key
  naming another DID is refused before anything is sent. A session refusal
  comes back as `VtcError::Refused` carrying the trust-task-error document,
  so `task_error` and `step_up_request` read the code and details alike on
  every transport (VTI-OPS-021/093).

  vta-sdk gains `VtaClient::dispatch_trust_task_document`, which answers the
  whole reply document (refusals included) rather than its payload.

  The admin listings (namespace list, repos, view --admin, break-glass-list)
  are console projections with no git-ns Trust Task and stay HTTPS admin reads.

- **cnm,vtc-client**: Send cnm git Trust Tasks over TSP, DIDComm or HTTPS ([#1778](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1778))

Every signed `cnm git` command now reaches the VTC over TSP when it
  advertises it, else DIDComm, else as a signed document over HTTPS, through
  one shared connect helper (`vtc::connect_for_tasks`, which `cnm backup`'s
  end-to-end connect now also uses). The global `--transport` flag pins a
  transport; the session is closed on every path out.

  vtc-client's git-ns calls go over the session when the client holds one.
  The document is signed and bound to its sender the same way on every
  transport: over a session the key must be the session's own DID, and a key
  naming another DID is refused before anything is sent. A session refusal
  comes back as `VtcError::Refused` carrying the trust-task-error document,
  so `task_error` and `step_up_request` read the code and details alike on
  every transport (VTI-OPS-021/093).

  vta-sdk gains `VtaClient::dispatch_trust_task_document`, which answers the
  whole reply document (refusals included) rather than its payload.

  The admin listings (namespace list, repos, view --admin, break-glass-list)
  are console projections with no git-ns Trust Task and stay HTTPS admin reads.

- **vtc**: Step-up passkeys a member enrols through an admin's invite ([#1756](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1756))

* feat(vtc/git-ns): separation of duties and break-glass for elevated git rights

  Implements trustoverip/dtgwg-trust-tasks-tf#641.

  - Fixed rule 7: no elevated self-grant (git.ns.admin, git.repo.create,
    git.repo.own) through grant 0.1/0.3, drift adopt, repo/adopt or reseat;
    refused git-ns:selfGrantNotAllowed, naming cnm git break-glass.
  - git-ns/right/break-glass/0.1: grant authority, or a community admin on a
    headless namespace; always an operation-bound passkey step-up
    (acl::bound_step_up, whose spent mark now yields its evidence); mandatory
    justification; immediate, no expiry; flagged breakGlass on the record.
  - git-ns/right/ratify/0.1 and revoke 0.3: another administrator ratifies,
    bound to breakGlass.at; any community admin may revoke an unratified one,
    which policy cannot refuse. Unratified records do not count toward the
    last-owner and last-admin invariants.
  - Visibility no policy can turn off: AuditEvent::GitNsBreakGlass at
    AuditSeverity::Critical with the step-up evidence, activity items, a signed
    git-ns/right/break-glass-notice/0.1 to every community admin and ns admin,
    view 0.4, GET /v1/git-ns/break-glass, and breakGlass on the rights rows.
  - git_ns.rego settings: break_glass (enabled by default), a delay and a
    minimum justification; deny decisions on right.breakGlass and right.ratify.
  - cnm: git break-glass, git ratify and git break-glass-list; git view flags
    break-glass rights; grant and revoke move to 0.3.

- **vtc**: Serve acl/{show,list,update,revoke} as Trust Tasks on the spine ([#1772](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1772))

* feat(vtc)!: serve acl/{show,list,update,revoke} as Trust Tasks on the spine

  The VTC served only acl/grant and acl/change-role as signed Trust Tasks;
  reading an entry, listing the ACL and revoking one existed only as bearer
  REST routes, so the VTI-ACL-050 full-cover check on revoke lived on one
  door and a community could not take authority away over TSP or DIDComm.

  Server (vtc-service)
  - acl/show, acl/list, acl/update and acl/revoke are dispatched by the
    spine (trust_tasks/acl_tasks.rs). Authority is the verified signer's ACL
    row at execution time; payloads are validated against the generated
    trust-tasks-rs schemas.
  - One code path: routes::acl::{list_entries, show_entry, revoke_entry,
    plan_update} are the operations; GET /v1/acl, GET and DELETE
    /v1/acl/{did} are thin adapters over them.
  - acl/update is planned by plan_grant with the role held fixed, so it
    inherits VTI-ACL-052 (no self-modification), VTI-ACL-050 (full cover)
    and VTI-ACL-053 (bounded by the granter). It refuses a missing entry
    (acl/update:notFound), a narrowing (acl/update:narrowingNotPermitted),
    a role (acl/update:roleChangeNotPermitted), and the VTA-only members
    allowedKeys/approve/stepUp. Widening an admin needs the bound passkey
    gesture, and community-wide authority another admin's consent, through
    the same gate acl/grant uses (settle_signed_gate).
  - acl/revoke emits acl/revoke:subjectNotPresent and
    acl/revoke:lastAuthorityProtected, and now revokes the subject's live
    sessions on a full removal too.
  - acl/list gains `direction` (acting-in, subtree, any).
  - acl/grant: restating an admin with a later or no expiry now counts as
    widening (needs the gesture); a rewrite that reduces authority revokes
    the subject's sessions; the audit row names the actual actor rather
    than the entry's original creator, and an update is audited as
    AclUpdated.



### Fixed

- **vtc-service**: A community backup travels only over DIDComm or TSP ([#1755](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1755))

* fix(vtc-service)!: a community backup travels only over DIDComm or TSP

  The backup request carries its password, and the backup carries the
  community's signing key bundle. Over REST both exist in plaintext wherever
  TLS terminates.

  - POST /v1/backup/export and /v1/backup/import always answer 403.
  - vtc/backup/export and backup/initiate-export, initiate-import and
    finalize-import are refused on the REST binding, after the super-admin
    check and before any state is serialized, a slot is opened or the
    password is used. The chunks are ciphertext and are unaffected.
  - The export audit row is still written before the envelope is returned,
    and a VTC with no audit trail now refuses to export instead of releasing
    the backup unrecorded.
  - vtc-client export_backup and import_backup use the backup/* chunked
    transfer over a DIDComm or TSP session, verifying every chunk and the
    whole, and refuse without a session.
  - cnm backup connects to the VTC over TSP, or DIDComm when the VTC
    advertises no TSP, and has no REST fallback.

  Implements trustoverip/dtgwg-trust-tasks-tf#646.



## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.17.6...cnm-cli-v0.18.0) — 2026-09-26


### Added

- **vtc**: Git-ns/account/unlink and cnm git unlink ([#1746](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1746))

* fix(vtc): one forge account per member, and only current members' accounts count

  - Link uniqueness (git-ns/account/link item 4) was already enforced under
    the git-ns store lock. The check and the recording are now one step
    under the member-row lock too, and a regression test pins it: a
    second member completing a link to an already-linked forge id ends
    `failed` and the account stays with the first.
  - A departed member who held no git right kept their linked accounts for
    good: the link deletion sat after sweep_departures' early return for
    "no departed member held a right". It is now its own pass in the
    lifecycle sweep (git-ns/account/link, Consent/purpose: MUST delete it
    when the member leaves).
  - linked_accounts, which the role projection and drift adoption read,
    now holds only current members' accounts. A member whose access lapsed
    but who has not left keeps the account, so nobody else can link it,
    but it projects no role.
  - GET /v1/git-ns/accounts gains memberCurrent, and the console's Repos
    plugin no longer offers adoption for an account whose member is not
    current. The daemon already refused that adoption.

- **vtc/git-ns**: Separation of duties and break-glass for elevated git rights ([#1745](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1745))

* feat(vtc-service): re-project git roles, and use the bridge's reported role map

  Implements two follow-ups to the configurable bridge role map (VGI #84),
  spec-first in trustoverip/dtgwg-trust-tasks-tf#639.

  git-ns/bridge/event 0.3 (roleMapReported)
  - Served beside 0.1 and 0.2; all three are read as 0.3 by one handler.
  - The report is refused malformedRequest when a map is unordered
    (own >= maintain >= commit, commit <= write) or lists a repository
    twice, and permissionDenied when a repos/stale resource lies outside
    the namespace. Otherwise it is kept on the namespace (git_ns::role_map),
    and only while the same bridge DID serves it.
  - Each stale active or orphaned repository has its roles digest
    forgotten, so the projector re-sends its complete desiredRoles without
    anyone asking. A repository leaves `stale` when a projectRoles job
    queued after the report succeeds.
  - drift/resolve adopt derives the right from the map: the lowest right
    whose role is the observed one. A revert weighs as revoking own when
    the role is at or above the one own projects to. Without a report the
    default map is assumed. A namespace admin gets no forge role under any
    map.

  git-ns/roles/reproject 0.1
  - Open to a community administrator, or to git.ns.admin on the namespace
    by explicit record. A repository owner is refused. Covers a namespace
    (every active or orphaned repository) or one repository. Normal consent
    class, policy action roles.reproject, audited as
    gitNs.roles.reprojected. Refused with manualMode or noForgeAccess.
  - `cnm git reproject <resource> [--reason]` and
    vtc-client git_ns_reproject.

  Console (Repos)
  - The namespace and repository rows carry the effective role map
    (roleMap, roleMapSource, roleMapStale).
  - The people tables show each person's effective forge role, and "no
    forge role" for a namespace admin.
  - Drift adopt and revert use projectedRight / driftRevertImpact over the
    repository's map. rightForForgeRole is removed.
  - Stale repositories are flagged, and the namespace card and repository
    header gain a "Re-project roles" button.

  Behaviour change: on a personal account a revert of collaborator write
  (or above) now weighs as revoking own, because write is the role own
  projects to there. Before, it weighed as revoking maintain.

- **git-ns**: An adoption names the member who receives the right ([#1735](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1735))

* feat(vtc-service): re-project git roles, and use the bridge's reported role map

  Implements two follow-ups to the configurable bridge role map (VGI #84),
  spec-first in trustoverip/dtgwg-trust-tasks-tf#639.

  git-ns/bridge/event 0.3 (roleMapReported)
  - Served beside 0.1 and 0.2; all three are read as 0.3 by one handler.
  - The report is refused malformedRequest when a map is unordered
    (own >= maintain >= commit, commit <= write) or lists a repository
    twice, and permissionDenied when a repos/stale resource lies outside
    the namespace. Otherwise it is kept on the namespace (git_ns::role_map),
    and only while the same bridge DID serves it.
  - Each stale active or orphaned repository has its roles digest
    forgotten, so the projector re-sends its complete desiredRoles without
    anyone asking. A repository leaves `stale` when a projectRoles job
    queued after the report succeeds.
  - drift/resolve adopt derives the right from the map: the lowest right
    whose role is the observed one. A revert weighs as revoking own when
    the role is at or above the one own projects to. Without a report the
    default map is assumed. A namespace admin gets no forge role under any
    map.

  git-ns/roles/reproject 0.1
  - Open to a community administrator, or to git.ns.admin on the namespace
    by explicit record. A repository owner is refused. Covers a namespace
    (every active or orphaned repository) or one repository. Normal consent
    class, policy action roles.reproject, audited as
    gitNs.roles.reprojected. Refused with manualMode or noForgeAccess.
  - `cnm git reproject <resource> [--reason]` and
    vtc-client git_ns_reproject.

  Console (Repos)
  - The namespace and repository rows carry the effective role map
    (roleMap, roleMapSource, roleMapStale).
  - The people tables show each person's effective forge role, and "no
    forge role" for a namespace admin.
  - Drift adopt and revert use projectedRight / driftRevertImpact over the
    repository's map. rightForForgeRole is removed.
  - Stale repositories are flagged, and the namespace card and repository
    header gain a "Re-project roles" button.

  Behaviour change: on a personal account a revert of collaborator write
  (or above) now weighs as revoking own, because write is the role own
  projects to there. Before, it weighed as revoking maintain.

- **vtc-service**: Re-project git roles, and use the bridge's reported role map ([#1736](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1736))

* feat(vtc-service): re-project git roles, and use the bridge's reported role map

  Implements two follow-ups to the configurable bridge role map (VGI #84),
  spec-first in trustoverip/dtgwg-trust-tasks-tf#639.

  git-ns/bridge/event 0.3 (roleMapReported)
  - Served beside 0.1 and 0.2; all three are read as 0.3 by one handler.
  - The report is refused malformedRequest when a map is unordered
    (own >= maintain >= commit, commit <= write) or lists a repository
    twice, and permissionDenied when a repos/stale resource lies outside
    the namespace. Otherwise it is kept on the namespace (git_ns::role_map),
    and only while the same bridge DID serves it.
  - Each stale active or orphaned repository has its roles digest
    forgotten, so the projector re-sends its complete desiredRoles without
    anyone asking. A repository leaves `stale` when a projectRoles job
    queued after the report succeeds.
  - drift/resolve adopt derives the right from the map: the lowest right
    whose role is the observed one. A revert weighs as revoking own when
    the role is at or above the one own projects to. Without a report the
    default map is assumed. A namespace admin gets no forge role under any
    map.

  git-ns/roles/reproject 0.1
  - Open to a community administrator, or to git.ns.admin on the namespace
    by explicit record. A repository owner is refused. Covers a namespace
    (every active or orphaned repository) or one repository. Normal consent
    class, policy action roles.reproject, audited as
    gitNs.roles.reprojected. Refused with manualMode or noForgeAccess.
  - `cnm git reproject <resource> [--reason]` and
    vtc-client git_ns_reproject.

  Console (Repos)
  - The namespace and repository rows carry the effective role map
    (roleMap, roleMapSource, roleMapStale).
  - The people tables show each person's effective forge role, and "no
    forge role" for a namespace admin.
  - Drift adopt and revert use projectedRight / driftRevertImpact over the
    repository's map. rightForForgeRole is removed.
  - Stale repositories are flagged, and the namespace card and repository
    header gain a "Re-project roles" button.

  Behaviour change: on a personal account a revert of collaborator write
  (or above) now weighs as revoking own, because write is the role own
  projects to there. Before, it weighed as revoking maintain.



### Security

- **acl**: No principal widens its own entry, and no grant exceeds its granter (VTI-ACL-052, VTI-ACL-053) ([#1738](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1738))

* security(acl)!: no principal widens its own entry, and no grant exceeds its granter (VTI-ACL-052, VTI-ACL-053)

  A context-scoped admin, such as a companion service's credential
  (`--role admin --contexts vgi-bridge`), could raise its own authority.
  `update_acl` had no self check and no test either way. Tests written
  against main confirm every case below. Adding a foreign context or
  raising the role was already refused. What went through was clearing
  any narrowing on the caller's own entry, and minting a sibling entry
  that carried none of it:

  - Self-update to clear its capability narrowing, drop its key filter,
    or extend its expiry. All three succeeded.
  - A create for another DID it controls, in the same context, with none
    of its own narrowing: full capabilities, no key filter, no expiry.
  - An update that cleared another entry's narrowing past what the caller
    itself held.
  - Self role change (`acl/change-role`).
  - Rotation (`acl/swap-key`) rebuilt the entry field by field. It dropped
    `expires_at`, `allowed_keys`, `approve_scope` and the step-up fields,
    so a one-hour bootstrap grant became permanent. It also dropped
    `created_by`. This violated VTI-CLT-029.
  - An initiator could grant approve authority it did not hold
    (VTI-ACL-042).
  - A context admin could update or delete an entry that also acts in a
    context it does not administer, because overlap was enough.

  VTA (`operations/acl.rs`, the choke point for REST, DIDComm, TSP and the
  Trust Task spine):

  - update and change-role refuse the caller's own entry (VTI-ACL-052).
    Delete already did.
  - create, update and change-role measure the resulting entry against
    the caller's stored entry (`validate_within_caller`, VTI-ACL-053). The
    entry must not exceed the caller's effective capabilities (additive
    ones stay under VTI-ACL-033), key filter, expiry, or confer authority
    (VTI-ACL-042). A caller with no live entry writes nothing.
  - update, change-role and delete require the caller to cover every
    context the entry acts or approves in, not just overlap
    (VTI-ACL-050 as tightened).
  - update re-runs the role and act-scope checks on the patched entry, so
    a role change alone cannot turn "nowhere" into "everywhere".
  - swap-key copies the entry exactly and only moves the subject. It
    refuses an expired entry (VTI-CLT-029).

  VTC (`routes/acl.rs`, `routes/admin/invites.rs`,
  `routes/members/update.rs`):

  - An `acl/grant` rewrite of your own entry is refused. Before, a re-grant
    with no `expiresAt` made a time-boxed admin permanent.
  - `acl/change-role` refuses your own entry in either direction; the
    ceremony already refused self-promotion.
  - `vtc/members/update` refuses a role or label change on your own entry.
  - Rewrite, change-role and revoke (including scoped revoke) require
    full coverage for every role, not only admin targets.
  - A grant cannot outlive the granter's expiry, and a granter with no
    live entry is refused.
  - `vtc/admin/invites/create` requires an unrestricted admin. It writes
    a community-wide admin entry, and a context admin could previously
    invite a DID it controls into one.



## [0.17.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.17.5...cnm-cli-v0.17.6) — 2026-09-26


### Added

- **vtc/git-ns**: A namespace admin gets no forge role; bridge jobs are git-ns/bridge/job 0.4 ([#1729](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1729))

* fix(vtc/git-ns): a namespace admin gets no forge role

  Role projection counted what git.ns.admin implies, so every namespace
  admin went to the bridge as git.repo.own on every repository, and the
  namespace-level projectRoles job listed them as organisation owners,
  which the bridge always refused notCapable.

  desiredRoles now carries, per person, the highest right recorded in their
  own name: own, maintain or commit.sign on the repository, or commit.sign
  on its namespace. A namespace admin with none of those is sent as
  git.ns.admin, which the bridge maps to no role, so a stale role it manages
  is taken off instead of left in place. An admin who is also an explicit
  owner is still sent as the owner. The namespace-level job is no longer
  sent, and a reseat no longer queues it.

  Drift follows: a roleChanged adoption compares against the projected
  right rather than the implied one, so a namespace admin's forge admin role
  can be adopted as own; and reverting a roleAdded role held by an admin
  with no right of their own drops them from desiredRoles and names them in
  removeAccounts only.

  The admin console's grant and reseat previews no longer say an ns.admin
  is projected onto the forge.

- **pnm**: Answer this VTA's consent requests from the CLI ([#1761](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1761))

A task under a `requires: consent` rule waits for its approver set, and only
  a device enrolled for the task-consent push could answer. `pnm` showed the
  requester the code and waited.

  `pnm consent {show,approve,deny} <file|->` is the approver's side. It takes
  the refusal the requester relays (the body, its `details`, or a bare request
  document) and picks the request addressed to this profile. It checks that
  this VTA signed it, that it is addressed to this approver and that it has
  not expired. Approving requires typing the requester's match code, or
  `--match-code`. The decision is dispatched as a Trust Task, which the client
  signs with the profile's key under assertionMethod.

  The operator-facing half is now shared with `cnm consent`: reading the
  input, what is shown, the code comparison, the report and the refusal
  hints, all in `vta_cli_common::consent_approve`. `cnm consent` moves onto
  it, keeping its VTC-specific hint for `permissionDenied`.

  Tested end to end in `delegated_consent_e2e`: a real VTA-signed request
  verifies through `vta_sdk::task_consent`. It is refused when it is
  addressed to someone else or has been tampered with, and the decision
  built from it is granted.

- **cnm**: Answer the community's consent requests from the CLI (VTI-APV-014) ([#1759](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1759))

Making or widening an unrestricted administrator at the VTC needs another
  unrestricted administrator's consent (VTI-APV-014), but only a device
  enrolled to handle the task-consent push could answer. An approver with a
  cnm profile had no way to sign a decision.

  `cnm consent {show,approve,deny} <file|->` takes the request the
  requester relays (the refusal body, its `details`, or a bare request
  document), picks the one addressed to this profile, and verifies it. The
  VTC must have signed it, it must be addressed to this approver, and it
  must not have expired. Approving requires typing the requester's match
  code (or `--match-code`); a mismatch sends nothing. The decision is
  signed with the profile's key under assertionMethod and posted to the
  document endpoint.

  The approver's shared half is a new `vta_sdk::task_consent` module:
  `match_code`, `ConsentRequest::verify` returning a
  `VerifiedConsentRequest` (the only type a decision can be built from),
  and `decision`. `vtc-client` gains `decide_task_consent`.

  It also fixes a mismatch between the two screens: the requester prompt
  in `vta_cli_common::consent` printed the whole `zQm…` digest as the
  "code", while approver devices show six hex characters of the decoded
  digest. Both now call `vta_sdk::task_consent::match_code`, and so does
  `vta-mobile-core`, which drops its copy.

  Tested end to end in `unrestricted_admin_consent`: a real VTC-signed
  request verifies through the SDK, is refused when it is addressed to
  someone else, comes from another issuer, or has been tampered with, and
  the decision built from it grants the consent.

- **cnm-cli**: Cnm git link — link a forge account to the profile's DID ([#1726](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1726))

* feat(cnm-cli): cnm git link — link a forge account to the profile's DID

  A member had no CLI way to link their forge account, so the bridge could
  never give them the forge role their git rights call for.

  `cnm git link --forge <host>` sends git-ns/account/link/0.1 signed as the
  community profile's DID, prints where to authorise (and GitHub's device
  code), then polls git-ns/account/link-status/0.1 every five seconds, as
  the specification asks, until the link is linked, expired or failed.
  `--status <linkId>` follows a link begun earlier, `--no-wait` returns
  after printing, and `--list` shows the accounts linked to this DID from
  git-ns/view/0.2's `accounts`. Refusals (`unsupportedForge`,
  `unknownLink`, a non-member) print the fix.

  vtc-client gains `git_ns_link_status`. There is no unlink: the
  specification defines no task for it, and linking again replaces the
  account on that forge.

- **vtc-service**: Git-ns drift/resolve, namespace/reseat, view 0.2 ([#1703](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1703))

* feat(vtc-service): git-ns drift/resolve, namespace/reseat, view 0.2

  Implements the git-ns tasks added in trust-tasks #625 and #627, on
  trust-tasks-rs 0.22.5.

  - git-ns/drift/resolve 0.1: an owner adopts a forge-side role as the
    git-ns/right/grant it is (same fixed rules, policy, consent class), or
    reverts a forge-side change through the bridge. Items are selected by
    type, account (role items) and observed (required to adopt). Every
    declared code: driftNotFound, notAdoptable, accountNotLinked,
    noMatchingRight, notRevertible, plus the family's codes.
  - git-ns/bridge/job 0.2: sent only for the revert of a roleAdded item
    (projectRoles with removeAccounts), in-line, so a bridge implementing
    only 0.1 is answered notRevertible; every other job stays 0.1.
  - git-ns/namespace/reseat 0.1: a community administrator grants a
    permanent git.ns.admin on a headless namespace to a current member,
    atomically with the headless check; notHeadless otherwise. The audit
    record keeps the statement and how earlier admin records ended.
  - git-ns/view 0.2 (served beside 0.1): the caller's own linked forge
    accounts, narrowed to the resource's forge.
  - git-ns/bridge/event 0.2 (served beside 0.1, same handler): a transfer
    detaches wherever it goes; an event any of whose resources, drift items
    included, lies outside its namespace is refused before anything is
    applied.
  - cnm: `cnm git drift resolve`, `cnm git reseat`; `cnm git view` asks for
    view 0.2. vtc-client gains the matching methods.
  - Default gitNamespace policy: namespace.reseat receives a right;
    drift.revert documented.



### Fixed

- **vtc-admin-ui,cnm-cli**: Shell quoting that is safe in fish, and reseat follow-ups ([#1723](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1723))

shellQuote (admin console) and shell_word (cnm) used POSIX '...'\''...'
  quoting. fish reads \' and \\ as escapes even inside single quotes, so a
  value such as  x\' ; echo INJECTED ; echo \  pasted into fish ran
  `echo INJECTED`. Both now single-quote runs without ' or \ and write each
  ' as "'" and each \ as "\\", which read back byte-exact in sh, bash, zsh
  and fish. A bare word may no longer start with = (zsh's =cmd expansion) or
  % (fish's %self), nor, in cnm, with -.

  Tests run the generated words through sh, bash and, where installed, zsh
  and fish, and assert every hostile value comes back byte-exact.

- **vtc-service**: Git-ns review follow-ups — adopt policy input, legacy revoke, reseat evidence ([#1714](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1714))

Follow-ups from the review of #1703.

  - The policy sees an adopted drift item as `right.grant` with
    `via: "drift.adopt"` (git-ns/drift/resolve, step 6), so a community can
    refuse every adoption and still grant. Default policy comment and docs
    say so.
  - right/revoke still accepts a subject that is not a DID-core DID when a
    recorded right names it — one granted before DID-core was enforced —
    so no right is left that nobody can take away. Grant, transfer, adopt
    and reseat still refuse one.
  - A reseat's evidence comes from the audit log: each earlier git.ns.admin
    record revoked (by whom, why — a revoke now records its reason),
    lapsed (when) or removed on departure (when), plus records not yet
    swept; holders are not named. The subject's own lapsed admin record is
    replaced rather than kept beside the new one.
  - drift/resolve adopt re-checks its item (observed value included) under
    the store lock the grant is written under; a changed item adopts
    nothing.
  - Two string literals that had lost their line continuation (the
    notHeadless message, cnm's --observed error) are fixed.
  - cnm sanitises the VTC's error code as well as its message; the
    notAdoptable hint for a lowering names revoke; the notRevertible hint
    covers manual mode and accounts the projection holds.



## [0.17.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.17.4...cnm-cli-v0.17.5) — 2026-09-24


## [0.17.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.17.3...cnm-cli-v0.17.4) — 2026-09-23


## [0.17.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.17.2...cnm-cli-v0.17.3) — 2026-09-23


## [0.17.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.17.1...cnm-cli-v0.17.2) — 2026-09-22


## [0.17.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.17.0...cnm-cli-v0.17.1) — 2026-09-22


### Added

- **vtc**: A self-hosted community installs its own DID log over did-management/did/register ([#1632](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1632))

Keyring VTI-35. A community whose DID is `did:webvh:<scid>:<host>` serves
  its own did.jsonl, but the VTA holds the keys that extend it and cannot
  reach the community's copy, and the VTC keeps no VTA credential after
  setup. So an entry the VTA appends later — a TSP transport added to the
  community's services, a key rotated — had no way to the community except
  an operator copying the file by hand. (A community on a DID host needs
  none of this: the VTA publishes each entry to the host itself.)

  The VTC now answers `did-management/did/register/0.1` — the task a DID
  owner sends a DID host, where a second register with a longer log is an
  update — for its own DID at the root slot `.well-known`, over
  `POST /v1/admin/did/register` (super-admin). Before serving, it verifies
  the whole log (every entry's proof under the update keys in force, SCID,
  hash chain), that it is the community's own DID, and that every served
  entry survives unchanged as a prefix; then swaps the file atomically,
  with no restart. So an administrator's authority covers delivery only: a
  log the key holder did not sign, or one that moves the served log
  backwards, is refused whoever delivers it. The prefix rule is stricter
  than `register` alone and carries a consumer-minted code (SPEC §8.5).

  - `cnm did-log install --file did.jsonl`, fed by `pnm did-mgmt dids
    get-log`. It authenticates to the community directly, with the
    community's DID as the audience (`VtcClient::connect`), not through the
    profile's VTA session, whose audience is the VTA's DID — a VTC refuses
    that. The community DID comes from the log; the URL from its host.
  - `VtcClient::install_did_log`; `MockVtc::start_with` for a test VTC with
    a self-hosted DID; a live test authenticates and installs over HTTP.
  - AuditEvent::CommunityDidLogInstalled.
  - The redeploy hint for a DID the VTA manages but does not serve names
    the new command.



### Fixed

- **cnm**: Vetting, audit and backup authenticate to a VTC with its own DID as audience ([#1637](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1637))

`cnm vetting`, `cnm audit verify` and `cnm backup` could not sign in to a
  VTC. All three took a token from `SessionStore::ensure_authenticated`, whose
  audience is not a parameter: it is always the session's bound *VTA* DID, and
  the DIDComm authenticate envelope it builds is encrypted to that DID's
  key-agreement key. A VTC holds only its own keys, cannot open the envelope,
  and refuses the login. `cnm vetting` then also built its `VtcClient` with the
  VTA's DID as the community's DID. main connected to the VTA first, so without
  `--url` the requests went to the VTA's REST URL too.

  They now authenticate the way `cnm did-log install` does ([#1632](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1632)):
  `VtcClient::connect(base, vtc_did, client_did, key)` with the profile's DID
  and key, and the VTC's DID as the audience. They are exempt from
  `requires_auth`, so no VTA connection is made first.

  Where the VTC's DID comes from: `--vtc-did` (env `CNM_VTC_DID`), else a new
  optional `vtc_did` on the community profile, set with
  `cnm community set-vtc <did>`. The DID is never read from the server (for
  example the VTC's `/health`): it is the audience the sign-in is signed for,
  and a server allowed to name it could name another community's DID and
  relay the signed document there. Discovery runs from DID to URL, as it does
  for a VTA: `--url` if given, otherwise the `VTCRest` service in the DID's
  document, matched on `type` and checked by the same endpoint guard as a
  VTA's advertised REST URL.

  The root cause is a generic "token for this base URL" helper sitting on a
  session bound to one audience. `cnm`'s `auth::ensure_authenticated` wrapper
  is removed, so nothing in `cnm` can reach the VTC through the VTA session
  again, and `SessionStore::ensure_authenticated` now documents that it
  authenticates to the session's VTA only. Nothing else in the workspace
  used `SessionStore` against a VTC.

  When the VTC refuses the sign-in, `cnm` prints the fix with the DID filled
  in: `vtc --config <config.toml> acl add --did <DID> --role admin --label cnm`,
  or Access control, Add entry in the console. A VTC answers every
  authentication failure the same way (VTI-SES-007), so the message names the
  usual cause rather than claiming it.

  Routing these through a live VTC exposed two more faults on the same paths,
  fixed here:
  - `cnm backup export` saved the `{ envelope }` response (the export shape
    since #1059) instead of the envelope, so the file printed `(none)` for
    its source DID and could not be imported. `VtcClient::export_backup`
    returns the envelope, and accepts a pre-#1059 bare one.
  - `cnm audit verify` read the signed-checkpoint result from the top level,
    but #1110 moved it under `ext["org.openvtc"]`. Every report therefore
    looked like it had no checkpoint result, and a truncated log that the
    community key contradicts passed as long as its hash chain did. It reads
    both places now, and fails on any checkpoint status it does not know
    rather than passing it.

  vtc-client gains `audit_verify`, `export_backup`, `import_backup`,
  `REST_SERVICE_TYPE` and `api_base_from_did_document`, plus the three task
  URIs. All are additive.



## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.16.8...cnm-cli-v0.17.0) — 2026-09-21


### Added

- **vtc**: A community can ask an applicant to tell it about themselves ([#1614](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1614))

Implements trustoverip/dtgwg-trust-tasks-tf#543 (trust-tasks-rs 0.21.9),
  design note docs/05-design-notes/persona-context-first.md §5.2. A join
  manifest could ask only for credentials, so a community wanting a
  display name had nothing to put on the "what's required" screen, and
  nothing connected the join ceremony to an applicant's persona.

  - Requested attributes are one community-level row beside the branding
    (`community/requested-attributes`, backed up with it), managed with
    admin GET/PUT /v1/community/requested-attributes (audited:
    CommunityRequestedAttributesUpdated, types added/removed only), and
    published as `requestedAttributes` on join-requests/manifest/0.2.
  - join-requests/submit/0.2 accepts `attributes`. Before anything is
    stored -- before the open-request dedup -- the answers are checked:
    a required type unanswered is attributesMissing, a type the manifest
    does not request is attributesUnrequested (refused, not trimmed), both
    with details.types. Accepted answers are stored on the request and
    returned by show/list as `attributes`. They are self-asserted and are
    never fed to the join policy.
  - Only the Trust Task form carries them: the legacy REST submit's holder
    signature covers a fixed member set that does not include them, so an
    answer there would be unsigned. A community that requires one refuses
    that route with attributesMissing.
  - VtcClient::requested_attributes / set_requested_attributes, and
    `cnm vetting ask show|set --require/--optional/--purpose/--nothing`.
  - vta_sdk::openapi gains JoinManifest02RequestedAttribute, rendered from
    the specification's own schema by JSON pointer (`Name@<pointer>`),
    because the spec declares the item inline; admin-ui openapi.json and
    wire.ts regenerated.



## [0.16.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.16.7...cnm-cli-v0.16.8) — 2026-09-21


## [0.16.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.16.6...cnm-cli-v0.16.7) — 2026-09-21


## [0.16.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.16.5...cnm-cli-v0.16.6) — 2026-09-20


### Fixed

- **resolver**: Take the shared DID resolver instead of building one ([#1581](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1581))

* fix(resolver): take the shared DID resolver instead of building one

  Twelve call sites across `vta-service`, `cnm-cli` and `vtc-service` each
  constructed their own `DIDCacheClient`. A client owns its cache, so the
  same DID was fetched once per construction rather than once per process,
  and a `did:webvh` host saw a burst of requests for what is one logical
  operation — enough to earn a 429 from its own rate limiter.

  Every one of them built
  `DIDCacheConfigBuilder::default().with_host_policy(webvh_host_policy())`,
  which is byte-for-byte what `build_did_cache_config(None)` produces, so
  taking `shared_did_resolver_from_env()` preserves behaviour and collapses
  twelve caches into the one the SDK already keeps per runtime, sidecar URL
  and host policy.

  It also fixes a second problem those sites had: by calling
  `DIDCacheClient::new` directly they never read `PNM_RESOLVER_URL`, so an
  operator who had configured a resolver sidecar — the documented mitigation
  for exactly this load — did not get it on any of these paths. The env var
  existed to spare the SDK's public API, and these call sites went around
  it.

  Three sites are deliberately left alone, and each looks convertible:

  - `vtc-service/src/server.rs` and `room-host/src/main.rs` build a plain
    default with no host policy. Converting them would add
    `webvh_host_policy()` and change which hosts are permitted — a
    security-relevant change, not a caching one, and not one to make inside
    this change.
  - `pnm-cli/src/bootstrap.rs` passes `None` on purpose. Bootstrap resolves
    the DID locally so the operator verifies the SCID and signed log on
    their own machine rather than trusting a sidecar; that `None` is the
    trust boundary, not an oversight.

  Adds the test that was missing for the property all of this now rests on:
  that two callers on one runtime get one resolver. Sharing could have
  broken and every converted site would have quietly gone back to a private
  cache with nothing failing.

  Reported as VTI-19 by the Keyring wallet team, who saw one command fetch
  `/.well-known/did.jsonl` forty times in five minutes.



## [0.16.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.16.4...cnm-cli-v0.16.5) — 2026-09-18


## [0.16.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.16.3...cnm-cli-v0.16.4) — 2026-09-18


## [0.16.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.16.2...cnm-cli-v0.16.3) — 2026-09-17


## [0.16.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.16.1...cnm-cli-v0.16.2) — 2026-09-17


### Added

- **keys**: An operator can create a post-quantum key, and see which axis it protects ([#1535](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1535))

Two gaps, one of which made everything upstream unusable in practice.

  ## `keys create` could not make a PQC key

  The VTA has been able to derive ML-DSA-44 and ML-DSA-65 since the BIP-32 work
  landed, and since the derived key started carrying its own algorithm it records
  them correctly too. But the CLI matched exactly three strings:

      "ed25519" | "x25519" | "p256" => ..., other => Err("unknown key type")

  So every post-quantum capability in the stack sat behind a front door that could
  not ask for it. `--key-type mldsa44` now works.

  `keys import` deliberately still refuses them, and says why. The VTA validates
  imported key material per algorithm and has no ML-DSA checker, so offering it
  here would take an operator's private key and fail at the far end. The refusal
  names the gap and points at `keys create`, rather than the generic "expected
  ed25519, x25519, or p256" — which reads as "no such algorithm" and would send
  someone looking in the wrong place.

  ## "Is this post-quantum?" has no single answer

  `QuantumPosture` makes that structural rather than a matter of remembering.
  Signature resistance and confidentiality resistance are separate facts, they
  migrate on different timetables, and today the second is false almost
  everywhere: an identity can sign with ML-DSA-44 while still agreeing keys with
  X25519.

  Collapsing those into one badge is wrong in the direction that matters. A reader
  shown "post-quantum" for such an identity has been told its recorded traffic is
  safe from harvest-now-decrypt-later, and it is not. So every label names its
  axis — `mldsa44 (post-quantum signing)`, `x25519 (classical key agreement)` —
  and a test holds them to it.

  There is deliberately no `PostQuantumKeyAgreement` variant. Nothing a DID
  document publishes can answer that axis affirmatively today: the hybrid KEM this
  stack uses lives in the TSP transport, not in a verification method. Adding the
  variant before that is true would let a renderer claim something nothing can do.



## [0.16.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.16.0...cnm-cli-v0.16.1) — 2026-09-16


## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.15.4...cnm-cli-v0.16.0) — 2026-09-16


### Added

- **vta-service**: Tune the VTA's rate limits at runtime ([#1519](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1519))

* feat(vta-service)!: tune the VTA's rate limits at runtime

  The per-IP limiters were tower_governor layers built once with the router, so
  changing a quota needed a config edit and a restart — exactly when an operator
  facing 429s can least afford one.

  The limiters are now our own axum middleware over governor's keyed limiter
  (already in the graph via tower_governor, whose spoof-safe client-IP key
  extractors are reused unchanged). The running service reads the four [server]
  quotas from the shared config on every request and swaps in fresh buckets when
  a quota changes; a change resets that limiter's buckets, and a patch that
  leaves a quota alone keeps them. trust_xff stays restart-only. The 429 contract
  is unchanged.

  rate_limit_interval_secs, rate_limit_burst, did_log_rate_limit_interval_secs
  and did_log_rate_limit_burst are registered in the config registry as mutable
  integer keys, applied live and persisted to config.toml: intervals 1-3600,
  bursts 1-10000, super-admin only, through config/patch like every other key.
  Their names come from vta_sdk::rate_limit, which the 429 hints also use.
  pnm and cnm `config update` gain --rate-limit-interval-secs,
  --rate-limit-burst, --did-log-rate-limit-interval-secs and
  --did-log-rate-limit-burst; `config get` shows the keys.

  Adds docs/02-vta/rate-limiting.md and links it from the docs index,
  non-interactive setup and the setup example.



### Fixed

- **cli**: Type rate-limit refusals on the hand-rolled bootstrap and VTC paths ([#1521](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1521))

pnm bootstrap connect, cnm backup, and cnm audit verify build their own error strings from the HTTP status instead of going through the SDK client, so a 429 read as a bare "request failed" — the same class #1511 fixed for the SDK paths. Map 429 to VtaError::RateLimited via rate_limited_from_http (headers captured before the body), so print_cli_error names which service limited, the wait, and how to tune it. On pnm bootstrap connect the limiter runs before the carve-out is touched, so a note says the one-shot first boot is not spent and retry after the wait is safe. The header/attribution parsing is covered by vta-sdk's rate_limit tests; this is the call-site wiring.



## [0.15.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.15.3...cnm-cli-v0.15.4) — 2026-09-16


### Added

- **cli**: Name removal commands `delete`, and say what a delete leaves behind ([#1513](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1513))

* feat(cli): name removal commands `delete`, and say what a delete leaves behind

  Removal commands across pnm, cnm and the offline vta CLI are named
  `delete`. Each old name stays accepted as a hidden alias, so no script
  breaks:

  - `did-mgmt servers remove` -> `did-mgmt servers delete` (pnm + vta)
  - `pnm vta remove` -> `pnm vta delete`
  - `cnm community remove` -> `cnm community delete` (gains --yes/-y)
  - `pnm memory forget` -> `pnm memory delete`
  - `vta approvals disable` -> `vta approvals delete-all` (`disable` still
    works and prints a note naming the new command)

  Where a delete is not complete, the command now says what remains and
  how to remove it: `vta delete` / `community delete` keep the VTA's ACL
  entry (the notice prints the `acl delete <did>` that revokes it);
  `servers delete` lists DIDs still registered against the server, whose
  logs stay hosted there; `vault delete` / `cred-vault delete` without
  --force name `purge` / `--force`.



## [0.15.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.15.2...cnm-cli-v0.15.3) — 2026-09-16


## [0.15.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.15.1...cnm-cli-v0.15.2) — 2026-09-15


## [0.15.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.15.0...cnm-cli-v0.15.1) — 2026-09-14


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.14.4...cnm-cli-v0.15.0) — 2026-09-12


### Security

- **resolver**: Refuse did:webvh resolution to non-public hosts by default ([#1448](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1448))


## [0.14.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.14.3...cnm-cli-v0.14.4) — 2026-09-10


## [0.14.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.14.1...cnm-cli-v0.14.2) — 2026-09-09


## [0.14.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.14.0...cnm-cli-v0.14.1) — 2026-09-08


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.13.6...cnm-cli-v0.14.0) — 2026-09-07


### Added

- **acl**: Create an entry already narrowed, rather than narrowing it after ([#1280](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1280))

#1279 left `acl/grant` refusing a capability narrowing and pointing at
  `acl update`, because taking one meant a fifteenth positional parameter on
  `create_acl`. Refusing was honest but it leaves a real window: between the
  grant and the narrowing the entry holds everything its role implies, and a
  subject that authenticates inside that window is authorized by what it found
  there.

  `create_acl` now takes a `CreateAclParams` struct - the shape `update_acl`
  already had - so the narrowing is one more named field rather than a
  fourteenth argument nobody can read at the call site. Test call sites state
  the two or three members they care about and default the rest instead of
  spelling every one to reach the last.

  The rule is the update path's, applied where the entry is born: a name the
  role does not carry is refused rather than dropped, an unknown name is
  refused, and neither leaves a row behind. `pnm acl create --capabilities
  memory-read,room-present` is now the form to prefer, and the agent runbook
  says so.

  Also echoes the stored narrowing from `acl create` and `acl show`, so the
  restriction can be read back from wherever it was set.

- **acl**: Enforce an entry's capabilities, and give an operator a way to set them ([#1279](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1279))


## [0.13.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.13.5...cnm-cli-v0.13.6) — 2026-09-07


## [0.13.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.13.4...cnm-cli-v0.13.5) — 2026-09-06


## [0.13.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.13.3...cnm-cli-v0.13.4) — 2026-09-06


## [0.13.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.13.2...cnm-cli-v0.13.3) — 2026-09-01


## [0.13.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.13.1...cnm-cli-v0.13.2) — 2026-08-29


## [0.13.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.13.0...cnm-cli-v0.13.1) — 2026-08-29


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.12.2...cnm-cli-v0.13.0) — 2026-08-28


### Fixed

- **sdk**: Give every authenticated client its identity, and adopt provision/integration 0.3 ([#1147](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1147))

#1146 made every producer sign, and left seven production paths building
  clients that cannot. Each authenticates, takes the token, and drops the DID and
  key on the floor — so every task they dispatch is refused for a missing
  `recipient` and `proof`. `SessionStore::connect` was fixed; nothing else was,
  because no test drives those paths against an enforcing VTA.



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



## [0.12.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.12.1...cnm-cli-v0.12.2) — 2026-08-26


## [0.12.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.12.0...cnm-cli-v0.12.1) — 2026-08-22


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.11.24...cnm-cli-v0.12.0) — 2026-08-21


### Fixed

- **sdk/cli**: A credential store that cannot be opened must not read as "never logged in" ([#1032](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1032))

All four binaries treated an unavailable OS credential store as a warning
  and carried on. What happened next was worse than a silent fallback:
  `KeyringBackend` stayed registered, every `Entry::new` returned
  `NoDefaultStore`, and `SessionBackend::load` swallowed it and returned
  `None` — so the tool behaved exactly as though the user had never logged
  in. A silent fallback at least stores something; this silently forgets.
  OpenVTC hit the user-facing end of it: a profile kept in the Linux kernel
  keyring did not survive a reboot, and the error told the user to check
  their network.

  The four call sites are byte-identical, but their consequences are not,
  so the fix is not:

  - `pnm` and `cnm` keep their session — the admin DID and its private key
    — in the credential store and nowhere else. They now exit at startup
    via `keyring_init::install_default_store_or_exit`, which is the whole
    point: there is nothing they can usefully do next.
  - `vta` and `vtc` never construct an SDK `SessionStore`; they use the
    fjall-backed `KeyspaceSessionStore`, and their keyring use is the seed
    store, one of eight `[secrets] backend` options. Which one is in play
    is not known until config loads, long after `main` starts, so hard
    failing there would break every deployment on aws/gcp/azure/vault/k8s
    running on a host with no credential store — the normal server shape.
    They get `warn_store_unavailable`, and `KeyringSeedStore` — which
    already failed closed — now says which subsystem broke rather than
    "failed to create keyring entry".

  The second half is `FileBackend`. `default_backend` ended in an
  `#[allow(unreachable_code)]` fallback into it whenever no backend feature
  was enabled, writing the admin private key to `sessions.json` as
  plaintext at the process umask, announced by a WARNING on every access —
  which is to say, invisible. `pnm`'s own bootstrap-secrets path has always
  used 0600; the inconsistency was inside one tool.

  That fallback is gone. A build with no session store gets `RefusingBackend`,
  which refuses to save rather than inventing somewhere to put a private
  key. `FileBackend` is now reachable only by explicit choice — the
  `config-session` feature, or `VTI_SECURE_STORE=file` at runtime — and
  creates its file at 0600 inside a 0700 directory *before* writing, since
  writing and then hardening leaves a window at the umask. An existing
  world-readable file from an older build is re-hardened on the next write.

  The runtime override exists because requiring a rebuild to run on a
  headless host creates pressure to disable the check rather than make a
  choice. It parses strictly: `os` or `file`, and anything else — including
  a near-miss like `plaintext` — resolves to neither and refuses. Asking
  for `os` on a build with no `keyring` feature refuses too, rather than
  quietly substituting a file.

  One explanation now serves every tool, in `vta_sdk::secure_store`, taking
  the error as `Display` so it is available without the `keyring` feature —
  OpenVTC renders the same text and honours the same override, which was
  the stated goal: identical secret handling across vta, pnm, openvtc and
  vtc, hard failure rather than a fallback to open text files.



## [0.11.24](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.11.23...cnm-cli-v0.11.24) — 2026-08-20


## [0.11.23](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.11.22...cnm-cli-v0.11.23) — 2026-08-18


## [0.11.22](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.11.21...cnm-cli-v0.11.22) — 2026-08-17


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



## [0.11.21](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.11.20...cnm-cli-v0.11.21) — 2026-08-16


## [0.11.20](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.11.19...cnm-cli-v0.11.20) — 2026-08-16


## [0.11.19](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.11.18...cnm-cli-v0.11.19) — 2026-08-14


## [0.11.18](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.11.17...cnm-cli-v0.11.18) — 2026-08-14


## [0.11.17](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.11.16...cnm-cli-v0.11.17) — 2026-08-12


## [0.11.16](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.11.15...cnm-cli-v0.11.16) — 2026-08-12


## [0.11.15](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/cnm-cli-v0.11.14...cnm-cli-v0.11.15) — 2026-08-12

