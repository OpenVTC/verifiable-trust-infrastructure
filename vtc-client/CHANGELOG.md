# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.80.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.80.0...vtc-client-v0.80.1) — 2027-01-02


## [0.80.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.79.0...vtc-client-v0.80.0) — 2027-01-02


### Added

- **elections**: Vote, check and serve as a trustee in elections with a crowd floor ([#3668](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3668))
- **vtc**: Ask administrators to acknowledge a backup imported on the host ([#3641](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3641))

vtc admin import-backup replaces the whole access list with nobody's approval,
  and until now only the audit log said so. The import now raises an acknowledge
  item in the community it leaves behind, before it counts as complete, and every
  administrator of that community is asked (VTI-VTC-023).

  The record is vtc/operator/offline-write/0.3, which has a value for the command.
  All offline commands are recorded under it; an item stored under 0.1 or 0.2 is
  shown as 0.3.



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

- **vtc-client**: Sign with a listed key the bundle holds ([#3649](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3649))

* fix(vtc-client): sign with a listed key the bundle holds

  Over HTTPS a secrets bundle signed with the first key its DID document
  lists for authentication, or binds to `operational`, and was refused when it
  did not hold that one. A rotation that lists the old and the new key
  together, and a hybrid identity that lists its ML-DSA key first, both ran
  into this. `trust_task_signing_key_for` now takes the first listed key the
  bundle holds as an Ed25519 key. A key bound to `authenticator`, or to
  `attestation` when roles are separated, is never taken.

  The role check of a level 2 community's reply compares the proof's key
  without its `did:scid` locator, as the document lists it.

  The OIDC provider chose its key over HTTPS by the name `#key-0`; it now
  uses the key its own DID document lists.



## [0.79.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.78.0...vtc-client-v0.79.0) — 2026-12-31


### Fixed

- **vtc-client,cnm-cli,vtc-mcp,vtc-service**: Check an action's description against the released ones

A client takes the digest of the description it received and compares it with
  those of the released descriptions. One that it does not know is named as such:
  the client asks for an upgrade, shows the payload as it is and does not approve.
  `cnm` can still decline, and prints the whole payload under every summary.

  A test in vtc-service holds the client's list to the templates it renders.
- **vtc**: Keep policy names and approval titles to one line of plain text

- `policy/upsert` refuses a name with control characters, line breaks, text
    direction marks or characters that show nothing, at submission and when an
    approved change runs. Letters of any script and emoji are allowed. Stored
    policies keep working and can still be activated.
  - The title and effect of an action are filled in one pass and shown as plain
    text by vtc-client, vtc-mcp and the console, for names stored before.
  - The effect in a consent request marks such a character with U+FFFD.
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


### Security

- **vtc-client**: Require the operational key on replies and choose the signing key by authentication ([#3493](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3493))

* security(vtc-client): verify the proof on every HTTPS reply

  HTTPS replies were not verified before this change. VtcClient posted a
  signed Trust Task document to {base}/trust-tasks and believed whatever
  came back: a body that carried no proof, a proof by another DID, or an
  answer to a different request was parsed and used. Anyone who could
  answer on the wire (a TLS-terminating proxy, a hostile or misdirected
  endpoint, a replayed reply) could therefore forge a community's answer,
  including the refusals the client takes as "not found" or "not
  supported". The session transports (DIDComm, TSP) were not affected:
  VtaClient already verifies the reply proof there.

  Every document posted over HTTPS now has its reply checked before it is
  read (VTI-KEY-022, VTI-KEY-106):

  - a proof must be present (absent, null or an empty set is refused);
  - every member's cryptosuite must be eddsa-jcs-2022 or mldsa44-jcs-2024,
    and its proofPurpose authentication, and its verification method must
    belong to the community DID the client was built with. These are
    checked before any DID is resolved, so a server cannot make the client
    resolve a DID of its choosing;
  - the reply's threadId must be the id of the document that was sent, so
    a genuine answer to another request is not accepted as this one;
  - the proof, or every member of a proof set, must verify against the key
    the verification method resolves to, through
    vta_sdk::trust_task_proof::verify_trust_task_proof_value (no new
    cryptography; the SDK's rules for proof sets, key purpose and
    post-quantum posture apply), and the proven signer must be the
    community's DID.

  Eddsa-jcs-2022 alone and the hybrid set (eddsa-jcs-2022 with
  mldsa44-jcs-2024, all members verifying) are accepted. Anything else
  fails closed with the new VtcError::UnverifiedReply { vtc_did, status,
  reason }, where reason is a ReplyRefusal (Unsigned, Malformed,
  UnsupportedSuite, WrongPurpose, WrongSigner, BadProof, KeyUnavailable,
  NotThisRequest, NotADocument). A failing status is held to the same rule
  when its body is a Trust Task document, so a forged refusal cannot steer
  a fallback; a failing status with a body that is not a document (a proxy
  502 or 429) stays a plain VtcError::Http.

  The check is in every HTTPS call site: post_document, the git-ns
  posts (which had a one-off signer comparison on one path only, now
  replaced by this), community elections, the wallet sign-in
  out-of-band posts and the room posts. VtcClient::with_reply_resolver
  supplies another DID resolver; the default is the SDK's shared one.

  Not covered here: the role the signing key holds (VTI-KEY-087 and
  VTI-KEY-088), which the SDK exposes only for approvals, is left to a
  later change; and replies that are not Trust Task documents (the
  sign-in config read) and the challenge-response in connect().

  Behaviour change for callers: a community that answers HTTPS without a
  proof is now refused. room-host's mirror pull needs the primary's DID
  (primary_did) and a primary that signs its answers; a mirror told of no
  primary DID now refuses the pull with a message naming the setting
  rather than checking against a placeholder.


## [0.78.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.77.0...vtc-client-v0.78.0) — 2026-12-30


## [0.77.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.76.0...vtc-client-v0.77.0) — 2026-12-29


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

- **auth**: A session answers only to its own token and subject

- An access token is accepted only for the subject of its session, and only
    while it is the token that session issued.
  - A login, and a refresh, store the session together with its token.
  - The assurance level is read from the session. A step-up counts only while its
    window is open.
  - A signed sign-in document must name its signer as the issuer.
  - A signed Trust Task is verified as its issuer's by default. The check that
    returns only the signer has a name that says so; the old name is deprecated.

- **cnm**: Answer the step-up a backup import needs ([#3572](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3572))

A restore needs a passkey step-up bound to the uploaded backup. The VTC
  refused without passing that request on, cnm could not have answered it, and
  each run uploaded another backup, so `cnm backup import` never completed.

  The refusal now carries the request. cnm uploads once, previews, asks for the
  step-up and restores the same upload; where other administrators have to
  approve, it names the action that waits for them. vtc-client gains
  `upload_backup` and `finalize_backup_import`.



## [0.76.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.75.0...vtc-client-v0.76.0) — 2026-12-27


### Added

- **vta-service**: Voters and trustees take part in voting/election/register/0.5 elections ([#3554](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3554))


## [0.75.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.74.0...vtc-client-v0.75.0) — 2026-12-27


### Fixed

- **vtc-client**: Form the TSP relationship before a bundle identity sends over TSP ([#3489](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3489))

* fix(vtc-client): form the TSP relationship before a bundle identity sends over TSP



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



## [0.74.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.73.0...vtc-client-v0.74.0) — 2026-12-26


### Added

- An optional OIDC provider for wallet sign-in (vti-oidc-provider) ([#3449](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3449))

* docs(oidc): propose an optional OIDC provider for wallet sign-in

  A design note and build plan for an optional sidecar that is an auth/oob relying party on one side and an ordinary OpenID Connect provider on the other, so an existing web app can offer wallet sign-in by configuration alone. Admission is an allow list of DIDs, closed by default; apps receive a pairwise subject and never a verified email.

  The plan breaks the work into steps, each its own commit in this branch: shared-crate prerequisites (inbound cookies, the Ed25519 JWS algorithm name), the provider crate, safe identity linking, conformance, operations, back-channel logout and admission from VTC membership.



## [0.73.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.72.0...vtc-client-v0.73.0) — 2026-12-23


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



## [0.72.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.71.0...vtc-client-v0.72.0) — 2026-12-20


## [0.71.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.69.0...vtc-client-v0.71.0) — 2026-12-18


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



## [0.69.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.68.0...vtc-client-v0.69.0) — 2026-12-17


## [0.68.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.67.0...vtc-client-v0.68.0) — 2026-12-17


## [0.67.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.66.0...vtc-client-v0.67.0) — 2026-12-16


## [0.66.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.65.0...vtc-client-v0.66.0) — 2026-12-15


## [0.65.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.64.0...vtc-client-v0.65.0) — 2026-12-14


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



## [0.64.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.63.0...vtc-client-v0.64.0) — 2026-12-13


### Added

- **git-ns**: Serve the git-ns/_shared 0.7 versions whose DIDs admit 4,096 characters ([#3260](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3260))

* feat(git-ns)!: serve the git-ns/_shared 0.7 versions whose DIDs admit 4,096 characters



## [0.63.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.62.0...vtc-client-v0.63.0) — 2026-12-12


### Added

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



## [0.62.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.61.0...vtc-client-v0.62.0) — 2026-12-08


## [0.61.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.60.0...vtc-client-v0.61.0) — 2026-12-06


## [0.60.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.59.0...vtc-client-v0.60.0) — 2026-12-06


## [0.59.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.58.0...vtc-client-v0.59.0) — 2026-12-05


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



## [0.58.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.57.0...vtc-client-v0.58.0) — 2026-12-04


## [0.57.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.56.0...vtc-client-v0.57.0) — 2026-12-03


## [0.56.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.55.0...vtc-client-v0.56.0) — 2026-12-02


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



## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.54.0...vtc-client-v0.55.0) — 2026-12-02


## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.53.0...vtc-client-v0.54.0) — 2026-12-01


## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.52.0...vtc-client-v0.53.0) — 2026-12-01


### Added

- **vtc**: Event attachments and event boards (VTI-EVT-240 – 245, 250 – 251) ([#2872](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2872))

Phase 6, first part. An event's hosts attach things to it with
  vtc/events/attachments/{add,remove,list}/0.1:

  - room: a community room bound to the event's roster. The group-binding
    reconciler reads it as a binding of group `event:<eventId>`, covering the
    event's active member registrants going (and maybe, with goingAndMaybe) on
    a visible roster: offered admission, the attachment recorded as the
    admission's source, a withdrawal owing the removal of an admission nothing
    else covers (VTI-EVT-240 – 242, VTI-DIR-090 – 093). It stands for
    `[events] room_retention_days` (default 90) after the event ends.
  - optInRoom: on a hidden roster, with its disclosure (VTI-EVT-244). Nobody
    is admitted: no task for a registrant's own request to enter is pinned.
  - board (whose audience is the event), election (a link, VTI-EVT-245),
    material (answered only to hosts and registrants going, VTI-EVT-243).

  vtc/boards/{create,update,show,list} 0.2 are pinned and served beside 0.1:
  a board's audience may be an event — its registrants going and its hosts,
  read live (VTI-EVT-250). Under 0.1 such a board does not exist. An idea's
  election on it is enfranchised by roll rule `listed`. On a hidden roster
  authors are shown only to hosts and the author; on an anonymous one to
  nobody, and the board takes no post (VTI-EVT-251). vtc-client and the admin
  UI stay on boards 0.1 deliberately (allow(deprecated)).

  Also fixes board_wire writing `timetable: null` into a board without one.



## [0.52.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.51.0...vtc-client-v0.52.0) — 2026-11-28


## [0.51.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.50.0...vtc-client-v0.51.0) — 2026-11-28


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



## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.49.0...vtc-client-v0.50.0) — 2026-11-27


### Added

- **vtc-client**: Room tasks ask the newest version the host serves ([#2834](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2834))

`vtc-client` asked `rooms/records/put/0.3`, `get/0.3`, `list/0.6`,
  `rooms/create/0.2` and `rooms/watch/0.1`, each superseded. It now asks
  `put/0.5`, `get/0.4`, `list/0.8`, `create/0.3` and `watch/0.2`, and asks again at
  the version before only when the host answers `unsupportedType` (one helper,
  `room_task_newest`), so a host that predates a version still answers. Every
  request still carries only what all those versions accept, so the
  older answers mean the same.

  `put_cleartext_record` is new: an open room's record checked against
  `put/0.5`, so it may carry `kind`, `inReplyTo`, `writtenAt` and `editedAt`
  (and 0.4's `file`). It falls back only to a version whose schema accepts the
  record as given; a record that needs 0.5 gets an older host's refusal back
  rather than being sent without its reply or kind. `put_cleartext_record_v3`
  is deprecated in its favour. `put_sealed_record_with_blobs` asks the newest
  put too; its answer is read against the version that gave it and returned as
  the same published type, since every version answers the same members.

  Read retries on `429` now also cover `get/0.4`, `list/0.8` and `info/0.4`
  and `0.5` (the last two were missing). The admin-action test fixture names
  `acl/change-role/0.2`, the version the VTC serves.



## [0.49.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.48.0...vtc-client-v0.49.0) — 2026-11-24


## [0.48.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.47.0...vtc-client-v0.48.0) — 2026-11-24


## [0.47.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.46.0...vtc-client-v0.47.0) — 2026-11-24


### Fixed

- **vtc-mcp**: Tell the person to paste a sign-in link and type the number (VTI-LNK-105, VTI-LNK-107) ([#2794](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2794))

`vtc_sign_in` told the person to open the trigger link "in the browser that
  holds their wallet". The bridge has no page on the community's portal, so a
  wallet that sees the click holds it to the portal's origin and refuses it as
  `wrong-origin` (VTI-LNK-105); with the browser wallet, neither the member nor
  the admin audience could be completed that way. The link is now to be
  pasted into the wallet (the browser wallet's popup, "Open a link from your
  assistant", vta-browser-plugin#450) or scanned with a phone wallet.

  It also said the wallet "shows a number too" for the person to compare. It
  does not: the wallet asks the person to type the number the starter shows,
  and the community checks it (`auth/oob/prove`'s `enteredNumber` against the
  request's match number, VTI-LNK-107). The tool results, descriptions, the
  operator guide (served as vtc://guide/vtc-mcp), the skill and the
  `SignInPoll::Pending` doc now say "type", and never to type it for them.



## [0.46.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.45.0...vtc-client-v0.46.0) — 2026-11-18


### Fixed

- **vtc-client**: Send_task keeps a refusal's document over a session ([#2768](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2768))

send_task promised VtcError::Refused over a session, carrying the
  trust-task-error document, but sent through the typed `document` helper,
  which asks the session for the payload alone and turns a refusal into a
  one-line VtcError::Session. A generic caller acts on what that drops: a
  refusal's details carry the step-up the community asks the person for
  (stepUpHandoff, VTI-LNK-125 - 131).

  Seen through vtc-mcp: vtc/rooms/community/create answered "a passkey
  gesture bound to this operation is required" as a transport error, with no
  link for the person's wallet, so an administrator with an enrolled approver
  could not answer the step-up at all.

  Over a session send_task now asks for the reply document and reads it as
  the HTTPS path reads one: a trust-task-error is NotFound where it carries
  one of the task's declared codes saying the thing is absent, else Refused
  with the document as received; a next-step is Parked; a response is its
  payload. The typed methods are unchanged.



## [0.45.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.44.0...vtc-client-v0.45.0) — 2026-11-15


## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.43.0...vtc-client-v0.44.0) — 2026-11-14


### Added

- **rooms**: Load older by version (records/list 0.8, keys/browse 0.6) and host limits in rooms/info 0.5 ([#2727](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2727))

* build(vti-specs-rooms): pin rooms/records/list 0.8, rooms/keys/browse 0.6, rooms/info 0.5

  trustoverip/dtgwg-trust-tasks-tf#1289, for #2294 points 3 and 4. Older versions
  stay pinned beside them while they are still served or sent. The registry's
  in-place refresh of rooms/records/put 0.1-0.5 and rooms/keys/list 0.2 (marking
  them superseded) is left out: adopting put/0.6 is separate work.



## [0.43.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.42.0...vtc-client-v0.43.0) — 2026-11-12


### Added

- **rooms**: A live watch while a conversation is open (rooms/watch 0.2, rooms/keys/watch 0.2) ([#2671](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2671))

* feat(rooms)!: a room may turn off its watch signals' randomised delay (rooms/signal-delay/set 0.1, info 0.4, create 0.3, owner/register 0.3)

  Implements trustoverip/dtgwg-trust-tasks-tf#1084. A room's signal delay (randomised, the default, or none) is stored on the host's room record (absent = randomised, no migration) and applied by RoomWatches::fire from the room, never the watch request. Both hosts serve rooms/signal-delay/set/0.1 (admin, idempotent, audited), rooms/create/0.3 and rooms/info/0.4 beside create 0.2 and info 0.3. The VTA serves rooms/owner/register/0.3, passing recordRetention and signalDelay through to create 0.3 and refusing hostRefused on a host that does not take it. pnm rooms signal-delay show|set, pnm rooms owner register --chat; the VTC console shows the setting.

- **rooms**: A room may turn off its watch signals' randomised delay (rooms/signal-delay/set 0.1, info 0.4, create 0.3, owner/register 0.3) ([#2667](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2667))

* feat(rooms)!: a room may turn off its watch signals' randomised delay (rooms/signal-delay/set 0.1, info 0.4, create 0.3, owner/register 0.3)

  Implements trustoverip/dtgwg-trust-tasks-tf#1084. A room's signal delay (randomised, the default, or none) is stored on the host's room record (absent = randomised, no migration) and applied by RoomWatches::fire from the room, never the watch request. Both hosts serve rooms/signal-delay/set/0.1 (admin, idempotent, audited), rooms/create/0.3 and rooms/info/0.4 beside create 0.2 and info 0.3. The VTA serves rooms/owner/register/0.3, passing recordRetention and signalDelay through to create 0.3 and refusing hostRefused on a host that does not take it. pnm rooms signal-delay show|set, pnm rooms owner register --chat; the VTC console shows the setting.



## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.41.0...vtc-client-v0.42.0) — 2026-11-10


### Added

- **acl**: Purpose of use on ACL entries and memory reads (VTI-ACL-100 – 110) ([#2539](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2539))


## [0.41.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.40.0...vtc-client-v0.41.0) — 2026-11-09


### Added

- **vtc**: Hand a delegated key's step-up to the person's wallet (VTI-LNK-125 – VTI-LNK-131) ([#2490](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2490))

A key a person delegated, such as their assistant's over vtc-mcp, can
  redeem an operation-bound step-up but must never make one (VTI-APV-015).
  Until now, a step-up-gated act signed by such a key could only be finished
  in the console.

  Pins `auth/step-up/requests/show/0.1` (trustoverip/dtgwg-trust-tasks-tf#1056)
  and implements the `step-up` trigger-link flow (trustoverip/dtgwg-vti-spec#106).

- **vtc-mcp**: Act as yourself — wallet sign-in for members, a signing-key delegation for administrators ([#2483](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2483))

* feat(vtc-mcp): sign the bridge in as yourself through your wallet

  The bridge becomes the starter of the trigger-link wallet sign-in the member portal and the operator console use (auth/oob/request, redeem, cancel), so a person's own assistant acts with their standing instead of an enrolled agent entry: no new ACL row, no duplicate member. vtc-client gains the starter side (signin: the portal's sign-in config, the trigger link, request, redeem polls with the match number, cancel; always over the HTTPS door, presenting the portal's origin and naming the starter; VtcError::SignIn), and a session client now keeps its own key for that door. vtc-mcp gains vtc_sign_in, vtc_sign_in_finish (answers with the match number for the person to compare in their wallet, then the session) and vtc_sign_in_cancel; vtc_status reports signedInAs. A member sign-in arms the portal's delegation for the bridge's key; an admin sign-in is a console session only, and administrative writes still need a signing-key delegation the bridge cannot obtain yet (operator page section 11). The starter's three auth/oob steps are ReadOnly in the shared table: nothing happens without the person's approval. Also fixes a phase 3 defect: the bridge now enables the SDK's acl-setup, as cnm and vta-mcp do, so a freshly minted did:key's mediator ACL is set on connect instead of the mediator silently dropping its messages.

- **vtc-mcp**: A VTC as MCP tools, over the transport its DID document advertises ([#2476](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2476))

Phase 3 of docs/05-design-notes/vtc-mcp.md ([#2470](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2470)). vtc-client gains VtcClient::connect_resolved: connect as a did:webvh secrets bundle (a member's persona) or a did:key over TSP, else DIDComm, else signed documents over the advertised VTCRest endpoint — a session the community advertises is never silently replaced by HTTPS (VtcError::NoTransport; TransportChoice::Rest is the explicit diagnosis path). vtc-mcp (publish = false) is a stdio MCP server that is a native Trust Task client: vtc_list_operations catalogues every pinned request Type URI from vti_specs::schema_index with risk, policy and served-by-the-community; vtc_call sends any pinned operation through send_task and returns a parked write as a status: parked outcome; vtc_supported_tasks, vtc_whoami, vtc_status; three resources; a two-rung identity ladder with no fall-through and no operator-login rung; every call through the shared guard (node VTC) and recorder, with community record identifiers added to the redactor's safe keys. Never runs cnm or pnm.

- **vtc-client**: Send any pinned Trust Task by Type URI, report the transport, and discover what a community serves ([#2472](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2472))

* feat(vtc-client): send any pinned Trust Task by Type URI, report the transport, and discover what a community serves



## [0.40.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.39.0...vtc-client-v0.40.0) — 2026-11-05


## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.38.0...vtc-client-v0.39.0) — 2026-11-05


### Added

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



## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.37.0...vtc-client-v0.38.0) — 2026-11-05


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

- **elections**: Read a deleted board's election tombstone (VTI-BRD-009) ([#2455](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2455))

A deleted board's elections each keep a tombstone (VTI-BRD-007/008),
  but nothing served it, so no voter could check a receipt against the
  community's kept heads once the board was gone (VTI-VOT-053).



## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.36.0...vtc-client-v0.37.0) — 2026-11-04


### Added

- **rooms**: The VTA serves rooms/keys/browse/0.4 and the rooms/keys/read/0.2 batch; the SDK and pnm write kinds, replies and reactions under the room's recordMembers ([#2452](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2452))

The last stage of trust-tasks-tf #1027.

  The VTA serves rooms/keys/browse/0.4 (list/0.6 rows passed through as served, list/0.5 on
  unsupportedType) and rooms/keys/read/0.2: one record or up to 32, get/0.3 with the host's
  createdAt, createdBy and bodyStoredAt (get/0.2 on unsupportedType), each key answered on
  its own with the code and details it would have been refused with alone, notAttempted past
  512 KiB of answers or 15 s, whole-request refusals as one trust-task-error, and repairs once
  per batch under the per-member lock. read/0.1 is answered by the same reader.

  vta-sdk gains room_browse, room_read, room_read_batch, room_seal_as_principal_v0_3,
  room_act_v0_11 and the writer gate room_check_record_members (typed
  VtaError::RecordMembersNotPermitted, profile cached per room epoch). pnm rooms put takes
  --kind, --reply-to and --react/--to, sets writtenAt where the profile permits it, and prints
  the `pnm rooms profile set --record-members` fix on a refusal; pnm rooms read reads a batch
  through the VTA; get/list/put default to get/0.3, list/0.6 and put/0.5 with fallback.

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



## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.35.0...vtc-client-v0.36.0) — 2026-11-04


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



## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.34.0...vtc-client-v0.35.0) — 2026-11-04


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



## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.33.0...vtc-client-v0.34.0) — 2026-11-03


### Added

- **voting**: Credential rolls proven at the ticket claim, and elections shown only to whom they concern (VTI-VOT-015 – 018, VTI-VOT-025 – 029) ([#2395](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2395))

* build(specs): pin the credential-roll and election-privacy task versions

  voting/_shared/0.4 and every task carrying it (dtgwg-trust-tasks-tf #1008,
  #1010, #1011): voting/election/register/0.4, show/0.4;
  vtc/elections/create/0.5, show/0.6, list/0.5, tickets/issue/0.3;
  vta/pcs/voter/register/0.5, voter/read/0.6, vote/0.4, vote-encrypted/0.5,
  trustee/{deal,justify,keys}/0.5, enrol/0.4, read/0.4. Older versions stay
  pinned.



## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.32.1...vtc-client-v0.33.0) — 2026-11-02


### Added

- **voting**: TextReleaseThreshold may be as low as 1, disclosed below 10 (VTI-VOT-065) ([#2379](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2379))

* build(specs): pin voting/election register+show 0.3, vta/pcs voter/vote/trustee next versions, vtc/elections create 0.4 + show 0.3

  The voting/_shared/0.3 manifest lets textReleaseThreshold be as low as 1
  (VTI-VOT-065); every task carrying the manifest moves a version. The old
  versions stay pinned; their bundles take the registry's deprecation note.



## [0.32.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.32.0...vtc-client-v0.32.1) — 2026-11-01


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



## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.31.0...vtc-client-v0.32.0) — 2026-10-30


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



## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.30.0...vtc-client-v0.31.0) — 2026-10-30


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

- **vtc**: Approve-response 0.4 only for the console's unsigned answer; drop the unused acl/revoke 0.1 OpenAPI wrapper ([#2333](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2333))

The superseded auth/acl Trust Task versions, narrowed to what still needs
  them.

  auth/step-up/approve-response/0.4 (superseded by 0.6). The VTC now hears 0.4
  only as the admin console's unsigned session-passkey answer. Every signed
  answer — a member's step-up passkey beside their own proof, a refusal, a
  wallet's approver statement — is 0.6, and a signed 0.4 is refused with a
  pointer to 0.6. The 0.4 document is checked against 0.4's schema and then
  handled as the 0.6 payload it is wire-identical to, so
  `bound_step_up::approve` and everything past the door read 0.6 only. The
  console's Decline now sends 0.6.

  0.4 itself stays: approve-response 0.5 onward require the approver's own
  assertionMethod proof, and the console holds only a delegated key, which
  auth/signing-key/enroll/0.2 item 7 refuses as an approver's attestation. The
  console's unsigned answer has no successor in the specification yet.

  acl/change-role/0.1 (superseded by 0.2) stays as the community-role door,
  as #2323 kept it: 0.2 moves an AclEntry 0.2's administrative role, and the
  community role (member <-> admin, role-VAC re-mint, promotion serialisation)
  has no 0.2 task. Its uses now carry a per-item #[allow(deprecated)] naming
  that gap.



## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.29.0...vtc-client-v0.30.0) — 2026-10-28


### Added

- **vtc**: Serve acl/*/0.2 and acl/list/0.3, keeping change-role/0.1 for the community role ([#2323](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2323))

* feat(vtc)!: serve acl/*/0.2 and acl/list/0.3, keeping change-role/0.1 for the community role

  The VTC stops serving the superseded `acl/*` versions:

  - `acl/{grant,show,update,revoke}/0.1` are gone; `acl/*/0.2` (AclEntry 0.2, every authority axis explicit) is the only form.
  - `acl/list/0.2` → `acl/list/0.3`: `pageSize` → `limit`, response `cursor` → `nextCursor` (absent on the last page), `truncated` removed. The cursor stays bound to the filters and direction it was minted under (`acl/list:cursorMismatch`).
  - `acl/change-role/0.2` moves the **administrative** role.

  **Kept on 0.1: `acl/change-role/0.1`.** It is still the only door onto the **community**-role ceremony (member ↔ admin, role-VAC re-mint, promotion serialisation, the bound step-up and VTI-APV-018/019 consent). `acl/change-role/0.2` moves the administrative role only, and the community role has no 0.2 task of its own, so dropping 0.1 would remove the operation outright. It is served beside 0.2 as `ACL_CHANGE_COMMUNITY_ROLE_TYPE`; the consent gate, the summary templates and the bound step-up now name it explicitly rather than through the 0.2 constant.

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



## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.28.0...vtc-client-v0.29.0) — 2026-10-27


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



## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.27.0...vtc-client-v0.28.0) — 2026-10-26


### Added

- **rooms**: Record provenance, record retention and prune, and the epoch floor ([#2272](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2272))

* feat(rooms)!: a record says what kind of claim it is and when it lapses — rooms/records/put 0.3 and provenance in the sealed body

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



## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.26.0...vtc-client-v0.27.0) — 2026-10-18


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.25.0...vtc-client-v0.26.0) — 2026-10-18


### Added

- **vtc**: Community-room details administrators can see, edit and track (trust-tasks-tf #805) ([#2170](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2170))

* build: raise the trust-tasks-rs floor to 0.31.14 (trust-tasks-tf #805)

  0.31.14 carries vtc/rooms/community/update/0.1, the 0.2 community-room
  create/get/list and vtc/rooms/offers/list/0.2.



### Fixed

- **vtc-client**: Read a bare-origin VTCRest endpoint as the /v1 mount (KR-15) ([#2172](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2172))

DIDs minted from the vtc-host template before #1615 advertise VTCRest as
  the bare origin. Since #1637 cnm takes its API base from that endpoint, so
  such a community failed every request unless --url was passed.
  api_base_from_did_document now reads a pathless endpoint as <origin>/v1,
  the only mount the VTC serves; an endpoint that names a path is unchanged.



## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.24.0...vtc-client-v0.25.0) — 2026-10-16


### Added

- **cnm**: Cnm rooms — run the rooms the community owns; docs ([#2142](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2142))

* feat(cnm): cnm rooms — run the rooms the community owns; docs

  `cnm rooms {create,list,get}` and `cnm rooms members {add,remove,list}` over
  vtc/rooms/community/*, signed as the profile's administrator identity, changes
  through the bound passkey gesture as `cnm git` changes are. vtc-client
  re-exports the community_rooms / room_offers spec modules.

- **vtc**: Direct admission on the generated vtc/members types (trust-tasks-rs 0.31.9) ([#2138](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2138))

* build(deps): trust-tasks-rs 0.31.9 — vtc/members/admit and make-membership (trust-tasks-tf #784)



## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.23.0...vtc-client-v0.24.0) — 2026-10-15


### Added

- **rooms**: Rooms/blobs 0.2 — the single-use upload key, and reads straight from storage (trust-tasks-tf #771) ([#2108](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2108))

* build(deps): trust-tasks-rs 0.31.4 floor — rooms/blobs 0.2 and rooms/keys/act (trust-tasks-tf #771)

- **rooms**: Act as the member's persona — rooms/keys/act, seal 0.2, and read/browse/backfill as the principal ([#2107](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2107))

Implements the member-acts-as-persona half of trustoverip/dtgwg-trust-tasks-tf#771
  (trust-tasks-rs 0.31.3, now the workspace floor).

- **pnm**: Rooms owner register/invite/issue-* and rooms keys verbs — a sealed room from the CLI end to end ([#2092](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2092))

The owner's credential tasks and the joiner's key-holder tasks had no `pnm`
  verb, so a sealed room could not be run on a VTC from the command line.

  Owner (`pnm rooms owner …`), each a call to the owner's own VTA:
  - `register` → rooms/owner/register/0.1 (the VTA signs rooms/create as the
    owner's persona DID)
  - `invite` → rooms/owner/invite/0.1, writes the VIC to --out
  - `issue-membership` → rooms/owner/issue-membership/0.1
  - `issue-authority` → rooms/owner/issue-authority/0.2 (expiry required)
    Both issue verbs write to --out and/or --store the credential in this VTA's
    vault.

  Key holder (`pnm rooms keys …`):
  - `key-package` → rooms/keys/key-package/0.1, writes the KeyPackage base64url
  - `welcome` → rooms/keys/welcome/0.1, from the file group-add wrote
  - `commit` → rooms/keys/commit/0.1, one commit from a file, or every missed
    commit fetched from the host's relay (rooms/epoch/commits) with --host
  - `list` → rooms/keys/list/0.1

  Every party these name — owner, subject, member — is a persona DID the VTA
  holds, never the CLI's session key, so none defaults to the session; that
  includes `owner group-create --member`, now required. `pnm rooms create` is
  marked as the client-key path for a standalone room-host or testing.

  The SDK gains typed `VtaClient::room_owner_*`, `room_key_package`,
  `room_welcome`, `room_commit` and `room_keys_list`, built through the
  generated `trust_tasks_rs::specs` payloads and read through the generated
  responses; vtc-client gains `epoch_commits`. The keys tasks speak MLS epochs
  per their specification; the CLI converts so every number it shows is a room
  epoch. docs/02-vta/data-rooms.md now uses the verbs.



### Fixed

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



## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.22.0...vtc-client-v0.23.0) — 2026-10-13


## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.21.0...vtc-client-v0.22.0) — 2026-10-12


## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.20.0...vtc-client-v0.21.0) — 2026-10-11


### Added

- **rooms**: Pnm rooms file put/get, and signed sealed bodies for rooms put/get ([#2037](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2037))

A member can now put a file in a sealed room and fetch it from the CLI, end to
  end (data-rooms-files.md P6), and `pnm rooms put`/`get` work on sealed rooms.

  Sealed record body (vtc_client::rooms::body). This implements
  `SealedRecordBody` (rooms/_shared/0.1/room.schema.json,
  trustoverip/dtgwg-trust-tasks-tf#747): the JSON inside a sealed record. It is
  signed by its author with a Data Integrity proof (eddsa-jcs-2022, or
  ecdsa-jcs-2019 for P-256) and names the room, key and version it was written
  for. `verify_record_body` is the only way to a `VerifiedRecordBody`. It
  refuses, rather than warns about, a body that:
  - names an unknown member or breaks a bound;
  - carries a proof that does not verify for `author` for assertionMethod, or
    uses another suite;
  - was signed for another location;
  - on attributed, was signed by someone other than the author the host recorded.
  There is no generated type for the body, because no host task carries it (the
  same as FileManifest).

  pnm rooms put on a sealed room:
  - reads the tier from `rooms/info`, signs the body as the operator, and seals
    it through the VTA's `rooms/keys/seal`, which seals what it is given and
    signs nothing;
  - predicts the version from the room head. The host assigns versions from a
    room-wide counter, so a write that lands at another version is re-sealed at
    the next one and rewritten over exactly what landed, up to 4 times, then
    named with the --expected-version to retry with.
  Without a file, `put` and `get` stay on records 0.1, which the VTC host serves.

  pnm rooms get:
  - verifies the sealed body before showing it;
  - reads `sealed` as the object the host returns. It had read it as a bare
    string, so it could open no sealed record.

  pnm rooms file put/get. A file is sealed and opened locally with one file's
  key from the VTA. `put` seals the file, uploads its ciphertext (begin, the
  missing chunks, commit; abort on failure), checks the committed blobRef, then
  writes a create-only record (records/put 0.2) whose signed body carries the
  FileManifest. `get` writes nothing unless every check holds:
  - the body is verified;
  - the blob is named on the record and is the one the author named;
  - each chunk matches the manifest;
  - the plaintext matches the author's digest.
  Another member's text has control characters stripped, and a file name keeps
  only its last path component, never written over an existing file. Files need
  records/put 0.2, which room-host serves and the VTC does not yet.

  Client calls:
  - vtc-client: begin/upload/commit/abort, get_blob/download_chunk, room_info,
    get_record_v2 and put_sealed_record_with_blobs, on the generated
    trust_tasks_rs types;
  - vta-sdk: VtaClient::room_seal, and
    trust_task_sign::sign_object_for_assertion for signing an object that is
    not a Trust Task.



## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.19.0...vtc-client-v0.20.0) — 2026-10-11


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



## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.17.0...vtc-client-v0.19.0) — 2026-10-06


## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.16.1...vtc-client-v0.17.0) — 2026-10-05


## [0.16.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.16.0...vtc-client-v0.16.1) — 2026-10-04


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



## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.15.0...vtc-client-v0.16.0) — 2026-10-04


### Added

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



## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.14.1...vtc-client-v0.15.0) — 2026-10-02


## [0.14.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.14.0...vtc-client-v0.14.1) — 2026-10-02


## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.13.0...vtc-client-v0.14.0) — 2026-10-02


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.12.0...vtc-client-v0.13.0) — 2026-10-01


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.11.0...vtc-client-v0.12.0) — 2026-10-01


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.10.0...vtc-client-v0.11.0) — 2026-10-01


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



## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.9.0...vtc-client-v0.10.0) — 2026-09-30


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



## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.8.1...vtc-client-v0.9.0) — 2026-09-30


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



## [0.8.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.8.0...vtc-client-v0.8.1) — 2026-09-27


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.7.7...vtc-client-v0.8.0) — 2026-09-27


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



## [0.7.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.7.6...vtc-client-v0.7.7) — 2026-09-26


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



## [0.7.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.7.5...vtc-client-v0.7.6) — 2026-09-26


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



## [0.7.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.7.4...vtc-client-v0.7.5) — 2026-09-24


## [0.7.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.7.3...vtc-client-v0.7.4) — 2026-09-23


## [0.7.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.7.2...vtc-client-v0.7.3) — 2026-09-23


### Added

- **vtc**: A by-DID vetter status lookup ([#1671](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1671))

The vetter listing omits a vetter with no published profile and one whose
  grant was revoked in exactly the same way: both are simply absent. An
  applicant whose vetter went quiet could not tell which had happened, and a
  vetter could not check their own standing at all (Keyring VTI-Q3, #1651).

  `vtc/vetting/vetters/show/0.1` answers by DID with `live`, `revoked`,
  `expired` or `none`, the grant's id, the timestamp that ended or will end it,
  and — for a live grant — whether the vetter is listed. That last member is
  what separates "unlisted by choice" from "not a vetter".

  Served over `/v1/trust-tasks`, DIDComm and TSP for applicants and members,
  and as `POST /v1/vetting/vetters/show` for the console. `vtc-client` gains
  `show_vetter`.

  The live case goes through the same `live_grant` lookup the listing and every
  grant check use, so "live here" cannot drift from "live there". Where a grant
  is both revoked and expired the answer is `revoked`: the community
  withdrawing trust and a grant lapsing are different statements, and a vetter
  told `expired` would reasonably ask for a renewal.

  `CheckShape` on the response enforces what one object's schema cannot — which
  members belong to which status. A response saying `revoked` while carrying
  `validUntil` and no `revokedAt` reads as an expiry to a client branching on
  members rather than status.

  Requires trust-tasks-rs 0.21.21, which publishes the spec merged as
  trustoverip/dtgwg-trust-tasks-tf#603.



## [0.7.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.7.1...vtc-client-v0.7.2) — 2026-09-22


## [0.7.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.7.0...vtc-client-v0.7.1) — 2026-09-22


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



## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.6.12...vtc-client-v0.7.0) — 2026-09-21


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



## [0.6.12](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.6.11...vtc-client-v0.6.12) — 2026-09-21


## [0.6.11](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.6.10...vtc-client-v0.6.11) — 2026-09-21


## [0.6.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.6.9...vtc-client-v0.6.10) — 2026-09-20


## [0.6.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.6.8...vtc-client-v0.6.9) — 2026-09-18


## [0.6.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.6.7...vtc-client-v0.6.8) — 2026-09-17


## [0.6.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.6.6...vtc-client-v0.6.7) — 2026-09-17


## [0.6.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.6.5...vtc-client-v0.6.6) — 2026-09-16


## [0.6.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.6.4...vtc-client-v0.6.5) — 2026-09-16


## [0.6.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.6.3...vtc-client-v0.6.4) — 2026-09-16


## [0.6.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.6.2...vtc-client-v0.6.3) — 2026-09-15


## [0.6.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.6.1...vtc-client-v0.6.2) — 2026-09-12


## [0.6.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.6.0...vtc-client-v0.6.1) — 2026-09-10


## [0.5.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.5.5...vtc-client-v0.5.6) — 2026-09-09


## [0.5.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.5.4...vtc-client-v0.5.5) — 2026-09-08


### Added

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



## [0.5.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.5.3...vtc-client-v0.5.4) — 2026-09-07


### Added

- **rooms**: A member's CLI surface, driven through the oracle ([#1285](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1285))

Rooms had no CLI. Using one meant writing Rust against `vtc-client` or hand-
  building signed Trust Task documents, which is not a surface an operator has.
  `pnm rooms {create,list,get,put,curate,renew}` is that surface for a member.

  ## Two parties, never confused

  Every command talks to both and keeps them apart: the operator's **VTA** mints
  a presentation (`rooms/keys/present`) and opens sealed records
  (`rooms/keys/open`), and the room's **host** stores the bytes. The credentials
  the presentation is derived from and the group key that opens a record stay
  inside the VTA - this CLI holds neither at any point.

  That makes the CLI the oracle's first real consumer, and it works: a member
  who holds less than an action needs is refused by their own VTA, before
  anything reaches the host, which is the earlier and clearer of the two
  refusals.

  Each command mints its own presentation for exactly the action it performs -
  `read` for list/get, `write` for put, `curate` for curate, `admin` for renew.
  Caching one across commands would mean re-binding it (impossible without the
  VTA) or sending it unbound, which is a bearer token.

  ## Where the pieces had to live

  `vta-sdk` gains `room_present` / `room_open`, because those are calls to your
  own VTA. It cannot gain the room *wire types*: `vti-common` re-exports
  `vta_sdk::acl`, so `vta-sdk -> vti-rooms -> vti-common -> vta-sdk` is a cycle.
  So `vta-cli-common` takes `vtc-client`, which despite its name is the
  host-neutral room client - `room-host`'s own example drives itself with it. A
  second copy of the `rooms/*` wire types in the CLI is exactly the duplication
  that crate deleted.

  `vtc-client` gains `curate_record`, which nothing had implemented.

  ## What it deliberately cannot do

  **Write to a sealed room**: sealing needs the room's group key, and no task
  seals on a caller's behalf. **Issue credentials**: minting a VIC, VMC or VAC
  needs the room's own signing key, which is the owner's - a different party with
  different custody. Both are refused with the reason rather than half-served,
  and `get` translates the epoch-mismatch failure into "a commit has not been
  delivered", which is what it means and not what it reads like.

  Five tests on the two pure decisions: rebuilding a session from what the VTA
  minted (each missing member refused rather than defaulted, a subject binding
  surviving, a non-string chain link refused rather than silently shortening the
  chain), and the pin/unpin tri-state where absence must stay distinct from
  false.



## [0.5.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.5.2...vtc-client-v0.5.3) — 2026-09-07


## [0.5.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.5.1...vtc-client-v0.5.2) — 2026-09-06


### Added

- **rooms**: Succession, so a room outlives one person's availability ([#1251](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1251))

* feat(rooms): succession, so a room outlives one person's availability

  Implements `rooms/owner/transfer` and `rooms/owner/claim` (specs #359, #361,
  published in trust-tasks-rs 0.17.9) across `vti-rooms`, `vti-rooms-dtg`,
  `vtc-service`, `room-host` and `vtc-client`.

  Ownership is load-bearing for liveness, not just administration: a room's owner
  is its sole committer, so a room with no reachable owner cannot advance an epoch
  — and one that cannot advance an epoch cannot be renewed, cannot admit anyone,
  and lapses to read-only. Without succession, one person becoming unreachable
  ends a shared space.

  Transfer is the owner acting while present, gated on `admin`. Claim needs three
  things at once: a nomination the room itself issued naming this claimant, a room
  that has gone *dormant* rather than merely lapsed, and the claimant's own
  membership. Each closes a different route to a takeover.

  A nomination is a VAC granting `succeed` — deliberately a word no room task
  accepts, so it confers nothing at all while the owner is present. Keeping it out
  of the `Action` enum is what makes that structural rather than a matter of
  discipline: `authorize` cannot be handed it, so no later edit there can quietly
  turn a nomination into a working grant. Verification goes through
  `authority::verify_chain` so the property that matters — the chain reaches *the
  room* — comes from the library rather than a second hand-rolled copy.

  The defence against a hostile claim is the same act as ordinary use. An owner
  who was merely away defeats every pending claim by minting an epoch, which is
  what they would have done anyway; nothing has to be revoked and no dispute has
  to be raised. Hence dormancy rather than lapse — a window that opened the moment
  an epoch expired would make every holiday one.

  A claim does not renew the room. `set_owner` hands over a dormant room and
  leaves it dormant, so the new owner's first act is the one that proves they can
  perform it. A claim that silently renewed would hand the room to someone who
  might turn out to be unable to commit, with the room looking healthy until the
  next lapse a year later.

  Neither host checks that an incoming owner is a member of the MLS group, because
  neither can: a host holds no roster and no group state. Refusing what it cannot
  verify would fail every correct transfer, and treating its own ignorance as
  evidence would convert "I don't know" into "no". On claim the host uses the one
  signal it has — the VMC the room issued — and the spec is exact about what that
  proxy is worth.

  Three defects found on the way, fixed rather than worked around:

- **rooms**: Data rooms end to end — storage, dispatch, verification, MLS, and a host ([#1237](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1237))

* feat(rooms): the data-room storage layer

  A data room is a shared space whose access is governed by credentials the
  room itself issues. This lands the storage and its invariants; the
  Trust-Task dispatch that authorizes operations follows once rooms/* is
  published in the registry (trustoverip/dtgwg-trust-tasks-tf#346) - the
  dispatcher refuses a URI the published registry has no schema for, and
  growing the unspecced allowlist is the wrong fix.

  Written first so that the dispatch layer is a thin wrapper over settled
  behaviour rather than a place where storage decisions get made under time
  pressure.

  The row deliberately carries an owner, a visibility, an epoch and a
  retention period, and NO member list. Not omitted for now - there must not
  be one. The moment this service keeps a roster and consults it, three
  things stop being true at once: the room can no longer move to another
  host without reissuing credentials, this service becomes part of the
  room's membership definition, and a room whose contents we cannot read
  acquires a member list we can.

  Invariants enforced in the store rather than trusted to callers, each with
  a test:

  - An open room refuses ciphertext and a sealed room refuses cleartext, so
    a tier promise cannot be broken by a caller passing the wrong shape.
  - A private room refuses a recorded author: on that tier authorship
    belongs inside the sealed body where only members can read it.
  - A record sealed under a stale epoch is refused, because a reader holding
    the current key could not open it.
  - An epoch advances by exactly one. A gap would leave records sealed under
    an epoch nobody holds a key for; a repeat would let a removed member's
    key open material written after their removal, which is the whole point
    of advancing.
  - Versions are monotonic per room, not per record - one comparable number
    is what a sinceVersion watermark needs. A conflict carries the current
    version so a caller need not re-read, because between a bare rejection
    and the re-read the record can change again.
  - A listing returns tombstones to a watermark caller. Without that a
    puller learns of every create and update and never of a delete, so
    retracted records resurrect on its next full rebuild.
  - Retract and purge are separate verbs: a tombstone keeps the key, version
    and epoch so sync converges and the audit chain holds, and erasure is a
    distinct, higher-trust act.

  Keyspaces registered in ALL and BACKED_UP - the two must partition ALL
  exactly - with the census count moved to 27 and the matching AppState
  fields opened, so the documented ALL-matches-AppState invariant stays
  true rather than merely passing a length check.



### Changed

- **rooms**: Move the group-key and sealing layers into vti-rooms ([#1241](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1241))

A VTA must not depend on a VTC client, and rooms/keys/open needs both
  layers inside vta-service - the VTA is what holds the principal's keys
  and opens a record on an agent's behalf. Today they live in vtc-client,
  so that task could not be written at all without a layering inversion.

  vti-rooms is already the shared home for the parts of a room that are not
  a service, and it is where the ciphertext is stored. Putting the AEAD
  binding beside the storage layer that binds to it closes the other half
  of the argument: the associated data commits to roomId | key | version |
  epoch, and until now the code that seals and the code that stores those
  four fields were in different crates. That is how a binding drifts.

  Both live behind an mls feature, off by default, so a host that only
  stores ciphertext still compiles no OpenMLS.

  SealedRoom no longer holds a RoomSession. It holds the room id and the
  group - and the separation is the honest shape rather than a concession
  to the move: the credentials a caller presents travel to the host on
  every request, and the keys never travel anywhere. Pairing them made a
  client the only place a room could be opened.

  The move surfaced a duplication that was invisible while it compiled.
  vtc-client defined its own Visibility, AuthorityPresentation,
  SealedContent, CleartextContent and three response types, plus all five
  Type URI constants - identical to vti-rooms' and with nothing checking
  they stayed identical. The schema-conformance suite added with the open
  tier validates vti-rooms' copies against the published schemas and could
  not see the client's at all, so those could have drifted freely. They are
  re-exports now, which makes the suite cover both.

  RoomKeyError replaces VtcError for this layer, deliberately not
  vti_common::AppError: a record that does not open is a legitimate outcome
  with a specific meaning, and folding it into Internal would say 'this
  service is broken' about the one case the design most wants to be loud -
  a host relocated a record.



## [0.5.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.5.0...vtc-client-v0.5.1) — 2026-08-29


## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.4.0...vtc-client-v0.5.0) — 2026-08-28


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



## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.3.11...vtc-client-v0.4.0) — 2026-08-26


### Fixed

- **common**: Send the pagination wrapper in camelCase, as the schemas always said ([#1078](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1078))

`Paginated<T>` carried no `rename_all`, so every list task sent `next_cursor`
  and `total_estimate` against published schemas that say `nextCursor` and
  `totalEstimate`. A direct R3.1 violation, and the same casing-drift class as
  #656/#658 — where an empty `allowed_contexts` silently minted a super-admin.

  Nothing caught it because nothing compared the two. The service sent one
  spelling, `vtc-client` mirrored the service rather than the schema, and the
  admin SPA typed its fields from the service too. All three agreed with each
  other and none agreed with the contract. The conformance witness added in
  #1076 is what finally put them side by side.

  Four consumers move together: the wrapper in `vti-common`, `vtc-client`'s
  `Page<T>`, and the `joinRequests` and `members` admin plugins. `audit.tsx`
  reads a `cursor` member of a different shape and is untouched.

  ## The count goes 33 → 32, not 33 → 28

  The witness refused 28 and accepted 32, which is the useful part of this
  change and the reason the module doc is rewritten rather than decremented.

  Five entries cited the wrapper. Only `relationships/list` becomes fully
  conforming, because it was the only one whose drift was the wrapper alone —
  its spec types `items` as free objects. The other four still diverge at row
  level (`createdByDid`, `vpClaims`, `MemberResponse` members) and keep their
  entries, now describing only what is left rather than restating a casing bug
  that is fixed.

  Closing a shared root cause moves four entries without closing them. A drift
  count that fell by five would have implied more progress than happened, and
  `known_drift_entries_still_diverge_where_they_say_they_do` is what stopped it
  saying so.



## [0.3.11](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.3.10...vtc-client-v0.3.11) — 2026-08-22


## [0.3.10](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.3.9...vtc-client-v0.3.10) — 2026-08-21


## [0.3.9](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.3.8...vtc-client-v0.3.9) — 2026-08-20


## [0.3.8](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.3.7...vtc-client-v0.3.8) — 2026-08-18


## [0.3.7](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.3.6...vtc-client-v0.3.7) — 2026-08-17


## [0.3.6](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.3.5...vtc-client-v0.3.6) — 2026-08-16


## [0.3.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.3.4...vtc-client-v0.3.5) — 2026-08-14


## [0.3.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.3.3...vtc-client-v0.3.4) — 2026-08-12


## [0.3.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.3.2...vtc-client-v0.3.3) — 2026-08-12


## [0.3.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vtc-client-v0.3.1...vtc-client-v0.3.2) — 2026-08-12

