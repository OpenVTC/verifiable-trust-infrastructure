# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.98.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.98.0...vta-cli-common-v0.98.1) — 2027-01-02


### Added

- **vta**: Show a revocation that nobody answered as unanswered ([#3715](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3715))

vta/dids/changes/list and advance are served at 0.3, where a revocation that
  ended after 90 days without every holder's answer has the state `unanswered`.
  0.1 has no word for it and leaves it out. The SDK has both versions side by
  side, and pnm asks at 0.3, or at 0.1 where the VTA does not serve it.



## [0.98.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.97.0...vta-cli-common-v0.98.0) — 2027-01-02


### Added

- **elections**: Vote, check and serve as a trustee in elections with a crowd floor ([#3668](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3668))
- **pnm-cli**: Add, retire and revoke a key of a role ([#3665](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3665))

`pnm did-mgmt role-keys add|retire|revoke`, and the client calls behind them.
  Together with a refresh at the service, `add` and `retire` replace a key of a
  service that holds its DID's keys itself. `revoke` is for a key that may have
  leaked: it publishes that claim, and its help says so.

  The VTA cannot see which key a service uses and refuses to retire one of a DID
  whose keys are held elsewhere until that is acknowledged. pnm says what to do
  first, asks whether the service already uses the new key, and sends the answer
  as the reason.

- **vta**: Tell the services that hold a revoked key ([#3632](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3632))

* fix(vta): do not audit a delivered key as destroyed with a plan that names it

  The entry that publishes a key delivered to a holder has a plan of its own,
  which names that key. When such a plan lapsed or was replaced, the sweep wrote
  a `did.keys.pendingDestroyed` row with outcome `success` for the key, although
  the key was untouched and could be in use.

  Each pending key is now looked up by its key id. One that is recorded as a key
  of the identity, by whichever plan, is left alone and gets no such row. A key
  that only the plan had is destroyed and audited as before, and a plan whose own
  keys were applied is still kept with a security alert.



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

- **vta-sdk**: Fail setup when the transport asked for is not advertised ([#3637](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3637))

* fix(vta-sdk): fail setup when the transport asked for is not advertised

  A connection test with a forced transport took another one when the VTA's DID
  document did not advertise it. It now ends and names the missing endpoint, and
  no other transport is tried.

  The comment on device registration says where the ACL entry comes from.

- Refuse a setup key without a claim window, and restore or delete a suspended entry ([#3631](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3631))

* fix: tell the operator to grant a new setup key, not the deleted one

  A DID whose entry was deleted cannot be granted again in the same scope
  (VTI-ACL-086). Three refusals during setup still advised `pnm acl delete`
  followed by `pnm acl create` for the same DID, which is refused. They now
  say to start the setup again with a new key and grant that one. A context
  reprovision to a request key that already has an entry no longer offers to
  reuse that key either.



## [0.97.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.96.0...vta-cli-common-v0.97.0) — 2026-12-31


### Added

- **vta-service**: Let a service create its context's level-2 did:webvh ([#3558](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3558))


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
- Reprovision a DID with more than one version, and two fixes of the client ([#3621](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3621))


## [0.96.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.95.0...vta-cli-common-v0.96.0) — 2026-12-30


### Added

- **vta-service**: Rotate a key a service holds without a restart ([#3588](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3588))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.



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



## [0.95.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.94.0...vta-cli-common-v0.95.0) — 2026-12-29


### Added

- **vta-service**: Keep a record of who holds and who owns each DID's keys ([#3575](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3575))

* feat(vta-service): keep a record of who holds and who owns each DID's keys

  A key change can only wait for a service if the VTA knows which service holds the keys. The VTA recorded that a DID's keys had left it, not to whom.

  - Record the credential each release went to, beside the ACL's own rows, which now also keep when keys were first released and what the holder last proved.
  - Record which party changes a DID's keys. While that is another VTA or a service, every change here is refused with vta/dids:notOwner.
  - Add 'vta holders list', 'clear' and 'set-owner', offline and audited, to look at the record and correct it.

  A build from before this one ignores a recorded owner. did:webs identities are not covered yet.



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

- **vta**: Refuse witnesses until their proofs can be collected ([#3571](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3571))

* fix(vta): refuse witnesses until their proofs can be collected

  Setting `witnesses` in an update of an ordinary DID succeeded, and every
  entry after it then failed with "Couldn't find secret for witness": the
  VTA does not collect witness proofs yet, and the entry that removes the
  witnesses needs them too. The DID could not be updated, rotated or
  deactivated again.

  - An update naming witnesses is refused before anything is written, with
    the framework's malformedRequest: the task declares no code for it. An
    update that leaves them alone is unaffected.
  - A DID whose log already names witnesses is refused every new entry with
    a message that says why, before any key is minted or signed with. The
    same check covers rotation, deactivation and the key-role append.
  - A WITNESSES value a template's document does not use is refused. The
    room, vtc-group and vtc-event built-ins declared the variable and
    dropped it.
  - The room anchor's refusal no longer advises configuring witnesses.



## [0.94.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.93.0...vta-cli-common-v0.94.0) — 2026-12-27


### Added

- **vta-service**: Voters and trustees take part in voting/election/register/0.5 elections ([#3554](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3554))


## [0.93.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.92.0...vta-cli-common-v0.93.0) — 2026-12-27


### Added

- **vta-service**: Context-did-create lets a service set a minted DID on a context with none (VTI-CTX-043) ([#3536](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3536))

A service owner, or a sub-service it delegated to, holding the new additive
  capability context-did-create may make the did:webvh (or did:scid) identity a
  create mints its context's primary DID, on a context in its reach that has no
  primary DID, without an administrator. Only when the VTA derives every key from
  the context's own base and builds the document itself: a create naming a key,
  document, log or template is refused. A sub-service holds it only while every
  writer up to the service root does (service::chain_holds). The set is a
  compare-and-set on the context record and audited context.primary_did_set
  before the write; refusals are audited context.did_create_denied with a
  security alert. Changing or clearing that DID stays administrative.

  Entry-bound, delegable in a service, listed additive in vti-common and vta-sdk;
  pnm's service-owner notice says what it adds.

- **vta-cli-common**: Confirm a service-owner grant before sending it (VTI-CTX-045 item 3) ([#3534](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3534))

pnm and cnm acl create/update print what a service-owner grant reaches and ask
  Proceed? [y/N], default no. --yes answers for scripts and still prints the
  notice; with no terminal and no --yes the command refuses. vta-mcp vta_call
  asks the operator before any acl/grant or acl/update naming service-owner,
  whatever --confirm says, and refuses where the host cannot ask.

- **vta-service**: Services — service-owner, reach, sub-service delegations, context-messaging-release (VTI-CTX-039 – 042, 044, 045) ([#3509](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3509))

* feat(vta-service): context-messaging-release releases a context DID's messaging keys alone (VTI-CTX-044)

  Adds the additive capability `context-messaging-release` (spec #227,
  VTI-CTX-044): through `vta/contexts/secrets` 2.0, the private keys the
  key-role record gives the `messaging` role and whose only relationship is
  `keyAgreement` — never a key that signs, never the update authority.

  - Bound exactly as `context-secrets-release` (VTI-CTX-031 via VTI-CTX-044):
    `RELEASE_CAPABILITIES` drives the one-context scope check, the change
    authority, the hand-off exclusion, the holder-of-record lifecycle and the
    backup restore check for both.
  - Every other key is left out before any refusal reads it, so a DID with no
    messaging key (a level-1 identity) is answered with an empty `secrets`
    array, never `failedPrecondition` (VTI-CTX-044 item 2).
  - Precedence `key-export`, then `context-secrets-release`, then this
    (VTI-CTX-044 item 4); audit rows name the authority relied on.
  - Reuses the release path, the decryption hold and the holder rows.

  Service-owner reach (VTI-CTX-040) follows once writer departure
  (VTI-ACL-074 - 079) lands.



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



## [0.92.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.91.0...vta-cli-common-v0.92.0) — 2026-12-26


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

- **vta-cli-common**: Raise a held service DID with a layout and the holder-break acknowledgement ([#3498](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3498))

Lets an operator raise a VTA-provisioned service DID (such as did-hosting's) to key assurance level 2, choosing its key types:

  - `pnm did-mgmt dids upgrade --layout role=alg[,alg] …` sends `vta/dids/upgrade` 1.5's `layout`, checked against the vta-key-roles registry (operational and messaging required, each once). For example: `operational=ed25519,mldsa65 messaging=x25519,mlkem768x25519,mlkem1024 attestation=ed25519,mldsa44`. The SDK's `UpgradeRequest` gains `layout`; it is `#[non_exhaustive]`, so the addition is not breaking. A layout naming `mlkem768x25519` is refused before the fallback to 1.3, which cannot carry it.
  - `--acknowledge-holder-break` on `dids upgrade` and `dids posture` (VTI-KEY-233). A `heldElsewhere` refusal prints the safe sequence and the operator's own command again with the flag added. Where no override exists (VTI-KEY-230/231, a revoke on a held DID), the refusal says so and offers no override.
  - The did-key-change-lifecycle design note records that a VTA-provisioned service DID is owned by the VTA, which holds its update and pre-rotation keys, with the service as holder of the operating keys (VTI-KEY-226/227/114). A self-managed did-hosting daemon owns its DID and stays at level 1 (VTI-KEY-072/113). The acknowledged path runs inside the recorded Appendix F.6 row for VTI-KEY-147/228/229.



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

- **approvals**: Scoped approval rules, approver authority, witness-change caps (VTI-APV-001/006/009, KEY-182, KEY-199) ([#3502](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3502))

* fix(key-assurance)!: cap level 3 on an unauthorized witness change (VTI-KEY-199 items 3, 5)

  VTI-KEY-199 item 3 caps a level-3 version at level 2 where the witness set was
  altered or the witness threshold lowered from the previous version's, unless
  the previous recovery key (t members, for a threshold custodian) authorized it
  or it carries verifiable evidence of the VTI-KEY-181 quorum. Item 5 keeps every
  later version at most level 2, and disregards approvals from witnesses that
  change admitted, until a version the recovery key authorizes restores the set.
  Neither was implemented: a compromised VTA could swap in its own witness and
  stay at level 3.

  - `VersionFacts` gains `witness_set`, `witness_approvals` and
    `quorum_evidence`; `Cap` gains `WitnessChangeUnauthorized` and
    `WitnessChangeUnrestored`.
  - `establish_levels` applies the condition between consecutive versions that
    both declare level 3, carries the cap forward, and judges "witnessed" (item 3
    `NotWitnessed` and the commitment-change condition) without the admitted
    witnesses while it holds. Only the recovery key in force before the change
    restores, so a commitment the admitted witness let through cannot.
  - The did:webvh adapter reports the configured witness set and each governing
    witness whose proof on the entry, or a later one, verifies; it reports no
    quorum evidence, which a did:webvh log does not carry.

  VTI-KEY-201 is unchanged: an artefact still takes the lowest level among the
  versions binding its key, which now reflects the new caps.



## [0.91.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.90.0...vta-cli-common-v0.91.0) — 2026-12-23


### Fixed

- **vta-service**: A did:webvh's secrets bundle carries no update key ([#3469](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3469))
- **vta-cli-common**: Show a posture preview's posture as the destination ([#3468](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3468))

The preview's posture is the one the identity would declare once the plan
  applies (vta/dids/posture/set Response), not its current one, so the
  heading read 'hybrid → hybrid' for a classical DID moving to hybrid.

- **vta-service**: Deliver the reply to a request that replaced the VTA's own keys ([#3451](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3451))

A request that replaces this VTA's own keys (vta/dids/upgrade raising its
  own identity, a posture change, a rotation or retirement of its own keys)
  ends the mediator session it arrived on before its answer is sent: that
  session was authenticated by a key now retired, and a retired key is used
  for nothing, a session it opened included (VTI-KEY-125). The TSP and
  DIDComm reply paths then refused to send on the ended session and dropped
  the reply, so the caller (pnm did-mgmt dids upgrade) waited forever for the
  outcome of a change already published.

  Sending the reply on the old session first would itself be a use of the
  retired key, so the reply is held instead: unsealed (the Trust Task
  document, or the unpacked DIDComm message) in a bounded store on the
  bridge (64 replies, ten-minute TTL), and the next session seals, signs and
  sends it with the keys it holds, those of the version the caller resolves
  (a verifier with the old document cached refreshes it on the failure,
  VTI-KEY-134). Covers every own-identity key change, as all of them end the
  session through the same path.

  vta-sdk waits six minutes for a posture change or raise (was two), long
  enough for the VTA to reconnect after the mediator's DID cache (300 s by
  default) accepts its new key. pnm's dids upgrade and dids posture bound
  each apply at 450 s and, when no answer comes, stop with a message that
  the change may have been published and to check pnm health and the DID's
  log, instead of hanging.



## [0.90.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.89.0...vta-cli-common-v0.90.0) — 2026-12-20


### Added

- **vta-service**: Serve the key-change lifecycle task versions with the declared held-key codes ([#3431](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3431))

* feat(vti-specs-vta)!: pin the key-change lifecycle task versions (vta/dids/_shared/0.6 §22)

  Pins, as additional versions beside the ones already pinned:
  vta/dids/upgrade/1.5, vta/dids/keys/retire/1.5, vta/dids/keys/revoke/1.5,
  vta/dids/posture/set/1.1, vta/webvh/dids/update/1.5,
  vta/webvh/dids/rotate-keys/1.1, vta/contexts/secrets/1.1,
  vta/contexts/secrets/changed/0.1 and vta/contexts/secrets/adopted/0.1.

  The re-pin also takes the registry's in-place draft edits to bundles
  already pinned: most change only their superseded note, but
  vta/contexts/secrets/1.0's keyType enum now names mldsa44/65/87,
  mlkem1024 and mlkem768x25519 (what the VTA already releases), so the
  generated enum gains variants. The superseded versions' generated types
  are now #[deprecated].

- **vta-service**: Refuse key changes that strand a holder outside the VTA (VTI-KEY-230, VTI-KEY-231, VTI-KEY-233) ([#3425](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3425))

The interim held-key guard from the did-key-change lifecycle design note
  ([#3422](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3422)). Every break-before-make key change on a DID whose keys a holder
  outside this VTA uses now checks that holder first, at the preview and
  again at the apply:

  - vta/dids/upgrade (all pinned versions), vta/dids/posture/set lowering
    (any retired key), vta/dids/keys/retire (by request), webvh
    rotate-keys/1.0 and a webvh update dropping or replacing a key:
    vta/dids:heldElsewhere (vta/webvh:heldElsewhere for the webvh tasks,
    SPEC 8.5) unless acknowledged with
    ext["org.openvtc.holder-break"] = {"acknowledge": true}; each
    acknowledged use is audited (did.keys.holder_break) with security_alert.
  - vta/dids/keys/revoke: allowed online only while the role keeps another
    key of the revoked key's type in force (VTI-KEY-182); the last one (and
    a raise with previousKeys: revoke) is vta/dids:lastKeyOfRole, no online
    override (VTI-KEY-230).
  - The VTA's configured mediator DID: vta/dids:wouldStrandTransport /
    vta/webvh:wouldStrandTransport, no online override (VTI-KEY-231).

  Held means: the provisioned: marker, a new durable secrets_exported:
  marker written on every release of a DID's secrets
  (build_did_secrets_bundle), a key.secret_export audit row naming one of
  its keys (releases before the marker), or the configured mediator DID.
  The VTA's own identity and attestation/update keys (never exported) are
  not guarded.

  The pinned task versions declare none of the codes, so each refusal is
  the existing conflict (taskFailed, details.reason: conflict, read by the
  SDK as VtaError::Conflict) with the code as the first word of the
  message; pnm/cnm print the fix. The typed acknowledgeHolderBreak member is
  read too, for the next task versions (dtgwg-trust-tasks-tf).

- **vta-service**: Attestation grants on initiator entries, bounded by their writing entry (VTI-ACL-111, VTI-ACL-112) ([#3419](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3419))

Implements trustoverip/dtgwg-vti-spec#200 (VTI-ACL-111, VTI-ACL-112, Appendix C.2) and the `vta/dids/attest/0.1` *Authorization* prose from trustoverip/dtgwg-trust-tasks-tf#1642. The bundle digest is unchanged, so there is no re-pin (`trust-tasks -C vti-specs-vta check` passes).

  ## What changes

  **1. `initiator` may hold a grant (VTI-ACL-111, Appendix C.2).**
  - A DID-qualified `sign-attestation` grant is now accepted on `initiator` entries as well as `application` ones. It is still refused on `reader`, `monitor` and `admin`, and an unqualified grant is still refused.
  - This applies at create, at update and at change of role. A change between `initiator` and `application` keeps the grant. A change to `reader`, `monitor` or `admin` that would keep a grant is refused. A write that changes the role and removes the grants together is accepted.
  - The shared rule is `operations::attestation_grants::require_grants_admitted`. It replaces `require_attestation_grants_on_application` and the `Role::Application` check in `acl_v0_3::qualified_attestation`.

  **2. The writer is an entry, not a subject (VTI-ACL-112).**
  - `AclEntry` gains `entry_id`. It is assigned at creation and carried unchanged by rotation (`swap_acl` clones the entry). A hand-off rollover passes it to the successor (`prepare_handoff`), and the successor also records the marker's bound in `AclEntry::handoff_bounds` (VTI-ACL-055).
  - `AttestationGrant` gains `writer_entry` (the writing entry's id) and `writer_unbound`.
  - A grant stated anew takes the writing party's stored entry as its writer. A party with no stored entry is refused when it writes, because its grant could never be honoured.
  - `did_attest::authorize` now checks the writer at every use, for every identity, not only the VTA's own. The check (`attestation_grants::writing_entry` and `holds_sign_attestation`) finds the writing entry by id, first under the subject that wrote the grant and then across the ACL if the writer has since rotated. The grant is honoured only while that entry is live, is an administrator holding `sign-attestation`, and reaches the identity's context; for the VTA's own identity it must have unrestricted act authority. Every hand-off bound on the entry must pass the same test.
  - A removed entry is never found again, so its grants stay dead. A re-enrolled subject gets a new id, so it does not revive them. An entry renewed by `acl/update` after it expired also takes a new id (VTI-ACL-087, 088).
  - `writer_is_unrestricted` (which looked the writer up by DID) and `may_confer_own_identity` are removed.

  **3. Rewrites by another party (VTI-ACL-053, VTI-ACL-112).**
  - `update_acl` and `change_role` now call `require_rewriter_holds_every_grant` on the resulting entry, inside their compare-and-swap loop. It refuses the write unless the writing party holds `sign-attestation` for the identity of every grant the entry will carry.
  - A grant the entry already held stays unchanged and keeps its writer. A grant for a new identity takes the writing party as its writer. Which is which is decided inside the compare-and-swap loop, against the row that attempt actually read (`attestation_grants::reconcile_stated_grants`). A retry after a concurrent removal therefore states the grant anew with the writing party as writer; it never puts back the removed grant with its old writer.
  - These are never refused: a write that only removes grants, an `acl/revoke` narrowing (`revoke_from_params`), removal of the entry, and the offline local-CLI principal.
  - `acl/change-role/0.3` now builds an `AttestationGrantWriter`.

  **3a. Restoring a grant that is not honoured.**
  - Under #200, "stated anew" means a grant for an identity the entry did not carry before the write. Restating a grant the entry already carries keeps it unchanged, writer included. Restoring a dead grant therefore takes two writes: remove it, then state it again.
  - `pnm acl update` gains `--remove-attestation-grant <did>` (repeatable). It reads the entry's grants, drops the named ones, and writes the rest. Naming a grant the entry does not hold is refused, not written as a no-op.
  - Only a true no-op is refused (`Forbidden`, VTI-ACL-112): an update that states exactly the grant set the entry carries (the same identities, the same count), changes nothing else, and restates a grant that is not honoured. The refusal prints the two exact commands.
  - Every other write is never refused for a dead grant it keeps. That includes removing one dead grant beside another, re-adding a grant beside a dead one, adding a new grant, and any narrowing. Such a write is judged only by the remove-only exemption and the rewriter check, and the kept grant is logged at `warn`.
  - A grant whose identity the caller cannot see is treated as unknown, never as dead.
  - **Remove-only means a grant actually goes.** The resulting grants must be a strict subset. So a no-op restatement is judged by the rewriter check (VTI-ACL-112: the party must hold every grant the entry carries) and is not exempt as vacuously remove-only.
  - A kept dead grant is logged (best effort, never refusing) before the remove-only return, so a removal that keeps one reports it too.
  - `reconcile_stated_grants` keeps an identity stated twice only once, so `[A, A]` over a stored `[A, B]` reads as a removal of B, not as the same grant set.
  - The same two commands are given by the boot alert and audit detail for an unbound grant (`server.rs`), by the `vta/dids/attest` refusal (`did_attest.rs`), by the community node's fixes (`vta_access.rs`, a new step before the seal command), and in `docs/03-vtc/community-rooms.md` and `docs/02-vta/did-templates.md`. All of them use `attestation_grants::restate_advice`, apart from the community node and docs, which spell out the same commands.
  - **Visibility.** The pinned AclEntry has no member for a grant's standing, so `render` still lists the grant as `sign-attestation@<did>`. It now also adds `ext["org.openvtc.unbound-attestation-grants"]`, which lists the grants with no writing entry. The wire shape is unchanged: this rides in `ext`, like the rooms and presentation-lifetime members. `AclEntryResponse::unbound_attestation_grants` reads it, and `pnm acl get`/`list`/`create`/`update` show such a grant as `NOT HONOURED`, followed by the two commands. One limit is documented: a grant whose writer lapsed *later* (expired, removed or narrowed) is not marked. Only a use, or a restating update, shows it.

  **4. Storage migration.** See *Migration* below.

  **4a. Smaller fixes from review.**
  - Offline `vta acl update --role` now applies `require_grants_admitted` (VTI-ACL-111), like the service does.
  - `AttestationGrant::legacy` is `#[cfg(test)]`.
  - Stale `may_confer_own_identity` references in `vta-cli-common` and `client_round_trip.rs` are removed.
  - `writing_entry` is not cached. Its docs say why: a stale index would honour a removed writer, and the common case is a single read.

  **5. Community node.**
  - `vtc-service/src/rooms/vta_access.rs` and `docs/03-vtc/community-rooms.md` now name the community's seal (`--attestation-grant <vtc-did>`) beside the room capabilities on its one `initiator` entry. They give the exact `pnm acl create … --role initiator … --attestation-grant <vtc-did>` command, plus `pnm acl update <vtc-did> --attestation-grant <vtc-did>` for an existing entry. For a grant that is not honoured, they give `pnm acl update <vtc-did> --remove-attestation-grant <vtc-did>` first.
  - `vta-cli-common`'s `cmd_acl_create` used to refuse `--attestation-grant` on any role but `application`. It now accepts `initiator` (`role_admits_attestation_grant`), and the refusal text names both roles. The `pnm` help text is updated to match.

  ## Migration (fails closed)

  Existing rows record a grant's writer by DID only. `vti_common::acl::bind_attestation_grant_writers` runs once at boot, before anything is served (`server.rs`, beside `state_purposes_on_every_entry`):

  1. Every entry without an `entry_id` gets a fresh one.
  2. A legacy grant is **bound** to the entry stored under its writer's DID only if all of these hold:
     - that entry is live;
     - it is not the grantee itself;
     - it was **created strictly before the grant was written** (`created_at < granted_at`).

     Otherwise the grant is settled as **unbound** (`writer_unbound = true`) and is never honoured until an administrator holding the capability states it anew. That covers: no entry under the DID (the writer was removed, rotated, rolled over, or was an offline or configured writer), an expired writer, and an entry created at or after the grant (the DID was removed and enrolled again, so it is a different entry).

  Why this choice:
  - A DID maps to at most one stored entry. The creation-time test excludes the case a row can show, re-enrolment after the grant, and the use-time check still re-reads the bound writer every time.
  - **Residual pre-upgrade cases.** A legacy row cannot show these, so a binding in these cases may name an entry that did not write the grant:
    - a writer that expired and was renewed by an update before this upgrade (the row keeps its `created_at`);
    - another entry rotated onto the writer's former DID (`swap_acl` keeps `created_at`);
    - clock skew between the grant's and the entry's time stamps.

    In each case the bound entry is an administrator that holds `sign-attestation` for the identity at every use, so the grant is never honoured beyond what that live entry could write itself. Legacy rows carry no renewal or rotation marker, so these cases cannot be tightened cheaply. They are recorded in the `bind_attestation_grant_writers` docs.
  - Settling is recorded on the grant, so a later boot can never bind it to an entry enrolled afterwards. The same applies to one renewed after expiry, which keeps its `created_at`.
  - `AttestationGrant::new` (the no-writer constructor) settles the grant as unbound immediately, so an offline-written grant is never bound by DID later.
  - Each unbound grant is logged at `warn` with `security_alert = true` and audited as `acl.attestation_grant.unbound` (outcome `denied`, with the reason and the two restoring commands in `detail`). Each bound grant is audited as `acl.attestation_grant.bound` (outcome `success`), so an operator can review every binding the migration made, not only the refusals.
  - If the migration itself fails, legacy grants have no writing entry and are not honoured. This follows the standing rule that anything retired or revoked is refused at every use.

  ## Deliberately stricter than the specification (not divergences)

  - **Flagged for a spec note.** Only an **administrator** writes a grant (`holds_by_role` requires `Role::Admin`). Appendix C.2 and VTI-ACL-112 ask only that the writer "holds `sign-attestation`". This check matters: `create_acl` admits an `initiator` through `require_manage`, and an initiator may now hold a grant. Without the check, a community's service process could create an `application` entry that carries its own seal, a re-delegation that VTI-ACL-053 and VTI-ACL-073 do not ask a node to admit. Test: `vti_acl_112_an_initiator_never_passes_its_grant_on`. Documented in `docs/02-vta/did-templates.md`. A successor or writer later reduced to a non-admin role stops counting as a writer.
  - A grant written by a rollover's predecessor stays bounded by the marker's recorded authority, including its recorded expiry, even if an administrator later widens the successor.

  ## Divergence register (Appendix F.1)

  This PR closes every divergence in the F.1 row for VTI-ACL-111 / VTI-ACL-112 / Appendix C.2 (observed 2026-12-19 at 25740d64a), so a spec PR can move it to F.7:

  1. **Closed.** The grant was refused on any role but `application` at create, update and change of role, so an `application` entry could not move to `initiator`. Now `initiator` admits the grant, and a change between the two keeps it.
  2. **Closed.** The community node's guidance gave its entry `initiator` and the room capabilities with no way to hold its seal too. The guidance now names the grant on the same `initiator` entry, with the exact command.
  3. **Closed.** The writer was re-checked at each use only for the VTA's own identity. Now every grant is checked, for every identity.
  4. **Closed.** The writer was recorded by subject, so it was not followed through its rotation. It is now an entry id carried by rotation and handed to a rollover's successor, bounded by the marker.
  5. **Closed.** A grant for the VTA's own identity whose writer was removed counted again if that DID was enrolled again. Removal and expiry are now final; a re-enrolled DID is a new entry.
  6. **Closed.** A grant kept unchanged by a later write of the grantee's entry was not checked against the party making that write. Such a write now needs the capability for every grant the entry keeps.

  ## Breaking changes

  - `vti-common`: `AclEntry` gains the public fields `entry_id` and `handoff_bounds`. It is not `#[non_exhaustive]`, so this is breaking for struct literals. `AttestationGrant` is `#[non_exhaustive]`; its new fields are additive.
  - `vta-service`: `update_from_params`, `change_role_by_subject` and `acl_v0_3::change_role` take an `Option<&AttestationGrantWriter>`. `did_attest::may_confer_own_identity` is removed.
  - Additive: `vta-sdk` gains `UNBOUND_ATTESTATION_GRANTS_EXT_MEMBER`, its `ext` helpers and `AclEntryResponse::unbound_attestation_grants`. `vta-cli-common` gains `attestation_grants_without` and `format_entry_attestation_grants`.
  - **Follow-up:** make `AclEntry` `#[non_exhaustive]`, so that the next field is not breaking. It is left out of this PR to keep its scope.

  ## Tests

  - **Review fixes:**
    - `vta_keys` end to end, through the write path, for the own identity and a non-own one:
      - a legacy unbound grant; restating it is refused with both commands;
      - remove it, then state it anew, through `update_from_params`;
      - the stored writer is the new entry, and `vta/dids/attest` honours it.
    - `acl_v0_3`:
      - a retry after a concurrent removal (injected by `write_hook`) states the grant anew with the writing party;
      - an initiator holding a grant never writes one, for its own identity or any other;
      - a grant with no writer is marked in `ext` and read back by the SDK.
    - `attestation_grants`:
      - `reconcile_stated_grants`;
      - a removal that restates the role's ceiling as a list is still only a removal.
    - `client_round_trip`: an entry-written grant is not marked.
    - Re-review: `vti_acl_112_a_dead_grant_never_blocks_a_change_of_the_grants` and `vti_acl_112_a_scoped_administrators_removal_is_not_refused`:
      - with two dead grants A and B, the no-op restatement is refused;
      - removing A, then B, lands;
      - re-adding A beside a dead B lands, with the writing party as A's writer;
      - adding C beside a dead B is refused only by the rewriter check (scoped admin) and otherwise lands;
      - a scoped admin's removals, including a grant for an identity it cannot see, land.
    - Third review:
      - `vti_acl_112_an_unseen_identity_reads_as_unknown_not_dead` pins `grant_is_honoured`'s `None` for an unseen identity, and that a scoped admin's no-op over one is refused by the rewriter check, not as a restatement;
      - `vti_acl_112_a_no_op_restatement_is_judged_as_a_rewrite`: refused for a party lacking the capability, passes for one holding it;
      - `vti_acl_112_a_repeated_grant_is_kept_once`;
      - the remove-only unit test covers keeping every grant.
  - **vti-common:** legacy binding (bound / re-enrolled / expired / missing / self-written, and a second run after re-enrolment binds nothing); a grant names its writing entry or none.
  - **`attestation_grants` (unit):** role admission (initiator and application admitted; reader, monitor and admin refused); the writer test (scope, own identity, expiry, narrowing, demotion); hand-off bound; the removal-only exemption.
  - **`acl_v0_3`:**
    - qualified grant on initiator and application, beside the room powers on initiator;
    - every role-change case: initiator↔application keeps the grant with its writer; to reader, monitor or admin is refused; a role change with the grants removed passes;
    - third-party rewrite refused without the capability (relabel, change of role, no-writer path), while remove-only, act-scope revocation and entry removal pass;
    - a grant stated anew takes the writing party, and an unchanged one keeps its writer;
    - an entry renewed after expiry takes a new id, while a live one keeps its id.
  - **`vta_keys`, end to end through `vta/dids/attest`, for both the own identity and a non-own one:**
    - an initiator grant is honoured;
    - it follows the writer's rotation;
    - it lapses when the writer is narrowed (and counts again when restored), expired or removed;
    - re-enrolling the writer's DID does not revive it;
    - an offline-writer grant is never honoured;
    - a hand-off rollover's successor carries the grant, and a successor narrowed past `sign-attestation` lapses it.
  - **`vta-cli-common`:** `--attestation-grant` is accepted on initiator and refused on admin, reader and monitor.
  - **`vtc-service`:** the room fixes name the seal command.

  ## Local runs (at 3e41bcc13)

  - `cargo fmt --all -- --check` and `cargo clippy --workspace --all-targets -- -D warnings` are clean. `python3 scripts/check-docs.py` passes.
  - `cargo nextest run --workspace --exclude vtc-service --exclude vtc-client`: 10,410 of 10,412 passed.
    - Two hit the 300 s cap under load, the same two as on every earlier run: `vta-backup` `restore_tests::every_backed_up_keyspace_survives_a_round_trip` and `vta-service` `audit_coverage::every_consequential_task_records_an_audit_entry`.
    - The audit test passes on its own under `cargo test` (23 s). The backup test passed on its own on an earlier commit (191 s); this PR doesn't touch `vta-backup`.
  - `cargo nextest run -p vtc-service -p vtc-client`: 4,266 of 4,266 passed.
  - Doc tests (workspace and VTC) pass.
  - The `release bump is large enough` check is a known misfire (`RELEASE_BOT_LOGINS` names the PR author). It is accepted, and no version is bumped.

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

- **pnm-cli**: Add `pnm did-mgmt dids upgrade` (vta/dids/upgrade/1.3) ([#3420](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3420))

* feat(pnm-cli): add `pnm did-mgmt dids upgrade` (vta/dids/upgrade/1.3)

  The posture refusal for a level-1 identity tells the operator to raise it
  with `dids upgrade`, but pnm had no such command. Add it: preview, show the
  plan, confirm, apply by previewId and wait out the step-up hold, as
  `dids posture` does. Defaults: level 2, previousKeys keep.

  - vta-sdk: UpgradeRequest + VtaClient::upgrade_did (upgrade/1.3)
  - vta-cli-common: cmd_did_upgrade
  - vta-service: the postureUnsupported message names the pnm command
  - docs: did-webvh-update raise section; vta-service CLAUDE.md



### Fixed

- **vta-service**: Accurate attestation-grant warnings and refusals (VTI-ACL-112) ([#3430](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3430))

Follow-up to #3419: the three LOW review items it left open, in `vta-service/src/operations/attestation_grants.rs` (VTI-ACL-112). A removal is still never refused.

  ## 1. The kept-dead-grant warning logged for writes that never landed

  `warn_kept_dead_grants` ran inside `require_rewriter_holds_every_grant`. That put it before the rewriter check and inside `update_acl_as`'s compare-and-swap retry loop. As a result:
  - a write that the check then refused still logged "write keeps a … grant that is not honoured";
  - a write that lost a race logged the warning once per attempt.

  The warning is now emitted by `update_acl_as` after the compare-and-swap lands. It is judged against the row the landed write replaced, under the same exemptions as before: grants stated, not a revocation, not the offline principal. It stays best effort, never refuses, and returns the identities it reported.

  ## 2. A no-op restatement's refusal didn't say it was a no-op

  The CLI already refuses `--remove-attestation-grant X` for a grant the entry doesn't carry (`attestation_grants_without`). The server can still receive a no-op in two ways:
  - the CLI reads `[A, B]` and sends `[A]`, while a concurrent write removes B. The retry then sees `[A]` → `[A]`;
  - any SDK or Trust Task client restates the grant set.

  The rewriter check refused this with "Remove the grant in this write, or ask an administrator…". It now says:
  - the write changes no grant, so there is nothing to remove;
  - the restatement is still a write of the entry by another party, refused because the caller doesn't hold sign-attestation for the named identity.

  ## 3. "Ask an administrator who holds the capability" when no such administrator can exist

- **vta-cli-common**: Stable frameworkVersion in tasks --json; refuse a bare spec check ([#3429](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3429))

Follow-up to the LOW review items on #3421 (`pnm vta tasks` / `cnm community tasks`, `vta-cli-common/src/commands/tasks.rs`).

  - **`frameworkVersion` always present in `--json`.** It is optional in trust-task-discovery, so a node may omit it; `list_json` / `checks_json` dropped the key in that case, while the READMEs showed it as always there. It is now emitted as `null` when the node states none, so the shape is stable. `pnm-cli/README.md` and `cnm-cli/README.md` say what `null` means. Test: `the_json_forms_carry_a_null_framework_version_when_none_is_stated`.
  - **`--check spec` / `spec/` / `/spec/`** normalised to a slug `spec` and exited 3 (missing). They name the namespace with no task, so they are now malformed and exit 4 before connecting. Tests: extended `a_query_outside_the_spec_namespace_is_refused`, new `a_bare_spec_check_is_a_configuration_error_not_missing`.
  - **Misplaced `use`** in `pnm-cli/src/commands/vta.rs` `mod tests` moved to the top of the module.

  No public API change (signatures unchanged; the JSON gains a key only where it was missing).

  Checked locally: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo nextest run -p vta-cli-common -p pnm-cli -p cnm-cli -p vta-test-support` (668 passed), `cargo test -p vta-cli-common --doc`, `python3 scripts/check-docs.py`.

- **vta-service**: Report a DID's key assurance level from its published document ([#3424](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3424))

* fix(vta-service): report a DID's key assurance level from its published document

  `vta/dids/get` and `vta/dids/list` reported `level: 1` for every did:webvh,
  did:scid:vh and did:webs identity: the summary engines hard-coded it, from
  before any identity here could be a key-role identity. So an identity raised
  by `vta/dids/upgrade` (or created at level 2 by `vta/dids/create`) was listed
  as level 1, while its signing and key agreement key ids, read from the same
  document, already named the new role keys.

  No level is stored beside the record, so nothing was left unwritten by the
  raise: the level is now read on every answer from what the identity's
  current document declares in `keyAssurance` (VTI-KEY-194, VTI-KEY-197;
  level 1 where it declares none), the same stored log the key ids and the
  level-1 gates read. The log is the published one (Remote-First R2.1), so the
  level changes exactly when the raise's entry is published, and no copy can
  go stale. An unreadable `keyAssurance` is reported as a fault rather than
  guessed to be level 1 (CONVENTIONS §3.1). A did:webs identity without role
  keys is level 1; one with them reports what the document its key event
  stream derives states (shared with the custodian bindings).

  No gate read the wrong level: `webvh/dids/update/1.x`, `rotate-keys/1.0`,
  the single-key create, deactivate and the posture raise check all branch on
  the document (`is_single_key_identity` / `check_key_role_identity`), never on
  the summary. An identity already raised reports its true level as soon as
  the VTA runs this build; nothing needs migrating.



## [0.89.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.88.0...vta-cli-common-v0.89.0) — 2026-12-18


### Added

- **vta-service**: Retire a data room through its owner (rooms/owner/retire/0.1, VTI-VTA-021) ([#3406](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3406))

The room's owner ends a data room for good through the VTA holding its keys
  (rooms/owner/retire/0.1, trust-tasks-tf #1638; VTI-VTA-021, VTI-KEY-064):
  the final revocation list (every live entry plus one room withdrawal)
  delivered to every host named, the room's did:webvh deactivated, collection,
  watches and group state ended, and every room key destroyed. Authority is the
  room's own chain, exactly as rooms/owner/revoke — never delete-identifier or
  context-admin authority over the room's DID.

  The named key must be the room's own (matched by key material against an
  assertionMethod method the room's held document lists), else noSigningKey.
  The room's keys are marked retiring as the first write and refused at every
  door from then on (signing of every kind, export, key agreement, derivation,
  the log's update keys; re-checked after signing); collection for the room DID
  stops the moment the marks are written. Only a crate-private RetirementPass
  admits the room's keys, for the final list and the deactivation alone. The
  retirement record makes every other rooms/owner/* act refuse; a repeat answers
  from the record, and a part-finished retirement resumes without signing a
  second list or entry. room_list_delivery is the one retry owner for the
  list's deliveries and a hosted deactivation's publish.

  The final list, rooms/owner/revoke and group/remove name the verification
  method the room's held document lists the key under (revocation::list_method,
  sign_next_as), no longer #key-1 by assumption; the released sign_next keeps
  its signature.



## [0.88.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.87.0...vta-cli-common-v0.88.0) — 2026-12-18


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



## [0.87.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.86.0...vta-cli-common-v0.87.0) — 2026-12-17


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



## [0.86.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.85.0...vta-cli-common-v0.86.0) — 2026-12-17


## [0.85.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.84.0...vta-cli-common-v0.85.0) — 2026-12-16


### Added

- **vta**: Serve vta/webvh/dids/update/1.3 — ML-KEM-1024 key and hybrid DIDComm profile on an existing did:webvh ([#3336](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3336))

* build(vti-specs-vta): pin vta/webvh/dids/update/1.3

  Pins vta/webvh/dids/update/1.3 (trust-tasks-tf #1570: mlKem1024KeyAgreement,
  pqHybridDidcomm, mlKemKeyNotHeld, pqHybridKeyUnavailable) beside 1.0 - 1.2,
  vendored with the trust-tasks CLI from trusttasks.org. 1.0 - 1.2 are
  re-vendored because their bundles now state they are superseded by 1.3;
  nothing else in them changed.

- **vta**: Serve vta/webvh/dids/update/1.2 — list or remove the derived X-Wing key-agreement key ([#3333](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3333))

A community minted before vtc-host carried an X-Wing key publishes none, so
  a VTA at sealed-transfer floor 2 refuses it. `update/1.2`
  (trustoverip/dtgwg-trust-tasks-tf#1569) adds `xwingKeyAgreement`. It lists
  or removes the `XWingKeyAgreementKey2026` method whose key the VTA derives
  from the DID's X25519 key-agreement secret (keys/_shared/0.2 CONVENTIONS §7).
  The caller never computes or sends the key.

  - `true`: the document must list exactly one X25519 key-agreement method
    whose secret this VTA holds (else `xwingKeyUnavailable`). Any X-Wing
    method publishing another key is replaced. The derived key is listed
    under `keyAgreement` after every other entry, so a stack taking the first
    entry that decodes as X25519 never takes it, and the term is defined in
    `@context`.
  - `false`: every X-Wing method, its references and the term are removed.
  - Asking for what the document already has is `noChange`. A change rotates
    the update key, as `document` does. The response reports
    `xwingKeyAgreement` as published.
  - Without the flag, a supplied document (any version) must list an X-Wing
    method after the X25519 key, as well as publish the derived key
    (item 4).
  - 1.2 extends 1.1 and is served by the same handler. `gated_as` now follows
    a chain, so an approval rule naming 1.0, 1.1 or 1.2 gates 1.2.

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



## [0.84.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.83.0...vta-cli-common-v0.84.0) — 2026-12-15


### Added

- **sdk**: Open a sealed bundle with the suite its own request asked for ([#3322](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3322))

#3184 made sign_ephemeral() ask for sealed transfer v2 by default, but each
  consumer still chose open_bundle (v1 only) or open_bundle_v2 by hand, and a
  consumer that kept open_bundle failed with "unsupported version: 2".

  - RequestedSuite (V1 / V2, non_exhaustive, persisted as "v1" / "v2") names
    the suite a consumer's request asked for, so it can be kept beside the
    32-byte seed between phases.
  - open_requested_bundle(seed, suite, ..) derives the X25519 or X-Wing secret
    from the seed and opens with that suite. A v2 request still refuses a v1
    bundle (Downgrade, post-quantum design note 5.3).
  - requested_suite() on both BootstrapRequest types and on
    SignedEphemeralRequest, and SignedEphemeralRequest::open_bundle, which
    checks the bundle id and then opens by the request's suite.
  - open_bundle / open_bundle_with_policy now refuse a v2 bundle with
    SealedTransferError::PostQuantumBundle. The message says the bundle is
    version 2, that its request asked for post-quantum sealing, and how to open
    it. The enum is non_exhaustive, so the variant is additive.
  - sealed_consumer (pnm, cnm, vta bootstrap) and provision_client open
    through the helper.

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



## [0.83.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.82.0...vta-cli-common-v0.83.0) — 2026-12-14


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



## [0.82.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.81.0...vta-cli-common-v0.82.0) — 2026-12-13


### Added

- **rooms**: Serve the rooms/* versions admitting post-quantum member DIDs (trust-tasks-tf #1552) ([#3257](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3257))

Pin the rooms/* versions trust-tasks-tf #1552 published, whose DID members
  (member, host, principal, subject, createdBy) admit 4,096 characters rather
  than 2,048, so an ML-DSA-65 or -87 did:key (up to 3,552) can take part:
  keys/act 0.13, browse 0.7, changed 0.2, label 0.2, list 0.4,
  profile/{read,write} 0.2, read 0.4, read-marker/{set,moved} 0.2, watch 0.3;
  owner/group/{create 0.2, add 0.4, remove 0.5, renew 0.3}, owner/revoke 0.2.

  The VTA serves each beside its predecessor, on the same handler, which now
  reads the newest types (the schemas differ only in maxLength). The older
  version keeps its 2,048: the spine's schema check holds its request, and what
  the VTA itself puts in a response is held by trust_tasks::room_did_bound —
  act refuses a resolved principal over 2,048 characters before anything is
  signed, list 0.2/0.3 leave such an entry out, rooms/keys/changed and
  read-marker/moved go at 0.2 only when their DIDs do not fit 0.1, and
  earlierRemovalRefused bounds details.member as the asked version does. The
  group/remove item 8 settle and earlierRemovalRefused extend to remove/0.5,
  add/0.4 and renew/0.3 through the shared handlers.

  vta-sdk asks each new version first and its predecessor of a VTA that does
  not serve it (dispatch_rooms_1552), reading the response as the new type;
  room_list, room_label, room_read_marker_set, room_profile_*, room_group_*,
  room_owner_revoke, room_watch_live and room_browse move, and room_list_v0_4
  and room_act_v0_13 are added. Breaking: those methods now return the new
  versions' generated types, and RoomListOrder is browse/0.7's.

  TASK_* constants, retry_safety, budget, census and conformance rows, the
  policy gate's subject lists and the personal-state lists cover the new
  versions. vtc-service keeps asking its community VTA at the older versions
  (targeted allow(deprecated)): the community's own DID fits them.

- **persona**: Serve the persona versions that admit a post-quantum DID (trust-tasks-tf #1552) ([#3256](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3256))

Pin and serve the persona task versions trust-tasks-tf #1552 published. Each
  extends its predecessor with DID members of up to 4,096 characters rather than
  2,048, so an ML-DSA-65 or -87 did:key fits: binding/get 1.1, binding/set 1.1,
  local/binding/set 1.1, profile/compose 1.2, disclosure/preview 1.1,
  disclosure/history 1.1 and contact/put 1.3.

  The VTA serves each beside its predecessor, on the same handler and class. A
  request asked at the predecessor is parsed with the predecessor's generated
  type first, so it still refuses a DID over 2,048 characters. The handler then
  works on the newer type, and authorizes under the URI the caller asked for.
  The schemas differ only in the request's DID maxLength; the responses are
  unchanged, so an older version is never answered with what its schema cannot
  carry. The predecessors stay pinned and served, with targeted
  allow(deprecated) where their generated modules are named.

  vta-sdk asks each new version first, and its predecessor of a VTA that does
  not serve it (dispatch_newest_or). pnm/cnm compose through profile/compose
  1.2. Breaking: VtaClient::persona_profile_compose takes and returns
  profile/compose 1.2's generated Payload and Response.

  TASK_* constants and ALL_URIS, retry_safety, the Reach table, dispatch rows,
  conformance rows and error_code_census cover the new versions.



### Fixed

- **pnm-cli**: Take a context admin grant up only with a key minted for it ([#3249](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3249))

`pnm bootstrap open --out <file>` taking up a no-key context admin grant
  wrote <file> before contacting the VTA so an interrupted take-up could
  resume with the same key, but a later run reused the key in any existing
  <file> for the same VTA without checking it had been minted for this
  grant. With a credential left from an earlier provisioning still an
  admin, the rollover was refused as a conflict, yet signing in as that key
  succeeded, so the take-up reported success, deleted the request seed and
  left the provisional entry. With a credential whose key had been revoked
  by --revoke-previous, the rollover re-enrolled the revoked key.

  The take-up now:

  - stages the long-term key in pnm's bootstrap secret store, beside the
    request seed and bound to the bundle id
    (<bundle_id>.successor.key, 0600), before the commit (VTI-CLT-033), and
    resumes only with that key (VTI-CLT-035). A key found in --out is never
    used.
  - refuses an --out that already exists before anything is sent or
    minted, unless it holds exactly the staged key (this take-up wrote it
    and was stopped before cleaning up) or --force is given. --force only
    permits replacing the file, once the take-up has succeeded; the key is
    still the staged or a freshly minted one.
  - confirms whatever the commit answered: signs in as the long-term key
    and, as it, checks that it is an admin of the grant's context and that
    the request key's provisional entry is gone (VTI-CLT-031), and reports
    success only then.
  - writes --out only after that (create-new unless --force), then removes
    the staged key and the request seed (VTI-CLT-034). Every failure keeps
    both; a rollover that went through but whose credential could not be
    written says so and names the new admin, and the retry writes it.

  Breaking for vta-cli-common: take_up_context_admin_grant takes a force
  flag and removes the request seed itself, and VerifiedContextAdminGrant
  gains pending_successor_did. write_new_credential_file is added.

  The VTA already refuses a rollover to a subject that holds an entry
  (TargetExists, a conflict). Refusing one to a revoked subject would need
  the node to remember removed subjects, which the specification does not
  provide for (revocation is removal of the entry); that is left as a
  specification follow-up rather than new wire behaviour.



## [0.81.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.80.0...vta-cli-common-v0.81.0) — 2026-12-12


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

- **cli**: Reprovision sends a no-key admin grant to recipients that can take it up ([#3204](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3204))

* feat(cli)!: reprovision enrols the recipient's own key as a provisional admin

  `pnm contexts reprovision` / `vta contexts reprovision` now default to the
  recipient's own bootstrap-request key (`client_did`) as the context's admin,
  and the sealed bundle carries no admin private key (VTI-CLT-001/002). The
  entry acts in exactly the context, expires after 24h or `--admin-expires`
  (VTI-CLT-014), and is marked as a hand-off (VTI-ACL-054). The payload is
  the new additive variant `SealedPayloadV1::ContextAdminGrant`.

  `pnm bootstrap open --out` takes the grant up. It signs in with the request
  key and rolls the entry over to a long-term key minted there (VTI-CLT-017,
  VTI-ACL-055..057), as the TEE hand-over already does. It does not use
  `acl/swap-key`, which would keep the provisional expiry (VTI-CLT-029).
  An interrupted run resumes (VTI-CLT-033..035). A grant that is never taken
  up lapses.

  The earlier sources remain behind flags: `--mint-admin-key` (mint
  locally and seal the secret, #3200) and `--admin-key [<id>]` (export a key
  the VTA holds, #3198's picker when no id is given).

  A reprovision can revoke the admin entries that earlier reprovisions of the
  context created. A candidate is labelled `admin-reprovision` and acts in
  exactly this context, read through the act scope. Never revoked: the
  caller, any other admin, and any other label. On a terminal it asks
  (default: revoke). `--revoke-previous` / `--keep-previous` decide without
  asking. With no terminal and no flag, the entries are kept and the
  command prints the `acl delete` for each.

- **external**: Credentials/issue 0.4 seals v2 to a published X-Wing key-agreement method ([#3187](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3187))

Implements trustoverip/dtgwg-trust-tasks-tf#1519 (keys/_shared/0.2
  CONVENTIONS §7, external/credentials/issue/0.4), pinned from that PR's
  branch until it merges.

  - vta_sdk::sealed_transfer::xwing_vm parses and emits
    XWingKeyAgreementKey2026 (z + base58btc of the raw 1216-byte key) and
    finds it in a DID document by type, never by #id; a method that fails
    §7.2 is an error, so a sender cannot downgrade to X25519.
  - The X-Wing key is derived from the DID's X25519 key-agreement secret
    (derive_xwing_keypair_for_key_agreement): no new secret is stored or
    delivered.
  - The VTA serves issue/0.4: v2 to a published X-Wing method, else v1;
    noKeyAgreement with neither; responseTooLarge sized for the version
    sealed. 0.3 is still served and still seals v1.
  - The SDK and the VTC send 0.4 and fall back to 0.3 at a VTA without it;
    a consumer publishing an X-Wing key refuses a v1 answer.
  - DID templates gain an opt-in keyAgreement slot with algorithms
    ["xwing"], rendered from the ka slot's secret. No built-in declares it.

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



### Fixed

- **cli**: Reprovision mints a new admin key locally, never at the VTA ([#3200](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3200))

`pnm contexts reprovision` and `vta contexts reprovision`, when creating a
  new admin key, had the VTA mint it (`keys/create`) and then exported its
  private half (`keys/export-secret`) to build the admin credential, contrary
  to VTI-CLT-001 / VTI-CLT-002. The key also stayed at the VTA as a record
  that could be exported again. Over REST, where the export is refused, each
  attempt left an orphan key record behind.

  The new-key path now mints the key in the CLI with the helper `contexts
  provision` uses (`local_keygen::generate_admin_did_key`). It registers only
  the public did:key, as an admin ACL entry acting in exactly that context
  (labelled `admin-reprovision` unless `--admin-label` is given), and seals
  the bundle client-side from the locally held secret. There is no key record
  and no secret export. The ACL entry is the only write and comes after every
  read and the seal (R2.1). If the bundle cannot then be emitted, the entry is
  withdrawn.

  The offline path does the same. On the VTA host it still matters: the key no
  longer becomes a seed-derived keystore record that outlives the command.

  Reusing an existing admin key (`--admin-key`, or the menu) still exports a
  VTA-held key and is unchanged. That remains server-side custody.

  Additive API: `sealed_producer::{seal_context_provision_bundle,
  emit_sealed_context_provision, SealedContextProvision}`,
  `contexts::REPROVISION_ADMIN_LABEL`,
  `export::build_context_provision_bundle_with_credential`.

- **cli**: Reprovision offers only admin credential keys, never a DID's keys ([#3198](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3198))

`pnm contexts reprovision` without `--admin-key` listed every active Ed25519
  key in the context as a candidate admin credential. On a context with a DID
  that included the DID's own verification-method keys (`<did>#key-0`), so
  picking one exported the DID's signing key and turned it into an admin
  `did:key` login: one key serving two purposes, which VTI-KEY-021 forbids.

  Root cause: a key record states no purpose, and the picker treated "Ed25519
  in this context" as "may be an admin credential".

  What marks a key as an admin credential is that it already is one. The
  picker now offers only active Ed25519 keys that are not a verification
  method of another DID (a DID URL other than the key's own
  `did:key:<mb>#<mb>`) and whose `did:key` holds an admin ACL entry acting in
  exactly this context (written by an earlier reprovision or by
  provision-integration's admin mint). A super-admin's or wider admin's key is
  never offered. When none qualifies the menu is skipped and a new admin key
  is created, saying so. If the ACL cannot be read, nothing is offered.

  `--admin-key` naming a DID's verification-method key is refused, in
  `pnm contexts reprovision` and in the offline `vta contexts reprovision`,
  with the command to run instead (omit the flag).

- **vta-cli-common**: Page keys/list by the cursor, never past 100 ([#3183](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3183))

`pnm contexts reprovision` (choosing an admin key) and
  `pnm keys secrets --context` refused before sending anything:
  `keys/list/0.3 ... 10000 is greater than the maximum of 100`. Both asked one
  page of 10000 keys. The specification caps a page at 100, and the client
  checks every request against the pinned schema before sending it, so neither
  path ever reached the VTA.

  - vta-sdk: `VtaClient::list_all_keys(status, context_id)` reads every page by
    the cursor at `KEYS_LIST_MAX_LIMIT` (100, held to the pinned schema's
    `limit.maximum` by a test). It is bounded at 1000 pages and refuses a
    listing that does not end, rather than returning part of it, as
    `list_dids` does.
  - vta-cli-common: both callers use it.
  - Four hand-rolled cursor loops now call it too: `fetch_context_secrets` and
    pnm's messaging console (`context_dids`, `export_did_keys`).
  - `list_keys_limit_census` (vta-sdk/tests) reads every `list_keys(` /
    `list_keys_of(` call in the workspace and fails on a literal page size
    above the maximum. Checked against the old code: it names
    `vta-cli-common/src/commands/keys.rs:863: limit 10000`.

  A workspace sweep found no other sender over a pinned list task's maximum:
  `vta/collection/list` 200 of 200, `vta/memory/list` 500 of 1000, `audit/list`
  200 of 1000, `registry/record/query` 200 of 200, `voting/board/read` 1000 of
  1000, `did-management/did/list` 1000 of 1000. CLI `--limit` defaults are 50.



### Security

- **vta-sdk**: Key records carry the purpose the VTA minted them for (VTI-KEY-021) ([#3205](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3205))

A KeyRecord said how a key was made and where it lives, never what it is
  for, so the VTA could not tell a DID's verification-method key from a
  free-standing admin credential ([#3198](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3198)). VTI-KEY-021: "A key authorized for
  one purpose MUST NOT be used for another."

  KeyRecord gains `purpose: Option<KeyPurpose>` (didVerificationMethod,
  didUpdate, adminCredential, didKeyIdentity, freeStanding), set by the VTA on
  the path that creates the key and never taken from a caller:
  `save_key_record` and `derive_and_store_did_key` / `KeyEngine::did_key` take
  the purpose; keys/create and keys/import write freeStanding; DID mints and
  updates write didVerificationMethod, pre-rotation and next keys didUpdate;
  provision-integration's admin mint writes adminCredential and its
  integration did:key didKeyIdentity; a committed did:webs next key becomes a
  verification method.

  Storage only: the keys/_shared KeyRecord has no such member
  (additionalProperties: false), so wire_record strips it beside
  owner_handle. It survives keys/rename, which a DID URL id does not.

  Records written before this are backfilled at boot from the id the VTA
  stored them under (a DID URL other than a did:key's own is that DID's key:
  keys/create, import and rename refuse such ids); `effective_purpose` reads
  the same inference until then. A did:key:<mb>#<mb> record stays unmarked.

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



## [0.80.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.79.0...vta-cli-common-v0.80.0) — 2026-12-08


### Added

- **acl**: Per-room end times and a leaf lifetime cap on an entry's room scope ([#3135](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3135))

* feat(acl)!: per-room end times and a leaf lifetime cap on an entry's room scope

  Layer 2 of the data-rooms agent read limits design note ([#3130](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3130)).

  An item of an entry's room list (`ext["org.openvtc.rooms"]` on
  `acl/grant/0.3` and `acl/update/0.3`) may now be an object
  `{ "roomId", "until" }`. From `until` on the room is out of scope, as if
  unlisted (`AclEntry::may_present_in`), which ends `rooms/keys/present`,
  `rooms/keys/act`, `seal` with `signAsPrincipal` and every member task for
  that room with `permissionDenied`. Before it, the leaf `present` mints
  expires no later than `until`.

  An entry may also carry `ext["org.openvtc.presentation-lifetime-secs"]`, a
  cap of 60 s to 4 h on each presentation leaf, so a withdrawal binds an
  issued leaf sooner. The leaf's `validUntil` is the earliest of
  `PRESENTATION_LIFETIME`, the cap and the room's end time, read from the
  stored entry; the `rooms.keys.present` audit detail records them.

  VTI-ACL-053 extends to both: a granter whose own entry ends a room at T
  cannot write a later or absent end for it, and a capped granter cannot
  write a longer or absent cap.

  `acl/show` and `acl/list` render a room as a plain string unless it has
  an end time, and the cap only when set, so entries without them read as
  before. `rooms_from_ext` reads both forms and refuses unknown object
  members; `pnm acl rooms` gains `--until`, `--leaf-lifetime` and
  `--leaf-lifetime-none`, and `pnm acl get` shows rooms and the cap.



### Security

- Close open low findings, slice 4 (SEC-4254) ([#3123](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3123))

Fixed with tests:
  - VTI-B166: authz-context guard strips cfg(test) items by brace matching
    instead of truncating at the first marker; fixture tests run in CI.
  - VTI-B168: a live memory record without key/value/version is a decode
    error, not silently dropped (wipe could report a context empty).
  - VTI-B170/B172: pushes to several profiles share one binding scan.
  - VTI-B180: step-up approve-response authorizes the signer against a
    peeked pending step-up before consuming it.
  - VTI-B196: did:peer invitation keys must be assertionMethod Ed25519.

  Rejected with reasons in the PR: B167, B175, B181, B185, B188, B189,
  B190, B192, B194, B200.

  Also removes a committed .pyc and ignores __pycache__/.



## [0.79.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.78.0...vta-cli-common-v0.79.0) — 2026-12-06


### Added

- **cli**: Bootstrap requests ask for sealed transfer v2 ([#3092](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3092))

`pnm`/`cnm`/`vta bootstrap request` now write version 2 requests: the
  consumer's X-Wing key, derived from its stored seed and bound to its
  did:key, so producers seal under the post-quantum suite (design note §5.3).

  - The seed of a v2 request is stored as `<bundle_id>.v2.key`; that name is
    the record that this host asked for v2, and `bootstrap open` refuses a v1
    bundle for it (a relay could have stripped the key), naming the fix: send
    the producer the request file, not its did:key and nonce.
  - Producers (`SealedRecipient`, `vta bootstrap seal`) seal to what
    `BootstrapRequest::recipient()` names, after it checks the key binding.
    `--recipient-did` / `--recipient-nonce` stays v1.
  - `OpenedArmored::verify_producer` verifies a producer assertion under the
    bundle's version (v2 binds the KEM key).
  - `pnm bootstrap request --classical` makes a v1 request for the TEE
    mnemonic export, whose task carries only clientDid and nonce.



## [0.78.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.77.0...vta-cli-common-v0.78.0) — 2026-12-06


### Added

- **pnm**: Hcp subcommands for the person's governance of their context ([#3042](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3042))

* feat(pnm): hcp subcommands for the person's governance of their context

  pnm hcp gains grants list/revoke, audit, disclosures, directives
  list/remove, rules set/list/remove, entries hard-delete/confirm/
  set-categories/restrict-purposes, export and import (to and from a file,
  in chunks when large), and context-sources get/set, each sent as the
  Management Client through the typed vta-sdk methods, with the global
  --json printing the VTA's response.

  The commands live in vta_cli_common::commands::hcp_governance. An export
  is written owner-only and falls back to the chunked transfer when the VTA
  answers hcp/export:tooLarge; an import above 512 KiB goes in chunks.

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

- Refuse unsigned refusals and fail closed in authorization gates (SEC-4254) ([#3070](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3070))

A refusal the counterparty is expected to sign is held to the same rule as a
  result, and a store error inside an authorization gate denies.

  - VTI-B053 (vta-sdk): trust-task-error replies are verified like results,
    including the REST non-2xx path; an absent proof is the new typed
    VtaError::UnsignedReply unless trusting_unsigned_replies is set.
  - VTI-B060 (Medium): provision/integration replies are load-bearing - an
    unsigned one is refused even under trusting_unsigned_replies. The in-band
    digestMultibase cannot anchor the bundle; the reply proof is the anchor.
  - VTI-B058: the provision authorization probe verifies first and labels any
    finding read from an unsigned answer as unverified.
  - VTI-B086 (vta-service): outbound verify_reply refuses unsigned refusals
    under SignedByRecipient, so a forged hostRefused cannot discard a pending
    epoch advance.
  - VTI-B160 (vti-trust-task-server): a success the configured signer cannot
    sign is withheld as 500 internalError (not retryable), as the VTA does.
  - VTI-B092: refuse_if_caught refuses the write when the root history cannot
    be read.
  - VTI-B187 (vtc-service): member and role lookup failures in room creation
    governance are faults, not a stranger with no role.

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



## [0.77.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.76.0...vta-cli-common-v0.77.0) — 2026-12-05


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



## [0.76.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.75.0...vta-cli-common-v0.76.0) — 2026-12-04


## [0.75.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.74.0...vta-cli-common-v0.75.0) — 2026-12-03


## [0.74.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.73.0...vta-cli-common-v0.74.0) — 2026-12-02


### Added

- **vta**: Sign checkpoints over the audit log's hash chain ([#3001](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3001))

The VTA's audit log is a hash chain, and an unkeyed one: anyone who can
  write the store can restamp it after an edit, or cut its tail and leave a
  shorter chain that still verifies. The VTC already signs checkpoints over its
  log ([#708](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/708)); the VTA did not. Every HCP event is a row of this log, so the HCP
  audit log stood at HCP 8.7's `hash-chained` level.



### Security

- **vta**: An ACL entry can limit which rooms it presents in ([#2993](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2993))

* security(vta)!: an ACL entry can limit which rooms it presents in

  An entry may name the rooms its subject presents or acts in as the person,
  AclEntry::presentation_rooms, carried on the wire as
  ext["org.openvtc.rooms"] on acl/grant/0.3 and acl/update/0.3. Absent is
  every room, an array is only those rooms, and an empty array is no room,
  never a wildcard; null on an update clears it.

  The gate, room_member::require_room_in_scope, reads the stored entry on
  every request and sits at each chokepoint that acts as a persona:
  room_oracle::principals (rooms/keys/present, act) and room_member's
  acting, acting_as and member_as (seal with signAsPrincipal and the member
  tasks). rooms/keys/list leaves out-of-scope rooms out. A granter limited
  to rooms can grant only a subset (VTI-ACL-053). pnm acl rooms sets it.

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



## [0.73.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.72.0...vta-cli-common-v0.73.0) — 2026-12-02


### Added

- **vta**: One calendar connector for several contexts, a calendar per context, and why a way in is not offered (VTI-CAL-127 – 132) ([#2981](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2981))

* feat(vta)!: one calendar connector for several contexts, a calendar per context, and why a way in is not offered (VTI-CAL-127 – 132)

  Pins and serves vta/calendar/connectors/{create,list,show,update,remove}/0.3 and
  connectors/providers/list/0.2 (trustoverip/dtgwg-trust-tasks-tf#1471), keeping 0.2 and 0.1
  served for older clients.

  VTI-CAL-127 – 130: every context a connector writes gets a calendar of its own at the
  provider (Google, Microsoft Graph, CalDAV), named by coverage[].calendarName or
  "VTI — <context>", found again by a per-context marker (Google description, a Graph
  extended property, a CalDAV address fixed by connector and context). Each context's entries
  are written only into its own calendar. The sweeper alone makes, renames and deletes them;
  update reconciles under the lock, so its answer shows a context added `creating` and one
  dropped `removing`. Dropping a context, or the configuring party losing standing there,
  stops writing it at once, deletes its calendar with what was written, and stops its busy
  time counting there (busy_counted now checks standing). remove deletes every context's
  calendar unless keepCalendar. calendars[] (name, state; never the provider's id) is in every
  0.3 answer. list 0.3 answers each connector once across contexts. A context without standing
  is permissionDenied at 0.3, coverageInvalid before it. A connector made before has its single
  calendar adopted by its home context (renamed, its rows moved) and the others made on the
  next pass.



## [0.72.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.71.0...vta-cli-common-v0.72.0) — 2026-12-01


### Added

- **vta**: Connector ways in — Microsoft device code, provider discovery and busy from a private iCal address (VTI-CAL-119 – 126) ([#2972](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2972))

Pins and serves vta/calendar/connectors/{create,list,show,update}/0.2 and
  providers/list/0.1 beside the 0.1 tasks the browser extension still sends,
  and adds `pnm calendar connect`, a guided wizard over them.

  - providers/list (VTI-CAL-119, 125): each provider, whether it is available
    and why not, its ways in in the order recommended (a Microsoft device code
    first where a client allows it), the redirect kinds an authorization code
    accepts, whether a built-in client stands behind a way, and CalDAV's hosts.
    Never a client id or secret. Never a device code for Google.
  - Microsoft device code (VTI-CAL-120 – 122): `flow: deviceCode` opens a
    device authorization for the connector scopes alone, only for a client with
    `device_code = true` (Entra "Allow public client flows"; vta-config
    `OAuthClientConfig::device_code`, `BuiltinClient::with_device_code`). The
    user code is answered once and never recorded — create/update 0.2 are in
    BEARER_RESPONSES — and the device code is wrapped at
    `cconn-device:<id>` in external_secrets (excluded from backups). The
    connector shows `awaitingUser` while the VTA polls the token endpoint
    itself, never sooner than its interval and five seconds slower after each
    `slow_down`, from a per-connector watcher and the sweeper's minute. A
    refused or lapsed first grant goes `reauthorizationRequired` with
    `authorizationDenied` / `authorizationExpired`; a refused renewal restores
    the earlier state and keeps the earlier grant.
  - icsBusy (VTI-CAL-123, 124): busy time from a private iCalendar address,
    writing nothing. The address arrives only sealed — new additive variant
    `SealedPayloadV1::CalendarIcsAddress`, `seal_calendar_ics_address` — is
    kept as the connector's credential, and is never answered, logged, audited,
    exported or backed up. HTTPS only (webcal:// read as https://, up to three
    redirects each checked); anything not an iCalendar object is
    `addressRejected`. A new reader (`calendar_connectors/ics.rs`) keeps only
    each event's times and free/cancelled marks and expands a bounded RRULE
    subset in the event's own zone (DAILY/WEEKLY/MONTHLY/YEARLY, INTERVAL,
    COUNT, UNTIL, BYDAY incl. monthly ordinals, BYMONTHDAY, EXDATE,
    RECURRENCE-ID overrides); any other rule counts its first instance only.
    `[calendar.connectors] ics_busy` (default on).
  - Audit (VTI-CAL-126): calendar.connector.device.open,
    calendar.connector.device.outcome and calendar.connector.address.replace,
    by connector id and provider only.
  - 0.1 compatibility: a 0.1 caller never sees an icsBusy connector, reads
    `awaitingUser` as `authorizing`, and reads the new fault classes as the
    nearest 0.1 has.
  - Divergence: there is no remove/0.2, and remove/0.1's connector cannot name
    `icsBusy`; such a connector is removed and answered in the 0.2 connector
    shape (checked against show/0.2's schema) until remove/0.2 is published.
    Recorded in the specification's divergence register.



### Fixed

- **vta**: Connectors remove answers at 0.2 ([#2978](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2978))

`vta/calendar/connectors/remove` had only a 0.1, whose connector cannot
  name the `icsBusy` provider, so #2972 removed such a connector and
  answered it in the 0.2 shape, a recorded divergence (VTI-CAL-116, 123).
  tt-tf #1469 published remove/0.2 on the 0.2 shapes.

  - Pin and serve remove/0.2, answered in the 0.2 connector shape; it also
    closes an open device authorization at once (VTI-CAL-122).
  - remove/0.1 stays served (the browser extension sends it) and answers an
    `icsBusy` connector notFound, as show/0.1 does, instead of a shape its
    schema cannot describe.
  - pnm sends remove/0.2, and no longer tells the user an `icsBusy`
    connector's calendar is deleted or its grant revoked.
  - Retry class, dispatch, conformance witness, tests and docs.



## [0.71.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.70.0...vta-cli-common-v0.71.0) — 2026-12-01


### Added

- **vta**: Calendar connectors — Google and CalDAV (VTI-CAL-100 – 118) ([#2949](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2949))

A principal's calendar at Google or a CalDAV server (iCloud, Fastmail,
  Nextcloud) that the VTA writes events into and reads busy time back from,
  over vta/calendar/connectors/{create,authorize/complete,list,show,update,remove}/0.1.
  The connection lives in the VTA; a client only starts the grant and relays the code.

  - Grant: PKCE S256, a 256-bit single-use state kept as its digest, 10 minutes;
    the client's loopback or registered redirect (VTI-CAL-101, 102).
  - Credentials wrapped under the imported-secret KEK in external_secrets,
    excluded from backups; a restored connector reports reauthorizationRequired.
    CalDAV passwords arrive only as the additive SealedPayloadV1::CalendarCredential
    (VTI-CAL-106). Nothing answers, logs or audits a credential or the account.
  - Writes only into a calendar the VTA created; off / busy / titles per context
    and community; per-connector UIDs; a diff outbox driven by the calendar
    sweeper with backoff (VTI-CAL-103, 104, 108, 109).
  - Busy pull through Google freeBusy or CalDAV free-busy-query, falling back to
    a calendar-query reading only times (VTI-CAL-110 - 113).
  - Remove deletes the calendar, revokes the grant, forgets (VTI-CAL-116); limit 8
    (VTI-CAL-115). Provider fetches use the foreign-fetch client only.
  - pnm calendar connectors {create,complete,list,show,update,remove} with a
    loopback redirect listener; MCP guard rows; docs with operator OAuth
    registration and the egress allowlist.

  Microsoft Graph is not yet implemented: create answers providerUnavailable
  (VTI-CAL-105 stays open).

- **vta**: Find a time with contacts across communities (VTI-PEV-050 – 063) ([#2934](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2934))

A scheduling poll a person holds, served at the host's VTA and the
  invitee's (dtgwg-vti-spec #172, trust-tasks #1448).

  Host (`vta/findtime/{create,show,list,close,delete}/0.1`): a request
  is held in the host persona's context with 2 - 30 times, at most 64
  invitees (contacts of the host only, each once, never the host) and a
  voters setting fixed when made. Each invitee's `findTime` notification
  (VTI-NTF-078) is recorded before it is sent; `findtime::settle` is the
  only sender, signed and sent as the host, run on every change and by
  the calendar sweeper each minute. Closing takes no further answer and
  withdraws every notification; a chosen time makes a draft event that
  invites nobody (VTI-PEV-056). A request past `closesAt` is closed, and
  answers are deleted 30 days after closing, keeping the counts
  (VTI-PEV-057). The host sees answers under `visible` and `hostsOnly`,
  counts only under `hidden`, never who gave one (VTI-PEV-055).

  Invitees' `invitee/{show,answer}` reach the host's VTA only through
  its collection for the host persona: VTI-NTF-087's exception, extended
  to this family (VTI-PEV-052), answered only for an invitee the request
  names and charged to the budget for senders without standing. An
  invitee sees others' answers only under `visible`, by display name;
  who answered is told to that invitee alone, and an agent's answer after
  the invitee's own is `inviteeAnswered` (VTI-PEV-053, 054).

  Invitee (`invited/{list,show,answer}`, `settings/{set,show}`): the VTA
  learns of a request only from a held `findTime` notification, reads and
  answers it as the invited identifier, and - where the principal chose
  so for that host - answers each time from the calendar as a community's
  poll is answered (VTI-CAL-064), one word per time, stopping for good
  once the principal answers or the request closes (VTI-PEV-060 - 063).

- **vta**: The personal agenda (VTI-CAL-080 – 084) ([#2914](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2914))

The principal's personal agenda: sessions (VTI-EVT-300) of events they
  are going to, held by this VTA alone and never sent anywhere
  (vta/calendar/agenda/{add,remove,list}/0.1, operations::agenda).

  - add reads the session from its community with
    vtc/events/sessions/show/0.1 as the membership identifier the calendar
    reads it as (VTI-CAL-081), only for an event the principal is going to
    (notGoing); a repeat answers the item unchanged.
  - A seat only where the principal asks and the session has seats
    (noSeats): reserved and released with vtc/events/sessions/seats/*,
    signed as the same identifier (VTI-CAL-083). A community's refusal is
    communityRefused with its code in details.code and keeps nothing.
    Seats are audited by the session's reference; the agenda never is
    (VTI-CAL-084).
  - vta/calendar/list/0.4: each item a mine session entry for the
    session's own time, carrying its event, reminded of as the event is
    before the session's start, adding no busy time and never overlapping
    its own event (VTI-CAL-082). 0.1 and 0.3 leave it out; pnm moves to
    0.4 and VtaClient gains calendar_list_v0_4. Each sync pass reads the
    agenda's sessions again, showing cancellations and lost seats.

  Not yet: an anonymous event's seats (the attested seatReserve /
  seatRelease of vta/pcs/member/attest 0.2), and sessions of a persona's
  registration, which the calendar does not read.

- **vta**: Anonymous board attestations and answering a person's invitation (VTI-EVT-253, VTI-PEV-032 – 036) ([#2909](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2909))

Closes two end-to-end gaps: a member could not post anonymously to an
  anonymous event's board, and nobody could answer an invitation to an
  event a person hosts.

  Anonymous board posts (VTI-EVT-253). vta/pcs/member/attest/0.2 is
  pinned and served beside 0.1: boardPropose, boardNote and boardWithdraw
  build vtc/boards/anonymous/{propose,note,withdraw}, the payload naming
  the board and never the event, the attestation bound to the board
  operation, the document id and a key made for that one document, under
  the tag the member's registration holds. A board whose event's roster
  is not anonymous is refused notAnonymous. 0.2's feedbackAnswer is
  refused operationInvalid until it is built; 0.1 declares no board
  operation and is still served.

  Answering an invitation (VTI-PEV-032 – 036). vta/events/invited/
  {list,show,respond}/0.1: list reads the held event notifications that
  open with vta/events/invitee/show and sends nothing; show and respond
  send vta/events/invitee/{show,register,withdraw} to the host as the
  invited identifier (send_as, VTI-TRN-023), with the caller's standing
  in the context. respond keeps the signed document under the request's
  idempotencyKey (else its id) before sending and the host's reply beside
  it, so a retry resends the same document or answers from the reply.
  The reply is kept as a receipt (calendar::deposit_host_receipt, which
  vta/calendar deposit does not reach); a host refusal is hostRefused
  with the host's code in details. pnm calendar invited {list,show,respond}.

  MCP. vta-mcp gates a call by its payload too (guard::classify_call):
  invited/respond with answer withdraw is destructive, invited/show is
  mutating since the host learns it was opened, invited/list is
  read-only. vtc-mcp's refusal for vtc/boards/anonymous/* now names the
  path: vta_call vta/pcs/member/attest/0.2, then vtc_send_signed.

  The 0.2 pin waited on dtgwg-trust-tasks-tf #1443, which removed an
  if/then/else the Rust generator cannot express. enrol-request and
  enrol-accept 0.1 keep their previous lock entries; their 0.2 belongs to
  the feedback-forms work.

- Find-a-time — the member's VTA answers scheduling polls (VTI-EVT-274 – 276, VTI-CAL-062 – 066) ([#2907](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2907))

Phase 9's first item (design note decision 19), against dtgwg-vti-spec
  #156 and trust-tasks-tf #1437.

  Community (vtc-service):
  - polls/answer and polls/show move to 0.2 (0.1 no longer served; the
    console and portal were the only senders and now send 0.2).
  - An answer carries `answeredBy` (`member` when absent), held on
    PollAnswers::answered_by and told only to that member: `answeredBy` in
    the answer's response, `myAnswersBy` in polls/show. Counts and the
    `voters` setting treat both alike (VTI-EVT-275).
  - An agent's answer replaces only the agent's earlier answers, and once
    the member has answered themselves it is refused with `memberAnswered`
    for good (VTI-EVT-276, polls::may_replace).
  - community_events::poll_notices is the one sender of the new
    `schedulingPoll` notification (VTI-EVT-274, VTI-NTF-075): a row per
    member the audience admits while the poll takes answers, recorded
    before it is pushed on the durable member push, withdrawn when the poll
    closes or the member leaves its audience; a never-queued withdrawal is
    dropped. It carries only the community, the poll's identifier and
    polls/show/0.2 — no period, never relayed. Run by the events sweeper
    and kicked on poll create and close.

  VTA (vta-service):
  - vta/calendar/polls/settings/set and show 0.1: the principal's choice,
    per community, to let the VTA answer that community's polls — off until
    made, `syncOff` without sync, `contextUnknown` for an `alsoCount`
    context the VTA does not hold or the caller has no standing in, audited
    (VTI-CAL-062, VTI-CAL-071).
  - operations::poll_answering::settle, after each sync pass (the one retry
    owner) and when the choice is turned on: learns of a poll only from a
    held `schedulingPoll` notification addressed to the membership
    identifier (VTI-CAL-063), reads it with polls/show/0.2 and answers with
    polls/answer/0.2, `answeredBy: agent`, both signed as that identifier.
    answers_for is VTI-CAL-064 (going / hosted -> no; maybe / pending /
    waitlisted -> ifNeedBe; else yes; notified-only, cancelled and action
    items never count); only one answer per time leaves the VTA
    (VTI-CAL-066). A poll is given up for good on `myAnswersBy: member`,
    `memberAnswered`, a closed poll or notFound.
  - The context purge takes the choices and per-poll records with it.

  SDK and CLI:
  - vta_sdk::notifications::KIND_SCHEDULING_POLL (recognised, never
    relayed), the two settings task constants, retry_safety rows,
    VtaClient::calendar_polls_settings_{set,show}, OpenAPI wrappers moved
    to polls 0.2.
  - pnm calendar polls show|set.

- **vta**: Hosted events, hosts' events and action items in the calendar (VTI-CAL-024, 025, VTI-PEV-030) ([#2892](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2892))

`vta/calendar/list/0.3` is served beside 0.1. It carries what 0.1 cannot
  state, and a 0.1 answer leaves those entries out rather than misname them
  (0.3 spec, "Changes from 0.1 to 0.2"):

  - Events the principal hosts (VTI-CAL-025): each published one is a
    `mine` entry of the host's context, as the VTA holds it, named by
    `host` and marked `hosting`, never with access details, with reminders
    computed from its suggested reminders — and fired by the reminder pass,
    which keeps what has fired per hosted event (`hfired:`).
  - Events a person invited the principal to (VTI-PEV-030): for each held
    `event` notification that opens with vta/events/invitee/show, the sync
    pass reads the host with vta/events/invitee/mine/list, signed as the
    invited identifier and sent as it. New `send_as_and_wait`: over HTTPS
    the reply comes back on the request; over TSP/DIDComm it comes back to
    the identifier, so it is received only where this VTA collects for it —
    the collector hands a reply to its waiter (`pending_replies`) before it
    could be dispatched as a request; otherwise nothing is sent. Answers
    are held as entries named by `host`. A notified entry from a host is
    named by `host` too.
  - Action items (VTI-CAL-024): the sync pass reads each community with
    vtc/events/meeting/actions/list (`assignedToMe`) as the membership
    identifier, only where the context's reading is on, and holds the items
    with a due date (`act:`), replacing what was held for that community.
    Each is a `mine` entry at its due date, held by its community, naming
    its meeting, never reminded.



## [0.70.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.69.0...vta-cli-common-v0.70.0) — 2026-11-28


### Added

- **vta**: The member's calendar — vta/calendar/* 0.1, sync, reminders, private feeds, receipts (VTI-CAL-001 – 071) ([#2853](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2853))

Phase 3 of the events design (docs/05-design-notes/vtc-events.md): the VTA keeps its
  principal's calendar across every trust context, per dtgwg-vti-spec#128
  (spec/10b-vta-calendar.md, VTI-CAL-001 – 071, VTI-OPS-111 – 113) and trust-tasks-tf#1409.

  - Pins the thirteen vta/calendar/*/0.1 tasks in vti-specs-vta (registry trusttasks.org).
  - `mine` entries read from each community with vtc/events/mine/list/0.2, signed as the
    context's membership identifier, HTTPS only; `notified` entries from held `event`
    notifications. Reading is per context and off until turned on (VTI-CAL-010).
  - A listing answers only for contexts with standing and never says another holds anything
    (VTI-CAL-002); overlaps marked (VTI-CAL-023).
  - Reminders: alert, else the context default; once per offset per sequence; quiet hours; a
    content-free device wake (VTI-CAL-040 – 043). One sweeper owns both retries (reminders each
    minute, reads each fifteen), selected against shutdown.
  - Private iCalendar feeds on GET /calendar/feeds/{token}: 256-bit token kept as a digest,
    uniform 404, last-read recorded, titles and times only, per-feed UIDs, coverage follows the
    creator's standing (VTI-CAL-050 – 055). A REST_EXCEPTIONS row (iCalendar subscription,
    VTI-OPS-111) on its own `calendar-feed` limiter.
  - Receipts deposited as received, verified as the issuer's, addressed to a held persona, kept
    once (VTI-CAL-030 – 032); export.
  - Audit of feeds, settings, sharing, alerts and reads, by reference only (VTI-CAL-071).
  - New keyspace `calendar` (backed up, purged on context deletion — `Keyspaces` gains a
    `calendar` field: breaking for vta-keyspaces); `Limiter::CalendarFeed`.
  - `VtaClient::calendar_*`; `pnm calendar list|sync|settings|alerts|feeds|export`, with refusals
    that print the fixing command.
  - MCP guard verbs: `export` read, `sync` mutating, `clear` destructive.

  Not met, recorded as divergences:
  - VTI-CAL-041: the event's own suggested reminders, and places in a `titlesAndPlaces` feed —
    `EventRef` from mine/list carries neither and VTI-CAL-011/021 forbid reading the event
    otherwise. Resolution: an EventRef carrying suggestedReminderMinutes and placeSummary.
  - VTI-CAL-060/061: busy/share records the choice; sending busy blocks needs the booking
    page's busy/put task (phase 7).
  - Reminders reach only devices with an ACL wake channel; others see them at their next read.



## [0.69.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.68.0...vta-cli-common-v0.69.0) — 2026-11-28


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



## [0.68.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.67.0...vta-cli-common-v0.68.0) — 2026-11-27


### Fixed

- **rooms**: Pnm reads a room's file at rooms/records/get/0.3, as its other reads do ([#2837](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2837))

`pnm rooms file get` asked only rooms/records/get/0.2. It now asks get/0.3
  through rooms/keys/act/0.11 and falls back to get/0.2 only when the host or the
  VTA answers unsupportedType, and the member-name read gains the same fallback.
  Every answer is read as the generated type of the version that gave it.

  get/0.4 is not asked: no published rooms/keys/act version (0.8–0.12) lists it,
  so a VTA cannot relay it, and its one addition is a purpose of use these reads
  do not name.

  The "only unsupportedType falls back" decision is now one function,
  `newest_answer`, under test.



## [0.67.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.66.0...vta-cli-common-v0.67.0) — 2026-11-24


## [0.66.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.65.0...vta-cli-common-v0.66.0) — 2026-11-24


## [0.65.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.64.0...vta-cli-common-v0.65.0) — 2026-11-24


## [0.64.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.63.0...vta-cli-common-v0.64.0) — 2026-11-18


### Added

- **vta**: Every DID the VTA holds through one method-neutral surface (vta/dids/*) ([#2763](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2763))

* feat(vta)!: every DID the VTA holds through one method-neutral surface (vta/dids/*)



## [0.63.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.62.0...vta-cli-common-v0.63.0) — 2026-11-15


## [0.62.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.61.0...vta-cli-common-v0.62.0) — 2026-11-14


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



## [0.61.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.60.0...vta-cli-common-v0.61.0) — 2026-11-12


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

- **vta**: Serve vta/webs/dids/create/0.2 — DID classes, did:webs service DIDs, templates ([#2689](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2689))

Pin vta/webs/dids/create/0.2 beside 0.1 (0.1 is now marked superseded
  upstream and stays served) and serve it.

  - Every 0.2 create states a DID class (relationship | persona | service,
    VTI-KEY-190 – 193), which WebsDidRecord now keeps (`didClass`, serde
    default; a 0.1 create records none and none is inferred). Setup records
    this VTA's own did:webs identity as `service`.
  - A level-1 did:webs service DID is enabled separately from creation by
    the new `[dids] webs_service_dids` (default false,
    VTA_DIDS_WEBS_SERVICE_DIDS), the name the specification's example uses;
    off refuses `service` with serviceDidNotPermitted (CONVENTIONS 0.2 §1.1).
  - didClassConflict (§1.2): a persona/relationship DID made primary of a
    context whose primary is a service DID (this VTA's own DID, or a service
    did:webs it created) — details.requiredClass "service"; a service DID
    replacing a persona did:webs primary. The MAY rule is implemented too:
    a template whose kind names only a node (mediator, dtg-witness,
    push-gateway, trust-registry, vtc-host, room-host, ballot-box,
    did-host-*) under a class other than service.
  - DID templates (§9): template/templateContext/templateVars resolve
    context → global → built-in (the webvh resolver), variables are checked
    (templateVarsInvalid with missing/unknown), and the document is checked
    against §9.2 by a new pure checker in vta-sdk
    (`did_templates::webs::{check_key_shape, map_webs_document}`, returning
    the first failing reason and the JSON Pointers it refused, or the
    designations). The template is rendered and checked once with
    placeholder keys before any key is derived, then again with the real
    DID and keys after the inception: create_did_webs now computes the
    inception (and so the AID and DID) before writing the designations, and
    still publishes before recording anything (R2.1).
  - `resolvedMethods`, carried by VTI's node built-ins, is refused as
    documentMember as §9.2 is written (trustoverip/dtgwg-trust-tasks-tf#1164);
    the fix, should the specification honour it, is one line in
    DOCUMENT_MEMBERS, and a test pins today's behaviour. `ai-agent` and
    `room` are representable today.
  - SDK: TASK_VTA_WEBS_DIDS_CREATE_0_2, retry-safety Keyed,
    VtaClient::create_did_webs_classed, fixes for the new codes.
    pnm webs create gains --class (sends 0.2; without it, 0.1), --template,
    --template-context and --var.

  Specification choices (conservative readings):
  1. 0.2 with didClass service and setPrimary on the context holding this
     VTA's own DID: 0.2 declares no code for "a create cannot re-identify
     this node", and its serviceDidNotPermitted now means only the switch,
     so it is the framework's permissionDenied. 0.1 still answers
     serviceDidNotPermitted.
  2. A templateContext the caller may not act in is permissionDenied
     (CONVENTIONS §8), not a silent fall-through to the global scope.
  3. An unresolved placeholder is reported in templateVarsInvalid's
     details.missing (the details schema has only missing and unknown).
  4. #1164: the specification's own dtg-witness example is refused under
     §9.2 as written.
  5. Setup's own key-role identity is recorded as class service; the service
     switch gates level-1 service DIDs only (key roles are not this family).
  6. A context provisioned for a VTC, VTN or host service carries no marker,
     so §1.2 item 1's second case is not refused (gap documented in
     docs/02-vta/did-webs.md).

  The designated aliases of a did:webs also carry its did:web twin and
  did:keri form (affinidi-did-webs designates them, as for 0.1), beyond the
  specification's example responses.

  Also fixes two clippy findings on this stack (Option::replace in role-key
  rotation, an item after a test module in webs_store).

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

- **vta**: A member's room read marker, kept by their VTA and shared across their devices (rooms/keys/read-marker 0.1, keys/list 0.3) ([#2665](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2665))

Implements trustoverip/dtgwg-trust-tasks-tf#1086.

  Pins rooms/keys/read-marker/set 0.1, rooms/keys/read-marker/moved 0.1 and
  rooms/keys/list 0.3 (beside 0.2) in vti-specs-rooms. Only the three new
  versions are added to the lock; the existing pins keep their digests.

- **vta**: Serve vta/webs/dids/*/0.1; pnm webs; VtaClient did:webs methods; docs ([#2564](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2564))

* feat(vta)!: did:webs operations refuse in the codes the tasks declare; setPrimary, additional services, admin gate

  The did:webs operations return `WebsError`: a declared refusal (`WebsRefusal`:
  methodDisabled, serverNotFound, hostDoesNotHostWebs, domainNotServed,
  pathRefused, serviceDidNotPermitted, notFound, versionConflict, noChange,
  serviceIdConflict, deactivated, publishRefused) or any other `AppError`, so the
  Trust Task slice answers with the code the task declares instead of reading it
  from a message. A host's refusal is sorted by the code the host sent.

  Create resolves the domain before incepting (`WebsHost::resolve_domain`, which
  refuses one the host does not serve), takes `setPrimary` (refused as
  serviceDidNotPermitted on the context holding this VTA's own DID, VTI-KEY-001)
  and further designated services. Update, rotate and delete require the admin
  role, as their webvh counterparts do. `WebsDeps::from_app_state`; a borrowed
  host is a `WebsHost`.



## [0.60.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.59.0...vta-cli-common-v0.60.0) — 2026-11-10


### Added

- **rooms**: The VTA writes a grant's purposes into the credential it issues (issue-authority 0.3, VTI-ACL-110) ([#2546](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2546))

The VTA serves rooms/owner/issue-authority/0.3 beside 0.2. The request's
  `purposes` are stated in the VAC's subject unchanged (DTG context v2), and a
  request stating none issues a credential stating none, which grants `any`
  (*Purpose of use* item 1).

  A credential is a grant the caller writes, so it may not grant purposes the
  caller's own entry does not (VTI-ACL-107): a purpose the caller does not hold,
  or none at all from a caller whose entry lists purposes, is refused rather
  than issued narrower or wider (item 2). This applies to 0.2 as well, which
  cannot state purposes: a caller whose entry lists purposes asks 0.3.

  - vta-sdk: TASK_ROOMS_OWNER_ISSUE_AUTHORITY_0_3 (Keyed) and
    VtaClient::room_owner_issue_authority_for.
  - vti-specs-rooms pins issue-authority 0.3; get/0.4's bundle takes the
    upstream description change (trust-tasks-tf #1077).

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

- **acl**: Purpose of use on ACL entries and memory reads (VTI-ACL-100 – 110) ([#2539](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2539))


### Fixed

- **pnm**: Rooms put writes provenance on open rooms, and rooms read shows it ([#2525](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2525))

`pnm rooms put` refused --basis, --confidence, --cite-*, --purpose,
  --use-note and --valid-until on an `open` room, on the belief that the key
  holder's `rooms/keys/act` would not carry them. It signs the cleartext the
  producer built, unaltered (act Recipient item 6), and `rooms/records/put`
  0.3 and later accept these members in an open room's cleartext. So an
  open-room write now carries them, and gets `basis: declared` by default
  as a sealed write already does (`rooms/records/put/0.5` Producer item 9:
  a writer SHOULD set `basis`). No room profile governs them.

  The members are built once (`RecordProvenance::members`) and checked
  against the specification before anything is sent; sealed bodies take the
  same values, so both tiers spell them alike.

  `pnm rooms read` now shows the basis and expiry line `pnm rooms get`
  shows, marked unsigned on an open room. Both name their keys, which is the
  explicit request on which a reader shows an expired record, marked
  (`RecordValidUntil`).



## [0.59.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.58.0...vta-cli-common-v0.59.0) — 2026-11-09


### Added

- **vta-service**: Memory reads are audited per item, and the trail names items by commitment, never by key ([#2116](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2116)) ([#2522](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2522))

#2116 asked which agent saw which memory. Answering it showed a problem
  with what the trail already held: the chained sink commits a DID-shaped
  resource but keeps any other resource in the clear inside the hashed
  event, on the rule that only a DID is personal data. A memory key is not
  a DID and is personal (it names what was remembered, often a person), so
  every memory.put and memory.delete wrote one where no erasure can reach
  it without breaking verification (VTI-AUD-005).

  - `AuditSink::commit` (provided, default `None`) and
    `vti_common::audit::commit_reference`: a domain-separated HMAC under the
    active audit key, `hmac-sha256:<key id>:<hex>`. The chained sink
    implements it. A sink with no key returns `None`, and the caller then
    records no reference: an unkeyed digest of a short name is a dictionary
    lookup away from the name.
  - Memory audit records now name each item by its commitment over
    (contextId, key):
    - put / delete: the commitment as the resource;
    - get: `items=N refs=…`, one per item returned (never a deferred or
      missing key);
    - list: `items=N keySet=…`, one commitment to the returned key set.
  - `pnm memory history --context … [--actor] [--from] [--to] [--limit]`:
    who read or changed a context's memory and when, newest first, from
    `audit/list` (one query per memory action, since the action filter is
    exact).
  - `MockVta` writes the chained trail production writes, not the flat
    keyless one. Three persona tests that read raw audit rows as flat
    entries now read both forms, as the VTA's own reader does.

  Records written before this change keep their keys until the retention
  sweep. That is recorded in the specification's divergence register
  (trustoverip/dtgwg-vti-spec#113).

- **pnm**: Memory commands use vta/memory 0.2; the 0.1 client methods are deprecated ([#2521](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2521))

The registry marked vta/memory/{put,list,delete}/0.1 superseded when 0.2
  was published ([#2115](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2115)) and will withdraw them. `pnm memory` moves to 0.2:

  - `plant` is an unconditional 0.2 put and prints the version it took.
  - `recall <key>` uses `vta/memory/get/0.1`. A bare `recall` pages through
    `vta/memory/list/0.2` instead of loading the whole context in one
    response. The `--json` output keeps 0.1's `{ items: [{ key, value }] }`
    shape, so scripts keep working.
  - `delete` / `forget` is a 0.2 delete. 0.2 answers a key holding nothing
    with `existed: false`, but pnm still fails on it, as it did on 0.1's
    `notFound`, so a mistyped key is never reported as forgotten.
  - `wipe` deletes each item conditional on the version it listed, so an
    item another writer changed after the operator confirmed stops the wipe
    with a `versionConflict` instead of being deleted with the rest.



## [0.58.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.57.0...vta-cli-common-v0.58.0) — 2026-11-05


### Added

- **collection**: Collection by default is a stored setting of each trust context, with an off-only operator suspension (VTI-NTF-094 – 098) ([#2467](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2467))


## [0.57.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.56.0...vta-cli-common-v0.57.0) — 2026-11-05


### Added

- **elections**: Check a vote after close against the head the community kept (VTI-VOT-053) ([#2460](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2460))

The VTA kept each receipt and could check it against a head and an
  inclusion proof, but nothing ever handed it either after close. Now:

  - VTA: vta/pcs/voter/receipts/list/0.1 returns the receipts kept for an
    election, whole, and the ballot box recorded at registration.
    vta/pcs/voter/read/0.7 also signs vtc/elections/tombstones/show/0.1, so a
    member can read the heads a community keeps once the election's board is
    deleted (VTI-BRD-009). voter/receipt answers notIncluded for a head too
    small to hold the cast before it looks at a path (consumer item 7.2), as
    the ballot box gives no inclusion proof for one.
  - vta-sdk: pcs_voter_receipts_list(_json); pcs_voter_read_json sends 0.7 only
    for a tombstone read, so list and show keep working against an older VTA.
  - pnm elections verify <id>: reads the head the community kept at close
    (show, or the tombstone on electionUnknown), lists the receipts, fetches
    each cast's voting/board/inclusion from the ballot box over its own
    connection, unsigned, and has the VTA check it. A cast the head omits is
    printed in red and the command fails.
  - Member portal: "Check my vote in my wallet" on a closed or tallied
    election, for a wallet that offers checkVote. The wallet answers in its
    own window; the page is told nothing.
  - Docs: pcs-engine.md step 7, elections.md.

  Pins vta/pcs/voter/read 0.7 and vta/pcs/voter/receipts/list 0.1 from the
  Trust Task PR's registry build (read 0.2/0.3/0.6 take its new deprecation
  notes); lock reset to trusttasks.org.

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



## [0.56.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.55.0...vta-cli-common-v0.56.0) — 2026-11-05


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



## [0.55.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.54.0...vta-cli-common-v0.55.0) — 2026-11-04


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



## [0.54.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.53.0...vta-cli-common-v0.54.0) — 2026-11-04


## [0.53.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.52.0...vta-cli-common-v0.53.0) — 2026-11-04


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

- **vta**: Collection for the principal's identifiers — claims, the collector, collection by default off (VTI-NTF-080 – 093) ([#2421](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2421))

* feat(vti-specs): pin vta/collection/{claim,release,list} 0.1

  From trustoverip/dtgwg-trust-tasks-tf#1023 and #1024: a client's
  collection claim on a persona DID, its release, and the listing of who
  collects for each of a context's identifiers (VTI-NTF-080 – VTI-NTF-093).



## [0.52.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.51.0...vta-cli-common-v0.52.0) — 2026-11-03


### Added

- **notifications**: Deposit to the VTA, a community's received notifications and relay decision, and four fixes (VTI-NTF-005, 034, 041, 047, 054 – 056, 070 – 074) ([#2405](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2405))

* feat(vti-specs): pin vta/notifications/deposit 0.1 and vtc/notifications/{list,show,relay} 0.1

  From trustoverip/dtgwg-trust-tasks-tf#1017: the client's hand-over of a
  notification received for a persona DID (vti-specs-vta), and a
  community's administrators' view and relay decision (vti-specs-vtc).
  notifications/notify and relay 0.1 changed in prose only; their pinned
  digests are unchanged.

- **notifications**: Notify/relay, the VTA's held notifications and the election notice (VTI-NTF-001 – 063) ([#2397](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2397))

* feat(notifications)!: notifications/notify + relay, the VTA's held notifications, and the election notice to a member party (VTI-NTF-001 – 063)

  Implements the Notifications chapter of the VTI specification
  (dtgwg-vti-spec #91, VTI-NTF-001 – 063, Appendix G `election`) over the
  tasks pinned from dtgwg-trust-tasks-tf #1012: notifications/notify/0.1 and
  notifications/relay/0.1 (vti-specs-core), vta/notifications/{list,show,
  dismiss}/0.1 (vti-specs-vta).

  - vta-sdk: `notifications::verify_delivery` -> `VerifiedDelivery`, the one
    way to a notification's members: every layer's type and pinned schema,
    each proof over the JSON as received as its own issuer, each forwarded
    document addressed to the relay carrying it, at most four relays,
    `relayable` honoured (VTI-NTF-042). TASK_* constants, retry_safety
    (notify/relay/dismiss RetrySafe, list/show ReadOnly), typed and `_json`
    client methods for list/show/dismiss.
  - VTA: notify/relay are counterparty tasks (zero-authority claim for a
    sender the ACL does not know); the stated acceptance policy
    (`[notifications]`: an ACL entry, an issuer of a membership credential or
    a party of a relationship credential held in the context, `accept_from`,
    `accept_any`) counts the delivering relayer, never the originator
    (VTI-NTF-030/031); one record per (addressee, originator, notificationId),
    higher revision replaces, dismissal kept (VTI-NTF-022); the same receipt
    whatever was done (VTI-NTF-023); bounds per originator and deliverer
    (VTI-NTF-033); held per context in the new `notifications` keyspace
    (backed up), listed/read/dismissed only with standing there
    (VTI-NTF-050 – 052); lapsed records swept after `retain_lapsed_days`.
  - VTC as originator: an election under a credential roll naming a member
    party is notified to that party once registered and withdrawn (higher
    revision) if cancelled or closed before voting closes (VTI-NTF-060/061);
    the notice is recorded before it is sent and queued on the durable member
    push by the election sweeper, its one sender.
  - VTC as recipient and relayer: notify/relay on the open door, verified and
    held by its stated policy in its own `notifications` keyspace (backed up);
    a relay engine that refuses a decision which has not acknowledged what
    the relay discloses (VTI-NTF-046), relays the document exactly as
    received to every member, keeps whom it relayed to until the period ends
    (30 days without one) and relays every later revision, withdrawals
    included, to them (VTI-NTF-044). No remote surface for the relay decision
    yet: the specification defines no administrator task for it.
  - pnm: `pnm notifications list|show|dismiss`.

- **voting**: Credential rolls proven at the ticket claim, and elections shown only to whom they concern (VTI-VOT-015 – 018, VTI-VOT-025 – 029) ([#2395](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2395))

* build(specs): pin the credential-roll and election-privacy task versions

  voting/_shared/0.4 and every task carrying it (dtgwg-trust-tasks-tf #1008,
  #1010, #1011): voting/election/register/0.4, show/0.4;
  vtc/elections/create/0.5, show/0.6, list/0.5, tickets/issue/0.3;
  vta/pcs/voter/register/0.5, voter/read/0.6, vote/0.4, vote-encrypted/0.5,
  trustee/{deal,justify,keys}/0.5, enrol/0.4, read/0.4. Older versions stay
  pinned.



### Fixed

- **vta-sdk**: Do not treat missing host-cleanup evidence as an empty failure list ([#2407](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2407))

`host_cleanup_failures` read a `vta/contexts/delete:hostCleanupFailed`
  refusal whose `details.hostCleanupFailures` was absent, empty or malformed
  as `Some(vec![])`, so the CLI showed "0 DID(s)" and still offered to retry
  with `abandonHostCopies`. Nothing earlier checks those details: a
  `VtaError::Rejected` carries them as sent, and the generated error-code
  tables do not hold the code's `detailsSchema`.

  `host_cleanup_refusal` now classifies the refusal as `Evidenced` (one or
  more entries with non-empty `did` and `reason`, and `server` non-empty when
  present) or `Unreadable { why }`. It matches the exact declared code only,
  never a `taskFailed` that reads the same. `host_cleanup_failures` is
  deprecated and returns `None` for an unreadable refusal.

  The CLI offers the abandonment only for an `Evidenced` refusal, still behind
  its own confirmation, which `--yes` never answers. An `Unreadable` refusal is
  reported with the reason and the plain retry command. A success carrying
  `deleted: false` is no longer printed as "Context deleted": the
  specification says a consumer must not report the deletion as done on the
  response status alone.



## [0.51.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.50.1...vta-cli-common-v0.51.0) — 2026-11-02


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



## [0.50.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.50.0...vta-cli-common-v0.50.1) — 2026-11-01


### Added

- **vta-sdk**: Voter tasks in JSON forms that carry signed documents byte for byte ([#2371](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2371))

The typed pcs_voter_* / pcs_vote* methods round-trip through generated
  structs holding timestamps as chrono DateTimes: a manifest published with
  `.000Z` reaches the VTA as `Z`, another manifest with another digest, so
  the ticket is refused (VTI-VOT-001 depends on both sides digesting the same
  manifest). Signed reads and casts coming back are re-serialised the same way.

  Adds pcs_voter_{read,register,accept,receipt}_json and pcs_vote{,_encrypted}_json,
  schema-checked like the typed forms, and notes the hazard on the typed ones.
  pnm drops its private raw dispatch and uses them. A loopback test in
  vta-service pins both: the JSON form sends the manifest as given, the typed
  form rewrites it.



### Fixed

- **pnm**: Carry election documents exactly as received ([#2368](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2368))

`pnm elections` asked the member's VTA through the SDK's typed
  `pcs_voter_*` / `pcs_vote*` wrappers, which round-trip the payload and the
  answer through generated structs holding timestamps as chrono `DateTime`s.
  Two things could change in that round trip:

  - the manifest sent to `voter/register` and `vote`: a manifest the
    community published as `…T00:00:00.000Z` reached the VTA as
    `…T00:00:00Z`, another manifest with another digest, so taking a ticket
    was refused ("your VTA computed another manifest digest");
  - the documents the VTA signed — the member's read, the ticket request,
    the cast — came back re-serialised, no longer necessarily the bytes
    their proofs cover.

  Every voter task now goes through `dispatch_trust_task` with the payload
  and the answer as JSON, so the manifest, the parameters and every signed
  document are carried exactly as received. The community's ticket answer
  reaches `voter/accept` without its `ext`, as that task requires.

  Found while building the same flow in OpenVTC (OpenVTC/openvtc#514).



## [0.50.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.49.0...vta-cli-common-v0.50.0) — 2026-10-30


### Added

- **vta**: Serve vta/webvh/dids/update/1.1 — list or remove an existing log's did:scid alias ([#2354](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2354))

* feat(vta)!: serve vta/webvh/dids/update/1.1 — list or remove an existing log's did:scid alias

  Every did:webvh log is also `did:scid:vh:1:<scid>`; the two forms are one
  subject only while the did:webvh document lists
  `did:scid:vh:1:<scid>?src=<source>` in `alsoKnownAs` (VTI-KEY-164).
  create/1.2 lists it at creation. update/1.1 (trustoverip/dtgwg-trust-tasks-tf#992)
  adds `scidAlsoKnownAs` so an operator can list or remove it on a log that
  already exists, without building the DID URL or sending a whole document.

  VTA (one handler serves 1.0 and 1.1; 1.1 extends 1.0):
  - `<source>` derived by `vta_sdk::did_scid::scid_forms` (`:` -> `/`,
    percent-encoding kept), applied to `document` or the current document.
    `true` appends unless listed and replaces a stale `src` in place; `false`
    removes every did:scid entry for the SCID.
  - `scidAliasRequired` when the VTA presents the identity as its did:scid
    (VTI-KEY-166): the `presented` flag create/1.2 records on the did:scid
    identity (`webvh_store::ScidIdentity`), or `vta_did` being this log's
    did:scid. Also refuses a supplied `document` that drops the alias, under
    1.0 too (as a validation error).
  - `noChange` when the resulting document and parameters equal the latest
    entry's: nothing published, no rotation.
  - Otherwise a document change: publishes and rotates the update key, so the
    task stays Destructive. The response reports `scidAlsoKnownAs` and
    `scidDidUrl`; 1.0 and rotate-keys responses are unchanged.
  - The did:scid identity record follows the published document, so the
    did:scid DID addresses the log exactly while the alias is listed.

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



## [0.49.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.48.0...vta-cli-common-v0.49.0) — 2026-10-30


### Added

- **rooms**: Rooms/owner/group/remove 0.4 for attributed and private rooms ([#2337](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2337))

The VTA serves `rooms/owner/group/remove/0.4` (trust-tasks-tf #975), one
  version that removes a member from either sealed tier, and no longer serves
  0.1 or 0.3. trust-tasks-rs 0.36.2 marks both superseded by 0.4, and no client
  outside VTI sends them.

  - Attributed room: unchanged from 0.3. The member's credentials are withdrawn
    at the host first (the room's next revocation list, signed with
    `signingKeyId`), then the leaf is removed and the room advances. The
    response now carries `withdrawn: true`. A request naming no
    `signingKeyId` is refused `noSigningKey` (item 2).
  - Private room: the leaf is removed and the room advances. No revocation list
    is built, signed or sent, `signingKeyId`, `mirrors` and `until` are not
    needed, and the response is `{roomId, member, withdrawn: false, epoch}`
    (items 4 and 10). `privateRoom` is no longer declared.
  - Pending-removal settlement (item 8) is unchanged. A private room's removal
    now settles an earlier one with its own `earlierRemovalRefused`, where 0.1
    answered `hostRefused`. A pending removal with no list is settled by its
    epoch alone (item 8.3).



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

- **vta**: Serve and send only vta/contexts/delete/1.1 ([#2332](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2332))

* refactor(vta)!: serve and send only vta/contexts/delete/1.1

  vta/contexts/delete/1.0 is superseded by 1.1 (trust-tasks-tf #967). The
  VTA now dispatches only 1.1 and the SDK sends only 1.1:

  - `VtaClient::delete_context` sends 1.1 with `abandonHostCopies: false`,
    so a host copy that cannot be confirmed removed is refused
    (`vta/contexts/delete:hostCleanupFailed`) with nothing deleted, instead
    of being dropped silently as the 1.0 call did.
  - `delete_context_with_outcome`, `TASK_CONTEXTS_DELETE_1_0` and the
    hand-written 1.0 payload `DeleteContextBody` are removed; use
    `delete_context_settling_hosts`.
  - `pnm`/`cnm contexts delete` no longer falls back to 1.0.
  - retry_safety, the conformance sweep, the error-code census baseline,
    the deprecation-table fixture, the vta-mcp guard test and the docs follow.

  The offline break-glass `vta contexts delete` keeps the report-after
  host-copy policy, which is no longer a wire contract.



## [0.48.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.47.0...vta-cli-common-v0.48.0) — 2026-10-28


### Added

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

- **external**: Serve and send only the current external/* versions ([#2311](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2311))

trust-tasks-rs 0.35 deprecates every superseded Trust Task version and withdraws each about 90 days later. Every current `external/*` version is already in 0.35, so the VTA serves it now and stops serving the old one, and every client in the workspace sends it.

  Served now (the old versions are refused `unsupportedVersion`/`unsupportedType`):

  - `external/accounts/{list,get,create,update,bindings/grant,bindings/revoke,probe,keys/rotate,suspend,resume,archive,restore}` 0.2 (from 0.1). `secret/set`, `setup` and `delete` stay at 0.1, their current version.
  - `external/credentials/issue` 0.3 only (0.1 and 0.2 are no longer served).

  On the wire:

  - An account's `lastProbe` (`AccountProbeReport`, `external/_shared/0.2`) names when the probe ran `probedAt`, not `at`. A report stored by an earlier VTA is answered under the new name; nothing is rewritten.
  - Issuance is 0.3's: a `scope` for every brokered model but `s3-static-presign`, which takes a `presign` batch of at most 64 operations (a 65th is `malformedRequest`); a batch whose sealed answer would not fit is `responseTooLarge` and costs none of the binding's rate. 0.1's single, unbound presigned request is gone with it.

  Clients move with it:

  - `vta-sdk`: `TASK_EXTERNAL_ACCOUNTS_*_0_1` become `_0_2`; `TASK_EXTERNAL_CREDENTIALS_ISSUE_0_1`/`_0_2` are removed. `VtaClient::external_credentials_issue` sends 0.3 (it took the 0.1 payload); `external_credentials_issue_v2`/`_v3` are removed, and `external_credentials_issue_presign` no longer falls back to 0.2.
  - `vta-external`: `batch::PresignBatch`/`PresignRequest` are 0.3's types and `MAX_OPERATIONS` is 64; `MAX_OPERATIONS_0_3` is removed.
  - `pnm external issue` drops `--object-key` (0.3's `scope` takes none; an `s3-static-presign` account is asked with `--presign`).
  - The VTC (`auth: vta-account` storage) asks its VTA only at 0.3: the account check is a one-`get` batch on the canary, reads and deletes are batches of one, and a write the VTC makes itself is presigned as a `put` bound to its length and SHA-256 (`PresignedBlobs::put` hashes the staged file whenever its presigner `presigns_ops`). It no longer falls back to 0.2 for a VTA without 0.3.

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

- **vta**: Serve only the current vault/* and device/* versions ([#2309](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2309))

The VTA, its SDK, CLI and MCP bridge move off the superseded vault and device
  Trust Task versions, and the VTA stops serving the old ones:

  - vault/list 0.1/0.2/0.3 -> 0.4: request `pageSize` -> `limit`, response
    `truncated`/`cursor` -> `nextCursor`. The VTA now pages for real (keyset on
    entry id, the cursor bound to the filters it was minted for) and answers a
    foreign cursor `vault/list:cursorInvalid`, since 0.4 requires a `nextCursor`
    whenever more entries match.
  - vault/get 0.1/0.2 -> 0.3, vault/upsert 0.1/0.2/0.3 -> 0.4 (`created` ->
    `wasCreated`), vault/release, proxy-login and sign-trust-task 0.1 -> 0.2.
  - vault/credentials/get 0.1 (retired) -> 0.2, which carries the body as stored
    in the member its format calls for: `credential` for a Data Integrity
    credential, `credentialBase64` for an SD-JWT or an mdoc (dtgwg-trust-tasks-tf
    #919). 0.1 could only answer with a JSON object, so every SD-JWT VC in the
    vault failed to fetch.
  - device/register, wipe, set-wake 0.1 -> 0.2, device/list 0.1/0.2 -> 0.3
    (`limit`/`nextCursor`, keyset paging), device/heartbeat 0.1/0.2 -> 0.3
    (`serverTime` -> `respondedAt`). The device handlers parse the generated
    payloads and emit camelCase enum values themselves.

  The `wire_v0_2` edge transform no longer retypes a request to a 0.1 URI and
  dispatches it through a 0.1 handler: the dispatch table registers the served
  version, and the transform only rewrites the vault enum values between the
  wire's camelCase and the storage types' kebab-case. The JWE-sealing handlers
  always seal camelCase cleartext, so the task-local wire version is gone. The
  vault and device rows leave `deprecation::SUPERSEDED_TASKS`.

  `vault/_shared/0.3`'s `VaultEntry` no longer declares the archival-lifecycle
  members `vault/_shared/0.1` carried (`status`, `archivedAt`, `deletedAt`,
  `graceUntil`) and is `additionalProperties: false`, so an archived or deleted
  entry now carries them in `ext["org.openvtc.vault-lifecycle"]` (SPEC §4.5.1);
  an active entry carries none, as before. Restoring them to the shared
  component is a registry change.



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



## [0.47.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.46.0...vta-cli-common-v0.47.0) — 2026-10-27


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

- **persona**: Serve only the current attribute/profile/world/contact task versions ([#2296](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2296))

* feat(persona)!: serve only the current persona attribute/profile/world/contact versions

  attribute/put, attribute/promote, profile/put, profile/compose,
  local/profile/put, world/put and contact/lists/put move 1.0 -> 1.1;
  contact/put 1.0 and 1.1 -> 1.2; contact/get and contact/list 1.0 -> 1.1.
  The old versions are no longer served. On the wire the create-or-replace
  responses rename created -> wasCreated; contact get/list answer the
  holder's annotations.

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



## [0.46.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.45.0...vta-cli-common-v0.46.0) — 2026-10-26


### Added

- **vta**: The voter engine keeps no clear member-to-cast pairing, and pnm takes the ticket in its own run ([#2278](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2278))

Two privacy gaps from the community-voting threat model (CONVENTIONS §5 item 3, §6 items 3–4):

  - The VTA's voter record kept the member-signed ticket request beside every cast's board leaf
    hash, readable without the seed, and never discarded either. The member's documents and the
    blinded request now go once the ticket is held; leaf hashes and receipts are wrapped under the
    seed in their own secret (`voter-casts:`). The storage sweeper discards the ticket when voting
    closes and the record, casts and receipts `RECEIPT_RETENTION` (30 days) later, with the voter
    key's path. Nothing is audited: a row naming the election would be the pairing VTI-VOT-100
    forbids.
  - `pnm elections vote` took the ticket and cast in one run, so the community and the ballot box
    could pair them by their clocks. `pnm elections ticket` is now its own step; `vote` with no
    ticket held takes one and stops unless given `--now`.

- **vta**: Did:scid:vh:1 identities, create/1.2, and VTA/VTC presentation config ([#2257](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2257))

* feat(vta-sdk): did:scid:vh:1 identity rules and did:scid secret kids (VTI-KEY-160 to VTI-KEY-164)

- **vta**: Operation budgets for Trust Task work (VTI-TRN-029) ([#2264](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2264))

* feat(vta)!: operation budgets for Trust Task work (VTI-TRN-029)

  A VTA offered more Trust Task work than it can serve stops answering in
  time; on a TEE appliance health checks then fail and the watchdog restarts
  the enclave. Three budgets now bound that work, each unset by default:

  - operation_rate_limit_per_sec (+ _burst): the whole appliance, shared by
    REST, DIDComm and TSP.
  - operation_rate_limit_per_subject_per_sec: each client with standing, by
    its DID, charged before the appliance budget.
  - operation_rate_limit_unauthenticated_per_sec: DIDComm / TSP senders
    without an ACL entry (login steps, public tasks, counterparties,
    approvers, refusals), apart from the clients' budget. Past it there is no
    reply, so a flood cannot cost a signature per message.

  A task is charged its weight in signs (vault release 2, DID create and
  delete 10, others 1), after authentication and before it runs. REST
  answers 429 with x-rate-limit-source: vta and scope operations or
  operations-subject; DIDComm and TSP a signed, retryable unavailable with
  retryAfter. A refused document is not recorded (VTI-OPS-026), so a resend
  is a retry.

  The keys are config and tenant-overlay only, never config/patch, so a TEE
  enclave restart keeps them. A zero is refused at load. pnm and cnm explain
  operations and operations-subject refusals.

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

- **voting**: Pnm elections trustee, vta/pcs/trustee/read, end-to-end tests over a mediator, and the voting service guide ([#2248](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2248))

* feat(voting): pnm elections trustee {status,step} — a trustee runs its round from the command line; vta/pcs/trustee/read (trust-tasks-tf #855)

  Nothing drove a trustee's part in a sealed or tallied-encrypted election: the VTA served every
  step, but no client carried them, and on a private board a trustee's client could not even read
  the election — the trustee tasks take its manifest, and the reads are answered only to a party
  signing as a trustee, whose key the VTA holds.

  - vta/pcs/trustee/read: the VTA signs voting/trustees/status or voting/election/show as the
    trustee, addressed to the ballot box, and nothing else. pcsTrustee; RetrySafe; not audited
    (it keeps nothing), as voter/read is not.
  - The ballot box answers voting/election/show to every trustee the manifest names on any board.
  - pnm elections trustee step <id> [--watch]: reads both, then takes every step the ceremony needs
    of this trustee now — enrol, deal, confirm (with any justifications), answer complaints against
    its dealing, keep its key share, decrypt after close — carrying each signed document to the
    ballot box's HTTPS door. Idempotent; --watch repeats every 30 s until the result is out.
    `status` shows where the ceremony stands.
  - Temporary [patch.crates-io] onto #855's branch until it is released.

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

- **pnm**: Collect a room's renewal — pnm rooms offers renew, and renewals listed from vtc/rooms/offers/list/0.3 ([#2234](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2234))

A community renews the room admissions a group's binding gave its members, and
  lists the renewals in `vtc/rooms/offers/list/0.3` (trust-tasks-tf #843). Until a
  surface collects one, the member's admission lapses at its old expiry. `pnm` is
  now such a surface.

  - `pnm rooms offers list` asks for 0.3, completed with `rooms/keys/act/0.6`, and
    prints each renewal with the command that collects it. A VTA or VTC that does
    not serve 0.3 is read at 0.2 (act 0.4), then 0.1 (act 0.3), as before; those
    carry no renewals.
  - `pnm rooms offers renew --room …` stores the renewal's membership and authority
    in the member's VTA in place of the ones they renew (list 0.3 surface items
    1–3). Each existing entry is found with `vault/credentials/query` by the room
    as issuer, then the one whose subject is the member, and the renewal is
    received under that handle. A key holder holding two authorities from one room
    acts with neither, so more than one candidate is refused with the fix. Storing
    a renewal again is harmless, so any surface may collect it first.

- **vta**: Rooms/keys/act/0.6 — completes vtc/rooms/offers/list/0.3, so a member collects the renewals of the rooms they hold ([#2226](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2226))

* build: trust-tasks-rs 0.32.6, which carries vtc/rooms/offers/list/0.3 and rooms/keys/act/0.6 (trust-tasks-tf #843)

- **rooms**: Rooms/owner/group/add 0.3 and renew 0.2 settle a pending removal like remove 0.3 (trust-tasks-tf #824) ([#2197](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2197))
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



### Fixed

- **voting**: Trustees and voters act only on signed steps, the community authorizes decryption, the key needs t dealers, ballots bind their tag ([#2254](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2254))

* chore(deps)!: trust-tasks-rs 0.33, affinidi-messaging-sdk 0.38, affinidi-tdk 0.29 and the mediator 0.44 crates; an mdoc presentation binds the OpenID4VP 1.0 handover

  The release train behind trust-tasks-rs 0.33 (affinidi-tdk-rs #963, affinidi-messaging-mediator
  #25). These versions move together because the messaging SDK's public API carries
  `trust_tasks_rs` types, so the workspace takes them in one step:
  - trust-tasks-rs 0.33.1, which carries the voting hardening specifications of trust-tasks-tf
    #860;
  - the trust-tasks-* transport crates at 0.33;
  - affinidi-messaging-sdk 0.38;
  - affinidi-tdk 0.29;
  - affinidi-messaging-mediator-{admin,tui} and affinidi-messaging-test-mediator 0.44.

  affinidi-tdk 0.29 re-exports affinidi-mdoc 0.4 (affinidi-tdk-rs #961), which implements
  OpenID4VP 1.0 Final's mdoc handover (Appendix B.2.6.1): `[client_id, nonce, jwk_thumbprint,
  response_uri]`. That replaces ISO 18013-7's `mdocGeneratedNonce`. A DeviceAuth signed over the
  old handover verifies at no 1.0 verifier, so the holder's `Oid4vpSession` changes shape:

  - **Breaking (vta-sdk):** `mdoc_generated_nonce` is removed. In its place is an optional
    `jwk_thumbprint`, the base64url SHA-256 thumbprint (RFC 7638) of the key the verifier
    encrypts its `direct_post.jwt` response to. It is absent for an unencrypted response, which
    the handover encodes as CBOR `null`. The field has no specification of its own and nothing in
    the workspace sent it.
  - A new test checks that the DeviceAuth verifies against exactly that transcript, and against
    none without the thumbprint or with another nonce.

  The test mediator 0.44 still asks for affinidi-tdk 0.28, so dev builds hold that copy beside
  0.29. Both share one messaging SDK and one trust-tasks-rs, and nothing passes a type between
  them.



## [0.45.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.44.0...vta-cli-common-v0.45.0) — 2026-10-18


### Added

- **rooms**: Rooms/owner/register 0.2 and group/remove 0.3 — a room's revocation list is reported and redelivered, and a refused redelivery never loses a withdrawal (trust-tasks-tf #821) ([#2191](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2191))

* feat(rooms)!: rooms/owner/register 0.2 and group/remove 0.3 — a room's revocation list is reported and redelivered, and a refused redelivery never loses a withdrawal (trust-tasks-tf #821)

  Implements trust-tasks-tf #821 on trust-tasks-rs 0.32.

  rooms/owner/register/0.2
  - A registration the host accepted answers success whatever became of the
    room's revocation list, with `revocation {head, status, code?}`: `inForce`
    only when the host answered with that list's head, `refused` with the host's
    code, `pending` otherwise (item 3). `hostUnreachable` / `hostRefused` report
    the registration alone, now mapped from the host's answer (they were bare
    task failures before, at 0.1 too; the census baseline loses both rows).
  - The outstanding delivery (room, host, sequence, and the persona whose `admin`
    grant delivers it) is retained durably *before* the delivery is attempted, so
    a process dying mid-delivery leaves it for the sweeper.
  - `trust_tasks::room_list_delivery` is the single retry owner (item 4): every
    30 s it attempts what is due, as that persona under authority confined to the
    persona key's own context, delivering the latest list held; capped
    exponential backoff (30 s .. 1 h) with full jitter; `inForce` and `refused`
    both end it, and a refused list is never delivered again (item 5). `stale`
    with no later list of this agent's own is logged at warn with
    `security_alert` as possible key equivocation. Remote first: the record is
    dropped only after the host's answer. Any delivery that reaches the host
    (revoke, a removal) settles it; a revoke the host refuses ends it.
  - 0.1 is still served as before: a failed delivery is refused with a message
    saying the room is registered and naming `pnm rooms owner revoke`.

  rooms/owner/group/remove/0.3
  - Item 8.2, by refusal code, when a pending removal's list is refused on
    redelivery: `listInvalid` / `entryNotPermitted` / `sequenceConflict` discard
    the whole removal (the list only while it is still the one held;
    `sequenceConflict` surfaced as equivocation); `stale` with a later held list
    delivers that list and confirms the withdrawal through it; anything else
    discards the advance and keeps the list. Whatever is discarded, the request
    is refused and does none of its own work: `earlierRemovalRefused`
    `{member, code, listKept}` at 0.3; `hostRefused` with the same details at
    add / renew / remove 0.1.
  - The settle path is shared, so this fixes every version: 0.2 used to discard
    the list on any refusal and carry on, losing an entry a host may enforce.
    0.2 has no `earlierRemovalRefused`, so it answers its closest declared code,
    `hostRefused` at `stage: revocation` (details closed to `{stage, code}`),
    with the earlier member and whether the list was kept in the message.
  - An unanswered epoch query while settling now carries `details.stage:
    advance` at 0.2/0.3, which their schema requires.

  Clients
  - SDK: `room_owner_register` asks 0.2 and falls back to 0.1 on
    `unsupportedType`/`unsupportedVersion`, returning 0.2's response;
    `room_group_remove_v0_3` asks 0.3 and falls back to 0.2. Both new URIs are
    classified in `retry_safety` (RetrySafe / Keyed) and in the budget set.
  - pnm: `rooms owner register` says plainly when the list is not in force and
    prints the `pnm rooms owner revoke` fix (never re-register);
    `rooms owner group-remove` uses 0.3 and explains `earlierRemovalRefused`.
  - VTC: community `members/remove` and the departure worker ask
    `group/remove/0.3`, falling back to 0.2; an `earlierRemovalRefused` is
    surfaced to the administrator as `keyHolderRefused` saying what to do.

  trust-tasks-rs 0.32 breaks handled
  - `SealedRecord` gains `version` ([#816](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/816)): `pnm rooms file get` now opens and
    verifies at `sealed.version`, which the previous release could not read.
  - The device `Capability` enum gains `sign-document` ([#819](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/819)): this VTA neither
    grants nor serves it; mapping goes through serde, so nothing else moves.



## [0.44.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.43.0...vta-cli-common-v0.44.0) — 2026-10-18


### Added

- **rooms**: Every surface shows a member the same community rooms, and finishes an acceptance any other began ([#2186](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2186))

* feat(rooms): every surface shows a member the same community rooms, and finishes an acceptance any other began

  A member reaches their community from several surfaces — the member portal
  through their wallet, pnm, OpenVTC — and each kept no shared view: offers/list
  drops an accepted offer after seven days, so a room accepted in one surface
  was invisible to the others after that, and an acceptance one surface began
  could be finished by no other (its mint replaced the private half the kept
  Welcome is sealed to, and the community answered alreadyAccepted).

  VTC
  - vtc/rooms/memberships/list/0.1: the community's own record of the signer's
    admissions to the rooms it owns — offered, admitted, removed; never a
    withdrawn offer, never a credential — with repeatAcceptUntil while a sealed
    admission's Welcome is kept. Answers only an active member, for themself.

  VTA
  - rooms/keys/key-package/0.2: returns the outstanding KeyPackage for the same
    room, member and invitation (alreadyMinted: true, original expiresAt), and
    mints only otherwise; serialised so concurrent requests get the same one.
    RetrySafe, where 0.1 is Keyed.
  - rooms/keys/welcome/0.1: a Welcome under a spent invitation, for the member
    who joined with it, is alreadyJoined (welcome/0.1's rule) rather than
    "invitation already used" — so a surface finishing another's acceptance
    reads it as success.
  - rooms/keys/act/0.5: 0.4 ([#2183](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2183)), and vtc/rooms/memberships/list/0.1 —
    COMMUNITY_TYPES, 0.4's OFFER_TYPES_0_4 and memberships/list. 0.3 and 0.4
    refuse memberships/list (their schemas' type pattern); an acceptance's
    KeyPackage may come from key-package 0.1 or 0.2.

  SDK / pnm
  - VtaClient::room_key_package_v0_2, room_act_community (act 0.5, then 0.4 and
    0.3 for the offer types an older VTA completes), unsigned_community_request,
    is_community_type.
  - pnm rooms memberships: the community's record beside the VTA's custody, as
    every surface shows it. pnm rooms offers accept checks custody first, asks
    for the KeyPackage at 0.2 (0.1 against an older VTA), and reads
    alreadyJoined as joined.

  pnm's offer steps keep #2183's OfferStepError and offers/list 0.2 to 0.1
  fallback, now through room_act_community.

  trust-tasks-rs floor 0.31.16.

- **rooms**: Rooms/keys/act 0.4 — a member reads each offered room's description (vtc/rooms/offers/list 0.2) ([#2183](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2183))

Serve `rooms/keys/act/0.4` (trust-tasks-tf #810) beside 0.3, 0.2 and 0.1.

  - VTA: 0.4's offer row adds `vtc/rooms/offers/list/0.2` beside `0.1`, on
    the same terms — no presentation, `issuer` required and resolved without
    a room credential (recipient item 2b). `room_act::OFFER_TYPES` stays
    0.3's closed table; `OFFER_TYPES_0_4` is 0.4's, and `ActVersion::
    completes_offer` picks by the version asked, so a 0.3 request wrapping
    list 0.2 is still refused `typeNotActable` (0.3 recipient item 1).
    Dispatch, policy-gate subject (`/document/issuer`), conformance witness
    and `RetrySafe` classification as for 0.3.
  - SDK (breaking): `TASK_ROOMS_KEYS_ACT_0_4`; `room_act` and
    `unsigned_room_request` take and return the 0.4 generated types. A room
    request is asked at 0.4 → 0.3 → 0.2 → 0.1, list/accept 0.1 at 0.4 → 0.3,
    and list 0.2 at 0.4 only (`UnsupportedTaskType` otherwise).
    `is_offer_type` includes list 0.2.
  - pnm: `rooms offers list` asks list 0.2 through act 0.4 and prints each
    room's description on an `about:` line, every control character replaced.
    It falls back to list 0.1 (act 0.3 when the VTA lacks 0.4) when either
    the member's VTA or the community answers `unsupportedType` /
    `unsupportedVersion` — each party's refusal is kept apart
    (`OfferStepError`). `accept` reads the offer the same way.
  - Member portal: the offers card shows the description the wallet carries
    (`PageOffer.description`), as text, bounded to the schema's 1000.
  - Docs: community-rooms (the description gap closes; what remains is an
    older VTA or VTC), the quickstart, data-rooms, the files design note.
  - trust-tasks-rs floor 0.31.15 (the act 0.4 and offers/list 0.2 generated types).

- **rooms**: Rooms/owner/revoke and group/remove 0.2 — the owner's VTA withdraws a member at the host before it advances ([#2174](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2174))

The key-holder half of trust-tasks-tf #804. Only the room signs a revocation
  list, and the owner's VTA holds the room's key, so the VTA is where lists are
  made.

  - The list is kept with the room's key: `room_groups` (backed up, encrypted),
    `room-revocations/<roomId>`, one per room whatever persona signs. Building
    and signing a room's next list is serialized per room (owner/revoke item 3),
    signed as the room through `RoomKeySigner` — the gated oracle that mints the
    room's credentials, `ProtocolDefined` — and kept and persisted before it is
    delivered anywhere (item 4).
  - `rooms/owner/revoke/0.1`: roomSubject, noSigningKey, noAuthority, noList
    before anything is signed (item 1); the tier from registration or
    `rooms/info` when a withdrawal names anyone (entryNotPermitted on private,
    tierUnknown otherwise; item 2); `revokedAt` stamped at signing; delivered to
    every host with `rooms/revocations/put` presenting the owner persona's
    `admin`, each outcome reported (`accepted` only when the host answered with
    this list's head; item 5). A success whatever the deliveries (item 6); a
    `stale` answer is surfaced as a security signal. Before signing it asks each
    host for its list and adopts a later one the room signed (verified under the
    room's own key and a method under the room's DID) — recovery for a key
    holder restored from an old backup.
  - `rooms/owner/group/remove/0.2`: signingKeyId required, `mirrors`, `until`;
    refuses a private room (privateRoom). The commit, link and the signed list
    are retained as the room's pending advance before anything is sent (item 5);
    the list goes to the host first and nothing advances until it is accepted
    (item 6: a refused list discards the whole removal, list included, rolling
    the held list back only while nothing was built on it); then the advance (a
    refused advance keeps the withdrawal); then the mirrors (`mirrorsPending`).
    A later request settles a pending removal by delivering its list again first
    (item 8). `hostUnreachable`/`hostRefused` carry `details.stage`.
  - `rooms/owner/register` records the room's tier and delivers the list it
    holds to the host before answering, so a room moving hosts arrives with its
    withdrawals.
  - SDK: `room_group_remove_v0_2`, `room_owner_revoke`; both `Keyed` in
    `retry_safety`, in the budget's host-reaching set and the MCP guard as
    Sensitive. `room_group_remove` stays 0.1.
  - pnm: `rooms owner group-remove --signing-key` asks 0.2 and falls back to
    0.1 only on `privateRoom` — the one case the specification hands to 0.1;
    without `--signing-key` it is 0.1 and says the credentials stay valid.
    `rooms owner revoke --host … [--subject|--credential|--reset]` (no
    withdrawal re-delivers).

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

- **rooms**: A member's own private name, description, notes and tags for each room they hold ([#2167](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2167))

* build(deps): trust-tasks-rs 0.31.14 — rooms/keys/label/0.1 and rooms/keys/list/0.2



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

- **rooms**: Say whose each rooms/keys/list entry is, and let a client name the member a custody task acts as ([#2161](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2161))

One VTA can hold two members of one room: an administrator whose VTA is also
  the community's holds the community's own place in a room the community owns
  and their own membership in it. rooms/keys/list then returned the room twice
  with nothing saying whose each entry was, and every custody task refused as
  ambiguous ("act from the context of the one you mean") — which a client whose
  session acts in both contexts cannot do. The wallet and the member portal hit
  both in a live test: the room listed twice, and sharing it with the portal
  refused as rooms/keys/act:principalAmbiguous.

  - rooms/keys/list: one entry per (room, member) as before, and
    ext["org.openvtc.rooms"].held, index for index with rooms: the member
    (persona DID), the trust context its key lives in, and the actions the
    room's grant to it confers. The specification's entry has no member of its
    own and forbids extra members, so it rides in ext.
  - read, browse, backfill, open, seal 0.1, file-key, commit and chain take
    ext["org.openvtc.rooms"].member, naming the persona to act as. It only
    narrows: a persona the caller may not act as answers as "no group state",
    the same as one nobody here holds. Naming none keeps the refusal for two
    (rooms/keys/read/0.1: "acts as the one its caller acts as, and refuses
    rather than choose"); rooms/keys/act keeps taking the member as issuer
    (act 0.3 recipient item 2).
  - pnm rooms keys list prints the member of each entry.
  - Member portal: Share rooms passes the signed-in member to the wallet
    (choose({ hostDid, member })), which only picks among the identities it
    holds for this community; each shared room says whom it is shared as; a
    wallet refusal for a room held as two identities is explained in plain words.



## [0.43.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.42.0...vta-cli-common-v0.43.0) — 2026-10-16


### Added

- **rooms**: Rooms/keys/act 0.3 — a member takes up a community's offer as themself, with only a KeyPackage their VTA minted ([#2148](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2148))

Serve `rooms/keys/act/0.3` (trust-tasks-tf #797) beside 0.2 and 0.1.

  - The table gains `vtc/rooms/offers/list/0.1` and
    `vtc/rooms/offers/accept/0.1`, with no presentation inserted
    (`room_act::OFFER_TYPES`, apart from the 0.1/0.2 host-bound table;
    0.1 and 0.2 still refuse them by schema).
  - Recipient item 2b: for the offer types `issuer` is required
    (`principalAmbiguous` without it, never picked for the caller), and the
    VTA acts as it only where it holds a key that DID lists for
    `authentication` and the caller may act as it (`issuerNotPrincipal`).
    No room credential is asked for.
  - Recipient item 10 (security): an acceptance's `keyPackage` is completed
    only when this VTA minted it with `rooms/keys/key-package` for that room
    and member and still holds its unused, unexpired private half —
    compared by KeyPackageRef (`room_groups::holds_key_package`), never by
    the leaf credential — else `keyPackageNotHeld`. The existing per-member
    pending-KeyPackage row is the record: a Welcome consumes it (used), its
    `expiresAt` bounds it. Completing an acceptance does not consume it, so
    a retry after a lost answer is the identical acceptance and is answered
    with the same Welcome (rooms/owner/group/add 0.2 item 8).
  - Policy and audit subject is the member, as at 0.2.

- **rooms**: Rooms/keys file-key, open and act 0.2 — removed, beyondChain, and the member as act's subject ([#2145](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2145))

trust-tasks-rs 0.31.10 (trust-tasks-tf #786, #787, released in #788) publishes
  rooms/keys/file-key/0.2, rooms/keys/open/0.2 and rooms/keys/act/0.2. The
  workspace floor moves to 0.31.10.

  VTA (served beside 0.1, whose behaviour is unchanged):

  - file-key 0.2: a file sealed at or after the member's removal is
    `unknownEpoch` with `{reason: removed, removedAtEpoch}` (oracle item 4 —
    an oracle that knows of the removal MUST NOT answer `notDelivered`). 0.1's
    closed details schema has no `removed`, so 0.1 still answers
    `notDelivered` with the removal in its message.
  - open 0.2: `unknownEpoch` carries the declared closed details. An older
    epoch the retained chain does not reach is `{reason: beyondChain,
    earliestEpoch}`; 0.1 still answers it as a bare validation failure.
    `room_groups::OpenError` gains `BeyondChain` (the enum is
    `#[non_exhaustive]`).
  - act 0.2: `subjectPath` is `/document/issuer`. The policy gate evaluates
    act 0.2 against the member — `issuer`, or where it is absent the one member
    of the room the caller may act as (`room_act::act_subject`) — never against
    no subject. The 0.2 audit row names the member as its target, with the type
    and room in its detail; a 0.1 row still names the room. Recipient item 2a
    (a room-less type is completed only as its `issuer`; absent is
    `principalAmbiguous`, never a member picked here) was already this VTA's
    behaviour and is now tested at 0.2.
  - Dispatch, conformance witnesses, and `vta_sdk::retry_safety`
    (open/file-key ReadOnly, act RetrySafe) for the three new URIs.



### Fixed

- **rooms**: Say a removed member's file key is a removal, and keep NoMatchingProtocol typed ([#2135](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2135))

Three rough edges from the end-to-end data-rooms run.

  FileKeyError gains Removed and becomes #[non_exhaustive] (breaking for
  vta-service). file_key now reads the room-removed row exactly as
  open_record_detailed does, so a file sealed at or after the member's
  removal is Removed rather than NotDelivered. On the wire it stays
  rooms/keys/file-key:unknownEpoch with reason notDelivered: the spec's
  detailsSchema for that code is closed (reason in {notDelivered,
  beyondChain}, additionalProperties false), so there is no `removed` to
  send until the specification declares one. The message says it was a
  removal, and `pnm rooms file get` now prints the same remedies a record
  refusal prints (catch up / backfill / removed), sharing one hint function.

  AppError gains NoMatchingProtocol(Box<vti_common::error::NoMatchingProtocol>)
  (peer, ours, theirs, note; boxed for clippy::result_large_err), breaking
  for vti-common. Outbound::pick_transport returned AppError::Validation,
  which the Trust Task spine renders as malformedRequest: the producer was
  told its document was wrong and lost both transport sets. It is now
  taskFailed (SPEC 8.3 defines no transport code, and the peer is not
  unavailable), not retryable, with details.reason no_matching_protocol
  plus counterpartyDid/ours/theirs; REST renders 502 with the same members.
  The SDK maps both back to VtaError::NoMatchingProtocol and the CLI prints
  which side can add which service.



## [0.42.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.41.0...vta-cli-common-v0.42.0) — 2026-10-15


### Added

- **vta**: External/credentials/issue 0.3 — responseTooLarge, sized before the rate, and the VTC splits ([#2127](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2127))

* build(deps): trust-tasks-rs 0.31.8 — external/credentials/issue 0.3 (trust-tasks-tf #781)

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

- **rooms**: Act as the member's persona — rooms/keys/act, seal 0.2, and read/browse/backfill as the principal ([#2107](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2107))

Implements the member-acts-as-persona half of trustoverip/dtgwg-trust-tasks-tf#771
  (trust-tasks-rs 0.31.3, now the workspace floor).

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

- **sdk**: Keep a Trust Task rejection's code and details ([#1952](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1952)) ([#2093](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2093))

* feat(sdk)!: keep a Trust Task rejection's code and details ([#1952](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1952))

  A rejection no other variant covers now arrives as
  `VtaError::Rejected { code, message, details }` instead of
  `Protocol("trust task failed [code]: message")`. The code was only in a
  sentence and `details` was dropped, so callers string-matched codes and lost
  data the VTA sent: `persona/profile/delete:bound`'s `details.personaDids`,
  a `versionConflict`'s `details.currentVersion`.

  `Display` is unchanged, so logs, CLI output and anything reading the text
  see the same string. New helpers `rejection_code()` / `rejection_details()`.

- **vta**: Rooms/owner/group/remove — remove a member from a sealed room's group from the owner's agent ([#2090](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2090))

The VTA now serves `rooms/owner/group/remove/0.1`, the mirror of
  `rooms/owner/group/add`, on the same remote-first machinery:

  - Item 1: `noGroup`, `notMember` and `ownLeaf` (the key holder's own leaf;
    an owner leaving hands the room on with rooms/owner/transfer). `ownLeaf`
    is answered before any host is contacted. No `admin` grant is
    `noAuthority`, before anything is built.
  - Items 2-3: the commit removing the leaf and the epoch link are built on a
    copy (`vti_rooms::sealed::SealedRoom::remove_member`, which already existed)
    and retained durably as the room's pending advance before anything is sent.
  - Items 4-5: `rooms/epoch/mint` (epoch, link, commit, the owner's `admin`
    presentation, reason) goes to the host; only an accepted advance replaces
    the live group. A refusal discards the pending removal (`hostRefused`, or
    `epochConflict` with `details.hostEpoch` on `nonSequential`); an unknown
    outcome keeps it (`hostUnreachable`).
  - Item 6: the next add or remove asks the host its epoch (`rooms/info`) and
    applies (host at the pending epoch), discards (host at the previous one) or
    discards and refuses `epochConflict` (anywhere else).

  One pending-advance slot per room (item 3). `room_groups::PendingAdd` becomes
  `PendingAdvance { kind: Admission | Removal, welcome: Option<_>, .. }`, stored
  at `room-advance:<room>` and claimed with an atomic insert-if-absent, so a
  second advance cannot be retained over a first. The admission-only row
  `room-add:<room>` is still read (its JSON deserialises with `kind`
  defaulting to `Admission`), settled like any other, and cleared with the
  slot; it is never written. `forget` clears the slot too. add and remove
  share `HostCall::{settle_pending, admin_presentation, advance}`, each with
  its own task's error codes, so a pending admission found at a removal is
  settled first and vice versa.

- **vta**: Rooms/owner/group/{create,add} — found a sealed room's group and admit members from the owner's agent ([#2088](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2088))

* feat(vta): rooms/owner/group/{create,add} — found a sealed room's group and admit members from the owner's agent

  A sealed room (`attributed`, `private`) cannot be written to until its MLS
  group exists, and the owner's half of a group — founding it, admitting a
  member — was library code only. The VTA now serves both owner tasks
  (trust-tasks-tf #763):

  - `rooms/owner/group/create/0.1` founds the group with the owner as its only
    leaf, at room epoch 1, the epoch a host records at registration. The gate
    is the one issuing the room's credentials uses — control of its signing
    key — checked by a new `keys::require_key_nameable` that applies
    `sign_payload`'s scope, status, context and caller-key-filter gates
    without signing anything. A room this VTA already holds a group for is
    refused `alreadyExists`, never replaced.
  - `rooms/owner/group/add/0.1` admits a member's KeyPackage, remote first:
    the add is built on a copy and kept as a pending admission
    (`room-add:<room>` in `room_groups`, the advanced group snapshot with its
    link, commit and Welcome) beside the untouched live group; the room is
    advanced at its host with `rooms/epoch/mint` (link, commit, the owner's
    `admin` presentation); only an accepted advance replaces the live group.
    A refusal (`hostRefused`, or `epochConflict` on `nonSequential`) discards
    it. An unknown outcome (`hostUnreachable`) KEEPS it, and the next admission
    asks the host its epoch (`rooms/info`) and applies or discards it first —
    a key holder cannot process its own commit from the wire, so the pending
    group is the only way to follow a host that did advance. The Welcome is
    returned for delivery to the newcomer's key holder, never sent to the host.
    The KeyPackage must identify `member` (`keyPackageInvalid` otherwise); a
    member already in the group is `alreadyMember`; no `admin` grant in the
    vault is `noAuthority`, before anything is built.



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



## [0.41.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.40.0...vta-cli-common-v0.41.0) — 2026-10-13


### Added

- **pnm**: Pnm keys sign-csr — a certificate request for a key that stays in the VTA ([#1988](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1988)) ([#2058](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2058))

Wraps keys/sign-csr/0.1 ([#2057](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2057)) for the admin workstation: an EUDI verifier's access-certificate key can be certified without leaving the VTA, which is what custody B needs before the VTC signs request objects through it.

  Named flags (--country, --organization, --organization-identifier, --common-name, OU, ST, L, serialNumber, emailAddress; --dns/--uri/--email alternative names) become the subject in encoded order whatever order they are given in. As keys/sign-csr asks of a producer, the publicKey the VTA answers with is compared with the key's record before the PEM is written. vta-cli-common: CsrSubjectArgs, cmd_key_sign_csr.



## [0.40.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.39.0...vta-cli-common-v0.40.0) — 2026-10-12


### Added

- **services**: Complete DIDComm enable with a soft restart and a readiness wait ([#2045](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2045))

* feat(services): complete DIDComm enable with a soft restart and a readiness wait

  `services didcomm enable` published the DID document change but left the
  VTA without a running messaging runtime until the next manual restart. The
  operation now signals `ext["org.openvtc"].restarting` and performs a soft
  restart after the reply reaches the transport send boundary, and `pnm`
  waits for the restarted listener before returning.

  Also fixes a TEE fleet image that could not boot REST-only, by removing the
  baked `[messaging]` placeholder that pre-empted the tenant overlay's
  "materialize messaging only when a mediator_did is supplied" branch.



## [0.39.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.38.0...vta-cli-common-v0.39.0) — 2026-10-11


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



## [0.38.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.37.0...vta-cli-common-v0.38.0) — 2026-10-11


### Added

- **rooms**: Room files — file keys, STREAM sealing and rooms/keys/file-key ([#2017](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2017))

* feat(rooms): file keys, STREAM sealing and blob manifests in vti-rooms

  Adds vti_rooms::files, the construction rooms/_shared/0.1/blobs.schema.json FileManifest specifies (trust-tasks-tf #739): a per-file key, HKDF-SHA256 over the epoch storage key salted with the fileId and bound to the room and epoch; ChaCha20-Poly1305 STREAM segments whose nonce counts and whose associated data carries the final flag, so truncation, reordering and splicing fail to authenticate; one sealed segment per transfer chunk; the blob manifest and its BlobRef (sha2-256 over JCS); Padmé padding; and streaming sealer and opener that refuse a file whose plaintext digest is not the one its author signed. The manifest and digests build without the mls feature so a host can check them; the keyed half is behind mls with the rest of the member half. SealedRoom gains file_key_for_seal and file_key_for_open, walking the epoch chain as open_record does. Test vectors in vti-rooms/tests/fixtures/file-vectors.json.

- **vta**: External accounts — short-lived provider credentials with no inbound surface ([#2016](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2016))

* feat(vta): external-accounts capabilities and keyspaces

  Adds the two capabilities the external/* family (trust-tasks-tf #740) gates on: external-accounts-manage, derived by admin alone, and external-auth-use, derived by every role that holds sign (the account's binding, not the role, bounds a consumer). Both are non-additive members of the non-exhaustive Capability enum.

  Registers two keyspaces: external_accounts (settings, bindings, state) in BACKED_UP, and external_secrets (wrapped provider secrets) in EXCLUDED_FROM_BACKUP, so a portable password-protected backup is never a way to take a provider secret away. DID deletion: an account's binding names its consumer, so external_accounts blocks; external_secrets is unrelated.

  The device-binding Capability registry (device/_shared 0.2) does not list the two yet, so device listings carry them under ext until it does.



## [0.37.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.36.0...vta-cli-common-v0.37.0) — 2026-10-06


## [0.36.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.35.0...vta-cli-common-v0.36.0) — 2026-10-06


## [0.35.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.34.0...vta-cli-common-v0.35.0) — 2026-10-05


## [0.34.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.33.0...vta-cli-common-v0.34.0) — 2026-10-04


## [0.33.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.32.1...vta-cli-common-v0.33.0) — 2026-10-02


## [0.32.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.32.0...vta-cli-common-v0.32.1) — 2026-10-02


## [0.32.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.31.0...vta-cli-common-v0.32.0) — 2026-10-02


## [0.31.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.30.0...vta-cli-common-v0.31.0) — 2026-10-01


### Added

- Serve vta/webvh/dids/create/1.1, whose response states `serverless` (VTI-20) ([#1886](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1886))

A serverless did:webvh exists only in the VTA until the caller serves its
  first log entry. create/1.0 said so only by leaving out `serverId`, so a
  client could infer it but not be told. The Keyring report met a persona
  minted on a VTA with no hosting server get through whoami, contexts, mint
  and key borrow, then fail resolving a document nobody published, with an
  error naming the persona rather than the cause.

  create/1.1 (dtgwg-trust-tasks-tf#702, trust-tasks-rs 0.25.4) REQUIRES
  `serverless` in its response. The VTA serves both. 1.1 states it. 1.0 is
  answered in 1.0's shape, whose response refuses unknown members.
  VtaClient::create_did_webvh sends 1.1. CreateDidWebvhResultBody gains
  `serverless: Option<bool>` (None from a 1.0 answer or a bundle written
  before 1.1) and `is_serverless()`, which falls back to an absent
  `server_id`. `pnm did-mgmt dids create` reads it: the summary says
  "Hosting: serverless" and the hosting guidance keys off it.

  The VTA already refuses a create that names neither `serverId` nor `url`,
  so a serverless mint is always one the caller asked for. Choosing it when no
  hosting server is registered is a client decision.

  trust-tasks-rs floor 0.25.4.



## [0.30.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.29.0...vta-cli-common-v0.30.0) — 2026-10-01


## [0.29.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.28.0...vta-cli-common-v0.29.0) — 2026-10-01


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



## [0.28.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.27.0...vta-cli-common-v0.28.0) — 2026-09-30


## [0.27.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.26.1...vta-cli-common-v0.27.0) — 2026-09-30


### Added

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

- **vta**: Provision mediator ACL during DIDComm enable and update ([#1843](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1843))


## [0.26.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.26.0...vta-cli-common-v0.26.1) — 2026-09-27


## [0.26.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.25.0...vta-cli-common-v0.26.0) — 2026-09-27


### Added

- **vta**: Health, restore status, session revoke and the wrapping key are Trust Tasks ([#1790](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1790))

* feat(vta)!: health, restore status, session revoke and the wrapping key are Trust Tasks

  Four REST routes become spine-dispatched, signed Trust Tasks reachable over
  TSP, DIDComm and HTTPS (`/trust-tasks`), from trust-tasks-rs 0.23.6, and the
  routes are removed rather than deprecated.

  vta/health/details/0.1 (replaces GET /health/details)
  - Public: in `vta_sdk::trust_tasks::PUBLIC_URIS`, so an anonymous HTTPS caller
    (on the unauthenticated limiter) and a DIDComm/TSP sender the ACL does not
    know are answered; request proof optional, response signed.
  - Returns only the fixed non-identifying flags the schema admits: status,
    mediatorUrl/mediatorDid, teeStatus (as vta/attestation/status answers it,
    `sev_snp` spelled `sev-snp`, absent without a provider), sealed,
    storageEncrypted, tspEnabled. The same answer for every asker; never the
    software version or the restore record.

  vta/restore/status/0.1 (the version and restore half of GET /health/details)
  - Administrators of the VTA only (any admin, scoped or not, read from the ACL
    now rather than the token); anyone else is `permissionDenied` before any
    restore state is read. Request proof required, response signed.
  - Answers `version`, `restored`, and the VTI-VTA-051 `restore` record from
    `keys ▸ restore:provenance` exactly when restored. The SDK refuses a reply in
    which the two disagree. `pnm health` gains a Deployment section showing both
    tasks' answers.

  auth/revoke-session/0.2 (replaces GET /auth/sessions, DELETE
  /auth/sessions/{id}, DELETE /auth/sessions?did=)
  - Adds the `subject` form and implements `all: true` (0.1 refused it). A caller
    may end another subject's sessions exactly when it could remove that
    subject's ACL entry (VTI-SES-043, VTI-ACL-050, `may_manage_subject`); outside
    that, `permissionDenied`, decided before the subject's sessions are read and
    identical whether or not the subject exists. A named session outside the
    caller's authority is answered as a missing one (`revokedCount: 0`).
  - The payload is checked against its schema and the one-form rule is enforced
    in the handler on the validated JSON, not left to the generated type: two
    forms, none, or `all: false` are `malformedRequest`.
  - Every revocation and refusal is audited with caller and subject; `reason`
    goes to the audit detail.
  - 0.1 is no longer served (every 0.1 payload is a valid 0.2 payload);
    vta-mobile-core's builders move to 0.2. The hand-written
    `RevokeSessionRequest`/`RevokeSessionResponse` are deleted in favour of the
    generated types. Listing another subject's sessions has no replacement: no
    published task enumerates them.

  keys/import-wrapping-key/0.1 (replaces GET /keys/import/wrapping-key)
  - The wrapping key is now an Ed25519 keypair returned as a `did:key`, with
    `keyId` and `expiresAt`; only its X25519 counterpart is kept, in memory,
    single-use, 60 seconds. Admin only, as keys/import. Response signed.
  - `VtaClient::get_wrapping_key` returns the generated response and always
    verifies the reply's proof (a client with no identity is refused, and
    `trusting_unsigned_replies` does not apply to this task). `pnm keys import`
    seals to the did:key's X25519. The sealed path over HTTPS works through the
    task; the cleartext carrier stays refused there.

- **cli**: Make pnm usable from a script ([#1753](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1753))

* feat(cli)!: pipe gets json, terminal gets table

- **services**: Service management is Trust Tasks only, over any transport ([#1782](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1782))

* feat(services)!: service management is Trust Tasks only, over any transport

  `pnm services …` (and every SDK caller) reached the VTA's service management
  through bespoke REST routes — twenty `/services/*` plus `/mediators/*` — via
  `VtaClient::rpc`, whose DIDComm and TSP arms answered `UnsupportedTransport`.
  So the whole surface worked only over REST, although the VTA already served the
  `vta/services/*` Trust Tasks. Under the rule that every remote API is a
  spine-dispatched Trust Task reachable over TSP, DIDComm and HTTPS, the SDK now
  dispatches the tasks and the REST routes are removed.

  Spec gaps closed first (trustoverip/dtgwg-trust-tasks-tf#656, trust-tasks-rs
  0.23.3):
  - `vta/services/report/0.1` — the mediator-attribution report had no task.
    Operator-only, request proof REQUIRED: it is a contact log of other parties'
    DIDs. Served from the telemetry sink; `since` after `until` is the declared
    `invalidWindow`.
  - `vta/services/update/1.1` — adds `drainTtlSecs` for the mediated transports.
    The REST route and `pnm services didcomm update --drain-ttl` carried an
    operator-chosen drain; 1.0 could not, so moving to the task would have
    silently dropped it. The handler honours it for DIDComm, raising a value
    below the 1h floor to the floor over a request that arrived through the
    mediator being replaced (the spec's MUST), refuses it for rest/webauthn, and
    reports no `drainUntil` for tsp — this VTA has one mediator connection, which
    a TSP update does not tear down, so there is nothing to drain.

  SDK
  - Every `services` method keeps its signature and return type, builds the spec
    payload, dispatches over `rpc_tt`, and maps the generated response back.
    `enable_didcomm` is no longer REST-only: a REST-only VTA receives it over
    HTTPS on `/trust-tasks`. `didcomm_status` is `services/get`; the live
    websocket state is not published state (`GET /health/details` has it).
  - The producer census (`producer_payload_conformance`) now drives every
    services method through the loopback and validates each payload against the
    published schema; the wiremock REST-shape tests are gone with the routes.

  Removed (breaking)
  - `/services/*`, `/mediators/report`, `/mediators/drain/cancel` and their
    deprecation-registry entries; the REST-auth tests for them (the same
    super-admin gates are on the task handlers).
  - Responses lose two cosmetic fields the task does not carry (the mediator
    endpoint on enable/update); the CLI already printed them only when present.

  VTC
  - 0.23.3 publishes a generated `acl/revoke/0.1`, so the VTC's hand-written
    `RevokeRequest` / `AclRevokeResponse` (which the generated-wire-types census
    now names) are replaced by the generated payload on the spine and the
    generated response, wrapped as `vta_sdk::openapi::AclRevoke01Response`, on
    both the spine and `DELETE /v1/acl/{did}`. Behaviour is unchanged — the
    declared `subjectNotPresent` / `lastAuthorityProtected` codes and the session
    end on full removal. The console's `openapi.json` / `wire.ts` are regenerated
    for the schema's new name.

  Not closed here: `vta/services/rollback/1.0` has no drain member, so a DIDComm
  rollback that lands on a drain transition takes the default window; and
  per-transport mediators remain unbuilt, so advertising a TSP mediator the VTA is
  not connected to is still possible.



### Fixed

- **cli**: Pnm keys import works over DIDComm and TSP ([#1784](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1784))

`keys import` always fetched the VTA's wrapping key first, and that is a REST
  route (`GET /keys/import/wrapping-key`), so on a DIDComm or TSP client the
  command failed before it sent anything. The SDK's `import_key` already sends
  `keys/import/0.1` on every transport, and the VTA accepts the cleartext
  `privateKeyMultibase` carrier over a transport confidential end to end.

  The CLI now picks the carrier from the client's Trust Task transport: multibase
  over DIDComm and TSP, with no wrapping-key fetch; sealed to the wrapping key
  over REST, where the VTA refuses a cleartext key (unchanged). A wrapping-key
  Trust Task for HTTPS needs its own specification and is not part of this.



## [0.25.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.24.0...vta-cli-common-v0.25.0) — 2026-09-26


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



## [0.24.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.23.1...vta-cli-common-v0.24.0) — 2026-09-26


### Added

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



### Fixed

- **vta-service**: Close the key-material follow-ups from the export audit ([#1743](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1743))

* fix(vta-service): apply the key-export and sign capability checks on every transport

  The KeyExport capability was checked only by the keys/export-secret
  Trust-Task handler, so GET /keys/{id}/secret and DIDComm get-key-secret
  released private keys to an admin whose entry was narrowed without
  key-export. Capability::Sign was checked nowhere.

  Both checks now live in the operation layer (VTI-VTA-003, VTI-VTA-007):

  - get_key_secret requires key-export before any lookup, refuses a
    hop-by-hop channel (keys/export-secret/0.1 requires a channel
    confidential to the two parties), keeps the internal-key and
    non-exportable refusals, and writes the key.secret_export audit row
    durably before releasing the material, refusing if it cannot.
  - The Trust-Task binding (https, didcomm, tsp) is recorded at the three
    entry points and named in the export's audit channel.
  - vta/contexts/secrets and provision-integration use the same gate.
  - sign_payload requires sign for opaque caller bytes; derive-and-sign
    and derive-and-sign-document require sign.
  - The legacy REST and DIDComm key routes now consult the policy gate
    with the matching Trust-Task URI.
  - The TEE mnemonic export writes a durable audit row before release.

- **vta-service**: Require a document proof bound to the sender on every DIDComm and TSP trust task ([#1739](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1739))


## [0.23.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.23.0...vta-cli-common-v0.23.1) — 2026-09-24


### Added

- **pnm**: Show the VTA's DID as a QR code with `pnm vta qr` ([#1700](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1700))

`pnm vta qr` prints the active VTA's DID as a terminal QR code, for a
  phone (Keyring) to scan instead of retyping it. It runs offline: the DID
  comes from this machine's config, `--vta` picks which VTA, `--did <DID>`
  draws any other DID, and `--out <file.svg>` also writes the code as an SVG.

  The code carries the bare DID and nothing else, the same choice as the VTC
  landing page's `/v1/community/did-qr.svg` ([#1698](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1698)). A DID is already a URI
  (scheme `did`), so no `did://` or app-specific wrapper is added.

  The terminal code is drawn with half blocks and paints its own colours,
  black modules on a white ground, on every line. The terminal's default
  colours would draw it inverted on a dark theme, and many phone cameras
  refuse an inverted code. The four-module quiet zone is part of the output.

  The renderer lives in `vta_cli_common::qr` (`terminal_lines`, `svg`) so
  `cnm` can use it too. A test unpacks the half blocks back into a module
  grid and checks it against the encoder's, module by module. `qrcode` is
  added with the `svg` feature only.



## [0.23.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.22.1...vta-cli-common-v0.23.0) — 2026-09-23


### Added

- **persona**: Worlds on the wire, and a narrow read of one attribute ([#1690](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1690))

Takes trust-tasks-rs 0.22, which has been unreachable since 0.21.21:
  affinidi-messaging-sdk required ^0.21.20 and `MediatorAcl` crosses that
  SDK's API, so a graph holding both versions failed to compile rather than
  merely carrying a duplicate. affinidi/affinidi-tdk-rs#885 moved the
  messaging crates; this takes the line they are now on. One
  `trust-tasks-rs`, one `affinidi-messaging-sdk`, one `affinidi-tdk`.

  **Worlds.** `persona/facet/*` is `persona/world/*`, `facetId` is
  `worldId`, and `correlation/analyze` takes a 1.1 for its three renamed
  members. `face` and `facet` shared a stem while naming different things —
  a projection of the pool, and an arrangement of those projections — and
  every UI had already resolved it by saying "world" on screen, which left
  the collision live for anyone reading both.

  The retired spellings stay routable for a release and answer in their own
  words: `facetId` for `worldId`, `facets` for `worlds`, `crossesFacets`
  for `crossesWorlds`. A document already issued against one still
  validates, and refusing it would break a caller for a rename that costs
  it nothing. The whole alias is marked for deletion in one commit.

  **`persona/attribute/get`.** Reading one value meant
  `persona/attribute/list` with a type prefix, filtered by the caller — so
  revealing one email address decrypted every email address the holder has,
  and the audit row recorded a listing of the pool rather than a decision
  about one fact. `PersonaStore::get_attribute` applies exactly what a
  listing applies: visibility, retention, credential re-derivation.
  `versionPurged` is distinct from `notFound` because the attribute is
  still there, and `retainedVersions` lets a holder see what purging would
  take away rather than deciding blind.

  Two latent defects, both found by the new tests:

  - `correlation/analyze/1.0` was already answering with 1.1's member
    names. Nothing noticed because 1.1 did not exist.
  - A world with no faces and no attributes serialised without `faceIds`
    and `attributeIds`, which its own response schema requires, so listing
    an empty one returned a 500. `skip_serializing_if` on a required
    member; no test had made an empty one.

  The `pf:` storage prefix is unchanged — it is an opaque key prefix, not
  the noun, and renaming it would orphan every world already stored.



## [0.22.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.22.0...vta-cli-common-v0.22.1) — 2026-09-23


### Added

- **cli**: Pnm reaches worlds and the claim-type registry ([#1663](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1663))

`persona/facet/{put,list,delete}` and `persona/claim-types/list` had no
  method on `VtaClient` at all, so `pnm` could not reach them even though
  both graphical clients do. The SDK gains the four, built from the
  generated specification types rather than hand-written bodies, and
  decoding their responses into the generated `Response` — a shape the
  specification does not describe is then an error at the call rather than
  a `None` three screens later.

  `pnm persona world {list,put,delete}` and `pnm persona claim-types`
  follow. Both id lists on a put replace: the specification is explicit
  that a member whose absence meant "keep" would make emptying a world
  impossible, so the CLI passes them through as given and says so.

  The colour is a ValueEnum whose mapping to the specification's tokens is
  written out rather than derived, pinned from both sides — `pnm-cli` does
  not depend on the generated types and `vta-cli-common` does not know the
  CLI's enum, so the pair of tests is what holds the wire value end to end.



## [0.22.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.21.0...vta-cli-common-v0.22.0) — 2026-09-22


### Added

- **persona**: Wear a face here without naming a persona DID ([#1654](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1654))

Implements trustoverip/dtgwg-trust-tasks-tf#589 (design note
  persona-context-first.md §9.7).

  binding/set takes an omitted `personaDid`, and profile/compose takes
  `wear: true`: the agent uses the persona the holder already uses in the
  context — the one DID with a binding record there, current or cleared —
  and names it in the response. None is refused (`noPersonaHere`),
  several are refused (`personaAmbiguous`, naming them), and compose
  refuses `wear` beside a `personaDid` (`wearAndPersona`). Neither task
  mints a persona: a DID has a lifecycle of its own, and a write that could
  half-create one would leave a published identity nobody holds.



## [0.21.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.20.1...vta-cli-common-v0.21.0) — 2026-09-22


### Added

- **persona**: Derived provenance, and endorsements as inventory ([#1639](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1639))

* feat(persona)!: derived provenance, and endorsements as inventory

  Implements trustoverip/dtgwg-trust-tasks-tf#582 (design note
  docs/05-design-notes/persona-context-first.md §5.7).

- **persona**: Where a face may be worn, where it is, and what it has done ([#1635](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1635))

Implements trustoverip/dtgwg-trust-tasks-tf#577 (design note
  docs/05-design-notes/persona-context-first.md §5.4, §9.6).

  Face reach. A pool face carries `reach` — FaceReach::Anywhere (default)
  or Only { context_ids } — an enum rather than a context list, so
  unrestricted and nowhere cannot be confused (#746/#769/#770).
  binding/set refuses a face outside its reach (`outsideReach`);
  profile/put refuses to narrow it past a context the face is worn in
  (`boundOutsideReach`, naming them). An omitted reach on profile/put keeps
  the face's current one: a client written before reach existed must not
  lift a restriction by saving an edit.

  persona/profile/usage — where a face is worn now, each binding's
  `until`, and the reach beside them.

  persona/profile/timeline — one face's history, oldest first: composed,
  worn, unworn, expired, disclosed, valueChanged, promoted, retired,
  reinstated. A binding taken off left no trace, so each face now has an
  append-only event log (`pft:`, agent-scoped, ULID-keyed so recording
  never takes the write lock), written after the change it describes and
  never failing it; the timeline joins it with the disclosure records. A
  face from before the log reports its composition from createdAt. A
  promoted face keeps its log; a deleted one loses it. FaceEvent has no
  member a value or label could go in, and a test holds that none reaches
  the wire.

  profile/compose takes `until` (`untilNotFuture`).

  `pnm persona profile usage|timeline`, `put --reach-only/--reach-anywhere`,
  `compose --until`. Takes trust-tasks-rs 0.21.14.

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

- **persona**: Retire a face, warn before deleting one, and let a binding end on its own ([#1628](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1628))

Implements trustoverip/dtgwg-trust-tasks-tf#570 (design note
  docs/05-design-notes/persona-context-first.md §9.4, §9.5).

  persona/profile/retire and persona/profile/reinstate, for pool and
  context-local faces. Retire marks the face before clearing its bindings,
  so an interrupted retire leaves a face that cannot be newly worn and a
  repeat finishes the clearing; the cleared bindings come back in
  `unbound`. binding/set and local/binding/set refuse a retired face
  (`profileRetired`), profile/list leaves retired faces out unless
  `includeRetired`. Reinstate binds nothing. Profile gains `status` and
  `retiredAt`.

  Binding `until` on binding/set and local/binding/set, returned by
  binding/get and binding/list; `untilNotFuture` refuses one in the past or
  on a cleared binding. A lapsed binding reads as cleared at once — every
  binding read decodes through BindingRecord::into_read, and present
  refuses a preview whose persona no longer wears a face — whether or not
  the sweeper has run. The storage-thread sweeper (expire_bindings,
  audited as persona.binding.expire) makes the clear durable and retires a
  face the expiry left worn nowhere; never one still worn elsewhere, and
  never deletes.

  profile/get and profile/delete return `disclosedTo` {partyCount,
  contextCount}; `pnm persona profile delete` says "deleting does not
  un-tell them". Disclosure records now carry the face they were made
  through; an older record is attributed through its binding where that
  still wears the face.

  `pnm persona profile retire|reinstate`, `list --include-retired`,
  `binding set --until`, `local binding set --until`. Retire is
  Destructive for the MCP guard (it withdraws access everywhere at once),
  reinstate Mutating; both RetrySafe.

  Takes trust-tasks-rs 0.21.12.

- **persona**: Compose a face where it is asked for, and promote a local value ([#1623](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1623))

* feat(persona)!: compose a face where it is asked for, and promote a local value

  Implements persona/profile/compose/1.0 and persona/attribute/promote/1.0
  (trustoverip/dtgwg-trust-tasks-tf#569; design note
  docs/05-design-notes/persona-context-first.md §2.1, §5.3).

  compose — a face for one context, from values typed now and attributes
  already held, optionally worn there in the same act. Local by default: a
  typed value is carried inline and enters no pool unless the claim says
  `share: pool`, when a self-asserted pool attribute holding exactly that
  type and value is referenced, and created only if none exists. Where the
  face lives follows from its claims — all local makes a context-local
  face, anything pooled or held a pool face. Everything is validated before
  anything is written (unresolvedReference, duplicateSlot,
  labelWithoutPersona), and a later failure removes the attributes the
  compose created.

  promote — named entries of a context-local face become pool attributes
  and the face moves into the pool with its id, name, order, slots and
  wearers unchanged. One-way. The pool face is written and the bindings
  moved before the local face is removed, so an interrupted promote leaves
  the local face worn and a retry finishes it, reusing what it made.
  versionConflict and entryOutOfRange refuse a stale or out-of-range read.

  Both holder-only (Reach::Holder), classified Keyed for retry, Mutating
  for the MCP guard. `pnm persona profile compose` and `pnm persona
  attribute promote`. The design note records what the built form changed:
  the `profile` noun, no inline findings (analyze with `candidate` is the
  pre-write warning), no facetId, self-asserted-only reuse, and §9.7's
  DID minting left for its own design.



### Fixed

- **cli**: A self-hosted VTA is not told to redeploy the log it serves ([#1624](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1624))

Keyring VTI-36. After a service mutation on a self-hosted ("serverless")
  VTA, the CLI said to fetch the log and "redeploy did.jsonl to your host".
  But the VTA serves its own did.jsonl from its store at the DID's canonical
  path, read per request, so the new entry is already published — the host
  the operator was told to redeploy to is the VTA. The hint now says so,
  names the URL, and notes the resolver cache window; only a copy published
  elsewhere needs replacing. The offline `vta services` surface says the
  entry is served once the daemon starts.

  `dids edit` on a self-hosted DID the VTA manages for someone else (a
  community's) still gets the redeploy advice, which is right there, now
  without calling it "this VTA's DID".



## [0.20.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.20.0...vta-cli-common-v0.20.1) — 2026-09-21


### Fixed

- **cli**: A serverless mint says the operator must host it, and a hosted one says nothing ([#1616](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1616))

Keyring finding VTI-20. `pnm did-mgmt dids create` returns the new DID's log
  entry for **both** kinds of mint, and printed the same advice for both:

      To self-host this DID, place the log entry in a file named `did.jsonl`
      at the URL path corresponding to your DID URL.

  That was wrong in each direction:

  - **Serverless**, it read as one option among several, when it is the only way
    the DID will ever resolve. The VTA that minted it does not serve it; its URL
    answers 404 until someone publishes the file by hand.
  - **Server-managed**, it told the operator to do something the hosting server
    had already done.

  The advice now branches on `server_id`. A serverless mint says plainly that the
  DID will not resolve until the operator publishes it, and where it goes — the
  `--did-url` path, or `/.well-known/did.jsonl` for a bare domain, which is the
  `didwebvh-rs` mapping. A server-managed mint names the server and says no action
  is needed.

  The exact URL is described rather than computed. Computing it would mean adding
  `didwebvh-rs` as a real dependency of `vta-cli-common` (it is only a
  dev-dependency of `vta-sdk`), or a new member on a published wire type — both
  out of proportion to one line of output, and the finding asked only that the
  output say serverless means *you* host it.

  Two similar messages in `vta-service` (the offline `vta did-webvh` path and the
  setup wizard) are left as they are: different surfaces, the first already names
  the exact URL, and neither is what was reported.



## [0.20.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.19.0...vta-cli-common-v0.20.0) — 2026-09-21


### Added

- **persona**: Keep a pinned value through an edit, and let the holder purge it ([#1606](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1606))

Implements the retention half of trustoverip/dtgwg-trust-tasks-tf#538
  (design note docs/05-design-notes/persona-context-first.md §9.1).

  A pin ({ref, pinVersion}) is for the counterparty who verified a value
  and must keep being shown it -- after a name change, the bank that has
  not been told yet. The store did not keep the version an edit replaced,
  so a pin resolved stale from the first edit onward: pinning worked only
  until the one event it exists for.

  Retained by reference (new vta-persona `retention` module, `pav:` keys):
  - An edit keeps the version it replaces when a face pins it, and a pin
    is served from that copy.
  - A kept version is reaped the moment no face pins it (after profile put
    and delete); an edit nothing pins keeps nothing.
  - Deleting the attribute drops every kept version with it.
  - Attribute.retained_versions lists what is kept and the faces pinning
    it, on attribute/list; filled on read, never stored.
  - A face pinning a kept version still presents that value, so the
    correlation index counts it among what the face carries, and a face's
    own analysis treats such a pin as carried rather than as the live
    attribute.

  The holder's override: persona/attribute/purge-version/1.0 removes kept
  versions (named, or all), re-pushes and names every face that pinned one
  (stalePins). Those faces present the entry as stale -- never the current
  value, which the holder did not choose for that counterparty. The current
  version is refused (currentVersion); that is attribute/delete. New
  PersonaStore::purge_versions, VtaClient::persona_attribute_purge_version,
  `pnm persona attribute purge-version`.

  profile/put now refuses a pin to a version neither current nor kept with
  the spec's pinnedVersionUnavailable code, naming the pins, instead of
  storing a face that presents nothing for that entry.



## [0.19.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.18.0...vta-cli-common-v0.19.0) — 2026-09-21


### Added

- **persona**: Say who holds an old value, where an edit landed, and what a context may call a face ([#1597](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1597))


## [0.18.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.17.2...vta-cli-common-v0.18.0) — 2026-09-20


### Added

- **vta**: Report the subtree and the host copies a context delete could not remove ([#1577](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1577))

Takes trust-tasks 0.21.4, which added the two members the context-delete work
  needed and had nowhere to put (trustoverip/dtgwg-trust-tasks-tf#513).

  `subContexts` on `vta/contexts/preview-delete/1.0`. The preview already
  measured the subtree — #1576 made every array the union over it — but could
  not say which contexts those arrays covered, so both CLIs and the browser
  console each derived the list from `contexts/list` and matched paths
  themselves. Three copies of the agent's own cascade rule, none authoritative,
  in front of a destructive prompt. The agent decides what the cascade reaches;
  it now says so, and the consumers read it.

  `daemonCleanupErrors` on `vta/contexts/delete/1.0`. A DID whose hosting server
  would not confirm removing the published log left the deletion reported as a
  plain success, with the orphan visible only in the agent's own logs — which is
  the shape of the defect this whole change set started from. It is the
  subtree-wide form of the `daemonCleanupError` that `webvh/dids/delete/1.0`
  already reports for one DID, and both CLIs now print it after the deletion
  rather than letting a partial success read as a complete one.



### Fixed

- **vta**: Preview the whole subtree a context delete destroys ([#1576](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1576))

`preview_delete_context` collected the named context and nothing else, while
  `delete_context` cascades the whole subtree. Two functions answering
  different questions about the same act, and the preview's was the wrong one.

  A context whose own keyspaces were empty over children holding keys, DIDs
  and grants previewed as holding nothing. Every consumer decides from that
  preview whether the deletion needs `force`, so every consumer decided from
  the wrong set: send `force: false` and the agent refuses with nothing on
  screen explaining why, or — when the parent happens to hold one key — send
  `force: true` and destroy an entire unlisted subtree under a confirmation
  listing one key.

  `collect_subtree_resources` answers for the delete set, and is not a loop
  over the per-context collector. The difference is the ACL classification.
  The per-context question is "does this entry hold *only* this context?",
  which for a subtree gets it backwards: an entry scoped to both `acme` and
  `acme/eng` looks like it holds another context, so a loop reports it twice
  as merely narrowed — when deleting `acme` takes both scopes and the entry
  goes entirely. Asked once against the whole set it comes out as `removed`,
  which is also where the deletion's deepest-first cascade converges. Telling
  an operator that a subject keeps authority it is about to lose completely is
  the one error this preview must not make.

  Both CLI front-ends prompted off that preview and passed `force = true` to
  the deletion regardless, so `vta context delete acme` on a parent that held
  nothing itself took the subtree with no prompt at all. They now name the
  sub-contexts — derived locally, since the task has no member for them yet —
  and count them, and DID templates, toward "does this destroy anything".
  The renderer never printed `didTemplates` and never counted them, so a
  context whose only contents were templates skipped the prompt too.

  Both new tests were confirmed to fail against the old preview.

- **acl**: Pnm acl always says which capabilities an entry holds ([#1574](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1574))

An ACL entry with no capabilities granted by name printed no
  `Capabilities:` line at all. An operator reading `pnm acl get` to find
  out whether a DID holds `persona-holder` got silence, which reads as
  "this tool does not show capabilities" rather than "this entry has
  none" — a different answer to the question being asked.

  That matters for `persona-holder` specifically. It is additive: no role
  derives it, so it is held only where an operator granted it by name, and
  its absence is a fact about the entry rather than a gap in the output.
  Checking for it was the one case the display could not serve.

  Empty now renders as what it means, naming the role that still applies
  so "none granted by name" is not misread as "this DID can do nothing".
  `acl create` echoes the same way, so a `--capabilities` the server
  declined is visible at the point of creation rather than later at the
  gate it was meant to open.

  The names are echoed as stored rather than decoded into `Capability`
  and re-rendered. That type is `#[non_exhaustive]` so a newer VTA can
  store a name this build has never heard of, and dropping it would hide a
  grant from the very output somebody is reading to look for grants.



## [0.17.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.17.1...vta-cli-common-v0.17.2) — 2026-09-18


### Added

- **sealed-transfer**: A template-bootstrap variant that can carry a second signing key ([#1556](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1556))

* fix(did-templates): a key slot beyond the historical pair, and the literal it used to publish

  `slot_var`'s `{SLOT}_KEY_MB` rule is mechanical, and before this it was
  mechanical in one direction only. A `schemaVersion` 2 template could *declare* a
  third key slot — a post-quantum signing key beside the classical pair, which is
  the shape a hybrid-credential issuer needs — and then could not be loaded,
  because the placeholder that slot's own rule produces was rejected:

      Invalid("undeclared placeholder(s) { PQ_SIGNING_KEY_MB } in document
               — add them to requiredVars or optionalVars")

  Only `SIGNING_KEY_MB` and `KA_KEY_MB` were ambient, because only those two are
  in `RESERVED_VARS`. So `keys` at schemaVersion 2 ([#1530](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1530)) could express exactly
  the pair it was introduced to move beyond.

  ## Following the error's advice published a literal into a write-once log

  The advice is the defect. `optionalVars` supplies a **default**, and the
  renderer substitutes a default for any name the caller did not supply — and the
  minting flow does not supply a slot's key under a name it has never heard of.
  So declaring `PQ_SIGNING_KEY_MB` to get past the rejection passed validation
  *and rendered*:

      {
        "id": "did:webvh:x#key-2",
        "type": "Multikey",
        "publicKeyMultibase": "PLACEHOLDER-NEVER-SUBSTITUTED"
      }

  — inside `assertionMethod`, in a `did:webvh` log that is signed once and cannot
  be re-signed. `check_key_slots` already refuses a slot the document never
  publishes: a key minted and thrown away. This is the same failure wearing the
  other hat, a key published and never minted, and it arrived through the one door
  that check does not watch.

  ## What changes

  - `DidTemplate::slot_vars()` — the placeholder names the declared slots occupy,
    built from `key_slots()` rather than a second fixed list. For a v1 template it
    is exactly the two already in `RESERVED_VARS`, so v1 behaviour is untouched;
    it is what lets a v2 template name a third slot at all.
  - `check_placeholders_declared` treats those names as ambient. An author cannot
    declare a value they have no way to know.
  - `check_slot_vars_not_declared` refuses the reverse — a slot's placeholder in
    `requiredVars` or `optionalVars` — naming the slot and saying why. A v1
    template still gets `ReservedVar` from the check that runs first, unchanged.
  - An undeclared placeholder that is *shaped* like a slot's is told to declare a
    **slot**, not a variable. The generic advice pointed at exactly what the new
    check refuses; an error that recommends the defect is worse than no error.

  ## The state this leaves

  A third slot is expressible, and a VTA that cannot yet mint for it fails at
  render with `Unresolved` naming the placeholder — rather than emitting a
  document with a hole in it. Wiring derivation to the `keys` block is the next
  change; until then the loud failure is the correct one.

  Found while tracing what stands between a VTC and a second signing key: nothing
  in the chain from template to `LocalSigner::with_additional_key` could carry one.



## [0.17.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.17.0...vta-cli-common-v0.17.1) — 2026-09-17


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



## [0.17.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.16.0...vta-cli-common-v0.17.0) — 2026-09-16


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

- **webvh**: Refuse to delete a DID whose hosting server is unregistered ([#1518](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1518))

`dids delete` on a DID whose `server_id` was no longer registered deleted the
  local record and skipped the delete on the hosting server without reporting
  it. `get_server` returning `None` set no `daemon_cleanup_error`, so the published
  did.jsonl stayed live on the host, and the only credentials that could remove
  it (the record's mnemonic and the DID's keys) were deleted with the record.

  VTI R2.1 (Remote-First): no local commit before the remote effect. The deletion
  now refuses up front, before revoking or deleting anything, as a `Conflict`
  blocker on REST, DIDComm and TSP. The message names the fix: re-register the
  server with `servers add --id <id> --did <server-did>` and retry. The offline
  preview shows the same blocker. Serverless DIDs are unaffected.

  `vta did-mgmt dids delete --local-only` is the explicit opt-in for a host that
  is gone for good, where `servers add` cannot succeed because the server DID no
  longer resolves. It is honoured only for an unregistered server. For a
  registered or serverless DID it is refused. The result says the host copy
  remains. It is offline-only because the `vta/webvh/dids/delete/1.0` payload is
  generated from the specification with `additionalProperties: false`. An online
  opt-in needs a `localOnly` member in dtgwg-trust-tasks-tf first.

  `pnm did-mgmt dids delete` also discarded `daemonCleanupError`, the partial
  success the specification says a consumer MUST surface, because the SDK's
  `delete_did_webvh` returns `()`. The new
  `VtaClient::delete_did_webvh_with_outcome` returns the generated response type,
  and the CLI prints the warning.

  Library additions: `DeleteDidOptions`, `delete_did_webvh_with`,
  `plan_did_deletion_with`, and `MockVta::webvh_host_deletes`.



## [0.16.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.15.5...vta-cli-common-v0.16.0) — 2026-09-16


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

- **sdk**: Type rate-limit refusals and say who sent them ([#1511](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1511))

A 429 became VtaError::Other("429: Too Many Requests"), with no hint and
  the Retry-After header discarded; through the boxed session auth path it
  became VtaError::Auth, telling the operator to re-authenticate.

  Add VtaError::RateLimited { limited_by, retry_after, limiter, url } with a
  non_exhaustive RateLimitSource (Vta, Vtc, Mediator, DidHost, Upstream) read
  from the x-rate-limit-source header; an unlabelled 429 is Upstream (proxy,
  load balancer, or older VTA). Every VTA HTTP status mapping in the SDK now
  reads headers. idempotent retries a rate limit whose wait fits
  MAX_RETRY_AFTER and surfaces a longer one at once. The CLI renders who
  refused, how long to wait, and which knob to turn; every key name lives in
  vta_sdk::rate_limit.



## [0.15.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.15.4...vta-cli-common-v0.15.5) — 2026-09-16


## [0.15.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.15.3...vta-cli-common-v0.15.4) — 2026-09-14


### Fixed

- **webvh**: Key records follow the document's verification-method ids, and a repair for the ones that don't ([#1466](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1466))

* fix(webvh): name a created DID's key records after the document it published

  A key record's id **is** a verification-method id. `save_entity_key_records`
  says so in its own name, and `vta_sdk::did_secrets::select_secret_kid` rule 1
  depends on it: the kid a mediator matches inbound JWE recipients against is the
  record id, on the reasoning that "the DID document decided what the key is
  called".

  Create never read the document to find out. It named the records `{did}#key-0`
  and `{did}#key-1` while the document was whatever the caller or the template
  said — and the `room` and `room-host` built-in templates number their methods
  from `#key-1`. So on every room and every room host this VTA has ever minted:

  - the document's `#key-1` is the **signing** key and the keystore's `#key-1` is
    the **x25519** one. One name, two keys, no error anywhere. Hand the id the
    document publishes to `keys/sign` — the natural thing to do, having read it
    off the document — and the oracle fetches an x25519 record for an EdDSA
    signature;
  - the document's `keyAgreement` (`#key-2`) matches no record at all, so an
    authcrypt message addressed to it finds no local secret. That is the storm.ws
    outage of #337 reached from the other side: there a decorative label
    overwrote the right kid, here the right kid was never stored;
  - `next_fragment_id` was stored as the constant 2, so the DID's first rotation
    allocates `#key-2` — over the id its key-agreement method is already
    published under.

  Room credentials still verify, which is why this stayed quiet: `RoomKeySigner`
  hardcodes `{room_did}#key-1` to match the template, and the public keys line up
  positionally, so the proof names a method that resolves to the key that signed
  it. Everything that addresses a key *by name* is what breaks.

  ## The fix reads the document rather than renumbering the templates



## [0.15.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.15.2...vta-cli-common-v0.15.3) — 2026-09-12


## [0.15.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.15.1...vta-cli-common-v0.15.2) — 2026-09-10


## [0.15.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.14.1...vta-cli-common-v0.15.0) — 2026-09-09


### Fixed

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



## [0.14.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.14.0...vta-cli-common-v0.14.1) — 2026-09-08


### Documentation

- **persona**: Say "attribute" on screen, not "fact" ([#1319](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1319))

`design-docs/persona-vocabulary.md` translated `attribute` to **fact** for
  everything a person reads. That was wrong in two independent ways.

  It asserts what the model cannot promise. What a holder keeps in the pool is
  self-asserted until a credential backs it, and a face exists so a person can
  choose what to show — an old value, a pinned version, a value overridden for one
  context, or a value that is simply not true. The step-up card said "Approve
  disclosing 1 fact" about exactly that.

  And the word was already spent: `fact` is the VTC ceremony engine's term for a
  *verified* policy input (`vtc-service/src/ceremony/facts.rs`, `Facts` assembly,
  every `.rego`) — very nearly the opposite meaning, in the same product.

  `detail` is the persona audit envelope's own field, `trait` is a keyword,
  `entry` names an entry in a face and `value` is the field inside an attribute,
  so the spec word comes to the screen instead and that row stops translating.
  Truth is carried by the provenance beneath the value, never by the noun.

  - step-up approval card: "1 fact" → "1 attribute" (the string an approver reads
    on their phone)
  - `pnm persona …` help text and `vta-cli-common` printed output: "Your facts:"
    → "Your attributes:", "Fact:" → "Attribute:", and the surrounding guidance
  - `vta-persona` doc comments that define the model in the old word

  Commands, flags, task URIs and wire records are untouched — they always said
  `attribute`. Nothing in `vtc-service/src/ceremony/` is touched; that `Facts` is
  the other meaning.

  vta-persona 88 tests and vta-service persona_trust_task 23 tests pass.



## [0.14.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.13.0...vta-cli-common-v0.14.0) — 2026-09-07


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


## [0.13.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.12.4...vta-cli-common-v0.13.0) — 2026-09-07


### Added

- **vta-sdk**: Make the growth-prone wire bodies non-exhaustive ([#1270](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1270))

Sixteen public request bodies gained an `ext` member in #1231 — under a `fix:`
  type, which derives the smallest bump there is — and every consumer building one
  with a struct literal stopped compiling. `vta-sdk` 0.32.4 shipped that as a patch
  release, which a caret requirement takes on a routine `cargo update`.

  `ext` is the framework's extension member (SPEC §4.5.1); these bodies gain
  members whenever the schema revises. So the fix is not to remember the `!` next
  time, it is for the addition to stop being breaking: fourteen of them are now
  `#[non_exhaustive]` with a `new()` taking the members the schema requires. The
  optional members stay public — set them on the returned value.

  Deliberately NOT applied to `AclEntry` or `AppStateWrite`, which the same report
  flagged. `AclEntry` has 68 construction sites, and its own doc comments record
  that `None` and `Some([])` on `allowed_keys` are OPPOSITE grants: absent means
  every key the entry's scopes reach, present-but-empty means no keys at all. A
  generated constructor defaulting that to `None`, migrated mechanically across 68
  sites, is precisely how the narrowest grant becomes the widest — the same class
  of mistake CLAUDE.md already attributes to #746, #769 and #770 on the adjacent
  `allowed_contexts` axis. That one wants per-site review, not a script, and it is
  better done on its own.

  The compiler was a better census than grep: I estimated 19 external construction
  sites and it found 21, across five files including integration tests, which count
  as outside the defining crate for this purpose.

  Two of my own automation passes needed correcting on the way, both worth naming
  because the second was nearly silent: the first brace matcher mis-parsed `//`
  comments sitting inside the literals, and the second dropped the comment attached
  to `authorization_context: None` while filtering out `None`-valued fields. That
  comment records that `authorizationContext` is a member the published schema does
  not define, so a producer cannot send it through the validated transport at all.
  It is restored against the constructor default.

  Breaking, so this wants the minor slot on vta-sdk. #1256's guard will say so if
  the release proposes otherwise.



## [0.12.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.12.3...vta-cli-common-v0.12.4) — 2026-09-06


### Added

- **persona**: The operator surface, and a preview built to be read ([#1257](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1257))

* feat(persona): SDK wire types and client methods for the persona family

  Twenty-four request bodies under `protocols::persona` and the client
  methods that dispatch them, against the specs merged in
  trustoverip/dtgwg-trust-tasks-tf#360.

  Responses come back as `Value`, as they do for `app-state`: these are the
  shapes a caller must get right to be understood, and a response is read
  by whatever renders it.

  **Hand-written here, generated in the service.** `vta-service` builds
  these payloads from `trust-tasks-rs` directly, because a mirror is a
  second definition of one contract and free to drift. This crate cannot do
  the same: `trust-tasks-rs` is an optional dependency here and the `client`
  feature does not enable it, so a types-only consumer must not be made to
  pull the generated tree in. Two source-level censuses cover the gap —
  `payload_ext_census` and `payload_null_census`.

  **The boundary is in the types.** `LocalProfileEntry` is a separate type
  from `ProfileEntry` rather than the same type with variants unused,
  because the published schema for `persona/local/profile/put/1.0` closes
  its entries to a single `inline` member. A profile built inside a trust
  context has nowhere to name an attribute in the agent-scoped pool. That
  closure is load-bearing rather than incidental, which is why it is
  mirrored as a distinct type instead of a shared one used carefully.

  **Three census exemptions, and why they are not the easy way out.**
  `OverrideValue`, `InlineValue` and `LocalProfileEntry` deny unknown fields
  and carry no `ext`, which `payload_ext_census` flags. Adding one would be
  wrong: the published schemas close all three with
  `additionalProperties: false` and declare no `ext` slot, and
  `trust-tasks-rs` generates them with `deny_unknown_fields` and no `ext`
  for the same reason — so the field would make this crate emit documents
  the VTA's own `validate_payload` rejects. They join
  `IssuedCredentialSummary` in `NO_EXT_BY_DESIGN`, which exists for exactly
  this case: a member of a payload rather than a payload.

  `ProfileEntry` carries `untagged` **and** `deny_unknown_fields`, with the
  variants in reading order, for the reason recorded on the store-side type:
  the clause is the only thing keeping the four forms apart, so a test can
  prove it is working.

- **pnm-cli**: Add memory command group ([#1222](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1222))

* feat(pnm-cli): add memory command group

  Add `pnm memory` for CRUD over the VTA's per-context agent memory
  (`spec/vta/memory/{put,list,delete}/0.1`): plant, recall, forget, wipe.
  Context-scoped via `--context` (default `default`); `--json` supported.



### Fixed

- **sdk**: Accept the `ext` member every payload schema declares ([#1231](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1231))

SPEC §4.5.1 gives every Trust Task payload an `ext` slot, and the published
  schemas declare it — `acl/list/0.1` lists `ext` among its properties, as do
  `policy/list/0.2`, every `vta/memory/*` body, `app-state` writes, config show
  and patch, and both credential-issuance bodies.

  Sixteen `deny_unknown_fields` structs had no field for it, so a producer doing
  exactly what the schema permits had its whole document rejected:

      malformed request: payload parse: unknown field `ext`, expected one of
      `role`, `scope`, `direction`, `subjectPrefix`, `pageSize`, `cursor`

  Seven sibling structs already carry `ext`, with the reasoning written out on
  each; this completes that work rather than starting it. `deny_unknown_fields`
  stays: carrying `ext` explicitly is what keeps a *typo* refused, which is the
  guard that clause was there for, while letting through the one member the spec
  says is always allowed.

  Found from a browser-based VTA management console: its Access and Policy panes
  died outright, and the operator was shown a parse error naming a field the
  spec had told the client it could send. Nothing caught it earlier because
  whether a caller trips this is decided entirely by whether it populates `ext`
  — the conformance table exercises the members its fixtures set, and this
  defect lives in the member they leave unset.

  So the guard is a census over the source rather than another fixture:
  `payload_ext_census.rs` fails on any `deny_unknown_fields` type under
  `protocols/` that carries no `ext`, with an exceptions list that has to state
  a reason. Verified to fail by reverting one struct.



## [0.12.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.12.2...vta-cli-common-v0.12.3) — 2026-09-01


### Fixed

- **vta**: Keep not-found, conflict and gone typed across the Trust-Task boundary ([#1219](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1219))

`pnm approvals list` failed on a VTA that had never had an approval rule:

      Protocol error: trust task failed [taskFailed]:
      task failed: not found: policy `approvals` not found

  A VTA with no approval rule has no `approvals` policy row — that is the
  shipping default, and the CLI is written for it: `load()` maps a missing
  row to an empty model. The arm could never fire.

  The Trust-Task framework defines no `notFound` / `conflict` / `gone`
  standard code, so `app_error_to_reject` sent all three out as `taskFailed`
  with `details: None`. The SDK had nothing to key on and fell through to
  `VtaError::Protocol(String)`, so the `Err(VtaError::NotFound(_))` arm in
  the approvals CLI was dead code on the only transport that surface uses
  (it is Trust-Task-only; no `/policies` REST route exists).

  The blast radius is the whole surface, not just `list`: every `pnm
  approvals` subcommand reads the row through the same `load()`, `require`
  included. Since `require` must read before it writes, the *first* rule was
  uncreatable — DTTE could not be configured on a fresh VTA at all.

  REST keeps this distinction in an HTTP status (`from_http`) and DIDComm
  protocol-messages keep it in a problem-report code (`from_problem_report`).
  The Trust-Task path was the only one that lost it, against the workspace
  rule to preserve type information across every transport.

  `taskFailed` remains the correct wire code — there is no other. The
  discriminator goes in `details.reason`, the channel the consent gate
  already established for exactly this reason, with the values defined once
  in `vta_sdk::protocols::trust_task_reject_reasons` so both sides derive
  from one definition. `VtaClient::trust_task_error` maps them back to
  `NotFound` / `Conflict` / `Gone`.

  Fixing `Conflict` alongside `NotFound` also restores the CLI's
  suggest-the-fix guidance, which switches on the typed variant.

  A `taskFailed` with no `details` stays `Protocol` — that is both a genuine
  failure and the shape an older VTA emits, so a new client does not misread
  every pre-upgrade failure as typed. Against such a VTA the workarounds are
  `pnm policy list` or the offline `vta approvals list`, both documented.



## [0.12.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.12.1...vta-cli-common-v0.12.2) — 2026-08-29


### Fixed

- **vta**: Refuse a malformed DID instead of reporting it missing ([#1195](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1195))

`pnm did-mgmt dids delete <did>` answered `webvh DID not found` for a DID
  that was sitting in the registry. The argument was the problem: it had been
  copied out of the `dids list` table, which elides the middle of the SCID, so
  it carried a literal `…` (U+2026). The store was asked for a DID that does not
  exist and said so, accurately.

  Accurately, and misleadingly. "Not found" is a claim about the world — it says
  the DID is not here — so it sends the reader looking for something deleted
  rather than at what they typed. It cost two people an hour and a wrong
  diagnosis each: one concluded an earlier command had removed the DID, the
  other that the VTA had never hosted it. Neither was true.



## [0.12.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.12.0...vta-cli-common-v0.12.1) — 2026-08-29


## [0.12.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.11.5...vta-cli-common-v0.12.0) — 2026-08-28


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



## [0.11.5](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.11.4...vta-cli-common-v0.11.5) — 2026-08-26


## [0.11.4](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.11.3...vta-cli-common-v0.11.4) — 2026-08-22


## [0.11.3](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.11.2...vta-cli-common-v0.11.3) — 2026-08-21


## [0.11.2](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.11.1...vta-cli-common-v0.11.2) — 2026-08-20


### Fixed

- **tee**: Bootstrap 410 and vsock enotconn ([#1003](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/1003))

* fix(tee): retry transient ENOTCONN on first vsock config-overlay read

  tokio-vsock can report a stream connected just before Nitro finishes the
  nonblocking handshake, so the very first read on a fresh vsock:5800
  connection to the parent config server can return ENOTCONN even though
  the parent is listening and ready. Retry only that specific transient
  error kind with a short delay; any other I/O error still fails closed
  immediately, and the existing overall READ_TIMEOUT deadline still
  bounds the whole fetch.

  Adds positive (retries ENOTCONN then succeeds) and negative (does not
  retry PermissionDenied) unit tests against the inner read loop.



## [0.11.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.11.0...vta-cli-common-v0.11.1) — 2026-08-18


## [0.11.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.10.33...vta-cli-common-v0.11.0) — 2026-08-17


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



## [0.10.33](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.10.32...vta-cli-common-v0.10.33) — 2026-08-16


## [0.10.32](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.10.31...vta-cli-common-v0.10.32) — 2026-08-16


## [0.10.31](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.10.30...vta-cli-common-v0.10.31) — 2026-08-14


### Fixed

- **cli**: Make `dids list` show the DID, and plan errors say what failed ([#967](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/967))

Two unrelated fixes to the same delegated-update path, found chasing a
  `webvh/dids/update` that failed after its consent gate passed.

  **`pnm dids list` rendered a wide name beside an unreadable DID.** A
  ratatui `Table` lays out exactly as many columns as it has width
  constraints — a widths list shorter than the row is not padded, it
  truncates. `dids list` builds its header and its rows with a conditional
  Name column but built the widths without one, so every width landed a
  column to the left: Name inherited the DID's flexing `Min`, the DID
  inherited Context's fixed 16 (`did:webvh:Qm0M8Cr`, cut mid-SCID) and
  `Created` fell off the right-hand end. The servers table above it had the
  same shape of bug from the other direction — its widths were written
  against a different column order, and their own comments still said so.

  Header and widths are now returned together from `did_list_columns`, so
  the two cannot drift, and the DID column starts at 46 columns: `shorten_did`
  abbreviates only the SCID and keeps host and path in full, which is what
  makes the value copyable.

  **Every webvh dry-run failure became `internalError`.** The planner runs
  on the consent path and only there, so that flattening applied to exactly
  the report an approver-gated update produces: a DID the VTA does not hold,
  a context the requester cannot act in, and a genuine signing bug all
  arrived as one opaque internal error — while the *ungated* execution of
  the very same task answered `taskFailed: did not found: …`. Turning
  consent on made the diagnosis worse than leaving it off.

  Dry-run failures now route through the existing
  `From<UpdateDidWebvhError> for AppError`, so plan and execute answer with
  the same variant for the same cause, with `webvh update dry-run:` framing
  the message. The Forbidden-collapses-to-NotFound rule that stops a
  dry-run being used to probe for DIDs in unseen contexts is preserved, and
  pinned by a test.



## [0.10.30](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.10.29...vta-cli-common-v0.10.30) — 2026-08-12


### Added

- **did-webvh**: Let a minted DID advertise TSP at the VTA's mediator ([#959](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/959))

A VTA-minted DID could never advertise TSP, whatever the VTA's own config
  said. `add_mediator_service` publishes the VTA's mediator as a
  `DIDCommMessaging` service and nothing else, so a caller wanting `#tsp`
  had to hand-build the service entry and pass it through
  `additional_services` — which means knowing the mediator DID, the one
  thing `add_mediator_service` exists so a caller does not have to know.
  Nobody did, so every persona-shaped identity is DIDComm-only by
  construction, and the both-ends transport rule can never resolve to TSP
  for one. TSP could be enabled end to end and the intersection would still
  be DIDComm.

  Surfaced by OpenVTC #211, where a join failed at the mediator and the
  applicant persona's document turned out to carry exactly one service
  entry.

  Adds `add_tsp_service` to the create-DID wire, honoured by
  `with_tsp_service` in `did_webvh/document.rs`. The entry points at the
  same mediator the DIDComm entry names — TSP advertises a mediator DID,
  not a transport URL (D8) — using the fragment and type the setup path and
  the runtime `services tsp enable` patcher already emit, so a document
  minted here, minted at setup, or patched later are the same shape.

  Two gates, neither redundant. The caller's flag is opt-in and
  deliberately not implied by `add_mediator_service`: a DID advertising a
  transport its holder cannot decode is unreachable over that transport,
  and only the caller knows whether the client behind the DID reads TSP
  frames. Ours is `[services] tsp` plus a configured mediator: a VTA whose
  own stack does not run TSP must not mint documents claiming it does,
  which is the failure this prevents rather than spreads. A caller-supplied
  `TSPTransport` entry wins over the injected one — matched on the service
  `type`, never the `#id` fragment.

  Additive on the wire in both directions: `skip_serializing_if` on the
  request and `Option` on the body, so an unset field serialises exactly as
  before and a VTA that predates it ignores the key.



## [0.10.29](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vta-cli-common-v0.10.28...vta-cli-common-v0.10.29) — 2026-08-12


### Fixed

- **vault**: Send entryId on vault release, from both the CLI and the MCP bridge ([#948](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/948))

* fix(vault): use entryId instead of id in vault release payload

  cmd_vault_release was constructing the vault/release/0.1 Trust Task
  payload with key `id`, which fails schema validation. The schema
  requires `entryId` (matching VaultReleaseBody's camelCase
  serialisation on the server side).


