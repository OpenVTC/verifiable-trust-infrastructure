# Changelog

Notable changes to the published crates. Generated from conventional commits by
[git-cliff](https://git-cliff.org) when a release is cut — do not edit by hand.
## [0.10.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.9.0...vti-specs-hcp-v0.10.0) — 2027-01-02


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



## [0.9.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.8.1...vti-specs-hcp-v0.9.0) — 2026-12-31


## [0.8.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.8.0...vti-specs-hcp-v0.8.1) — 2026-12-27


## [0.8.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.7.0...vti-specs-hcp-v0.8.0) — 2026-12-18


## [0.7.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.6.1...vti-specs-hcp-v0.7.0) — 2026-12-17


## [0.6.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.6.0...vti-specs-hcp-v0.6.1) — 2026-12-16


## [0.6.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.5.1...vti-specs-hcp-v0.6.0) — 2026-12-13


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



## [0.5.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.5.0...vti-specs-hcp-v0.5.1) — 2026-12-08


### Added

- **hcp**: Tell the person's Management Client keys of each removal event ([#3138](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3138))

The VTA tells the person's Management Client keys and the target of each removal event (requested, held, resumed, cancelled, applied, lapsed) with hcp/management-client/removal-notice/0.1 (trustoverip/dtgwg-trust-tasks-tf#1512): best effort, a stable noticeId, TSP then DIDComm with the reconnect resend, re-queued by the sweep for 24 hours, settled only by the recipient's acknowledgement.



## [0.5.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.4.1...vti-specs-hcp-v0.5.0) — 2026-12-05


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



## [0.4.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.4.0...vti-specs-hcp-v0.4.1) — 2026-12-03


### Added

- **hcp**: Serve HCP 324c4ee's create 0.2, revise and withdraw 0.3, import 0.2 ([#3008](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/3008))

The VTA side of dtgwg-trust-tasks-tf #1492. A required write purpose,
  checked against a client's grant (HCP 6.1.5.2) and recorded for the
  Management Client (question 70); the completion-only result (HCP 5.6),
  including a redelivered create or revise at or after its useUntil, at
  create's own redelivery path and the spine's duplicate-execution record
  (question 71). Import 0.2 is 0.1 read both ways; chunked finalize stages a
  valid 0.2 result. The superseded versions are served unchanged.



## [0.4.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.3.0...vti-specs-hcp-v0.4.0) — 2026-12-03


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


## [0.3.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.2.1...vti-specs-hcp-v0.3.0) — 2026-12-02


### Added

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



## [0.2.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.2.0...vti-specs-hcp-v0.2.1) — 2026-12-02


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



## [0.2.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.1.1...vti-specs-hcp-v0.2.0) — 2026-12-01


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



## [0.1.1](https://github.com/OpenVTC/verifiable-trust-infrastructure/compare/vti-specs-hcp-v0.1.0...vti-specs-hcp-v0.1.1) — 2026-12-01


### Added

- **hcp**: Pin the hcp/* 0.1 suite in vti-specs-hcp (A1) ([#2859](https://github.com/OpenVTC/verifiable-trust-infrastructure/pull/2859))

HCP V0 task A1 (docs/05-design-notes/hcp-tasks.md): pins the seven hcp/*
  0.1 tasks V0 speaks in vti-specs-hcp: hcp/grants/{request,revoke,revoked},
  hcp/entries/{query,create}, hcp/audit/read and hcp/disclosures/summary. The
  bundles are as published at trusttasks.org, digests in the lock, and
  trust-tasks-build 0.3.0 generates every one. vti-specs re-exports the family
  as vti_specs::hcp and merges its index; the six generated tables stay
  disjoint.

  Pinned is not served: nothing dispatches an hcp/* task until A8 wires the
  handlers behind the `hcp` feature. The one census that holds every pinned
  request URI, vti-mcp-common's verb classification, gains `revoked`
  (hcp/grants/revoked, a provider's revocation notice) as mutating, beside
  `granted` and `notice`.

  The suite is `draft`, so a version may change in place upstream:
  `trust-tasks -C vti-specs-hcp check` is what says a re-pin still matches.



## [0.1.0](https://github.com/OpenVTC/verifiable-trust-infrastructure/releases/tag/vti-specs-hcp-v0.1.0) — 2026-11-28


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


