# The Human Context Protocol in the VTA: V0 task checklist

**Status:** all 15 V0 tasks done (X0, X0b, X1, X2, X3, X4, X5's VTA half, A1–A6, A8, A9), and everything VTI can show of CHECKPOINT V0 is green. **The one remaining exit item is the tunnelled lab run with the client team's agent client and Keyring** (CHECKPOINT V0, last item). The work landed on `main` after V0, and what is still open, is listed under "After V0" below.
**Companion to:** [hcp.md](hcp.md) (the design) and
[hcp-plan.md](hcp-plan.md) (the plan this is generated from). The demo week
is [tasks/hcp-demo-plan.md](../../tasks/hcp-demo-plan.md).
**Owner:** Brendan Miller, Alberto Leon
**Last updated:** 2026-12-06

V0 is task-level here; V1, V2 and V3 are milestone-level in
[hcp-plan.md](hcp-plan.md) §3.4 and get their own pass when they start. Only
the VTI tasks and the coordination tasks V0's exit needs are listed; the agent
client, Keyring and environment tracks are checklists in their own
repositories.

Each task: **Acceptance** (true when done) · **Verify** (the evidence) ·
**Files** (where the change lands) · **Deps**. Every cargo command takes
`--locked`. Tests are plain `assert!`s with sentence names carrying a
requirement prefix (`vti_trn_029_…`, `hcp_6_2_3_…`); every refusal test
asserts the wire `code`, the typed error and the audit row. No census passes
by raising a count or growing an allowlist.

---

## Coordination

- [x] **X0 — Freeze.**
  - Acceptance: every snapshot the plan names is re-checked and recorded; the
    cited VTI files are diffed against the snapshot the design read, and any
    that moved are re-read; the dtgwg-trust-tasks-tf `main` commit the suite
    is taken from is recorded (the suite is published and released, but
    `draft`, so it may change in place); the published registry lists the
    `hcp/*` tasks V0 pins at `0.1` and every fixture validates.
  - Verify: the demo contract records the heads, bundle digests and fixtures.
  - Deps: none.

- [x] **X0b — Skeleton commit.**
  - Acceptance: empty `vti-specs-hcp` and `vta-hcp` crates (version `0.1.0`)
    are workspace members with `[lints] workspace = true`; `Dockerfile.nitro`
    copies them; the root `CLAUDE.md` crate table and `RELEASING.md` counts
    match; `scripts/semver-report.sh` and the machete ignores updated; the
    `hcp` feature is an optional dependency, off by default, with a
    [feature-flags.md](../02-vta/feature-flags.md) row and a
    feature-combination CI step; the keyspace names are declared.
  - Verify: `cargo clippy -p vta-service --all-targets --locked -- -D warnings`
    with and without `--features hcp`; `python3 scripts/check-docs.py`;
    `scripts/check-workspace-lints.py`;
    `scripts/check-nitro-copies-every-member.py`;
    `cargo machete --with-metadata`.
  - Files: `Cargo.toml`, `vti-specs-hcp/`, `vta-hcp/`,
    `vta-service/Cargo.toml`, `vta-keyspaces/src/lib.rs`, `Dockerfile.nitro`,
    `CLAUDE.md`, `RELEASING.md`, `scripts/semver-report.sh`,
    `docs/02-vta/feature-flags.md`, the CI workflow.
  - Deps: X0.

- [x] **X1 — VTI specification drafts.**
  - Acceptance: three separate texts are drafted ([hcp.md](hcp.md) §12): the
    Appendix F divergence entries; the `VTI-HCP-*` change proposal; and the
    Appendix H change listing each purpose's DTG registry IRI as canonical,
    with the bare name as a deprecated alias mapped to the IRI before the
    exact comparison (VTI-ACL-109). None is filed in V0.
  - Verify: the three drafts are linked from the demo contract.
  - Filed 2026-12-06, refreshed against spec `main` `d45928c`:
    trustoverip/dtgwg-vti-spec #184 (Appendix F.5h), #183 (the chapter
    `spec/10d-vta-hcp.md`, VTI-HCP-001 – 100) and #185 (Appendix H, marked as
    depending on the DTG registry review). The copies in `hcp-spec-drafts/`
    match the pull requests as opened.
  - Deps: none; final text after A9.

- [x] **X2 — Editor questions.**
  - Acceptance: N1–N10 are already in the suite's
    `specs/hcp/_shared/0.1/QUESTIONS.md` as questions 44–52 and 16
    ([hcp.md](hcp.md) §12), each with the HCP section it reads and the
    assumption the suite takes; the demo's evidence is attached to them and to
    37, 46 and 56; they are sent with the working demo, not before.
  - Verify: the questions are linked from the demo contract.
  - Deps: none.

- [x] **X5 — Purpose vocabulary.** *(VTA half: `[hcp] purposes`, hcp.md §4.5; the registry proposal is tracked outside VTI.)*
  - Acceptance: the definition format and the draft entries
    `task-execution/1` and `personalisation/1` are proposed to
    `trustoverip/dtgwg-vsc-registry`; the VTA's configuration names those
    IRIs, so a rename in review is a configuration change only.
  - Verify: the registry proposal's own checks pass; A4's fixtures use the
    configured IRIs.
  - Deps: none; the demo does not wait on review.

## VTI

- [x] **A1 — Pin the suite in `vti-specs-hcp`.**
  - Acceptance: the pinned bundles (`hcp/grants/{request,revoke,revoked}`,
    `hcp/entries/{query,create}`, `hcp/audit/read`, `hcp/disclosures/summary`,
    all `0.1`) are byte-identical to the published registry's and their
    digests equal the contract's; the lock's `registry` line reads
    `https://trusttasks.org`; framework specs are not pinned here;
    `trust-tasks-build` generates every pinned task (checked on
    VTI's `trust-tasks-build` 0.3.0 pin, adopted with the 0.43 stack in #2849); the generated tables of
    the `vti-specs-*` crates stay disjoint.
  - Verify: `trust-tasks -C vti-specs-hcp check`;
    `cargo nextest run -p vti-specs --locked`.
  - Files: `vti-specs-hcp/` (`trust-tasks.toml`, `trust-tasks.lock`, bundles,
    `build.rs`), `vti-specs/src/lib.rs`.
  - Deps: X0b.

- [x] **A2 — `vta-hcp` core, trait and stub.**
  - Acceptance: `HcpProvider`, `HcpCtx` and `HcpError` (`#[non_exhaustive]`,
    mapped through `reject_declared` to declared codes only) are frozen and
    `StubHcp` answers every fixture; revoked, expired and unknown tokens give
    `hcp:invalidToken`; a request outside the grant (wrong category or
    purpose) gives `permissionDenied` with one fixed message; a wrong-VID
    token gives a `permissionDenied` that reveals nothing else; a
    token-carrying request with no proof is refused; no
    `scope-denied` or `invalid-token` is ever sent on this wire, and
    `hcp:invalidToken` carries the meaning and `retryable: false` of the
    suite's `CONVENTIONS.md` §1; `tokenExpiresAt` equals the grant's
    `expiresAt`; `VerifiedGrant` can be built
    only by the per-request check; tokens are `Zeroizing` with a redacting
    `Debug`; the `subject.id` secret is reached only through key custody;
    `vta-hcp` does not depend on `vta-service`; a backup round trip keeps the
    tombstones and drops the token hashes.
  - Verify: `cargo nextest run -p vta-hcp --locked`;
    `cargo clippy -p vta-hcp --all-targets --locked -- -D warnings`;
    `secret_debug_census` and `no_bare_keyspace_literals` green.
  - Files: `vta-hcp/src/`, `vta-service/src/operations/hcp.rs`,
    `vta-service/src/server.rs` (keyspaces and `AppState`).
  - Deps: A1.

- [x] **A3 — `hcp/grants/request` hold.**
  - Acceptance: a held request answers `trust-task-next-step` with
    `continuation: resubmit` and `hint.retryAfter` in whole seconds, never an
    error; a document on the thread from another `issuer` gets
    `permissionDenied` and leaves the hold unchanged; a resubmission with a
    different payload gets `malformedRequest`; the pending
    `task-consent/request` is bound to the request's digest and to the admin
    DID, with the HCP 6.1.6 items as effects of the kinds published in
    [hcp.md](hcp.md) §5.1 (or a purpose choice where none was named), and with
    `parentThreadId` equal to the held request's `threadId`; approval gives a
    grant and a token, both expiring 4 hours later; a resubmission within an
    hour gives the same `grantId`, a newly minted token under it and no
    second `grant.issued`, and stores no token; after the hour, or once the
    grant is revoked, `permissionDenied`; a hold not approved in 300
    seconds is denied (VTA policy), and the next resubmission on that thread
    gets the same `permissionDenied` as a decline and an unknown person, with
    the thread never reopened; the client registration is recorded at
    approval, with the `issuer` VID as its notice VID (the declared
    divergence from the suite's refusal of an unregistered `issuer`, question
    52).
  - Verify: `cargo nextest run -p vta-hcp --locked`; A9's hold cases.
  - Files: `vta-hcp/src/request.rs`; hooks in
    `vta-service/src/trust_tasks/hcp.rs` (through A8).
  - Deps: A2, A8.

- [x] **A4 — `hcp/entries/query` and `hcp/entries/create`.** *(`vta_hcp::{entries,query,refs}`; tests in `vta-hcp/src/entries_tests.rs` and the spine's `hcp_tests.rs`; the demo's §5 now writes the entry it queries.)*
  - Acceptance: a created `person-declared` entry appears in the next query;
    a `model-inferred` create is refused; a create with no `accessToken` is
    accepted only from the enrolled admin DID; a query returns at most the
    lesser of `maxEntries` (default 5) and 20, in relevance order, with
    `minimization.method` `lexical`; `ref` differs per grant; `useUntil` is
    at most an hour for a client with no notification endpoint.
  - Verify: `cargo nextest run -p vta-hcp --locked`.
  - Files: `vta-hcp/src/{entries,query,refs}.rs`.
  - Deps: A2.

- [x] **A5 — `hcp/grants/revoke` and the notice.**
  - Acceptance: revoke succeeds under an exhausted operation budget (the
    exemption is a code-level URI list with a census); attempts carry
    distinct `id` and `issuedAt` and the same `noticeId`; the client's
    acknowledgement, from a sender with no ACL entry, stops the retries and
    records `revocation.notified`; a mediator handoff or a TSP delivery
    receipt alone does not; a non-retryable error abandons; nothing is sent
    after 24 hours; a client that holds no disclosed entry is not notified;
    revoking a revoked grant succeeds with no second event or notice, and an
    unknown `grantId` gets `permissionDenied`; the schedule extends `PushReissuer`'s, with no
    second retry loop.
  - Verify: `cargo nextest run -p vta-hcp --locked`; A9's revoke cases.
  - Files: `vta-hcp/src/{revoke,notify}.rs`; the exempt-URI list in
    `vta-service/src/trust_tasks/mod.rs` (through A8).
  - Deps: A2.

- [x] **A6 — `hcp/audit/read`, `hcp/disclosures/summary`, the event vocabulary.** *(`vta_hcp::{audit,disclosures,cursor}`; tests in `vta-hcp/src/audit_tests.rs` and the spine's `hcp_tests.rs`; the demo's §16–§18 read the summary and the log and show the agent refused both. `VtaHcp` no longer delegates to `StubHcp` for any method.)*
  - Acceptance: each demo step leaves its HCP event as a `VtaOperation`
    dotted action; every refusal leaves a row; a failed audit write refuses
    `hcp/entries/create` and still lets `hcp/grants/revoke` succeed; a
    wrong-VID refusal logs `security_alert = true`; the summary carries the
    notice state; a Context Client is refused both tasks; `audit/verify` still
    passes.
  - Verify: `cargo nextest run -p vta-hcp --locked`;
    `audit_coverage::every_consequential_task_records_an_audit_entry` green.
  - Files: `vta-hcp/src/{audit,disclosures}.rs`; `vta-audit/src/event.rs`
    only if an action helper is needed.
  - Deps: A2.

- [x] **A7 — `hcp/directives/set` and delivery.** *(V1, pulled forward on 2026-11-30. `vta_hcp::directives`; tests in `vta-hcp/src/directives_tests.rs` and the spine's `hcp_tests.rs`.)*
  - Acceptance: the enrolled admin DID, with no `accessToken`, sets a
    directive; `directiveId`, `setBy` (`context-subject`) and `createdAt` are
    the provider's; absent `categories` and `operators` stay absent, never
    `[]`; `directive.set` is recorded before the directive is stored, failing
    closed, with `directiveId`, `action`, `effect`, `categories`, `operators`
    and `setBy` and never the `text`; a Context Client's token or another
    caller is `permissionDenied` with a denied row; every query result
    carries, as a list, each directive whose operators match the client's
    Client Operator (a DNS domain by host or subdomain, anything else
    exactly) and whose categories include a disclosed entry's, either absent
    meaning every; `hcp/audit/read` shows the event.
  - Verify: `cargo nextest run -p vta-hcp --locked`; `cargo nextest run -p
    vta-service --features hcp hcp`.
  - Files: `vti-specs-hcp` (the pin), `vta-hcp/src/{directives,query,model,
    store,events,audit,provider}.rs`, `vta-service/src/trust_tasks/{hcp,mod,
    conformance}.rs`, `vta-sdk/src/{trust_tasks,retry_safety}.rs`.
  - Deps: A2, A4, A8.

- [x] **Standing rules — `hcp/rules/{set,list,remove}/0.1`, pulled forward from V2.** *(V1, 2026-12-02. `vta_hcp::rules`; tests in `vta-hcp/src/rules_tests.rs` and the spine's `hcp_tests.rs`.)*
  - Acceptance: the Management Client (DID-proven with no token, or with a
    Management Client token) sets, lists and removes standing rules over
    DIDComm; `ruleId`, `effect` (`deny`), `setBy` and `createdAt` are the
    provider's; `rule.set` and `rule.removed` are recorded before the change,
    failing closed; a list records nothing; an unknown or removed `ruleId` is
    `permissionDenied` (question 27). A rule binds every grant from the moment
    it is set (HCP 6.3): the per-request check refuses a named category it
    denies the grant's Client Operator and drops it from a query naming none;
    an entry any category of which is denied is withheld from query, get,
    revise and withdraw; a live grant every category of which is denied is
    revoked, `grant.revoked` recorded and the notice it owes pushed. A new
    grant never reaches a denied category, the consent checklist marks each
    excluded one, and a request every category of which is denied is never
    issued. A rule with `requires` applies to every client of its operators
    (the VTA records no conformance claim). The export carries the rules.
  - Verify: `cargo nextest run -p vta-hcp rules`; `cargo test -p vta-service
    --features hcp,vta-test-support/transport-harness --lib -- hcp`.
  - Files: `vti-specs-hcp` (the pins), `vta-hcp/src/{rules,rules_tests,check,
    query,entry_ops,request,export,events,audit,error,model,store,provider,
    vta_provider,lib}.rs`, `vta-service/src/trust_tasks/{hcp,hcp_tests,mod,
    conformance}.rs`, `vta-sdk/src/{trust_tasks,retry_safety}.rs`,
    `vti-mcp-common/src/guard.rs`.
  - Breaking: `HcpEventKind::{RuleSet,RuleRemoved}` change the type of
    `HcpEventKind::ALL` (`[Self; 16]`); `VerifiedGrant` gained a field.
  - Deps: export, management tokens, entry governance.

- [x] **Entry governance — `hcp/entries/{hard-delete,confirm,set-categories,restrict-purposes}/0.1`, pulled forward from V2.** *(V1, 2026-12-02. `vta_hcp::entry_governance`; tests in `vta-hcp/src/entry_governance_tests.rs` and the spine's `hcp_tests.rs`.)*
  - Acceptance: the Management Client (DID-proven with no token, or with a
    Management Client token) names an entry by `entryId`, in any status, over
    DIDComm. A hard delete removes the entry and every version; nothing
    returns it again (get, query, export), and a second hard delete is the
    same `permissionDenied` as an entry that never existed. A confirmation
    appends a record (`disposition`, `confirmedBy` the person's own
    `subject.id`, `confirmedAt`) to the current version, `rejected` sets the
    entry `deleted`, `confirmed` sets it `active`, and a Context Client's
    disclosure carries the standing; a revision starts with none.
    `set-categories` replaces the categories whole, and the grants that reach
    the entry follow at once. `restrict-purposes` sets or removes the person's
    narrowing (an empty list permits nothing, `null` removes it), which query
    and get honour beside the asserter's list, and which a revision keeps.
    None of the three makes a new version; a stale `expectedVersion` is
    `hcp:versionConflict` after the authorization checks, and nothing
    changes. Each records `context.hardDeleted`, `context.confirmed`,
    `context.recategorized` or `context.restricted` before the change, failing
    closed. A Context Client's token, a caller without the admin role and the
    agent are `permissionDenied`.
  - Verify: `cargo nextest run -p vta-hcp entry_governance`; `cargo nextest
    run -p vta-service --features hcp hcp`.
  - Files: `vti-specs-hcp` (the pins), `vta-hcp/src/{entry_governance,
    entry_governance_tests,model,entries,entry_ops,query,store,events,audit,
    provider,vta_provider,lib}.rs`,
    `vta-service/src/trust_tasks/{hcp,hcp_tests,mod,conformance}.rs`,
    `vta-sdk/src/{trust_tasks,retry_safety}.rs`, `vti-mcp-common/src/guard.rs`.
  - Breaking: four `HcpEventKind` variants change the type of
    `HcpEventKind::ALL`, and `EntryRecord` gains `confirmations` and
    `restricted_purposes` (both default when absent, so stored rows read
    unchanged).

- [x] **Export — `hcp/export/0.1`, pulled forward from V2.** *(V1, 2026-12-01. `vta_hcp::export`; tests in `vta-hcp/src/export_tests.rs` and the spine's `hcp_tests.rs`.)*
  - Acceptance: the Management Client (DID-proven with no token, or with a
    Management Client token) exports the person's context over DIDComm:
    every entry the VTA holds, in every state, with its `id`; `excludeDeleted`
    leaves out `deleted` ones; superseded versions and the audit log only
    where asked, with `options` always naming `includeVersions` and
    `includeAudit`; the directives; `rules` and `delegations` `[]`. A Context
    Client's token is `permissionDenied`, the agent is refused at the ACL.
    An export over the 14 MiB bound is `hcp/export:tooLarge`, never
    truncated, and records nothing; otherwise `context.exported`, with the
    options, is recorded before the answer, failing closed. No token or token
    hash is ever in an export.
  - Verify: `cargo nextest run -p vta-hcp export`; `cargo nextest run -p
    vta-service --features hcp hcp`.
  - Files: `vti-specs-hcp` (the pin), `vta-hcp/src/{export,export_tests,
    events,audit,error,provider,vta_provider,lib}.rs`,
    `vta-service/src/trust_tasks/{hcp,hcp_tests,mod,conformance}.rs`,
    `vta-sdk/src/{trust_tasks,retry_safety}.rs`, `vti-mcp-common/src/guard.rs`.
  - Breaking: `HcpEventKind::ContextExported` changes the type of
    `HcpEventKind::ALL` (`[Self; 10]`).

- [x] **Import — `hcp/import/0.1`, pulled forward from V2.** *(V1, 2026-12-02. `vta_hcp::import`; tests in `vta-hcp/src/import_tests.rs` and the spine's `hcp_tests.rs`.)*
  - Acceptance: the Management Client (DID-proven or with a Management
    Client token) imports an export over DIDComm. The whole export is read
    first; a rule with neither `operators` nor `requires` refuses it with
    nothing written. One outcome per entry: a `deleted` entry and an exact
    duplicate `skipped`, an `id` held with other content or an entry this VTA
    does not accept `rejected`, the rest `imported` with their provenance as
    exported. `categoryMap` replacements record `context.recategorized`;
    standing rules and directives are applied as the person's own. One
    `context.imported` lists each entry and its outcome, recorded before
    anything is written. A dry run changes and records nothing. A Context
    Client's token and a caller without the admin role are
    `permissionDenied`. Export, import into a fresh VTA, export again: the
    same entries, rules and directives.
  - Verify: `cargo nextest run -p vta-hcp import`; `cargo nextest run -p
    vta-service --features hcp hcp`.
  - Files: `vti-specs-hcp` (the pin), `vta-hcp/src/{import,import_tests,
    model,entries,refs,events,audit,rules,provider,vta_provider,lib}.rs`,
    `vta-service/src/trust_tasks/{hcp,hcp_tests,mod,conformance}.rs`,
    `vta-sdk/src/{trust_tasks,retry_safety}.rs`, `vti-mcp-common/src/guard.rs`.
  - Breaking: `HcpEventKind::ContextImported` changes the type of
    `HcpEventKind::ALL` (`[Self; 18]`); `EntryAuthorRecord::Imported` is a
    new variant of a `#[non_exhaustive]` enum.
  - Deps: H1, management tokens.

- [x] **Chunked export and import — trust-tasks-tf #1486.** *(V1, 2026-12-02. `trust_tasks::hcp::transfer`; tests in `vta-service/src/trust_tasks/hcp_transfer_tests.rs`.)*
  - Acceptance: `hcp/export/initiate` stages exactly `hcp/export`'s
    document and records `context.exported` once; an export larger than
    one chunk round-trips through `get-chunk`, each chunk as its manifest
    says. `hcp/import/initiate` commits the digest, size, per-chunk digests,
    `dryRun` and `categoryMap`; `put-chunk` refuses a bad digest
    (`digestMismatch`) and writes nothing; `finalize` runs exactly
    `hcp/import`'s import and stages its response; a second finalize is
    `terminalState`. Another VID is `notFound` on every task; a transfer
    whose opening authority ended is `terminalState`; an expired one is
    `terminalState` and swept; a hard delete ends a transfer holding the
    entry. No token or token hash is kept in `hcp_transfers` or a chunk.
  - Verify: `cargo nextest run -p vta-service --features
    hcp,vta-test-support/transport-harness --lib hcp_chunked`.
  - Files: `vti-specs-hcp` (six pins), `vta-keyspaces/src/lib.rs`
    (`HCP_TRANSFERS`), `vti-common/src/backup_transfer/chunked.rs`
    (`get_chunk_for`), `vta-hcp/src/export.rs` (`export_document`),
    `vta-service/src/operations/hcp.rs` (`HcpState::{transfers,
    transfer_dir}`, the sweep), `vta-service/src/trust_tasks/{hcp,
    hcp_transfer,hcp_transfer_tests,hcp_tests,mod,conformance,
    response_record_census}.rs`, `vta-sdk/src/{trust_tasks,retry_safety}.rs`,
    `vti-mcp-common/src/guard.rs`.
  - Breaking: `HcpState` gains two public fields and `HcpState::build` a
    parameter (`vta-service`).
  - Deps: export, import; trust-tasks-tf #1486 (merged 2026-12-03; the
    pinned bundles are the ones trusttasks.org publishes).


- [x] **Grant and directive lists — `hcp/grants/list/0.1`,
  `hcp/directives/list/0.1`, `hcp/directives/remove/0.1`, pulled forward from
  V2.** *(V1, 2026-12-02. `vta_hcp::{grant_list, directives}`; tests in
  `vta-hcp/src/{grant_list_tests,directives_tests}.rs` and the spine's
  `hcp_tests.rs`.)*
  - Acceptance: the Management Client (DID-proven with no token, or with a
    Management Client token) lists the person's grants over DIDComm, each with
    its status now, `active` when none is asked, paged by an opaque cursor
    bound to the status; the agent, presenting its own token over TSP, is
    listed its own grant alone, with `authorizingPrincipal.delegation`
    withheld (question 19). The Management Client reads every directive held,
    oldest first, and removes one: `directive.removed` (its id, action,
    effect, categories, operators and `setBy`, never its `text`) is recorded
    before it is forgotten, failing closed, and no result carries it after.
    An unknown or already-removed directive is `permissionDenied` (question
    27); a Context Client's token on either directives task is
    `permissionDenied`. Neither list records an event (HCP 6.1.5, 8.1).
  - Not served: delegates (HCP 17.4), so `setBy` is always
    `context-subject` and every grant is the person's own; a grant's
    `onwardSharing.notTo` is as issued, since the VTA issues no
    `onwardSharing` for a standing rule to extend ([hcp.md](hcp.md) §6).
- [x] **H1 (part) — the context plane's six tasks and version history.** *(V1, 2026-12-01. `vta_hcp::{entry_ops,own_grant,shares}`; tests in `vta-hcp/src/{entry_ops_tests,own_grant_tests}.rs` and the spine's `hcp_tests.rs`.)*
  - Acceptance: `hcp/entries/get` answers a `Disclosure` of an entry the
    client was disclosed under the same grant, named by its `ref`
    (`entryId`, a Management Client's, is `permissionDenied`: every caller
    holds a Context Client's token; both or neither is `malformedRequest`),
    any version it has, `minimization.method` `none`, the directives as a
    list, `context.read` recorded first; `hcp/entries/revise` needs `write` on
    every category of the entry, writes `expectedVersion + 1` and keeps the
    replaced version whole, a stale `expectedVersion` is
    `hcp:versionConflict` (after the authorization checks) and changes
    nothing, `context.revised` carries the version and the `reason`;
    `hcp/entries/withdraw` sets the entry `deleted` (never hard), answers
    `hardDeleted: false`, a repeat succeeds and is audited again, and a
    withdrawn entry is never disclosed, got or revised again;
    `hcp/grants/read-own` answers the client's own grant and its directives;
    `hcp/grants/relinquish` tombstones only the token's own grant (another
    `grantId` is `permissionDenied`), records one `grant.revoked` best effort
    and sends no notice, and is never conditioned by the policy gate;
    `hcp/shares/report` records `context.shared` with `permitted` either way
    and answers `permissionDenied` for a share no detail with
    `onwardSharing` allowed (purpose, `domains`, `notTo`, every entry
    disclosed and active). All six are agent-sent, admitted on the
    zero-authority hook, token-carrying, refused over REST.
  - Verify: `cargo nextest run -p vta-hcp --locked`; `cargo nextest run -p
    vta-service --features hcp hcp`.
  - Files: `vti-specs-hcp` (six pins), `vta-hcp/src/{entry_ops,own_grant,
    shares,refs,store,model,events,audit,check,error,provider,query,entries,
    revoke}.rs`, `vta-service/src/trust_tasks/{hcp,mod,conformance,
    response_record_census}.rs`, `vta-sdk/src/{trust_tasks,retry_safety}.rs`,
    `vti-mcp-common/src/guard.rs`.
  - Not done: the HTTP carriage (A10, dropped — no client needs it). Not yet: purpose IRIs from the registry,
    Go interop. A notice service on the agent's DID was dropped from the
    VTA plan (2026-12-07); see [hcp-plan.md](hcp-plan.md) H1. Persistent grants are
    done (C9, below). The
    Management Client's `entryId` path is 0.2 with no token (below), and
    with a management token at either version (H0, [hcp.md](hcp.md) §4.4).
  - Deps: A2, A4, A5, A7, A8.

- [x] **H0 — the Management Client's entries by proof alone (0.2).** *(V1, 2026-12-01. `trust_tasks::hcp::{handle_entries_get_0_2, handle_entries_revise_0_2, handle_entries_withdraw_0_2, tokenless_management}`; dtgwg-trust-tasks-tf #1468.)*
  - Acceptance: `hcp/entries/{get,revise,withdraw}/0.2` are served beside
    0.1. With no `accessToken`, the request is the Management Client's:
    proven as the enrolled admin DID with the admin role, as the governance
    tasks are; it names the entry by `entryId` (a `ref` is
    `permissionDenied`) and reaches `entry_ops::{get,revise,withdraw}_managed`
    (any state, the whole `Entry`, `directives` null, the person's write under
    no grant, events with no client); a tokenless request from anyone else is
    `permissionDenied`. With a token, 0.2 is 0.1. `hcp/*` over REST stays
    refused.
  - Verify: `cargo nextest run -p vta-hcp --locked`; `cargo test -p
    vta-service --features hcp --lib -- hcp`.
  - Files: `vti-specs-hcp` (three 0.2 pins), `vta-hcp/src/{lib,entry_ops,
    provider,vta_provider,stub,management_tests}.rs`,
    `vta-service/src/trust_tasks/{hcp,hcp_tests,mod,conformance}.rs`,
    `vta-sdk/src/{trust_tasks,retry_safety}.rs`, `vti-mcp-common/src/guard.rs`.
  - Deps: H1, management tokens (H0).

- [x] **H0 — a Management Client's get names no purpose (0.3).** *(V1, 2026-12-02. `trust_tasks::hcp::handle_entries_get_0_3`, `vta_hcp::entry_ops::{get_managed, PURPOSE_WITH_TOKEN}`; dtgwg-trust-tasks-tf #1473, question 60.)*
  - Acceptance: `hcp/entries/get/0.3` is served beside 0.1 and 0.2. With no
    `accessToken` (the Management Client, by `entryId`, as 0.2), `purpose` may
    be left out: recorded on the `context.read` event when stated, never
    checked, and absent from the event otherwise. With a token, a request
    without `purpose` is `malformedRequest`, and one with it is 0.1. 0.2's
    tokenless read reaches the same `get_managed` (its payload reads as 0.3).
  - Tests: `vta-hcp` `question_60_the_management_client_reads_with_or_without_a_purpose`;
    spine `hcp_question_60_*` (Keyring with and without a purpose over DIDComm,
    a token request without one, another DID tokenless).
  - Files: `vti-specs-hcp` (the 0.3 pin; 0.1 and 0.2 re-pinned as superseded),
    `vta-hcp/src/{lib,entry_ops,provider,vta_provider,management_tests}.rs`,
    `vta-service/src/trust_tasks/{hcp,hcp_tests,mod,conformance}.rs`,
    `vta-sdk/src/{trust_tasks,retry_safety}.rs`, `vti-mcp-common/src/guard.rs`.

- [x] **H0 — a write states its purpose; completion-only answers (HCP 324c4ee).** *(V1, 2026-12-02. `vta_hcp::entries::{create_0_2, withheld, completion}`, `vta_hcp::entry_ops::{revise_0_3, withdraw_0_3, revise_managed_0_3, withdraw_managed_0_3}`, `check::Demand::{write_for, write_any_for}`, `trust_tasks::hcp::{handle_entries_create_0_2, handle_entries_revise_0_3, handle_entries_withdraw_0_3, handle_import_0_2, completion_on_replay}`; dtgwg-trust-tasks-tf #1492, questions 70 and 71.)*
  - Acceptance: `entries/create/0.2`, `entries/{revise,withdraw}/0.3` and
    `import/0.2` are served beside their superseded predecessors, which answer
    as before. `purpose` is required on the three writes and recorded on their
    `context.*` event; a client's write is checked under it
    (`permissionDenied` outside the grant), the Management Client's is not
    (question 70). A committed write whose result may not be released — the
    grant ended by the commit, or no `read` on the entry's categories — is
    answered by the completion-only result (HCP 5.6); a re-delivered create
    0.2 or revise 0.3 at or after its disclosure's `useUntil` is too, whether
    create's own redelivery path or the spine's duplicate-execution record
    answers it (question 71). Import 0.2 is 0.1 read both ways; chunked
    finalize stages a valid 0.2 result.
  - Tests: `vta-hcp` `hcp_324c4ee_tests` (purpose required, checked, recorded;
    question 70; completion for a write-only grant, a revocation, revise and
    withdraw as the grant ends, and question 71 at and after `useUntil`; the
    completion result valid for every new version; create 0.1 unchanged);
    spine `hcp_question_70_*`, `hcp_question_71_*`, `hcp_6_1_5_2_*`,
    `hcp_import_0_2_*`, `the_superseded_create_0_1_is_unchanged`.
  - Files: `vti-specs-hcp` (the four pins; #1492's in-place changes to the
    earlier bundles), `vta-hcp/src/{lib,check,entries,entry_ops,provider,
    vta_provider,hcp_324c4ee_tests}.rs`,
    `vta-service/src/trust_tasks/{hcp,hcp_transfer,hcp_tests,mod,conformance}.rs`,
    `vta-sdk/src/{trust_tasks,retry_safety}.rs`, `vti-mcp-common/src/guard.rs`.

- [x] **A8 — Spine wiring.**
  - Acceptance: with the feature, discovery lists the six served `hcp/*`
    (seven since A7, thirteen since H1, fourteen with export, seventeen with the
    three 0.2 entry tasks, eighteen with `entries/get/0.3`, twenty-two with
    the four entry governance tasks, and four more with HCP 324c4ee's
    `entries/create/0.2`, `entries/{revise,withdraw}/0.3` and `import/0.2`;
    49 served versions on `main` now, with the work under "After V0")
    tasks, and without it none; `hcp/grants/revoked` has a `TASK_*` const and
    is not served; `hcp/*` over REST is refused; a missing proof is refused;
    the agent-sent tasks are admitted with no ACL entry only through
    `hcp::is_context_client_task`, after an ACL refusal, with zero authority;
    governance tasks and `hcp/entries/create` from Keyring need the admin
    role through `act_scope()` and carry no `accessToken`, and one whose
    proven `issuer` is not the enrolled admin DID is refused
    `permissionDenied`; `vta_call` refuses `hcp/*`; no token
    appears in the accepted-document store, the idempotency cache, the
    duplicate-execution record or a log (a new census asserts it);
    `spec_pin_census`, `every_uri_is_classified`,
    `every_public_task_is_proof_optional_and_read_only`, `error_code_census`,
    `response_record_census` and `payload_type_census` green, no allowlist
    grown.
  - Also: a refusal with a declared code is sent with that code's
    `retryable` (`with_retryable(code.retryable)`). The spine's
    `reject_declared` drops it today, and `hcp:invalidToken` reads
    `retryable: false` only because that is the default for an extended code.
    A2's `HcpError::refusal` returns the declared code; its standard codes go
    through `reject_with_code`.
  - Verify: `cargo nextest run -p vta-service --features hcp --locked` and the
    same without `hcp`; `cargo nextest run -p vta-sdk -p vta-mcp
    -p vti-mcp-common --locked`.
  - Files: `vta-service/src/trust_tasks/{mod.rs,hcp.rs,conformance.rs}`,
    `vta-service/src/trust_tasks/policy_gate.rs`,
    `vta-service/src/messaging/auth.rs`,
    `vta-sdk/src/{trust_tasks.rs,retry_safety.rs}`,
    `vti-mcp-common/src/guard.rs`, `vta-mcp/src/census.rs`,
    `vta-service/tests/it/main.rs`.
  - Deps: A2 (on `StubHcp` first).

- [x] **A9 — Integration tests.** *(#2874: Keyring over DIDComm through the embedded mediator; the transcript is `vta-service/tests/it/hcp_demo.transcript.golden.txt`. Since #2906 the agent uses its own mediator socket; the TSP relationship gate is exercised.)*
  - Acceptance: one `hcp_demo` module in the single `it` binary, file-level
    `#![cfg(feature = "hcp")]`, through `MockVta` with the `transport-harness` feature
    over TSP with real gates; the happy path and each refusal (another VID's
    token, a revoked grant, a wrong purpose, REST, revoke under an exhausted
    budget, a decline and a timed-out hold, each followed by a resubmission
    that gets `permissionDenied` and no grant) pass; the agent VID is a `did:webvh`; a transcript is recorded for
    the agent client's and Keyring's fakes. A failure seen only under load is
    re-run alone before it is called a regression.
  - Verify: `cargo test -p vta-service --features
    hcp,vta-test-support/transport-harness --test it --locked -- hcp_demo::`
    (`MockVta`'s transports are `vta-test-support`'s feature; a feature cannot
    reach a path-only dev-dependency). CI: *Feature combos (mediator-backed VTA)*.
  - Files: `vta-service/tests/it/hcp_demo.rs`.
  - Deps: A3–A6, A8.

## After V0

Landed on `main` after the V0 checklist, each detailed in [hcp.md](hcp.md)
and in `vta-service/CLAUDE.md` ("HCP provider"):

- [x] **C9 — persistent grants by election, and renewal** (#3022;
  trust-tasks-tf #1497): `hcp/grants/request/0.2`, `hcp/grants/elect/0.1`,
  `hcp/grants/renew/0.1` ([hcp.md](hcp.md) §4.1).
- [x] **Management Client tasks** (#3029; trust-tasks-tf #1501):
  `hcp/management-client/{get,set}/0.1`, `hcp/grants/request/0.3` and
  `hcp/disclosures/summary/0.2` with a per-grant `notice`; the Management
  Client as a list of keys, with delayed removal (#3034; trust-tasks-tf
  #1505, #1506) ([hcp.md](hcp.md) §4.4, §8).
- [x] **One-scan start** (#3030): `hcp/grants/fetch-request/0.1` served,
  `hcp/grants/issued/0.1` sent ([hcp.md](hcp.md) §5.3).
- [x] **Post-quantum DIDs** (trust-tasks-tf #1543): `hcp/management-client/
  {get,set,removal-notice}/0.2` and `hcp/grants/fetch-request/0.2`, each DID
  bounded at 4,096 characters; the 0.1 versions still answered.
  `hcp/management-client/{get,set,removal-notice}/0.3` (#1648): 8,192, for a
  post-quantum client's `did:peer:2`
  ([hcp.md](hcp.md) §4.4, §5.3).
- [x] **The one store** ([hcp-memory-one-store.md](hcp-memory-one-store.md)
  §9): the writer record on every memory item (#3028, phase 1);
  `hcp/context-sources/{set,get}/0.1` with the `credential/` provider
  exclusion (#3031; trust-tasks-tf #1503); HCP reads and writes through the
  person's context source (#3051, phase 2) and the migration of
  `hcp_entries` (#3054, phase 3); VC Evidence entries held in it (#3104).
  Phase 4, removing `hcp_entries`, waits a named release.
- [x] **VC Evidence (H3, part)**: verified on create and revise (#3040); the
  status re-check before disclosure, credential states and re-verification on
  import (#3063). Attestation authorizations (HCP 14.10) are not built.
- [x] **Keyring follow-ups** (#3045): the unverified requesting party in the
  consent, configurable C9 windows, an idempotent key sweep, revoke on
  `unknownRequest`, a per-grant relinquish budget.
- [x] **Hardening**: answered pushes planned by the transport a peer last
  spoke, in rounds (#3025), and a TSP attempt resent when its recipient comes
  back on TSP (#3032); TSP replies matched only from the peer asked (#3081);
  Data Integrity proofs verified only under the JCS suites
  (`vta_sdk::data_integrity_suites`, #3065); control characters refused in
  key-forming ids, and ids named in row values (#3077); the spine's large
  futures boxed for stack headroom (#3097).
- [x] **`pnm hcp` governance commands** (#3042), on the `vta-sdk` methods.
- [x] **`vta-hcp-client`** (#3079, #3083, #3094): the published Context
  Client, used by `vta-mcp`, with one-scan site support.

Still open:

- [ ] The lab run with the client team (CHECKPOINT V0, below).
- [ ] For the HCP editors: the discovery document, the conformance suite and
  the First-Party claim ([hcp-plan.md](hcp-plan.md) §3.4, V2).
- [ ] The DTG registry's review of the purpose IRIs (X5).
- [ ] X1's drafts filed with dtgwg-vti-spec.
- [x] Decision D1 in [hcp-mcp-binding.md](hcp-mcp-binding.md): route 1
  (2026-12-07). D2–D4 do not arise while routes 2 and 3 are parked.
- [ ] The informative Trust Task mapping for hcp-spec #74, offered by 18 Dec.
- [ ] An HCP task that issues a Management Client token: none does yet
  ([hcp.md](hcp.md) §4.4).
- [ ] Delegations (HCP 17): none are held.
- [ ] A hard delete against a redelivery of a response that carried the
  entry: to raise with the suite ([hcp.md](hcp.md) §12).
- [ ] Whether a `vta/memory` delete withdraws the entry: under discussion.
- [ ] `vta-hcp-client` follow-ups, among them proving the one-scan site
  support against a live VTA and mediator.

## Docs and the gate

- [x] **X3 — Docs with the code.**
  - Acceptance: [hcp.md](hcp.md) names where each invariant of A2–A8 is
    held; `vta-hcp/CLAUDE.md` lists them; `vta-service/CLAUDE.md` has the
    integration-flow entry; `//!` module docs cite requirement ids; no local
    or working-note paths in any tracked file.
  - Verify: `python3 scripts/check-docs.py`.
  - Deps: X0b; final text after A9.

- [x] **X4 — Merge gate and independent review.** *(The gate log and the review's findings: [hcp-demo-contract.md](hcp-demo-contract.md) §5.)*
  - Acceptance: the cheap required checks at every merge (`cargo fmt --all --
    --check`, `check-docs.py`, clippy `-D warnings` with and without `hcp`,
    `cargo deny check`, `scripts/check-authz-context-types.sh`,
    `cargo metadata --locked`, the lockfile checks); the full pre-push list at
    A9 and before the first full run, with known false failures recorded as
    such; every commit signed and signed off; the review findings fixed or
    listed.
  - Verify: the gate log in the demo contract.
  - Deps: A9.

- [ ] **CHECKPOINT V0** — the checks in [hcp-plan.md](hcp-plan.md) §6, "End of
  V0", all pass. *Gate: unblocks V1.* Everything VTI can
  show is ticked below; **the remaining exit item is the tunnelled lab run
  with the client team's agent client and Keyring**, which VTI cannot run
  alone.
  - [x] VTI's parts: A9 green; the full pre-push list green with known false
    failures recorded; clippy and the tests with and without `--features hcp`;
    discovery lists no `hcp/*` task without the feature; no census allowlist
    grown; the independent review's findings fixed or listed; X1's drafts and
    X2's questions written (the demo contract, §3–§5).
  - [x] A4 (`hcp/entries/{query,create}`) and A6 (`hcp/audit/read`,
    `hcp/disclosures/summary`, the event vocabulary's reads): `VtaHcp`
    answers every served task from its own modules, none from `StubHcp`'s
    fixtures; A9's demo shows all of it over TSP and DIDComm, and the full
    pre-push list is green on each PR.
  - [ ] **Remaining exit item: the demo script passing end to end on the
    tunnelled lab, twice, with the client team's agent client and Keyring**
    (their B and C tracks, and the D track's environment). Nothing on the VTI
    side is outstanding for it.
