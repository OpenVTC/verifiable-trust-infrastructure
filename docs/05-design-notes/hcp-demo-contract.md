# The Human Context Protocol in the VTA: the V0 demo contract

**Status:** frozen at X0 on 2026-11-28. The VTI and suite rows are recorded;
the client team records Keyring's, the agent client's and openvti-starter's
heads at their own freeze. The gate log and the independent review (X4) are §5.
**Companion to:** [hcp.md](hcp.md) (the design),
[hcp-plan.md](hcp-plan.md) (the plan, §3.1 X0–X2) and
[hcp-tasks.md](hcp-tasks.md) (the V0 checklist). The demo week is
[tasks/hcp-demo-plan.md](../../tasks/hcp-demo-plan.md).
**Owner:** Brendan Miller, Alberto Leon
**Last updated:** 2026-11-28

This note is what every V0 track builds against: the heads the demo is taken
from, the bundles pinned by digest, the fixtures the fakes start from, the
purpose IRIs, and the client contract agreed between A3/A4/A6 and the agent
client and Keyring. A change to anything here is a change to the contract and
is agreed by both sides before it lands. It also links the three VTI
specification drafts (X1) and lists the editor questions the demo's evidence
answers (X2).

---

## 1. Heads (X0)

### 1.1 VTI

| What | Head | Verified |
|---|---|---|
| X0b, the skeleton crates and the `hcp` feature | #2852, merged at `8a913f422` | merged on `main` |
| A1, the `hcp/*` 0.1 pin in `vti-specs-hcp` | #2859, merged at `99135490b` | merged on `main` |
| A2, `vta-hcp` core, the per-request check and `StubHcp` | #2862, merged at `f21f26ca7` | merged on `main` |
| A8, the spine wiring behind `hcp` | #2864, merged at `1c05769f1` | merged on `main`; every required check green on the PR |
| A3, the hold | #2867, merged at `25f4729fe` | merged on `main` |
| A5, revoke and the notice | #2871, merged at `1137c7e3d` | merged on `main` |
| A9, the demo end to end | #2874, merged at `89197e280` | merged on `main`; every check green, the demo in *Feature combos (mediator-backed)* |
| Holds swept, governance tied to the Management Client | #2875, merged at `d198e75cf` | merged on `main`; every check green |
| A4, entries query and create | #2880, merged at `dfee9227c` | merged on `main`; every check green |
| A6, the audit log and the disclosure summary | this PR | every check green before merge |
| The Trust Tasks stack | `trust-tasks-rs` 0.43.0 and `trust-tasks-build` 0.3.0 across the workspace (#2849, merged at `eb0e77b3a`), with `affinidi-messaging-sdk` 0.52.0 and the mediator 0.57.0 | `Cargo.toml` and `Cargo.lock` at `1c05769f1` |
| The demo's VTI baseline | `main` at `1c05769f1` (vta-service 0.89.0), which contains the `3ee07a12` pin [tasks/hcp-demo-plan.md](../../tasks/hcp-demo-plan.md) names as the floor | `git merge-base --is-ancestor` |

**The cited files since the design read them.** [hcp.md](hcp.md) was written
against `main` at #2823 (`0cc18df23`, 2026-11-26). Of the files it cites,
`trust_tasks/task_consent.rs`, `trust_tasks/consent_request.rs`,
`trust_tasks/policy_gate.rs`, `operations/vault/oob_sign_in.rs` and
`vti-common/src/trust_task_push.rs` have not changed since. Two have, and were
re-read: `messaging/auth.rs` gained the DID host's counterparty admission
(#2848) and A8's `hcp::is_context_client_task` hook (#2864);
`trust_tasks/mod.rs` gained dispatch rows for the calendar (#2853), the hosting
account (#2848, #2854) and the `hcp/*` tasks (#2864). Each is additive; none
changes what the design relies on.

**One library change not yet released.** The replay-exclusion change, a
handler keeping its response out of the replay record, is dtgwg-trust-tasks-tf
#1423, merged at `53ae241cd`. It is in the open release PR (#1425, `trust-tasks`
0.44.0 → 0.44.1, `@openvtc/trust-tasks` 0.31.13) and not yet published. VTI is
on 0.43 and does not take it in V0; the token-bearing response is kept out of
the duplicate-execution record by A8's own wiring.

### 1.2 The suite and its bundles

The suite is published and released but `draft`, so it may change in place;
V0 pins the bundles by digest and re-pins only by agreement
([hcp-plan.md](hcp-plan.md) §7).

- **Registry:** `https://trusttasks.org` (the lock's `registry` line).
- **dtgwg-trust-tasks-tf `main`:** the bundles below are byte-identical to
  those built from `main` at `53ae241cd` (2026-11-28) and at `5b5a39793`
  (#1401, the last change under `specs/hcp/` on `main`); nothing between the
  two changes them. The suite is taken from that range.
- **Checks:** `trust-tasks -C vti-specs-hcp check` passes (7 pinned task
  versions match the lock); a `trust-tasks update` of a copy against the
  published registry leaves every pin unchanged; the bundles built from
  `main` with `trust-tasks-codegen --bundles` hash to the same digests.

| Task | Version | Digest (`vti-specs-hcp/trust-tasks.lock`) |
|---|---|---|
| `hcp/grants/request` | 0.1 | `sha256:40fd6181cfdfb4bf36fc6d506b7c785a60902f5c8a3ff0dc684be585f6f27f7d` |
| `hcp/grants/revoke` | 0.1 | `sha256:81a2367dce9c221e648dd670035a771d450d990a6fedfb84eb79dccaa8cd7d84` |
| `hcp/grants/revoked` | 0.1 | `sha256:cea976657d8d0c651477e6b773d0b8cd7344f332ac761f1d96a19293eebc9fea` |
| `hcp/entries/query` | 0.1 | `sha256:0ab943e462141d4eea33bc0e71f887e3c389920b045af2b51b356f7648d69e00` |
| `hcp/entries/create` | 0.1 | `sha256:4b8446154872a42071981986aadabc57dc8135e26755fda77f6ca519fafce987` |
| `hcp/audit/read` | 0.1 | `sha256:6fddb4cbe14275fe38a44230b2dec294581d1553cb1e8e1594e6488928cb6b51` |
| `hcp/disclosures/summary` | 0.1 | `sha256:9f1f763bcd8eba7e7089a68115b45e60b078018da7056dc4d0f1f01ad41303f8` |

The suite's own demos pin the four tasks they use
(`hcp/grants/{request,revoke,revoked}`, `hcp/entries/query`) at the same
digests. Framework specs (`trust-task-next-step`, `trust-task-discovery`) are
not pinned in `vti-specs-hcp`.

### 1.3 Fixtures

- **`StubHcp`** (`vta-hcp/src/stub.rs`, `pub mod fixtures`) answers every served
  task from fixtures; each fixture validates against its task's pinned
  response schema (`stub_fixtures_validate_against_their_pinned_schemas` in
  `vta-hcp/src/tests.rs`, green on `main`). The agent client's and Keyring's
  fakes start from these and are regenerated from A9's transcript once it
  exists; no fake is written by hand after that.
- **The suite's golden transcript:**
  [`examples/hcp-demo-ts/transcript.golden.txt`](https://github.com/trustoverip/dtgwg-trust-tasks-tf/blob/53ae241cd/examples/hcp-demo-ts/transcript.golden.txt)
  with its scenario,
  [`examples/hcp-demo-ts/SCENARIO.md`](https://github.com/trustoverip/dtgwg-trust-tasks-tf/blob/53ae241cd/examples/hcp-demo-ts/SCENARIO.md).
  The Rust, Go and Dart ports (`examples/hcp-demo{,-go,-dart}`) print the
  same transcript byte for byte. It shows the decline and the expired hold the
  stage script leaves to A9.

### 1.4 Purpose IRIs

Published as `draft` in the DTG registry (trustoverip/dtgwg-vsc-registry #40,
merged at `e32366b`); each resolves with `application/ld+json`. The VTA reads
both from configuration, so a rename in review is a configuration change only.

| Purpose | IRI | Description shown at approval |
|---|---|---|
| task execution | `https://registry.trustoverip.org/dtg/purpose/task-execution/1` | "To carry out a task you asked for, and nothing beyond that task." |
| personalisation | `https://registry.trustoverip.org/dtg/purpose/personalisation/1` | "To tailor how it works for you, such as your preferences and tone, and to remember context between sessions." |

### 1.5 Heads owned by the client team

Owned by the client team; recorded at their freeze. VTI does not fill these in.

| Repository | Branch | Head | Recorded by, on |
|---|---|---|---|
| keyring-wallet (C track) | | | |
| `berkmancenter/vti-agent-connect` (B track) | | | |
| openvti-starter, demo variant (D track) | | | |
| The VTA image tag (D1) | | | |

## 2. The client contract

Agreed between the VTA (A3, A4, A6) and the agent client and Keyring. Each
item names where the VTA side is held; an item not yet built names its task.

1. **The consent request's effects.** The pending `task-consent/request`
   carries the HCP 6.1.6 items as effects of the six kinds published in
   [hcp.md](hcp.md) §5.1: `hcpClient`, `hcpCategory`, `hcpPurpose`
   (one with `choose: true` where the request names no purpose),
   `hcpUseUntil`, `hcpGrantTerm` and `hcpDirectives`, each with its `detail`
   shape and a `summary` a surface must show. Its envelope's
   `parentThreadId` equals the held `hcp/grants/request`'s `threadId`, and
   Keyring accepts the consent request only when it equals the `threadId` it
   scanned. *A3.*
2. **`useUntil`** on every V0 disclosure is the lesser of the time it is
   issued plus one hour and the grant's `expiresAt`
   (`vta_hcp::entries::use_until`; the cap is
   `policy::NO_ENDPOINT_USE_UNTIL`). *Held by A4.*
3. **`proofPurpose` `authentication`** on every `hcp/*` request: the agent's
   requests and Keyring's governance requests and `hcp/entries/create`. The
   spine passes a proven `issuer` only for a proof made for `authentication`
   (`vta_hcp::ctx::RequestOrigin`). The one exception is Keyring's
   `task-consent/decision`, which the VTA accepts only for `assertionMethod`,
   so the admin DID carries both.
4. **A resubmission gets a new token.** On an approved thread, within the
   hour, a resubmission gets the same `grantId` and a newly minted token, with
   no second `grant.issued`; earlier tokens under that grant stay valid until
   the grant ends. The VTA keeps only token hashes, so it never repeats a
   token. `tokenExpiresAt` equals the grant's `expiresAt`. *StubHcp does this
   today; A3 keeps it.*
5. **Lexical ordering, not filtering.** `hcp/entries/query` orders the
   entries the grant covers by a lexical match on the query text, recency
   breaking ties, and reports `minimization.method` `lexical`. An entry that
   does not match is ordered last, not dropped; the cap (the lesser of
   `maxEntries`, default 5, and 20) is the only thing that cuts the list.
   *Held by A4 (`vta_hcp::query`).*
6. **A `model-inferred` create is refused `malformedRequest`.** The VTA
   accepts `person-declared` entries only until the Memory Manager Profile
   (H3), and says so: the refusal's `message` names HCP 15.1. *Held by A4
   (`vta_hcp::entries::MODEL_INFERRED_REFUSED`).*
7. **HCP audit rows are in the chain.** Every HCP event is an `hcp.*`
   `VtaOperation` dotted action in the hash-chained `audit` sink; the index
   `hcp/audit/read` and `hcp/disclosures/summary` read is the
   `hcp_audit_index` keyspace, a projection rebuilt from the chain, never a
   record of its own (`vta-keyspaces`, `HCP_AUDIT_INDEX`).
8. **One `events` module.** `vta_hcp::events` is the single source of the
   vocabulary (`HcpEventKind::ALL`) and the only writer of `hcp.*` rows
   (`record`, and `record_best_effort` for revocation); no other module names
   an `hcp.*` action as a literal. *A6 builds the reads over it
   (`vta_hcp::{audit,disclosures}`); a read appends no HCP event and is
   itself recorded as an `audit.read` VTA operation (VTI-AUD-006).*
9. **What a create answers.** Keyring's tokenless `hcp/entries/create`
   answers the whole `Entry` (its `id`, `record.version` and provenance), as
   the suite's create "Response" gives a requester that is not a Context
   Client; a create under a token answers a `Disclosure` with the entry's
   grant-scoped `ref`. `StubHcp`'s fixture answered a `Disclosure` either way,
   so a fake built from it reads Keyring's answer from the transcript (§5)
   instead. A re-delivered create (the same document `id`) gets the same
   answer and no second `context.created`. *Held by A4
   (`vta_hcp::entries::create`).*
10. **Keyring's `subject.id` is learned from the first create.** The
    person's id, as Keyring sees it, is the VTA's pairwise id for the
    Management Client's DID: the same construction as every client's
    pseudonym, stable across restores, equal to no client's
    ([hcp.md](hcp.md) §4.4). Keyring cannot compute it, so on a tokenless
    `hcp/entries/create` the VTA ignores the `subject.id` sent (any value is
    accepted) and stores, asserts (`assertedBy`) and audits the entry under
    its own id. Keyring reads its id from the first create's `Entry`
    (`subject.id`) and caches it; later creates may send it or anything else.
    The `context.created` event names the person by it
    (`participants.authorizingPrincipal` in `hcp/audit/read`), never by the
    admin DID. The VTA's reading, pending HCP confirmation (§4, "Questions to
    raise"). *Held by A4 (`vta_hcp::entries::{create, person_subject_id}`).*

## 3. The VTI specification drafts (X1)

Three separate texts, as [hcp.md](hcp.md) §12 requires. Each is a draft, not
filed in V0; the final text follows A9, and each is filed to dtgwg-vti-spec as
its own PR before any VTI PR leaves draft ([hcp-plan.md](hcp-plan.md) §3.1).

- [Appendix F divergence entries](hcp-spec-drafts/appendix-f-divergences.md):
  what the VTA does instead of VTI-ACL-001, VTI-TRN-029 and
  VTI-TRN-002/VTI-OPS-092, in the register's form.
- [The `VTI-HCP-*` change proposal](hcp-spec-drafts/vti-hcp-change-proposal.md):
  a chapter for a VTA acting as an HCP provider, the new `HCP` area, and the
  amendments to VTI-ACL-001 and VTI-TRN-029 it needs.
- [The Appendix H change](hcp-spec-drafts/appendix-h-purpose-iris.md): each
  purpose's DTG registry IRI canonical, the bare name a deprecated alias mapped
  to the IRI before the exact comparison of VTI-ACL-109.

## 4. The editor questions and the demo's evidence (X2)

N1–N10 are in the suite's
[`specs/hcp/_shared/0.1/QUESTIONS.md`](https://github.com/trustoverip/dtgwg-trust-tasks-tf/blob/53ae241cd/specs/hcp/_shared/0.1/QUESTIONS.md)
as questions 44–52 and 16 (checked on `main` at `53ae241cd`), each with the
HCP sections it reads and the assumption the suite takes. Beside them are
37, 46 and 56, which the suite lists as most important. **They are sent with
the working demo, not before**; an answer changes the suite, and
[hcp.md](hcp.md) follows it.

The evidence for each comes from A9's transcript,
[`vta-service/tests/it/hcp_demo.transcript.golden.txt`](../../vta-service/tests/it/hcp_demo.transcript.golden.txt),
recorded by `vta-service/tests/it/hcp_demo.rs` from the agent client's and
Keyring's fakes in the suite's transcript form, unless the row says otherwise.
Keyring sends over DIDComm and the agent over TSP, each through the embedded
mediator: the agent uses its own mediator socket; the TSP relationship gate is
exercised (#PRNUM; before it, the agent's envelopes entered at
`messaging::tsp_inbound::dispatch_one`).
Its sections are cited below as "§n". Run it with `cargo test -p vta-service
--features hcp,vta-test-support/transport-harness --test it -- hcp_demo::`.

| Question | This work | HCP | Suite's assumption | Evidence from the V0 demo |
|---|---|---|---|---|
| 37 | | 1.6, 5.4, 9.1, 10.1, 6.1.9 | Another carriage may carry governance for a Management Client | Keyring's `hcp/grants/revoke` (§10) and `hcp/audit/read` (§9) over DIDComm, signed by the admin DID with no token, and its `hcp/disclosures/summary` (§16) and `hcp/audit/read` (§17); the agent, a Context Client, refused both (§18) |
| 46 | N3 | 3.12, 3.11 inv. 14 | None yet | None from A9: the demo agent answers deterministically and sends nothing to a model provider, so it avoids the question |
| 56 | | 3.2.3 | `accessToken` optional on governance and create; the issuer authenticated by its proof | Governance with no token from the enrolled admin DID (§9, §10); `hcp/*` over REST refused `permissionDenied` even from it (§8). Another issuer refused is held by the spine's unit tests (`hcp_4_4_*`), not the transcript |
| 44 | N1 | 10.5 | None yet | None: V0 has no stdio bridge, and `vta_call` refuses `hcp/*` |
| 45 | N2 | 3.2.8, 12.1, 10.5 | The plugin's publisher | The `hcpClient` effect's `operator`, taken from VTA configuration, never from the request |
| 47 | N4 | 10.1, 12.2 | None needed: not offered | None: no MCP Binding in V0 |
| 48 | N5 | 20.2, 12.2 | None yet | None: no test hook in V0 |
| 49 | N6 | 5.5, 9.3, 6.2.2 | `permissionDenied`, the one fixed message | Another VID's token refused `permissionDenied` with the fixed message, the audit row carrying `security_alert` (§6) |
| 50 | N7 | 3.12, 6.1.5, 5.2.8 | Another person is such a party; sharing only under `onwardSharing` | None: rooms and onward sharing are V1 |
| 51 | N8 | 6.4, A.3 | An absolute URI under the definer's domain, `deny` or `permit`, applied in code | None: directives are V1 |
| 52 | N9 | 3.2.8, 6.1.5, 6.1.6, 12.2 | The suite keeps its refusal; the demo's departure is declared | A held request from an unregistered `did:webvh` `issuer` (§1), registered at approval with the name the person confirmed and the `issuer` VID as its notice VID (§2–§4) |
| 16 | N10 | 9.9 | A fresh document per attempt, a stable `noticeId`, nothing after 24 hours | The notice's first attempt pushed to the registered VID with `threadId` = `noticeId` (§11), and the acknowledgement stopping the retries and recording `revocation.notified` (§12). Repeated attempts are held by the push engine's tests, not the transcript |

The same transcript also evidences questions 2 (the revoked grant's token
answered `hcp:invalidToken`, §13), 39 (a decline and an expired hold, each
followed by a resubmission answered `permissionDenied`, §14 and §15) and 58
(`minimization.method` `lexical` on the query, §5, ordered by A4's lexical
match over the entry Keyring wrote in the same section).
Question 59: the summary reads `none` while a notice is retried (the spine's
`hcp_8_6_*` test, before the acknowledgement) and `delivered` once the
client acknowledges (§16), from the client's most recent notice.

### 4.1 Questions to raise

Proposed for the suite's `specs/hcp/_shared/0.1/QUESTIONS.md`, as a new
question, sent with the others above. Not filed from this repository.

> **The Management Client's view of the Context Subject's identifier.**
> HCP 3.4 has each party see the Context Subject only through its own
> pseudonym, and `hcp/entries/create` says a client-supplied `subject.id` "is
> the per-client pseudonym from its grant". A Management Client writing for
> the person with no `accessToken` (question 56) holds no grant, so no
> pseudonym was ever issued to it. Which `subject.id` does such a create
> carry, and which does the provider store, record as `assertedBy` and name
> the person by in its audit events?
>
> *Sections:* HCP 3.2.3, 3.4, 4.2, 5.2.3, 8.2. *Related:* questions 22, 53, 56.
>
> *Assumption taken (the VTA's reading, pending confirmation):* the provider
> derives the Management Client's view of the person exactly as it derives
> every client's pseudonym, keyed by the Management Client's identifier, so
> it is stable and correlates with no client. On a tokenless create the
> provider ignores the `subject.id` sent and stores, asserts and audits the
> entry under that pseudonym, and its response's `Entry` carries it, from
> which the Management Client learns it. The provider cannot require an
> exact match, because the client cannot compute a keyed hash under the
> provider's secret before its first create.
>
> *Alternatives:* (a) the provider issues the Management Client its
> pseudonym at enrolment and refuses a create naming another; (b)
> `subject.id` is optional, or omitted, on a tokenless create, and the
> provider fills it in.

**V0's remaining exit item** is the tunnelled lab run, twice, with the client
team's agent client and Keyring (hcp-tasks.md, CHECKPOINT V0). Every VTA task
the demo uses is served by its own module; none answers from `StubHcp`'s
fixtures, whose only remaining use is as the starting point of fakes and in
tests.

## 5. Gate log (X4)

### 5.1 The full pre-push list

Run on 2026-11-28 on macOS (arm64), `rustc` 1.100.0, over `main` at
`e4d4676f1` with #2874 (A9), #2875 (sweep and governance) and this PR's docs
merged locally; every cargo command `--locked`. The review fixes of §5.2 came
after it: for them `cargo nextest run -p vta-hcp`, the `hcp` tests below, fmt,
clippy with and without `hcp` and `check-docs.py` were run again, and CI ran
everything on the PR.

| Check | Result |
|---|---|
| `cargo fmt --all -- --check` | pass |
| `python3 scripts/check-docs.py` | pass |
| `cargo clippy --workspace --all-targets -- -D warnings` | pass |
| `cargo clippy -p vta-service --features hcp --all-targets -- -D warnings` | pass |
| `cargo clippy -p vta-service -p vta-test-support --features hcp,vta-test-support/transport-harness --all-targets -- -D warnings` | pass |
| `cargo deny check` | pass (advisories, bans, licenses, sources ok; one "unmatched skip configuration" warning, not a failure) |
| `scripts/check-authz-context-types.sh` | pass |
| `cargo metadata --locked` (lockfile resolves) | pass |
| `scripts/check-lockfile-self-pins.sh`, `check-workspace-version-reqs.py`, `check-nitro-copies-every-member.py` | pass |
| `python3.14 scripts/check-release-bump-sizes.py` | pass (42 published members; no version moved, so rules 2 and 3 are no-ops on a feature PR) |
| `cargo nextest run --workspace --exclude vtc-service --exclude vtc-client` | pass: 7812 passed, 23 skipped |
| `cargo test --workspace --exclude vtc-service --exclude vtc-client --doc` | pass |
| `cargo nextest run -p vtc-service -p vtc-client` | pass: 3909 passed, 1 skipped (`VTC_SKIP_ADMIN_UI_BUILD=1`: the admin UI's npm build is its own CI job) |
| `cargo test -p vtc-service -p vtc-client --doc` | pass |
| `cargo test -p vta-service --features hcp,vta-test-support/transport-harness --lib --test it -- hcp` | pass: the spine's 35 `hcp` tests (36 after §5.2) and `hcp_demo` |
| `cargo nextest run -p vta-hcp`; `cargo test -p vta-hcp --doc` | pass: 41 (43 after §5.2) |

**Known false failures:** none in this run. Two things are worth knowing
when reading a red run: `hcp_demo` compares a transcript, so an intended
change to any `hcp/*` reply shows as a diff at a line (rerun with
`HCP_DEMO_BLESS=1` and review the golden file's diff); and the
transport-harness tests share one embedded mediator per test, so a failure
seen only under a loaded machine is re-run alone before it is called a
regression (hcp-tasks.md A9).

**Census allowlists:** none grown by A9, X3 or X4. Every commit is signed
and signed off (DCO green on each PR).

### 5.2 The independent review

A review with no context from the implementation read
`git diff 8a913f422^..origin/main -- vta-hcp vta-service/src/trust_tasks/hcp.rs
vta-service/src/operations/hcp.rs vta-keys/src/custody.rs vta-config` at
`e4d4676f1` for correctness and security (token handling, the per-request
check, admission, consent binding, notices, key custody, `[hcp]`). It found no
high-severity issue. Token handling, the per-request check and its typestate,
admission, the consent's binding to its approver and digest, the notice's
sender checks, revocation's exemption and the custody path were found sound.

| # | Finding | Severity | Disposition |
|---|---|---|---|
| M1 | The single-use approval was consumed before the provider decided, so a failed issue (audit or seed store down) read the next resubmission as "lapsed" and ended the thread for good | medium | **Fixed** (this PR): `request::issue` claims the hold by compare-and-set and puts it back to pending on failure; `handle_grants_request` puts the approval back. Tests: `vti_aud_003_*` in `request_tests.rs`, `hcp_5_2_a_failed_issue_keeps_the_persons_approval` |
| L1 | Two resubmissions racing on one approval: the loser could end, as timed out, a hold the winner was approving | low | **Fixed**: every hold change is a compare-and-set (`HcpStores::replace_hold`); a consent read as spent while the hold is live is held, not ended. Test: `hcp_question_39_a_racing_resubmission_never_ends_a_hold_being_approved` |
| L2 | Two first submissions on one thread both stored a hold, so the person could be asked twice | low | **Fixed**: a new hold is stored only if absent (`insert_hold`), and withdrawn if another issuer took the thread meanwhile |
| L3 | A thread id holding a NUL shared another thread's key prefix and could block it as "another issuer" | low | **Fixed**: `holds_on_thread` compares the thread id. Test: `hcp_grants_request_rule_3_a_nul_in_a_thread_id_does_not_block_another_thread` |
| L4 | Notice state was read-modify-write: a counted attempt could undo an acknowledgement, and `revocation.notified` be recorded twice | low | **Fixed**: `notify::{attempted, end, notice_answered, expire_due}` write by compare-and-set and record the event only when their write ended the notice |
| L5 | A first notice attempt that cannot be queued (no VTA DID, signing fails, no transport) is never retried; the notice reads pending, then abandoned at 24 hours | low | **Fixed** in #2899: the push sweep's HCP hook (`trust_tasks::hcp::requeue_notices`) queues again, through the same push engine, every notice still pending inside its 24 hours that no unsettled push carries (`vta_hcp::notify::unsent`, `vti_common::trust_task_push::unsettled_threads`), after a one-minute grace for the revoke's own attempt; the 24 hours still run from `first_attempt_at`, and acknowledgement and abandonment are unchanged. Tests: `hcp_6_2_3_a_notice_whose_first_attempt_was_not_queued_is_queued_again_and_acknowledged`, `hcp_6_2_4_a_notice_never_queued_is_abandoned_after_24_hours`, `hcp_8_a_notice_no_push_carries_is_queued_again_until_its_24_hours` |
| L6 | Governance accepted any unrestricted admin, not the Management Client | low | **Fixed** in #2875: only the resolved Management Client DID |
| I1 | A wrong-VID refusal's row names the presenter, not the grant whose token leaked | info | **Fixed** in #2899, with no change to a published type: the per-request check's refusal row is built by `vta_hcp::check::denied_event`, which adds the presented token's grant to a `WrongClient` row (and the `security_alert` log line); the wire answer is built from the error alone, still `permissionDenied` with the fixed message. Tests: `hcp_question_49_*` in `vta-hcp` and the spine |
| I2 | `hcp_holds` and `hcp_tokens` were never pruned | info | **Holds fixed** in #2875 (`sweep_ended_holds`); **token rows fixed** in #2899: `vta_hcp::check::sweep_ended_tokens`, on `operations::hcp::sweep_loop`, forgets the hash of a token whose grant is tombstoned or not active, past `expiresAt` (a persistent grant's token past its own 24 hours), or not stored; a pruned token answers `hcp:invalidToken` as an unknown one does. Test: `hcp_6_2_2_an_ended_grants_token_hash_is_pruned_and_still_invalid`; `hcp_token_census` unchanged |
| I3 | `hcp/audit/read` and `hcp/disclosures/summary` answer `StubHcp`'s fixtures | info | **Fixed** by A4 and A6: `VtaHcp` delegates nothing to `StubHcp` |
| I4 | Client-written text (an unknown purpose's description, a custom category, `requestingParty`) reaches the consent summaries verbatim | info | **Accepted**: the client is named in `hcpClient`; marking the agent's own words is Keyring's C1 rendering and a V1 effect-shape question |
| I5 | A keyed `hcp/entries/create` replay after revocation is answered from the idempotency cache | info | **Accepted**: nothing new is written or disclosed; the cache returns the earlier answer, as for every keyed task |
| I6 | The plaintext token also lives in un-zeroized `String`s at the wire boundary; `token.rs` says "OS RNG" where it is `ThreadRng` | info | **Accepted** (unavoidable at the wire); the doc is corrected in this PR |
| I7 | `VerifiedGrant` is unforgeable only given an honest `RequestOrigin` from the spine | info | **Accepted**: by design (hcp.md §4.2); `origin_of` reads only a verified proof |
