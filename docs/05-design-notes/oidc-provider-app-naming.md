# OIDC provider: naming the app in the wallet (plan step 7, breakdown)

Status: **implementation breakdown for maintainer review. Nothing is built.** It splits step 7 of
[`oidc-provider-plan.md`](oidc-provider-plan.md) into tasks that one implementer can take, in the plan's task format, and
records what reading the code and the specification repositories on 2026-12-19 changed about the step.
Companion to: [`oidc-provider.md`](oidc-provider.md) (§3.14, decision G5) and the plan.
Owner: Brendan A. Miller (proposer).
Last updated: 2026-12-19.

## 0. Summary

The wallet's approval names the provider, not the app behind it. Step 7 makes step 2 of `auth/oob` carry the app's name
and origin, from the provider's configuration, so the wallet can show them before the person decides. Three
specification and code changes follow each other:

1. **Specifications** (other repositories, other owners; drafts exist, nothing is opened): a new `auth/oob/prove` version
   (**0.7**, not "after 0.5": 0.6 was merged on 2026-12-18) with an optional `application` (`name`, `origin`) on a `login`
   step 2, and VTI-LNK-104 amended so a reader shows it beside the recorded name and origin, never in place of them.
2. **This workspace:** pin 0.7 (7a-1), serve it in `vti-oob-server` with a host hook (7a-2), and fill it in from the
   client's configuration in the provider (7b).
3. **The wallet** (Keyring repository): show it (7c).

What reading changed. **Task 7a is larger than the plan says** (§1): `vti-oob-server` at `main` serves the 0.2/0.3 family
only, and the version 0.7 belongs to (claim 0.4, respond 0.4, grant 0.4, identify 0.2) is being added by draft PR #3417.
7a-2 is written on top of #3417 and cannot start before it lands.

### Investigated and assumed

| Part | Status |
|---|---|
| Which `auth/oob/prove` versions exist and what 0.6 changed; the family set 0.7 pairs with | **Investigated** in `dtgwg-trust-tasks-tf` `main` (`specs/auth/oob/`, `_shared/0.2/CONVENTIONS.md`) |
| That the grant already binds step 2 whole (`contextDigest` over step 2 as signed, proof included) | **Investigated** in `prove/0.6` and the tf allowlist entry for `grant/0.4`; the check at `respond` in `vti-oob-server` (draft #3417 `tasks.rs`, `step2_digest`) |
| What `vti-oob-server` serves at `main` and in #3417; which versions `vti-specs-core` pins | **Investigated** (`src/types.rs`, `src/tasks.rs`, `trust-tasks.toml`, `gh pr view 3417`) |
| How the VTI-LNK text is amended and how identifiers are treated | **Investigated** (`STRUCTURE.md`; amendments in place in dtgwg-vti-spec #72, #73) |
| What the wallet shows and which `auth/oob` versions it speaks | **Investigated** in one Keyring checkout (`keyring-wallet2`, branch `docs/sedi-s5-docs`: prove 0.3 at most). That checkout may lag Keyring's main: **assumed** (A5) |
| That the provider can resolve a request's client at step 2 through `oob_bindings` | **Assumed** from plan §1.3 and note §3.2 rule 3; the crate does not exist yet (A6) |
| That a real wallet and provider interoperate on 0.7 | **Not run**; task 7d |

## 1. What changed since the note was written

- **The version is 0.7.** The note (§3.14) read `dtgwg-trust-tasks-tf` at `221112ab`, where the latest `prove` was 0.5.
  On 2026-12-18 `783be3910` (tf #1595) added `claim` 0.4 and `prove` 0.6 (step 1 and step 2 signed for `authentication`,
  addressed to the lock key). The draft adds 0.7 on top, declaring `extends: "0.6"` (it only adds an optional member), so
  a wallet that implements 0.6 accepts a 0.7 step 2 and ignores `application`. It does not touch `auth/oob/grant`.
- **`vti-oob-server` serves one version of each task.** At `main` (`982040c44`): `request/0.2`, `claim/0.2`, `prove/0.3`,
  `respond/0.3` (carrying `grant/0.3`), `redeem/0.2`, `cancel/0.1`; steps 1 and 2 are signed for `assertionMethod`
  (`sign_step`). `vti-specs-core` pins more (claim 0.4, prove 0.6 since #3394) but nothing serves it. Draft #3417
  (`feat/oob-claim04-prove06`, head `71acb5605`) serves the operational exchange (`claim/0.4`, `prove/0.6`, `respond/0.4`
  with `grant/0.4`, `identify/0.2`) beside the attested one, through `OobHost::sign_step(response, StepProof)` and
  `serves_attested_steps`, and keeps the step-2 digest and the grant-version pairing per request.
- **The provider must serve the operational exchange.** It has one service key set and no level-1 attestation question;
  plan §3.3's `sign_step` row ("`assertionMethod` key") predates #3417 and needs the `Authentication` case (a correction
  to plan task 1b, listed in §4, not made here).
- **The wallet side is a separate chain.** The wallet must speak the operational exchange before it can speak 0.7
  (assumed to be Keyring's own plan, A5). Its version fallback (newest first, then older) is what keeps a new wallet
  working with a provider that serves only 0.6.
- **LNK numbering.** dtgwg-vti-spec identifiers are permanent but a requirement is amended in place (#72, #73 changed
  VTI-LNK-104 and -107 under their own ids). `main` ends at VTI-LNK-131; open PR #193 registers 132 to 139, so a new id
  would be VTI-LNK-140.

## 2. Tasks

```mermaid
flowchart LR
    G["7.0 gate: specs merged, #3417 merged, core built"] --> A1["7a-1 pin prove 0.7"]
    A1 --> A2["7a-2 vti-oob-server: serve 0.7, host hook"]
    A2 --> B["7b provider: name from client config"]
    B --> D["7d lab run"]
    C["7c Keyring shows it (other repository)"] --> D
    A2 --> C
    D --> E["7e docs: note, plan, README"]
```
*7a-1 and 7a-2 can be one session. 7b needs 7a-2; 7c needs only the specification and can start with 7a-1.*

#### Task 7.0: gate (no PR)
Starts only when each of these is true, checked against the system of record, not remembered:
- `https://trusttasks.org/spec/auth/oob/prove/0.7` serves, and `trust-tasks -C vti-specs-core add auth/oob/prove/0.7`
  succeeds (the bundle is fetched and its digest checked). It is the tf PR merged **and** deployed.
- The VTI-LNK-104 revision is merged in `dtgwg-vti-spec` (`gh pr view` on it; the text of `spec/07a-links.md` on `main`).
- Draft #3417 is merged (`gh pr view 3417 --json state`), or its commits are the base of 7a-2.
- The provider core (plan steps 1 to 4) is merged: 7b edits `vti-oidc-provider`.
If one is not true, stop and write down which. **Stop and ask** if the merged `prove/0.7` differs from the draft in the
`application` member's name, shape or bounds: the tasks below change with it.

#### Task 7a-1: pin `auth/oob/prove/0.7` (`vti-specs-core`, PR)
- **Change:** `trust-tasks -C vti-specs-core add auth/oob/prove/0.7` (makes `"auth/oob/prove"` read
  `["0.3", "0.4", "0.5", "0.6", "0.7"]`), then `git add trust-tasks.toml trust-tasks.lock trust-tasks/`, then
  `trust-tasks -C vti-specs-core check`. Per the root `CLAUDE.md` "Pinning a task version"; no `version =` edit.
- **Tests:** the facade test `the_generated_tables_are_disjoint`; `cargo build -p vti-specs-core` generates
  `auth::oob::prove::v0_7` with the `application` member (a unit test in `vti-oob-server` in 7a-2 uses it).
- **Acceptance:** `trust-tasks check` passes offline; only the three files change.

#### Task 7a-2: serve 0.7 and let a host name the application (`vti-oob-server`, PR)
- **Why.** Plan task 7a and note §3.14: "a way for the host to name the application for a request; hosts that name none
  are unchanged."
- **Change** (names are proposals; follow #3417's shapes for `PROVE_V0_6_TYPE`, `ProvePayloadV0_6`, `Step2V0_6`):
  - `types.rs`: `PROVE_V0_7_TYPE`, `ProvePayloadV0_7`, `Step2V0_7`, and an `Application` value type whose only
    constructor validates the schema's bounds (name 1 to 128 characters after trimming, no control or bidirectional
    override characters; origin an `https` origin with no path, query or fragment, at most 2,048 characters). A host cannot
    hand the library a value that would make an invalid step 2.
  - `tasks.rs`: add `PROVE_V0_7_TYPE` to `URIS`, and to `Exchange::Operational`; `handle_prove` builds a 0.7 step 2 as it
    builds 0.6's. The grant version it offers is `grant/0.4`, as for 0.6, and `respond` pairs it the same way.
  - `host.rs`: a defaulted `async fn application(&self, record: &OobRequest<Self::Audience>) -> Option<Application>`
    returning `None`. It is asked only for a `login` request answered at 0.7, at step 2, with the stored request, and
    nothing the starter or the wallet sent at `prove` (the `identify`, the number). Nothing else about step 2 changes.
  - `README.md`: the served versions, the hook, and that the name is the host's statement.
  - `vtc-service` is not touched: its `OobHost` inherits the default (`None`), so its step 2 is unchanged.
- **Tests** (`tests/flow.rs`, as #3417's): `a_prove_07_step_2_carries_the_application_the_host_names`,
  `a_prove_07_step_2_without_a_named_application_has_no_application_member`,
  `a_prove_06_step_2_never_carries_application_whatever_the_host_names`,
  `the_hook_is_given_the_stored_request_and_nothing_the_wallet_sent`,
  `a_grant_over_a_step_2_whose_application_was_changed_is_refused` and
  `a_grant_over_a_step_2_whose_application_was_removed_is_refused` (the fake wallet edits step 2 after it verified it,
  then builds the grant over its own digest: `contextDigest` no longer matches the stored one, as `respond` already
  checks), `application_refuses_an_empty_name_a_path_an_http_origin_and_a_control_character`,
  `the_attested_and_the_0_6_exchanges_are_unchanged` (existing tests keep passing).
- **Acceptance:** all existing `vti-oob-server` and `vtc-service` oob tests unchanged and passing; the semver report reads
  additive (a defaulted trait method, new items). Root `CLAUDE.md` workspace set before the PR.
- **Stop and ask** if `Exchange::Operational` cannot carry a second `prove` version without changing #3417's per-request
  `step_proof`/`grant_type` rows (stored rows must still load).

#### Task 7b: the provider names the app from the client's configuration (`vti-oidc-provider`, PR)
- **Why.** Plan task 7b. The app's name is the provider's statement and must not be something the app, the browser or
  the wallet can choose per request (spec: the service takes it from its own configuration).
- **Change:**
  - `config.rs`: two optional keys on `[[clients]]`: `app_name` and `app_origin`. Both or neither, except that when only
    `app_name` is set the origin is the origin of the first `redirect_uris` entry (**Assumption:** it is the best signal
    the provider already holds and a default saves an operator an error; fallback: both keys required together). `check
    --config` refuses: a name outside 1 to 128 characters after trimming, a control or bidirectional override character,
    an origin that is not an `https` origin without a path, and unknown keys as for every other setting. No key set: the
    client names no app, and its step 2 is unchanged.
  - `oob_host.rs`: `ProviderOobHost::application(record)` reads `oob_bindings[record.request_id]`, then the
    authorization request, then the client's configuration, and returns its `Application`. It reads no request parameter,
    header or cookie; a missing binding or client returns `None`.
  - The confirmation page keeps naming the app (plan fallback); nothing there changes.
  - `README.md`: operator section "Naming the app in the wallet": what the two keys do, that the wallet shows them as the
    provider's statement and does not verify the app, and that a wallet at 0.6 shows only the provider.
- **Tests** (Rust, through the door with the fake wallet): `step_2_names_the_configured_application_of_the_client_that_started_the_request`,
  `two_clients_started_two_requests_and_each_step_2_names_its_own_app` (no bleed between them),
  `a_client_with_no_app_name_gets_a_step_2_without_application`,
  `a_request_parameter_cannot_name_the_application` (`/authorize` with `app_name`, `client_name`, `name`, `origin`,
  `application`: ignored), `a_wallet_at_prove_06_signs_in_as_before`,
  `a_grant_over_an_altered_step_2_is_refused_at_the_door`, `check_refuses_app_name_outside_the_bounds`,
  `check_refuses_an_app_origin_with_a_path_or_http`, `app_origin_defaults_to_the_first_redirect_uri_origin`.
- **Acceptance** (plan step 7): step 2 carries the configured name and origin of the client that started the request and
  no other; a grant over an altered step 2 is refused; a wallet at an older version signs in as before. Definition of
  done as plan §0.2.

#### Task 7c: the wallet shows the application (Keyring repository, not a PR here)
Planned in Keyring's own plans, as step K is. What this workspace needs from it:
- Speak the operational exchange (claim 0.4, prove 0.6, respond 0.4, grant 0.4, identify 0.2) if it does not yet (A5), and
  try prove 0.7 first, then 0.6 (the wallet's existing newest-first version fallback: a service that does not serve a
  version refuses it as unsupported before touching the request).
- On a `login` step 2 that carries `application`: show its name and origin on the approval screen, marked as what the
  service says, **beside** the service name and portal origin from the wallet's own records and never in place of them
  (VTI-LNK-104 as amended); never use it in the name comparison; refuse a `deviceEnrol` step 2 that carries it.
- Tests named for the behaviour (the existing `SignInScreen.test.tsx` shows the pattern), including: the service row is
  unchanged with and without `application`, and a 0.6 step 2 shows no application row.

#### Task 7d: lab run (no PR; results in 7b's PR body)
Provider with two clients (one with `app_name`, one without) behind the plan's lab setup (1e), signed in with a wallet
that speaks 0.7 and with one that speaks only 0.6; check the approval names the app for the first client only, that the
wallet's own service row is unchanged, and that tampering with step 2 in a proxy gets a refused grant. Not done until
run; the code reading in 7a-2 and 7b does not replace it.

#### Task 7e: documents (PR)
Plan `Status:` names the step; note §3.14 is updated to the merged versions (0.7, the real LNK id, the commit ids it
cites); plan §3.3's `sign_step` row and task 1b gain the `Authentication` case (§1); `docs/README.md` index row.
Documents only, `python3 scripts/check-docs.py`.

## 3. Testing summary

| Claim | Proved by | Where |
|---|---|---|
| Step 2 names exactly the client's configured app | 7a-2, 7b | `vti-oob-server/tests/flow.rs`, `vti-oidc-provider/tests/` |
| No request parameter names the app | 7b | `tests/` |
| A grant over an altered step 2 is refused | 7a-2, 7b | as above |
| A wallet at 0.6 signs in as before; hosts that name none are unchanged | 7a-2, 7b; lab 7d | as above; lab |
| The wallet shows it beside, not instead of, the service's own name and origin | 7c; lab 7d | Keyring tests; lab |

Requested testing requirements: none beyond the above.

## 4. Blocked on whom, and what stays open

| Item | On whom | Blocks | Meanwhile |
|---|---|---|---|
| `auth/oob/prove` 0.7 merged and published | `dtgwg-trust-tasks-tf` maintainers | 7a-1 onward | the confirmation page; one provider per app |
| VTI-LNK-104 revision merged | `dtgwg-vti-spec` editors | 7c (what a reader must do); not 7a/7b | as above |
| Draft #3417 | its author and VTI maintainers | 7a-2 | 7a-1 can be built |
| The wallet speaks the operational exchange | Keyring | 7c, 7d | the confirmation page |

Open for the specification editors, to be settled in their repositories (no recommendation changes this plan):
**amend VTI-LNK-104 in place or register a new identifier.** Recommendation: amend in place, as #72 and #73 did, because
the rule is about what 104 already governs (what a reader shows before approval) and a second identifier would split it.
Pros: one place to read, no registry change. Cons: a reader already conforming to 104 becomes non-conforming without a
new id to track, which the editors may want to see as a new requirement. If they choose a new id it is VTI-LNK-140 or
later; the tasks above are unchanged but for the cited number.

## 5. Assumptions (collected)

- **A1.** The family 0.7 pairs with is claim 0.4, respond 0.4, grant 0.4, identify 0.2, request 0.3 (tf CONVENTIONS task
  table, investigated). Fallback: whatever the merged table says; 7a-2's grant pairing follows it.
- **A2.** The draft `application` bounds (name up to 128 characters, https origin without path) are accepted as drafted;
  fallback: follow the merged schema (7.0 stops and asks).
- **A3.** #3417 lands in the shape it has at `71acb5605`. Fallback: 7a-2 is rebased on what lands; if it does not land,
  serving the operational exchange becomes a task before 7a-2.
- **A4.** `app_origin` defaults to the first redirect URI's origin (7b); fallback: both keys required.
- **A5.** Keyring's main is at or past the checkout read (prove 0.3), and plans the operational exchange; fallback: 7c
  starts with that.
- **A6.** The provider can resolve the client from `oob_bindings` at step 2 (the binding is written at `audit(requested)`,
  before `prove`); fallback: hold the application in the `oob_records` row at `request`.

## 6. References

[`oidc-provider.md`](oidc-provider.md) §3.14 and G5; [`oidc-provider-plan.md`](oidc-provider-plan.md) step 7;
`dtgwg-trust-tasks-tf` `specs/auth/oob/prove/` and `_shared/0.2/CONVENTIONS.md`; `dtgwg-vti-spec` `spec/07a-links.md`
(VTI-LNK-104) and `STRUCTURE.md`; VTI PR #3417, #3394; root `CLAUDE.md` "Pinning a task version".
