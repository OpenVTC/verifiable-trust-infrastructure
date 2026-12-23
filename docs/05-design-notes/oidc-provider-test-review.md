# OIDC provider: independent test review and coverage

Companion to [`oidc-provider.md`](oidc-provider.md) (normative design), [`oidc-provider-plan.md`](oidc-provider-plan.md),
[`oidc-provider-vtc-admission.md`](oidc-provider-vtc-admission.md) and [`oidc-provider-assumptions.md`](oidc-provider-assumptions.md)
(entries T1 to T7).
Written 2026-12-19 on branch `feat/oidc-cov` (from `feat/oidc-integration`) by a reviewer who did not write the code or its
tests. Every number below is from a run on that branch; where something was not run it says so.

**Method in one paragraph.** Line and region coverage by `cargo llvm-cov` (lib unit tests plus every integration test of
`vti-oidc-provider`); `node --test --experimental-test-coverage` for `web/*.js`. Each normative rule was traced to the test that
claims it, and for the critical ones the rule was then **broken on purpose** in the source (one mutation at a time), the
whole provider suite run, and the source restored with `git checkout`. A rule counts as **strong** only when such a mutation
was caught, or when the test's assertion cannot pass with the rule broken by any route short of re-implementing it.
**Weak** means a test exists but a mutation survived or the assertion is indirect. **Missing** means no test.

**Summary.** 82.0% of the provider's lines are covered (79.6% before); 91.6% outside start-up and tooling files. Of 40 hand-picked rule
mutations, 37 were killed, 2 survived (one equivalent, one a one-second boundary), 1 was not meaningful, and the original suite
alone would have missed 11, which are now caught. 28 Rust tests, 3 JavaScript tests and 2 `vti-oob-server` tests were added (308 Rust tests pass in the provider);
no flaky test was found in 6 full runs; one real bug was found and fixed (section 6). The largest remaining risks are the
untested internal-error paths (fail-closed on a store fault), the concurrent code-claim race, and everything that depends on
a real wallet, VTC or browser (section 7).

## 1. Coverage

**Tool and assumption.** `cargo-llvm-cov 0.9.4`, installed with `cargo install --root` into the task's temp directory (T1 in the
assumptions note); the `llvm-tools-preview` component was added to the pinned 1.100.1 toolchain (a rustup install, outside the
repository). `cargo llvm-cov test -p vti-oidc-provider`: the library's unit tests plus every file in `tests/` (`door`, `logout`,
`no_test_wallet`, `oidc`, `ops`, `restore`, `safe_identity`, `signin`, `vtc`). Source lines of `src/` only; the test files
themselves are excluded. "Before" is the branch as received (280 Rust tests); "after" includes this review's
additions (308 Rust tests, all passing; the coverage run and the runs of section 5 had 306, taken before the last two tests).

| Measure (provider `src/`) | Before | After |
|---|---|---|
| Lines | 4144 / 5204 = 79.6% | 4269 / 5206 = 82.0% |
| Regions | 4302 / 5675 = 75.8% | 4434 / 5677 = 78.1% |
| Functions | 626 / 801 = 78.2% | 639 / 802 = 79.7% |

Per file (line and region coverage, before and after; files this review did not change keep their numbers):

| File | Lines | Line % before | Line % after | Region % before | Region % after |
|---|---|---|---|---|---|
| `src/admission.rs` | 134 | 89.6% | 89.6% | 90.4% | 90.4% |
| `src/binding.rs` | 57 | 93.0% | 93.0% | 82.1% | 82.1% |
| `src/check.rs` | 107 | 40.2% | 40.2% | 35.5% | 35.5% |
| `src/config.rs` | 450 | 88.0% | 98.0% | 85.9% | 96.6% |
| `src/config/vtc.rs` | 99 | 92.9% | 92.9% | 92.0% | 92.0% |
| `src/cookie.rs` | 28 | 100.0% | 100.0% | 100.0% | 100.0% |
| `src/http.rs` | 210 | 88.6% | 88.6% | 85.6% | 85.6% |
| `src/keys.rs` | 302 | 92.7% | 92.7% | 87.8% | 87.8% |
| `src/keys/test_support.rs` | 25 | 100.0% | 100.0% | 100.0% | 100.0% |
| `src/keys_cli.rs` | 88 | 0.0% | 0.0% | 0.0% | 0.0% |
| `src/logout.rs` | 182 | 82.4% | 82.4% | 79.8% | 79.8% |
| `src/main.rs` | 59 | 0.0% | 0.0% | 0.0% | 0.0% |
| `src/metrics.rs` | 97 | 89.7% | 89.7% | 84.0% | 84.0% |
| `src/oob_host.rs` | 87 | 86.2% | 86.2% | 83.5% | 83.5% |
| `src/op/authorize.rs` | 466 | 90.8% | 92.7% | 87.7% | 90.3% |
| `src/op/clients.rs` | 25 | 56.0% | 56.0% | 60.0% | 60.0% |
| `src/op/discovery.rs` | 65 | 98.5% | 98.5% | 98.9% | 98.9% |
| `src/op/errors.rs` | 108 | 88.0% | 88.0% | 90.6% | 90.6% |
| `src/op/link.rs` | 65 | 87.7% | 87.7% | 87.9% | 87.9% |
| `src/op/mod.rs` | 198 | 94.4% | 94.4% | 94.4% | 94.4% |
| `src/op/rows.rs` | 218 | 94.0% | 94.5% | 85.8% | 86.2% |
| `src/op/token.rs` | 384 | 83.3% | 94.3% | 79.8% | 89.4% |
| `src/op/userinfo.rs` | 88 | 84.1% | 93.2% | 82.9% | 89.5% |
| `src/probes.rs` | 76 | 94.7% | 94.7% | 92.6% | 92.6% |
| `src/qr.rs` | 47 | 95.7% | 95.7% | 89.7% | 89.7% |
| `src/serve.rs` | 156 | 0.0% | 0.0% | 0.0% | 0.0% |
| `src/setup.rs` | 350 | 43.7% | 43.7% | 37.9% | 37.9% |
| `src/signer.rs` | 133 | 85.7% | 85.7% | 74.8% | 74.8% |
| `src/signin.rs` | 157 | 96.2% | 96.2% | 93.9% | 93.9% |
| `src/store.rs` | 162 | 98.1% | 98.1% | 88.2% | 88.2% |
| `src/subject.rs` | 18 | 100.0% | 100.0% | 100.0% | 100.0% |
| `src/vtc/adapter.rs` | 126 | 69.8% | 69.8% | 71.5% | 71.5% |
| `src/vtc/cache.rs` | 88 | 88.6% | 88.6% | 86.2% | 86.2% |
| `src/vtc/continuity.rs` | 200 | 78.3% | 87.5% | 72.4% | 81.2% |
| `src/vtc/members.rs` | 140 | 90.7% | 90.7% | 85.7% | 85.7% |
| `src/vtc/source.rs` | 11 | 90.9% | 90.9% | 78.6% | 78.6% |

The totals understate the sign-in path. Three files are at **0%** by construction and hold 303 of the 5206 lines
(`main.rs`, `serve.rs`, `keys_cli.rs`: process start-up, listeners and the keys CLI), and `setup.rs` (44%) and `check.rs`
(40%) are tools that run before the service does. Without those five files the rest is 91.6% of lines.

**Other crates (only the new items).**

| Item | How measured | Result |
|---|---|---|
| `vti-oob-server` `HttpContext::with_cookies`, `cookie` | `cargo llvm-cov test -p vti-oob-server`, lines 60 to 110 of `src/http.rs` | 40 of 42 lines before; the two uncovered were the "ignore a piece that is not `name=value`" and "ignore an empty name" branches; 42 of 42 after (two tests added) |
| `vta-signing` `ED25519_JOSE_NAME` and the `Ed25519` header path | `cargo llvm-cov test -p vta-signing`, `src/jws.rs` | the new name and its sign and verify paths are covered (`jws.rs` 371 of 375 lines; the four uncovered lines are older malformed-header returns and a test `panic!`) |
| `vtc-client` `show_member` | `cargo llvm-cov test -p vtc-client --features tsp`, `src/lib.rs` 1225 to 1300 | `show_member` fully covered by the three `show_member_*` tests; the uncovered lines in that range belong to `decide` (approve and reject join), not to this change |
| `vtc-service` `tests/it/oidc_provider_entry.rs` | `cargo llvm-cov test -p vtc-service --features transport-harness --test it -- oidc_provider_entry` | 1 test, passes (2.2 s). Without `--features transport-harness` the file compiles to nothing, so a plain `cargo test -p vtc-service` runs zero of it; the feature is not a default one (see `ci.yml`, the `transport-harness` note) |
| `web/*.js` | `node --test --experimental-test-coverage vti-oidc-provider/web/` | before: `signin.js` 92.0% lines, 85.5% branches, 84.0% functions; `link.js` 93.8%, 78.6%, 100%. After: `signin.js` 99.2%, 92.9%, 90.3%; `link.js` unchanged (its two uncovered lines are the `wire` call at module load in a real document) |


## 2. Uncovered branches that matter

After this review, in the files on the sign-in path. A line is listed only when its being unexecuted means a rule or error path has no test.

**Closed by this review** (were uncovered, now covered): `/token` Basic parsing refusals, non-form body, oversize body,
repeated parameter, `unsupported_grant_type`, missing code, `redirect_uri` mismatch, missing and malformed `code_verifier`, every
refresh refusal (unconfigured client, other client, unknown, expired, revoked), reuse past the grace window; `/userinfo` header
and body together, expiry, `not_after`, revoked family, unknown client; `/authorize` non-form and oversize POST, bad `max_age`,
malformed challenge; `/authorize/resume` non-form, bad action; twelve config validation messages and `ProviderConfig::load`;
the continuity ledger's other-member, slot-upgrade, file-versus-ledger and own-key conflicts.

**Still uncovered, and why it matters.**

| Where | What is not exercised | Matters because |
|---|---|---|
| `op/token.rs` 37-43, 418-421; `op/userinfo.rs` 106-110; `op/authorize.rs` 41-46, 163, 411-448, 545-600 | every `server_error` / `internal` branch (a store or signer failure during an endpoint) | these must fail closed: no code, token or cookie after a store error. Nothing proves it; recommended test 1 |
| `op/token.rs` 269-270, 487-488 | the loser of a concurrent code claim revokes the family; the family revoked while a response is built | the atomic races the design names (RFC 6749 §4.1.2). Only the sequential replay is tested |
| `op/token.rs` 83, 108 | Basic header that is not UTF-8 or whose parts fail form-decoding | both refuse; a mutation here would still be caught by the other malformed cases |
| `op/authorize.rs` 106, 110-111 | an `id_token_hint` signed by our key but with a foreign `iss`; an array `aud` | the first is unreachable without forging a signature; the second is a shape a client may send |
| `op/authorize.rs` 131 | the per-address `authorize` rate limit refusing | `authorize_is_rate_limited_per_address` covers the door's limiter; this is the second call site |
| `op/authorize.rs` 543 | a second resume claim racing the first | the compare-and-set `claim_resume`; sequential double submit is covered |
| `logout.rs` 134, 256-261, 366-367, 383-384, 394-399, 412, 417 | a record already ended being re-noted; signing failure for a configured algorithm; the audit log lines; `run`'s loop | delivery and retry logic are covered; these are logging and the real timer |
| `signer.rs` 96-101, 140-143, 162, 267-281 | signing failure; a keyring missing a P-256 or Ed25519 key; a malformed retired key | start-up refusals; `keys/tests.rs` covers the keyring side |
| `http.rs` 161, 237-246, 266, 307-308, 374-400 | the door's internal-error replies, a `Set-Cookie` value that is not a header, an unsupported type reply, signing a reply | fail-closed branches of the door; recommended test 1 |
| `admission.rs` 195-204, 278 | `Debug` of the allow list; an unreadable allow file at start | the unreadable-file case is covered through `/readyz` in `tests/ops.rs` |
| `vtc/adapter.rs` 40-44, 61-93, 122-125, 162-164 | the real `VtcClient` connection (`connect_resolved`), transport choice, `permissionDenied` detection on a session error | needs a real VTC; `tests/vtc.rs` runs an in-process one and covers the typed errors |
| `vtc/continuity.rs` 108-110, 126, 160-161, 187, 192-195, 272 | `load_continuity_file` (file read), store errors and `probe` | a ledger that cannot be written: readiness is meant to fail; untested |
| `op/clients.rs` 22-32 | `run_new_secret`: the `clients new-secret` command that prints a secret and its digest | the only producer of `client_secret_sha256` |
| `setup.rs`, `check.rs`, `main.rs`, `serve.rs`, `keys_cli.rs` | see section 7 | |


## 3. Rule to test traceability

Verdict key: **strong** = a mutation of the rule was caught (M-number, section 4) or the assertion cannot hold with the
rule broken; **weak** = a test exists but a mutation survived, or it only proves the rule through another rule; **missing**
= no test found. "By reading" means the test was read but the rule was not mutated.

| Rule (design note) | Test(s) | Verdict |
|---|---|---|
| §3.2 r1 exact `redirect_uri`, error shown on the provider's page, never redirected | `an_unregistered_redirect_uri_is_shown_not_redirected`; added `redirect_uri_matching_is_exact_for_randomised_near_misses` | strong (M32 caught) |
| §3.2 r1 later errors redirected with `state` and `iss`, never a code | `rfc9207_iss_is_on_success_and_error_redirects`; added `authorize_request_shape_errors` | strong by reading |
| §3.2 r1 repeated parameter, `response_type`, `scope` | `rfc6749_3_1_a_repeated_parameter_is_invalid_request`; added `authorize_request_shape_errors` | strong by reading |
| §3.2 r1 PKCE required for public clients, `S256` only, challenge shape | `rfc7636_4_4_1_...`, `a_plain_pkce_method_is_refused`; added malformed-challenge cases | strong by reading |
| §3.2 r1 `request`, `request_uri`, `registration`; `response_mode` | `oidc_core_3_1_2_6_...` (both) | strong by reading |
| §3.2 r1 `prompt=none`, `login`, `max_age`, `id_token_hint` (own signature, own aud sector) | the `oidc_core_3_1_2_1_*`, `oidc_core_3_1_2_2_*`, `an_id_token_hint_*` tests | strong by reading; `max_age` non-numeric and hint `iss` mismatch were uncovered, `max_age` now covered |
| §3.2 r2 CSP and `X-Frame-Options` on every page, no CORS on `/authorize` | `every_page_refuses_framing`, `the_page_forbids_framing_and_runs_no_inline_code` | strong by reading |
| §3.2 r2 `__Host-` cookie `Secure`, `HttpOnly`, `SameSite=Lax`, path `/`, no Domain | `cookie::tests::a_cookie_is_host_prefixed_...`, `complete_sets_a_secure_httponly_lax_session_cookie_...` | strong (M20 caught by both) |
| §3.2 r2 authorization request lives 360 s | none asserts the number; `an_expired_request_has_no_qr` only expires a row by hand | weak |
| §3.2 r3 request bound to the browser's cookie; one binding per cookie; concurrent requests bind once | `a_request_without_a_live_authorization_cookie_is_refused`, `a_second_request_for_one_authorization_is_refused`, `concurrent_requests_for_one_authorization_bind_only_once` | strong (M21 caught) |
| §3.2 r5 `complete` requires the bound cookie; second approval refused; fresh session id; old row deleted | `complete_requires_the_authorization_cookie`, `a_second_approval_for_one_authorization_is_refused`, `complete_mints_a_fresh_session_id_and_deletes_the_old_row` | strong (M22 caught) |
| §3.2 r6 `POST /authorize/resume` needs a matching `Origin`, a form, the cookie's id, and a known action | `resume_post_without_origin_or_with_another_authorization_id_is_refused`; added `the_resume_form_is_checked_before_a_code_is_minted` | strong (M10 caught, M30 below) |
| §3.2 r6 redirects are `302`, never `307` | five `StatusCode::FOUND` asserts; no test asserts the status of every redirect | weak |
| §3.2 r7 client authentication: Basic form-decoded, post, none; failure is `invalid_client`, `401` + `WWW-Authenticate: Basic` for Basic | `client_secret_basic_and_post_both_work_as_registered`, `rfc6749_2_3_1_*`, `rfc6749_5_2_*`, `a_wrong_secret_is_refused`; added `token_client_authentication_failures_are_all_invalid_client` | strong (M13, M24, M25 caught) |
| §3.2 r7 form body only, no credentials in the query, repeated parameter | added `token_request_shape_is_enforced_and_every_refusal_is_uncached` (none before) | strong by reading |
| §3.2 r7 code bound to its client | `oidc_core_3_1_2_3_a_code_issued_to_another_client_is_refused` | **weak, now strong**: M12 survived the original suite (another check refused first); added `a_code_is_refused_to_another_authenticated_client_that_has_every_other_detail_right` |
| §3.2 r7 `redirect_uri` identical at `/token` | none (the line was uncovered) | **missing, now strong** (M11 caught by `a_redirect_uri_that_differs_at_the_token_endpoint_is_invalid_grant`) |
| §3.2 r7 PKCE verifier matches; downgrade refused | `pkce_s256_is_checked`, `rfc9700_2_1_1_a_code_verifier_without_a_challenge_is_refused` | strong (M3, M4 caught); verifier form (43 to 128 unreserved) and "missing verifier" were uncovered, now `the_code_verifier_must_be_present_well_formed_and_match` |
| §3.2 r7 one use, second use refused and revokes tokens | `a_code_works_once`, `a_reused_code_revokes_its_tokens` | M2 survives by design: two independent checks (`code_used` and the atomic `claim_code`) refuse a replay; neither alone is tested. Strong in effect, weak per check |
| §3.2 r7 code expiry | `an_expired_code_is_refused` | strong (M16 caught) |
| §3.2 r7 / §3.7 `Cache-Control: no-store`, `Pragma: no-cache` on `/token`, `/userinfo`, errors | `rfc6749_5_1_token_and_userinfo_responses_are_no_store`; added asserts on error paths | strong by reading |
| §3.2 r8 userinfo: Bearer header, POST form, never the query; one method only; `401` forms | `rfc6750_2_3_a_query_access_token_is_refused`, `rfc6750_3_userinfo_401s_carry_www_authenticate`; added `userinfo_refuses_expired_tokens_and_unusual_credentials` | strong (M9 caught) |
| §3.7 admission asked again at `/token` (code), refresh and `/userinfo` | `vti_ses_021_a_did_removed_from_the_allow_list_gets_no_code`, `vti_ses_022_..._no_refresh`, `vti_ses_021_userinfo_refuses_a_removed_did` | strong (M1, M8 caught; M38, M39, M40 below) |
| §3.7 refresh rotates, exactly one concurrent use wins; reuse beyond the race grace revokes the family | `vti_ses_030_concurrent_refreshes_succeed_once`; added `a_refresh_after_the_grace_window_revokes_the_whole_family` | strong (M15 caught by two tests; the original suite caught it only through the refresh-claims test, so the added test makes the revocation explicit) |
| §3.7 refresh never past `not_after` or 8 h | `refresh_never_goes_past_not_after`, `refresh_grant_refusals` | strong (M17 caught) |
| §3.7 refresh token tied to its client | added `refresh_grant_refusals` | strong (M23 caught) |
| §3.5 `email_verified` never sent; groups only from the allow list; `sub` pairwise, never the DID | `email_verified_is_never_sent`, `claims_follow_the_rules_for_every_client_configuration`, `end_to_end_no_token_or_answer_carries_a_verified_email_or_a_did` | strong by reading |
| §3.5 `nonce` echoed in the first ID token, absent after refresh | `oidc_core_12_2_...` | strong (M14 caught) |
| §3.8 ID token signature verifies against the published JWKS | `the_jwks_verifies_the_id_token` (uses the provider's own `verify_own`) | **weak by construction**: signer and verifier share code. Added `id_tokens_verify_with_an_independent_implementation_of_the_published_keys` (`p256`, `ed25519-dalek`, raw `r||s`, header, claims) |
| §3.8 key rotation keeps old tokens verifying until they expire | `key_rotation_*` (three) | strong by reading |
| Logout: `sid` in every ID token, one per provider session | `id_tokens_carry_one_sid_per_provider_session_...` | strong (M5 caught by 6 tests) |
| Logout: `Unknown` standing never sends | `an_unknown_standing_never_sends_a_logout_token` | strong (M6 caught) |
| Logout: bounded retries, backoff, non-retryable answers | `retry_is_bounded_and_backs_off`, `a_refusal_that_will_not_change_is_not_retried` | strong (M18, M19 caught; M26, M27, M28 below) |
| Logout: no logout for a person still admitted; "Not me" ends that session only | `a_person_still_admitted_is_never_sent_a_logout_token`, `not_me_sends_a_logout_token_for_that_session_only` | strong by reading |
| Config: https only, no wildcard, no credentials, no fragment, secrets, limits | `config::tests::*`; added `every_validation_rule_refuses_its_case_and_names_it`, limit-edge and resolver cases | strong (M7 caught); 12 messages were previously never produced |
| Config: unknown key refused; damaged input never panics | `config::tests` (unknown keys); added randomised damage test | strong by reading |
| Fail closed: allow list unreadable, VTC unreachable, `permissionDenied` is Unavailable | `an_unavailable_allow_list_refuses`, `an_unreachable_vtc_refuses_and_reports_unknown_not_withdrawn`, `permission_denied_is_unavailable_not_a_refusal_and_not_ready` | strong by reading |
| VTC admission: continuity ledger never rewrites a `sub`; conflicts fail closed | `a_file_entry_contradicting_the_ledger_fails_closed`, `a_did_that_is_another_members_old_did_is_refused`; added four ledger tests | **weak, now strong**: four of the five conflict branches were uncovered; M33 to M36 below |
| `HttpContext::with_cookies`: duplicate names refused, no value in `Debug` | `vti-oob-server` `http::tests` (three); added junk-piece and case tests | strong by reading |
| `vta-signing` `Ed25519` alg name; `vtc-client::show_member`; VTC provider entry | `jws.rs` tests; `send.rs` (three `show_member_*`); `oidc_provider_entry.rs` | strong by reading; the entry test passes under `--features transport-harness` (it compiles to nothing without it) |


## 4. Mutations tried

**Procedure.** `/var/tmp/.../mut.py` (kept out of the repository) applies one textual change to one source file, runs
`cargo test -p vti-oidc-provider --no-fail-fast`, records which tests failed, and runs `git checkout -- <file>`. "Original suite" means
the branch as received; "caught by original" says whether that suite would have failed without this review's tests (judged from
which tests killed the mutant: a mutant killed only by a test this review added was missed by the original suite).
Round 1 (M01 to M25) ran against the branch plus the first additions; round 2 (M02, M12 and M26 to M40) after the rest.

| # | Rule broken | Result | Killed by | Caught by original? |
|---|---|---|---|---|
| M01 | skip re-admission at the refresh grant | killed | `vti_ses_022_..._no_refresh` | yes |
| M02 | accept a replayed code (drop the `code_used` check) | **survived** | none | equivalent: `claim_code` (atomic) refuses the replay and revokes too; each check alone is untested (needs the race, section 7) |
| M03 | drop the PKCE hash comparison | killed | `pkce_s256_is_checked` and two added | yes |
| M04 | PKCE downgrade (verifier sent, no challenge recorded) accepted | killed | `rfc9700_2_1_1_...` | yes |
| M05 | omit `sid` from ID tokens | killed (6 tests) | the logout and `sid` tests | yes |
| M06 | send a logout token for `Unknown` standing | killed | `an_unknown_standing_never_sends_a_logout_token` | yes |
| M07 | accept an `http` redirect URI in the configuration | killed | `config_refuses_an_http_redirect_uri` and one added | yes |
| M08 | `/userinfo` skips re-admission | killed | `vti_ses_021_userinfo_refuses_a_removed_did` | yes |
| M09 | `/userinfo` ignores the access token's expiry | killed | `userinfo_refuses_expired_tokens_...` (added) | **no** |
| M10 | `/authorize/resume` accepts a missing `Origin` | killed | `resume_post_without_origin_...` | yes |
| M11 | `/token` ignores a `redirect_uri` mismatch | killed | `a_redirect_uri_that_differs_at_the_token_endpoint_...` (added) | **no** |
| M12 | `/token` ignores the client the code was issued to | killed | `a_code_is_refused_to_another_authenticated_client_...` (added) | **no** (first run: survived; the existing test failed another check first) |
| M13 | Basic client's secret not compared | killed (4) | `a_wrong_secret_is_refused` and others | yes |
| M14 | `nonce` not echoed | killed (4) | `a_code_works_once` and others | yes |
| M15 | refresh reuse past the grace window does not revoke | killed | `oidc_core_12_2_...` and `a_refresh_after_the_grace_window_...` (added) | yes (indirectly) |
| M16 | code expiry unchecked | killed | `an_expired_code_is_refused` | yes |
| M17 | refresh token may outlive the grant | killed | `refresh_never_goes_past_not_after` | yes |
| M18 | logout retries unbounded | killed | `retry_is_bounded_and_backs_off` | yes |
| M19 | logout backoff step changed | killed | `retry_is_bounded_and_backs_off` | yes |
| M20 | session cookie loses `Secure` | killed (2) | `cookie::tests::...`, `complete_sets_a_secure_...` | yes |
| M21 | request binding compare-and-set skipped | killed | `concurrent_requests_for_one_authorization_bind_only_once` | yes |
| M22 | `complete` ignores the cookie/binding mismatch | killed | `complete_requires_the_authorization_cookie` | yes |
| M23 | refresh token accepted from another client | killed | `refresh_grant_refusals` (added) | **no** |
| M24 | a public client may present a secret | killed | `token_client_authentication_failures_...` (added) | **no** |
| M25 | unknown client answered differently from a wrong secret | killed (2) | `a_wrong_secret_is_refused` and one added | yes |
| M26 | logout `MAX_ATTEMPTS` 5 to 6 | killed | `retry_is_bounded_and_backs_off` | yes |
| M27 | logout record kept one second past its end (`>=` to `>`) | **survived** | none | a one-second boundary; no test sets `now == expires_at` |
| M28 | logout token lifetime 120 s to 3600 s | killed | `a_removed_did_sends_one_valid_logout_token_...` | yes |
| M29 | access token may outlive the grant | killed | `refresh_never_goes_past_not_after` | yes |
| M30 | resume form's authorization id not compared with the cookie | killed | `resume_post_without_origin_or_with_another_authorization_id_...` | yes |
| M31 | `/token` `redirect_uri` compared as a prefix | killed | added test only | **no** |
| M32 | `/authorize` `redirect_uri` compared as a prefix | killed | `an_unregistered_redirect_uri_is_shown_not_redirected` and the randomised test | yes |
| M33 | ledger: a DID tied to another member accepted for a known continuity | killed | `a_member_who_moves_to_a_did_another_member_holds_is_refused` (added) | **no** |
| M34 | ledger: file contradicting the ledger ignored | killed | `a_file_entry_contradicting_the_ledger_fails_closed` | yes |
| M35 | ledger: subject key tied to another member ignored | killed | `a_file_cannot_hand_a_member_the_subject_key_...` (added) | **no** |
| M36 | ledger: slot upgrade loses the sub | killed | `a_slotless_member_who_gains_a_slot_...` (added; found the bug of section 6) | **no** |
| M37 | refresh refused by admission does not revoke the family | killed | `vti_ses_022_..._no_refresh` | yes |
| M38 | code grant skips admission (crude form, also breaks the `sub`) | killed (8), not meaningful | many | not a clean result: the stand-in key and empty groups broke unrelated tests, so this mutation says nothing about `vti_ses_021_..._no_code`. Not counted |
| M39 | code grant ignores the grant's `not_after` | killed | `a_code_whose_grant_has_ended_gets_no_tokens` (added) | **no** |
| M40 | `/userinfo` ignores the grant's `not_after` | killed | `userinfo_refuses_expired_tokens_...` (added) | **no** |

**Summary.** 39 clean mutations (M38 excluded): 37 killed, 2 survived (M02 equivalent, M27 a one-second boundary), and the
original suite alone would have missed **11** of them (M09, M11, M12, M23, M24, M31, M33, M35, M36, M39, M40): the `/token`
`redirect_uri` rule, the code's client binding, the refresh token's client binding, a public client with a secret, `/userinfo`
expiry and grant end, and three ledger conflict rules. Every one of them is now caught. The mutations were chosen from the
rules the design calls MUST or fail-closed; they are not a random sample, so 11 of 39 is not a rate for the code base.

**What the mutations do not prove.** A killed mutation proves a test reads the rule's effect, not that the test is
independent of the implementation: the fake wallet and the provider share the `vti-oob-server` library, the same
`vta_signing` signs and verifies in `verify_own`, and the helpers in `tests/oidc.rs` build the expected form of every URL from
the same constants. Section 3 notes where this review added an independent check (ID token signatures).

**cargo-mutants (T2).** `cargo-mutants` was installed into the temp directory and run in place over `src/op/userinfo.rs`,
`src/cookie.rs` and `src/binding.rs` (43 mutants; 13 minutes; the whole crate has about 1,200 and was not attempted):

| Run | Mutants | Caught | Missed | Unviable / timeout |
|---|---|---|---|---|
| first (suite with the review's earlier additions) | 43 | 38 | 5 | 0 / 0 |
| after four more tests (`userinfo` and `binding` only, 35 mutants) | 35 | 35 | 0 | 0 / 0 |

The five survivors were all real gaps, and each is now closed: the `/userinfo` Bearer scheme check (a **valid** token under the
`Basic` scheme was never tried, only an invalid one, which fails for another reason), the "form body only on POST" rule, the
64 KiB cap on the form body, and, in `binding.rs`, the second half of `bound_authorization` (the authorization request's own
record must name this request: no test made the two binding rows disagree). The `cookie.rs` mutants (8) were all caught in the
first run and not repeated.



## 5. Flakiness

**Method.** The whole provider suite (`cargo test -p vti-oidc-provider --no-fail-fast`, default parallel harness, other sessions
loading the machine to a load average near 7 on 12 cores) was run **six times** on this branch, plus once under coverage
instrumentation and once per mutation (40 more runs). Runs 1 to 3 were taken before the fix of section 6, runs 4 to 6 after.

| Run | Tests | Failed | Wall time of the test binaries |
|---|---|---|---|
| 1 | 305 | 1 (`a_slotless_member_who_gains_a_slot_...`, deterministic: the bug of section 6) | 16.9 s |
| 2 | 305 | the same one | 22.9 s |
| 3 | 305 | the same one | 20.5 s |
| 4 | 306 | 0 | 17.4 s |
| 5 | 306 | 0 | 24.6 s |
| 6 | 306 | 0 | 21.9 s |

**Result: no flaky test.** The set of failing tests was identical in every run (the one deterministic failure, then none), and
every one of the 40 mutation runs failed only the tests the mutation should break. The multi-threaded tests
(`vti_ses_030_concurrent_refreshes_succeed_once`, `concurrent_requests_for_one_authorization_bind_only_once`) were stable.

**Hazards found by reading, none observed to fail.**

- Tests that read `now_epoch()` twice around a second boundary: the assertions use windows (`<=`, `+ 60`), not equality.
  The refresh race grace is 2 s (`REFRESH_RACE_GRACE_SECS`): `a_refresh_after_the_grace_window_...` ages the spent marker by
  600 s rather than sleeping, so it cannot be flaky. A hand-written test that refreshes twice within 2 s and expects revocation
  would be.
- `static SEED: AtomicU8` hands out the browser keys of the fake wallet by counter, starting at 100, so it wraps after 156
  sign-ins in one test binary and would then reuse a key. The `oidc` binary has 74 tests, most signing in once or twice, so it
  is not near the limit, but nothing asserts it.
- Each integration binary opens its stores from a template copy (`store::test_fixture`) under `TMPDIR`, so tests share no
  state; a full `/tmp` (the shared tmpfs) makes them fail with a storage error, which is why heavy runs point `TMPDIR` at
  `/var/tmp`.

## 6. Tests added by this review

**Bug found and fixed (commit `fix(vti-oidc-provider): a slotless member who gains a status-list slot keeps their sub ...`).**
A member first seen at the VTC with no status-list slot (added by hand), whose subject key differs from their DID (named by
the operator's continuity file, or after a rotation), was refused with `subject_conflict` when the VTC later gave them a slot.
The ledger code has a deliberate exception for this transition (its comment: a member first seen with no slot and now with one
keeps the `sub` they had), but the check that the subject key is not another member's compared the key's row with the new
continuity id instead of the one the member upgraded from, so the exception only worked when the key equalled the DID. The
failure is closed (nobody was admitted wrongly), but the member was locked out of sign-in. The branch had no test (the
`inherited` lines were uncovered), the failing test was written first (`a_slotless_member_who_gains_a_slot_...`, failed in three
runs), and the fix is four lines in `vtc/continuity.rs`. The admission note does not describe the exception: assumption T6.

All additions are tests, except the one `fix:` commit below. No runtime dependency was added; `p256` and `ed25519-dalek`
were already in the crate's dependency tree.

| Where | Test | Closes |
|---|---|---|
| `src/config/tests.rs` | `every_validation_rule_refuses_its_case_and_names_it`, `a_bad_auth_method_email_mode_or_session_limit_is_refused`, `token_lifetime_limits_refuse_zero_and_one_past_the_cap`, `a_resolver_url_that_is_not_http_is_refused`, `load_reads_a_file_validates_it_and_names_the_path`, `unknown_keys_are_refused_...`, `a_randomly_damaged_file_never_panics_and_what_it_accepts_is_still_https_only` | 12 validation messages never produced; `load`; limit edges; seeded damage invariants (no fuzz tool is pinned) |
| `tests/oidc.rs` | `token_client_authentication_failures_are_all_invalid_client` | malformed Basic, both methods, id mismatch, public client with a secret, empty and one-off secret |
| | `token_request_shape_is_enforced_and_every_refusal_is_uncached` | non-form, 64 KiB cap, repeated parameter, GET, unsupported grants, missing and unknown code, credentials in the query |
| | `a_redirect_uri_that_differs_at_the_token_endpoint_is_invalid_grant` | RFC 6749 §4.1.3 (rule was untested; M11) |
| | `the_code_verifier_must_be_present_well_formed_and_match`, `a_pkce_failure_does_not_spend_the_code_...` | verifier form boundaries 42/43/128/129, characters, missing verifier |
| | `a_code_is_refused_to_another_authenticated_client_that_has_every_other_detail_right` | M12, which survived the original suite |
| | `refresh_grant_refusals`, `a_refresh_after_the_grace_window_revokes_the_whole_family` | unconfigured client, missing/unknown/other client's token, expired, past `not_after`, revoked family, replay past the grace window |
| | `userinfo_refuses_expired_tokens_and_unusual_credentials`, `an_access_token_for_a_client_removed_from_the_configuration_is_refused` | expiry, `not_after`, revoked family, header plus body, scheme and empty token (userinfo expiry was untested; M9) |
| | `authorize_request_shape_errors`, `the_resume_form_is_checked_before_a_code_is_minted` | non-form and oversize POST, `max_age`, malformed challenge, scope and type variants, foreign Origin, action values, second submit |
| | `redirect_uri_matching_is_exact_for_randomised_near_misses` | seeded generator of near-miss URIs; none may be accepted |
| | `id_tokens_verify_with_an_independent_implementation_of_the_published_keys` | ES256 and Ed25519 verified with `p256` / `ed25519-dalek` from the served JWKS; tamper rejected; header and claims by hand; `sid` |
| | `userinfo_accepts_only_the_bearer_scheme_and_reads_a_form_only_from_a_post`, `a_code_whose_grant_has_ended_gets_no_tokens` | cargo-mutants survivors (scheme, GET form, size cap); M39 |
| `tests/door.rs` | `complete_refuses_when_the_authorization_request_records_another_request` | cargo-mutants survivor in `bound_authorization` |
| `src/vtc/tests.rs` | four ledger tests | other-member DID, slot upgrade (found the bug below), file handing out another member's key, 80 rotations |
| `web/coverage.test.js` | three tests | extractable-key refusal, `start` wiring and `pageUi` (JS line coverage 92.0% to 99.2% of `signin.js`) |
| `vti-oob-server/src/http.rs` | two tests | junk and empty-name cookie pieces ignored, value keeps `=`, names are case sensitive |


## 7. Remaining gaps

**Needs a real wallet, VTC or browser (not closable by in-process tests).**

- The fake wallet signs real documents with `did:key` identities and the provider verifies them with the library's own
  verifiers, so the door's checks are real, but the wallet's side (DID resolution of `did:webvh`, QR scanning, showing the
  portal host) is the fake's assumption. The lab run (`oidc-provider-lab-results.md`) used a stand-in wallet too. Nothing here
  is a result for Keyring.
- The page's WebCrypto Ed25519 key and `fetch` long poll run under Node's WebCrypto, not a browser; `SameSite`, `__Host-`
  cookie acceptance and CSP enforcement are asserted as header text only.
- Back-channel logout against a real relying party (`HttpTransport` is tested only for refusal; a delivery over TLS to a
  public host is not). The sibling conformance work covers this.
- A real VTC over TSP and DIDComm (`tests/vtc.rs` uses an in-process VTC; transports `tsp` and `didcomm` are not exercised
  end to end here).
- `main.rs`, `serve.rs`, `keys_cli.rs` (0% line coverage): process start-up, listeners, signal handling and the keys CLI
  need a process-level test (the lab run exercised them once, by hand).

**Not covered and worth closing in process.**

- `setup.rs` (44% lines): the setup wizard's error paths, `check.rs` (40%): the `check --config` command's failure reports.
  Neither is on the sign-in path, but a wrong `check` answer lets a bad configuration reach production.
- `op/clients.rs` `run_new_secret` (prints a secret and its digest): untested, though it is the only producer of
  `client_secret_sha256`. A test would assert that the printed digest is the SHA-256 of the printed secret and the secret has
  enough entropy.
- Internal-error branches (`server_error`, `internal`, store failures during `/token`, `/userinfo`, resume): none is tested.
  Each should answer closed (no token, no code). A failing-store wrapper would cover them.
- `claim_code` losing a race (the second use of a code racing the first): the sequential replay is covered; the race is only
  reached by the atomic claim, which no test attacks (M2 survives for that reason).
- Authorization request lifetime (360 s) and `Set-Cookie` `Max-Age` for the authorization cookie.
- `single_cookie` (op) and `HttpContext::with_cookies` (door) parse `Cookie` with slightly different rules (the door trims
  the name, the op does not). Today both fail closed; a differential test over random headers would keep them agreeing.


## 8. Recommended next tests

1. A failing-store wrapper (`ProviderStore` over a keyspace that errors on the Nth call) driving `/token`, `/userinfo`,
   `/authorize/resume` and `complete`, asserting no code, token or session cookie is ever issued after a store error.
2. A concurrent double use of one code (two tasks, `JoinSet`) asserting exactly one `200` and that the loser revokes the
   winner's tokens: the race the `claim_code` compare-and-set exists for.
3. A process-level test of `serve` (bind port 0, `/livez`, `/readyz`, graceful shutdown) and `keys_cli` against a file secret
   store; lifts three files from 0%.
4. `check --config` negative tests (unreadable allow file, missing secret, bad resolver) asserting a non-zero exit and that
   the message names the setting.
5. A differential test of `single_cookie` against `HttpContext::with_cookies` over a seeded stream of random `Cookie` headers.
6. Once a real wallet exists: one recorded sign-in replayed against the door, to take the fake wallet's assumptions out of
   the chain (key resolution, `did:webvh` documents, proof suites).
7. `cargo mutants` over `op/token.rs`, `op/authorize.rs`, `logout.rs` and `vtc/continuity.rs` as a scheduled job (not a gate:
   see section 4 for the cost), reading survivors against the list in section 4.

