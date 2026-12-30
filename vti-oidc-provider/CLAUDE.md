# CLAUDE.md — vti-oidc-provider

Crate guidance for the optional OIDC provider. The workspace `CLAUDE.md` applies too.

## What this crate is

**Optional OIDC provider** (`publish = false`, not a default member): wallet sign-in (`auth/oob`) for web apps that
accept a generic OpenID Connect provider by configuration. Design (normative): `docs/05-design-notes/oidc-provider.md`.
Build plan: `docs/05-design-notes/oidc-provider-plan.md`. Assumptions made while building:
`docs/05-design-notes/oidc-provider-assumptions.md`.

**Built so far: tasks 1a, 1b, 1b', 1c, 1d, 2a and 2b, step 4 (4a probes and metrics, 4c operator guide), step 5 (back-channel logout) and step 6 in part
(6b-0, 6b and 6c: `Admission::standing`, `[vtc]`, `VtcMembers`).** 1a: crate, configuration, admission, store, keyring, setup. 1b: the `auth/oob`
host (`ProviderOobHost`) and the `/v1/trust-tasks` door, with the authorization cookie and the binding of an `auth/oob`
request to the browser that started it. 1c: the ID-token signer (ES256, EdDSA, Ed25519), the JWKS and the pairwise
subject. 1b': the sign-in page (`web/`), the QR route and the page's assets. 1d: the OIDC endpoints (`src/op/`): discovery,
JWKS, `/authorize` and `/authorize/resume`, `/token` (`authorization_code`, `refresh_token`), `/userinfo`, the provider
session, `clients new-secret`. 2a: the linking page `GET /link` (`src/op/link.rs`, `web/link.js`). 2b: the claim rules held
by tests (`tests/safe_identity.rs`, with a relying-party fixture in `tests/relying_party/`) and one config rule (a
`synthetic_email_domain` is never the app's own host or a parent of it). 4: `src/probes.rs` and `src/metrics.rs`. 5: back-channel
logout (`src/logout.rs`; `sid` in ID tokens, `backchannel_logout_*` client keys, the sweeper). 6: the
VTC as the admission source (`src/vtc/`). `serve` merges `signin::routes`, `op::router` and `probes::router` into the door's
router; `/authorize` serves the real page through `signin::page_response`.

**Conformance harness (plan step 3, task 3a).** `conformance/` is a separate, unpublished workspace crate
(`vti-oidc-provider-conformance`, see its `CLAUDE.md`) that runs the production router behind a layer playing the page
and a wallet for generated `did:key` DIDs, so the OpenID conformance suite can run. **This crate has no feature, flag or
route for it and must never gain one**: `tests/no_test_wallet.rs` fails on any `[features]` entry, dependency or source
line naming it, and the `Test (workspace)` CI job runs `cargo tree -p vti-oidc-provider -e normal,build -i
vti-oidc-provider-conformance`, which must find nothing.

## What it never does

- **Holds VTA keys or a VTA credential.** The VTA mints the DID's keys and delivers them once, sealed; setup grants the
  provider nothing at the VTA (no admin hand-off).
- **Links people by email.** `sub` is pairwise; a synthetic email is per subject; `email_verified` is never sent.
- **Verifies a JWT it did not sign.** The only JWT it will verify is its own `id_token_hint`.
- **Signs RS256, or links `rsa` or OpenSSL.** `cargo tree -p vti-oidc-provider -e normal -i rsa` and `-i openssl-sys`
  find nothing; `cargo deny check` passes with no `wrappers` or `skip` entry.
- **Admits anyone by default.** Admission is an allow list; with no entry, nobody signs in. A list that does not parse
  refuses everyone.
- **Keeps a secret in `provider.toml`, a token or a code in the store in clear, or a private key in a `Debug`.**

## Layout

| File | What |
|---|---|
| `src/config.rs` | `ProviderConfig` (`provider.toml`): every rule of plan §1.2, all problems in one pass, unknown keys refused at any depth |
| `src/admission.rs` | `Admission`, `Decision`, `Unavailable`, `AllowList` (mtime reload, fail closed) |
| `src/store.rs` | keyspace names (plan §1.3), the row types, `digest_key` (rows are keyed by the SHA-256 of what the client holds) |
| `src/keys.rs` | `ProviderKeyring`: one versioned blob in the `[secrets]` store (the DID's secrets bundle, retired public keys, the subject secret, a pending `keys request`) |
| `src/keys_cli.rs` | `keys request` / `keys import --bundle` |
| `src/did_log.rs` | a serverless DID's log: `serve` answers it at the DID's own path from `<data_dir>/did/provider.jsonl`; `keys import` refuses keys the served log does not list |
| `src/setup.rs` | two-phase setup over `provision-integration`, as `vti-witness/src/setup.rs`; ships the DID template |
| `src/oob_host.rs` | `ProviderOobHost`: the `OobHost` (gates from admission, audit, `complete` = approval + provider session) |
| `src/http.rs` | the `/v1/trust-tasks` door on `vti-trust-task-server`'s `Spine`, per-address limits, the `request` precheck, router, `/health` |
| `src/binding.rs`, `src/cookie.rs` | the request-to-browser binding (note §3.2 rule 3); the `__Host-` cookies |
| `src/serve.rs` | `serve`: builds the door and the OIDC state from the configuration and runs both, with the 60 s sweeper |
| `src/op/mod.rs` | `OpState` (clients, store, admission, keys, subject secret, the door), `Params`, `router` |
| `src/op/authorize.rs` | `/authorize` (all of note §3.2 rule 1, the session and `prompt` logic, the rate limit on the door's limiter) and `/authorize/resume` (confirmation, code, "Not me"; the confirmation names the app by `ClientConfig::display_name`, shows the DID shortened with the full value under a disclosure, and says that "Not me" also ends the provider session and an app's own Log out does not; a refused form `Origin` is logged at `warn` with no secret) |
| `src/op/token.rs`, `src/op/userinfo.rs` | `/token` (client authentication, PKCE, reuse detection, refresh rotation) and `/userinfo` |
| `src/op/discovery.rs`, `src/op/errors.rs`, `src/op/rows.rs`, `src/op/clients.rs` | discovery and JWKS; pages, redirected errors, no-store JSON; one-shot markers, the family revocation and the sweeper; `clients new-secret` |
| `src/op/link.rs`, `web/link.{js,test.js}` | `GET /link` (a session at most 10 minutes past its `auth_time`; the `sub` for each configured client for the session's person only; no DID) and its copy-button script |
| `src/signer.rs` | `TokenSigner`, `TokenKeys`: ES256 / EdDSA / Ed25519 signers from the keyring, signing only through `vta_signing` (`sign_jws`, `sign_jws_ed25519_named`); the JWKS (current and live retired keys; `kid` = RFC 7638 thumbprint; `alg` on the P-256 key only) |
| `src/probes.rs` | `GET /livez` (`vti_common::health` liveness: only a poisoned store fails it) and `GET /readyz` (store, signers loaded, allow list parses); bodies name the check, never the cause |
| `src/metrics.rs` | `Metrics`: in-house atomic counters (sign-ins started / approved / refused by reason, tokens issued) rendered as Prometheus text; `serve` runs `router` on `[metrics] listen`, a socket that is never the public one (assumptions O1-O3) |
| `src/logout.rs` | back-channel logout: `LogoutRecord` (`logout_sessions`, `<sid>:<client>`, the `sub` and `sid` each client was given), `LogoutSweeper` (asks `Admission::standing`, delivers with bounded retry), `LogoutTransport` (`HttpTransport` over `vta_sdk::http`'s hardened client; tests give a fake app), `logout_token` |
| `src/subject.rs` | `pairwise_sub` (HMAC-SHA256 under the subject secret, note §3.6) and `synthetic_email` |
| `src/qr.rs`, `src/signin.rs` | the trigger link as an SVG QR (`link_for`, `qr_svg`); `GET /signin/qr/{id}`, the page's assets, `page_response` (what `/authorize` serves) and the headers every HTML page carries |
| `web/signin.{html,js,css}`, `web/signin.test.js`, `web/jcs.vectors.json` | the sign-in page: no inline script or style, no dependencies, no build step; its Node tests and the JCS vectors both it and `tests/signin.rs` are held to |
| `src/check.rs` | `check --config`: the rules that need the allow file, the continuity file and the secret store; `check --online` (`run_online`): resolves the VTC's DID, one `members/list`, and `audit/verify` must be refused |
| `src/vtc/` | Admission from a VTC (plan step 6): `source` (`MemberSource`, the two reads), `adapter` (`ClientSource` over `vtc-client`; transport by what the DID advertises), `cache` (`MemberCache`, DID and role only, ages out), `continuity` (`ContinuityStore`: the `vtc_subjects` ledger, the operator's continuity file), `members` (`VtcMembers`: `Admission`, refresh loop, readiness) |
| `templates/oidc-provider.json` | the DID template the operator uploads (`vti-oidc-provider template`) |

## Invariants to preserve

- **VTC admission over HTTPS** trusts a reply because `vtc-client` verifies its proof (VTC's DID, this request) before
  reading it. It does not yet require the `operational` key of a level-2 or level-3 VTC (VTI-KEY-087). Never add a
  fallback from a failed TSP or DIDComm session to HTTPS.

- **Pages a person reads share one shell** (`op::errors::page_shell`: viewport meta, `/signin/signin.css`, no script). Their CSP is `PLAIN_PAGE_CSP` = `default-src 'none'; style-src 'self'; frame-ancestors 'none'`: no inline style, no external asset. An error page links back to an application only when the browser's live provider session already confirmed a registered client, and the link is the origin of that client's first registered redirect URI (`ClientConfig::origin`), never a value from the request.
- **One word for the person's identity: "your VTA".** The phone app is named once, on the sign-in page ("approve on your phone in your wallet app (it holds your VTA sign-in)"); no page says a bare "wallet". `the_pages_say_your_vta_and_explain_the_wallet_app_once` and `web/signin.test.js` hold it.
- **One authorization cookie, one sign-in per browser at a time.** A second sign-in started in another tab replaces `__Host-oidc_authz`, so the first tab's resume reads the second's request. This is known and open (the fix changes the browser binding of note §3.2 rule 3); see the polish results note.

- **VTC admission fails closed** (`src/vtc/`): only the VTC's declared `notFound` is "not a member"; a timeout, a refusal of the provider's own entry, a malformed reply or a reply about another DID is `Unavailable`. `decide` always asks the VTC; `known`/`standing` read the in-memory snapshot (DID and role only; a roster label or extension is dropped in the adapter). A snapshot is replaced only by a complete walk. `Standing::Withdrawn` only from a fresh snapshot.
- **The continuity ledger is the one durable keyspace** (`vtc_subjects`, `c:<cid>` and `d:<did>`): the continuity id is a digest of join time and slot, so the slot is never stored in clear. A contradiction (`subject_conflict`) refuses; it never rewrites a `sub`. The continuity file is read at start-up. No DID or roster field in a log.

- **Closed by default and fail closed.** `Admission::known` is local (no I/O); `decide` looks at the file first, so a
  removal is refused at the next call (VTI-SES-021). `Unavailable` is a refusal, never an admit.
- **The issuer is `server.public_url` exactly**: `https`, a DNS name, no port, no path, written as
  `https://<lowercase host>`. There is no second setting.
- **Two ID-token keys, minted by the VTA with the DID** (slots `id-token-es256`, `id-token-eddsa`), published in the
  DID document as `publicKeyMultibase` and in no verification relationship. The keyring finds them by the fragment of
  their key id; the template and `keys.rs` agree on `#id-token-es256` / `#id-token-eddsa`.
- **Rotation is the VTA's and replaces everything**; `keys import` keeps the old ID-token public keys (public only) for
  `tokens.id_token_ttl_secs`, or drops them at once with `--drop-old-keys`. The subject secret is not derived from the
  keys, so no `sub` changes.
- **No JWS code here.** `git grep -n "BASE64URL\|signing input" src` finds no JWS assembly; the only JWT code is the
  `vta_signing` calls in `signer.rs`. `TokenKeys::signer` has no signer for `none` or `RS256`.
- **No `RS256`**: a client that asks for it is refused at load.
- **Secrets**: `backend = "config_seed"` is refused; a passphrase file or plaintext seed file readable by group or others
  is refused; `Debug` of the keyring, the subject secret and a client names no secret.

- **The binding** (note §3.2 rule 3): a `request` is refused before dispatch unless the `__Host-oidc_authz` cookie names a
  live, unapproved authorization request with no binding. At `audit(requested)` the binding is written with
  `insert_if_absent` (the first only); `complete` requires the cookie on the `redeem` connection to equal it, asks
  admission again, records the approval with `insert_if_absent` (the first only), mints a session under a fresh id and
  deletes the one the browser's cookie named. Any failure is a refusal.
- **Authorization rows**: `authz_requests` holds `<id>` (the request), `<id>:bind` and `<id>:approval`; each of the last
  two is a one-shot write, which is the plan's compare-and-set (assumption A13).

- **The QR route draws only a link the provider built** for a request it holds and no wallet has claimed (`Pending`, before
  its claim deadline); anything else, including a malformed id, is the same `404`. It takes no text from a client.
- **The page** has no inline script or style (`script-src 'self'`), and every HTML page and asset sends `frame-ancestors
  'none'`, `X-Frame-Options: DENY`, `nosniff` and `no-referrer`. The page's own origin is the only one it talks to. After
  `redeem` ends in anything but "pending" (success, any refusal, a lost response) it goes to `/authorize/resume`, which
  decides from the stored approval alone. Without JavaScript the page says so; there is no no-script sign-in.
- **The page script is hand-written**: it signs with WebCrypto (`K_b` non-extractable) and has no JS package. Tests:
  `node --test "vti-oidc-provider/web/*.test.js"` (Node 22; a directory argument is read as a module path there).

- **Admission at every step**: resume, every use of the provider session, `/token` (code and refresh) and `/userinfo` call
  `OpState::admit` or `try_admit`; removed or unavailable both refuse (VTI-SES-021). **Only a definite "no" revokes or
  deletes** (a refresh revokes its family, `/authorize` deletes the session): when admission cannot answer (`Err` from
  `try_admit`), `/token` answers 503 `temporarily_unavailable` and spends neither the code nor the refresh token. An
  absent configured allow file is "cannot answer".
- **Claims are one-shot marker rows** (`op/rows.rs`): a code's use, a refresh token's use, an authorization's resume. A
  spent code presented again, or a spent refresh token presented after the 2 s race window, revokes the family (write
  `fam:<id>` first, then delete the rows; a writer re-checks the marker after inserting). Access and refresh rows carry
  the DID, `auth_time` and `not_after`, so no step reads the authorization request after the code is spent.
- **Every HTML page** goes through `errors::html` (`frame-ancestors 'none'`, `X-Frame-Options: DENY`, no-store); `/token`
  and `/userinfo` answers go through `json_no_store`. `/authorize` sets no CORS header.
- **A page that posts a form sends `Referrer-Policy: same-origin`**, every other page `no-referrer`. Under `no-referrer`
  Chrome sends `Origin: null` on a same-origin form POST and `resume_post` (which refuses a missing, foreign or literal
  `null` Origin) answered 403 to "Continue" (review of #3449). The only form is the confirmation page
  (`GET /authorize/resume`); the sign-in page and `/link` post nothing (the script uses `fetch`, whose `Origin` is real).
  `tests/oidc.rs` simulates the browser's `Origin` for each policy; it does not drive a browser.
  <!-- REAL-BROWSER TEST (open): a test that drives sign-in through real Chrome (Playwright, Chromium) is being written
  in a separate session on a machine with Chrome and is folded in as its own commit. It must fail on a49511d28 (the
  confirmation page under `no-referrer`) and pass here. Put it under `vti-oidc-provider/web/e2e/` or `tests/browser/`
  and name it in this file when it lands. -->

- **Safe identity** (note §3.5, §3.6): no claim ever says an email is verified, `email` exists only for `email = "synthetic"`,
  the synthetic domain is never the app's own domain or a parent of it (config refuses it), no DID in any token, answer or
  page. `/link` takes its person from the provider session cookie through admission (never from a parameter), is served only
  for `LINK_WINDOW_SECS` (600) after `auth_time`, and shows nothing otherwise. The tests are in `tests/safe_identity.rs`.
- **Operations** (step 4): the public router has no `/metrics`; `[metrics] listen` may not equal `server.listen`. Metric labels
  come from the closed enums `Refusal` and `TokenKind`: never put a DID, `sub`, client id, token or request text in a
  label. `ProviderOobHost` owns the `Arc<Metrics>`; `OpState::with_metrics` shares it. Audit is the `tracing` target
  `vti_oidc_provider::audit`. Backup is the secret store and the allow file only (`tests/restore.rs`).

- **Back-channel logout** (step 5): a logout token is sent **only** for `Standing::Withdrawn` (never `Unknown`: an outage
  must not log everyone out) or after "Not me", to the client's `backchannel_logout_uri` only, through `vta_sdk::http`
  (`https`, no redirects, no proxy, vetted addresses; never a bare `reqwest::Client`). Claims are exactly `iss aud sub sid
  iat exp jti events`, `typ` `logout+jwt`, never a `nonce` or a DID; signed by `TokenSigner::sign_typed` like ID tokens
  (no JWS code here). Retry only after a failure that may pass (`classify_status`), at most `MAX_ATTEMPTS`, each with a
  new `jti`. `sid` is its own random id, never the session cookie's value. A client with no URI gets no record. The
  tests are `tests/logout.rs` (a fake app) and `src/logout/tests.rs`.
  `AllowList::standing` is `Withdrawn` only for a file that was read and does not name the DID: a configured file that
  is absent (even briefly, while replaced) or cannot be checked (permission, mount) is `Unknown`, and `decide` still
  refuses. "Not me" also revokes the refresh-token families issued under that `sid` (BCL 1.0 section 2.7), before the
  logout is decided; a refresh that raced it takes back the logout record it wrote (`forget_live_logout_target`).

## Tests

`cargo test -p vti-oidc-provider` (the plan names `cargo nextest run`; `cargo test` is the same tests where nextest is not
installed). Test names are the behaviour; requirement ids come first where one applies. The door is tested in-process
(`tests/door.rs`, `tests/support/`: a fake wallet that signs real documents with `did:key` identities). The sign-in page's QR
route, headers and assets are tested in `tests/signin.rs`; its script in `web/signin.test.js`; the OIDC endpoints in
`tests/oidc.rs`; back-channel logout in `tests/logout.rs` (a fake app, a trimmed copy of the harness); probes and metrics in `tests/ops.rs`; restore in `tests/restore.rs`; the VTC source in `tests/vtc.rs`; step 2
(`/link`, the claim table, the link-by-email relying party) in `tests/safe_identity.rs` (it carries a trimmed copy of
`oidc.rs`'s harness so the files stay independent). The OIDC tests use a small test client (a cookie jar over `tower`
`oneshot`) that drives the whole flow; sign-in in a real Chrome in `tests/browser.rs` with `tests/browser/drive.mjs` (the only test that sees the headers a browser sends; ignored by default, run with `-- --ignored`, needs Chrome, Node 22 and `openssl`). Stores in tests are
`vti_common::store::test_fixture` ones; mtime-driven tests set the modification time explicitly.
