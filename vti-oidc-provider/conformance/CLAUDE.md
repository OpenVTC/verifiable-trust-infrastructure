# CLAUDE.md — vti-oidc-provider-conformance

Guidance for the conformance harness (plan step 3, `docs/05-design-notes/oidc-provider-plan.md`). The crate's parent
`../CLAUDE.md` and the workspace `CLAUDE.md` apply too.

## What this crate is

An **unpublished test harness** (`publish = false`, not a default member) that lets the OpenID Foundation conformance
suite run against the PRODUCTION provider. The suite makes dozens of authorizations and its browser cannot run the sign-in
page's WebCrypto Ed25519 or scan a QR code, so the harness serves the production router (`http::router`,
`signin::routes`, `op::router`, with the real store, keyring, signer, admission file and `auth/oob` host) behind one extra
axum layer on `/authorize` that plays the page and the wallet for DIDs it generated.

## Rules that must not change

- **Nothing depends on it, and the provider has no feature, flag or route for it.** `../tests/no_test_wallet.rs` reads the
  provider's `Cargo.toml`; the `Test (workspace)` job runs `cargo tree -p vti-oidc-provider -e normal,build -i
  vti-oidc-provider-conformance`, which must find nothing. Never add `vti-oidc-provider-conformance` to any other
  manifest, and never add a `conformance` feature to the provider.
- **It signs only for DIDs it generated.** The allow list is written by the harness at start-up and read back through the
  production parser; `Fixtures::check_allow_list` refuses to start when any DID is not a `did:key` the process generated.
  Keep that check on the file the provider reads, not on an in-memory copy.
- **It prints a banner** (`BANNER`) at start-up and in `--help`. Do not remove it.
- **It adds no behaviour to the production code.** The layer calls the production router in-process; a failure it cannot
  play (`502` with the reason) is a finding about the provider, not a reason to special-case the harness.
- **The logout trigger is the harness's.** It lives in `src/trigger.rs`, behind `[logout_trigger]`, and only removes the generated DID
  from the file; the logout itself is the production sweeper. Results with it are "the logout path", not support for RP-initiated
  logout (assumptions B1, B2).
- **Lifted limits** (assumption H4): the per-address limits of the door are `0` so one suite run from one address does not
  hit them. Everything else is production configuration.

## Layout

| File | What |
|---|---|
| `src/config.rs` | `harness.toml`: listen, issuer, static clients (secret in clear, hashed here) |
| `src/fixtures.rs` | `Party` (a generated `did:key`), `Fixtures::check_allow_list`, `random_bundle` (provider DID secrets) |
| `src/wallet.rs` | the `/authorize` layer: forwards, then plays the page (`request`, `redeem`) and the wallet (`claim`, `prove`+`identify`, `respond`+`grant`), posts "Continue" to `/authorize/resume`, and returns that redirect with every cookie |
| `src/app.rs` | `build` / `build_with` (provider + layer; `build_with` takes the logout transport, tests give a fake app) and `serve` (also runs the production `LogoutSweeper`) |
| `src/trigger.rs` | the harness-only logout trigger (`[logout_trigger]`): discovery gains `end_session_endpoint`, `GET /harness/end-session` withdraws the generated DID, waits for the sweeper's delivery, redirects. Absent unless configured; never a provider route |
| `src/main.rs` | the binary |
| `tests/harness.rs` | the start-up refusals, a full authorization, session reuse, pass-through |
| `tests/logout_trigger.rs` | the trigger is off unless configured; when on, a withdrawal makes the sweeper deliver a token matching the ID token's `sub` and `sid` |
| `plans/*.in`, `harness.toml.in`, `harness-bcl.toml.in` | templates the runbook renders |
| `scripts/run-suite.sh` | runs the suite from its published images against the harness |
| `expected-results.md` | what the last suite run produced and what was expected |

## Commands

```sh
cargo test -p vti-oidc-provider-conformance
cargo clippy -p vti-oidc-provider-conformance --all-targets -- -D warnings
vti-oidc-provider/conformance/scripts/run-suite.sh        # needs docker; see README.md
```
