# vti-oidc-provider-conformance

A test harness, never shipped. It lets the OpenID Foundation conformance suite run against the **production**
`vti-oidc-provider` code by playing the sign-in page and the wallet for DIDs it generates itself.

> **Never run this in front of real users.** It signs people in without a person or a phone. It prints a banner saying so
> and refuses to start unless every allow-list DID is a `did:key` whose secret it generated at start-up.

Design: [`oidc-provider.md`](../../docs/05-design-notes/oidc-provider.md) §3.13. Plan, step 3:
[`oidc-provider-plan.md`](../../docs/05-design-notes/oidc-provider-plan.md). Assumptions (H entries):
[`oidc-provider-assumptions.md`](../../docs/05-design-notes/oidc-provider-assumptions.md). What the last run produced:
[`expected-results.md`](expected-results.md).

## Why it exists, and why it cannot ship

The suite makes dozens of authorizations and each needs a wallet approval; its headless browser cannot run the page's
WebCrypto Ed25519 or scan a QR code. The harness serves the production router (`/authorize`, `/token`, `/userinfo`, the
`auth/oob` door, binding, gates and `complete`) behind one extra layer on `/authorize`. When the production handler
returns the sign-in page, or hands over to a live provider session, the layer acts as the page (`request`, `redeem`
with a fresh `K_b`) and as the wallet (`claim`, `prove` carrying `identify`, `respond` carrying an approving `grant`,
signed by the generated DID), posts "Continue" to the real `/authorize/resume`, and answers the suite's browser with that
redirect and every cookie the production code set. A redirect the handler itself returns (an error, `prompt=none`) goes
back unchanged.

The provider has **no feature, flag or route for it**, and nothing depends on this crate, so no build of the provider can
contain it (a dependency cannot reach the crate above it). Two checks keep it that way:

- `vti-oidc-provider/tests/no_test_wallet.rs` fails on any `[features]` entry or dependency naming the harness, or any
  source line of the provider naming it;
- the `Test (workspace)` CI job runs `cargo tree -p vti-oidc-provider -e normal,build -i vti-oidc-provider-conformance`
  and fails unless cargo reports the harness is not in the graph.

## Run the harness alone

```sh
cp harness.toml.in harness.toml   # edit the @...@ placeholders: host, port, secrets, suite URL
cargo run -p vti-oidc-provider-conformance -- --config harness.toml
```

`harness.toml` holds `listen`, `issuer` (`https://<host>`, no port), and the static clients (`client_id`,
`client_secret` in clear, which the harness hashes as `clients new-secret` would, redirect URIs, `require_pkce`). The
harness listens on plain HTTP: put a TLS terminator in front, because the issuer is `https` and the `__Host-` cookies are
`Secure`.

## Run the conformance suite

Needs docker with compose, `openssl`, `git`, `python3`, network access to `gitlab.com` and its container registry, and the
harness binary:

```sh
cargo build -p vti-oidc-provider-conformance
HARNESS_BIN=$CARGO_TARGET_DIR/debug/vti-oidc-provider-conformance \
  vti-oidc-provider/conformance/scripts/run-suite.sh [--plan basic|config|both] [--keep]
```

The script clones the suite (`gitlab.com/openid/conformance-suite`, for its runner `scripts/run-test-plan.py`), pulls its
published images (`registry.gitlab.com/openid/conformance-suite` and `.../nginx`, `mongo:6.0.13`), makes a test
certificate whose name equals the issuer host, starts the harness, a Caddy TLS terminator aliased to the issuer host on the
suite's network, and the suite; then runs `oidcc-basic-certification-test-plan[server_metadata=discovery]
[client_registration=static_client]` and `oidcc-config-certification-test-plan`, with two static clients (`basic`,
`post`, both `require_pkce = false`, as the Basic plan sends no PKCE). Everything lands in
`/var/tmp/<user>-oidc-conformance-<date>/` (with a `.keep-until`); results are under `results/`, the harness log in
`harness.log`, the suite commit and image digests in `suite-source-rev.txt` and `suite-images.json`. Remove the directory
when done.

## Run the back-channel logout plan

```sh
HARNESS_BIN=... PROJECT=oidcbcl vti-oidc-provider/conformance/scripts/run-suite.sh --plan bcl        # with the logout trigger
HARNESS_BIN=... PROJECT=oidcbcl vti-oidc-provider/conformance/scripts/run-suite.sh --plan bcl-plain  # the provider as it is
```

Both run `oidcc-backchannel-rp-initiated-logout-certification-test-plan[client_registration=static_client][response_type=code]`
with one static client (`bcl`, with a `backchannel_logout_uri`), rendered from `harness-bcl.toml.in` and `plans/bcl.json.in`.
The suite's logout is RP-initiated and the provider has no `end_session_endpoint`, so `bcl-plain` fails on that alone.
`bcl` sets `[logout_trigger]`: the harness (never the provider) then adds `end_session_endpoint` to the discovery document it
serves and, on `GET /harness/end-session`, removes the generated DID from the allow file, waits for the production sweeper to
deliver the logout tokens, and redirects to the registered `post_logout_redirect_uri` with `state`. The sweeper posts to the
suite over the docker network, so the run gives the suite's nginx a throwaway certificate and the harness trusts it
(`logout_trust_roots`, which also permits private endpoints for that process only). `PROJECT` names the compose project, so a
run does not touch another run's containers. The trigger is one-shot per process.

## What to expect

See [`expected-results.md`](expected-results.md): Basic OP passes; Config OP has exactly one failure,
`OIDCCCheckDiscEndpointIdTokenSigningAlgValuesSupported` (RS256 is not listed: no RSA, a maintainers' decision, note §3.13). Back-channel logout OP: both modules fail without the trigger (no `end_session_endpoint`) and pass with it.
