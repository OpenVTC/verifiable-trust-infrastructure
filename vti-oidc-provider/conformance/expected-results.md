# Expected results of the conformance run

Run 2026-12-19 on the harness at commit `93528a17c` (plus the runbook and plan overrides of the commit that adds this
file), suite release `v5.3.5` (source `bddc2777b6e2234632313d137fe2608ac716c5f2`), by
[`scripts/run-suite.sh`](scripts/run-suite.sh). Images (pinned by digest in the run, `latest` when pulled):

| Image | Digest |
|---|---|
| `registry.gitlab.com/openid/conformance-suite` | `sha256:54699953595adc33066780e526e45172e6a11d0ecf9da2d778b7e48365816518` |
| `registry.gitlab.com/openid/conformance-suite/nginx` | `sha256:8df162423022282dbb70fbf4d6a277cdcc2610a99decfd3ecb938cbe423b70f9` |
| `mongo:6.0.13` | `sha256:b415b12f638e2685d06c58ab7fb5943577c50fadec6d9340ef67d21aeac72070` |
| `caddy:2.10-alpine` (TLS terminator) | `sha256:4c6e91c6ed0e2fa03efd5b44747b625fec79bc9cd06ac5235a779726618e530d` |
| `ubuntu:26.04` (runs the harness binary) | `sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd` |

This is an unattended, non-certifying run: the harness plays the page and the wallet (see the README). Screenshot steps
that need a real page are covered by the lab run (task 1e), not here.

## Basic OP (`oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]`)

35 modules: **22 PASSED, 4 REVIEW, 4 WARNING, 5 SKIPPED, 0 FAILED, 0 interrupted.**

| Module | Result | Why |
|---|---|---|
| `oidcc-scope-email` | WARNING | the client has `email = "none"`, so userinfo carries no email claim (`VerifyScopesReturnedInUserInfoClaims`) |
| `oidcc-alternate-happy-flow` | WARNING | same |
| `oidcc-ensure-request-with-acr-values-succeeds` | WARNING | no `acr` claim in the ID token: the provider sets no `acr` (a SHOULD) |
| `oidcc-claims-essential` | WARNING | an essential `name` claim is requested; the provider has no name (the warning the plan expects) |
| `oidcc-scope-profile`, `-address`, `-phone`, `-all`; `oidcc-unsigned-request-object-supported-correctly-or-rejected-as-unsupported` | SKIPPED | the provider does not offer those claims (`claims_supported`) or request objects; the suite skips them when discovery does not offer them |
| `oidcc-ensure-registered-redirect-uri`, `oidcc-ensure-request-object-with-redirect-uri` | REVIEW | the provider shows its own error page for an unregistered redirect URI and never redirects; the suite stores a snapshot for a person to review (assumption H6) |
| `oidcc-prompt-login`, `oidcc-max-age-1` | REVIEW | every check passed; the screenshot of the login screen is the suite's own callback page, not a login page (assumption H7) |

Everything the plan lists as designed in step 1 passed: `prompt=none` with and without a session (`oidcc-prompt-none-*`),
`max_age` 1 and 10000 and `auth_time`, `oidcc-id-token-hint`, authorization by POST, userinfo by GET / POST header / POST
body, `client_secret_basic` and `client_secret_post`, `oidcc-codereuse` and `-30seconds`, `oidcc-refresh-token`, PKCE,
unknown parameters, `login_hint`, `ui_locales`, `claims_locales`, `oidcc-response-type-missing`.

## Config OP (`oidcc-config-certification-test-plan`)

1 module, `oidcc-discovery-endpoint-verification`: **FAILED, with exactly one failing condition**, as expected:

- `OIDCCCheckDiscEndpointIdTokenSigningAlgValuesSupported`: "RS256 support is required, but the server does not list it in
  `id_token_signing_alg_values_supported`" (the provider lists `ES256`, `EdDSA`, `Ed25519`). Reason: no RSA, a maintainers'
  decision (note §3.13). No other condition fails or warns.

So the provider claims neither the Basic OP nor the Config OP certification profile.

## Back-Channel Logout OP (`oidcc-backchannel-rp-initiated-logout-certification-test-plan[client_registration=static_client][response_type=code]`)

Run 2026-12-19 by `scripts/run-suite.sh --plan bcl` and `--plan bcl-plain` on the harness at the commit that adds the
logout trigger, suite release `v5.3.5` (source `246b2c14b8562012b02d0ac462d667fe49e1a937`), the same image digests as the
table above. Not a certification run (see B1 to B6 in the assumptions).

The suite has one OP back-channel logout plan, with two modules. Its logout is RP-initiated (the browser goes to the
discovery document's `end_session_endpoint`), and the provider has none: its logout starts from a DID withdrawal or "Not
me" (note §1, plan step 5). So the plan was run twice.

**Run 1, `bcl-plain`: the provider as it is, no trigger. 0 passed, 2 failed.** The expected result: the failures are the
one missing endpoint.

| Module | Result | Why |
|---|---|---|
| `oidcc-backchannel-logout-discovery-endpoint-verification` | FAILED (1 condition) | `CheckDiscEndSessionEndpoint`: "end_session_endpoint: URL not found". `backchannel_logout_supported`, `backchannel_logout_session_supported` and the HTTPS check passed |
| `oidcc-backchannel-rp-initiated-logout` | FAILED (INTERRUPTED) | `BuildRedirectToEndSessionEndpoint`: "Couldn't find end_session endpoint", after the first authorization, token exchange and ID token checks (including `sid`) passed |

So the provider does not claim the Back-Channel OP profile, as it does not claim Basic or Config OP.

**Run 2, `bcl`: with the harness-only logout trigger. 2 passed, 0 failed, 0 warning, 0 REVIEW, 0 skipped modules.** The
harness adds `end_session_endpoint` to the discovery document it serves and, on that URL, withdraws the generated DID
from the allow file and waits for the production sweeper to deliver (assumption B2). What this shows is the logout path
(standing, sweeper, token, delivery over the hardened client), not that the provider supports RP-initiated logout.

| Module | Result | Checks that ran |
|---|---|---|
| `oidcc-backchannel-logout-discovery-endpoint-verification` | PASSED (8 SUCCESS) | all endpoints HTTPS; `backchannel_logout_supported`; `backchannel_logout_session_supported` (the provider's real values); `end_session_endpoint` (the harness's) |
| `oidcc-backchannel-rp-initiated-logout` | PASSED (79 SUCCESS, 14 INFO) | authorization, token, ID token incl. `nonce`, userinfo; then at the logout request: TLS 1.3 (and a secure TLS 1.2 cipher check), only expected parameters, logout token signature, `iss`/`aud`/`iat`/`jti`/`events` claims, `sub` and `sid` equal the ID token's, no `nonce`, `sub` or `sid` present; the post-logout redirect carries the same `state` and no unexpected parameter; the second authorization (`prompt=none`) returns `login_required` |

The INFO entries are skipped checks with nothing to check: the client has no JWKS (encrypted ID or logout token checks, the
provider never encrypts), no refresh token (the client has none), and the web runner's waits. The suite notes "Skipping
unknown claim: sid" while validating standard claims, which is informational. Delivery came about 2 s after the
withdrawal; the sweeper's 15 s period would add at most 15 s (assumption B5). The suite does not check the logout token's
`typ` header in this release; the provider's own `tests/logout.rs` holds `logout+jwt`.

Not run: the suite's other logout plans (RP-initiated, front-channel, session management: the provider supports none),
the RP-side back-channel plans (they test relying parties, not this provider), dynamic registration and
`response_type=code id_token` (the provider has neither), a logout from "Not me", and retry or backoff against a failing
app (the provider's `tests/logout.rs` covers them with a fake app).

## Key rotation

The suite's `oidcc-server-rotate-keys` module is in neither plan run here (assumption H10), so the runs above exercise no
rotation. Rotation is covered by the provider's own tests in `tests/oidc.rs` (task 3d, assumptions K1 to K4): a second bundle
gives new `kid`s, an old token verifies against the JWKS until its `drop_after`, the JWKS lists old and new keys while the
old ones are retained, `--drop-old-keys` unpublishes them at once, and new tokens use the new `kid` with an unchanged `sub`.

## Reproducing

Run `scripts/run-suite.sh` (README). The suite's own runner exits non-zero on any non-`PASSED` module and prints a
Python traceback while exporting results when `results/` is missing; the script creates it. Read the per-module results
from the suite's API (`/api/plan`, `/api/info/<module id>`, `/api/log/<module id>`) or its web UI on `--keep`.
