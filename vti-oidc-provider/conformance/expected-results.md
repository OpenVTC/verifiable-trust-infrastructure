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

## Reproducing

Run `scripts/run-suite.sh` (README). The suite's own runner exits non-zero on any non-`PASSED` module and prints a
Python traceback while exporting results when `results/` is missing; the script creates it. Read the per-module results
from the suite's API (`/api/plan`, `/api/info/<module id>`, `/api/log/<module id>`) or its web UI on `--keep`.
