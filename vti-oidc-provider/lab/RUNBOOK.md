# Task 1e lab runbook

Plan: `docs/05-design-notes/oidc-provider-plan.md` "Task 1e". Results of the runs made with these files:
`docs/05-design-notes/oidc-provider-lab-results.md`.

What the lab is, and is not:

| Plan 1e needs | This lab uses | Real? |
|---|---|---|
| A VTA the provider is provisioned from | a real VTA (`vta` built from this checkout, or the pinned image if it is new enough), `pnm`, the shipped template, the real two-phase `setup` | yes |
| The provider | the real `vti-oidc-provider serve` process: real HTTP, real `provider.toml`, real allow file, real secret store | yes |
| A wallet on a phone holding the persona | `node/oob.mjs`: a did:key persona that signs `claim`, `identify`, `prove`, `grant`, `respond` over HTTP | **no**: a scripted stand-in. Nothing a real wallet adds (Keyring app, its storage, its transport, the vault) is exercised |
| The browser | the production page script `web/signin.js`, run under Node with WebCrypto Ed25519 and a cookie jar (only the DOM is replaced) | partly |
| `mod_auth_openidc` in a container | `node/oidc-client.mjs`, a generic OIDC code-flow client (PKCE S256, `client_secret_basic`, ID-token verification against the JWKS) | no (plan's own fallback: any OIDC client) |
| HTTPS by DNS name, a phone scanning the QR | plain HTTP on 127.0.0.1 with `Host` and `Origin` set to `https://oidc-lab.test`; the QR route is fetched, not scanned | no |

Nothing is claimed for a real wallet from this lab.

## Prerequisites

`docker` (only for the image route), `node` 22 or later (WebCrypto Ed25519), `python3`, `curl`, `pnm`,
and a built `vti-oidc-provider`. Heavy builds follow `/srv/dev/CLAUDE.md` "Heavy operations": memory and load
checks, `vartmp-tidy check`, and `nice` through `heavy-run.sh`. Use a task directory with a `.keep-until` file:

```sh
export LAB_DIR=/var/tmp/<user>-oidclab-<date>        # state: pnm profile, VTA data, provider config, logs, results
export CARGO_TARGET_DIR=$LAB_DIR/target TMPDIR=$LAB_DIR/tmp
umask 002
/srv/dev/scratch/bam_bot/heavy-run.sh local oidclab-build -- cargo build -p vti-oidc-provider
/srv/dev/scratch/bam_bot/heavy-run.sh local oidclab-vta-build -- \
  cargo build -p vta-service --bin vta --features webvh
export VTA_BIN=$CARGO_TARGET_DIR/debug/vta           # unset to use the pinned image instead (see F2 in the results)
```

Which VTA: a VTA that serves the Trust Tasks this checkout's client dispatches (`provision/integration/0.5`).
The image pinned in `openvti-starter` (`pins.json`, `vta:0.100.0-0faeda7d`) serves 0.3, so `setup` fails against it
with a version-skew error; build the VTA from this checkout (above), or use an image built from a newer ref.

## Steps (each is a `lab.sh` subcommand; `lab.sh all` runs 1 to 5 and always runs `down`)

Ports are `VTA_PORT` (default 18100) and `PROV_PORT` (default 18443); `lab.sh up` refuses a port that is in use.

1. `lab.sh up`
   - mints a `pnm` profile (`PNM_HOME=$LAB_DIR/pnm`, `VTI_SECURE_STORE=file`: the headless host has no keyring),
     starts the VTA with the profile's DID as admin, binds the profile to it;
   - plan 1e step 1: `pnm did-templates create --file` for `vti-oidc-provider template` (the shipped template now fits the
     VTA's 1,024-character limit, finding F1 fixed; the script keeps a shortened-copy fallback for an older checkout);
   - phase 1 `vti-oidc-provider setup --setup-key-out`, the printed `pnm contexts create ... --admin-expires 1h` grant,
     phase 2 `setup --from` (plaintext secret store, `allow_plaintext = true`, lab only);
   - two clients, `app-1` (refresh tokens) and `app-2` (a second sector), each with a secret from
     `clients new-secret` written as its digest;
   - `vti-oidc-provider check`: it opens the secret store and reports the DID's three keys (the "keyring holds both
     ID-token keys" check of step 1).
2. Step 2 (a vault entry in the persona's VTA) does not apply: the stand-in wallet has no VTA. See the results note.
3. `lab.sh serve` starts `vti-oidc-provider serve` (log in `$LAB_DIR/serve.log`).
4. `lab.sh cases [--skip-slow] [--only=C02,C03]` runs `node/cases.mjs`; results go to `$LAB_DIR/results.json`.
   Cases C01 to C11 (the 60 s case sleeps 62 s; `--skip-slow` skips it).
5. `lab.sh rotate`: the key hand-off of note 3.8 (`keys request`, `pnm keys bundle`, `keys import`), then a new sign-in.
6. `lab.sh down` stops the provider and the VTA. Remove `$LAB_DIR` once the results are copied out.

## Reading a result

`cases.mjs` prints `PASS`, `FAIL` or `SKIP` with what was observed (which wallet step the provider refused at, HTTP
statuses, claims). A `FAIL` is a finding, not a script error, unless the observation says `exception`. Compare with the
results note before changing an assertion.
