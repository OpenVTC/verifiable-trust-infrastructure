# OIDC provider: task 1e lab run, results

Companion to [`oidc-provider-plan.md`](oidc-provider-plan.md) (task 1e) and [`oidc-provider-assumptions.md`](oidc-provider-assumptions.md)
(entries L1 to L9). Files and runbook: [`vti-oidc-provider/lab/`](../../vti-oidc-provider/lab/RUNBOOK.md).
Run on 2026-12-19, one Linux host, by an agent. Every result below is from that run; where something was not run, it says so.

## Scope: what this run is, and is not

**No real wallet was available**: Keyring is a phone app, and this host has no phone. Nothing below is a result for a real
wallet, for the QR scan, or for a person using a browser. Every sign-in was made by a **stand-in wallet**: a did:key persona
in `lab/node/oob.mjs` that signs `claim`, `identify`, `prove`, `grant` and `respond` as the specification says.

| Part of plan 1e | In this run | Real? |
|---|---|---|
| A VTA, `pnm`, the template, two-phase `setup` | `vta` 0.106.0 built from this checkout, `pnm` 0.66.2, the shipped template (shortened copy, F1), the real `setup`: both phases, and `check` | yes |
| The provider | the real `vti-oidc-provider serve` process (debug build), real HTTP on 127.0.0.1, real `provider.toml`, allow file and secret store | yes |
| The browser | the production page script `web/signin.js` run under Node, unmodified (WebCrypto Ed25519, cookie jar, long poll); only the DOM is replaced | partly |
| The wallet | a scripted did:key stand-in | **no** |
| The OIDC client | a generic code-flow client in Node (PKCE S256, `client_secret_basic`, ID-token check against the JWKS), not `mod_auth_openidc` in a container | no (plan's fallback) |
| HTTPS by DNS name, a phone on the network | plain HTTP to 127.0.0.1 with `Host` and `Origin` set to `https://oidc-lab.test`; clients behind `trusted_proxies = ["127.0.0.1/32"]` | no |

Versions and digests: `vti-oidc-provider` 0.1.0 and `vta` 0.106.0, both built from the commit `acb6832d7` (branch `feat/oidc-integration`
tip, plus this lab's files) with rustc 1.100.1, `cargo build` (debug), `vta` with default features and `webvh`;
`pnm` 0.66.2; Node v22.23.2; no container for the VTA that was used. The VTA image pinned in `openvti-starter`
(`vta:0.100.0-0faeda7d`, image `sha256:516776c92e3937881d4c338ab295b0da051e2fe2812870159908686b87f0cdd9`, registry digest
`ghcr.io/bmiller59/vta@sha256:516776c92e3937881d4c338ab295b0da051e2fe2812870159908686b87f0cdd9`, `pins.json` ref `0faeda7d`) was tried and
does not work with this checkout (F2). The mediator and VTC images were not used.

## Commands

```sh
export LAB_DIR=/var/tmp/dev-oidclab-2026-12-19 CARGO_TARGET_DIR=$LAB_DIR/target TMPDIR=$LAB_DIR/tmp; umask 002
/srv/dev/scratch/bam_bot/heavy-run.sh local oidclab-build     -- cargo build -p vti-oidc-provider
/srv/dev/scratch/bam_bot/heavy-run.sh local oidclab-vta-build -- cargo build -p vta-service --bin vta --features webvh
export VTA_BIN=$CARGO_TARGET_DIR/debug/vta
vti-oidc-provider/lab/lab.sh all        # up, serve, cases (with the 62 s case), rotate, down
```

`lab.sh all` was run end to end from an empty state; the table is that run's `results.json` (17 cases). The ports were 18100 (VTA)
and 18443 (provider); both were free (`ss -ltn`) and both processes were stopped afterwards.

## Plan 1e steps

| Step | Result |
|---|---|
| 1. Upload `templates/oidc-provider.json` (`pnm did-templates create --file`) | **Refused as shipped** (F1). Uploaded as a copy with a shorter `description`. |
| 1. Two-phase `setup`, keyring holds both ID-token keys | **Done** against the real VTA: phase 1, the printed `pnm contexts create ... --admin-handoff` grant, phase 2; `check` reports `ok`, 2 clients, and opened the store (the DID's keys and the subject secret). Fails against the pinned 0.100.0 image (F2). |
| 1. Persona DID in the allow list | Done by `lab.sh` (before `serve`; see F3). |
| 2. Vault entry for the provider DID in the persona's VTA (`pnm vault upsert`, note G3) | **Not run**: the stand-in wallet has no VTA, so there is nothing to give a vault entry to. Unanswered: whether a real VTA accepts it. |
| 3. Run the provider and the test client | Done. |
| 4. Cases | Table below. |
| 4. Rotate the DID in the VTA, `keys request`, `pnm keys bundle`, `keys import`, sign in again | **Partly**: see "Rotation". |

## Cases (`lab/node/cases.mjs`, one run)

Result `pass` means the behaviour was as the plan or note states, with the stand-in wallet and the generic client.

| Id | Case | Result | Observed |
|---|---|---|---|
| C01 | discovery and JWKS served; no RS256 | pass | issuer `https://oidc-lab.test`; algs ES256, EdDSA, Ed25519; JWKS holds the P-256 and the Ed25519 key |
| C02 | listed persona signs in: pairwise `sub`, no `email_verified`, no DID in what the app receives | pass | ES256 token verified against the JWKS (`iss`, `aud`, `nonce`); claims `aud, auth_time, exp, iat, iss, nonce, sub`; `/userinfo` returns only `sub`; the persona's and the phone key's identifiers appear in none of the 4 app-visible surfaces scanned (redirects, token response, ID-token claims, userinfo) |
| C02b | same `sub` on a second sign-in; a different `sub` at a second app (another sector) | pass | equal at `app-1`; differs at `app-2` |
| C02c | no persona or phone-key DID in the provider's own log | pass | 39 lines scanned (the log of the first start), 0 found |
| C03 | a DID not on the list: refused at `prove`, no code | pass | `prove` 422 `auth/oob:notAuthorized`; the page then went to `/authorize/resume`, which redirected with `error=access_denied`; no code |
| C03b | a DID added to the allow file while `serve` runs can sign in (README: re-read on a changed mtime) | **FAIL** | refused at `prove` until some other call asked admission again; then admitted. **F3** |
| C04a | removed before `prove` | pass | refused at `prove` |
| C04b | removed before `respond` | pass | `prove` 200, `respond` 422 `notAuthorized` |
| C04c | removed after the wallet approved, before the browser redeems | pass | resume redirects `access_denied`; no code |
| C04d | removed on the confirmation page, before "Continue" | pass | `continue` redirects `access_denied`; no code |
| C05 | removed after the code was issued: exchange refused | pass | 400 `invalid_grant` "this account may not sign in" |
| C06 | removed after sign-in: userinfo and refresh refused | pass | userinfo 200 before, 401 after; refresh 400 `invalid_grant` |
| C07 | a replayed code is refused | pass | second use 400 "the code was already used"; the first access token then gets 401 and its refresh token 400 (family revoked) |
| C08 | a code used after 60 s is refused | pass | 62 s later: 400 "the code has expired" |
| C09 | the QR route serves the QR | **partial** | `GET /signin/qr/<id>` returned 200 `image/svg+xml` and the trigger link has the expected shape. **Not scanned**: no phone, no scanner. This is not the plan's "the QR scans on a phone" |
| C10 | the test client's files are unchanged | pass, weak | hash of the client's files and configuration before and after: equal. The Node client has no state, so this says little; it was not run for `mod_auth_openidc` |
| C11 | `/authorize` refuses an unknown client, an unregistered redirect URI, no PKCE | pass | 400, 400, redirect `invalid_request` |

16 of 17 passed, 1 failed (C03b). The 62 s case is in the 17 (`--skip-slow` skips it).

## Rotation (plan 1e, last case)

| Part | Result |
|---|---|
| Rotate the provider's DID in the VTA | **Not run.** `pnm` 0.66.2 and `vta` 0.106.0 have no command for the `webvh/dids/rotate-keys/1.0` Trust Task (the SDK has it). Note 3.8's assumption that "the export after a rotation carries every slot's new key" stays unchecked. |
| `keys request` | done |
| `pnm keys bundle <context> --recipient <file>` | **Refused by the VTA** (F4), also with a request made by `pnm bootstrap request`. |
| the same export on the VTA host: `vta keys bundle --context oidc-provider --recipient <file>` (after `vta unseal`) | done; a digest was printed |
| `keys import --bundle ... --digest ...` | done; reported "the stored keys are the ones in the bundle; nothing to do" (the keys had not been rotated) |
| sign in again | pass; the `sub` equals the one before the hand-off |

So the sealed hand-off (`keys request`, offline `vta keys bundle`, `keys import`) works with the real VTA and the provider; the rotation, and
what `keys import` does with different keys, was not run.

## Findings

**F1. The shipped DID template is refused by the VTA.** `templates/oidc-provider.json` has a `description` of 1,317 characters; `pnm did-templates create`
(pnm 0.66.2, schema `vta/did-templates/create/3.1`) refuses it: "is longer than 1024 characters". Seen on every run. The crate's tests do not
upload it. Fix (not made here, outside the lab's files): shorten the `description` to 1,024 characters or fewer (move the detail to the design note) and
add a test that checks the limit. The lab uploads a copy with a shortened description.

**Fixed in `3cef0b662`** (branch `feat/oidc-fix-lab`): the template's `description` is now 828 characters; a unit test (`the_template_is_within_the_vta_schema_limits`) holds the schema's limits (description 1,024; name 64 and `^[a-z0-9-]+$`; 64 `requiredVars`; 32 `methods`; 16 algorithms per slot, from `vta/did-templates/create/3.4`). Not re-uploaded to a live VTA since the change (the lab was not re-run); the lab script keeps its shortened-copy fallback for an older checkout.

**F2. The pinned VTA image does not work with this checkout.** `vti-oidc-provider setup --from` against `vta:0.100.0-0faeda7d` fails: "serves
https://trusttasks.org/spec/provision/integration/0.3 but this client dispatches ...0.5 ... version skew". The image
predates the `provision/integration` 0.5 and sealed-transfer v3 changes (commit `bd5d40ea2`, 2026-12-15); this checkout is VTA 0.106.0. The lab therefore ran a `vta` binary
built from the same checkout (L1). Follow-up for `openvti-starter`: advance the VTA pin to a release that serves 0.5 before anyone follows the operator guide with the pinned image.

**Not fixed here: blocked on the `openvti-starter` pin** (that repo was not edited). Evidence: the pinned image `vta:0.100.0-0faeda7d` serves `provision/integration` 0.3, this client dispatches 0.5, and `setup --from` fails with the version-skew message above. Listed in plan section 7 (`e211117c6`). Unblocks when `openvti-starter` advances the VTA pin (`npm run pins:update`, then `pins:verify`) to a release that serves 0.5.

**F3. A DID added to the allow file while `serve` runs is not admitted (a lock-out).** The first gate at `prove` (`Gate::Known`,
`oob_host.rs`) calls `Admission::known`, which reads the loaded list without looking at the file; only `decide` re-reads it on a changed mtime,
and `decide` is reached only after `known` has passed (or from `/token`, `/userinfo`). So with a running provider and an empty or older list, no listed-later DID can get past
`prove`, and nothing else triggers the re-read: the operator has to restart `serve`. A removal is unaffected (a stale "yes" is overruled by `decide` at the next gate),
so the VTI-SES-021 behaviour in C04 and C05 holds. README section 2 says the file "is re-read when its modification time changes". Suggested fix: `AllowList::known` calls `refresh()` first (a stat,
as `decide` does), or `serve` refreshes on a timer; add a test through the door that adds a DID after construction and signs in. The lab works around it by writing the allow file before `serve`
and, for the added-DID case, making one `decide` call with a listed person's token (`poke`).

**Fixed in `a564b1431`**: `AllowList::known` now calls `refresh()` (a stat, and a read only after a change of modification time or length) before it looks, so a DID added while `serve` runs is known at the first gate. A file that no longer parses leaves nobody known (fail closed), and a removal is seen at once. Tests: `a_did_added_to_the_allow_file_while_serving_can_sign_in` and `a_did_added_while_serving_is_refused_if_the_file_no_longer_parses` (both failed before the change). Lab case C03b no longer needs the `poke` workaround (removed); it was not re-run in the lab.

**F4. `pnm keys bundle` is refused by the VTA over REST.** "keys/export-secret refused: a private key is released only over a channel confidential end to end — DIDComm or TSP — or sealed
to its recipient, and this request arrived over REST/HTTPS" - with `--recipient` set, and with a request that `pnm bootstrap request` made, so it is not the provider's request. README section 4 and
plan 1e say to run it; against a REST-only VTA it cannot. The offline `vta keys bundle` on the VTA host works, but `vta setup` seals the VTA against offline commands, so
`vta unseal` (a challenge signed with the admin key via `pnm auth sign-challenge`) is needed first. Not run: the same export over DIDComm or TSP (needs a mediator; not set up here). Suggested: README
section 4 names both routes and the unseal.

**Fixed (documentation) in `294b4e6ff`**: README section 4 and the plan's 1e text now name the offline `vta keys bundle` after `vta unseal` as the working route, say `pnm keys bundle` is refused over REST, and say the lab could not test a real rotation because no `pnm` or `vta` command rotates a DID's keys. The DIDComm/TSP route is still untried.

## Observations (not failures)

- **The sign-in page script runs against the real server.** Assumption I2 in the assumptions note says no test runs the script together with the server; this run does, for the first time (page asset, `request`, `redeem` long poll, the resume redirect), and it works.
- **The confirmation page names the DID** ("You are signed in as did:key:..."), to the person at the provider's own origin. Nothing the app receives carries it (C02). If plan 1e's "no DID anywhere" means the page too, this is a difference from it.
- **`/authorize` is rate limited** per client address (10 in a burst, one more every 3 s). A script that signs in often from one address gets 429; the lab sets `trusted_proxies` and an `X-Forwarded-For` per browser, as a deployment behind one proxy would.
- A refused `prove` leaves the page's long poll waiting; the lab ends it (the person closing the tab). The request ends by its own deadline.
- `setup` seals the VTA, and its secret store needs `allow_plaintext = true` for the plaintext backend, as on a host without a keyring (L6).

## Not run, and why

| Plan 1e item | Why not |
|---|---|
| A real wallet (Keyring), a wallet that speaks the served `auth/oob` versions | no phone on this host; the stand-in uses the versions the code serves (request/claim/redeem 0.2, prove/respond/grant 0.3) |
| The QR scans on a phone | no phone |
| `mod_auth_openidc` in a container, `OIDCPKCEMethod S256`, `OIDCIDTokenSignedResponseAlg ES256` | not pulled or built (bounded effort; plan fallback: any OIDC client); needs HTTPS to a DNS name too |
| A VTA and mediator reachable from a phone over HTTPS | needs a public name and a phone; the VTA ran on loopback with no mediator |
| Step 2: a vault entry for the provider DID in the persona's VTA | no persona VTA (stand-in wallet) |
| Rotating the DID in the VTA, and a sign-in after real new keys | no command for it (see Rotation) |
| The provider's DID resolving from a wallet (log served at `https://oidc-lab.test`) | the VTA returned the DID log to a file; nothing serves it; the stand-in does not resolve the provider's DID |
| The pinned `openvti-starter` VTA image end to end | fails at `setup` (F2) |
| The VTC, mediator, tunnel and farm modes of `openvti-starter` | not needed for 1e |
