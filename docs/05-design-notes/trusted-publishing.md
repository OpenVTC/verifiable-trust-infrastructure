# Trusted Publishing to crates.io

Status: **current** — how `.github/workflows/publish.yml` publishes.

The workspace publishes its crates to crates.io using **Trusted Publishing**
— crates.io accepts the GitHub Actions OIDC identity of the
`.github/workflows/publish.yml` workflow instead of a stored API token.
There is no `CARGO_REGISTRY_TOKEN` secret in the repo; each run mints a
short-lived token via the OIDC exchange.

## What auto-publishes

`publish.yml` runs on every push to `main` (and on manual dispatch). It
walks the publishable crates in dependency order and publishes **only the
versions not already on crates.io**, so the flow is idempotent:

1. Bump the version of each crate you want to release (in a PR).
2. Merge to `main`.
3. The workflow publishes exactly those crates; everything else is skipped
   because its version already exists.

Publish order (bottom-up; each crate after its internal deps):

```
vta-sdk → vti-webauthn → vti-common → vti-secrets → vta-cli-common
        → vtc-service → vta-service → pnm-cli → cnm-cli
```

Non-publishable crates (`publish = false`) are excluded: `vta-mcp`,
`vta-enclave`, `vta-mobile-core`, `didcomm-test`, `tests/e2e`.

## One-time setup on crates.io (per crate)

Trusted Publishing is configured **per crate** in the crates.io UI by an
owner. Do this once for each of the nine crates above:

1. Sign in to <https://crates.io> and open the crate, e.g.
   `https://crates.io/crates/vta-sdk`.
2. **Settings → Trusted Publishing → Add**.
3. Fill in:
   - **Repository owner**: `OpenVTC`
   - **Repository name**: `verifiable-trust-infrastructure`
   - **Workflow filename**: `publish.yml`
   - **Environment name**: `release` — the publishing job runs in that
     GitHub Environment (see below), and naming it here means crates.io
     mints a token for no other job of the workflow.
4. Save.

Repeat for: `vta-sdk`, `vti-webauthn`, `vti-common`, `vti-secrets`,
`vta-cli-common`, `vtc-service`, `vta-service`, `pnm-cli`, `cnm-cli`.

Until a crate has this config, its publish step fails the OIDC check — the
others still publish.

## How the workflow authenticates

`publish.yml` grants `id-token: write`, then `rust-lang/crates-io-auth-action`
exchanges the OIDC token for a short-lived crates.io token exported as
`CARGO_REGISTRY_TOKEN`. The token is valid only for the crates whose
Trusted Publisher config matches this repo + workflow, and it expires
30 minutes after it is minted.

That lifetime is shorter than a large release. release-plz publishes the
whole workspace in one pass on one token (it used to verify-build each crate
in that pass too; see below), so a release of 30+ crates can outlive its token: the #1821 release published 29
crates and then got `403 Forbidden: Invalid authentication token` on the
30th. The release job therefore runs up to three passes, each on a freshly
minted token. A pass skips every crate already on crates.io, so a retry
resumes where the previous token ran out. A failure that is not the token
fails every pass the same way and fails the job.

## The `release` GitHub Environment (VTI-B001)

The publishing job (`release-plz-release`) is the only job with
`id-token: write`, and it runs in the GitHub Environment `release`, behind a
ref guard (`main` or `release/**`; a `workflow_dispatch` from any other ref is
skipped). Everything it needs that does not need the token runs first, in
jobs with no `id-token`, no environment and no secret:

- `release-plz-prepare`: whether a release is pending
  (`scripts/release-pending.py`) and the VTC web bundles' `npm ci`, so no npm
  lifecycle script runs where an OIDC token can be requested;
- `release-plz-verify`: `cargo package` of every crate about to publish
  (`scripts/release-verify.py`), the verify build that compiles every
  dependency's build script and proc macro. Skipped only when
  `release-plz-verified` (`scripts/release-verified-on-pr.py`, read-only API
  calls) finds the pushed tree identical to the merged Release PR's head and a
  successful `release verify (no credentials)` job of ci.yml's `pull_request`
  run on that head — the same steps (`.github/actions/release-verify`), equally
  credential-free. Then the verified set is what is still pending, a subset of
  what the PR's verify built.

The job runs only when a published crate's version is not on crates.io yet
(in practice, the merged Release PR) or on a recovery dispatch, so an
ordinary feature merge asks nobody for approval. A release that only
introduces a new crate is published by dispatching with `package`.

**Set up in GitHub (Settings → Environments → New environment `release`):**

- **Required reviewers**: the release maintainers (at least one, and enable
  "Prevent self-review").
- **Deployment branches and tags**: "Selected branches" — `main` and
  `release/*`.

Then set **Environment name** `release` on every crate's Trusted Publisher
config (above). Order: create the environment first (the workflow fails to
start the job without it), then update crates.io — a blank environment name
on crates.io accepts the job's token either way, a named one accepts only
that environment.

**Nothing compiles beside the token (SEC-4254).** `id-token: write` puts the
OIDC request credential (`ACTIONS_ID_TOKEN_REQUEST_URL` / `_TOKEN`) in every
process of the job, not one step, so a build script or proc macro running
there could mint its own crates.io token; the environment's approval does not
help, because the build runs after it. So the publishing job does not build:

- release-plz runs with `publish_no_verify = true` (release-plz.toml), so each
  crate goes up with `cargo publish --no-verify`, in release-plz's own
  dependency order and with its resume, tagging and GitHub Releases unchanged.
  The single-crate recovery path passes `--no-verify` too.
- `RUSTC=/bin/false` is set on the job, so anything that does reach for the
  compiler fails instead of building. `cargo metadata --no-deps` and
  `cargo publish --no-verify` do not run rustc.
- Before the token exchange, `release-verify.py covered` checks that every
  crate about to publish is one `release-plz-verify` (or the Release PR's
  verify) verified, and the job
  refuses to run if `publish_no_verify` is missing from release-plz.toml.

`release-plz-verify` packages every pending crate in one `cargo package`
call; cargo orders them and resolves an unpublished workspace dependency from
the packages it just built, so a dependent is verified against the version
about to ship. Both jobs check out the same commit and use the same web
bundles.
