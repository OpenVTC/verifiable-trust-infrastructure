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
whole workspace in one pass, packaging and verify-building each crate, so a
release of 30+ crates can outlive its token: the #1821 release published 29
crates and then got `403 Forbidden: Invalid authentication token` on the
30th. The release job therefore runs up to three passes, each on a freshly
minted token. A pass skips every crate already on crates.io, so a retry
resumes where the previous token ran out. A failure that is not the token
fails every pass the same way and fails the job.

## The `release` GitHub Environment (VTI-B001)

The publishing job (`release-plz-release`) is the only job with
`id-token: write`, and it runs in the GitHub Environment `release`, behind a
ref guard (`main` or `release/**`; a `workflow_dispatch` from any other ref is
skipped). Everything it needs that does not need the token — whether a
release is pending (`scripts/release-pending.py`) and the VTC web bundles'
`npm ci` — runs first in `release-plz-prepare`, which has no `id-token`, so no
npm lifecycle script ever runs where an OIDC token can be requested.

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

**What still shares the token's job.** release-plz packages, verify-builds and
publishes each crate in one command, in dependency order, waiting for each to
reach the index before the next — so the verify build (every dependency's
build script) runs with `CARGO_REGISTRY_TOKEN` in its environment. Splitting
packaging out would mean re-implementing release-plz's ordering and resume
logic; the environment's reviewer, the ref guard and `Cargo.lock` (every
dependency pinned and reviewed in a PR) are what bound that step.
