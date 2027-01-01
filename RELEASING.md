# Releasing

**Merging is not releasing.** Anything merged to `main` sits unpublished until a
release is cut. Releases are cut by merging a **Release PR** that
[release-plz](https://release-plz.dev) keeps up to date for you.

Contributing rather than releasing? You only need
[What this means for contributors](#what-this-means-for-contributors).

This file is about publishing crates from `main`. **Named releases** — Eucalyptus,
Fig, the release branches operators deploy and the patches they take —
are in [RELEASES.md](RELEASES.md); [Release branches](#release-branches) below
covers how their crates publish.

---

## What this means for contributors

**Two rules.**

1. **Never edit a `version = ` field in a `Cargo.toml`.** Versions are assigned
   by the Release PR, not by you. A version in a feature PR collides with every
   other PR touching that crate.
2. **Write a conventional-commit PR title.** A squash merge makes the PR title
   the commit subject, and the changelog of every published crate is generated
   from those subjects. CI lints it.

```
feat(tsp): a VTA can speak TSP without DIDComm
fix(did-webvh): write the DID log where the operator asked
feat(sdk)!: rename the transport selector      <- ! marks a breaking change
```

Types: `feat` `fix` `docs` `test` `ci` `build` `perf` `refactor` `chore`
`security`.

**What actually counts as breaking**, because the `!` is easy to leave off a
change that does not feel like one. release-plz derives the bump from the type
and the `!`, so an unmarked break ships as a patch — and a caret requirement
picks that up on a routine `cargo update`. In a published crate, all of these
are breaking even though none of them removes or renames anything:

- **A new variant on a public enum** that is not `#[non_exhaustive]`. Any
  downstream exhaustive `match` stops compiling.
- **A new field on a public struct** a consumer can build with a literal. Their
  literal is now missing a field.
- **A new required argument, or a new trait method with no default.**
- **A stricter bound, or a narrowed return type.**

This is not a hypothetical list. Every entry on it happened here between
2026-08-29 and 2026-09-06, and none was marked: `Capability` gained four
variants across #1234, #1247 and #1250, `AuditEvent` gained one in #1244, and
sixteen `vta-sdk` wire structs gained an `ext` field in #1231 — under `fix:`,
which derives the smallest bump there is. `vti-common` 0.16.2 and `vta-sdk`
0.32.4 went out as patches carrying all of it.

**The better fix is usually not the `!`.** If a type is *designed* to grow —
a capability list, an event vocabulary — mark it `#[non_exhaustive]` once and
the additions stop being breaking at all. That is what #1262 did for
`Capability` and `AuditEvent`. Reach for the marker when the break is real and
intended; reach for `#[non_exhaustive]` when the type will keep growing.

Neither replaces the mechanical check: `release bump is large enough` runs
cargo-semver-checks against the versions a Release PR actually proposes and
blocks when the bump is too small. It does not depend on anyone noticing. When
it finds one, it names each crate with the version it needs and pushes the
raise onto the Release PR itself (below).

**Write a real commit body.** It is included in the changelog verbatim, so the
explanation you write for reviewers is the same text an external consumer reads
on crates.io. This is the whole changelog process now — there are no fragment
files to add and nothing to collate.

**Fixing something a supported release also needs?** Land it on `main`, then
label the merged PR `backport release/<name>`; a bot opens the cherry-pick on
that branch. See [RELEASES.md](RELEASES.md#what-goes-on-a-release-branch).

> **Changed from the old flow:** `changelog.d/` fragments are gone, along with
> `check-changelogs.sh`, `collate-changelog.sh` and the per-PR version bump.
> Fragments existed so two PRs would not conflict in `CHANGELOG.md`; generating
> from commits removes the shared file entirely, so there is nothing left to
> conflict over.

---

## What gets published

**45 of 58 crates publish.** This is the authoritative count: the thirteen
workspace members that stay internal set `publish = false` in their own
`Cargo.toml`, each with a comment saying why, and are listed here —
`scripts/check-docs.py` fails CI when this list, or any "N of M" count in
CLAUDE.md or the engineering notes, disagrees with the manifests:

<!-- internal-crates:begin -->
`didcomm-test`, `room-host`, `vta-enclave`, `vta-mcp`, `vta-mobile-core`,
`vtc-mcp`, `vti-e2e-tests`, `vti-mcp-common`, `vti-oidc-provider`,
`vti-oidc-provider-conformance`,
`vti-rooms-wasm`, `vti-voting-service`, `vti-witness`.
<!-- internal-crates:end -->

The fuzz crate (`vti-fuzz`, under `fuzz/`) is not a workspace member and is
`publish = false` too.

| Published | Consumed by |
|---|---|
| `vta-sdk` | 8 sibling repos — the public SDK |
| `vti-common` | cierge, webvh-service, enm |
| `vti-secrets` | trust-registry, cierge, enm, message-bridge |
| `vta-cli-common` | enm |
| `vtc-client` | enm |
| `vta-hcp-client` | `vta-mcp`, and the `vta-agent-memory` Claude Code plugin — the HCP Context Client |
| `pnm-cli`, `cnm-cli` | operator binaries, `cargo install` |
| `vtc-service` | the VTC binary (`vtc`), `cargo install vtc-service` — see below |
| `vta-test-support` | **openvtc-core**, as a dev-dependency — `MockVta` (until #2570, `vta_service::test_support::MockVta`) |
| `vta-service` | `vta-test-support`'s closure, and `openvtc-core` through it |
| `vti-vtn` | `vtc-service`, and the VTN service and `nnm` in OpenVTC/verifiable-trust-network |
| `vti-trust-task-server` | `vtc-service`, and the VTN service in OpenVTC/verifiable-trust-network |
| `vti-oob-server` | `vtc-service`, and the VTN service in OpenVTC/verifiable-trust-network |
| the subsystem crates (`vta-*` incl. `vta-persona`, `vta-hcp`, `vti-webauthn`, `vti-passkey`, `vti-rooms`, `vti-rooms-dtg`, `vti-vetting-pcs`, `vti-voting`) | nothing directly; they are `vta-service`'s and `vtc-service`'s closure |
| `vti-specs`, `vti-specs-{rooms,vta,vtc,vtn,core}` | `vta-sdk`'s closure: the generated Trust Task types it re-exports as `vta_sdk::specs`. Each package carries its `trust-tasks.lock` and vendored bundles, which its `build.rs` generates from |
| `vti-specs-hcp` | `vta-hcp`'s closure once it uses the `hcp/*` wire types, and so `vta-service`'s; nothing pinned and not yet re-exported through `vti-specs` |

### npm: `@openvtc/vti-rooms-wasm`

`vti-rooms-wasm` is `publish = false` on crates.io and published to npm instead,
for the wallet extension. release-plz does not publish it. A maintainer does,
from `main`, when the extension needs a change in it:

```sh
scripts/build-rooms-wasm-npm.sh            # into target/npm/vti-rooms-wasm
cd target/npm/vti-rooms-wasm && npm publish --access public
```

The npm version is the crate's `version`, so publishing again needs that to
have moved. CI builds and packs the same package on every change to the crate
(`Feature combos (vti-rooms)`), so what is published is what CI built.

### `vtc-service`: a binary, with its web bundles pre-built

#938 unpublished `vtc-service` because nothing depended on it. Nothing does
now either; it is published so an operator can `cargo install vtc-service`, the
way `pnm-cli` and `cnm-cli` are installed. For the same reason it has no semver
check (`release-plz.toml`, `scripts/semver-report.sh`): its bumps come from
conventional commits.

The VTC bakes its admin console and member portal into the binary. In a source
checkout `build.rs` builds them with npm into `OUT_DIR`. A crate built from
crates.io must not do that — it would need Node and the network on every
`cargo install`, and it would write `node_modules` into the registry source
directory, which the verify build of `cargo publish` refuses. So the package
ships the **built** bundles and not the npm project:

- `scripts/build-vtc-web-bundles.sh` builds them into `admin-ui/dist` and
  `admin-ui/dist-members`. Both are gitignored, so only the crate's `include`
  list brings them into the package.
- `publish.yml` runs that script in the release job, before release-plz (and
  before the single-crate recovery publish).
- `build.rs`, finding no `admin-ui/package.json`, bakes the bundles it was
  given — and fails, naming the script, when they are missing.
- Cargo counts gitignored files that `include` names as uncommitted changes, so
  vtc-service publishes with `--allow-dirty` (`publish_allow_dirty` in
  `release-plz.toml`; the recovery hatch passes it too). The build step in
  `publish.yml` fails if anything else in the tree differs from the commit.

To package it by hand: `bash scripts/build-vtc-web-bundles.sh && cargo package
-p vtc-service --allow-dirty`. The package is about 7 MB compressed against crates.io's 10 MiB
limit. The bundles carry no source maps, which had taken it to 9.9 MiB.

### Why `vta-service` publishes again

#938 unpublished it, and its eleven-plus-one closure, on the finding that
nothing external depended on them. The audit read normal dependencies;
`openvtc-core` depends on `vta-service` as a **dev-dependency**, for
`test_support::MockVta` — an in-process VTA its end-to-end tests run against
(since #2570, `vta_test_support::MockVta`, which depends on `vta-service`).
That harness boots the real service, so no client crate can substitute for it.

Unpublishing did not just freeze the crate, it broke it. `vti-common`
re-exports `vta_sdk::acl::{ActScope, ApproveScope, ContextDirection}` as its own
public API, so **a re-export makes the re-exported crate's version part of your
public API**: any graph combining `vti-common` with another `vta-sdk` consumer
must resolve one `vta-sdk`. The frozen `vta-service` 0.14.37 asks for
`vta-sdk ^0.21`; `vti-common` has since moved to `^0.23`. A downstream
`cargo update` resolves both and `vta-service` fails to compile with

```
expected `vti_common::acl::ApproveScope`, found `vta_sdk::acl::ApproveScope`
```

at ten call sites. Publishing keeps every requirement in the set moving
together, which is the only thing that makes the combination resolvable.

The alternatives were worse: yanking the published copies breaks OpenVTC's
tests with nothing to replace them, and leaving them up means shipping a crate
on the registry that cannot be built.

**Adding a crate to the published set** means setting `publish` back to the
workspace default *and* checking that everything it depends on is published.
**Removing one** means checking dev-dependencies too, in every sibling repo —
that is the check #938 missed.

---

## Cutting a release

### 1. Review the Release PR

release-plz keeps one open, titled `chore: release`. It updates on every merge
to main and contains:

- the version bump for each changed crate, and
- the changelog entries those commits produced.

Read it as you would any diff. **release-plz sizes the bumps from conventional
commits** (`semver_check = false` in `release-plz.toml`), and **CI checks them**:
the Release PR's `release bump is large enough` job runs
[`cargo-semver-checks`](https://github.com/obi1kenobi/cargo-semver-checks)
(`SEMVER_MODE=enforce scripts/semver-report.sh`) against each crate's newest
version on crates.io, so a genuine API break moves the compatibility field
whether or not anyone remembered the `!`.

**CI also verify-builds what it would publish.** The Release PR's
`release verify (no credentials)` job runs the same `cargo package` of every
pending crate that publishing runs (`scripts/release-verify.py`, through
`.github/actions/release-verify`), so a crate that does not compile from its
package — a sibling requirement floor too low, as vta-sdk 0.115.1 against
vti-specs 0.34.0 was — fails the Release PR instead of main's release after the
merge. It also fails when a package is over 95% of the 10 MiB crates.io accepts. It is a cold build of the whole published tree, 75-108 minutes; wait for
it before merging. It runs on the PR's head tree only: if main has moved under
the PR it fails and says so, and release-plz's next rewrite (on the next merge
to main, or a dispatch of the Release-plz workflow) brings the PR up to date.

The check runs once, there. release-plz used to run it too, on every merge to
main — one crate at a time to stay inside the runner's memory, 40-135 minutes
per regeneration, restarted by each merge — and its verdicts were the ones the
guard had to overrule. Two things keep the guard's own run short:

- **A crate already proposed at a breaking version is not checked.** No
  finding can ask for more than a breaking bump, so the output lists it as
  `NOT CHECKED — the proposed version is already a breaking bump` with both
  versions, and the coverage assertion expects only the rest. A Release PR
  that raises every changed crate (the usual case after a workspace-wide
  dependency move) finishes in minutes.
- **A crate whose proposed version is already on crates.io is not checked.**
  No release publishes it (a version cannot be published twice), so the output
  lists it as `NOT CHECKED — the proposed version is already on crates.io`.
  On a Release PR those are the crates release-plz left alone; their check is
  deferred to the next version they propose, which is compared against their
  newest published baseline. On any other PR the guard runs on (one the release
  identity opened) that is normally every crate, so a PR that moves no version
  passes in about a minute. A crate at a version not yet on crates.io (moved by
  the PR, or left unpublished by a halted publish) is checked as before.
- **The crates.io baselines' rustdoc is cached** on the Release PR's ref, so a
  re-run after release-plz rewrites the PR builds each crate once, not twice.
- **The subsystem crates are not checked at all.** `EXCLUDED` in
  `scripts/semver-report.sh` lists them, with the reason: they are on crates.io
  only because a published crate's dependency closure must be, and nothing
  consumes their APIs directly, here or outside. Checking them doubled the
  job's runtime. This is an accepted risk (SEC-4254, VTI-B027): a break in one
  of them can ship as a patch and is caught only by the `!` in its commit
  title. A crate that gains a real consumer leaves the list, as `vta-service`
  did.

When the guard does find an under-bump it prints, per crate,
`<crate>: proposed 0.16.2 is too small — … needs 0.17.0 or later`, and the
one-step fix, `python3 scripts/fix-release-bump-sizes.py --raise <crates…>`.
The job's summary names the crates and the two ways to apply it:

- **Actions → Release-plz → Run workflow** on `main`, with **raise** set to the
  crates. The `Release-plz PR` job regenerates the Release PR and pushes the
  raise onto it with the release identity, so CI runs on the result.
- Or run the script on the Release PR's branch yourself, `git commit -as` and
  push.

The run on the pushed commit skips the raised crates and is the verdict.
release-plz drops the raise the next time it rewrites the PR, so apply it when
the Release PR is otherwise ready to merge.

The guard used to push the raise itself. That needed the release identity's
token in a `pull_request` job, where any writer's PR can read it (a
same-repository PR runs its own copy of `ci.yml`), so it no longer does
(SEC-4254).

Every crate here is `0.x`, where cargo treats the **minor** field as the
compatibility boundary: `0.21.4` → `0.21.5` is compatible, `0.21.4` → `0.22.0`
is not.

### 2. Merge it

First pass its DCO check by hand, unless the release App made the PR (see
"The Release PR fails the DCO check" below).

Merging is the release. It runs, in order:

- `Release-plz verify` — packages and verify-builds every crate about to
  publish (`scripts/release-verify.py`), in a job with no `id-token`, no
  environment and no secret, because every dependency's build script and proc
  macro runs there. **Skipped when that exact tree was already verified on the
  Release PR**: `Release-plz verified on the Release PR?`
  (`scripts/release-verified-on-pr.py`) skips it only when the pushed commit is
  the merge of a `release-plz-*` PR into main, its tree is that PR head's
  tree, and the newest `release verify (no credentials)` check run on the head
  is a successful GitHub Actions job of `ci.yml`'s `pull_request` run for that
  head, completed in the last 24 hours. Any other answer, or any error, runs
  the verify as before, and the publishing job accepts only a verify that
  passed or one skipped on that answer;
- `Release-plz release`, in the `release` environment (a reviewer approves
  it), which compiles nothing (`publish_no_verify`, `RUSTC=/bin/false`) and:
  - tags each crate (`<crate>-v<version>`),
  - publishes to crates.io in dependency order with `cargo publish --no-verify`,
  - creates a GitHub Release per crate carrying its changelog section.

A crate that does not compile fails `release verify (no credentials)` on the
Release PR, or `Release-plz verify` when that did not cover the merged tree,
before anything is published or anyone is asked to approve.

Nothing else publishes. An ordinary feature merge runs the same job and it does
nothing, because every version is already on crates.io.

### 3. If it fails partway

**Read the `Release-plz release` job's log after every Release PR merge** — a
run that stops partway publishes some crates and not others, and nothing else
tells you. Publishing is idempotent (crates already at that version are
skipped), so a later run resumes rather than duplicating — but only once the
cause is fixed. Re-running unchanged repeats the same failure.

Two causes have halted a release, both on #1795:

- **A versioned dev-only dependency on a sibling.** `cargo publish` resolves it
  against crates.io, and the release publishes in *normal*-dependency order, so
  the sibling may not be there yet. Make it path-only (#1805); CI's
  `check-release-bump-sizes.py` now refuses the versioned form.
- **API that landed after the release was cut.** A crate is packaged from
  `main`, so if a later merge made it depend on a sibling change that no
  published version carries (#1803's `AppConfig.fjall`), it fails tarball
  verification (now in `Release-plz verify`, before anything publishes). The next Release PR bumps the changed sibling; merge it and the
  run resumes.

A half-finished release can also break what is *already* published: crates
that did go out may be ones an older dependent resolves by caret. See the next
section.

### 4. A dependency move is a breaking bump

When a Release PR moves a crate's requirement on a sibling to a new
compatibility range (`vti-common = "^0.27"` → `"^0.29"`), that crate must take a
breaking bump itself (0.3.25 → 0.4.0, not 0.3.26). release-plz derives a patch
here, and cargo-semver-checks cannot see it — it compares a crate's own API, not
what the crate depends on. But every published crate that asks for this one by
caret would take the patch and, with it, a second copy of the sibling: that is
how vta-audit 0.3.26 and vta-support 0.5.7 made vta-service 0.44.0 unbuildable
from a fresh resolve.

CI's `check-release-bump-sizes.py` fails the Release PR when this happens and
names the crate. Fix it in the Release PR: raise that crate to the next breaking
version and update its dependents' requirements (`check-workspace-version-reqs.py`
points at any you miss).

### 5. A release branch owns its compatibility lines

When a named release is cut, every published crate's line at the cut (0.38 for
`vta-sdk` 0.38.2) belongs to its branch, which publishes its patches there.
`check-release-line-ownership.py` fails a Release PR that proposes a version in
one of those lines (`releases/*.toml`); `fix-release-bump-sizes.py` raises the
crate to its next breaking version, as in step 4.

You don't run it by hand: after every rewrite of the Release PR, `publish.yml`
runs `fix-release-bump-sizes.py` on its branch and pushes the result, so the
Release PR always proposes versions the guards accept.

---

## Release branches

`publish.yml` also runs on `release/**`, and its `release` job publishes from
there exactly as from `main`: whatever version in the manifests is not on
crates.io yet. Two things differ, both because release-plz derives a Release PR
from the **newest** version of each crate on crates.io — on a release branch,
`main`'s line:

- **No Release PR.** Versions on a release branch come from
  `scripts/prepare-release-branch.py`, run by the *Prepare a named release*
  workflow: the next patch of each changed published crate, checked with
  `cargo semver-checks --release-type patch`, its changelog rendered from
  `cliff.toml`. That workflow is the one sanctioned way a `version =` changes on
  a release branch.
- **Not "latest".** `cut-release.py` sets `git_release_latest = false` in the
  branch's `release-plz.toml`, so a patch's GitHub Releases do not displace
  `main`'s.

After a release branch's crates are published, the same job tags the named
release from the branch's `RELEASE` file. The procedures are in
[RELEASES.md](RELEASES.md#procedures).

---

## Setup this depends on

- **The release token** — the identity release-plz, Nightly, Backport and
  *Prepare a named release* push, tag and open PRs as: `RELEASE_PLZ_TOKEN`, a
  fine-grained PAT, or the optional GitHub App below. GitHub suppresses
  workflow runs for events authored by the default `GITHUB_TOKEN`, so without
  one the Release PR opens with no CI on it (close-and-reopen it to trigger CI
  before merging). The workflows check the token before using it, and fail
  naming it when it is missing, expired or revoked
  (`.github/actions/release-token`, #2646).
- **It is an environment secret, never a repository secret** (SEC-4254). A
  same-repository pull request runs its own copy of the workflow files, so any
  writer can read every repository secret by opening one. An environment
  secret reaches only a job that names the environment and runs on a branch
  the environment allows:

  | Environment | Branches | Reviewers | Secret | Jobs |
  |---|---|---|---|---|
  | `release` | `main`, `release/*` | the release maintainers | `RELEASE_PLZ_TOKEN` | `Release-plz release`, *Prepare a named release* |
  | `release-bot` | `main` only | none | `RELEASE_PLZ_TOKEN` | `Release-plz PR`, Nightly, Backport |

  No pull-request job reads it, and nothing needs a repository-level secret.
  While a repository secret of the same name still exists, jobs in these
  environments read the environment's value (it takes precedence), but PRs can
  still read the repository one: delete it.
- **Trusted Publishing** — crates.io mints a short-lived token per run from the
  workflow's OIDC identity; no registry token is stored in this repo. See
  `docs/05-design-notes/trusted-publishing.md`.

### Moving the release token into environments (SEC-4254)

Settings, in this order; none of them is in a file:

1. **Create a fine-grained PAT** (the release maintainer's account → Settings →
   Developer settings → Fine-grained tokens): resource owner **OpenVTC**,
   repository access **only `verifiable-trust-infrastructure`**, expiry
   **90 days**, repository permissions:
   - **Contents: read and write** — tags, Releases, pushes to the Release PR,
     prep and backport branches;
   - **Pull requests: read and write** — the Release PR, prep and backport PRs;
   - **Actions: read** — Nightly reads CI runs;
   - **Workflows: read and write** — GitHub refuses a push or ref move by a
     token without it when the change brings in `.github/workflows/` edits.
     Nightly fast-forwards over such commits whenever main changed a workflow
     (#3093 did), release-plz resets the Release PR's branch to main, and a
     backport of a CI fix cherry-picks one. Without it those fail, loudly;
   - Metadata: read (always on).

   If the organisation requires approval for fine-grained tokens, an org
   owner must approve it before it works.
2. **Create the environment `release-bot`**: deployment branches "Selected
   branches", `main` only; no required reviewers. Add the secret
   `RELEASE_PLZ_TOKEN` (the new PAT). Add the same secret to the **`release`**
   environment.
3. **Merge** the change that reads the token from the environments, then check
   one run each of `Release-plz PR`, Nightly and a Backport.
4. **Delete the repository secret `RELEASE_PLZ_TOKEN`**, and **revoke the old
   PAT**. It was readable by any writer's PR while it was a repository secret,
   so treat it as exposed.

Then: renew the PAT before it expires (an expired token fails the Release-plz,
Nightly and Backport runs, naming `RELEASE_PLZ_TOKEN`), and update it in both
environments.

Leave the repository variable `RELEASE_BOT_LOGINS` **empty** while the token is
a person's PAT. The Release PR is then opened as that person, and naming them
there would run the `release bump is large enough` guard on every PR they open
(cheaply: a PR that moves no version checks nothing and passes in a minute)
and skip builds on any `release-plz-*` PR of theirs. Empty, the Release PR is
built like any other PR, as today: the full test, mobile, feature-combination,
enclave and Docker builds (~2.5 hours) on content main has already built. Its
`release verify (no credentials)` check runs either way, whoever opened the PR.

No ruleset changes: the `nightly` ruleset lets the admin role update the ref,
and a fine-grained PAT acts as its owner, who holds that role.

**The Release PR fails the DCO check, and a maintainer passes it by hand.** Its
commit is authored by the PAT's owner, and release-plz can't add a
`Signed-off-by` line. Right before merging, check that no other commit on the PR
lacks the line, then open the failed DCO check and choose **Set DCO to pass**.
Every later push to the PR runs the check again, so do it last. This holds for
the Release PRs of `main` and of the release branches.

### Optional: a GitHub App instead of the PAT

An org owner can replace the PAT with an App: per-run tokens that cannot
expire unnoticed, and a bot identity instead of a person's. The workflows use
it whenever its ID and key are present, and the PAT otherwise.

1. Create the App (org settings → Developer settings → GitHub Apps), no
   webhook, installed on this repository only, with the same repository
   permissions as the PAT above (Contents RW, Pull requests RW, Actions R,
   Workflows RW, Metadata R).
2. Set the repository **variable** `RELEASE_APP_ID`, and add the private key as
   the secret `RELEASE_APP_PRIVATE_KEY` to **both** `release` and
   `release-bot` (never the repository).
3. Set `RELEASE_BOT_LOGINS` to `<app-slug>[bot]`, so CI recognises the Release
   PR (VTI-B002), and add the App as a bypass actor on the `nightly` ruleset.
4. Then `RELEASE_PLZ_TOKEN` can be removed from both environments and revoked.

The App's commits pass DCO without a sign-off: dco2 skips commits authored by
a bot.

### One-time migration

release-plz anchors each crate's changelog to the tag of its last release. No
such tags exist yet, so before the first Release PR is trusted, seed them at the
current `main` — everything there is already published:

```bash
git switch main && git pull
for c in vta-sdk vti-common vti-secrets vtc-client vta-cli-common pnm-cli cnm-cli; do
  v=$(grep -m1 '^version' "$c/Cargo.toml" | cut -d'"' -f2)
  git tag -s "$c-v$v" -m "$c $v"
done
git push origin --tags
```

Without these, the first Release PR bumps versions correctly but produces empty
changelog sections — there is no range for it to read commits from.

---

## Reference

| | |
|---|---|
| `release-plz.toml` | what release-plz does; published set lives in the manifests |
| `cliff.toml` | how commits become changelog entries |
| `.github/workflows/publish.yml` | the Release PR + release jobs |
| `scripts/check-lockfile-self-pins.sh` | catches a stale registry self-pin in `Cargo.lock` |
| CI `commit lint` | PR title must be a conventional commit |
| CI `semver report` | reports API breaks on a PR labelled `semver-report` (opt-in); `release bump is large enough` enforces on every Release PR, the only API check a release gets |
