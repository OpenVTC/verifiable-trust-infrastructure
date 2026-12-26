# Named releases

What operators deploy is a **named release** — Eucalyptus, Fig, … — cut from
`main` on a fixed schedule and patched on its own branch for as long as it is
supported. This file is the schedule and the policy. The mechanics of
publishing crates are in [RELEASING.md](RELEASING.md).

## Branches

```
feature/*  ──PR──▶  main  ──(nightly.yml: last fully green commit)──▶  nightly
                                                                          │
                       release/eucalyptus ◀── cut ─────────────────────────┤
                       release/fig        ◀── cut ─────────────────────────┘
```

| Branch | What it is | Written by |
|---|---|---|
| `main` | Active development. Every PR lands here first. Publishes crates through release-plz, as before. | PRs |
| `nightly` | The newest `main` commit on which **every** CI job passed. Fast-forward only. Nightly builds and release cuts come from here, never from `main`'s tip, because `main` merges on a red suite as readily as a green one. | `nightly.yml`, daily at 02:00 UTC |
| `release/<name>` | One named release, from its cut to its end of life. Takes backported fixes only. | Backport and prep PRs |
| `feature/*`, `fix/*` | Short-lived work. A large effort lands on `main` behind a feature flag, not on a long-lived branch. | Anyone |

## Schedule

A release is cut every **4–6 weeks**, alphabetically by tree name. Dates are
set when the previous release goes GA.

| Release | Branch | Support | First RC | GA | Patches | Status |
|---|---|---|---|---|---|---|
| Aspen | — | — | — | 2026-06-04 (`openvtc-aspen`) | — | end of life |
| Banyan | — | — | — | 2026-06-22 (`Banyan`) | — | end of life |
| Cypress | — | — | 2026-08-02 | 2026-08-18 (`Cypress`) | — | end of life |
| Dogwood | — | — | 2026-08-29 | 2026-08-30 | `VTI-Dogwood-R1` 2026-09-01 | end of life — no branch (below) |
| Eucalyptus | `release/eucalyptus` | standard | 2026-09-17 | 2026-10-07 | — | end of life — 2026-12-22, ahead of Ginkgo's GA |
| Fig | `release/fig` | standard | 2026-11-25 (`VTI-Fig-RC-0`) | 2026-11-27 (`VTI-Fig`) | `VTI-Fig-R1` 2026-11-30 (member portal room chat) | **supported (N)** |
| Ginkgo | — | — | TBD | 2026-12-25 – 2027-01-08 (Fig GA + 4–6 weeks) | — | in development on `main` |

Aspen to Eucalyptus went out as tags on `main`, before release branches
existed. Eucalyptus was given its branch after the fact (`--released-as`):
nothing but release tooling had changed on `main` since its GA. Dogwood was not:
it is weeks and hundreds of commits behind, its branch would need the release
tooling ported onto Dogwood's code, and it would leave support at Fig's GA
anyway. If a deployment still needs a Dogwood fix, that is the work to do.

`releases/<name>.toml` is the machine-readable side of a release — what it was
cut from and which crate versions it owns. `scripts/cut-release.py` writes it;
it is never edited by hand.

**Which crate versions are in a release** is the bill of materials in its
GitHub Release notes (`VTI-Fig`: `vta-sdk` 0.94.2, `vta-service` 0.87.2, …),
not crates.io's newest version. `main` keeps publishing, so a crate's latest
version on crates.io is usually ahead of the newest named release — `vta-sdk`
0.95.0 was published from `main` before Fig went GA and is not in Fig. Pin
the release's versions, not `latest`.

## Lifecycle of one release

| Week | Step | Tag |
|---|---|---|
| 0 | **Cut** `release/<name>` from `nightly`. | `VTI-Fig-RC-0` |
| 0–1 | **Stabilise.** Backport fixes; each prep is another candidate. | `VTI-Fig-RC-1`, … |
| ~1 | **GA.** | `VTI-Fig` |
| after | **Patch** as fixes are backported. | `VTI-Fig-R1`, `VTI-Fig-R2`, … |

The tags keep the convention every release before this tooling used
(`VTI-Dogwood-RC-1`, `VTI-Dogwood`, `VTI-Dogwood-R1`). A release branch's
`RELEASE` file holds its current tag.
| EOL | Marked in the table above. The branch stays, read-only. | — |

## Support

- **Standard releases:** the newest two GA releases (N and N-1) are supported.
  When a release goes GA, the release before N-1 reaches end of life. With a
  4–6 week cadence, a standard release is supported for about 10–12 weeks.
- **LTS releases:** the maintainers designate a release LTS; there is no fixed
  rule for which one, or for how long it is supported. Both are recorded in the
  schedule table when it is designated: the support column says `lts`, and the
  end-of-life date is the maintainers' commitment. Mark it at the cut with
  `--lts` (or later, in the table) — the flag records the decision, it does not
  make one.

"Supported" means fixes for security problems and for defects that break a
deployment are backported and released. Features may be too: a named release is
what keeps the repositories it spans in step, so when work that several of them
depend on lands after the cut, it goes out as a point release of the current
named release rather than waiting for the next one (VTI-Fig-R1 took the member
portal's room chat this way).

## What goes on a release branch

**Land on `main` first, then backport.** Label the merged PR
`backport release/<name>` (one label per target branch); `backport.yml` opens the
cherry-pick as a PR on that branch, as a draft carrying the conflict if it does
not apply cleanly. A PR made on the release branch by hand carries the
`release-direct` label, added by a maintainer, and its description says why:
when the code there no longer exists on `main`, or when a run of merged PRs that
build on one another goes over as one PR of `git cherry-pick -x` commits (it
names each PR it carries) rather than as a chain of backports each waiting on
the last.

A release branch takes fixes, security changes, docs and — when the
maintainers decide a named release needs it — features. It **cannot** take a
breaking change to a published crate: `prepare-release-branch.py` runs
`cargo semver-checks --release-type patch` and refuses on any major-level
failure. Minor-level failures (an addition, a new `#[deprecated]`) are allowed
and listed in the prep PR. Rework the change to keep the API, or leave it on
`main`.

The `branch rules` check (`check-branch-rules.py`) holds all of this: a PR into
`release/**` is a bot backport, a prep PR or labelled `release-direct`; only the
release tooling changes versions, `RELEASE` or `releases/`, on any branch.

CI is **required** on `release/**`. On `main` it is advisory (see CLAUDE.md); on
a branch operators run, it is not.

## Versions

Two version schemes, deliberately kept apart:

1. **The release version** — `VTI-Eucalyptus`, `VTI-Eucalyptus-R2`. What an operator deploys,
   and what identifies the unpublished crates (`vta-enclave`, `vti-witness`,
   …) at the commit it tags. The project publishes no container images or
   enclave images: operators build their own from the tag, and generate their
   own PCR0 to pin with `--expect-pcr0`. Each one is a GitHub Release whose notes
   carry the bill of materials: every published crate's version at that commit.
   Never marked "latest"; an rc is a prerelease.
2. **Crate versions** — independent semver per crate, as on `main`. A release
   branch publishes **patches only**, in the compatibility line it was cut at.

### Each release branch owns its lines

When Eucalyptus was given its branch with `vta-sdk` at 0.64.2, the 0.64 line
became `release/eucalyptus`'s: 0.64.3, 0.64.4, … are its patches. `main` must
not publish into it, or Eucalyptus's next patch has no version left, and a
consumer on `^0.64` would receive `main`'s features as a "patch".

`check-release-line-ownership.py` enforces this on `main`'s Release PR, from
`releases/*.toml`; `fix-release-bump-sizes.py` applies the fix (raise to the
next breaking version). In practice it rarely bites — crates here take a minor
bump most weeks anyway.

## Procedures

### Cut

```sh
python3 scripts/cut-release.py fig --dry-run   # check; prints the manifest
python3 scripts/cut-release.py fig [--lts]
```

This pushes `release/fig` (tagged `VTI-Fig-RC-0` by `publish.yml`), creates the
`backport release/fig` label, and opens a PR to `main` recording
`releases/fig.toml`. **Merge that PR before `main`'s next Release PR.** Then
update the table above.

`--released-as <tag>` gives a branch to a release that already went GA as a tag
(how `release/eucalyptus` was made): the source commit must carry that tag's
code unchanged, which the script checks.

The cut refuses if any crate at the source commit is not on crates.io yet —
let `main`'s release job finish first.

It also refuses if a crate has not changed since an earlier release was cut:
its version is still in that release's line, and two branches in one line
would want the same patch numbers. `--claim` opens a PR on `main` that gives
those crates (and their dependents) their next breaking version, with a
changelog entry saying why. Merge it, wait for the release job and for
`nightly` to move past it, and cut again.

### Release candidate, GA, patch

Actions → **Prepare a named release** → choose the release branch as the ref
and `rc`, `ga` or `patch`. It bumps the patch version of every published crate
that changed since its last release (semver-checked), writes their changelogs,
moves `RELEASE`, and opens a `chore(release): VTI-<Name>-…` PR. **Merging it
is the release:** `publish.yml` publishes the crates and tags it.

A prep with no crate changes still produces a release: something unpublished
(the enclave, the witness) changed.

### End of life

Set the status in the table. Nothing is deleted: the branch, its tags and its
crates stay, and its lines stay closed to `main`.

## Repository settings this relies on

These are settings, not files, so they are not in this PR:

- **Ruleset on `release/**`:** require a PR, require the CI jobs and
  `branch rules`, block force pushes and deletion.
- **Ruleset on `main`:** require a PR, and require `branch rules`. Allow the
  release manager, who runs `cut-release.py`, to create the branch.
- **Ruleset on `nightly`:** block force pushes and deletion; only
  `RELEASE_PLZ_TOKEN`'s identity (the admin role) may update it.
- **`RELEASE_PLZ_TOKEN`**, a fine-grained PAT (contents, pull-requests and
  workflows write, actions read, this repository only), or the optional
  release GitHub App. Pushes and PRs made with `GITHUB_TOKEN` trigger no
  workflows, so nightly, backports and prep PRs all use it. It is a secret of
  the `release` and `release-bot` environments, never of the repository
  (RELEASING.md, "Setup this depends on"), so *Prepare a named release* runs
  in `release` and waits for its reviewer.
