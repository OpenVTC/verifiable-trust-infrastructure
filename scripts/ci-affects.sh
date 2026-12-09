#!/usr/bin/env bash
# Decide whether a package-scoped CI job needs to run for the change in hand.
#
#   scripts/ci-affects.sh vta-mobile-core
#
# Prints a short explanation and, under Actions, writes `run=true|false` to
# $GITHUB_OUTPUT for the caller to gate its job on.
#
# # Why
#
# Some jobs build exactly one package. `Mobile build` cross-compiles
# `vta-mobile-core` for iOS and Android and takes ~22 minutes; its workspace
# dependency closure is *two crates*, `vta-mobile-core` and `vta-sdk`. Every PR
# that touches neither waits for it anyway — which on this repo is most of them,
# including every VTC-only change, since nothing under `vtc-*` is in any of these
# closures.
#
# # The closure is derived, never listed
#
# `cargo metadata` knows what a package depends on. A hand-written list of
# "paths that affect mobile" would be a second description of that, and this repo
# has now paid three times over for two lists of the same thing drifting apart
# (#1252, #1256, #1259). So the closure is computed on every run and a crate
# added to the graph tomorrow is covered with no edit here.
#
# # Fail-safe, in the direction that costs minutes rather than correctness
#
# A skipped job is a check that did not run, and this repo has already been
# bitten by checks that silently covered less than they claimed. So every
# uncertainty resolves to RUN:
#
#   - not a pull request (a push to main / nightly) -> run
#   - the workflow, the toolchain, the lockfile or a root manifest changed -> run
#   - a changed file cannot be attributed to a workspace crate -> run
#   - the diff cannot be computed at all -> run
#
# Only a change whose every file belongs to a crate demonstrably outside the
# closure is skipped. The cost of being wrong in that direction is a job that
# runs unnecessarily; the cost of being wrong the other way is a break that ships.
set -euo pipefail

# ci-affects.sh [--except] <package>[,<package>...] [base-ref]
#
# `--except` asks the opposite question: the union closure of every workspace
# member EXCEPT the named ones. That is how a job phrased as "test everything but
# VTC" states its scope, and it is NOT the complement of the VTC closure —
# `room-host` depends on `vtc-client`, so `vtc-client` is inside "everything
# except vtc-service" despite being a VTC crate. Complementing by hand gets that
# backwards; deriving it does not.
#
# `--own` asks a narrower one: the named packages' own directories only, not what
# they depend on. Global files (lockfile, manifests, toolchain, workflows) still
# run it. See `ci-closure.py` for the one job that wants this and why.
#
# ci-affects.sh --toolchain [base-ref]
#
# `--toolchain` takes no package. It asks whether the change touches what decides
# which COMPILER the tree needs — a manifest, the lockfile, `rust-toolchain`,
# `.cargo/` — or the CI workflow itself, and nothing else. That is the MSRV job's
# gate: MSRV checks the whole workspace, so a crate-closure answer would be `true`
# for almost every PR. Same base resolution and the same fail-safes as the
# package modes (not a PR, no base, no diff -> run). The cost of this mode, a
# source-level MSRV break that only the push to main reports, is recorded where
# the gate is wired, in ci.yml's `affects` job.
#
# ci-affects.sh --any [base-ref]
#
# Clippy's gate: does anything that can reach a compiler change at all? `false`
# only when every changed file is prose (the INERT list below). Global files and
# unattributable paths are `true`, as everywhere.
#
# ci-affects.sh --paths <extended-regex> [base-ref]
#
# For a crate outside the workspace (deploy/nitro/enclave-proxy has its own
# lockfile), where there is no closure to derive: `true` if any changed file
# matches the pattern. Same fail-safes (not a PR, no base, no diff -> run).
EXCEPT=""
PATTERN=""
case "${1:-}" in
  --except|--own|--toolchain|--any) EXCEPT="$1"; shift ;;
  --paths) EXCEPT="$1"; PATTERN="${2:?usage: ci-affects.sh --paths <regex> [base-ref]}"; shift 2 ;;
esac
if [ "$EXCEPT" = "--toolchain" ] || [ "$EXCEPT" = "--any" ] || [ "$EXCEPT" = "--paths" ]; then
  PKG=""
else
  PKG="${1:?usage: ci-affects.sh [--except|--own] <package>[,<package>...] [base-ref] | --toolchain [base-ref]}"
  shift
fi
case "$EXCEPT" in
  --except) SCOPE="everything except $PKG" ;;
  --own) SCOPE="$PKG (own sources)" ;;
  --toolchain) SCOPE="compiler requirements (MSRV)" ;;
  --any) SCOPE="any build" ;;
  --paths) SCOPE="paths matching $PATTERN" ;;
  *) SCOPE="$PKG" ;;
esac

# Resolving the base is where a filter like this quietly stops working. On a
# pull_request event Actions checks out the MERGE commit, and `origin/main` is
# often not a named ref in that checkout — so the obvious `git diff origin/main`
# fails, the fail-safe fires, and every job runs forever while the filter looks
# installed. Try in order, and say which one was used.
resolve_base() {
  if [ -n "${1:-}" ]; then echo "$1"; return; fi
  if [ -n "${GITHUB_BASE_REF:-}" ] && git rev-parse --verify -q "origin/$GITHUB_BASE_REF" >/dev/null; then
    echo "origin/$GITHUB_BASE_REF"; return
  fi
  # First parent of a merge commit is the base branch tip, which is exactly what
  # refs/pull/N/merge gives us.
  if git rev-parse --verify -q "HEAD^2" >/dev/null; then echo "HEAD^1"; return; fi
  if git rev-parse --verify -q origin/main >/dev/null; then echo "origin/main"; return; fi
  echo ""
}
# The package argument (if any) was shifted off above, so the base ref is $1.
BASE=$(resolve_base "${1:-}")
[ -z "$BASE" ] && BASE_NOTE="no base ref could be resolved"

emit() {
  # $1 = true|false, $2 = why
  echo "$2"
  [ -n "${GITHUB_OUTPUT:-}" ] && echo "run=$1" >> "$GITHUB_OUTPUT"
  # Visible in the job list without opening the log.
  [ -n "${GITHUB_STEP_SUMMARY:-}" ] && echo "**$SCOPE**: run=\`$1\` — $2" >> "$GITHUB_STEP_SUMMARY"
  exit 0
}

# A push builds the branch as a whole; only a pull request has a diff to reason
# about, and main must never be gated on one.
if [ "${GITHUB_EVENT_NAME:-pull_request}" != "pull_request" ]; then
  emit true "not a pull request — always builds"
fi

if [ -z "$BASE" ]; then
  emit true "${BASE_NOTE:-no base ref} — running rather than guessing"
fi
# Two dots, not three: against a merge commit's first parent the two-dot form is
# the PR's actual effect on the base. Three dots would ask for the merge base of
# the merge commit and its own parent, which is the parent — same answer here,
# but only by accident, and wrong the moment the base ref is a branch tip.
#
# CI_AFFECTS_TEST_CHANGED replaces the diff with a fixed file list. It exists
# for scripts/ci-affects.test.sh, the table of path -> answer this script is
# held to (#2659); nothing in a workflow sets it.
if [ -n "${CI_AFFECTS_TEST_CHANGED:-}" ]; then
  CHANGED=$CI_AFFECTS_TEST_CHANGED
elif ! CHANGED=$(git diff --name-only "$BASE" HEAD 2>/dev/null); then
  emit true "could not diff against $BASE — running rather than guessing"
fi
if [ -z "$CHANGED" ]; then
  emit true "no files changed against $BASE — running rather than guessing"
fi
echo "base: $BASE" >&2

# The Release PR changes only versions, lockfile entries and changelogs. What it
# releases is main as it stands, which CI already built and tested commit by
# commit, and the merge of the Release PR is a push to main, so the whole graph
# runs on it again. Rebuilding it here as well doubled a release's CI time and
# left it waiting on test jobs that could only repeat main's results. The
# release-specific checks (release bump, lockfile self-pins, lockfile resolves,
# branch rules) do not go through this script and still run.
#
# Which PR is the Release PR is decided by what a contributor cannot choose
# (VTI-B002): the PR's author must be one of the release identities the
# repository names (`vars.RELEASE_BOT_LOGINS`, comma-separated, passed as
# CI_AFFECTS_RELEASE_BOTS; the PR author as CI_AFFECTS_PR_AUTHOR), AND every
# changed file must be a manifest, the lockfile or a changelog. The branch name
# (`release-plz-*`) is still required, but it is never enough on its own: any
# author picks it. Unset or unmatched, the PR is built like any other.
#
# And a manifest or lockfile change counts as a build change unless every line
# it changes is a version move (SEC-4254). "Only manifests changed" is not
# "only versions changed": a `[patch]` section, a new dependency, a feature or a
# `path` is a manifest-only change that alters what compiles, and anyone who can
# push to the Release PR's branch can add one under the release identity's PR.
# So each hunk of the manifests' and lockfile's diff must remove and add the
# same lines once every version string ("0.21.4", "^0.27", "vti-common 0.16.2")
# is blanked out. A registry crate moved in Cargo.lock changes its checksum
# line, so it is not a version move. Anything else — or a diff that cannot be
# read — builds.
is_release_bot() {
  local bots=",${CI_AFFECTS_RELEASE_BOTS// /},"
  [ -n "${CI_AFFECTS_PR_AUTHOR:-}" ] && [ "$bots" != ",," ] \
    && [[ "$bots" == *",${CI_AFFECTS_PR_AUTHOR},"* ]]
}
# Succeeds when every hunk of a `git diff -U0` (stdin) removes and adds the same
# lines once version strings are blanked; fails on anything else, and on an
# empty diff (a manifest listed as changed with no diff is not understood).
versions_only_diff() {
  awk '
    function norm(l) {
      gsub(/[0-9]+\.[0-9]+(\.[0-9]+)?([-+][0-9A-Za-z.+-]*)?"/, "V\"", l)
      return l
    }
    function close_hunk() {
      if (nm != np) bad = 1
      for (i = 1; i <= nm; i++) if (m[i] != p[i]) bad = 1
      nm = 0; np = 0
    }
    /^diff --git / { close_hunk(); header = 1; next }
    /^@@/          { close_hunk(); header = 0; hunks++; next }
    header         { next }
    /^-/           { m[++nm] = norm(substr($0, 2)); next }
    /^\+/          { p[++np] = norm(substr($0, 2)); next }
    /^\\/          { next }
                   { bad = 1 }
    END { close_hunk(); exit (bad || hunks == 0) ? 1 : 0 }
  '
}
manifest_diff() {
  if [ -n "${CI_AFFECTS_TEST_CHANGED:-}" ]; then
    # Tests: the diff is given, as the file list is.
    printf '%s\n' "${CI_AFFECTS_TEST_DIFF:-}"
  else
    git diff -U0 "$BASE" HEAD -- Cargo.lock ':(glob)**/Cargo.toml'
  fi
}
RELEASE_FILES='^(Cargo\.lock|([^/]+/)*Cargo\.toml|([^/]+/)*CHANGELOG\.md)$'
MANIFESTS='^(Cargo\.lock|([^/]+/)*Cargo\.toml)$'
case "${GITHUB_HEAD_REF:-}" in
  release-plz-*)
    if ! is_release_bot; then
      echo "a release-plz-* branch not opened by a release identity — building it" >&2
    elif other=$(echo "$CHANGED" | grep -Ev "$RELEASE_FILES" | head -3) && [ -n "$other" ]; then
      echo "a Release PR that changes more than versions: $(echo "$other" | tr '\n' ' ')— building it" >&2
    elif echo "$CHANGED" | grep -Eq "$MANIFESTS" \
        && ! { mdiff=$(manifest_diff) && versions_only_diff <<< "$mdiff"; }; then
      echo "a Release PR whose manifests or lockfile change more than versions — building it" >&2
    else
      emit false "a Release PR (by ${CI_AFFECTS_PR_AUTHOR}, versions only) — main's own CI covers what it releases"
    fi
    ;;
esac

if [ "$EXCEPT" = "--toolchain" ]; then
  # Any Cargo.toml (a member's too: a new dependency or its own rust-version),
  # the lockfile, the toolchain file, cargo config, and this workflow.
  TOOLCHAIN='(^|/)Cargo\.toml$|^Cargo\.lock$|^rust-toolchain(\.toml)?$|^\.cargo/|^\.github/workflows/ci\.yml$'
  if tc_hit=$(echo "$CHANGED" | grep -E "$TOOLCHAIN" | head -3) && [ -n "$tc_hit" ]; then
    emit true "compiler-relevant file changed: $(echo "$tc_hit" | tr '\n' ' ')"
  fi
  emit false "no manifest, lockfile, toolchain, .cargo or ci.yml change"
fi

if [ "$EXCEPT" = "--paths" ]; then
  if path_hit=$(echo "$CHANGED" | grep -E "$PATTERN" | head -3) && [ -n "$path_hit" ]; then
    emit true "matching path changed: $(echo "$path_hit" | tr '\n' ' ')"
  fi
  emit false "no changed file matches $PATTERN"
fi

# Files that can change any build regardless of which crate they sit in.
GLOBAL='^(Cargo\.lock|Cargo\.toml|rust-toolchain(\.toml)?|deny\.toml|\.cargo/|\.github/|scripts/)'
if global_hit=$(echo "$CHANGED" | grep -E "$GLOBAL" | head -3); then
  emit true "global file changed: $(echo "$global_hit" | tr '\n' ' ')"
fi

# Paths that cannot affect any compilation, dropped before attribution. Without
# this every docs-only change would hit the unattributable fail-safe and rebuild
# the world — correct, but for no reason. Kept deliberately narrow: prose, and
# nothing that any build step reads.
INERT='^(docs/|[^/]*\.md$|LICENSE|\.gitignore$|\.editorconfig$|\.gitattributes$)'
CHANGED=$(echo "$CHANGED" | grep -Ev "$INERT" || true)
if [ -z "$CHANGED" ]; then
  emit false "only prose and non-build files changed"
fi
if [ "$EXCEPT" = "--any" ]; then
  emit true "build-relevant files changed: $(echo "$CHANGED" | head -3 | tr '\n' ' ')"
fi

# crate directory -> crate name, tagged IN/OUT of $PKG's closure. The graph walk
# lives in scripts/ci-closure.py; see its docstring for why it is not inline.
# shellcheck disable=SC2086  # $EXCEPT is an intentional bare flag or empty
if ! CLOSURE=$(cargo metadata --format-version 1 2>/dev/null | python3 scripts/ci-closure.py $EXCEPT "$PKG"); then
  emit true "could not resolve the closure of $SCOPE — running rather than guessing"
fi
if [ -z "$CLOSURE" ]; then
  emit true "empty closure for $SCOPE — running rather than guessing"
fi

reasons=""
while IFS= read -r f; do
  [ -n "$f" ] || continue
  owner=""
  best=0
  while IFS=$'\t' read -r dir name state; do
    case "$f" in
      "$dir"/*)
        # Longest matching directory wins, so a nested crate is attributed to
        # itself rather than to an ancestor.
        if [ "${#dir}" -gt "$best" ]; then best=${#dir}; owner="$name $state"; fi
        ;;
    esac
  done <<< "$CLOSURE"

  if [ -z "$owner" ]; then
    emit true "unattributable path '$f' — running rather than guessing"
  fi
  set -- $owner
  if [ "$2" = "IN" ]; then
    reasons="$1"
    break
  fi
done <<< "$CHANGED"

if [ -n "$reasons" ]; then
  emit true "$reasons is in the dependency closure of $SCOPE"
fi

n=$(echo "$CHANGED" | grep -c . || true)
emit false "none of the $n changed files touch the dependency closure of $SCOPE"
