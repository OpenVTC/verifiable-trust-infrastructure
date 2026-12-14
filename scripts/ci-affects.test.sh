#!/usr/bin/env bash
# Table tests for scripts/ci-affects.sh: changed paths -> the answer (#2659).
#
#   bash scripts/ci-affects.test.sh
#
# ci-affects.sh decides which CI jobs a pull request skips. A regression there
# does not fail anything: it produces a green run that tested nothing, or a run
# that builds everything for a typo. So its answers are pinned here, one row per
# rule, and checked in the `affects` job before that job gives any answers.
#
# Each row feeds a fixed file list through CI_AFFECTS_TEST_CHANGED (no git
# diff), as a pull request from an ordinary branch. The closure modes need
# `cargo metadata` of this checkout, as the real ones do.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
cd "$root"

pass=0
fail=0
out=$(mktemp)
trap 'rm -f "$out"' EXIT

# check <expected run> <head ref> <changed files, newline-separated> <ci-affects args...>
# The PR author is $AUTHOR (default: an ordinary contributor); the release
# identities are always `release-bot[bot]`. $DIFF is the manifests' and
# lockfile's `git diff -U0` (default: none, which reads as not understood).
check() {
  local want=$1 head=$2 files=$3
  shift 3
  : > "$out"
  local why
  why=$(GITHUB_EVENT_NAME=pull_request GITHUB_HEAD_REF=$head GITHUB_OUTPUT=$out \
    CI_AFFECTS_PR_AUTHOR="${AUTHOR:-contributor}" CI_AFFECTS_RELEASE_BOTS="release-bot[bot], other-bot" \
    GITHUB_STEP_SUMMARY='' CI_AFFECTS_TEST_CHANGED=$files CI_AFFECTS_TEST_DIFF="${DIFF:-}" \
    bash scripts/ci-affects.sh "$@" HEAD 2>/dev/null)
  local got
  got=$(sed -n 's/^run=//p' "$out")
  if [ "$got" = "$want" ]; then
    pass=$((pass + 1))
  else
    fail=$((fail + 1))
    printf 'FAIL  ci-affects.sh %s  [%s]\n      want run=%s, got run=%s: %s\n' \
      "$*" "$(tr '\n' ' ' <<< "$files")" "$want" "${got:-<none>}" "$why"
  fi
}

br=feat/x

# ── Fail-safes and global files ──────────────────────────────────────────
check true  "$br" "Cargo.lock"                          vta-mobile-core
check true  "$br" "Cargo.toml"                          --own vta-mobile-core
check true  "$br" "rust-toolchain.toml"                 vta-enclave
check true  "$br" ".github/workflows/ci.yml"            vtc-service,vtc-client
check true  "$br" "scripts/ci-affects.sh"               --any
check true  "$br" "not-a-crate/file.rs"                 vta-mobile-core

# ── The Release PR exemption (VTI-B002): author AND paths, never the name ──
rp=release-plz-2026-11-13T00-00-00Z
rp_files=$'Cargo.lock\nvta-sdk/Cargo.toml\nvta-sdk/CHANGELOG.md'
# What release-plz writes: a version, a requirement on it, its lockfile entry.
v_diff='diff --git a/Cargo.lock b/Cargo.lock
--- a/Cargo.lock
+++ b/Cargo.lock
@@ -9000 +9000 @@ name = "vta-sdk"
-version = "0.38.2"
+version = "0.39.0"
@@ -9100 +9100 @@ dependencies = [
- "vta-sdk 0.38.2",
+ "vta-sdk 0.39.0",
diff --git a/vta-sdk/Cargo.toml b/vta-sdk/Cargo.toml
--- a/vta-sdk/Cargo.toml
+++ b/vta-sdk/Cargo.toml
@@ -3 +3 @@
-version = "0.38.2"
+version = "0.39.0"
diff --git a/vta-enclave/Cargo.toml b/vta-enclave/Cargo.toml
--- a/vta-enclave/Cargo.toml
+++ b/vta-enclave/Cargo.toml
@@ -20 +20 @@
-vta-sdk = { version = "^0.38", path = "../vta-sdk" }
+vta-sdk = { version = "^0.39", path = "../vta-sdk" }'
# Anyone can name a branch release-plz-*: that alone skips nothing.
check true  "$rp" "vta-sdk/src/lib.rs"                  vta-mobile-core
DIFF=$v_diff check true "$rp" "$rp_files"               vta-mobile-core
# The release identity, versions only: skipped.
AUTHOR='release-bot[bot]' DIFF=$v_diff check false "$rp" "$rp_files" vta-mobile-core
AUTHOR=other-bot          DIFF=$v_diff check false "$rp" "$rp_files" --any
# The release identity, manifests only, but not only versions (SEC-4254): built.
# A [patch] section, a new dependency, a moved feature, a registry crate moved
# in the lockfile (its checksum changes), and a manifest with no diff to read.
AUTHOR='release-bot[bot]' DIFF="$v_diff"$'\n@@ -40,0 +41,2 @@\n+[patch.crates-io]\n+serde = { git = "https://example.com/serde" }' \
  check true "$rp" "$rp_files" vta-mobile-core
AUTHOR='release-bot[bot]' DIFF=$'@@ -12,0 +13 @@\n+evil = "1.0.0"' check true "$rp" "$rp_files" --any
AUTHOR='release-bot[bot]' DIFF=$'@@ -5 +4,0 @@\n-features = ["a"]\n@@ -9,0 +9 @@\n+features = ["a"]' \
  check true "$rp" "$rp_files" --any
AUTHOR='release-bot[bot]' DIFF=$'@@ -1 +1 @@\n-version = "1.0.154"\n+version = "1.0.157"\n@@ -3 +3 @@\n-checksum = "e7e9"\n+checksum = "debc"' \
  check true "$rp" "$rp_files" --any
AUTHOR='release-bot[bot]' check true "$rp" "$rp_files" --any
# Changelogs alone need no diff.
AUTHOR='release-bot[bot]' check false "$rp" "vta-sdk/CHANGELOG.md" --any
# The release identity, but source changed too: built.
AUTHOR='release-bot[bot]' check true "$rp" $'vta-sdk/Cargo.toml\nvta-sdk/src/lib.rs' vta-enclave
AUTHOR='release-bot[bot]' check true "$rp" $'Cargo.lock\nscripts/x.sh' --any
# The release identity on another branch name: the ordinary rules.
AUTHOR='release-bot[bot]' check true "$br" "$rp_files"  vta-mobile-core
# A name that merely contains the identity does not match it.
AUTHOR='release-bot'      check true "$rp" "$rp_files"  vta-mobile-core

# ── Prose ────────────────────────────────────────────────────────────────
check false "$br" "docs/x.md"                           --any
check false "$br" $'README.md\ndocs/02-vta/a.md'        vta-enclave
check true  "$br" $'docs/x.md\nvta-sdk/src/lib.rs'      --any

# ── Closures ─────────────────────────────────────────────────────────────
check true  "$br" "vta-sdk/src/lib.rs"                  vta-enclave
check false "$br" "vtc-service/src/main.rs"             vta-enclave
check false "$br" "vtc-service/src/main.rs"             --except vtc-service
check true  "$br" "vtc-client/src/lib.rs"               --except vtc-service
check true  "$br" "vtc-client/src/lib.rs"               vtc-service,vtc-client
check false "$br" "vta-sdk/src/lib.rs"                  --own vta-mobile-core
check true  "$br" "vta-mobile-core/src/lib.rs"          --own vta-mobile-core

# ── MSRV (--toolchain) ───────────────────────────────────────────────────
check true  "$br" "vta-sdk/Cargo.toml"                  --toolchain
check true  "$br" "rust-toolchain.toml"                 --toolchain
check false "$br" "vta-sdk/src/lib.rs"                  --toolchain

# ── --paths ──────────────────────────────────────────────────────────────
check true  "$br" "deploy/nitro/enclave-proxy/src/main.rs" --paths '^deploy/nitro/enclave-proxy/'
check false "$br" "vta-sdk/src/lib.rs"                  --paths '^deploy/nitro/enclave-proxy/'

echo "ci-affects.sh: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
