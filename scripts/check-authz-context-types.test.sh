#!/usr/bin/env bash
# Fixture tests for scripts/check-authz-context-types.sh (VTI-B166).
#
#   bash scripts/check-authz-context-types.test.sh
#
# The guard exempts `#[cfg(test)]` items. It used to do that by cutting each
# file at its first column-0 `#[cfg(test)]`, so production code after a test
# item in the middle of a file was never scanned. Each row below builds a tiny
# tree under a temp dir, runs the guard from there, and pins pass or fail.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
guard="$root/scripts/check-authz-context-types.sh"
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

pass=0
fail=0
uri_a='https://openvtc.org/alpha/authorization-context/0.1'

# check <want: pass|fail> <name> <file contents...>
# Each remaining argument is one file, written to crate<N>/src/lib.rs.
check() {
  local want=$1 name=$2
  shift 2
  local dir="$work/$name"
  mkdir -p "$dir"
  local i=0
  for body in "$@"; do
    i=$((i + 1))
    mkdir -p "$dir/crate$i/src"
    printf '%s\n' "$body" > "$dir/crate$i/src/lib.rs"
  done
  local got
  if (cd "$dir" && bash "$guard" >/dev/null 2>&1); then got=pass; else got=fail; fi
  if [ "$got" = "$want" ]; then
    pass=$((pass + 1))
  else
    echo "FAIL: $name: want $want, got $got"
    fail=$((fail + 1))
  fi
}

check pass one-constant \
  "pub const A: &str = \"$uri_a\";"

check fail duplicate-constants \
  "pub const A: &str = \"$uri_a\";" \
  "pub const B: &str = \"$uri_a\";"

check pass fixture-in-trailing-test-module \
  "pub const A: &str = \"$uri_a\";
#[cfg(test)]
mod tests {
    #[test]
    fn wire() { assert_eq!(super::A, \"$uri_a\"); }
}"

# The bypass: a test item in the middle of the file used to hide everything
# after it, so this duplicate passed.
check fail duplicate-after-mid-file-test-fn \
  "pub const A: &str = \"$uri_a\";" \
  "#[cfg(test)]
fn helper() -> u8 {
    if true { 1 } else { 2 }
}

pub const B: &str = \"$uri_a\";"

check fail literal-after-mid-file-test-module \
  "#[cfg(test)]
mod tests {
    #[test]
    fn t() {}
}

pub fn card() -> serde_json::Value {
    serde_json::json!({ \"type\": \"$uri_a\" })
}"

check fail literal-after-test-mod-declaration \
  "#[cfg(test)]
mod tests;

pub fn card() -> &'static str { \"$uri_a\" }"

check fail literal-after-indented-test-fn \
  "impl X {
    #[cfg(test)]
    fn only_in_tests(&self) {}

    pub fn card(&self) -> &'static str { \"$uri_a\" }
}"

# Braces inside string and char literals must not unbalance the count, or the
# test item would end early (its fixture would then fail the guard).
check pass braces-in-literals-inside-test-module \
  "#[cfg(test)]
mod tests {
    const OPEN: &str = \"{{ \\\" {\";
    const CLOSE: char = '}';
    #[test]
    fn wire() { assert!(\"$uri_a\".len() > 0, \"}}\"); }
}"

check pass stacked-attributes-on-test-module \
  "#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    fn f() -> &'static str { \"$uri_a\" }
}"

echo "check-authz-context-types: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
