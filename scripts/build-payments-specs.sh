#!/usr/bin/env bash
# Builds the draft payments/* registry from vti-specs-payments/specs and
# re-pins every task from it. Run after any change under specs/, then commit
# trust-tasks.toml, trust-tasks.lock and trust-tasks/.
#
# Needs the `trust-tasks` CLI (`cargo install trust-tasks-cli`).
set -euo pipefail

cd "$(dirname "$0")/../vti-specs-payments"

# Everything before `/spec/<slug>/<M.N>` in the family's Type URIs.
# Provisional: it changes once, when the family gets its own repository.
PREFIX="https://trust-tasks.affinidi.com"

rm -rf registry
trust-tasks registry build --specs specs --type-uri-prefix "$PREFIX" --out registry

# Every `<slug>/<M.N>` that has a spec.md, as `affinidi:<slug>/<M.N>`.
tasks=()
while IFS= read -r spec; do
  dir="$(dirname "$spec")"
  tasks+=("affinidi:${dir#specs/}")
done < <(find specs -name spec.md | sort)

# A draft changes in place, so drop the old pins and take the new bytes.
rm -rf trust-tasks trust-tasks.lock
sed -i.bak '/^\[tasks\]/q' trust-tasks.toml && rm -f trust-tasks.toml.bak
trust-tasks -C . add "${tasks[@]}"
trust-tasks -C . check
