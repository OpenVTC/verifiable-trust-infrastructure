#!/usr/bin/env bash
# No CLI binary, and neither service, may reach OpenSSL, in any build of this
# workspace.
#
# The incident: a plain `cargo build --release` at the workspace root produced a
# macOS `pnm` dynamically linked to Homebrew's libssl, so it aborted on any Mac
# without that package. `pnm` uses no passkeys. The libssl came from webauthn-rs
# 0.5 (webauthn-rs-core / webauthn-attestation-ca -> openssl -> openssl-sys),
# reached through vti-common's `passkey` feature: cargo unifies a package's
# features across every member a build selects, so the services turning the
# feature on turned it on for every crate depending on vti-common, the CLIs
# included. A per-crate `cargo build -p pnm-cli` never showed it.
#
# The passkey code moved to `vti-passkey`, which only vta-service and
# vtc-service depend on, and then webauthn-rs was replaced by our own relying
# party (`vti_webauthn::rp`, aws-lc-rs), so the services no longer link OpenSSL
# either. This check keeps it that way: it inverts the resolved dependency
# graph from each OpenSSL crate and fails if a CLI or a service is among the
# packages that reach it.
#
# How the graph is taken, deliberately:
#   --workspace     every member resolved together, which is how a root build
#                   unifies features (a superset of `default-members`).
#   --all-features  every optional feature of every member on. Features only
#                   add edges, so this graph contains the default one; a CLI
#                   clear here is clear in any feature combination a build can
#                   select, not just the one CI happens to use.
#   -e normal,build what links into, or runs to build, a binary. Dev-dependency
#                   edges are left out: they reach test binaries, not `pnm`.
#   --target all    every platform's dependencies (native-tls is OpenSSL on
#                   Linux and not on macOS).
#
# No compile: `cargo tree` only resolves. Needs the pinned toolchain and the
# registry (or a warm cargo cache).
set -euo pipefail

cd "$(dirname "$0")/.."

CLIS=(pnm-cli cnm-cli vta-service vtc-service)
OPENSSL_CRATES=(openssl-sys openssl native-tls)

failed=0
for crate in "${OPENSSL_CRATES[@]}"; do
  # A crate absent from the graph is the expected answer: cargo says the spec
  # "did not match any packages" and exits non-zero. Anything else non-zero is
  # a real error and fails the check.
  if ! out=$(cargo tree --locked --workspace --all-features -e normal,build \
    --target all --invert "$crate" --prefix none --format '{p}' 2>&1); then
    if grep -q "did not match any packages" <<<"$out"; then
      echo "ok: $crate is not in the graph"
      continue
    fi
    echo "error: cargo tree failed for $crate:" >&2
    echo "$out" >&2
    exit 2
  fi
  reached=0
  for cli in "${CLIS[@]}"; do
    if grep -qE "^${cli} v" <<<"$out"; then
      echo "::error title=${cli} reaches ${crate}::${cli} depends on ${crate} in a whole-workspace build"
      reached=1
      failed=1
    fi
  done
  if [[ $reached -eq 1 ]]; then
    echo "Every package that reaches $crate (cargo tree -i, all features, normal + build edges):"
    sed 's/ (\*)$//' <<<"$out" | sort -u | sed 's/^/  /'
    echo
    echo "Neither a CLI nor a service may depend, even transitively, on an OpenSSL"
    echo "user. Use rustls / aws-lc-rs (the workspace policy; deny.toml bans openssl)."
  else
    echo "ok: $crate is in the graph, but no CLI or service reaches it"
  fi
done

exit "$failed"
