#!/usr/bin/env bash
# Plan 1e, last case, as far as this lab can go: the key hand-off of note 3.8 against the real VTA
# (`keys request`, `vta keys bundle` on the VTA host, `keys import`), then sign in again.
#
# What it does NOT do: rotate the provider's DID at the VTA. `pnm` 0.66.2 and `vta` 0.106 have no command for
# the `webvh/dids/rotate-keys/1.0` Trust Task (the SDK has it), so the keys are unchanged and `keys import`
# reports "nothing to do". Why `vta keys bundle` and not `pnm keys bundle`: the VTA refuses a key export that
# arrives over REST ("only over DIDComm or TSP, or sealed to its recipient... run the export on the VTA host"),
# also with a sealed recipient (finding F4); this lab's VTA has no mediator.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
LAB_DIR="${LAB_DIR:?set LAB_DIR}"
BIN="${BIN:-${CARGO_TARGET_DIR:-$REPO/target}/debug/vti-oidc-provider}"
VTA_BIN="${VTA_BIN:?rotate.sh needs the host VTA binary (VTA_BIN)}"
VTA_PORT="${VTA_PORT:-18100}"
P="$LAB_DIR/provider"
export PNM_HOME="$LAB_DIR/pnm" VTI_SECURE_STORE=file VTA_ALLOW_PRIVATE_ENDPOINTS=1 VTA_HARDENED_ALLOW_INSECURE_SEED_BACKEND=1
umask 077

# stop the provider and the VTA (the offline commands need the keystore lock)
[ -f "$LAB_DIR/serve.pid" ] && { kill "$(cat "$LAB_DIR/serve.pid")" 2>/dev/null || true; rm -f "$LAB_DIR/serve.pid"; }
[ -f "$LAB_DIR/vta.pid" ] && { kill "$(cat "$LAB_DIR/vta.pid")" 2>/dev/null || true; rm -f "$LAB_DIR/vta.pid"; }
sleep 2

unseal() {   # setup seals the VTA against offline commands; unseal it with PNM's admin key (challenge/response)
  local PD CH="" SIG
  PD="$(pnm auth status 2>/dev/null | grep -o 'did:key:[A-Za-z0-9]*' | head -1)"
  rm -f "$LAB_DIR/unseal.fifo" "$LAB_DIR/unseal.out"; mkfifo "$LAB_DIR/unseal.fifo"
  (timeout 60 "$VTA_BIN" unseal -c "$LAB_DIR/vta/config.toml" < "$LAB_DIR/unseal.fifo" > "$LAB_DIR/unseal.out" 2>&1 &)
  exec 7>"$LAB_DIR/unseal.fifo"
  for _ in $(seq 20); do CH="$(grep -oE '\b[0-9a-f]{64}\b' "$LAB_DIR/unseal.out" | head -1 || true)"; [ -n "$CH" ] && break; sleep 1; done
  SIG="$(pnm auth sign-challenge "$CH" 2>/dev/null | tail -1)"
  echo "$PD" >&7; sleep 1; echo "$SIG" >&7; sleep 3; exec 7>&-
  rm -f "$LAB_DIR/unseal.fifo"
  grep -q "re-enabled" "$LAB_DIR/unseal.out"
}

"$BIN" keys request --config "$P/provider.toml" --out "$P/request.json" >/dev/null 2>&1
bundle() { "$VTA_BIN" keys bundle -c "$LAB_DIR/vta/config.toml" --context oidc-provider --recipient "$P/request.json" > "$P/bundle.armor" 2> "$P/bundle.err"; }
if ! bundle; then
  grep -q "VTA is sealed" "$P/bundle.err" && unseal && bundle
fi
DIGEST="$(grep -m1 'SHA-256 digest:' "$P/bundle.err" | awk '{print $NF}')"
echo "bundle digest $DIGEST"
"$BIN" keys import --config "$P/provider.toml" --bundle "$P/bundle.armor" --digest "$DIGEST" 2>&1 | grep -v WARN

# the VTA back up, the provider up, a new sign-in
VTA_HARDENED_ALLOW_INSECURE_SEED_BACKEND=1 nohup "$VTA_BIN" --config "$LAB_DIR/vta/config.toml" > "$LAB_DIR/vta/vta.log" 2>&1 &
echo $! > "$LAB_DIR/vta.pid"
"$HERE/lab.sh" serve
"$HERE/lab.sh" cases --only=C01,C02
python3 - "$LAB_DIR" <<'PY'
import json,re,sys
d=sys.argv[1]
sub=lambda f: re.search(r"sub (\S+);", next(r for r in json.load(open(f)) if r["id"]=="C02")["observed"]).group(1)
a,b=sub(f"{d}/results.json"),sub(f"{d}/results-partial.json")
print(f"sub before the hand-off {a}\nsub after the hand-off  {b}\n{'SAME' if a==b else 'DIFFERENT'}")
PY
