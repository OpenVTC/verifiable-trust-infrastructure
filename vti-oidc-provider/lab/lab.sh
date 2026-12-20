#!/usr/bin/env bash
# Task 1e lab driver (plan "Task 1e"; see RUNBOOK.md). Every step is a subcommand so a
# run can be repeated and each step's output kept. State lives in $LAB_DIR (outside the
# repository); nothing here touches another container, a port in use or the openvti-starter
# checkout.
#
#   lab.sh up        VTA container, pnm profile, template, provider setup (both phases), config
#   lab.sh serve     start `vti-oidc-provider serve` in the background
#   lab.sh cases     run the cases (node/cases.mjs) against it
#   lab.sh rotate    rotate the provider's DID in the VTA, keys request/import, sign in again
#   lab.sh down      stop the provider and the VTA container, remove its volume
#   lab.sh all       up, serve, cases, rotate, down (down always runs; exit status 1 if a case or rotate failed)
#
# Needs: docker, node >= 22, python3, curl, pnm, a built vti-oidc-provider ($BIN), the pinned
# VTA image (docker images; `npm run images:pull vta` in openvti-starter if missing).
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
LAB_DIR="${LAB_DIR:-/var/tmp/dev-oidclab-$(date +%F)}"
BIN="${BIN:-${CARGO_TARGET_DIR:-$REPO/target}/debug/vti-oidc-provider}"
VTA_IMAGE="${VTA_IMAGE:-vta:0.100.0-0faeda7d}"
STARTER="${STARTER:-/srv/dev/code/openvti/openvti-starter}"   # only vta-entrypoint.sh is read, read-only
VTA_PORT="${VTA_PORT:-18100}"
PROV_PORT="${PROV_PORT:-18443}"
ISSUER_HOST="${ISSUER_HOST:-oidc-lab.test}"
CONTAINER="${CONTAINER:-dev-oidclab-vta}"
VOLUME="${VOLUME:-dev-oidclab-vta-data}"
umask 077

export PNM_HOME="$LAB_DIR/pnm" VTI_SECURE_STORE=file VTA_ALLOW_PRIVATE_ENDPOINTS=1
P="$LAB_DIR/provider"       # provider.toml, allow.toml, data/, logs
log() { printf '\n== %s\n' "$*" >&2; }
free_port() { ! ss -ltn "sport = :$1" | grep -q LISTEN || { echo "port $1 is in use; set VTA_PORT / PROV_PORT" >&2; exit 1; }; }

up() {
  mkdir -p "$LAB_DIR" "$P"
  [ -f "$LAB_DIR/.keep-until" ] || printf '%s\nOIDC provider task 1e lab: VTA volume, pnm profile, provider state\ndev-session\n' "$(date -d '+7 days' +%F)" > "$LAB_DIR/.keep-until"
  free_port "$VTA_PORT"; free_port "$PROV_PORT"
  [ -n "${VTA_BIN:-}" ] || docker image inspect "$VTA_IMAGE" >/dev/null
  { if [ -z "${VTA_BIN:-}" ]; then
      echo "vta image $VTA_IMAGE: $(docker image inspect -f '{{.Id}}' "$VTA_IMAGE")"
      docker image inspect -f '{{range .RepoDigests}}{{.}} {{end}}' "$VTA_IMAGE"
    fi
    pnm --version; node --version; "$BIN" --version; } | tee "$LAB_DIR/versions.txt" >&2

  log "pnm profile (phase 1), then the VTA with that DID as its first admin"
  ADMIN_DID="$(pnm setup --name oidc-lab 2>/dev/null | tail -1 | python3 -c 'import sys,json;print(json.load(sys.stdin)["admin_did"])')"
  if [ -n "${VTA_BIN:-}" ]; then
    # Host binary built from this checkout (`cargo build -p vta-service --bin vta --features webvh`): the image pinned in openvti-starter predates the Trust Tasks this
    # client dispatches (finding F2), so the VTA must come from the same ref as the provider.
    mkdir -p "$LAB_DIR/vta"
    cat > "$LAB_DIR/vta/setup.toml" <<TOML
config_path = "$LAB_DIR/vta/config.toml"
data_dir    = "$LAB_DIR/vta/data"
vta_name    = "lab-vta"
public_url  = "http://localhost:$VTA_PORT"
admin_did   = "$ADMIN_DID"
admin_label = "lab-admin"

[server]
host = "127.0.0.1"
port = $VTA_PORT
rate_limit_interval_secs = 1
rate_limit_burst = 60

[log]
level  = "info"
format = "text"

[secrets]
backend = "plaintext"
allow_plaintext = true

[messaging]
kind = "skip"

[services]
didcomm = false
tsp     = false

[vta_did]
kind = "create_webvh"
url  = "http://localhost:$VTA_PORT"
TOML
    VTA_HARDENED_ALLOW_INSECURE_SEED_BACKEND=1 "$VTA_BIN" setup --from "$LAB_DIR/vta/setup.toml" > "$LAB_DIR/vta/setup.log" 2>&1 || { tail -20 "$LAB_DIR/vta/setup.log" >&2; exit 1; }
    VTA_HARDENED_ALLOW_INSECURE_SEED_BACKEND=1 nohup "$VTA_BIN" --config "$LAB_DIR/vta/config.toml" > "$LAB_DIR/vta/vta.log" 2>&1 &
    echo $! > "$LAB_DIR/vta.pid"
    "$VTA_BIN" --version >> "$LAB_DIR/versions.txt" 2>&1 || true
  else
    docker run -d --name "$CONTAINER" -p "127.0.0.1:$VTA_PORT:$VTA_PORT" \
      -e "ADMIN_DID=$ADMIN_DID" -e "VTA_PORT=$VTA_PORT" -e VTA_ALLOW_PRIVATE_ENDPOINTS=1 \
      -e VTA_HARDENED_ALLOW_INSECURE_SEED_BACKEND=1 \
      --entrypoint /bin/sh -v "$VOLUME:/var/lib/vta" -v "$STARTER/vta-entrypoint.sh:/vta-entrypoint.sh:ro" \
      "$VTA_IMAGE" /vta-entrypoint.sh >/dev/null
  fi
  for _ in $(seq 40); do curl -fs "localhost:$VTA_PORT/health" >/dev/null 2>&1 && break; sleep 1; done
  curl -fs "localhost:$VTA_PORT/health" >/dev/null
  VTA_DID="$(curl -fs "localhost:$VTA_PORT/.well-known/did.jsonl" | python3 -c 'import sys,json;print(json.loads(sys.stdin.readline())["state"]["id"])')"
  echo "$VTA_DID" > "$LAB_DIR/vta-did.txt"
  pnm setup continue oidc-lab --vta-did "$VTA_DID" >&2
  pnm health >&2

  log "step 1: upload the template (a copy with a shortened description if the shipped one is over 1024 chars; finding F1)"
  "$BIN" template > "$LAB_DIR/oidc-provider.json"
  if ! pnm did-templates create --file "$LAB_DIR/oidc-provider.json" >"$LAB_DIR/template-upload.log" 2>&1; then
    tail -c 600 "$LAB_DIR/template-upload.log" >&2
    python3 - "$LAB_DIR/oidc-provider.json" "$LAB_DIR/oidc-provider.short.json" <<'PY'
import json,sys
t=json.load(open(sys.argv[1]))
t["description"]="The DID of vti-oidc-provider: four key slots (signing #key-0, ka #key-1, id-token-es256, id-token-eddsa), TrustTaskHTTPS at <URL>/v1 and SignInPortal at <URL>/signin. URL must be an https URL on a DNS name with no port."
json.dump(t,open(sys.argv[2],"w"),indent=2)
PY
    pnm did-templates create --file "$LAB_DIR/oidc-provider.short.json" >&2
  fi

  log "step 1: two-phase setup. Phase 1 mints the setup key and prints the grant"
  "$BIN" setup --setup-key-out "$P/setup-key.json" 2> "$P/phase1.txt" || { cat "$P/phase1.txt" >&2; exit 1; }
  cat "$P/phase1.txt" >&2
  SETUP_DID="$(grep -o 'did:key:[A-Za-z0-9]*' "$P/phase1.txt" | head -1)"
  pnm contexts create --id oidc-provider --name "OIDC provider" --admin-did "$SETUP_DID" --admin-expires 1h --admin-handoff >&2
  cat > "$P/setup.toml" <<TOML
config_path    = "$P/provider.toml"
data_dir       = "$P/data"
vta_did        = "$VTA_DID"
setup_key_file = "$P/setup-key.json"
public_url     = "https://$ISSUER_HOST"
service_name   = "Lab sign-in"
listen         = "127.0.0.1:$PROV_PORT"
allow_file     = "$P/allow.toml"

[secrets]
backend = "plaintext"
allow_plaintext = true   # lab only: the OS keyring is not available on this headless host
TOML
  "$BIN" setup --from "$P/setup.toml" >&2

  log "clients: new secrets, written as digests into provider.toml"
  python3 - "$BIN" "$P" "$ISSUER_HOST" <<'PY' >&2
import json,re,subprocess,sys
binp,P,host=sys.argv[1:4]
env={"clients":{}}
toml=open(f"{P}/provider.toml").read()
for cid,refresh in (("app-1",True),("app-2",False)):
    out=subprocess.run([binp,"clients","new-secret","--client-id",cid],capture_output=True,text=True,check=True).stdout
    secret=re.search(r"client_secret = (\S+)",out).group(1)
    digest=re.search(r"client_secret_sha256 = \"?([0-9a-f]{64})",out).group(1)
    ru=f"https://{cid}.{host}/callback"
    toml+=f'\n[[clients]]\nclient_id = "{cid}"\nclient_secret_sha256 = "{digest}"\nredirect_uris = ["{ru}"]\nrefresh_tokens = {str(refresh).lower()}\n'
    env["clients"][cid]={"secret":secret,"redirectUri":ru}
open(f"{P}/provider.toml","w").write(toml)
json.dump(env,open(f"{P}/clients.json","w"))
PY
  python3 - "$P" "$PROV_PORT" "$ISSUER_HOST" <<'PY'
import json,sys,re
P,port,host=sys.argv[1:4]
toml=open(f"{P}/provider.toml").read()
did=re.search(r'service_did\s*=\s*"([^"]+)"',toml).group(1)
c=json.load(open(f"{P}/clients.json"))
json.dump({"port":int(port),"issuerHost":host,"serviceDid":did,"allowFile":f"{P}/allow.toml","logFile":f"{P}/../serve.log","clients":c["clients"]},open(f"{P}/../lab-env.json","w"),indent=1)
print("provider DID:",did)
PY
  # the lab's clients all sit on 127.0.0.1: behave like a deployment behind one reverse proxy
  sed -i 's|^trusted_proxies = \[\]|trusted_proxies = ["127.0.0.1/32"]|' "$P/provider.toml"
  "$BIN" check --config "$P/provider.toml" | tee "$LAB_DIR/check.txt" >&2
}

# The allow file is written BEFORE `serve` starts: a running provider does not see a DID that is added later
# until something calls `decide` (finding F3); `cases` works around that and records it.
write_allow() {
  node "$HERE/node/dids.mjs" | python3 -c '
import json,sys
d=json.load(sys.stdin)
open(sys.argv[1],"w").write("".join(f"[[allow]]\ndid = \"{d[k]}\"\n\n" for k in ("alice","bob")))' "$P/allow.toml"
}

serve() {
  write_allow
  [ -f "$LAB_DIR/serve.pid" ] && kill -0 "$(cat "$LAB_DIR/serve.pid")" 2>/dev/null && { echo "already serving" >&2; return; }
  RUST_LOG="${RUST_LOG:-info}" nohup "$BIN" serve --config "$P/provider.toml" > "$LAB_DIR/serve.log" 2>&1 &
  echo $! > "$LAB_DIR/serve.pid"
  for _ in $(seq 30); do curl -fs "127.0.0.1:$PROV_PORT/health" >/dev/null 2>&1 && break; sleep 1; done
  curl -fs "127.0.0.1:$PROV_PORT/health" >&2; echo >&2
}

stop_provider() {
  [ -f "$LAB_DIR/serve.pid" ] && { kill "$(cat "$LAB_DIR/serve.pid")" 2>/dev/null || true; sleep 1; rm -f "$LAB_DIR/serve.pid"; }
  return 0
}

cases() { (cd "$HERE/node" && timeout "${CASES_TIMEOUT:-600}" node cases.mjs "$LAB_DIR/lab-env.json" "$@") ; }

rotate() { bash "$HERE/rotate.sh"; }

down() {
  stop_provider
  [ -f "$LAB_DIR/vta.pid" ] && { kill "$(cat "$LAB_DIR/vta.pid")" 2>/dev/null || true; rm -f "$LAB_DIR/vta.pid"; }
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  docker volume rm "$VOLUME" >/dev/null 2>&1 || true
  echo "stopped; $LAB_DIR kept (rm -rf it when the results are copied out)" >&2
}

cmd="${1:-}"; shift || true
case "$cmd" in
  up) up ;; serve) serve ;; cases) cases "$@" ;; rotate) rotate ;; down) down ;;
  all) trap down EXIT; up; serve; rc=0; cases "$@" || rc=$?; rotate || rc=$?; exit "$rc" ;;
  *) sed -n 2,14p "$0"; exit 2 ;;
esac
