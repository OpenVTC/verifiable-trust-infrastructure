#!/usr/bin/env bash
# Run the OpenID conformance suite (Basic OP and Config OP plans) against the
# production provider behind the conformance harness. See ../README.md.
#
#   run-suite.sh [--keep] [--plan basic|config|both|bcl|bcl-plain]
#
# `bcl` and `bcl-plain` run the Back-Channel Logout OP plan (see ../expected-results.md): `bcl` with the
# harness-only logout trigger, `bcl-plain` against the provider as it is. They are not part of `both`.
#
# Needs: docker with compose, openssl, python3 (a venv is made for the suite's
# own runner), git, and the harness binary (cargo build -p
# vti-oidc-provider-conformance; HARNESS_BIN overrides the path).
# Everything lands under $WORK (default /var/tmp/$USER-oidc-conformance-<date>),
# which gets a .keep-until file. Nothing here touches the repository.
set -euo pipefail
umask 002

HERE="$(cd "$(dirname "$0")/.." && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"
DATE="$(date +%F)"
WORK="${WORK:-/var/tmp/$(id -un)-oidc-conformance-$DATE}"
HOST="${ISSUER_HOST:-oidc-harness.test}"
PORT="${HARNESS_PORT:-18080}"
SUITE_REV="${SUITE_REV:-}"          # empty: the default branch tip; the run records what it got
SUITE_URL="https://localhost.emobix.co.uk:8443"
HARNESS_IMAGE="${HARNESS_IMAGE:-ubuntu:26.04}"
HARNESS_BIN="${HARNESS_BIN:-${CARGO_TARGET_DIR:-$REPO/target}/debug/vti-oidc-provider-conformance}"
PLAN="both"
KEEP=0
while [ $# -gt 0 ]; do
  case "$1" in
    --keep) KEEP=1 ;;
    --plan) shift; PLAN="$1" ;;
    *) echo "unknown argument $1" >&2; exit 2 ;;
  esac
  shift
done

mkdir -p "$WORK"
[ -f "$WORK/.keep-until" ] || printf '%s\nOIDC conformance suite run (suite checkout, images, results)\n%s\n' \
  "$(date -d '+7 days' +%F)" "$(id -un)-session" > "$WORK/.keep-until"
cd "$WORK"

[ -x "$HARNESS_BIN" ] || { echo "no harness binary at $HARNESS_BIN" >&2; exit 2; }
command -v docker >/dev/null || { echo "docker is required" >&2; exit 2; }

rand() { head -c 24 /dev/urandom | base64 | tr -d '/+=' | head -c 32; }
SECRET_BCL="$(rand)"; SECRET_BASIC="$(rand)"; SECRET_BASIC2="$(rand)"; SECRET_POST="$(rand)"

# 1. The suite's source (its runner scripts) and its published images.
if [ ! -d suite-src ]; then
  git clone --depth 1 https://gitlab.com/openid/conformance-suite.git suite-src
  [ -z "$SUITE_REV" ] || git -C suite-src fetch --depth 1 origin "$SUITE_REV" && git -C suite-src checkout -q "${SUITE_REV:-HEAD}"
fi
git -C suite-src rev-parse HEAD > suite-source-rev.txt
python3 -m venv venv >/dev/null
./venv/bin/pip install -q httpx pyparsing

# 2. Test certificate whose name equals the issuer host (a TLS terminator in
#    front of the plain-HTTP harness; the issuer is https with no port).
mkdir -p certs
[ -f certs/crt ] || openssl req -x509 -nodes -newkey rsa:2048 -days 7 -keyout certs/key -out certs/crt \
  -subj "/CN=$HOST" -addext "subjectAltName=DNS:$HOST" 2>/dev/null
chmod 644 certs/crt certs/key
cat > Caddyfile <<C
{
	auto_https off
}
https://$HOST {
	tls /certs/crt /certs/key
	reverse_proxy harness:$PORT
}
C

# 3. Configuration for the harness and the two plans.
render() { sed -e "s|@HOST@|$HOST|g" -e "s|@PORT@|$PORT|g" -e "s|@SUITE@|$SUITE_URL|g" \
  -e "s|@SECRET_BASIC@|$SECRET_BASIC|g" -e "s|@SECRET_BASIC2@|$SECRET_BASIC2|g" -e "s|@SECRET_POST@|$SECRET_POST|g" -e "s|@SECRET_BCL@|$SECRET_BCL|g" "$1"; }
mkdir -p harness-bin
cp "$HARNESS_BIN" harness-bin/vti-oidc-provider-conformance
case "$PLAN" in
  bcl) render "$HERE/harness-bcl.toml.in" | sed -e 's|^#TRIGGER#||' > harness-bin/harness.toml ;;
  bcl-plain) render "$HERE/harness-bcl.toml.in" > harness-bin/harness.toml ;;
  *) render "$HERE/harness.toml.in" > harness-bin/harness.toml ;;
esac
cp harness-bin/harness.toml harness.toml
render "$HERE/plans/basic.json.in" > basic.json
render "$HERE/plans/config.json.in" > config.json
render "$HERE/plans/bcl.json.in" > bcl.json
# The back-channel logout plans: the harness posts the logout token to the suite over the docker network, with
# its hardened client, which checks the name. The suite's own certificate is CN=localhost with no SAN, so the
# suite's nginx is given a throwaway certificate for its public name, and the harness trusts that one only.
SUITE_HOST="localhost.emobix.co.uk"
case "$PLAN" in
  bcl|bcl-plain)
    openssl req -x509 -nodes -newkey rsa:2048 -days 7 -keyout certs/suite.key -out certs/suite.crt \
      -subj "/CN=$SUITE_HOST" -addext "subjectAltName=DNS:$SUITE_HOST" \
      -addext "basicConstraints=critical,CA:FALSE" -addext "extendedKeyUsage=serverAuth" 2>/dev/null
    chmod 644 certs/suite.crt certs/suite.key
    cp certs/suite.crt harness-bin/suite-nginx.crt ;;
esac

# 4. The suite (prebuilt images) plus the TLS terminator on its network.
cat > override.yml <<Y
services:
  # The harness runs in a container on the suite's network (a host process is
  # not reachable from a container where the host firewall refuses the docker
  # bridge). The binary is the one built on this machine, so the image's libc
  # must be at least as new as the host's: HARNESS_IMAGE.
  harness:
    image: $HARNESS_IMAGE
    command: ["/harness/vti-oidc-provider-conformance", "--config", "/harness/harness.toml"]
    volumes:
      - $WORK/harness-bin:/harness:ro
  provider-tls:
    image: caddy:2.10-alpine
    depends_on:
      - harness
    volumes:
      - $WORK/Caddyfile:/etc/caddy/Caddyfile:ro
      - $WORK/certs:/certs:ro
    networks:
      default:
        aliases:
          - $HOST
Y
case "$PLAN" in
  bcl|bcl-plain) cat >> override.yml <<Y
  nginx:
    volumes:
      - $WORK/certs/suite.crt:/etc/ssl/certs/nginx-selfsigned.crt:ro
      - $WORK/certs/suite.key:/etc/ssl/private/nginx-selfsigned.key:ro
Y
  ;;
esac
# A project name of your own keeps a run from touching another run's containers (`docker compose -p`).
COMPOSE=(docker compose -p "${PROJECT:-oidcconf}" -f suite-src/docker-compose-prebuilt.yml -f override.yml)

cleanup() {
  "${COMPOSE[@]}" logs harness > harness.log 2>&1 || true
  if [ "$KEEP" = 0 ]; then
    "${COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
    # MongoDB's data directory is created by the container as another user.
    [ ! -d suite-src/mongo ] || docker run --rm -v "$WORK/suite-src/mongo:/m" alpine rm -rf /m/data >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT

"${COMPOSE[@]}" pull -q
"${COMPOSE[@]}" images --format json > suite-images.json 2>/dev/null || true
"${COMPOSE[@]}" up -d

echo "waiting for the suite..."
for _ in $(seq 1 90); do
  curl -ksf -o /dev/null "$SUITE_URL/api/runner/available" && break
  sleep 2
done
curl -ksf -o /dev/null "$SUITE_URL/api/runner/available" || { echo "the suite did not come up" >&2; exit 1; }
"${COMPOSE[@]}" exec -T provider-tls wget -q --no-check-certificate -O - "https://$HOST/.well-known/openid-configuration" >/dev/null \
  || { echo "the provider is not reachable through the TLS terminator" >&2; exit 1; }

# 5. The plans. The suite's runner prints each module's result and exits
#    non-zero on any unexpected failure or warning.
export CONFORMANCE_SERVER="$SUITE_URL/" CONFORMANCE_SERVER_MTLS="https://localhost.emobix.co.uk:8444/" CONFORMANCE_DEV_MODE=1
mkdir -p results/basic results/config results/bcl
status=0
run() {
  ./venv/bin/python suite-src/scripts/run-test-plan.py --export-dir "results/$1" --verbose "$2" "$3" 2>&1 | tee "results/$1.log" || status=1
}
if [ "$PLAN" = both ] || [ "$PLAN" = basic ]; then
  run basic 'oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]' basic.json
fi
if [ "$PLAN" = both ] || [ "$PLAN" = config ]; then
  run config 'oidcc-config-certification-test-plan' config.json
fi
# The one OP back-channel logout plan: RP-initiated logout is its trigger, so `bcl` runs it with the harness-only
# trigger and `bcl-plain` runs the provider as it is (no end_session_endpoint). Response type `code`, static client.
if [ "$PLAN" = bcl ] || [ "$PLAN" = bcl-plain ]; then
  run bcl 'oidcc-backchannel-rp-initiated-logout-certification-test-plan[client_registration=static_client][response_type=code]' bcl.json
fi
echo "results under $WORK/results; harness log $WORK/harness.log"
exit "$status"
