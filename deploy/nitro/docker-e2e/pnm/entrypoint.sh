#!/usr/bin/env bash
# A session bus at a fixed address, so `docker compose exec pnm pnm ...` reaches the keyring.
set -euo pipefail
rm -f /run/bus
dbus-daemon --session --address="$DBUS_SESSION_BUS_ADDRESS" --fork --nopidfile
printf 'test' | gnome-keyring-daemon --unlock --components=secrets >/dev/null
exec sleep infinity
