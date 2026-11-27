#!/usr/bin/env bash
# Reconnect the Artex container to target lab networks after a restart.
#
# WHY: skills/data/keys use named Docker volumes on Windows (the isolation fix),
# but target lab containers (e.g. the SSRF box) live on their own Docker networks
# that are attached MANUALLY with `docker network connect`. A `docker compose up -d`
# recreates artex-artex-1 on only `artex_default`, silently dropping those manual
# connections — so Artex can no longer resolve the target by name until reconnected.
#
# USAGE: run this after any restart/recreate of the artex container.
#   ./scripts/reconnect-targets.sh
# Add target networks to TARGET_NETS as you spin up more labs.

set -euo pipefail

ARTEX_CTR="${ARTEX_CTR:-artex-artex-1}"
# Space-separated list of Docker networks whose targets Artex must reach.
TARGET_NETS="${TARGET_NETS:-ssrf_box_ctfnet}"

for net in $TARGET_NETS; do
  if docker network inspect "$net" >/dev/null 2>&1; then
    if docker inspect "$ARTEX_CTR" --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}' | grep -qw "$net"; then
      echo "[=] $ARTEX_CTR already on $net"
    else
      docker network connect "$net" "$ARTEX_CTR" && echo "[+] connected $ARTEX_CTR -> $net"
    fi
  else
    echo "[!] network $net not found (lab not up?) — skipping"
  fi
done

echo "[*] Artex networks: $(docker inspect "$ARTEX_CTR" --format '{{range $k,$v := .NetworkSettings.Networks}}{{$k}} {{end}}')"
