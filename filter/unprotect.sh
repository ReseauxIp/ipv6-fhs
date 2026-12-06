#!/usr/bin/env bash
# Revient à l'état A (aucune protection), sans reconstruire le laboratoire.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; NX="$ROOT/lab/nx"; R=/lab
[ "$(cat "$ROOT/.backend" 2>/dev/null)" = netns ] && R="$ROOT"
"$NX" sw1 sh -c 'nft delete table bridge fhs 2>/dev/null; pkill -f bindingd.py' || true
"$NX" mon sh -c 'pkill -f detector.py' || true
"$NX" r1 sysctl -e -q -p "$R/harden/sysctl-r1-A.conf"
for h in h1 h2; do
  "$NX" $h sysctl -e -q -p "$R/harden/sysctl-hosts-A.conf"
  "$NX" $h sh -c 'ip link set eth1 down; ip link set eth1 up'
done
echo A > "$ROOT/.state"; echo "état A : aucune protection"
