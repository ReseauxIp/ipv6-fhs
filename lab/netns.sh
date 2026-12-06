#!/usr/bin/env bash
# Construit (up) ou détruit (down) le laboratoire avec des espaces de noms Linux,
# sans Docker. Même topologie, mêmes noms d'interfaces et même initialisation
# que le fichier Containerlab lab/topology.clab.yml.
set -e
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NODES="sw1 r1 r2 dhcp h1 h2 atk mon srv"
# lien : noeudA:ifA noeudB:ifB
LINKS="r1:eth1:sw1:eth1 dhcp:eth1:sw1:eth2 h1:eth1:sw1:eth3 h2:eth1:sw1:eth4 atk:eth1:sw1:eth5 mon:eth1:sw1:eth6 r1:eth2:srv:eth1 r2:eth1:sw1:eth7"
down() {
  for n in $NODES; do
    pkill -f "/usr/lib/frr/.* -N $n( |\$)" 2>/dev/null || true
    if ip netns list | grep -qw "fhs-$n"; then
      ip netns pids "fhs-$n" 2>/dev/null | xargs -r kill -9 2>/dev/null || true
      ip netns del "fhs-$n" 2>/dev/null || true
    fi
  done
  rm -rf /run/fhs
}
up() {
  down; mkdir -p /run/fhs
  for n in $NODES; do ip netns add "fhs-$n"; ip -n "fhs-$n" link set lo up; mkdir -p /run/fhs/$n; done
  i=0
  for l in $LINKS; do
    IFS=: read a ia b ib <<<"$l"; i=$((i+1))
    ip link add "fx$i" type veth peer name "fy$i"
    ip link set "fx$i" netns "fhs-$a"; ip -n "fhs-$a" link set "fx$i" name "$ia"
    ip link set "fy$i" netns "fhs-$b"; ip -n "fhs-$b" link set "fy$i" name "$ib"
  done
  echo netns > "$ROOT/.backend"
  # même ordre d'initialisation que Containerlab
  for n in sw1 r1 r2 srv dhcp h1 h2 atk mon; do
    FHS_BACKEND=netns "$ROOT/lab/nx" "$n" bash "$ROOT/lab/init/run.sh" "$n"
  done
}
"${1:-up}"
