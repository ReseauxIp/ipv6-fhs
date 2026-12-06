#!/usr/bin/env bash
# _test_l2.sh – test d'intégration de niveau 2, SANS pile IPv6 (fonctionne même
# avec ipv6.disable=1) : vrai pont de lab/init/sw1.sh (VLAN), vraies règles
# filter/fhs.nft et vrai démon filter/bindingd.py, trames injectées par scapy.
#   1. VLAN : trame étiquetée 99 injectée par atk -> rejetée ; VLAN 99 r1 -> r2 OK, invisible pour h1
#   2. RA Guard : RA de r2 (port fiable eth7) accepté ; RA de atk rejeté
#   3. Mobilité : h2 passe de eth4 à eth8, sa liaison suit, ses NA repassent
#   4. A3 (NA usurpant r1) toujours bloquée
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
PY="python3 -I $ROOT/measure/_l2io.py"
P=fhst; PASS=0; FAIL=0
ok()  { echo "  OK   $1"; PASS=$((PASS+1)); }
bad() { echo "  ÉCHEC $1"; FAIL=$((FAIL+1)); }
X() { local n=$1; shift; ip netns exec "$P-$n" "$@"; }
cleanup() { pkill -f "bindingd.py --log /tmp/$P" 2>/dev/null; for n in sw r1 dhcp h1 h2 atk mon r2; do ip netns pids $P-$n 2>/dev/null | xargs -r kill 2>/dev/null; ip netns del $P-$n 2>/dev/null; done; }
cleanup
for n in sw r1 dhcp h1 h2 atk mon r2; do ip netns add $P-$n; X $n ip link set lo up; done
i=0
for l in r1:eth1 dhcp:eth2 h1:eth3 h2:eth4 atk:eth5 mon:eth6 r2:eth7; do
  IFS=: read n p <<<"$l"; i=$((i+1))
  ip link add tx$i type veth peer name ty$i
  ip link set tx$i netns $P-$n; X $n ip link set tx$i name eth1; X $n ip link set eth1 up
  ip link set ty$i netns $P-sw; X sw ip link set ty$i name $p
done
# vrai script de sw1 (les sysctl IPv6 peuvent échouer ici : sans importance pour le niveau 2)
mkdir -p /tmp/$P; X sw env FHS_ROOT="$ROOT" NODE=sw1 RUN=/tmp/$P bash -c \
  'source lab/init/common.sh; s(){ sysctl -qw "$1" >/dev/null 2>&1 || true; }; source lab/init/sw1.sh' 2>/dev/null
VLAN=$(cat /tmp/$P/vlan 2>/dev/null)
if [ "$VLAN" = vlan ]; then ok "pont VLAN créé (vlan_filtering=1)"
else echo "  (noyau sans filtrage VLAN du pont : tests VLAN ignorés, LAN à plat)"; fi
X sw nft -f filter/fhs.nft
X sw env FHS_ROOT=/tmp/$P python3 filter/bindingd.py --log /tmp/$P/bindingd.jsonl >/tmp/$P/bindingd.out 2>&1 &
sleep 1.5
LP=""
listen() { # noeud marqueur : écoute 1,5 s sur eth1 du nœud, attend que la socket soit prête
  rm -f /tmp/$P/r.$1.$2
  X "$1" $PY listen eth1 1.5 "$2" /tmp/$P/r.$1.$2 > /tmp/$P/l.$1.$2 & LP="$LP $!"
  for _ in $(seq 50); do [ -e /tmp/$P/r.$1.$2 ] && break; sleep 0.1; done; }
waitl() { [ -n "$LP" ] && wait $LP; LP=""; }
got() { cat /tmp/$P/l.$1.$2; }

echo "1. VLAN"
if [ "$VLAN" = vlan ]; then
listen r1 hop; listen r2 hop; X atk $PY send eth1 tag99-from-atk hop
waitl
[ "$(got r1 hop)" = 0 ] && [ "$(cat /tmp/$P/l.r2.hop)" = 0 ] && ok "VLAN 99 injecté depuis un port d'accès : rejeté" || bad "saut de VLAN possible"
listen r2 v99; listen h1 v99; X r1 $PY send eth1 tag99-from-r1 v99
waitl
[ "$(cat /tmp/$P/l.r2.v99)" -ge 1 ] && ok "VLAN 99 r1 -> r2 (trunk) transmis" || bad "VLAN 99 r1 -> r2"
waitl
[ "$(cat /tmp/$P/l.h1.v99)" = 0 ] && ok "VLAN 99 invisible pour h1 (port d'accès VLAN 10)" || bad "VLAN 99 visible sur h1"
listen r1 v10; X h1 $PY send eth1 untagged-from-h1 v10
waitl
[ "$(got r1 v10)" -ge 1 ] && ok "VLAN 10 h1 -> r1 (natif non étiqueté) transmis" || bad "VLAN 10 h1 -> r1"
fi

echo "2. RA Guard avec deux routeurs"
listen h1 rar2; X r2 $PY send eth1 ra-from-r2 rar2
waitl
[ "$(got h1 rar2)" -ge 1 ] && ok "RA de r2 (port fiable eth7) reçu par h1" || bad "RA légitime de r2 bloqué"
listen h1 raatk; X atk $PY send eth1 ra-from-atk raatk
waitl
[ "$(got h1 raatk)" = 0 ] && ok "RA de atk bloqué" || bad "RA de atk non bloqué"

echo "3. Mobilité de h2 (eth4 -> eth8)"
X h2 $PY send eth1 dad-h2 d1; sleep 0.5
listen h1 na1; X h2 $PY send eth1 na-h2 na1
waitl
[ "$(got h1 na1)" -ge 1 ] && ok "NA de h2 sur eth4 accepté (liaison apprise)" || bad "NA de h2 sur eth4"
X sw ip link set eth4 down; X sw ip link set eth4 name eth8; X sw ip link set eth8 up
sleep 0.5
listen h1 na2; X h2 $PY send eth1 na-h2 na2
waitl
[ "$(got h1 na2)" = 0 ] && ok "1re NA de h2 sur eth8 bloquée (liaison encore sur eth4, déplacement déclenché)" || bad "NA accepté sans liaison"
X h2 $PY send eth1 dad-h2 d2; sleep 0.5
listen h1 na3; X h2 $PY send eth1 na-h2 na3
waitl
[ "$(got h1 na3)" -ge 1 ] && ok "liaison déplacée (ancien port absent) : NA suivante de h2 sur eth8 acceptée" || bad "liaison non déplacée"
grep -q '"BINDING_MOVE"' /tmp/$P/bindingd.jsonl && ok "événement BINDING_MOVE journalisé" || bad "pas de BINDING_MOVE"
X sw nft list set bridge fhs bindings | grep -q 'eth8' && ! X sw nft list set bridge fhs bindings | grep -q '"eth4"' \
  && ok "ensemble nft : liaison sur eth8, plus sur eth4" || bad "ensemble nft non mis à jour"

echo "4. A3 toujours bloquée"
listen h1 a3; X atk $PY send eth1 na-spoof-r1 a3
waitl
[ "$(got h1 a3)" = 0 ] && ok "NA usurpant r1 bloqué" || bad "A3 non bloquée"
X sw nft list counters table bridge fhs > /tmp/$P/counters.txt 2>/dev/null
[ -n "${KEEP:-}" ] || cleanup
echo "----"; echo "Résultat L2 : $PASS réussis, $FAIL échec(s)."; [ $FAIL -eq 0 ]
