#!/usr/bin/env bash
# infra_check.sh – vérifie la conception du LAN (S1) et le routage (S2) :
#   1. plan d'adressage : toutes les adresses globales sont dans 2001:db8:10::/48
#   2. VLAN de sw1 : 10 utilisateurs (accès), 99 gestion (trunk vers r1 et r2)
#   3. isolation : saut de VLAN refusé, VLAN 99 invisible et injoignable depuis h1
#   4. FRR / OSPFv3 : adjacence r1–r2, routes apprises, réseau labo joignable
# Écrit le compte rendu dans results/infra_check.txt
source "$(dirname "$0")/lib.sh"
mkdir -p "$ROOT/results"; exec > >(tee "$ROOT/results/infra_check.txt") 2>&1
echo "=== Infrastructure (S1 VLAN + plan /48, S2 FRR) – état $STATE – $(date '+%F %T') ==="

echo "1. Plan d'adressage /48 (2001:db8:10::/48)"
for n in r1 r2 sw1 srv dhcp h1 h2; do
  # eth0 = réseau de gestion Containerlab/Docker (fd00:fa::/64), hors du laboratoire : ignoré
  "$NX" $n ip -6 -o addr show scope global 2>/dev/null </dev/null | awk -v n=$n '$2 != "eth0" {print n, $2, $4}'
done > /tmp/fhs_addrs.$$
python3 - /tmp/fhs_addrs.$$ <<'PY'
import sys, ipaddress
site = ipaddress.ip_network("2001:db8:10::/48")
plan = {"2001:db8:10::/64": "bouclages des routeurs (/128)", "2001:db8:10:10::/64": "VLAN 10 utilisateurs",
        "2001:db8:10:20::/64": "segment serveurs", "2001:db8:10:40::/64": "réseau labo (derrière r2)",
        "2001:db8:10:99::/64": "VLAN 99 gestion et routage"}
bad = 0
for l in open(sys.argv[1]):
    n, ifc, a = l.split()
    ip = ipaddress.ip_interface(a)
    if ip.ip.is_link_local: continue
    sub = next((k for k in plan if ip.ip in ipaddress.ip_network(k)), None)
    ok = ip.ip in site
    bad += not ok
    print(f"         {n:5} {ifc:8} {str(ip):32} {'dans le /48' if ok else 'HORS /48'}  {plan.get(sub, '')}")
print("PLAN_OK" if bad == 0 else "PLAN_KO")
PY
python3 - /tmp/fhs_addrs.$$ >/dev/null <<'PY' && ok "toutes les adresses globales sont dans 2001:db8:10::/48" || bad "adresse hors du /48"
import sys, ipaddress
s = ipaddress.ip_network("2001:db8:10::/48")
sys.exit(any(ipaddress.ip_interface(l.split()[2]).ip not in s for l in open(sys.argv[1])))
PY
rm -f /tmp/fhs_addrs.$$

echo "2. VLAN de sw1"
MODE=$("$NX" sw1 cat /run/fhs/sw1/vlan 2>/dev/null </dev/null)
if [ "$MODE" = vlan ]; then
  ok "pont br0 avec filtrage VLAN (vlan_filtering=1)"
  "$NX" sw1 bridge vlan show </dev/null 2>/dev/null | sed 's/^/         | /'
  chk "eth3 (h1) : VLAN 10 accès (PVID, non étiqueté)" "\"$NX\" sw1 bridge vlan show dev eth3 | grep -q '10 PVID Egress Untagged'"
  chk "eth1 (r1) : trunk VLAN 10 natif + 99 étiqueté" "\"$NX\" sw1 bridge vlan show dev eth1 | grep -q ' 99'"
  chk "eth7 (r2) : trunk VLAN 10 natif + 99 étiqueté" "\"$NX\" sw1 bridge vlan show dev eth7 | grep -q ' 99'"
  chk "eth5 (atk) : pas de VLAN 99" "! \"$NX\" sw1 bridge vlan show dev eth5 | grep -q ' 99'"
else
  bad "filtrage VLAN indisponible (mode : ${MODE:-?}) – voir INSTALL-netns.md, section noyau"
fi

echo "3. Isolation du VLAN 99 de gestion"
chk "r1 joint l'interface de gestion de sw1 (2001:db8:10:99::10)" "\"$NX\" r1 ping -6 -c 2 -W 2 2001:db8:10:99::10"
chk "r2 joint l'interface de gestion de sw1" "\"$NX\" r2 ping -6 -c 2 -W 2 2001:db8:10:99::10"
a0=$("$NX" r1 nft -j list counter inet acl mgmt_drop 2>/dev/null </dev/null | grep -o '"packets": [0-9]*' | awk '{print $2}')
chk "h1 NE joint PAS la gestion de sw1 (ACL de r1)" "! \"$NX\" h1 ping -6 -c 2 -W 1 2001:db8:10:99::10"
a1=$("$NX" r1 nft -j list counter inet acl mgmt_drop 2>/dev/null </dev/null | grep -o '"packets": [0-9]*' | awk '{print $2}')
info "compteur ACL mgmt_drop de r1 : ${a0:-?} -> ${a1:-?}"
"$NX" h1 timeout 12 tcpdump -nei eth1 -c 50 'ip6 proto 89' 2>/dev/null </dev/null > "$ROOT/results/ospf_h1.txt"
n=$(grep -c . "$ROOT/results/ospf_h1.txt")
[ "$n" = 0 ] && ok "h1 ne reçoit aucun paquet OSPFv3 en 12 s (hello toutes les 2 s sur le VLAN 99)" \
  || { bad "h1 reçoit $n paquet(s) OSPFv3 :"; sed 's/^/         | /' "$ROOT/results/ospf_h1.txt"; }
if [ "$MODE" = vlan ]; then
  rm -f "$ROOT/results/.l2ready" "$ROOT/results/hop.n"
  "$NX" sw1 python3 "$R/measure/_l2io.py" listen br0.99 4 hop "$R/results/.l2ready" > "$ROOT/results/hop.n" 2>/dev/null </dev/null &
  LPID=$!; waitfor 15 "test -e \"$ROOT/results/.l2ready\""
  for _ in 1 2 3; do "$NX" atk python3 "$R/measure/_l2io.py" send eth1 tag99-from-atk hop </dev/null; done
  wait $LPID; h=$(cat "$ROOT/results/hop.n" 2>/dev/null); rm -f "$ROOT/results/.l2ready"
  [ "${h:-x}" = 0 ] && ok "saut de VLAN : 3 trames étiquetées 99 envoyées par atk, 0 reçue sur le VLAN 99" || bad "saut de VLAN : ${h:-?} trame(s) reçue(s)"
fi

echo "4. FRR / OSPFv3"
for n in r1 r2; do
  m=$("$NX" $n cat /run/fhs/$n/routing 2>/dev/null </dev/null)
  [ "$m" = frr ] && ok "$n : FRR actif (zebra + ospf6d)" || note "$n : routage ${m:-?} (FRR absent ? sudo apt install frr)"
done
if [ "$("$NX" r1 cat /run/fhs/r1/routing 2>/dev/null </dev/null)" = frr ]; then
  waitfor 30 "\"$NX\" r1 vtysh -N r1 -c 'show ipv6 ospf6 neighbor' | grep -q Full" \
    && ok "adjacence OSPFv3 r1–r2 à l'état Full (VLAN 99)" || bad "pas d'adjacence OSPFv3"
  "$NX" r1 vtysh -N r1 -c 'show ipv6 ospf6 neighbor' 2>/dev/null </dev/null | sed 's/^/         | /'
  waitfor 15 "\"$NX\" r1 ip -6 route show 2001:db8:10:40::/64 | grep -Eq 'ospf|proto 188'" \
    && ok "r1 a appris 2001:db8:10:40::/64 (labo) par OSPFv3" || bad "r1 n'a pas la route du labo"
  chk "r2 a appris 2001:db8:10:20::/64 (serveurs) par OSPFv3" "\"$NX\" r2 ip -6 route show 2001:db8:10:20::/64 | grep -Eq 'ospf|proto 188'"
  "$NX" r1 vtysh -N r1 -c 'show ipv6 route ospf6' 2>/dev/null </dev/null | grep -E '^O' | sed 's/^/         | /'
fi
chk "h1 joint le réseau labo 2001:db8:10:40::1 (h1 -> r1 -> r2)" "\"$NX\" h1 ping -6 -c 2 -W 2 2001:db8:10:40::1"
chk "r2 joint srv (2001:db8:10:20::10)" "\"$NX\" r2 ping -6 -c 2 -W 2 2001:db8:10:20::10"
echo "----"
echo "Bilan infrastructure : $PASS OK, $FAIL échec(s), $WARN note(s). Compte rendu : results/infra_check.txt"
[ $FAIL -eq 0 ]
