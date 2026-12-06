#!/usr/bin/env bash
# nonreg.sh – tests de non-régression (planning S6). À lancer en état B
# (make protect), mais fonctionne aussi en état A pour comparer.
#   1. RA légitimes de r1 toujours acceptés (durée de vie rafraîchie, compteur rag nul)
#   2. SLAAC + DHCPv6 après rebranchement d'un poste (h2)
#   3. Multi-routeurs : r2 (port fiable eth7) annonce aussi le préfixe ; bascule
#      vers r2 quand r1 cesse d'annoncer ; aucun blocage ni alerte pour r2
#   4. Mobilité : h2 passe du port eth4 au port eth8 et retrouve la connectivité
#   5. Faux positifs sur toute la durée du test
# Écrit le compte rendu dans results/nonreg_<état>.txt
source "$(dirname "$0")/lib.sh"
mkdir -p "$ROOT/results"; OUTF="$ROOT/results/nonreg_${STATE}.txt"
exec > >(tee "$OUTF") 2>&1
echo "=== Tests de non-régression – état $STATE – $(date '+%F %T') ==="
"$NX" sw1 nft reset counters table bridge acct >/dev/null 2>&1 </dev/null
"$NX" sw1 nft reset counters table bridge fhs  >/dev/null 2>&1 </dev/null
T0=$(now)

echo "1. RA légitimes de r1"
chk "h1 a une route par défaut via fe80::1" "defroutes h1 | grep -q 'via fe80::1 '"
e1=$(defroutes h1 | grep 'via fe80::1 ' | grep -o 'expires [0-9]*' | awk '{print $2}' | head -1)
info "durée de vie restante avant attente : ${e1:-?} s ; attente de 12 s (MaxRtrAdvInterval = 10 s)"
sleep 12
e2=$(defroutes h1 | grep 'via fe80::1 ' | grep -o 'expires [0-9]*' | awk '{print $2}' | head -1)
info "durée de vie restante après attente : ${e2:-?} s"
[ -n "$e2" ] && [ "$e2" -ge 1785 ] && ok "la route a été rafraîchie par un nouveau RA de r1 (≥ 1785 s)" || bad "route non rafraîchie : RA de r1 bloqués ?"
[ "$STATE" = B ] && { [ "$(ctr fhs rag)" = 0 ] && ok "RA Guard : 0 RA bloqué (r1 est sur un port fiable)" || bad "RA Guard a bloqué $(ctr fhs rag) RA"; }

echo "2. SLAAC + DHCPv6 après rebranchement de h2"
"$NX" h2 sh -c 'rm -f /run/fhs/h2/dns; ip link set eth1 down; sleep 1; ip link set eth1 up' </dev/null
waitfor 20 "\"$NX\" h2 ip -6 addr show dev eth1 scope global -tentative | grep -q 2001:db8:10:10:" \
  && ok "h2 a reformé une adresse SLAAC" || bad "h2 sans adresse SLAAC"
waitfor 20 "\"$NX\" h2 test -s /run/fhs/h2/dns" && ok "h2 a reçu le DNS par DHCPv6 ($("$NX" h2 cat /run/fhs/h2/dns </dev/null))" || bad "h2 sans DNS DHCPv6"
chk "h2 joint srv (2001:db8:10:20::10)" "\"$NX\" h2 ping -6 -c 3 -W 2 2001:db8:10:20::10"

echo "3. Multi-routeurs (r2 sur le port fiable eth7)"
ROUTING=$("$NX" r1 cat /run/fhs/r1/routing 2>/dev/null </dev/null)
info "routage r1 : ${ROUTING:-inconnu} ; routage r2 : $("$NX" r2 cat /run/fhs/r2/routing 2>/dev/null </dev/null)"
T3=$(now)
radvd_start r2
waitfor 20 "defroutes h1 | grep -q 'fe80::2'" && ok "h1 a appris r2 comme second routeur par défaut" || bad "RA de r2 non reçus par h1"
defroutes h1 | sed 's/^/         | /'
chk "h1 joint srv avec deux routeurs" "\"$NX\" h1 ping -6 -c 3 -W 2 2001:db8:10:20::10"
chk "h1 joint le réseau labo de r2 (2001:db8:10:40::1, route OSPFv3 sur r1)" "\"$NX\" h1 ping -6 -c 3 -W 2 2001:db8:10:40::1"
if [ "$STATE" = B ]; then
  [ "$(ctr fhs rag)" = 0 ] && ok "RA Guard : 0 RA légitime bloqué avec deux routeurs" || bad "RA Guard a bloqué $(ctr fhs rag) RA"
  n=$(events "$ROOT/results/bindingd.jsonl" "$T3" "d['type']=='BINDING_CONFLICT'")
  [ "$n" = 0 ] && ok "bindingd : aucun conflit de liaison" || bad "bindingd : $n conflit(s)"
  n=$(events "$ROOT/results/alerts.jsonl" "$T3" "d.get('mac')=='02:00:00:00:00:07' or d['type'] in ('ROGUE_RA','NDP_SPOOF')")
  [ "$n" = 0 ] && ok "détecteur : aucune alerte pour r2" || bad "détecteur : $n alerte(s) pour r2"
fi
echo "   bascule : r1 cesse d'annoncer (arrêt de radvd -> dernier RA de durée de vie 0)"
radvd_stop r1
waitfor 15 "! defroutes h1 | grep -q 'via fe80::1 '" && ok "h1 a retiré r1 de ses routeurs par défaut" || bad "h1 garde r1"
via=$("$NX" h1 ip -6 route get 2001:db8:10:20::10 2>/dev/null </dev/null | grep -o 'via [^ ]*')
info "h1 -> srv : $via"
chk "h1 joint srv via r2 (h1 -> r2 -> OSPFv3 -> r1 -> srv)" "\"$NX\" h1 ping -6 -c 3 -W 2 2001:db8:10:20::10"
echo "   retour à la situation nominale"
radvd_start r1; radvd_stop r2
waitfor 25 "defroutes h1 | grep -q 'via fe80::1 ' && ! defroutes h1 | grep -q 'fe80::2'" \
  && ok "h1 : de nouveau r1 seul" || bad "retour nominal incomplet : $(defroutes h1 | tr '\n' ' ')"

echo "4. Mobilité : h2 passe du port eth4 au port eth8"
acct_before=$(nft_counters acct); ndi_before=$(( $(ctr fhs ndi_ns || echo 0) + $(ctr fhs ndi_na || echo 0) ))
T4=$(now)
move_port() { "$NX" sw1 sh -c "ip link set $1 down; ip link set $1 name $2; ip link set $2 up" </dev/null; }
move_port eth4 eth8
"$NX" sw1 bridge vlan show dev eth8 2>/dev/null </dev/null | grep -q ' 10' && info "VLAN de eth8 : 10 (suivi du port)"
waitfor 20 "\"$NX\" h2 ping -6 -c 1 -W 1 2001:db8:10:10::1" && ok "h2 (désormais sur eth8) joint r1" || bad "h2 sans connectivité après déplacement"
chk "h2 joint srv depuis eth8" "\"$NX\" h2 ping -6 -c 3 -W 2 2001:db8:10:20::10"
chk "h1 joint h2 après déplacement" "\"$NX\" h1 ping -6 -c 3 -W 2 \$(\"$NX\" h2 ip -6 addr show dev eth1 scope global -tentative | awk '/inet6/{print \$2}' | cut -d/ -f1 | head -1)"
if [ "$STATE" = B ]; then
  n=$(events "$ROOT/results/bindingd.jsonl" "$T4" "d['type']=='BINDING_MOVE' and d.get('port')=='eth8'")
  [ "$n" -gt 0 ] && ok "bindingd : $n liaison(s) de h2 déplacée(s) vers eth8" || bad "bindingd : aucune liaison déplacée"
  "$NX" sw1 nft list set bridge fhs bindings 2>/dev/null </dev/null | grep -q '"eth8"' && ok "ensemble nft bindings mis à jour (eth8)" || bad "ensemble nft non mis à jour"
  ndi_after=$(( $(ctr fhs ndi_ns || echo 0) + $(ctr fhs ndi_na || echo 0) ))
  info "trames ND de h2 rejetées pendant le déplacement : $((ndi_after - ndi_before)) (avant mise à jour de la liaison)"
fi
echo "   retour de h2 sur eth4"
move_port eth8 eth4
waitfor 20 "\"$NX\" h2 ping -6 -c 1 -W 1 2001:db8:10:10::1" && ok "h2 de retour sur eth4 joint r1" || bad "h2 sans connectivité après retour"

echo "5. Faux positifs (trafic légitime de h1, h2 sur toute la durée)"
fp() { echo "$1" | tr ' ' '\n' | awk -F= '{v[$1]=$2} END{ if (v["in_legit"]>0) printf "%d %d %.2f", v["in_legit"], v["out_legit"], 100*(1-v["out_legit"]/v["in_legit"]); else print "0 0 0.00"}'; }
read il ol p <<<"$(fp "$acct_before")"
info "tests 1 à 3 : $il trames de contrôle légitimes, $ol transmises -> faux positifs $p %"
[ "$il" -gt 0 ] && [ "$il" = "$ol" ] && ok "0 % de faux positifs (RA légitimes, SLAAC, DHCPv6, multi-routeurs)" || bad "faux positifs $p % sur les tests 1 à 3"
read il2 ol2 p2 <<<"$(fp "$(nft_counters acct)")"
info "avec la mobilité : $il2 trames, $ol2 transmises -> $p2 % (rejets transitoires au changement de port)"
[ "$STATE" = B ] && info "compteurs fhs : $(nft_counters fhs)"
echo "----"
echo "Bilan non-régression (état $STATE) : $PASS OK, $FAIL échec(s). Compte rendu : results/nonreg_${STATE}.txt"
[ $FAIL -eq 0 ]
