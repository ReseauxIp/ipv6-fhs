#!/usr/bin/env bash
# demo.sh – démonstration d'une attaque neutralisée (planning S8).
#   sudo bash demo/demo.sh          # A1 faux RA (défaut, le plus visuel)
#   sudo bash demo/demo.sh a4       # A4 DHCPv6 pirate (faux DNS)
#   sudo bash demo/demo.sh a3       # A3 usurpation de r1 (NA)
#   sudo bash demo/demo.sh a6       # A6 RA caché derrière un en-tête d'extension
#   AUTO=1 sudo bash demo/demo.sh   # sans pause (enregistrement vidéo)
# Déroulé : état A -> attaque réussie -> migration état B -> même attaque neutralisée.
source "$(dirname "$0")/../measure/lib.sh"
ID="${1:-a1}"; DUR="${DUR:-10}"; P_SH="$ROOT/measure/probes.sh"
B="\033[1m"; G="\033[1;32m"; Rd="\033[1;31m"; Y="\033[1;33m"; Z="\033[0m"
step()  { echo; echo -e "${B}━━ $* ━━${Z}"; }
pause() { [ -n "${AUTO:-}" ] && { sleep 2; return; }; echo -ne "${Y}   [Entrée pour continuer]${Z}"; read -r _; }
show()  { echo -e "${B}\$ $1${Z}"; eval "$2" 2>/dev/null | sed 's/^/   /'; }

declare -A WHAT=( [a1]="faux routeur : atk annonce 2001:db8:dead::/64 et se déclare routeur par défaut (préférence haute)"
                  [a3]="usurpation de r1 : atk annonce que 2001:db8:10:10::1 et fe80::1 sont à sa MAC"
                  [a4]="serveur DHCPv6 pirate : atk répond aux postes avec le DNS 2001:db8:dead::53"
                  [a6]="faux RA caché derrière un en-tête Destination Options, ou fragmenté" )
declare -A EFFET=( [a1]="le trafic de h1 vers srv passe par l'attaquant"
                   [a3]="h1 envoie à l'attaquant le trafic destiné à r1"
                   [a4]="h1 utilise le DNS de l'attaquant"
                   [a6]="h1 accepte le faux routeur" )

victim() {   # ce que la victime h1 a appris
  case "$ID" in
    a1|a6) show "h1 : ip -6 route show default" "\"$NX\" h1 ip -6 route show default </dev/null"
           show "h1 : ip -6 route get 2001:db8:10:20::10   (chemin vers srv)" "\"$NX\" h1 ip -6 route get 2001:db8:10:20::10 </dev/null | head -1" ;;
    a3)    show "h1 : ip -6 neigh   (entrées de r1)" "\"$NX\" h1 ip -6 neigh show </dev/null | grep -E '^(2001:db8:10:10::1|fe80::1) '" ;;
    a4)    show "h1 : DNS reçus par DHCPv6" "\"$NX\" h1 tail -2 /run/fhs/h1/dns.hist </dev/null" ;;
    *)     show "h1 : routes" "\"$NX\" h1 ip -6 route show </dev/null" ;;
  esac
}
verdict() {  # affiche le verdict, renvoie 1 (réussie) ou 0 dans la variable V
  V=$(bash "$P_SH" success "$ID")
  if [ "$V" = 1 ]; then echo -e "   ${Rd}✘ ATTAQUE RÉUSSIE${Z} : ${EFFET[$ID]:-}"
  else echo -e "   ${G}✔ ATTAQUE NEUTRALISÉE${Z} : h1 n'a rien changé"; fi
}
reset_h1() {
  "$NX" h1 sh -c 'rm -f /run/fhs/h1/dns.hist; ip -6 neigh flush dev eth1; ip link set eth1 down; ip link set eth1 up' </dev/null
  sleep 8
}
attack() {
  "$NX" atk bash "$R/attacks/attack.sh" "$ID" "$DUR" 1 </dev/null >/dev/null 2>&1 & local apid=$!
  sleep $(( DUR > 6 ? 6 : DUR )); victim
  wait $apid
}

clear 2>/dev/null
echo -e "${B}Démonstration : sécurité du premier saut IPv6 – ${ID^^}${Z}"
echo "Attaque : ${WHAT[$ID]:-$ID}"

step "1/4  État A : LAN sans protection"
sudo "$ROOT/filter/unprotect.sh" >/dev/null; reset_h1
victim; pause

step "2/4  Attaque ${ID^^} en état A (${DUR} s)"
attack; verdict; SA=$V
pause

step "3/4  Migration vers l'état B : RA Guard, DHCPv6 Guard, inspection ND, durcissement, détection"
reset_h1
sudo "$ROOT/filter/protect.sh"; sleep 6
"$NX" sw1 nft reset counters table bridge fhs >/dev/null 2>&1 </dev/null
T0=$(now)
victim; pause

step "4/4  Même attaque ${ID^^} en état B (${DUR} s)"
attack; verdict; SB=$V
show "sw1 : compteurs du filtre (paquets rejetés)" \
  "\"$NX\" sw1 nft -j list counters table bridge fhs </dev/null | python3 -c \"import sys,json
for c in json.load(sys.stdin)['nftables']:
    c=c.get('counter')
    if c and c['packets']: print(f\\\"{c['name']:7} {c['packets']} paquets rejetés\\\")\""
show "mon : alertes du détecteur pendant l'attaque" "python3 -c \"
import json, collections
n = collections.Counter()
for l in open('$ROOT/results/alerts.jsonl'):
    d = json.loads(l)
    if d['ts'] >= $T0: n[(d['type'], d['mac'])] += 1
for (t, m), k in n.most_common(): print(f'{t:12} source {m}  ({k} alerte(s))')
\""

echo
echo -e "${B}Bilan${Z} : état A -> $( [ "$SA" = 1 ] && echo -e "${Rd}attaque réussie${Z}" || echo "attaque non réussie (relancer la démo)" )" \
        " ; état B -> $( [ "$SB" = 0 ] && echo -e "${G}attaque neutralisée${Z}" || echo -e "${Rd}attaque réussie${Z}" )"
