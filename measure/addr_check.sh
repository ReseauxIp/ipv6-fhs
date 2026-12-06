#!/usr/bin/env bash
# addr_check.sh – vérifie le durcissement d'adressage des postes (C4, RFC 7217 / RFC 8981).
#   make check-addr          (à lancer en état B ; en état A, montre l'EUI-64 attendu)
# Pour h1 et h2 :
#   1. les sysctl sont réellement appliqués (protect.sh les charge avec sysctl -e,
#      qui ignore SANS ERREUR une clé absente du noyau : ce test le rattrape)
#   2. RFC 7217 : l'adresse stable n'est plus dérivée de la MAC (pas d'EUI-64),
#      lien local compris
#   3. RFC 7217 : l'adresse stable ne change pas quand l'interface est relancée
#   4. RFC 8981 : une adresse temporaire existe et sert de source vers srv
#   5. RFC 7217 : h1 et h2 n'ont pas le même IID (secret propre à chaque poste)
#   6. interaction avec l'inspection ND : bindingd a appris les nouvelles adresses
#      (sinon les NS/NA de ces adresses seraient rejetés = faux positifs)
# Écrit le compte rendu dans results/addr_<état>.txt
source "$(dirname "$0")/lib.sh"
mkdir -p "$ROOT/results"; OUTF="$ROOT/results/addr_${STATE}.txt"
exec > >(tee "$OUTF") 2>&1
IID="python3 -I $ROOT/measure/_iid.py"
declare -A MAC=( [h1]=02:00:00:00:00:03 [h2]=02:00:00:00:00:04 )
SRV=2001:db8:10:20::10
echo "=== Durcissement d'adressage RFC 7217 / RFC 8981 – état $STATE – $(date '+%F %T') ==="

addrs() { # noeud filtre... -> adresses (sans /64) de eth1
  local n=$1; shift
  "$NX" "$n" ip -6 addr show dev eth1 "$@" -tentative </dev/null 2>/dev/null | awk '/inet6/{print $2}' | cut -d/ -f1
}
temp_of()   { addrs "$1" scope global temporary | grep '^2001:db8:10:10:' | head -1; }
# adresse stable = adresse SLAAC globale qui n'est pas une temporaire
stable_of() {
  local t; t=$(addrs "$1" scope global temporary)
  addrs "$1" scope global | grep '^2001:db8:10:10:' | grep -vxF -e "${t:-@@}" | head -1
}
ll_of()     { addrs "$1" scope link | head -1; }
sys_of()    { "$NX" "$1" sysctl -n "net.ipv6.conf.eth1.$2" </dev/null 2>/dev/null; }

declare -A STABLE
for h in h1 h2; do
  echo "$h (MAC ${MAC[$h]})"
  gm=$(sys_of $h addr_gen_mode); ut=$(sys_of $h use_tempaddr)
  st=$(stable_of $h)
  tp=$(temp_of $h); ll=$(ll_of $h)
  info "addr_gen_mode=$gm use_tempaddr=$ut"
  info "lien local : ${ll:-aucune}  stable : ${st:-aucune}  temporaire : ${tp:-aucune}"
  STABLE[$h]="$st"
  if [ "$STATE" != B ]; then
    # état A (ou N) : on constate l'EUI-64, sans le compter comme un échec
    [ -n "$st" ] && $IID eui64 "$st" "${MAC[$h]}" && info "état $STATE : adresse EUI-64 (MAC lisible dans l'adresse), comme attendu"
    [ -z "$tp" ] && info "état $STATE : aucune adresse temporaire, comme attendu"
    continue
  fi
  [ "$gm" = 3 ] && ok "$h : addr_gen_mode = 3 (RFC 7217, secret tiré par le noyau)" || bad "$h : addr_gen_mode = ${gm:-absent} au lieu de 3 (clé absente du noyau ?)"
  [ "$ut" = 2 ] && ok "$h : use_tempaddr = 2 (RFC 8981, temporaires préférées)"     || bad "$h : use_tempaddr = ${ut:-absent} au lieu de 2"
  if [ -z "$st" ]; then bad "$h : aucune adresse globale stable"; continue; fi
  $IID eui64 "$st" "${MAC[$h]}" && bad "$h : adresse stable encore en EUI-64 ($st)" || ok "$h : adresse stable opaque, la MAC n'y apparaît plus"
  [ -n "$ll" ] && { $IID eui64 "$ll" "${MAC[$h]}" && bad "$h : lien local encore en EUI-64 ($ll)" || ok "$h : lien local opaque"; }
  [ -n "$tp" ] && ok "$h : adresse temporaire présente" || bad "$h : aucune adresse temporaire"
  src=$("$NX" $h ip -6 route get $SRV </dev/null 2>/dev/null | grep -o 'src [^ ]*' | awk '{print $2}')
  info "adresse source choisie vers srv : ${src:-?}"
  [ -n "$tp" ] && [ "$src" = "$tp" ] && ok "$h : la temporaire sert de source vers srv (RFC 8981)" || bad "$h : source vers srv = ${src:-?}, pas la temporaire"
done

if [ "$STATE" = B ]; then
  echo "Stabilité (RFC 7217) : relance de eth1 sur h2"
  T0=$(now)
  "$NX" h2 sh -c 'ip link set eth1 down; sleep 1; ip link set eth1 up' </dev/null
  waitfor 20 "[ -n \"\$(stable_of h2)\" ] && [ -n \"\$(temp_of h2)\" ]"
  st2=$(stable_of h2); tp2=$(temp_of h2)
  info "avant : ${STABLE[h2]}  après : ${st2:-aucune}"
  [ -n "$st2" ] && [ "$st2" = "${STABLE[h2]}" ] && ok "h2 : même adresse stable après relance (stable par préfixe)" || bad "h2 : l'adresse stable a changé"
  info "nouvelle temporaire de h2 : ${tp2:-aucune} (une relance en crée une nouvelle)"
  [ -n "${STABLE[h1]}" ] && [ -n "${STABLE[h2]}" ] && \
    { [ "$($IID iid "${STABLE[h1]}")" != "$($IID iid "${STABLE[h2]}")" ] && ok "h1 et h2 ont des IID différents" || bad "h1 et h2 ont le même IID"; }

  echo "Inspection ND : liaisons apprises par bindingd"
  sleep 2
  SET=$("$NX" sw1 nft list set bridge fhs bindings </dev/null 2>/dev/null)
  for a in "${STABLE[h1]}" "$(temp_of h1)" "$st2" "$tp2"; do
    [ -z "$a" ] && continue
    echo "$SET" | grep -q "$a " && ok "liaison présente pour $a" || bad "pas de liaison pour $a : ses NS/NA seront rejetés"
  done
  n=$(events "$ROOT/results/bindingd.jsonl" "$T0" "d['type']=='BINDING_QUOTA'")
  [ "$n" = 0 ] && ok "bindingd : aucun refus de quota" \
    || bad "bindingd : $n refus de quota (trop de temporaires accumulées : make unprotect && make protect)"
  for c in ndi_ns ndi_na; do info "compteur $c : $(ctr fhs $c)"; done
fi
echo "----"
echo "Bilan adressage (état $STATE) : $PASS OK, $FAIL échec(s). Compte rendu : results/addr_${STATE}.txt"
[ $FAIL -eq 0 ]
