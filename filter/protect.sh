#!/usr/bin/env bash
# Passe le laboratoire en état B (premier saut sécurisé) : C3 + C4 + C5.
# Usage : filter/protect.sh            (protection complète)
#         filter/protect.sh naive      (filtre naïf seul, contre-exemple pour A6)
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; NX="$ROOT/lab/nx"; R=/lab
[ "$(cat "$ROOT/.backend" 2>/dev/null)" = netns ] && R="$ROOT"
"$NX" sw1 sh -c 'nft delete table bridge fhs 2>/dev/null || true'
if [ "$1" = naive ]; then
  "$NX" sw1 nft -f "$R/filter/fhs-naive.nft"; echo N > "$ROOT/.state"; echo "état N (filtre naïf)"; exit 0
fi
# C3 – plan de données puis plan de contrôle
"$NX" sw1 nft -f "$R/filter/fhs.nft"
"$NX" -d sw1 python3 "$R/filter/bindingd.py"
# C5 – détection sur la copie miroir
"$NX" -d mon python3 "$R/detect/detector.py"
# C4 – durcissement du routeur et des postes (le changement de mode d'adressage
#      exige de relancer l'interface ; le DAD des nouvelles adresses est appris par bindingd)
sleep 1
"$NX" r1 sysctl -e -q -p "$R/harden/sysctl-r1.conf"
for h in h1 h2; do
  "$NX" $h sysctl -e -q -p "$R/harden/sysctl-hosts.conf"
  "$NX" $h sh -c 'ip link set eth1 down; ip link set eth1 up'
  # sysctl -e ignore sans erreur une clé absente du noyau : on vérifie la valeur lue
  m=$("$NX" $h sysctl -n net.ipv6.conf.eth1.addr_gen_mode 2>/dev/null </dev/null)
  t=$("$NX" $h sysctl -n net.ipv6.conf.eth1.use_tempaddr 2>/dev/null </dev/null)
  [ "$m" = 3 ] && [ "$t" = 2 ] || echo "ATTENTION : $h addr_gen_mode=${m:-?} use_tempaddr=${t:-?} (attendu 3 et 2) : RFC 7217/8981 non appliqués, voir make check-addr" >&2
done
echo B > "$ROOT/.state"; echo "état B : protections actives"
