#!/usr/bin/env bash
# selftest.sh – tests hors ligne, sans réseau ni IPv6 actif. Vérifie :
#   1. syntaxe des trois jeux de règles nftables
#   2. chargement réel des règles et de l'ensemble bindings dans un netns jetable
#   3. construction des trames d'attaque A1..A6 (scapy)
#   4. détecteur C5 : alerte correcte sur un pcap synthétique de chaque attaque
#   5. démon de liaisons C3 : apprentissage, conflit, quota et mobilité (mode --dry-run)
#   6. intégration niveau 2 en netns : pont VLAN de sw1, fhs.nft, bindingd, mobilité
#   7. analyse d'IID (EUI-64 / opaque) utilisée par make check-addr (RFC 7217/8981)
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; cd "$ROOT"
PASS=0; FAIL=0
ok()   { echo "  OK   $1"; PASS=$((PASS+1)); }
bad()  { echo "  ÉCHEC $1"; FAIL=$((FAIL+1)); }

echo "1. Syntaxe nftables"
for f in filter/accounting.nft filter/fhs.nft filter/fhs-naive.nft; do
  nft -c -f "$f" >/dev/null 2>&1 && ok "$f" || bad "$f"
done

echo "2. Chargement dans un espace de noms jetable"
NS=fhs-selftest-$$
if ip netns add "$NS" 2>/dev/null; then
  ip netns exec "$NS" nft -f filter/accounting.nft 2>/dev/null && ok "acct chargé" || bad "acct"
  ip netns exec "$NS" nft -f filter/fhs.nft 2>/dev/null && ok "fhs chargé" || bad "fhs"
  ip netns exec "$NS" nft add element bridge fhs bindings \
     '{ 2001:db8:10:10::3 . 02:00:00:00:00:03 . "eth3" }' 2>/dev/null \
     && ok "ajout d'une liaison" || bad "ajout d'une liaison"
  ip netns del "$NS" 2>/dev/null
else
  echo "  (pas de droit netns : étape ignorée)"
fi

echo "3. Construction des trames d'attaque"
python3 -I measure/_test_attacks.py && ok "A1..A6 construites" || bad "trames d'attaque"

echo "4. Détecteur sur pcap synthétique"
python3 -I measure/_test_detector.py && ok "alertes correctes" || bad "détecteur"

echo "5. Démon de liaisons (logique)"
python3 -I measure/_test_bindingd.py && ok "apprentissage/conflit/quota" || bad "bindingd"

echo "6. Intégration niveau 2 (pont, filtre, liaisons, mobilité)"
if [ "$(id -u)" = 0 ] && ip netns add fhs-probe-$$ 2>/dev/null; then
  ip netns del fhs-probe-$$
  bash measure/_test_l2.sh 2>&1 | grep -v '^Terminated' | sed 's/^/  /'
  [ "${PIPESTATUS[0]}" = 0 ] && ok "intégration L2" || bad "intégration L2"
else
  echo "  (lancer en root – sudo make selftest – pour ce test)"
fi

echo "7. Analyse d'identifiant d'interface (RFC 7217 / 8981)"
python3 -I measure/_test_iid.py >/dev/null && ok "détection EUI-64 / opaque" || bad "analyse d'IID"

echo "----"
echo "Résultat : $PASS réussis, $FAIL échec(s)."
[ $FAIL -eq 0 ]
