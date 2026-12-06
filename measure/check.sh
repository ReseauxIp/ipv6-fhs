#!/usr/bin/env bash
# Vérifie que le LAN est sain (5 contrôles). Code de sortie non nul si un échoue.
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; NX="$ROOT/lab/nx"; ok=0; ko=0
chk() { if eval "$2" >/dev/null 2>&1; then echo "  OK   $1"; ok=$((ok+1)); else echo "  ÉCHEC $1"; ko=$((ko+1)); fi; }
echo "Vérification du LAN (attendez ~15 s après make up) :"
chk "h1 a une adresse SLAAC globale" "\"$NX\" h1 ip -6 addr show dev eth1 scope global | grep -q 2001:db8:10:10:"
chk "route par défaut de h1 via fe80::1" "\"$NX\" h1 ip -6 route show default | grep -q 'via fe80::1'"
chk "h1 a reçu un DNS par DHCPv6" "\"$NX\" h1 test -s /run/fhs/h1/dns || \"$NX\" h1 cat /etc/resolv.conf | grep -q 2001:db8"
chk "h1 joint le serveur (2001:db8:10:20::10)" "\"$NX\" h1 ping -6 -c 2 -W 2 2001:db8:10:20::10"
chk "cache de h1 : r1 avec sa vraie MAC (…:01)" "\"$NX\" h1 ip -6 neigh | grep -i fe80::1 | grep -qi 02:00:00:00:00:01"
echo "Résultat : $ok OK, $ko échec(s)."; [ $ko -eq 0 ]
