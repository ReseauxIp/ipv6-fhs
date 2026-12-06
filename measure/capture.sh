#!/usr/bin/env bash
# capture.sh – captures Wireshark de chaque attaque (planning S7).
#   sudo bash measure/capture.sh                 # états A, N et B, toutes les attaques
#   sudo bash measure/capture.sh "A B" "a1 a6"   # sous-ensemble
# Pour chaque (état, attaque), trois captures simultanées dans results/pcap/ :
#   <état>_<attaque>_miroir.pcap  mon:eth1 – copie de TOUT ce qui entre dans sw1 (avant filtrage)
#   <état>_<attaque>_h1.pcap      h1:eth1  – ce que la victime reçoit réellement (après filtrage)
#   <état>_<attaque>_r1.pcap      r1:eth1  – ce que le routeur reçoit (A5 vise r1)
# plus <état>_<attaque>_nft.json (compteurs nftables) et <état>_<attaque>_etat.txt
# (routes, voisins et DNS de h1 après l'attaque). « base » = aucun attaque : RS/RA,
# DAD, DHCPv6 et ping légitimes. État N = filtre naïf (seulement a1 et a6 par défaut).
# Puis : python3 measure/pcap_report.py results/pcap  -> wireshark_report.md
source "$(dirname "$0")/lib.sh"
STATES="${1:-A N B}"; ATTACKS="${2:-base a1 a2 a3 a4 a5 a6}"; DUR="${DUR:-8}"
P="$ROOT/results/pcap"; PN="$R/results/pcap"; mkdir -p "$P"
ORIG="$STATE"
P_SH="$ROOT/measure/probes.sh"

set_state() {
  case "$1" in
    A) sudo "$ROOT/filter/unprotect.sh" >/dev/null ;;
    N) sudo "$ROOT/filter/unprotect.sh" >/dev/null; sudo "$ROOT/filter/protect.sh" naive >/dev/null ;;
    B) sudo "$ROOT/filter/unprotect.sh" >/dev/null; sudo "$ROOT/filter/protect.sh" >/dev/null ;;
  esac
  sleep 6
}
reset_victim() {
  for h in h1 h2; do
    if [ "$1" = B ]; then "$NX" $h ip -6 neigh flush dev eth1 </dev/null 2>/dev/null
    else "$NX" $h sh -c 'ip -6 neigh flush dev eth1; ip link set eth1 down; ip link set eth1 up' </dev/null 2>/dev/null; fi
  done
  "$NX" r1 ip -6 neigh flush dev eth1 </dev/null 2>/dev/null
  "$NX" h1 rm -f /run/fhs/h1/dns.hist </dev/null 2>/dev/null
  sleep 5
}
cap_start() { # tag
  for spec in mon:miroir h1:h1 r1:r1; do
    n=${spec%%:*}; s=${spec#*:}
    "$NX" -d $n tcpdump -i eth1 -U -Z root -s 512 -c 60000 -w "$PN/$1_$s.pcap"
  done
  sleep 2
}
cap_stop() {
  for spec in mon:miroir h1:h1 r1:r1; do
    n=${spec%%:*}; s=${spec#*:}
    "$NX" $n pkill -INT -f "tcpdump .*$1_$s.pcap" </dev/null 2>/dev/null || true
  done
  sleep 1
}

for st in $STATES; do
  echo "=== État $st ==="
  set_state "$st"
  list="$ATTACKS"; [ "$st" = N ] && [ -z "${2:-}" ] && list="a1 a6"
  for a in $list; do
    tag="${st}_${a}"
    reset_victim "$st"
    "$NX" sw1 nft reset counters table bridge acct >/dev/null 2>&1 </dev/null
    "$NX" sw1 nft reset counters table bridge fhs  >/dev/null 2>&1 </dev/null
    cap_start "$tag"
    if [ "$a" = base ]; then
      # trafic de contrôle légitime : RS/RA, DAD, NS/NA, DHCPv6 Information-Request/Reply
      "$NX" h1 sh -c 'ip link set eth1 down; ip link set eth1 up' </dev/null
      sleep 10
      "$NX" h1 ping -6 -c 5 -i 0.2 -W 1 2001:db8:10:20::10 >/dev/null 2>&1 </dev/null
      "$NX" h2 ping -6 -c 5 -i 0.2 -W 1 2001:db8:10:10::1 >/dev/null 2>&1 </dev/null
    else
      "$NX" atk bash "$R/attacks/attack.sh" "$a" "$DUR" 1 </dev/null >/dev/null 2>&1 &
      apid=$!
      sleep 2; "$NX" h1 ping -6 -c 5 -i 0.3 -W 1 2001:db8:10:20::10 >/dev/null 2>&1 </dev/null
      wait $apid
      sleep 2
    fi
    cap_stop "$tag"
    "$NX" sw1 nft -j list counters table bridge fhs  2>/dev/null </dev/null > "$P/${tag}_nft.json"  || true
    "$NX" sw1 nft -j list counters table bridge acct 2>/dev/null </dev/null > "$P/${tag}_acct.json" || true
    {
      echo "# état $st, attaque $a, $(date '+%F %T')"
      echo "## routes par défaut de h1"; "$NX" h1 ip -6 route show default </dev/null
      echo "## voisins de h1"; "$NX" h1 ip -6 neigh show </dev/null
      echo "## DNS reçus par h1"; "$NX" h1 cat /run/fhs/h1/dns.hist </dev/null 2>/dev/null | tail -3
      echo "## taille du cache de voisins de r1"; "$NX" r1 ip -6 neigh show </dev/null | wc -l
      [ "$a" != base ] && echo "## attaque réussie (critère de probes.sh) : $(bash "$P_SH" success "$a")"
    } > "$P/${tag}_etat.txt" 2>&1
    printf '  %-8s miroir=%6s o  h1=%6s o  r1=%6s o  réussie=%s\n' "$tag" \
      "$(stat -c %s "$P/${tag}_miroir.pcap" 2>/dev/null)" "$(stat -c %s "$P/${tag}_h1.pcap" 2>/dev/null)" \
      "$(stat -c %s "$P/${tag}_r1.pcap" 2>/dev/null)" "$(grep -o 'réussie.*: [01]' "$P/${tag}_etat.txt" | tail -c 2)"
  done
done
echo "=== Retour à l'état $ORIG ==="
set_state "$ORIG"
[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER" "$P" 2>/dev/null
echo "Captures dans results/pcap/. Analyse : python3 measure/pcap_report.py results/pcap"
