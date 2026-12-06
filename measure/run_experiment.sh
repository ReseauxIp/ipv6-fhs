#!/usr/bin/env bash
# run_experiment.sh <état A|B> <attaque a1..a6> <essais>  (composant C6)
# Pour chaque essai : réinitialise l'état de la victime, lance l'attaque, mesure,
# et écrit une ligne dans results/<état>_<attaque>_<essai>.csv puis dans runs.csv.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NX="$ROOT/lab/nx"; P="$ROOT/measure/probes.sh"
STATE="$1"; ATK="$2"; TRIALS="${3:-10}"; DUR="${DUR:-20}"; K="${INTENSITY:-1}"
R=/lab; [ "$(cat "$ROOT/.backend" 2>/dev/null)" = netns ] && R="$ROOT"
OUT="$ROOT/results"; mkdir -p "$OUT"
RUNS="$OUT/runs.csv"
[ -f "$RUNS" ] || echo "state,attack,trial,success,blocked_rate,fp_rate,neigh_max,lat_p50,lat_p95,lat_p99,throughput,detect_delay,sent" > "$RUNS"

acct_reset() { "$NX" sw1 nft reset counters table bridge acct >/dev/null 2>&1; }
acct_get()   { "$NX" sw1 nft -j list table bridge acct 2>/dev/null \
  | python3 -c "import sys,json; d={c['counter']['name']:c['counter']['packets'] for c in json.load(sys.stdin)['nftables'] if 'counter' in c and 'name' in c.get('counter',{})}; print(d.get('in_atk',0),d.get('out_atk',0),d.get('in_legit',0),d.get('out_legit',0))"; }

reset_victim() {
  # purge le cache de voisins et les adresses parasites, redémarre l'interface
  # État A : on relance l'interface pour effacer préfixes/routes parasites.
  # État B : les attaques sont bloquées, on évite de relancer l'interface, car chaque
  # relance crée de nouvelles adresses aléatoires (RFC 7217/8981) qui rempliraient le
  # quota de liaisons de bindingd (artefact d'expérience, pas un comportement réel).
  for h in h1 h2; do
    if [ "$STATE" = A ]; then "$NX" $h sh -c 'ip -6 neigh flush dev eth1; ip link set eth1 down; ip link set eth1 up' </dev/null 2>/dev/null
    else "$NX" $h ip -6 neigh flush dev eth1 </dev/null 2>/dev/null; fi
  done
  "$NX" r1 ip -6 neigh flush dev eth1 2>/dev/null
  "$NX" h1 rm -f /run/fhs/h1/dns /run/fhs/h1/dns.hist </dev/null 2>/dev/null
  sleep 4   # SLAAC + RA + DHCPv6 se refont
}

# trafic légitime de référence (RS/NS/DHCPv6) généré par les deux postes au repos :
# redémarrage d'interface ci-dessus + un ping qui force la résolution de voisin
legit_traffic() { "$NX" h1 ping -6 -c 20 -i 0.05 -W 1 2001:db8:10:20::10 >/dev/null 2>&1; "$NX" h2 ping -6 -c 20 -i 0.05 -W 1 2001:db8:10:10::1 >/dev/null 2>&1; }

for t in $(seq 1 "$TRIALS"); do
  reset_victim
  acct_reset
  # fenêtre de trafic légitime AVANT l'attaque, pour mesurer les faux positifs
  legit_traffic
  # coût en performance mesuré AVANT l'attaque (référence sans attaque)
  lat=$(bash "$P" latency 200); read p50 p95 p99 <<<"$lat"
  thr=$(bash "$P" throughput 4)
  # lance l'attaque en tâche de fond et surveille le cache pendant A5
  "$NX" atk bash "$R/attacks/attack.sh" "$ATK" "$DUR" "$K" </dev/null >/dev/null 2>&1 &
  apid=$!
  nmax=0
  end=$(( $(date +%s) + DUR ))
  while [ "$(date +%s)" -lt "$end" ]; do
    c=$(bash "$P" neigh_count); [ "${c:-0}" -gt "$nmax" ] && nmax=$c
    legit_traffic   # le trafic légitime continue pendant l'attaque
    sleep 1
  done
  wait $apid 2>/dev/null
  sleep 1
  succ=$(bash "$P" success "$ATK")
  read ia oa il ol < <(acct_get)
  brate=$(python3 -c "print(round(1-($oa/$ia),4)) if $ia else print('')" 2>/dev/null)
  fp=$(python3 -c "print(round(1-($ol/$il),4)) if $il else print(0)" 2>/dev/null)
  # délai de détection : première alerte du bon type après le début de l'attaque
  dd=$(python3 "$ROOT/measure/detect_delay.py" "$OUT/alerts.jsonl" "$OUT/attacks.log" "$ATK" 2>/dev/null)
  line="$STATE,$ATK,$t,$succ,$brate,$fp,$nmax,${p50:-},${p95:-},${p99:-},${thr:-},${dd:-},$ia"
  echo "$line" >> "$RUNS"
  echo "$line" | tee "$OUT/${STATE}_${ATK}_${t}.csv" >/dev/null
  echo "[essai $t/$TRIALS] état=$STATE attaque=$ATK réussie=$succ blocage=$brate fp=$fp cache_max=$nmax détection=${dd:-NA}s"
done
