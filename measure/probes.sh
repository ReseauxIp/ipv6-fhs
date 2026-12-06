#!/usr/bin/env bash
# Mesures élémentaires sur les victimes, utilisées par run_experiment.sh.
# Chaque fonction écrit sur stdout une valeur simple.
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NX="$ROOT/lab/nx"

# Critère de réussite de chaque attaque (1 = réussie du point de vue de l'attaquant)
success() {
  local id="$1"
  case "$id" in
    a1|a6)   # route par défaut de h1 passant par un routeur autre que fe80::1
      "$NX" h1 ip -6 route show default 2>/dev/null | grep -vq 'via fe80::1 ' && \
      "$NX" h1 ip -6 route show default 2>/dev/null | grep -q 'via ' && echo 1 || echo 0 ;;
    a2)      # plus de 8 adresses globales OU routes parasites sur h1
      local n; n=$("$NX" h1 ip -6 addr show dev eth1 scope global 2>/dev/null | grep -c inet6)
      local r; r=$("$NX" h1 ip -6 route show 2>/dev/null | grep -c 'via ')
      [ "${n:-0}" -gt 8 ] || [ "${r:-0}" -gt 4 ] && echo 1 || echo 0 ;;
    a3)      # entrée de voisin de r1 (2001:db8:10:10::1) = MAC de atk dans le cache de h1
      "$NX" h1 ip -6 neigh show 2>/dev/null | grep -E '2001:db8:10:10::1|fe80::1' | grep -qi '02:00:00:00:00:05' && echo 1 || echo 0 ;;
    a4)      # DNS de atk (2001:db8:dead::53) dans le dernier bail de h1
      "$NX" h1 cat /run/fhs/h1/dns.hist 2>/dev/null | grep -q '2001:db8:dead::53' && echo 1 || echo 0 ;;
    a5)      # cache de voisins de r1 au plafond, OU résolution h1->srv perdue
      local c; c=$("$NX" r1 ip -6 neigh show 2>/dev/null | wc -l)
      local t; t=$("$NX" r1 cat /proc/sys/net/ipv6/neigh/default/gc_thresh3 2>/dev/null)
      [ "${c:-0}" -ge $(( ${t:-1024} * 9 / 10 )) ] && echo 1 || echo 0 ;;
    *) echo 0 ;;
  esac
}

neigh_count() { "$NX" r1 ip -6 neigh show 2>/dev/null | wc -l; }

# Latence : renvoie "p50 p95 p99" en ms sur N pings h1 -> srv
latency() {
  local n="${1:-200}"
  "$NX" h1 ping -6 -i 0.01 -c "$n" -W 1 2001:db8:10:20::10 2>/dev/null \
    | python3 -c "import sys,re
v=sorted(float(m.group(1)) for m in re.finditer(r'time=([0-9.]+)', sys.stdin.read()))
q=lambda p: v[min(len(v)-1,int(round(p*(len(v)-1))))]
print(f'{q(.5):.3f} {q(.95):.3f} {q(.99):.3f}' if v else '')"
}

# Débit iperf3 h1 -> srv en Mb/s (durée T)
throughput() {
  local t="${1:-5}"
  "$NX" h1 iperf3 -6 -c 2001:db8:10:20::10 -t "$t" -J 2>/dev/null \
    | python3 -c "import sys,json;
try: print(round(json.load(sys.stdin)['end']['sum_received']['bits_per_second']/1e6,2))
except Exception: print('')"
}

dns_of() { "$NX" h1 cat /run/fhs/h1/dns 2>/dev/null; }

"$@"
