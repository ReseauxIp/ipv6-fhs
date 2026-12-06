# lib.sh – fonctions communes aux scripts de test S1/S2/S6/S7/S8 (à sourcer)
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NX="$ROOT/lab/nx"
R=/lab; [ "$(cat "$ROOT/.backend" 2>/dev/null)" = netns ] && R="$ROOT"
STATE="$(cat "$ROOT/.state" 2>/dev/null || echo A)"
PASS=0; FAIL=0; WARN=0
ok()   { echo "  OK     $1"; PASS=$((PASS+1)); }
bad()  { echo "  ÉCHEC  $1"; FAIL=$((FAIL+1)); }
info() { echo "         $1"; }
note() { echo "  NOTE   $1"; WARN=$((WARN+1)); }
chk()  { if eval "$2" >/dev/null 2>&1; then ok "$1"; else bad "$1"; fi; }
# attend jusqu'à $1 secondes que la commande $2 réussisse
waitfor() { local t=$1; shift; for _ in $(seq 1 "$t"); do eval "$*" >/dev/null 2>&1 && return 0; sleep 1; done; return 1; }
now() { date +%s.%N; }
# compteurs nommés d'une table nft de sw1 : fhs_counters fhs|acct -> "nom=paquets ..."
nft_counters() {
  "$NX" sw1 nft -j list counters table bridge "$1" 2>/dev/null </dev/null | python3 -c "
import sys, json
try: d = json.load(sys.stdin)['nftables']
except Exception: d = []
print(' '.join(f\"{c['counter']['name']}={c['counter']['packets']}\" for c in d if 'counter' in c))"
}
ctr() { # ctr <table> <nom> -> valeur
  nft_counters "$1" | tr ' ' '\n' | awk -F= -v n="$2" '$1==n{print $2}' | head -1
}
# événements JSON postérieurs à t0 : events <fichier> <t0> <filtre python sur d>
events() {
  python3 - "$1" "$2" "$3" <<'PY'
import sys, json
f, t0, cond = sys.argv[1], float(sys.argv[2]), sys.argv[3]
n = 0
try:
    for l in open(f):
        try: d = json.loads(l)
        except Exception: continue
        if d.get("ts", 0) >= t0 and eval(cond, {}, {"d": d}): n += 1
except FileNotFoundError: pass
print(n)
PY
}
radvd_start() { # noeud
  "$NX" "$1" radvd -C "$R/lab/configs/$1/radvd.conf" -p "/run/fhs/$1/radvd.pid" -m logfile -l "/run/fhs/$1/radvd.log" </dev/null
}
radvd_stop() {  # noeud – radvd envoie un dernier RA de durée de vie 0 en s'arrêtant
  "$NX" "$1" sh -c "kill \$(cat /run/fhs/$1/radvd.pid) 2>/dev/null; sleep 1; rm -f /run/fhs/$1/radvd.pid" </dev/null
}
defroutes() { "$NX" "${1:-h1}" ip -6 route show default 2>/dev/null </dev/null; }
