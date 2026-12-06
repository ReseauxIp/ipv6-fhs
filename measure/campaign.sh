#!/usr/bin/env bash
# Campagne complète (figure 2) : état A (attaques), migration, état B (rejeu), analyse.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; N="${1:-10}"
cd "$ROOT"
echo "=== État A : attaques sans protection ($N essais chacune) ==="
sudo ./filter/unprotect.sh 2>/dev/null || true
mkdir -p results/old && mv results/*.csv results/*.jsonl results/attacks.log results/old/ 2>/dev/null || true
# Délai optionnel du serveur DHCPv6 légitime (serveur derrière un relais), en ms.
# 0 = aucun délai. Ex. : DHCP_DELAY_MS=50 make run
if [ "${DHCP_DELAY_MS:-0}" -gt 0 ]; then
  ./lab/nx dhcp tc qdisc replace dev eth1 root netem delay "${DHCP_DELAY_MS}ms" </dev/null
else
  ./lab/nx dhcp tc qdisc del dev eth1 root </dev/null 2>/dev/null || true
fi
# détecteur seul en état A (mesure du délai de détection)
./lab/nx -d mon python3 /lab/detect/detector.py
for a in a1 a2 a3 a4 a5 a6; do bash measure/run_experiment.sh A "$a" "$N"; done
echo "=== Migration vers l'état B ==="
./lab/nx mon pkill -f detector.py </dev/null || true
sudo ./filter/protect.sh
for a in a1 a2 a3 a4 a5 a6; do bash measure/run_experiment.sh B "$a" "$N"; done
echo "=== Analyse ==="
python3 measure/analyze.py results/
