#!/usr/bin/env python3
"""analyze.py [results/]  (composant C6)

Lit results/runs.csv, produit :
  - results/summary.csv      : moyennes et écarts-types par état et attaque
  - results/report_values.md : tableaux prêts à copier dans le rapport
  - results/figures/*.png    : graphes (si matplotlib est présent)
N'invente rien : une cellule sans mesure reste vide.
"""
import csv, os, statistics, sys

NUM = ["success", "blocked_rate", "fp_rate", "neigh_max", "lat_p50", "lat_p95",
       "lat_p99", "throughput", "detect_delay", "sent"]
ATTACKS = ["a1", "a2", "a3", "a4", "a5", "a6"]
NAMES = {"a1": "A1 faux RA", "a2": "A2 inondation RA", "a3": "A3 usurpation NA/NS",
         "a4": "A4 DHCPv6 pirate", "a5": "A5 saturation cache", "a6": "A6 contournement"}


def load(path):
    rows = []
    with open(path) as f:
        for r in csv.DictReader(f):
            for k in NUM:
                v = r.get(k, "")
                r[k] = float(v) if v not in ("", None) else None
            rows.append(r)
    return rows


def agg(rows, state, attack, field):
    vals = [r[field] for r in rows if r["state"] == state and r["attack"] == attack and r[field] is not None]
    if not vals:
        return None, None, 0
    m = statistics.mean(vals)
    sd = statistics.pstdev(vals) if len(vals) > 1 else 0.0
    return m, sd, len(vals)


def fmt(m, sd, pct=False, dec=1):
    if m is None:
        return "…"
    if pct:
        return f"{m*100:.0f} %"
    return f"{m:.{dec}f} ± {sd:.{dec}f}" if sd else f"{m:.{dec}f}"


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "results"
    runs = os.path.join(base, "runs.csv")
    if not os.path.exists(runs):
        print(f"{runs} absent : lancez d'abord make run.", file=sys.stderr)
        sys.exit(1)
    rows = load(runs)
    states = sorted({r["state"] for r in rows})

    with open(os.path.join(base, "summary.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["state", "attack", "field", "mean", "stdev", "n"])
        for st in states:
            for a in ATTACKS:
                for fld in NUM:
                    m, sd, n = agg(rows, st, a, fld)
                    if n:
                        w.writerow([st, a, fld, f"{m:.4f}", f"{sd:.4f}", n])

    # tableaux pour le rapport
    md = []
    md.append("## 7.1 Efficacité contre les attaques\n")
    md.append("| Attaque | Réussites A (/n) | Réussites B (/n) | Taux de blocage B |")
    md.append("|---|---|---|---|")
    for a in ATTACKS:
        ma, _, na = agg(rows, "A", a, "success")
        mb, _, nb = agg(rows, "B", a, "success")
        bl, _, _ = agg(rows, "B", a, "blocked_rate")
        sa = f"{ma*na:.0f}/{na}" if na else "…"
        sb = f"{mb*nb:.0f}/{nb}" if nb else "…"
        md.append(f"| {NAMES[a]} | {sa} | {sb} | {fmt(bl, 0, pct=True)} |")

    md.append("\n## 7.3 Faux positifs (état B, tous scénarios)\n")
    fp = [r["fp_rate"] for r in rows if r["state"] == "B" and r["fp_rate"] is not None]
    md.append(f"Taux de faux positifs moyen : **{statistics.mean(fp)*100:.1f} %** sur {len(fp)} essais." if fp else "Faux positifs : … (pas de mesure)")

    md.append("\n## 7.4 Coût en performance (sans attaque, h1 → srv)\n")
    md.append("| Mesure | État A | État B |")
    md.append("|---|---|---|")
    for fld, lab in [("lat_p50", "Latence p50 (ms)"), ("lat_p95", "Latence p95 (ms)"),
                     ("lat_p99", "Latence p99 (ms)"), ("throughput", "Débit (Mb/s)")]:
        ma, sda, _ = agg(rows, "A", "a1", fld)
        mb, sdb, _ = agg(rows, "B", "a1", fld)
        md.append(f"| {lab} | {fmt(ma, sda, dec=2)} | {fmt(mb, sdb, dec=2)} |")

    md.append("\n## 7.5 Délai de détection (état A, détecteur seul)\n")
    md.append("| Attaque | Délai médian (s) | n |")
    md.append("|---|---|---|")
    for a in ATTACKS:
        vals = [r["detect_delay"] for r in rows if r["attack"] == a and r["detect_delay"] is not None]
        if vals:
            md.append(f"| {NAMES[a]} | {statistics.median(vals):.2f} | {len(vals)} |")
        else:
            md.append(f"| {NAMES[a]} | … | 0 |")

    with open(os.path.join(base, "report_values.md"), "w") as f:
        f.write("\n".join(md) + "\n")
    print("\n".join(md))

    # graphes facultatifs
    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt
    except Exception:
        print("\n(matplotlib absent : graphes non générés)", file=sys.stderr)
        return
    fig_dir = os.path.join(base, "figures")
    os.makedirs(fig_dir, exist_ok=True)
    # succès A vs B
    xa = [agg(rows, "A", a, "success")[0] or 0 for a in ATTACKS]
    xb = [agg(rows, "B", a, "success")[0] or 0 for a in ATTACKS]
    x = list(range(len(ATTACKS)))
    fig, ax = plt.subplots(figsize=(7, 3.5))
    ax.bar([i - 0.2 for i in x], [v*100 for v in xa], 0.4, label="État A", color="#c62828")
    ax.bar([i + 0.2 for i in x], [v*100 for v in xb], 0.4, label="État B", color="#2e7d32")
    ax.set_xticks(x); ax.set_xticklabels([a.upper() for a in ATTACKS])
    ax.set_ylabel("Taux de réussite de l'attaque (%)"); ax.legend(); ax.set_ylim(0, 100)
    fig.tight_layout(); fig.savefig(os.path.join(fig_dir, "success_A_vs_B.png"), dpi=130)
    print(f"\nGraphes dans {fig_dir}/", file=sys.stderr)


if __name__ == "__main__":
    main()
