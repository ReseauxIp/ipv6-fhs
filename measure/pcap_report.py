#!/usr/bin/env python3
"""pcap_report.py [results/pcap]  – analyse des captures Wireshark (planning S7).

Lit les fichiers produits par measure/capture.sh et écrit :
  results/pcap/wireshark_report.md     tableaux + dissections, prêts pour le rapport
  results/pcap/wireshark_summary.csv   une ligne par (état, attaque)
  results/pcap/figures/capture_blocage.png   (si matplotlib est présent)
Pour chaque attaque : trames de l'attaquant vues sur le miroir (avant filtrage),
trames reçues par h1 et par r1 (après filtrage), compteurs nftables, dissection
de la première trame malveillante (champs RA / NA / DHCPv6, chaîne d'en-têtes
d'extension, fragments) et, si tshark est installé, son extrait « tshark -V ».
N'invente rien : une capture absente donne une ligne vide.
"""
import collections, csv, glob, json, os, shutil, subprocess, sys, warnings
warnings.filterwarnings("ignore")

from scapy.utils import PcapReader
from scapy.layers.l2 import Ether
from scapy.layers.inet import UDP
from scapy.layers.inet6 import (IPv6, IPv6ExtHdrFragment, IPv6ExtHdrDestOpt, IPv6ExtHdrHopByHop,
                                IPv6ExtHdrRouting, ICMPv6ND_RA, ICMPv6ND_RS, ICMPv6ND_NS, ICMPv6ND_NA,
                                ICMPv6ND_Redirect, ICMPv6NDOptPrefixInfo, ICMPv6NDOptRouteInfo,
                                ICMPv6NDOptDstLLAddr, ICMPv6NDOptSrcLLAddr, ICMPv6EchoRequest, ICMPv6EchoReply)
from scapy.layers.dhcp6 import DHCP6, DHCP6OptDNSServers, DHCP6OptDNSDomains

LEGIT = {"02:00:00:00:00:01": "r1", "02:00:00:00:00:02": "dhcp", "02:00:00:00:00:03": "h1",
         "02:00:00:00:00:04": "h2", "02:00:00:00:00:07": "r2", "02:00:00:00:00:fe": "sw1"}
ATTACKS = ["base", "a1", "a2", "a3", "a4", "a5", "a6"]
NAMES = {"base": "Trafic légitime (sans attaque)", "a1": "A1 faux RA", "a2": "A2 inondation de RA",
         "a3": "A3 usurpation NA", "a4": "A4 DHCPv6 pirate", "a5": "A5 saturation du cache",
         "a6": "A6 contournement (en-têtes d'extension, fragments)"}
STATES = {"A": "A (sans protection)", "N": "N (filtre naïf)", "B": "B (protections actives)"}
WS_FILTER = {
    "base": "icmpv6.type in {133 134 135 136} || dhcpv6",
    "a1": "icmpv6.type == 134 && eth.src == 02:00:00:00:00:05",
    "a2": "icmpv6.type == 134 && !(eth.src in {02:00:00:00:00:01 02:00:00:00:00:07})",
    "a3": "icmpv6.type == 136 && eth.src == 02:00:00:00:00:05",
    "a4": "dhcpv6 && udp.srcport == 547 && eth.src == 02:00:00:00:00:05",
    "a5": "icmpv6.type == 135 && eth.dst == 02:00:00:00:00:01 && !(eth.src in {02:00:00:00:00:03 02:00:00:00:00:04})",
    "a6": "ipv6.nxt == 60 || ipv6.nxt == 44",
}
DHCP_TYPES = {1: "Solicit", 2: "Advertise", 3: "Request", 7: "Reply", 11: "Information-Request"}


def kind(p):
    """Catégorie lisible d'une trame."""
    if not p.haslayer(IPv6):
        return "non-IPv6"
    if p.haslayer(IPv6ExtHdrFragment) and not any(p.haslayer(L) for L in (ICMPv6ND_RA, ICMPv6ND_NS, ICMPv6ND_NA)):
        return "Fragment"
    for L, n in ((ICMPv6ND_RA, "RA"), (ICMPv6ND_RS, "RS"), (ICMPv6ND_NS, "NS"), (ICMPv6ND_NA, "NA"),
                 (ICMPv6ND_Redirect, "Redirect"), (ICMPv6EchoRequest, "Echo"), (ICMPv6EchoReply, "Echo")):
        if p.haslayer(L):
            return n
    if p.haslayer(UDP) and 546 in (p[UDP].sport, p[UDP].dport):
        try:
            return "DHCPv6 " + DHCP_TYPES.get(bytes(p[UDP].payload)[0], str(bytes(p[UDP].payload)[0]))
        except IndexError:
            return "DHCPv6"
    if p[IPv6].nh == 89:
        return "OSPFv3"
    if p[IPv6].nh == 0 or p.haslayer(IPv6ExtHdrHopByHop):
        return "MLD/HBH"
    return "autre"


def exthdr_chain(p):
    chain, l = [], p[IPv6].payload
    names = {IPv6ExtHdrHopByHop: "Hop-by-Hop (0)", IPv6ExtHdrDestOpt: "Destination Options (60)",
             IPv6ExtHdrRouting: "Routing (43)", IPv6ExtHdrFragment: "Fragment (44)"}
    while l is not None and type(l) in names:
        chain.append(names[type(l)]); l = l.payload
    return chain


def is_attack(p):
    return Ether in p and p[Ether].src.lower() not in LEGIT


def load(path):
    if not os.path.exists(path):
        return None
    try:
        return [(i + 1, p) for i, p in enumerate(PcapReader(path))]
    except Exception:
        return []


def nft(path):
    try:
        d = json.load(open(path))["nftables"]
        return {c["counter"]["name"]: c["counter"]["packets"] for c in d if "counter" in c}
    except Exception:
        return {}


def dissect(p):
    """Champs utiles de la trame, en lignes de texte."""
    out = [f"Ethernet : {p[Ether].src} -> {p[Ether].dst}"]
    if IPv6 in p:
        ip = p[IPv6]
        out.append(f"IPv6     : {ip.src} -> {ip.dst}, hop limit {ip.hlim}, en-tête suivant {ip.nh}")
        ch = exthdr_chain(p)
        if ch:
            out.append("Chaîne   : IPv6 -> " + " -> ".join(ch) + " -> " + ("ICMPv6" if p.haslayer(ICMPv6ND_RA) else "…"))
    if IPv6ExtHdrFragment in p:
        f = p[IPv6ExtHdrFragment]
        out.append(f"Fragment : id 0x{f.id:x}, décalage {f.offset * 8} octets, M={f.m}")
    if ICMPv6ND_RA in p:
        ra = p[ICMPv6ND_RA]
        out.append(f"RA       : préférence {['moyenne','haute','réservée','basse'][ra.prf]}, durée de vie routeur {ra.routerlifetime} s, M={ra.M} O={ra.O}")
        q = p
        while q.haslayer(ICMPv6NDOptPrefixInfo):
            o = q[ICMPv6NDOptPrefixInfo]
            out.append(f"  préfixe {o.prefix}/{o.prefixlen} L={o.L} A={o.A} valide {o.validlifetime} s")
            q = o.payload
        if p.haslayer(ICMPv6NDOptRouteInfo):
            o = p[ICMPv6NDOptRouteInfo]; out.append(f"  route {o.prefix}/{o.plen}, préférence {o.prf}")
        if p.haslayer(ICMPv6NDOptSrcLLAddr):
            out.append(f"  adresse de lien source {p[ICMPv6NDOptSrcLLAddr].lladdr}")
    if ICMPv6ND_NA in p:
        na = p[ICMPv6ND_NA]
        out.append(f"NA       : cible {na.tgt}, R={na.R} S={na.S} O={na.O}")
        if p.haslayer(ICMPv6NDOptDstLLAddr):
            out.append(f"  adresse de lien cible {p[ICMPv6NDOptDstLLAddr].lladdr}")
    if ICMPv6ND_NS in p:
        ns = p[ICMPv6ND_NS]
        out.append(f"NS       : cible {ns.tgt}")
    if p.haslayer(UDP) and 547 in (p[UDP].sport, p[UDP].dport):
        out.append(f"DHCPv6   : {kind(p)}, ports {p[UDP].sport} -> {p[UDP].dport}")
        if p.haslayer(DHCP6OptDNSServers):
            out.append(f"  serveurs DNS {', '.join(p[DHCP6OptDNSServers].dnsservers)}")
        if p.haslayer(DHCP6OptDNSDomains):
            out.append(f"  domaines {', '.join(p[DHCP6OptDNSDomains].dnsdomains)}")
    return out


def tshark_excerpt(path, frame, maxlines=45):
    if not shutil.which("tshark"):
        return None
    try:
        r = subprocess.run(["tshark", "-r", path, "-Y", f"frame.number == {frame}", "-V", "-O", "ipv6,icmpv6,dhcpv6"],
                           capture_output=True, text=True, timeout=30)
        lines = [l for l in r.stdout.splitlines() if l.strip()]
        return lines[:maxlines] + (["    […]"] if len(lines) > maxlines else [])
    except Exception:
        return None


def main():
    base = sys.argv[1] if len(sys.argv) > 1 else "results/pcap"
    runs = sorted({os.path.basename(f).rsplit("_", 1)[0] for f in glob.glob(os.path.join(base, "*_miroir.pcap"))},
                  key=lambda t: ("ANB".index(t[0]) if t[0] in "ANB" else 9, ATTACKS.index(t[2:]) if t[2:] in ATTACKS else 99))
    if not runs:
        sys.exit(f"aucune capture dans {base} : lancez d'abord sudo bash measure/capture.sh")
    rows, md, details = [], [], {}
    for tag in runs:
        st, a = tag.split("_", 1)
        mir = load(os.path.join(base, f"{tag}_miroir.pcap")) or []
        h1 = load(os.path.join(base, f"{tag}_h1.pcap")) or []
        r1 = load(os.path.join(base, f"{tag}_r1.pcap")) or []
        am = [(n, p) for n, p in mir if is_attack(p)]
        ah = [p for _, p in h1 if is_attack(p)]
        ar = [p for _, p in r1 if is_attack(p)]
        deliv = max(len(ah), len(ar))
        rate = (1 - deliv / len(am)) if am else None
        types = collections.Counter(kind(p) for _, p in am)
        ctl = lambda k: k in ("RA", "RS", "NS", "NA") or k.startswith("DHCPv6")
        legit_m = collections.Counter(k for k in (kind(p) for _, p in mir if not is_attack(p)) if ctl(k))
        legit_h = collections.Counter(kind(p) for _, p in h1 if not is_attack(p))
        ctr = {k: v for k, v in nft(os.path.join(base, f"{tag}_nft.json")).items() if v}
        etat = ""
        try:
            etat = open(os.path.join(base, f"{tag}_etat.txt")).read()
        except OSError:
            pass
        succ = etat.rsplit(": ", 1)[-1].strip() if "réussie" in etat else ""
        ra_r1 = [float(p.time) for _, p in mir if Ether in p and p[Ether].src == "02:00:00:00:00:01" and p.haslayer(ICMPv6ND_RA)]
        ra_iv = (sum(b - a_ for a_, b in zip(ra_r1, ra_r1[1:])) / (len(ra_r1) - 1)) if len(ra_r1) > 1 else None
        rows.append(dict(state=st, attack=a, mirror_frames=len(mir), attack_frames_mirror=len(am),
                         attack_frames_h1=len(ah), attack_frames_r1=len(ar),
                         blocked_rate="" if rate is None else round(rate, 4), success=succ,
                         attack_types=" ".join(f"{k}:{v}" for k, v in types.most_common()),
                         nft=" ".join(f"{k}:{v}" for k, v in sorted(ctr.items())),
                         legit_ra_r1=len(ra_r1), ra_interval_s="" if ra_iv is None else round(ra_iv, 2)))
        details[tag] = dict(am=am, legit_m=legit_m, legit_h=legit_h, etat=etat, ctr=ctr, mir_path=os.path.join(base, f"{tag}_miroir.pcap"))

    with open(os.path.join(base, "wireshark_summary.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0])); w.writeheader(); w.writerows(rows)

    md.append("# Analyse des captures (S7)\n")
    md.append("Points de capture : **miroir** (mon:eth1, toutes les trames entrant dans sw1, avant filtrage), "
              "**h1** et **r1** (eth1, ce qui est réellement reçu après filtrage). Une trame « de l'attaquant » "
              "est une trame dont la MAC source n'appartient à aucun équipement légitime (r1, r2, dhcp, h1, h2).\n")
    md.append("## 1. Trames malveillantes avant et après filtrage\n")
    md.append("| État | Attaque | Miroir (avant) | Reçues h1 | Reçues r1 | Bloquées | Attaque réussie | Compteurs nftables (paquets) |")
    md.append("|---|---|---|---|---|---|---|---|")
    for r in rows:
        if r["attack"] == "base":
            continue
        b = "" if r["blocked_rate"] == "" else f"{float(r['blocked_rate']) * 100:.1f} %"
        s = {"1": "oui", "0": "non"}.get(r["success"], "…")
        md.append(f"| {r['state']} | {NAMES[r['attack']]} | {r['attack_frames_mirror']} | {r['attack_frames_h1']} | "
                  f"{r['attack_frames_r1']} | {b} | {s} | {r['nft'] or '—'} |")
    md.append("\n## 2. Trafic de contrôle légitime (captures « base »)\n")
    for r in rows:
        if r["attack"] != "base":
            continue
        d = details[f"{r['state']}_base"]
        md.append(f"**État {STATES.get(r['state'], r['state'])}** — RA de r1 sur le miroir : {r['legit_ra_r1']}"
                  + (f" (intervalle moyen {r['ra_interval_s']} s)" if r['ra_interval_s'] != "" else "") + ".  ")
        md.append("Vu sur le miroir : " + ", ".join(f"{k} {v}" for k, v in sorted(d["legit_m"].items())) + ".  ")
        md.append("Reçu par h1 : " + ", ".join(f"{k} {v}" for k, v in sorted(d["legit_h"].items()) if k not in ("autre",)) + ".  ")
        md.append(f"Compteurs nftables : {r['nft'] or 'aucun rejet'}.\n")
    md.append("## 3. Dissection de la première trame malveillante de chaque attaque\n")
    for a in ATTACKS[1:]:
        tag = next((t for t in (f"A_{a}", f"N_{a}", f"B_{a}") if t in details and details[t]["am"]), None)
        if not tag:
            continue
        n, p = details[tag]["am"][0]
        md.append(f"### {NAMES[a]}\n")
        md.append(f"Filtre d'affichage Wireshark : `{WS_FILTER[a]}` — trame n° {n} de `{os.path.basename(details[tag]['mir_path'])}`.\n")
        md.append("```\n" + "\n".join(dissect(p)) + "\n```")
        if a == "a6":
            frag = next(((m, q) for m, q in details[tag]["am"] if q.haslayer(IPv6ExtHdrFragment)), None)
            if frag:
                md.append("Variante fragmentée :\n\n```\n" + "\n".join(dissect(frag[1])) + "\n```")
        ex = tshark_excerpt(details[tag]["mir_path"], n)
        if ex:
            md.append("<details><summary>Extrait tshark -V</summary>\n\n```\n" + "\n".join(ex) + "\n```\n</details>")
        bt = f"B_{a}"
        if bt in details:
            rb = next(r for r in rows if r["state"] == "B" and r["attack"] == a)
            md.append(f"\nÉtat B : {rb['attack_frames_mirror']} trames de l'attaquant entrent dans sw1, "
                      f"{rb['attack_frames_h1']} atteignent h1 et {rb['attack_frames_r1']} atteignent r1 ; "
                      f"compteurs : {rb['nft'] or '—'}.\n")
    md.append("## 4. Filtres Wireshark utiles\n")
    md.append("| Objet | Filtre d'affichage |\n|---|---|")
    for k, v in WS_FILTER.items():
        md.append(f"| {NAMES[k]} | `{v}` |")
    md.append("| RA légitimes de r1 | `icmpv6.type == 134 && eth.src == 02:00:00:00:00:01` |")
    md.append("| RA de r2 (test multi-routeurs) | `icmpv6.type == 134 && eth.src == 02:00:00:00:00:07` |")
    md.append("| Réponses DHCPv6 légitimes (Kea) | `dhcpv6.msgtype == 7 && eth.src == 02:00:00:00:00:02` |")
    out = os.path.join(base, "wireshark_report.md")
    open(out, "w").write("\n".join(md) + "\n")
    print("\n".join(md[:5 + len(rows)]))
    print(f"\n-> {out}\n-> {os.path.join(base, 'wireshark_summary.csv')}")

    try:
        import matplotlib; matplotlib.use("Agg"); import matplotlib.pyplot as plt
    except Exception:
        return
    att = [a for a in ATTACKS[1:] if any(r["attack"] == a for r in rows)]
    if not att:
        return
    fig, ax = plt.subplots(figsize=(8, 3.6))
    x = range(len(att)); wd = 0.2
    series = [("A", "miroir", "#9e9e9e", "Entrées dans sw1"), ("A", "recv", "#c62828", "Reçues, état A"),
              ("N", "recv", "#ef6c00", "Reçues, état N"), ("B", "recv", "#2e7d32", "Reçues, état B")]
    for k, (st, what, col, lab) in enumerate(series):
        xs, vals = [], []
        for i, a in enumerate(att):
            r = next((r for r in rows if r["state"] == st and r["attack"] == a), None)
            if r is None:
                continue                      # pas de capture pour cet état : pas de barre
            v = r["attack_frames_mirror"] if what == "miroir" else max(r["attack_frames_h1"], r["attack_frames_r1"])
            xs.append(i + (k - 1.5) * wd); vals.append(v)
        if not xs:
            continue
        ax.bar(xs, [v if v else 0 for v in vals], wd, label=lab, color=col)
        for xx, v in zip(xs, vals):
            if v == 0:                        # zéro : pas de barre sur une échelle log, on l'écrit
                ax.text(xx, 0.62, "0", ha="center", va="bottom", fontsize=8, color=col, fontweight="bold")
    ax.set_yscale("log"); ax.set_ylim(bottom=0.5); ax.set_xticks(list(x)); ax.set_xticklabels([a.upper() for a in att])
    ax.set_ylabel("Trames de l'attaquant (log)")
    ax.legend(fontsize=8, ncol=4, loc="lower center", bbox_to_anchor=(0.5, 1.0), frameon=False); fig.tight_layout()
    os.makedirs(os.path.join(base, "figures"), exist_ok=True)
    fig.savefig(os.path.join(base, "figures", "capture_blocage.png"), dpi=140)


if __name__ == "__main__":
    main()
