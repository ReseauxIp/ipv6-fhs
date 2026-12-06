#!/usr/bin/env python3
"""detector.py – détection passive des attaques du premier saut (composant C5).

Tourne sur le nœud mon, qui reçoit une copie miroir de toutes les trames
entrant dans sw1. N'émet rien. Écrit une alerte JSON par ligne :
  {"ts": ..., "type": "ROGUE_RA", "mac": "...", "detail": {...}}

Règles (fenêtres glissantes) :
  ROGUE_RA    RA émis par une MAC absente de la liste blanche des routeurs
  RA_FLOOD    plus de --ra-rate RA par seconde (toutes sources)
  NDP_SPOOF   NA/NS revendiquant une adresse déjà vue avec une autre MAC
  ROGUE_DHCP  message serveur DHCPv6 (port source 547) d'une MAC hors liste blanche
  NC_EXHAUST  plus de --ns-sources adresses sources de NS distinctes en 5 s
  ND_EXTHDR   message ND précédé d'en-têtes d'extension (contournement de RA Guard)
  ND_FRAGMENT message ND fragmenté (interdit par la RFC 6980)
Une même alerte (type, MAC) n'est répétée qu'après --holdoff secondes.
"""
import argparse, collections, json, os, socket, time

from scapy.layers.l2 import Ether
from scapy.layers.inet import UDP
from scapy.layers.inet6 import (IPv6, IPv6ExtHdrFragment, IPv6ExtHdrDestOpt, IPv6ExtHdrHopByHop,
                                IPv6ExtHdrRouting, ICMPv6ND_RA, ICMPv6ND_NS, ICMPv6ND_NA, ICMPv6ND_Redirect)

ETH_P_ALL = 0x0003


class Detector:
    def __init__(self, a, out):
        self.routers = set(m.lower() for m in a.routers.split(","))
        self.dhcp = set(m.lower() for m in a.dhcp_servers.split(","))
        self.ra_rate, self.ns_sources, self.holdoff = a.ra_rate, a.ns_sources, a.holdoff
        self.owner = {}                                  # ip -> mac (premier vu)
        for item in filter(None, a.static.split(",")):
            ip, mac = item.split("="); self.owner[ip] = mac.lower()
        self.ra_times = collections.deque()
        self.ns_src = collections.deque()                # (t, ip)
        self.last = {}
        self.out = out
        self.n = collections.Counter()

    def alert(self, kind, mac, now, **detail):
        key = (kind, mac)
        if now - self.last.get(key, 0) < self.holdoff:
            return
        self.last[key] = now
        self.n[kind] += 1
        self.out.write(json.dumps({"ts": round(now, 6), "type": kind, "mac": mac, "detail": detail}) + "\n")
        self.out.flush()

    def handle(self, frame, now=None):
        now = now or time.time()
        try:
            p = Ether(frame)
        except Exception:
            return
        if not p.haslayer(IPv6):
            return
        mac, ip6 = p[Ether].src.lower(), p[IPv6]
        nd = any(p.haslayer(L) for L in (ICMPv6ND_RA, ICMPv6ND_NS, ICMPv6ND_NA, ICMPv6ND_Redirect))

        if p.haslayer(IPv6ExtHdrFragment):
            f = p[IPv6ExtHdrFragment]
            if f.offset == 0 and f.nh == 58:
                self.alert("ND_FRAGMENT", mac, now, src=ip6.src)
            return
        if nd and ip6.nh != 58 and any(p.haslayer(L) for L in (IPv6ExtHdrDestOpt, IPv6ExtHdrHopByHop, IPv6ExtHdrRouting)):
            self.alert("ND_EXTHDR", mac, now, src=ip6.src)

        if p.haslayer(ICMPv6ND_RA) or p.haslayer(ICMPv6ND_Redirect):
            self.ra_times.append(now)
            while self.ra_times and now - self.ra_times[0] > 1:
                self.ra_times.popleft()
            if len(self.ra_times) > self.ra_rate:
                self.alert("RA_FLOOD", "*", now, rate=len(self.ra_times))
            if mac not in self.routers:
                self.alert("ROGUE_RA", mac, now, src=ip6.src)

        if p.haslayer(ICMPv6ND_NA):
            self.check_owner(p[ICMPv6ND_NA].tgt, mac, now)
        if p.haslayer(ICMPv6ND_NS):
            if ip6.src != "::":
                self.check_owner(ip6.src, mac, now)
                self.ns_src.append((now, ip6.src))
                while self.ns_src and now - self.ns_src[0][0] > 5:
                    self.ns_src.popleft()
                if len(self.ns_src) > self.ns_sources:
                    distinct = len({s for _, s in self.ns_src})
                    if distinct > self.ns_sources:
                        self.alert("NC_EXHAUST", "*", now, distinct_sources_5s=distinct)

        if p.haslayer(UDP) and p[UDP].sport == 547 and mac not in self.dhcp:
            self.alert("ROGUE_DHCP", mac, now, src=ip6.src)

    def check_owner(self, ip, mac, now):
        if ip == "::" or ip.startswith("ff"):
            return
        o = self.owner.setdefault(ip, mac)
        if o != mac:
            self.alert("NDP_SPOOF", mac, now, ip=ip, owner=o)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--iface", default="eth1")
    ap.add_argument("--routers", default="02:00:00:00:00:01,02:00:00:00:00:07")   # r1, r2
    ap.add_argument("--dhcp-servers", default="02:00:00:00:00:02")
    ap.add_argument("--static", default="fe80::1=02:00:00:00:00:01,2001:db8:10:10::1=02:00:00:00:00:01,2001:db8:10:10::d=02:00:00:00:00:02,"
                    "fe80::2=02:00:00:00:00:07,2001:db8:10:10::2=02:00:00:00:00:07")
    ap.add_argument("--ra-rate", type=int, default=10, help="RA/s au-delà duquel RA_FLOOD")
    ap.add_argument("--ns-sources", type=int, default=100, help="sources NS distinctes en 5 s pour NC_EXHAUST")
    ap.add_argument("--holdoff", type=float, default=5.0)
    ap.add_argument("--out", default=os.path.join(os.environ.get("FHS_ROOT", "."), "results", "alerts.jsonl"))
    ap.add_argument("--pcap", help="analyser un fichier pcap au lieu de l'interface (tests)")
    a = ap.parse_args()
    os.makedirs(os.path.dirname(a.out), exist_ok=True)
    d = Detector(a, open(a.out, "a"))
    if a.pcap:
        from scapy.utils import PcapReader
        for pkt in PcapReader(a.pcap):
            d.handle(bytes(pkt), float(pkt.time))
        print(json.dumps(d.n))
        return
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    s.bind((a.iface, 0))
    while True:
        data, _ = s.recvfrom(65535)
        d.handle(data)


if __name__ == "__main__":
    main()
