#!/usr/bin/env python3
"""bindingd.py – démon de liaisons IPv6 (plan de contrôle de sw1, composant C3).

Écoute les trames ENTRANTES de chaque port du pont et maintient la table des
liaisons (adresse IPv6, MAC, port), sur le principe « premier arrivé, premier
servi » de FCFS SAVI (RFC 6620). Les liaisons des ports non fiables sont
recopiées dans l'ensemble nftables `bridge fhs bindings`, utilisé par la règle
d'inspection ND de filter/fhs.nft.

Règles :
  * NS de DAD (source ::, cible T)       -> liaison (T, mac, port) si T est libre
  * NS / NA avec source S != ::          -> liaison (S, mac, port) si S est libre
  * NA de cible T                         -> liaison (T, mac, port) si T est libre
  * adresse déjà liée à un autre (mac, port) -> CONFLIT : alerte, pas d'écrasement
  * au plus MAX_PER_PORT liaisons par port non fiable (parade à la saturation)
  * les ports fiables (r1, dhcp) sont appris aussi : leurs adresses ne peuvent
    donc pas être revendiquées depuis un port non fiable.
  * une liaison non revue pendant LIFETIME secondes expire.
  * MOBILITÉ (S6) : la même adresse ET la même MAC réapparaissent sur un autre
    port non fiable (poste débranché puis rebranché ailleurs). Comme FCFS SAVI
    (RFC 6620 §2.3), l'ancien propriétaire est vérifié avant de déplacer la liaison :
      - ancien port absent ou sans porteuse      -> déplacement immédiat
      - ancien port actif : NS de vérification (source ::) émis sur l'ancien
        port ; pas de NA en PROBE_WAIT s       -> déplacement
                            NA reçu            -> CONFLIT (l'ancien poste est là)
    Une liaison d'un port fiable, ou une MAC différente, n'est jamais déplacée.
  * le nom du port est relu à chaque trame (un port renommé est suivi) et les
    ports listés qui apparaissent plus tard sont ouverts automatiquement.
"""
import argparse, json, os, select, socket, struct, subprocess, sys, time

from scapy.layers.l2 import Ether
from scapy.layers.inet6 import (IPv6, ICMPv6ND_NS, ICMPv6ND_NA, ICMPv6ND_RA, ICMPv6NDOptSrcLLAddr,
                                in6_getnsma, in6_getnsmac, inet_pton)

ETH_P_ALL = 0x0003
SOL_PACKET = 263
PACKET_IGNORE_OUTGOING = 23
PACKET_OUTGOING = 4
PROBE_WAIT = 1.0          # s, attente d'une réponse de l'ancien port (RFC 6620 : TENT_LT)
SW_MAC = "02:00:00:00:00:fe"   # MAC source des NS de vérification émis par sw1


def port_up(ifname):
    """Vrai si l'interface existe et a la porteuse."""
    try:
        with open(f"/sys/class/net/{ifname}/operstate") as f:
            return f.read().strip() in ("up", "unknown")
    except OSError:
        return False


def probe_ns(ip):
    """NS de vérification façon DAD : source ::, vers le multicast sollicité de ip."""
    snm = socket.inet_ntop(socket.AF_INET6, in6_getnsma(inet_pton(socket.AF_INET6, ip)))
    return bytes(Ether(src=SW_MAC, dst=in6_getnsmac(inet_pton(socket.AF_INET6, snm)))
                 / IPv6(src="::", dst=snm, hlim=255) / ICMPv6ND_NS(tgt=ip))


def open_port(ifname):
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    try:
        s.setsockopt(SOL_PACKET, PACKET_IGNORE_OUTGOING, 1)
    except OSError:
        pass  # noyau < 4.20 : on filtre avec pkttype plus bas
    s.bind((ifname, 0))
    s.setblocking(False)
    return s


class Bindings:
    def __init__(self, trusted, untrusted, max_per_port, lifetime, log, dry_run=False,
                 send=None, port_up=port_up):
        self.trusted, self.untrusted = set(trusted), set(untrusted)
        self.send = send or (lambda port, frame: None)   # émission d'une trame sur un port
        self.port_up = port_up
        self.probes = {}           # ip -> {"new": (mac, port), "old": port, "deadline": t}
        self.max_per_port, self.lifetime = max_per_port, lifetime
        self.table = {}            # ip -> [mac, port, last_seen]
        self.pending_add, self.pending_del = [], []
        self.log, self.dry_run = log, dry_run
        self.stats = {"learned": 0, "conflicts": 0, "quota": 0, "moves": 0, "probes": 0}

    def event(self, kind, **kw):
        kw.update(ts=round(time.time(), 6), type=kind, src="bindingd")
        self.log.write(json.dumps(kw) + "\n"); self.log.flush()

    def count(self, port):
        return sum(1 for m, p, _ in self.table.values() if p == port)

    def claim(self, ip, mac, port, why):
        if ip in ("::",) or ip.startswith("ff"):
            return
        now = time.time()
        cur = self.table.get(ip)
        if cur:
            if cur[0] == mac and cur[1] == port:
                cur[2] = now
                pr = self.probes.get(ip)
                if pr and pr["old"] == port and why != "static":
                    # l'ancien propriétaire a répondu : il est toujours là
                    del self.probes[ip]
                    self.stats["conflicts"] += 1
                    self.event("BINDING_CONFLICT", ip=ip, mac=pr["new"][0], port=pr["new"][1],
                               owner_mac=mac, owner_port=port, why="probe-answered")
                return
            if cur[0] == mac and cur[1] in self.untrusted and port in self.untrusted:
                self.mobility(ip, mac, port, cur, why)
                return
            self.stats["conflicts"] += 1
            self.event("BINDING_CONFLICT", ip=ip, mac=mac, port=port,
                       owner_mac=cur[0], owner_port=cur[1], why=why)
            return
        if port in self.untrusted and self.count(port) >= self.max_per_port:
            self.stats["quota"] += 1
            if self.stats["quota"] in (1, 10, 100, 1000) or self.stats["quota"] % 10000 == 0:
                self.event("BINDING_QUOTA", ip=ip, mac=mac, port=port, refused=self.stats["quota"])
            return
        self.table[ip] = [mac, port, now]
        self.stats["learned"] += 1
        self.event("BINDING_ADD", ip=ip, mac=mac, port=port, why=why)
        if port in self.untrusted:
            self.pending_add.append((ip, mac, port))

    def mobility(self, ip, mac, port, cur, why):
        """Même MAC, autre port non fiable : vérifier l'ancien port avant de déplacer."""
        old = cur[1]
        if ip in self.probes:
            return                                   # vérification déjà en cours
        if not self.port_up(old):
            self.move(ip, mac, port, cur, f"{why}/ancien-port-inactif")
            return
        self.stats["probes"] += 1
        self.probes[ip] = {"new": (mac, port), "old": old, "deadline": time.time() + PROBE_WAIT}
        self.event("BINDING_PROBE", ip=ip, mac=mac, port=port, owner_port=old)
        self.send(old, probe_ns(ip))

    def move(self, ip, mac, port, cur, why):
        old = cur[1]
        if port in self.untrusted and self.count(port) >= self.max_per_port:
            self.stats["quota"] += 1
            self.event("BINDING_QUOTA", ip=ip, mac=mac, port=port, refused=self.stats["quota"])
            return
        if old in self.untrusted:
            self.pending_del.append((ip, cur[0], old))
        self.table[ip] = [mac, port, time.time()]
        self.pending_add.append((ip, mac, port))
        self.stats["moves"] += 1
        self.event("BINDING_MOVE", ip=ip, mac=mac, port=port, from_port=old, why=why)

    def check_probes(self, now=None):
        now = now or time.time()
        for ip, pr in list(self.probes.items()):
            if now >= pr["deadline"]:
                del self.probes[ip]
                cur = self.table.get(ip)
                if cur and cur[1] == pr["old"]:
                    mac, port = pr["new"]
                    self.move(ip, mac, port, cur, "sans-reponse-ancien-port")

    def expire(self):
        now = time.time()
        for ip, (mac, port, seen) in list(self.table.items()):
            if now - seen > self.lifetime:
                del self.table[ip]
                self.event("BINDING_EXPIRE", ip=ip, mac=mac, port=port)
                if port in self.untrusted:
                    self.pending_del.append((ip, mac, port))

    def flush(self):
        if not (self.pending_add or self.pending_del):
            return
        cmds = []
        for ip, mac, port in self.pending_add:
            cmds.append(f'add element bridge fhs bindings {{ {ip} . {mac} . "{port}" }}')
        for ip, mac, port in self.pending_del:
            cmds.append(f'delete element bridge fhs bindings {{ {ip} . {mac} . "{port}" }}')
        self.pending_add, self.pending_del = [], []
        if self.dry_run:
            print("\n".join(cmds)); return
        r = subprocess.run(["nft", "-f", "-"], input="\n".join(cmds) + "\n", text=True, capture_output=True)
        if r.returncode:
            # un élément déjà présent/absent fait échouer le lot : on rejoue ligne à ligne
            for c in cmds:
                subprocess.run(["nft", c], capture_output=True)

    def handle(self, frame, port):
        """Analyse une trame brute reçue sur `port`."""
        try:
            pkt = Ether(frame)
        except Exception:
            return
        if not pkt.haslayer(IPv6):
            return
        mac = pkt[Ether].src.lower()
        src = pkt[IPv6].src
        if pkt.haslayer(ICMPv6ND_NS):
            ns = pkt[ICMPv6ND_NS]
            if src == "::":
                self.claim(ns.tgt, mac, port, "dad")
            else:
                if pkt.haslayer(ICMPv6NDOptSrcLLAddr) and pkt[ICMPv6NDOptSrcLLAddr].lladdr.lower() != mac:
                    self.event("LLADDR_MISMATCH", ip=src, mac=mac, port=port)
                    return
                self.claim(src, mac, port, "ns")
        elif pkt.haslayer(ICMPv6ND_NA):
            na = pkt[ICMPv6ND_NA]
            self.claim(na.tgt, mac, port, "na")
            if src != na.tgt:
                self.claim(src, mac, port, "na-src")
        elif pkt.haslayer(ICMPv6ND_RA) and port in self.trusted:
            self.claim(src, mac, port, "ra")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--trusted", default="eth1,eth2,eth7")
    ap.add_argument("--untrusted", default="eth3,eth4,eth5,eth8")
    ap.add_argument("--max-per-port", type=int, default=16)
    ap.add_argument("--lifetime", type=int, default=1800)
    ap.add_argument("--static", default="fe80::1=02:00:00:00:00:01@eth1,2001:db8:10:10::1=02:00:00:00:00:01@eth1,"
                            "fe80::2=02:00:00:00:00:07@eth7,2001:db8:10:10::2=02:00:00:00:00:07@eth7",
                    help="liaisons statiques ip=mac@port, séparées par des virgules")
    ap.add_argument("--log", default=os.path.join(os.environ.get("FHS_ROOT", "."), "results", "bindingd.jsonl"))
    a = ap.parse_args()

    trusted, untrusted = a.trusted.split(","), a.untrusted.split(",")
    os.makedirs(os.path.dirname(a.log), exist_ok=True)
    socks = {}                                  # socket -> ifindex

    def sock_for(port):
        try:
            idx = socket.if_nametoindex(port)
        except OSError:
            return None
        for s, i in socks.items():
            if i == idx:
                return s
        return None

    def send(port, frame):
        s = sock_for(port)
        if s is not None:
            try:
                s.send(frame)
            except OSError:
                pass

    def rescan():
        """Ouvre les ports listés qui existent et ne sont pas encore écoutés ;
        ferme les sockets dont l'interface a disparu."""
        for s, idx in list(socks.items()):
            try:
                socket.if_indextoname(idx)
            except OSError:
                s.close(); del socks[s]
        known = set(socks.values())
        for p in trusted + untrusted:
            try:
                idx = socket.if_nametoindex(p)
            except OSError:
                continue                        # port absent (ex. eth8 hors test de mobilité)
            if idx not in known:
                try:
                    socks[open_port(p)] = idx; known.add(idx)
                except OSError:
                    pass

    b = Bindings(trusted, untrusted, a.max_per_port, a.lifetime, open(a.log, "a"), send=send)
    for item in filter(None, a.static.split(",")):
        ip, rest = item.split("="); mac, port = rest.split("@")
        b.claim(ip, mac.lower(), port, "static")
    rescan()
    b.event("START", ports=[socket.if_indextoname(i) for i in socks.values()])
    last = time.time()
    while True:
        r, _, _ = select.select(list(socks), [], [], 0.1)
        for s in r:
            while True:
                try:
                    data, addr = s.recvfrom(65535)
                except BlockingIOError:
                    break
                except OSError:                 # interface supprimée
                    break
                if addr[2] == PACKET_OUTGOING:
                    continue
                # addr[0] = nom ACTUEL de l'interface (suit un renommage de port)
                b.handle(data, addr[0])
        b.check_probes()
        b.flush()                       # latence d'apprentissage < 100 ms
        if time.time() - last > 1:
            b.expire(); rescan(); last = time.time()


if __name__ == "__main__":
    main()
