# Génère un pcap synthétique par attaque et vérifie que le détecteur lève la bonne alerte.
import sys, os, json, tempfile, time
sys.path.insert(0, "attacks"); sys.path.insert(0, "detect")
import fhs_attacks as F
from detector import Detector
from scapy.layers.l2 import Ether
from scapy.layers.inet import UDP
from scapy.layers.inet6 import IPv6, ICMPv6ND_NS, ICMPv6NDOptSrcLLAddr
from scapy.layers.dhcp6 import DHCP6_Reply, DHCP6OptServerId, DHCP6OptDNSServers, DUID_LL

class Args:
    routers="02:00:00:00:00:01"; dhcp_servers="02:00:00:00:00:02"
    static="2001:db8:10:10::1=02:00:00:00:00:01,fe80::1=02:00:00:00:00:01"
    ra_rate=10; ns_sources=50; holdoff=0.0

def run(frames):
    import io
    out = io.StringIO()
    d = Detector(Args(), out)
    t = time.time()
    for i, fr in enumerate(frames):
        d.handle(bytes(fr), now=t + i*0.001)
    return [json.loads(l)["type"] for l in out.getvalue().splitlines()]

# A1 : faux RA depuis MAC inconnue
assert "ROGUE_RA" in run(F.build("a1", 0)), "A1"
# A2 : inondation -> RA_FLOOD (beaucoup de RA en < 1 s)
frames=[]
for i in range(30): frames += F.build("a2", i)
assert "RA_FLOOD" in run(frames), "A2"
# A3 : NA usurpant l'adresse de r1 (déjà liée dans static) -> NDP_SPOOF
assert "NDP_SPOOF" in run(F.build("a3", 0)), "A3"
# A4 : fausse réponse DHCPv6 depuis MAC inconnue -> ROGUE_DHCP
dh = (Ether(src="02:00:00:00:00:05", dst="02:00:00:00:00:03")/IPv6(src="fe80::5", dst="fe80::3")
      /UDP(sport=547, dport=546)/DHCP6_Reply(trid=1)/DHCP6OptServerId(duid=DUID_LL(lladdr="02:00:00:00:00:05"))
      /DHCP6OptDNSServers(dnsservers=["2001:db8:dead::53"]))
assert "ROGUE_DHCP" in run([dh]), "A4"
# A5 : beaucoup de NS de sources distinctes -> NC_EXHAUST
frames=[]
for i in range(120): frames += F.build("a5", i)
assert "NC_EXHAUST" in run(frames), "A5"
# A6 : RA caché derrière exthdr -> ND_EXTHDR ; RA fragmenté -> ND_FRAGMENT
assert "ND_EXTHDR" in run(F.build("a6", 0)), "A6 exthdr"
assert "ND_FRAGMENT" in run(F.build("a6", 1)), "A6 frag"
print("  détecteur: ROGUE_RA, RA_FLOOD, NDP_SPOOF, ROGUE_DHCP, NC_EXHAUST, ND_EXTHDR, ND_FRAGMENT — OK")
