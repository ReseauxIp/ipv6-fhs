import sys; sys.path.insert(0, "attacks")
import fhs_attacks as f
from scapy.layers.inet6 import (ICMPv6ND_RA, ICMPv6ND_NS, ICMPv6ND_NA, IPv6ExtHdrDestOpt,
                                IPv6ExtHdrFragment, ICMPv6NDOptRouteInfo)
from scapy.layers.l2 import Ether
assert f.build("a1", 0)[0].haslayer(ICMPv6ND_RA), "a1 doit porter un RA"
assert f.build("a2", 0)[0].haslayer(ICMPv6NDOptRouteInfo), "a2 doit annoncer une route"
assert all(p.haslayer(ICMPv6ND_NA) for p in f.build("a3", 0)), "a3 doit porter des NA"
assert f.build("a5", 0)[0].haslayer(ICMPv6ND_NS), "a5 doit porter un NS"
a6a = f.build("a6", 0)[0]; assert a6a.haslayer(IPv6ExtHdrDestOpt) and a6a.haslayer(ICMPv6ND_RA), "a6 pair = RA caché"
a6b = f.build("a6", 1); assert any(p.haslayer(IPv6ExtHdrFragment) for p in a6b), "a6 impair = RA fragmenté"
# toutes les trames sont sérialisables
for a in ("a1","a2","a3","a5","a6"):
    for p in f.build(a, 1): bytes(p)
print("  trames: a1 RA, a2 route, a3 NA, a5 NS, a6 exthdr+frag — OK")
