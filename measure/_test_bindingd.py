# Teste la logique du démon de liaisons sans toucher au réseau ni à nft (dry_run).
import sys, io, json, contextlib
sys.path.insert(0, "filter"); sys.path.insert(0, "attacks")
from bindingd import Bindings
import fhs_attacks as F
from scapy.layers.l2 import Ether
from scapy.layers.inet6 import IPv6, ICMPv6ND_NS, ICMPv6ND_NA, ICMPv6NDOptSrcLLAddr

log = io.StringIO()
b = Bindings(trusted=["eth1","eth2"], untrusted=["eth3","eth4","eth5"],
             max_per_port=4, lifetime=1800, log=log, dry_run=True)
# liaison statique de r1
b.claim("2001:db8:10:10::1", "02:00:00:00:00:01", "eth1", "static")

# 1) apprentissage : h1 fait un DAD puis un NS pour son adresse
ns_dad = (Ether(src="02:00:00:00:00:03")/IPv6(src="::", dst="ff02::1:ff00:3")
          /ICMPv6ND_NS(tgt="2001:db8:10:10::3"))
b.handle(bytes(ns_dad), "eth3")
assert "2001:db8:10:10::3" in b.table, "DAD doit créer une liaison TENTATIVE"
assert b.table["2001:db8:10:10::3"][1] == "eth3"

# 2) conflit : atk (eth5) revendique l'adresse de r1 par un NA (attaque A3)
before = b.stats["conflicts"]
for p in F.build("a3", 0):
    b.handle(bytes(p), "eth5")
assert b.stats["conflicts"] > before, "A3 doit déclencher un conflit de liaison"
assert b.table["2001:db8:10:10::1"][0] == "02:00:00:00:00:01", "la liaison de r1 ne doit pas être écrasée"

# 3) quota : atk inonde avec des sources distinctes (A5) -> au plus max_per_port liaisons sur eth5
for i in range(200):
    for p in F.build("a5", i):
        # forcer le port eth5 et une source valide pour passer la branche NS
        pp = Ether(bytes(p)); pp[IPv6].src = "2001:db8:10:10:aaaa::%x" % i
        # ajouter une option source LL cohérente
        b.handle(bytes(pp), "eth5")
assert b.count("eth5") <= 4, f"quota dépassé: {b.count('eth5')} liaisons sur eth5"
assert b.stats["quota"] > 0, "le quota aurait dû refuser des liaisons"

types = [json.loads(l)["type"] for l in log.getvalue().splitlines()]
assert "BINDING_ADD" in types and "BINDING_CONFLICT" in types and "BINDING_QUOTA" in types
print(f"  bindingd: apprentissage OK, conflits={b.stats['conflicts']}, quota refus={b.stats['quota']}, liaisons eth5={b.count('eth5')} — OK")

# 4) mobilité : h2 (eth4) débranché puis rebranché sur eth8 -> la liaison suit (ancien port inactif)
up = {"eth3": True, "eth4": True, "eth5": True, "eth8": True}
sent = []
log2 = io.StringIO()
m = Bindings(trusted=["eth1","eth2","eth7"], untrusted=["eth3","eth4","eth5","eth8"],
             max_per_port=16, lifetime=1800, log=log2, dry_run=True,
             send=lambda port, fr: sent.append(port), port_up=lambda p: up.get(p, False))
H2, IP2 = "02:00:00:00:00:04", "2001:db8:10:10::4"
dad = lambda mac: bytes(Ether(src=mac)/IPv6(src="::", dst="ff02::1:ff00:4")/ICMPv6ND_NS(tgt=IP2))
m.handle(dad(H2), "eth4")
with contextlib.redirect_stdout(io.StringIO()): m.flush()
assert m.table[IP2][1] == "eth4"
up["eth4"] = False                         # câble retiré de eth4
m.handle(dad(H2), "eth8")
assert m.table[IP2][1] == "eth8", "la liaison doit suivre le poste sur eth8"
assert m.stats["moves"] == 1 and not sent, "ancien port inactif : déplacement sans vérification"
assert (IP2, H2, "eth4") in m.pending_del and (IP2, H2, "eth8") in m.pending_add
with contextlib.redirect_stdout(io.StringIO()): m.flush()

# 5) ancien port actif, l'ancien poste RÉPOND au NS de vérification -> conflit, pas de déplacement
IP1, H1 = "2001:db8:10:10::3", "02:00:00:00:00:03"
m.claim(IP1, H1, "eth3", "dad")
spoof = bytes(Ether(src=H1)/IPv6(src="::", dst="ff02::1:ff00:3")/ICMPv6ND_NS(tgt=IP1))
m.handle(spoof, "eth5")                    # atk usurpe IP ET MAC de h1 depuis eth5
assert sent == ["eth3"], "un NS de vérification doit partir sur l'ancien port"
na = bytes(Ether(src=H1)/IPv6(src=IP1, dst="ff02::1")/ICMPv6ND_NA(tgt=IP1, O=1))
m.handle(na, "eth3")                       # h1 répond depuis son port
m.check_probes(now=1e12)
assert m.table[IP1][1] == "eth3", "la liaison de h1 ne doit pas être volée"
c = m.stats["conflicts"]

# 6) ancien port actif, aucune réponse dans le délai -> déplacement
IP3 = "2001:db8:10:10::33"
m.claim(IP3, H1, "eth3", "dad")
m.handle(bytes(Ether(src=H1)/IPv6(src="::", dst="ff02::1:ff00:33")/ICMPv6ND_NS(tgt=IP3)), "eth8")
assert m.table[IP3][1] == "eth3", "pas de déplacement avant la fin du délai"
m.check_probes(now=1e12)
assert m.table[IP3][1] == "eth8", "sans réponse : déplacement"

# 7) une adresse d'un port FIABLE (r1) n'est jamais déplacée, même avec la MAC de r1
m.claim("2001:db8:10:10::1", "02:00:00:00:00:01", "eth1", "static")
m.handle(bytes(Ether(src="02:00:00:00:00:01")/IPv6(src="2001:db8:10:10::1", dst="ff02::1")
               /ICMPv6ND_NA(tgt="2001:db8:10:10::1", O=1)), "eth5")
assert m.table["2001:db8:10:10::1"][1] == "eth1"
types2 = [json.loads(l)["type"] for l in log2.getvalue().splitlines()]
assert "BINDING_MOVE" in types2 and "BINDING_PROBE" in types2 and "BINDING_CONFLICT" in types2
print(f"  bindingd: mobilité OK (déplacements={m.stats['moves']}, vérifications={m.stats['probes']}, "
      f"conflits={m.stats['conflicts']})")
