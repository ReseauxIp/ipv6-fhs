#!/usr/bin/env python3
"""_l2io.py – émission / écoute de trames brutes pour les tests de niveau 2 (sans pile IPv6).
  _l2io.py listen <iface> <secondes> <marqueur>   -> affiche le nombre de trames contenant le marqueur
  _l2io.py send <iface> <type> <marqueur>         -> émet une trame du type donné
"""
import sys, time, socket
from scapy.layers.l2 import Ether, Dot1Q
from scapy.layers.inet6 import IPv6, ICMPv6EchoRequest, ICMPv6ND_RA, ICMPv6ND_NS, ICMPv6ND_NA, ICMPv6NDOptSrcLLAddr
from scapy.packet import Raw

M = {"r1": "02:00:00:00:00:01", "h1": "02:00:00:00:00:03", "h2": "02:00:00:00:00:04",
     "atk": "02:00:00:00:00:05", "r2": "02:00:00:00:00:07"}
IP2 = "2001:db8:10:10::4"


def frame(kind, mk):
    pl = Raw(mk.encode())
    if kind == "tag99-from-atk":    # tentative de saut de VLAN
        return Ether(src=M["atk"], dst="ff:ff:ff:ff:ff:ff") / Dot1Q(vlan=99) / IPv6(src="fe80::5", dst="ff02::1") / ICMPv6EchoRequest(data=mk)
    if kind == "tag99-from-r1":
        return Ether(src=M["r1"], dst="ff:ff:ff:ff:ff:ff") / Dot1Q(vlan=99) / IPv6(src="fe80::ff:fe00:1", dst="ff02::1") / ICMPv6EchoRequest(data=mk)
    if kind == "untagged-from-h1":
        return Ether(src=M["h1"], dst="ff:ff:ff:ff:ff:ff") / IPv6(src="fe80::3", dst="ff02::1") / ICMPv6EchoRequest(data=mk)
    if kind.startswith("ra-from-"):
        who = kind[8:]
        ll = {"r1": "fe80::1", "r2": "fe80::2", "atk": "fe80::ff:fe00:5"}[who]
        return (Ether(src=M[who], dst="33:33:00:00:00:01") / IPv6(src=ll, dst="ff02::1", hlim=255)
                / ICMPv6ND_RA() / ICMPv6NDOptSrcLLAddr(lladdr=M[who]) / pl)
    if kind == "dad-h2":
        return Ether(src=M["h2"], dst="33:33:ff:00:00:04") / IPv6(src="::", dst="ff02::1:ff00:4", hlim=255) / ICMPv6ND_NS(tgt=IP2) / pl
    if kind == "na-h2":
        return Ether(src=M["h2"], dst="33:33:00:00:00:01") / IPv6(src=IP2, dst="ff02::1", hlim=255) / ICMPv6ND_NA(tgt=IP2, O=1) / pl
    if kind == "na-spoof-r1":       # A3 : atk revendique 2001:db8:10:10::1
        return Ether(src=M["atk"], dst="33:33:00:00:00:01") / IPv6(src="2001:db8:10:10::1", dst="ff02::1", hlim=255) / ICMPv6ND_NA(tgt="2001:db8:10:10::1", R=1, O=1) / pl
    raise SystemExit("type inconnu " + kind)


if sys.argv[1] == "send":
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
    s.bind((sys.argv[2], 0))
    s.send(bytes(frame(sys.argv[3], sys.argv[4])))
else:
    iface, dur, mk = sys.argv[2], float(sys.argv[3]), sys.argv[4].encode()
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    s.bind((iface, 0)); s.settimeout(0.1)
    if len(sys.argv) > 5:
        open(sys.argv[5], "w").close()      # prêt : la socket écoute
    n, t0 = 0, time.time()
    while time.time() - t0 < dur:
        try:
            d = s.recv(65535)
        except socket.timeout:
            continue
        n += mk in d
    print(n)
