#!/usr/bin/env python3
"""_iid.py – analyse de l'identifiant d'interface (IID) d'une adresse IPv6 (C4).

Sert à measure/addr_check.sh pour vérifier le durcissement d'adressage :
  * EUI-64 (RFC 4291, annexe A) : IID = MAC avec ff:fe inséré au milieu et le
    bit U/L inversé. Il expose la MAC et suit le poste d'un réseau à l'autre.
  * RFC 7217 : IID stable par préfixe mais opaque (haché avec un secret).
  * RFC 8981 : IID temporaire aléatoire, renouvelé régulièrement.

Usage :
  python3 -I measure/_iid.py eui64 <adresse> <mac>   -> code 0 si l'IID est l'EUI-64 de mac
  python3 -I measure/_iid.py iid <adresse>           -> affiche l'IID (64 bits, hexa)
"""
import ipaddress, sys


def iid(addr):
    return ipaddress.IPv6Address(addr.split("/")[0]).packed[8:]


def eui64_of(mac):
    b = bytes(int(x, 16) for x in mac.split(":"))
    if len(b) != 6:
        raise ValueError(f"MAC invalide : {mac}")
    return bytes([b[0] ^ 0x02]) + b[1:3] + b"\xff\xfe" + b[3:6]


def is_eui64(addr, mac):
    return iid(addr) == eui64_of(mac)


def looks_eui64(addr):
    """Motif ff:fe au milieu de l'IID, quelle que soit la MAC."""
    return iid(addr)[3:5] == b"\xff\xfe"


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "eui64":
        sys.exit(0 if is_eui64(sys.argv[2], sys.argv[3]) else 1)
    if len(sys.argv) == 3 and sys.argv[1] == "iid":
        print(iid(sys.argv[2]).hex()); sys.exit(0)
    print(__doc__, file=sys.stderr); sys.exit(2)
