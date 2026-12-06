# Vecteurs de test de measure/_iid.py (détection EUI-64), sans réseau.
import sys
sys.path.insert(0, "measure")
from _iid import is_eui64, looks_eui64, eui64_of

# MAC de h1 = 02:00:00:00:00:03 -> IID EUI-64 = 0000:00ff:fe00:0003 (bit U/L inversé)
assert eui64_of("02:00:00:00:00:03").hex() == "000000fffe000003"
assert is_eui64("2001:db8:10:10::ff:fe00:3", "02:00:00:00:00:03")
assert is_eui64("fe80::ff:fe00:3/64", "02:00:00:00:00:03")
assert not is_eui64("2001:db8:10:10::ff:fe00:4", "02:00:00:00:00:03")
# MAC universelle classique : 00:1a:2b:3c:4d:5e -> 021a:2bff:fe3c:4d5e
assert is_eui64("2001:db8::21a:2bff:fe3c:4d5e", "00:1a:2b:3c:4d:5e")
# adresse opaque (RFC 7217) ou temporaire (RFC 8981) : pas d'EUI-64
assert not is_eui64("2001:db8:10:10:8c3e:51a2:9b07:d4e1", "02:00:00:00:00:03")
assert not looks_eui64("2001:db8:10:10:8c3e:51a2:9b07:d4e1")
assert looks_eui64("2001:db8:10:10::ff:fe00:3")
print("IID : 8 vecteurs OK")
