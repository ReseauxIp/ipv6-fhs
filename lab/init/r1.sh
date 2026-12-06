# r1 : routeur du premier saut
#   eth1     VLAN 10 utilisateurs (non étiqueté) : radvd, 2001:db8:10:10::1/64
#   eth1.99  VLAN 99 gestion/routage (étiqueté) : 2001:db8:10:99::1/64, OSPFv3 vers r2
#   eth2     segment serveurs : 2001:db8:10:20::1/64
#   lo       2001:db8:10::1/128 (adresse de bouclage, identifiant stable)
# Routage dynamique : FRR (zebra + ospf6d), zone 0. Repli : routes statiques.
base_sysctl
set_if eth1 "$(mac_of r1)"; set_if eth2 02:00:00:00:00:11
s net.ipv6.conf.all.forwarding=1
s net.ipv6.conf.eth1.addr_gen_mode=1      # pas d'adresse lien local automatique
ip link set eth1 up; ip link set eth2 up
ip -6 addr add fe80::1/64 dev eth1
ip -6 addr add 2001:db8:10:10::1/64 dev eth1 nodad
ip -6 addr add 2001:db8:10:20::1/64 dev eth2 nodad
ip -6 addr add 2001:db8:10::1/128 dev lo
if vlan_if eth1 99; then
  ip -6 addr add 2001:db8:10:99::1/64 dev eth1.99 nodad
fi
# ACL : le VLAN utilisateurs ne joint pas le VLAN de gestion (ni les bouclages)
load_acl
if ! start_frr; then
  echo static > "$RUN/routing"
  NH=2001:db8:10:99::2; [ -e /sys/class/net/eth1.99 ] || NH=2001:db8:10:10::2
  ip -6 route replace 2001:db8:10:40::/64 via $NH 2>/dev/null || true
  ip -6 route replace 2001:db8:10::2/128   via $NH 2>/dev/null || true
fi
radvd -C "$FHS_ROOT/lab/configs/r1/radvd.conf" -p "$RUN/radvd.pid" -m logfile -l "$RUN/radvd.log"
