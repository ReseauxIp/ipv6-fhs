# r2 : second routeur LÉGITIME, sur un port fiable de sw1 (eth7).
#   eth1     VLAN 10 utilisateurs : fe80::2, 2001:db8:10:10::2/64
#   eth1.99  VLAN 99 gestion/routage : 2001:db8:10:99::2/64, OSPFv3 vers r1
#   dummy0   réseau « labo » 2001:db8:10:40::1/64 (annoncé en OSPFv3)
#   lo       2001:db8:10::2/128
# radvd N'EST PAS lancé au démarrage : la campagne A/B reste identique (un seul
# routeur annoncé). measure/nonreg.sh le démarre pour le test multi-routeurs.
base_sysctl
set_if eth1 "$(mac_of r2)"
s net.ipv6.conf.all.forwarding=1
s net.ipv6.conf.eth1.addr_gen_mode=1
s net.ipv6.conf.eth1.accept_ra=0
ip link set eth1 up
ip -6 addr add fe80::2/64 dev eth1
ip -6 addr add 2001:db8:10:10::2/64 dev eth1 nodad
ip -6 addr add 2001:db8:10::2/128 dev lo
if ip link add dummy0 type dummy 2>/dev/null; then
  ip link set dummy0 up; ip -6 addr add 2001:db8:10:40::1/64 dev dummy0 nodad
else
  warn "module dummy absent : réseau labo porté par lo"
  ip -6 addr add 2001:db8:10:40::1/128 dev lo
fi
if vlan_if eth1 99; then
  ip -6 addr add 2001:db8:10:99::2/64 dev eth1.99 nodad
fi
load_acl
if ! start_frr; then
  echo static > "$RUN/routing"
  NH=2001:db8:10:99::1; [ -e /sys/class/net/eth1.99 ] || NH=2001:db8:10:10::1
  ip -6 route replace 2001:db8:10:20::/64 via $NH 2>/dev/null || true
  ip -6 route replace 2001:db8:10::1/128  via $NH 2>/dev/null || true
fi
