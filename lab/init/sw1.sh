# sw1 : commutateur = pont Linux br0 avec filtrage VLAN (802.1Q), eth6 = port miroir vers mon
#
#  Port  Nœud   Rôle FHS     VLAN (mode)
#  eth1  r1     fiable       10 non étiqueté + 99 étiqueté (trunk)
#  eth2  dhcp   fiable       10 (accès)
#  eth3  h1     non fiable   10 (accès)
#  eth4  h2     non fiable   10 (accès)
#  eth5  atk    non fiable   10 (accès)
#  eth7  r2     fiable       10 non étiqueté + 99 étiqueté (trunk)
#  eth8  (libre) non fiable  10 (accès) – port d'arrivée du test de mobilité
#  br0.99       interface de gestion de sw1 : 2001:db8:10:99::10/64 (VLAN 99)
#
# VLAN 10 = utilisateurs (2001:db8:10:10::/64), VLAN 99 = gestion et routage
# (2001:db8:10:99::/64, adjacence OSPFv3 r1–r2). Les postes n'ont accès qu'au VLAN 10.
base_sysctl
ip link add br0 type bridge mcast_snooping 0 stp_state 0 2>/dev/null || true
s net.ipv6.conf.br0.disable_ipv6=1     # le commutateur n'a pas d'adresse IPv6 sur le LAN
# si br_netfilter est chargé (Docker), les trames pontées ne passent pas par ip6tables
sysctl -qw net.bridge.bridge-nf-call-ip6tables=0 2>/dev/null || true
sysctl -qw net.bridge.bridge-nf-call-iptables=0 2>/dev/null || true
TRUNK="1 7"; ACCESS="2 3 4 5"
for i in $TRUNK $ACCESS; do
  s net.ipv6.conf.eth$i.disable_ipv6=1
  ip link set eth$i master br0; ip link set eth$i up
done
s net.ipv6.conf.eth6.disable_ipv6=1
ip link set eth6 up
# --- VLAN (S1) -------------------------------------------------------------
if ip link set br0 type bridge vlan_filtering 1 vlan_default_pvid 0 2>/dev/null; then
  for i in $TRUNK $ACCESS; do
    bridge vlan del dev eth$i vid 1 2>/dev/null || true
    bridge vlan add dev eth$i vid 10 pvid untagged
  done
  for i in $TRUNK; do bridge vlan add dev eth$i vid 99; done
  bridge vlan del dev br0 vid 1 self 2>/dev/null || true
  bridge vlan add dev br0 vid 99 self
  ip link set br0 up
  # interface de gestion du commutateur (VLAN 99 uniquement)
  if ip link add link br0 name br0.99 type vlan id 99 2>/dev/null; then
    echo 0 > /proc/sys/net/ipv6/conf/br0.99/disable_ipv6
    echo 0 > /proc/sys/net/ipv6/conf/br0.99/accept_ra
    ip link set br0.99 up
    ip -6 addr add 2001:db8:10:99::10/64 dev br0.99 nodad
    ip -6 route replace default via 2001:db8:10:99::1 dev br0.99
  else
    warn "module 8021q absent : pas d'interface de gestion br0.99"
  fi
  echo vlan > "$RUN/vlan"
else
  warn "filtrage VLAN du pont indisponible (CONFIG_BRIDGE_VLAN_FILTERING) : LAN à plat"
  ip link set br0 up
  echo flat > "$RUN/vlan"
fi
# Miroir : toute trame entrant par un port est copiée vers eth6 (avant filtrage)
for i in $TRUNK $ACCESS; do
  tc qdisc add dev eth$i ingress 2>/dev/null || true
  tc filter add dev eth$i parent ffff: matchall action mirred egress mirror dev eth6
done
# Table de comptage (active dans les deux états, ne bloque rien)
nft -f "$FHS_ROOT/filter/accounting.nft"
