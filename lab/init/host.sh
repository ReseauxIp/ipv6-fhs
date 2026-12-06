# h1, h2 : postes légitimes (SLAAC + DHCPv6 sans état), état A = EUI-64
base_sysctl
set_if eth1 "$(mac_of $NODE)"
s net.ipv6.conf.eth1.accept_ra=1
s net.ipv6.conf.eth1.autoconf=1
s net.ipv6.conf.eth1.addr_gen_mode=0
s net.ipv6.conf.eth1.use_tempaddr=0
ip link set eth1 up
# client DHCPv6 sans état (Information-Request), bail lu par measure/dns_of.sh
(setsid "$FHS_ROOT/lab/init/dhcp6-client.sh" >/dev/null 2>&1 < /dev/null &)
