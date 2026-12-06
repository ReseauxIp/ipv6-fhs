# dhcp : serveur Kea DHCPv6 sans état (DNS + domaine)
base_sysctl
set_if eth1 "$(mac_of dhcp)"; ip link set eth1 up
s net.ipv6.conf.eth1.accept_ra=0
ip -6 addr add 2001:db8:10:10::d/64 dev eth1 nodad
ip -6 route replace default via fe80::1 dev eth1
mkdir -p /var/lib/kea /run/kea
sed "s#@RUN@#$RUN#g" "$FHS_ROOT/lab/configs/dhcp/kea-dhcp6.conf" > "$RUN/kea-dhcp6.conf"
export KEA_PIDFILE_DIR="$RUN" KEA_LOCKFILE_DIR="$RUN" KEA_LOGGER_DESTINATION="$RUN/kea.log"
for i in $(seq 1 30); do ip -6 addr show dev eth1 scope link -tentative | grep -q fe80 && break; sleep 0.5; done
(setsid kea-dhcp6 -c "$RUN/kea-dhcp6.conf" >>"$RUN/kea.log" 2>&1 < /dev/null &)
