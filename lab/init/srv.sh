# srv : serveur HTTP + iperf3 derrière r1
base_sysctl
set_if eth1 "$(mac_of srv)"; ip link set eth1 up
s net.ipv6.conf.eth1.accept_ra=0
ip -6 addr add 2001:db8:10:20::10/64 dev eth1 nodad
ip -6 route replace default via 2001:db8:10:20::1 dev eth1
iperf3 -s -D --pidfile "$RUN/iperf3.pid" >/dev/null
cd "$RUN" && echo "srv ok" > index.html && (setsid python3 -m http.server 80 --bind :: >/dev/null 2>&1 < /dev/null &)
