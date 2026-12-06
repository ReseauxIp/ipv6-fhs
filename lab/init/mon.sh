# mon : reçoit la copie miroir de tous les ports de sw1 (vérité terrain + détection)
base_sysctl
set_if eth1 "$(mac_of mon)"
s net.ipv6.conf.eth1.accept_ra=0
s net.ipv6.conf.eth1.disable_ipv6=1     # sonde passive : n'émet rien
ip link set eth1 promisc on; ip link set eth1 up
