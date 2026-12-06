# atk : poste attaquant (port non fiable). Laboratoire isolé uniquement.
base_sysctl
set_if eth1 "$(mac_of atk)"
s net.ipv6.conf.eth1.accept_ra=0
ip link set eth1 up
