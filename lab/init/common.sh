# Fonctions communes à tous les nœuds
# MAC fixes : 02:00:00:00:00:0N, N = numéro du port de sw1
declare -A PORT=( [r1]=1 [dhcp]=2 [h1]=3 [h2]=4 [atk]=5 [mon]=6 [r2]=7 [srv]=16 )
mac_of() { printf '02:00:00:00:00:%02x' "${PORT[$1]}"; }
s() { sysctl -qw "$1" >/dev/null; }
warn() { echo "[$NODE] ATTENTION : $*" >&2; echo "$(date +%T) $*" >> "$RUN/warnings.log"; }
base_sysctl() {
  ip -6 route del default dev eth0 2>/dev/null || true
  s net.ipv6.conf.all.disable_ipv6=0
  s net.ipv6.conf.default.disable_ipv6=0
  s net.ipv6.conf.all.forwarding=0
}
set_if() { # interface, mac
  ip link set "$1" down
  ip link set "$1" address "$2"
  s net.ipv6.conf.$1.disable_ipv6=0
}
# Sous-interface 802.1Q <parent>.<vid> (VLAN étiqueté sur le lien trunk vers sw1)
vlan_if() { # parent vid
  if ip link add link "$1" name "$1.$2" type vlan id "$2" 2>/dev/null || ip link show "$1.$2" >/dev/null 2>&1; then
    echo 0 > "/proc/sys/net/ipv6/conf/$1.$2/disable_ipv6" 2>/dev/null || true
    ip link set "$1.$2" up; return 0
  fi
  warn "module 8021q absent : VLAN $2 non créé sur $1"; return 1
}
# Charge l'ACL du routeur ; sans VLAN 99, OSPFv3 est accepté sur eth1
load_acl() {
  local ifo=eth1.99; [ -e /sys/class/net/eth1.99 ] || ifo=eth1
  sed "s/\"eth1.99\"/\"$ifo\"/" "$FHS_ROOT/lab/configs/$NODE/acl.nft" | nft -f - 2>/dev/null || warn "ACL non chargée"
}
# Démarre FRR (zebra + ospf6d) pour ce nœud, dans son espace de noms.
# Chaque nœud a son propre « pathspace » FRR (-N), donc ses propres sockets :
#   vtysh -N r1 -c 'show ipv6 ospf6 neighbor'
# Renvoie 1 si FRR n'est pas installé (le nœud passe alors en routes statiques).
start_frr() {
  local D=/usr/lib/frr C="$FHS_ROOT/lab/configs/$NODE" P=/var/run/frr/$NODE
  [ -x $D/zebra ] && [ -x $D/ospf6d ] || { warn "FRR absent (sudo apt install frr) : routes statiques"; return 1; }
  pkill -f "zebra .*-N $NODE( |$)" 2>/dev/null; pkill -f "ospf6d .*-N $NODE( |$)" 2>/dev/null
  mkdir -p "$P" "$RUN/frr"
  cp "$C/zebra.conf" "$C/ospf6d.conf" "$RUN/frr/"
  sed -i "s#@RUN@#$RUN#g" "$RUN/frr/"*.conf
  if [ ! -e /sys/class/net/eth1.99 ]; then
    # mode dégradé sans VLAN : l'adjacence OSPFv3 se fait sur eth1 (VLAN 10)
    sed -i '/^interface eth1$/,/^!/{/passive/d}' "$RUN/frr/ospf6d.conf"
    warn "pas de VLAN 99 : OSPFv3 sur eth1 (mode dégradé)"
  fi
  chown -R frr:frr "$P" "$RUN/frr" 2>/dev/null || true
  $D/zebra  -d -N "$NODE" -f "$RUN/frr/zebra.conf"  -i "$RUN/frr/zebra.pid"  || { warn "zebra n'a pas démarré"; return 1; }
  sleep 1
  $D/ospf6d -d -N "$NODE" -f "$RUN/frr/ospf6d.conf" -i "$RUN/frr/ospf6d.pid" || { warn "ospf6d n'a pas démarré"; return 1; }
  echo frr > "$RUN/routing"
}
