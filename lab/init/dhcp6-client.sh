#!/usr/bin/env bash
# Client DHCPv6 sans état : redemande les paramètres toutes les 5 s (comme une
# rafraîchissement accéléré) et garde la dernière réponse dans $RUN/dns.
RUN=/run/fhs/$NODE
sleep 3
while true; do
  rm -f "$RUN/probe.leases"
  timeout 4 dhclient -6 -S -1 -d -lf "$RUN/probe.leases" -pf "$RUN/dhclient.pid" -sf "$FHS_ROOT/lab/init/dhcp6-hook.sh" eth1 >/dev/null 2>&1
  d=$(grep -o 'dhcp6.name-servers [^;]*' "$RUN/probe.leases" 2>/dev/null | tail -1 | awk '{print $2}')
  [ -n "$d" ] && echo "$d" > "$RUN/dns"
  sleep 5
done
