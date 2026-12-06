#!/bin/sh
N="${NODE:-$(hostname)}"
[ -n "$new_dhcp6_name_servers" ] && echo "$new_dhcp6_name_servers" | awk '{print $1}' | tee -a "/run/fhs/$N/dns.hist" > "/run/fhs/$N/dns"
exit 0
