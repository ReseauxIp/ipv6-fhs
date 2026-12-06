# Image unique pour tous les nœuds du laboratoire (le rôle est donné par lab/init/<noeud>.sh)
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \
      iproute2 iputils-ping nftables radvd kea-dhcp6-server isc-dhcp-client \
      tcpdump iperf3 python3 python3-scapy python3-matplotlib thc-ipv6 ndisc6 procps psmisc curl frr tshark \
    && rm -rf /var/lib/apt/lists/*
CMD ["sleep", "infinity"]
