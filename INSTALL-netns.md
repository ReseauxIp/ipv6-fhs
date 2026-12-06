# Lancer le laboratoire SANS Docker (espaces de noms Linux)

Utile si Docker/Containerlab ne sont pas disponibles. Même topologie, mêmes
noms d'interfaces, mêmes résultats. Tout tourne dans des espaces de noms réseau.

## Paquets à installer sur l'hôte (Ubuntu 22.04 / 24.04)

    sudo apt update
    sudo apt install -y iproute2 nftables radvd kea-dhcp6-server isc-dhcp-client \
        tcpdump iperf3 python3 python3-scapy python3-matplotlib thc-ipv6 ndisc6 \
        procps psmisc frr tshark

L'IPv6 doit être actif dans le noyau de l'hôte (ne pas avoir `ipv6.disable=1`
sur la ligne de commande du noyau : vérifier avec `cat /proc/cmdline`).

FRR n'a pas besoin d'être démarré par systemd : le laboratoire lance zebra et
ospf6d lui-même dans les espaces de noms de r1 et r2 (s'il est absent, les
routeurs passent en routes statiques et `make check-infra` le signale).

### Noyau (WSL2 ou noyau recompilé)

Les VLAN demandent le filtrage VLAN du pont et le module 802.1Q :

    zcat /proc/config.gz | grep -E 'BRIDGE_VLAN_FILTERING|VLAN_8021Q|CONFIG_DUMMY='

Les trois options doivent valoir `y` (ou `m`). Sans elles, le laboratoire
démarre quand même avec un LAN à plat et l'avertissement est écrit dans
`/run/fhs/sw1/warnings.log`.

## Utilisation

    sudo ./lab/netns.sh up      # déploie (équivaut à make up en mode Docker)
    make check                  # vérifie le LAN
    make protect                # état B
    make run TRIALS=10          # campagne complète
    make analyze
    make check-infra            # VLAN, plan /48, OSPFv3
    make nonreg                 # non-régression (état B)
    make capture && make wireshark   # captures et analyse Wireshark
    make demo ID=a1             # démonstration
    sudo ./lab/netns.sh down    # détruit

Les commandes `make attack`, `make protect`, `make unprotect`, `make run` et
`make analyze` fonctionnent de la même façon dans les deux modes : le script
`lab/nx` détecte le mode via le fichier `.backend`.
