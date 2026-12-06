# Sécurité du premier saut IPv6 — RA Guard, DHCPv6 Guard et inspection ND

Mini-projet n° 10, Réseaux IP (RT3, INSAT 2026-2027). Laboratoire reproductible
qui déploie un LAN IPv6 de 9 nœuds (VLAN, plan d'adressage /48, routage FRR/OSPFv3),
rejoue 6 attaques du premier saut, puis active une protection logicielle
(nftables + démon de liaisons + détection) et compare les deux états.

## Démarrage rapide (Docker + Containerlab)

```bash
make images        # construit l'image des nœuds
make up            # déploie les 9 nœuds
make check         # vérifie SLAAC / route / DNS / connectivité (état A)
make check-infra   # S1/S2 : plan /48, VLAN, isolation du VLAN 99, OSPFv3 r1–r2
make attack ID=a1  # rejoue une attaque (faux routeur)
make protect       # état B : protections actives
make attack ID=a1  # même attaque, désormais bloquée
make run TRIALS=10 # campagne complète (A puis B) + analyse
make analyze       # tableaux (results/report_values.md) et graphes
make nonreg        # S6 : RA légitimes, multi-routeurs, mobilité (en état B)
make check-addr    # C4 : adresses opaques RFC 7217 + temporaires RFC 8981 (en état B)
make capture       # S7 : captures pcap de chaque attaque (états A, N, B)
make wireshark     # S7 : analyse -> results/pcap/wireshark_report.md
make demo ID=a1    # S8 : attaque réussie puis neutralisée
make clean
```

## Pièges connus (à lire avant la première exécution)

**Déploiement**

- `make images` avant le premier `make up` : tous les nœuds utilisent l'image
  locale `ipv6-fhs/node:latest`, qui n'existe sur aucun registre.
- Le dépôt est monté en `/lab` dans chaque nœud (`binds: ../:/lab`). Aucun
  `docker cp` n'est nécessaire, mais ne déplacez pas le dépôt après `make up`.
- Les conteneurs s'appellent `clab-ipv6-fhs-<nœud>`. Passez par `./lab/nx <nœud> <cmd>`,
  qui marche aussi en mode espaces de noms (choisi via le fichier `.backend`).
- Aucun nœud n'a systemd. radvd, Kea, zebra/ospf6d, bindingd et le détecteur sont
  lancés par `lab/init/*.sh` et `filter/protect.sh`. Containerlab n'exécute ces scripts
  qu'au déploiement : ne redémarrez jamais un nœud seul (`docker restart`), il perd
  ses liens et sa configuration. Faites `make clean && make up`.
- Les avertissements de démarrage (FRR absent, pas de 802.1Q, LAN à plat) sont dans
  `/run/fhs/<nœud>/warnings.log`. Ils ne bloquent pas le démarrage : lisez-les.

**Services**

- radvd est le seul émetteur de RA. zebra a `ipv6 nd suppress-ra` sur toutes les
  interfaces : ne retirez pas cette ligne, sinon RA Guard ne protège plus rien de
  mesurable (deux sources de RA sur r1). r2 n'émet aucun RA par défaut. Seul
  `make nonreg` le démarre puis l'arrête.
- FRR tourne avec un « pathspace » par nœud : `vtysh -N r1 -c 'show ipv6 ospf6 neighbor'`.
  Sans FRR, r1/r2 passent en routes statiques (`/run/fhs/r1/routing` vaut `static`).
- Kea : pidfile et verrou redirigés vers `/run/fhs/dhcp` (`KEA_PIDFILE_DIR`,
  `KEA_LOCKFILE_DIR`), et Kea n'est lancé qu'une fois l'adresse lien local de eth1
  sortie du DAD (sinon il ne peut pas s'y lier). Journal : `/run/fhs/dhcp/kea.log`.

**États A / B**

- Utilisez toujours `make protect` / `make unprotect`. Un `nft -f` à la main ne met
  pas à jour `.state` et les scripts de mesure étiquettent alors mal les résultats.
- `make protect` relance eth1 de h1/h2 pour appliquer RFC 7217/8981 : leurs adresses
  changent (EUI-64 vers opaque + temporaire). Laissez quelques secondes (RS/RA, DAD,
  apprentissage par bindingd) avant d'attaquer ou de mesurer.
- `sysctl -e` ignore sans erreur une clé absente du noyau. `protect.sh` affiche un
  avertissement si `addr_gen_mode`/`use_tempaddr` ne valent pas 3/2, et
  `make check-addr` le vérifie en détail.
- Chaque relance d'interface en état B crée une nouvelle adresse temporaire, donc une
  liaison de plus dans bindingd (16 par port, expiration 30 min). Après beaucoup de
  relances, de nouvelles adresses peuvent être refusées (`BINDING_QUOTA` dans
  `results/bindingd.jsonl`) et leurs NS/NA rejetés : `make unprotect && make protect`
  vide la table.
- Les ports fiables sont définis par nom d'interface de sw1 (eth1 = r1, eth2 = dhcp,
  eth7 = r2), dans `filter/fhs.nft` et dans les options de `bindingd.py`. Si vous
  recâblez la topologie, modifiez les deux.
- Si `make nonreg` est interrompu pendant le test de mobilité, le port de h2 reste
  renommé eth8 sur sw1 :
  `./lab/nx sw1 sh -c 'ip link set eth8 down; ip link set eth8 name eth4; ip link set eth4 up'`.

**Mesures et captures**

- La copie miroir (tc mirred vers mon) est prise à l'entrée de sw1, avant le filtrage.
  mon voit donc les attaques aussi en état B : une capture `_miroir` ou une alerte du
  détecteur prouve l'émission, pas le blocage. Le blocage se prouve par les compteurs
  nftables de sw1 et par la capture `_h1` (ce que la victime reçoit vraiment).
- WSL2 et certains noyaux n'ont ni nftables famille bridge ni filtrage VLAN du pont :
  utilisez une VM Ubuntu 22.04/24.04 (vérification dans `INSTALL-netns.md`).
- `sudo make selftest` exécute en plus le test d'intégration niveau 2, qui demande root.

## Topologie, VLAN et plan d'adressage

Plan d'adressage du site : **2001:db8:10::/48**, découpé en /64 (l'identifiant de
sous-réseau reprend le numéro de VLAN).

| Préfixe | Usage | Où |
|---|---|---|
| 2001:db8:10::/64 | adresses de bouclage /128 des routeurs (r1 ::1, r2 ::2) | lo de r1, r2 |
| 2001:db8:10:10::/64 | **VLAN 10 utilisateurs** (SLAAC + DHCPv6 sans état) | sw1 eth1–eth5, eth7, eth8 |
| 2001:db8:10:20::/64 | segment serveurs (srv ::10, DNS ::53) | r1 eth2 – srv |
| 2001:db8:10:40::/64 | réseau labo derrière r2 (annoncé en OSPFv3) | r2 dummy0 |
| 2001:db8:10:99::/64 | **VLAN 99 gestion et routage** (r1 ::1, r2 ::2, sw1 ::10) | trunks eth1, eth7 |
| 2001:db8:10:100::/56 … | réserve (nouveaux VLAN, Wi-Fi invités, etc.) | — |

| Port sw1 | Nœud | FHS | VLAN |
|---|---|---|---|
| eth1 | r1 | fiable | trunk : 10 natif + 99 étiqueté |
| eth2 | dhcp (Kea) | fiable | 10 accès |
| eth3, eth4 | h1, h2 | non fiable | 10 accès |
| eth5 | atk | non fiable | 10 accès |
| eth6 | mon | miroir (hors pont) | — |
| eth7 | r2 (second routeur légitime) | fiable | trunk : 10 natif + 99 étiqueté |
| eth8 | libre (test de mobilité) | non fiable | 10 accès |

Routage : FRR (zebra + ospf6d) sur r1 et r2, zone 0, adjacence sur le VLAN 99
uniquement (VLAN 10 et segment serveurs passifs). radvd reste le seul émetteur de
RA (zebra : `ipv6 nd suppress-ra`). r2 n'annonce pas de RA par défaut : la campagne
A/B est donc inchangée ; `make nonreg` l'active pour le test multi-routeurs.
Une ACL sur r1 et r2 empêche le VLAN 10 d'atteindre le VLAN 99 de gestion.

## Sans Docker

Voir `INSTALL-netns.md` : `sudo ./lab/netns.sh up`, puis les mêmes cibles.

## Vérifier le code sans réseau

```bash
make selftest      # syntaxe nftables, trames d'attaque, détecteur, démon de liaisons, analyse d'IID
```

## Arborescence

| Chemin | Composant | Rôle |
|---|---|---|
| `lab/topology.clab.yml`, `lab/init/`, `lab/configs/` | C1 | topologie, VLAN de sw1, configs FRR/radvd/Kea/ACL, init des nœuds |
| `lab/netns.sh`, `lab/nx` | — | mode espaces de noms et lanceur de commandes par nœud |
| `attacks/fhs_attacks.py`, `attacks/attack.sh` | C2 | attaques A1–A6 (scapy ou THC-IPv6) |
| `filter/fhs.nft`, `filter/bindingd.py` | C3 | plan de données nftables + démon de liaisons |
| `filter/accounting.nft` | C6 | compteurs de trames (taux de blocage, faux positifs) |
| `harden/` | C4 | durcissement des postes et du routeur |
| `detect/detector.py` | C5 | détection passive sur la copie miroir |
| `measure/` | C6 | orchestration, mesures, analyse, graphes, tests |
| `measure/infra_check.sh` | S1/S2 | plan /48, VLAN, isolation, OSPFv3 |
| `measure/nonreg.sh` | S6 | non-régression : RA légitimes, multi-routeurs, mobilité |
| `measure/addr_check.sh`, `measure/_iid.py` | C4 | vérification RFC 7217 (adresses opaques, stables) et RFC 8981 (temporaires) |
| `measure/capture.sh`, `measure/pcap_report.py` | S7 | captures Wireshark et leur analyse |
| `demo/demo.sh` | S8 | démonstration d'une attaque neutralisée |
| `filter/protect.sh`, `filter/unprotect.sh` | — | bascule état B / état A |

## États

- **État A** : LAN IPv6 d'entreprise (SLAAC + DHCPv6 sans état), aucune protection.
- **État B** : RA Guard, DHCPv6 Guard, rejet des fragments ND (RFC 6980),
  limitation de débit, inspection ND (table de liaisons IP–MAC–port), durcissement
  (adresses opaques RFC 7217, temporaires RFC 8981, cache de voisins de r1) et détection. `make protect-naive` charge un filtre naïf (contre-exemple pour A6).

Les deux états ne diffèrent que par l'activation de C3/C4/C5 : la comparaison est
donc valable. Voir le rapport dans `docs/`.
