# Laboratoire « sécurité du premier saut IPv6 » – mini-projet 10
# Deux modes d'exécution, choisis automatiquement :
#   - Containerlab (défaut) si l'image est construite : make images puis make up
#   - espaces de noms Linux (sans Docker)             : make up-netns
SHELL := /bin/bash
ROOT  := $(shell pwd)
CLAB  := sudo containerlab -t lab/topology.clab.yml
BACKEND := $(shell cat .backend 2>/dev/null || echo clab)

.PHONY: help images up up-clab up-netns check check-infra protect protect-naive unprotect \
        attack run analyze nonreg check-addr capture wireshark demo clean selftest

help:
	@echo "Cibles : images | up | check | check-infra | protect | unprotect | run | analyze | clean"
	@echo "         nonreg (S6) | check-addr (RFC 7217/8981) | capture + wireshark (S7) | demo ID=a1 (S8)"
	@echo "Sans Docker : make up-netns (puis mêmes cibles check/protect/run)."

images:            ## construit l'image Docker des nœuds
	docker build -t ipv6-fhs/node:latest docker/

up: up-clab         ## déploie le laboratoire (Containerlab)
up-clab:
	@echo clab > .backend
	$(CLAB) deploy
	@echo "Laboratoire déployé. 'make check' pour vérifier."

up-netns:           ## déploie le laboratoire avec des espaces de noms Linux (sans Docker)
	sudo ./lab/netns.sh up
	@echo "Laboratoire (netns) déployé. 'make check' pour vérifier."

check:              ## vérifie SLAAC, route, DNS, connectivité
	@bash measure/check.sh

check-infra:        ## S1/S2 : plan /48, VLAN de sw1, isolation du VLAN 99, FRR/OSPFv3
	@sudo bash measure/infra_check.sh

protect:            ## état B : active RA Guard, DHCPv6 Guard, inspection ND, durcissement, détection
	sudo ./filter/protect.sh
protect-naive:      ## état N : filtre RA Guard naïf (contre-exemple pour A6)
	sudo ./filter/protect.sh naive
unprotect:          ## revient à l'état A
	sudo ./filter/unprotect.sh

attack:             ## make attack ID=a1 DUR=20 K=1
	./lab/nx atk bash /lab/attacks/attack.sh $(ID) $(or $(DUR),20) $(or $(K),1)

run:                ## campagne complète : 6 attaques x 2 états x N essais (TRIALS, défaut 10)
	@bash measure/campaign.sh $(or $(TRIALS),10)

analyze:            ## produit summary.csv, report_values.md et les graphes
	python3 measure/analyze.py results/

nonreg:             ## S6 : RA légitimes, SLAAC/DHCPv6, multi-routeurs (r2), mobilité (à lancer en état B)
	@sudo bash measure/nonreg.sh

check-addr:         ## C4 : adresses opaques RFC 7217 et temporaires RFC 8981 sur h1/h2 (état B)
	@sudo bash measure/addr_check.sh

capture:            ## S7 : captures pcap de chaque attaque (états A, N, B) dans results/pcap
	@sudo bash measure/capture.sh "$(STATES)" "$(ATTACKS)"

wireshark:          ## S7 : analyse des captures -> results/pcap/wireshark_report.md
	python3 measure/pcap_report.py results/pcap

demo:               ## S8 : démonstration attaque réussie puis neutralisée (make demo ID=a1)
	@sudo bash demo/demo.sh $(or $(ID),a1)

selftest:           ## tests hors ligne (syntaxe, paquets, démons) – sans réseau
	@bash measure/selftest.sh

clean:              ## détruit le laboratoire
	@if [ "$(BACKEND)" = netns ]; then sudo ./lab/netns.sh down; else $(CLAB) destroy --cleanup; fi
	@rm -f .backend .state
