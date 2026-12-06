#!/usr/bin/env bash
# Point d'entrée d'initialisation d'un nœud (appelé par Containerlab ou netns.sh)
set -e
export NODE="${1:-$NODE}"
export FHS_ROOT="${FHS_ROOT:-/lab}"
export RUN=/run/fhs/$NODE
mkdir -p "$RUN"
source "$FHS_ROOT/lab/init/common.sh"
source "$FHS_ROOT/lab/init/$( case $NODE in h1|h2) echo host;; *) echo $NODE;; esac ).sh"
