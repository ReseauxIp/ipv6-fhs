#!/usr/bin/env python3
"""detect_delay.py <alerts.jsonl> <attacks.log> <attaque> [max_age]

Délai entre le début de la dernière exécution de l'attaque et la première alerte
pertinente qui la suit. Affiche le délai en secondes, ou rien si pas d'alerte.
"""
import json, sys

ALERT = {"a1": {"ROGUE_RA"}, "a2": {"RA_FLOOD", "ROGUE_RA"}, "a3": {"NDP_SPOOF"},
         "a4": {"ROGUE_DHCP"}, "a5": {"NC_EXHAUST"}, "a6": {"ROGUE_RA", "ND_EXTHDR", "ND_FRAGMENT"}}


def last_start(attacks_log, attack):
    t = None
    try:
        for line in open(attacks_log):
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            if d.get("attack") == attack:
                t = d.get("start")
    except FileNotFoundError:
        pass
    return t


def main():
    alerts, attacks, attack = sys.argv[1], sys.argv[2], sys.argv[3]
    t0 = last_start(attacks, attack)
    if t0 is None:
        return
    want = ALERT.get(attack, set())
    best = None
    try:
        for line in open(alerts):
            line = line.strip()
            if not line:
                continue
            d = json.loads(line)
            if d.get("type") in want and d.get("ts", 0) >= t0:
                if best is None or d["ts"] < best:
                    best = d["ts"]
    except FileNotFoundError:
        return
    if best is not None:
        print(round(best - t0, 3))


if __name__ == "__main__":
    main()
