"""SOC-Guardian – analyse des journaux Syslog Cisco du réseau TechNova-NET.

Usage :  python soc_guardian_analyse.py ..\\Logs\\technova_syslog_2026-11-19.log
Produit : incidents.json (détections) et un résumé à l'écran.
Applique les seuils D1 à D6 de la « Politique de sécurité SOC TechNova ».
"""
import collections
import datetime
import ipaddress
import json
import re
import sys

YEAR = 2026
WINDOW = datetime.timedelta(minutes=5)
# Format collecté (syslog) : "Nov 19 14:13:29 FW-SIEGE %SEC-6-...: message"
LINE = re.compile(r"^(\w{3}\s+\d+ \d\d:\d\d:\d\d) (\S+) (%\S+): (.*)$")
# Format brut "show logging" copié depuis la console : ".Nov 19 14:13:29.123 CET: %SEC-6-...: message"
RAW = re.compile(r"^[*.]?(\w{3}\s+\d+ \d\d:\d\d:\d\d)(?:\.\d+)?(?: [A-Z]{2,5})?:\s*(%[^:\s]+): (.*)$")
TAIL = re.compile(r" at \d\d:\d\d:\d\d \w+ \w{3} \w{3} \d+ \d{4}$")
ACL = re.compile(r"list (\S+) denied (\w+) ([\d.]+)(?:\((\d+)\))? -> ([\d.]+)(?:\((\d+)\))?")
SRC = re.compile(r"Source: ([\d.]+)")
USER = re.compile(r"user: ([^\]]*)\]")
INTERNE = ipaddress.ip_network("10.0.0.0/8")


def load(path, device=None):
    """Lit un journal collecté OU une sortie brute de « show logging ».
    Pour le format brut, le nom de l'équipement vient de --equipement ou du nom du fichier (ex. FW-SIEGE.txt)."""
    import os
    dev_default = device or os.path.splitext(os.path.basename(path))[0]
    events = []
    for raw in open(path, encoding="utf-8", errors="replace"):
        line = TAIL.sub("", raw.strip())
        m = LINE.match(line)
        if m:
            stamp, dev, code, msg = m.groups()
        else:
            r = RAW.match(line)
            if not r:
                continue
            stamp, code, msg = r.groups()
            dev = dev_default
            line = f"{' '.join(stamp.split())} {dev} {code}: {msg}"
        t = datetime.datetime.strptime(f"{YEAR} {' '.join(stamp.split())}", "%Y %b %d %H:%M:%S")
        ev = {"t": t, "dev": dev, "code": code, "msg": msg, "raw": line}
        a = ACL.search(ev["msg"])
        if a:
            ev.update(acl=a.group(1), proto=a.group(2), src=a.group(3), dst=a.group(5), dport=a.group(6))
        s = SRC.search(ev["msg"])
        if s:
            ev["src"] = s.group(1)
            u = USER.search(ev["msg"])
            ev["user"] = (u.group(1).strip() if u else "") or "(non journalisé)"
        events.append(ev)
    return sorted(events, key=lambda e: e["t"])


def in_window(evs):
    """Plus grand nombre d'événements tenant dans une fenêtre glissante de 5 min."""
    best, j = 0, 0
    for i in range(len(evs)):
        while evs[i]["t"] - evs[j]["t"] > WINDOW:
            j += 1
        best = max(best, i - j + 1)
    return best


def analyse(events):
    inc = []

    # D1 – scan de ports depuis Internet (OUTSIDE-IN)
    by = collections.defaultdict(list)
    for e in events:
        if e.get("acl") == "OUTSIDE-IN" and e.get("dport"):
            by[e["src"]].append(e)
    for ip, evs in by.items():
        ports = sorted({int(e["dport"]) for e in evs})
        if len(ports) >= 5:
            inc.append(dict(regle="D1", type="Scan de ports depuis Internet", mitre="T1046 – Network Service Discovery",
                            gravite="MOYENNE", ip=ip, dev=evs[0]["dev"], nb=len(evs), debut=evs[0]["t"], fin=evs[-1]["t"],
                            detail=f"{len(ports)} ports sondés sur 172.16.0.1 : {', '.join(map(str, ports))}",
                            preuves=[e["raw"] for e in evs[:4]],
                            actions=["Bloquer l'IP 24 h en tête de l'ACL OUTSIDE-IN de FW-SIEGE",
                                     "Vérifier qu'aucun service d'administration n'est exposé sur le WAN (R5)",
                                     "Signaler au responsable réseau"],
                            commandes=["ip access-list extended OUTSIDE-IN", f" 5 deny ip host {ip} any log"]))

    # D2 – reconnaissance interne depuis le VLAN invités (INVITES-IN)
    by = collections.defaultdict(list)
    for e in events:
        if e.get("acl") == "INVITES-IN":
            by[e["src"]].append(e)
    for ip, evs in by.items():
        dsts = sorted({e["dst"] for e in evs}, key=lambda x: tuple(map(int, x.split("."))))
        if len(dsts) >= 3:
            inc.append(dict(regle="D2", type="Reconnaissance du réseau interne depuis le Wi-Fi invités", mitre="T1018 – Remote System Discovery",
                            gravite="MOYENNE", ip=ip, dev=evs[0]["dev"], nb=len(evs), debut=evs[0]["t"], fin=evs[-1]["t"],
                            detail=f"{len(dsts)} hôtes internes visés : {', '.join(dsts)}",
                            preuves=[e["raw"] for e in evs[:4]],
                            actions=["Identifier le terminal invité (bail DHCP, table ARP de SW-CORE)",
                                     "Bloquer l'adresse sur l'ACL INVITES-IN pendant 24 h",
                                     "Rappeler la charte d'usage du Wi-Fi invités"],
                            commandes=["ip access-list extended INVITES-IN", f" 5 deny ip host {ip} any log"]))

    # D3 – mouvement latéral depuis la DMZ (DMZ-IN)
    evs = [e for e in events if e.get("acl") == "DMZ-IN" and ipaddress.ip_address(e["dst"]) in INTERNE]
    if evs:
        srcs = sorted({e["src"] for e in evs})
        cibles = sorted({e["dst"] + (":" + e["dport"] if e.get("dport") else " (ICMP)") for e in evs})
        inc.append(dict(regle="D3", type="Tentative de mouvement latéral depuis la DMZ", mitre="T1021 – Remote Services",
                        gravite="CRITIQUE", ip=", ".join(srcs), dev=evs[0]["dev"], nb=len(evs), debut=evs[0]["t"], fin=evs[-1]["t"],
                        detail=f"Le serveur Web a tenté de joindre : {', '.join(cibles)}",
                        preuves=[e["raw"] for e in evs],
                        actions=["Considérer WEB-DMZ comme compromis : l'isoler (interface Fa2/0 de FW-SIEGE)",
                                 "Analyser le serveur (comptes, processus, journaux) avant remise en service",
                                 "Escalade au RSSI sous 15 minutes"],
                        commandes=["interface FastEthernet2/0", " shutdown"]))

    # D4 / D5 / D6 – force brute et compromission (SEC_LOGIN)
    by = collections.defaultdict(list)
    for e in events:
        if e["code"].startswith("%SEC_LOGIN") and e.get("src"):
            by[e["src"]].append(e)
    for ip, evs in by.items():
        fails = [e for e in evs if "LOGIN_FAILED" in e["code"]]
        succ = [e for e in evs if "LOGIN_SUCCESS" in e["code"]]
        quiet = [e for e in evs if "QUIET_MODE_ON" in e["code"]]
        compromis = [s for s in succ if any(f["t"] < s["t"] for f in fails)]
        bf = in_window(fails) >= 5
        if bf or compromis:
            grav = "CRITIQUE" if compromis else "MOYENNE"
            typ = "Force brute SSH suivie d'une connexion réussie" if compromis else "Force brute SSH"
            mitre = "T1110.001 – Password Guessing ; T1078 – Valid Accounts" if compromis else "T1110.001 – Password Guessing"
            detail = f"{len(fails)} échecs d'authentification SSH (max {in_window(fails)} en 5 min)"
            if compromis:
                detail += f" ; connexion réussie du compte « {compromis[0]['user']} » à {compromis[0]['t']:%H:%M:%S} après des échecs"
            if quiet:
                detail += f" ; blocage automatique « login block-for » déclenché {len(quiet)} fois (D6)"
            preuves = [e["raw"] for e in fails[:2]] + [e["raw"] for e in succ[:1]] + [e["raw"] for e in quiet[:1]]
            inc.append(dict(regle="D4 + D5" if compromis else "D4", type=typ, mitre=mitre, gravite=grav, ip=ip,
                            dev=evs[0]["dev"], nb=len(evs), debut=evs[0]["t"], fin=evs[-1]["t"], detail=detail, preuves=preuves,
                            actions=["Isoler le poste source 10.10.30.5 (ADMIN-TECH) : port Fa1/1 de SW-ACC2 désactivé",
                                     "Réinitialiser le mot de passe du compte admin et vérifier ses sessions (show users)",
                                     "Contrôler les modifications de configuration faites pendant la session",
                                     "Escalade au RSSI sous 15 minutes"] if compromis else
                                    ["Bloquer l'IP source 24 h", "Signaler au responsable réseau"],
                            commandes=["username admin secret <nouveau-mot-de-passe>", "! sur SW-ACC2 :", "interface FastEthernet1/1", " shutdown"]))

    inc.sort(key=lambda i: i["debut"])
    for n, i in enumerate(inc, 1):
        i["id"] = f"INC-{i['debut']:%Y%m%d}-{n:02d}"
    return inc


if __name__ == "__main__":
    # Usage : python soc_guardian_analyse.py FICHIER [FICHIER ...] [--sortie incidents.json]
    #   FICHIER = journal collecté, ou copie de « show logging » nommée d'après l'équipement (FW-SIEGE.txt, SW-CORE.txt)
    args = sys.argv[1:] or ["technova_syslog.log"]
    out = "incidents.json"
    if "--sortie" in args:
        k = args.index("--sortie"); out = args[k + 1]; del args[k:k + 2]
    if len(args) == 2 and args[1].endswith(".json"):  # ancienne syntaxe : journal + fichier de sortie
        out = args.pop()
    events = sorted((e for p in args for e in load(p)), key=lambda e: e["t"])
    incidents = analyse(events)
    print(f"{len(events)} événements analysés – {len(incidents)} incident(s)\n")
    print(f"{'Incident':<16} {'IP source':<14} {'Type':<52} {'Nb':>3}  {'Gravité':<9} MITRE")
    for i in incidents:
        print(f"{i['id']:<16} {i['ip']:<14} {i['type'][:52]:<52} {i['nb']:>3}  {i['gravite']:<9} {i['mitre']}")
    json.dump(incidents, open(out, "w", encoding="utf-8"), ensure_ascii=False, indent=1, default=str)
    print(f"\nDétail : {out}")
