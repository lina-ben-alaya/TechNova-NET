---
name: soc-log-analysis-cisco
description: Analyser des journaux Syslog d'équipements Cisco IOS (pare-feu, routeurs, switchs) pour détecter scans de ports, reconnaissance interne, mouvements latéraux depuis la DMZ, force brute et compromission de comptes, puis produire un rapport d'incident. Utiliser dès qu'un fichier de journaux Cisco est fourni.
---

# Compétence : analyse de journaux Cisco (réseau TechNova-NET)

Extension de la compétence `soc-log-analysis` (journaux Linux auth.log) aux messages Cisco IOS.

## Messages à reconnaître

| Message Cisco | Signification | Champs à extraire |
|---|---|---|
| `%SEC-6-IPACCESSLOGP` | Paquet TCP/UDP refusé par une ACL journalisée | ACL, protocole, IP:port source, IP:port destination |
| `%SEC-6-IPACCESSLOGDP` | Paquet ICMP refusé | ACL, IP source, IP destination, type/code ICMP |
| `%SEC_LOGIN-4-LOGIN_FAILED` | Échec d'authentification (SSH/console) | utilisateur, IP source, port local |
| `%SEC_LOGIN-5-LOGIN_SUCCESS` | Connexion réussie | utilisateur, IP source |
| `%SEC_LOGIN-1-QUIET_MODE_ON` | Blocage automatique des connexions (`login block-for`) | IP source |

Format d'une ligne collectée : `Mmm JJ HH:MM:SS EQUIPEMENT %MESSAGE`.

## Étapes

1. Charger le fichier avec Python (script de référence : `scripts/soc_guardian_analyse.py`).
2. Extraire les refus d'ACL et les événements de connexion avec des expressions régulières.
3. Appliquer les seuils D1 à D6 de la « Politique de sécurité SOC TechNova » :
   - D1 Scan de ports : ≥ 5 ports refusés par OUTSIDE-IN pour une même IP en 5 min → T1046, MOYENNE
   - D2 Reconnaissance : ≥ 3 destinations internes refusées par INVITES-IN pour une même IP en 5 min → T1018, MOYENNE
   - D3 Mouvement latéral : tout refus DMZ-IN vers 10.0.0.0/8 → T1021, CRITIQUE
   - D4 Force brute : ≥ 5 LOGIN_FAILED d'une même IP en 5 min → T1110.001, MOYENNE
   - D5 Compromission : échecs puis LOGIN_SUCCESS de la même IP → T1078, CRITIQUE
   - D6 QUIET_MODE_ON : protection déclenchée (information)
4. Vérifier chaque IP par rapport aux règles R1 à R5 (réseaux autorisés).
5. Produire le rapport : INC-AAAAMMJJ-NN, date, équipement, IP, type, MITRE, gravité, règle, preuves, actions.
6. Proposer les commandes Cisco de remédiation **sans les appliquer** (validation humaine obligatoire).

## Code de référence

```python
import re, collections
acl = re.compile(r"list (\S+) denied (\w+) ([\d.]+)(?:\((\d+)\))? -> ([\d.]+)(?:\((\d+)\))?")
fails = collections.Counter()
for l in open("technova_syslog.log", encoding="utf-8"):
    if "LOGIN_FAILED" in l:
        fails[re.search(r"Source: ([\d.]+)", l).group(1)] += 1
print(fails.most_common())
```
