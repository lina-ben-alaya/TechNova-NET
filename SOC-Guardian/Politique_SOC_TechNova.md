# Politique de sécurité et de réponse aux incidents – TechNova Solutions

*Document interne v1.0 – adapté de la politique NetSecure (projet SOC-Guardian) au réseau TechNova-NET.*

## 1. Objet

Ce document définit les règles d'accès au réseau TechNova, les seuils de détection appliqués par l'équipe SOC
(SOC-Guardian) sur les journaux Syslog des équipements, et la conduite à tenir en cas d'incident.

## 2. Règles d'accès

| Règle | Énoncé | Mécanisme sur la maquette |
|---|---|---|
| R1 | L'administration des équipements se fait uniquement en SSHv2 avec un compte nominatif ; Telnet et le compte root sont interdits. | `transport input ssh`, `login local` |
| R2 | Seul le VLAN Technique 10.10.30.0/24 est autorisé à se connecter en SSH aux équipements. | ACL `MGMT-SSH` |
| R3 | Le VLAN Invités 10.10.50.0/24 n'a accès à aucun réseau interne 10.0.0.0/8 (Internet uniquement). | ACL `INVITES-IN` |
| R4 | La DMZ 10.10.60.0/24 ne doit initier aucun flux vers le réseau interne. | ACL `DMZ-IN` |
| R5 | Depuis Internet, seuls le serveur Web publié (172.16.0.3 : 80/443) et le pair VPN sont joignables. | ACL `OUTSIDE-IN` + CBAC |

## 3. Seuils de détection

| Réf. | Événement (journaux Cisco) | Seuil | Classification | MITRE ATT&CK |
|---|---|---|---|---|
| D1 | Refus `OUTSIDE-IN` d'une même IP externe vers des ports différents | ≥ 5 ports en 5 min | Scan de ports – MOYENNE | T1046 |
| D2 | Refus `INVITES-IN` d'une même IP invitée vers des hôtes internes différents | ≥ 3 destinations en 5 min | Reconnaissance du réseau interne – MOYENNE | T1018 |
| D3 | Refus `DMZ-IN` : flux initié par un serveur de la DMZ vers le réseau interne | 1 occurrence | Mouvement latéral depuis la DMZ – CRITIQUE | T1021 |
| D4 | `%SEC_LOGIN-4-LOGIN_FAILED` depuis une même IP | ≥ 5 en 5 min | Force brute – MOYENNE | T1110.001 |
| D5 | Échecs de connexion suivis d'un `%SEC_LOGIN-5-LOGIN_SUCCESS` depuis la même IP | 1 occurrence | Compromission probable – CRITIQUE | T1078 |
| D6 | `%SEC_LOGIN-1-QUIET_MODE_ON` | 1 occurrence | Protection automatique déclenchée – information | – |

## 4. Actions de réponse

- **FAIBLE** : surveillance, aucune action.
- **MOYENNE** : blocage de l'IP source sur le pare-feu FW-SIEGE (entrée en tête de l'ACL concernée) pendant 24 h,
  signalement au responsable réseau.
- **CRITIQUE** : blocage immédiat de l'IP, isolement de l'équipement source (port du switch désactivé ou placé
  dans le VLAN 999), désactivation / réinitialisation du compte concerné, analyse de l'équipement, escalade au RSSI
  sous 15 minutes.

Toute modification de configuration proposée par SOC-Guardian doit être validée par un administrateur avant application.

## 5. Format du rapport d'incident

Tout rapport contient : identifiant (INC-AAAAMMJJ-NN), date, équipement ayant journalisé, IP source, type d'attaque,
référence MITRE ATT&CK, gravité, règle de la politique, preuves (extraits de journaux), actions recommandées.

## 6. Contacts (fictifs)

- Équipe réseau : reseau@technova.tn
- RSSI : rssi@technova.tn
