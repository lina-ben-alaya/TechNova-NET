# TechNova-NET – Infrastructure réseau multi-sites sécurisée (GNS3)

Projet d'intégration et infrastructure – **RSI31, ISET Nabeul** (2026-2027)
Réalisé par **Lina Ben Alaya**

Conception, déploiement et sécurisation de l'infrastructure réseau de **TechNova Solutions**
(entreprise fictive de 80 collaborateurs : siège à Nabeul, agence à Sousse), réalisés et validés
sur l'émulateur **GNS3** avec de vrais systèmes Cisco IOS, et supervisés par **SOC-Guardian**,
un analyste SOC assisté par IA.

![Topologie](Topologie_TechNova_GNS3.png)

## Fonctionnalités

| Domaine | Mise en œuvre |
|---|---|
| Segmentation | 7 VLAN au siège (Direction, Administration, Technique, Serveurs, Invités, DMZ, Management), 2 à l'agence, trunks 802.1Q |
| Routage | Inter-VLAN par SVI sur un switch de cœur L3, router-on-a-stick à l'agence, routage statique |
| Redondance | EtherChannel (2 liens) entre le cœur et chaque switch d'accès – 0 perte lors d'une coupure |
| Services | DHCP centralisé avec relais (`ip helper-address`), DNS `technova.local`, NAT/PAT, NTP |
| Sécurité | Pare-feu FW-SIEGE : ACL, inspection d'état CBAC, DMZ avec port-forwarding ; isolation des invités ; cloisonnement de la Direction |
| VPN | IPsec site-à-site Nabeul ↔ Sousse : AES-256, SHA, DH groupe 5, PFS |
| Administration | SSHv2 uniquement, depuis le VLAN Technique ; anti-force brute `login block-for` |
| Supervision | Syslog + **SOC-Guardian** : détection des attaques, classification MITRE ATT&CK, rapports d'incident |

## Contenu du dépôt

| Fichier / dossier | Description |
|---|---|
| `TechNova_GNS3.gns3project` | Projet GNS3 portable (topologie, configurations, base VLAN) |
| `configs/` | Configuration de référence des 19 équipements |
| `SOC-Guardian/` | Prompt et politique SOC TechNova, compétence Cisco, script d'analyse, journaux, rapport d'incidents, procédure de test |
| `Cahier_des_charges_TechNova.docx` | Cahier des charges |
| `Rapport_projet_TechNova_GNS3.docx` | Rapport de projet |
| `pres_TechNova_GNS3.pptx` | Présentation de soutenance |
| `Guide_Demonstration_Jury_TechNova.docx` | Procédure de démonstration des tests T1 à T12 |
| `LISEZ-MOI-GNS3.txt` | Guide de démarrage rapide de la maquette |
| `Topologie_TechNova_GNS3.png` | Diagramme de topologie |
| `Apercu_final_animation.mp4` | Aperçu du final animé de la présentation |

## Ouvrir la maquette

1. Installer **GNS3 2.2** et importer ces images IOS (non fournies, soumises à licence Cisco) :
   - `c7200-spservicesk9-mz.150-1.M.image`
   - `c3640-ik9o3s-mz.image` (IOS 12.4 IP/FW/IDS + IPsec)
   - `c3725-ipbase-mz.124-15.T7.image`
2. Dans GNS3 : **File > Import portable project** > `TechNova_GNS3.gns3project`.
3. **Start all nodes**, attendre 3 minutes, puis suivre `Guide_Demonstration_Jury_TechNova.docx`.

Console recommandée : *Edit > Preferences > General > Console applications > Putty (normal standalone version)*.

## Recette

13 scénarios, tous conformes : connectivité intra/inter-VLAN, DHCP, isolation des invités,
publication Web DMZ, herméticité DMZ → LAN, VPN chiffré (ESP), cloisonnement de la Direction,
SSH uniquement, redondance EtherChannel, et **T12 – détection d'attaques par SOC-Guardian**
(4 incidents détectés, 0 fausse alerte au contre-test).

## SOC-Guardian

```
cd SOC-Guardian/scripts
python soc_guardian_analyse.py ../Logs/technova_syslog_2026-11-19.log
```

Résultat : 4 incidents (scan de ports, reconnaissance depuis le Wi-Fi invités, rebond depuis la DMZ,
force brute SSH suivie d'une connexion réussie). Les scénarios d'attaque sont des **exercices défensifs**
joués sur la maquette. SOC-Guardian propose des actions mais ne modifie jamais un équipement
sans validation d'un administrateur.

## Limites

- VPN en IKEv1 / SHA-1 / DH 5 (limite de l'IOS 12.4 émulé) – cible : IKEv2 / SHA-256 / DH 14.
- Les mots de passe des configurations sont des **valeurs de TP** propres à la maquette.

## Licence et usage

Projet académique réalisé dans le cadre de l'ISET Nabeul. Les images Cisco IOS ne sont pas incluses.
