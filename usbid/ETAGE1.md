# Étage 1 — nommer le contrôleur : recensement (29/12/2026)

Relevé par lecture du code source des outils ouverts listés plus bas.
**Rien n'a été essayé sur une vraie clé.** « Lecture » = la commande est utilisée
comme telle par ces outils ; aucun document constructeur ne le garantit.

## Règle de base

Un même code de commande peut faire autre chose sur un contrôleur d'une autre
marque. Donc : reconnaître la famille d'abord, et n'envoyer que les commandes de
cette famille. Jamais d'essai à l'aveugle.

## Étape sûre : INQUIRY étendu

`12 00 00 00 4F 00` est une commande SCSI standard, sans risque particulier.
La réponse contient souvent une signature :

| octets de la réponse | valeur | famille |
|---|---|---|
| 0x05 ou 0x35 | `smi` | Silicon Motion |
| 0x24 | `PMAP` (aussi `FFAP1234`, `SMHD4321`) | Phison |
| 0x24 | `iCreate ` | iCreate |
| 0x24 | `APPOTECH` | SiliconGo / Appotech |
| 0x24 | `UTFF`, `Utff`, `ITEu` | ITE |
| 0x28 | `SPECF`, `BWSE1`, `BWSE2` | IS918 (Innostor) |

## Commandes propriétaires par famille

| famille | commandes de lecture | ce qu'on obtient | sources |
|---|---|---|---|
| Phison | `06 05`, `06 56` | modèle (0x17E-0x17F), firmware ; ID flash | 5 outils |
| Silicon Motion | `F0 2A`, `F0 06`, `F0 20`, `F0 04` | modèle (0x1AE), version (0x190) ; ID flash | 3 outils |
| Alcor | `9A`, `FA 0E`, `FA 00` | code puce ; firmware ; ID flash | 2 à 3 outils |
| Chipsbank | `E3 01`, `EA 01`, `EA 1B` | infos ; ID flash | 1 seul outil |
| Innostor | `FC ...` + `INQU` / `NFTL` / `NAND` | infos ; ID flash | 1 seul outil |
| FirstChip | **aucune trouvée** | — | — |

FirstChip : seul repère, l'identifiant USB `FFFF:1201`, que prennent les
FC1178/FC1179 dont le firmware ne démarre plus.

## À ne jamais envoyer

| commande | effet |
|---|---|
| Phison `06 06`, `06 B1` | écriture (configuration, firmware) |
| Phison `06 BF`, `06 B3` | bascule de mode |
| Phison `06 1D` | « init » utilisée par ChipGenie, effet non documenté |
| Skymedi `C1 ...` | écriture de registres : ChipGenie en fait pour lire l'ID flash |
| SSS/Toshiba `FF 2D`, `FF 08` | reset |
| Alcor `D0 ...` | accès brut à la NAND |

## Outils ouverts existants

| outil | langage, licence | remarques |
|---|---|---|
| github.com/4e696b6f/usb-flash-id | C, MIT | sysfs + SG_IO, clés sans disque, SMI et Phison. Audité (commit 2370104) : aucune écriture, sept commandes SCSI figées. Compile, tests OK. Ne nomme pas FFFF:1201 ; modèle exact seulement pour Phison |
| github.com/xinaovo/ChipGenie | Rust, MIT | le plus de familles, mais parle à l'USB sans passer par le pilote noyau, et envoie des écritures de registres (Skymedi) et des resets (SSS) |
| github.com/dlenski/veryflashy | Python, GPL-3 | Phison, Alcor, iCreate, Appotech, PL2530 |
| github.com/Retro-Junk/chipinfo | Python, MIT | Phison, SMI, Alcor ; arrêté en 2019 |

ChipGenie fournit un convertisseur de `Chips.wdb` (XOR + GBK vers TOML), mais
pas la base elle-même : elle vient de ChipGenius. Usage privé seulement, ne pas
la redistribuer.
