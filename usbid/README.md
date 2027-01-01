# usbid — identification des périphériques de stockage USB (Linux)

Équivalent natif et offline de la partie **identification** de ChipGenius, pour
la clé de dépannage. Lit les informations bas niveau d'une clé/disque USB
directement sous Linux, sans Wine (ChipGenius ne fonctionne pas sous Wine :
Wine n'expose pas la détection des périphériques USB de l'hôte).

Volontairement découpé en étages, du plus fiable au plus ambitieux :

| étage | rôle | état | privilège |
|-------|------|------|-----------|
| **0** | descripteurs USB + INQUIRY SCSI + capacité, via **sysfs** | **fait** | aucun |
| 1 | identification du **contrôleur** par commandes vendeur (SG_IO) | à venir | root |
| 2 | décodage de l'**ID flash** → fabricant/référence NAND (source de données à trouver) | à venir | root |

La **réparation** (MPTool qui reflashe le contrôleur) reste hors périmètre :
c'est du natif Windows par vendeur, à lancer côté WinPE/Ventoy.

## Crates

| crate        | rôle                                                                 |
|--------------|----------------------------------------------------------------------|
| `usbid-core` | cœur **zéro dépendance**, UI-agnostique : lecture sysfs, types        |
| `usbid-cli`  | binaire `usbid` : rapport texte ou JSON                              |

## Build / run

```sh
cargo build --release -p usbid-cli
./target/release/usbid              # état de chaque clé et marche à suivre
./target/release/usbid --details    # + toutes les infos techniques
./target/release/usbid --all        # clé introuvable ? tous les périphériques USB
./target/release/usbid --json       # pour les scripts
```

Principe : la commande sans option doit suffire. Le verdict dit l'état de la clé
puis quoi faire, avec les commandes prêtes à copier. Le contrôleur affiché est
« probable » : il est déduit du VID/PID, que le firmware peut falsifier.

Tests (sans matériel, y compris sous Windows — fausse arborescence sysfs dans
le dossier temporaire) :

```sh
cargo test -p usbid-core
```

Étage 0 ne demande aucun privilège : il ne lit que `/sys`. Rien n'est écrit.

## Étage 0 — ce qu'il remonte

Par périphérique : nœud bloc + `sgN`, VID/PID, chaînes fabricant/produit,
numéro de série, version (bcdDevice), vitesse négociée, conso max, l'INQUIRY
SCSI standard (vendor/product/revision) et la capacité. C'est la moitié
« infos device » de ChipGenius, de façon fiable.

L'énumération part du bus USB, pas des disques : une clé dont le contrôleur
répond encore mais qui ne présente plus de disque est listée (« AUCUN DISQUE »),
de même qu'une clé à capacité nulle. Une clé qui n'est plus énumérée du tout par
le noyau n'apparaît pas dans sysfs : voir `dmesg`.

Ce qu'il ne fait **pas encore** : nommer la puce contrôleur (Phison, SMI,
Alcor…) ni la puce flash — ça demande d'interroger le périphérique avec des
commandes propriétaires (étage 1), ce que Linux permet via SG_IO.

## Licence

GPL-3.0-or-later.
