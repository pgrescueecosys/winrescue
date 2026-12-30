# cloneur — clonage de système « resize-aware »

Cloner un Windows (ou Linux) vers un disque de taille différente en faisant les bons
choix par défaut, là où gparted/Clonezilla n'exposent que la plomberie.

État : **V1 — agrandir, même taille, rétrécir**, choix manuels, recalage BCD sur MBR.
Validé sur un vrai Windows 7 MBR (32 → 60 Gio : démarre, chkdsk propre) et sur un vrai
Windows 11 BitLocker, copié en clair vers un disque plus grand (démarre).

## Crates

| crate       | rôle                                                                        |
|-------------|-----------------------------------------------------------------------------|
| `clonecore` | cœur **sans dépendance** : types de disque + **planificateur** (fonction pure) |
| `ptable`    | lecture **GPT/MBR** (classée + brute, pour réécrire avec les mêmes identifiants) |
| `fsprobe`   | sonde offline : espace utilisé, **clusters utilisés NTFS**, hibernation, dirty, BitLocker — partagée avec `winvol` |
| `blkcopy`   | copie **tolérante aux erreurs façon ddrescue** : 2 passes, saut des zones abîmées, **mapfile ddrescue**, reprise |
| `executor`  | déroule le plan : garde-fous, tables, overlay de rétrécissement, copie, recalages, resize, vérification ; **dry-run** |
| `clone-cli` | binaire `cloneur` : `disques`, `plan`, `run`, et `serveur` (l'aide root de l'interface) |
| `cloneur-gui` | **interface egui** (assistant), en utilisateur ; le travail root passe par `pkexec cloneur server` |

## Interface graphique

`cloneur-gui` (menu Système › Cloneur de disque) : Source → Cible → Plan → Copie → Fin.

- Le **plan** : barre source au-dessus, barre cible en dessous, **même échelle**
  (sauf écart > 4), une couleur par partition, partie foncée = espace utilisé,
  bandes qui relient chaque partition à sa place ; survol = détails.
- La **copie** : partition en cours en haut (débit, temps restant), **carte des
  secteurs en direct** (copié / à lire / à reprendre / illisible / non utilisé),
  étapes cochées, journal. **Annuler** sauve la carte ; **Reprendre** repart de là.
- Les disques : modèle, n° de série, mini-barre des partitions, **SMART et
  température** ; le disque système, la clé de démarrage et les disques montés ne
  sont pas proposés comme cible.
- L'interface tourne **en utilisateur**. Elle lance **une seule fois**
  `pkexec cloneur server` (règle polkit fournie : message clair). Le serveur refait
  lui-même tous les garde-fous (il ne croit pas l'interface sur parole) et, si
  l'interface se ferme, annule proprement la copie en cours.
- Polices de symboles intégrées : pas de carrés vides sur un live sans police emoji.

## Utilisation

```sh
cargo install --path clone-cli                       # → ~/.cargo/bin/cloneur
cloneur disks                                        # l'inventaire (root pour lire les tables)
cloneur plan /dev/sda --to /dev/nvme0n1              # le plan, rien n'est écrit
cloneur run  /dev/sda --to /dev/nvme0n1 --dry-run    # chaque action détaillée, rien n'est écrit
cloneur plan /dev/sda --to /dev/sdb --resize 4       # c'est #4 (D:) qui prend la place, pas C:
cloneur plan /dev/sda --to /dev/sdb --resize 3 --size 120G     # C: à 120 Gio, le reste libre en fin
cloneur plan /dev/sda --to /dev/sdb --resize 1 --size 500M     # réservée à 500 Mio, C: prend le reste
sudo cloneur bitlocker /dev/sda                      # partitions BitLocker : protections, où trouver la clé
sudo cloneur plan /dev/sda --to /dev/sdb --decrypt 3  # ouvre #3 (clé demandée) : copie en clair, redimensionnable
sudo cloneur windows /dev/sda                        # références BCD / lettres → partitions (lecture seule)
sudo $(which cloneur) run /dev/sda --to /dev/nvme0n1 # pour de vrai (confirmation exigée)
```

`sudo` réinitialise le PATH : passer le chemin complet du binaire (et pas `sudo cargo
run`, qui compilerait en root). Avec `CARGO_TARGET_DIR`, le binaire de `cargo build`
est dans `$CARGO_TARGET_DIR/debug/cloneur`.

Options de `run` (en anglais ; les anciens noms français — `--creer-image`, `--reprendre`… — restent acceptés) : `--dry-run`, `--create-image [TAILLE]` (cible = image à créer, à la taille de la source si TAILLE est omise ; pas
créée en dry-run), `--workdir DOSSIER` (cartes de reprise + `journal.txt` ; défaut
`<image>.cloneur/` à côté de l'image, `/var/tmp/cloneur/<nom>` pour un disque ;
sur un système live, `/var/tmp` est en mémoire : à mettre sur un vrai disque), `--overlay auto|dm|file` (rétrécissement),
`--resume` (reprise après interruption), `--confirm JETON` (scripts),
`--resize N` / `--size T` (choix manuels, aussi dans `plan` ; dans l'interface :
« Ajuster le plan »). Un choix impossible (ESP/MSR, taille sous l'espace utilisé +
256 Mio, ou plus grande que la place) est **refusé**, jamais exécuté.

**Disque fragile** (source qui lâche, qui chauffe) :
- `--read-timeout N` : le disque abandonne un secteur au bout de N s (**SCT ERC**,
  via smartctl, si le disque le gère) et le noyau attend N + 10 s (N si pas d'ERC)
  au lieu de 30 s. Valeurs d'origine **rétablies à la fin**, même en cas d'erreur.
- `--error-pause S` : pause de S s après chaque erreur de lecture (laisser refroidir).
- Toujours, sur une source bloc : lecture **directe** (O_DIRECT), par blocs de 1 Mio :
  rien n'est lu autour, dans les zones abîmées. Avec `--read-timeout`, la lecture
  anticipée du noyau est aussi coupée, puis rétablie.
- Exemple : `sudo cloneur run /dev/sdb --to /dev/sdc --read-timeout 3 --error-pause 5`
- **Déconnexion en pleine copie** (alimentation, chaleur, adaptateur USB) : la source
  est suivie par son **n° de série et sa taille**. Si elle quitte le bus, la copie se
  met en **pause** (bandeau dans l'interface), attend qu'elle revienne — même sous un
  autre nom (sdc → sdd) — réapplique les réglages ci-dessus et **relit le même bloc** :
  rien n'est marqué illisible à tort. Un autre disque branché entre-temps est ignoré.
  « Annuler » pendant l'attente garde la carte ; une **reprise** vérifie que c'est bien
  le même disque (`source.id` dans le dossier de travail).
- Mieux vaut **une image** (`--to archive.img --create-image`) qu'un disque comme
  cible quand la source est très abîmée : chaque reprise repart de la carte.

**BitLocker** : sans clé, la partition est copiée telle quelle, chiffrée, à sa taille.
Avec `--decrypt N` (ou « Déverrouiller » dans l'interface), elle est ouverte en
lecture seule et **copiée en clair** : blocs utilisés seulement, redimensionnement
possible. Clé acceptée : récupération (48 chiffres, les groupes mal recopiés sont
désignés), mot de passe, fichier `.BEK` ou `.txt` de Windows (`--decrypt 3:cle.txt`),
ou rien si la protection est suspendue. La clé ne passe jamais dans une ligne de
commande ni dans le journal. Nécessite `cryptsetup` (et `dislocker` pour une protection
suspendue). Un chiffrement pas terminé doit être fini par Windows d'abord.
Windows 11 peut rechiffrer le clone tout seul, avec une **nouvelle** clé de récupération :
vérifier avec `manage-bde -status C:` et la sauvegarder (celle de la source ne l'ouvrira pas).

**Images disque** : un fichier **brut** (lisible par losetup, QEMU,
`VBoxManage convertfromraw`, dd, photorec…), **creux** (seul l'utilisé occupe de la
place), plus une **fiche** `archive.img.cloneur.json` écrite à côté : disque d'origine
(modèle, n° de série, SMART), date, **zones illisibles** (mises à zéro dans l'image),
déconnexions. Réutilisée en source, l'image dit au plan ce qui a été perdu et sur
quelle partition (chkdsk / fsck conseillé). Sans fiche, l'image reste utilisable.
- Interface : « 📂 Ouvrir une image… » (source), « 💾 Créer une image… » (cible),
  ou `cloneur-gui archive.img`. Image et fiche sont rendues à l'utilisateur.
- L'image d'**une seule partition** (ntfsclone, dd de /dev/sdb1) est refusée avec
  un message clair : le cloneur copie des disques entiers.
  (et un ventilateur sur le disque).

Avant d'écrire, `run` refuse si : la cible est la source (même via un lien, ou une
partition de la source), une partition de la cible est montée ou en swap, la cible
est tenue par device-mapper/RAID/LUKS, la source est montée en écriture, ou les tailles
de secteur diffèrent. Puis il affiche modèle / n° de série / taille et demande de
**taper les 4 derniers caractères du n° de série** (`OUI` pour une image).

`run` en réel demande **root** (losetup pour redimensionner et vérifier). Codes de
sortie : 0 ok, 1 refus/erreur, 3 terminé mais avec des secteurs illisibles.

## Choix par défaut

- La 1re partition ne bouge pas (GRUB BIOS) ; seule la fin du disque est réaménagée.
- WinRE après C: → **déplacée en fin de disque** ; c'est **C:** qu'on agrandit.
- **C:** = le NTFS qui a un dossier `Windows` à la racine (C:, D: et la « Réservé au
  système » ont le même type) ; à défaut, la plus grande. La petite NTFS avant C: d'un
  disque MBR est la **Réservé au système** : elle garde sa place et sa taille.
- **MBR, partition déplacée** : Windows y désigne une partition par (signature,
  offset). Le cloneur recale `\Boot\BCD` (gestionnaire, Windows, WinRE, son SDI) et
  `MountedDevices` dans `SYSTEM` (lettres), via la crate `hive`. Une copie « avant »
  de chaque ruche reste dans le dossier de travail ; chaque fichier est relu après
  écriture ; une ruche avec un journal en attente est refusée.
- Les partitions non redimensionnées gardent leur **taille exacte** au secteur près.
- **Identifiants conservés** : GUID du disque et des partitions, noms, attributs,
  signature MBR, code de boot. (Ne pas rebrancher la source sur la même machine.)
- Copie des **seuls clusters utilisés** pour NTFS (plus le boot de secours, hors bitmap).
- Secteurs illisibles : **mis à zéro sur la cible**, notés dans la mapfile ; on
  continue. La mapfile s'ouvre avec `ddrescueview`.
- **Rétrécir** : sur un overlay copie-sur-écriture de la source, **avant toute
  écriture sur la cible** (si ntfsresize/resize2fs refuse, la cible reste intacte),
  puis copie du FS rétréci. La source n'est jamais écrite.
  - `dm` (défaut si disponible) : partition source ouverte **en lecture seule** (jamais par un loop : il rendrait des zéros sans erreur si le disque se déconnecte) + device-mapper
    `snapshot` ; les écritures de l'outil vont dans un COW creux du dossier de travail.
  - `fichier` (repli) : blocs utilisés copiés dans un fichier creux du dossier de
    travail (il faut la place de l'espace utilisé ; vérifié avant de commencer).
- Après un redimensionnement NTFS, ntfsresize marque le volume : **Windows passe
  chkdsk au 1er démarrage, c'est normal**. Pour re-cloner ce volume avant cela :
  `ntfsfix -d` (le cloneur refuse de redimensionner un volume dirty).
- Hidden sectors recalés sur le boot principal **et** sur la copie de secours, qu'elle
  soit au secteur « total_sectors » (formatage Windows) ou au dernier secteur de la
  partition (là où ntfsresize la range).
- Vérification finale : table relue, `ntfsresize --info` / `e2fsck -fn` sur chaque FS.

## Paquets .deb

`../paquets/faire-debs.sh` construit `cloneur`, `hivedit`, `hive-cli` et `winvol` dans
`../paquets/dist/` (dépendances calculées ; les binaires exigent la glibc de la machine
de construction ou plus récente — 2.39 depuis Ubuntu 24.04).
Installer : `sudo apt install ./paquets/dist/*.deb`.

## Tester sans risque

```sh
./outils/img-test.sh /tmp/lin.img 512 120                  # disque GPT + ext4 rempli
sudo ./outils/disque-windows-test.sh /tmp/win.img 2048 200 # ESP, MSR, C: NTFS, WinRE (+ md5)
cloneur run /tmp/win.img --to /tmp/copie.img --create-image 4G --dry-run
sudo $(which cloneur) run /tmp/win.img --to /tmp/copie.img --create-image 4G
sudo $(which cloneur) run /tmp/win.img --to /tmp/petit.img --create-image 1200M --overlay dm
sudo ./outils/verif-clone.sh /tmp/win.img /tmp/petit.img   # contrôles indépendants
cargo test        # + tests sur vrais NTFS/ext4 si ntfs-3g et e2fsprogs sont installés
```

Validé (images, outils indépendants : `sgdisk -v`, GUID, md5 de chaque fichier relu par
ntfs-3g / debugfs, `e2fsck`, `fsck.vfat`, secteurs de boot) :
- Windows 2 → 4 Gio (agrandir), 2 → 2 Gio (rien ne bouge), 2 → 1,2 Gio (rétrécir),
  puis le clone rétréci → 3 Gio : fichiers intacts à chaque fois ;
- ext4 512 Mio → 1 Gio et 1 Gio → 600 Mio ;
- source identique (md5) avant et après chaque rétrécissement.

L'overlay **device-mapper** n'a pas pu être testé dans l'environnement de développement
(pas de device-mapper) : seul l'overlay **fichier** y a été validé. Les deux ne
diffèrent que par la mise en place de l'overlay.

## Pas encore fait

- **ext4 : copie des seuls blocs utilisés** (pour l'instant copie intégrale).
- Disque fragile : lecture O_DIRECT (contourner le cache du noyau) — le reste est fait.
- chkdsk sans reboot (WinPE/WinRE dans QEMU) ; MBR étendu (logiques).
