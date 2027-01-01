# winrescue : dépanner un Windows à l'arrêt

Des outils en Rust pour examiner et réparer un Windows **qui ne tourne pas** : depuis une
clé Linux, un autre PC, ou un disque branché à côté. Comptes, registre, programmes au
démarrage, diagnostic, comparaison avant/après.

**Toujours sur un Windows éteint pour de bon** (`shutdown /s /t 0` : ni veille prolongée, ni
démarrage rapide), jamais sur celui qui est en cours. **Sauvegarde ce qui compte avant
d'écrire**, et ne t'en sers que sur un PC à toi ou avec l'accord de son propriétaire.

## Les outils

| Outil | À quoi il sert | Écrit sur le Windows ? |
|---|---|---|
| `offdiag`, `offdiag-gui` | Tout ce qui démarre ou s'accroche au système, ce qui est suspect et pourquoi, corrections au choix | Seulement les lignes cochées, annulable |
| `hivedit` | Comptes (activer, déverrouiller, vider un mot de passe…), registre, démarrage, services et pilotes, clés de produit ; export en `.reg` | Oui, copie `.bak` avant |
| `hive-cli` | Les mêmes opérations sur les comptes et le registre, en ligne de commande | Oui, copie `.bak` avant |
| `regsnap`, `regsnap-gui` | Capturer le registre, les tâches et la liste des fichiers, comparer deux captures, rejouer ou annuler des changements | Seulement avec `apply` / `revert` |
| `bootfix` | Dire pourquoi un Windows ou un Linux ne démarre pas : suit la chaîne d'amorçage et montre où elle se coupe. Répare un Windows, ou un Linux avec GRUB, en UEFI (Linux seulement) | Avec `--fix`, sur la partition EFI, annulable |
| `diskrw` | Fenêtre : quels disques sont en lecture seule ou en écriture, et en changer d'un clic (Linux seulement) | Non, mais c'est lui qui l'autorise |
| `usbid` | Dire dans quel état est une clé USB, même si elle ne montre plus de disque, et quoi faire (Linux seulement) | Non, lit seulement les infos du noyau |
| `winvol` | Dire avant de monter une partition si elle est en BitLocker, mal refermée ou en veille prolongée | Non |

Deux PC clonés portent le même nom : `regsnap` et `offdiag` affichent le numéro du disque, et
préviennent quand les deux captures comparées ne viennent pas du même. Pour une base par
disque : ⚙ Paramètres → « séparer aussi par disque », ou `regsnap snapshot … --per-disk`
(désactivé par défaut). Le numéro n'est connu que sous Linux, sur un disque monté directement.

## Installer

Sur Ubuntu 24.04 ou plus récent, et ses dérivés : télécharger `winrescue-deb-….tar.gz` dans la
[dernière Release](https://github.com/pgrescueecosys/winrescue/releases/latest), l'extraire dans un
dossier, ouvrir un terminal dedans, puis :

```sh
sudo apt install ./*.deb           # tous les outils ; ou seulement ceux qu'on veut
sudo apt install ./cle/*.deb       # en plus, sur une clé de dépannage seulement
```

Le dossier `cle` contient `winrescue-readonly`, qui monte tous les disques NTFS en lecture seule :
pas sur un PC de tous les jours. L'archive `winrescue-linux` et le zip Windows contiennent les
programmes seuls, sans installation.

## Captures à partager

Par défaut, une capture `regsnap` laisse de côté les ruches SAM et SECURITY (empreintes des mots de
passe, secrets de Windows), les valeurs du registre nommées comme un mot de passe, et les traces
personnelles : sites tapés et recherches, documents et dossiers récents. Y restent les noms des comptes
et du PC, les programmes installés et les noms de fichiers d'AppData : à relire avant d'envoyer à un
inconnu. Un logiciel peut aussi ranger un secret sous un autre nom.

- Garder les sites et recherches (utile pour remonter à un site piégé) ou les documents récents : une
  case chacun dans ⚙ Paramètres, ou `--keep-sites`, `--keep-recent`. Le registre ne connaît que les
  sites tapés dans Internet Explorer et l'Explorateur, pas l'historique des autres navigateurs.
- Tout garder : ⚙ Paramètres → décocher « capture à partager », ou `regsnap snapshot … --full`.
- Une base peut mêler les deux, et les captures d'avant le 27/12/2026 sont complètes. Pour en envoyer
  une : `regsnap share PC.db#3 a-envoyer.db` en fait une copie allégée, sans toucher à l'original
  (`--keep-sites` et `--keep-recent` marchent aussi).
- Comparer ou rejouer : ce qui a été laissé de côté n'est jamais pris pour une suppression.

`hivedit` ouvre aussi une capture (`hivedit PC.db`, ou « Capture… »). On peut y travailler sans le PC :
la base n'est jamais modifiée, et « Exporter en .reg… » écrit les changements dans un fichier à
importer sur le PC en marche, avec un second fichier `…-annuler.reg` qui remet les valeurs de départ.

- Un `.reg` écrase sans vérifier : partir d'une capture récente. Les réglages d'un compte ne passent
  que si sa session est ouverte (ou, au choix, dans la session de celui qui importe).
- Comptes et mots de passe (SAM, SECURITY) : lecture seule, Windows les interdit à `regedit`.

## Windows planté ou coupé

Après une coupure, les derniers changements du registre sont restés dans des journaux à côté des
ruches (`.LOG1`, `.LOG2`). Depuis Windows 8.1, Windows les rejoue au démarrage ; ces outils font
pareil, sur leur copie en mémoire, et le disent. Si les journaux sont inutilisables, ou pour un
Windows 7 mal refermé, ils préviennent et n'écrivent que si l'on force.

Le disque aussi est alors marqué « mal refermé », et le pilote refuse d'y écrire. Le mieux est de
démarrer Windows et de l'éteindre proprement. S'il ne démarre plus : « Forcer l'écriture », ou
`--force-mount`, après une image du disque si son contenu compte. Lance `offdiag` avant `chkdsk`,
qui peut vider les journaux du registre. Dans ce cas, Windows refuse d'ouvrir le
compte (« Nous ne pouvons pas nous connecter à votre compte », bureau remis à neuf) : `offdiag`
le signale dans « 07 Ruches à réparer » et propose de refermer la ruche. Un Windows en veille prolongée n'est jamais forcé.

## Lecture seule d'abord

Regarder un disque NTFS monté en écriture n'est pas neutre : le pilote `ntfs3` corrige des fiches
de fichiers à la simple lecture (« Correct links count » dans le journal du noyau). Les outils
préviennent donc quand un disque est monté en écriture. Sur un disque en lecture seule, ils
proposent de passer en écriture le temps d'une opération, puis reviennent en lecture seule
(`--remount` en ligne de commande).

Le paquet `winrescue-readonly` monte par défaut tous les disques NTFS en lecture seule, y compris
les disques externes, et ouvre `diskrw` avec la session. À installer sur la clé de dépannage, pas sur un PC de tous les jours. Pour
écrire sur un disque externe : `diskrw`, ou à la main `udisksctl unmount -b /dev/sdX1 && udisksctl mount -b /dev/sdX1 -o rw`.

Bibliothèques : `hive` (lecture et écriture des ruches, sans dépendance) et `regsnapdb`
(captures, SQLite inclus).

## offdiag en bref

```sh
offdiag /media/moi/DISQUE                      # rapport
offdiag /media/moi/DISQUE --alerts --txt liste.txt
# garder dans liste.txt les lignes à corriger ; « [+file] » en fin de ligne met aussi
# le fichier visé en quarantaine
offdiag /media/moi/DISQUE --fix liste.txt          # montre, ne change rien
offdiag /media/moi/DISQUE --fix liste.txt --apply  # applique
offdiag /media/moi/DISQUE --undo last --apply      # annule
```

- Une alerte est un indice, pas une preuve. Rien n'est coché ni corrigé d'office.
- Les fichiers sont déplacés, pas effacés. Tout ce qui change est d'abord copié dans
  `offdiag-backup/`, à la racine du disque examiné.
- Ce qui peut empêcher Windows de démarrer est refusé : composants livrés avec Windows,
  pilotes d'amorçage, filtres de disque.
- Un fichier système remplacé sur place ne se voit pas : ce n'est pas un antivirus.
- Navigateurs (Firefox, Chrome, Edge, Brave, Vivaldi, Opera et dérivés) : ce qu'une extension change
  et d'où elle vient, réglages imposés, raccourcis modifiés, notifications. Une signature ou le
  magasin officiel ne suffisent pas à la dire saine. Les notifications de Firefox ne sont pas lues.
- Chrome, Edge et dérivés scellent leur page de démarrage et leur moteur de recherche. `offdiag` ne
  change pas ces valeurs, il les retire : le navigateur reprend celles d'origine (vu avec Chrome, Edge,
  Brave, Opera et Vivaldi). Chrome peut redemander de choisir un moteur. Brave et Opera rouvrent les derniers
  onglets : une page de pub encore ouverte à la fermeture revient donc une fois, la fermer suffit.
- Tout dérivé de Chrome est reconnu à la forme de son dossier, même absent de la liste (Dia, Arc,
  versions bêta). Avec plusieurs profils, chacun porte son nom : « Chrome (Travail) ».
- « Désactivé : ne se lance pas » : ce qui est coupé, par le Gestionnaire des tâches (avec la date),
  msconfig, Autoruns ou à la main, à part de ce qui se lance vraiment.
- Serveurs DNS connus (Google, OpenDNS, Quad9, opérateurs français…) : nommés et pas signalés. La liste
  est `offdiag/src/dns.txt`, une adresse par ligne.
- « Inchangé » : ce qui a été vérifié et reste d'origine. Par navigateur : moteur de recherche, pages
  d'accueil et de démarrage. Pour le réseau : hosts, DNS, proxy, pare-feu, Winsock. Rien n'y est
  affirmé si un fichier est illisible, ou si une extension, un réglage imposé ou un raccourci
  modifié passe avant.
- Navigation récente, à la demande seulement et avec l'accord du client : `--downloads`
  (téléchargements, avec le site, la page d'origine et ce qui les rend suspects), `--sites` (sites
  visités), `--days N` (7 derniers jours d'utilisation sinon), ou « Navigation récente… » dans la
  fenêtre. N'entre jamais dans le rapport. La navigation privée et l'historique effacé n'y sont pas.
- Winsock et abonnements WMI : montrés, pas corrigés. Hors ligne, on casserait le réseau ou la base
  WMI ; la commande à lancer dans Windows est indiquée.
- Fichiers suspects : seulement ce qui détonne dans AppData, ProgramData, Public et les dossiers
  temporaires, sur trois niveaux. Une signature est constatée, pas vérifiée.
- Pilote ntfs3 (Linux 6.8 au moins) : lire un fichier compressé par Windows peut bloquer un
  programme pour toujours. `offdiag` et `regsnap` lisent page par page pour l'éviter
  (`hive/src/paged.rs`). L'explorateur de fichiers, lui, reste exposé.
- Quoi de neuf depuis la dernière visite : `offdiag /media/moi/DISQUE --since PC.db`, ou « Quoi de
  neuf… » dans la fenêtre. Ne montre que ce qui est nouveau, modifié ou disparu depuis une capture
  regsnap de ce PC (la dernière d'avant, ou `PC.db#3`). Les mises à jour sont comptées, pas
  montrées. Des navigateurs, seules les extensions se comparent ; ni WMI, ni page d'accueil.
- Une capture regsnap (`.db`) s'examine comme un disque, sans le PC : `offdiag PC.db`, `--list` pour
  ses captures, `--snap N` pour en choisir une. Le registre y est, avec les tâches planifiées,
  les raccourcis du dossier Démarrage et le fichier hosts. Des autres fichiers, on n'a que les noms : ni
  navigateurs, ni WMI, ni signatures. (Captures d'avant le 26/12/2026 : le registre et les noms seuls.)
  Les corrections se cochent, s'enregistrent en liste, et s'appliquent plus tard sur le disque du même
  PC. La base n'est jamais modifiée.
- `offdiag/demo/` contient un faux adware inoffensif, pour s'entraîner dans une VM.

## Sur quel système

Linux est la cible principale : c'est là que tout est essayé.

### Mac

**Pas encore essayé** : ce tableau dit ce qui devrait marcher d'après le code. Les retours
sont bienvenus. Un Mac lit les disques Windows (NTFS) mais n'écrit pas dessus sans pilote
en plus.

| Outil | Sur Mac | Remarque |
|---|---|---|
| `offdiag`, `offdiag-gui` | Rapport : devrait marcher | Les corrections demandent un disque où l'on peut écrire. Sans ça, elles s'arrêtent avant de rien changer |
| `regsnap`, `regsnap-gui` | Capture et comparaison : devrait marcher | `apply` et `revert` : même limite d'écriture |
| `hivedit`, `hive-cli` | Lecture, et écriture **sur une copie** des ruches | La copie modifiée doit ensuite être remise en place depuis Linux |
| `winvol` | Devrait marcher sur une image disque | Sur un vrai disque : `sudo winvol /dev/diskNsM` (voir `diskutil list`) |
| Paquets `.deb` | Non | Compiler avec `cargo build --release` |
| BitLocker | Non | Déverrouiller le disque ailleurs d'abord |

macOS peut demander d'autoriser l'accès aux disques amovibles, et bloquer un programme
téléchargé non signé : le plus simple est de le compiler soi-même.

### Windows

Le code prévoit Windows (disque branché sur un autre PC), sans essai régulier.

## Compiler

```sh
cargo build --release
cargo test                              # sans ruche
HIVE_SAM=/chemin/SAM cargo test         # avec une vraie ruche, pour les tests complets
```

Interfaces sous Linux : `libxkbcommon`, et OpenGL ou Vulkan.

## Comment les ruches sont écrites

- Activer, déverrouiller, vider un mot de passe : sur place, à taille constante.
- Ajouts et suppressions : allocateur de cellules séparé, puis contrôle que toute la ruche
  se relit, et en-tête rescellé.
- Rien sur le disque avant un enregistrement demandé, avec copie d'avant.
- Noms en latin-1 ou UTF-16, comme Windows, réécrits à l'identique.

Limite connue : une clé de plus de 2000 sous-clés directes n'est pas modifiable. Le
programme refuse, sans rien abîmer.

## Licence

GPL-3.0 ou ultérieure, voir `LICENSE`. Bibliothèques et polices embarquées :
`LICENCES-TIERCES.txt`, refait par `python3 outils/licences.py`.
