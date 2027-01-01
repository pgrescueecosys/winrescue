#!/usr/bin/env bash
# Construit les paquets .deb de winrescue :
#   cloneur · hivedit · hive-cli · winvol · regsnap · regsnap-gui · offdiag · offdiag-gui · bootfix · diskrw · usbid
#   winrescue-readonly (réglage pour la clé seulement, rangé dans outils/dist/cle/)
#
#   ./outils/faire-debs.sh                     tout refaire (sortie : outils/dist/)
#   ./outils/faire-debs.sh --changed           seulement ce qui a changé depuis le dernier paquet
#   ./outils/faire-debs.sh --pick              choisir dans une liste
#   ./outils/faire-debs.sh offdiag regsnap-gui seulement ceux-là
#   ./outils/faire-debs.sh --list              noms des paquets
#
# Nécessite : cargo, dpkg-dev (dpkg-deb, dpkg-shlibdeps).
# Les paquets valent pour la glibc de la machine qui construit (et plus récente) :
# la version minimale exacte est calculée et écrite dans le champ Depends.
# Mainteneur : variable MAINTENEUR="Nom <adresse>" (sinon valeur par défaut).
set -euo pipefail
TOUS="cloneur cloneur-gui hivedit hive-cli winvol regsnap regsnap-gui offdiag offdiag-gui bootfix diskrw usbid winrescue-readonly"
usage() { sed -n '/^#   \.\//s/^#   //p' "$0"; }
CHANGED=; CHOIX=
for a in "$@"; do
  case "$a" in
    --changed) CHANGED=1 ;;
    --list) printf '%s\n' $TOUS; exit 0 ;;
    --pick)
      i=0; for p in $TOUS; do i=$((i+1)); printf '%3d  %s\n' "$i" "$p"; done
      read -r -p "Numéros à faire (ex. 3 8 9) : " nums
      for n in $nums; do
        i=0; trouve=
        for p in $TOUS; do i=$((i+1)); if [ "$i" = "$n" ]; then CHOIX="$CHOIX $p"; trouve=1; fi; done
        [ -n "$trouve" ] || { echo "numéro inconnu : $n" >&2; exit 2; }
      done
      [ -n "$CHOIX" ] || { echo "rien choisi"; exit 0; } ;;
    -h|--help) usage; exit 0 ;;
    -*) echo "option inconnue : $a" >&2; usage >&2; exit 2 ;;
    *)
      case " $TOUS " in *" $a "*) CHOIX="$CHOIX $a" ;; *) echo "paquet inconnu : $a (voir --list)" >&2; exit 2 ;; esac ;;
  esac
done
PARTIEL="$CHOIX"            # vide : tout
CHOIX="${CHOIX:-$TOUS}"
veut() { case " $CHOIX " in *" $1 "*) return 0 ;; *) return 1 ;; esac; }

ICI="$(cd "$(dirname "$0")" && pwd)"
RACINE="$(dirname "$ICI")"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$RACINE/target/paquets}"
DIST="$ICI/dist"
ARCH="$(dpkg --print-architecture)"
MAINT="${MAINTENEUR:-pgrescueecosys <pgrescueecosys@users.noreply.github.com>}"
# Chaque construction porte une version plus récente (0.1.0+AAAAMMJJHHMM) :
# sans ça, apt voit « même version déjà installée » et ne remplace rien.
CONSTR="${CONSTR:-$(date +%Y%m%d%H%M)}"
EMPR="$DIST/.empreintes"
mkdir -p "$DIST/cle" "$EMPR"

# compiler <paquet>=<crate>… : seulement les crates utiles, rien si aucun n'est voulu
compiler() {
  local x opts=()
  for x in "$@"; do if veut "${x%%=*}"; then opts+=(-p "${x#*=}"); fi; done
  [ "${#opts[@]}" -gt 0 ] || return 0
  ( cd "$RACINE" && cargo build --release "${opts[@]}" )
}
echo "== Compilation (release)"
compiler cloneur=clone-cli cloneur-gui=cloneur-gui hivedit=hivedit hive-cli=hive-cli winvol=winvol regsnap=regsnap-cli regsnap-gui=regsnap-gui offdiag=offdiag offdiag-gui=offdiag-gui bootfix=bootfix diskrw=diskrw usbid=usbid-cli

# Contenu d'un paquet, hors version et date de construction : une bibliothèque commune modifiée
# change bien tous les programmes qui l'utilisent, et eux seuls.
empreinte() {
  ( cd "$1" && find . -type f ! -path ./DEBIAN/control -print0 | sort -z | xargs -0 sha256sum
    grep -vE '^(Version|Installed-Size):' DEBIAN/control ) | sha256sum | cut -d' ' -f1
}
# ranger <dossier du paquet> <nom> <version> <architecture> <où> : le .deb, sauf s'il est à jour
ranger() {
  local d="$1" nom="$2" ver="$3" arch="$4" ou="$5" e vieux
  e="$(empreinte "$d")"
  vieux="$(find "$ou" -maxdepth 1 -name "${nom}_*.deb" | head -1)"
  if [ -n "$CHANGED" ] && [ -n "$vieux" ] && [ "$(cat "$EMPR/$nom" 2>/dev/null)" = "$e" ]; then
    echo "   $nom : inchangé"
    return 0
  fi
  dpkg-deb --root-owner-group --build "$d" "$ou/.$nom.tmp" >/dev/null
  rm -f "$ou/${nom}"_*.deb
  mv "$ou/.$nom.tmp" "$ou/${nom}_${ver}_${arch}.deb"
  echo "$e" > "$EMPR/$nom"
  echo "   $ou/${nom}_${ver}_${arch}.deb"
}

version() { echo "$(grep -m1 '^version' "$1" | cut -d'"' -f2)+$CONSTR"; }

# faire <nom> <version> <dépendances en plus> <recommandés> <description courte> <description longue> <binaires…>
faire() {
  local nom="$1" ver="$2" deps="$3" recos="$4" court="$5" long="$6"; shift 6
  veut "$nom" || return 0
  local tmp; tmp="$(mktemp -d)"; local d="$tmp/$nom"
  mkdir -p "$d/DEBIAN" "$d/usr/bin" "$d/usr/share/doc/$nom"
  for b in "$@"; do install -m 755 -s "$CARGO_TARGET_DIR/release/$b" "$d/usr/bin/$b"; done
  # hive-cli, winvol et usbid n'embarquent aucune bibliothèque tierce
  case "$nom" in
    hive-cli|winvol|usbid) ;;
    *) gzip -9nc "$RACINE/LICENCES-TIERCES.txt" > "$d/usr/share/doc/$nom/LICENCES-TIERCES.txt.gz" ;;
  esac
  # Bibliothèques liées → Depends (dpkg-shlibdeps veut un debian/control : on en simule un).
  mkdir -p "$d/debian"; printf 'Source: %s\n' "$nom" > "$d/debian/control"
  local shl
  shl="$(cd "$d" && dpkg-shlibdeps -O $(printf 'usr/bin/%s ' "$@") 2>/dev/null | sed -n 's/^shlibs:Depends=//p')"
  rm -rf "$d/debian"
  [ -n "${EXTRA_FICHIERS:-}" ] && eval "$EXTRA_FICHIERS"
  local dep="$shl"; [ -n "$deps" ] && dep="$dep, $deps"
  {
    echo "Package: $nom"
    echo "Version: $ver"
    echo "Architecture: $ARCH"
    echo "Maintainer: $MAINT"
    echo "Section: admin"
    echo "Priority: optional"
    echo "Installed-Size: $(du -sk "$d" | cut -f1)"
    echo "Depends: $dep"
    [ -n "$recos" ] && echo "Recommends: $recos"
    echo "Description: $court"
    echo "$long" | sed 's/^/ /'
  } > "$d/DEBIAN/control"
  ranger "$d" "$nom" "$ver" "$ARCH" "$DIST"
  rm -rf "$tmp"
}

GPL='Licence : GPL-3.0-or-later (voir /usr/share/common-licenses/GPL-3).'
copyright() { printf 'winrescue — %s\nhttps://github.com/pgrescueecosys/winrescue\n%s\n' "$1" "$GPL" > "$2"; }

echo "== Paquets"

EXTRA_FICHIERS='mkdir -p "$d/usr/share/cloneur/outils"; install -m 755 "$RACINE"/cloneur/outils/*.sh "$d/usr/share/cloneur/outils/"; install -m 644 "$RACINE/cloneur/README.md" "$d/usr/share/doc/$nom/"; copyright cloneur "$d/usr/share/doc/$nom/copyright"' \
faire cloneur "$(version "$RACINE/cloneur/clone-cli/Cargo.toml")" \
  "ntfs-3g, e2fsprogs, util-linux, dmsetup, cryptsetup-bin" \
  "smartmontools, gdisk, dosfstools, dislocker" \
  "clonage de disque qui redimensionne (Windows/Linux, SSD de taille différente)" \
  "Clone un disque vers un disque plus grand, de même taille ou plus petit
en faisant les bons choix par défaut : C: agrandie, récupération Windows
en fin de disque, identifiants conservés, copie des seuls blocs utilisés,
copie tolérante aux secteurs défectueux (mapfile ddrescue), dry-run.
Scripts de test dans /usr/share/cloneur/outils." \
  cloneur

EXTRA_FICHIERS='mkdir -p "$d/usr/share/applications" "$d/usr/share/polkit-1/actions"
cat > "$d/usr/share/applications/cloneur-gui.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=Cloneur de disque
GenericName=Clonage de disque
Comment=Cloner un disque vers un disque plus grand, de même taille ou plus petit
Exec=cloneur-gui %f
Terminal=false
Categories=System;
MimeType=application/x-raw-disk-image;
DESK
cat > "$d/usr/share/polkit-1/actions/fr.chnoob.cloneur.policy" <<POL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="fr.chnoob.cloneur.serveur">
    <description>Cloner un disque</description>
    <message>Le cloneur a besoin des droits administrateur pour lire et écrire les disques.</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/usr/bin/cloneur</annotate>
  </action>
</policyconfig>
POL
copyright cloneur-gui "$d/usr/share/doc/$nom/copyright"' \
faire cloneur-gui "$(version "$RACINE/cloneur/cloneur-gui/Cargo.toml")" \
  "cloneur (>= $(grep -m1 '^version' "$RACINE/cloneur/clone-cli/Cargo.toml" | cut -d'"' -f2)), pkexec | policykit-1, libxkbcommon0, libxkbcommon-x11-0, libx11-6, libxcursor1, libxrandr2, libxi6, libwayland-client0, libegl1, libgl1" \
  "smartmontools" \
  "interface graphique du cloneur de disque" \
  "Assistant : disque source, disque cible, plan avant/après à l'échelle,
confirmation, copie avec carte des secteurs en direct, reprise après
annulation. Le travail root est fait par « cloneur serveur », lancé une
seule fois via pkexec, qui refait lui-même tous les garde-fous." \
  cloneur-gui

EXTRA_FICHIERS='mkdir -p "$d/usr/share/applications"; cat > "$d/usr/share/applications/hivedit.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=hivedit
GenericName=Éditeur de registre Windows hors ligne
Comment=Comptes et registre d'"'"'un Windows à l'"'"'arrêt (SAM, SOFTWARE…)
Exec=hivedit
Terminal=false
Categories=System;
DESK
copyright hivedit "$d/usr/share/doc/$nom/copyright"' \
faire hivedit "$(version "$RACINE/hivedit/Cargo.toml")" \
  "libxkbcommon0, libxkbcommon-x11-0, libx11-6, libxcursor1, libxrandr2, libxi6, libwayland-client0, libegl1, libgl1" \
  "xdg-desktop-portal, xdg-desktop-portal-gtk | xdg-desktop-portal-lxqt, libvulkan1, winvol" \
  "éditeur hors ligne des comptes et du registre Windows" \
  "Interface graphique (egui) : activer, déverrouiller, blanchir, promouvoir
un compte Windows hors ligne ; parcourir et éditer le registre ; diff et
annulation des modifications ; programmes au démarrage (Run, RunOnce,
dossiers Démarrage, Winlogon) à désactiver, corriger ou supprimer.
« hivedit <dossier Windows> » ouvre ce Windows (comptes, registre, démarrage).
Uniquement sur un Windows à l'arrêt.
Les boîtes « Ouvrir » passent par xdg-desktop-portal." \
  hivedit

EXTRA_FICHIERS='copyright hive-cli "$d/usr/share/doc/$nom/copyright"' \
faire hive-cli "$(version "$RACINE/hive-cli/Cargo.toml")" "" "" \
  "comptes et registre Windows hors ligne, en ligne de commande" \
  "Toutes les opérations de hivedit (comptes, clés, valeurs, diff) en CLI,
pour un live sans écran ou des scripts." \
  hive-cli

EXTRA_FICHIERS='copyright winvol "$d/usr/share/doc/$nom/copyright"' \
faire winvol "$(version "$RACINE/winvol/Cargo.toml")" "" "dislocker | cryptsetup, ntfs-3g" \
  "identifie un volume Windows avant de le monter ou d'y écrire" \
  "BitLocker, hibernation (démarrage rapide), volume dirty, espace utilisé.
Code de sortie 1 = ne pas écrire (utile en script avant hivedit/hive-cli)." \
  winvol

EXTRA_FICHIERS='copyright regsnap "$d/usr/share/doc/$nom/copyright"' \
faire regsnap "$(version "$RACINE/regsnap-cli/Cargo.toml")" "" "winvol" \
  "instantanés du registre Windows hors ligne : capture, diff, rejeu" \
  "Capture toutes les ruches d'un Windows à l'arrêt (système et utilisateurs)
et la liste des fichiers dans une base SQLite, compare deux captures
(rapport TXT, HTML ou JSON) et applique ou annule les changements de
registre sur une installation (tout ou rien, sauvegarde .bak)." \
  regsnap

EXTRA_FICHIERS='mkdir -p "$d/usr/share/applications"; cat > "$d/usr/share/applications/regsnap-gui.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=regsnap
GenericName=Instantanés du registre Windows
Comment=Capturer, comparer et rejouer les changements d'"'"'un Windows à l'"'"'arrêt
Exec=regsnap-gui
Terminal=false
Categories=System;
DESK
copyright regsnap-gui "$d/usr/share/doc/$nom/copyright"' \
faire regsnap-gui "$(version "$RACINE/regsnap-gui/Cargo.toml")" \
  "libxkbcommon0, libxkbcommon-x11-0, libx11-6, libxcursor1, libxrandr2, libxi6, libwayland-client0, libegl1, libgl1" \
  "xdg-desktop-portal, xdg-desktop-portal-gtk | xdg-desktop-portal-lxqt, libvulkan1, winvol, regsnap" \
  "interface graphique de regsnap (instantanés du registre)" \
  "Capture d'un Windows vers une base par machine, choix des captures A et B,
arbre des différences (registre et fichiers, lecture seule pour ces
derniers), détail avant/après, aperçu puis application ou annulation sur
le Windows cible, exports HTML/TXT/JSON." \
  regsnap-gui

EXTRA_FICHIERS='copyright offdiag "$d/usr/share/doc/$nom/copyright"' \
faire offdiag "$(version "$RACINE/offdiag/Cargo.toml")" "" "winvol" \
  "diagnostic hors ligne d'un Windows à l'arrêt" \
  "Rapport de tout ce qui démarre ou s'accroche au système : clés Run,
dossiers Démarrage, services, pilotes, tâches planifiées, détournements
(IFEO, AppInit, BootExecute, LSA…), hosts, DNS et proxy, avec présence
du fichier visé. Signale ce qui mérite un coup d'œil (emplacement, nom,
commande suspecte) et masque les composants Windows standard.
Corrige sur demande les lignes choisies (--fix), avec quarantaine et
annulation (--undo)." \
  offdiag

EXTRA_FICHIERS='mkdir -p "$d/usr/share/applications"; cat > "$d/usr/share/applications/offdiag-gui.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=offdiag
GenericName=Diagnostic de Windows hors ligne
Comment=Voir tout ce qui démarre ou s'"'"'accroche à un Windows à l'"'"'arrêt
Exec=offdiag-gui
Terminal=false
Categories=System;
DESK
copyright offdiag-gui "$d/usr/share/doc/$nom/copyright"' \
faire offdiag-gui "$(version "$RACINE/offdiag-gui/Cargo.toml")" \
  "libxkbcommon0, libxkbcommon-x11-0, libx11-6, libxcursor1, libxrandr2, libxi6, libwayland-client0, libegl1, libgl1" \
  "xdg-desktop-portal, xdg-desktop-portal-gtk | xdg-desktop-portal-lxqt, libvulkan1, winvol, offdiag" \
  "interface graphique d'offdiag (diagnostic d'un Windows à l'arrêt)" \
  "Trouve les Windows montés, liste par catégorie ce qui démarre ou
s'accroche au système, met en tête ce qui mérite un coup d'œil, avec la
raison, et détaille chaque ligne (commande, fichier visé, éditeur
annoncé). Rapport texte à exporter ou à copier. Corrections à cocher,
avec aperçu, quarantaine des fichiers et annulation." \
  offdiag-gui

EXTRA_FICHIERS='copyright bootfix "$d/usr/share/doc/$nom/copyright"' \
faire bootfix "$(version "$RACINE/bootfix/Cargo.toml")" "util-linux" "ntfs-3g, efibootmgr" \
  "dit pourquoi un Windows ou un Linux ne démarre pas, et répare un Windows UEFI" \
  "Suit la chaîne d'amorçage de chaque système trouvé (carte mère, partition
EFI ou MBR, chargeur, BCD ou grub.cfg, noyau), montre où elle se coupe et
recense les chargeurs et menus GRUB qui ne servent plus. Avec --fix,
répare le démarrage d'un Windows en UEFI ; --undo revient en arrière." \
  bootfix

EXTRA_FICHIERS='mkdir -p "$d/usr/share/applications"; cat > "$d/usr/share/applications/diskrw.desktop" <<DESK
[Desktop Entry]
Type=Application
Name=Disques : lecture seule ou écriture
GenericName=Protection en écriture des disques
Comment=Voir quels disques sont en écriture, et en changer d'"'"'un clic
Exec=diskrw
Terminal=false
Categories=System;
DESK
copyright diskrw "$d/usr/share/doc/$nom/copyright"' \
faire diskrw "$(version "$RACINE/diskrw/Cargo.toml")" \
  "udisks2, util-linux, libxkbcommon0, libxkbcommon-x11-0, libx11-6, libxcursor1, libxrandr2, libxi6, libwayland-client0, libegl1, libgl1" \
  "xdg-utils" \
  "disques en lecture seule ou en écriture, d'un clic" \
  "Liste les partitions avec leur état (fermée, lecture seule, écriture) et
bascule de l'une à l'autre. Refuse d'écrire sur un Windows en veille
prolongée, dit quel programme occupe un disque, et ne laisse pas un
disque démonté si le pilote refuse. Complète winrescue-readonly." \
  diskrw

EXTRA_FICHIERS='copyright usbid "$d/usr/share/doc/$nom/copyright"; install -m 644 "$RACINE/usbid/README.md" "$d/usr/share/doc/$nom/"' \
faire usbid "$(version "$RACINE/usbid/usbid-cli/Cargo.toml")" "" "gddrescue, photosort, f3" \
  "dit dans quel état est une clé USB, et quoi faire" \
  "Trouve une clé même quand elle ne montre plus de disque, donne son état
en clair (présente, capacité nulle, contrôleur en mode secours), la
famille probable du contrôleur, et la marche à suivre. Sans droits
administrateur : ne fait que lire, n'envoie rien à la clé." \
  usbid

# Réglage d'udisks, sans programme : les disques NTFS se montent en lecture seule par défaut.
# À part, pour que « dist/*.deb » ne l'installe pas sur un PC de tous les jours.
readonly_deb() {
  local nom=winrescue-readonly ver="0.1.0+$CONSTR" tmp d
  tmp="$(mktemp -d)"; d="$tmp/$nom"
  mkdir -p "$d/DEBIAN" "$d/etc/udisks2" "$d/etc/xdg/autostart" "$d/usr/share/doc/$nom"
  # valeurs d'origine d'udisks 2.10, plus « ro » ; « -o rw » reste prioritaire
  cat > "$d/etc/udisks2/mount_options.conf" <<'CONF'
# Clé de dépannage : regarder un disque Windows ne doit pas le modifier.
# Monter en écriture : udisksctl mount -b /dev/sdX1 -o rw
[defaults]
ntfs_defaults=uid=$UID,gid=$GID,windows_names,ro
ntfs:ntfs_defaults=uid=$UID,gid=$GID,windows_names,ro
ntfs:ntfs3_defaults=uid=$UID,gid=$GID,ro
# valeurs d'origine, plus « force » : disque d'un Windows planté, écrit sur demande explicite
# (udisks veut l'option admise pour tous les pilotes possibles, même s'il n'essaie que le premier)
ntfs:ntfs_allow=uid=$UID,gid=$GID,umask,dmask,fmask,locale,norecover,ignore_case,windows_names,compression,nocompression,big_writes,force
ntfs:ntfs3_allow=uid=$UID,gid=$GID,umask,dmask,fmask,iocharset,discard,nodiscard,sparse,nosparse,hidden,nohidden,sys_immutable,nosys_immutable,showmeta,noshowmeta,prealloc,noprealloc,hide_dot_files,nohide_dot_files,windows_names,nocase,case,force
CONF
  # diskrw s'ouvre avec la session : on voit l'état des disques, et comment en changer.
  # TryExec : rien ne se passe s'il n'est pas installé.
  cat > "$d/etc/xdg/autostart/diskrw.desktop" <<'DESK'
[Desktop Entry]
Type=Application
Name=Disques : lecture seule ou écriture
Comment=Les disques NTFS s'ouvrent en lecture seule ; cette fenêtre permet d'en changer
Exec=diskrw
TryExec=diskrw
Terminal=false
DESK
  printf '%s\n' /etc/udisks2/mount_options.conf /etc/xdg/autostart/diskrw.desktop > "$d/DEBIAN/conffiles"
  copyright "$nom" "$d/usr/share/doc/$nom/copyright"
  cat > "$d/DEBIAN/control" <<CTRL
Package: $nom
Version: $ver
Architecture: all
Maintainer: $MAINT
Section: admin
Priority: optional
Depends: udisks2 (>= 2.9)
Recommends: diskrw
Description: disques NTFS montés en lecture seule par défaut (clé de dépannage)
 Tous les disques NTFS, internes ou externes, s'ouvrent en lecture seule
 depuis le gestionnaire de fichiers. Les outils de la clé proposent de
 passer en écriture quand il le faut, et diskrw, s'il est installé, s'ouvre
 au démarrage de la session. À éviter sur un PC de tous les jours.
CTRL
  ranger "$d" "$nom" "$ver" all "$DIST/cle"
  rm -rf "$tmp"
}
if veut winrescue-readonly; then readonly_deb; fi

echo "== Fait. Installer les programmes : sudo apt install ./outils/dist/*.deb"
echo "   Sur la clé (et lubu), en plus  : sudo apt install ./outils/dist/cle/*.deb"
