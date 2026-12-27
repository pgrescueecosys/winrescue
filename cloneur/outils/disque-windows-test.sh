#!/usr/bin/env bash
# Fabrique une image disque « type Windows 11 » pour tester le cloneur sans risque :
#   ESP (FAT32) · MSR · C: (NTFS réel, rempli de fichiers) · WinRE (NTFS) en fin de disque
# Les sommes md5 des fichiers sont écrites dans <image>.md5 pour vérifier une copie.
#   sudo ./outils/disque-windows-test.sh [image] [taille_Mio] [données_Mio]
# Nécessite : sgdisk (gdisk), mkntfs/ntfscp (ntfs-3g), mkfs.vfat (dosfstools), root (losetup).
set -euo pipefail
IMG="${1:-/tmp/win-test.img}"
TAILLE="${2:-2048}"
DONNEES="${3:-200}"
rm -f "$IMG" "$IMG.md5"
truncate -s "${TAILLE}M" "$IMG"
sgdisk -Z "$IMG" >/dev/null
sgdisk -n1:2048:+100M -t1:EF00 -c1:"EFI system partition" \
       -n2:0:+16M     -t2:0C01 -c2:"Microsoft reserved partition" \
       -n3:0:-300M    -t3:0700 -c3:"Basic data partition" \
       -n4:0:0        -t4:2700 -c4:"Recovery" "$IMG" >/dev/null

bornes() { sgdisk -i"$1" "$IMG" | awk '/^First sector/{f=$3} /^Last sector/{l=$3} END{print f, l}'; }
attache() { read -r f l < <(bornes "$1"); losetup -f --show -o $((f*512)) --sizelimit $(((l-f+1)*512)) "$IMG"; }

L=$(attache 1); read -r f _ < <(bornes 1)
mkfs.vfat -F32 -n ESP -h "$f" "$L" >/dev/null; losetup -d "$L"

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
L=$(attache 3); read -r f _ < <(bornes 3)
mkntfs -Q -q -L Windows -p "$f" -H 255 -S 63 "$L"
n=$(( DONNEES / 20 )); [ "$n" -lt 1 ] && n=1
for i in $(seq 1 "$n"); do
  head -c $(( (i % 5 + 1) * 4 * 1024 * 1024 )) /dev/urandom > "$tmp/fichier_$i.bin"
  ntfscp -q "$L" "$tmp/fichier_$i.bin" "fichier_$i.bin"
  echo "C $(md5sum < "$tmp/fichier_$i.bin" | cut -d' ' -f1) fichier_$i.bin" >> "$IMG.md5"
done
losetup -d "$L"

L=$(attache 4); read -r f _ < <(bornes 4)
mkntfs -Q -q -L Recovery -p "$f" -H 255 -S 63 "$L"
head -c $((50*1024*1024)) /dev/urandom > "$tmp/Winre.wim"
ntfscp -q "$L" "$tmp/Winre.wim" "Winre.wim"
echo "R $(md5sum < "$tmp/Winre.wim" | cut -d' ' -f1) Winre.wim" >> "$IMG.md5"
losetup -d "$L"

sgdisk -p "$IMG" | tail -n 6
echo "Image prête : $IMG  (sommes md5 dans $IMG.md5)"
