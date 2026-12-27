#!/usr/bin/env bash
# Fabrique une image disque GPT de test avec une partition ext4 pré-remplie,
# pour essayer le cloneur sans toucher de vrai disque (pas besoin de root).
#   ./outils/img-test.sh [image] [taille_Mio] [remplissage_Mio]
# Nécessite : sgdisk (paquet gdisk), mke2fs (e2fsprogs).
set -euo pipefail
IMG="${1:-/tmp/test-disk.img}"
DISK_MIB="${2:-512}"
FILL_MIB="${3:-120}"
tmp="$(mktemp -d)"; trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/content"
for n in $(seq 1 "$FILL_MIB"); do head -c 1048576 /dev/urandom > "$tmp/content/f_$n.bin"; done
rm -f "$IMG"; truncate -s "${DISK_MIB}M" "$IMG"
sgdisk -Z -n1:2048:0 -t1:8300 -c1:"Linux" "$IMG" >/dev/null
read -r FIRST LAST < <(sgdisk -i1 "$IMG" | awk '/^First sector/{f=$3} /^Last sector/{l=$3} END{print f, l}')
mke2fs -q -t ext4 -b 4096 -d "$tmp/content" -F "$tmp/ext4.img" "$((LAST - FIRST + 1))s"
dd if="$tmp/ext4.img" of="$IMG" bs=512 seek="$FIRST" conv=notrunc status=none
echo "Image prête : $IMG  (disque ${DISK_MIB} Mio, ext4 ~${FILL_MIB} Mio remplis)"
echo "Essayer :  cargo run -p clone-cli -- plan $IMG --to 1G"
