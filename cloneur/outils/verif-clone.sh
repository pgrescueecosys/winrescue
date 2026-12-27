#!/usr/bin/env bash
# Vérifie un clone avec des outils INDÉPENDANTS du cloneur (GPT et MBR) :
#   table (sgdisk -v en GPT, sfdisk en MBR), identifiants conservés, secteurs de
#   boot NTFS (hidden sectors + copie de secours comparée à celle de la source),
#   et — si <source>.md5 existe (disque-windows-test.sh) — le md5 de chaque fichier.
#   sudo ./outils/verif-clone.sh <source.img|/dev/sdX> <cible.img|/dev/sdY>
set -uo pipefail
S="$1"; D="$2"
[ -r "$D" ] || { echo "lecture de $D impossible : lance-le avec sudo"; exit 1; }
python3 - "$S" "$D" <<'PY'
import json, struct, subprocess, sys
S, D = sys.argv[1], sys.argv[2]
def table(dev):
    return json.loads(subprocess.run(["sfdisk", "-J", dev], capture_output=True, text=True, check=True).stdout)["partitiontable"]
ts, td = table(S), table(D)
gpt = td["label"] == "gpt"
print(f"== Table de la cible ({td['label'].upper()})")
if gpt:
    out = subprocess.run(["sgdisk", "-v", D], capture_output=True, text=True).stdout
    print("   " + ("aucun problème (sgdisk -v)" if "No problems found" in out else "PROBLÈMES :\n" + out))
else:
    print(f"   {len(td['partitions'])} partition(s) lue(s) par sfdisk")
print("== Identifiants")
print(f"   identifiant disque : {'identique' if ts.get('id') == td.get('id') else 'DIFFÉRENT'} ({td.get('id')})")
cle = ("uuid", "type", "name") if gpt else ("type", "bootable")
for i, (a, b) in enumerate(zip(ts["partitions"], td["partitions"]), 1):
    same = all(a.get(k) == b.get(k) for k in cle)
    print(f"   #{i} : {', '.join(cle)} {'identiques' if same else 'DIFFÉRENTS'}")
print("== Secteurs de boot NTFS")
def lire(dev, lba):
    with open(dev, "rb") as h:
        h.seek(lba * 512); return h.read(512)
for i, (a, b) in enumerate(zip(ts["partitions"], td["partitions"]), 1):
    f = b["start"]; boot = lire(D, f)
    if boot[3:11] != b"NTFS    ":
        continue
    hid = struct.unpack_from("<I", boot, 0x1C)[0]
    tot = struct.unpack_from("<Q", boot, 0x28)[0]
    hid_src = struct.unpack_from("<I", lire(S, a["start"]), 0x1C)[0]
    if hid == f:
        h = "OK"
    elif hid == hid_src and a["start"] == f:
        h = f"≠ {f}, mais déjà ainsi sur la source"
    else:
        h = f"FAUX (attendu {f})"
    # Copie de secours : au dernier secteur de la partition (ou à total_sectors).
    # Normalement identique au secteur de boot ; sinon, on regarde si la source
    # avait déjà la même différence (copie fidèle d'une source imparfaite).
    s_src = None
    for rel in sorted({b["size"] - 1, tot}):
        if rel < b["size"] and lire(D, f + rel)[3:11] == b"NTFS    ":
            sec = lire(D, f + rel)
            if sec == boot:
                s_src = f"secteur {rel} identique au boot"
            elif a["size"] == b["size"] and a["start"] == f and sec == lire(S, a["start"] + rel):
                s_src = f"secteur {rel} ≠ boot, mais identique à la source"
            else:
                s_src = f"secteur {rel} DIFFÉRENT du boot"
            break
    print(f"   #{i} : hidden sectors {hid} {h} ; secours : {s_src or 'ABSENT'}")
PY
if [ -f "$S.md5" ]; then
  echo "== Fichiers (md5, relus par ntfs-3g)"
  ok=0; n=0
  for p in 3 4; do
    read -r f s < <(sfdisk -J "$D" | python3 -c "import json,sys; p=json.load(sys.stdin)['partitiontable']['partitions'][$p-1]; print(p['start'], p['size'])")
    L=$(losetup -f --show -r -o $((f*512)) --sizelimit $((s*512)) "$D")
    tag=C; [ "$p" = 4 ] && tag=R
    while read -r t sum name; do
      [ "$t" = "$tag" ] || continue; n=$((n+1))
      [ "$(ntfscat -f "$L" "$name" 2>/dev/null | md5sum | cut -d' ' -f1)" = "$sum" ] && ok=$((ok+1)) || echo "   DIFFÉRENT : $name"
    done < "$S.md5"
    losetup -d "$L"
  done
  echo "   $ok/$n fichiers identiques"
fi
