//! Lecture NTFS offline, au strict nécessaire pour le planificateur :
//! espace utilisé (via `$Bitmap`, enregistrement MFT n°6) et état dirty
//! (via `$Volume`, enregistrement n°3). Aucune écriture, aucune dépendance.

use std::io::{self, Read, Seek, SeekFrom};

const MFT_REC_BITMAP: u64 = 6;
const MFT_REC_VOLUME: u64 = 3;

const MFT_REC_MFT: u64 = 0;
const MFT_REC_ROOT: u64 = 5;

const ATTR_INDEX_ROOT: u32 = 0x90;
const ATTR_INDEX_ALLOCATION: u32 = 0xA0;
const ATTR_DATA: u32 = 0x80;
const ATTR_VOLUME_INFORMATION: u32 = 0x70;
const ATTR_END: u32 = 0xFFFF_FFFF;

fn u16le(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn u32le(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn u64le(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3], b[o + 4], b[o + 5], b[o + 6], b[o + 7]])
}

struct Geometry {
    cluster_size: u64,
    mft_offset: u64, // octets, depuis le début de la partition
    record_size: u64,
}

/// Géométrie NTFS depuis le secteur de boot.
fn geometry(boot: &[u8]) -> Option<Geometry> {
    if boot.len() < 0x48 {
        return None;
    }
    let bps = u16le(boot, 0x0B) as u64;
    if bps == 0 {
        return None;
    }
    let spc_raw = boot[0x0D];
    // >0x80 : 2^(|i8|) secteurs par cluster (rare, mais prévu par NTFS).
    let spc = if spc_raw <= 0x80 {
        spc_raw as u64
    } else {
        1u64 << ((spc_raw as i8).unsigned_abs())
    };
    let cluster_size = bps * spc;
    let mft_lcn = u64le(boot, 0x30);
    let cpr = boot[0x40] as i8;
    let record_size = if cpr >= 0 {
        cpr as u64 * cluster_size
    } else {
        1u64 << ((-cpr) as u32)
    };
    if cluster_size == 0 || record_size == 0 {
        return None;
    }
    Some(Geometry { cluster_size, mft_offset: mft_lcn * cluster_size, record_size })
}

/// Lit l'enregistrement MFT `n` (hypothèse : les premiers enregistrements, 0..15,
/// sont dans la première extent contiguë du `$MFT` — vrai en pratique), applique
/// le fixup (Update Sequence Array), renvoie le buffer corrigé.
fn read_record(
    r: &mut (impl Read + Seek),
    part_base: u64,
    g: &Geometry,
    n: u64,
) -> io::Result<Vec<u8>> {
    let off = part_base + g.mft_offset + n * g.record_size;
    r.seek(SeekFrom::Start(off))?;
    let mut rec = vec![0u8; g.record_size as usize];
    r.read_exact(&mut rec)?;
    if &rec[0..4] != b"FILE" {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "enregistrement MFT invalide"));
    }
    apply_fixup(&mut rec);
    Ok(rec)
}

/// Restaure les 2 derniers octets de chaque secteur de 512 o à partir de l'USA.
fn apply_fixup(rec: &mut [u8]) {
    let usa_off = u16le(rec, 0x04) as usize;
    let usa_cnt = u16le(rec, 0x06) as usize;
    if usa_cnt == 0 || usa_off + usa_cnt * 2 > rec.len() {
        return;
    }
    // usa[0] = USN ; usa[1..] = valeurs d'origine des fins de secteur.
    for i in 1..usa_cnt {
        let sector_end = i * 512;
        if sector_end > rec.len() {
            break;
        }
        let src = usa_off + i * 2;
        let dst = sector_end - 2;
        rec[dst] = rec[src];
        rec[dst + 1] = rec[src + 1];
    }
}

/// Parcourt les attributs d'un enregistrement et renvoie (offset, est_non_resident)
/// du premier attribut du type demandé, sans nom.
fn find_attr(rec: &[u8], want: u32) -> Option<(usize, bool)> {
    find_attr_ex(rec, want, false)
}

/// Comme `find_attr`, mais `any_name = true` accepte un attribut nommé (ex. `$I30`).
fn find_attr_ex(rec: &[u8], want: u32, any_name: bool) -> Option<(usize, bool)> {
    let mut off = u16le(rec, 0x14) as usize;
    while off + 8 <= rec.len() {
        let atype = u32le(rec, off);
        if atype == ATTR_END {
            break;
        }
        let len = u32le(rec, off + 4) as usize;
        if len == 0 || off + len > rec.len() {
            break;
        }
        let name_len = rec[off + 9];
        if atype == want && (any_name || name_len == 0) {
            let non_resident = rec[off + 8] != 0;
            return Some((off, non_resident));
        }
        off += len;
    }
    None
}

/// Décode une runlist NTFS en liste de (lcn, longueur_en_clusters). Les runs
/// creux (sparse) sont ignorés : ils ne contiennent pas de données de bitmap.
fn decode_runlist(rec: &[u8], mut off: usize) -> Vec<(u64, u64)> {
    let mut runs = Vec::new();
    let mut lcn: i64 = 0;
    while off < rec.len() {
        let header = rec[off];
        if header == 0 {
            break;
        }
        let len_bytes = (header & 0x0F) as usize;
        let off_bytes = (header >> 4) as usize;
        off += 1;
        if len_bytes == 0 || off + len_bytes + off_bytes > rec.len() {
            break;
        }
        let mut length: u64 = 0;
        for i in 0..len_bytes {
            length |= (rec[off + i] as u64) << (8 * i);
        }
        off += len_bytes;
        if off_bytes == 0 {
            // Run creux : avance en VCN sans LCN.
            runs.push((u64::MAX, length));
            continue;
        }
        // Delta de LCN signé.
        let mut delta: i64 = 0;
        for i in 0..off_bytes {
            delta |= (rec[off + i] as i64) << (8 * i);
        }
        let sign_bit = 1i64 << (8 * off_bytes - 1);
        if delta & sign_bit != 0 {
            delta -= 1i64 << (8 * off_bytes);
        }
        off += off_bytes;
        lcn += delta;
        runs.push((lcn as u64, length));
    }
    runs
}

/// Lit les octets de données d'un attribut non résident en suivant sa runlist,
/// jusqu'à `real_size` octets.
fn read_non_resident(
    r: &mut (impl Read + Seek),
    part_base: u64,
    g: &Geometry,
    rec: &[u8],
    attr_off: usize,
) -> io::Result<Vec<u8>> {
    let real_size = u64le(rec, attr_off + 48);
    let runlist_off = attr_off + u16le(rec, attr_off + 32) as usize;
    let runs = decode_runlist(rec, runlist_off);

    let mut data = Vec::with_capacity(real_size as usize);
    for (lcn, len_clusters) in runs {
        let bytes = len_clusters * g.cluster_size;
        if lcn == u64::MAX {
            // Sparse : zéros (clusters libres, donc bits à 0 — sans incidence sur le compte).
            data.resize((data.len() as u64 + bytes).min(real_size) as usize, 0);
        } else {
            let off = part_base + lcn * g.cluster_size;
            r.seek(SeekFrom::Start(off))?;
            let mut buf = vec![0u8; bytes as usize];
            r.read_exact(&mut buf)?;
            let room = real_size.saturating_sub(data.len() as u64) as usize;
            let take = buf.len().min(room);
            data.extend_from_slice(&buf[..take]);
        }
        if data.len() as u64 >= real_size {
            break;
        }
    }
    data.truncate(real_size as usize);
    Ok(data)
}


/// Carte du `$MFT` : ses extents (lcn, longueur en clusters), lue depuis l'enregistrement 0.
/// Permet d'atteindre n'importe quel enregistrement, même au-delà de la 1re extent.
struct MftMap {
    runs: Vec<(u64, u64)>,
}

impl MftMap {
    fn load(r: &mut (impl Read + Seek), part_base: u64, g: &Geometry) -> io::Result<MftMap> {
        // L'enregistrement 0 est toujours au début de la 1re extent (mft_lcn).
        let rec0 = read_record(r, part_base, g, MFT_REC_MFT)?;
        let runs = match find_attr(&rec0, ATTR_DATA) {
            Some((off, true)) => {
                let rl = off + u16le(&rec0, off + 32) as usize;
                decode_runlist(&rec0, rl)
            }
            _ => vec![(g.mft_offset / g.cluster_size, u64::MAX / g.cluster_size)],
        };
        Ok(MftMap { runs })
    }

    /// Offset (octets, depuis le début de la partition) de l'enregistrement `n`.
    fn record_offset(&self, g: &Geometry, n: u64) -> Option<u64> {
        let mut want = n * g.record_size; // position dans le flux $MFT
        for &(lcn, len) in &self.runs {
            let bytes = len.saturating_mul(g.cluster_size);
            if want < bytes {
                if lcn == u64::MAX {
                    return None; // creux : enregistrement inexistant
                }
                return Some(lcn * g.cluster_size + want);
            }
            want -= bytes;
        }
        None
    }

    fn read(
        &self,
        r: &mut (impl Read + Seek),
        part_base: u64,
        g: &Geometry,
        n: u64,
    ) -> io::Result<Vec<u8>> {
        let off = self
            .record_offset(g, n)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "enregistrement hors MFT"))?;
        r.seek(SeekFrom::Start(part_base + off))?;
        let mut rec = vec![0u8; g.record_size as usize];
        r.read_exact(&mut rec)?;
        if &rec[0..4] != b"FILE" {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "enregistrement MFT invalide"));
        }
        apply_fixup(&mut rec);
        Ok(rec)
    }
}

/// Parcourt les entrées d'un nœud d'index (`hdr` = offset de l'en-tête de nœud dans
/// `buf`) et renvoie le n° d'enregistrement d'une entrée dont le nom vaut `name`
/// (comparaison insensible à la casse, ASCII).
fn scan_index_node(buf: &[u8], hdr: usize, name: &str) -> Option<u64> {
    if hdr + 16 > buf.len() {
        return None;
    }
    let first = hdr + u32le(buf, hdr) as usize;
    let end = (hdr + u32le(buf, hdr + 4) as usize).min(buf.len());
    let mut e = first;
    while e + 16 <= end {
        let elen = u16le(buf, e + 8) as usize;
        let klen = u16le(buf, e + 10) as usize;
        let flags = u16le(buf, e + 12);
        if flags & 0x02 != 0 || elen == 0 {
            break; // dernière entrée du nœud (sans clé)
        }
        if klen >= 0x42 && e + 16 + klen <= buf.len() {
            let key = e + 16;
            let nlen = buf[key + 0x40] as usize;
            let nstart = key + 0x42;
            if nstart + nlen * 2 <= buf.len() {
                let found: String = (0..nlen)
                    .map(|i| u16le(buf, nstart + i * 2))
                    .map(|c| char::from_u32(c as u32).unwrap_or('?'))
                    .collect();
                if found.eq_ignore_ascii_case(name) {
                    return Some(u64le(buf, e) & 0x0000_FFFF_FFFF_FFFF);
                }
            }
        }
        e += elen;
    }
    None
}

/// Cherche `name` dans le répertoire racine (enregistrement 5) : d'abord dans
/// `$INDEX_ROOT`, puis dans chaque bloc INDX de `$INDEX_ALLOCATION`.
fn find_in_root(
    r: &mut (impl Read + Seek),
    part_base: u64,
    g: &Geometry,
    mft: &MftMap,
    name: &str,
) -> io::Result<Option<u64>> {
    let root = mft.read(r, part_base, g, MFT_REC_ROOT)?;

    let mut block_size = 4096u64;
    if let Some((off, false)) = find_attr_ex(&root, ATTR_INDEX_ROOT, true) {
        let v = off + u16le(&root, off + 20) as usize;
        block_size = u32le(&root, v + 8) as u64;
        if let Some(n) = scan_index_node(&root, v + 16, name) {
            return Ok(Some(n));
        }
    }

    if let Some((off, true)) = find_attr_ex(&root, ATTR_INDEX_ALLOCATION, true) {
        let data = read_non_resident(r, part_base, g, &root, off)?;
        let bs = block_size.max(512) as usize;
        let mut b = 0;
        while b + bs <= data.len() {
            let mut blk = data[b..b + bs].to_vec();
            if &blk[0..4] == b"INDX" {
                apply_fixup(&mut blk);
                if let Some(n) = scan_index_node(&blk, 0x18, name) {
                    return Ok(Some(n));
                }
            }
            b += bs;
        }
    }
    Ok(None)
}

/// Windows est-il en hibernation (ou en « démarrage rapide ») sur ce volume ?
/// Même critère que ntfs-3g : `hiberfil.sys` commence par `hibr` (casse ignorée).
fn is_hibernated(
    r: &mut (impl Read + Seek),
    part_base: u64,
    g: &Geometry,
    mft: &MftMap,
) -> io::Result<bool> {
    let n = match find_in_root(r, part_base, g, mft, "hiberfil.sys")? {
        Some(n) => n,
        None => return Ok(false),
    };
    let rec = mft.read(r, part_base, g, n)?;
    // Enregistrement en usage ? (flags à 0x16, bit 0x01)
    if u16le(&rec, 0x16) & 0x0001 == 0 {
        return Ok(false);
    }
    let head: Vec<u8> = match find_attr(&rec, ATTR_DATA) {
        Some((off, false)) => {
            let vlen = u32le(&rec, off + 16) as usize;
            let v = off + u16le(&rec, off + 20) as usize;
            rec[v..v + vlen.min(4)].to_vec()
        }
        Some((off, true)) => {
            let rl = off + u16le(&rec, off + 32) as usize;
            match decode_runlist(&rec, rl).first() {
                Some(&(lcn, _)) if lcn != u64::MAX => {
                    // Un secteur entier : un volume brut Windows (\\.\D:) refuse
                    // les lectures qui ne sont pas des multiples de 512 octets.
                    r.seek(SeekFrom::Start(part_base + lcn * g.cluster_size))?;
                    let mut b = [0u8; 512];
                    r.read_exact(&mut b)?;
                    b[..4].to_vec()
                }
                _ => vec![],
            }
        }
        None => vec![],
    };
    Ok(head.len() == 4 && head.eq_ignore_ascii_case(b"hibr"))
}


/// Lit le `$Bitmap` (enregistrement 6) : un bit par cluster, 1 = alloué.
fn read_bitmap(
    r: &mut (impl Read + Seek),
    part_base: u64,
    g: &Geometry,
    mft: Option<&MftMap>,
) -> io::Result<Option<Vec<u8>>> {
    let rec = match mft {
        Some(m) => m.read(r, part_base, g, MFT_REC_BITMAP)?,
        None => read_record(r, part_base, g, MFT_REC_BITMAP)?,
    };
    let (attr_off, non_resident) = match find_attr(&rec, ATTR_DATA) {
        Some(x) => x,
        None => return Ok(None),
    };
    Ok(Some(if non_resident {
        read_non_resident(r, part_base, g, &rec, attr_off)?
    } else {
        let vlen = u32le(&rec, attr_off + 16) as usize;
        let voff = attr_off + u16le(&rec, attr_off + 20) as usize;
        rec[voff..voff + vlen].to_vec()
    }))
}

fn bit(bm: &[u8], c: u64) -> bool {
    bm.get((c / 8) as usize).is_some_and(|b| b & (1 << (c % 8)) != 0)
}

fn count_used(bm: &[u8], total_clusters: u64) -> u64 {
    let full = (total_clusters / 8) as usize;
    let mut n: u64 = bm.iter().take(full).map(|b| b.count_ones() as u64).sum();
    for c in (full as u64 * 8)..total_clusters {
        n += bit(bm, c) as u64;
    }
    n
}

/// Zones à copier pour un clonage « blocs utilisés » d'un NTFS, en octets depuis le
/// début de la partition, triées et fusionnées. Contient :
/// - tous les clusters alloués (`$Bitmap`) — `$MFT`, `$Boot`, journaux, fichiers ;
/// - le premier cluster (secteur de boot), par sécurité ;
/// - la **queue** de la partition après le dernier cluster complet, où NTFS range
///   la **copie de secours du secteur de boot** (hors bitmap !).
pub fn used_ranges(
    r: &mut (impl Read + Seek),
    part_base: u64,
    boot: &[u8],
    part_bytes: u64,
) -> io::Result<Option<Vec<(u64, u64)>>> {
    let g = match geometry(boot) {
        Some(g) => g,
        None => return Ok(None),
    };
    let total_sectors = u64le(boot, 0x28);
    let bps = u16le(boot, 0x0B) as u64;
    let total_clusters = total_sectors * bps / g.cluster_size;
    let mft = MftMap::load(r, part_base, &g).ok();
    let bm = match read_bitmap(r, part_base, &g, mft.as_ref())? {
        Some(b) => b,
        None => return Ok(None),
    };
    let cs = g.cluster_size;
    let mut out: Vec<(u64, u64)> = vec![(0, cs.min(part_bytes))];
    let mut c = 0u64;
    while c < total_clusters {
        // Saut rapide des octets entièrement libres.
        if c % 8 == 0 && bm.get((c / 8) as usize) == Some(&0) {
            c += 8;
            continue;
        }
        if bit(&bm, c) {
            let start = c;
            while c < total_clusters && bit(&bm, c) {
                c += 1;
            }
            out.push((start * cs, (c - start) * cs));
        } else {
            c += 1;
        }
    }
    // Queue : du dernier cluster complet jusqu'à la fin de la partition (boot de secours).
    let tail = total_clusters * cs;
    if tail < part_bytes {
        out.push((tail, part_bytes - tail));
    }
    // Boot de secours à sa place théorique (secteur n° total_sectors), si dans la partition.
    let backup = total_sectors * bps;
    if backup + bps <= part_bytes {
        out.push((backup, bps));
    }
    // Tri + fusion + rognage à la partition.
    out.retain(|&(p, _)| p < part_bytes);
    for z in out.iter_mut() {
        z.1 = z.1.min(part_bytes - z.0);
    }
    out.sort();
    let mut merged: Vec<(u64, u64)> = Vec::new();
    for (p, n) in out {
        if let Some(last) = merged.last_mut() {
            if p <= last.0 + last.1 {
                let end = (p + n).max(last.0 + last.1);
                last.1 = end - last.0;
                continue;
            }
        }
        merged.push((p, n));
    }
    Ok(Some(merged))
}

/// Ce que la sonde NTFS rapporte.
pub struct NtfsInfo {
    pub used: Option<u64>,
    pub dirty: bool,
    pub hibernated: bool,
    /// Un dossier `Windows` à la racine : c'est le volume système (C:).
    pub windows: bool,
}

/// Sonde un volume NTFS dont le secteur de boot est `boot` : espace utilisé
/// (`$Bitmap`), dirty (`$Volume`), hibernation (`hiberfil.sys`). Chaque partie
/// échoue indépendamment (valeur prudente) sans faire échouer les autres.
pub fn inspect(r: &mut (impl Read + Seek), part_base: u64, boot: &[u8]) -> NtfsInfo {
    let g = match geometry(boot) {
        Some(g) => g,
        None => return NtfsInfo { used: None, dirty: false, hibernated: false, windows: false },
    };
    let total_sectors = u64le(boot, 0x28);
    let bps = u16le(boot, 0x0B) as u64;
    let total_clusters = total_sectors * bps / g.cluster_size;

    let mft = MftMap::load(r, part_base, &g).ok();

    // --- Espace utilisé via $Bitmap (enregistrement 6) ---
    let used = read_bitmap(r, part_base, &g, mft.as_ref())
        .ok()
        .flatten()
        .map(|bm| count_used(&bm, total_clusters) * g.cluster_size);

    // --- Dirty via $Volume (enregistrement 3) ---
    let dirty = (|| -> io::Result<bool> {
        let rec = match &mft {
            Some(m) => m.read(r, part_base, &g, MFT_REC_VOLUME)?,
            None => read_record(r, part_base, &g, MFT_REC_VOLUME)?,
        };
        let (attr_off, non_resident) = match find_attr(&rec, ATTR_VOLUME_INFORMATION) {
            Some(x) => x,
            None => return Ok(false),
        };
        if non_resident {
            return Ok(false);
        }
        let voff = attr_off + u16le(&rec, attr_off + 20) as usize;
        let flags = u16le(&rec, voff + 10);
        Ok(flags & 0x0001 != 0) // VOLUME_IS_DIRTY
    })()
    .unwrap_or(false);

    // --- Hibernation via hiberfil.sys ---
    // En cas d'échec de lecture, on ne peut pas affirmer que le volume est sain :
    // `None` est remonté via `hibernated = false`, mais `used`/`dirty` restent fiables.
    let hibernated = match &mft {
        Some(m) => is_hibernated(r, part_base, &g, m).unwrap_or(false),
        None => false,
    };

    let windows = match &mft {
        Some(m) => find_in_root(r, part_base, &g, m, "Windows").ok().flatten().is_some(),
        None => false,
    };

    NtfsInfo { used, dirty, hibernated, windows }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runlist_simple() {
        // 0x21 0x10 0x00 0x01 : longueur 0x10 clusters, delta LCN 0x0100.
        let rec = [0x21u8, 0x10, 0x00, 0x01, 0x00];
        let runs = decode_runlist(&rec, 0);
        assert_eq!(runs, vec![(0x100, 0x10)]);
    }

    #[test]
    fn runlist_delta_negatif() {
        // Run 1 : longueur 5, LCN +0x100  → 0x21 0x05 0x00 0x01
        // Run 2 : longueur 5, delta -0x100 (0xFF00 en 2 octets LE) → revient à LCN 0
        //         0x21 0x05 0x00 0xFF
        let rec = [0x21u8, 0x05, 0x00, 0x01, 0x21, 0x05, 0x00, 0xFF, 0x00];
        let runs = decode_runlist(&rec, 0);
        assert_eq!(runs, vec![(0x100, 5), (0x0, 5)]);
    }

    #[test]
    fn runlist_sparse() {
        // Run creux : header 0x01 (len 1 octet, offset 0 octet), longueur 8.
        let rec = [0x01u8, 0x08, 0x00];
        let runs = decode_runlist(&rec, 0);
        assert_eq!(runs, vec![(u64::MAX, 8)]);
    }
}
