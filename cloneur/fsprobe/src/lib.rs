//! `fsprobe` — sonder un système de fichiers **offline** pour en tirer ce que le
//! planificateur a besoin de savoir avant de redimensionner :
//!   - l'**espace réellement utilisé** (base d'un rétrécissement sûr) ;
//!   - l'état **dirty** (nettoyage requis avant resize) ;
//!   - le type de volume (dont **BitLocker**, qu'on ne lit pas en clair).
//!
//! Lecture seule, à partir d'un lecteur quelconque (disque, périphérique, image).
//! Reprend et étend la détection de la crate `winvol` ; à terme les deux fusionnent.
//!
//! NTFS : espace utilisé = bits à 1 du `$Bitmap` (enregistrement MFT n°6) × taille de
//! cluster. ext2/3/4 : (blocs totaux − blocs libres) du superbloc. FAT/exFAT : non
//! redimensionnables en V1, on ne calcule pas l'utilisé.

#![forbid(unsafe_code)]

use std::io::{self, Read, Seek, SeekFrom};

use clonecore::FsKind;

pub mod bitlocker;
mod ntfs;

/// Résultat d'une sonde de volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Probe {
    pub fs: FsKind,
    /// Octets réellement utilisés, si on sait les calculer.
    pub used_bytes: Option<u64>,
    /// Volume marqué « sale » (NTFS dirty bit, ou ext « not clean »).
    pub dirty: bool,
    /// Windows en hibernation / démarrage rapide (`hiberfil.sys` commence par `hibr`).
    pub hibernated: bool,
    /// Volume chiffré BitLocker.
    pub bitlocker: bool,
    /// NTFS avec un dossier `Windows` à la racine (le C: d'une installation).
    pub windows: bool,
}

fn read_at(r: &mut (impl Read + Seek), off: u64, len: usize) -> io::Result<Vec<u8>> {
    r.seek(SeekFrom::Start(off))?;
    let mut b = vec![0u8; len];
    r.read_exact(&mut b)?;
    Ok(b)
}

/// Sonde la partition qui commence au secteur `start_lba` (secteurs de `ss` octets).
pub fn probe(r: &mut (impl Read + Seek), start_lba: u64, ss: u64) -> io::Result<Probe> {
    let base = start_lba * ss;
    let boot = read_at(r, base, 512)?;
    let oem = if boot.len() >= 11 { &boot[3..11] } else { &boot[..] };

    if bitlocker::est_bitlocker(&boot) {
        return Ok(Probe { fs: FsKind::Ntfs, bitlocker: true, ..Default::default() });
    }
    if oem == b"NTFS    " {
        let i = ntfs::inspect(r, base, &boot);
        return Ok(Probe { fs: FsKind::Ntfs, used_bytes: i.used, dirty: i.dirty, hibernated: i.hibernated, bitlocker: false, windows: i.windows });
    }
    if oem == b"EXFAT   " {
        return Ok(Probe { fs: FsKind::ExFat, ..Default::default() });
    }
    // ext2/3/4 : superbloc à 1024 o du début de la partition, magie 0xEF53 à +56.
    if let Ok(sb) = read_at(r, base + 1024, 1024) {
        if sb.len() >= 0x58 && sb[0x38] == 0x53 && sb[0x39] == 0xEF {
            let used = ext_used_bytes(&sb);
            let dirty = ext_dirty(&sb);
            return Ok(Probe { fs: FsKind::Ext4, used_bytes: used, dirty, ..Default::default() });
        }
    }
    // FAT ?
    let fat = (boot.len() >= 0x39 && &boot[0x36..0x39] == b"FAT")
        || (boot.len() >= 0x55 && &boot[0x52..0x55] == b"FAT");
    Ok(Probe { fs: if fat { FsKind::Fat } else { FsKind::Unknown }, ..Default::default() })
}

/// Zones utilisées d'une partition, pour une copie « blocs utilisés » : octets depuis
/// le début de la partition. `None` si le FS n'est pas pris en charge (copie intégrale).
/// Pris en charge : NTFS. (ext4 : à venir — ses bitmaps sont par groupe de blocs.)
pub fn used_ranges(
    r: &mut (impl Read + Seek),
    start_lba: u64,
    ss: u64,
    part_bytes: u64,
) -> io::Result<Option<Vec<(u64, u64)>>> {
    let base = start_lba * ss;
    let boot = read_at(r, base, 512)?;
    if boot.len() >= 11 && &boot[3..11] == b"NTFS    " {
        return ntfs::used_ranges(r, base, &boot, part_bytes);
    }
    Ok(None)
}

fn le32(b: &[u8], o: usize) -> u64 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as u64
}

/// Espace utilisé ext2/3/4 = (blocs totaux − blocs libres) × taille de bloc.
fn ext_used_bytes(sb: &[u8]) -> Option<u64> {
    let blocks_lo = le32(sb, 0x04);
    let blocks_hi = if sb.len() >= 0x160 { le32(sb, 0x150) } else { 0 };
    let total = (blocks_hi << 32) | blocks_lo;
    let free_lo = le32(sb, 0x0C);
    let free_hi = if sb.len() >= 0x160 { le32(sb, 0x158) } else { 0 };
    let free = (free_hi << 32) | free_lo;
    let log_bs = le32(sb, 0x18);
    let block_size = 1024u64 << log_bs;
    if total == 0 || total < free {
        return None;
    }
    Some((total - free) * block_size)
}

/// État « not clean » ext : superbloc s_state, bit 0x0001 = clean ; absent ⇒ sale.
fn ext_dirty(sb: &[u8]) -> bool {
    if sb.len() < 0x3A {
        return false;
    }
    let state = u16::from_le_bytes([sb[0x3A - 2], sb[0x3A - 1]]);
    state & 0x0001 == 0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    // ext4 réel fabriqué par mke2fs : testé dans tests/ext4.rs (nécessite l'outil).
    // Ici : le calcul d'utilisé ext à partir d'un superbloc synthétique.
    #[test]
    fn ext_utilise_calcule() {
        let mut sb = vec![0u8; 1024];
        // 1000 blocs totaux, 400 libres, taille de bloc 4096 (log=2), state=clean(1).
        sb[0x04..0x08].copy_from_slice(&1000u32.to_le_bytes());
        sb[0x0C..0x10].copy_from_slice(&400u32.to_le_bytes());
        sb[0x18..0x1C].copy_from_slice(&2u32.to_le_bytes());
        sb[0x38] = 0x53;
        sb[0x39] = 0xEF;
        sb[0x3A - 2..0x3A].copy_from_slice(&1u16.to_le_bytes());
        assert_eq!(ext_used_bytes(&sb), Some(600 * 4096));
        assert!(!ext_dirty(&sb));
    }

    #[test]
    fn detecte_bitlocker_sans_lire() {
        let mut boot = vec![0u8; 512];
        boot[3..11].copy_from_slice(b"-FVE-FS-");
        let mut img = Cursor::new(boot);
        let p = probe(&mut img, 0, 512).unwrap();
        assert!(p.bitlocker);
        assert_eq!(p.used_bytes, None);
    }
}
