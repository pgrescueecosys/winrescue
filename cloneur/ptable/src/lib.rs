//! `ptable` — lecture des tables de partitions GPT et MBR, et classification des
//! partitions (rôle + système de fichiers) à partir d'un lecteur quelconque
//! (disque, périphérique brut, ou **image** — ce qui permet de tout tester sans
//! toucher de vrai disque).
//!
//! Zéro dépendance externe (CRC32 et parsing maison). Produit un
//! `clonecore::DiskLayout` prêt pour le planificateur.

#![forbid(unsafe_code)]

use std::io::{self, Read, Seek, SeekFrom};

use clonecore::{DiskLayout, FsKind, PartRole, Partition, TableKind, VolumeFlags};

mod crc32;
pub use crc32::crc32;

/// Signatures des types de partition GPT utiles (octets bruts, tels que stockés).
mod gpt_type {
    // Les 3 premiers champs d'un GUID GPT sont en little-endian sur le disque ;
    // on compare les 16 octets bruts pour éviter toute confusion d'endianness.
    pub const EFI: [u8; 16] = [
        0x28, 0x73, 0x2a, 0xc1, 0x1f, 0xf8, 0xd2, 0x11, 0xba, 0x4b, 0x00, 0xa0, 0xc9, 0x3e, 0xc9, 0x3b,
    ];
    pub const MSR: [u8; 16] = [
        0x16, 0xe3, 0xc9, 0xe3, 0x5c, 0x0b, 0xb8, 0x4d, 0x81, 0x7d, 0xf9, 0x2d, 0xf0, 0x02, 0x15, 0xae,
    ];
    pub const WIN_DATA: [u8; 16] = [
        0xa2, 0xa0, 0xd0, 0xeb, 0xe5, 0xb9, 0x33, 0x44, 0x87, 0xc0, 0x68, 0xb6, 0xb7, 0x26, 0x99, 0xc7,
    ];
    pub const WIN_RECOVERY: [u8; 16] = [
        0xa4, 0xbb, 0x94, 0xde, 0xd1, 0x06, 0x40, 0x4d, 0xa1, 0x6a, 0xbf, 0xd5, 0x01, 0x79, 0xd6, 0xac,
    ];
    pub const LINUX_FS: [u8; 16] = [
        0xaf, 0x3d, 0xc6, 0x0f, 0x83, 0x84, 0x72, 0x47, 0x8e, 0x79, 0x3d, 0x69, 0xd8, 0x47, 0x7d, 0xe4,
    ];
    pub const LINUX_SWAP: [u8; 16] = [
        0x6d, 0xfd, 0x57, 0x06, 0xab, 0xa4, 0xc4, 0x43, 0x84, 0xe5, 0x09, 0x33, 0xc8, 0x4b, 0x4f, 0x4f,
    ];
}

fn rd(r: &mut (impl Read + Seek), off: u64, len: usize) -> io::Result<Vec<u8>> {
    r.seek(SeekFrom::Start(off))?;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf)?;
    Ok(buf)
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}
fn le64(b: &[u8]) -> u64 {
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
}

/// Remplit fs / espace utilisé / drapeaux d'une partition via `fsprobe`, en gardant
/// le `fs` imposé par le rôle pour l'ESP et le MSR (pas de sonde de contenu dessus).
fn apply_probe(
    r: &mut (impl Read + Seek),
    p: &mut Partition,
    ss: u64,
) {
    match p.role {
        PartRole::Esp => { p.fs = FsKind::Esp; return; }
        PartRole::Msr => { p.fs = FsKind::Msr; return; }
        _ => {}
    }
    if let Ok(pr) = fsprobe::probe(r, p.start_lba, ss) {
        if pr.fs != FsKind::Unknown {
            p.fs = pr.fs;
        }
        p.used_bytes = pr.used_bytes;
        p.flags.dirty = pr.dirty;
        p.flags.hibernated = pr.hibernated;
        p.flags.bitlocker = pr.bitlocker;
        p.flags.windows = pr.windows;
    }
}

/// Lit la table de partitions et classe les partitions.
/// `sector_size` : taille d'un secteur logique (512 ou 4096). `total_sectors` : capacité.
pub fn read_layout(
    r: &mut (impl Read + Seek),
    sector_size: u32,
    total_sectors: u64,
) -> io::Result<DiskLayout> {
    let ss = sector_size as u64;

    // GPT ? Signature "EFI PART" au début de LBA 1.
    let hdr = rd(r, ss, 92).unwrap_or_default();
    if hdr.len() >= 8 && &hdr[0..8] == b"EFI PART" {
        return read_gpt(r, sector_size, total_sectors, &hdr);
    }
    read_mbr(r, sector_size, total_sectors)
}

fn read_gpt(
    r: &mut (impl Read + Seek),
    sector_size: u32,
    total_sectors: u64,
    hdr: &[u8],
) -> io::Result<DiskLayout> {
    let ss = sector_size as u64;
    let part_entry_lba = le64(&hdr[72..80]);
    let num_entries = le32(&hdr[80..84]) as u64;
    let entry_size = le32(&hdr[84..88]) as u64;

    let mut partitions = Vec::new();
    let table = rd(r, part_entry_lba * ss, (num_entries * entry_size) as usize)?;
    let mut idx = 0u32;
    for i in 0..num_entries as usize {
        let e = &table[i * entry_size as usize..i * entry_size as usize + entry_size as usize];
        let type_guid = &e[0..16];
        if type_guid == [0u8; 16] {
            continue; // entrée vide
        }
        idx += 1;
        let start = le64(&e[32..40]);
        let last = le64(&e[40..48]);
        let sectors = last.saturating_sub(start) + 1;

        let role = match_role_gpt(type_guid);
        let mut part = Partition {
            index: idx, start_lba: start, sectors, fs: FsKind::Unknown, role,
            used_bytes: None, flags: VolumeFlags::default(),
        };
        apply_probe(r, &mut part, ss);
        // ext4 par défaut pour une partition Linux dont le contenu n'a rien dit.
        if role == PartRole::Data && part.fs == FsKind::Unknown {
            part.fs = FsKind::Ext4;
        }
        partitions.push(part);
    }

    Ok(DiskLayout { sector_size, total_sectors, table: TableKind::Gpt, partitions })
}

fn match_role_gpt(guid: &[u8]) -> PartRole {
    if guid == gpt_type::EFI {
        PartRole::Esp
    } else if guid == gpt_type::MSR {
        PartRole::Msr
    } else if guid == gpt_type::WIN_RECOVERY {
        PartRole::WinRecovery
    } else if guid == gpt_type::WIN_DATA {
        PartRole::WinData
    } else if guid == gpt_type::LINUX_SWAP {
        PartRole::Swap
    } else if guid == gpt_type::LINUX_FS {
        PartRole::Data
    } else {
        PartRole::Unknown
    }
}

fn read_mbr(
    r: &mut (impl Read + Seek),
    sector_size: u32,
    total_sectors: u64,
) -> io::Result<DiskLayout> {
    let ss = sector_size as u64;
    let mbr = rd(r, 0, 512)?;
    let mut partitions = Vec::new();
    let mut idx = 0u32;
    for i in 0..4usize {
        let e = &mbr[446 + i * 16..446 + i * 16 + 16];
        let ptype = e[4];
        let start = le32(&e[8..12]) as u64;
        let sectors = le32(&e[12..16]) as u64;
        if ptype == 0 || sectors == 0 {
            continue;
        }
        // Une vraie entrée a un octet d'état 0x00/0x80 et tient dans le disque ;
        // sinon ce « MBR » n'est que des données (image squashfs d'un snap…).
        if !matches!(e[0], 0x00 | 0x80) || start == 0 || start.saturating_add(sectors) > total_sectors {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "pas de table de partitions reconnue"));
        }
        if matches!(ptype, 0x05 | 0x0F | 0x85) {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "partition étendue MBR (partitions logiques) : non gérée en V1",
            ));
        }
        idx += 1;
        let (role, fs) = match ptype {
            0x27 => (PartRole::WinRecovery, FsKind::Ntfs),
            0x07 => (PartRole::WinData, FsKind::Ntfs),
            0x0b | 0x0c => (PartRole::WinData, FsKind::Fat),
            0x82 => (PartRole::Swap, FsKind::LinuxSwap),
            0x83 => (PartRole::Data, FsKind::Ext4),
            _ => (PartRole::Unknown, FsKind::Unknown),
        };
        let mut part = Partition { index: idx, start_lba: start, sectors, fs, role, used_bytes: None, flags: VolumeFlags::default() };
        apply_probe(r, &mut part, ss); // affine le FS, l'utilisé et les drapeaux
        partitions.push(part);
    }
    Ok(DiskLayout { sector_size, total_sectors, table: TableKind::Mbr, partitions })
}


/// Table brute, pour la **réécrire en conservant les identifiants** (GUID du disque
/// et des partitions, signature MBR, code de boot) avec de nouvelles positions.
#[derive(Debug, Clone)]
pub enum RawTable {
    Gpt {
        /// Secteur 0 (MBR protecteur, dont le code de boot éventuel).
        sector0: Vec<u8>,
        disk_guid: [u8; 16],
        entry_size: u32,
        /// Toutes les entrées de la table, vides comprises, dans l'ordre.
        entries: Vec<Vec<u8>>,
        /// (index de partition tel que dans `DiskLayout`, n° d'entrée).
        slots: Vec<(u32, usize)>,
    },
    Mbr {
        sector0: Vec<u8>,
        slots: Vec<(u32, usize)>,
    },
}

/// Lit la table brute. Les index correspondent à ceux de `read_layout`.
pub fn read_raw(r: &mut (impl Read + Seek), sector_size: u32) -> io::Result<RawTable> {
    let ss = sector_size as u64;
    let sector0 = rd(r, 0, ss as usize)?;
    let hdr = rd(r, ss, 92).unwrap_or_default();
    if hdr.len() >= 8 && &hdr[0..8] == b"EFI PART" {
        let mut disk_guid = [0u8; 16];
        disk_guid.copy_from_slice(&hdr[56..72]);
        let lba = le64(&hdr[72..80]);
        let num = le32(&hdr[80..84]) as usize;
        let esz = le32(&hdr[84..88]) as usize;
        if esz < 128 || num == 0 || num > 4096 {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "en-tête GPT incohérent"));
        }
        let table = rd(r, lba * ss, num * esz)?;
        let mut entries = Vec::with_capacity(num);
        let mut slots = Vec::new();
        let mut idx = 0u32;
        for i in 0..num {
            let e = table[i * esz..(i + 1) * esz].to_vec();
            if e[0..16] != [0u8; 16] {
                idx += 1;
                slots.push((idx, i));
            }
            entries.push(e);
        }
        return Ok(RawTable::Gpt { sector0, disk_guid, entry_size: esz as u32, entries, slots });
    }
    let mut slots = Vec::new();
    let mut idx = 0u32;
    for i in 0..4usize {
        let e = &sector0[446 + i * 16..446 + i * 16 + 16];
        if e[4] == 0 || le32(&e[12..16]) == 0 {
            continue;
        }
        idx += 1;
        slots.push((idx, i));
    }
    Ok(RawTable::Mbr { sector0, slots })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    // Fabrique une image GPT minimale en mémoire : MBR protecteur + en-tête + table.
    fn synth_gpt() -> (Cursor<Vec<u8>>, u64) {
        let ss = 512usize;
        let total = 2048 * 1024; // 1 Gio
        let mut disk = vec![0u8; total * ss];

        // --- table d'entrées (LBA 2..33), 128 entrées de 128 octets ---
        let entries_lba = 2u64;
        let num = 128u32;
        let esz = 128usize;
        let set_part = |disk: &mut [u8], slot: usize, guid: &[u8; 16], first: u64, last: u64| {
            let base = entries_lba as usize * ss + slot * esz;
            disk[base..base + 16].copy_from_slice(guid);
            // Unique GUID (peu importe ici) :
            disk[base + 16..base + 32].copy_from_slice(&[slot as u8 + 1; 16]);
            disk[base + 32..base + 40].copy_from_slice(&first.to_le_bytes());
            disk[base + 40..base + 48].copy_from_slice(&last.to_le_bytes());
        };
        // ESP 2048..=206847, puis une grande partition de données Windows.
        set_part(&mut disk, 0, &gpt_type::EFI, 2048, 206847);
        set_part(&mut disk, 1, &gpt_type::WIN_DATA, 206848, total as u64 - 34);

        // OEM ID NTFS au début de la partition de données (pour probe_fs).
        let data_start = 206848usize * ss;
        disk[data_start + 3..data_start + 11].copy_from_slice(b"NTFS    ");

        // --- en-tête GPT (LBA 1) ---
        let table_bytes = &disk[entries_lba as usize * ss..entries_lba as usize * ss + (num as usize * esz)];
        let table_crc = crc32(table_bytes);
        let mut h = vec![0u8; 92];
        h[0..8].copy_from_slice(b"EFI PART");
        h[8..12].copy_from_slice(&0x0001_0000u32.to_le_bytes()); // revision
        h[12..16].copy_from_slice(&92u32.to_le_bytes()); // header size
        h[72..80].copy_from_slice(&entries_lba.to_le_bytes());
        h[80..84].copy_from_slice(&num.to_le_bytes());
        h[84..88].copy_from_slice(&(esz as u32).to_le_bytes());
        h[88..92].copy_from_slice(&table_crc.to_le_bytes());
        let hcrc = crc32(&h); // champ CRC (16..20) à zéro pendant le calcul
        h[16..20].copy_from_slice(&hcrc.to_le_bytes());
        disk[ss..ss + 92].copy_from_slice(&h);

        (Cursor::new(disk), total as u64)
    }

    #[test]
    fn lit_gpt_et_classe() {
        let (mut img, total) = synth_gpt();
        let layout = read_layout(&mut img, 512, total).unwrap();
        assert_eq!(layout.table, TableKind::Gpt);
        assert_eq!(layout.partitions.len(), 2);
        assert_eq!(layout.partitions[0].role, PartRole::Esp);
        assert_eq!(layout.partitions[1].role, PartRole::WinData);
        assert_eq!(layout.partitions[1].fs, FsKind::Ntfs);
        assert_eq!(layout.partitions[0].start_lba, 2048);
    }
}
