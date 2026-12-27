//! Construction des tables de partitions de la cible, **en conservant les
//! identifiants** de la source (GUID du disque et des partitions, attributs, noms,
//! signature MBR, code de boot). Seules les positions changent.
//!
//! Pur calcul : renvoie une liste d'écritures `(LBA, octets)`, testable sans disque.

use clonecore::PlannedPart;
use ptable::{crc32, RawTable};

/// Une écriture à faire sur la cible.
pub type Write = (u64, Vec<u8>);

fn put32(b: &mut [u8], o: usize, v: u32) {
    b[o..o + 4].copy_from_slice(&v.to_le_bytes());
}
fn put64(b: &mut [u8], o: usize, v: u64) {
    b[o..o + 8].copy_from_slice(&v.to_le_bytes());
}

/// Positions GPT de la cible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GptGeom {
    pub entries_sectors: u64,
    pub first_usable: u64,
    pub last_usable: u64,
    pub backup_entries_lba: u64,
    pub backup_header_lba: u64,
}

pub fn gpt_geom(total_sectors: u64, ss: u64, num: usize, esz: u32) -> GptGeom {
    let entries_sectors = (num as u64 * esz as u64).div_ceil(ss);
    let backup_header_lba = total_sectors - 1;
    let backup_entries_lba = backup_header_lba - entries_sectors;
    GptGeom {
        entries_sectors,
        first_usable: 2 + entries_sectors,
        last_usable: backup_entries_lba - 1,
        backup_entries_lba,
        backup_header_lba,
    }
}

/// Construit le GPT complet de la cible : MBR protecteur, en-tête + table primaires,
/// table + en-tête de secours en fin de disque.
pub fn build_gpt(
    raw: &RawTable,
    planned: &[PlannedPart],
    total_sectors: u64,
    ss: u64,
) -> Result<Vec<Write>, String> {
    let RawTable::Gpt { sector0, disk_guid, entry_size, entries, slots } = raw else {
        return Err("table source non GPT".into());
    };
    let g = gpt_geom(total_sectors, ss, entries.len(), *entry_size);

    // --- Entrées : copie des entrées source, positions mises à jour ---
    let mut ents: Vec<Vec<u8>> = entries.clone();
    for pp in planned {
        let slot = slots
            .iter()
            .find(|(i, _)| *i == pp.src_index)
            .map(|(_, s)| *s)
            .ok_or_else(|| format!("partition #{} absente de la table source", pp.src_index))?;
        let last = pp.start_lba + pp.sectors - 1;
        if pp.start_lba < g.first_usable || last > g.last_usable {
            return Err(format!("partition #{} hors de la zone utilisable GPT", pp.src_index));
        }
        put64(&mut ents[slot], 32, pp.start_lba);
        put64(&mut ents[slot], 40, last);
    }
    let mut table: Vec<u8> = ents.concat();
    table.resize((g.entries_sectors * ss) as usize, 0);
    let table_crc = crc32(&table[..entries.len() * *entry_size as usize]);

    let header = |my: u64, alt: u64, entries_lba: u64| -> Vec<u8> {
        let mut h = vec![0u8; ss as usize];
        h[0..8].copy_from_slice(b"EFI PART");
        put32(&mut h, 8, 0x0001_0000);
        put32(&mut h, 12, 92);
        put64(&mut h, 24, my);
        put64(&mut h, 32, alt);
        put64(&mut h, 40, g.first_usable);
        put64(&mut h, 48, g.last_usable);
        h[56..72].copy_from_slice(disk_guid);
        put64(&mut h, 72, entries_lba);
        put32(&mut h, 80, entries.len() as u32);
        put32(&mut h, 84, *entry_size);
        put32(&mut h, 88, table_crc);
        let c = crc32(&h[..92]);
        put32(&mut h, 16, c);
        h
    };

    // --- MBR protecteur : code de boot et signature de la source conservés ---
    let mut mbr = vec![0u8; ss as usize];
    mbr[..440].copy_from_slice(&sector0[..440]);
    mbr[440..446].copy_from_slice(&sector0[440..446]);
    let e = &mut mbr[446..462];
    e.copy_from_slice(&[0x00, 0x00, 0x02, 0x00, 0xEE, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0, 0, 0, 0, 0]);
    put32(e, 8, 1);
    put32(e, 12, (total_sectors - 1).min(u32::MAX as u64) as u32);
    mbr[510] = 0x55;
    mbr[511] = 0xAA;

    Ok(vec![
        (0, mbr),
        (1, header(1, g.backup_header_lba, 2)),
        (2, table.clone()),
        (g.backup_entries_lba, table),
        (g.backup_header_lba, header(g.backup_header_lba, 1, g.backup_entries_lba)),
    ])
}

/// Construit le secteur 0 MBR de la cible : code de boot, signature et types de la
/// source conservés, positions mises à jour (CHS mis à « au-delà de 8 Gio »).
pub fn build_mbr(raw: &RawTable, planned: &[PlannedPart]) -> Result<Vec<Write>, String> {
    let RawTable::Mbr { sector0, slots } = raw else {
        return Err("table source non MBR".into());
    };
    let mut s = sector0.clone();
    for pp in planned {
        let slot = slots
            .iter()
            .find(|(i, _)| *i == pp.src_index)
            .map(|(_, s)| *s)
            .ok_or_else(|| format!("partition #{} absente de la table source", pp.src_index))?;
        if pp.start_lba > u32::MAX as u64 || pp.sectors > u32::MAX as u64 {
            return Err(format!("partition #{} au-delà de 2 Tio : impossible en MBR", pp.src_index));
        }
        let o = 446 + slot * 16;
        s[o + 1..o + 4].copy_from_slice(&[0xFE, 0xFF, 0xFF]);
        s[o + 5..o + 8].copy_from_slice(&[0xFE, 0xFF, 0xFF]);
        put32(&mut s, o + 8, pp.start_lba as u32);
        put32(&mut s, o + 12, pp.sectors as u32);
    }
    Ok(vec![(0, s)])
}

#[cfg(test)]
mod tests {
    use super::*;
    use clonecore::{FsKind, PartRole};
    use std::io::Cursor;

    /// Image GPT minimale : 2 partitions, GUID de disque et de partitions reconnaissables.
    fn source_gpt(total: u64) -> Vec<u8> {
        let ss = 512usize;
        let mut d = vec![0u8; total as usize * ss];
        d[..440].fill(0x90); // « code de boot »
        d[440..444].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        let mut ents = vec![0u8; 128 * 128];
        for (i, (f, l)) in [(2048u64, 4095u64), (4096, 8191)].iter().enumerate() {
            let e = &mut ents[i * 128..(i + 1) * 128];
            e[0..16].fill(0x11 + i as u8); // type
            e[16..32].fill(0xA0 + i as u8); // GUID unique
            e[32..40].copy_from_slice(&f.to_le_bytes());
            e[40..48].copy_from_slice(&l.to_le_bytes());
            e[56..60].copy_from_slice(&[b'P', 0, b'1' + i as u8, 0]); // nom
        }
        d[2 * ss..2 * ss + ents.len()].copy_from_slice(&ents);
        let mut h = vec![0u8; 92];
        h[0..8].copy_from_slice(b"EFI PART");
        h[56..72].fill(0x77); // GUID disque
        h[72..80].copy_from_slice(&2u64.to_le_bytes());
        h[80..84].copy_from_slice(&128u32.to_le_bytes());
        h[84..88].copy_from_slice(&128u32.to_le_bytes());
        d[ss..ss + 92].copy_from_slice(&h);
        d
    }

    #[test]
    fn gpt_conserve_identifiants_et_crc_valides() {
        let src = source_gpt(16384);
        let raw = ptable::read_raw(&mut Cursor::new(&src), 512).unwrap();
        let planned = vec![
            PlannedPart { src_index: 1, start_lba: 2048, sectors: 2048, fs: FsKind::Esp, role: PartRole::Esp },
            PlannedPart { src_index: 2, start_lba: 4096, sectors: 20000, fs: FsKind::Ntfs, role: PartRole::WinData },
        ];
        let total = 32768u64;
        let writes = build_gpt(&raw, &planned, total, 512).unwrap();
        let mut dst = vec![0u8; total as usize * 512];
        for (lba, b) in &writes {
            dst[*lba as usize * 512..*lba as usize * 512 + b.len()].copy_from_slice(b);
        }
        // Relu par ptable : positions nouvelles, et CRC valides (sinon read_raw ne lirait rien).
        let back = ptable::read_raw(&mut Cursor::new(&dst), 512).unwrap();
        let RawTable::Gpt { sector0, disk_guid, entries, .. } = back else { panic!() };
        assert_eq!(disk_guid, [0x77; 16], "GUID disque conservé");
        assert_eq!(&entries[1][16..32], &[0xA1; 16], "GUID partition conservé");
        assert_eq!(&entries[1][56..60], &[b'P', 0, b'2', 0], "nom conservé");
        assert_eq!(u64::from_le_bytes(entries[1][40..48].try_into().unwrap()), 4096 + 20000 - 1);
        assert_eq!(&sector0[440..444], &[0xDE, 0xAD, 0xBE, 0xEF], "signature conservée");
        assert_eq!(sector0[450], 0xEE, "MBR protecteur");
        // CRC des en-têtes primaire et de secours.
        for lba in [1u64, total - 1] {
            let mut h = dst[lba as usize * 512..lba as usize * 512 + 92].to_vec();
            let stored = u32::from_le_bytes(h[16..20].try_into().unwrap());
            h[16..20].fill(0);
            assert_eq!(crc32(&h), stored, "CRC en-tête LBA {lba}");
        }
        // Les deux tables sont identiques.
        let g = gpt_geom(total, 512, 128, 128);
        assert_eq!(dst[2 * 512..34 * 512], dst[g.backup_entries_lba as usize * 512..(g.backup_entries_lba as usize + 32) * 512]);
    }

    #[test]
    fn gpt_refuse_hors_zone() {
        let src = source_gpt(16384);
        let raw = ptable::read_raw(&mut Cursor::new(&src), 512).unwrap();
        let planned = vec![PlannedPart { src_index: 2, start_lba: 4096, sectors: 30000, fs: FsKind::Ntfs, role: PartRole::WinData }];
        assert!(build_gpt(&raw, &planned, 32768, 512).is_err());
    }
}
