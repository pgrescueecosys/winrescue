//! Allocateur de cellules — fondement du tier « resize ».
//!
//! Modèle de la ruche : chaque hbin (en-tête 0x20, taille multiple de 0x1000) est
//! pavé de cellules. Une cellule porte une taille `i32` : < 0 = allouée, > 0 = libre ;
//! `|taille|` = octets totaux (champ taille inclus), alignée sur 8. Une cellule ne
//! franchit jamais une frontière de hbin.
//!
//! Invariants tenus : alignement 8, pavage exact des hbin, `hbins_size` de l'en-tête
//! à jour après agrandissement. Après un lot d'éditions, appeler `reseal` (séquences +
//! checksum). Ne touche QUE l'espace libre — les cellules allouées existantes sont
//! laissées intactes.

use crate::error::{Error, Result};
use crate::hive::{Hive, HBIN_BASE};

const ALIGN: usize = 8;
const HBIN_HDR: usize = 0x20;
const HBIN_GRAN: usize = 0x1000;

fn round_up(x: usize, a: usize) -> usize {
    (x + a - 1) / a * a
}

impl Hive {
    fn hbins_end(&self) -> usize {
        HBIN_BASE + self.hbins_size() as usize
    }

    fn read_i32(&self, fo: usize) -> i32 {
        i32::from_le_bytes([self.data[fo], self.data[fo + 1], self.data[fo + 2], self.data[fo + 3]])
    }
    fn write_i32(&mut self, fo: usize, v: i32) {
        self.data[fo..fo + 4].copy_from_slice(&v.to_le_bytes());
    }

    /// Bornes [début, fin) du hbin contenant l'offset fichier `fo`.
    fn hbin_bounds(&self, fo: usize) -> (usize, usize) {
        let mut p = HBIN_BASE;
        let end = self.hbins_end();
        while p < end {
            let size = u32::from_le_bytes([
                self.data[p + 0x08], self.data[p + 0x09], self.data[p + 0x0A], self.data[p + 0x0B],
            ]) as usize;
            if size == 0 {
                break;
            }
            if fo >= p && fo < p + size {
                return (p, p + size);
            }
            p += size;
        }
        (p, p)
    }

    /// Première cellule libre (file offset) d'au moins `need` octets, bornes hbin respectées.
    fn find_free(&self, need: usize) -> Option<usize> {
        let mut p = HBIN_BASE;
        let end = self.hbins_end();
        while p < end {
            let hbin_size = u32::from_le_bytes([
                self.data[p + 0x08], self.data[p + 0x09], self.data[p + 0x0A], self.data[p + 0x0B],
            ]) as usize;
            if hbin_size == 0 {
                break;
            }
            let hend = (p + hbin_size).min(self.data.len());
            let mut c = p + HBIN_HDR;
            while c + 4 <= hend {
                let size = self.read_i32(c);
                let len = size.unsigned_abs() as usize;
                if len == 0 {
                    break;
                }
                if size > 0 && len >= need {
                    return Some(c);
                }
                c += len;
            }
            p += hbin_size;
        }
        None
    }

    /// Marque la cellule libre `off` comme allouée pour `need` octets (découpe si reste ≥ 8).
    fn place(&mut self, off: usize, need: usize) {
        let avail = self.read_i32(off) as usize; // libre -> positif
        let alloc = if avail - need >= ALIGN {
            // reste -> nouvelle cellule libre
            self.write_i32(off + need, (avail - need) as i32);
            need
        } else {
            avail
        };
        self.write_i32(off, -(alloc as i32)); // négatif = alloué
        // remettre à zéro la zone de données (pas de fuite d'octets périmés)
        for b in &mut self.data[off + 4..off + alloc] {
            *b = 0;
        }
    }

    /// Fusionne vers l'avant avec les cellules libres adjacentes du même hbin.
    fn coalesce_forward(&mut self, fo: usize) {
        let (_, hend) = self.hbin_bounds(fo);
        loop {
            let size = self.read_i32(fo).unsigned_abs() as usize;
            let next = fo + size;
            if next + 4 > hend {
                break;
            }
            let nsize = self.read_i32(next);
            if nsize <= 0 {
                break; // cellule suivante allouée (ou invalide)
            }
            self.write_i32(fo, (size + nsize as usize) as i32);
        }
    }

    /// Agrandit la ruche d'un nouveau hbin pouvant contenir `need` octets.
    fn grow(&mut self, need: usize) -> Result<()> {
        let hbin_size = round_up(need + HBIN_HDR, HBIN_GRAN);
        let start = self.hbins_end();
        if start > self.data.len() {
            return Err(Error::Malformed("hbins_size incohérent".into()));
        }
        let off_from_first = (start - HBIN_BASE) as u32;
        self.data.resize(start + hbin_size, 0);
        // en-tête hbin
        self.data[start..start + 4].copy_from_slice(b"hbin");
        self.data[start + 4..start + 8].copy_from_slice(&off_from_first.to_le_bytes());
        self.data[start + 8..start + 12].copy_from_slice(&(hbin_size as u32).to_le_bytes());
        // une seule grande cellule libre remplissant le hbin
        let cell = start + HBIN_HDR;
        self.write_i32(cell, (hbin_size - HBIN_HDR) as i32);
        // maj hbins_size dans l'en-tête regf
        let new_hbins = self.hbins_size() + hbin_size as u32;
        self.data[0x28..0x2C].copy_from_slice(&new_hbins.to_le_bytes());
        Ok(())
    }

    /// Alloue une cellule pour `data_len` octets de données.
    /// Retourne l'offset de cellule (relatif HBIN_BASE) à stocker dans un pointeur nk/vk.
    pub fn alloc_cell(&mut self, data_len: usize) -> Result<u32> {
        let need = round_up(4 + data_len, ALIGN);
        if let Some(off) = self.find_free(need) {
            self.place(off, need);
            return Ok((off - HBIN_BASE) as u32);
        }
        self.grow(need)?;
        let off = self
            .find_free(need)
            .ok_or_else(|| Error::Malformed("pas de cellule libre après agrandissement".into()))?;
        self.place(off, need);
        Ok((off - HBIN_BASE) as u32)
    }

    /// Libère une cellule (par son offset relatif HBIN_BASE) et fusionne vers l'avant.
    pub fn free_cell(&mut self, rel: u32) -> Result<()> {
        let fo = HBIN_BASE + rel as usize;
        if fo + 4 > self.data.len() {
            return Err(Error::Malformed(format!("free hors borne @0x{rel:x}")));
        }
        let size = self.read_i32(fo).unsigned_abs() as i32;
        self.write_i32(fo, size); // positif = libre
        self.coalesce_forward(fo);
        Ok(())
    }

    /// Rescelle l'en-tête après un lot d'éditions : séquences + checksum regf.
    /// À appeler une fois avant `save_with_backup` quand on a modifié la ruche.
    pub fn reseal(&mut self) {
        let seq = self.seq_primary().wrapping_add(1);
        self.data[0x04..0x08].copy_from_slice(&seq.to_le_bytes());
        self.data[0x08..0x0C].copy_from_slice(&seq.to_le_bytes());
        let mut c: u32 = 0;
        let mut o = 0;
        while o < 0x1FC {
            c ^= self.u32(o);
            o += 4;
        }
        let ck = match c {
            0 => 1,
            0xFFFF_FFFF => 0xFFFF_FFFE,
            x => x,
        };
        self.data[0x1FC..0x200].copy_from_slice(&ck.to_le_bytes());
    }
}
