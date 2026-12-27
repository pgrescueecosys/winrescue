//! Lecture d'une ruche : en-tête regf, parcours des cellules, résolution de chemins.
//! Aucun effet de bord : tout est en lecture (les mutations sont dans `ops`).

use crate::error::{Error, Result};
use crate::records::{decode_name, Nk, Value};
use std::path::Path;

/// Les offsets dans les enregistrements sont relatifs au début des hbin, à 0x1000.
pub const HBIN_BASE: usize = 0x1000;
/// Sentinelle « pas de cellule ».
pub const NONE: u32 = 0xFFFF_FFFF;

/// Résultat du contrôle d'intégrité (le walk des cellules doit paver les hbin).
#[derive(Debug, Clone)]
pub struct Integrity {
    pub hbins: usize,
    pub cells: usize,
    pub allocated: usize,
    pub free: usize,
    pub covered: usize,
    pub declared_end: usize,
    pub ok: bool,
}

pub struct Hive {
    pub data: Vec<u8>,
    /// Entrées de journal rejouées à l'ouverture (coupure ou plantage de Windows).
    pub replayed: usize,
    /// Ruche mal refermée, sans journaux utilisables : ses derniers changements manquent.
    pub unclean: bool,
}

impl Hive {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let path = path.as_ref();
        Self::from_file(path, std::fs::read(path)?)
    }

    /// Ruche déjà lue depuis `path`. Mal refermée, elle est complétée par ses journaux, comme
    /// le fait Windows au démarrage ; rien n'est écrit sur le disque.
    pub fn from_file(path: &Path, data: Vec<u8>) -> Result<Self> {
        let h = Self::from_bytes(data)?;
        if !h.unclean {
            return Ok(h);
        }
        let logs: Vec<Vec<u8>> = crate::logs::beside(path).iter().filter_map(|l| std::fs::read(l).ok()).collect();
        let mut data = h.data.clone();
        let n = crate::logs::replay(&mut data, &logs);
        match Self::from_bytes(data) {
            Ok(r) if n > 0 && r.integrity().ok && r.coherent() => Ok(Hive { replayed: n, ..r }),
            _ => Ok(h),
        }
    }

    /// Pourquoi ne pas écrire cette ruche, si elle est mal refermée et incomplète.
    pub fn unsafe_to_write(&self, name: &str) -> Option<String> {
        self.unclean.then(|| {
            format!(
                "{name} n'a pas été refermée proprement par Windows (coupure ou plantage) et ses journaux sont inutilisables : ses derniers changements seraient perdus. Démarre et éteins ce Windows, ou force si c'est impossible"
            )
        })
    }

    pub fn from_bytes(data: Vec<u8>) -> Result<Self> {
        if data.len() < HBIN_BASE || &data[0..4] != b"regf" {
            return Err(Error::BadSignature("regf"));
        }
        let unclean = crate::logs::unclean(&data);
        Ok(Hive { data, replayed: 0, unclean })
    }

    // --- accès en-tête ---
    pub fn seq_primary(&self) -> u32 { self.u32(0x04) }
    pub fn seq_secondary(&self) -> u32 { self.u32(0x08) }
    pub fn hbins_size(&self) -> u32 { self.u32(0x28) }
    pub fn root_offset(&self) -> u32 { self.u32(0x24) }
    pub fn is_clean(&self) -> bool { self.seq_primary() == self.seq_secondary() }

    // --- primitives de lecture (bornées) ---
    pub(crate) fn u16(&self, off: usize) -> u16 {
        u16::from_le_bytes([self.data[off], self.data[off + 1]])
    }
    pub(crate) fn u32(&self, off: usize) -> u32 {
        u32::from_le_bytes([
            self.data[off], self.data[off + 1], self.data[off + 2], self.data[off + 3],
        ])
    }
    fn i32(&self, off: usize) -> i32 {
        i32::from_le_bytes([
            self.data[off], self.data[off + 1], self.data[off + 2], self.data[off + 3],
        ])
    }

    /// Octets de données d'une cellule (après le dword de taille).
    fn cell_data(&self, rel: u32) -> Result<&[u8]> {
        let fo = HBIN_BASE + rel as usize;
        if fo + 4 > self.data.len() {
            return Err(Error::Malformed(format!("cellule hors borne @0x{rel:x}")));
        }
        let size = self.i32(fo).unsigned_abs() as usize;
        let end = fo + size;
        if size < 4 || end > self.data.len() {
            return Err(Error::Malformed(format!("taille cellule invalide @0x{rel:x}")));
        }
        Ok(&self.data[fo + 4..end])
    }

    /// Offset fichier du début des données d'une cellule (pour les mutations ciblées).
    pub(crate) fn cell_data_file_offset(&self, rel: u32) -> usize {
        HBIN_BASE + rel as usize + 4
    }

    // --- nk ---
    pub fn read_nk(&self, rel: u32) -> Result<Nk> {
        let c = self.cell_data(rel)?;
        if c.len() < 0x4C || &c[0..2] != b"nk" {
            return Err(Error::BadSignature("nk"));
        }
        let flags = u16::from_le_bytes([c[0x02], c[0x03]]);
        let rd32 = |o: usize| u32::from_le_bytes([c[o], c[o + 1], c[o + 2], c[o + 3]]);
        let name_len = u16::from_le_bytes([c[0x48], c[0x49]]) as usize;
        let comp = flags & 0x0020 != 0;
        let name = if 0x4C + name_len <= c.len() {
            decode_name(&c[0x4C..0x4C + name_len], comp)
        } else {
            String::new()
        };
        Ok(Nk {
            off: rel,
            flags,
            mtime: rd32(0x04) as u64 | (rd32(0x08) as u64) << 32,
            parent: rd32(0x10),
            n_sub: rd32(0x14),
            sub_list: rd32(0x1C),
            n_val: rd32(0x24),
            val_list: rd32(0x28),
            name,
        })
    }

    /// Sous-clés {nom -> offset}, en suivant lf / lh / li / ri.
    pub fn subkeys(&self, nk: &Nk) -> Result<Vec<(String, u32)>> {
        let mut out = Vec::new();
        if nk.n_sub == 0 || nk.sub_list == NONE || nk.sub_list == 0 {
            return Ok(out);
        }
        self.walk_list(nk.sub_list, &mut out)?;
        Ok(out)
    }

    fn walk_list(&self, rel: u32, out: &mut Vec<(String, u32)>) -> Result<()> {
        let c = self.cell_data(rel)?;
        let sig = &c[0..2];
        let count = u16::from_le_bytes([c[0x02], c[0x03]]) as usize;
        match sig {
            b"lf" | b"lh" => {
                for i in 0..count {
                    let base = 0x04 + i * 8; // offset(4) + hint/hash(4)
                    let off = u32::from_le_bytes([c[base], c[base + 1], c[base + 2], c[base + 3]]);
                    let child = self.read_nk(off)?;
                    out.push((child.name, off));
                }
            }
            b"li" => {
                for i in 0..count {
                    let base = 0x04 + i * 4;
                    let off = u32::from_le_bytes([c[base], c[base + 1], c[base + 2], c[base + 3]]);
                    let child = self.read_nk(off)?;
                    out.push((child.name, off));
                }
            }
            b"ri" => {
                for i in 0..count {
                    let base = 0x04 + i * 4;
                    let sub = u32::from_le_bytes([c[base], c[base + 1], c[base + 2], c[base + 3]]);
                    self.walk_list(sub, out)?; // indirection vers un autre lf/lh/li
                }
            }
            other => {
                return Err(Error::Malformed(format!(
                    "liste de sous-clés inconnue: {:?}",
                    std::str::from_utf8(other).unwrap_or("??")
                )))
            }
        }
        Ok(())
    }

    /// Valeurs de la clé.
    pub fn values(&self, nk: &Nk) -> Result<Vec<Value>> {
        let mut out = Vec::new();
        if nk.n_val == 0 || nk.val_list == NONE || nk.val_list == 0 {
            return Ok(out);
        }
        let list = self.cell_data(nk.val_list)?;
        for i in 0..nk.n_val as usize {
            let base = i * 4;
            if base + 4 > list.len() {
                break;
            }
            let vk_off =
                u32::from_le_bytes([list[base], list[base + 1], list[base + 2], list[base + 3]]);
            out.push(self.read_vk(vk_off)?);
        }
        Ok(out)
    }

    pub fn read_vk(&self, rel: u32) -> Result<Value> {
        let c = self.cell_data(rel)?;
        if c.len() < 0x14 || &c[0..2] != b"vk" {
            return Err(Error::BadSignature("vk"));
        }
        let name_len = u16::from_le_bytes([c[0x02], c[0x03]]) as usize;
        let data_size = u32::from_le_bytes([c[0x04], c[0x05], c[0x06], c[0x07]]);
        let data_off = u32::from_le_bytes([c[0x08], c[0x09], c[0x0A], c[0x0B]]);
        let vtype = u32::from_le_bytes([c[0x0C], c[0x0D], c[0x0E], c[0x0F]]);
        let vflags = u16::from_le_bytes([c[0x10], c[0x11]]);
        let comp = vflags & 0x0001 != 0;
        let name = if name_len > 0 && 0x14 + name_len <= c.len() {
            decode_name(&c[0x14..0x14 + name_len], comp)
        } else {
            String::from("(default)")
        };
        let inline = data_size & 0x8000_0000 != 0;
        let eff = (data_size & 0x7FFF_FFFF) as usize;
        let data = if inline {
            data_off.to_le_bytes()[..eff.min(4)].to_vec()
        } else if eff == 0 || data_off == 0 || data_off == NONE {
            Vec::new() // valeur vide : pas de cellule de données à lire
        } else {
            let raw = self.cell_data(data_off)?;
            raw[..eff.min(raw.len())].to_vec()
        };
        Ok(Value { name, vtype, data, vk_off: rel, data_off: if inline { 0 } else { data_off }, inline })
    }

    /// Résout un chemin depuis la racine (insensible à la casse).
    pub fn resolve(&self, path: &[&str]) -> Result<Nk> {
        let mut nk = self.read_nk(self.root_offset())?;
        for part in path {
            let subs = self.subkeys(&nk)?;
            let found = subs
                .iter()
                .find(|(name, _)| name.eq_ignore_ascii_case(part))
                .map(|(_, off)| *off);
            match found {
                Some(off) => nk = self.read_nk(off)?,
                None => return Err(Error::NotFound(part.to_string())),
            }
        }
        Ok(nk)
    }

    /// Tout l'arbre se lit-il : clés, listes, valeurs ? (contrôle après relecture des journaux)
    pub fn coherent(&self) -> bool {
        let mut stack = vec![self.root_offset()];
        let mut left = self.data.len() / 0x50; // une boucle ne tourne pas sans fin
        while let Some(off) = stack.pop() {
            let Some(l) = left.checked_sub(1) else { return false };
            left = l;
            let Ok(nk) = self.read_nk(off) else { return false };
            let (Ok(subs), Ok(vals)) = (self.subkeys(&nk), self.values(&nk)) else { return false };
            if subs.len() != nk.n_sub as usize || vals.len() != nk.n_val as usize {
                return false;
            }
            stack.extend(subs.into_iter().map(|(_, o)| o));
        }
        true
    }

    /// Contrôle d'intégrité : les cellules pavent-elles exactement les hbin ?
    /// `ok == true` est la preuve de lecture lossless.
    pub fn integrity(&self) -> Integrity {
        let mut pos = HBIN_BASE;
        let end = HBIN_BASE + self.hbins_size() as usize;
        let (mut hbins, mut cells, mut allocated, mut free) = (0, 0, 0usize, 0usize);
        while pos + 0x20 <= end && pos + 4 <= self.data.len() {
            if &self.data[pos..pos + 4] != b"hbin" {
                break;
            }
            let hbin_size = self.u32(pos + 0x08) as usize;
            if hbin_size == 0 {
                break;
            }
            let mut cpos = pos + 0x20;
            let cend = (pos + hbin_size).min(self.data.len());
            while cpos + 4 <= cend {
                let size = self.i32(cpos);
                if size == 0 {
                    break;
                }
                let len = size.unsigned_abs() as usize;
                if len == 0 {
                    break;
                }
                cells += 1;
                if size < 0 {
                    allocated += len;
                } else {
                    free += len;
                }
                cpos += len;
            }
            hbins += 1;
            pos += hbin_size;
        }
        Integrity {
            hbins,
            cells,
            allocated,
            free,
            covered: pos,
            declared_end: end,
            ok: pos == end,
        }
    }
}
