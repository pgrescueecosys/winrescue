//! Ajout / suppression de valeurs et de clés (tier resize, par-dessus l'allocateur).
//!
//! Clés : insertion/retrait dans la liste `lh` (hash `v = v*37 + c`, nom en majuscules,
//! vérifié sur ruche réelle), partage de la cellule `sk` du parent avec maj du refcount.
//! Valeurs : (ré)écriture de la liste d'offsets `vk`.
//! Après un lot d'éditions : `reseal()` puis `save_with_backup()`.

use crate::error::{Error, Result};
use crate::hive::{Hive, NONE};
use crate::records::encode_name_auto;
use crate::Nk;

/// Hash de la liste `lh` (XP et ultérieurs).
fn lh_hash(name: &str) -> u32 {
    let mut v: u32 = 0;
    for c in name.to_uppercase().chars() {
        v = v.wrapping_mul(37).wrapping_add(c as u32);
    }
    v
}

/// Au-delà, il faudrait un index à deux niveaux (« ri »), que l'on ne sait pas écrire.
const MAX_SUBKEYS: usize = 2000;

impl Hive {
    fn tw_u16(&mut self, fo: usize, v: u16) {
        self.data[fo..fo + 2].copy_from_slice(&v.to_le_bytes());
    }
    fn tw_u32(&mut self, fo: usize, v: u32) {
        self.data[fo..fo + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn tr_u32(&self, fo: usize) -> u32 {
        u32::from_le_bytes([self.data[fo], self.data[fo + 1], self.data[fo + 2], self.data[fo + 3]])
    }

    fn value_offsets(&self, key: &Nk) -> Result<Vec<u32>> {
        if key.n_val == 0 || key.val_list == NONE || key.val_list == 0 {
            return Ok(vec![]);
        }
        let base = self.cell_data_file_offset(key.val_list);
        let mut out = Vec::with_capacity(key.n_val as usize);
        for i in 0..key.n_val as usize {
            out.push(self.tr_u32(base + i * 4));
        }
        Ok(out)
    }

    fn write_offset_list(&mut self, offs: &[u32]) -> Result<u32> {
        let rel = self.alloc_cell(offs.len() * 4)?;
        let fo = self.cell_data_file_offset(rel);
        for (i, o) in offs.iter().enumerate() {
            self.tw_u32(fo + i * 4, *o);
        }
        Ok(rel)
    }

    /// Écrit une liste de sous-clés `lh` (triée par nom) et renvoie son offset.
    fn write_lh(&mut self, entries: &[(String, u32)]) -> Result<u32> {
        if entries.len() > MAX_SUBKEYS {
            return Err(Error::Malformed("trop de sous-clés (index ri non géré)".into()));
        }
        let rel = self.alloc_cell(4 + entries.len() * 8)?;
        let fo = self.cell_data_file_offset(rel);
        self.data[fo..fo + 2].copy_from_slice(b"lh");
        self.tw_u16(fo + 0x02, entries.len() as u16);
        for (i, (name, off)) in entries.iter().enumerate() {
            let b = fo + 4 + i * 8;
            self.tw_u32(b, *off);
            self.tw_u32(b + 4, lh_hash(name));
        }
        Ok(rel)
    }

    // --- valeurs ---------------------------------------------------------

    /// Crée une valeur dans une clé. Nom vide = valeur par défaut.
    pub fn add_value(&mut self, key: &Nk, name: &str, vtype: u32, data: &[u8]) -> Result<()> {
        let lookup = if name.is_empty() { "(default)" } else { name };
        if self.values(key)?.iter().any(|v| v.name == lookup) {
            return Err(Error::Malformed(format!("valeur {lookup} existe déjà")));
        }
        // cellule vk (données remplies ensuite par set_value_raw)
        let (nm, comp) = if name.is_empty() { (vec![], false) } else { encode_name_auto(name) };
        let vk_rel = self.alloc_cell(0x14 + nm.len())?;
        let vk = self.cell_data_file_offset(vk_rel);
        self.data[vk..vk + 2].copy_from_slice(b"vk");
        self.tw_u16(vk + 0x02, nm.len() as u16);
        self.tw_u32(vk + 0x04, 0); // data_size
        self.tw_u32(vk + 0x08, 0); // data_off
        self.tw_u32(vk + 0x0C, vtype);
        self.tw_u16(vk + 0x10, if comp { 1 } else { 0 }); // flags
        self.tw_u16(vk + 0x12, 0);
        if !nm.is_empty() {
            self.data[vk + 0x14..vk + 0x14 + nm.len()].copy_from_slice(&nm);
        }
        // liste de valeurs + maj nk
        let mut offs = self.value_offsets(key)?;
        offs.push(vk_rel);
        let new_list = self.write_offset_list(&offs)?;
        let old_list = key.val_list;
        let nkfo = self.cell_data_file_offset(key.off);
        self.tw_u32(nkfo + 0x24, offs.len() as u32);
        self.tw_u32(nkfo + 0x28, new_list);
        if old_list != NONE && old_list != 0 {
            self.free_cell(old_list)?;
        }
        // données
        let key2 = self.read_nk(key.off)?;
        self.set_value_raw(&key2, lookup, vtype, data)
    }

    /// Supprime une valeur (libère son `vk` et sa cellule de données).
    pub fn delete_value(&mut self, key: &Nk, name: &str) -> Result<()> {
        let lookup = if name.is_empty() { "(default)" } else { name };
        let v = self
            .values(key)?
            .into_iter()
            .find(|v| v.name == lookup)
            .ok_or_else(|| Error::NotFound(format!("valeur {lookup}")))?;
        let (vk_rel, data_rel, inline) = (v.vk_off, v.data_off, v.inline);
        let offs: Vec<u32> = self.value_offsets(key)?.into_iter().filter(|&o| o != vk_rel).collect();
        let old_list = key.val_list;
        let nkfo = self.cell_data_file_offset(key.off);
        if offs.is_empty() {
            self.tw_u32(nkfo + 0x24, 0);
            self.tw_u32(nkfo + 0x28, NONE);
        } else {
            let new_list = self.write_offset_list(&offs)?;
            self.tw_u32(nkfo + 0x24, offs.len() as u32);
            self.tw_u32(nkfo + 0x28, new_list);
        }
        if old_list != NONE && old_list != 0 {
            self.free_cell(old_list)?;
        }
        if !inline && data_rel != 0 {
            self.free_cell(data_rel)?;
        }
        self.free_cell(vk_rel)
    }

    // --- clés ------------------------------------------------------------

    /// Crée une sous-clé vide sous `parent` (partage son `sk`). Renvoie son offset.
    pub fn add_subkey(&mut self, parent: &Nk, name: &str) -> Result<u32> {
        if self.subkeys(parent)?.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
            return Err(Error::Malformed(format!("sous-clé {name} existe déjà")));
        }
        if parent.n_sub as usize >= MAX_SUBKEYS {
            return Err(Error::Malformed("trop de sous-clés (index ri non géré)".into()));
        }
        let pnkfo = self.cell_data_file_offset(parent.off);
        let sk_rel = self.tr_u32(pnkfo + 0x2C);

        let (nm, comp) = encode_name_auto(name);
        let child = self.alloc_cell(0x4C + nm.len())?;
        let c = self.cell_data_file_offset(child);
        self.data[c..c + 2].copy_from_slice(b"nk");
        self.tw_u16(c + 0x02, if comp { 0x20 } else { 0 });
        // timestamp 0x04..0x0C laissé à zéro (alloc_cell zéro-remplit)
        self.tw_u32(c + 0x10, parent.off); // parent
        self.tw_u32(c + 0x14, 0); // n_sub
        self.tw_u32(c + 0x1C, NONE); // sub_list
        self.tw_u32(c + 0x20, NONE); // sub_list volatile
        self.tw_u32(c + 0x24, 0); // n_val
        self.tw_u32(c + 0x28, NONE); // val_list
        self.tw_u32(c + 0x2C, sk_rel); // sk partagé
        self.tw_u32(c + 0x30, NONE); // classname
        self.tw_u16(c + 0x48, nm.len() as u16); // name_len
        self.tw_u16(c + 0x4A, 0); // class_len
        if !nm.is_empty() {
            self.data[c + 0x4C..c + 0x4C + nm.len()].copy_from_slice(&nm);
        }
        // incrémenter le refcount du sk partagé
        if sk_rel != NONE && sk_rel != 0 {
            let skfo = self.cell_data_file_offset(sk_rel);
            let rc = self.tr_u32(skfo + 0x0C);
            self.tw_u32(skfo + 0x0C, rc + 1);
        }
        // insérer dans la liste lh du parent (triée)
        let mut entries = self.subkeys(parent)?;
        entries.push((name.to_string(), child));
        entries.sort_by(|a, b| a.0.to_uppercase().cmp(&b.0.to_uppercase()));
        let new_list = self.write_lh(&entries)?;
        let old = parent.sub_list;
        let pnkfo = self.cell_data_file_offset(parent.off);
        self.tw_u32(pnkfo + 0x14, entries.len() as u32);
        self.tw_u32(pnkfo + 0x1C, new_list);
        if old != NONE && old != 0 {
            self.free_cell(old)?;
        }
        Ok(child)
    }

    /// Supprime une sous-clé vide (sans sous-clés ni valeurs).
    pub fn delete_subkey(&mut self, parent: &Nk, name: &str) -> Result<()> {
        let subs = self.subkeys(parent)?;
        let child_off = subs
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, o)| *o)
            .ok_or_else(|| Error::NotFound(format!("sous-clé {name}")))?;
        let child = self.read_nk(child_off)?;
        if child.n_sub != 0 || child.n_val != 0 {
            return Err(Error::Malformed("clé non vide : vider son contenu d'abord".into()));
        }
        // refuser avant de toucher à quoi que ce soit, pas à mi-chemin
        if subs.len() > MAX_SUBKEYS + 1 {
            return Err(Error::Malformed("trop de sous-clés (index ri non géré)".into()));
        }
        // décrémenter le refcount du sk
        let cfo = self.cell_data_file_offset(child_off);
        let sk_rel = self.tr_u32(cfo + 0x2C);
        if sk_rel != NONE && sk_rel != 0 {
            let skfo = self.cell_data_file_offset(sk_rel);
            let rc = self.tr_u32(skfo + 0x0C);
            if rc > 1 {
                self.tw_u32(skfo + 0x0C, rc - 1);
            } else {
                // plus personne ne s'en sert : décrocher de la liste circulaire, puis libérer
                let (next, prev) = (self.tr_u32(skfo + 0x04), self.tr_u32(skfo + 0x08));
                if next != sk_rel && prev != sk_rel {
                    let (n, p) = (self.cell_data_file_offset(next), self.cell_data_file_offset(prev));
                    self.tw_u32(p + 0x04, next);
                    self.tw_u32(n + 0x08, prev);
                    self.free_cell(sk_rel)?;
                } else {
                    self.tw_u32(skfo + 0x0C, 0); // seul descripteur de la ruche : on le garde
                }
            }
        }
        // réécrire la liste du parent sans l'enfant
        let mut entries: Vec<(String, u32)> =
            subs.into_iter().filter(|(_, o)| *o != child_off).collect();
        let old = parent.sub_list;
        let pnkfo = self.cell_data_file_offset(parent.off);
        if entries.is_empty() {
            self.tw_u32(pnkfo + 0x14, 0);
            self.tw_u32(pnkfo + 0x1C, NONE);
        } else {
            entries.sort_by(|a, b| a.0.to_uppercase().cmp(&b.0.to_uppercase()));
            let new_list = self.write_lh(&entries)?;
            self.tw_u32(pnkfo + 0x14, entries.len() as u32);
            self.tw_u32(pnkfo + 0x1C, new_list);
        }
        if old != NONE && old != 0 {
            self.free_cell(old)?;
        }
        self.free_cell(child_off)
    }
}
