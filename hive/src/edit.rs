//! Édition générale de valeurs (tier resize) — la brique de l'éditeur de registre.
//! Écrit une valeur de taille quelconque : réutilise la cellule de données si elle est
//! assez grande, sinon en alloue une neuve via l'allocateur, repointe le `vk`, libère
//! l'ancienne. Après un lot d'éditions : `reseal()` puis `save_with_backup()`.

use crate::error::{Error, Result};
use crate::hive::{Hive, HBIN_BASE};
use crate::records::encode_utf16le;
use crate::Nk;

// Types de valeurs du registre (sous-ensemble courant).
pub const REG_SZ: u32 = 1;
pub const REG_EXPAND_SZ: u32 = 2;
pub const REG_BINARY: u32 = 3;
pub const REG_DWORD: u32 = 4;
pub const REG_MULTI_SZ: u32 = 7;

impl Hive {
    fn put_u32(&mut self, fo: usize, v: u32) {
        self.data[fo..fo + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn cell_capacity(&self, rel: u32) -> usize {
        let fo = HBIN_BASE + rel as usize;
        let size = i32::from_le_bytes([self.data[fo], self.data[fo + 1], self.data[fo + 2], self.data[fo + 3]]);
        (size.unsigned_abs() as usize).saturating_sub(4)
    }

    /// Remplace les données (et le type) d'une valeur existante.
    /// Gère les trois cas : inline (≤ 4 o), réutilisation de cellule, réallocation.
    pub fn set_value_raw(&mut self, key: &Nk, name: &str, vtype: u32, bytes: &[u8]) -> Result<()> {
        let cur = self
            .values(key)?
            .into_iter()
            .find(|v| v.name == name)
            .ok_or_else(|| Error::NotFound(format!("valeur {name}")))?;

        let vk = self.cell_data_file_offset(cur.vk_off); // début des données du vk
        let old_rel = cur.data_off; // 0 si inline
        let old_had_cell = !cur.inline && old_rel != 0;
        let len = bytes.len();

        if len <= 4 {
            // stockage inline : la donnée tient dans le champ data_off
            let mut inl = [0u8; 4];
            inl[..len].copy_from_slice(bytes);
            self.put_u32(vk + 0x04, (len as u32) | 0x8000_0000);
            self.data[vk + 0x08..vk + 0x0C].copy_from_slice(&inl);
            self.put_u32(vk + 0x0C, vtype);
            if old_had_cell {
                self.free_cell(old_rel)?;
            }
        } else if old_had_cell && self.cell_capacity(old_rel) >= len {
            // la cellule existante suffit : on écrit dedans, sans réallouer
            let dfo = self.cell_data_file_offset(old_rel);
            self.data[dfo..dfo + len].copy_from_slice(bytes);
            self.put_u32(vk + 0x04, len as u32);
            self.put_u32(vk + 0x0C, vtype);
        } else {
            // réallocation : nouvelle cellule, on repointe, on libère l'ancienne
            let new_rel = self.alloc_cell(len)?;
            let dfo = self.cell_data_file_offset(new_rel);
            self.data[dfo..dfo + len].copy_from_slice(bytes);
            self.put_u32(vk + 0x04, len as u32);
            self.put_u32(vk + 0x08, new_rel);
            self.put_u32(vk + 0x0C, vtype);
            if old_had_cell {
                self.free_cell(old_rel)?;
            }
        }
        Ok(())
    }

    /// Écrit une chaîne REG_SZ (ré-encodée en UTF-16LE + NUL terminal).
    /// Passe par le codec symétrique : pas de perte sur les noms/chaînes non-latins.
    pub fn set_value_string(&mut self, key: &Nk, name: &str, s: &str) -> Result<()> {
        let mut bytes = encode_utf16le(s);
        bytes.extend_from_slice(&[0, 0]); // terminateur UTF-16 NUL
        self.set_value_raw(key, name, REG_SZ, &bytes)
    }

    /// Écrit un REG_DWORD (toujours inline).
    pub fn set_value_dword(&mut self, key: &Nk, name: &str, v: u32) -> Result<()> {
        self.set_value_raw(key, name, REG_DWORD, &v.to_le_bytes())
    }
}
