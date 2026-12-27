//! Writer chirurgical. Contrat strict :
//!  1. éditions SUR PLACE, à taille constante (jamais de réallocation) ;
//!  2. maintien des invariants d'en-tête (séquences + checksum regf) ;
//!  3. sauvegarde avec backup horodaté.
//! Toute op renvoie la liste exacte des octets modifiés (audit / preuve de sûreté).

use crate::error::{Error, Result};
use crate::hive::Hive;
use crate::records::Nk;
use crate::sam::{ACB_AUTOLOCK, ACB_DISABLED, USERS_PATH};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Un octet modifié, avec son contexte (pour affichage / audit).
#[derive(Debug, Clone)]
pub struct Change {
    pub offset: usize,
    pub old: u8,
    pub new: u8,
    pub field: &'static str,
}

impl Hive {
    // --- localisation ---
    fn find_rid_key(&self, rid: u32) -> Result<Nk> {
        let users = self.resolve(USERS_PATH)?;
        let key = format!("{rid:08X}");
        for (name, off) in self.subkeys(&users)? {
            if name == key {
                return self.read_nk(off);
            }
        }
        Err(Error::NotFound(format!("RID {rid} (0x{rid:x})")))
    }

    /// Offset fichier du début des données d'une valeur nommée (non inline).
    fn value_data_file_offset(&self, nk: &Nk, name: &str) -> Result<usize> {
        for v in self.values(nk)? {
            if v.name == name {
                if v.inline {
                    return Err(Error::Malformed(format!("valeur {name} inline, pas d'édition sur place")));
                }
                return Ok(self.cell_data_file_offset(v.data_off));
            }
        }
        Err(Error::NotFound(format!("valeur {name}")))
    }

    // --- primitives de patch à taille constante ---
    fn patch_bytes(&mut self, off: usize, new: &[u8], field: &'static str, log: &mut Vec<Change>) {
        for (i, &nb) in new.iter().enumerate() {
            let ob = self.data[off + i];
            if ob != nb {
                self.data[off + i] = nb;
                log.push(Change { offset: off + i, old: ob, new: nb, field });
            }
        }
    }
    fn patch_u16(&mut self, off: usize, val: u16, field: &'static str, log: &mut Vec<Change>) {
        self.patch_bytes(off, &val.to_le_bytes(), field, log);
    }
    fn patch_u32(&mut self, off: usize, val: u32, field: &'static str, log: &mut Vec<Change>) {
        self.patch_bytes(off, &val.to_le_bytes(), field, log);
    }

    // --- invariants d'en-tête, à appeler après toute mutation ---
    fn regf_checksum(&self) -> u32 {
        let mut c: u32 = 0;
        let mut o = 0;
        while o < 0x1FC {
            c ^= self.u32(o);
            o += 4;
        }
        match c {
            0 => 1,
            0xFFFF_FFFF => 0xFFFF_FFFE,
            x => x,
        }
    }

    fn commit(&mut self, log: &mut Vec<Change>) {
        let seq = self.seq_primary().wrapping_add(1);
        self.patch_u32(0x04, seq, "seq primaire", log);
        self.patch_u32(0x08, seq, "seq secondaire", log);
        let ck = self.regf_checksum(); // après écriture des séquences
        self.patch_u32(0x1FC, ck, "checksum en-tête", log);
    }

    // --- opérations de dépannage (tier sûr, taille constante) ---

    /// Active ou désactive un compte (bit ACB_DISABLED dans la valeur F).
    pub fn set_account_enabled(&mut self, rid: u32, enabled: bool) -> Result<Vec<Change>> {
        let nk = self.find_rid_key(rid)?;
        let f = self.value_data_file_offset(&nk, "F")?;
        let acb_off = f + 0x38;
        let cur = self.u16(acb_off);
        let new = if enabled { cur & !ACB_DISABLED } else { cur | ACB_DISABLED };
        let mut log = Vec::new();
        if new != cur {
            self.patch_u16(acb_off, new, "ACB (F)", &mut log);
            self.commit(&mut log);
        }
        Ok(log)
    }

    /// Déverrouille un compte (efface ACB_AUTOLOCK dans F).
    pub fn unlock_account(&mut self, rid: u32) -> Result<Vec<Change>> {
        let nk = self.find_rid_key(rid)?;
        let f = self.value_data_file_offset(&nk, "F")?;
        let acb_off = f + 0x38;
        let cur = self.u16(acb_off);
        let new = cur & !ACB_AUTOLOCK;
        let mut log = Vec::new();
        if new != cur {
            self.patch_u16(acb_off, new, "ACB (F)", &mut log);
            self.commit(&mut log);
        }
        Ok(log)
    }

    /// Blanchit le mot de passe : met à zéro les longueurs des hash NT et LM
    /// dans la struct V (approche historique de chntpw ; taille constante).
    /// Note : de moins en moins efficace (comptes Microsoft, formats récents).
    pub fn blank_password(&mut self, rid: u32) -> Result<Vec<Change>> {
        let nk = self.find_rid_key(rid)?;
        let v = self.value_data_file_offset(&nk, "V")?;
        let mut log = Vec::new();
        self.patch_u32(v + 0xA0, 0, "V: longueur hash LM", &mut log); // LM length
        self.patch_u32(v + 0xAC, 0, "V: longueur hash NT", &mut log); // NT length
        if !log.is_empty() {
            self.commit(&mut log);
        }
        Ok(log)
    }

    /// Écrit la ruche sur disque, après un backup horodaté de l'existant.
    /// Renvoie le chemin du backup créé (le cas échéant).
    pub fn save_with_backup<P: AsRef<Path>>(&self, path: P) -> Result<Option<PathBuf>> {
        let path = path.as_ref();
        let mut backup = None;
        if path.exists() {
            let secs = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0);
            let mut bak = PathBuf::from(format!("{}.{}.bak", path.display(), secs));
            let mut n = 1;
            while bak.exists() {
                bak = PathBuf::from(format!("{}.{}-{}.bak", path.display(), secs, n));
                n += 1;
            }
            std::fs::copy(path, &bak)?;
            backup = Some(bak);
        }
        crate::unlock::with_writable(path, || std::fs::write(path, &self.data))?;
        Ok(backup)
    }
}
