//! Identification du type d'un volume Windows à partir de son premier secteur.
//! But premier : repérer un volume BitLocker AVANT de tenter de le monter / lire la SAM,
//! car un volume chiffré est illisible tant qu'il n'est pas déverrouillé (dislocker).
//!
//! La détection repose sur l'OEM ID à l'offset 3 du secteur de boot :
//!   "-FVE-FS-" -> BitLocker · "NTFS    " -> NTFS · "EXFAT   " -> exFAT · "FAT…" -> FAT.
//!
//! `inspect` va plus loin via la crate `fsprobe` (partagée avec le cloneur) :
//! **hibernation / démarrage rapide**, volume **dirty**, espace utilisé.
//! Avant d'écrire une SAM, c'est `inspect` qu'il faut appeler : modifier un Windows
//! hiberné, c'est perdre la modif au réveil, voire abîmer le NTFS.

use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VolumeKind {
    BitLocker,
    Ntfs,
    ExFat,
    Fat,
    Unknown,
}

impl VolumeKind {
    /// Peut-on lire la SAM directement (volume en clair, montable tel quel) ?
    pub fn is_readable_offline(&self) -> bool {
        matches!(self, VolumeKind::Ntfs | VolumeKind::ExFat | VolumeKind::Fat)
    }

    /// Conseil pour l'utilisateur, en français.
    pub fn advice(&self) -> &'static str {
        match self {
            VolumeKind::BitLocker => {
                "Volume BitLocker chiffré : illisible tel quel. Déverrouille-le d'abord \
                 (ex. dislocker avec la clé de récupération), monte le volume déchiffré, \
                 puis ouvre la SAM depuis ce point de montage."
            }
            VolumeKind::Ntfs => "Volume NTFS en clair : montable et lisible directement.",
            VolumeKind::ExFat => "Volume exFAT en clair.",
            VolumeKind::Fat => "Volume FAT en clair.",
            VolumeKind::Unknown => {
                "Type non reconnu : ni BitLocker, ni NTFS/FAT standard. Vérifie que c'est \
                 bien le secteur de boot d'une partition Windows."
            }
        }
    }
}

/// Identifie le type à partir d'un secteur de boot (≥ 512 octets idéalement).
pub fn detect(sector: &[u8]) -> VolumeKind {
    if sector.len() < 11 {
        return VolumeKind::Unknown;
    }
    match &sector[3..11] {
        b"-FVE-FS-" => VolumeKind::BitLocker,
        b"NTFS    " => VolumeKind::Ntfs,
        b"EXFAT   " => VolumeKind::ExFat,
        _ => {
            // FAT : libellé de type de système de fichiers
            let fat16 = sector.len() >= 0x39 && &sector[0x36..0x39] == b"FAT";
            let fat32 = sector.len() >= 0x55 && &sector[0x52..0x55] == b"FAT";
            if fat16 || fat32 {
                VolumeKind::Fat
            } else {
                VolumeKind::Unknown
            }
        }
    }
}

/// Traduit une lettre de lecteur Windows ("D", "D:", "D:\\") vers le volume brut `\\.\D:`.
/// Laisse tout autre chemin (ex. /dev/sda3, une image) inchangé.
pub fn normalize(path: &str) -> String {
    let t = path.trim_end_matches(['\\', '/']);
    let b = t.as_bytes();
    let drive = match b {
        [c] if c.is_ascii_alphabetic() => Some(*c),
        [c, b':'] if c.is_ascii_alphabetic() => Some(*c),
        _ => None,
    };
    match drive {
        Some(c) => format!(r"\\.\{}:", (c as char).to_ascii_uppercase()),
        None => path.to_string(),
    }
}

/// Lit le premier secteur d'un volume/fichier/périphérique et identifie le volume.
/// Accepte une lettre de lecteur Windows (`D:`), un chemin de périphérique, ou une image.
/// Sur Windows, ouvrir un volume brut demande les droits **administrateur**.
pub fn probe<P: AsRef<Path>>(path: P) -> io::Result<VolumeKind> {
    let real = normalize(&path.as_ref().to_string_lossy());
    let mut f = std::fs::File::open(&real)?;
    f.seek(SeekFrom::Start(0))?;
    let mut buf = [0u8; 512];
    let n = f.read(&mut buf)?;
    Ok(detect(&buf[..n]))
}

/// État complet d'un volume : son type, plus ce que la sonde `fsprobe` a vu.
#[derive(Debug, Clone, Copy)]
pub struct Etat {
    pub kind: VolumeKind,
    pub probe: fsprobe::Probe,
}

impl Etat {
    /// Peut-on **écrire** dessus sans risque (une SAM, une ruche) ?
    pub fn is_safe_to_write(&self) -> bool {
        self.kind.is_readable_offline() && !self.probe.hibernated && !self.probe.dirty
    }

    /// Conseil pour l'utilisateur, en français, le plus important d'abord.
    pub fn advice(&self) -> String {
        if self.kind == VolumeKind::BitLocker {
            return self.kind.advice().to_string();
        }
        if self.probe.hibernated {
            return "Windows est en veille prolongée ou en « démarrage rapide » sur ce volume : \
                    NE PAS écrire dessus (modif perdue au réveil, risque pour le NTFS). \
                    Démarre Windows et fais un arrêt complet (shutdown /s /t 0), ou désactive \
                    le démarrage rapide. En dernier recours, ntfs-3g -o remove_hiberfile \
                    supprime l'hibernation (la session ouverte est alors perdue)."
                .to_string();
        }
        if self.probe.dirty {
            return "Volume marqué « sale » (arrêt brutal, plantage) : lance ntfsfix -d (ou \
                    chkdsk /f sous Windows) avant d'écrire."
                .to_string();
        }
        self.kind.advice().to_string()
    }
}

/// Inspecte un volume en profondeur (type, hibernation, dirty, espace utilisé).
/// Accepte une lettre de lecteur Windows (`D:`), un périphérique, ou une image.
pub fn inspect<P: AsRef<Path>>(path: P) -> io::Result<Etat> {
    let real = normalize(&path.as_ref().to_string_lossy());
    let mut f = std::fs::File::open(&real)?;
    let mut buf = [0u8; 512];
    f.seek(SeekFrom::Start(0))?;
    let n = f.read(&mut buf)?;
    let kind = detect(&buf[..n]);
    let probe = fsprobe::probe(&mut f, 0, 512)?;
    Ok(Etat { kind, probe })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sector_with_oem(oem: &[u8]) -> [u8; 512] {
        let mut s = [0u8; 512];
        s[0] = 0xEB; // saut typique
        s[3..3 + oem.len()].copy_from_slice(oem);
        s
    }

    #[test]
    fn detecte_bitlocker() {
        assert_eq!(detect(&sector_with_oem(b"-FVE-FS-")), VolumeKind::BitLocker);
        assert!(!VolumeKind::BitLocker.is_readable_offline());
    }

    #[test]
    fn detecte_ntfs() {
        let k = detect(&sector_with_oem(b"NTFS    "));
        assert_eq!(k, VolumeKind::Ntfs);
        assert!(k.is_readable_offline());
    }

    #[test]
    fn detecte_fat32() {
        let mut s = sector_with_oem(b"MSDOS5.0");
        s[0x52..0x55].copy_from_slice(b"FAT");
        assert_eq!(detect(&s), VolumeKind::Fat);
    }

    #[test]
    fn inconnu() {
        assert_eq!(detect(&sector_with_oem(b"XXXXXXXX")), VolumeKind::Unknown);
        assert_eq!(detect(&[0u8; 4]), VolumeKind::Unknown);
    }

    #[test]
    fn normalise_lettres_windows() {
        assert_eq!(normalize("d:"), r"\\.\D:");
        assert_eq!(normalize("D"), r"\\.\D:");
        assert_eq!(normalize(r"c:\"), r"\\.\C:");
        // chemins non-lettres laissés tels quels
        assert_eq!(normalize("/dev/sda3"), "/dev/sda3");
        assert_eq!(normalize("disque.img"), "disque.img");
    }
}
