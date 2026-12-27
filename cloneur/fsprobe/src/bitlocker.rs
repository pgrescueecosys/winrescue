//! En-tête d'un volume **BitLocker**, lu sans aucune clé : quelles protections
//! ouvrent ce volume, et l'identifiant de chacune (celui que Microsoft affiche à
//! côté de chaque clé de récupération sauvegardée). Lecture seule.

use std::io::{self, Read, Seek};

/// Vista/7/8/10/11 : le secteur de boot porte cette signature.
const SIG: &[u8; 8] = b"-FVE-FS-";
/// « BitLocker To Go » (clés USB FAT/exFAT) : secteur de boot FAT + ce GUID en 424.
const GUID_TOGO: [u8; 16] = [
    0x3b, 0xd6, 0x67, 0x49, 0x29, 0x2e, 0xd8, 0x4a, 0x83, 0x99, 0xf6, 0xa3, 0x39, 0xe3, 0xd0, 0x01,
];
/// Chiffrement en cours (« encrypt on write ») : autre GUID à la place du normal.
const GUID_EOW: [u8; 16] = [
    0x3b, 0x4d, 0xa8, 0x92, 0x80, 0xdd, 0x0e, 0x4d, 0x9e, 0x4e, 0xb1, 0xe3, 0x28, 0x4e, 0xae, 0xd8,
];

/// Ce qui permet d'ouvrir le volume.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Genre {
    /// Clé écrite en clair sur le disque : protection suspendue ou jamais activée.
    Claire,
    /// Puce TPM seule (déverrouillage automatique au démarrage).
    Tpm,
    /// TPM + code PIN.
    TpmPin,
    /// Clé USB de démarrage (fichier .BEK).
    CleUsb,
    /// Clé de récupération à 48 chiffres.
    Recuperation,
    MotDePasse,
    CarteAPuce,
    Autre(u16),
}

impl Genre {
    fn de(code: u16) -> Genre {
        match code {
            0x0000 => Genre::Claire,
            0x0100 => Genre::Tpm,
            0x0200 => Genre::CleUsb,
            0x0500 => Genre::TpmPin,
            0x0800 => Genre::Recuperation,
            0x1000 => Genre::CarteAPuce,
            0x2000 => Genre::MotDePasse,
            n => Genre::Autre(n),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protection {
    pub genre: Genre,
    /// GUID, comme Windows l'écrit (majuscules, sans accolades).
    pub id: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Infos {
    pub protections: Vec<Protection>,
    /// Chiffrement ou déchiffrement pas terminé : Windows doit finir d'abord.
    pub en_cours: bool,
}

/// Ce secteur de boot est-il celui d'un volume BitLocker ?
pub fn est_bitlocker(boot: &[u8]) -> bool {
    boot.len() >= 512 && (&boot[3..11] == SIG || boot[424..440] == GUID_TOGO)
}

fn guid(b: &[u8]) -> String {
    let h = |r: &[u8]| r.iter().map(|x| format!("{x:02X}")).collect::<String>();
    let inv = |r: &[u8]| r.iter().rev().map(|x| format!("{x:02X}")).collect::<String>();
    format!("{}-{}-{}-{}-{}", inv(&b[0..4]), inv(&b[4..6]), inv(&b[6..8]), h(&b[8..10]), h(&b[10..16]))
}

fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}
fn le64(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().unwrap())
}

/// Lit les protections du volume qui commence à l'octet `base`. Il y a trois copies
/// des métadonnées : la première lisible suffit (disque abîmé).
pub fn infos(r: &mut (impl Read + Seek), base: u64) -> io::Result<Infos> {
    let boot = crate::read_at(r, base, 512)?;
    if !est_bitlocker(&boot) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "pas un volume BitLocker"));
    }
    if boot[160..176] == GUID_EOW {
        return Ok(Infos { protections: vec![], en_cours: true });
    }
    let table = if &boot[3..11] == SIG { 176 } else { 440 };
    let mut derniere = io::Error::new(io::ErrorKind::InvalidData, "métadonnées BitLocker illisibles (les trois copies)");
    for k in 0..3 {
        let off = le64(&boot, table + 8 * k);
        if off == 0 {
            continue;
        }
        let Some(debut) = base.checked_add(off) else { continue };
        match crate::read_at(r, debut, 65536).map(|b| analyser(&b)) {
            Ok(Some(i)) => return Ok(i),
            Ok(None) => {}
            Err(e) => derniere = e,
        }
    }
    Err(derniere)
}

/// Un bloc de métadonnées FVE : en-tête 64 o, en-tête du jeu 48 o, puis les entrées.
fn analyser(b: &[u8]) -> Option<Infos> {
    if &b[0..8] != SIG {
        return None;
    }
    // État courant et état visé : 4 = chiffré ; sinon une conversion est en cours.
    let mut i = Infos { protections: vec![], en_cours: le16(b, 12) != 4 || le16(b, 14) != 4 };
    let fin = (64 + le32(b, 64) as usize).min(b.len());
    let mut o = 64 + 48;
    while o + 8 <= fin {
        let (taille, entree, valeur) = (le16(b, o) as usize, le16(b, o + 2), le16(b, o + 4));
        if taille < 8 || o + taille > fin {
            break;
        }
        // Entrée VMK (2), valeur « VMK » (8) : GUID 16, date 8, 2 octets, protection.
        if entree == 2 && valeur == 8 && taille >= 8 + 28 {
            let d = &b[o + 8..o + taille];
            i.protections.push(Protection { genre: Genre::de(le16(d, 26)), id: guid(&d[..16]) });
        }
        o += taille;
    }
    Some(i)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// Volume minimal : boot + une copie des métadonnées, deux protections.
    fn volume(copie: usize) -> Vec<u8> {
        let mut v = vec![0u8; 4096 * 3 + 65536];
        v[3..11].copy_from_slice(SIG);
        for k in 0..3 {
            // Seule la copie `copie` pointe au bon endroit.
            let off: u64 = if k == copie { 8192 } else { 1024 };
            v[176 + 8 * k..184 + 8 * k].copy_from_slice(&off.to_le_bytes());
        }
        let m = 8192;
        v[m..m + 8].copy_from_slice(SIG);
        v[m + 12] = 4;
        v[m + 14] = 4;
        let mut e = Vec::new();
        for (code, x) in [(0x0800u16, 0x11u8), (0x0100, 0x22)] {
            e.extend(36u16.to_le_bytes());
            e.extend(2u16.to_le_bytes());
            e.extend(8u16.to_le_bytes());
            e.extend(1u16.to_le_bytes());
            e.extend([x, 0, 0, 0, 0xAB, 0xCD, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
            e.extend([0u8; 10]);
            e.extend(code.to_le_bytes());
        }
        v[m + 64..m + 68].copy_from_slice(&((48 + e.len()) as u32).to_le_bytes());
        v[m + 112..m + 112 + e.len()].copy_from_slice(&e);
        v
    }

    #[test]
    fn protections_et_identifiants() {
        for copie in 0..3 {
            let i = infos(&mut Cursor::new(volume(copie)), 0).unwrap();
            assert!(!i.en_cours);
            assert_eq!(i.protections.len(), 2);
            assert_eq!(i.protections[0].genre, Genre::Recuperation);
            assert_eq!(i.protections[0].id, "00000011-CDAB-0000-0102-030405060708");
            assert_eq!(i.protections[1].genre, Genre::Tpm);
        }
    }

    #[test]
    fn entrees_tronquees_sans_panique() {
        let mut v = volume(0);
        v[8192 + 112] = 0xFF; // taille d'entrée absurde
        v[8192 + 113] = 0xFF;
        assert!(infos(&mut Cursor::new(v), 0).unwrap().protections.is_empty());
        assert!(infos(&mut Cursor::new(vec![0u8; 512]), 0).is_err());
    }
}
