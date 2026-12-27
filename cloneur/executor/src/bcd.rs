//! Recalage des références de partitions Windows sur un disque **MBR**.
//!
//! Sur MBR, Windows désigne une partition par (signature du disque, offset en octets
//! du début de la partition). Si une partition change de place, deux ruches de
//! registre gardent l'ancien offset :
//!   - `\Boot\BCD` (sur la partition active) : gestionnaire de démarrage, Windows,
//!     reprise après veille prolongée, WinRE (ramdisk sur la partition de récupération) ;
//!   - `\Windows\System32\config\SYSTEM`, clé `MountedDevices` : lettres de lecteurs
//!     (12 octets = signature + offset).
//! Sans recalage : « BOOTMGR is missing » / 0xc000000e, ou C: qui change de lettre.
//!
//! La structure exacte des éléments « périphérique » du BCD n'est pas documentée ;
//! on y cherche donc la signature du disque, et un ancien offset à moins de
//! `PORTEE` octets d'elle. Un tel couple ne se trouve pas par hasard.

use hive::Hive;

/// Distance maximale (octets) entre la signature et l'offset dans un élément BCD.
const PORTEE: usize = 48;

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Ruche {
    /// `\Boot\BCD` : toute la ruche.
    Bcd,
    /// `SYSTEM` : seulement la clé `MountedDevices`.
    System,
}

/// Une référence recalée.
#[derive(Debug, Clone, PartialEq)]
pub struct Recalage {
    pub cle: String,
    pub valeur: String,
    pub ancien: u64,
    pub nouveau: u64,
}

fn u64_at(d: &[u8], i: usize) -> u64 {
    u64::from_le_bytes(d[i..i + 8].try_into().unwrap())
}

/// Positions des offsets à recaler dans une valeur (position, ancien, nouveau).
fn trouver(data: &[u8], sig: u32, depl: &[(u64, u64)], ruche: Ruche) -> Vec<(usize, u64, u64)> {
    let neuf = |v: u64| depl.iter().find(|(a, _)| *a == v).map(|(_, n)| *n);
    let s = sig.to_le_bytes();
    let mut out = Vec::new();
    match ruche {
        Ruche::System => {
            if data.len() == 12 && data[0..4] == s {
                if let Some(n) = neuf(u64_at(data, 4)) {
                    out.push((4, u64_at(data, 4), n));
                }
            }
        }
        Ruche::Bcd => {
            if data.len() < 12 {
                return out;
            }
            for j in 0..=data.len() - 4 {
                if data[j..j + 4] != s {
                    continue;
                }
                // L'offset le plus proche de la signature, avant ou après elle.
                let debut = j.saturating_sub(PORTEE);
                let fin = (j + 4 + PORTEE).min(data.len());
                let mut meilleur: Option<(usize, usize)> = None; // (distance, position)
                for i in debut..fin.saturating_sub(7) {
                    if i + 8 > j && i < j + 4 {
                        continue; // chevauche la signature
                    }
                    if neuf(u64_at(data, i)).is_some() {
                        let dist = i.abs_diff(j);
                        if meilleur.is_none_or(|(d, _)| dist < d) {
                            meilleur = Some((dist, i));
                        }
                    }
                }
                if let Some((_, i)) = meilleur {
                    if !out.iter().any(|(p, _, _)| *p == i) {
                        let a = u64_at(data, i);
                        out.push((i, a, neuf(a).unwrap()));
                    }
                }
            }
        }
    }
    out
}

/// Recale la ruche en place. `depl` : (ancien offset, nouvel offset) en octets.
/// Les valeurs gardent leur taille : aucune cellule n'est réallouée.
pub fn recaler(h: &mut Hive, sig: u32, depl: &[(u64, u64)], ruche: Ruche) -> Result<Vec<Recalage>, String> {
    let e = |x: hive::Error| x.to_string();
    let depart = match ruche {
        Ruche::Bcd => h.resolve(&[]).map_err(e)?,
        Ruche::System => match h.resolve(&["MountedDevices"]) {
            Ok(k) => k,
            Err(_) => return Ok(vec![]),
        },
    };
    // 1. Inventaire (chemin, offset de la clé, nom, type, données neuves).
    let mut a_faire = Vec::new();
    let mut pile = vec![(depart.name.clone(), depart.off)];
    let mut vues = 0usize;
    while let Some((chemin, off)) = pile.pop() {
        vues += 1;
        if vues > 200_000 {
            return Err("ruche anormalement grande (boucle ?)".into());
        }
        let nk = h.read_nk(off).map_err(e)?;
        for v in h.values(&nk).map_err(e)? {
            let pos = trouver(&v.data, sig, depl, ruche);
            if pos.is_empty() {
                continue;
            }
            let mut d = v.data.clone();
            for (i, _, n) in &pos {
                d[*i..*i + 8].copy_from_slice(&n.to_le_bytes());
            }
            let journal = pos.iter().map(|(_, a, n)| Recalage { cle: chemin.clone(), valeur: v.name.clone(), ancien: *a, nouveau: *n });
            a_faire.push((off, v.name.clone(), v.vtype, d, journal.collect::<Vec<_>>()));
        }
        if ruche == Ruche::Bcd {
            for (nom, sub) in h.subkeys(&nk).map_err(e)? {
                pile.push((format!("{chemin}\\{nom}"), sub));
            }
        }
    }
    // 2. Écriture.
    let mut faits = Vec::new();
    for (off, nom, vtype, d, journal) in a_faire {
        let nk = h.read_nk(off).map_err(e)?;
        h.set_value_raw(&nk, &nom, vtype, &d).map_err(e)?;
        faits.extend(journal);
    }
    if !faits.is_empty() {
        if !h.integrity().ok {
            return Err("ruche incohérente après recalage : rien n'est écrit".into());
        }
        h.reseal();
    }
    Ok(faits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive::{reg, NONE};

    /// Ruche vide minimale (en-tête regf + un hbin avec la clé racine).
    fn ruche_vide() -> Hive {
        let mut d = vec![0u8; 0x1000 + 0x4000];
        d[0..4].copy_from_slice(b"regf");
        d[0x24..0x28].copy_from_slice(&0x20u32.to_le_bytes());
        d[0x28..0x2C].copy_from_slice(&0x4000u32.to_le_bytes());
        let h = 0x1000;
        d[h..h + 4].copy_from_slice(b"hbin");
        d[h + 8..h + 12].copy_from_slice(&0x4000u32.to_le_bytes());
        let n = h + 0x24;
        d[n - 4..n].copy_from_slice(&(-0x60i32).to_le_bytes());
        d[n..n + 2].copy_from_slice(b"nk");
        d[n + 2..n + 4].copy_from_slice(&0x2Cu16.to_le_bytes());
        for o in [0x10, 0x1C, 0x28] {
            d[n + o..n + o + 4].copy_from_slice(&NONE.to_le_bytes());
        }
        d[n + 0x48..n + 0x4A].copy_from_slice(&4u16.to_le_bytes());
        d[n + 0x4C..n + 0x50].copy_from_slice(b"ROOT");
        let f = h + 0x80;
        d[f..f + 4].copy_from_slice(&((0x4000 - 0x80) as i32).to_le_bytes());
        Hive::from_bytes(d).unwrap()
    }

    const SIG: u32 = 0x9E_C4_DA_A2;
    const RESERVEE: u64 = 2048 * 512;
    const RE_ANCIEN: u64 = 718_848 * 512;
    const RE_NOUVEAU: u64 = 120_000_000 * 512;

    /// Élément « périphérique partition MBR » tel qu'on le trouve dans un BCD :
    /// en-tête, offset de la partition, style, signature du disque.
    fn element(offset: u64) -> Vec<u8> {
        let mut d = vec![0u8; 0x58];
        d[0x10..0x14].copy_from_slice(&6u32.to_le_bytes());
        d[0x14..0x18].copy_from_slice(&0x48u32.to_le_bytes());
        d[0x20..0x28].copy_from_slice(&offset.to_le_bytes());
        d[0x38..0x3C].copy_from_slice(&SIG.to_le_bytes());
        d
    }

    fn cle(h: &mut Hive, chemin: &[&str]) -> hive::Nk {
        let mut k = h.resolve(&[]).unwrap();
        for (i, c) in chemin.iter().enumerate() {
            if h.resolve(&chemin[..=i]).is_err() {
                h.add_subkey(&k, c).unwrap();
            }
            k = h.resolve(&chemin[..=i]).unwrap();
        }
        k
    }

    #[test]
    fn bcd_recale_seulement_la_partition_deplacee() {
        let mut h = ruche_vide();
        let k = cle(&mut h, &["Objects", "{bootmgr}", "Elements", "11000001"]);
        h.add_value(&k, "Element", reg::REG_BINARY, &element(RESERVEE)).unwrap();
        let k = cle(&mut h, &["Objects", "{winre}", "Elements", "11000001"]);
        h.add_value(&k, "Element", reg::REG_BINARY, &element(RE_ANCIEN)).unwrap();
        // Une valeur sans signature, même avec l'ancien offset, n'est pas touchée.
        let k = cle(&mut h, &["Objects", "{autre}", "Elements", "15000007"]);
        h.add_value(&k, "Element", reg::REG_BINARY, &RE_ANCIEN.to_le_bytes()).unwrap();

        let faits = recaler(&mut h, SIG, &[(RE_ANCIEN, RE_NOUVEAU)], Ruche::Bcd).unwrap();
        assert_eq!(faits.len(), 1);
        assert!(faits[0].cle.ends_with("{winre}\\Elements\\11000001"));
        let lire = |h: &Hive, c: &[&str]| {
            let k = h.resolve(c).unwrap();
            h.values(&k).unwrap()[0].data.clone()
        };
        assert_eq!(lire(&h, &["Objects", "{winre}", "Elements", "11000001"]), element(RE_NOUVEAU));
        assert_eq!(lire(&h, &["Objects", "{bootmgr}", "Elements", "11000001"]), element(RESERVEE));
        assert_eq!(lire(&h, &["Objects", "{autre}", "Elements", "15000007"]), RE_ANCIEN.to_le_bytes());
        assert!(h.integrity().ok && h.is_clean());
    }

    #[test]
    fn mounted_devices_recale_les_lettres() {
        let mut h = ruche_vide();
        let k = cle(&mut h, &["MountedDevices"]);
        let val = |off: u64| [SIG.to_le_bytes().as_slice(), &off.to_le_bytes()].concat();
        h.add_value(&k, "\\DosDevices\\C:", reg::REG_BINARY, &val(RE_ANCIEN)).unwrap();
        let k = h.resolve(&["MountedDevices"]).unwrap();
        h.add_value(&k, "\\??\\Volume{1234}", reg::REG_BINARY, &val(RESERVEE)).unwrap();
        // Autre disque (autre signature) : intouché.
        let k = h.resolve(&["MountedDevices"]).unwrap();
        let autre = [0x11u32.to_le_bytes().as_slice(), &RE_ANCIEN.to_le_bytes()].concat();
        h.add_value(&k, "\\DosDevices\\E:", reg::REG_BINARY, &autre).unwrap();

        let faits = recaler(&mut h, SIG, &[(RE_ANCIEN, RE_NOUVEAU)], Ruche::System).unwrap();
        assert_eq!(faits.len(), 1);
        assert_eq!(faits[0].valeur, "\\DosDevices\\C:");
        let k = h.resolve(&["MountedDevices"]).unwrap();
        let v = h.values(&k).unwrap();
        let get = |n: &str| v.iter().find(|x| x.name == n).unwrap().data.clone();
        assert_eq!(get("\\DosDevices\\C:"), val(RE_NOUVEAU));
        assert_eq!(get("\\??\\Volume{1234}"), val(RESERVEE));
        assert_eq!(get("\\DosDevices\\E:"), autre);
    }

    #[test]
    fn rien_a_faire_ne_touche_pas_la_ruche() {
        let mut h = ruche_vide();
        let k = cle(&mut h, &["Objects", "{bootmgr}", "Elements", "11000001"]);
        h.add_value(&k, "Element", reg::REG_BINARY, &element(RESERVEE)).unwrap();
        let avant = h.data.clone();
        assert!(recaler(&mut h, SIG, &[(RE_ANCIEN, RE_NOUVEAU)], Ruche::Bcd).unwrap().is_empty());
        assert_eq!(h.data, avant);
    }
}
