//! Magasin BCD de Windows : quels systèmes il lance, et depuis quelle partition.

use crate::efi::guid;
use crate::sys::Machine;
use hive::{Hive, utf16le};
use std::path::Path;

/// Partition désignée par le BCD.
#[derive(Clone, Debug, PartialEq)]
pub enum Dev {
    /// Rang dans `Machine::vols`.
    Vol(usize),
    /// Désigne une partition absente de cette machine : son identifiant.
    Gone(String),
    /// « celle d'où l'on démarre », ou recherche automatique.
    Auto,
    /// Pas d'élément.
    Missing,
    /// Forme qu'on ne sait pas lire.
    Unknown,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub id: String,
    pub name: String,
    pub path: String,
    pub root: String,
    pub device: Dev,
    pub os: Dev,
    /// La partition est la bonne, mais l'identifiant du disque ne correspond plus.
    pub moved: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Bcd {
    /// Systèmes Windows, dans l'ordre du menu.
    pub entries: Vec<Entry>,
    pub default: String,
    /// Y a-t-il l'objet du gestionnaire de démarrage ?
    pub manager: bool,
}

const MGR: &str = "{9dea862c-5cdd-4e70-acc1-f32b344d4795}";

/// Identifiant de partition et de disque d'un élément GPT ordinaire.
pub fn ids(d: &[u8]) -> Option<(String, String)> {
    (d.len() >= 0x48 && d[16..20] == [6, 0, 0, 0]).then(|| (guid(&d[0x20..0x30]), guid(&d[0x38..0x48])))
}

/// Élément « périphérique ». La numérotation GPT/MBR de la documentation ne correspond pas à ce
/// qui est écrit : on reconnaît la partition à son identifiant, pas à ce numéro.
pub fn device(d: &[u8], m: &Machine) -> Dev {
    let Some(ty) = d.get(16..20).map(|b| u32::from_le_bytes(b.try_into().unwrap())) else { return Dev::Unknown };
    match ty {
        5 | 8 => return Dev::Auto,
        6 if d.len() >= 0x48 => {}
        _ => return Dev::Unknown,
    }
    let part = guid(&d[0x20..0x30]);
    if let Some(i) = m.by_partuuid(&part) {
        return Dev::Vol(i);
    }
    if m.is_elsewhere(&part) {
        return Dev::Unknown;
    }
    let zero = |r: std::ops::Range<usize>| d[r].iter().all(|b| *b == 0);
    if zero(0x28..0x30) && zero(0x3C..0x48) {
        // MBR : position en octets, et signature du disque
        let off = u64::from_le_bytes(d[0x20..0x28].try_into().unwrap());
        let sig = format!("{:08x}", u32::from_le_bytes(d[0x38..0x3C].try_into().unwrap()));
        return match m.vols.iter().position(|v| v.start == Some(off) && m.disks[v.disk].id == sig) {
            Some(i) => Dev::Vol(i),
            None if m.disks.iter().any(|x| x.id == sig) => Dev::Gone(format!("rien à {} Mio sur ce disque", off >> 20)),
            None => Dev::Gone(format!("disque de signature {sig}")),
        };
    }
    Dev::Gone(format!("partition {part}"))
}

impl Bcd {
    pub fn load(p: &Path, m: &Machine) -> Result<Bcd, String> {
        let h = Hive::load(p).map_err(|e| e.to_string())?;
        let objs = h.resolve(&["Objects"]).and_then(|k| h.subkeys(&k)).map_err(|e| e.to_string())?;
        let val = |o: &str, at: &[&str], name: &str| -> Option<Vec<u8>> {
            let p: Vec<&str> = ["Objects", o].iter().chain(at).copied().collect();
            let k = h.resolve(&p).ok()?;
            h.values(&k).ok()?.into_iter().find(|v| v.name.eq_ignore_ascii_case(name)).map(|v| v.data)
        };
        let el = |o: &str, e: &str| val(o, &["Elements", e], "Element");
        let txt = |o: &str, e: &str| el(o, e).map(|d| utf16le(&d).trim_end_matches('\0').to_string()).unwrap_or_default();
        let dev = |o: &str, e: &str| el(o, e).map_or(Dev::Missing, |d| device(&d, m));
        let order: Vec<String> = txt(MGR, "24000001").split('\0').map(str::to_lowercase).collect();
        let mut b = Bcd { default: txt(MGR, "23000003").to_lowercase(), manager: objs.iter().any(|(o, _)| o.eq_ignore_ascii_case(MGR)), ..Default::default() };
        for (o, _) in &objs {
            let ty = val(o, &["Description"], "Type").and_then(|d| Some(u32::from_le_bytes(d.get(..4)?.try_into().ok()?)));
            // 0x10200003 : lanceur de Windows (WinRE compris, reconnu à son image .wim)
            if ty != Some(0x1020_0003) {
                continue;
            }
            b.entries.push(Entry {
                name: txt(o, "12000004"),
                path: txt(o, "12000002"),
                root: txt(o, "22000002"),
                moved: el(o, "21000001").and_then(|d| ids(&d)).is_some_and(|(p, k)| m.by_partuuid(&p).is_some_and(|v| m.disks[m.vols[v].disk].id != k)),
                device: dev(o, "11000001"),
                os: dev(o, "21000001"),
                id: o.to_lowercase(),
            });
        }
        b.entries.sort_by_key(|e| order.iter().position(|o| *o == e.id).unwrap_or(usize::MAX));
        Ok(b)
    }
}

/// Octets d'un GUID, tels qu'écrits sur le disque.
pub fn raw(g: &str) -> Option<[u8; 16]> {
    let h: Vec<u8> = g.trim_matches(['{', '}']).split('-').flat_map(|p| p.as_bytes().chunks(2)).map(|c| u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()).collect::<Option<_>>()?;
    let mut b: [u8; 16] = h.try_into().ok()?;
    b[0..4].reverse();
    b[4..6].reverse();
    b[6..8].reverse();
    Some(b)
}

/// Écriture d'un BCD, en mémoire. Rien ne touche le disque ici.
pub struct Edit {
    h: Hive,
}

type R<T> = Result<T, String>;

fn err(e: hive::Error) -> String {
    e.to_string()
}

fn wide(s: &str) -> Vec<u8> {
    hive::encode_utf16le(&format!("{s}\0"))
}

const SZ: u32 = 1;
const BIN: u32 = 3;
const DWORD: u32 = 4;
const MULTI: u32 = 7;

/// Où est un volume, au sens du BCD.
#[derive(Clone, Copy, Debug)]
pub struct Place<'a> {
    pub part: &'a str,
    pub disk: &'a str,
}

impl Place<'_> {
    fn element(&self) -> R<Vec<u8>> {
        let mut d = vec![0u8; 0x58];
        (d[0x10], d[0x18]) = (6, 0x48);
        d[0x20..0x30].copy_from_slice(&raw(self.part).ok_or("identifiant de partition illisible")?);
        d[0x38..0x48].copy_from_slice(&raw(self.disk).ok_or("identifiant de disque illisible")?);
        Ok(d)
    }
}

impl Edit {
    pub fn open(p: &Path) -> R<Edit> {
        Ok(Edit { h: Hive::load(p).map_err(err)? })
    }

    pub fn bytes(mut self) -> Vec<u8> {
        self.h.reseal();
        self.h.data
    }

    fn set(&mut self, path: &[&str], name: &str, t: u32, d: &[u8]) -> R<()> {
        for i in 0..path.len() {
            if self.h.resolve(&path[..=i]).is_err() {
                let up = self.h.resolve(&path[..i]).map_err(err)?;
                self.h.add_subkey(&up, path[i]).map_err(err)?;
            }
        }
        let k = self.h.resolve(path).map_err(err)?;
        if self.h.values(&k).map_err(err)?.iter().any(|v| v.name.eq_ignore_ascii_case(name)) {
            self.h.set_value_raw(&k, name, t, d).map_err(err)
        } else {
            self.h.add_value(&k, name, t, d).map_err(err)
        }
    }

    fn element(&mut self, obj: &str, el: &str, t: u32, d: &[u8]) -> R<()> {
        self.set(&["Objects", obj, "Elements", el], "Element", t, d)
    }

    fn wipe(&mut self, path: &[&str]) -> R<()> {
        let k = self.h.resolve(path).map_err(err)?;
        for (n, _) in self.h.subkeys(&k).map_err(err)? {
            self.wipe(&[path, &[n.as_str()]].concat())?;
        }
        let names: Vec<String> = self.h.values(&self.h.resolve(path).map_err(err)?).map_err(err)?.into_iter().map(|v| v.name).collect();
        for n in names {
            let k = self.h.resolve(path).map_err(err)?;
            self.h.delete_value(&k, &n).map_err(err)?;
        }
        let up = self.h.resolve(&path[..path.len() - 1]).map_err(err)?;
        self.h.delete_subkey(&up, path[path.len() - 1]).map_err(err)
    }

    /// Remplace partout la partition `old` par `to`, disque compris. Tout le reste est gardé :
    /// réglages, menu, autres systèmes. Renvoie le nombre d'éléments changés.
    pub fn retarget(&mut self, old: &str, to: Place) -> R<usize> {
        let (from, part, disk) = (raw(old).ok_or("ancien identifiant illisible")?, raw(to.part).ok_or("identifiant de partition illisible")?, raw(to.disk).ok_or("identifiant de disque illisible")?);
        let mut n = 0;
        let objs = self.h.resolve(&["Objects"]).and_then(|k| self.h.subkeys(&k)).map_err(err)?;
        for (o, _) in objs {
            let Ok(els) = self.h.resolve(&["Objects", &o, "Elements"]).and_then(|k| self.h.subkeys(&k)) else { continue };
            for (e, _) in els {
                let k = self.h.resolve(&["Objects", &o, "Elements", &e]).map_err(err)?;
                let Some(v) = self.h.values(&k).map_err(err)?.into_iter().find(|v| v.name.eq_ignore_ascii_case("Element") && v.vtype == BIN) else { continue };
                let mut d = v.data.clone();
                // la partition, puis 8 octets à zéro (style GPT), puis le disque ; l'élément peut
                // être imbriqué dans un autre (image de réparation)
                for i in 0..d.len().saturating_sub(39) {
                    if d[i..i + 16] == from && d[i + 16..i + 24] == [0; 8] {
                        d[i..i + 16].copy_from_slice(&part);
                        d[i + 24..i + 40].copy_from_slice(&disk);
                    }
                }
                if d != v.data {
                    self.h.set_value_raw(&k, &v.name, v.vtype, &d).map_err(err)?;
                    n += 1;
                }
            }
        }
        Ok(n)
    }

    /// Fait d'un `BCD-Template` un BCD vide de tout système, gestionnaire compris.
    pub fn blank(&mut self, esp: Place, lang: &str) -> R<()> {
        let objs = self.h.resolve(&["Objects"]).and_then(|k| self.h.subkeys(&k)).map_err(err)?;
        for (o, _) in objs {
            let ty = self.h.resolve(&["Objects", &o, "Description"]).and_then(|k| self.h.values(&k)).ok().and_then(|v| Some(u32::from_le_bytes(v.iter().find(|v| v.name == "Type")?.data.get(..4)?.try_into().ok()?)));
            // 0x1… : modèles de programmes, dont on ne garde que le gestionnaire ; 0x2… : réglages communs
            if ty.is_none_or(|t| t >> 28 == 1) && !o.eq_ignore_ascii_case(MGR) {
                self.wipe(&["Objects", &o])?;
                continue;
            }
            // 0x4… : consignes pour l'installateur, sans objet dans un vrai BCD
            let els = self.h.resolve(&["Objects", &o, "Elements"]).and_then(|k| self.h.subkeys(&k)).unwrap_or_default();
            for (e, _) in els.iter().filter(|e| e.0.starts_with('4')) {
                self.wipe(&["Objects", &o, "Elements", e])?;
            }
        }
        self.set(&["Description"], "KeyName", SZ, &wide("BCD00000000"))?;
        self.set(&["Description"], "System", DWORD, &1u32.to_le_bytes())?;
        self.set(&["Description"], "TreatAsSystem", DWORD, &1u32.to_le_bytes())?;
        self.set(&["Objects", MGR, "Description"], "Type", DWORD, &0x1010_0002u32.to_le_bytes())?;
        self.element(MGR, "11000001", BIN, &esp.element()?)?;
        self.element(MGR, "12000002", SZ, &wide("\\EFI\\Microsoft\\Boot\\bootmgfw.efi"))?;
        self.element(MGR, "12000004", SZ, &wide("Windows Boot Manager"))?;
        self.element(MGR, "12000005", SZ, &wide(lang))?;
        self.element(MGR, "14000006", MULTI, &wide("{7ea2e1ac-2e61-4728-aaa3-896d9d0a9f0e}\0"))?;
        self.element(MGR, "24000001", MULTI, &wide(""))?;
        self.element(MGR, "25000004", BIN, &30u64.to_le_bytes())?;
        for e in ["23000003", "23000006"] {
            if self.h.resolve(&["Objects", MGR, "Elements", e]).is_ok() {
                self.wipe(&["Objects", MGR, "Elements", e])?;
            }
        }
        Ok(())
    }

    /// Ajoute un Windows au menu, en dernier. Il ne devient le choix par défaut que s'il n'y en a pas.
    pub fn add_windows(&mut self, id: &str, name: &str, at: Place, lang: &str) -> R<()> {
        self.set(&["Objects", id, "Description"], "Type", DWORD, &0x1020_0003u32.to_le_bytes())?;
        let dev = at.element()?;
        let els: [(&str, u32, Vec<u8>); 10] = [
            ("11000001", BIN, dev.clone()),
            ("12000002", SZ, wide("\\Windows\\system32\\winload.efi")),
            ("12000004", SZ, wide(name)),
            ("12000005", SZ, wide(lang)),
            ("14000006", MULTI, wide("{6efb52bf-1766-41db-a6b3-0ee5eff72bd7}\0")),
            ("16000060", BIN, vec![1]),
            ("21000001", BIN, dev),
            ("22000002", SZ, wide("\\Windows")),
            ("25000020", BIN, 0u64.to_le_bytes().to_vec()), // DEP : choix par défaut de Windows
            ("250000c2", BIN, 1u64.to_le_bytes().to_vec()), // menu ordinaire
        ];
        for (e, t, d) in els {
            self.element(id, e, t, &d)?;
        }
        let get = |h: &Hive, e: &str| h.resolve(&["Objects", MGR, "Elements", e]).and_then(|k| h.values(&k)).ok().and_then(|v| v.into_iter().find(|v| v.name.eq_ignore_ascii_case("Element"))).map(|v| utf16le(&v.data).trim_end_matches('\0').to_string()).unwrap_or_default();
        let mut order: Vec<String> = get(&self.h, "24000001").split('\0').filter(|s| !s.is_empty()).map(String::from).collect();
        order.push(id.to_string());
        let list: String = order.iter().map(|o| format!("{o}\0")).collect();
        self.element(MGR, "24000001", MULTI, &wide(&list))?;
        let def = get(&self.h, "23000003");
        if def.is_empty() || self.h.resolve(&["Objects", &def]).is_err() {
            self.element(MGR, "23000003", SZ, &wide(id))?;
        }
        Ok(())
    }
}
