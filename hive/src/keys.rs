//! Clés de produit Windows et Office gardées dans le registre.
//!
//! `DigitalProductId` : 15 octets en base 24. Depuis Windows 8, un « N » marque la clé et sa
//! place se déduit du reste. Un PC activé par licence numérique n'a ici qu'une clé générique.

use crate::startup::{get_values, sz, val};
use crate::{Hive, utf16le};

#[derive(Clone, Debug, PartialEq)]
pub struct ProductKey {
    pub product: String,
    /// « XXXXX-XXXXX-XXXXX-XXXXX-XXXXX ».
    pub key: String,
    /// Canal : « Retail », « OEM:DM », « Volume:GVLK »… (vide si inconnu)
    pub channel: String,
    pub place: String,
}

/// Fins des clés qu'installe Windows quand il n'en a pas de vraie.
const GENERIC: [&str; 8] = ["3V66T", "8HVX7", "WXCHW", "6F4BT", "PKCKT", "2YV77", "7CFBY", "8HV2C"];

impl ProductKey {
    /// À quoi sert cette clé, s'il y a un piège.
    pub fn note(&self) -> Option<&'static str> {
        let c = self.channel.to_uppercase();
        if GENERIC.iter().any(|g| self.key.ends_with(g)) {
            Some("clé générique, la même partout : la licence est numérique, liée à la carte mère. Inutile de la noter, et elle n'active rien ailleurs")
        } else if c.contains("GVLK") || c.contains("KMS") {
            Some("clé publique d'entreprise (KMS) : elle n'active rien sans serveur")
        } else if c.contains("OEM:SLP") {
            Some("clé commune à tous les PC de ce fabricant : pour réinstaller, c'est celle de l'étiquette qu'il faut")
        } else if c.contains("OEM:DM") {
            Some("clé gravée dans la carte mère : l'installateur de Windows la retrouve seul")
        } else {
            None
        }
    }
}

/// Clé codée sur 15 octets.
pub fn decode(raw: &[u8]) -> Option<String> {
    const CHARS: &[u8; 24] = b"BCDFGHJKMPQRTVWXY2346789";
    let mut k: [u8; 15] = raw.get(..15)?.try_into().ok()?;
    if k.iter().all(|b| *b == 0) {
        return None;
    }
    let modern = k[14] / 6 & 1 == 1;
    if modern {
        k[14] &= 0xF7;
    }
    let mut out = [0u8; 25];
    let mut last = 0;
    for c in out.iter_mut().rev() {
        let mut r = 0usize;
        for b in k.iter_mut().rev() {
            r = r * 256 + *b as usize;
            *b = (r / 24) as u8;
            r %= 24;
        }
        *c = CHARS[r];
        last = r;
    }
    let mut s: Vec<u8> = out.to_vec();
    if modern {
        s.remove(0);
        s.insert(last, b'N');
    }
    Some(s.chunks(5).map(|c| String::from_utf8_lossy(c).into_owned()).collect::<Vec<_>>().join("-"))
}

fn wide(d: &[u8], at: usize, max: usize) -> String {
    let s = utf16le(d.get(at..(at + max).min(d.len())).unwrap_or_default());
    s.split('\0').next().unwrap_or("").to_string()
}

/// Clé d'un `DigitalProductId`, ancienne ou nouvelle forme.
fn from_blob(d: &[u8]) -> Option<String> {
    // nouvelle forme (« DigitalProductId4 », Office 2010) : tout est plus loin
    let at = if d.len() >= 1272 { 0x328 } else { 52 };
    decode(d.get(at..at + 15)?)
}

fn channel(d4: &[u8]) -> String {
    if d4.len() >= 1272 { wide(d4, 0x3F8, 128) } else { String::new() }
}

/// Une clé Windows sous `path` (SOFTWARE, ou SYSTEM pour un Windows mis à niveau).
fn windows(h: &Hive, path: &[&str], place: String, out: &mut Vec<ProductKey>) {
    let v = get_values(h, path);
    let blob = |n: &str| val(&v, n).map(|v| v.data.as_slice()).unwrap_or_default();
    let d4 = blob("DigitalProductId4");
    let Some(key) = from_blob(blob("DigitalProductId")).or_else(|| from_blob(d4)) else { return };
    let mut product = val(&v, "ProductName").map(|v| sz(&v.data)).unwrap_or_default();
    let build: u32 = val(&v, "CurrentBuild").and_then(|v| sz(&v.data).parse().ok()).unwrap_or(0);
    if build >= 22000 {
        product = product.replace("Windows 10", "Windows 11");
    }
    if product.is_empty() {
        product = "Windows".into();
    }
    out.push(ProductKey { product, key, channel: channel(d4), place });
}

const CV: [&str; 3] = ["Microsoft", "Windows NT", "CurrentVersion"];

/// Clés trouvées ; `system` sert à retrouver celle du Windows d'avant une mise à niveau.
pub fn find(soft: Option<&Hive>, system: Option<&Hive>) -> Vec<ProductKey> {
    let mut out = Vec::new();
    if let Some(h) = soft {
        windows(h, &CV, "SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion".into(), &mut out);
        let p = [CV[0], CV[1], CV[2], "SoftwareProtectionPlatform"];
        if let Some(k) = val(&get_values(h, &p), "BackupProductKeyDefault").map(|v| sz(&v.data)).filter(|k| k.len() == 29) {
            if !out.iter().any(|o| o.key == k) {
                out.push(ProductKey { product: "Windows, clé de secours".into(), key: k, channel: String::new(), place: "SoftwareProtectionPlatform\\BackupProductKeyDefault".into() });
            }
        }
        for root in [&["Microsoft", "Office"][..], &["WOW6432Node", "Microsoft", "Office"]] {
            let Ok(k) = h.resolve(root) else { continue };
            for (ver, _) in h.subkeys(&k).unwrap_or_default() {
                let base: Vec<&str> = root.iter().copied().chain([ver.as_str(), "Registration"]).collect();
                let Ok(r) = h.resolve(&base) else { continue };
                for (id, _) in h.subkeys(&r).unwrap_or_default() {
                    let p: Vec<&str> = base.iter().copied().chain([id.as_str()]).collect();
                    let v = get_values(h, &p);
                    let Some(d) = val(&v, "DigitalProductID") else { continue };
                    let Some(key) = from_blob(&d.data) else { continue };
                    if out.iter().any(|o| o.key == key) {
                        continue;
                    }
                    let name = ["ProductName", "ConvertToEdition", "ProductNameNonQualified"].iter().find_map(|n| val(&v, n).map(|v| sz(&v.data)).filter(|s| !s.is_empty()));
                    out.push(ProductKey { product: name.unwrap_or_else(|| format!("Office {ver}")), key, channel: channel(&d.data), place: format!("SOFTWARE\\{}", p.join("\\")) });
                }
            }
        }
    }
    if let Some(h) = system {
        // « Source OS (Updated on 3/14/2021 10:00:00) » : le Windows d'avant la mise à niveau
        if let Ok(k) = h.resolve(&["Setup"]) {
            for (n, _) in h.subkeys(&k).unwrap_or_default().into_iter().filter(|(n, _)| n.to_lowercase().starts_with("source os")) {
                let from = out.len();
                windows(h, &["Setup", &n], format!("SYSTEM\\Setup\\{n}"), &mut out);
                if out.len() > from && out[..from].iter().any(|o| o.key == out[from].key) {
                    out.pop();
                }
            }
        }
    }
    out
}

/// Clé gravée dans la carte mère du PC où tourne ce programme. `None` : pas de clé ;
/// `Err` : il y en a une, mais il faut être root pour la lire.
pub fn firmware() -> Option<Result<String, String>> {
    const T: &str = "/sys/firmware/acpi/tables/MSDM";
    if !std::path::Path::new(T).exists() {
        return None;
    }
    Some(match std::fs::read(T) {
        Ok(d) => Ok(String::from_utf8_lossy(&d[d.len().saturating_sub(29)..]).into_owned()),
        Err(_) => Err(format!("sudo tail -c 29 {T}")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Inverse de `decode`, pour l'aller-retour.
    fn encode(key: &str) -> [u8; 15] {
        const CHARS: &str = "BCDFGHJKMPQRTVWXY2346789";
        let mut s: String = key.replace('-', "");
        let n = s.find('N');
        if let Some(p) = n {
            s.remove(p);
            s.insert(0, CHARS.as_bytes()[p] as char);
        }
        let mut k = [0u8; 15];
        for c in s.chars() {
            let mut r = CHARS.find(c).unwrap();
            for b in k.iter_mut() {
                r += *b as usize * 24;
                *b = r as u8;
                r >>= 8;
            }
        }
        if n.is_some() {
            k[14] |= 8;
        }
        k
    }

    #[test]
    fn aller_retour() {
        for k in ["VK7JG-NPHTM-C97JM-9MPGT-3V66T", "BCDFG-HJKMP-QRTVW-XY234-6789B", "NBCDF-GHJKM-PQRTV-WXY23-46789", "YTMG3-N6DKC-DKB77-7M9GH-8HVX7"] {
            assert_eq!(decode(&encode(k)).unwrap(), k);
        }
        assert_eq!(decode(&[0; 15]), None);
        assert_eq!(decode(&[1; 14]), None);
    }
}
