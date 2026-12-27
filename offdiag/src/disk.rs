//! Le disque lui-même : fichiers visés, infos de version, Windows montés.

use crate::{descend_ci, Item};
use hive::startup::locate;
use std::path::{Path, PathBuf};

/// Racine du volume et profils, pour retrouver les fichiers visés.
#[derive(Clone, Debug, Default)]
pub struct Disk {
    pub vol: Option<PathBuf>,
    /// (nom du compte, dossier de profil)
    pub profiles: Vec<(String, PathBuf)>,
}

/// Ce qu'un fichier dit de lui-même.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct FileInfo {
    pub path: PathBuf,
    pub size: u64,
    /// Dernière modification (secondes Unix).
    pub modified: Option<i64>,
    /// Ressource de version (éditeur, description, version) : déclaratif, falsifiable.
    pub version: Vec<(&'static str, String)>,
}

impl Disk {
    /// Fichier visé par une ligne. Un chemin de profil n'est résolu que s'il désigne un
    /// seul compte (celui nommé dans la ligne, sinon le seul chez qui le fichier existe).
    pub fn file_of(&self, i: &Item) -> Option<PathBuf> {
        let (vol, t) = (self.vol.as_ref()?, i.target.as_deref()?);
        if i.target_ok != Some(true) {
            return None;
        }
        if let Some(f) = locate(vol, t, None).flatten() {
            return Some(f);
        }
        let loc = i.location.to_lowercase();
        let hits: Vec<(&String, PathBuf)> =
            self.profiles.iter().filter_map(|(n, p)| Some((n, locate(vol, t, Some(p)).flatten()?))).collect();
        let named: Vec<&(&String, PathBuf)> = hits.iter().filter(|(n, _)| loc.contains(&n.to_lowercase())).collect();
        match (named.as_slice(), hits.as_slice()) {
            ([one], _) => Some(one.1.clone()),
            (_, [one]) => Some(one.1.clone()),
            _ => None,
        }
    }
}

/// Au-delà, on ne lit pas les ressources du programme pour y chercher sa version.
const MAX_READ: usize = 32 * 1024 * 1024;

/// Section `.rsrc` d'un programme : icônes, textes et version. Lire le reste ne sert à rien.
fn resources(p: &Path) -> Option<Vec<u8>> {
    let mut f = hive::paged::Paged::open(p).ok()?;
    let u = |d: &[u8], o: usize| d.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    let head = f.at(0, 64).ok().filter(|h| h.starts_with(b"MZ"))?;
    let at = u(&head, 60)?;
    let pe = f.at(at as u64, 24).ok().filter(|h| h.len() == 24 && h.starts_with(b"PE\0\0"))?;
    let (count, opt) = (u(&pe, 4)? >> 16, u(&pe, 20)? & 0xFFFF);
    let table = f.at((at + 24 + opt) as u64, count.min(96) * 40).ok()?;
    let s = table.chunks_exact(40).find(|s| s.starts_with(b".rsrc\0"))?;
    let (size, from) = (u(s, 16)?, u(s, 20)?);
    f.at(from as u64, size.min(MAX_READ)).ok()
}

pub fn file_info(p: &Path) -> Option<FileInfo> {
    let md = std::fs::metadata(p).ok()?;
    let modified = md
        .modified()
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs() as i64);
    let version = if md.is_file() { resources(p).map(|d| version_strings(&d)).unwrap_or_default() } else { Vec::new() };
    Some(FileInfo { path: p.to_path_buf(), size: md.len(), modified, version })
}

/// Champs texte de VS_VERSION_INFO, dans les ressources d'un exécutable Windows.
fn version_strings(d: &[u8]) -> Vec<(&'static str, String)> {
    let u16s = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
    // le bloc commence par « StringFileInfo » ; inutile de chercher ailleurs
    let Some(start) = find(d, &u16s("StringFileInfo")) else { return Vec::new() };
    let zone = &d[start..d.len().min(start + 16 * 1024)];
    let mut out = Vec::new();
    for (key, label) in [("CompanyName", "éditeur"), ("FileDescription", "description"), ("FileVersion", "version"), ("OriginalFilename", "nom d'origine")] {
        let mut k = u16s(key);
        k.extend([0, 0]);
        let Some(o) = find(zone, &k) else { continue };
        // en-tête String : longueur, taille de la valeur, type (3 × u16) avant la clé
        let vlen = o.checked_sub(4).map(|x| u16::from_le_bytes([zone[x], zone[x + 1]]) as usize).unwrap_or(0);
        if vlen == 0 {
            continue; // champ vide : ne pas lire le suivant à sa place
        }
        // valeur alignée sur 4 octets : des zéros de bourrage après la clé
        let mut c = zone[o + k.len()..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).skip_while(|&c| c == 0);
        let txt: Vec<u16> = c.by_ref().take(vlen.min(256)).take_while(|&c| c != 0).collect();
        let txt = String::from_utf16_lossy(&txt).trim().to_string();
        if !txt.is_empty() {
            out.push((label, txt));
        }
    }
    out
}

fn find(d: &[u8], pat: &[u8]) -> Option<usize> {
    let first = *pat.first()?;
    let mut o = 0;
    while let Some(n) = d.get(o..)?.iter().position(|&b| b == first) {
        o += n;
        if d[o..].starts_with(pat) {
            return Some(o);
        }
        o += 1;
    }
    None
}

/// Volumes montés qui contiennent un Windows (celui qui tourne est exclu).
pub fn mounted_windows() -> Vec<PathBuf> {
    let has = |p: &Path| descend_ci(p, &["Windows", "System32", "config"]).is_some();
    #[cfg(windows)]
    let roots: Vec<PathBuf> = {
        let sys = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into()).to_uppercase();
        ('A'..='Z').map(|c| format!("{c}:")).filter(|d| *d != sys).map(|d| PathBuf::from(d + "\\")).collect()
    };
    // macOS monte tout dans /Volumes
    #[cfg(target_os = "macos")]
    let roots: Vec<PathBuf> = std::fs::read_dir("/Volumes").map(|d| d.flatten().map(|e| e.path()).collect()).unwrap_or_default();
    #[cfg(not(any(windows, target_os = "macos")))]
    let roots: Vec<PathBuf> = mount_points(&std::fs::read_to_string("/proc/mounts").unwrap_or_default());
    let mut v: Vec<PathBuf> = roots.into_iter().filter(|p| has(p)).collect();
    v.sort();
    v.dedup();
    v
}

/// Points de montage de vrais systèmes de fichiers (`/proc/mounts`, espaces en `\040`).
#[cfg_attr(any(windows, target_os = "macos"), allow(dead_code))]
fn mount_points(mounts: &str) -> Vec<PathBuf> {
    const PSEUDO: [&str; 14] = [
        "proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "cgroup", "cgroup2", "securityfs", "debugfs", "tracefs", "mqueue", "squashfs", "autofs",
        "binfmt_misc",
    ];
    mounts
        .lines()
        .filter_map(|l| {
            let mut f = l.split(' ');
            let (_, dir, fs) = (f.next()?, f.next()?, f.next()?);
            (!PSEUDO.contains(&fs)).then(|| {
                PathBuf::from(dir.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\"))
            })
        })
        .collect()
}

/// Date UTC lisible (`AAAA-MM-JJ HH:MM UTC`).
pub fn fmt_unix(secs: i64) -> String {
    let (days, rem) = (secs.div_euclid(86400), secs.rem_euclid(86400));
    let z = days + 719468;
    let (era, doe) = (z.div_euclid(146097), z.rem_euclid(146097));
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{:02} {:02}:{:02} UTC", doy - (153 * mp + 2) / 5 + 1, rem / 3600, rem % 3600 / 60)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn montages() {
        let m = "proc /proc proc rw 0 0\n/dev/sdb2 /media/lubu/Disque\\040C fuseblk rw 0 0\n/dev/sda1 / ext4 rw 0 0\n";
        assert_eq!(mount_points(m), [PathBuf::from("/media/lubu/Disque C"), PathBuf::from("/")]);
    }

    #[test]
    fn version_dans_les_ressources() {
        let mut v = vec![0u8; 512];
        let mut put = |o: usize, d: &[u8]| v[o..o + d.len()].copy_from_slice(d);
        put(0, b"MZ");
        put(60, &128u32.to_le_bytes());
        put(128, b"PE\0\0");
        put(134, &1u16.to_le_bytes()); // une section
        put(148, &16u16.to_le_bytes()); // en-tête optionnel de 16 octets
        put(168, b".rsrc\0");
        let w = |s: &str| -> Vec<u8> { s.encode_utf16().flat_map(u16::to_le_bytes).collect() };
        let mut r = vec![0u8; 5000]; // au-delà d'une page
        r.extend(w("StringFileInfo"));
        r.extend([0, 0]);
        r.extend([0, 0, 5, 0, 1, 0]);
        r.extend(w("CompanyName\0"));
        r.extend(w("Acme\0"));
        r.extend([0; 8]);
        v[168 + 16..168 + 20].copy_from_slice(&(r.len() as u32).to_le_bytes());
        v[168 + 20..168 + 24].copy_from_slice(&512u32.to_le_bytes());
        v.extend(r);
        let p = std::env::temp_dir().join(format!("offdiag-rsrc-{}", std::process::id()));
        std::fs::write(&p, v).unwrap();
        assert_eq!(file_info(&p).unwrap().version, [("éditeur", "Acme".to_string())]);
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn dates() {
        assert_eq!(fmt_unix(0), "1970-01-01 00:00 UTC");
        assert_eq!(fmt_unix(1_709_210_096), "2024-02-29 12:34 UTC");
    }

    #[test]
    fn version() {
        let mut d = b"MZ....".to_vec();
        let mut put = |s: &str| d.extend(s.encode_utf16().flat_map(u16::to_le_bytes));
        put("StringFileInfo\0");
        put("\u{0}\u{0}\u{1}CompanyName\0\0"); // champ vide
        put("\u{0}\u{6}\u{1}FileDescription\0\0Outil\0");
        assert_eq!(version_strings(&d), [("description", "Outil".to_string())]);
        assert!(version_strings(b"#!/bin/sh").is_empty());
    }
}
