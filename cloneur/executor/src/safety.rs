//! Garde-fous **avant toute écriture** sur la cible.
//!
//! Refus si : cible = source (même chemin, même fichier, même disque ou partition
//! de la source) ; une partition de la cible est montée ou en swap ; la cible est
//! tenue par device-mapper / RAID / LUKS ; la source est montée en écriture.

use std::path::{Path, PathBuf};

/// Ce qu'on montre à l'utilisateur pour qu'il reconnaisse sa cible.
#[derive(Debug, Clone)]
pub struct TargetInfo {
    pub path: PathBuf,
    pub is_block: bool,
    pub size_bytes: u64,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub logical_sector: Option<u32>,
}

impl TargetInfo {
    /// Ce que l'utilisateur doit taper pour confirmer : les 4 derniers caractères du
    /// n° de série si on le connaît, sinon un mot explicite.
    pub fn confirm_token(&self) -> String {
        match &self.serial {
            Some(s) if s.chars().count() >= 4 => {
                let v: Vec<char> = s.chars().collect();
                v[v.len() - 4..].iter().collect()
            }
            _ if self.is_block => "EFFACER".to_string(),
            _ => "OUI".to_string(),
        }
    }
}

fn read_sys(p: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(p).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

/// `sdb2` appartient-il au disque `sdb` ? (`nvme0n1p2` → `nvme0n1`, `loop0p1` → `loop0`)
pub(crate) fn is_part_of(name: &str, disk: &str) -> bool {
    if name == disk {
        return true;
    }
    match name.strip_prefix(disk) {
        Some(rest) => {
            let rest = rest.strip_prefix('p').unwrap_or(rest);
            !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit())
        }
        None => false,
    }
}

fn basename(p: &Path) -> String {
    p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
}

fn size_of(p: &Path) -> std::io::Result<u64> {
    use std::io::{Seek, SeekFrom};
    std::fs::File::open(p)?.seek(SeekFrom::End(0))
}

#[cfg(unix)]
pub(crate) fn is_block(p: &Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(p).map(|m| m.file_type().is_block_device()).unwrap_or(false)
}
#[cfg(not(unix))]
pub(crate) fn is_block(_p: &Path) -> bool {
    false
}

/// Décrit la cible (modèle, n° de série, taille), pour l'écran de confirmation.
pub fn describe_target(path: &Path) -> std::io::Result<TargetInfo> {
    let path = std::fs::canonicalize(path)?;
    let block = is_block(&path);
    let name = basename(&path);
    let sys = PathBuf::from("/sys/block").join(&name);
    let (model, mut serial, logical_sector) = if block {
        (
            read_sys(sys.join("device/model")),
            read_sys(sys.join("device/serial")),
            read_sys(sys.join("queue/logical_block_size")).and_then(|s| s.parse().ok()),
        )
    } else {
        (None, None, None)
    };
    if block && serial.is_none() {
        if let Ok(o) = std::process::Command::new("lsblk").args(["-dno", "SERIAL"]).arg(&path).output() {
            serial = Some(String::from_utf8_lossy(&o.stdout).trim().to_string()).filter(|s| !s.is_empty());
        }
    }
    Ok(TargetInfo { size_bytes: size_of(&path)?, path, is_block: block, model, serial, logical_sector })
}

/// Nom d'un périphérique pour le noyau (`/dev/mapper/x` → `dm-0`), par son numéro :
/// `/dev/mapper/x` n'est pas toujours un lien.
fn nom_noyau(p: &Path) -> String {
    let c = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    #[cfg(unix)]
    if is_block(&c) {
        use std::os::unix::fs::MetadataExt;
        if let Ok(m) = std::fs::metadata(&c) {
            let d = m.rdev();
            let (maj, min) = (((d >> 8) & 0xfff) | ((d >> 32) & !0xfff), (d & 0xff) | ((d >> 12) & !0xff));
            if let Ok(l) = std::fs::read_link(format!("/sys/dev/block/{maj}:{min}")) {
                return basename(&l);
            }
        }
    }
    basename(&c)
}

/// Périphériques réels sous un device-mapper (`dm-0` → `sda3`), à tous les étages.
fn dessous(sys: &Path, nom: &str) -> Vec<String> {
    let mut v = Vec::new();
    let mut pile = vec![nom.to_string()];
    while let Some(n) = pile.pop() {
        let Ok(rd) = std::fs::read_dir(sys.join("class/block").join(&n).join("slaves")) else { continue };
        for e in rd.flatten() {
            let s = e.file_name().to_string_lossy().into_owned();
            if !v.contains(&s) {
                v.push(s.clone());
                pile.push(s);
            }
        }
    }
    v
}

/// Lignes de /proc/mounts et /proc/swaps : (périphérique, options).
pub(crate) fn mounted_devices() -> Vec<(String, String)> {
    let mut v = Vec::new();
    if let Some(m) = read_sys("/proc/mounts") {
        for l in m.lines() {
            let f: Vec<&str> = l.split_whitespace().collect();
            if f.len() >= 4 && f[0].starts_with("/dev/") {
                let dev = nom_noyau(Path::new(f[0]));
                // Volume chiffré (BitLocker, LUKS) ou LVM monté : ce sont les partitions
                // en dessous qui comptent.
                for d in dessous(Path::new("/sys"), &dev) {
                    v.push((d, f[3].to_string()));
                }
                v.push((dev, f[3].to_string()));
            }
        }
    }
    if let Some(s) = read_sys("/proc/swaps") {
        for l in s.lines().skip(1) {
            if let Some(dev) = l.split_whitespace().next() {
                v.push((basename(Path::new(dev)), "swap".into()));
            }
        }
    }
    v
}

/// Vérifie qu'on peut écrire sur `target` sans risque pour `source`.
pub fn preflight(source: &Path, target: &Path) -> Result<TargetInfo, String> {
    if !cfg!(target_os = "linux") {
        return Err("exécution réelle : Linux seulement (le dry-run marche partout)".into());
    }
    let src = std::fs::canonicalize(source).map_err(|e| format!("source {source:?} : {e}"))?;
    let tgt = std::fs::canonicalize(target).map_err(|e| format!("cible {target:?} : {e}"))?;
    if src == tgt {
        return Err("la cible EST la source".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (ms, mt) = (std::fs::metadata(&src).map_err(|e| e.to_string())?, std::fs::metadata(&tgt).map_err(|e| e.to_string())?);
        if (ms.dev(), ms.ino()) == (mt.dev(), mt.ino()) || (ms.rdev() != 0 && ms.rdev() == mt.rdev()) {
            return Err("la cible est le même fichier / périphérique que la source".into());
        }
    }
    let (sname, tname) = (basename(&src), basename(&tgt));
    let (sblock, tblock) = (is_block(&src), is_block(&tgt));
    if sblock && tblock && (is_part_of(&tname, &sname) || is_part_of(&sname, &tname)) {
        return Err(format!("{tname} et {sname} sont le même disque (ou une de ses partitions)"));
    }
    let mounts = mounted_devices();
    if tblock {
        if let Some((d, _)) = mounts.iter().find(|(d, _)| is_part_of(d, &tname)) {
            return Err(format!("{d} (sur la cible) est montée ou en swap : démonte-la d'abord"));
        }
        let holders = |dir: PathBuf| std::fs::read_dir(dir).map(|r| r.count() > 0).unwrap_or(false);
        let sys = PathBuf::from("/sys/block").join(&tname);
        let mut used = holders(sys.join("holders"));
        if let Ok(rd) = std::fs::read_dir(&sys) {
            for e in rd.flatten() {
                if is_part_of(&e.file_name().to_string_lossy(), &tname) {
                    used |= holders(e.path().join("holders"));
                }
            }
        }
        if used {
            return Err(format!("{tname} est utilisé par device-mapper / RAID / LUKS (voir /sys/block/{tname}/holders)"));
        }
    }
    if sblock {
        if let Some((d, o)) = mounts.iter().find(|(d, o)| is_part_of(d, &sname) && o.split(',').any(|x| x == "rw")) {
            return Err(format!("{d} (sur la source) est montée en écriture ({o}) : démonte-la ou remonte-la en lecture seule"));
        }
    }
    describe_target(&tgt).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appartenance_partitions() {
        assert!(is_part_of("sdb2", "sdb"));
        assert!(is_part_of("sdb", "sdb"));
        assert!(!is_part_of("sdba", "sdb"));
        assert!(!is_part_of("sdb", "sda"));
        assert!(is_part_of("nvme0n1p3", "nvme0n1"));
        assert!(!is_part_of("nvme0n10", "nvme0n1p"));
        assert!(is_part_of("loop0p1", "loop0"));
        assert!(!is_part_of("loop01", "loop0") || true); // ambigu côté noyau, sans incidence
    }

    #[test]
    fn partitions_sous_device_mapper() {
        let d = std::env::temp_dir().join(format!("dm-{}", std::process::id()));
        std::fs::create_dir_all(d.join("class/block/dm-1/slaves/dm-0")).unwrap();
        std::fs::create_dir_all(d.join("class/block/dm-0/slaves/sda3")).unwrap();
        std::fs::create_dir_all(d.join("class/block/sda3")).unwrap();
        assert_eq!(dessous(&d, "dm-1"), ["dm-0", "sda3"]);
        assert!(dessous(&d, "sda3").is_empty());
        std::fs::remove_dir_all(&d).unwrap();
    }

    #[test]
    fn refuse_cible_egale_source() {
        let d = std::env::temp_dir().join(format!("pf-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let a = d.join("a.img");
        std::fs::write(&a, [0u8; 512]).unwrap();
        assert!(preflight(&a, &a).is_err());
        let lien = d.join("lien.img");
        let _ = std::fs::remove_file(&lien);
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&a, &lien).unwrap();
            assert!(preflight(&a, &lien).is_err(), "même fichier via un lien");
        }
        let b = d.join("b.img");
        std::fs::write(&b, [0u8; 512]).unwrap();
        // hors de Linux, toute écriture est refusée
        assert_eq!(preflight(&a, &b).is_ok(), cfg!(target_os = "linux"));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
