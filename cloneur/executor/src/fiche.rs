//! Fiche d'une image disque : `archive.img.cloneur.json`, à côté de l'image.
//!
//! L'image elle-même reste un fichier BRUT (lisible par losetup, QEMU, VirtualBox,
//! dd, photorec…). La fiche ajoute ce que l'image seule ne dit pas : de quel disque
//! elle vient, quand, dans quel état, et surtout **quelles zones étaient illisibles**
//! (mises à zéro : sans la fiche, impossible de distinguer « vide » de « perdu »).
//! Perdre la fiche ne rend pas l'image inutilisable.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

pub const FORMAT: &str = "cloneur-image/1";

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DisqueOrigine {
    pub chemin: String,
    pub modele: String,
    pub serie: String,
    pub octets: u64,
    /// Résumé SMART au moment du sauvetage (« correct », « 12 secteurs réalloués »…).
    pub smart: String,
}

/// Zone illisible, en octets depuis le début de l'image.
#[derive(Debug, Clone, Copy, PartialEq, Serialize, Deserialize)]
pub struct Zone {
    pub debut: u64,
    pub octets: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Fiche {
    pub format: String,
    /// Date de création (UTC, ISO 8601).
    pub creee: String,
    pub logiciel: String,
    pub origine: DisqueOrigine,
    /// Taille de l'image (octets) et taille de secteur.
    pub octets: u64,
    pub secteur: u32,
    /// Zones illisibles sur le disque d'origine, mises à zéro dans l'image.
    pub illisibles: Vec<Zone>,
    /// Déconnexions du disque pendant le sauvetage.
    pub deconnexions: u32,
}

pub fn chemin(image: &Path) -> PathBuf {
    let mut s = image.as_os_str().to_owned();
    s.push(".cloneur.json");
    PathBuf::from(s)
}

pub fn lire(image: &Path) -> Option<Fiche> {
    let t = std::fs::read_to_string(chemin(image)).ok()?;
    serde_json::from_str::<Fiche>(&t).ok().filter(|f| f.format.starts_with("cloneur-image/"))
}

pub fn ecrire(image: &Path, f: &Fiche) -> std::io::Result<PathBuf> {
    let p = chemin(image);
    std::fs::write(&p, serde_json::to_string_pretty(f).unwrap() + "\n")?;
    Ok(p)
}

impl Fiche {
    pub fn total_illisible(&self) -> u64 {
        self.illisibles.iter().map(|z| z.octets).sum()
    }

    /// Octets illisibles par partition (index, octets) selon la disposition de l'image.
    pub fn par_partition(&self, l: &clonecore::DiskLayout) -> Vec<(u32, u64)> {
        let ss = l.sector_size as u64;
        l.partitions
            .iter()
            .filter_map(|p| {
                let (a, b) = (p.start_lba * ss, (p.start_lba + p.sectors) * ss);
                let n: u64 = self.illisibles.iter().map(|z| (z.debut + z.octets).min(b).saturating_sub(z.debut.max(a))).sum();
                (n > 0).then_some((p.index, n))
            })
            .collect()
    }
}

/// Date UTC actuelle au format ISO 8601 (sans dépendance).
pub fn maintenant() -> String {
    let s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let (j, r) = ((s / 86_400) as i64, s % 86_400);
    // Jours depuis 1970 → date civile (algorithme de H. Hinnant).
    let z = j + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z", r / 3600, r / 60 % 60, r % 60)
}

/// Rend le fichier à l'utilisateur qui a lancé l'interface (pkexec) ou sudo,
/// pour qu'une image créée « en root » dans son dossier reste à lui.
#[cfg(not(unix))]
pub fn rendre_a_l_utilisateur(_: &Path) {}

/// Voir ci-dessus.
#[cfg(unix)]
pub fn rendre_a_l_utilisateur(p: &Path) {
    let id = |v: &str| std::env::var(v).ok().and_then(|s| s.parse::<u32>().ok());
    if let Some(uid) = id("PKEXEC_UID").or_else(|| id("SUDO_UID")) {
        let gid = id("SUDO_GID").or_else(|| groupe_principal(uid));
        let _ = std::os::unix::fs::chown(p, Some(uid), gid);
    }
}

#[cfg(unix)]
fn groupe_principal(uid: u32) -> Option<u32> {
    std::fs::read_to_string("/etc/passwd").ok()?.lines().find_map(|l| {
        let c: Vec<&str> = l.split(':').collect();
        (c.len() > 3 && c[2].parse() == Ok(uid)).then(|| c[3].parse().ok()).flatten()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use clonecore::{DiskLayout, FsKind, PartRole, Partition, TableKind, VolumeFlags};

    #[test]
    fn aller_retour_et_zones_par_partition() {
        let t = tempfile::tempdir().unwrap();
        let img = t.path().join("archive.img");
        let f = Fiche {
            format: FORMAT.into(),
            creee: maintenant(),
            octets: 1 << 30,
            secteur: 512,
            illisibles: vec![Zone { debut: 2048 * 512 + 4096, octets: 8192 }, Zone { debut: 900 << 20, octets: 1 << 20 }],
            ..Default::default()
        };
        assert_eq!(ecrire(&img, &f).unwrap(), t.path().join("archive.img.cloneur.json"));
        assert_eq!(lire(&img).unwrap(), f);
        let l = DiskLayout {
            sector_size: 512,
            total_sectors: 2 * 1024 * 1024,
            table: TableKind::Gpt,
            partitions: vec![
                Partition { index: 1, start_lba: 2048, sectors: 204_800, fs: FsKind::Fat, role: PartRole::Esp, used_bytes: None, flags: VolumeFlags::default() },
                Partition { index: 2, start_lba: 206_848, sectors: 1_800_000, fs: FsKind::Ntfs, role: PartRole::WinData, used_bytes: None, flags: VolumeFlags::default() },
            ],
        };
        assert_eq!(f.par_partition(&l), vec![(1, 8192), (2, 1 << 20)]);
        assert_eq!(f.total_illisible(), 8192 + (1 << 20));
    }

    #[test]
    fn date_iso() {
        let d = maintenant();
        assert_eq!(d.len(), 20);
        assert!(d.starts_with("20") && d.ends_with('Z'));
    }
}
