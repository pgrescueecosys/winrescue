//! Où ranger le dossier de travail (cartes de reprise, journal, fichiers temporaires).
//!
//! Vers une image : à côté d'elle (`archive.img.cloneur/`), il la suit partout. Vers un
//! disque : `/var/tmp/cloneur/<nom>`. Ou là où l'utilisateur le dit. Sur un système
//! live, `/var/tmp` est en mémoire : la reprise serait perdue au redémarrage, d'où
//! [`en_memoire`] pour prévenir.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

const COMMUN: &str = "/var/tmp/cloneur";

fn cartes(d: &Path) -> bool {
    std::fs::read_dir(d).is_ok_and(|d| d.flatten().any(|e| e.path().extension().is_some_and(|x| x == "map")))
}

/// La cible est-elle une image (existante ou à créer), et non un périphérique ?
fn est_image(cible: &Path) -> bool {
    match std::fs::metadata(cible) {
        Ok(m) => m.is_file(),
        Err(_) => !cible.starts_with("/dev"),
    }
}

/// Dossier utilisé quand l'utilisateur n'en a pas choisi.
pub fn par_defaut(cible: &Path, reprise: bool) -> PathBuf {
    let nom = cible.file_name().map(OsString::from).unwrap_or_else(|| "cible".into());
    let commun = Path::new(COMMUN).join(&nom);
    if !est_image(cible) {
        return commun;
    }
    let mut n = nom;
    n.push(".cloneur");
    let a_cote = cible.with_file_name(n);
    // Copie commencée par une version qui rangeait tout dans /var/tmp.
    if reprise && !cartes(&a_cote) && cartes(&commun) {
        return commun;
    }
    a_cote
}

/// Choix fait dans l'interface : un dossier où l'on range un sous-dossier par cible.
pub fn dans(choisi: &Path, cible: &Path) -> PathBuf {
    let mut n = cible.file_name().map(OsString::from).unwrap_or_else(|| "cible".into());
    n.push(".cloneur");
    choisi.join(n)
}

/// Y a-t-il une copie à reprendre dans ce dossier ?
pub fn reprenable(travail: &Path) -> bool {
    cartes(travail)
}

/// Ce chemin est-il en mémoire (système live, tmpfs) ? Perdu au redémarrage, et limité
/// par la mémoire du PC. Un live avec persistance répond « oui » aussi.
pub fn en_memoire(p: &Path) -> bool {
    // Le dossier n'existe pas forcément encore : on remonte à un parent qui existe.
    let abs = if p.is_absolute() { p.to_path_buf() } else { std::env::current_dir().unwrap_or_default().join(p) };
    let Some(reel) = abs.ancestors().find_map(|a| std::fs::canonicalize(a).ok()) else { return false };
    std::fs::read_to_string("/proc/mounts").is_ok_and(|m| en_memoire_selon(&m, &reel))
}

fn en_memoire_selon(mounts: &str, p: &Path) -> bool {
    let mut mieux: Option<(usize, bool)> = None;
    for l in mounts.lines() {
        let c: Vec<&str> = l.split(' ').collect();
        if c.len() < 3 {
            continue;
        }
        let point = c[1].replace("\\040", " ");
        if p.starts_with(&point) && mieux.is_none_or(|(n, _)| point.len() >= n) {
            mieux = Some((point.len(), matches!(c[2], "overlay" | "aufs" | "tmpfs" | "ramfs")));
        }
    }
    mieux.is_some_and(|(_, m)| m)
}

/// Rend à l'utilisateur le dossier de travail (créé par root) et ses fichiers, sauf
/// dans le dossier commun de /var/tmp.
pub fn rendre(travail: &Path) {
    if travail.starts_with(COMMUN) {
        return;
    }
    for e in std::fs::read_dir(travail).into_iter().flatten().flatten() {
        if e.file_type().is_ok_and(|t| t.is_file()) {
            crate::fiche::rendre_a_l_utilisateur(&e.path());
        }
    }
    crate::fiche::rendre_a_l_utilisateur(travail);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cote_de_l_image_ou_dans_var_tmp() {
        let d = tempfile::tempdir().unwrap();
        let img = d.path().join("cle 2014.img");
        assert_eq!(par_defaut(&img, false), d.path().join("cle 2014.img.cloneur"));
        assert_eq!(par_defaut(Path::new("archive.img"), true), Path::new("archive.img.cloneur"));
        assert_eq!(par_defaut(Path::new("/dev/sdz"), false), Path::new("/var/tmp/cloneur/sdz"));
        assert_eq!(dans(Path::new("/media/usb"), Path::new("/dev/sdz")), Path::new("/media/usb/sdz.cloneur"));
    }

    #[test]
    fn systeme_live_reconnu() {
        let live = "/cow / overlay rw 0 0\n/dev/sdb1 /media/u/mon\\040disque ext4 rw 0 0\ntmpfs /tmp tmpfs rw 0 0\n";
        assert!(en_memoire_selon(live, Path::new("/var/tmp")));
        assert!(!en_memoire_selon(live, Path::new("/media/u/mon disque/x")));
        let installe = "/dev/sda2 / ext4 rw 0 0\ntmpfs /tmp tmpfs rw 0 0\n";
        assert!(!en_memoire_selon(installe, Path::new("/var/tmp")));
        assert!(en_memoire_selon(installe, Path::new("/tmp/x")));
    }
}
