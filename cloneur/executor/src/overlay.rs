//! Overlay **copie-sur-écriture** d'une partition source, pour la rétrécir sans
//! jamais écrire sur la source.
//!
//! - `Dm` (vrais disques, par défaut si disponible) : la partition source est ouverte
//!   **en lecture seule** ; device-mapper `snapshot` redirige toutes les
//!   écritures de ntfsresize / resize2fs vers un fichier COW creux du dossier de
//!   travail. Coût disque : seulement ce que l'outil réécrit.
//! - `Fichier` (repli, et tests) : les blocs utilisés de la partition sont copiés
//!   dans un fichier creux, qu'on rétrécit. Coût disque : l'espace utilisé.
//!
//! Tout est démonté et supprimé à la fin (`Drop`).

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;

/// Mode choisi par l'utilisateur.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OverlayMode {
    /// device-mapper si disponible, sinon fichier.
    Auto,
    Dm,
    Fichier,
}

pub(crate) struct Overlay {
    /// Périphérique à lire : la partition rétrécie.
    pub dev: String,
    loops: Vec<String>,
    dm_name: Option<String>,
    files: Vec<PathBuf>,
    /// Détruite après `drop` ci-dessous, donc une fois le snapshot retiré.
    origine: Option<Portion>,
}

impl Drop for Overlay {
    fn drop(&mut self) {
        if let Some(n) = &self.dm_name {
            retirer_dm(n);
        }
        for l in self.loops.iter().rev() {
            let _ = Command::new("losetup").args(["-d", l]).status();
        }
        for f in &self.files {
            let _ = std::fs::remove_file(f);
        }
    }
}

/// device-mapper est-il utilisable ici ?
pub(crate) fn dm_available() -> bool {
    Path::new("/dev/mapper/control").exists()
        && Command::new("dmsetup").arg("version").output().map(|o| o.status.success()).unwrap_or(false)
}

/// Octets libres dans `dir` (via `df`), si on sait les lire.
pub(crate) fn free_bytes(dir: &Path) -> Option<u64> {
    let o = Command::new("df").args(["--output=avail", "-B1"]).arg(dir).output().ok()?;
    String::from_utf8_lossy(&o.stdout).lines().nth(1)?.trim().parse().ok()
}

fn losetup(args: &[String]) -> Result<String, String> {
    let o = Command::new("losetup").args(args).output().map_err(|e| format!("losetup : {e}"))?;
    if !o.status.success() {
        return Err(format!("losetup {} : {}", args.join(" "), String::from_utf8_lossy(&o.stderr).trim()));
    }
    Ok(String::from_utf8_lossy(&o.stdout).trim().to_string())
}

/// Une zone de la source vue comme un périphérique à part, **en lecture seule**.
///
/// Jamais de loop sur un vrai disque : si le disque quitte le bus, le pilote loop
/// complète les lectures par des zéros SANS erreur, et la copie serait fausse en
/// silence. On prend la partition du noyau (`/dev/sda3`), sinon un `linear` de
/// device-mapper : tous deux rendent une vraie erreur. Loop : fichiers image seulement.
#[derive(Debug)]
pub(crate) struct Portion {
    pub dev: String,
    pub boucle: Option<String>,
    lineaire: Option<String>,
}

fn est_bloc(p: &Path) -> bool {
    crate::safety::is_block(p)
}

/// Partition du noyau qui couvre exactement cette zone du disque (`/dev/sda3`).
fn partition_noyau(sys: &Path, disque: &str, off: u64, size: u64) -> Option<String> {
    let lire = |p: PathBuf| std::fs::read_to_string(p).ok()?.trim().parse::<u64>().ok();
    std::fs::read_dir(sys.join("class/block").join(disque)).ok()?.flatten().find_map(|e| {
        let d = e.path();
        // « start » et « size » : toujours en secteurs de 512 o.
        (lire(d.join("start")) == Some(off / 512) && lire(d.join("size")) == Some(size / 512))
            .then(|| e.file_name().to_string_lossy().into_owned())
    })
}

impl Portion {
    pub(crate) fn ouvrir(source: &Path, off: u64, size: u64, nom: &str) -> Result<Portion, String> {
        let direct = |dev: String| Portion { dev, boucle: None, lineaire: None };
        if !est_bloc(source) {
            let l = losetup(&[
                "--find".into(), "--show".into(), "--read-only".into(),
                "--offset".into(), off.to_string(), "--sizelimit".into(), size.to_string(),
                source.to_string_lossy().into(),
            ])?;
            return Ok(Portion { dev: l.clone(), boucle: Some(l), lineaire: None });
        }
        let reel = std::fs::canonicalize(source).map_err(|e| format!("{} : {e}", source.display()))?;
        if off == 0 && std::io::Seek::seek(&mut File::open(&reel).map_err(|e| e.to_string())?, std::io::SeekFrom::End(0)).ok() == Some(size) {
            return Ok(direct(reel.to_string_lossy().into()));
        }
        let disque = reel.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        if let Some(p) = partition_noyau(Path::new("/sys"), &disque, off, size).map(|p| format!("/dev/{p}")).filter(|p| est_bloc(Path::new(p))) {
            return Ok(direct(p));
        }
        let nom = format!("{nom}-src");
        let table = format!("0 {} linear {} {}", size / 512, reel.display(), off / 512);
        let o = Command::new("dmsetup").args(["create", &nom, "--readonly", "--table", &table]).output()
            .map_err(|e| format!("dmsetup : {e}"))?;
        if !o.status.success() {
            return Err(format!("dmsetup create (lancer en root ?) : {}", String::from_utf8_lossy(&o.stderr).trim()));
        }
        Ok(Portion { dev: format!("/dev/mapper/{nom}"), boucle: None, lineaire: Some(nom) })
    }
}

impl Drop for Portion {
    fn drop(&mut self) {
        if let Some(n) = &self.lineaire {
            retirer_dm(n);
        }
        if let Some(l) = &self.boucle {
            let _ = Command::new("losetup").args(["-d", l]).output();
        }
    }
}

/// Retire un périphérique device-mapper ; différé s'il est encore tenu.
pub(crate) fn retirer_dm(nom: &str) {
    let _ = Command::new("dmsetup").args(["remove", "--retry", "--deferred", nom]).output();
}

impl Overlay {
    /// Overlay device-mapper : source en lecture seule + COW creux.
    pub(crate) fn dm(source: &Path, off: u64, size: u64, workdir: &Path, tag: &str) -> Result<Overlay, String> {
        let mut ov = Overlay { dev: String::new(), loops: vec![], dm_name: None, files: vec![], origine: None };
        let name = format!("cloneur-{}-{tag}", std::process::id());
        // `snapshot` ouvre l'origine en lecture seule : les écritures vont dans le COW.
        let origine = Portion::ouvrir(source, off, size, &name)?;
        let cow = workdir.join(format!("cow-{tag}.img"));
        File::create(&cow).and_then(|f| f.set_len(size)).map_err(|e| format!("COW {}: {e}", cow.display()))?;
        ov.files.push(cow.clone());
        let cow_loop = losetup(&["--find".into(), "--show".into(), cow.to_string_lossy().into()])?;
        ov.loops.push(cow_loop.clone());
        // Secteurs device-mapper : toujours 512 o. N = non persistant, morceaux de 4 Kio.
        let table = format!("0 {} snapshot {} {cow_loop} N 8", size / 512, origine.dev);
        let o = Command::new("dmsetup").args(["create", &name, "--table", &table]).output()
            .map_err(|e| format!("dmsetup : {e}"))?;
        if !o.status.success() {
            return Err(format!("dmsetup create : {}", String::from_utf8_lossy(&o.stderr).trim()));
        }
        ov.origine = Some(origine);
        ov.dm_name = Some(name.clone());
        ov.dev = format!("/dev/mapper/{name}");
        Ok(ov)
    }

    /// Lit-il encore le disque source (device-mapper) ?
    pub(crate) fn sur_source(&self) -> bool {
        self.origine.is_some()
    }

    /// Overlay fichier : le fichier creux est déjà rempli par l'appelant ; on l'attache.
    pub(crate) fn fichier(path: PathBuf) -> Result<Overlay, String> {
        let mut ov = Overlay { dev: String::new(), loops: vec![], dm_name: None, files: vec![path.clone()], origine: None };
        let l = losetup(&["--find".into(), "--show".into(), path.to_string_lossy().into()])?;
        ov.loops.push(l.clone());
        ov.dev = l;
        Ok(ov)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partition_du_noyau_par_position() {
        let d = tempfile::tempdir().unwrap();
        for (n, s, t) in [("sda1", 2048, 100), ("sda3", 4096, 500)] {
            let p = d.path().join("class/block/sda").join(n);
            std::fs::create_dir_all(&p).unwrap();
            std::fs::write(p.join("start"), format!("{s}\n")).unwrap();
            std::fs::write(p.join("size"), format!("{t}\n")).unwrap();
        }
        assert_eq!(partition_noyau(d.path(), "sda", 4096 * 512, 500 * 512).as_deref(), Some("sda3"));
        // Même début mais autre taille (table relue de travers) : on n'y touche pas.
        assert_eq!(partition_noyau(d.path(), "sda", 4096 * 512, 499 * 512), None);
    }
}
