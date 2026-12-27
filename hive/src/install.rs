//! Repérage des ruches d'une installation Windows montée (offline).
//!
//! Partagé par les outils qui ont besoin des ruches utilisateur en plus de
//! `System32\config`. Recherche insensible à la casse : sous Linux, un volume
//! NTFS monté peut distinguer `NTUSER.DAT` et `ntuser.dat`.

use std::path::{Path, PathBuf};

/// Ruche utilisateur trouvée sur le disque.
#[derive(Debug, Clone, PartialEq)]
pub struct UserHive {
    /// Nom logique stable : `NTUSER:<profil>` ou `USRCLASS:<profil>`.
    pub name: String,
    pub path: PathBuf,
}

pub(crate) fn child(dir: &Path, name: &str) -> Option<PathBuf> {
    let direct = dir.join(name);
    if direct.exists() {
        return Some(direct);
    }
    std::fs::read_dir(dir).ok()?.flatten()
        .find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(name))
        .map(|e| e.path())
}

pub(crate) fn descend(base: &Path, parts: &[&str]) -> Option<PathBuf> {
    parts.iter().try_fold(base.to_path_buf(), |p, n| child(&p, n))
}

/// Le fichier commence-t-il par la signature d'une ruche (`regf`) ?
pub fn is_regf(p: &Path) -> bool {
    use std::io::Read;
    let mut b = [0u8; 4];
    std::fs::File::open(p).and_then(|mut f| f.read_exact(&mut b)).is_ok() && &b == b"regf"
}

/// Dossier contenant des ruches système (SYSTEM, SOFTWARE ou SAM) ?
pub fn is_config_dir(p: &Path) -> bool {
    ["SYSTEM", "SOFTWARE", "SAM"].iter().any(|n| child(p, n).is_some_and(|f| is_regf(&f)))
}

/// Retrouve le dossier `config` à partir d'un dossier désigné « à peu près » :
/// lui-même, `System32`, `Windows`, la racine du volume, ou un sous-dossier
/// de `config` (TxR, systemprofile…). Rend les sélecteurs de dossier tolérants.
pub fn find_config(p: &Path) -> Option<PathBuf> {
    if is_config_dir(p) {
        return Some(p.to_path_buf());
    }
    let below: [&[&str]; 3] = [&["config"], &["System32", "config"], &["Windows", "System32", "config"]];
    below
        .iter()
        .filter_map(|rel| descend(p, rel))
        .chain(p.ancestors().skip(1).take(3).map(Path::to_path_buf))
        .find(|c| is_config_dir(c))
        // dernier recours : un parent qui est la racine du volume (ex. on a pointé Users)
        .or_else(|| {
            p.ancestors()
                .skip(1)
                .take(2)
                .filter_map(|a| descend(a, &["Windows", "System32", "config"]))
                .find(|c| is_config_dir(c))
        })
}

/// Racine de la partition Windows à partir de `…/Windows/System32/config`.
/// `None` si le dossier n'est pas rangé ainsi (ruches copiées à part).
pub fn volume_root(config: &Path) -> Option<PathBuf> {
    let up = |n: usize| config.ancestors().nth(n);
    let is = |n: usize, want: &str| {
        up(n).and_then(|p| p.file_name()).is_some_and(|f| f.to_string_lossy().eq_ignore_ascii_case(want))
    };
    if is(0, "config") && is(1, "system32") && is(2, "windows") {
        up(3).map(Path::to_path_buf)
    } else {
        None
    }
}

/// Dossiers de profils réels (hors `Default`, `Public`… et hors jonctions).
pub fn profiles(root: &Path) -> Vec<(String, PathBuf)> {
    const SKIP: [&str; 6] = ["default", "default user", "defaultaccount", "public", "all users", "wdagutilityaccount"];
    let mut v = Vec::new();
    if let Some(rd) = child(root, "Users").and_then(|u| std::fs::read_dir(u).ok()) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if e.file_type().is_ok_and(|t| t.is_dir()) && !SKIP.contains(&n.to_lowercase().as_str()) {
                v.push((n, e.path()));
            }
        }
    }
    v.sort();
    v
}

/// `NTUSER.DAT` et `UsrClass.dat` de chaque profil.
pub fn user_hives(root: &Path) -> Vec<UserHive> {
    let mut v = Vec::new();
    for (user, dir) in profiles(root) {
        if let Some(path) = descend(&dir, &["NTUSER.DAT"]) {
            v.push(UserHive { name: format!("NTUSER:{user}"), path });
        }
        if let Some(path) = descend(&dir, &["AppData", "Local", "Microsoft", "Windows", "UsrClass.dat"]) {
            v.push(UserHive { name: format!("USRCLASS:{user}"), path });
        }
    }
    v
}

/// Profils autour d'un dossier `config` : ceux de l'installation si elle est complète,
/// sinon les dossiers voisins de `config` qui contiennent un NTUSER.DAT (ruches copiées
/// à part, ex. `brut/11/config` + `brut/11/eleven/NTUSER.DAT`).
pub fn profiles_for(config: &Path) -> Vec<(String, PathBuf)> {
    if let Some(root) = volume_root(config) {
        return profiles(&root);
    }
    let Some(parent) = config.parent() else { return Vec::new() };
    let mut v: Vec<(String, PathBuf)> = std::fs::read_dir(parent)
        .map(|rd| {
            rd.flatten()
                .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()) && e.path() != config)
                .filter(|e| child(&e.path(), "NTUSER.DAT").is_some_and(|f| is_regf(&f)))
                .map(|e| (e.file_name().to_string_lossy().to_string(), e.path()))
                .collect()
        })
        .unwrap_or_default();
    v.sort();
    v
}

/// Ruches utilisateur autour d'un dossier `config` (voir `profiles_for`). UsrClass.dat est
/// cherché à sa place habituelle ou, pour une copie à part, à côté de NTUSER.DAT.
pub fn user_hives_for(config: &Path) -> Vec<UserHive> {
    let mut v = Vec::new();
    for (user, dir) in profiles_for(config) {
        if let Some(path) = descend(&dir, &["NTUSER.DAT"]) {
            v.push(UserHive { name: format!("NTUSER:{user}"), path });
        }
        let uc = descend(&dir, &["AppData", "Local", "Microsoft", "Windows", "UsrClass.dat"])
            .or_else(|| descend(&dir, &["UsrClass.dat"]));
        if let Some(path) = uc {
            v.push(UserHive { name: format!("USRCLASS:{user}"), path });
        }
    }
    v
}
