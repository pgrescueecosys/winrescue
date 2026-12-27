//! Écrire malgré l'attribut « lecture seule » de Windows.
//!
//! Windows le met sur des dossiers ordinaires (Démarrage, Bureau… : pour lui, il signale
//! un `desktop.ini`, pas une interdiction), et des malwares le posent sur `hosts`. Les pilotes
//! NTFS de Linux peuvent le traduire en « pas de droit d'écriture ». On le lève le temps de
//! l'opération, puis on le remet : l'attribut d'origine est conservé.

use std::fs::{self, Permissions};
use std::io;
use std::path::{Path, PathBuf};

/// Droits à remettre quand la garde est lâchée.
struct Unlock(PathBuf, Permissions);

impl Drop for Unlock {
    fn drop(&mut self) {
        let _ = fs::set_permissions(&self.0, self.1.clone());
    }
}

fn unlock(p: &Path) -> Option<Unlock> {
    let old = fs::metadata(p).ok()?.permissions();
    if !old.readonly() {
        return None;
    }
    #[cfg(unix)]
    let new = {
        use std::os::unix::fs::PermissionsExt;
        Permissions::from_mode(old.mode() | 0o200)
    };
    #[cfg(not(unix))]
    let new = {
        let mut n = old.clone();
        n.set_readonly(false);
        n
    };
    fs::set_permissions(p, new).ok()?;
    Some(Unlock(p.to_path_buf(), old))
}

/// Déplace un fichier (dossier d'arrivée créé au besoin) ; refuse d'en écraser un autre.
pub fn rename(from: &Path, to: &Path) -> io::Result<()> {
    if fs::symlink_metadata(to).is_ok() {
        return Err(io::Error::new(io::ErrorKind::AlreadyExists, format!("{} existe déjà", to.display())));
    }
    let _from = from.parent().and_then(unlock);
    // premier dossier existant au-dessus de l'arrivée : c'est lui qui recevra du nouveau
    let _to = to.ancestors().skip(1).find(|d| d.is_dir()).and_then(unlock);
    if let Some(d) = to.parent() {
        fs::create_dir_all(d)?;
    }
    fs::rename(from, to)
}

/// Exécute `f` sur un fichier existant, attribut « lecture seule » levé.
pub fn with_writable<T>(p: &Path, f: impl FnOnce() -> T) -> T {
    let _g = unlock(p);
    f()
}
