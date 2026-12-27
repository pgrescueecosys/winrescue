//! Petits fichiers gardés avec leur contenu : ce que le registre seul ne dit pas. Tâches
//! planifiées, raccourcis des dossiers Démarrage, fichier hosts. Rien de personnel : ni
//! navigateurs, ni documents.

use hive::install::{profiles, volume_root};
use std::path::{Path, PathBuf};

/// Une tâche fait quelques Ko ; au-delà, ce n'en est pas une.
const MAX_SIZE: u64 = 256 * 1024;
const MAX_FILES: usize = 5_000;
const STARTUP: [&str; 5] = ["Microsoft", "Windows", "Start Menu", "Programs", "Startup"];

fn descend(base: &Path, parts: &[&str]) -> Option<PathBuf> {
    parts.iter().try_fold(base.to_path_buf(), |d, p| {
        std::fs::read_dir(d).ok()?.flatten().find(|e| e.file_name().to_string_lossy().eq_ignore_ascii_case(p)).map(|e| e.path())
    })
}

fn walk(d: &Path, depth: usize, keep: &dyn Fn(&str) -> bool, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
        // un lien n'est ni suivi, ni lu
        let Ok(t) = e.file_type() else { continue };
        if t.is_dir() && depth > 0 {
            walk(&e.path(), depth - 1, keep, out);
        } else if t.is_file() && out.len() < MAX_FILES && keep(&e.file_name().to_string_lossy().to_lowercase()) {
            out.push(e.path());
        }
    }
}

/// (chemin depuis la racine du disque, contenu). Vide si `config` n'est pas dans une installation.
pub(crate) fn find(config: &Path) -> Vec<(String, Vec<u8>)> {
    let Some(root) = volume_root(config) else { return Vec::new() };
    let mut files = Vec::new();
    if let Some(d) = descend(&root, &["Windows", "System32", "Tasks"]) {
        walk(&d, 12, &|n| n != "desktop.ini", &mut files);
    }
    files.extend(descend(&root, &["Windows", "System32", "drivers", "etc", "hosts"]));
    let mut starts: Vec<PathBuf> = descend(&root, &["ProgramData"]).into_iter().collect();
    starts.extend(profiles(&root).into_iter().filter_map(|(_, p)| descend(&p, &["AppData", "Roaming"])));
    for d in starts.iter().filter_map(|p| descend(p, &STARTUP)) {
        walk(&d, 1, &|n| n.ends_with(".lnk"), &mut files); // un cran : « AutorunsDisabled »
    }
    files
        .into_iter()
        .filter(|p| std::fs::metadata(p).is_ok_and(|m| m.len() <= MAX_SIZE))
        .filter_map(|p| {
            let rel: Vec<_> = p.strip_prefix(&root).ok()?.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
            Some((rel.join("\\"), hive::paged::read(&p).ok()?))
        })
        .collect()
}
