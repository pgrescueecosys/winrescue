//! Capture regsnap (`.db`) examinée à la place d'un disque : le registre complet, et la liste des
//! fichiers, presque toujours sans leur contenu. Rien n'est écrit, ni dans la base ni ailleurs.

use crate::Machine;
use hive::startup::{SYSTEM_DIRS, Startup, TRY_EXT, Where, expand};
use regsnapdb::{Store, default_excludes};
use std::collections::HashSet;
use std::path::Path;

pub use regsnapdb::read::is_db;

/// Une capture de la base : numéro et description.
#[derive(Clone, Debug, PartialEq)]
pub struct Shot {
    pub id: i64,
    pub label: String,
}

pub struct Capture {
    pub shot: Shot,
    /// Les autres captures de la même base, dans l'ordre.
    pub all: Vec<Shot>,
    pub(crate) disk: Option<hive::diskid::DiskId>,
    files: HashSet<String>,
    has_tasks: bool,
    /// Chemins tels que relevés, pour l'affichage.
    pub(crate) names: Vec<String>,
    roots: Vec<String>,
    /// Tâches, raccourcis du démarrage et hosts, avec leur contenu ; `None` : capture sans.
    pub(crate) texts: Option<Vec<(String, Vec<u8>)>>,
    excludes: Vec<String>,
}

impl Capture {
    /// Fichier de cette tâche ; `None` aussi si la capture n'en a aucune (rien à en conclure).
    pub(crate) fn task_file(&self, name: &str) -> Option<bool> {
        const DIR: &str = "windows\\system32\\tasks\\";
        if !self.has_tasks {
            return None;
        }
        let p = format!("{}{}", &DIR[..DIR.len() - 1], name.to_lowercase());
        Some(self.files.contains(&p) || self.text(&p).is_some())
    }

    /// Contenu gardé d'un fichier, d'après son chemin sans « C:\\ ».
    pub(crate) fn text(&self, path: &str) -> Option<&[u8]> {
        self.texts.iter().flatten().find(|t| t.0.eq_ignore_ascii_case(path)).map(|t| t.1.as_slice())
    }

    /// Ce chemin (sans « C:\\ »), fichier ou dossier, existait-il ? `None` : dossier non relevé.
    pub(crate) fn had(&self, path: &str) -> Option<bool> {
        let p = path.to_lowercase();
        let dir = format!("{p}\\");
        if self.files.contains(&p) || self.files.iter().any(|f| f.starts_with(&dir)) {
            return Some(true);
        }
        self.covers(&p).then_some(false)
    }

    /// regsnap relève-t-il ce dossier ?
    fn covers(&self, path: &str) -> bool {
        !self.files.is_empty()
            && self.roots.iter().any(|r| r.is_empty() || path.starts_with(&format!("{r}\\")))
            && !path.split('\\').any(|p| self.excludes.iter().any(|e| e == p))
    }

    /// Ce fichier existait-il ? `None` : dossier que regsnap ne relève pas.
    /// `profile` : nom du dossier de profil.
    pub(crate) fn check(&self, win: &str, profile: Option<&str>) -> Option<bool> {
        if self.files.is_empty() {
            return None;
        }
        let parts = match expand(win)? {
            Where::Bare(n) => return Some(SYSTEM_DIRS.iter().any(|d| self.files.contains(&format!("{}\\{n}", d.join("\\")).to_lowercase()))),
            Where::Volume(p) => p,
            Where::Profile(p) => ["Users".to_string(), profile?.to_string()].into_iter().chain(p).collect(),
        };
        let path = parts.join("\\").to_lowercase();
        if self.files.contains(&path) || !path.rsplit('\\').next().unwrap_or("").contains('.') && TRY_EXT.iter().any(|e| self.files.contains(&format!("{path}.{e}"))) {
            return Some(true);
        }
        self.covers(&path).then_some(false)
    }
}

fn describe(list: &[regsnapdb::SnapshotInfo], file: &str) -> Vec<Shot> {
    list.iter().map(|i| Shot { id: i.id, label: format!("{} · {}", i.machine, i.describe(file)) }).collect()
}

/// Captures contenues dans une base.
pub fn shots(p: &Path) -> Result<Vec<Shot>, String> {
    let list = Store::open_read(p).and_then(|db| db.list()).map_err(|e| e.to_string())?;
    Ok(describe(&list, &p.file_name().unwrap_or_default().to_string_lossy()))
}

impl Machine {
    /// Capture `snap` de la base, ou la dernière.
    pub fn open_capture(p: &Path, snap: Option<i64>) -> Result<Machine, String> {
        let e = |e: Box<dyn std::error::Error>| e.to_string();
        crate::progress::stage("lecture de la capture");
        crate::progress::at(p);
        let db = Store::open_read(p).map_err(e)?;
        let list = db.list().map_err(e)?;
        let file = p.file_name().unwrap_or_default().to_string_lossy();
        let all = describe(&list, &file);
        let info = match snap {
            Some(n) => list.iter().find(|i| i.id == n).ok_or(format!("pas de capture n° {n} dans {file}"))?,
            None => list.last().ok_or(format!("{file} ne contient aucune capture"))?,
        };
        let soft = db.hive(info.id, "SOFTWARE").map_err(e)?.ok_or("cette capture n'a pas de ruche SOFTWARE")?;
        let system = db.hive(info.id, "SYSTEM").map_err(e)?;
        let mut users = Vec::new();
        for n in info.hives.iter().filter(|n| n.to_uppercase().starts_with("NTUSER:")) {
            if let Some(h) = db.hive(info.id, n).map_err(e)? {
                users.push((n[7..].to_string(), h));
            }
        }
        crate::progress::stage("liste des fichiers de la capture");
        let (roots, names) = db.file_list(info.id).map_err(e)?;
        let texts = db.text_files(info.id).map_err(e)?;
        let capture = Capture {
            shot: all.iter().find(|s| s.id == info.id).cloned().unwrap_or(Shot { id: info.id, label: String::new() }),
            all,
            disk: info.disk.clone(),
            has_tasks: names.iter().chain(texts.iter().flatten().map(|t| &t.0)).any(|n| n.to_lowercase().starts_with("windows\\system32\\tasks\\")),
            files: names.iter().map(|n| n.to_lowercase()).collect(),
            names,
            roots: roots.into_iter().map(|r| r.trim_matches('\\').to_lowercase()).collect(),
            excludes: default_excludes(),
            texts,
        };
        let mut st = Startup::from_hives(p.to_path_buf(), soft, users);
        st.set_folder_files(capture.texts.as_deref().unwrap_or_default());
        Ok(Machine::assemble(st, system, Some(capture)))
    }
}
