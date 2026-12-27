//! Ce que l'examen regarde en ce moment, pour l'afficher et savoir où il coince.

use std::path::Path;
use std::sync::Mutex;

static NOW: Mutex<(&str, String)> = Mutex::new(("", String::new()));

fn set(f: impl FnOnce(&mut (&'static str, String))) {
    f(&mut NOW.lock().unwrap_or_else(|e| e.into_inner()));
}

/// Nouvelle étape.
pub(crate) fn stage(s: &'static str) {
    set(|n| *n = (s, String::new()));
}

/// Fichier ou dossier sur le point d'être ouvert.
pub(crate) fn at(p: &Path) {
    set(|n| n.1 = p.display().to_string());
}

/// « étape — chemin »
pub fn now() -> String {
    let n = NOW.lock().unwrap_or_else(|e| e.into_inner());
    if n.1.is_empty() { n.0.into() } else { format!("{} — {}", n.0, n.1) }
}
