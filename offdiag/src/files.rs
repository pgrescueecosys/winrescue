//! Programmes louches dans les dossiers où tout le monde peut écrire (AppData, ProgramData, Public).
//!
//! Beaucoup de logiciels normaux y vivent : être là ne suffit pas. On ne retient que ce qui
//! détonne : posé à la racine, nom de programme Windows, double extension, programme déguisé en
//! image, nom tiré au hasard sans signature. Une signature n'est que constatée, pas vérifiée.

use crate::alert::{Alert, Level, SYSTEM_EXE, canon, file_name, lookalike, random_name, stem, system_place};
use crate::fix::{Fix, Step};
use crate::{Cat, Item, Machine, descend_ci};
use hive::paged::Paged;
use std::path::{Path, PathBuf};

const PROGRAMS: [&str; 4] = [".exe", ".scr", ".pif", ".com"];
const SCRIPTS: [&str; 9] = [".bat", ".cmd", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".ps1"];
/// Fichiers qui ne devraient jamais commencer comme un programme.
const DOCUMENTS: [&str; 14] = [".jpg", ".jpeg", ".png", ".gif", ".bmp", ".ico", ".txt", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".mp3", ".mp4"];
const SKIP: [&str; 7] = ["packages", "windowsapps", "package cache", "windows defender", "node_modules", "offdiag-backup", "programs"];
/// Assez pour un profil très rempli, sans y passer l'heure.
const MAX_FILES: usize = 60_000;

/// Début d'un programme : (est un programme, porte une signature).
fn pe(p: &Path) -> (bool, bool) {
    crate::progress::at(p);
    let Ok(mut f) = Paged::open(p) else { return (false, false) };
    let head = f.at(0, 64).unwrap_or_default();
    if !head.starts_with(b"MZ") || head.len() < 64 {
        return (false, false);
    }
    let at = u32::from_le_bytes([head[60], head[61], head[62], head[63]]) as u64;
    let h = f.at(at, 24 + 240).unwrap_or_default();
    let n = h.len();
    if n < 26 || !h.starts_with(b"PE\0\0") {
        return (true, false);
    }
    // répertoire 4 (certificats) : sa place dépend de 32 ou 64 bits
    let dir = 24 + if h[24..26] == [0x0b, 0x02] { 112 } else { 96 } + 4 * 8;
    (true, n >= dir + 8 && h[dir + 4..dir + 8] != [0; 4])
}

struct Place {
    who: String,
    /// Nom montré : « AppData\Roaming ».
    label: &'static str,
    dir: PathBuf,
    /// Même endroit, vu par Windows.
    win: String,
    depth: usize,
    /// Un programme posé directement ici détonne.
    bare: bool,
}

fn walk(d: &Path, win: &str, depth: usize, level: usize, left: &mut usize, f: &mut dyn FnMut(&Path, &str, usize)) {
    crate::progress::at(d);
    for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
        if *left == 0 {
            return;
        }
        *left -= 1;
        let name = e.file_name().to_string_lossy().into_owned();
        let w = format!("{win}\\{name}");
        // un lien n'est ni suivi, ni examiné
        let Ok(t) = e.file_type() else { continue };
        if t.is_file() {
            f(&e.path(), &w, level);
        } else if t.is_dir() && level < depth {
            // magasins d'applications et d'installeurs : tout y est normal, et très nombreux
            if !SKIP.contains(&name.to_lowercase().as_str()) {
                walk(&e.path(), &w, depth, level + 1, left, f);
            }
        }
    }
}

/// `pe` : lecture du fichier, seulement si la réponse en dépend.
fn judge(win: &str, level: usize, pl: &Place, pe: &dyn Fn() -> (bool, bool)) -> Vec<Alert> {
    let mut a = Vec::new();
    let mut add = |level, why: String| a.push(Alert { level, why });
    let path = canon(win);
    let f = file_name(&path).to_string();
    let ends = |l: &[&str]| l.iter().any(|x| f.ends_with(x));
    let (program, script) = (ends(&PROGRAMS), ends(&SCRIPTS));
    if ends(&DOCUMENTS) {
        // seulement aux premiers niveaux : ouvrir chaque image d'un profil serait trop long
        if level <= 1 && pe().0 {
            add(Level::Strong, "programme déguisé : son extension annonce un document ou une image".into());
        }
        return a;
    }
    if !program && !script {
        return a;
    }
    if (program || script) && DOCUMENTS.iter().any(|x| stem(&f).ends_with(x)) {
        add(Level::Strong, format!("double extension trompeuse : {f}"));
    }
    if program && SYSTEM_EXE.contains(&f.as_str()) && !system_place(&path) {
        add(Level::Strong, format!("porte le nom d'un programme de Windows ({f}) mais n'est pas à sa place"));
    } else if let Some(x) = lookalike(&f).filter(|_| program) {
        add(Level::Strong, format!("nom qui imite {x}"));
    }
    if level == 0 && pl.bare && (program || script) {
        add(Level::Warn, format!("posé directement dans {} : un logiciel normal a son propre dossier", pl.label));
    }
    if program {
        let (is, signed) = pe();
        if is && !signed {
            let parent = path.rsplit('\\').nth(1).unwrap_or("");
            if random_name(stem(&f)) || level > 0 && random_name(parent) {
                add(Level::Warn, "nom d'allure aléatoire, et aucune signature".into());
            }
        }
    }
    a
}

fn report(win: &str, level: usize, pl: &Place, pe: &dyn Fn() -> (bool, bool), file: PathBuf, out: &mut Vec<Item>) {
    let alerts = judge(win, level, pl, pe);
    if alerts.is_empty() {
        return;
    }
    let (program, signed) = pe();
    let mut details = Vec::new();
    if program {
        details.push(("Signature".to_string(), if signed { "présente (non vérifiée)" } else { "aucune" }.to_string()));
    }
    // déjà lancé par une ligne du rapport ?
    let path = canon(win);
    let used = out.iter().filter(|i| i.cat != Cat::Files && i.target.as_ref().is_some_and(|t| canon(t) == path)).map(|i| format!("[{}] {}", i.location, i.name)).collect::<Vec<_>>();
    if !used.is_empty() {
        details.push(("Lancé par".into(), used.join(", ")));
    }
    out.push(Item {
        cat: Cat::Files,
        location: format!("{} · {}", pl.who, pl.label),
        name: win.rsplit('\\').next().unwrap_or("").into(),
        command: win.into(),
        target: Some(win.into()),
        target_ok: Some(true),
        trace: win.get(3..).map(String::from),
        state: if used.is_empty() { "rien ne le lance au démarrage" } else { "lancé au démarrage" }.into(),
        details,
        alerts,
        fix: Fix::new("mettre le fichier en quarantaine", vec![Step::Quarantine(file)]),
        ..Default::default()
    });
}

/// Capture : on n'a que les noms. Ni signature, ni programme déguisé en image.
fn captured(names: &[String], out: &mut Vec<Item>) {
    for n in names {
        let parts: Vec<&str> = n.split('\\').collect();
        let low: Vec<String> = parts.iter().take(5).map(|p| p.to_lowercase()).collect();
        let low: Vec<&str> = low.iter().map(String::as_str).collect();
        let (who, label, skip) = match low[..] {
            ["programdata", ..] => ("Tous", "ProgramData", 1),
            ["users", "public", ..] => ("Tous", "Users\\Public", 2),
            ["perflogs", ..] => ("Tous", "PerfLogs", 1),
            ["users", _, "appdata", "roaming", ..] => (parts[1], "AppData\\Roaming", 4),
            ["users", _, "appdata", "local", ..] => (parts[1], "AppData\\Local", 4),
            ["users", _, "appdata", "locallow", ..] => (parts[1], "AppData\\LocalLow", 4),
            _ => continue,
        };
        let Some(level) = parts.len().checked_sub(skip + 1).filter(|l| *l <= 3) else { continue };
        if parts[skip..parts.len() - 1].iter().any(|d| SKIP.contains(&d.to_lowercase().as_str())) {
            continue;
        }
        let win = format!("C:\\{n}");
        let pl = Place { who: who.into(), label, dir: PathBuf::new(), win: String::new(), depth: 3, bare: true };
        report(&win, level, &pl, &|| (false, false), PathBuf::from(&win), out);
    }
}

pub(crate) fn items(m: &Machine, out: &mut Vec<Item>, gaps: &mut Vec<String>) {
    if let Some(c) = &m.capture {
        return captured(&c.names, out);
    }
    let Some(vol) = &m.st.vol else { return };
    let mut places = Vec::new();
    let mut put = |who: &str, label, base: &Path, parts: &[&str], win: String, depth, bare| {
        if let Some(dir) = descend_ci(base, parts) {
            places.push(Place { who: who.into(), label, dir, win, depth, bare });
        }
    };
    put("Tous", "ProgramData", vol, &["ProgramData"], "C:\\ProgramData".into(), 3, true);
    put("Tous", "Users\\Public", vol, &["Users", "Public"], "C:\\Users\\Public".into(), 2, true);
    put("Tous", "Windows\\Temp", vol, &["Windows", "Temp"], "C:\\Windows\\Temp".into(), 1, false);
    put("Tous", "PerfLogs", vol, &["PerfLogs"], "C:\\PerfLogs".into(), 1, true);
    // par les dossiers, pas par les comptes ouverts : une ruche illisible ne cache rien
    for e in descend_ci(vol, &["Users"]).and_then(|d| std::fs::read_dir(d).ok()).into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.eq_ignore_ascii_case("Public") || !e.file_type().is_ok_and(|t| t.is_dir()) {
            continue;
        }
        let u = format!("C:\\Users\\{name}\\AppData");
        for (label, d) in [("AppData\\Roaming", "Roaming"), ("AppData\\Local", "Local"), ("AppData\\LocalLow", "LocalLow")] {
            put(&name, label, &e.path(), &["AppData", d], format!("{u}\\{d}"), 3, true);
        }
    }
    for pl in &places {
        let mut left = MAX_FILES;
        walk(&pl.dir, &pl.win, pl.depth, 0, &mut left, &mut |p, win, level| {
            report(win, level, pl, &|| pe(p), p.to_path_buf(), out);
        });
        if left == 0 {
            gaps.push(format!("{} de {} : trop de fichiers, examen incomplet", pl.label, pl.who));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signature_reperee() {
        let d = std::env::temp_dir().join(format!("offdiag-pe-{}", std::process::id()));
        let mk = |wide: bool, cert: u32| {
            let mut v = vec![0u8; 1024];
            v[..2].copy_from_slice(b"MZ");
            v[60] = 128;
            v[128..132].copy_from_slice(b"PE\0\0");
            v[152..154].copy_from_slice(if wide { &[0x0b, 0x02] } else { &[0x0b, 0x01] });
            let o = 152 + if wide { 112 } else { 96 } + 36;
            v[o..o + 4].copy_from_slice(&cert.to_le_bytes());
            std::fs::write(&d, v).unwrap();
            pe(&d)
        };
        assert_eq!((mk(true, 0), mk(true, 9), mk(false, 0), mk(false, 9)), ((true, false), (true, true), (true, false), (true, true)));
        std::fs::write(&d, b"PK").unwrap();
        assert_eq!(pe(&d), (false, false));
        let _ = std::fs::remove_file(&d);
    }
}
