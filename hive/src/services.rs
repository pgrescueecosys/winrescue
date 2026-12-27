//! Services et pilotes d'une ruche SYSTEM : liste, et type de démarrage.

use crate::startup::{del_value, get_values, locate, put_value, sz, val};
use crate::{Hive, Value};
use std::collections::HashSet;
use std::path::Path;

#[derive(Clone, Debug)]
pub struct Service {
    pub name: String,
    /// Nom affiché, s'il est écrit en clair (« @machin.dll,-12 » ne l'est pas).
    pub display: String,
    pub description: String,
    pub image: String,
    /// Bibliothèque chargée par svchost.
    pub dll: Option<String>,
    pub driver: bool,
    pub start: Option<u32>,
    pub delayed: bool,
    pub account: String,
    pub depends: Vec<String>,
    /// Fichier qui tourne vraiment, et sa présence (`None` : invérifiable).
    pub target: String,
    pub target_ok: Option<bool>,
    /// Ce fichier est-il dans le dossier de Windows ?
    pub windows: bool,
    /// Pilote accroché à une classe de périphériques (clavier, disque…).
    pub filter: bool,
}

/// Type de démarrage, en clair.
pub fn start_label(start: Option<u32>, delayed: bool) -> &'static str {
    match start {
        Some(0) => "amorçage",
        Some(1) => "système",
        Some(2) if delayed => "auto (différé)",
        Some(2) => "auto",
        Some(3) => "manuel",
        Some(4) => "désactivé",
        _ => "?",
    }
}

fn dword(v: &Value) -> Option<u32> {
    Some(u32::from_le_bytes(v.data.get(..4)?.try_into().ok()?))
}

fn text(v: &[Value], n: &str) -> String {
    val(v, n).map(|v| sz(&v.data)).unwrap_or_default()
}

fn list(v: &[Value], n: &str) -> Vec<String> {
    text(v, n).split('\0').filter(|s| !s.is_empty()).map(String::from).collect()
}

impl Service {
    /// Pourquoi y réfléchir à deux fois avant de le désactiver.
    pub fn risk(&self) -> Option<&'static str> {
        if self.filter {
            Some("accroché à une classe de périphériques (UpperFilters / LowerFilters) : désactivé seul, il peut couper le clavier ou le disque, ou empêcher Windows de démarrer")
        } else if self.driver && self.start == Some(0) {
            Some("chargé dès l'amorçage : le désactiver peut empêcher Windows de démarrer")
        } else if self.driver && self.windows {
            Some("pilote de Windows : le désactiver peut empêcher Windows de démarrer")
        } else {
            None
        }
    }
}

/// Pilotes nommés dans UpperFilters / LowerFilters d'une classe, en minuscules.
fn filters(h: &Hive, ccs: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let base = [ccs, "Control", "Class"];
    let Ok(k) = h.resolve(&base) else { return out };
    for (c, _) in h.subkeys(&k).unwrap_or_default() {
        let v = get_values(h, &[ccs, "Control", "Class", &c]);
        for n in ["UpperFilters", "LowerFilters"] {
            out.extend(list(&v, n).into_iter().map(|s| s.to_lowercase()));
        }
    }
    out
}

/// Chemin tel que l'écrivent les pilotes (« system32\\… », « \\SystemRoot\\… », « \\??\\C:\\… ») → complet.
fn absolute(t: &str) -> String {
    let t = t.strip_prefix("\\??\\").unwrap_or(t);
    let l = t.to_ascii_lowercase();
    if l.starts_with("\\systemroot\\") {
        format!("%SystemRoot%{}", &t["\\systemroot".len()..])
    } else if l.starts_with("system32\\") || l.starts_with("syswow64\\") {
        format!("%SystemRoot%\\{t}")
    } else {
        t.to_string()
    }
}

/// Dans le dossier de Windows ? Un chemin relatif part de là.
fn in_windows(t: &str) -> bool {
    let l = t.to_lowercase();
    let l = l.strip_prefix("\\??\\").unwrap_or(&l);
    l.starts_with("%systemroot%") || l.starts_with("%windir%") || l.starts_with("\\systemroot\\") || l.starts_with("system32\\") || l.starts_with("syswow64\\") || l.get(1..).is_some_and(|x| x.starts_with(":\\windows\\")) || !l.contains(['\\', '/'])
}

/// Tous les services et pilotes. `vol` : racine du disque, pour vérifier les fichiers.
pub fn scan(h: &Hive, ccs: &str, vol: Option<&Path>) -> Vec<Service> {
    let Ok(k) = h.resolve(&[ccs, "Services"]) else { return Vec::new() };
    let filters = filters(h, ccs);
    let mut out = Vec::new();
    for (name, _) in h.subkeys(&k).unwrap_or_default() {
        let v = get_values(h, &[ccs, "Services", &name]);
        let ty = val(&v, "Type").and_then(dword).unwrap_or(0);
        let driver = ty & 0x0B != 0;
        if !driver && ty & 0x30 == 0 {
            continue; // simple réglage, rien à lancer
        }
        let p = get_values(h, &[ccs, "Services", &name, "Parameters"]);
        let dll = val(&p, "ServiceDll").or_else(|| val(&v, "ServiceDll")).map(|x| sz(&x.data)).filter(|s| !s.is_empty());
        let image = text(&v, "ImagePath");
        let target = match &dll {
            Some(d) => d.clone(),
            None if image.is_empty() && driver => format!("C:\\Windows\\System32\\drivers\\{name}.sys"),
            None if image.is_empty() => String::new(),
            None if driver => image.clone(),
            None => crate::startup::command_target(&image).unwrap_or_else(|| image.clone()),
        };
        let clear = |s: String| if s.starts_with('@') { String::new() } else { s };
        out.push(Service {
            display: clear(text(&v, "DisplayName")),
            description: clear(text(&v, "Description")),
            dll,
            driver,
            start: val(&v, "Start").and_then(dword),
            delayed: val(&v, "DelayedAutostart").and_then(dword) == Some(1),
            account: text(&v, "ObjectName"),
            depends: list(&v, "DependOnService"),
            target_ok: vol.filter(|_| !target.is_empty()).and_then(|r| locate(r, &absolute(&target), None)).map(|p| p.is_some()),
            windows: in_windows(&target),
            filter: filters.contains(&name.to_lowercase()),
            target,
            image,
            name,
        });
    }
    out.sort_by_key(|s| s.name.to_lowercase());
    out
}

/// Change le type de démarrage (en mémoire).
pub fn set_start(h: &mut Hive, ccs: &str, name: &str, start: u32, delayed: bool) -> crate::Result<()> {
    let p = [ccs, "Services", name];
    h.resolve(&p)?;
    put_value(h, &p, "Start", crate::reg::REG_DWORD, &start.to_le_bytes())?;
    let was = val(&get_values(h, &p), "DelayedAutostart").and_then(dword) == Some(1);
    if delayed && !was {
        put_value(h, &p, "DelayedAutostart", crate::reg::REG_DWORD, &1u32.to_le_bytes())?;
    } else if !delayed && was && start == 2 {
        // sans effet hors du mode auto : on n'y touche que là
        del_value(h, &p, "DelayedAutostart")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chemins_de_pilotes() {
        assert_eq!(absolute("system32\\DRIVERS\\b.sys"), "%SystemRoot%\\system32\\DRIVERS\\b.sys");
        assert_eq!(absolute("\\SystemRoot\\System32\\a.sys"), "%SystemRoot%\\System32\\a.sys");
        assert_eq!(absolute("\\??\\D:\\x.sys"), "D:\\x.sys");
    }

    #[test]
    fn dossier_de_windows() {
        for ok in ["%SystemRoot%\\system32\\x.dll", "\\SystemRoot\\System32\\drivers\\a.sys", "system32\\DRIVERS\\b.sys", "C:\\Windows\\x.exe", "\\??\\C:\\WINDOWS\\y.sys", "svchost.exe"] {
            assert!(in_windows(ok), "{ok}");
        }
        for no in ["C:\\Program Files\\a.exe", "C:\\WindowsFaux\\a.exe", "\\??\\D:\\x.sys", "é:\\windows\\a"] {
            assert!(!in_windows(no) || no.starts_with('é'), "{no}");
        }
    }
}
