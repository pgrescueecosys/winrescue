//! Composants Windows standard, masqués du rapport par défaut.
//!
//! La liste (`windows.txt`) vient de deux installations saines (Windows 7 et 11) et des
//! ISO de Windows 8 et 10. Une ligne n'est masquée que si son nom ET sa commande complète
//! correspondent, que le fichier visé n'est pas absent, et qu'aucune alerte ne la
//! concerne : une tâche Microsoft dont la commande a été changée reste donc visible.
//! Limite : un fichier système remplacé sur place garde le même chemin.

use crate::alert::{Level, canon, overall};
use crate::{Cat, Item};
use std::collections::HashSet;
use std::sync::OnceLock;

fn is_hex(s: &str) -> bool {
    s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Parties variables d'une machine à l'autre (GUID, SID, versions) remplacées par `*`.
pub(crate) fn generic(s: &str) -> String {
    let mut out = String::new();
    let b: Vec<char> = s.chars().collect();
    let mut i = 0;
    while i < b.len() {
        // {GUID}
        if b[i] == '{' && i + 37 < b.len() && b[i + 37] == '}' {
            out.push_str("{*}");
            i += 38;
            continue;
        }
        // dossier du DriverStore : « basicdisplay.inf_amd64_0861091c1cbe863a », empreinte propre à la build
        if b[i] == '_' && i >= 10 && b[i - 10..i].iter().collect::<String>() == ".inf_amd64" {
            let end = (i + 1..b.len()).find(|&k| !b[k].is_ascii_hexdigit()).unwrap_or(b.len());
            if end == i + 17 {
                out.push_str("_*");
                i = end;
                continue;
            }
        }
        // numéro de campagne ou horodatage : douze chiffres et plus
        if b[i].is_ascii_digit() && (i == 0 || !b[i - 1].is_ascii_digit()) {
            let end = (i..b.len()).find(|&k| !b[k].is_ascii_digit()).unwrap_or(b.len());
            let before = i == 0 || b[i - 1] == '-' || b[i - 1] == '_';
            if before && end - i >= 12 && b.get(end).is_none_or(|c| !c.is_alphanumeric()) {
                out.push('*');
                i = end;
                continue;
            }
        }
        let start = i == 0 || !b[i - 1].is_alphanumeric();
        // SID utilisateur, ou numéro de version (au moins trois nombres)
        if start && (b[i] == 's' || b[i].is_ascii_digit()) {
            let end = (i..b.len()).find(|&k| !(b[k].is_ascii_digit() || b[k] == '.' || b[k] == '-' || (k == i && b[k] == 's'))).unwrap_or(b.len());
            let t: String = b[i..end].iter().collect();
            if t.starts_with("s-1-5-21-") || (b[i].is_ascii_digit() && t.matches('.').count() >= 2) {
                out.push('*');
                i = end;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    out
}

/// Clé de comparaison : catégorie | nom | commande, sans rien de propre à la machine.
pub fn key(i: &Item) -> String {
    let mut name = i.name.to_lowercase();
    // services par utilisateur : « cbdhsvc_3a1f2 »
    if i.cat == Cat::Services {
        if let Some((a, b)) = name.rsplit_once('_') {
            if (4..=8).contains(&b.len()) && is_hex(b) {
                name = a.to_string();
            }
        }
    }
    let cmd: String = canon(&i.command.replace('"', "")).split_whitespace().collect::<Vec<_>>().join(" ");
    // un composant COM non résolu se reconnaît à son CLSID : on le garde tel quel
    if cmd.starts_with('{') || cmd.ends_with("(clsid inconnu)") {
        return format!("{}|{}|{cmd}", i.cat.code(), generic(&name));
    }
    format!("{}|{}|{}", i.cat.code(), generic(&name), generic(cmd.strip_prefix("\\??\\").unwrap_or(&cmd)))
}

fn list() -> &'static HashSet<&'static str> {
    static L: OnceLock<HashSet<&'static str>> = OnceLock::new();
    L.get_or_init(|| include_str!("windows.txt").lines().filter(|l| !l.is_empty() && !l.starts_with('#')).collect())
}

/// Composant que Windows inscrit alors que son fichier n'existe plus (ligne « ~ » de la
/// liste) : l'absence est normale.
pub fn absent_is_normal(i: &Item) -> bool {
    list().contains(format!("~{}", key(i)).as_str())
}

/// Windows a-t-il un élément de ce nom dans cette catégorie, quelle que soit sa commande ?
pub fn known_name(i: &Item) -> bool {
    static N: OnceLock<HashSet<&'static str>> = OnceLock::new();
    let names = N.get_or_init(|| list().iter().filter_map(|l| l.trim_start_matches('~').rsplit_once('|').map(|(a, _)| a)).collect());
    key(i).rsplit_once('|').is_some_and(|(a, _)| names.contains(a))
}

pub fn is_standard(i: &Item) -> bool {
    if overall(&i.alerts).is_some_and(|l| l > Level::Info) {
        return false;
    }
    // reste de Windows, sans commande : rien ne peut se lancer
    if i.cat == Cat::Tasks && i.command == crate::ORPHAN && i.name.to_lowercase().starts_with("\\microsoft\\") {
        return true;
    }
    // capture d'un Windows 7 : le nom est connu, la commande ne l'est pas (dit en tête de rapport)
    if i.cat == Cat::Tasks && i.command == crate::UNREADABLE && i.name.to_lowercase().starts_with("\\microsoft\\") && known_name(i) {
        return true;
    }
    absent_is_normal(i) || i.target_ok != Some(false) && list().contains(key(i).as_str())
}
