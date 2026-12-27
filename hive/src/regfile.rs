//! Modifications faites hors ligne → fichier `.reg` à importer dans le Windows en marche.
//!
//! Un `.reg` ne vérifie rien : il écrit ce qu'on lui dit, sur n'importe quel PC. On n'y met
//! donc que les différences, jamais une ruche entière, et l'inverse se calcule de même.

use crate::edit::{REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ};
use crate::{DiffKind, Hive, diff, encode_utf16le, utf16le};
use std::collections::BTreeMap;

#[derive(Clone, Debug, PartialEq)]
pub enum Op {
    AddKey,
    /// Supprime la clé et tout ce qu'elle contient.
    DelKey,
    /// Nom, type, données ; nom vide : valeur par défaut.
    Set(String, u32, Vec<u8>),
    Del(String),
}

/// Opérations par clé, dans l'ordre où les écrire.
pub type Ops = Vec<(String, Vec<Op>)>;

/// Où importer une ruche.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Account<'a> {
    /// Session de ce compte (il doit être connecté).
    Sid(&'a str),
    /// Session de celui qui importe.
    Current,
}

fn value(h: &Hive, path: &str, name: &str) -> Option<(u32, Vec<u8>)> {
    let p: Vec<&str> = path.split('\\').filter(|s| !s.is_empty()).collect();
    let nk = h.resolve(&p).ok()?;
    h.values(&nk).ok()?.into_iter().find(|v| v.name == name).map(|v| (v.vtype, v.data))
}

/// Ce qui mène de `old` à `new`.
pub fn ops(old: &Hive, new: &Hive) -> Ops {
    let d = diff(old, new);
    let gone: Vec<&str> = d.iter().filter(|e| e.kind == DiffKind::KeyRemoved).map(|e| e.path.as_str()).collect();
    // une clé retirée emporte ses sous-clés et ses valeurs
    let inside = |p: &str| gone.iter().any(|g| p.len() > g.len() && p.starts_with(g) && p.as_bytes()[g.len()] == b'\\');
    let mut dels: Ops = gone.iter().filter(|p| !inside(p)).map(|p| (p.to_string(), vec![Op::DelKey])).collect();
    let mut keys: BTreeMap<String, Vec<Op>> = BTreeMap::new();
    for e in &d {
        let v = e.value.as_deref().unwrap_or_default();
        let name = if v == "(default)" { String::new() } else { v.to_string() };
        let op = match e.kind {
            DiffKind::KeyRemoved => continue,
            DiffKind::KeyAdded => Op::AddKey,
            DiffKind::ValueRemoved if gone.contains(&e.path.as_str()) || inside(&e.path) => continue,
            DiffKind::ValueRemoved => Op::Del(name),
            DiffKind::ValueAdded | DiffKind::ValueChanged => {
                let Some((t, data)) = value(new, &e.path, v) else { continue };
                Op::Set(name, t, data)
            }
        };
        keys.entry(e.path.clone()).or_default().push(op);
    }
    dels.extend(keys);
    dels
}

/// Emplacement d'une ruche dans un Windows en marche, ou pourquoi un `.reg` n'y peut rien.
/// `hive` : « SOFTWARE », « NTUSER:bob »… ; `ccs` : jeu courant (« ControlSet001 »).
pub fn live(hive: &str, path: &str, ccs: &str, who: Account) -> Result<String, String> {
    let up = hive.to_uppercase();
    let join = |root: &str, p: &str| if p.is_empty() { root.to_string() } else { format!("{root}\\{p}") };
    let kind = up.split(':').next().unwrap_or("");
    Ok(match kind {
        "SOFTWARE" => join("HKEY_LOCAL_MACHINE\\SOFTWARE", path),
        "SYSTEM" => {
            let (first, rest) = path.split_once('\\').unwrap_or((path, ""));
            let first = if first.eq_ignore_ascii_case(ccs) { "CurrentControlSet" } else { first };
            join("HKEY_LOCAL_MACHINE\\SYSTEM", join(first, rest).trim_start_matches('\\'))
        }
        "DEFAULT" => join("HKEY_USERS\\.DEFAULT", path),
        "NTUSER" | "NTUSER.DAT" => match who {
            Account::Sid(s) => join(&format!("HKEY_USERS\\{s}"), path),
            Account::Current => join("HKEY_CURRENT_USER", path),
        },
        "USRCLASS" | "USRCLASS.DAT" => match who {
            Account::Sid(s) => join(&format!("HKEY_USERS\\{s}_Classes"), path),
            Account::Current => join("HKEY_CURRENT_USER\\Software\\Classes", path),
        },
        "SAM" | "SECURITY" => return Err("Windows interdit SAM et SECURITY à regedit : fais-le avec les outils de comptes de Windows".into()),
        _ => return Err("cette ruche n'a pas d'emplacement fixe dans un Windows en marche".into()),
    })
}

/// Jeu de contrôle courant d'une ruche SYSTEM.
pub fn current_set(h: &Hive) -> String {
    let n = h.resolve(&["Select"]).and_then(|k| h.values(&k)).ok().and_then(|v| {
        let d = v.into_iter().find(|v| v.name.eq_ignore_ascii_case("Current"))?.data;
        Some(u32::from_le_bytes(d.get(..4)?.try_into().ok()?))
    });
    format!("ControlSet{:03}", n.unwrap_or(1))
}

fn quoted(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

/// Chaîne que les guillemets d'un `.reg` rendent à l'octet près ; sinon on passe en hexadécimal.
fn plain(d: &[u8]) -> Option<String> {
    let s = utf16le(d);
    let s = s.strip_suffix('\0')?;
    let mut back = encode_utf16le(s);
    back.extend([0, 0]);
    (back == d && !s.chars().any(|c| c.is_control())).then(|| s.to_string())
}

fn data(t: u32, d: &[u8]) -> String {
    match t {
        REG_SZ if plain(d).is_some() => return quoted(&plain(d).unwrap_or_default()),
        REG_DWORD if d.len() == 4 => return format!("dword:{:08x}", u32::from_le_bytes([d[0], d[1], d[2], d[3]])),
        _ => {}
    }
    let mut s = if t == REG_BINARY { "hex:".to_string() } else { format!("hex({t:x}):") };
    for (i, b) in d.iter().enumerate() {
        if i > 0 {
            s.push(',');
            if i % 24 == 0 {
                s.push_str("\\\r\n  ");
            }
        }
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// Contenu du fichier. `keys` : chemins complets (`live`) ; `notes` : lignes de commentaire.
pub fn render(keys: &Ops, notes: &[String]) -> Vec<u8> {
    let mut s = String::from("Windows Registry Editor Version 5.00\r\n\r\n");
    for n in notes {
        s.push_str(&format!("; {}\r\n", n.replace(['\r', '\n'], " ")));
    }
    for (k, ops) in keys {
        if ops.contains(&Op::DelKey) {
            s.push_str(&format!("\r\n[-{k}]\r\n"));
            continue;
        }
        s.push_str(&format!("\r\n[{k}]\r\n"));
        let name = |n: &str| if n.is_empty() { "@".to_string() } else { quoted(n) };
        for o in ops {
            match o {
                Op::Set(n, t, d) => s.push_str(&format!("{}={}\r\n", name(n), data(*t, d))),
                Op::Del(n) => s.push_str(&format!("{}=-\r\n", name(n))),
                Op::AddKey | Op::DelKey => {}
            }
        }
    }
    s.push_str("\r\n");
    let mut out = vec![0xFF, 0xFE];
    out.extend(encode_utf16le(&s));
    out
}

/// Donnée en clair, pour l'affichage.
pub fn show(t: u32, d: &[u8]) -> String {
    match t {
        REG_SZ | REG_EXPAND_SZ => format!("« {} »", utf16le(d).trim_end_matches('\0')),
        REG_MULTI_SZ => format!("« {} »", utf16le(d).trim_end_matches('\0').replace('\0', " | ")),
        REG_DWORD if d.len() == 4 => u32::from_le_bytes([d[0], d[1], d[2], d[3]]).to_string(),
        11 if d.len() == 8 => u64::from_le_bytes(d.try_into().unwrap_or_default()).to_string(),
        _ if d.is_empty() => "vide".into(),
        _ if d.len() > 16 => format!("{} octets", d.len()),
        _ => d.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" "),
    }
}

/// Ce que veulent dire les valeurs qu'on change le plus souvent.
fn meaning(key: &str, name: &str, d: &[u8]) -> Option<&'static str> {
    let k = key.to_lowercase();
    if k.contains("\\explorer\\startupapproved\\") {
        return Some(if d.first()? & 1 == 1 { "désactivé au démarrage" } else { "actif au démarrage" });
    }
    let service = k.rsplit_once('\\').is_some_and(|(up, _)| up.ends_with("\\services"));
    (service && name.eq_ignore_ascii_case("Start") && d.len() == 4).then(|| crate::services::start_label(Some(u32::from_le_bytes([d[0], d[1], d[2], d[3]])), false))
}

/// Une phrase par changement ; `old` : la ruche d'avant.
pub fn explain(keys: &Ops, old: &Hive) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (k, ops) in keys {
        let mut any = false;
        for o in ops {
            let t = match o {
                Op::AddKey => continue,
                Op::DelKey => "clé supprimée, avec son contenu".to_string(),
                Op::Set(n, t, d) => {
                    let was = value(old, k, if n.is_empty() { "(default)" } else { n });
                    let n = if n.is_empty() { "(par défaut)" } else { n };
                    let show = |t: u32, d: &[u8]| match meaning(k, n, d) {
                        Some(m) => format!("{} ({m})", if d.len() > 4 { String::new() } else { show(t, d) }).trim_start().to_string(),
                        None => show(t, d),
                    };
                    match was {
                        Some((a, b)) => format!("{n} : {} → {}", show(a, &b), show(*t, d)),
                        None => format!("{n} : nouvelle valeur {}", show(*t, d)),
                    }
                }
                Op::Del(n) => format!("{} : valeur supprimée", if n.is_empty() { "(par défaut)" } else { n }),
            };
            any = true;
            out.push((k.clone(), t));
        }
        if !any {
            out.push((k.clone(), "clé ajoutée, vide".into()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn emplacements() {
        let l = |h: &str, p: &str| live(h, p, "ControlSet002", Account::Sid("S-1-5-21-1"));
        assert_eq!(l("SYSTEM", "ControlSet002\\Services\\X").unwrap(), "HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\X");
        assert_eq!(l("SYSTEM", "ControlSet001\\X").unwrap(), "HKEY_LOCAL_MACHINE\\SYSTEM\\ControlSet001\\X");
        assert_eq!(l("SYSTEM", "Setup").unwrap(), "HKEY_LOCAL_MACHINE\\SYSTEM\\Setup");
        assert_eq!(l("NTUSER:bob", "Software").unwrap(), "HKEY_USERS\\S-1-5-21-1\\Software");
        assert_eq!(l("USRCLASS:bob", "CLSID").unwrap(), "HKEY_USERS\\S-1-5-21-1_Classes\\CLSID");
        assert_eq!(live("NTUSER.DAT", "Software", "", Account::Current).unwrap(), "HKEY_CURRENT_USER\\Software");
        assert!(l("SAM", "SAM").is_err() && l("COMPONENTS", "x").is_err());
    }

    #[test]
    fn donnees() {
        let sz = |s: &str| encode_utf16le(&format!("{s}\0"));
        assert_eq!(data(REG_SZ, &sz("\"C:\\été\" /x")), "\"\\\"C:\\\\été\\\" /x\"");
        assert_eq!(data(REG_SZ, &sz("a\nb")), "hex(1):61,00,0a,00,62,00,00,00", "saut de ligne");
        assert_eq!(data(REG_SZ, &encode_utf16le("ab")), "hex(1):61,00,62,00", "sans zéro final");
        assert_eq!(data(REG_EXPAND_SZ, &sz("a")), "hex(2):61,00,00,00");
        assert_eq!(data(REG_DWORD, &[4, 0, 0, 0]), "dword:00000004");
        assert_eq!(data(REG_DWORD, &[4]), "hex(4):04");
        assert_eq!(data(REG_BINARY, &[]), "hex:");
    }
}
