//! Programmes lancés au démarrage d'un Windows offline (façon WhatInStartup / Autoruns).
//!
//! Sources : clés Run / RunOnce / Policies\Explorer\Run de SOFTWARE (+ WOW6432Node)
//! et de chaque NTUSER.DAT, dossiers « Démarrage » (commun + par profil), Winlogon
//! (Shell / Userinit, modifiables mais jamais désactivables), et ce que msconfig de
//! Windows 7 a mis de côté (lecture seule).
//!
//! Désactivation, comme Windows lui-même :
//! - Windows 8+ : valeur `Explorer\StartupApproved\{Run,Run32,StartupFolder}` (octet 03),
//!   celle qu'écrit le Gestionnaire des tâches ; l'entrée d'origine reste en place.
//! - Windows 7, RunOnce, Policies : la valeur part dans la sous-clé `AutorunsDisabled`
//!   (convention d'Autoruns), le fichier dans un sous-dossier `AutorunsDisabled`.
//!
//! Tout se fait en mémoire ; `save()` écrit les ruches modifiées (reseal + .bak) puis
//! effectue les déplacements de fichiers en attente.

use crate::edit::{REG_BINARY, REG_EXPAND_SZ, REG_SZ};
use crate::install::{child, descend, find_config, is_regf, user_hives_for, volume_root};
use crate::records::{encode_utf16le, utf16le};
use crate::Hive;
use std::path::{Path, PathBuf};

pub const DISABLED_SUB: &str = "AutorunsDisabled";

/// Une ruche ouverte par le module (SOFTWARE en 0, puis un NTUSER par profil).
pub struct Slot {
    pub label: String,
    pub path: PathBuf,
    pub hive: Hive,
    pub dirty: bool,
    /// Dossier du profil (pour les ruches utilisateur).
    pub profile: Option<PathBuf>,
    /// Date du fichier à l'ouverture : on refuse d'écraser une ruche modifiée entre-temps.
    pub mtime: Option<std::time::SystemTime>,
    /// SID du profil (d'après ProfileList de SOFTWARE), s'il est connu.
    pub sid: Option<String>,
    /// Profil modèle `Default` : copié dans chaque nouveau profil à la 1re connexion.
    pub template: bool,
}

fn mtime(p: &Path) -> Option<std::time::SystemTime> {
    std::fs::metadata(p).and_then(|m| m.modified()).ok()
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Kind {
    Run,
    RunOnce,
    Policies,
    Winlogon,
    Folder,
    MsConfig,
    /// Commande lancée une fois par compte, à sa première ouverture de session.
    ActiveSetup,
    /// Valeurs `Load` et `Run` héritées de Windows 3, par utilisateur.
    LoadRun,
}

/// Emplacement de registre surveillé.
struct Loc {
    user: bool,
    key: &'static [&'static str],
    label: &'static str,
    kind: Kind,
    /// Sous-clé de StartupApproved qui la gouverne (Windows 8+).
    approved: Option<&'static str>,
}

const CV: [&str; 3] = ["Microsoft", "Windows", "CurrentVersion"];

const LOCS: &[Loc] = &[
    Loc { user: false, key: &["Microsoft", "Windows", "CurrentVersion", "Run"], label: "Run", kind: Kind::Run, approved: Some("Run") },
    Loc { user: false, key: &["WOW6432Node", "Microsoft", "Windows", "CurrentVersion", "Run"], label: "Run (32 bits)", kind: Kind::Run, approved: Some("Run32") },
    Loc { user: false, key: &["Microsoft", "Windows", "CurrentVersion", "RunOnce"], label: "RunOnce", kind: Kind::RunOnce, approved: None },
    Loc { user: false, key: &["WOW6432Node", "Microsoft", "Windows", "CurrentVersion", "RunOnce"], label: "RunOnce (32 bits)", kind: Kind::RunOnce, approved: None },
    Loc { user: false, key: &["Microsoft", "Windows", "CurrentVersion", "Policies", "Explorer", "Run"], label: "Policies Run", kind: Kind::Policies, approved: None },
    Loc { user: true, key: &["Software", "Microsoft", "Windows", "CurrentVersion", "Run"], label: "Run", kind: Kind::Run, approved: Some("Run") },
    Loc { user: true, key: &["Software", "Microsoft", "Windows", "CurrentVersion", "RunOnce"], label: "RunOnce", kind: Kind::RunOnce, approved: None },
    Loc { user: true, key: &["Software", "Microsoft", "Windows", "CurrentVersion", "Policies", "Explorer", "Run"], label: "Policies Run", kind: Kind::Policies, approved: None },
];

const WINLOGON: [&str; 4] = ["Microsoft", "Windows NT", "CurrentVersion", "Winlogon"];
const WINLOGON_VALUES: [&str; 2] = ["Shell", "Userinit"];
/// Rarement présentes : seulement si elles ne sont pas vides.
const WINLOGON_RARE: [&str; 4] = ["Taskman", "AppSetup", "GinaDLL", "System"];
const LOAD_RUN: [&str; 5] = ["Software", "Microsoft", "Windows NT", "CurrentVersion", "Windows"];

fn active_setup(wow: bool) -> Vec<&'static str> {
    join(&[if wow { "WOW6432Node" } else { "" }], &["Microsoft", "Active Setup", "Installed Components"])
}

const STARTUP_DIR: [&str; 6] = ["Microsoft", "Windows", "Start Menu", "Programs", "Startup", ""];

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum DisabledBy {
    /// StartupApproved (Gestionnaire des tâches, Windows 8+).
    Approved,
    /// Rangé dans AutorunsDisabled (clé ou dossier).
    Moved,
    /// Mis de côté par msconfig (Windows 7) — lecture seule.
    MsConfig,
    /// Active Setup : `IsInstalled` à 0.
    NotInstalled,
}

#[derive(Clone, Debug)]
pub enum Place {
    /// `loc` = index dans LOCS ; `in_sub` = valeur rangée dans AutorunsDisabled.
    Reg { loc: usize, in_sub: bool },
    Winlogon,
    /// `file` = emplacement actuel (éventuellement dans AutorunsDisabled ou en attente).
    Folder { dir: PathBuf, file: PathBuf },
    MsConfig { sub: String },
    ActiveSetup { wow: bool, id: String },
    LoadRun,
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub slot: usize,
    pub place: Place,
    pub kind: Kind,
    /// « HKLM Run », « eleven RunOnce », « Démarrage (commun) »…
    pub location: String,
    pub name: String,
    pub command: String,
    pub vtype: u32,
    pub enabled: bool,
    pub disabled_by: Option<DisabledBy>,
    /// Désactivé depuis (secondes Unix), si Windows l'a noté.
    pub since: Option<i64>,
    /// Exécutable visé, chemin Windows (ou cible du raccourci).
    pub target: Option<String>,
    /// Fichier trouvé sur le volume ? `None` = pas vérifiable (pas de volume, autre lecteur…).
    pub target_ok: Option<bool>,
}

impl Entry {
    pub fn can_toggle(&self) -> bool {
        !matches!(self.kind, Kind::Winlogon | Kind::MsConfig | Kind::LoadRun)
    }
    pub fn can_delete(&self) -> bool {
        matches!(self.place, Place::Reg { .. })
    }
    pub fn can_edit(&self) -> bool {
        matches!(self.place, Place::Reg { .. } | Place::Winlogon | Place::LoadRun)
    }
    pub fn how(&self) -> &'static str {
        match self.disabled_by {
            None => "",
            Some(DisabledBy::Approved) => "désactivé via StartupApproved (comme le Gestionnaire des tâches)",
            Some(DisabledBy::Moved) => "désactivé : rangé dans AutorunsDisabled",
            Some(DisabledBy::MsConfig) => "désactivé par msconfig (Windows 7) — lecture seule",
            Some(DisabledBy::NotInstalled) => "inactif : IsInstalled à 0, Windows ignore cette commande",
        }
    }
}

pub struct Startup {
    pub config: PathBuf,
    pub vol: Option<PathBuf>,
    pub slots: Vec<Slot>,
    /// « Windows 11 Pro (build 26100) »
    pub windows: String,
    /// Windows 8 ou plus : StartupApproved disponible.
    pub modern: bool,
    /// Déplacements de fichiers en attente (de, vers).
    pub moves: Vec<(PathBuf, PathBuf)>,
    /// ProfileList de SOFTWARE : (SID, ProfileImagePath).
    pub profile_list: Vec<(String, String)>,
    /// Fichiers des dossiers Démarrage tenus en mémoire, au lieu du disque (capture regsnap).
    mem: Vec<(PathBuf, Vec<u8>)>,
}

fn now_filetime() -> u64 {
    let s = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    (s + 11_644_473_600) * 10_000_000
}

pub(crate) fn sz(data: &[u8]) -> String {
    utf16le(data).trim_end_matches('\0').to_string()
}

pub(crate) fn val<'a>(vals: &'a [crate::Value], name: &str) -> Option<&'a crate::Value> {
    vals.iter().find(|v| v.name.eq_ignore_ascii_case(name))
}

pub(crate) fn get_values(h: &Hive, path: &[&str]) -> Vec<crate::Value> {
    h.resolve(path).and_then(|nk| h.values(&nk)).unwrap_or_default()
}

fn join<'a>(base: &[&'a str], more: &[&'a str]) -> Vec<&'a str> {
    base.iter().chain(more.iter()).copied().filter(|s| !s.is_empty()).collect()
}

/// Crée la chaîne de clés manquantes.
fn ensure_key(h: &mut Hive, path: &[&str]) -> crate::Result<()> {
    for i in 0..path.len() {
        if h.resolve(&path[..=i]).is_err() {
            let parent = h.resolve(&path[..i])?;
            h.add_subkey(&parent, path[i])?;
        }
    }
    Ok(())
}

/// Écrit (crée ou remplace) une valeur.
pub(crate) fn put_value(h: &mut Hive, path: &[&str], name: &str, vtype: u32, data: &[u8]) -> crate::Result<()> {
    ensure_key(h, path)?;
    let nk = h.resolve(path)?;
    let existing = h.values(&nk)?.into_iter().find(|v| v.name.eq_ignore_ascii_case(name));
    match existing {
        Some(v) => h.set_value_raw(&nk, &v.name, vtype, data),
        None => h.add_value(&nk, name, vtype, data),
    }
}

pub(crate) fn del_value(h: &mut Hive, path: &[&str], name: &str) -> crate::Result<bool> {
    let Ok(nk) = h.resolve(path) else { return Ok(false) };
    let Some(v) = h.values(&nk)?.into_iter().find(|v| v.name.eq_ignore_ascii_case(name)) else {
        return Ok(false);
    };
    h.delete_value(&nk, &v.name)?;
    Ok(true)
}

/// Commande → exécutable visé (chemin tel qu'écrit).
pub fn command_target(cmd: &str) -> Option<String> {
    let c = cmd.trim();
    if let Some(rest) = c.strip_prefix('"') {
        return rest.split('"').next().filter(|s| !s.is_empty()).map(str::to_string);
    }
    const EXT: [&str; 10] = [".exe", ".com", ".bat", ".cmd", ".lnk", ".dll", ".vbs", ".js", ".ps1", ".scr"];
    let toks: Vec<&str> = c.split(' ').collect();
    for i in 0..toks.len() {
        let cand = toks[..=i].join(" ");
        let low = cand.to_ascii_lowercase();
        if EXT.iter().any(|e| low.ends_with(e)) {
            return Some(cand);
        }
    }
    toks.first().filter(|s| !s.is_empty()).map(|s| s.to_string())
}

/// Où mène un chemin Windows, avant de regarder le disque.
#[derive(Debug, Clone, PartialEq)]
pub enum Where {
    /// Nom seul (« svchost.exe ») : à chercher dans les dossiers système.
    Bare(String),
    /// Dossiers depuis la racine de C:.
    Volume(Vec<String>),
    /// Dossiers depuis le profil du compte.
    Profile(Vec<String>),
}

/// Dossiers où Windows cherche un nom seul.
pub const SYSTEM_DIRS: [&[&str]; 3] = [&["Windows", "System32"], &["Windows"], &["Windows", "SysWOW64"]];
/// « …\\ehome\\mcupdate » : sans extension, Windows essaie celles-ci.
pub const TRY_EXT: [&str; 4] = ["exe", "com", "bat", "cmd"];

/// Variables d'environnement, « . » et « .. » résolus. `None` : pas vérifiable.
pub fn expand(win_path: &str) -> Option<Where> {
    let mut p = win_path.trim().replace('/', "\\");
    // variables d'environnement courantes
    let low = p.to_ascii_lowercase();
    let vars: [(&str, &str); 9] = [
        ("%systemroot%", "C:\\Windows"),
        ("%windir%", "C:\\Windows"),
        ("%programfiles%", "C:\\Program Files"),
        ("%programfiles(x86)%", "C:\\Program Files (x86)"),
        ("%programdata%", "C:\\ProgramData"),
        ("%systemdrive%", "C:"),
        ("%userprofile%", "\u{1}"),
        ("%appdata%", "\u{1}\\AppData\\Roaming"),
        ("%localappdata%", "\u{1}\\AppData\\Local"),
    ];
    for (v, rep) in vars {
        if low.starts_with(v) {
            p = format!("{rep}{}", &p[v.len()..]);
            break;
        }
    }
    let (profile, rel) = if let Some(r) = p.strip_prefix('\u{1}') {
        (true, r.to_string())
    } else if p.len() >= 2 && p.as_bytes()[1] == b':' {
        if !p[..1].eq_ignore_ascii_case("c") {
            return None; // autre lecteur : invérifiable
        }
        (false, p[2..].to_string())
    } else if p.contains('%') {
        return None;
    } else if !p.contains('\\') {
        return Some(Where::Bare(if p.contains('.') { p } else { format!("{p}.exe") }));
    } else {
        return None;
    };
    // « . » et « .. » résolus avant la descente (ex. %LOCALAPPDATA%\..\Roaming\…)
    let mut parts: Vec<String> = Vec::new();
    for seg in rel.split('\\').filter(|s| !s.is_empty() && *s != ".") {
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg.into());
        }
    }
    Some(if profile { Where::Profile(parts) } else { Where::Volume(parts) })
}

/// Chemin Windows → fichier sur le volume monté. `None` : pas vérifiable.
pub fn locate(vol: &Path, win_path: &str, profile: Option<&Path>) -> Option<Option<PathBuf>> {
    let (base, parts) = match expand(win_path)? {
        Where::Bare(name) => return Some(SYSTEM_DIRS.iter().find_map(|d| descend(vol, d).and_then(|dd| child(&dd, &name)))),
        Where::Volume(p) => (vol, p),
        Where::Profile(p) => (profile?, p),
    };
    let parts: Vec<&str> = parts.iter().map(String::as_str).collect();
    if let Some(f) = descend(base, &parts) {
        return Some(Some(f));
    }
    if let Some((last, dirs)) = parts.split_last().filter(|(l, _)| !l.contains('.')) {
        if let Some(d) = descend(base, dirs) {
            return Some(TRY_EXT.iter().find_map(|ext| child(&d, &format!("{last}.{ext}"))));
        }
    }
    Some(None)
}

/// Chemin reconstruit depuis une liste d'éléments shell (volume + entrées fichier).
fn idlist_path(ids: &[u8]) -> Option<String> {
    let mut o = 0;
    let mut parts: Vec<String> = Vec::new();
    while o + 2 <= ids.len() {
        let n = u16::from_le_bytes([ids[o], ids[o + 1]]) as usize;
        if n == 0 || o + n > ids.len() {
            break;
        }
        let it = &ids[o..o + n];
        let ty = it.get(2).copied().unwrap_or(0);
        if ty & 0x70 == 0x20 {
            // volume : « C:\ »
            let s: String = it[3..].iter().take_while(|&&b| b != 0).map(|&b| b as char).collect();
            parts.clear();
            parts.push(s.trim_end_matches('\\').to_string());
        } else if ty & 0x70 == 0x30 && it.len() > 14 {
            let short: String = it[14..].iter().take_while(|&&b| b != 0).map(|&b| b as char).collect();
            parts.push(long_name(it, &short).unwrap_or(short));
        }
        o += n;
    }
    (!parts.is_empty()).then(|| parts.join("\\"))
}

/// Nom long d'une entrée fichier (bloc d'extension 0xBEEF0004, emplacement selon version).
fn long_name(it: &[u8], short: &str) -> Option<String> {
    let sig = it.windows(4).position(|w| w == [0x04, 0x00, 0xEF, 0xBE])?;
    let blk = sig.checked_sub(4)?;
    let first = short.chars().next()?.to_ascii_uppercase();
    for off in [18usize, 38, 42, 46, 0x1C, 0x22] {
        let st = blk + off;
        let mut chars = Vec::new();
        let mut i = st;
        while i + 1 < it.len() {
            let c = u16::from_le_bytes([it[i], it[i + 1]]);
            if c == 0 {
                break;
            }
            chars.push(c);
            i += 2;
        }
        let s = String::from_utf16(&chars).ok()?;
        if !s.is_empty() && i + 1 < it.len() && !s.chars().any(char::is_control)
            && s.chars().next().is_some_and(|c| c.to_ascii_uppercase() == first)
        {
            return Some(s);
        }
    }
    None
}

/// Lit un raccourci .lnk : (cible, arguments). Format MS-SHLLINK, champs utiles seulement.
pub fn read_lnk(data: &[u8]) -> Option<(String, String)> {
    let u16at = |o: usize| data.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]) as usize);
    let u32at = |o: usize| data.get(o..o + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    if u32at(0)? != 0x4C {
        return None;
    }
    let flags = u32at(0x14)?;
    let unicode = flags & 0x80 != 0;
    let mut o = 0x4C;
    let mut target = String::new();
    if flags & 0x01 != 0 {
        let n = u16at(o)?;
        target = idlist_path(data.get(o + 2..o + 2 + n)?).unwrap_or_default();
        o += 2 + n; // LinkTargetIDList
    }
    if flags & 0x02 != 0 {
        let li = o;
        let size = u32at(li)?;
        let hsize = u32at(li + 4)?;
        let liflags = u32at(li + 8)?;
        if liflags & 1 != 0 {
            target.clear(); // LinkInfo prime sur l'IDList
            let lbp = if hsize >= 0x24 {
                let uo = u32at(li + 0x1C)?;
                let end = (li + uo..data.len().min(li + size)).step_by(2).find(|&i| u16at(i) == Some(0))?;
                utf16le(&data[li + uo..end])
            } else {
                let ao = u32at(li + 0x10)?;
                let s = &data[li + ao..];
                let end = s.iter().position(|&b| b == 0)?;
                s[..end].iter().map(|&b| b as char).collect()
            };
            target = lbp;
            // suffixe commun (cible réseau ou chemin éclaté)
            let so = u32at(li + 0x18)?;
            if so != 0 {
                let s = &data[li + so..];
                let end = s.iter().position(|&b| b == 0).unwrap_or(0);
                let suffix: String = s[..end].iter().map(|&b| b as char).collect();
                if !suffix.is_empty() {
                    target = format!("{target}{suffix}");
                }
            }
        }
        o = li + size;
    }
    // StringData : NAME, RELATIVE_PATH, WORKING_DIR, ARGUMENTS, ICON
    let mut strings = Vec::new();
    for bit in [0x04, 0x08, 0x10, 0x20, 0x40] {
        if flags & bit != 0 {
            let n = u16at(o)?;
            o += 2;
            let s = if unicode {
                let b = data.get(o..o + 2 * n)?;
                o += 2 * n;
                utf16le(b)
            } else {
                let b = data.get(o..o + n)?;
                o += n;
                b.iter().map(|&c| c as char).collect()
            };
            strings.push((bit, s));
        }
    }
    let get = |b| strings.iter().find(|(x, _)| *x == b).map(|(_, s)| s.clone());
    if target.is_empty() {
        target = get(0x08).unwrap_or_default(); // chemin relatif en dernier recours
    }
    Some((target, get(0x20).unwrap_or_default()))
}

/// ProfileList : (dossier de profil en minuscules, SID), puis (SID, chemin complet).
#[allow(clippy::type_complexity)]
fn profiles(hive: &Hive) -> (Vec<(String, String)>, Vec<(String, String)>) {
    // ProfileList : dossier de profil (nom, minuscules) → SID
    let mut sids: Vec<(String, String)> = Vec::new();
    let mut profile_list: Vec<(String, String)> = Vec::new();
    let pl = ["Microsoft", "Windows NT", "CurrentVersion", "ProfileList"];
    if let Ok(k) = hive.resolve(&pl) {
        for (sid, off) in hive.subkeys(&k).unwrap_or_default() {
            let Ok(nk) = hive.read_nk(off) else { continue };
            let vals = hive.values(&nk).unwrap_or_default();
            if let Some(v) = val(&vals, "ProfileImagePath") {
                let p = sz(&v.data);
                let dir = p.rsplit(['\\', '/']).next().unwrap_or("").to_lowercase();
                profile_list.push((sid.clone(), p));
                sids.push((dir, sid));
            }
        }
    }
    (sids, profile_list)
}

/// (« Windows 11 Pro (build 26100) », 26100)
fn version(h: &Hive) -> (String, u32) {
    let cv = get_values(h, &["Microsoft", "Windows NT", "CurrentVersion"]);
    let s = |n: &str| val(&cv, n).map(|v| sz(&v.data)).unwrap_or_default();
    let build_s = if s("CurrentBuildNumber").is_empty() { s("CurrentBuild") } else { s("CurrentBuildNumber") };
    let build: u32 = build_s.parse().unwrap_or(0);
    let mut product = s("ProductName");
    if build >= 22000 {
        product = product.replace("Windows 10", "Windows 11"); // ProductName reste « 10 » sur 11
    }
    let disp = s("DisplayVersion");
    let windows = format!(
        "{} {}(build {})",
        if product.is_empty() { "Windows ?" } else { &product },
        if disp.is_empty() { String::new() } else { format!("{disp} ") },
        if build_s.is_empty() { "?" } else { &build_s }
    );
    (windows, build)
}

impl Startup {
    /// Ouvre l'installation à partir de n'importe quel dossier qui y mène (config, System32,
    /// Windows, racine du volume…).
    pub fn open(p: &Path) -> Result<Self, String> {
        let config = find_config(p).ok_or_else(|| format!("aucun dossier config de Windows trouvé dans ou autour de {}", p.display()))?;
        let soft = child(&config, "SOFTWARE").filter(|f| is_regf(f)).ok_or("pas de ruche SOFTWARE dans le dossier config")?;
        let hive = Hive::load(&soft).map_err(|e| format!("SOFTWARE : {e}"))?;
        let vol = volume_root(&config);
        let (sids, profile_list) = profiles(&hive);
        let sid_of = |dir: &Path| {
            let n = dir.file_name()?.to_string_lossy().to_lowercase();
            sids.iter().find(|(d, _)| *d == n).map(|(_, s)| s.clone())
        };
        let mut slots = vec![Slot {
            label: "HKLM".into(),
            mtime: mtime(&soft),
            path: soft,
            hive,
            dirty: false,
            profile: None,
            sid: None,
            template: false,
        }];
        {
            let mut found = user_hives_for(&config);
            // modèle Default (installation complète seulement)
            if let Some(d) = vol.as_ref().and_then(|v| descend(v, &["Users", "Default", "NTUSER.DAT"])) {
                found.push(crate::install::UserHive { name: "NTUSER:Default".into(), path: d });
            }
            for uh in found {
                let Some(prof) = uh.name.strip_prefix("NTUSER:") else { continue };
                match Hive::load(&uh.path) {
                    Ok(h) => slots.push(Slot {
                        label: prof.to_string(),
                        sid: uh.path.parent().and_then(sid_of),
                        template: prof == "Default",
                        profile: uh.path.parent().map(Path::to_path_buf),
                        mtime: mtime(&uh.path),
                        path: uh.path,
                        hive: h,
                        dirty: false,
                    }),
                    Err(e) => eprintln!("{} : {e}", uh.path.display()),
                }
            }
        }
        let (windows, build) = version(&slots[0].hive);
        Ok(Startup { config, vol, slots, windows, modern: build >= 9200, moves: Vec::new(), profile_list, mem: Vec::new() })
    }

    /// Ruches déjà en mémoire, sans disque (capture regsnap). `users` : (nom du profil, ruche).
    /// `config` sert seulement de nom. Les profils ne mènent nulle part, exprès : ouvrir une
    /// capture sur un Windows en marche ne doit pas en lire les fichiers.
    pub fn from_hives(config: PathBuf, software: Hive, users: Vec<(String, Hive)>) -> Self {
        let (sids, profile_list) = profiles(&software);
        let slot = |label: String, hive: Hive, profile: Option<PathBuf>, sid: Option<String>| Slot {
            label,
            path: config.clone(),
            hive,
            dirty: false,
            profile,
            mtime: None,
            sid,
            template: false,
        };
        let mut slots = vec![slot("HKLM".into(), software, None, None)];
        for (name, h) in users {
            let sid = sids.iter().find(|(d, _)| *d == name.to_lowercase()).map(|(_, s)| s.clone());
            // « \0 » : aucun système de fichiers n'accepte ce chemin
            slots.push(slot(name.clone(), h, Some(PathBuf::from("\0").join(name)), sid));
        }
        let (windows, build) = version(&slots[0].hive);
        Startup { config, vol: None, slots, windows, modern: build >= 9200, moves: Vec::new(), profile_list, mem: Vec::new() }
    }

    /// Raccourcis des dossiers Démarrage, donnés avec leur contenu : (chemin Windows sans « C:\\ »,
    /// données). Les autres chemins sont ignorés.
    pub fn set_folder_files(&mut self, files: &[(String, Vec<u8>)]) {
        let dir = STARTUP_DIR[..5].join("\\").to_lowercase();
        for (path, data) in files {
            let parts: Vec<&str> = path.split('\\').collect();
            let low = path.to_lowercase();
            let (base, skip) = if low.starts_with(&format!("programdata\\{dir}\\")) {
                (Path::new("\0").join("ProgramData"), 6)
            } else {
                let Some(s) = self.slots.iter().skip(1).find(|s| low.starts_with(&format!("users\\{}\\appdata\\roaming\\{dir}\\", s.label.to_lowercase()))) else { continue };
                (s.profile.clone().unwrap_or_default().join("AppData/Roaming"), 9)
            };
            let mut p = base.join(STARTUP_DIR[..5].join("/"));
            for x in &parts[skip..] {
                p.push(if x.eq_ignore_ascii_case(DISABLED_SUB) { DISABLED_SUB } else { x });
            }
            self.mem.push((p, data.clone()));
        }
    }

    /// Profil (index de ruche) d'un compte de la SAM : par RID dans le SID, sinon par nom.
    pub fn slot_for_account(&self, rid: u32, name: &str) -> Option<usize> {
        let suffix = format!("-{rid}");
        self.slots
            .iter()
            .position(|s| !s.template && s.sid.as_deref().is_some_and(|x| x.starts_with("S-1-5-21-") && x.ends_with(&suffix)))
            .filter(|&i| i > 0)
            .or_else(|| self.slots.iter().skip(1).position(|s| !s.template && s.label.eq_ignore_ascii_case(name)).map(|i| i + 1))
    }

    /// Profil déclaré dans ProfileList pour ce RID (chemin Windows), même si absent du disque.
    pub fn declared_profile(&self, rid: u32) -> Option<&str> {
        let suffix = format!("-{rid}");
        self.profile_list
            .iter()
            .find(|(sid, _)| sid.starts_with("S-1-5-21-") && sid.ends_with(&suffix))
            .map(|(_, p)| p.as_str())
    }

    /// Index du profil modèle Default, s'il est présent.
    pub fn template_slot(&self) -> Option<usize> {
        self.slots.iter().position(|s| s.template)
    }

    pub fn dirty_count(&self) -> usize {
        self.slots.iter().filter(|s| s.dirty).count() + self.moves.len()
    }

    fn approved_path(&self, slot: usize, sub: &'static str) -> Vec<&'static str> {
        let base: &[&str] = if slot == 0 { &[] } else { &["Software"] };
        let mut v: Vec<&str> = base.to_vec();
        v.extend(CV);
        v.extend(["Explorer", "StartupApproved", sub]);
        v
    }

    /// État StartupApproved : Some(true) = désactivé.
    fn approved_off(&self, slot: usize, sub: &'static str, name: &str) -> bool {
        let vals = get_values(&self.slots[slot].hive, &self.approved_path(slot, sub));
        val(&vals, name).and_then(|v| v.data.first()).is_some_and(|b| b & 1 == 1)
    }

    /// Date de désactivation, notée après l'octet d'état.
    fn approved_since(&self, slot: usize, sub: &'static str, name: &str) -> Option<i64> {
        let vals = get_values(&self.slots[slot].hive, &self.approved_path(slot, sub));
        let t = u64::from_le_bytes(val(&vals, name)?.data.get(4..12)?.try_into().ok()?);
        (t > 0).then(|| (t / 10_000_000) as i64 - 11_644_473_600)
    }

    /// `scan`, plus les emplacements rares que `offdiag` range et corrige à sa façon : Active Setup,
    /// `Load`/`Run`, valeurs Winlogon peu courantes.
    pub fn scan_all(&self) -> Vec<Entry> {
        let mut out = self.scan();
        let mut push = |slot: usize, place: Place, kind: Kind, location: String, name: String, v: &crate::Value, off: Option<DisabledBy>| {
            let command = sz(&v.data);
            if command.trim().is_empty() {
                return;
            }
            let target = command_target(&command);
            out.push(Entry { slot, place, kind, location, name, target_ok: self.check(slot, target.as_deref()), target, command, vtype: v.vtype, enabled: off.is_none(), disabled_by: off, since: None });
        };
        let soft = &self.slots[0].hive;
        for n in WINLOGON_RARE {
            if let Some(v) = val(&get_values(soft, &WINLOGON), n) {
                push(0, Place::Winlogon, Kind::Winlogon, "HKLM Winlogon".into(), v.name.clone(), v, None);
            }
        }
        for wow in [false, true] {
            let Ok(k) = soft.resolve(&active_setup(wow)) else { continue };
            for (id, _) in soft.subkeys(&k).unwrap_or_default() {
                let v = get_values(soft, &join(&active_setup(wow), &[&id]));
                let Some(stub) = val(&v, "StubPath") else { continue };
                let name = val(&v, "(default)").map(|x| sz(&x.data)).filter(|x| !x.is_empty()).unwrap_or(id.clone());
                let off = val(&v, "IsInstalled").and_then(|x| Some(u32::from_le_bytes(x.data.get(..4)?.try_into().ok()?))) == Some(0);
                let label = if wow { "Active Setup (32 bits)" } else { "Active Setup" };
                push(0, Place::ActiveSetup { wow, id }, Kind::ActiveSetup, label.into(), name, stub, off.then_some(DisabledBy::NotInstalled));
            }
        }
        for (i, s) in self.slots.iter().enumerate().skip(1) {
            let vals = get_values(&s.hive, &LOAD_RUN);
            for n in ["Load", "Run"] {
                if let Some(v) = val(&vals, n) {
                    push(i, Place::LoadRun, Kind::LoadRun, format!("{} Windows\\{n}", s.label), n.into(), v, None);
                }
            }
        }
        out
    }

    /// Valeurs de registre qui portent une entrée : la sienne, puis sa trace StartupApproved.
    pub fn values_of(&self, e: &Entry) -> Vec<(Vec<&'static str>, String)> {
        let mut out: Vec<(Vec<&'static str>, String)> = Vec::new();
        let sub = match &e.place {
            Place::Reg { loc, in_sub } => {
                let loc = &LOCS[*loc];
                out.push((if *in_sub { join(loc.key, &[DISABLED_SUB]) } else { loc.key.to_vec() }, e.name.clone()));
                loc.approved
            }
            Place::Winlogon => {
                out.push((if e.slot == 0 { WINLOGON.to_vec() } else { join(&["Software"], &WINLOGON) }, e.name.clone()));
                None
            }
            Place::Folder { .. } => Some("StartupFolder"),
            Place::MsConfig { .. } | Place::ActiveSetup { .. } => None,
            Place::LoadRun => {
                out.push((LOAD_RUN.to_vec(), e.name.clone()));
                None
            }
        };
        if let Some(a) = sub {
            let p = self.approved_path(e.slot, a);
            if val(&get_values(&self.slots[e.slot].hive, &p), &e.name).is_some() {
                out.push((p, e.name.clone()));
            }
        }
        out
    }

    fn check(&self, slot: usize, cmd_target: Option<&str>) -> Option<bool> {
        let vol = self.vol.as_ref()?;
        locate(vol, cmd_target?, self.slots[slot].profile.as_deref()).map(|r| r.is_some())
    }

    fn startup_dirs(&self) -> Vec<(usize, String, PathBuf)> {
        let mut out = Vec::new();
        let parts = &STARTUP_DIR[..5];
        if let Some(vol) = &self.vol {
            let common = descend(vol, &["ProgramData"]).and_then(|p| descend(&p, parts)).unwrap_or_else(|| {
                vol.join("ProgramData").join(parts.join("/"))
            });
            out.push((0, "Démarrage (commun)".to_string(), common));
        }
        if !self.mem.is_empty() {
            out.push((0, "Démarrage (commun)".to_string(), Path::new("\0").join("ProgramData").join(parts.join("/"))));
            for (i, p) in self.slots.iter().enumerate().skip(1).filter_map(|(i, s)| Some((i, s.profile.as_ref()?))) {
                out.push((i, format!("{} Démarrage", self.slots[i].label), p.join("AppData/Roaming").join(parts.join("/"))));
            }
            return out;
        }
        for (i, s) in self.slots.iter().enumerate().skip(1) {
            if let Some(prof) = &s.profile {
                if let Some(d) = descend(prof, &["AppData", "Roaming"]).and_then(|p| descend(&p, parts)) {
                    out.push((i, format!("{} Démarrage", s.label), d));
                }
            }
        }
        out
    }

    /// Liste virtuelle d'un dossier : contenu réel corrigé des déplacements en attente.
    fn list_dir(&self, dir: &Path) -> Vec<PathBuf> {
        if !self.mem.is_empty() {
            return self.mem.iter().map(|f| f.0.clone()).filter(|p| p.parent() == Some(dir)).collect();
        }
        let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
            .map(|rd| rd.flatten().map(|e| e.path()).filter(|p| p.is_file()).collect())
            .unwrap_or_default();
        v.retain(|p| !self.moves.iter().any(|(from, _)| from == p));
        for (_, to) in &self.moves {
            if to.parent() == Some(dir) && !v.contains(to) {
                v.push(to.clone());
            }
        }
        v.retain(|p| !p.file_name().is_some_and(|n| n.eq_ignore_ascii_case("desktop.ini")));
        v.sort();
        v
    }

    pub fn scan(&self) -> Vec<Entry> {
        let mut out = Vec::new();
        for (si, slot) in self.slots.iter().enumerate() {
            let h = &slot.hive;
            let who = if si == 0 { "HKLM".to_string() } else { slot.label.clone() };
            for (li, loc) in LOCS.iter().enumerate() {
                if loc.user != (si != 0) {
                    continue;
                }
                for in_sub in [false, true] {
                    let path: Vec<&str> = if in_sub { join(loc.key, &[DISABLED_SUB]) } else { loc.key.to_vec() };
                    for v in get_values(h, &path) {
                        if !matches!(v.vtype, REG_SZ | REG_EXPAND_SZ) || v.name == "(default)" && v.data.len() <= 2 {
                            continue;
                        }
                        let command = sz(&v.data);
                        let target = command_target(&command);
                        let off_appr = !in_sub && loc.approved.is_some_and(|a| self.approved_off(si, a, &v.name));
                        let disabled_by = if in_sub {
                            Some(DisabledBy::Moved)
                        } else if off_appr {
                            Some(DisabledBy::Approved)
                        } else {
                            None
                        };
                        out.push(Entry {
                            slot: si,
                            place: Place::Reg { loc: li, in_sub },
                            kind: loc.kind,
                            location: format!("{who} {}", loc.label),
                            name: v.name.clone(),
                            target_ok: self.check(si, target.as_deref()),
                            target,
                            command,
                            vtype: v.vtype,
                            enabled: disabled_by.is_none(),
                            disabled_by,
                            since: if off_appr { self.approved_since(si, loc.approved.unwrap_or_default(), &v.name) } else { None },
                        });
                    }
                }
            }
            // Winlogon
            let base: Vec<&str> = if si == 0 { WINLOGON.to_vec() } else { join(&["Software"], &WINLOGON) };
            let wl = get_values(h, &base);
            for n in WINLOGON_VALUES {
                if let Some(v) = val(&wl, n) {
                    let command = sz(&v.data);
                    let target = command
                        .split(',')
                        .next()
                        .and_then(command_target);
                    out.push(Entry {
                        slot: si,
                        place: Place::Winlogon,
                        kind: Kind::Winlogon,
                        location: format!("{who} Winlogon"),
                        name: v.name.clone(),
                        target_ok: self.check(si, target.as_deref()),
                        target,
                        command,
                        vtype: v.vtype,
                        enabled: true,
                        disabled_by: None,
                        since: None,
                    });
                }
            }
        }
        // dossiers Démarrage (+ AutorunsDisabled)
        for (si, label, dir) in self.startup_dirs() {
            for (sub, disabled) in [(dir.clone(), false), (dir.join(DISABLED_SUB), true)] {
                for f in self.list_dir(&sub) {
                    let name = f.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
                    let (target, args) = if name.to_ascii_lowercase().ends_with(".lnk") {
                        let real = self.moves.iter().find(|(_, t)| t == &f).map(|(o, _)| o.clone()).unwrap_or_else(|| f.clone());
                        let data = match self.mem.iter().find(|m| m.0 == real) {
                            Some(m) => Some(m.1.clone()),
                            None => crate::paged::read(&real).ok(),
                        };
                        data.and_then(|d| read_lnk(&d)).unwrap_or_default()
                    } else {
                        (format!("{}\\{name}", label), String::new())
                    };
                    let command = if args.is_empty() { target.clone() } else { format!("\"{target}\" {args}") };
                    let off_appr = !disabled && self.approved_off(si, "StartupFolder", &name);
                    let disabled_by = if disabled {
                        Some(DisabledBy::Moved)
                    } else if off_appr {
                        Some(DisabledBy::Approved)
                    } else {
                        None
                    };
                    let is_lnk = name.to_ascii_lowercase().ends_with(".lnk");
                    out.push(Entry {
                        slot: si,
                        place: Place::Folder { dir: dir.clone(), file: f.clone() },
                        kind: Kind::Folder,
                        location: label.clone(),
                        name,
                        target_ok: if is_lnk { self.check(si, Some(&target)) } else { Some(true) },
                        target: if is_lnk { Some(target) } else { None },
                        command,
                        vtype: 0,
                        enabled: disabled_by.is_none(),
                        since: if off_appr { self.approved_since(si, "StartupFolder", &f.file_name().unwrap_or_default().to_string_lossy()) } else { None },
                        disabled_by,
                    });
                }
            }
        }
        // msconfig (Windows 7) : lecture seule
        let h = &self.slots[0].hive;
        for (what, label) in [("startupreg", "msconfig (registre)"), ("startupfolder", "msconfig (dossier)")] {
            let p = ["Microsoft", "Shared Tools", "MSConfig", what];
            let Ok(nk) = h.resolve(&p) else { continue };
            for (sub, off) in h.subkeys(&nk).unwrap_or_default() {
                let Ok(k) = h.read_nk(off) else { continue };
                let vals = h.values(&k).unwrap_or_default();
                let g = |n: &str| val(&vals, n).map(|v| sz(&v.data)).unwrap_or_default();
                let command = match g("command") { c if c.is_empty() => g("path"), c => c };
                let target = command_target(&command);
                let item = g("item");
                out.push(Entry {
                    slot: 0,
                    place: Place::MsConfig { sub: sub.clone() },
                    kind: Kind::MsConfig,
                    location: format!("{label} {}", g("hkey")).trim_end().to_string(),
                    name: if item.is_empty() { sub } else { item },
                    target_ok: self.check(0, target.as_deref()),
                    target,
                    command,
                    vtype: REG_SZ,
                    enabled: false,
                    disabled_by: Some(DisabledBy::MsConfig),
                    since: None,
                });
            }
        }
        out
    }

    /// Active / désactive une entrée (en mémoire ; déplacement de fichier mis en attente).
    pub fn set_enabled(&mut self, e: &Entry, enable: bool) -> Result<(), String> {
        if !e.can_toggle() || e.enabled == enable {
            return Ok(());
        }
        let modern = self.modern;
        let slot = e.slot;
        match &e.place {
            Place::Reg { loc, in_sub } => {
                let loc = &LOCS[*loc];
                let use_approved = modern && loc.approved.is_some() && !in_sub;
                if use_approved {
                    let p = self.approved_path(slot, loc.approved.unwrap());
                    self.write_approved(slot, &p, &e.name, enable)?;
                } else {
                    let (from, to): (Vec<&str>, Vec<&str>) = if enable {
                        (join(loc.key, &[DISABLED_SUB]), loc.key.to_vec())
                    } else {
                        (loc.key.to_vec(), join(loc.key, &[DISABLED_SUB]))
                    };
                    let h = &mut self.slots[slot].hive;
                    let vals = get_values(h, &from);
                    let v = val(&vals, &e.name).ok_or("valeur introuvable")?.clone();
                    put_value(h, &to, &v.name, v.vtype, &v.data).map_err(|x| x.to_string())?;
                    del_value(h, &from, &v.name).map_err(|x| x.to_string())?;
                    if enable {
                        // AutorunsDisabled vidée : on ne laisse pas de clé orpheline
                        if let Ok(k) = h.resolve(&from) {
                            if k.n_val == 0 && k.n_sub == 0 {
                                let parent = h.resolve(loc.key).map_err(|x| x.to_string())?;
                                h.delete_subkey(&parent, &k.name).map_err(|x| x.to_string())?;
                            }
                        }
                    }
                    // un éventuel « désactivé » StartupApproved résiduel ne doit pas survivre
                    if let (true, Some(a)) = (enable, loc.approved) {
                        let p = self.approved_path(slot, a);
                        if self.approved_off(slot, a, &e.name) {
                            self.write_approved(slot, &p, &e.name, true)?;
                        }
                    }
                    self.slots[slot].dirty = true;
                }
            }
            Place::Folder { dir, file } => {
                let in_sub = e.disabled_by == Some(DisabledBy::Moved);
                if modern && !in_sub {
                    let p = self.approved_path(slot, "StartupFolder");
                    self.write_approved(slot, &p, &e.name, enable)?;
                } else {
                    let to = if enable { dir.join(&e.name) } else { dir.join(DISABLED_SUB).join(&e.name) };
                    // annule un déplacement inverse en attente plutôt que d'en empiler un second
                    if let Some(i) = self.moves.iter().position(|(_, t)| t == file) {
                        let (orig, _) = self.moves.remove(i);
                        if orig != to {
                            self.moves.push((orig, to));
                        }
                    } else {
                        self.moves.push((file.clone(), to));
                    }
                }
            }
            Place::ActiveSetup { wow, id } => {
                let h = &mut self.slots[slot].hive;
                put_value(h, &join(&active_setup(*wow), &[id]), "IsInstalled", crate::reg::REG_DWORD, &u32::from(enable).to_le_bytes()).map_err(|x| x.to_string())?;
                self.slots[slot].dirty = true;
            }
            _ => {}
        }
        Ok(())
    }

    fn write_approved(&mut self, slot: usize, path: &[&str], name: &str, enable: bool) -> Result<(), String> {
        let h = &mut self.slots[slot].hive;
        let exists = val(&get_values(h, path), name).is_some();
        if enable && !exists {
            return Ok(());
        }
        let mut data = vec![if enable { 0x02 } else { 0x03 }, 0, 0, 0];
        data.extend_from_slice(&if enable { 0u64 } else { now_filetime() }.to_le_bytes());
        put_value(h, path, name, REG_BINARY, &data).map_err(|x| x.to_string())?;
        self.slots[slot].dirty = true;
        Ok(())
    }

    /// Supprime une entrée de registre (et sa trace StartupApproved).
    pub fn delete(&mut self, e: &Entry) -> Result<(), String> {
        let Place::Reg { loc, in_sub } = &e.place else { return Err("suppression : registre seulement".into()) };
        let loc = &LOCS[*loc];
        let path = if *in_sub { join(loc.key, &[DISABLED_SUB]) } else { loc.key.to_vec() };
        let slot = e.slot;
        let ap = loc.approved.map(|a| self.approved_path(slot, a));
        let h = &mut self.slots[slot].hive;
        if !del_value(h, &path, &e.name).map_err(|x| x.to_string())? {
            return Err("valeur introuvable".into());
        }
        if let Some(ap) = ap {
            del_value(h, &ap, &e.name).map_err(|x| x.to_string())?;
        }
        self.slots[slot].dirty = true;
        Ok(())
    }

    /// Remplace la commande (type REG_SZ / REG_EXPAND_SZ conservé).
    pub fn set_command(&mut self, e: &Entry, cmd: &str) -> Result<(), String> {
        let slot = e.slot;
        let path: Vec<&str> = match &e.place {
            Place::Reg { loc, in_sub } => {
                let k = LOCS[*loc].key;
                if *in_sub { join(k, &[DISABLED_SUB]) } else { k.to_vec() }
            }
            Place::Winlogon => {
                if slot == 0 { WINLOGON.to_vec() } else { join(&["Software"], &WINLOGON) }
            }
            Place::LoadRun => LOAD_RUN.to_vec(),
            _ => return Err("commande non modifiable ici".into()),
        };
        let mut data = encode_utf16le(cmd);
        data.extend_from_slice(&[0, 0]);
        let vtype = if e.vtype == REG_EXPAND_SZ { REG_EXPAND_SZ } else { REG_SZ };
        put_value(&mut self.slots[slot].hive, &path, &e.name, vtype, &data).map_err(|x| x.to_string())?;
        self.slots[slot].dirty = true;
        Ok(())
    }

    /// Écrit les ruches modifiées puis déplace les fichiers. Renvoie un compte rendu.
    pub fn save(&mut self, backup: bool, force: bool) -> Vec<String> {
        let mut report = Vec::new();
        for s in self.slots.iter_mut().filter(|s| s.dirty) {
            if mtime(&s.path) != s.mtime {
                report.push(format!(
                    "REFUSÉ {} : modifiée sur disque depuis l'ouverture (autre onglet ou outil) — rouvre le démarrage",
                    s.path.display()
                ));
                continue;
            }
            if let Some(e) = s.hive.unsafe_to_write(&s.label).filter(|_| !force) {
                report.push(format!("REFUSÉ {e}"));
                continue;
            }
            s.hive.reseal();
            let r = if backup {
                s.hive.save_with_backup(&s.path).map(|b| b.map(|p| format!(" (sauvegarde {})", p.display())).unwrap_or_default())
            } else {
                crate::unlock::with_writable(&s.path, || std::fs::write(&s.path, &s.hive.data)).map(|_| String::new()).map_err(crate::Error::from)
            };
            match r {
                Ok(b) => {
                    s.dirty = false;
                    s.mtime = mtime(&s.path);
                    report.push(format!("écrit {}{b}", s.path.display()));
                }
                Err(e) => report.push(format!("ERREUR {} : {e}", s.path.display())),
            }
        }
        for (from, to) in std::mem::take(&mut self.moves) {
            let r = crate::unlock::rename(&from, &to);
            match r {
                Ok(()) => {
                    report.push(format!("déplacé {} → {}", from.display(), to.display()));
                    // dossier AutorunsDisabled vidé : retiré (remove_dir refuse s'il reste quelque chose)
                    if from.parent().and_then(|d| d.file_name()).is_some_and(|n| n == DISABLED_SUB) {
                        let _ = std::fs::remove_dir(from.parent().unwrap()); // au pire, un dossier vide reste
                    }
                }
                Err(e) => {
                    report.push(format!("ERREUR déplacement {} : {e}", from.display()));
                }
            }
        }
        report
    }
}
