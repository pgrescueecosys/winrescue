//! Corrections : ce qu'une ligne du rapport permet de retirer, l'application
//! journalisée et l'annulation.
//!
//! Principes :
//! - rien n'est décidé ici : on n'applique que les lignes choisies par l'utilisateur ;
//! - rien n'est détruit : ruches et `hosts` copiés avant écriture, fichiers déplacés en
//!   quarantaine sur le même volume ;
//! - tout ou rien : si une étape échoue, les précédentes sont défaites ;
//! - chaque passage laisse un dossier `offdiag-backup/<date>/` qui suffit à l'annuler.

use crate::{Cat, Disk, Item, Machine, Report, child_ci, scan};
use hive::reg::{REG_DWORD, REG_MULTI_SZ, REG_SZ};
use hive::{Hive, encode_utf16le, unlock, utf16le};
use std::io::Write;
use std::path::{Path, PathBuf};

pub const DIR: &str = "offdiag-backup";
const JOURNAL: &str = "journal.txt";
/// Au-delà, Windows découpe la donnée en plusieurs cellules (« db »), ce que `hive` n'écrit pas.
const MAX_VALUE: usize = 16344;

/// Une modification élémentaire, relative au contenu du moment.
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    DelValue { hive: String, key: Vec<String>, name: String },
    SetValue { hive: String, key: Vec<String>, name: String, vtype: u32, data: Vec<u8> },
    /// Retire un élément d'une liste (REG_MULTI_SZ, ou chaîne séparée par virgules/espaces).
    DropEntry { hive: String, key: Vec<String>, name: String, entry: String, if_empty: Option<String> },
    /// Supprime une clé et tout son contenu.
    DelKey { hive: String, key: Vec<String> },
    /// Referme une ruche laissée ouverte par une coupure, sans rien y changer.
    Close { hive: String },
    /// Met un fichier en quarantaine.
    Quarantine(PathBuf),
    /// Retire les lignes identiques d'un fichier texte.
    DropLine { file: PathBuf, line: String },
    /// Retire un réglage d'un fichier JSON (chemin de clés), sans toucher au reste.
    DropJson { file: PathBuf, path: Vec<String> },
}

/// Correction possible pour une ligne du rapport.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Fix {
    /// Ce qui sera fait, en clair.
    pub label: String,
    pub steps: Vec<Step>,
    /// Non vide : pas de correction, et pourquoi.
    pub refused: String,
}

impl Fix {
    pub fn new(label: &str, steps: Vec<Step>) -> Fix {
        Fix { label: label.into(), steps, refused: String::new() }
    }
    pub fn no(why: &str) -> Fix {
        Fix { refused: why.into(), ..Default::default() }
    }
    pub fn possible(&self) -> bool {
        self.refused.is_empty() && !self.steps.is_empty()
    }
}

pub(crate) fn del(hive: &str, key: &[&str], name: &str) -> Step {
    Step::DelValue { hive: hive.into(), key: key.iter().map(|s| s.to_string()).collect(), name: name.into() }
}
pub(crate) fn del_key(hive: &str, key: &[&str]) -> Step {
    Step::DelKey { hive: hive.into(), key: key.iter().map(|s| s.to_string()).collect() }
}
pub(crate) fn set_sz(hive: &str, key: &[&str], name: &str, s: &str) -> Step {
    let mut data = encode_utf16le(s);
    data.extend([0, 0]);
    Step::SetValue { hive: hive.into(), key: key.iter().map(|s| s.to_string()).collect(), name: name.into(), vtype: REG_SZ, data }
}
pub(crate) fn set_dword(hive: &str, key: &[&str], name: &str, v: u32) -> Step {
    Step::SetValue {
        hive: hive.into(),
        key: key.iter().map(|s| s.to_string()).collect(),
        name: name.into(),
        vtype: REG_DWORD,
        data: v.to_le_bytes().to_vec(),
    }
}
pub(crate) fn drop_entry(hive: &str, key: &[&str], name: &str, entry: &str, if_empty: Option<&str>) -> Step {
    Step::DropEntry {
        hive: hive.into(),
        key: key.iter().map(|s| s.to_string()).collect(),
        name: name.into(),
        entry: entry.into(),
        if_empty: if_empty.map(String::from),
    }
}

// ───────────────────────── liste de corrections ─────────────────────────

/// Une ligne choisie, et s'il faut aussi mettre le fichier visé en quarantaine.
#[derive(Clone, Debug, PartialEq)]
pub struct Choice {
    pub key: String,
    pub file: bool,
}

/// Marque de fin de ligne : « et le fichier visé ».
pub const WITH_FILE: &str = "[+file]";

/// Identité d'une ligne : son début dans le rapport texte.
pub fn key(i: &Item) -> String {
    format!("{} - [{}] {} => {}", i.cat.code(), i.location, i.name, i.command)
}

/// Suite de `l` après `k`, sans tenir compte des majuscules : le registre et les fichiers ne les
/// mettent pas toujours pareil (« Windows\\input » et « Windows\\Input »).
fn after<'a>(l: &'a str, k: &str) -> Option<&'a str> {
    let head = l.get(..k.len())?;
    (head == k || head.to_lowercase() == k.to_lowercase()).then(|| &l[k.len()..])
}

/// Lit une liste : des lignes du rapport, copiées telles quelles. Une ligne finissant par
/// `[+file]` met aussi le fichier en quarantaine. Le reste (titres, raisons, `#`) est ignoré.
pub fn parse(txt: &str, r: &Report) -> (Vec<Choice>, Vec<String>) {
    let keys: Vec<String> = r.items.iter().map(key).collect();
    let (mut out, mut missing): (Vec<Choice>, Vec<String>) = (Vec::new(), Vec::new());
    for l in txt.trim_start_matches('\u{feff}').lines() {
        let l = l.trim();
        let l = l.trim_start_matches("⚠⚠ ").trim_start_matches("⚠ ");
        if !crate::CATS.iter().any(|c| l.starts_with(&format!("{} - [", c.code()))) || !l.contains(" => ") {
            continue;
        }
        let (l, file) = match l.strip_suffix(WITH_FILE) {
            Some(x) => (x.trim_end(), true),
            None => (l, false),
        };
        // la ligne peut finir par « [✓] (état) » : on prend la plus longue clé qui la commence
        let best = keys
            .iter()
            .filter(|k| after(l, k.trim_end()).is_some_and(|rest| rest.is_empty() || rest.starts_with(" [") || rest.starts_with(" (")))
            .max_by_key(|k| k.len());
        match best {
            Some(k) => match out.iter_mut().find(|c| c.key == *k) {
                Some(c) => c.file |= file,
                None => out.push(Choice { key: k.clone(), file }),
            },
            None => missing.push(l.to_string()),
        }
    }
    (out, missing)
}

/// Texte d'une liste, relisible par `parse`.
pub fn render(choices: &[Choice]) -> String {
    let mut s = String::from("# offdiag : liste de corrections. Une ligne du rapport par correction.\n");
    s.push_str(&format!("# {WITH_FILE} en fin de ligne : mettre aussi le fichier visé en quarantaine.\n"));
    for c in choices {
        s.push_str(&c.key);
        if c.file {
            s.push(' ');
            s.push_str(WITH_FILE);
        }
        s.push('\n');
    }
    s
}

/// Fichier visé que l'on accepte de mettre en quarantaine, ou pourquoi pas.
pub fn target_file(disk: &Disk, i: &Item) -> Result<PathBuf, String> {
    if i.target.is_none() || i.target_ok != Some(true) {
        return Err("aucun fichier présent à mettre de côté".into());
    }
    let vol = disk.vol.as_ref().ok_or("pas de disque complet")?;
    let f = disk.file_of(i).ok_or("fichier non localisé avec certitude")?;
    let rel = f.strip_prefix(vol).map_err(|_| "fichier hors du volume")?;
    let parts: Vec<String> = rel.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect();
    match parts.first().map(String::as_str) {
        Some("windows") => return Err("le fichier est dans Windows : on n'y touche pas".into()),
        Some("program files") if parts.get(1).is_some_and(|p| p == "windowsapps") => return Err("application du Microsoft Store : on n'y touche pas".into()),
        _ => {}
    }
    // un lien ferait déplacer autre chose que ce qu'on montre
    match std::fs::symlink_metadata(&f) {
        Ok(m) if m.is_file() => Ok(f),
        _ => Err("ce n'est pas un fichier ordinaire".into()),
    }
}

#[derive(Clone, Debug)]
pub struct Planned {
    pub key: String,
    pub label: String,
    /// Fichier à mettre en quarantaine, si demandé et permis.
    pub file: Option<PathBuf>,
}

/// Ce qui serait fait, sans rien écrire.
#[derive(Clone, Debug, Default)]
pub struct Plan {
    pub todo: Vec<Planned>,
    pub refused: Vec<(String, String)>,
    pub warnings: Vec<String>,
    steps: Vec<Step>,
}

fn add_step(steps: &mut Vec<Step>, s: Step) {
    if !steps.contains(&s) {
        steps.push(s);
    }
}

pub fn plan(r: &Report, disk: &Disk, choices: &[Choice]) -> Plan {
    let mut p = Plan::default();
    for c in choices {
        let its: Vec<&Item> = r.items.iter().filter(|i| key(i) == c.key).collect();
        let Some(i) = its.first() else {
            p.refused.push((c.key.clone(), "ligne absente du rapport (déjà corrigée ?)".into()));
            continue;
        };
        if !i.fix.possible() {
            let why = if i.fix.refused.is_empty() { "pas de correction prévue pour cette ligne" } else { &i.fix.refused };
            p.refused.push((c.key.clone(), why.into()));
            continue;
        }
        for s in its.iter().flat_map(|i| &i.fix.steps) {
            add_step(&mut p.steps, s.clone());
        }
        // ligne « fichier suspect » : le fichier est la correction
        let mut file = if i.cat == Cat::Files { disk.file_of(i) } else { None };
        if c.file {
            match target_file(disk, i) {
                Ok(f) => {
                    add_step(&mut p.steps, Step::Quarantine(f.clone()));
                    file = Some(f);
                }
                // rien à déplacer : inutile d'en parler
                Err(_) if i.target_ok != Some(true) => {}
                // le fichier part déjà avec la correction (dossier Démarrage)
                Err(_) if i.fix.steps.iter().any(|s| matches!(s, Step::Quarantine(_))) && i.cat == Cat::Startup => {}
                Err(e) => p.warnings.push(format!("{} : fichier laissé en place, {e}", i.name)),
            }
        }
        p.todo.push(Planned { key: c.key.clone(), label: i.fix.label.clone(), file });
    }
    // un fichier déplacé dont une autre ligne se sert encore
    for t in &p.todo {
        let Some(f) = &t.file else { continue };
        // « fichier suspect » signale le fichier, il ne s'en sert pas
        for o in r.items.iter().filter(|o| o.cat != Cat::Files && !p.todo.iter().any(|t| t.key == key(o))) {
            if disk.file_of(o).as_ref() == Some(f) {
                p.warnings.push(format!("{} sert aussi à [{}] {}, qui n'est pas dans la liste", f.display(), o.location, o.name));
            }
        }
    }
    p
}

// ───────────────────────── journal ─────────────────────────

type Data = Option<(u32, Vec<u8>)>;

/// Modification faite, avec de quoi la défaire.
#[derive(Clone, Debug, PartialEq)]
enum Op {
    /// Ruche écrite : fichier, copie d'avant, empreinte d'après.
    Hive { file: String, backup: String, after: String },
    Val { file: String, key: Vec<String>, name: String, before: Data, after: Data },
    Key { file: String, key: Vec<String> },
    Move { from: String, to: String },
    /// Fichier texte réécrit : copie d'avant, empreinte d'après, ligne retirée.
    Text { file: String, backup: String, after: String, line: String },
}

fn esc(s: &str) -> String {
    s.replace('%', "%25").replace('\t', "%09").replace('\n', "%0A").replace('\r', "%0D")
}
fn unesc(s: &str) -> String {
    s.replace("%0D", "\r").replace("%0A", "\n").replace("%09", "\t").replace("%25", "%")
}
fn data_txt(d: &Data) -> String {
    match d {
        None => "-".into(),
        Some((t, b)) => format!("{t}:{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>()),
    }
}
fn data_of(s: &str) -> Option<Data> {
    if s == "-" {
        return Some(None);
    }
    let (t, h) = s.split_once(':')?;
    if h.len() % 2 != 0 || !h.is_ascii() {
        return None;
    }
    let b = (0..h.len()).step_by(2).map(|i| u8::from_str_radix(&h[i..i + 2], 16).ok()).collect::<Option<Vec<u8>>>()?;
    Some(Some((t.parse().ok()?, b)))
}
/// Une clé ne peut pas contenir « \ » : séparateur sûr.
fn key_txt(k: &[String]) -> String {
    esc(&k.join("\\"))
}
fn key_of(s: &str) -> Vec<String> {
    unesc(s).split('\\').map(String::from).collect()
}

impl Op {
    fn txt(&self) -> String {
        match self {
            Op::Hive { file, backup, after } => format!("hive\t{}\t{}\t{after}", esc(file), esc(backup)),
            Op::Val { file, key, name, before, after } => {
                format!("value\t{}\t{}\t{}\t{}\t{}", esc(file), key_txt(key), esc(name), data_txt(before), data_txt(after))
            }
            Op::Key { file, key } => format!("delkey\t{}\t{}", esc(file), key_txt(key)),
            Op::Move { from, to } => format!("move\t{}\t{}", esc(from), esc(to)),
            Op::Text { file, backup, after, line } => format!("text\t{}\t{}\t{after}\t{}", esc(file), esc(backup), esc(line)),
        }
    }
    fn read(l: &str) -> Option<Op> {
        let f: Vec<&str> = l.split('\t').collect();
        Some(match f.as_slice() {
            ["hive", a, b, c] => Op::Hive { file: unesc(a), backup: unesc(b), after: c.to_string() },
            ["value", a, k, n, b, c] => Op::Val { file: unesc(a), key: key_of(k), name: unesc(n), before: data_of(b)?, after: data_of(c)? },
            ["delkey", a, k] => Op::Key { file: unesc(a), key: key_of(k) },
            ["move", a, b] => Op::Move { from: unesc(a), to: unesc(b) },
            ["text", a, b, c, l] => Op::Text { file: unesc(a), backup: unesc(b), after: c.to_string(), line: unesc(l) },
            _ => return None,
        })
    }
}

/// Empreinte d'un contenu : dit seulement « inchangé depuis », pas une sécurité.
fn mark_of(d: &[u8]) -> String {
    let h = d.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ *b as u64).wrapping_mul(0x100_0000_01b3));
    format!("{:x}-{h:016x}", d.len())
}

/// Un passage d'offdiag, relu depuis son journal.
#[derive(Clone, Debug)]
pub struct Session {
    pub name: String,
    pub windows: String,
    pub undone: bool,
    /// Le passage s'est arrêté avant la fin (coupure…).
    pub incomplete: bool,
    /// Lignes corrigées, telles que dans le rapport.
    pub lines: Vec<String>,
    dir: PathBuf,
    ops: Vec<Op>,
}

/// Racine dont dépendent les chemins du journal : le volume, sinon le dossier config.
fn base_of(m: &Machine) -> PathBuf {
    m.st.vol.clone().unwrap_or_else(|| m.st.config.clone())
}

fn rel_of(base: &Path, p: &Path) -> Result<String, String> {
    let r = p.strip_prefix(base).map_err(|_| format!("{} : hors du disque examiné", p.display()))?;
    let parts: Option<Vec<&str>> = r.components().map(|c| c.as_os_str().to_str()).collect();
    parts.map(|p| p.join("/")).ok_or_else(|| format!("{} : nom de fichier illisible", p.display()))
}

/// Chemin du journal ramené sous la racine ; refuse tout ce qui en sortirait.
fn abs_of(base: &Path, rel: &str) -> Result<PathBuf, String> {
    if rel.is_empty() || rel.split('/').any(|p| p.is_empty() || p == ".." || p == "." || p.contains(':')) {
        return Err(format!("journal abîmé : chemin « {rel} »"));
    }
    Ok(base.join(rel))
}

fn read_session(dir: &Path) -> Option<Session> {
    let txt = std::fs::read_to_string(dir.join(JOURNAL)).ok()?;
    let mut s = Session {
        name: dir.file_name()?.to_string_lossy().into_owned(),
        windows: String::new(),
        undone: false,
        incomplete: true,
        lines: Vec::new(),
        dir: dir.to_path_buf(),
        ops: Vec::new(),
    };
    for l in txt.lines() {
        match l.split_once('\t') {
            Some(("windows", v)) => s.windows = unesc(v),
            Some(("line", v)) => s.lines.push(unesc(v)),
            Some(("state", "done")) => s.incomplete = false,
            Some(("state", "undone")) => s.undone = true,
            _ => s.ops.extend(Op::read(l)),
        }
    }
    Some(s)
}

/// Passages enregistrés sur ce disque, du plus récent au plus ancien.
pub fn sessions(m: &Machine) -> Vec<Session> {
    let Ok(rd) = std::fs::read_dir(base_of(m).join(DIR)) else { return Vec::new() };
    let mut v: Vec<Session> = rd.flatten().filter_map(|e| read_session(&e.path())).collect();
    v.sort_by(|a, b| b.name.cmp(&a.name));
    v
}

fn append(dir: &Path, txt: &str) -> std::io::Result<()> {
    let mut f = std::fs::OpenOptions::new().append(true).create(true).open(dir.join(JOURNAL))?;
    f.write_all(txt.as_bytes())?;
    f.sync_all()
}

/// Réécrit un fichier sur place (il garde ses droits NTFS) puis vérifie en le relisant.
fn write_checked(p: &Path, d: &[u8]) -> Result<(), String> {
    let e = |x: std::io::Error| format!("{} : {x}", p.display());
    unlock::with_writable(p, || {
        let mut f = std::fs::OpenOptions::new().write(true).truncate(true).create(true).open(p)?;
        f.write_all(d)?;
        f.sync_all()
    })
    .map_err(e)?;
    if std::fs::read(p).map_err(e)? != d {
        return Err(format!("{} : relecture différente de ce qui a été écrit", p.display()));
    }
    Ok(())
}

// ───────────────────────── registre ─────────────────────────

fn refs(k: &[String]) -> Vec<&str> {
    k.iter().map(String::as_str).collect()
}

/// Valeur actuelle : nom exact (casse) et contenu.
fn current(h: &Hive, key: &[String], name: &str) -> Option<(String, (u32, Vec<u8>))> {
    let nk = h.resolve(&refs(key)).ok()?;
    h.values(&nk).ok()?.into_iter().find(|v| v.name.eq_ignore_ascii_case(name)).map(|v| (v.name, (v.vtype, v.data)))
}

/// Met une valeur dans l'état voulu (`None` = supprimée).
fn put(h: &mut Hive, key: &[String], name: &str, to: &Data) -> Result<(), String> {
    let nk = h.resolve(&refs(key)).map_err(|e| format!("{} : {e}", key.join("\\")))?;
    let cur = current(h, key, name).map(|(n, _)| n);
    let r = match (cur, to) {
        (None, None) => Ok(()),
        (Some(n), None) => h.delete_value(&nk, &n),
        (_, Some((_, d))) if d.len() > MAX_VALUE => return Err(format!("{}\\{name} : donnée trop longue", key.join("\\"))),
        (Some(n), Some((t, d))) => h.set_value_raw(&nk, &n, *t, d),
        // « (default) » est le nom affiché d'une valeur sans nom
        (None, Some((t, d))) => h.add_value(&nk, if name == "(default)" { "" } else { name }, *t, d),
    };
    r.map_err(|e| format!("{}\\{name} : {e}", key.join("\\")))
}

fn del_tree(h: &mut Hive, file: &str, key: &[String], ops: &mut Vec<Op>) -> Result<(), String> {
    let err = |e: hive::Error| format!("{} : {e}", key.join("\\"));
    let nk = h.resolve(&refs(key)).map_err(err)?;
    for (n, _) in h.subkeys(&nk).map_err(err)? {
        let mut k = key.to_vec();
        k.push(n);
        del_tree(h, file, &k, ops)?;
    }
    let nk = h.resolve(&refs(key)).map_err(err)?;
    for v in h.values(&nk).map_err(err)? {
        let before = Some((v.vtype, v.data));
        put(h, key, &v.name, &None)?;
        ops.push(Op::Val { file: file.into(), key: key.to_vec(), name: v.name, before, after: None });
    }
    let (last, up) = key.split_last().ok_or("clé racine")?;
    let parent = h.resolve(&refs(up)).map_err(err)?;
    h.delete_subkey(&parent, last).map_err(err)?;
    ops.push(Op::Key { file: file.into(), key: key.to_vec() });
    Ok(())
}

/// Ruche ouverte pour écriture.
struct Open {
    rel: String,
    path: PathBuf,
    before: Vec<u8>,
    hive: Hive,
}

fn open_hive(base: &Path, path: &Path, force: bool) -> Result<Open, String> {
    let before = std::fs::read(path).map_err(|e| format!("{} : {e}", path.display()))?;
    let hive = Hive::from_file(path, before.clone()).map_err(|e| format!("{} : {e}", path.display()))?;
    if let Some(e) = hive.unsafe_to_write(&path.file_name().unwrap_or_default().to_string_lossy()).filter(|_| !force) {
        return Err(e);
    }
    if !hive.integrity().ok {
        return Err(format!("{} est abîmée : pas d'écriture dessus", path.display()));
    }
    Ok(Open { rel: rel_of(base, path)?, path: path.to_path_buf(), before, hive })
}

pub(crate) fn hive_path(m: &Machine, id: &str) -> Option<PathBuf> {
    match id {
        "SOFTWARE" => Some(m.st.slots[0].path.clone()),
        "SYSTEM" => child_ci(&m.st.config, "SYSTEM"),
        _ if id.starts_with("USRCLASS:") => hive::install::user_hives_for(&m.st.config).into_iter().find(|u| u.name == id).map(|u| u.path),
        _ => {
            let l = id.strip_prefix("NTUSER:")?;
            m.st.slots.iter().skip(1).find(|s| s.label == l).map(|s| s.path.clone())
        }
    }
}

fn reg_step(o: &mut Open, s: &Step, ops: &mut Vec<Op>) -> Result<(), String> {
    let mut change = |o: &mut Open, key: &Vec<String>, name: &String, to: Data| -> Result<(), String> {
        let cur = current(&o.hive, key, name);
        let (name, before) = match cur {
            Some((n, d)) => (n, Some(d)),
            None => (name.clone(), None),
        };
        if before == to {
            return Ok(());
        }
        put(&mut o.hive, key, &name, &to)?;
        ops.push(Op::Val { file: o.rel.clone(), key: key.clone(), name, before, after: to });
        Ok(())
    };
    match s {
        Step::DelValue { key, name, .. } => change(o, key, name, None),
        Step::SetValue { key, name, vtype, data, .. } => change(o, key, name, Some((*vtype, data.clone()))),
        Step::DropEntry { key, name, entry, if_empty, .. } => {
            let Some((_, (t, d))) = current(&o.hive, key, name) else { return Ok(()) };
            let txt = utf16le(&d);
            let left: Vec<&str> = if t == REG_MULTI_SZ {
                txt.split('\0').filter(|e| !e.is_empty() && *e != entry).collect()
            } else {
                txt.trim_end_matches('\0').split([',', ' ']).filter(|e| !e.is_empty() && *e != entry).collect()
            };
            let left = if left.is_empty() { if_empty.as_deref().into_iter().collect() } else { left };
            let mut data = Vec::new();
            if t == REG_MULTI_SZ {
                for e in &left {
                    data.extend(encode_utf16le(e));
                    data.extend([0, 0]);
                }
            } else {
                data.extend(encode_utf16le(&left.join(",")));
            }
            data.extend([0, 0]);
            change(o, key, name, Some((t, data)))
        }
        Step::DelKey { key, .. } => {
            if o.hive.resolve(&refs(key)).is_err() {
                return Ok(());
            }
            del_tree(&mut o.hive, &o.rel.clone(), key, ops)
        }
        Step::Close { .. } | Step::Quarantine(_) | Step::DropLine { .. } | Step::DropJson { .. } => Ok(()),
    }
}

fn hive_id(s: &Step) -> Option<&str> {
    match s {
        Step::DelValue { hive, .. } | Step::SetValue { hive, .. } | Step::DropEntry { hive, .. } | Step::DelKey { hive, .. } | Step::Close { hive } => Some(hive),
        _ => None,
    }
}

/// Rescelle, et vérifie que la ruche modifiée reste lisible de bout en bout.
fn seal(o: &mut Open) -> Result<(), String> {
    o.hive.reseal();
    if !o.hive.integrity().ok {
        return Err(format!("{} : contrôle interne raté après modification, rien n'a été écrit", o.rel));
    }
    Ok(())
}

// ───────────────────────── JSON ─────────────────────────

fn blank(d: &[u8], mut i: usize) -> usize {
    while d.get(i).is_some_and(u8::is_ascii_whitespace) {
        i += 1;
    }
    i
}

/// Fin de la valeur qui commence en `i` (le fichier a déjà été validé).
fn json_end(d: &[u8], i: usize) -> Option<usize> {
    let (mut p, mut depth, mut text) = (i, 0usize, false);
    loop {
        let c = *d.get(p)?;
        if text {
            match c {
                b'\\' => p += 1,
                b'"' => text = false,
                _ => {}
            }
        } else {
            match c {
                b'"' => text = true,
                b'{' | b'[' => depth += 1,
                b'}' | b']' if depth == 0 => return Some(p),
                b'}' | b']' => depth -= 1,
                b',' if depth == 0 => return Some(p),
                _ => {}
            }
        }
        p += 1;
        if depth == 0 && !text && matches!(c, b'"' | b'}' | b']') {
            return Some(p);
        }
    }
}

/// Retire `path` d'un objet JSON en ne coupant que ses octets : le navigateur retrouve le reste
/// à l'identique. Le résultat est relu et comparé avant d'être accepté.
fn drop_json(d: &[u8], path: &[String]) -> Result<Vec<u8>, String> {
    let bad = |e: serde_json::Error| format!("JSON illisible ({e})");
    let mut want: serde_json::Value = serde_json::from_slice(d).map_err(bad)?;
    let (last, up) = path.split_last().ok_or("réglage vide")?;
    let mut o = &mut want;
    for k in up {
        o = o.get_mut(k).ok_or("réglage déjà absent")?;
    }
    o.as_object_mut().and_then(|m| m.remove(last)).ok_or("réglage déjà absent")?;

    let cut = || -> Option<Vec<u8>> {
        let mut at = blank(d, 0);
        for (n, k) in path.iter().enumerate() {
            let mut p = blank(d, at + 1);
            let mut comma = None; // virgule avant cette clé
            loop {
                let e = json_end(d, p)?;
                let name: String = serde_json::from_slice(&d[p..e]).ok()?;
                let v = blank(d, blank(d, e) + 1);
                let end = json_end(d, v)?;
                let next = blank(d, end);
                if name == *k {
                    if n + 1 < path.len() {
                        at = v;
                        break;
                    }
                    let (a, b) = match (d.get(next) == Some(&b','), comma) {
                        (true, _) => (p, blank(d, next + 1)),
                        (_, Some(c)) => (c, end),
                        _ => (p, end),
                    };
                    return Some([&d[..a], &d[b..]].concat());
                }
                if d.get(next) != Some(&b',') {
                    return None;
                }
                comma = Some(next);
                p = blank(d, next + 1);
            }
        }
        None
    };
    let v = cut().ok_or("réglage introuvable dans le texte")?;
    if serde_json::from_slice::<serde_json::Value>(&v).map_err(bad)? != want {
        return Err("contrôle raté après modification".into());
    }
    Ok(v)
}

// ───────────────────────── application ─────────────────────────

/// Compte rendu d'une application ou d'une annulation.
#[derive(Clone, Debug, Default)]
pub struct Outcome {
    pub session: String,
    pub done: Vec<String>,
    /// Ce qui n'a pas été fait, et pourquoi.
    pub skipped: Vec<String>,
}

/// Droits du dossier et du fichier, pour comprendre un refus du système.
fn rights(e: &std::io::Error, p: &Path) -> String {
    #[cfg(unix)]
    if e.kind() == std::io::ErrorKind::PermissionDenied {
        use std::os::unix::fs::MetadataExt;
        let r = |p: &Path| std::fs::symlink_metadata(p).map(|m| format!("{:o}, compte {}", m.mode() & 0o7777, m.uid())).unwrap_or("?".into());
        return format!("\n(dossier : {} ; fichier : {})", p.parent().map(r).unwrap_or_default(), r(p));
    }
    let _ = (e, p);
    String::new()
}

/// Écritures faites sur le disque, pour tout remettre si la suite échoue.
#[derive(Default)]
struct Undo {
    files: Vec<(PathBuf, Vec<u8>)>,
    moves: Vec<(PathBuf, PathBuf)>,
}

impl Undo {
    fn write(&mut self, p: &Path, before: &[u8], after: &[u8]) -> Result<(), String> {
        self.files.push((p.to_path_buf(), before.to_vec()));
        write_checked(p, after)
    }
    fn rename(&mut self, from: &Path, to: &Path) -> Result<(), String> {
        unlock::rename(from, to).map_err(|e| format!("{} : {e}{}", from.display(), rights(&e, from)))?;
        self.moves.push((from.to_path_buf(), to.to_path_buf()));
        Ok(())
    }
    /// Défait tout ; renvoie ce qui n'a pas pu l'être.
    fn rollback(self) -> Vec<String> {
        let mut bad = Vec::new();
        for (from, to) in self.moves.into_iter().rev() {
            if let Err(e) = unlock::rename(&to, &from) {
                bad.push(format!("{} : {e}", from.display()));
            }
        }
        for (p, d) in self.files.into_iter().rev() {
            // écriture refusée d'entrée : le fichier n'a pas bougé, rien à remettre
            if std::fs::read(&p).is_ok_and(|now| now == d) {
                continue;
            }
            if let Err(e) = write_checked(&p, &d) {
                bad.push(e);
            }
        }
        bad
    }
}

fn failed(why: String, u: Undo) -> String {
    let bad = u.rollback();
    if bad.is_empty() {
        format!("{why}\nTout a été remis comme avant.")
    } else {
        format!("{why}\nATTENTION, remise en état incomplète, voir les copies dans {DIR} : {}", bad.join(" ; "))
    }
}

fn new_dir(base: &Path) -> Result<PathBuf, String> {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    let t = crate::disk::fmt_unix(now); // « AAAA-MM-JJ HH:MM UTC »
    let stamp = format!("{}_{}{}{:02}", &t[..10], &t[11..13], &t[14..16], now % 60);
    let root = base.join(DIR);
    let e = |x: std::io::Error| {
        format!("écriture impossible sur ce disque ({x}). S'il est en lecture seule, Windows est peut-être en veille prolongée ou en démarrage rapide : éteins-le avec « shutdown /s /t 0 »")
    };
    std::fs::create_dir_all(&root).map_err(e)?;
    for n in 1..100 {
        let d = root.join(if n == 1 { stamp.clone() } else { format!("{stamp}-{n}") });
        match std::fs::create_dir(&d) {
            Ok(()) => return Ok(d),
            Err(x) if x.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(x) => return Err(e(x)),
        }
    }
    Err("trop de passages dans la même seconde".into())
}

/// Une capture se lit, elle ne se corrige pas.
pub const NOT_A_DISK: &str = "c'est une capture, pas un disque : enregistre la liste de corrections, et applique-la avec offdiag sur le disque de ce PC";

/// Applique les lignes choisies. Le disque est relu juste avant : une ligne qui a changé
/// depuis l'affichage n'est plus trouvée, donc pas touchée.
pub fn apply(dir: &Path, choices: &[Choice], force: bool) -> Result<Outcome, String> {
    if crate::capture::is_db(dir) {
        return Err(NOT_A_DISK.into());
    }
    let m = Machine::open(dir)?;
    let r = scan(&m);
    let p = plan(&r, &m.disk(), choices);
    let mut out = Outcome { skipped: p.refused.iter().map(|(k, w)| format!("{k} : {w}")).collect(), ..Default::default() };
    out.skipped.extend(p.warnings.iter().cloned());
    if p.steps.is_empty() {
        return Err(format!("rien à corriger.\n{}", out.skipped.join("\n")));
    }
    let base = base_of(&m);

    // 1. tout préparer en mémoire
    let mut hives: Vec<(String, Open)> = Vec::new();
    let mut ops = Vec::new();
    for s in &p.steps {
        let Some(id) = hive_id(s) else { continue };
        if !hives.iter().any(|(i, _)| i == id) {
            let path = hive_path(&m, id).ok_or_else(|| format!("ruche {id} introuvable"))?;
            // demander à refermer une ruche, c'est accepter qu'il lui manque ses derniers changements
            let close = p.steps.contains(&Step::Close { hive: id.into() });
            hives.push((id.to_string(), open_hive(&base, &path, force || close)?));
        }
        let o = &mut hives.iter_mut().find(|(i, _)| i == id).unwrap().1;
        reg_step(o, s, &mut ops)?;
    }
    for (_, o) in &mut hives {
        seal(o)?;
    }
    let mut texts: Vec<(PathBuf, Vec<u8>, Vec<u8>, String)> = Vec::new();
    for s in &p.steps {
        let (Step::DropLine { file, .. } | Step::DropJson { file, .. }) = s else { continue };
        if !texts.iter().any(|t| t.0 == *file) {
            let d = std::fs::read(file).map_err(|e| format!("{} : {e}", file.display()))?;
            texts.push((file.clone(), d.clone(), d, String::new()));
        }
        let t = texts.iter_mut().find(|t| t.0 == *file).unwrap();
        let line = match s {
            Step::DropLine { line, .. } => line,
            Step::DropJson { path, .. } => {
                t.2 = drop_json(&t.2, path).map_err(|e| format!("{} : {e}, rien n'a été écrit", file.display()))?;
                continue;
            }
            _ => continue,
        };
        t.2 = t.2.split_inclusive(|&b| b == b'\n').filter(|l| String::from_utf8_lossy(l).trim_end() != line.trim_end()).flatten().copied().collect();
        t.3.push_str(line);
        t.3.push('\n');
    }

    // 2. copies et journal, avant de toucher à quoi que ce soit
    let sdir = new_dir(&base)?;
    out.session = sdir.file_name().unwrap_or_default().to_string_lossy().into_owned();
    let srel = rel_of(&base, &sdir)?;
    let copy = |name: &str, d: &[u8]| -> Result<String, String> {
        write_checked(&sdir.join(name), d)?;
        Ok(format!("{srel}/{name}"))
    };
    let mut head = Vec::new();
    for (id, o) in &hives {
        // « NTUSER:bob » : pas de « : » dans un nom de fichier Windows
        let b = copy(&format!("{}.before", id.replace(':', "_")), &o.before)?;
        head.push(Op::Hive { file: o.rel.clone(), backup: b, after: mark_of(&o.hive.data) });
    }
    for (n, (f, before, after, line)) in texts.iter().enumerate() {
        let b = copy(&format!("text{}.before", n + 1), before)?;
        head.push(Op::Text { file: rel_of(&base, f)?, backup: b, after: mark_of(after), line: line.clone() });
    }
    let mut moves = Vec::new();
    for s in &p.steps {
        let Step::Quarantine(f) = s else { continue };
        let name = f.file_name().unwrap_or_default().to_string_lossy();
        // l'extension en plus évite de le lancer d'un double clic
        let to = sdir.join("files").join(format!("{:02}_{name}.quarantine", moves.len() + 1));
        head.push(Op::Move { from: rel_of(&base, f)?, to: rel_of(&base, &to)? });
        moves.push((f.clone(), to));
    }
    let mut j = format!("offdiag\t1\nwindows\t{}\n", esc(&r.windows));
    for t in &p.todo {
        j.push_str(&format!("line\t{}\n", esc(&t.key)));
    }
    for o in head.iter().chain(&ops) {
        j.push_str(&o.txt());
        j.push('\n');
    }
    append(&sdir, &j).map_err(|e| format!("journal : {e}"))?;

    // 3. écrire ; au premier échec, tout remettre
    let mut u = Undo::default();
    let res = (|| -> Result<(), String> {
        for (_, o) in &hives {
            if std::fs::read(&o.path).map_err(|e| e.to_string())? != o.before {
                return Err(format!("{} vient d'être modifiée par un autre programme", o.path.display()));
            }
            u.write(&o.path, &o.before, &o.hive.data)?;
        }
        for (f, before, after, _) in &texts {
            u.write(f, before, after)?;
        }
        for (from, to) in &moves {
            u.rename(from, to)?;
        }
        append(&sdir, "state\tdone\n").map_err(|e| format!("journal : {e}"))
    })();
    if let Err(e) = res {
        let msg = failed(e, u);
        let _ = append(&sdir, "state\tundone\n");
        return Err(msg);
    }

    for t in &p.todo {
        out.done.push(format!("{} : {}", t.key, t.label));
        if let Some(f) = &t.file {
            out.done.push(format!("  fichier en quarantaine : {}", f.display()));
        }
    }
    // 4. relire le disque : ce qui devait partir est-il parti ?
    if let Ok(m) = Machine::open(dir) {
        let r = scan(&m);
        for t in &p.todo {
            if r.items.iter().any(|i| key(i) == t.key && i.fix.possible()) {
                out.skipped.push(format!("{} : toujours là après correction", t.key));
            }
        }
    }
    Ok(out)
}

/// Annule un passage. Fichier inchangé depuis : la copie d'avant est remise telle quelle.
/// Sinon (Windows a tourné entre-temps), seules les modifications d'offdiag sont défaites.
pub fn undo(dir: &Path, name: &str, force: bool) -> Result<Outcome, String> {
    if crate::capture::is_db(dir) {
        return Err(NOT_A_DISK.into());
    }
    let m = Machine::open(dir)?;
    let base = base_of(&m);
    let s = sessions(&m).into_iter().find(|s| s.name == name).ok_or_else(|| format!("passage « {name} » introuvable"))?;
    if s.undone {
        return Err(format!("le passage {name} est déjà annulé"));
    }
    let mut out = Outcome { session: name.into(), ..Default::default() };
    let mut writes: Vec<(PathBuf, Vec<u8>, Vec<u8>)> = Vec::new();
    let mut moves = Vec::new();
    for op in &s.ops {
        match op {
            Op::Hive { file, backup, after } => {
                let path = abs_of(&base, file)?;
                let cur = std::fs::read(&path).map_err(|e| format!("{} : {e}", path.display()))?;
                let bak = std::fs::read(abs_of(&base, backup)?).map_err(|e| format!("copie {backup} : {e}"))?;
                if cur == bak {
                    continue;
                }
                if mark_of(&cur) == *after {
                    writes.push((path, cur, bak));
                    out.done.push(format!("{file} : remise exactement comme avant"));
                    continue;
                }
                let mut o = open_hive(&base, &path, force)?;
                let (mut n, mut kept) = (0, 0);
                for op in s.ops.iter().rev() {
                    match op {
                        Op::Key { file: f, key } if f == file => {
                            if o.hive.resolve(&refs(key)).is_ok() {
                                continue;
                            }
                            let (last, up) = key.split_last().ok_or("journal abîmé")?;
                            let parent = o.hive.resolve(&refs(up)).map_err(|e| format!("{} : {e}", up.join("\\")))?;
                            o.hive.add_subkey(&parent, last).map_err(|e| format!("{} : {e}", key.join("\\")))?;
                            n += 1;
                        }
                        Op::Val { file: f, key, name, before, after } if f == file => {
                            let cur = current(&o.hive, key, name).map(|(_, d)| d);
                            if cur == *before {
                                continue;
                            }
                            if cur != *after {
                                out.skipped.push(format!("{}\\{name} : modifiée depuis, laissée telle quelle", key.join("\\")));
                                kept += 1;
                                continue;
                            }
                            put(&mut o.hive, key, name, before)?;
                            n += 1;
                        }
                        _ => {}
                    }
                }
                if n > 0 {
                    seal(&mut o)?;
                    writes.push((path, o.before, o.hive.data));
                }
                out.done.push(format!("{file} : {n} modification(s) défaite(s), le reste de la ruche a changé depuis{}", if kept > 0 { " (voir plus bas)" } else { "" }));
            }
            Op::Text { file, backup, after, line } => {
                let path = abs_of(&base, file)?;
                let cur = std::fs::read(&path).map_err(|e| format!("{} : {e}", path.display()))?;
                let bak = std::fs::read(abs_of(&base, backup)?).map_err(|e| format!("copie {backup} : {e}"))?;
                if cur == bak {
                    continue;
                }
                let new = if mark_of(&cur) == *after {
                    bak
                } else if line.is_empty() {
                    // JSON réécrit par le navigateur depuis : remettre l'ancien perdrait tout ce qui a suivi
                    out.skipped.push(format!("{file} : le navigateur l'a réécrit depuis, laissé tel quel ; à régler dans ses paramètres (copie d'avant : {backup})"));
                    continue;
                } else {
                    // réécrit depuis : on ajoute à la fin les lignes retirées qui manquent
                    let have: Vec<String> = String::from_utf8_lossy(&cur).lines().map(|l| l.trim_end().to_string()).collect();
                    let mut v = cur.clone();
                    for l in line.lines().filter(|l| !have.iter().any(|h| h == l.trim_end())) {
                        if !v.is_empty() && !v.ends_with(b"\n") {
                            v.extend(b"\r\n");
                        }
                        v.extend(l.as_bytes());
                        v.extend(b"\r\n");
                    }
                    v
                };
                out.done.push(format!("{file} : {}", if line.is_empty() { "remis exactement comme avant" } else { "lignes remises" }));
                writes.push((path, cur, new));
            }
            Op::Move { from, to } => {
                let (home, away) = (abs_of(&base, from)?, abs_of(&base, to)?);
                if std::fs::symlink_metadata(&away).is_err() {
                    if home.exists() {
                        continue; // passage interrompu avant le déplacement
                    }
                    out.skipped.push(format!("{from} : plus dans la quarantaine"));
                } else if home.exists() {
                    out.skipped.push(format!("{from} : un autre fichier a pris sa place, il reste en quarantaine"));
                } else {
                    out.done.push(format!("{from} : fichier remis en place"));
                    moves.push((away, home));
                }
            }
            Op::Val { .. } | Op::Key { .. } => {}
        }
    }
    let mut u = Undo::default();
    let res = (|| -> Result<(), String> {
        for (p, before, after) in &writes {
            u.write(p, before, after)?;
        }
        for (from, to) in &moves {
            u.rename(from, to)?;
        }
        append(&s.dir, "state\tundone\n").map_err(|e| format!("journal : {e}"))
    })();
    res.map_err(|e| failed(e, u))?;
    Ok(out)
}

/// Catégories où « désactiver » vaut mieux que supprimer.
pub(crate) fn is_service(c: Cat) -> bool {
    matches!(c, Cat::Services | Cat::Drivers)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_coupe() {
        let p = |s: &str| s.split('.').map(String::from).collect::<Vec<_>>();
        let j = r#"{"a":{"x":1.50,"y":"}\",{","z":[1,{"q":2}]},"b" : { "k": null } , "c":12345678901234567890}"#;
        let go = |k: &str| drop_json(j.as_bytes(), &p(k)).map(|v| String::from_utf8(v).unwrap());
        assert_eq!(go("a.x").unwrap(), r#"{"a":{"y":"}\",{","z":[1,{"q":2}]},"b" : { "k": null } , "c":12345678901234567890}"#);
        assert_eq!(go("a.z").unwrap(), r#"{"a":{"x":1.50,"y":"}\",{"},"b" : { "k": null } , "c":12345678901234567890}"#);
        assert_eq!(go("b.k").unwrap(), r#"{"a":{"x":1.50,"y":"}\",{","z":[1,{"q":2}]},"b" : { } , "c":12345678901234567890}"#);
        assert_eq!(go("c").unwrap(), r#"{"a":{"x":1.50,"y":"}\",{","z":[1,{"q":2}]},"b" : { "k": null } }"#);
        assert!(go("a.n").is_err() && go("n.x").is_err() && go("c.x").is_err());
        assert!(drop_json(b"{\"a\":1", &p("a")).is_err());
    }

    #[test]
    fn journal_relisible() {
        let k = vec!["A b".to_string(), "50% \té".to_string()];
        for op in [
            Op::Hive { file: "Windows/x".into(), backup: "b/SOFTWARE".into(), after: "1-2".into() },
            Op::Val { file: "f".into(), key: k.clone(), name: "n\nom%0A".into(), before: Some((1, vec![0, 255])), after: None },
            Op::Val { file: "f".into(), key: k.clone(), name: String::new(), before: None, after: Some((4, vec![])) },
            Op::Key { file: "f".into(), key: k },
            Op::Move { from: "a\tb".into(), to: "c".into() },
            Op::Text { file: "h".into(), backup: "b".into(), after: "3".into(), line: "1 a\n2 b\n".into() },
        ] {
            assert_eq!(Op::read(&op.txt()), Some(op));
        }
    }

    /// Un échec au milieu remet tout ce qui était déjà fait.
    #[test]
    fn echec_au_milieu() {
        let d = std::env::temp_dir().join(format!("offdiag-undo-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        for f in ["ruche", "a", "b", "pris"] {
            std::fs::write(d.join(f), f).unwrap();
        }
        let mut u = Undo::default();
        u.write(&d.join("ruche"), b"ruche", b"modif").unwrap();
        u.rename(&d.join("a"), &d.join("q/a")).unwrap();
        let e = u.rename(&d.join("b"), &d.join("pris")).unwrap_err();
        assert!(e.contains("existe déjà"));
        assert!(!d.join("a").exists());
        assert!(failed(e, u).contains("remis comme avant"));
        for f in ["ruche", "a", "b", "pris"] {
            assert_eq!(std::fs::read(d.join(f)).unwrap(), f.as_bytes());
        }
        let _ = std::fs::remove_dir_all(d);
    }

    /// Attribut « lecture seule » de Windows sur le dossier et sur le fichier : on passe, et
    /// il est remis. (Sans effet si les tests tournent en root, qui a tous les droits.)
    #[cfg(unix)]
    #[test]
    fn lecture_seule() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("offdiag-ro-{}", std::process::id()));
        let (src, q) = (d.join("Startup"), d.join("q/files/01"));
        std::fs::create_dir_all(&src).unwrap();
        std::fs::write(src.join("a.lnk"), "a").unwrap();
        std::fs::write(src.join("hosts"), "h").unwrap();
        let mode = |p: &Path, m: u32| std::fs::set_permissions(p, std::fs::Permissions::from_mode(m)).unwrap();
        let get = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        mode(&src.join("hosts"), 0o444);
        mode(&src, 0o555);
        let mut u = Undo::default();
        u.write(&src.join("hosts"), b"h", b"neuf").unwrap();
        u.rename(&src.join("a.lnk"), &q).unwrap();
        assert!(q.exists() && !src.join("a.lnk").exists());
        assert_eq!((get(&src), get(&src.join("hosts"))), (0o555, 0o444));
        assert!(u.rollback().is_empty());
        assert_eq!(std::fs::read(src.join("a.lnk")).unwrap(), b"a");
        assert_eq!(std::fs::read(src.join("hosts")).unwrap(), b"h");
        assert_eq!((get(&src), get(&src.join("hosts"))), (0o555, 0o444));
        mode(&src, 0o755);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn chemins_du_journal() {
        let b = Path::new("/vol");
        assert_eq!(abs_of(b, "a/b").unwrap(), Path::new("/vol/a/b"));
        for bad in ["", "../x", "a/../../x", "/etc/passwd", "C:/x", "a//b"] {
            assert!(abs_of(b, bad).is_err(), "{bad}");
        }
    }
}
