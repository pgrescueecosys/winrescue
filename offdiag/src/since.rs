//! « Quoi de neuf » : le même Windows, comparé à une capture regsnap prise avant.
//!
//! Chaque ligne du rapport reçoit un `Since`. Une ligne se reconnaît à sa catégorie, son
//! emplacement et son nom ; un numéro de version ou un GUID qui change n'en fait pas une
//! nouveauté. Ce qu'une capture ne contient pas est dit « pas comparable », jamais « nouveau ».

use crate::alert::{Level, overall};
use crate::{Cat, Item, Machine, ORPHAN, Report, UNREADABLE, fix, standard};
use crate::capture::Shot;
use hive::Hive;
use regsnapdb::{SnapshotInfo, Store};
use std::collections::HashMap;
use std::path::Path;

/// Une ligne par rapport à la capture d'avant.
#[derive(Clone, Debug, Default, PartialEq)]
pub enum Since {
    /// Pas de comparaison demandée.
    #[default]
    None,
    Same,
    New,
    /// Déjà là, mais plus pareil : ce qui a changé, et ce que c'était.
    Changed(Vec<String>),
    /// Seul le numéro de version a changé.
    Updated,
    /// Absent des captures : pourquoi.
    Unknown(&'static str),
}

/// Comparaison faite, portée par le rapport.
#[derive(Clone, Debug, Default)]
pub struct Past {
    /// Capture de référence, telle que décrite dans sa base.
    pub label: String,
    pub id: i64,
    /// Toutes les captures de cette base.
    pub all: Vec<Shot>,
    /// Lignes de la capture qui n'existent plus, hors composants Windows.
    pub gone: Vec<Item>,
    pub new: usize,
    pub changed: usize,
    /// Simples changements de version, comptés sans être montrés.
    pub updated: usize,
    /// Nouveautés parmi les composants Windows standard, comptées sans être montrées.
    pub standard: usize,
    /// Alertes déjà là à l'époque : la vue des nouveautés ne les montre pas.
    pub old_alerts: usize,
    /// Ce qui rend la comparaison douteuse.
    pub notes: Vec<String>,
}

impl Past {
    pub fn summary(&self) -> String {
        let mut t = format!("{} nouveau(x), {} modifié(s), {} disparu(s)", self.new, self.changed, self.gone.len());
        let mut mute = Vec::new();
        if self.updated > 0 {
            mute.push(format!("{} simple(s) mise(s) à jour", self.updated));
        }
        if self.standard > 0 {
            mute.push(format!("{} composant(s) de Windows", self.standard));
        }
        if !mute.is_empty() {
            t.push_str(&format!(" (non montrés : {})", mute.join(", ")));
        }
        t
    }
}

impl Item {
    /// À montrer dans « quoi de neuf » ?
    pub fn news(&self) -> bool {
        match &self.since {
            Since::New => !self.standard,
            // un service de Windows coupé reste un composant standard, mais c'est à savoir
            Since::Changed(w) => !self.standard || w.iter().any(|w| w.starts_with(STATE)),
            Since::Unknown(_) => overall(&self.alerts).is_some_and(|l| l > Level::Info),
            _ => false,
        }
    }

    /// Phrases à mettre sous la ligne.
    pub fn since_notes(&self) -> Vec<String> {
        match &self.since {
            Since::New => vec!["nouveau depuis la capture".into()],
            Since::Changed(w) => w.clone(),
            Since::Updated => vec!["mis à jour depuis la capture".into()],
            Since::Unknown(w) if self.news() => vec![format!("pas comparable : {w}")],
            _ => Vec::new(),
        }
    }
}

const STATE: &str = "état changé";

/// Ce qui était désactivé, ou l'est devenu.
fn off(i: &Item) -> bool {
    i.off() || i.state.contains("désactivé")
}

/// Nom sans ce qui varie tout seul.
fn loose(i: &Item) -> (Cat, String, String) {
    let k = standard::key(i);
    (i.cat, unversioned(&standard::generic(&place(i))), unversioned(k.split('|').nth(1).unwrap_or("")))
}

/// « googleupdaterservice160.0.8193.0 » → « googleupdaterservice* » : version collée au nom.
fn unversioned(s: &str) -> String {
    let mut out = String::new();
    let mut rest = s;
    while let Some(a) = rest.find(|c: char| c.is_ascii_digit()) {
        let len = rest[a..].find(|c: char| !c.is_ascii_digit() && c != '.').unwrap_or(rest.len() - a);
        let run = &rest[a..a + len];
        out.push_str(&rest[..a]);
        out.push_str(if run.matches('.').count() >= 2 { "*" } else { run });
        rest = &rest[a + len..];
    }
    out + rest
}

/// Commande sans numéro de version ni GUID.
fn bare(i: &Item) -> String {
    standard::key(i).rsplit('|').next().unwrap_or("").to_string()
}

/// Emplacement ; pour une tâche, son nom suffit.
fn place(i: &Item) -> String {
    if i.cat == Cat::Tasks { String::new() } else { i.location.to_lowercase() }
}

fn command(i: &Item) -> String {
    i.command.replace('"', "").to_lowercase()
}

/// Commande que la capture, ou le disque, n'a pas su lire : rien à comparer.
fn blind(i: &Item) -> bool {
    i.command == ORPHAN || i.command == UNREADABLE || i.command.starts_with("(raccourci") || i.command.starts_with("(fichier de tâche") || i.command.ends_with("(CLSID inconnu)")
}

fn against(now: &Item, old: &Item) -> Since {
    let mut what = Vec::new();
    let mut updated = false;
    if !blind(now) && !blind(old) && command(now) != command(old) {
        if bare(now) == bare(old) {
            updated = true;
        } else {
            what.push(format!("commande changée, avant : {}", old.command));
        }
    }
    // « lue dans le registre » n'est pas un état : une capture ancienne n'en sait pas plus
    if now.state != old.state && !now.state.starts_with("lue ") && !old.state.starts_with("lue ") && !now.state.is_empty() && !old.state.is_empty() {
        if off(now) != off(old) {
            what.push(format!("{STATE}, avant : {}", old.state));
        } else if fix::is_service(now.cat) {
            what.push(format!("démarrage changé, avant : {}", old.state));
        }
    }
    match (old.target_ok, now.target_ok) {
        (Some(true), Some(false)) => what.push("le fichier visé était présent, il ne l'est plus".into()),
        (Some(false), Some(true)) => what.push("le fichier visé était absent, il est revenu".into()),
        _ => {}
    }
    match (what.is_empty(), updated) {
        (false, _) => Since::Changed(what),
        (true, true) => Since::Updated,
        _ => Since::Same,
    }
}

/// Compare le rapport de `m` à celui de la capture `old`.
pub fn compare(r: &mut Report, m: &Machine, old: &Machine) {
    let Some(cap) = &old.capture else { return };
    let was = crate::scan(old);
    let mut free: Vec<Option<Item>> = was.items.into_iter().map(Some).collect();
    let has = |l: &str| old.st.slots.iter().any(|s| s.label == l);
    let models: Vec<String> = m.st.slots.iter().filter(|s| s.template && !has(&s.label)).map(|s| format!("{} ", s.label)).collect();
    for i in &mut r.items {
        i.since = match i.cat {
            Cat::Hives => Since::Unknown("état du moment"),
            Cat::Browsers if !i.details.iter().any(|(k, _)| matches!(k.as_str(), "Profil" | "Fichier" | "Raccourci")) => Since::None, // inscrit au registre
            Cat::Files | Cat::Browsers => match i.trace.as_deref().and_then(|t| cap.had(t)) {
                Some(true) => Since::Same,
                Some(false) => Since::New,
                None if i.cat == Cat::Files => Since::Unknown("dossier non relevé par la capture"),
                None => Since::Unknown("une capture n'a que les extensions des navigateurs, pas leurs réglages"),
            },
            // profil modèle : les captures n'ont que les vrais comptes
            _ if models.iter().any(|l| i.location.starts_with(l.as_str())) => Since::Unknown("les captures n'ont pas la ruche du profil modèle"),
            Cat::Hijacks if i.location == crate::wmi::PLACE => Since::Unknown("les captures n'ont pas la base WMI"),
            Cat::Network if i.location == "hosts" && cap.texts.is_none() => Since::Unknown("cette capture n'a pas le fichier hosts"),
            _ => Since::None,
        };
    }
    // du plus sûr au plus large ; chaque ligne d'avant ne sert qu'une fois
    type Key = (Cat, String, String);
    let strict = |i: &Item| -> Key { (i.cat, place(i), i.name.to_lowercase()) };
    let passes: [(&dyn Fn(&Item) -> (Key, String), bool); 4] = [
        (&|i| (strict(i), command(i)), false),
        (&|i| (loose(i), bare(i)), false),
        (&|i| (strict(i), String::new()), true),
        (&|i| (loose(i), String::new()), true),
    ];
    for (key, alone) in passes {
        let mut olds: HashMap<_, Vec<usize>> = HashMap::new();
        for (n, o) in free.iter().enumerate() {
            if let Some(o) = o {
                olds.entry(key(o)).or_default().push(n);
            }
        }
        let mut news: HashMap<_, usize> = HashMap::new();
        for i in r.items.iter().filter(|i| i.since == Since::None) {
            *news.entry(key(i)).or_default() += 1;
        }
        for i in r.items.iter_mut().filter(|i| i.since == Since::None) {
            let k = key(i);
            let Some(v) = olds.get_mut(&k) else { continue };
            // commandes différentes : on ne rapproche deux lignes que sans ambiguïté
            if v.is_empty() || alone && (v.len() > 1 || news[&k] > 1) {
                continue;
            }
            if let Some(o) = free[v.remove(0)].take() {
                i.since = against(i, &o);
            }
        }
    }
    let texts = m.capture.as_ref().is_none_or(|c| c.texts.is_some());
    let mut p = Past { label: cap.shot.label.clone(), id: cap.shot.id, all: cap.all.clone(), ..Default::default() };
    for i in &mut r.items {
        if i.since == Since::None {
            // « réglage d'origine » n'est pas une nouvelle : ce qui l'a précédé est dans les disparus
            i.since = if i.unchanged { Since::Same } else { Since::New };
        }
        match &i.since {
            Since::New | Since::Changed(_) if !i.news() => p.standard += 1,
            Since::New => p.new += 1,
            Since::Changed(_) => p.changed += 1,
            Since::Updated => p.updated += 1,
            _ => {}
        }
        if !i.news() && overall(&i.alerts).is_some_and(|l| l > Level::Info) {
            p.old_alerts += 1;
        }
    }
    p.gone = free.into_iter().flatten().filter(|o| !matches!(o.cat, Cat::Files | Cat::Hives) && (texts || o.location != "hosts")).collect();
    let all = p.gone.len();
    p.gone.retain(|o| !o.standard);
    p.standard += all - p.gone.len();
    p.notes = doubts(r, m, old, &was.computer);
    r.past = Some(p);
}

/// Ce qui rend la comparaison douteuse.
fn doubts(r: &Report, m: &Machine, old: &Machine, was: &str) -> Vec<String> {
    let mut notes = Vec::new();
    if !was.is_empty() && !r.computer.is_empty() && !was.eq_ignore_ascii_case(&r.computer) {
        notes.push(format!("la capture vient d'un autre PC ({was}) : cette comparaison n'a guère de sens"));
    } else if let (Some(a), Some(b)) = (&r.disk, old.capture.as_ref().and_then(|c| c.disk.as_ref())) {
        if a != b {
            notes.push(format!("la capture vient d'un autre disque ({}) : disque remplacé, ou clone ?", b.masked()));
        }
    }
    let (now, then) = (m.written(), old.written());
    if now != 0 && now < then {
        notes.push("la capture est plus récente que ce Windows : « nouveau » et « disparu » sont à lire à l'envers".into());
    } else if now != 0 && now == then {
        notes.push("rien n'a été écrit dans le registre depuis cette capture : seuls des fichiers ont pu changer".into());
    }
    notes
}

/// Dernière écriture dans une ruche : la clé la plus récente.
fn newest(h: &Hive) -> u64 {
    let d = &h.data;
    let u32_at = |p: usize| d.get(p..p + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap()));
    let (mut max, mut p) = (0, 0x1000);
    while d.get(p..p + 4) == Some(b"hbin") {
        let size = u32_at(p + 8).unwrap_or(0) as usize;
        if size < 0x20 {
            break;
        }
        let mut c = p + 0x20;
        while c < p + size {
            let n = u32_at(c).unwrap_or(0) as i32;
            if n == 0 {
                break;
            }
            if n < 0 && d.get(c + 4..c + 6) == Some(b"nk") {
                if let Some(t) = d.get(c + 8..c + 16) {
                    max = max.max(u64::from_le_bytes(t.try_into().unwrap()));
                }
            }
            c += n.unsigned_abs() as usize;
        }
        p += size;
    }
    max
}

impl Machine {
    /// Dernière écriture dans les ruches examinées (FILETIME, 0 si inconnue).
    fn written(&self) -> u64 {
        self.st.slots.iter().filter(|s| !s.template).map(|s| &s.hive).chain(&self.system).map(newest).max().unwrap_or(0)
    }
}

/// Capture à prendre comme référence : la plus récente qui soit antérieure à `m`, du même PC et
/// si possible du même disque. Celle qu'on vient de faire n'apprendrait rien.
pub fn pick(p: &Path, m: &Machine) -> Result<i64, String> {
    let e = |e: Box<dyn std::error::Error>| e.to_string();
    let file = p.file_name().unwrap_or_default().to_string_lossy();
    let db = Store::open_read(p).map_err(e)?;
    let mut list: Vec<SnapshotInfo> = db.list().map_err(e)?;
    if let Some(c) = &m.capture {
        // une capture, comparée dans sa propre base : les précédentes seulement
        if m.st.config.canonicalize().ok() == p.canonicalize().ok() {
            list.retain(|i| i.id < c.shot.id);
        }
    }
    if list.is_empty() {
        return Err(format!("{file} n'a pas de capture plus ancienne à comparer"));
    }
    let pc = m.computer();
    if list.iter().any(|i| i.machine.eq_ignore_ascii_case(&pc)) {
        list.retain(|i| i.machine.eq_ignore_ascii_case(&pc));
    }
    let disk = if let Some(c) = &m.capture { c.disk.clone() } else { hive::diskid::of(&m.st.config) };
    if disk.is_some() && list.iter().any(|i| i.disk == disk) {
        list.retain(|i| i.disk == disk);
    }
    let now = m.written();
    for i in list.iter().rev() {
        if db.written(i.id).map_err(e)? < now {
            return Ok(i.id);
        }
    }
    Ok(list[list.len() - 1].id)
}

/// Compare le rapport de `m` à la capture `snap` de `base` (sinon, celle que choisit `pick`).
pub fn compare_with(r: &mut Report, m: &Machine, base: &Path, snap: Option<i64>) -> Result<(), String> {
    if !crate::capture::is_db(base) {
        return Err(format!("{} n'est pas une base regsnap (.db)", base.display()));
    }
    let snap = match snap {
        Some(n) => n,
        None => pick(base, m)?,
    };
    let old = Machine::open_capture(base, Some(snap))?;
    compare(r, m, &old);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_collee_au_nom() {
        assert_eq!(unversioned("googleupdaterservice160.0.8193.0"), "googleupdaterservice*");
        assert_eq!(unversioned("système32 été 7 v1.2"), "système32 été 7 v1.2");
        assert_eq!(unversioned("a1.2.3b4.5.6"), "a*b*");
    }
}
