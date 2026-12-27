//! Éditeur de registre offline (egui / eframe 0.38) — le « gros morceau » UI.
//! View/controller : arbre de clés (lecture paresseuse), table des valeurs, édition.
//! Toute la logique (parse, allocateur, écriture) vit dans le crate `hive`.
//!
//! Workflow sûr : charger -> naviguer -> éditer une valeur (en mémoire, `dirty`) ->
//! Sauvegarder (reseal + backup auto). Rien sur disque avant Sauvegarder.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use hive::{reg, sam, sam::User, utf16le, DiffEntry, Hive, Nk};
use std::collections::{HashMap, HashSet};

mod capture;
mod export;
mod keys_ui;
mod services_ui;
mod startup_ui;

#[derive(Default, PartialEq, Clone, Copy)]
enum View {
    #[default]
    Comptes,
    Registre,
    Diff,
    Demarrage,
    Services,
    Cles,
}

/// Action sur un compte, différée hors de l'emprunt de `self.hive`.
enum AcctAct {
    Enable(u32, bool),
    Unlock(u32),
    Blank(u32),
    Promote(u32),
    Demote(u32),
}

/// Taille d'une « section » de l'arbre : au-delà, un nœud est paginé (◂ / ▸) pour
/// ne pas noyer egui, tout en gardant chaque enfant atteignable.
const PAGE: usize = 100;

/// Budget mémoire de la pile d'undo (snapshots d'octets) ; les plus vieux sont jetés.
const UNDO_BUDGET: usize = 128 * 1024 * 1024;

const FROZEN: &str = "comptes et SECURITY d'une capture : lecture seule, Windows les interdit à un .reg";

#[path = "../../hive/gui/mount_badge.rs"]
mod mount_badge;
use hive::mount::Mode;

fn main() -> eframe::Result {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1100.0, 720.0]),
        ..Default::default()
    };
    eframe::run_native(
        "hivedit — comptes & registre offline",
        opts,
        Box::new(|_cc| {
            let mut app = App::default();
            // hivedit <dossier Windows> | <ruche> | <capture regsnap .db>
            if let Some(arg) = std::env::args().nth(1) {
                app.win_open(arg);
            }
            Ok(Box::new(app))
        }),
    )
}

#[derive(Default)]
struct Tree {
    expanded: HashSet<u32>,
    sel_key: Option<u32>,
    sel_value: Option<String>,
    /// Sous-clés en cache (évite de reparcourir la ruche à chaque frame).
    cache: HashMap<u32, Vec<(String, u32)>>,
    /// Offset de section courant par nœud paginé.
    page: HashMap<u32, usize>,
    /// Nœud vers lequel défiler au prochain rendu (après un « saut au résultat »).
    scroll_to: Option<u32>,
}

impl Tree {
    fn children<'a>(&'a mut self, h: &Hive, nk: &Nk) -> &'a [(String, u32)] {
        self.cache
            .entry(nk.off)
            .or_insert_with(|| h.subkeys(nk).unwrap_or_default())
    }
}

#[derive(Default)]
struct App {
    path: String,
    hive: Option<Hive>,
    dirty: bool,
    status: String,
    tree: Tree,
    edit_buf: String,
    /// Saisie en octets hexadécimaux, quel que soit le type.
    edit_hex: bool,
    /// Type de la valeur éditée : l'écriture le garde.
    edit_type: u32,
    new_value_name: String,
    new_value_type: u32,
    new_key_name: String,
    // recherche (en mémoire)
    search_term: String,
    hits: Vec<hive::SearchHit>,
    // onglet Comptes
    view: View,
    users: Vec<User>,
    sel_user: Option<u32>,
    // snapshot / diff / backup / undo
    pristine: Option<Vec<u8>>,
    backup_on: bool,
    diff_entries: Vec<DiffEntry>,
    modified: bool,         // la ruche diffère-t-elle du snapshot de chargement ?
    saved_once: bool,       // une sauvegarde a-t-elle eu lieu depuis le chargement ?
    undo_stack: Vec<Vec<u8>>, // snapshots pré-édition (undo pas-à-pas)
    // onglet Démarrage (ses propres ruches, voir startup_ui)
    st: Option<hive::startup::Startup>,
    st_entries: Vec<hive::startup::Entry>,
    st_path: String,
    st_sel: Option<usize>,
    st_cmd: String,
    st_del_armed: bool,
    st_log: Vec<String>,
    st_all: bool,           // Démarrage : tous les comptes plutôt que celui sélectionné
    st_prof: Option<usize>, // Démarrage sans SAM : profil suivi
    // Windows examiné (partagé par tous les onglets)
    win_path: String,
    win_hives: Vec<(String, std::path::PathBuf)>,
    /// Capture regsnap ouverte à la place d'un Windows (lecture seule).
    cap: Option<capture::Cap>,
    /// Lecture de capture demandée : faite après l'affichage du témoin.
    wait: Option<(u8, capture::Wait)>,
    // retour sur Comptes : SAM rechargée d'office, ou encart si la ruche en cours a des modifs
    prev_view: View,
    sam_prompt: bool,
    // disque en lecture seule : passage en écriture le temps d'un enregistrement
    mount: hive::mount::Watch,
    pending: Option<Save>,
    /// Ruche mal refermée et incomplète : pourquoi l'enregistrement est refusé sans forcer.
    unclean: Option<String>,
    force: bool,
    st_force: bool,
    services: services_ui::Services,
    keys: keys_ui::Keys,
    /// Chemin de la ruche en mémoire (`path` : celle demandée).
    loaded: String,
    /// Ruches de la capture modifiées puis quittées.
    kept: std::collections::BTreeMap<String, export::Kept>,
    export: Option<export::Export>,
    /// Les changements de la capture sont dans un `.reg`.
    exported: bool,
}

/// Enregistrement demandé, en attente du passage en écriture.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Save {
    Main,
    ThenSam,
    Startup,
}

/// Action de structure différée (appliquée hors de l'emprunt de `self.hive`).
enum Act {
    AddValue(u32, u32), // key_off, type
    DelValue(u32, String),
    AddKey(u32),
    DelKey(u32),
}

fn hex(d: &[u8]) -> String {
    d.iter().map(|b| format!("{b:02x} ")).collect()
}

fn parse_hex(s: &str) -> Option<Vec<u8>> {
    let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if clean.len() % 2 != 0 {
        return None;
    }
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).ok())
        .collect()
}

const REG_QWORD: u32 = 11;

/// Donnée telle qu'on la saisit ; `None` : ce type ne se saisit qu'en hexadécimal.
fn to_text(t: u32, d: &[u8]) -> Option<String> {
    let s = match t {
        reg::REG_DWORD => return Some(u32::from_le_bytes(d.try_into().ok()?).to_string()),
        REG_QWORD => return Some(u64::from_le_bytes(d.try_into().ok()?).to_string()),
        reg::REG_SZ | reg::REG_EXPAND_SZ => utf16le(d).trim_end_matches('\0').to_string(),
        reg::REG_MULTI_SZ => utf16le(d).trim_end_matches('\0').replace('\0', "\n"),
        _ => return None,
    };
    // ce qui ne se relirait pas à l'identique passe en hexadécimal
    (from_text(t, false, &s).ok()? == d).then_some(s)
}

fn from_text(t: u32, hex: bool, s: &str) -> Result<Vec<u8>, String> {
    let num = || {
        let s = s.trim();
        match s.strip_prefix("0x").or(s.strip_prefix("0X")) {
            Some(h) => u64::from_str_radix(h, 16),
            None => s.parse::<u64>(),
        }
        .map_err(|_| "un nombre est attendu : 10, ou 0xa".to_string())
    };
    let text = |s: &str| hive::encode_utf16le(&format!("{s}\0"));
    Ok(match t {
        _ if hex => parse_hex(s).ok_or("hex invalide (nb d'octets impair ?)")?,
        reg::REG_DWORD => u32::try_from(num()?).map_err(|_| "trop grand pour un REG_DWORD")?.to_le_bytes().to_vec(),
        REG_QWORD => num()?.to_le_bytes().to_vec(),
        reg::REG_SZ | reg::REG_EXPAND_SZ => text(s),
        reg::REG_MULTI_SZ if s.is_empty() => text(""),
        // une chaîne vide fermerait la liste
        reg::REG_MULTI_SZ => text(&s.lines().filter(|l| !l.is_empty()).map(|l| format!("{l}\0")).collect::<String>()),
        _ => return Err("ce type se modifie en hexadécimal".into()),
    })
}

fn type_name(t: u32) -> &'static str {
    match t {
        reg::REG_SZ => "REG_SZ",
        reg::REG_EXPAND_SZ => "REG_EXPAND_SZ",
        reg::REG_BINARY => "REG_BINARY",
        reg::REG_DWORD => "REG_DWORD",
        reg::REG_MULTI_SZ => "REG_MULTI_SZ",
        REG_QWORD => "REG_QWORD",
        _ => "REG_?",
    }
}

/// Libellé de type lisible ; pour un type non standard, montre le numéro
/// (ex. valeurs SAM `Names\<user>\(default)` dont le champ type porte le RID).
fn type_label(t: u32) -> String {
    match type_name(t) {
        "REG_?" => format!("type 0x{t:x}"),
        s => s.to_string(),
    }
}

fn preview(vtype: u32, data: &[u8]) -> String {
    match vtype {
        reg::REG_SZ | reg::REG_EXPAND_SZ => utf16le(data).trim_end_matches('\0').to_string(),
        reg::REG_DWORD if data.len() >= 4 => {
            let n = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
            format!("0x{n:08x} ({n})")
        }
        reg::REG_MULTI_SZ => utf16le(data).trim_end_matches('\0').replace('\0', " | "),
        _ => data.iter().take(16).map(|b| format!("{b:02x} ")).collect(),
    }
}

impl App {
    fn load(&mut self) {
        self.keep();
        let kept = self.kept.remove(&self.path);
        let (read, was) = match kept {
            Some(k) => (Ok(k.hive), Some(k.pristine)),
            None => (self.read_at(&self.path), None),
        };
        match read {
            Ok(h) => {
                let it = h.integrity();
                self.status = format!(
                    "chargé · intégrité {} · {}",
                    if it.ok { "ok" } else { "SUSPECTE" },
                    if h.replayed > 0 {
                        "mal refermée par Windows, derniers changements repris de ses journaux"
                    } else if h.unclean {
                        "MAL REFERMÉE par Windows, derniers changements absents"
                    } else {
                        "propre"
                    }
                );
                if self.locked() {
                    self.status = format!("{} · capture{}", self.hive_label(), if was.is_some() { ", avec tes changements" } else if self.frozen() { ", lecture seule" } else { "" });
                }
                self.hits.clear();
                self.tree = Tree::default();
                if let Ok(root) = h.read_nk(h.root_offset()) {
                    self.tree.expanded.insert(root.off);
                }
                self.users = sam::users(&h).unwrap_or_default();
                self.sel_user = default_user(&self.users);
                // ruche ouverte seule : onglet Comptes si c'est une SAM, Registre sinon.
                // Windows ouvert : on reste sur l'onglet choisi.
                if self.win_hives.is_empty() {
                    self.view = if h.resolve(&["SAM", "Domains", "Account", "Users"]).is_ok() {
                        View::Comptes
                    } else {
                        View::Registre
                    };
                }
                self.modified = was.is_some();
                self.dirty = was.is_some();
                self.pristine = Some(was.unwrap_or_else(|| h.data.clone())); // snapshot pour diff / annuler
                self.loaded = self.path.clone();
                self.services.reset();
                self.backup_on = true;
                self.unclean = h.unsafe_to_write(&self.hive_label());
                self.force = false;
                self.diff_entries.clear();
                self.saved_once = false;
                self.new_value_type = reg::REG_SZ;
                self.undo_stack.clear();
                self.hive = Some(h);
                self.edit_buf.clear();
            }
            Err(e) => self.status = format!("erreur chargement : {e}"),
        }
    }

    fn apply_value(&mut self) {
        if self.frozen() {
            self.status = FROZEN.into();
            return;
        }
        let (Some(key_off), Some(name)) = (self.tree.sel_key, self.tree.sel_value.clone()) else {
            self.status = "sélectionne une valeur".into();
            return;
        };
        let vtype = self.edit_type;
        let bytes = match from_text(vtype, self.edit_hex, &self.edit_buf) {
            Ok(b) => b,
            Err(e) => {
                self.status = e;
                return;
            }
        };
        self.push_undo();
        let Some(h) = self.hive.as_mut() else { return };
        let nk = match h.read_nk(key_off) {
            Ok(n) => n,
            Err(e) => {
                self.status = format!("erreur clé : {e}");
                return;
            }
        };
        let res = h.set_value_raw(&nk, &name, vtype, &bytes);
        match res {
            Ok(()) => {
                self.changed();
                self.status = format!("« {name} » modifiée — {}", self.unsaved());
            }
            Err(e) => self.status = format!("erreur écriture : {e}"),
        }
    }

    fn run_act(&mut self, act: Act) {
        if self.frozen() {
            self.status = FROZEN.into();
            return;
        }
        self.push_undo();
        let r = match &act {
            Act::AddValue(off, vtype) => {
                let name = self.new_value_name.trim().to_string();
                if name.is_empty() {
                    self.status = "nom de valeur vide".into();
                    return;
                }
                // donnée initiale vide selon le type, éditable ensuite
                let init: &[u8] = match *vtype {
                    reg::REG_SZ | reg::REG_EXPAND_SZ => &[0, 0],
                    reg::REG_DWORD => &[0, 0, 0, 0],
                    REG_QWORD => &[0; 8],
                    reg::REG_MULTI_SZ => &[0, 0],
                    _ => &[],
                };
                let vt = *vtype;
                self.hive.as_mut().map(|h| {
                    let nk = h.read_nk(*off)?;
                    h.add_value(&nk, &name, vt, init)
                })
            }
            Act::DelValue(off, name) => self.hive.as_mut().map(|h| {
                let nk = h.read_nk(*off)?;
                h.delete_value(&nk, name)
            }),
            Act::AddKey(off) => {
                let name = self.new_key_name.trim().to_string();
                if name.is_empty() {
                    self.status = "nom de clé vide".into();
                    return;
                }
                self.hive.as_mut().map(|h| {
                    let nk = h.read_nk(*off)?;
                    h.add_subkey(&nk, &name).map(|_| ())
                })
            }
            Act::DelKey(off) => self.hive.as_mut().map(|h| {
                let child = h.read_nk(*off)?;
                let parent = h.read_nk(child.parent)?;
                let name = child.name.clone();
                h.delete_subkey(&parent, &name)
            }),
        };
        match r {
            Some(Ok(())) => {
                self.changed();
                self.new_value_name.clear();
                self.new_key_name.clear();
                if let Act::DelKey(_) = act {
                    self.tree.sel_key = None;
                }
                self.tree.sel_value = None;
                self.status = format!("modifié — {}", self.unsaved());
            }
            Some(Err(e)) => self.status = format!("erreur : {e}"),
            None => {}
        }
    }

    fn do_search(&mut self) {
        let term = self.search_term.trim().to_string();
        if term.is_empty() {
            self.hits.clear();
            return;
        }
        if let Some(h) = &self.hive {
            self.hits = hive::search(h, &term, 2000);
            self.status = format!("{} résultat(s) pour « {term} »", self.hits.len());
        }
    }

    /// Déplie l'arbre jusqu'au résultat et le sélectionne.
    fn reveal(&mut self, idx: usize) {
        let (path, value) = match self.hits.get(idx) {
            Some(h) => (h.path.clone(), h.value.clone()),
            None => return,
        };
        let parts: Vec<String> = path.split('\\').filter(|s| !s.is_empty()).map(String::from).collect();
        let Some(h) = self.hive.as_ref() else { return };
        let mut cur = match h.read_nk(h.root_offset()) {
            Ok(n) => n,
            Err(_) => return,
        };
        self.tree.expanded.insert(cur.off);
        let mut target = cur.off;
        for p in &parts {
            let subs = match h.subkeys(&cur) {
                Ok(s) => s,
                Err(_) => break,
            };
            match subs.iter().position(|(n, _)| n.eq_ignore_ascii_case(p)) {
                Some(idx) => {
                    self.tree.expanded.insert(cur.off); // déplier l'ancêtre
                    // si l'ancêtre est paginé, se placer sur la bonne section
                    if subs.len() > PAGE {
                        self.tree.page.insert(cur.off, (idx / PAGE) * PAGE);
                    }
                    cur = match h.read_nk(subs[idx].1) {
                        Ok(n) => n,
                        Err(_) => break,
                    };
                    target = cur.off;
                }
                None => break,
            }
        }
        self.tree.sel_key = Some(target);
        self.tree.sel_value = value; // Some(nom) pour un résultat « valeur », None pour une clé
        self.tree.scroll_to = Some(target); // l'arbre défilera jusqu'à elle au prochain rendu
    }

    fn refresh_users(&mut self) {
        if let Some(h) = &self.hive {
            self.users = sam::users(h).unwrap_or_default();
        }
        if !self.sel_user.is_some_and(|r| self.users.iter().any(|u| u.rid == r)) {
            self.sel_user = default_user(&self.users);
        }
    }

    /// Nom court de la ruche chargée (« SOFTWARE », « NTUSER · eleven »…).
    fn hive_label(&self) -> String {
        self.win_hives
            .iter()
            .find(|(_, p)| p.display().to_string() == self.path)
            .map(|(n, _)| n.clone())
            .unwrap_or_else(|| {
                std::path::Path::new(&self.path)
                    .file_name()
                    .map(|f| f.to_string_lossy().into_owned())
                    .unwrap_or_default()
            })
    }

    /// Ruche sur laquelle travaille l'onglet affiché : (nom, chemin dans le Windows ouvert).
    fn wanted(&self) -> Option<(&'static str, String)> {
        let n = match self.view {
            View::Comptes => "SAM",
            View::Services => "SYSTEM",
            _ => return None,
        };
        self.win_hives.iter().find(|(x, _)| x == n).map(|(_, p)| (n, p.display().to_string()))
    }

    fn load_wanted(&mut self) {
        match self.wanted() {
            Some((_, p)) if p.starts_with('\0') => self.wait = Some((2, capture::Wait::Hive(p))),
            Some((_, p)) => {
                self.path = p;
                self.load();
            }
            None => {}
        }
    }

    /// Arrivée sur Comptes ou Services : la ruche voulue est chargée si une autre est ouverte ;
    /// si celle-ci a des modifs non enregistrées, on demande (encart). Dans une capture, elles
    /// sont gardées de côté : rien à demander.
    fn enter_view(&mut self) {
        let Some((_, p)) = self.wanted() else { return };
        if self.loaded == p && self.hive.is_some() {
            return;
        }
        if self.dirty && !self.locked() {
            self.sam_prompt = true;
        } else {
            self.load_wanted();
        }
    }

    /// Ouvre un Windows (n'importe quel dossier qui y mène) ou une ruche seule.
    /// Windows : SAM dans Comptes/Registre, démarrage préparé, liste des ruches pour Registre.
    pub(crate) fn win_open(&mut self, p: String) {
        let path = std::path::Path::new(&p);
        if self.cap_busy() {
            return;
        }
        if regsnapdb::read::is_db(path) {
            self.wait = Some((2, capture::Wait::Shot(path.to_path_buf(), None)));
            return;
        }
        if path.is_file() {
            self.win_hives.clear();
            if self.cap.take().is_some() {
                self.st_reset(None);
                self.forget_cap();
            }
            self.path = p;
            self.load();
            return;
        }
        let Some(cfg) = hive::install::find_config(path) else {
            self.status = format!("aucun dossier config de Windows trouvé dans ou autour de {p}");
            return;
        };
        self.win_path = p.clone();
        self.win_hives.clear();
        self.keys = Default::default();
        if self.cap.take().is_some() {
            self.st_reset(None);
            self.forget_cap();
            // plus rien de la capture ne doit rester à l'écran si ce Windows n'a pas de SAM
            (self.path, self.hive, self.pristine) = (String::new(), None, None);
            self.tree = Tree::default();
            self.hits.clear();
            self.refresh_users();
        }
        for n in ["SAM", "SYSTEM", "SOFTWARE", "SECURITY", "DEFAULT"] {
            if let Ok(rd) = std::fs::read_dir(&cfg) {
                if let Some(f) = rd.flatten().map(|e| e.path()).find(|f| {
                    f.file_name().is_some_and(|x| x.to_string_lossy().eq_ignore_ascii_case(n))
                }) {
                    if hive::install::is_regf(&f) {
                        self.win_hives.push((n.to_string(), f));
                    }
                }
            }
        }
        for uh in hive::install::user_hives_for(&cfg) {
            let label = uh.name.replace("NTUSER:", "NTUSER · ").replace("USRCLASS:", "UsrClass · ");
            self.win_hives.push((label, uh.path));
        }
        self.prev_view = View::Comptes; // Services, s'il est affiché, rechargera SYSTEM
        self.st_open(cfg.display().to_string());
        let st_status = match &self.st {
            Some(st) => format!("{} · {}", st.windows, cfg.display()),
            None => self.status.clone(),
        };
        if let Some((_, sam)) = self.win_hives.iter().find(|(n, _)| n == "SAM").cloned() {
            if self.dirty {
                self.status = format!("{st_status} · ruche en cours non sauvegardée : SAM non chargée");
            } else {
                self.path = sam.display().to_string();
                self.load();
                self.status = format!("{st_status} · SAM {}", self.status);
            }
        }
    }

    /// Plus rien de la capture quittée ne doit compter comme à exporter.
    fn forget_cap(&mut self) {
        self.kept.clear();
        self.loaded.clear();
        (self.modified, self.dirty) = (false, false);
    }

    fn run_acct(&mut self, a: AcctAct) {
        if self.locked() {
            self.status = FROZEN.into();
            return;
        }
        self.push_undo();
        let res: Option<hive::Result<bool>> = self.hive.as_mut().map(|h| match a {
            AcctAct::Enable(rid, on) => h.set_account_enabled(rid, on).map(|c| !c.is_empty()),
            AcctAct::Unlock(rid) => h.unlock_account(rid).map(|c| !c.is_empty()),
            AcctAct::Blank(rid) => h.blank_password(rid).map(|c| !c.is_empty()),
            AcctAct::Promote(rid) => {
                h.promote_to_admin(rid).map(|o| o.added_to_group || o.backlink_updated)
            }
            AcctAct::Demote(rid) => {
                h.demote_from_admin(rid).map(|o| o.removed_from_group || o.backlink_updated)
            }
        });
        match res {
            Some(Ok(true)) => {
                self.changed(); // promote/demote touchent Builtin\Aliases
                self.status = "compte modifié — NON sauvegardé".into();
            }
            Some(Ok(false)) => {
                self.undo_stack.pop(); // op sans effet : retire le snapshot inutile
                self.status = "rien à changer".into();
            }
            Some(Err(e)) => self.status = format!("erreur : {e}"),
            None => {}
        }
        self.refresh_users();
    }

    /// Empile un snapshot d'octets avant une édition (undo pas-à-pas), avec budget mémoire.
    fn push_undo(&mut self) {
        if let Some(h) = &self.hive {
            self.undo_stack.push(h.data.clone());
            let mut total: usize = self.undo_stack.iter().map(Vec::len).sum();
            while total > UNDO_BUDGET && self.undo_stack.len() > 1 {
                total -= self.undo_stack.remove(0).len();
            }
        }
    }

    fn recompute_modified(&mut self) {
        self.modified = match (&self.hive, &self.pristine) {
            (Some(h), Some(p)) => &h.data != p,
            _ => false,
        };
    }

    /// Annule la dernière édition (dépile un snapshot).
    fn run_undo(&mut self) {
        let Some(bytes) = self.undo_stack.pop() else {
            self.status = "rien à annuler".into();
            return;
        };
        match Hive::from_bytes(bytes) {
            Ok(h) => {
                self.users = sam::users(&h).unwrap_or_default();
                self.hive = Some(h);
                self.changed();
                self.recompute_modified();
                self.dirty = self.modified || self.saved_once;
                self.status = "dernière modification annulée".into();
            }
            Err(e) => self.status = format!("annuler : {e}"),
        }
    }

    fn run_diff(&mut self) {
        let (Some(pr), Some(cur)) = (&self.pristine, &self.hive) else {
            return;
        };
        match Hive::from_bytes(pr.clone()) {
            Ok(old) => {
                let d = hive::diff(&old, cur);
                self.status = format!("{} modif(s) depuis le chargement", d.len());
                self.diff_entries = d;
            }
            Err(e) => self.status = format!("diff : {e}"),
        }
    }

    fn run_revert(&mut self) {
        let Some(pr) = self.pristine.clone() else { return };
        match Hive::from_bytes(pr) {
            Ok(h) => {
                self.users = sam::users(&h).unwrap_or_default();
                self.hive = Some(h);
                // si on avait déjà sauvé, le disque diffère du snapshot -> re-sauvegarde nécessaire
                self.dirty = self.saved_once;
                self.modified = false;
                self.undo_stack.clear();
                self.diff_entries.clear();
                self.tree.cache.clear();
                self.services.stale = true;
                self.sel_user = None;
                self.tree.sel_value = None;
                self.status = "revenu au snapshot de chargement".into();
            }
            Err(e) => self.status = format!("annuler : {e}"),
        }
    }

    fn save_dir(&self, s: Save) -> std::path::PathBuf {
        match (&self.st, s) {
            (Some(st), Save::Startup) => st.config.clone(),
            _ => self.path.clone().into(),
        }
    }

    /// Enregistre tout de suite, ou après passage du disque en écriture s'il est en lecture seule.
    pub(crate) fn ask_save(&mut self, s: Save) {
        let dir = self.save_dir(s);
        if self.mount.ro(&dir) {
            self.pending = Some(s);
            self.mount.switch(&dir, Mode::Rw);
        } else {
            self.do_save(s);
        }
    }

    fn do_save(&mut self, s: Save) {
        match s {
            Save::Startup => self.st_save(),
            Save::Main => {
                self.save();
                self.st_after_main_save();
            }
            Save::ThenSam => {
                let cur = self.hive_label();
                self.save();
                self.st_after_main_save();
                if !self.dirty {
                    let saved = std::mem::take(&mut self.status);
                    self.sam_prompt = false;
                    self.load_wanted();
                    self.status = format!("{cur} : {saved} · {} {}", self.hive_label(), self.status);
                }
            }
        }
    }

    fn poll_mount(&mut self) {
        match self.mount.poll() {
            Some((true, Ok(()))) => {
                if let Some(s) = self.pending.take() {
                    let dir = self.save_dir(s);
                    self.do_save(s);
                    self.mount.switch(&dir, Mode::Ro);
                }
            }
            Some((true, Err(e))) => {
                self.pending = None;
                self.status = format!("rien n'est enregistré : {}", e.replace('\n', " "));
            }
            Some((false, Err(e))) => self.status = format!("{} · retour en lecture seule impossible : {}", self.status, e.replace('\n', " ")),
            _ => {}
        }
    }

    fn save(&mut self) {
        if self.locked() {
            self.status = capture::LOCKED.into();
            return;
        }
        let path = self.path.clone();
        let backup = self.backup_on;
        if let Some(e) = self.unclean.as_ref().filter(|_| !self.force) {
            self.status = format!("rien n'est enregistré : {e}");
            return;
        }
        if let Some(h) = self.hive.as_mut() {
            h.reseal();
        }
        let res: Option<hive::Result<Option<String>>> = self.hive.as_ref().map(|h| {
            if backup {
                h.save_with_backup(&path).map(|b| b.map(|p| p.display().to_string()))
            } else {
                hive::unlock::with_writable(std::path::Path::new(&path), || std::fs::write(&path, &h.data)).map(|_| None).map_err(hive::Error::from)
            }
        });
        match res {
            Some(Ok(Some(b))) => {
                self.dirty = false;
                self.unclean = None;
                self.saved_once = true;
                self.status = format!("sauvegardé · backup : {b}");
            }
            Some(Ok(None)) => {
                self.dirty = false;
                self.unclean = None;
                self.saved_once = true;
                self.status = if backup { "sauvegardé".into() } else { "sauvegardé (sans backup)".into() };
            }
            Some(Err(e)) => self.status = format!("erreur sauvegarde : {e}"),
            None => {}
        }
    }
}

/// Rendu récursif d'un nœud de l'arbre (lecture paresseuse : on ne lit les sous-clés
/// que si le nœud est déplié).
/// Traduit les bits ACB en phrases lisibles.
fn acb_legend(acb: u16) -> Vec<&'static str> {
    let mut v = Vec::new();
    if acb & sam::ACB_DISABLED != 0 {
        v.push("compte désactivé");
    }
    if acb & sam::ACB_AUTOLOCK != 0 {
        v.push("verrouillé (trop d'échecs)");
    }
    if acb & sam::ACB_PWNOTREQ != 0 {
        v.push("mot de passe non requis");
    }
    if acb & sam::ACB_PWNOEXP != 0 {
        v.push("mot de passe sans expiration");
    }
    if acb & sam::ACB_NORMAL != 0 {
        v.push("compte utilisateur normal");
    }
    if v.is_empty() {
        v.push("aucun bit notable");
    }
    v
}

/// Compte sélectionné d'office : premier compte créé par l'utilisateur (RID ≥ 1000)
/// activé, sinon le premier ≥ 1000, sinon Administrateur (500).
fn default_user(users: &[User]) -> Option<u32> {
    users
        .iter()
        .find(|u| u.rid >= 1000 && !u.disabled())
        .or_else(|| users.iter().find(|u| u.rid >= 1000))
        .or_else(|| users.iter().find(|u| u.rid == 500))
        .map(|u| u.rid)
}

fn accounts_ui(
    ui: &mut egui::Ui,
    users: &[User],
    admins: &[u32],
    sel: &mut Option<u32>,
    acct: &mut Option<AcctAct>,
    cap: Option<bool>, // capture : à partager ?
) {
    ui.heading("Comptes");
    ui.separator();
    if users.is_empty() {
        if cap == Some(true) {
            ui.label("Capture à partager : la liste des comptes (ruche SAM) n'y est pas, elle contient les mots de passe.");
            ui.label("Le démarrage de chaque profil se lit dans l'onglet Démarrage.");
            return;
        }
        ui.label("Ouvre un Windows (ligne du haut) ou choisis la ruche SAM dans la liste « Ruche ».");
        return;
    }
    egui::Grid::new("accts").striped(true).num_columns(5).show(ui, |ui| {
        ui.strong("Utilisateur");
        ui.strong("RID");
        ui.strong("Admin");
        ui.strong("NT");
        ui.strong("Bits de compte");
        ui.end_row();
        for u in users {
            if ui.selectable_label(*sel == Some(u.rid), &u.name).clicked() {
                *sel = Some(u.rid);
            }
            ui.monospace(format!("{} (0x{:x})", u.rid, u.rid));
            ui.label(if admins.contains(&u.rid) { "✔" } else { "" });
            ui.label(if u.nt_hash_present { "oui" } else { "non" });
            ui.label(sam::acb_names(u.acb).join(" "));
            ui.end_row();
        }
    });

    if let Some(rid) = *sel {
        if let Some(u) = users.iter().find(|u| u.rid == rid) {
            let is_admin = admins.contains(&rid);
            ui.separator();
            ui.heading(format!("{}{} (RID {})", if cap.is_none() { "Actions — " } else { "" }, u.name, u.rid));
            if cap.is_none() {
            ui.horizontal(|ui| {
                let lbl = if u.disabled() { "Activer" } else { "Désactiver" };
                if ui.button(lbl).clicked() {
                    *acct = Some(AcctAct::Enable(rid, u.disabled()));
                }
                if ui.add_enabled(u.locked(), egui::Button::new("Déverrouiller")).clicked() {
                    *acct = Some(AcctAct::Unlock(rid));
                }
                if ui.add_enabled(!is_admin, egui::Button::new("Promouvoir admin")).clicked() {
                    *acct = Some(AcctAct::Promote(rid));
                }
                if ui.add_enabled(is_admin, egui::Button::new("Rétrograder")).clicked() {
                    *acct = Some(AcctAct::Demote(rid));
                }
            });
            ui.horizontal(|ui| {
                ui.label(
                    egui::RichText::new("Zone à risque :").small().color(egui::Color32::from_rgb(200, 80, 80)),
                );
                if ui.button("Blanchir le mot de passe").clicked() {
                    *acct = Some(AcctAct::Blank(rid));
                }
            });
            }

            // résumé explicatif
            ui.separator();
            ui.label(egui::RichText::new("État du compte").strong());
            ui.label(format!(
                "• {}",
                if is_admin { "administrateur (membre des Administrateurs)" } else { "compte standard" }
            ));
            for phrase in acb_legend(u.acb) {
                ui.label(format!("• {phrase}"));
            }
        }
    }
}

fn tree_node(ui: &mut egui::Ui, h: &Hive, tree: &mut Tree, off: u32, label: &str) {
    let nk = match h.read_nk(off) {
        Ok(n) => n,
        Err(_) => return,
    };
    ui.horizontal(|ui| {
        if nk.n_sub > 0 {
            let open = tree.expanded.contains(&off);
            if ui.small_button(if open { "▼" } else { "▶" }).clicked() {
                if open {
                    tree.expanded.remove(&off);
                } else {
                    tree.expanded.insert(off);
                }
            }
        } else {
            ui.add_space(18.0);
        }
        let sel = tree.sel_key == Some(off);
        let lbl = if label.is_empty() { "(sans nom)" } else { label };
        let resp = ui.selectable_label(sel, lbl);
        if resp.clicked() {
            tree.sel_key = Some(off);
            tree.sel_value = None;
        }
        // défilement jusqu'au résultat de recherche sélectionné
        if tree.scroll_to == Some(off) {
            resp.scroll_to_me(Some(egui::Align::Center));
            tree.scroll_to = None;
        }
    });
    if tree.expanded.contains(&off) {
        // enfants depuis le cache (clone léger pour ne pas garder l'emprunt pendant la récursion)
        let children: Vec<(String, u32)> = tree.children(h, &nk).to_vec();
        let total = children.len();
        ui.indent(off, |ui| {
            if total > PAGE {
                // section courante alignée sur PAGE
                let cur = *tree.page.get(&off).unwrap_or(&0);
                let start = ((cur / PAGE) * PAGE).min(((total - 1) / PAGE) * PAGE);
                let end = (start + PAGE).min(total);
                ui.horizontal(|ui| {
                    if ui.add_enabled(start > 0, egui::Button::new("◂")).clicked() {
                        tree.page.insert(off, start.saturating_sub(PAGE));
                    }
                    ui.label(format!("{}–{} / {}", start + 1, end, total));
                    if ui.add_enabled(end < total, egui::Button::new("▸")).clicked() {
                        tree.page.insert(off, start + PAGE);
                    }
                });
                for (name, child) in &children[start..end] {
                    tree_node(ui, h, tree, *child, name);
                }
            } else {
                for (name, child) in &children {
                    tree_node(ui, h, tree, *child, name);
                }
            }
        });
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll_mount();
        let locked = self.locked();
        let win = self.st.as_ref().filter(|_| self.cap.is_none()).map(|s| s.config.clone()).unwrap_or_else(|| self.path.clone().into());
        let mounted = if locked { None } else { self.mount.get(&win).filter(|m| m.ntfs()) };
        let busy = self.mount.busy();
        if busy.is_some() {
            ui.disable(); // le disque est démonté un court instant
        }
        let ro = mounted.as_ref().is_some_and(|m| m.ro);
        let refused = self.mount.refused;
        let mut want = None;
        let mut do_search = false;
        let mut reveal_idx: Option<usize> = None;
        let mut do_save = false;
        let mut do_diff = false;
        let mut do_revert = false;
        let mut do_undo = false;
        let mut sam_act: Option<u8> = None; // 1 enregistrer+SAM · 2 abandonner+SAM · 3 rester
        let mut win_to_open: Option<String> = None;
        let mut hive_to_load: Option<String> = None;
        let mut shot_to_open = None;
        egui::Panel::top("top").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("Windows :");
                let r = ui.add(
                    egui::TextEdit::singleline(&mut self.win_path)
                        .desired_width(420.0)
                        .hint_text("disque, Windows, config ou capture .db"),
                );
                if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                    win_to_open = Some(self.win_path.clone());
                }
                if ui.button("Choisir…").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .set_title("Installation Windows (racine du disque, Windows, config… au choix)")
                        .pick_folder()
                    {
                        win_to_open = Some(p.display().to_string());
                    }
                }
                if ui.button("Capture…").on_hover_text("capture regsnap (.db) : la base n'est jamais modifiée, tes changements s'exportent en .reg").clicked() {
                    if let Some(p) = rfd::FileDialog::new().set_title("Capture regsnap").add_filter("captures regsnap", &["db"]).pick_file() {
                        win_to_open = Some(p.display().to_string());
                    }
                }
                if ui.button("Ouvrir").clicked() {
                    win_to_open = Some(self.win_path.clone());
                }
                if let Some(st) = &self.st {
                    ui.label(egui::RichText::new(&st.windows).weak());
                }
            });
            shot_to_open = self.cap_bar(ui);
            ui.horizontal(|ui| {
                ui.selectable_value(&mut self.view, View::Comptes, "Comptes");
                ui.selectable_value(&mut self.view, View::Registre, "Registre");
                ui.selectable_value(&mut self.view, View::Demarrage, "Démarrage");
                ui.selectable_value(&mut self.view, View::Services, "Services");
                ui.selectable_value(&mut self.view, View::Cles, "Clés").on_hover_text("clés de produit Windows et Office");
                ui.selectable_value(&mut self.view, View::Diff, "Modifs");
            });
            if matches!(self.view, View::Demarrage | View::Cles) {
                return; // l'onglet Démarrage a ses propres ruches et son bouton Enregistrer
            }
            ui.horizontal(|ui| {
                ui.label("Ruche :");
                let cur = self
                    .win_hives
                    .iter()
                    .find(|(_, p)| p.display().to_string() == self.path)
                    .map(|(n, _)| n.clone())
                    .unwrap_or_else(|| {
                        std::path::Path::new(&self.path)
                            .file_name()
                            .map(|f| f.to_string_lossy().into_owned())
                            .unwrap_or_else(|| "(aucune)".into())
                    });
                ui.add_enabled_ui(!self.win_hives.is_empty(), |ui| {
                    egui::ComboBox::from_id_salt("ruches").selected_text(cur).width(200.0).show_ui(ui, |ui| {
                        for (n, p) in &self.win_hives {
                            if ui.selectable_label(p.display().to_string() == self.path, n).clicked() {
                                hive_to_load = Some(p.display().to_string());
                            }
                        }
                    });
                });
                if ui.button("Autre fichier…").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .set_title("Choisir une ruche (SAM, SYSTEM, SOFTWARE, NTUSER.DAT…)")
                        .pick_file()
                    {
                        hive_to_load = Some(p.display().to_string());
                    }
                }
                if self.hive.is_some() && !locked && ui.button("Recharger").on_hover_text("relit le fichier (abandonne les modifs non sauvegardées)").clicked() {
                    hive_to_load = Some(self.path.clone());
                    self.dirty = false;
                }
                if self.dirty {
                    ui.colored_label(egui::Color32::from_rgb(220, 140, 0), if locked { "● modifiée" } else { "● non sauvegardé" });
                }
                if locked {
                    return;
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let can = self.hive.is_some() && self.dirty;
                    if ui.add_enabled(can, egui::Button::new(if ro { "💾 Passer en écriture et sauvegarder" } else { "💾 Sauvegarder" })).clicked() {
                        do_save = true;
                    }
                    ui.checkbox(&mut self.backup_on, "backup auto");
                    if self.unclean.is_some() {
                        ui.checkbox(&mut self.force, "forcer").on_hover_text("ce Windows ne démarre plus : écrire quand même, ses derniers changements dans cette ruche sont perdus");
                    }
                });
            });
        });

        egui::Panel::bottom("bottom").show(ui, |ui| {
            ui.horizontal(|ui| {
                if busy.is_some() || mounted.is_some() {
                    want = mount_badge::badge(ui, ro, busy, refused);
                    ui.separator();
                }
                if self.wait.is_some() {
                    ui.spinner();
                    ui.strong("lecture en cours…");
                    return;
                }
                ui.add(egui::Label::new(egui::RichText::new(&self.status).monospace()).wrap());
            });
        });

        if self.view == View::Registre {
        egui::Panel::left("tree").resizable(true).show(ui, |ui| {
            ui.horizontal(|ui| {
                let r = ui.add(egui::TextEdit::singleline(&mut self.search_term).hint_text("rechercher…"));
                if (ui.button("🔍").clicked()) || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter))) {
                    do_search = true;
                }
            });
            if !self.hits.is_empty() {
                egui::ScrollArea::vertical().id_salt("hits").max_height(130.0).show(ui, |ui| {
                    for (i, hit) in self.hits.iter().enumerate() {
                        let label = match &hit.value {
                            None => format!("🗀 {}", hit.path),
                            Some(name) => format!("◆ {}\\{}", hit.path, name),
                        };
                        if ui.selectable_label(false, label).clicked() {
                            reveal_idx = Some(i);
                        }
                    }
                });
                ui.separator();
            }
            ui.heading("Clés");
            ui.separator();
            egui::ScrollArea::vertical().id_salt("tree").show(ui, |ui| {
                if let Some(h) = self.hive.as_ref() {
                    tree_node(ui, h, &mut self.tree, h.root_offset(), "ROOT");
                } else {
                    ui.label("Charge une ruche.");
                }
            });
        });
        }

        let mut do_apply = false;
        let mut act: Option<Act> = None;
        let mut acct: Option<AcctAct> = None;
        let admins: Vec<u32> = self
            .hive
            .as_ref()
            .and_then(|h| h.alias_member_rids(sam::ADMINS_ALIAS_RID).ok())
            .unwrap_or_default();
        // changement d'onglet : en arrivant sur Comptes, on remet la SAM du Windows ouvert
        if self.view != self.prev_view {
            self.sam_prompt = false;
            self.enter_view();
            self.prev_view = self.view;
        }
        if self.view == View::Demarrage {
            egui::CentralPanel::default().show(ui, |ui| startup_ui::view(self, ui));
        } else if self.view == View::Cles {
            if self.keys.found.is_none() && self.st.is_some() && self.wait.is_none() {
                self.wait = Some((2, capture::Wait::Keys));
            }
            egui::CentralPanel::default().show(ui, |ui| keys_ui::view(self, ui));
        } else {
        egui::CentralPanel::default().show(ui, |ui| {
            if let Some((need, _)) = self.wanted().filter(|_| self.sam_prompt) {
                let cur = self.hive_label();
                ui.add_space(12.0);
                ui.heading(format!("Charger {need} ?"));
                ui.label(format!("La ruche {cur} a des modifications non enregistrées."));
                ui.label(format!("Cet onglet travaille sur la ruche {need} de ce Windows : il faut d'abord décider quoi faire de ces modifications."));
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    let b = if self.backup_on { " (avec .bak)" } else { "" };
                    if ui.button(format!("💾 {}{b} et charger {need}", if ro { "Passer en écriture, enregistrer" } else { "Enregistrer" })).clicked() {
                        sam_act = Some(1);
                    }
                    if ui.button(egui::RichText::new(format!("Abandonner les modifs et charger {need}")).color(egui::Color32::from_rgb(225, 90, 80))).clicked() {
                        sam_act = Some(2);
                    }
                    if ui.button(format!("Rester sur {cur}")).clicked() {
                        sam_act = Some(3);
                    }
                });
                return;
            }
            if self.view == View::Comptes {
                let cap = self.cap.as_ref().filter(|_| self.locked()).map(|c| c.shared);
                accounts_ui(ui, &self.users, &admins, &mut self.sel_user, &mut acct, cap);
                startup_ui::account_summary(self, ui);
                return;
            }
            if self.view == View::Services {
                services_ui::view(self, ui);
                return;
            }
            if self.view == View::Diff {
                ui.heading(format!("Modifications de {} depuis le chargement", self.hive_label()));
                if !self.kept.is_empty() {
                    let l: Vec<&str> = self.kept.keys().map(|k| k.trim_start_matches('\0')).collect();
                    ui.label(format!("Modifiées aussi : {} (choisis-les dans « Ruche »).", l.join(", ")));
                }
                if self.st.as_ref().is_some_and(|s| s.dirty_count() > 0) {
                    ui.label("L'onglet Démarrage a ses propres changements, non listés ici.");
                }
                ui.horizontal(|ui| {
                    if !locked && ui.add_enabled(self.pending(), egui::Button::new("Exporter en .reg…")).on_hover_text("pour importer ces changements dans un Windows en marche ; ceux de l'onglet Démarrage compris").clicked() {
                        self.wait = Some((2, capture::Wait::Export));
                    }
                    if ui.button("Recalculer").clicked() {
                        do_diff = true;
                    }
                    let n_undo = self.undo_stack.len();
                    if ui
                        .add_enabled(n_undo > 0, egui::Button::new(format!("Annuler dernière ({n_undo})")))
                        .clicked()
                    {
                        do_undo = true;
                    }
                    if ui
                        .add_enabled(self.modified, egui::Button::new("Annuler tout (revenir au snapshot)"))
                        .clicked()
                    {
                        do_revert = true;
                    }
                });
                ui.separator();
                if self.diff_entries.is_empty() {
                    ui.label("Aucune modif listée — clique Recalculer.");
                } else {
                    egui::ScrollArea::vertical().show(ui, |ui| {
                        for e in &self.diff_entries {
                            let t = match &e.value {
                                Some(v) => format!("[{}] {}\\{}", e.kind.label(), e.path, v),
                                None => format!("[{}] {}", e.kind.label(), e.path),
                            };
                            ui.monospace(t);
                        }
                    });
                }
                return;
            }
            let Some(h) = self.hive.as_ref() else {
                ui.label("—");
                return;
            };
            let Some(key_off) = self.tree.sel_key else {
                ui.label("Sélectionne une clé dans l'arbre.");
                return;
            };
            let nk: Nk = match h.read_nk(key_off) {
                Ok(n) => n,
                Err(e) => {
                    ui.colored_label(egui::Color32::RED, format!("erreur: {e}"));
                    return;
                }
            };
            ui.heading("Valeurs");
            ui.separator();
            let values = h.values(&nk).unwrap_or_default();
            egui::Grid::new("vals").striped(true).num_columns(3).show(ui, |ui| {
                ui.strong("Nom");
                ui.strong("Type");
                ui.strong("Aperçu");
                ui.end_row();
                for v in &values {
                    let sel = self.tree.sel_value.as_deref() == Some(v.name.as_str());
                    if ui.selectable_label(sel, &v.name).clicked() {
                        self.tree.sel_value = Some(v.name.clone());
                        // charge le tampon d'édition selon le type
                        self.edit_type = v.vtype;
                        let t = to_text(v.vtype, &v.data);
                        self.edit_hex = t.is_none();
                        self.edit_buf = t.unwrap_or_else(|| hex(&v.data));
                    }
                    ui.label(type_label(v.vtype));
                    ui.monospace(if v.data.is_empty() {
                        "(vide)".to_string()
                    } else {
                        preview(v.vtype, &v.data)
                    });
                    ui.end_row();
                }
            });

            ui.separator();
            if self.frozen() {
                if let Some(n) = &self.tree.sel_value {
                    ui.horizontal(|ui| {
                        ui.heading(n);
                        if ui.button("Copier").clicked() {
                            ui.ctx().copy_text(self.edit_buf.clone());
                        }
                    });
                    // sélectionnable, pas modifiable
                    egui::ScrollArea::vertical().id_salt("contenu").show(ui, |ui| {
                        ui.add(egui::TextEdit::multiline(&mut self.edit_buf.as_str()).font(egui::TextStyle::Monospace).desired_rows(4).desired_width(f32::INFINITY));
                    });
                }
                return;
            }
            ui.collapsing("Structure (ajout / suppression)", |ui| {
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.new_value_name).hint_text("nom de valeur"));
                    egui::ComboBox::from_id_salt("newvtype")
                        .selected_text(type_name(self.new_value_type))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.new_value_type, reg::REG_SZ, "REG_SZ");
                            for t in [reg::REG_EXPAND_SZ, reg::REG_MULTI_SZ, reg::REG_DWORD, REG_QWORD, reg::REG_BINARY] {
                                ui.selectable_value(&mut self.new_value_type, t, type_name(t));
                            }
                        });
                    if ui.button("Ajouter valeur").clicked() {
                        act = Some(Act::AddValue(key_off, self.new_value_type));
                    }
                    let name = self.tree.sel_value.clone();
                    if ui.add_enabled(name.is_some(), egui::Button::new("Supprimer la valeur sélectionnée")).clicked() {
                        if let Some(n) = name {
                            act = Some(Act::DelValue(key_off, n));
                        }
                    }
                });
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut self.new_key_name).hint_text("nom de sous-clé"));
                    if ui.button("Ajouter sous-clé").clicked() {
                        act = Some(Act::AddKey(key_off));
                    }
                    if ui.button("Supprimer cette clé (si vide)").clicked() {
                        act = Some(Act::DelKey(key_off));
                    }
                });
            });

            if self.tree.sel_value.is_some() {
                ui.separator();
                ui.heading("Édition");
                let was = self.edit_hex;
                ui.horizontal(|ui| {
                    ui.label(type_label(self.edit_type));
                    ui.checkbox(&mut self.edit_hex, "en octets hexadécimaux");
                    ui.weak(match self.edit_type {
                        reg::REG_DWORD | REG_QWORD if !self.edit_hex => "un nombre, ou 0x…",
                        reg::REG_MULTI_SZ if !self.edit_hex => "une chaîne par ligne",
                        _ => "",
                    });
                });
                if was != self.edit_hex {
                    // la saisie en cours est convertie ; impossible : on reste comme avant
                    let conv = from_text(self.edit_type, was, &self.edit_buf).ok().and_then(|b| if was { to_text(self.edit_type, &b) } else { Some(hex(&b)) });
                    match conv {
                        Some(t) => self.edit_buf = t,
                        None => self.edit_hex = was,
                    }
                }
                ui.add(
                    egui::TextEdit::multiline(&mut self.edit_buf)
                        .desired_rows(4)
                        .desired_width(f32::INFINITY),
                );
                if ui.button("Appliquer").clicked() {
                    do_apply = true;
                }
                ui.label(
                    egui::RichText::new(
                        "L'écriture se fait en mémoire (réalloc si besoin via l'allocateur). \
                         Rien sur disque avant Sauvegarder ou l'export.",
                    )
                    .small()
                    .weak(),
                );
            }
        });
        }

        if do_apply {
            self.apply_value();
        }
        if let Some(w) = want {
            self.mount.switch(&win, if matches!(w, mount_badge::Want::Force) { Mode::Force } else { Mode::Ro });
        }
        if let Some(a) = act {
            self.run_act(a);
        }
        if let Some(a) = acct {
            self.run_acct(a);
        }
        if do_search {
            self.do_search();
        }
        if let Some(i) = reveal_idx {
            self.reveal(i);
        }
        if do_save {
            self.ask_save(Save::Main);
        }
        if do_diff {
            self.run_diff();
        }
        if do_revert {
            self.run_revert();
        }
        if do_undo {
            self.run_undo();
        }
        match sam_act {
            Some(1) => {
                self.ask_save(Save::ThenSam);
            }
            Some(2) => {
                self.dirty = false;
                self.sam_prompt = false;
                self.load_wanted();
                self.status = format!("modifications abandonnées · {}", self.status);
            }
            Some(3) => {
                self.sam_prompt = false;
                self.view = View::Registre;
                self.prev_view = View::Registre;
            }
            _ => {}
        }
        if let Some((db, id)) = shot_to_open {
            self.wait = Some((2, capture::Wait::Shot(db, Some(id))));
        }
        if let Some(p) = win_to_open {
            self.win_open(p);
        }
        if let Some(p) = hive_to_load {
            if self.dirty && !self.locked() {
                self.status = "ruche modifiée non sauvegardée : sauvegarde ou « Recharger » d'abord".into();
            } else if regsnapdb::read::is_db(std::path::Path::new(&p)) {
                self.wait = Some((2, capture::Wait::Shot(p.into(), None)));
            } else if p.starts_with('\0') {
                self.wait = Some((2, capture::Wait::Hive(p)));
            } else {
                self.path = p;
                self.load();
            }
        }
        self.export_window(ui.ctx());
        self.poll_wait(ui.ctx());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saisie_garde_le_type() {
        for (t, d) in [
            (reg::REG_DWORD, vec![4, 0, 0, 0]),
            (REG_QWORD, vec![1, 0, 0, 0, 0, 0, 0, 1]),
            (reg::REG_EXPAND_SZ, hive::encode_utf16le("%TEMP%\\é\0")),
            (reg::REG_MULTI_SZ, hive::encode_utf16le("un\0deux\0\0")),
        ] {
            assert_eq!(from_text(t, false, &to_text(t, &d).unwrap()).unwrap(), d);
        }
        assert_eq!(from_text(reg::REG_DWORD, false, " 0x1F ").unwrap(), [31, 0, 0, 0]);
        assert!(from_text(reg::REG_DWORD, false, "4294967296").is_err() && from_text(reg::REG_DWORD, false, "auto").is_err());
        assert_eq!(to_text(reg::REG_DWORD, &[1]), None, "taille anormale : hexadécimal");
        assert_eq!(to_text(reg::REG_SZ, &[0x61, 0]), None, "sans zéro final : hexadécimal");
        assert_eq!(to_text(reg::REG_BINARY, &[1]), None);
    }
}
