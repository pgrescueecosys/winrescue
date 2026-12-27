//! `regsnap-gui` — comparateur/rejoueur de captures de registre (egui / eframe 0.38).
//!
//! Pas un regedit : on compare deux captures (A = référence, B = résultat voulu,
//! éventuellement choisi dans une base multi-captures), on coche les changements
//! dans un arbre tri-state, puis on les applique à une cible vivante — avec un
//! aperçu (dry-run) obligatoire, en tout-ou-rien, `Forcer` pour passer outre.
//!
//! Toute la logique vit dans `regsnapdb` (qui réexporte `hive`) ; ici, que de l'UI.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use regsnapdb::hive::{reg, utf16le, Hive};
use regsnapdb::{
    apply_hive, changeset, default_excludes, default_roots, discover_appdata_roots, fs_changeset,
    fmt_filetime, fmt_unix, fs_perimeter_warn, hives_warn, report_html, report_json, report_txt, ApplyReport, FsDiff, FsKind, Patch,
    PatchOp, SnapshotInfo, Store, target_file,
};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Instant;

/// Changements registre, fichiers, puis avertissements (ruches, périmètre fichiers).
type CmpResult = Result<(Vec<Patch>, Vec<FsDiff>, Option<String>, Option<String>, Option<String>), String>;

/// Au-delà, l'arbre s'ouvre replié sur la liste des ruches.
const EXPAND_MAX: usize = 500;

#[path = "../../hive/gui/mount_badge.rs"]
mod mount_badge;
use regsnapdb::hive::mount::Mode;

fn main() -> eframe::Result {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1150.0, 760.0]),
        ..Default::default()
    };
    eframe::run_native(
        "regsnap — comparer & rejouer des captures de registre",
        opts,
        Box::new(|_cc| Ok(Box::new(App::with_args(std::env::args_os().skip(1).map(PathBuf::from).collect())))),
    )
}

// ───────────────────────────── état de capture (thread) ─────────────────────────────

#[derive(Default, Clone)]
struct Prog {
    hive: String,
    done: usize,
    total: usize,
    result: Option<Result<String, String>>, // Ok(chemin .db) | Err(message)
    aside: Option<String>,                   // ancienne base (format 1) mise de côté
    /// Captures complètes restées dans la base, si on vient d'en faire une à partager.
    old_private: usize,
}

struct CaptureJob {
    prog: Arc<Mutex<Prog>>,
    handle: Option<JoinHandle<()>>,
    to_a: bool,
    src: String,
}

/// Comparaison en thread de fond (pour ne pas figer la fenêtre sur un gros diff).
/// Couple comparé (bases + captures) : un résultat ne vaut que pour ce couple.
type SelKey = (Option<PathBuf>, Option<i64>, Option<PathBuf>, Option<i64>);

/// Ouverture d'une base en arrière-plan (une grosse base peut prendre plusieurs secondes).
struct LoadJob {
    to_a: bool,
    path: PathBuf,
    started: Instant,
    res: Arc<Mutex<Option<Result<Vec<SnapshotInfo>, String>>>>,
}

/// Bases trouvées dans le dossier des captures (fenêtre « Ouvrir une base »).
struct DbFile {
    path: PathBuf,
    name: String,
    size: u64,
    modified: String,
}

struct CompareJob {
    res: Arc<Mutex<Option<CmpResult>>>,
    handle: Option<JoinHandle<()>>,
    started: Instant,
}

#[derive(Clone)]
struct PreviewLine {
    hive: String,
    has_target: bool,
    rep: ApplyReport,
}

// ───────────────────────────── application ─────────────────────────────

struct App {
    a_path: Option<PathBuf>,
    a_snaps: Vec<SnapshotInfo>,
    a_sel: Option<i64>,
    a_src: Option<String>,
    b_path: Option<PathBuf>,
    b_snaps: Vec<SnapshotInfo>,
    b_sel: Option<i64>,
    b_src: Option<String>,
    comparing: Option<CompareJob>,

    patches: Vec<Patch>,
    fs: Vec<FsDiff>,
    fs_perimeter: Option<String>,
    hives_note: Option<String>,
    profiles_note: Option<String>, // profils apparus / disparus (information)
    /// Lignes affichées, recalculées seulement si leur clé change.
    rows: Arc<Vec<Row>>,
    rows_key: Option<RowsKey>,
    /// Incrémenté à chaque nouveau diff et à chaque pliage/dépliage.
    version: u64,
    checked: Vec<bool>,
    expanded: HashSet<String>,
    filter: String,
    show_add: bool,
    show_del: bool,
    show_chg: bool,
    /// Fichiers : n'afficher que ce qui peut se lancer (exe, dll, scripts…).
    exe_only: bool,
    sel_detail: Option<Sel>,

    target_dir: Option<PathBuf>,
    dir_b2a: bool,
    force: bool,
    backup: bool,
    preview: Option<Vec<PreviewLine>>,

    capture: Option<CaptureJob>,
    threads: usize, // 0 = auto
    accumulate: bool,
    per_disk: bool,
    share: bool,
    keep: regsnapdb::share::Keep,
    scan_files: bool,
    scan_appdata: bool,
    exclude_noise: bool,
    fs_news_only: bool,
    db_folder: Option<PathBuf>,
    per_machine: bool,
    conf_path: Option<PathBuf>,
    show_settings: bool,
    loading: Vec<LoadJob>,
    pending_compare: bool,
    mount: regsnapdb::hive::mount::Watch,
    /// Windows montés, relus toutes les 2 s : état affiché avant même une capture.
    windows: Vec<regsnapdb::hive::mount::Mount>,
    windows_at: Option<Instant>,
    after_mount: Option<AfterMount>,
    /// Disque monté en écriture choisi pour une capture : on demande d'abord.
    ask_ro: Option<(PathBuf, bool)>,
    /// Comparaison terminée sans aucune différence : texte à afficher à la place de l'arbre.
    no_diff: Option<(SelKey, String)>,
    /// A et B du diff affiché (figés au lancement de la comparaison).
    cmp_labels: (String, String),
    /// Fenêtre « Ouvrir une base » : Some(true) pour A, Some(false) pour B.
    open_picker: Option<bool>,
    picker_files: Vec<DbFile>,
    pick_dbfolder_req: bool, // « Changer… » demandé depuis la fenêtre Paramètres
    status: String,
}

impl App {
    fn new() -> Self {
        let conf = regsnapdb::conf::Conf::load();
        // défaut : à côté du .conf (~/.config/regsnap installé, ou à côté de l'exe en live)
        let folder = conf.folder();
        let _ = std::fs::create_dir_all(&folder); // pour que les boîtes de choix puissent s'y ouvrir
        let db_folder = Some(folder);
        let (per_machine, accumulate, conf_path) = (conf.per_machine, conf.accumulate, conf.path.clone());
        App {
            a_path: None,
            a_snaps: Vec::new(),
            a_sel: None,
            a_src: None,
            b_path: None,
            b_snaps: Vec::new(),
            b_sel: None,
            b_src: None,
            comparing: None,
            patches: Vec::new(),
            fs: Vec::new(),
            fs_perimeter: None,
            hives_note: None,
            profiles_note: None,
            rows: Arc::default(),
            rows_key: None,
            version: 0,
            checked: Vec::new(),
            expanded: HashSet::new(),
            filter: String::new(),
            show_add: true,
            show_del: true,
            show_chg: true,
            exe_only: false,
            sel_detail: None,
            target_dir: None,
            dir_b2a: false,
            force: false,
            backup: true,
            preview: None,
            capture: None,
            threads: conf.threads,
            accumulate,
            per_disk: conf.per_disk,
            share: conf.share,
            keep: conf.keep,
            scan_files: conf.scan_files,
            scan_appdata: conf.scan_appdata,
            exclude_noise: conf.exclude_noise,
            fs_news_only: conf.news_only,
            db_folder,
            per_machine,
            conf_path,
            show_settings: false,
            loading: Vec::new(),
            pending_compare: false,
            mount: Default::default(),
            windows: Vec::new(),
            windows_at: None,
            after_mount: None,
            ask_ro: None,
            no_diff: None,
            cmp_labels: Default::default(),
            open_picker: None,
            picker_files: Vec::new(),
            pick_dbfolder_req: false,
            status: "Choisis une base A (référence) et une base B (résultat voulu).".into(),
        }
    }

    /// `regsnap-gui [A.db [B.db]]` : ouvre les bases, et compare si les deux sont là.
    fn with_args(args: Vec<PathBuf>) -> Self {
        let mut app = App::new();
        let mut it = args.into_iter();
        if let Some(a) = it.next() {
            app.load_a(a);
        }
        if let Some(b) = it.next() {
            app.load_b(b);
            app.pending_compare = true; // comparé dès que les deux bases sont lues
        }
        app
    }

    fn refresh_rows(&mut self) {
        let key = (
            self.version,
            self.filter.clone(),
            [self.show_add, self.show_del, self.show_chg, self.fs_news_only, self.exe_only],
        );
        if self.rows_key.as_ref() != Some(&key) {
            self.rows = Arc::new(build_rows(self));
            self.rows_key = Some(key);
        }
    }

    fn save_settings(&mut self) {
        let conf = regsnapdb::conf::Conf {
            db_folder: self.db_folder.clone(),
            per_machine: self.per_machine,
            accumulate: self.accumulate,
            per_disk: self.per_disk,
            share: self.share,
            keep: self.keep,
            path: self.conf_path.clone(),
            scan_files: self.scan_files,
            scan_appdata: self.scan_appdata,
            exclude_noise: self.exclude_noise,
            news_only: self.fs_news_only,
            threads: self.threads,
        };
        if !conf.save() {
            self.status = "réglage non persisté (emplacement non inscriptible)".into();
        }
    }

    fn load_a(&mut self, p: PathBuf) {
        self.start_load(true, p);
    }

    fn load_b(&mut self, p: PathBuf) {
        self.start_load(false, p);
    }

    fn start_load(&mut self, to_a: bool, path: PathBuf) {
        if to_a { self.a_src = None } else { self.b_src = None }
        self.loading.retain(|j| j.to_a != to_a); // un nouveau choix remplace le précédent
        let res = Arc::new(Mutex::new(None));
        let (r2, p2) = (res.clone(), path.clone());
        std::thread::spawn(move || {
            let out = Store::open(&p2).and_then(|s| s.list()).map_err(|e| e.to_string());
            if let Ok(mut g) = r2.lock() {
                *g = Some(out);
            }
        });
        self.loading.push(LoadJob { to_a, path, started: Instant::now(), res });
    }

    fn poll_load(&mut self, ctx: &egui::Context) {
        if self.loading.is_empty() {
            return;
        }
        ctx.request_repaint();
        let mut done = Vec::new();
        self.loading.retain(|j| match j.res.lock().ok().and_then(|mut g| g.take()) {
            Some(r) => {
                done.push((j.to_a, j.path.clone(), r));
                false
            }
            None => true,
        });
        for (to_a, path, r) in done {
            if to_a {
                self.apply_a(path, r);
            } else {
                self.apply_b(path, r);
            }
        }
        if self.loading.is_empty() && self.pending_compare {
            self.pending_compare = false;
            self.compare();
        }
    }

    /// Liste de A (celle de B si c'est la même base : elle est la plus fraîche).
    fn a_list(&self) -> &[SnapshotInfo] {
        if self.a_path.is_some() && self.a_path == self.b_path { &self.b_snaps } else { &self.a_snaps }
    }
    fn a_info(&self) -> Option<&SnapshotInfo> {
        self.a_list().iter().find(|s| Some(s.id) == self.a_sel)
    }
    fn b_info(&self) -> Option<&SnapshotInfo> {
        self.b_snaps.iter().find(|s| Some(s.id) == self.b_sel)
    }
    fn sel_key(&self) -> SelKey {
        (self.a_path.clone(), self.a_sel, self.b_path.clone(), self.b_sel)
    }

    /// A et B désignent la même capture (même fichier, même numéro).
    fn same_capture(&self) -> bool {
        let same_file = match (&self.a_path, &self.b_path) {
            (Some(a), Some(b)) => {
                a == b || std::fs::canonicalize(a).ok().is_some_and(|x| std::fs::canonicalize(b).ok() == Some(x))
            }
            _ => false,
        };
        same_file && self.a_sel.is_some() && self.a_sel == self.b_sel
    }
    /// Noms des bases de A et de B ; avec leur dossier si deux fichiers différents
    /// portent le même nom.
    fn db_names(&self) -> (String, String) {
        let name = |p: &Option<PathBuf>, n: usize| -> String {
            let Some(p) = p else { return String::new() };
            let parts: Vec<_> = p.iter().map(|x| x.to_string_lossy().into_owned()).collect();
            parts[parts.len().saturating_sub(n)..].join("/")
        };
        let (a, b) = (name(&self.a_path, 1), name(&self.b_path, 1));
        if a == b && self.a_path != self.b_path {
            for n in 2..6 {
                let (x, y) = (name(&self.a_path, n), name(&self.b_path, n));
                if x != y {
                    return (x, y);
                }
            }
        }
        (a, b)
    }
    fn no_diff_text(&self) -> String {
        let d = |s: Option<&SnapshotInfo>, db: &str| {
            s.map(|s| {
                s.describe(db)
            })
            .unwrap_or_default()
        };
        let (na, nb) = self.db_names();
        let mut t = format!("A : {}\nB : {}", d(self.a_info(), &na), d(self.b_info(), &nb));
        if let (Some(a), Some(b)) = (self.a_info(), self.b_info()) {
            if let Some(w) = regsnapdb::disk_warn(a, b) {
                t.push_str(&format!("\n\n{w}."));
            } else if regsnapdb::stale_warn(a, b).is_some() {
                t.push_str("\n\nAucune écriture de registre entre les deux : la source n'a sans doute pas changé (disque figé par un instantané de VM ?).");
            }
        }
        t
    }

    /// Bases du dossier des captures (et de ses sous-dossiers par machine), récentes d'abord.
    fn scan_dbs(&mut self) {
        let mut v = Vec::new();
        if let Some(dir) = &self.db_folder {
            let mut dirs = vec![dir.clone()];
            if let Ok(rd) = std::fs::read_dir(dir) {
                dirs.extend(rd.flatten().filter(|e| e.path().is_dir()).map(|e| e.path()));
            }
            for d in dirs {
                for e in std::fs::read_dir(&d).into_iter().flatten().flatten() {
                    let p = e.path();
                    if p.extension().is_some_and(|x| x.eq_ignore_ascii_case("db")) {
                        let md = e.metadata().ok();
                        let secs = md
                            .as_ref()
                            .and_then(|m| m.modified().ok())
                            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                            .map(|d| d.as_secs() as i64)
                            .unwrap_or(0);
                        let name = p.strip_prefix(dir).unwrap_or(&p).display().to_string();
                        v.push((secs, DbFile { name, size: md.map(|m| m.len()).unwrap_or(0), modified: fmt_unix(secs).unwrap_or_default(), path: p }));
                    }
                }
            }
        }
        v.sort_by(|a, b| b.0.cmp(&a.0));
        self.picker_files = v.into_iter().map(|x| x.1).collect();
    }

    fn apply_a(&mut self, p: PathBuf, r: Result<Vec<SnapshotInfo>, String>) {
        match r {
            Ok(mut snaps) if !snaps.is_empty() => {
                snaps.sort_by(|a, b| a.machine.cmp(&b.machine).then(a.id.cmp(&b.id)));
                self.a_sel = snaps.iter().max_by_key(|s| s.id).map(|s| s.id);
                self.a_snaps = snaps;
                self.a_path = Some(p);
                // même base en B : la liste qu'on vient de lire remplace l'autre
                if self.a_path == self.b_path {
                    self.b_snaps = self.a_snaps.clone();
                    if self.b_info().is_none() {
                        self.b_sel = self.b_snaps.iter().map(|s| s.id).max();
                    }
                }
            }
            Ok(_) => self.status = "base A vide".into(),
            Err(e) => self.status = format!("erreur base A : {e}"),
        }
        self.sync_a_default();
    }

    fn apply_b(&mut self, p: PathBuf, r: Result<Vec<SnapshotInfo>, String>) {
        match r {
            Ok(mut snaps) if !snaps.is_empty() => {
                snaps.sort_by(|a, b| a.machine.cmp(&b.machine).then(a.id.cmp(&b.id)));
                self.b_sel = snaps.iter().max_by_key(|s| s.id).map(|s| s.id);
                self.b_snaps = snaps;
                self.b_path = Some(p);
                if self.a_path == self.b_path {
                    self.a_snaps = self.b_snaps.clone();
                }
            }
            Ok(_) => self.status = "base B vide".into(),
            Err(e) => self.status = format!("erreur base B : {e}"),
        }
        self.sync_a_default();
    }

    /// Même base des deux côtés : A se cale sur le snapshot juste avant celui de B,
    /// quel que soit l'ordre d'ouverture. Si A est vide et que la base de B contient
    /// une série, A prend cette même base.
    fn sync_a_default(&mut self) {
        if self.a_path.is_none() && self.b_snaps.len() > 1 {
            self.a_path = self.b_path.clone();
        }
        if self.a_path.is_none() || self.a_path != self.b_path {
            return;
        }
        let prev = self.b_snaps.iter().map(|s| s.id).filter(|&id| Some(id) < self.b_sel).max();
        if prev.is_some() {
            self.a_sel = prev;
        }
    }

    fn compare(&mut self) {
        if self.comparing.is_some() {
            return;
        }
        if !self.loading.is_empty() {
            self.pending_compare = true;
            return;
        }
        self.no_diff = None;
        let (ap, asel) = match (&self.a_path, self.a_sel) {
            (Some(p), Some(s)) => (p.clone(), s),
            _ => { self.status = "choisis la base A".into(); return; }
        };
        let (bp, bsel) = match (&self.b_path, self.b_sel) {
            (Some(p), Some(s)) => (p.clone(), s),
            _ => { self.status = "choisis la base B".into(); return; }
        };
        self.cmp_labels = self.ab_labels();
        let res: Arc<Mutex<Option<CmpResult>>> = Arc::new(Mutex::new(None));
        let r2 = res.clone();
        let handle = std::thread::spawn(move || {
            let out = (|| -> CmpResult {
                let sa = Store::open(&ap).map_err(|e| e.to_string())?;
                let sb = Store::open(&bp).map_err(|e| e.to_string())?;
                let ps = changeset(&sa, asel, &sb, bsel).map_err(|e| e.to_string())?;
                let fs = fs_changeset(&sa, asel, &sb, bsel).map_err(|e| e.to_string())?;
                let warn = fs_perimeter_warn(&sa, asel, &sb, bsel).map_err(|e| e.to_string())?;
                let hw = hives_warn(&sa, asel, &sb, bsel).map_err(|e| e.to_string())?;
                let pn = regsnapdb::profile_changes(&sa, asel, &sb, bsel).map_err(|e| e.to_string())?.note();
                Ok((ps, fs, warn, hw, pn))
            })();
            if let Ok(mut g) = r2.lock() {
                *g = Some(out);
            }
        });
        self.comparing = Some(CompareJob { res, handle: Some(handle), started: Instant::now() });
        self.status = "comparaison en cours…".into();
    }

    /// Fenêtre « Ouvrir une base » : bases du dossier des captures, ou sélecteur système.
    fn picker_window(&mut self, ctx: &egui::Context) {
        let Some(to_a) = self.open_picker else { return };
        let mut open = true;
        let mut chosen: Option<PathBuf> = None;
        let mut browse = false;
        let mut refresh = false;
        let title = if to_a { "Ouvrir une base — A (référence)" } else { "Ouvrir une base — B (résultat voulu)" };
        egui::Window::new(title).open(&mut open).collapsible(false).default_width(620.0).show(ctx, |ui| {
            let dir = self.db_folder.as_ref().map(|d| d.display().to_string()).unwrap_or_else(|| "(dossier courant)".into());
            ui.label(egui::RichText::new(format!("Dossier des captures : {dir}")).weak());
            ui.separator();
            if self.picker_files.is_empty() {
                ui.label("aucune base .db dans ce dossier");
            }
            egui::ScrollArea::vertical().max_height(320.0).show(ui, |ui| {
                egui::Grid::new("dbfiles").striped(true).num_columns(3).spacing([16.0, 4.0]).show(ui, |ui| {
                    for f in &self.picker_files {
                        if ui.selectable_label(false, &f.name).on_hover_text(f.path.display().to_string()).clicked() {
                            chosen = Some(f.path.clone());
                        }
                        ui.label(human_size(f.size as i64));
                        ui.label(egui::RichText::new(&f.modified).weak());
                        ui.end_row();
                    }
                });
            });
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("Autre emplacement…").clicked() {
                    browse = true;
                }
                if ui.button("Rafraîchir").clicked() {
                    refresh = true;
                }
            });
        });
        if refresh {
            self.scan_dbs();
        }
        if browse {
            let mut dlg = rfd::FileDialog::new().add_filter("bases regsnap", &["db"]);
            if let Some(d) = &self.db_folder {
                dlg = dlg.set_directory(d);
            }
            chosen = dlg.pick_file();
            if chosen.is_none() {
                return; // annulé : la fenêtre reste ouverte
            }
        }
        if let Some(p) = chosen {
            self.open_picker = None;
            if to_a { self.load_a(p) } else { self.load_b(p) }
        } else if !open {
            self.open_picker = None;
        }
    }

    /// Fenêtre ⚙ Paramètres ; renvoie vrai si un réglage a changé (à enregistrer).
    fn settings_window(&mut self, ctx: &egui::Context) -> bool {
        if !self.show_settings {
            return false;
        }
        let mut open = true;
        let mut changed = false;
        egui::Window::new("⚙ Paramètres")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::RIGHT_TOP, [-8.0, 34.0])
            .show(ctx, |ui| {
                ui.label(egui::RichText::new("Captures").strong());
                ui.horizontal(|ui| {
                    ui.label("Dossier :");
                    ui.label(self.db_folder.as_ref().map(|d| d.display().to_string()).unwrap_or_else(|| "(dossier courant)".into()));
                    if ui.button("Changer…").clicked() {
                        self.pick_dbfolder_req = true;
                    }
                });
                changed |= ui
                    .checkbox(&mut self.accumulate, "une base par machine (captures empilées, dédoublonnées)")
                    .on_hover_text("décoche pour un fichier horodaté par capture")
                    .changed();
                changed |= ui
                    .checkbox(&mut self.per_disk, "séparer aussi par disque")
                    .on_hover_text("pour des PC clonés, qui portent le même nom : le numéro du disque s'ajoute au nom de la base")
                    .changed();
                changed |= ui.checkbox(&mut self.per_machine, "sous-dossier par machine").changed();
                changed |= ui
                    .checkbox(&mut self.share, "capture à partager (sans mots de passe)")
                    .on_hover_text("laisse de côté les ruches SAM et SECURITY et les valeurs nommées comme un mot de passe. Décoche pour tout garder.")
                    .changed();
                if self.share {
                    ui.indent("keep", |ui| {
                        changed |= ui
                            .checkbox(&mut self.keep.sites, "garder les sites tapés et les recherches")
                            .on_hover_text("utile pour remonter à un site piégé. Internet Explorer et l'Explorateur seulement : l'historique des autres navigateurs n'est pas dans le registre.")
                            .changed();
                        changed |= ui.checkbox(&mut self.keep.recent, "garder les documents et dossiers récents").changed();
                    });
                }
                ui.separator();
                ui.label(egui::RichText::new("Fichiers").strong());
                changed |= ui.checkbox(&mut self.scan_files, "scanner les fichiers à la capture").changed();
                ui.add_enabled_ui(self.scan_files, |ui| {
                    changed |= ui.checkbox(&mut self.scan_appdata, "inclure AppData (Roaming + Local de chaque utilisateur)").changed();
                    changed |= ui
                        .checkbox(&mut self.exclude_noise, "exclure caches et volatils")
                        .on_hover_text("Temp, INetCache, GPUCache… — décoche pour le forensic")
                        .changed();
                });
                changed |= ui
                    .checkbox(&mut self.fs_news_only, "afficher seulement les nouveaux venus")
                    .on_hover_text("masque les fichiers seulement modifiés dans l'arbre")
                    .changed();
                ui.separator();
                ui.label(egui::RichText::new("Hachage").strong());
                ui.horizontal(|ui| {
                    ui.label("Threads :");
                    for (v, t) in [(0usize, "auto"), (1, "1"), (2, "2")] {
                        changed |= ui.selectable_value(&mut self.threads, v, t).changed();
                    }
                });
                ui.separator();
                let where_ = self.conf_path.as_ref().map(|p| p.display().to_string()).unwrap_or_else(|| "nulle part (aucun emplacement inscriptible)".into());
                ui.label(egui::RichText::new(format!("Réglages enregistrés dans {where_}")).small().weak());
            });
        if !open {
            self.show_settings = false;
        }
        changed
    }

    fn poll_compare(&mut self, ctx: &egui::Context) {
        let ready = self
            .comparing
            .as_ref()
            .map(|j| {
                ctx.request_repaint();
                j.res.lock().map(|g| g.is_some()).unwrap_or(false)
            })
            .unwrap_or(false);
        if !ready {
            return;
        }
        let mut job = self.comparing.take().unwrap();
        if let Some(h) = job.handle.take() {
            let _ = h.join();
        }
        let r = job.res.lock().ok().and_then(|mut g| g.take());
        match r {
            Some(Ok((ps, fs, warn, hw, pn))) => {
                self.profiles_note = pn;
                // rien de coché : appliquer est un choix explicite, pas le défaut
                self.checked = vec![false; ps.len()];
                self.expanded = if ps.len() <= EXPAND_MAX {
                    ps.iter().map(|p| p.hive.clone()).collect()
                } else {
                    HashSet::new()
                };
                self.hives_note = hw;
                self.version += 1;
                self.sel_detail = None;
                self.preview = None;
                self.status = format!("{} chg registre · {} fichier(s)", ps.len(), fs.len());
                self.no_diff = (ps.is_empty() && fs.is_empty()).then(|| (self.sel_key(), self.no_diff_text()));
                self.patches = ps;
                self.fs = fs;
                self.fs_perimeter = warn;
            }
            Some(Err(e)) => self.status = format!("erreur diff : {e}"),
            None => {}
        }
    }

    /// A et B en clair (base, numéro, dates) pour les rapports.
    fn ab_labels(&self) -> (String, String) {
        let one = |p: &Option<PathBuf>, s: Option<&SnapshotInfo>| {
            let p = p.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
            s.map(|s| s.describe(&p)).unwrap_or(p)
        };
        (one(&self.a_path, self.a_info()), one(&self.b_path, self.b_info()))
    }

    fn export(&mut self, kind: &str) {
        if self.patches.is_empty() && self.fs.is_empty() {
            self.status = "rien à exporter (compare d'abord)".into();
            return;
        }
        let (a, b) = self.cmp_labels.clone(); // celles du diff affiché, pas de la sélection actuelle
        let (content, ext) = match kind {
            "html" => (report_html(&self.patches, &self.fs, &a, &b), "html"),
            "json" => (report_json(&self.patches, &self.fs, &a, &b), "json"),
            _ => (report_txt(&self.patches, &self.fs, &a, &b), "txt"),
        };
        if let Some(path) = rfd::FileDialog::new().add_filter(ext, &[ext]).set_file_name(format!("regsnap-diff.{ext}")).save_file() {
            match std::fs::write(&path, content) {
                Ok(_) => self.status = format!("rapport écrit : {}", path.display()),
                Err(e) => self.status = format!("échec export : {e}"),
            }
        }
    }

    /// Patches cochés, retournés dans le sens choisi (B→A = inversés).
    fn selected_patches(&self) -> Vec<Patch> {
        self.patches
            .iter()
            .enumerate()
            .filter(|(i, _)| self.checked[*i])
            .map(|(_, p)| if self.dir_b2a { p.reversed() } else { p.clone() })
            .collect()
    }

    fn preview_apply(&mut self) {
        let dir = match &self.target_dir {
            Some(d) => d.clone(),
            None => { self.status = "choisis d'abord le dossier config du Windows à modifier".into(); return; }
        };
        let sel = self.selected_patches();
        if sel.is_empty() {
            self.status = "aucun changement coché".into();
            return;
        }
        let mut hives: Vec<String> = sel.iter().map(|p| p.hive.clone()).collect();
        hives.sort();
        hives.dedup();
        let mut lines = Vec::new();
        for hive in &hives {
            match target_file(&dir, hive) {
                Some(f) => match Hive::load(&f) {
                    Ok(mut h) => {
                        // dry-run : apply_hive sur la copie chargée, jamais réécrite
                        let rep = apply_hive(&mut h, &sel, hive, self.force);
                        lines.push(PreviewLine { hive: hive.clone(), has_target: true, rep });
                    }
                    Err(e) => {
                        let mut rep = ApplyReport::default();
                        rep.errors.push(e.to_string());
                        lines.push(PreviewLine { hive: hive.clone(), has_target: true, rep });
                    }
                },
                None => lines.push(PreviewLine { hive: hive.clone(), has_target: false, rep: ApplyReport::default() }),
            }
        }
        self.status = if lines.iter().any(|l| l.has_target) {
            "aperçu prêt : vérifie, puis applique".into()
        } else {
            "ce dossier ne contient aucune des ruches cochées (il faut …/Windows/System32/config)".into()
        };
        self.preview = lines.iter().any(|l| l.has_target).then_some(lines);
    }

    fn refresh_windows(&mut self, ctx: &egui::Context) {
        ctx.request_repaint_after(std::time::Duration::from_secs(2));
        if self.mount.busy().is_some() || self.windows_at.is_some_and(|t| t.elapsed().as_millis() < 1900) {
            return;
        }
        self.windows_at = Some(Instant::now());
        // un disque déjà reconnu n'est pas relu : seul son état a pu changer
        let known: Vec<PathBuf> = self.windows.iter().map(|m| m.point.clone()).collect();
        self.windows = regsnapdb::hive::mount::ntfs_mounts()
            .into_iter()
            .filter(|m| known.contains(&m.point) || regsnapdb::hive::install::find_config(&m.point).is_some())
            .collect();
    }

    /// Suite d'une bascule lecture seule / écriture.
    fn poll_mount(&mut self) {
        match self.mount.poll() {
            Some((rw, Ok(()))) => match self.after_mount.take() {
                Some(AfterMount::Apply(dir)) if rw => {
                    self.apply_now();
                    self.mount.switch(&dir, Mode::Ro);
                }
                Some(AfterMount::Capture(dir, to_a)) if !rw => self.start_capture(dir, to_a),
                _ => {}
            },
            Some((rw, Err(e))) => {
                self.after_mount = None;
                let what = if rw { "rien n'est appliqué" } else { "passage en lecture seule impossible" };
                self.status = format!("{what} : {}", e.replace('\n', " "));
            }
            None => {}
        }
    }

    fn ask_ro_window(&mut self, ctx: &egui::Context) {
        let Some((dir, to_a)) = self.ask_ro.take() else { return };
        let (mut ro, mut rw, mut no) = (false, false, false);
        let m = egui::Modal::new(egui::Id::unique("lecture seule")).show(ctx, |ui| {
            ui.set_width(560.0);
            ui.heading("Capturer en lecture seule ?");
            ui.add_space(6.0);
            ui.label("Ce disque est monté en écriture. Avec les pilotes NTFS de Linux, même une simple lecture peut le modifier.");
            ui.weak("Ferme d'abord les fenêtres et les terminaux ouverts dessus.");
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                ro = ui.button("Passer en lecture seule et capturer").clicked();
                rw = ui.button("Capturer quand même").clicked();
                no = ui.button("Annuler").clicked();
            });
        });
        if ro {
            self.mount.switch(&dir, Mode::Ro);
            self.after_mount = Some(AfterMount::Capture(dir, to_a));
        } else if rw {
            self.start_capture(dir, to_a);
        } else if !no && !m.should_close() {
            self.ask_ro = Some((dir, to_a));
        }
    }

    fn apply_now(&mut self) {
        let lines = match &self.preview {
            Some(l) => l.clone(),
            None => { self.status = "fais d'abord un aperçu".into(); return; }
        };
        let dir = match &self.target_dir { Some(d) => d.clone(), None => return };
        let conf: usize = lines.iter().map(|l| l.rep.conflicts.len()).sum();
        if conf > 0 && !self.force {
            self.status = format!("{conf} conflit(s) — ABANDON (coche Forcer pour passer outre)");
            return;
        }
        let sel = self.selected_patches();
        let mut hives: Vec<String> = sel.iter().map(|p| p.hive.clone()).collect();
        hives.sort();
        hives.dedup();
        let mut done = Vec::new();
        for hive in &hives {
            let f = match target_file(&dir, hive) {
                Some(f) => f,
                None => { done.push(format!("[{hive}] pas de cible")); continue; }
            };
            let mut h = match Hive::load(&f) {
                Ok(h) => h,
                Err(e) => { done.push(format!("[{hive}] chargement: {e}")); continue; }
            };
            let rep = apply_hive(&mut h, &sel, hive, self.force);
            if rep.applied == 0 {
                done.push(format!("[{hive}] rien ({} déjà à jour)", rep.already));
                continue;
            }
            if let Some(e) = h.unsafe_to_write(hive).filter(|_| !self.force) {
                done.push(format!("[{hive}] pas écrit : {e} (coche « Forcer »)"));
                continue;
            }
            h.reseal();
            let saved: Result<Option<String>, String> = if self.backup {
                h.save_with_backup(&f).map(|o| o.map(|b| b.display().to_string())).map_err(|e| e.to_string())
            } else {
                regsnapdb::hive::unlock::with_writable(&f, || std::fs::write(&f, &h.data)).map(|_| None).map_err(|e| e.to_string())
            };
            match saved {
                Ok(bak) => done.push(format!(
                    "[{hive}] {} appliqué(s){}",
                    rep.applied,
                    bak.map(|b| format!(", sauvegarde {b}")).unwrap_or_default()
                )),
                Err(e) => done.push(format!("[{hive}] écriture: {e}")),
            }
        }
        self.status = format!("terminé — {}", done.join(" · "));
        self.preview = None;
    }

    fn start_capture(&mut self, picked: PathBuf, to_a: bool) {
        let Some(dir) = regsnapdb::hive::install::find_config(&picked) else {
            self.status = format!("aucun dossier config de Windows trouvé dans ou autour de {}", picked.display());
            return;
        };
        let prog = Arc::new(Mutex::new(Prog::default()));
        let p2 = prog.clone();
        let threads = self.threads;
        let (accumulate, per_disk, share) = (self.accumulate, self.per_disk, self.share.then_some(self.keep));
        let scan_files = self.scan_files;
        let scan_appdata = self.scan_appdata;
        let exclude_noise = self.exclude_noise;
        let db_folder = self.db_folder.clone();
        let per_machine = self.per_machine;
        let src = dir.display().to_string();
        let handle = std::thread::spawn(move || {
            let machine = regsnapdb::detect_machine(&dir).unwrap_or_else(|| "inconnu".into());
            // même règle que la ligne de commande (regsnapdb::conf)
            let conf = regsnapdb::conf::Conf { db_folder, per_machine, accumulate, per_disk, ..Default::default() };
            let dbpath = conf.db_for(&machine, false, regsnapdb::hive::diskid::of(&dir).as_ref());
            let res = (|| -> Result<String, String> {
                if let Some(old) = regsnapdb::set_aside_old_format(&dbpath).map_err(|e| e.to_string())? {
                    if let Ok(mut g) = p2.lock() {
                        g.aside = Some(old.display().to_string());
                    }
                }
                let mut st = Store::open(&dbpath).map_err(|e| e.to_string())?;
                let snap_id = st
                    .ingest_with(&dir, "", "", None, threads, true, share, &mut |h, d, t| {
                        if let Ok(mut g) = p2.lock() {
                            g.hive = h.to_string();
                            g.done = d;
                            g.total = t;
                        }
                    })
                    .map_err(|e| e.to_string())?;
                if scan_files {
                    if let Some(base) = regsnapdb::hive::install::volume_root(&dir) {
                        let mut roots: Vec<PathBuf> =
                            default_roots().iter().map(|r| base.join(r)).filter(|p| p.exists()).collect();
                        if scan_appdata {
                            roots.extend(discover_appdata_roots(&base));
                        }
                        if !roots.is_empty() {
                            if let Ok(mut g) = p2.lock() {
                                g.hive = "(fichiers)".into();
                                g.done = 0;
                                g.total = 0;
                            }
                            let excludes = if exclude_noise { default_excludes() } else { Vec::new() };
                            let skip = vec![dir.clone()];
                            st.ingest_fs(snap_id, &base, &roots, &excludes, &skip, false, &mut |c| {
                                if let Ok(mut g) = p2.lock() {
                                    g.hive = format!("(fichiers : {c})");
                                }
                            })
                            .map_err(|e| e.to_string())?;
                        }
                    }
                }
                if share.is_some() {
                    let old = st.private_shots().map_err(|e| e.to_string())?.len();
                    if old > 0 {
                        if let Ok(mut g) = p2.lock() {
                            g.old_private = old;
                        }
                    }
                }
                Ok(dbpath.to_string_lossy().into_owned())
            })();
            if let Ok(mut g) = p2.lock() {
                g.result = Some(res);
            }
        });
        self.capture = Some(CaptureJob { prog, handle: Some(handle), to_a, src });
        self.status = "capture en cours…".into();
    }

    fn poll_capture(&mut self, ctx: &egui::Context) {
        let mut finished = None;
        if let Some(job) = &self.capture {
            ctx.request_repaint();
            if let Ok(g) = job.prog.lock() {
                if let Some(r) = &g.result {
                    finished = Some((r.clone(), g.aside.clone(), g.old_private));
                }
            }
        }
        if let Some((r, aside, old_private)) = finished {
            let (to_a, src) = self
                .capture
                .as_ref()
                .map(|j| (j.to_a, j.src.clone()))
                .unwrap_or((false, String::new()));
            if let Some(mut job) = self.capture.take() {
                if let Some(h) = job.handle.take() {
                    let _ = h.join();
                }
            }
            match r {
                Ok(db) => {
                    let side = if to_a { "A" } else { "B" };
                    self.status = format!("capture terminée : {db} (chargée en {side})");
                    if to_a {
                        self.load_a(PathBuf::from(db));
                        self.a_src = Some(src);
                    } else {
                        self.load_b(PathBuf::from(db));
                        self.b_src = Some(src);
                    }
                }
                Err(e) => self.status = format!("échec capture : {e}"),
            }
            if old_private > 0 {
                self.status.push_str(&format!(" · ⚠ cette base garde {old_private} capture(s) complète(s), avec mots de passe : ne l'envoie pas telle quelle (regsnap share)"));
            }
            if let Some(old) = aside {
                self.status.push_str(&format!(" · ancienne base (format 1, plus lisible) renommée en {old}"));
            }
        }
    }
}

// ───────────────────────────── helpers ─────────────────────────────

fn type_label(t: u32) -> String {
    match t {
        0 => "REG_NONE".into(),
        reg::REG_SZ => "REG_SZ".into(),
        reg::REG_EXPAND_SZ => "REG_EXPAND_SZ".into(),
        reg::REG_BINARY => "REG_BINARY".into(),
        reg::REG_DWORD => "REG_DWORD".into(),
        reg::REG_MULTI_SZ => "REG_MULTI_SZ".into(),
        11 => "REG_QWORD".into(),
        _ => format!("type 0x{t:x}"),
    }
}

/// Plafond du vidage hexa, pour ne pas mettre en page des Mo de texte.
const HEX_MAX: usize = 4096;

fn hexdump(data: &[u8]) -> String {
    let mut s = String::new();
    for (i, row) in data.chunks(16).take(HEX_MAX / 16).enumerate() {
        let hex: String = row.iter().map(|b| format!("{b:02x} ")).collect();
        let txt: String = row.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
        s.push_str(&format!("{:06x}  {hex:<48} {txt}\n", i * 16));
    }
    if data.len() > HEX_MAX {
        s.push_str(&format!("… ({} octets au total)", data.len()));
    }
    s
}

fn preview_val(vtype: u32, data: &[u8]) -> String {
    let le = |n: usize| data.get(..n).map(|b| b.iter().rev().fold(0u64, |a, &x| a << 8 | x as u64));
    match vtype {
        _ if data.is_empty() => "(vide)".into(),
        reg::REG_SZ | reg::REG_EXPAND_SZ => utf16le(data).trim_end_matches('\0').to_string(),
        reg::REG_MULTI_SZ => utf16le(data).split('\0').filter(|x| !x.is_empty()).collect::<Vec<_>>().join("\n"),
        reg::REG_DWORD if data.len() == 4 => le(4).map(|v| format!("0x{v:08x} ({v})")).unwrap_or_default(),
        11 if data.len() == 8 => le(8).map(|v| format!("0x{v:016x} ({v})")).unwrap_or_default(),
        _ => hexdump(data),
    }
}

fn human_size(n: i64) -> String {
    let f = n as f64;
    let (v, u) = if f >= 1e9 { (f / 1e9, "Go") } else if f >= 1e6 { (f / 1e6, "Mo") } else if f >= 1e3 { (f / 1e3, "ko") } else { return format!("{n} o") };
    format!("{v:.1} {u} ({n} o)")
}

fn kind_color(p: &Patch) -> egui::Color32 {
    match (&p.op, p.from.is_none()) {
        (PatchOp::KeyAdd, _) | (PatchOp::ValSet, true) => egui::Color32::from_rgb(90, 180, 90),
        (PatchOp::KeyDel, _) | (PatchOp::ValDel, _) => egui::Color32::from_rgb(210, 90, 90),
        (PatchOp::ValSet, false) => egui::Color32::from_rgb(220, 150, 0),
    }
}

fn kind_tag(p: &Patch) -> &'static str {
    match (&p.op, p.from.is_none()) {
        (PatchOp::KeyAdd, _) => "+ clé",
        (PatchOp::KeyDel, _) => "- clé",
        (PatchOp::ValSet, true) => "+ val",
        (PatchOp::ValSet, false) => "~ val",
        (PatchOp::ValDel, _) => "- val",
    }
}

fn passes(p: &Patch, app: &App, f: &str) -> bool {
    let shown = match (&p.op, p.from.is_none()) {
        (PatchOp::KeyAdd, _) | (PatchOp::ValSet, true) => app.show_add,
        (PatchOp::KeyDel, _) | (PatchOp::ValDel, _) => app.show_del,
        (PatchOp::ValSet, false) => app.show_chg,
    };
    if !shown {
        return false;
    }
    if f.is_empty() {
        return true;
    }
    p.path.to_lowercase().contains(f) || p.name.to_lowercase().contains(f)
}

/// Tout ce dont dépend la liste affichée : version des données, filtre, bascules.
type RowsKey = (u64, String, [bool; 5]);

/// Ce qui est montré dans le panneau de détail.
#[derive(Clone, Copy, PartialEq)]
enum Sel {
    Reg(usize),
    File(usize),
}

enum Row {
    Node { id: String, depth: u8, label: String, members: Vec<usize>, expanded: bool },
    Leaf { idx: usize, label: String, color: egui::Color32 },
    /// Dossier de l'arbre des fichiers (lecture seule, pas de case).
    FsDir { id: String, depth: u8, label: String, expanded: bool },
    FsFile { idx: usize, depth: u8, label: String, color: egui::Color32 },
}

/// Extensions de ce qui peut se lancer ou se charger (étude de malware).
const EXE_EXT: [&str; 22] = [
    "exe", "dll", "sys", "scr", "com", "bat", "cmd", "ps1", "psm1", "vbs", "vbe",
    "js", "jse", "wsf", "hta", "msi", "msp", "cpl", "ocx", "drv", "efi", "lnk",
];

fn is_exe(path: &str) -> bool {
    path.rsplit_once('.').is_some_and(|(_, e)| EXE_EXT.contains(&e.to_ascii_lowercase().as_str()))
}

fn fs_color(k: &FsKind) -> egui::Color32 {
    match k {
        FsKind::Added => egui::Color32::from_rgb(90, 180, 90),
        FsKind::Removed => egui::Color32::from_rgb(210, 90, 90),
        FsKind::Modified => egui::Color32::from_rgb(220, 150, 0),
    }
}

fn fs_visible(fd: &FsDiff, app: &App, f: &str) -> bool {
    let kind = match fd.kind {
        FsKind::Added => app.show_add,
        FsKind::Removed => app.show_del,
        FsKind::Modified => app.show_chg && !app.fs_news_only,
    };
    kind && (!app.exe_only || is_exe(&fd.path)) && (f.is_empty() || fd.path.to_lowercase().contains(f))
}

/// Arbre des fichiers changés, avec les totaux ajoutés / supprimés / modifiés par dossier.
#[derive(Default)]
struct FsDir {
    dirs: std::collections::BTreeMap<String, FsDir>,
    files: Vec<usize>,
    n: [usize; 3],
}

impl FsDir {
    fn insert(&mut self, rest: &str, idx: usize, k: usize) {
        self.n[k] += 1;
        match rest.split_once('\\') {
            Some((head, tail)) => self.dirs.entry(head.to_string()).or_default().insert(tail, idx, k),
            None => self.files.push(idx),
        }
    }
}

fn counts(n: &[usize; 3]) -> String {
    let parts = [("+", n[0]), ("-", n[1]), ("~", n[2])];
    parts.iter().filter(|(_, c)| *c > 0).map(|(t, c)| format!("{t}{c}")).collect::<Vec<_>>().join(" ")
}

fn flatten_fs(app: &App, dir: &FsDir, prefix: &str, depth: u8, rows: &mut Vec<Row>) {
    for (name, sub) in &dir.dirs {
        // une chaîne de dossiers à un seul enfant et sans fichier tient sur une ligne
        let (mut label, mut path, mut cur) = (name.clone(), format!("{prefix}\\{name}"), sub);
        while cur.files.is_empty() && cur.dirs.len() == 1 {
            let (n2, s2) = cur.dirs.iter().next().unwrap();
            label = format!("{label}\\{n2}");
            path = format!("{path}\\{n2}");
            cur = s2;
        }
        let id = format!("\u{1}{path}");
        let expanded = app.expanded.contains(&id);
        rows.push(Row::FsDir { id, depth, label: format!("{label}  ({})", counts(&cur.n)), expanded });
        if expanded {
            flatten_fs(app, cur, &path, depth + 1, rows);
        }
    }
    for &i in &dir.files {
        let fd = &app.fs[i];
        let name = fd.path.rsplit('\\').next().unwrap_or(&fd.path);
        let tag = match fd.kind { FsKind::Added => "+", FsKind::Removed => "-", FsKind::Modified => "~" };
        rows.push(Row::FsFile { idx: i, depth, label: format!("{tag} {name}"), color: fs_color(&fd.kind) });
    }
}

fn build_rows(app: &App) -> Vec<Row> {
    use std::collections::BTreeMap;
    let f = app.filter.to_lowercase();
    let mut groups: BTreeMap<String, BTreeMap<String, Vec<usize>>> = BTreeMap::new();
    for (i, p) in app.patches.iter().enumerate() {
        if passes(p, app, &f) {
            groups.entry(p.hive.clone()).or_default().entry(p.path.clone()).or_default().push(i);
        }
    }
    let mut rows = Vec::new();
    for (hive, keys) in &groups {
        let members: Vec<usize> = keys.values().flatten().copied().collect();
        let exp = app.expanded.contains(hive);
        rows.push(Row::Node {
            id: hive.clone(),
            depth: 0,
            label: format!("{hive}  ({} chg)", members.len()),
            members,
            expanded: exp,
        });
        if !exp {
            continue;
        }
        for (path, idxs) in keys {
            let kid = format!("{hive}\u{0}{path}");
            let plabel = if path.is_empty() { "(racine)".to_string() } else { path.clone() };
            let kexp = app.expanded.contains(&kid);
            rows.push(Row::Node {
                id: kid.clone(),
                depth: 1,
                label: format!("{plabel}  ({})", idxs.len()),
                members: idxs.clone(),
                expanded: kexp,
            });
            if !kexp {
                continue;
            }
            for &i in idxs {
                let p = &app.patches[i];
                let name = if p.name.is_empty() { "(clé)".to_string() } else { p.name.clone() };
                rows.push(Row::Leaf {
                    idx: i,
                    label: format!("{}  {}", kind_tag(p), name),
                    color: kind_color(p),
                });
            }
        }
    }
    // fichiers : branche repliée par défaut, en lecture seule
    if !app.fs.is_empty() {
        let mut root = FsDir::default();
        for (i, fd) in app.fs.iter().enumerate().filter(|(_, fd)| fs_visible(fd, app, &f)) {
            let k = match fd.kind { FsKind::Added => 0, FsKind::Removed => 1, FsKind::Modified => 2 };
            root.insert(&fd.path, i, k);
        }
        let id = "\u{1}".to_string();
        let expanded = app.expanded.contains(&id);
        let shown = if root.n.iter().sum::<usize>() == 0 { "rien ne correspond aux filtres".into() } else { counts(&root.n) };
        rows.push(Row::FsDir { id, depth: 0, label: format!("FICHIERS — lecture seule  ({shown})"), expanded });
        if expanded {
            flatten_fs(app, &root, "", 1, &mut rows);
        }
    }
    rows
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.refresh_rows();
        let rows = self.rows.clone();

        // progression de capture (lecture avant les emprunts dans les closures)
        let cap = self.capture.as_ref().and_then(|j| j.prog.lock().ok().map(|g| g.clone()));
        // témoin de comparaison : affiché seulement si ça dépasse ~0,6 s
        let comparing_elapsed = self.comparing.as_ref().map(|j| j.started.elapsed().as_secs_f32());

        // actions différées
        let mut pick_a = false;
        let mut pick_b = false;
        let mut pick_target = false;
        let mut pick_capture_a = false;
        let mut pick_capture_b = false;
        let mut pick_dbfolder = false;
        let mut do_save_conf = false;
        let mut do_compare = false;
        let mut do_preview = false;
        self.poll_mount();
        self.refresh_windows(ui.ctx());
        let mut wanted: Option<(PathBuf, mount_badge::Want)> = None;
        let refused = self.mount.refused;
        let busy = self.mount.busy();
        let target = self.target_dir.clone().and_then(|d| self.mount.get(&d)).filter(|m| m.ntfs());
        let ro = target.as_ref().is_some_and(|m| m.ro);
        let mut want = None;
        let mut do_apply = false;
        let mut do_export: Option<&str> = None;
        let mut cancel_preview = false;
        let mut expand_toggles: Vec<String> = Vec::new();
        let mut new_sel: Option<Sel> = None;
        let mut set_all: Option<bool> = None;

        let same_capture = self.same_capture();
        let (name_a, name_b) = self.db_names();
        let stale = match (self.a_info(), self.b_info()) {
            (Some(a), Some(b)) if !same_capture => regsnapdb::disk_warn(a, b).or_else(|| regsnapdb::stale_warn(a, b)),
            _ => None,
        };
        let loading_elapsed = self.loading.iter().map(|j| j.started.elapsed().as_secs_f32()).reduce(f32::max);
        let orange = egui::Color32::from_rgb(220, 150, 0);

        egui::Panel::top("top").show(ui, |ui| {
            for m in &self.windows {
                ui.horizontal(|ui| {
                    ui.label(egui::RichText::new("Windows monté").strong());
                    ui.label(m.point.display().to_string());
                    if let Some(w) = mount_badge::badge(ui, m.ro, None, refused && self.target_dir.as_ref().is_some_and(|t| t.starts_with(&m.point))) {
                        wanted = Some((m.point.clone(), w));
                    }
                });
            }
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("A (référence)").strong());
                if ui.button("Ouvrir .db…").clicked() {
                    pick_a = true;
                }
                if ui.button("Capturer dossier→A…").clicked() {
                    pick_capture_a = true;
                }
                // même base que B → liste partagée (la plus fraîche)
                let a_list: Vec<SnapshotInfo> = if self.a_path.is_some() && self.a_path == self.b_path {
                    self.b_snaps.clone()
                } else {
                    self.a_snaps.clone()
                };
                let mut tip = self.a_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
                if let Some(s) = &self.a_src {
                    tip.push_str(&format!("\ncapturé depuis {s}"));
                }
                let tip = if tip.is_empty() { "(rien chargé)".to_string() } else { tip };
                let sel_txt = a_list
                    .iter()
                    .find(|s| Some(s.id) == self.a_sel)
                    .map(|s| format!("{name_a} #{} {}", s.id, s.taken_at))
                    .unwrap_or_else(|| "—".into());
                if a_list.len() > 1 {
                    egui::ComboBox::from_id_salt("a_snap").selected_text(sel_txt).show_ui(ui, |ui| {
                        let mixed = regsnapdb::mixed_disks(&a_list);
                        for s in &a_list {
                            ui.selectable_value(&mut self.a_sel, Some(s.id), snap_label(s, mixed));
                        }
                    });
                    ui.label("(i)").on_hover_text(tip);
                } else {
                    ui.label(sel_txt).on_hover_text(tip);
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.selectable_label(self.show_settings, "⚙ Paramètres").clicked() {
                        self.show_settings = !self.show_settings;
                    }
                });
            });
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("B (résultat voulu)").strong());
                if ui.button("Ouvrir .db…").clicked() {
                    pick_b = true;
                }
                if ui.button("Capturer dossier→B…").clicked() {
                    pick_capture_b = true;
                }
                let sel_txt = self
                    .b_snaps
                    .iter()
                    .find(|s| Some(s.id) == self.b_sel)
                    .map(|s| format!("{name_b} #{} {}", s.id, s.taken_at))
                    .unwrap_or_else(|| "—".into());
                egui::ComboBox::from_id_salt("b_snap").selected_text(sel_txt).show_ui(ui, |ui| {
                    let mut cur_machine = String::new();
                    let mixed = regsnapdb::mixed_disks(&self.b_snaps);
                    for s in &self.b_snaps {
                        if s.machine != cur_machine {
                            ui.label(egui::RichText::new(&s.machine).strong());
                            cur_machine = s.machine.clone();
                        }
                        let lbl = format!("  {}  {}", snap_label(s, mixed), if s.label.is_empty() { "" } else { &s.label });
                        ui.selectable_value(&mut self.b_sel, Some(s.id), lbl);
                    }
                });
                if self.b_path.is_some() {
                    let mut tip = self.b_path.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
                    if let Some(s) = &self.b_src {
                        tip.push_str(&format!("\ncapturé depuis {s}"));
                    }
                    ui.label("(i)").on_hover_text(tip);
                }
            });
            ui.horizontal(|ui| {
                if ui
                    .add_enabled(!same_capture, egui::Button::new("Comparer A→B"))
                    .on_disabled_hover_text("A et B sont la même capture")
                    .clicked()
                {
                    do_compare = true;
                }
                ui.separator();
                ui.label("Captures enregistrées dans :");
                ui.label(self.db_folder.as_ref().map(|d| d.display().to_string()).unwrap_or_else(|| "(dossier courant)".into()));
                if ui.button("Changer…").clicked() {
                    pick_dbfolder = true;
                }
                if let Some(e) = comparing_elapsed {
                    if e > 0.6 {
                        ui.add(egui::Spinner::new());
                        ui.label("comparaison en cours…");
                    }
                }
                if loading_elapsed.is_some_and(|e| e > 1.0) {
                    ui.add(egui::Spinner::new());
                    ui.label("lecture de la base…");
                }
            });
            if same_capture {
                ui.colored_label(orange, "⚠ A et B sont la même capture — rien à comparer");
            } else if let Some(w) = &stale {
                ui.colored_label(orange, format!("⚠ {w}"));
            }
            if let Some(g) = &cap {
                let frac = if g.total > 0 { g.done as f32 / g.total as f32 } else { 0.0 };
                ui.add(egui::ProgressBar::new(frac).text(format!("capture : {} ({}/{})", g.hive, g.done, g.total)));
            }
        });

        egui::Panel::bottom("bottom").show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(egui::RichText::new("Appliquer les changements cochés").strong());
                if ui.button("Windows à modifier…").on_hover_text("le dossier Windows/System32/config de l'installation à modifier").clicked() {
                    pick_target = true;
                }
                ui.label(self.target_dir.as_ref().map(|d| d.display().to_string()).unwrap_or_else(|| "—".into()));
                if busy.is_some() || target.is_some() {
                    want = mount_badge::badge(ui, ro, busy, refused);
                }
            });
            ui.horizontal(|ui| {
                ui.label("Sens :");
                ui.selectable_value(&mut self.dir_b2a, false, "A→B");
                ui.selectable_value(&mut self.dir_b2a, true, "B→A");
                ui.separator();
                ui.checkbox(&mut self.force, "Forcer (ignorer conflits)");
                ui.checkbox(&mut self.backup, "Sauvegarde .bak");
                ui.separator();
                if ui.button("Aperçu").clicked() {
                    do_preview = true;
                }
                if self.preview.is_some() {
                    let label = if ro { "Passer en écriture et appliquer" } else { "Confirmer l'application" };
                    if ui.add_enabled(busy.is_none(), egui::Button::new(label)).clicked() {
                        do_apply = true;
                    }
                    if ui.button("Annuler").clicked() {
                        cancel_preview = true;
                    }
                }
            });
            ui.horizontal(|ui| {
                ui.label("Exporter le diff :");
                if ui.button("HTML").clicked() {
                    do_export = Some("html");
                }
                if ui.button("TXT").clicked() {
                    do_export = Some("txt");
                }
                if ui.button("JSON").clicked() {
                    do_export = Some("json");
                }
            });
            if let Some(lines) = &self.preview {
                ui.separator();
                for l in lines {
                    if !l.has_target {
                        ui.colored_label(egui::Color32::GRAY, format!("[{}] aucune ruche cible correspondante", l.hive));
                        continue;
                    }
                    ui.label(format!(
                        "[{}] {} à appliquer · {} déjà à jour · {} conflit(s) · {} erreur(s)",
                        l.hive, l.rep.applied, l.rep.already, l.rep.conflicts.len(), l.rep.errors.len()
                    ));
                    for c in &l.rep.conflicts {
                        ui.colored_label(egui::Color32::from_rgb(220, 150, 0), format!("    conflit : {c}"));
                    }
                    for e in &l.rep.errors {
                        ui.colored_label(egui::Color32::RED, format!("    erreur : {e}"));
                    }
                }
            }
            ui.separator();
            ui.label(&self.status);
        });

        egui::Panel::left("tree").resizable(true).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label("Filtre :");
                ui.text_edit_singleline(&mut self.filter);
                if ui.button("x").clicked() {
                    self.filter.clear();
                }
            });
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.show_add, "ajouts");
                ui.checkbox(&mut self.show_del, "suppr.");
                ui.checkbox(&mut self.show_chg, "modifs");
                ui.checkbox(&mut self.exe_only, "exécutables")
                    .on_hover_text("fichiers : seulement exe, dll, sys, scripts, msi, lnk…");
                ui.separator();
                if ui.button("Tout cocher").clicked() {
                    set_all = Some(true);
                }
                if ui.button("Tout décocher").clicked() {
                    set_all = Some(false);
                }
            });
            if let Some(n) = &self.profiles_note {
                ui.colored_label(egui::Color32::from_rgb(120, 170, 230), format!("ⓘ {n}"));
            }
            for w in [&self.hives_note, &self.fs_perimeter].into_iter().flatten() {
                ui.colored_label(egui::Color32::from_rgb(220, 150, 0), format!("[!] {w}"));
            }
            ui.separator();
            if let Some((_, t)) = self.no_diff.as_ref().filter(|(k, _)| *k == self.sel_key()) {
                ui.add_space(10.0);
                ui.heading("Aucune différence entre A et B");
                ui.label(t);
            }
            let row_h = ui.spacing().interact_size.y + 4.0;
            egui::ScrollArea::vertical()
                .id_salt("difftree")
                .auto_shrink([false, false])
                .show_rows(ui, row_h, rows.len(), |ui, range| {
                for i in range {
                    match &rows[i] {
                        Row::Node { id, depth, label, members, expanded } => {
                            ui.horizontal(|ui| {
                                ui.add_space(*depth as f32 * 16.0);
                                let sym = if *expanded { "[-]" } else { "[+]" };
                                if ui.small_button(sym).clicked() {
                                    expand_toggles.push(id.clone());
                                }
                                let all = members.iter().all(|&i| self.checked[i]);
                                let any = members.iter().any(|&i| self.checked[i]);
                                let mut v = all;
                                if ui.checkbox(&mut v, "").changed() {
                                    for &i in members {
                                        self.checked[i] = v;
                                    }
                                }
                                let tag = if all { "" } else if any { "  (partiel)" } else { "" };
                                ui.label(format!("{label}{tag}"));
                            });
                        }
                        Row::Leaf { idx, label, color } => {
                            ui.horizontal(|ui| {
                                ui.add_space(2.0 * 16.0 + 4.0);
                                ui.checkbox(&mut self.checked[*idx], "");
                                if ui.selectable_label(self.sel_detail == Some(Sel::Reg(*idx)), egui::RichText::new(label).color(*color)).clicked() {
                                    new_sel = Some(Sel::Reg(*idx));
                                }
                            });
                        }
                        Row::FsDir { id, depth, label, expanded } => {
                            ui.horizontal(|ui| {
                                ui.add_space(*depth as f32 * 16.0);
                                if ui.small_button(if *expanded { "[-]" } else { "[+]" }).clicked() {
                                    expand_toggles.push(id.clone());
                                }
                                ui.label(label);
                            });
                        }
                        Row::FsFile { idx, depth, label, color } => {
                            ui.horizontal(|ui| {
                                ui.add_space(*depth as f32 * 16.0 + 4.0);
                                let sel = self.sel_detail == Some(Sel::File(*idx));
                                if ui.selectable_label(sel, egui::RichText::new(label).color(*color)).clicked() {
                                    new_sel = Some(Sel::File(*idx));
                                }
                            });
                        }
                    }
                }
            });
        });

        egui::CentralPanel::default().show(ui, |ui| {
            ui.heading("Détail");
            let reg = match self.sel_detail { Some(Sel::Reg(i)) => self.patches.get(i), _ => None };
            let file = match self.sel_detail { Some(Sel::File(i)) => self.fs.get(i), _ => None };
            if let Some(fd) = file {
                ui.label(format!("Fichier : {}", fd.path));
                ui.colored_label(fs_color(&fd.kind), fd.kind_label());
                ui.separator();
                let side = |ui: &mut egui::Ui, title: &str, c: egui::Color32, v: Option<(i64, i64)>| {
                    ui.colored_label(c, title);
                    match v {
                        Some((size, mt)) => {
                            ui.label(format!("  taille : {}", human_size(size)));
                            ui.label(format!("  modifié le : {}", fmt_unix(mt).unwrap_or_else(|| "—".into())));
                        }
                        None => { ui.label("  (absent)"); }
                    }
                };
                side(ui, "AVANT (A)", egui::Color32::from_rgb(210, 90, 90), fd.a);
                ui.add_space(8.0);
                side(ui, "APRÈS (B)", egui::Color32::from_rgb(90, 180, 90), fd.b);
            }
            match reg {
                None if file.is_none() => {
                    ui.label("Sélectionne une entrée dans l'arbre pour voir avant / après.");
                }
                None => {}
                Some(p) => {
                    ui.label(format!("Ruche : {}", p.hive));
                    ui.label(format!("Clé   : {}", if p.path.is_empty() { "(racine)" } else { &p.path }));
                    if !p.name.is_empty() {
                        ui.label(format!("Valeur: {}", p.name));
                    }
                    let date = |ft| fmt_filetime(ft).unwrap_or_else(|| "—".into());
                    ui.label(format!("Clé modifiée le : {} (A)  ·  {} (B)", date(p.key_dates.0), date(p.key_dates.1)));
                    ui.separator();
                    egui::ScrollArea::vertical().id_salt("detail").show(ui, |ui| {
                        ui.colored_label(egui::Color32::from_rgb(210, 90, 90), "AVANT (A)");
                        match &p.from {
                            Some((t, d)) => {
                                ui.label(format!("  {}", type_label(*t)));
                                ui.monospace(preview_val(*t, d));
                            }
                            None => { ui.label("  (absent)"); }
                        }
                        ui.add_space(8.0);
                        ui.colored_label(egui::Color32::from_rgb(90, 180, 90), "APRÈS (B)");
                        match &p.to {
                            Some((t, d)) => {
                                ui.label(format!("  {}", type_label(*t)));
                                ui.monospace(preview_val(*t, d));
                            }
                            None => { ui.label("  (absent)"); }
                        }
                    });
                }
            }
        });

        // ─── traitement des actions différées ───
        for id in expand_toggles {
            if !self.expanded.remove(&id) {
                self.expanded.insert(id);
            }
            self.version += 1;
        }
        if let Some(i) = new_sel {
            self.sel_detail = Some(i);
        }
        if let Some(v) = set_all {
            for c in &mut self.checked {
                *c = v;
            }
        }
        if cancel_preview {
            self.preview = None;
        }
        if pick_a || pick_b {
            self.open_picker = Some(pick_a);
            self.scan_dbs();
        }
        self.picker_window(ui.ctx());
        if self.settings_window(ui.ctx()) {
            do_save_conf = true;
        }
        if self.pick_dbfolder_req {
            self.pick_dbfolder_req = false;
            pick_dbfolder = true;
        }
        if pick_target {
            if let Some(p) = rfd::FileDialog::new().pick_folder() {
                // tolérant : config, System32, Windows, racine du volume…
                match regsnapdb::hive::install::find_config(&p) {
                    Some(c) => {
                        if c != p {
                            self.status = format!("dossier config trouvé : {}", c.display());
                        }
                        self.target_dir = Some(c);
                    }
                    None => self.status = format!("aucun dossier config de Windows trouvé dans ou autour de {}", p.display()),
                }
                self.preview = None;
            }
        }
        if pick_capture_a || pick_capture_b {
            if let Some(p) = rfd::FileDialog::new().pick_folder() {
                if self.mount.get(&p).is_some_and(|m| m.ntfs() && !m.ro) {
                    self.ask_ro = Some((p, pick_capture_a));
                } else {
                    self.start_capture(p, pick_capture_a);
                }
            }
        }
        if pick_dbfolder {
            let mut dlg = rfd::FileDialog::new();
            if let Some(d) = &self.db_folder {
                dlg = dlg.set_directory(d);
            }
            if let Some(p) = dlg.pick_folder() {
                self.db_folder = Some(p);
                do_save_conf = true;
            }
        }
        if do_save_conf {
            self.save_settings();
        }
        if do_compare {
            self.compare();
        }
        if do_preview {
            self.preview_apply();
        }
        if do_apply {
            match self.target_dir.clone() {
                Some(d) if self.mount.ro(&d) => {
                    self.mount.switch(&d, Mode::Rw);
                    self.after_mount = Some(AfterMount::Apply(d));
                }
                _ => self.apply_now(),
            }
        }
        if let Some((d, w)) = wanted.or_else(|| self.target_dir.clone().zip(want)) {
            self.mount.switch(&d, if matches!(w, mount_badge::Want::Force) { Mode::Force } else { Mode::Ro });
        }
        self.ask_ro_window(ui.ctx());
        if let Some(kind) = do_export {
            self.export(kind);
        }
        self.poll_capture(ui.ctx());
        self.poll_compare(ui.ctx());
        self.poll_load(ui.ctx());
        // un pliage, un filtre ou un nouveau diff s'affiche dès l'image suivante
        if self.rows_key.as_ref().is_none_or(|k| k.0 != self.version) {
            ui.ctx().request_repaint();
        }
    }
}

/// À faire une fois le disque remonté.
enum AfterMount {
    Apply(PathBuf),
    Capture(PathBuf, bool),
}

/// Libellé d'une capture dans les listes : numéro, date de prise, dernière écriture registre.
/// `disk` : nommer le disque, quand la base en mélange plusieurs.
fn snap_label(s: &SnapshotInfo, disk: bool) -> String {
    let mut t = format!("#{} prise le {}", s.id, s.taken_at);
    if !s.last_write_at.is_empty() {
        t.push_str(&format!("   (registre modifié le {})", s.last_write_at));
    }
    if disk {
        t.push_str(&format!("   disque {}", s.disk.as_ref().map_or("inconnu", |d| d.serial())));
    }
    t
}
