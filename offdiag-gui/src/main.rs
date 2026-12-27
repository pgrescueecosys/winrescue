//! `offdiag-gui` — fenêtre du diagnostic hors ligne (egui / eframe 0.38).
//!
//! À gauche les lignes du rapport par catégorie, à droite le détail de la ligne
//! choisie et, dessous, la liste des corrections. Rien n'est coché d'office, rien n'est
//! écrit sans confirmation. Toute la logique vit dans `offdiag` ; ici, que de l'affichage.
//!   offdiag-gui [dossier Windows, ou capture regsnap .db]

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui::{self, Color32, RichText};
use offdiag::alert::{Level, overall};
use offdiag::capture::{self, Shot};
use offdiag::disk::{self, FileInfo};
use offdiag::fix::{self, Choice, Outcome, Plan, Session};
use offdiag::since::{self, Since};
use offdiag::{CATS, GONE, OFF, UNCHANGED, Disk, Item, Machine, Report, View, mark, sign};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, TryRecvError, channel};
use std::time::Instant;

const RED: Color32 = Color32::from_rgb(225, 85, 85);
const ORANGE: Color32 = Color32::from_rgb(220, 150, 0);
/// Ce qui est désactivé.
const BLUE: Color32 = Color32::from_rgb(120, 170, 230);
const GREEN: Color32 = Color32::from_rgb(90, 180, 90);

/// Identifiant de repli du groupe « À regarder d'abord ».
const FIRST: &str = "!";

#[path = "../../hive/gui/mount_badge.rs"]
mod mount_badge;
mod nav;
use offdiag::mount::Mode;

fn main() -> eframe::Result {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1150.0, 760.0]),
        ..Default::default()
    };
    eframe::run_native(
        "offdiag — diagnostic d'un Windows à l'arrêt",
        opts,
        Box::new(|_cc| {
            let mut app = App { volumes: volumes(), ..Default::default() };
            if let Some(p) = std::env::args_os().nth(1) {
                app.open(PathBuf::from(p));
            }
            Ok(Box::new(app))
        }),
    )
}

/// Capture examinée, et toutes celles de la même base ; `None` : un disque.
type Shots = Option<(Shot, Vec<Shot>)>;
type ScanResult = Result<Scanned, String>;

struct Scanned {
    report: Report,
    disk: Disk,
    sessions: Vec<Session>,
    shots: Shots,
    /// La comparaison demandée n'a pas pu se faire : le rapport reste bon.
    no_past: Option<String>,
}

/// Examen en arrière-plan (un disque lent peut prendre plusieurs secondes).
struct Job {
    dir: PathBuf,
    started: Instant,
    rx: Receiver<ScanResult>,
}

struct Done {
    dir: PathBuf,
    report: Report,
    disk: Disk,
    sessions: Vec<Session>,
    shots: Shots,
}

/// Ce qui attend un oui.
#[derive(Clone)]
enum Ask {
    Apply(Plan),
    Undo(Session),
}

/// Écriture en cours sur le disque examiné.
struct Work {
    undo: bool,
    rx: Receiver<Result<Outcome, String>>,
}

/// Actions demandées pendant l'affichage, faites une fois le rapport rendu à `self`.
#[derive(Default)]
struct Todo {
    export: bool,
    save_list: bool,
    load_list: bool,
}

/// Capture de comparaison demandée : la base, et le numéro s'il est choisi.
type Against = Option<(PathBuf, Option<i64>)>;

#[derive(Clone)]
enum Row {
    Head { id: &'static str, label: String, hint: &'static str },
    /// Ligne du rapport ; `first` : dans le groupe « À regarder d'abord ».
    Line { idx: usize, first: bool },
    /// Ligne de la capture de comparaison qui n'existe plus.
    Gone(usize),
}

#[derive(Default)]
struct App {
    /// Windows montés trouvés au lancement ou à l'ouverture du menu.
    /// Windows trouvés sur les disques montés, et le disque de chacun.
    volumes: Vec<(PathBuf, String)>,
    job: Option<Job>,
    done: Option<Done>,
    view: View,
    /// « Quoi de neuf depuis » : gardé quand on relance.
    past: Against,
    filter: String,
    folded: HashSet<&'static str>,
    sel: Option<usize>,
    /// Fichier visé par la ligne `sel`, lu une seule fois.
    file: Option<(usize, Option<FileInfo>)>,
    status: String,
    error: Option<String>,
    scroll_to_sel: bool,
    /// Le curseur est dans le filtre.
    typing: bool,
    /// Corrections cochées, dans l'ordre.
    choices: Vec<Choice>,
    /// Fichier visé d'une ligne : peut-on le mettre en quarantaine ? (clé → raison du refus)
    movable: HashMap<String, Result<PathBuf, String>>,
    ask: Option<Ask>,
    /// Accepter une ruche mal refermée ; proposé seulement après ce refus-là.
    offer_force: bool,
    force: bool,
    /// Dernière demande, pour la reproposer en forçant.
    last: Option<Ask>,
    work: Option<Work>,
    mount: offdiag::mount::Watch,
    nav: nav::Nav,
    /// Compte rendu à lire : titre, texte, réussite.
    result: Option<(String, String, bool)>,
}

impl App {
    fn open(&mut self, dir: PathBuf) {
        // « Relancer » garde la capture affichée
        let snap = self.done.as_ref().filter(|d| d.dir == dir).and_then(|d| d.shots.as_ref()).map(|s| s.0.id);
        self.open_at(dir, snap);
    }

    /// `snap` : numéro de la capture, si `dir` est une base regsnap.
    fn open_at(&mut self, dir: PathBuf, snap: Option<i64>) {
        if self.done.as_ref().is_none_or(|d| d.dir != dir) {
            // autre disque : ses lignes n'ont rien à voir
            self.choices.clear();
            (self.offer_force, self.force) = (false, false);
            self.nav = nav::Nav::default();
            self.past = None;
        }
        if self.past.is_none() && self.view == View::News {
            self.view = View::Normal;
        }
        let past = self.past.clone();
        let (tx, rx) = channel();
        let d = dir.clone();
        std::thread::spawn(move || {
            let r = if capture::is_db(&d) { Machine::open_capture(&d, snap) } else { Machine::open(&d) };
            let r = r.map(|m| {
                let mut report = offdiag::scan(&m);
                let no_past = past.and_then(|(base, n)| since::compare_with(&mut report, &m, &base, n).err());
                Scanned { report, disk: m.disk(), sessions: fix::sessions(&m), no_past, shots: m.capture.map(|c| (c.shot, c.all)) }
            });
            let _ = tx.send(r);
        });
        self.job = Some(Job { dir, started: Instant::now(), rx });
        self.error = None;
        self.status.clear();
    }

    fn poll(&mut self, ctx: &egui::Context) {
        let Some(j) = &self.job else { return };
        let r = match j.rx.try_recv() {
            Ok(r) => r,
            Err(TryRecvError::Empty) => {
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
                return;
            }
            Err(TryRecvError::Disconnected) => Err("l'examen s'est interrompu (erreur interne)".into()),
        };
        let dir = self.job.take().map(|j| j.dir).unwrap_or_default();
        // l'ancien rapport disparaît aussi en cas d'erreur : sinon on le prendrait pour le nouveau
        (self.done, self.sel, self.file) = (None, None, None);
        self.movable.clear();
        match r {
            Ok(Scanned { report, disk, sessions, shots, no_past }) => {
                if let Some(e) = no_past {
                    (self.past, self.view) = (None, View::Normal);
                    self.result = Some(("Comparaison impossible".into(), e, false));
                }
                let ok: HashSet<String> = report.items.iter().filter(|i| i.fix.possible()).map(fix::key).collect();
                self.choices.retain(|c| ok.contains(&c.key));
                self.done = Some(Done { dir, report, disk, sessions, shots });
            }
            Err(e) => {
                self.choices.clear();
                self.error = Some(e);
            }
        }
        ctx.request_repaint();
    }

    fn start(&mut self, ask: Ask) {
        if self.nav.busy() {
            self.status = "lecture de la navigation en cours : réessaie dans un instant".into();
            return;
        }
        let Some(d) = &self.done else { return };
        self.last = Some(ask.clone());
        let (dir, choices, force) = (d.dir.clone(), self.choices.clone(), self.force);
        let (tx, rx) = channel();
        let undo = matches!(ask, Ask::Undo(_));
        std::thread::spawn(move || {
            // le clic sur « Passer en écriture et… » vaut accord ; retour en lecture seule à la fin
            let r = offdiag::mount::write_access(&dir, Some(offdiag::mount::Mode::Rw)).and_then(|_rw| match ask {
                Ask::Apply(_) => fix::apply(&dir, &choices, force),
                Ask::Undo(s) => fix::undo(&dir, &s.name, force),
            });
            let _ = tx.send(r);
        });
        self.work = Some(Work { undo, rx });
    }

    fn poll_work(&mut self, ctx: &egui::Context) {
        if let Some((_, Err(e))) = self.mount.poll() {
            self.result = Some(("Changement de montage impossible".into(), e, false));
        }
        let Some(w) = &self.work else { return };
        let r = match w.rx.try_recv() {
            Ok(r) => r,
            Err(TryRecvError::Empty) => {
                ctx.request_repaint_after(std::time::Duration::from_millis(80));
                return;
            }
            Err(TryRecvError::Disconnected) => Err("interrompu (erreur interne) : regarde l'état avec « Relancer »".into()),
        };
        let undo = w.undo;
        self.work = None;
        self.force = false;
        self.mount.refused = matches!(&r, Err(e) if e.starts_with(offdiag::mount::REFUSED));
        self.offer_force = matches!(&r, Err(e) if e.contains("refermée proprement"));
        self.result = Some(match r {
            Ok(o) => {
                let mut t = o.done.join("\n");
                if !o.skipped.is_empty() {
                    t.push_str("\n\nÀ noter :\n");
                    t.push_str(&o.skipped.join("\n"));
                }
                if !undo {
                    self.choices.clear();
                }
                (if undo { "Passage annulé".into() } else { "Corrections appliquées".into() }, t, true)
            }
            Err(e) => ("Rien n'a été corrigé".into(), e.replace("\nPour forcer : --force-mount", ""), false),
        });
        if let Some(d) = self.done.as_ref().map(|d| d.dir.clone()) {
            self.open(d); // relire le disque : c'est lui qui a raison
        }
    }

    fn chosen(&self, key: &str) -> bool {
        self.choices.iter().any(|c| c.key == key)
    }

    fn toggle(&mut self, i: &Item) {
        let key = fix::key(i);
        if let Some(n) = self.choices.iter().position(|c| c.key == key) {
            self.choices.remove(n);
        } else if i.fix.possible() {
            self.choices.push(Choice { key, file: false });
        }
    }

    fn save_list(&mut self) {
        if let Some(p) = rfd::FileDialog::new().add_filter("texte", &["txt"]).set_file_name("fixlist.txt").save_file() {
            self.status = match std::fs::write(&p, fix::render(&self.choices)) {
                Ok(()) => format!("liste écrite : {}", p.display()),
                Err(e) => format!("échec de l'écriture : {e}"),
            };
        }
    }

    fn load_list(&mut self) {
        let Some(d) = &self.done else { return };
        let Some(p) = rfd::FileDialog::new().add_filter("texte", &["txt"]).pick_file() else { return };
        match std::fs::read(&p) {
            Ok(b) => {
                let (found, missing) = fix::parse(&String::from_utf8_lossy(&b), &d.report);
                let ok = |c: &Choice| d.report.items.iter().any(|i| i.fix.possible() && fix::key(i) == c.key);
                let (good, bad): (Vec<Choice>, Vec<Choice>) = found.into_iter().partition(ok);
                self.status = format!("{} ligne(s) cochée(s)", good.len());
                if !missing.is_empty() || !bad.is_empty() {
                    let mut t = String::new();
                    if !bad.is_empty() {
                        t.push_str("Pas de correction possible :\n");
                        t.push_str(&bad.iter().map(|c| c.key.clone()).collect::<Vec<_>>().join("\n"));
                        t.push_str("\n\n");
                    }
                    if !missing.is_empty() {
                        t.push_str("Introuvables sur ce Windows :\n");
                        t.push_str(&missing.join("\n"));
                    }
                    self.result = Some((format!("Liste chargée : {} ligne(s) cochée(s)", good.len()), t, true));
                }
                self.choices = good;
            }
            Err(e) => self.status = format!("lecture impossible : {e}"),
        }
    }

    fn pick_folder(&mut self) {
        let mut dlg = rfd::FileDialog::new().set_title("Dossier du Windows à examiner");
        let media = ["/media", "/Volumes", "/mnt"].map(PathBuf::from).into_iter().find(|p| p.is_dir());
        if let Some(d) = self.done.as_ref().map(|d| d.dir.clone()).or_else(|| self.volumes.first().map(|v| v.0.clone())).or(media) {
            dlg = dlg.set_directory(d);
        }
        if let Some(p) = dlg.pick_folder() {
            self.open(p);
        }
    }

    fn pick_capture(&mut self) {
        let mut dlg = rfd::FileDialog::new().set_title("Capture regsnap à examiner").add_filter("captures regsnap", &["db"]);
        if let Some(d) = self.done.as_ref().filter(|d| d.shots.is_some()).and_then(|d| d.dir.parent()) {
            dlg = dlg.set_directory(d);
        }
        if let Some(p) = dlg.pick_file() {
            self.open_at(p, None);
        }
    }

    /// Compare à la capture `n` de `base` ; `None` : offdiag choisit la dernière d'avant.
    fn since(&mut self, base: PathBuf, n: Option<i64>) {
        let Some((dir, cur)) = self.done.as_ref().map(|d| (d.dir.clone(), d.shots.as_ref().map(|s| s.0.id))) else { return };
        self.past = Some((base, n));
        self.view = View::News;
        self.open_at(dir, cur);
    }

    fn pick_since(&mut self) {
        let mut dlg = rfd::FileDialog::new().set_title("Base de captures de ce PC").add_filter("captures regsnap", &["db"]);
        let near = self.past.as_ref().map(|p| &p.0).or(self.done.as_ref().filter(|d| d.shots.is_some()).map(|d| &d.dir));
        if let Some(d) = near.and_then(|p| p.parent()) {
            dlg = dlg.set_directory(d);
        }
        if let Some(p) = dlg.pick_file() {
            self.since(p, None);
        }
    }

    /// Capture à laquelle on compare, le moyen d'en changer, et le compte des nouveautés.
    fn past_line(&mut self, ui: &mut egui::Ui) {
        let Some(p) = self.done.as_ref().and_then(|d| d.report.past.as_ref()) else { return };
        let (mut go, mut stop) = (None, false);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Quoi de neuf depuis").strong());
            ui.add_enabled_ui(self.job.is_none() && self.work.is_none(), |ui| {
                egui::ComboBox::from_id_salt("depuis").width((ui.available_width() - 160.0).clamp(200.0, 800.0)).selected_text(&p.label).show_ui(ui, |ui| {
                    for s in p.all.iter().rev() {
                        if ui.selectable_label(s.id == p.id, &s.label).clicked() && s.id != p.id {
                            go = Some(s.id);
                        }
                    }
                });
                stop = ui.button("Ne plus comparer").clicked();
            });
        });
        ui.horizontal_wrapped(|ui| {
            ui.label(p.summary());
            if p.old_alerts > 0 && self.view == View::News {
                ui.colored_label(ORANGE, format!("{} alerte(s) déjà là à l'époque : voir « les alertes »", p.old_alerts));
            }
        });
        for n in &p.notes {
            ui.colored_label(ORANGE, format!("[!] {n}"));
        }
        if let Some(n) = go && let Some((base, _)) = self.past.clone() {
            self.since(base, Some(n));
        } else if stop {
            self.past = None;
            self.view = View::Normal;
            if let Some(d) = self.done.as_mut() {
                d.report.past = None;
                d.report.items.iter_mut().for_each(|i| i.since = Since::None);
            }
        }
    }

    fn export(&mut self) {
        let Some(d) = &self.done else { return };
        let name = if d.report.computer.is_empty() { "offdiag.txt".into() } else { format!("offdiag-{}.txt", d.report.computer) };
        if let Some(p) = rfd::FileDialog::new().add_filter("texte", &["txt"]).set_file_name(name).save_file() {
            self.status = match std::fs::write(&p, offdiag::render_txt(&d.report, self.view)) {
                Ok(()) => format!("rapport écrit : {}", p.display()),
                Err(e) => format!("échec de l'écriture : {e}"),
            };
        }
    }

    /// Lignes à afficher selon la vue, le filtre et les groupes repliés.
    fn rows(&self, r: &Report) -> Vec<Row> {
        let f = self.filter.trim().to_lowercase();
        let hit = |i: &Item| f.is_empty() || matches_filter(i, &f);
        let mut out = Vec::new();
        let mut first: Vec<(Level, usize)> = r
            .items
            .iter()
            .enumerate()
            .filter(|(_, i)| hit(i) && (self.view != View::News || i.news()))
            .filter_map(|(n, i)| Some((overall(&i.alerts).filter(|l| *l > Level::Info)?, n)))
            .collect();
        first.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
        if !first.is_empty() && self.view != View::Alerts {
            out.push(Row::Head { id: FIRST, label: format!("À regarder d'abord ({})", first.len()), hint: "lignes suspectes ou à vérifier, toutes catégories" });
            if !self.folded.contains(FIRST) {
                out.extend(first.iter().map(|&(_, idx)| Row::Line { idx, first: true }));
            }
        }
        for c in CATS {
            let total = r.items.iter().filter(|i| i.cat == c).count();
            let its: Vec<usize> = (0..r.items.len()).filter(|&n| r.items[n].cat == c && self.view.shows(&r.items[n]) && hit(&r.items[n])).collect();
            let past = r.past.as_ref().filter(|_| self.view != View::Alerts);
            let gone: Vec<usize> = past.iter().flat_map(|p| p.gone.iter().enumerate()).filter(|(_, i)| i.cat == c && hit(i)).map(|(n, _)| n).collect();
            if its.is_empty() && gone.is_empty() && (matches!(self.view, View::Alerts | View::News) || !f.is_empty()) {
                continue;
            }
            let n = if its.len() == total { total.to_string() } else { format!("{} sur {total}", its.len()) };
            out.push(Row::Head { id: c.code(), label: format!("{} {} ({n})", c.code(), c.title()), hint: c.legend() });
            if !self.folded.contains(c.code()) {
                let (same, its): (Vec<usize>, Vec<usize>) = its.into_iter().partition(|&n| r.items[n].unchanged);
                let (off, its): (Vec<usize>, Vec<usize>) = its.into_iter().partition(|&n| r.items[n].off());
                out.extend(its.into_iter().map(|idx| Row::Line { idx, first: false }));
                if !off.is_empty() {
                    // un repli par catégorie
                    let id = match c.code() {
                        "01" => "01 off",
                        "02" => "02 off",
                        "03" => "03 off",
                        "04" => "04 off",
                        _ => OFF,
                    };
                    out.push(Row::Head { id, label: format!("{OFF} ({})", off.len()), hint: "présent sur le disque ou dans le registre, mais Windows ne le lance pas" });
                    if !self.folded.contains(id) {
                        out.extend(off.into_iter().map(|idx| Row::Line { idx, first: false }));
                    }
                }
                if !same.is_empty() {
                    let id = if c == offdiag::Cat::Network { "06 inchangé" } else { UNCHANGED };
                    out.push(Row::Head { id, label: format!("{UNCHANGED} ({})", same.len()), hint: "vérifié, rien à corriger" });
                    if !self.folded.contains(id) {
                        out.extend(same.into_iter().map(|idx| Row::Line { idx, first: false }));
                    }
                }
                if !gone.is_empty() {
                    out.push(Row::Head { id: GONE, label: format!("{GONE} ({})", gone.len()), hint: "était dans la capture, n'existe plus" });
                    if !self.folded.contains(GONE) {
                        out.extend(gone.into_iter().map(Row::Gone));
                    }
                }
            }
        }
        out
    }

    /// Base regsnap : quelle capture on regarde, et le moyen d'en changer.
    fn shot_line(&mut self, ui: &mut egui::Ui) {
        let Some((d, (cur, all))) = self.done.as_ref().and_then(|d| Some((d, d.shots.as_ref()?))) else { return };
        let mut go = None;
        ui.horizontal(|ui| {
            ui.label("Capture :");
            if all.len() < 2 {
                ui.label(&cur.label);
                return;
            }
            ui.add_enabled_ui(self.job.is_none(), |ui| {
                egui::ComboBox::from_id_salt("capture").width((ui.available_width() - 20.0).min(800.0)).selected_text(&cur.label).show_ui(ui, |ui| {
                    // la plus récente en haut
                    for s in all.iter().rev() {
                        if ui.selectable_label(s.id == cur.id, &s.label).clicked() && s.id != cur.id {
                            go = Some((d.dir.clone(), s.id));
                        }
                    }
                });
            });
        });
        if let Some((p, n)) = go {
            self.open_at(p, Some(n));
        }
    }

    fn top(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label(RichText::new("Windows à examiner").strong());
            let mut go = None;
            let (mut browse, mut base) = (false, false);
            let menu = ui.menu_button("Ouvrir…", |ui| {
                for (v, disk) in &self.volumes {
                    if volume_button(ui, v, disk) {
                        go = Some(v.clone());
                        ui.close();
                    }
                }
                if self.volumes.is_empty() {
                    ui.weak("aucun Windows sur les disques montés");
                }
                ui.separator();
                if ui.button("Autre dossier…").clicked() {
                    browse = true;
                    ui.close();
                }
                if ui.button("Capture regsnap (.db)…").on_hover_text("examine le registre d'un PC sans l'avoir sous la main").clicked() {
                    base = true;
                    ui.close();
                }
            });
            if menu.response.clicked() {
                self.volumes = volumes(); // un disque a pu être monté depuis
            }
            if let Some(d) = &self.done {
                if ui.add_enabled(self.job.is_none() && self.work.is_none(), egui::Button::new("Relancer")).on_hover_text(if d.shots.is_some() { "relit la capture" } else { "relit le disque" }).clicked() {
                    go = Some(d.dir.clone());
                }
                let r = &d.report;
                let pc = if r.computer.is_empty() { String::new() } else { format!("{} · ", r.computer) };
                let disk = r.disk.as_ref().map(|d| format!("\ndisque {}", d.label())).unwrap_or_default();
                ui.label(format!("{pc}{}", r.windows)).on_hover_text(format!("{}{disk}", r.source));
                if let Some(d) = &r.disk {
                    ui.weak(format!("· disque {}", d.serial()));
                }
                let quiet = self.job.is_none() && self.work.is_none();
                let (m, busy) = (self.mount.get(&d.dir).filter(|m| m.ntfs() && d.shots.is_none()), self.mount.busy());
                if busy.is_some() || quiet && m.is_some() {
                    match mount_badge::badge(ui, m.is_some_and(|m| m.ro), busy, self.mount.refused) {
                        Some(mount_badge::Want::Ro) => self.mount.switch(&d.dir, Mode::Ro),
                        Some(mount_badge::Want::Force) => self.mount.switch(&d.dir, Mode::Force),
                        None => {}
                    }
                }
            }
            if self.job.as_ref().is_some_and(|j| j.started.elapsed().as_secs_f32() > 0.6) {
                ui.add(egui::Spinner::new());
                ui.label("examen en cours…");
                let t: String = offdiag::progress::now();
                let n = t.chars().count();
                // la fin d'un chemin est ce qui compte
                let t = if n > 110 { format!("…{}", t.chars().skip(n - 110).collect::<String>()) } else { t };
                ui.weak(t);
                ui.ctx().request_repaint_after(std::time::Duration::from_millis(200));
            }
            if self.work.is_some() {
                ui.add(egui::Spinner::new());
                ui.label("écriture en cours, n'éteins pas…");
            }
            if browse {
                self.pick_folder();
            }
            if base {
                self.pick_capture();
            }
            if let Some(p) = go {
                self.open(p);
            }
        });
        self.shot_line(ui);
        self.past_line(ui);
        let Some(d) = &self.done else { return };
        let count = |l| d.report.items.iter().filter(|i| overall(&i.alerts) == Some(l)).count();
        let (strong, warn) = (count(Level::Strong), count(Level::Warn));
        let hidden = d.report.items.iter().filter(|i| i.standard).count();
        let (mut other, mut before) = (false, false);
        ui.horizontal(|ui| {
            ui.label("Montrer :");
            if d.report.past.is_some() {
                ui.selectable_value(&mut self.view, View::News, "les nouveautés").on_hover_text("seulement ce qui a changé depuis la capture");
            }
            ui.selectable_value(&mut self.view, View::Normal, "l'essentiel").on_hover_text(format!("masque {hidden} composants Windows standard"));
            ui.selectable_value(&mut self.view, View::Alerts, "les alertes").on_hover_text("seulement les lignes ⚠");
            ui.selectable_value(&mut self.view, View::All, "tout").on_hover_text("composants Windows standard compris");
            ui.separator();
            let c = |n: usize, col| if n > 0 { col } else { ui.visuals().weak_text_color() };
            let (cs, cw) = (c(strong, RED), c(warn, ORANGE));
            ui.colored_label(cs, format!("⚠⚠ {strong} suspect(s)"));
            ui.colored_label(cw, format!("⚠ {warn} à vérifier"));
            ui.weak(format!("sur {} éléments", d.report.items.len()));
            ui.separator();
            ui.add_enabled_ui(self.job.is_none() && self.work.is_none(), |ui| {
                const HINT: &str = "ne montre que ce qui a changé depuis une capture regsnap de ce PC";
                if d.shots.is_none() {
                    other = ui.button("Quoi de neuf…").on_hover_text(HINT).clicked();
                    return;
                }
                ui.menu_button("Quoi de neuf…", |ui| {
                    before = ui.button("Depuis la capture précédente").clicked();
                    other = ui.button("Depuis une autre base (.db)…").clicked();
                    if before || other {
                        ui.close();
                    }
                }).response.on_hover_text(HINT);
            });
            if d.shots.is_none() {
                if ui.button("Navigation récente…").on_hover_text("téléchargements et sites visités, à la demande").clicked() {
                    self.nav.open = true;
                }
            }
        });
        for g in &d.report.gaps {
            ui.colored_label(ORANGE, format!("[!] {g}"));
        }
        let dir = d.dir.clone();
        if other {
            self.pick_since();
        } else if before {
            self.since(dir, None);
        }
    }

    fn list(&mut self, ui: &mut egui::Ui, r: &Report, rows: &[Row]) {
        ui.horizontal(|ui| {
            ui.label("Filtre :");
            let w = ui.available_width() - 32.0;
            let edit = egui::TextEdit::singleline(&mut self.filter).desired_width(w).hint_text("nom, commande, emplacement, raison…");
            self.typing = ui.add(edit).has_focus();
            if ui.button("x").clicked() {
                self.filter.clear();
            }
        });
        ui.separator();
        if rows.is_empty() {
            ui.weak(match self.view {
                _ if !self.filter.trim().is_empty() => "rien ne correspond au filtre",
                View::News => "rien de neuf depuis cette capture",
                _ => "aucune alerte",
            });
        }
        let row_h = ui.spacing().interact_size.y;
        let mut area = egui::ScrollArea::vertical().id_salt("lignes").auto_shrink([false, false]);
        if std::mem::take(&mut self.scroll_to_sel) {
            // garder la ligne choisie au clavier dans la partie visible
            if let Some(n) = rows.iter().position(|x| matches!(x, Row::Line { idx, .. } if Some(*idx) == self.sel)) {
                area = area.vertical_scroll_offset(((n as f32 + 0.5) * (row_h + ui.spacing().item_spacing.y) - ui.available_height() / 2.0).max(0.0));
            }
        }
        area.show_rows(ui, row_h, rows.len(), |ui, range| {
            for row in &rows[range] {
                match row {
                    Row::Head { id, label, hint } => {
                        ui.horizontal(|ui| {
                            let open = !self.folded.contains(id);
                            // sous-groupe d'une catégorie : en retrait
                            let off = label.starts_with(OFF);
                            if off || label.starts_with(UNCHANGED) || label.starts_with(GONE) {
                                ui.add_space(20.0);
                            }
                            let mut toggle = ui.small_button(if open { "[-]" } else { "[+]" }).clicked();
                            let t = RichText::new(label).strong();
                            let t = if off { t.color(BLUE) } else { t };
                            toggle |= ui.add(egui::Label::new(t).sense(egui::Sense::click())).on_hover_text(*hint).clicked();
                            if toggle && !self.folded.remove(id) {
                                self.folded.insert(id);
                            }
                        });
                    }
                    Row::Gone(n) => {
                        let Some(i) = r.past.as_ref().and_then(|p| p.gone.get(*n)) else { continue };
                        ui.horizontal(|ui| {
                            ui.add_space(28.0);
                            let t = RichText::new(format!("disparu · {}   {}", title(i), i.command)).weak();
                            ui.add(egui::Label::new(t).truncate()).on_hover_text(offdiag::line(i));
                        });
                    }
                    Row::Line { idx, first } => {
                        let i = &r.items[*idx];
                        ui.horizontal(|ui| {
                            if i.fix.possible() {
                                let mut on = self.chosen(&fix::key(i));
                                // case vide presque invisible en thème sombre : on la cercle
                                let r = ui.scope(|ui| {
                                    let c = ui.visuals().weak_text_color();
                                    ui.visuals_mut().widgets.inactive.bg_stroke = egui::Stroke::new(1.0, c);
                                    ui.checkbox(&mut on, "")
                                });
                                if r.inner.on_hover_text(&i.fix.label).changed() {
                                    self.toggle(i);
                                }
                            } else {
                                ui.add_space(28.0);
                            }
                            let text = RichText::new(short(i, *first)).color(color(i, ui));
                            let text = if i.off() { text.strikethrough() } else { text };
                            let resp = ui.add(egui::Button::selectable(self.sel == Some(*idx), text).truncate());
                            if resp.clicked() {
                                self.sel = Some(*idx);
                            }
                        });
                    }
                }
            }
        });
    }

    fn detail(&mut self, ui: &mut egui::Ui, d: &Done) {
        let Some((n, i)) = self.sel.and_then(|n| Some((n, d.report.items.get(n)?))) else {
            ui.heading("Détail");
            ui.label("Choisis une ligne à gauche (clic, ou flèches ↑ ↓).");
            ui.weak("⚠⚠ suspect · ⚠ à vérifier : de simples indices, pas une preuve d'infection.");
            return;
        };
        if self.file.as_ref().is_none_or(|(k, _)| *k != n) {
            self.file = Some((n, d.disk.file_of(i).and_then(|p| disk::file_info(&p))));
        }
        egui::ScrollArea::vertical().id_salt("detail").auto_shrink([false, false]).show(ui, |ui| {
            ui.add(egui::Label::new(RichText::new(&i.name).heading()).wrap());
            ui.weak(format!("{} {}", i.cat.code(), i.cat.title()));
            if i.standard {
                ui.weak("composant Windows standard");
            }
            if i.unchanged {
                ui.weak("vérifié : réglage d'origine");
            }
            if !i.alerts.is_empty() {
                ui.add_space(6.0);
                for a in &i.alerts {
                    let (c, s) = match a.level {
                        Level::Strong => (RED, "⚠⚠"),
                        Level::Warn => (ORANGE, "⚠"),
                        Level::Info => (ui.visuals().text_color(), "·"),
                    };
                    ui.add(egui::Label::new(RichText::new(format!("{s} {}", a.why)).color(c)).wrap());
                }
            }
            if d.report.past.is_some() {
                for n in i.since_notes() {
                    ui.add(egui::Label::new(RichText::new(format!("+ {n}")).color(GREEN)).wrap());
                }
            }
            ui.add_space(6.0);
            let mut fields: Vec<(&str, String)> = vec![("Emplacement", i.location.clone()), ("Commande", i.command.clone())];
            if !i.state.is_empty() {
                fields.push(("État", i.state.clone()));
            }
            fields.extend(i.details.iter().map(|(k, v)| (k.as_str(), v.clone())));
            grid(ui, ("champs", n), &fields);
            if let Some(t) = &i.target {
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Fichier visé").strong());
                    match i.target_ok {
                        Some(true) => ui.colored_label(GREEN, "présent"),
                        Some(false) => ui.colored_label(RED, "absent du disque"),
                        None => ui.weak("présence invérifiable"),
                    };
                });
                let mut f: Vec<(&str, String)> = vec![("Chemin", t.clone())];
                if let Some((_, Some(info))) = &self.file {
                    f.push(("Sur ce disque", info.path.display().to_string()));
                    f.push(("Taille", human(info.size)));
                    if let Some(m) = info.modified {
                        f.push(("Modifié le", disk::fmt_unix(m)));
                    }
                    f.extend(info.version.iter().map(|(k, v)| (*k, v.clone())));
                }
                grid(ui, ("fichier", n), &f);
                if matches!(&self.file, Some((_, Some(x))) if !x.version.is_empty()) {
                    ui.weak("Éditeur et description : ce que le fichier dit de lui-même, sans vérification de signature.");
                }
            }
            ui.add_space(10.0);
            if i.fix.possible() {
                let mut on = self.chosen(&fix::key(i));
                if ui.checkbox(&mut on, RichText::new(format!("Corriger : {}", i.fix.label)).strong()).on_hover_text("barre d'espace").changed() {
                    self.toggle(i);
                }
            } else if !i.fix.refused.is_empty() {
                ui.add(egui::Label::new(RichText::new(format!("Pas de correction : {}", i.fix.refused)).weak()).wrap());
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Copier la ligne").on_hover_text("comme dans le rapport texte").clicked() {
                    ui.ctx().copy_text(offdiag::line(i));
                    self.status = "ligne copiée".into();
                }
                if ui.button("Copier la commande").clicked() {
                    ui.ctx().copy_text(i.command.clone());
                    self.status = "commande copiée".into();
                }
            });
        });
    }

    /// Liste des corrections cochées, en bas à droite.
    fn fixes(&mut self, ui: &mut egui::Ui, d: &Done, todo: &mut Todo) {
        let idle = self.job.is_none() && self.work.is_none();
        ui.add_space(4.0);
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new(format!("Corrections ({})", self.choices.len())).strong());
            let any = !self.choices.is_empty();
            let live = d.shots.is_none();
            if ui.add_enabled(any && idle && live, egui::Button::new("Appliquer…")).on_hover_text("montre d'abord ce qui sera fait").on_disabled_hover_text(if live { "coche d'abord des lignes" } else { fix::NOT_A_DISK }).clicked() {
                self.ask = Some(Ask::Apply(fix::plan(&d.report, &d.disk, &self.choices)));
            }
            if ui.add_enabled(any, egui::Button::new("Vider")).clicked() {
                self.choices.clear();
            }
            if ui.button("Charger…").on_hover_text("coche les lignes d'un fichier : une liste enregistrée, ou des lignes du rapport").clicked() {
                todo.load_list = true;
            }
            if ui.add_enabled(any, egui::Button::new("Enregistrer…")).clicked() {
                todo.save_list = true;
            }
            let past: Vec<&Session> = d.sessions.iter().filter(|s| !s.undone).collect();
            ui.add_enabled_ui(!past.is_empty() && idle, |ui| {
                ui.menu_button("Annuler un passage…", |ui| {
                    for s in past {
                        let st = if s.incomplete { ", interrompu" } else { "" };
                        if ui.button(format!("{} ({} correction(s){st})", s.name, s.lines.len())).clicked() {
                            self.ask = Some(Ask::Undo(s.clone()));
                            ui.close();
                        }
                    }
                });
            });
        });
        ui.separator();
        egui::ScrollArea::vertical().id_salt("corrections").auto_shrink([false, false]).show(ui, |ui| {
            if self.choices.is_empty() {
                ui.weak(if d.shots.is_some() {
                    "Capture : coche des lignes à gauche, enregistre la liste, puis charge-la avec offdiag sur le disque de ce PC."
                } else {
                    "Coche des lignes à gauche (ou barre d'espace). Rien n'est écrit avant « Appliquer »."
                });
            }
            let mut remove = None;
            for n in 0..self.choices.len() {
                let key = self.choices[n].key.clone();
                let Some(idx) = d.report.items.iter().position(|i| fix::key(i) == key) else { continue };
                let i = &d.report.items[idx];
                let can = self.movable.entry(key).or_insert_with(|| fix::target_file(&d.disk, i)).clone();
                ui.horizontal(|ui| {
                    if ui.small_button("x").on_hover_text("retirer de la liste").clicked() {
                        remove = Some(n);
                    }
                    let file = &mut self.choices[n].file;
                    let cb = ui.add_enabled(can.is_ok(), egui::Checkbox::new(file, "fichier aussi"));
                    match &can {
                        Ok(p) => cb.on_hover_text(format!("mettre aussi en quarantaine {}", p.display())),
                        Err(e) => cb.on_disabled_hover_text(e),
                    };
                    let t = format!("{} · {}  →  {}", i.cat.code(), title(i), i.fix.label);
                    if ui.add(egui::Label::new(t).truncate().sense(egui::Sense::click())).on_hover_text(&i.command).clicked() {
                        self.sel = Some(idx);
                        self.scroll_to_sel = true;
                    }
                });
            }
            if let Some(n) = remove {
                self.choices.remove(n);
            }
        });
    }

    /// Confirmation avant écriture, puis compte rendu.
    fn modals(&mut self, ctx: &egui::Context) {
        if let Some((title, text, ok)) = &self.result {
            let (mut close, mut again, mut force_rw) = (false, false, false);
            // le disque est relu après un échec : attendre qu'il le soit
            let can_force = !*ok && self.offer_force && self.last.is_some() && self.done.is_some() && self.job.is_none();
            let m = egui::Modal::new(egui::Id::unique("compte rendu")).show(ctx, |ui| {
                ui.set_width(680.0);
                ui.label(RichText::new(title).heading().color(if *ok { GREEN } else { RED }));
                ui.add_space(6.0);
                egui::ScrollArea::vertical().max_height(380.0).show(ui, |ui| {
                    ui.add(egui::Label::new(text).wrap().selectable(true));
                });
                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    close = ui.button("Fermer").clicked();
                    if ui.button("Copier").clicked() {
                        ui.ctx().copy_text(format!("{title}\n{text}"));
                    }
                    if !*ok && self.mount.refused && self.done.is_some() && self.job.is_none() {
                        force_rw = ui.button("Ce Windows ne démarre plus : forcer l'écriture").on_hover_text(mount_badge::FORCE_HINT).clicked();
                    }
                    if can_force {
                        again = ui.button("Ce Windows ne démarre plus : forcer…").on_hover_text("une confirmation est demandée avant d'écrire").clicked();
                    }
                });
            });
            if force_rw {
                // le disque reste en écriture : la confirmation revient, puis le bandeau propose la lecture seule
                (self.result, self.ask) = (None, self.last.take());
                if let Some(d) = &self.done {
                    self.mount.switch(&d.dir, Mode::Force);
                }
            } else if again {
                (self.result, self.force) = (None, true);
                self.ask = self.last.take();
            } else if close || m.should_close() {
                self.result = None;
            }
            return;
        }
        let Some(ask) = self.ask.take() else { return };
        let ro = self.done.as_ref().map(|d| d.dir.clone()).is_some_and(|d| self.mount.ro(&d));
        let (mut go, mut cancel) = (false, false);
        let m = egui::Modal::new(egui::Id::unique("confirmation")).show(ctx, |ui| {
            ui.set_width(680.0);
            let empty = match &ask {
                Ask::Apply(p) => {
                    ui.heading(format!("Appliquer {} correction(s) ?", p.todo.len()));
                    ui.add_space(6.0);
                    egui::ScrollArea::vertical().max_height(340.0).show(ui, |ui| {
                        for t in &p.todo {
                            ui.add(egui::Label::new(&t.key).wrap());
                            ui.indent(&t.key, |ui| {
                                ui.add(egui::Label::new(RichText::new(format!("→ {}", t.label)).strong()).wrap());
                                if let Some(f) = &t.file {
                                    ui.add(egui::Label::new(RichText::new(format!("→ fichier en quarantaine : {}", f.display())).strong()).wrap());
                                }
                            });
                        }
                        for (k, w) in &p.refused {
                            ui.add(egui::Label::new(RichText::new(format!("Refusée : {k} ({w})")).color(ORANGE)).wrap());
                        }
                        for w in &p.warnings {
                            ui.add(egui::Label::new(RichText::new(format!("⚠ {w}")).color(ORANGE)).wrap());
                        }
                    });
                    ui.add_space(6.0);
                    ui.weak(format!("Une copie de tout ce qui change est gardée sur le disque, dans {}. « Annuler un passage… » remet tout.", fix::DIR));
                    p.todo.is_empty()
                }
                Ask::Undo(s) => {
                    ui.heading(format!("Annuler le passage {} ?", s.name));
                    ui.add_space(6.0);
                    ui.label("Ces lignes vont revenir, avec leurs fichiers :");
                    egui::ScrollArea::vertical().max_height(340.0).show(ui, |ui| {
                        for l in &s.lines {
                            ui.add(egui::Label::new(l).wrap());
                        }
                    });
                    false
                }
            };
            if self.offer_force {
                ui.add_space(6.0);
                ui.checkbox(&mut self.force, "Forcer : ce Windows a été coupé brutalement, et je ne peux pas le redémarrer").on_hover_text("les tout derniers changements faits par Windows dans son registre seront perdus");
            }
            if ro {
                ui.add_space(6.0);
                ui.label("Le disque est en lecture seule : il passera en écriture le temps de l'opération, puis reviendra en lecture seule.");
            }
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                let label = match (&ask, ro) {
                    (Ask::Apply(_), false) => "Appliquer",
                    (Ask::Apply(_), true) => "Passer en écriture et appliquer",
                    (Ask::Undo(_), false) => "Annuler ce passage",
                    (Ask::Undo(_), true) => "Passer en écriture et annuler ce passage",
                };
                go = ui.add_enabled(!empty && self.mount.busy().is_none(), egui::Button::new(label)).clicked();
                cancel = ui.button("Ne rien faire").clicked();
            });
        });
        if go {
            self.start(ask);
        } else if !cancel && !m.should_close() {
            self.ask = Some(ask);
        }
    }

    /// Écran d'accueil : Windows trouvés, ou quoi faire s'il n'y en a pas.
    fn welcome(&mut self, ui: &mut egui::Ui) {
        ui.add_space(20.0);
        if let Some(e) = &self.error {
            ui.colored_label(RED, format!("erreur : {e}"));
            ui.add_space(10.0);
        }
        if self.job.is_some() {
            return;
        }
        let mut go = None;
        if self.volumes.is_empty() {
            ui.heading("Aucun Windows trouvé sur les disques montés");
            ui.label("Monte d'abord le disque (gestionnaire de fichiers), puis :");
        } else {
            ui.heading("Windows trouvés sur les disques montés");
            for (v, disk) in &self.volumes {
                if volume_button(ui, v, disk) {
                    go = Some(v.clone());
                }
            }
        }
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            if ui.button("Rafraîchir").clicked() {
                self.volumes = volumes();
            }
            if ui.button("Autre dossier…").on_hover_text("racine du disque, Windows ou config").clicked() {
                self.pick_folder();
            }
        });
        if let Some(p) = go {
            self.open(p);
        }
    }

    /// ↑ ↓ : ligne précédente / suivante (sauf pendant la saisie du filtre).
    /// Espace : coche ou décoche la ligne choisie.
    fn keys(&mut self, ctx: &egui::Context, rows: &[Row], r: &Report) {
        if self.typing || self.nav.open || self.ask.is_some() || self.result.is_some() {
            return;
        }
        if ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, egui::Key::Space)) {
            if let Some(i) = self.sel.and_then(|n| r.items.get(n)) {
                self.toggle(i);
            }
        }
        let step = ctx.input(|i| i.key_pressed(egui::Key::ArrowDown) as i32 - i.key_pressed(egui::Key::ArrowUp) as i32);
        if step == 0 {
            return;
        }
        // sinon egui promène aussi son propre focus de bouton en bouton
        if let Some(id) = ctx.memory(|m| m.focused()) {
            ctx.memory_mut(|m| m.surrender_focus(id));
        }
        let mut lines: Vec<usize> = Vec::new();
        for r in rows {
            if let Row::Line { idx, .. } = r {
                // une alerte figure aussi dans sa catégorie : on ne garde que la première
                if !lines.contains(idx) {
                    lines.push(*idx);
                }
            }
        }
        if lines.is_empty() {
            return;
        }
        let next = match self.sel.and_then(|s| lines.iter().position(|&x| x == s)) {
            Some(p) => (p as i32 + step).clamp(0, lines.len() as i32 - 1) as usize,
            None => 0,
        };
        self.sel = Some(lines[next]);
        self.scroll_to_sel = true;
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll(ui.ctx());
        self.poll_work(ui.ctx());
        egui::Panel::top("haut").show(ui, |ui| self.top(ui));
        // sorti de `self` le temps de l'affichage : pas de copie du rapport à chaque image
        let done = self.done.take();
        let mut todo = Todo::default();
        if let Some(d) = &done {
            egui::Panel::bottom("bas").show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label("Rapport :");
                    if ui.button("Exporter TXT…").on_hover_text("ce qui est affiché en ce moment (nouveautés, essentiel, alertes ou tout), sans le filtre").clicked() {
                        todo.export = true;
                    }
                    if ui.button("Copier").on_hover_text("pour le coller sur un forum").clicked() {
                        ui.ctx().copy_text(offdiag::render_txt(&d.report, self.view));
                        self.status = "rapport copié".into();
                    }
                    ui.separator();
                    ui.label(&self.status);
                });
            });
            let rows = self.rows(&d.report);
            self.keys(ui.ctx(), &rows, &d.report);
            egui::Panel::left("liste").resizable(true).default_size(560.0).show(ui, |ui| self.list(ui, &d.report, &rows));
            egui::Panel::bottom("corrections").resizable(true).default_size(210.0).min_size(90.0).show(ui, |ui| self.fixes(ui, d, &mut todo));
            egui::CentralPanel::default().show(ui, |ui| self.detail(ui, d));
        } else {
            egui::CentralPanel::default().show(ui, |ui| self.welcome(ui));
        }
        if self.done.is_none() {
            self.done = done;
        }
        if self.nav.open && let Some(d) = &self.done {
            self.nav.show(ui.ctx(), &d.dir, &d.report.computer, self.work.is_some() || self.mount.busy().is_some());
        }
        self.modals(ui.ctx());
        if todo.export {
            self.export();
        }
        if todo.save_list {
            self.save_list();
        }
        if todo.load_list {
            self.load_list();
        }
    }
}

fn matches_filter(i: &Item, f: &str) -> bool {
    let has = |s: &str| s.to_lowercase().contains(f);
    has(&i.name) || has(&i.command) || has(&i.location) || has(&i.state) || i.alerts.iter().any(|a| has(&a.why)) || i.details.iter().any(|(_, v)| has(v))
}

/// Libellé d'une ligne de la liste.
fn short(i: &Item, first: bool) -> String {
    let s = sign(overall(&i.alerts));
    let mut t = String::new();
    if !s.is_empty() {
        t.push_str(s);
        t.push(' ');
    }
    if first {
        t.push_str(i.cat.code());
        t.push_str(" · ");
    }
    if i.off() {
        t.push_str("désactivé · ");
    }
    match &i.since {
        Since::New => t.push_str("nouveau · "),
        Since::Changed(_) => t.push_str("modifié · "),
        _ => {}
    }
    t.push_str(&title(i));
    if i.command != i.name {
        t.push_str(&format!("   {}", i.command));
    }
    if mark(i).contains("absent") {
        t.push_str("   [absent]");
    }
    t
}

/// Nom d'une ligne, précédé du navigateur (« eleven · Edge » → « Edge · … »).
fn title(i: &Item) -> String {
    match i.location.split_once(" · ").filter(|_| i.cat == offdiag::Cat::Browsers) {
        Some((_, b)) => format!("{b} · {}", i.name),
        None => short_sid(&i.name),
    }
}

/// « S-1-5-21-…-…-…-1001 » → « S-1-5-…-1001 » : dans la liste, le SID mange toute la place.
fn short_sid(s: &str) -> String {
    let Some(a) = s.find("S-1-5-21-") else { return s.to_string() };
    let len = s[a + 2..].find(|c: char| !c.is_ascii_digit() && c != '-').map_or(s.len(), |n| a + 2 + n);
    let sid = s[a..len].trim_end_matches('-');
    match sid.rsplit_once('-') {
        Some((_, rid)) => format!("{}S-1-5-…-{rid}{}", &s[..a], &s[a + sid.len()..]),
        None => s.to_string(),
    }
}

fn color(i: &Item, ui: &egui::Ui) -> Color32 {
    match overall(&i.alerts) {
        Some(Level::Strong) => RED,
        Some(Level::Warn) => ORANGE,
        _ if i.standard || i.unchanged => ui.visuals().weak_text_color(),
        _ => ui.visuals().text_color(),
    }
}

/// Tableau « champ : valeur », valeurs sélectionnables et repliées à la largeur.
/// `id` change avec la ligne : egui garderait sinon les hauteurs de la précédente.
fn grid(ui: &mut egui::Ui, id: (&str, usize), fields: &[(&str, String)]) {
    let w = (ui.available_width() - 130.0).max(120.0);
    egui::Grid::new(id).num_columns(2).spacing([12.0, 4.0]).min_col_width(100.0).show(ui, |ui| {
        for (k, v) in fields {
            ui.weak(*k);
            ui.scope(|ui| {
                ui.set_max_width(w);
                ui.add(egui::Label::new(v).wrap().selectable(true));
            });
            ui.end_row();
        }
    });
}

fn human(n: u64) -> String {
    match n {
        0..1024 => format!("{n} octets"),
        1024..1_048_576 => format!("{:.1} Ko", n as f64 / 1024.0),
        _ => format!("{:.1} Mo", n as f64 / 1_048_576.0),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn sid_court() {
        assert_eq!(super::short_sid("\\SoftLanding\\S-1-5-21-27-16-77-1001\\Tâche"), "\\SoftLanding\\S-1-5-…-1001\\Tâche");
        assert_eq!(super::short_sid("OneDrive Task-S-1-5-21-27-16-77-1001"), "OneDrive Task-S-1-5-…-1001");
        assert_eq!(super::short_sid("Spooler"), "Spooler");
    }
}

/// Windows des disques montés, avec le nom du disque : deux clones ne diffèrent que par là.
fn volumes() -> Vec<(PathBuf, String)> {
    disk::mounted_windows()
        .into_iter()
        .map(|v| {
            let d = offdiag::diskid::of(&v).map(|d| d.label()).unwrap_or_default();
            (v, d)
        })
        .collect()
}

fn volume_button(ui: &mut egui::Ui, v: &std::path::Path, disk: &str) -> bool {
    ui.horizontal(|ui| {
        let hit = ui.button(v.display().to_string()).clicked();
        if !disk.is_empty() {
            ui.weak(disk);
        }
        hit
    })
    .inner
}
