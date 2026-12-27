//! Fenêtre « Navigation récente » : rien n'est lu tant qu'on n'a pas cliqué, rien ne passe dans le
//! rapport.

use crate::{GREEN, ORANGE, RED, grid};
use eframe::egui::{self, RichText};
use offdiag::Machine;
use offdiag::alert::{Level, overall};
use offdiag::browsing::{Found, LIMITS, Visit, What, render};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, TryRecvError, channel};

pub struct Nav {
    pub open: bool,
    days: u32,
    filter: String,
    alerts: bool,
    sel: Option<usize>,
    job: Option<(What, u32, Receiver<Result<Found, String>>)>,
    got: Option<(What, u32, Result<Found, String>)>,
    status: String,
}

impl Default for Nav {
    fn default() -> Self {
        Nav { open: false, days: 7, filter: String::new(), alerts: false, sel: None, job: None, got: None, status: String::new() }
    }
}

impl Nav {
    fn read(&mut self, dir: &Path, what: What) {
        let (tx, rx) = channel();
        let (dir, days): (PathBuf, u32) = (dir.into(), self.days);
        std::thread::spawn(move || {
            let _ = tx.send(Machine::open(&dir).and_then(|m| m.browsing(what, days)));
        });
        self.job = Some((what, days, rx));
        (self.got, self.sel) = (None, None);
        self.status.clear();
    }

    pub fn busy(&self) -> bool {
        self.job.is_some()
    }

    pub fn show(&mut self, ctx: &egui::Context, dir: &Path, computer: &str, writing: bool) {
        if let Some((what, days, rx)) = &self.job {
            match rx.try_recv() {
                Ok(r) => self.got = Some((*what, *days, r)),
                Err(TryRecvError::Empty) => ctx.request_repaint_after(std::time::Duration::from_millis(100)),
                Err(TryRecvError::Disconnected) => self.got = Some((*what, *days, Err("lecture interrompue (erreur interne)".into()))),
            }
            if self.got.is_some() {
                self.job = None;
            }
        }
        let mut open = self.open;
        egui::Window::new("Navigation récente").open(&mut open).collapsible(false).default_pos([140.0, 80.0]).default_size([860.0, 560.0]).show(ctx, |ui| self.body(ui, dir, computer, writing));
        if !open {
            // fenêtre fermée : on ne garde rien en mémoire
            *self = Nav::default();
        }
    }

    fn body(&mut self, ui: &mut egui::Ui, dir: &Path, computer: &str, writing: bool) {
        ui.colored_label(ORANGE, "Vie privée : à voir avec le client. Rien n'est lu avant ton clic, et rien n'entre dans le rapport.");
        ui.add_enabled_ui(self.job.is_none() && !writing, |ui| {
            ui.horizontal(|ui| {
                ui.label("Derniers jours d'utilisation :").on_hover_text("comptés depuis la dernière page ouverte, car le PC a pu rester éteint");
                for (n, t) in [(1, "1"), (7, "7"), (30, "30"), (90, "90")] {
                    ui.selectable_value(&mut self.days, n, t);
                }
                ui.separator();
                for w in [What::Downloads, What::Sites] {
                    if ui.button(format!("Lire : {}", w.title().to_lowercase())).clicked() {
                        self.read(dir, w);
                    }
                }
            });
        });
        ui.separator();
        if self.job.is_some() {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("lecture en cours…");
            });
            return;
        }
        let (what, days, f) = match &self.got {
            None => {
                ui.weak(LIMITS);
                return;
            }
            Some((_, _, Err(e))) => {
                ui.colored_label(RED, e);
                return;
            }
            Some((w, d, Ok(f))) => (*w, *d, f),
        };
        ui.horizontal(|ui| {
            ui.strong(format!("{}, {days} jour(s)", what.title()));
            ui.weak(if f.read.is_empty() { "aucun historique trouvé".to_string() } else { format!("{} profil(s) lu(s)", f.read.len()) }).on_hover_text(f.read.join("\n"));
            ui.checkbox(&mut self.alerts, "alertes seulement");
            ui.label("Filtre :");
            ui.add(egui::TextEdit::singleline(&mut self.filter).desired_width(200.0).hint_text("site, fichier, navigateur…"));
        });
        for g in &f.gaps {
            ui.colored_label(ORANGE, format!("[!] {g}"));
        }
        let q = self.filter.trim().to_lowercase();
        let hit = |v: &Visit| {
            let has = |s: &str| s.to_lowercase().contains(&q);
            (!self.alerts || overall(&v.alerts) > Some(Level::Info)) && (q.is_empty() || has(&v.name) || has(&v.text) || has(&v.who) || v.details.iter().any(|d| has(&d.1)))
        };
        let rows: Vec<usize> = (0..f.rows.len()).filter(|&n| hit(&f.rows[n])).collect();
        let mut export = false;
        egui::Panel::bottom("nav bas").show(ui, |ui| {
            if let Some(v) = self.sel.and_then(|n| f.rows.get(n)) {
                egui::ScrollArea::vertical().id_salt("nav détail").max_height(170.0).show(ui, |ui| {
                    ui.add(egui::Label::new(RichText::new(&v.name).strong()).wrap().selectable(true));
                    for a in &v.alerts {
                        ui.colored_label(if a.level > Level::Info { ORANGE } else { ui.visuals().text_color() }, format!("· {}", a.why));
                    }
                    let mut l = vec![("Quand", f.date(v)), ("Navigateur", v.who.clone())];
                    l.extend(v.details.iter().map(|(k, d)| (k.as_str(), d.clone())));
                    grid(ui, ("nav", self.sel.unwrap_or(0)), &l);
                });
                ui.separator();
            }
            ui.horizontal(|ui| {
                export = ui.add_enabled(!rows.is_empty(), egui::Button::new("Exporter TXT…")).on_hover_text("les lignes affichées, filtre compris").clicked();
                ui.weak(format!("{} ligne(s) sur {}", rows.len(), f.rows.len()));
                ui.colored_label(GREEN, &self.status);
            });
            ui.weak(LIMITS);
        });
        let h = ui.spacing().interact_size.y;
        let mut sel = self.sel;
        egui::ScrollArea::vertical().id_salt("nav lignes").auto_shrink([false, false]).show_rows(ui, h, rows.len(), |ui, r| {
            for &n in &rows[r] {
                let v = &f.rows[n];
                let l = overall(&v.alerts);
                let s = offdiag::sign(l);
                let t = format!("{}  {}{} — {}  [{}]", f.date(v), if s.is_empty() { String::new() } else { format!("{s} ") }, v.name, v.text, v.who);
                let c = match l {
                    Some(Level::Strong) => RED,
                    Some(Level::Warn) => ORANGE,
                    _ => ui.visuals().text_color(),
                };
                if ui.add(egui::Button::selectable(sel == Some(n), RichText::new(t).color(c)).truncate()).clicked() {
                    sel = Some(n);
                }
            }
        });
        self.sel = sel;
        if rows.is_empty() {
            ui.weak("rien à montrer");
        }
        if export {
            let name = format!("navigation{}{computer}.txt", if computer.is_empty() { "" } else { "-" });
            if let Some(p) = rfd::FileDialog::new().add_filter("texte", &["txt"]).set_file_name(name).save_file() {
                self.status = match std::fs::write(&p, render(f, what, days, rows.iter().map(|&n| &f.rows[n]))) {
                    Ok(()) => format!("écrit : {} (à effacer quand il ne sert plus)", p.display()),
                    Err(e) => format!("échec de l'écriture : {e}"),
                };
            }
        }
    }
}
