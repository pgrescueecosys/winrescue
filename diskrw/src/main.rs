//! Lecture seule ou écriture, disque par disque.

mod disks;

use disks::{Ask, Disk, Failure, Part, State};
use eframe::egui::{self, Color32, RichText};
use std::collections::HashMap;
use std::path::Path;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::Duration;

const RED: Color32 = Color32::from_rgb(226, 75, 74);
const ORANGE: Color32 = Color32::from_rgb(239, 159, 39);
const GREEN: Color32 = Color32::from_rgb(99, 153, 34);

const FORCE_HINT: &str = "Pour un Windows qui ne démarre plus : le pilote rejoue le journal du disque, puis écrit malgré l'avertissement. Fais d'abord une image du disque si son contenu compte.";

fn main() -> eframe::Result {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("diskrw {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([760.0, 560.0])
            .with_min_inner_size([560.0, 320.0])
            .with_title("Disques : lecture seule ou écriture"),
        ..Default::default()
    };
    eframe::run_native("diskrw", opts, Box::new(|cc| {
        let mut f = egui::FontDefinitions::default();
        if let Some(fam) = f.families.get_mut(&egui::FontFamily::Proportional) {
            fam.push("Hack".to_owned());
        }
        cc.egui_ctx.set_fonts(f);
        cc.egui_ctx.all_styles_mut(|st| {
            use egui::{FontFamily as F, FontId, TextStyle::*};
            st.text_styles = [
                (Small, FontId::new(12.5, F::Proportional)),
                (Body, FontId::new(15.0, F::Proportional)),
                (Button, FontId::new(15.0, F::Proportional)),
                (Monospace, FontId::new(14.0, F::Monospace)),
                (Heading, FontId::new(21.0, F::Proportional)),
            ]
            .into();
        });
        Ok(Box::new(App::new(&cc.egui_ctx)))
    }))
}

struct App {
    disks: Result<Vec<Disk>, String>,
    list: Receiver<Result<Vec<Disk>, String>>,
    refresh: Sender<()>,
    done: Receiver<(String, Result<(), Failure>)>,
    tell: Sender<(String, Result<(), Failure>)>,
    /// Partitions dont une bascule est en cours.
    busy: HashMap<String, Ask>,
    errors: HashMap<String, Failure>,
}

impl App {
    fn new(ctx: &egui::Context) -> App {
        let (tx, list) = channel();
        let (refresh, again) = channel();
        let c = ctx.clone();
        // Relu toutes les deux secondes : une clé branchée apparaît d'elle-même.
        std::thread::spawn(move || {
            loop {
                if tx.send(disks::list()).is_err() {
                    return;
                }
                c.request_repaint();
                if again.recv_timeout(Duration::from_secs(2)) == Err(std::sync::mpsc::RecvTimeoutError::Disconnected) {
                    return;
                }
            }
        });
        let first = list.recv_timeout(Duration::from_secs(3)).unwrap_or(Ok(vec![]));
        let (tell, done) = channel();
        App { disks: first, list, refresh, done, tell, busy: HashMap::new(), errors: HashMap::new() }
    }

    fn receive(&mut self) {
        while let Ok(d) = self.list.try_recv() {
            self.disks = d;
        }
        while let Ok((dev, r)) = self.done.try_recv() {
            // L'état affiché doit suivre aussitôt, sans attendre la prochaine relecture.
            self.disks = disks::list();
            self.busy.remove(&dev);
            match r {
                Ok(()) => self.errors.remove(&dev),
                Err(e) => self.errors.insert(dev, e),
            };
            let _ = self.refresh.send(());
        }
    }

    fn launch(&mut self, ctx: &egui::Context, p: &Part, ask: Ask) {
        self.errors.remove(&p.dev);
        self.busy.insert(p.dev.clone(), ask);
        let (tell, ctx, p) = (self.tell.clone(), ctx.clone(), p.clone());
        std::thread::spawn(move || {
            let r = disks::act(&p, ask);
            let _ = tell.send((p.dev, r));
            ctx.request_repaint();
        });
    }

    fn row(&self, ui: &mut egui::Ui, p: &Part) -> Option<Ask> {
        let mut ask = None;
        ui.horizontal(|ui| {
            let (color, state) = match &p.state {
                State::Closed => (ui.visuals().weak_text_color(), "fermée"),
                State::ReadOnly(_) => (GREEN, "lecture seule"),
                State::Writable(_) => (ORANGE, "ÉCRITURE"),
                State::System(_) => (ui.visuals().weak_text_color(), "système en marche"),
                State::Locked(_) => (RED, "chiffrée"),
            };
            ui.label(RichText::new("●").color(color));
            ui.label(RichText::new(&p.name).strong());
            ui.label(RichText::new(format!("{}, {}", fs_name(&p.fs), human(p.size))).weak());
            ui.label(RichText::new(state).color(color));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if self.busy.contains_key(&p.dev) {
                    ui.spinner();
                    return;
                }
                let mut b = |ui: &mut egui::Ui, on: bool, t: &str, a: Ask, tip: &str| {
                    if ui.add_enabled(on, egui::Button::new(t)).on_hover_text(tip).on_disabled_hover_text(tip).clicked() {
                        ask = Some(a);
                    }
                };
                let hard = p.locked_by_hardware;
                let tip = if hard { "Le support est protégé en écriture : regarde le petit verrou de la carte." } else { "Pour modifier, copier ou effacer dessus." };
                // La bascule toujours au même endroit, tout à droite.
                match &p.state {
                    State::Closed => {
                        b(ui, !hard, "Ouvrir en écriture", Ask::OpenRw, tip);
                        b(ui, true, "Ouvrir en lecture seule", Ask::OpenRo, "Pour regarder ou copier depuis ce disque, sans rien y changer.");
                    }
                    State::ReadOnly(d) => {
                        b(ui, !hard, "Passer en écriture", Ask::Rw, tip);
                        b(ui, true, "Fermer", Ask::Close, "Démonte le disque : on peut ensuite le débrancher.");
                        folder(ui, d);
                    }
                    State::Writable(d) => {
                        b(ui, true, "Passer en lecture seule", Ask::Ro, "Plus rien ne pourra être modifié dessus.");
                        b(ui, true, "Fermer", Ask::Close, "Démonte le disque : on peut ensuite le débrancher.");
                        folder(ui, d);
                    }
                    State::System(_) | State::Locked(_) => {}
                }
            });
        });
        match &p.state {
            State::ReadOnly(d) | State::Writable(d) | State::System(d) => {
                ui.label(RichText::new(format!("      {}", d.display())).small().weak());
            }
            State::Locked(k) => {
                ui.label(RichText::new(format!("      Protégée par {k} : ouvre-la depuis le gestionnaire de fichiers, avec sa clé. Elle réapparaîtra ici.")).small().weak());
            }
            State::Closed => {}
        }
        if let Some(e) = self.errors.get(&p.dev) {
            egui::Frame::new().fill(RED.gamma_multiply(0.15)).inner_margin(8.0).corner_radius(6.0).show(ui, |ui| {
                ui.label(&e.text);
                if e.can_force && matches!(p.state, State::ReadOnly(_)) && ui.button("Forcer l'écriture").on_hover_text(FORCE_HINT).clicked() {
                    ask = Some(Ask::Force);
                }
            });
        }
        ask
    }
}

fn folder(ui: &mut egui::Ui, d: &Path) {
    if ui.button("Voir").on_hover_text("Ouvre le dossier dans le gestionnaire de fichiers.").clicked() {
        let _ = open_folder(d);
    }
}

/// Ouvre un dossier dans le gestionnaire de fichiers.
///
/// Sous LXQt, xdg-open lance pcmanfm-qt puis, s'il n'aime pas son code de retour,
/// un navigateur en plus : on s'adresse directement au gestionnaire.
fn open_folder(d: &Path) -> std::io::Result<()> {
    let desktop = std::env::var("XDG_CURRENT_DESKTOP").unwrap_or_default().to_lowercase();
    let direct = match () {
        () if desktop.contains("lxqt") => Some("pcmanfm-qt"),
        () if desktop.contains("lxde") => Some("pcmanfm"),
        () => None,
    };
    let run = |c: &str| std::process::Command::new(c).arg(d).spawn();
    let mut child = match direct.map(run) {
        Some(Ok(c)) => c,
        _ => run("xdg-open")?,
    };
    std::thread::spawn(move || child.wait());
    Ok(())
}

fn fs_name(f: &str) -> &str {
    match f {
        "ntfs" => "NTFS",
        "vfat" => "FAT32",
        "exfat" => "exFAT",
        "iso9660" => "CD",
        f => f,
    }
}

fn human(b: u64) -> String {
    let (v, u) = match b {
        0..1_000_000_000 => (b as f64 / 1e6, "Mo"),
        1_000_000_000..1_000_000_000_000 => (b as f64 / 1e9, "Go"),
        _ => (b as f64 / 1e12, "To"),
    };
    if v < 10.0 { format!("{v:.1} {u}").replace('.', ",") } else { format!("{v:.0} {u}") }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _: &mut eframe::Frame) {
        self.receive();
        let ctx = ui.ctx().clone();
        let mut todo: Vec<(Part, Ask)> = Vec::new();
        egui::CentralPanel::default().show(ui, |ui| {
            let disks = match &self.disks {
                Ok(d) => d.clone(),
                Err(e) => {
                    ui.colored_label(RED, e);
                    return;
                }
            };
            let open: Vec<&Part> = disks.iter().flat_map(|d| &d.parts).filter(|p| matches!(p.state, State::Writable(_))).collect();
            ui.horizontal(|ui| {
                match open.len() {
                    0 => ui.label(RichText::new("Aucun disque en écriture").size(18.0).color(GREEN)),
                    1 => ui.label(RichText::new("1 disque en écriture").size(18.0).color(ORANGE)),
                    n => ui.label(RichText::new(format!("{n} disques en écriture")).size(18.0).color(ORANGE)),
                };
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add_enabled(!open.is_empty() && self.busy.is_empty(), egui::Button::new("Tout passer en lecture seule")).clicked() {
                        todo.extend(open.iter().map(|p| ((*p).clone(), Ask::Ro)));
                    }
                });
            });
            ui.add_space(6.0);
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                for d in &disks {
                    egui::Frame::group(ui.style()).inner_margin(9.0).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.horizontal(|ui| {
                            ui.label(if d.usb { "🔌" } else { "🖴" });
                            ui.label(RichText::new(&d.model).strong());
                            ui.label(human(d.size));
                            ui.label(RichText::new(&d.path).monospace().weak());
                        });
                        for p in &d.parts {
                            ui.add_space(4.0);
                            if let Some(a) = self.row(ui, p) {
                                todo.push((p.clone(), a));
                            }
                        }
                    });
                    ui.add_space(4.0);
                }
                if disks.is_empty() {
                    ui.label("Aucun disque trouvé.");
                }
            });
        });
        for (p, a) in todo {
            self.launch(&ctx, &p, a);
        }
    }
}
