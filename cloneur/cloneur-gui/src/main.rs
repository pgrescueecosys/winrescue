//! `cloneur-gui` — interface du cloneur (egui), en assistant :
//! Source → Cible → Plan → Copie → Fin.
//!
//! L'interface tourne en utilisateur normal. Tout le travail root (disques, plan,
//! copie) est fait par `cloneur serveur`, lancé une fois via pkexec, qui refait
//! lui-même tous les garde-fous.

mod aide;
mod dessin;

use std::collections::BTreeMap;
use std::time::Instant;

use eframe::egui::{self, Color32, RichText};
use executor::bitlocker::Secret;
use executor::proto::{ChoixVue, Disk, PlanView, Request, RunOptions, ServerMsg};
use executor::texte::human;
use executor::Event;

const ROUGE: Color32 = Color32::from_rgb(226, 75, 74);
const ORANGE: Color32 = Color32::from_rgb(239, 159, 39);
const VERT: Color32 = Color32::from_rgb(99, 153, 34);

fn main() -> eframe::Result {
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default().with_inner_size([1000.0, 720.0]).with_title("Cloneur de disque"),
        ..Default::default()
    };
    eframe::run_native("cloneur", opts, Box::new(|cc| {
        // Quelques symboles (→, ●…) ne sont que dans la police à chasse fixe d'egui :
        // on la met en secours de la police normale.
        let mut f = egui::FontDefinitions::default();
        if let Some(fam) = f.families.get_mut(&egui::FontFamily::Proportional) {
            fam.push("Hack".to_owned());
        }
        cc.egui_ctx.set_fonts(f);
        // Textes plus grands que les réglages d'egui (petits sur un écran de PC).
        cc.egui_ctx.all_styles_mut(|st| {
            use egui::{FontFamily as F, FontId, TextStyle::*};
            st.text_styles = [
                (Small, FontId::new(12.5, F::Proportional)),
                (Body, FontId::new(15.0, F::Proportional)),
                (Button, FontId::new(15.0, F::Proportional)),
                (Monospace, FontId::new(14.0, F::Monospace)),
                (Heading, FontId::new(21.0, F::Proportional)),
            ].into();
        });
        let mut app = App::new(cc.egui_ctx.clone());
        // « cloneur-gui archive.img » (ou ouvrir une image depuis le gestionnaire de
        // fichiers) : l'image est la source.
        if let Some(p) = std::env::args().nth(1).filter(|p| std::path::Path::new(p).is_file()) {
            let p = std::fs::canonicalize(&p).map(|c| c.display().to_string()).unwrap_or(p);
            app.source = Some(p.clone());
            app.image_source = Some(p);
        }
        Ok(Box::new(app))
    }))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Ecran {
    Source,
    Cible,
    Plan,
    Copie,
    Fin,
}

#[derive(Default)]
struct Copie {
    simulation: bool,
    etapes: Vec<String>,
    etape: usize,
    journal: Vec<String>,
    progression: BTreeMap<u32, (u64, u64, Instant, u64)>, // fait, total, début, fait au début
    cartes: BTreeMap<u32, String>,
    annulation: bool,
    fin: Option<Fin>,
    /// La source a quitté le bus : message affiché tant qu'elle n'est pas revenue.
    deconnexion: Option<String>,
}

struct Fin {
    ok: bool,
    erreur: Option<String>,
    notes: Vec<String>,
    illisible: u64,
    travail: String,
}

struct Options {
    overlay: String,
    delai: bool,
    delai_s: u32,
    pause: bool,
    pause_s: u32,
    /// Dossier choisi pour les cartes de reprise (sinon : automatique).
    travail: Option<String>,
}

struct App {
    ctx: egui::Context,
    aide: Option<aide::Aide>,
    pret: bool,
    erreur_aide: Option<String>,
    message: Option<String>,
    disques: Vec<Disk>,
    chargement: bool,
    source: Option<String>,
    cible: Option<String>,
    plan: Option<PlanView>,
    plan_attente: bool,
    /// Choix manuels du plan (partition redimensionnée, taille).
    choix: ChoixVue,
    /// Saisie en cours : taille en Gio et case « taille imposée ».
    choix_gio: f64,
    choix_taille: bool,
    /// Partition choisie dans la liste (appliquée au prochain « Recalculer »).
    redim_saisi: Option<u32>,
    /// Source = fichier image choisi par « Ouvrir une image… ».
    image_source: Option<String>,
    /// Cible = image à créer : sa taille en octets.
    image_cible: Option<u64>,
    /// Dernière demande de plan (pour revérifier un plan refusé toutes les 2 s).
    plan_demande: std::time::Instant,
    /// Partitions BitLocker : clé en cours de saisie, visible ou non, réponse attendue.
    bl_cles: BTreeMap<u32, String>,
    bl_visible: bool,
    bl_attente: Option<u32>,
    bl_erreur: Option<(u32, String)>,
    options: Options,
    confirmer: bool,
    jeton: String,
    jeton_faux: bool,
    jeton_focus: bool,
    copie: Copie,
    ecran: Ecran,
}

impl App {
    fn new(ctx: egui::Context) -> App {
        let mut a = App {
            ctx,
            aide: None,
            pret: false,
            erreur_aide: None,
            message: None,
            disques: vec![],
            chargement: false,
            source: None,
            cible: None,
            plan: None,
            plan_attente: false,
            choix: ChoixVue::default(),
            choix_gio: 0.0,
            choix_taille: false,
            redim_saisi: None,
            image_source: None,
            image_cible: None,
            plan_demande: std::time::Instant::now(),
            bl_cles: BTreeMap::new(),
            bl_visible: true,
            bl_attente: None,
            bl_erreur: None,
            options: Options { overlay: "auto".into(), delai: false, delai_s: 3, pause: false, pause_s: 5, travail: None },
            confirmer: false,
            jeton: String::new(),
            jeton_faux: false,
            jeton_focus: false,
            copie: Copie::default(),
            ecran: Ecran::Source,
        };
        a.demarrer_aide();
        a
    }

    fn demarrer_aide(&mut self) {
        self.erreur_aide = None;
        self.pret = false;
        match aide::Aide::lancer(self.ctx.clone()) {
            Ok(a) => self.aide = Some(a),
            Err(e) => self.erreur_aide = Some(e),
        }
    }

    fn envoyer(&mut self, r: Request) {
        if let Some(a) = self.aide.as_mut() {
            a.envoyer(&r);
        }
    }

    fn rafraichir(&mut self) {
        self.chargement = true;
        self.envoyer(Request::ListDisks);
    }

    fn disque(&self, path: &Option<String>) -> Option<&Disk> {
        path.as_ref().and_then(|p| self.disques.iter().find(|d| &d.path == p))
    }

    /// Taille de la source en octets (disque de la liste, ou fichier image).
    fn taille_source(&self) -> Option<u64> {
        let s = self.source.as_ref()?;
        self.disques.iter().find(|d| &d.path == s).map(|d| d.size).or_else(|| std::fs::metadata(s).ok().map(|m| m.len()))
    }

    /// Nom proposé pour une image : modèle du disque source (sans espaces).
    fn nom_source(&self) -> String {
        let d = self.source.as_ref().and_then(|s| self.disques.iter().find(|d| &d.path == s));
        let brut = d.and_then(|d| d.model.clone()).unwrap_or_else(|| "disque".into());
        brut.chars().map(|c| if c.is_alphanumeric() || c == '-' { c } else { '_' }).collect::<String>().trim_matches('_').to_string()
    }

    /// (Re)demande le plan au serveur, avec les choix manuels courants.
    fn demander_plan(&mut self) {
        let (Some(s), Some(c)) = (self.source.clone(), self.cible.clone()) else { return };
        self.plan_attente = true;
        self.plan_demande = std::time::Instant::now();
        let mut choix = self.choix.clone();
        choix.image_octets = self.image_cible;
        self.envoyer(Request::Plan { source: s, target: c, choix });
    }

    fn lancer(&mut self, simulation: bool, reprendre: bool) {
        let (Some(s), Some(c)) = (self.source.clone(), self.cible.clone()) else { return };
        let o = &self.options;
        let options = RunOptions {
            dry_run: simulation,
            overlay: o.overlay.clone(),
            delai_lecture: o.delai.then_some(o.delai_s),
            pause_erreur: o.pause.then_some(o.pause_s),
            reprendre,
            travail: o.travail.clone(),
        };
        let etapes = self.plan.as_ref().map(|p| p.steps.clone()).unwrap_or_default();
        self.copie = Copie { simulation, etapes, ..Default::default() };
        let confirm = self.jeton.clone();
        let mut choix = self.choix.clone();
        choix.image_octets = self.image_cible;
        self.envoyer(Request::Run { source: s, target: c, options, confirm, choix });
        self.ecran = Ecran::Copie;
    }

    fn recevoir(&mut self) {
        let msgs: Vec<ServerMsg> = match self.aide.as_ref() {
            Some(a) => a.rx.try_iter().collect(),
            None => return,
        };
        for m in msgs {
            match m {
                ServerMsg::Ready { .. } => {
                    self.pret = true;
                    self.rafraichir();
                }
                ServerMsg::Disks { disks } => {
                    self.disques = disks;
                    self.chargement = false;
                }
                ServerMsg::Plan { plan } => {
                    self.plan = Some(plan);
                    self.plan_attente = false;
                }
                ServerMsg::Event { event } => match event {
                    Event::Step { n, text, .. } => {
                        self.copie.etape = n;
                        self.copie.journal.push(format!("[{n}] {text}"));
                    }
                    Event::Log { text } => self.copie.journal.push(format!("      {text}")),
                    Event::Source { present, text } => {
                        self.copie.journal.push(format!("      {text}"));
                        self.copie.deconnexion = (!present).then_some(text);
                    }
                    Event::Progress { part, done, total } => {
                        let e = self.copie.progression.entry(part).or_insert((0, total, Instant::now(), done));
                        e.0 = done;
                        e.1 = total;
                    }
                    Event::Strip { part, cells } => {
                        self.copie.cartes.insert(part, cells);
                    }
                },
                ServerMsg::Finished { ok, error, notes, bad_bytes, workdir, .. } => {
                    self.copie.fin = Some(Fin { ok, erreur: error, notes, illisible: bad_bytes, travail: workdir });
                    self.ecran = Ecran::Fin;
                }
                ServerMsg::Unlocked { part, error } => {
                    self.bl_attente = None;
                    match error {
                        Some(e) => self.bl_erreur = Some((part, e)),
                        None => {
                            // Ouvert (ou refermé) : la clé saisie ne sert plus ici.
                            self.bl_erreur = None;
                            self.bl_cles.remove(&part);
                            self.demander_plan();
                        }
                    }
                }
                ServerMsg::Error { message } => {
                    if !self.pret {
                        self.erreur_aide = Some(message);
                        self.aide = None;
                    } else {
                        self.message = Some(message);
                        self.plan_attente = false;
                        self.chargement = false;
                    }
                }
            }
        }
    }
}

// ---------- écrans ----------

fn legende(ui: &mut egui::Ui) {
    ui.horizontal(|ui| {
        for (c, t) in [(VERT, "copié"), (Color32::from_gray(150), "à lire"), (ORANGE, "à reprendre"), (ROUGE, "illisible")] {
            ui.label(RichText::new("■").color(c));
            ui.label(RichText::new(t).small());
            ui.add_space(6.0);
        }
        ui.label(RichText::new("(vide : non utilisé, pas copié)").small().weak());
    });
}

fn titre_etapes(ui: &mut egui::Ui, ecran: Ecran) {
    ui.horizontal(|ui| {
        for (i, (e, nom)) in [(Ecran::Source, "Source"), (Ecran::Cible, "Cible"), (Ecran::Plan, "Plan"), (Ecran::Copie, "Copie")]
            .into_iter()
            .enumerate()
        {
            if i > 0 {
                ui.label(RichText::new("›").weak());
            }
            let t = RichText::new(format!("{} {nom}", i + 1));
            ui.label(if e == ecran || (ecran == Ecran::Fin && e == Ecran::Copie) { t.strong() } else { t.weak() });
        }
    });
}

/// Pastilles d'un disque (système, live, SMART, température).
fn pastilles(ui: &mut egui::Ui, d: &Disk) {
    if d.system {
        ui.colored_label(ROUGE, "système en cours");
    }
    if d.live_media {
        ui.colored_label(ROUGE, "clé de démarrage");
    }
    if let Some(s) = &d.smart {
        if s.worrying() {
            let mut t = "SMART inquiétant".to_string();
            if let Some(n) = s.reallocated.filter(|&n| n > 0) {
                t += &format!(" · {n} réalloués");
            }
            if let Some(n) = s.pending.filter(|&n| n > 0) {
                t += &format!(" · {n} en attente");
            }
            ui.colored_label(ROUGE, t).on_hover_text("Le disque est abîmé : une seule copie, tout de suite. Options « disque fragile » conseillées.");
        } else if s.passed == Some(true) {
            ui.colored_label(VERT, "SMART OK");
        }
        if let Some(t) = s.temperature {
            ui.colored_label(if t >= 50 { ROUGE } else if t >= 45 { ORANGE } else { ui.visuals().weak_text_color() }, format!("{t} °C"));
        }
    }
    if !d.mounted.is_empty() && !d.system && !d.live_media {
        ui.colored_label(ORANGE, format!("monté : {}", d.mounted.join(" ")));
    }
}

/// Carte d'un disque dans une liste ; renvoie vrai si cliquée.
/// Carte d'un fichier image (source ouverte ou cible à créer), avec sa fiche s'il en a une.
fn carte_image(ui: &mut egui::Ui, chemin: &str, choisi: bool, note: Option<&str>) -> bool {
    let fiche = executor::fiche::lire(std::path::Path::new(chemin));
    let taille = std::fs::metadata(chemin).ok().map(|m| m.len());
    egui::Frame::group(ui.style())
        .stroke(if choisi { egui::Stroke::new(2.0, ui.visuals().selection.stroke.color) } else { ui.visuals().widgets.noninteractive.bg_stroke })
        .inner_margin(10.0)
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                ui.label(RichText::new("🗐 Image disque").strong());
                if let Some(t) = taille {
                    ui.label(human(t));
                }
                ui.label(RichText::new(chemin).monospace().weak());
            });
            if let Some(n) = note {
                ui.label(RichText::new(n).weak());
            }
            match fiche {
                Some(f) => {
                    let o = &f.origine;
                    ui.label(format!(
                        "Fiche : disque {}{}, image du {}{}",
                        if o.modele.is_empty() { "?" } else { &o.modele },
                        if o.serie.is_empty() { String::new() } else { format!(" (n° {})", o.serie) },
                        f.creee.get(..10).unwrap_or(&f.creee),
                        if o.smart.is_empty() { String::new() } else { format!(" — SMART : {}", o.smart) },
                    ));
                    let perdu = f.total_illisible();
                    if perdu > 0 {
                        ui.colored_label(ROUGE, format!("{} illisibles au sauvetage (mis à zéro dans l'image)", human(perdu)));
                    } else {
                        ui.colored_label(VERT, "aucune zone perdue au sauvetage");
                    }
                }
                None if taille.is_some() && note.is_none() => {
                    ui.label(RichText::new("pas de fiche (image faite par un autre outil ?) : le contenu sera vérifié au plan").weak());
                }
                None => {}
            }
        })
        .response
        .interact(egui::Sense::click())
        .clicked()
}

fn carte_disque(ui: &mut egui::Ui, d: &Disk, choisi: bool, interdit: Option<&str>) -> bool {
    let cadre = egui::Frame::group(ui.style()).inner_margin(10.0).stroke(if choisi {
        egui::Stroke::new(2.0, ui.visuals().selection.stroke.color)
    } else {
        ui.visuals().widgets.noninteractive.bg_stroke
    });
    let r = cadre
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal(|ui| {
                let icone = match d.transport.as_deref() {
                    Some("usb") => "🔌",
                    Some("nvme") => "⚡",
                    Some("loop") => "🗋",
                    _ => "🖴",
                };
                ui.label(RichText::new(icone).size(22.0));
                ui.vertical(|ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(d.model.as_deref().unwrap_or("Disque")).strong());
                        ui.label(human(d.size));
                        ui.label(RichText::new(&d.path).monospace().weak());
                        if let Some(s) = &d.serial {
                            ui.label(RichText::new(format!("n° {s}")).weak());
                        }
                    });
                    ui.horizontal_wrapped(|ui| pastilles(ui, d));
                    match &d.layout {
                        Some(l) => {
                            dessin::mini(ui, l, ui.available_width().min(760.0), &d.path);
                            let noms: Vec<String> = l.partitions.iter()
                                .map(|p| {
                                    let fs = if matches!(p.role.as_str(), "esp" | "msr") { String::new() } else { format!(" {}", p.fs) };
                                    format!("{}{fs} {}", dessin::nom_court(p), human(p.sectors * l.sector_size as u64))
                                })
                                .collect();
                            ui.label(RichText::new(format!("{} · {}", l.table, noms.join(" · "))).small().weak());
                        }
                        None => {
                            ui.label(RichText::new(d.layout_error.as_deref().unwrap_or("")).small().weak());
                        }
                    }
                    if let Some(raison) = interdit {
                        ui.colored_label(ROUGE, raison);
                    }
                });
            });
        })
        .response;
    let r = ui.interact(r.rect, ui.scope_id().with(("disque", &d.path)), egui::Sense::click());
    interdit.is_none() && r.clicked()
}

impl App {
    fn ecran_source(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Quel disque copier ?");
            if ui.button("⟳ Actualiser").clicked() {
                self.rafraichir();
            }
            if self.chargement {
                ui.spinner();
            }
        });
        ui.horizontal(|ui| {
            ui.label("Le disque d'origine n'est jamais modifié.");
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("📂 Ouvrir une image…").on_hover_text("Une image de disque entier (.img brute), faite par le cloneur, dd ou ddrescue").clicked() {
                    if let Some(p) = rfd::FileDialog::new()
                        .set_title("Image de disque à copier")
                        .add_filter("Images disque", &["img", "raw", "dd", "bin"])
                        .add_filter("Tous les fichiers", &["*"])
                        .pick_file()
                    {
                        let p = p.display().to_string();
                        if self.cible.as_ref() == Some(&p) {
                            self.cible = None;
                        }
                        self.source = Some(p.clone());
                        self.image_source = Some(p);
                    }
                }
            });
        });
        ui.add_space(8.0);
        if let Some(p) = self.image_source.clone() {
            if carte_image(ui, &p, self.source.as_ref() == Some(&p), None) {
                if self.cible.as_ref() == Some(&p) {
                    self.cible = None;
                }
                self.source = Some(p.clone());
            }
            ui.add_space(4.0);
        }
        let disques = self.disques.clone();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for d in &disques {
                let choisi = self.source.as_ref() == Some(&d.path);
                let interdit = d.system.then_some("se copie en démarrant sur la clé de dépannage");
                if carte_disque(ui, d, choisi, interdit) {
                    self.image_source = None;
                    self.source = Some(d.path.clone());
                    if self.cible.as_ref() == Some(&d.path) {
                        self.cible = None;
                    }
                }
                ui.add_space(4.0);
            }
            if disques.is_empty() && !self.chargement {
                ui.label("Aucun disque trouvé.");
            }
        });
    }

    fn ecran_cible(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.heading("Vers quel disque ?");
            if ui.button("⟳ Actualiser").clicked() {
                self.rafraichir();
            }
        });
        ui.horizontal(|ui| {
            ui.label(RichText::new("Tout le contenu du disque choisi sera effacé.").color(ROUGE));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("💾 Créer une image…").on_hover_text("Copier dans un fichier image brut (creux : seul l'espace utilisé occupe de la place), avec sa fiche").clicked() {
                    let taille = self.taille_source();
                    let nom = format!("{}-{}.img", self.nom_source(), &executor::fiche::maintenant()[..10]);
                    if let Some(p) = rfd::FileDialog::new()
                        .set_title("Enregistrer l'image disque")
                        .set_file_name(&nom)
                        .add_filter("Image disque", &["img"])
                        .save_file()
                    {
                        let p = p.display().to_string();
                        if Some(&p) != self.source.as_ref() {
                            // Fichier déjà là : il est réutilisé à sa taille (réécrit).
                            self.image_cible = (!std::path::Path::new(&p).exists()).then_some(taille).flatten();
                            self.cible = Some(p);
                        }
                    }
                }
            });
        });
        ui.add_space(8.0);
        if let Some(c) = self.cible.clone().filter(|c| !self.disques.iter().any(|d| &d.path == c)) {
            let note = match self.image_cible {
                Some(t) => format!("nouvelle image, taille apparente {} (fichier creux)", human(t)),
                None => "fichier existant : il sera réécrit".into(),
            };
            let _ = carte_image(ui, &c, true, Some(&note));
            ui.add_space(4.0);
        }
        let disques = self.disques.clone();
        egui::ScrollArea::vertical().show(ui, |ui| {
            for d in disques.iter().filter(|d| Some(&d.path) != self.source.as_ref()) {
                let interdit = if d.system {
                    Some("impossible comme cible")
                } else if d.live_media {
                    Some("impossible comme cible")
                } else if d.readonly {
                    Some("en lecture seule")
                } else if !d.mounted.is_empty() {
                    Some("une partition est montée : démonte-la d'abord")
                } else {
                    None
                };
                let choisi = self.cible.as_ref() == Some(&d.path);
                if carte_disque(ui, d, choisi, interdit) {
                    self.cible = Some(d.path.clone());
                    self.image_cible = None;
                }
                if choisi && d.layout.is_some() {
                    ui.colored_label(ORANGE, "Ce disque contient des partitions : elles seront effacées.");
                }
                ui.add_space(4.0);
            }
        });
    }

    fn ecran_plan(&mut self, ui: &mut egui::Ui) {
        let Some(p) = self.plan.clone() else {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Calcul du plan…");
            });
            return;
        };
        ui.heading("Le plan");
        ui.add_space(6.0);
        dessin::plan(ui, &p);
        ui.add_space(8.0);
        ui.label(RichText::new("Partie foncée : espace utilisé (seul ce qui sera lu). Survol : détails.").small().weak());
        ui.add_space(6.0);
        self.bitlocker(ui, &p);
        self.ajuster(ui, &p);
        ui.add_space(6.0);
        if !p.refusals.is_empty() {
            egui::Frame::new().fill(ROUGE.gamma_multiply(0.15)).inner_margin(10.0).corner_radius(6.0).show(ui, |ui| {
                ui.label(RichText::new("Clonage impossible").strong().color(ROUGE));
                for r in &p.refusals {
                    ui.label(format!("• {r}"));
                }
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new("Revérifié toutes les 2 s : le plan se met à jour dès que la cause est levée (disque démonté…).").weak());
                });
            });
            // Revérification automatique (un disque démonté, une cible branchée…).
            // L'ancien plan reste affiché pendant le calcul.
            if !self.plan_attente && self.plan_demande.elapsed() >= std::time::Duration::from_secs(2) {
                self.demander_plan();
            }
            ui.ctx().request_repaint_after(std::time::Duration::from_millis(500));
        }
        for w in &p.warnings {
            ui.label(RichText::new(format!("⚠ {w}")).color(ORANGE));
        }
        if !p.unsupported.is_empty() {
            ui.label(RichText::new(format!("Simulation seulement : {}", p.unsupported.join(" ; "))).color(ORANGE));
        }
        if !p.refusals.is_empty() {
            return;
        }
        egui::CollapsingHeader::new(format!("Étapes ({})", p.steps.len())).show(ui, |ui| {
            for (i, s) in p.steps.iter().enumerate() {
                ui.label(format!("{:>2}. {s}", i + 1));
            }
        });
        let fragile = self.disque(&self.source).and_then(|d| d.smart.as_ref()).is_some_and(|s| s.worrying());
        egui::CollapsingHeader::new("Avancé").default_open(fragile).show(ui, |ui| {
            if fragile {
                ui.colored_label(ORANGE, "SMART signale un disque abîmé : les options « disque fragile » sont conseillées.");
            }
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.options.delai, "Abandonner un secteur illisible au bout de");
                ui.add_enabled(self.options.delai, egui::DragValue::new(&mut self.options.delai_s).range(1..=120).suffix(" s"));
            }).response.on_hover_text("Réglage du disque (SCT ERC) et du noyau ; valeurs d'origine rétablies à la fin.");
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.options.pause, "Pause après chaque erreur de lecture :");
                ui.add_enabled(self.options.pause, egui::DragValue::new(&mut self.options.pause_s).range(1..=600).suffix(" s"));
            }).response.on_hover_text("Laisse refroidir un disque qui chauffe.");
            ui.horizontal(|ui| {
                ui.label("Rétrécissement par :");
                egui::ComboBox::from_id_salt("overlay").selected_text(match self.options.overlay.as_str() {
                    "dm" => "device-mapper",
                    "fichier" => "fichier",
                    _ => "automatique",
                }).show_ui(ui, |ui| {
                    ui.selectable_value(&mut self.options.overlay, "auto".to_string(), "automatique");
                    ui.selectable_value(&mut self.options.overlay, "dm".to_string(), "device-mapper");
                    ui.selectable_value(&mut self.options.overlay, "fichier".to_string(), "fichier");
                });
            });
        });
        // Dossier de travail : toujours visible, c'est lui qui permet de reprendre.
        let Some(cible) = self.cible.clone() else { return };
        let cible = std::path::PathBuf::from(cible);
        let dossier = match &self.options.travail {
            Some(d) => executor::travail::dans(std::path::Path::new(d), &cible),
            None => executor::travail::par_defaut(&cible, false),
        };
        ui.add_space(6.0);
        ui.horizontal_wrapped(|ui| {
            ui.label("Cartes de reprise et journal :");
            ui.label(RichText::new(dossier.display().to_string()).strong());
            if ui.button("Changer…").clicked() {
                if let Some(d) = rfd::FileDialog::new().set_title("Où garder les cartes de reprise et le journal").pick_folder() {
                    self.options.travail = Some(d.display().to_string());
                }
            }
            if self.options.travail.is_some() && ui.button("Automatique").clicked() {
                self.options.travail = None;
            }
        });
        if executor::travail::en_memoire(&dossier) {
            ui.colored_label(ORANGE, "Ce dossier semble en mémoire (système live ?) : après un redémarrage, pas de reprise possible. Choisis un dossier sur un disque, ni la source ni la cible.");
        }
    }

    /// Partitions BitLocker : saisie de la clé, pistes pour la retrouver, ou retour à la
    /// copie chiffrée pour celles qui sont ouvertes.
    fn bitlocker(&mut self, ui: &mut egui::Ui, p: &PlanView) {
        let Some(source) = self.source.clone() else { return };
        let ss = p.source.sector_size as u64;
        let libre = self.bl_attente.is_none() && !self.plan_attente;
        for q in &p.source.partitions {
            if q.dechiffree {
                ui.horizontal(|ui| {
                    ui.colored_label(VERT, format!("🔓 Partition #{} : BitLocker ouvert, copiée en clair", q.index));
                    if ui.add_enabled(libre, egui::Button::new("Copier chiffrée, telle quelle")).clicked() {
                        self.bl_attente = Some(q.index);
                        self.envoyer(Request::Lock { source: source.clone(), part: q.index });
                    }
                });
                ui.add_space(6.0);
            }
            let Some(i) = q.cle.as_ref().filter(|_| q.bitlocker) else { continue };
            egui::Frame::group(ui.style()).inner_margin(10.0).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(RichText::new(format!("🔒 Partition #{} ({}) chiffrée BitLocker", q.index, human(q.sectors * ss))).strong());
                ui.label("Sans clé : copiée telle quelle, toujours chiffrée, à la même taille. Avec sa clé : copiée en clair, seulement l'espace utilisé, et redimensionnable.");
                if i.en_cours {
                    for x in &i.pistes {
                        ui.colored_label(ORANGE, x);
                    }
                    return;
                }
                let mut demande: Option<(Option<Secret>, Option<String>)> = None;
                ui.horizontal(|ui| {
                    if i.cle_claire {
                        ui.label("Protection suspendue : aucune clé à saisir.");
                        if ui.add_enabled(libre, egui::Button::new("Déverrouiller")).clicked() {
                            demande = Some((None, None));
                        }
                        return;
                    }
                    let t = self.bl_cles.entry(q.index).or_default();
                    let r = ui.add(
                        egui::TextEdit::singleline(t)
                            .desired_width(500.0)
                            .password(!self.bl_visible)
                            .hint_text("clé de récupération (48 chiffres) ou mot de passe"),
                    );
                    let entree = r.lost_focus() && ui.input(|x| x.key_pressed(egui::Key::Enter));
                    let clic = ui.add_enabled(libre && !t.trim().is_empty(), egui::Button::new("Déverrouiller")).clicked();
                    if (clic || entree) && libre && !t.trim().is_empty() {
                        demande = Some((Some(Secret(t.clone())), None));
                    }
                });
                ui.horizontal(|ui| {
                    if !i.cle_claire {
                        ui.checkbox(&mut self.bl_visible, "Afficher la clé");
                        if ui.add_enabled(libre, egui::Button::new("Fichier de clé…")).on_hover_text("Fichier .BEK d'une clé USB de démarrage, ou .txt enregistré par Windows").clicked() {
                            if let Some(f) = rfd::FileDialog::new()
                                .set_title("Fichier de clé BitLocker")
                                .add_filter("Clés BitLocker", &["bek", "BEK", "txt", "TXT"])
                                .add_filter("Tous les fichiers", &["*"])
                                .pick_file()
                            {
                                demande = Some((None, Some(f.display().to_string())));
                            }
                        }
                    }
                    if self.bl_attente == Some(q.index) {
                        ui.spinner();
                        ui.label("Ouverture…");
                    }
                });
                if let Some((_, e)) = self.bl_erreur.as_ref().filter(|(n, _)| *n == q.index) {
                    ui.colored_label(ROUGE, e);
                }
                if !i.cle_claire {
                    egui::CollapsingHeader::new("Où trouver la clé ?").id_salt(("bitlocker", q.index)).show(ui, |ui| {
                        for x in &i.pistes {
                            ui.label(format!("• {x}"));
                        }
                        ui.add_space(4.0);
                        for x in &i.protections {
                            ui.label(RichText::new(x).small().weak());
                        }
                    });
                }
                if let Some((cle, fichier)) = demande {
                    self.bl_attente = Some(q.index);
                    self.bl_erreur = None;
                    self.envoyer(Request::Unlock { source: source.clone(), part: q.index, cle, fichier });
                }
            });
            ui.add_space(6.0);
        }
    }

    /// Choix manuels : quelle partition prend (ou rend) la place, et quelle taille.
    /// Le serveur recalcule le plan et le vérifie comme un plan automatique.
    fn ajuster(&mut self, ui: &mut egui::Ui, p: &PlanView) {
        let ss = p.source.sector_size as u64;
        let ouvert = self.choix != ChoixVue::default();
        egui::CollapsingHeader::new("Ajuster le plan").default_open(ouvert).show(ui, |ui| {
            let candidates: Vec<_> = p.source.partitions.iter().filter(|q| !matches!(q.role.as_str(), "esp" | "msr")).collect();
            let nom = |q: &executor::proto::PartView| format!("{} {} {}", dessin::nom_court(q), q.fs, human(q.sectors * ss));
            let mut redim = self.redim_saisi;
            ui.horizontal(|ui| {
                ui.label("Partition à agrandir ou réduire :");
                let texte = redim.and_then(|n| candidates.iter().find(|q| q.index == n)).map(|q| nom(q)).unwrap_or_else(|| "automatique (C:, sinon la dernière)".into());
                egui::ComboBox::from_id_salt("redim").selected_text(texte).show_ui(ui, |ui| {
                    ui.selectable_value(&mut redim, None, "automatique (C:, sinon la dernière)");
                    for q in &candidates {
                        ui.selectable_value(&mut redim, Some(q.index), nom(q));
                    }
                });
            });
            // Taille : bornes indicatives (le serveur tranche).
            // En automatique : C:, sinon la dernière partition de données (comme le planificateur).
            let choisie = redim.and_then(|n| p.source.partitions.iter().find(|q| q.index == n)).or_else(|| {
                p.source.partitions.iter().find(|q| q.role == "windows")
                    .or_else(|| p.source.partitions.iter().rev().find(|q| q.role == "donnees"))
            });
            let gio = (1u64 << 30) as f64;
            let min = choisie.and_then(|q| q.used_bytes).map(|u| ((u + (256 << 20)) as f64 / gio * 10.0).ceil() / 10.0).unwrap_or(0.1);
            let max = (p.target_sectors * ss) as f64 / gio;
            if redim != self.redim_saisi {
                // Autre partition : la taille saisie ne la concerne plus.
                self.choix_taille = false;
                self.choix_gio = 0.0;
            }
            ui.horizontal(|ui| {
                ui.checkbox(&mut self.choix_taille, "Taille imposée :");
                if self.choix_taille && self.choix_gio == 0.0 {
                    self.choix_gio = choisie.map(|q| (q.sectors * ss) as f64 / gio).unwrap_or(min).max(min);
                }
                if self.choix_taille {
                    ui.add(egui::DragValue::new(&mut self.choix_gio).range(min..=max).speed(0.1).max_decimals(1).suffix(" Gio"));
                    ui.label(RichText::new(format!("(au moins {min:.1} Gio : utilisé + marge)")).weak());
                } else {
                    ui.label(RichText::new("non : toute la place disponible").weak());
                }
            }).response.on_hover_text("Pour C: (ou la partition automatique) : plus petit que la place, les partitions suivantes suivent et l'espace libre reste en fin de disque. Pour une autre partition : elle prend cette taille, et C: prend le reste.");
            let voulu = ChoixVue { redim, taille: self.choix_taille.then(|| (self.choix_gio * gio) as u64), image_octets: self.choix.image_octets };
            ui.horizontal(|ui| {
                let change = voulu != self.choix;
                if ui.add_enabled(change && !self.plan_attente, egui::Button::new("Recalculer le plan")).clicked() {
                    self.choix = voulu.clone();
                    self.demander_plan();
                }
                if self.choix != ChoixVue::default() && ui.button("Revenir à l'automatique").clicked() {
                    self.choix = ChoixVue::default();
                    self.choix_taille = false;
                    self.choix_gio = 0.0;
                    redim = None;
                    self.demander_plan();
                }
                if change {
                    ui.label(RichText::new("choix modifié : recalcule pour voir le nouveau plan").color(ORANGE));
                }
            });
            self.redim_saisi = redim;
        });
    }

    fn ecran_copie(&mut self, ui: &mut egui::Ui) {
        let c = &self.copie;
        ui.heading(if c.simulation { "Simulation (rien n'est écrit)" } else { "Copie en cours" });
        ui.add_space(6.0);
        if let Some(t) = &c.deconnexion {
            egui::Frame::group(ui.style()).fill(ui.visuals().warn_fg_color.gamma_multiply(0.15)).inner_margin(10.0).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(RichText::new("En pause : le disque source s'est déconnecté").strong().color(ORANGE));
                });
                ui.label(t);
            });
            ui.add_space(8.0);
        }
        // 1) La partition en cours, en haut : c'est ce qu'on regarde.
        let en_cours = c.progression.iter().rev().find(|(_, (f, t, ..))| f < t).or_else(|| c.progression.iter().next_back());
        if let Some((part, (fait, total, debut, fait0))) = en_cours {
            egui::Frame::group(ui.style()).inner_margin(10.0).show(ui, |ui| {
                ui.set_width(ui.available_width());
                let f = if *total == 0 { 1.0 } else { *fait as f32 / *total as f32 };
                let dt = debut.elapsed().as_secs_f64().max(0.001);
                let debit = (*fait - *fait0) as f64 / dt;
                let reste = if debit > 1.0 { ((*total - *fait) as f64 / debit) as u64 } else { 0 };
                ui.label(RichText::new(format!("Partition #{part} — {} sur {}", human(*fait), human(*total))).strong());
                ui.add(egui::ProgressBar::new(f).text(if f < 1.0 && debit > 1.0 {
                    format!("{:.0} %   ·   {}/s   ·   encore {} min {:02} s", f * 100.0, human(debit as u64), reste / 60, reste % 60)
                } else {
                    format!("{:.0} %", f * 100.0)
                }));
                if let Some(cells) = c.cartes.get(part) {
                    ui.add_space(4.0);
                    dessin::carte(ui, cells, 16.0);
                    legende(ui);
                    if cells.contains('-') {
                        ui.colored_label(ROUGE, "Zones illisibles (en rouge) : mises à zéro sur la cible, la copie continue.");
                    }
                }
            });
            ui.add_space(8.0);
        }
        // 2) Les étapes, une par ligne.
        for (i, s) in c.etapes.iter().enumerate() {
            let n = i + 1;
            ui.horizontal(|ui| {
                if n < c.etape {
                    ui.label(RichText::new("✔").color(VERT));
                    ui.label(RichText::new(s).color(VERT));
                } else if n == c.etape {
                    ui.label(RichText::new("▶").strong());
                    ui.label(RichText::new(s).strong());
                } else {
                    ui.label(RichText::new("·").weak());
                    ui.label(RichText::new(s).weak());
                }
            });
        }
        // 3) Les cartes des partitions déjà copiées (on y voit les zones abîmées).
        let finies: Vec<_> = c.progression.iter().filter(|(p, (f, t, ..))| f >= t && Some(**p) != en_cours.map(|e| *e.0)).collect();
        if !finies.is_empty() {
            ui.add_space(6.0);
            for (part, (_, total, ..)) in finies {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("#{part}  {}", human(*total))).small());
                    if let Some(cells) = c.cartes.get(part) {
                        dessin::carte(ui, cells, 8.0);
                    }
                });
            }
        }
        ui.add_space(6.0);
        egui::CollapsingHeader::new("Journal").show(ui, |ui| {
            egui::ScrollArea::vertical().max_height(220.0).stick_to_bottom(true).show(ui, |ui| {
                for l in &c.journal {
                    ui.monospace(l);
                }
            });
        });
    }

    fn ecran_fin(&mut self, ui: &mut egui::Ui) {
        let Some(f) = &self.copie.fin else { return };
        let simu = self.copie.simulation;
        if f.ok {
            ui.heading(RichText::new(if simu { "✔ Simulation terminée — rien n'a été écrit" } else { "✔ Clonage terminé" }).color(VERT));
        } else {
            ui.heading(RichText::new("✖ Arrêté").color(ROUGE));
            if let Some(e) = &f.erreur {
                ui.label(e);
            }
        }
        if f.illisible > 0 {
            ui.colored_label(ORANGE, format!("{} illisibles sur la source, mis à zéro sur la cible.", human(f.illisible)));
        }
        for n in &f.notes {
            ui.label(format!("• {n}"));
        }
        if !self.copie.cartes.is_empty() {
            ui.add_space(8.0);
            for (part, cells) in &self.copie.cartes {
                // Taille lue ; à défaut (partition déjà complète lors d'une reprise), celle du plan.
                let taille = self.copie.progression.get(part).map(|p| human(p.1)).unwrap_or_else(|| {
                    self.plan.as_ref()
                        .and_then(|pl| pl.target.iter().find(|q| q.index == *part).map(|q| human(q.sectors * pl.source.sector_size as u64)))
                        .unwrap_or_default()
                });
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("#{part}  {taille}")).small());
                    dessin::carte(ui, cells, 10.0);
                });
            }
            legende(ui);
        }
        if !simu {
            ui.add_space(6.0);
            ui.label(RichText::new(format!("Journal et cartes des secteurs (mapfiles ddrescue) : {}", f.travail)).small().weak());
        }
        egui::CollapsingHeader::new("Journal").show(ui, |ui| {
            egui::ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
                for l in &self.copie.journal {
                    ui.monospace(l);
                }
            });
        });
    }

    fn fenetre_confirmation(&mut self, ctx: &egui::Context) {
        if !self.confirmer {
            return;
        }
        let d = self.disque(&self.cible).cloned();
        let jeton = self.plan.as_ref().map(|p| p.confirm_token.clone()).unwrap_or_default();
        let mut fermer = false;
        let mut lancer = false;
        egui::Modal::new(egui::Id::unique("confirmation")).show(ctx, |ui| {
            ui.set_width(460.0);
            // Image neuve : rien à perdre, un simple clic suffit.
            let fichier = self.cible.clone().unwrap_or_default();
            if let Some(t) = self.image_cible.filter(|_| !std::path::Path::new(&fichier).exists()) {
                ui.heading("Créer cette image ?");
                ui.add_space(6.0);
                ui.label(RichText::new(&fichier).strong());
                ui.label(format!("{} (fichier creux : seule la place des données copiées est occupée). Rien n'est effacé.", human(t)));
                ui.add_space(10.0);
                ui.horizontal(|ui| {
                    fermer = ui.button("Annuler").clicked();
                    if ui.button(RichText::new("Créer l'image").strong()).clicked() || ui.input(|i| i.key_pressed(egui::Key::Enter)) {
                        self.jeton = jeton.clone();
                        lancer = true;
                    }
                });
                return;
            }
            let image = std::path::Path::new(&fichier).is_file();
            ui.heading(RichText::new(if image { "Cette image existe déjà : son contenu va être remplacé" } else { "Tout le contenu de ce disque va être effacé" }).color(ROUGE));
            if image {
                ui.label(RichText::new(&fichier).strong());
            }
            if let Some(d) = &d {
                ui.add_space(6.0);
                ui.label(RichText::new(d.model.as_deref().unwrap_or("Disque")).strong());
                ui.label(format!("{}  ·  {}", d.path, human(d.size)));
                if let Some(s) = &d.serial {
                    ui.label(format!("n° de série : {s}"));
                }
            }
            ui.add_space(10.0);
            ui.label(format!("Pour confirmer, tape « {jeton} » :"));
            let r = ui.text_edit_singleline(&mut self.jeton);
            // Le champ garde le focus : à l'ouverture, et après un jeton refusé.
            if self.jeton_focus {
                r.request_focus();
                self.jeton_focus = false;
            }
            if r.changed() {
                self.jeton_faux = false;
            }
            if self.jeton_faux {
                ui.colored_label(ROUGE, format!("Ce n'est pas « {jeton} »."));
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                if ui.button("Annuler").clicked() {
                    fermer = true;
                }
                let valider = ui.add(egui::Button::new(RichText::new("Effacer et cloner").color(Color32::WHITE)).fill(ROUGE)).clicked()
                    || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
                if valider {
                    if self.jeton.trim().eq_ignore_ascii_case(&jeton) {
                        lancer = true;
                    } else {
                        self.jeton_faux = true;
                        self.jeton_focus = true;
                    }
                }
            });
        });
        if fermer {
            self.confirmer = false;
        }
        if lancer {
            self.confirmer = false;
            self.lancer(false, false);
        }
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.recevoir();
        let ctx = ui.ctx().clone();

        if let Some(e) = self.erreur_aide.clone() {
            egui::CentralPanel::default().show(ui, |ui| {
                ui.heading("Droits administrateur nécessaires");
                ui.label("Le cloneur lit et écrit les disques : il lui faut une aide lancée en administrateur (pkexec).");
                ui.colored_label(ROUGE, e);
                if ui.button("Réessayer").clicked() {
                    self.demarrer_aide();
                }
            });
            return;
        }

        egui::Panel::top("haut").show(ui, |ui| {
            ui.add_space(4.0);
            titre_etapes(ui, self.ecran);
            ui.add_space(4.0);
        });

        // Barre du bas : navigation.
        egui::Panel::bottom("bas").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if let Some(m) = self.message.clone() {
                    ui.colored_label(ROUGE, m);
                    if ui.small_button("×").clicked() {
                        self.message = None;
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| match self.ecran {
                    Ecran::Source => {
                        if ui.add_enabled(self.source.is_some(), egui::Button::new("Suivant ›")).clicked() {
                            self.ecran = Ecran::Cible;
                        }
                    }
                    Ecran::Cible => {
                        if ui.add_enabled(self.cible.is_some(), egui::Button::new("Voir le plan ›")).clicked() {
                            self.plan = None;
                            self.bl_cles.clear();
                            self.bl_erreur = None;
                            self.choix = ChoixVue::default();
                            self.choix_taille = false;
                            self.choix_gio = 0.0;
                            self.redim_saisi = None;
                            self.demander_plan();
                            self.ecran = Ecran::Plan;
                        }
                        if ui.button("‹ Retour").clicked() {
                            self.ecran = Ecran::Source;
                        }
                    }
                    Ecran::Plan => {
                        let ok = self.plan.as_ref().is_some_and(|p| p.refusals.is_empty());
                        let executable = self.plan.as_ref().is_some_and(|p| p.unsupported.is_empty());
                        if ok && executable {
                            let b = egui::Button::new(RichText::new("Cloner…").color(Color32::WHITE)).fill(ROUGE);
                            if ui.add(b).clicked() {
                                self.jeton.clear();
                                self.jeton_faux = false;
                                self.jeton_focus = true;
                                self.confirmer = true;
                            }
                        }
                        if ok && ui.button("Simuler").on_hover_text("Déroule tout sans rien écrire").clicked() {
                            self.lancer(true, false);
                        }
                        if ui.button("‹ Retour").clicked() {
                            self.ecran = Ecran::Cible;
                        }
                    }
                    Ecran::Copie => {
                        let label = if self.copie.annulation { "Annulation…" } else { "Annuler" };
                        if ui.button(label).clicked() && !self.copie.annulation {
                            self.copie.annulation = true;
                            self.envoyer(Request::Cancel);
                        }
                    }
                    Ecran::Fin => {
                        if ui.button("Nouveau clonage").clicked() {
                            self.ecran = Ecran::Source;
                            self.plan = None;
                            self.rafraichir();
                        }
                        let reprise = self.copie.fin.as_ref().is_some_and(|f| !f.ok) && !self.copie.simulation;
                        if reprise && ui.button("Reprendre").on_hover_text("Repart de la carte sauvée : rien n'est relu deux fois").clicked() {
                            self.lancer(false, true);
                        }
                        if self.copie.simulation && self.plan.as_ref().is_some_and(|p| p.unsupported.is_empty()) {
                            let b = egui::Button::new(RichText::new("Cloner…").color(Color32::WHITE)).fill(ROUGE);
                            if ui.add(b).clicked() {
                                self.jeton.clear();
                                self.jeton_faux = false;
                                self.jeton_focus = true;
                                self.confirmer = true;
                            }
                        }
                        if ui.button("‹ Plan").clicked() {
                            self.ecran = Ecran::Plan;
                        }
                    }
                });
            });
            ui.add_space(6.0);
        });

        egui::CentralPanel::default().show(ui, |ui| {
            if !self.pret {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label("Démarrage de l'aide administrateur…");
                });
                return;
            }
            match self.ecran {
                Ecran::Source => self.ecran_source(ui),
                Ecran::Cible => self.ecran_cible(ui),
                Ecran::Plan => egui::ScrollArea::vertical().show(ui, |ui| self.ecran_plan(ui)).inner,
                Ecran::Copie => egui::ScrollArea::vertical().show(ui, |ui| self.ecran_copie(ui)).inner,
                Ecran::Fin => egui::ScrollArea::vertical().show(ui, |ui| self.ecran_fin(ui)).inner,
            }
        });

        self.fenetre_confirmation(&ctx);
        if self.ecran == Ecran::Copie || self.plan_attente || self.chargement || self.bl_attente.is_some() {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }
    }
}
