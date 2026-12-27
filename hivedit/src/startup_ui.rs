//! Onglet « Démarrage » : programmes lancés au démarrage du Windows examiné
//! (logique dans `hive::startup`). Ouvre ses propres ruches (SOFTWARE + chaque
//! NTUSER.DAT), indépendamment de la ruche de l'onglet Registre.

use crate::{App, capture};
use eframe::egui::{self, Color32, RichText};
use hive::startup::{Entry, Kind, Place, Startup};
use std::path::Path;

const GREEN: Color32 = Color32::from_rgb(90, 190, 110);
const RED: Color32 = Color32::from_rgb(225, 90, 80);
const ORANGE: Color32 = Color32::from_rgb(220, 140, 0);

fn short(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(n).collect::<String>())
    }
}

enum Do {
    Open(String),
    Save,
    Toggle(usize, bool),
    Select(usize),
    SetCmd(usize),
    Delete(usize),
}

impl App {
    fn st_refresh(&mut self) {
        let Some(st) = &self.st else { return };
        let keep = self.st_sel.and_then(|i| self.st_entries.get(i)).map(|e| (e.location.clone(), e.name.clone()));
        self.st_entries = st.scan_all();
        self.st_sel = keep.and_then(|(l, n)| self.st_entries.iter().position(|e| e.location == l && e.name == n));
        if let Some(e) = self.st_sel.and_then(|i| self.st_entries.get(i)) {
            self.st_cmd = e.command.clone();
        }
    }

    /// Remplace (ou vide) le démarrage examiné, sans passer par un disque.
    pub(crate) fn st_reset(&mut self, st: Option<Startup>) {
        self.st = st;
        self.st_entries.clear();
        (self.st_sel, self.st_prof, self.st_del_armed) = (None, None, false);
        self.st_log.clear();
        self.st_refresh();
    }

    pub(crate) fn st_open(&mut self, p: String) {
        self.st_path = p.clone();
        match Startup::open(Path::new(&p)) {
            Ok(s) => {
                if self.hive.is_none() {
                    self.backup_on = true; // pas de ruche chargée ailleurs : backup par défaut
                }
                self.status = format!("démarrage : {} · {}", s.windows, s.config.display());
                self.st = Some(s);
                self.st_sel = None;
                self.st_log.clear();
                self.st_del_armed = false;
                self.st_refresh();
            }
            Err(e) => self.status = format!("démarrage : {e}"),
        }
    }

    pub(crate) fn st_save(&mut self) {
        if self.cap.is_some() {
            self.status = capture::LOCKED.into();
            return;
        }
        let Some(st) = self.st.as_mut() else { return };
        let same = |a: &Path| std::fs::canonicalize(a).ok() == std::fs::canonicalize(&self.path).ok();
        let main_hit = !self.path.is_empty() && st.slots.iter().any(|s| s.dirty && same(&s.path));
        if main_hit && self.dirty {
            self.status = format!(
                "refusé : {} a des modifs non sauvegardées dans l'onglet Registre — sauvegarde-les ou recharge d'abord",
                self.path
            );
            return;
        }
        self.st_log = st.save(self.backup_on, self.st_force);
        let errors = self.st_log.iter().filter(|l| l.starts_with("ERREUR") || l.starts_with("REFUSÉ")).count();
        self.status = if errors == 0 {
            format!("démarrage enregistré ({} opération(s))", self.st_log.len())
        } else {
            format!("démarrage : {errors} problème(s), voir le compte rendu")
        };
        if main_hit {
            // la ruche ouverte dans Registre vient de changer sur disque : on la recharge
            let v = self.view;
            self.load();
            self.view = v;
        }
        self.st_refresh();
    }

    /// À appeler après une sauvegarde de l'onglet Registre : une ruche partagée avec
    /// Démarrage est rechargée si Démarrage n'y a rien en attente.
    pub(crate) fn st_after_main_save(&mut self) {
        let Some(st) = self.st.as_ref().filter(|_| self.cap.is_none()) else { return };
        let same = |a: &Path| std::fs::canonicalize(a).ok() == std::fs::canonicalize(&self.path).ok();
        if st.slots.iter().any(|s| same(&s.path)) {
            if st.dirty_count() == 0 {
                let p = self.st_path.clone();
                let st_status = std::mem::take(&mut self.status);
                self.st_open(p);
                self.status = st_status;
            } else {
                self.status.push_str(" · attention : l'onglet Démarrage a des changements sur cette ruche, il refusera d'écraser");
            }
        }
    }
}

pub(crate) fn view(app: &mut App, ui: &mut egui::Ui) {
    let mut todo: Option<Do> = None;
    let dir = app.st.as_ref().map(|s| s.config.clone());
    let ro = dir.is_some_and(|d| app.mount.ro(&d));

    let locked = app.cap.is_some();
    ui.horizontal(|ui| {
        if locked {
            return;
        }
        if app.st.is_some() && ui.button("Rouvrir").on_hover_text("relit les ruches (abandonne les changements non enregistrés)").clicked() {
            todo = Some(Do::Open(app.st_path.clone()));
        }
        if let Some(st) = &app.st {
            let n = st.dirty_count();
            if ui
                .add_enabled(n > 0, egui::Button::new(format!("💾 {} le démarrage ({n})", if ro { "Passer en écriture et enregistrer" } else { "Enregistrer" })))
                .on_hover_text("écrit les ruches modifiées (backup auto si coché) puis déplace les fichiers")
                .clicked()
            {
                todo = Some(Do::Save);
            }
            if st.slots.iter().any(|s| s.dirty && s.hive.unclean) {
                ui.checkbox(&mut app.st_force, "forcer").on_hover_text("ruche mal refermée par un Windows qui ne démarre plus : écrire quand même, ses derniers changements sont perdus");
            }
            if n > 0 {
                ui.colored_label(ORANGE, "● non enregistré");
            }
        }
    });

    let Some(st) = &app.st else {
        ui.add_space(8.0);
        ui.label("Ouvre le Windows à examiner dans la ligne du haut : n'importe quel dossier qui y mène (racine du disque, Windows, System32 ou config).");
        ui.label(
            RichText::new(
                "Sont listés : Run / RunOnce / Policies (machine, 32 bits, chaque utilisateur), dossiers Démarrage, \
                 Winlogon, Active Setup, Load/Run et ce que msconfig de Windows 7 a mis de côté.",
            )
            .weak(),
        );
        if let Some(Do::Open(p)) = todo {
            app.st_open(p);
        }
        return;
    };

    let users: Vec<&str> = st.slots.iter().skip(1).filter(|s| !s.template).map(|s| s.label.as_str()).collect();
    ui.label(format!(
        "{} · machine + {} profil(s){}",
        st.windows,
        users.len(),
        if users.is_empty() { String::new() } else { format!(" : {}", users.join(", ")) }
    ) + if st.template_slot().is_some() { " · modèle Default" } else { "" });
    ui.label(
        RichText::new(if st.modern {
            "Désactiver = méthode du Gestionnaire des tâches (StartupApproved) ; RunOnce et Policies : rangés dans AutorunsDisabled."
        } else {
            "Windows 7 : désactiver = ranger la valeur ou le fichier dans AutorunsDisabled (comme Autoruns), réversible."
        })
        .small()
        .weak(),
    );
    if locked {
        ui.label(RichText::new("Capture : cibles non vérifiées ici (« ? »), offdiag le fait sur la même capture.").small().weak());
    } else if st.vol.is_none() {
        ui.colored_label(ORANGE, "Ruches copiées hors d'une installation : dossier Démarrage commun absent, cibles non vérifiables (« ? »).");
    }
    ui.label(RichText::new("Les tâches planifiées et les services se lancent aussi au démarrage : ils sont dans offdiag.").small().weak());
    ui.separator();

    let groups = account_bar(app, ui);
    // détail + compte rendu dans un panneau bas redimensionnable ; le tableau prend le reste
    // rien de choisi : une ligne suffit, la place va au tableau
    let busy = app.st_sel.is_some() || !app.st_log.is_empty();
    let panel = if busy { egui::Panel::bottom("st_detail").resizable(true).min_size(150.0) } else { egui::Panel::bottom("st_hint").resizable(false).exact_size(26.0) };
    panel.show(ui, |ui| {
        egui::ScrollArea::vertical().id_salt("st_detail_sc").auto_shrink([false, true]).show(ui, |ui| {
            if let Some(i) = app.st_sel {
                if let Some(e) = app.st_entries.get(i).cloned() {
                    detail(app, ui, i, &e, &mut todo);
                }
            } else {
                ui.label(RichText::new(if locked { "Sélectionne une ligne pour le détail." } else { "Sélectionne une ligne pour le détail, modifier la commande ou supprimer l'entrée." }).weak());
            }
            if !app.st_log.is_empty() {
                ui.separator();
                ui.label(RichText::new("Dernier enregistrement :").strong());
                egui::ScrollArea::vertical().id_salt("st_log").max_height(90.0).show(ui, |ui| {
                    for l in &app.st_log {
                        let c = if l.starts_with("ERREUR") || l.starts_with("REFUSÉ") { RED } else { Color32::GRAY };
                        ui.colored_label(c, RichText::new(l).monospace().small());
                    }
                });
            }
        });
    });
    // colonnes à largeur fixe (calculée sur le contenu) : les titres de groupe
    // peuvent ainsi occuper toute la largeur sans déformer le tableau
    let cw = |n: usize| n as f32 * 7.2 + 18.0;
    let w_loc = cw(app.st_entries.iter().map(|e| e.location.chars().count()).max().unwrap_or(10).max(11)).min(230.0);
    let w_name = cw(app.st_entries.iter().map(|e| e.name.chars().count().min(44)).max().unwrap_or(10).max(4)).min(340.0);
    let widths = [34.0, w_loc, w_name, 80.0];
    egui::ScrollArea::both()
        .id_salt("st_table")
        .max_height(ui.available_height())
        .auto_shrink([false, true])
        .show(ui, |ui| {
            let cell = |ui: &mut egui::Ui, w: f32, f: &mut dyn FnMut(&mut egui::Ui)| {
                ui.allocate_ui_with_layout(egui::vec2(w, 22.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                    ui.set_min_width(w);
                    f(ui)
                });
            };
            ui.horizontal(|ui| {
                for (h, w) in ["Actif", "Emplacement", "Nom", "Cible"].iter().zip(widths) {
                    cell(ui, w, &mut |ui| {
                        ui.label(RichText::new(*h).strong());
                    });
                }
                ui.label(RichText::new("Commande").strong());
            });
            let mut stripe = false;
            for g in &groups {
                ui.add_space(4.0);
                ui.label(RichText::new(&g.title).strong().color(Color32::from_rgb(120, 170, 230)));
                if let Some(n) = &g.note {
                    ui.label(RichText::new(n).weak().italics());
                } else if g.idx.is_empty() {
                    ui.label(RichText::new("   (aucune entrée)").weak());
                }
                for &i in &g.idx {
                    let e = &app.st_entries[i];
                    let sel = app.st_sel == Some(i);
                    let dim = |s: String| if e.enabled { RichText::new(s) } else { RichText::new(s).weak().italics() };
                    stripe = !stripe;
                    let bg = ui.painter().add(egui::Shape::Noop); // fond posé sous la ligne
                    let row = ui.horizontal(|ui| {
                        cell(ui, widths[0], &mut |ui| {
                            let mut on = e.enabled;
                            let r = ui.add_enabled(e.can_toggle() && !locked, egui::Checkbox::without_text(&mut on));
                            let r = match e.kind {
                                _ if locked => r.on_disabled_hover_text("capture en lecture seule"),
                                Kind::Winlogon => r.on_disabled_hover_text("Winlogon ne se désactive pas : on corrige la commande"),
                                Kind::LoadRun => r.on_disabled_hover_text("ne se désactive pas : vide la commande pour l'empêcher de se lancer"),
                                Kind::MsConfig => r.on_disabled_hover_text("mis de côté par msconfig : à réactiver depuis msconfig"),
                                _ => r,
                            };
                            if r.changed() {
                                todo = Some(Do::Toggle(i, on));
                            }
                        });
                        cell(ui, widths[1], &mut |ui| {
                            if ui.selectable_label(sel, dim(e.location.clone())).clicked() {
                                todo = Some(Do::Select(i));
                            }
                        });
                        cell(ui, widths[2], &mut |ui| {
                            if ui.selectable_label(sel, dim(short(&e.name, 44))).on_hover_text(&e.name).clicked() {
                                todo = Some(Do::Select(i));
                            }
                        });
                        cell(ui, widths[3], &mut |ui| {
                            let (t, c) = match e.target_ok {
                                Some(true) => ("✓", GREEN),
                                Some(false) => ("✗ absent", RED),
                                None => ("?", Color32::GRAY),
                            };
                            let r = ui.colored_label(c, t);
                            if let Some(tg) = &e.target {
                                r.on_hover_text(tg);
                            }
                        });
                        if ui.selectable_label(sel, dim(short(&e.command, 100))).on_hover_text(&e.command).clicked() {
                            todo = Some(Do::Select(i));
                        }
                    });
                    if stripe {
                        let r = row.response.rect.expand2(egui::vec2(2.0, 1.0));
                        ui.painter().set(bg, egui::Shape::rect_filled(r, 2.0, Color32::from_white_alpha(6)));
                    }
                }
            }
            ui.add_space(14.0); // la barre de défilement horizontale ne masque pas la dernière ligne
            if app.st_entries.is_empty() {
                ui.label("aucune entrée de démarrage trouvée");
            }
        });

    // ─── actions différées ───
    let Some(t) = todo else { return };
    let ent = |i: usize| app.st_entries.get(i).cloned();
    let res: Result<(), String> = match t {
        Do::Open(p) => {
            app.st_open(p);
            Ok(())
        }
        Do::Save => {
            app.ask_save(crate::Save::Startup);
            Ok(())
        }
        Do::Select(i) => {
            app.st_sel = Some(i);
            app.st_cmd = ent(i).map(|e| e.command).unwrap_or_default();
            app.st_del_armed = false;
            Ok(())
        }
        Do::Toggle(i, on) => {
            app.st_sel = Some(i);
            match (ent(i), app.st.as_mut()) {
                (Some(e), Some(st)) => st.set_enabled(&e, on),
                _ => Ok(()),
            }
        }
        Do::SetCmd(i) => match (ent(i), app.st.as_mut()) {
            (Some(e), Some(st)) => st.set_command(&e, &app.st_cmd.clone()),
            _ => Ok(()),
        },
        Do::Delete(i) => {
            app.st_del_armed = false;
            let r = match (ent(i), app.st.as_mut()) {
                (Some(e), Some(st)) => st.delete(&e),
                _ => Ok(()),
            };
            if r.is_ok() {
                app.st_sel = None;
            }
            r
        }
    };
    if let Err(e) = res {
        app.status = format!("démarrage : {e}");
    }
    app.st_refresh();
}

fn detail(app: &mut App, ui: &mut egui::Ui, i: usize, e: &Entry, todo: &mut Option<Do>) {
    ui.horizontal(|ui| {
        ui.heading(&e.name);
        if e.enabled {
            ui.colored_label(GREEN, "actif");
        } else {
            ui.colored_label(Color32::GRAY, "désactivé");
        }
    });
    ui.label(&e.location);
    if !e.how().is_empty() {
        let day = e.since.map(|t| format!(" · depuis le {}", day(t))).unwrap_or_default();
        ui.label(RichText::new(format!("{}{day}", e.how())).weak());
    }
    if let Some(t) = &e.target {
        let state = match e.target_ok {
            Some(true) => "présent sur le disque",
            Some(false) => "INTROUVABLE sur le disque",
            None => "non vérifiable (autre lecteur ou variable inconnue)",
        };
        ui.label(format!("cible : {t} — {state}"));
    }
    if let Place::Folder { file, .. } = &e.place {
        ui.label(RichText::new(format!("fichier : {}", capture::shown(file))).small());
    }
    if e.can_edit() && app.cap.is_none() {
        ui.add(egui::TextEdit::singleline(&mut app.st_cmd).desired_width(f32::INFINITY));
        ui.horizontal(|ui| {
            if ui
                .add_enabled(app.st_cmd != e.command, egui::Button::new("Appliquer la commande"))
                .clicked()
            {
                *todo = Some(Do::SetCmd(i));
            }
            if app.st_cmd != e.command && ui.button("Rétablir le texte").clicked() {
                app.st_cmd = e.command.clone();
            }
        });
        if matches!(e.name.to_lowercase().as_str(), "shell" | "userinit") && e.kind == Kind::Winlogon {
            ui.colored_label(
                ORANGE,
                "Shell / Userinit : une erreur ici empêche l'ouverture de session. Valeurs d'origine : \
                 « explorer.exe » et « C:\\Windows\\system32\\userinit.exe, ».",
            );
        }
    } else if !e.command.is_empty() {
        ui.label(RichText::new(&e.command).monospace());
    }
    if e.can_delete() && app.cap.is_none() {
        ui.horizontal(|ui| {
            if !app.st_del_armed {
                if ui.button("Supprimer l'entrée…").clicked() {
                    app.st_del_armed = true;
                }
            } else {
                if ui.button(RichText::new("Confirmer la suppression").color(RED)).clicked() {
                    *todo = Some(Do::Delete(i));
                }
                if ui.button("Annuler").clicked() {
                    app.st_del_armed = false;
                }
                ui.label(RichText::new("préférer « désactiver » : c'est réversible").weak());
            }
        });
    }
}

/// Date UTC, AAAA-MM-JJ.
fn day(secs: i64) -> String {
    regsnapdb::fmt_unix(secs).unwrap_or_default().chars().take(10).collect()
}

struct Group {
    title: String,
    note: Option<String>,
    idx: Vec<usize>,
}

/// Ligne « Compte : … » et répartition des entrées en groupes. Le compte suivi est celui
/// sélectionné dans l'onglet Comptes (les deux restent liés).
fn account_bar(app: &mut App, ui: &mut egui::Ui) -> Vec<Group> {
    let Some(st) = &app.st else { return Vec::new() };
    let in_slot = |s: usize| -> Vec<usize> {
        app.st_entries.iter().enumerate().filter(|(_, e)| e.slot == s && e.kind != Kind::ActiveSetup).map(|(i, _)| i).collect()
    };
    let label_of = |s: usize| st.slots[s].label.clone();
    // comptes proposés : ceux de la SAM, sinon les profils trouvés
    let sam_users: Vec<(u32, String)> = app.users.iter().map(|u| (u.rid, u.name.clone())).collect();
    let mut pick_all = false;
    let mut pick_rid: Option<u32> = None;
    let mut pick_slot: Option<usize> = None;
    let current = if app.st_all {
        "Tous les comptes".to_string()
    } else if !sam_users.is_empty() {
        app.sel_user
            .and_then(|r| sam_users.iter().find(|(x, _)| *x == r))
            .map(|(_, n)| n.clone())
            .unwrap_or_else(|| "Tous les comptes".into())
    } else {
        app.st_prof.map(label_of).unwrap_or_else(|| "Tous les comptes".into())
    };
    ui.horizontal(|ui| {
        ui.label("Compte :");
        egui::ComboBox::from_id_salt("st_compte").selected_text(&current).width(220.0).show_ui(ui, |ui| {
            if ui.selectable_label(current == "Tous les comptes", "Tous les comptes").clicked() {
                pick_all = true;
            }
            if sam_users.is_empty() {
                for (i, s) in st.slots.iter().enumerate().skip(1).filter(|(_, s)| !s.template) {
                    if ui.selectable_label(app.st_prof == Some(i) && !app.st_all, &s.label).clicked() {
                        pick_slot = Some(i);
                    }
                }
            } else {
                for (rid, name) in &sam_users {
                    let prof = st.slot_for_account(*rid, name);
                    let txt = match (prof, st.declared_profile(*rid)) {
                        (Some(_), _) => name.clone(),
                        (None, Some(_)) => format!("{name}  (profil absent du disque)"),
                        (None, None) => format!("{name}  (jamais connecté)"),
                    };
                    if ui.selectable_label(!app.st_all && app.sel_user == Some(*rid), txt).clicked() {
                        pick_rid = Some(*rid);
                    }
                }
            }
        });
        if !sam_users.is_empty() {
            ui.label(RichText::new("lié à la sélection de l'onglet Comptes").small().weak());
        } else {
            ui.label(RichText::new(if app.cap.is_some() { "choix par profil" } else { "SAM non chargée : choix par profil" }).small().weak());
        }
    });

    let mut groups = vec![Group {
        title: "Pour tous les utilisateurs (machine)".into(),
        note: None,
        idx: in_slot(0),
    }];
    let template = st.template_slot();
    let focus: Option<(String, Option<usize>, Option<u32>)> = if app.st_all {
        None
    } else if !sam_users.is_empty() {
        app.sel_user
            .and_then(|r| sam_users.iter().find(|(x, _)| *x == r))
            .map(|(r, n)| (n.clone(), st.slot_for_account(*r, n), Some(*r)))
    } else {
        app.st_prof.map(|s| (label_of(s), Some(s), None))
    };
    match focus {
        Some((name, Some(s), _)) => groups.push(Group {
            title: format!("Propre à {name} (profil {})", label_of(s)),
            note: None,
            idx: in_slot(s),
        }),
        Some((name, None, rid)) => {
            let declared = rid.and_then(|r| st.declared_profile(r)).map(str::to_string);
            let note = match (&declared, template) {
                (Some(p), _) => format!(
                    "   profil déclaré ({p}) mais son NTUSER.DAT est introuvable ici (copie incomplète ou profil supprimé)"
                ),
                (None, Some(_)) => "   aucun profil (compte jamais connecté) : à sa 1re connexion, il reçoit une copie du modèle Default ci-dessous".into(),
                (None, None) => "   aucun profil (compte jamais connecté) : seules les entrées machine le concernent".into(),
            };
            groups.push(Group { title: format!("Propre à {name}"), note: Some(note), idx: Vec::new() });
            if let (None, Some(t)) = (&declared, template) {
                groups.push(Group {
                    title: "Modèle Default (copié dans chaque nouveau profil)".into(),
                    note: None,
                    idx: in_slot(t),
                });
            }
        }
        None => {
            for (i, s) in st.slots.iter().enumerate().skip(1) {
                if s.template {
                    continue;
                }
                let who = app
                    .users
                    .iter()
                    .find(|u| st.slot_for_account(u.rid, &u.name) == Some(i))
                    .map(|u| format!("compte {}", u.name))
                    .unwrap_or_else(|| "compte inconnu de la SAM chargée".into());
                let who = if app.users.is_empty() { String::new() } else { format!(" ({who})") };
                groups.push(Group { title: format!("Profil {}{who}", s.label), note: None, idx: in_slot(i) });
            }
            if let Some(t) = template {
                groups.push(Group {
                    title: "Modèle Default (copié dans chaque nouveau profil)".into(),
                    note: None,
                    idx: in_slot(t),
                });
            }
        }
    }
    let once: Vec<usize> = app.st_entries.iter().enumerate().filter(|(_, e)| e.kind == Kind::ActiveSetup).map(|(i, _)| i).collect();
    if !once.is_empty() {
        groups.push(Group { title: "Active Setup : lancé une seule fois par compte, à sa première ouverture de session".into(), note: None, idx: once });
    }
    if pick_all {
        app.st_all = true;
    }
    if let Some(r) = pick_rid {
        app.st_all = false;
        app.sel_user = Some(r);
    }
    if let Some(sl) = pick_slot {
        app.st_all = false;
        app.st_prof = Some(sl);
    }
    groups
}

/// Encart dans l'onglet Comptes : profil du compte sélectionné et ses entrées de démarrage.
pub(crate) fn account_summary(app: &mut App, ui: &mut egui::Ui) {
    let (Some(st), Some(rid)) = (&app.st, app.sel_user) else { return };
    let Some(u) = app.users.iter().find(|u| u.rid == rid) else { return };
    let count = |s: usize| {
        let v: Vec<_> = app.st_entries.iter().filter(|e| e.slot == s && e.kind != Kind::ActiveSetup).collect();
        (v.iter().filter(|e| e.enabled).count(), v.len())
    };
    ui.separator();
    ui.label(RichText::new("Démarrage").strong());
    let (m_on, m_all) = count(0);
    match st.slot_for_account(u.rid, &u.name) {
        Some(s) => {
            let (on, all) = count(s);
            let prof = st.slots[s].profile.as_ref().map(|p| capture::shown(p)).unwrap_or_default();
            ui.label(format!("profil : {prof}"));
            ui.label(format!("{on} entrée(s) active(s) sur {all} propre(s) à ce compte · {m_on}/{m_all} pour tous (machine)"));
        }
        None if st.declared_profile(u.rid).is_some() => {
            ui.label(format!(
                "profil déclaré : {} — NTUSER.DAT introuvable sur ce disque",
                st.declared_profile(u.rid).unwrap_or("")
            ));
            ui.label(format!("{m_on}/{m_all} entrée(s) machine le concernent"));
        }
        None => {
            ui.label("aucun profil : compte jamais connecté");
            ui.label(format!("{m_on}/{m_all} entrée(s) machine le concernent{}",
                if st.template_slot().is_some() { " · à sa 1re connexion il héritera du modèle Default" } else { "" }));
        }
    }
    if ui.button("Voir son démarrage").clicked() {
        app.st_all = false;
        app.view = crate::View::Demarrage;
    }
}
