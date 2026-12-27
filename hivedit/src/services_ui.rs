//! Onglet « Services » : services et pilotes de la ruche SYSTEM, et leur type de démarrage
//! (logique dans `hive::services`). Travaille sur la ruche ouverte : annulation, Modifs et
//! sauvegarde sont celles de l'onglet Registre.

use crate::{App, startup_ui::{GREEN, ORANGE, RED, short}};
use eframe::egui::{self, Color32, RichText};
use hive::services::{self, Service, start_label};
use std::collections::{HashMap, HashSet};

const BLUE: Color32 = Color32::from_rgb(120, 170, 230);

#[derive(Default)]
pub(crate) struct Services {
    list: Vec<Service>,
    /// Type de démarrage à l'ouverture de la ruche.
    orig: HashMap<String, (Option<u32>, bool)>,
    ccs: String,
    sel: Option<String>,
    filter: String,
    drivers: bool,
    folded: HashSet<&'static str>,
    /// Changement risqué en attente d'un second clic.
    armed: Option<(String, u32, bool)>,
    /// La ruche a changé : liste à refaire.
    pub(crate) stale: bool,
}

impl Services {
    pub(crate) fn reset(&mut self) {
        let keep = (std::mem::take(&mut self.filter), self.drivers, std::mem::take(&mut self.folded));
        *self = Services { filter: keep.0, drivers: keep.1, folded: keep.2, stale: true, ..Default::default() };
    }
}

/// Groupe d'affichage : ce qui vient d'ailleurs que Windows d'abord.
/// `start` : à l'ouverture de la ruche, pour qu'un service modifié ne change pas de place.
fn group(s: &Service, start: Option<u32>) -> usize {
    match s {
        _ if start == Some(4) => 3,
        s if !s.windows => 0,
        _ if start.is_some_and(|n| n <= 2) => 1,
        _ => 2,
    }
}

const GROUPS: [(&str, &str); 4] = [
    ("Programmes hors du dossier Windows", "installés après coup pour la plupart ; Defender et Edge y sont aussi"),
    ("Windows : lancés au démarrage", "le fichier est dans le dossier de Windows"),
    ("Windows : à la demande", "lancés seulement quand on en a besoin"),
    ("Désactivés", "ne se lancent pas"),
];

pub(crate) fn view(app: &mut App, ui: &mut egui::Ui) {
    let frozen = app.frozen();
    let Some(h) = app.hive.as_ref().filter(|h| h.resolve(&["Select"]).is_ok()) else {
        ui.label(if app.wait.is_some() { "Lecture de la ruche SYSTEM…" } else { "Ouvre un Windows, une capture, ou la ruche SYSTEM (ligne du haut)." });
        return;
    };
    let sv = &mut app.services;
    if sv.stale {
        sv.ccs = hive::regfile::current_set(h);
        let vol = app.st.as_ref().filter(|_| app.cap.is_none()).and_then(|s| s.vol.as_deref());
        sv.list = services::scan(h, &sv.ccs, vol);
        if sv.orig.is_empty() {
            // la ruche telle qu'ouverte, pas telle que déjà modifiée
            let old = app.pristine.as_ref().filter(|_| app.modified).and_then(|p| hive::Hive::from_bytes(p.clone()).ok());
            let from = old.map(|o| services::scan(&o, &sv.ccs, None));
            sv.orig = from.as_ref().unwrap_or(&sv.list).iter().map(|s| (s.name.clone(), (s.start, s.delayed))).collect();
        }
        sv.stale = false;
    }
    let mut set: Option<(String, u32, bool)> = None;
    let mut sel = sv.sel.clone();
    ui.horizontal(|ui| {
        ui.label("Filtre :");
        ui.add(egui::TextEdit::singleline(&mut sv.filter).desired_width(260.0).hint_text("nom, fichier, compte…"));
        if ui.button("x").clicked() {
            sv.filter.clear();
        }
        let n = sv.list.iter().filter(|s| s.driver).count();
        ui.checkbox(&mut sv.drivers, format!("pilotes aussi ({n})"));
        ui.weak(format!("{} · {} services", sv.ccs, sv.list.len() - n));
    });
    let changed = |s: &Service| sv.orig.get(&s.name).is_some_and(|o| *o != (s.start, s.delayed));
    let current = sv.sel.as_ref().and_then(|n| sv.list.iter().find(|s| s.name == *n));
    let panel = egui::Panel::bottom("sv_detail").resizable(current.is_some()).min_size(if current.is_some() { 170.0 } else { 26.0 });
    panel.show(ui, |ui| {
        let Some(s) = current else {
            ui.weak("Choisis un service pour le détail et son type de démarrage. Rien n'est supprimé ici : désactiver suffit, et se défait.");
            return;
        };
        egui::ScrollArea::vertical().id_salt("sv_detail_sc").auto_shrink([false, false]).show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.heading(&s.name);
                ui.label(if s.driver { "pilote" } else { "service" });
                if !s.display.is_empty() {
                    ui.weak(&s.display);
                }
            });
            if !frozen {
                ui.horizontal_wrapped(|ui| {
                    ui.label("Démarrage :");
                    let mut opts: Vec<(u32, bool)> = vec![(2, false), (3, false), (4, false)];
                    if s.driver {
                        opts.splice(0..0, [(0, false), (1, false)]);
                    } else {
                        opts.insert(1, (2, true));
                    }
                    for (n, d) in opts {
                        let on = s.start == Some(n) && (n != 2 || s.delayed == d);
                        if ui.selectable_label(on, start_label(Some(n), d)).clicked() && !on {
                            set = Some((s.name.clone(), n, d));
                        }
                    }
                    if let Some((o, d)) = sv.orig.get(&s.name).filter(|_| changed(s)) {
                        ui.colored_label(ORANGE, format!("à l'ouverture : {}", start_label(*o, *d)));
                    }
                });
            }
            if let Some((n, start, d)) = sv.armed.clone().filter(|a| a.0 == s.name) {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(RED, s.risk().unwrap_or_default());
                    if ui.button(RichText::new(format!("Mettre quand même sur « {} »", start_label(Some(start), d))).color(RED)).clicked() {
                        set = Some((n, start, d));
                    }
                });
            } else if let Some(r) = s.risk() {
                ui.colored_label(ORANGE, r);
            }
            egui::Grid::new(("sv", &s.name)).num_columns(2).spacing([12.0, 3.0]).show(ui, |ui| {
                let on = match s.target_ok {
                    Some(true) => " · présent",
                    Some(false) => " · ABSENT du disque",
                    None => "",
                };
                let rows = [
                    ("Fichier", format!("{}{on}", s.target)),
                    ("Commande", if s.image == s.target { String::new() } else { s.image.clone() }),
                    ("Compte", s.account.clone()),
                    ("Dépend de", s.depends.join(", ")),
                    ("Description", s.description.clone()),
                ];
                for (k, v) in rows.iter().filter(|r| !r.1.is_empty()) {
                    ui.weak(*k);
                    ui.add(egui::Label::new(v).wrap().selectable(true));
                    ui.end_row();
                }
            });
        });
    });
    let f = sv.filter.trim().to_lowercase();
    let hit = |s: &Service| (sv.drivers || !s.driver) && (f.is_empty() || [&s.name, &s.display, &s.target, &s.image, &s.account].iter().any(|x| x.to_lowercase().contains(&f)));
    enum Row<'a> {
        Head(usize, usize),
        Line(&'a Service),
    }
    let mut rows = Vec::new();
    for g in 0..GROUPS.len() {
        let its: Vec<&Service> = sv.list.iter().filter(|s| group(s, sv.orig.get(&s.name).map_or(s.start, |o| o.0)) == g && hit(s)).collect();
        if its.is_empty() {
            continue;
        }
        rows.push(Row::Head(g, its.len()));
        if !sv.folded.contains(GROUPS[g].0) {
            rows.extend(its.into_iter().map(Row::Line));
        }
    }
    let mut fold = None;
    let row_h = ui.spacing().interact_size.y;
    egui::ScrollArea::vertical().id_salt("sv_list").auto_shrink([false, false]).show_rows(ui, row_h, rows.len(), |ui, range| {
        for r in &rows[range] {
            match r {
                Row::Head(g, n) => {
                    ui.horizontal(|ui| {
                        let (t, hint) = GROUPS[*g];
                        let mut c = ui.small_button(if sv.folded.contains(t) { "[+]" } else { "[-]" }).clicked();
                        c |= ui.add(egui::Label::new(RichText::new(format!("{t} ({n})")).strong().color(BLUE)).sense(egui::Sense::click())).on_hover_text(hint).clicked();
                        if c {
                            fold = Some(t);
                        }
                    });
                }
                Row::Line(s) => {
                    ui.horizontal(|ui| {
                        let cell = |ui: &mut egui::Ui, w: f32, t: RichText| {
                            ui.allocate_ui_with_layout(egui::vec2(w, row_h), egui::Layout::left_to_right(egui::Align::Center), |ui| {
                                ui.set_min_width(w);
                                ui.add(egui::Label::new(t).truncate().sense(egui::Sense::click())).clicked()
                            })
                            .inner
                        };
                        let on = sv.sel.as_deref() == Some(s.name.as_str());
                        let mut hit = ui.add_sized([20.0, row_h], egui::Button::selectable(on, if on { ">" } else { " " })).clicked();
                        let c = if changed(s) { ORANGE } else { ui.visuals().text_color() };
                        hit |= cell(ui, 110.0, RichText::new(start_label(s.start, s.delayed)).color(c));
                        let name = RichText::new(&s.name).color(c);
                        hit |= cell(ui, 230.0, if on { name.strong() } else { name });
                        let (m, mc) = match s.target_ok {
                            Some(true) => ("✓", GREEN),
                            Some(false) => ("✗", RED),
                            None => ("?", Color32::GRAY),
                        };
                        hit |= cell(ui, 16.0, RichText::new(m).color(mc));
                        hit |= ui.add(egui::Label::new(RichText::new(short(&s.target, 200)).weak()).truncate().sense(egui::Sense::click())).on_hover_text(if s.display.is_empty() { &s.image } else { &s.display }).clicked();
                        if hit {
                            sel = Some(s.name.clone());
                        }
                    });
                }
            }
        }
    });
    if let Some(t) = fold {
        if !sv.folded.remove(t) {
            sv.folded.insert(t);
        }
    }
    if sel != sv.sel {
        (sv.sel, sv.armed) = (sel, None);
    }
    if let Some((name, start, delayed)) = set {
        let risky = start > 2 && sv.list.iter().any(|s| s.name == name && s.risk().is_some());
        let ask = Some((name.clone(), start, delayed));
        if risky && sv.armed != ask {
            sv.armed = ask;
            return;
        }
        sv.armed = None;
        let ccs = sv.ccs.clone();
        app.push_undo();
        let r = app.hive.as_mut().map(|h| services::set_start(h, &ccs, &name, start, delayed));
        match r {
            Some(Ok(())) => {
                app.changed();
                app.status = format!("{name} : {} — {}", start_label(Some(start), delayed), app.unsaved());
            }
            Some(Err(e)) => {
                app.undo_stack.pop();
                app.status = format!("{name} : {e}");
            }
            None => {}
        }
    }
}
