//! Onglet « Clés » : clés de produit Windows et Office (logique dans `hive::keys`).

use crate::{App, startup_ui::ORANGE};
use eframe::egui::{self, RichText};
use hive::keys::{self, ProductKey};

#[derive(Default)]
pub(crate) struct Keys {
    /// `None` : pas encore cherchées pour ce Windows.
    pub(crate) found: Option<Vec<ProductKey>>,
    firmware: Option<Result<String, String>>,
}

impl App {
    /// Cherche les clés du Windows ou de la capture ouverte.
    pub(crate) fn read_keys(&mut self) {
        let sys = self.win_hives.iter().find(|(n, _)| n == "SYSTEM").and_then(|(_, p)| self.read_at(&p.display().to_string()).ok());
        let soft = self.st.as_ref().map(|s| &s.slots[0].hive);
        self.keys = Keys { found: Some(keys::find(soft, sys.as_ref())), firmware: keys::firmware() };
    }
}

pub(crate) fn view(app: &mut App, ui: &mut egui::Ui) {
    ui.heading("Clés de produit");
    if app.st.is_none() {
        ui.label("Ouvre un Windows ou une capture (ligne du haut).");
        return;
    }
    let Some(found) = &app.keys.found else {
        ui.label("recherche…");
        return;
    };
    let mut copied = None;
    egui::ScrollArea::vertical().id_salt("cles").auto_shrink([false, false]).show(ui, |ui| {
        if found.is_empty() {
            ui.label("Aucune clé dans ce registre.");
        }
        let mut line = |ui: &mut egui::Ui, title: &str, k: &str, sub: &str, note: Option<&str>| {
            ui.add_space(8.0);
            ui.label(RichText::new(title).strong());
            ui.horizontal(|ui| {
                ui.add(egui::Label::new(RichText::new(k).monospace().size(16.0)).selectable(true));
                if ui.button("Copier").clicked() {
                    copied = Some(k.to_string());
                }
            });
            ui.weak(sub);
            if let Some(n) = note {
                ui.add(egui::Label::new(RichText::new(n).color(ORANGE)).wrap());
            }
        };
        for k in found {
            let sub = if k.channel.is_empty() { k.place.clone() } else { format!("canal {} · {}", k.channel, k.place) };
            line(ui, &k.product, &k.key, &sub, k.note());
        }
        match &app.keys.firmware {
            Some(Ok(k)) => line(ui, "Carte mère de CE PC", k, "celui où tourne hivedit, pas forcément celui du disque examiné", None),
            Some(Err(cmd)) => {
                ui.add_space(8.0);
                ui.label(RichText::new("Carte mère de CE PC").strong());
                ui.label("Une clé Windows y est gravée. Il faut être administrateur pour la lire, dans un terminal :");
                ui.add(egui::Label::new(RichText::new(cmd).monospace()).selectable(true));
            }
            None => {}
        }
        ui.add_space(12.0);
        ui.separator();
        ui.add(egui::Label::new(RichText::new("Utile surtout pour Windows 7 et 8, et Office 2010 ou plus ancien. Depuis Windows 10, la licence est le plus souvent numérique : Windows se réactive seul sur la même carte mère. Depuis Office 2013, le registre ne garde plus la clé entière.").weak()).wrap());
    });
    if let Some(k) = copied {
        ui.ctx().copy_text(k);
        app.status = "clé copiée".into();
    }
}
