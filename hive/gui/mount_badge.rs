// Partagé par hivedit, offdiag-gui et regsnap-gui (inclus par #[path]) : `hive` n'a pas de dépendance
// graphique.

use eframe::egui::{self, Color32};

pub enum Want {
    Ro,
    Force,
}

pub const FORCE_HINT: &str = "pour un Windows qui ne démarre plus : le pilote rejoue le journal du disque, puis écrit malgré l'avertissement. Fais d'abord une image du disque si son contenu compte";

/// État du montage à côté du nom du PC. Rend ce que l'on demande.
/// `busy` : bascule en cours, vers l'écriture (`true`) ou la lecture seule.
/// `refused` : le pilote vient de refuser l'écriture, forcer est proposé.
pub fn badge(ui: &mut egui::Ui, ro: bool, busy: Option<bool>, refused: bool) -> Option<Want> {
    if let Some(rw) = busy {
        ui.add(egui::Spinner::new());
        ui.label(if rw { "passage du disque en écriture…" } else { "retour en lecture seule…" });
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(80));
        return None;
    }
    if ro {
        ui.weak("disque en lecture seule").on_hover_text("rien ne peut être modifié sur ce disque ; il ne passe en écriture que pour une opération que tu demandes");
        if refused && ui.button("Forcer l'écriture").on_hover_text(FORCE_HINT).clicked() {
            return Some(Want::Force);
        }
        return None;
    }
    ui.colored_label(Color32::from_rgb(220, 150, 0), "⚠ disque en écriture")
        .on_hover_text("le pilote NTFS peut modifier ce disque même à la simple lecture");
    let ask = ui.button("Passer en lecture seule").on_hover_text("démonte le disque puis le remonte ; ferme d'abord les fenêtres ouvertes dessus").clicked();
    ask.then_some(Want::Ro)
}
