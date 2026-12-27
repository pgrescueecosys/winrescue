//! Capture regsnap (`.db`) ouverte à la place d'un Windows. On peut y travailler : la base n'est
//! jamais modifiée, les changements restent en mémoire et partent en fichier `.reg` (voir `export`).
//! Ses ruches sont reconstruites en mémoire et portent un « chemin » qui commence par `\0`,
//! qu'aucun système de fichiers n'accepte : elles ne peuvent pas être enregistrées par erreur.

use crate::{App, View};
use hive::{Hive, startup::Startup};
use regsnapdb::Store;
use std::path::{Path, PathBuf};

pub(crate) const LOCKED: &str = "la capture elle-même n'est jamais modifiée : exporte tes changements en .reg";

pub(crate) struct Cap {
    db: PathBuf,
    /// Captures de la base : numéro, description.
    pub(crate) shots: Vec<(i64, String)>,
    pub(crate) shot: i64,
    /// Faite pour être partagée : au moins les mots de passe laissés de côté.
    pub(crate) shared: bool,
}

impl Cap {
    /// Capture examinée, telle que décrite dans sa base.
    pub(crate) fn label(&self) -> String {
        self.shots.iter().find(|s| s.0 == self.shot).map(|s| s.1.clone()).unwrap_or_default()
    }

    fn read(&self, name: &str) -> Result<Hive, String> {
        Store::open_read(&self.db)
            .and_then(|db| db.hive(self.shot, name))
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("pas de ruche {name} dans cette capture"))
    }
}

/// Chemin affichable, sans le `\0` des profils d'une capture.
pub(crate) fn shown(p: &Path) -> String {
    let s = p.display().to_string();
    match s.strip_prefix('\0') {
        Some(r) => r.trim_start_matches(['/', '\\']).replace('/', "\\"),
        None => s,
    }
}

/// Lecture qui peut prendre quelques secondes.
pub(crate) enum Wait {
    Shot(PathBuf, Option<i64>),
    Hive(String),
    /// Calcul du `.reg`.
    Export,
    /// Recherche des clés de produit.
    Keys,
}

impl App {
    /// Lit ce qui est demandé, une fois le témoin à l'écran.
    pub(crate) fn poll_wait(&mut self, ctx: &eframe::egui::Context) {
        match &mut self.wait {
            Some((n, _)) if *n > 0 => {
                *n -= 1;
                ctx.request_repaint();
            }
            Some(_) => {
                match self.wait.take() {
                    Some((_, Wait::Shot(p, id))) => self.cap_open(&p, id),
                    Some((_, Wait::Hive(p))) => {
                        self.path = p;
                        self.load();
                    }
                    Some((_, Wait::Export)) => self.prepare_export(),
                    Some((_, Wait::Keys)) => self.read_keys(),
                    None => {}
                }
                ctx.request_repaint();
            }
            None => {}
        }
    }

    /// La ruche des onglets Comptes, Registre et Modifs vient-elle d'une capture ?
    pub(crate) fn locked(&self) -> bool {
        self.path.starts_with('\0')
    }

    /// Ruche de capture que Windows interdit de toute façon à un `.reg` : lecture seule.
    pub(crate) fn frozen(&self) -> bool {
        self.locked() && regsnapdb::share::SECRET_HIVES.iter().any(|s| self.path[1..].eq_ignore_ascii_case(s))
    }

    /// Lit une ruche, du disque ou de la capture ouverte.
    pub(crate) fn read_at(&self, path: &str) -> Result<Hive, String> {
        match (path.strip_prefix('\0'), &self.cap) {
            (Some(name), Some(c)) => c.read(name),
            _ => Hive::load(path).map_err(|e| e.to_string()),
        }
    }

    /// Changements d'une capture ni exportés ni annulés : on ne les perd pas sans prévenir.
    pub(crate) fn cap_busy(&mut self) -> bool {
        let busy = self.cap.is_some() && !self.exported && self.pending();
        if busy {
            self.status = "cette capture a des changements : exporte-les en .reg, ou « Tout abandonner »".into();
        }
        busy
    }

    /// Ouvre la capture `shot` de cette base, ou la dernière.
    pub(crate) fn cap_open(&mut self, db: &Path, shot: Option<i64>) {
        if self.cap_busy() {
            return;
        }
        if self.cap.is_none() && (self.dirty || self.st.as_ref().is_some_and(|s| s.dirty_count() > 0)) {
            self.status = "des modifications ne sont pas enregistrées : enregistre-les ou recharge d'abord".into();
            return;
        }
        if let Err(e) = self.try_cap(db, shot) {
            self.status = format!("capture : {e}");
        }
    }

    fn try_cap(&mut self, p: &Path, shot: Option<i64>) -> Result<(), String> {
        let e = |e: Box<dyn std::error::Error>| e.to_string();
        let db = Store::open_read(p).map_err(e)?;
        let list = db.list().map_err(e)?;
        let file = p.file_name().unwrap_or_default().to_string_lossy();
        let info = match shot {
            Some(n) => list.iter().find(|i| i.id == n),
            None => list.last(),
        }
        .ok_or("aucune capture dans cette base")?;
        let users = || info.hives.iter().filter_map(|n| n.strip_prefix("NTUSER:").map(|u| (u.to_string(), n)));
        let soft = db.hive(info.id, "SOFTWARE").map_err(e)?;
        let mut profiles = Vec::new();
        for (u, n) in users() {
            if let Some(h) = db.hive(info.id, n).map_err(e)? {
                profiles.push((u, h));
            }
        }
        let texts = db.text_files(info.id).map_err(e)?.unwrap_or_default();
        let st = soft.map(|s| {
            let mut st = Startup::from_hives(p.to_path_buf(), s, profiles);
            st.set_folder_files(&texts);
            st
        });
        let keep = db.shared(info.id).map_err(e)?;

        // tout est lu : on remplace ce qui était ouvert
        self.win_hives = info
            .hives
            .iter()
            .map(|n| (n.replace("NTUSER:", "NTUSER · ").replace("USRCLASS:", "UsrClass · "), PathBuf::from(format!("\0{n}"))))
            .collect();
        // les grandes d'abord, comme pour un Windows
        self.win_hives.sort_by_key(|(n, _)| ["SAM", "SYSTEM", "SOFTWARE", "SECURITY", "DEFAULT"].iter().position(|x| x == n).unwrap_or(9));
        self.win_path = p.display().to_string();
        self.cap = Some(Cap {
            db: p.to_path_buf(),
            shots: list.iter().map(|i| (i.id, format!("{} · {}", i.machine, i.describe(&file)))).collect(),
            shot: info.id,
            shared: keep.is_some(),
        });
        self.kept.clear();
        self.loaded.clear();
        (self.modified, self.dirty, self.exported) = (false, false, false);
        self.keys = Default::default();
        self.users.clear();
        self.sel_user = None;
        self.sam_prompt = false;
        self.st_reset(st);
        let first = ["SAM", "SOFTWARE"].into_iter().find(|n| self.win_hives.iter().any(|(x, _)| x == n));
        let first = first.map(String::from).or_else(|| self.win_hives.first().and_then(|(_, p)| p.to_str()?.strip_prefix('\0').map(String::from)));
        if let Some(n) = &first {
            self.path = format!("\0{n}");
            self.load();
            if n != "SAM" && self.view == View::Comptes {
                self.view = View::Registre;
            }
            self.prev_view = View::Comptes; // l'onglet affiché rechargera sa ruche s'il en veut une autre
        }
        let what = keep.map_or("capture".into(), |k| format!("capture à partager ({})", k.without()));
        self.status = format!("{what} · {}", self.hive_label());
        Ok(())
    }

    /// Ligne « Capture : » sous celle du Windows ; renvoie la capture choisie.
    pub(crate) fn cap_bar(&mut self, ui: &mut eframe::egui::Ui) -> Option<(PathBuf, i64)> {
        let (pending, mut export, mut drop) = (self.pending(), false, false);
        let c = self.cap.as_ref()?;
        let mut pick = None;
        ui.horizontal(|ui| {
            ui.label("Capture :");
            let cur = c.shots.iter().find(|s| s.0 == c.shot).map(|s| s.1.as_str()).unwrap_or_default();
            eframe::egui::ComboBox::from_id_salt("shots").selected_text(cur).width(600.0).show_ui(ui, |ui| {
                for (id, label) in &c.shots {
                    if ui.selectable_label(*id == c.shot, label).clicked() && *id != c.shot {
                        pick = Some((c.db.clone(), *id));
                    }
                }
            });
            if !pending {
                ui.colored_label(eframe::egui::Color32::from_rgb(120, 170, 230), "🔒 base jamais modifiée").on_hover_text(LOCKED);
                return;
            }
            export = ui.button("Exporter en .reg…").on_hover_text("montre d'abord ce qu'il y aura dedans").clicked();
            drop = ui.button("Tout abandonner").on_hover_text("oublie tous les changements et relit la capture").clicked();
        });
        if export {
            self.wait = Some((2, Wait::Export));
        } else if drop {
            let at = (c.db.clone(), c.shot);
            self.exported = true;
            pick = Some(at);
        }
        pick
    }
}
