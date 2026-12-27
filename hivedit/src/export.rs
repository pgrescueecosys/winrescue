//! Export des modifications en fichier `.reg`, à importer dans le Windows en marche
//! (logique dans `hive::regfile`). Un second fichier remet ce qu'il y avait avant.

use crate::{App, startup_ui::{ORANGE, RED}};
use eframe::egui::{self, RichText};
use hive::regfile::{self, Account, Op, Ops};
use hive::Hive;

/// Ruche de capture modifiée puis quittée : telle qu'ouverte, et telle que laissée.
pub(crate) struct Kept {
    pub(crate) pristine: Vec<u8>,
    pub(crate) hive: Hive,
}

/// Modifications d'une ruche, dans les deux sens.
struct Part {
    /// « SOFTWARE », « NTUSER:bob »…
    hive: String,
    sid: Option<String>,
    ccs: String,
    go: Ops,
    back: Ops,
    lines: Vec<(String, String)>,
}

pub(crate) struct Export {
    parts: Vec<Part>,
    /// Ce qui ne peut pas aller dans un `.reg`.
    left: Vec<String>,
    /// Comptes en HKEY_CURRENT_USER plutôt que par leur identifiant.
    current: bool,
    name: String,
    source: String,
}

/// « NTUSER · bob » → « NTUSER:bob ».
fn plain(label: &str) -> String {
    label.replace("NTUSER · ", "NTUSER:").replace("UsrClass · ", "USRCLASS:")
}

impl Part {
    fn who(&self, current: bool) -> Account<'_> {
        match &self.sid {
            Some(s) if !current => Account::Sid(s),
            _ => Account::Current,
        }
    }
    fn user(&self) -> bool {
        self.hive.to_uppercase().starts_with("NTUSER") || self.hive.to_uppercase().starts_with("USRCLASS")
    }
    fn place(&self, ops: &Ops, current: bool) -> Ops {
        ops.iter().filter_map(|(p, o)| Some((regfile::live(&self.hive, p, &self.ccs, self.who(current)).ok()?, o.clone()))).collect()
    }
}

impl Export {
    /// Fichiers à écrire : (aller, retour).
    fn files(&self) -> (Vec<u8>, Vec<u8>) {
        let all = |f: &dyn Fn(&Part) -> &Ops| self.parts.iter().flat_map(|p| p.place(f(p), self.current)).collect::<Ops>();
        let users: Vec<&str> = self.parts.iter().filter(|p| p.user()).map(|p| p.hive.split_once(':').map_or("ce compte", |x| x.1)).collect();
        let mut notes = vec![format!("hivedit, préparé pour {}", self.source)];
        if !users.is_empty() {
            notes.push(if self.current { format!("à importer depuis la session de {}", users.join(", ")) } else { format!("session ouverte nécessaire : {}", users.join(", ")) });
        }
        let mut back = vec![format!("ANNULATION : remet ce qu'il y avait dans {}", self.source)];
        back.extend(notes.iter().skip(1).cloned());
        (regfile::render(&all(&|p| &p.go), &notes), regfile::render(&all(&|p| &p.back), &back))
    }
}

impl App {
    /// Des modifications attendent-elles d'être enregistrées ou exportées ?
    pub(crate) fn pending(&self) -> bool {
        self.modified || !self.kept.is_empty() || self.st.as_ref().is_some_and(|s| s.dirty_count() > 0)
    }

    /// À appeler après toute modification en mémoire de la ruche ouverte.
    pub(crate) fn changed(&mut self) {
        (self.dirty, self.modified, self.exported, self.services.stale) = (true, true, false, true);
        self.tree.cache.clear();
        self.diff_entries.clear();
    }

    /// Ce qu'il reste à faire après une modification.
    pub(crate) fn unsaved(&self) -> &'static str {
        if self.locked() { "à exporter en .reg" } else { "NON sauvegardé" }
    }

    /// Met de côté la ruche de capture qu'on quitte, si elle est modifiée.
    pub(crate) fn keep(&mut self) {
        if !self.loaded.starts_with('\0') {
            return;
        }
        self.recompute_modified();
        if let (true, Some(hive), Some(pristine)) = (self.modified, self.hive.take(), self.pristine.take()) {
            self.kept.insert(self.loaded.clone(), Kept { pristine, hive });
        }
    }

    /// Compare toutes les ruches modifiées à leur état d'origine.
    pub(crate) fn prepare_export(&mut self) {
        let sids: Vec<(String, String)> = self.st.iter().flat_map(|s| &s.slots).filter_map(|s| Some((s.label.to_lowercase(), s.sid.clone()?))).collect();
        let mut parts = Vec::new();
        let mut left = Vec::new();
        let mut add = |left: &mut Vec<String>, hive: String, old: &Hive, new: &Hive| {
            let go = regfile::ops(old, new);
            if go.is_empty() {
                return;
            }
            let ccs = regfile::current_set(old);
            if let Err(e) = regfile::live(&hive, "", &ccs, Account::Current) {
                left.push(format!("{hive} : {e}"));
                return;
            }
            let user = hive.split_once(':').map(|x| x.1.to_lowercase());
            let sid = user.and_then(|u| sids.iter().find(|s| s.0 == u).map(|s| s.1.clone()));
            let lines = regfile::explain(&go, old);
            parts.push(Part { back: regfile::ops(new, old), sid, ccs, go, lines, hive });
        };
        if let (true, Some(h), Some(p)) = (self.modified, &self.hive, &self.pristine) {
            if let Ok(old) = Hive::from_bytes(p.clone()) {
                add(&mut left, plain(&self.hive_label()), &old, h);
            }
        }
        for (path, k) in &self.kept {
            if let Ok(old) = Hive::from_bytes(k.pristine.clone()) {
                add(&mut left, plain(path.trim_start_matches('\0')), &old, &k.hive);
            }
        }
        if let Some(st) = &self.st {
            for (i, s) in st.slots.iter().enumerate().filter(|(_, s)| s.dirty) {
                let name = if i == 0 { "SOFTWARE".to_string() } else { format!("NTUSER:{}", s.label) };
                let path = if self.cap.is_some() { format!("\0{name}") } else { s.path.display().to_string() };
                match self.read_at(&path) {
                    Ok(old) => add(&mut left, name, &old, &s.hive),
                    Err(e) => left.push(format!("{name} : {e}")),
                }
            }
            left.extend(st.moves.iter().map(|(f, _)| format!("dossier Démarrage : {} est un fichier, pas du registre. À déplacer à la main", crate::capture::shown(f))));
        }
        if parts.is_empty() && left.is_empty() {
            self.status = "rien à exporter : aucune modification".into();
            return;
        }
        parts.sort_by(|a, b| a.hive.cmp(&b.hive));
        let source = match &self.cap {
            Some(c) => c.label(),
            None => crate::capture::shown(std::path::Path::new(if self.win_path.is_empty() { &self.path } else { &self.win_path })),
        };
        let name = source.split(" · ").next().unwrap_or("hivedit").chars().map(|c| if c.is_alphanumeric() || c == '-' { c } else { '_' }).collect::<String>();
        self.export = Some(Export { parts, left, current: false, name: name.trim_matches('_').to_string(), source });
    }

    /// Fenêtre de contrôle avant écriture.
    pub(crate) fn export_window(&mut self, ctx: &egui::Context) {
        let Some(x) = &mut self.export else { return };
        let (mut close, mut write) = (false, false);
        let m = egui::Modal::new(egui::Id::unique("export")).show(ctx, |ui| {
            ui.set_width(820.0);
            let n: usize = x.parts.iter().map(|p| p.lines.len()).sum();
            ui.heading(format!("Exporter {n} modification(s) en .reg"));
            ui.weak(format!("d'après {}", x.source));
            ui.add_space(6.0);
            egui::ScrollArea::vertical().max_height(300.0).auto_shrink([false, true]).show(ui, |ui| {
                for p in &x.parts {
                    let mut last = "";
                    for (k, t) in &p.lines {
                        if k != last {
                            ui.add(egui::Label::new(RichText::new(regfile::live(&p.hive, k, &p.ccs, p.who(x.current)).unwrap_or_default()).weak()).wrap());
                            last = k;
                        }
                        ui.indent((&p.hive, k, t), |ui| ui.add(egui::Label::new(t).wrap()));
                    }
                }
                for l in &x.left {
                    ui.add(egui::Label::new(RichText::new(format!("Pas dans le .reg : {l}")).color(RED)).wrap());
                }
            });
            ui.add_space(6.0);
            if x.parts.iter().any(|p| p.user()) {
                ui.checkbox(&mut x.current, "réglages de compte dans HKEY_CURRENT_USER").on_hover_text("s'applique à la personne qui importe le fichier : à cocher si elle le fait elle-même, ou pour un autre PC que celui de la capture");
                ui.weak(if x.current { "À importer depuis la session de la personne." } else { "La session de la personne doit être ouverte sur ce PC, sinon Windows refuse cette partie." });
            }
            // la même valeur changée dans deux onglets
            let mut seen = std::collections::HashSet::new();
            let twice = x.parts.iter().flat_map(|p| p.go.iter().flat_map(move |(k, o)| o.iter().map(move |o| (p, k, o)))).any(|(p, k, o)| {
                let n = match o { Op::Set(n, ..) | Op::Del(n) => n.as_str(), _ => return false };
                !seen.insert((p.hive.to_lowercase(), k.to_lowercase(), n.to_lowercase()))
            });
            if twice {
                ui.colored_label(ORANGE, "Une même valeur a été changée dans deux onglets : c'est le dernier affiché qui l'emporte.");
            }
            ui.weak("Un .reg écrase sans vérifier : pars d'une capture récente. Double-clic chez le client, en administrateur. Windows protège certaines clés (Defender, services système) et le dit à la fin. Services : pris en compte au redémarrage.");
            ui.add_space(8.0);
            ui.horizontal(|ui| {
                write = ui.add_enabled(!x.parts.is_empty(), egui::Button::new("Enregistrer les deux fichiers…")).on_hover_text("le .reg, et à côté « …-annuler.reg » qui remet les valeurs de départ").clicked();
                close = ui.button("Fermer").clicked();
            });
        });
        if write {
            let dlg = rfd::FileDialog::new().add_filter("registre", &["reg"]).set_file_name(format!("{}-modifs.reg", x.name));
            if let Some(p) = dlg.save_file() {
                let p = p.with_extension("reg");
                let undo = p.with_file_name(format!("{}-annuler.reg", p.file_stem().unwrap_or_default().to_string_lossy()));
                let (go, back) = x.files();
                // l'annulation d'abord : jamais l'aller sans le retour
                match std::fs::write(&undo, back).and_then(|_| std::fs::write(&p, go)) {
                    Ok(()) => {
                        self.status = format!("écrits : {} et {}", p.display(), undo.file_name().unwrap_or_default().to_string_lossy());
                        self.exported = true;
                        close = true;
                    }
                    Err(e) => {
                        self.status = format!("export impossible : {e}");
                        close = true;
                    }
                }
            }
        }
        if close || m.should_close() {
            self.export = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hive::reg;

    fn add(h: &mut Hive, path: &str, name: &str, t: u32, d: &[u8]) {
        let p: Vec<&str> = path.split('\\').collect();
        for i in 0..p.len() {
            if h.resolve(&p[..=i]).is_err() {
                let up = h.resolve(&p[..i]).unwrap();
                h.add_subkey(&up, p[i]).unwrap();
            }
        }
        let k = h.resolve(&p).unwrap();
        h.add_value(&k, name, t, d).unwrap();
    }

    fn sz(s: &str) -> Vec<u8> {
        hive::encode_utf16le(&format!("{s}\0"))
    }

    /// Travail sur une capture : trois ruches modifiées, un seul fichier, base intacte.
    #[test]
    fn capture_vers_reg() {
        let Some(sam) = std::env::var_os("HIVE_SAM") else { return };
        let top = std::env::temp_dir().join(format!("hivedit-reg-{}", std::process::id()));
        let cfg = top.join("d/Windows/System32/config");
        std::fs::create_dir_all(&cfg).unwrap();
        std::fs::create_dir_all(top.join("d/Users/bob")).unwrap();
        let make = |f: &dyn Fn(&mut Hive), p: std::path::PathBuf| {
            let mut h = Hive::load(&sam).unwrap();
            f(&mut h);
            h.reseal();
            std::fs::write(p, &h.data).unwrap();
        };
        const RUN: &str = "Microsoft\\Windows\\CurrentVersion\\Run";
        make(&|h| {
            add(h, RUN, "Truc", reg::REG_SZ, &sz("C:\\t.exe"));
            add(h, "Microsoft\\Windows NT\\CurrentVersion", "CurrentBuildNumber", reg::REG_SZ, &sz("26100"));
            add(h, "Microsoft\\Windows NT\\CurrentVersion\\ProfileList\\S-1-5-21-1-2-3-1001", "ProfileImagePath", reg::REG_SZ, &sz("C:\\Users\\bob"));
        }, cfg.join("SOFTWARE"));
        make(&|h| {
            add(h, "Select", "Current", reg::REG_DWORD, &[1, 0, 0, 0]);
            add(h, "ControlSet001\\Services\\Machin", "Type", reg::REG_DWORD, &[16, 0, 0, 0]);
            add(h, "ControlSet001\\Services\\Machin", "Start", reg::REG_DWORD, &[2, 0, 0, 0]);
        }, cfg.join("SYSTEM"));
        make(&|h| add(h, &format!("Software\\{RUN}"), "Perso", reg::REG_SZ, &sz("C:\\p.exe")), top.join("d/Users/bob/NTUSER.DAT"));
        std::fs::copy(&sam, cfg.join("SAM")).unwrap();
        let db = top.join("PC.db");
        regsnapdb::Store::open(&db).unwrap().ingest(&cfg, "", "", Some("PC")).unwrap();
        let bytes = std::fs::read(&db).unwrap();

        let mut a = App::default();
        a.cap_open(&db, None);
        assert!(a.cap.is_some(), "{}", a.status);
        assert!(a.frozen() && !a.pending());
        let go = |a: &mut App, n: &str| {
            a.path = format!("\0{n}");
            a.load();
        };
        go(&mut a, "SYSTEM");
        hive::services::set_start(a.hive.as_mut().unwrap(), "ControlSet001", "Machin", 4, false).unwrap();
        a.changed();
        go(&mut a, "SOFTWARE"); // SYSTEM part de côté
        assert!(!a.modified && a.pending());
        add(a.hive.as_mut().unwrap(), "Neuf", "x", reg::REG_DWORD, &[1, 0, 0, 0]);
        a.changed();
        go(&mut a, "SYSTEM"); // et revient avec ses changements
        assert!(a.modified && a.kept.len() == 1);
        let st = a.st.as_mut().unwrap();
        let e = st.scan().into_iter().find(|e| e.name == "Perso").unwrap();
        st.delete(&e).unwrap();
        // rien ne se perd en changeant de capture
        a.cap_open(&db, None);
        assert!(a.pending() && a.status.contains("Tout abandonner"), "{}", a.status);

        a.prepare_export();
        let x = a.export.as_mut().unwrap();
        assert!(x.left.is_empty(), "{:?}", x.left);
        let txt = |b: Vec<u8>| hive::utf16le(&b[2..]);
        let (go, back) = x.files();
        let (go, back) = (txt(go), txt(back));
        for t in ["[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\Machin]\r\n\"Start\"=dword:00000004", "[HKEY_LOCAL_MACHINE\\SOFTWARE\\Neuf]\r\n\"x\"=dword:00000001", "[HKEY_USERS\\S-1-5-21-1-2-3-1001\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]\r\n\"Perso\"=-"] {
            assert!(go.contains(t), "{t}\n{go}");
        }
        for t in ["\"Start\"=dword:00000002", "[-HKEY_LOCAL_MACHINE\\SOFTWARE\\Neuf]", "\"Perso\"=\"C:\\\\p.exe\""] {
            assert!(back.contains(t), "{t}\n{back}");
        }
        x.current = true;
        assert!(txt(x.files().0).contains("[HKEY_CURRENT_USER\\Software\\Microsoft"));
        assert_eq!(std::fs::read(&db).unwrap(), bytes, "base intacte");
        a.exported = true;
        a.cap_open(&db, None);
        assert!(!a.pending(), "abandonné, tout est relu");
        std::fs::remove_dir_all(&top).unwrap();
    }
}
