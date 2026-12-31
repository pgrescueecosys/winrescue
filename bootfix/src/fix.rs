//! Réparation d'un Windows en UEFI : préparée, montrée, puis faite si on le demande.
//!
//! Règles : ne toucher qu'au maillon cassé ; ne jamais écrire sur la partition de Windows, d'où
//! viennent les fichiers ; garder dans la partition EFI de quoi tout défaire.

use crate::bcd::{Edit, Place};
use crate::chain::{MGFW, Report, Store, has_entry, store};
use crate::efi::{Kind, kind};
use crate::lx::{self, LxFix};
use crate::sys::{Machine, Mounts, Vol, with_windows};
use serde_json::{Value, json};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

const BCD: &str = "EFI/Microsoft/Boot/BCD";
const SPARE: &str = "EFI/BOOT/BOOTX64.EFI";
/// Dossier des sauvegardes, à la racine de la partition EFI.
pub const KEEP: &str = "bootfix";

#[derive(Clone, Debug, PartialEq)]
pub enum BcdFix {
    /// Remettre la bonne partition dans les entrées existantes.
    Retarget(String),
    /// Ajouter ce Windows à un BCD sain.
    Add,
    /// Refaire le BCD depuis le modèle de Windows.
    New,
}

#[derive(Clone, Debug)]
pub struct Fix {
    pub name: String,
    pub win: usize,
    pub esp: usize,
    /// Fichiers à copier de Windows : (source, destination dans la partition EFI).
    pub copy: Vec<(PathBuf, String)>,
    pub bcd: Option<BcdFix>,
    pub linux: Option<LxFix>,
    /// Créer une entrée dans la carte mère.
    pub entry: bool,
    /// Fichier et nom de cette entrée.
    pub file: String,
    pub label: String,
    pub notes: Vec<String>,
}

/// Système cassé qu'on ne sait pas réparer, et pourquoi : dit plutôt que tu.
#[derive(Clone, Debug)]
pub struct No(pub String, pub String);

fn good(p: &Path, name: &str) -> bool {
    std::fs::read(p).is_ok_and(|d| kind(name, &d) == Kind::Windows)
}

/// Fichiers d'un dossier de Windows absents (ou vides) de la partition EFI.
fn absent(w: &Vol, e: &Vol, from: &str, to: &str, out: &mut Vec<(PathBuf, String)>) {
    for n in w.list(from) {
        let (f, t) = (format!("{from}/{n}"), format!("{to}/{n}"));
        let Some(p) = w.find(&f) else { continue };
        if p.is_dir() {
            absent(w, e, &f, &t, out);
        } else if e.find(&t).is_none_or(|x| x.metadata().is_ok_and(|m| m.len() == 0)) {
            out.push((p, t));
        }
    }
}

fn one(m: &Machine, r: &Report, n: usize) -> Result<Option<Fix>, String> {
    let s = &r.systems[n];
    let Some(esp) = s.esp else {
        return if s.cut().is_some() { Err("il n'y a pas de partition EFI lisible. En créer une demande de toucher au partitionnement : pas géré".into()) } else { Ok(None) };
    };
    let (w, e) = (&m.vols[s.vol], &m.vols[esp]);
    let mut f = Fix { name: s.name.clone(), win: s.vol, esp, copy: Vec::new(), bcd: None, linux: None, entry: false, file: "\\EFI\\Microsoft\\Boot\\bootmgfw.efi".into(), label: "Windows Boot Manager".into(), notes: Vec::new() };
    if !e.find(MGFW).is_some_and(|p| good(&p, "bootmgfw.efi")) {
        let src = w.find("Windows/Boot/EFI/bootmgfw.efi").filter(|p| good(p, "bootmgfw.efi")).ok_or("Windows/Boot/EFI/bootmgfw.efi manque aussi dans ce Windows : il faut un DVD ou une clé d'installation")?;
        absent(w, e, "Windows/Boot/EFI", "EFI/Microsoft/Boot", &mut f.copy);
        absent(w, e, "Windows/Boot/Fonts", "EFI/Microsoft/Boot/Fonts", &mut f.copy);
        absent(w, e, "Windows/Boot/Resources", "EFI/Microsoft/Boot/Resources", &mut f.copy);
        // présent mais abîmé : à remplacer aussi
        if !f.copy.iter().any(|c| c.1.eq_ignore_ascii_case(MGFW)) {
            f.copy.push((src, MGFW.into()));
        }
    }
    f.bcd = match store(m, esp, BCD, s.vol) {
        Store::Good { .. } => None,
        // un seul Windows sans entrée : sinon, rien ne dit auquel l'entrée perdue appartenait
        Store::Gone { part, .. } | Store::Moved { part, .. } if !part.is_empty() => {
            let lone = r.systems.iter().filter(|x| x.windows && x.esp == Some(esp) && !matches!(store(m, esp, BCD, x.vol), Store::Good { .. } | Store::NoLoader { .. })).count() == 1;
            Some(if lone { BcdFix::Retarget(part) } else { BcdFix::Add })
        }
        Store::Gone { .. } | Store::Moved { .. } | Store::Without(_) => Some(BcdFix::Add),
        Store::Missing | Store::Broken(_) | Store::Hollow => Some(BcdFix::New),
        Store::Unknown => return Err("son BCD vise un disque non examiné, ou est écrit sous une forme que je ne sais pas lire".into()),
        Store::NoLoader { file, .. } => return Err(format!("il manque un fichier dans Windows lui-même ({file}) : sfc ou une réinstallation, pas une réparation du démarrage")),
    };
    if f.bcd.is_some() {
        if w.find("Windows/System32/winload.efi").is_none() {
            return Err("winload.efi manque dans ce Windows : sfc ou une réinstallation, pas une réparation du démarrage".into());
        }
        if w.partuuid.is_empty() || m.disks[w.disk].id.is_empty() {
            return Err("l'identifiant de sa partition n'est pas lisible".into());
        }
        if f.bcd == Some(BcdFix::New) && w.find("Windows/System32/config/BCD-Template").is_none() {
            return Err("le BCD est à refaire, et son modèle (BCD-Template) manque dans ce Windows".into());
        }
    }
    let spare = e.find(SPARE).is_some_and(|p| std::fs::read(p).is_ok_and(|d| kind("bootx64.efi", &d) != Kind::Broken));
    let files = !f.copy.is_empty() || f.bcd.is_some();
    if files && !spare {
        // n'existe que s'il n'y en a pas : celui d'un Linux n'est jamais remplacé
        let src = f.copy.iter().find(|c| c.1.eq_ignore_ascii_case(MGFW)).map(|c| c.0.clone()).or_else(|| e.find(MGFW));
        f.copy.extend(src.map(|p| (p, SPARE.to_string())));
    }
    // la carte mère à part, une fois les fichiers bons : le disque peut n'être là que pour la réparation
    f.entry = !files && has_entry(m, esp, MGFW) == Some(false);
    if !files && !f.entry {
        return Ok(None);
    }
    if let Some(BcdFix::Retarget(_)) = f.bcd {
        f.notes.push("si un autre disque avec un Windows est débranché, rebranche-le d'abord : l'entrée est peut-être la sienne".into());
    }
    if f.bcd == Some(BcdFix::New) {
        f.notes.push("l'environnement de récupération et la veille prolongée ne sont pas dans le BCD refait. Pour les remettre, dans Windows, en administrateur : reagentc /enable, puis powercfg /h on (sauf s'il y a un Linux à côté)".into());
    }
    if w.hibernated {
        f.notes.push("ce Windows est en veille prolongée ou en démarrage rapide : sa session en cours sera peut-être perdue".into());
    }
    if m.vols.iter().any(|v| v.fs == "bitlocker") {
        f.notes.push("un volume BitLocker est présent : Windows peut demander la clé de récupération au prochain démarrage. Aie-la sous la main AVANT".into());
    }
    if f.entry {
        f.notes.push("l'entrée va dans la carte mère de CE PC : inutile si le disque vient d'un autre".into());
    }
    if m.nvram.is_none() {
        f.notes.push("système en cours démarré en BIOS : si Windows n'apparaît toujours pas après, redémarre en UEFI et relance bootfix".into());
    }
    Ok(Some(f))
}

fn any(m: &Machine, r: &Report, n: usize) -> Result<Option<Fix>, String> {
    match &r.systems[n] {
        s if !s.uefi => Ok(None),
        s if s.windows => one(m, r, n),
        _ => lx::one(m, r, n),
    }
}

pub fn plan(m: &Machine, r: &Report) -> Vec<Fix> {
    if m.twins().is_some() {
        return Vec::new();
    }
    (0..r.systems.len()).filter_map(|n| any(m, r, n).ok().flatten()).collect()
}

pub fn refused(m: &Machine, r: &Report) -> Vec<No> {
    if m.twins().is_some() {
        return Vec::new();
    }
    (0..r.systems.len()).filter_map(|n| any(m, r, n).err().map(|e| No(r.systems[n].name.clone(), e))).collect()
}

impl Fix {
    /// Ce qui sera fait, une ligne par changement.
    pub fn preview(&self, m: &Machine) -> Vec<String> {
        let (w, e) = (&m.vols[self.win], &m.vols[self.esp]);
        let mut out = Vec::new();
        let main: Vec<&(PathBuf, String)> = self.copy.iter().filter(|c| c.1.to_lowercase().ends_with(".efi") && c.1.matches('/').count() <= 3).collect();
        for (_, t) in &main {
            out.push(format!("copier le chargeur de Windows ({}) vers {} : /{t}", w.name(), e.name()));
        }
        if self.copy.len() > main.len() {
            out.push(format!("copier aussi {} fichier(s) qui l'accompagnent (langues, polices) vers {} : /EFI/Microsoft/Boot", self.copy.len() - main.len(), e.name()));
        }
        match &self.bcd {
            Some(BcdFix::Retarget(_)) => out.push(format!("BCD de {} : faire viser {} aux entrées qui cherchent la partition disparue ; le reste est gardé", e.name(), w.name())),
            Some(BcdFix::Add) => out.push(format!("BCD de {} : ajouter « {} » ({}) à la fin du menu ; les autres entrées sont gardées", e.name(), self.name, w.name())),
            Some(BcdFix::New) => out.push(format!("BCD de {} : le refaire depuis le modèle de ce Windows, avec « {} » ({}) pour seule entrée", e.name(), self.name, w.name())),
            None => {}
        }
        if let Some(x) = &self.linux {
            out.extend(x.preview(m, self));
        }
        if self.entry {
            out.push(format!("carte mère : ajouter « {} » en tête de l'ordre de démarrage", self.label));
        }
        out
    }

    /// Fait les changements dans la partition EFI montée en écriture sous `root`.
    /// `stamp` : nom de la sauvegarde.
    pub fn apply(&self, m: &Machine, root: &Path, stamp: &str) -> Result<(), String> {
        let w = &m.vols[self.win];
        let esp = Vol { root: Some(root.to_path_buf()), ..m.vols[self.esp].clone() };
        // tout préparer en mémoire avant la première écriture
        let mut files: Vec<(String, Vec<u8>)> = Vec::new();
        for (from, to) in &self.copy {
            files.push((to.clone(), std::fs::read(from).map_err(|e| format!("{} : {e}", from.display()))?));
        }
        if let Some(b) = &self.bcd {
            files.push((BCD.into(), self.new_bcd(m, w, &esp, b)?));
        }
        let need: u64 = files.iter().map(|f| f.1.len() as u64 + 65536).sum::<u64>() + (1 << 20);
        if let Some(free) = free(root).filter(|f| *f < need) {
            return Err(format!("pas assez de place dans la partition EFI : {} Ko nécessaires, {} libres. Rien n'a été modifié", need >> 10, free >> 10));
        }
        let mut j = Journal::new(root, stamp, &self.name)?;
        for (to, data) in &files {
            j.write(&esp, to, data)?;
        }
        Ok(())
    }

    fn new_bcd(&self, m: &Machine, w: &Vol, esp: &Vol, b: &BcdFix) -> Result<Vec<u8>, String> {
        let at = Place { part: &w.partuuid, disk: &m.disks[w.disk].id };
        let lang = lang(w);
        let id = new_id()?;
        let mut e = match b {
            BcdFix::New => Edit::open(&w.find("Windows/System32/config/BCD-Template").ok_or("BCD-Template absent")?)?,
            _ => Edit::open(&esp.find(BCD).ok_or("BCD absent")?)?,
        };
        match b {
            BcdFix::Retarget(old) => {
                if e.retarget(old, at)? == 0 {
                    return Err("aucune entrée du BCD ne vise cette partition : rien à changer".into());
                }
            }
            BcdFix::Add => e.add_windows(&id, &self.name, at, &lang)?,
            BcdFix::New => {
                e.blank(Place { part: &esp.partuuid, disk: &m.disks[esp.disk].id }, &lang)?;
                e.add_windows(&id, &self.name, at, &lang)?;
            }
        }
        Ok(e.bytes())
    }

    /// Ajoute l'entrée de la carte mère, et la note pour pouvoir l'enlever.
    pub fn add_entry(&self, m: &Machine, root: &Path, stamp: &str) -> Result<(), String> {
        let e = &m.vols[self.esp];
        let num: String = e.path.chars().rev().take_while(char::is_ascii_digit).collect::<Vec<_>>().into_iter().rev().collect();
        let before = entries()?;
        run("efibootmgr", &["-q", "-c", "-d", &m.disks[e.disk].path, "-p", &num, "-L", &self.label, "-l", &self.file])?;
        let new: Vec<String> = entries()?.into_iter().filter(|x| !before.contains(x)).collect();
        let mut j = Journal::open(&root.join(KEEP).join(stamp)).or_else(|_| Journal::new(root, stamp, &self.name))?;
        j.v["entries"] = json!(new);
        j.v["esp"] = json!(e.partuuid);
        j.save()
    }
}

/// Bureau commun à tous les comptes, et ce qu'on y dépose après un BCD refait.
const DESK: &str = "Users/Public/Desktop";
pub const AFTER: &str = "Finir-reparation.cmd";
const SCRIPT: &[u8] = include_bytes!("apres.cmd");

/// Dépose sur le bureau de Windows de quoi remettre ce que le BCD refait a perdu, et le note.
pub fn leave(w: &Vol, ours: &Mounts, esp: &Path, stamp: &str) -> Result<(), String> {
    let mut j = Journal::open(&esp.join(KEEP).join(stamp))?;
    j.v["desktop"] = json!(w.partuuid);
    j.save()?;
    with_windows(w, ours, |v| put(&v.find(DESK).ok_or("bureau public introuvable")?.join(AFTER), SCRIPT))
}

/// Retire ce fichier, s'il y est encore (il s'efface seul une fois lancé).
pub fn take_back(m: &Machine, ours: &Mounts, j: &Journal) -> Result<(), String> {
    let Some(id) = j.v["desktop"].as_str() else { return Ok(()) };
    let w = m.by_partuuid(id).map(|i| &m.vols[i]).ok_or("partition de Windows absente")?;
    let file = format!("{DESK}/{AFTER}");
    if w.root.is_some() && w.find(&file).is_none() {
        return Ok(());
    }
    with_windows(w, ours, |v| v.find(&file).map_or(Ok(()), |p| std::fs::remove_file(p).map_err(|e| e.to_string())))
}

/// Numéros des entrées de la carte mère.
fn entries() -> Result<Vec<String>, String> {
    let t = run("efibootmgr", &[])?;
    Ok(t.lines().filter_map(|l| l.strip_prefix("Boot")).filter_map(|l| l.get(..4)).filter(|n| n.chars().all(|c| c.is_ascii_hexdigit())).map(String::from).collect())
}

pub fn run(cmd: &str, args: &[&str]) -> Result<String, String> {
    let o = Command::new(cmd).args(args).output().map_err(|e| format!("{cmd} : {e}"))?;
    if o.status.success() { Ok(String::from_utf8_lossy(&o.stdout).into_owned()) } else { Err(format!("{cmd} : {}", String::from_utf8_lossy(&o.stderr).trim())) }
}

/// Place libre ; `None` si le pilote ne sait pas la dire (taille totale nulle).
pub fn free(p: &Path) -> Option<u64> {
    let o = run("df", &["--output=size,avail", "-B1", p.to_str()?]).ok()?;
    let mut n = o.lines().nth(1)?.split_whitespace().map(|x| x.parse::<u64>().ok());
    n.next()??.gt(&0).then_some(())?;
    n.next()?
}

/// Langue de Windows : celle qu'il a en plus de l'anglais.
fn lang(w: &Vol) -> String {
    let ok = |n: &String| n.len() == 5 && n.as_bytes()[2] == b'-' && !n.eq_ignore_ascii_case("en-US");
    w.list("Windows/System32").into_iter().filter(ok).find(|n| w.find(&format!("Windows/System32/{n}/winload.efi.mui")).is_some()).unwrap_or_else(|| "en-US".into())
}

fn new_id() -> Result<String, String> {
    let g = std::fs::read_to_string("/proc/sys/kernel/random/uuid").map_err(|e| e.to_string())?;
    Ok(format!("{{{}}}", g.trim()))
}

/// Ce qui a été changé, avec les originaux à côté.
pub struct Journal {
    dir: PathBuf,
    pub v: Value,
}

impl Journal {
    pub fn new(root: &Path, stamp: &str, name: &str) -> Result<Journal, String> {
        let dir = root.join(KEEP).join(stamp);
        std::fs::create_dir_all(&dir).map_err(|e| format!("sauvegarde impossible, rien n'a été modifié : {e}"))?;
        let j = Journal { dir, v: json!({"system": name, "date": stamp, "files": [], "dirs": [], "entries": [], "undone": false}) };
        j.save()?;
        Ok(j)
    }

    pub fn open(dir: &Path) -> Result<Journal, String> {
        let t = std::fs::read(dir.join("journal.json")).map_err(|e| e.to_string())?;
        Ok(Journal { dir: dir.to_path_buf(), v: serde_json::from_slice(&t).map_err(|e| e.to_string())? })
    }

    /// Range un original dans la sauvegarde.
    pub fn keep(&self, name: &str, d: &[u8]) -> Result<(), String> {
        put(&self.dir.join(name), d)
    }

    pub fn read(&self, name: &str) -> Result<Vec<u8>, String> {
        std::fs::read(self.dir.join(name)).map_err(|e| format!("{name} : {e}"))
    }

    pub fn forget(&self, name: &str) {
        if !name.is_empty() && !name.contains('/') {
            let _ = std::fs::remove_file(self.dir.join(name));
        }
    }

    pub fn note(&mut self, list: &str, v: Value) {
        if let Some(a) = self.v[list].as_array_mut() {
            a.push(v);
        }
    }

    pub fn save(&self) -> Result<(), String> {
        put(&self.dir.join("journal.json"), &serde_json::to_vec_pretty(&self.v).unwrap_or_default())
    }

    /// Garde l'original, le note, puis écrit : une coupure de courant laisse toujours de quoi revenir.
    fn write(&mut self, esp: &Vol, to: &str, data: &[u8]) -> Result<(), String> {
        let root = esp.root.clone().unwrap_or_default();
        let old = esp.find(to);
        let n = self.v["files"].as_array().map_or(0, Vec::len);
        let kept = match &old {
            Some(p) => {
                let k = format!("{n}.bak");
                put(&self.dir.join(&k), &std::fs::read(p).map_err(|e| format!("{} : {e}", p.display()))?)?;
                Some(k)
            }
            None => None,
        };
        // le nom tel qu'il existe déjà, sinon le nôtre dans les dossiers existants
        let dst = match old {
            Some(p) => p,
            None => {
                let (d, f) = to.rsplit_once('/').unwrap_or(("", to));
                let mut at = root.clone();
                for c in d.split('/').filter(|c| !c.is_empty()) {
                    let rel = at.strip_prefix(&root).unwrap_or(&at).to_string_lossy().into_owned();
                    at = esp.find(&format!("{rel}/{c}")).unwrap_or_else(|| at.join(c));
                }
                let mut d = Some(at.as_path());
                while let Some(x) = d.filter(|x| !x.exists()) {
                    if let Some(a) = self.v["dirs"].as_array_mut() {
                        a.push(json!(x.strip_prefix(&root).unwrap_or(x).to_string_lossy()));
                    }
                    d = x.parent();
                }
                self.save()?;
                std::fs::create_dir_all(&at).map_err(|e| format!("{} : {e}", at.display()))?;
                at.join(f)
            }
        };
        let rel = dst.strip_prefix(&root).unwrap_or(&dst).to_string_lossy().into_owned();
        if let Some(a) = self.v["files"].as_array_mut() {
            a.push(json!({"path": rel, "kept": kept}));
        }
        self.save()?;
        put(&dst, data)
    }

    pub fn title(&self) -> String {
        format!("{} · {} · {} fichier(s)", self.v["date"].as_str().unwrap_or("?"), self.v["system"].as_str().unwrap_or("?"), self.v["files"].as_array().map_or(0, Vec::len))
    }

    /// Remet tout comme avant. `root` : partition EFI montée en écriture.
    pub fn undo(&mut self, root: &Path) -> Result<(), String> {
        for f in self.v["files"].as_array().cloned().unwrap_or_default().iter().rev() {
            let Some(p) = f["path"].as_str().filter(|p| !p.split('/').any(|c| c == "..") && !p.starts_with('/')) else { continue };
            let dst = root.join(p);
            match f["kept"].as_str().filter(|k| !k.contains('/')) {
                Some(k) => put(&dst, &std::fs::read(self.dir.join(k)).map_err(|e| format!("original de {p} : {e}"))?)?,
                None if dst.exists() => std::fs::remove_file(&dst).map_err(|e| format!("{p} : {e}"))?,
                None => {}
            }
        }
        // dossiers créés par la réparation, du plus profond au moins profond, s'ils sont vides
        let mut dirs: Vec<String> = self.v["dirs"].as_array().into_iter().flatten().filter_map(|d| d.as_str()).filter(|d| !d.is_empty() && !d.starts_with('/') && !d.split('/').any(|c| c == "..")).map(String::from).collect();
        dirs.sort_by_key(|d| std::cmp::Reverse(d.matches('/').count()));
        for d in dirs {
            let _ = std::fs::remove_dir(root.join(d));
        }
        let mine = self.v["entries"].as_array().cloned().unwrap_or_default();
        if !mine.is_empty() {
            // sur un autre PC, le même numéro désigne autre chose : on vérifie la partition visée
            let id = self.v["esp"].as_str().unwrap_or("").to_lowercase();
            let list = run("efibootmgr", &["-v"])?.to_lowercase();
            for n in mine.iter().filter_map(|n| n.as_str()) {
                if !id.is_empty() && list.lines().any(|l| l.starts_with(&format!("boot{}", n.to_lowercase())) && l.contains(&id)) {
                    run("efibootmgr", &["-q", "-b", n, "-B"])?;
                }
            }
        }
        self.v["undone"] = json!(true);
        self.save()
    }
}

/// Dernière réparation pas encore défaite de cette partition EFI.
pub fn last(root: &Path) -> Option<Journal> {
    let mut l: Vec<PathBuf> = std::fs::read_dir(root.join(KEEP)).ok()?.flatten().map(|d| d.path()).collect();
    l.sort();
    l.iter().rev().filter_map(|d| Journal::open(d).ok()).find(|j| j.v["undone"] != json!(true))
}

/// Écrit à côté puis remplace, et relit.
pub fn put(p: &Path, d: &[u8]) -> Result<(), String> {
    let e = |e: std::io::Error| format!("{} : {e}", p.display());
    let tmp = p.with_extension("bfx");
    let mut f = std::fs::File::create(&tmp).map_err(e)?;
    f.write_all(d).and_then(|_| f.sync_all()).map_err(e)?;
    drop(f);
    std::fs::rename(&tmp, p).map_err(e)?;
    if std::fs::read(p).map_err(e)? != d {
        return Err(format!("{} : relu différent de ce qui a été écrit", p.display()));
    }
    Ok(())
}
