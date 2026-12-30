//! `executor` — déroule un plan de `clonecore`, étape par étape.
//!
//! - **dry-run** : affiche exactement ce qui serait fait (commandes, positions, zones
//!   copiées), en ne faisant que des lectures sur la source.
//! - **réel** : écrit sur la cible seulement. La source n'est jamais ouverte en
//!   écriture. Chaque commande et sa sortie vont dans `journal.txt`.
//!
//! Rétrécissement : sur un overlay copie-sur-écriture de la source (device-mapper,
//! ou fichier creux en repli), **avant** toute écriture sur la cible.
//!
//! Pas encore exécutable (refus avant toute écriture, visible en dry-run) :
//! le recalage du BCD sur disque MBR.

pub mod bcd;
pub mod bitlocker;
pub mod fiche;
pub mod rebranche;
pub mod table;
pub mod texte;
pub mod travail;
pub mod proto;
pub mod disques;
mod fragile;
mod overlay;
mod safety;
pub use overlay::OverlayMode;
pub use safety::{describe_target, preflight, TargetInfo};

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use clonecore::{CopyMethod, DiskLayout, FsKind, Plan, PlannedPart, Step, TableKind};

/// Contexte d'exécution.
#[derive(Debug, Clone)]
pub struct Ctx {
    pub source: PathBuf,
    pub target: PathBuf,
    pub sector_size: u32,
    pub dry_run: bool,
    /// Dossier des mapfiles et du journal (à garder pour reprendre).
    pub workdir: PathBuf,
    /// Reprendre une copie interrompue à partir des mapfiles existantes.
    pub resume: bool,
    /// Taille de la cible en secteurs, si elle n'existe pas encore (dry-run de
    /// `--create-image`). `None` : lue sur la cible.
    pub target_sectors: Option<u64>,
    /// Overlay du rétrécissement.
    pub overlay: OverlayMode,
    /// Disque fragile : abandon d'un secteur au bout de N secondes (SCT ERC + noyau).
    pub delai_lecture: Option<u32>,
    /// Disque fragile : pause de N secondes après chaque erreur de lecture.
    pub pause_erreur: Option<u32>,
    /// Annulation demandée de l'extérieur (interface) : arrêt propre, reprise possible.
    pub cancel: Option<Arc<AtomicBool>>,
}

/// Ce que l'exécution raconte, pour la CLI (texte) comme pour l'interface (JSON).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Event {
    /// Début de l'étape `n` sur `total`.
    Step { n: usize, total: usize, text: String },
    /// Détail (commande lancée, résultat…).
    Log { text: String },
    /// Progression de la copie de la partition `part` (octets à lire).
    Progress { part: u32, done: u64, total: u64 },
    /// Carte de la partition `part` en cellules : `+` copié, `?` à lire, `*` à
    /// reprendre, `-` illisible, ` ` non utilisé (pas copié).
    Strip { part: u32, cells: String },
    /// La source a quitté le bus (`present: false`, copie en pause) ou est revenue.
    Source { present: bool, text: String },
}

/// Résume une mapfile en `n` cellules sur la zone `[base, base+len)` (côté source).
pub fn strip(map: &blkcopy::Mapfile, base: u64, len: u64, n: usize) -> String {
    use blkcopy::Status::*;
    let prio = |c: char| match c { '-' => 4, '*' | '/' => 3, '?' => 2, '+' => 1, _ => 0 };
    let mut cells = vec![' '; n];
    if len == 0 || n == 0 {
        return String::new();
    }
    for b in &map.blocks {
        let c = match b.status { Bad => '-', NonTrimmed | NonScraped => '*', NonTried => '?', Finished => '+' };
        let (s, e) = (b.pos.max(base) - base, (b.end().min(base + len)).saturating_sub(base));
        if s >= e {
            continue;
        }
        let (i0, i1) = ((s as u128 * n as u128 / len as u128) as usize, ((e as u128 * n as u128).div_ceil(len as u128)) as usize);
        for cell in cells.iter_mut().take(i1.min(n)).skip(i0) {
            if prio(c) > prio(*cell) {
                *cell = c;
            }
        }
    }
    cells.into_iter().collect()
}

/// Bilan final.
#[derive(Debug, Clone, Default)]
pub struct Outcome {
    pub bad_bytes: u64,
    pub notes: Vec<String>,
}

fn human(b: u64) -> String {
    const U: [&str; 5] = ["o", "Kio", "Mio", "Gio", "Tio"];
    let (mut v, mut i) = (b as f64, 0);
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{b} o") } else { format!("{v:.1} {}", U[i]) }
}

fn fs_name(f: FsKind) -> &'static str {
    match f {
        FsKind::Ntfs => "NTFS",
        FsKind::ExFat => "exFAT",
        FsKind::Fat => "FAT",
        FsKind::Ext4 => "ext4",
        FsKind::LinuxSwap => "swap",
        FsKind::Esp => "EFI",
        FsKind::Msr => "MSR",
        FsKind::Unknown => "?",
    }
}

/// Description d'une étape, en français (pour le plan et le dry-run).
pub fn describe(s: &Step, ss: u64) -> String {
    match s {
        Step::Precheck(m) => format!("Vérif. : {m}"),
        Step::TrimTarget => "TRIM de la cible (si c'est un SSD)".into(),
        Step::ZapTarget => "Effacer les anciennes tables de la cible (début et fin de disque)".into(),
        Step::CopyBootArea { sectors } => format!("Copier la zone de démarrage MBR (secteurs 0..{sectors} : code de boot, GRUB)"),
        Step::WritePartitionTable { kind, parts } => format!("Écrire la table {kind:?} ({} partitions, identifiants conservés)", parts.len()),
        Step::ShrinkOnSourceOverlay { src_index, fs, new_sectors } => format!(
            "Rétrécir #{src_index} ({}) à {} sur une copie-sur-écriture de la source (source intacte)",
            fs_name(*fs), human(new_sectors * ss)
        ),
        Step::CopyPartition { src_index, src_start, tgt_start, sectors, method, from_overlay } => format!(
            "Copier #{src_index}{} : LBA {src_start} → {tgt_start}, {} ({})",
            if *from_overlay { " (depuis l'overlay rétréci)" } else { "" },
            human(sectors * ss),
            match method { CopyMethod::Full => "intégrale", CopyMethod::UsedBlocksOnly => "blocs utilisés" }
        ),
        Step::ResizeFs { tgt_index, fs, new_sectors, .. } => format!("Agrandir le FS #{tgt_index} ({}) → {}", fs_name(*fs), human(new_sectors * ss)),
        Step::FixNtfsHiddenSectors { tgt_index, new_start } => format!("Recaler le secteur de boot NTFS #{tgt_index} (hidden sectors = {new_start})"),
        Step::FixBcdOffsets => "Recaler les références Windows aux partitions déplacées (BCD, lettres de lecteurs)".into(),
        Step::WriteGptBackup { .. } => "Vérifier / réécrire le GPT de secours en fin de disque".into(),
        Step::Verify => "Vérification : table relue, systèmes de fichiers contrôlés".into(),
    }
}

/// Journal : événements + `journal.txt`.
struct Journal<'a> {
    file: Option<File>,
    out: &'a mut dyn FnMut(Event),
}
impl Journal<'_> {
    fn log(&mut self, s: &str) {
        if let Some(f) = &mut self.file {
            let _ = writeln!(f, "{s}");
        }
        (self.out)(Event::Log { text: s.trim_start().to_string() });
    }
    fn step(&mut self, n: usize, total: usize, text: String) {
        if let Some(f) = &mut self.file {
            let _ = writeln!(f, "[{n}/{total}] {text}");
        }
        (self.out)(Event::Step { n, total, text });
    }
}

/// Lance une commande (ou l'affiche seulement, en dry-run). Renvoie (code, sortie).
fn cmd(j: &mut Journal, dry: bool, prog: &str, args: &[String], stdin: Option<&str>) -> Result<(i32, String), String> {
    let line = format!("$ {prog} {}", args.join(" "));
    j.log(&format!("      {line}"));
    if dry {
        return Ok((0, String::new()));
    }
    let mut c = Command::new(prog);
    c.args(args).stdout(Stdio::piped()).stderr(Stdio::piped());
    if stdin.is_some() {
        c.stdin(Stdio::piped());
    }
    let mut child = c.spawn().map_err(|e| format!("{prog} introuvable ou impossible à lancer : {e}"))?;
    if let (Some(input), Some(mut si)) = (stdin, child.stdin.take()) {
        let _ = si.write_all(input.as_bytes());
    }
    let o = child.wait_with_output().map_err(|e| e.to_string())?;
    let text = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    if let Some(f) = &mut j.file {
        let _ = writeln!(f, "{text}");
    }
    Ok((o.status.code().unwrap_or(-1), text))
}

/// Périphérique loop sur une zone de la cible, détaché automatiquement.
struct Loop {
    dev: String,
    dry: bool,
}
impl Loop {
    fn attach(j: &mut Journal, dry: bool, target: &PathBuf, off: u64, size: u64) -> Result<Loop, String> {
        let args: Vec<String> = vec![
            "--find".into(), "--show".into(),
            "--offset".into(), off.to_string(),
            "--sizelimit".into(), size.to_string(),
            target.to_string_lossy().into(),
        ];
        let (code, out) = cmd(j, dry, "losetup", &args, None)?;
        if dry {
            return Ok(Loop { dev: "/dev/loopN".into(), dry });
        }
        if code != 0 {
            return Err(format!("losetup a échoué (lancer en root ?) : {}", out.trim()));
        }
        Ok(Loop { dev: out.trim().to_string(), dry })
    }
}
impl Drop for Loop {
    fn drop(&mut self) {
        if !self.dry {
            let _ = Command::new("losetup").args(["-d", &self.dev]).status();
        }
    }
}

fn write_at(f: &mut File, off: u64, b: &[u8]) -> Result<(), String> {
    f.seek(SeekFrom::Start(off)).map_err(|e| e.to_string())?;
    f.write_all(b).map_err(|e| e.to_string())
}
fn read_at(f: &mut File, off: u64, len: usize) -> Result<Vec<u8>, String> {
    f.seek(SeekFrom::Start(off)).map_err(|e| e.to_string())?;
    let mut b = vec![0u8; len];
    f.read_exact(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}

/// Étapes pas encore exécutables pour de vrai (aucune pour l'instant).
pub fn unsupported_steps(_plan: &Plan) -> Vec<&'static str> {
    Vec::new()
}

/// Lit un fichier d'un volume NTFS (sans le monter). `None` s'il n'existe pas.
fn ntfs_lire(dev: &str, chemin: &str) -> Option<Vec<u8>> {
    let o = Command::new("ntfscat").args(["-f", dev, chemin]).stderr(Stdio::null()).output().ok()?;
    (o.status.success() && o.stdout.len() >= 0x1000).then_some(o.stdout)
}

/// Diagnostic (lecture seule) : références du BCD et de MountedDevices à chaque
/// partition d'un disque MBR. Sert à vérifier, sur un vrai Windows, que le
/// recalage trouverait bien ce qu'il doit changer.
pub fn references_windows(disque: &Path, layout: &DiskLayout) -> Result<Vec<String>, String> {
    let ss = layout.sector_size as u64;
    let mut f = File::open(disque).map_err(|e| e.to_string())?;
    let sig = u32::from_le_bytes(read_at(&mut f, 440, 4)?.try_into().unwrap());
    let ident: Vec<(u64, u64)> = layout.partitions.iter().map(|p| (p.start_lba * ss, p.start_lba * ss)).collect();
    let nom = |off: u64| {
        layout.partitions.iter().find(|p| p.start_lba * ss == off).map(|p| format!("#{}", p.index)).unwrap_or_default()
    };
    let mut lignes = vec![format!("signature du disque : {sig:08X}")];
    for p in layout.partitions.iter().filter(|p| p.fs == FsKind::Ntfs) {
        let out = Command::new("losetup")
            .args(["--find", "--show", "--read-only", "--offset", &(p.start_lba * ss).to_string(), "--sizelimit", &(p.sectors * ss).to_string()])
            .arg(disque)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("losetup a échoué (root ?) : {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        let l = Loop { dev: String::from_utf8_lossy(&out.stdout).trim().to_string(), dry: false };
        for (chemin, ruche) in [("/Boot/BCD", bcd::Ruche::Bcd), ("/Windows/System32/config/SYSTEM", bcd::Ruche::System)] {
            let Some(o) = ntfs_lire(&l.dev, chemin) else { continue };
            let mut h = hive::Hive::from_bytes(o).map_err(|e| format!("{chemin} : {e}"))?;
            let propre = if h.is_clean() { "" } else { "  [journal en attente !]" };
            let faits = bcd::recaler(&mut h, sig, &ident, ruche)?;
            lignes.push(format!("#{} {chemin} : {} référence(s){propre}", p.index, faits.len()));
            for r in faits {
                lignes.push(format!("    {}\\{} → partition {} (offset {})", r.cle, r.valeur, nom(r.ancien), r.ancien));
            }
        }
    }
    Ok(lignes)
}

/// MBR : recale BCD et MountedDevices pour les partitions qui ont bougé.
/// Simulation : lit les ruches de la SOURCE et dit ce qui serait changé.
fn recaler_windows(
    j: &mut Journal,
    dry: bool,
    ctx: &Ctx,
    src: &DiskLayout,
    planned: &HashMap<u32, PlannedPart>,
    tgt: Option<&mut File>,
    res: &mut Outcome,
) -> Result<(), String> {
    let ss = ctx.sector_size as u64;
    let depl: Vec<(u64, u64)> = src
        .partitions
        .iter()
        .filter_map(|p| planned.get(&p.index).filter(|pp| pp.start_lba != p.start_lba).map(|pp| (p.start_lba * ss, pp.start_lba * ss)))
        .collect();
    if depl.is_empty() {
        j.log("      aucune partition déplacée : rien à recaler");
        return Ok(());
    }
    for (a, n) in &depl {
        j.log(&format!("      offset {a} → {n}"));
    }
    // Signature du disque : identique sur la cible (identifiants conservés).
    let mut s0 = File::open(&ctx.source).map_err(|e| e.to_string())?;
    let sig = u32::from_le_bytes(read_at(&mut s0, 440, 4)?.try_into().unwrap());
    j.log(&format!("      signature du disque : {sig:08X}"));

    // En simulation, on lit la source (même contenu, anciennes positions).
    let (disque, ou): (PathBuf, Box<dyn Fn(&clonecore::Partition) -> (u64, u64)>) = if dry {
        (ctx.source.clone(), Box::new(|p: &clonecore::Partition| (p.start_lba, p.sectors)))
    } else {
        if let Some(t) = tgt {
            t.sync_all().map_err(|e| e.to_string())?;
        }
        (ctx.target.clone(), Box::new(|p: &clonecore::Partition| {
            let pp = &planned[&p.index];
            (pp.start_lba, pp.sectors)
        }))
    };
    let mut bcd_vus = 0;
    let mut bcd_recales = 0;
    // Une loop en lecture seule par lecture : pas de cache périmé entre lecture et écriture.
    let lire = |index: u32, debut: u64, taille: u64, chemin: &str| -> Result<Option<Vec<u8>>, String> {
        // En simulation, un volume BitLocker ouvert se lit en clair là où il est ouvert.
        if let Some(v) = bitlocker::ouvert(&ctx.source, index).filter(|_| dry) {
            return Ok(ntfs_lire(&v.chemin.to_string_lossy(), chemin));
        }
        let out = Command::new("losetup")
            .args(["--find", "--show", "--read-only", "--offset", &(debut * ss).to_string(), "--sizelimit", &(taille * ss).to_string()])
            .arg(&disque)
            .output()
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!("losetup a échoué (root ?) : {}", String::from_utf8_lossy(&out.stderr).trim()));
        }
        let l = Loop { dev: String::from_utf8_lossy(&out.stdout).trim().to_string(), dry: false };
        Ok(ntfs_lire(&l.dev, chemin))
    };
    for p in src.partitions.iter().filter(|p| p.fs == FsKind::Ntfs && planned.contains_key(&p.index)) {
        let (debut, taille) = ou(p);
        for (chemin, ruche) in [("/Boot/BCD", bcd::Ruche::Bcd), ("/Windows/System32/config/SYSTEM", bcd::Ruche::System)] {
            let octets = match lire(p.index, debut, taille, chemin) {
                Ok(Some(o)) => o,
                Ok(None) => continue,
                Err(e) if dry => {
                    j.log(&format!("      simulation : lecture des ruches impossible ({e})"));
                    return Ok(());
                }
                Err(e) => return Err(e),
            };
            j.log(&format!("      #{} {chemin}", p.index));
            let mut h = hive::Hive::from_bytes(octets.clone()).map_err(|e| format!("{chemin} illisible : {e}"))?;
            if ruche == bcd::Ruche::Bcd {
                bcd_vus += 1;
            }
            if !h.is_clean() {
                return Err(format!(
                    "{chemin} (partition #{}) a un journal en attente (Windows mal arrêté ?) : \
                     démarre une fois la source normalement, puis recommence", p.index
                ));
            }
            let faits = bcd::recaler(&mut h, sig, &depl, ruche)?;
            for f in &faits {
                j.log(&format!("        {}\\{} : {} → {}", f.cle, f.valeur, f.ancien, f.nouveau));
            }
            if faits.is_empty() {
                j.log("        aucune référence aux partitions déplacées");
                continue;
            }
            if ruche == bcd::Ruche::Bcd {
                bcd_recales += faits.len();
            }
            if dry {
                j.log(&format!("        {} référence(s) seraient recalée(s)", faits.len()));
                continue;
            }
            // Copies dans le dossier de travail (avant / après), puis réécriture.
            let nom = chemin.rsplit('/').next().unwrap();
            let avant = ctx.workdir.join(format!("p{}-{nom}.avant", p.index));
            let apres = ctx.workdir.join(format!("p{}-{nom}", p.index));
            std::fs::write(&avant, &octets).map_err(|e| e.to_string())?;
            std::fs::write(&apres, &h.data).map_err(|e| e.to_string())?;
            {
                let ecriture = Loop::attach(j, false, &ctx.target, debut * ss, taille * ss)?;
                let (c, o) = cmd(j, false, "ntfscp", &["-f".into(), ecriture.dev.clone(), apres.to_string_lossy().into(), chemin.into()], None)?;
                if c != 0 {
                    return Err(format!("ntfscp a échoué (code {c}) : {}", o.trim()));
                }
            }
            // Relecture : le fichier sur la cible doit être exactement le nouveau.
            if lire(p.index, debut, taille, chemin)?.as_deref() != Some(&h.data[..]) {
                return Err(format!("{chemin} relu différent de ce qui a été écrit (copie gardée : {})", avant.display()));
            }
            j.log(&format!("        {} référence(s) recalée(s) ; ancienne version : {}", faits.len(), avant.display()));
        }
    }
    if bcd_vus == 0 {
        res.notes.push("aucun \\Boot\\BCD trouvé sur les partitions NTFS : si Windows ne démarre pas, « bootrec /rebuildbcd » depuis le DVD".into());
    } else if bcd_recales == 0 {
        res.notes.push("le BCD ne mentionne aucune partition déplacée (rien à changer, ou format inattendu) : si Windows ne démarre pas, « bootrec /rebuildbcd »".into());
    }
    Ok(())
}

/// Déroule le plan. `out` reçoit chaque ligne de journal (affichage).
pub fn execute(plan: &Plan, layout: &DiskLayout, ctx: &Ctx, out: &mut dyn FnMut(Event)) -> Result<Outcome, String> {
    let dry = ctx.dry_run;
    let ss = ctx.sector_size as u64;
    if !dry {
        let u = unsupported_steps(plan);
        if !u.is_empty() {
            return Err(format!("plan non exécutable en l'état : {}", u.join(" ; ")));
        }
        std::fs::create_dir_all(&ctx.workdir).map_err(|e| format!("dossier de travail : {e}"))?;
    }
    let file = if dry {
        None
    } else {
        Some(OpenOptions::new().create(true).append(true).open(ctx.workdir.join("journal.txt")).map_err(|e| e.to_string())?)
    };
    let mut j = Journal { file, out };
    let mut res = Outcome::default();

    // La source n'est JAMAIS ouverte en écriture.
    let mut src = File::open(&ctx.source).map_err(|e| format!("source : {e}"))?;
    let mut tgt: Option<File> = if dry {
        None
    } else {
        // Ni création ni troncature : la cible existe et garde sa taille.
        Some(OpenOptions::new().read(true).write(true).open(&ctx.target).map_err(|e| format!("cible : {e}"))?)
    };
    let tgt_total = match ctx.target_sectors {
        Some(n) => n,
        None => {
            let mut f = File::open(&ctx.target).map_err(|e| format!("cible : {e}"))?;
            f.seek(SeekFrom::End(0)).map_err(|e| e.to_string())? / ss
        }
    };
    let tgt_is_block = describe_target(&ctx.target).map(|t| t.is_block).unwrap_or(false);
    let src_is_block = describe_target(&ctx.source).map(|t| t.is_block).unwrap_or(false);

    // Réglages « disque fragile » sur la source, rétablis à la fin (ou par Drop).
    let mut tuning = if src_is_block {
        j.log("Source : réglages de lecture");
        Some(fragile::Tuning::apply(&ctx.source, ctx.delai_lecture, dry, &mut |l| j.log(l)))
    } else {
        if ctx.delai_lecture.is_some() {
            j.log("Source = fichier image : --read-timeout sans objet");
        }
        None
    };
    // Identité de la source (n° de série + taille) : la retrouver si elle quitte le
    // bus en pleine copie et revient sous un autre nom.
    let mut source_vue: Option<rebranche::Vu> = if src_is_block && !dry {
        std::fs::canonicalize(&ctx.source)
            .ok()
            .and_then(|c| c.file_name().map(|n| n.to_string_lossy().into_owned()))
            .and_then(|n| rebranche::vu(Path::new("/sys"), &n))
    } else {
        None
    };
    if let Some(v) = &source_vue {
        j.log(&format!("Source suivie par son n° de série ({}) : une déconnexion met la copie en pause", v.id.serie));
    } else if src_is_block && !dry {
        j.log("Source sans n° de série lisible : une déconnexion ne pourra pas être suivie");
    }
    // Reprise : ce doit être le MÊME disque source (il a pu changer de nom, et un
    // autre disque a pu prendre l'ancien).
    if let Some(v) = &source_vue {
        let f = ctx.workdir.join("source.id");
        let id = format!("{}\n{}\n", v.id.serie, v.id.octets);
        match std::fs::read_to_string(&f) {
            Ok(avant) if ctx.resume && avant != id => {
                return Err(format!(
                    "reprise refusée : {} n'est pas le disque de la copie interrompue (n° de série {} attendu, {} trouvé). Choisis le bon disque comme source",
                    ctx.source.display(),
                    avant.lines().next().unwrap_or("?"),
                    v.id.serie
                ));
            }
            _ => {
                let _ = std::fs::write(&f, &id);
            }
        }
    }
    let mut reglages_rebranches: Vec<fragile::Tuning> = Vec::new();
    // Cible = fichier image : zones illisibles (coordonnées de l'image) pour sa fiche.
    let mut zones_perdues: Vec<fiche::Zone> = Vec::new();
    let mut deconnexions = 0u32;
    let copy_opts = blkcopy::Options {
        sector: ss,
        pause_on_error: std::time::Duration::from_secs(ctx.pause_erreur.unwrap_or(0) as u64),
        ..Default::default()
    };

    let mut planned: HashMap<u32, PlannedPart> = HashMap::new();
    // Overlay de rétrécissement, vivant de l'étape de rétrécissement jusqu'à la fin.
    let mut overlay: Option<overlay::Overlay> = None;
    let mut table_writes: Vec<table::Write> = Vec::new();
    let n = plan.steps.len();

    for (i, step) in plan.steps.iter().enumerate() {
        if ctx.cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed)) {
            return Err("annulé avant l'étape suivante — la source n'a pas été modifiée ; « Reprendre » (--resume) relance la copie là où elle en était".into());
        }
        j.step(i + 1, n, describe(step, ss));
        match step {
            Step::Precheck(m) if m.contains("SMART") => {
                if !src_is_block {
                    j.log("      source = fichier image : SMART sans objet");
                    continue;
                }
                let (_, o) = cmd(&mut j, dry, "smartctl", &["-A".into(), ctx.source.to_string_lossy().into()], None)
                    .unwrap_or((0, String::new()));
                for l in o.lines() {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    if f.len() >= 10 && ["5", "197", "198"].contains(&f[0]) {
                        if let Ok(v) = f[9].parse::<u64>() {
                            if v > 0 {
                                let msg = format!(
                                    "⚠ SMART {} = {v} : disque source abîmé — une seule copie, tout de suite{}",
                                    f[1],
                                    if ctx.delai_lecture.is_none() { " (envisager --read-timeout 3 --error-pause 5)" } else { "" }
                                );
                                j.log(&format!("      {msg}"));
                                res.notes.push(msg);
                            }
                        }
                    }
                }
            }
            Step::Precheck(_) => j.log("      (fait avant de commencer : voir l'écran de confirmation)"),

            Step::TrimTarget => {
                if ctx.resume {
                    // Le TRIM effacerait ce qui est déjà copié, que la reprise saute.
                    j.log("      reprise : TRIM sauté (il effacerait ce qui est déjà copié)");
                    continue;
                }
                if !tgt_is_block {
                    j.log("      cible = fichier image : TRIM sans objet");
                    continue;
                }
                let (c, o) = cmd(&mut j, dry, "blkdiscard", &["-f".into(), ctx.target.to_string_lossy().into()], None)?;
                if c != 0 {
                    j.log(&format!("      TRIM non pris en charge (disque dur ?) — on continue : {}", o.trim()));
                }
            }

            Step::ZapTarget => {
                if ctx.resume {
                    j.log("      reprise : on garde la cible telle quelle (la table est réécrite à l'identique)");
                    continue;
                }
                let head = 2048u64.min(tgt_total) * ss;
                let tail_off = tgt_total.saturating_sub(34) * ss;
                j.log(&format!("      zéros sur 0..{} et sur les 34 derniers secteurs", human(head)));
                if let Some(t) = tgt.as_mut() {
                    write_at(t, 0, &vec![0u8; head as usize])?;
                    write_at(t, tail_off, &vec![0u8; (34 * ss) as usize])?;
                }
            }

            Step::CopyBootArea { sectors } => {
                let b = read_at(&mut src, 0, (sectors * ss) as usize)?;
                if let Some(t) = tgt.as_mut() {
                    write_at(t, 0, &b)?;
                }
            }

            Step::WritePartitionTable { kind, parts } => {
                for p in parts {
                    planned.insert(p.src_index, p.clone());
                }
                let raw = ptable::read_raw(&mut src, ctx.sector_size).map_err(|e| e.to_string())?;
                table_writes = match kind {
                    TableKind::Gpt => table::build_gpt(&raw, parts, tgt_total, ss)?,
                    TableKind::Mbr => table::build_mbr(&raw, parts)?,
                };
                for (lba, b) in &table_writes {
                    j.log(&format!("      écrire {} à LBA {lba}", human(b.len() as u64)));
                    if let Some(t) = tgt.as_mut() {
                        write_at(t, lba * ss, b)?;
                    }
                }
            }

            Step::ShrinkOnSourceOverlay { src_index, fs, new_sectors } => {
                let sp = layout.partitions.iter().find(|p| p.index == *src_index).unwrap().clone();
                // Volume BitLocker ouvert : on part de son contenu en clair.
                let clair = bitlocker::ouvert(&ctx.source, *src_index).filter(|_| sp.flags.dechiffre);
                if sp.flags.dechiffre && clair.is_none() {
                    return Err(format!("partition #{src_index} : volume BitLocker refermé, redonne sa clé"));
                }
                let (origine, off, size) = match &clair {
                    Some(v) => (v.chemin.clone(), 0, v.octets().map_err(|e| e.to_string())?.min(sp.sectors * ss)),
                    None => (ctx.source.clone(), sp.start_lba * ss, sp.sectors * ss),
                };
                let new_bytes = new_sectors * ss;
                let mode = match ctx.overlay {
                    OverlayMode::Auto if !dry && overlay::dm_available() => OverlayMode::Dm,
                    OverlayMode::Auto if dry => OverlayMode::Dm,
                    OverlayMode::Auto => OverlayMode::Fichier,
                    m => m,
                };
                j.log(&format!(
                    "      overlay {} : la source n'est jamais écrite",
                    if mode == OverlayMode::Dm { "device-mapper (source en lecture seule + COW creux)" } else { "fichier creux (blocs utilisés copiés dans le dossier de travail)" }
                ));
                let tag = format!("p{src_index}");
                let ov = if dry {
                    j.log(&format!("      ouvrir {} en lecture seule (offset {off}, {})", origine.display(), human(size)));
                    if mode == OverlayMode::Dm {
                        j.log(&format!("      $ dmsetup create cloneur-{tag} --table '0 {} snapshot <source> <loop COW> N 8'", size / 512));
                    }
                    None
                } else if mode == OverlayMode::Dm {
                    if !overlay::dm_available() {
                        return Err("device-mapper indisponible (dmsetup / module dm_snapshot) : relance avec --overlay fichier".into());
                    }
                    Some(overlay::Overlay::dm(&origine, off, size, &ctx.workdir, &tag)?)
                } else {
                    // Fichier creux : il faut la place pour l'espace utilisé.
                    let mut lecteur = File::open(&origine).map_err(|e| format!("{} : {e}", origine.display()))?;
                    let ranges = fsprobe::used_ranges(&mut lecteur, off / ss, ss, size).map_err(|e| e.to_string())?
                        .unwrap_or_else(|| vec![(0, size)]);
                    let need: u64 = ranges.iter().map(|r| r.1).sum::<u64>() + (256 << 20);
                    if let Some(free) = overlay::free_bytes(&ctx.workdir) {
                        if free < need {
                            return Err(format!(
                                "pas assez de place dans {} pour l'overlay fichier : {} nécessaires, {} libres (--workdir ailleurs, ou --overlay dm)",
                                ctx.workdir.display(), human(need), human(free)
                            ));
                        }
                    }
                    let path = ctx.workdir.join(format!("overlay-{tag}.img"));
                    let f = File::create(&path).map_err(|e| format!("{}: {e}", path.display()))?;
                    f.set_len(size).map_err(|e| e.to_string())?;
                    let domain: Vec<(u64, u64)> = ranges.iter().map(|&(p, n)| (off + p, n)).collect();
                    let mut map = blkcopy::Mapfile::new(&domain);
                    let rep = blkcopy::run(&mut lecteur, &mut blkcopy::WriteTo(f), blkcopy::Placement { src_base: off, dst_base: 0 },
                                           &mut map, copy_opts, |_| Ok(()), |_, _, _| true)
                        .map_err(|e| format!("overlay : {e}"))?;
                    if rep.bad > 0 {
                        return Err(format!("{} illisibles sur la partition à rétrécir : clone d'abord à taille égale ou plus grande", human(rep.bad)));
                    }
                    j.log(&format!("      overlay rempli : {} copiés", human(rep.copied)));
                    Some(overlay::Overlay::fichier(path)?)
                };
                let dev = ov.as_ref().map(|o| o.dev.clone()).unwrap_or_else(|| "/dev/mapper/cloneur-…".into());
                if let Some(o) = &ov {
                    j.log(&format!("      overlay prêt : {}", o.dev));
                }
                match fs {
                    FsKind::Ntfs => {
                        let a = vec!["--no-action".into(), "--size".into(), new_bytes.to_string(), dev.clone()];
                        let (c, o) = cmd(&mut j, dry, "ntfsresize", &a, Some("y\n"))?;
                        if c != 0 {
                            return Err(format!("ntfsresize (simulation) refuse de rétrécir à {} : {}", human(new_bytes), o.trim()));
                        }
                        let (c, o) = cmd(&mut j, dry, "ntfsresize", &["--size".into(), new_bytes.to_string(), dev.clone()], Some("y\n"))?;
                        if c != 0 {
                            return Err(format!("ntfsresize a échoué (code {c}) : {}", o.trim()));
                        }
                        if !dry {
                            res.notes.push(format!(
                                "partition #{src_index} : ntfsresize marque le volume pour vérification — Windows lancera chkdsk au 1er démarrage (normal)"
                            ));
                        }
                    }
                    FsKind::Ext4 => {
                        let (c, o) = cmd(&mut j, dry, "e2fsck", &["-f".into(), "-p".into(), dev.clone()], None)?;
                        if c >= 4 {
                            return Err(format!("e2fsck a trouvé des erreurs (code {c}) : {}", o.trim()));
                        }
                        let (c, o) = cmd(&mut j, dry, "resize2fs", &[dev.clone(), format!("{}K", new_bytes / 1024)], None)?;
                        if c != 0 {
                            return Err(format!("resize2fs refuse de rétrécir à {} : {}", human(new_bytes), o.trim()));
                        }
                    }
                    other => return Err(format!("rétrécissement {} non géré", fs_name(*other))),
                }
                overlay = ov;
            }

            Step::CopyPartition { src_index, src_start, tgt_start, sectors, method, from_overlay } => {
                let bytes = sectors * ss;
                let sp = layout.partitions.iter().find(|p| p.index == *src_index).unwrap();
                if *from_overlay && dry {
                    j.log("      zones calculées sur la partition une fois rétrécie");
                    continue;
                }
                let en_clair = sp.flags.dechiffre && !*from_overlay;
                // Le volume en clair peut être un peu plus court que sa partition.
                let mut limite = bytes;
                // Lecteur : la source brute, ou l'overlay rétréci (lu depuis son début).
                let (mut reader, base) = if *from_overlay {
                    let o = overlay.as_ref().ok_or("overlay de rétrécissement absent")?;
                    (File::open(&o.dev).map_err(|e| format!("{} : {e}", o.dev))?, 0u64)
                } else if en_clair {
                    // Volume BitLocker ouvert, sur le disque sous son nom actuel.
                    let disque = match source_vue.as_ref().and_then(|v| rebranche::retrouver(Path::new("/sys"), &v.id)) {
                        Some(v) if ctx.source.canonicalize().ok().and_then(|c| c.file_name().map(|n| n.to_owned())).as_deref() != Some(std::ffi::OsStr::new(&v.nom)) => {
                            let c = PathBuf::from("/dev").join(&v.nom);
                            source_vue = Some(v);
                            c
                        }
                        _ => ctx.source.clone(),
                    };
                    let v = bitlocker::assurer(&ctx.source, *src_index, &disque).map_err(|e| format!("partition #{src_index} : {e}"))?;
                    limite = limite.min(v.octets().map_err(|e| e.to_string())?);
                    j.log(&format!("      BitLocker déchiffré à la volée ({}) : la copie est en clair", v.chemin.display()));
                    (File::open(&v.chemin).map_err(|e| format!("{} : {e}", v.chemin.display()))?, 0u64)
                } else {
                    // La source sous son nom actuel (elle a pu revenir sous un autre).
                    let f = match source_vue.as_ref().and_then(|v| rebranche::retrouver(Path::new("/sys"), &v.id)) {
                        Some(v) => {
                            let chemin = PathBuf::from("/dev").join(&v.nom);
                            source_vue = Some(v);
                            File::open(&chemin).map_err(|e| format!("{} : {e}", chemin.display()))?
                        }
                        None => src.try_clone().map_err(|e| e.to_string())?,
                    };
                    (f, src_start * ss)
                };
                let ranges = match method {
                    CopyMethod::UsedBlocksOnly => {
                        match fsprobe::used_ranges(&mut reader, base / ss, ss, bytes).map_err(|e| e.to_string())? {
                            Some(r) => r,
                            None => {
                                j.log(&format!("      {} : copie des blocs utilisés pas encore gérée → copie intégrale", fs_name(sp.fs)));
                                vec![(0, bytes)]
                            }
                        }
                    }
                    CopyMethod::Full => vec![(0, bytes)],
                };
                let ranges: Vec<(u64, u64)> = ranges.into_iter().filter(|r| r.0 < limite).map(|(p, n)| (p, n.min(limite - p))).collect();
                let todo: u64 = ranges.iter().map(|r| r.1).sum();
                j.log(&format!("      {} zone(s), {} à lire sur {}", ranges.len(), human(todo), human(bytes)));
                if dry {
                    continue;
                }
                let domain: Vec<(u64, u64)> = ranges.iter().map(|&(p, n)| (base + p, n)).collect();
                let mpath = ctx.workdir.join(format!("partition-{src_index}{}.map", if *from_overlay { "-overlay" } else if en_clair { "-clair" } else { "" }));
                // L'overlay est reconstruit à chaque lancement : pas de reprise dessus.
                let mut map = if ctx.resume && mpath.exists() && !*from_overlay {
                    let m = blkcopy::Mapfile::load(&mpath).map_err(|e| e.to_string())?;
                    let tot: u64 = m.blocks.iter().map(|b| b.size).sum();
                    if tot != todo {
                        return Err(format!("{} ne correspond pas à cette copie (source changée ?)", mpath.display()));
                    }
                    j.log(&format!("      reprise : {} déjà copiés", human(m.total(blkcopy::Status::Finished))));
                    m
                } else {
                    blkcopy::Mapfile::new(&domain)
                };
                let t = tgt.take().unwrap();
                let mut sink = blkcopy::WriteTo(t);
                let (mut t_prog, mut t_map) = (Instant::now() - Duration::from_secs(9), Instant::now() - Duration::from_secs(9));
                let cancel = ctx.cancel.clone();
                let part = *src_index;
                // Les événements partent de deux endroits (progression, et la source
                // pendant une déconnexion), jamais en même temps : un RefCell suffit.
                let sortie = std::cell::RefCell::new(&mut *j.out);
                let nouveaux_reglages = std::cell::RefCell::new(Vec::new());
                let delai = ctx.delai_lecture;
                let mut reader = rebranche::Rebranchable::suivant(
                    reader,
                    source_vue.clone(),
                    ctx.cancel.clone(),
                );
                // L'overlay « fichier » est déjà une copie complète : plus besoin du disque.
                if *from_overlay && !overlay.as_ref().is_some_and(|o| o.sur_source()) {
                    reader = rebranche::Rebranchable::suivant(
                        File::open(&overlay.as_ref().unwrap().dev).map_err(|e| e.to_string())?,
                        None,
                        ctx.cancel.clone(),
                    );
                }
                reader.indirecte = *from_overlay || en_clair;
                reader.sans_retour = *from_overlay;
                let perdue = reader.perdue.clone();
                reader.signaler = Box::new(|t, present| {
                    (sortie.borrow_mut())(Event::Source { present, text: t.to_string() });
                });
                reader.rebranche = Box::new(|nom| {
                    let p = PathBuf::from("/dev").join(nom);
                    let mut msgs = Vec::new();
                    let t = fragile::Tuning::apply(&p, delai, false, &mut |l| msgs.push(l.to_string()));
                    nouveaux_reglages.borrow_mut().push(t);
                    let mut o = sortie.borrow_mut();
                    for m in msgs {
                        (o)(Event::Log { text: m.trim_start().to_string() });
                    }
                });
                if en_clair {
                    let index = *src_index;
                    reader.ouvrir = Some(Box::new(move |disque| {
                        bitlocker::assurer(&ctx.source, index, disque)
                            .map_err(std::io::Error::other)
                            .and_then(|v| File::open(&v.chemin))
                    }));
                }
                let rep = blkcopy::run(
                    &mut reader,
                    &mut sink,
                    blkcopy::Placement { src_base: base, dst_base: tgt_start * ss },
                    &mut map,
                    copy_opts,
                    |m| m.save(&mpath),
                    |done, total, m| {
                        let fini = done >= total;
                        if fini || t_prog.elapsed() >= Duration::from_millis(250) {
                            t_prog = Instant::now();
                            (sortie.borrow_mut())(Event::Progress { part, done, total });
                        }
                        if fini || t_map.elapsed() >= Duration::from_secs(1) {
                            t_map = Instant::now();
                            (sortie.borrow_mut())(Event::Strip { part, cells: strip(m, base, bytes, 240) });
                        }
                        !perdue.get() && !cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed))
                    },
                )
                .map_err(|e| if e.kind() == std::io::ErrorKind::Interrupted {
                    format!("copie de #{part} annulée — carte sauvée ({}) : « Reprendre » (--resume) repart de là", mpath.display())
                } else {
                    format!("copie : {e}")
                });
                let coupures = reader.coupures;
                let attente = reader.attente;
                if !*from_overlay {
                    if let Some(v) = reader.suivi() {
                        source_vue = Some(v.clone());
                    }
                }
                drop(reader);
                reglages_rebranches.extend(nouveaux_reglages.into_inner());
                drop(sortie);
                if perdue.get() {
                    return Err(format!(
                        "la source s'est déconnectée pendant la copie de #{part} rétrécie, qui ne peut pas reprendre en route : rebranche-la et relance (ou fais d'abord une image à taille égale, qui, elle, survit aux déconnexions)"
                    ));
                }
                let rep = rep?;
                deconnexions += coupures;
                if !tgt_is_block {
                    for b in map.blocks.iter().filter(|b| b.status == blkcopy::Status::Bad) {
                        zones_perdues.push(fiche::Zone { debut: b.pos - base + tgt_start * ss, octets: b.size });
                    }
                }
                if coupures > 0 {
                    j.log(&format!("      {coupures} déconnexion(s) de la source, {} s d'attente au total", attente.as_secs()));
                    res.notes.push(format!(
                        "la source s'est déconnectée {coupures} fois pendant la copie de #{part} : disque ou alimentation à surveiller (SMART, câble, chaleur)"
                    ));
                }
                (j.out)(Event::Strip { part, cells: strip(&map, base, bytes, 240) });
                let t = sink.0;
                // Une cible lente a pu garder beaucoup de données en attente en mémoire.
                j.log("      écriture de la fin sur la cible (peut être long si elle est lente)…");
                t.sync_all().map_err(|e| e.to_string())?;
                tgt = Some(t);
                j.log(&format!("      copié {}, illisible {} ({} erreurs de lecture)", human(rep.copied), human(rep.bad), rep.read_errors));
                if rep.bad > 0 {
                    res.bad_bytes += rep.bad;
                    res.notes.push(format!(
                        "partition #{src_index} : {} illisibles, mis à zéro sur la cible (voir {}) — vérification du FS recommandée",
                        human(rep.bad), mpath.display()
                    ));
                }
            }

            Step::FixNtfsHiddenSectors { tgt_index, new_start } => {
                let pp = planned.get(tgt_index).ok_or("partition inconnue")?.clone();
                if *new_start > u32::MAX as u64 {
                    return Err("hidden sectors > 2^32 : impossible à écrire dans le secteur de boot NTFS".into());
                }
                let off = pp.start_lba * ss;
                if let Some(t) = tgt.as_mut() {
                    let mut boot = read_at(t, off, ss as usize)?;
                    if &boot[3..11] != b"NTFS    " {
                        return Err(format!("partition #{tgt_index} : pas de secteur de boot NTFS sur la cible"));
                    }
                    let old = u32::from_le_bytes(boot[0x1C..0x20].try_into().unwrap());
                    boot[0x1C..0x20].copy_from_slice(&(*new_start as u32).to_le_bytes());
                    write_at(t, off, &boot)?;
                    // Copie de secours du boot : au secteur « total_sectors » (formatage
                    // Windows, où c'est aussi le dernier secteur), ou sur le dernier secteur
                    // de la partition (après un ntfsresize). On recale celles qui existent.
                    let tot = u64::from_le_bytes(boot[0x28..0x30].try_into().unwrap());
                    let mut cands = vec![tot, pp.sectors - 1];
                    cands.dedup();
                    let mut n_secours = 0;
                    for sec in cands.into_iter().filter(|&s| s > 0 && s < pp.sectors) {
                        let boff = off + sec * ss;
                        let mut b2 = read_at(t, boff, ss as usize)?;
                        if &b2[3..11] == b"NTFS    " {
                            b2[0x1C..0x20].copy_from_slice(&(*new_start as u32).to_le_bytes());
                            write_at(t, boff, &b2)?;
                            n_secours += 1;
                        }
                    }
                    j.log(&format!("      hidden sectors : {old} → {new_start} (boot principal + {n_secours} copie(s) de secours)"));
                }
            }

            Step::ResizeFs { tgt_index, fs, new_sectors, .. } => {
                let pp = planned.get(tgt_index).ok_or("partition inconnue")?.clone();
                if let Some(t) = tgt.as_mut() {
                    t.sync_all().map_err(|e| e.to_string())?;
                }
                let lp = Loop::attach(&mut j, dry, &ctx.target, pp.start_lba * ss, new_sectors * ss)?;
                match fs {
                    FsKind::Ext4 => {
                        let (c, o) = cmd(&mut j, dry, "e2fsck", &["-f".into(), "-p".into(), lp.dev.clone()], None)?;
                        if c >= 4 {
                            return Err(format!("e2fsck a trouvé des erreurs (code {c}) : {}", o.trim()));
                        }
                        let (c, o) = cmd(&mut j, dry, "resize2fs", &[lp.dev.clone()], None)?;
                        if c != 0 {
                            return Err(format!("resize2fs a échoué (code {c}) : {}", o.trim()));
                        }
                    }
                    FsKind::Ntfs => {
                        let (c, o) = cmd(&mut j, dry, "ntfsresize", &["--no-action".into(), lp.dev.clone()], Some("y\n"))?;
                        if c != 0 {
                            return Err(format!("ntfsresize (simulation) refuse : {}", o.trim()));
                        }
                        let (c, o) = cmd(&mut j, dry, "ntfsresize", &[lp.dev.clone()], Some("y\n"))?;
                        if c != 0 {
                            return Err(format!("ntfsresize a échoué (code {c}) : {}", o.trim()));
                        }
                        if !dry {
                            res.notes.push(format!(
                                "partition #{tgt_index} : ntfsresize marque le volume pour vérification — Windows lancera chkdsk au 1er démarrage (normal)"
                            ));
                        }
                    }
                    other => return Err(format!("redimensionnement {} non géré", fs_name(*other))),
                }
            }

            Step::FixBcdOffsets => {
                recaler_windows(&mut j, dry, ctx, layout, &planned, tgt.as_mut(), &mut res)?;
            }

            Step::WriteGptBackup { .. } => {
                if let (Some(t), [.., (be, bytes_e), (bh, bytes_h)]) = (tgt.as_mut(), table_writes.as_slice()) {
                    write_at(t, be * ss, bytes_e)?;
                    write_at(t, bh * ss, bytes_h)?;
                    t.sync_all().map_err(|e| e.to_string())?;
                }
            }

            Step::Verify => {
                if dry {
                    j.log("      relire la table de la cible ; ntfsresize --info / e2fsck -fn sur chaque partition");
                    continue;
                }
                let mut t = tgt.take().unwrap();
                t.sync_all().map_err(|e| e.to_string())?;
                let back = ptable::read_layout(&mut t, ctx.sector_size, tgt_total).map_err(|e| format!("relecture : {e}"))?;
                tgt = Some(t);
                for pp in planned.values() {
                    let ok = back.partitions.iter().any(|b| b.start_lba == pp.start_lba && b.sectors == pp.sectors);
                    if !ok {
                        return Err(format!("vérification : partition #{} absente ou mal placée sur la cible", pp.src_index));
                    }
                }
                j.log(&format!("      table relue : {} partitions conformes au plan", back.partitions.len()));
                let mut parts: Vec<&PlannedPart> = planned.values().collect();
                parts.sort_by_key(|p| p.start_lba);
                for pp in parts.into_iter().filter(|p| matches!(p.fs, FsKind::Ntfs | FsKind::Ext4)) {
                    // Copiée chiffrée : rien à contrôler sans la clé, sinon qu'elle est là.
                    if let Some(t) = tgt.as_mut() {
                        if fsprobe::bitlocker::est_bitlocker(&read_at(t, pp.start_lba * ss, ss as usize)?) {
                            j.log(&format!("      #{} BitLocker : copiée chiffrée, contenu non contrôlable sans la clé", pp.src_index));
                            continue;
                        }
                    }
                    // Pas redimensionnée : on n'a fait que recopier. Des erreurs viennent alors
                    // de la source (ou de ses secteurs illisibles), pas du clonage : on
                    // prévient, sans déclarer raté un clone fidèle.
                    let telle_quelle = layout.partitions.iter().any(|q| q.index == pp.src_index && q.sectors == pp.sectors);
                    let lp = Loop::attach(&mut j, dry, &ctx.target, pp.start_lba * ss, pp.sectors * ss)?;
                    match pp.fs {
                        FsKind::Ntfs => {
                            let (c, o) = cmd(&mut j, dry, "ntfsresize", &["--info".into(), "--force".into(), lp.dev.clone()], None)?;
                            if c != 0 && telle_quelle {
                                j.log(&format!("      #{} NTFS : erreurs selon ntfsresize : {}", pp.src_index, o.trim()));
                                res.notes.push(format!("partition #{} : copiée telle quelle, mais son NTFS a des erreurs, sans doute déjà là sur la source : chkdsk /f sur la copie", pp.src_index));
                                continue;
                            }
                            if c != 0 {
                                return Err(format!("partition #{} : NTFS incohérent selon ntfsresize : {}", pp.src_index, o.trim()));
                            }
                            j.log(&format!("      #{} NTFS : cohérent", pp.src_index));
                        }
                        FsKind::Ext4 => {
                            let (c, o) = cmd(&mut j, dry, "e2fsck", &["-f".into(), "-n".into(), lp.dev.clone()], None)?;
                            if c != 0 && telle_quelle {
                                j.log(&format!("      #{} ext4 : erreurs selon e2fsck : {}", pp.src_index, o.trim()));
                                res.notes.push(format!("partition #{} : copiée telle quelle, mais son ext4 a des erreurs, sans doute déjà là sur la source : e2fsck -f sur la copie", pp.src_index));
                                continue;
                            }
                            if c != 0 {
                                return Err(format!("partition #{} : e2fsck signale des erreurs : {}", pp.src_index, o.trim()));
                            }
                            j.log(&format!("      #{} ext4 : propre", pp.src_index));
                        }
                        _ => {}
                    }
                }
                if tgt_is_block {
                    let _ = cmd(&mut j, dry, "blockdev", &["--rereadpt".into(), ctx.target.to_string_lossy().into()], None);
                }
            }
        }
    }
    if let Some(t) = tuning.as_mut() {
        j.log("Source : réglages rétablis");
        t.restore(&mut |l| j.log(l));
    }
    for t in reglages_rebranches.iter_mut() {
        t.restore(&mut |l| j.log(l));
    }
    if !dry && !tgt_is_block {
        match ecrire_fiche(ctx, layout, &planned, source_vue.as_ref(), zones_perdues, deconnexions) {
            Ok(p) => {
                j.log(&format!("Fiche de l'image : {}", p.display()));
                fiche::rendre_a_l_utilisateur(&ctx.target);
                fiche::rendre_a_l_utilisateur(&p);
            }
            Err(e) => res.notes.push(format!("fiche de l'image non écrite : {e}")),
        }
    }
    Ok(res)
}

/// Fiche d'une image créée par le cloneur (origine, zones perdues). Si la source est
/// elle-même une image avec fiche, son origine et ses zones perdues sont reprises
/// (zones déplacées avec leur partition).
fn ecrire_fiche(
    ctx: &Ctx,
    src: &DiskLayout,
    planned: &HashMap<u32, PlannedPart>,
    vue: Option<&rebranche::Vu>,
    mut zones: Vec<fiche::Zone>,
    deconnexions: u32,
) -> Result<PathBuf, String> {
    let ss = ctx.sector_size as u64;
    let parent = fiche::lire(&ctx.source);
    let origine = match (&parent, vue) {
        (Some(f), _) => f.origine.clone(),
        (None, v) => {
            let nom = v.map(|v| v.nom.clone()).unwrap_or_default();
            let lire = |x: &str| std::fs::read_to_string(format!("/sys/class/block/{nom}/device/{x}")).map(|s| s.trim().to_string()).unwrap_or_default();
            let smart = crate::disques::smart(&ctx.source.to_string_lossy()).map(|s| {
                let mut v = Vec::new();
                if s.passed == Some(false) { v.push("verdict SMART : ÉCHEC".to_string()); }
                if let Some(n) = s.reallocated.filter(|n| *n > 0) { v.push(format!("{n} secteurs réalloués")); }
                if let Some(n) = s.pending.filter(|n| *n > 0) { v.push(format!("{n} secteurs en attente")); }
                if let Some(n) = s.uncorrectable.filter(|n| *n > 0) { v.push(format!("{n} incorrigibles")); }
                if let Some(t) = s.temperature { v.push(format!("{t} °C")); }
                if v.len() <= 1 && !s.worrying() { v.insert(0, "correct".into()); }
                v.join(", ")
            }).unwrap_or_default();
            fiche::DisqueOrigine {
                chemin: ctx.source.display().to_string(),
                modele: lire("model"),
                serie: v.map(|v| v.id.serie.clone()).unwrap_or_default(),
                octets: src.total_sectors * ss,
                smart,
            }
        }
    };
    if let Some(f) = &parent {
        for z in &f.illisibles {
            if let Some(p) = src.partitions.iter().find(|p| z.debut >= p.start_lba * ss && z.debut < (p.start_lba + p.sectors) * ss) {
                if let Some(pp) = planned.get(&p.index) {
                    let rel = z.debut - p.start_lba * ss;
                    if rel < pp.sectors * ss {
                        zones.push(fiche::Zone { debut: pp.start_lba * ss + rel, octets: z.octets.min(pp.sectors * ss - rel) });
                    }
                }
            }
        }
    }
    zones.sort_by_key(|z| z.debut);
    let octets = std::fs::metadata(&ctx.target).map(|m| m.len()).map_err(|e| e.to_string())?;
    let f = fiche::Fiche {
        format: fiche::FORMAT.into(),
        creee: fiche::maintenant(),
        logiciel: format!("cloneur {}", env!("CARGO_PKG_VERSION")),
        origine,
        octets,
        secteur: ctx.sector_size,
        illisibles: zones,
        deconnexions: deconnexions + parent.map(|f| f.deconnexions).unwrap_or(0),
    };
    fiche::ecrire(&ctx.target, &f).map_err(|e| e.to_string())
}
