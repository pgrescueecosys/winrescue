//! `cloneur` — CLI du cloneur « resize-aware ».
//!
//!   cloneur disks                                       inventaire des disques
//!   cloneur plan <source> --to <taille|périphérique>      affiche le plan (lecture seule)
//!   cloneur run  <source> --to <périphérique|image> [options]
//!   cloneur windows <disque>                            références BCD / lettres (lecture seule)
//!   cloneur bitlocker <disque>                          protections BitLocker, où trouver la clé
//!   cloneur server                                      aide root de l'interface (via pkexec)
//!
//! Options (en anglais ; les anciens noms français restent acceptés) :
//!   --dry-run              déroule le plan sans rien écrire (lectures seules)
//!   --resize N             partition qui prend (ou rend) la place (plan et run)
//!   --size T               taille imposée à cette partition (plan et run)
//!   --decrypt N[:FICHIER]  ouvre la partition BitLocker N et la copie EN CLAIR (plan et run) :
//!                          clé demandée au clavier, ou lue dans FICHIER (.BEK, ou .txt de
//!                          Windows). Répétable. Jamais de clé dans la commande elle-même.
//!   --create-image [TAILLE] crée l'image cible (fichier creux) si elle n'existe pas ;
//!                          sans TAILLE : celle de la source
//!   --workdir DOSSIER      cartes de reprise + journal (défaut : <image>.cloneur/ à côté de
//!                          l'image ; /var/tmp/cloneur/<nom> si la cible est un disque)
//!   --overlay MODE         rétrécissement : auto (défaut), dm (device-mapper), file
//!   --read-timeout N       disque fragile : abandonner un secteur au bout de N s
//!                          (SCT ERC du disque + délai du noyau ; rétablis à la fin)
//!   --error-pause S        disque fragile : pause de S s après chaque erreur de lecture
//!   --resume               reprend une copie interrompue (mapfiles du dossier de travail)
//!   --confirm JETON        confirmation non interactive (scripts, tests)
//!   --sector-size 512      taille de secteur logique (images)
//!
//! Exemples :
//!   cloneur plan /dev/sda --to /dev/nvme0n1
//!   cloneur run  /dev/sda --to /dev/nvme0n1 --dry-run
//!   sudo cloneur run disque.img --to copie.img --create-image 1T

use std::fs::File;
use std::io::{BufRead, IsTerminal, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use clonecore::{DiskLayout, PartRole, Plan, Step, TargetDisk};
use executor::texte::{fs_fr, human, refusal_fr, role_fr, warning_fr};

mod serveur;

/// Image que l'on vient de créer, tant que la copie n'est pas confirmée.
static IMAGE_NEUVE: std::sync::Mutex<Option<PathBuf>> = std::sync::Mutex::new(None);
fn image_neuve() -> std::sync::MutexGuard<'static, Option<PathBuf>> {
    IMAGE_NEUVE.lock().unwrap_or_else(|e| e.into_inner())
}

/// Quitte en refermant d'abord les volumes BitLocker ouverts.
fn exit(code: i32) -> ! {
    // Image créée pour ce clonage, mais refusée avant la copie : on ne laisse pas un
    // fichier vide derrière.
    if let Some(p) = image_neuve().take() {
        let _ = std::fs::remove_file(p);
    }
    executor::bitlocker::fermer_tout();
    std::process::exit(code)
}

struct Args {
    cmd: String,
    source: String,
    to: String,
    sector_size: u32,
    dry_run: bool,
    creer: Option<String>,
    travail: Option<PathBuf>,
    overlay: executor::OverlayMode,
    delai: Option<u32>,
    pause: Option<u32>,
    reprendre: bool,
    confirmer: Option<String>,
    redim: Option<u32>,
    taille: Option<String>,
    /// Partitions BitLocker à ouvrir, avec leur fichier de clé éventuel.
    dechiffrer: Vec<(u32, Option<PathBuf>)>,
}

/// Texte de l'aide (le même pour -h et pour une commande mal tapée).
const AIDE: &str = "usage :\n  cloneur disks\n  cloneur windows <disque>   (références du BCD et des lettres aux partitions, lecture seule)\n  cloneur bitlocker <disque>   (protections des partitions BitLocker, et où trouver la clé)\n  cloneur server   (pour l'interface, via pkexec)\n  cloneur plan <source> --to <taille|périphérique> [--resize N] [--size T] [--decrypt N[:FICHIER]]\n  cloneur run  <source> --to <périphérique|image> [--dry-run] [--resize N] [--size T] [--decrypt N[:FICHIER]] [--create-image [TAILLE]] [--workdir DOSSIER] [--overlay auto|dm|file] [--read-timeout N] [--error-pause S] [--resume] [--confirm JETON]\n\n--decrypt N : ouvre la partition BitLocker N (clé demandée, ou lue dans FICHIER : .BEK ou .txt de Windows) et la copie en clair.\n--create-image : crée le fichier image ; sans TAILLE, celle de la source.\n--workdir : cartes de reprise et journal ; par défaut à côté de l'image, ou dans /var/tmp/cloneur pour un disque.\nLes anciens noms français (disques, --creer-image, --reprendre…) restent acceptés.\nDétails : /usr/share/doc/cloneur/README.md (ou README.md des sources).";

/// Erreur de syntaxe : l'aide sur la sortie d'erreur, code 2.
fn usage() -> ! {
    eprintln!("{AIDE}");
    exit(2);
}


fn parse_args() -> Args {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 2 || !["plan", "run"].contains(&a[1].as_str()) {
        usage();
    }
    let mut r = Args {
        cmd: a[1].clone(), source: String::new(), to: String::new(), sector_size: 512,
        dry_run: false, creer: None, travail: None, overlay: executor::OverlayMode::Auto, delai: None, pause: None, reprendre: false, confirmer: None, redim: None, taille: None, dechiffrer: vec![],
    };
    let mut i = 2;
    let val = |i: usize| a.get(i + 1).cloned().unwrap_or_else(|| usage());
    while i < a.len() {
        match a[i].as_str() {
            "--to" => { r.to = val(i); i += 2; }
            "--sector-size" => { r.sector_size = val(i).parse().unwrap_or_else(|_| usage()); i += 2; }
            "--dry-run" => { r.dry_run = true; i += 1; }
            "--resize" | "--redim" => { r.redim = Some(val(i).trim_start_matches('#').parse().unwrap_or_else(|_| usage())); i += 2; }
            "--size" | "--taille" => { r.taille = Some(val(i)); i += 2; }
            "--decrypt" => {
                let v = val(i);
                let (n, f) = match v.split_once(':') {
                    Some((n, f)) => (n, Some(PathBuf::from(f))),
                    None => (v.as_str(), None),
                };
                r.dechiffrer.push((n.trim_start_matches('#').parse().unwrap_or_else(|_| usage()), f));
                i += 2;
            }
            // Taille facultative : sans elle (« »), celle de la source.
            "--create-image" | "--creer-image" => match a.get(i + 1).filter(|x| !x.starts_with("--")) {
                Some(t) => { r.creer = Some(t.clone()); i += 2; }
                None => { r.creer = Some(String::new()); i += 1; }
            },
            "--workdir" | "--travail" => { r.travail = Some(PathBuf::from(val(i))); i += 2; }
            "--read-timeout" | "--delai-lecture" => { r.delai = Some(val(i).parse().ok().filter(|&n: &u32| (1..=120).contains(&n)).unwrap_or_else(|| usage())); i += 2; }
            "--error-pause" | "--pause-erreur" => { r.pause = Some(val(i).parse().ok().filter(|&n: &u32| n <= 600).unwrap_or_else(|| usage())); i += 2; }
            "--overlay" => {
                r.overlay = match val(i).as_str() {
                    "auto" => executor::OverlayMode::Auto,
                    "dm" => executor::OverlayMode::Dm,
                    "file" | "fichier" => executor::OverlayMode::Fichier,
                    _ => usage(),
                };
                i += 2;
            }
            "--resume" | "--reprendre" => { r.reprendre = true; i += 1; }
            "--confirm" | "--confirmer" => { r.confirmer = Some(val(i)); i += 2; }
            s if s.starts_with("--") => usage(),
            s if r.source.is_empty() => { r.source = s.to_string(); i += 1; }
            _ => usage(),
        }
    }
    if r.source.is_empty() || r.to.is_empty() {
        usage();
    }
    r
}

fn main() {
    // -h / --help n'importe où : l'aide demandée, sur la sortie normale, code 0.
    if std::env::args().skip(1).any(|a| a == "-h" || a == "--help" || a == "help" || a == "aide") {
        println!("{AIDE}");
        return;
    }
    match std::env::args().nth(1).as_deref() {
        Some("server") | Some("serveur") => serveur::main(),
        Some("disks") | Some("disques") => return disques(),
        Some("windows") => {
            let Some(d) = std::env::args().nth(2) else { usage() };
            let layout = executor::disques::read_layout(std::path::Path::new(&d), 512).unwrap_or_else(|e| {
                eprintln!("lecture de la table : {e}");
                exit(1)
            });
            match executor::references_windows(std::path::Path::new(&d), &layout) {
                Ok(l) => l.iter().for_each(|x| println!("{x}")),
                Err(e) => {
                    eprintln!("{e}");
                    exit(1)
                }
            }
            return;
        }
        Some("bitlocker") => {
            let Some(d) = std::env::args().nth(2) else { usage() };
            return bitlocker(&d);
        }
        _ => {}
    }
    let a = parse_args();
    // Ctrl-C (ou fermeture du terminal) : pendant la copie, arrêt propre avec la carte
    // sauvée ; sinon, ou au 2e appui, on quitte. Les volumes ouverts sont refermés.
    let annuler = Arc::new(AtomicBool::new(false));
    let en_copie = Arc::new(AtomicBool::new(false));
    {
        let (annuler, en_copie) = (annuler.clone(), en_copie.clone());
        let _ = ctrlc::set_handler(move || {
            if !en_copie.load(Ordering::SeqCst) || annuler.swap(true, Ordering::SeqCst) {
                exit(130);
            }
            eprintln!("\nArrêt demandé : fin du bloc en cours, carte sauvée… (Ctrl-C encore : quitter tout de suite)");
        });
    }
    let ss = a.sector_size as u64;

    // --create-image : la cible n'existe pas encore. En dry-run on ne la crée pas
    // (rien n'est écrit), on raisonne sur la taille demandée.
    let mut virtual_target: Option<u64> = None;
    if let Some(t) = &a.creer {
        if !std::path::Path::new(&a.to).exists() {
            let bytes = if t.is_empty() {
                device_or_file_sectors(&a.source, ss).unwrap_or_else(|e| { eprintln!("source illisible ({}) : {e}", a.source); exit(1) }) * ss
            } else {
                parse_human(t).unwrap_or_else(|| { eprintln!("taille invalide : {t}"); exit(2) })
            };
            if a.dry_run || a.cmd == "plan" {
                virtual_target = Some(bytes / ss);
            } else {
                File::create(&a.to).and_then(|f| f.set_len(bytes)).unwrap_or_else(|e| { eprintln!("création de {} : {e}", a.to); exit(1) });
                *image_neuve() = Some(PathBuf::from(&a.to));
            }
        }
    }

    let src_total = device_or_file_sectors(&a.source, ss).unwrap_or_else(|e| { eprintln!("source illisible ({}) : {e}", a.source); exit(1) });
    let tgt_total = if let Some(n) = virtual_target {
        Ok(n)
    } else if a.cmd == "plan" {
        parse_size_or_device(&a.to, ss)
    } else {
        device_or_file_sectors(&a.to, ss)
    }
    .unwrap_or_else(|e| { eprintln!("cible invalide ({}) : {e}", a.to); exit(1) });

    let mut f = File::open(&a.source).unwrap_or_else(|e| { eprintln!("ouverture source : {e}"); exit(1) });
    let mut layout = ptable::read_layout(&mut f, a.sector_size, src_total).unwrap_or_else(|e| { eprintln!("lecture de la table : {e}"); exit(1) });
    let src = std::path::Path::new(&a.source);
    for (n, fichier) in &a.dechiffrer {
        if let Err(e) = ouvrir_bitlocker(src, &layout, *n, fichier.as_deref()) {
            eprintln!("✗ {e}");
            exit(1);
        }
    }
    if let Err(e) = executor::bitlocker::appliquer(src, &mut layout) {
        eprintln!("✗ {e}");
        exit(1);
    }
    print_source(&a.source, &layout, ss);
    for p in layout.partitions.iter().filter(|p| p.flags.bitlocker) {
        println!("   → #{0} est verrouillée : « --decrypt {0} » la copie en clair (et redimensionnable) si tu as sa clé ;\n     « cloneur bitlocker {1} » dit où la trouver", p.index, a.source);
    }
    if let Some(r) = executor::disques::source_rw_mount(std::path::Path::new(&a.source)) {
        println!("\n✗ Clonage REFUSÉ :\n   - {r}");
        exit(1);
    }
    println!("Cible  : {}  ({})\n", a.to, human(tgt_total * ss));

    let choix = clonecore::Choix {
        redim: a.redim,
        taille: a.taille.as_deref().map(|t| parse_human(t).unwrap_or_else(|| usage()).div_ceil(ss)),
    };
    let p = match clonecore::plan_avec(&layout, &TargetDisk { sector_size: a.sector_size, total_sectors: tgt_total }, &choix) {
        Ok(p) => p,
        Err(refusals) => {
            println!("✗ Clonage REFUSÉ :");
            for r in &refusals {
                println!("   - {}", refusal_fr(r, ss));
            }
            exit(1);
        }
    };
    print_plan(&p, ss, &layout);
    if a.cmd == "plan" {
        executor::bitlocker::fermer_tout();
        return;
    }

    let ctx = executor::Ctx {
        source: PathBuf::from(&a.source),
        target: PathBuf::from(&a.to),
        sector_size: a.sector_size,
        dry_run: a.dry_run,
        // Un dossier par cible, pour --resume.
        workdir: a.travail.clone().unwrap_or_else(|| executor::travail::par_defaut(std::path::Path::new(&a.to), a.reprendre)),
        resume: a.reprendre,
        target_sectors: virtual_target,
        overlay: a.overlay,
        delai_lecture: a.delai,
        pause_erreur: a.pause,
        cancel: Some(annuler.clone()),
    };

    if a.dry_run {
        println!("\n=== DRY-RUN : rien n'est écrit ===");
    } else {
        let u = executor::unsupported_steps(&p);
        if !u.is_empty() {
            eprintln!("\n✗ Ce plan n'est pas encore exécutable : {}", u.join(" ; "));
            eprintln!("  (relance avec --dry-run pour voir ce qui serait fait)");
            exit(1);
        }
        let info = executor::preflight(&ctx.source, &ctx.target).unwrap_or_else(|e| { eprintln!("\n✗ Garde-fou : {e}"); exit(1) });
        if let Some(ls) = info.logical_sector {
            if ls != a.sector_size {
                eprintln!("\n✗ La cible a des secteurs de {ls} o, la source de {} o : non géré.", a.sector_size);
                exit(1);
            }
        }
        let neuve = image_neuve().is_some();
        // Reprise d'une image : seulement s'il y a bien une carte à reprendre. Pour un
        // disque, on garde la confirmation complète (un autre a pu prendre son nom).
        let reprise = !neuve && ctx.resume && info.path.is_file()
            && executor::travail::reprenable(&ctx.workdir);
        if reprise {
            println!("\nReprise de l'image : {}", info.path.display());
            println!("  Ce qui est déjà copié est gardé, la copie continue.");
        } else if neuve {
            let place: u64 = p.steps.iter().filter_map(|s| match s {
                Step::CopyPartition { src_index, sectors, method, .. } => Some(
                    layout.partitions.iter().find(|q| q.index == *src_index)
                        .and_then(|q| q.used_bytes)
                        .filter(|_| *method == clonecore::CopyMethod::UsedBlocksOnly)
                        .unwrap_or(sectors * ss),
                ),
                _ => None,
            }).sum();
            println!("\nNouvelle image : {}", info.path.display());
            println!("  taille {}, place réellement occupée : {} au plus. Rien n'est effacé.", human(info.size_bytes), human(place));
        } else {
            println!("\n╔══ {} ══", if info.path.is_file() { "CETTE IMAGE EXISTE DÉJÀ : SON CONTENU VA ÊTRE REMPLACÉ" } else { "TOUT LE CONTENU DE LA CIBLE VA ÊTRE EFFACÉ" });
            println!("║ {}", info.path.display());
            if let Some(m) = &info.model { println!("║ modèle : {m}"); }
            if let Some(s) = &info.serial { println!("║ n° de série : {s}"); }
            println!("║ taille : {}", human(info.size_bytes));
            println!("╚═════════════════════════════════════════════════");
        }
        println!("Cartes de reprise et journal : {}", ctx.workdir.display());
        if executor::travail::en_memoire(&ctx.workdir) {
            println!("⚠ Ce dossier semble en mémoire (système live ?) : après un redémarrage, pas de reprise possible.\n  Pour le garder : --workdir /chemin/sur/un/disque");
        }
        let token = info.confirm_token();
        let ok = match &a.confirmer {
            Some(c) => c.trim().eq_ignore_ascii_case(&token),
            None => {
                if reprise {
                    print!("Continuer cette copie ? [O/n] ");
                } else if neuve {
                    print!("Créer cette image ? [O/n] ");
                } else {
                    print!("Pour confirmer, tape « {token} » : ");
                }
                let _ = std::io::stdout().flush();
                let mut line = String::new();
                let lus = std::io::stdin().lock().read_line(&mut line).unwrap_or(0);
                let r = line.trim();
                // Rien à perdre : Entrée suffit (mais pas une entrée fermée).
                r.eq_ignore_ascii_case(&token) || ((neuve || reprise) && lus > 0 && (r.is_empty() || r.eq_ignore_ascii_case("o")))
            }
        };
        if !ok {
            eprintln!("{}", if neuve { "Annulé : l'image n'est pas créée." } else { "Confirmation incorrecte : rien n'a été écrit." });
            exit(1);
        }
        *image_neuve() = None;
        println!();
    }

    let mut avance = Avance::default();
    let mut afficher = |e: executor::Event| match e {
        executor::Event::Progress { part, done, total } => avance.montrer(part, done, total),
        executor::Event::Strip { .. } => {}
        autre => {
            avance.finir_ligne();
            match autre {
                executor::Event::Step { n, total, text } => println!("[{n}/{total}] {text}"),
                executor::Event::Log { text } => println!("      {text}"),
                executor::Event::Source { present, text } => println!("\n{} {text}", if present { "✓" } else { "⚠" }),
                _ => {}
            }
        }
    };
    en_copie.store(true, Ordering::SeqCst);
    let res = executor::execute(&p, &layout, &ctx, &mut afficher);
    avance.finir_ligne();
    executor::bitlocker::fermer_tout();
    if !a.dry_run {
        executor::travail::rendre(&ctx.workdir);
    }
    match res {
        Ok(out) => {
            println!();
            for n in &out.notes {
                println!("• {n}");
            }
            if a.dry_run {
                println!("Dry-run terminé : rien n'a été écrit.");
            } else {
                println!("✓ Clonage terminé. Journal et mapfiles : {}", ctx.workdir.display());
                if out.bad_bytes > 0 {
                    exit(3);
                }
            }
        }
        Err(e) => {
            eprintln!("\n✗ Arrêt : {e}");
            if !a.dry_run {
                eprintln!("  Journal : {}/journal.txt — la source n'a pas été modifiée.", ctx.workdir.display());
            }
            exit(1);
        }
    }
}

/// Ouvre une partition BitLocker : fichier de clé, clé en clair, ou clé demandée.
fn ouvrir_bitlocker(src: &std::path::Path, l: &DiskLayout, n: u32, fichier: Option<&std::path::Path>) -> Result<(), String> {
    use executor::bitlocker::{self, Cle};
    let p = l.partitions.iter().find(|p| p.index == n).ok_or_else(|| format!("--decrypt {n} : pas de partition #{n} sur la source"))?;
    if !p.flags.bitlocker {
        return Err(format!("--decrypt {n} : la partition #{n} n'est pas chiffrée BitLocker"));
    }
    let i = bitlocker::infos(src, p.start_lba * l.sector_size as u64)?;
    let cle = if let Some(f) = fichier {
        Cle::fichier(f)?
    } else if i.cle_claire {
        Cle::Claire
    } else {
        eprintln!("Partition #{n} :");
        i.protections.iter().for_each(|x| eprintln!("  · {x}"));
        eprint!("Clé de récupération (48 chiffres) ou mot de passe : ");
        let mut t = String::new();
        std::io::stdin().lock().read_line(&mut t).map_err(|e| e.to_string())?;
        Cle::saisie(&t)?
    };
    eprintln!("Ouverture de la partition #{n}…");
    bitlocker::ouvrir(src, l, n, &cle)
}

/// `cloneur bitlocker` : ce qui ouvre chaque volume, et où chercher la clé.
fn bitlocker(d: &str) {
    let chemin = std::path::Path::new(d);
    let ss = executor::disques::logical_sector(chemin);
    let l = executor::disques::read_layout(chemin, ss).unwrap_or_else(|e| {
        eprintln!("lecture de la table : {e}");
        exit(1)
    });
    let mut vues = 0;
    for p in l.partitions.iter().filter(|p| p.flags.bitlocker) {
        vues += 1;
        println!("Partition #{} ({}) : chiffrée BitLocker", p.index, human(p.sectors * ss as u64));
        match executor::bitlocker::infos(chemin, p.start_lba * ss as u64) {
            Ok(i) => {
                i.protections.iter().for_each(|x| println!("  · {x}"));
                println!("  Retrouver la clé :");
                i.pistes.iter().for_each(|x| println!("  - {x}"));
            }
            Err(e) => println!("  {e}"),
        }
    }
    if vues == 0 {
        println!("Aucune partition BitLocker sur {d}.");
    }
}

/// Avancement de la copie : une ligne mise à jour en direct dans un terminal, sinon
/// (sortie redirigée) une ligne tous les 10 %, ou toutes les 30 s si c'est lent.
#[derive(Default)]
struct Avance {
    part: Option<u32>,
    /// Début de cette partition : instant, et octets déjà faits (reprise).
    debut: Option<(Instant, u64)>,
    /// Mesures récentes, pour un débit qui suit la réalité.
    recent: std::collections::VecDeque<(Instant, u64)>,
    en_ligne: bool,
    ecrit: Option<(Instant, u64)>,
}

impl Avance {
    fn montrer(&mut self, part: u32, done: u64, total: u64) {
        let t = Instant::now();
        if self.part != Some(part) {
            self.finir_ligne();
            *self = Avance { part: Some(part), debut: Some((t, done)), ..Default::default() };
        }
        self.recent.push_back((t, done));
        while self.recent.len() > 2 && t.duration_since(self.recent[0].0).as_secs() >= 10 {
            self.recent.pop_front();
        }
        let debit = |(t0, d0): (Instant, u64)| {
            let s = t.duration_since(t0).as_secs_f64();
            if s >= 1.0 { (done.saturating_sub(d0)) as f64 / s } else { 0.0 }
        };
        let (vite, moyen) = (debit(self.recent[0]), self.debut.map_or(0.0, debit));
        let pc = if total == 0 { 100 } else { done * 100 / total };
        let mut l = format!("      #{part} : {pc:>3} %  {} / {}", human(done), human(total));
        if vite > 0.0 {
            l += &format!("  {}/s", human(vite as u64));
        }
        if moyen > 0.0 && done < total {
            l += &format!("  reste {}", duree(((total - done) as f64 / moyen) as u64));
        }
        if std::io::stdout().is_terminal() {
            print!("\r{l}\x1b[K");
            let _ = std::io::stdout().flush();
            self.en_ligne = true;
        } else if done >= total || self.ecrit.is_none_or(|(q, p)| pc / 10 != p / 10 || t.duration_since(q).as_secs() >= 30) {
            println!("{l}");
            self.ecrit = Some((t, pc));
        }
    }

    fn finir_ligne(&mut self) {
        if std::mem::take(&mut self.en_ligne) {
            println!();
        }
    }
}

fn duree(s: u64) -> String {
    match s {
        0..60 => format!("{s} s"),
        60..3600 => format!("{} min {:02} s", s / 60, s % 60),
        _ => format!("{} h {:02} min", s / 3600, s % 3600 / 60),
    }
}

/// `cloneur disks` : l'inventaire vu par le serveur.
fn disques() {
    for d in executor::disques::list() {
        let mut tags = Vec::new();
        if d.system { tags.push("SYSTÈME".to_string()); }
        if d.live_media { tags.push("MÉDIA LIVE".to_string()); }
        if !d.mounted.is_empty() { tags.push(format!("monté : {}", d.mounted.join(" "))); }
        if let Some(s) = &d.smart {
            if s.worrying() { tags.push("SMART INQUIÉTANT".into()); }
            if let Some(t) = s.temperature { tags.push(format!("{t} °C")); }
        }
        println!("{:<14} {:>10}  {} {}  {}", d.path, human(d.size), d.model.as_deref().unwrap_or("?"),
                 d.serial.as_deref().map(|s| format!("[{s}]")).unwrap_or_default(), tags.join(" · "));
        match &d.layout {
            Some(l) => for p in &l.partitions {
                println!("      #{} {:<12} {:<6} {:>10}", p.index, p.role_label, p.fs, human(p.sectors * l.sector_size as u64));
            },
            None => println!("      {}", d.layout_error.as_deref().unwrap_or("")),
        }
    }
}

/// Libellé d'une partition : C:, réservée ou données pour les partitions Windows.
fn etiquette(l: &DiskLayout, index: u32, role: PartRole) -> &'static str {
    match clonecore::nature_windows(l).into_iter().find(|(i, _)| *i == index).map(|(_, n)| n) {
        Some(clonecore::NatureWin::Reservee) => "Réservé syst.",
        Some(clonecore::NatureWin::Donnees) => "Données NTFS",
        _ => role_fr(role),
    }
}

fn print_source(path: &str, l: &DiskLayout, ss: u64) {
    println!("Source : {path}");
    println!("  {:?}, secteur {} o, {} ({} secteurs), {} partition(s)",
             l.table, l.sector_size, human(l.total_sectors * ss), l.total_sectors, l.partitions.len());
    for p in &l.partitions {
        let mut tags = String::new();
        if p.flags.bitlocker { tags += "  [BitLocker]"; }
        if p.flags.dechiffre { tags += "  [BitLocker ouvert]"; }
        if p.flags.hibernated { tags += "  [HIBERNÉ]"; }
        if p.flags.dirty { tags += "  [DIRTY]"; }
        if let Some(u) = p.used_bytes { tags += &format!("  ({} utilisés)", human(u)); }
        println!("   #{} {:<12} {:<6} {:>10}  LBA {}..{}{tags}",
                 p.index, etiquette(l, p.index, p.role), fs_fr(p.fs), human(p.sectors * ss), p.start_lba, p.end_lba() - 1);
    }
}

fn print_plan(p: &Plan, ss: u64, src: &DiskLayout) {
    if !p.warnings.is_empty() {
        println!("⚠ Avertissements :");
        for w in &p.warnings {
            println!("   - {}", warning_fr(w));
        }
        println!();
    }
    if let Some(Step::WritePartitionTable { kind, parts }) = p.steps.iter().find(|s| matches!(s, Step::WritePartitionTable { .. })) {
        println!("Table cible ({kind:?}) :");
        for pp in parts {
            println!("   #{} {:<12} {:<6} {:>10}  LBA {}..{}",
                     pp.src_index, etiquette(src, pp.src_index, pp.role), fs_fr(pp.fs), human(pp.sectors * ss), pp.start_lba, pp.start_lba + pp.sectors - 1);
        }
        println!();
    }
    println!("Plan ({} étapes) :", p.steps.len());
    for (n, s) in p.steps.iter().enumerate() {
        println!("  {:>2}. {}", n + 1, executor::describe(s, ss));
    }
}

fn device_or_file_sectors(path: &str, ss: u64) -> std::io::Result<u64> {
    let mut f = File::open(path)?;
    Ok(f.seek(SeekFrom::End(0))? / ss)
}

fn parse_size_or_device(s: &str, ss: u64) -> std::io::Result<u64> {
    match parse_human(s) {
        Some(b) => Ok(b / ss),
        None => device_or_file_sectors(s, ss),
    }
}

/// "1T" "500G" "120G" "256M" "2048K" "12345" → octets (base 1024).
fn parse_human(s: &str) -> Option<u64> {
    let s = s.trim();
    let (num, mult) = match s.chars().last()? {
        'T' | 't' => (&s[..s.len() - 1], 1u64 << 40),
        'G' | 'g' => (&s[..s.len() - 1], 1 << 30),
        'M' | 'm' => (&s[..s.len() - 1], 1 << 20),
        'K' | 'k' => (&s[..s.len() - 1], 1 << 10),
        _ => (s, 1),
    };
    num.trim().parse::<f64>().ok().filter(|v| *v > 0.0).map(|v| (v * mult as f64) as u64)
}




