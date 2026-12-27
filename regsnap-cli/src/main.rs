//! `regsnap` — snapshots de registre : capturer, lister, comparer, rejouer.
//!
//!   regsnap snapshot <dossier-config> [--db FICHIER] [--label L] [--note N] [--machine M]
//!   regsnap list   <base.db>
//!   regsnap diff   <A.db[#id]> <B.db[#id]>
//!   regsnap apply  <from.db[#id]> <to.db[#id]> <cible> [--force] [--no-backup]
//!   regsnap revert <from.db[#id]> <to.db[#id]> <cible> [--force] [--no-backup]
//!
//! <dossier-config> = .../Windows/System32/config (toutes les ruches lisibles).
//! Base par défaut au snapshot : <machine>.<horodate>.db (nom machine auto depuis SYSTEM).
//! <cible> d'apply/revert : une ruche vivante, ou un dossier config (mappé par nom).
//! revert = apply dans l'autre sens (de `to` vers `from`).

use regsnapdb::{apply_hive, changeset, target_file, ApplyReport, Store};
use std::path::Path;
use std::process::exit;

type R<T> = Result<T, Box<dyn std::error::Error>>;

fn opt<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    args.iter().position(|a| a == name).and_then(|i| args.get(i + 1)).map(String::as_str)
}
fn flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}
fn opts_all<'a>(args: &'a [String], name: &str) -> Vec<&'a str> {
    let mut v = Vec::new();
    let mut i = 0;
    while i < args.len() {
        if args[i] == name {
            if let Some(x) = args.get(i + 1) {
                v.push(x.as_str());
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    v
}

fn is_num(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}

/// Écriture courte pour deux captures d'une même base :
/// `base.db 1 4` = `base.db#1 base.db#4`. Pour diff seulement, `base.db` sans rien
/// d'autre = les deux dernières captures.
fn expand_same_db(args: &mut Vec<String>) -> R<()> {
    let Some(db) = args.get(1).cloned() else { return Ok(()) };
    if args.get(2).is_some_and(|x| is_num(x)) && args.get(3).is_some_and(|x| is_num(x)) {
        let y = args.remove(3);
        args[1] = format!("{db}#{}", args[2]);
        args[2] = format!("{db}#{y}");
    } else if args[0] == "diff" && args.get(2).is_none_or(|x| x.starts_with("--")) && Path::new(&db).is_file() {
        let ids: Vec<i64> = Store::open(&db)?.list()?.iter().map(|s| s.id).collect();
        let [.., x, y] = ids.as_slice() else {
            return Err(format!("{db} ne contient qu'une capture : rien à comparer").into());
        };
        args[1] = format!("{db}#{x}");
        args.insert(2, format!("{db}#{y}"));
    }
    Ok(())
}

/// "base.db" ou "base.db#3" -> (Store ouvert, id du snapshot).
fn open_spec(spec: &str) -> R<(Store, i64)> {
    let (path, id) = match spec.rsplit_once('#') {
        Some((p, n)) if n.chars().all(|c| c.is_ascii_digit()) && !n.is_empty() => (p, Some(n.parse::<i64>()?)),
        _ => (spec, None),
    };
    if !std::path::Path::new(path).is_file() {
        return Err(format!("{path} : base introuvable").into());
    }
    let store = Store::open(path)?;
    let snaps = store.list()?;
    let id = match id {
        Some(n) if snaps.iter().any(|s| s.id == n) => n,
        Some(n) => {
            let ids: Vec<String> = snaps.iter().map(|s| format!("#{}", s.id)).collect();
            return Err(format!(
                "{path} n'a pas de capture #{n} (disponibles : {})",
                if ids.is_empty() { "aucune".to_string() } else { ids.join(", ") }
            )
            .into());
        }
        None => match snaps.as_slice() {
            [one] => one.id,
            [] => return Err(format!("{path} ne contient aucun snapshot").into()),
            _ => return Err(format!("{path} contient {} snapshots — précise #id", snaps.len()).into()),
        },
    };
    Ok((store, id))
}

/// Capture en clair, à partir de l'argument donné (`base.db` ou `base.db#3`).
fn describe(spec: &str, s: Option<regsnapdb::SnapshotInfo>) -> String {
    let path = match spec.rsplit_once('#') {
        Some((p, n)) if is_num(n) => p,
        _ => spec,
    };
    s.map(|s| s.describe(path)).unwrap_or_else(|| spec.to_string())
}

fn print_report(hive: &str, rep: &ApplyReport) {
    println!(
        "  [{hive}] {} appliqué(s), {} déjà à jour, {} conflit(s), {} erreur(s)",
        rep.applied, rep.already, rep.conflicts.len(), rep.errors.len()
    );
    for c in &rep.conflicts {
        println!("    conflit (état courant ≠ attendu, non touché) : {c}");
    }
    for e in &rep.errors {
        println!("    erreur : {e}");
    }
}

fn do_apply(args: &[String], reverse: bool) -> R<()> {
    let a = args.get(1).ok_or("usage: apply <from.db> <to.db> <cible>")?;
    let b = args.get(2).ok_or("usage: apply <from.db> <to.db> <cible>")?;
    let cible = Path::new(args.get(3).ok_or("usage: apply <from.db> <to.db> <cible>")?);
    let force = flag(args, "--force");
    let backup = !flag(args, "--no-backup");

    let (sa, ia) = open_spec(a)?;
    let (sb, ib) = open_spec(b)?;
    // apply : from=a -> to=b ; revert : from=b -> to=a
    let patches = if reverse {
        changeset(&sb, ib, &sa, ia)?
    } else {
        changeset(&sa, ia, &sb, ib)?
    };

    // ruches concernées
    let mut hives: Vec<String> = patches.iter().map(|p| p.hive.clone()).collect();
    hives.sort();
    hives.dedup();
    println!(
        "{} changement(s) sur {} ruche(s){}{}",
        patches.len(), hives.len(),
        if force { " [--force]" } else { "" },
        if backup { "" } else { " [--no-backup]" },
    );

    // Map ruche -> fichier cible (une passe de résolution partagée).
    let mut targets: Vec<(String, std::path::PathBuf)> = Vec::new();
    for hive in &hives {
        match target_file(cible, hive) {
            Some(f) => targets.push((hive.clone(), f)),
            None => println!("  [{hive}] aucun fichier cible — ignoré"),
        }
    }

    // Passe 1 — tout-ou-rien : pré-scan des conflits, sans rien écrire.
    if !force {
        let mut conflicts: Vec<(String, String)> = Vec::new();
        for (hive, file) in &targets {
            let h = regsnapdb::hive::Hive::load(file)?;
            for c in regsnapdb::scan_conflicts(&h, &patches, hive) {
                conflicts.push((hive.clone(), c));
            }
        }
        if !conflicts.is_empty() {
            println!(
                "{} conflit(s) (état courant ≠ attendu) — ABANDON, rien écrit. --force pour passer outre :",
                conflicts.len()
            );
            for (hv, c) in &conflicts {
                println!("  [{hv}] {c}");
            }
            return Ok(());
        }
    }

    // Passe 2 — rejeu effectif.
    let _rw = regsnapdb::hive::mount::write_access(cible, regsnapdb::hive::mount::from_flags(flag(args, "--remount"), flag(args, "--force-mount")))?;
    for (hive, file) in &targets {
        let mut h = regsnapdb::hive::Hive::load(file)?;
        let rep = apply_hive(&mut h, &patches, hive, force);
        print_report(hive, &rep);
        if rep.applied == 0 {
            continue;
        }
        if let Some(e) = h.unsafe_to_write(hive).filter(|_| !force) {
            println!("    pas écrit : {e} (--force)");
            continue;
        }
        h.reseal(); // séquences + checksum regf, obligatoire avant écriture
        if backup {
            if let Some(bak) = h.save_with_backup(file)? {
                println!("    écrit {} (sauvegarde {})", file.display(), bak.display());
            }
        } else {
            regsnapdb::hive::unlock::with_writable(file, || std::fs::write(file, &h.data))?;
            println!("    écrit {} (sans sauvegarde)", file.display());
        }
    }
    Ok(())
}

/// `… | head` ferme le tube : on s'arrête en silence, comme les outils Unix.
fn quiet_pipe() {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn signal(sig: i32, handler: usize) -> usize;
        }
        // SIGPIPE (13) → action par défaut (0)
        unsafe {
            signal(13, 0);
        }
    }
}

/// Ce qu'une capture à partager garde : les réglages, plus ce que demande la commande.
fn keep(args: &[String], base: regsnapdb::share::Keep) -> regsnapdb::share::Keep {
    regsnapdb::share::Keep { sites: base.sites || flag(args, "--keep-sites"), recent: base.recent || flag(args, "--keep-recent") }
}

fn main() {
    quiet_pipe();
    let mut args: Vec<String> = std::env::args().skip(1).collect();
    if matches!(args.first().map(String::as_str), Some("diff" | "apply" | "revert")) {
        if let Err(e) = expand_same_db(&mut args) {
            eprintln!("erreur : {e}");
            exit(1);
        }
    }
    let args = args;
    let cmd = args.first().cloned().unwrap_or_default();

    let r: R<()> = (|| {
        match cmd.as_str() {
            "snapshot" => {
                let arg = args.get(1).ok_or("usage: snapshot <dossier-config>")?;
                // tolérant : config, System32, Windows, racine du volume, ou un sous-dossier de config
                let cfg = regsnapdb::hive::install::find_config(Path::new(arg))
                    .ok_or_else(|| format!("aucun dossier config de Windows trouvé dans ou autour de {arg}"))?;
                if cfg != Path::new(arg) {
                    println!("dossier config trouvé : {}", cfg.display());
                }
                if let Some(w) = regsnapdb::hive::mount::warning(&cfg) {
                    eprintln!("⚠ {w}");
                }
                let dir = cfg.to_string_lossy().into_owned();
                let dir = dir.as_str();
                let label = opt(&args, "--label").unwrap_or("");
                let note = opt(&args, "--note").unwrap_or("");
                let machine = opt(&args, "--machine");
                // sans --db : mêmes réglages que regsnap-gui (regsnap.conf) — par défaut une
                // base par machine où les captures s'empilent ; --separate : fichier horodaté.
                let db = match opt(&args, "--db") {
                    Some(d) => d.to_string(),
                    None => {
                        let m = machine
                            .map(String::from)
                            .or_else(|| regsnapdb::detect_machine(Path::new(dir)))
                            .unwrap_or_else(|| "inconnu".into());
                        let mut conf = regsnapdb::conf::Conf::load();
                        conf.per_disk |= flag(&args, "--per-disk");
                        let disk = regsnapdb::hive::diskid::of(Path::new(dir));
                        if conf.per_disk && disk.is_none() {
                            println!("numéro du disque inconnu ici (copie, dossier partagé…) : base commune au nom du PC");
                        }
                        conf.db_for(&m, flag(&args, "--separate"), disk.as_ref()).display().to_string()
                    }
                };
                if let Some(old) = regsnapdb::set_aside_old_format(Path::new(&db))? {
                    println!("ancienne base (format 1, plus lisible) renommée en {}", old.display());
                }
                let conf = regsnapdb::conf::Conf::load();
                let share = (!flag(&args, "--full") && conf.share).then(|| keep(&args, conf.keep));
                let mut store = Store::open(&db)?;
                let id = store.ingest_with(Path::new(dir), label, note, machine, 0, !flag(&args, "--no-user-hives"), share, &mut |_, _, _| {})?;
                println!("snapshot #{id} créé dans {db}");
                if let Some(k) = share {
                    println!("  capture à partager : {} (--full pour tout garder)", k.without());
                    let old = store.private_shots()?;
                    if !old.is_empty() {
                        println!("  attention : cette base garde {} capture(s) complète(s), avec mots de passe. Pour en envoyer une : regsnap share {db}#{id} <copie.db>", old.len());
                    }
                }
                // scan des fichiers (actif par défaut)
                if !flag(&args, "--no-files") {
                    let base = regsnapdb::hive::install::volume_root(Path::new(dir));
                    let mut roots: Vec<std::path::PathBuf> = Vec::new();
                    if let Some(base) = &base {
                        for r in regsnapdb::default_roots() {
                            let p = base.join(r);
                            if p.exists() {
                                roots.push(p);
                            }
                        }
                        if !flag(&args, "--no-appdata") {
                            roots.extend(regsnapdb::discover_appdata_roots(base));
                        }
                    }
                    let scan_base = base.clone().unwrap_or_else(|| Path::new(dir).to_path_buf());
                    for s in opts_all(&args, "--scan") {
                        let p = Path::new(s);
                        let pb = if p.is_absolute() { p.to_path_buf() } else { scan_base.join(p) };
                        if pb.exists() {
                            roots.push(pb);
                        } else {
                            eprintln!("  (--scan ignoré, introuvable : {s})");
                        }
                    }
                    if roots.is_empty() {
                        println!("  scan fichiers : aucune racine (dossier config isolé ? utilise --scan)");
                    } else {
                        let mut excludes = if flag(&args, "--no-exclude") { Vec::new() } else { regsnapdb::default_excludes() };
                        for e in opts_all(&args, "--exclude") {
                            excludes.push(e.to_string());
                        }
                        let hash = flag(&args, "--hash");
                        // on ne rescanne pas les ruches sous System32\config (suivies via le registre)
                        let skip = vec![Path::new(dir).to_path_buf()];
                        let n = store.ingest_fs(id, &scan_base, &roots, &excludes, &skip, hash, &mut |c| {
                            eprint!("\r  scan fichiers : {c}…");
                        })?;
                        eprintln!("\r  scan fichiers : {n} fichier(s){}        ", if hash { " (hachés)" } else { "" });
                    }
                }
            }
            "list" => {
                let db = args.get(1).ok_or("usage: list <base.db>")?;
                if !std::path::Path::new(db).is_file() {
                    return Err(format!("{db} : base introuvable").into());
                }
                let store = Store::open(db)?;
                let snaps = store.list()?;
                if snaps.is_empty() {
                    println!("(aucun snapshot dans {db})");
                }
                let mixed = regsnapdb::mixed_disks(&snaps);
                for s in snaps {
                    let disk = match &s.disk {
                        _ if !mixed => String::new(),
                        Some(d) => format!("  disque {}", d.serial()),
                        None => "  disque inconnu".into(),
                    };
                    println!(
                        "#{:<3} {:<16} {}  registre écrit {}{disk}  [{}]  — {}",
                        s.id, s.machine, s.taken_at,
                        if s.last_write_at.is_empty() { "?" } else { &s.last_write_at },
                        s.hives.join(", "),
                        if s.label.is_empty() { "(sans label)" } else { &s.label }
                    );
                }
            }
            "share" => {
                const USE: &str = "usage: share <base.db[#id]> <copie.db> [--keep-sites] [--keep-recent]";
                let (st, id) = open_spec(args.get(1).ok_or(USE)?)?;
                let to = args.get(2).ok_or(USE)?;
                let k = keep(&args, Default::default());
                st.share(id, Path::new(to), k)?;
                println!("capture #{id} copiée dans {to}, {}", k.without());
            }
            "diff" => {
                let a = args.get(1).ok_or("usage: diff <A.db[#id]> <B.db[#id]>")?;
                let b = args.get(2).ok_or("usage: diff <A.db[#id]> <B.db[#id]>")?;
                let (sa, ia) = open_spec(a)?;
                let (sb, ib) = open_spec(b)?;
                let d = changeset(&sa, ia, &sb, ib)?;
                let fs_all = flag(&args, "--fs-all");
                let fd_full = regsnapdb::fs_changeset(&sa, ia, &sb, ib)?;
                // « nouveaux venus » par défaut : ajoutés + supprimés ; --fs-all ajoute les modifiés
                let fd: Vec<regsnapdb::FsDiff> = fd_full
                    .into_iter()
                    .filter(|e| fs_all || e.kind != regsnapdb::FsKind::Modified)
                    .collect();
                let info = |st: &Store, id: i64| st.list().ok().and_then(|v| v.into_iter().find(|s| s.id == id));
                let (na, nb) = (describe(a, info(&sa, ia)), describe(b, info(&sb, ib)));
                let mut head = format!("A : {na}\nB : {nb}\n{} diff registre, {} fichier(s){}\n", d.len(), fd.len(),
                    if fs_all { "" } else { " (nouveaux/supprimés ; --fs-all pour les modifs)" });
                if let (Some(x), Some(y)) = (info(&sa, ia), info(&sb, ib)) {
                    if let Some(w) = regsnapdb::disk_warn(&x, &y).or_else(|| regsnapdb::stale_warn(&x, &y)) {
                        head.push_str(&format!("  ⚠ {w}\n"));
                    }
                }
                if let Some(n) = regsnapdb::profile_changes(&sa, ia, &sb, ib)?.note() {
                    head.push_str(&format!("  ⓘ {n}\n"));
                }
                if let Some(w) = regsnapdb::hives_warn(&sa, ia, &sb, ib)? {
                    head.push_str(&format!("  [!] {w}\n"));
                }
                if let Some(w) = regsnapdb::fs_perimeter_warn(&sa, ia, &sb, ib)? {
                    head.push_str(&format!("  ⚠ {w}\n"));
                }
                print!("{head}");
                // un rapport demandé remplace le listing (des centaines de milliers de lignes)
                let quiet = ["--txt", "--html", "--json"].iter().any(|o| opt(&args, o).is_some());
                let mut cur = String::new();
                for e in d.iter().filter(|_| !quiet) {
                    if e.hive != cur {
                        println!("  [{}]", e.hive);
                        cur = e.hive.clone();
                    }
                    let path = if e.path.is_empty() { "(racine)" } else { &e.path };
                    let kind = match e.op {
                        regsnapdb::PatchOp::KeyAdd => "clé ajoutée",
                        regsnapdb::PatchOp::KeyDel => "clé supprimée",
                        regsnapdb::PatchOp::ValSet if e.from.is_none() => "valeur ajoutée",
                        regsnapdb::PatchOp::ValSet => "valeur modifiée",
                        regsnapdb::PatchOp::ValDel => "valeur supprimée",
                    };
                    if e.name.is_empty() {
                        println!("    [{kind}] {path}");
                    } else {
                        println!("    [{kind}] {path}\\{}", e.name);
                    }
                }
                if !fd.is_empty() && !quiet {
                    println!("  [FICHIERS]");
                    // regroupement par dossier parent (lisibilité)
                    let mut groups: std::collections::BTreeMap<&str, Vec<&regsnapdb::FsDiff>> =
                        std::collections::BTreeMap::new();
                    for e in &fd {
                        let parent = e.path.rfind('\\').map(|i| &e.path[..i]).unwrap_or("(racine)");
                        groups.entry(parent).or_default().push(e);
                    }
                    for (g, es) in &groups {
                        println!("    {g}\\  ({})", es.len());
                        for e in es {
                            let name = e.path.rfind('\\').map(|i| &e.path[i + 1..]).unwrap_or(&e.path);
                            let tag = match e.kind {
                                regsnapdb::FsKind::Added => "+",
                                regsnapdb::FsKind::Removed => "-",
                                regsnapdb::FsKind::Modified => "~",
                            };
                            println!("      {tag} {name} ({})", e.note);
                        }
                    }
                }
                // long listing : le début a défilé hors de l'écran, on le répète à la fin
                if !quiet && d.len() + fd.len() > 15 {
                    print!("\n{head}");
                }
                // exports optionnels
                if let Some(f) = opt(&args, "--txt") {
                    std::fs::write(f, regsnapdb::report_txt(&d, &fd, &na, &nb))?;
                    println!("rapport texte écrit : {f}");
                }
                if let Some(f) = opt(&args, "--html") {
                    std::fs::write(f, regsnapdb::report_html(&d, &fd, &na, &nb))?;
                    println!("rapport HTML écrit : {f}");
                }
                if let Some(f) = opt(&args, "--json") {
                    std::fs::write(f, regsnapdb::report_json(&d, &fd, a, b))?;
                    println!("rapport JSON écrit : {f}");
                }
            }
            "apply" => do_apply(&args, false)?,
            "revert" => do_apply(&args, true)?,
            _ => {
                eprintln!(
                    "usage:\n  regsnap snapshot <dossier-config> [--db F | --separate] [--per-disk] [--label L] [--note N] [--machine M]\n                   [--full | --keep-sites --keep-recent] [--no-user-hives] [--no-files] [--no-appdata] [--scan DIR]… [--hash] [--no-exclude] [--exclude NOM]…\n  regsnap list   <base.db>\n  regsnap share  <base.db[#id]> <copie.db> [--keep-sites] [--keep-recent]   (copie à envoyer)\n  regsnap diff   <A.db[#id]> <B.db[#id]> [--fs-all] [--txt F] [--html F] [--json F]\n  regsnap diff   <base.db> [id id]                  (même base ; sans id : les deux dernières captures)\n  regsnap apply  <from.db[#id]> <to.db[#id]> <cible> [--force] [--no-backup] [--remount]\n  regsnap revert <from.db[#id]> <to.db[#id]> <cible> [--force] [--no-backup] [--remount]\n\nLaissés de côté par défaut : mots de passe, sites et recherches, documents récents.\n--keep-sites : garde les sites tapés et les recherches\n--keep-recent : garde les documents et dossiers récents\n--full : garde tout, mots de passe compris\n--remount : disque en lecture seule → en écriture le temps de l'opération\n--force-mount : pareil, même si le disque est marqué « mal refermé »"
                );
                exit(2);
            }
        }
        Ok(())
    })();
    if let Err(e) = r {
        eprintln!("erreur : {e}");
        exit(1);
    }
}
