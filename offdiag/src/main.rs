//! offdiag — rapport de diagnostic d'un Windows à l'arrêt, et corrections choisies.
use std::io::IsTerminal;
use offdiag::fix::{self, Outcome};
use offdiag::{mount, Machine, View};
use std::path::Path;

const USAGE: &str = "usage : offdiag <dossier Windows : racine du disque, Windows ou config> [options]
        offdiag <capture regsnap .db> [options]

Rapport (n'écrit rien sur le Windows) :
  --txt FICHIER   écrit le rapport dans un fichier
  --all           montre aussi les composants Windows standard
  --alerts        ne montre que les lignes ⚠
  --since BASE.db ne montre que ce qui a changé depuis une capture regsnap de ce PC :
                  la dernière prise avant, ou celle qu'on choisit avec BASE.db#N
                  (avec --all ou --alerts : ces vues-là, nouveautés signalées)

Navigation récente (vie privée : à voir avec le client ; jamais dans le rapport, rien n'est écrit) :
  --downloads     téléchargements : fichier, site, page d'où il vient
  --sites         sites visités
  --days N        N derniers jours d'utilisation (7 sinon)

Capture regsnap (examinée sans le PC ; se corrige ensuite sur le disque, avec --fix) :
  --list          captures contenues dans la base
  --snap N        examine la capture n° N (sinon la dernière)

Corrections :
  --fix LISTE     montre ce que ferait la liste, sans rien changer
                  LISTE : des lignes du rapport copiées telles quelles ;
                  « [+file] » en fin de ligne met aussi le fichier en quarantaine
  --fix LISTE --apply      applique
  --history       passages enregistrés sur ce disque
  --undo NOM      montre un passage à annuler (« last » : le dernier)
  --undo NOM --apply       annule
  --remount       disque en lecture seule : le passe en écriture le temps de --apply
  --force-mount   pareil, même si le disque est marqué « mal refermé » (Windows qui ne démarre plus)
  --force         accepte une ruche mal refermée par Windows (ses derniers changements sont perdus)";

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

struct Args {
    dir: String,
    flags: Vec<String>,
    opts: Vec<(String, String)>,
}

impl Args {
    fn has(&self, f: &str) -> bool {
        self.flags.iter().any(|x| x == f)
    }
    fn opt(&self, f: &str) -> Option<&str> {
        self.opts.iter().find(|(k, _)| k == f).map(|(_, v)| v.as_str())
    }
}

/// Une option inconnue arrête tout : `--aply` ne doit pas passer pour un simple aperçu.
fn parse_args() -> Result<Args, String> {
    let mut a = Args { dir: String::new(), flags: Vec::new(), opts: Vec::new() };
    let mut it = std::env::args().skip(1);
    while let Some(x) = it.next() {
        match x.as_str() {
            "--txt" | "--fix" | "--undo" | "--snap" | "--days" | "--since" => {
                let v = it.next().ok_or(format!("{x} : valeur manquante"))?;
                a.opts.push((x, v));
            }
            "--all" | "--alerts" | "--apply" | "--force" | "--remount" | "--force-mount" | "--history" | "--list" | "--keys" | "--downloads" | "--sites" => a.flags.push(x),
            _ if x.starts_with("--") => return Err(format!("option inconnue : {x}")),
            _ if a.dir.is_empty() => a.dir = x,
            _ => return Err(format!("un seul dossier attendu ({x} en trop)")),
        }
    }
    if a.dir.is_empty() {
        return Err(String::new());
    }
    if a.opt("--fix").is_some() && a.opt("--undo").is_some() {
        return Err("--fix ou --undo, pas les deux".into());
    }
    if a.has("--apply") && a.opt("--fix").is_none() && a.opt("--undo").is_none() {
        return Err("--apply va avec --fix ou --undo".into());
    }
    if a.opt("--since").is_some() && (a.opt("--fix").is_some() || a.opt("--undo").is_some() || ["--history", "--list", "--downloads", "--sites", "--keys"].iter().any(|f| a.has(f))) {
        return Err("--since va avec le rapport seul (--all, --alerts, --txt)".into());
    }
    let nav = a.has("--downloads") || a.has("--sites");
    if nav && (a.opt("--fix").is_some() || a.opt("--undo").is_some() || a.has("--history")) {
        return Err("--downloads et --sites se demandent seuls (avec --days et --txt)".into());
    }
    if a.opt("--days").is_some() && !nav {
        return Err("--days va avec --downloads ou --sites".into());
    }
    Ok(a)
}

fn show(o: &Outcome) {
    for d in &o.done {
        println!("  {d}");
    }
    if !o.skipped.is_empty() {
        println!("À noter :");
        for s in &o.skipped {
            println!("  {s}");
        }
    }
}

/// Au-delà d'une seconde, montre dans le terminal ce qui est examiné.
fn watch() -> impl FnOnce() {
    let (stop, rx) = std::sync::mpsc::channel::<()>();
    let show = std::io::stderr().is_terminal();
    let t = std::thread::spawn(move || {
        let mut shown = false;
        while show && rx.recv_timeout(std::time::Duration::from_millis(if shown { 250 } else { 1000 })) == Err(std::sync::mpsc::RecvTimeoutError::Timeout) {
            let s = offdiag::progress::now();
            let n = s.chars().count();
            let s = if n > 70 { format!("…{}", s.chars().skip(n - 70).collect::<String>()) } else { s };
            eprint!("\r\x1b[Kexamen : {s}");
            shown = true;
        }
        if shown {
            eprint!("\r\x1b[K");
        }
    });
    move || {
        drop(stop);
        let _ = t.join();
    }
}

fn browsing(a: &Args, dir: &Path, base: bool) -> Result<(), String> {
    use offdiag::browsing::{What, render};
    let days = a.opt("--days").map_or(Ok(7), |n| n.parse::<u32>().ok().filter(|n| (1..=3650).contains(n)).ok_or(format!("--days attend un nombre de jours ({n})")))?;
    let done = watch();
    let r = if base { Machine::open_capture(dir, None) } else { Machine::open(dir) }.and_then(|m| {
        let mut t = Vec::new();
        for (f, w) in [("--downloads", What::Downloads), ("--sites", What::Sites)] {
            if a.has(f) {
                let r = m.browsing(w, days)?;
                t.push(render(&r, w, days, r.rows.iter()));
            }
        }
        Ok(t.join("\n"))
    });
    done();
    let t = r?;
    match a.opt("--txt") {
        Some(f) => {
            std::fs::write(f, &t).map_err(|e| format!("erreur d'écriture {f} : {e}"))?;
            println!("écrit dans {f} : à effacer quand il ne sert plus");
        }
        None => print!("{t}"),
    }
    Ok(())
}

/// « BASE.db#3 » : capture n° 3 ; sans numéro, au choix d'offdiag. Un fichier qui porte
/// vraiment ce nom l'emporte.
fn base_and_snap(s: &str) -> (&Path, Option<i64>) {
    match s.rsplit_once('#') {
        Some((b, n)) if !Path::new(s).exists() && n.parse::<i64>().is_ok() => (Path::new(b), n.parse().ok()),
        _ => (Path::new(s), None),
    }
}

fn run(a: &Args) -> Result<(), String> {
    let dir = Path::new(&a.dir);
    let base = offdiag::capture::is_db(dir);
    if !base && (a.has("--list") || a.opt("--snap").is_some()) {
        return Err("--list et --snap vont avec une capture regsnap (.db)".into());
    }
    if base && (a.has("--apply") || a.has("--history") || a.opt("--undo").is_some()) {
        return Err(fix::NOT_A_DISK.into());
    }
    let snap = a.opt("--snap").map(|n| n.parse::<i64>().map_err(|_| format!("--snap attend un numéro ({n})"))).transpose()?;
    if a.has("--list") {
        for s in offdiag::capture::shots(dir)? {
            println!("{:>3}  {}", s.id, s.label);
        }
        return Ok(());
    }
    if a.has("--downloads") || a.has("--sites") {
        return browsing(a, dir, base);
    }
    let done = watch();
    let m = if base { Machine::open_capture(dir, snap) } else { Machine::open(dir) };
    let r = m.as_ref().ok().filter(|_| !a.has("--history") && a.opt("--undo").is_none()).map(|m| {
        let mut r = offdiag::scan(m);
        if let Some((b, n)) = a.opt("--since").map(base_and_snap) {
            offdiag::since::compare_with(&mut r, m, b, n)?;
        }
        Ok::<_, String>(r)
    });
    done();
    let m = m?;
    let r = r.transpose()?;
    if a.has("--history") {
        let v = fix::sessions(&m);
        if v.is_empty() {
            println!("aucun passage enregistré sur ce disque");
        }
        for s in v {
            let st = if s.undone { " (annulé)" } else if s.incomplete { " (interrompu)" } else { "" };
            println!("{}{st} : {} correction(s)", s.name, s.lines.len());
            for l in &s.lines {
                println!("  {l}");
            }
        }
        return Ok(());
    }
    if let Some(n) = a.opt("--undo") {
        let v = fix::sessions(&m);
        let s = if n == "last" { v.iter().find(|s| !s.undone) } else { v.iter().find(|s| s.name == n) };
        let s = s.ok_or("aucun passage à annuler de ce nom (voir --history)")?;
        if !a.has("--apply") {
            println!("Passage {} : {} correction(s) seraient annulées", s.name, s.lines.len());
            for l in &s.lines {
                println!("  {l}");
            }
            println!("\nRien n'a été changé. Ajoute --apply pour annuler.");
            return Ok(());
        }
        let _rw = mount::write_access(dir, mount::from_flags(a.has("--remount"), a.has("--force-mount")))?;
        let o = fix::undo(dir, &s.name, a.has("--force"))?;
        println!("Passage {} annulé :", o.session);
        show(&o);
        return Ok(());
    }
    if let Some(w) = mount::warning(dir).filter(|_| !base) {
        eprintln!("⚠ {w}\n");
    }
    let r = r.unwrap_or_else(|| offdiag::scan(&m));
    if let Some(f) = a.opt("--fix") {
        let txt = std::fs::read(f).map_err(|e| format!("{f} : {e}"))?;
        let (choices, missing) = fix::parse(&String::from_utf8_lossy(&txt), &r);
        if a.has("--apply") {
            let _rw = mount::write_access(dir, mount::from_flags(a.has("--remount"), a.has("--force-mount")))?;
            let o = fix::apply(dir, &choices, a.has("--force"))?;
            println!("Appliqué (passage {}) :", o.session);
            show(&o);
            for l in &missing {
                println!("  pas dans le rapport, ignorée : {l}");
            }
            println!("\nPour revenir en arrière : --undo {} --apply{}", o.session, if a.has("--force-mount") { " --force-mount" } else if a.has("--remount") { " --remount" } else { "" });
            return Ok(());
        }
        let p = fix::plan(&r, &m.disk(), &choices);
        println!("{} correction(s) :", p.todo.len());
        for t in &p.todo {
            println!("  {}\n      → {}", t.key, t.label);
            if let Some(f) = &t.file {
                println!("      → fichier en quarantaine : {}", f.display());
            }
        }
        for (k, w) in &p.refused {
            println!("  refusée : {k}\n      {w}");
        }
        for w in &p.warnings {
            println!("  attention : {w}");
        }
        for l in &missing {
            println!("  pas dans le rapport, ignorée : {l}");
        }
        println!("\nRien n'a été changé. {}", if base { "Applique cette liste sur le disque de ce PC." } else { "Ajoute --apply pour appliquer." });
        return Ok(());
    }
    if a.has("--keys") {
        // outil interne : clés pour (re)construire src/windows.txt depuis un Windows sain
        for i in &r.items {
            println!("{}", offdiag::standard::key(i));
        }
        return Ok(());
    }
    let view = if a.has("--all") {
        View::All
    } else if a.has("--alerts") {
        View::Alerts
    } else if r.past.is_some() {
        View::News
    } else {
        View::Normal
    };
    let txt = offdiag::render_txt(&r, view);
    match a.opt("--txt") {
        Some(f) => {
            std::fs::write(f, &txt).map_err(|e| format!("erreur d'écriture {f} : {e}"))?;
            println!("rapport écrit dans {f} ({} lignes)", r.items.iter().filter(|i| view.shows(i)).count());
        }
        None => print!("{txt}"),
    }
    Ok(())
}

fn main() {
    quiet_pipe();
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("offdiag {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let a = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("{e}\n");
            }
            eprintln!("{USAGE}");
            std::process::exit(2);
        }
    };
    if let Err(e) = run(&a) {
        eprintln!("erreur : {e}");
        std::process::exit(1);
    }
}
