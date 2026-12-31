use bootfix::sys::{Machine, Writable};
use bootfix::{chain, fix, lx, text};
use std::io::Write;
use std::process::{Command, ExitCode};

const USAGE: &str = "\
usage : sudo bootfix [DISQUE…] [options]

Dit pourquoi un Windows ou un Linux ne démarre pas : suit la chaîne d'amorçage de chaque système
et montre où elle se coupe. Ne modifie rien sans --fix ou --undo. Sans disque précisé : tous, sauf la clé en cours.

  --all           ajoute la liste des chargeurs, des menus GRUB et des entrées de la carte mère
  --txt FICHIER   écrit le rapport dans un fichier
  --fix N         fait la réparation n° N du rapport : montre d'abord, demande, garde les originaux
                  (pour l'instant : Windows et Linux avec GRUB, en UEFI)
  --undo          défait la dernière réparation
  --yes           ne demande pas (pour --fix et --undo)
  --version

exemples :
  sudo bootfix                    puis, si une réparation est proposée : sudo bootfix --fix 1
  sudo bootfix /dev/sda --all --txt ~/demarrage.txt";

fn run() -> Result<String, String> {
    let mut a = std::env::args().skip(1);
    let (mut disks, mut all, mut out) = (Vec::new(), false, None);
    let (mut todo, mut undo, mut yes) = (None, false, false);
    while let Some(x) = a.next() {
        match x.as_str() {
            "--all" => all = true,
            "--fix" => todo = Some(a.next().and_then(|n| n.parse::<usize>().ok()).filter(|n| *n > 0).ok_or("--fix : numéro attendu, celui du rapport")?),
            "--undo" => undo = true,
            "--yes" => yes = true,
            "--txt" => out = Some(a.next().ok_or("--txt : nom de fichier attendu")?),
            "-h" | "--help" => return Ok(USAGE.into()),
            "--version" => return Ok(format!("bootfix {}", env!("CARGO_PKG_VERSION"))),
            _ if x.starts_with('-') => return Err(format!("option inconnue : {x}\n\n{USAGE}")),
            _ => disks.push(x),
        }
    }
    if !cfg!(target_os = "linux") {
        return Err("bootfix se lance depuis Linux, sur la clé de dépannage".into());
    }
    let id = std::process::Command::new("id").arg("-u").output().map_err(|e| e.to_string())?;
    if id.stdout.trim_ascii() != b"0" {
        return Err("il faut être administrateur pour lire les disques : sudo bootfix".into());
    }
    let mut m = Machine::here(&disks)?;
    if todo.is_some() && undo {
        return Err("--fix ou --undo, pas les deux".into());
    }
    let mounts = m.open();
    if undo {
        return go_back(&m, &mounts, yes);
    }
    let r = chain::report(&m);
    if let Some(n) = todo {
        return repair(&mut m, &mounts, &r, n, yes);
    }
    let t = text(&m, &r, all);
    if let Some(f) = out {
        std::fs::write(&f, &t).map_err(|e| format!("{f} : {e}"))?;
        return Ok(format!("rapport écrit dans {f}"));
    }
    Ok(t)
}

fn ask(yes: bool) -> bool {
    if yes {
        return true;
    }
    print!("Continuer ? (oui / non) : ");
    let _ = std::io::stdout().flush();
    let mut l = String::new();
    std::io::stdin().read_line(&mut l).is_ok() && ["oui", "o", "yes", "y"].contains(&l.trim().to_lowercase().as_str())
}

fn repair(m: &mut Machine, mounts: &bootfix::sys::Mounts, r: &chain::Report, n: usize, yes: bool) -> Result<String, String> {
    if let Some(t) = m.twins_text() {
        return Err(t);
    }
    let f = r.fixes.get(n - 1).ok_or(match r.fixes.len() {
        0 => "aucune réparation à faire (ou aucune que bootfix sache faire) : lance « sudo bootfix »".to_string(),
        k => format!("pas de réparation n° {n} : il y en a {k}"),
    })?;
    println!("Réparer {} ({}) :", f.name, m.vols[f.win].name());
    for l in f.preview(m) {
        println!("  - {l}");
    }
    for l in &f.notes {
        println!("  [!] {l}");
    }
    let only = if f.linux.is_some() { String::new() } else { format!(" Rien n'est écrit sur {}.", m.vols[f.win].name()) };
    println!("Les originaux sont gardés dans {} : /{}.{only}", m.vols[f.esp].name(), fix::KEEP);
    if !ask(yes) {
        return Ok("rien n'a été modifié".into());
    }
    let desk = f.bcd == Some(fix::BcdFix::New) && {
        println!("Déposer aussi « {} » sur le bureau de Windows ? Une fois Windows démarré, un double-clic remettra ces deux réglages.\nCe serait le seul fichier écrit sur {}.", fix::AFTER, m.vols[f.win].name());
        ask(yes)
    };
    let date = Command::new("date").arg("+%Y%m%d-%H%M%S").output().map_err(|e| e.to_string())?;
    let stamp = String::from_utf8_lossy(&date.stdout).trim().to_string();
    let v = m.vols[f.esp].clone();
    let w = Writable::open(&v, mounts.has(v.root.as_deref().unwrap_or("".as_ref())))?;
    let done = match &f.linux {
        Some(x) => lx::apply(m, mounts, f, x, &w.root, &stamp),
        None => f.apply(m, &w.root, &stamp).map(|_| Vec::new()),
    };
    if let Err(e) = done {
        // rien à moitié fait : on revient tout de suite
        return Err(match fix::last(&w.root).filter(|j| j.v["date"] == stamp.as_str()).map(|mut j| j.undo(&w.root)) {
            Some(Err(u)) => format!("{e}\nRetour arrière incomplet : {u}. Originaux dans {} : /{}/{stamp}", v.name(), fix::KEEP),
            Some(Ok(())) => format!("{e}\nTout a été remis comme avant."),
            None => e,
        });
    }
    let mut end: String = done.unwrap_or_default().iter().map(|l| format!("\n[!] {l}\n")).collect();
    if f.entry {
        match f.add_entry(m, &w.root, &stamp) {
            Ok(()) => bootfix::efi::nvram(m, "/sys/firmware/efi/efivars".as_ref()),
            Err(e) => end.push_str(&format!("\n[!] entrée de la carte mère pas ajoutée ({e}). Les fichiers, eux, sont en place.")),
        }
    }
    if desk {
        end.push_str(&match fix::leave(&m.vols[f.win], mounts, &w.root, &stamp) {
            Ok(()) => format!("\nDans Windows : double-clic sur « {} », sur le bureau.\n", fix::AFTER),
            Err(e) => format!("\n[!] fichier pas déposé sur le bureau ({e}). Le démarrage est réparé quand même ; les commandes sont plus haut.\n"),
        });
    }
    drop(w);
    let after = chain::report(m);
    let y = after.systems.iter().find(|y| y.vol == f.win).ok_or("système introuvable après la réparation")?;
    let mut t = format!("\nFait. Vérification de {} :\n", y.name);
    for x in &y.steps {
        t.push_str(&format!("  {} {}\n", bootfix::mark(x.state), x.text));
    }
    if !after.fixes.is_empty() {
        t.push_str(&format!("  Il reste une réparation possible : relance « {} » pour la voir\n", m.command("")));
    }
    t.push_str(&format!("{end}\nPour revenir en arrière : {}", m.command("--undo")));
    Ok(t)
}

fn go_back(m: &Machine, mounts: &bootfix::sys::Mounts, yes: bool) -> Result<String, String> {
    let found = m.vols.iter().filter(|v| v.esp()).filter_map(|v| Some((v, fix::last(v.root.as_ref()?)?))).max_by_key(|(_, j)| j.v["date"].as_str().unwrap_or("").to_string());
    let Some((v, mut j)) = found else { return Ok("aucune réparation de bootfix à défaire".into()) };
    println!("Défaire la réparation {} (partition EFI {})", j.title(), v.name());
    if !ask(yes) {
        return Ok("rien n'a été modifié".into());
    }
    let w = Writable::open(v, mounts.has(v.root.as_deref().unwrap_or("".as_ref())))?;
    lx::undo(m, mounts, &j)?;
    j.undo(&w.root)?;
    Ok(match fix::take_back(m, mounts, &j) {
        Ok(()) => "tout est remis comme avant".into(),
        Err(e) => format!("démarrage remis comme avant. « {} » est peut-être encore sur le bureau de Windows ({e}) : à effacer à la main", fix::AFTER),
    })
}

fn main() -> ExitCode {
    match run() {
        Ok(t) => {
            println!("{}", t.trim_end());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("erreur : {e}");
            ExitCode::FAILURE
        }
    }
}
