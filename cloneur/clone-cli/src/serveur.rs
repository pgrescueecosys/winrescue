//! `cloneur server` (ancien nom : `serveur`) : l'aide root de l'interface graphique, lancée une seule fois
//! par `pkexec cloneur serveur` (l'interface garde ce nom, compris aussi par les anciens cloneur). Une requête JSON par ligne sur stdin, une réponse
//! ou un événement JSON par ligne sur stdout (voir `executor::proto`).
//!
//! Le serveur refait tout lui-même (inventaire, plan, garde-fous, jeton) : il ne fait
//! jamais confiance à ce que l'interface envoie. Si l'interface se ferme (stdin fermé),
//! la copie en cours est annulée proprement (carte sauvée, réglages rétablis).

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use executor::proto::{Request, RunOptions, ServerMsg, VERSION};
use executor::{bitlocker, disques, travail, Ctx, OverlayMode};

type Out = Arc<Mutex<std::io::Stdout>>;

fn send(out: &Out, m: &ServerMsg) {
    let mut o = out.lock().unwrap();
    let _ = writeln!(o, "{}", serde_json::to_string(m).unwrap_or_default());
    let _ = o.flush();
}

fn en_cours(job: &Option<std::thread::JoinHandle<()>>) -> bool {
    job.as_ref().is_some_and(|j| !j.is_finished())
}

/// Plan demandé : si l'utilisateur a changé de source, les volumes BitLocker de
/// l'ancienne sont refermés (elle peut être débranchée).
fn preparer(
    job: &Option<std::thread::JoinHandle<()>>,
    source: &str,
    target: &str,
    choix: &executor::proto::ChoixVue,
) -> Result<(executor::proto::PlanView, clonecore::DiskLayout, Option<clonecore::Plan>, u32), String> {
    if !en_cours(job) {
        bitlocker::garder_seulement(Path::new(source));
    }
    disques::prepare(Path::new(source), Path::new(target), choix)
}

fn deverrouiller(source: &str, part: u32, cle: Option<bitlocker::Secret>, fichier: Option<String>) -> Result<(), String> {
    let src = Path::new(source);
    let cle = match (cle, fichier) {
        (Some(c), _) => bitlocker::Cle::saisie(&c.0)?,
        (None, Some(f)) => bitlocker::Cle::fichier(Path::new(&f))?,
        (None, None) => bitlocker::Cle::Claire,
    };
    let layout = disques::read_layout(src, disques::logical_sector(src))?;
    bitlocker::ouvrir(src, &layout, part, &cle)
}

pub fn main() -> ! {
    let out: Out = Arc::new(Mutex::new(std::io::stdout()));
    send(&out, &ServerMsg::Ready { version: VERSION });
    let cancel = Arc::new(AtomicBool::new(false));
    let mut job: Option<std::thread::JoinHandle<()>> = None;

    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Request>(&line) {
            Err(e) => send(&out, &ServerMsg::Error { message: format!("requête illisible : {e}") }),
            Ok(Request::ListDisks) => send(&out, &ServerMsg::Disks { disks: disques::list() }),
            Ok(Request::Unlock { source, part, cle, fichier }) => {
                let r = if en_cours(&job) { Err("une copie est en cours".into()) } else { deverrouiller(&source, part, cle, fichier) };
                send(&out, &ServerMsg::Unlocked { part, error: r.err() });
            }
            Ok(Request::Lock { source, part }) => {
                if !en_cours(&job) {
                    bitlocker::fermer(Path::new(&source), part);
                }
                send(&out, &ServerMsg::Unlocked { part, error: None });
            }
            Ok(Request::Plan { source, target, choix }) => match preparer(&job, &source, &target, &choix) {
                Ok((plan, ..)) => send(&out, &ServerMsg::Plan { plan }),
                Err(message) => send(&out, &ServerMsg::Error { message }),
            },
            Ok(Request::Run { source, target, options, confirm, choix }) => {
                if en_cours(&job) {
                    send(&out, &ServerMsg::Error { message: "une copie est déjà en cours".into() });
                    continue;
                }
                cancel.store(false, Ordering::Relaxed);
                let (out, cancel) = (out.clone(), cancel.clone());
                job = Some(std::thread::spawn(move || run_job(source, target, options, confirm, choix, cancel, out)));
            }
            Ok(Request::Cancel) => cancel.store(true, Ordering::Relaxed),
            Ok(Request::Quit) => break,
        }
    }
    // Interface fermée ou « quit » : on n'abandonne pas une copie au milieu sans
    // sauver sa carte ni rétablir les réglages du disque.
    cancel.store(true, Ordering::Relaxed);
    if let Some(j) = job {
        let _ = j.join();
    }
    bitlocker::fermer_tout();
    std::process::exit(0)
}

fn run_job(source: String, target: String, o: RunOptions, confirm: String, choix: executor::proto::ChoixVue, cancel: Arc<AtomicBool>, out: Out) {
    let (src, tgt) = (PathBuf::from(&source), PathBuf::from(&target));
    let workdir = match &o.travail {
        Some(d) => travail::dans(Path::new(d), &tgt),
        None => travail::par_defaut(&tgt, o.reprendre),
    };
    let res = (|| -> Result<executor::Outcome, String> {
        let (view, layout, plan, ss) = disques::prepare(&src, &tgt, &choix)?;
        let plan = plan.ok_or_else(|| format!("clonage refusé : {}", view.refusals.join(" ; ")))?;
        // Cible = image à créer : fichier creux, créé seulement après confirmation.
        let a_creer = !tgt.exists() && choix.image_octets.is_some();
        if a_creer && !o.dry_run {
            if !confirm.trim().eq_ignore_ascii_case(&view.confirm_token) {
                return Err("confirmation incorrecte : rien n'a été écrit".into());
            }
            let n = choix.image_octets.unwrap();
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tgt)
                .and_then(|f| f.set_len(n))
                .map_err(|e| format!("création de l'image {} : {e}", tgt.display()))?;
            executor::fiche::rendre_a_l_utilisateur(&tgt);
        }
        if !o.dry_run {
            if !view.unsupported.is_empty() {
                return Err(format!("pas encore exécutable : {}", view.unsupported.join(" ; ")));
            }
            let info = executor::preflight(&src, &tgt)?;
            if !confirm.trim().eq_ignore_ascii_case(&info.confirm_token()) {
                return Err("confirmation incorrecte : rien n'a été écrit".into());
            }
            if info.logical_sector.is_some_and(|l| l != ss) {
                return Err("tailles de secteur différentes entre source et cible".into());
            }
        }
        let ctx = Ctx {
            source: src.clone(),
            target: tgt.clone(),
            sector_size: ss,
            dry_run: o.dry_run,
            workdir: workdir.clone(),
            resume: o.reprendre,
            target_sectors: (a_creer && o.dry_run).then(|| choix.image_octets.unwrap() / ss as u64),
            overlay: match o.overlay.as_str() { "dm" => OverlayMode::Dm, "fichier" => OverlayMode::Fichier, _ => OverlayMode::Auto },
            delai_lecture: o.delai_lecture,
            pause_erreur: o.pause_erreur,
            cancel: Some(cancel),
        };
        executor::execute(&plan, &layout, &ctx, &mut |event| send(&out, &ServerMsg::Event { event }))
    })();
    // Clonage fini : la source peut être débranchée. (Après un échec, on garde les
    // volumes ouverts pour « Reprendre ».)
    if res.is_ok() && !o.dry_run {
        bitlocker::fermer_tout();
    }
    travail::rendre(&workdir);
    let wd = workdir.display().to_string();
    send(&out, &match res {
        Ok(r) => ServerMsg::Finished { ok: true, dry_run: o.dry_run, error: None, notes: r.notes, bad_bytes: r.bad_bytes, workdir: wd },
        Err(e) => ServerMsg::Finished { ok: false, dry_run: o.dry_run, error: Some(e), notes: vec![], bad_bytes: 0, workdir: wd },
    });
}
