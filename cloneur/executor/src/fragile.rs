//! Réglages « disque fragile » appliqués à la **source** le temps de la copie, puis
//! **remis à leur valeur d'origine** (même en cas d'erreur, via `Drop`).
//!
//! - **SCT ERC** (`smartctl -l scterc`) : combien de temps le disque s'acharne lui-même
//!   sur un secteur avant de rendre une erreur. Un disque grand public peut insister
//!   jusqu'à ~2 min (et chauffer). C'est le réglage qui compte le plus.
//! - **Délai du noyau** (`/sys/block/<disque>/device/timeout`, 30 s par défaut) : au-delà,
//!   le noyau réinitialise le lien. On le met un peu au-dessus de l'ERC.
//! - **Lecture anticipée** (`blockdev --setra 0`) : coupée si l'utilisateur a déclaré le
//!   disque fragile, sinon le noyau va lire autour de ce qu'on demande, y compris dans
//!   les zones abîmées. La copie elle-même lit en direct (`rebranche::Direct`) et n'en
//!   dépend pas. Jamais sur un disque sain : sans elle, toute lecture ordinaire se fait
//!   par pages de 4 Kio, très lentement.

use std::path::{Path, PathBuf};
use std::process::Command;

enum Restore {
    ReadAhead { dev: String, ra: String },
    KernelTimeout { file: PathBuf, value: String },
    Erc { dev: String, read: u32, write: u32 },
}

/// Les réglages en cours ; restaurés par `restore` ou à la destruction.
pub(crate) struct Tuning {
    todo: Vec<Restore>,
}

fn run(prog: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(prog).args(args).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// Disque physique qui porte `name` (`sda2` → `sda`, `nvme0n1p2` → `nvme0n1`).
fn parent_disk(name: &str) -> String {
    let p = PathBuf::from("/sys/class/block").join(name);
    if p.join("partition").exists() {
        if let Ok(real) = std::fs::canonicalize(&p) {
            if let Some(parent) = real.parent().and_then(|d| d.file_name()) {
                return parent.to_string_lossy().into_owned();
            }
        }
    }
    name.to_string()
}

/// Lit le réglage SCT ERC : `Some((lecture, écriture))` en dixièmes de seconde
/// (0 = désactivé), `None` si le disque ne le gère pas.
fn read_erc(dev: &str) -> Option<(u32, u32)> {
    let out = run("smartctl", &["-l", "scterc", dev])?;
    let val = |key: &str| -> Option<u32> {
        let l = out.lines().find(|l| l.trim_start().starts_with(key))?;
        let v = l.split(':').nth(1)?.trim();
        if v.starts_with("Disabled") { Some(0) } else { v.split_whitespace().next()?.parse().ok() }
    };
    Some((val("Read")?, val("Write")?))
}

impl Tuning {
    /// Applique les réglages à la source (si c'est un périphérique bloc). `log` reçoit
    /// ce qui est fait. En dry-run, n'affiche que ce qui serait fait.
    pub(crate) fn apply(source: &Path, delai: Option<u32>, dry: bool, log: &mut dyn FnMut(&str)) -> Tuning {
        let mut t = Tuning { todo: vec![] };
        let dev = source.to_string_lossy().into_owned();
        let name = source.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let disk = parent_disk(&name);
        let disk_dev = format!("/dev/{disk}");

        let Some(n) = delai else { return t };
        // Lecture anticipée coupée.
        if dry {
            log(&format!("      $ blockdev --setra 0 {dev}   (rétabli à la fin)"));
        } else if let Some(ra) = run("blockdev", &["--getra", &dev]) {
            let ra = ra.trim().to_string();
            if run("blockdev", &["--setra", "0", &dev]).is_some() {
                log(&format!("      lecture anticipée de {dev} : {ra} → 0 secteur"));
                t.todo.push(Restore::ReadAhead { dev: dev.clone(), ra });
            }
        }

        // SCT ERC : le disque abandonne un secteur au bout de n secondes.
        let erc = if dry { None } else { read_erc(&disk_dev) };
        let erc_ok = match erc {
            Some((r, w)) => {
                let arg = format!("scterc,{},{}", n * 10, if w == 0 { 70 } else { w });
                if run("smartctl", &["-l", &arg, &disk_dev]).is_some() {
                    log(&format!("      {disk_dev} : reprise interne (SCT ERC) lecture {:.1} s → {n} s", r as f64 / 10.0));
                    t.todo.push(Restore::Erc { dev: disk_dev.clone(), read: r, write: w });
                    true
                } else {
                    false
                }
            }
            None => {
                if dry {
                    log(&format!("      $ smartctl -l scterc,{},70 {disk_dev}   (rétabli à la fin)", n * 10));
                } else {
                    log(&format!("      {disk_dev} : SCT ERC non géré (smartctl absent ou disque sans ERC) — le disque gardera son propre délai"));
                }
                false
            }
        };
        // Délai noyau : un peu au-dessus de l'ERC si le disque l'applique, sinon n.
        let k = if erc_ok { n + 10 } else { n };
        let file = PathBuf::from("/sys/block").join(&disk).join("device/timeout");
        if dry {
            log(&format!("      $ echo {} > {}   ({} s si le disque refuse l'ERC ; rétabli à la fin)", n + 10, file.display(), n));
        } else if let Ok(old) = std::fs::read_to_string(&file) {
            let old = old.trim().to_string();
            if std::fs::write(&file, k.to_string()).is_ok() {
                log(&format!("      délai du noyau pour {disk} : {old} s → {k} s"));
                t.todo.push(Restore::KernelTimeout { file, value: old });
            }
        } else {
            log(&format!("      délai du noyau : non réglable pour {disk} (pas de {})", file.display()));
        }
        t
    }

    /// Remet tout comme avant, en le notant au journal.
    pub(crate) fn restore(&mut self, log: &mut dyn FnMut(&str)) {
        for r in self.todo.drain(..).rev() {
            match r {
                Restore::ReadAhead { dev, ra } => {
                    let _ = run("blockdev", &["--setra", &ra, &dev]);
                    log(&format!("      lecture anticipée de {dev} rétablie : {ra}"));
                }
                Restore::KernelTimeout { file, value } => {
                    let _ = std::fs::write(&file, &value);
                    log(&format!("      délai du noyau rétabli : {value} s"));
                }
                Restore::Erc { dev, read, write } => {
                    let _ = run("smartctl", &["-l", &format!("scterc,{read},{write}"), &dev]);
                    log(&format!("      {dev} : SCT ERC rétabli"));
                }
            }
        }
    }
}

impl Drop for Tuning {
    fn drop(&mut self) {
        self.restore(&mut |_| {});
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disque_parent_sans_sysfs() {
        // Hors sysfs (nom inconnu) : on garde le nom tel quel.
        assert_eq!(parent_disk("pas-un-disque"), "pas-un-disque");
    }
}
