//! Lecture seule ou écriture : l'état du montage d'un disque Windows, et comment en changer.
//!
//! Regarder un disque monté en écriture n'est pas neutre. Le pilote `ntfs3` corrige des fiches
//! de fichiers à la simple lecture (« Correct links count » dans le journal du noyau), donc une
//! capture ou un diagnostic peut modifier le Windows examiné. D'où la règle : lecture seule pour
//! regarder, écriture seulement le temps d'une opération demandée.
//!
//! Linux seulement ; ailleurs, l'état est inconnu et rien n'est bloqué.

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mount {
    /// `/dev/sdb3`
    pub device: String,
    /// `8:19` (numéro du noyau).
    pub number: String,
    pub point: PathBuf,
    pub fs: String,
    pub ro: bool,
}

impl Mount {
    pub fn ntfs(&self) -> bool {
        // fuseblk : ntfs-3g
        matches!(self.fs.as_str(), "ntfs3" | "ntfs" | "fuseblk")
    }
}

/// Chemins de mountinfo : espaces et consorts y sont en octal.
fn unescape(s: &str) -> String {
    s.replace("\\040", " ").replace("\\011", "\t").replace("\\012", "\n").replace("\\134", "\\")
}

/// Montage le plus précis contenant ce dossier ; à égalité, le dernier (il recouvre l'autre).
pub(crate) fn find(p: &Path, mountinfo: &str) -> Option<Mount> {
    let mut best: Option<Mount> = None;
    for l in mountinfo.lines() {
        let f: Vec<&str> = l.split(' ').collect();
        let Some(sep) = f.iter().position(|x| *x == "-") else { continue };
        let (Some(number), Some(dir), Some(opts)) = (f.get(2), f.get(4), f.get(5)) else { continue };
        let (Some(fs), Some(device)) = (f.get(sep + 1), f.get(sep + 2)) else { continue };
        let point = PathBuf::from(unescape(dir));
        if p.starts_with(&point) && best.as_ref().is_none_or(|b| point.components().count() >= b.point.components().count()) {
            let has_ro = |o: &str| o.split(',').any(|x| x == "ro");
            best = Some(Mount {
                device: unescape(device),
                number: number.to_string(),
                point,
                fs: fs.to_string(),
                ro: has_ro(opts) || f.get(sep + 3).is_some_and(|o| has_ro(o)),
            });
        }
    }
    best
}

/// Disques NTFS montés, quel que soit leur contenu.
pub fn ntfs_mounts() -> Vec<Mount> {
    let all = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
    let mut v: Vec<Mount> = Vec::new();
    for l in all.lines() {
        let Some(p) = l.split(' ').nth(4).map(|d| PathBuf::from(unescape(d))) else { continue };
        if let Some(m) = find(&p, &all).filter(|m| m.ntfs() && m.point == p) {
            if !v.contains(&m) {
                v.push(m);
            }
        }
    }
    v
}

/// Montage qui porte ce dossier (ou ce fichier).
pub fn of(p: &Path) -> Option<Mount> {
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    find(&p.canonicalize().ok()?, &mounts)
}

/// Disque Windows monté en écriture : à dire avant de le lire.
pub fn warning(p: &Path) -> Option<String> {
    let m = of(p).filter(|m| m.ntfs() && !m.ro)?;
    Some(format!(
        "disque monté en écriture : le pilote NTFS peut le modifier même à la lecture.\n  Lecture seule : udisksctl unmount -b {0} && udisksctl mount -b {0} -o ro",
        m.device
    ))
}

fn is_root() -> bool {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| s.lines().find_map(|l| l.strip_prefix("Uid:").and_then(|v| v.split_whitespace().nth(1).map(|u| u == "0"))))
        .unwrap_or(false)
}

fn run(cmd: &str, args: &[&str]) -> Result<(), String> {
    let o = Command::new(cmd).args(args).env("LC_ALL", "C").output().map_err(|e| format!("{cmd} : {e}"))?;
    if o.status.success() {
        return Ok(());
    }
    let e = String::from_utf8_lossy(&o.stderr).trim().to_string();
    let low = e.to_lowercase();
    Err(if low.contains("busy") {
        "disque occupé : ferme les fenêtres et les terminaux ouverts dessus, puis réessaie".into()
    } else if low.contains("not authorized") || low.contains("dismissed") {
        "autorisation refusée".into()
    } else {
        e
    })
}

/// Ce que l'on demande au montage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Ro,
    Rw,
    /// Écriture sur un disque marqué « mal refermé » : `ntfs3` rejoue le journal du disque, puis
    /// passe outre l'avertissement. Seulement après un refus, sur demande explicite.
    Force,
}

/// Début du message quand le pilote refuse d'écrire et que forcer est possible.
pub const REFUSED: &str = "le pilote refuse l'écriture : ce disque est marqué « mal refermé »";

/// Windows en veille prolongée ou en démarrage rapide : sa mémoire est dans `hiberfil.sys`, et
/// écrire sur le disque abîmerait ses fichiers à la reprise.
fn hibernated(point: &Path) -> bool {
    use std::io::Read;
    let mut b = [0u8; 4];
    std::fs::File::open(point.join("hiberfil.sys")).and_then(|mut f| f.read_exact(&mut b)).is_ok() && matches!(&b.to_ascii_lowercase()[..], b"hibr" | b"rstr")
}

fn refusal(asleep: bool, e: &str) -> String {
    if asleep {
        return "Windows est en veille prolongée (ou en démarrage rapide) : écrire sur ce disque abîmerait ses fichiers. Démarre-le, puis éteins-le avec « shutdown /s /t 0 »".into();
    }
    format!("{REFUSED}. Le mieux : démarrer ce Windows et l'éteindre proprement. S'il ne démarre plus, l'écriture peut être forcée, de préférence après une image du disque\n({e})")
}

/// Repasse le disque en écriture ou en lecture seule, au même endroit.
pub fn remount(p: &Path, mode: Mode) -> Result<(), String> {
    let m = of(p).ok_or("ce dossier n'est pas sur un disque reconnu")?;
    let rw = mode != Mode::Ro;
    if m.ro != rw {
        return Ok(());
    }
    let asleep = rw && m.ntfs() && hibernated(&m.point);
    if asleep {
        return Err(refusal(true, ""));
    }
    let opts = match mode {
        Mode::Ro => "ro",
        Mode::Rw => "rw",
        Mode::Force => "rw,force",
    };
    if is_root() {
        run("mount", &["-o", &format!("remount,{opts}"), &m.point.to_string_lossy()]).map_err(|e| if rw { refusal(false, &e) } else { e })?;
    } else {
        // démonter puis remonter : le pilote refait ses vérifications, et pas besoin d'être root
        run("udisksctl", &["unmount", "-b", &m.device])?;
        if let Err(e) = run("udisksctl", &["mount", "-b", &m.device, "-o", opts]) {
            // ne pas laisser le disque démonté
            let back = run("udisksctl", &["mount", "-b", &m.device, "-o", "ro"]);
            let why = match mode {
                Mode::Force if e.contains("not allowed") => format!(
                    "udisks n'autorise pas l'option « force » : installe le paquet winrescue-readonly, ou monte le disque à la main :\n  udisksctl unmount -b {0}\n  sudo mount -t ntfs3 -o force,uid=$(id -u),gid=$(id -g) {0} /mnt",
                    m.device
                ),
                Mode::Rw => refusal(false, &e),
                _ => e,
            };
            return Err(match back {
                Ok(()) => format!("{why}\nLe disque est resté en lecture seule."),
                Err(_) => format!("{why}\nLe disque est maintenant démonté : remonte-le depuis le gestionnaire de fichiers."),
            });
        }
    }
    match of(p) {
        // un pilote peut accepter la demande, puis se rabattre sur la lecture seule
        Some(n) if n.device == m.device && n.ro == rw => Err(if rw { refusal(false, "monté, mais en lecture seule") } else { "le disque est resté en écriture".into() }),
        Some(n) if n.device == m.device => Ok(()),
        _ => Err(format!("{} est maintenant monté ailleurs : rouvre-le", m.device)),
    }
}

/// Droit d'écrire, rendu à la fin : le disque revient en lecture seule s'il l'était.
pub struct Access(Option<PathBuf>);

impl Drop for Access {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            if let Err(e) = remount(&p, Mode::Ro) {
                eprintln!("retour en lecture seule impossible : {e}");
            }
        }
    }
}

/// À prendre avant d'écrire. Sur un disque en lecture seule : refusé sans `allow`.
pub fn write_access(p: &Path, allow: Option<Mode>) -> Result<Access, String> {
    match of(p) {
        Some(m) if m.ro => {
            let Some(mode) = allow else {
                return Err(format!(
                    "{} est monté en lecture seule. Ajoute --remount : il passera en écriture le temps de l'opération, puis reviendra en lecture seule",
                    m.point.display()
                ));
            };
            remount(p, mode).map_err(|e| if mode == Mode::Rw && e.starts_with(REFUSED) { format!("{e}\nPour forcer : --force-mount") } else { e })?;
            Ok(Access(Some(m.point)))
        }
        _ => Ok(Access(None)),
    }
}

/// Options `--remount` et `--force-mount` des outils en ligne de commande.
pub fn from_flags(remount: bool, force: bool) -> Option<Mode> {
    if force { Some(Mode::Force) } else { remount.then_some(Mode::Rw) }
}

/// Suivi du montage pour une interface : état relu chaque seconde, bascule en arrière-plan.
#[derive(Default)]
pub struct Watch {
    last: Option<(PathBuf, Instant, Option<Mount>)>,
    job: Option<(Receiver<Result<(), String>>, bool)>,
    /// Le pilote vient de refuser l'écriture sur un disque mal refermé : forcer est possible.
    pub refused: bool,
}

impl Watch {
    pub fn get(&mut self, p: &Path) -> Option<Mount> {
        if self.last.as_ref().is_none_or(|(q, t, _)| q != p || t.elapsed() > Duration::from_secs(1)) {
            self.last = Some((p.to_path_buf(), Instant::now(), of(p)));
        }
        self.last.as_ref().and_then(|l| l.2.clone())
    }

    pub fn ro(&mut self, p: &Path) -> bool {
        self.get(p).is_some_and(|m| m.ro)
    }

    /// Bascule en cours : vers l'écriture (`true`) ou la lecture seule.
    pub fn busy(&self) -> Option<bool> {
        self.job.as_ref().map(|j| j.1)
    }

    pub fn switch(&mut self, p: &Path, mode: Mode) {
        if self.job.is_some() {
            return;
        }
        let (tx, rx) = channel();
        let p = p.to_path_buf();
        std::thread::spawn(move || {
            let _ = tx.send(remount(&p, mode));
        });
        self.job = Some((rx, mode != Mode::Ro));
    }

    /// Bascule terminée : son sens, et ce qui a échoué.
    pub fn poll(&mut self) -> Option<(bool, Result<(), String>)> {
        let (rx, rw) = self.job.as_ref()?;
        let r = match rx.try_recv() {
            Ok(r) => r,
            Err(TryRecvError::Empty) => return None,
            Err(TryRecvError::Disconnected) => Err("interrompu (erreur interne)".into()),
        };
        let rw = *rw;
        (self.job, self.last) = (None, None);
        self.refused = matches!(&r, Err(e) if e.starts_with(REFUSED));
        Some((rw, r))
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    const M: &str = "1 0 8:1 / / rw,relatime - ext4 /dev/sda1 rw\n\
        2 1 8:19 / /media/lubu/8A8C ro,nosuid - ntfs3 /dev/sdb3 ro,uid=1000\n\
        3 1 8:35 / /media/lubu/Disque\\040C rw,nosuid shared:3 - fuseblk /dev/sdc3 rw,user_id=0\n\
        4 1 0:60 / /home/lubu/rescuekey rw - vboxsf rescuekey rw\n";

    #[test]
    fn etat_du_montage() {
        let f = |p: &str| find(Path::new(p), M).unwrap();
        let a = f("/media/lubu/8A8C/Windows/System32/config");
        assert!(a.ro && a.ntfs() && a.device == "/dev/sdb3" && a.number == "8:19");
        let b = f("/media/lubu/Disque C/Windows");
        assert!(!b.ro && b.ntfs() && b.point == Path::new("/media/lubu/Disque C"));
        assert!(!f("/home/lubu/rescuekey/sam").ntfs());
        assert_eq!(f("/media/lubu/8A8Cbis").device, "/dev/sda1");
    }

    #[test]
    fn dossier_ordinaire() {
        // pas de disque Windows : ni avertissement, ni blocage
        let d = std::env::temp_dir();
        assert_eq!(warning(&d), None);
        assert!(write_access(&d, None).is_ok());
    }
}
