//! Source qui survit à une déconnexion du disque.
//!
//! Un disque mourant (alimentation, chaleur, contrôleur USB) peut quitter le bus
//! en pleine copie : `/dev/sdX` disparaît, puis revient — souvent sous un AUTRE
//! nom (sdc → sdd). Sans précaution, toutes les lectures suivantes échouent et
//! seraient marquées « illisibles ».
//!
//! Ici, une lecture qui échoue déclenche une vérification : le disque est-il
//! toujours là, avec le même numéro de majeur:mineur ? Oui → vraie erreur de
//! lecture (rendue à blkcopy, qui saute la zone). Non → déconnexion : on attend
//! qu'un disque de même numéro de série ET de même taille réapparaisse, on le
//! rouvre (réglages « disque fragile » réappliqués) et on relit le même bloc.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Ce qui identifie le disque, quel que soit son nom.
#[derive(Debug, Clone, PartialEq)]
pub struct Identite {
    pub serie: String,
    pub octets: u64,
}

/// Disque bloc vu dans /sys : nom, majeur:mineur, taille, n° de série.
#[derive(Debug, Clone)]
pub struct Vu {
    pub nom: String,
    pub dev: String,
    pub id: Identite,
}

fn lire(p: impl AsRef<Path>) -> Option<String> {
    std::fs::read_to_string(p).ok().map(|s| s.trim().to_string())
}

/// Lit un disque dans `<sys>/class/block/<nom>` (racine `sys` remplaçable pour les tests).
pub fn vu(sys: &Path, nom: &str) -> Option<Vu> {
    let b = sys.join("class/block").join(nom);
    let dev = lire(b.join("dev"))?;
    let secteurs: u64 = lire(b.join("size"))?.parse().ok()?;
    // Selon le pilote : NVMe/MMC (device/serial), virtio (serial), SATA/USB via la
    // base udev (ce que lsblk affiche), sinon les pages SCSI.
    let udev = || {
        let d = std::fs::read_to_string(sys.join("../run/udev/data").join(format!("b{dev}")))
            .or_else(|_| std::fs::read_to_string(format!("/run/udev/data/b{dev}")))
            .ok()?;
        d.lines().find_map(|l| l.strip_prefix("E:ID_SERIAL_SHORT=").or_else(|| l.strip_prefix("E:ID_SERIAL=")).map(str::to_string))
    };
    let serie = lire(b.join("device/serial"))
        .filter(|s| !s.is_empty())
        .or_else(|| lire(b.join("serial")).filter(|s| !s.is_empty()))
        .or_else(udev)
        .or_else(|| lire(b.join("device/vpd_pg80")).map(|s| s.chars().filter(|c| c.is_ascii_graphic()).collect()))
        .or_else(|| lire(b.join("device/wwid")))
        .filter(|s| !s.is_empty())?;
    Some(Vu { nom: nom.into(), dev, id: Identite { serie, octets: secteurs * 512 } })
}

/// Cherche parmi les disques présents celui qui a cette identité.
pub fn retrouver(sys: &Path, id: &Identite) -> Option<Vu> {
    let mut noms: Vec<String> = std::fs::read_dir(sys.join("class/block"))
        .ok()?
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .collect();
    noms.sort();
    noms.iter().filter_map(|n| vu(sys, n)).find(|v| v.id == *id)
}

/// Lecture directe (O_DIRECT) d'un périphérique bloc : exactement ce qu'on demande, en
/// un gros bloc, sans passer par le cache. Avec le cache il faudrait choisir entre une
/// lecture anticipée (qui va lire autour, y compris dans les zones abîmées) et pas de
/// lecture anticipée du tout (le noyau lit alors page par page, 4 Kio : très lent).
struct Direct {
    f: File,
    tampon: Vec<u8>,
}

/// Alignement exigé en mémoire ; couvre les secteurs de 512 o et de 4 Kio.
const ALIGN: usize = 4096;

impl Direct {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64")))]
    fn sur(f: &File) -> Option<Direct> {
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
        const O_DIRECT: i32 = if cfg!(target_arch = "aarch64") { 0o200000 } else { 0o40000 };
        if !f.metadata().ok()?.file_type().is_block_device() {
            return None;
        }
        let f = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(O_DIRECT)
            .open(format!("/proc/self/fd/{}", f.as_raw_fd()))
            .ok()?;
        Some(Direct { f, tampon: Vec::new() })
    }
    #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "x86", target_arch = "aarch64"))))]
    fn sur(_: &File) -> Option<Direct> {
        None
    }

    fn lire(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        if self.tampon.len() < buf.len() + ALIGN {
            self.tampon = vec![0; buf.len() + ALIGN];
        }
        let d = self.tampon.as_ptr().align_offset(ALIGN);
        let zone = &mut self.tampon[d..d + buf.len()];
        self.f.seek(SeekFrom::Start(off))?;
        self.f.read_exact(zone)?;
        buf.copy_from_slice(zone);
        Ok(())
    }
}

/// Source rebranchable. Pour un fichier image (pas de /sys), simple passe-plat.
pub struct Rebranchable<'a> {
    f: File,
    /// Le même périphérique en lecture directe (voir [`Direct`]).
    direct: Option<Direct>,
    suivi: Option<Vu>,
    sys: PathBuf,
    cancel: Option<Arc<AtomicBool>>,
    /// Appelé à chaque disparition / retour (texte pour le journal, présent ou non).
    pub signaler: Box<dyn FnMut(&str, bool) + 'a>,
    /// Appelé avec le nouveau nom au retour (réglages du disque fragile).
    pub rebranche: Box<dyn FnMut(&str) + 'a>,
    /// Comment rouvrir la source au retour, si ce n'est pas le disque lui-même qu'on
    /// lit (volume BitLocker ouvert dessus). Reçoit le chemin du disque revenu.
    pub ouvrir: Option<Box<dyn FnMut(&Path) -> io::Result<File> + 'a>>,
    /// On lit à travers une couche (déchiffrement, overlay) posée sur le disque : elle
    /// pourrait rendre des données fausses sans erreur s'il disparaît. Présence
    /// vérifiée après CHAQUE lecture réussie.
    pub indirecte: bool,
    /// Ce qu'on lit ne peut pas être rouvert (overlay rétréci) : au lieu d'attendre le
    /// disque, on arrête la copie, et `perdue` passe à vrai.
    pub sans_retour: bool,
    pub perdue: std::rc::Rc<std::cell::Cell<bool>>,
    pub coupures: u32,
    pub attente: Duration,
    /// Intervalle de recherche du disque pendant l'attente.
    pub sondage: Duration,
}

impl<'a> Rebranchable<'a> {
    pub fn new(f: File, chemin: &Path, cancel: Option<Arc<AtomicBool>>) -> Self {
        let sys = PathBuf::from("/sys");
        let suivi = std::fs::canonicalize(chemin)
            .ok()
            .and_then(|c| c.file_name().map(|n| n.to_string_lossy().into_owned()))
            .and_then(|n| vu(&sys, &n));
        Rebranchable {
            direct: Direct::sur(&f),
            f,
            suivi,
            sys,
            cancel,
            signaler: Box::new(|_, _| {}),
            rebranche: Box::new(|_| {}),
            ouvrir: None,
            indirecte: false,
            sans_retour: false,
            perdue: Default::default(),
            coupures: 0,
            attente: Duration::ZERO,
            sondage: Duration::from_secs(1),
        }
    }

    /// Suit un disque déjà identifié (`None` : fichier image, simple passe-plat).
    pub fn suivant(f: File, suivi: Option<Vu>, cancel: Option<Arc<AtomicBool>>) -> Self {
        let mut r = Rebranchable::new(f, Path::new("/nonexistent"), cancel);
        r.suivi = suivi;
        r
    }

    /// Le disque suivi, sous son nom actuel (après un éventuel retour).
    pub fn suivi(&self) -> Option<&Vu> {
        self.suivi.as_ref()
    }

    /// Pour les tests : autre racine /sys, disque suivi donné.
    pub fn avec_sys(f: File, sys: PathBuf, suivi: Option<Vu>, cancel: Option<Arc<AtomicBool>>) -> Self {
        let mut r = Rebranchable::new(f, Path::new("/nonexistent"), cancel);
        r.sys = sys;
        r.suivi = suivi;
        r
    }

    /// Le disque suivi est-il toujours là, sous le même nom et le même numéro ?
    fn toujours_la(&self, s: &Vu) -> bool {
        vu(&self.sys, &s.nom).is_some_and(|v| v.dev == s.dev && v.id == s.id)
    }

    fn annule(&self) -> bool {
        self.cancel.as_ref().is_some_and(|c| c.load(Ordering::Relaxed))
    }

    /// Attend le retour du disque ; rouvre et met à jour le nom suivi.
    fn attendre(&mut self, s: Vu) -> io::Result<()> {
        if self.sans_retour {
            self.perdue.set(true);
            return Err(io::Error::new(io::ErrorKind::Interrupted, "source déconnectée"));
        }
        self.coupures += 1;
        (self.signaler)(
            &format!(
                "SOURCE DÉCONNECTÉE ({}, n° {}) : copie en pause, en attente de son retour — rebranche-la, ou refroidis-la ; « Annuler » garde la carte pour reprendre",
                s.nom, s.id.serie
            ),
            false,
        );
        let debut = Instant::now();
        loop {
            if self.annule() {
                return Err(io::Error::new(io::ErrorKind::Interrupted, "annulé pendant l'attente du disque"));
            }
            if let Some(v) = retrouver(&self.sys, &s.id) {
                // Laisser le noyau finir de l'initialiser avant de le rouvrir.
                std::thread::sleep(self.sondage.min(Duration::from_secs(2)));
                let chemin = self.sys_dev(&v.nom);
                let ouvert = match self.ouvrir.as_mut() {
                    Some(o) => o(&chemin),
                    None => File::open(&chemin),
                };
                match ouvert {
                    Ok(f) => {
                        self.direct = Direct::sur(&f);
                        self.f = f;
                        (self.rebranche)(&v.nom);
                        self.attente += debut.elapsed();
                        (self.signaler)(
                            &format!(
                                "source revenue sous {} après {} s : la copie reprend",
                                chemin.display(),
                                debut.elapsed().as_secs()
                            ),
                            true,
                        );
                        self.suivi = Some(v);
                        return Ok(());
                    }
                    Err(_) => {} // pas encore prête : on réessaie au prochain tour
                }
            }
            std::thread::sleep(self.sondage);
        }
    }

    /// Chemin du nœud de périphérique (dans les tests : un fichier à côté de /sys).
    fn sys_dev(&self, nom: &str) -> PathBuf {
        if self.sys == Path::new("/sys") {
            PathBuf::from("/dev").join(nom)
        } else {
            self.sys.join("dev").join(nom)
        }
    }

    fn lecture(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        if let Some(d) = self.direct.as_mut() {
            match d.lire(off, buf) {
                // Refus de l'alignement ou du mode : on finit en lecture ordinaire.
                Err(e) if e.kind() == io::ErrorKind::InvalidInput => self.direct = None,
                r => return r,
            }
        }
        self.f.seek(SeekFrom::Start(off))?;
        self.f.read_exact(buf)
    }
}

impl blkcopy::Source for Rebranchable<'_> {
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        loop {
            match self.lecture(off, buf) {
                Ok(()) => match self.suivi.clone().filter(|_| self.indirecte) {
                    Some(s) if !self.toujours_la(&s) => self.attendre(s)?, // données douteuses : à relire
                    _ => return Ok(()),
                },
                Err(e) => {
                    let Some(s) = self.suivi.clone() else { return Err(e) };
                    if self.toujours_la(&s) {
                        return Err(e); // vrai secteur illisible
                    }
                    self.attendre(s)?;
                    // puis relire le même bloc avec le disque rouvert
                }
            }
        }
    }
}

// un disque qui part et revient, vu par /sys : Linux seulement, comme la copie elle-même
#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use blkcopy::Source;
    use std::io::Write;

    /// Faux /sys avec un disque `nom` (dev, taille en secteurs, série).
    fn brancher(sys: &Path, nom: &str, dev: &str, contenu: &[u8], serie: &str) {
        let b = sys.join("class/block").join(nom);
        std::fs::create_dir_all(b.join("device")).unwrap();
        std::fs::write(b.join("dev"), dev).unwrap();
        std::fs::write(b.join("size"), (contenu.len() / 512).to_string()).unwrap();
        std::fs::write(b.join("device/serial"), serie).unwrap();
        std::fs::create_dir_all(sys.join("dev")).unwrap();
        std::fs::File::create(sys.join("dev").join(nom)).unwrap().write_all(contenu).unwrap();
    }
    fn debrancher(sys: &Path, nom: &str) {
        let _ = std::fs::remove_dir_all(sys.join("class/block").join(nom));
        let _ = std::fs::remove_file(sys.join("dev").join(nom));
    }

    /// Fichier qui « meurt » : toute lecture échoue (comme un disque parti du bus).
    fn fichier_mort(dir: &Path) -> File {
        // Un dossier ouvert en lecture : read() renvoie EISDIR.
        File::open(dir).unwrap()
    }

    #[test]
    fn disque_parti_puis_revenu_sous_un_autre_nom() {
        let t = tempfile::tempdir().unwrap();
        let sys = t.path().join("sys");
        let data: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        brancher(&sys, "sdc", "8:32", &data, "WD-123");
        let suivi = vu(&sys, "sdc").unwrap();
        // Le disque vient de partir : le descripteur est mort, sdc a disparu.
        debrancher(&sys, "sdc");
        let mut r = Rebranchable::avec_sys(fichier_mort(t.path()), sys.clone(), Some(suivi), None);
        r.sondage = Duration::from_millis(20);
        let journal = std::rc::Rc::new(std::cell::RefCell::new(Vec::<(String, bool)>::new()));
        let j2 = journal.clone();
        r.signaler = Box::new(move |s, ok| j2.borrow_mut().push((s.to_string(), ok)));
        let renomme = std::rc::Rc::new(std::cell::RefCell::new(String::new()));
        let r2 = renomme.clone();
        r.rebranche = Box::new(move |n| *r2.borrow_mut() = n.to_string());
        // Il revient sous « sdd » (autre majeur:mineur) un peu plus tard.
        let sys2 = sys.clone();
        let d2 = data.clone();
        let h = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(120));
            brancher(&sys2, "sdd", "8:48", &d2, "WD-123");
        });
        let mut buf = vec![0u8; 512];
        r.read_at(1024, &mut buf).unwrap();
        h.join().unwrap();
        assert_eq!(&buf[..], &data[1024..1536], "le même bloc relu sur le disque revenu");
        assert_eq!(r.coupures, 1);
        assert_eq!(*renomme.borrow(), "sdd");
        let j = journal.borrow();
        assert!(!j[0].1 && j[0].0.contains("DÉCONNECTÉE"));
        assert!(j[1].1 && j[1].0.contains("sdd"));
    }

    /// Le pilote loop rend des zéros sans erreur quand le disque est parti : une
    /// lecture « réussie » à travers une couche doit être refaite, pas gardée.
    #[test]
    fn lecture_reussie_mais_disque_parti() {
        let t = tempfile::tempdir().unwrap();
        let sys = t.path().join("sys");
        let data = vec![7u8; 4096];
        brancher(&sys, "sdc", "8:32", &data, "WD-123");
        let suivi = vu(&sys, "sdc").unwrap();
        debrancher(&sys, "sdc");
        let zeros = t.path().join("zeros");
        std::fs::write(&zeros, vec![0u8; 4096]).unwrap();
        brancher(&sys, "sdd", "8:48", &data, "WD-123");
        let clair = sys.join("dev/sdd");
        let mut r = Rebranchable::avec_sys(File::open(&zeros).unwrap(), sys.clone(), Some(suivi.clone()), None);
        r.sondage = Duration::from_millis(5);
        r.indirecte = true;
        r.ouvrir = Some(Box::new(move |_| File::open(&clair)));
        let mut buf = vec![1u8; 512];
        r.read_at(0, &mut buf).unwrap();
        assert_eq!(buf, vec![7u8; 512]);
        assert_eq!(r.coupures, 1);
        drop(r);
        // Overlay rétréci : pas d'attente, arrêt signalé.
        let mut r = Rebranchable::avec_sys(File::open(&zeros).unwrap(), sys, Some(suivi), None);
        r.indirecte = true;
        r.sans_retour = true;
        assert!(r.read_at(0, &mut buf).is_err());
        assert!(r.perdue.get());
    }

    #[test]
    fn autre_disque_branche_n_est_pas_pris() {
        let t = tempfile::tempdir().unwrap();
        let sys = t.path().join("sys");
        let data = vec![7u8; 4096];
        brancher(&sys, "sdc", "8:32", &data, "WD-123");
        let suivi = vu(&sys, "sdc").unwrap();
        debrancher(&sys, "sdc");
        // Un disque de même taille mais d'une autre série arrive : ignoré.
        brancher(&sys, "sdd", "8:48", &vec![9u8; 4096], "SEAGATE-9");
        let cancel = Arc::new(AtomicBool::new(false));
        let mut r = Rebranchable::avec_sys(fichier_mort(t.path()), sys.clone(), Some(suivi), Some(cancel.clone()));
        r.sondage = Duration::from_millis(20);
        let c2 = cancel.clone();
        let h = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(150));
            c2.store(true, Ordering::Relaxed);
        });
        let mut buf = vec![0u8; 512];
        let e = r.read_at(0, &mut buf).unwrap_err();
        h.join().unwrap();
        assert_eq!(e.kind(), io::ErrorKind::Interrupted, "annulation pendant l'attente");
        assert_eq!(buf, vec![0u8; 512], "rien lu sur le mauvais disque");
    }

    #[test]
    fn vrai_secteur_illisible_rendu_tel_quel() {
        let t = tempfile::tempdir().unwrap();
        let sys = t.path().join("sys");
        brancher(&sys, "sdc", "8:32", &vec![1u8; 4096], "WD-123");
        let suivi = vu(&sys, "sdc").unwrap();
        // Disque toujours là, mais la lecture échoue : erreur rendue, pas d'attente.
        let mut r = Rebranchable::avec_sys(fichier_mort(t.path()), sys, Some(suivi), None);
        let mut buf = vec![0u8; 512];
        assert!(r.read_at(0, &mut buf).is_err());
        assert_eq!(r.coupures, 0);
    }
}
