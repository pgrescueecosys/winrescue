//! `blkcopy` — copie de blocs **tolérante aux erreurs**, façon GNU ddrescue.
//!
//! Stratégie (celle de ddrescue, simplifiée) :
//! 1. **Passe rapide** à gros blocs. Sur une erreur, on marque la zone « à reprendre »
//!    et on **saute** de plus en plus loin : sur un disque qui meurt, s'acharner sur
//!    une zone abîmée use le disque et fait perdre ce qui est encore lisible ailleurs.
//! 2. **Grattage** secteur par secteur des zones à reprendre. Un secteur illisible est
//!    marqué « - », et **mis à zéro sur la cible** (pas de données périmées).
//!
//! Tout est noté dans une **mapfile** compatible ddrescue (sauvegardée régulièrement) :
//! une copie interrompue reprend là où elle s'était arrêtée.
//!
//! Le moteur ne connaît que des octets : *quoi* copier (tout, ou seulement les
//! clusters utilisés) est décidé par l'appelant via la liste de zones.

#![forbid(unsafe_code)]

mod mapfile;
pub use mapfile::{Block, Mapfile, Status};

use std::io::{self, Read, Seek, SeekFrom, Write};

/// Source de lecture positionnée.
pub trait Source {
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()>;
}
/// Cible d'écriture positionnée.
pub trait Sink {
    fn write_at(&mut self, off: u64, buf: &[u8]) -> io::Result<()>;
    fn sync(&mut self) -> io::Result<()>;
}

impl<T: Read + Seek> Source for T {
    fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
        self.seek(SeekFrom::Start(off))?;
        self.read_exact(buf)
    }
}

/// Adaptateur d'écriture (un `File` est à la fois `Read` et `Write` : on évite
/// l'ambiguïté avec `Source` en passant par ce petit enrobage).
pub struct WriteTo<W: Write + Seek>(pub W);

impl<W: Write + Seek> Sink for WriteTo<W> {
    fn write_at(&mut self, off: u64, buf: &[u8]) -> io::Result<()> {
        self.0.seek(SeekFrom::Start(off))?;
        self.0.write_all(buf)
    }
    fn sync(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Réglages de la copie.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    /// Taille des lectures de la passe rapide (1 Mio par défaut).
    pub block: u64,
    /// Taille d'un secteur (grattage, alignement).
    pub sector: u64,
    /// Saut maximal après des erreurs successives.
    pub max_skip: u64,
    /// Sauvegarder la mapfile tous les N octets traités.
    pub save_every: u64,
    /// Pause après chaque erreur de lecture (laisser refroidir / se stabiliser un
    /// disque qui chauffe), comme `--pause-on-error` de ddrescue. Zéro par défaut.
    pub pause_on_error: std::time::Duration,
}

impl Default for Options {
    fn default() -> Self {
        Options { block: 1 << 20, sector: 512, max_skip: 64 << 20, save_every: 256 << 20, pause_on_error: std::time::Duration::ZERO }
    }
}

/// Bilan d'une copie.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Report {
    pub copied: u64,
    pub bad: u64,
    pub read_errors: u64,
}

/// Une copie : où est la partition côté source, où elle va côté cible.
/// Les positions de la mapfile sont **côté source** (comme ddrescue).
#[derive(Debug, Clone, Copy)]
pub struct Placement {
    /// Début de la zone dans la source (octets).
    pub src_base: u64,
    /// Début de la zone dans la cible (octets).
    pub dst_base: u64,
}

impl Placement {
    fn dst(&self, src_pos: u64) -> u64 {
        src_pos - self.src_base + self.dst_base
    }
}

/// Copie tout ce qui, dans `map`, n'est pas encore `Finished` ni `Bad`.
/// `save` est appelé régulièrement avec la carte à jour (pour la persister) ;
/// `progress(fait, total, carte)` pour l'affichage — s'il renvoie `false`, la copie
/// s'arrête proprement (carte sauvée) et `run` renvoie une erreur `Interrupted` :
/// on peut reprendre plus tard à partir de la mapfile.
pub fn run(
    src: &mut impl Source,
    dst: &mut impl Sink,
    at: Placement,
    map: &mut Mapfile,
    opts: Options,
    mut save: impl FnMut(&Mapfile) -> io::Result<()>,
    mut progress: impl FnMut(u64, u64, &Mapfile) -> bool,
) -> io::Result<Report> {
    let interrupted = || io::Error::new(io::ErrorKind::Interrupted, "copie interrompue (reprise possible)");
    let mut rep = Report::default();
    let total: u64 = map.blocks.iter().map(|b| b.size).sum();
    let already = map.total(Status::Finished) + map.total(Status::Bad);
    let mut done = already;
    let mut since_save = 0u64;

    // ---- Passe 1 : gros blocs, saut exponentiel sur erreur ----
    map.current_pass = 1;
    let mut buf = vec![0u8; opts.block as usize];
    for (pos, size) in map.areas(Status::NonTried) {
        let end = pos + size;
        let mut p = pos;
        let mut skip = opts.block;
        while p < end {
            let n = (end - p).min(opts.block);
            let chunk = &mut buf[..n as usize];
            match src.read_at(p, chunk) {
                Ok(()) => {
                    dst.write_at(at.dst(p), chunk)?;
                    map.set(p, n, Status::Finished);
                    rep.copied += n;
                    p += n;
                    skip = opts.block;
                    done += n;
                    since_save += n;
                }
                Err(_) => {
                    rep.read_errors += 1;
                    if !opts.pause_on_error.is_zero() {
                        std::thread::sleep(opts.pause_on_error);
                    }
                    let jump = skip.min(end - p);
                    map.set(p, jump, Status::NonTrimmed);
                    p += jump;
                    skip = (skip * 2).min(opts.max_skip);
                    done += jump;
                    since_save += jump;
                }
            }
            map.current_pos = p;
            if !progress(done, total, map) {
                save(map)?;
                return Err(interrupted());
            }
            if since_save >= opts.save_every {
                save(map)?;
                since_save = 0;
            }
        }
    }
    save(map)?;

    // ---- Passe 2 : grattage secteur par secteur ----
    map.current_pass = 2;
    let ss = opts.sector;
    let mut sec = vec![0u8; ss as usize];
    let zeros = vec![0u8; ss as usize];
    for (pos, size) in map.areas(Status::NonTrimmed) {
        let end = pos + size;
        let mut p = pos;
        while p < end {
            let n = (end - p).min(ss);
            let s = &mut sec[..n as usize];
            match src.read_at(p, s) {
                Ok(()) => {
                    dst.write_at(at.dst(p), s)?;
                    map.set(p, n, Status::Finished);
                    rep.copied += n;
                }
                Err(_) => {
                    rep.read_errors += 1;
                    if !opts.pause_on_error.is_zero() {
                        std::thread::sleep(opts.pause_on_error);
                    }
                    dst.write_at(at.dst(p), &zeros[..n as usize])?;
                    map.set(p, n, Status::Bad);
                    rep.bad += n;
                }
            }
            p += n;
            map.current_pos = p;
            since_save += n;
            if !progress(done, total, map) {
                save(map)?;
                return Err(interrupted());
            }
            if since_save >= opts.save_every {
                save(map)?;
                since_save = 0;
            }
        }
    }
    save(map)?;
    dst.sync()?;
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::io::Cursor;

    /// Source en mémoire avec des secteurs illisibles, qui compte les lectures.
    struct Abimee {
        data: Vec<u8>,
        mauvais: BTreeSet<u64>, // n° de secteurs de 512 o
        lectures: u64,
    }
    impl Source for Abimee {
        fn read_at(&mut self, off: u64, buf: &mut [u8]) -> io::Result<()> {
            self.lectures += 1;
            let first = off / 512;
            let last = (off + buf.len() as u64 - 1) / 512;
            if self.mauvais.range(first..=last).next().is_some() {
                return Err(io::Error::other("secteur illisible"));
            }
            buf.copy_from_slice(&self.data[off as usize..off as usize + buf.len()]);
            Ok(())
        }
    }

    fn motif(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 7 + i / 512) as u8 | 1).collect() // jamais 0
    }

    #[test]
    fn copie_avec_secteurs_defectueux() {
        let len = 8 << 20; // 8 Mio
        let data = motif(len);
        let mauvais: BTreeSet<u64> = [100, 101, 5000, 12000].into_iter().collect();
        let mut src = Abimee { data: data.clone(), mauvais: mauvais.clone(), lectures: 0 };
        let mut dst = WriteTo(Cursor::new(vec![0xAAu8; len])); // cible « sale »
        let mut map = Mapfile::new(&[(0, len as u64)]);
        let rep = run(&mut src, &mut dst, Placement { src_base: 0, dst_base: 0 }, &mut map,
                      Options::default(), |_| Ok(()), |_, _, _| true).unwrap();

        let out = dst.0.into_inner();
        assert_eq!(rep.bad, 4 * 512, "exactement les 4 secteurs défectueux perdus");
        for s in 0..(len as u64 / 512) {
            let r = (s * 512) as usize..(s * 512 + 512) as usize;
            if mauvais.contains(&s) {
                assert!(out[r].iter().all(|&b| b == 0), "secteur {s} : zéros, pas de données périmées");
            } else {
                assert_eq!(out[r.clone()], data[r], "secteur {s} copié");
            }
        }
        assert_eq!(map.total(Status::Bad), 4 * 512);
        assert_eq!(map.total(Status::Finished), len as u64 - 4 * 512);
    }

    #[test]
    fn reprise_ne_relit_pas_le_deja_copie() {
        let len = 4 << 20;
        let data = motif(len);
        let mut src = Abimee { data: data.clone(), mauvais: BTreeSet::new(), lectures: 0 };
        let mut dst = WriteTo(Cursor::new(vec![0u8; len]));
        // La première moitié a déjà été copiée lors d'une session précédente.
        let mut map = Mapfile::new(&[(0, len as u64)]);
        map.set(0, len as u64 / 2, Status::Finished);
        let rep = run(&mut src, &mut dst, Placement { src_base: 0, dst_base: 0 }, &mut map,
                      Options::default(), |_| Ok(()), |_, _, _| true).unwrap();
        assert_eq!(rep.copied, len as u64 / 2, "seule la 2e moitié est copiée");
        assert_eq!(src.lectures, 2, "2 lectures de 1 Mio, rien de relu");
        assert_eq!(map.blocks.len(), 1);
    }

    #[test]
    fn placement_decale() {
        // Partition à 1 Mio dans la source, recopiée à 3 Mio dans la cible.
        let data = motif(4 << 20);
        let mut src = Abimee { data: data.clone(), mauvais: BTreeSet::new(), lectures: 0 };
        let mut dst = WriteTo(Cursor::new(vec![0u8; 8 << 20]));
        let mut map = Mapfile::new(&[(1 << 20, 2 << 20)]);
        run(&mut src, &mut dst, Placement { src_base: 1 << 20, dst_base: 3 << 20 }, &mut map,
            Options::default(), |_| Ok(()), |_, _, _| true).unwrap();
        let out = dst.0.into_inner();
        assert_eq!(out[3 << 20..5 << 20], data[1 << 20..3 << 20]);
        assert!(out[..3 << 20].iter().all(|&b| b == 0));
    }

    #[test]
    fn arret_propre_puis_reprise() {
        let len = 8 << 20;
        let data = motif(len);
        let mut src = Abimee { data: data.clone(), mauvais: BTreeSet::new(), lectures: 0 };
        let mut dst = WriteTo(Cursor::new(vec![0u8; len]));
        let mut map = Mapfile::new(&[(0, len as u64)]);
        let mut sauvee = None;
        // On demande l'arrêt après 3 Mio.
        let r = run(&mut src, &mut dst, Placement { src_base: 0, dst_base: 0 }, &mut map, Options::default(),
                    |m| { sauvee = Some(m.clone()); Ok(()) }, |fait, _, _| fait < (3 << 20));
        assert_eq!(r.unwrap_err().kind(), io::ErrorKind::Interrupted);
        let mut map = sauvee.expect("carte sauvée à l'arrêt");
        assert_eq!(map.total(Status::Finished), 3 << 20);
        // Reprise : seul le reste est lu.
        src.lectures = 0;
        let rep = run(&mut src, &mut dst, Placement { src_base: 0, dst_base: 0 }, &mut map, Options::default(),
                      |_| Ok(()), |_, _, _| true).unwrap();
        assert_eq!(rep.copied, 5 << 20);
        assert_eq!(src.lectures, 5);
        assert_eq!(dst.0.into_inner(), data);
    }

    #[test]
    fn pause_apres_chaque_erreur() {
        let len = 1 << 20;
        let mauvais: BTreeSet<u64> = [10, 900].into_iter().collect();
        let mut src = Abimee { data: motif(len), mauvais, lectures: 0 };
        let mut dst = WriteTo(Cursor::new(vec![0u8; len]));
        let mut map = Mapfile::new(&[(0, len as u64)]);
        let opts = Options { pause_on_error: std::time::Duration::from_millis(20), ..Default::default() };
        let t = std::time::Instant::now();
        let rep = run(&mut src, &mut dst, Placement { src_base: 0, dst_base: 0 }, &mut map, opts, |_| Ok(()), |_, _, _| true).unwrap();
        assert!(rep.read_errors >= 3); // 1 en passe rapide + 2 au grattage
        assert!(t.elapsed() >= std::time::Duration::from_millis(20) * rep.read_errors as u32);
    }

    #[test]
    fn zone_abimee_etendue_saute_puis_gratte() {
        // 2 Mio illisibles d'affilée : la passe 1 doit sauter (peu de lectures),
        // la passe 2 gratte et confirme secteur par secteur.
        let len = 16 << 20;
        let mauvais: BTreeSet<u64> = (8192..12288).collect(); // 4 Mio..6 Mio
        let mut src = Abimee { data: motif(len), mauvais, lectures: 0 };
        let mut dst = WriteTo(Cursor::new(vec![0u8; len]));
        let mut map = Mapfile::new(&[(0, len as u64)]);
        let rep = run(&mut src, &mut dst, Placement { src_base: 0, dst_base: 0 }, &mut map,
                      Options::default(), |_| Ok(()), |_, _, _| true).unwrap();
        assert_eq!(rep.bad, 2 << 20);
        assert_eq!(map.total(Status::Finished), (len as u64) - (2 << 20));
    }
}
