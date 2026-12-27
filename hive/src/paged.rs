//! Lire un fichier d'un disque Windows sans tomber dans un blocage du pilote ntfs3.
//!
//! Fichier compressé (CompactOS, « compresser le contenu ») : ntfs3 décompresse par blocs de
//! plusieurs pages, et attend celles que la lecture anticipée du noyau tient déjà. Le programme
//! reste bloqué pour toujours, sans même pouvoir être tué (parent de CVE-2025-71309, vu avec
//! Linux 6.8). Une page à la fois, sans lecture anticipée, il n'y a plus rien à attendre.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;

const PAGE: u64 = 4096;

pub struct Paged(File);

impl Paged {
    pub fn open(p: &Path) -> io::Result<Paged> {
        let f = File::open(p)?;
        no_readahead(&f);
        Ok(Paged(f))
    }

    pub fn len(&self) -> u64 {
        self.0.metadata().map(|m| m.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Jusqu'à `n` octets à partir de `at` ; moins si le fichier finit avant.
    pub fn at(&mut self, at: u64, n: usize) -> io::Result<Vec<u8>> {
        self.0.seek(SeekFrom::Start(at))?;
        let (mut v, mut pos, end) = (Vec::new(), at, at.saturating_add(n as u64));
        let mut b = [0u8; PAGE as usize];
        while pos < end {
            // jamais à cheval sur deux pages
            let want = (PAGE - pos % PAGE).min(end - pos) as usize;
            match self.0.read(&mut b[..want]) {
                Ok(0) => break,
                Ok(k) => {
                    v.extend(&b[..k]);
                    pos += k as u64;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(v)
    }
}

/// Comme `std::fs::read`.
pub fn read(p: &Path) -> io::Result<Vec<u8>> {
    Paged::open(p)?.at(0, usize::MAX)
}

#[cfg(all(target_os = "linux", target_pointer_width = "64"))]
fn no_readahead(f: &File) {
    use std::os::fd::AsRawFd;
    extern "C" {
        fn posix_fadvise(fd: i32, offset: i64, len: i64, advice: i32) -> i32;
    }
    const RANDOM: i32 = 1;
    // simple conseil : un refus ne change rien à ce qui est lu
    unsafe { posix_fadvise(f.as_raw_fd(), 0, 0, RANDOM) };
}

#[cfg(not(all(target_os = "linux", target_pointer_width = "64")))]
fn no_readahead(_: &File) {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn comme_fs_read() {
        let p = std::env::temp_dir().join(format!("hive-paged-{}", std::process::id()));
        let d: Vec<u8> = (0..20_000u32).map(|i| (i * 7 % 251) as u8).collect();
        std::fs::write(&p, &d).unwrap();
        assert_eq!(read(&p).unwrap(), d);
        let mut f = Paged::open(&p).unwrap();
        assert_eq!(f.at(4090, 5000).unwrap(), d[4090..9090]);
        assert_eq!(f.at(19_990, 100).unwrap(), d[19_990..]);
        assert!(f.at(90_000, 4).unwrap().is_empty());
        let _ = std::fs::remove_file(p);
    }
}
