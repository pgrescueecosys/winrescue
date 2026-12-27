//! Journaux d'une ruche (`.LOG1`, `.LOG2`) : rejouer ce que Windows n'a pas eu le temps de
//! reporter dans la ruche avant une coupure ou un plantage.
//!
//! Depuis Windows 8.1, les changements vont d'abord dans ces journaux ; la ruche n'est mise à
//! jour que plus tard. Une ruche dont les deux numéros de séquence diffèrent est donc en
//! retard, et parfois incohérente. Au démarrage, Windows rejoue les entrées qui manquent :
//! on fait pareil, en mémoire. Les fichiers journaux ne sont jamais modifiés.
//!
//! Format écrit d'après la « Windows registry file format specification » de Maxim Suhanov.
//! L'ancien format (Windows 7, « DIRT ») n'est pas rejoué.

use crate::hive::HBIN_BASE;
use std::path::{Path, PathBuf};

const SEED: u64 = 0x82EF_4D88_7A4E_55C5;
const HEAD: usize = 512;

fn u32_at(d: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([d[o], d[o + 1], d[o + 2], d[o + 3]])
}

/// Marvin32, la somme de contrôle des entrées de journal.
fn marvin(d: &[u8]) -> u64 {
    let (mut lo, mut hi) = (SEED as u32, (SEED >> 32) as u32);
    let mut mix = |add: u32| {
        lo = lo.wrapping_add(add);
        hi ^= lo;
        lo = lo.rotate_left(20).wrapping_add(hi);
        hi = hi.rotate_left(9) ^ lo;
        lo = lo.rotate_left(27).wrapping_add(hi);
        hi = hi.rotate_left(19);
    };
    let mut c = d.chunks_exact(4);
    for w in &mut c {
        mix(u32_at(w, 0));
    }
    let mut last = [0u8; 4];
    let r = c.remainder();
    last[..r.len()].copy_from_slice(r);
    last[r.len()] = 0x80;
    mix(u32::from_le_bytes(last));
    mix(0);
    (hi as u64) << 32 | lo as u64
}

/// Somme de contrôle de l'en-tête (XOR des 508 premiers octets).
fn head_ok(d: &[u8]) -> bool {
    if d.len() < HEAD || &d[..4] != b"regf" {
        return false;
    }
    let x = match (0..127).fold(0u32, |a, i| a ^ u32_at(d, i * 4)) {
        0 => 1,
        u32::MAX => u32::MAX - 1,
        x => x,
    };
    x == u32_at(d, 508)
}

/// Une entrée : pages à recopier dans la ruche.
struct Entry<'a> {
    seq: u32,
    /// Taille des données de la ruche une fois l'entrée appliquée.
    bins: u32,
    /// (position depuis le début des données, contenu)
    pages: Vec<(usize, &'a [u8])>,
}

fn entry(d: &[u8]) -> Option<(Entry<'_>, usize)> {
    if d.len() < 40 || &d[..4] != b"HvLE" {
        return None;
    }
    let size = u32_at(d, 4) as usize;
    if size < 40 || size % 512 != 0 || size > d.len() {
        return None;
    }
    let u64_at = |o: usize| (u32_at(d, o + 4) as u64) << 32 | u32_at(d, o) as u64;
    if marvin(&d[..32]) != u64_at(32) || marvin(&d[40..size]) != u64_at(24) {
        return None;
    }
    let (seq, bins, n) = (u32_at(d, 12), u32_at(d, 16), u32_at(d, 20) as usize);
    let mut at = 40usize.checked_add(n.checked_mul(8)?)?;
    if at > size {
        return None;
    }
    let mut pages = Vec::with_capacity(n);
    for i in 0..n {
        let (off, len) = (u32_at(d, 40 + i * 8) as usize, u32_at(d, 44 + i * 8) as usize);
        let end = at.checked_add(len)?;
        if end > size || off.checked_add(len)? > bins as usize {
            return None;
        }
        pages.push((off, &d[at..end]));
        at = end;
    }
    Some((Entry { seq, bins, pages }, size))
}

/// Entrées valides d'un journal, dans l'ordre. Ce qui suit la dernière est le reste d'un tour
/// précédent : la suite des numéros s'y interrompt.
fn entries(d: &[u8]) -> Vec<Entry<'_>> {
    let mut out: Vec<Entry> = Vec::new();
    if !head_ok(d) {
        return out;
    }
    let mut o = HEAD;
    while let Some((e, size)) = d.get(o..).and_then(entry) {
        if out.last().is_some_and(|p| p.seq.wrapping_add(1) != e.seq) {
            break;
        }
        out.push(e);
        o += size;
    }
    out
}

/// Ruche mal refermée ?
pub fn unclean(d: &[u8]) -> bool {
    d.len() >= HEAD && u32_at(d, 4) != u32_at(d, 8)
}

/// Rejoue les journaux sur une ruche mal refermée. Rend le nombre d'entrées appliquées ;
/// 0 : rien d'utilisable, `data` est intacte.
pub fn replay(data: &mut Vec<u8>, logs: &[Vec<u8>]) -> usize {
    if !unclean(data) || data.len() < HBIN_BASE {
        return 0;
    }
    let mut all: Vec<Entry> = logs.iter().flat_map(|l| entries(l)).collect();
    all.sort_by_key(|e| e.seq);
    // en-tête intact : ce qui précède son second numéro est déjà dans la ruche
    let from = if head_ok(data) { u32_at(data, 8) } else { 0 };
    // Pendant une session, Windows reporte des pages dans la ruche sans avancer ses numéros : la
    // première entrée encore présente peut donc être bien plus loin que `from`. On prend la
    // dernière suite sans trou ; `Hive::from_file` vérifie ensuite la cohérence du résultat.
    let mut todo: Vec<&Entry> = Vec::new();
    for e in all.iter().filter(|e| e.seq >= from) {
        if todo.last().is_some_and(|p| p.seq.wrapping_add(1) != e.seq) {
            todo.clear();
        }
        todo.push(e);
    }
    let Some(last) = todo.last() else { return 0 };
    let mut new = data.clone();
    for e in &todo {
        let end = HBIN_BASE + e.bins as usize;
        if new.len() < end {
            new.resize(end, 0);
        }
        for (off, page) in &e.pages {
            new[HBIN_BASE + off..HBIN_BASE + off + page.len()].copy_from_slice(page);
        }
    }
    // en-tête de sauvegarde du journal si celui de la ruche est abîmé
    if !head_ok(data) {
        let Some(h) = logs.iter().filter(|l| head_ok(l)).max_by_key(|l| u32_at(l, 4)) else { return 0 };
        new[..HEAD].copy_from_slice(&h[..HEAD]);
        new[28..32].copy_from_slice(&0u32.to_le_bytes()); // type : ruche, pas journal
    }
    new.truncate(HBIN_BASE + last.bins as usize);
    new[0x28..0x2C].copy_from_slice(&last.bins.to_le_bytes());
    let n = todo.len();
    let seq = last.seq.wrapping_add(1).to_le_bytes();
    new[4..8].copy_from_slice(&seq);
    new[8..12].copy_from_slice(&seq);
    let x = match (0..127).fold(0u32, |a, i| a ^ u32_at(&new, i * 4)) {
        0 => 1,
        u32::MAX => u32::MAX - 1,
        x => x,
    };
    new[508..512].copy_from_slice(&x.to_le_bytes());
    *data = new;
    n
}

/// Journaux à côté d'une ruche ; Windows écrit `ntuser.dat.LOG1` à côté de `NTUSER.DAT`.
pub fn beside(p: &Path) -> Vec<PathBuf> {
    let (Some(dir), Some(name)) = (p.parent(), p.file_name().map(|n| n.to_string_lossy().to_uppercase())) else { return Vec::new() };
    let dir = if dir.as_os_str().is_empty() { Path::new(".") } else { dir };
    let mut v: Vec<PathBuf> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_uppercase();
            n.strip_prefix(&name).is_some_and(|s| s == ".LOG1" || s == ".LOG2")
        })
        .map(|e| e.path())
        .collect();
    v.sort();
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seal(d: &mut [u8]) {
        let x = (0..127).fold(0u32, |a, i| a ^ u32_at(d, i * 4));
        d[508..512].copy_from_slice(&x.to_le_bytes());
    }

    fn hive(seq: (u32, u32), bins: usize) -> Vec<u8> {
        let mut d = vec![0u8; HBIN_BASE + bins];
        d[..4].copy_from_slice(b"regf");
        d[4..8].copy_from_slice(&seq.0.to_le_bytes());
        d[8..12].copy_from_slice(&seq.1.to_le_bytes());
        d[0x28..0x2C].copy_from_slice(&(bins as u32).to_le_bytes());
        seal(&mut d);
        d
    }

    fn log(first: u32, items: &[(u32, u32, usize, u8)]) -> Vec<u8> {
        let mut d = hive((first, first), 0);
        d.truncate(HEAD);
        for &(seq, bins, off, fill) in items {
            let mut e = vec![0u8; 512 * 9];
            e[..4].copy_from_slice(b"HvLE");
            for (o, v) in [(4, 512 * 9), (12, seq), (16, bins), (20, 1), (40, off as u32), (44, 4096)] {
                e[o..o + 4].copy_from_slice(&v.to_le_bytes());
            }
            e[48..48 + 4096].fill(fill);
            let h1 = marvin(&e[40..]);
            e[24..32].copy_from_slice(&h1.to_le_bytes());
            let h2 = marvin(&e[..32]);
            e[32..40].copy_from_slice(&h2.to_le_bytes());
            d.extend(e);
        }
        d
    }

    #[test]
    fn rejoue_dans_l_ordre() {
        let mut h = hive((8, 7), 4096);
        // 6 : déjà dans la ruche ; 7 et 8 dans un journal, 9 dans l'autre (ruche agrandie) ;
        // 3 : reste d'un tour précédent
        let a = log(6, &[(6, 4096, 0, 6), (7, 4096, 0, 7), (8, 4096, 0, 8), (3, 4096, 0, 3)]);
        let b = log(9, &[(9, 8192, 4096, 9)]);
        assert_eq!(replay(&mut h, &[b, a]), 3);
        assert!(h[HBIN_BASE..HBIN_BASE + 4096].iter().all(|&x| x == 8));
        assert!(h[HBIN_BASE + 4096..].iter().all(|&x| x == 9) && h.len() == HBIN_BASE + 8192);
        assert!(!unclean(&h) && head_ok(&h) && u32_at(&h, 4) == 10 && u32_at(&h, 0x28) == 8192);
    }

    #[test]
    fn refuse_ce_qui_ne_colle_pas() {
        let intact = hive((8, 7), 4096);
        let mut trou = intact.clone();
        assert_eq!(replay(&mut trou, &[log(5, &[(5, 4096, 0, 5), (6, 4096, 0, 6)])]), 0, "déjà dans la ruche");
        let mut l = log(7, &[(7, 4096, 0, 7)]);
        let n = l.len() - 600;
        l[n] ^= 1;
        assert_eq!(replay(&mut trou, &[l]), 0, "entrée abîmée");
        assert_eq!(trou, intact);
        let mut propre = hive((7, 7), 4096);
        assert_eq!(replay(&mut propre, &[log(7, &[(7, 4096, 0, 7)])]), 0, "ruche propre : on n'y touche pas");
    }

    #[test]
    fn session_en_cours() {
        // vu sur un vrai plantage : ruche à 27/26, journaux 35-36 et 37-38, reste 30 d'un tour précédent
        let mut h = hive((27, 26), 4096);
        let a = log(35, &[(35, 4096, 0, 35), (36, 4096, 0, 36)]);
        let b = log(37, &[(37, 4096, 0, 37), (38, 4096, 0, 38)]);
        assert_eq!(replay(&mut h, &[a, b]), 4);
        assert!(h[HBIN_BASE] == 38 && u32_at(&h, 4) == 39);
        let mut h = hive((27, 26), 4096);
        assert_eq!(replay(&mut h, &[log(30, &[(30, 4096, 0, 30)]), log(35, &[(35, 4096, 0, 35)])]), 1);
        assert_eq!(h[HBIN_BASE], 35);
    }

    #[test]
    fn journaux_reels() {
        // ruche propre et ses vrais journaux Windows : HIVE_LOGS=dossier/config
        let Ok(dir) = std::env::var("HIVE_LOGS") else { return };
        for f in std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path()) {
            let n = f.file_name().unwrap().to_string_lossy().to_uppercase();
            if n.ends_with(".LOG1") || n.ends_with(".LOG2") {
                let d = std::fs::read(&f).unwrap();
                let e = entries(&d);
                let c = d.windows(4).step_by(512).filter(|w| w == b"HvLE").count();
                println!("{n} : {} entrée(s) {:?} sur {c} signature(s)", e.len(), e.first().map(|x| x.seq).zip(e.last().map(|x| x.seq)));
                assert!(d.len() < 1024 || !e.is_empty() || c == 0, "{n}");
            }
        }
    }

    /// Contre-épreuve sur de vraies ruches propres : on efface les pages que les journaux
    /// contiennent, on marque la ruche mal refermée, et on doit retomber sur celle de Windows.
    #[test]
    fn retrouve_la_ruche_de_windows() {
        let Ok(dir) = std::env::var("HIVE_LOGS") else { return };
        for f in std::fs::read_dir(dir).unwrap().flatten().map(|e| e.path()) {
            if !f.is_file() {
                continue;
            }
            let logs: Vec<Vec<u8>> = beside(&f).iter().map(|l| std::fs::read(l).unwrap()).collect();
            let want = std::fs::read(&f).unwrap();
            if logs.is_empty() || want.len() <= HBIN_BASE || unclean(&want) {
                continue;
            }
            let seq = u32_at(&want, 4);
            let mut all: Vec<Entry> = logs.iter().flat_map(|l| entries(l)).collect();
            all.sort_by_key(|e| std::cmp::Reverse(e.seq));
            let run = all.iter().zip(1..).take_while(|(e, i)| e.seq == seq.wrapping_sub(*i)).count();
            if run == 0 {
                continue;
            }
            let first = all[run - 1].seq;
            let mut d = want.clone();
            let mut n = 0;
            for e in &all[..run] {
                for (o, p) in &e.pages {
                    let end = (HBIN_BASE + o + p.len()).min(d.len());
                    if HBIN_BASE + o < end {
                        d[HBIN_BASE + o..end].fill(0xAA);
                        n += p.len();
                    }
                }
            }
            d[8..12].copy_from_slice(&first.to_le_bytes());
            seal(&mut d);
            assert_eq!(replay(&mut d, &logs), run);
            let bins = u32_at(&want, 0x28) as usize;
            let diff = d[..HBIN_BASE + bins].iter().zip(&want).filter(|(a, b)| a != b).count();
            println!("{} : {run} entrée(s), {n} octets effacés, {diff} octet(s) différent(s)", f.file_name().unwrap().to_string_lossy());
            assert_eq!(diff, 0);
        }
    }
}
