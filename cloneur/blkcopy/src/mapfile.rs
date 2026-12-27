//! Mapfile au format **ddrescue** : l'état de chaque zone (copiée, à reprendre,
//! illisible). Il permet de **reprendre** une copie interrompue, et de visualiser
//! le disque avec `ddrescueview`.
//!
//! Format (positions en octets, côté source) :
//! ```text
//! # commentaires
//! 0x00000000     ?               1          <- position courante, état, passe
//! 0x00000000  0x00100000  +                 <- pos, taille, statut
//! ```
//! Statuts : `?` non essayé · `*` à reprendre secteur par secteur · `/` non gratté ·
//! `-` illisible · `+` copié.

use std::fmt::Write as _;
use std::io;
use std::path::Path;

/// Statut d'une zone, dans la notation de ddrescue.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    NonTried,
    NonTrimmed,
    NonScraped,
    Bad,
    Finished,
}

impl Status {
    pub fn to_char(self) -> char {
        match self {
            Status::NonTried => '?',
            Status::NonTrimmed => '*',
            Status::NonScraped => '/',
            Status::Bad => '-',
            Status::Finished => '+',
        }
    }
    pub fn from_char(c: char) -> Option<Status> {
        Some(match c {
            '?' => Status::NonTried,
            '*' => Status::NonTrimmed,
            '/' => Status::NonScraped,
            '-' => Status::Bad,
            '+' => Status::Finished,
            _ => return None,
        })
    }
}

/// Une zone contiguë de même statut.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Block {
    pub pos: u64,
    pub size: u64,
    pub status: Status,
}

impl Block {
    pub fn end(&self) -> u64 {
        self.pos + self.size
    }
}

/// La carte : des zones triées, sans chevauchement. Les octets hors carte ne font
/// pas partie du domaine à copier.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Mapfile {
    pub blocks: Vec<Block>,
    pub current_pos: u64,
    pub current_pass: u32,
}

impl Mapfile {
    /// Nouvelle carte : toutes les zones du domaine sont « non essayées ».
    pub fn new(domain: &[(u64, u64)]) -> Mapfile {
        let mut m = Mapfile { blocks: Vec::new(), current_pos: 0, current_pass: 1 };
        for &(pos, size) in domain {
            if size > 0 {
                m.set(pos, size, Status::NonTried);
            }
        }
        m
    }

    /// Fixe le statut de `[pos, pos+size)`, en découpant et fusionnant les zones.
    pub fn set(&mut self, pos: u64, size: u64, status: Status) {
        if size == 0 {
            return;
        }
        let end = pos + size;
        let mut out = Vec::with_capacity(self.blocks.len() + 2);
        let mut inserted = false;
        for b in self.blocks.drain(..) {
            if b.end() <= pos || b.pos >= end {
                if !inserted && b.pos >= end {
                    out.push(Block { pos, size, status });
                    inserted = true;
                }
                out.push(b);
                continue;
            }
            // Chevauchement : on garde les morceaux qui dépassent de part et d'autre.
            if b.pos < pos {
                out.push(Block { pos: b.pos, size: pos - b.pos, status: b.status });
            }
            if !inserted {
                out.push(Block { pos, size, status });
                inserted = true;
            }
            if b.end() > end {
                out.push(Block { pos: end, size: b.end() - end, status: b.status });
            }
        }
        if !inserted {
            out.push(Block { pos, size, status });
        }
        out.sort_by_key(|b| b.pos);
        // Fusion des voisins contigus de même statut.
        let mut merged: Vec<Block> = Vec::with_capacity(out.len());
        for b in out {
            if let Some(last) = merged.last_mut() {
                if last.status == b.status && last.end() == b.pos {
                    last.size += b.size;
                    continue;
                }
            }
            merged.push(b);
        }
        self.blocks = merged;
    }

    /// Zones ayant un statut donné (copie, pour itérer en modifiant la carte).
    pub fn areas(&self, status: Status) -> Vec<(u64, u64)> {
        self.blocks.iter().filter(|b| b.status == status).map(|b| (b.pos, b.size)).collect()
    }

    /// Total d'octets dans un statut donné.
    pub fn total(&self, status: Status) -> u64 {
        self.blocks.iter().filter(|b| b.status == status).map(|b| b.size).sum()
    }

    /// Texte au format ddrescue.
    pub fn to_text(&self) -> String {
        let mut s = String::new();
        let _ = writeln!(s, "# Mapfile. Created by cloneur (format GNU ddrescue)");
        let _ = writeln!(s, "# current_pos  current_status  current_pass");
        let cur = self
            .blocks
            .iter()
            .find(|b| b.status != Status::Finished)
            .map(|b| b.status)
            .unwrap_or(Status::Finished);
        let _ = writeln!(s, "0x{:08X}     {}               {}", self.current_pos, cur.to_char(), self.current_pass);
        let _ = writeln!(s, "#      pos        size  status");
        for b in &self.blocks {
            let _ = writeln!(s, "0x{:08X}  0x{:08X}  {}", b.pos, b.size, b.status.to_char());
        }
        s
    }

    /// Lecture d'un texte au format ddrescue.
    pub fn parse(text: &str) -> io::Result<Mapfile> {
        let bad = |l: &str| io::Error::new(io::ErrorKind::InvalidData, format!("ligne de mapfile invalide : {l}"));
        let hex = |t: &str| u64::from_str_radix(t.trim_start_matches("0x").trim_start_matches("0X"), 16);
        let mut m = Mapfile::default();
        let mut status_line_seen = false;
        for line in text.lines() {
            let l = line.trim();
            if l.is_empty() || l.starts_with('#') {
                continue;
            }
            let f: Vec<&str> = l.split_whitespace().collect();
            if !status_line_seen {
                // Ligne d'état : position courante, statut courant, [passe]
                m.current_pos = f.first().and_then(|t| hex(t).ok()).ok_or_else(|| bad(l))?;
                m.current_pass = f.get(2).and_then(|t| t.parse().ok()).unwrap_or(1);
                status_line_seen = true;
                continue;
            }
            if f.len() < 3 {
                return Err(bad(l));
            }
            let pos = hex(f[0]).map_err(|_| bad(l))?;
            let size = hex(f[1]).map_err(|_| bad(l))?;
            let st = f[2].chars().next().and_then(Status::from_char).ok_or_else(|| bad(l))?;
            m.blocks.push(Block { pos, size, status: st });
        }
        m.blocks.sort_by_key(|b| b.pos);
        Ok(m)
    }

    /// Écriture atomique (fichier temporaire puis renommage) : une coupure de courant
    /// pendant la sauvegarde ne doit pas détruire la carte.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, self.to_text())?;
        std::fs::rename(&tmp, path)
    }

    pub fn load(path: &Path) -> io::Result<Mapfile> {
        Mapfile::parse(&std::fs::read_to_string(path)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn set_decoupe_et_fusionne() {
        let mut m = Mapfile::new(&[(0, 100)]);
        m.set(10, 20, Status::Finished);
        m.set(30, 10, Status::Finished); // contigu : doit fusionner
        assert_eq!(
            m.blocks,
            vec![
                Block { pos: 0, size: 10, status: Status::NonTried },
                Block { pos: 10, size: 30, status: Status::Finished },
                Block { pos: 40, size: 60, status: Status::NonTried },
            ]
        );
        m.set(0, 100, Status::Finished);
        assert_eq!(m.blocks.len(), 1);
    }

    #[test]
    fn aller_retour_format_ddrescue() {
        let mut m = Mapfile::new(&[(0, 0x100000), (0x200000, 0x1000)]);
        m.set(0x1000, 0x200, Status::Bad);
        m.set(0, 0x1000, Status::Finished);
        let txt = m.to_text();
        assert!(txt.contains("0x00001000  0x00000200  -"));
        let back = Mapfile::parse(&txt).unwrap();
        assert_eq!(back.blocks, m.blocks);
    }
}
