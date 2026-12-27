//! Relire une capture sans rien y écrire : ruches reconstruites en mémoire, liste des fichiers.

use crate::{R, Store, FORMAT};
use hive::Hive;
use rusqlite::{Connection, OpenFlags, params};
use std::path::Path;

/// Le fichier commence-t-il comme une base SQLite ?
pub fn is_db(p: &Path) -> bool {
    use std::io::Read;
    let mut b = [0u8; 16];
    p.is_file() && std::fs::File::open(p).and_then(|mut f| f.read_exact(&mut b)).is_ok() && &b == b"SQLite format 3\0"
}

fn open_db(p: &Path, immutable: bool) -> R<Connection> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let c = if immutable {
        // adresse de fichier : « % ? # » y ont un sens
        let s = std::path::absolute(p)?.to_string_lossy().replace('\\', "/");
        let s = s.replace('%', "%25").replace('?', "%3f").replace('#', "%23");
        let s = if s.starts_with('/') { s } else { format!("/{s}") };
        Connection::open_with_flags(format!("file:{s}?immutable=1"), flags | OpenFlags::SQLITE_OPEN_URI)?
    } else {
        Connection::open_with_flags(p, flags)?
    };
    c.query_row("SELECT count(*) FROM sqlite_master", [], |r| r.get::<_, i64>(0))?;
    Ok(c)
}

impl Store {
    /// Base existante, en lecture seule. Marche aussi sur un support protégé en écriture.
    pub fn open_read(p: &Path) -> R<Store> {
        if !is_db(p) {
            return Err(format!("{} : ce n'est pas une base regsnap", p.display()).into());
        }
        // « immutable » : SQLite ne pose pas ses fichiers de travail (-shm, -wal) à côté de la base.
        // Seule exception, un journal en attente (regsnap ouvert, ou coupé) : il faut le relire.
        let mut wal = p.as_os_str().to_owned();
        wal.push("-wal");
        let pending = std::fs::metadata(wal).is_ok_and(|m| m.len() > 0);
        let conn = open_db(p, !pending).or_else(|_| open_db(p, pending))?;
        let n: i64 = conn.query_row("SELECT count(*) FROM sqlite_master WHERE name IN ('snapshots','hives','strs','blobs')", [], |r| r.get(0))?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if n == 4 && version == FORMAT {
            return Ok(Store { conn });
        }
        Err(match version {
            v if n == 4 && v > FORMAT => format!("{} : capture faite par un regsnap plus récent", p.display()),
            v if v < FORMAT && n > 0 => format!("{} : ancien format de base, refais la capture", p.display()),
            _ => format!("{} : ce n'est pas une base regsnap", p.display()),
        }
        .into())
    }

    pub(crate) fn has_column(&self, col: &str) -> R<bool> {
        Ok(self.conn.query_row("SELECT count(*) FROM pragma_table_info('snapshots') WHERE name=?", [col], |r| r.get::<_, i64>(0))? > 0)
    }

    /// Ruche d'une capture, reconstruite pour être lue (jamais pour être écrite sur un disque).
    pub fn hive(&self, snap: i64, name: &str) -> R<Option<Hive>> {
        let Some((_, id)) = self.hive_ids(snap)?.into_iter().find(|(n, _)| n.eq_ignore_ascii_case(name)) else { return Ok(None) };
        let mut st = self.conn.prepare("SELECT p.s, coalesce(k.mtime,0) FROM keys k JOIN strs p ON p.id=k.path_id WHERE k.hive_id=?")?;
        let keys = st.query_map([id], |r| Ok((r.get(0)?, r.get::<_, i64>(1)? as u64)))?.collect::<Result<_, _>>()?;
        let mut st = self.conn.prepare(
            "SELECT p.s, n.s, v.vtype, b.data FROM vals v JOIN strs p ON p.id=v.path_id JOIN strs n ON n.id=v.name_id JOIN blobs b ON b.id=v.blob_id WHERE v.hive_id=?",
        )?;
        let vals = st.query_map([id], |r| Ok((r.get(0)?, r.get(1)?, r.get::<_, i64>(2)? as u32, r.get(3)?)))?.collect::<Result<_, _>>()?;
        Ok(hive::build::build(keys, vals))
    }

    /// Dernière écriture (FILETIME) dans SOFTWARE, SYSTEM et les ruches des comptes.
    pub fn written(&self, snap: i64) -> R<u64> {
        let t: Option<i64> = self.conn.query_row(
            "SELECT max(mtime) FROM keys WHERE hive_id IN (SELECT id FROM hives WHERE snapshot_id=? AND (upper(name) IN ('SOFTWARE','SYSTEM') OR upper(name) LIKE 'NTUSER:%'))",
            [snap],
            |r| r.get(0),
        )?;
        Ok(t.unwrap_or(0) as u64)
    }

    /// Petits fichiers gardés avec leur contenu ; `None` : capture d'avant cette possibilité, ou
    /// faite sur des ruches seules.
    pub fn text_files(&self, snap: i64) -> R<Option<Vec<(String, Vec<u8>)>>> {
        let n: i64 = self.conn.query_row("SELECT count(*) FROM sqlite_master WHERE name='texts'", [], |r| r.get(0))?;
        if n == 0 {
            return Ok(None);
        }
        let mut st = self.conn.prepare("SELECT s.s, b.data FROM texts t JOIN strs s ON s.id=t.path_id JOIN blobs b ON b.id=t.blob_id WHERE t.snapshot_id=?")?;
        let v: Vec<_> = st.query_map([snap], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
        Ok((!v.is_empty()).then_some(v))
    }

    /// Fichiers relevés avec la capture : (dossiers parcourus, chemins), sans la lettre du disque.
    pub fn file_list(&self, snap: i64) -> R<(Vec<String>, Vec<String>)> {
        let mut st = self.conn.prepare("SELECT root FROM scan_roots WHERE snapshot_id=?")?;
        let roots = st.query_map(params![snap], |r| r.get(0))?.collect::<Result<_, _>>()?;
        let mut st = self.conn.prepare("SELECT s.s FROM files f JOIN strs s ON s.id=f.path_id WHERE f.snapshot_id=?")?;
        let files = st.query_map(params![snap], |r| r.get(0))?.collect::<Result<_, _>>()?;
        Ok((roots, files))
    }
}
