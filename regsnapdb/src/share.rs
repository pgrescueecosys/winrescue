//! Capture « à partager » : sans ce qu'on ne veut pas voir sortir du PC. Mots de passe (ruches SAM
//! et SECURITY, ouverture de session automatique, logiciels qui en rangent un dans le registre) et
//! traces personnelles (sites tapés, recherches, documents et dossiers ouverts).
//!
//! Restent : noms des comptes et du PC, programmes installés, noms de fichiers d'AppData.

use crate::{Interner, R, Store, hexs};
use rusqlite::params;
use std::path::Path;

/// Empreintes des mots de passe, secrets de Windows.
pub const SECRET_HIVES: [&str; 2] = ["SAM", "SECURITY"];

const NAMES: [&str; 8] = ["password", "defaultpassword", "altdefaultpassword", "passwd", "proxypassword", "passwordviewonly", "controlpassword", "userpassword"];

/// Utiles pour remonter à un site piégé.
const SITES: [&str; 3] = [
    "\\internet explorer\\typedurls",
    "\\explorer\\typedpaths",
    "\\explorer\\wordwheelquery",
];

const RECENT: [&str; 7] = [
    "\\explorer\\recentdocs",
    "\\explorer\\comdlg32\\opensavepidlmru",
    "\\explorer\\comdlg32\\opensavemru",
    "\\explorer\\comdlg32\\lastvisited",
    "\\shell\\bagmru",
    "\\file mru",
    "\\place mru",
];

/// Ce qu'une capture à partager garde quand même. Les mots de passe, jamais.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Keep {
    /// Sites tapés et recherches.
    pub sites: bool,
    /// Documents et dossiers récents.
    pub recent: bool,
}

impl Keep {
    /// Dans la base : 0 ou rien = capture complète, 1 = à partager, plus 2 et 4 pour ce qui est gardé.
    pub(crate) fn code(k: Option<Keep>) -> i64 {
        k.map_or(0, |k| 1 + 2 * k.sites as i64 + 4 * k.recent as i64)
    }
    fn from_code(n: i64) -> Option<Keep> {
        (n != 0).then_some(Keep { sites: n & 2 != 0, recent: n & 4 != 0 })
    }
    /// Ce qui n'y est pas, en clair.
    pub fn without(&self) -> &'static str {
        match (self.sites, self.recent) {
            (false, false) => "sans mots de passe, ni sites et recherches, ni documents récents",
            (true, false) => "sans mots de passe ni documents récents",
            (false, true) => "sans mots de passe, ni sites et recherches",
            (true, true) => "sans mots de passe",
        }
    }
    /// Ce que l'une ou l'autre de deux captures a laissé de côté.
    pub(crate) fn both(a: Option<Keep>, b: Option<Keep>) -> Option<Keep> {
        match (a, b) {
            (Some(a), Some(b)) => Some(Keep { sites: a.sites && b.sites, recent: a.recent && b.recent }),
            (a, b) => a.or(b),
        }
    }
}

/// Cette valeur est-elle laissée de côté ? Sa clé, elle, reste.
pub fn is_private(path: &str, name: &str, keep: Keep) -> bool {
    let n = name.to_lowercase();
    if NAMES.contains(&n.as_str()) {
        return true;
    }
    let p = format!("\\{}", path.to_lowercase());
    !keep.sites && SITES.iter().any(|t| p.contains(t)) || !keep.recent && RECENT.iter().any(|t| p.contains(t))
}

impl Store {
    /// Capture faite pour être partagée, et ce qu'elle garde ; `None` : capture complète.
    pub fn shared(&self, snap: i64) -> R<Option<Keep>> {
        if !self.has_column("shared")? {
            return Ok(None);
        }
        Ok(Keep::from_code(self.conn.query_row("SELECT coalesce(shared,0) FROM snapshots WHERE id=?", [snap], |r| r.get(0))?))
    }

    /// Captures complètes de la base, mots de passe compris.
    pub fn private_shots(&self) -> R<Vec<i64>> {
        let mut v = Vec::new();
        for s in self.list()? {
            if self.shared(s.id)?.is_none() {
                v.push(s.id);
            }
        }
        Ok(v)
    }

    /// Copie une capture dans une base neuve, prête à partager. Renvoie son numéro là-bas.
    pub fn share(&self, snap: i64, to: &Path, keep: Keep) -> R<i64> {
        if to.exists() {
            return Err(format!("{} existe déjà", to.display()).into());
        }
        let info = self.list()?.into_iter().find(|s| s.id == snap).ok_or("capture introuvable")?;
        let raw = |c: &str| -> R<Option<String>> { Ok(self.conn.query_row(&format!("SELECT {c} FROM snapshots WHERE id=?"), [snap], |r| r.get(0))?) };
        let (taken, note) = (raw("taken_at")?, raw("note")?);
        // l'original peut déjà être allégé : on ne promet pas ce qui n'y est plus
        let code = Keep::code(Keep::both(self.shared(snap)?, Some(keep)));
        let mut out = Store::open(to)?;
        let tx = out.conn.transaction()?;
        let mut int = Interner::new();
        tx.execute(
            "INSERT INTO snapshots(machine,label,note,taken_at,last_write,disk,shared) VALUES(?,?,?,?,?,?,?)",
            params![info.machine, info.label, note, taken, info.last_write, info.disk.map(|d| d.name), code],
        )?;
        let id = tx.last_insert_rowid();
        for (name, h) in self.hive_ids(snap)? {
            if SECRET_HIVES.iter().any(|s| name.eq_ignore_ascii_case(s)) {
                continue;
            }
            tx.execute("INSERT INTO hives(snapshot_id,name) VALUES(?,?)", params![id, name])?;
            let hive = tx.last_insert_rowid();
            let mut st = self.conn.prepare("SELECT p.s, k.mtime FROM keys k JOIN strs p ON p.id=k.path_id WHERE k.hive_id=?")?;
            let mut rows = st.query([h])?;
            while let Some(r) = rows.next()? {
                let p = int.s(&tx, &r.get::<_, String>(0)?)?;
                tx.prepare_cached("INSERT INTO keys(hive_id,path_id,mtime) VALUES(?,?,?)")?.execute(params![hive, p, r.get::<_, Option<i64>>(1)?])?;
            }
            let mut st = self.conn.prepare(
                "SELECT p.s, n.s, v.vtype, b.hash, b.data FROM vals v JOIN strs p ON p.id=v.path_id JOIN strs n ON n.id=v.name_id JOIN blobs b ON b.id=v.blob_id WHERE v.hive_id=?",
            )?;
            let mut rows = st.query([h])?;
            while let Some(r) = rows.next()? {
                let (path, name): (String, String) = (r.get(0)?, r.get(1)?);
                if is_private(&path, &name, keep) {
                    continue;
                }
                let b = int.blob(&tx, &hexs(&r.get::<_, Vec<u8>>(3)?), &r.get::<_, Vec<u8>>(4)?)?;
                let (p, n) = (int.s(&tx, &path)?, int.s(&tx, &name)?);
                tx.prepare_cached("INSERT INTO vals(hive_id,path_id,name_id,vtype,blob_id) VALUES(?,?,?,?,?)")?.execute(params![hive, p, n, r.get::<_, i64>(2)?, b])?;
            }
        }
        for root in self.scan_roots_of(snap)? {
            tx.execute("INSERT INTO scan_roots(snapshot_id,root) VALUES(?,?)", params![id, root])?;
        }
        let mut st = self.conn.prepare("SELECT p.s, f.size, f.mtime, f.hash FROM files f JOIN strs p ON p.id=f.path_id WHERE f.snapshot_id=?")?;
        let mut rows = st.query([snap])?;
        while let Some(r) = rows.next()? {
            let p = int.s(&tx, &r.get::<_, String>(0)?)?;
            tx.prepare_cached("INSERT INTO files(snapshot_id,path_id,size,mtime,hash) VALUES(?,?,?,?,?)")?
                .execute(params![id, p, r.get::<_, i64>(1)?, r.get::<_, i64>(2)?, r.get::<_, Option<Vec<u8>>>(3)?])?;
        }
        for (path, data) in self.text_files(snap)?.unwrap_or_default() {
            let (p, b) = (int.s(&tx, &path)?, int.blob(&tx, &crate::sha256_hex(&data), &data)?);
            tx.execute("INSERT INTO texts(snapshot_id,path_id,blob_id) VALUES(?,?,?)", params![id, p, b])?;
        }
        tx.commit()?;
        // un seul fichier à envoyer : pas de journal à côté
        out.conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE); PRAGMA journal_mode = DELETE;")?;
        Ok(id)
    }
}
