//! `regsnapdb` — magasin SQLite de snapshots de registre (toutes ruches d'une machine)
//! pour comparer deux captures dans le temps et préparer des rejeux/retours en lot.
//!
//! Stockage **logique** (clés/valeurs), données **dédoublonnées par hash** (SHA-256) :
//! deux captures d'une même machine diffèrent de <1 %, donc la base reste compacte.
//! Dépend de `hive` pour lire les ruches ; `rusqlite` est confiné ici.

pub use hive;
pub use hive::diskid::DiskId;
use hive::{reg, utf16le, Hive, Nk};
pub mod conf;
pub mod read;
pub mod share;
pub use rusqlite;
mod texts;

use rusqlite::{params, Connection};
use std::path::{Path, PathBuf};

pub type R<T> = Result<T, Box<dyn std::error::Error>>;

/// Version du format de base (PRAGMA user_version).
pub const FORMAT: i64 = 2;

/// Format 2, normalisé : chaque chemin / nom de valeur est stocké une fois (`strs`),
/// les données une fois par contenu (`blobs`, empreinte SHA-256 binaire) ; les listes
/// d'une capture ne contiennent que des numéros. Une capture de plus coûte ~30 Mo au
/// lieu de ~500 Mo avec le format 1 (chemins en texte répétés dans chaque ligne).
const SCHEMA: &str = "
PRAGMA journal_mode = WAL;
CREATE TABLE IF NOT EXISTS snapshots(
  id INTEGER PRIMARY KEY, machine TEXT, label TEXT, note TEXT, taken_at TEXT,
  last_write INTEGER, disk TEXT, shared INTEGER);
CREATE TABLE IF NOT EXISTS hives(
  id INTEGER PRIMARY KEY, snapshot_id INTEGER NOT NULL, name TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS strs(id INTEGER PRIMARY KEY, s TEXT NOT NULL UNIQUE);
CREATE TABLE IF NOT EXISTS blobs(
  id INTEGER PRIMARY KEY, hash BLOB NOT NULL UNIQUE, data BLOB NOT NULL);
CREATE TABLE IF NOT EXISTS keys(
  hive_id INTEGER NOT NULL, path_id INTEGER NOT NULL, mtime INTEGER,
  PRIMARY KEY(hive_id, path_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS vals(
  hive_id INTEGER NOT NULL, path_id INTEGER NOT NULL, name_id INTEGER NOT NULL,
  vtype INTEGER NOT NULL, blob_id INTEGER NOT NULL,
  PRIMARY KEY(hive_id, path_id, name_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS files(
  snapshot_id INTEGER NOT NULL, path_id INTEGER NOT NULL,
  size INTEGER NOT NULL, mtime INTEGER NOT NULL, hash BLOB,
  PRIMARY KEY(snapshot_id, path_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS texts(
  snapshot_id INTEGER NOT NULL, path_id INTEGER NOT NULL, blob_id INTEGER NOT NULL,
  PRIMARY KEY(snapshot_id, path_id)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS scan_roots(snapshot_id INTEGER NOT NULL, root TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS idx_hives_snap ON hives(snapshot_id);
";

fn unhex(h: &str) -> Vec<u8> {
    (0..h.len() / 2).filter_map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect()
}
fn hexs(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Numérotation des chaînes et des données pendant une capture (cache + table).
struct Interner {
    strs: std::collections::HashMap<String, i64>,
    blobs: std::collections::HashMap<String, i64>,
}

impl Interner {
    fn new() -> Self {
        Interner { strs: Default::default(), blobs: Default::default() }
    }
    fn s(&mut self, tx: &rusqlite::Transaction, v: &str) -> rusqlite::Result<i64> {
        if let Some(&id) = self.strs.get(v) {
            return Ok(id);
        }
        let id = match tx
            .prepare_cached("SELECT id FROM strs WHERE s=?")?
            .query_row(params![v], |r| r.get::<_, i64>(0))
        {
            Ok(id) => id,
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                tx.prepare_cached("INSERT INTO strs(s) VALUES(?)")?.execute(params![v])?;
                tx.last_insert_rowid()
            }
            Err(e) => return Err(e),
        };
        self.strs.insert(v.to_string(), id);
        Ok(id)
    }
    fn blob(&mut self, tx: &rusqlite::Transaction, hash_hex: &str, data: &[u8]) -> rusqlite::Result<i64> {
        if let Some(&id) = self.blobs.get(hash_hex) {
            return Ok(id);
        }
        let h = unhex(hash_hex);
        let id = match tx
            .prepare_cached("SELECT id FROM blobs WHERE hash=?")?
            .query_row(params![h], |r| r.get::<_, i64>(0))
        {
            Ok(id) => id,
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                tx.prepare_cached("INSERT INTO blobs(hash,data) VALUES(?,?)")?.execute(params![h, data])?;
                tx.last_insert_rowid()
            }
            Err(e) => return Err(e),
        };
        self.blobs.insert(hash_hex.to_string(), id);
        Ok(id)
    }
}


/// Dossiers/fichiers volatils exclus par défaut du scan (bruit sans intérêt).
/// Pour du forensic/étude malware, passer une liste vide pour tout garder.
pub fn default_excludes() -> Vec<String> {
    ["$recycle.bin", "system volume information", "temp", "tmp", "windows.old",
     "pagefile.sys", "hiberfil.sys", "swapfile.sys", "dumpstack.log.tmp",
     // caches bruyants (surtout sous AppData) — tout revient avec --no-exclude
     "inetcache", "webcache", "gpucache", "code cache", "crashpad", "prefetch"]
        .iter().map(|s| s.to_string()).collect()
}

/// Sous-dossiers système ciblés par défaut (relatifs à la racine de partition).
pub fn default_roots() -> Vec<&'static str> {
    vec!["Windows", "Program Files", "Program Files (x86)", "ProgramData"]
}

/// AppData (Roaming + Local) de chaque vrai utilisateur du volume.
pub fn discover_appdata_roots(base: &Path) -> Vec<PathBuf> {
    hive::install::profiles(base)
        .into_iter()
        .flat_map(|(_, d)| [d.join("AppData/Roaming"), d.join("AppData/Local")])
        .filter(|p| p.exists())
        .collect()
}

/// Fichier d'une ruche (nom logique) à partir d'une cible : dossier `config`, ou ruche seule.
pub fn target_file(cible: &Path, hive_name: &str) -> Option<PathBuf> {
    if cible.is_dir() {
        let cible = &hive::install::find_config(cible).unwrap_or_else(|| cible.to_path_buf());
        if hive_name.contains(':') {
            return hive::install::user_hives_for(cible).into_iter().find(|u| u.name == hive_name).map(|u| u.path);
        }
        return std::fs::read_dir(cible).ok()?.flatten()
            .find(|e| e.file_name().to_string_lossy().to_uppercase() == hive_name)
            .map(|e| e.path());
    }
    (cible.file_name()?.to_string_lossy().to_uppercase() == hive_name).then(|| cible.to_path_buf())
}

/// Nature d'un changement de fichier.
#[derive(Debug, Clone, PartialEq)]
pub enum FsKind {
    Added,
    Removed,
    Modified,
}

#[derive(Debug, Clone)]
pub struct FsDiff {
    pub kind: FsKind,
    pub path: String,
    pub note: String,
    /// (taille, date de modification Unix) dans A et dans B ; `None` = absent.
    pub a: Option<(i64, i64)>,
    pub b: Option<(i64, i64)>,
}

pub struct Store {
    conn: Connection,
}

#[derive(Debug, Clone)]
pub struct SnapshotInfo {
    pub id: i64,
    pub machine: String,
    pub label: String,
    pub taken_at: String,
    /// Dernière écriture dans le registre capturé (FILETIME) et la même en heure locale.
    pub last_write: Option<i64>,
    pub last_write_at: String,
    /// Disque d'où vient la capture (`modèle_série`) ; `None` : inconnu.
    pub disk: Option<DiskId>,
    pub hives: Vec<String>,
}

impl SnapshotInfo {
    /// « PC-SALON.db#2 · prise le … · registre écrit le … » : de quoi reconnaître une
    /// capture sans ambiguïté (le numéro seul est propre à chaque base).
    pub fn describe(&self, db: &str) -> String {
        let mut t = format!("{db}#{} · prise le {}", self.id, self.taken_at);
        if !self.last_write_at.is_empty() {
            t.push_str(&format!(" · registre écrit le {}", self.last_write_at));
        }
        if !self.label.is_empty() {
            t.push_str(&format!(" · {}", self.label));
        }
        t
    }
}

/// Avertissement si B ne contient aucune écriture de registre plus récente que A :
/// la source n'a probablement pas changé (ex. disque figé par un instantané de VM).
pub fn stale_warn(a: &SnapshotInfo, b: &SnapshotInfo) -> Option<String> {
    let (la, lb) = (a.last_write?, b.last_write?);
    (a.id != b.id || a.taken_at != b.taken_at).then_some(())?;
    (lb <= la).then(|| {
        format!(
            "B n'a aucune écriture de registre plus récente que A (dernière : {}) — \
             la source n'a sans doute pas changé (disque figé par un instantané de VM ?)",
            b.last_write_at
        )
    })
}

/// Avertissement si A et B viennent de deux disques différents (PC cloné, disque remplacé) :
/// leurs différences ne sont pas l'avant et l'après d'un même Windows.
pub fn disk_warn(a: &SnapshotInfo, b: &SnapshotInfo) -> Option<String> {
    let (da, db) = (a.disk.as_ref()?, b.disk.as_ref()?);
    (da != db).then(|| format!("A et B viennent de deux disques différents ({} / {})", da.serial(), db.serial()))
}

/// La liste mélange-t-elle plusieurs disques ? (sinon, inutile de les nommer)
pub fn mixed_disks(v: &[SnapshotInfo]) -> bool {
    let mut d = v.iter().filter_map(|s| s.disk.as_ref());
    d.next().is_some_and(|x| d.any(|y| y != x))
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let out = Sha256::digest(data);
    let mut s = String::with_capacity(64);
    for b in out {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x}");
    }
    s
}

/// Hache toutes les valeurs, réparties sur `threads` fils (ordre préservé).
fn hash_all(vals: &[(String, String, u32, Vec<u8>)], threads: usize) -> Vec<String> {
    if threads <= 1 || vals.len() < 512 {
        return vals.iter().map(|v| sha256_hex(&v.3)).collect();
    }
    let n = vals.len();
    let chunk = n.div_ceil(threads);
    let mut out = vec![String::new(); n];
    std::thread::scope(|s| {
        let mut handles = Vec::new();
        for (ci, slice) in vals.chunks(chunk).enumerate() {
            handles.push((ci, s.spawn(move || slice.iter().map(|v| sha256_hex(&v.3)).collect::<Vec<_>>())));
        }
        for (ci, hnd) in handles {
            let part = hnd.join().unwrap();
            let base = ci * chunk;
            for (i, hx) in part.into_iter().enumerate() {
                out[base + i] = hx;
            }
        }
    });
    out
}

/// (année, mois, jour, h, min, s) UTC, sans dépendance (civil-from-days, H. Hinnant).
fn now_parts() -> (i64, u32, u32, u32, u32, u32) {
    use std::time::{SystemTime, UNIX_EPOCH};
    date_parts(SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0))
}

/// FILETIME (dates de clés du registre) en date UTC lisible ; `None` si absente.
pub fn fmt_filetime(ft: i64) -> Option<String> {
    let secs = (ft / 10_000_000).checked_sub(11_644_473_600).filter(|s| *s > 0)?;
    let (y, m, d, h, mi, s) = date_parts(secs as u64);
    Some(format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC"))
}

/// Date Unix (dates des fichiers) en date UTC lisible ; `None` si absente.
pub fn fmt_unix(secs: i64) -> Option<String> {
    (secs > 0).then(|| {
        let (y, m, d, h, mi, s) = date_parts(secs as u64);
        format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02} UTC")
    })
}

fn date_parts(secs: u64) -> (i64, u32, u32, u32, u32, u32) {
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let y = if m <= 2 { y + 1 } else { y };
    (y, m, d, (rem / 3600) as u32, ((rem % 3600) / 60) as u32, (rem % 60) as u32)
}

/// Date UTC lisible : "AAAA-MM-JJ HH:MM:SS".
fn iso_now() -> String {
    let (y, m, d, h, mi, s) = now_parts();
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02}")
}

/// Horodatage compact (heure locale) pour nom de fichier : "AAAAMMJJ-HHMMSS".
pub fn stamp_now() -> String {
    // SQLite connaît le fuseau du système, la bibliothèque standard non.
    if let Ok(s) = Connection::open_in_memory()
        .and_then(|c| c.query_row("SELECT strftime('%Y%m%d-%H%M%S','now','localtime')", [], |r| r.get::<_, String>(0)))
    {
        return s;
    }
    let (y, m, d, h, mi, s) = now_parts();
    format!("{y:04}{m:02}{d:02}-{h:02}{mi:02}{s:02}")
}

/// Nom de machine lu dans un dossier de ruches (charge uniquement SYSTEM), pour
/// nommer la base par défaut `<machine>.<horodate>.db`.
pub fn detect_machine(dir: &Path) -> Option<String> {
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        if entry.file_name().to_string_lossy().to_uppercase() == "SYSTEM" {
            if let Ok(h) = Hive::load(entry.path()) {
                return machine_name(&h);
            }
        }
    }
    None
}

/// Nom de la machine, lu offline dans SYSTEM :
/// Select\Current (dword N) -> ControlSet00N\Control\ComputerName\ComputerName:ComputerName.
fn machine_name(system: &Hive) -> Option<String> {
    let sel = system.resolve(&["Select"]).ok()?;
    let cur = system.values(&sel).ok()?.into_iter().find(|v| v.name == "Current")?;
    if cur.data.len() < 4 {
        return None;
    }
    let n = u32::from_le_bytes([cur.data[0], cur.data[1], cur.data[2], cur.data[3]]);
    let cs = format!("ControlSet{n:03}");
    let cn = system.resolve(&[&cs, "Control", "ComputerName", "ComputerName"]).ok()?;
    let v = system.values(&cn).ok()?.into_iter().find(|v| v.name == "ComputerName")?;
    Some(utf16le(&v.data).trim_end_matches('\0').to_string())
}

fn collect(
    h: &Hive,
    nk: &Nk,
    path: &str,
    keys: &mut Vec<(String, i64)>,
    vals: &mut Vec<(String, String, u32, Vec<u8>)>,
) {
    keys.push((path.to_string(), nk.mtime as i64));
    for v in h.values(nk).unwrap_or_default() {
        vals.push((path.to_string(), v.name, v.vtype, v.data));
    }
    for (name, off) in h.subkeys(nk).unwrap_or_default() {
        if let Ok(child) = h.read_nk(off) {
            let cp = if path.is_empty() { name } else { format!("{path}\\{name}") };
            collect(h, &child, &cp, keys, vals);
        }
    }
}

/// Base existante à l'ancien format (format 1) ?
pub fn is_old_format(path: &Path) -> bool {
    let Ok(c) = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY) else { return false };
    let v: i64 = c.query_row("PRAGMA user_version", [], |r| r.get(0)).unwrap_or(FORMAT);
    let t: i64 = c
        .query_row("SELECT count(*) FROM sqlite_master WHERE name='snapshots'", [], |r| r.get(0))
        .unwrap_or(0);
    t > 0 && v < FORMAT
}

/// Pour capturer dans `path` : une base à l'ancien format est renommée
/// `<nom>.format1.db` (fichiers -wal/-shm compris), jamais effacée.
/// Renvoie le nouveau nom si un renommage a eu lieu.
pub fn set_aside_old_format(path: &Path) -> R<Option<PathBuf>> {
    if !path.is_file() || !is_old_format(path) {
        return Ok(None);
    }
    let stem = path.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
    let dir = path.parent().unwrap_or(Path::new("."));
    let mut to = dir.join(format!("{stem}.format1.db"));
    let mut n = 2;
    while to.exists() {
        to = dir.join(format!("{stem}.format1-{n}.db"));
        n += 1;
    }
    std::fs::rename(path, &to)?;
    for suf in ["-wal", "-shm"] {
        let side = PathBuf::from(format!("{}{suf}", path.display()));
        if side.exists() {
            std::fs::rename(&side, format!("{}{suf}", to.display()))?;
        }
    }
    Ok(Some(to))
}

impl Store {
    pub fn open<P: AsRef<Path>>(db_path: P) -> R<Self> {
        let path = db_path.as_ref();
        let conn = Connection::open(path)?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let has_tables: i64 =
            conn.query_row("SELECT count(*) FROM sqlite_master WHERE name='snapshots'", [], |r| r.get(0))?;
        if has_tables > 0 && version < FORMAT {
            return Err(format!(
                "{} : ancien format de base (version {version}, 5 à 15 fois plus gros) — \
                 plus pris en charge, refais la capture dans une nouvelle base",
                path.display()
            )
            .into());
        }
        if version > FORMAT {
            return Err(format!("{} : format {version} plus récent que ce regsnap ({FORMAT})", path.display()).into());
        }
        conn.execute_batch(SCHEMA)?;
        conn.execute_batch(&format!("PRAGMA user_version = {FORMAT}"))?;
        // bases format 2 d'avant la date de dernière écriture
        let has_lw: i64 = conn.query_row(
            "SELECT count(*) FROM pragma_table_info('snapshots') WHERE name='last_write'",
            [],
            |r| r.get(0),
        )?;
        if has_lw == 0 {
            conn.execute_batch("ALTER TABLE snapshots ADD COLUMN last_write INTEGER")?;
        }
        // … et d'avant l'identité du disque
        let has_disk: i64 = conn.query_row("SELECT count(*) FROM pragma_table_info('snapshots') WHERE name='disk'", [], |r| r.get(0))?;
        if has_disk == 0 {
            conn.execute_batch("ALTER TABLE snapshots ADD COLUMN disk TEXT")?;
        }
        // … et d'avant les captures à partager
        let has_shared: i64 = conn.query_row("SELECT count(*) FROM pragma_table_info('snapshots') WHERE name='shared'", [], |r| r.get(0))?;
        if has_shared == 0 {
            conn.execute_batch("ALTER TABLE snapshots ADD COLUMN shared INTEGER")?;
        }
        Ok(Store { conn })
    }

    /// Ingère toutes les ruches lisibles d'un dossier (ex. .../config) en une capture.
    /// Le nom de machine est auto-détecté depuis SYSTEM, sauf `machine` fourni.
    pub fn ingest(&mut self, dir: &Path, label: &str, note: &str, machine: Option<&str>) -> R<i64> {
        self.ingest_with(dir, label, note, machine, 0, true, None, &mut |_, _, _| {})
    }

    /// Variante avec nombre de threads de hachage (`0` = auto, plafonné aux cœurs)
    /// et callback de progression `(ruche, faite, total)` appelé par ruche.
    pub fn ingest_with(
        &mut self,
        dir: &Path,
        label: &str,
        note: &str,
        machine: Option<&str>,
        threads: usize,
        user_hives: bool,
        share: Option<share::Keep>,
        progress: &mut dyn FnMut(&str, usize, usize),
    ) -> R<i64> {
        let threads = if threads == 0 {
            std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).min(2)
        } else {
            threads
        };
        // Découverte des ruches (chemins seulement : elles sont chargées une à une,
        // pour que le pic mémoire soit celui de la plus grosse et non de la somme).
        let mut found: Vec<(String, PathBuf)> = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            if !entry.file_type()?.is_file() {
                continue;
            }
            let up = entry.file_name().to_string_lossy().to_uppercase();
            // Les ruches système n'ont pas d'extension : un point = .LOG, .BAK, .SAV…
            // sauf les ruches utilisateur copiées dans le même dossier.
            if up.contains('.') && up != "NTUSER.DAT" && up != "USRCLASS.DAT" {
                continue;
            }
            found.push((up, entry.path()));
        }
        if user_hives {
            found.extend(hive::install::user_hives_for(dir).into_iter().map(|u| (u.name, u.path)));
        }
        found.retain(|(_, p)| hive::install::is_regf(p));
        if share.is_some() {
            found.retain(|(n, _)| !share::SECRET_HIVES.contains(&n.as_str()));
        }
        found.sort();
        if found.is_empty() {
            return Err(format!("aucune ruche lisible dans {}", dir.display()).into());
        }

        let machine = machine.map(String::from).or_else(|| detect_machine(dir)).unwrap_or_else(|| "inconnu".into());

        let tx = self.conn.transaction()?;
        tx.execute(
            "INSERT INTO snapshots(machine,label,note,taken_at,disk,shared) VALUES(?,?,?,?,?,?)",
            params![machine, label, note, iso_now(), hive::diskid::of(dir).map(|d| d.name), share::Keep::code(share)],
        )?;
        let snap_id = tx.last_insert_rowid();

        let total = found.len();
        let mut int = Interner::new();
        for (done, (name, path)) in found.iter().enumerate() {
            progress(name, done, total);
            let Ok(h) = Hive::load(path) else { continue };
            let h = &h;
            tx.execute("INSERT INTO hives(snapshot_id,name) VALUES(?,?)", params![snap_id, name])?;
            let hive_id = tx.last_insert_rowid();

            let mut keys = Vec::new();
            let mut vals = Vec::new();
            if let Ok(root) = h.read_nk(h.root_offset()) {
                collect(h, &root, "", &mut keys, &mut vals);
            }
            if let Some(k) = share {
                vals.retain(|v| !share::is_private(&v.0, &v.1, k));
            }
            // Hachage SHA-256 en parallèle (coût CPU dominant), inserts ensuite en série.
            let hashes = hash_all(&vals, threads);
            {
                let mut ins_key = tx.prepare("INSERT OR IGNORE INTO keys(hive_id,path_id,mtime) VALUES(?,?,?)")?;
                for (p, mt) in &keys {
                    let pid = int.s(&tx, p)?;
                    ins_key.execute(params![hive_id, pid, mt])?;
                }
                let mut ins_val = tx.prepare(
                    "INSERT OR IGNORE INTO vals(hive_id,path_id,name_id,vtype,blob_id) VALUES(?,?,?,?,?)",
                )?;
                for ((p, vname, vtype, data), hash) in vals.iter().zip(hashes.iter()) {
                    let pid = int.s(&tx, p)?;
                    let nid = int.s(&tx, vname)?;
                    let bid = int.blob(&tx, hash, data)?;
                    ins_val.execute(params![hive_id, pid, nid, vtype, bid])?;
                }
            }
        }
        for (path, data) in texts::find(dir) {
            let pid = int.s(&tx, &path)?;
            let bid = int.blob(&tx, &sha256_hex(&data), &data)?;
            tx.execute("INSERT OR IGNORE INTO texts(snapshot_id,path_id,blob_id) VALUES(?,?,?)", params![snap_id, pid, bid])?;
        }
        progress("", total, total);
        tx.commit()?;
        self.compute_last_write(snap_id)?;
        Ok(snap_id)
    }

    /// Date (FILETIME) de la clé modifiée le plus récemment dans la capture : montre si
    /// la source a réellement changé entre deux captures. Les dates aberrantes (au-delà
    /// de demain) sont ignorées.
    fn compute_last_write(&self, snap: i64) -> R<()> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let cap = (now + 86_400 + 11_644_473_600) * 10_000_000;
        self.conn.execute(
            "UPDATE snapshots SET last_write = (SELECT max(k.mtime) FROM keys k \
             JOIN hives h ON h.id = k.hive_id WHERE h.snapshot_id = ?1 AND k.mtime < ?2) WHERE id = ?1",
            params![snap, cap],
        )?;
        Ok(())
    }

    pub fn list(&self) -> R<Vec<SnapshotInfo>> {
        // captures d'avant la colonne : calculée une fois, puis gardée
        let missing: Vec<i64> = if self.has_column("last_write")? {
            self.conn.prepare("SELECT id FROM snapshots WHERE last_write IS NULL")?.query_map([], |r| r.get(0))?.collect::<Result<_, _>>()?
        } else {
            Vec::new()
        };
        for id in missing {
            let _ = self.compute_last_write(id);
        }
        // en lecture seule, les colonnes ajoutées depuis peuvent manquer
        let lw = if self.has_column("last_write")? { "last_write" } else { "NULL" };
        let disk = if self.has_column("disk")? { "disk" } else { "NULL" };
        let mut st = self.conn.prepare(&format!(
            "SELECT id,machine,label,datetime(taken_at,'localtime'),{lw}, \
             datetime({lw}/10000000 - 11644473600,'unixepoch','localtime'), {disk} FROM snapshots ORDER BY id",
        ))?;
        let rows = st.query_map([], |r| {
            Ok(SnapshotInfo {
                id: r.get(0)?,
                machine: r.get(1)?,
                label: r.get::<_, Option<String>>(2)?.unwrap_or_default(),
                taken_at: r.get::<_, Option<String>>(3)?.unwrap_or_default(),
                last_write: r.get(4)?,
                last_write_at: r.get::<_, Option<String>>(5)?.unwrap_or_default(),
                disk: r.get::<_, Option<String>>(6)?.map(|name| DiskId { name }),
                hives: Vec::new(),
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            let mut info = row?;
            let mut hs =
                self.conn.prepare("SELECT name FROM hives WHERE snapshot_id=? ORDER BY name")?;
            info.hives = hs
                .query_map(params![info.id], |r| r.get::<_, String>(0))?
                .collect::<Result<_, _>>()?;
            out.push(info);
        }
        Ok(out)
    }

    fn hive_ids(&self, snap: i64) -> R<Vec<(String, i64)>> {
        let mut st = self.conn.prepare("SELECT name,id FROM hives WHERE snapshot_id=?")?;
        let v = st
            .query_map(params![snap], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
            .collect::<Result<_, _>>()?;
        Ok(v)
    }

    /// Clés d'une ruche -> date de modification (0 si la base ne l'avait pas).
    fn keys_of(&self, hive_id: i64) -> R<std::collections::BTreeMap<String, i64>> {
        let mut st = self.conn.prepare(
            "SELECT p.s, coalesce(k.mtime,0) FROM keys k JOIN strs p ON p.id=k.path_id WHERE k.hive_id=?",
        )?;
        let v = st
            .query_map(params![hive_id], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
            .collect::<Result<_, _>>()?;
        Ok(v)
    }

    /// Valeurs d'une ruche -> (type, empreinte SHA-256 binaire des données).
    fn vals_of(&self, hive_id: i64) -> R<std::collections::BTreeMap<(String, String), (i64, Vec<u8>)>> {
        let mut st = self.conn.prepare(
            "SELECT p.s, n.s, v.vtype, b.hash FROM vals v JOIN strs p ON p.id=v.path_id \
             JOIN strs n ON n.id=v.name_id JOIN blobs b ON b.id=v.blob_id WHERE v.hive_id=?",
        )?;
        let mut map = std::collections::BTreeMap::new();
        let rows = st.query_map(params![hive_id], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Vec<u8>>(3)?,
            ))
        })?;
        for row in rows {
            let (p, n, t, h) = row?;
            map.insert((p, n), (t, h));
        }
        Ok(map)
    }
}

// ─────────────────────────── Changeset & application ───────────────────────────

/// Opération élémentaire d'un changeset.
#[derive(Debug, Clone, PartialEq)]
pub enum PatchOp {
    KeyAdd,
    KeyDel,
    ValSet,
    ValDel,
}

/// Un changement à rejouer : porte la ruche, le chemin, et les données réelles
/// (état attendu `from` pour la vérif stricte, cible `to`).
#[derive(Debug, Clone)]
pub struct Patch {
    pub hive: String,
    pub op: PatchOp,
    pub path: String,
    pub name: String,
    pub from: Option<(u32, Vec<u8>)>,
    pub to: Option<(u32, Vec<u8>)>,
    /// Date de la clé dans A et dans B (FILETIME, 0 = absente ou inconnue).
    pub key_dates: (i64, i64),
}

impl Patch {
    /// Le patch inverse (pour appliquer dans l'autre sens, B→A).
    pub fn reversed(&self) -> Patch {
        let op = match (&self.op, self.from.is_none()) {
            (PatchOp::KeyAdd, _) => PatchOp::KeyDel,
            (PatchOp::KeyDel, _) => PatchOp::KeyAdd,
            (PatchOp::ValSet, true) => PatchOp::ValDel, // était un ajout → suppression
            (PatchOp::ValSet, false) => PatchOp::ValSet, // modif → modif
            (PatchOp::ValDel, _) => PatchOp::ValSet,     // était une suppression → ajout
        };
        Patch {
            hive: self.hive.clone(),
            op,
            path: self.path.clone(),
            name: self.name.clone(),
            from: self.to.clone(),
            to: self.from.clone(),
            key_dates: (self.key_dates.1, self.key_dates.0),
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct ApplyReport {
    pub applied: usize,
    pub already: usize,
    pub conflicts: Vec<String>,
    pub errors: Vec<String>,
}

impl Store {
    fn blob(&self, hash: &[u8]) -> R<Vec<u8>> {
        Ok(self.conn.query_row("SELECT data FROM blobs WHERE hash=?", params![hash], |r| {
            r.get::<_, Vec<u8>>(0)
        })?)
    }
}

/// Construit le changeset menant de (store_a, snap_a) à (store_b, snap_b).
/// Les deux captures peuvent vivre dans des bases différentes.
/// Une ruche présente d'un seul côté n'est pas comparée : elle n'a pas été capturée
/// de l'autre, ce n'est pas un ajout ni une suppression (voir `hives_warn`).
pub fn changeset(a: &Store, sa: i64, b: &Store, sb: i64) -> R<Vec<Patch>> {
    use PatchOp::*;
    let ha: std::collections::BTreeMap<_, _> = a.hive_ids(sa)?.into_iter().collect();
    // capture à partager d'un côté : ce qu'elle a laissé de côté n'a pas été supprimé
    let blind = share::Keep::both(a.shared(sa)?, b.shared(sb)?);
    let mut out = Vec::new();
    for (hive, idb) in b.hive_ids(sb)?.into_iter().collect::<std::collections::BTreeMap<_, _>>() {
        let Some(&ida) = ha.get(&hive) else { continue };
        let ka = a.keys_of(ida)?;
        let kb = b.keys_of(idb)?;
        let mut push = |op, path: &str, name: &str, from, to| {
            let d = |m: &std::collections::BTreeMap<String, i64>| m.get(path).copied().unwrap_or(0);
            out.push(Patch {
                hive: hive.clone(), op, path: path.into(), name: name.into(), from, to,
                key_dates: (d(&ka), d(&kb)),
            });
        };
        for k in kb.keys().filter(|k| !ka.contains_key(*k)) {
            push(KeyAdd, k, "", None, None);
        }
        for k in ka.keys().filter(|k| !kb.contains_key(*k)) {
            push(KeyDel, k, "", None, None);
        }
        let mut va = a.vals_of(ida)?;
        let mut vb = b.vals_of(idb)?;
        if let Some(keep) = blind {
            va.retain(|k, _| !share::is_private(&k.0, &k.1, keep));
            vb.retain(|k, _| !share::is_private(&k.0, &k.1, keep));
        }
        for (key, new) in &vb {
            let old = va.get(key);
            if old == Some(new) {
                continue;
            }
            let from = match old {
                Some((t, h)) => Some((*t as u32, a.blob(h)?)),
                None => None,
            };
            push(ValSet, &key.0, &key.1, from, Some((new.0 as u32, b.blob(&new.1)?)));
        }
        for (key, (t, h)) in va.iter().filter(|(k, _)| !vb.contains_key(*k)) {
            push(ValDel, &key.0, &key.1, Some((*t as u32, a.blob(h)?)), None);
        }
    }
    Ok(out)
}

/// Ruches capturées d'un seul côté, donc laissées hors de la comparaison.
/// Profils utilisateur apparus (1re connexion) ou disparus entre A et B.
/// Ne se prononce que si les deux captures contiennent des ruches utilisateur :
/// sinon l'absence d'un profil peut venir du réglage (ex. `--no-user-hives`).
#[derive(Debug, Default, Clone, PartialEq)]
pub struct ProfileChanges {
    pub new: Vec<String>,
    pub gone: Vec<String>,
}

fn profile_of(hive: &str) -> Option<&str> {
    hive.strip_prefix("NTUSER:").or_else(|| hive.strip_prefix("USRCLASS:"))
}

impl ProfileChanges {
    fn owns_hive(&self, hive: &str) -> bool {
        profile_of(hive).is_some_and(|p| self.new.iter().chain(&self.gone).any(|x| x == p))
    }
    /// Racine de scan (ex. `Users\yoyo\AppData\Local`) d'un profil apparu ou disparu.
    fn owns_root(&self, root: &str) -> bool {
        let low = root.to_lowercase();
        self.new.iter().chain(&self.gone).any(|p| low.starts_with(&format!("users\\{}\\", p.to_lowercase())))
    }
    /// Message d'information (pas un avertissement).
    pub fn note(&self) -> Option<String> {
        let mut m = Vec::new();
        if !self.new.is_empty() {
            m.push(format!(
                "nouveau(x) profil(s) depuis A : {} (1re connexion) — ruches absentes de A, fichiers comptés comme ajoutés",
                self.new.join(", ")
            ));
        }
        if !self.gone.is_empty() {
            m.push(format!("profil(s) disparu(s) depuis A : {} — fichiers comptés comme supprimés", self.gone.join(", ")));
        }
        (!m.is_empty()).then(|| m.join(" ; "))
    }
}

fn hive_names(st: &Store, snap: i64) -> R<std::collections::BTreeSet<String>> {
    Ok(st.hive_ids(snap)?.into_iter().map(|x| x.0).collect())
}

pub fn profile_changes(a: &Store, sa: i64, b: &Store, sb: i64) -> R<ProfileChanges> {
    let prof = |h: &std::collections::BTreeSet<String>| -> std::collections::BTreeSet<String> {
        h.iter().filter(|n| n.starts_with("NTUSER:")).filter_map(|n| profile_of(n)).map(String::from).collect()
    };
    let (pa, pb) = (prof(&hive_names(a, sa)?), prof(&hive_names(b, sb)?));
    if pa.is_empty() || pb.is_empty() {
        return Ok(ProfileChanges::default());
    }
    Ok(ProfileChanges {
        new: pb.difference(&pa).cloned().collect(),
        gone: pa.difference(&pb).cloned().collect(),
    })
}

/// Ruches capturées d'un seul côté et laissées hors de la comparaison, hors profils
/// apparus ou disparus (voir `profile_changes`, signalés à part).
pub fn hives_warn(a: &Store, sa: i64, b: &Store, sb: i64) -> R<Option<String>> {
    let pc = profile_changes(a, sa, b, sb)?;
    let keep = |set: std::collections::BTreeSet<String>| -> std::collections::BTreeSet<String> {
        set.into_iter().filter(|h| !pc.owns_hive(h)).collect()
    };
    let (na, nb) = (keep(hive_names(a, sa)?), keep(hive_names(b, sb)?));
    let list = |x: Vec<&String>| x.into_iter().map(String::as_str).collect::<Vec<_>>().join(", ");
    let (oa, ob) = (list(na.difference(&nb).collect()), list(nb.difference(&na).collect()));
    let mut m = Vec::new();
    if !oa.is_empty() { m.push(format!("seulement dans A : {oa}")); }
    if !ob.is_empty() { m.push(format!("seulement dans B : {ob}")); }
    Ok((!m.is_empty()).then(|| format!("ruches non comparées ({})", m.join(" ; "))))
}

fn parts(path: &str) -> Vec<String> {
    if path.is_empty() { Vec::new() } else { path.split('\\').map(String::from).collect() }
}
fn refs(v: &[String]) -> Vec<&str> {
    v.iter().map(String::as_str).collect()
}
fn current(h: &Hive, key: &Nk, name: &str) -> Option<(u32, Vec<u8>)> {
    h.values(key).ok()?.into_iter().find(|v| v.name.eq_ignore_ascii_case(name)).map(|v| (v.vtype, v.data))
}

/// Applique à une ruche déjà chargée les patches qui la concernent.
/// `force=false` : refuse tout changement dont l'état courant ne correspond pas à `from`.
pub fn apply_hive(h: &mut Hive, patches: &[Patch], hive_name: &str, force: bool) -> ApplyReport {
    let mut rep = ApplyReport::default();
    let mine: Vec<&Patch> = patches.iter().filter(|p| p.hive == hive_name).collect();

    // 1. Création de clés, du moins profond au plus profond.
    let mut adds: Vec<&Patch> = mine.iter().filter(|p| p.op == PatchOp::KeyAdd).copied().collect();
    adds.sort_by_key(|p| p.path.matches('\\').count());
    for p in adds {
        let ps = parts(&p.path);
        if ps.is_empty() {
            continue;
        }
        if h.resolve(&refs(&ps)).is_ok() {
            rep.already += 1;
            continue;
        }
        let name = ps.last().unwrap().clone();
        let parent = refs(&ps[..ps.len() - 1]);
        match h.resolve(&parent) {
            Ok(pnk) => match h.add_subkey(&pnk, &name) {
                Ok(_) => rep.applied += 1,
                Err(e) => rep.errors.push(format!("add clé {}: {e}", p.path)),
            },
            Err(_) => rep.errors.push(format!("parent absent pour {}", p.path)),
        }
    }

    // 2. Écriture de valeurs.
    for p in mine.iter().filter(|p| p.op == PatchOp::ValSet) {
        let ps = parts(&p.path);
        let key = match h.resolve(&refs(&ps)) {
            Ok(k) => k,
            Err(_) => { rep.errors.push(format!("clé absente: {}", p.path)); continue; }
        };
        let cur = current(h, &key, &p.name);
        let to = p.to.as_ref().unwrap();
        if let Some((ct, cd)) = &cur {
            if *ct == to.0 && cd == &to.1 { rep.already += 1; continue; }
        }
        if !force {
            let ok = match (&p.from, &cur) {
                (None, None) => true,
                (Some(f), Some(c)) => f.0 == c.0 && f.1 == c.1,
                _ => false,
            };
            if !ok { rep.conflicts.push(format!("{}\\{}", p.path, p.name)); continue; }
        }
        let res = if cur.is_some() {
            h.set_value_raw(&key, &p.name, to.0, &to.1)
        } else {
            h.add_value(&key, &p.name, to.0, &to.1)
        };
        match res {
            Ok(()) => rep.applied += 1,
            Err(e) => rep.errors.push(format!("{}\\{}: {e}", p.path, p.name)),
        }
    }

    // 3. Suppression de valeurs.
    for p in mine.iter().filter(|p| p.op == PatchOp::ValDel) {
        let ps = parts(&p.path);
        let key = match h.resolve(&refs(&ps)) {
            Ok(k) => k,
            Err(_) => { rep.already += 1; continue; }
        };
        let cur = current(h, &key, &p.name);
        if cur.is_none() { rep.already += 1; continue; }
        if !force {
            if let (Some(f), Some(c)) = (&p.from, &cur) {
                if f.0 != c.0 || f.1 != c.1 {
                    rep.conflicts.push(format!("{}\\{}", p.path, p.name));
                    continue;
                }
            }
        }
        match h.delete_value(&key, &p.name) {
            Ok(()) => rep.applied += 1,
            Err(e) => rep.errors.push(format!("{}\\{}: {e}", p.path, p.name)),
        }
    }

    // 4. Suppression de clés, du plus profond au moins profond (feuilles d'abord).
    let mut dels: Vec<&Patch> = mine.iter().filter(|p| p.op == PatchOp::KeyDel).copied().collect();
    dels.sort_by_key(|p| std::cmp::Reverse(p.path.matches('\\').count()));
    for p in dels {
        let ps = parts(&p.path);
        if ps.is_empty() { continue; }
        if h.resolve(&refs(&ps)).is_err() { rep.already += 1; continue; }
        let name = ps.last().unwrap().clone();
        let parent = refs(&ps[..ps.len() - 1]);
        match h.resolve(&parent) {
            Ok(pnk) => match h.delete_subkey(&pnk, &name) {
                Ok(()) => rep.applied += 1,
                Err(e) => rep.errors.push(format!("del clé {}: {e}", p.path)),
            },
            Err(_) => rep.errors.push(format!("parent absent pour {}", p.path)),
        }
    }

    rep
}

/// Pré-scan sans mutation : liste les conflits (état courant ≠ `from` attendu)
/// pour les patches d'une ruche. Un patch déjà à jour n'est pas un conflit.
pub fn scan_conflicts(h: &Hive, patches: &[Patch], hive_name: &str) -> Vec<String> {
    let mut out = Vec::new();
    for p in patches.iter().filter(|p| p.hive == hive_name) {
        let ps = parts(&p.path);
        let key = match h.resolve(&refs(&ps)) {
            Ok(k) => k,
            Err(_) => continue, // clé absente : création/suppression gérée au rejeu
        };
        let cur = current(h, &key, &p.name);
        match p.op {
            PatchOp::ValSet => {
                let to = p.to.as_ref().unwrap();
                if let Some((ct, cd)) = &cur {
                    if *ct == to.0 && cd == &to.1 {
                        continue; // déjà appliqué
                    }
                }
                let ok = match (&p.from, &cur) {
                    (None, None) => true,
                    (Some(f), Some(c)) => f.0 == c.0 && f.1 == c.1,
                    _ => false,
                };
                if !ok {
                    out.push(format!("{}\\{}", p.path, p.name));
                }
            }
            PatchOp::ValDel => {
                if cur.is_none() {
                    continue; // déjà supprimé
                }
                if let (Some(f), Some(c)) = (&p.from, &cur) {
                    if f.0 != c.0 || f.1 != c.1 {
                        out.push(format!("{}\\{}", p.path, p.name));
                    }
                }
            }
            _ => {} // opérations de clé : pas de notion de conflit d'état
        }
    }
    out
}

// ─────────────────────────── Rapports de diff (txt / html / json) ───────────────────────────

impl Patch {
    /// Libellé lisible de la nature du changement.
    pub fn kind_label(&self) -> &'static str {
        match (&self.op, self.from.is_none()) {
            (PatchOp::KeyAdd, _) => "clé ajoutée",
            (PatchOp::KeyDel, _) => "clé supprimée",
            (PatchOp::ValSet, true) => "valeur ajoutée",
            (PatchOp::ValSet, false) => "valeur modifiée",
            (PatchOp::ValDel, _) => "valeur supprimée",
        }
    }
}

fn rep_type(t: u32) -> String {
    match t {
        reg::REG_SZ => "REG_SZ".into(),
        reg::REG_EXPAND_SZ => "REG_EXPAND_SZ".into(),
        reg::REG_BINARY => "REG_BINARY".into(),
        reg::REG_DWORD => "REG_DWORD".into(),
        reg::REG_MULTI_SZ => "REG_MULTI_SZ".into(),
        _ => format!("type 0x{t:x}"),
    }
}
fn rep_hex(d: &[u8]) -> String {
    let mut s = String::with_capacity(d.len() * 3);
    for b in d {
        use std::fmt::Write;
        let _ = write!(s, "{b:02x} ");
    }
    s.trim_end().to_string()
}
fn rep_val(t: u32, d: &[u8]) -> String {
    match t {
        reg::REG_SZ | reg::REG_EXPAND_SZ => utf16le(d).trim_end_matches('\0').to_string(),
        reg::REG_DWORD if d.len() >= 4 => format!("0x{:08x}", u32::from_le_bytes([d[0], d[1], d[2], d[3]])),
        _ if d.is_empty() => "(vide)".into(),
        _ => rep_hex(d),
    }
}
fn hesc(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}
fn jesc(s: &str) -> String {
    let mut o = String::new();
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}

/// Rapport texte brut (comme la sortie console), groupé par ruche.
pub fn report_txt(patches: &[Patch], files: &[FsDiff], a: &str, b: &str) -> String {
    let mut s = format!("diff {a} -> {b}\n{} changement(s) registre, {} fichier(s)\n", patches.len(), files.len());
    let mut cur = String::new();
    for p in patches {
        if p.hive != cur {
            s.push_str(&format!("\n[{}]\n", p.hive));
            cur = p.hive.clone();
        }
        let path = if p.path.is_empty() { "(racine)" } else { &p.path };
        if p.name.is_empty() {
            s.push_str(&format!("  [{}] {path}\n", p.kind_label()));
        } else {
            s.push_str(&format!("  [{}] {path}\\{}\n", p.kind_label(), p.name));
        }
        if let Some((t, d)) = &p.from {
            s.push_str(&format!("      avant: {} = {}\n", rep_type(*t), rep_val(*t, d)));
        }
        if let Some((t, d)) = &p.to {
            s.push_str(&format!("      après: {} = {}\n", rep_type(*t), rep_val(*t, d)));
        }
    }
    if !files.is_empty() {
        s.push_str("\n[FICHIERS]\n");
        for fd in files {
            s.push_str(&format!("  [{}] {} ({})\n", fd.kind_label(), fd.path, fd.note));
        }
    }
    s
}

/// Rapport HTML autonome (CSS inline, lignes colorées par nature).
pub fn report_html(patches: &[Patch], files: &[FsDiff], a: &str, b: &str) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "<!doctype html><html lang=fr><head><meta charset=utf-8><title>regsnap diff</title>\n\
<style>body{{font:14px/1.5 system-ui,sans-serif;margin:2rem;color:#222}}\
h1{{font-size:1.2rem}}h2{{font-size:1rem;margin:1.4rem 0 .3rem;border-bottom:1px solid #ccc}}\
.e{{padding:.15rem .4rem;border-radius:3px;margin:.1rem 0}}\
.add{{background:#e7f6e7}}.del{{background:#fbe9e9}}.chg{{background:#fdf3e0}}\
.p{{font-family:ui-monospace,monospace}}.k{{color:#555;font-size:.85em}}\
.v{{font-family:ui-monospace,monospace;color:#333;white-space:pre-wrap;margin-left:1.5rem}}</style></head><body>\n"
    ));
    s.push_str(&format!(
        "<h1>regsnap — {} → {}</h1><p>{} changement(s) registre · {} fichier(s)</p>\n",
        hesc(a), hesc(b), patches.len(), files.len()
    ));
    let mut cur = String::new();
    for p in patches {
        if p.hive != cur {
            if !cur.is_empty() {
                s.push_str("</div>");
            }
            s.push_str(&format!("<h2>{}</h2><div>", hesc(&p.hive)));
            cur = p.hive.clone();
        }
        let cls = match (&p.op, p.from.is_none()) {
            (PatchOp::KeyAdd, _) | (PatchOp::ValSet, true) => "add",
            (PatchOp::KeyDel, _) | (PatchOp::ValDel, _) => "del",
            (PatchOp::ValSet, false) => "chg",
        };
        let path = if p.path.is_empty() { "(racine)".to_string() } else { hesc(&p.path) };
        let name = if p.name.is_empty() { String::new() } else { format!("\\{}", hesc(&p.name)) };
        s.push_str(&format!(
            "<div class='e {cls}'><span class=k>[{}]</span> <span class=p>{path}{name}</span>",
            p.kind_label()
        ));
        if let Some((t, d)) = &p.from {
            s.push_str(&format!("<div class=v>avant · {} = {}</div>", rep_type(*t), hesc(&rep_val(*t, d))));
        }
        if let Some((t, d)) = &p.to {
            s.push_str(&format!("<div class=v>après · {} = {}</div>", rep_type(*t), hesc(&rep_val(*t, d))));
        }
        s.push_str("</div>");
    }
    if !cur.is_empty() {
        s.push_str("</div>");
    }
    if !files.is_empty() {
        s.push_str("<h2>Fichiers</h2><div>");
        for fd in files {
            let cls = match fd.kind {
                FsKind::Added => "add",
                FsKind::Removed => "del",
                FsKind::Modified => "chg",
            };
            s.push_str(&format!(
                "<div class='e {cls}'><span class=k>[{}]</span> <span class=p>{}</span> <span class=k>{}</span></div>",
                fd.kind_label(), hesc(&fd.path), hesc(&fd.note)
            ));
        }
        s.push_str("</div>");
    }
    s.push_str("</body></html>\n");
    s
}

/// Rapport JSON machine-lisible (données en hex, sans perte).
pub fn report_json(patches: &[Patch], files: &[FsDiff], a: &str, b: &str) -> String {
    let side = |o: &Option<(u32, Vec<u8>)>| -> String {
        match o {
            Some((t, d)) => format!("{{\"type\":{t},\"hex\":\"{}\"}}", rep_hex(d).replace(' ', "")),
            None => "null".into(),
        }
    };
    let date = |ft: i64| fmt_filetime(ft).map_or("null".to_string(), |d| format!("\"{d}\""));
    let mut s = format!("{{\"from\":\"{}\",\"to\":\"{}\",\"count\":{},\"changes\":[\n", jesc(a), jesc(b), patches.len());
    for (i, p) in patches.iter().enumerate() {
        let op = match (&p.op, p.from.is_none()) {
            (PatchOp::KeyAdd, _) => "key_add",
            (PatchOp::KeyDel, _) => "key_del",
            (PatchOp::ValSet, true) => "val_add",
            (PatchOp::ValSet, false) => "val_chg",
            (PatchOp::ValDel, _) => "val_del",
        };
        s.push_str(&format!(
            "  {{\"hive\":\"{}\",\"op\":\"{op}\",\"path\":\"{}\",\"name\":\"{}\",\"key_date_from\":{},\"key_date_to\":{},\"from\":{},\"to\":{}}}{}\n",
            jesc(&p.hive), jesc(&p.path), jesc(&p.name), date(p.key_dates.0), date(p.key_dates.1), side(&p.from), side(&p.to),
            if i + 1 < patches.len() { "," } else { "" }
        ));
    }
    s.push_str("],\n\"files\":[\n");
    for (i, fd) in files.iter().enumerate() {
        let op = match fd.kind {
            FsKind::Added => "added",
            FsKind::Removed => "removed",
            FsKind::Modified => "modified",
        };
        s.push_str(&format!(
            "  {{\"op\":\"{op}\",\"path\":\"{}\",\"note\":\"{}\"}}{}\n",
            jesc(&fd.path), jesc(&fd.note),
            if i + 1 < files.len() { "," } else { "" }
        ));
    }
    s.push_str("]}\n");
    s
}

// ─────────────────────────── Scan du système de fichiers ───────────────────────────

fn walk_fs(
    base: &Path,
    dir: &Path,
    excludes: &std::collections::HashSet<String>,
    skip: &std::collections::HashSet<PathBuf>,
    hash: bool,
    f: &mut dyn FnMut(String, i64, i64, Option<String>) -> rusqlite::Result<()>,
) -> R<()> {
    let rd = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(_) => return Ok(()),
    };
    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if excludes.contains(&name) {
            continue;
        }
        let ft = match entry.file_type() {
            Ok(t) => t,
            Err(_) => continue,
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        if ft.is_dir() {
            if skip.contains(&path) {
                continue;
            }
            walk_fs(base, &path, excludes, skip, hash, f)?;
        } else if ft.is_file() {
            let md = match entry.metadata() {
                Ok(m) => m,
                Err(_) => continue,
            };
            let size = md.len() as i64;
            let mtime = md
                .modified()
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0);
            let h = if hash { hive::paged::read(&path).ok().map(|b| sha256_hex(&b)) } else { None };
            let rel = path.strip_prefix(base).unwrap_or(&path).to_string_lossy().replace('/', "\\");
            f(rel, size, mtime, h).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

impl Store {
    /// Scanne des racines (sous `base`) et rattache la liste de fichiers au snapshot.
    /// Métadonnées seules par défaut ; `hash=true` lit le contenu (lent).
    pub fn ingest_fs(
        &mut self,
        snapshot_id: i64,
        base: &Path,
        roots: &[PathBuf],
        excludes: &[String],
        skip_dirs: &[PathBuf],
        hash: bool,
        progress: &mut dyn FnMut(usize),
    ) -> R<usize> {
        let exset: std::collections::HashSet<String> =
            excludes.iter().map(|s| s.to_lowercase()).collect();
        let skip: std::collections::HashSet<PathBuf> = skip_dirs.iter().cloned().collect();
        let tx = self.conn.transaction()?;
        let mut count = 0usize;
        {
            // périmètre : on mémorise les racines scannées (relatives à base)
            let mut insr = tx.prepare("INSERT INTO scan_roots(snapshot_id,root) VALUES(?,?)")?;
            for root in roots {
                let rel = root.strip_prefix(base).unwrap_or(root).to_string_lossy().replace('/', "\\");
                insr.execute(params![snapshot_id, rel])?;
            }
            let mut ins = tx.prepare("INSERT OR IGNORE INTO files(snapshot_id,path_id,size,mtime,hash) VALUES(?,?,?,?,?)")?;
            let mut int = Interner::new();
            for root in roots {
                walk_fs(base, root, &exset, &skip, hash, &mut |rel, size, mtime, h| {
                    let pid = int.s(&tx, &rel)?;
                    ins.execute(params![snapshot_id, pid, size, mtime, h.as_deref().map(unhex)])?;
                    count += 1;
                    if count % 2000 == 0 {
                        progress(count);
                    }
                    Ok(())
                })?;
            }
        }
        tx.commit()?;
        Ok(count)
    }

    fn scan_roots_of(&self, snap: i64) -> R<Vec<String>> {
        let mut st = self.conn.prepare("SELECT root FROM scan_roots WHERE snapshot_id=? ORDER BY root")?;
        let v = st.query_map(params![snap], |r| r.get::<_, String>(0))?.collect::<Result<_, _>>()?;
        Ok(v)
    }

    fn files_of(&self, snap: i64) -> R<std::collections::BTreeMap<String, (i64, i64, Option<String>)>> {
        let mut st = self.conn.prepare(
            "SELECT p.s, f.size, f.mtime, f.hash FROM files f JOIN strs p ON p.id=f.path_id WHERE f.snapshot_id=?",
        )?;
        let mut m = std::collections::BTreeMap::new();
        let rows = st.query_map(params![snap], |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, i64>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<Vec<u8>>>(3)?.map(|h| hexs(&h)),
            ))
        })?;
        for row in rows {
            let (p, s, mt, h) = row?;
            m.insert(p, (s, mt, h));
        }
        Ok(m)
    }
}

/// Diff des fichiers entre deux snapshots (bases éventuellement distinctes).
/// Limité à l'intersection des périmètres scannés, pour ne pas compter comme
/// « ajoutés » des fichiers qu'une seule des deux captures a balayés.
pub fn fs_changeset(a: &Store, sa: i64, b: &Store, sb: i64) -> R<Vec<FsDiff>> {
    let fa = a.files_of(sa)?;
    let fb = b.files_of(sb)?;
    let ra = a.scan_roots_of(sa)?;
    let rb = b.scan_roots_of(sb)?;
    // périmètre comparé : racines communes + celles d'un profil apparu ou disparu
    // (rien n'existait de l'autre côté : ses fichiers sont de vrais ajouts / suppressions)
    let pc = profile_changes(a, sa, b, sb)?;
    let mut common: Vec<String> = ra.iter().filter(|r| rb.contains(r)).cloned().collect();
    common.extend(ra.iter().chain(rb.iter()).filter(|r| pc.owns_root(r) && !common.contains(r)).cloned().collect::<Vec<_>>());
    let restrict = !ra.is_empty() && !rb.is_empty();
    let under = |p: &str| {
        !restrict || common.iter().any(|r| p.starts_with(&format!("{r}\\")))
    };
    let mut out = Vec::new();
    for (p, (s, mt, h)) in &fb {
        if !under(p) {
            continue;
        }
        match fa.get(p) {
            None => out.push(FsDiff {
                kind: FsKind::Added, path: p.clone(), note: format!("{s} o"), a: None, b: Some((*s, *mt)),
            }),
            Some((s0, mt0, h0)) => {
                let changed = match (h0, h) {
                    (Some(x), Some(y)) => x != y,
                    _ => s0 != s || mt0 != mt,
                };
                if changed {
                    out.push(FsDiff {
                        kind: FsKind::Modified, path: p.clone(), note: format!("{s0}→{s} o"),
                        a: Some((*s0, *mt0)), b: Some((*s, *mt)),
                    });
                }
            }
        }
    }
    for (p, (s, mt, _)) in &fa {
        if under(p) && !fb.contains_key(p) {
            out.push(FsDiff {
                kind: FsKind::Removed, path: p.clone(), note: format!("{s} o"), a: Some((*s, *mt)), b: None,
            });
        }
    }
    out.sort_by(|x, y| x.path.cmp(&y.path));
    Ok(out)
}

/// Avertissement si les deux captures n'ont pas scanné le même périmètre.
pub fn fs_perimeter_warn(a: &Store, sa: i64, b: &Store, sb: i64) -> R<Option<String>> {
    let ra = a.scan_roots_of(sa)?;
    let rb = b.scan_roots_of(sb)?;
    if (ra.is_empty() && rb.is_empty()) || ra == rb {
        return Ok(None);
    }
    let pc = profile_changes(a, sa, b, sb)?;
    let only_a: Vec<_> = ra.iter().filter(|r| !rb.contains(r) && !pc.owns_root(r)).cloned().collect();
    let only_b: Vec<_> = rb.iter().filter(|r| !ra.contains(r) && !pc.owns_root(r)).cloned().collect();
    if only_a.is_empty() && only_b.is_empty() {
        return Ok(None);
    }
    Ok(Some(format!(
        "périmètres différents — diff fichiers limité à l'intersection (seulement A: {:?} ; seulement B: {:?})",
        only_a, only_b
    )))
}

impl FsDiff {
    pub fn kind_label(&self) -> &'static str {
        match self.kind {
            FsKind::Added => "fichier ajouté",
            FsKind::Removed => "fichier supprimé",
            FsKind::Modified => "fichier modifié",
        }
    }
}
