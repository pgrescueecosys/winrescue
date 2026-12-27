//! Réglages partagés par `regsnap` (ligne de commande) et `regsnap-gui` : fichier
//! `regsnap.conf` (clé=valeur), cherché à côté de l'exécutable (version portable) puis
//! dans le dossier de config de l'OS (%APPDATA%\regsnap, ~/.config/regsnap).
//! Un programme installé dans un dossier système n'est jamais « portable », même
//! lancé par root : sinon `sudo regsnap` rangerait réglages et captures dans /usr/bin.

use std::path::{Path, PathBuf};

pub struct Conf {
    /// Dossier des captures (`None` = à côté du .conf, sinon le dossier courant).
    pub db_folder: Option<PathBuf>,
    /// Sous-dossier par machine.
    pub per_machine: bool,
    /// Une base par machine où les captures s'empilent (sinon un fichier par capture).
    pub accumulate: bool,
    /// Séparer aussi par disque : utile pour des PC clonés, qui portent le même nom.
    pub per_disk: bool,
    /// Sans mots de passe ni traces personnelles (voir `share`).
    pub share: bool,
    /// … mais en gardant ceci.
    pub keep: crate::share::Keep,
    /// Fichier .conf lu, ou celui où les réglages seront écrits.
    pub path: Option<PathBuf>,
    // options de l'interface (ignorées par la ligne de commande, qui a ses propres options)
    pub scan_files: bool,
    pub scan_appdata: bool,
    pub exclude_noise: bool,
    pub news_only: bool,
    /// Threads de hachage (0 = auto).
    pub threads: usize,
}

impl Default for Conf {
    fn default() -> Self {
        Conf {
            db_folder: None,
            per_machine: false,
            accumulate: true,
            per_disk: false,
            share: true,
            keep: Default::default(),
            path: None,
            scan_files: true,
            scan_appdata: true,
            exclude_noise: true,
            news_only: true,
            threads: 0,
        }
    }
}

/// Dossier de config standard de l'OS.
pub fn os_config_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|a| PathBuf::from(a).join("regsnap"))
    }
    #[cfg(not(windows))]
    {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
            .map(|c| c.join("regsnap"))
    }
}

/// `dir` est-il un dossier d'installation de l'OS ? On le demande au chemin, pas aux
/// droits d'écriture : root (ou un administrateur) peut écrire partout.
fn is_system_dir(dir: &Path) -> bool {
    #[cfg(windows)]
    {
        let low = |p: &Path| PathBuf::from(p.to_string_lossy().trim_start_matches(r"\\?\").to_lowercase());
        let dir = low(dir);
        ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432", "SystemRoot"]
            .iter()
            .filter_map(std::env::var_os)
            .any(|r| dir.starts_with(low(Path::new(&r))))
    }
    #[cfg(not(windows))]
    {
        ["/usr", "/bin", "/sbin", "/lib", "/opt", "/snap", "/nix", "/Applications"].iter().any(|r| dir.starts_with(r))
    }
}

/// Emplacements candidats, par ordre de préférence : à côté de l'exécutable
/// (portable / live), puis le dossier de config de l'OS (version installée).
fn candidates() -> Vec<PathBuf> {
    let mut v = Vec::new();
    // liens résolus : /bin/regsnap ou un lien dans ~/bin désignent le vrai dossier
    let exe = std::env::current_exe().ok().map(|e| e.canonicalize().unwrap_or(e));
    if let Some(d) = exe.as_deref().and_then(Path::parent).filter(|d| !is_system_dir(d)) {
        v.push(d.join("regsnap.conf"));
    }
    if let Some(d) = os_config_dir() {
        v.push(d.join("regsnap.conf"));
    }
    v
}

fn dir_writable(dir: &Path) -> bool {
    // `create_new` : ne suit pas un lien et n'écrase rien (dossier partagé, lancé en root)
    let probe = dir.join(format!(".regsnap_wtest{}", std::process::id()));
    let ok = std::fs::OpenOptions::new().write(true).create_new(true).open(&probe).is_ok();
    if ok {
        let _ = std::fs::remove_file(&probe);
    }
    ok
}

/// Nom de machine utilisable dans un nom de fichier.
pub fn safe_name(m: &str) -> String {
    m.chars().map(|c| if c.is_ascii_alphanumeric() || "._-".contains(c) { c } else { '_' }).collect()
}

impl Conf {
    /// Premier .conf existant ; sinon cible d'écriture = premier emplacement inscriptible.
    pub fn load() -> Conf {
        let cands = candidates();
        for c in &cands {
            if let Ok(txt) = std::fs::read_to_string(c) {
                let mut conf = Conf { path: Some(c.clone()), ..Conf::default() };
                for line in txt.lines() {
                    let (k, v) = line.split_once('=').unwrap_or((line, ""));
                    let (v, on) = (v.trim(), v.trim() != "0");
                    match k.trim() {
                        "db" if !v.is_empty() => conf.db_folder = Some(PathBuf::from(v)),
                        "per_machine" => conf.per_machine = v == "1",
                        "accumulate" => conf.accumulate = on,
                        "per_disk" => conf.per_disk = v == "1",
                        "share" => conf.share = on,
                        "keep_sites" => conf.keep.sites = v == "1",
                        "keep_recent" => conf.keep.recent = v == "1",
                        "scan_files" => conf.scan_files = on,
                        "scan_appdata" => conf.scan_appdata = on,
                        "exclude_noise" => conf.exclude_noise = on,
                        "news_only" => conf.news_only = on,
                        "threads" => conf.threads = v.parse().unwrap_or(0),
                        _ => {}
                    }
                }
                return conf;
            }
        }
        let path = cands.into_iter().find(|c| {
            c.parent().is_some_and(|d| std::fs::create_dir_all(d).is_ok() && dir_writable(d))
        });
        Conf { path, ..Conf::default() }
    }

    pub fn save(&self) -> bool {
        let Some(p) = &self.path else { return false };
        if let Some(d) = p.parent() {
            let _ = std::fs::create_dir_all(d);
        }
        let db = self.db_folder.as_ref().map(|d| d.display().to_string()).unwrap_or_default();
        let b = |x: bool| if x { 1 } else { 0 };
        std::fs::write(
            p,
            format!(
                "db={db}\nper_machine={}\naccumulate={}\nper_disk={}\nshare={}\nkeep_sites={}\nkeep_recent={}\nscan_files={}\nscan_appdata={}\nexclude_noise={}\nnews_only={}\nthreads={}\n",
                b(self.per_machine),
                b(self.accumulate),
                b(self.per_disk),
                b(self.share),
                b(self.keep.sites),
                b(self.keep.recent),
                b(self.scan_files),
                b(self.scan_appdata),
                b(self.exclude_noise),
                b(self.news_only),
                self.threads
            ),
        )
        .is_ok()
    }

    /// Dossier effectif des captures : réglage, sinon à côté du .conf, sinon le dossier courant.
    pub fn folder(&self) -> PathBuf {
        self.db_folder
            .clone()
            .or_else(|| self.path.as_ref().and_then(|p| p.parent().map(Path::to_path_buf)))
            .unwrap_or_else(|| PathBuf::from("."))
    }

    /// Base où ranger une capture de `machine` : `<dossier>[/<machine>]/<machine>.db`,
    /// ou `<machine>.<horodatage>.db` si l'accumulation est désactivée (ou `separate`).
    /// Avec `per_disk`, le numéro de série du disque s'ajoute au nom, s'il est connu.
    pub fn db_for(&self, machine: &str, separate: bool, disk: Option<&hive::diskid::DiskId>) -> PathBuf {
        let mut m = safe_name(machine);
        let mut dir = self.folder();
        if self.per_machine {
            dir = dir.join(&m);
        }
        if let Some(d) = disk.filter(|_| self.per_disk) {
            m = format!("{m}.{}", safe_name(d.serial()));
        }
        let _ = std::fs::create_dir_all(&dir);
        if self.accumulate && !separate {
            dir.join(format!("{m}.db"))
        } else {
            dir.join(format!("{m}.{}.db", crate::stamp_now()))
        }
    }
}

#[cfg(all(test, not(windows)))]
mod tests {
    use super::*;

    #[test]
    fn dossiers_systeme() {
        for d in ["/usr/bin", "/usr/local/bin", "/bin", "/opt/regsnap"] {
            assert!(is_system_dir(Path::new(d)), "{d}");
        }
        for d in ["/home/lubu/outils", "/media/lubu/CLE/usr/bin", "/usrdata", "/tmp"] {
            assert!(!is_system_dir(Path::new(d)), "{d}");
        }
    }

    #[test]
    fn base_par_disque() {
        let d = hive::diskid::DiskId { name: "VBOX_HARDDISK_VB1c2d3e4f-5a6b".into() };
        let mut c = Conf { db_folder: Some(std::env::temp_dir()), ..Conf::default() };
        let name = |c: &Conf, d| c.db_for("PC-SALON", false, d).file_name().unwrap().to_string_lossy().into_owned();
        assert!(!c.per_disk, "décoché par défaut");
        assert!(c.share, "coché par défaut");
        assert_eq!(name(&c, Some(&d)), "PC-SALON.db");
        c.per_disk = true;
        assert_eq!(name(&c, Some(&d)), "PC-SALON.VB1c2d3e4f-5a6b.db");
        assert_eq!(name(&c, None), "PC-SALON.db");
    }

    #[cfg(unix)]
    #[test]
    fn sonde_sans_ecraser() {
        let d = std::env::temp_dir().join(format!("regsnap-sonde-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("cible"), b"contenu").unwrap();
        std::os::unix::fs::symlink(d.join("cible"), d.join(format!(".regsnap_wtest{}", std::process::id()))).unwrap();
        assert!(!dir_writable(&d));
        assert_eq!(std::fs::read(d.join("cible")).unwrap(), b"contenu");
        let _ = std::fs::remove_dir_all(&d);
    }
}
