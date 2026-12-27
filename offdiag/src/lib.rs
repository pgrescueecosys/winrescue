//! offdiag — diagnostic hors ligne d'un Windows à l'arrêt.
//!
//! Énumère tout ce qui démarre ou s'accroche au système, à partir des ruches
//! (SOFTWARE, SYSTEM, NTUSER.DAT de chaque profil) et de quelques fichiers
//! (dossiers Démarrage, tâches planifiées, hosts). Rien n'est modifié ici ; chaque
//! ligne dit seulement comment la retirer (`Item::fix`), et `fix` s'en charge sur demande.
//!
//! Catégories, numérotées pour le rapport :
//! 01 Démarrage · 02 Services · 03 Pilotes · 04 Tâches planifiées ·
//! 05 Accroches système · 06 Réseau

mod browsers;
pub mod browsing;
mod dns;
pub mod capture;
mod files;
pub mod progress;
pub mod since;
mod wmi;
pub mod alert;
pub mod disk;
pub mod fix;
pub mod standard;

use alert::{Alert, Level, overall};
use fix::{Fix, Step, del, del_key, drop_entry, set_dword, set_sz};
use hive::reg::{REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ};
use hive::startup::{Entry, Place, Startup, command_target, locate};
use hive::{Hive, Value, utf16le};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Hash, Default)]
pub enum Cat {
    #[default]
    Startup,
    Services,
    Drivers,
    Tasks,
    Hijacks,
    Network,
    Hives,
    Browsers,
    Files,
}

pub const CATS: [Cat; 9] = [Cat::Startup, Cat::Services, Cat::Drivers, Cat::Tasks, Cat::Hijacks, Cat::Network, Cat::Hives, Cat::Browsers, Cat::Files];

impl Cat {
    pub fn code(self) -> &'static str {
        match self {
            Cat::Startup => "01",
            Cat::Services => "02",
            Cat::Drivers => "03",
            Cat::Tasks => "04",
            Cat::Hijacks => "05",
            Cat::Network => "06",
            Cat::Hives => "07",
            Cat::Browsers => "08",
            Cat::Files => "09",
        }
    }
    pub fn title(self) -> &'static str {
        match self {
            Cat::Startup => "Démarrage",
            Cat::Services => "Services",
            Cat::Drivers => "Pilotes",
            Cat::Tasks => "Tâches planifiées",
            Cat::Hijacks => "Accroches système",
            Cat::Network => "Réseau",
            Cat::Hives => "Ruches à réparer",
            Cat::Browsers => "Navigateurs",
            Cat::Files => "Fichiers suspects",
        }
    }
    pub fn legend(self) -> &'static str {
        match self {
            Cat::Startup => "clés Run/RunOnce/Policies (machine et utilisateurs), dossiers Démarrage, Winlogon, Active Setup",
            Cat::Services => "services lancés au démarrage, et tout service dont l'exécutable est hors de Windows",
            Cat::Drivers => "pilotes chargés au démarrage, et tout pilote hors de Windows",
            Cat::Tasks => "tâches de Windows\\System32\\Tasks, et tâches inscrites au registre sans fichier",
            Cat::Hijacks => "IFEO, AppInit, BootExecute, LSA, exclusions de Defender, abonnements WMI, moniteurs d'impression, SSODL, Load/Run",
            Cat::Network => "fichier hosts, DNS imposés, proxy, pare-feu coupé ou ouvert à un programme, Winsock",
            Cat::Files => "programmes qui détonnent dans AppData, ProgramData, Public et les dossiers temporaires",
            Cat::Browsers => "extensions, moteur de recherche, pages d'accueil, réglages imposés, raccourcis modifiés, notifications",
            Cat::Hives => "fichiers du registre laissés ouverts par une coupure, que Windows peut refuser de charger",
        }
    }
}

/// Une ligne du rapport.
#[derive(Clone, Debug, Default)]
pub struct Item {
    pub cat: Cat,
    /// Où c'est inscrit : « HKLM Run », « SYSTEM\Services\Foo », chemin de tâche…
    pub location: String,
    pub name: String,
    /// Commande ou donnée telle qu'écrite.
    pub command: String,
    /// Fichier visé (chemin Windows) et sa présence sur le disque (`None` = invérifiable).
    pub target: Option<String>,
    pub target_ok: Option<bool>,
    /// État lisible : « auto », « désactivé », « activée »…
    pub state: String,
    /// Détails complémentaires (nom affiché, auteur, description…).
    pub details: Vec<(String, String)>,
    /// Raisons d'y regarder de plus près, les plus graves d'abord.
    pub alerts: Vec<Alert>,
    /// Composant Windows standard, sans rien à signaler (masqué par défaut).
    pub standard: bool,
    /// Vérifié et resté d'origine : montré à part, pour rassurer plutôt que pour corriger.
    pub unchanged: bool,
    /// Comment retirer cette ligne, ou pourquoi on ne le propose pas.
    pub fix: Fix,
    /// Fichier ou dossier (sans « C:\\ ») dont la présence dans une capture montre que la ligne
    /// y était déjà, quand le registre ne le dit pas.
    pub trace: Option<String>,
    /// Par rapport à une capture d'avant, si on l'a demandé.
    pub since: since::Since,
}

/// Le Windows examiné : ruches ouvertes et racine du volume.
pub struct Machine {
    pub st: Startup,
    pub system: Option<Hive>,
    /// Jeu de contrôle courant (« ControlSet001 »).
    pub ccs: String,
    /// Examen d'une capture regsnap et non d'un disque.
    pub capture: Option<capture::Capture>,
}

/// Résultat de l'examen.
pub struct Report {
    pub windows: String,
    /// Nom du PC (vide si inconnu).
    pub computer: String,
    /// Disque examiné : distingue deux clones, de même nom.
    pub disk: Option<DiskId>,
    pub source: String,
    pub items: Vec<Item>,
    /// Ce qui n'a pas pu être examiné, et pourquoi.
    pub gaps: Vec<String>,
    /// Comparaison à une capture d'avant.
    pub past: Option<since::Past>,
}

pub use disk::Disk;
pub use hive::diskid::{self, DiskId};
pub use hive::mount;

// ───────────────────────── aides registre ─────────────────────────

fn vals(h: &Hive, path: &[&str]) -> Vec<Value> {
    h.resolve(path).and_then(|nk| h.values(&nk)).unwrap_or_default()
}

fn find<'a>(v: &'a [Value], name: &str) -> Option<&'a Value> {
    v.iter().find(|x| x.name.eq_ignore_ascii_case(name))
}

fn sz(v: &Value) -> String {
    utf16le(&v.data).trim_end_matches('\0').to_string()
}

fn dword(v: &Value) -> Option<u32> {
    (v.vtype == REG_DWORD && v.data.len() >= 4).then(|| u32::from_le_bytes([v.data[0], v.data[1], v.data[2], v.data[3]]))
}

fn multi(v: &Value) -> Vec<String> {
    utf16le(&v.data).split('\0').filter(|s| !s.is_empty()).map(String::from).collect()
}

fn text(v: &Value) -> String {
    match v.vtype {
        REG_SZ | REG_EXPAND_SZ => sz(v),
        REG_MULTI_SZ => multi(v).join(" | "),
        _ => match dword(v) {
            Some(d) => format!("0x{d:x}"),
            None => String::new(),
        },
    }
}

fn subkeys(h: &Hive, path: &[&str]) -> Vec<String> {
    h.resolve(path).and_then(|nk| h.subkeys(&nk)).map(|v| v.into_iter().map(|(n, _)| n).collect()).unwrap_or_default()
}

/// Fichier d'un dossier, nom sans tenir compte de la casse.
pub(crate) fn child_ci(dir: &Path, name: &str) -> Option<PathBuf> {
    progress::at(dir);
    std::fs::read_dir(dir)
        .ok()?
        .flatten()
        .map(|e| e.path())
        .find(|p| p.file_name().is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(name)))
}

pub(crate) fn descend_ci(base: &Path, parts: &[&str]) -> Option<PathBuf> {
    let mut p = base.to_path_buf();
    for part in parts {
        p = child_ci(&p, part)?;
    }
    Some(p)
}

/// Chemin d'image (services, pilotes) ramené à un chemin Windows classique.
pub fn normalize_image(s: &str) -> String {
    let t = s.trim();
    let t = t.strip_prefix("\\??\\").unwrap_or(t);
    let low = t.to_ascii_lowercase();
    if low.starts_with("\\systemroot\\") {
        format!("C:\\Windows\\{}", &t[12..])
    } else if low.starts_with("system32\\") || low.starts_with("syswow64\\") {
        format!("C:\\Windows\\{t}")
    } else {
        t.to_string()
    }
}

impl Machine {
    /// Ouvre le Windows à partir de n'importe quel dossier qui y mène, ou une capture regsnap.
    pub fn open(p: &Path) -> Result<Machine, String> {
        if capture::is_db(p) {
            return Machine::open_capture(p, None);
        }
        progress::stage("ruches du registre");
        let st = Startup::open(p)?;
        let system = child_ci(&st.config, "SYSTEM").and_then(|f| Hive::load(&f).ok());
        Ok(Machine::assemble(st, system, None))
    }

    fn assemble(st: Startup, system: Option<Hive>, capture: Option<capture::Capture>) -> Machine {
        let ccs = system
            .as_ref()
            .and_then(|h| find(&vals(h, &["Select"]), "Current").and_then(dword))
            .map(|n| format!("ControlSet{n:03}"))
            .unwrap_or_else(|| "ControlSet001".into());
        Machine { st, system, ccs, capture }
    }

    fn computer(&self) -> String {
        let Some(h) = &self.system else { return String::new() };
        let v = vals(h, &[&self.ccs, "Control", "ComputerName", "ComputerName"]);
        find(&v, "ComputerName").map(sz).unwrap_or_default()
    }

    /// Ce qu'il faut pour retrouver les fichiers visés une fois les ruches refermées.
    pub fn disk(&self) -> Disk {
        let profiles = self.st.slots.iter().skip(1).filter(|s| !s.template);
        Disk {
            vol: self.st.vol.clone(),
            profiles: profiles.filter_map(|s| Some((s.label.clone(), s.profile.clone()?))).collect(),
        }
    }

    fn software(&self) -> &Hive {
        &self.st.slots[0].hive
    }

    /// Nom de ruche utilisé par les corrections.
    fn hive_id(&self, slot: usize) -> String {
        if slot == 0 { "SOFTWARE".into() } else { format!("NTUSER:{}", self.st.slots[slot].label) }
    }

    /// Le fichier visé existe-t-il ? (`None` : invérifiable)
    fn check(&self, win_path: &str, profile: Option<&Path>) -> Option<bool> {
        if let Some(c) = &self.capture {
            return c.check(win_path, profile.and_then(Path::file_name).map(|n| n.to_string_lossy()).as_deref());
        }
        let vol = self.st.vol.as_ref()?;
        locate(vol, win_path, profile).map(|r| r.is_some())
    }

    fn target_of(&self, cmd: &str, profile: Option<&Path>) -> (Option<String>, Option<bool>) {
        // une cible doit ressembler à un fichier (« U », « /UserInstall »… n'en sont pas)
        let t = command_target(&normalize_image(cmd))
            .filter(|t| !t.starts_with('/') && !t.starts_with('{'))
            // un simple mot (« aitagent ») n'est une cible que si le programme existe
            .filter(|t| t.contains('\\') || t.contains('.') || self.check(t, profile) == Some(true));
        let ok = t.as_deref().and_then(|t| self.check(t, profile));
        (t, ok)
    }

    /// Profil correspondant à un compte (SID ou nom), d'après les ruches utilisateur.
    fn profile_of_account(&self, account: &str) -> Option<&Path> {
        let a = account.trim();
        self.st
            .slots
            .iter()
            .skip(1)
            .find(|s| !s.template && (s.sid.as_deref() == Some(a) || s.label.eq_ignore_ascii_case(a.rsplit('\\').next().unwrap_or(a))))
            .and_then(|s| s.profile.as_deref())
    }

    /// DLL d'un CLSID (InprocServer32, sinon LocalServer32).
    fn clsid_server(&self, clsid: &str) -> Option<String> {
        // certaines tâches écrivent le GUID sans accolades
        let clsid = &if clsid.starts_with('{') { clsid.to_string() } else { format!("{{{clsid}}}") };
        let h = self.software();
        for root in [&["Classes", "CLSID"][..], &["WOW6432Node", "Classes", "CLSID"]] {
            for srv in ["InprocServer32", "LocalServer32"] {
                let mut p: Vec<&str> = root.to_vec();
                p.push(clsid);
                p.push(srv);
                if let Some(v) = find(&vals(h, &p), "(default)") {
                    let s = sz(v);
                    if !s.is_empty() {
                        return Some(s);
                    }
                }
            }
        }
        None
    }
}

// ───────────────────────── énumérateurs ─────────────────────────

fn startup_fix(m: &Machine, e: &Entry) -> Fix {
    let h = m.hive_id(e.slot);
    let mut steps: Vec<Step> = m.st.values_of(e).iter().map(|(k, n)| del(&h, k, n)).collect();
    match &e.place {
        Place::MsConfig { .. } => Fix::no("déjà mis de côté par msconfig"),
        // sans Shell ni Userinit au niveau machine, plus d'ouverture de session
        Place::Winlogon if e.slot == 0 => {
            let d = if e.name.eq_ignore_ascii_case("Shell") { "explorer.exe" } else { "C:\\Windows\\system32\\userinit.exe," };
            let Some((k, n)) = m.st.values_of(e).into_iter().next() else { return Fix::default() };
            Fix::new(&format!("remettre la valeur de Windows : {d}"), vec![set_sz(&h, &k, &n, d)])
        }
        Place::Folder { file, .. } => {
            steps.push(Step::Quarantine(file.clone()));
            Fix::new("sortir ce fichier du dossier Démarrage (quarantaine)", steps)
        }
        _ => Fix::new("supprimer du démarrage", steps),
    }
}

/// Dossiers Démarrage d'une capture : on sait ce qui s'y trouve, pas ce que ça lance.
fn captured_startup(m: &Machine, out: &mut Vec<Item>) {
    let Some(c) = &m.capture else { return };
    const DIR: &str = "\\microsoft\\windows\\start menu\\programs\\startup\\";
    for n in &c.names {
        let low = n.to_lowercase();
        let Some(at) = low.find(DIR).filter(|_| low.is_char_boundary(0) && low.len() == n.len()) else { continue };
        let name = &n[at + DIR.len()..];
        if name.contains('\\') || name.eq_ignore_ascii_case("desktop.ini") {
            continue;
        }
        let location = match n.split('\\').collect::<Vec<_>>()[..] {
            [u, who, ..] if u.eq_ignore_ascii_case("users") => format!("{who} Démarrage"),
            _ => "Démarrage (commun)".into(),
        };
        let win = format!("C:\\{n}");
        let link = low.ends_with(".lnk");
        if link && c.text(n).is_some() {
            continue; // lu avec les autres entrées du démarrage
        }
        out.push(Item {
            cat: Cat::Startup,
            location,
            name: name.into(),
            command: if link { "(raccourci : cible absente de la capture)".into() } else { win.clone() },
            target_ok: (!link).then_some(true),
            target: (!link).then(|| win.clone()),
            state: "présent".into(),
            fix: if link { Fix::no("à examiner sur le PC : la capture n'a pas le contenu du raccourci") } else { Fix::new("sortir ce fichier du dossier Démarrage (quarantaine)", vec![Step::Quarantine(win.into())]) },
            ..Default::default()
        });
    }
}

fn startup_items(m: &Machine, out: &mut Vec<Item>) {
    for e in m.st.scan() {
        let mut state = if e.enabled { "actif".to_string() } else { "désactivé".to_string() };
        if !e.how().is_empty() {
            state = e.how().to_string();
            if let Some(d) = e.since {
                // « désactivé le 2026-12-21 via StartupApproved… »
                state = state.replacen("désactivé", &format!("désactivé le {}", &disk::fmt_unix(d)[..10]), 1);
            }
        }
        // programme posé tel quel dans le dossier (sans raccourci) : son vrai chemin permet
        // de le juger comme les autres
        let direct = match (&e.place, &e.target, &m.st.vol) {
            (Place::Folder { file, .. }, None, Some(v)) => file.strip_prefix(v).ok().map(|r| {
                let parts: Vec<_> = r.components().map(|c| c.as_os_str().to_string_lossy().into_owned()).collect();
                format!("C:\\{}", parts.join("\\"))
            }),
            _ => None,
        };
        if let Some(d) = direct {
            out.push(Item {
                cat: Cat::Startup,
                location: e.location.clone(),
                name: e.name.clone(),
                command: d.clone(),
                target: Some(d),
                target_ok: Some(true),
                state,
                fix: startup_fix(m, &e),
                ..Default::default()
            });
            continue;
        }
        out.push(Item {
            cat: Cat::Startup,
            location: e.location.clone(),
            name: e.name.clone(),
            command: if e.command.is_empty() { "(raccourci illisible)".into() } else { e.command.clone() },
            target: e.target.clone().filter(|t| !t.is_empty()),
            target_ok: match (&m.capture, &e.target) {
                (Some(_), Some(t)) if !t.is_empty() => m.check(t, m.st.slots[e.slot].profile.as_deref()),
                _ => e.target_ok.filter(|_| e.target.as_deref() != Some("")),
            },
            state,
            details: Vec::new(),
            fix: startup_fix(m, &e),
            ..Default::default()
        });
    }
}

fn start_label(start: Option<u32>, delayed: bool) -> &'static str {
    match start {
        Some(0) => "démarrage (boot)",
        Some(1) => "système",
        Some(2) if delayed => "auto (différé)",
        Some(2) => "auto",
        Some(3) => "manuel",
        Some(4) => "désactivé",
        _ => "?",
    }
}

fn services_items(m: &Machine, out: &mut Vec<Item>, gaps: &mut Vec<String>) {
    let Some(sys) = &m.system else {
        gaps.push("ruche SYSTEM absente : services et pilotes non examinés".into());
        return;
    };
    let base = [m.ccs.as_str(), "Services"];
    let filters = device_filters(m, sys);
    for name in subkeys(sys, &base) {
        let p = [m.ccs.as_str(), "Services", name.as_str()];
        let v = vals(sys, &p);
        let ty = find(&v, "Type").and_then(dword).unwrap_or(0);
        let start = find(&v, "Start").and_then(dword);
        let image = find(&v, "ImagePath").map(sz).unwrap_or_default();
        let is_driver = ty & 0x0B != 0;
        let is_service = ty & 0x30 != 0;
        if !is_driver && !is_service {
            continue;
        }
        // ServiceDll (svchost) : dans Parameters ou directement dans la clé
        let pparams = [m.ccs.as_str(), "Services", name.as_str(), "Parameters"];
        let dll = find(&vals(sys, &pparams), "ServiceDll").or_else(|| find(&v, "ServiceDll")).map(sz);
        let real = dll.clone().unwrap_or_else(|| image.clone());
        let (target, target_ok) = if real.is_empty() {
            // pilote sans ImagePath : System32\drivers\<nom>.sys par convention
            if is_driver {
                let t = format!("C:\\Windows\\System32\\drivers\\{name}.sys");
                let ok = m.check(&t, None);
                (Some(t), ok)
            } else {
                (None, None)
            }
        } else {
            m.target_of(&real, None)
        };
        let outside = target.as_deref().is_some_and(|t| {
            let l = t.to_ascii_lowercase();
            !(l.starts_with("c:\\windows\\") || l.starts_with("%systemroot%") || l.starts_with("%windir%") || !l.contains('\\'))
        });
        let autostart = matches!(start, Some(0..=2));
        if !autostart && !outside {
            continue;
        }
        let delayed = find(&v, "DelayedAutostart").and_then(dword) == Some(1);
        let mut details = Vec::new();
        for (k, label) in [("DisplayName", "nom affiché"), ("Description", "description"), ("ObjectName", "compte")] {
            if let Some(x) = find(&v, k) {
                let t = sz(x);
                if !t.is_empty() {
                    details.push((label.to_string(), t));
                }
            }
        }
        if let Some(d) = &dll {
            details.push(("ImagePath".into(), image.clone()));
            details.push(("ServiceDll".into(), d.clone()));
        }
        // désactiver plutôt que supprimer : ça suffit, et ça se défait même sous Windows
        let fix = if start == Some(4) {
            Fix::no("déjà désactivé")
        } else if is_driver && filters.contains(&name.to_lowercase()) {
            Fix::no("pilote accroché à une classe de périphériques (UpperFilters/LowerFilters) : le désactiver seul peut empêcher Windows de démarrer")
        } else if is_driver && start == Some(0) {
            Fix::no("pilote chargé dès l'amorçage : le désactiver peut empêcher Windows de démarrer, à faire à la main dans hivedit")
        } else {
            Fix::new(if is_driver { "désactiver le pilote (Start = 4)" } else { "désactiver le service (Start = 4)" }, vec![set_dword("SYSTEM", &p, "Start", 4)])
        };
        out.push(Item {
            fix,
            cat: if is_driver { Cat::Drivers } else { Cat::Services },
            location: format!("SYSTEM\\{}\\Services\\{name}", m.ccs),
            name: name.clone(),
            command: match (real.is_empty(), &target) {
                (true, Some(t)) => t.clone(),
                _ => real,
            },
            target,
            target_ok,
            state: start_label(start, delayed).to_string(),
            details,
            ..Default::default()
        });
    }
}

/// Pilotes cités comme filtres d'une classe de périphériques (disques, clavier…).
fn device_filters(m: &Machine, sys: &Hive) -> std::collections::HashSet<String> {
    let base = [m.ccs.as_str(), "Control", "Class"];
    let mut out = std::collections::HashSet::new();
    for c in subkeys(sys, &base) {
        let v = vals(sys, &[base[0], base[1], base[2], c.as_str()]);
        for n in ["UpperFilters", "LowerFilters"] {
            out.extend(find(&v, n).map(multi).unwrap_or_default().iter().map(|s| s.to_lowercase()));
        }
    }
    out
}

/// Début du contenu de l'élément `<name …>` à partir de `from` (attributs tolérés).
fn open_tag(xml: &str, name: &str, from: usize) -> Option<usize> {
    let pat = format!("<{name}");
    let mut pos = from;
    loop {
        let a = xml[pos..].find(&pat)? + pos;
        let after = a + pat.len();
        match xml[after..].chars().next() {
            Some('>') => return Some(after + 1),
            Some(c) if c.is_whitespace() => {
                let gt = xml[after..].find('>')? + after;
                if xml[..gt].ends_with('/') {
                    pos = gt; // élément vide <x/> : pas de contenu
                    continue;
                }
                return Some(gt + 1);
            }
            _ => pos = after, // <Principals> quand on cherche <Principal
        }
    }
}

/// Contenu d'une balise XML (première occurrence après `from`), entités décodées.
fn tag(xml: &str, name: &str, from: usize) -> Option<(String, usize)> {
    let close = format!("</{name}>");
    let a = open_tag(xml, name, from)?;
    let b = xml[a..].find(&close)? + a;
    let raw = &xml[a..b];
    let s = raw
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&");
    Some((s.trim().to_string(), b + close.len()))
}

/// Contenus successifs des éléments `<name>…</name>`.
fn blocks<'a>(xml: &'a str, name: &str) -> Vec<&'a str> {
    let close = format!("</{name}>");
    let mut v = Vec::new();
    let mut pos = 0;
    while let Some(a) = open_tag(xml, name, pos) {
        let Some(b) = xml[a..].find(&close) else { break };
        v.push(&xml[a..a + b]);
        pos = a + b + close.len();
    }
    v
}

/// Tâches : nom, fichier, contenu (lu tout de suite s'il vient d'une capture).
fn task_files(m: &Machine) -> Option<Vec<(String, PathBuf, Option<Vec<u8>>)>> {
    if let Some(t) = m.capture.as_ref().and_then(|c| c.texts.as_ref()) {
        const DIR: &str = "windows\\system32\\tasks\\";
        let own = |p: &str| p.get(..DIR.len()).is_some_and(|h| h.eq_ignore_ascii_case(DIR));
        return Some(t.iter().filter(|t| own(&t.0)).map(|(p, d)| (p[DIR.len() - 1..].to_string(), PathBuf::from(format!("C:\\{p}")), Some(d.clone()))).collect());
    }
    let dir = m.st.vol.as_ref().and_then(|v| descend_ci(v, &["Windows", "System32", "Tasks"]))?;
    let mut files = Vec::new();
    walk(&dir, "", &mut files);
    Some(files.into_iter().map(|(r, p)| (r, p, None)).collect())
}

fn read_task(path: &Path, data: Option<Vec<u8>>) -> Option<String> {
    progress::at(path);
    let d = match data {
        Some(d) => d,
        None => hive::paged::read(path).ok()?,
    };
    if d.starts_with(&[0xFF, 0xFE]) {
        Some(utf16le(&d[2..]))
    } else if d.len() > 1 && d[1] == 0 && d[0] == b'<' {
        Some(utf16le(&d))
    } else {
        Some(String::from_utf8_lossy(d.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&d)).into_owned())
    }
}

fn walk(dir: &Path, rel: &str, out: &mut Vec<(String, PathBuf)>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        let p = e.path();
        let n = e.file_name().to_string_lossy().into_owned();
        let r = format!("{rel}\\{n}");
        if p.is_dir() {
            walk(&p, &r, out);
        } else {
            out.push((r, p));
        }
    }
}

const TASKCACHE: [&str; 5] = ["Microsoft", "Windows NT", "CurrentVersion", "Schedule", "TaskCache"];

/// Retire une tâche partout où Windows l'inscrit : fichier, arbre, fiche, déclencheurs.
fn task_fix(m: &Machine, rel: &str, file: Option<&Path>) -> Fix {
    let soft = m.software();
    let mut steps = Vec::new();
    let mut tree = TASKCACHE.to_vec();
    tree.push("Tree");
    tree.extend(rel.split('\\').filter(|s| !s.is_empty()));
    if let Some(id) = find(&vals(soft, &tree), "Id").map(sz) {
        for sub in ["Tasks", "Plain", "Logon", "Boot", "Maintenance"] {
            let mut k = TASKCACHE.to_vec();
            k.extend([sub, id.as_str()]);
            // un Id vide viserait le dossier entier
            if id.starts_with('{') && soft.resolve(&k).is_ok() {
                steps.push(del_key("SOFTWARE", &k));
            }
        }
        // une « tâche » qui contient d'autres tâches : on garde le dossier
        if subkeys(soft, &tree).is_empty() {
            steps.push(del_key("SOFTWARE", &tree));
        } else {
            steps.extend(vals(soft, &tree).iter().map(|v| del("SOFTWARE", &tree, &v.name)));
        }
    }
    steps.extend(file.map(|f| Step::Quarantine(f.to_path_buf())));
    Fix::new("supprimer la tâche planifiée (sa fiche part en quarantaine)", steps)
}

fn tasks_items(m: &Machine, out: &mut Vec<Item>, gaps: &mut Vec<String>) {
    let mut seen = std::collections::HashSet::new();
    match task_files(m) {
        None if m.capture.is_some() => {}
        None => gaps.push("dossier Windows\\System32\\Tasks absent : tâches lues seulement depuis le registre".into()),
        Some(mut files) => {
            files.sort();
            for (rel, path, data) in files {
                let fix = task_fix(m, &rel, Some(&path));
                seen.insert(rel.to_lowercase());
                if rel.to_lowercase().ends_with("\\desktop.ini") {
                    continue;
                }
                let xml = read_task(&path, data).unwrap_or_default();
                if !xml.contains("<Task") {
                    // jamais sauté en silence : disque abîmé, droits, ou fichier trafiqué
                    out.push(Item {
                        fix: fix.clone(),
                        cat: Cat::Tasks,
                        location: "Tasks".into(),
                        name: rel.clone(),
                        command: "(fichier de tâche vide ou illisible)".into(),
                        state: "contenu inconnu".into(),
                        alerts: vec![Alert { level: Level::Warn, why: "tâche illisible : impossible de savoir ce qu'elle lance".into() }],
                        ..Default::default()
                    });
                    continue;
                }
                let enabled = settings_enabled(&xml);
                let mut details = Vec::new();
                for (t, label) in [("Author", "auteur"), ("Description", "description"), ("Date", "créée le")] {
                    if let Some((v, _)) = tag(&xml, t, 0) {
                        if !v.is_empty() {
                            details.push((label.to_string(), v));
                        }
                    }
                }
                let mut actions = Vec::new();
                for block in blocks(&xml, "Exec") {
                    if let Some((cmd, _)) = tag(block, "Command", 0) {
                        actions.push((cmd, tag(block, "Arguments", 0).map(|(a, _)| a), tag(block, "WorkingDirectory", 0).map(|(d, _)| d)));
                    }
                }
                let com: Vec<String> =
                    blocks(&xml, "ComHandler").into_iter().filter_map(|b| tag(b, "ClassId", 0).map(|(c, _)| c)).collect();
                let state = if enabled { "activée" } else { "désactivée" }.to_string();
                let account = blocks(&xml, "Principal").first().and_then(|b| tag(b, "UserId", 0)).map(|(u, _)| u);
                let profile = account.as_deref().and_then(|a| m.profile_of_account(a));
                if let Some(a) = &account {
                    details.push(("compte".into(), a.clone()));
                }
                for (cmd, args, dir) in actions {
                    let full = match &args {
                        Some(a) if !a.is_empty() => format!("{} {a}", quote_if_space(&cmd)),
                        _ => cmd.clone(),
                    };
                    let (mut target, mut target_ok) = m.target_of(&quote_if_space(&cmd), profile);
                    let mut details = details.clone();
                    if let Some(d) = dir.map(|d| d.trim_matches('"').trim_end_matches('\\').to_string()).filter(|d| !d.is_empty()) {
                        // programme donné sans chemin : il est cherché dans le dossier de travail
                        if target_ok != Some(true) && !cmd.contains(['\\', '/', '%']) {
                            (target, target_ok) = m.target_of(&quote_if_space(&format!("{d}\\{cmd}")), profile);
                        }
                        details.push(("dossier de travail".into(), d));
                    }
                    out.push(Item {
                        fix: fix.clone(),
                        cat: Cat::Tasks,
                        location: "Tasks".into(),
                        name: rel.clone(),
                        command: full,
                        target,
                        target_ok,
                        state: state.clone(),
                        details,
                        ..Default::default()
                    });
                }
                for c in com {
                    let srv = m.clsid_server(&c);
                    let (target, target_ok) = match &srv {
                        Some(s) => m.target_of(s, None),
                        None => (None, None),
                    };
                    let mut d = details.clone();
                    d.push(("CLSID".into(), c.clone()));
                    out.push(Item {
                        fix: fix.clone(),
                        cat: Cat::Tasks,
                        location: "Tasks (COM)".into(),
                        name: rel.clone(),
                        command: srv.unwrap_or_else(|| format!("{c} (CLSID inconnu)")),
                        target,
                        target_ok,
                        state: state.clone(),
                        details: d,
                        ..Default::default()
                    });
                }
            }
        }
    }
    taskcache_items(m, &seen, out);
}

/// Tâche dont le registre ne donne pas la commande (toujours le cas avec Windows 7).
pub const UNREADABLE: &str = "(commande absente du registre)";

/// Commande affichée pour une tâche dont il ne reste que le nom.
pub const ORPHAN: &str = "(entrée orpheline, aucune commande enregistrée)";

/// Commandes d'une tâche d'après sa valeur `Actions` (TaskCache\Tasks\{Id}).
fn decode_actions(d: &[u8]) -> Vec<(String, bool)> {
    let mut o = 0usize;
    let mut out = Vec::new();
    let u16a = |o: usize| d.get(o..o + 2).map(|b| u16::from_le_bytes([b[0], b[1]]));
    let text = |o: &mut usize| -> Option<String> {
        let n = u32::from_le_bytes(d.get(*o..*o + 4)?.try_into().ok()?) as usize;
        *o += 4;
        let s = utf16le(d.get(*o..o.checked_add(n)?)?);
        *o += n;
        Some(s)
    };
    let Some(ver) = u16a(0) else { return out };
    o += 2;
    if ver >= 2 && text(&mut o).is_none() {
        return out;
    }
    while let Some(magic) = u16a(o) {
        o += 2;
        let Some(_id) = text(&mut o) else { break };
        match magic {
            0x6666 => {
                let (Some(cmd), Some(args), Some(_dir)) = (text(&mut o), text(&mut o), text(&mut o)) else { break };
                if ver >= 3 {
                    o += 2;
                }
                out.push((format!("{} {args}", quote_if_space(&cmd)).trim_end().to_string(), false));
            }
            0x7777 => {
                let Some(g) = d.get(o..o + 16) else { break };
                o += 16;
                if text(&mut o).is_none() {
                    break;
                }
                let tail: String = g[10..].iter().map(|b| format!("{b:02X}")).collect();
                out.push((
                    format!(
                        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{tail}}}",
                        u32::from_le_bytes([g[0], g[1], g[2], g[3]]),
                        u16::from_le_bytes([g[4], g[5]]),
                        u16::from_le_bytes([g[6], g[7]]),
                        g[8],
                        g[9]
                    ),
                    true,
                ));
            }
            _ => break, // courriel, message : obsolètes
        }
    }
    out
}

/// Tâches du registre (TaskCache) : celles qui n'ont pas de fichier XML, et celles dont
/// le descripteur de sécurité a été effacé (elles deviennent invisibles sous Windows).
fn taskcache_items(m: &Machine, seen: &std::collections::HashSet<String>, out: &mut Vec<Item>) {
    let base = TASKCACHE;
    let mut tree = base.to_vec();
    tree.push("Tree");
    let mut found = Vec::new(); // (chemin, id, a un SD)
    let mut stack: Vec<Vec<String>> = vec![Vec::new()];
    while let Some(rel) = stack.pop() {
        let mut p = tree.clone();
        p.extend(rel.iter().map(String::as_str));
        let v = vals(m.software(), &p);
        if let (false, Some(id)) = (rel.is_empty(), find(&v, "Id")) {
            found.push((format!("\\{}", rel.join("\\")), sz(id), find(&v, "SD").is_some()));
        }
        for sk in subkeys(m.software(), &p) {
            let mut n = rel.clone();
            n.push(sk);
            stack.push(n);
        }
    }
    // Windows 7 n'écrit jamais de SD : son absence ne veut dire quelque chose que si
    // presque toutes les autres tâches en ont un
    let with_sd = found.iter().filter(|f| f.2).count();
    let sd_expected = with_sd * 10 >= found.len() * 8 && with_sd >= 3;
    for (path, id, has_sd) in found {
        let hidden = sd_expected && !has_sd;
        let on_disk = seen.contains(&path.to_lowercase());
        let mut alerts = Vec::new();
        if hidden {
            alerts.push(Alert {
                level: Level::Strong,
                why: "tâche rendue invisible : son descripteur de sécurité (SD) a été effacé du registre".into(),
            });
        }
        if on_disk {
            if hidden {
                for i in out.iter_mut().filter(|i| i.cat == Cat::Tasks && i.name.eq_ignore_ascii_case(&path)) {
                    i.alerts.extend(alerts.iter().cloned());
                }
            }
            continue;
        }
        let mut tk = base.to_vec();
        tk.extend(["Tasks", id.as_str()]);
        // sans fiche dans TaskCache\\Tasks, l'entrée est orpheline : rien ne peut se lancer
        let orphan = m.software().resolve(&tk).is_err();
        // Windows laisse beaucoup de tâches à lui sans fichier ; ailleurs, c'est rare
        let filed = m.capture.as_ref().and_then(|c| c.task_file(&path));
        if !orphan && (!seen.is_empty() || filed == Some(false)) && !path.to_lowercase().starts_with("\\microsoft\\") {
            alerts.push(Alert { level: Level::Warn, why: "inscrite au registre sans son fichier dans System32\\Tasks".into() });
        }
        let acts = find(&vals(m.software(), &tk), "Actions").map(|v| decode_actions(&v.data)).unwrap_or_default();
        let state = if orphan { "ne peut pas se lancer" } else if seen.is_empty() && filed != Some(false) { "lue dans le registre" } else { "sans fichier" };
        let base_item = Item {
            cat: Cat::Tasks,
            // capture : même nom que sur le disque, pour qu'une liste de corrections s'y retrouve
            location: if filed == Some(true) { "Tasks" } else { "TaskCache" }.into(),
            fix: task_fix(m, &path, None),
            name: path,
            state: state.into(),
            details: vec![("Id".into(), id.clone())],
            alerts,
            ..Default::default()
        };
        if acts.is_empty() {
            let command = if orphan { ORPHAN } else { UNREADABLE };
            out.push(Item { command: command.into(), ..base_item });
            continue;
        }
        for (cmd, com) in acts {
            let command = if com { m.clsid_server(&cmd).unwrap_or_else(|| format!("{cmd} (CLSID inconnu)")) } else { cmd };
            let (target, target_ok) = m.target_of(&command, None);
            let location = if com && filed == Some(true) { "Tasks (COM)".into() } else { base_item.location.clone() };
            out.push(Item { command, target, target_ok, location, ..base_item.clone() });
        }
    }
}

fn quote_if_space(s: &str) -> String {
    if s.contains(' ') && !s.starts_with('"') { format!("\"{s}\"") } else { s.to_string() }
}

/// `<Enabled>` de la section `<Settings>` (une tâche sans la balise est activée).
fn settings_enabled(xml: &str) -> bool {
    let Some(a) = open_tag(xml, "Settings", 0) else { return true };
    let b = xml[a..].find("</Settings>").map(|x| a + x).unwrap_or(xml.len());
    let s = &xml[a..b];
    // les déclencheurs ont aussi des <Enabled> : on ne regarde que celui de Settings
    !matches!(tag(s, "Enabled", 0), Some((v, _)) if v.eq_ignore_ascii_case("false"))
}

#[allow(clippy::too_many_arguments)]
fn push(out: &mut Vec<Item>, m: &Machine, cat: Cat, location: String, name: String, command: String, state: &str, fix: Fix) {
    let (target, target_ok) = m.target_of(&command, None);
    out.push(Item { cat, location, name, command, target, target_ok, state: state.into(), fix, ..Default::default() });
}

fn hijack_items(m: &Machine, out: &mut Vec<Item>) {
    let soft = m.software();
    let c = Cat::Hijacks;
    for wow in [false, true] {
        let pre: Vec<&str> = if wow { vec!["WOW6432Node"] } else { vec![] };
        let tag32 = if wow { " (32 bits)" } else { "" };
        // IFEO : Debugger, et surveillance SilentProcessExit
        let mut ifeo = pre.clone();
        ifeo.extend(["Microsoft", "Windows NT", "CurrentVersion", "Image File Execution Options"]);
        for exe in subkeys(soft, &ifeo) {
            let mut p = ifeo.clone();
            p.push(&exe);
            let v = vals(soft, &p);
            if let Some(d) = find(&v, "Debugger") {
                push(out, m, c, format!("IFEO{tag32}"), exe.clone(), sz(d), "détourne le lancement", Fix::new("supprimer le détournement (valeur Debugger)", vec![del("SOFTWARE", &p, "Debugger")]));
            }
            if find(&v, "GlobalFlag").and_then(dword).is_some_and(|g| g & 0x200 != 0) {
                let mut sp = pre.clone();
                sp.extend(["Microsoft", "Windows NT", "CurrentVersion", "SilentProcessExit", exe.as_str()]);
                if let Some(mp) = find(&vals(soft, &sp), "MonitorProcess") {
                    push(out, m, c, format!("SilentProcessExit{tag32}"), exe.clone(), sz(mp), "lancé à la fermeture", Fix::new("supprimer le programme de surveillance", vec![del("SOFTWARE", &sp, "MonitorProcess")]));
                }
            }
        }
        // AppInit_DLLs
        let mut w = pre.clone();
        w.extend(["Microsoft", "Windows NT", "CurrentVersion", "Windows"]);
        let wv = vals(soft, &w);
        if let Some(a) = find(&wv, "AppInit_DLLs") {
            let s = sz(a);
            if !s.trim().is_empty() {
                let on = find(&wv, "LoadAppInit_DLLs").and_then(dword) == Some(1);
                for dll in s.split([',', ' ']).filter(|x| !x.is_empty()) {
                    let fix = Fix::new("retirer cette DLL de AppInit_DLLs", vec![drop_entry("SOFTWARE", &w, "AppInit_DLLs", dll, None)]);
                    push(out, m, c, format!("AppInit_DLLs{tag32}"), dll.to_string(), dll.to_string(), if on { "chargé" } else { "inactif (LoadAppInit_DLLs=0)" }, fix);
                }
            }
        }
        // Active Setup
        let mut asp = pre.clone();
        asp.extend(["Microsoft", "Active Setup", "Installed Components"]);
        for id in subkeys(soft, &asp) {
            let mut p = asp.clone();
            p.push(&id);
            let v = vals(soft, &p);
            if let Some(stub) = find(&v, "StubPath") {
                let s = sz(stub);
                if s.trim().is_empty() {
                    continue;
                }
                let name = find(&v, "(default)").map(sz).filter(|x| !x.is_empty()).unwrap_or(id.clone());
                let inst = find(&v, "IsInstalled").and_then(dword) != Some(0);
                push(out, m, Cat::Startup, format!("Active Setup{tag32}"), name, s, if inst { "installé" } else { "inactif" }, Fix::new("supprimer la commande (valeur StubPath)", vec![del("SOFTWARE", &p, "StubPath")]));
            }
        }
    }
    // ShellServiceObjectDelayLoad
    let ssodl = ["Microsoft", "Windows", "CurrentVersion", "ShellServiceObjectDelayLoad"];
    for v in vals(soft, &ssodl) {
        let clsid = sz(&v);
        let fix = Fix::new("supprimer la valeur", vec![del("SOFTWARE", &ssodl, &v.name)]);
        match m.clsid_server(&clsid) {
            Some(srv) => push(out, m, c, "SSODL".into(), v.name.clone(), srv, "chargé par l'Explorateur", fix),
            None => out.push(Item {
                fix,
                cat: c,
                location: "SSODL".into(),
                name: v.name.clone(),
                command: format!("{clsid} (CLSID inconnu)"),
                target: None,
                target_ok: None,
                state: "chargé par l'Explorateur".into(),
                details: Vec::new(),
                ..Default::default()
            }),
        }
    }
    // Winlogon : valeurs plus rares que Shell/Userinit (déjà en 01)
    let wlk = ["Microsoft", "Windows NT", "CurrentVersion", "Winlogon"];
    let wl = vals(soft, &wlk);
    for n in ["Taskman", "AppSetup", "GinaDLL", "System"] {
        if let Some(v) = find(&wl, n) {
            let s = sz(v);
            if !s.trim().is_empty() {
                push(out, m, c, "Winlogon".into(), n.into(), s, "", Fix::new("supprimer la valeur", vec![del("SOFTWARE", &wlk, n)]));
            }
        }
    }
    // Load / Run hérités, par utilisateur
    for (i, slot) in m.st.slots.iter().enumerate().skip(1) {
        let uk = ["Software", "Microsoft", "Windows NT", "CurrentVersion", "Windows"];
        let v = vals(&slot.hive, &uk);
        for n in ["Load", "Run"] {
            if let Some(x) = find(&v, n) {
                let s = sz(x);
                if !s.trim().is_empty() {
                    let (target, target_ok) = m.target_of(&s, m.st.slots[i].profile.as_deref());
                    out.push(Item {
                        fix: Fix::new("supprimer la valeur", vec![del(&m.hive_id(i), &uk, n)]),
                        cat: c,
                        location: format!("{} Windows\\{n}", slot.label),
                        name: n.into(),
                        command: s,
                        target,
                        target_ok,
                        state: "lancé à l'ouverture de session".into(),
                        details: Vec::new(),
                        ..Default::default()
                    });
                }
            }
        }
    }
    // dossiers et programmes que Windows Defender ne regarde plus
    for root in [&["Microsoft", "Windows Defender"][..], &["Policies", "Microsoft", "Windows Defender"]] {
        for kind in ["Paths", "Processes", "Extensions"] {
            let k: Vec<&str> = root.iter().copied().chain(["Exclusions", kind]).collect();
            for v in vals(soft, &k) {
                out.push(Item {
                    cat: c,
                    location: format!("Exclusion Defender ({kind})"),
                    name: v.name.clone(),
                    state: "ignoré par l'antivirus".into(),
                    alerts: vec![Alert { level: Level::Warn, why: "Windows Defender ne regarde plus ici : première chose que fait un malware, ou choix de l'utilisateur".into() }],
                    fix: Fix::new("retirer l'exclusion", vec![del("SOFTWARE", &k, &v.name)]),
                    ..Default::default()
                });
            }
        }
    }
    // SYSTEM : BootExecute, AppCertDlls, LSA, moniteurs d'impression
    let Some(sys) = &m.system else { return };
    let cs = m.ccs.as_str();
    let smk = [cs, "Control", "Session Manager"];
    let smv = vals(sys, &smk);
    for n in ["BootExecute", "SetupExecute", "Execute", "S0InitialCommand"] {
        if let Some(v) = find(&smv, n) {
            for e in multi(v) {
                let default = n == "BootExecute" && e.trim().eq_ignore_ascii_case("autocheck autochk *");
                // « autocheck » n'est qu'un préfixe : le programme est le mot suivant
                let line = e.trim().strip_prefix("autocheck ").unwrap_or(e.trim());
                let exe = line.split(' ').next().unwrap_or("");
                let exe = if exe.contains('\\') || exe.contains('.') { exe.to_string() } else { format!("{exe}.exe") };
                let (target, target_ok) = m.target_of(&exe, None);
                let check = n == "BootExecute" && !default && is_autochk(&e);
                let fix = if default {
                    Fix::no("valeur normale de Windows")
                } else {
                    let empty = (n == "BootExecute").then_some("autocheck autochk *");
                    let label = if check { "annuler cette vérification du disque".into() } else { format!("retirer cette commande de {n}") };
                    Fix::new(&label, vec![drop_entry("SYSTEM", &smk, n, &e, empty)])
                };
                out.push(Item {
                    fix,
                    // une vérification du disque ne détourne rien
                    cat: if check { Cat::Startup } else { c },
                    location: format!("Session Manager\\{n}"),
                    name: n.into(),
                    command: e.clone(),
                    target,
                    target_ok,
                    state: if default { "valeur par défaut".into() } else if check { CHKDSK.into() } else { "avant le chargement de Windows".into() },
                    details: Vec::new(),
                    ..Default::default()
                });
            }
        }
    }
    let ack = [cs, "Control", "Session Manager", "AppCertDlls"];
    for v in vals(sys, &ack) {
        let fix = Fix::new("supprimer la valeur", vec![del("SYSTEM", &ack, &v.name)]);
        push(out, m, c, "AppCertDlls".into(), v.name.clone(), text(&v), "chargé dans chaque processus", fix);
    }
    let lsa_dll = |s: &str| if s.contains('.') { s.to_string() } else { format!("{s}.dll") };
    for (path, label) in [(vec![cs, "Control", "Lsa"], "Lsa"), (vec![cs, "Control", "Lsa", "OSConfig"], "Lsa\\OSConfig")] {
        let lv = vals(sys, &path);
        for n in ["Authentication Packages", "Notification Packages", "Security Packages"] {
            if let Some(v) = find(&lv, n) {
                for raw in multi(v) {
                    let e = raw.trim_matches('"').to_string();
                    if e.is_empty() {
                        continue;
                    }
                    let fix = Fix::new(&format!("retirer ce module de {n}"), vec![drop_entry("SYSTEM", &path, n, &raw, None)]);
                    push(out, m, c, format!("{label}\\{n}"), e.clone(), lsa_dll(&e), "chargé par lsass", fix);
                }
            }
        }
    }
    for mon in subkeys(sys, &[cs, "Control", "Print", "Monitors"]) {
        let mk = [cs, "Control", "Print", "Monitors", mon.as_str()];
        if let Some(d) = find(&vals(sys, &mk), "Driver") {
            let fix = Fix::new("supprimer le moniteur d'impression", vec![del_key("SYSTEM", &mk)]);
            push(out, m, c, "Moniteur d'impression".into(), mon.clone(), sz(d), "chargé par le spouleur", fix);
        }
    }
}

/// Winsock : bibliothèques par lesquelles passe tout le trafic réseau (« LSP »), et celles qui
/// répondent aux recherches de noms. En retirer une à la main casse la chaîne : on ne corrige pas.
fn winsock_items(m: &Machine, out: &mut Vec<Item>) {
    let Some(sys) = &m.system else { return };
    let base = [m.ccs.as_str(), "Services", "WinSock2", "Parameters"];
    // (bibliothèque, nom, chaîne, 32 bits)
    let mut found: Vec<(String, String, bool)> = Vec::new();
    let mut put = |dll: String, name: String, chain: bool| {
        let same = |f: &&mut (String, String, bool)| alert::canon(&f.0) == alert::canon(&dll);
        match found.iter_mut().find(same) {
            Some(f) => f.2 |= chain,
            None => found.push((dll, name, chain)),
        }
    };
    let under = |rest: &[&str]| -> Vec<String> { base.iter().chain(rest).map(|s| s.to_string()).collect() };
    for entries in ["Catalog_Entries", "Catalog_Entries64"] {
        let p = under(&["Protocol_Catalog9", entries]);
        let pr: Vec<&str> = p.iter().map(String::as_str).collect();
        for k in subkeys(sys, &pr) {
            let q: Vec<&str> = pr.iter().copied().chain([k.as_str()]).collect();
            // chemin sur 260 octets, puis WSAPROTOCOL_INFOW : longueur de chaîne en 40, nom en 116
            let Some(d) = find(&vals(sys, &q), "PackedCatalogItem").map(|v| v.data.clone()).filter(|d| d.len() >= 260 + 116 + 2) else { continue };
            let dll: String = d[..260].iter().take_while(|&&b| b != 0).map(|&b| b as char).collect();
            let name = utf16le(&d[260 + 116..]).split('\0').next().unwrap_or("").to_string();
            let chain = u32::from_le_bytes([d[300], d[301], d[302], d[303]]);
            put(dll, name, chain != 1);
        }
        let p = under(&["NameSpace_Catalog5", entries]);
        let pr: Vec<&str> = p.iter().map(String::as_str).collect();
        for k in subkeys(sys, &pr) {
            let q: Vec<&str> = pr.iter().copied().chain([k.as_str()]).collect();
            let v = vals(sys, &q);
            if let Some(l) = find(&v, "LibraryPath") {
                put(sz(l), find(&v, "DisplayString").map(sz).unwrap_or_default(), false);
            }
        }
    }
    for (dll, name, chain) in found {
        let c = alert::canon(&dll);
        let f = alert::file_name(&c).to_string();
        let own = c.starts_with("c:\\windows\\sys") && ["mswsock.dll", "napinsp.dll", "pnrpnsp.dll", "nlaapi.dll", "winrnr.dll", "wshbth.dll", "rsvpsp.dll", "wshqos.dll", "nlansp_c.dll", "wlidnsp.dll"].contains(&f.as_str());
        let missing = m.check(&dll, None) == Some(false);
        let known = match f.as_str() {
            "mdnsnsp.dll" => Some("Bonjour, d'Apple"),
            "vsocklib.dll" => Some("VMware"),
            _ => None,
        };
        let mut alerts = Vec::new();
        if missing && !own {
            alerts.push(Alert { level: Level::Strong, why: "bibliothèque disparue : cause classique d'un « connecté, mais pas d'Internet »".into() });
        } else if let Some(k) = known {
            alerts.push(Alert { level: Level::Info, why: format!("ajouté par {k}") });
        } else if !own {
            alerts.push(Alert { level: Level::Warn, why: if chain { "placé sur le trajet de tout le trafic réseau : vieil antivirus, contrôle parental… ou logiciel espion" } else { "ajouté à Winsock, vu par tous les programmes qui vont sur le réseau" }.into() });
        }
        out.push(Item {
            cat: Cat::Network,
            location: "Winsock".into(),
            name: if name.is_empty() || name.starts_with('@') { f } else { name },
            target_ok: m.check(&dll, None),
            target: Some(dll.clone()),
            command: dll,
            state: if chain { "filtre le trafic" } else { "fournisseur" }.into(),
            alerts,
            standard: own,
            fix: Fix::no("en retirer un à la main couperait le réseau : dans Windows, « netsh winsock reset » en administrateur, puis redémarrer"),
            ..Default::default()
        });
    }
}

/// Règles de pare-feu qui laissent entrer les connexions vers un programme posé là où tout
/// programme peut écrire, ou qui coupent un antivirus d'Internet.
fn firewall_items(m: &Machine, out: &mut Vec<Item>) {
    let Some(sys) = &m.system else { return };
    let k = [m.ccs.as_str(), "Services", "SharedAccess", "Parameters", "FirewallPolicy", "FirewallRules"];
    // une ligne par programme : il a souvent une règle TCP et une règle UDP
    let mut found: Vec<(String, bool, String, Vec<Step>)> = Vec::new();
    for v in vals(sys, &k) {
        let rule = sz(&v);
        let get = |n: &str| rule.split('|').find_map(|p| p.strip_prefix(n)).unwrap_or("").to_string();
        if !get("Active=").eq_ignore_ascii_case("true") {
            continue;
        }
        let app = get("App=");
        let low = alert::canon(&app);
        let allow = get("Action=").eq_ignore_ascii_case("allow");
        let own = low.starts_with("c:\\windows\\") || low.starts_with("c:\\program files");
        let guard = ["windows defender", "msmpeng", "kaspersky", "avast", "\\avg\\", "bitdefender", "malwarebytes", "\\eset\\", "norton", "mcafee", "sophos"].iter().any(|x| low.contains(x));
        if !low.contains(":\\") || !(allow && get("Dir=").eq_ignore_ascii_case("in") && !own || !allow && guard) {
            continue;
        }
        let step = del("SYSTEM", &k, &v.name);
        match found.iter_mut().find(|f| alert::canon(&f.0) == low && f.1 == allow) {
            Some(f) => f.3.push(step),
            None => found.push((app, allow, get("Name="), vec![step])),
        }
    }
    for (app, allow, name, steps) in found {
        let missing = m.check(&app, None) == Some(false);
        let a = match (allow, missing) {
            (false, _) => Alert { level: Level::Strong, why: "coupe un antivirus d'Internet".into() },
            (_, true) => Alert { level: Level::Info, why: "reste d'un programme disparu".into() },
            _ if alert::known(&alert::canon(&app)).is_some() => Alert { level: Level::Info, why: format!("programme connu : {}", alert::known(&alert::canon(&app)).unwrap_or_default()) },
            _ => Alert { level: Level::Info, why: "laisse entrer les connexions vers un programme hors de Program Files : normal pour un jeu ou un partage de fichiers".into() },
        };
        let n = steps.len();
        out.push(Item {
            cat: Cat::Network,
            location: "Pare-feu".into(),
            name: if name.starts_with('@') || name.is_empty() { app.rsplit('\\').next().unwrap_or("").into() } else { name },
            command: app,
            state: if allow { "connexions entrantes autorisées" } else { "bloqué" }.into(),
            alerts: vec![a],
            fix: Fix::new(&format!("supprimer {}", if n > 1 { format!("ses {n} règles") } else { "la règle".into() }), steps),
            ..Default::default()
        });
    }
}

/// Renvoie `true` si le fichier hosts a pu être lu.
fn network_items(m: &Machine, out: &mut Vec<Item>, gaps: &mut Vec<String>) -> bool {
    let c = Cat::Network;
    const HOSTS: &str = "Windows\\System32\\drivers\\etc\\hosts";
    let hosts = match &m.capture {
        Some(c) => c.text(HOSTS).map(|d| (PathBuf::from(format!("C:\\{HOSTS}")), d.to_vec())),
        None => m.st.vol.as_ref().and_then(|v| descend_ci(v, &["Windows", "System32", "drivers", "etc", "hosts"])).map(|h| {
            let d = hive::paged::read(&h).unwrap_or_default();
            (h, d)
        }),
    };
    let hosts_read = hosts.is_some();
    match hosts {
        None if m.capture.is_some() => {}
        None => gaps.push("fichier hosts introuvable".into()),
        Some((h, d)) => {
            let txt = String::from_utf8_lossy(&d).into_owned();
            for line in txt.lines() {
                let l = line.split('#').next().unwrap_or("").trim();
                if l.is_empty() {
                    continue;
                }
                let mut it = l.split_whitespace();
                let (ip, names): (&str, Vec<&str>) = (it.next().unwrap_or(""), it.collect());
                let local = names.iter().all(|n| n.eq_ignore_ascii_case("localhost"));
                let fix = if local {
                    Fix::no("ligne normale")
                } else {
                    Fix::new("retirer la ligne du fichier hosts", vec![Step::DropLine { file: h.clone(), line: line.to_string() }])
                };
                out.push(Item {
                    fix,
                    cat: c,
                    location: "hosts".into(),
                    name: names.join(" "),
                    command: ip.to_string(),
                    target: None,
                    target_ok: None,
                    state: if local { "local (normal)".into() } else { "redirection".into() },
                    details: Vec::new(),
                    ..Default::default()
                });
            }
        }
    }
    if let Some(sys) = &m.system {
        for stack in ["Tcpip", "Tcpip6"] {
            let base = [m.ccs.as_str(), "Services", stack, "Parameters"];
            let mut ifaces = vec![(String::from("global"), base.iter().map(|s| s.to_string()).collect::<Vec<_>>())];
            let mut ip = base.to_vec();
            ip.push("Interfaces");
            for i in subkeys(sys, &ip) {
                ifaces.push((i.clone(), ip.iter().map(|s| s.to_string()).chain([i]).collect()));
            }
            for (label, p) in ifaces {
                let pr: Vec<&str> = p.iter().map(String::as_str).collect();
                let v = vals(sys, &pr);
                // « Profile… » : DNS réglé pour un seul réseau Wi-Fi (Windows 10 et 11)
                for n in ["NameServer", "ProfileNameServer"] {
                    let Some(s) = find(&v, n).map(sz).filter(|s| !s.trim().is_empty()) else { continue };
                    out.push(Item {
                        fix: Fix::new("vider le DNS imposé (retour à l'automatique)", vec![set_sz("SYSTEM", &pr, n, "")]),
                        cat: c,
                        location: format!("{stack}\\NameServer"),
                        name: if n == "NameServer" { label.clone() } else { format!("{label} (un seul réseau)") },
                        command: s,
                        state: "DNS imposé".into(),
                        ..Default::default()
                    });
                }
            }
        }
        // règles NRPT : tel nom, ou tous, demandés à tel serveur
        let policy = ["Policies", "Microsoft", "Windows NT", "DNSClient", "DnsPolicyConfig"];
        let local = [m.ccs.as_str(), "Services", "Dnscache", "Parameters", "DnsPolicyConfig"];
        for (hive, id, base) in [(sys, "SYSTEM", &local), (m.software(), "SOFTWARE", &policy)] {
            for k in subkeys(hive, base) {
                let key: Vec<&str> = base.iter().copied().chain([k.as_str()]).collect();
                let v = vals(hive, &key);
                let Some(to) = find(&v, "GenericDNSServers").map(sz).filter(|s| !s.trim().is_empty()) else { continue };
                let names = find(&v, "Name").map(text).unwrap_or_default();
                out.push(Item {
                    cat: c,
                    location: "Règle DNS".into(),
                    name: if names == "." { "tous les noms".into() } else { names },
                    command: to,
                    state: "DNS imposé".into(),
                    alerts: vec![Alert { level: Level::Warn, why: "envoie ces noms vers un serveur DNS choisi : normal avec un VPN ou en entreprise, sinon à vérifier".into() }],
                    fix: Fix::new("supprimer cette règle DNS", vec![del_key(id, &key)]),
                    ..Default::default()
                });
            }
        }
        // le fichier hosts peut être lu ailleurs qu'à sa place
        let tcp = [m.ccs.as_str(), "Services", "Tcpip", "Parameters"];
        if let Some(d) = find(&vals(sys, &tcp), "DataBasePath").map(sz).filter(|d| alert::canon(d) != "c:\\windows\\system32\\drivers\\etc") {
            out.push(Item {
                cat: c,
                location: "hosts".into(),
                name: "emplacement (DataBasePath)".into(),
                command: d,
                state: "déplacé".into(),
                alerts: vec![Alert { level: Level::Strong, why: "Windows lit un autre fichier hosts que le sien : jamais normal".into() }],
                fix: Fix::new("remettre l'emplacement d'origine", vec![Step::SetValue {
                    hive: "SYSTEM".into(),
                    key: tcp.iter().map(|s| s.to_string()).collect(),
                    name: "DataBasePath".into(),
                    vtype: REG_EXPAND_SZ,
                    data: hive::encode_utf16le("%SystemRoot%\\System32\\drivers\\etc\0"),
                }]),
                ..Default::default()
            });
        }
    }
    let wh = ["Microsoft", "Windows", "CurrentVersion", "Internet Settings", "Connections"];
    if let Some(v) = find(&vals(m.software(), &wh), "WinHttpSettings") {
        let (proxy, _) = connection(&v.data);
        if !proxy.is_empty() {
            out.push(Item {
                cat: c,
                location: "WinHTTP".into(),
                name: "Proxy des services Windows".into(),
                command: proxy,
                state: "actif".into(),
                alerts: vec![Alert { level: Level::Warn, why: "les services et Windows Update passent par là : normal en entreprise, sinon à vérifier".into() }],
                // valeur d'un Windows neuf, du 7 au 11 : accès direct
                fix: Fix::new("retirer ce proxy (accès direct)", vec![Step::SetValue {
                    hive: "SOFTWARE".into(),
                    key: wh.iter().map(|s| s.to_string()).collect(),
                    name: "WinHttpSettings".into(),
                    vtype: hive::reg::REG_BINARY,
                    data: [0x18u32, 0, 1, 0, 0].iter().flat_map(|x| x.to_le_bytes()).collect(),
                }]),
                ..Default::default()
            });
        }
    }
    for (si, slot) in m.st.slots.iter().enumerate().filter(|(_, s)| !s.template) {
        // « Policies » : imposé, l'utilisateur ne peut pas le changer
        for policy in [false, true] {
            let mut ik: Vec<&str> = if si == 0 { vec![] } else { vec!["Software"] };
            if policy {
                ik.push("Policies");
            }
            ik.extend(["Microsoft", "Windows", "CurrentVersion", "Internet Settings"]);
            let v = vals(&slot.hive, &ik);
            let on = find(&v, "ProxyEnable").and_then(dword) == Some(1);
            let id = m.hive_id(si);
            let who = if si == 0 { "Tous" } else { &slot.label };
            let location = format!("{who} {}Internet Settings", if policy { "(imposé) " } else { "" });
            let mut listed = false;
            for n in ["ProxyServer", "AutoConfigURL"] {
                let Some(s) = find(&v, n).map(sz).filter(|s| !s.trim().is_empty()) else { continue };
                let mut steps = vec![del(&id, &ik, n)];
                if n == "ProxyServer" && on {
                    steps.push(set_dword(&id, &ik, "ProxyEnable", 0));
                }
                listed = true;
                out.push(Item {
                    fix: Fix::new(if n == "ProxyServer" { "retirer le proxy et le désactiver" } else { "retirer le script de proxy" }, steps),
                    cat: c,
                    location: location.clone(),
                    name: n.into(),
                    command: s,
                    state: if n == "AutoConfigURL" || on { "actif".into() } else { "inactif (ProxyEnable=0)".into() },
                    ..Default::default()
                });
            }
            // même réglage, sous la forme que Windows relit au démarrage
            let mut ck = ik.clone();
            ck.push("Connections");
            let cv = vals(&slot.hive, &ck);
            let Some(d) = find(&cv, "DefaultConnectionSettings").filter(|_| !listed) else { continue };
            let (proxy, script) = connection(&d.data);
            if !proxy.is_empty() || !script.is_empty() {
                let steps = ["DefaultConnectionSettings", "SavedLegacySettings"].iter().filter(|n| find(&cv, n).is_some()).map(|n| del(&id, &ck, n)).collect();
                out.push(Item {
                    fix: Fix::new("retirer ce proxy (Windows recrée le réglage, sans proxy)", steps),
                    cat: c,
                    location,
                    name: "Connections".into(),
                    command: if script.is_empty() { proxy } else { script },
                    state: "actif".into(),
                    ..Default::default()
                });
            }
        }
    }
    hosts_read
}

/// (proxy, script) actifs d'un réglage de connexion binaire (WinINet et WinHTTP).
fn connection(d: &[u8]) -> (String, String) {
    let u = |o: usize| d.get(o..o + 4).map_or(0, |b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    let flags = u(8);
    let mut at = 12;
    let mut next = || {
        let n = u(at);
        let t = d.get(at + 4..(at + 4).saturating_add(n)).unwrap_or_default();
        at = (at + 4).saturating_add(n).min(d.len());
        String::from_utf8_lossy(t).trim_matches('\0').to_string()
    };
    let (proxy, _bypass, script) = (next(), next(), next());
    (if flags & 2 != 0 { proxy } else { String::new() }, if flags & 4 != 0 { script } else { String::new() })
}

const PROFILES: [(&str, &str); 3] = [("DomainProfile", "d'entreprise"), ("StandardProfile", "privés"), ("PublicProfile", "publics")];

/// Pare-feu coupé pour un type de réseau, ou service arrêté.
fn firewall_off(m: &Machine, out: &mut Vec<Item>) {
    let Some(sys) = &m.system else { return };
    let why = "pare-feu de Windows coupé : normal si un antivirus a le sien, sinon à rétablir";
    let mut put = |name: String, command: &str, steps: Vec<Step>| {
        out.push(Item {
            cat: Cat::Network,
            location: "Pare-feu".into(),
            name,
            command: command.into(),
            state: "coupé".into(),
            alerts: vec![Alert { level: Level::Warn, why: why.into() }],
            fix: Fix::new("rétablir le pare-feu", steps),
            ..Default::default()
        });
    };
    let svc = [m.ccs.as_str(), "Services", "MpsSvc"];
    if find(&vals(sys, &svc), "Start").and_then(dword) == Some(4) {
        put("service du pare-feu".into(), "MpsSvc désactivé", vec![set_dword("SYSTEM", &svc, "Start", 2)]);
    }
    for (p, label) in PROFILES {
        let k = [m.ccs.as_str(), "Services", "SharedAccess", "Parameters", "FirewallPolicy", p];
        if find(&vals(sys, &k), "EnableFirewall").and_then(dword) == Some(0) {
            put(format!("réseaux {label}"), "EnableFirewall = 0", vec![set_dword("SYSTEM", &k, "EnableFirewall", 1)]);
        }
        let k = ["Policies", "Microsoft", "WindowsFirewall", p];
        if find(&vals(m.software(), &k), "EnableFirewall").and_then(dword) == Some(0) {
            put(format!("réseaux {label} (imposé)"), "EnableFirewall = 0", vec![del("SOFTWARE", &k, "EnableFirewall")]);
        }
    }
}

/// Ce qui a été vérifié et n'a pas bougé. À appeler après tous les contrôles du réseau : la moindre
/// ligne sur un sujet, même anodine, suffit à ne rien promettre dessus.
fn network_unchanged(m: &Machine, hosts_read: bool, out: &mut Vec<Item>) {
    let Some(sys) = &m.system else { return };
    let quiet = |f: &dyn Fn(&Item) -> bool| !out.iter().any(|i| i.cat == Cat::Network && f(i));
    let mut kept: Vec<(&str, String)> = Vec::new();
    if hosts_read && quiet(&|i| i.location == "hosts" && !i.state.starts_with("local")) {
        kept.push(("Fichier hosts", "aucune redirection".into()));
    }
    if quiet(&|i| i.state == "DNS imposé") {
        let base = [m.ccs.as_str(), "Services", "Tcpip", "Parameters"];
        let given = find(&vals(sys, &base), "DhcpNameServer").map(sz).unwrap_or_default();
        let given = dns::named(&given);
        kept.push(("DNS", if given.is_empty() { "automatique".into() } else { format!("automatique, donné par la box ou le réseau ({given})") }));
    }
    if quiet(&|i| i.location == "WinHTTP" || i.location.ends_with("Internet Settings")) {
        kept.push(("Proxy", "aucun".into()));
    }
    let on = PROFILES.iter().all(|(p, _)| {
        let k = [m.ccs.as_str(), "Services", "SharedAccess", "Parameters", "FirewallPolicy", p];
        find(&vals(sys, &k), "EnableFirewall").and_then(dword) == Some(1)
    });
    if on && quiet(&|i| i.location == "Pare-feu" && i.state == "coupé") {
        kept.push(("Pare-feu", "activé pour tous les réseaux".into()));
    }
    let n = out.iter().filter(|i| i.location == "Winsock").count();
    if n > 0 && quiet(&|i| i.location == "Winsock" && (!i.standard || i.target_ok == Some(false))) {
        kept.push(("Winsock", format!("{n} bibliothèques, toutes de Windows")));
    }
    out.extend(kept.into_iter().map(|(name, command)| Item {
        cat: Cat::Network,
        location: "Réseau".into(),
        name: name.into(),
        command,
        unchanged: true,
        fix: Fix::no("rien à corriger : réglage d'origine"),
        ..Default::default()
    }));
}

/// Examine le Windows et produit le rapport.
/// Vérification du disque demandée par `chkdsk /f` pour le prochain démarrage.
pub const CHKDSK: &str = "vérification du disque prévue au prochain démarrage";

/// « autocheck autochk /p \\??\\C: » : `autochk` seul, avec des options et des lecteurs, rien d'autre.
fn is_autochk(e: &str) -> bool {
    let low = e.trim().to_ascii_lowercase();
    let Some(args) = low.strip_prefix("autocheck autochk ") else { return false };
    args.split_whitespace().all(|a| {
        let drive = a.strip_prefix("\\??\\").unwrap_or(a).as_bytes();
        a == "*" || matches!(drive, [l, b':'] if l.is_ascii_alphabetic()) || a.strip_prefix('/').is_some_and(|o| !o.is_empty() && o.bytes().all(|b| b.is_ascii_alphanumeric() || b == b':'))
    })
}

/// Ruches mal refermées dont les journaux sont vides ou perdus. Windows refuse de les charger :
/// pour un compte, il ouvre une session temporaire (vu sur un vrai plantage, réparé ainsi).
/// Celles dont les journaux sont bons ne gênent que si `chkdsk` passe avant : il peut les vider.
fn hive_items(m: &Machine, lost: &[String], done: &[String], out: &mut Vec<Item>) {
    let check = m.system.as_ref().is_some_and(|s| find(&vals(s, &[&m.ccs, "Control", "Session Manager"]), "BootExecute").is_some_and(|v| multi(v).iter().any(|e| is_autochk(e) && !e.trim().ends_with('*'))));
    let temp = |id: &str| id.split_once(':').is_some_and(|(_, u)| u.eq_ignore_ascii_case("TEMP") || u.to_uppercase().starts_with("TEMP."));
    for id in done.iter().filter(|id| !temp(id)) {
        let Some(path) = fix::hive_path(m, id) else { continue };
        let (level, why) = if check {
            (Level::Warn, "à refermer avant la vérification du disque prévue au démarrage : chkdsk peut vider ses journaux")
        } else {
            (Level::Info, "Windows reprend ses journaux tout seul au démarrage ; à refermer ici seulement avant un chkdsk")
        };
        out.push(Item {
            cat: Cat::Hives,
            location: id.split_once(':').map_or("Windows", |x| x.1).into(),
            name: path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            command: "mal refermée, journaux bons".into(),
            alerts: vec![Alert { level, why: why.into() }],
            fix: Fix::new("refermer la ruche, avec les changements repris de ses journaux", vec![fix::Step::Close { hive: id.clone() }]),
            ..Default::default()
        });
    }
    for id in lost {
        let user = id.split_once(':').map(|x| x.1);
        // le profil jetable d'une session temporaire : Windows l'efface lui-même
        if temp(id) {
            continue;
        }
        let Some(path) = fix::hive_path(m, id) else { continue };
        let Ok(h) = Hive::load(&path) else { continue };
        let whole = h.integrity().ok && h.coherent();
        let stuck = user.is_some_and(|u| {
            m.st.profile_list.iter().any(|(sid, p)| sid.to_lowercase().ends_with(".bak") && p.rsplit(['\\', '/']).next().is_some_and(|n| n.eq_ignore_ascii_case(u)))
        });
        let why = match (user, stuck) {
            (Some(_), true) => "Windows n'arrive plus à ouvrir ce compte (session temporaire, bureau remis à neuf)",
            (Some(_), false) => "Windows risque de ne plus ouvrir ce compte (session temporaire, bureau remis à neuf)",
            _ => "Windows risque de ne plus démarrer",
        };
        out.push(Item {
            cat: Cat::Hives,
            location: user.unwrap_or("Windows").into(),
            name: path.file_name().unwrap_or_default().to_string_lossy().into_owned(),
            command: if whole { "mal refermée, journaux vides ou perdus" } else { "mal refermée et incohérente" }.into(),
            alerts: vec![Alert { level: if stuck { Level::Strong } else { Level::Warn }, why: why.into() }],
            fix: if whole {
                Fix::new("refermer la ruche : elle se lit en entier, seuls ses tout derniers changements manquent", vec![fix::Step::Close { hive: id.clone() }])
            } else {
                Fix::no("la ruche ne se lit pas en entier : la refermer ne suffirait pas")
            },
            ..Default::default()
        });
    }
}

pub fn scan(m: &Machine) -> Report {
    let mut items = Vec::new();
    let mut gaps = Vec::new();
    if let Some(c) = &m.capture {
        gaps.push("capture regsnap, sans le contenu des fichiers. Non examinés : navigateurs, abonnements WMI, signatures".into());
        if c.texts.is_none() {
            gaps.push("capture faite par un ancien regsnap : ni fichier hosts, ni cible des raccourcis du démarrage, et tâches d'après le registre seul".into());
        }
        if c.names.is_empty() {
            gaps.push("capture faite sans la liste des fichiers : présence des programmes non vérifiée".into());
        }
        if !m.st.modern && c.texts.is_none() {
            gaps.push("Windows 7 ne garde pas la commande des tâches dans le registre : seuls leurs noms sont connus".into());
        }
    } else if m.st.vol.is_none() {
        gaps.push(
            "ruches copiées hors d'une installation : fichiers (tâches, hosts, présence des cibles) non examinés".into(),
        );
    }
    progress::stage("démarrage");
    startup_items(m, &mut items);
    captured_startup(m, &mut items);
    progress::stage("ruches des comptes");
    // coupure ou plantage : les derniers changements sont dans les journaux de la ruche
    let hives = m.st.slots.iter().enumerate().filter(|(_, s)| !s.template).map(|(n, s)| (m.hive_id(n), &s.hive)).chain(m.system.as_ref().map(|h| ("SYSTEM".to_string(), h)));
    let (mut done, mut lost) = (Vec::new(), Vec::new());
    for (name, h) in hives {
        if h.replayed > 0 {
            done.push(name);
        } else if h.unclean {
            lost.push(name);
        }
    }
    // seconde ruche de chaque compte : abîmée, elle suffit à bloquer l'ouverture du profil
    let beside = if m.capture.is_some() { Vec::new() } else { hive::install::user_hives_for(&m.st.config) };
    for u in beside.into_iter().filter(|u| u.name.starts_with("USRCLASS:")) {
        match Hive::load(&u.path) {
            Ok(h) if h.replayed > 0 => done.push(u.name),
            Ok(h) if h.unclean => lost.push(u.name),
            _ => {}
        }
    }
    hive_items(m, &lost, &done, &mut items);
    if !done.is_empty() {
        gaps.push(format!("Windows mal refermé (coupure ou plantage) : derniers changements repris de ses journaux ({})", done.join(", ")));
    }
    if !lost.is_empty() {
        gaps.push(format!("Windows mal refermé, journaux inutilisables : les tout derniers changements peuvent manquer dans ce rapport ({})", lost.join(", ")));
    }
    // profil que Windows n'a pas pu charger : sa fiche est mise de côté (« SID.bak »)
    for (sid, path) in &m.st.profile_list {
        if sid.to_lowercase().ends_with(".bak") {
            let name = path.rsplit(['\\', '/']).next().unwrap_or(path);
            gaps.push(format!("compte {name} : Windows n'a pas réussi à charger ce profil et a ouvert une session temporaire (bureau remis à neuf)"));
        }
    }
    progress::stage("services et pilotes");
    services_items(m, &mut items, &mut gaps);
    progress::stage("tâches planifiées");
    tasks_items(m, &mut items, &mut gaps);
    progress::stage("accroches système");
    hijack_items(m, &mut items);
    progress::stage("réseau");
    let hosts = network_items(m, &mut items, &mut gaps);
    firewall_off(m, &mut items);
    firewall_items(m, &mut items);
    winsock_items(m, &mut items);
    network_unchanged(m, hosts, &mut items);
    progress::stage("abonnements WMI");
    wmi::items(m, &mut items, &mut gaps);
    progress::stage("navigateurs");
    browsers::items(m, &mut items);
    progress::stage("fichiers suspects");
    files::items(m, &mut items, &mut gaps);
    progress::stage("tri des alertes");
    // dossier où les programmes n'ont pas été copiés (ruches extraites d'une ISO, sauvegarde
    // partielle…) : « absent » n'y veut rien dire, on ne le crie pas 200 fois
    let seen: Vec<bool> = items.iter().filter(|i| matches!(i.cat, Cat::Services | Cat::Drivers)).filter_map(|i| i.target_ok).collect();
    if seen.len() >= 20 && seen.iter().filter(|ok| !**ok).count() * 2 > seen.len() {
        gaps.push("la plupart des programmes manquent dans ce dossier (copie partielle ?) : présence des fichiers non vérifiée".into());
        for i in items.iter_mut().filter(|i| i.target_ok == Some(false)) {
            i.target_ok = None;
        }
    }
    for i in &mut items {
        i.alerts = if matches!(i.cat, Cat::Hives | Cat::Files) { std::mem::take(&mut i.alerts) } else { alert::assess(i) };
        // un service désactivé ne se lance plus : on garde la raison, sans l'alarme
        if fix::is_service(i.cat) && i.state == "désactivé" {
            i.alerts.iter_mut().for_each(|a| a.level = Level::Info);
        }
        i.standard = i.standard || standard::is_standard(i);
        if i.standard && i.fix.refused.is_empty() {
            i.fix = Fix::no("composant de Windows");
        } else if i.fix.possible()
            && (fix::is_service(i.cat) || i.location.starts_with("Lsa") || i.location.starts_with("Moniteur"))
            && standard::known_name(i)
        {
            i.fix = Fix::no("livré avec Windows : si sa commande a été changée, corrige-la dans hivedit au lieu de le retirer");
        }
    }
    items.sort_by(|a, b| a.cat.cmp(&b.cat).then_with(|| a.location.to_lowercase().cmp(&b.location.to_lowercase())).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
    Report {
        windows: m.st.windows.clone(),
        computer: m.computer(),
        disk: if let Some(c) = &m.capture { c.disk.clone() } else { hive::diskid::of(&m.st.config) },
        source: match &m.capture {
            Some(c) => format!("capture {}", c.shot.label),
            None => m.st.config.display().to_string(),
        },
        items,
        gaps,
        past: None,
    }
}

/// Marque de présence du fichier visé.
pub fn mark(i: &Item) -> &'static str {
    match (i.target.is_some(), i.target_ok) {
        (false, _) => "",
        (true, Some(true)) => "✓",
        (true, Some(false)) => "✗ absent",
        (true, None) => "?",
    }
}

/// Que montrer dans le rapport texte.
#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum View {
    /// Tout sauf les composants Windows standard.
    #[default]
    Normal,
    /// Absolument tout.
    All,
    /// Seulement les lignes avec une alerte ⚠.
    Alerts,
    /// Seulement ce qui a changé depuis la capture de comparaison.
    News,
}

impl View {
    pub fn shows(self, i: &Item) -> bool {
        match self {
            View::All => true,
            View::Normal => !i.standard,
            View::Alerts => overall(&i.alerts).is_some_and(|l| l > Level::Info),
            View::News => i.news(),
        }
    }
}

/// Signe d'alerte d'un niveau.
pub fn sign(l: Option<Level>) -> &'static str {
    match l {
        Some(Level::Strong) => "⚠⚠",
        Some(Level::Warn) => "⚠",
        _ => "",
    }
}

/// Une ligne du rapport texte, raisons des alertes comprises.
pub fn line(i: &Item) -> String {
    let m = mark(i);
    let mut s = format!(
        "{} - [{}] {} => {}{}{}\n",
        i.cat.code(),
        i.location,
        i.name,
        i.command,
        if m.is_empty() { String::new() } else { format!(" [{m}]") },
        if i.state.is_empty() { String::new() } else { format!(" ({})", i.state) },
    );
    for a in &i.alerts {
        s.push_str(&format!("       {} {}\n", if a.level == Level::Info { "·" } else { sign(Some(a.level)) }, a.why));
    }
    for n in i.since_notes() {
        s.push_str(&format!("       + {n}\n"));
    }
    s
}

impl Item {
    /// Présent, mais ne se lancera pas : désactivé, ou jamais activé.
    pub fn off(&self) -> bool {
        self.state.starts_with("désactivé") || self.state.starts_with("inactif")
    }
}

/// Titre du groupe des lignes `off`.
pub const OFF: &str = "Désactivé : ne se lance pas";

/// Titre du groupe des lignes `unchanged`.
pub const UNCHANGED: &str = "Inchangé : réglages d'origine";

/// Titre du groupe des lignes disparues.
pub const GONE: &str = "Disparu depuis la capture";

/// Rapport texte, lisible tel quel ou collé sur un forum.
pub fn render_txt(r: &Report, view: View) -> String {
    let count = |l| r.items.iter().filter(|i| overall(&i.alerts) == Some(l)).count();
    let (strong, warn) = (count(Level::Strong), count(Level::Warn));
    let hidden = r.items.iter().filter(|i| i.standard).count();
    let mut s = String::new();
    s.push_str("offdiag — diagnostic hors ligne\n");
    s.push_str(&format!("Windows : {}\n", r.windows));
    if !r.computer.is_empty() {
        s.push_str(&format!("PC : {}\n", r.computer));
    }
    if let Some(d) = &r.disk {
        s.push_str(&format!("Disque : {}\n", d.masked()));
    }
    s.push_str(&format!("Dossier : {}\n", r.source));
    if let Some(p) = &r.past {
        s.push_str(&format!("Comparé à : {}\n", p.label));
        for n in &p.notes {
            s.push_str(&format!("[!] {n}\n"));
        }
    }
    s.push_str("Cible : ✓ fichier présent · ✗ absent · ? invérifiable\n");
    s.push_str("Alertes : ⚠⚠ suspect · ⚠ à vérifier · simple indice, pas une preuve d'infection\n");
    for g in &r.gaps {
        s.push_str(&format!("[!] {g}\n"));
    }
    s.push_str(&format!("\n{} éléments : {strong} suspect(s), {warn} à vérifier, {hidden} composants Windows standard", r.items.len()));
    s.push_str(match view {
        View::Normal if hidden > 0 => " (masqués, --all pour les voir)\n",
        _ => "\n",
    });
    if let Some(p) = &r.past {
        s.push_str(&format!("Depuis la capture : {}\n", p.summary()));
        if view == View::News && p.old_alerts > 0 {
            s.push_str(&format!("[!] {} alerte(s) déjà là à l'époque, non montrées ici : --alerts les montre\n", p.old_alerts));
        }
    }
    let first = |i: &&Item| view != View::News || i.news();
    if view != View::Alerts && r.items.iter().filter(first).any(|i| overall(&i.alerts).is_some_and(|l| l > Level::Info)) {
        s.push_str("\n== À REGARDER D'ABORD ==\n");
        for l in [Level::Strong, Level::Warn] {
            for i in r.items.iter().filter(first).filter(|i| overall(&i.alerts) == Some(l)) {
                s.push_str(&format!("{:<2} {} - [{}] {}{}\n", sign(Some(l)), i.cat.code(), i.location, i.name, if i.off() { " (désactivé)" } else { "" }));
            }
        }
    }
    for c in CATS {
        let all: Vec<&Item> = r.items.iter().filter(|i| i.cat == c).collect();
        let its: Vec<&&Item> = all
            .iter()
            .filter(|i| view.shows(i))
            .collect();
        let gone: Vec<&Item> = r.past.iter().filter(|_| view != View::Alerts).flat_map(|p| &p.gone).filter(|i| i.cat == c).collect();
        if its.is_empty() && gone.is_empty() && matches!(view, View::Alerts | View::News) {
            continue;
        }
        let n = if its.len() == all.len() { all.len().to_string() } else { format!("{} sur {}", its.len(), all.len()) };
        s.push_str(&format!("\n== {} {} ({n}) — {} ==\n", c.code(), c.title(), c.legend()));
        let (same, its): (Vec<_>, Vec<_>) = its.into_iter().partition(|i| i.unchanged);
        let (off, its): (Vec<_>, Vec<_>) = its.into_iter().partition(|i: &&&Item| i.off());
        for i in its {
            s.push_str(&line(i));
        }
        if !off.is_empty() {
            s.push_str(&format!("  -- {OFF} ({}) --\n", off.len()));
            for i in off {
                s.push_str(&line(i));
            }
        }
        if !same.is_empty() {
            s.push_str(&format!("  -- {} ({}) --\n", UNCHANGED, same.len()));
            for i in same {
                s.push_str(&line(i));
            }
        }
        if !gone.is_empty() {
            s.push_str(&format!("  -- {GONE} ({}) --\n", gone.len()));
            for i in gone {
                // préfixe : une ligne disparue n'est pas à corriger
                s.push_str(&format!("disparu : {}\n", fix::key(i)));
            }
        }
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verification_du_disque() {
        for ok in ["autocheck autochk *", "autocheck autochk /p \\??\\C:", "autocheck autochk /r \\??\\D:", "autocheck autochk /q /v *"] {
            assert!(is_autochk(ok), "{ok}");
        }
        for no in ["evilboot", "autocheck evil *", "autocheck autochk * evil", "autocheck autochk /p \\??\\C:\\x.exe", "autochk *", "autocheck autochk2 *"] {
            assert!(!is_autochk(no), "{no}");
        }
    }
}
