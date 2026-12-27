//! Alertes : ce qui mérite un coup d'œil, avec la raison en clair. Jamais une
//! condamnation, jamais une correction automatique.
//!
//! Trois niveaux : Info (ne compte pas), Warn (⚠ à vérifier), Strong (⚠⚠ suspect).
//! Deux Warn sur la même ligne valent un Strong.

use crate::{Cat, Item};

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Level {
    Info,
    Warn,
    Strong,
}

#[derive(Clone, Debug)]
pub struct Alert {
    pub level: Level,
    pub why: String,
}

/// Niveau d'ensemble d'une ligne (`None` : rien à signaler).
pub fn overall(alerts: &[Alert]) -> Option<Level> {
    let max = alerts.iter().map(|a| a.level).max()?;
    let warns = alerts.iter().filter(|a| a.level == Level::Warn).count();
    Some(if max == Level::Warn && warns >= 2 { Level::Strong } else { max })
}

// ───────────────────────── chemins ─────────────────────────

/// Chemin Windows en minuscules, variables remplacées, « .. » résolus.
/// Le profil inconnu devient `c:\users\*`.
pub fn canon(p: &str) -> String {
    let mut s = expand(p.trim().trim_matches('"').replace('/', "\\").as_str());
    if s.contains("\\..") || s.contains("\\.\\") {
        let mut parts: Vec<&str> = Vec::new();
        for seg in s.split('\\') {
            match seg {
                "." => {}
                ".." => {
                    parts.pop();
                }
                _ => parts.push(seg),
            }
        }
        s = parts.join("\\");
    }
    s
}

/// Variables d'environnement remplacées partout dans une commande (minuscules).
fn expand(s: &str) -> String {
    let mut s = s.to_lowercase();
    for (v, r) in [
        ("%systemroot%", "c:\\windows"),
        ("%windir%", "c:\\windows"),
        ("\\systemroot\\", "c:\\windows\\"),
        ("%programfiles(x86)%", "c:\\program files (x86)"),
        ("%programfiles%", "c:\\program files"),
        ("%programdata%", "c:\\programdata"),
        ("%allusersprofile%", "c:\\programdata"),
        ("%public%", "c:\\users\\public"),
        ("%localappdata%", "c:\\users\\*\\appdata\\local"),
        ("%appdata%", "c:\\users\\*\\appdata\\roaming"),
        ("%userprofile%", "c:\\users\\*"),
        ("%temp%", "c:\\users\\*\\appdata\\local\\temp"),
        ("%tmp%", "c:\\users\\*\\appdata\\local\\temp"),
        ("%systemdrive%", "c:"),
    ] {
        if s.contains(v) {
            s = s.replace(v, r);
        }
    }
    s
}

pub(crate) fn file_name(p: &str) -> &str {
    p.rsplit('\\').next().unwrap_or(p)
}

pub(crate) fn stem(name: &str) -> &str {
    name.rsplit_once('.').map(|(a, _)| a).unwrap_or(name)
}

/// Partie du chemin après `c:\users\<nom>\`.
fn in_profile(p: &str) -> Option<&str> {
    p.strip_prefix("c:\\users\\")?.split_once('\\').map(|(_, r)| r)
}

/// Emplacement où un simple utilisateur peut écrire.
fn writable(p: &str) -> Option<&'static str> {
    if let Some(r) = in_profile(p) {
        if p.starts_with("c:\\users\\public\\") {
            return Some("le dossier Public");
        }
        return Some(if r.starts_with("appdata\\local\\temp\\") {
            "un dossier temporaire"
        } else if r.starts_with("appdata\\") {
            "AppData"
        } else {
            "un dossier personnel"
        });
    }
    for (pre, l) in [
        ("c:\\windows\\temp\\", "un dossier temporaire"),
        ("c:\\temp\\", "un dossier temporaire"),
        ("c:\\programdata\\", "ProgramData"),
        ("c:\\$recycle.bin\\", "la corbeille"),
        ("c:\\perflogs\\", "PerfLogs"),
        ("c:\\windows\\tasks\\", "Windows\\Tasks"),
        ("c:\\windows\\tracing\\", "Windows\\tracing"),
    ] {
        if p.starts_with(pre) {
            return Some(l);
        }
    }
    (p.starts_with("c:\\") && p.matches('\\').count() == 1).then_some("la racine du disque")
}

/// Logiciels courants qui vivent dans un dossier inscriptible : (dossier, début du nom
/// de fichier, éditeur). Le nom doit correspondre aussi : le dossier seul ne prouve rien.
const KNOWN: &[(&str, &[&str], &str)] = &[
    ("appdata\\local\\microsoft\\onedrive\\", &["onedrive", "filecoauth", "filesyncconfig"], "OneDrive"),
    ("appdata\\local\\microsoft\\teams\\", &["update.exe", "teams"], "Teams"),
    ("appdata\\local\\microsoft\\windowsapps\\", &["ms-teams", "msteams"], "Microsoft Store"),
    ("appdata\\local\\microsoft\\edgeupdate\\", &["microsoftedgeupdate"], "Edge"),
    ("appdata\\local\\google\\", &["googleupdate", "updater", "chrome"], "Google"),
    ("appdata\\local\\programs\\opera\\", &["opera", "browser_assistant"], "Opera"),
    ("appdata\\local\\programs\\opera gx\\", &["opera", "browser_assistant"], "Opera GX"),
    ("appdata\\local\\bravesoftware\\", &["brave"], "Brave"),
    ("appdata\\local\\vivaldi\\", &["vivaldi", "update_notifier"], "Vivaldi"),
    ("appdata\\roaming\\librewolf\\winupdater\\", &["librewolf-winupdater"], "LibreWolf"),
    ("appdata\\local\\discord\\", &["update.exe", "discord"], "Discord"),
    ("appdata\\local\\slack\\", &["update.exe", "slack"], "Slack"),
    ("appdata\\local\\whatsapp\\", &["update.exe", "whatsapp"], "WhatsApp"),
    ("appdata\\roaming\\spotify\\", &["spotify"], "Spotify"),
    ("appdata\\roaming\\zoom\\", &["zoom"], "Zoom"),
    ("c:\\programdata\\microsoft\\windows defender\\", &["msmpeng", "nissrv", "mpcmdrun", "mpdefendercoreservice", "mpdlpcmd", "mpdlpservice"], "Microsoft Defender"),
];

pub(crate) fn known(p: &str) -> Option<&'static str> {
    let rel = in_profile(p).unwrap_or(p);
    let f = file_name(p);
    KNOWN.iter().find(|(d, n, _)| rel.starts_with(d) && n.iter().any(|x| f.starts_with(x))).map(|k| k.2)
}

// ───────────────────────── noms ─────────────────────────

/// Programmes système et leur unique place (dossiers sous c:\windows).
pub(crate) const SYSTEM_EXE: &[&str] = &[
    "svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "services.exe", "smss.exe", "wininit.exe",
    "spoolsv.exe", "taskhost.exe", "taskhostw.exe", "taskeng.exe", "dllhost.exe", "conhost.exe",
    "rundll32.exe", "regsvr32.exe", "userinit.exe", "explorer.exe", "dwm.exe", "sihost.exe",
    "ctfmon.exe", "fontdrvhost.exe", "searchindexer.exe", "wmiprvse.exe", "msiexec.exe", "lsm.exe",
    "runtimebroker.exe", "logonui.exe", "audiodg.exe",
];

pub(crate) fn system_place(p: &str) -> bool {
    let Some(r) = p.strip_prefix("c:\\windows\\") else { return false };
    ["system32\\", "syswow64\\", "winsxs\\", "servicing\\"].iter().any(|d| r.starts_with(d)) || !r.contains('\\')
}

/// Distance d'édition (transposition comprise) plafonnée à 2.
fn distance(a: &str, b: &str) -> usize {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a.len().abs_diff(b.len()) > 1 {
        return 2;
    }
    let mut d = vec![vec![0usize; b.len() + 1]; a.len() + 1];
    for i in 0..=a.len() {
        for j in 0..=b.len() {
            d[i][j] = if i == 0 {
                j
            } else if j == 0 {
                i
            } else {
                let mut m = (d[i - 1][j] + 1).min(d[i][j - 1] + 1).min(d[i - 1][j - 1] + usize::from(a[i - 1] != b[j - 1]));
                if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                    m = m.min(d[i - 2][j - 2] + 1);
                }
                m
            };
        }
    }
    d[a.len()][b.len()].min(2)
}

/// Nom imitant un programme système (« scvhost », « lsasss », « expl0rer »).
pub(crate) fn lookalike(name: &str) -> Option<&'static str> {
    if SYSTEM_EXE.contains(&name) || name == "taskhostex.exe" {
        return None;
    }
    let s = stem(name);
    SYSTEM_EXE.iter().copied().find(|x| stem(x).len() >= 5 && name.ends_with(".exe") && distance(s, stem(x)) == 1)
}

/// Un nom qui a l'air tiré au hasard : lettres qui ne s'enchaînent comme dans aucun
/// mot, ou mélange serré de lettres et de chiffres. GUID et SID ne comptent pas.
pub fn random_name(s: &str) -> bool {
    let s = s.to_lowercase();
    if s.starts_with('{') || s.starts_with("s-1-") || !s.chars().all(|c| c.is_ascii_alphanumeric()) {
        return false;
    }
    let n = s.len();
    if !(6..=40).contains(&n) {
        return false;
    }
    let digits = s.bytes().filter(u8::is_ascii_digit).count();
    if digits == n {
        return n >= 8;
    }
    if digits > 0 {
        let b = s.as_bytes();
        let switches = b.windows(2).filter(|w| w[0].is_ascii_digit() != w[1].is_ascii_digit()).count();
        return n >= 8 && switches >= 4;
    }
    let mut prev = 0usize; // début de mot
    let mut sum = 0i32;
    for c in s.bytes() {
        let i = (c - b'a') as usize;
        sum += BIGRAMS[prev][i] as i32;
        prev = i + 1;
    }
    sum < -6 * n as i32
}

// ───────────────────────── commandes ─────────────────────────

fn command_alerts(cmd: &str, out: &mut Vec<Alert>) {
    let c = expand(cmd);
    let mut add = |level, why: &str| out.push(Alert { level, why: why.into() });
    let has = |x: &str| c.contains(x);
    let words: Vec<&str> = c.split_whitespace().collect();
    let url = has("http://") || has("https://");
    if has("powershell") || has("pwsh") {
        // -e, -en, -enc… jusqu'à -encodedcommand (mais ni -ep ni -executionpolicy)
        let enc = words.iter().any(|w| {
            w.strip_prefix(['-', '/']).is_some_and(|w| !w.is_empty() && "encodedcommand".starts_with(w) || w == "ec")
        });
        if enc {
            add(Level::Strong, "PowerShell avec une commande encodée (illisible exprès)");
        }
        if ["downloadstring", "downloadfile", "downloaddata", "invoke-expression", "iex ", "iex(", "frombase64string", "invoke-webrequest", "net.webclient"].iter().any(|x| has(x)) {
            add(Level::Strong, "PowerShell télécharge ou exécute du code");
        }
        let hidden = words.windows(2).any(|w| {
            w[0].strip_prefix(['-', '/']).is_some_and(|o| !o.is_empty() && "windowstyle".starts_with(o)) && w[1].starts_with('h')
        });
        if hidden {
            add(Level::Warn, "fenêtre PowerShell masquée");
        }
    }
    if has("mshta") && (url || has("javascript:") || has("vbscript:")) {
        add(Level::Strong, "mshta exécute un script intégré ou distant");
    } else if words.first().is_some_and(|w| w.contains("mshta")) {
        add(Level::Warn, "lancé par mshta (scripts HTML)");
    }
    if has("rundll32") && (has("javascript:") || has("vbscript:") || url) {
        add(Level::Strong, "rundll32 exécute un script");
    }
    if has("regsvr32") && (has("scrobj") || url) {
        add(Level::Strong, "regsvr32 exécute un script (« squiblydoo »)");
    }
    if has("certutil") && (has("urlcache") || has("-decode") || has("/decode")) {
        add(Level::Strong, "certutil sert à télécharger ou décoder un fichier");
    }
    if has("bitsadmin") && (has("/transfer") || has("/addfile") || has("setnotifycmdline")) {
        add(Level::Strong, "bitsadmin télécharge ou lance un fichier");
    }
    if (has("wmic") && has("process") && has("call")) || has("installutil") {
        add(Level::Warn, "lancement indirect (wmic / installutil)");
    }
    // un interpréteur est légitime : c'est ce qu'on lui donne à exécuter qui compte
    let first = words.first().copied().unwrap_or("").trim_matches('"');
    let interp = ["cmd", "powershell", "pwsh", "wscript", "cscript", "rundll32", "regsvr32", "mshta", "conhost", "msiexec", "python", "pythonw", "java", "javaw"]
        .contains(&stem(file_name(first)));
    if interp {
        let rest = &c[c.find(first).map(|i| i + first.len()).unwrap_or(0)..];
        let cleanup = has(" del ") || has(" rmdir ") || has(" rd ");
        for part in rest.split(['"', ',', '\'']).flat_map(split_paths) {
            if !part.contains('\\') || cleanup {
                continue;
            }
            let p = canon(part);
            if let Some(w) = writable(&p) {
                if known(&p).is_none() {
                    add(Level::Warn, &format!("exécute un fichier placé dans {w}"));
                    if random_name(stem(file_name(&p))) {
                        add(Level::Warn, &format!("nom d'allure aléatoire : {}", file_name(&p)));
                    }
                    break;
                }
            }
        }
    }
}

/// Morceaux d'une commande commençant à un `c:\`.
fn split_paths(s: &str) -> Vec<&str> {
    s.match_indices("c:\\").map(|(i, _)| s[i..].split(" /").next().unwrap_or("").split(" -").next().unwrap_or("").trim()).collect()
}

// ───────────────────────── une ligne ─────────────────────────

const ACCESS_TOOLS: &[&str] = &["sethc.exe", "utilman.exe", "osk.exe", "magnify.exe", "narrator.exe", "displayswitch.exe", "atbroker.exe"];
const LSA_OK: &[&str] = &["msv1_0", "scecli", "kerberos", "schannel", "wdigest", "tspkg", "pku2u", "cloudap", "livessp", "negoexts", "rassfm", "kdcpw", "negotiate", "ntlm"];
const PORT_MONITORS: &[&str] = &["localspl.dll", "tcpmon.dll", "usbmon.dll", "wsdmon.dll", "apmon.dll", "appmon.dll", "virtualmon.dll", "fxsmon.dll", "mspdfmon.dll", "ipp_printer.dll"];

pub(crate) fn private_ip(ip: &str) -> bool {
    ip.starts_with("192.168.") || ip.starts_with("10.") || ip.starts_with("127.") || ip.starts_with("fe80") || ip.starts_with("fd")
        || ip.strip_prefix("172.").and_then(|r| r.split('.').next()).and_then(|x| x.parse::<u8>().ok()).is_some_and(|n| (16..32).contains(&n))
}

/// Raisons de regarder cette ligne de plus près.
pub fn assess(i: &Item) -> Vec<Alert> {
    let mut a: Vec<Alert> = i.alerts.clone(); // posées par l'énumérateur
    let off = i.off();
    let add = |a: &mut Vec<Alert>, level, why: String| a.push(Alert { level, why });
    let loc = i.location.as_str();

    command_alerts(&i.command, &mut a);

    if let Some(t) = &i.target {
        let p = canon(t);
        let f = file_name(&p).to_string();
        if i.target_ok == Some(false) && !off && !crate::standard::absent_is_normal(i) {
            add(&mut a, Level::Warn, "fichier visé introuvable (reste d'une désinstallation, ou fichier supprimé)".into());
        }
        if p.contains(":\\") {
            if let Some(w) = writable(&p) {
                match known(&p) {
                    Some(k) => add(&mut a, Level::Info, format!("dans {w}, emplacement habituel de {k}")),
                    None => {
                        // un pilote ou un service n'a rien à faire dans un profil
                        let lvl = if matches!(i.cat, Cat::Drivers) || (i.cat == Cat::Services && w != "ProgramData") { Level::Strong } else { Level::Warn };
                        add(&mut a, lvl, format!("fichier placé dans {w}, où tout programme peut écrire"));
                    }
                }
            }
            if SYSTEM_EXE.contains(&f.as_str()) && !system_place(&p) {
                add(&mut a, Level::Strong, format!("porte le nom d'un programme de Windows ({f}) mais n'est pas à sa place"));
            }
            let trusted = p.starts_with("c:\\windows\\") || p.starts_with("c:\\program files") || known(&p).is_some();
            if !trusted && random_name(stem(&f)) {
                add(&mut a, Level::Warn, format!("nom d'allure aléatoire : {f}"));
            }
            if !trusted {
                if let Some(d) = p.rsplit('\\').nth(1).filter(|d| random_name(d)) {
                    add(&mut a, Level::Warn, format!("dossier d'allure aléatoire : {d}"));
                }
            }
        }
        if let Some(x) = lookalike(&f) {
            add(&mut a, Level::Strong, format!("nom qui imite {x}"));
        }
        let inner = stem(&f);
        if [".pdf", ".doc", ".docx", ".xls", ".xlsx", ".jpg", ".png", ".txt", ".zip", ".mp3", ".mp4"].iter().any(|e| inner.ends_with(e))
            && [".exe", ".scr", ".com", ".bat", ".cmd", ".js", ".vbs", ".pif"].iter().any(|e| f.ends_with(e))
        {
            add(&mut a, Level::Strong, format!("double extension trompeuse : {f}"));
        }
        if f.ends_with(".scr") || f.ends_with(".pif") {
            add(&mut a, Level::Warn, "extension inhabituelle pour un programme lancé automatiquement".into());
        }
    }
    // nom de l'entrée elle-même
    if matches!(i.cat, Cat::Startup | Cat::Services | Cat::Tasks) && i.kind_named() {
        let n = i.name.rsplit('\\').next().unwrap_or(&i.name);
        if i.vendor_place().is_none() && random_name(stem(n)) {
            add(&mut a, Level::Warn, format!("nom d'entrée d'allure aléatoire : {n}"));
        }
    }
    // règles propres à certains emplacements
    let cmd = i.command.trim().to_lowercase();
    if loc.ends_with("Winlogon") {
        if i.name.eq_ignore_ascii_case("Shell") && canon(&cmd) != "explorer.exe" && canon(&cmd) != "c:\\windows\\explorer.exe" {
            add(&mut a, Level::Strong, "Shell devrait être « explorer.exe »".into());
        }
        if i.name.eq_ignore_ascii_case("Userinit") && !matches!(canon(cmd.trim_end_matches([',', ' '])).as_str(), "c:\\windows\\system32\\userinit.exe" | "userinit.exe") {
            add(&mut a, Level::Strong, "Userinit devrait être « C:\\Windows\\system32\\userinit.exe, »".into());
        }
        if i.cat == Cat::Hijacks {
            add(&mut a, Level::Warn, "valeur Winlogon rarement utilisée légitimement".into());
        }
    }
    if loc.starts_with("IFEO") {
        if ACCESS_TOOLS.contains(&i.name.to_lowercase().as_str()) {
            add(&mut a, Level::Strong, format!("{} remplacé : ouvre un accès depuis l'écran de connexion", i.name));
        } else {
            add(&mut a, Level::Warn, format!("lancer {} démarre autre chose à la place", i.name));
        }
    }
    if loc.starts_with("SilentProcessExit") {
        add(&mut a, Level::Warn, format!("lancé à chaque fermeture de {}", i.name));
    }
    if loc.starts_with("AppInit") {
        add(&mut a, if off { Level::Info } else { Level::Warn }, "DLL injectée dans les programmes à fenêtre".into());
    }
    if loc == "AppCertDlls" {
        add(&mut a, Level::Strong, "DLL chargée dans chaque processus : presque jamais légitime".into());
    }
    if loc.starts_with("Session Manager") && i.state == crate::CHKDSK {
        add(&mut a, Level::Info, "chkdsk demandé pour ce disque, sans doute par toi ou par Windows".into());
    } else if loc.starts_with("Session Manager") && i.state != "valeur par défaut" {
        add(&mut a, Level::Warn, "s'exécute avant le chargement de Windows".into());
    }
    if loc.starts_with("Lsa") && !LSA_OK.contains(&stem(&i.name.to_lowercase())) {
        add(&mut a, Level::Strong, "module inconnu chargé par lsass (accès aux mots de passe)".into());
    }
    if loc == "Moniteur d'impression" && !PORT_MONITORS.contains(&file_name(&cmd)) {
        add(&mut a, Level::Info, "moniteur d'impression tiers (pilote d'imprimante ?)".into());
    }
    if loc.contains("Windows\\Load") || loc.contains("Windows\\Run") {
        add(&mut a, Level::Warn, "emplacement hérité de Windows 3.x, rarement légitime".into());
    }
    match loc {
        "hosts" if i.state == "redirection" => {
            let n = i.name.to_lowercase();
            let blocked = i.command == "0.0.0.0" || i.command.starts_with("127.") || i.command == "::1";
            let vital = ["microsoft", "windowsupdate", "kaspersky", "avast", "avg.", "bitdefender", "malwarebytes", "eset", "norton", "mcafee", "sophos", "f-secure", "virustotal", "bleepingcomputer"]
                .iter()
                .any(|x| n.contains(x));
            if blocked && vital {
                add(&mut a, Level::Strong, "bloque un site de sécurité ou de mise à jour".into());
            } else if blocked {
                add(&mut a, Level::Info, "site bloqué (anti-pub ou anti-télémétrie ?)".into());
            } else if private_ip(&i.command) {
                add(&mut a, Level::Info, "nom de machine du réseau local".into());
            } else {
                add(&mut a, Level::Warn, "ce nom est envoyé vers une autre adresse que la sienne".into());
            }
        }
        "Tcpip\\NameServer" | "Tcpip6\\NameServer" => {
            let odd = crate::dns::split(&i.command).any(|x| crate::dns::owner(x).is_none() && !private_ip(x));
            let who = crate::dns::named(&i.command);
            add(&mut a, if odd { Level::Warn } else { Level::Info }, if odd { format!("serveur DNS imposé, inconnu ({who})") } else { format!("DNS réglé à la main : {who}") });
        }
        _ => {}
    }
    if loc.ends_with("Internet Settings") && i.state == "actif" {
        add(&mut a, Level::Warn, "tout le trafic web passe par ce proxy".into());
    }
    a.sort_by(|x, y| y.level.cmp(&x.level));
    a.dedup_by(|x, y| x.why == y.why);
    a
}

impl Item {
    /// L'entrée a un nom choisi par son auteur (pas « Shell », « BootExecute »…).
    fn kind_named(&self) -> bool {
        !self.location.ends_with("Winlogon")
    }
    /// Cible dans Windows ou chez un éditeur connu : un nom bizarre n'y prouve rien.
    fn vendor_place(&self) -> Option<()> {
        let p = canon(self.target.as_deref()?);
        (p.starts_with("c:\\windows\\") || p.starts_with("c:\\program files") || known(&p).is_some()).then_some(())
    }
}

/// Enchaînements de lettres : log2(fréquence / hasard) × 10, appris sur les noms de
/// fichiers d'un Windows 7 et d'un Windows 11. Ligne 0 = début de mot, puis a..z.
#[rustfmt::skip]
const BIGRAMS: [[i8; 26]; 27] = [
    [9, 5, 13, 10, 6, 6, -9, -5, 1, -30, -12, -4, 8, -2, -6, 5, -25, 1, 12, -1, -9, -14, 1, -30, -48, -40],
    [-1, 6, 11, 8, -4, -1, 6, -35, -9, -48, -28, 15, -3, 10, -46, 7, -67, 12, 6, 15, -7, -12, -30, -32, -18, -37],
    [20, 8, 11, 17, 17, 8, -28, -38, 1, -8, -44, 7, -22, -25, 6, -10, -46, 4, -6, -15, -1, -29, -27, -30, -29, -64],
    [14, 1, 6, 3, 16, 3, -48, 8, -5, -44, 2, 3, -12, -14, 20, -7, -62, 0, -4, 11, -7, -36, -34, -34, -20, -62],
    [14, 9, 7, 7, 22, 6, -20, -24, 21, -44, -33, -6, 3, -23, 3, -5, -57, -2, -1, -16, -12, -23, -27, -26, -30, -64],
    [8, -1, 12, 12, 0, 1, -13, -24, -26, -51, -43, 4, -4, 13, -26, -5, -43, 22, 11, 7, -23, -12, -14, -2, -31, -38],
    [14, 9, 12, 10, 14, 14, -15, -22, 16, -52, -47, 1, -19, -35, 12, -15, -72, 3, -3, -5, -14, -28, -19, -16, -27, -57],
    [10, -29, -7, -12, 29, -20, -10, 6, 7, -35, -34, 3, -5, 6, -1, -1, -51, 17, 1, -18, -2, -39, -26, -35, -32, -57],
    [20, -17, -2, -6, 23, -20, -24, -29, 14, -44, -25, -4, -15, -22, 18, 7, -39, -4, -7, 10, -4, -17, -11, -26, -11, -41],
    [13, -5, 9, 4, 3, -11, 3, -40, -35, -51, -38, 6, 4, 25, 12, -2, -58, -6, 6, 6, -35, -9, -46, -26, -68, -12],
    [16, -6, -16, -11, 28, -16, -29, -16, 7, -23, -16, -13, -13, -29, 9, 21, -29, -23, 8, -19, 2, -9, -23, -39, -29, -29],
    [0, 23, -4, 3, 22, -9, -7, -17, 8, -35, -35, -4, 0, -7, -4, -3, -32, -1, 12, -10, -4, -35, -14, -19, -6, -55],
    [12, -17, -14, -1, 21, -25, -14, -24, 22, -48, -35, 9, -16, -25, 23, -3, -68, -22, 0, 1, 1, -18, -27, -27, -16, -50],
    [19, -2, 0, 6, 20, -15, -8, -33, 11, -20, -29, -8, 1, -12, 10, 13, -55, -16, 16, -7, -10, -27, -29, -31, -35, -40],
    [6, -15, 4, 12, 18, -5, 15, -24, 1, -36, -13, -12, -17, -9, -1, -7, -54, -20, 14, 22, -1, -14, -27, -45, -30, -64],
    [-13, -6, 1, -3, -24, -13, 10, -44, -18, -42, -16, 8, 5, 22, 1, 4, -57, 19, 0, 3, 2, -5, 2, -14, -39, -48],
    [20, -20, 1, -4, 13, -19, -28, -4, 11, -57, -28, 10, -12, -10, 9, 4, -47, 18, 4, 7, -4, -35, -24, -35, -22, -24],
    [2, -37, -7, -27, -7, -37, -37, -37, -14, -37, -37, 27, 0, -21, -7, -21, -27, -14, -17, -21, 36, -37, -11, -21, -37, -37],
    [16, -24, -1, 2, 23, -12, -16, -39, 13, -56, -12, -11, 2, -7, 16, -8, -50, -7, 4, 9, -11, -5, -33, -36, -2, -45],
    [1, -11, 9, -2, 19, -16, -28, 6, 10, -41, -8, -11, -4, -21, 0, 7, -13, -8, 8, 20, -4, -5, -15, -33, -9, -55],
    [14, -14, -2, -7, 21, -11, -36, 2, 21, -52, -42, -6, -12, -25, 12, -5, -52, 10, 6, 0, -4, -25, -14, -30, -4, -43],
    [-3, 1, -6, -2, 5, -29, -7, -31, 9, -44, -29, 6, 11, 14, -26, 12, -54, 13, 15, 18, -31, -36, -33, -17, -46, -35],
    [11, -10, 14, -7, 29, -20, -11, -17, 24, -45, -60, -21, -3, -29, -3, -5, -40, -2, 1, -12, -25, -22, -17, -45, -50, -60],
    [12, -9, -6, -2, 12, -10, -25, -3, 22, -51, -19, -1, 10, 2, 7, 1, -35, 2, 13, -9, -3, -19, -15, -41, -51, -38],
    [-4, -11, 6, -8, 8, -13, -9, -18, 8, -41, -12, -9, 4, -18, -21, 19, -35, -11, 6, 27, -6, -28, -19, -16, 4, -51],
    [-2, -5, 2, 7, 3, -9, -18, -14, -13, -35, -25, 15, 3, 8, 3, 21, -41, -7, 19, 0, -9, -21, -14, -28, -41, -18],
    [16, -18, -13, -18, 29, -23, -28, -15, 15, -28, -28, 1, -10, -38, 14, -5, -38, -5, 3, -8, -4, -23, -28, -18, -4, -5],
];
