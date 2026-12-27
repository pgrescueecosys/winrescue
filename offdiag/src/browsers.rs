//! Navigateurs : extensions, moteur de recherche, pages d'accueil, réglages imposés, raccourcis
//! modifiés, sites autorisés à envoyer des notifications.
//!
//! Le Windows est à l'arrêt, donc les profils se lisent directement. Une signature ne prouve
//! rien : un détourneur de recherche peut venir du magasin officiel. On regarde ce que
//! l'extension change et d'où elle vient, pas seulement si elle est signée.

use crate::alert::{Alert, Level};
use crate::fix::{Fix, Step, del};
use crate::{Cat, Item, Machine, child_ci, descend_ci, subkeys, text, vals};
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const C: Cat = Cat::Browsers;

/// Firefox et dérivés : nom, dossier dans AppData\Roaming.
const GECKO: [(&str, &[&str]); 5] = [
    ("Firefox", &["Mozilla", "Firefox"]),
    ("Waterfox", &["Waterfox"]),
    ("LibreWolf", &["librewolf"]),
    ("Floorp", &["Floorp"]),
    ("Zen", &["zen"]),
];

/// Google Docs hors connexion, installée d'office.
const DOCS: &str = "ghbmnnjooekpmoecnnnilnnbdlolhkhi";

/// Registre des extensions dans le profil ; Opera a le sien.
const REGISTERS: [&str; 2] = ["settings", "opsettings"];

/// Modules qu'Opera installe lui-même, comme des extensions ordinaires (page de démarrage,
/// Continue On, Opera AI, Web AI ; dans Opera GX : Twitch, My Games). Retirés, ils reviennent (vu avec
/// Twitch, au 2e lancement). L'identifiant vient de la clé de l'éditeur : il ne s'imite pas.
const OPERA_OWN: [&str; 6] = [
    "aelmefcddnelhophneodelaokjogeemi",
    "iadifhcoomlippfncokcbkajgmhjaglm",
    "blhcicojjhpbkbjkcfmbpjjjndljmfon",
    "ijcflbogjpkmfhbbikopgkcojpdaldjm",
    "jifbgnmbgbdiedhdecealmlgmekpagde",
    "keffaafdbbkncgpoonkimdinpffobgoa",
];

struct Chromium {
    name: &'static str,
    /// Dans AppData\Local, ou Roaming.
    roaming: bool,
    dir: &'static [&'static str],
    /// Sous Software : réglages imposés, puis extensions ajoutées par un programme.
    policy: &'static [&'static str],
    external: &'static [&'static str],
}

const CHROMIUM: [Chromium; 7] = [
    Chromium { name: "Chrome", roaming: false, dir: &["Google", "Chrome", "User Data"], policy: &["Policies", "Google", "Chrome"], external: &["Google", "Chrome", "Extensions"] },
    Chromium { name: "Edge", roaming: false, dir: &["Microsoft", "Edge", "User Data"], policy: &["Policies", "Microsoft", "Edge"], external: &["Microsoft", "Edge", "Extensions"] },
    Chromium { name: "Brave", roaming: false, dir: &["BraveSoftware", "Brave-Browser", "User Data"], policy: &["Policies", "BraveSoftware", "Brave"], external: &["BraveSoftware", "Brave-Browser", "Extensions"] },
    Chromium { name: "Vivaldi", roaming: false, dir: &["Vivaldi", "User Data"], policy: &["Policies", "Vivaldi"], external: &["Vivaldi", "Extensions"] },
    Chromium { name: "Chromium", roaming: false, dir: &["Chromium", "User Data"], policy: &["Policies", "Chromium"], external: &["Chromium", "Extensions"] },
    Chromium { name: "Opera", roaming: true, dir: &["Opera Software", "Opera Stable"], policy: &["Policies", "Opera Software", "Opera"], external: &["Opera Software", "Extensions"] },
    Chromium { name: "Opera GX", roaming: true, dir: &["Opera Software", "Opera GX Stable"], policy: &[], external: &[] },
];

/// Programmes des navigateurs, pour repérer leurs raccourcis.
const EXES: [&str; 13] =
    ["firefox.exe", "chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe", "launcher.exe", "iexplore.exe", "waterfox.exe", "librewolf.exe", "chromium.exe", "arc.exe", "dia.exe"];

fn warn(why: impl Into<String>) -> Alert {
    Alert { level: Level::Warn, why: why.into() }
}
fn info(why: impl Into<String>) -> Alert {
    Alert { level: Level::Info, why: why.into() }
}

// ───────────────────────── lecture ─────────────────────────

/// Bloc LZ4 (sans en-tête), taille finale connue.
fn lz4(d: &[u8], size: usize) -> Option<Vec<u8>> {
    let mut out: Vec<u8> = Vec::with_capacity(size.min(64 << 20));
    let mut i = 0;
    let more = |i: &mut usize, n: usize| -> Option<usize> {
        let mut n = n;
        if n == 15 {
            loop {
                let b = *d.get(*i)? as usize;
                *i += 1;
                n += b;
                if b != 255 {
                    break;
                }
            }
        }
        Some(n)
    };
    while i < d.len() {
        let t = d[i] as usize;
        i += 1;
        let n = more(&mut i, t >> 4)?;
        out.extend(d.get(i..i.checked_add(n)?)?);
        i += n;
        if i >= d.len() {
            break; // la dernière suite n'a pas de copie
        }
        let off = u16::from_le_bytes([*d.get(i)?, *d.get(i + 1)?]) as usize;
        i += 2;
        let n = more(&mut i, t & 15)? + 4;
        if off == 0 || off > out.len() || out.len() + n > size {
            return None;
        }
        for _ in 0..n {
            out.push(out[out.len() - off]);
        }
    }
    (out.len() == size).then_some(out)
}

/// JSON, y compris compressé à la façon de Mozilla (« .mozlz4 »).
fn json(p: &Path) -> Option<Value> {
    crate::progress::at(p);
    if std::fs::metadata(p).ok()?.len() > 128 << 20 {
        return None;
    }
    let d = hive::paged::read(p).ok()?;
    let d = match d.strip_prefix(b"mozLz40\0") {
        Some(r) => lz4(r.get(4..)?, u32::from_le_bytes(r[..4].try_into().ok()?) as usize)?,
        None => d,
    };
    let s = d.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&d);
    serde_json::from_slice(s).ok()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or("")
}

fn dirs(p: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = std::fs::read_dir(p).into_iter().flatten().flatten().map(|e| e.path()).filter(|p| p.is_dir()).collect();
    v.sort();
    v
}

/// Site d'une adresse, sans « www. ».
pub(crate) fn host(url: &str) -> &str {
    let r = url.split_once("://").map_or(url, |x| x.1);
    let h = r.split(['/', '?', '#', ',']).next().unwrap_or("");
    let h = h.rsplit('@').next().unwrap_or(h);
    let h = h.split(':').next().unwrap_or(h);
    h.strip_prefix("www.").unwrap_or(h)
}

/// Adresse avec les marques d'une campagne publicitaire.
pub(crate) fn from_ad(url: &str) -> bool {
    let q = url.split_once('?').map_or("", |x| x.1).to_lowercase();
    q.split('&').any(|p| ["gclid=", "gad_source=", "msclkid=", "fbclid=", "utm_campaign="].iter().any(|k| p.starts_with(k)))
}

/// Moteurs connus ; sans point : quel que soit le pays (google.fr, google.co.uk).
const ENGINES: [&str; 14] = [
    "google", "bing.com", "duckduckgo.com", "qwant.com", "ecosia.org", "startpage.com", "search.brave.com", "yahoo", "yandex", "perplexity.ai", "wikipedia.org", "lilo.org", "kagi.com", "baidu.com",
];

/// Ce qu'on peut reprocher à un moteur de recherche, d'après son adresse.
fn engine_alert(url: &str) -> Option<Alert> {
    let h = host(url);
    let parts: Vec<&str> = h.split('.').collect();
    let known = ENGINES.iter().any(|e| {
        h == *e || h.ends_with(&format!(".{e}")) || !e.contains('.') && parts.iter().rposition(|p| p == e).is_some_and(|i| (1..=2).contains(&(parts.len() - 1 - i)) && parts[i + 1..].iter().all(|p| p.len() <= 3))
    });
    let low = url.to_lowercase();
    if h.contains("yahoo") && (low.contains("hspart=") || low.contains("hsimp=")) {
        return Some(warn("recherche Yahoo affiliée : l'auteur est payé à chaque recherche, montage courant des détourneurs"));
    }
    (!known && !h.is_empty() && !url.starts_with('{')).then(|| warn(format!("moteur de recherche inconnu ({h})")))
}

// ───────────────────────── Firefox ─────────────────────────

/// `user_pref("clé", valeur);` → (clé, valeur, ligne entière)
fn prefs(p: &Path) -> Vec<(String, Value, String)> {
    let d = hive::paged::read(p).unwrap_or_default();
    String::from_utf8_lossy(&d)
        .lines()
        .filter_map(|l| {
            let r = l.trim().strip_prefix("user_pref(")?;
            let r = &r[..r.rfind(')')?];
            let v: Vec<Value> = serde_json::from_str(&format!("[{r}]")).ok()?;
            Some((v.first()?.as_str()?.to_string(), v.get(1)?.clone(), l.to_string()))
        })
        .collect()
}

fn plain(v: &Value) -> String {
    v.as_str().map_or_else(|| v.to_string(), String::from)
}

/// Programmes d'un navigateur, tels qu'un raccourci les nomme.
fn exes(browser: &str) -> Vec<String> {
    match browser {
        "Chromium" => vec!["\\chrome.exe".into()],
        "Edge" => vec!["\\msedge.exe".into()],
        "Opera" | "Opera GX" => vec!["\\opera.exe".into(), "\\launcher.exe".into()],
        b => vec![format!("\\{}.exe", b.to_lowercase())],
    }
}

/// Dérivés de Chrome absents de la liste (Arc, Dia, versions bêta…) : tout dossier « User Data »
/// qui contient un vrai profil. Les programmes qui embarquent Chromium n'ont pas cette forme.
fn others(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    crate::progress::at(dir);
    for p in dirs(dir) {
        let n = p.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
        if n == "user data" {
            if p.join("Local State").is_file() && p.join("Default").join("Preferences").is_file() {
                out.push(p);
            }
        } else if depth > 0 && !p.is_symlink() && !["temp", "packages"].contains(&n.as_str()) {
            others(&p, depth - 1, out);
        }
    }
}

/// Moteur d'origine ; vide : inconnu.
fn first_engine(browser: &str) -> &'static str {
    match browser {
        "Chrome" | "Chromium" | "Opera" | "Opera GX" => "google.com",
        "Edge" => "bing.com",
        "Brave" => "search.brave.com",
        // vu en France ; ailleurs Vivaldi peut en proposer un autre, qui restera affiché
        "Vivaldi" => "startpage.com",
        _ => "",
    }
}

/// Le moteur choisi est-il celui d'origine ? `prepopulate_id` à 0 : ajouté à la main ou par un
/// programme, même s'il mène au bon site (lien affilié).
fn is_first_engine(browser: &str, t: &Value) -> bool {
    let (url, first) = (s(t, "url"), first_engine(browser));
    let h = host(url);
    t["prepopulate_id"].as_i64().unwrap_or(0) > 0
        && !first.is_empty()
        && engine_alert(url).is_none()
        && (h == first || first == "google.com" && (url.starts_with("{google:") || h.strip_prefix("google.").is_some_and(|t| t.len() <= 6)))
}

/// Une ligne par profil : ce qui a été vérifié et n'a pas bougé.
fn unchanged(loc: &str, dir: &str, kept: &[String], out: &mut Vec<Item>) {
    if kept.is_empty() {
        return;
    }
    out.push(Item {
        cat: C,
        location: loc.into(),
        name: "Réglages d'origine".into(),
        command: kept.join(", "),
        details: vec![("Profil".into(), dir.into())],
        unchanged: true,
        fix: Fix::no("rien à corriger : ce sont les réglages du navigateur"),
        ..Default::default()
    });
}

/// Nom affiché de chaque profil : le navigateur seul s'il n'y en a qu'un, sinon « Chrome (Travail) ».
fn labels(browser: &str, found: Vec<(PathBuf, String)>) -> Vec<(PathBuf, String)> {
    let clean = |s: &str| s.replace(['[', ']'], "").trim().to_string();
    let names: Vec<String> = found.iter().map(|f| clean(&f.1)).collect();
    let one = found.len() == 1;
    found
        .into_iter()
        .enumerate()
        .map(|(i, (p, _))| {
            let dir = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let twin = names.iter().filter(|n| **n == names[i]).count() > 1;
            let l = match names[i].as_str() {
                _ if one => browser.to_string(),
                "" => format!("{browser} ({dir})"),
                n if twin && n != dir => format!("{browser} ({n}, {dir})"),
                n => format!("{browser} ({n})"),
            };
            (p, l)
        })
        .collect()
}

/// Navigateur d'un nom affiché, sans le profil.
fn base(label: &str) -> &str {
    label.split(" (").next().unwrap_or(label)
}

/// Profils d'un dérivé de Chrome, avec le nom que l'utilisateur leur voit.
fn chrome_profiles(browser: &str, root: &Path) -> Vec<(PathBuf, String)> {
    let state = json(&root.join("Local State")).unwrap_or_default();
    // Opera range son profil à la racine, les autres dans Default, Profile 1…
    let found = std::iter::once(root.to_path_buf())
        .chain(dirs(root))
        .filter(|p| p.join("Preferences").is_file())
        .filter_map(|p| {
            let dir = p.file_name().unwrap_or_default().to_string_lossy().into_owned();
            let name = match dir.as_str() {
                "System Profile" => return None, // fenêtre de choix du profil : on n'y navigue pas
                "Guest Profile" => "invité",
                d => s(&state["profile"]["info_cache"][d], "name"),
            };
            Some((p, name.to_string()))
        })
        .collect();
    labels(browser, found)
}

fn firefox(name: &str, user: &str, prof: &Path, out: &mut Vec<Item>) {
    let loc = format!("{user} · {name}");
    let dir = prof.file_name().unwrap_or_default().to_string_lossy().into_owned();
    // qui change quoi : extension → effets
    let mut acts: BTreeMap<String, Vec<Alert>> = BTreeMap::new();
    let mut own_engine: Option<(String, String)> = None;
    let mut picked: Option<String> = None;
    let mut kept: Vec<String> = Vec::new();
    let search = prof.join("search.json.mozlz4");
    if let Some(j) = json(&search) {
        let id = s(&j["metaData"], "defaultEngineId");
        if id.is_empty() && s(&j["metaData"], "current").is_empty() {
            kept.push("moteur de recherche".into());
        }
        // livré avec Firefox, mais pas celui d'origine
        if let Some(e) = j["engines"].as_array().into_iter().flatten().find(|e| !id.is_empty() && s(e, "id") == id && e["_isConfigEngine"] == true) {
            picked = Some(if s(e, "_name").is_empty() { id } else { s(e, "_name") }.to_string());
        }
        if let Some(e) = j["engines"].as_array().into_iter().flatten().find(|e| !id.is_empty() && s(e, "id") == id && e["_isConfigEngine"] != true) {
            let url = e["_urls"].as_array().into_iter().flatten().find(|u| !s(u, "type").contains("suggestions")).map_or("", |u| s(u, "template"));
            match s(e, "_extensionID") {
                "" => own_engine = Some((s(e, "_name").into(), url.into())),
                x => {
                    let a = acts.entry(x.into()).or_default();
                    a.push(warn(format!("remplace le moteur de recherche par défaut par « {} »", s(e, "_name"))));
                    a.extend(engine_alert(url));
                }
            }
        }
    }
    if let Some(j) = json(&prof.join("extension-settings.json")) {
        for (kind, set, why) in [("prefs", "homepage_override", "remplace la page d'accueil"), ("url_overrides", "newTabURL", "remplace la page « nouvel onglet »")] {
            if let Some(x) = j[kind][set]["precedenceList"].as_array().into_iter().flatten().find(|x| x["enabled"] == true) {
                acts.entry(s(x, "id").into()).or_default().push(warn(why));
            }
        }
    }
    let ext_home = acts.values().flatten().any(|a| a.why.starts_with("remplace la page"));
    for a in json(&prof.join("extensions.json")).as_ref().and_then(|j| j["addons"].as_array()).into_iter().flatten() {
        let place = s(a, "location");
        if s(a, "type") != "extension" || place.starts_with("app-builtin") || place.starts_with("app-system") {
            continue;
        }
        let id = s(a, "id");
        // livrée par Mozilla et signée comme telle (3 : système)
        let mozilla = id.ends_with("@mozilla.org") || id.ends_with("@mozilla.com");
        let signed = a["signedState"].as_i64().unwrap_or(0);
        let mut alerts = acts.remove(id).unwrap_or_default();
        let from = s(&a["installTelemetryInfo"], "sourceURL");
        if from_ad(from) {
            alerts.push(warn(format!("installée depuis {}, en passant par une publicité", host(from))));
        }
        if signed <= 0 {
            alerts.push(warn("extension non signée par Mozilla"));
        }
        if a["foreignInstall"] == true || place != "app-profile" {
            alerts.push(warn("ajoutée par un programme, pas depuis Firefox"));
        }
        let perms = &a["userPermissions"];
        let list = |k: &str| perms[k].as_array().into_iter().flatten().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ");
        if perms["origins"].as_array().is_some_and(|o| o.iter().any(|x| matches!(x.as_str(), Some("<all_urls>" | "*://*/*")))) {
            alerts.push(info("peut lire et modifier toutes les pages"));
        }
        let mut details = vec![("Version".into(), s(a, "version").into()), ("Profil".into(), dir.clone())];
        if let Some(t) = a["installDate"].as_i64() {
            details.push(("Installée le".into(), crate::disk::fmt_unix(t / 1000)));
        }
        for (k, v) in [("Page d'origine", from.split('?').next().unwrap_or("").to_string()), ("Téléchargée de", s(a, "sourceURI").into()), ("Autorisations", list("permissions")), ("Sites", list("origins")), ("Données déclarées collectées", list("data_collection"))] {
            if !v.is_empty() {
                details.push((k.into(), v));
            }
        }
        let file = s(a, "path").rsplit(['\\', '/']).next().unwrap_or("");
        let real = Some(file).filter(|f| !f.is_empty()).and_then(|f| descend_ci(prof, &["extensions", f]));
        if place == "app-profile" && !file.is_empty() && real.is_none() {
            continue; // fichier retiré : Firefox effacera la fiche au prochain démarrage
        }
        let trace = real.as_ref().map(|f| f.display().to_string());
        let fix = match real {
            _ if mozilla && signed >= 2 => Fix::no("fournie par Mozilla"),
            Some(f) if place == "app-profile" => Fix::new("mettre l'extension de côté : Firefox l'oublie au prochain démarrage, avec ses réglages", vec![Step::Quarantine(f)]),
            _ => Fix::no("fichier de l'extension hors du profil"),
        };
        out.push(Item {
            cat: C,
            location: loc.clone(),
            name: s(&a["defaultLocale"], "name").to_string(),
            command: id.into(),
            state: if a["active"] == true { "extension active" } else { "extension désactivée" }.into(),
            details,
            alerts,
            standard: mozilla && signed >= 2,
            trace,
            fix,
            ..Default::default()
        });
    }
    let set = |name: &str, command: String, alerts: Vec<Alert>, fix: Fix, out: &mut Vec<Item>| {
        out.push(Item { cat: C, location: loc.clone(), name: name.into(), command, alerts, fix, details: vec![("Profil".into(), dir.clone())], ..Default::default() })
    };
    if let Some((n, url)) = own_engine {
        set("Moteur de recherche", format!("{n} ({})", host(&url)), engine_alert(&url).into_iter().collect(), Fix::no("à changer dans Firefox : Paramètres → Recherche"), out);
    }
    if let Some(n) = picked {
        set("Moteur de recherche", n, vec![info("choisi par l'utilisateur, ou par un programme")], Fix::no("à changer dans Firefox : Paramètres → Recherche"), out);
    }
    let (pj, uj) = (prof.join("prefs.js"), prof.join("user.js"));
    let forced = prefs(&uj);
    let normal = prefs(&pj);
    if !normal.is_empty() && forced.is_empty() {
        let has = |k: &str| normal.iter().any(|n| n.0 == k);
        if !has("browser.startup.homepage") && !ext_home {
            kept.push("page d'accueil et de démarrage".into());
        }
        // 5 : réglages du système, la valeur d'origine
        if normal.iter().find(|n| n.0 == "network.proxy.type").is_none_or(|n| n.1 == 5) {
            kept.push("proxy".into());
        }
        unchanged(&loc, &dir, &kept, out);
    }
    for (k, v, line) in &normal {
        let val = plain(v);
        let label = match k.as_str() {
            "browser.startup.homepage" if !val.split('|').all(|u| u.starts_with("about:") || u.is_empty()) => "Page d'accueil",
            "network.proxy.autoconfig_url" if normal.iter().any(|(k, v, _)| k == "network.proxy.type" && v == 2) => "Proxy (script)",
            "network.proxy.http" if normal.iter().any(|(k, v, _)| k == "network.proxy.type" && v == 1) => "Proxy",
            _ => continue,
        };
        let mut steps = vec![Step::DropLine { file: pj.clone(), line: line.clone() }];
        steps.extend(forced.iter().filter(|f| f.0 == *k).map(|f| Step::DropLine { file: uj.clone(), line: f.2.clone() }));
        let a = if label == "Page d'accueil" { info("choisie par l'utilisateur, ou par un programme") } else { warn("tout le trafic de Firefox passe par là") };
        set(label, val, vec![a], Fix::new("retirer ce réglage : Firefox reprend sa valeur d'origine", steps), out);
    }
    if !forced.is_empty() {
        let mut why = vec![info("réglages réappliqués à chaque démarrage de Firefox : courant chez les connaisseurs, sinon à vérifier")];
        if forced.iter().any(|(k, _, _)| k == "browser.startup.homepage" || k.starts_with("network.proxy.") || k.starts_with("browser.search.") || k == "xpinstall.signatures.required") {
            why = vec![warn("impose à chaque démarrage la page d'accueil, la recherche, le proxy ou la signature des extensions")];
        }
        set("user.js", format!("{} réglage(s)", forced.len()), why, Fix::new("mettre user.js de côté", vec![Step::Quarantine(uj)]), out);
    }
}

// ───────────────────────── Chrome, Edge et dérivés ─────────────────────────

/// Nom traduit d'une extension (« __MSG_nom__ »).
fn message(dir: &Path, man: &Value, raw: &str) -> String {
    let Some(k) = raw.strip_prefix("__MSG_").and_then(|r| r.strip_suffix("__")) else { return raw.into() };
    for l in ["fr", s(man, "default_locale"), "en"] {
        if let Some(j) = (!l.is_empty()).then(|| descend_ci(dir, &["_locales", l, "messages.json"])).flatten().and_then(|p| json(&p)) {
            if let Some((_, v)) = j.as_object().into_iter().flatten().find(|(n, _)| n.eq_ignore_ascii_case(k)) {
                return s(v, "message").into();
            }
        }
    }
    raw.into()
}

/// Date Chromium (microsecondes depuis 1601, en texte).
fn webkit(v: &Value) -> Option<String> {
    let t: i64 = v.as_str()?.parse().ok()?;
    (t > 0).then(|| crate::disk::fmt_unix(t / 1_000_000 - 11_644_473_600))
}

fn chromium(name: &str, user: &str, prof: &Path, out: &mut Vec<Item>) {
    let loc = format!("{user} · {name}");
    let dir = prof.file_name().unwrap_or_default().to_string_lossy().into_owned();
    // le même réglage est dans l'un ou l'autre fichier selon la version ; le protégé d'abord
    let names = ["Secure Preferences", "Preferences"];
    let files: Vec<Value> = names.iter().filter_map(|f| json(&prof.join(f))).collect();
    // un fichier illisible : on ne peut rien promettre
    let whole = files.len() == names.iter().filter(|f| prof.join(f).exists()).count();
    let mut kept: Vec<String> = Vec::new();
    // une extension active qui remplace le moteur, ou les pages
    let (mut ext_engine, mut ext_pages) = (false, false);
    let mut seen: Vec<String> = Vec::new();
    for (id, e) in REGISTERS.iter().flat_map(|r| files.iter().filter_map(|j| j["extensions"][*r].as_object())).flatten() {
        // 5 et 10 : livrées avec le navigateur
        let place = e["location"].as_i64().unwrap_or(0);
        if place == 0 || matches!(place, 5 | 10) || seen.contains(id) {
            continue;
        }
        seen.push(id.clone());
        let base = descend_ci(prof, &["Extensions", id]);
        let path = s(e, "path");
        let files = base.as_ref().and_then(|b| {
            path.rsplit(['\\', '/']).next().filter(|v| !v.is_empty()).and_then(|v| child_ci(b, v)).or_else(|| dirs(b).pop())
        });
        let man = match (&e["manifest"], &files) {
            (m, _) if m.is_object() => m.clone(),
            (_, Some(f)) => json(&f.join("manifest.json")).unwrap_or_default(),
            _ => Value::Null,
        };
        if man.is_null() && base.is_none() && place != 4 {
            continue; // fiche d'une extension déjà partie
        }
        let title = files.as_ref().map_or_else(|| s(&man, "name").to_string(), |f| message(f, &man, s(&man, "name")));
        let mut alerts = Vec::new();
        let o = &man["chrome_settings_overrides"];
        if o["search_provider"].is_object() {
            alerts.push(warn(format!("remplace le moteur de recherche par « {} »", s(&o["search_provider"], "name"))));
            alerts.extend(engine_alert(s(&o["search_provider"], "search_url")));
        }
        if o["homepage"].is_string() || o["startup_pages"].is_array() {
            alerts.push(warn("remplace la page d'accueil ou de démarrage"));
        }
        if man["chrome_url_overrides"]["newtab"].is_string() {
            alerts.push(warn("remplace la page « nouvel onglet »"));
        }
        let opera = name.starts_with("Opera") && OPERA_OWN.contains(&id.as_str());
        match place {
            // Google Docs hors connexion : Edge et Chrome la posent eux-mêmes, par cette voie
            2 | 3 | 6 if id == DOCS || opera => {}
            2 | 3 | 6 => alerts.push(warn("ajoutée par un programme, pas depuis le navigateur")),
            4 | 8 => alerts.push(warn("chargée depuis un dossier du disque, sans passer par le magasin")),
            7 | 9 => alerts.push(warn("imposée par un réglage d'entreprise : impossible à retirer depuis le navigateur")),
            _ if e["from_webstore"] == false => alerts.push(warn("ne vient pas du magasin officiel")),
            _ => {}
        }
        let sites = |k: &str| man[k].as_array().into_iter().flatten().filter_map(|x| x.as_str()).any(|x| matches!(x, "<all_urls>" | "*://*/*" | "http://*/*" | "https://*/*"));
        if sites("permissions") || sites("host_permissions") {
            alerts.push(info("peut lire et modifier toutes les pages"));
        }
        let own = id == DOCS || opera;
        if own {
            alerts.retain(|a| a.level > Level::Info);
        }
        let off = e["state"] == 0 || e["disable_reasons"].as_array().is_some_and(|a| !a.is_empty()) || e["disable_reasons"].as_i64().is_some_and(|n| n != 0);
        if !off {
            ext_engine |= o["search_provider"].is_object();
            ext_pages |= o["homepage"].is_string() || o["startup_pages"].is_array();
        }
        let mut details = vec![("Version".into(), s(&man, "version").into()), ("Profil".into(), dir.clone())];
        if let Some(t) = webkit(&e["first_install_time"]).or_else(|| webkit(&e["install_time"])) {
            details.push(("Installée le".into(), t));
        }
        let perms: Vec<&str> = ["permissions", "host_permissions"].iter().flat_map(|k| man[*k].as_array().into_iter().flatten()).filter_map(|x| x.as_str()).collect();
        if !perms.is_empty() {
            details.push(("Autorisations".into(), perms.join(", ")));
        }
        if place == 4 {
            details.push(("Dossier".into(), path.into()));
        }
        let trace = base.as_ref().map(|b| b.display().to_string());
        let fix = match base {
            _ if opera => Fix::no("module d'Opera : il le réinstalle tout seul ; se masque dans les réglages d'Opera"),
            _ if matches!(place, 7 | 9) => Fix::no("retire d'abord le réglage qui l'impose (« ExtensionInstallForcelist » ou « ExtensionSettings »)"),
            _ => {
                // l'inscription d'abord : sans elle, le navigateur croit l'extension abîmée et propose de la réparer
                let mut steps = Vec::new();
                for file in names.iter().filter_map(|f| child_ci(prof, f)) {
                    let Some(j) = json(&file) else { continue };
                    for r in REGISTERS.iter().filter(|r| j["extensions"][**r].get(id).is_some()) {
                        steps.push(Step::DropJson { file: file.clone(), path: vec!["extensions".into(), r.to_string(), id.clone()] });
                    }
                }
                steps.extend(base.map(Step::Quarantine));
                Fix::new("désinscrire l'extension et mettre ses fichiers de côté ; si le compte est synchronisé, elle peut revenir", steps)
            }
        };
        out.push(Item {
            cat: C,
            location: loc.clone(),
            name: if title.is_empty() { "(sans nom)".into() } else { title },
            command: id.clone(),
            state: if off { "extension désactivée" } else { "extension active" }.into(),
            details,
            standard: alerts.is_empty() && own,
            trace,
            alerts,
            fix,
            ..Default::default()
        });
    }
    // Chromium scelle ces réglages avec une clé propre au PC : une valeur changée serait refusée.
    // Une valeur absente, elle, est admise, et il reprend celle d'origine. On ne fait donc que retirer.
    let mut set = |name: &str, command: String, alerts: Vec<Alert>, paths: &[&[&str]]| {
        let mut steps = Vec::new();
        for file in names.iter().filter_map(|f| child_ci(prof, f)) {
            let Some(j) = json(&file) else { continue };
            for p in paths.iter().filter(|p| p.iter().try_fold(&j, |j, k| j.get(k)).is_some()) {
                steps.push(Step::DropJson { file: file.clone(), path: p.iter().map(|s| s.to_string()).collect() });
            }
        }
        let fix = Fix::new("retirer ce réglage : le navigateur reprend celui d'origine ; si le compte est synchronisé, il peut revenir", steps);
        out.push(Item { cat: C, location: loc.clone(), name: name.into(), command, alerts, fix, details: vec![("Profil".into(), dir.clone())], ..Default::default() })
    };
    let engine = files.iter().map(|j| &j["default_search_provider_data"]["template_url_data"]).find(|t| t["url"].is_string());
    if engine.is_none_or(|t| is_first_engine(base(name), t)) {
        if !ext_engine {
            kept.push(engine.map_or("moteur de recherche".into(), |t| format!("moteur de recherche ({})", s(t, "short_name"))));
        }
    } else if let Some(t) = engine {
        let a = engine_alert(s(t, "url")).unwrap_or_else(|| info("choisi par l'utilisateur, ou par un programme"));
        // Edge garde un double en clair, dont il se sert si l'original manque
        let paths: [&[&str]; 3] = [
            &["default_search_provider_data", "template_url_data"],
            &["default_search_provider_data", "mirrored_template_url_data"],
            &["default_search_provider", "guid"],
        ];
        set("Moteur de recherche", format!("{} ({})", s(t, "short_name"), host(s(t, "url"))), vec![a], &paths);
    }
    let home = files.iter().find(|j| j["homepage"].as_str().is_some_and(|h| h.contains("://"))).filter(|_| !files.iter().any(|j| j["homepage_is_newtabpage"] == true));
    match home {
        Some(j) => set("Page d'accueil", s(j, "homepage").into(), vec![info("choisie par l'utilisateur, ou par un programme")], &[&["homepage"], &["homepage_is_newtabpage"]]),
        None if !ext_pages => kept.push("page d'accueil".into()),
        None => {}
    }
    let mut urls: Vec<&str> = Vec::new();
    if files.iter().any(|j| matches!(j["session"]["restore_on_startup"].as_i64(), Some(4 | 6))) {
        urls = files.iter().filter_map(|j| j["session"]["startup_urls"].as_array()).next().into_iter().flatten().filter_map(|u| u.as_str()).collect();
    }
    if !urls.is_empty() {
        set("Page de démarrage", urls.join(" · "), vec![info("ouverte à chaque démarrage du navigateur")], &[&["session", "restore_on_startup"], &["session", "startup_urls"]]);
    } else if !ext_pages {
        kept.push("page de démarrage".into());
    }
    if whole && !files.is_empty() {
        unchanged(&loc, &dir, &kept, out);
    }
    let mut sites: Vec<&str> = files
        .iter()
        .filter_map(|j| j["profile"]["content_settings"]["exceptions"]["notifications"].as_object())
        .flatten()
        .filter(|(_, v)| v["setting"] == 1)
        .map(|(k, _)| host(k))
        .collect();
    sites.sort();
    sites.dedup();
    for h in sites {
        out.push(Item {
            cat: C,
            location: loc.clone(),
            name: "Notifications".into(),
            command: h.into(),
            state: "autorisées".into(),
            alerts: vec![info("ce site peut afficher des messages sur le bureau : source courante de fausses alertes de virus")],
            fix: Fix::no("à retirer dans le navigateur : Paramètres → Notifications"),
            details: vec![("Profil".into(), dir.clone())],
            ..Default::default()
        });
    }
}

// ───────────────────────── registre et raccourcis ─────────────────────────

/// Réglages imposés qui servent à détourner un navigateur.
fn policy_alert(name: &str) -> Alert {
    let n = name.to_lowercase();
    for (k, why) in [
        ("extensioninstallforcelist", "installe une extension de force, impossible à retirer depuis le navigateur"),
        ("extensionsettings", "impose ou bloque des extensions"),
        ("extensions", "impose ou bloque des extensions"),
        ("homepage", "impose la page d'accueil"),
        ("newtabpage", "impose la page « nouvel onglet »"),
        ("restoreonstartup", "impose les pages de démarrage"),
        ("defaultsearchprovider", "impose le moteur de recherche"),
        ("searchengines", "impose le moteur de recherche"),
        ("proxy", "fait passer tout le trafic du navigateur par un proxy"),
        ("certificates", "ajoute un certificat : peut servir à lire le trafic chiffré"),
    ] {
        if n.starts_with(k) {
            return warn(why);
        }
    }
    info("réglage imposé (« géré par votre organisation ») : normal sur un PC d'entreprise")
}

fn policies(m: &Machine, browser: &str, key: &[&str], out: &mut Vec<Item>) {
    if key.is_empty() {
        return;
    }
    for (si, slot) in m.st.slots.iter().enumerate().filter(|(_, s)| !s.template) {
        let root: Vec<&str> = if si == 0 { key.to_vec() } else { std::iter::once("Software").chain(key.iter().copied()).collect() };
        // la clé et ses sous-clés (listes numérotées)
        let mut todo: Vec<Vec<String>> = vec![root.iter().map(|s| s.to_string()).collect()];
        while let Some(p) = todo.pop() {
            let pr: Vec<&str> = p.iter().map(String::as_str).collect();
            let sub = p[root.len()..].join("\\");
            if p.len() < root.len() + 4 {
                todo.extend(subkeys(&slot.hive, &pr).into_iter().map(|k| p.iter().cloned().chain([k]).collect()));
            }
            for v in vals(&slot.hive, &pr) {
                let name = if sub.is_empty() { v.name.clone() } else { format!("{sub}\\{}", v.name) };
                out.push(Item {
                    cat: C,
                    location: format!("{} · {browser} (réglage imposé)", if si == 0 { "Tous" } else { &slot.label }),
                    alerts: vec![policy_alert(&name)],
                    name,
                    command: text(&v),
                    fix: Fix::new("supprimer ce réglage imposé", vec![del(&m.hive_id(si), &pr, &v.name)]),
                    ..Default::default()
                });
            }
        }
    }
}

/// Extensions qu'un programme demande au navigateur d'ajouter.
fn external(m: &Machine, browser: &str, key: &[&str], out: &mut Vec<Item>) {
    if key.is_empty() {
        return;
    }
    for (si, slot) in m.st.slots.iter().enumerate().filter(|(_, s)| !s.template) {
        let roots: Vec<Vec<&str>> = if si == 0 { vec![vec![], vec!["WOW6432Node"]] } else { vec![vec!["Software"]] };
        for r in roots {
            let k: Vec<&str> = r.iter().chain(key).copied().collect();
            for id in subkeys(&slot.hive, &k) {
                let p: Vec<&str> = k.iter().copied().chain([id.as_str()]).collect();
                let v = vals(&slot.hive, &p);
                let get = |n: &str| v.iter().find(|v| v.name.eq_ignore_ascii_case(n)).map(text).unwrap_or_default();
                let from = [get("update_url"), get("path")].into_iter().find(|s| !s.is_empty()).unwrap_or_default();
                out.push(Item {
                    cat: C,
                    location: format!("{} · {browser} (ajout par un programme)", if si == 0 { "Tous" } else { &slot.label }),
                    name: id.clone(),
                    command: from,
                    alerts: vec![info("un programme installé propose cette extension au navigateur (antivirus, gestionnaire de mots de passe… ou adware)")],
                    fix: Fix::new("ne plus proposer cette extension", vec![crate::fix::del_key(&m.hive_id(si), &p)]),
                    ..Default::default()
                });
            }
        }
    }
}

fn links(d: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    crate::progress::at(d);
    for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
        let p = e.path();
        let Ok(t) = e.file_type() else { continue };
        if t.is_dir() && depth > 0 {
            links(&p, depth - 1, out);
        } else if t.is_file() && p.extension().is_some_and(|x| x.eq_ignore_ascii_case("lnk")) {
            out.push(p);
        }
    }
}

fn shortcuts(m: &Machine, out: &mut Vec<Item>) {
    let Some(vol) = &m.st.vol else { return };
    let start: &[&str] = &["Microsoft", "Windows", "Start Menu"];
    let mut roots: Vec<(String, Option<PathBuf>, usize)> = vec![
        ("Tous".into(), descend_ci(vol, &["Users", "Public", "Desktop"]), 0),
        ("Tous".into(), descend_ci(vol, &["ProgramData"]).and_then(|p| descend_ci(&p, start)), 3),
    ];
    for s in m.st.slots.iter().skip(1).filter(|s| !s.template) {
        let Some(p) = &s.profile else { continue };
        for (d, n) in [(&["Desktop"][..], 0), (&["OneDrive", "Desktop"], 0), (&["OneDrive", "Bureau"], 0), (&["AppData", "Roaming", "Microsoft", "Internet Explorer", "Quick Launch"], 3)] {
            roots.push((s.label.clone(), descend_ci(p, d), n));
        }
        roots.push((s.label.clone(), descend_ci(p, &["AppData", "Roaming"]).and_then(|p| descend_ci(&p, start)), 3));
    }
    for (who, dir, depth) in roots {
        let mut v = Vec::new();
        if let Some(d) = &dir {
            links(d, depth, &mut v);
        }
        v.sort();
        for p in v {
            crate::progress::at(&p);
            let Some((target, args)) = hive::paged::read(&p).ok().and_then(|d| hive::startup::read_lnk(&d)) else { continue };
            let exe = target.rsplit(['\\', '/']).next().unwrap_or("").to_lowercase();
            if !EXES.contains(&exe.as_str()) {
                continue;
            }
            let low = args.to_lowercase();
            let mut alerts = Vec::new();
            // « --app=https://… » : application web posée sur le bureau, normal
            if low.split_whitespace().any(|a| a.trim_matches('"').starts_with("http")) {
                alerts.push(warn("ouvre toujours cette page au lancement : raccourci modifié ?"));
            }
            for (k, why) in [
                ("--load-extension", "charge une extension en cachette"),
                ("--proxy-", "fait passer le trafic par un proxy"),
                ("--disable-web-security", "coupe les protections du navigateur"),
                ("--ignore-certificate-errors", "ignore les certificats invalides"),
                ("--remote-debugging", "laisse un programme piloter le navigateur"),
            ] {
                if low.contains(k) {
                    alerts.push(Alert { level: Level::Strong, why: why.into() });
                }
            }
            if alerts.is_empty() {
                continue;
            }
            out.push(Item {
                cat: C,
                location: format!("{who} · raccourci"),
                name: p.file_name().unwrap_or_default().to_string_lossy().into_owned(),
                command: format!("{target} {args}"),
                alerts,
                details: vec![("Raccourci".into(), p.strip_prefix(vol).unwrap_or(&p).display().to_string())],
                fix: Fix::new("mettre ce raccourci de côté (à recréer ensuite depuis le menu Démarrer)", vec![Step::Quarantine(p)]),
                ..Default::default()
            });
        }
    }
}

/// Profil d'un navigateur trouvé sur le disque.
pub(crate) struct Prof {
    pub user: String,
    /// « Chrome », ou « Chrome (Travail) » s'il y en a plusieurs.
    pub label: String,
    pub dir: PathBuf,
    /// Firefox et dérivés.
    pub gecko: bool,
}

pub(crate) fn profiles(m: &Machine) -> Vec<Prof> {
    let mut out = Vec::new();
    for slot in m.st.slots.iter().skip(1).filter(|s| !s.template) {
        let Some(home) = &slot.profile else { continue };
        let Some(app) = descend_ci(home, &["AppData"]) else { continue };
        let mut push = |v: Vec<(PathBuf, String)>, gecko| out.extend(v.into_iter().map(|(dir, label)| Prof { user: slot.label.clone(), label, dir, gecko }));
        if let Some(r) = child_ci(&app, "Roaming") {
            for (name, d) in GECKO {
                let all = descend_ci(&r, d).and_then(|p| child_ci(&p, "Profiles")).map(|p| dirs(&p)).unwrap_or_default();
                // « xxxxxxxx.default » : profil vide posé à l'installation, jamais ouvert
                let (used, empty): (Vec<_>, Vec<_>) = all.into_iter().partition(|p| p.join("prefs.js").is_file());
                let named = used.into_iter().map(|p| {
                    let n = p.file_name().unwrap_or_default().to_string_lossy().split_once('.').map_or(String::new(), |x| x.1.to_string());
                    (p, n)
                });
                push(labels(name, named.collect()), true);
                push(empty.into_iter().map(|p| (p, name.to_string())).collect(), true);
            }
        }
        let mut known = Vec::new();
        for b in &CHROMIUM {
            let Some(root) = child_ci(&app, if b.roaming { "Roaming" } else { "Local" }).and_then(|r| descend_ci(&r, b.dir)) else { continue };
            push(chrome_profiles(b.name, &root), false);
            known.push(root);
        }
        let mut found = Vec::new();
        let local = child_ci(&app, "Local");
        // applications du Store : leur AppData à elles est dans Packages
        let store = local.as_ref().and_then(|l| child_ci(l, "Packages")).map(|p| dirs(&p)).unwrap_or_default();
        for d in local.into_iter().chain(child_ci(&app, "Roaming")).chain(store.into_iter().map(|p| p.join("LocalCache"))) {
            others(&d, 3, &mut found);
        }
        for root in found.into_iter().filter(|p| !known.contains(p)) {
            let name = root.parent().and_then(Path::file_name).unwrap_or_default().to_string_lossy().into_owned();
            push(chrome_profiles(&name, &root), false);
        }
    }
    out
}

pub(crate) fn items(m: &Machine, out: &mut Vec<Item>) {
    for p in profiles(m) {
        if p.gecko {
            firefox(&p.label, &p.user, &p.dir, out);
        } else {
            chromium(&p.label, &p.user, &p.dir, out);
        }
    }
    // chemin tel qu'une capture l'écrit : sans la lettre du disque
    for i in out.iter_mut().filter(|i| i.cat == C) {
        i.trace = i.trace.take().and_then(|t| Some(Path::new(&t).strip_prefix(m.st.vol.as_ref()?).ok()?.to_string_lossy().replace('/', "\\")));
    }
    for b in &CHROMIUM {
        policies(m, b.name, b.policy, out);
        external(m, b.name, b.external, out);
    }
    policies(m, "Firefox", &["Policies", "Mozilla", "Firefox"], out);
    if let Some(vol) = &m.st.vol {
        for pf in ["Program Files", "Program Files (x86)"] {
            let Some(p) = descend_ci(vol, &[pf, "Mozilla Firefox", "distribution", "policies.json"]) else { continue };
            for (k, v) in json(&p).and_then(|j| j["policies"].as_object().cloned()).into_iter().flatten() {
                out.push(Item {
                    cat: C,
                    location: "Tous · Firefox (réglage imposé)".into(),
                    alerts: vec![policy_alert(&k)],
                    name: k,
                    command: v.to_string().chars().take(300).collect(),
                    details: vec![("Fichier".into(), p.strip_prefix(vol).unwrap_or(&p).display().to_string())],
                    fix: Fix::new("mettre policies.json de côté (retire tous ses réglages)", vec![Step::Quarantine(p.clone())]),
                    ..Default::default()
                });
            }
        }
    }
    shortcuts(m, out);
    // un réglage imposé ou un raccourci modifié passe avant ceux du profil : plus rien à promettre
    let forced: Vec<String> = out.iter().filter(|i| i.cat == C).filter_map(|i| i.location.strip_suffix(" (réglage imposé)")?.split_once(" · ").map(|x| x.1.to_string())).collect();
    let links: Vec<String> = out.iter().filter(|i| i.cat == C && i.location.ends_with(" · raccourci")).map(|i| i.command.to_lowercase()).collect();
    out.retain(|i| {
        let b = base(i.location.split_once(" · ").map_or("", |x| x.1));
        !i.unchanged || !forced.iter().any(|f| f == b) && !links.iter().any(|l| exes(b).iter().any(|e| l.contains(e.as_str())))
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decompresse() {
        // « abcabcabcabcX » : 3 littéraux, copie de 9 à 3 en arrière, 1 littéral
        assert_eq!(lz4(&[0x35, b'a', b'b', b'c', 3, 0, 0x10, b'X'], 13).unwrap(), b"abcabcabcabcX");
        assert_eq!(lz4(&[0x35, b'a', b'b', b'c', 9, 0], 12), None, "copie avant le début");
        assert_eq!(lz4(&[0xF0], 100), None, "coupé");
    }

    #[test]
    fn adresses() {
        assert_eq!(host("https://www.exemple.fr:443/a?b"), "exemple.fr");
        assert_eq!(host("https://news.site.com:443,*"), "news.site.com");
        let e = |id: i64, url: &str| serde_json::json!({"prepopulate_id": id, "url": url});
        assert!(is_first_engine("Vivaldi", &e(7, "https://www.startpage.com/do/search?q={searchTerms}")));
        assert!(!is_first_engine("Vivaldi", &e(0, "https://www.startpage.com/do/search?q={searchTerms}")), "ajouté à la main ou par un programme");
        assert!(!is_first_engine("Chrome", &e(7, "https://www.startpage.com/do/search?q={searchTerms}")));
        assert!(from_ad("https://x.net/a?utm_campaign=1&gclid=2") && !from_ad("https://x.net/gclid"));
        let lvl = |u: &str| engine_alert(u).is_some();
        assert!(!lvl("https://www.google.fr/search?q={searchTerms}") && !lvl("https://www.bing.com/search?q=x") && !lvl("{google:baseURL}search?q=x") && !lvl("https://fr.search.yahoo.com/search?p=x"));
        assert!(lvl("https://search.yahoo.com/yhs/search?hspart=ata&p=x") && lvl("https://google.recherche.net/?q=") && lvl("https://bidon.net/?q=") && !lvl("https://www.google.co.uk/search?q="));
    }
}
