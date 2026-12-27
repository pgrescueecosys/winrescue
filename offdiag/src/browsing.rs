//! Sites visités et téléchargements récents, à la demande seulement : c'est la vie privée du client.
//! Jamais dans le rapport, jamais lu d'office. Rien n'est écrit sur le disque examiné : chaque base
//! est lue dans une copie temporaire, effacée aussitôt.

use crate::alert::{Alert, Level, overall};
use crate::{Machine, browsers, sign};
use regsnapdb::rusqlite::{Connection, Result as Sql};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum What {
    Downloads,
    Sites,
}

impl What {
    pub fn title(self) -> &'static str {
        match self {
            What::Downloads => "Téléchargements",
            What::Sites => "Sites visités",
        }
    }
}

/// Un téléchargement, ou un passage sur un site (pages à la suite regroupées).
#[derive(Clone, Debug, Default)]
pub struct Visit {
    /// Secondes Unix.
    pub time: i64,
    /// « eleven · Chrome »
    pub who: String,
    /// Fichier, ou site.
    pub name: String,
    pub text: String,
    pub alerts: Vec<Alert>,
    pub details: Vec<(String, String)>,
}

#[derive(Default)]
pub struct Found {
    pub rows: Vec<Visit>,
    pub gaps: Vec<String>,
    /// Navigateurs dont l'historique a été lu.
    pub read: Vec<String>,
    /// Décalage du PC avec l'heure UTC, en secondes.
    zone: i64,
}

impl Found {
    /// Date à l'heure du PC examiné.
    pub fn date(&self, v: &Visit) -> String {
        crate::disk::fmt_unix(v.time + self.zone).trim_end_matches(" UTC").to_string()
    }
}

/// À rappeler partout où le résultat s'affiche.
pub const LIMITS: &str = "La navigation privée et ce que l'utilisateur a effacé n'y sont pas. Les adresses sont coupées avant le « ? », qui contient souvent des identifiants.";

// ───────────────────────── copie temporaire ─────────────────────────

struct Copy {
    dir: PathBuf,
    db: PathBuf,
}

impl Drop for Copy {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn copy(src: &Path) -> Result<Copy, String> {
    let e = |e: std::io::Error| e.to_string();
    let base = std::env::temp_dir();
    let dir = (0..100)
        .map(|n| base.join(format!("offdiag-nav-{}-{n}", std::process::id())))
        .find(|d| {
            // seul Unix règle les droits du dossier
            #[cfg_attr(not(unix), allow(unused_mut))]
            let mut b = std::fs::DirBuilder::new();
            #[cfg(unix)]
            std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
            b.create(d).is_ok()
        })
        .ok_or("dossier temporaire impossible à créer")?;
    let c = Copy { db: dir.join("base"), dir };
    std::fs::write(&c.db, hive::paged::read(src).map_err(e)?).map_err(e)?;
    // navigateur coupé net : ses dernières écritures sont encore à côté
    for s in ["-wal", "-journal"] {
        let mut p = src.as_os_str().to_owned();
        p.push(s);
        if let Ok(d) = hive::paged::read(Path::new(&p)) {
            std::fs::write(c.dir.join(format!("base{s}")), d).map_err(e)?;
        }
    }
    Ok(c)
}

// ───────────────────────── adresses ─────────────────────────

/// Adresse sans identifiants ni paramètres.
fn clean(url: &str) -> String {
    // « %3D » : des paramètres rangés dans le chemin
    let (head, cut) = match [url.find(['?', '#']), url.find("%3D"), url.find("%3d")].into_iter().flatten().min() {
        Some(n) => (&url[..n], true),
        None => (url, false),
    };
    let head = match head.split_once("://") {
        Some((s, r)) => {
            let (h, p) = r.split_at(r.find('/').unwrap_or(r.len()));
            format!("{s}://{}{p}", h.rsplit('@').next().unwrap_or(h))
        }
        None => head.to_string(),
    };
    let long = head.chars().count() > 200;
    let head: String = head.chars().take(200).collect();
    if cut || long { format!("{head}…") } else { head }
}

/// Arrivé par une annonce : (vrai clic sur une pub ?), d'après les paramètres de l'adresse.
/// `utm_…` seul ne prouve rien : les éditeurs en mettent sur leurs propres boutons.
fn ad(url: &str) -> Option<bool> {
    let q = url.split_once('?')?.1.to_lowercase();
    let has = |keys: &[&str]| q.split('&').any(|p| keys.iter().any(|k| p.starts_with(k)));
    if has(&["gclid=", "gbraid=", "wbraid=", "gad_source=", "msclkid=", "fbclid=", "ttclid="]) {
        Some(true)
    } else {
        has(&["utm_campaign="]).then_some(false)
    }
}

fn file_uri(u: &str) -> String {
    let u = u.strip_prefix("file:///").unwrap_or(u).as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < u.len() {
        let hex = (u[i] == b'%').then(|| u.get(i + 1..i + 3)).flatten().and_then(|h| u8::from_str_radix(std::str::from_utf8(h).ok()?, 16).ok());
        out.push(hex.unwrap_or(u[i]));
        i += if hex.is_some() { 3 } else { 1 };
    }
    String::from_utf8_lossy(&out).replace('/', "\\")
}

fn add(v: &mut Vec<Alert>, level: Level, why: impl Into<String>) {
    v.push(Alert { level, why: why.into() });
}

const PROGRAMS: [&str; 6] = ["exe", "msi", "msix", "appx", "com", "jar"];
const SCRIPTS: [&str; 14] = ["js", "jse", "vbs", "vbe", "wsf", "hta", "scr", "pif", "lnk", "ps1", "bat", "cmd", "reg", "url"];
const DISGUISE: [&str; 11] = ["pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "mp3", "mp4", "txt"];

fn name_alerts(name: &str, a: &mut Vec<Alert>) {
    let parts: Vec<String> = name.to_lowercase().split('.').map(|s| s.trim().to_string()).collect();
    let ext = if parts.len() > 1 { parts[parts.len() - 1].as_str() } else { "" };
    let runs = PROGRAMS.contains(&ext) || SCRIPTS.contains(&ext);
    if runs && parts.len() > 2 && DISGUISE.contains(&parts[parts.len() - 2].as_str()) {
        add(a, Level::Strong, format!("se fait passer pour un document (.{}.{ext})", parts[parts.len() - 2]));
    } else if SCRIPTS.contains(&ext) {
        add(a, Level::Warn, format!("fichier .{ext} : s'exécute à l'ouverture, rare en téléchargement normal"));
    } else if PROGRAMS.contains(&ext) {
        add(a, Level::Info, "programme");
    }
}

fn is_ip(host: &str) -> bool {
    host.parse::<std::net::Ipv4Addr>().is_ok_and(|i| !i.is_private() && !i.is_loopback())
}

// ───────────────────────── lecture ─────────────────────────

/// Passage brut : date, adresse, titre, arrivé par redirection.
type Hit = (i64, String, String, bool);

/// Secondes entre 1601 (Chrome) et 1970.
const EPOCH: i64 = 11_644_473_600;

fn chrome_sites(c: &Connection, days: i64) -> Sql<Vec<Hit>> {
    let mut st = c.prepare(
        "SELECT v.visit_time/1000000, u.url, coalesce(u.title,''), v.transition FROM visits v JOIN urls u ON u.id=v.url \
         WHERE v.visit_time >= (SELECT max(visit_time) FROM visits) - ?1*86400000000 ORDER BY v.visit_time",
    )?;
    // bits de tête de `transition` : redirection par la page, ou par le serveur
    st.query_map([days], |r| Ok((r.get::<_, i64>(0)? - EPOCH, r.get(1)?, r.get(2)?, r.get::<_, i64>(3)? & 0xC000_0000 != 0)))?.collect()
}

fn firefox_sites(c: &Connection, days: i64) -> Sql<Vec<Hit>> {
    let mut st = c.prepare(
        "SELECT v.visit_date/1000000, p.url, coalesce(p.title,''), v.visit_type FROM moz_historyvisits v JOIN moz_places p ON p.id=v.place_id \
         WHERE v.visit_date >= (SELECT max(visit_date) FROM moz_historyvisits) - ?1*86400000000 AND v.visit_type NOT IN (4,7,8) ORDER BY v.visit_date",
    )?;
    st.query_map([days], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, matches!(r.get::<_, i64>(3)?, 5 | 6))))?.collect()
}

/// Pages d'un même site à la suite : une seule ligne.
fn group(who: &str, hits: Vec<Hit>) -> Vec<Visit> {
    let mut out: Vec<(Visit, usize, i64)> = Vec::new();
    for (time, url, title, moved) in hits {
        if !url.starts_with("http") {
            continue; // pages internes du navigateur
        }
        let host = browsers::host(&url).to_lowercase();
        let ad = ad(&url);
        let page = format!("{}{}", clean(&url), if title.is_empty() { String::new() } else { format!(" — {title}") });
        if let Some((v, n, last)) = out.last_mut().filter(|(v, _, last)| v.name == host && time - last < 1800) {
            *n += 1;
            *last = time;
            if v.details.len() < 40 && !v.details.iter().any(|d| d.1 == page) {
                v.details.push(("Page".into(), page));
            }
            if v.text.is_empty() {
                v.text = title;
            }
            continue;
        }
        let mut alerts = Vec::new();
        match ad {
            Some(true) => add(&mut alerts, Level::Info, "arrivée par une publicité"),
            Some(false) => add(&mut alerts, Level::Info, "lien de campagne : pub, partenaire ou site de l'éditeur"),
            None => {}
        }
        if moved {
            add(&mut alerts, Level::Info, "ouvert par une redirection, pas par un clic direct");
        }
        if is_ip(&host) {
            add(&mut alerts, Level::Warn, "site sans nom, désigné par son adresse IP");
        }
        if host.split('.').any(|p| p.starts_with("xn--")) {
            add(&mut alerts, Level::Info, "nom avec des lettres spéciales : peut imiter celui d'un autre site");
        }
        out.push((Visit { time, who: who.into(), name: host, text: title, alerts, details: vec![("Page".into(), page)] }, 1, time));
    }
    out.into_iter()
        .map(|(mut v, n, _)| {
            if n > 1 {
                v.text = format!("{} ({n} pages)", v.text).trim_start().to_string();
            }
            v
        })
        .collect()
}

struct Down {
    time: i64,
    path: String,
    url: String,
    page: String,
    size: i64,
    state: &'static str,
    alert: Option<(Level, &'static str)>,
}

fn chrome_downloads(c: &Connection, days: i64) -> Sql<Vec<Down>> {
    let mut st = c.prepare(
        "SELECT d.start_time/1000000, d.target_path, coalesce((SELECT url FROM downloads_url_chains u WHERE u.id=d.id ORDER BY chain_index DESC LIMIT 1),''), \
         coalesce(nullif(d.tab_url,''), d.referrer, ''), d.total_bytes, d.state, d.danger_type FROM downloads d \
         WHERE d.start_time >= (SELECT max(start_time) FROM downloads) - ?1*86400000000",
    )?;
    st.query_map([days], |r| {
        Ok(Down {
            time: r.get::<_, i64>(0)? - EPOCH,
            path: r.get(1)?,
            url: r.get(2)?,
            page: r.get(3)?,
            size: r.get(4)?,
            state: match r.get::<_, i64>(5)? {
                1 => "",
                2 => "annulé",
                4 => "interrompu",
                _ => "inachevé",
            },
            alert: match r.get::<_, i64>(6)? {
                2 | 3 | 7 => Some((Level::Strong, "signalé dangereux par le navigateur")),
                8 => Some((Level::Strong, "signalé indésirable par le navigateur")),
                5 => Some((Level::Info, "peu courant, d'après le navigateur")),
                6 => Some((Level::Info, "le navigateur a demandé confirmation, l'utilisateur a gardé le fichier")),
                _ => None,
            },
        })
    })?
    .collect()
}

fn firefox_downloads(c: &Connection, days: i64) -> Sql<Vec<Down>> {
    let mut st = c.prepare(
        "SELECT a.dateAdded/1000000, a.content, p.url, \
         coalesce((SELECT m.content FROM moz_annos m JOIN moz_anno_attributes k ON k.id=m.anno_attribute_id WHERE m.place_id=a.place_id AND k.name='downloads/metaData'),'') \
         FROM moz_annos a JOIN moz_anno_attributes n ON n.id=a.anno_attribute_id JOIN moz_places p ON p.id=a.place_id WHERE n.name='downloads/destinationFileURI'",
    )?;
    let v: Vec<Down> = st
        .query_map([], |r| {
            let meta: serde_json::Value = serde_json::from_str(&r.get::<_, String>(3)?).unwrap_or_default();
            Ok(Down {
                time: r.get(0)?,
                path: file_uri(&r.get::<_, String>(1)?),
                url: r.get(2)?,
                page: String::new(),
                size: meta["fileSize"].as_i64().unwrap_or(0),
                state: match meta["state"].as_i64() {
                    Some(3) => "annulé",
                    Some(2) => "interrompu",
                    Some(6 | 8 | 9) => "bloqué",
                    _ => "",
                },
                alert: matches!(meta["state"].as_i64(), Some(6 | 8 | 9)).then_some((Level::Strong, "bloqué par Firefox")),
            })
        })?
        .collect::<Sql<_>>()?;
    let last = v.iter().map(|d| d.time).max().unwrap_or(0);
    Ok(v.into_iter().filter(|d| d.time >= last - days * 86400).collect())
}

fn size(n: i64) -> String {
    match n {
        ..=0 => String::new(),
        1..1_048_576 => format!("{} Ko", n / 1024 + 1),
        1_048_576..104_857_600 => format!("{:.1} Mo", n as f64 / 1_048_576.0).replace('.', ","),
        _ => format!("{} Mo", n / 1_048_576),
    }
}

impl Machine {
    fn download(&self, who: &str, d: Down) -> Visit {
        let name = d.path.rsplit(['\\', '/']).next().unwrap_or("").to_string();
        let mut alerts = Vec::new();
        if let Some((l, w)) = d.alert {
            add(&mut alerts, l, w);
        }
        name_alerts(&name, &mut alerts);
        match ad(&d.page).max(ad(&d.url)) {
            Some(true) => add(&mut alerts, Level::Warn, "téléchargé en passant par une publicité"),
            Some(false) => add(&mut alerts, Level::Info, "lien de campagne : pub, partenaire ou site de l'éditeur"),
            None => {}
        }
        let host = browsers::host(&d.url).to_string();
        if is_ip(&host) {
            add(&mut alerts, Level::Warn, "vient d'un site sans nom, désigné par son adresse IP");
        }
        let there = match self.check(&d.path, None) {
            _ if !d.state.is_empty() => d.state,
            Some(true) => "toujours là",
            Some(false) => "plus à cet endroit",
            None => "",
        };
        let from = if d.page.is_empty() || browsers::host(&d.page) == host { host } else { format!("{host}, page {}", browsers::host(&d.page)) };
        let text = [format!("de {from}"), size(d.size), there.to_string()].into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" · ");
        let details = [("Fichier", d.path), ("Téléchargé de", clean(&d.url)), ("Depuis la page", clean(&d.page))];
        Visit { time: d.time, who: who.into(), name, text, alerts, details: details.into_iter().filter(|x| !x.1.is_empty()).map(|(k, v)| (k.into(), v)).collect() }
    }

    /// Décalage horaire du PC, en secondes (valeur du dernier arrêt).
    fn zone(&self) -> i64 {
        let Some(h) = &self.system else { return 0 };
        let Ok(k) = h.resolve(&[&self.ccs, "Control", "TimeZoneInformation"]) else { return 0 };
        let v = h.values(&k).unwrap_or_default().into_iter().find(|v| v.name.eq_ignore_ascii_case("ActiveTimeBias"));
        v.and_then(|v| Some(i32::from_le_bytes(v.data.get(..4)?.try_into().ok()?))).map_or(0, |m| -60 * i64::from(m))
    }

    /// `days` : derniers jours *d'utilisation*, comptés depuis le passage le plus récent, car le PC a
    /// pu rester éteint.
    pub fn browsing(&self, what: What, days: u32) -> Result<Found, String> {
        if self.capture.is_some() {
            return Err("une capture regsnap ne contient pas l'historique des navigateurs : ouvre le disque".into());
        }
        crate::progress::stage(what.title());
        let days = i64::from(days);
        let mut f = Found { zone: self.zone(), ..Default::default() };
        for p in browsers::profiles(self) {
            let db = p.dir.join(if p.gecko { "places.sqlite" } else { "History" });
            if !db.is_file() {
                continue;
            }
            crate::progress::at(&db);
            let who = format!("{} · {}", p.user, p.label);
            let got = copy(&db).and_then(|c| {
                // `c` vit jusqu'à la fin de la lecture, puis s'efface
                let sql = Connection::open(&c.db).map_err(|e| e.to_string())?;
                match (what, p.gecko) {
                    (What::Sites, false) => chrome_sites(&sql, days).map(|h| group(&who, h)),
                    (What::Sites, true) => firefox_sites(&sql, days).map(|h| group(&who, h)),
                    (What::Downloads, false) => chrome_downloads(&sql, days).map(|v| v.into_iter().map(|d| self.download(&who, d)).collect()),
                    (What::Downloads, true) => firefox_downloads(&sql, days).map(|v| v.into_iter().map(|d| self.download(&who, d)).collect()),
                }
                .map_err(|e| e.to_string())
            });
            match got {
                Ok(v) => {
                    f.rows.extend(v);
                    f.read.push(who);
                }
                Err(e) => f.gaps.push(format!("{who} : historique illisible ({e})")),
            }
        }
        let last = f.rows.iter().map(|r| r.time).max().unwrap_or(0);
        f.rows.retain(|r| r.time >= last - days * 86400);
        f.rows.sort_by(|a, b| b.time.cmp(&a.time));
        Ok(f)
    }
}

/// `rows` : lignes à écrire (toutes, ou celles qui passent un filtre).
pub fn render<'a>(f: &Found, what: What, days: u32, rows: impl Iterator<Item = &'a Visit>) -> String {
    let rows: Vec<&Visit> = rows.collect();
    let mut t = format!("{} — {days} dernier(s) jour(s) d'utilisation, heure du PC, le plus récent en haut\n", what.title());
    t += &format!("Lu : {}\n{LIMITS}\n", if f.read.is_empty() { "aucun historique trouvé".into() } else { f.read.join(", ") });
    for g in &f.gaps {
        t += &format!("[!] {g}\n");
    }
    t += &format!("{} ligne(s)\n\n", rows.len());
    for v in rows {
        let s = sign(overall(&v.alerts));
        t += &format!("{}{} [{}] {}", if s.is_empty() { String::new() } else { format!("{s} ") }, f.date(v), v.who, v.name);
        if !v.text.is_empty() {
            t += &format!(" — {}", v.text);
        }
        t.push('\n');
        for a in &v.alerts {
            t += &format!("       · {}\n", a.why);
        }
        if what == What::Downloads {
            for (k, d) in &v.details {
                t += &format!("       {k} : {d}\n");
            }
        }
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn adresses() {
        assert_eq!(clean("https://moi:secret@a.fr/x?token=1#y"), "https://a.fr/x…");
        assert_eq!(clean("https://a.fr/p@ge"), "https://a.fr/p@ge");
        assert_eq!(file_uri("file:///C:/Users/bob/T%C3%A9l%C3%A9/a%20b.exe"), "C:\\Users\\bob\\Télé\\a b.exe");
        assert_eq!(file_uri("100%"), "100%");
        assert_eq!(clean("https://dl.google.com/tag/s/appguid%3D%7B8A69%7D%26iid%3D%7B1%7D/ChromeSetup.exe"), "https://dl.google.com/tag/s/appguid…");
        assert_eq!((size(3_355_443), size(20_000), size(175_000_000)), ("3,2 Mo".into(), "20 Ko".into(), "166 Mo".into()));
        assert_eq!((ad("https://a/?x=1&gclid=2"), ad("https://net.geo.opera.com/opera?utm_campaign=x"), ad("https://a/")), (Some(true), Some(false), None));
    }

    #[test]
    fn noms() {
        let l = |n: &str| {
            let mut a = Vec::new();
            name_alerts(n, &mut a);
            overall(&a)
        };
        assert_eq!(l("Facture.pdf.exe"), Some(Level::Strong));
        assert_eq!(l("maj.js"), Some(Level::Warn));
        assert_eq!(l("setup-1.2.exe"), Some(Level::Info));
        assert_eq!(l("rapport.final.pdf"), None);
        assert_eq!(l("exe"), None);
    }
}
