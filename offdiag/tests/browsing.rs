//! Navigation récente : HIVE_SAM=… cargo test -p offdiag (NAV_HISTORY=History d'un vrai Chromium, en option)
use offdiag::Machine;
use offdiag::alert::{Level, overall};
use offdiag::browsing::{What, render};
use regsnapdb::rusqlite::Connection;
use std::path::{Path, PathBuf};

fn install(tag: &str) -> Option<PathBuf> {
    let sam = std::env::var_os("HIVE_SAM")?;
    let root = std::env::temp_dir().join(format!("offdiag-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    for h in ["Windows/System32/config/SOFTWARE", "Windows/System32/config/SYSTEM", "Users/bob/NTUSER.DAT"] {
        std::fs::create_dir_all(root.join(h).parent().unwrap()).unwrap();
        std::fs::copy(&sam, root.join(h)).unwrap();
    }
    Some(root)
}

fn chrome(root: &Path) -> PathBuf {
    let d = root.join("Users/bob/AppData/Local/Google/Chrome/User Data/Default");
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("Preferences"), "{}").unwrap();
    d.join("History")
}

#[test]
fn chrome_et_firefox() {
    let Some(root) = install("nav") else { return };
    let h = chrome(&root);
    let day = 86_400_000_000i64;
    let t = 13_440_000_000_000_000i64; // µs depuis 1601
    let c = Connection::open(&h).unwrap();
    c.execute_batch(&format!(
        "CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT);
         CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, transition INTEGER);
         CREATE TABLE downloads(id INTEGER PRIMARY KEY, target_path TEXT, start_time INTEGER, total_bytes INTEGER, state INTEGER, danger_type INTEGER, referrer TEXT, tab_url TEXT);
         CREATE TABLE downloads_url_chains(id INTEGER, chain_index INTEGER, url TEXT);
         INSERT INTO urls VALUES(1,'https://www.actu.fr/','Actu'),(2,'https://actu.fr/a?session=SECRET','Article'),(3,'http://piege.example/x?gclid=1','Gagné'),(4,'https://vieux.fr/','Vieux'),(5,'chrome://settings/','x');
         INSERT INTO visits(url,visit_time,transition) VALUES(1,{t},1),(2,{t}+1000000,0),(3,{t}+2000000,{redir}),(4,{t}-9*{day},1),(5,{t}+3000000,1);
         INSERT INTO downloads VALUES(1,'C:\\Users\\bob\\Downloads\\Facture.pdf.exe',{t},2097152,1,0,'','http://piege.example/x?gclid=1'),
           (2,'C:\\Users\\bob\\Downloads\\photo.zip',{t},5000,1,0,'','https://www.actu.fr/'),(3,'C:\\Users\\bob\\Downloads\\vieux.zip',{t}-30*{day},5000,1,2,'','');
         INSERT INTO downloads_url_chains VALUES(1,0,'http://a.example/r'),(1,1,'http://dl.example/f?k=SECRET'),(2,0,'https://actu.fr/photo.zip'),(3,0,'https://vieux.fr/v.zip');",
        redir = 0x8000_0000u32 as i64 - (1i64 << 32) // rangé en entier signé
    ))
    .unwrap();
    drop(c);
    let f = root.join("Users/bob/AppData/Roaming/Mozilla/Firefox/Profiles/ab.default-release");
    std::fs::create_dir_all(&f).unwrap();
    std::fs::write(f.join("prefs.js"), "").unwrap();
    let u = t - 11_644_473_600_000_000; // µs depuis 1970
    // un navigateur coupé net laisse un journal à côté : on garde la connexion ouverte
    let ff = Connection::open(f.join("places.sqlite")).unwrap();
    ff.execute_batch(&format!(
        "PRAGMA journal_mode=WAL;
         CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT, title TEXT);
         CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER, visit_type INTEGER);
         CREATE TABLE moz_anno_attributes(id INTEGER PRIMARY KEY, name TEXT);
         CREATE TABLE moz_annos(id INTEGER PRIMARY KEY, place_id INTEGER, anno_attribute_id INTEGER, content TEXT, dateAdded INTEGER);
         INSERT INTO moz_places VALUES(1,'https://mozilla.org/',NULL),(2,'http://203.0.113.9/maj.js','');
         INSERT INTO moz_historyvisits VALUES(1,1,{u}+60000000,1),(2,2,{u}+61000000,7);
         INSERT INTO moz_anno_attributes VALUES(1,'downloads/destinationFileURI'),(2,'downloads/metaData');
         INSERT INTO moz_annos VALUES(1,2,1,'file:///C:/Users/bob/Downloads/mise%20%C3%A0%20jour.js',{u}),(2,2,2,'{{\"state\":1,\"fileSize\":300}}',{u});"
    ))
    .unwrap();
    std::fs::create_dir_all(root.join("Users/bob/Downloads")).unwrap();
    std::fs::write(root.join("Users/bob/Downloads/photo.zip"), "x").unwrap();
    let before = std::fs::read(&h).unwrap();

    let m = Machine::open(&root).unwrap();
    let r = m.browsing(What::Sites, 7).unwrap();
    assert!(r.gaps.is_empty() && r.read.len() == 2, "{:?}", r.gaps);
    let names: Vec<&str> = r.rows.iter().map(|v| v.name.as_str()).collect();
    assert_eq!(names, ["mozilla.org", "piege.example", "actu.fr"]);
    assert_eq!(r.rows[2].text, "Actu (2 pages)");
    assert!(r.rows[1].alerts.iter().any(|a| a.why.contains("publicité")) && r.rows[1].alerts.iter().any(|a| a.why.contains("redirection")));
    let r30 = m.browsing(What::Sites, 30).unwrap();
    assert!(r30.rows.iter().any(|v| v.name == "vieux.fr"));

    let d = m.browsing(What::Downloads, 7).unwrap();
    let get = |n: &str| d.rows.iter().find(|v| v.name == n).unwrap();
    assert_eq!(d.rows.len(), 3);
    assert_eq!(overall(&get("Facture.pdf.exe").alerts), Some(Level::Strong));
    assert!(get("Facture.pdf.exe").text.contains("dl.example, page piege.example") && get("Facture.pdf.exe").text.contains("plus à cet endroit"));
    assert!(get("photo.zip").text.contains("toujours là") && get("photo.zip").alerts.is_empty());
    assert_eq!(overall(&get("mise à jour.js").alerts), Some(Level::Strong), "script, et site sans nom");
    for (x, w) in [(&r30, What::Sites), (&d, What::Downloads)] {
        assert!(!render(x, w, 7, x.rows.iter()).contains("SECRET"));
    }
    // rien d'écrit, rien qui traîne
    assert!(std::fs::read(&h).unwrap() == before && !h.with_file_name("History-journal").exists());
    let tag = format!("offdiag-nav-{}-", std::process::id());
    assert!(!std::fs::read_dir(std::env::temp_dir()).unwrap().flatten().any(|e| e.file_name().to_string_lossy().starts_with(&tag)));
    drop(ff);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn vrai_chromium() {
    let Some(src) = std::env::var_os("NAV_HISTORY") else { return };
    let Some(root) = install("navvrai") else { return };
    std::fs::copy(src, chrome(&root)).unwrap();
    let m = Machine::open(&root).unwrap();
    for w in [What::Sites, What::Downloads] {
        let r = m.browsing(w, 7).unwrap();
        assert!(r.gaps.is_empty() && !r.rows.is_empty(), "{:?}", r.gaps);
        println!("{}", render(&r, w, 7, r.rows.iter()));
    }
    let _ = std::fs::remove_dir_all(root);
}
