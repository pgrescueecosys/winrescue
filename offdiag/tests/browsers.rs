//! Navigateurs : HIVE_SAM=/chemin/SAM cargo test -p offdiag
use offdiag::alert::{Level, overall};
use offdiag::fix::{self, Choice};
use offdiag::{Cat, Item, Machine, scan};
use std::path::{Path, PathBuf};

fn put(root: &Path, p: &str, d: &[u8]) {
    let p = root.join(p);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, d).unwrap();
}

/// « mozLz40 » sans compression : une seule suite de littéraux.
fn mozlz4(s: &str) -> Vec<u8> {
    let mut v = b"mozLz40\0".to_vec();
    v.extend((s.len() as u32).to_le_bytes());
    v.push(0xF0);
    let mut n = s.len() - 15;
    while n >= 255 {
        v.push(255);
        n -= 255;
    }
    v.push(n as u8);
    v.extend(s.as_bytes());
    v
}

const FF: &str = "Users/bob/AppData/Roaming/Mozilla/Firefox/Profiles/x.default-release";
const CH: &str = "Users/bob/AppData/Local/Google/Chrome/User Data/Default";

fn install() -> Option<PathBuf> {
    let sam = std::fs::read(std::env::var_os("HIVE_SAM")?).unwrap();
    let root = std::env::temp_dir().join(format!("offdiag-nav-{}", std::process::id()));
    for h in ["Windows/System32/config/SOFTWARE", "Windows/System32/config/SYSTEM", "Users/bob/NTUSER.DAT"] {
        put(&root, h, &sam);
    }
    put(&root, &format!("{FF}/extensions/mal@x.xpi"), b"PK");
    put(&root, &format!("{FF}/extensions.json"), br#"{"addons":[
        {"id":"mal@x","type":"extension","location":"app-profile","active":true,"signedState":2,"path":"C:\\Users\\bob\\x\\extensions\\mal@x.xpi","defaultLocale":{"name":"Mal"},
         "installTelemetryInfo":{"sourceURL":"https://mal.example/a?gclid=1"}},
        {"id":"bien@y","type":"extension","location":"app-profile","active":true,"signedState":2,"path":"","defaultLocale":{"name":"Bien"}},
        {"id":"sombre@z","type":"theme","location":"app-profile","active":true,"signedState":2,"defaultLocale":{"name":"Theme"}}]}"#);
    let search = r#"{"engines":[{"id":"google","_isConfigEngine":true},{"id":"mal@xdefault","_name":"Mal Search","_extensionID":"mal@x","_urls":[{"template":"https://mal.example/?q={searchTerms}"}]}],"metaData":{"defaultEngineId":"mal@xdefault"}}"#;
    put(&root, &format!("{FF}/search.json.mozlz4"), &mozlz4(search));
    put(&root, &format!("{FF}/prefs.js"), b"// x\r\nuser_pref(\"browser.startup.homepage\", \"https://p.example/\");\r\nuser_pref(\"a.b\", 3);\r\n");
    let id = "a".repeat(32);
    put(&root, &format!("{CH}/Extensions/{id}/1.0_0/manifest.json"), br#"{"name":"Onglet","version":"1.0","chrome_url_overrides":{"newtab":"n.html"}}"#);
    put(&root, &format!("{CH}/Preferences"), format!(r#"{{"extensions":{{"settings":{{"{id}":{{"location":3,"path":"{id}\\1.0_0"}},"ghbmnnjooekpmoecnnnilnnbdlolhkhi":{{"location":6,"manifest":{{"name":"Docs"}}}}}}}}}}"#).as_bytes());
    Some(root)
}

fn nav(root: &Path) -> Vec<Item> {
    scan(&Machine::open(root).unwrap()).items.into_iter().filter(|i| i.cat == Cat::Browsers).collect()
}

#[test]
fn detecte_corrige_annule() {
    let Some(root) = install() else { return };
    let v = nav(&root);
    assert!(v.iter().any(|i| i.name == "Docs" && i.standard && i.alerts.is_empty()), "livrée d'office");
    let lvl = |n: &str| v.iter().find(|i| i.name == n).map(|i| overall(&i.alerts));
    assert_eq!(lvl("Mal"), Some(Some(Level::Strong)));
    assert_eq!(lvl("Bien"), Some(None));
    assert_eq!(lvl("Theme"), None, "un thème n'est pas une extension");
    assert_eq!(lvl("Onglet"), Some(Some(Level::Strong)), "nouvel onglet remplacé, et ajoutée par un programme");
    assert_eq!(lvl("Page d'accueil"), Some(Some(Level::Info)));

    let before = std::fs::read(root.join(FF).join("prefs.js")).unwrap();
    let c: Vec<Choice> = v.iter().filter(|i| i.fix.possible() && i.name != "Bien").map(|i| Choice { key: fix::key(i), file: false }).collect();
    assert_eq!(c.len(), 3);
    let o = fix::apply(&root, &c, false).unwrap();
    let left: Vec<String> = nav(&root).into_iter().map(|i| i.name).collect();
    assert!(!root.join(FF).join("extensions/mal@x.xpi").exists() && !left.contains(&"Mal".to_string()) && !left.contains(&"Onglet".to_string()) && !left.contains(&"Page d'accueil".to_string()), "{left:?}");
    let pr = root.join(CH).join("Preferences");
    let txt = std::fs::read_to_string(&pr).unwrap();
    assert!(!txt.contains(&"a".repeat(32)) && txt.contains("ghbmnn"), "inscription retirée, l'autre gardée : {txt}");
    assert!(!root.join(CH).join("Extensions").join("a".repeat(32)).exists());
    fix::undo(&root, &o.session, false).unwrap();
    assert!(std::fs::read_to_string(&pr).unwrap().contains(&"a".repeat(32)) && root.join(CH).join("Extensions").join("a".repeat(32)).exists());
    assert!(root.join(FF).join("extensions/mal@x.xpi").exists() && nav(&root).len() == v.len());
    assert_eq!(std::fs::read(root.join(FF).join("prefs.js")).unwrap(), before);
    let _ = std::fs::remove_dir_all(root);
}
