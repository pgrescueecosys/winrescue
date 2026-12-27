//! « Quoi de neuf » depuis une capture : HIVE_SAM=/chemin/SAM cargo test -p offdiag
use hive::{Hive, encode_utf16le, reg};
use offdiag::since::{Since, compare_with};
use offdiag::{Item, Machine, Report, View, fix, render_txt, scan};
use regsnapdb::{Store, default_excludes};
use std::path::{Path, PathBuf};

fn sz(s: &str) -> Vec<u8> {
    let mut v = encode_utf16le(s);
    v.extend([0, 0]);
    v
}

fn set(h: &mut Hive, path: &str, name: &str, t: u32, d: &[u8]) {
    let p: Vec<&str> = path.split('\\').collect();
    for i in 0..p.len() {
        if h.resolve(&p[..=i]).is_err() {
            let up = h.resolve(&p[..i]).unwrap();
            h.add_subkey(&up, p[i]).unwrap();
        }
    }
    let k = h.resolve(&p).unwrap();
    h.add_value(&k, name, t, d).unwrap();
}

fn put(root: &Path, p: &str, d: &str) {
    let p = root.join(p);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, d).unwrap();
}

/// Un Windows : programmes au démarrage, et services (nom, type de lancement, commande).
fn windows(sam: &Path, root: &Path, run: &[(&str, &str)], services: &[(&str, u32, &str)]) -> PathBuf {
    let cfg = root.join("Windows/System32/config");
    std::fs::create_dir_all(&cfg).unwrap();
    let mut h = Hive::load(sam).unwrap();
    for (n, c) in run {
        set(&mut h, "Microsoft\\Windows\\CurrentVersion\\Run", n, reg::REG_SZ, &sz(c));
    }
    h.reseal();
    std::fs::write(cfg.join("SOFTWARE"), &h.data).unwrap();
    let mut h = Hive::load(sam).unwrap();
    for (n, start, c) in services {
        let k = format!("ControlSet001\\Services\\{n}");
        set(&mut h, &k, "Type", reg::REG_DWORD, &16u32.to_le_bytes());
        set(&mut h, &k, "Start", reg::REG_DWORD, &start.to_le_bytes());
        set(&mut h, &k, "ImagePath", reg::REG_SZ, &sz(c));
    }
    h.reseal();
    std::fs::write(cfg.join("SYSTEM"), &h.data).unwrap();
    std::fs::create_dir_all(root.join("Users/bob")).unwrap();
    std::fs::copy(sam, root.join("Users/bob/NTUSER.DAT")).unwrap();
    cfg
}

const EXT: &str = "Users/bob/AppData/Local/Google/Chrome/User Data/Default";

fn extension(root: &Path, ids: &[&str]) {
    let mut e = Vec::new();
    for id in ids {
        put(root, &format!("{EXT}/Extensions/{id}/1.0_0/manifest.json"), "{}");
        e.push(format!("\"{id}\":{{\"location\":1,\"from_webstore\":true,\"state\":1,\"path\":\"{id}\\\\1.0_0\",\"manifest\":{{\"name\":\"ext {id}\",\"version\":\"1.0\"}}}}"));
    }
    put(root, &format!("{EXT}/Preferences"), &format!("{{\"extensions\":{{\"settings\":{{{}}}}}}}", e.join(",")));
    put(root, "Users/bob/AppData/Local/Google/Chrome/User Data/Local State", "{}");
}

fn find<'a>(r: &'a Report, n: &str) -> &'a Item {
    r.items.iter().find(|i| i.name == n).unwrap_or_else(|| panic!("{n} dans {:?}", r.items.iter().map(|i| &i.name).collect::<Vec<_>>()))
}

#[test]
fn ce_qui_a_change() {
    let Some(sam) = std::env::var_os("HIVE_SAM").map(PathBuf::from) else { return };
    let top = std::env::temp_dir().join(format!("offdiag-since-{}", std::process::id()));
    let root = top.join("disque");
    let (a, b) = ("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
    let cfg = windows(&sam, &root, &[("Reste", "C:\\Program Files\\r\\r.exe"), ("Change", "C:\\Program Files\\r\\avant.exe"), ("Part", "C:\\Program Files\\r\\p.exe")], &[
        ("Coupe", 2, "C:\\Program Files\\s\\s.exe"),
        ("Maj160.0.1.0", 2, "C:\\Program Files\\m\\160.0.1.0\\m.exe"),
    ]);
    extension(&root, &[a]);
    put(&root, "Users/bob/AppData/Roaming/vieux.vbs", "x");
    put(&root, "Program Files/r/r.exe", "MZ");
    let db = top.join("PC#1.db");
    let mut s = Store::open(&db).unwrap();
    let id = s.ingest(&cfg, "", "", Some("PC")).unwrap();
    let roots = ["Program Files", "Users/bob/AppData/Roaming", "Users/bob/AppData/Local"].map(|r| root.join(r));
    s.ingest_fs(id, &root, &roots, &default_excludes(), &[], false, &mut |_| {}).unwrap();
    drop(s);

    // rien n'a bougé : rien de neuf
    let m = Machine::open(&root).unwrap();
    let mut r = scan(&m);
    compare_with(&mut r, &m, &db, None).unwrap();
    assert!(r.items.iter().all(|i| !i.news()), "{}", render_txt(&r, View::News));
    assert!(r.past.as_ref().unwrap().gone.is_empty());
    assert_eq!(r.past.as_ref().unwrap().old_alerts, r.items.iter().filter(|i| View::Alerts.shows(i)).count());

    let bytes = std::fs::read(&db).unwrap();
    windows(&sam, &root, &[("Reste", "C:\\Program Files\\r\\r.exe"), ("Change", "C:\\ProgramData\\apres.exe"), ("Neuf", "C:\\Program Files\\n\\n.exe")], &[
        ("Coupe", 4, "C:\\Program Files\\s\\s.exe"),
        ("Maj160.0.2.0", 2, "C:\\Program Files\\m\\160.0.2.0\\m.exe"),
    ]);
    extension(&root, &[a, b]);
    put(&root, "Users/bob/AppData/Roaming/neuf.vbs", "x");
    std::fs::remove_file(root.join("Program Files/r/r.exe")).unwrap();
    let m = Machine::open(&root).unwrap();
    let mut r = scan(&m);
    compare_with(&mut r, &m, &db, Some(id)).unwrap();
    let is = |n: &str| &find(&r, n).since;
    assert_eq!(*is("Neuf"), Since::New);
    assert!(matches!(is("Change"), Since::Changed(w) if w[0].ends_with("avant.exe")));
    assert!(matches!(is("Reste"), Since::Changed(w) if w[0].contains("ne l'est plus")));
    assert!(matches!(is("Coupe"), Since::Changed(w) if w[0].starts_with("état changé")));
    assert_eq!(*is("Maj160.0.2.0"), Since::Updated);
    assert_eq!((is("neuf.vbs"), is("vieux.vbs")), (&Since::New, &Since::Same));
    assert_eq!((is(&format!("ext {a}")), is(&format!("ext {b}"))), (&Since::Same, &Since::New));
    let gone: Vec<&str> = r.past.as_ref().unwrap().gone.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(gone, ["Part"]);

    // la vue ne montre que ça, et ses lignes restent bonnes pour une liste de corrections
    let t = render_txt(&r, View::News);
    assert!(t.contains("disparu : 01 - [HKLM Run] Part") && !t.contains("vieux.vbs") && !t.contains("Maj160"), "{t}");
    let (found, missing) = fix::parse(&t, &r);
    assert!(missing.is_empty(), "{missing:?}");
    assert!(found.iter().any(|c| c.key == fix::key(find(&r, "Neuf"))));
    assert_eq!(std::fs::read(&db).unwrap(), bytes, "base intacte");
    assert!(compare_with(&mut r, &m, &db, Some(9)).is_err());
    std::fs::remove_dir_all(&top).unwrap();
}
