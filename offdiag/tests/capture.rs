//! Capture regsnap examinée comme un disque : HIVE_SAM=/chemin/SAM cargo test -p offdiag
use hive::{Hive, encode_utf16le, reg};
use offdiag::alert::{Level, overall};
use offdiag::fix::{self, Choice};
use offdiag::{Cat, Item, Machine, capture, scan};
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

fn put(root: &Path, p: &str) {
    let p = root.join(p);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, b"MZ").unwrap();
}

/// Raccourci minimal : cible par LinkInfo, puis arguments.
fn lnk(target: &str, args: &str) -> Vec<u8> {
    let mut v = vec![0u8; 0x4C];
    v[0] = 0x4C;
    v[4..20].copy_from_slice(&[1, 0x14, 2, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46]);
    v[20..24].copy_from_slice(&(0x02u32 | 0x20 | 0x80).to_le_bytes()); // LinkInfo, arguments, Unicode
    let size = 0x1C + target.len() as u32 + 2;
    for x in [size, 0x1C, 1, size - 1, 0x1C, 0, size - 1] {
        v.extend(x.to_le_bytes());
    }
    v.extend(target.as_bytes());
    v.extend([0, 0]);
    v.extend((args.len() as u16).to_le_bytes());
    v.extend(encode_utf16le(args));
    v
}

/// Un Windows, et sa capture à côté.
fn install() -> Option<(PathBuf, PathBuf)> {
    let sam = std::env::var_os("HIVE_SAM")?;
    let top = std::env::temp_dir().join(format!("offdiag-cap-{}", std::process::id()));
    let root = top.join("disque");
    let cfg = root.join("Windows/System32/config");
    std::fs::create_dir_all(&cfg).unwrap();
    std::fs::create_dir_all(root.join("Users/bob")).unwrap();
    const RUN: &str = "Microsoft\\Windows\\CurrentVersion\\Run";
    let mut h = Hive::load(&sam).unwrap();
    set(&mut h, RUN, "Bien", reg::REG_SZ, &sz("C:\\Program Files\\b\\b.exe"));
    set(&mut h, RUN, "Parti", reg::REG_SZ, &sz("C:\\Program Files\\b\\parti.exe"));
    set(&mut h, RUN, "Ailleurs", reg::REG_SZ, &sz("C:\\Jeux\\j.exe"));
    h.reseal();
    std::fs::write(cfg.join("SOFTWARE"), &h.data).unwrap();
    let mut h = Hive::load(&sam).unwrap();
    set(&mut h, "ControlSet001\\Services\\vilain", "Type", reg::REG_DWORD, &16u32.to_le_bytes());
    set(&mut h, "ControlSet001\\Services\\vilain", "Start", reg::REG_DWORD, &2u32.to_le_bytes());
    set(&mut h, "ControlSet001\\Services\\vilain", "ImagePath", reg::REG_SZ, &sz("C:\\ProgramData\\Truc\\svchost.exe"));
    h.reseal();
    std::fs::write(cfg.join("SYSTEM"), &h.data).unwrap();
    let mut h = Hive::load(&sam).unwrap();
    set(&mut h, &format!("Software\\{RUN}"), "Perso", reg::REG_SZ, &sz("%APPDATA%\\Perso\\p.exe"));
    h.reseal();
    std::fs::write(root.join("Users/bob/NTUSER.DAT"), &h.data).unwrap();
    for f in [
        "Program Files/b/b.exe",
        "ProgramData/Truc/svchost.exe",
        "Users/bob/AppData/Roaming/Perso/p.exe",
        "Users/bob/AppData/Roaming/maj.vbs",
        "Users/bob/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/Truc.lnk",
        "Users/bob/AppData/Local/x/facture.pdf.exe",
        "Users/bob/AppData/Local/Discord/Update.exe",
    ] {
        put(&root, f);
    }
    let start = "Users/bob/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup";
    std::fs::write(root.join(start).join("Truc.lnk"), lnk("C:\\Program Files\\b\\b.exe", "/cache")).unwrap();
    put(&root, &format!("{start}/AutorunsDisabled/Vieux.lnk"));
    put(&root, &format!("{start}/pose.exe"));
    put(&root, "Windows/System32/Tasks/Dossier/T");
    std::fs::write(root.join("Windows/System32/Tasks/Dossier/T"), "<Task><Settings><Enabled>false</Enabled></Settings><Actions><Exec><Command>C:\\Program Files\\b\\b.exe</Command><Arguments>/t</Arguments></Exec></Actions></Task>").unwrap();
    put(&root, "Windows/System32/drivers/etc/hosts");
    std::fs::write(root.join("Windows/System32/drivers/etc/hosts"), b"127.0.0.1 localhost\r\n6.6.6.6 banque.example\r\n").unwrap();
    let db = top.join("PC été 100% #1.db");
    let mut s = Store::open(&db).unwrap();
    s.ingest(&cfg, "avant", "", Some("PC")).unwrap();
    let id = s.ingest(&cfg, "", "", Some("PC")).unwrap();
    let roots = ["Windows", "Program Files", "ProgramData", "Users/bob/AppData/Roaming", "Users/bob/AppData/Local"].map(|r| root.join(r));
    s.ingest_fs(id, &root, &roots, &default_excludes(), &[], false, &mut |_| {}).unwrap();
    Some((root, db))
}

fn find<'a>(v: &'a [Item], n: &str) -> &'a Item {
    v.iter().find(|i| i.name == n).unwrap_or_else(|| panic!("{n} dans {:?}", v.iter().map(|i| &i.name).collect::<Vec<_>>()))
}

#[test]
fn comme_un_disque() {
    let Some((root, db)) = install() else { return };
    let dir = db.parent().unwrap();
    let ls = || std::fs::read_dir(dir).unwrap().flatten().map(|e| e.file_name()).collect::<std::collections::BTreeSet<_>>();
    let (before, bytes) = (ls(), std::fs::read(&db).unwrap());

    assert_eq!(capture::shots(&db).unwrap().iter().map(|s| s.id).collect::<Vec<_>>(), [1, 2]);
    let m = Machine::open(&db).unwrap();
    assert_eq!(m.capture.as_ref().unwrap().shot.id, 2, "la dernière");
    let r = scan(&m);
    let v = &r.items;
    let ok = |n: &str| find(v, n).target_ok;
    assert_eq!((ok("Bien"), ok("Parti"), ok("Ailleurs"), ok("Perso"), ok("vilain")), (Some(true), Some(false), None, Some(true), Some(true)));
    assert_eq!(overall(&find(v, "vilain").alerts), Some(Level::Strong));
    assert_eq!(find(v, "Truc.lnk").command, "\"C:\\Program Files\\b\\b.exe\" /cache");
    // ligne pour ligne, ce que donne le disque
    let lines = |v: &[Item]| {
        let mut l: Vec<String> = v.iter().map(|i| format!("{} {} {:?} {:?}", fix::key(i), i.state, i.target_ok, i.alerts.iter().map(|a| &a.why).collect::<Vec<_>>())).collect();
        l.sort();
        l
    };
    // hors programme posé dans Démarrage, et dossier que regsnap ne relève pas
    let same = |v: &[Item]| lines(&v.iter().filter(|i| !["pose.exe", "Ailleurs"].contains(&i.name.as_str())).cloned().collect::<Vec<_>>());
    assert_eq!(same(v), same(&scan(&Machine::open(&root).unwrap()).items));
    assert_eq!(fix::key(find(v, "pose.exe")), fix::key(find(&scan(&Machine::open(&root).unwrap()).items, "pose.exe")));
    let mut f: Vec<&str> = v.iter().filter(|i| i.cat == Cat::Files).map(|i| i.name.as_str()).collect();
    f.sort();
    assert_eq!(f, ["facture.pdf.exe", "maj.vbs", "svchost.exe"]);

    // première capture : pas de liste de fichiers
    let old = scan(&Machine::open_capture(&db, Some(1)).unwrap());
    assert_eq!(find(&old.items, "Bien").target_ok, None);
    assert!(Machine::open_capture(&db, Some(9)).is_err());

    // la liste préparée sur la capture s'applique au disque, et pas à la capture
    let c: Vec<Choice> = ["Parti", "vilain", "maj.vbs", "Perso", "Truc.lnk", "\\Dossier\\T", "banque.example", "pose.exe"].iter().map(|n| Choice { key: fix::key(find(v, n)), file: false }).collect();
    assert!(fix::apply(&db, &c, false).unwrap_err().contains("capture"));
    let disk = scan(&Machine::open(&root).unwrap());
    let (found, missing) = fix::parse(&fix::render(&c), &disk);
    assert!(missing.is_empty(), "{missing:?}");
    let o = fix::apply(&root, &found, false).unwrap();
    assert!(o.skipped.is_empty(), "{:?}", o.skipped);
    let left = scan(&Machine::open(&root).unwrap()).items;
    assert!(!left.iter().any(|i| ["Parti", "maj.vbs", "Perso", "Truc.lnk", "\\Dossier\\T", "banque.example", "pose.exe"].contains(&i.name.as_str())));

    assert!(ls() == before && std::fs::read(&db).unwrap() == bytes, "rien d'écrit, ni dedans ni à côté");
    let _ = std::fs::remove_dir_all(root.parent().unwrap());
}

#[test]
fn autre_base_refusee() {
    let p = std::env::temp_dir().join(format!("offdiag-faux-{}.db", std::process::id()));
    std::fs::write(&p, b"SQLite format 3\0 et n'importe quoi").unwrap();
    assert!(Machine::open(&p).is_err());
    let _ = std::fs::remove_file(p);
}
