//! HIVE_SAM=/chemin/SAM cargo test -p hive --test startup
use hive::startup::{DisabledBy, Startup};
use hive::{encode_utf16le, reg, Hive};
use std::path::{Path, PathBuf};

fn mkpath(h: &mut Hive, path: &[&str]) {
    for i in 0..path.len() {
        if h.resolve(&path[..=i]).is_err() {
            let p = h.resolve(&path[..i]).unwrap();
            h.add_subkey(&p, path[i]).unwrap();
        }
    }
}
fn sz(s: &str) -> Vec<u8> {
    let mut v = encode_utf16le(s);
    v.extend([0, 0]);
    v
}

/// Installation factice : SOFTWARE (Run + build), un profil avec Run et un .bat au démarrage.
fn install(tag: &str, build: &str) -> Option<PathBuf> {
    let sam = std::env::var_os("HIVE_SAM")?;
    let root = std::env::temp_dir().join(format!("startup-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let cfg = root.join("Windows/System32/config");
    std::fs::create_dir_all(&cfg).unwrap();
    let mut soft = Hive::load(&sam).unwrap();
    let run = ["Microsoft", "Windows", "CurrentVersion", "Run"];
    mkpath(&mut soft, &run);
    let k = soft.resolve(&run).unwrap();
    soft.add_value(&k, "Machin", reg::REG_SZ, &sz("C:\\Windows\\machin.exe -x")).unwrap();
    let cv = ["Microsoft", "Windows NT", "CurrentVersion"];
    mkpath(&mut soft, &cv);
    let k = soft.resolve(&cv).unwrap();
    soft.add_value(&k, "CurrentBuildNumber", reg::REG_SZ, &sz(build)).unwrap();
    soft.reseal();
    std::fs::write(cfg.join("SOFTWARE"), &soft.data).unwrap();
    std::fs::write(root.join("Windows/machin.exe"), b"MZ").unwrap();

    let prof = root.join("Users/bob");
    let sdir = prof.join("AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup");
    std::fs::create_dir_all(&sdir).unwrap();
    std::fs::write(sdir.join("go.bat"), b"echo").unwrap();
    let mut nt = Hive::load(&sam).unwrap();
    let urun = ["Software", "Microsoft", "Windows", "CurrentVersion", "RunOnce"];
    mkpath(&mut nt, &urun);
    let k = nt.resolve(&urun).unwrap();
    nt.add_value(&k, "Une fois", reg::REG_EXPAND_SZ, &sz("%APPDATA%\\x.exe")).unwrap();
    nt.reseal();
    std::fs::write(prof.join("NTUSER.DAT"), &nt.data).unwrap();
    Some(root)
}

fn find<'a>(es: &'a [hive::startup::Entry], name: &str) -> &'a hive::startup::Entry {
    es.iter().find(|e| e.name == name).unwrap_or_else(|| panic!("{name} absent"))
}

fn roundtrip(root: &Path, expect: DisabledBy) {
    let mut s = Startup::open(&root.join("Windows")).unwrap();
    let es = s.scan();
    let m = find(&es, "Machin");
    assert!(m.enabled && m.target_ok == Some(true));
    assert_eq!(find(&es, "Une fois").target_ok, Some(false));
    for n in ["Machin", "Une fois", "go.bat"] {
        let e = find(&s.scan(), n).clone();
        s.set_enabled(&e, false).unwrap();
    }
    assert!(s.save(true, false).iter().all(|l| !l.starts_with("ERREUR") && !l.starts_with("REFUSÉ")));
    let s2 = Startup::open(root).unwrap();
    let es = s2.scan();
    assert_eq!(find(&es, "Machin").disabled_by, Some(expect));
    assert_eq!(find(&es, "Une fois").disabled_by, Some(DisabledBy::Moved)); // RunOnce : toujours rangé
    assert_eq!(find(&es, "go.bat").disabled_by, Some(expect));
    for sl in &s2.slots {
        assert!(Hive::load(&sl.path).unwrap().integrity().ok);
    }
    // réactivation complète
    let mut s3 = s2;
    for n in ["Machin", "Une fois", "go.bat"] {
        let e = find(&s3.scan(), n).clone();
        s3.set_enabled(&e, true).unwrap();
    }
    s3.save(false, false);
    let es = Startup::open(root).unwrap().scan();
    assert!(["Machin", "Une fois", "go.bat"].iter().all(|n| find(&es, n).enabled));
    assert!(!walk_has(root, "AutorunsDisabled"), "dossier AutorunsDisabled résiduel");
}

fn walk_has(d: &Path, name: &str) -> bool {
    std::fs::read_dir(d).map(|rd| rd.flatten().any(|e| {
        e.file_name() == name || (e.path().is_dir() && walk_has(&e.path(), name))
    })).unwrap_or(false)
}

#[test]
fn windows7_range_dans_autorunsdisabled() {
    let Some(r) = install("w7", "7601") else { return };
    roundtrip(&r, DisabledBy::Moved);
    let _ = std::fs::remove_dir_all(r);
}

#[test]
fn windows11_startupapproved() {
    let Some(r) = install("w11", "22631") else { return };
    roundtrip(&r, DisabledBy::Approved);
    let _ = std::fs::remove_dir_all(r);
}

#[test]
fn refuse_ruche_modifiee_entre_temps() {
    let Some(r) = install("mt", "22631") else { return };
    let mut s = Startup::open(&r).unwrap();
    let e = find(&s.scan(), "Machin").clone();
    s.set_enabled(&e, false).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(20));
    let soft = r.join("Windows/System32/config/SOFTWARE");
    let d = std::fs::read(&soft).unwrap();
    std::fs::write(&soft, d).unwrap(); // « un autre outil » réécrit la ruche
    let rep = s.save(false, false);
    assert!(rep.iter().any(|l| l.starts_with("REFUSÉ")), "{rep:?}");
    let _ = std::fs::remove_dir_all(r);
}

#[test]
fn raccourci_idlist() {
    // .lnk généré sans LinkInfo (IDList seule, comme le test pylnk3) : cible + arguments
    let lnk: &[u8] = include_bytes!("data/outil.lnk");
    let (t, a) = hive::startup::read_lnk(lnk).unwrap();
    assert_eq!(t, "C:\\Program Files\\Outil\\outil.exe");
    assert_eq!(a, "--tray");
}
