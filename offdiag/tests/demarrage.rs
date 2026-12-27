//! hivedit et offdiag doivent voir le même démarrage. HIVE_SAM=… cargo test -p offdiag
//! STARTUP_DISKS=/tmp/w7:/tmp/w11 : compare aussi de vrais Windows.
use hive::Hive;
use hive::startup::{Kind, Startup};
use offdiag::{Cat, Item, Machine, OFF, View, render_txt, scan};
use std::path::{Path, PathBuf};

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

fn sz(s: &str) -> Vec<u8> {
    s.encode_utf16().chain([0]).flat_map(u16::to_le_bytes).collect()
}

/// Ce qu'offdiag range au démarrage, plus ce qu'il range ailleurs mais qui se lance aussi à l'ouverture.
fn starts(i: &Item) -> bool {
    i.cat == Cat::Startup && !i.location.starts_with("Session Manager") || i.cat == Cat::Hijacks && (i.location == "Winlogon" || i.location.contains(" Windows\\"))
}

fn same(root: &Path) -> usize {
    let mut a: Vec<(String, String)> = scan(&Machine::open(root).unwrap()).items.iter().filter(|i| starts(i)).map(|i| (i.location.replace("HKLM ", ""), i.name.clone())).collect();
    let mut b: Vec<(String, String)> = Startup::open(root).unwrap().scan_all().iter().map(|e| (e.location.replace("HKLM ", ""), e.name.clone())).collect();
    a.sort();
    b.sort();
    assert_eq!(a, b, "{}", root.display());
    a.len()
}

fn install() -> Option<PathBuf> {
    let sam = std::env::var_os("HIVE_SAM")?;
    let root = std::env::temp_dir().join(format!("offdiag-dem-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let put = |rel: &str, edit: &dyn Fn(&mut Hive)| {
        std::fs::create_dir_all(root.join(rel).parent().unwrap()).unwrap();
        std::fs::copy(&sam, root.join(rel)).unwrap();
        let mut h = Hive::load(root.join(rel)).unwrap();
        edit(&mut h);
        h.reseal();
        std::fs::write(root.join(rel), &h.data).unwrap();
    };
    put("Windows/System32/config/SYSTEM", &|_| {});
    put("Windows/System32/config/SOFTWARE", &|h| {
        set(h, "Microsoft\\Windows NT\\CurrentVersion", "CurrentBuild", 1, &sz("26100"));
        set(h, "Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Shell", 1, &sz("explorer.exe"));
        set(h, "Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Taskman", 1, &sz("C:\\x\\taskman.exe"));
        for (p, id, on) in [("Microsoft", "{A}", 1u32), ("Microsoft", "{B}", 0), ("WOW6432Node\\Microsoft", "{A}", 1)] {
            let k = format!("{p}\\Active Setup\\Installed Components\\{id}");
            set(h, &k, "StubPath", 1, &sz("C:\\x\\stub.exe"));
            set(h, &k, "IsInstalled", 4, &on.to_le_bytes());
        }
    });
    put("Users/bob/NTUSER.DAT", &|h| {
        let cv = "Software\\Microsoft\\Windows\\CurrentVersion";
        set(h, &format!("{cv}\\Run"), "Actif", 1, &sz("C:\\x\\a.exe"));
        set(h, &format!("{cv}\\Run"), "Coupé", 1, &sz("C:\\x\\b.exe"));
        // 21/12/2026 00:00 UTC
        let mut d = vec![3u8, 0, 0, 0];
        d.extend(((1_797_811_200u64 + 11_644_473_600) * 10_000_000).to_le_bytes());
        set(h, &format!("{cv}\\Explorer\\StartupApproved\\Run"), "Coupé", 3, &d);
        set(h, "Software\\Microsoft\\Windows NT\\CurrentVersion\\Windows", "Load", 1, &sz("C:\\x\\vieux.exe"));
    });
    Some(root)
}

#[test]
fn memes_entrees() {
    let Some(root) = install() else { return };
    assert_eq!(same(&root), 8);

    let r = scan(&Machine::open(&root).unwrap());
    let off = r.items.iter().find(|i| i.name == "Coupé").unwrap();
    assert!(off.off() && off.state.starts_with("désactivé le 2026-12-21 via StartupApproved"), "{}", off.state);
    let t = render_txt(&r, View::Normal);
    let at = |s: &str| t.find(s).unwrap_or_else(|| panic!("{s}\n{t}"));
    assert!(at("] Actif =>") < at(OFF) && at(OFF) < at("] Coupé =>"));

    // Active Setup : couper puis remettre, depuis hivedit
    let mut st = Startup::open(&root).unwrap();
    let get = |st: &Startup| st.scan_all().into_iter().find(|e| e.kind == Kind::ActiveSetup && e.name == "{A}" && !e.location.contains("32")).unwrap();
    let e = get(&st);
    assert!(e.enabled && e.can_toggle() && !e.can_delete() && !e.can_edit());
    st.set_enabled(&e, false).unwrap();
    assert!(!get(&st).enabled && st.dirty_count() == 1);
    let e = get(&st);
    st.set_enabled(&e, true).unwrap();
    assert!(get(&st).enabled);
    let load = st.scan_all().into_iter().find(|e| e.kind == Kind::LoadRun).unwrap();
    st.set_command(&load, "").unwrap();
    assert!(!st.scan_all().iter().any(|e| e.kind == Kind::LoadRun));
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn vrais_windows() {
    for d in std::env::var("STARTUP_DISKS").unwrap_or_default().split(':').filter(|d| !d.is_empty()) {
        println!("{d} : {} entrées", same(Path::new(d)));
    }
}
