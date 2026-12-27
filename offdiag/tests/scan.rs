//! HIVE_SAM=/chemin/SAM cargo test -p offdiag
use hive::{Hive, encode_utf16le, reg};
use offdiag::{Cat, Item, Machine, scan};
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
fn multi(items: &[&str]) -> Vec<u8> {
    let mut v = Vec::new();
    for i in items {
        v.extend(encode_utf16le(i));
        v.extend([0, 0]);
    }
    v.extend([0, 0]);
    v
}
fn set(h: &mut Hive, path: &[&str], name: &str, t: u32, data: &[u8]) {
    mkpath(h, path);
    let k = h.resolve(path).unwrap();
    h.add_value(&k, name, t, data).unwrap();
}

fn task(dir: &Path, rel: &str, account: &str, enabled: bool, actions: &str) {
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.4" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Author>test</Author></RegistrationInfo>
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><UserId>{account}</UserId></Principal></Principals>
  <Settings><Enabled>{enabled}</Enabled></Settings>
  <Actions Context="Author">{actions}</Actions>
</Task>"#
    );
    let p = dir.join(rel);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    let mut d = vec![0xFF, 0xFE];
    d.extend(encode_utf16le(&xml));
    std::fs::write(p, d).unwrap();
}

fn tc_of<'a>(tc: &[&'a str], n: &'a str) -> Vec<&'a str> {
    let mut v = tc.to_vec();
    v.push(n);
    v
}

fn install() -> Option<PathBuf> {
    let sam = std::env::var_os("HIVE_SAM")?;
    let root = std::env::temp_dir().join(format!("offdiag-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let cfg = root.join("Windows/System32/config");
    std::fs::create_dir_all(&cfg).unwrap();
    let dw = |n: u32| n.to_le_bytes().to_vec();

    let mut soft = Hive::load(&sam).unwrap();
    set(&mut soft, &["Microsoft", "Windows NT", "CurrentVersion"], "CurrentBuildNumber", reg::REG_SZ, &sz("22631"));
    set(&mut soft, &["Microsoft", "Windows", "CurrentVersion", "Run"], "Machin", reg::REG_SZ, &sz("C:\\Windows\\machin.exe"));
    let ifeo = ["Microsoft", "Windows NT", "CurrentVersion", "Image File Execution Options", "sethc.exe"];
    set(&mut soft, &ifeo, "Debugger", reg::REG_SZ, &sz("C:\\Windows\\System32\\cmd.exe"));
    let tc = ["Microsoft", "Windows NT", "CurrentVersion", "Schedule", "TaskCache", "Tree"];
    let mut hidden = tc.to_vec();
    hidden.push("Cachee");
    set(&mut soft, &hidden, "Id", reg::REG_SZ, &sz("{11111111-2222-3333-4444-555555555555}"));
    let mut visible = tc.to_vec();
    visible.push("Visible");
    set(&mut soft, &visible, "Id", reg::REG_SZ, &sz("{66666666-2222-3333-4444-555555555555}"));
    // une tâche dont le SD a été effacé, parmi d'autres qui en ont un, commande dans Actions
    for n in ["T1", "T2", "T3", "T4", "T5", "T6", "T7", "T8", "Visible2"] {
        let mut p = tc.to_vec();
        p.push(n);
        set(&mut soft, &p, "Id", reg::REG_SZ, &sz("{00000000-0000-0000-0000-000000000000}"));
        set(&mut soft, &p, "SD", reg::REG_BINARY, &[1, 0, 4, 0x80]);
    }
    for p in [&visible, &tc_of(&tc, "Off")] {
        if soft.resolve(p).is_err() {
            set(&mut soft, p, "Id", reg::REG_SZ, &sz("{77777777-2222-3333-4444-555555555555}"));
        }
        set(&mut soft, p, "SD", reg::REG_BINARY, &[1, 0, 4, 0x80]);
    }
    let mut act = vec![3, 0];
    let bs = |v: &mut Vec<u8>, s: &str| {
        let e = encode_utf16le(s);
        v.extend((e.len() as u32).to_le_bytes());
        v.extend(e);
    };
    bs(&mut act, "Author");
    act.extend([0x66, 0x66]);
    for x in ["", "C:\\ProgramData\\x\\evil.exe", "-k", ""] {
        bs(&mut act, x);
    }
    act.extend([0, 0]);
    let mut card = tc[..5].to_vec();
    card.extend(["Tasks", "{11111111-2222-3333-4444-555555555555}"]);
    set(&mut soft, &card, "Actions", reg::REG_BINARY, &act);
    soft.reseal();
    std::fs::write(cfg.join("SOFTWARE"), &soft.data).unwrap();

    let mut sys = Hive::load(&sam).unwrap();
    set(&mut sys, &["Select"], "Current", reg::REG_DWORD, &dw(1));
    let svc = |n: &'static str| ["ControlSet001", "Services", n];
    let mut add_svc = |n: &'static str, ty: u32, start: u32, image: Option<&str>| {
        set(&mut sys, &svc(n), "Type", reg::REG_DWORD, &dw(ty));
        set(&mut sys, &svc(n), "Start", reg::REG_DWORD, &dw(start));
        if let Some(i) = image {
            set(&mut sys, &svc(n), "ImagePath", reg::REG_EXPAND_SZ, &sz(i));
        }
    };
    add_svc("AutoSvc", 0x10, 2, Some("C:\\Windows\\auto.exe"));
    add_svc("ManuelWin", 0x10, 3, Some("C:\\Windows\\manuel.exe"));
    add_svc("ManuelDehors", 0x10, 3, Some("\"C:\\ProgramData\\x\\evil.exe\" -k"));
    add_svc("Partage", 0x20, 2, Some("%SystemRoot%\\System32\\svchost.exe -k netsvcs"));
    add_svc("Pilote", 0x1, 1, None);
    set(&mut sys, &["ControlSet001", "Services", "Partage", "Parameters"], "ServiceDll", reg::REG_EXPAND_SZ, &sz("%SystemRoot%\\System32\\partage.dll"));
    set(
        &mut sys,
        &["ControlSet001", "Control", "Session Manager"],
        "BootExecute",
        reg::REG_MULTI_SZ,
        &multi(&["autocheck autochk *", "evilboot"]),
    );
    sys.reseal();
    std::fs::write(cfg.join("SYSTEM"), &sys.data).unwrap();

    // profil bob + fichiers
    std::fs::create_dir_all(root.join("Users/bob/AppData/Roaming/u")).unwrap();
    std::fs::copy(&sam, root.join("Users/bob/NTUSER.DAT")).unwrap();
    std::fs::write(root.join("Users/bob/AppData/Roaming/u/zqx.exe"), b"MZ").unwrap();
    for f in ["Windows/machin.exe", "Windows/auto.exe", "Windows/System32/partage.dll", "Windows/System32/drivers/Pilote.sys"] {
        let p = root.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"MZ").unwrap();
    }
    let tasks = root.join("Windows/System32/Tasks");
    task(&tasks, "Visible", "bob", true, "<Exec><Command>%LOCALAPPDATA%\\..\\Roaming\\u\\zqx.exe</Command><Arguments>-s</Arguments></Exec>");
    task(&tasks, "Off", "S-1-5-18", false, "<Exec><Command>C:\\Windows\\auto.exe</Command></Exec>");
    std::fs::create_dir_all(root.join("Windows/System32/drivers/etc")).unwrap();
    std::fs::write(root.join("Windows/System32/drivers/etc/hosts"), "127.0.0.1 localhost\n6.6.6.6 banque.example # piège\n").unwrap();
    Some(root)
}

fn one<'a>(r: &'a [Item], cat: Cat, name: &str) -> &'a Item {
    let v: Vec<&Item> = r.iter().filter(|i| i.cat == cat && i.name == name).collect();
    assert_eq!(v.len(), 1, "{name} en {cat:?} : {v:?}");
    v[0]
}

#[test]
fn rapport_complet() {
    let Some(root) = install() else { return };
    let m = Machine::open(&root.join("Windows")).unwrap();
    let r = scan(&m);
    let it = &r.items;

    assert!(one(it, Cat::Startup, "Machin").target_ok == Some(true));
    // services : auto listé, manuel dans Windows non, manuel hors Windows oui
    assert_eq!(one(it, Cat::Services, "AutoSvc").state, "auto");
    assert!(!it.iter().any(|i| i.name == "ManuelWin"));
    let dehors = one(it, Cat::Services, "ManuelDehors");
    assert_eq!(dehors.state, "manuel");
    assert_eq!(dehors.target.as_deref(), Some("C:\\ProgramData\\x\\evil.exe"));
    assert_eq!(dehors.target_ok, Some(false));
    // svchost : la vraie cible est la ServiceDll
    let p = one(it, Cat::Services, "Partage");
    assert!(p.command.ends_with("partage.dll") && p.target_ok == Some(true), "{p:?}");
    // pilote sans ImagePath : drivers\<nom>.sys
    assert_eq!(one(it, Cat::Drivers, "Pilote").target_ok, Some(true));
    // tâches : profil du compte, désactivation lue dans Settings (pas dans le déclencheur)
    let v = one(it, Cat::Tasks, "\\Visible");
    assert_eq!((v.state.as_str(), v.target_ok), ("activée", Some(true)), "{v:?}");
    assert_eq!(one(it, Cat::Tasks, "\\Off").state, "désactivée");
    let cachee = one(it, Cat::Tasks, "\\Cachee");
    assert_eq!(cachee.state, "sans fichier");
    assert_eq!(cachee.command, "C:\\ProgramData\\x\\evil.exe -k"); // lue dans Actions
    assert!(cachee.alerts.iter().any(|a| a.why.contains("invisible")), "{cachee:?}");
    assert_eq!(one(it, Cat::Tasks, "\\T1").state, "ne peut pas se lancer");
    assert!(!it.iter().any(|i| i.name != "\\Cachee" && i.alerts.iter().any(|a| a.why.contains("invisible"))));
    // détournements
    assert!(one(it, Cat::Hijacks, "sethc.exe").command.ends_with("cmd.exe"));
    let boot: Vec<&Item> = it.iter().filter(|i| i.location.ends_with("BootExecute")).collect();
    assert_eq!(boot.len(), 2);
    assert!(boot.iter().any(|i| i.state == "valeur par défaut"));
    assert!(boot.iter().any(|i| i.command == "evilboot" && i.state != "valeur par défaut"));
    // réseau
    assert_eq!(one(it, Cat::Network, "banque.example").state, "redirection");
    assert_eq!(one(it, Cat::Network, "localhost").state, "local (normal)");

    let shell_ok = |i: &&Item| i.standard;
    assert!(it.iter().filter(shell_ok).all(|i| i.alerts.iter().all(|a| a.level == offdiag::alert::Level::Info)));
    let txt = offdiag::render_txt(&r, offdiag::View::Normal);
    assert!(txt.contains("== 05 Accroches système") && txt.contains("evil.exe") && txt.contains("À REGARDER D'ABORD"));
    let al = offdiag::render_txt(&r, offdiag::View::Alerts);
    assert!(al.contains("sethc.exe") && !al.contains("AutoSvc"));
    let _ = std::fs::remove_dir_all(root);
}

/// Une tâche vide ou illisible est signalée, jamais sautée ; un programme cité sans
/// extension est bien retrouvé.
#[test]
fn tache_illisible_et_sans_extension() {
    let Some(sam) = std::env::var_os("HIVE_SAM") else { return };
    let root = std::env::temp_dir().join(format!("offdiag-vide-{}", std::process::id()));
    let cfg = root.join("Windows/System32/config");
    std::fs::create_dir_all(&cfg).unwrap();
    for h in ["SOFTWARE", "SYSTEM"] {
        std::fs::copy(&sam, cfg.join(h)).unwrap();
    }
    let tasks = root.join("Windows/System32/Tasks");
    task(&tasks, "SansExt", "S-1-5-18", true, "<Exec><Command>%SystemRoot%\\ehome\\outil</Command></Exec>");
    std::fs::write(tasks.join("Vide"), b"").unwrap();
    std::fs::create_dir_all(root.join("Windows/ehome")).unwrap();
    std::fs::write(root.join("Windows/ehome/Outil.exe"), b"MZ").unwrap();
    let r = scan(&Machine::open(&root).unwrap());
    assert_eq!(one(&r.items, Cat::Tasks, "\\SansExt").target_ok, Some(true));
    assert_eq!(one(&r.items, Cat::Tasks, "\\Vide").alerts.len(), 1);
    let _ = std::fs::remove_dir_all(root);
}
