//! Outil d'essai : pose sur une copie d'installation (jamais sur un vrai disque) les traces
//! de `demo/adware-demo-install.cmd`, plus quelques cas plus rares.
//!   cargo run --example plant -- <racine> <compte> [--touch]
//! `--touch` : ajoute seulement une valeur dans chaque ruche, comme si Windows avait tourné.
use hive::{Hive, encode_utf16le, reg};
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
    match h.values(&k).unwrap().into_iter().find(|v| v.name.eq_ignore_ascii_case(name)) {
        Some(v) => h.set_value_raw(&k, &v.name, t, d).unwrap(),
        None => h.add_value(&k, name, t, d).unwrap(),
    }
}
fn save(mut h: Hive, p: &Path) {
    h.reseal();
    assert!(h.integrity().ok);
    std::fs::write(p, &h.data).unwrap();
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let (root, user) = (PathBuf::from(&a[0]), &a[1]);
    let cfg = root.join("Windows/System32/config");
    let nt = root.join("Users").join(user).join("NTUSER.DAT");
    if a.iter().any(|x| x == "--touch") {
        for p in [cfg.join("SOFTWARE"), cfg.join("SYSTEM"), nt] {
            let mut h = Hive::load(&p).unwrap();
            set(&mut h, "OffdiagTouch", "x", reg::REG_SZ, &sz("Windows a tourné entre-temps"));
            save(h, &p);
        }
        return;
    }
    let s = reg::REG_SZ;
    let dw = |n: u32| n.to_le_bytes();
    let run = "Microsoft\\Windows\\CurrentVersion\\Run";
    let ifeo = "Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options";
    let home = format!("C:\\Users\\{user}\\AppData");

    let mut h = Hive::load(cfg.join("SOFTWARE")).unwrap();
    set(&mut h, run, "Windows Update Helper", s, &sz("powershell.exe -w hidden -enc ZQB4AGkAdAA="));
    set(&mut h, run, "Host Service", s, &sz("C:\\ProgramData\\scvhost.exe"));
    set(&mut h, run, "Demo Editor", s, &sz("\"C:\\Program Files\\Demo Editor\\DemoEditor.exe\" /tray"));
    set(&mut h, &format!("{ifeo}\\charmap.exe"), "Debugger", s, &sz("C:\\ProgramData\\scvhost.exe"));
    let id = "{0D1A5BAD-1111-2222-3333-444455556666}";
    let tc = "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache";
    set(&mut h, &format!("{tc}\\Tree\\zqkvxjwp"), "Id", s, &sz(id));
    set(&mut h, &format!("{tc}\\Tree\\zqkvxjwp"), "SD", reg::REG_BINARY, &[1, 0, 4, 0x80, 9, 9]);
    set(&mut h, &format!("{tc}\\Tasks\\{id}"), "Path", s, &sz("\\zqkvxjwp"));
    set(&mut h, &format!("{tc}\\Logon\\{id}"), "", reg::REG_BINARY, &[]);
    // cas rares : deux DLL AppInit dont une à garder, session d'ouverture détournée
    set(&mut h, "Microsoft\\Windows NT\\CurrentVersion\\Windows", "AppInit_DLLs", s, &sz("C:\\ProgramData\\a1.dll,C:\\bien\\ok.dll"));
    set(&mut h, "Microsoft\\Windows NT\\CurrentVersion\\Windows", "LoadAppInit_DLLs", reg::REG_DWORD, &dw(1));
    set(&mut h, "Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Userinit", s, &sz("C:\\Windows\\system32\\userinit.exe,C:\\ProgramData\\scvhost.exe,"));
    save(h, &cfg.join("SOFTWARE"));

    let mut h = Hive::load(cfg.join("SYSTEM")).unwrap();
    let svc = "ControlSet001\\Services\\wkzqxvbj";
    set(&mut h, svc, "Type", reg::REG_DWORD, &dw(0x10));
    set(&mut h, svc, "Start", reg::REG_DWORD, &dw(2));
    set(&mut h, svc, "ImagePath", reg::REG_EXPAND_SZ, &sz("C:\\ProgramData\\wkzqxvbj\\svchost.exe -k netsvcs"));
    set(&mut h, "ControlSet001\\Services\\Tcpip\\Parameters", "NameServer", s, &sz("203.0.113.53"));
    let mut b = sz("autocheck autochk *");
    b.extend(sz("evilboot"));
    b.extend([0, 0]);
    set(&mut h, "ControlSet001\\Control\\Session Manager", "BootExecute", reg::REG_MULTI_SZ, &b);
    // un vrai service de Windows détourné : offdiag doit refuser de le désactiver
    set(&mut h, "ControlSet001\\Services\\Schedule\\Parameters", "ServiceDll", reg::REG_EXPAND_SZ, &sz("C:\\ProgramData\\schedsvc.dll"));
    save(h, &cfg.join("SYSTEM"));

    let mut h = Hive::load(&nt).unwrap();
    set(&mut h, &format!("Software\\{run}"), "qxvzkwpt", s, &sz(&format!("\"{home}\\Local\\xkqvbzjw\\qxvzkwpt.exe\" /silent")));
    let is = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    set(&mut h, is, "ProxyServer", s, &sz("127.0.0.1:8899"));
    set(&mut h, is, "ProxyEnable", reg::REG_DWORD, &dw(1));
    save(h, &nt);

    let f = |rel: String| {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, b"MZ faux programme").unwrap();
    };
    f(format!("Users/{user}/AppData/Local/xkqvbzjw/qxvzkwpt.exe"));
    f(format!("Users/{user}/AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup/facture.pdf.exe"));
    for x in ["ProgramData/scvhost.exe", "ProgramData/a1.dll", "ProgramData/schedsvc.dll", "bien/ok.dll", "ProgramData/wkzqxvbj/svchost.exe", "Users/Public/zqkvxjwp.exe", "Program Files/Demo Editor/DemoEditor.exe"] {
        f(x.into());
    }
    let xml = "<?xml version=\"1.0\"?><Task><Settings><Enabled>true</Enabled></Settings><Actions><Exec><Command>C:\\Users\\Public\\zqkvxjwp.exe</Command></Exec></Actions></Task>";
    std::fs::write(root.join("Windows/System32/Tasks/zqkvxjwp"), xml).unwrap();
    let etc = root.join("Windows/System32/drivers/etc");
    std::fs::create_dir_all(&etc).unwrap();
    let mut t = std::fs::read(etc.join("hosts")).unwrap_or_default();
    // un octet non UTF-8 (accent en ANSI) ne doit pas être abîmé
    t.extend(b"# r\xe9seau\r\n127.0.0.1 www.malwarebytes.com # offdiag-demo\r\n0.0.0.0 www.virustotal.com # offdiag-demo\r\n203.0.113.7 www.banque.example # offdiag-demo\r\n10.0.0.5 nas\r\n");
    std::fs::write(etc.join("hosts"), t).unwrap();
}
