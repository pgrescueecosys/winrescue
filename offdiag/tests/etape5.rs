//! Winsock, WMI, fichiers suspects : HIVE_SAM=/chemin/SAM cargo test -p offdiag
use hive::{Hive, encode_utf16le, reg};
use offdiag::alert::{Level, overall};
use offdiag::fix::{self, Choice};
use offdiag::{Cat, Item, Machine, scan};
use std::path::{Path, PathBuf};

fn put(root: &Path, p: &str, d: &[u8]) {
    let p = root.join(p);
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, d).unwrap();
}

/// Programme minimal, avec ou sans répertoire de signature.
fn exe(signed: bool) -> Vec<u8> {
    let mut v = vec![0u8; 1024];
    v[..2].copy_from_slice(b"MZ");
    v[60] = 128;
    v[128..132].copy_from_slice(b"PE\0\0");
    v[152..154].copy_from_slice(&[0x0b, 0x02]);
    v[152 + 112 + 36] = signed as u8;
    v
}

fn winsock(h: &mut Hive, n: u32, dll: &str, name: &str, chain: u32) {
    let mut path = vec!["ControlSet001".to_string(), "Services".into(), "WinSock2".into(), "Parameters".into(), "Protocol_Catalog9".into(), "Catalog_Entries64".into()];
    path.push(format!("{n:012}"));
    let p: Vec<&str> = path.iter().map(String::as_str).collect();
    for i in 0..p.len() {
        if h.resolve(&p[..=i]).is_err() {
            let up = h.resolve(&p[..i]).unwrap();
            h.add_subkey(&up, p[i]).unwrap();
        }
    }
    let mut d = vec![0u8; 888];
    d[..dll.len()].copy_from_slice(dll.as_bytes());
    d[300..304].copy_from_slice(&chain.to_le_bytes());
    let w = encode_utf16le(name);
    d[376..376 + w.len()].copy_from_slice(&w);
    let k = h.resolve(&p).unwrap();
    h.add_value(&k, "PackedCatalogItem", reg::REG_BINARY, &d).unwrap();
}

fn wmi_page() -> Vec<u8> {
    let recs: [&[u8]; 3] = [
        b"\0__FilterToConsumerBinding\0\0ActiveScriptEventConsumer.Name=\"Zed\"\0\0__EventFilter.Name=\"Toutes les minutes\"\0",
        b"\0ActiveScriptEventConsumer\0\0Zed\0\0VBScript\0\0CreateObject(\"WScript.Shell\").Run \"x\"\0",
        b"\0__EventFilter\0\0Toutes les minutes\0\0SELECT * FROM __InstanceModificationEvent\0",
    ];
    let mut p = vec![0u8; 8192];
    let mut at = 200;
    for (i, r) in recs.iter().enumerate() {
        for (j, v) in [i as u32 + 1, at as u32, r.len() as u32, 1].iter().enumerate() {
            p[i * 16 + j * 4..][..4].copy_from_slice(&v.to_le_bytes());
        }
        p[at..at + r.len()].copy_from_slice(r);
        at += r.len();
    }
    p
}

const L: &str = "Users/bob/AppData/Local";
const R: &str = "Users/bob/AppData/Roaming";

fn install() -> Option<PathBuf> {
    let sam = std::env::var_os("HIVE_SAM")?;
    let root = std::env::temp_dir().join(format!("offdiag-e5-{}", std::process::id()));
    let raw = std::fs::read(&sam).unwrap();
    put(&root, "Windows/System32/config/SOFTWARE", &raw);
    let mut h = Hive::load(&sam).unwrap();
    winsock(&mut h, 1, "%SystemRoot%\\system32\\mswsock.dll", "MSAFD Tcpip [TCP/IP]", 1);
    winsock(&mut h, 2, "C:\\Program Files\\Filtre\\lsp.dll", "Filtre over TCP", 2);
    winsock(&mut h, 3, "C:\\Program Files\\Parti\\p.dll", "Parti", 1);
    h.reseal();
    put(&root, "Windows/System32/config/SYSTEM", &h.data);
    put(&root, "Windows/System32/mswsock.dll", b"MZ");
    put(&root, "Program Files/Filtre/lsp.dll", b"MZ");
    put(&root, "Windows/System32/wbem/Repository/OBJECTS.DATA", &wmi_page());
    // louches (le compte n'a même pas de ruche)
    put(&root, &format!("{R}/maj.vbs"), b"x");
    put(&root, &format!("{R}/Truc/svchost.exe"), &exe(true));
    put(&root, &format!("{L}/a/facture.pdf.exe"), &exe(true));
    put(&root, &format!("{L}/photo.jpg"), &exe(false));
    put(&root, &format!("{L}/xkqzvwpj/xkqzvwpj.exe"), &exe(false));
    // normaux
    put(&root, &format!("{L}/Discord/Update.exe"), &exe(true));
    put(&root, &format!("{L}/Discord/app-1/Discord.exe"), &exe(false));
    put(&root, &format!("{L}/qzxkvwpj/qzxkvwpj.exe"), &exe(true));
    put(&root, &format!("{L}/Programs/x.pdf.exe"), &exe(true));
    put(&root, &format!("{L}/vraie.jpg"), b"\xff\xd8");
    Some(root)
}

fn items(root: &Path) -> Vec<Item> {
    scan(&Machine::open(root).unwrap()).items
}

#[test]
fn detecte() {
    let Some(root) = install() else { return };
    let v = items(&root);
    let get = |n: &str| v.iter().find(|i| i.name == n).unwrap_or_else(|| panic!("{n}"));
    let lvl = |n: &str| overall(&get(n).alerts);
    assert!(get("MSAFD Tcpip [TCP/IP]").standard);
    assert_eq!((lvl("Filtre over TCP"), lvl("Parti")), (Some(Level::Warn), Some(Level::Strong)));
    assert_eq!(lvl("Zed"), Some(Level::Strong));
    assert!(get("Zed").command.contains("WScript.Shell") && get("Zed").details.iter().any(|d| d.1.starts_with("SELECT")));
    let mut f: Vec<_> = v.iter().filter(|i| i.cat == Cat::Files).map(|i| (i.name.as_str(), overall(&i.alerts).unwrap())).collect();
    f.sort();
    use Level::*;
    assert_eq!(f, [("facture.pdf.exe", Strong), ("maj.vbs", Warn), ("photo.jpg", Strong), ("svchost.exe", Strong), ("xkqzvwpj.exe", Warn)]);

    // quarantaine puis retour
    let p = root.join(R).join("Truc/svchost.exe");
    let c = vec![Choice { key: fix::key(get("svchost.exe")), file: false }];
    let o = fix::apply(&root, &c, false).unwrap();
    assert!(o.skipped.is_empty(), "{:?}", o.skipped);
    assert!(!p.exists());
    fix::undo(&root, &o.session, false).unwrap();
    assert!(p.exists());
    let _ = std::fs::remove_dir_all(root);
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

/// Réglage de connexion binaire : (drapeaux, proxy, script).
fn conn(first: u32, flags: u32, proxy: &str, script: &str) -> Vec<u8> {
    let mut v: Vec<u8> = [first, 0, flags].iter().flat_map(|x| x.to_le_bytes()).collect();
    for s in [proxy, "", script] {
        v.extend((s.len() as u32).to_le_bytes());
        v.extend(s.as_bytes());
    }
    v
}

#[test]
fn reseau_piege_puis_retabli() {
    let Some(sam) = std::env::var_os("HIVE_SAM") else { return };
    let root = std::env::temp_dir().join(format!("offdiag-net-{}", std::process::id()));
    let sz = |s: &str| encode_utf16le(&format!("{s}\0"));
    const T: &str = "ControlSet001\\Services\\Tcpip\\Parameters";
    const FW: &str = "ControlSet001\\Services\\SharedAccess\\Parameters\\FirewallPolicy";
    const IS: &str = "Microsoft\\Windows\\CurrentVersion\\Internet Settings";
    let one = 1u32.to_le_bytes();
    let zero = 0u32.to_le_bytes();
    let mut h = Hive::load(&sam).unwrap();
    winsock(&mut h, 1, "%SystemRoot%\\system32\\mswsock.dll", "MSAFD Tcpip [TCP/IP]", 1);
    set(&mut h, T, "DataBasePath", reg::REG_EXPAND_SZ, &sz("C:\\ProgramData\\etc"));
    set(&mut h, "ControlSet001\\Services\\Tcpip6\\Parameters\\Interfaces\\{a}", "NameServer", reg::REG_SZ, &sz("2001:db8::bad"));
    set(&mut h, &format!("{T}\\Interfaces\\{{b}}"), "ProfileNameServer", reg::REG_SZ, &sz("6.6.6.6"));
    set(&mut h, "ControlSet001\\Services\\Dnscache\\Parameters\\DnsPolicyConfig\\{c}", "GenericDNSServers", reg::REG_SZ, &sz("6.6.6.7"));
    set(&mut h, "ControlSet001\\Services\\Dnscache\\Parameters\\DnsPolicyConfig\\{c}", "Name", reg::REG_MULTI_SZ, &sz(".\0"));
    for (p, v) in [("DomainProfile", &one), ("StandardProfile", &one), ("PublicProfile", &zero)] {
        set(&mut h, &format!("{FW}\\{p}"), "EnableFirewall", reg::REG_DWORD, v);
    }
    set(&mut h, "ControlSet001\\Services\\MpsSvc", "Start", reg::REG_DWORD, &4u32.to_le_bytes());
    h.reseal();
    put(&root, "Windows/System32/config/SYSTEM", &h.data);
    let mut h = Hive::load(&sam).unwrap();
    set(&mut h, &format!("{IS}\\Connections"), "WinHttpSettings", reg::REG_BINARY, &conn(0x28, 3, "6.6.6.6:80", ""));
    h.reseal();
    put(&root, "Windows/System32/config/SOFTWARE", &h.data);
    let mut h = Hive::load(&sam).unwrap();
    set(&mut h, &format!("Software\\{IS}\\Connections"), "DefaultConnectionSettings", reg::REG_BINARY, &conn(0x46, 5, "", "http://x.example/p.pac"));
    h.reseal();
    put(&root, "Users/bob/NTUSER.DAT", &h.data);
    put(&root, "Windows/System32/mswsock.dll", b"MZ");
    put(&root, "Windows/System32/drivers/etc/hosts", b"# rien\r\n");

    let net = |v: Vec<Item>| v.into_iter().filter(|i| i.cat == Cat::Network && !i.standard).collect::<Vec<_>>();
    let v = net(items(&root));
    let (same, bad): (Vec<Item>, Vec<Item>) = v.into_iter().partition(|i| i.unchanged);
    assert_eq!(same.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["Winsock"]);
    let mut got: Vec<(&str, &str)> = bad.iter().map(|i| (i.location.as_str(), i.command.as_str())).collect();
    got.sort();
    assert_eq!(got, [
        ("Pare-feu", "EnableFirewall = 0"),
        ("Pare-feu", "MpsSvc désactivé"),
        ("Règle DNS", "6.6.6.7"),
        ("Tcpip6\\NameServer", "2001:db8::bad"),
        ("Tcpip\\NameServer", "6.6.6.6"),
        ("WinHTTP", "6.6.6.6:80"),
        ("bob Internet Settings", "http://x.example/p.pac"),
        ("hosts", "C:\\ProgramData\\etc"),
    ]);
    assert!(bad.iter().all(|i| overall(&i.alerts) >= Some(Level::Warn) && i.fix.possible()), "{bad:#?}");

    let c: Vec<Choice> = bad.iter().map(|i| Choice { key: fix::key(i), file: false }).collect();
    let o = fix::apply(&root, &c, false).unwrap();
    assert!(o.skipped.is_empty(), "{:?}", o.skipped);
    let v = net(items(&root));
    assert_eq!(v.iter().map(|i| i.name.as_str()).collect::<Vec<_>>(), ["DNS", "Fichier hosts", "Pare-feu", "Proxy", "Winsock"]);
    fix::undo(&root, &o.session, false).unwrap();
    assert_eq!(net(items(&root)).iter().filter(|i| !i.unchanged).count(), bad.len());
    let _ = std::fs::remove_dir_all(root);
}
