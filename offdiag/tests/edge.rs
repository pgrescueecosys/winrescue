//! Vrai profil Edge : EDGE_PROFILE=dossier(Preferences, Secure Preferences) HIVE_SAM=… cargo test -p offdiag
use offdiag::fix::{self, Choice};
use offdiag::{Cat, Item, Machine, scan};
use serde_json::Value;
use std::path::Path;

fn nav(root: &Path) -> Vec<Item> {
    scan(&Machine::open(root).unwrap()).items.into_iter().filter(|i| i.cat == Cat::Browsers).collect()
}

#[test]
fn moteur_et_demarrage() {
    let (Some(sam), Some(src)) = (std::env::var_os("HIVE_SAM"), std::env::var_os("EDGE_PROFILE")) else { return };
    let root = std::env::temp_dir().join(format!("offdiag-edge-{}", std::process::id()));
    for h in ["Windows/System32/config/SOFTWARE", "Windows/System32/config/SYSTEM", "Users/bob/NTUSER.DAT"] {
        std::fs::create_dir_all(root.join(h).parent().unwrap()).unwrap();
        std::fs::copy(&sam, root.join(h)).unwrap();
    }
    let d = root.join("Users/bob/AppData/Local/Microsoft/Edge/User Data/Default");
    std::fs::create_dir_all(&d).unwrap();
    let names = ["Secure Preferences", "Preferences"];
    for f in names {
        std::fs::copy(Path::new(&src).join(f), d.join(f)).unwrap();
    }
    let read = || names.map(|f| std::fs::read(d.join(f)).unwrap());
    let before = read();
    let c: Vec<Choice> = nav(&root).iter().filter(|i| i.name == "Moteur de recherche" || i.name == "Page de démarrage").map(|i| Choice { key: fix::key(i), file: false }).collect();
    assert_eq!(c.len(), 2);
    let o = fix::apply(&root, &c, false).unwrap();
    assert!(o.skipped.is_empty(), "{:?}", o.skipped);
    let after = read();
    // hors réglages retirés, tout est identique, sceaux compris
    let v = |d: &[u8]| serde_json::from_slice::<Value>(d).unwrap();
    let (a, b) = (v(&before[0]), v(&after[0]));
    assert_eq!(a["protection"], b["protection"]);
    assert_eq!(a["extensions"], b["extensions"]);
    assert!(b["session"].get("startup_urls").is_none() && b["default_search_provider_data"].get("template_url_data").is_none());
    assert!(v(&after[1])["default_search_provider_data"].get("mirrored_template_url_data").is_none());
    let keep = |v: &[Item]| v.iter().filter(|i| i.unchanged).map(|i| i.command.clone()).collect::<Vec<_>>();
    assert_eq!(keep(&nav(&root)), ["moteur de recherche, page d'accueil, page de démarrage"], "après correction");
    fix::undo(&root, &o.session, false).unwrap();
    assert_eq!(keep(&nav(&root)), ["page d'accueil"], "moteur et démarrage changés");
    assert!(read() == before, "à l'octet près");

    // Edge a tourné depuis : on n'écrase pas
    let o = fix::apply(&root, &c, false).unwrap();
    let mut p = v(&std::fs::read(d.join("Preferences")).unwrap());
    p["neuf"] = true.into();
    std::fs::write(d.join("Preferences"), p.to_string()).unwrap();
    let u = fix::undo(&root, &o.session, false).unwrap();
    assert!(u.skipped.iter().any(|s| s.contains("réécrit")), "{:?}", u.skipped);
    assert_eq!(v(&std::fs::read(d.join("Preferences")).unwrap())["neuf"], true);
    let _ = std::fs::remove_dir_all(root);
}

/// Vrai profil Opera : OPERA_PROFILE=dossier(Default-Preferences, Default-Secure Preferences)
#[test]
fn opera() {
    let (Some(sam), Some(src)) = (std::env::var_os("HIVE_SAM"), std::env::var_os("OPERA_PROFILE")) else { return };
    let root = std::env::temp_dir().join(format!("offdiag-opera-{}", std::process::id()));
    for h in ["Windows/System32/config/SOFTWARE", "Windows/System32/config/SYSTEM", "Users/bob/NTUSER.DAT"] {
        std::fs::create_dir_all(root.join(h).parent().unwrap()).unwrap();
        std::fs::copy(&sam, root.join(h)).unwrap();
    }
    let d = root.join("Users/bob/AppData/Roaming/Opera Software/Opera Stable/Default");
    let id = "ldfkcgjipgfchpnojicdgpgiocoeelik";
    std::fs::create_dir_all(d.join("Extensions").join(id).join("2026.9.15_0")).unwrap();
    for f in ["Secure Preferences", "Preferences"] {
        std::fs::copy(Path::new(&src).join(format!("Default-{f}")), d.join(f)).unwrap();
    }
    let v = nav(&root);
    let ext: Vec<&str> = v.iter().filter(|i| i.command.len() == 32 && !i.standard).map(|i| i.name.as_str()).collect();
    assert_eq!(ext, ["Privacy Badger"], "les modules d'Opera ne comptent pas");
    assert!(!v.iter().any(|i| i.name == "Moteur de recherche"));
    assert_eq!(v.iter().filter(|i| i.unchanged).map(|i| i.command.as_str()).collect::<Vec<_>>(), ["moteur de recherche (Google Search), page d'accueil, page de démarrage"]);
    let c = vec![Choice { key: fix::key(v.iter().find(|i| i.command == id).unwrap()), file: false }];
    let o = fix::apply(&root, &c, false).unwrap();
    assert!(o.skipped.is_empty(), "{:?}", o.skipped);
    assert!(!std::fs::read_to_string(d.join("Secure Preferences")).unwrap().contains(&format!("\"{id}\":{{\"active")));
    assert!(!d.join("Extensions").join(id).exists() && !nav(&root).iter().any(|i| i.command == id));
    fix::undo(&root, &o.session, false).unwrap();
    assert!(d.join("Extensions").join(id).exists() && nav(&root).len() == v.len());
    let _ = std::fs::remove_dir_all(root);
}

/// Dérivés de Chrome qui ne sont pas dans la liste, installés à la main ou par le Store.
#[test]
fn navigateurs_inconnus() {
    let (Some(sam), Some(src)) = (std::env::var_os("HIVE_SAM"), std::env::var_os("EDGE_PROFILE")) else { return };
    let root = std::env::temp_dir().join(format!("offdiag-inconnu-{}", std::process::id()));
    for h in ["Windows/System32/config/SOFTWARE", "Windows/System32/config/SYSTEM", "Users/bob/NTUSER.DAT"] {
        std::fs::create_dir_all(root.join(h).parent().unwrap()).unwrap();
        std::fs::copy(&sam, root.join(h)).unwrap();
    }
    for p in [
        "Microsoft/Edge/User Data",                                   // connu : pas en double
        "Dia/User Data",
        "Packages/TheBrowserCompany.Arc_x/LocalCache/Local/Arc/User Data",
        "Appli/EBWebView",                                            // Chromium embarqué
    ] {
        let d = root.join("Users/bob/AppData/Local").join(p);
        std::fs::create_dir_all(d.join("Default")).unwrap();
        std::fs::write(d.join("Local State"), "{}").unwrap();
        for f in ["Secure Preferences", "Preferences"] {
            std::fs::copy(Path::new(&src).join(f), d.join("Default").join(f)).unwrap();
        }
    }
    let mut who: Vec<String> = nav(&root).into_iter().filter(|i| i.name == "Moteur de recherche").map(|i| i.location).collect();
    who.sort();
    assert_eq!(who, ["bob · Arc", "bob · Dia", "bob · Edge"]);
    let _ = std::fs::remove_dir_all(root);
}

/// Plusieurs profils : chacun son nom. Et une tâche qui donne son programme sans chemin.
#[test]
fn profils_nommes_et_dossier_de_travail() {
    let (Some(sam), Some(src)) = (std::env::var_os("HIVE_SAM"), std::env::var_os("EDGE_PROFILE")) else { return };
    let root = std::env::temp_dir().join(format!("offdiag-profils-{}", std::process::id()));
    for h in ["Windows/System32/config/SOFTWARE", "Windows/System32/config/SYSTEM", "Users/bob/NTUSER.DAT"] {
        std::fs::create_dir_all(root.join(h).parent().unwrap()).unwrap();
        std::fs::copy(&sam, root.join(h)).unwrap();
    }
    let ud = root.join("Users/bob/AppData/Local/Google/Chrome/User Data");
    for d in ["Default", "Profile 1", "Profile 2", "System Profile"] {
        std::fs::create_dir_all(ud.join(d)).unwrap();
        for f in ["Secure Preferences", "Preferences"] {
            std::fs::copy(Path::new(&src).join(f), ud.join(d).join(f)).unwrap();
        }
    }
    // d'origine dans Profile 2 : le nom du profil ne doit pas gêner la reconnaissance du moteur
    let google = r#"{"default_search_provider_data":{"template_url_data":{"short_name":"Google","url":"https://www.google.com/search?q={searchTerms}","prepopulate_id":1}}}"#;
    std::fs::write(ud.join("Profile 2/Preferences"), google).unwrap();
    std::fs::write(ud.join("Profile 2/Secure Preferences"), "{}").unwrap();
    std::fs::write(ud.join("Local State"), r#"{"profile":{"info_cache":{"Default":{"name":"Perso"},"Profile 1":{"name":"Perso"},"Profile 2":{"name":"Travail"}}}}"#).unwrap();

    let w = root.join("Users/bob/AppData/Roaming/LibreWolf/WinUpdater");
    std::fs::create_dir_all(&w).unwrap();
    std::fs::write(w.join("LibreWolf-WinUpdater.exe"), "MZ").unwrap();
    let t = root.join("Windows/System32/Tasks");
    std::fs::create_dir_all(&t).unwrap();
    let xml = |exe: &str| format!(r"<Task><Actions><Exec><Command>{exe}</Command><Arguments>/Scheduled</Arguments><WorkingDirectory>C:\Users\bob\AppData\Roaming\LibreWolf\WinUpdater</WorkingDirectory></Exec></Actions></Task>");
    std::fs::write(t.join("Maj"), xml("LibreWolf-WinUpdater.exe")).unwrap();
    std::fs::write(t.join("Faux"), xml("autre.exe")).unwrap();

    let all = scan(&Machine::open(&root).unwrap()).items;
    let mut who: Vec<&str> = all.iter().filter(|i| i.cat == Cat::Browsers && i.name == "Moteur de recherche").map(|i| i.location.as_str()).collect();
    who.sort();
    assert_eq!(who, ["bob · Chrome (Perso, Default)", "bob · Chrome (Perso, Profile 1)"]);
    assert!(all.iter().any(|i| i.unchanged && i.location == "bob · Chrome (Travail)" && i.command.contains("moteur de recherche (Google)")));
    let task = |n: &str| all.iter().find(|i| i.cat == Cat::Tasks && i.name.ends_with(n)).unwrap();
    let bad = |i: &Item| i.alerts.iter().any(|a| a.level != offdiag::alert::Level::Info);
    assert!(task("Maj").target_ok == Some(true) && !bad(task("Maj")), "{:?}", task("Maj"));
    assert!(task("Faux").target_ok == Some(false) && bad(task("Faux")));
    let _ = std::fs::remove_dir_all(root);
}

/// Vrai profil Opera GX : OPERAGX_PROFILE=dossier(Preferences, Secure Preferences). Twitch et My Games
/// viennent d'Opera, qui les remet quand on les retire.
#[test]
fn opera_gx() {
    let (Some(sam), Some(src)) = (std::env::var_os("HIVE_SAM"), std::env::var_os("OPERAGX_PROFILE")) else { return };
    let root = std::env::temp_dir().join(format!("offdiag-gx-{}", std::process::id()));
    for h in ["Windows/System32/config/SOFTWARE", "Windows/System32/config/SYSTEM", "Users/bob/NTUSER.DAT"] {
        std::fs::create_dir_all(root.join(h).parent().unwrap()).unwrap();
        std::fs::copy(&sam, root.join(h)).unwrap();
    }
    let d = root.join("Users/bob/AppData/Roaming/Opera Software/Opera GX Stable");
    std::fs::create_dir_all(&d).unwrap();
    for f in ["Secure Preferences", "Preferences"] {
        std::fs::copy(Path::new(&src).join(f), d.join(f)).unwrap();
    }
    let v = nav(&root);
    let twitch = v.iter().find(|i| i.command == "aelmefcddnelhophneodelaokjogeemi").unwrap();
    assert!(twitch.standard && twitch.alerts.is_empty() && !twitch.fix.possible(), "{twitch:?}");
    let shown: Vec<&str> = v.iter().filter(|i| !i.standard && !i.unchanged).map(|i| i.name.as_str()).collect();
    assert!(shown.is_empty(), "{shown:?}");
    let _ = std::fs::remove_dir_all(root);
}
