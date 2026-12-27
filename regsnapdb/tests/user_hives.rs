//! HIVE_SAM=/chemin/SAM cargo test -p regsnapdb
use regsnapdb::{apply_hive, changeset, hives_warn, target_file, PatchOp, Store};
use regsnapdb::hive::{reg, Hive};
use std::path::{Path, PathBuf};

fn install(tag: &str) -> Option<PathBuf> {
    let sam = std::env::var_os("HIVE_SAM")?;
    let root = std::env::temp_dir().join(format!("regsnap-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let cp = |rel: &str| {
        let d = root.join(rel);
        std::fs::create_dir_all(d.parent().unwrap()).unwrap();
        std::fs::copy(&sam, d).unwrap();
    };
    cp("Windows/System32/config/SAM");
    cp("Users/bob/NTUSER.DAT");
    cp("Users/bob/AppData/Local/Microsoft/Windows/UsrClass.dat");
    cp("Users/alice/ntuser.dat"); // casse différente
    cp("Users/Default/NTUSER.DAT");
    std::fs::write(root.join("Windows/System32/config/SAM.LOG1"), b"x").unwrap();
    std::fs::write(root.join("Windows/System32/config/PASUNERUCHE"), b"x").unwrap();
    Some(root)
}

fn edit(p: &Path) {
    let mut h = Hive::load(p).unwrap();
    let k = h.resolve(&["SAM"]).unwrap();
    h.add_subkey(&k, "zzTest").unwrap();
    let k = h.resolve(&["SAM", "zzTest"]).unwrap();
    h.add_value(&k, "v", reg::REG_DWORD, &7u32.to_le_bytes()).unwrap();
    h.reseal();
    std::fs::write(p, &h.data).unwrap();
}

#[test]
fn capture_diff_apply_ruche_utilisateur() {
    let Some(root) = install("cycle") else { return };
    let config = root.join("Windows/System32/config");
    let mut st = Store::open(root.join("t.db")).unwrap();
    let a = st.ingest(&config, "", "", None).unwrap();
    assert_eq!(st.list().unwrap()[0].hives, ["NTUSER:alice", "NTUSER:bob", "SAM", "USRCLASS:bob"]);

    let ntuser = target_file(&config, "NTUSER:bob").unwrap();
    let orig = std::fs::read(&ntuser).unwrap();
    edit(&ntuser);
    let b = st.ingest(&config, "", "", None).unwrap();
    let ps = changeset(&st, a, &st, b).unwrap();
    assert_eq!(ps.iter().map(|p| (p.hive.as_str(), p.op.clone())).collect::<Vec<_>>(),
        [("NTUSER:bob", PatchOp::KeyAdd), ("NTUSER:bob", PatchOp::ValSet)]);
    assert!(hives_warn(&st, a, &st, b).unwrap().is_none());

    // rejeu sur l'état d'origine, puis retour
    std::fs::write(&ntuser, &orig).unwrap();
    let mut h = Hive::load(&ntuser).unwrap();
    assert_eq!(apply_hive(&mut h, &ps, "NTUSER:bob", false).applied, 2);
    assert!(h.resolve(&["SAM", "zzTest"]).is_ok());
    let back: Vec<_> = ps.iter().map(|p| p.reversed()).collect();
    let r = apply_hive(&mut h, &back, "NTUSER:bob", false);
    assert!(r.errors.is_empty() && r.conflicts.is_empty(), "{r:?}");
    assert!(h.resolve(&["SAM", "zzTest"]).is_err());
    std::fs::remove_dir_all(root).unwrap();
}

#[test]
fn ruche_d_un_seul_cote_non_comparee_et_dates() {
    let Some(root) = install("vieux") else { return };
    let config = root.join("Windows/System32/config");
    let mut st = Store::open(root.join("t.db")).unwrap();
    let a = st.ingest_with(&config, "", "", None, 0, false, None, &mut |_, _, _| {}).unwrap();
    edit(&config.join("SAM"));
    let b = st.ingest(&config, "", "", None).unwrap();
    let ps = changeset(&st, a, &st, b).unwrap();
    assert!(ps.iter().all(|p| p.hive == "SAM") && ps.len() == 2);
    assert!(hives_warn(&st, a, &st, b).unwrap().unwrap().contains("seulement dans B : NTUSER:alice"));
    std::fs::remove_dir_all(root).unwrap();
}

/// 1re connexion d'un utilisateur entre A et B : nouveau profil, pas un écart de périmètre.
#[test]
fn nouveau_profil_entre_deux_captures() {
    let Some(root) = install("nouveau") else { return };
    let sam = std::env::var_os("HIVE_SAM").unwrap();
    let config = root.join("Windows/System32/config");
    let scan = |st: &mut Store, id: i64| {
        let roots = regsnapdb::discover_appdata_roots(&root);
        st.ingest_fs(id, &root, &roots, &[], &[], false, &mut |_| {}).unwrap();
    };
    std::fs::create_dir_all(root.join("Users/bob/AppData/Roaming")).unwrap();
    std::fs::write(root.join("Users/bob/AppData/Roaming/a.txt"), b"a").unwrap();
    let mut st = Store::open(root.join("n.db")).unwrap();
    let a = st.ingest(&config, "", "", None).unwrap();
    scan(&mut st, a);
    // A sans ruches utilisateur (réglage) : l'écart reste signalé
    let a0 = st.ingest_with(&config, "", "", None, 1, false, None, &mut |_, _, _| {}).unwrap();
    scan(&mut st, a0);

    // yoyo se connecte : profil, ruches et AppData apparaissent
    for rel in ["Users/yoyo/NTUSER.DAT", "Users/yoyo/AppData/Local/Microsoft/Windows/UsrClass.dat"] {
        let d = root.join(rel);
        std::fs::create_dir_all(d.parent().unwrap()).unwrap();
        std::fs::copy(&sam, d).unwrap();
    }
    std::fs::create_dir_all(root.join("Users/yoyo/AppData/Roaming/Appli")).unwrap();
    std::fs::write(root.join("Users/yoyo/AppData/Roaming/Appli/conf.ini"), b"x").unwrap();
    let b = st.ingest(&config, "", "", None).unwrap();
    scan(&mut st, b);

    let pc = regsnapdb::profile_changes(&st, a, &st, b).unwrap();
    assert_eq!(pc.new, ["yoyo"]);
    assert!(pc.gone.is_empty());
    assert!(pc.note().unwrap().contains("yoyo"));
    assert!(hives_warn(&st, a, &st, b).unwrap().is_none(), "nouveau profil ≠ ruches non comparées");
    assert!(regsnapdb::fs_perimeter_warn(&st, a, &st, b).unwrap().is_none(), "nouveau profil ≠ écart de périmètre");
    let fs = regsnapdb::fs_changeset(&st, a, &st, b).unwrap();
    assert!(fs.iter().any(|f| f.path.to_lowercase().ends_with("appli\\conf.ini")), "{fs:?}");

    // sens inverse : profil disparu
    assert_eq!(regsnapdb::profile_changes(&st, b, &st, a).unwrap().gone, ["yoyo"]);

    // A capturé sans ruches utilisateur : on ne peut pas conclure, l'avertissement reste
    assert!(regsnapdb::profile_changes(&st, a0, &st, b).unwrap().new.is_empty());
    assert!(hives_warn(&st, a0, &st, b).unwrap().is_some());
    let _ = std::fs::remove_dir_all(root);
}

/// Capture à partager : ni mots de passe, ni traces ; et rien n'est pris pour une suppression.
#[test]
fn capture_a_partager() {
    use regsnapdb::share::{Keep, is_private};
    let is_private = |p: &str, n: &str| is_private(p, n, Keep::default());
    assert!(is_private("Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "DefaultPassword"));
    assert!(is_private("Software\\Microsoft\\Internet Explorer\\TypedURLs", "url1"));
    assert!(!is_private("Microsoft\\Windows NT\\CurrentVersion\\Winlogon", "Shell"));
    assert!(!is_private("Software\\Microsoft\\Windows\\CurrentVersion\\Explorer\\RunMRU", "a"));
    let Some(root) = install("partage") else { return };
    let config = root.join("Windows/System32/config");
    // un mot de passe et un site tapé dans la ruche de bob
    let p = root.join("Users/bob/NTUSER.DAT");
    let mut h = Hive::load(&p).unwrap();
    for (key, name) in [("Outil", "Password"), ("TypedURLs", "url1"), ("Outil", "Couleur")] {
        let path = if key == "TypedURLs" { vec!["SAM", "Internet Explorer", key] } else { vec!["SAM", key] };
        for i in 1..path.len() {
            if h.resolve(&path[..=i]).is_err() {
                let up = h.resolve(&path[..i]).unwrap();
                h.add_subkey(&up, path[i]).unwrap();
            }
        }
        let k = h.resolve(&path).unwrap();
        h.add_value(&k, name, 1, b"s\0e\0c\0r\0e\0t\0-\0x\0").unwrap();
    }
    h.reseal();
    std::fs::write(&p, &h.data).unwrap();
    let secret = |db: &std::path::Path, needle: &[u8]| std::fs::read(db).unwrap().windows(needle.len()).any(|w| w == needle);

    let full = root.join("complet.db");
    let mut st = Store::open(&full).unwrap();
    let a = st.ingest(&config, "", "", None).unwrap();
    let b = st.ingest_with(&config, "", "", None, 0, true, Some(Keep::default()), &mut |_, _, _| {}).unwrap();
    assert_eq!(st.list().unwrap()[1].hives, ["NTUSER:alice", "NTUSER:bob", "USRCLASS:bob"]);
    assert_eq!(st.private_shots().unwrap(), [a]);
    // dans un sens comme dans l'autre : aucune différence, rien à effacer ni à remettre
    assert!(changeset(&st, a, &st, b).unwrap().is_empty() && changeset(&st, b, &st, a).unwrap().is_empty());
    assert!(hives_warn(&st, a, &st, b).unwrap().unwrap().contains("SAM"));

    // copie de la capture complète
    let out = root.join("copie.db");
    let id = st.share(a, &out, Keep::default()).unwrap();
    assert!(st.share(a, &out, Keep::default()).is_err(), "n'écrase rien");
    let c = Store::open_read(&out).unwrap();
    assert!(changeset(&st, b, &c, id).unwrap().is_empty());
    assert!(c.private_shots().unwrap().is_empty());
    assert_eq!(c.list().unwrap()[0].taken_at, st.list().unwrap()[0].taken_at);
    drop(c);
    assert!(!root.join("copie.db-wal").exists());
    let v = |db: &std::path::Path| Store::open_read(db).unwrap().hive(1, "NTUSER:bob").unwrap().unwrap();
    let names = |h: &Hive, p: &[&str]| h.values(&h.resolve(p).unwrap()).unwrap().into_iter().map(|v| v.name).collect::<Vec<_>>();
    assert_eq!(names(&v(&out), &["SAM", "Outil"]), ["Couleur"]);
    assert!(names(&v(&out), &["SAM", "Internet Explorer", "TypedURLs"]).is_empty());
    // sites gardés à la demande, jamais les mots de passe
    let some = root.join("sites.db");
    st.share(a, &some, Keep { sites: true, recent: false }).unwrap();
    assert_eq!(names(&v(&some), &["SAM", "Internet Explorer", "TypedURLs"]), ["url1"]);
    assert_eq!(names(&v(&some), &["SAM", "Outil"]), ["Couleur"]);
    let c = Store::open_read(&some).unwrap();
    assert!(changeset(&c, 1, &st, b).unwrap().is_empty() && changeset(&c, 1, &st, a).unwrap().is_empty());
    // alléger une capture déjà allégée ne fait pas croire que les sites y sont
    let again = root.join("encore.db");
    st.share(b, &again, Keep { sites: true, recent: true }).unwrap();
    assert_eq!(Store::open_read(&again).unwrap().shared(1).unwrap(), Some(Keep::default()));
    // rien non plus dans les octets du fichier (la base complète, elle, le contient)
    drop(st);
    assert!(secret(&full, b"url1") && !secret(&out, b"url1"));
    std::fs::remove_dir_all(root).unwrap();
}
