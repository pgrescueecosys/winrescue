//! Appliquer puis annuler doit rendre le disque à l'octet près.
//! HIVE_SAM=/chemin/SAM cargo test -p offdiag
use hive::{Hive, encode_utf16le, reg};
use offdiag::fix::{self, Choice};
use offdiag::{Machine, scan};
use std::collections::BTreeMap;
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

fn install(tag: &str) -> Option<PathBuf> {
    let sam = std::env::var_os("HIVE_SAM")?;
    let root = std::env::temp_dir().join(format!("offdiag-fix-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let cfg = root.join("Windows/System32/config");
    std::fs::create_dir_all(&cfg).unwrap();
    let mut h = Hive::load(&sam).unwrap();
    set(&mut h, "Microsoft\\Windows\\CurrentVersion\\Run", "Mal", reg::REG_SZ, &sz("C:\\ProgramData\\mal.exe"));
    set(&mut h, "Microsoft\\Windows\\CurrentVersion\\Run", "Bien", reg::REG_SZ, &sz("C:\\Program Files\\b\\b.exe"));
    set(&mut h, "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tree\\dossier\\T", "Id", reg::REG_SZ, &sz("{11111111-2222-3333-4444-555555555555}"));
    set(&mut h, "Microsoft\\Windows NT\\CurrentVersion\\Schedule\\TaskCache\\Tasks\\{11111111-2222-3333-4444-555555555555}", "Path", reg::REG_SZ, &sz("\\dossier\\T"));
    h.reseal();
    std::fs::write(cfg.join("SOFTWARE"), &h.data).unwrap();
    let mut h = Hive::load(&sam).unwrap();
    set(&mut h, "ControlSet001\\Services\\vilain", "Type", reg::REG_DWORD, &16u32.to_le_bytes());
    set(&mut h, "ControlSet001\\Services\\vilain", "Start", reg::REG_DWORD, &2u32.to_le_bytes());
    set(&mut h, "ControlSet001\\Services\\vilain", "ImagePath", reg::REG_SZ, &sz("C:\\ProgramData\\mal.exe"));
    set(&mut h, "ControlSet001\\Services\\filtre", "Type", reg::REG_DWORD, &1u32.to_le_bytes());
    set(&mut h, "ControlSet001\\Services\\filtre", "Start", reg::REG_DWORD, &1u32.to_le_bytes());
    let mut f = sz("Filtre");
    f.extend([0, 0]);
    set(&mut h, "ControlSet001\\Control\\Class\\{x}", "UpperFilters", reg::REG_MULTI_SZ, &f);
    h.reseal();
    std::fs::write(cfg.join("SYSTEM"), &h.data).unwrap();
    for (p, d) in [
        ("ProgramData/mal.exe", &b"MZ mal"[..]),
        ("Program Files/b/b.exe", b"MZ bien"),
        ("Windows/System32/Tasks/dossier/T", b"<Task><Actions><Exec><Command>C:\\ProgramData\\mal.exe</Command></Exec></Actions></Task>"),
        ("Windows/System32/drivers/etc/hosts", b"# r\xe9seau\r\n127.0.0.1 localhost\r\n6.6.6.6 banque.example\r\n1.2.3.4 nas"),
    ] {
        let p = root.join(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, d).unwrap();
    }
    Some(root)
}

/// Tous les fichiers, sans le dossier de sauvegarde.
fn content(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    let (mut out, mut stack) = (BTreeMap::new(), vec![root.to_path_buf()]);
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).unwrap().flatten() {
            let p = e.path();
            if p.is_dir() {
                if p.file_name().unwrap() != fix::DIR {
                    stack.push(p);
                }
            } else {
                out.insert(p.clone(), std::fs::read(&p).unwrap());
            }
        }
    }
    out
}

fn keys(root: &Path) -> Vec<String> {
    scan(&Machine::open(root).unwrap()).items.iter().map(fix::key).collect()
}

fn choose(root: &Path, pats: &[&str], file: bool) -> Vec<Choice> {
    let k = keys(root);
    pats.iter().map(|p| Choice { key: k.iter().find(|k| k.contains(p)).unwrap_or_else(|| panic!("{p} dans {k:?}")).clone(), file }).collect()
}

const ALL: [&str; 4] = ["[HKLM Run] Mal", "] vilain", "\\dossier\\T", "banque.example"];

#[test]
fn applique_puis_annule() {
    let Some(root) = install("cycle") else { return };
    let before = content(&root);
    let o = fix::apply(&root, &choose(&root, &ALL, true), false).unwrap();
    assert!(o.skipped.is_empty(), "{:?}", o.skipped);
    let k = keys(&root);
    assert!(!k.iter().any(|k| k.contains("] Mal ") || k.contains("dossier") || k.contains("banque")), "{k:?}");
    assert!(k.iter().any(|k| k.contains("] Bien ")) && k.iter().any(|k| k.contains("nas")));
    assert!(!root.join("ProgramData/mal.exe").exists());
    assert!(root.join("Program Files/b/b.exe").exists());
    let hosts = std::fs::read(root.join("Windows/System32/drivers/etc/hosts")).unwrap();
    assert_eq!(hosts, b"# r\xe9seau\r\n127.0.0.1 localhost\r\n1.2.3.4 nas");
    fix::undo(&root, &o.session, false).unwrap();
    assert!(content(&root) == before, "le disque doit revenir à l'octet près");
    assert!(fix::undo(&root, &o.session, false).is_err(), "pas deux fois");
    let _ = std::fs::remove_dir_all(root);
}

/// Windows a tourné entre-temps : on ne défait que nos modifications.
#[test]
fn annule_apres_changement() {
    let Some(root) = install("apres") else { return };
    let before = keys(&root);
    let o = fix::apply(&root, &choose(&root, &ALL, true), false).unwrap();
    let p = root.join("Windows/System32/config/SOFTWARE");
    let mut h = Hive::load(&p).unwrap();
    set(&mut h, "Microsoft\\Windows\\CurrentVersion\\Run", "Nouveau", reg::REG_SZ, &sz("C:\\Program Files\\n.exe"));
    h.reseal();
    std::fs::write(&p, &h.data).unwrap();
    fix::undo(&root, &o.session, false).unwrap();
    let mut after = keys(&root);
    let n = after.len();
    after.retain(|k| !k.contains("] Nouveau "));
    assert_eq!(after.len(), n - 1, "l'ajout de Windows est conservé");
    assert_eq!(after, before);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn refus() {
    let Some(root) = install("refus") else { return };
    let before = content(&root);
    // pilote filtre d'une classe de périphériques, ligne normale de hosts, ligne inconnue
    let mut c = choose(&root, &["] filtre", "localhost"], false);
    c.push(Choice { key: "01 - [HKLM Run] Absent => x".into(), file: false });
    let e = fix::apply(&root, &c, false).unwrap_err();
    assert!(e.contains("UpperFilters") && e.contains("ligne normale") && e.contains("absente du rapport"), "{e}");
    // ruche mal refermée : refus, sauf si on force
    let p = root.join("Windows/System32/config/SOFTWARE");
    let mut d = std::fs::read(&p).unwrap();
    d[4] = d[4].wrapping_add(1);
    std::fs::write(&p, &d).unwrap();
    let c = choose(&root, &["] Mal "], false);
    assert!(fix::apply(&root, &c, false).unwrap_err().contains("refermée proprement"));
    std::fs::write(&p, &before[&p]).unwrap();
    assert!(content(&root) == before && !root.join(fix::DIR).exists(), "un refus n'écrit rien");
    std::fs::write(&p, &d).unwrap();
    let o = fix::apply(&root, &c, true).unwrap();
    fix::undo(&root, &o.session, true).unwrap();
    assert_eq!(std::fs::read(&p).unwrap(), d);
    let _ = std::fs::remove_dir_all(root);
}

/// Coupure, journaux perdus : la ruche se propose à refermer, sans forcer, et l'annulation la rend
/// telle quelle.
#[test]
fn ruche_a_refermer() {
    let Some(root) = install("refermer") else { return };
    let p = root.join("Windows/System32/config/SOFTWARE");
    let mut d = std::fs::read(&p).unwrap();
    d[4] = d[4].wrapping_add(1);
    std::fs::write(&p, &d).unwrap();
    let c = choose(&root, &["] SOFTWARE =>"], false);
    assert_eq!(c.len(), 1);
    let o = fix::apply(&root, &c, false).unwrap();
    assert!(o.skipped.is_empty(), "{:?}", o.skipped);
    let h = Hive::load(&p).unwrap();
    assert!(!h.unclean && h.coherent());
    assert!(!scan(&Machine::open(&root).unwrap()).items.iter().any(|i| i.cat == offdiag::Cat::Hives));
    fix::undo(&root, &o.session, false).unwrap();
    assert_eq!(std::fs::read(&p).unwrap(), d);
    let _ = std::fs::remove_dir_all(root);
}

#[test]
fn liste_texte() {
    let Some(root) = install("liste") else { return };
    let r = scan(&Machine::open(&root).unwrap());
    // le rapport entier est une liste valable, présence et état compris
    let (c, missing) = fix::parse(&offdiag::render_txt(&r, offdiag::View::All), &r);
    assert!(missing.is_empty(), "{missing:?}");
    let mut k: Vec<String> = r.items.iter().map(fix::key).collect();
    let mut got: Vec<String> = c.iter().map(|c| c.key.clone()).collect();
    k.sort();
    k.dedup();
    got.sort();
    assert_eq!(got, k);
    let c = choose(&root, &ALL, true);
    assert_eq!(fix::parse(&fix::render(&c), &r), (c, vec![]));
    let (c, missing) = fix::parse("bla\n01 - [HKLM Run] Parti => c:\\x.exe\n", &r);
    assert!(c.is_empty() && missing.len() == 1);
    let _ = std::fs::remove_dir_all(root);
}
