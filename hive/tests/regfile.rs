//! Services et export `.reg` sur une vraie ruche : HIVE_SAM=/chemin/SAM cargo test -p hive
use hive::regfile::{Op, current_set, explain, ops};
use hive::{Hive, encode_utf16le, reg, services};

fn add(h: &mut Hive, path: &[&str], name: &str, t: u32, d: &[u8]) {
    for i in 0..path.len() {
        if h.resolve(&path[..=i]).is_err() {
            let up = h.resolve(&path[..i]).unwrap();
            h.add_subkey(&up, path[i]).unwrap();
        }
    }
    let k = h.resolve(path).unwrap();
    h.add_value(&k, name, t, d).unwrap();
}

/// Rejoue les opérations sur une autre ruche, comme le ferait regedit.
fn replay(h: &mut Hive, all: &hive::regfile::Ops) {
    for (p, ops) in all {
        let p: Vec<&str> = p.split('\\').collect();
        for o in ops {
            match o {
                Op::DelKey => {
                    fn wipe(h: &mut Hive, p: &[&str]) {
                        let k = h.resolve(p).unwrap();
                        for (n, _) in h.subkeys(&k).unwrap() {
                            wipe(h, &[p, &[n.as_str()]].concat());
                        }
                        let names: Vec<String> = h.values(&h.resolve(p).unwrap()).unwrap().into_iter().map(|v| v.name).collect();
                        for n in names {
                            let k = h.resolve(p).unwrap();
                            h.delete_value(&k, &n).unwrap();
                        }
                        let up = h.resolve(&p[..p.len() - 1]).unwrap();
                        h.delete_subkey(&up, p[p.len() - 1]).unwrap();
                    }
                    wipe(h, &p);
                }
                Op::AddKey => {
                    let up = h.resolve(&p[..p.len() - 1]).unwrap();
                    h.add_subkey(&up, p[p.len() - 1]).unwrap();
                }
                Op::Set(n, t, d) => {
                    let k = h.resolve(&p).unwrap();
                    let shown = if n.is_empty() { "(default)" } else { n };
                    if h.values(&k).unwrap().iter().any(|v| v.name == shown) {
                        h.set_value_raw(&k, shown, *t, d).unwrap();
                    } else {
                        h.add_value(&k, n, *t, d).unwrap();
                    }
                }
                Op::Del(n) => {
                    let k = h.resolve(&p).unwrap();
                    h.delete_value(&k, n).unwrap();
                }
            }
        }
    }
}

#[test]
fn aller_et_retour() {
    let Some(sam) = std::env::var_os("HIVE_SAM") else { return };
    let mut old = Hive::load(sam).unwrap();
    let dw = |n: u32| n.to_le_bytes();
    let sz = |s: &str| encode_utf16le(&format!("{s}\0"));
    add(&mut old, &["Select"], "Current", reg::REG_DWORD, &dw(2));
    let s = |n| ["ControlSet002", "Services", n];
    for (n, ty, start, img) in [("Truc", 16, 2, "\"C:\\Program Files\\t\\t.exe\" -s"), ("Disque", 1, 0, "system32\\drivers\\d.sys"), ("Reglage", 0, 0, "")] {
        add(&mut old, &s(n), "Type", reg::REG_DWORD, &dw(ty));
        add(&mut old, &s(n), "Start", reg::REG_DWORD, &dw(start));
        add(&mut old, &s(n), "ImagePath", reg::REG_EXPAND_SZ, &sz(img));
    }
    add(&mut old, &["ControlSet002", "Control", "Class", "{x}"], "UpperFilters", reg::REG_MULTI_SZ, &encode_utf16le("autre\0disque\0\0"));
    add(&mut old, &["Vieux", "Sous"], "a", reg::REG_SZ, &sz("b"));
    add(&mut old, &["Vieux"], "", reg::REG_SZ, &sz("défaut"));

    let ccs = current_set(&old);
    assert_eq!(ccs, "ControlSet002");
    let l = services::scan(&old, &ccs, None);
    assert_eq!(l.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["Disque", "Truc"], "une clé sans service n'en est pas un");
    assert!(l[0].driver && l[0].filter && l[0].windows && l[0].risk().is_some());
    assert!(!l[1].windows && l[1].risk().is_none() && l[1].target == "C:\\Program Files\\t\\t.exe");

    let mut new = Hive::from_bytes(old.data.clone()).unwrap();
    services::set_start(&mut new, &ccs, "Truc", 2, true).unwrap();
    assert!(services::scan(&new, &ccs, None)[1].delayed);
    services::set_start(&mut new, &ccs, "Truc", 2, false).unwrap();
    assert!(ops(&old, &new).is_empty(), "retour à l'état d'origine : rien à exporter");
    services::set_start(&mut new, &ccs, "Truc", 4, false).unwrap();
    replay(&mut new, &vec![("Vieux".into(), vec![Op::DelKey])]);
    add(&mut new, &["Neuf", "Dedans"], "", reg::REG_SZ, &sz("x"));

    let (go, back) = (ops(&old, &new), ops(&new, &old));
    assert_eq!(go[0], ("Vieux".to_string(), vec![Op::DelKey]), "la clé du dessus suffit");
    assert_eq!(go.iter().filter(|x| x.1.contains(&Op::DelKey)).count(), 1);
    assert!(explain(&go, &old).contains(&("ControlSet002\\Services\\Truc".into(), "Start : 2 (auto) → 4 (désactivé)".into())));
    let mut a = Hive::from_bytes(old.data.clone()).unwrap();
    replay(&mut a, &go);
    assert!(ops(&a, &new).is_empty() && ops(&new, &a).is_empty());
    replay(&mut a, &back);
    assert!(ops(&a, &old).is_empty() && ops(&old, &a).is_empty());
}
