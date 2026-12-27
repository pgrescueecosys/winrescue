//! Test d'écriture de valeur de taille arbitraire (tier resize), via HIVE_SAM.
//! Prouve : réallocation correcte, intégrité préservée, relecture fidèle (codec compris),
//! et données existantes intactes. Tout en mémoire — rien n'est écrit sur disque.

use hive::{sam, utf16le, Hive, Nk};

fn sam_path() -> Option<String> {
    std::env::var("HIVE_SAM").ok()
}

/// Trouve une valeur « sûre » à éditer (pas F/V/(default)) par DFS.
fn find_value(h: &Hive, nk: &Nk) -> Option<(Nk, String)> {
    for v in h.values(nk).ok()? {
        if !matches!(v.name.as_str(), "F" | "V" | "(default)") && !v.name.is_empty() {
            return Some((nk.clone(), v.name));
        }
    }
    for (_, off) in h.subkeys(nk).ok()? {
        let child = h.read_nk(off).ok()?;
        if let Some(r) = find_value(h, &child) {
            return Some(r);
        }
    }
    None
}

#[test]
fn ecriture_valeur_realloc() {
    let Some(p) = sam_path() else {
        return;
    };
    let mut h = Hive::load(&p).unwrap();
    let before_users = sam::users(&h).unwrap().len();

    let root = h.read_nk(h.root_offset()).unwrap();
    let (key, name) = match find_value(&h, &root) {
        Some(x) => x,
        None => return, // aucune valeur éditable trouvée : on n'échoue pas
    };

    // chaîne volontairement longue pour forcer une (ré)allocation, avec non-latin
    let nouvelle = "Test_réécriture_Ωμέγα_работа_".repeat(8);
    h.set_value_string(&key, &name, &nouvelle).unwrap();

    assert!(h.integrity().ok, "intégrité préservée après écriture");

    // relecture fidèle (le codec doit round-tripper)
    let key2 = h.read_nk(key.off).unwrap();
    let got = h
        .values(&key2)
        .unwrap()
        .into_iter()
        .find(|v| v.name == name)
        .expect("valeur retrouvée");
    let decoded = utf16le(&got.data);
    assert_eq!(decoded.trim_end_matches('\0'), nouvelle, "relecture fidèle");

    // données existantes intactes : même nombre de comptes
    assert_eq!(sam::users(&h).unwrap().len(), before_users);

    h.reseal();
    assert!(h.is_clean());
}
