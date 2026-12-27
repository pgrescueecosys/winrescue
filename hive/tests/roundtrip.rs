//! Tests sur ruche réelle, activés via la variable d'env HIVE_SAM (chemin d'une SAM).
//! Sans elle, les tests s'ignorent proprement (CI sans fichier privé).

use hive::{sam, Hive};

fn sam_path() -> Option<String> {
    std::env::var("HIVE_SAM").ok()
}

#[test]
fn lecture_lossless_et_integrite() {
    let Some(p) = sam_path() else {
        eprintln!("HIVE_SAM absent — test ignoré");
        return;
    };
    let h = Hive::load(&p).unwrap();
    assert!(h.integrity().ok, "les cellules doivent paver exactement les hbin");
    assert!(h.is_clean(), "ruche propre (séquences égales)");
    let users = sam::users(&h).unwrap();
    assert!(!users.is_empty(), "au moins un compte");
    // RID 500 (admin intégré) toujours présent dans une install Windows
    assert!(users.iter().any(|u| u.rid == 500), "RID 500 attendu");
}

#[test]
fn ecriture_chirurgicale_bornee() {
    let Some(p) = sam_path() else {
        return;
    };
    let mut h = Hive::load(&p).unwrap();
    let orig = h.data.clone();

    // cible : un compte désactivé si possible, sinon le RID 500
    let target = sam::users(&h)
        .unwrap()
        .into_iter()
        .find(|u| u.disabled())
        .map(|u| u.rid)
        .unwrap_or(500);

    let changes = h.set_account_enabled(target, true).unwrap();

    // intégrité préservée après écriture
    assert!(h.integrity().ok, "intégrité préservée");

    // seuls ACB + en-tête (séquences / checksum) ont le droit de changer
    for c in &changes {
        assert!(
            c.field.starts_with("ACB") || c.field.contains("seq") || c.field.contains("checksum"),
            "octet inattendu modifié: {c:?}"
        );
    }

    // sémantique : le compte n'est plus désactivé
    let u = sam::users(&h).unwrap().into_iter().find(|u| u.rid == target).unwrap();
    assert!(!u.disabled(), "le compte doit être activé");

    // édition réellement minimale
    let diff = orig.iter().zip(&h.data).filter(|(a, b)| a != b).count();
    assert!(diff <= 8, "trop d'octets modifiés ({diff})");
}
