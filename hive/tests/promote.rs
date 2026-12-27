//! Test de promote (ajout au groupe Administrators) sur ruche réelle, via HIVE_SAM.
//! Valide : C value + back-link mis à jour, idempotence, intégrité, données intactes.

use hive::{sam, Hive};

fn sam_path() -> Option<String> {
    std::env::var("HIVE_SAM").ok()
}

#[test]
fn promote_ajoute_au_groupe_et_backlink() {
    let Some(p) = sam_path() else {
        return;
    };
    let mut h = Hive::load(&p).unwrap();
    let users_before = sam::users(&h).unwrap().len();

    // cible : un compte NON déjà admin (501 = Invité dans la SAM d'exemple).
    let admins = h.alias_member_rids(sam::ADMINS_ALIAS_RID).unwrap();
    let target = sam::users(&h)
        .unwrap()
        .into_iter()
        .map(|u| u.rid)
        .find(|rid| !admins.contains(rid))
        .expect("un compte non-admin");
    let n_before = admins.len();

    let out = h.promote_to_admin(target).unwrap();
    assert!(out.added_to_group, "le SID doit être ajouté à la C value");
    assert!(h.integrity().ok, "intégrité préservée");

    let admins_after = h.alias_member_rids(sam::ADMINS_ALIAS_RID).unwrap();
    assert_eq!(admins_after.len(), n_before + 1, "un membre de plus");
    assert!(admins_after.contains(&target), "la cible est membre");

    // données existantes intactes
    assert_eq!(sam::users(&h).unwrap().len(), users_before);

    // idempotent : re-promouvoir ne change rien
    let again = h.promote_to_admin(target).unwrap();
    assert!(!again.added_to_group, "pas de doublon");
    assert!(!again.backlink_updated, "back-link déjà à jour");
    assert_eq!(
        h.alias_member_rids(sam::ADMINS_ALIAS_RID).unwrap().len(),
        n_before + 1
    );

    h.reseal();
    assert!(h.is_clean());
}
