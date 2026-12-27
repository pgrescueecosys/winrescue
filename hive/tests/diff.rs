//! Test du diff sémantique, via HIVE_SAM.

use hive::{diff, DiffKind, Hive};

fn sam_path() -> Option<String> {
    std::env::var("HIVE_SAM").ok()
}

#[test]
fn diff_detecte_promote() {
    let Some(p) = sam_path() else {
        return;
    };
    let bytes = std::fs::read(&p).unwrap();
    let old = Hive::from_bytes(bytes.clone()).unwrap();
    let mut new = Hive::from_bytes(bytes).unwrap();

    // aucune modif -> diff vide
    assert!(diff(&old, &new).is_empty(), "snapshot identique = pas de diff");

    // promote un compte non-admin
    let target = hive::sam::users(&new)
        .unwrap()
        .into_iter()
        .map(|u| u.rid)
        .find(|r| !new.alias_member_rids(hive::sam::ADMINS_ALIAS_RID).unwrap().contains(r))
        .unwrap();
    new.promote_to_admin(target).unwrap();

    let d = diff(&old, &new);
    assert!(!d.is_empty(), "le promote doit produire des différences");
    // la valeur C du groupe Administrateurs a changé
    assert!(
        d.iter().any(|e| e.kind == DiffKind::ValueChanged
            && e.path.contains("Aliases\\00000220")
            && e.value.as_deref() == Some("C")),
        "la valeur C du groupe doit apparaître comme modifiée : {d:?}"
    );
}
