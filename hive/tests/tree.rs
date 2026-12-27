//! Tests ajout/suppression de valeurs et de clés (tier resize), via HIVE_SAM.

use hive::{reg, sam, utf16le, Hive};

fn sam_path() -> Option<String> {
    std::env::var("HIVE_SAM").ok()
}

#[test]
fn ajout_suppression_valeur() {
    let Some(p) = sam_path() else {
        return;
    };
    let mut h = Hive::load(&p).unwrap();
    let users_before = sam::users(&h).unwrap().len();
    let key = h.resolve(&["SAM"]).unwrap();

    let mut bytes = hive::encode_utf16le("héllo Ωμέγα");
    bytes.extend_from_slice(&[0, 0]);
    h.add_value(&key, "zz_test", reg::REG_SZ, &bytes).unwrap();
    assert!(h.integrity().ok);

    let key2 = h.read_nk(key.off).unwrap();
    let v = h.values(&key2).unwrap().into_iter().find(|v| v.name == "zz_test").expect("valeur créée");
    assert_eq!(utf16le(&v.data).trim_end_matches('\0'), "héllo Ωμέγα");

    h.delete_value(&key2, "zz_test").unwrap();
    assert!(h.integrity().ok);
    let key3 = h.read_nk(key.off).unwrap();
    assert!(h.values(&key3).unwrap().iter().all(|v| v.name != "zz_test"));

    assert_eq!(sam::users(&h).unwrap().len(), users_before);
    h.reseal();
    assert!(h.is_clean());
}

#[test]
fn ajout_suppression_cle() {
    let Some(p) = sam_path() else {
        return;
    };
    let mut h = Hive::load(&p).unwrap();
    let users_before = sam::users(&h).unwrap().len();
    let parent = h.resolve(&["SAM"]).unwrap();
    let n_before = h.subkeys(&parent).unwrap().len();

    // créer une sous-clé
    let child_off = h.add_subkey(&parent, "ZZTEST").unwrap();
    assert!(h.integrity().ok, "intégrité après add_subkey");
    // le parent la liste, et elle est résoluble (liste lh walkable)
    let parent2 = h.read_nk(parent.off).unwrap();
    assert_eq!(h.subkeys(&parent2).unwrap().len(), n_before + 1);
    let resolved = h.resolve(&["SAM", "ZZTEST"]).unwrap();
    assert_eq!(resolved.off, child_off);
    assert_eq!(h.read_nk(child_off).unwrap().name, "ZZTEST");

    // y mettre une valeur
    let child = h.read_nk(child_off).unwrap();
    h.add_value(&child, "v1", reg::REG_DWORD, &0x1234u32.to_le_bytes()).unwrap();
    assert!(h.integrity().ok);
    let child2 = h.read_nk(child_off).unwrap();
    assert!(h.values(&child2).unwrap().iter().any(|v| v.name == "v1"));

    // vider puis supprimer la clé
    h.delete_value(&child2, "v1").unwrap();
    let parent3 = h.read_nk(parent.off).unwrap();
    h.delete_subkey(&parent3, "ZZTEST").unwrap();
    assert!(h.integrity().ok, "intégrité après delete_subkey");
    let parent4 = h.read_nk(parent.off).unwrap();
    assert_eq!(h.subkeys(&parent4).unwrap().len(), n_before);
    assert!(h.resolve(&["SAM", "ZZTEST"]).is_err());

    assert_eq!(sam::users(&h).unwrap().len(), users_before);
    h.reseal();
    assert!(h.is_clean());
}
