//! Tests de l'allocateur (tier resize) sur ruche réelle, via HIVE_SAM.

use hive::{sam, Hive};

fn sam_path() -> Option<String> {
    std::env::var("HIVE_SAM").ok()
}

fn snapshot(h: &Hive) -> Vec<(u32, String, u16)> {
    sam::users(h).unwrap().into_iter().map(|u| (u.rid, u.name, u.acb)).collect()
}

#[test]
fn alloc_grow_free_preserve_donnees() {
    let Some(p) = sam_path() else {
        return;
    };
    let mut h = Hive::load(&p).unwrap();
    assert!(h.integrity().ok);
    let before = snapshot(&h);

    // allocations dans l'espace libre existant
    let mut cells = vec![];
    for len in [16usize, 64, 200] {
        cells.push(h.alloc_cell(len).unwrap());
        assert!(h.integrity().ok, "intégrité après alloc {len}");
    }

    // grosse alloc -> nouveau hbin
    let hbins_before = h.hbins_size();
    cells.push(h.alloc_cell(20_000).unwrap());
    assert!(h.integrity().ok, "intégrité après grow");
    assert!(h.hbins_size() > hbins_before, "la ruche doit avoir grossi");

    // libération + fusion
    for off in cells {
        h.free_cell(off).unwrap();
    }
    assert!(h.integrity().ok, "intégrité après free");

    h.reseal();
    assert!(h.is_clean(), "séquences propres après reseal");

    // les données existantes n'ont pas bougé
    assert_eq!(before, snapshot(&h), "comptes existants altérés");
}
