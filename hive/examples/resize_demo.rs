//! Démo/validation de l'allocateur (tier resize) sur une ruche réelle.
//! Usage : cargo run --example resize_demo -- /chemin/SAM
//! Alloue/agrandit/libère en vérifiant l'intégrité, sans toucher aux données existantes.

use hive::{sam, Hive};

fn snapshot(h: &Hive) -> Vec<(u32, String, u16)> {
    sam::users(h).unwrap().into_iter().map(|u| (u.rid, u.name, u.acb)).collect()
}

fn show(tag: &str, h: &Hive) {
    let it = h.integrity();
    println!(
        "{tag:<28} intégrité={} hbins={} libre={} hbins_size={}",
        it.ok, it.hbins, it.free, h.hbins_size()
    );
    assert!(it.ok, "intégrité rompue après: {tag}");
}

fn main() {
    let path = std::env::args().nth(1).expect("usage: resize_demo <SAM>");
    let mut h = Hive::load(&path).unwrap();

    let before = snapshot(&h);
    show("initial", &h);

    // 1) petites allocations (puisées dans l'espace libre existant)
    let mut cells = Vec::new();
    for len in [16usize, 64, 200] {
        let off = h.alloc_cell(len).unwrap();
        cells.push(off);
        show(&format!("alloc {len}o -> 0x{off:x}"), &h);
    }

    // 2) grosse allocation forçant un nouveau hbin
    let big = 20_000;
    let hbins_before = h.hbins_size();
    let off = h.alloc_cell(big).unwrap();
    cells.push(off);
    show(&format!("alloc {big}o (grow) -> 0x{off:x}"), &h);
    assert!(h.hbins_size() > hbins_before, "la ruche doit avoir grossi");

    // 3) libération + fusion
    for off in cells {
        h.free_cell(off).unwrap();
    }
    show("free all", &h);

    // 4) rescellement en-tête
    h.reseal();
    show("reseal", &h);
    println!("propre (séquences égales) : {}", h.is_clean());

    // 5) les données existantes sont intactes ?
    let after = snapshot(&h);
    assert_eq!(before, after, "les comptes existants ont changé !");
    println!("\nComptes inchangés après alloc/grow/free/reseal : {} comptes OK", after.len());
}
