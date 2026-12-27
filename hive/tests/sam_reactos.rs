//! Noms de comptes d'une SAM façon ReactOS / LiberNT (pas de struct V, un champ « Name »).
//! HIVE_SAM=/chemin/SAM cargo test -p hive
use hive::{Hive, encode_utf16le, reg, sam};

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

#[test]
fn nom_facon_reactos() {
    let Some(sam) = std::env::var_os("HIVE_SAM") else { return };
    let mut h = Hive::load(sam).unwrap();
    // Les comptes Windows existants ont déjà un nom (non-régression).
    let base = sam::users(&h).unwrap();
    assert!(base.iter().all(|u| !u.name.is_empty()) && base.iter().any(|u| u.rid == 500));

    // Compte à la ReactOS : aucune valeur V, le nom dans « Name », les bits dans F, le hash NT
    // dans « NTPwd » — tel que LiberNT l'écrit.
    let u = ["SAM", "Domains", "Account", "Users", "000003EA"];
    let mut f = vec![0u8; 0x48];
    f[0x38] = (sam::ACB_NORMAL | sam::ACB_DISABLED) as u8;
    let mut name = encode_utf16le("reactos");
    name.extend([0, 0]);
    add(&mut h, &u, "Name", reg::REG_SZ, &name);
    add(&mut h, &u, "F", reg::REG_BINARY, &f);
    add(&mut h, &u, "NTPwd", reg::REG_BINARY, &vec![1u8; 36]);

    let us = sam::users(&h).unwrap();
    let r = us.iter().find(|u| u.rid == 0x3EA).expect("compte ReactOS énuméré");
    assert_eq!(r.name, "reactos");
    assert!(r.disabled() && r.nt_hash_present);
    // les noms Windows n'ont pas bougé, et le nouveau s'ajoute
    assert_eq!(us.iter().filter(|u| !u.name.is_empty()).count(), base.len() + 1);
}
