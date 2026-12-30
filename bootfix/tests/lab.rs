//! Rapport sur de vraies images de disque : BOOTFIX_LAB=lsblk.json cargo test -p bootfix --test lab -- --nocapture
//! (en root ; EFIVARS=dossier pour simuler la mémoire de la carte mère)
use bootfix::{chain, efi, sys::Machine, text};

#[test]
fn rapport() {
    let Some(j) = std::env::var_os("BOOTFIX_LAB") else { return };
    let j = serde_json::from_slice(&std::fs::read(j).unwrap()).unwrap();
    let mut m = Machine::from_lsblk(&j, &[]);
    if let Some(d) = std::env::var_os("EFIVARS") {
        efi::nvram(&mut m, d.as_ref());
    }
    let mounts = m.open();
    let r = chain::report(&m);
    println!("{}", text(&m, &r, true));
    drop(mounts);
}
