//! CLI : identifier un volume avant de le monter (et avant d'écrire une SAM).
//!   winvol <partition-ou-image>
//! Ex. : winvol /dev/sda3   ·   winvol disque.img

use std::process::exit;

fn main() {
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("winvol {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let path = match std::env::args().nth(1) {
        Some(p) => p,
        None => {
            eprintln!("usage: winvol <partition|image>");
            exit(2);
        }
    };
    match winvol::inspect(&path) {
        Ok(etat) => {
            let p = etat.probe;
            print!("{path} : {:?}", etat.kind);
            if p.hibernated { print!("  [HIBERNÉ]"); }
            if p.dirty { print!("  [DIRTY]"); }
            if let Some(u) = p.used_bytes {
                let (v, unite) = if u >= 1 << 30 { (u as f64 / (1u64 << 30) as f64, "Gio") }
                                 else { (u as f64 / (1u64 << 20) as f64, "Mio") };
                print!("  — {v:.1} {unite} utilisés");
            }
            println!();
            println!("{}", etat.advice());
            if !etat.is_safe_to_write() {
                exit(1); // « pas sûr pour écrire » (utile en script)
            }
        }
        Err(e) => {
            eprintln!("erreur de lecture : {e}");
            if e.kind() == std::io::ErrorKind::PermissionDenied {
                eprintln!(
                    "astuce : ouvrir un volume brut demande les droits administrateur.\n\
                     Relance depuis une invite de commandes « Exécuter en tant qu'administrateur », \
                     et passe la lettre de lecteur (ex. winvol D:)."
                );
            }
            exit(1);
        }
    }
}
