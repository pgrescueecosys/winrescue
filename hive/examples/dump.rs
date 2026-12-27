//! Équivalent de `chntpw -l` : liste les comptes d'une ruche SAM.
//! Usage : cargo run --example dump -- /chemin/vers/SAM

use hive::{sam, Hive};

fn main() {
    let path = match std::env::args().nth(1) {
        Some(p) => p,
        None => {
            eprintln!("usage: dump <SAM>");
            std::process::exit(2);
        }
    };
    let h = Hive::load(&path).expect("chargement ruche");

    let it = h.integrity();
    println!(
        "intégrité ok={}  cellules={}  hbins={}  alloué={}  libre={}",
        it.ok, it.cells, it.hbins, it.allocated, it.free
    );
    println!(
        "séquences {}/{} ({})\n",
        h.seq_primary(),
        h.seq_secondary(),
        if h.is_clean() { "propre" } else { "DIRTY" }
    );

    println!("{:<20} {:<6} {:<7} {:<4} {}", "Utilisateur", "RID", "RID hex", "NT", "Bits de compte");
    println!("{}", "-".repeat(78));
    for u in sam::users(&h).expect("énum comptes") {
        println!(
            "{:<20} {:<6} 0x{:<5x} {:<4} {}",
            u.name,
            u.rid,
            u.rid,
            if u.nt_hash_present { "oui" } else { "non" },
            sam::acb_names(u.acb).join(" ")
        );
    }
}
