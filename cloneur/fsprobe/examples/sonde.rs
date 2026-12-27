//! Sonde un volume (partition seule ou image de partition) depuis l'offset 0,
//! ou depuis un secteur de départ donné :  cargo run -p fsprobe --example sonde -- <chemin> [lba]
fn main() {
    let mut a = std::env::args().skip(1);
    let path = a.next().expect("usage: sonde <chemin> [lba_depart]");
    let lba: u64 = a.next().map(|s| s.parse().unwrap()).unwrap_or(0);
    let mut f = std::fs::File::open(&path).expect("ouverture");
    let p = fsprobe::probe(&mut f, lba, 512).expect("sonde");
    println!("{p:?}");
}
