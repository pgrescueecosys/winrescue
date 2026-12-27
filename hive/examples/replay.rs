//! Relit une ruche mal refermée : replay <ruche>. Dit ce que ses journaux apportent.
use hive::Hive;
fn main() {
    let p = std::env::args().nth(1).expect("ruche");
    let raw = Hive::from_bytes(std::fs::read(&p).unwrap()).unwrap();
    println!("telle quelle : intégrité {} · arbre lisible {}", raw.integrity().ok, raw.coherent());
    let t = std::time::Instant::now();
    let h = Hive::load(&p).unwrap();
    println!("relue : {} entrée(s), mal refermée {} · intégrité {} · arbre lisible {} ({:?})", h.replayed, h.unclean, h.integrity().ok, h.coherent(), t.elapsed());
    let d = hive::diff(&raw, &h);
    println!("{} différence(s)", d.len());
}
