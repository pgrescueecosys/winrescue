//! Contrôle d'intégrité + parcours complet d'une ruche réelle.
use hive::Hive;
fn crawl(h: &Hive, off: u32, k: &mut u64, v: &mut u64, e: &mut u64, depth: u32) {
    if depth > 512 { *e += 1; return; }
    let nk = match h.read_nk(off) { Ok(n) => n, Err(_) => { *e += 1; return; } };
    *k += 1;
    match h.values(&nk) { Ok(vs) => *v += vs.len() as u64, Err(_) => *e += 1 }
    match h.subkeys(&nk) { Ok(s) => for (_, o) in s { crawl(h, o, k, v, e, depth + 1) }, Err(_) => *e += 1 }
}
fn main() {
    for p in std::env::args().skip(1) {
        match Hive::load(&p) {
            Err(e) => println!("{p:60} CHARGEMENT ERR {e:?}"),
            Ok(h) => {
                let integ = h.integrity();
                let (mut k, mut v, mut e) = (0, 0, 0);
                crawl(&h, h.root_offset(), &mut k, &mut v, &mut e, 0);
                let name = p.rsplit('/').next().unwrap_or(&p);
                println!("{name:16} integrité={integ:?}  clés={k:<8} valeurs={v:<9} err_parcours={e}");
            }
        }
    }
}
