//! Essai : supprime des clés vides, dont celles qui ont leur propre descripteur de sécurité.
//!   cargo run --example delkeys -- <ruche> <sortie> <nombre>
use hive::Hive;
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let mut h = Hive::load(&a[0]).unwrap();
    let max: usize = a[2].parse().unwrap();
    let mut todo = vec![Vec::<String>::new()];
    let mut n = 0;
    // « Classes » dépasse 2000 sous-clés : la suppression doit être refusée sans rien abîmer
    if let Ok(c) = h.resolve(&["Classes"]) {
        let subs = h.subkeys(&c).unwrap();
        let empty: Vec<String> = subs.iter().filter(|(_, o)| h.read_nk(*o).is_ok_and(|k| k.n_sub == 0 && k.n_val == 0)).map(|(n, _)| n.clone()).take(5).collect();
        let refused = empty.iter().filter(|n| h.delete_subkey(&h.resolve(&["Classes"]).unwrap(), n).is_err()).count();
        println!("Classes : {} sous-clés, {refused} refus sur {}", subs.len(), empty.len());
    }
    while let Some(p) = todo.pop() {
        let path: Vec<&str> = p.iter().map(String::as_str).collect();
        let Ok(nk) = h.resolve(&path) else { continue };
        for (name, off) in h.subkeys(&nk).unwrap_or_default() {
            let k = h.read_nk(off).unwrap();
            if k.n_sub == 0 && k.n_val == 0 && n < max {
                let parent = h.resolve(&path).unwrap();
                if h.delete_subkey(&parent, &name).is_ok() {
                    n += 1;
                }
            } else if !name.eq_ignore_ascii_case("Classes") {
                let mut q = p.clone();
                q.push(name);
                todo.push(q);
            }
        }
    }
    h.reseal();
    assert!(h.integrity().ok);
    std::fs::write(&a[1], &h.data).unwrap();
    println!("{n} clés supprimées");
}
