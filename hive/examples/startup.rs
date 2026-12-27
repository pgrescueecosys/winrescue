//! Liste/active/désactive les entrées de démarrage. Usage :
//!   startup <dossier> [off N | on N | del N | cmd N "texte"]...  puis sauvegarde
use hive::startup::Startup;
fn show(s: &Startup) {
    for (i, e) in s.scan().iter().enumerate() {
        println!("{i:3} {} [{:26}] {:40} {} {}", if e.enabled { "ON " } else { "off" }, e.location, e.name,
            match e.target_ok { Some(true) => "✓", Some(false) => "✗", None => "?" }, e.command);
        if let Some(d) = e.disabled_by { println!("      {:?}", d); }
    }
}
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let mut s = Startup::open(std::path::Path::new(&a[0])).unwrap();
    println!("{} · modern={} · {} ruche(s) · vol={:?}", s.windows, s.modern, s.slots.len(), s.vol);
    show(&s);
    let mut i = 1;
    while i + 1 < a.len() {
        let n: usize = a[i + 1].parse().unwrap();
        let e = s.scan()[n].clone();
        let r = match a[i].as_str() {
            "off" => s.set_enabled(&e, false), "on" => s.set_enabled(&e, true), "del" => s.delete(&e),
            "cmd" => { i += 1; s.set_command(&e, &a[i + 1]) } _ => panic!() };
        println!("{} {} → {:?}", a[i.saturating_sub(if a[i]=="cmd" {0} else {0})], e.name, r);
        i += 2;
    }
    if a.len() > 1 { println!("--- après (en mémoire)"); show(&s); for l in s.save(true, false) { println!("{l}"); } }
}
