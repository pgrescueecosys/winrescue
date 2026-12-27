//! Modifie une ruche NTUSER pour tester le rejeu : ajout Run, modif chaîne, suppression valeur,
//! nouvelle sous-clé avec gros binaire. Usage : mutate <NTUSER.DAT>
use hive::{reg, Hive};
fn main() {
    let p = std::env::args().nth(1).expect("ruche");
    let mut h = Hive::load(&p).unwrap();
    let run = h.resolve(&["Software", "Microsoft", "Windows", "CurrentVersion", "Run"]).unwrap();
    let s = hive::encode_utf16le("C:\\Outils\\test.exe /silent").into_iter().chain([0, 0]).collect::<Vec<_>>();
    h.add_value(&run, "TestRegsnap", reg::REG_SZ, &s).unwrap();
    let desk = h.resolve(&["Control Panel", "Desktop"]).unwrap();
    let vals = h.values(&desk).unwrap();
    let sz = vals.iter().find(|v| v.vtype == 1 && v.name != "").unwrap().name.clone();
    h.set_value_string(&desk, &sz, "valeur modifiée par mutate").unwrap();
    let desk = h.resolve(&["Control Panel", "Desktop"]).unwrap();
    let del = h.values(&desk).unwrap().into_iter().find(|v| v.vtype == 4).unwrap().name;
    h.delete_value(&desk, &del).unwrap();
    let soft = h.resolve(&["Software"]).unwrap();
    h.add_subkey(&soft, "RegsnapTest").unwrap();
    let t = h.resolve(&["Software", "RegsnapTest"]).unwrap();
    h.add_subkey(&t, "Sous").unwrap();
    let t = h.resolve(&["Software", "RegsnapTest"]).unwrap();
    let big: Vec<u8> = (0..12000u32).map(|i| (i * 7) as u8).collect();
    h.add_value(&t, "Gros", reg::REG_BINARY, &big).unwrap();
    h.reseal();
    std::fs::write(&p, &h.data).unwrap();
    println!("ajout Run\\TestRegsnap, Desktop\\{sz} modifiée, Desktop\\{del} supprimée, Software\\RegsnapTest(+Sous, Gros 12000 o)");
}
