//! Tests sur une fausse arborescence sysfs, créée dans le dossier temporaire.
//! Aucun accès au matériel : tourne aussi bien sous Windows que sous Linux.

use std::fs;
use std::path::{Path, PathBuf};
use usbid_core::{controller_guess, enumerate_in, verdict, DiskState, UsbStorageDevice};

/// Dossier temporaire propre à un test, effacé à la fin.
struct Tmp(PathBuf);

impl Tmp {
    fn new(nom: &str) -> Self {
        let p = std::env::temp_dir().join(format!("usbid-test-{}-{nom}", std::process::id()));
        fs::create_dir_all(&p).unwrap();
        Tmp(p)
    }
}

impl Drop for Tmp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn put(dir: &Path, nom: &str, val: impl AsRef<[u8]>) {
    fs::create_dir_all(dir).unwrap();
    fs::write(dir.join(nom), val).unwrap();
}

/// Descripteurs USB d'une clé ordinaire.
fn descripteurs(usb: &Path) {
    put(usb, "idVendor", "0781\n");
    put(usb, "idProduct", "5583\n");
    put(usb, "manufacturer", "SanDisk\n");
    put(usb, "product", "Ultra Fit\n");
    put(usb, "serial", "4C530001\n");
    put(usb, "bcdDevice", "0100\n");
    put(usb, "speed", "480\n");
    put(usb, "bMaxPower", "200mA\n");
}

/// Interface USB de la classe donnée. Nom sans « : », interdit sous Windows.
fn interface(usb: &Path, nom: &str, classe: &str) -> PathBuf {
    let itf = usb.join(nom);
    put(&itf, "bInterfaceClass", classe);
    itf
}

/// Unité SCSI avec son disque, telle que le noyau la présente.
fn disque(itf: &Path, lun: &str, bloc: &str, sg: &str, secteurs: &str) -> PathBuf {
    let l = itf.join("host4/target4").join(lun);
    put(&l, "vendor", "SanDisk \n");
    put(&l, "model", "Ultra Fit       \n");
    put(&l, "rev", "1.00\n");
    put(&l.join("block").join(bloc), "size", secteurs);
    fs::create_dir_all(l.join("scsi_generic").join(sg)).unwrap();
    l
}

#[test]
fn cle_complete() {
    let t = Tmp::new("complete");
    let usb = t.0.join("2-1");
    descripteurs(&usb);
    disque(&interface(&usb, "itf0", "08\n"), "lun0", "sdb", "sg2", "30031872\n");

    let v = enumerate_in(&t.0, false);
    assert_eq!(v.len(), 1);
    let d = &v[0];
    assert_eq!(d.disk_state(), DiskState::Present);
    assert_eq!(d.usb_path, "2-1");
    assert_eq!(d.dev_block.as_deref(), Some("/dev/sdb"));
    assert_eq!(d.dev_sg.as_deref(), Some("/dev/sg2"));
    assert_eq!(d.vid_pid().as_deref(), Some("0781:5583"));
    assert_eq!(d.vendor_name.as_deref(), Some("SanDisk"));
    assert_eq!(d.serial.as_deref(), Some("4C530001"));
    assert_eq!(d.max_power.as_deref(), Some("200mA"));
    assert_eq!(d.scsi_vendor.as_deref(), Some("SanDisk"));
    assert_eq!(d.scsi_product.as_deref(), Some("Ultra Fit"));
    assert_eq!(d.scsi_rev.as_deref(), Some("1.00"));
    assert_eq!(d.capacity_bytes, Some(30031872 * 512));
    assert!(d.speed_label().unwrap().starts_with("High Speed"));
}

/// Le cas ChipGenius : le contrôleur répond, mais plus aucun disque.
#[test]
fn cle_sans_disque() {
    let t = Tmp::new("sansdisque");
    let usb = t.0.join("2-1");
    descripteurs(&usb);
    interface(&usb, "itf0", "08\n");

    let v = enumerate_in(&t.0, false);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].disk_state(), DiskState::NoDisk);
    assert_eq!(v[0].vid_pid().as_deref(), Some("0781:5583"));
    assert!(v[0].dev_block.is_none());
}

#[test]
fn capacite_nulle() {
    let t = Tmp::new("nulle");
    let usb = t.0.join("2-1");
    descripteurs(&usb);
    disque(&interface(&usb, "itf0", "08\n"), "lun0", "sdb", "sg1", "0\n");
    assert_eq!(enumerate_in(&t.0, false)[0].disk_state(), DiskState::NoMedium);
}

#[test]
fn lecteur_de_cartes_multi_unites() {
    let t = Tmp::new("multi");
    let usb = t.0.join("1-4");
    descripteurs(&usb);
    let itf = interface(&usb, "itf0", "08\n");
    disque(&itf, "lun0", "sdb", "sg1", "0\n");
    disque(&itf, "lun1", "sdc", "sg2", "2048\n");

    let v = enumerate_in(&t.0, false);
    let blocs: Vec<_> = v.iter().map(|d| d.block.as_deref().unwrap()).collect();
    assert_eq!(blocs, ["sdb", "sdc"]);
}

/// Clavier et contrôleur en classe propriétaire : seulement avec `all`.
/// Un hub : jamais.
#[test]
fn autres_peripheriques() {
    let t = Tmp::new("autres");
    for (nom, classe) in [("1-1", "03\n"), ("1-2", "ff\n")] {
        descripteurs(&t.0.join(nom));
        interface(&t.0.join(nom), "itf0", classe);
    }
    let hub = t.0.join("usb1");
    descripteurs(&hub);
    put(&hub, "bDeviceClass", "09\n");
    interface(&hub, "itf0", "09\n");

    assert!(enumerate_in(&t.0, false).is_empty());
    let v = enumerate_in(&t.0, true);
    let ports: Vec<_> = v.iter().map(|d| d.usb_path.as_str()).collect();
    assert_eq!(ports, ["1-1", "1-2"]);
    assert_eq!(v[1].interface_class, Some(0xff));
    assert!(!v[1].is_storage());
}

#[test]
fn dossier_absent() {
    let t = Tmp::new("absent");
    assert!(enumerate_in(&t.0.join("nexiste_pas"), true).is_empty());
}

#[test]
fn champs_manquants() {
    let t = Tmp::new("manquants");
    let usb = t.0.join("2-1");
    put(&usb, "idVendor", "ffff\n");
    put(&usb, "idProduct", "1201\n");
    interface(&usb, "itf0", "08\n");

    let d = &enumerate_in(&t.0, false)[0];
    assert_eq!(d.vid_pid().as_deref(), Some("ffff:1201"));
    assert!(d.serial.is_none() && d.dev_sg.is_none() && d.speed_label().is_none());
}

#[test]
fn chaine_non_utf8() {
    let t = Tmp::new("utf8");
    let usb = t.0.join("2-1");
    descripteurs(&usb);
    let lun = disque(&interface(&usb, "itf0", "08\n"), "lun0", "sdb", "sg1", "8\n");
    put(&lun, "model", b"Flash\xff\xfeDisk\n");

    let v = enumerate_in(&t.0, false);
    let m = v[0].scsi_product.as_deref().unwrap();
    assert!(m.starts_with("Flash") && m.ends_with("Disk"));
}

fn cle(vid: u16, pid: u16, octets: Option<u64>) -> UsbStorageDevice {
    UsbStorageDevice {
        vid: Some(vid),
        pid: Some(pid),
        interface_class: Some(0x08),
        block: octets.map(|_| "sdb".into()),
        dev_block: octets.map(|_| "/dev/sdb".into()),
        capacity_bytes: octets,
        ..Default::default()
    }
}

/// Le contrôleur FirstChip planté : reconnu, avec ou sans disque vide.
#[test]
fn verdict_mode_secours() {
    for octets in [None, Some(0)] {
        let d = cle(0xffff, 0x1201, octets);
        assert_eq!(verdict(&d).title, "CONTRÔLEUR EN MODE SECOURS");
        assert!(controller_guess(&d).0.unwrap().contains("FirstChip"));
    }
}

/// Relevé sur une vraie clé FirstChip, remise en état par MPTool (7680 Mio).
#[test]
fn vraie_cle_firstchip() {
    let d = cle(0x346d, 0x5678, Some(8_053_063_680));
    assert_eq!(controller_guess(&d), (Some("FirstChip"), false));
    let v = verdict(&d);
    assert_eq!(v.title, "DISQUE PRÉSENT");
    assert!(v.steps.iter().any(|s| s.contains("f3read")));
}

/// Relevé sur une vraie clé FirstChip USB 3 en panne : noms mal encodés.
#[test]
fn vraie_cle_firstchip_usb3() {
    let t = Tmp::new("usb3");
    let usb = t.0.join("2-1");
    descripteurs(&usb);
    put(&usb, "idVendor", "346d\n");
    put(&usb, "idProduct", "3281\n");
    put(&usb, "manufacturer", "楆獲t档灩\n");
    put(&usb, "product", "䍆㈳㔶\n");
    interface(&usb, "itf0", "08\n");

    let d = &enumerate_in(&t.0, false)[0];
    assert_eq!(d.vendor_name.as_deref(), Some("Firstchip"));
    assert_eq!(d.product_name.as_deref(), Some("FC3265"));
    assert_eq!(verdict(d).title, "CONTRÔLEUR EN MODE SECOURS");
}

/// Un vrai nom chinois ou accentué reste intact.
#[test]
fn vrais_noms_non_ascii_intacts() {
    let t = Tmp::new("noms");
    let usb = t.0.join("2-1");
    descripteurs(&usb);
    put(&usb, "manufacturer", "银灿科技\n");
    put(&usb, "product", "Clé n°2\n");
    interface(&usb, "itf0", "08\n");
    let d = &enumerate_in(&t.0, false)[0];
    assert_eq!(d.vendor_name.as_deref(), Some("银灿科技"));
    assert_eq!(d.product_name.as_deref(), Some("Clé n°2"));
}

/// Clé en panne : l'avertissement passe toujours avant la réparation.
#[test]
fn verdict_avertit_avant_mptool() {
    for d in [cle(0xffff, 0x1201, None), cle(0x058f, 0x6387, Some(0)), cle(0x1234, 1, None)] {
        let v = verdict(&d);
        let pos = |m: &str| v.steps.iter().position(|s| s.contains(m)).unwrap();
        assert!(pos("il efface tout") < pos("Rien à sauver"));
    }
}

/// Disque présent : copie avant tout, sur le bon périphérique, jamais de MPTool.
#[test]
fn verdict_disque_present() {
    let v = verdict(&cle(0x0781, 0x5583, Some(1 << 30)));
    let texte = v.steps.join("\n");
    assert!(texte.contains("ddrescue -d /dev/sdb ") && !texte.contains("MPTool"));
    assert!(texte.find("ddrescue") < texte.find("photosort recover cle.img"));
}

#[test]
fn vitesses() {
    for (mbps, debut) in [
        ("1.5", "Low Speed"),
        ("12", "Full Speed"),
        ("480", "High Speed"),
        ("5000", "SuperSpeed (USB 3.0"),
        ("10000", "SuperSpeed+ (USB 3.1"),
        ("20000", "SuperSpeed+ (USB 3.2"),
    ] {
        let d = UsbStorageDevice { speed_mbps: mbps.parse().ok(), ..Default::default() };
        assert!(d.speed_label().unwrap().starts_with(debut), "{mbps}");
    }
}

/// Même forme que le vrai /sys : entrées en liens symboliques, interface en
/// « 2-1:1.0 » (« : » interdit sous Windows), et liens de retour qui
/// boucleraient si on les suivait.
#[cfg(unix)]
#[test]
fn liens_symboliques_comme_le_vrai_sysfs() {
    use std::os::unix::fs::symlink;
    let t = Tmp::new("liens");
    let usb = t.0.join("reel/usb2/2-1");
    descripteurs(&usb);
    let itf = interface(&usb, "2-1:1.0", "08\n");
    let lun = disque(&itf, "4:0:0:0", "sdb", "sg2", "2048\n");
    symlink(&usb, itf.join("retour")).unwrap();
    symlink(&lun, lun.join("block/sdb/device")).unwrap();
    symlink("../../../../bus/usb/drivers/usb-storage", itf.join("driver")).unwrap();
    let devices = t.0.join("devices");
    fs::create_dir_all(&devices).unwrap();
    symlink(&usb, devices.join("2-1")).unwrap();
    symlink(&itf, devices.join("2-1:1.0")).unwrap();

    let v = enumerate_in(&devices, true);
    assert_eq!(v.len(), 1);
    assert_eq!(v[0].dev_block.as_deref(), Some("/dev/sdb"));
    assert_eq!(v[0].driver.as_deref(), Some("usb-storage"));
}
