//! usbid — dit dans quel état est une clé USB et quoi faire, sans option ni doc.
//!
//! Lit seulement sysfs : sans privilège, rien n'est envoyé à la clé. Linux.

use std::process::exit;
use usbid_core::{controller_guess, enumerate, verdict, DiskState, UsbStorageDevice};

const HELP: &str = "\
usbid — branche ta clé, lance usbid : il dit son état et quoi faire.
Il ne fait que lire, il ne peut rien abîmer.

    usbid              état de chaque clé et marche à suivre
    usbid --details    ajoute toutes les infos techniques
    usbid --all        clé introuvable ? montre tous les périphériques USB
    usbid --json       pour les scripts
    usbid --help       cette aide
";

const RIEN: &str = "\
AUCUNE CLÉ USB DÉTECTÉE

  1. Essaie un autre port, sans hub ni rallonge.
  2. Dans une VM ? La clé doit lui être attribuée.
  3. Regarde si Linux réagit au branchement : sudo dmesg | tail -30
  4. Tente : usbid --all

  Si rien ne bouge dans dmesg, la panne est sans doute électrique.
";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{HELP}");
        return;
    }
    let json = args.iter().any(|a| a == "--json");
    let all = args.iter().any(|a| a == "--all");
    let details = args.iter().any(|a| a == "--details");
    for a in &args {
        if a != "--json" && a != "--all" && a != "--details" {
            eprintln!("usbid: option inconnue: {a}\n");
            eprint!("{HELP}");
            exit(2);
        }
    }

    let devs = enumerate(all);
    if devs.is_empty() {
        if json {
            println!("[]");
        } else {
            print!("{RIEN}");
        }
        return;
    }

    if json {
        print_json(&devs);
    } else {
        for d in &devs {
            print_verdict(d);
            if details {
                print_details(d);
            }
            println!();
        }
        if !details {
            println!("Infos techniques : usbid --details");
        }
    }
}

fn print_verdict(d: &UsbStorageDevice) {
    let v = verdict(d);
    let nom = d
        .product_name
        .as_deref()
        .or(d.scsi_product.as_deref())
        .unwrap_or("Clé sans nom");
    let ou = match &d.dev_block {
        Some(b) => b.clone(),
        None => format!("port USB {}", d.usb_path),
    };
    let taille = match (d.disk_state(), d.capacity_human()) {
        (DiskState::Present, Some(c)) => format!(", {}", c.split(" (").next().unwrap_or(&c)),
        _ => String::new(),
    };
    println!("{}", "=".repeat(64));
    println!("{nom}  ({ou}{taille})");
    if let Some(f) = controller_guess(d).0 {
        println!("Contrôleur probable : {f}");
    }
    println!("\n>> {}\n   {}\n", v.title, v.meaning);
    for s in &v.steps {
        // Une ligne en retrait est une commande à copier, pas une étape.
        if s.starts_with("    ") {
            println!("  {s}");
        } else {
            println!("  - {s}");
        }
    }
}

fn print_details(d: &UsbStorageDevice) {
    println!("\n  Détails");
    line("Accès SCSI", d.dev_sg.as_deref());
    line("Port USB", Some(&d.usb_path));
    line("Pilote", d.driver.as_deref());
    line("Description", d.product_name.as_deref());
    line("Fabricant (USB)", d.vendor_name.as_deref());
    line("VID:PID", d.vid_pid().as_deref());
    line("Version", d.bcd_device.as_deref());
    line("Vitesse", d.speed_label());
    line("Conso max", d.max_power.as_deref());
    line("N° de série", d.serial.as_deref());
    line("INQUIRY vendor", d.scsi_vendor.as_deref());
    line("INQUIRY product", d.scsi_product.as_deref());
    line("INQUIRY revision", d.scsi_rev.as_deref());
    line("Capacité", d.capacity_human().as_deref());
}

fn line(label: &str, val: Option<&str>) {
    if let Some(v) = val {
        println!("  {label:<18}: {v}");
    }
}

fn print_json(devs: &[UsbStorageDevice]) {
    let mut s = String::from("[\n");
    for (i, d) in devs.iter().enumerate() {
        s.push_str("  {\n");
        let fields = [
            jstr("usb_path", Some(&d.usb_path)),
            jstr(
                "state",
                Some(match d.disk_state() {
                    DiskState::Present => "present",
                    DiskState::NoMedium => "no_medium",
                    DiskState::NoDisk => "no_disk",
                }),
            ),
            jstr("controller_guess", controller_guess(d).0),
            jstr("driver", d.driver.as_deref()),
            jstr("interface_class", d.interface_class.map(|c| format!("{c:02x}")).as_deref()),
            jstr("block", d.dev_block.as_deref()),
            jstr("sg", d.dev_sg.as_deref()),
            jstr("vid_pid", d.vid_pid().as_deref()),
            jstr("vendor_name", d.vendor_name.as_deref()),
            jstr("product_name", d.product_name.as_deref()),
            jstr("serial", d.serial.as_deref()),
            jstr("bcd_device", d.bcd_device.as_deref()),
            jstr("speed", d.speed_label()),
            jstr("max_power", d.max_power.as_deref()),
            jstr("scsi_vendor", d.scsi_vendor.as_deref()),
            jstr("scsi_product", d.scsi_product.as_deref()),
            jstr("scsi_rev", d.scsi_rev.as_deref()),
            match d.capacity_bytes {
                Some(b) => format!("    \"capacity_bytes\": {b}"),
                None => "    \"capacity_bytes\": null".to_string(),
            },
        ];
        s.push_str(&fields.join(",\n"));
        s.push_str("\n  }");
        if i + 1 < devs.len() {
            s.push(',');
        }
        s.push('\n');
    }
    s.push_str("]\n");
    print!("{s}");
}

fn jstr(key: &str, val: Option<&str>) -> String {
    match val {
        Some(v) => format!("    \"{key}\": \"{}\"", esc(v)),
        None => format!("    \"{key}\": null"),
    }
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            '\n' => o.push_str("\\n"),
            '\r' => o.push_str("\\r"),
            '\t' => o.push_str("\\t"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o
}
