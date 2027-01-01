//! usbid-core — étage 0 : énumération des périphériques de stockage USB sous
//! Linux par lecture de sysfs, sans privilège.
//!
//! Pour chaque périphérique : descripteurs USB (VID/PID, chaînes, version,
//! vitesse, conso), INQUIRY SCSI standard (vendor/product/rev) et capacité.
//! Volontairement UI-agnostique (réutilisable derrière une CLI ou une GUI
//! egui), dans l'esprit du crate `hive`.
//!
//! Étages suivants (non implémentés ici) :
//!   - étage 1 : identification du contrôleur par commandes vendeur (SG_IO) ;
//!   - étage 2 : décodage de l'ID flash (source de données à trouver).

use std::fs;
use std::path::{Path, PathBuf};

mod verdict;
pub use verdict::{controller_guess, verdict, Verdict};

/// Un périphérique de stockage USB tel que le noyau l'expose.
#[derive(Debug, Clone, Default)]
pub struct UsbStorageDevice {
    /// Emplacement sur le bus USB, ex. `2-1`.
    pub usb_path: String,
    /// Classe de l'interface USB (0x08 = stockage de masse, 0xff = propriétaire).
    pub interface_class: Option<u8>,
    /// Pilote noyau attaché à l'interface, ex. `usb-storage` ou `uas`.
    pub driver: Option<String>,

    /// Nom du périphérique bloc, ex. `sdb`. Absent si la clé répond en USB
    /// mais ne présente plus de disque.
    pub block: Option<String>,
    /// Chemin /dev du bloc, ex. `/dev/sdb`.
    pub dev_block: Option<String>,
    /// Nom du périphérique SCSI générique, ex. `sg2`.
    pub sg: Option<String>,
    /// Chemin /dev du générique, ex. `/dev/sg2` (cible des commandes vendeur étage 1).
    pub dev_sg: Option<String>,

    // --- Descripteurs USB ---
    pub vid: Option<u16>,
    pub pid: Option<u16>,
    pub vendor_name: Option<String>,  // iManufacturer
    pub product_name: Option<String>, // iProduct
    pub serial: Option<String>,       // iSerial
    pub bcd_device: Option<String>,   // version du périphérique
    pub speed_mbps: Option<f32>,      // 1.5 / 12 / 480 / 5000 ...
    pub max_power: Option<String>,    // ex. "200mA"

    // --- INQUIRY SCSI standard (opcode 0x12, déjà fait par le noyau) ---
    pub scsi_vendor: Option<String>,
    pub scsi_product: Option<String>,
    pub scsi_rev: Option<String>,

    // --- Capacité ---
    pub capacity_bytes: Option<u64>,
}

/// Ce que le système voit derrière le périphérique USB.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiskState {
    /// Disque présent, capacité non nulle.
    Present,
    /// Disque présent mais capacité nulle : lecteur de cartes vide, ou
    /// contrôleur qui n'accède plus à sa mémoire flash.
    NoMedium,
    /// Aucun disque : seul le périphérique USB répond.
    NoDisk,
}

impl UsbStorageDevice {
    pub fn disk_state(&self) -> DiskState {
        match (&self.block, self.capacity_bytes) {
            (None, _) => DiskState::NoDisk,
            (Some(_), Some(0)) => DiskState::NoMedium,
            _ => DiskState::Present,
        }
    }

    /// Vrai si l'interface se déclare stockage de masse, ou si un disque existe.
    pub fn is_storage(&self) -> bool {
        self.interface_class == Some(CLASS_STORAGE) || self.block.is_some() || self.sg.is_some()
    }

    /// "vid:pid" en hexa minuscule 4 chiffres, ex. `0781:5583`.
    pub fn vid_pid(&self) -> Option<String> {
        match (self.vid, self.pid) {
            (Some(v), Some(p)) => Some(format!("{v:04x}:{p:04x}")),
            _ => None,
        }
    }

    /// Libellé lisible de la vitesse négociée.
    pub fn speed_label(&self) -> Option<&'static str> {
        let v = self.speed_mbps?;
        Some(if v < 12.0 {
            "Low Speed (USB 1.0, 1.5 Mbps)"
        } else if v < 480.0 {
            "Full Speed (USB 1.1, 12 Mbps)"
        } else if v < 5000.0 {
            "High Speed (USB 2.0, 480 Mbps)"
        } else if v < 10000.0 {
            "SuperSpeed (USB 3.0, 5 Gbps)"
        } else if v < 20000.0 {
            "SuperSpeed+ (USB 3.1, 10 Gbps)"
        } else {
            "SuperSpeed+ (USB 3.2+, 20 Gbps)"
        })
    }

    /// Capacité en unités décimales lisibles, avec le compte d'octets exact.
    pub fn capacity_human(&self) -> Option<String> {
        let bytes = self.capacity_bytes?;
        let b = bytes as f64;
        let (val, unit) = if b >= 1e12 {
            (b / 1e12, "To")
        } else if b >= 1e9 {
            (b / 1e9, "Go")
        } else if b >= 1e6 {
            (b / 1e6, "Mo")
        } else {
            (b / 1e3, "Ko")
        };
        Some(format!("{val:.2} {unit} ({bytes} octets)"))
    }
}

const CLASS_STORAGE: u8 = 0x08;
const CLASS_HUB: u8 = 0x09;

/// Énumère les périphériques de stockage USB, y compris ceux qui ne
/// présentent plus de disque. Lecture seule de sysfs : rien n'est envoyé au
/// périphérique, aucun privilège requis.
///
/// Avec `all`, ajoute les autres périphériques USB (hors hubs) : un contrôleur
/// en panne peut s'annoncer sous une autre classe que « stockage ».
pub fn enumerate(all: bool) -> Vec<UsbStorageDevice> {
    enumerate_in(Path::new("/sys/bus/usb/devices"), all)
}

/// Comme [`enumerate`], mais sur un dossier quelconque : permet de tester sur
/// une fausse arborescence, y compris sous Windows.
pub fn enumerate_in(devices_dir: &Path, all: bool) -> Vec<UsbStorageDevice> {
    let mut out = Vec::new();
    let rd = match fs::read_dir(devices_dir) {
        Ok(r) => r,
        Err(_) => return out,
    };
    for ent in rd.flatten() {
        let dir = ent.path();
        // Les entrées d'interface (`2-1:1.0`) n'ont pas d'idVendor.
        if !dir.join("idVendor").is_file()
            || read_hex_u8(&dir.join("bDeviceClass")) == Some(CLASS_HUB)
        {
            continue;
        }
        let mut base = UsbStorageDevice {
            usb_path: ent.file_name().to_string_lossy().into_owned(),
            ..Default::default()
        };
        read_usb(&dir, &mut base);

        let mut found = Vec::new();
        let mut first_class = None;
        for itf in subdirs(&dir) {
            let class = match read_hex_u8(&itf.join("bInterfaceClass")) {
                Some(c) => c,
                None => continue, // pas une interface
            };
            first_class = first_class.or(Some(class));
            let mut d = base.clone();
            d.interface_class = Some(class);
            d.driver = link_name(&itf.join("driver"));

            let mut luns = Vec::new();
            find_luns(&itf, 4, &mut luns);
            if luns.is_empty() {
                if d.is_storage() {
                    found.push(d);
                }
                continue;
            }
            // Un lecteur de cartes expose plusieurs unités : une entrée chacune.
            for lun in luns {
                found.push(read_lun(&lun, d.clone()));
            }
        }
        if found.is_empty() && all {
            base.interface_class = first_class;
            found.push(base);
        }
        out.extend(found);
    }
    out.sort_by(|a, b| (&a.usb_path, &a.block).cmp(&(&b.usb_path, &b.block)));
    out
}

/// Cherche les unités SCSI (`hostN/targetN:.../H:C:T:L`) sous une interface.
/// Ne suit pas les liens symboliques, pour ne pas boucler dans sysfs.
fn find_luns(dir: &Path, depth: u32, out: &mut Vec<PathBuf>) {
    if dir.join("vendor").is_file() && dir.join("model").is_file() {
        out.push(dir.to_path_buf());
        return;
    }
    if depth > 0 {
        for sub in subdirs(dir) {
            find_luns(&sub, depth - 1, out);
        }
    }
}

fn read_lun(lun: &Path, mut d: UsbStorageDevice) -> UsbStorageDevice {
    read_scsi(lun, &mut d);
    if let Some(sg) = first_name(&lun.join("scsi_generic")) {
        d.dev_sg = Some(format!("/dev/{sg}"));
        d.sg = Some(sg);
    }
    if let Some(name) = first_name(&lun.join("block")) {
        d.capacity_bytes =
            read_u64(&lun.join("block").join(&name).join("size")).map(|s| s.saturating_mul(512));
        d.dev_block = Some(format!("/dev/{name}"));
        d.block = Some(name);
    }
    d
}

fn read_usb(dir: &Path, d: &mut UsbStorageDevice) {
    d.vid = read_hex_u16(&dir.join("idVendor"));
    d.pid = read_hex_u16(&dir.join("idProduct"));
    d.vendor_name = read_str(&dir.join("manufacturer")).map(fix_encoding);
    d.product_name = read_str(&dir.join("product")).map(fix_encoding);
    d.serial = read_str(&dir.join("serial"));
    d.bcd_device = read_str(&dir.join("bcdDevice"));
    d.speed_mbps = read_str(&dir.join("speed")).and_then(|s| s.parse().ok());
    d.max_power = read_str(&dir.join("bMaxPower"));
}

fn read_scsi(dir: &Path, d: &mut UsbStorageDevice) {
    d.scsi_vendor = read_str(&dir.join("vendor"));
    d.scsi_product = read_str(&dir.join("model"));
    d.scsi_rev = read_str(&dir.join("rev"));
}

/// Vrais sous-dossiers (liens symboliques exclus), dans un ordre stable.
fn subdirs(dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .map(|e| e.path())
        .collect();
    v.sort();
    v
}

/// Nom de la première entrée d'un dossier.
fn first_name(dir: &Path) -> Option<String> {
    let ent = fs::read_dir(dir).ok()?.flatten().next()?;
    Some(ent.file_name().to_string_lossy().into_owned())
}

/// Nom de la cible d'un lien symbolique.
fn link_name(link: &Path) -> Option<String> {
    let target = fs::read_link(link).ok()?;
    Some(target.file_name()?.to_string_lossy().into_owned())
}

fn read_str(p: &Path) -> Option<String> {
    // Lecture tolérante : une clé défectueuse peut renvoyer des octets non UTF-8.
    let raw = fs::read(p).ok()?;
    let s = String::from_utf8_lossy(&raw);
    let t = s.trim_matches(|c: char| c.is_whitespace() || c == '\0');
    if t.is_empty() {
        None
    } else {
        Some(t.to_string())
    }
}

/// Certains firmwares collent du texte ASCII là où l'USB attend de l'UTF-16 :
/// « FC3265 » s'affiche alors « 䍆㈳㔶 ». On rétablit si tout redevient de
/// l'ASCII imprimable ; sinon (vrai texte chinois) on ne touche à rien.
fn fix_encoding(s: String) -> String {
    if s.is_ascii() {
        return s;
    }
    let bytes: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).filter(|&b| b != 0).collect();
    if bytes.iter().all(|b| (0x20..0x7f).contains(b)) {
        bytes.into_iter().map(char::from).collect()
    } else {
        s
    }
}

fn read_u64(p: &Path) -> Option<u64> {
    read_str(p)?.parse().ok()
}

fn read_hex_u16(p: &Path) -> Option<u16> {
    u16::from_str_radix(&read_str(p)?, 16).ok()
}

fn read_hex_u8(p: &Path) -> Option<u8> {
    u8::from_str_radix(&read_str(p)?, 16).ok()
}
