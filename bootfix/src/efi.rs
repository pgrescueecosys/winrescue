//! Côté UEFI : qui est ce fichier `.efi`, et ce que la carte mère a en mémoire.

use crate::sys::{Boot, Machine};
use std::path::Path;

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Windows,
    Shim,
    Grub,
    SystemdBoot,
    Refind,
    /// Noyau Linux démarrable directement (UKI).
    Kernel,
    /// Outil d'accompagnement : test mémoire, gestionnaire de clés…
    Tool,
    Other,
    /// Vide, tronqué ou pas un programme EFI.
    Broken,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Windows => "chargeur de Windows",
            Kind::Shim => "shim (lance GRUB sous Secure Boot)",
            Kind::Grub => "GRUB",
            Kind::SystemdBoot => "systemd-boot",
            Kind::Refind => "rEFInd",
            Kind::Kernel => "noyau Linux (UKI)",
            Kind::Tool => "outil",
            Kind::Other => "chargeur inconnu",
            Kind::Broken => "fichier abîmé",
        }
    }
}

pub fn has(d: &[u8], s: &[u8]) -> bool {
    d.windows(s.len()).any(|w| w == s)
}

fn wide(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// Reconnaît un programme EFI à son contenu : son nom ne prouve rien (`BOOTX64.EFI`).
pub fn kind(name: &str, d: &[u8]) -> Kind {
    let pe = d.get(0x3C..0x40).map(|b| u32::from_le_bytes(b.try_into().unwrap()) as usize);
    if !d.starts_with(b"MZ") || pe.and_then(|p| d.get(p..p + 4)) != Some(b"PE\0\0") {
        return Kind::Broken;
    }
    let n = name.to_lowercase();
    if ["mm", "fb", "memtest", "fwup", "shell"].iter().any(|t| n.starts_with(t)) {
        return Kind::Tool;
    }
    if has(d, b"LoaderInfo: systemd-boot") {
        Kind::SystemdBoot
    } else if has(d, b"LoaderInfo: systemd-stub") {
        Kind::Kernel
    } else if has(d, b"\nshim,") || has(d, b"UEFI SHIM") {
        Kind::Shim
    } else if has(d, b"\ngrub,") || has(d, b"grub_") || has(d, b"GRUB") {
        Kind::Grub
    } else if has(d, &wide("Microsoft Corporation")) || has(d, b"bootmgfw.pdb") {
        if n.starts_with("bootm") || n.starts_with("boot") { Kind::Windows } else { Kind::Tool }
    } else if has(d, &wide("rEFInd")) {
        Kind::Refind
    } else {
        Kind::Other
    }
}

/// GUID tel qu'écrit dans une table GPT, un BCD ou la mémoire de la carte mère.
pub fn guid(b: &[u8]) -> String {
    let h = |r: std::ops::Range<usize>, rev: bool| -> String {
        let mut v = b[r].to_vec();
        if rev {
            v.reverse();
        }
        v.iter().map(|x| format!("{x:02x}")).collect()
    };
    format!("{}-{}-{}-{}-{}", h(0..4, true), h(4..6, true), h(6..8, true), h(8..10, false), h(10..16, false))
}

/// Une variable `Boot####` (sans ses 4 octets d'attributs).
pub fn entry(num: u16, d: &[u8]) -> Option<Boot> {
    let attr = u32::from_le_bytes(d.get(..4)?.try_into().ok()?);
    let end = d.get(6..)?.chunks_exact(2).position(|c| c == [0, 0])? * 2 + 6;
    let utf = |b: &[u8]| String::from_utf16_lossy(&b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect::<Vec<_>>());
    let mut e = Boot { num, name: utf(&d[6..end]), active: attr & 1 == 1, ..Default::default() };
    let mut p = d.get(end + 2..)?;
    while p.len() >= 4 && p[0] != 0x7F {
        let n = u16::from_le_bytes([p[2], p[3]]) as usize;
        if n < 4 || n > p.len() {
            break;
        }
        match (p[0], p[1]) {
            // disque : début, taille, puis identifiant de partition (octets 24 à 40)
            (4, 1) if n >= 42 && p[41] == 2 => e.partuuid = guid(&p[24..40]),
            (4, 4) => e.file.push_str(utf(&p[4..n]).trim_end_matches('\0')),
            _ => {}
        }
        p = &p[n..];
    }
    Some(e)
}

/// Lit la mémoire de la carte mère, si la session est démarrée en UEFI.
pub fn nvram(m: &mut Machine, dir: &Path) {
    const G: &str = "8be4df61-93ca-11d2-aa0d-00e098032b8c";
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    let var = |n: &str| std::fs::read(dir.join(format!("{n}-{G}"))).ok().and_then(|d| d.get(4..).map(<[u8]>::to_vec));
    m.secure = var("SecureBoot").and_then(|d| d.first().map(|b| *b == 1));
    let order: Vec<u16> = var("BootOrder").unwrap_or_default().chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    let mut all: Vec<Boot> = rd
        .flatten()
        .filter_map(|f| {
            let n = f.file_name().to_string_lossy().into_owned();
            let hex = n.strip_prefix("Boot")?.strip_suffix(G)?.strip_suffix('-')?;
            if hex.len() != 4 {
                return None;
            }
            let num = u16::from_str_radix(hex, 16).ok()?;
            entry(num, &var(&format!("Boot{hex}"))?)
        })
        .collect();
    let rank = |b: &Boot| order.iter().position(|n| *n == b.num).unwrap_or(usize::MAX);
    all.sort_by_key(|b| (rank(b), b.num));
    m.ordered = all.iter().filter(|b| rank(b) != usize::MAX).count();
    m.nvram = Some(all);
}
