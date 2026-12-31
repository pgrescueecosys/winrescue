//! Suit la chaîne d'amorçage de chaque système, maillon par maillon, et dit où elle se coupe.
//! Puis recense les chargeurs et les `grub.cfg`, en séparant ceux qui servent de ceux qui traînent.

use crate::bcd::{Bcd, Dev};
use crate::efi::{Kind, has, kind};
use crate::grub::{self, Cfg, Item};
use crate::sys::{Machine, SUBS, Vol, read_at};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum State {
    Ok,
    /// Invisible d'ici.
    Unknown,
    /// Démarre peut-être, mais ce n'est pas normal.
    Warn,
    /// La chaîne se coupe là.
    Bad,
}

#[derive(Clone, Debug)]
pub struct Step {
    pub state: State,
    pub text: String,
}

#[derive(Clone, Debug, Default)]
pub struct System {
    pub name: String,
    pub place: String,
    pub uefi: bool,
    pub steps: Vec<Step>,
    /// Rang de son volume.
    pub vol: usize,
    pub windows: bool,
    /// Partition EFI suivie, si elle est lisible.
    pub esp: Option<usize>,
    /// Pour un Linux en UEFI : ce qu'il faut pour le réparer.
    pub linux: Option<Lx>,
}

/// Ce qu'on sait du démarrage d'un Linux, au-delà des phrases du rapport.
#[derive(Clone, Debug, Default)]
pub struct Lx {
    /// Sous-volume btrfs, vide ailleurs.
    pub sub: String,
    /// Volume et sous-dossier de `/boot`.
    pub boot: (usize, String),
    pub grub: Option<String>,
    /// Où il monte sa partition EFI.
    pub esp: String,
    /// Partition EFI et fichier du chargeur suivi.
    pub loader: Option<(usize, String)>,
    pub no_loader: bool,
    pub bad_menu: bool,
    pub systemd_boot: bool,
}

impl System {
    fn add(&mut self, state: State, text: impl Into<String>) {
        self.steps.push(Step { state, text: text.into() });
    }
    /// Premier maillon coupé.
    pub fn cut(&self) -> Option<&Step> {
        self.steps.iter().find(|s| s.state == State::Bad)
    }
    pub fn worst(&self) -> State {
        self.steps.iter().map(|s| s.state).max().unwrap_or(State::Unknown)
    }
    /// Nombre de maillons bons avant la coupure : départage deux chemins possibles.
    fn reach(&self) -> usize {
        self.steps.iter().take_while(|s| s.state != State::Bad).count()
    }
}

/// Où mène un chargeur de la partition EFI.
#[derive(Clone, Debug, PartialEq)]
pub enum To {
    /// Lit ce menu.
    Menu(PathBuf),
    /// Cherche un volume qui n'est plus là.
    GoneVol(String),
    /// Le volume est là, pas le fichier.
    GoneFile(String),
    /// Entrées de systemd-boot.
    Entries,
    Windows,
    /// Rien à suivre, ou on ne sait pas.
    None,
}

impl To {
    pub fn text(&self, m: &Machine) -> String {
        match self {
            To::Menu(p) => match m.vols.iter().find(|v| v.root.as_ref().is_some_and(|r| p.starts_with(r))) {
                Some(v) => format!(" → {}", show(v, p)),
                None => String::new(),
            },
            To::GoneVol(u) => format!(" → volume {u} ABSENT"),
            To::GoneFile(f) => format!(" → {f} ABSENT"),
            To::Entries => " → loader/entries".into(),
            To::Windows => " → BCD".into(),
            To::None => String::new(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Loader {
    pub vol: usize,
    pub file: String,
    pub kind: Kind,
    pub to: To,
}

#[derive(Clone, Debug)]
pub struct Menu {
    pub file: String,
    /// Le menu d'un système installé, et lequel.
    pub of: Option<String>,
    /// Chargeurs qui le lisent.
    pub by: Vec<String>,
    /// Simple renvoi vers un autre menu.
    pub stub: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Report {
    pub systems: Vec<System>,
    pub loaders: Vec<Loader>,
    pub menus: Vec<Menu>,
    /// Réparations qu'on sait faire, dans l'ordre où on les propose.
    pub fixes: Vec<crate::fix::Fix>,
    /// Code d'amorçage BIOS de chaque disque.
    pub mbr: Vec<(usize, Mbr, String)>,
    /// Restes et anomalies hors d'une chaîne.
    pub stray: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Mbr {
    Empty,
    Windows,
    Grub,
    Syslinux,
    Other,
}

impl Mbr {
    pub fn of(head: &[u8]) -> Mbr {
        let Some(c) = head.get(..440) else { return Mbr::Empty };
        if c.iter().all(|b| *b == 0) {
            Mbr::Empty
        } else if has(c, b"GRUB ") {
            Mbr::Grub
        } else if has(c, b"TCPA") || has(c, b"Missing operating system") || has(c, b"Invalid partition table") {
            Mbr::Windows
        } else if has(c, b"SYSLINUX") || has(c, b"Boot error") {
            Mbr::Syslinux
        } else {
            Mbr::Other
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Mbr::Empty => "vide",
            Mbr::Windows => "Windows",
            Mbr::Grub => "GRUB",
            Mbr::Syslinux => "Syslinux",
            Mbr::Other => "inconnu",
        }
    }
}

struct Linux {
    vol: usize,
    sub: String,
    name: String,
    /// Désignation, point de montage, options.
    fstab: Vec<(String, String, String)>,
    /// Volume et sous-dossier de `/boot`.
    boot: (usize, String),
    /// Dossier de GRUB, depuis `/boot`.
    grub: Option<String>,
    menu: Option<PathBuf>,
}

fn show(v: &Vol, p: &Path) -> String {
    let rel = v.root.as_ref().and_then(|r| p.strip_prefix(r).ok()).unwrap_or(p);
    format!("{} : /{}", v.name(), rel.display())
}

fn join(sub: &str, p: &str) -> String {
    if sub.is_empty() { p.to_string() } else { format!("{sub}/{}", p.trim_start_matches('/')) }
}

fn linuxes(m: &Machine) -> Vec<Linux> {
    let mut out: Vec<Linux> = Vec::new();
    for (n, v) in m.vols.iter().enumerate() {
        for sub in SUBS {
            if !sub.is_empty() && v.fs != "btrfs" {
                break;
            }
            let Some(os) = v.text(sub, "etc/os-release") else { continue };
            // une copie de sauvegarde ou un dossier isolé n'a pas de fstab
            let Some(tab) = v.text(sub, "etc/fstab") else { continue };
            let get = |k: &str| os.lines().find_map(|l| l.strip_prefix(k)).map(|s| s.trim().trim_matches(['"', '\'']).to_string());
            let fstab: Vec<_> = tab
                .lines()
                .map(str::trim)
                .filter(|l| !l.starts_with('#'))
                .filter_map(|l| {
                    let f: Vec<&str> = l.split_whitespace().collect();
                    (f.len() >= 3).then(|| (f[0].to_string(), f[1].to_string(), f.get(3).unwrap_or(&"").to_string()))
                })
                .collect();
            let apart = fstab.iter().find(|f| f.1 == "/boot").and_then(|f| m.by_spec(&f.0).ok()?);
            let boot = match apart {
                Some(b) => (b, String::new()),
                None => (n, join(sub, "boot")),
            };
            let bv = &m.vols[boot.0];
            let grub = ["grub", "grub2"].into_iter().find(|g| bv.find_in(&boot.1, g).is_some()).map(String::from);
            let menu = grub.as_ref().and_then(|g| bv.find_in(&boot.1, &format!("{g}/grub.cfg")));
            out.push(Linux { vol: n, sub: sub.to_string(), name: get("PRETTY_NAME=").or(get("NAME=")).unwrap_or_else(|| "Linux".into()), fstab, boot, grub, menu });
            break;
        }
    }
    out
}

/// Destination d'un GRUB en `.efi`.
/// Dossier de la partition EFI gravé dans un GRUB signé.
pub fn baked(d: &[u8]) -> Option<&'static str> {
    ["ubuntu", "debian", "fedora", "opensuse", "centos", "redhat"].into_iter().find(|n| has(d, format!("/EFI/{n}").as_bytes()))
}

fn grub_to(m: &Machine, vol: usize, dir: &str, d: &[u8]) -> To {
    let v = &m.vols[vol];
    let follow = |id: &str, file: &str| match m.by_uuid(id) {
        None if m.is_elsewhere(id) => To::None,
        None => To::GoneVol(id.to_string()),
        Some(n) if m.vols[n].root.is_none() => To::None,
        Some(n) => match m.vols[n].find(file) {
            Some(p) => To::Menu(p),
            None => To::GoneFile(format!("{} : {file}", m.vols[n].name())),
        },
    };
    if let Some((id, p)) = grub::embedded(d) {
        return follow(&id, &format!("{p}/grub.cfg"));
    }
    // les GRUB signés ont le dossier de leur distribution gravé dedans, d'où qu'on les lance
    let baked = baked(d);
    let place = baked.map(|n| format!("EFI/{n}")).into_iter().chain([dir.to_string()]);
    for p in place {
        let file = format!("{p}/grub.cfg");
        let Some(at) = v.find(&file) else { continue };
        let c = grub::parse(&v.text("", &file).unwrap_or_default());
        return match c.next {
            Some((id, f)) if c.items.is_empty() => follow(&id, &f),
            _ => To::Menu(at),
        };
    }
    To::GoneFile(format!("{} : {dir}/grub.cfg", v.name()))
}

/// Ce que lance `fbx64.efi` : le premier dossier qui a une liste et un GRUB.
fn relay(m: &Machine, n: usize) -> To {
    let v = &m.vols[n];
    for d in v.list("EFI").into_iter().filter(|d| !d.eq_ignore_ascii_case("boot")) {
        let dir = format!("EFI/{d}");
        if v.find(&format!("{dir}/BOOTX64.CSV")).is_none() {
            continue;
        }
        if let Some(g) = v.find(&format!("{dir}/grubx64.efi")).and_then(|p| std::fs::read(p).ok()).filter(|g| kind("grubx64.efi", g) == Kind::Grub) {
            return grub_to(m, n, &dir, &g);
        }
    }
    To::GoneFile("fichier BOOTX64.CSV".into())
}

fn loaders(m: &Machine) -> Vec<Loader> {
    let mut out = Vec::new();
    for (n, v) in m.vols.iter().enumerate().filter(|(_, v)| v.esp() && v.root.is_some()) {
        for d in v.list("EFI") {
            // Windows range le sien un cran plus bas
            let dir = if d.eq_ignore_ascii_case("microsoft") { format!("EFI/{d}/Boot") } else { format!("EFI/{d}") };
            for f in v.list(&dir).into_iter().filter(|f| f.to_lowercase().ends_with(".efi")) {
                let file = format!("{dir}/{f}");
                let Some(p) = v.find(&file).filter(|p| p.is_file()) else { continue };
                let d = std::fs::read(&p).unwrap_or_default();
                let k = kind(&f, &d);
                let to = match k {
                    Kind::Grub => grub_to(m, n, &dir, &d),
                    // rangé en secours, shim passe la main à fbx64.efi, qui suit les listes BOOTX64.CSV
                    Kind::Shim if dir.eq_ignore_ascii_case("EFI/BOOT") && v.find(&format!("{dir}/fbx64.efi")).is_some() => relay(m, n),
                    Kind::Shim => match v.find(&format!("{dir}/grubx64.efi")).and_then(|p| std::fs::read(p).ok()) {
                        Some(g) if kind("grubx64.efi", &g) == Kind::Grub => grub_to(m, n, &dir, &g),
                        _ => To::GoneFile(format!("{} : {dir}/grubx64.efi", v.name())),
                    },
                    Kind::SystemdBoot => To::Entries,
                    Kind::Windows => To::Windows,
                    _ => To::None,
                };
                out.push(Loader { vol: n, file, kind: k, to });
            }
        }
    }
    out
}

/// Une entrée de la carte mère lance-t-elle ce fichier ? `None` : mémoire invisible.
pub fn has_entry(m: &Machine, esp: usize, file: &str) -> Option<bool> {
    let norm = |f: &str| f.replace('\\', "/").trim_start_matches('/').to_lowercase();
    let id = &m.vols[esp].partuuid;
    m.nvram.as_ref().map(|nv| nv.iter().any(|b| !id.is_empty() && b.partuuid == *id && norm(&b.file) == norm(file)))
}

/// L'entrée de la carte mère qui lance un de ces fichiers.
/// `same` : ce chargeur-là mène-t-il aussi à ce système ? (pour le fichier de secours)
fn firmware(m: &Machine, s: &mut System, loaders: &[Loader], esp: usize, files: &[&str], same: &dyn Fn(&Loader) -> bool) {
    let norm = |f: &str| f.replace('\\', "/").trim_start_matches('/').to_lowercase();
    let v = &m.vols[esp];
    let Some(nv) = &m.nvram else {
        s.add(State::Unknown, "entrée de la carte mère : invisible, le système en cours a démarré en mode BIOS. Redémarre-le en UEFI pour la voir");
        return;
    };
    let hit = nv.iter().enumerate().find(|(_, b)| b.partuuid == v.partuuid && !b.partuuid.is_empty() && files.iter().any(|f| norm(f) == norm(&b.file)));
    let spare = loaders.iter().find(|l| l.vol == esp && l.file.eq_ignore_ascii_case("EFI/BOOT/BOOTX64.EFI") && l.kind != Kind::Broken);
    match hit {
        Some((n, b)) if n < m.ordered && b.active => s.add(State::Ok, format!("carte mère : « {} », en position {} sur {}", b.name, n + 1, m.ordered)),
        Some((_, b)) => s.add(State::Warn, format!("carte mère : « {} » existe, mais {}", b.name, if b.active { "n'est pas dans l'ordre de démarrage" } else { "est désactivée" })),
        None if spare.is_some_and(same) => s.add(State::Warn, "carte mère : aucune entrée pour ce chargeur (normal si le disque vient d'un autre PC). Reste le fichier de secours EFI/BOOT/BOOTX64.EFI, que la plupart des PC essaient"),
        None if spare.is_some() => s.add(State::Bad, "carte mère : aucune entrée pour ce chargeur (normal si le disque vient d'un autre PC), et le fichier de secours EFI/BOOT/BOOTX64.EFI lance autre chose"),
        None => s.add(State::Bad, "carte mère : aucune entrée pour ce chargeur (normal si le disque vient d'un autre PC), et pas de fichier de secours EFI/BOOT/BOOTX64.EFI"),
    }
}

/// État du BCD, du point de vue d'un Windows.
#[derive(Clone, Debug, PartialEq)]
pub enum Store {
    Missing,
    Broken(String),
    /// Pas de gestionnaire de démarrage dedans.
    Hollow,
    /// Une entrée vise une partition disparue : son nom, et ce qu'elle cherche.
    Gone { name: String, what: String, part: String },
    /// Autant d'entrées, aucune pour lui.
    Without(usize),
    Unknown,
    /// Bonne entrée, mais l'identifiant du disque a changé.
    Moved { name: String, part: String },
    /// Bonne entrée, dont le lanceur manque dans Windows.
    NoLoader { name: String, file: String },
    Good { name: String, file: String, default: Option<String> },
}

pub fn store(m: &Machine, at: usize, file: &str, win: usize) -> Store {
    let Some(p) = m.vols[at].find(file).filter(|p| p.is_file()) else { return Store::Missing };
    let b = match Bcd::load(&p, m) {
        Ok(b) => b,
        Err(e) => return Store::Broken(e),
    };
    if !b.manager {
        return Store::Hollow;
    }
    let real: Vec<_> = b.entries.iter().filter(|e| !e.path.is_empty()).collect();
    let Some(e) = real.iter().find(|e| e.os == Dev::Vol(win)) else {
        for e in &real {
            if let Dev::Gone(w) = &e.os {
                return Store::Gone { name: e.name.clone(), what: w.clone(), part: w.strip_prefix("partition ").unwrap_or("").to_string() };
            }
        }
        return if real.iter().any(|e| e.os == Dev::Unknown) { Store::Unknown } else { Store::Without(real.len()) };
    };
    let w = &m.vols[win];
    let file = format!("{} : {}", w.name(), e.path);
    if w.find(&e.path).is_none_or(|p| !p.is_file()) {
        return Store::NoLoader { name: e.name.clone(), file };
    }
    if let Dev::Gone(x) = &e.device {
        return Store::Gone { name: e.name.clone(), what: x.clone(), part: x.strip_prefix("partition ").unwrap_or("").to_string() };
    }
    if e.moved {
        return Store::Moved { name: e.name.clone(), part: w.partuuid.clone() };
    }
    let default = (real.len() > 1 && !b.default.is_empty() && b.default != e.id).then(|| real.iter().find(|x| x.id == b.default).map_or("une entrée disparue".to_string(), |x| x.name.clone()));
    Store::Good { name: e.name.clone(), file, default }
}

fn bcd_steps(m: &Machine, s: &mut System, at: usize, file: &str, win: usize) {
    let place = format!("{} : /{file}", m.vols[at].name());
    match store(m, at, file, win) {
        Store::Missing => s.add(State::Bad, format!("BCD absent ({place}) : Windows ne sait plus quoi lancer")),
        Store::Broken(e) => s.add(State::Bad, format!("BCD illisible ({place}) : {e}")),
        Store::Hollow => s.add(State::Bad, "BCD sans gestionnaire de démarrage : incomplet"),
        Store::Gone { name, what, .. } => s.add(State::Bad, format!("BCD : « {name} » vise une partition qui n'existe plus ({what})")),
        Store::Without(n) => s.add(State::Bad, format!("BCD : {n} entrée(s), aucune pour ce Windows")),
        Store::Unknown => s.add(State::Unknown, "BCD : la partition visée est sur un disque non examiné, ou écrite sous une forme que je ne sais pas lire"),
        Store::Moved { name, .. } => s.add(State::Warn, format!("BCD : « {name} » vise la bonne partition, mais l'identifiant du disque a changé (clonage ?)")),
        Store::NoLoader { name, file } => s.add(State::Bad, format!("BCD : « {name} » lance {file}, qui n'existe pas")),
        Store::Good { name, file, default } => {
            s.add(State::Ok, format!("BCD : « {name} » → {file}"));
            if let Some(d) = default {
                s.add(State::Warn, format!("BCD : ce n'est pas l'entrée lancée par défaut (c'est « {d} »)"));
            }
        }
    }
}

/// Nom et version, d'après le registre.
fn windows_name(v: &Vol) -> String {
    let get = || {
        let h = hive::Hive::load(v.find("Windows/System32/config/SOFTWARE")?).ok()?;
        let k = h.resolve(&["Microsoft", "Windows NT", "CurrentVersion"]).ok()?;
        let vs = h.values(&k).ok()?;
        let g = |n: &str| vs.iter().find(|x| x.name.eq_ignore_ascii_case(n)).map(|x| hive::utf16le(&x.data).trim_end_matches('\0').to_string());
        let b: u32 = g("CurrentBuild").and_then(|b| b.parse().ok()).unwrap_or(0);
        let p = g("ProductName")?;
        Some(if b >= 22000 { p.replace("Windows 10", "Windows 11") } else { p })
    };
    get().unwrap_or_else(|| "Windows".into())
}

fn windows(m: &Machine, n: usize, lin: &[Linux], loaders: &[Loader]) -> System {
    let v = &m.vols[n];
    let base = System { name: windows_name(v), place: v.name().to_string(), uefi: m.disks[v.disk].gpt, vol: n, windows: true, ..Default::default() };
    let mut s = if base.uefi { windows_uefi(m, n, &base, loaders) } else { windows_bios(m, n, base, lin) };
    if v.hibernated {
        s.add(State::Warn, "Windows est en veille prolongée ou en démarrage rapide : à éteindre complètement avant toute réparation");
    }
    s
}

fn windows_uefi(m: &Machine, n: usize, base: &System, loaders: &[Loader]) -> System {
    let v = &m.vols[n];
    let mut esps: Vec<usize> = (0..m.vols.len()).filter(|i| m.vols[*i].esp()).collect();
    esps.sort_by_key(|i| m.vols[*i].disk != v.disk);
    let mut best: Option<System> = None;
    for &e in &esps {
        let mut s = base.clone();
        let ev = &m.vols[e];
        if ev.root.is_none() {
            s.add(State::Bad, format!("partition EFI {} illisible : {}", ev.name(), if ev.closed.is_empty() { "pas de système de fichiers" } else { &ev.closed }));
        } else {
            s.esp = Some(e);
            let away = ev.disk != v.disk;
            s.add(if away { State::Warn } else { State::Ok }, format!("partition EFI : {}{}", ev.name(), if away { ", sur un AUTRE disque que Windows" } else { "" }));
            const F: &str = MGFW;
            match ev.find(F).and_then(|p| std::fs::read(p).ok()).map(|d| kind("bootmgfw.efi", &d)) {
                None => s.add(State::Bad, format!("chargeur de Windows absent ({} : /{F})", ev.name())),
                Some(Kind::Broken) => s.add(State::Bad, format!("chargeur de Windows vide ou abîmé ({} : /{F})", ev.name())),
                Some(_) => {
                    s.add(State::Ok, format!("chargeur : {} : /{F}", ev.name()));
                    bcd_steps(m, &mut s, e, "EFI/Microsoft/Boot/BCD", n);
                    firmware(m, &mut s, loaders, e, &[F], &|l| l.kind == Kind::Windows);
                }
            }
        }
        if best.as_ref().is_none_or(|b| (s.cut().is_none(), s.reach()) > (b.cut().is_none(), b.reach())) {
            best = Some(s);
        }
    }
    best.unwrap_or_else(|| {
        let mut s = base.clone();
        s.add(State::Bad, "aucune partition EFI sur ce PC : Windows n'a plus de quoi démarrer");
        s
    })
}

fn windows_bios(m: &Machine, n: usize, mut s: System, lin: &[Linux]) -> System {
    let v = &m.vols[n];
    let d = &m.disks[v.disk];
    if m.nvram.is_some() {
        s.add(State::Unknown, "ce Windows démarre en mode BIOS (Legacy), le système en cours a démarré en UEFI : vérifie que la carte mère accepte ce mode");
    }
    if d.head.get(510..512) != Some(&[0x55, 0xAA]) {
        s.add(State::Bad, format!("{} : secteur d'amorçage sans sa signature", d.path));
        return s;
    }
    match Mbr::of(&d.head) {
        Mbr::Windows => s.add(State::Ok, format!("secteur d'amorçage (MBR) de {} : Windows", d.path)),
        Mbr::Grub => {
            let own = lin.iter().find(|l| core_of(m, v.disk, l) == Some(true));
            let menu = own.and_then(|l| l.menu.as_ref()).map(|p| grub::parse(&String::from_utf8_lossy(&std::fs::read(p).unwrap_or_default())));
            let of = own.map_or(String::new(), |l| format!(" de {}", l.name));
            match menu {
                Some(c) if c.chain == 0 => s.add(State::Bad, format!("secteur d'amorçage de {} : GRUB{of}, et Windows n'est pas dans son menu", d.path)),
                _ => s.add(State::Warn, format!("secteur d'amorçage de {} : GRUB{of}. Windows ne se lance que depuis son menu", d.path)),
            }
        }
        Mbr::Empty => s.add(State::Bad, format!("secteur d'amorçage de {} vide : rien ne démarre", d.path)),
        k => s.add(State::Warn, format!("secteur d'amorçage de {} : {}, pas celui de Windows", d.path, k.label())),
    }
    let act: Vec<usize> = (0..m.vols.len()).filter(|i| m.vols[*i].disk == v.disk && m.vols[*i].active).collect();
    let a = match act[..] {
        [a] => a,
        [] => {
            s.add(State::Bad, "aucune partition marquée active : le MBR ne sait pas où continuer");
            return s;
        }
        _ => {
            s.add(State::Bad, format!("{} partitions marquées actives, il en faut une seule", act.len()));
            return s;
        }
    };
    let av = &m.vols[a];
    let wide: Vec<u8> = "BOOTMGR".encode_utf16().flat_map(u16::to_le_bytes).collect();
    if has(&av.head, &wide) || has(&av.head, b"BOOTMGR") {
        s.add(State::Ok, format!("partition active : {}, elle appelle bootmgr", av.name()));
    } else {
        s.add(State::Bad, format!("partition active {} : son secteur d'amorçage n'appelle pas bootmgr", av.name()));
    }
    if av.root.is_none() {
        s.add(State::Bad, format!("partition active {} illisible : {}", av.name(), av.closed));
        return s;
    }
    if av.find("bootmgr").is_none_or(|p| p.metadata().is_ok_and(|x| x.len() == 0)) {
        s.add(State::Bad, format!("bootmgr absent de {}", av.name()));
        return s;
    }
    s.add(State::Ok, format!("chargeur : {} : /bootmgr", av.name()));
    bcd_steps(m, &mut s, a, "Boot/BCD", n);
    s
}

/// Les entrées d'un menu, celles de `loader/entries` comprises.
fn items(m: &Machine, v: &Vol, c: Cfg) -> Vec<Item> {
    let mut out = c.items;
    if c.bls {
        out.extend(entries(m, v));
    }
    out
}

fn entries(_: &Machine, v: &Vol) -> Vec<Item> {
    let mut l = v.list("loader/entries");
    // nommées d'après la version : la plus récente d'abord, comme au menu
    l.reverse();
    l.iter().filter(|f| f.ends_with(".conf")).filter_map(|f| Some(grub::bls(&v.text("", &format!("loader/entries/{f}"))?, &v.uuid))).collect()
}

fn check_items(m: &Machine, s: &mut System, what: &str, its: &[Item]) {
    if its.is_empty() {
        s.add(State::Bad, format!("{what} : aucune entrée qui lance Linux"));
        return;
    }
    let bad: Vec<(&Item, Vec<String>)> = its.iter().map(|i| (i, grub::missing(i, m))).filter(|x| !x.1.is_empty()).collect();
    let title = |i: &Item| if i.title.is_empty() { i.kernel.clone() } else { i.title.clone() };
    if bad.is_empty() {
        s.add(State::Ok, format!("{what} : {} entrée(s), noyaux et volumes tous présents", its.len()));
    } else if bad.len() == its.len() {
        s.add(State::Bad, format!("{what} : aucune entrée ne peut démarrer. « {} » : {}", title(bad[0].0), bad[0].1.join(" ; ")));
    } else {
        let first = std::ptr::eq(bad[0].0, &its[0]);
        s.add(State::Warn, format!("{what} : {} entrée(s) sur {} cassée(s){}", bad.len(), its.len(), if first { ", dont la première, lancée par défaut" } else { "" }));
        for (i, w) in bad.iter().take(3) {
            s.add(State::Warn, format!("« {} » : {}", title(i), w.join(" ; ")));
        }
    }
}

/// Le cœur de GRUB que lance le MBR : est-il là, et vient-il de ce Linux ?
fn core_of(m: &Machine, disk: usize, l: &Linux) -> Option<bool> {
    let d = &m.disks[disk];
    let at = u64::from_le_bytes(d.head.get(0x5C..0x64)?.try_into().ok()?) * 512;
    let live = read_at(&d.path, at + 1024, 8192);
    if live.is_empty() || live.iter().all(|b| *b == 0) {
        return None;
    }
    let g = l.grub.as_ref()?;
    let mine = std::fs::read(m.vols[l.boot.0].find_in(&l.boot.1, &format!("{g}/i386-pc/core.img"))?).ok()?;
    Some(mine.get(1024..1024 + 8192) == Some(&live[..]))
}

fn linux(m: &Machine, l: &Linux, all: &[Linux], loaders: &[Loader]) -> System {
    let v = &m.vols[l.vol];
    let running = v.root.as_deref() == Some("/".as_ref());
    let mut s = System { name: l.name.clone(), place: format!("{}{}", v.name(), if running { ", système en cours" } else { "" }), vol: l.vol, ..Default::default() };
    let esp_spec = l.fstab.iter().find(|f| ["/boot/efi", "/efi", "/boot/EFI"].contains(&f.1.as_str())).or_else(|| l.fstab.iter().find(|f| f.1 == "/boot" && matches!(m.by_spec(&f.0), Ok(Some(i)) if m.vols[i].esp())));
    let legacy = !m.disks[v.disk].gpt && esp_spec.is_none();
    s.uefi = !legacy && (esp_spec.is_some() || m.vols.iter().any(|x| x.esp()));
    // fstab : un volume manquant n'empêche pas GRUB, mais arrête Linux en route
    let lost: Vec<&(String, String, String)> = l.fstab.iter().filter(|f| m.by_spec(&f.0) == Ok(None) && !f.2.split(',').any(|o| o == "nofail" || o == "noauto")).collect();
    let its_menu = |s: &mut System, p: &Path, at: &Vol| {
        let c = grub::parse(&std::fs::read_to_string(p).unwrap_or_else(|_| String::from_utf8_lossy(&std::fs::read(p).unwrap_or_default()).into_owned()));
        let its = items(m, at, c);
        // le menu peut servir plusieurs Linux : on ne juge que les entrées de celui-ci
        let mine: Vec<Item> = its.iter().filter(|i| m.by_spec(&i.root).ok().flatten().is_none_or(|r| r == l.vol)).cloned().collect();
        check_items(m, s, &format!("menu {}", show(at, p)), if mine.is_empty() { &its } else { &mine });
    };
    let bv = &m.vols[l.boot.0];
    let mut lx = Lx { sub: l.sub.clone(), boot: l.boot.clone(), grub: l.grub.clone(), esp: esp_spec.map_or("/boot/efi".into(), |f| f.1.clone()), ..Default::default() };
    if s.uefi {
        let esp = match esp_spec.map(|f| (f, m.by_spec(&f.0))) {
            Some((f, Ok(None))) => {
                s.add(State::Bad, format!("sa partition EFI ({}) n'existe plus : fstab la réclame pour {}", f.0, f.1));
                None
            }
            Some((_, Ok(Some(e)))) => {
                s.add(State::Ok, format!("partition EFI : {}", m.vols[e].name()));
                Some(e)
            }
            _ => None,
        };
        s.esp = esp;
        let sd: Vec<&Loader> = loaders.iter().filter(|x| x.kind == Kind::SystemdBoot && entries(m, &m.vols[x.vol]).iter().any(|i| m.by_spec(&i.root) == Ok(Some(l.vol)))).collect();
        let lead: Vec<&Loader> = loaders.iter().filter(|x| matches!(&x.to, To::Menu(p) if Some(p) == l.menu.as_ref())).collect();
        // de préférence celui que la carte mère lance, puis celui de la distribution
        let norm = |f: &str| f.replace('\\', "/").trim_start_matches('/').to_lowercase();
        let wanted = |x: &Loader| m.nvram.iter().flatten().any(|b| b.partuuid == m.vols[x.vol].partuuid && norm(&b.file) == norm(&x.file));
        let spare = |x: &Loader| x.file.to_lowercase().starts_with("efi/boot/");
        if let Some(x) = lead.iter().min_by_key(|x| (!wanted(x), spare(x), x.kind != Kind::Shim)) {
            s.add(State::Ok, format!("chargeur : {} : /{} ({})", m.vols[x.vol].name(), x.file, x.kind.label()));
            lx.loader = Some((x.vol, x.file.clone()));
            if let Some(p) = &l.menu {
                let n = s.steps.len();
                its_menu(&mut s, p, bv);
                lx.bad_menu = s.steps[n..].iter().any(|t| crate::lx::sick(t.state));
            }
            let files: Vec<&str> = lead.iter().filter(|y| y.vol == x.vol).map(|y| y.file.as_str()).collect();
            firmware(m, &mut s, loaders, x.vol, &files, &|y| y.to == x.to);
        } else if let Some(x) = sd.first() {
            let its: Vec<Item> = entries(m, &m.vols[x.vol]).into_iter().filter(|i| m.by_spec(&i.root) == Ok(Some(l.vol))).collect();
            s.add(State::Ok, format!("chargeur : {} : /{} ({})", m.vols[x.vol].name(), x.file, x.kind.label()));
            (lx.loader, lx.systemd_boot) = (Some((x.vol, x.file.clone())), true);
            check_items(m, &mut s, "entrées de systemd-boot", &its);
            let files: Vec<&str> = sd.iter().filter(|y| y.vol == x.vol).map(|y| y.file.as_str()).collect();
            firmware(m, &mut s, loaders, x.vol, &files, &|y| y.kind == Kind::SystemdBoot);
        } else if let Some(o) = all.iter().find(|o| o.vol != l.vol && o.menu.as_ref().is_some_and(|p| loaders.iter().any(|x| x.to == To::Menu(p.clone())) && menu_has(m, p, l.vol))) {
            s.add(State::Warn, format!("pas de chargeur à lui : il se lance depuis le menu de {} ({})", o.name, m.vols[o.vol].name()));
        } else {
            let on = |x: &&Loader| esp.is_none_or(|e| x.vol == e);
            let lost_vol = loaders.iter().filter(on).find_map(|x| match &x.to {
                To::GoneVol(u) => Some(format!("{} : /{} cherche le volume {u}, qui n'existe plus. Celui de ce Linux est {}", m.vols[x.vol].name(), x.file, bv.uuid)),
                To::GoneFile(f) => Some(format!("{} : /{} cherche un fichier absent ({f})", m.vols[x.vol].name(), x.file)),
                _ => None,
            });
            if esp.is_some() || esp_spec.is_none() {
                s.add(State::Bad, lost_vol.unwrap_or_else(|| "aucun chargeur ne mène à ce Linux dans la partition EFI".into()));
            }
            // un chargeur qui cherche bien le menu de ce Linux est bon : c'est le menu qui manque
            let own = format!("{} : /{}", bv.name(), join(&l.boot.1, &format!("{}/grub.cfg", l.grub.as_deref().unwrap_or("grub"))).trim_start_matches('/'));
            lx.no_loader = !loaders.iter().filter(on).any(|x| matches!(&x.to, To::GoneFile(f) if *f == own));
            lx.bad_menu = l.menu.is_none();
            if let Some(p) = &l.menu {
                let mut t = System::default();
                its_menu(&mut t, p, bv);
                if t.steps.iter().any(|t| crate::lx::sick(t.state)) {
                    lx.bad_menu = true;
                    s.steps.append(&mut t.steps);
                }
            }
            if l.grub.is_some() && l.menu.is_none() {
                s.add(State::Bad, format!("grub.cfg absent de /boot/{}", l.grub.as_deref().unwrap_or("grub")));
            }
        }
        s.linux = Some(lx);
    } else {
        if m.nvram.is_some() {
            s.add(State::Unknown, "ce Linux démarre en mode BIOS (Legacy), le système en cours a démarré en UEFI : vérifie que la carte mère accepte ce mode");
        }
        let mut order: Vec<usize> = (0..m.disks.len()).filter(|d| Mbr::of(&m.disks[*d].head) == Mbr::Grub).collect();
        order.sort_by_key(|d| (core_of(m, *d, l) != Some(true), *d != v.disk));
        match order.first() {
            None => s.add(State::Bad, format!("secteur d'amorçage de {} : {}, pas GRUB", m.disks[v.disk].path, Mbr::of(&m.disks[v.disk].head).label())),
            Some(&d) => {
                let away = if d != v.disk { ", sur un AUTRE disque que ce Linux" } else { "" };
                match core_of(m, d, l) {
                    Some(true) => {
                        s.add(if away.is_empty() { State::Ok } else { State::Warn }, format!("secteur d'amorçage de {} : GRUB, installé par ce Linux{away}", m.disks[d].path));
                    }
                    // sans son propre GRUB, il dépend peut-être de celui d'un autre
                    _ => match all.iter().find(|o| o.vol != l.vol && core_of(m, d, o) == Some(true)) {
                        Some(o) => {
                            let seen = o.menu.as_ref().is_some_and(|p| menu_has(m, p, l.vol));
                            s.add(if seen { State::Warn } else { State::Bad }, format!("le GRUB de {} est celui de {} ({}) : ce Linux {}", m.disks[d].path, o.name, m.vols[o.vol].name(), if seen { "se lance depuis son menu" } else { "n'est pas dans son menu" }));
                            return end(s, &lost);
                        }
                        None if core_of(m, d, l).is_some() => s.add(State::Warn, format!("le GRUB de {} n'est pas celui que ce Linux a installé : reste d'un autre système, ou d'un outil de réparation", m.disks[d].path)),
                        None if l.grub.is_none() => s.add(State::Bad, "GRUB est dans le secteur d'amorçage, mais son dossier /boot/grub a disparu"),
                        None => s.add(State::Unknown, format!("secteur d'amorçage de {} : GRUB, impossible de dire quel système l'a installé", m.disks[d].path)),
                    },
                }
            }
        }
        match &l.menu {
            Some(p) => its_menu(&mut s, p, bv),
            None => s.add(State::Bad, format!("grub.cfg absent ({})", bv.name())),
        }
    }
    end(s, &lost)
}

fn end(mut s: System, lost: &[&(String, String, String)]) -> System {
    for f in lost {
        if s.steps.iter().any(|x| x.state == State::Bad && x.text.contains(&f.0)) {
            continue; // déjà dit pour la partition EFI
        }
        let swap = f.1 == "none" || f.1 == "swap";
        s.add(State::Warn, format!("fstab réclame {} pour {}, introuvable : {}", f.0, if swap { "l'échange" } else { &f.1 }, if swap { "démarrage ralenti d'une minute et demie environ" } else { "Linux s'arrêtera en mode de secours" }));
    }
    s
}

/// Ce menu contient-il une entrée pour ce volume ?
fn menu_has(m: &Machine, p: &Path, vol: usize) -> bool {
    let t = String::from_utf8_lossy(&std::fs::read(p).unwrap_or_default()).into_owned();
    grub::parse(&t).items.iter().any(|i| m.by_spec(&i.root) == Ok(Some(vol)))
}

pub const MGFW: &str = "EFI/Microsoft/Boot/bootmgfw.efi";
const MENUS: [&str; 6] = ["boot/grub/grub.cfg", "boot/grub2/grub.cfg", "grub/grub.cfg", "grub2/grub.cfg", "@/boot/grub/grub.cfg", "root/boot/grub2/grub.cfg"];

pub fn report(m: &Machine) -> Report {
    let lin = linuxes(m);
    let mut r = Report { loaders: loaders(m), ..Default::default() };
    for (n, v) in m.vols.iter().enumerate() {
        if v.find("Windows/System32/ntoskrnl.exe").is_some() && v.find("Windows/System32/config").is_some() {
            r.systems.push(windows(m, n, &lin, &r.loaders));
        } else if v.closed.starts_with("chiffré") {
            r.stray.push(format!("{} : {}. S'il y a un système dedans, il n'est pas examiné", v.name(), v.closed));
        } else if !v.closed.is_empty() && !v.esp() {
            r.stray.push(format!("{} : {}", v.name(), v.closed));
        }
    }
    r.systems.extend(lin.iter().map(|l| linux(m, l, &lin, &r.loaders)));

    // code BIOS de chaque disque, et à qui il appartient
    for (d, x) in m.disks.iter().enumerate() {
        let k = Mbr::of(&x.head);
        let of = if k == Mbr::Grub { lin.iter().find(|l| core_of(m, d, l) == Some(true)).map(|l| format!("installé par {} ({})", l.name, m.vols[l.vol].name())) } else { None };
        r.mbr.push((d, k, of.unwrap_or_default()));
    }
    // tous les menus, et qui les lit
    let mut seen = BTreeSet::new();
    let bios: Vec<(usize, &PathBuf)> = m.disks.iter().enumerate().flat_map(|(d, _)| lin.iter().filter(move |l| core_of(m, d, l) == Some(true)).filter_map(move |l| Some((d, l.menu.as_ref()?)))).collect();
    for v in m.vols.iter().filter(|v| v.root.is_some()) {
        let efi = v.list("EFI").into_iter().filter(|_| v.esp()).map(|d| format!("EFI/{d}/grub.cfg"));
        for f in MENUS.iter().map(|s| s.to_string()).chain(efi) {
            let Some(p) = v.find(&f).filter(|p| p.is_file() && seen.insert(p.clone())) else { continue };
            let c = grub::parse(&v.text("", &f).unwrap_or_default());
            let stub = c.next.is_some() && c.items.is_empty();
            let mut by: Vec<String> = r.loaders.iter().filter(|l| l.to == To::Menu(p.clone())).map(|l| format!("{} : /{}", m.vols[l.vol].name(), l.file)).collect();
            by.extend(bios.iter().filter(|b| *b.1 == p).map(|b| format!("secteur d'amorçage de {}", m.disks[b.0].path)));
            r.menus.push(Menu { file: show(v, &p), of: lin.iter().find(|l| l.menu.as_ref() == Some(&p)).map(|l| l.name.clone()), by, stub });
        }
    }
    strays(m, &mut r);
    r.fixes = crate::fix::plan(m, &r);
    r
}

fn strays(m: &Machine, r: &mut Report) {
    let mut add = |s: String| r.stray.push(s);
    for l in &r.loaders {
        let at = format!("{} : /{}", m.vols[l.vol].name(), l.file);
        match (&l.to, l.kind) {
            (To::GoneVol(u), _) => add(format!("{at} : reste d'un système disparu, il cherche le volume {u}")),
            (To::GoneFile(f), Kind::Grub | Kind::Shim) => add(format!("{at} : ne mène nulle part ({f} absent)")),
            (_, Kind::Broken) => add(format!("{at} : vide ou abîmé")),
            _ => {}
        }
    }
    for x in r.menus.iter().filter(|x| !x.stub && x.by.is_empty()) {
        match &x.of {
            Some(n) => add(format!("{} : le menu de {n}, mais aucun chargeur ne le lit", x.file)),
            None => add(format!("{} : menu qui n'appartient à aucun système et que rien ne lit", x.file)),
        }
    }
    for (d, k, of) in &r.mbr {
        let disk = &m.disks[*d];
        if *k == Mbr::Grub && disk.gpt && m.vols.iter().any(|v| v.disk == *d && v.esp()) {
            add(format!("{} : un GRUB pour BIOS en plus de la partition EFI{}. Sans effet en UEFI", disk.path, if of.is_empty() { String::new() } else { format!(", {of}") }));
        }
    }
    for (i, d) in m.disks.iter().enumerate() {
        if (d.gpt || !d.id.is_empty()) && !m.vols.iter().any(|v| v.disk == i) {
            add(format!("{} : il a une table de partitions, mais Linux n'y voit aucune partition. Débranche et rebranche-le, ou : sudo partprobe {}", d.path, d.path));
        }
    }
    let esps: Vec<&str> = m.vols.iter().filter(|v| v.esp()).map(|v| v.name()).collect();
    if esps.len() > 1 {
        add(format!("{} partitions EFI ({}) : normal avec plusieurs disques, sinon l'une d'elles est de trop", esps.len(), esps.join(", ")));
    }
    for b in m.nvram.iter().flatten().filter(|b| !b.partuuid.is_empty()) {
        match m.by_partuuid(&b.partuuid) {
            None if m.is_elsewhere(&b.partuuid) => {}
            None => add(format!("carte mère : « {} » vise une partition absente (disque débranché ou effacé)", b.name)),
            Some(v) if m.vols[v].root.is_some() && !b.file.is_empty() && m.vols[v].find(&b.file).is_none() => add(format!("carte mère : « {} » vise un fichier absent ({} : {})", b.name, m.vols[v].name(), b.file)),
            _ => {}
        }
    }
}
