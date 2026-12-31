//! Disques et volumes de la machine, et leurs fichiers. Lecture seule : ce qui n'est pas déjà
//! monté l'est en lecture seule, sans rejouer le journal, et démonté à la fin.

use serde_json::Value;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};
use std::process::Command;

/// Racines possibles d'un système dans un volume btrfs (sous-volumes).
pub const SUBS: [&str; 4] = ["", "@", "root", "@rootfs"];
/// Montages qui désignent la clé sur laquelle on a démarré.
const LIVE: [&str; 6] = ["/cdrom", "/run/live/medium", "/isodevice", "/rofs", "/media/cdrom", "/run/initramfs/live"];

#[derive(Clone, Debug, Default)]
pub struct Disk {
    pub path: String,
    pub model: String,
    pub serial: String,
    pub size: u64,
    pub gpt: bool,
    /// GUID du disque (GPT) ou signature en hexadécimal (MBR), en minuscules.
    pub id: String,
    /// Taille d'un secteur.
    pub sector: u64,
    /// Premiers octets du disque : MBR et ce qui le suit.
    pub head: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct Vol {
    pub path: String,
    pub disk: usize,
    /// Début en octets dans le disque ; `None` pour un volume LVM ou déchiffré.
    pub start: Option<u64>,
    pub size: u64,
    pub fs: String,
    pub uuid: String,
    pub partuuid: String,
    pub parttype: String,
    pub label: String,
    pub active: bool,
    /// Où lire ses fichiers.
    pub root: Option<PathBuf>,
    /// Pourquoi on n'a pas pu.
    pub closed: String,
    /// Premiers octets du volume.
    pub head: Vec<u8>,
    pub hibernated: bool,
}

impl Vol {
    pub fn esp(&self) -> bool {
        self.parttype == "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" || self.parttype == "0xef"
    }
    pub fn name(&self) -> &str {
        self.path.trim_start_matches("/dev/")
    }

    /// Fichier du volume, sans tenir compte des majuscules ni des « \ ». Les liens restent dans
    /// `sub`, la racine du système : un lien absolu ne sort jamais vers le PC de dépannage.
    pub fn find_in(&self, sub: &str, path: &str) -> Option<PathBuf> {
        let base = self.root.as_ref()?.join(sub);
        let mut todo: Vec<String> = parts(path).into_iter().rev().collect();
        let mut at: Vec<std::ffi::OsString> = Vec::new();
        let mut links = 0;
        while let Some(c) = todo.pop() {
            if c == ".." {
                at.pop();
                continue;
            }
            let dir: PathBuf = base.join(at.iter().collect::<PathBuf>());
            let exact = dir.join(&c);
            let real = if exact.symlink_metadata().is_ok() {
                c.clone().into()
            } else {
                let l = c.to_lowercase();
                std::fs::read_dir(&dir).ok()?.flatten().map(|e| e.file_name()).find(|n| n.to_string_lossy().to_lowercase() == l)?
            };
            let p = dir.join(&real);
            if p.symlink_metadata().ok()?.file_type().is_symlink() {
                links += 1;
                if links > 20 {
                    return None;
                }
                let to = std::fs::read_link(&p).ok()?;
                if to.is_absolute() {
                    at.clear();
                }
                todo.extend(parts(&to.to_string_lossy()).into_iter().rev());
            } else {
                at.push(real);
            }
        }
        let p = base.join(at.iter().collect::<PathBuf>());
        p.exists().then_some(p)
    }

    pub fn find(&self, path: &str) -> Option<PathBuf> {
        self.find_in("", path)
    }

    /// Noms d'un dossier, triés.
    pub fn list(&self, path: &str) -> Vec<String> {
        let mut v: Vec<String> = self.find(path).and_then(|p| std::fs::read_dir(p).ok()).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
        v.sort();
        v
    }

    pub fn text(&self, sub: &str, path: &str) -> Option<String> {
        let p = self.find_in(sub, path)?;
        // borné : un grub.cfg fait quelques dizaines de Ko
        let mut b = Vec::new();
        File::open(p).ok()?.take(4 << 20).read_to_end(&mut b).ok()?;
        Some(String::from_utf8_lossy(&b).into_owned())
    }
}

fn parts(p: &str) -> Vec<String> {
    let p = p.replace('\\', "/");
    Path::new(&p)
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            Component::ParentDir => Some("..".into()),
            _ => None,
        })
        .collect()
}

/// Entrée de démarrage gardée par la carte mère.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Boot {
    pub num: u16,
    pub name: String,
    pub active: bool,
    pub partuuid: String,
    pub file: String,
}

#[derive(Clone, Debug, Default)]
pub struct Machine {
    pub disks: Vec<Disk>,
    pub vols: Vec<Vol>,
    /// Entrées de la carte mère, dans l'ordre de démarrage puis les autres ;
    /// `None` : invisibles (session démarrée en BIOS).
    pub nvram: Option<Vec<Boot>>,
    /// Combien, en tête de `nvram`, sont dans l'ordre de démarrage.
    pub ordered: usize,
    pub secure: Option<bool>,
    /// Identifiants présents dans ce PC, mais sur un disque qu'on n'examine pas : ni suivis, ni « absents ».
    pub elsewhere: std::collections::HashSet<String>,
    pub notes: Vec<String>,
    /// Disques nommés sur la ligne de commande : à répéter dans les commandes proposées.
    pub picked: Vec<String>,
}

pub fn read_at(path: &str, off: u64, len: usize) -> Vec<u8> {
    let mut b = Vec::new();
    if let Ok(mut f) = File::open(path) {
        if f.seek(SeekFrom::Start(off)).is_ok() {
            let _ = f.take(len as u64).read_to_end(&mut b);
        }
    }
    b
}

fn s(v: &Value, k: &str) -> String {
    match v.get(k) {
        Some(Value::String(s)) => s.trim().to_string(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

fn mounts(v: &Value) -> Vec<String> {
    v.get("mountpoints").and_then(|m| m.as_array()).into_iter().flatten().filter_map(|m| m.as_str().map(String::from)).collect()
}

/// Tous les identifiants d'un disque et de ce qu'il contient.
fn ids(v: &Value, out: &mut std::collections::HashSet<String>) {
    out.extend(["uuid", "partuuid"].map(|k| s(v, k).to_lowercase()).into_iter().filter(|x| !x.is_empty()));
    for c in v.get("children").and_then(|c| c.as_array()).into_iter().flatten() {
        ids(c, out);
    }
}

fn any_mount(v: &Value, f: &dyn Fn(&str) -> bool) -> bool {
    mounts(v).iter().any(|m| f(m)) || v.get("children").and_then(|c| c.as_array()).into_iter().flatten().any(|c| any_mount(c, f))
}

/// NAME en tête n'est pas lu, mais sans lui `lsblk` rend une liste à plat au lieu d'un arbre.
pub const LSBLK: [&str; 4] = ["-J", "-b", "-o", "NAME,PATH,TYPE,SIZE,MODEL,SERIAL,LOG-SEC,PTTYPE,PTUUID,PARTTYPE,PARTUUID,PARTFLAGS,START,FSTYPE,UUID,LABEL,MOUNTPOINTS"];

impl Machine {
    /// Construit l'inventaire depuis la sortie JSON de `lsblk`. `only` : ces disques seulement.
    pub fn from_lsblk(json: &Value, only: &[String]) -> Machine {
        let mut m = Machine { picked: only.to_vec(), ..Default::default() };
        for d in json.get("blockdevices").and_then(|x| x.as_array()).into_iter().flatten() {
            let path = s(d, "path");
            let ty = s(d, "type");
            if !only.is_empty() {
                if !only.contains(&path) {
                    ids(d, &mut m.elsewhere);
                    continue;
                }
            } else if !(ty == "disk") || path.starts_with("/dev/zram") || path.starts_with("/dev/ram") {
                continue;
            } else if any_mount(d, &|p| LIVE.contains(&p)) {
                ids(d, &mut m.elsewhere);
                m.notes.push(format!("{path} ignoré : c'est la clé sur laquelle on a démarré"));
                continue;
            }
            let i = m.disks.len();
            m.disks.push(Disk {
                model: s(d, "model").trim().to_string(),
                serial: s(d, "serial").trim().to_string(),
                size: s(d, "size").parse().unwrap_or(0),
                gpt: s(d, "pttype") == "gpt",
                id: s(d, "ptuuid").trim_start_matches("0x").to_lowercase(),
                sector: s(d, "log-sec").parse().unwrap_or(512),
                head: read_at(&path, 0, 1 << 20),
                path,
            });
            m.walk(d, i, true);
        }
        m
    }

    fn walk(&mut self, v: &Value, disk: usize, top: bool) {
        let kids = v.get("children").and_then(|c| c.as_array());
        if !top || (kids.is_none() && !s(v, "fstype").is_empty()) {
            let path = s(v, "path");
            // un volume LVM ou RAID sur plusieurs disques revient sous chacun d'eux
            let bare = kids.is_none() || !s(v, "fstype").is_empty();
            if bare && !self.vols.iter().any(|x| x.path == path) {
                let head = read_at(&path, 0, 8192);
                let mut fs = s(v, "fstype").to_lowercase();
                if head.len() >= 512 && fsprobe::bitlocker::est_bitlocker(&head[..512]) {
                    fs = "bitlocker".into();
                }
                let hibernated = fs.starts_with("ntfs") && File::open(&path).ok().and_then(|mut f| fsprobe::probe(&mut f, 0, 512).ok()).is_some_and(|p| p.hibernated);
                self.vols.push(Vol {
                    disk,
                    start: s(v, "start").parse::<u64>().ok().map(|n| n * 512),
                    size: s(v, "size").parse().unwrap_or(0),
                    uuid: s(v, "uuid").to_lowercase(),
                    partuuid: s(v, "partuuid").to_lowercase(),
                    parttype: s(v, "parttype").to_lowercase(),
                    label: s(v, "label"),
                    active: s(v, "partflags") == "0x80",
                    // btrfs : un sous-volume monté ne montre pas les autres, on remonte le tout
                    root: mounts(v).into_iter().find(|p| p.starts_with('/') && fs != "btrfs").map(PathBuf::from),
                    closed: String::new(),
                    head,
                    hibernated,
                    fs,
                    path,
                });
            }
        }
        for c in kids.into_iter().flatten() {
            self.walk(c, disk, false);
        }
    }

    /// Disques qui portent les mêmes identifiants de partition : un clone et son original.
    pub fn twins(&self) -> Option<(usize, usize)> {
        self.vols.iter().enumerate().find_map(|(i, a)| self.vols[i + 1..].iter().find(|b| b.disk != a.disk && !a.partuuid.is_empty() && b.partuuid.eq_ignore_ascii_case(&a.partuuid)).map(|b| (a.disk, b.disk)))
    }
    /// L'avertissement qui va avec : le matériel, lui, permet de les reconnaître.
    pub fn twins_text(&self) -> Option<String> {
        self.twins().map(|(a, b)| {
            let line = |d: usize| {
                let d = &self.disks[d];
                let hw: Vec<String> = [d.model.clone(), if d.serial.is_empty() { String::new() } else { format!("série {}", d.serial) }].into_iter().filter(|x| !x.is_empty()).collect();
                format!("      sudo bootfix {}   {}", d.path, hw.join(", ")).trim_end().to_string()
            };
            format!("{} et {} ont les mêmes identifiants (un clone et son original ?).\n    Ensemble, le rapport peut se tromper et aucune réparation n'est proposée. Indique lequel examiner :\n{}\n{}", self.disks[a].path, self.disks[b].path, line(a), line(b))
        })
    }
    /// `sudo bootfix …`, avec les mêmes disques : sans eux, les numéros désigneraient autre chose.
    pub fn command(&self, rest: &str) -> String {
        let mut c = vec!["sudo bootfix".to_string()];
        c.extend(self.picked.iter().cloned());
        c.push(rest.into());
        c.join(" ").trim_end().to_string()
    }
    pub fn by_partuuid(&self, id: &str) -> Option<usize> {
        (!id.is_empty()).then(|| self.vols.iter().position(|v| v.partuuid.eq_ignore_ascii_case(id)))?
    }
    pub fn by_uuid(&self, id: &str) -> Option<usize> {
        (!id.is_empty()).then(|| self.vols.iter().position(|v| v.uuid.eq_ignore_ascii_case(id)))?
    }

    /// Sur un disque de ce PC qu'on n'examine pas.
    pub fn is_elsewhere(&self, id: &str) -> bool {
        self.elsewhere.contains(&id.to_lowercase())
    }

    /// Volume désigné comme dans fstab ou `root=`. `Err` : désignation qu'on ne sait pas suivre.
    pub fn by_spec(&self, spec: &str) -> Result<Option<usize>, ()> {
        let spec = spec.trim_matches('"');
        let (k, v) = spec.split_once('=').unwrap_or(("", spec));
        let v = v.trim_matches('"');
        Ok(match k.to_uppercase().as_str() {
            "UUID" if self.by_uuid(v).is_none() && self.is_elsewhere(v) => return Err(()),
            "PARTUUID" if self.by_partuuid(v).is_none() && self.is_elsewhere(v) => return Err(()),
            "UUID" => self.by_uuid(v),
            "PARTUUID" => self.by_partuuid(v),
            "LABEL" => self.vols.iter().position(|x| x.label == v),
            "" if v.starts_with("/dev/disk/by-uuid/") => self.by_uuid(&v[18..]),
            "" if v.starts_with("/dev/mapper/") => self.vols.iter().position(|x| x.path == v),
            // /dev/sda1 change d'un démarrage à l'autre : on ne conclut rien
            _ => return Err(()),
        })
    }
}

/// Montages faits par nous : défaits à la fin, même après une erreur.
#[derive(Default)]
pub struct Mounts(Vec<PathBuf>, Option<PathBuf>);

impl Mounts {
    pub fn has(&self, p: &Path) -> bool {
        self.0.iter().any(|x| x == p)
    }
}

impl Drop for Mounts {
    fn drop(&mut self) {
        for p in self.0.iter().rev() {
            let _ = Command::new("umount").arg(p).output();
            let _ = std::fs::remove_dir(p);
        }
        if let Some(d) = &self.1 {
            let _ = std::fs::remove_dir(d);
        }
    }
}

/// Partition de Windows en écriture, le temps de `job`, puis remise en lecture seule.
/// Refuse dès qu'il y a un doute : cette partition n'est pas à réparer, un fichier n'en vaut pas le risque.
pub fn with_windows(v: &Vol, ours: &Mounts, job: impl FnOnce(&Vol) -> Result<(), String>) -> Result<(), String> {
    let root = v.root.clone().filter(|r| ours.has(r)).ok_or("partition déjà montée par ailleurs")?;
    if !v.fs.starts_with("ntfs") {
        return Err("partition illisible".into());
    }
    let p = File::open(&v.path).ok().and_then(|mut f| fsprobe::probe(&mut f, 0, 512).ok()).ok_or("état de la partition inconnu")?;
    if p.hibernated || v.hibernated {
        return Err("Windows en veille prolongée ou en démarrage rapide".into());
    }
    if p.dirty {
        return Err("Windows a marqué cette partition comme à vérifier".into());
    }
    let dir = root.display().to_string();
    crate::fix::run("umount", &[&dir])?;
    // ntfs-3g plutôt que ntfs3, plus éprouvé en écriture ; « norecover » : refuser un journal pas vidé
    let r = crate::fix::run("mount", &["-t", "ntfs-3g", "-o", "rw,norecover,nosuid,nodev,noexec", &v.path, &dir]).and_then(|_| {
        let r = job(v);
        crate::fix::run("umount", &[&dir]).and(r)
    });
    mount(&v.path, &root, "ntfs").and(r)
}

/// Partition EFI montée en écriture, le temps d'une réparation.
pub struct Writable {
    pub root: PathBuf,
    /// Montage qu'on a fait : démonté à la fin de toute façon.
    ours: bool,
    /// Déjà en écriture avant nous : à laisser ainsi.
    was_rw: bool,
}

impl Writable {
    pub fn open(v: &Vol, ours: bool) -> Result<Writable, String> {
        let root = v.root.clone().ok_or("partition EFI illisible")?;
        let r = root.display().to_string();
        let was_rw = std::fs::read_to_string("/proc/mounts").unwrap_or_default().lines().any(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            f.len() > 3 && f[1].replace("\\040", " ") == r && f[3].split(',').any(|o| o == "rw")
        });
        // un second montage d'un même disque partage son état : on passe celui-ci en écriture
        crate::fix::run("mount", &["-o", "remount,rw", &r]).map_err(|e| format!("impossible d'écrire sur {} : {e}", v.path))?;
        Ok(Writable { root, ours, was_rw })
    }
}

impl Drop for Writable {
    fn drop(&mut self) {
        let r = self.root.display().to_string();
        let _ = crate::fix::run("sync", &["-f", &r]);
        if !self.was_rw && crate::fix::run("mount", &["-o", "remount,ro", &r]).is_err() && !self.ours {
            eprintln!("attention : {r} est resté en écriture");
        }
    }
}

pub fn mount(dev: &str, dir: &Path, fs: &str) -> Result<(), String> {
    // « noload », « norecovery », « nologreplay » : même en lecture seule, Linux rejouerait le
    // journal, donc écrirait sur le disque.
    let tries: &[(&str, &str)] = match fs {
        "ext4" | "ext3" => &[("ext4", "ro,noload")],
        "ext2" => &[("ext4", "ro"), ("ext2", "ro")],
        "xfs" => &[("xfs", "ro,norecovery")],
        "btrfs" => &[("btrfs", "ro,subvolid=5,rescue=nologreplay")],
        "ntfs" => &[("ntfs3", "ro"), ("ntfs-3g", "ro"), ("ntfs", "ro")],
        "vfat" => &[("vfat", "ro")],
        "exfat" => &[("exfat", "ro")],
        "f2fs" => &[("f2fs", "ro,norecovery")],
        _ => return Err(String::new()),
    };
    let mut why = String::new();
    for (t, o) in tries {
        match Command::new("mount").args(["-t", t, "-o", &format!("{o},nosuid,nodev,noexec"), dev]).arg(dir).output() {
            Ok(r) if r.status.success() => return Ok(()),
            Ok(r) => why = String::from_utf8_lossy(&r.stderr).lines().next().unwrap_or("").to_string(),
            Err(e) => why = e.to_string(),
        }
    }
    Err(why)
}

impl Machine {
    /// Rend lisibles les volumes qui ne sont montés nulle part.
    pub fn open(&mut self) -> Mounts {
        let mut done = Mounts::default();
        let top = std::env::temp_dir().join(format!("bootfix-{}", std::process::id()));
        if std::fs::create_dir(&top).is_err() {
            self.notes.push(format!("impossible de créer {}", top.display()));
            return done;
        }
        done.1 = Some(top.clone());
        for v in self.vols.iter_mut().filter(|v| v.root.is_none()) {
            v.closed = match v.fs.as_str() {
                "bitlocker" => "chiffré par BitLocker".into(),
                "crypto_luks" => "chiffré (LUKS), pas ouvert".into(),
                "swap" | "" | "lvm2_member" | "linux_raid_member" => continue,
                fs => {
                    let dir = top.join(v.path.trim_start_matches("/dev/").replace('/', "_"));
                    let _ = std::fs::create_dir(&dir);
                    match mount(&v.path, &dir, fs) {
                        Ok(()) => {
                            v.root = Some(dir.clone());
                            done.0.push(dir);
                            continue;
                        }
                        Err(e) => {
                            let _ = std::fs::remove_dir(&dir);
                            if e.is_empty() { format!("système de fichiers {fs} non géré") } else { format!("impossible à ouvrir : {e}") }
                        }
                    }
                }
            };
        }
        done
    }

    /// La machine où tourne ce programme.
    pub fn here(only: &[String]) -> Result<Machine, String> {
        let o = Command::new("lsblk").args(LSBLK).output().map_err(|e| format!("lsblk : {e}"))?;
        if !o.status.success() {
            return Err(format!("lsblk : {}", String::from_utf8_lossy(&o.stderr).trim()));
        }
        let j = serde_json::from_slice(&o.stdout).map_err(|e| format!("lsblk : {e}"))?;
        let mut m = Machine::from_lsblk(&j, only);
        if let Some(d) = only.iter().find(|d| !m.disks.iter().any(|x| x.path == **d)) {
            return Err(format!("{d} : disque introuvable (attendu : un disque entier, comme /dev/sda)"));
        }
        crate::efi::nvram(&mut m, Path::new("/sys/firmware/efi/efivars"));
        Ok(m)
    }
}
