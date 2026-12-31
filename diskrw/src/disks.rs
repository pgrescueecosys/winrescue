//! Ce qui est branché, dans quel état, et comment en changer.
//!
//! La bascule elle-même est dans `hive::mount`, partagée avec hivedit, offdiag et regsnap.

use hive::mount::{self, Mode};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum State {
    Closed,
    ReadOnly(PathBuf),
    Writable(PathBuf),
    /// Sert au Linux qui tourne : on n'y touche pas.
    System(PathBuf),
    /// À déverrouiller d'abord.
    Locked(&'static str),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Part {
    pub dev: String,
    pub name: String,
    pub fs: String,
    pub size: u64,
    pub state: State,
    /// Petit verrou de la carte ou du lecteur : aucun logiciel n'y peut rien.
    pub locked_by_hardware: bool,
}

impl Part {
    pub fn ntfs(&self) -> bool {
        self.fs == "ntfs"
    }
    pub fn point(&self) -> Option<&Path> {
        match &self.state {
            State::ReadOnly(p) | State::Writable(p) => Some(p),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Disk {
    pub path: String,
    pub model: String,
    pub size: u64,
    pub usb: bool,
    pub parts: Vec<Part>,
}

pub fn list() -> Result<Vec<Disk>, String> {
    let o = Command::new("lsblk")
        .args(["-P", "-b", "-o", "NAME,PATH,TYPE,SIZE,FSTYPE,LABEL,MODEL,MOUNTPOINT,PKNAME,TRAN,RO,PARTTYPENAME"])
        .output()
        .map_err(|e| format!("lsblk : {e}"))?;
    if !o.status.success() {
        return Err(format!("lsblk : {}", String::from_utf8_lossy(&o.stderr).trim()));
    }
    let ntfs = mount::ntfs_mounts();
    let state = |dev: &str, point: &str| -> Option<(PathBuf, bool)> {
        // ntfs-3g a un numéro de périphérique à lui : lsblk peut ne pas le voir monté.
        let p = if point.is_empty() { ntfs.iter().find(|m| m.device == dev)?.point.clone() } else { point.into() };
        let ro = mount::of(&p).is_some_and(|m| m.ro);
        Some((p, ro))
    };
    Ok(parse(&String::from_utf8_lossy(&o.stdout), state))
}

fn parse(text: &str, state: impl Fn(&str, &str) -> Option<(PathBuf, bool)>) -> Vec<Disk> {
    let mut disks: Vec<Disk> = Vec::new();
    // Nom de chaque nœud → disque qui le porte, à travers partitions et déverrouillages.
    let mut owner: Vec<(String, usize)> = Vec::new();
    for l in text.lines() {
        let get = |k: &str| field(l, k).unwrap_or_default();
        let (name, kind, fs) = (get("NAME"), get("TYPE"), get("FSTYPE"));
        let point = get("MOUNTPOINT");
        let size = get("SIZE").parse().unwrap_or(0);
        let root = match owner.iter().find(|(n, _)| *n == get("PKNAME")) {
            Some(&(_, i)) => i,
            None => {
                // zram : mémoire ; squashfs : paquets snap et système du live.
                if !matches!(kind.as_str(), "disk" | "loop") || size == 0 || name.starts_with("zram") || fs == "squashfs" {
                    continue;
                }
                let model = get("MODEL").trim().to_string();
                let model = match (model.is_empty(), kind == "loop") {
                    (false, _) => model,
                    (_, true) => "Image disque".into(),
                    _ => "Disque".into(),
                };
                disks.push(Disk { path: get("PATH"), model, size, usb: get("TRAN") == "usb", parts: vec![] });
                disks.len() - 1
            }
        };
        owner.push((name, root));
        if fs.is_empty() || matches!(fs.as_str(), "swap" | "LVM2_member" | "linux_raid_member" | "squashfs") {
            continue;
        }
        let dev = get("PATH");
        let locked = match fs.as_str() {
            "BitLocker" => Some("BitLocker"),
            "crypto_LUKS" => Some("LUKS"),
            _ => None,
        };
        // Déjà déverrouillée : c'est la version en clair, listée juste après, qui compte.
        let opened = text.lines().any(|x| field(x, "TYPE").as_deref() == Some("crypt") && field(x, "PKNAME") == field(l, "NAME"));
        if locked.is_some() && opened {
            continue;
        }
        let state = match (locked, state(&dev, &point)) {
            (Some(k), _) => State::Locked(k),
            (_, None) => State::Closed,
            (_, Some((p, _))) if !user_place(&p) => State::System(p),
            (_, Some((p, true))) => State::ReadOnly(p),
            (_, Some((p, false))) => State::Writable(p),
        };
        let role = get("PARTTYPENAME").to_lowercase();
        let label = get("LABEL");
        let mut shown = if !label.is_empty() {
            label
        } else if role.contains("efi system") {
            "Démarrage (EFI)".into()
        } else if role.contains("recovery") {
            "Récupération Windows".into()
        } else {
            "Sans nom".into()
        };
        if kind == "crypt" {
            shown += " (déverrouillée)";
        }
        disks[root].parts.push(Part { dev, name: shown, fs, size, state, locked_by_hardware: get("RO") == "1" });
    }
    disks.retain(|d| !d.parts.is_empty());
    disks
}

/// Là où les gestionnaires de fichiers ouvrent les disques. Ailleurs, c'est le système.
fn user_place(p: &Path) -> bool {
    ["/media", "/run/media", "/mnt"].iter().any(|d| p.starts_with(d))
}

/// Lit CLE="valeur", où lsblk écrit les caractères spéciaux \xNN.
fn field(line: &str, key: &str) -> Option<String> {
    let start = format!(" {line}").find(&format!(" {key}=\""))? + key.len() + 2;
    let raw = line.get(start..)?;
    let raw = &raw[..raw.find('"')?];
    let mut out = Vec::new();
    let mut rest = raw.as_bytes();
    while let Some((&c, tail)) = rest.split_first() {
        let hex = tail.strip_prefix(b"x").and_then(|t| std::str::from_utf8(t.get(..2)?).ok());
        match hex.filter(|_| c == b'\\').and_then(|h| u8::from_str_radix(h, 16).ok()) {
            Some(v) => {
                out.push(v);
                rest = &tail[3..];
            }
            None => {
                out.push(c);
                rest = tail;
            }
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Ask {
    OpenRo,
    OpenRw,
    Ro,
    Rw,
    Force,
    Close,
}

#[derive(Debug)]
pub struct Failure {
    pub text: String,
    /// Disque « mal refermé » : l'écriture peut être forcée.
    pub can_force: bool,
}

pub fn act(p: &Part, ask: Ask) -> Result<(), Failure> {
    let point = p.point().map(Path::to_path_buf);
    let r = match (ask, &point) {
        (Ask::OpenRo, _) => udisks(&["mount", "-b", &p.dev, "-o", "ro"]),
        (Ask::OpenRw, _) if !p.ntfs() => udisks(&["mount", "-b", &p.dev, "-o", "rw"]),
        // Windows peut être en veille prolongée, et ça ne se voit qu'une fois ouvert :
        // lecture seule d'abord, puis bascule avec toutes ses vérifications.
        (Ask::OpenRw, _) => udisks(&["mount", "-b", &p.dev, "-o", "ro"]).and_then(|()| {
            let m = mount::ntfs_mounts().into_iter().find(|m| same_dev(&m.device, &p.dev));
            mount::remount(&m.ok_or("ouvert, mais introuvable ensuite : actualise")?.point, Mode::Rw)
        }),
        (Ask::Close, _) => udisks(&["unmount", "-b", &p.dev]),
        (Ask::Ro, Some(d)) => mount::remount(d, Mode::Ro),
        (Ask::Rw, Some(d)) => mount::remount(d, Mode::Rw),
        (Ask::Force, Some(d)) => mount::remount(d, Mode::Force),
        (_, None) => Err("ce disque vient d'être fermé".into()),
    };
    r.map_err(|e| {
        let refused = e.starts_with(mount::REFUSED);
        // Ce message parle de Windows : hors NTFS, seule la raison du système vaut.
        let mut text = match e.split_once("\n(") {
            Some((_, why)) if refused && !p.ntfs() => format!("Le système refuse l'écriture : {}", why.replacen(')', "", 1)),
            _ => e,
        };
        if text.contains("occupé")
            && let Some(who) = point.as_deref().map(users_of).filter(|w| !w.is_empty()) {
                text = format!("Disque utilisé par : {}. Ferme ce qui est ouvert dessus, puis réessaie.", who.into_iter().collect::<Vec<_>>().join(", "));
            }
        Failure { text, can_force: refused && p.ntfs() }
    })
}

fn same_dev(a: &str, b: &str) -> bool {
    a == b || matches!((std::fs::canonicalize(a), std::fs::canonicalize(b)), (Ok(x), Ok(y)) if x == y)
}

fn udisks(args: &[&str]) -> Result<(), String> {
    let o = Command::new("udisksctl").args(args).env("LC_ALL", "C").output().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => "il manque udisksctl : sudo apt install udisks2".to_string(),
        _ => format!("udisksctl : {e}"),
    })?;
    if o.status.success() {
        return Ok(());
    }
    let e = String::from_utf8_lossy(&o.stderr).trim().to_string();
    let low = e.to_lowercase();
    Err(if low.contains("busy") {
        "disque occupé : ferme les fenêtres et les terminaux ouverts dessus, puis réessaie".into()
    } else if low.contains("not authorized") || low.contains("dismissed") {
        "autorisation refusée".into()
    } else if low.contains("alreadymounted") || low.contains("notmounted") {
        "l'état du disque vient de changer : réessaie".into()
    } else {
        e
    })
}

/// Programmes qui tiennent le disque, parmi ceux que l'on a le droit de voir.
fn users_of(point: &Path) -> BTreeSet<String> {
    let me = std::process::id().to_string();
    let inside = |p: PathBuf| std::fs::read_link(p).is_ok_and(|t| t.starts_with(point));
    let mut who = BTreeSet::new();
    for e in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
        let pid = e.file_name().to_string_lossy().into_owned();
        if pid == me || !pid.bytes().all(|b| b.is_ascii_digit()) {
            continue;
        }
        let d = e.path();
        let files = std::fs::read_dir(d.join("fd")).into_iter().flatten().flatten().map(|f| f.path());
        if (inside(d.join("cwd")) || files.into_iter().any(inside))
            && let Ok(n) = std::fs::read_to_string(d.join("comm")) {
                who.insert(n.trim().to_string());
            }
    }
    who
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: &str = r#"NAME="zram0" PATH="/dev/zram0" TYPE="disk" SIZE="99" FSTYPE="swap" LABEL="" MODEL="" MOUNTPOINT="[SWAP]" PKNAME="" TRAN="" RO="0" PARTTYPENAME=""
NAME="loop3" PATH="/dev/loop3" TYPE="loop" SIZE="99" FSTYPE="squashfs" LABEL="" MODEL="" MOUNTPOINT="/snap/x/1" PKNAME="" TRAN="" RO="1" PARTTYPENAME=""
NAME="nvme0n1" PATH="/dev/nvme0n1" TYPE="disk" SIZE="1000" FSTYPE="" LABEL="" MODEL="WD\x20Blue" MOUNTPOINT="" PKNAME="" TRAN="nvme" RO="0" PARTTYPENAME=""
NAME="nvme0n1p1" PATH="/dev/nvme0n1p1" TYPE="part" SIZE="100" FSTYPE="vfat" LABEL="" MODEL="" MOUNTPOINT="/boot/efi" PKNAME="nvme0n1" TRAN="nvme" RO="0" PARTTYPENAME="EFI System"
NAME="nvme0n1p2" PATH="/dev/nvme0n1p2" TYPE="part" SIZE="16" FSTYPE="" LABEL="" MODEL="" MOUNTPOINT="" PKNAME="nvme0n1" TRAN="nvme" RO="0" PARTTYPENAME="Microsoft reserved"
NAME="nvme0n1p3" PATH="/dev/nvme0n1p3" TYPE="part" SIZE="500" FSTYPE="ntfs" LABEL="Syst\xc3\xa8me" MODEL="" MOUNTPOINT="/run/media/kubu/Syst\xc3\xa8me" PKNAME="nvme0n1" TRAN="nvme" RO="0" PARTTYPENAME="Microsoft basic data"
NAME="nvme0n1p4" PATH="/dev/nvme0n1p4" TYPE="part" SIZE="300" FSTYPE="ext4" LABEL="" MODEL="" MOUNTPOINT="/" PKNAME="nvme0n1" TRAN="nvme" RO="0" PARTTYPENAME="Linux filesystem"
NAME="sdb" PATH="/dev/sdb" TYPE="disk" SIZE="90" FSTYPE="" LABEL="" MODEL="Cl\xc3\xa9" MOUNTPOINT="" PKNAME="" TRAN="usb" RO="1" PARTTYPENAME=""
NAME="sdb1" PATH="/dev/sdb1" TYPE="part" SIZE="40" FSTYPE="BitLocker" LABEL="" MODEL="" MOUNTPOINT="" PKNAME="sdb" TRAN="" RO="1" PARTTYPENAME=""
NAME="bitlk-1" PATH="/dev/mapper/bitlk-1" TYPE="crypt" SIZE="40" FSTYPE="ntfs" LABEL="Doc" MODEL="" MOUNTPOINT="" PKNAME="sdb1" TRAN="" RO="1" PARTTYPENAME=""
NAME="sdb2" PATH="/dev/sdb2" TYPE="part" SIZE="50" FSTYPE="BitLocker" LABEL="" MODEL="" MOUNTPOINT="" PKNAME="sdb" TRAN="" RO="1" PARTTYPENAME=""
NAME="sdc" PATH="/dev/sdc" TYPE="disk" SIZE="0" FSTYPE="" LABEL="" MODEL="Lecteur" MOUNTPOINT="" PKNAME="" TRAN="usb" RO="0" PARTTYPENAME=""
"#;

    #[test]
    fn inventaire() {
        let v = parse(T, |_, p| (!p.is_empty()).then(|| (p.into(), p.contains("Syst"))));
        assert_eq!(v.iter().map(|d| d.model.as_str()).collect::<Vec<_>>(), ["WD Blue", "Clé"]);
        let p = &v[0].parts;
        assert_eq!(p.iter().map(|p| p.name.as_str()).collect::<Vec<_>>(), ["Démarrage (EFI)", "Système", "Sans nom"]);
        assert_eq!(p[0].state, State::System("/boot/efi".into()));
        assert_eq!(p[1].state, State::ReadOnly("/run/media/kubu/Système".into()));
        assert_eq!(p[2].state, State::System("/".into()));
        // BitLocker ouvert : seule la version en clair ; fermé : signalé.
        let q = &v[1].parts;
        assert_eq!((q[0].name.as_str(), &q[0].state), ("Doc (déverrouillée)", &State::Closed));
        assert_eq!(q[1].state, State::Locked("BitLocker"));
        assert!(q[0].locked_by_hardware && v[1].usb);
    }
}
