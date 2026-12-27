//! De quel disque physique vient un dossier ?
//!
//! Deux clones ont le même nom de PC, le même identifiant de volume et les mêmes partitions :
//! seul le numéro de série du disque (réel ou virtuel) les distingue. On le lit dans
//! `/dev/disk/by-id`, sans droits particuliers. Inconnu (`None`) pour un dossier partagé, une
//! copie des ruches, un volume déverrouillé par dislocker, ou hors de Linux.

use std::path::Path;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiskId {
    /// « VBOX_HARDDISK_VB1c2d3e4f-5a6b7c8d » : modèle puis numéro de série.
    pub name: String,
}

impl DiskId {
    /// Numéro de série seul.
    pub fn serial(&self) -> &str {
        self.name.rsplit('_').next().unwrap_or(&self.name)
    }

    /// Lisible, entier.
    pub fn label(&self) -> String {
        self.name.replace('_', " ")
    }

    /// Modèle et fin du numéro de série : de quoi distinguer deux disques dans un rapport
    /// publié, sans donner le numéro.
    pub fn masked(&self) -> String {
        let s = self.serial();
        let tail: String = s.chars().skip(s.chars().count().saturating_sub(4)).collect();
        match self.name.rsplit_once('_') {
            Some((model, _)) => format!("{}, série …{tail}", model.replace('_', " ")),
            None => format!("série …{tail}"),
        }
    }
}

/// Disque qui porte ce dossier.
pub fn of(p: &Path) -> Option<DiskId> {
    let mounts = std::fs::read_to_string("/proc/self/mountinfo").ok()?;
    find(&p.canonicalize().ok()?, &mounts, Path::new("/sys"), Path::new("/dev/disk/by-id"))
}

fn find(p: &Path, mounts: &str, sys: &Path, by_id: &Path) -> Option<DiskId> {
    let m = crate::mount::find(p, mounts)?;
    // /sys/dev/block/8:3 → …/block/sdb/sdb3 ; sinon par le nom (/dev/sdb3)
    let block = sys
        .join("dev/block")
        .join(&m.number)
        .canonicalize()
        .or_else(|_| sys.join("class/block").join(m.device.strip_prefix("/dev/").unwrap_or("?")).canonicalize())
        .ok()?;
    let disk = if block.join("partition").exists() { block.parent()?.to_path_buf() } else { block };
    let disk = disk.file_name()?.to_str()?.to_string();

    let mut names: Vec<String> = std::fs::read_dir(by_id)
        .ok()?
        .flatten()
        .filter(|e| std::fs::read_link(e.path()).is_ok_and(|t| t.file_name().is_some_and(|n| n == disk.as_str())))
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    // les noms « modèle_série » d'abord ; wwn-/nvme-eui. ne donnent qu'un numéro nu
    let rank = |n: &str| match n {
        _ if n.starts_with("nvme-eui.") || n.starts_with("nvme-nvme.") => 8,
        _ if n.starts_with("ata-") || n.starts_with("nvme-") || n.starts_with("mmc-") || n.starts_with("virtio-") => 0,
        _ if n.starts_with("usb-") => 1,
        _ if n.starts_with("scsi-") => 2,
        _ => 9,
    };
    names.sort_by(|a, b| rank(a).cmp(&rank(b)).then(a.len().cmp(&b.len())).then(a.cmp(b)));
    let n = names.first()?;
    let n = n.split_once('-').map_or(n.as_str(), |(_, r)| r);
    let n = n.strip_suffix("-0:0").unwrap_or(n); // numéro d'unité ajouté aux disques USB
    Some(DiskId { name: n.to_string() })
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn deux_clones() {
        let d = std::env::temp_dir().join(format!("hive-diskid-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (sys, by) = (d.join("sys"), d.join("by-id"));
        for (dev, name) in [("sdb", "8:19"), ("sdc", "8:35")] {
            let part = sys.join(format!("devices/{dev}/{dev}3"));
            std::fs::create_dir_all(&part).unwrap();
            std::fs::write(part.join("partition"), "3").unwrap();
            std::fs::create_dir_all(sys.join("dev/block")).unwrap();
            symlink(&part, sys.join("dev/block").join(name)).unwrap();
        }
        std::fs::create_dir_all(sys.join("class/block")).unwrap();
        symlink(sys.join("devices/sdc/sdc3"), sys.join("class/block/sdc3")).unwrap();
        std::fs::create_dir_all(&by).unwrap();
        for (l, t) in [
            ("wwn-0x5000", "sdb"),
            ("ata-VBOX_HARDDISK_VB11111111-aaaaaaaa", "sdb"),
            ("ata-VBOX_HARDDISK_VB11111111-aaaaaaaa-part3", "sdb3"),
            ("usb-SanDisk_Ultra_4C530001-0:0", "sdc"),
        ] {
            symlink(format!("../../{t}"), by.join(l)).unwrap();
        }
        // racine, clone 1, clone 2 (ntfs-3g : numéro de périphérique anonyme), dossier partagé
        let m = "1 0 8:1 / / rw - ext4 /dev/sda1 rw\n\
                 2 1 8:19 / /media/lubu/8A8C rw - ntfs3 /dev/sdb3 rw\n\
                 3 1 0:50 / /media/lubu/Disque\\040C rw - fuseblk /dev/sdc3 rw\n\
                 4 1 0:60 / /home/lubu/rescuekey rw - vboxsf rescuekey rw\n";
        let f = |p: &str| find(Path::new(p), m, &sys, &by);
        let a = f("/media/lubu/8A8C/Windows/System32/config").unwrap();
        assert_eq!(a.serial(), "VB11111111-aaaaaaaa");
        assert_eq!(a.label(), "VBOX HARDDISK VB11111111-aaaaaaaa");
        assert_eq!(a.masked(), "VBOX HARDDISK, série …aaaa");
        let b = f("/media/lubu/Disque C/Windows").unwrap();
        assert_eq!(b.serial(), "4C530001");
        assert_ne!(a, b);
        assert_eq!(f("/home/lubu/rescuekey/sam/brut"), None);
        assert_eq!(f("/home/lubu"), None); // /dev/sda1 sans nom connu
        let _ = std::fs::remove_dir_all(d);
    }
}
