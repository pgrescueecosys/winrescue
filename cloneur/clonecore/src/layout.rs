//! Description géométrique d'un disque et de ses partitions, indépendante du
//! format de table. `ptable` remplit ces structures ; `plan` les consomme.

/// Type de table de partitions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TableKind {
    Gpt,
    Mbr,
}

/// Système de fichiers d'une partition (ce qu'on sait faire, ou pas, dessus).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FsKind {
    #[default]
    Unknown,
    Ntfs,
    ExFat,
    Fat,
    Ext4,
    LinuxSwap,
    /// Partition système EFI (FAT, mais rôle à part).
    Esp,
    /// Microsoft Reserved (MSR) — pas de système de fichiers.
    Msr,
}

impl FsKind {
    /// Peut-on redimensionner ce FS avec les outils embarqués (ntfsresize / resize2fs) ?
    pub fn is_resizable(&self) -> bool {
        matches!(self, FsKind::Ntfs | FsKind::Ext4)
    }
}

/// Rôle de la partition dans l'agencement Windows (sert à décider quoi agrandir).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PartRole {
    /// Partition système EFI.
    Esp,
    /// Microsoft Reserved.
    Msr,
    /// La grande partition de données Windows (C:), celle qu'on agrandit/rétrécit.
    WinData,
    /// Partition de récupération Windows (WinRE), déplacée en fin de disque.
    WinRecovery,
    /// Donnée Linux ou autre.
    Data,
    /// Swap Linux.
    Swap,
    Unknown,
}

/// Indices d'état d'un volume, repérés avant toute écriture (par `winvol`/`fsprobe`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VolumeFlags {
    /// NTFS marqué « sale » (flag dirty) : chkdsk/ntfsfix requis avant resize.
    pub dirty: bool,
    /// NTFS en hibernation (démarrage rapide) : resize interdit, arrêt complet requis.
    pub hibernated: bool,
    /// Volume BitLocker encore verrouillé : copie brute seulement, pas de resize.
    pub bitlocker: bool,
    /// Dossier `Windows` à la racine : le C: de l'installation.
    pub windows: bool,
    /// Volume BitLocker ouvert avec sa clé : lu (et copié) en clair, donc
    /// redimensionnable comme un NTFS ordinaire. `bitlocker` vaut alors `false`.
    pub dechiffre: bool,
}

/// Une partition de la source.
#[derive(Debug, Clone)]
pub struct Partition {
    /// Index 1-based dans la table.
    pub index: u32,
    /// Premier secteur (LBA).
    pub start_lba: u64,
    /// Taille en secteurs.
    pub sectors: u64,
    pub fs: FsKind,
    pub role: PartRole,
    /// Octets réellement utilisés (via bitmap), si connu — base du rétrécissement.
    pub used_bytes: Option<u64>,
    pub flags: VolumeFlags,
}

impl Partition {
    /// Fin exclusive (premier secteur après la partition).
    pub fn end_lba(&self) -> u64 {
        self.start_lba + self.sectors
    }
}

/// La source complète telle que lue par `ptable`.
#[derive(Debug, Clone)]
pub struct DiskLayout {
    /// Taille d'un secteur logique en octets (512 ou 4096).
    pub sector_size: u32,
    /// Nombre total de secteurs du disque source.
    pub total_sectors: u64,
    pub table: TableKind,
    /// Partitions, dans l'ordre de la table (pas forcément trié par LBA).
    pub partitions: Vec<Partition>,
}

/// Le disque cible : seules sa taille de secteur et sa capacité comptent pour le plan.
#[derive(Debug, Clone, Copy)]
pub struct TargetDisk {
    pub sector_size: u32,
    pub total_sectors: u64,
}

/// Ce qu'est une partition « données Windows » (type 0x07 / basic data).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NatureWin {
    /// Le C: de l'installation (dossier `Windows` à la racine, sinon la plus grande).
    C,
    /// « Réservé au système » des installations MBR (petite, avant C:).
    Reservee,
    /// Un autre volume (D:, données).
    Donnees,
}

/// Nature de chaque partition Windows : (index, nature). Le type seul ne dit pas
/// lequel est C: (C:, D: et la réservée ont le même), d'où ce classement.
pub fn nature_windows(l: &DiskLayout) -> Vec<(u32, NatureWin)> {
    let win: Vec<&Partition> = l.partitions.iter().filter(|p| p.role == PartRole::WinData).collect();
    let c = win.iter().find(|p| p.flags.windows).or_else(|| win.iter().max_by_key(|p| p.sectors)).map(|p| p.index);
    let c_start = win.iter().find(|p| Some(p.index) == c).map(|p| p.start_lba).unwrap_or(0);
    let gio = (1u64 << 30) / l.sector_size.max(1) as u64;
    win.iter()
        .map(|p| {
            let n = if Some(p.index) == c {
                NatureWin::C
            } else if l.table == TableKind::Mbr && p.sectors < gio && p.start_lba < c_start {
                NatureWin::Reservee
            } else {
                NatureWin::Donnees
            };
            (p.index, n)
        })
        .collect()
}
