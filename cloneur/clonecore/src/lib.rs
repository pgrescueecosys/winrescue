//! `clonecore` — cœur *UI-agnostique, sans dépendance* du cloneur « resize-aware ».
//!
//! Le cœur ne touche à aucun disque. Il prend une description de la source
//! (`DiskLayout`, produite par la crate `ptable` à partir d'un disque ou d'une
//! image) et de la cible (`TargetDisk`), et renvoie soit un **plan** déclaratif
//! d'opérations (`Plan`), soit une liste de **refus** (`Refusal`) qui empêchent
//! toute écriture. L'`executor` (plus tard) déroulera le plan ; les décisions,
//! elles, sont ici — et se testent sur des images, sans jamais toucher un vrai
//! disque.
//!
//! Choix par défaut (contrairement à gparted/Clonezilla qui exposent la plomberie) :
//! - la **première partition ne bouge pas** (le blocklist de GRUB en BIOS casserait) ;
//! - seule la **fin du disque** est réaménagée ;
//! - une partition de **récupération** juste après C: est **déplacée en fin de disque**,
//!   et c'est **C:** qu'on agrandit — pas « la dernière partition » ;
//! - les **identifiants** (GUID/UUID/signature) sont **conservés** par défaut
//!   (la cible remplace la source) ;
//! - tout ce qui est douteux (hibernation, dirty, BitLocker, 4Kn, disque dynamique)
//!   **refuse ou avertit avant** la moindre écriture.

#![forbid(unsafe_code)]

mod layout;
mod plan;

pub use layout::{nature_windows, NatureWin, DiskLayout, FsKind, Partition, PartRole, TableKind, TargetDisk, VolumeFlags};
pub use plan::{plan, plan_avec, Choix, CopyMethod, Plan, PlannedPart, Refusal, Step, Warning};

/// Alignement par défaut des partitions : 1 MiB.
pub const ALIGN_BYTES: u64 = 1024 * 1024;

/// Marge de sécurité ajoutée à l'espace utilisé lors d'un rétrécissement de système
/// de fichiers (on ne colle jamais au plus juste).
pub const RESIZE_SLACK_BYTES: u64 = 256 * 1024 * 1024;

/// Réservé GPT en tête (MBR protecteur + en-tête + 32 secteurs de table) : 34 secteurs.
pub const GPT_FRONT_SECTORS: u64 = 34;
/// Réservé GPT en queue (32 secteurs de table + en-tête de secours) : 33 secteurs.
pub const GPT_BACK_SECTORS: u64 = 33;

/// Arrondi supérieur de `lba` au multiple de `align` (en secteurs).
pub(crate) fn align_up(lba: u64, align: u64) -> u64 {
    if align == 0 {
        return lba;
    }
    lba.div_ceil(align) * align
}

/// Arrondi inférieur de `lba` au multiple de `align` (en secteurs).
pub(crate) fn align_down(lba: u64, align: u64) -> u64 {
    if align == 0 {
        return lba;
    }
    (lba / align) * align
}
