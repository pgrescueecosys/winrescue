//! Protocole entre l'interface (utilisateur) et `cloneur server` (root, via pkexec) :
//! une requête ou un message JSON par ligne, sur stdin / stdout.
//!
//! C'est le serveur qui décide : il relit les disques, recalcule le plan et refait
//! TOUS les garde-fous (cible ≠ source, non montée, jeton de confirmation) — il ne
//! fait jamais confiance à ce que l'interface lui envoie.

use serde::{Deserialize, Serialize};

use crate::Event;
use clonecore::{DiskLayout, PartRole};

pub const VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    ListDisks,
    Plan {
        source: String,
        target: String,
        #[serde(default)]
        choix: ChoixVue,
    },
    Run {
        source: String,
        target: String,
        options: RunOptions,
        confirm: String,
        /// Les mêmes choix que pour le plan affiché : le serveur le recalcule.
        #[serde(default)]
        choix: ChoixVue,
    },
    /// Ouvre une partition BitLocker de la source. Clé (récupération ou mot de passe),
    /// ou fichier (.BEK, .txt de Windows), ou rien : clé en clair sur le disque.
    Unlock {
        source: String,
        part: u32,
        #[serde(default)]
        cle: Option<crate::bitlocker::Secret>,
        #[serde(default)]
        fichier: Option<String>,
    },
    /// Referme : la partition sera de nouveau copiée chiffrée, telle quelle.
    Lock { source: String, part: u32 },
    Cancel,
    Quit,
}

/// Choix manuels du plan (voir `clonecore::Choix`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ChoixVue {
    /// Partition (index de la source) à redimensionner ; `None` = automatique.
    pub redim: Option<u32>,
    /// Taille voulue en octets ; `None` = toute la place.
    pub taille: Option<u64>,
    /// Cible = image à créer (n'existe pas encore) : sa taille en octets.
    pub image_octets: Option<u64>,
}

impl ChoixVue {
    pub fn vers(&self, ss: u64) -> clonecore::Choix {
        clonecore::Choix { redim: self.redim, taille: self.taille.map(|b| b.div_ceil(ss)) }
    }

    /// Les choix de redimensionnement seuls (sans la cible à créer).
    pub fn sans_image(&self) -> bool {
        self.redim.is_none() && self.taille.is_none()
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct RunOptions {
    pub dry_run: bool,
    /// "auto", "dm" ou "fichier".
    pub overlay: String,
    pub delai_lecture: Option<u32>,
    pub pause_erreur: Option<u32>,
    pub reprendre: bool,
    /// Dossier choisi pour les cartes de reprise et le journal (sinon : automatique).
    #[serde(default)]
    pub travail: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ServerMsg {
    Ready { version: u32 },
    Disks { disks: Vec<Disk> },
    Plan { plan: PlanView },
    Event { event: Event },
    Finished { ok: bool, dry_run: bool, error: Option<String>, notes: Vec<String>, bad_bytes: u64, workdir: String },
    /// Réponse à `Unlock` / `Lock`.
    Unlocked { part: u32, error: Option<String> },
    Error { message: String },
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Smart {
    pub passed: Option<bool>,
    pub reallocated: Option<u64>,
    pub pending: Option<u64>,
    pub uncorrectable: Option<u64>,
    pub temperature: Option<i64>,
}

impl Smart {
    /// Disque abîmé selon SMART (verdict négatif ou secteurs réalloués / en attente).
    pub fn worrying(&self) -> bool {
        self.passed == Some(false)
            || [self.reallocated, self.pending, self.uncorrectable].iter().any(|v| v.is_some_and(|n| n > 0))
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct Disk {
    pub path: String,
    pub name: String,
    pub model: Option<String>,
    pub serial: Option<String>,
    pub size: u64,
    pub logical_sector: u32,
    /// "sata", "nvme", "usb", "loop"…
    pub transport: Option<String>,
    pub removable: bool,
    pub readonly: bool,
    /// Porte le système en cours (/, /boot, swap…) : jamais une cible.
    pub system: bool,
    /// Le média du live (la clé de démarrage) : jamais une cible.
    pub live_media: bool,
    pub mounted: Vec<String>,
    pub layout: Option<LayoutView>,
    pub layout_error: Option<String>,
    pub smart: Option<Smart>,
    /// Ce qu'il faudra taper pour confirmer l'effacement de ce disque.
    pub confirm_token: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct LayoutView {
    pub table: String,
    pub sector_size: u32,
    pub total_sectors: u64,
    pub partitions: Vec<PartView>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PartView {
    pub index: u32,
    pub start: u64,
    pub sectors: u64,
    /// Code stable pour les couleurs : "esp", "msr", "windows", "recuperation",
    /// "donnees", "swap", "inconnu".
    pub role: String,
    pub role_label: String,
    pub fs: String,
    pub used_bytes: Option<u64>,
    pub bitlocker: bool,
    pub hibernated: bool,
    pub dirty: bool,
    /// Volume BitLocker ouvert avec sa clé (copié en clair).
    #[serde(default)]
    pub dechiffree: bool,
    /// Volume verrouillé : protections et pistes pour retrouver la clé.
    #[serde(default)]
    pub cle: Option<crate::bitlocker::InfosVue>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct PlanView {
    pub source_path: String,
    pub target_path: String,
    pub source: LayoutView,
    pub target_sectors: u64,
    /// Partitions telles qu'elles seront sur la cible (vide si refus).
    pub target: Vec<PartView>,
    pub warnings: Vec<String>,
    /// Non vide = clonage refusé.
    pub refusals: Vec<String>,
    pub steps: Vec<String>,
    /// Étapes pas encore exécutables pour de vrai (dry-run seulement).
    pub unsupported: Vec<String>,
    pub confirm_token: String,
}

pub fn role_code(r: PartRole) -> &'static str {
    match r {
        PartRole::Esp => "esp",
        PartRole::Msr => "msr",
        PartRole::WinData => "windows",
        PartRole::WinRecovery => "recuperation",
        PartRole::Data => "donnees",
        PartRole::Swap => "swap",
        PartRole::Unknown => "inconnu",
    }
}

pub fn part_view(p: &clonecore::Partition) -> PartView {
    PartView {
        index: p.index,
        start: p.start_lba,
        sectors: p.sectors,
        role: role_code(p.role).into(),
        role_label: crate::texte::role_fr(p.role).trim().into(),
        fs: crate::texte::fs_fr(p.fs).trim().into(),
        used_bytes: p.used_bytes,
        bitlocker: p.flags.bitlocker,
        hibernated: p.flags.hibernated,
        dirty: p.flags.dirty,
        dechiffree: p.flags.dechiffre,
        cle: None,
    }
}

pub fn layout_view(l: &DiskLayout) -> LayoutView {
    let mut partitions: Vec<PartView> = l.partitions.iter().map(part_view).collect();
    marquer_reservees(&mut partitions, l);
    LayoutView {
        table: format!("{:?}", l.table).to_uppercase(),
        sector_size: l.sector_size,
        total_sectors: l.total_sectors,
        partitions,
    }
}

/// Une seule partition Windows est C: ; les autres sont la « Réservé au système »
/// des installations MBR (code "reserve") ou des volumes de données ("donnees").
/// `src` : la disposition de la SOURCE (les index sont ceux de la source).
pub fn marquer_reservees(parts: &mut [PartView], src: &DiskLayout) {
    for (index, n) in clonecore::nature_windows(src) {
        let Some(p) = parts.iter_mut().find(|p| p.index == index) else { continue };
        match n {
            clonecore::NatureWin::C => {}
            clonecore::NatureWin::Reservee => {
                p.role = "reserve".into();
                p.role_label = "Réservé au système".into();
            }
            clonecore::NatureWin::Donnees => {
                p.role = "donnees".into();
                p.role_label = "Données NTFS".into();
            }
        }
    }
}

/// Partition planifiée, avec l'espace utilisé de sa source (pour l'affichage).
pub fn planned_view(pp: &clonecore::PlannedPart, src: &DiskLayout) -> PartView {
    let sp = src.partitions.iter().find(|p| p.index == pp.src_index);
    PartView {
        index: pp.src_index,
        start: pp.start_lba,
        sectors: pp.sectors,
        role: role_code(pp.role).into(),
        role_label: crate::texte::role_fr(pp.role).trim().into(),
        fs: crate::texte::fs_fr(pp.fs).trim().into(),
        used_bytes: sp.and_then(|p| p.used_bytes),
        bitlocker: sp.is_some_and(|p| p.flags.bitlocker),
        hibernated: sp.is_some_and(|p| p.flags.hibernated),
        dirty: sp.is_some_and(|p| p.flags.dirty),
        dechiffree: sp.is_some_and(|p| p.flags.dechiffre),
        cle: None,
    }
}




#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aller_retour_json() {
        let r = Request::Run { source: "/dev/sda".into(), target: "/dev/sdb".into(),
                               options: RunOptions { dry_run: true, overlay: "auto".into(), ..Default::default() }, confirm: "1A2B".into(),
                               choix: ChoixVue { redim: Some(4), taille: Some(60 << 30), ..Default::default() } };
        let j = serde_json::to_string(&r).unwrap();
        assert!(j.starts_with(r#"{"type":"run""#));
        let back: Request = serde_json::from_str(&j).unwrap();
        assert!(matches!(back, Request::Run { confirm, choix, .. } if confirm == "1A2B" && choix.redim == Some(4)));
        // Une interface plus ancienne, sans « choix » : plan automatique.
        let ancien: Request = serde_json::from_str(r#"{"type":"plan","source":"/dev/sda","target":"/dev/sdb"}"#).unwrap();
        assert!(matches!(ancien, Request::Plan { choix, .. } if choix == ChoixVue::default()));
        let m = ServerMsg::Event { event: Event::Progress { part: 3, done: 10, total: 20 } };
        let j = serde_json::to_string(&m).unwrap();
        let back: ServerMsg = serde_json::from_str(&j).unwrap();
        assert!(matches!(back, ServerMsg::Event { event: Event::Progress { part: 3, .. } }));
    }
}
