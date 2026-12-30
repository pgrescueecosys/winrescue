//! Le planificateur : fonction **pure** `plan(source, cible) -> Plan | Refus`.

use crate::layout::*;
use crate::{align_down, align_up, ALIGN_BYTES, GPT_BACK_SECTORS, GPT_FRONT_SECTORS, RESIZE_SLACK_BYTES};

/// Ce qui interdit toute écriture. Tant qu'il y a un refus, aucun plan n'est produit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    /// Tailles de secteur logiques différentes (ex. 512e → 4Kn) : adresses LBA et
    /// secteur de boot NTFS incompatibles.
    SectorSizeMismatch { src: u32, tgt: u32 },
    /// Même en rétrécissant au maximum, les données n'entrent pas dans la cible.
    TargetTooSmall { need_sectors: u64, have_sectors: u64 },
    /// Partition en hibernation : redimensionnement = corruption garantie.
    HibernatedResize { index: u32 },
    /// Partition « dirty » : nettoyage (ntfsfix/chkdsk) requis avant resize.
    DirtyResize { index: u32 },
    /// La partition de données ne peut pas rétrécir assez (trop d'espace utilisé).
    CannotShrink { index: u32, used_bytes: u64, max_sectors: u64 },
    /// Agencement non géré en V1 (disque dynamique, LVM, etc.).
    Unsupported(&'static str),
    /// Choix manuel impossible (partition inconnue, taille hors limites…).
    ChoixImpossible(String),
}

/// Choix manuels. Par défaut (tout à `None`) : le plan automatique.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Choix {
    /// Partition (index de la source) qui prend ou rend la place ; `None` = C:,
    /// sinon la dernière partition de données.
    pub redim: Option<u32>,
    /// Taille voulue pour elle, en secteurs ; `None` = toute la place disponible.
    /// Plus petite que la place : les partitions suivantes la suivent, et l'espace
    /// restant reste libre en fin de disque.
    pub taille: Option<u64>,
}

/// Avertissement : n'empêche pas le plan, mais doit être montré avant d'agir.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Warning {
    /// Volume sale copié tel quel (pas de resize demandé dessus).
    DirtyVolume { index: u32 },
    /// Volume en hibernation copié tel quel.
    Hibernated { index: u32 },
    /// BitLocker : copie brute ; la clé de récupération sera demandée au 1er démarrage.
    BitLocker { index: u32 },
    /// BitLocker sur la partition à agrandir : taille gardée, la place en plus reste libre.
    BitLockerTailleGardee { index: u32 },
    /// BitLocker ouvert avec sa clé : la copie sera en clair, non chiffrée.
    BitLockerDechiffre { index: u32 },
    /// Partition réalignée (ex. secteur 63 hérité de XP → 1 MiB).
    Realigned { index: u32, old_start: u64, new_start: u64 },
    /// Cible MBR de plus de 2 Tio : l'espace au-delà de 2 Tio restera inutilisable
    /// (pas de conversion GPT automatique : ça ferait passer le boot de BIOS à UEFI).
    MbrOver2TiB,
    /// Identifiants (GUID/UUID/signature) conservés : ne pas rebrancher la source sur
    /// la même machine (collision de signature → Windows met un disque hors ligne).
    IdentifiersKept,
    /// La partition de récupération a été déplacée en fin de disque.
    RecoveryMovedToEnd { index: u32 },
}

/// Méthode de copie d'une partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyMethod {
    /// Copie intégrale secteur à secteur (FS inconnu ou bitmap indisponible).
    Full,
    /// Copie des seuls blocs utilisés (bitmap NTFS) : plus rapide, ménage le disque.
    UsedBlocksOnly,
}

/// Une étape du plan, déclarative. L'executor l'interprétera ; ici tout est inerte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// Vérification préalable à présenter (SMART, montage, etc.).
    Precheck(&'static str),
    /// Effacer la table de la cible (zap GPT primaire + secours).
    ZapTarget,
    /// Écrire la nouvelle table de partitions sur la cible.
    WritePartitionTable { kind: TableKind, parts: Vec<PlannedPart> },
    /// MBR : copier la zone de démarrage (code de boot + espace avant la 1re
    /// partition, où GRUB loge son core.img en BIOS) avant d'écrire la table.
    CopyBootArea { sectors: u64 },
    /// Rétrécir le FS **sans écrire sur la source** : sur une copie-sur-écriture
    /// (overlay device-mapper) du disque source. La copie lit ensuite l'overlay.
    ShrinkOnSourceOverlay { src_index: u32, fs: FsKind, new_sectors: u64 },
    /// Copier une partition de la source (ou de son overlay rétréci) vers la cible.
    CopyPartition {
        src_index: u32,
        src_start: u64,
        tgt_start: u64,
        sectors: u64,
        method: CopyMethod,
        /// Lire depuis l'overlay rétréci plutôt que depuis la source brute.
        from_overlay: bool,
    },
    /// Agrandir le FS sur la cible après copie (ntfsresize / resize2fs).
    /// (Le rétrécissement, lui, se fait AVANT la copie : `ShrinkOnSourceOverlay`.)
    ResizeFs { tgt_index: u32, fs: FsKind, new_sectors: u64, grow: bool },
    /// Recaler le champ « hidden sectors » du secteur de boot NTFS (si le début a bougé).
    FixNtfsHiddenSectors { tgt_index: u32, new_start: u64 },
    /// Recaler le magasin BCD (ruche de registre) si la position d'une partition a changé
    /// sur un disque MBR (les éléments de périphérique y stockent l'offset).
    FixBcdOffsets,
    /// Écrire l'en-tête GPT de secours à la nouvelle fin de disque.
    WriteGptBackup { last_usable_lba: u64 },
    /// TRIM complet de la cible SSD avant écriture.
    TrimTarget,
    /// Relecture de vérification à la fin.
    Verify,
}

/// Partition telle qu'elle sera écrite sur la cible.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedPart {
    pub src_index: u32,
    pub start_lba: u64,
    pub sectors: u64,
    pub fs: FsKind,
    pub role: PartRole,
}

/// Le plan complet : des avertissements et une suite d'étapes ordonnées.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    pub warnings: Vec<Warning>,
    pub steps: Vec<Step>,
}

/// Agrandir ou rétrécir : décision prise à partir du delta de capacité.
fn min_sectors_for(p: &Partition, ss: u64) -> u64 {
    if p.fs.is_resizable() {
        if let Some(used) = p.used_bytes {
            let need = used + RESIZE_SLACK_BYTES;
            // Jamais plus que sa taille actuelle : une partition presque pleine se copie
            // très bien telle quelle, la marge ne sert qu'à rétrécir.
            return align_up(need.div_ceil(ss), ALIGN_BYTES / ss).min(p.sectors);
        }
    }
    // FS non redimensionnable, ou espace utilisé inconnu : on ne rétrécit pas.
    p.sectors
}

/// Planifie le clonage de `src` vers `tgt`. Renvoie le plan, ou la liste des refus.
pub fn plan(src: &DiskLayout, tgt: &TargetDisk) -> Result<Plan, Vec<Refusal>> {
    plan_avec(src, tgt, &Choix::default())
}

/// Comme [`plan`], avec des choix manuels (vérifiés comme le reste : un choix
/// impossible donne un refus, jamais un plan dangereux).
pub fn plan_avec(src: &DiskLayout, tgt: &TargetDisk, choix: &Choix) -> Result<Plan, Vec<Refusal>> {
    let mut refusals = Vec::new();
    let mut warnings = Vec::new();

    // --- Refus structurels ---
    if src.sector_size != tgt.sector_size {
        refusals.push(Refusal::SectorSizeMismatch { src: src.sector_size, tgt: tgt.sector_size });
        // Taille de secteur incompatible : rien d'autre n'a de sens.
        return Err(refusals);
    }
    let ss = src.sector_size as u64;
    let align = (ALIGN_BYTES / ss).max(1);

    // Partitions triées par position (on raisonne sur l'agencement physique).
    let mut parts: Vec<Partition> = src.partitions.clone();
    parts.sort_by_key(|p| p.start_lba);
    if parts.is_empty() {
        refusals.push(Refusal::Unsupported("aucune partition détectée sur la source"));
        return Err(refusals);
    }

    // --- Drapeaux par partition ---
    for p in &parts {
        if p.flags.bitlocker {
            warnings.push(Warning::BitLocker { index: p.index });
        }
        if p.flags.dechiffre {
            warnings.push(Warning::BitLockerDechiffre { index: p.index });
        }
    }

    // --- Cible : fenêtre utilisable ---
    let (front, back) = match src.table {
        TableKind::Gpt => (GPT_FRONT_SECTORS, GPT_BACK_SECTORS),
        TableKind::Mbr => (align, 0), // on aligne quand même la 1re partition
    };
    let first_usable = align_up(front, align);
    // Dernier secteur utilisable : seuls les DÉBUTS de partition sont alignés, la
    // dernière partition peut aller jusqu'au bout (comme Windows et sgdisk le font).
    // L'aligner aussi ferait « rétrécir » un clone vers un disque de même taille.
    let last_usable = tgt.total_sectors.saturating_sub(back).saturating_sub(1);

    if src.table == TableKind::Mbr && tgt.total_sectors * ss > 2 * 1024u64.pow(4) {
        warnings.push(Warning::MbrOver2TiB);
    }

    // --- Cible du redimensionnement : la partition WinData, sinon la dernière donnée ---
    // La plus grande des partitions Windows : en MBR, la petite NTFS de 350-500 Mio
    // du début est « Réservé au système » (boot), pas C:.
    let grow_idx = parts
        .iter()
        .position(|p| p.flags.windows)
        .or_else(|| {
            parts
                .iter()
                .enumerate()
                .filter(|(_, p)| p.role == PartRole::WinData)
                .max_by_key(|(_, p)| p.sectors)
                .map(|(i, _)| i)
        })
        .or_else(|| {
            parts
                .iter()
                .enumerate()
                .filter(|(_, p)| matches!(p.role, PartRole::Data | PartRole::WinData))
                .map(|(i, _)| i)
                .last()
        });

    let auto_idx = grow_idx;
    let choisi = match choix.redim {
        Some(n) => match parts.iter().position(|p| p.index == n) {
            Some(i) if matches!(parts[i].role, PartRole::Esp | PartRole::Msr) => {
                refusals.push(Refusal::ChoixImpossible(format!("partition #{n} : ESP et MSR ne se redimensionnent pas")));
                return Err(refusals);
            }
            Some(i) => Some(i),
            None => {
                refusals.push(Refusal::ChoixImpossible(format!("pas de partition #{n} sur la source")));
                return Err(refusals);
            }
        },
        None => auto_idx,
    };
    // Taille imposée à une AUTRE partition que celle qui prend la place d'habitude :
    // celle-ci garde le rôle de « prendre le reste », l'autre prend sa taille fixe.
    let fixe: Option<(usize, u64)> = match (choisi, choix.taille, auto_idx) {
        (Some(c), Some(t), Some(a)) if c != a => Some((c, t)),
        _ => None,
    };
    let grow_idx = if fixe.is_some() { auto_idx } else { choisi };
    let grow_idx = match grow_idx {
        Some(i) => i,
        None => {
            refusals.push(Refusal::Unsupported(
                "aucune partition de données à redimensionner (agencement non géré en V1)",
            ));
            return Err(refusals);
        }
    };

    // Partition à taille fixe : arrondie à l'alignement, contrôlée comme g.
    let fixe: Option<(usize, u64)> = match fixe {
        None => None,
        Some((i, t)) => {
            let f = &parts[i];
            let t = if t == f.sectors { t } else { align_up(t, align) };
            if t < min_sectors_for(f, ss) {
                if f.fs.is_resizable() && f.used_bytes.is_some() {
                    refusals.push(Refusal::CannotShrink { index: f.index, used_bytes: f.used_bytes.unwrap(), max_sectors: t });
                } else {
                    refusals.push(Refusal::ChoixImpossible(format!(
                        "partition #{} : système de fichiers non réductible ici (ou espace utilisé inconnu)", f.index
                    )));
                }
                return Err(refusals);
            }
            if t != f.sectors && f.flags.bitlocker {
                refusals.push(Refusal::ChoixImpossible(format!(
                    "partition #{} chiffrée BitLocker : taille non modifiable sans sa clé (--decrypt, ou « Déverrouiller » dans l'interface)", f.index
                )));
                return Err(refusals);
            }
            if t != f.sectors && !f.fs.is_resizable() {
                refusals.push(Refusal::ChoixImpossible(format!("partition #{} : système de fichiers non redimensionnable", f.index)));
                return Err(refusals);
            }
            if t != f.sectors && f.flags.hibernated {
                refusals.push(Refusal::HibernatedResize { index: f.index });
            }
            if t != f.sectors && f.flags.dirty {
                refusals.push(Refusal::DirtyResize { index: f.index });
            }
            Some((i, t))
        }
    };
    let taille_de = |i: usize| match fixe {
        Some((f, t)) if f == i => t,
        _ => parts[i].sectors,
    };

    // Même taille au secteur près et rien de demandé : copie à l'identique, trous
    // compris. Rien ne bouge, rien n'est redimensionné.
    let identique = tgt.total_sectors == src.total_sectors && choix.redim.is_none() && choix.taille.is_none();

    // Les partitions après la cible de resize partent en fin de disque (ordre conservé).
    // C'est le comportement Win10/11 : la récupération glisse à la fin, C: prend le milieu.
    let tail: Vec<usize> = (grow_idx + 1..parts.len()).collect();
    for &i in &tail {
        if parts[i].role == PartRole::WinRecovery && !identique {
            warnings.push(Warning::RecoveryMovedToEnd { index: parts[i].index });
        }
    }

    // --- Calcul des nouvelles positions ---
    let mut planned: Vec<PlannedPart> = Vec::with_capacity(parts.len());
    let mut cursor = first_usable;

    // Partitions AVANT la cible de resize : positions conservées (1re fixe), réalignées sinon.
    for (i, p) in parts.iter().enumerate().take(grow_idx) {
        let new_start = if i == 0 || identique {
            // La toute première partition ne bouge pas (GRUB BIOS).
            p.start_lba
        } else {
            let a = align_up(cursor.max(p.start_lba), align);
            if a != p.start_lba {
                warnings.push(Warning::Realigned { index: p.index, old_start: p.start_lba, new_start: a });
            }
            a
        };
        planned.push(PlannedPart {
            src_index: p.index,
            start_lba: new_start,
            sectors: taille_de(i),
            fs: p.fs,
            role: p.role,
        });
        cursor = new_start + taille_de(i);
    }

    // Partitions APRÈS : collées à la fin, dans l'ordre, en remontant depuis last_usable.
    let mut tail_planned: Vec<PlannedPart> = Vec::new();
    let mut end = last_usable + 1; // exclusif
    for &i in tail.iter().rev() {
        // Une partition qu'on ne redimensionne pas garde sa taille AU SECTEUR PRÈS :
        // changer la taille de l'entrée sans toucher au FS le tronquerait.
        let p = &parts[i];
        let start = if identique { p.start_lba } else { align_down(end.saturating_sub(taille_de(i)), align) };
        tail_planned.push(PlannedPart {
            src_index: p.index,
            start_lba: start,
            sectors: taille_de(i),
            fs: p.fs,
            role: p.role,
        });
        end = start;
    }
    tail_planned.reverse();

    // La cible de resize occupe le trou entre `cursor` et le début de la queue.
    let g = &parts[grow_idx];
    let tail_total: u64 = tail.iter().map(|&i| taille_de(i)).sum();
    // La cible de resize reste où elle est (pas de déplacement inutile, qui
    // obligerait à recaler le BCD sur MBR), sauf réalignement ou chevauchement.
    let g_start = if grow_idx == 0 || identique {
        g.start_lba
    } else {
        align_up(cursor.max(g.start_lba), align)
    };
    if g_start != g.start_lba {
        warnings.push(Warning::Realigned { index: g.index, old_start: g.start_lba, new_start: g_start });
    }
    let tail_start = tail_planned.first().map(|t| t.start_lba).unwrap_or(last_usable + 1);
    let g_min = min_sectors_for(g, ss);

    if tail_start <= g_start {
        // Pas de place du tout pour la cible de resize.
        refusals.push(Refusal::TargetTooSmall {
            need_sectors: g_start + g_min + back,
            have_sectors: tgt.total_sectors,
        });
        return Err(refusals);
    }
    // Gain inférieur à l'alignement (même taille de disque à quelques secteurs près) :
    // on garde la taille exacte, sans redimensionnement inutile.
    let avail = if identique { g.sectors } else { tail_start - g_start };
    let mut g_new_sectors = if avail >= g.sectors && avail - g.sectors < align { g.sectors } else { avail };
    // BitLocker : ni ntfsresize ni resize2fs ne lisent un volume chiffré. On le copie
    // à sa taille exacte (la place en plus reste libre), ou on refuse s'il ne tient pas.
    if g.flags.bitlocker && g_new_sectors != g.sectors {
        if avail < g.sectors {
            refusals.push(Refusal::ChoixImpossible(format!(
                "partition #{} chiffrée BitLocker : impossible de la réduire. Ouvre-la avec sa clé (--decrypt, ou « Déverrouiller » dans l'interface), ou déchiffre-la d'abord sous Windows (manage-bde -off)",
                g.index
            )));
            return Err(refusals);
        }
        warnings.push(Warning::BitLockerTailleGardee { index: g.index });
        g_new_sectors = g.sectors;
    }
    if let (Some(_), None, true) = (choix.taille, fixe, g.flags.bitlocker) {
        refusals.push(Refusal::ChoixImpossible(format!(
            "partition #{} chiffrée BitLocker : taille non modifiable sans sa clé (--decrypt, ou « Déverrouiller » dans l'interface)", g.index
        )));
        return Err(refusals);
    }
    if let (Some(t), None) = (choix.taille, fixe) {
        // Taille demandée, arrondie à l'alignement (sauf si c'est la taille actuelle).
        let t = if t == g.sectors { t } else { align_up(t, align) };
        if t > avail {
            refusals.push(Refusal::ChoixImpossible(format!(
                "partition #{} : {} secteurs demandés, {} au plus (les partitions suivantes prennent {})",
                g.index, t, avail, tail_total
            )));
            return Err(refusals);
        }
        if t < g_min {
            if g.fs.is_resizable() && g.used_bytes.is_some() {
                refusals.push(Refusal::CannotShrink { index: g.index, used_bytes: g.used_bytes.unwrap(), max_sectors: t });
            } else {
                refusals.push(Refusal::ChoixImpossible(format!(
                    "partition #{} : système de fichiers non réductible ici (ou espace utilisé inconnu)", g.index
                )));
            }
            return Err(refusals);
        }
        warnings.retain(|w| !matches!(w, Warning::RecoveryMovedToEnd { .. }));
        g_new_sectors = t;
        // Les partitions suivantes viennent juste après, l'espace libre reste à la fin.
        let mut c = g_start + t;
        for tp in tail_planned.iter_mut() {
            tp.start_lba = align_up(c, align);
            c = tp.start_lba + tp.sectors;
        }
    }

    if g_new_sectors < g_min {
        if g.fs.is_resizable() && g.used_bytes.is_some() {
            refusals.push(Refusal::CannotShrink {
                index: g.index,
                used_bytes: g.used_bytes.unwrap(),
                max_sectors: g_new_sectors,
            });
        } else {
            refusals.push(Refusal::TargetTooSmall {
                need_sectors: g_start + g_min + back,
                have_sectors: tgt.total_sectors,
            });
        }
        return Err(refusals);
    }

    // Redimensionner exige un FS propre. À taille égale on ne fait que recopier : pas de
    // refus (c'est le cas d'un disque malade qu'on sauve d'abord dans une image).
    let g_change = g_new_sectors != g.sectors;
    if g_change && g.flags.hibernated {
        refusals.push(Refusal::HibernatedResize { index: g.index });
    }
    if g_change && g.flags.dirty {
        refusals.push(Refusal::DirtyResize { index: g.index });
    }

    let g_grow = g_new_sectors > g.sectors;
    planned.push(PlannedPart {
        src_index: g.index,
        start_lba: g_start,
        sectors: g_new_sectors,
        fs: g.fs,
        role: g.role,
    });
    planned.extend(tail_planned.iter().cloned());

    if !refusals.is_empty() {
        return Err(refusals);
    }

    // --- Avertissements de drapeaux sur les partitions copiées telles quelles ---
    for p in &parts {
        if p.index == g.index && g_change {
            continue;
        }
        if p.flags.hibernated {
            warnings.push(Warning::Hibernated { index: p.index });
        } else if p.flags.dirty {
            warnings.push(Warning::DirtyVolume { index: p.index });
        }
    }
    warnings.push(Warning::IdentifiersKept);

    // --- Construction des étapes ---
    let shrink = g_new_sectors < g.sectors;
    let fixe_part = fixe.map(|(i, t)| (parts[i].clone(), t));
    let fixe_shrink = fixe_part.as_ref().is_some_and(|(f, t)| *t < f.sectors);
    if shrink && fixe_shrink {
        refusals.push(Refusal::ChoixImpossible(
            "deux partitions à rétrécir : une seule par clonage (réduis l'autre ensuite, ou donne-lui plus de place)".into(),
        ));
        return Err(refusals);
    }
    let mut steps = vec![
        Step::Precheck("Lire le SMART de la source ; si secteurs réalloués, imager d'abord."),
        Step::Precheck("Vérifier que la cible n'est ni la source, ni le disque de démarrage, ni montée."),
    ];
    // Rétrécissement : AVANT toute écriture sur la cible (si ntfsresize/resize2fs
    // refuse, la cible reste intacte), sur un overlay de la source (jamais en
    // écrivant la source, jamais en copiant tronqué puis en rétrécissant).
    if shrink && g.fs.is_resizable() {
        steps.push(Step::ShrinkOnSourceOverlay { src_index: g.index, fs: g.fs, new_sectors: g_new_sectors });
    }
    if let Some((f, t)) = fixe_part.as_ref().filter(|_| fixe_shrink) {
        steps.push(Step::ShrinkOnSourceOverlay { src_index: f.index, fs: f.fs, new_sectors: *t });
    }
    steps.push(Step::TrimTarget);
    steps.push(Step::ZapTarget);
    if src.table == TableKind::Mbr {
        // Tout ce qui précède la 1re partition : code de boot, signature, GRUB BIOS.
        steps.push(Step::CopyBootArea { sectors: parts[0].start_lba });
    }
    steps.push(Step::WritePartitionTable { kind: src.table, parts: planned.clone() });

    for pp in &planned {
        let src_p = parts.iter().find(|p| p.index == pp.src_index).unwrap();
        let method = if src_p.fs == FsKind::Ntfs && src_p.used_bytes.is_some() {
            CopyMethod::UsedBlocksOnly
        } else {
            CopyMethod::Full
        };
        let is_g = src_p.index == g.index;
        let is_fixe_retreci = fixe_shrink && fixe_part.as_ref().is_some_and(|(f, _)| f.index == src_p.index);
        let (sectors, from_overlay) = if is_g && shrink {
            (g_new_sectors, true) // le FS rétréci tient dans la nouvelle taille
        } else if is_fixe_retreci {
            (pp.sectors, true)
        } else {
            (src_p.sectors, false) // taille d'origine (copiée dans une partition >=)
        };
        steps.push(Step::CopyPartition {
            src_index: pp.src_index,
            src_start: src_p.start_lba,
            tgt_start: pp.start_lba,
            sectors,
            method,
            from_overlay,
        });
    }

    // Recaler le secteur de boot NTFS de toute partition qui a bougé.
    for pp in &planned {
        let src_p = parts.iter().find(|p| p.index == pp.src_index).unwrap();
        // (Volume BitLocker verrouillé : son secteur de boot n'est pas celui d'un NTFS.)
        if pp.start_lba != src_p.start_lba && src_p.fs == FsKind::Ntfs && !src_p.flags.bitlocker {
            steps.push(Step::FixNtfsHiddenSectors { tgt_index: pp.src_index, new_start: pp.start_lba });
        }
    }
    // Agrandissement : après la copie, sur la cible.
    if g_grow && g.fs.is_resizable() {
        steps.push(Step::ResizeFs { tgt_index: g.index, fs: g.fs, new_sectors: g_new_sectors, grow: true });
    }
    if let Some((f, t)) = fixe_part.as_ref().filter(|(f, t)| *t > f.sectors) {
        steps.push(Step::ResizeFs { tgt_index: f.index, fs: f.fs, new_sectors: *t, grow: true });
    }
    // Sur MBR, si une position a changé, le BCD contient des offsets à recaler.
    if src.table == TableKind::Mbr && planned.iter().any(|pp| {
        parts.iter().find(|p| p.index == pp.src_index).map(|p| p.start_lba) != Some(pp.start_lba)
    }) {
        steps.push(Step::FixBcdOffsets);
    }
    if src.table == TableKind::Gpt {
        steps.push(Step::WriteGptBackup { last_usable_lba: last_usable });
    }
    steps.push(Step::Verify);

    Ok(Plan { warnings, steps })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(index: u32, start: u64, sectors: u64, fs: FsKind, role: PartRole) -> Partition {
        Partition { index, start_lba: start, sectors, fs, role, used_bytes: None, flags: VolumeFlags::default() }
    }

    // Agencement Windows 11 typique : ESP, MSR, C: (NTFS), WinRE — sur un disque 512e.
    fn win11_src(total: u64) -> DiskLayout {
        let mut c = p(3, 34816, total - 34816 - 1026048 - 34, FsKind::Ntfs, PartRole::WinData);
        c.used_bytes = Some(40 * 1024 * 1024 * 1024); // 40 Gio utilisés
        DiskLayout {
            sector_size: 512,
            total_sectors: total,
            table: TableKind::Gpt,
            partitions: vec![
                p(1, 2048, 204800, FsKind::Esp, PartRole::Esp),       // 100 Mio ESP
                p(2, 206848, 32768, FsKind::Msr, PartRole::Msr),      // 16 Mio MSR
                c,
                p(4, total - 1026048 - 34, 1026048, FsKind::Ntfs, PartRole::WinRecovery), // ~500 Mio WinRE
            ],
        }
    }

    #[test]
    fn refuse_secteur_4kn() {
        let src = win11_src(500 * 1024 * 1024 * 2); // 500 Gio en 512e
        let tgt = TargetDisk { sector_size: 4096, total_sectors: 1024 };
        let err = plan(&src, &tgt).unwrap_err();
        assert!(matches!(err[0], Refusal::SectorSizeMismatch { .. }));
    }

    #[test]
    fn clone_vers_plus_grand_agrandit_c_et_deplace_winre() {
        let src = win11_src(500 * 1024 * 1024 * 2); // 500 Gio
        let tgt = TargetDisk { sector_size: 512, total_sectors: 1000 * 1024 * 1024 * 2 }; // 1 Tio
        let plan = plan(&src, &tgt).unwrap();

        // WinRE déplacée en fin.
        assert!(plan.warnings.iter().any(|w| matches!(w, Warning::RecoveryMovedToEnd { index: 4 })));
        // Identifiants conservés.
        assert!(plan.warnings.iter().any(|w| matches!(w, Warning::IdentifiersKept)));

        // La table planifiée : C: (index 3) agrandie, WinRE collée à la fin.
        let table = plan.steps.iter().find_map(|s| match s {
            Step::WritePartitionTable { parts, .. } => Some(parts),
            _ => None,
        }).unwrap();
        let c = table.iter().find(|pp| pp.src_index == 3).unwrap();
        let winre = table.iter().find(|pp| pp.src_index == 4).unwrap();
        let src_c = src.partitions.iter().find(|p| p.index == 3).unwrap();
        assert!(c.sectors > src_c.sectors, "C: doit avoir grandi");
        // WinRE finit sur le dernier secteur utilisable, et commence aligné.
        let last_usable = tgt.total_sectors - GPT_BACK_SECTORS - 1;
        let end = winre.start_lba + winre.sectors;
        assert!(end <= last_usable + 1 && end > last_usable + 1 - 2048, "WinRE collée à la fin (à l'alignement près)");
        assert_eq!(winre.start_lba % 2048, 0);
        assert!(winre.start_lba > c.start_lba + c.sectors - 2048, "WinRE après C:");

        // Un resize de croissance est planifié pour C:.
        assert!(plan.steps.iter().any(|s| matches!(s, Step::ResizeFs { tgt_index: 3, grow: true, .. })));
        // En-tête GPT de secours réécrit en fin.
        assert!(plan.steps.iter().any(|s| matches!(s, Step::WriteGptBackup { .. })));
    }

    #[test]
    fn clone_vers_plus_petit_retrecit_c_si_possible() {
        let src = win11_src(500 * 1024 * 1024 * 2); // 500 Gio, 40 Gio utilisés
        let tgt = TargetDisk { sector_size: 512, total_sectors: 120 * 1024 * 1024 * 2 }; // 120 Gio
        let plan = plan(&src, &tgt).unwrap();
        let table = plan.steps.iter().find_map(|s| match s {
            Step::WritePartitionTable { parts, .. } => Some(parts),
            _ => None,
        }).unwrap();
        let c = table.iter().find(|pp| pp.src_index == 3).unwrap();
        let src_c = src.partitions.iter().find(|p| p.index == 3).unwrap();
        assert!(c.sectors < src_c.sectors, "C: doit avoir rétréci");
        // Le rétrécissement se fait sur l'overlay de la source, AVANT la copie de C:.
        let i_shrink = plan.steps.iter().position(|s| matches!(s, Step::ShrinkOnSourceOverlay { src_index: 3, .. })).unwrap();
        let i_copy = plan.steps.iter().position(|s| matches!(s, Step::CopyPartition { src_index: 3, .. })).unwrap();
        assert!(i_shrink < i_copy, "rétrécir avant de copier");
        let i_zap = plan.steps.iter().position(|s| matches!(s, Step::ZapTarget)).unwrap();
        assert!(i_shrink < i_zap, "rétrécir avant la moindre écriture sur la cible");
        // La copie lit l'overlay et ne copie que la nouvelle taille.
        assert!(matches!(plan.steps[i_copy], Step::CopyPartition { from_overlay: true, sectors, .. } if sectors == c.sectors));
        // Jamais de « resize après copie » dans ce sens.
        assert!(!plan.steps.iter().any(|s| matches!(s, Step::ResizeFs { .. })));
    }

    #[test]
    fn refuse_si_trop_petit_pour_les_donnees() {
        let src = win11_src(500 * 1024 * 1024 * 2); // 40 Gio utilisés sur C:
        let tgt = TargetDisk { sector_size: 512, total_sectors: 20 * 1024 * 1024 * 2 }; // 20 Gio
        let err = plan(&src, &tgt).unwrap_err();
        assert!(err.iter().any(|r| matches!(r, Refusal::CannotShrink { .. } | Refusal::TargetTooSmall { .. })));
    }

    /// Imager un disque malade : même taille, Windows « dirty » ou en hibernation,
    /// presque plein, avec des trous. Copie à l'identique, avec un avertissement.
    #[test]
    fn meme_taille_copie_a_l_identique() {
        for (dirty, hibernated) in [(true, false), (false, true), (false, false)] {
            let mut src = win11_src(500 * 1024 * 1024 * 2);
            // Un trou de 1 Gio après C:.
            src.partitions[2].sectors -= 1024 * 1024 * 2;
            src.partitions[2].used_bytes = Some(src.partitions[2].sectors * 512 - (10 << 20));
            src.partitions[2].flags.dirty = dirty;
            src.partitions[2].flags.hibernated = hibernated;
            let t = |n| TargetDisk { sector_size: 512, total_sectors: n };
            let p = plan(&src, &t(src.total_sectors)).unwrap();
            let table = p.steps.iter().find_map(|s| match s { Step::WritePartitionTable { parts, .. } => Some(parts), _ => None }).unwrap();
            for pp in table {
                let sp = src.partitions.iter().find(|q| q.index == pp.src_index).unwrap();
                assert_eq!((pp.start_lba, pp.sectors), (sp.start_lba, sp.sectors));
            }
            assert!(!p.steps.iter().any(|s| matches!(s, Step::ResizeFs { .. } | Step::ShrinkOnSourceOverlay { .. })));
            assert_eq!(p.warnings.iter().any(|w| matches!(w, Warning::DirtyVolume { index: 3 } | Warning::Hibernated { index: 3 })), dirty || hibernated);
            // Vers plus grand, il faut toujours un volume propre.
            assert_eq!(plan(&src, &t(src.total_sectors * 2)).is_err(), dirty || hibernated);
        }
    }

    #[test]
    fn refuse_resize_si_hibernation() {
        let mut src = win11_src(500 * 1024 * 1024 * 2);
        src.partitions[2].flags.hibernated = true; // C:
        let tgt = TargetDisk { sector_size: 512, total_sectors: 1000 * 1024 * 1024 * 2 };
        let err = plan(&src, &tgt).unwrap_err();
        assert!(err.iter().any(|r| matches!(r, Refusal::HibernatedResize { index: 3 })));
    }

    #[test]
    fn premiere_partition_ne_bouge_pas() {
        let src = win11_src(500 * 1024 * 1024 * 2);
        let tgt = TargetDisk { sector_size: 512, total_sectors: 1000 * 1024 * 1024 * 2 };
        let plan = plan(&src, &tgt).unwrap();
        let table = plan.steps.iter().find_map(|s| match s {
            Step::WritePartitionTable { parts, .. } => Some(parts),
            _ => None,
        }).unwrap();
        let esp = table.iter().find(|pp| pp.src_index == 1).unwrap();
        assert_eq!(esp.start_lba, 2048, "l'ESP (1re partition) ne doit pas bouger");
    }
}

#[cfg(test)]
mod tests_regressions {
    use super::*;

    fn p(index: u32, start: u64, sectors: u64, fs: FsKind, role: PartRole) -> Partition {
        Partition { index, start_lba: start, sectors, fs, role, used_bytes: None, flags: VolumeFlags::default() }
    }
    const GIO: u64 = 1024 * 1024 * 2; // secteurs de 512 o par Gio

    /// Bug corrigé : WinRE (NTFS, espace utilisé connu) gardait une taille « minimale »
    /// au lieu de sa taille exacte, sans redimensionnement → NTFS tronqué.
    #[test]
    fn partition_de_fin_garde_sa_taille_exacte() {
        let total = 500 * GIO;
        let re_sectors = 1026047; // volontairement non aligné
        let mut c = p(3, 239616, total - 239616 - re_sectors - 34, FsKind::Ntfs, PartRole::WinData);
        c.used_bytes = Some(40 << 30);
        let mut re = p(4, total - re_sectors - 34, re_sectors, FsKind::Ntfs, PartRole::WinRecovery);
        re.used_bytes = Some(450 << 20); // connu grâce à fsprobe
        let src = DiskLayout {
            sector_size: 512, total_sectors: total, table: TableKind::Gpt,
            partitions: vec![p(1, 2048, 204800, FsKind::Esp, PartRole::Esp), p(2, 206848, 32768, FsKind::Msr, PartRole::Msr), c, re],
        };
        for tgt_gio in [1000, 120] {
            let plan = plan(&src, &TargetDisk { sector_size: 512, total_sectors: tgt_gio * GIO }).unwrap();
            let table = plan.steps.iter().find_map(|s| match s { Step::WritePartitionTable { parts, .. } => Some(parts), _ => None }).unwrap();
            let re_t = table.iter().find(|pp| pp.src_index == 4).unwrap();
            assert_eq!(re_t.sectors, re_sectors, "WinRE doit garder sa taille exacte ({tgt_gio} Gio)");
            assert_eq!(re_t.start_lba % 2048, 0, "WinRE alignée");
        }
    }

    /// Bug corrigé : C: était déplacée vers la fin de la partition précédente quand
    /// il y avait un trou avant elle (ancien Windows 10 : récupération en tête).
    #[test]
    fn c_ne_bouge_pas_inutilement() {
        let total = 500 * GIO;
        // Récupération 450 Mio en tête, ESP, MSR (finit à 1 161 216), trou, C: à 1 Gio.
        let c_start = 2_097_152;
        let mut c = p(4, c_start, total - c_start - 34, FsKind::Ntfs, PartRole::WinData);
        c.used_bytes = Some(40 << 30);
        let src = DiskLayout {
            sector_size: 512, total_sectors: total, table: TableKind::Gpt,
            partitions: vec![
                p(1, 2048, 921600, FsKind::Ntfs, PartRole::WinRecovery),
                p(2, 923648, 204800, FsKind::Esp, PartRole::Esp),
                p(3, 1_128_448, 32768, FsKind::Msr, PartRole::Msr),
                c,
            ],
        };
        let plan = plan(&src, &TargetDisk { sector_size: 512, total_sectors: 1000 * GIO }).unwrap();
        let table = plan.steps.iter().find_map(|s| match s { Step::WritePartitionTable { parts, .. } => Some(parts), _ => None }).unwrap();
        assert_eq!(table.iter().find(|pp| pp.src_index == 4).unwrap().start_lba, c_start);
        assert!(!plan.steps.iter().any(|s| matches!(s, Step::FixNtfsHiddenSectors { tgt_index: 4, .. })));
    }

    /// MBR : la zone de démarrage est copiée avant d'écrire la table.
    #[test]
    fn mbr_copie_la_zone_de_boot() {
        let total = 100 * GIO;
        let mut c = p(1, 2048, total - 2048, FsKind::Ntfs, PartRole::WinData);
        c.used_bytes = Some(10 << 30);
        let src = DiskLayout { sector_size: 512, total_sectors: total, table: TableKind::Mbr, partitions: vec![c] };
        let plan = plan(&src, &TargetDisk { sector_size: 512, total_sectors: 200 * GIO }).unwrap();
        let i_boot = plan.steps.iter().position(|s| matches!(s, Step::CopyBootArea { sectors: 2048 })).unwrap();
        let i_table = plan.steps.iter().position(|s| matches!(s, Step::WritePartitionTable { .. })).unwrap();
        assert!(i_boot < i_table);
    }

    /// Bug corrigé : en MBR (Windows 7/10 BIOS), la petite NTFS « Réservé au
    /// système » du début était prise pour C: et c'est elle qui grandissait.
    #[test]
    fn mbr_reserve_systeme_ne_grandit_pas() {
        let total = 64 * GIO;
        let res = p(1, 2048, 716_800, FsKind::Ntfs, PartRole::WinData); // 350 Mio
        let mut c = p(2, 718_848, total - 718_848, FsKind::Ntfs, PartRole::WinData);
        c.used_bytes = Some(10 << 30);
        let src = DiskLayout { sector_size: 512, total_sectors: total, table: TableKind::Mbr, partitions: vec![res, c] };
        let plan = plan(&src, &TargetDisk { sector_size: 512, total_sectors: 120 * GIO }).unwrap();
        let parts = plan.steps.iter().find_map(|s| match s { Step::WritePartitionTable { parts, .. } => Some(parts.clone()), _ => None }).unwrap();
        assert_eq!(parts[0].sectors, 716_800, "la réservée garde sa taille");
        assert!(parts[1].sectors > 100 * GIO, "c'est C: qui grandit");
        assert!(plan.steps.iter().any(|s| matches!(s, Step::ResizeFs { tgt_index: 2, grow: true, .. })));
    }
}

#[cfg(test)]
mod tests_choix {
    use super::*;
    const GIO: u64 = 2 * 1024 * 1024; // secteurs de 512 o

    fn part(index: u32, start: u64, sectors: u64, fs: FsKind, role: PartRole, used_gio: Option<u64>) -> Partition {
        Partition { index, start_lba: start, sectors, fs, role, used_bytes: used_gio.map(|g| g << 30), flags: VolumeFlags::default() }
    }
    /// GPT : ESP, MSR, C: 40 Gio (20 utilisés), D: données 59 Gio (5 utilisés). 100 Gio.
    fn source() -> DiskLayout {
        DiskLayout {
            sector_size: 512,
            total_sectors: 100 * GIO,
            table: TableKind::Gpt,
            partitions: vec![
                part(1, 2048, 204_800, FsKind::Fat, PartRole::Esp, None),
                part(2, 206_848, 32_768, FsKind::Unknown, PartRole::Msr, None),
                part(3, 239_616, 40 * GIO, FsKind::Ntfs, PartRole::WinData, Some(20)),
                part(4, 239_616 + 40 * GIO, 59 * GIO, FsKind::Ntfs, PartRole::Data, Some(5)),
            ],
        }
    }
    fn table(p: &Plan) -> Vec<PlannedPart> {
        p.steps.iter().find_map(|s| match s { Step::WritePartitionTable { parts, .. } => Some(parts.clone()), _ => None }).unwrap()
    }
    fn cible(gio: u64) -> TargetDisk {
        TargetDisk { sector_size: 512, total_sectors: gio * GIO }
    }

    #[test]
    fn par_defaut_c_grandit() {
        let t = table(&plan(&source(), &cible(200)).unwrap());
        assert!(t[2].sectors > 140 * GIO);
        assert_eq!(t[3].sectors, 59 * GIO);
    }

    #[test]
    fn choisir_d_c_garde_sa_taille() {
        let p = plan_avec(&source(), &cible(200), &Choix { redim: Some(4), taille: None }).unwrap();
        let t = table(&p);
        assert_eq!((t[2].start_lba, t[2].sectors), (239_616, 40 * GIO));
        assert!(t[3].sectors > 158 * GIO, "D: prend toute la place");
        assert!(p.steps.iter().any(|s| matches!(s, Step::ResizeFs { tgt_index: 4, grow: true, .. })));
    }

    #[test]
    fn taille_imposee_laisse_la_fin_libre() {
        let p = plan_avec(&source(), &cible(200), &Choix { redim: Some(3), taille: Some(60 * GIO) }).unwrap();
        let t = table(&p);
        assert_eq!(t[2].sectors, 60 * GIO);
        assert_eq!(t[3].start_lba, 239_616 + 60 * GIO, "D: suit C:");
        assert_eq!(t[3].sectors, 59 * GIO);
        assert!(t[3].start_lba + t[3].sectors < 200 * GIO - 40 * GIO, "espace libre à la fin");
        assert!(!p.warnings.iter().any(|w| matches!(w, Warning::RecoveryMovedToEnd { .. })));
    }

    #[test]
    fn retrecir_c_a_la_main() {
        let p = plan_avec(&source(), &cible(100), &Choix { redim: Some(3), taille: Some(30 * GIO) }).unwrap();
        assert_eq!(table(&p)[2].sectors, 30 * GIO);
        assert!(p.steps.iter().any(|s| matches!(s, Step::ShrinkOnSourceOverlay { src_index: 3, .. })));
    }

    /// Bug corrigé : imposer la taille de la réservée laissait C: à sa taille
    /// d'origine (et la place en trop libre en fin de disque).
    #[test]
    fn taille_imposee_a_une_autre_partition_c_prend_le_reste() {
        let p = plan_avec(&source(), &cible(200), &Choix { redim: Some(4), taille: Some(70 * GIO) }).unwrap();
        let t = table(&p);
        assert_eq!(t[3].sectors, 70 * GIO, "D: à la taille demandée");
        assert!(t[2].sectors > 120 * GIO, "C: prend le reste");
        assert!(200 * GIO - (t[3].start_lba + t[3].sectors) < 4096, "D: en fin de disque");
        assert_eq!(t[2].start_lba + t[2].sectors, t[3].start_lba, "C: jusqu'à D:");
        assert!(p.steps.iter().any(|s| matches!(s, Step::ResizeFs { tgt_index: 4, grow: true, .. })));
        assert!(p.steps.iter().any(|s| matches!(s, Step::ResizeFs { tgt_index: 3, grow: true, .. })));
        // D: réduite, C: agrandie : un seul overlay, celui de D:.
        let p = plan_avec(&source(), &cible(200), &Choix { redim: Some(4), taille: Some(10 * GIO) }).unwrap();
        assert!(p.steps.iter().any(|s| matches!(s, Step::ShrinkOnSourceOverlay { src_index: 4, .. })));
        assert!(p.steps.iter().any(|s| matches!(s, Step::CopyPartition { src_index: 4, from_overlay: true, .. })));
        // Les deux devraient rétrécir : refus.
        let r = plan_avec(&source(), &cible(45), &Choix { redim: Some(4), taille: Some(10 * GIO) }).unwrap_err();
        assert!(matches!(r[0], Refusal::ChoixImpossible(_)));
    }

    /// Bug corrigé : une C: BitLocker plus grande sur la cible faisait lancer
    /// ntfsresize sur un volume chiffré (échec après la copie).
    #[test]
    fn bitlocker_taille_gardee_ou_refus() {
        let mut src = source();
        src.partitions[2].flags.bitlocker = true;
        src.partitions[2].used_bytes = None;
        let p = plan(&src, &cible(200)).unwrap();
        assert_eq!(table(&p)[2].sectors, 40 * GIO);
        assert!(!p.steps.iter().any(|s| matches!(s, Step::ResizeFs { .. } | Step::ShrinkOnSourceOverlay { .. })));
        assert!(p.warnings.iter().any(|w| matches!(w, Warning::BitLockerTailleGardee { index: 3 })));
        assert!(matches!(plan(&src, &cible(90)).unwrap_err()[0], Refusal::ChoixImpossible(_)));
    }

    #[test]
    fn choix_impossibles_refuses() {
        let r = |c: Choix, gio| plan_avec(&source(), &cible(gio), &c).unwrap_err();
        assert!(matches!(r(Choix { redim: Some(1), taille: None }, 200)[0], Refusal::ChoixImpossible(_)), "ESP");
        assert!(matches!(r(Choix { redim: Some(9), taille: None }, 200)[0], Refusal::ChoixImpossible(_)), "inconnue");
        assert!(matches!(r(Choix { redim: Some(3), taille: Some(150 * GIO) }, 200)[0], Refusal::ChoixImpossible(_)), "trop grand");
        assert!(matches!(r(Choix { redim: Some(3), taille: Some(10 * GIO) }, 200)[0], Refusal::CannotShrink { .. }), "trop petit");
    }
}

#[cfg(test)]
mod tests_meme_taille {
    use super::*;

    /// Bug corrigé : un clone vers un disque de même taille déclenchait un
    /// rétrécissement de C: (fin de la dernière partition alignée à tort).
    #[test]
    fn meme_taille_rien_ne_bouge() {
        let total = 4_194_304u64; // 2 Gio, comme l'image de test Windows
        let last = total - 34;
        let mut c = Partition { index: 3, start_lba: 239616, sectors: 3_579_870 - 239616 + 1, fs: FsKind::Ntfs,
                                role: PartRole::WinData, used_bytes: Some(128 << 20), flags: VolumeFlags::default() };
        c.flags.dirty = false;
        let re = Partition { index: 4, start_lba: 3_579_904, sectors: last - 3_579_904 + 1, fs: FsKind::Ntfs,
                             role: PartRole::WinRecovery, used_bytes: Some(52 << 20), flags: VolumeFlags::default() };
        let mk = |i, st, n, fs, role| Partition { index: i, start_lba: st, sectors: n, fs, role, used_bytes: None, flags: VolumeFlags::default() };
        let src = DiskLayout { sector_size: 512, total_sectors: total, table: TableKind::Gpt,
            partitions: vec![mk(1, 2048, 204800, FsKind::Esp, PartRole::Esp), mk(2, 206848, 32768, FsKind::Msr, PartRole::Msr), c, re] };
        let plan = plan(&src, &TargetDisk { sector_size: 512, total_sectors: total }).unwrap();
        let table = plan.steps.iter().find_map(|s| match s { Step::WritePartitionTable { parts, .. } => Some(parts), _ => None }).unwrap();
        for pp in table {
            let sp = src.partitions.iter().find(|p| p.index == pp.src_index).unwrap();
            assert_eq!((pp.start_lba, pp.sectors), (sp.start_lba, sp.sectors), "#{} identique", sp.index);
        }
        assert!(!plan.steps.iter().any(|s| matches!(s, Step::ResizeFs { .. } | Step::ShrinkOnSourceOverlay { .. } | Step::FixNtfsHiddenSectors { .. })));
    }
}
