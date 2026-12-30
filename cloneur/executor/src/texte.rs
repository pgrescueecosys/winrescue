//! Textes français partagés (CLI, serveur, interface) : une seule façon de dire
//! les choses.

use clonecore::{FsKind, PartRole, Refusal, Warning};

pub fn human(b: u64) -> String {
    const U: [&str; 5] = ["o", "Kio", "Mio", "Gio", "Tio"];
    let (mut v, mut i) = (b as f64, 0);
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 { format!("{b} o") } else { format!("{v:.1} {}", U[i]) }
}

pub fn role_fr(r: PartRole) -> &'static str {
    match r {
        PartRole::Esp => "ESP",
        PartRole::Msr => "MSR",
        PartRole::WinData => "Windows C:",
        PartRole::WinRecovery => "Récup. Win",
        PartRole::Data => "Données",
        PartRole::Swap => "Swap",
        PartRole::Unknown => "?",
    }
}

pub fn fs_fr(f: FsKind) -> &'static str {
    match f {
        FsKind::Ntfs => "NTFS",
        FsKind::ExFat => "exFAT",
        FsKind::Fat => "FAT",
        FsKind::Ext4 => "ext4",
        FsKind::LinuxSwap => "swap",
        FsKind::Esp => "EFI",
        FsKind::Msr => "MSR",
        FsKind::Unknown => "?",
    }
}

pub fn refusal_fr(r: &Refusal, ss: u64) -> String {
    match r {
        Refusal::SectorSizeMismatch { src, tgt } =>
            format!("tailles de secteur différentes : source {src} o, cible {tgt} o (512e → 4Kn non géré)"),
        Refusal::TargetTooSmall { need_sectors, have_sectors } =>
            format!("cible trop petite : besoin d'au moins {}, disponible {}", human(need_sectors * ss), human(have_sectors * ss)),
        Refusal::HibernatedResize { index } =>
            format!("partition #{index} en hibernation / démarrage rapide : fais un arrêt complet de Windows (shutdown /s /t 0) avant de redimensionner"),
        Refusal::DirtyResize { index } =>
            format!("partition #{index} marquée « dirty » : lance d'abord ntfsfix -d (ou chkdsk /f), puis recommence"),
        Refusal::CannotShrink { index, used_bytes, max_sectors } =>
            format!("partition #{index} : {} utilisés (+ marge de sécurité 256 Mio) ne tiennent pas dans {} disponibles", human(*used_bytes), human(max_sectors * ss)),
        Refusal::Unsupported(msg) => msg.to_string(),
        Refusal::ChoixImpossible(msg) => msg.clone(),
    }
}

pub fn warning_fr(w: &Warning) -> String {
    match w {
        Warning::DirtyVolume { index } => format!("partition #{index} « dirty », copiée telle quelle (pas de resize dessus)"),
        Warning::Hibernated { index } => format!("partition #{index} en hibernation, copiée telle quelle"),
        Warning::BitLocker { index } => format!("partition #{index} BitLocker : copie brute ; la clé de récupération sera demandée au 1er démarrage (le TPM verra le changement)"),
        Warning::BitLockerTailleGardee { index } => format!("partition #{index} chiffrée BitLocker : copiée à sa taille, la place en plus reste libre (avec sa clé, elle pourrait être copiée en clair et grandir)"),
        Warning::BitLockerDechiffre { index } => format!("partition #{index} : BitLocker ouvert avec sa clé, la copie sera EN CLAIR (lisible par quiconque a le disque ou l'image) — réactive BitLocker sous Windows ensuite si tu veux la protéger. Windows 11 peut aussi rechiffrer le clone tout seul, avec une NOUVELLE clé : vérifie avec manage-bde -status, et sauvegarde cette clé"),
        Warning::Realigned { index, old_start, new_start } => format!("partition #{index} déplacée : secteur {old_start} → {new_start}"),
        Warning::MbrOver2TiB => "cible MBR > 2 Tio : l'espace au-delà de 2 Tio restera inutilisable (pas de conversion GPT auto)".to_string(),
        Warning::IdentifiersKept => "identifiants (GUID/UUID/signature) conservés : ne branche pas la source et sa copie ensemble sur la même machine (collision de signature)".to_string(),
        Warning::RecoveryMovedToEnd { index } => format!("partition de récupération #{index} : reste en fin de disque, donc décalée puisque C: change de taille (WinRE reste utilisable)"),
    }
}
