//! Verdict en clair : ce qui se passe et quoi faire, sans avoir à relire une doc.
//!
//! Déduit uniquement de ce que sysfs expose. La famille de contrôleur est
//! devinée d'après le VID/PID, que le firmware peut falsifier : elle reste
//! « probable ». Les repères VID/PID viennent en partie de usb-flash-id (MIT,
//! github.com/4e696b6f/usb-flash-id).

use crate::{DiskState, UsbStorageDevice};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verdict {
    /// Une ligne : l'état de la clé.
    pub title: &'static str,
    /// Ce que ça veut dire.
    pub meaning: &'static str,
    /// Quoi faire, dans l'ordre.
    pub steps: Vec<String>,
}

/// Famille de contrôleur probable, et mode secours (firmware non démarré).
pub fn controller_guess(d: &UsbStorageDevice) -> (Option<&'static str>, bool) {
    match (d.vid, d.pid) {
        (Some(0xffff), Some(0x1201)) => (Some("FirstChip FC1178/FC1179"), true),
        // Firmware FirstChip démarré : vu sur une vraie clé après MPTool.
        (Some(0x346d), Some(0x5678)) => (Some("FirstChip"), false),
        // Identité d'usine des FirstChip USB 3 : une clé de marque y retombe
        // quand son firmware ne démarre plus.
        (Some(0x346d), Some(0x3281)) => (Some("FirstChip USB 3"), true),
        (Some(0x090c), Some(0x3259 | 0x3000)) => (Some("Silicon Motion"), true),
        (Some(0x090c), _) => (Some("Silicon Motion"), false),
        (Some(0x13fe | 0x0d7d), _) => (Some("Phison"), false),
        (Some(0x058f), _) => (Some("Alcor"), false),
        (Some(0x1e3d), _) => (Some("Chipsbank"), false),
        (Some(0x048d), _) => (Some("FirstChip ou ITE"), false),
        (Some(0x1f75), _) => (Some("Innostor"), false),
        (Some(0x1516), _) => (Some("Skymedi"), false),
        _ => (None, false),
    }
}

const NE_PAS_REPARER: &str =
    "Données à sauver ? N'utilise PAS de MPTool : il efface tout. Seul un labo peut encore les lire.";

fn mptool(d: &UsbStorageDevice) -> String {
    match controller_guess(d).0 {
        Some(f) => format!("Rien à sauver ? Tente un MPTool {f}, sous Windows."),
        None => "Rien à sauver ? Identifie d'abord le contrôleur, puis un MPTool sous Windows.".into(),
    }
}

pub fn verdict(d: &UsbStorageDevice) -> Verdict {
    if d.disk_state() != DiskState::Present && controller_guess(d).1 {
        return Verdict {
            title: "CONTRÔLEUR EN MODE SECOURS",
            meaning: "La puce USB répond, mais son firmware n'a pas démarré.",
            steps: vec![NE_PAS_REPARER.into(), mptool(d)],
        };
    }
    match d.disk_state() {
        DiskState::Present => {
            let dev = d.dev_block.as_deref().unwrap_or("/dev/sdX");
            Verdict {
                title: "DISQUE PRÉSENT",
                meaning: "La clé répond et annonce sa capacité. Son contenu n'a pas été vérifié.",
                steps: vec![
                    "Contenu illisible ? Ne formate pas. Copie d'abord la clé, depuis un autre disque :".into(),
                    format!("    sudo ddrescue -d {dev} cle.img cle.map"),
                    "Puis récupère les fichiers depuis la copie (fenêtre : photosort-gui) :".into(),
                    "    photosort recover cle.img recup".into(),
                    "Rien trouvé ? Recommence avec --level carve, vers un autre dossier.".into(),
                    "Lisible mais douteuse ? Teste-la vide et montée (long, remplit la clé) :".into(),
                    "    f3write /chemin/de/la/cle && f3read /chemin/de/la/cle".into(),
                ],
            }
        }
        DiskState::NoMedium => Verdict {
            title: "CAPACITÉ NULLE",
            meaning: "Lecteur de cartes vide, ou clé dont le contrôleur n'accède plus à sa mémoire.",
            steps: vec![
                "Lecteur de cartes ? Insère une carte, c'est normal.".into(),
                "Clé USB ? Débranche, attends 10 s, essaie un autre port sans hub.".into(),
                NE_PAS_REPARER.into(),
                mptool(d),
            ],
        },
        DiskState::NoDisk if d.is_storage() => Verdict {
            title: "AUCUN DISQUE",
            meaning: "La puce USB répond, mais ne présente pas de disque.",
            steps: vec![
                "Branchée à l'instant ? Attends 10 s et relance usbid.".into(),
                "Sinon, essaie un autre port sans hub, puis regarde : sudo dmesg | tail -30".into(),
                NE_PAS_REPARER.into(),
                mptool(d),
            ],
        },
        DiskState::NoDisk => Verdict {
            title: "PAS UN DISQUE",
            meaning: "Ce périphérique USB ne s'annonce pas comme stockage.",
            steps: vec!["Si c'est pourtant ta clé, son contrôleur est sans doute en panne.".into()],
        },
    }
}
