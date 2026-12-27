//! Volumes BitLocker de la source : ouverture avec leur clé (lecture seule), lecture
//! en clair, et aide pour retrouver la clé.
//!
//! - `cryptsetup` (noyau, device-mapper) pour une clé de récupération, un mot de passe
//!   ou un fichier .BEK. La clé passe par l'entrée standard : jamais dans les
//!   arguments, le journal ou un fichier.
//! - `dislocker` seulement pour une protection suspendue (clé en clair sur le disque),
//!   que `cryptsetup` n'ouvre pas.
//!
//! La source reste en lecture seule. Les volumes ouverts sont tenus dans un registre
//! du processus ; [`fermer_tout`] les referme (à appeler avant de quitter).

use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use clonecore::DiskLayout;
use fsprobe::bitlocker::{Genre, Infos};
use serde::{Deserialize, Serialize};

/// Texte secret : ne s'affiche jamais, même dans un message de débogage.
#[derive(Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Secret(pub String);
impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("***")
    }
}

/// De quoi ouvrir un volume.
#[derive(Debug, Clone)]
pub enum Cle {
    /// Clé de récupération (48 chiffres) ou mot de passe.
    Texte(Secret),
    /// Clé USB de démarrage : fichier .BEK.
    Bek(PathBuf),
    /// Protection suspendue : la clé est en clair sur le disque.
    Claire,
}

/// Une clé de récupération : 8 groupes de 6 chiffres, chacun multiple de 11 et
/// inférieur à 720 896. Renvoie la forme canonique, ou le groupe mal recopié.
/// `None` : ce n'en est pas une (un mot de passe, donc).
pub fn cle_recuperation(t: &str) -> Option<Result<String, String>> {
    if !t.chars().all(|c| c.is_ascii_digit() || c.is_whitespace() || matches!(c, '-' | '–' | '—')) {
        return None;
    }
    let chiffres: String = t.chars().filter(char::is_ascii_digit).collect();
    // Assez de chiffres pour viser une clé de récupération, pas un mot de passe court.
    if chiffres.len() < 40 {
        return None;
    }
    if chiffres.len() != 48 {
        return Some(Err(format!("clé de récupération incomplète ou trop longue : {} chiffres au lieu de 48", chiffres.len())));
    }
    let g: Vec<&str> = (0..8).map(|i| &chiffres[i * 6..i * 6 + 6]).collect();
    let faux: Vec<String> = g
        .iter()
        .enumerate()
        .filter(|(_, x)| x.parse::<u32>().map_or(true, |n| n % 11 != 0 || n >= 720_896))
        .map(|(i, _)| (i + 1).to_string())
        .collect();
    if !faux.is_empty() {
        return Some(Err(format!("clé de récupération mal recopiée : vérifie le(s) groupe(s) n° {}", faux.join(", "))));
    }
    Some(Ok(g.join("-")))
}

/// Cherche une clé de récupération dans un texte (fichier « Clé de récupération
/// BitLocker … .txt » enregistré par Windows, en UTF-16 ou UTF-8).
fn cle_dans_texte(b: &[u8]) -> Option<String> {
    let t = if b.starts_with(&[0xFF, 0xFE]) || (b.len() > 1 && b[1] == 0) {
        let u: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&u)
    } else {
        String::from_utf8_lossy(b).into_owned()
    };
    t.split(|c: char| !(c.is_ascii_digit() || c == '-'))
        .filter(|m| m.len() == 55)
        .find_map(|m| cle_recuperation(m)?.ok())
}

impl Cle {
    pub fn saisie(t: &str) -> Result<Cle, String> {
        // Un mot de passe peut finir par une espace : on n'enlève que la fin de ligne.
        let t = t.trim_end_matches(['\r', '\n']);
        if t.trim().is_empty() {
            return Err("clé vide".into());
        }
        Ok(Cle::Texte(Secret(match cle_recuperation(t) {
            Some(r) => r?,
            None => t.to_string(),
        })))
    }

    /// Fichier .BEK, ou .txt enregistré par Windows.
    pub fn fichier(p: &Path) -> Result<Cle, String> {
        let taille = std::fs::metadata(p).map_err(|e| format!("{} : {e}", p.display()))?.len();
        if taille > 1 << 20 {
            return Err(format!("{} : trop gros pour un fichier de clé", p.display()));
        }
        if p.extension().is_some_and(|e| e.eq_ignore_ascii_case("bek")) {
            return Ok(Cle::Bek(p.to_path_buf()));
        }
        let b = std::fs::read(p).map_err(|e| format!("{} : {e}", p.display()))?;
        cle_dans_texte(&b)
            .map(|k| Cle::Texte(Secret(k)))
            .ok_or_else(|| format!("{} : aucune clé de récupération (8 groupes de 6 chiffres) dedans", p.display()))
    }
}

// ---------- ouverture ----------

/// Un volume ouvert. Refermé quand plus personne ne le tient.
#[derive(Debug)]
pub struct Volume {
    /// Où lire le contenu en clair (périphérique, ou fichier de dislocker).
    pub chemin: PathBuf,
    /// Le disque sur lequel il a été ouvert (il peut changer de nom).
    disque: PathBuf,
    ident: Option<Ident>,
    off: u64,
    taille: u64,
    cle: Cle,
    /// La partition chiffrée ; refermée après le volume déchiffré (voir `Drop`).
    portion: Option<crate::overlay::Portion>,
    dm: Option<String>,
    montage: Option<PathBuf>,
}

/// Identifie le fichier ou le périphérique derrière un chemin : un autre disque a pu
/// prendre le même nom.
type Ident = (u64, u64, u64, String);

/// Sans objet hors d'Unix : on n'y ouvre aucun volume.
#[cfg(not(unix))]
fn ident(_: &Path) -> Option<Ident> {
    None
}

#[cfg(unix)]
fn ident(p: &Path) -> Option<Ident> {
    use std::os::unix::fs::MetadataExt;
    let c = std::fs::canonicalize(p).ok()?;
    let m = std::fs::metadata(&c).ok()?;
    let vu = c.file_name().and_then(|n| crate::rebranche::vu(Path::new("/sys"), &n.to_string_lossy()));
    let serie = vu.map(|v| format!("{}/{}", v.id.serie, v.id.octets)).unwrap_or_default();
    Some((m.dev(), m.ino(), m.rdev(), serie))
}

fn lancer(prog: &str, args: &[&str], entree: Option<&str>) -> Result<(i32, String), String> {
    let mut c = Command::new(prog);
    c.args(args).env("LC_ALL", "C").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut f = c.spawn().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => format!("{prog} n'est pas installé (sudo apt install {})", if prog == "cryptsetup" { "cryptsetup-bin" } else { prog }),
        _ => format!("{prog} : {e}"),
    })?;
    if let Some(mut si) = f.stdin.take() {
        let _ = si.write_all(entree.unwrap_or("").as_bytes());
    }
    let o = f.wait_with_output().map_err(|e| e.to_string())?;
    let t = format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr));
    Ok((o.status.code().unwrap_or(-1), t.trim().to_string()))
}

static NUMERO: AtomicU32 = AtomicU32::new(0);

impl Volume {
    fn ouvrir(disque: &Path, off: u64, taille: u64, cle: &Cle) -> Result<Volume, String> {
        let mut v = Volume {
            chemin: PathBuf::new(),
            disque: disque.to_path_buf(),
            ident: ident(disque),
            off,
            taille,
            cle: cle.clone(),
            portion: None,
            dm: None,
            montage: None,
        };
        // En cas d'erreur, `v` est détruit : ce qui a été ouvert est refermé.
        let nom = format!("cloneur-bl-{}-{}", std::process::id(), NUMERO.fetch_add(1, Ordering::Relaxed));
        if let Cle::Claire = cle {
            v.dislocker(&nom)?;
        } else {
            v.cryptsetup(&nom)?;
        }
        // Lisible pour de vrai ? (secteur de boot en clair)
        let mut b = [0u8; 512];
        File::open(&v.chemin)
            .and_then(|mut f| std::io::Read::read_exact(&mut f, &mut b))
            .map_err(|e| format!("volume ouvert mais illisible : {e}"))?;
        Ok(v)
    }

    fn cryptsetup(&mut self, nom: &str) -> Result<(), String> {
        let portion = crate::overlay::Portion::ouvrir(&self.disque, self.off, self.taille, nom)?;
        let o = portion.dev.clone();
        self.portion = Some(portion);
        let mut args = vec!["open", "--type", "bitlk", "--readonly"];
        let bek = match &self.cle {
            Cle::Bek(p) => Some(p.to_string_lossy().into_owned()),
            _ => None,
        };
        if let Some(p) = &bek {
            args.extend(["--key-file", p]);
        }
        args.extend([o.as_str(), nom]);
        let entree = match &self.cle {
            Cle::Texte(s) => Some(s.0.as_str()),
            _ => None,
        };
        let (c, e) = lancer("cryptsetup", &args, entree)?;
        match c {
            0 => {}
            2 => return Err("cette clé n'ouvre pas ce volume : compare l'identifiant de la clé avec celui affiché".into()),
            _ if e.contains("encrypt-on-write") || e.contains("partially") => {
                return Err("chiffrement (ou déchiffrement) pas terminé : laisse Windows le finir, puis recommence".into())
            }
            _ => return Err(format!("cryptsetup a échoué (code {c}) : {e}")),
        }
        self.dm = Some(nom.to_string());
        self.chemin = PathBuf::from("/dev/mapper").join(nom);
        let _ = lancer("blockdev", &["--setra", "0", &self.chemin.to_string_lossy()], None);
        Ok(())
    }

    fn dislocker(&mut self, nom: &str) -> Result<(), String> {
        let d = PathBuf::from("/run").join(nom);
        std::fs::create_dir(&d).map_err(|e| format!("{} : {e} (lancer en root ?)", d.display()))?;
        self.montage = Some(d.clone());
        let (c, o) = lancer(
            "dislocker",
            &["-r", "-V", &self.disque.to_string_lossy(), "-O", &self.off.to_string(), "-c", "--", &d.to_string_lossy()],
            None,
        )?;
        self.chemin = d.join("dislocker-file");
        if c != 0 || !self.chemin.exists() {
            return Err(format!("dislocker n'a pas pu ouvrir le volume avec sa clé en clair : {o}"));
        }
        Ok(())
    }

    /// Taille lisible en clair (peut être plus petite que la partition).
    pub fn octets(&self) -> std::io::Result<u64> {
        std::io::Seek::seek(&mut File::open(&self.chemin)?, std::io::SeekFrom::End(0))
    }
}

impl Drop for Volume {
    fn drop(&mut self) {
        if let Some(n) = &self.dm {
            // Différée si un lecteur le tient encore (disque débranché en pleine lecture).
            crate::overlay::retirer_dm(n);
        }
        if let Some(d) = &self.montage {
            let _ = lancer("umount", &[&d.to_string_lossy()], None);
            let _ = std::fs::remove_dir(d);
        }
    }
}

// ---------- registre des volumes ouverts ----------

struct Entree {
    source: PathBuf,
    index: u32,
    volume: Arc<Volume>,
}
static OUVERTS: Mutex<Vec<Entree>> = Mutex::new(Vec::new());

fn registre() -> MutexGuard<'static, Vec<Entree>> {
    OUVERTS.lock().unwrap_or_else(|e| e.into_inner())
}

/// Ouvre la partition `index` de `source` avec `cle` (remplace une ouverture précédente).
pub fn ouvrir(source: &Path, layout: &DiskLayout, index: u32, cle: &Cle) -> Result<(), String> {
    let ss = layout.sector_size as u64;
    let p = layout.partitions.iter().find(|p| p.index == index).ok_or_else(|| format!("pas de partition #{index} sur la source"))?;
    let off = p.start_lba * ss;
    let mut f = File::open(source).map_err(|e| format!("{} : {e}", source.display()))?;
    let i = fsprobe::bitlocker::infos(&mut f, off).map_err(|e| format!("partition #{index} : {e}"))?;
    if i.en_cours {
        return Err(format!("partition #{index} : chiffrement (ou déchiffrement) pas terminé — laisse Windows le finir, puis recommence"));
    }
    if matches!(cle, Cle::Claire) && !i.protections.iter().any(|p| p.genre == Genre::Claire) {
        return Err(format!("partition #{index} : pas de clé en clair sur ce volume, il faut la clé de récupération"));
    }
    fermer(source, index);
    let v = Volume::ouvrir(source, off, p.sectors * ss, cle).map_err(|e| format!("partition #{index} : {e}"))?;
    registre().push(Entree { source: source.to_path_buf(), index, volume: Arc::new(v) });
    Ok(())
}

/// Le volume déjà ouvert de cette partition, si c'est toujours le même disque.
pub fn ouvert(source: &Path, index: u32) -> Option<Arc<Volume>> {
    registre().iter().find(|e| e.source == source && e.index == index).map(|e| e.volume.clone())
}

/// Pendant la copie : le volume, rouvert si le disque est revenu sous un autre nom.
pub(crate) fn assurer(source: &Path, index: u32, disque: &Path) -> Result<Arc<Volume>, String> {
    let v = ouvert(source, index).ok_or("volume BitLocker refermé")?;
    if v.disque == disque && v.ident == ident(disque) {
        return Ok(v);
    }
    let n = Arc::new(Volume::ouvrir(disque, v.off, v.taille, &v.cle)?);
    if let Some(e) = registre().iter_mut().find(|e| e.source == source && e.index == index) {
        e.volume = n.clone();
    }
    Ok(n)
}

pub fn fermer(source: &Path, index: u32) {
    registre().retain(|e| !(e.source == source && e.index == index));
}

/// Referme les volumes des autres sources (l'utilisateur a changé de disque).
pub fn garder_seulement(source: &Path) {
    registre().retain(|e| e.source == source);
}

pub fn fermer_tout() {
    registre().clear();
}

/// Boucles créées ici : à ne pas proposer comme disques.
pub(crate) fn boucles() -> Vec<String> {
    registre().iter().filter_map(|e| e.volume.portion.as_ref()?.boucle.clone()).collect()
}

/// Remplace, dans la disposition, ce que la sonde a vu de chiffré par ce qu'on lit
/// dans les volumes ouverts : espace utilisé, état du NTFS, dossier Windows…
pub fn appliquer(source: &Path, l: &mut DiskLayout) -> Result<(), String> {
    for p in l.partitions.iter_mut().filter(|p| p.flags.bitlocker) {
        let Some(v) = ouvert(source, p.index) else { continue };
        if v.ident != ident(source) {
            // Un autre disque a pris ce nom : la clé ne le concerne pas.
            drop(v);
            fermer(source, p.index);
            continue;
        }
        let e = |e: std::io::Error| format!("partition #{} (BitLocker ouvert) : {e}", p.index);
        let pr = fsprobe::probe(&mut File::open(&v.chemin).map_err(e)?, 0, l.sector_size as u64).map_err(e)?;
        p.fs = pr.fs;
        p.used_bytes = pr.used_bytes;
        p.flags = clonecore::VolumeFlags {
            dirty: pr.dirty,
            hibernated: pr.hibernated,
            bitlocker: false,
            windows: pr.windows,
            dechiffre: true,
        };
    }
    Ok(())
}

// ---------- aide pour retrouver la clé ----------

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct InfosVue {
    /// « clé de récupération — identifiant … », une ligne par protection.
    pub protections: Vec<String>,
    /// Où chercher, dans l'ordre utile.
    pub pistes: Vec<String>,
    /// La clé est en clair sur le disque : ouvrable sans rien demander.
    pub cle_claire: bool,
    pub en_cours: bool,
}

pub fn infos(source: &Path, debut: u64) -> Result<InfosVue, String> {
    let mut f = File::open(source).map_err(|e| e.to_string())?;
    fsprobe::bitlocker::infos(&mut f, debut).map(|i| vue(&i)).map_err(|e| e.to_string())
}

fn vue(i: &Infos) -> InfosVue {
    let nom = |g: Genre| match g {
        Genre::Claire => "clé en clair sur le disque (protection suspendue)".to_string(),
        Genre::Tpm => "puce TPM du PC".into(),
        Genre::TpmPin => "puce TPM + code PIN".into(),
        Genre::CleUsb => "clé USB de démarrage".into(),
        Genre::Recuperation => "clé de récupération (48 chiffres)".into(),
        Genre::MotDePasse => "mot de passe".into(),
        Genre::CarteAPuce => "carte à puce".into(),
        Genre::Autre(n) if n & 0x0100 != 0 => format!("puce TPM + autre (code {n:#06x})"),
        Genre::Autre(n) => format!("autre (code {n:#06x})"),
    };
    let a = |g: Genre| i.protections.iter().filter(move |p| p.genre == g);
    let mut pistes = Vec::new();
    let claire = a(Genre::Claire).next().is_some();
    if i.en_cours {
        pistes.push("Chiffrement ou déchiffrement pas terminé : démarre Windows et laisse-le finir. En attendant, seule la copie chiffrée est possible.".into());
    } else if claire {
        pistes.push("Aucune clé à chercher : la protection est suspendue, la clé est en clair sur le disque.".into());
    }
    let recup: Vec<&str> = a(Genre::Recuperation).map(|p| &p.id[..8]).collect();
    if !recup.is_empty() && !claire {
        pistes.push(format!("La bonne clé de récupération a un identifiant qui commence par {}.", recup.join(" ou ")));
        pistes.push("Compte Microsoft : https://aka.ms/myrecoverykey, depuis n'importe quel appareil (essaie aussi le compte de la personne qui a installé le PC).".into());
        pistes.push("PC de travail ou d'école : l'administrateur la retrouve (Entra ID / Active Directory).".into());
        pistes.push("Papier imprimé, ou fichier « Clé de récupération BitLocker … .txt » sur une clé USB ou un autre disque.".into());
        pistes.push("Si Windows démarre encore : manage-bde -protectors -get C: dans une invite administrateur.".into());
    }
    if a(Genre::MotDePasse).next().is_some() && !claire {
        pistes.push("Le mot de passe BitLocker (demandé avant Windows ou à l'ouverture du disque) marche aussi. Ce n'est ni le PIN ni le mot de passe de session.".into());
    }
    for p in a(Genre::CleUsb) {
        pistes.push(format!("La clé USB de démarrage marche aussi : fichier (caché) {}.BEK à sa racine.", p.id));
    }
    if recup.is_empty() && !claire && a(Genre::Tpm).chain(a(Genre::TpmPin)).next().is_some() {
        pistes.push("Seule la puce TPM de ce PC l'ouvre : démarre Windows dessus et ajoute une clé (manage-bde -protectors -add C: -recoverypassword).".into());
    }
    InfosVue {
        protections: i.protections.iter().map(|p| format!("{} — identifiant {}", nom(p.genre), p.id)).collect(),
        pistes,
        cle_claire: claire && !i.en_cours,
        en_cours: i.en_cours,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const BONNE: &str = "235818-357951-253979-013365-241120-245575-342914-591910";

    #[test]
    fn cle_recopiee() {
        assert_eq!(cle_recuperation(BONNE).unwrap().unwrap(), BONNE);
        assert_eq!(cle_recuperation(&BONNE.replace('-', " ")).unwrap().unwrap(), BONNE);
        assert_eq!(cle_recuperation(&BONNE.replace('-', "")).unwrap().unwrap(), BONNE);
        // Un chiffre faux : le groupe fautif est désigné.
        let e = cle_recuperation(&BONNE.replace("253979", "253978")).unwrap().unwrap_err();
        assert!(e.contains("n° 3") && !e.contains("253978"), "{e}");
        assert!(cle_recuperation(&BONNE[..50]).unwrap().unwrap_err().contains("48"));
        // Mots de passe, même numériques : laissés tels quels.
        assert!(cle_recuperation("anaconda").is_none());
        assert!(cle_recuperation("12345678").is_none());
        assert!(matches!(Cle::saisie("mot de passe \n").unwrap(), Cle::Texte(s) if s.0 == "mot de passe "));
        assert!(Cle::saisie(" \n").is_err());
    }

    #[test]
    fn cle_dans_le_fichier_de_windows() {
        let t = format!("Clé de récupération\r\nIdentificateur : 64311DEA-4587-4029-924A-BA299647998E\r\n\r\nClé :\r\n\r\n\t{BONNE}\r\n");
        assert_eq!(cle_dans_texte(t.as_bytes()).as_deref(), Some(BONNE));
        let mut u = vec![0xFF, 0xFE];
        u.extend(t.encode_utf16().flat_map(u16::to_le_bytes));
        assert_eq!(cle_dans_texte(&u).as_deref(), Some(BONNE));
        assert_eq!(cle_dans_texte(b"rien ici 123456"), None);
    }

    #[test]
    fn secret_jamais_affiche() {
        assert!(!format!("{:?}", Cle::saisie(BONNE).unwrap()).contains("235818"));
    }
}
