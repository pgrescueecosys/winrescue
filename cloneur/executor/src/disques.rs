//! Côté root : inventaire des disques (lsblk + table + SMART) et préparation d'un plan.

use std::fs::File;
use std::io::{Seek, SeekFrom};
use std::path::Path;
use std::process::Command;

use serde_json::Value;

use crate::proto::{layout_view, planned_view, Disk, PlanView, Smart};
use crate::texte::{refusal_fr, warning_fr};
use clonecore::{DiskLayout, Plan, Step, TargetDisk};

/// Points de montage qui désignent le système en cours.
const SYSTEME: &[&str] = &["/", "/boot", "/boot/efi", "/usr", "/var", "/home", "[SWAP]"];
/// Points de montage du média d'un live (Ubuntu/Lubuntu, Debian live, Ventoy).
const LIVE: &[&str] = &["/cdrom", "/run/live/medium", "/isodevice", "/rofs", "/media/cdrom"];

fn txt(v: &Value, k: &str) -> Option<String> {
    v.get(k).and_then(|x| x.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}
fn num(v: &Value, k: &str) -> Option<u64> {
    let x = v.get(k)?;
    x.as_u64().or_else(|| x.as_str().and_then(|s| s.trim().parse().ok()))
}
fn flag(v: &Value, k: &str) -> bool {
    match v.get(k) {
        Some(Value::Bool(b)) => *b,
        Some(Value::String(s)) => s == "1" || s == "true",
        Some(Value::Number(n)) => n.as_u64() == Some(1),
        _ => false,
    }
}
fn mounts(v: &Value) -> Vec<String> {
    let mut m = Vec::new();
    if let Some(a) = v.get("mountpoints").and_then(|x| x.as_array()) {
        m.extend(a.iter().filter_map(|x| x.as_str().map(String::from)));
    }
    if let Some(s) = txt(v, "mountpoint") {
        m.push(s);
    }
    if let Some(ch) = v.get("children").and_then(|x| x.as_array()) {
        for c in ch {
            m.extend(mounts(c));
        }
    }
    m.sort();
    m.dedup();
    m
}

/// Taille de secteur logique d'un périphérique (512 pour une image).
pub fn logical_sector(path: &Path) -> u32 {
    let name = std::fs::canonicalize(path)
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_default();
    std::fs::read_to_string(format!("/sys/class/block/{name}/queue/logical_block_size"))
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(512)
}

fn size_of(path: &Path) -> std::io::Result<u64> {
    File::open(path)?.seek(SeekFrom::End(0))
}

/// SMART via `smartctl -j` (absent ou non géré : `None`).
pub fn smart(path: &str) -> Option<Smart> {
    let o = Command::new("smartctl").args(["-j", "-H", "-A", path]).output().ok()?;
    let v: Value = serde_json::from_slice(&o.stdout).ok()?;
    let mut s = Smart {
        passed: v.pointer("/smart_status/passed").and_then(|x| x.as_bool()),
        temperature: v.pointer("/temperature/current").and_then(|x| x.as_i64()),
        ..Default::default()
    };
    if let Some(tab) = v.pointer("/ata_smart_attributes/table").and_then(|x| x.as_array()) {
        for a in tab {
            let raw = a.pointer("/raw/value").and_then(|x| x.as_u64());
            match a.get("id").and_then(|x| x.as_u64()) {
                Some(5) => s.reallocated = raw,
                Some(197) => s.pending = raw,
                Some(198) => s.uncorrectable = raw,
                _ => {}
            }
        }
    }
    if let Some(e) = v.pointer("/nvme_smart_health_information_log/media_errors").and_then(|x| x.as_u64()) {
        s.uncorrectable = Some(e);
    }
    (s != Smart::default()).then_some(s)
}

pub fn read_layout(path: &Path, ss: u32) -> Result<DiskLayout, String> {
    let total = size_of(path).map_err(|e| e.to_string())? / ss as u64;
    let mut f = File::open(path).map_err(|e| e.to_string())?;
    ptable::read_layout(&mut f, ss, total).map_err(|e| e.to_string())
}

/// Inventaire des disques (et des images attachées en loop, pratiques pour tester).
pub fn list() -> Vec<Disk> {
    let out = Command::new("lsblk")
        .args(["-J", "-b", "-o", "NAME,PATH,TYPE,SIZE,MODEL,SERIAL,TRAN,RM,RO,LOG-SEC,MOUNTPOINTS"])
        .output();
    let Ok(out) = out else { return vec![] };
    let Ok(v) = serde_json::from_slice::<Value>(&out.stdout) else { return vec![] };
    let mut disks = Vec::new();
    let a_nous = crate::bitlocker::boucles();
    for d in v.get("blockdevices").and_then(|x| x.as_array()).cloned().unwrap_or_default() {
        let typ = txt(&d, "type").unwrap_or_default();
        let name = txt(&d, "name").unwrap_or_default();
        let size = num(&d, "size").unwrap_or(0);
        if !(typ == "disk" || typ == "loop") || size == 0 || name.starts_with("zram") || name.starts_with("ram") {
            continue;
        }
        let path = txt(&d, "path").unwrap_or_else(|| format!("/dev/{name}"));
        let ss = num(&d, "log-sec").map(|n| n as u32).unwrap_or(512);
        let m = mounts(&d);
        // Les loops des snaps (Ubuntu en monte une dizaine) ne sont pas des disques.
        // Ni celles qu'on a créées pour ouvrir un volume BitLocker.
        if typ == "loop" && (m.iter().any(|x| x.starts_with("/snap/")) || a_nous.contains(&path)) {
            continue;
        }
        let (layout, layout_error) = match read_layout(Path::new(&path), ss) {
            Ok(l) if l.partitions.is_empty() => (None, Some("vierge (pas de partition)".into())),
            Ok(l) => (Some(layout_view(&l)), None),
            Err(e) => (None, Some(e)),
        };
        let mut disk = Disk {
            model: txt(&d, "model"),
            serial: txt(&d, "serial"),
            size,
            logical_sector: ss,
            transport: if typ == "loop" { Some("loop".into()) } else { txt(&d, "tran") },
            removable: flag(&d, "rm"),
            readonly: flag(&d, "ro"),
            system: m.iter().any(|x| SYSTEME.contains(&x.as_str())),
            live_media: m.iter().any(|x| LIVE.contains(&x.as_str())),
            mounted: m,
            layout,
            layout_error,
            smart: if typ == "loop" { None } else { smart(&path) },
            confirm_token: crate::describe_target(Path::new(&path)).map(|t| t.confirm_token()).unwrap_or_else(|_| "EFFACER".into()),
            path,
            name,
        };
        if disk.transport.as_deref() == Some("loop") && disk.model.is_none() {
            disk.model = Some("Image (loop)".into());
        }
        disks.push(disk);
    }
    disks
}

/// Une partition de la source est-elle montée en écriture ? Renvoie le refus à afficher.
pub fn source_rw_mount(source: &Path) -> Option<String> {
    let name = std::fs::canonicalize(source).ok()?.file_name()?.to_string_lossy().into_owned();
    let rw: Vec<String> = crate::safety::mounted_devices()
        .into_iter()
        .filter(|(d, o)| crate::safety::is_part_of(d, &name) && (o == "swap" || o.split(',').any(|x| x == "rw")))
        .map(|(d, _)| d)
        .collect();
    if rw.is_empty() {
        return None;
    }
    let systeme = std::fs::read_to_string("/proc/mounts").ok().is_some_and(|m| {
        m.lines().any(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            f.len() > 1 && f[1] == "/" && rw.iter().any(|d| f[0].ends_with(d.as_str()))
        })
    });
    Some(if systeme {
        format!("c'est le système en cours ({} monté en écriture) : il ne peut pas se copier lui-même de façon fiable — démarre sur la clé de dépannage et clone-le de là", rw.join(", "))
    } else {
        format!("{} monté en écriture : démonte-le (ou remonte-le en lecture seule), sinon le clone serait incohérent", rw.join(", "))
    })
}

/// Lit la source, calcule le plan vers la cible, et le met en forme pour l'interface.
pub fn prepare(source: &Path, target: &Path, choix: &crate::proto::ChoixVue) -> Result<(PlanView, DiskLayout, Option<Plan>, u32), String> {
    let ss = logical_sector(source);
    // Un système de fichiers dès le secteur 0 (image d'UNE partition faite par
    // ntfsclone / dd de /dev/sdb1, ou disque formaté sans table) : pas un disque.
    let fs_au_debut = || {
        File::open(source).ok().and_then(|mut f| fsprobe::probe(&mut f, 0, ss as u64).ok()).map(|p| p.fs).filter(|k| *k != clonecore::FsKind::Unknown)
    };
    let sans_table = |k: clonecore::FsKind| {
        if source.is_file() {
            format!(
                "{} est l'image d'une seule partition ({}), pas d'un disque entier : le cloneur copie des disques (table de partitions comprise). Monte-la avec « losetup -r », ou refais l'image depuis le disque entier",
                source.display(), crate::texte::fs_fr(k)
            )
        } else {
            format!("{} n'a pas de table de partitions (système de fichiers {} sur tout le disque) : pas encore géré", source.display(), crate::texte::fs_fr(k))
        }
    };
    let mut layout = match read_layout(source, ss) {
        Ok(l) if l.partitions.is_empty() => match fs_au_debut() {
            Some(k) => return Err(sans_table(k)),
            None => l,
        },
        Ok(l) => l,
        Err(e) => return Err(match fs_au_debut() {
            Some(k) => sans_table(k),
            None => format!("source {} : {e}", source.display()),
        }),
    };
    // Volumes BitLocker ouverts avec leur clé : planifiés comme du NTFS ordinaire.
    crate::bitlocker::appliquer(source, &mut layout)?;
    // Cible : image à créer (pas encore là), ou disque / image existante.
    let a_creer = !target.exists() && choix.image_octets.is_some();
    let tgt_total = match choix.image_octets.filter(|_| a_creer) {
        Some(o) => o / ss as u64,
        None => size_of(target).map_err(|e| format!("cible {} : {e}", target.display()))? / ss as u64,
    };
    let mut view = PlanView {
        source_path: source.display().to_string(),
        target_path: target.display().to_string(),
        source: layout_view(&layout),
        target_sectors: tgt_total,
        confirm_token: if a_creer {
            "OUI".into()
        } else {
            crate::describe_target(target).map(|t| t.confirm_token()).unwrap_or_else(|_| "EFFACER".into())
        },
        ..Default::default()
    };
    for p in view.source.partitions.iter_mut().filter(|p| p.bitlocker) {
        p.cle = crate::bitlocker::infos(source, p.start * ss as u64).ok();
    }
    let mut infos = Vec::new();
    // Source = image avec sa fiche : d'où elle vient, ce qui a été perdu.
    if let Some(f) = crate::fiche::lire(source) {
        let o = &f.origine;
        let date = f.creee.get(..10).unwrap_or(&f.creee);
        infos.push(format!(
            "image du disque {}{} faite le {date}{}",
            if o.modele.is_empty() { "?" } else { &o.modele },
            if o.serie.is_empty() { String::new() } else { format!(" (n° {})", o.serie) },
            if o.smart.is_empty() { String::new() } else { format!(" — SMART alors : {}", o.smart) }
        ));
        for (i, n) in f.par_partition(&layout) {
            infos.push(format!(
                "partition #{i} : {} perdus au sauvetage (mis à zéro dans l'image) — vérifie le système de fichiers après la copie (chkdsk / fsck)",
                crate::texte::human(n)
            ));
        }
        if f.deconnexions > 0 {
            infos.push(format!("le disque d'origine s'était déconnecté {} fois pendant le sauvetage", f.deconnexions));
        }
    }
    // Image à créer : la place sur le dossier d'arrivée (fichier creux : seul l'utilisé compte).
    if a_creer {
        let utile: u64 = layout
            .partitions
            .iter()
            .map(|p| p.used_bytes.map(|u| u + (64 << 20)).unwrap_or(p.sectors * ss as u64).min(p.sectors * ss as u64))
            .sum();
        let dossier = target.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new("."));
        if let Some(libre) = crate::overlay::free_bytes(dossier) {
            if libre < utile {
                view.refusals.push(format!(
                    "pas assez de place dans {} pour l'image : environ {} nécessaires (fichier creux), {} libres",
                    dossier.display(), crate::texte::human(utile), crate::texte::human(libre)
                ));
                return Ok((view, layout, None, ss));
            }
            infos.push(format!(
                "image creuse : environ {} occupés sur le disque (taille apparente {}) ; {} libres dans {}",
                crate::texte::human(utile), crate::texte::human(tgt_total * ss as u64), crate::texte::human(libre), dossier.display()
            ));
        }
    }
    // Source en cours d'écriture (système en marche, NTFS ouvert dans le gestionnaire
    // de fichiers…) : une copie bloc à bloc serait incohérente. Refus dès le plan.
    if let Some(r) = source_rw_mount(source) {
        view.refusals.push(r);
        return Ok((view, layout, None, ss));
    }
    if !a_creer && logical_sector(target) != ss {
        view.refusals.push(format!("tailles de secteur différentes : source {ss} o, cible {} o", logical_sector(target)));
        return Ok((view, layout, None, ss));
    }
    match clonecore::plan_avec(&layout, &TargetDisk { sector_size: ss, total_sectors: tgt_total }, &choix.vers(ss as u64)) {
        Err(r) => {
            view.refusals = r.iter().map(|x| refusal_fr(x, ss as u64)).collect();
            view.warnings = infos;
            Ok((view, layout, None, ss))
        }
        Ok(p) => {
            if let Some(Step::WritePartitionTable { parts, .. }) = p.steps.iter().find(|s| matches!(s, Step::WritePartitionTable { .. })) {
                view.target = parts.iter().map(|pp| planned_view(pp, &layout)).collect();
                crate::proto::marquer_reservees(&mut view.target, &layout);
            }
            view.warnings = infos.into_iter().chain(p.warnings.iter().map(warning_fr)).collect();
            view.steps = p.steps.iter().map(|s| crate::describe(s, ss as u64)).collect();
            view.unsupported = crate::unsupported_steps(&p).iter().map(|s| s.to_string()).collect();
            Ok((view, layout, Some(p), ss))
        }
    }
}
