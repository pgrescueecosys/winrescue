//! Tests sur de **vrais** systèmes de fichiers fabriqués par les outils officiels
//! (mkntfs/ntfscp de ntfs-3g, mke2fs/dumpe2fs d'e2fsprogs). Chaque test est ignoré
//! proprement si l'outil manque (ex. sous Windows) : `cargo test` reste vert partout.
//! Sous Linux : `sudo apt install ntfs-3g e2fsprogs` pour qu'ils tournent.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::Command;

fn outil(nom: &str) -> Option<PathBuf> {
    for d in ["/usr/sbin", "/sbin", "/usr/bin", "/bin"] {
        let p = Path::new(d).join(nom);
        if p.exists() {
            return Some(p);
        }
    }
    None
}

fn tmp(nom: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("fsprobe-tests-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    d.join(nom)
}

fn run(prog: &Path, args: &[&str]) {
    let st = Command::new(prog).args(args).output().expect("lancement outil");
    assert!(st.status.success(), "{prog:?} {args:?} : {}", String::from_utf8_lossy(&st.stderr));
}

/// Image NTFS de 64 Mio, avec éventuellement un hiberfil.sys dont l'en-tête est `sig`.
fn ntfs_image(nom: &str, hiber: Option<(&str, usize)>) -> Option<PathBuf> {
    let mkntfs = outil("mkntfs")?;
    let ntfscp = outil("ntfscp")?;
    let img = tmp(nom);
    File::create(&img).unwrap().set_len(64 * 1024 * 1024).unwrap();
    run(&mkntfs, &["-q", "-F", "-f", "-c", "4096", img.to_str().unwrap()]);
    if let Some((sig, taille)) = hiber {
        let h = tmp(&format!("{nom}.hiber"));
        let mut contenu = sig.as_bytes().to_vec();
        contenu.resize(taille, 0);
        std::fs::write(&h, contenu).unwrap();
        run(&ntfscp, &["-q", img.to_str().unwrap(), h.to_str().unwrap(), "hiberfil.sys"]);
    }
    Some(img)
}

fn sonde(img: &Path) -> fsprobe::Probe {
    fsprobe::probe(&mut File::open(img).unwrap(), 0, 512).unwrap()
}

#[test]
fn ntfs_hibernation() {
    let cas = [
        ("hibr-maj.img", Some(("HIBR", 65536)), true),
        ("hibr-min.img", Some(("hibr", 65536)), true),
        ("wake.img", Some(("wake", 65536)), false),
        ("resident.img", Some(("HIBR", 100)), true),
        ("sans.img", None, false),
    ];
    for (nom, hiber, attendu) in cas {
        let Some(img) = ntfs_image(nom, hiber) else {
            eprintln!("ntfs-3g absent : test ignoré");
            return;
        };
        assert_eq!(sonde(&img).hibernated, attendu, "{nom}");
        let _ = std::fs::remove_file(&img);
        let _ = std::fs::remove_file(img.with_extension("img.hiber"));
    }
}

#[test]
fn ntfs_utilise_egal_ntfsinfo() {
    let Some(img) = ntfs_image("utilise.img", None) else { return };
    let ntfsinfo = outil("ntfsinfo").unwrap();
    let out = Command::new(ntfsinfo).args(["-m", img.to_str().unwrap()]).output().unwrap();
    let txt = String::from_utf8_lossy(&out.stdout);
    let champ = |cle: &str| -> u64 {
        txt.lines()
            .find(|l| l.contains(cle))
            .and_then(|l| l.split(':').nth(1))
            .and_then(|v| v.split_whitespace().next())
            .and_then(|v| v.parse().ok())
            .expect(cle)
    };
    let total = champ("Volume Size in Clusters");
    let libres = champ("Free Clusters");
    let cs = champ("Cluster Size");
    assert_eq!(sonde(&img).used_bytes, Some((total - libres) * cs));
    let _ = std::fs::remove_file(&img);
}

#[test]
fn ext4_utilise_egal_dumpe2fs() {
    let (Some(mke2fs), Some(dumpe2fs)) = (outil("mke2fs"), outil("dumpe2fs")) else {
        eprintln!("e2fsprogs absent : test ignoré");
        return;
    };
    let img = tmp("ext4.img");
    File::create(&img).unwrap().set_len(64 * 1024 * 1024).unwrap();
    run(&mke2fs, &["-q", "-t", "ext4", "-b", "4096", "-F", img.to_str().unwrap()]);
    let out = Command::new(dumpe2fs).args(["-h", img.to_str().unwrap()]).output().unwrap();
    let txt = String::from_utf8_lossy(&out.stdout);
    let champ = |cle: &str| -> u64 {
        txt.lines()
            .find(|l| l.starts_with(cle))
            .and_then(|l| l.split(':').nth(1))
            .and_then(|v| v.trim().parse().ok())
            .expect(cle)
    };
    let attendu = (champ("Block count") - champ("Free blocks")) * champ("Block size");
    let p = sonde(&img);
    assert_eq!(p.used_bytes, Some(attendu));
    assert!(!p.dirty);
    let _ = std::fs::remove_file(&img);
}
