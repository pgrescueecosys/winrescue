//! Chaînes d'amorçage sur de faux volumes (de simples dossiers).
#![cfg(unix)]
use bootfix::chain::{Mbr, Report, State, report};
use bootfix::sys::{Boot, Disk, Machine, Vol};
use bootfix::text;
use std::path::{Path, PathBuf};

const ESP: &str = "c12a7328-f81f-11d2-ba4b-00a0c93ec93b";

struct Lab(PathBuf);

impl Lab {
    fn new(n: &str) -> Lab {
        let p = std::env::temp_dir().join(format!("bootfix-test-{n}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&p);
        Lab(p)
    }
    fn put(&self, p: &str, d: impl AsRef<[u8]>) {
        let p = self.0.join(p);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, d).unwrap();
    }
    fn vol(&self, n: &str, fs: &str, uuid: &str, parttype: &str) -> Vol {
        std::fs::create_dir_all(self.0.join(n)).unwrap();
        Vol { path: format!("/dev/{n}"), fs: fs.into(), uuid: uuid.into(), partuuid: format!("pu-{n}"), parttype: parttype.into(), root: Some(self.0.join(n)), ..Default::default() }
    }
    fn linux(&self, vol: &str, name: &str, uuid: &str, tab: &str) {
        self.put(&format!("{vol}/usr/lib/os-release"), format!("PRETTY_NAME=\"{name}\"\n"));
        std::fs::create_dir_all(self.0.join(vol).join("etc")).unwrap();
        // lien relatif, comme sur une vraie Ubuntu
        std::os::unix::fs::symlink("../usr/lib/os-release", self.0.join(vol).join("etc/os-release")).unwrap();
        self.put(&format!("{vol}/etc/fstab"), format!("UUID={uuid} / ext4 defaults 0 1\n{tab}"));
        self.put(&format!("{vol}/boot/vmlinuz-1"), "k");
        self.put(&format!("{vol}/boot/grub/grub.cfg"), format!("menuentry '{name}' {{\n search --fs-uuid --set=root {uuid}\n linux /boot/vmlinuz-1 root=UUID={uuid} ro\n}}\n"));
    }
}

impl Drop for Lab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn efi(mark: &str) -> Vec<u8> {
    let mut d = b"MZ".to_vec();
    d.resize(0x3C, 0);
    d.extend(64u32.to_le_bytes());
    d.extend(b"PE\0\0");
    d.extend(mark.as_bytes());
    d
}

fn stub(uuid: &str) -> String {
    format!("search.fs_uuid {uuid} root hd0,gpt2 \nset prefix=($root)'/boot/grub'\nconfigfile $prefix/grub.cfg\n")
}

fn machine(gpt: bool, vols: Vec<Vol>) -> Machine {
    Machine { disks: vec![Disk { path: "/dev/x".into(), gpt, id: "9ec4daa2".into(), sector: 512, head: vec![0; 512], ..Default::default() }], vols, ..Default::default() }
}

fn of<'a>(r: &'a Report, n: &str) -> &'a bootfix::chain::System {
    r.systems.iter().find(|s| s.name == n).unwrap_or_else(|| panic!("{n} dans {:?}", r.systems))
}

#[test]
fn linux_uefi_et_ce_qui_traine() {
    let l = Lab::new("uefi");
    let mut m = machine(true, vec![l.vol("e", "vfat", "ab-cd", ESP), l.vol("u", "ext4", "1111", ""), l.vol("d", "ext4", "2222", "")]);
    l.linux("u", "Ubuntu", "1111", "UUID=AB-CD /boot/efi vfat umask=0077 0 1\n");
    l.put("e/EFI/ubuntu/shimx64.efi", efi("\nshim,4,"));
    l.put("e/EFI/ubuntu/grubx64.efi", efi("\ngrub,4,/EFI/ubuntu\0"));
    l.put("e/EFI/ubuntu/grub.cfg", stub("1111"));
    // restes : un chargeur vers un volume disparu, un menu orphelin
    l.put("e/EFI/vieux/grubx64.efi", efi("\ngrub,4,"));
    l.put("e/EFI/vieux/grub.cfg", stub("9999"));
    l.put("d/boot/grub/grub.cfg", "menuentry 'x' {\n linux /vmlinuz root=UUID=9999\n}\n");
    m.nvram = Some(vec![Boot { name: "ubuntu".into(), active: true, partuuid: "pu-e".into(), file: "\\EFI\\ubuntu\\shimx64.efi".into(), num: 0 }]);
    m.ordered = 1;
    let r = report(&m);
    let u = of(&r, "Ubuntu");
    assert!(u.cut().is_none() && u.worst() == State::Ok, "{:?}", u.steps);
    let stray = r.stray.join("\n");
    assert!(stray.contains("vieux") && stray.contains("9999") && stray.contains("d : /boot/grub/grub.cfg"), "{stray}");
    assert_eq!(r.stray.len(), 2, "{stray}");

    // le volume a changé d'UUID (cloné, reformaté…) : le renvoi ne mène plus nulle part
    m.vols[1].uuid = "3333".into();
    let c = report(&m);
    let c = of(&c, "Ubuntu").cut().unwrap().text.clone();
    assert!(c.contains("1111") && c.contains("n'existe plus"), "{c}");
    m.vols[1].uuid = "1111".into();

    // noyau effacé
    std::fs::remove_file(l.0.join("u/boot/vmlinuz-1")).unwrap();
    assert!(of(&report(&m), "Ubuntu").cut().unwrap().text.contains("noyau absent"));
    l.put("u/boot/vmlinuz-1", "k");

    // plus d'entrée, plus de fichier de secours ; puis un secours qui lance un autre système
    m.nvram = Some(vec![]);
    assert!(of(&report(&m), "Ubuntu").cut().unwrap().text.contains("pas de fichier de secours"));
    l.put("e/EFI/BOOT/BOOTX64.EFI", efi("#### LoaderInfo: systemd-boot"));
    assert!(of(&report(&m), "Ubuntu").cut().unwrap().text.contains("lance autre chose"));
    // sans la mémoire de la carte mère, on ne conclut pas
    m.nvram = None;
    let r = report(&m);
    assert_eq!((of(&r, "Ubuntu").cut().is_none(), of(&r, "Ubuntu").worst()), (true, State::Unknown));
    assert!(text(&m, &r, true).contains("EFI/ubuntu/shimx64.efi"));
}

#[test]
fn un_lien_ne_sort_pas_du_disque() {
    let l = Lab::new("lien");
    let v = l.vol("v", "ext4", "1", "");
    l.put("v/etc/hostname", "client");
    std::os::unix::fs::symlink("/etc/hostname", l.0.join("v/a")).unwrap();
    std::os::unix::fs::symlink("../../../../etc/passwd", l.0.join("v/b")).unwrap();
    std::os::unix::fs::symlink("c", l.0.join("v/c")).unwrap();
    assert_eq!(v.text("", "A").as_deref(), Some("client"), "majuscules ignorées, lien absolu gardé dans le disque");
    assert_eq!((v.find("b"), v.find("c")), (None, None));
}

fn bcd(template: &Path, disk: u32, offset: u64) -> Vec<u8> {
    use hive::{Hive, encode_utf16le, reg};
    let mut h = Hive::load(template).unwrap();
    let mut d = vec![0u8; 0x58];
    (d[16], d[24], d[0x34]) = (6, 0x48, 1);
    d[0x20..0x28].copy_from_slice(&offset.to_le_bytes());
    d[0x38..0x3C].copy_from_slice(&disk.to_le_bytes());
    let mut set = |p: &[&str], n: &str, t: u32, v: &[u8]| {
        for i in 0..p.len() {
            if h.resolve(&p[..=i]).is_err() {
                let up = h.resolve(&p[..i]).unwrap();
                h.add_subkey(&up, p[i]).unwrap();
            }
        }
        let k = h.resolve(p).unwrap();
        if h.values(&k).unwrap().iter().any(|v| v.name == n) {
            h.delete_value(&k, n).unwrap();
        }
        let k = h.resolve(p).unwrap();
        h.add_value(&k, n, t, v).unwrap();
    };
    let z = |s: &str| encode_utf16le(&format!("{s}\0"));
    let id = "{11111111-2222-3333-4444-555555555555}";
    set(&["Objects", id, "Description"], "Type", reg::REG_DWORD, &0x1020_0003u32.to_le_bytes());
    for (e, t, v) in [("11000001", reg::REG_BINARY, d.clone()), ("21000001", reg::REG_BINARY, d), ("12000002", reg::REG_SZ, z("\\Windows\\system32\\winload.exe")), ("12000004", reg::REG_SZ, z("Windows 7"))] {
        set(&["Objects", id, "Elements", e], "Element", t, &v);
    }
    set(&["Objects", "{9dea862c-5cdd-4e70-acc1-f32b344d4795}", "Description"], "Type", reg::REG_DWORD, &0x1010_0002u32.to_le_bytes());
    h.reseal();
    h.data
}

/// BCD_TEMPLATE=…/config/BCD-Template d'un vrai Windows.
#[test]
fn windows_bios() {
    let Some(t) = std::env::var_os("BCD_TEMPLATE").map(PathBuf::from) else { return };
    let l = Lab::new("bios");
    let mut m = machine(false, vec![l.vol("r", "ntfs", "1", "0x7"), l.vol("w", "ntfs", "2", "0x7")]);
    m.disks[0].head = [b"TCPA".to_vec(), vec![0; 506], vec![0x55, 0xAA]].concat();
    assert_eq!(Mbr::of(&m.disks[0].head), Mbr::Windows);
    m.vols[0].active = true;
    m.vols[0].head = "BOOTMGR".encode_utf16().flat_map(u16::to_le_bytes).collect();
    m.vols[1].start = Some(105_906_176);
    for (p, d) in [("r/bootmgr", "x"), ("w/Windows/System32/ntoskrnl.exe", "x"), ("w/Windows/System32/config/SYSTEM", "x"), ("w/Windows/System32/winload.exe", "x")] {
        l.put(p, d);
    }
    l.put("r/Boot/BCD", bcd(&t, 0x9EC4_DAA2, 105_906_176));
    let cut = |m: &Machine| of(&report(m), "Windows").cut().map(|c| c.text.clone()).unwrap_or_default();
    assert_eq!(cut(&m), "");
    m.vols[1].start = Some(209_715_200); // partition déplacée
    assert!(cut(&m).contains("n'existe plus"), "{}", cut(&m));
    m.vols[1].start = Some(105_906_176);
    m.vols[0].active = false;
    assert!(cut(&m).contains("aucune partition marquée active"));
    m.vols[0].active = true;
    std::fs::remove_file(l.0.join("r/Boot/BCD")).unwrap();
    assert!(cut(&m).contains("BCD absent"));
    m.disks[0].head[..4].fill(0);
    assert!(cut(&m).contains("vide"));
}

const G1: &str = "0f0f0f0f-1111-2222-3333-444444444444";
const ESPID: &str = "aaaaaaaa-0000-1111-2222-333333333333";
const WIN: &str = "bbbbbbbb-0000-1111-2222-333333333333";
const DISK: &str = "cccccccc-0000-1111-2222-333333333333";

fn wide(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn all(p: &Path) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    for e in std::fs::read_dir(p).unwrap().flatten() {
        if e.path().is_dir() { out.extend(all(&e.path())) } else { out.insert(e.path(), std::fs::read(e.path()).unwrap()); }
    }
    out
}

/// Refait, recible ou complète un BCD ; et l'annulation rend la partition EFI à l'identique.
#[test]
fn reparer_windows_uefi() {
    let Some(t) = std::env::var_os("BCD_TEMPLATE").map(PathBuf::from) else { return };
    let l = Lab::new("rep");
    let mgr = [efi(""), wide("Microsoft Corporation")].concat();
    let mut m = machine(true, vec![l.vol("e1", "vfat", "ab", ESP), l.vol("w3", "ntfs", "2", "")]);
    m.disks[0].id = DISK.into();
    m.vols[0].partuuid = ESPID.into();
    m.vols[1].partuuid = WIN.into();
    for (p, d) in [("w3/Windows/System32/ntoskrnl.exe", &b"x"[..]), ("w3/Windows/System32/winload.efi", b"x"), ("w3/Windows/System32/fr-FR/winload.efi.mui", b"x"), ("w3/Windows/Boot/EFI/bootmgfw.efi", &mgr), ("w3/Windows/Boot/EFI/fr-FR/bootmgfw.efi.mui", b"langue"), ("w3/Windows/Boot/Fonts/segoe.ttf", b"police")] {
        l.put(p, d);
    }
    l.put("w3/Windows/System32/config/BCD-Template", std::fs::read(&t).unwrap());
    // un Linux range son chargeur au même endroit : on n'y touche pas
    l.put("e1/EFI/ubuntu/grubx64.efi", efi("\ngrub,4,"));
    let esp = l.0.join("e1");
    let before = all(&esp);
    let cut = |m: &Machine| of(&report(m), "Windows").cut().map(|c| c.text.clone()).unwrap_or_default();
    let win_before = all(&l.0.join("w3"));

    // 1. partition EFI sans rien de Windows
    assert!(cut(&m).contains("absent"));
    let r = report(&m);
    assert_eq!(r.fixes.len(), 1);
    r.fixes[0].apply(&m, &esp, "20260101-000001").unwrap();
    assert_eq!(cut(&m), "");
    assert!(report(&m).fixes.is_empty(), "plus rien à réparer");
    for f in ["EFI/Microsoft/Boot/fr-FR/bootmgfw.efi.mui", "EFI/Microsoft/Boot/Fonts/segoe.ttf", "EFI/BOOT/BOOTX64.EFI"] {
        assert!(esp.join(f).exists(), "{f}");
    }
    let mut j = bootfix::fix::last(&esp).unwrap();
    j.undo(&esp).unwrap();
    assert!(bootfix::fix::last(&esp).is_none(), "déjà défaite");
    std::fs::remove_dir_all(esp.join("bootfix")).unwrap();
    assert_eq!(all(&esp), before, "partition EFI rendue à l'identique");

    // 2. la partition de Windows a changé d'identifiant : on recible, le reste du BCD est gardé
    report(&m).fixes[0].apply(&m, &esp, "20260101-000002").unwrap();
    let good = std::fs::read(esp.join("EFI/Microsoft/Boot/BCD")).unwrap();
    m.vols[1].partuuid = G1.into();
    assert!(cut(&m).contains(WIN), "{}", cut(&m));
    let f = report(&m).fixes.remove(0);
    assert_eq!((f.bcd.clone(), f.copy.len()), (Some(bootfix::fix::BcdFix::Retarget(WIN.into())), 0));
    f.apply(&m, &esp, "20260101-000003").unwrap();
    assert_eq!(cut(&m), "");
    let now = std::fs::read(esp.join("EFI/Microsoft/Boot/BCD")).unwrap();
    assert_eq!(now.len(), good.len());
    // deux éléments de 16 octets, et l'en-tête de la ruche
    assert!(now.iter().zip(&good).skip(4096).filter(|(a, b)| a != b).count() <= 32);
    bootfix::fix::last(&esp).unwrap().undo(&esp).unwrap();
    assert_eq!(std::fs::read(esp.join("EFI/Microsoft/Boot/BCD")).unwrap(), good);

    // 3. disque changé seulement (clonage)
    m.vols[1].partuuid = WIN.into();
    m.disks[0].id = G1.into();
    let r = report(&m);
    assert!(of(&r, "Windows").steps.iter().any(|s| s.state == State::Warn && s.text.contains("identifiant du disque")));
    r.fixes[0].apply(&m, &esp, "20260101-000004").unwrap();
    assert!(report(&m).fixes.is_empty());

    // 4. un second Windows, inconnu du BCD : ajouté, sans prendre la place du premier
    let mut w4 = l.vol("w4", "ntfs", "3", "");
    w4.partuuid = "dddddddd-0000-1111-2222-333333333333".into();
    for (p, d) in [("w4/Windows/System32/ntoskrnl.exe", "x"), ("w4/Windows/System32/config/x", "x"), ("w4/Windows/System32/winload.efi", "x")] {
        l.put(p, d);
    }
    m.vols.push(w4);
    let r = report(&m);
    assert_eq!((r.fixes.len(), r.fixes[0].win, r.fixes[0].bcd.clone()), (1, 2, Some(bootfix::fix::BcdFix::Add)));
    r.fixes[0].apply(&m, &esp, "20260101-000005").unwrap();
    let b = bootfix::bcd::Bcd::load(&esp.join("EFI/Microsoft/Boot/BCD"), &m).unwrap();
    assert_eq!(b.entries.iter().map(|e| e.os.clone()).collect::<Vec<_>>(), [bootfix::bcd::Dev::Vol(1), bootfix::bcd::Dev::Vol(2)]);
    assert_eq!(b.default, b.entries[0].id);
    // ce qu'il ne faut pas essayer : Windows à qui il manque son lanceur
    std::fs::remove_file(l.0.join("w4/Windows/System32/winload.efi")).unwrap();
    let r = report(&m);
    assert!(r.fixes.is_empty() && text(&m, &r, false).contains("sfc"));
    assert_eq!(win_before, all(&l.0.join("w3")), "partition de Windows jamais écrite");
}

/// Clone et original branchés ensemble : prévenir, ne rien proposer.
#[test]
fn clone_et_original() {
    let l = Lab::new("jum");
    let mut m = machine(true, vec![l.vol("e1", "vfat", "ab", ESP), l.vol("w3", "ntfs", "2", "")]);
    l.put("w3/Windows/System32/ntoskrnl.exe", "x");
    l.put("w3/Windows/System32/config/x", "x");
    (m.vols[0].partuuid, m.vols[1].partuuid) = (ESPID.into(), WIN.into());
    assert!(m.twins().is_none());
    let mut two = machine(true, vec![]).disks.remove(0);
    two.path = "/dev/y".into();
    m.disks.push(two);
    let mut w = m.vols[1].clone();
    w.disk = 1;
    m.vols.push(w);
    let r = report(&m);
    let t = text(&m, &r, false);
    assert!(r.fixes.is_empty() && t.contains("/dev/x et /dev/y ont les mêmes identifiants"), "{t}");

    // un disque nommé : l'autre n'existe plus, l'ambiguïté non plus
    let part = |p: &str| serde_json::json!({"path": p, "type": "part", "fstype": "ntfs", "partuuid": WIN});
    let disk = |p: &str, n: &str| serde_json::json!({"path": p, "type": "disk", "pttype": "gpt", "model": "VBOX", "serial": n, "children": [part(&format!("{p}1"))]});
    let j = serde_json::json!({"blockdevices": [disk("/dev/zz1", "VB-un"), disk("/dev/zz2", "VB-deux")]});
    let t = Machine::from_lsblk(&j, &[]).twins_text().unwrap();
    assert!(t.contains("sudo bootfix /dev/zz2   VBOX, série VB-deux"), "{t}");
    let one = Machine::from_lsblk(&j, &["/dev/zz2".to_string()]);
    assert!(one.twins().is_none() && one.vols.len() == 1);
}

#[test]
fn guid_aller_retour() {
    for g in [G1, WIN, "c4c61c51-3456-4733-96ad-ae760a41c392"] {
        assert_eq!(bootfix::efi::guid(&bootfix::bcd::raw(g).unwrap()), g);
    }
    // relevé sur un vrai BCD
    assert_eq!(bootfix::bcd::raw("{c4c61c51-3456-4733-96ad-ae760a41c392}").unwrap(), [0x51, 0x1C, 0xC6, 0xC4, 0x56, 0x34, 0x33, 0x47, 0x96, 0xAD, 0xAE, 0x76, 0x0A, 0x41, 0xC3, 0x92]);
    assert!(bootfix::bcd::raw("9ec4daa2").is_none());
}

/// Entrée de la carte mère : proposée à part, et retirée seulement si c'est bien la nôtre.
#[test]
fn entree_carte_mere() {
    let Some(t) = std::env::var_os("BCD_TEMPLATE").map(PathBuf::from) else { return };
    let l = Lab::new("nv");
    let mut m = machine(true, vec![l.vol("e1", "vfat", "ab", ESP), l.vol("w3", "ntfs", "2", "")]);
    m.disks[0].id = DISK.into();
    (m.vols[0].partuuid, m.vols[0].path, m.vols[1].partuuid) = (ESPID.into(), "/dev/nvme0n1p1".into(), WIN.into());
    let mgr = [efi(""), wide("Microsoft Corporation")].concat();
    for (p, d) in [("w3/Windows/System32/ntoskrnl.exe", &b"x"[..]), ("w3/Windows/System32/winload.efi", b"x"), ("w3/Windows/Boot/EFI/bootmgfw.efi", &mgr)] {
        l.put(p, d);
    }
    l.put("w3/Windows/System32/config/BCD-Template", std::fs::read(&t).unwrap());
    m.nvram = Some(Vec::new());
    let esp = l.0.join("e1");
    let f = report(&m).fixes.remove(0);
    assert!(!f.entry && !f.copy.is_empty(), "les fichiers d'abord");
    f.apply(&m, &esp, "1").unwrap();
    let f = report(&m).fixes.remove(0);
    assert!(f.entry && f.copy.is_empty() && f.bcd.is_none());

    // faux efibootmgr : note ce qu'on lui demande
    let bin = l.0.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let (log, db) = (l.0.join("log"), l.0.join("db"));
    std::fs::write(&db, "BootCurrent: 0001\nBootOrder: 0001\nBoot0001* Linux\tHD(1,GPT,ffffffff-0000)\n").unwrap();
    std::fs::write(bin.join("efibootmgr"), format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> {log}\ncase \"$*\" in *-c*) echo 'Boot0003* Windows Boot Manager\tHD(1,GPT,{ESPID})' >> {db};; ''|-v) cat {db};; esac\n", log = log.display(), db = db.display())).unwrap();
    std::process::Command::new("chmod").arg("+x").arg(bin.join("efibootmgr")).status().unwrap();
    // SAFETY : aucun autre test ne lit PATH pour efibootmgr
    unsafe { std::env::set_var("PATH", format!("{}:{}", bin.display(), std::env::var("PATH").unwrap())) };
    f.add_entry(&m, &esp, "2").unwrap();
    let asked = std::fs::read_to_string(&log).unwrap();
    assert!(asked.contains("-p 1 -L Windows Boot Manager -l \\EFI\\Microsoft\\Boot\\bootmgfw.efi"), "{asked}");
    let mut j = bootfix::fix::last(&esp).unwrap();
    assert_eq!(j.v["entries"], serde_json::json!(["0003"]));
    // autre PC : le numéro 3 y est autre chose, on n'y touche pas
    let ours = std::fs::read(&db).unwrap();
    std::fs::write(&db, "Boot0003* Autre\tHD(1,GPT,eeeeeeee-0000)\n").unwrap();
    j.undo(&esp).unwrap();
    assert!(!std::fs::read_to_string(&log).unwrap().contains("-B"));
    std::fs::write(&db, ours).unwrap();
    j.undo(&esp).unwrap();
    assert!(std::fs::read_to_string(&log).unwrap().contains("-b 0003 -B"));
}

/// La vraie sortie de `lsblk`, avec nos colonnes : un arbre, pas une liste à plat où les
/// partitions ne sont rattachées à rien.
#[test]
fn lsblk_rend_un_arbre() {
    let Ok(o) = std::process::Command::new("lsblk").args(bootfix::sys::LSBLK).output() else { return };
    if !o.status.success() {
        return; // trop ancien ou absent
    }
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    for d in j["blockdevices"].as_array().unwrap() {
        assert_ne!(d["type"], "part", "partition hors de son disque : {d}");
    }
    assert!(bootfix::sys::LSBLK[3].starts_with("NAME,"));
}

/// Un seul disque examiné : ce qui est sur les autres n'est pas « absent ».
#[test]
fn disque_nomme_et_les_autres() {
    let j = serde_json::json!({"blockdevices": [
        {"name": "zz1", "path": "/dev/zz1", "type": "disk", "pttype": "gpt", "children": [{"path": "/dev/zz11", "type": "part", "partuuid": WIN, "uuid": "dead-0001"}]},
        {"name": "zz2", "path": "/dev/zz2", "type": "disk", "pttype": "gpt", "ptuuid": DISK},
    ]});
    let mut m = Machine::from_lsblk(&j, &["/dev/zz2".to_string()]);
    let e = |n: &str, p: &str| bootfix::sys::Boot { name: n.into(), partuuid: p.into(), file: "\\EFI\\x.efi".into(), ..Default::default() };
    m.nvram = Some(vec![e("Ici", WIN), e("Parti", G1)]);
    let t = text(&m, &report(&m), false);
    assert!(!t.contains("« Ici »") && t.contains("« Parti » vise une partition absente"), "{t}");
    assert!(t.contains("/dev/zz2 : il a une table de partitions, mais Linux n'y voit aucune partition"), "{t}");
    assert_eq!(m.command("--fix 1"), "sudo bootfix /dev/zz2 --fix 1");
    assert_eq!((m.by_spec("UUID=dead-0001"), m.by_spec("UUID=dead-0002")), (Err(()), Ok(None)));
}

/// Linux sans chargeur : on lance ses outils, s'il les a ; sinon on dit pourquoi on ne fait rien.
#[test]
fn plan_linux() {
    let l = Lab::new("lx");
    let mut m = machine(true, vec![l.vol("e1", "vfat", "AB-1", ESP), l.vol("r2", "ext4", "u-2", "")]);
    (m.vols[0].partuuid, m.vols[1].partuuid) = (ESPID.into(), WIN.into());
    std::fs::create_dir_all(l.0.join("e1/EFI")).unwrap();
    l.put("r2/etc/os-release", "PRETTY_NAME=\"Essai 1\"\n");
    l.put("r2/etc/fstab", "UUID=u-2 / ext4 defaults 0 1\nUUID=AB-1 /boot/efi vfat defaults 0 1\n");
    l.put("r2/etc/default/grub", "");
    l.put("r2/usr/lib/grub/x86_64-efi/modinfo.sh", "");
    let why = |m: &Machine| bootfix::fix::refused(m, &report(m)).into_iter().map(|n| n.1).collect::<Vec<_>>().join("|");
    assert!(why(&m).contains("grub-install manque"), "{}", why(&m));
    l.put("r2/usr/sbin/grub-install", "x");
    l.put("r2/usr/sbin/grub-mkconfig", "x");
    l.put("r2/boot/config-6", "x");
    assert!(why(&m).contains("aucun noyau"), "{}", why(&m));
    l.put("r2/boot/vmlinuz-6", "x");
    let f = report(&m).fixes.remove(0);
    let x = f.linux.clone().unwrap();
    assert!((x.loader, x.menu, f.entry) == (true, true, false) && x.at.esp == "/boot/efi");
    assert!(!f.preview(&m).iter().any(|t| t.contains("Windows")));
    let r = l.0.join("r2");
    assert_eq!(bootfix::lx::home(&r), None);
    l.put("r2/usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed", efi("/EFI/ubuntu"));
    assert_eq!(bootfix::lx::home(&r), Some("ubuntu"));
    // un Linux endormi, où que ce soit : on n'écrit dans aucun
    m.vols[0].fs = "vfat".into();
    let mut swap = l.vol("s3", "swsuspend", "3", "");
    swap.root = None;
    m.vols.push(swap);
    assert!(why(&m).contains("veille prolongée") && report(&m).fixes.is_empty());
}
