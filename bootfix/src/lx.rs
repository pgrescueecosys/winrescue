//! Réparation d'un Linux en UEFI, avec ses propres outils : `grub-install` pour son chargeur,
//! `update-grub` pour son menu, lancés dans son système (chroot).
//!
//! Règles, en plus de celles de `fix` : jamais de grub.cfg en trop, ce sont les outils de la
//! distribution qui écrivent les leurs, à leur place ; pas de carte mère touchée en passant ; les
//! disques qu'on n'examine pas (la clé, l'original d'un clone) sont invisibles depuis le chroot,
//! sinon ils se retrouveraient dans le menu.

use crate::chain::{Lx, Report, State, has_entry};
use crate::fix::{Fix, Journal, KEEP, free, put, run};
use crate::sys::{Machine, Mounts, Vol, mount};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;

type R<T> = Result<T, String>;

const MENU: &str = "boot/grub/grub.cfg";
/// Au-delà, ce n'est pas un chargeur (noyaux rangés dans la partition EFI).
const BIG: u64 = 16 << 20;

/// Ce qu'on refait dans un Linux.
#[derive(Clone, Debug)]
pub struct LxFix {
    pub at: Lx,
    pub loader: bool,
    pub menu: bool,
}

/// Le programme existe-t-il dans ce Linux ?
fn tool(v: &Vol, sub: &str, name: &str) -> bool {
    ["usr/sbin", "usr/bin", "sbin", "bin"].iter().any(|d| v.find_in(sub, &format!("{d}/{name}")).is_some_and(|p| p.is_file()))
}

pub fn one(m: &Machine, r: &Report, n: usize) -> Result<Option<Fix>, String> {
    let s = &r.systems[n];
    let Some(l) = &s.linux else { return Ok(None) };
    let v = &m.vols[s.vol];
    let Some(esp) = s.esp else {
        return if s.cut().is_some() { Err("sa partition EFI est introuvable. En créer une autre demande de toucher au partitionnement et à fstab : pas géré".into()) } else { Ok(None) };
    };
    let mut f = Fix { name: s.name.clone(), win: s.vol, esp, copy: Vec::new(), bcd: None, linux: None, entry: false, file: String::new(), label: String::new(), notes: Vec::new() };
    if !l.no_loader && !l.bad_menu {
        // tout est là, sauf peut-être l'entrée de la carte mère
        let Some((at, file)) = l.loader.clone().filter(|x| !x.1.to_lowercase().starts_with("efi/boot/")) else { return Ok(None) };
        if has_entry(m, at, &file) != Some(false) {
            return Ok(None);
        }
        (f.esp, f.entry, f.file) = (at, true, format!("/{file}").replace('/', "\\"));
        f.label = s.name.split_whitespace().next().unwrap_or("Linux").to_string();
        f.notes.push("l'entrée va dans la carte mère de CE PC : inutile si le disque vient d'un autre".into());
        return Ok(Some(f));
    }
    if l.systemd_boot || l.grub.is_none() && v.find_in(&l.sub, "etc/default/grub").is_none() {
        return Err("il n'utilise pas GRUB (systemd-boot ou autre) : pas encore géré".into());
    }
    if tool(v, &l.sub, "grub2-install") && !tool(v, &l.sub, "grub-install") {
        return Err("sa distribution (famille Fedora ou SUSE) range son chargeur dans des paquets. Ça se répare dans son système : dnf reinstall 'shim-*' 'grub2-efi-*'".into());
    }
    if l.no_loader && !tool(v, &l.sub, "grub-install") {
        return Err("grub-install manque dans ce Linux".into());
    }
    if l.no_loader && v.find_in(&l.sub, "usr/lib/grub/x86_64-efi/modinfo.sh").is_none() {
        return Err("les fichiers de GRUB pour UEFI manquent dans ce Linux (paquet grub-efi-amd64 ou équivalent)".into());
    }
    if l.bad_menu && !tool(v, &l.sub, "grub-mkconfig") {
        return Err("grub-mkconfig manque dans ce Linux".into());
    }
    let b = &m.vols[l.boot.0];
    if !b.root.as_ref().and_then(|_| b.find_in(&l.boot.1, "")).is_some_and(|d| std::fs::read_dir(d).is_ok_and(|mut x| x.any(|e| e.is_ok_and(|e| e.file_name().to_string_lossy().starts_with("vmlinuz"))))) {
        return Err(format!("aucun noyau dans son dossier /boot ({}) : c'est le paquet du noyau qu'il faut réinstaller, pas le chargeur", b.name()));
    }
    if m.vols.iter().any(|x| x.fs == "swsuspend") {
        return Err("un Linux est en veille prolongée sur ce PC : écrire dans son système l'abîmerait. Démarre-le et éteins-le normalement d'abord".into());
    }
    f.linux = Some(LxFix { at: l.clone(), loader: l.no_loader, menu: l.bad_menu });
    if l.bad_menu && l.grub.is_some() && b.find_in(&l.boot.1, "grub/grub.cfg").is_some() {
        f.notes.push("ce qui a été écrit à la main dans grub.cfg ne sera pas repris (l'ancien est gardé). /etc/default/grub et /etc/grub.d, eux, comptent".into());
    }
    if l.bad_menu {
        f.notes.push("le nouveau menu ne connaîtra que les systèmes des disques cités ci-dessus : si un autre disque de ce PC est débranché, rebranche-le d'abord".into());
    }
    if m.vols.iter().any(|v| v.fs == "bitlocker") {
        f.notes.push("un volume BitLocker est présent : Windows peut demander la clé de récupération au prochain démarrage. Aie-la sous la main AVANT".into());
    }
    Ok(Some(f))
}

impl LxFix {
    pub fn preview(&self, m: &Machine, f: &Fix) -> Vec<String> {
        let mut out = Vec::new();
        if self.loader {
            out.push(format!("remettre son chargeur dans {} : /EFI, avec son propre grub-install (qui rafraîchit aussi ses modules dans /boot/grub)", m.vols[f.esp].name()));
        }
        if self.menu {
            let d: Vec<&str> = m.disks.iter().map(|d| d.path.as_str()).collect();
            out.push(format!("refaire son menu ({} : /{}/grub/grub.cfg) avec son propre update-grub, en regardant : {}", m.vols[self.at.boot.0].name(), self.at.boot.1.trim_matches('/'), d.join(", ")).replace("//", "/"));
        }
        out
    }
}

/// Arborescence d'un Linux, en écriture, démontée quoi qu'il arrive.
struct Tree {
    top: PathBuf,
    /// Nos montages en lecture seule, à remettre à la fin.
    back: Vec<(String, PathBuf, String)>,
}

fn p(x: &Path) -> String {
    x.display().to_string()
}

impl Tree {
    fn new() -> R<Tree> {
        let top = std::env::temp_dir().join(format!("bootfix-linux-{}", std::process::id()));
        std::fs::create_dir(&top).map_err(|e| format!("{} : {e}", p(&top)))?;
        Ok(Tree { top, back: Vec::new() })
    }

    fn add(&mut self, v: &Vol, ours: &Mounts, sub: &str, at: &str) -> R<()> {
        let root = v.root.clone().ok_or("partition illisible")?;
        let to = p(&self.top.join(at));
        if ours.has(&root) {
            self.back.push((v.path.clone(), root.clone(), v.fs.clone()));
            run("umount", &[&p(&root)])?;
            let o = if v.fs == "btrfs" { format!("rw,subvol=/{sub}") } else { "rw".to_string() };
            run("mount", &["-t", &v.fs, "-o", &o, &v.path, &to])?;
            run("mount", &["--make-private", &to]).map(drop)
        } else {
            // le système en cours, ou un volume déjà ouvert par l'utilisateur
            run("mount", &["--bind", &p(&root.join(sub)), &to])?;
            // sans ça, ce qu'on monte dans la copie de « / » se monte aussi dans le vrai
            run("mount", &["--make-private", &to])?;
            let probe = self.top.join(at).join(format!(".bootfix-{}", std::process::id()));
            std::fs::write(&probe, b"").and_then(|_| std::fs::remove_file(&probe)).map_err(|_| format!("{} est déjà monté en lecture seule ({}) : démonte-le et relance", v.path, p(&root)))
        }
    }

    /// Ce qu'il faut à un programme pour tourner là-dedans, et seulement les disques examinés.
    fn furnish(&self, m: &Machine) -> R<()> {
        let at = |s: &str| p(&self.top.join(s));
        for d in ["dev", "proc", "sys", "run", "tmp"] {
            let _ = std::fs::create_dir(self.top.join(d));
        }
        run("mount", &["-t", "proc", "proc", &at("proc")])?;
        // un sysfs neuf : sans la mémoire de la carte mère, que rien ne pourra donc modifier
        run("mount", &["-t", "sysfs", "-o", "ro", "sysfs", &at("sys")])?;
        run("mount", &["-t", "tmpfs", "tmpfs", &at("run")])?;
        run("mount", &["-t", "tmpfs", "tmpfs", &at("tmp")])?;
        run("mount", &["-t", "tmpfs", "-o", "mode=755", "tmpfs", &at("dev")])?;
        if Path::new("/run/udev/data").is_dir() {
            std::fs::create_dir_all(self.top.join("run/udev")).map_err(|e| e.to_string())?;
            run("mount", &["--bind", "/run/udev", &at("run/udev")])?;
        }
        let node = |from: &str, to: &str| {
            let meta = std::fs::metadata(from).map_err(|e| format!("{from} : {e}"))?;
            let (maj, min) = ((meta.rdev() >> 8) & 0xfff, (meta.rdev() & 0xff) | ((meta.rdev() >> 12) & 0xfff00));
            let kind = if meta.mode() & 0o170000 == 0o060000 { "b" } else { "c" };
            let dst = self.top.join(to.trim_start_matches('/'));
            if let Some(d) = dst.parent() {
                std::fs::create_dir_all(d).map_err(|e| e.to_string())?;
            }
            if dst.exists() { Ok(()) } else { run("mknod", &["-m", if kind == "b" { "660" } else { "666" }, &p(&dst), kind, &maj.to_string(), &min.to_string()]).map(drop) }
        };
        for d in ["/dev/null", "/dev/zero", "/dev/full", "/dev/random", "/dev/urandom", "/dev/tty"] {
            node(d, d)?;
        }
        for (a, b) in [("/proc/self/fd", "dev/fd"), ("/proc/self/fd/0", "dev/stdin"), ("/proc/self/fd/1", "dev/stdout"), ("/proc/self/fd/2", "dev/stderr")] {
            let _ = std::os::unix::fs::symlink(a, self.top.join(b));
        }
        for d in m.disks.iter().map(|d| &d.path).chain(m.vols.iter().map(|v| &v.path)) {
            node(d, d)?;
            // /dev/mapper/x est un lien vers /dev/dm-N : les outils veulent parfois l'un, parfois l'autre
            if let Ok(real) = std::fs::canonicalize(d) {
                node(d, &p(&real))?;
            }
        }
        // grub-mkconfig n'écrit root=UUID=… que si ce lien existe ; sinon il fige /dev/sda5
        for (dir, id) in [("by-uuid", (|v: &Vol| v.uuid.clone()) as fn(&Vol) -> String), ("by-partuuid", |v: &Vol| v.partuuid.clone())] {
            let d = self.top.join("dev/disk").join(dir);
            std::fs::create_dir_all(&d).map_err(|e| e.to_string())?;
            for v in m.vols.iter().filter(|v| !id(v).is_empty() && !id(v).contains('/')) {
                let _ = std::os::unix::fs::symlink(&v.path, d.join(id(v)));
            }
        }
        Ok(())
    }

    fn call(&self, args: &[&str]) -> R<String> {
        let o = Command::new("chroot")
            .arg(&self.top)
            .args(args)
            .env_clear()
            .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C.UTF-8")
            .env("HOME", "/root")
            .env("DEBIAN_FRONTEND", "noninteractive")
            .stdin(std::process::Stdio::null())
            .output()
            .map_err(|e| format!("chroot : {e}"))?;
        let t = String::from_utf8_lossy(&o.stderr).trim().to_string();
        if o.status.success() {
            return Ok(t);
        }
        let end: Vec<&str> = t.lines().rev().take(4).collect();
        Err(format!("{} a échoué : {}", args[0], end.into_iter().rev().collect::<Vec<_>>().join(" / ")))
    }
}

impl Drop for Tree {
    fn drop(&mut self) {
        let t = p(&self.top);
        let _ = run("sync", &["-f", &t]);
        if run("umount", &["-R", &t]).is_err() && run("umount", &["-R", "-l", &t]).is_err() && !self.back.is_empty() {
            eprintln!("attention : {t} est resté monté");
        }
        // jamais récursif : si un montage résistait, il ne faut surtout rien effacer dessous
        let _ = std::fs::remove_dir(&self.top);
        for (dev, root, fs) in &self.back {
            if let Err(e) = mount(dev, root, fs) {
                eprintln!("attention : {dev} n'a pas pu être rouvert ({e})");
            }
        }
    }
}

/// Fichiers de la partition EFI, hors Windows et hors nos sauvegardes.
fn files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn walk(root: &Path, d: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for e in std::fs::read_dir(d).into_iter().flatten().flatten() {
            let q = e.path();
            if q.is_dir() {
                if !(d.parent() == Some(root) && e.file_name().eq_ignore_ascii_case("microsoft")) {
                    walk(root, &q, out);
                }
            } else if e.metadata().is_ok_and(|m| m.len() <= BIG) {
                if let (Ok(b), Ok(rel)) = (std::fs::read(&q), q.strip_prefix(root)) {
                    out.insert(rel.to_path_buf(), b);
                }
            }
        }
    }
    let mut out = BTreeMap::new();
    for e in std::fs::read_dir(root).into_iter().flatten().flatten() {
        if e.file_name().eq_ignore_ascii_case("efi") {
            walk(root, &e.path(), &mut out);
        }
    }
    out
}

fn dirs(root: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut todo = vec![root.to_path_buf()];
    while let Some(d) = todo.pop() {
        for q in std::fs::read_dir(&d).into_iter().flatten().flatten().map(|e| e.path()).filter(|q| q.is_dir() && *q != root.join(KEEP)) {
            out.push(q.clone());
            todo.push(q);
        }
    }
    out
}

fn grow(m: &Machine, ours: &Mounts, l: &Lx, vol: usize) -> R<Tree> {
    let mut t = Tree::new()?;
    t.add(&m.vols[vol], ours, &l.sub, "")?;
    if l.boot.0 != vol {
        t.add(&m.vols[l.boot.0], ours, "", "boot")?;
    }
    Ok(t)
}

/// Dossier où ranger le chargeur. Laissé seul, `grub-install` suit le nom de la distribution :
/// un Kubuntu 26.04 partirait dans `kubuntu`, alors que son GRUB signé, l'installateur et l'entrée
/// de la carte mère disent tous `ubuntu`.
pub fn home(root: &Path) -> Option<&'static str> {
    std::fs::read(root.join("usr/lib/grub/x86_64-efi-signed/grubx64.efi.signed")).ok().and_then(|d| crate::chain::baked(&d))
}

/// `esp` : partition EFI montée en écriture. Renvoie ce qu'il faut dire en plus.
pub fn apply(m: &Machine, ours: &Mounts, f: &Fix, x: &LxFix, esp: &Path, stamp: &str) -> R<Vec<String>> {
    let l = &x.at;
    let before = files(esp);
    let had = dirs(esp);
    let need = before.values().map(|b| b.len() as u64 + 32768).sum::<u64>() + (12 << 20);
    if let Some(have) = free(esp).filter(|h| *h < need) {
        return Err(format!("pas assez de place dans la partition EFI : {} Mio nécessaires, {} libres. Rien n'a été modifié", (need >> 20) + 1, have >> 20));
    }
    let mut j = Journal::new(esp, stamp, &f.name)?;
    // les originaux d'abord, tous : c'est l'outil de la distribution qui écrira, pas nous
    if x.loader {
        for (n, (rel, b)) in before.iter().enumerate() {
            let k = format!("{n}.bak");
            j.keep(&k, b)?;
            j.note("files", json!({"path": rel.to_string_lossy(), "kept": k}));
        }
        j.save()?;
    }
    let t = grow(m, ours, l, f.win)?;
    let menu = t.top.join(MENU);
    let old = std::fs::read(&menu).ok();
    if x.menu {
        if let Some(b) = &old {
            j.keep("grub.cfg.bak", b)?;
        }
        let id = |n: usize| m.vols[n].uuid.clone();
        j.v["menu"] = json!({"root": id(f.win), "boot": (l.boot.0 != f.win).then(|| id(l.boot.0)), "sub": l.sub, "kept": old.is_some()});
        j.save()?;
    }
    let mut say = Vec::new();
    let done = (|| -> R<()> {
        t.furnish(m)?;
        let on = t.top.join(l.esp.trim_start_matches('/'));
        std::fs::create_dir_all(&on).map_err(|e| format!("{} : {e}", l.esp))?;
        run("mount", &["--bind", &p(esp), &p(&on)])?;
        if x.loader {
            let (mp, id) = (format!("--efi-directory={}", l.esp), home(&t.top).map(|d| format!("--bootloader-id={d}")));
            let mut a = vec!["grub-install", "--target=x86_64-efi", &mp, "--no-nvram"];
            a.extend(id.as_deref());
            t.call(&a)?;
        }
        if x.menu {
            if tool(&Vol { root: Some(t.top.clone()), ..Default::default() }, "", "update-grub") { t.call(&["update-grub"])? } else { t.call(&["grub-mkconfig", "-o", "/boot/grub/grub.cfg"])? };
            let new = std::fs::read(&menu).map_err(|e| format!("le nouveau menu est illisible : {e}"))?;
            let win = |b: &[u8]| crate::efi::has(&b.to_ascii_lowercase(), b"bootmgfw.efi");
            let here = m.vols[f.esp].find(crate::chain::MGFW).is_some();
            if here && !win(&new) {
                say.push(if old.as_deref().is_some_and(win) {
                    "Windows était dans l'ancien menu et n'est plus dans le nouveau : ce Linux ne cherche pas les autres systèmes (GRUB_DISABLE_OS_PROBER dans /etc/default/grub)".into()
                } else {
                    "Windows n'est pas dans le menu de GRUB : ce Linux ne cherche pas les autres systèmes (GRUB_DISABLE_OS_PROBER dans /etc/default/grub). Il reste accessible par le menu de la carte mère".to_string()
                });
            }
        }
        Ok(())
    })();
    if done.is_err() && x.menu {
        put_menu(&menu, old.as_deref())?;
        j.v["menu"] = Value::Null;
    }
    drop(t);
    if x.loader {
        settle(&mut j, esp, &before, &had)?;
    }
    j.save()?;
    done.map(|_| say)
}

/// Après `grub-install` : le fichier de secours d'un autre reste à lui, et le journal ne garde que
/// ce qui a vraiment changé.
fn settle(j: &mut Journal, esp: &Path, before: &BTreeMap<PathBuf, Vec<u8>>, had: &[PathBuf]) -> R<()> {
    let spare = |q: &Path| q.to_string_lossy().to_lowercase().starts_with("efi/boot/");
    let owned = before.keys().any(|q| q.to_string_lossy().eq_ignore_ascii_case("efi/boot/bootx64.efi"));
    for (q, _) in files(esp).iter().filter(|(q, b)| owned && spare(q) && before.get(*q) != Some(b)) {
        match before.get(q) {
            Some(b) => put(&esp.join(q), b)?,
            None => std::fs::remove_file(esp.join(q)).map_err(|e| format!("{} : {e}", q.display()))?,
        }
    }
    let after = files(esp);
    let all = j.v["files"].as_array().cloned().unwrap_or_default();
    let (keep, drop): (Vec<Value>, Vec<Value>) = all.into_iter().partition(|f| f["path"].as_str().is_some_and(|q| after.get(Path::new(q)) != before.get(Path::new(q))));
    j.v["files"] = json!(keep);
    for q in after.keys().filter(|q| !before.contains_key(*q)) {
        j.note("files", json!({"path": q.to_string_lossy(), "kept": null}));
    }
    for d in dirs(esp).iter().filter(|d| !had.contains(d)) {
        j.note("dirs", json!(d.strip_prefix(esp).unwrap_or(d).to_string_lossy()));
    }
    // le journal d'abord : un original n'est effacé qu'une fois plus cité
    j.save()?;
    for f in drop {
        j.forget(f["kept"].as_str().unwrap_or(""));
    }
    Ok(())
}

fn put_menu(at: &Path, old: Option<&[u8]>) -> R<()> {
    match old {
        Some(b) => {
            let mode = std::fs::metadata(at).map(|m| m.permissions().mode() & 0o777).unwrap_or(0o600);
            put(at, b)?;
            std::fs::set_permissions(at, std::fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())
        }
        None if at.exists() => std::fs::remove_file(at).map_err(|e| e.to_string()),
        None => Ok(()),
    }
}

/// Remet le menu d'origine, s'il avait été refait.
pub fn undo(m: &Machine, ours: &Mounts, j: &Journal) -> R<()> {
    let q = &j.v["menu"];
    let Some(id) = q["root"].as_str() else { return Ok(()) };
    let find = |id: &str| m.by_uuid(id).ok_or(format!("le volume {id} de ce Linux est absent : rebranche son disque"));
    let root = find(id)?;
    let boot = q["boot"].as_str().map(find).transpose()?.unwrap_or(root);
    let old = if q["kept"] == json!(true) { Some(j.read("grub.cfg.bak")?) } else { None };
    let l = Lx { sub: q["sub"].as_str().filter(|s| !s.contains("..")).unwrap_or("").into(), boot: (boot, String::new()), ..Default::default() };
    let t = grow(m, ours, &l, root)?;
    put_menu(&t.top.join(MENU), old.as_deref())
}

/// Un pas du rapport qui n'est pas bon ?
pub fn sick(s: State) -> bool {
    matches!(s, State::Bad | State::Warn)
}
