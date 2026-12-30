//! `grub.cfg` : où il envoie, et ce que ses entrées lancent.

use crate::sys::Machine;

/// Une entrée de menu qui lance un noyau.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Item {
    pub title: String,
    /// UUID du volume où chercher les fichiers.
    pub uuid: String,
    pub kernel: String,
    pub initrd: Vec<String>,
    /// Valeur de `root=`.
    pub root: String,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Cfg {
    pub items: Vec<Item>,
    /// Suite dans un autre fichier : UUID et chemin.
    pub next: Option<(String, String)>,
    /// Entrées rangées dans `loader/entries` (Fedora).
    pub bls: bool,
    /// Entrées qui passent la main à un autre chargeur.
    pub chain: usize,
}

/// Mots d'une ligne ; les guillemets sont retirés.
fn words(l: &str) -> Vec<String> {
    let mut out = Vec::new();
    let (mut w, mut q, mut any) = (String::new(), None, false);
    for c in l.chars() {
        match (c, q) {
            (c, Some(x)) if c == x => q = None,
            ('\'' | '"', None) => (q, any) = (Some(c), true),
            (c, None) if c.is_whitespace() => {
                if any || !w.is_empty() {
                    out.push(std::mem::take(&mut w));
                }
                any = false;
            }
            ('#', None) if w.is_empty() && !any => break,
            _ => w.push(c),
        }
    }
    if any || !w.is_empty() {
        out.push(w);
    }
    out
}

/// Chemin sans son préfixe « ($root) » ou « (hd0,gpt2) ».
fn bare(p: &str) -> String {
    match p.strip_prefix('(').and_then(|x| x.split_once(')')) {
        Some((_, rest)) => rest.to_string(),
        None => p.to_string(),
    }
}

pub fn parse(text: &str) -> Cfg {
    let mut c = Cfg::default();
    let mut uuid = String::new(); // volume courant, hors entrée
    let mut prefix = String::new();
    let mut cur: Option<(Item, i32)> = None;
    for line in text.lines() {
        let w = words(line);
        let Some(first) = w.first().map(String::as_str) else { continue };
        let braces = w.iter().filter(|x| *x == "{").count() as i32 - w.iter().filter(|x| x.starts_with('}')).count() as i32;
        match first {
            "menuentry" => {
                cur = Some((Item { title: w.get(1).cloned().unwrap_or_default(), uuid: uuid.clone(), ..Default::default() }, braces));
                continue;
            }
            "search" | "search.fs_uuid" => {
                let id = if first == "search.fs_uuid" { w.get(1) } else if w.iter().any(|x| x == "--fs-uuid" || x == "-u") { w.last() } else { None };
                if let Some(id) = id.filter(|i| !i.starts_with('-')) {
                    match &mut cur {
                        Some((i, _)) => i.uuid = id.to_lowercase(),
                        None => uuid = id.to_lowercase(),
                    }
                }
            }
            "set" => {
                if let Some(p) = w.get(1).and_then(|x| x.strip_prefix("prefix=")) {
                    prefix = bare(p);
                }
            }
            "configfile" if cur.is_none() => {
                if let Some(p) = w.get(1) {
                    let p = p.replace("${prefix}", "$prefix");
                    let p = p.strip_prefix("$prefix").map(|r| format!("{prefix}{r}")).unwrap_or_else(|| bare(&p));
                    // « ${config_directory}/custom.cfg » : fichier facultatif, pas la suite
                    if !p.contains('$') && !uuid.is_empty() {
                        c.next.get_or_insert((uuid.clone(), p));
                    }
                }
            }
            "blscfg" => c.bls = true,
            _ => {}
        }
        if let Some((i, depth)) = &mut cur {
            match first {
                "linux" | "linuxefi" | "linux16" => {
                    i.kernel = bare(w.get(1).map_or("", |s| s));
                    i.root = w.iter().find_map(|x| x.strip_prefix("root=")).unwrap_or("").to_string();
                }
                "initrd" | "initrdefi" | "initrd16" => i.initrd = w[1..].iter().map(|p| bare(p)).collect(),
                "chainloader" | "ntldr" => c.chain += 1,
                _ => {}
            }
            *depth += braces;
            if *depth <= 0 {
                let (i, _) = cur.take().unwrap_or_default();
                if !i.kernel.is_empty() {
                    c.items.push(i);
                }
            }
        }
    }
    c
}

/// Une entrée `loader/entries/*.conf` (systemd-boot, Fedora). `uuid` : volume où elle se trouve.
pub fn bls(text: &str, uuid: &str) -> Item {
    let mut i = Item { uuid: uuid.to_string(), ..Default::default() };
    for l in text.lines() {
        let Some((k, v)) = l.trim().split_once(char::is_whitespace) else { continue };
        let v = v.trim();
        match k {
            "title" => i.title = v.into(),
            "linux" | "efi" => i.kernel = v.into(),
            "initrd" => i.initrd.push(v.into()),
            "options" => {
                if let Some(r) = v.split_whitespace().find_map(|x| x.strip_prefix("root=")) {
                    i.root = r.into();
                }
            }
            _ => {}
        }
    }
    i
}

/// Ce qu'il manque à une entrée ; vide si tout est là. `None` : rien à vérifier.
pub fn missing(i: &Item, m: &Machine) -> Vec<String> {
    let mut out = Vec::new();
    match m.by_uuid(&i.uuid) {
        None if i.uuid.is_empty() || m.is_elsewhere(&i.uuid) => {}
        None => out.push(format!("cherche le volume {}, absent de ce PC", i.uuid)),
        Some(v) if m.vols[v].root.is_some() => {
            let v = &m.vols[v];
            if v.find(&i.kernel).is_none() {
                out.push(format!("noyau absent : {}", i.kernel));
            }
            for r in i.initrd.iter().filter(|r| !r.contains('$') && v.find(r).is_none()) {
                out.push(format!("initrd absent : {r}"));
            }
        }
        Some(_) => {}
    }
    if let Ok(None) = m.by_spec(&i.root) {
        out.push(format!("racine introuvable : {}", i.root));
    }
    out
}

/// Destination gravée dans un `grubx64.efi` : (UUID, chemin de son dossier).
pub fn embedded(d: &[u8]) -> Option<(String, String)> {
    let at = d.windows(15).position(|w| w == b"search.fs_uuid ")?;
    let t: String = d[at..(at + 400).min(d.len())].iter().take_while(|b| **b != 0).map(|b| *b as char).collect();
    let mut w = t.split_whitespace();
    let id = w.nth(1)?.to_lowercase();
    let p = t.lines().find_map(|l| l.trim().strip_prefix("set prefix="))?;
    Some((id, bare(&p.replace(['\'', '"'], ""))))
}

#[cfg(test)]
mod tests {
    use super::*;

    const STUB: &str = "search.fs_uuid 1111-AA root hd0,gpt2 \nset prefix=($root)'/boot/grub'\nconfigfile $prefix/grub.cfg\n";
    const CFG: &str = r#"
if [ x$feature_platform_search_hint = xy ]; then
  search --no-floppy --fs-uuid --set=root --hint-bios=hd0,gpt2 --hint-efi=hd0,gpt2  1111-aa
else
  search --no-floppy --fs-uuid --set=root 1111-aa
fi
menuentry 'Ubuntu, l''été' --class ubuntu $menuentry_id_option 'gnulinux-x' {
	recordfail
	if [ x$grub_platform = xxen ]; then insmod xzio; fi
	search --no-floppy --fs-uuid --set=root 2222-bb
	linux	/boot/vmlinuz-6.8 root=UUID=2222-bb ro  quiet splash
	initrd	/boot/initrd.img-6.8
}
submenu 'Options avancées' {
	menuentry 'vieux' {
		linux /boot/vmlinuz-6.5 root=/dev/mapper/vg-root ro
	}
}
menuentry 'Windows Boot Manager (on /dev/sda1)' {
	search --no-floppy --fs-uuid --set=root ABCD-0001
	chainloader /EFI/Microsoft/Boot/bootmgfw.efi
}
if [ -f  ${config_directory}/custom.cfg ]; then
  source ${config_directory}/custom.cfg
fi
"#;

    #[test]
    fn renvoi_et_menu() {
        assert_eq!(parse(STUB).next, Some(("1111-aa".into(), "/boot/grub/grub.cfg".into())));
        let c = parse(CFG);
        assert_eq!((c.items.len(), c.chain, &c.next), (2, 1, &None));
        assert_eq!((c.items[0].uuid.as_str(), c.items[0].kernel.as_str(), c.items[0].root.as_str()), ("2222-bb", "/boot/vmlinuz-6.8", "UUID=2222-bb"));
        assert_eq!(c.items[0].initrd, ["/boot/initrd.img-6.8"]);
        assert_eq!((c.items[1].title.as_str(), c.items[1].uuid.as_str()), ("vieux", "1111-aa"), "hérite du volume du dessus");
        let f = parse("search --no-floppy --root-dev-only --fs-uuid --set=dev 33-CC\nset prefix=($dev)/grub2\nexport $prefix\nconfigfile $prefix/grub.cfg\n");
        assert_eq!(f.next, Some(("33-cc".into(), "/grub2/grub.cfg".into())));
    }

    #[test]
    fn entree_bls() {
        let i = bls("title Pop!_OS\nlinux /EFI/Pop_OS-x/vmlinuz.efi\ninitrd /EFI/Pop_OS-x/initrd.img\noptions root=UUID=22 ro quiet\n", "aa");
        assert_eq!((i.title.as_str(), i.kernel.as_str(), i.root.as_str(), i.initrd.len()), ("Pop!_OS", "/EFI/Pop_OS-x/vmlinuz.efi", "UUID=22", 1));
    }
}
