//! Pourquoi ce PC ne démarre-t-il pas ? Suit la chaîne d'amorçage de chaque Windows et de chaque
//! Linux trouvé, sans rien modifier.

pub mod bcd;
pub mod chain;
pub mod efi;
pub mod fix;
pub mod grub;
pub mod lx;
pub mod sys;

use chain::{Report, State};
use sys::Machine;

fn size(n: u64) -> String {
    let g = n as f64 / (1u64 << 30) as f64;
    if g >= 1.0 { format!("{g:.0} Gio") } else { format!("{} Mio", n >> 20) }
}

pub fn mark(s: State) -> &'static str {
    match s {
        State::Ok => "✓",
        State::Unknown => "?",
        State::Warn => "!",
        State::Bad => "✗",
    }
}

/// Rapport lisible. `all` : l'inventaire complet des chargeurs et des menus.
pub fn text(m: &Machine, r: &Report, all: bool) -> String {
    let mut s = format!("bootfix {} · diagnostic du démarrage\n\n", env!("CARGO_PKG_VERSION"));
    s.push_str(match (&m.nvram, m.secure) {
        (None, _) => "Linux en cours démarré en BIOS : la mémoire de la carte mère n'est pas visible\n",
        (_, Some(true)) => "Linux en cours démarré en UEFI, Secure Boot actif\n",
        _ => "Linux en cours démarré en UEFI, Secure Boot inactif\n",
    });
    for n in &m.notes {
        s.push_str(&format!("[!] {n}\n"));
    }
    if let Some(t) = m.twins_text() {
        s.push_str(&format!("\n[!] {t}\n"));
    }
    s.push_str("\n== EN BREF ==\n");
    if r.systems.is_empty() {
        s.push_str("Aucun Windows ni Linux trouvé.\n");
    }
    for y in &r.systems {
        let v = match (y.cut(), y.worst()) {
            (Some(c), _) => format!("COUPÉ : {}", c.text),
            (_, State::Warn) => {
                let w: Vec<&str> = y.steps.iter().filter(|x| x.state == State::Warn).map(|x| x.text.as_str()).collect();
                format!("la chaîne tient, mais : {}{}", w[0], if w.len() > 1 { format!(" (et {} autre(s) point(s))", w.len() - 1) } else { String::new() })
            }
            (_, State::Unknown) => "rien de cassé dans ce qui est visible".into(),
            _ => "chaîne complète".into(),
        };
        s.push_str(&format!("{} {} ({}) — {v}\n", mark(y.worst()), y.name, y.place));
    }
    for y in &r.systems {
        s.push_str(&format!("\n== {} ({}, {}) ==\n", y.name, y.place, if y.uefi { "UEFI" } else { "BIOS" }));
        let cut = y.steps.iter().position(|x| x.state == State::Bad);
        for (n, x) in y.steps.iter().enumerate() {
            s.push_str(&format!("  {} {}{}\n", mark(x.state), x.text, if Some(n) == cut { "   <== ici" } else { "" }));
        }
    }
    let no = fix::refused(m, r);
    if !r.fixes.is_empty() || !no.is_empty() {
        s.push_str("\n== RÉPARATIONS ==\n");
        for (n, f) in r.fixes.iter().enumerate() {
            s.push_str(&format!("  {}. {} ({})   →  {}\n", n + 1, f.name, m.vols[f.win].name(), m.command(&format!("--fix {}", n + 1))));
            for l in f.preview(m) {
                s.push_str(&format!("       - {l}\n"));
            }
        }
        for fix::No(n, why) in no {
            s.push_str(&format!("  {n} : pas réparable par bootfix, {why}\n"));
        }
    }
    if !r.stray.is_empty() {
        s.push_str("\n== À SAVOIR (rien n'est à supprimer sans vérifier) ==\n");
        for x in &r.stray {
            s.push_str(&format!("  - {x}\n"));
        }
    }
    s.push_str("\n== DISQUES ==\n");
    for (d, k, of) in &r.mbr {
        let x = &m.disks[*d];
        let of = if of.is_empty() { String::new() } else { format!(", {of}") };
        s.push_str(&format!("{} · {} · {} · {} · amorçage BIOS : {}{of}\n", x.path, size(x.size), if x.model.is_empty() { "modèle inconnu" } else { &x.model }, if x.gpt { "GPT" } else { "MBR" }, k.label()));
        for v in m.vols.iter().filter(|v| v.disk == *d) {
            let mut t = vec![v.name().to_string(), size(v.size), if v.fs.is_empty() { "sans système de fichiers".into() } else { v.fs.clone() }];
            if !v.label.is_empty() {
                t.push(format!("« {} »", v.label));
            }
            if v.esp() {
                t.push("partition EFI".into());
            }
            if v.active {
                t.push("active".into());
            }
            s.push_str(&format!("    {}\n", t.join(" · ")));
        }
    }
    if all {
        s.push_str("\n== CHARGEURS EFI ==\n");
        for l in &r.loaders {
            s.push_str(&format!("  {} : /{} · {}{}\n", m.vols[l.vol].name(), l.file, l.kind.label(), l.to.text(m)));
        }
        s.push_str("\n== MENUS GRUB ==\n");
        for x in &r.menus {
            let what = match (&x.of, x.stub) {
                (_, true) => "simple renvoi vers un autre menu".to_string(),
                (Some(n), _) => format!("menu de {n}"),
                _ => "sans propriétaire".into(),
            };
            let by = if x.by.is_empty() { if x.stub { String::new() } else { " · lu par personne".into() } } else { format!(" · lu par {}", x.by.join(", ")) };
            s.push_str(&format!("  {} · {what}{by}\n", x.file));
        }
        if let Some(nv) = &m.nvram {
            s.push_str("\n== CARTE MÈRE ==\n");
            for (n, b) in nv.iter().enumerate() {
                let rank = if n < m.ordered { format!("{}.", n + 1) } else { "hors ordre".into() };
                let v = m.by_partuuid(&b.partuuid).map_or(String::new(), |v| format!(" {} :", m.vols[v].name()));
                s.push_str(&format!("  {rank} « {} »{v} {}{}\n", b.name, b.file, if b.active { "" } else { " (désactivée)" }));
            }
        }
    }
    s
}
