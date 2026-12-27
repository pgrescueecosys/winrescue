//! CLI des opérations de dépannage et d'édition sur une ruche — pour un live sans écran.
//! Écritures via le cœur `hive` : reseal + backup horodaté automatiques.
//!
//! Comptes (SAM) — <cible> = RID (500 / 0x1f4) OU nom de compte :
//!   hive-cli <ruche> list
//!   hive-cli <ruche> members [alias-rid]     (défaut : Administrateurs 0x220)
//!   hive-cli <ruche> enable-admin
//!   hive-cli <ruche> enable  <cible>
//!   hive-cli <ruche> disable <cible>
//!   hive-cli <ruche> unlock  <cible>
//!   hive-cli <ruche> blank   <cible>
//!   hive-cli <ruche> promote <cible>
//!   hive-cli <ruche> demote  <cible>
//!
//! Registre (toute ruche) — <chemin> séparé par \ ou / depuis la racine :
//!   hive-cli <ruche> ls     <chemin>
//!   hive-cli <ruche> mkkey  <chemin-parent> <nom>
//!   hive-cli <ruche> rmkey  <chemin-parent> <nom>
//!   hive-cli <ruche> addval <chemin-cle> <nom> <valeur-texte>
//!   hive-cli <ruche> delval <chemin-cle> <nom>

use hive::{reg, sam, utf16le, Hive, Nk};
use std::process::exit;

fn usage() -> ! {
    eprintln!("{}", include_str!("usage.txt"));
    exit(2);
}

fn arg(args: &[String], i: usize) -> &str {
    args.get(i).map(String::as_str).unwrap_or_else(|| usage())
}

/// Accepte un RID (décimal / 0xhexa) ou un nom de compte (insensible à la casse).
fn target_rid(h: &Hive, s: &str) -> u32 {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        if let Ok(r) = u32::from_str_radix(hex, 16) {
            return r;
        }
    }
    if let Ok(r) = s.parse::<u32>() {
        return r;
    }
    for u in sam::users(h).unwrap_or_default() {
        if u.name.eq_ignore_ascii_case(s) {
            return u.rid;
        }
    }
    eprintln!("compte introuvable : {s}");
    exit(2);
}

fn resolve_path(h: &Hive, s: &str) -> Nk {
    let parts: Vec<&str> = s.split(['\\', '/']).filter(|p| !p.is_empty()).collect();
    h.resolve(&parts).unwrap_or_else(|e| {
        eprintln!("chemin introuvable : {s} ({e})");
        exit(1);
    })
}

fn name_of(h: &Hive, rid: u32) -> String {
    sam::users(h)
        .unwrap_or_default()
        .into_iter()
        .find(|u| u.rid == rid)
        .map(|u| u.name)
        .unwrap_or_else(|| "(inconnu)".into())
}

/// Convertit (type, texte) en (vtype, octets). type = sz | dword | binary.
fn parse_value(ty: &str, val: &str) -> (u32, Vec<u8>) {
    match ty {
        "sz" => {
            let mut b = hive::encode_utf16le(val);
            b.extend_from_slice(&[0, 0]);
            (reg::REG_SZ, b)
        }
        "dword" => {
            let n = val
                .strip_prefix("0x")
                .and_then(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| val.parse::<u32>().ok())
                .unwrap_or_else(|| {
                    eprintln!("dword invalide : {val}");
                    exit(2);
                });
            (reg::REG_DWORD, n.to_le_bytes().to_vec())
        }
        "binary" => {
            let clean: String = val.chars().filter(|c| !c.is_whitespace()).collect();
            let bytes = (0..clean.len())
                .step_by(2)
                .map(|i| u8::from_str_radix(clean.get(i..i + 2).unwrap_or("x"), 16).ok())
                .collect::<Option<Vec<u8>>>()
                .unwrap_or_else(|| {
                    eprintln!("hex invalide : {val}");
                    exit(2);
                });
            (reg::REG_BINARY, bytes)
        }
        _ => {
            eprintln!("type inconnu : {ty} (sz | dword | binary)");
            exit(2);
        }
    }
}

/// `… | head` ferme le tube : on s'arrête en silence, comme les outils Unix.
fn quiet_pipe() {
    #[cfg(unix)]
    {
        unsafe extern "C" {
            fn signal(sig: i32, handler: usize) -> usize;
        }
        // SIGPIPE (13) → action par défaut (0)
        unsafe {
            signal(13, 0);
        }
    }
}

fn main() {
    quiet_pipe();
    if std::env::args().nth(1).as_deref() == Some("--version") {
        println!("hive-cli {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    let mut args: Vec<String> = std::env::args().collect();
    // option globale --no-backup
    let no_backup = args.iter().any(|a| a == "--no-backup");
    let remount = args.iter().any(|a| a == "--remount");
    let force_mount = args.iter().any(|a| a == "--force-mount");
    let force = args.iter().any(|a| a == "--force");
    args.retain(|a| !matches!(a.as_str(), "--no-backup" | "--remount" | "--force" | "--force-mount"));
    if args.len() < 3 {
        usage();
    }
    let path = &args[1];
    let cmd = args[2].as_str();

    let mut h = Hive::load(path).unwrap_or_else(|e| {
        eprintln!("chargement « {path} » : {e}");
        exit(1);
    });
    if !h.integrity().ok {
        eprintln!("avertissement : contrôle d'intégrité négatif");
    }
    if h.replayed > 0 {
        eprintln!("Windows mal refermé : derniers changements repris de ses journaux");
    } else if h.unclean {
        eprintln!("avertissement : Windows mal refermé, journaux inutilisables : derniers changements absents");
    }

    // ---- commandes en lecture seule ----
    if cmd == "repair" {
        // refermer proprement : Windows refuse de charger une ruche mal refermée dont les journaux
        // sont vides ou perdus (session temporaire, bureau remis à neuf)
        if h.replayed == 0 && !h.unclean {
            if h.integrity().ok && h.coherent() {
                println!("rien à réparer : ruche bien refermée et lisible en entier");
                return;
            }
            eprintln!("ruche bien refermée mais abîmée : pas réparable ainsi");
            exit(1);
        }
        if !h.integrity().ok || !h.coherent() {
            eprintln!("ruche incohérente, journaux inutilisables : pas réparable ainsi, rien n'est écrit");
            exit(1);
        }
        if h.unclean {
            println!("journaux perdus, mais la ruche se lit en entier : refermée en l'état");
        }
    }
    match cmd {
        "list" => {
            println!("{:<20} {:<6} {:<7} {:<4} {}", "Utilisateur", "RID", "RID hex", "NT", "Bits");
            println!("{}", "-".repeat(70));
            for u in sam::users(&h).unwrap_or_default() {
                println!(
                    "{:<20} {:<6} 0x{:<5x} {:<4} {}",
                    u.name, u.rid, u.rid,
                    if u.nt_hash_present { "oui" } else { "non" },
                    sam::acb_names(u.acb).join(" ")
                );
            }
            return;
        }
        "members" => {
            let alias = args.get(3).map(|s| target_rid(&h, s)).unwrap_or(sam::ADMINS_ALIAS_RID);
            match h.alias_member_rids(alias) {
                Ok(rids) => {
                    println!("Membres de l'alias 0x{alias:x} :");
                    for r in rids {
                        println!("  {} (RID {}, 0x{:x})", name_of(&h, r), r, r);
                    }
                }
                Err(e) => {
                    eprintln!("members : {e}");
                    exit(1);
                }
            }
            return;
        }
        "diff" => {
            let other = arg(&args, 3);
            let b = Hive::load(other).unwrap_or_else(|e| {
                eprintln!("chargement « {other} » : {e}");
                exit(1);
            });
            let d = hive::diff(&b, &h); // b = base (ex. .bak), h = ruche courante
            println!("{} différence(s) : {} (courante) vs {} (base)", d.len(), path, other);
            for e in &d {
                match &e.value {
                    Some(v) => println!("  [{}] {}\\{}", e.kind.label(), e.path, v),
                    None => println!("  [{}] {}", e.kind.label(), e.path),
                }
            }
            return;
        }
        "ls" => {
            let nk = resolve_path(&h, arg(&args, 3));
            println!("Sous-clés :");
            for (name, _) in h.subkeys(&nk).unwrap_or_default() {
                println!("  [clé] {name}");
            }
            println!("Valeurs :");
            for v in h.values(&nk).unwrap_or_default() {
                let preview = match v.vtype {
                    reg::REG_SZ | reg::REG_EXPAND_SZ => utf16le(&v.data).trim_end_matches('\0').to_string(),
                    _ => format!("<{} octets, type {}>", v.data.len(), v.vtype),
                };
                println!("  {} = {preview}", v.name);
            }
            return;
        }
        "search" => {
            let term = arg(&args, 3);
            let hits = hive::search(&h, term, 2000);
            println!("{} résultat(s) pour « {term} » :", hits.len());
            for hit in &hits {
                match &hit.value {
                    None => println!("  [clé]    {}", hit.path),
                    Some(name) => {
                        let s = hit.snippet.as_deref().map(|s| format!("  = {s}")).unwrap_or_default();
                        println!("  [valeur] {}\\{}{}", hit.path, name, s);
                    }
                }
            }
            return;
        }
        _ => {}
    }

    // ---- commandes d'écriture ----
    let changed: bool = match cmd {
        "enable-admin" => apply(h.set_account_enabled(500, true), "RID 500 activé"),
        "enable" => {
            let rid = target_rid(&h, arg(&args, 3));
            apply(h.set_account_enabled(rid, true), "compte activé")
        }
        "disable" => {
            let rid = target_rid(&h, arg(&args, 3));
            apply(h.set_account_enabled(rid, false), "compte désactivé")
        }
        "unlock" => {
            let rid = target_rid(&h, arg(&args, 3));
            apply(h.unlock_account(rid), "compte déverrouillé")
        }
        "blank" => {
            let rid = target_rid(&h, arg(&args, 3));
            apply(h.blank_password(rid), "mot de passe blanchi")
        }
        "promote" => {
            let rid = target_rid(&h, arg(&args, 3));
            match h.promote_to_admin(rid) {
                Ok(o) => {
                    println!("promote : groupe={} back-link={}{}", o.added_to_group, o.backlink_updated,
                        if o.backlink_missing { " (back-link manquant)" } else { "" });
                    o.added_to_group || o.backlink_updated
                }
                Err(e) => { eprintln!("promote : {e}"); exit(1); }
            }
        }
        "demote" => {
            let rid = target_rid(&h, arg(&args, 3));
            match h.demote_from_admin(rid) {
                Ok(o) => {
                    println!("demote : groupe={} back-link={}", o.removed_from_group, o.backlink_updated);
                    o.removed_from_group || o.backlink_updated
                }
                Err(e) => { eprintln!("demote : {e}"); exit(1); }
            }
        }
        "mkkey" => {
            let parent = resolve_path(&h, arg(&args, 3));
            let name = arg(&args, 4);
            match h.add_subkey(&parent, name) {
                Ok(off) => { println!("clé créée : {name} (nk@0x{off:x})"); true }
                Err(e) => { eprintln!("mkkey : {e}"); exit(1); }
            }
        }
        "rmkey" => {
            let parent = resolve_path(&h, arg(&args, 3));
            let name = arg(&args, 4);
            match h.delete_subkey(&parent, name) {
                Ok(()) => { println!("clé supprimée : {name}"); true }
                Err(e) => { eprintln!("rmkey : {e}"); exit(1); }
            }
        }
        "addval" => {
            let key = resolve_path(&h, arg(&args, 3));
            let name = arg(&args, 4);
            let (vt, bytes) = parse_value(arg(&args, 5), arg(&args, 6));
            match h.add_value(&key, name, vt, &bytes) {
                Ok(()) => { println!("valeur créée : {name}"); true }
                Err(e) => { eprintln!("addval : {e}"); exit(1); }
            }
        }
        "setval" => {
            let key = resolve_path(&h, arg(&args, 3));
            let name = arg(&args, 4);
            let (vt, bytes) = parse_value(arg(&args, 5), arg(&args, 6));
            match h.set_value_raw(&key, name, vt, &bytes) {
                Ok(()) => { println!("valeur modifiée : {name}"); true }
                Err(e) => { eprintln!("setval : {e}"); exit(1); }
            }
        }
        "repair" => true,
        "delval" => {
            let key = resolve_path(&h, arg(&args, 3));
            let name = arg(&args, 4);
            match h.delete_value(&key, name) {
                Ok(()) => { println!("valeur supprimée : {name}"); true }
                Err(e) => { eprintln!("delval : {e}"); exit(1); }
            }
        }
        _ => usage(),
    };

    if !changed {
        println!("rien à changer — aucune écriture.");
        return;
    }
    if let Some(e) = h.unsafe_to_write(path).filter(|_| !force && cmd != "repair") {
        eprintln!("rien n'est écrit : {e} (--force)");
        exit(1);
    }
    h.reseal();
    let rw = hive::mount::write_access(std::path::Path::new(path), hive::mount::from_flags(remount, force_mount)).unwrap_or_else(|e| {
        eprintln!("rien n'est écrit : {e}");
        exit(1);
    });
    if no_backup {
        match std::fs::write(path, &h.data) {
            Ok(()) => println!("écrit : {path} (sans backup)"),
            Err(e) => { eprintln!("échec sauvegarde : {e}"); drop(rw); exit(1); } // exit ne rendrait pas la lecture seule
        }
    } else {
        match h.save_with_backup(path) {
            Ok(Some(b)) => println!("écrit : {path}\nbackup : {}", b.display()),
            Ok(None) => println!("écrit : {path}"),
            Err(e) => { eprintln!("échec sauvegarde : {e}"); drop(rw); exit(1); } // exit ne rendrait pas la lecture seule
        }
    }
}

fn apply(res: hive::Result<Vec<hive::Change>>, label: &str) -> bool {
    match res {
        Ok(ch) if ch.is_empty() => false,
        Ok(ch) => { println!("{label} ({} octet(s) modifié(s))", ch.len()); true }
        Err(e) => { eprintln!("erreur : {e}"); exit(1); }
    }
}
