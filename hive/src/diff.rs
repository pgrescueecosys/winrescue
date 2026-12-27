//! Diff sémantique entre deux ruches (ex. snapshot au chargement vs ruche courante).
//! Parcourt les deux arbres et compare clés et valeurs. Sert à l'« undo » et à
//! recenser les modifs avant sauvegarde — sans dépendre de la carto SQLite.

use crate::hive::Hive;
use crate::records::Nk;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    KeyAdded,
    KeyRemoved,
    ValueAdded,
    ValueRemoved,
    ValueChanged,
}

impl DiffKind {
    pub fn label(&self) -> &'static str {
        match self {
            DiffKind::KeyAdded => "clé ajoutée",
            DiffKind::KeyRemoved => "clé supprimée",
            DiffKind::ValueAdded => "valeur ajoutée",
            DiffKind::ValueRemoved => "valeur supprimée",
            DiffKind::ValueChanged => "valeur modifiée",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DiffEntry {
    pub kind: DiffKind,
    pub path: String,
    pub value: Option<String>, // nom de la valeur, pour les variantes Value*
}

type Keys = BTreeMap<String, ()>;
type Vals = BTreeMap<(String, String), (u32, Vec<u8>)>;

fn crawl(h: &Hive, nk: &Nk, path: &str, keys: &mut Keys, vals: &mut Vals) {
    keys.insert(path.to_string(), ());
    for v in h.values(nk).unwrap_or_default() {
        vals.insert((path.to_string(), v.name), (v.vtype, v.data));
    }
    for (name, off) in h.subkeys(nk).unwrap_or_default() {
        if let Ok(child) = h.read_nk(off) {
            let cp = if path.is_empty() { name } else { format!("{path}\\{name}") };
            crawl(h, &child, &cp, keys, vals);
        }
    }
}

fn snapshot(h: &Hive) -> (Keys, Vals) {
    let (mut keys, mut vals) = (Keys::new(), Vals::new());
    if let Ok(root) = h.read_nk(h.root_offset()) {
        crawl(h, &root, "", &mut keys, &mut vals);
    }
    (keys, vals)
}

/// Différences menant de `old` à `new`.
pub fn diff(old: &Hive, new: &Hive) -> Vec<DiffEntry> {
    let (ok, ov) = snapshot(old);
    let (nk, nv) = snapshot(new);
    let mut out = Vec::new();

    for k in nk.keys() {
        if !ok.contains_key(k) {
            out.push(DiffEntry { kind: DiffKind::KeyAdded, path: k.clone(), value: None });
        }
    }
    for k in ok.keys() {
        if !nk.contains_key(k) {
            out.push(DiffEntry { kind: DiffKind::KeyRemoved, path: k.clone(), value: None });
        }
    }
    for (key, val) in &nv {
        match ov.get(key) {
            None => out.push(DiffEntry {
                kind: DiffKind::ValueAdded,
                path: key.0.clone(),
                value: Some(key.1.clone()),
            }),
            Some(oldv) if oldv != val => out.push(DiffEntry {
                kind: DiffKind::ValueChanged,
                path: key.0.clone(),
                value: Some(key.1.clone()),
            }),
            _ => {}
        }
    }
    for key in ov.keys() {
        if !nv.contains_key(key) {
            out.push(DiffEntry {
                kind: DiffKind::ValueRemoved,
                path: key.0.clone(),
                value: Some(key.1.clone()),
            });
        }
    }
    out
}
