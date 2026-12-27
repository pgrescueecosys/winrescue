//! Recherche en mémoire dans une ruche : parcours direct, aucun index externe.
//! Matche les chemins de clés, les noms de valeurs et le texte décodé (types chaîne).
//! Remplace l'ancienne carto SQLite (le parcours est déjà direct, l'index n'apportait rien).

use crate::hive::Hive;
use crate::records::{utf16le, Nk};

#[derive(Debug, Clone)]
pub struct SearchHit {
    pub path: String,
    /// None = correspondance sur une clé ; Some(nom) = sur une valeur.
    pub value: Option<String>,
    pub vtype: Option<u32>,
    /// nk_offset pour une clé, vk_offset pour une valeur.
    pub offset: u32,
    pub snippet: Option<String>,
}

fn text_of(vtype: u32, data: &[u8]) -> Option<String> {
    match vtype {
        1 | 2 => Some(utf16le(data).trim_end_matches('\0').to_string()), // REG_SZ / EXPAND_SZ
        7 => Some(utf16le(data).split('\0').filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" | ")),
        _ => None,
    }
}

fn walk(h: &Hive, nk: &Nk, path: &str, term: &str, out: &mut Vec<SearchHit>, limit: usize) {
    if out.len() >= limit {
        return;
    }
    if path.to_lowercase().contains(term) {
        out.push(SearchHit { path: path.to_string(), value: None, vtype: None, offset: nk.off, snippet: None });
    }
    for v in h.values(nk).unwrap_or_default() {
        if out.len() >= limit {
            return;
        }
        let txt = text_of(v.vtype, &v.data);
        let name_hit = v.name.to_lowercase().contains(term);
        let text_hit = txt.as_deref().map(|t| t.to_lowercase().contains(term)).unwrap_or(false);
        if name_hit || text_hit {
            out.push(SearchHit {
                path: path.to_string(),
                value: Some(v.name),
                vtype: Some(v.vtype),
                offset: v.vk_off,
                snippet: txt,
            });
        }
    }
    for (name, off) in h.subkeys(nk).unwrap_or_default() {
        if out.len() >= limit {
            return;
        }
        if let Ok(child) = h.read_nk(off) {
            let cp = if path.is_empty() { name } else { format!("{path}\\{name}") };
            walk(h, &child, &cp, term, out, limit);
        }
    }
}

/// Recherche insensible à la casse, bornée à `limit` résultats.
pub fn search(h: &Hive, term: &str, limit: usize) -> Vec<SearchHit> {
    let t = term.to_lowercase();
    let mut out = Vec::new();
    if t.is_empty() {
        return out;
    }
    if let Ok(root) = h.read_nk(h.root_offset()) {
        walk(h, &root, "", &t, &mut out, limit);
    }
    out
}
