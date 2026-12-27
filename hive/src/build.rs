//! Ruche reconstruite en mémoire à partir de ses clés et valeurs (capture regsnap), pour la lire
//! avec les mêmes fonctions qu'une vraie. **À ne jamais écrire sur un Windows** : elle tient dans
//! un seul bloc géant, sans droits d'accès ni classes, que Windows refuserait.

use crate::hive::{Hive, HBIN_BASE, NONE};
use crate::records::encode_name_auto;
use std::collections::HashMap;

/// Chemin de la clé depuis la racine (vide : la racine), date de modification.
pub type Key = (String, u64);
/// Chemin de la clé, nom, type, données.
pub type Val = (String, String, u32, Vec<u8>);

/// Au-delà, une liste de sous-clés est coupée en plusieurs (compteur sur 16 bits).
const LIST_MAX: usize = 30_000;

struct Out(Vec<u8>);

impl Out {
    /// Nouvelle cellule remplie de zéros ; renvoie son décalage relatif.
    fn cell(&mut self, len: usize) -> u32 {
        let at = self.0.len();
        let size = (len + 4).next_multiple_of(8);
        self.0.resize(at + size, 0);
        self.0[at..at + 4].copy_from_slice(&(-(size as i32)).to_le_bytes());
        (at - HBIN_BASE) as u32
    }
    fn put(&mut self, rel: u32, off: usize, d: &[u8]) {
        let o = HBIN_BASE + rel as usize + 4 + off;
        self.0[o..o + d.len()].copy_from_slice(d);
    }
    fn u32(&mut self, rel: u32, off: usize, v: u32) {
        self.put(rel, off, &v.to_le_bytes());
    }
}

/// `None` : aucune clé. Une clé dont le parent manque est rattachée à un parent recréé vide.
pub fn build(keys: Vec<Key>, vals: Vec<Val>) -> Option<Hive> {
    if keys.is_empty() {
        return None;
    }
    // (nom, date, sous-clés, valeurs)
    struct Node {
        name: String,
        mtime: u64,
        kids: Vec<usize>,
        vals: Vec<usize>,
    }
    let new = |name: &str| Node { name: name.into(), mtime: 0, kids: Vec::new(), vals: Vec::new() };
    let mut nodes = vec![new("ROOT")];
    let mut at: HashMap<String, usize> = HashMap::from([(String::new(), 0)]);
    fn index(path: &str, nodes: &mut Vec<Node>, at: &mut HashMap<String, usize>, new: &dyn Fn(&str) -> Node) -> usize {
        if let Some(&i) = at.get(path) {
            return i;
        }
        let (up, name) = path.rsplit_once('\\').unwrap_or(("", path));
        let parent = index(up, nodes, at, new);
        nodes.push(new(name));
        let i = nodes.len() - 1;
        nodes[parent].kids.push(i);
        at.insert(path.to_string(), i);
        i
    }
    for (p, t) in &keys {
        let i = index(p, &mut nodes, &mut at, &new);
        nodes[i].mtime = *t;
    }
    for (n, v) in vals.iter().enumerate() {
        let i = index(&v.0, &mut nodes, &mut at, &new);
        nodes[i].vals.push(n);
    }

    let mut out = Out(vec![0; HBIN_BASE + 0x20]);
    let names: Vec<(Vec<u8>, bool)> = nodes.iter().map(|n| encode_name_auto(&n.name)).collect();
    let cells: Vec<u32> = names.iter().map(|n| out.cell(0x4C + n.0.len())).collect();
    let mut parent = vec![NONE; nodes.len()];
    for (i, n) in nodes.iter().enumerate() {
        for &k in &n.kids {
            parent[k] = cells[i];
        }
    }
    for (i, n) in nodes.iter().enumerate() {
        let c = cells[i];
        let (name, comp) = &names[i];
        let flags = if *comp { 0x20u16 } else { 0 } | if i == 0 { 0x0C } else { 0 };
        out.put(c, 0, b"nk");
        out.put(c, 0x02, &flags.to_le_bytes());
        out.put(c, 0x04, &n.mtime.to_le_bytes());
        out.u32(c, 0x10, parent[i]);
        out.u32(c, 0x14, n.kids.len() as u32);
        out.u32(c, 0x24, n.vals.len() as u32);
        for o in [0x1C, 0x20, 0x28, 0x2C, 0x30] {
            out.u32(c, o, NONE);
        }
        out.put(c, 0x48, &(name.len() as u16).to_le_bytes());
        out.put(c, 0x4C, name);
        if !n.kids.is_empty() {
            let lists: Vec<u32> = n.kids.chunks(LIST_MAX).map(|k| list(&mut out, b"li", &k.iter().map(|&k| cells[k]).collect::<Vec<_>>())).collect();
            let l = if lists.len() == 1 { lists[0] } else { list(&mut out, b"ri", &lists) };
            out.u32(c, 0x1C, l);
        }
        if !n.vals.is_empty() {
            let l = out.cell(n.vals.len() * 4);
            for (j, &v) in n.vals.iter().enumerate() {
                let vk = value(&mut out, &vals[v]);
                out.u32(l, j * 4, vk);
            }
            out.u32(c, 0x28, l);
        }
    }

    let end = out.0.len().next_multiple_of(0x1000);
    // le reste du bloc est une cellule libre
    let left = end - out.0.len();
    let tail = out.0.len();
    out.0.resize(end, 0);
    if left >= 4 {
        out.0[tail..tail + 4].copy_from_slice(&(left as i32).to_le_bytes());
    }
    let mut d = out.0;
    let size = (end - HBIN_BASE) as u32;
    d[..4].copy_from_slice(b"regf");
    for (o, v) in [(0x04, 1u32), (0x08, 1), (0x14, 1), (0x18, 5), (0x20, 1), (0x24, cells[0]), (0x28, size), (0x2C, 1)] {
        d[o..o + 4].copy_from_slice(&v.to_le_bytes());
    }
    d[HBIN_BASE..HBIN_BASE + 4].copy_from_slice(b"hbin");
    d[HBIN_BASE + 8..HBIN_BASE + 12].copy_from_slice(&size.to_le_bytes());
    let mut h = Hive { data: d, replayed: 0, unclean: false };
    h.reseal();
    Some(h)
}

fn list(out: &mut Out, sig: &[u8], items: &[u32]) -> u32 {
    let l = out.cell(4 + items.len() * 4);
    out.put(l, 0, sig);
    out.put(l, 2, &(items.len() as u16).to_le_bytes());
    for (i, v) in items.iter().enumerate() {
        out.u32(l, 4 + i * 4, *v);
    }
    l
}

fn value(out: &mut Out, (_, name, vtype, data): &Val) -> u32 {
    // la valeur par défaut n'a pas de nom dans une ruche
    let (name, comp) = if name == "(default)" { (Vec::new(), true) } else { encode_name_auto(name) };
    let vk = out.cell(0x14 + name.len());
    out.put(vk, 0, b"vk");
    out.put(vk, 0x02, &(name.len() as u16).to_le_bytes());
    out.u32(vk, 0x0C, *vtype);
    out.put(vk, 0x10, &(comp as u16).to_le_bytes());
    out.put(vk, 0x14, &name);
    if data.len() <= 4 {
        out.u32(vk, 0x04, 0x8000_0000 | data.len() as u32);
        out.put(vk, 0x08, data);
    } else {
        let c = out.cell(data.len());
        out.put(c, 0, data);
        out.u32(vk, 0x04, data.len() as u32);
        out.u32(vk, 0x08, c);
    }
    vk
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dump(h: &Hive) -> (Vec<Key>, Vec<Val>) {
        let (mut k, mut v) = (Vec::new(), Vec::new());
        let mut todo = vec![(String::new(), h.root_offset())];
        while let Some((p, o)) = todo.pop() {
            let nk = h.read_nk(o).unwrap();
            k.push((p.clone(), nk.mtime));
            v.extend(h.values(&nk).unwrap().into_iter().map(|x| (p.clone(), x.name, x.vtype, x.data)));
            for (n, o) in h.subkeys(&nk).unwrap() {
                todo.push((if p.is_empty() { n } else { format!("{p}\\{n}") }, o));
            }
        }
        k.sort();
        v.sort();
        (k, v)
    }

    #[test]
    fn petite() {
        let d = |n: usize| vec![7u8; n];
        let keys = vec![(String::new(), 9), ("A".into(), 1), ("A\\é漢".into(), 2), ("B\\sans\\parent".into(), 3)];
        let vals = vec![("A".into(), "(default)".into(), 1, d(8)), ("A".into(), "court".into(), 4, d(4)), ("A".into(), "vide".into(), 3, d(0)), ("A\\é漢".into(), "Имя".into(), 3, d(50_000))];
        let h = build(keys, vals.clone()).unwrap();
        assert!(h.integrity().ok && h.coherent());
        let (k, mut v) = dump(&h);
        assert_eq!(k.iter().map(|k| k.0.as_str()).collect::<Vec<_>>(), ["", "A", "A\\é漢", "B", "B\\sans", "B\\sans\\parent"]);
        let mut want = vals;
        want.sort();
        v.sort();
        assert!(v == want);
        assert!(build(vec![], vec![]).is_none());
    }

    #[test]
    fn liste_a_deux_etages() {
        let keys: Vec<Key> = (0..70_000).map(|i| (format!("k{i}"), i)).collect();
        let h = build(keys, vec![]).unwrap();
        assert!(h.coherent());
        assert_eq!(h.resolve(&["K69999"]).unwrap().mtime, 69_999);
    }

    /// Vraie ruche : HIVE_SAM=/chemin
    #[test]
    fn vraie_ruche() {
        let Some(p) = std::env::var_os("HIVE_SAM") else { return };
        let a = dump(&Hive::load(p).unwrap());
        let b = dump(&build(a.0.clone(), a.1.clone()).unwrap());
        assert!(a == b);
    }
}
