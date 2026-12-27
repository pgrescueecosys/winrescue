//! Structures d'enregistrements de la ruche et décodage des noms.
//! Les offsets de champs sont documentés ici une fois pour toutes (spec portable).

/// Nœud de clé (`nk`). Offsets internes :
/// 0x02 flags · 0x14 n_sub · 0x1C sub_list · 0x24 n_val · 0x28 val_list · 0x48 name_len · 0x4C name
#[derive(Debug, Clone)]
pub struct Nk {
    /// Offset de la cellule, relatif au début des hbin (HBIN_BASE).
    pub off: u32,
    pub flags: u16,
    /// Dernière modification de la clé (FILETIME brut, 0 = inconnue).
    pub mtime: u64,
    /// Offset de la clé parente (relatif HBIN_BASE).
    pub parent: u32,
    pub n_sub: u32,
    pub sub_list: u32,
    pub n_val: u32,
    pub val_list: u32,
    pub name: String,
}

/// Valeur (`vk`). Offsets internes :
/// 0x02 name_len · 0x04 data_size (bit 31 = inline) · 0x08 data_off · 0x0C type · 0x10 flags · 0x14 name
#[derive(Debug, Clone)]
pub struct Value {
    pub name: String,
    pub vtype: u32,
    pub data: Vec<u8>,
    /// Offset de la cellule vk (relatif HBIN_BASE).
    pub vk_off: u32,
    /// Offset de la cellule de données (relatif HBIN_BASE) ; 0 si inline.
    pub data_off: u32,
    pub inline: bool,
}

/// Nom stocké en Latin-1 si le flag « compressé » est positionné, sinon UTF-16LE.
/// C'est LE point qui réglait les soucis d'encodage de l'ancienne UI chntpw.
pub fn decode_name(raw: &[u8], comp: bool) -> String {
    if comp {
        raw.iter().map(|&b| b as char).collect()
    } else {
        utf16le(raw)
    }
}

pub fn utf16le(raw: &[u8]) -> String {
    let units: Vec<u16> = raw
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    String::from_utf16_lossy(&units)
}

pub fn encode_utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(|u| u.to_le_bytes()).collect()
}

/// Ré-encode un nom en choisissant l'encodage comme Windows, pas en le forçant
/// (c'est l'erreur de chntpw en entrée) : Latin-1 si tout le texte est représentable
/// (`comp = true`), sinon UTF-16LE (`comp = false`). Renvoie `(octets, comp)` —
/// le flag doit être écrit tel quel dans l'enregistrement nk/vk.
pub fn encode_name_auto(s: &str) -> (Vec<u8>, bool) {
    if s.chars().all(|c| (c as u32) <= 0xFF) {
        (s.chars().map(|c| c as u8).collect(), true)
    } else {
        (encode_utf16le(s), false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_latin1() {
        // noms FR : 'é', 'î'… représentables en Latin-1 -> comp
        for s in ["Administrateur", "Invité", "Roy", "utilisateur"] {
            let (b, comp) = encode_name_auto(s);
            assert!(comp, "{s} devrait être Latin-1");
            assert_eq!(decode_name(&b, comp), s);
        }
    }

    #[test]
    fn roundtrip_multibyte() {
        // LE cas qui cassait chntpw : noms non-latins -> doit basculer en UTF-16LE
        for s in ["Администратор", "管理者", "Ωμέγα"] {
            let (b, comp) = encode_name_auto(s);
            assert!(!comp, "{s} devrait être UTF-16LE");
            assert_eq!(decode_name(&b, comp), s);
        }
    }

    #[test]
    fn decode_encode_symetrique() {
        let raw = encode_utf16le("Café ☕ работа");
        assert_eq!(encode_utf16le(&utf16le(&raw)), raw);
    }
}
