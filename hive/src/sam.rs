//! Spécifique SAM : énumération des comptes, bits de compte (ACB), struct V/F.
//! \SAM\Domains\Account\Users\<RID>  avec valeurs F (flags) et V (nom + hash).

use crate::error::Result;
use crate::hive::Hive;
use crate::records::utf16le;

// Bits de compte (ACB) — mêmes définitions que sam.h de chntpw.
pub const ACB_DISABLED: u16 = 0x0001;
pub const ACB_PWNOTREQ: u16 = 0x0004;
pub const ACB_NORMAL: u16 = 0x0010;
pub const ACB_PWNOEXP: u16 = 0x0200;
pub const ACB_AUTOLOCK: u16 = 0x0400;

const ACB_TABLE: &[(u16, &str)] = &[
    (0x0001, "DISABLED"),
    (0x0002, "HOMDIRREQ"),
    (0x0004, "PWNOTREQ"),
    (0x0008, "TEMPDUP"),
    (0x0010, "NORMAL"),
    (0x0020, "MNS"),
    (0x0040, "DOMTRUST"),
    (0x0080, "WSTRUST"),
    (0x0100, "SVRTRUST"),
    (0x0200, "PWNOEXP"),
    (0x0400, "AUTOLOCK"),
];

/// Décode un masque ACB en noms lisibles.
pub fn acb_names(acb: u16) -> Vec<&'static str> {
    ACB_TABLE.iter().filter(|(b, _)| acb & b != 0).map(|(_, n)| *n).collect()
}

#[derive(Debug, Clone)]
pub struct User {
    pub rid: u32,
    pub name: String,
    pub acb: u16,
    pub nt_hash_present: bool,
    pub lm_hash_present: bool,
}

impl User {
    pub fn disabled(&self) -> bool { self.acb & ACB_DISABLED != 0 }
    pub fn locked(&self) -> bool { self.acb & ACB_AUTOLOCK != 0 }
}

/// Chemin des comptes dans la ruche SAM.
pub const USERS_PATH: &[&str] = &["SAM", "Domains", "Account", "Users"];

/// Énumère tous les comptes avec leur état. Ne touche pas aux hash.
pub fn users(h: &Hive) -> Result<Vec<User>> {
    let users_key = h.resolve(USERS_PATH)?;
    let mut out = Vec::new();
    for (name, off) in h.subkeys(&users_key)? {
        // sous-clés RID = noms hexadécimaux à 8 chiffres ; « Names » est ignoré.
        let rid = match u32::from_str_radix(&name, 16) {
            Ok(r) => r,
            Err(_) => continue,
        };
        let nk = h.read_nk(off)?;
        let vals = h.values(&nk)?;

        let mut acb = 0u16;
        let mut uname = String::new();
        // Ruche à la ReactOS (LiberNT) : pas de struct V, chaque champ est sa propre valeur.
        let mut react_name: Option<String> = None;
        let (mut nt, mut lm) = (false, false);

        for v in &vals {
            match v.name.as_str() {
                "F" if v.data.len() >= 0x3A => {
                    acb = u16::from_le_bytes([v.data[0x38], v.data[0x39]]);
                }
                "V" if v.data.len() >= 0xB0 => {
                    let rd = |o: usize| {
                        u32::from_le_bytes([v.data[o], v.data[o + 1], v.data[o + 2], v.data[o + 3]])
                    };
                    let uoff = rd(0x0C) as usize + 0xCC;
                    let ulen = rd(0x10) as usize;
                    if uoff + ulen <= v.data.len() {
                        uname = utf16le(&v.data[uoff..uoff + ulen]);
                    }
                    lm = rd(0xA0) != 0; // longueur hash LM
                    nt = rd(0xAC) != 0; // longueur hash NT
                }
                // Forme ReactOS / LiberNT : « Name » porte le nom, « NTPwd » / « LMPwd » les hash.
                "Name" => react_name = Some(utf16le(&v.data).trim_end_matches('\0').to_string()),
                "NTPwd" if v.data.len() > 16 => nt = true,
                "LMPwd" if v.data.len() > 16 => lm = true,
                _ => {}
            }
        }
        // Le V (Windows) l'emporte s'il a donné un nom ; sinon on prend celui de ReactOS.
        if uname.is_empty() {
            if let Some(n) = react_name {
                uname = n;
            }
        }

        out.push(User { rid, name: uname, acb, nt_hash_present: nt, lm_hash_present: lm });
    }
    out.sort_by_key(|u| u.rid);
    Ok(out)
}

// ---------------------------------------------------------------------------
// promote : ajouter un utilisateur au groupe Administrators (RID 0x220).
// Édite la valeur C du groupe ET le back-link Members\<domaine>\<rid>.
// ---------------------------------------------------------------------------

use crate::error::Error;

/// RID du groupe intégré Administrators.
pub const ADMINS_ALIAS_RID: u32 = 0x220;

#[derive(Debug, Clone)]
pub struct PromoteOutcome {
    /// SID ajouté à la liste des membres de la valeur C du groupe.
    pub added_to_group: bool,
    /// 0x220 ajouté au back-link Members du membre.
    pub backlink_updated: bool,
    /// Back-link absent (clé ou valeur par défaut manquante) -> nécessite l'ajout de clé/valeur.
    pub backlink_missing: bool,
}

fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

fn find_subslice(hay: &[u8], needle: &[u8]) -> bool {
    needle.len() <= hay.len() && hay.windows(needle.len()).any(|w| w == needle)
}

impl Hive {
    fn account_domain_subauths(&self) -> Result<[u32; 3]> {
        let acct = self.resolve(&["SAM", "Domains", "Account"])?;
        let v = self
            .values(&acct)?
            .into_iter()
            .find(|x| x.name == "V")
            .ok_or_else(|| Error::NotFound("Account\\V".into()))?;
        let d = &v.data;
        if d.len() < 12 {
            return Err(Error::Malformed("Account\\V trop court".into()));
        }
        let t = &d[d.len() - 12..];
        Ok([le32(t, 0), le32(t, 4), le32(t, 8)])
    }

    /// Construit le SID binaire complet (28 o) d'un compte local : S-1-5-21-D1-D2-D3-RID.
    pub fn build_user_sid(&self, rid: u32) -> Result<Vec<u8>> {
        let s = self.account_domain_subauths()?;
        let mut sid = vec![1u8, 5, 0, 0, 0, 0, 0, 5]; // rev=1, count=5, autorité S-1-5
        sid.extend_from_slice(&21u32.to_le_bytes()); // sous-autorité 21
        for x in s {
            sid.extend_from_slice(&x.to_le_bytes());
        }
        sid.extend_from_slice(&rid.to_le_bytes());
        Ok(sid)
    }

    /// Liste les RID membres d'un alias (groupe), lus dans sa valeur C.
    pub fn alias_member_rids(&self, alias_rid: u32) -> Result<Vec<u32>> {
        let key8 = format!("{alias_rid:08X}");
        let grp = self.resolve(&["SAM", "Domains", "Builtin", "Aliases", &key8])?;
        let c = self
            .values(&grp)?
            .into_iter()
            .find(|v| v.name == "C")
            .ok_or_else(|| Error::NotFound("C".into()))?
            .data;
        if c.len() < 0x34 {
            return Err(Error::Malformed("C trop court".into()));
        }
        let start = 0x34 + le32(&c, 0x28) as usize;
        let len = le32(&c, 0x2c) as usize;
        let end = (start + len).min(c.len());
        let mut rids = Vec::new();
        let mut p = start;
        while p + 8 <= end {
            let count = c[p + 1] as usize; // nb de sous-autorités
            let sidlen = 8 + 4 * count;
            if p + sidlen > end {
                break;
            }
            rids.push(le32(&c, p + sidlen - 4)); // dernière sous-autorité = RID
            p += sidlen;
        }
        Ok(rids)
    }

    /// Promeut un utilisateur en administrateur. Idempotent (pas de doublon).
    pub fn promote_to_admin(&mut self, rid: u32) -> Result<PromoteOutcome> {
        // 1) valeur C du groupe 0x220
        let sid = self.build_user_sid(rid)?;
        let key8 = format!("{ADMINS_ALIAS_RID:08X}");
        let grp = self.resolve(&["SAM", "Domains", "Builtin", "Aliases", &key8])?;
        let cv = self
            .values(&grp)?
            .into_iter()
            .find(|v| v.name == "C")
            .ok_or_else(|| Error::NotFound("C".into()))?;
        let vtype = cv.vtype;
        let mut c = cv.data;
        let mem_ofs = le32(&c, 0x28) as usize;
        let mem_len = le32(&c, 0x2c) as usize;
        let mem_cnt = le32(&c, 0x30) as usize;
        let start = 0x34 + mem_ofs;
        let end = start + mem_len;
        if end > c.len() {
            return Err(Error::Malformed("liste de membres hors borne".into()));
        }
        let mut added = false;
        if !find_subslice(&c[start..end], &sid) {
            if end != c.len() {
                return Err(Error::Malformed("la liste de membres n'est pas en fin de valeur C".into()));
            }
            c.extend_from_slice(&sid);
            c[0x2c..0x30].copy_from_slice(&((mem_len + sid.len()) as u32).to_le_bytes());
            c[0x30..0x34].copy_from_slice(&((mem_cnt + 1) as u32).to_le_bytes());
            self.set_value_raw(&grp, "C", vtype, &c)?;
            added = true;
        }

        // 2) back-link Members\<domaine>\<rid8>\(default) : ajouter 0x220 à la liste
        let s = self.account_domain_subauths()?;
        let dom = format!("S-1-5-21-{}-{}-{}", s[0], s[1], s[2]);
        let rid8 = format!("{rid:08X}");
        let path = ["SAM", "Domains", "Builtin", "Aliases", "Members", dom.as_str(), rid8.as_str()];
        let (mut backlink_updated, mut backlink_missing) = (false, false);
        match self.resolve(&path) {
            Ok(mk) => match self.values(&mk)?.into_iter().find(|v| v.name == "(default)") {
                Some(val) => {
                    let vt = val.vtype;
                    let data = val.data;
                    let already = data.chunks_exact(4).any(|ch| le32(ch, 0) == ADMINS_ALIAS_RID);
                    if !already {
                        let mut nd = data.clone();
                        nd.extend_from_slice(&ADMINS_ALIAS_RID.to_le_bytes());
                        self.set_value_raw(&mk, "(default)", vt, &nd)?;
                        backlink_updated = true;
                    }
                }
                None => backlink_missing = true,
            },
            Err(_) => {
                // clé back-link absente : on la crée (l'ajout de clé/valeur existe désormais)
                match self.resolve(&["SAM", "Domains", "Builtin", "Aliases", "Members", &dom]) {
                    Ok(domk) => {
                        let child = self.add_subkey(&domk, &rid8)?;
                        let childnk = self.read_nk(child)?;
                        self.add_value(&childnk, "", 1, &ADMINS_ALIAS_RID.to_le_bytes())?;
                        backlink_updated = true;
                    }
                    Err(_) => backlink_missing = true,
                }
            }
        }

        Ok(PromoteOutcome { added_to_group: added, backlink_updated, backlink_missing })
    }
}

// ---------------------------------------------------------------------------
// demote : retirer un utilisateur du groupe Administrators (inverse de promote).
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct DemoteOutcome {
    pub removed_from_group: bool,
    pub backlink_updated: bool,
}

fn find_subslice_pos(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > hay.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

impl Hive {
    /// Retire un utilisateur des Administrateurs : enlève son SID de la valeur C
    /// (rétrécissement) et `0x220` de son back-link. Idempotent.
    pub fn demote_from_admin(&mut self, rid: u32) -> Result<DemoteOutcome> {
        let sid = self.build_user_sid(rid)?;
        let key8 = format!("{ADMINS_ALIAS_RID:08X}");
        let grp = self.resolve(&["SAM", "Domains", "Builtin", "Aliases", &key8])?;
        let cv = self
            .values(&grp)?
            .into_iter()
            .find(|v| v.name == "C")
            .ok_or_else(|| Error::NotFound("C".into()))?;
        let vtype = cv.vtype;
        let mut c = cv.data;
        let mem_ofs = le32(&c, 0x28) as usize;
        let mem_len = le32(&c, 0x2c) as usize;
        let mem_cnt = le32(&c, 0x30) as usize;
        let start = 0x34 + mem_ofs;
        let end = start + mem_len;
        if end > c.len() {
            return Err(Error::Malformed("liste de membres hors borne".into()));
        }
        let mut removed = false;
        if let Some(rel) = find_subslice_pos(&c[start..end], &sid) {
            let at = start + rel;
            c.drain(at..at + sid.len());
            c[0x2c..0x30].copy_from_slice(&((mem_len - sid.len()) as u32).to_le_bytes());
            c[0x30..0x34].copy_from_slice(&(mem_cnt.saturating_sub(1) as u32).to_le_bytes());
            self.set_value_raw(&grp, "C", vtype, &c)?;
            removed = true;
        }

        // back-link : retirer 0x220 de la liste du membre
        let s = self.account_domain_subauths()?;
        let dom = format!("S-1-5-21-{}-{}-{}", s[0], s[1], s[2]);
        let rid8 = format!("{rid:08X}");
        let mut backlink_updated = false;
        if let Ok(mk) = self.resolve(&["SAM", "Domains", "Builtin", "Aliases", "Members", &dom, &rid8]) {
            if let Some(val) = self.values(&mk)?.into_iter().find(|v| v.name == "(default)") {
                let vt = val.vtype;
                let list: Vec<u32> = val.data.chunks_exact(4).map(|ch| le32(ch, 0)).collect();
                if list.contains(&ADMINS_ALIAS_RID) {
                    let kept: Vec<u8> = list
                        .iter()
                        .filter(|&&r| r != ADMINS_ALIAS_RID)
                        .flat_map(|r| r.to_le_bytes())
                        .collect();
                    self.set_value_raw(&mk, "(default)", vt, &kept)?;
                    backlink_updated = true;
                }
            }
        }
        Ok(DemoteOutcome { removed_from_group: removed, backlink_updated })
    }
}
