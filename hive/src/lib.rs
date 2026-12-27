//! `hive` — lecture et édition chirurgicale *offline* de ruches de registre Windows.
//!
//! Cœur UI-agnostique : aucune dépendance externe, aucun effet de bord hors `save`.
//! L'UI (egui, Tauri…) n'en est qu'un consommateur.
//!
//! ```no_run
//! use hive::{Hive, sam};
//! let mut h = Hive::load("SAM").unwrap();
//! for u in sam::users(&h).unwrap() {
//!     println!("{} RID {} {:?}", u.name, u.rid, sam::acb_names(u.acb));
//! }
//! // réactiver l'administrateur intégré (RID 500), édition à taille constante :
//! let changed = h.set_account_enabled(500, true).unwrap();
//! if !changed.is_empty() { h.save_with_backup("SAM").unwrap(); }
//! ```

mod alloc;
pub mod build;
mod diff;
pub mod diskid;
pub mod logs;
pub mod mount;
mod edit;
mod error;
mod hive;
pub mod install;
pub mod keys;
mod ops;
pub mod paged;
mod records;
mod search;
mod tree;
pub mod reg {
    //! Constantes de types de valeurs du registre.
    pub use crate::edit::{REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ};
}
pub mod regfile;
pub mod sam;
pub mod services;
pub mod startup;
pub mod unlock;

pub use diff::{diff, DiffEntry, DiffKind};
pub use error::{Error, Result};
pub use hive::{Hive, Integrity, HBIN_BASE, NONE};
pub use ops::Change;
pub use records::{decode_name, encode_name_auto, encode_utf16le, utf16le, Nk, Value};
pub use search::{search, SearchHit};
