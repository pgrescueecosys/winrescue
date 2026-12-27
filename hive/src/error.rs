use std::fmt;

/// Erreurs du cœur. Volontairement simples ; chaque variante dit où ça a cassé.
#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    /// Signature attendue absente (regf, nk, vk, hbin…).
    BadSignature(&'static str),
    /// Chemin / clé / valeur introuvable.
    NotFound(String),
    /// Structure incohérente (offset hors borne, liste inconnue…).
    Malformed(String),
}

pub type Result<T> = std::result::Result<T, Error>;

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Io(e) => write!(f, "io: {e}"),
            Error::BadSignature(s) => write!(f, "signature invalide, attendu {s}"),
            Error::NotFound(s) => write!(f, "introuvable: {s}"),
            Error::Malformed(s) => write!(f, "structure incohérente: {s}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<std::io::Error> for Error {
    fn from(e: std::io::Error) -> Self {
        Error::Io(e)
    }
}
