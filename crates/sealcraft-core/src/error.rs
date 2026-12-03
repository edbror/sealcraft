use std::io;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    #[error("crypto error: {0}")]
    Crypto(String),
    #[error("{0}")]
    Invalid(String),
    #[error("the custody log failed verification; refusing to continue: {0}")]
    BrokenLog(String),
    #[error("identity '{0}' is not a member of this vault")]
    NotMember(String),
    #[error("this identity file is passphrase-protected; a passphrase is required")]
    PassphraseRequired,
    #[error("could not unlock the identity file: wrong passphrase, or the file is damaged")]
    WrongPassphrase,
    #[error("vault is locked by another process (delete {0} if it is stale)")]
    Locked(String),
}

pub type Result<T> = std::result::Result<T, Error>;
