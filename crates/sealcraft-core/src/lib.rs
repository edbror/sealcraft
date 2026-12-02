//! SealCraft core: a local-first evidence vault.
//!
//! - Files are encrypted with [age](https://age-encryption.org) to every
//!   current member of the vault.
//! - Every action is recorded in an append-only, hash-chained log whose
//!   entries are signed with the acting member's Ed25519 key.
//! - [`Vault::verify`] replays the log and checks every object on disk
//!   against it.
//!
//! This is an unaudited prototype. Do not rely on it for real evidence yet.

pub mod error;
pub mod identity;
pub mod log;
pub mod util;
pub mod vault;

pub use error::{Error, Result};
pub use identity::{Identity, PublicIdentity};
pub use log::{Entry, Event, Replay};
pub use vault::{Meta, OpenReceipt, RekeyOutcome, SealReceipt, Vault, VerifyReport};
