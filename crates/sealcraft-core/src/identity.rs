//! Member identities: an age X25519 key for encryption and an Ed25519 key for
//! signing custody-log entries.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::str::FromStr;

use age::secrecy::ExposeSecret;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::util::random_bytes;

const IDENTITY_VERSION: u32 = 1;

/// The public half of a member identity. Safe to share and stored in the log.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicIdentity {
    pub name: String,
    /// age recipient string (`age1...`).
    pub age_recipient: String,
    /// Ed25519 verifying key, hex. This is the member's id in the log.
    pub sign_public: String,
}

impl PublicIdentity {
    pub fn validate(&self) -> Result<()> {
        validate_name(&self.name)?;
        self.recipient()?;
        self.verifying_key()?;
        Ok(())
    }

    // age 0.13 deprecates classic X25519 recipients in favour of post-quantum
    // ones. Vaults made so far use X25519, so it stays until a migration is
    // designed (see README, "Known limitations").
    #[allow(deprecated)]
    pub fn recipient(&self) -> Result<age::x25519::Recipient> {
        age::x25519::Recipient::from_str(&self.age_recipient)
            .map_err(|e| Error::Invalid(format!("invalid age recipient for '{}': {e}", self.name)))
    }

    pub fn verifying_key(&self) -> Result<VerifyingKey> {
        parse_verifying_key(&self.sign_public)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let public: PublicIdentity = serde_json::from_slice(&fs::read(path)?)?;
        public.validate()?;
        Ok(public)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        fs::write(path, serde_json::to_vec_pretty(self)?)?;
        Ok(())
    }
}

pub fn parse_verifying_key(hex_key: &str) -> Result<VerifyingKey> {
    let bytes =
        hex::decode(hex_key).map_err(|_| Error::Invalid("signing key is not valid hex".into()))?;
    let bytes: [u8; 32] = bytes
        .try_into()
        .map_err(|_| Error::Invalid("signing key must be 32 bytes".into()))?;
    VerifyingKey::from_bytes(&bytes)
        .map_err(|_| Error::Invalid("signing key is not a valid Ed25519 point".into()))
}

pub fn verify_signature(key: &VerifyingKey, message: &[u8], sig_hex: &str) -> bool {
    let Ok(bytes) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(signature) = Signature::from_slice(&bytes) else {
        return false;
    };
    key.verify_strict(message, &signature).is_ok()
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name.len() > 64 || name.chars().any(|c| c.is_control()) {
        return Err(Error::Invalid(
            "member name must be 1-64 characters with no control characters".into(),
        ));
    }
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct IdentityFile {
    version: u32,
    name: String,
    age_secret: String,
    sign_secret: String,
}

/// A full member identity, including secret keys.
pub struct Identity {
    name: String,
    age: age::x25519::Identity,
    signing: SigningKey,
}

impl Identity {
    #[allow(deprecated)] // X25519 identity; see `PublicIdentity::recipient`.
    pub fn generate(name: &str) -> Result<Self> {
        validate_name(name)?;
        let seed = random_bytes::<32>()?;
        Ok(Self {
            name: name.to_string(),
            age: age::x25519::Identity::generate(),
            signing: SigningKey::from_bytes(&seed),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The member id used in the log (hex Ed25519 verifying key).
    pub fn id(&self) -> String {
        hex::encode(self.signing.verifying_key().to_bytes())
    }

    pub fn public(&self) -> PublicIdentity {
        PublicIdentity {
            name: self.name.clone(),
            age_recipient: self.age.to_public().to_string(),
            sign_public: self.id(),
        }
    }

    pub(crate) fn age_identity(&self) -> &age::x25519::Identity {
        &self.age
    }

    pub(crate) fn sign(&self, message: &[u8]) -> String {
        hex::encode(self.signing.sign(message).to_bytes())
    }

    /// Writes the secret identity file. On Unix it is created with mode 0600.
    /// The file is NOT passphrase-protected in this version.
    pub fn save(&self, path: &Path) -> Result<()> {
        let file = IdentityFile {
            version: IDENTITY_VERSION,
            name: self.name.clone(),
            age_secret: self.age.to_string().expose_secret().to_string(),
            sign_secret: hex::encode(self.signing.to_bytes()),
        };
        let bytes = serde_json::to_vec_pretty(&file)?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut out = options.open(path)?;
        out.write_all(&bytes)?;
        out.sync_all()?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        let file: IdentityFile = serde_json::from_slice(&fs::read(path)?)?;
        if file.version != IDENTITY_VERSION {
            return Err(Error::Invalid(format!(
                "unsupported identity file version {}",
                file.version
            )));
        }
        validate_name(&file.name)?;
        let age = age::x25519::Identity::from_str(&file.age_secret)
            .map_err(|e| Error::Invalid(format!("invalid age secret key: {e}")))?;
        let seed = hex::decode(&file.sign_secret)
            .map_err(|_| Error::Invalid("signing secret is not valid hex".into()))?;
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| Error::Invalid("signing secret must be 32 bytes".into()))?;
        Ok(Self {
            name: file.name,
            age,
            signing: SigningKey::from_bytes(&seed),
        })
    }
}
