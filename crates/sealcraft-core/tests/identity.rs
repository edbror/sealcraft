use std::fs;
use std::path::PathBuf;

use sealcraft_core::{Error, Identity, Vault};
use tempfile::TempDir;

fn fixture(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(name)
}

#[test]
fn encrypted_identity_roundtrips() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ana.json");
    let ana = Identity::generate("ana").unwrap();
    ana.save_encrypted(&path, "correct horse").unwrap();

    assert!(Identity::is_encrypted(&path).unwrap());
    // Nothing readable is left in the file.
    let raw = fs::read(&path).unwrap();
    assert!(raw.starts_with(b"age-encryption.org/v1"));
    assert!(!raw.windows(3).any(|w| w == b"ana"));
    assert!(!raw.windows(14).any(|w| w == b"AGE-SECRET-KEY"));

    let loaded = Identity::load_with_passphrase(&path, Some("correct horse")).unwrap();
    assert_eq!(loaded.public(), ana.public());

    // The loaded identity works as the original: it can open what ana sealed.
    let vault = Vault::init(&dir.path().join("vault"), &ana).unwrap();
    let src = dir.path().join("a.txt");
    fs::write(&src, b"hola").unwrap();
    let sealed = vault.seal(&ana, &src, None).unwrap();
    let out = dir.path().join("out.txt");
    vault.open_object(&loaded, &sealed.object_id, &out).unwrap();
    assert_eq!(fs::read(&out).unwrap(), b"hola");
    assert!(vault.verify(None).unwrap().ok);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn wrong_or_missing_passphrase_is_rejected() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ana.json");
    Identity::generate("ana")
        .unwrap()
        .save_encrypted(&path, "correct horse")
        .unwrap();

    let wrong = Identity::load_with_passphrase(&path, Some("battery staple"));
    assert!(matches!(wrong, Err(Error::WrongPassphrase)));
    let missing = Identity::load(&path);
    assert!(matches!(missing, Err(Error::PassphraseRequired)));
}

#[test]
fn damaged_encrypted_identity_is_rejected() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ana.json");
    Identity::generate("ana")
        .unwrap()
        .save_encrypted(&path, "correct horse")
        .unwrap();
    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 1;
    fs::write(&path, bytes).unwrap();
    assert!(Identity::load_with_passphrase(&path, Some("correct horse")).is_err());
}

#[test]
fn empty_passphrase_is_refused_and_nothing_is_written() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ana.json");
    let result = Identity::generate("ana").unwrap().save_encrypted(&path, "");
    assert!(matches!(result, Err(Error::Invalid(_))));
    assert!(!path.exists());
}

#[test]
fn save_encrypted_never_overwrites() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("ana.json");
    fs::write(&path, b"existing").unwrap();
    let result = Identity::generate("ana")
        .unwrap()
        .save_encrypted(&path, "pw");
    assert!(result.is_err());
    assert_eq!(fs::read(&path).unwrap(), b"existing");
}

#[test]
fn plain_v0_identity_file_still_loads() {
    let path = fixture("identity-v0.json");
    assert!(!Identity::is_encrypted(&path).unwrap());
    let identity = Identity::load(&path).unwrap();
    assert_eq!(identity.name(), "fixture-v0");
    // A passphrase offered for a plain file is ignored.
    let again = Identity::load_with_passphrase(&path, Some("unused")).unwrap();
    assert_eq!(again.public(), identity.public());
}
