use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use sealcraft_core::log::{line_hash, replay};
use sealcraft_core::{Entry, Error, Event, Identity, Vault};
use tempfile::TempDir;

struct Fixture {
    dir: TempDir,
    vault: Vault,
    ana: Identity,
}

impl Fixture {
    fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let ana = Identity::generate("ana").unwrap();
        let vault = Vault::init(&dir.path().join("vault"), &ana).unwrap();
        Fixture { dir, vault, ana }
    }

    fn file(&self, name: &str, content: &[u8]) -> PathBuf {
        let path = self.dir.path().join(name);
        fs::write(&path, content).unwrap();
        path
    }

    fn out(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn log_path(&self) -> PathBuf {
        self.vault.root().join("log.jsonl")
    }

    fn log_lines(&self) -> Vec<String> {
        fs::read_to_string(self.log_path())
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }

    fn write_log(&self, lines: &[String]) {
        fs::write(self.log_path(), lines.join("\n") + "\n").unwrap();
    }

    fn object_file(&self, id: &str) -> PathBuf {
        self.vault.root().join("objects").join(format!("{id}.age"))
    }
}

fn append_raw(path: &Path, line: &str) {
    let mut file = OpenOptions::new().append(true).open(path).unwrap();
    writeln!(file, "{line}").unwrap();
}

#[test]
fn seal_open_roundtrip_and_clean_verify() {
    let fx = Fixture::new();
    let src = fx.file("contrato.pdf", b"contenido del contrato");
    let receipt = fx
        .vault
        .seal(&fx.ana, &src, Some("firmado".into()))
        .unwrap();
    assert_eq!(receipt.name, "contrato.pdf");
    assert_eq!(receipt.size, 22);

    let dest = fx.out("salida.pdf");
    let opened = fx
        .vault
        .open_object(&fx.ana, &receipt.object_id, &dest)
        .unwrap();
    assert_eq!(fs::read(&dest).unwrap(), b"contenido del contrato");
    assert_eq!(opened.name, "contrato.pdf");

    let report = fx.vault.verify(None).unwrap();
    assert!(report.ok, "{:?}", report.problems);
    assert_eq!(report.entries, 3);
    let kinds: Vec<&str> = fx
        .vault
        .replay()
        .unwrap()
        .entries
        .iter()
        .map(|e| e.event.kind())
        .collect();
    assert_eq!(kinds, ["init", "seal", "open"]);

    // The ciphertext must not contain the plaintext or the file name.
    let raw = fs::read(fx.object_file(&receipt.object_id)).unwrap();
    assert!(!raw.windows(9).any(|w| w == b"contenido"));
    let log = fs::read_to_string(fx.log_path()).unwrap();
    assert!(!log.contains("contrato.pdf"));
}

#[test]
fn open_refuses_to_overwrite() {
    let fx = Fixture::new();
    let src = fx.file("a.txt", b"hola");
    let receipt = fx.vault.seal(&fx.ana, &src, None).unwrap();
    let err = fx
        .vault
        .open_object(&fx.ana, &receipt.object_id, &src)
        .unwrap_err();
    assert!(matches!(err, Error::Invalid(_)));
    assert_eq!(fs::read(&src).unwrap(), b"hola");
}

#[test]
fn objects_are_standard_age_files() {
    let fx = Fixture::new();
    let id_path = fx.out("ana.json");
    fx.ana.save(&id_path).unwrap();
    let src = fx.file("a.txt", b"interoperable");
    let receipt = fx.vault.seal(&fx.ana, &src, None).unwrap();

    // Decrypt with nothing but the age crate and the age secret key.
    let saved: serde_json::Value = serde_json::from_slice(&fs::read(&id_path).unwrap()).unwrap();
    let key = age::x25519::Identity::from_str(saved["age_secret"].as_str().unwrap()).unwrap();
    let file = fs::File::open(fx.object_file(&receipt.object_id)).unwrap();
    let decryptor = age::Decryptor::new(std::io::BufReader::new(file)).unwrap();
    let mut reader = decryptor
        .decrypt(std::iter::once(&key as &dyn age::Identity))
        .unwrap();
    let mut plain = Vec::new();
    reader.read_to_end(&mut plain).unwrap();
    assert_eq!(plain, b"interoperable");
}

#[test]
fn identity_roundtrips_through_disk() {
    let fx = Fixture::new();
    let path = fx.out("id.json");
    fx.ana.save(&path).unwrap();
    let loaded = Identity::load(&path).unwrap();
    assert_eq!(loaded.public(), fx.ana.public());
    // Saving never overwrites an existing identity.
    assert!(fx.ana.save(&path).is_err());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn modified_ciphertext_is_detected_and_not_opened() {
    let fx = Fixture::new();
    let src = fx.file("a.txt", b"evidencia original");
    let receipt = fx.vault.seal(&fx.ana, &src, None).unwrap();

    let path = fx.object_file(&receipt.object_id);
    let mut bytes = fs::read(&path).unwrap();
    let last = bytes.len() - 1;
    bytes[last] ^= 0x01;
    fs::write(&path, bytes).unwrap();

    let report = fx.vault.verify(None).unwrap();
    assert!(!report.ok);
    assert_eq!(report.objects[0].status, "modified");
    let dest = fx.out("out.txt");
    assert!(fx
        .vault
        .open_object(&fx.ana, &receipt.object_id, &dest)
        .is_err());
    assert!(!dest.exists());
}

#[test]
fn missing_and_swapped_objects_are_detected() {
    let fx = Fixture::new();
    let a = fx
        .vault
        .seal(&fx.ana, &fx.file("a.txt", b"uno"), None)
        .unwrap();
    let b = fx
        .vault
        .seal(&fx.ana, &fx.file("b.txt", b"dos"), None)
        .unwrap();

    // Swap the two encrypted files.
    let (pa, pb) = (fx.object_file(&a.object_id), fx.object_file(&b.object_id));
    let tmp = fx.out("swap");
    fs::rename(&pa, &tmp).unwrap();
    fs::rename(&pb, &pa).unwrap();
    fs::rename(&tmp, &pb).unwrap();
    let report = fx.vault.verify(None).unwrap();
    assert!(report.objects.iter().all(|o| o.status == "modified"));

    fs::remove_file(&pa).unwrap();
    let report = fx.vault.verify(None).unwrap();
    assert!(report.objects.iter().any(|o| o.status == "missing"));
}

#[test]
fn edited_log_entry_is_detected() {
    let fx = Fixture::new();
    fx.vault
        .seal(&fx.ana, &fx.file("a.txt", b"uno"), None)
        .unwrap();
    fx.vault
        .seal(&fx.ana, &fx.file("b.txt", b"dos"), None)
        .unwrap();

    let mut lines = fx.log_lines();
    let mut entry: Entry = serde_json::from_str(&lines[1]).unwrap();
    entry.ts += 3600; // Backdate / postdate an entry.
    lines[1] = entry.to_line().unwrap();
    fx.write_log(&lines);

    let report = fx.vault.verify(None).unwrap();
    assert!(!report.ok);
    assert!(report
        .problems
        .iter()
        .any(|p| p.contains("entry 1: invalid signature")));
    assert!(report
        .problems
        .iter()
        .any(|p| p.contains("entry 2: hash chain broken")));
    // A broken log blocks further writes.
    let err = fx
        .vault
        .seal(&fx.ana, &fx.file("c.txt", b"tres"), None)
        .unwrap_err();
    assert!(matches!(err, Error::BrokenLog(_)));
}

#[test]
fn removed_and_reordered_entries_are_detected() {
    let fx = Fixture::new();
    for name in ["a.txt", "b.txt", "c.txt"] {
        fx.vault
            .seal(&fx.ana, &fx.file(name, name.as_bytes()), None)
            .unwrap();
    }
    let original = fx.log_lines();

    let mut removed = original.clone();
    removed.remove(2);
    fx.write_log(&removed);
    assert!(!fx.vault.verify(None).unwrap().ok);

    let mut reordered = original.clone();
    reordered.swap(1, 2);
    fx.write_log(&reordered);
    assert!(!fx.vault.verify(None).unwrap().ok);

    fx.write_log(&original);
    assert!(fx.vault.verify(None).unwrap().ok);
}

#[test]
fn non_canonical_lines_are_rejected() {
    let fx = Fixture::new();
    let lines = fx.log_lines();

    // Same content with an extra field: signature still matches the parsed
    // entry, so only the canonical-form check catches it.
    let padded = lines[0].replacen('{', "{\"extra\":1,", 1);
    fx.write_log(&[padded]);
    let report = fx.vault.verify(None).unwrap();
    assert!(report
        .problems
        .iter()
        .any(|p| p.contains("not in canonical form")));
}

#[test]
fn truncation_needs_an_external_anchor() {
    let fx = Fixture::new();
    fx.vault
        .seal(&fx.ana, &fx.file("a.txt", b"uno"), None)
        .unwrap();
    let b = fx
        .vault
        .seal(&fx.ana, &fx.file("b.txt", b"dos"), None)
        .unwrap();
    let anchored_head = fx.vault.verify(None).unwrap().head;
    assert_eq!(anchored_head, b.head);

    // Cut the last entry off and delete its files: the chain alone still
    // verifies, which is exactly why the head must be anchored elsewhere.
    let mut lines = fx.log_lines();
    lines.pop();
    fx.write_log(&lines);
    fs::remove_file(fx.object_file(&b.object_id)).unwrap();
    fs::remove_file(
        fx.vault
            .root()
            .join("objects")
            .join(format!("{}.meta.age", b.object_id)),
    )
    .unwrap();

    assert!(fx.vault.verify(None).unwrap().ok);
    let report = fx.vault.verify(Some(&anchored_head)).unwrap();
    assert!(!report.ok);
    assert_eq!(report.anchor.unwrap().found_at_seq, None);
}

#[test]
fn anchor_still_matches_after_the_log_grows() {
    let fx = Fixture::new();
    let a = fx
        .vault
        .seal(&fx.ana, &fx.file("a.txt", b"uno"), None)
        .unwrap();
    fx.vault
        .seal(&fx.ana, &fx.file("b.txt", b"dos"), None)
        .unwrap();
    let report = fx.vault.verify(Some(&a.head)).unwrap();
    assert!(report.ok);
    assert_eq!(report.anchor.unwrap().found_at_seq, Some(1));
}

#[test]
fn outsider_cannot_write_or_forge_entries() {
    let fx = Fixture::new();
    let eva = Identity::generate("eva").unwrap();

    let err = fx
        .vault
        .seal(&eva, &fx.file("a.txt", b"uno"), None)
        .unwrap_err();
    assert!(matches!(err, Error::NotMember(_)));

    // Eva writes a correctly chained, correctly signed entry by hand.
    let lines = fx.log_lines();
    let forged = Entry::sign(
        1,
        &line_hash(&lines[0]),
        1_800_000_000,
        &eva,
        Event::MemberAdd {
            member: eva.public(),
        },
    )
    .unwrap();
    append_raw(&fx.log_path(), &forged.to_line().unwrap());

    let report = fx.vault.verify(None).unwrap();
    assert!(!report.ok);
    assert!(report
        .problems
        .iter()
        .any(|p| p.contains("not a member at this point")));
}

#[test]
fn new_member_gets_access_only_after_rekey() {
    let fx = Fixture::new();
    let beto = Identity::generate("beto").unwrap();
    let sealed = fx
        .vault
        .seal(&fx.ana, &fx.file("a.txt", b"antes de beto"), None)
        .unwrap();
    fx.vault.add_member(&fx.ana, beto.public()).unwrap();

    let dest = fx.out("beto.txt");
    assert!(fx
        .vault
        .open_object(&beto, &sealed.object_id, &dest)
        .is_err());

    // Beto cannot rekey what he cannot read.
    let outcome = fx.vault.rekey(&beto).unwrap();
    assert_eq!(outcome.skipped, vec![sealed.object_id.clone()]);

    let outcome = fx.vault.rekey(&fx.ana).unwrap();
    assert_eq!(outcome.rekeyed, vec![sealed.object_id.clone()]);
    fx.vault
        .open_object(&beto, &sealed.object_id, &dest)
        .unwrap();
    assert_eq!(fs::read(&dest).unwrap(), b"antes de beto");

    let report = fx.vault.verify(None).unwrap();
    assert!(report.ok, "{:?}", report.problems);
    // Nothing left to do the second time.
    assert_eq!(fx.vault.rekey(&fx.ana).unwrap().unchanged, 1);
}

#[test]
fn removed_member_is_locked_out_of_new_objects() {
    let fx = Fixture::new();
    let beto = Identity::generate("beto").unwrap();
    fx.vault.add_member(&fx.ana, beto.public()).unwrap();
    fx.vault.remove_member(&fx.ana, "beto").unwrap();

    let sealed = fx
        .vault
        .seal(&fx.ana, &fx.file("a.txt", b"despues de beto"), None)
        .unwrap();
    assert_eq!(sealed.recipients, vec![fx.ana.id()]);

    let err = fx
        .vault
        .open_object(&beto, &sealed.object_id, &fx.out("x"))
        .unwrap_err();
    assert!(matches!(err, Error::NotMember(_)));

    // Even reading the file directly with his key fails.
    let saved = fx.out("beto.json");
    beto.save(&saved).unwrap();
    let json: serde_json::Value = serde_json::from_slice(&fs::read(&saved).unwrap()).unwrap();
    let key = age::x25519::Identity::from_str(json["age_secret"].as_str().unwrap()).unwrap();
    let file = fs::File::open(fx.object_file(&sealed.object_id)).unwrap();
    let decryptor = age::Decryptor::new(std::io::BufReader::new(file)).unwrap();
    assert!(decryptor
        .decrypt(std::iter::once(&key as &dyn age::Identity))
        .is_err());

    assert!(fx.vault.remove_member(&fx.ana, "ana").is_err());
    assert!(fx.vault.verify(None).unwrap().ok);
}

#[test]
fn stale_lock_blocks_writes() {
    let fx = Fixture::new();
    fs::write(fx.vault.root().join(".sealcraft.lock"), b"").unwrap();
    let err = fx
        .vault
        .seal(&fx.ana, &fx.file("a.txt", b"uno"), None)
        .unwrap_err();
    assert!(matches!(err, Error::Locked(_)));
}

#[test]
fn stray_files_are_reported_as_warnings() {
    let fx = Fixture::new();
    fs::write(fx.vault.root().join("objects").join("intruso.bin"), b"x").unwrap();
    let report = fx.vault.verify(None).unwrap();
    assert!(report.ok);
    assert_eq!(report.warnings.len(), 1);
}

#[test]
fn custody_report_lists_events_and_names() {
    let fx = Fixture::new();
    let sealed = fx
        .vault
        .seal(&fx.ana, &fx.file("factura.xml", b"<cfdi/>"), None)
        .unwrap();
    fx.vault
        .open_object(&fx.ana, &sealed.object_id, &fx.out("f.xml"))
        .unwrap();

    let blind = fx.vault.custody_report(None).unwrap();
    assert!(blind.contains("Integrity: **PASS**"));
    assert!(!blind.contains("factura.xml"));

    let named = fx.vault.custody_report(Some(&fx.ana)).unwrap();
    assert!(named.contains("factura.xml"));
    assert!(named.contains("| ana | seal |"));
    assert!(named.contains("| ana | open |"));
}

#[test]
fn replay_survives_hostile_input() {
    let cases: Vec<Vec<String>> = vec![
        vec![],
        vec!["".into()],
        vec!["not json".into()],
        vec!["{}".into()],
        vec![r#"{"seq":0,"prev":"x","ts":0,"actor":"ñandú-ñandú-ñandú","kind":"open","body":{"object_id":"../../etc/passwd"},"sig":"zz"}"#.into()],
        vec![r#"{"seq":18446744073709551615,"prev":"","ts":0,"actor":"","kind":"member_remove","body":{"sign_public":""},"sig":""}"#.into()],
    ];
    for lines in cases {
        let state = replay(&lines);
        assert!(!state.problems.is_empty());
    }
}
