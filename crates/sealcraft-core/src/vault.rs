//! The vault on disk: `sealcraft.json`, `log.jsonl` and `objects/`.
//!
//! Object files are standard age files (X25519 recipients), so they can be
//! decrypted with any age implementation given a member's age key.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::iter;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};
use crate::identity::{Identity, PublicIdentity};
use crate::log::{is_hex, line_hash, replay, Entry, Event, Replay};
use crate::util::{
    now_unix, random_bytes, rfc3339, sha256_file, sha256_hex, HashingReader, HashingWriter,
};

const VAULT_FILE: &str = "sealcraft.json";
const LOG_FILE: &str = "log.jsonl";
const OBJECTS_DIR: &str = "objects";
const LOCK_FILE: &str = ".sealcraft.lock";
const VAULT_VERSION: u32 = 1;
const COMMIT_DOMAIN: &[u8] = b"sealcraft-commit-v1\n";

#[derive(Serialize, Deserialize)]
struct VaultFile {
    format: String,
    version: u32,
    vault_id: String,
}

/// Encrypted per-object metadata. Only members the object is encrypted to can
/// read it.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Meta {
    pub version: u32,
    pub name: String,
    pub size: u64,
    pub plaintext_sha256: String,
    /// Hex salt for the commitment recorded in the log.
    pub salt: String,
    pub note: Option<String>,
    pub sealed_ts: u64,
}

#[derive(Serialize, Clone, Debug)]
pub struct SealReceipt {
    pub object_id: String,
    pub name: String,
    pub size: u64,
    pub ciphertext_sha256: String,
    pub commitment: String,
    pub recipients: Vec<String>,
    pub seq: u64,
    pub head: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct OpenReceipt {
    pub object_id: String,
    pub name: String,
    pub size: u64,
    pub plaintext_sha256: String,
    pub written_to: String,
    pub seq: u64,
}

#[derive(Serialize, Clone, Debug, Default)]
pub struct RekeyOutcome {
    pub rekeyed: Vec<String>,
    /// Objects the acting member cannot decrypt, so could not re-encrypt.
    pub skipped: Vec<String>,
    pub unchanged: usize,
}

#[derive(Serialize, Clone, Debug)]
pub struct ObjectCheck {
    pub object_id: String,
    /// `ok`, `missing`, `modified`, `meta_missing` or `meta_modified`.
    pub status: String,
}

#[derive(Serialize, Clone, Debug)]
pub struct AnchorCheck {
    pub expected: String,
    /// Sequence number of the entry with that hash, if the log contains it.
    pub found_at_seq: Option<u64>,
}

#[derive(Serialize, Clone, Debug)]
pub struct VerifyReport {
    pub ok: bool,
    pub vault_id: String,
    pub entries: u64,
    pub head: String,
    pub members: Vec<PublicIdentity>,
    pub objects: Vec<ObjectCheck>,
    pub problems: Vec<String>,
    pub warnings: Vec<String>,
    pub anchor: Option<AnchorCheck>,
}

struct LockGuard {
    path: PathBuf,
}

impl Drop for LockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub struct Vault {
    root: PathBuf,
}

impl Vault {
    /// Creates a new vault in `root` (which must not already contain one).
    pub fn init(root: &Path, founder: &Identity) -> Result<Self> {
        fs::create_dir_all(root)?;
        if root.join(VAULT_FILE).exists() || root.join(LOG_FILE).exists() {
            return Err(Error::Invalid(format!(
                "{} already contains a vault",
                root.display()
            )));
        }
        fs::create_dir_all(root.join(OBJECTS_DIR))?;
        let vault_id = hex::encode(random_bytes::<16>()?);
        let file = VaultFile {
            format: "sealcraft-vault".into(),
            version: VAULT_VERSION,
            vault_id: vault_id.clone(),
        };
        fs::write(root.join(VAULT_FILE), serde_json::to_vec_pretty(&file)?)?;

        let vault = Vault {
            root: root.to_path_buf(),
        };
        let _lock = vault.lock()?;
        let entry = Entry::sign(
            0,
            crate::log::GENESIS_PREV,
            now_unix(),
            founder,
            Event::Init {
                vault_id,
                founder: founder.public(),
            },
        )?;
        vault.append_line(&entry.to_line()?)?;
        Ok(vault)
    }

    pub fn open(root: &Path) -> Result<Self> {
        let path = root.join(VAULT_FILE);
        if !path.exists() {
            return Err(Error::Invalid(format!(
                "no vault found in {} (run `sealcraft init` first)",
                root.display()
            )));
        }
        let file: VaultFile = serde_json::from_slice(&fs::read(&path)?)?;
        if file.format != "sealcraft-vault" || file.version != VAULT_VERSION {
            return Err(Error::Invalid("unsupported vault format or version".into()));
        }
        Ok(Vault {
            root: root.to_path_buf(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    fn vault_id_on_disk(&self) -> Result<String> {
        let file: VaultFile = serde_json::from_slice(&fs::read(self.root.join(VAULT_FILE))?)?;
        Ok(file.vault_id)
    }

    fn object_path(&self, object_id: &str) -> PathBuf {
        self.root.join(OBJECTS_DIR).join(format!("{object_id}.age"))
    }

    fn meta_path(&self, object_id: &str) -> PathBuf {
        self.root
            .join(OBJECTS_DIR)
            .join(format!("{object_id}.meta.age"))
    }

    fn lock(&self) -> Result<LockGuard> {
        let path = self.root.join(LOCK_FILE);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(_) => Ok(LockGuard { path }),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {
                Err(Error::Locked(path.display().to_string()))
            }
            Err(e) => Err(e.into()),
        }
    }

    fn read_lines(&self) -> Result<Vec<String>> {
        let content = fs::read_to_string(self.root.join(LOG_FILE))?;
        Ok(content.lines().map(str::to_string).collect())
    }

    fn append_line(&self, line: &str) -> Result<()> {
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(self.root.join(LOG_FILE))?;
        file.write_all(line.as_bytes())?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(())
    }

    /// Replays the log without touching object files.
    pub fn replay(&self) -> Result<Replay> {
        Ok(replay(&self.read_lines()?))
    }

    /// Replays the log and fails unless it is intact and `actor` is a member.
    fn replay_for(&self, actor: &Identity) -> Result<Replay> {
        let state = self.replay()?;
        state.require_clean()?;
        if !state.members.contains_key(&actor.id()) {
            return Err(Error::NotMember(actor.name().to_string()));
        }
        Ok(state)
    }

    /// Signs and appends one event. Returns the entry and its hash.
    fn append(
        &self,
        seq: u64,
        prev: &str,
        actor: &Identity,
        event: Event,
    ) -> Result<(Entry, String)> {
        let entry = Entry::sign(seq, prev, now_unix(), actor, event)?;
        let line = entry.to_line()?;
        self.append_line(&line)?;
        Ok((entry, line_hash(&line)))
    }

    pub fn add_member(&self, actor: &Identity, member: PublicIdentity) -> Result<Entry> {
        member.validate()?;
        let _lock = self.lock()?;
        let state = self.replay_for(actor)?;
        if state.members.contains_key(&member.sign_public) {
            return Err(Error::Invalid(format!(
                "'{}' is already a member",
                member.name
            )));
        }
        if state.members.values().any(|m| m.name == member.name) {
            return Err(Error::Invalid(format!(
                "a member named '{}' already exists",
                member.name
            )));
        }
        let (entry, _) = self.append(
            state.entries.len() as u64,
            state.head(),
            actor,
            Event::MemberAdd { member },
        )?;
        Ok(entry)
    }

    /// Removes a member by name or id prefix.
    ///
    /// Removal only affects objects sealed or rekeyed afterwards. The removed
    /// member keeps the ability to decrypt anything already encrypted to them.
    pub fn remove_member(&self, actor: &Identity, query: &str) -> Result<Entry> {
        let _lock = self.lock()?;
        let state = self.replay_for(actor)?;
        let member = find_member(&state, query)?;
        if state.members.len() == 1 {
            return Err(Error::Invalid("cannot remove the last member".into()));
        }
        let (entry, _) = self.append(
            state.entries.len() as u64,
            state.head(),
            actor,
            Event::MemberRemove {
                sign_public: member.sign_public,
            },
        )?;
        Ok(entry)
    }

    /// Encrypts `src` into the vault for all current members.
    pub fn seal(&self, actor: &Identity, src: &Path, note: Option<String>) -> Result<SealReceipt> {
        let is_file = fs::metadata(src)
            .map_err(|e| Error::Invalid(format!("cannot read {}: {e}", src.display())))?
            .is_file();
        if !is_file {
            return Err(Error::Invalid(format!(
                "{} is not a regular file",
                src.display()
            )));
        }
        let _lock = self.lock()?;
        let state = self.replay_for(actor)?;
        let (recipient_ids, recipients) = current_recipients(&state)?;

        let object_id = hex::encode(random_bytes::<16>()?);
        let object_path = self.object_path(&object_id);
        let meta_path = self.meta_path(&object_id);

        let mut reader = HashingReader::new(BufReader::new(File::open(src)?));
        let ciphertext_sha256 = encrypt_to_file(&recipients, &mut reader, &object_path)?;
        let (plaintext_sha256, size) = reader.finish();

        let salt = hex::encode(random_bytes::<32>()?);
        let commitment = commitment(&salt, &plaintext_sha256)?;
        let name = src
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "unnamed".into());
        let meta = Meta {
            version: 1,
            name: name.clone(),
            size,
            plaintext_sha256,
            salt,
            note,
            sealed_ts: now_unix(),
        };
        let meta_bytes = serde_json::to_vec(&meta)?;
        let meta_sha256 = encrypt_to_file(&recipients, &mut meta_bytes.as_slice(), &meta_path)?;

        let seq = state.entries.len() as u64;
        let (_, head) = self.append(
            seq,
            state.head(),
            actor,
            Event::Seal {
                object_id: object_id.clone(),
                ciphertext_sha256: ciphertext_sha256.clone(),
                meta_sha256,
                commitment: commitment.clone(),
                recipients: recipient_ids.clone(),
            },
        )?;

        Ok(SealReceipt {
            object_id,
            name,
            size,
            ciphertext_sha256,
            commitment,
            recipients: recipient_ids,
            seq,
            head,
        })
    }

    /// Decrypts an object's metadata. Does not add a log entry.
    pub fn meta(&self, actor: &Identity, object_id: &str) -> Result<Meta> {
        let state = self.replay_for(actor)?;
        let object_id = resolve_object(&state, object_id)?;
        self.read_meta(&state, actor, &object_id)
    }

    fn read_meta(&self, state: &Replay, actor: &Identity, object_id: &str) -> Result<Meta> {
        let object = &state.objects[object_id];
        let path = self.meta_path(object_id);
        if sha256_file(&path)? != object.meta_sha256 {
            return Err(Error::Invalid(format!(
                "metadata for {object_id} does not match the custody log"
            )));
        }
        let mut bytes = Vec::new();
        decrypt_file(actor, &path)?.read_to_end(&mut bytes)?;
        let meta: Meta = serde_json::from_slice(&bytes)?;
        if commitment(&meta.salt, &meta.plaintext_sha256)? != object.commitment {
            return Err(Error::Invalid(format!(
                "metadata for {object_id} does not match the commitment in the custody log"
            )));
        }
        Ok(meta)
    }

    /// Decrypts an object to `dest` and records the access in the log.
    ///
    /// The ciphertext is checked against the log before decryption and the
    /// plaintext against the sealed hash before `dest` appears.
    pub fn open_object(
        &self,
        actor: &Identity,
        object_id: &str,
        dest: &Path,
    ) -> Result<OpenReceipt> {
        if dest.exists() {
            return Err(Error::Invalid(format!(
                "{} already exists; choose another output path",
                dest.display()
            )));
        }
        let _lock = self.lock()?;
        let state = self.replay_for(actor)?;
        let object_id = resolve_object(&state, object_id)?;
        let object = &state.objects[&object_id];
        if !object.recipients.contains(&actor.id()) {
            return Err(Error::Invalid(format!(
                "object {object_id} is not encrypted to '{}' (ask a member who can open it to run `sealcraft rekey`)",
                actor.name()
            )));
        }

        let object_path = self.object_path(&object_id);
        if sha256_file(&object_path)? != object.ciphertext_sha256 {
            return Err(Error::Invalid(format!(
                "object {object_id} does not match the custody log; refusing to open it"
            )));
        }
        let meta = self.read_meta(&state, actor, &object_id)?;

        let tmp = tmp_path(dest);
        let result = (|| -> Result<(String, u64)> {
            let mut reader = HashingReader::new(decrypt_file(actor, &object_path)?);
            let mut out = BufWriter::new(File::create(&tmp)?);
            io::copy(&mut reader, &mut out)?;
            let file = out.into_inner().map_err(|e| e.into_error())?;
            file.sync_all()?;
            Ok(reader.finish())
        })();
        let (plaintext_sha256, size) = match result {
            Ok(value) => value,
            Err(e) => {
                let _ = fs::remove_file(&tmp);
                return Err(e);
            }
        };
        if plaintext_sha256 != meta.plaintext_sha256 {
            let _ = fs::remove_file(&tmp);
            return Err(Error::Invalid(format!(
                "decrypted content of {object_id} does not match what was sealed"
            )));
        }

        // Record the access before the plaintext becomes visible at `dest`.
        let seq = state.entries.len() as u64;
        if let Err(e) = self.append(
            seq,
            state.head(),
            actor,
            Event::Open {
                object_id: object_id.clone(),
            },
        ) {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        fs::rename(&tmp, dest)?;

        Ok(OpenReceipt {
            object_id,
            name: meta.name,
            size,
            plaintext_sha256,
            written_to: dest.display().to_string(),
            seq,
        })
    }

    /// Re-encrypts every object the actor can open to the current members.
    ///
    /// Run this after adding a member (to give them access) or removing one
    /// (so new ciphertext is no longer encrypted to them). Old ciphertext that
    /// was already synced or backed up elsewhere is not affected.
    pub fn rekey(&self, actor: &Identity) -> Result<RekeyOutcome> {
        let _lock = self.lock()?;
        let state = self.replay_for(actor)?;
        let (recipient_ids, recipients) = current_recipients(&state)?;
        let target: BTreeSet<&String> = recipient_ids.iter().collect();

        let mut outcome = RekeyOutcome::default();
        let mut seq = state.entries.len() as u64;
        let mut prev = state.head().to_string();

        for (object_id, object) in &state.objects {
            let current: BTreeSet<&String> = object.recipients.iter().collect();
            if current == target {
                outcome.unchanged += 1;
                continue;
            }
            if !object.recipients.contains(&actor.id()) {
                outcome.skipped.push(object_id.clone());
                continue;
            }
            let object_path = self.object_path(object_id);
            let meta_path = self.meta_path(object_id);
            if sha256_file(&object_path)? != object.ciphertext_sha256
                || sha256_file(&meta_path)? != object.meta_sha256
            {
                return Err(Error::Invalid(format!(
                    "object {object_id} does not match the custody log; refusing to rekey it"
                )));
            }

            let new_object = object_path.with_extension("age.new");
            let new_meta = meta_path.with_extension("age.new");
            let ciphertext_sha256 = encrypt_to_file(
                &recipients,
                &mut decrypt_file(actor, &object_path)?,
                &new_object,
            )?;
            let meta_sha256 = encrypt_to_file(
                &recipients,
                &mut decrypt_file(actor, &meta_path)?,
                &new_meta,
            )?;
            fs::rename(&new_object, &object_path)?;
            fs::rename(&new_meta, &meta_path)?;

            let (_, hash) = self.append(
                seq,
                &prev,
                actor,
                Event::Rekey {
                    object_id: object_id.clone(),
                    ciphertext_sha256,
                    meta_sha256,
                    recipients: recipient_ids.clone(),
                },
            )?;
            seq += 1;
            prev = hash;
            outcome.rekeyed.push(object_id.clone());
        }
        Ok(outcome)
    }

    /// Full integrity check: the log itself, then every object file against
    /// the hashes the log expects.
    ///
    /// A hash chain cannot show that entries were cut off the end. Pass a head
    /// hash you recorded elsewhere as `expect_head` to detect that.
    pub fn verify(&self, expect_head: Option<&str>) -> Result<VerifyReport> {
        let state = self.replay()?;
        let mut problems = state.problems.clone();
        let mut warnings = state.warnings.clone();

        if self.vault_id_on_disk()? != state.vault_id {
            problems.push("sealcraft.json names a different vault than the custody log".into());
        }

        let mut objects = Vec::new();
        for (object_id, object) in &state.objects {
            let status = if !is_hex(object_id, 32) {
                "missing"
            } else {
                match (
                    file_hash_if_present(&self.object_path(object_id))?,
                    file_hash_if_present(&self.meta_path(object_id))?,
                ) {
                    (None, _) => "missing",
                    (Some(hash), _) if hash != object.ciphertext_sha256 => "modified",
                    (_, None) => "meta_missing",
                    (_, Some(hash)) if hash != object.meta_sha256 => "meta_modified",
                    _ => "ok",
                }
            };
            if status != "ok" {
                problems.push(format!("object {object_id}: {status}"));
            }
            objects.push(ObjectCheck {
                object_id: object_id.clone(),
                status: status.to_string(),
            });
        }

        // Files in objects/ that the log does not know about.
        if let Ok(dir) = fs::read_dir(self.root.join(OBJECTS_DIR)) {
            let mut strays = Vec::new();
            for item in dir.flatten() {
                let name = item.file_name().to_string_lossy().into_owned();
                let id = name.split('.').next().unwrap_or("");
                if !state.objects.contains_key(id) {
                    strays.push(name);
                }
            }
            strays.sort();
            for name in strays {
                warnings.push(format!(
                    "objects/{name} is not referenced by the custody log"
                ));
            }
        }

        let anchor = expect_head.map(|expected| {
            let found_at_seq = state
                .hashes
                .iter()
                .position(|h| h == expected)
                .map(|i| i as u64);
            if found_at_seq.is_none() {
                problems.push(
                    "the expected head hash is not in the log: entries were removed or rewritten"
                        .into(),
                );
            }
            AnchorCheck {
                expected: expected.to_string(),
                found_at_seq,
            }
        });

        Ok(VerifyReport {
            ok: problems.is_empty(),
            vault_id: state.vault_id.clone(),
            entries: state.entries.len() as u64,
            head: state.head().to_string(),
            members: state.members.values().cloned().collect(),
            objects,
            problems,
            warnings,
            anchor,
        })
    }

    /// Builds a Markdown chain-of-custody report.
    ///
    /// With `reader`, file names and sizes are included for the objects that
    /// identity can decrypt. Reading metadata does not add a log entry.
    pub fn custody_report(&self, reader: Option<&Identity>) -> Result<String> {
        let report = self.verify(None)?;
        let state = self.replay()?;
        let mut out = String::new();

        out.push_str("# Chain-of-custody report\n\n");
        out.push_str(&format!("- Vault: `{}`\n", report.vault_id));
        out.push_str(&format!("- Generated: {}\n", rfc3339(now_unix())));
        out.push_str(&format!("- Log entries: {}\n", report.entries));
        out.push_str(&format!("- Log head: `{}`\n", report.head));
        out.push_str(&format!(
            "- Integrity: **{}**\n\n",
            if report.ok { "PASS" } else { "FAIL" }
        ));
        if !report.problems.is_empty() {
            out.push_str("## Problems\n\n");
            for problem in &report.problems {
                out.push_str(&format!("- {problem}\n"));
            }
            out.push('\n');
        }
        if !report.warnings.is_empty() {
            out.push_str("## Warnings\n\n");
            for warning in &report.warnings {
                out.push_str(&format!("- {warning}\n"));
            }
            out.push('\n');
        }

        out.push_str("## Members\n\n");
        for member in state.members.values() {
            out.push_str(&format!(
                "- {} (`{}`)\n",
                member.name,
                short_id(&member.sign_public)
            ));
        }
        out.push('\n');

        out.push_str("## Objects\n\n");
        if state.objects.is_empty() {
            out.push_str("No objects have been sealed.\n\n");
        }
        let mut ordered: Vec<_> = state.objects.values().collect();
        ordered.sort_by_key(|o| o.sealed_seq);
        for object in ordered {
            let status = report
                .objects
                .iter()
                .find(|c| c.object_id == object.object_id)
                .map(|c| c.status.as_str())
                .unwrap_or("unknown");
            out.push_str(&format!("### `{}`\n\n", object.object_id));
            if let Some(identity) = reader {
                if state.problems.is_empty() && object.recipients.contains(&identity.id()) {
                    if let Ok(meta) = self.read_meta(&state, identity, &object.object_id) {
                        out.push_str(&format!("- Name: {}\n", meta.name));
                        out.push_str(&format!("- Size: {} bytes\n", meta.size));
                        out.push_str(&format!(
                            "- Plaintext SHA-256: `{}`\n",
                            meta.plaintext_sha256
                        ));
                        if let Some(note) = &meta.note {
                            out.push_str(&format!("- Note: {note}\n"));
                        }
                    }
                }
            }
            out.push_str(&format!("- File status: **{status}**\n"));
            out.push_str(&format!("- Commitment: `{}`\n", object.commitment));
            out.push_str(&format!(
                "- Ciphertext SHA-256: `{}`\n\n",
                object.ciphertext_sha256
            ));
            out.push_str("| # | Time (actor's clock, UTC) | Actor | Event |\n");
            out.push_str("|---|---|---|---|\n");
            for entry in &state.entries {
                let touches = match &entry.event {
                    Event::Seal { object_id, .. }
                    | Event::Rekey { object_id, .. }
                    | Event::Open { object_id } => object_id == &object.object_id,
                    _ => false,
                };
                if touches {
                    out.push_str(&format!(
                        "| {} | {} | {} | {} |\n",
                        entry.seq,
                        rfc3339(entry.ts),
                        state.name_of(&entry.actor).replace('|', "/"),
                        entry.event.kind()
                    ));
                }
            }
            out.push('\n');
        }

        out.push_str("---\n\n");
        out.push_str(
            "Timestamps come from each member's own clock and are not independently \
             certified. An `open` entry records a decryption made through SealCraft; a member \
             holding the key can also decrypt outside the tool. To prove the log existed \
             at a point in time, anchor the head hash with a trusted timestamp.\n",
        );
        Ok(out)
    }
}

/// Finds a current member by exact name or by id prefix.
pub fn find_member(state: &Replay, query: &str) -> Result<PublicIdentity> {
    let matches: Vec<&PublicIdentity> = state
        .members
        .values()
        .filter(|m| m.name == query || (query.len() >= 6 && m.sign_public.starts_with(query)))
        .collect();
    match matches.as_slice() {
        [member] => Ok((*member).clone()),
        [] => Err(Error::Invalid(format!("no member matches '{query}'"))),
        _ => Err(Error::Invalid(format!(
            "'{query}' matches more than one member"
        ))),
    }
}

/// Resolves a full object id or a unique prefix of at least 6 characters.
pub fn resolve_object(state: &Replay, query: &str) -> Result<String> {
    if state.objects.contains_key(query) {
        return Ok(query.to_string());
    }
    let matches: Vec<&String> = state
        .objects
        .keys()
        .filter(|id| query.len() >= 6 && id.starts_with(query))
        .collect();
    match matches.as_slice() {
        [id] => Ok((*id).clone()),
        [] => Err(Error::Invalid(format!("no object matches '{query}'"))),
        _ => Err(Error::Invalid(format!(
            "'{query}' matches more than one object"
        ))),
    }
}

pub fn short_id(id: &str) -> String {
    id.chars().take(12).collect()
}

#[allow(deprecated)] // X25519 recipients; see `PublicIdentity::recipient`.
fn current_recipients(state: &Replay) -> Result<(Vec<String>, Vec<age::x25519::Recipient>)> {
    let mut ids = Vec::new();
    let mut recipients = Vec::new();
    for (id, member) in &state.members {
        ids.push(id.clone());
        recipients.push(member.recipient()?);
    }
    Ok((ids, recipients))
}

fn commitment(salt_hex: &str, plaintext_sha256_hex: &str) -> Result<String> {
    let bad = || Error::Invalid("malformed commitment inputs in metadata".into());
    let mut input = COMMIT_DOMAIN.to_vec();
    input.extend_from_slice(&hex::decode(salt_hex).map_err(|_| bad())?);
    input.extend_from_slice(&hex::decode(plaintext_sha256_hex).map_err(|_| bad())?);
    Ok(sha256_hex(&input))
}

fn tmp_path(path: &Path) -> PathBuf {
    let mut name = path
        .file_name()
        .map(|n| n.to_os_string())
        .unwrap_or_default();
    name.push(".sealcraft-tmp");
    path.with_file_name(name)
}

fn file_hash_if_present(path: &Path) -> Result<Option<String>> {
    if path.is_file() {
        Ok(Some(sha256_file(path)?))
    } else {
        Ok(None)
    }
}

#[allow(deprecated)] // X25519 recipients; see `PublicIdentity::recipient`.
/// Encrypts `reader` to `dest` in age format and returns the SHA-256 of the
/// ciphertext. Writes to a temporary file first, then renames.
fn encrypt_to_file(
    recipients: &[age::x25519::Recipient],
    reader: &mut dyn Read,
    dest: &Path,
) -> Result<String> {
    let encryptor =
        age::Encryptor::with_recipients(recipients.iter().map(|r| r as &dyn age::Recipient))
            .map_err(|e| Error::Crypto(format!("could not set up encryption: {e}")))?;
    let tmp = tmp_path(dest);
    let result = (|| -> Result<String> {
        let hashing = HashingWriter::new(BufWriter::new(File::create(&tmp)?));
        let mut writer = encryptor.wrap_output(hashing)?;
        io::copy(reader, &mut writer)?;
        let (buffered, hash) = writer.finish()?.finish();
        let file = buffered.into_inner().map_err(|e| e.into_error())?;
        file.sync_all()?;
        Ok(hash)
    })();
    match result {
        Ok(hash) => {
            fs::rename(&tmp, dest)?;
            Ok(hash)
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp);
            Err(e)
        }
    }
}

fn decrypt_file(actor: &Identity, path: &Path) -> Result<impl Read> {
    let decryptor = age::Decryptor::new(BufReader::new(File::open(path)?))
        .map_err(|e| Error::Crypto(format!("not a valid age file: {e}")))?;
    decryptor
        .decrypt(iter::once(actor.age_identity() as &dyn age::Identity))
        .map_err(|e| Error::Crypto(format!("could not decrypt: {e}")))
}
