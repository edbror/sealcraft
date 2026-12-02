//! The custody log: an append-only, hash-chained, signed JSONL file.
//!
//! Each line is the canonical JSON of one [`Entry`]. An entry commits to the
//! previous line through `prev` (SHA-256 of that line's bytes) and is signed
//! by the member who made it. Replaying the log from the first line yields the
//! vault's membership and the expected hash of every sealed object.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{Error, Result};
use crate::identity::{verify_signature, Identity, PublicIdentity};
use crate::util::{canonical_json, sha256_hex};

pub const GENESIS_PREV: &str = "0000000000000000000000000000000000000000000000000000000000000000";
const SIGN_DOMAIN: &[u8] = b"sealcraft-log-v1\n";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
#[serde(tag = "kind", content = "body", rename_all = "snake_case")]
pub enum Event {
    /// First entry. Creates the vault with its founding member.
    Init {
        vault_id: String,
        founder: PublicIdentity,
    },
    MemberAdd {
        member: PublicIdentity,
    },
    MemberRemove {
        sign_public: String,
    },
    /// A file was encrypted into the vault.
    Seal {
        object_id: String,
        /// SHA-256 of the encrypted object file.
        ciphertext_sha256: String,
        /// SHA-256 of the encrypted metadata file.
        meta_sha256: String,
        /// Salted commitment to the plaintext hash. The salt lives in the
        /// encrypted metadata, so the log does not reveal the plaintext hash.
        commitment: String,
        /// Member ids the object is encrypted to.
        recipients: Vec<String>,
    },
    /// An object was re-encrypted to a new set of members.
    Rekey {
        object_id: String,
        ciphertext_sha256: String,
        meta_sha256: String,
        recipients: Vec<String>,
    },
    /// An object was decrypted through the tool.
    Open {
        object_id: String,
    },
}

impl Event {
    pub fn kind(&self) -> &'static str {
        match self {
            Event::Init { .. } => "init",
            Event::MemberAdd { .. } => "member_add",
            Event::MemberRemove { .. } => "member_remove",
            Event::Seal { .. } => "seal",
            Event::Rekey { .. } => "rekey",
            Event::Open { .. } => "open",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub seq: u64,
    /// SHA-256 (hex) of the previous log line, or zeros for the first entry.
    pub prev: String,
    /// Unix seconds from the actor's own clock. Self-asserted, not trusted.
    pub ts: u64,
    /// Member id (hex Ed25519 verifying key) of the signer.
    pub actor: String,
    #[serde(flatten)]
    pub event: Event,
    /// Ed25519 signature (hex) over the entry without this field.
    pub sig: String,
}

impl Entry {
    /// Builds and signs a new entry.
    pub fn sign(seq: u64, prev: &str, ts: u64, actor: &Identity, event: Event) -> Result<Self> {
        let mut entry = Entry {
            seq,
            prev: prev.to_string(),
            ts,
            actor: actor.id(),
            event,
            sig: String::new(),
        };
        entry.sig = actor.sign(&entry.signing_message()?);
        Ok(entry)
    }

    fn signing_message(&self) -> Result<Vec<u8>> {
        let mut value = serde_json::to_value(self)?;
        if let Value::Object(map) = &mut value {
            map.remove("sig");
        }
        let mut message = SIGN_DOMAIN.to_vec();
        message.extend_from_slice(canonical_json(&value).as_bytes());
        Ok(message)
    }

    /// The exact line stored in the log (without the trailing newline).
    pub fn to_line(&self) -> Result<String> {
        Ok(canonical_json(&serde_json::to_value(self)?))
    }
}

pub fn line_hash(line: &str) -> String {
    sha256_hex(line.as_bytes())
}

#[derive(Clone, Debug, Serialize)]
pub struct ObjectState {
    pub object_id: String,
    pub ciphertext_sha256: String,
    pub meta_sha256: String,
    pub commitment: String,
    pub recipients: Vec<String>,
    pub sealed_by: String,
    pub sealed_ts: u64,
    pub sealed_seq: u64,
}

/// Everything the log says about the vault after replaying it.
#[derive(Clone, Debug, Default)]
pub struct Replay {
    pub vault_id: String,
    /// Current members by id.
    pub members: BTreeMap<String, PublicIdentity>,
    /// Everyone who has ever been a member, for resolving names in reports.
    pub known: BTreeMap<String, PublicIdentity>,
    pub objects: BTreeMap<String, ObjectState>,
    pub entries: Vec<Entry>,
    /// Hash of each line, in order.
    pub hashes: Vec<String>,
    /// Integrity failures. Any entry here means the log cannot be trusted.
    pub problems: Vec<String>,
    /// Non-fatal observations.
    pub warnings: Vec<String>,
}

impl Replay {
    pub fn head(&self) -> &str {
        self.hashes
            .last()
            .map(String::as_str)
            .unwrap_or(GENESIS_PREV)
    }

    pub fn name_of(&self, id: &str) -> String {
        match self.known.get(id) {
            Some(member) => member.name.clone(),
            None => format!("unknown:{}", short(id)),
        }
    }

    /// Returns an error if the log has any integrity problem.
    pub fn require_clean(&self) -> Result<()> {
        match self.problems.first() {
            None => Ok(()),
            Some(first) => Err(Error::BrokenLog(first.clone())),
        }
    }
}

/// Replays log lines, checking the hash chain, signatures, membership and
/// event rules. Never panics on hostile input; failures land in `problems`.
pub fn replay(lines: &[String]) -> Replay {
    let mut state = Replay::default();
    if lines.is_empty() {
        state.problems.push("log is empty".into());
        return state;
    }

    let mut prev_hash = GENESIS_PREV.to_string();
    let mut prev_ts = 0u64;

    for (index, line) in lines.iter().enumerate() {
        let n = index as u64;
        let entry: Entry = match serde_json::from_str(line) {
            Ok(entry) => entry,
            Err(e) => {
                state.problems.push(format!(
                    "entry {n}: not a valid log entry ({e}); stopped here"
                ));
                return state;
            }
        };

        // The stored bytes must be exactly the canonical form, so that the
        // signature and the chain hash cover every byte of the line.
        match entry.to_line() {
            Ok(canonical) if canonical == *line => {}
            _ => state
                .problems
                .push(format!("entry {n}: line is not in canonical form")),
        }
        if entry.seq != n {
            state
                .problems
                .push(format!("entry {n}: sequence number is {}", entry.seq));
        }
        if entry.prev != prev_hash {
            state.problems.push(format!(
                "entry {n}: hash chain broken (does not link to the previous entry)"
            ));
        }
        if entry.ts < prev_ts {
            state.warnings.push(format!(
                "entry {n}: timestamp is earlier than the previous entry (member clocks differ?)"
            ));
        }

        // Who may sign this entry: the founder for entry 0, a current member
        // otherwise.
        let signer = match (&entry.event, index) {
            (Event::Init { founder, .. }, 0) => {
                if founder.sign_public != entry.actor {
                    state
                        .problems
                        .push("entry 0: init is not signed by the founder".into());
                }
                Some(founder.clone())
            }
            _ => state.members.get(&entry.actor).cloned(),
        };
        match signer {
            None => state.problems.push(format!(
                "entry {n}: signed by {} who is not a member at this point",
                short(&entry.actor)
            )),
            Some(member) => {
                let valid = match (member.verifying_key(), entry.signing_message()) {
                    (Ok(key), Ok(message)) => verify_signature(&key, &message, &entry.sig),
                    _ => false,
                };
                if !valid {
                    state.problems.push(format!("entry {n}: invalid signature"));
                }
            }
        }

        apply(&mut state, &entry, n);

        prev_ts = prev_ts.max(entry.ts);
        prev_hash = line_hash(line);
        state.hashes.push(prev_hash.clone());
        state.entries.push(entry);
    }
    state
}

fn apply(state: &mut Replay, entry: &Entry, n: u64) {
    match &entry.event {
        Event::Init { vault_id, founder } => {
            if n != 0 {
                state
                    .problems
                    .push(format!("entry {n}: init may only be the first entry"));
                return;
            }
            if let Err(e) = founder.validate() {
                state.problems.push(format!("entry 0: {e}"));
            }
            state.vault_id = vault_id.clone();
            state
                .members
                .insert(founder.sign_public.clone(), founder.clone());
            state
                .known
                .insert(founder.sign_public.clone(), founder.clone());
        }
        _ if n == 0 => state
            .problems
            .push("entry 0: the first entry must be init".into()),
        Event::MemberAdd { member } => {
            if let Err(e) = member.validate() {
                state.problems.push(format!("entry {n}: {e}"));
            }
            if state.members.contains_key(&member.sign_public) {
                state
                    .problems
                    .push(format!("entry {n}: member is already in the vault"));
            }
            state
                .members
                .insert(member.sign_public.clone(), member.clone());
            state
                .known
                .insert(member.sign_public.clone(), member.clone());
        }
        Event::MemberRemove { sign_public } => {
            if state.members.remove(sign_public).is_none() {
                state
                    .problems
                    .push(format!("entry {n}: removed member was not in the vault"));
            }
            if state.members.is_empty() {
                state
                    .problems
                    .push(format!("entry {n}: the last member was removed"));
            }
        }
        Event::Seal {
            object_id,
            ciphertext_sha256,
            meta_sha256,
            commitment,
            recipients,
        } => {
            check_object_fields(
                state,
                n,
                object_id,
                &[ciphertext_sha256, meta_sha256, commitment],
            );
            if state.objects.contains_key(object_id) {
                state
                    .problems
                    .push(format!("entry {n}: object id is already in use"));
                return;
            }
            check_recipients(state, recipients, n);
            state.objects.insert(
                object_id.clone(),
                ObjectState {
                    object_id: object_id.clone(),
                    ciphertext_sha256: ciphertext_sha256.clone(),
                    meta_sha256: meta_sha256.clone(),
                    commitment: commitment.clone(),
                    recipients: recipients.clone(),
                    sealed_by: entry.actor.clone(),
                    sealed_ts: entry.ts,
                    sealed_seq: n,
                },
            );
        }
        Event::Rekey {
            object_id,
            ciphertext_sha256,
            meta_sha256,
            recipients,
        } => {
            check_object_fields(state, n, object_id, &[ciphertext_sha256, meta_sha256]);
            check_recipients(state, recipients, n);
            match state.objects.get_mut(object_id) {
                None => state
                    .problems
                    .push(format!("entry {n}: rekey of an unknown object")),
                Some(object) => {
                    if !object.recipients.contains(&entry.actor) {
                        state.problems.push(format!(
                            "entry {n}: rekey by a member who could not decrypt the object"
                        ));
                    }
                    object.ciphertext_sha256 = ciphertext_sha256.clone();
                    object.meta_sha256 = meta_sha256.clone();
                    object.recipients = recipients.clone();
                }
            }
        }
        Event::Open { object_id } => match state.objects.get(object_id) {
            None => state
                .problems
                .push(format!("entry {n}: open of an unknown object")),
            Some(object) => {
                if !object.recipients.contains(&entry.actor) {
                    state.problems.push(format!(
                        "entry {n}: open by a member who could not decrypt the object"
                    ));
                }
            }
        },
    }
}

fn check_recipients(state: &mut Replay, recipients: &[String], n: u64) {
    if recipients.is_empty() {
        state
            .problems
            .push(format!("entry {n}: object has no recipients"));
    }
    for recipient in recipients {
        if !state.members.contains_key(recipient) {
            state.problems.push(format!(
                "entry {n}: object encrypted to {} who is not a member",
                short(recipient)
            ));
        }
    }
}

fn short(id: &str) -> String {
    id.chars().take(12).collect()
}

/// True if `s` is exactly `len` lowercase hex characters.
pub fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn check_object_fields(state: &mut Replay, n: u64, object_id: &str, hashes: &[&str]) {
    if !is_hex(object_id, 32) {
        state
            .problems
            .push(format!("entry {n}: malformed object id"));
    }
    if hashes.iter().any(|h| !is_hex(h, 64)) {
        state.problems.push(format!("entry {n}: malformed hash"));
    }
}
