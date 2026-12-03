//! `sealcraft`: command-line interface and MCP server for the SealCraft evidence vault.

mod mcp;

use std::fs;
use std::io::{self, IsTerminal};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use sealcraft_core::log::Event;
use sealcraft_core::util::rfc3339;
use sealcraft_core::vault::{find_member, short_id};
use sealcraft_core::{Identity, PublicIdentity, Vault};
use serde_json::{json, Value};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    name = "sealcraft",
    version,
    about = "A local-first, agent-ready evidence vault with a tamper-evident custody log."
)]
struct Cli {
    /// Vault directory.
    #[arg(long, global = true, env = "SEALCRAFT_VAULT", default_value = ".")]
    vault: PathBuf,

    /// Secret identity file (created with `sealcraft keygen`).
    #[arg(short, long, global = true, env = "SEALCRAFT_IDENTITY")]
    identity: Option<PathBuf>,

    /// File holding the identity's passphrase (first line). Without it, a
    /// passphrase-protected identity prompts on the terminal.
    #[arg(long, global = true, value_name = "FILE")]
    passphrase_file: Option<PathBuf>,

    /// Print machine-readable JSON instead of text.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new identity (secret file plus a shareable .pub.json).
    Keygen {
        /// Display name recorded in the custody log.
        #[arg(long)]
        name: String,
        /// Where to write the secret identity file.
        #[arg(long)]
        out: PathBuf,
        /// Store the identity unencrypted. Weaker: anyone who can read the
        /// file can use it. For agent identities that run unattended.
        #[arg(long)]
        no_passphrase: bool,
    },
    /// Create a vault in --vault with your identity as the first member.
    Init,
    /// Manage vault members.
    Member {
        #[command(subcommand)]
        action: MemberAction,
    },
    /// Encrypt a file into the vault for all current members.
    Seal {
        file: PathBuf,
        /// Optional note stored in the encrypted metadata.
        #[arg(long)]
        note: Option<String>,
    },
    /// Decrypt an object to a file and record the access.
    Open {
        /// Object id or a unique prefix (6+ characters).
        object: String,
        /// Where to write the decrypted file (must not exist).
        #[arg(long)]
        out: PathBuf,
    },
    /// List sealed objects. With an identity, shows names and sizes.
    List,
    /// Re-encrypt objects you can open to the current members.
    Rekey,
    /// Check the custody log and every object against it.
    Verify {
        /// A head hash you recorded earlier; fails if the log no longer
        /// contains it (detects removed or rewritten entries).
        #[arg(long)]
        expect_head: Option<String>,
    },
    /// Print the current log head hash, for anchoring outside the vault.
    Head,
    /// Print the custody log.
    Log,
    /// Write a Markdown chain-of-custody report.
    Report {
        /// Output file; prints to stdout when omitted.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Run an MCP server on stdio so AI agents can operate the vault.
    Mcp {
        /// Allow agents to decrypt objects to a path on disk.
        #[arg(long)]
        allow_open: bool,
        /// Include decrypted file names, sizes and notes in tool results.
        #[arg(long)]
        expose_names: bool,
    },
}

#[derive(Subcommand)]
enum MemberAction {
    /// Add a member from their .pub.json file.
    Add { public_file: PathBuf },
    /// Remove a member by name or id prefix.
    Remove { member: String },
    /// List current members.
    List,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let json_mode = cli.json;
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            if json_mode {
                println!("{}", json!({ "ok": false, "error": format!("{e:#}") }));
            } else {
                eprintln!("error: {e:#}");
            }
            ExitCode::from(1)
        }
    }
}

/// Reads a passphrase from the first line of a file.
fn read_passphrase_file(path: &Path) -> Result<Zeroizing<String>> {
    let content = Zeroizing::new(
        fs::read_to_string(path)
            .with_context(|| format!("could not read passphrase file {}", path.display()))?,
    );
    let line = content.lines().next().unwrap_or("");
    if line.is_empty() {
        bail!("passphrase file {} is empty", path.display());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            if meta.is_file() && meta.permissions().mode() & 0o077 != 0 {
                eprintln!(
                    "warning: passphrase file {} is readable by other users",
                    path.display()
                );
            }
        }
    }
    Ok(Zeroizing::new(line.to_string()))
}

/// Asks for a new passphrase twice on the terminal, without echo.
fn prompt_new_passphrase() -> Result<Zeroizing<String>> {
    let first = Zeroizing::new(rpassword::prompt_password(
        "Passphrase for the new identity: ",
    )?);
    if first.is_empty() {
        bail!("the passphrase must not be empty (use --no-passphrase for an unencrypted identity)");
    }
    let second = Zeroizing::new(rpassword::prompt_password("Repeat the passphrase: ")?);
    if *first != *second {
        bail!("the two passphrases do not match");
    }
    Ok(first)
}

const NO_TERMINAL_HINT: &str =
    "no terminal to ask for the passphrase: pass --passphrase-file <FILE>";

fn load_identity(
    cli_identity: &Option<PathBuf>,
    passphrase_file: &Option<PathBuf>,
) -> Result<Identity> {
    let path = cli_identity.as_ref().ok_or_else(|| {
        anyhow!("this command needs an identity: pass --identity or set SEALCRAFT_IDENTITY")
    })?;
    let context = || format!("could not load identity {}", path.display());
    if !Identity::is_encrypted(path).with_context(context)? {
        return Identity::load(path).with_context(context);
    }
    let passphrase = match passphrase_file {
        Some(file) => read_passphrase_file(file)?,
        None if io::stdin().is_terminal() => Zeroizing::new(rpassword::prompt_password(format!(
            "Passphrase for {}: ",
            path.display()
        ))?),
        None => bail!(
            "{} is passphrase-protected and there is {NO_TERMINAL_HINT}",
            path.display()
        ),
    };
    Identity::load_with_passphrase(path, Some(&passphrase)).with_context(context)
}

fn public_path(secret: &Path) -> PathBuf {
    let stem = secret
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "identity".into());
    secret.with_file_name(format!("{stem}.pub.json"))
}

fn emit(json_mode: bool, value: Value, text: impl FnOnce() -> String) {
    if json_mode {
        println!("{value}");
    } else {
        println!("{}", text());
    }
}

fn run(cli: Cli) -> Result<ExitCode> {
    let json_mode = cli.json;
    match cli.command {
        Command::Keygen {
            name,
            out,
            no_passphrase,
        } => {
            let public_file = public_path(&out);
            if out.exists() || public_file.exists() {
                bail!(
                    "{} or {} already exists",
                    out.display(),
                    public_file.display()
                );
            }
            if no_passphrase && cli.passphrase_file.is_some() {
                bail!("--no-passphrase and --passphrase-file cannot be used together");
            }
            let identity = Identity::generate(&name)?;
            if no_passphrase {
                identity.save(&out)?;
            } else {
                let passphrase = match &cli.passphrase_file {
                    Some(file) => read_passphrase_file(file)?,
                    None if io::stdin().is_terminal() => prompt_new_passphrase()?,
                    None => {
                        bail!("{NO_TERMINAL_HINT}, or --no-passphrase for an unencrypted identity")
                    }
                };
                identity.save_encrypted(&out, &passphrase)?;
            }
            identity.public().save(&public_file)?;
            emit(
                json_mode,
                json!({
                    "ok": true,
                    "name": name,
                    "id": identity.id(),
                    "identity_file": out.display().to_string(),
                    "passphrase_protected": !no_passphrase,
                    "public_file": public_file.display().to_string(),
                }),
                || {
                    format!(
                        "Created identity '{name}' ({})\n  secret: {}  ({})\n  public: {}  (share this to be added to a vault)",
                        short_id(&identity.id()),
                        out.display(),
                        if no_passphrase {
                            "keep private; NOT passphrase-protected"
                        } else {
                            "passphrase-protected; there is no recovery if you forget it"
                        },
                        public_file.display()
                    )
                },
            );
        }
        Command::Init => {
            let identity = load_identity(&cli.identity, &cli.passphrase_file)?;
            let vault = Vault::init(&cli.vault, &identity)?;
            let state = vault.replay()?;
            emit(
                json_mode,
                json!({ "ok": true, "vault_id": state.vault_id, "head": state.head() }),
                || {
                    format!(
                        "Created vault {} in {}\nFounder: {}",
                        state.vault_id,
                        cli.vault.display(),
                        identity.name()
                    )
                },
            );
        }
        Command::Member { action } => {
            let vault = Vault::open(&cli.vault)?;
            match action {
                MemberAction::Add { public_file } => {
                    let identity = load_identity(&cli.identity, &cli.passphrase_file)?;
                    let member = PublicIdentity::load(&public_file).with_context(|| {
                        format!("could not read public identity {}", public_file.display())
                    })?;
                    let entry = vault.add_member(&identity, member.clone())?;
                    emit(
                        json_mode,
                        json!({ "ok": true, "added": member, "seq": entry.seq }),
                        || {
                            format!(
                                "Added '{}'. Run `sealcraft rekey` to give them access to objects sealed earlier.",
                                member.name
                            )
                        },
                    );
                }
                MemberAction::Remove { member } => {
                    let identity = load_identity(&cli.identity, &cli.passphrase_file)?;
                    let target = find_member(&vault.replay()?, &member)?;
                    let entry = vault.remove_member(&identity, &member)?;
                    emit(
                        json_mode,
                        json!({ "ok": true, "removed": target, "seq": entry.seq }),
                        || {
                            format!(
                                "Removed '{}'. They can still decrypt anything already encrypted to them; run `sealcraft rekey` so current files stop including them.",
                                target.name
                            )
                        },
                    );
                }
                MemberAction::List => {
                    let state = vault.replay()?;
                    let members: Vec<&PublicIdentity> = state.members.values().collect();
                    emit(json_mode, json!({ "ok": true, "members": members }), || {
                        members
                            .iter()
                            .map(|m| format!("{}  {}", short_id(&m.sign_public), m.name))
                            .collect::<Vec<_>>()
                            .join("\n")
                    });
                }
            }
        }
        Command::Seal { file, note } => {
            let identity = load_identity(&cli.identity, &cli.passphrase_file)?;
            let vault = Vault::open(&cli.vault)?;
            let receipt = vault.seal(&identity, &file, note)?;
            emit(json_mode, json!({ "ok": true, "sealed": receipt }), || {
                format!(
                        "Sealed {} ({} bytes) as {}\n  encrypted to {} member(s); log entry #{}\n  log head: {}",
                        receipt.name,
                        receipt.size,
                        receipt.object_id,
                        receipt.recipients.len(),
                        receipt.seq,
                        receipt.head
                    )
            });
        }
        Command::Open { object, out } => {
            let identity = load_identity(&cli.identity, &cli.passphrase_file)?;
            let vault = Vault::open(&cli.vault)?;
            let receipt = vault.open_object(&identity, &object, &out)?;
            emit(json_mode, json!({ "ok": true, "opened": receipt }), || {
                format!(
                    "Opened {} ({} bytes) to {}\n  access recorded as log entry #{}",
                    receipt.name, receipt.size, receipt.written_to, receipt.seq
                )
            });
        }
        Command::List => {
            let vault = Vault::open(&cli.vault)?;
            let identity = match &cli.identity {
                Some(_) => Some(load_identity(&cli.identity, &cli.passphrase_file)?),
                None => None,
            };
            let objects = list_objects(&vault, identity.as_ref())?;
            emit(json_mode, json!({ "ok": true, "objects": objects }), || {
                if objects.is_empty() {
                    return "No objects have been sealed.".to_string();
                }
                objects
                    .iter()
                    .map(|o| {
                        format!(
                            "{}  {}  {}  {}",
                            o["object_id"].as_str().unwrap_or(""),
                            o["sealed_at"].as_str().unwrap_or(""),
                            o["sealed_by"].as_str().unwrap_or(""),
                            o["name"].as_str().unwrap_or("(name encrypted)")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        Command::Rekey => {
            let identity = load_identity(&cli.identity, &cli.passphrase_file)?;
            let vault = Vault::open(&cli.vault)?;
            let outcome = vault.rekey(&identity)?;
            emit(json_mode, json!({ "ok": true, "rekey": outcome }), || {
                format!(
                    "Rekeyed {} object(s); {} already current; {} skipped (not encrypted to you).",
                    outcome.rekeyed.len(),
                    outcome.unchanged,
                    outcome.skipped.len()
                )
            });
        }
        Command::Verify { expect_head } => {
            let vault = Vault::open(&cli.vault)?;
            let report = vault.verify(expect_head.as_deref())?;
            let ok = report.ok;
            emit(json_mode, serde_json::to_value(&report)?, || {
                let mut out = format!(
                    "{}: {} log entries, {} object(s), {} member(s)\nhead: {}",
                    if report.ok { "PASS" } else { "FAIL" },
                    report.entries,
                    report.objects.len(),
                    report.members.len(),
                    report.head
                );
                if let Some(anchor) = &report.anchor {
                    match anchor.found_at_seq {
                        Some(seq) => out.push_str(&format!("\nanchor: found at entry #{seq}")),
                        None => out.push_str("\nanchor: NOT FOUND"),
                    }
                }
                for problem in &report.problems {
                    out.push_str(&format!("\nproblem: {problem}"));
                }
                for warning in &report.warnings {
                    out.push_str(&format!("\nwarning: {warning}"));
                }
                if report.ok && report.anchor.is_none() {
                    out.push_str(
                        "\nnote: without --expect-head this cannot detect entries cut off the end of the log.",
                    );
                }
                out
            });
            if !ok {
                return Ok(ExitCode::from(2));
            }
        }
        Command::Head => {
            let vault = Vault::open(&cli.vault)?;
            let state = vault.replay()?;
            state.require_clean()?;
            emit(
                json_mode,
                json!({ "ok": true, "head": state.head(), "entries": state.entries.len() }),
                || state.head().to_string(),
            );
        }
        Command::Log => {
            let vault = Vault::open(&cli.vault)?;
            let state = vault.replay()?;
            let rows = log_rows(&state);
            emit(json_mode, json!({ "ok": true, "entries": rows }), || {
                rows.iter()
                    .map(|r| {
                        format!(
                            "#{:<4} {}  {:<12} {:<14} {}",
                            r["seq"].as_u64().unwrap_or(0),
                            r["time"].as_str().unwrap_or(""),
                            r["actor"].as_str().unwrap_or(""),
                            r["kind"].as_str().unwrap_or(""),
                            r["detail"].as_str().unwrap_or("")
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            });
        }
        Command::Report { out } => {
            let vault = Vault::open(&cli.vault)?;
            let identity = match &cli.identity {
                Some(_) => Some(load_identity(&cli.identity, &cli.passphrase_file)?),
                None => None,
            };
            let report = vault.custody_report(identity.as_ref())?;
            match out {
                Some(path) => {
                    fs::write(&path, &report)?;
                    emit(
                        json_mode,
                        json!({ "ok": true, "report_file": path.display().to_string() }),
                        || format!("Wrote custody report to {}", path.display()),
                    );
                }
                None => emit(json_mode, json!({ "ok": true, "report": report }), || {
                    report.clone()
                }),
            }
        }
        Command::Mcp {
            allow_open,
            expose_names,
        } => {
            // The MCP server talks JSON-RPC over stdin, so it can never
            // prompt for a passphrase there.
            if let Some(path) = &cli.identity {
                if cli.passphrase_file.is_none() && Identity::is_encrypted(path).unwrap_or(false) {
                    bail!(
                        "{} is passphrase-protected and the MCP server cannot prompt (stdin carries the protocol): pass --passphrase-file <FILE>, or give the agent its own identity created with `keygen --no-passphrase`",
                        path.display()
                    );
                }
            }
            let identity = load_identity(&cli.identity, &cli.passphrase_file)?;
            let vault = Vault::open(&cli.vault)?;
            mcp::serve(
                vault,
                identity,
                mcp::Options {
                    allow_open,
                    expose_names,
                },
            )?;
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Objects as JSON rows. Names, sizes and notes appear only when `reader` is
/// given and can decrypt the object.
pub fn list_objects(vault: &Vault, reader: Option<&Identity>) -> Result<Vec<Value>> {
    let state = vault.replay()?;
    state.require_clean()?;
    let mut ordered: Vec<_> = state.objects.values().collect();
    ordered.sort_by_key(|o| o.sealed_seq);
    let mut rows = Vec::new();
    for object in ordered {
        let mut row = json!({
            "object_id": object.object_id,
            "sealed_at": rfc3339(object.sealed_ts),
            "sealed_by": state.name_of(&object.sealed_by),
            "recipients": object.recipients.iter().map(|r| state.name_of(r)).collect::<Vec<_>>(),
        });
        if let Some(identity) = reader {
            if object.recipients.contains(&identity.id()) {
                if let Ok(meta) = vault.meta(identity, &object.object_id) {
                    row["name"] = json!(meta.name);
                    row["size"] = json!(meta.size);
                    if let Some(note) = meta.note {
                        row["note"] = json!(note);
                    }
                }
            }
        }
        rows.push(row);
    }
    Ok(rows)
}

pub fn log_rows(state: &sealcraft_core::Replay) -> Vec<Value> {
    state
        .entries
        .iter()
        .map(|entry| {
            let detail = match &entry.event {
                Event::Init { vault_id, .. } => format!("vault {vault_id}"),
                Event::MemberAdd { member } => member.name.clone(),
                Event::MemberRemove { sign_public } => state.name_of(sign_public),
                Event::Seal { object_id, .. }
                | Event::Rekey { object_id, .. }
                | Event::Open { object_id } => object_id.clone(),
            };
            json!({
                "seq": entry.seq,
                "time": rfc3339(entry.ts),
                "actor": state.name_of(&entry.actor),
                "kind": entry.event.kind(),
                "detail": detail,
            })
        })
        .collect()
}
