# SealCraft

SealCraft is a local-first, agent-ready **evidence vault**: it encrypts files
for a team and keeps a signed, hash-chained record of everything that happens
to them. Sealing a file means two things here: closing it to everyone but the
vault's members, and making any later change detectable.

> **Status: v0 prototype, unaudited.** The cryptography comes from
> well-reviewed libraries, but the design and code of SealCraft itself have
> not had an independent security review. Do not rely on it for real evidence
> yet.
>
> "SealCraft" is a working name. It follows the naming pattern of the
> [ArtCraft](https://getartcraft.com) apps, but this is an independent
> project and is not part of or endorsed by ArtCraft.

## What it does

- **Encrypts files to people, not to one password.** Each object is a standard
  [age](https://age-encryption.org) file encrypted to every current member, so
  any age implementation can decrypt it with a member's key. No lock-in.
- **Keeps a tamper-evident custody log.** Every action (create, add or remove
  a member, seal, re-encrypt, open) is one line in `log.jsonl`, signed with
  the actor's Ed25519 key and chained to the previous line by SHA-256.
- **Verifies itself.** `sealcraft verify` replays the log and checks every
  encrypted file against it.
- **Works in any folder.** One encrypted file per object, so a vault can live
  in a synced folder (Drive, Dropbox) or a git repo and only changed objects
  re-sync.
- **Built for agents.** Every command has `--json`, and `sealcraft mcp` is an MCP
  server whose tool results never contain file contents.
- **Pure Rust, no network.** Nothing leaves the machine.

## Quick start

```sh
cargo build --release          # binary at target/release/sealcraft

sealcraft keygen --name ana --out ana.json     # asks for a passphrase; also writes ana.pub.json
export SEALCRAFT_IDENTITY=ana.json SEALCRAFT_VAULT=./vault

sealcraft init
sealcraft seal contrato.pdf --note "signed original"
sealcraft list
sealcraft open <object-id> --out copy.pdf      # recorded in the log
sealcraft verify
sealcraft report --out custody.md              # Markdown chain-of-custody report
```

Commands that use your identity ask for its passphrase on the terminal.

Sharing with a second person:

```sh
sealcraft member add beto.pub.json   # Beto sends you his .pub.json
sealcraft rekey                      # re-encrypt existing objects to include him
```

`scripts/demo.sh` runs the whole flow, including two tampering attempts.

## How it works

```
vault/
  sealcraft.json            vault id and format version
  log.jsonl             the custody log (one signed JSON entry per line)
  objects/
    <id>.age            encrypted file (age, X25519 recipients)
    <id>.meta.age       encrypted name, size, plaintext hash, note
```

A log entry:

```json
{"actor":"<ed25519 public key>","body":{"ciphertext_sha256":"...","commitment":"...","meta_sha256":"...","object_id":"...","recipients":["..."]},"kind":"seal","prev":"<sha256 of previous line>","seq":1,"sig":"<ed25519 signature>","ts":1794532234}
```

- Lines are canonical JSON (sorted keys, no whitespace). The signature and the
  chain hash cover every byte.
- An entry is only valid if its signer was a member at that point in the log.
- File names never appear in the log or in file names on disk. The log holds a
  salted commitment to the plaintext hash, so it does not reveal whether a
  known file is in the vault, while a member can still prove that it is.

## What `verify` catches, and what it cannot

| Attack | Detected? |
|---|---|
| Encrypted file changed, swapped or deleted | Yes |
| Log entry edited, reordered or removed from the middle | Yes |
| Entry forged by someone who is not a member | Yes |
| Extra fields or whitespace slipped into a log line | Yes |
| Entries cut off the **end** of the log | Only with `--expect-head` |
| The whole vault replaced by an older copy | Only with `--expect-head` |
| A member with write access making a false but validly signed entry | No; it is attributed to them |
| A member decrypting outside SealCraft with their age key | No; `open` entries record access through the tool only |
| Backdated timestamps | No; `ts` is the actor's own clock |

The last rows are the reason for **anchoring**: run `sealcraft head`, and record
that hash somewhere the vault's writers cannot change (a trusted timestamp
service, an email to a third party, a public ledger). Later,
`sealcraft verify --expect-head <hash>` proves the log still contains everything
up to that point.

## Identities and passphrases

- `keygen` encrypts the identity file with a passphrase (age's scrypt mode).
  There is no recovery if you forget it.
- For scripts, put the passphrase on the first line of a file and pass
  `--passphrase-file <FILE>`. SealCraft does not accept a passphrase as a
  command-line argument or an environment variable, where other processes
  could read it.
- `keygen --no-passphrase` writes the identity unencrypted. This is weaker:
  anyone who can read the file can decrypt and sign as that member. Use it
  only for identities that must run unattended, such as an agent's.
- Plain identity files made by v0 keep working.

## MCP server

```sh
sealcraft keygen --no-passphrase --name agent --out agent.json
sealcraft --vault ./vault -i agent.json mcp
```

The server reads the protocol on stdin, so it cannot prompt. It refuses to
start with a passphrase-protected identity unless `--passphrase-file` is given.

Tools: `vault_status`, `vault_seal`, `vault_list`, `vault_verify`,
`vault_head`, `vault_log`, `vault_report`.

- Results never include file contents.
- Decrypted file names, sizes and notes are withheld unless you start the
  server with `--expose-names`.
- Agents cannot decrypt unless you start it with `--allow-open`, which adds
  `vault_open` (writes to a path on disk and logs the access; still returns no
  contents). An agent that can also read that path can of course read the file.

Give the agent its own identity, so the log shows what the agent did
separately from what people did.

## Known limitations

- **An unlocked identity is only as safe as the machine.** The passphrase
  protects the identity file at rest. Identities made with `--no-passphrase`,
  and passphrase files, are protected only by file permissions (mode 0600 on
  Unix for identity files).
- **Removing a member is not retroactive.** They keep the ability to decrypt
  anything that was encrypted to them, including old copies in sync history
  or backups. `rekey` only changes the files going forward.
- **A lost key means lost files** if no other member can open them. There is
  no recovery mechanism.
- **Any member can add or remove members.** There are no roles yet.
- **One writer at a time.** A lock file prevents concurrent writes on one
  machine, but two people writing through a synced folder at the same moment
  will fork the log: the sync tool keeps one copy, and objects recorded only
  in the other show up in `verify` as unreferenced files. There is no merge.
- **Crash windows.** A crash between writing an object and appending its log
  entry leaves a stray file (reported as a warning); a crash during `rekey`
  can leave an object that no longer matches the log (reported as modified).
- **Not post-quantum.** Files are encrypted to classic X25519 age recipients.
  age now offers post-quantum recipients; moving to them needs a migration
  path for existing vaults and has not been designed yet.
- Secret keys are wiped from memory on a best-effort basis only; copies made
  inside the cryptography libraries are outside SealCraft's control.
- There is no virtual drive.

## Roadmap

1. Hardware keys for identities.
2. Trusted timestamp anchoring of the log head (RFC 3161; in Mexico,
   NOM-151-SCFI-2016 constancias through a certified provider).
3. Roles and member-change approval.
4. Multi-writer logs that merge instead of fork.
5. Optional malware scan (YARA-X) before sealing.
6. Desktop app and mountable drive.
7. Independent security audit before 1.0.

## Development

```sh
cargo test          # unit and integration tests, including tampering cases
cargo clippy --all-targets -- -D warnings
scripts/demo.sh
cargo deny check    # dependency licenses, advisories and sources
```

CI runs formatting, clippy and the tests on Linux, macOS and Windows, the demo
script on Linux and macOS, and `cargo deny` on every push and pull request
plus once a week.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or
[MIT license](LICENSE-MIT) at your option.
