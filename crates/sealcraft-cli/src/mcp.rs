//! A minimal Model Context Protocol server over stdio (newline-delimited
//! JSON-RPC 2.0).
//!
//! Design rule: tool results never contain file contents. By default they do
//! not contain decrypted file names either, and agents cannot decrypt at all.
//! `--expose-names` and `--allow-open` opt in to each.

use std::io::{self, BufRead, Write};
use std::path::Path;

use anyhow::Result;
use sealcraft_core::{Identity, Vault};
use serde_json::{json, Value};

use crate::{list_objects, log_rows};

const SUPPORTED_PROTOCOLS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

pub struct Options {
    pub allow_open: bool,
    pub expose_names: bool,
}

struct Server {
    vault: Vault,
    identity: Identity,
    options: Options,
}

pub fn serve(vault: Vault, identity: Identity, options: Options) -> Result<()> {
    let server = Server {
        vault,
        identity,
        options,
    };
    eprintln!(
        "sealcraft mcp: serving vault {} as '{}' (allow_open={}, expose_names={})",
        server.vault.root().display(),
        server.identity.name(),
        server.options.allow_open,
        server.options.expose_names
    );
    let stdin = io::stdin();
    let mut stdout = io::stdout().lock();
    for line in stdin.lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        if let Some(response) = server.handle_line(&line) {
            writeln!(stdout, "{response}")?;
            stdout.flush()?;
        }
    }
    Ok(())
}

fn rpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

impl Server {
    fn handle_line(&self, line: &str) -> Option<Value> {
        let request: Value = match serde_json::from_str(line) {
            Ok(value) => value,
            Err(_) => return Some(rpc_error(Value::Null, -32700, "parse error")),
        };
        let id = request.get("id").cloned();
        let Some(method) = request.get("method").and_then(Value::as_str) else {
            // A response or malformed message; only answer if it has an id
            // and no result/error (i.e. it was meant as a request).
            return match id {
                Some(id) if request.get("result").is_none() && request.get("error").is_none() => {
                    Some(rpc_error(id, -32600, "invalid request"))
                }
                _ => None,
            };
        };
        let params = request.get("params").cloned().unwrap_or(json!({}));

        // Notifications get no response.
        let id = id?;

        let result = match method {
            "initialize" => Ok(self.initialize(&params)),
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": self.tools() })),
            "tools/call" => self.call(&params),
            _ => Err((-32601, format!("method not found: {method}"))),
        };
        Some(match result {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err((code, message)) => rpc_error(id, code, &message),
        })
    }

    fn initialize(&self, params: &Value) -> Value {
        let requested = params
            .get("protocolVersion")
            .and_then(Value::as_str)
            .unwrap_or("");
        let version = if SUPPORTED_PROTOCOLS.contains(&requested) {
            requested
        } else {
            SUPPORTED_PROTOCOLS[0]
        };
        json!({
            "protocolVersion": version,
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "sealcraft", "version": env!("CARGO_PKG_VERSION") },
            "instructions": "SealCraft is an encrypted evidence vault with a signed, hash-chained custody log. \
                Use vault_seal to encrypt a file from disk into the vault, vault_verify to check integrity, \
                and vault_head to get the log head hash for anchoring outside the vault. \
                Tool results never include file contents.",
        })
    }

    fn tools(&self) -> Vec<Value> {
        let empty = json!({ "type": "object", "properties": {}, "additionalProperties": false });
        let mut tools = vec![
            json!({
                "name": "vault_status",
                "description": "Summarize the vault: id, members, number of objects, log length and head hash.",
                "inputSchema": empty,
            }),
            json!({
                "name": "vault_seal",
                "description": "Encrypt a file from disk into the vault for all current members and record it in the custody log. Returns the object id and hashes. The file's contents are never returned.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "path": { "type": "string", "description": "Absolute path of the file to seal." },
                        "note": { "type": "string", "description": "Optional note stored in the encrypted metadata." }
                    },
                    "required": ["path"],
                    "additionalProperties": false
                },
            }),
            json!({
                "name": "vault_list",
                "description": "List sealed objects with who sealed them and when. File names are included only if the server was started with --expose-names.",
                "inputSchema": empty,
            }),
            json!({
                "name": "vault_verify",
                "description": "Verify the custody log (hash chain, signatures, membership) and every object file against it. Pass expect_head with a previously recorded head hash to detect removed or rewritten entries.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "expect_head": { "type": "string", "description": "A log head hash recorded earlier." }
                    },
                    "additionalProperties": false
                },
            }),
            json!({
                "name": "vault_head",
                "description": "Return the current log head hash and length. Record or timestamp this value outside the vault to anchor the log.",
                "inputSchema": empty,
            }),
            json!({
                "name": "vault_log",
                "description": "Return the custody log as a list of events (sequence, time, actor, kind, object id).",
                "inputSchema": empty,
            }),
            json!({
                "name": "vault_report",
                "description": "Write a Markdown chain-of-custody report to a file on disk and return its path.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "dest": { "type": "string", "description": "Absolute path for the report file." }
                    },
                    "required": ["dest"],
                    "additionalProperties": false
                },
            }),
        ];
        if self.options.allow_open {
            tools.push(json!({
                "name": "vault_open",
                "description": "Decrypt an object to a new file on disk and record the access in the custody log. Returns the path and size, not the contents.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "object_id": { "type": "string", "description": "Object id or unique prefix (6+ characters)." },
                        "dest": { "type": "string", "description": "Absolute path to write to. Must not exist." }
                    },
                    "required": ["object_id", "dest"],
                    "additionalProperties": false
                },
            }));
        }
        tools
    }

    fn call(&self, params: &Value) -> std::result::Result<Value, (i64, String)> {
        let name = params
            .get("name")
            .and_then(Value::as_str)
            .ok_or((-32602, "missing tool name".to_string()))?;
        let args = params.get("arguments").cloned().unwrap_or(json!({}));
        if !self.tools().iter().any(|t| t["name"] == name) {
            return Err((-32602, format!("unknown tool: {name}")));
        }
        // Tool failures are reported inside the result so the model can see
        // them, as the MCP spec recommends.
        Ok(match self.run_tool(name, &args) {
            Ok(value) => json!({
                "content": [{ "type": "text", "text": value.to_string() }],
                "isError": false,
            }),
            Err(e) => json!({
                "content": [{ "type": "text", "text": format!("{e:#}") }],
                "isError": true,
            }),
        })
    }

    fn run_tool(&self, name: &str, args: &Value) -> Result<Value> {
        let text_arg = |key: &str| -> Result<&str> {
            args.get(key)
                .and_then(Value::as_str)
                .ok_or_else(|| anyhow::anyhow!("missing string argument '{key}'"))
        };
        let reader = self.options.expose_names.then_some(&self.identity);
        Ok(match name {
            "vault_status" => {
                let state = self.vault.replay()?;
                state.require_clean()?;
                json!({
                    "vault_id": state.vault_id,
                    "acting_as": self.identity.name(),
                    "members": state.members.values().map(|m| m.name.clone()).collect::<Vec<_>>(),
                    "objects": state.objects.len(),
                    "entries": state.entries.len(),
                    "head": state.head(),
                })
            }
            "vault_seal" => {
                let note = args.get("note").and_then(Value::as_str).map(str::to_string);
                let receipt =
                    self.vault
                        .seal(&self.identity, Path::new(text_arg("path")?), note)?;
                serde_json::to_value(receipt)?
            }
            "vault_list" => json!({ "objects": list_objects(&self.vault, reader)? }),
            "vault_verify" => {
                let expect = args.get("expect_head").and_then(Value::as_str);
                serde_json::to_value(self.vault.verify(expect)?)?
            }
            "vault_head" => {
                let state = self.vault.replay()?;
                state.require_clean()?;
                json!({ "head": state.head(), "entries": state.entries.len() })
            }
            "vault_log" => json!({ "entries": log_rows(&self.vault.replay()?) }),
            "vault_report" => {
                let dest = Path::new(text_arg("dest")?);
                if dest.exists() {
                    anyhow::bail!("{} already exists", dest.display());
                }
                std::fs::write(dest, self.vault.custody_report(reader)?)?;
                json!({ "report_file": dest.display().to_string() })
            }
            "vault_open" => {
                let receipt = self.vault.open_object(
                    &self.identity,
                    text_arg("object_id")?,
                    Path::new(text_arg("dest")?),
                )?;
                let mut value = serde_json::to_value(receipt)?;
                if !self.options.expose_names {
                    if let Some(map) = value.as_object_mut() {
                        map.remove("name");
                    }
                }
                value
            }
            other => anyhow::bail!("unknown tool: {other}"),
        })
    }
}
