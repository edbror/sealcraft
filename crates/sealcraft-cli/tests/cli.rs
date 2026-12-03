//! Runs the real `sealcraft` binary. Stdin is never a terminal here, so these
//! tests cover exactly the unattended paths.

use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use tempfile::TempDir;

fn run(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_sealcraft"))
        .args(args)
        .current_dir(dir)
        .env_remove("SEALCRAFT_IDENTITY")
        .env_remove("SEALCRAFT_VAULT")
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn write_passphrase(dir: &Path, name: &str, passphrase: &str) {
    let path = dir.join(name);
    fs::write(&path, format!("{passphrase}\n")).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    }
}

#[test]
fn keygen_without_terminal_needs_an_explicit_choice() {
    let dir = TempDir::new().unwrap();
    let output = run(
        dir.path(),
        &["keygen", "--name", "ana", "--out", "ana.json"],
    );
    assert!(!output.status.success());
    assert!(stderr(&output).contains("--passphrase-file"));
    assert!(stderr(&output).contains("--no-passphrase"));
    assert!(!dir.path().join("ana.json").exists());
}

#[test]
fn passphrase_file_flow_end_to_end() {
    let dir = TempDir::new().unwrap();
    let d = dir.path();
    write_passphrase(d, "pw.txt", "correct horse");
    write_passphrase(d, "bad.txt", "battery staple");

    let keygen = run(
        d,
        &[
            "--passphrase-file",
            "pw.txt",
            "keygen",
            "--name",
            "ana",
            "--out",
            "ana.json",
        ],
    );
    assert!(keygen.status.success(), "{}", stderr(&keygen));
    let raw = fs::read(d.join("ana.json")).unwrap();
    assert!(raw.starts_with(b"age-encryption.org/v1"));

    let base = ["-i", "ana.json", "--vault", "vault"];

    // No passphrase file and no terminal: refused, with a hint.
    let no_pw = run(d, &[&base[..], &["init"]].concat());
    assert!(!no_pw.status.success());
    assert!(stderr(&no_pw).contains("--passphrase-file"));

    // Wrong passphrase: refused.
    let wrong = run(
        d,
        &[&base[..], &["--passphrase-file", "bad.txt", "init"]].concat(),
    );
    assert!(!wrong.status.success());
    assert!(stderr(&wrong).contains("wrong passphrase"));
    assert!(!d.join("vault").join("log.jsonl").exists());

    // Right passphrase: init, seal and verify work.
    let with_pw = [&base[..], &["--passphrase-file", "pw.txt"]].concat();
    let init = run(d, &[&with_pw[..], &["init"]].concat());
    assert!(init.status.success(), "{}", stderr(&init));
    fs::write(d.join("a.txt"), b"hola").unwrap();
    let seal = run(d, &[&with_pw[..], &["seal", "a.txt"]].concat());
    assert!(seal.status.success(), "{}", stderr(&seal));
    let verify = run(d, &["--vault", "vault", "verify"]);
    assert!(verify.status.success());
}

#[test]
fn mcp_refuses_a_protected_identity_without_a_passphrase_file() {
    let dir = TempDir::new().unwrap();
    let d = dir.path();
    write_passphrase(d, "pw.txt", "correct horse");
    let base = [
        "-i",
        "ana.json",
        "--vault",
        "vault",
        "--passphrase-file",
        "pw.txt",
    ];
    assert!(run(
        d,
        &[&base[..], &["keygen", "--name", "ana", "--out", "ana.json"]].concat()
    )
    .status
    .success());
    assert!(run(d, &[&base[..], &["init"]].concat()).status.success());

    let refused = run(d, &["-i", "ana.json", "--vault", "vault", "mcp"]);
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
    let message = stderr(&refused);
    assert!(message.contains("cannot prompt"));
    assert!(message.contains("--passphrase-file"));

    // With the passphrase file the server starts and answers a request.
    let mut child = Command::new(env!("CARGO_BIN_EXE_sealcraft"))
        .args([&base[..], &["mcp"]].concat())
        .current_dir(d)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"ping\"}\n")
        .unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout).contains("\"id\":1"));
}

#[test]
fn unprotected_identity_needs_no_passphrase() {
    let dir = TempDir::new().unwrap();
    let d = dir.path();
    let keygen = run(
        d,
        &[
            "keygen",
            "--no-passphrase",
            "--name",
            "agent",
            "--out",
            "agent.json",
        ],
    );
    assert!(keygen.status.success(), "{}", stderr(&keygen));
    assert!(fs::read(d.join("agent.json")).unwrap().starts_with(b"{"));
    let init = run(d, &["-i", "agent.json", "--vault", "vault", "init"]);
    assert!(init.status.success(), "{}", stderr(&init));
}

#[test]
fn no_passphrase_and_passphrase_file_conflict() {
    let dir = TempDir::new().unwrap();
    write_passphrase(dir.path(), "pw.txt", "x");
    let output = run(
        dir.path(),
        &[
            "--passphrase-file",
            "pw.txt",
            "keygen",
            "--no-passphrase",
            "--name",
            "a",
            "--out",
            "a.json",
        ],
    );
    assert!(!output.status.success());
    assert!(!dir.path().join("a.json").exists());
}
