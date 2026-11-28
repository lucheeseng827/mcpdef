// SPDX-License-Identifier: Apache-2.0
//! `${VAR}` in a config's string values and `--config -` (DIRECTION `D-09`),
//! through the real binary: what a CI job or a pod with no mounted file does.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Output, Stdio};

const BIN: &str = env!("CARGO_BIN_EXE_mcpdef");

const CONFIG: &str = r#"
[gateway]
listen = "127.0.0.1:${MCPDEF_TEST_PORT}"

[[server]]
id        = "up"
transport = "streamable-http"
url       = "${MCPDEF_TEST_UPSTREAM}"
tools     = ["*"]
"#;

/// `mcpdef <args>` in `dir` with `env` set (and nothing else of the test's
/// `MCPDEF_TEST_*`), `stdin` written to standard input.
fn mcpdef(dir: &Path, args: &[&str], env: &[(&str, &str)], stdin: &str) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.args(args)
        .current_dir(dir)
        .env_remove("MCPDEF_TEST_PORT")
        .env_remove("MCPDEF_TEST_UPSTREAM")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    let mut child = cmd.spawn().expect("spawn mcpdef");
    child
        .stdin
        .take()
        .unwrap()
        .write_all(stdin.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

const SET: &[(&str, &str)] = &[
    ("MCPDEF_TEST_PORT", "17878"),
    ("MCPDEF_TEST_UPSTREAM", "https://upstream.example/mcp"),
];

#[test]
fn a_config_on_stdin_with_variables_validates() {
    let dir = tempfile::tempdir().unwrap();
    let out = mcpdef(dir.path(), &["validate", "--config", "-"], SET, CONFIG);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("config valid"), "{}", text(&out));
}

#[test]
fn a_config_file_with_variables_validates() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("mcpdef.toml"), CONFIG).unwrap();
    let out = mcpdef(
        dir.path(),
        &["validate", "--config", "mcpdef.toml"],
        SET,
        "",
    );
    assert!(out.status.success(), "{}", text(&out));
}

#[test]
fn an_unset_variable_fails_and_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let only_port = &[("MCPDEF_TEST_PORT", "17878")];
    let out = mcpdef(
        dir.path(),
        &["validate", "--config", "-"],
        only_port,
        CONFIG,
    );
    assert!(!out.status.success(), "{}", text(&out));
    let said = text(&out);
    assert!(said.contains("MCPDEF_TEST_UPSTREAM is not set"), "{said}");
    assert!(said.contains("server.0.url"), "{said}");
}

#[test]
fn a_literal_dollar_brace_is_written_with_two_dollars() {
    let dir = tempfile::tempdir().unwrap();
    // NOT_READ is set nowhere. Written `${NOT_READ}`, the config fails on it;
    // written `$${NOT_READ}`, the same config validates: the escape is what
    // kept it from being read. Each half alone could pass for another reason
    // (an id is not checked for `${`, so it cannot show the literal itself).
    let read = CONFIG.replace("id        = \"up\"", "id        = \"${NOT_READ}\"");
    let out = mcpdef(dir.path(), &["validate", "--config", "-"], SET, &read);
    assert!(!out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("NOT_READ is not set"), "{}", text(&out));

    let literal = CONFIG.replace("id        = \"up\"", "id        = \"$${NOT_READ}\"");
    let out = mcpdef(dir.path(), &["validate", "--config", "-"], SET, &literal);
    assert!(out.status.success(), "{}", text(&out));
    assert!(text(&out).contains("config valid"), "{}", text(&out));
}

#[test]
fn stdio_serving_cannot_read_its_config_from_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let out = mcpdef(dir.path(), &["run", "--config", "-"], SET, CONFIG);
    assert!(!out.status.success());
    assert!(
        text(&out).contains("reads standard input too"),
        "{}",
        text(&out)
    );
}

#[test]
fn a_bundle_is_signed_from_a_config_on_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let key = mcpdef(dir.path(), &["bundle", "key", "--out", "k.jwk"], &[], "");
    assert!(key.status.success(), "{}", text(&key));
    let literal = CONFIG
        .replace("${MCPDEF_TEST_PORT}", "17878")
        .replace("${MCPDEF_TEST_UPSTREAM}", "https://upstream.example/mcp");
    let out = mcpdef(
        dir.path(),
        &[
            "bundle",
            "sign",
            "--config",
            "-",
            "--key",
            "k.jwk",
            "--revision",
            "1",
        ],
        &[],
        &literal,
    );
    assert!(out.status.success(), "{}", text(&out));
    assert!(dir.path().join("mcpdef.bundle").exists());
}

#[test]
fn bundle_trust_refuses_a_config_on_stdin_before_reading_its_keys() {
    let dir = tempfile::tempdir().unwrap();
    // The keys file does not exist: the error must still be about stdin.
    let out = mcpdef(
        dir.path(),
        &[
            "run",
            "--http",
            "--config",
            "-",
            "--bundle-trust",
            "missing.jwks",
        ],
        SET,
        CONFIG,
    );
    assert!(!out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("has no bundle beside it"),
        "{}",
        text(&out)
    );
}

#[test]
fn a_bundle_is_not_signed_over_a_variable() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("mcpdef.toml"), CONFIG).unwrap();
    let key = mcpdef(dir.path(), &["bundle", "key", "--out", "k.jwk"], &[], "");
    assert!(key.status.success(), "{}", text(&key));
    let out = mcpdef(
        dir.path(),
        &[
            "bundle",
            "sign",
            "--config",
            "mcpdef.toml",
            "--key",
            "k.jwk",
            "--revision",
            "1",
        ],
        SET,
        "",
    );
    assert!(!out.status.success(), "{}", text(&out));
    assert!(
        text(&out).contains("held to a signed bundle may not use"),
        "{}",
        text(&out)
    );
    assert!(!dir.path().join("mcpdef.bundle").exists());
}
