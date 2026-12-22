// SPDX-License-Identifier: Apache-2.0
//! `mcpdef conform`, run as a user runs it: against the mock server over
//! stdio, in each era, and against MCPdef's own HTTP listener in front of it,
//! serving each wire; and against a `[[server]]` of a config, opened with its
//! environment or its credentials. What it reports is checked against what
//! the server is known to do, and its digests against the ones `mcpdef pin`
//! records; what it prints for people, a line for each check; what a
//! `--require` does with a check that does not pass; and that no secret a URL
//! or a command holds shows in what it prints.

use mcpdef_testkit::listening_port;
use serde_json::Value;
use std::io::BufRead;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_mcpdef");
const MOCK: &str = env!("CARGO_BIN_EXE_mock_mcp_server");

/// `mcpdef conform` with `args`, as a script runs it: its report as JSON.
fn conform(args: &[&str]) -> (Output, Value) {
    let out = Command::new(BIN)
        .arg("conform")
        .args(["--timeout", "5", "--format", "json"])
        .args(args)
        .output()
        .unwrap();
    let report = serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "no JSON report ({e}): {}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out, report)
}

/// The status of check `id`.
fn status<'r>(report: &'r Value, id: &str) -> &'r str {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("no check {id} in {report:#}"))["status"]
        .as_str()
        .unwrap()
}

/// The revisions the report says it speaks.
fn spoken(report: &Value) -> Vec<&str> {
    report["revisions"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|r| r["spoken"] == true)
        .map(|r| r["revision"].as_str().unwrap())
        .collect()
}

/// Each tool's name and digest, as the report has them.
fn digests(report: &Value) -> Vec<(String, String)> {
    report["tools"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| {
            (
                t["name"].as_str().unwrap().to_string(),
                t["digest"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// What `mcpdef pin` records of the mock started with `args`, a server of
/// revision `spec`.
fn pinned(dir: &Path, args: &[&str], spec: &str) -> mcpdef_pin::PinStore {
    let pins = dir.join("pins.toml");
    let cfg = dir.join("mcpdef.toml");
    let command: Vec<String> = [MOCK].iter().chain(args).map(|a| a.to_string()).collect();
    std::fs::write(
        &cfg,
        format!(
            "[gateway]\naudit = {:?}\npins = {pins:?}\n\n[[server]]\nid = \"mock\"\n\
             transport = \"stdio\"\nspec = {spec:?}\ncommand = {command:?}\n",
            dir.join("audit.log"),
        ),
    )
    .unwrap();
    let pin = Command::new(BIN)
        .args(["pin", "--config"])
        .arg(&cfg)
        .output()
        .unwrap();
    assert!(
        pin.status.success(),
        "{}",
        String::from_utf8_lossy(&pin.stderr)
    );
    mcpdef_pin::PinStore::load(&pins).unwrap()
}

#[test]
fn a_2025_11_25_server_over_stdio_is_reported_as_it_is() {
    let dir = tempfile::tempdir().unwrap();
    let heard = dir.path().join("heard");
    let (out, report) = conform(&["--", MOCK, "--log-methods", heard.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert_eq!(report["format"], 1);
    assert_eq!(report["calls_tools"], false);
    assert_eq!(report["target"]["kind"], "stdio");
    // It answers every `initialize` with 2025-11-25, so that one it speaks,
    // and the older ones it does not.
    assert_eq!(spoken(&report), ["2025-11-25"]);
    for revision in ["2024-11-05", "2025-03-26", "2025-06-18", "2026-07-28"] {
        assert_eq!(status(&report, &format!("revision.{revision}")), "info");
    }
    assert_eq!(status(&report, "revision.2025-11-25"), "pass");
    assert_eq!(status(&report, "revision.unknown"), "pass");
    assert_eq!(report["handshake"]["initialize"], true);
    assert_eq!(report["handshake"]["meta"], false);
    assert_eq!(report["handshake"].get("session"), None);
    assert_eq!(status(&report, "session.unknown"), "skip");
    assert_eq!(report["tools"]["listed_under"], "2025-11-25");
    for id in [
        "tools.list",
        "tools.unique",
        "tools.names",
        "tools.descriptions",
        "tools.schemas",
    ] {
        assert_eq!(status(&report, id), "pass", "{id}");
    }
    assert_eq!(status(&report, "errors.unknown-method"), "pass");
    // The mock reads no `jsonrpc`: it serves one that says "1.0".
    assert_eq!(status(&report, "errors.malformed"), "warn");
    assert_eq!(status(&report, "errors.still-serving"), "pass");

    // Each digest is the one `mcpdef pin` records.
    let store = pinned(dir.path(), &[], "2025-11-25");
    let found = digests(&report);
    assert!(found.iter().any(|(name, _)| name == "echo"), "{found:?}");
    for (name, digest) in &found {
        assert_eq!(
            store.pinned_hash("mock", name),
            Some(digest.as_str()),
            "{name}"
        );
    }

    // And no `tools/call` reached it.
    let heard = std::fs::read_to_string(&heard).unwrap();
    assert!(!heard.lines().any(|m| m == "tools/call"), "{heard}");
    assert!(heard.lines().any(|m| m == "tools/list"), "{heard}");
}

#[test]
fn a_2026_07_28_server_over_stdio_is_found_by_server_discover() {
    let dir = tempfile::tempdir().unwrap();
    let heard = dir.path().join("heard");
    let (out, report) = conform(&[
        "--",
        MOCK,
        "--modern",
        "--log-methods",
        heard.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(spoken(&report), ["2026-07-28"]);
    assert_eq!(report["handshake"]["initialize"], false);
    assert_eq!(report["handshake"]["meta"], true);
    assert_eq!(status(&report, "revision.2025-11-25"), "info");
    assert_eq!(status(&report, "revision.unknown"), "skip");
    assert_eq!(report["tools"]["listed_under"], "2026-07-28");
    for id in [
        "tools.list",
        "tools.schemas",
        "errors.unknown-method",
        "errors.still-serving",
    ] {
        assert_eq!(status(&report, id), "pass", "{id}");
    }
    // The mock reads no `jsonrpc`: it serves one that says "1.0".
    assert_eq!(status(&report, "errors.malformed"), "warn");

    let store = pinned(dir.path(), &["--modern"], "2026-07-28");
    for (name, digest) in &digests(&report) {
        assert_eq!(
            store.pinned_hash("mock", name),
            Some(digest.as_str()),
            "{name}"
        );
    }
    let heard = std::fs::read_to_string(&heard).unwrap();
    assert!(!heard.lines().any(|m| m == "tools/call"), "{heard}");
}

/// The names of the tools the report lists.
fn names(report: &Value) -> Vec<String> {
    digests(report).into_iter().map(|(name, _)| name).collect()
}

/// MCPdef's own listener in front of the mock, serving `wire`, until dropped.
struct Gateway {
    child: std::process::Child,
    url: String,
}

impl Drop for Gateway {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn gateway(dir: &Path, wire: &str) -> Gateway {
    gateway_with(dir, wire, "")
}

/// [`gateway`], its config ending with `more`.
fn gateway_with(dir: &Path, wire: &str, more: &str) -> Gateway {
    let cfg = dir.join(format!("{wire}.toml"));
    std::fs::write(
        &cfg,
        format!(
            "[gateway]\nlisten = \"127.0.0.1:0\"\naudit = {:?}\nwire = {wire:?}\n\n\
             [[server]]\nid = \"mock\"\ntransport = \"stdio\"\ncommand = [{MOCK:?}]\n\n{more}",
            dir.join(format!("{wire}.log")),
        ),
    )
    .unwrap();
    let mut child = Command::new(BIN)
        .args(["run", "--http", "--config"])
        .arg(&cfg)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let log = Arc::new(Mutex::new(Vec::<String>::new()));
    {
        let log = Arc::clone(&log);
        std::thread::spawn(move || {
            for line in std::io::BufReader::new(stderr)
                .lines()
                .map_while(Result::ok)
            {
                log.lock().unwrap().push(line);
            }
        });
    }
    let until = Instant::now() + Duration::from_secs(20);
    let port = loop {
        if let Some(ready) = log.lock().unwrap().iter().find(|l| l.contains(" ready ")) {
            break listening_port(ready, "streamable-http ");
        }
        assert!(
            Instant::now() < until,
            "no ready line: {:#?}",
            log.lock().unwrap()
        );
        std::thread::sleep(Duration::from_millis(20));
    };
    Gateway {
        child,
        url: format!("http://127.0.0.1:{port}/mcp"),
    }
}

#[test]
fn mcpdefs_own_listener_is_reported_for_the_wire_it_serves() {
    let dir = tempfile::tempdir().unwrap();
    for (wire, speaks) in [
        ("legacy", vec!["2025-11-25"]),
        ("modern", vec!["2026-07-28"]),
        ("dual", vec!["2025-11-25", "2026-07-28"]),
    ] {
        let gateway = gateway(dir.path(), wire);
        let (out, report) = conform(&[gateway.url.as_str()]);
        assert!(
            out.status.success(),
            "{wire}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(report["target"]["kind"], "http", "{wire}");
        assert_eq!(spoken(&report), speaks, "{wire}: {report:#}");
        assert_eq!(report["handshake"]["binding"], "streamable", "{wire}");
        if wire != "modern" {
            // It answers `initialize`, and keeps no session.
            assert_eq!(report["handshake"]["session"], "none", "{wire}");
            assert_eq!(status(&report, "revision.unknown"), "pass", "{wire}");
        }
        assert_eq!(status(&report, "tools.list"), "pass", "{wire}: {report:#}");
        let names = names(&report);
        assert!(
            names.contains(&"mock__echo".to_string()),
            "{wire}: {names:?}"
        );
        // It gives no session, so it is sent no `DELETE`.
        assert_eq!(status(&report, "session.end"), "skip", "{wire}");
        for id in ["errors.unknown-method", "errors.still-serving"] {
            assert_eq!(status(&report, id), "pass", "{wire}: {id}: {report:#}");
        }
        assert!(
            report["checks"]
                .as_array()
                .unwrap()
                .iter()
                .all(|c| c["status"] != "fail"),
            "{wire}: {report:#}"
        );
    }
}

#[test]
fn a_server_that_answers_nothing_is_a_failure_with_its_report() {
    let (out, report) = conform(&["--", "/nonexistent/mcp-server"]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("the server answered nothing"), "{stderr}");
    assert!(stderr.contains("/nonexistent/mcp-server"), "{stderr}");
    assert_eq!(report["revisions"][0]["seen"]["as"], "failed");
    assert_eq!(status(&report, "tools.list"), "skip");
}

#[test]
fn a_server_is_named_once_by_a_url_a_command_or_a_server() {
    for args in [
        vec![],
        vec!["http://127.0.0.1:1/mcp", "--", MOCK],
        vec!["--server", "mock", "http://127.0.0.1:1/mcp"],
        vec!["--server", "mock", "--", MOCK],
        // A config is read only for the server it names.
        vec!["--config", "mcpdef.toml", "http://127.0.0.1:1/mcp"],
        vec!["--format", "yaml", "http://127.0.0.1:1/mcp"],
    ] {
        let out = Command::new(BIN)
            .arg("conform")
            .args(&args)
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
}

/// What it prints by default: what was probed, how it opens and what tools
/// it lists, then a line for each check, its status first, and a tally.
#[test]
fn the_report_for_people_is_a_line_for_each_check() {
    let out = Command::new(BIN)
        .args(["conform", "--timeout", "5", "--", MOCK])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let shown = String::from_utf8(out.stdout).unwrap();
    assert!(serde_json::from_str::<Value>(&shown).is_err(), "{shown}");
    let lines: Vec<&str> = shown.lines().collect();
    assert_eq!(lines[0], format!("target     stdio: {MOCK}"));
    for line in [
        "handshake  initialize: yes, meta: no",
        "tools      2 tools, under 2025-11-25: `echo`, `delete_repo`",
    ] {
        assert!(lines.contains(&line), "{line:?} in {shown}");
    }
    for (status, id) in [
        ("pass", "revision.2025-11-25"),
        ("info", "revision.2024-11-05"),
        ("skip", "session.end"),
        ("pass", "tools.schemas"),
        ("warn", "errors.malformed"),
    ] {
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with(&format!("{status}  {id} "))),
            "{status} {id} in {shown}"
        );
    }
    assert!(
        lines.iter().any(|l| l.starts_with("17 checks: ")),
        "{shown}"
    );
    assert_eq!(lines.last(), Some(&mcpdef_conform::NOTE));
}

/// A check `--require` names must pass: one that only informs or warns
/// fails the command, which says which, and prints the report all the same.
#[test]
fn a_required_check_that_does_not_pass_fails_the_command() {
    let (out, _) = conform(&["--require", "tools.*,errors.unknown-method", "--", MOCK]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The mock speaks no 2024-11-05, and serves a request whose `jsonrpc` is
    // "1.0".
    let (out, report) = conform(&[
        "--require",
        "errors.malformed",
        "--require",
        "revision.2024-11-05,tools.list",
        "--",
        MOCK,
    ]);
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(
            "2 of the 3 checks required did not pass: revision.2024-11-05 (info), \
             errors.malformed (warn)"
        ),
        "{stderr}"
    );
    assert_eq!(status(&report, "errors.malformed"), "warn");

    for named in ["tools.nope", "tools", "*", "tools.list,", ""] {
        let out = Command::new(BIN)
            .args(["conform", "--require", named, "--", MOCK])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2), "{named:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains("it names no check"), "{named:?}: {stderr}");
    }
}

/// A stdio `[[server]]` is started as the gateway starts it, with what its
/// `[server.env]` gives it, and the report calls it by its id.
#[test]
fn a_configured_stdio_server_is_started_with_its_environment() {
    let dir = tempfile::tempdir().unwrap();
    let value = dir.path().join("value");
    std::fs::write(&value, "conform-test-value").unwrap();
    let expect = "MOCK_EXPECTED=conform-test-value";
    let cfg = dir.path().join("mcpdef.toml");
    std::fs::write(
        &cfg,
        format!(
            "[gateway]\naudit = {:?}\n\n[[server]]\nid = \"mock\"\ntransport = \"stdio\"\n\
             command = [{MOCK:?}, \"--expect-env\", {expect:?}]\n\n\
             [server.env]\nMOCK_EXPECTED = {{ file = {value:?} }}\n",
            dir.path().join("audit.log"),
        ),
    )
    .unwrap();
    let (out, report) = conform(&["--config", cfg.to_str().unwrap(), "--server", "mock"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(report["name"], "mock");
    assert_eq!(
        report["target"]["command"],
        serde_json::json!([MOCK, "--expect-env", expect])
    );
    assert_eq!(spoken(&report), ["2025-11-25"]);
    assert_eq!(status(&report, "tools.list"), "pass");

    // Started as the command line names it, it has no such variable, and
    // answers nothing.
    let (out, report) = conform(&["--", MOCK, "--expect-env", expect]);
    assert_eq!(out.status.code(), Some(1));
    assert!(report.get("name").is_none());

    let out = Command::new(BIN)
        .args([
            "conform",
            "--config",
            cfg.to_str().unwrap(),
            "--server",
            "other",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("has no [[server]] with the id \"other\": it has mock"),
        "{stderr}"
    );
}

/// `mcpdef keys create`: a client key, and the `[[key]]` that keeps it.
fn client_key(name: &str, role: &str) -> (String, String) {
    let out = Command::new(BIN)
        .args(["keys", "create", "--name", name, "--role", role])
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let printed = String::from_utf8(out.stdout).unwrap();
    let mut lines = printed
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'));
    let key = lines.next().unwrap().to_string();
    (key, lines.collect::<Vec<_>>().join("\n"))
}

/// An HTTP `[[server]]` is reached as the gateway reaches it, with its
/// `[server.auth]` credentials: here, MCPdef's own listener, which takes its
/// client keys alone, and refuses each request without one.
#[test]
fn a_configured_http_server_is_reached_with_its_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let (key, table) = client_key("conform", "reader");
    let gateway = gateway_with(
        dir.path(),
        "legacy",
        &format!(
            "[gateway.auth]\nenabled = true\nmethods = [\"key\"]\n\n\
             [[role]]\nname = \"reader\"\ngrants = [\"mock:echo\"]\n\n{table}\n"
        ),
    );
    let token = dir.path().join("token");
    std::fs::write(&token, &key).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&token, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let cfg = dir.path().join("client.toml");
    std::fs::write(
        &cfg,
        format!(
            "[gateway]\naudit = {:?}\n\n[[server]]\nid = \"gateway\"\n\
             transport = \"streamable-http\"\nurl = {:?}\n\n\
             [server.auth]\nkind = \"bearer\"\ntoken = {{ file = {token:?} }}\n",
            dir.path().join("client.log"),
            gateway.url,
        ),
    )
    .unwrap();
    let (out, report) = conform(&["--config", cfg.to_str().unwrap(), "--server", "gateway"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(report["name"], "gateway");
    assert_eq!(report["target"]["url"], gateway.url.as_str());
    assert_eq!(spoken(&report), ["2025-11-25"], "{report:#}");
    assert_eq!(status(&report, "tools.list"), "pass", "{report:#}");
    assert!(
        names(&report).contains(&"mock__echo".to_string()),
        "{report:#}"
    );

    // Without its key, each request is refused.
    let (out, report) = conform(&[gateway.url.as_str()]);
    assert!(out.status.success(), "a refusal is an answer");
    assert!(spoken(&report).is_empty(), "{report:#}");
    assert_eq!(
        report["revisions"][3]["seen"],
        serde_json::json!({ "as": "refused", "status": 401 })
    );
}

/// A configured `sse` server is reached as the gateway reaches it, over the
/// 2024-11-05 bridge alone: pointed at a Streamable HTTP endpoint, it is not
/// reached by Streamable HTTP, as the URL alone is.
#[test]
fn a_configured_sse_server_is_reached_over_the_bridge_alone() {
    let dir = tempfile::tempdir().unwrap();
    let gateway = gateway(dir.path(), "legacy");
    let cfg = dir.path().join("client.toml");
    std::fs::write(
        &cfg,
        format!(
            "[gateway]\naudit = {:?}\n\n[[server]]\nid = \"bridge\"\ntransport = \"sse\"\n\
             url = {:?}\n",
            dir.path().join("client.log"),
            gateway.url,
        ),
    )
    .unwrap();
    let (_, report) = conform(&["--config", cfg.to_str().unwrap(), "--server", "bridge"]);
    assert!(spoken(&report).is_empty(), "{report:#}");
    assert!(report["handshake"].get("binding").is_none(), "{report:#}");
    let (_, report) = conform(&[gateway.url.as_str()]);
    assert_eq!(spoken(&report), ["2025-11-25"], "{report:#}");
}

/// A `wasm` module runs in MCPdef's own sandbox, where conform does not
/// reach it: it is refused, before anything is probed.
#[test]
fn a_wasm_server_is_not_probed() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("mcpdef.toml");
    std::fs::write(
        &cfg,
        format!(
            "[gateway]\naudit = {:?}\n\n[[server]]\nid = \"sandboxed\"\ntransport = \"wasm\"\n\
             wasm = {:?}\n",
            dir.path().join("audit.log"),
            dir.path().join("server.wasm"),
        ),
    )
    .unwrap();
    let out = Command::new(BIN)
        .args([
            "conform",
            "--config",
            cfg.to_str().unwrap(),
            "--server",
            "sandboxed",
        ])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("a wasm module runs in MCPdef's own sandbox"),
        "{stderr}"
    );
}

/// What it prints, the report and why it failed, holds no secret of the URL
/// it was given, nor any argument of the command with a credential's shape.
#[test]
fn what_it_prints_holds_no_secret_of_a_url_or_a_command() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);
    let url = format!("http://conform:hunter2@{addr}/mcp?api_key=abc123");
    let token = format!("ghp_{}", "a1B2".repeat(9));
    for format in ["json", "table"] {
        for args in [
            vec![url.as_str()],
            vec!["--", "/nonexistent/mcp-server", "--token", token.as_str()],
        ] {
            let out = Command::new(BIN)
                .args(["conform", "--timeout", "5", "--format", format])
                .args(&args)
                .output()
                .unwrap();
            assert_eq!(out.status.code(), Some(1), "{format} {args:?}");
            let printed = format!(
                "{}{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            for secret in ["hunter2", "abc123", token.as_str()] {
                assert!(!printed.contains(secret), "{format} {args:?}: {printed}");
            }
        }
    }
    let (_, report) = conform(&[url.as_str()]);
    assert_eq!(
        report["target"]["url"],
        format!("http://***:***@{addr}/mcp?api_key=***")
    );
    let (_, report) = conform(&["--", "/nonexistent/mcp-server", "--token", &token]);
    assert_eq!(
        report["target"]["command"],
        serde_json::json!(["/nonexistent/mcp-server", "--token", "***"])
    );
}
