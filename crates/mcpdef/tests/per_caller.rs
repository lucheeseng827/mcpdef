// SPDX-License-Identifier: Apache-2.0
//! `[[server]] isolation = "per-caller"`, over the HTTP listener, to callers
//! with client keys: each caller has an instance of the server of its own, a
//! process here, and what one leaves in its instance no other caller's
//! request reaches: not a call, a read, a prompt or a completion. Each
//! record of a request an instance served names it, and its opening and its
//! going down are recorded under its caller. An instance that goes down is
//! opened again by its caller's next request, and a restart opens each
//! caller's again; a reload that changes the server opens new ones, once its
//! new settings open, and one that leaves it as it was keeps them. A request
//! no credential names is refused such a server. A shared server, the
//! default, is every caller's.

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use mcpdef::connect::build_gateway;
use mcpdef::gateway::InstanceCount;
use mcpdef::listener::{serve_http_on, AuthState, HttpConfig};
use mcpdef::metrics::render_upstreams;
use mcpdef::reload::{channel, Outcome, Reloader, Reloads, Snapshot};
use mcpdef::{Config, Gateway};
use mcpdef_audit::{read_all, Record};
use mcpdef_core::wire::WireMode;
use mcpdef_core::{method, Id, Message};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_mcpdef");
const MOCK: &str = env!("CARGO_BIN_EXE_mock_mcp_server");

/// A task stopped however the test ends.
struct Aborted(tokio::task::JoinHandle<()>);

impl Drop for Aborted {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// `mcpdef keys create`: the key, and the `[[key]]` table it prints.
fn create(name: &str) -> (String, String) {
    let out = Command::new(BIN)
        .args(["keys", "create", "--name", name, "--role", "user"])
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

/// A gateway's config: the mock as `mock`, started with `args` and with
/// `server` in its table, and the client keys `keys`, each holding the role
/// `user`, which grants `grants`.
fn config_text(dir: &Path, args: &[&str], server: &str, grants: &str, keys: &[&str]) -> String {
    let command: Vec<&str> = [MOCK, "--counts", "--with-pid"]
        .into_iter()
        .chain(args.iter().copied())
        .collect();
    format!(
        "[gateway]\nlisten = \"127.0.0.1:7878\"\naudit = {audit:?}\nstate_dir = {state:?}\n\n\
         [gateway.auth]\nenabled = true\nmethods = [\"key\"]\n\n\
         [[role]]\nname = \"user\"\ngrants = {grants}\n\n\
         [[server]]\nid = \"mock\"\ntransport = \"stdio\"\ncommand = {command:?}\n\
         tools = [\"count\", \"pid\"]\nresources = [\"file:///**\"]\n{server}\n\n{}\n",
        keys.join("\n\n"),
        audit = dir.join("audit.log"),
        state = dir.join("state"),
    )
}

const GRANTS: &str = "[\"mock:count\", \"mock:pid\"]";

/// `GRANTS`, and the role's grants of `mock`'s resources and prompts.
const EVERYTHING: &str = "[\"mock:count\", \"mock:pid\"]\n\
     resource_grants = [\"mock:file:///**\"]\nprompt_grants = [\"mock:*\"]";

/// A gateway on the config at `path`, served over HTTP to callers with its
/// client keys, and reloaded when asked.
struct Served {
    url: String,
    gw: Gateway,
    reloads: Reloads,
    _reloading: Aborted,
    _serving: Aborted,
}

async fn served(path: &Path) -> Served {
    let (cfg, text) = Config::load_text(path).unwrap();
    assert_eq!(cfg.validate(), Vec::<String>::new());
    let gw = build_gateway(&cfg).await.unwrap();
    let (reloads, requests) = channel();
    let snapshot = Snapshot::take(text.as_bytes(), &cfg);
    let reloader = Reloader::new(path, None, gw.clone(), cfg, snapshot).with_requests(requests);
    let kept = gw.clone();
    let reloading = Aborted(tokio::spawn(reloader.run(Duration::from_secs(3600))));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let http = HttpConfig {
        listen: listener.local_addr().unwrap().to_string(),
        allowed_origins: vec![],
        max_inflight: None,
        wire: WireMode::default(),
    };
    let serving = Aborted(tokio::spawn(async move {
        serve_http_on(listener, gw, http, Some(AuthState::keys()))
            .await
            .unwrap();
    }));
    Served {
        url,
        gw: kept,
        reloads,
        _reloading: reloading,
        _serving: serving,
    }
}

/// What `request` got, sent with `key`.
async fn send(url: &str, key: &str, request: Value) -> Value {
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let response = client
        .post(url)
        .bearer_auth(key)
        .body(request.to_string())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status().as_u16(), 200);
    serde_json::from_str(&response.text().await.unwrap()).unwrap()
}

/// What a call of `mock`'s `tool` with `arguments`, with `key`, got.
async fn answer(url: &str, key: &str, tool: &str, arguments: Value) -> Value {
    send(
        url,
        key,
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": format!("mock__{tool}"), "arguments": arguments }
        }),
    )
    .await
}

/// The text of what a call of `mock`'s `tool`, with `key`, answered.
async fn call(url: &str, key: &str, tool: &str) -> String {
    let answer = answer(url, key, tool, json!({})).await;
    assert_eq!(answer["result"]["isError"], false, "{answer}");
    answer["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string()
}

/// Wait until `until` holds, for as long as a test may.
async fn eventually(what: &str, until: impl Fn() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !until() {
        assert!(Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn records(dir: &Path) -> Vec<Record> {
    read_all(dir.join("audit.log")).unwrap()
}

/// Each `tools/call` recorded: who made it, and the instance that served it.
fn calls(dir: &Path) -> Vec<(String, Option<String>)> {
    records(dir)
        .into_iter()
        .filter(|r| r.method.as_deref() == Some(method::TOOLS_CALL))
        .map(|r| (r.agent, r.instance))
        .collect()
}

/// Each instance's opening or going down recorded: `up` or `down`, under
/// whom, and which instance.
fn lives(dir: &Path) -> Vec<(String, String, String)> {
    records(dir)
        .into_iter()
        .filter(|r| r.kind.as_deref() == Some("upstream") && r.instance.is_some())
        .map(|r| (r.method.unwrap_or_default(), r.agent, r.instance.unwrap()))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_caller_has_an_instance_of_its_own() {
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ((alice, alice_table), (bob, bob_table)) = (create("alice"), create("bob"));
    let path = dir.path().join("mcpdef.toml");
    let isolated = "isolation = \"per-caller\"";
    let text = config_text(
        dir.path(),
        &[],
        isolated,
        GRANTS,
        &[&alice_table, &bob_table],
    );
    std::fs::write(&path, text).unwrap();
    let s = served(&path).await;

    // What one caller left in its instance, the other's request does not
    // reach: each has its own count, and a process of its own.
    assert_eq!(call(&s.url, &alice, "count").await, "1");
    assert_eq!(call(&s.url, &alice, "count").await, "2");
    assert_eq!(call(&s.url, &bob, "count").await, "1");
    assert_eq!(call(&s.url, &alice, "count").await, "3");
    let (alices, bobs) = (
        call(&s.url, &alice, "pid").await,
        call(&s.url, &bob, "pid").await,
    );
    assert_ne!(alices, bobs);
    assert_eq!(call(&s.url, &alice, "pid").await, alices);

    // Each record of a call names the instance that served it, the same for
    // each of a caller's calls; and each instance's opening is recorded,
    // once, under its caller.
    let calls = calls(dir.path());
    assert_eq!(calls.len(), 7, "{calls:?}");
    let instance_of = |agent: &str| -> Vec<String> {
        let mut instances: Vec<String> = calls
            .iter()
            .filter(|(a, _)| a == agent)
            .map(|(_, i)| i.clone().expect("each names its instance"))
            .collect();
        instances.dedup();
        instances
    };
    let (a, b) = (instance_of("key:alice"), instance_of("key:bob"));
    assert_eq!((a.len(), b.len()), (1, 1), "{calls:?}");
    assert_ne!(a, b);
    assert_eq!(
        lives(dir.path()),
        [
            ("up".to_string(), "key:alice".to_string(), a[0].clone()),
            ("up".to_string(), "key:bob".to_string(), b[0].clone()),
        ]
    );
}

/// A shared server, the default, is every caller's: one process, one count.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_shared_server_is_every_callers() {
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ((alice, alice_table), (bob, bob_table)) = (create("alice"), create("bob"));
    let path = dir.path().join("mcpdef.toml");
    let text = config_text(dir.path(), &[], "", GRANTS, &[&alice_table, &bob_table]);
    std::fs::write(&path, text).unwrap();
    let s = served(&path).await;

    assert_eq!(call(&s.url, &alice, "count").await, "1");
    assert_eq!(call(&s.url, &bob, "count").await, "2");
    assert_eq!(
        call(&s.url, &alice, "pid").await,
        call(&s.url, &bob, "pid").await
    );
    assert!(calls(dir.path()).iter().all(|(_, i)| i.is_none()));
    assert!(lives(dir.path()).is_empty());
}

/// An instance that goes down is recorded so, under its caller, and
/// forgotten: its caller's next request opens another, and no other
/// caller's instance is touched.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_instance_that_goes_down_is_opened_again_by_its_callers_next_request() {
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ((alice, alice_table), (bob, bob_table)) = (create("alice"), create("bob"));
    let path = dir.path().join("mcpdef.toml");
    let isolated = "isolation = \"per-caller\"";
    let text = config_text(
        dir.path(),
        &[],
        isolated,
        GRANTS,
        &[&alice_table, &bob_table],
    );
    std::fs::write(&path, text).unwrap();
    let s = served(&path).await;

    assert_eq!(call(&s.url, &alice, "count").await, "1");
    assert_eq!(call(&s.url, &bob, "count").await, "1");
    let gone = call(&s.url, &alice, "pid").await;
    let first = lives(dir.path())[0].2.clone();
    assert!(Command::new("kill")
        .args(["-9", &gone])
        .status()
        .unwrap()
        .success());

    let until = Instant::now() + Duration::from_secs(10);
    let down = ("down".to_string(), "key:alice".to_string(), first.clone());
    while !lives(dir.path()).contains(&down) {
        assert!(Instant::now() < until, "{:?}", lives(dir.path()));
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(call(&s.url, &alice, "count").await, "1", "a new instance");
    assert_ne!(call(&s.url, &alice, "pid").await, gone);
    assert_eq!(call(&s.url, &bob, "count").await, "2", "bob's untouched");
    let opened: Vec<_> = lives(dir.path())
        .into_iter()
        .filter(|(event, agent, instance)| {
            event == "up" && agent == "key:alice" && *instance != first
        })
        .collect();
    assert_eq!(opened.len(), 1, "{:?}", lives(dir.path()));
}

/// A restart of the server, from the console or the admin API, forgets
/// each caller's instance: each caller's next request opens another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_restart_opens_each_callers_instance_again() {
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ((alice, alice_table), (bob, bob_table)) = (create("alice"), create("bob"));
    let path = dir.path().join("mcpdef.toml");
    let isolated = "isolation = \"per-caller\"";
    let text = config_text(
        dir.path(),
        &[],
        isolated,
        GRANTS,
        &[&alice_table, &bob_table],
    );
    std::fs::write(&path, text).unwrap();
    let s = served(&path).await;
    assert_eq!(call(&s.url, &alice, "count").await, "1");
    assert_eq!(call(&s.url, &alice, "count").await, "2");
    assert_eq!(call(&s.url, &bob, "count").await, "1");

    s.gw.restart_upstream("mock").unwrap();
    assert_eq!(call(&s.url, &alice, "count").await, "1", "a new instance");
    assert_eq!(call(&s.url, &bob, "count").await, "1", "bob's too");
    let opened: Vec<_> = lives(dir.path())
        .into_iter()
        .filter(|(event, _, _)| event == "up")
        .collect();
    assert_eq!(opened.len(), 4, "{opened:?}");
}

/// A reload that leaves the server as it was keeps each caller's instance;
/// one that changes how it is reached opens new ones, on its new settings.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_that_changes_the_server_opens_new_instances() {
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (alice, alice_table) = create("alice");
    let path = dir.path().join("mcpdef.toml");
    let isolated = "isolation = \"per-caller\"";
    let text = config_text(dir.path(), &[], isolated, GRANTS, &[&alice_table]);
    std::fs::write(&path, &text).unwrap();
    let s = served(&path).await;
    assert_eq!(call(&s.url, &alice, "count").await, "1");
    assert_eq!(call(&s.url, &alice, "count").await, "2");

    // The roles change, and the server does not.
    let more = "[\"mock:count\", \"mock:pid\", \"mock:other\"]";
    let text = config_text(dir.path(), &[], isolated, more, &[&alice_table]);
    std::fs::write(&path, text).unwrap();
    let outcome = s.reloads.reload("test".into(), None).await.unwrap();
    assert!(matches!(outcome, Outcome::Applied(_)), "{outcome:?}");
    assert_eq!(call(&s.url, &alice, "count").await, "3", "kept");

    // Its command changes.
    let text = config_text(
        dir.path(),
        &["--label", "x"],
        isolated,
        more,
        &[&alice_table],
    );
    std::fs::write(&path, text).unwrap();
    let outcome = s.reloads.reload("test".into(), None).await.unwrap();
    assert!(matches!(outcome, Outcome::Applied(_)), "{outcome:?}");
    assert_eq!(call(&s.url, &alice, "count").await, "1", "a new one");
}

/// A reload whose new settings for the server do not open leaves each
/// caller's instance serving, as it leaves a shared server's connection;
/// once its keeper opens the new settings, each caller's next request opens
/// an instance on them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_whose_new_settings_do_not_open_keeps_each_callers_instance() {
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (alice, alice_table) = create("alice");
    let path = dir.path().join("mcpdef.toml");
    let isolated = "isolation = \"per-caller\"";
    let text = config_text(dir.path(), &[], isolated, GRANTS, &[&alice_table]);
    std::fs::write(&path, &text).unwrap();
    let s = served(&path).await;
    assert_eq!(call(&s.url, &alice, "count").await, "1");
    let first = call(&s.url, &alice, "pid").await;

    // The new settings start the server only once its token is right.
    let token = dir.path().join("token");
    std::fs::write(&token, "wrong").unwrap();
    let guarded = format!("{isolated}\n\n[server.env]\nTOKEN = {{ file = {token:?} }}");
    let text = config_text(
        dir.path(),
        &["--expect-env", "TOKEN=right"],
        &guarded,
        GRANTS,
        &[&alice_table],
    );
    std::fs::write(&path, text).unwrap();
    let outcome = s.reloads.reload("test".into(), None).await.unwrap();
    let Outcome::Applied(report) = outcome else {
        panic!("{outcome:?}");
    };
    assert_eq!(report.failed.len(), 1, "{report:?}");
    assert_eq!(call(&s.url, &alice, "count").await, "2", "still served");
    assert_eq!(call(&s.url, &alice, "pid").await, first);

    std::fs::write(&token, "right").unwrap();
    let until = Instant::now() + Duration::from_secs(20);
    while call(&s.url, &alice, "pid").await == first {
        assert!(Instant::now() < until, "the new settings never served");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert_eq!(call(&s.url, &alice, "count").await, "1", "a new instance");
}

/// A list of a per-caller server's is its caller's instance's: asking for
/// one opens the caller's instance, as a call does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_is_the_callers_instances() {
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (alice, alice_table) = create("alice");
    let path = dir.path().join("mcpdef.toml");
    let isolated = "isolation = \"per-caller\"";
    let text = config_text(
        dir.path(),
        &["--resources"],
        isolated,
        GRANTS,
        &[&alice_table],
    );
    std::fs::write(&path, text).unwrap();
    let s = served(&path).await;
    let listed = send(
        &s.url,
        &alice,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "resources/list" }),
    )
    .await;
    assert_eq!(
        listed["result"]["resources"][0]["uri"], "file:///notes/readme.md",
        "{listed}"
    );
    let opened = lives(dir.path());
    assert_eq!(opened.len(), 1, "{opened:?}");
    assert_eq!((&opened[0].0[..], &opened[0].1[..]), ("up", "key:alice"));
}

/// A list opens the caller's instances of each per-caller server together:
/// it waits on the slowest of them to open, not on each in turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_opens_each_servers_instance_together() {
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (alice, alice_table) = create("alice");
    let path = dir.path().join("mcpdef.toml");
    // Two servers, each started two seconds late.
    const DELAY_MS: u64 = 2000;
    let delay = DELAY_MS.to_string();
    let isolated = "isolation = \"per-caller\"";
    let text = config_text(
        dir.path(),
        &["--resources", "--start-delay-ms", &delay],
        isolated,
        GRANTS,
        &[&alice_table],
    );
    let (gateway, rest) = text.split_once("[[server]]").unwrap();
    let (server, keys) = rest.split_once("\n\n[[key]]").unwrap();
    let second = server.replace("id = \"mock\"", "id = \"other\"");
    let text = format!("{gateway}[[server]]{server}\n\n[[server]]{second}\n\n[[key]]{keys}");
    std::fs::write(&path, text).unwrap();
    let s = served(&path).await;

    let started = Instant::now();
    let listed = send(
        &s.url,
        &alice,
        json!({ "jsonrpc": "2.0", "id": 1, "method": "resources/list" }),
    )
    .await;
    let took = started.elapsed();
    assert_eq!(
        listed["result"]["resources"][0]["uri"], "file:///notes/readme.md",
        "{listed}"
    );
    let mut opened: Vec<_> = records(dir.path())
        .into_iter()
        .filter(|r| r.kind.as_deref() == Some("upstream") && r.instance.is_some())
        .map(|r| (r.method.unwrap_or_default(), r.server, r.agent))
        .collect();
    opened.sort();
    let up = |server: &str| {
        (
            "up".to_string(),
            server.to_string(),
            "key:alice".to_string(),
        )
    };
    assert_eq!(opened, [up("mock"), up("other")]);
    // One after the other would take at least twice the delay.
    assert!(
        took < Duration::from_millis(2 * DELAY_MS),
        "the list took {took:?}: its servers' instances opened in turn"
    );
}

/// A resource read, a prompt get and a completion of a per-caller server's
/// go to their caller's instance, as a call does, and each record of one
/// names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reads_gets_and_completions_go_to_the_callers_instance() {
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ((alice, alice_table), (bob, bob_table)) = (create("alice"), create("bob"));
    let path = dir.path().join("mcpdef.toml");
    let isolated = "isolation = \"per-caller\"\nprompts = [\"*\"]";
    let text = config_text(
        dir.path(),
        &["--resources"],
        isolated,
        EVERYTHING,
        &[&alice_table, &bob_table],
    );
    std::fs::write(&path, text).unwrap();
    let s = served(&path).await;
    let read = json!({
        "jsonrpc": "2.0", "id": 1, "method": "resources/read",
        "params": { "uri": "file:///notes/readme.md" }
    });
    let get = json!({
        "jsonrpc": "2.0", "id": 2, "method": "prompts/get",
        "params": { "name": "summarize" }
    });
    let complete = json!({
        "jsonrpc": "2.0", "id": 3, "method": "completion/complete",
        "params": {
            "ref": { "type": "ref/prompt", "name": "summarize" },
            "argument": { "name": "note", "value": "" }
        }
    });
    let read_text = |answer: Value| answer["result"]["contents"][0]["text"].clone();
    let got_text = |answer: Value| answer["result"]["messages"][0]["content"]["text"].clone();
    let completed = |answer: Value| answer["result"]["completion"]["values"][0].clone();

    // Each counts in its caller's process, and no other's.
    assert_eq!(call(&s.url, &alice, "count").await, "1");
    assert_eq!(read_text(send(&s.url, &alice, read.clone()).await), "2");
    assert_eq!(got_text(send(&s.url, &bob, get.clone()).await), "1");
    assert_eq!(completed(send(&s.url, &alice, complete.clone()).await), "3");
    assert_eq!(completed(send(&s.url, &bob, complete).await), "2");
    assert_eq!(read_text(send(&s.url, &bob, read).await), "3");
    assert_eq!(got_text(send(&s.url, &alice, get).await), "4");

    let opened: Vec<(String, String)> = lives(dir.path())
        .into_iter()
        .map(|(_, agent, instance)| (agent, instance))
        .collect();
    assert_eq!(opened.len(), 2, "{opened:?}");
    let instance_of = |agent: &str| {
        opened
            .iter()
            .find(|(a, _)| a == agent)
            .map(|(_, instance)| instance.clone())
    };
    let served: Vec<_> = records(dir.path())
        .into_iter()
        .filter(|r| {
            [
                method::TOOLS_CALL,
                method::RESOURCES_READ,
                method::PROMPTS_GET,
                method::COMPLETION_COMPLETE,
            ]
            .contains(&r.method.as_deref().unwrap_or_default())
        })
        .map(|r| (r.decision, r.instance.clone(), instance_of(&r.agent)))
        .collect();
    assert_eq!(served.len(), 7, "{served:?}");
    assert!(
        served
            .iter()
            .all(|(decision, named, own)| decision == "allow" && named.is_some() && named == own),
        "{served:?}"
    );
}

/// What an instance asks its client for no call that can carry it is
/// judged as what the server's own connection asks is, recorded under the
/// caller and the instance, and refused: no other client is asked it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_an_instance_asks_is_judged_and_asked_of_no_other_client() {
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (alice, alice_table) = create("alice");
    let path = dir.path().join("mcpdef.toml");
    let isolated = "isolation = \"per-caller\"\ntools = [\"count\", \"pid\", \"ask\"]";
    let grants = "[\"mock:count\", \"mock:pid\", \"mock:ask\"]";
    let text = config_text(dir.path(), &["--asks"], isolated, grants, &[&alice_table]);
    let text = text.replace("tools = [\"count\", \"pid\"]\n", "").replace(
        "[gateway]\n",
        "[gateway]\ninput_capabilities = [\"elicitation\"]\n",
    );
    std::fs::write(&path, text).unwrap();
    let s = served(&path).await;
    let ask = |method: &str| {
        json!({
            "jsonrpc": "2.0", "id": 1, "method": "tools/call",
            "params": { "name": "mock__ask", "arguments": { "method": method } }
        })
    };
    let answered = |answer: Value| {
        answer["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or_default()
            .to_string()
    };
    let text = answered(send(&s.url, &alice, ask("elicitation/create")).await);
    assert!(
        text.contains("it came from a caller's own instance, whose requests no other client"),
        "{text}"
    );
    // What `input_capabilities` does not name is refused as it is for the
    // server's own connection.
    let text = answered(send(&s.url, &alice, ask("sampling/createMessage")).await);
    assert!(
        text.contains("`[gateway] input_capabilities` does not name `sampling`"),
        "{text}"
    );
    let instance = lives(dir.path())[0].2.clone();
    let asked: Vec<_> = records(dir.path())
        .into_iter()
        .filter(|r| r.rule.as_deref() == Some("input-required"))
        .map(|r| (r.method.unwrap_or_default(), r.server, r.agent, r.instance))
        .collect();
    let of_alice = |method: &str| {
        (
            method.to_string(),
            "mock".to_string(),
            "key:alice".to_string(),
            Some(instance.clone()),
        )
    };
    assert_eq!(
        asked,
        [
            of_alice("elicitation/create"),
            of_alice("sampling/createMessage")
        ]
    );
}

/// A server keeps no more instances than its `max_instances`: a caller with
/// none is refused one past it, and the refusal recorded, while one that has
/// an instance is served. Its status says how many it keeps. Once its
/// instances are let go of, another caller's request opens one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_keeps_no_more_instances_than_its_max_instances() {
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ((alice, alice_table), (bob, bob_table)) = (create("alice"), create("bob"));
    let path = dir.path().join("mcpdef.toml");
    let limited = "isolation = \"per-caller\"\nmax_instances = 1\nidle_ms = 0";
    let text = config_text(
        dir.path(),
        &[],
        limited,
        GRANTS,
        &[&alice_table, &bob_table],
    );
    std::fs::write(&path, text).unwrap();
    let s = served(&path).await;

    assert_eq!(call(&s.url, &alice, "count").await, "1");
    let refused = answer(&s.url, &bob, "count", json!({})).await;
    assert_eq!(refused["result"]["isError"], true, "{refused}");
    let text = refused["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("keeps as many instances as its `max_instances` lets it (1)"),
        "{text}"
    );
    assert_eq!(
        call(&s.url, &alice, "count").await,
        "2",
        "alice's is served"
    );
    let denied: Vec<_> = records(dir.path())
        .into_iter()
        .filter(|r| r.method.as_deref() == Some(method::TOOLS_CALL) && r.decision == "deny")
        .map(|r| (r.agent, r.rule, r.instance))
        .collect();
    assert_eq!(
        denied,
        [(
            "key:bob".to_string(),
            Some("max-instances".to_string()),
            None
        )]
    );
    let kept = InstanceCount {
        open: 1,
        max: 1,
        idle_ms: None,
    };
    assert_eq!(s.gw.upstream_status()[0].instances, Some(kept));
    let gauges = render_upstreams(&s.gw.upstream_status());
    assert!(
        gauges.contains("mcpdef_upstream_instances{server=\"mock\"} 1"),
        "{gauges}"
    );

    // A restart lets alice's go: bob's request opens one, and alice's is
    // refused now.
    s.gw.restart_upstream("mock").unwrap();
    assert_eq!(call(&s.url, &bob, "count").await, "1");
    let refused = answer(&s.url, &alice, "count", json!({})).await;
    assert_eq!(refused["result"]["isError"], true, "{refused}");
}

/// A reload that changes a per-caller server's limits applies them: a
/// caller refused at `max_instances = 1` is served once a reload makes it 2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_that_changes_the_limits_applies_them() {
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ((alice, alice_table), (bob, bob_table)) = (create("alice"), create("bob"));
    let path = dir.path().join("mcpdef.toml");
    let limited = |max: usize| format!("isolation = \"per-caller\"\nmax_instances = {max}");
    let keys = [alice_table.as_str(), bob_table.as_str()];
    std::fs::write(
        &path,
        config_text(dir.path(), &[], &limited(1), GRANTS, &keys),
    )
    .unwrap();
    let s = served(&path).await;
    assert_eq!(call(&s.url, &alice, "count").await, "1");
    let refused = answer(&s.url, &bob, "count", json!({})).await;
    assert_eq!(refused["result"]["isError"], true, "{refused}");

    std::fs::write(
        &path,
        config_text(dir.path(), &[], &limited(2), GRANTS, &keys),
    )
    .unwrap();
    let outcome = s.reloads.reload("test".into(), None).await.unwrap();
    assert!(matches!(outcome, Outcome::Applied(_)), "{outcome:?}");
    assert_eq!(call(&s.url, &bob, "count").await, "1");
    assert_eq!(call(&s.url, &alice, "count").await, "1", "a new instance");
    assert_eq!(s.gw.upstream_status()[0].instances.unwrap().max, 2);
}

/// An instance that serves no request for `idle_ms` is stopped, and recorded
/// so under its caller: `stop`, under the rule `idle`. One used more often
/// than that is kept, and one serving a request that takes longer than that
/// is not stopped while it does. The caller's next request opens another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_idle_instance_is_stopped_and_recorded() {
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (alice, alice_table) = create("alice");
    let path = dir.path().join("mcpdef.toml");
    let idle = "isolation = \"per-caller\"\nidle_ms = 600";
    let text = config_text(
        dir.path(),
        &["--out-of-order"],
        idle,
        GRANTS,
        &[&alice_table],
    );
    std::fs::write(&path, text).unwrap();
    let s = served(&path).await;

    // Used more often than `idle_ms`, for longer than it, it is kept.
    for count in 1..=5 {
        assert_eq!(call(&s.url, &alice, "count").await, count.to_string());
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // A call three times as long as `idle_ms`.
    let slow = answer(&s.url, &alice, "count", json!({ "delay_ms": 1800 })).await;
    assert_eq!(slow["result"]["content"][0]["text"], "6", "{slow}");
    let first = lives(dir.path())[0].2.clone();
    let stopped = ("stop".to_string(), "key:alice".to_string(), first.clone());
    eventually("it is stopped", || lives(dir.path()).contains(&stopped)).await;

    // Stopped once the last call was done, not while it ran.
    let recs = records(dir.path());
    let at = |pick: &dyn Fn(&Record) -> bool| recs.iter().rposition(pick).unwrap();
    let called = at(&|r| r.method.as_deref() == Some(method::TOOLS_CALL));
    let stop = at(&|r| r.method.as_deref() == Some("stop"));
    assert!(called < stop, "{recs:?}");
    let stop = &recs[stop];
    assert_eq!(
        (stop.decision.as_str(), stop.rule.as_deref()),
        ("allow", Some("idle"))
    );
    assert_eq!(s.gw.upstream_status()[0].instances.unwrap().open, 0);

    assert_eq!(call(&s.url, &alice, "count").await, "1", "a new instance");
    let ups = lives(dir.path())
        .into_iter()
        .filter(|(event, _, _)| event == "up")
        .count();
    assert_eq!(ups, 2);
}

/// A Streamable HTTP server that gives each `initialize` a session of its
/// own, keeps a count in each, and says which session a call came in, by
/// its `count` and `session` tools. It ends a session on `DELETE`, and keeps
/// which it ended.
#[derive(Clone, Default)]
struct Sessions {
    counts: Arc<Mutex<HashMap<String, u64>>>,
    given: Arc<AtomicU64>,
    ended: Arc<Mutex<Vec<String>>>,
    /// It gives no session, and keeps one count for every connection.
    stateless: Arc<AtomicBool>,
}

impl Sessions {
    fn ended(&self) -> Vec<String> {
        let mut ended = self.ended.lock().unwrap().clone();
        ended.sort();
        ended
    }
}

/// Serve [`Sessions`]: its endpoint's URL, and what it keeps.
async fn serve_sessions() -> (String, Sessions) {
    let sessions = Sessions::default();
    let app = Router::new()
        .route(
            "/mcp",
            post(posted)
                .get(|| async { StatusCode::METHOD_NOT_ALLOWED })
                .delete(end),
        )
        .with_state(sessions.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, sessions)
}

async fn posted(State(s): State<Sessions>, headers: HeaderMap, body: String) -> Response {
    let msg: Value = serde_json::from_str(&body).unwrap();
    let Some(id) = msg.get("id").cloned() else {
        return StatusCode::ACCEPTED.into_response();
    };
    let result = |result: Value| Json(json!({ "jsonrpc": "2.0", "id": id, "result": result }));
    let refused = |message: &str| {
        Json(json!({
            "jsonrpc": "2.0", "id": id, "error": { "code": -32601, "message": message }
        }))
    };
    let stateless = s.stateless.load(Ordering::SeqCst);
    if msg["method"] == "initialize" {
        let session = match stateless {
            true => String::new(),
            false => format!("s{}", s.given.fetch_add(1, Ordering::SeqCst) + 1),
        };
        s.counts.lock().unwrap().entry(session.clone()).or_insert(0);
        let mut response = result(json!({
            "protocolVersion": "2025-11-25",
            "capabilities": { "tools": {} },
            "serverInfo": { "name": "sessions", "version": "0" }
        }))
        .into_response();
        if !stateless {
            response
                .headers_mut()
                .insert("mcp-session-id", session.parse().unwrap());
        }
        return response;
    }
    let session = match headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) {
        Some(session) => session,
        None if stateless => "",
        None => return refused("no session").into_response(),
    };
    let mut counts = s.counts.lock().unwrap();
    let Some(count) = counts.get_mut(session) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let text = match (msg["method"].as_str(), msg["params"]["name"].as_str()) {
        (Some("tools/list"), _) => {
            let tool = |name: &str| json!({ "name": name, "inputSchema": { "type": "object" } });
            return result(json!({ "tools": [tool("count"), tool("session")] })).into_response();
        }
        (Some("tools/call"), Some("count")) => {
            *count += 1;
            count.to_string()
        }
        (Some("tools/call"), Some("session")) => session.to_string(),
        _ => return refused("not served").into_response(),
    };
    result(json!({ "content": [{ "type": "text", "text": text }], "isError": false }))
        .into_response()
}

async fn end(State(s): State<Sessions>, headers: HeaderMap) -> StatusCode {
    let Some(session) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) else {
        return StatusCode::BAD_REQUEST;
    };
    s.ended.lock().unwrap().push(session.to_string());
    match s.counts.lock().unwrap().remove(session) {
        Some(_) => StatusCode::OK,
        None => StatusCode::NOT_FOUND,
    }
}

/// A gateway's config: [`Sessions`], at `upstream`, as a per-caller
/// `mock` whose instances are never stopped for being idle, and the client
/// keys `keys`, each holding the role `user`, which grants its tools.
fn http_config_text(dir: &Path, upstream: &str, keys: &[&str]) -> String {
    format!(
        "[gateway]\nlisten = \"127.0.0.1:7878\"\naudit = {audit:?}\nstate_dir = {state:?}\n\n\
         [gateway.auth]\nenabled = true\nmethods = [\"key\"]\n\n\
         [[role]]\nname = \"user\"\ngrants = [\"mock:count\", \"mock:session\"]\n\n\
         [[server]]\nid = \"mock\"\ntransport = \"streamable-http\"\nurl = {upstream:?}\n\
         tools = [\"count\", \"session\"]\nisolation = \"per-caller\"\nidle_ms = 0\n\n{}\n",
        keys.join("\n\n"),
        audit = dir.join("audit.log"),
        state = dir.join("state"),
    )
}

/// An HTTP server that gives an instance no session would keep nothing
/// apart for its caller: the request that would open it is refused, as
/// `no-session`, and recorded so, and no instance is kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_http_server_that_gives_no_session_is_refused_per_caller() {
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let (alice, alice_table) = create("alice");
    let (upstream, sessions) = serve_sessions().await;
    sessions.stateless.store(true, Ordering::SeqCst);
    let path = dir.path().join("mcpdef.toml");
    std::fs::write(
        &path,
        http_config_text(dir.path(), &upstream, &[&alice_table]),
    )
    .unwrap();
    let s = served(&path).await;

    let refused = answer(&s.url, &alice, "count", json!({})).await;
    assert_eq!(refused["result"]["isError"], true, "{refused}");
    let text = refused["result"]["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains("gave this caller's instance no session to keep it apart in"),
        "{text}"
    );
    let denied: Vec<_> = records(dir.path())
        .into_iter()
        .filter(|r| r.method.as_deref() == Some(method::TOOLS_CALL))
        .map(|r| (r.decision, r.rule))
        .collect();
    assert_eq!(
        denied,
        [("deny".to_string(), Some("no-session".to_string()))]
    );
    assert!(lives(dir.path()).is_empty(), "no instance kept");
    assert_eq!(s.gw.upstream_status()[0].instances.unwrap().open, 0);
}

/// A per-caller HTTP server gives each caller a session of its own: what
/// one caller leaves in its session, no other's request reaches. Each
/// instance's session is ended once the gateway lets it go; the session of
/// the connection the gateway keeps is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_http_servers_callers_each_have_a_session_of_their_own() {
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ((alice, alice_table), (bob, bob_table)) = (create("alice"), create("bob"));
    let (upstream, sessions) = serve_sessions().await;
    let path = dir.path().join("mcpdef.toml");
    let text = http_config_text(dir.path(), &upstream, &[&alice_table, &bob_table]);
    std::fs::write(&path, text).unwrap();
    let s = served(&path).await;

    assert_eq!(call(&s.url, &alice, "count").await, "1");
    assert_eq!(call(&s.url, &bob, "count").await, "1");
    assert_eq!(call(&s.url, &alice, "count").await, "2");
    let (a, b) = (
        call(&s.url, &alice, "session").await,
        call(&s.url, &bob, "session").await,
    );
    assert_ne!(a, b);
    // The gateway's own connection opened the first session.
    assert!(![&a, &b].contains(&&"s1".to_string()), "{a} {b}");
    assert!(sessions.ended().is_empty());

    // A restart lets each go: their sessions are ended, and the next
    // request of each opens a new one.
    s.gw.restart_upstream("mock").unwrap();
    let mut both = vec![a.clone(), b.clone()];
    both.sort();
    eventually("both sessions are ended", || sessions.ended() == both).await;
    assert_eq!(call(&s.url, &alice, "count").await, "1", "a new session");
    assert_ne!(call(&s.url, &alice, "session").await, a);
}

/// A request no credential names, as a stdio client's is, is refused a
/// per-caller server, and recorded so: there is no one to keep it apart
/// from.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_no_credential_names_is_refused_a_per_caller_server() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mcpdef.toml");
    let isolated = "isolation = \"per-caller\"";
    std::fs::write(&path, config_text(dir.path(), &[], isolated, GRANTS, &[])).unwrap();
    let cfg = Config::load(&path).unwrap();
    let gw = build_gateway(&cfg).await.unwrap();
    let call = Message::request(
        Id::Num(1),
        method::TOOLS_CALL,
        Some(json!({ "name": "mock__count", "arguments": {} })),
    );
    let answer = gw.handle(call).await.unwrap().unwrap();
    let result = answer.result.unwrap();
    assert_eq!(result["isError"], true);
    let text = result["content"][0]["text"].as_str().unwrap();
    assert!(
        text.contains(
            "keeps an upstream for each caller, and no token or client certificate names this one"
        ),
        "{text}"
    );
    let refused: Vec<_> = records(dir.path())
        .into_iter()
        .filter(|r| r.method.as_deref() == Some(method::TOOLS_CALL))
        .map(|r| (r.decision, r.rule, r.instance))
        .collect();
    assert_eq!(
        refused,
        [("deny".to_string(), Some("no-caller".to_string()), None)]
    );
    assert!(lives(dir.path()).is_empty(), "no instance opened");
}
