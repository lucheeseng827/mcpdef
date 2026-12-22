// SPDX-License-Identifier: Apache-2.0
//! `subscriptions/listen`: a 2026-07-28 client's stream of word that what a
//! list shows changed, over HTTP and over stdio. It opens with an
//! acknowledgement of what the gateway honours, tells the client of each
//! change it asked about, tagged with its subscription, stays open across a
//! reload and an upstream that starts again, and ends with its completion
//! result when the gateway stops.

use mcpdef::gateway::{key_digest, Caller, IssuedKey};
use mcpdef::listener::{serve_http_on, AuthState, HttpConfig};
use mcpdef::{
    serve_stdio_on, Config, Connect, Gateway, HealthState, Planned, Reconfig, Startup, Supervised,
    UpstreamOptions, STDIO_INFLIGHT, STDIO_WAITING,
};
use mcpdef_audit::{read_all, Ledger};
use mcpdef_auth::Principal;
use mcpdef_core::wire::{meta_key, WireMode, SPEC_2026_07_28};
use mcpdef_core::{method, Id, Message};
use mcpdef_transport::{duplex_pair, Duplex, Transport};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader, DuplexStream, Lines};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

/// How long a test waits for what it expects. Far past what a healthy run
/// takes, so a slow machine does not fail a test that is right.
const PATIENCE: Duration = Duration::from_secs(10);

/// The definition an upstream lists for `name`.
fn tool(name: &str) -> Value {
    json!({ "name": name, "inputSchema": { "type": "object" } })
}

/// An upstream a test changes while it runs, and has say so. Every
/// connection to it lists what it lists now.
#[derive(Clone, Default)]
struct Upstream {
    tools: Arc<Mutex<Vec<Value>>>,
    /// What to send each open connection, unasked.
    outboxes: Arc<Mutex<Vec<mpsc::UnboundedSender<Message>>>>,
    /// Closes each open connection.
    kills: Arc<Mutex<Vec<oneshot::Sender<()>>>>,
    /// Set, a connection is refused, and the upstream stays down.
    refusing: Arc<AtomicBool>,
    /// Set, a `tools/list` is never answered.
    stalled: Arc<AtomicBool>,
    /// How many times it was asked `tools/list`.
    tools_asked: Arc<AtomicUsize>,
    /// Set, each call to `slow` is answered.
    released: Arc<Mutex<Option<watch::Sender<bool>>>>,
    /// How many calls to `slow` it holds, answered or not.
    held: Arc<AtomicUsize>,
    /// Set, a new connection waits until it is released.
    connects_held: Arc<Mutex<Option<watch::Sender<bool>>>>,
    /// How many new connections have waited to be released.
    connects_waited: Arc<AtomicUsize>,
}

impl Upstream {
    fn listing(names: &[&str]) -> Self {
        let up = Upstream::default();
        *up.tools.lock().unwrap() = names.iter().map(|name| tool(name)).collect();
        up
    }

    fn add(&self, name: &str) {
        self.tools.lock().unwrap().push(tool(name));
    }

    /// Send `notice`, a notification with no params, on every open
    /// connection.
    fn say(&self, notice: &str) {
        for outbox in self.outboxes.lock().unwrap().iter() {
            let _ = outbox.send(Message::notification(notice, None));
        }
    }

    /// Send `notice` on the connection opened `nth`, from 0, alone.
    fn say_on(&self, nth: usize, notice: &str) {
        let outboxes = self.outboxes.lock().unwrap();
        let _ = outboxes[nth].send(Message::notification(notice, None));
    }

    /// Answer each call to `slow`, held until now.
    fn release(&self) {
        self.released_watch().send_replace(true);
    }

    fn released_watch(&self) -> watch::Sender<bool> {
        let mut released = self.released.lock().unwrap();
        released
            .get_or_insert_with(|| watch::channel(false).0)
            .clone()
    }

    /// Close every open connection, as a crash would.
    fn kill(&self) {
        for kill in self.kills.lock().unwrap().drain(..) {
            let _ = kill.send(());
        }
    }

    /// Refuse every connection from now on.
    fn refuse(&self) {
        self.refusing.store(true, Ordering::SeqCst);
    }

    /// Answer no `tools/list` from now on.
    fn stall(&self) {
        self.stalled.store(true, Ordering::SeqCst);
    }

    fn tools_asked(&self) -> usize {
        self.tools_asked.load(Ordering::SeqCst)
    }

    fn connect(&self) -> Duplex {
        let (near, mut far) = duplex_pair();
        let (outbox, mut pending) = mpsc::unbounded_channel();
        let (kill, mut killed) = oneshot::channel();
        let mine = outbox.clone();
        self.outboxes.lock().unwrap().push(outbox);
        self.kills.lock().unwrap().push(kill);
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    msg = far.recv() => {
                        let Ok(Some(msg)) = msg else { break };
                        // A call to `slow` is answered once it is released,
                        // and holds this connection open until then.
                        if let (Some("slow"), Some(id)) = (msg.tool_name(), msg.id.clone()) {
                            let mut released = me.released_watch().subscribe();
                            me.held.fetch_add(1, Ordering::SeqCst);
                            let mine = mine.clone();
                            tokio::spawn(async move {
                                let _ = released.wait_for(|released| *released).await;
                                let result = json!({ "isError": false, "content": [] });
                                let _ = mine.send(Message::result(id, result));
                            });
                            continue;
                        }
                        for out in me.answer(&msg) {
                            if far.send(out).await.is_err() {
                                return;
                            }
                        }
                    }
                    Some(notice) = pending.recv() => {
                        if far.send(notice).await.is_err() {
                            return;
                        }
                    }
                    _ = &mut killed => return,
                }
            }
        });
        near
    }

    /// What it sends for `msg`: its answer, and for a call to `change`, word
    /// that its tools changed before it, once it lists a tool `fresh`.
    fn answer(&self, msg: &Message) -> Vec<Message> {
        let Some(id) = msg.id.clone() else {
            return Vec::new();
        };
        let result = match msg.method().unwrap_or_default() {
            method::INITIALIZE => json!({
                "protocolVersion": "2025-11-25",
                "capabilities": {
                    "tools": { "listChanged": true },
                    "prompts": { "listChanged": true },
                    "resources": { "listChanged": true },
                },
                "serverInfo": { "name": "mock", "version": "0" },
            }),
            method::TOOLS_LIST => {
                self.tools_asked.fetch_add(1, Ordering::SeqCst);
                if self.stalled.load(Ordering::SeqCst) {
                    return Vec::new();
                }
                json!({ "tools": self.tools.lock().unwrap().clone() })
            }
            method::PROMPTS_LIST => json!({ "prompts": [{ "name": "greet" }] }),
            method::RESOURCES_LIST => json!({ "resources": [{ "uri": "file:///a", "name": "a" }] }),
            method::TOOLS_CALL => {
                let name = msg.tool_name().unwrap_or_default().to_string();
                let result = json!({
                    "isError": false,
                    "content": [{ "type": "text", "text": format!("called {name}") }],
                });
                if name == "change" {
                    self.add("fresh");
                    let changed = Message::notification(method::TOOLS_LIST_CHANGED, None);
                    return vec![changed, Message::result(id, result)];
                }
                result
            }
            _ => return vec![Message::error(id, -32601, "method not found")],
        };
        vec![Message::result(id, result)]
    }

    /// Hold each new connection from now on, until released.
    fn hold_connects(&self) {
        *self.connects_held.lock().unwrap() = Some(watch::channel(false).0);
    }

    fn release_connects(&self) {
        if let Some(held) = self.connects_held.lock().unwrap().take() {
            held.send_replace(true);
        }
    }

    fn connector(&self) -> Connect {
        let me = self.clone();
        Arc::new(move || {
            if me.refusing.load(Ordering::SeqCst) {
                return Box::pin(async { Err(anyhow::anyhow!("refused")) });
            }
            let held = me
                .connects_held
                .lock()
                .unwrap()
                .as_ref()
                .map(watch::Sender::subscribe);
            let me = me.clone();
            Box::pin(async move {
                if let Some(mut released) = held {
                    me.connects_waited.fetch_add(1, Ordering::SeqCst);
                    let _ = released.wait_for(|released| *released).await;
                }
                Ok(Box::new(me.connect()) as Box<dyn Transport>)
            })
        })
    }
}

fn supervised(id: &str, up: &Upstream) -> Supervised {
    Supervised {
        id: id.into(),
        connect: up.connector(),
        options: UpstreamOptions::default(),
    }
}

/// The config of a gateway fronting one server, `a`, with `lines` in its
/// `[[server]]` table.
fn config(lines: &str) -> Config {
    Config::parse(&format!(
        "[gateway]\n[[server]]\nid = \"a\"\ntransport = \"stdio\"\ncommand = [\"unused\"]\n{lines}\n"
    ))
    .unwrap()
}

struct Setup {
    gw: Gateway,
    up: Upstream,
    dir: TempDir,
}

impl Setup {
    /// A gateway serving both revisions, keeping an upstream `a` listing
    /// `echo`, `change` and `slow` running, with `lines` in its `[[server]]`
    /// table.
    async fn new(lines: &str) -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Ledger::open(dir.path().join("audit.log")).unwrap();
        let gw =
            Gateway::new(config(lines).to_policy(), ledger, "agent:test").with_wire(WireMode::Dual);
        let up = Upstream::listing(&["echo", "change", "slow"]);
        gw.start_supervised(vec![supervised("a", &up)], Startup::FailFast)
            .await
            .unwrap();
        Setup { gw, up, dir }
    }

    /// Reload the gateway to `lines` in `a`'s table.
    async fn reload(&self, lines: &str) {
        self.reload_to(lines, false).await;
    }

    /// Reload the gateway to `lines` in `a`'s table, opening `a` again if
    /// `changed`.
    async fn reload_to(&self, lines: &str, changed: bool) {
        let cfg = config(lines);
        self.gw
            .reconfigure(Reconfig {
                policy: cfg.to_policy(),
                rbac: cfg.rbac(),
                rules: cfg.policy_rules(),
                upstream_timeout: None,
                rate_limit: None,
                inspect: None,
                pins: None,
                pin_accept: mcpdef_pin::Severity::Info,
                tool_prefixes: None,
                input: None,
                upstreams: vec![Planned {
                    server: supervised("a", &self.up),
                    changed,
                }],
            })
            .await;
    }

    /// Wait until `a` has started again, `times` over, and is up.
    async fn restarted(&self, times: u64) {
        let until = Instant::now() + PATIENCE;
        loop {
            let status = &self.gw.upstream_status()[0];
            if status.restarts == times && status.health == HealthState::Up {
                return;
            }
            assert!(Instant::now() < until, "{status:?}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// A `subscriptions/listen` under `id`, as a 2026-07-28 client sends it,
/// asking for `notifications`.
fn listen(id: i64, notifications: Value) -> Message {
    Message::request(
        Id::Num(id),
        method::SUBSCRIPTIONS_LISTEN,
        Some(json!({
            "_meta": {
                meta_key::PROTOCOL_VERSION: SPEC_2026_07_28,
                meta_key::CLIENT_CAPABILITIES: {},
            },
            "notifications": notifications,
        })),
    )
}

/// Serve `gw` over HTTP, as `auth` requires: its URL, and the task serving.
async fn serve(gw: &Gateway, auth: Option<AuthState>) -> (String, JoinHandle<anyhow::Result<()>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    let cfg = HttpConfig {
        listen: String::new(),
        allowed_origins: vec![],
        max_inflight: None,
        wire: WireMode::Dual,
    };
    (
        url,
        tokio::spawn(serve_http_on(listener, gw.clone(), cfg, auth)),
    )
}

/// POST `msg` to `url` as a 2026-07-28 client, accepting `accept`, with
/// `token` if one is given.
async fn post(url: &str, msg: &Message, accept: &str, token: Option<&str>) -> reqwest::Response {
    mcpdef_transport::install_crypto_provider();
    let mut sent = reqwest::Client::builder()
        .no_proxy()
        .build()
        .unwrap()
        .post(url)
        .header("content-type", "application/json")
        .header("accept", accept)
        .header("mcp-protocol-version", SPEC_2026_07_28)
        .header("mcp-method", msg.method().unwrap());
    if let Some(token) = token {
        sent = sent.bearer_auth(token);
    }
    tokio::time::timeout(PATIENCE, sent.body(msg.to_json_line()).send())
        .await
        .expect("a response in time")
        .unwrap()
}

const EITHER: &str = "application/json, text/event-stream";

/// The events of an SSE answer.
struct Events {
    resp: reqwest::Response,
    /// What has come of the next event: bytes, as a chunk can end inside a
    /// character.
    read: Vec<u8>,
}

impl Events {
    /// Open the listen stream `msg` asks for on `url`.
    async fn open(url: &str, msg: &Message) -> Events {
        Events::open_with(url, msg, None).await
    }

    async fn open_with(url: &str, msg: &Message, token: Option<&str>) -> Events {
        let resp = post(url, msg, EITHER, token).await;
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers()["content-type"], "text/event-stream");
        assert_eq!(resp.headers()["mcp-protocol-version"], SPEC_2026_07_28);
        Events {
            resp,
            read: Vec::new(),
        }
    }

    /// The next event's message, or `None` once the stream has ended. A
    /// comment is no event, and does not put off when one must come by.
    async fn next(&mut self) -> Option<Message> {
        let deadline = tokio::time::Instant::now() + PATIENCE;
        loop {
            if let Some(end) = self.read.windows(2).position(|two| two == b"\n\n") {
                let event: Vec<u8> = self.read.drain(..end + 2).collect();
                let event = String::from_utf8(event).unwrap();
                let data: String = event
                    .lines()
                    .filter_map(|l| l.strip_prefix("data: "))
                    .collect();
                if !data.is_empty() {
                    return Some(Message::from_json_line(&data).unwrap());
                }
                continue;
            }
            let chunk = tokio::time::timeout_at(deadline, self.resp.chunk())
                .await
                .expect("an event in time")
                .unwrap()?;
            self.read.extend_from_slice(&chunk);
        }
    }

    /// The next event, which must be there.
    async fn told(&mut self) -> Message {
        self.next().await.expect("an event")
    }
}

/// The JSON-RPC message `resp` answers with: an answer, read in time, not a
/// stream to wait on.
async fn answer(resp: reqwest::Response) -> Message {
    let kind = resp.headers()["content-type"].clone();
    assert_eq!(kind, "application/json", "an answer, not a stream");
    let body = tokio::time::timeout(PATIENCE, resp.text())
        .await
        .expect("an answer in time")
        .unwrap();
    Message::from_json_line(&body).unwrap()
}

/// The subscription a message on a stream names.
fn subscription(msg: &Message) -> Value {
    let params = msg.params.as_ref().or(msg.result.as_ref()).expect("params");
    params["_meta"][meta_key::SUBSCRIPTION_ID].clone()
}

/// Whether `msg` is word that a list changed, `kind`, on subscription `id`.
fn is_change(msg: &Message, kind: &str, id: i64) -> bool {
    msg.method() == Some(kind) && msg.id.is_none() && subscription(msg) == id
}

/// The completion result of the listen request `id`.
fn completion(id: i64) -> Message {
    Message::result(
        Id::Num(id),
        json!({ "resultType": "complete", "_meta": { meta_key::SUBSCRIPTION_ID: id } }),
    )
}

/// Wait until `tools/list` on `gw` shows `fresh`: the upstream's word that
/// its tools changed has been acted on.
async fn relisted(gw: &Gateway) {
    let deadline = Instant::now() + PATIENCE;
    loop {
        let list = Message::request(Id::Num(99), method::TOOLS_LIST, None);
        let listed = gw.handle(list).await.unwrap().unwrap();
        let tools = listed.result.unwrap()["tools"].to_string();
        if tools.contains("\"fresh\"") {
            return;
        }
        assert!(Instant::now() < deadline, "never listed fresh: {tools}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Wait until `until` holds.
async fn eventually(what: &str, until: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !until() {
        assert!(Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_stream_opens_with_what_it_honours_and_hears_of_each_change_to_the_tools() {
    let s = Setup::new(r#"prompts = ["*"]"#).await;
    let (url, _serving) = serve(&s.gw, None).await;
    let mut events = Events::open(
        &url,
        &listen(
            7,
            json!({
                "toolsListChanged": true,
                "promptsListChanged": true,
                "resourcesListChanged": true,
                "resourceSubscriptions": ["file:///a"],
            }),
        ),
    )
    .await;
    // What is honoured: the tools, and the prompts the allowlist shows. No
    // resources are: no allowlist shows them, so the one it names is left out.
    let ack = events.told().await;
    assert_eq!(ack.method(), Some(method::SUBSCRIPTIONS_ACKNOWLEDGED));
    assert_eq!(subscription(&ack), 7);
    assert_eq!(
        ack.params.as_ref().unwrap()["notifications"],
        json!({ "toolsListChanged": true, "promptsListChanged": true })
    );
    // The open is recorded, as the gateway's own.
    let records = read_all(s.dir.path().join("audit.log")).unwrap();
    let opened = records
        .iter()
        .find(|r| r.method.as_deref() == Some(method::SUBSCRIPTIONS_LISTEN))
        .expect("the open is recorded");
    assert_eq!(
        (opened.decision.as_str(), opened.server.as_str()),
        ("allow", "(gateway)")
    );

    s.up.add("fresh");
    s.up.say(method::TOOLS_LIST_CHANGED);
    let told = events.told().await;
    assert!(is_change(&told, method::TOOLS_LIST_CHANGED, 7), "{told:?}");
}

#[tokio::test]
async fn a_list_no_allowlist_shows_is_not_honoured() {
    let s = Setup::new("").await;
    let (url, _serving) = serve(&s.gw, None).await;
    let asks = json!({
        "toolsListChanged": true,
        "promptsListChanged": true,
        "resourcesListChanged": true,
    });
    let mut events = Events::open(&url, &listen(2, asks)).await;
    let ack = events.told().await;
    assert_eq!(
        ack.params.as_ref().unwrap()["notifications"],
        json!({ "toolsListChanged": true })
    );
}

#[tokio::test]
async fn a_change_announced_in_a_calls_answer_is_heard() {
    let s = Setup::new("").await;
    let (url, _serving) = serve(&s.gw, None).await;
    let mut events = Events::open(&url, &listen(3, json!({ "toolsListChanged": true }))).await;
    events.told().await;
    let call = Message::request(
        Id::Num(1),
        method::TOOLS_CALL,
        Some(json!({ "name": "change", "arguments": {} })),
    );
    s.gw.handle(call).await.unwrap().unwrap();
    let told = events.told().await;
    assert!(is_change(&told, method::TOOLS_LIST_CHANGED, 3), "{told:?}");
}

#[tokio::test]
async fn each_stream_hears_of_the_lists_it_asked_about_and_no_other() {
    let s = Setup::new("prompts = [\"*\"]\nresources = [\"file:///**\"]").await;
    let (url, _serving) = serve(&s.gw, None).await;
    let mut prompts = Events::open(&url, &listen(1, json!({ "promptsListChanged": true }))).await;
    let mut resources =
        Events::open(&url, &listen(2, json!({ "resourcesListChanged": true }))).await;
    prompts.told().await;
    resources.told().await;
    s.up.say(method::PROMPTS_LIST_CHANGED);
    let told = prompts.told().await;
    assert!(
        is_change(&told, method::PROMPTS_LIST_CHANGED, 1),
        "{told:?}"
    );
    s.up.say(method::RESOURCES_LIST_CHANGED);
    let told = resources.told().await;
    assert!(
        is_change(&told, method::RESOURCES_LIST_CHANGED, 2),
        "{told:?}"
    );
    // Word of the tools, which neither asked about, then the end: each heard
    // nothing more.
    s.up.add("fresh");
    s.up.say(method::TOOLS_LIST_CHANGED);
    relisted(&s.gw).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    s.gw.shut_down();
    assert_eq!(prompts.told().await, completion(1));
    assert_eq!(resources.told().await, completion(2));
}

#[tokio::test]
async fn a_reload_keeps_the_stream_open_and_tells_it_what_it_changed() {
    let s = Setup::new(r#"prompts = ["*"]"#).await;
    let (url, _serving) = serve(&s.gw, None).await;
    let asks = json!({ "toolsListChanged": true, "promptsListChanged": true });
    let mut events = Events::open(&url, &listen(5, asks)).await;
    events.told().await;
    // The prompts its allowlist shows change.
    s.reload(r#"prompts = ["g*"]"#).await;
    let told = events.told().await;
    assert!(
        is_change(&told, method::PROMPTS_LIST_CHANGED, 5),
        "{told:?}"
    );
    // Still open: it hears of the next change.
    s.up.add("fresh");
    s.up.say(method::TOOLS_LIST_CHANGED);
    let told = events.told().await;
    assert!(is_change(&told, method::TOOLS_LIST_CHANGED, 5), "{told:?}");
}

#[tokio::test]
async fn an_upstream_that_starts_again_may_list_other_prompts() {
    let s = Setup::new(r#"prompts = ["*"]"#).await;
    let (url, _serving) = serve(&s.gw, None).await;
    let asks = json!({ "toolsListChanged": true, "promptsListChanged": true });
    let mut events = Events::open(&url, &listen(5, asks)).await;
    events.told().await;
    s.up.kill();
    s.restarted(1).await;
    let told = events.told().await;
    assert!(
        is_change(&told, method::PROMPTS_LIST_CHANGED, 5),
        "{told:?}"
    );
    // Its going down and its starting again are told of its prompts, once
    // or twice as they came. Its tools are as they were, so of those
    // nothing is said.
    s.gw.shut_down();
    loop {
        let told = events.told().await;
        if told == completion(5) {
            break;
        }
        assert!(
            is_change(&told, method::PROMPTS_LIST_CHANGED, 5),
            "{told:?}"
        );
    }
}

#[tokio::test]
async fn an_upstream_that_goes_down_is_told_of_at_once() {
    let s = Setup::new("prompts = [\"*\"]\nresources = [\"file:///**\"]").await;
    let (url, _serving) = serve(&s.gw, None).await;
    let asks = json!({
        "toolsListChanged": true,
        "promptsListChanged": true,
        "resourcesListChanged": true,
    });
    let mut events = Events::open(&url, &listen(6, asks)).await;
    events.told().await;
    // It goes down and stays down: what it showed of its prompts and its
    // resources is shown no more.
    s.up.refuse();
    s.up.kill();
    let told = events.told().await;
    assert!(
        is_change(&told, method::PROMPTS_LIST_CHANGED, 6),
        "{told:?}"
    );
    let told = events.told().await;
    assert!(
        is_change(&told, method::RESOURCES_LIST_CHANGED, 6),
        "{told:?}"
    );
    let list = Message::request(Id::Num(1), method::PROMPTS_LIST, None);
    let listed = s.gw.handle(list).await.unwrap().unwrap();
    assert_eq!(listed.result.unwrap()["prompts"], json!([]));
    // Its tools are listed as they were, so of those nothing is said.
    s.gw.shut_down();
    assert_eq!(events.told().await, completion(6));
}

#[tokio::test]
async fn word_on_a_connection_a_reload_replaced_is_not_passed_on() {
    let s = Setup::new(r#"prompts = ["*"]"#).await;
    let (url, _serving) = serve(&s.gw, None).await;
    let mut events = Events::open(&url, &listen(12, json!({ "promptsListChanged": true }))).await;
    events.told().await;
    // A call keeps the first connection open past a reload that opens `a`
    // again.
    let gw = s.gw.clone();
    let slow = Message::request(
        Id::Num(1),
        method::TOOLS_CALL,
        Some(json!({ "name": "slow", "arguments": {} })),
    );
    let call = tokio::spawn(async move { gw.handle(slow).await });
    eventually("the call is held", || s.up.held.load(Ordering::SeqCst) == 1).await;
    s.reload_to(r#"prompts = ["*"]"#, true).await;
    // That `a` is on a new connection is told.
    let told = events.told().await;
    assert!(
        is_change(&told, method::PROMPTS_LIST_CHANGED, 12),
        "{told:?}"
    );
    // Word on the old one is of a list no longer shown.
    s.up.say_on(0, method::PROMPTS_LIST_CHANGED);
    tokio::time::sleep(Duration::from_millis(300)).await;
    s.gw.shut_down();
    assert_eq!(events.told().await, completion(12));
    s.up.release();
    // It was answered on the old connection, which was open all along.
    let answered = tokio::time::timeout(PATIENCE, call).await;
    let answer = answered.expect("the call ends").unwrap().unwrap().unwrap();
    assert_eq!(answer.id, Some(Id::Num(1)));
    let result = answer.result.expect("a result");
    assert_eq!(result["isError"], false, "{result}");
}

#[tokio::test]
async fn a_connection_serving_while_its_upstream_opens_again_is_told_of_as_it_goes_down() {
    let s = Setup::new(r#"prompts = ["*"]"#).await;
    let (url, _serving) = serve(&s.gw, None).await;
    let mut events = Events::open(&url, &listen(14, json!({ "promptsListChanged": true }))).await;
    events.told().await;
    // Asked to open `a` again, its new connection is slow to come: the old
    // one serves meanwhile.
    s.up.hold_connects();
    assert!(s.gw.restart_upstream("a").is_ok());
    eventually("a new connection waits", || {
        s.up.connects_waited.load(Ordering::SeqCst) == 1
    })
    .await;
    // The old one goes down meanwhile: that is told at once, though the new
    // one still waits.
    s.up.kill();
    let told = events.told().await;
    assert!(
        is_change(&told, method::PROMPTS_LIST_CHANGED, 14),
        "{told:?}"
    );
    s.up.release_connects();
}

#[tokio::test]
async fn an_upstream_not_kept_running_that_goes_down_is_told_of() {
    let dir = tempfile::tempdir().unwrap();
    let ledger = Ledger::open(dir.path().join("audit.log")).unwrap();
    let policy = config(r#"prompts = ["*"]"#).to_policy();
    let mut gw = Gateway::new(policy, ledger, "agent:test").with_wire(WireMode::Dual);
    let up = Upstream::listing(&["echo"]);
    gw.add_upstream("a", Box::new(up.connect())).await.unwrap();
    let (url, _serving) = serve(&gw, None).await;
    let mut events = Events::open(&url, &listen(15, json!({ "promptsListChanged": true }))).await;
    events.told().await;
    up.kill();
    let told = events.told().await;
    assert!(
        is_change(&told, method::PROMPTS_LIST_CHANGED, 15),
        "{told:?}"
    );
}

#[tokio::test]
async fn word_of_prompts_does_not_wait_for_the_tools_to_be_listed() {
    let s = Setup::new(r#"prompts = ["*"]"#).await;
    let (url, _serving) = serve(&s.gw, None).await;
    let mut events = Events::open(&url, &listen(8, json!({ "promptsListChanged": true }))).await;
    events.told().await;
    // Its tools change, and listing them again takes as long as it can.
    s.up.stall();
    s.up.say(method::TOOLS_LIST_CHANGED);
    eventually("the tools are listed again", || s.up.tools_asked() == 2).await;
    // Word of its prompts meanwhile is passed on at once.
    s.up.say(method::PROMPTS_LIST_CHANGED);
    let told = events.told().await;
    assert!(
        is_change(&told, method::PROMPTS_LIST_CHANGED, 8),
        "{told:?}"
    );
}

#[tokio::test]
async fn a_shutdown_ends_each_stream_with_its_completion_result() {
    let s = Setup::new("").await;
    let (url, serving) = serve(&s.gw, None).await;
    let mut events = Events::open(&url, &listen(9, json!({ "toolsListChanged": true }))).await;
    events.told().await;
    s.gw.shut_down();
    assert_eq!(events.told().await, completion(9));
    assert!(events.next().await.is_none(), "the stream ends");
    // And the listener, with it.
    let served = tokio::time::timeout(PATIENCE, serving).await;
    assert!(served.expect("the listener stops").unwrap().is_ok());
}

#[tokio::test]
async fn a_stream_past_max_subscriptions_is_refused_until_one_closes() {
    let s = Setup::new("").await;
    s.gw.set_max_subscriptions(1);
    let (url, _serving) = serve(&s.gw, None).await;
    let mut first = Events::open(&url, &listen(1, json!({ "toolsListChanged": true }))).await;
    first.told().await;
    let refused = post(
        &url,
        &listen(2, json!({ "toolsListChanged": true })),
        EITHER,
        None,
    )
    .await;
    assert_eq!(refused.status(), 200);
    let refused = answer(refused).await;
    assert_eq!(refused.error.unwrap()["code"], -32000);
    // Once the first closes, its place is free.
    drop(first);
    eventually("the first stream closes", || s.gw.listening() == 0).await;
    let mut third = Events::open(&url, &listen(3, json!({ "toolsListChanged": true }))).await;
    assert_eq!(subscription(&third.told().await), 3);
}

#[tokio::test]
async fn a_listen_that_cannot_take_a_stream_is_refused() {
    let s = Setup::new("").await;
    let (url, _serving) = serve(&s.gw, None).await;
    let msg = listen(1, json!({ "toolsListChanged": true }));
    let resp = post(&url, &msg, "application/json", None).await;
    assert_eq!(resp.status(), 406);
    let refused = answer(resp).await;
    assert_eq!(refused.error.unwrap()["code"], -32600);
    assert_eq!(s.gw.listening(), 0);
    // Recorded as the gateway's own refusals are.
    let records = read_all(s.dir.path().join("audit.log")).unwrap();
    let refused = records
        .iter()
        .find(|r| r.method.as_deref() == Some(method::SUBSCRIPTIONS_LISTEN))
        .expect("the refusal is recorded");
    assert_eq!(
        (
            refused.decision.as_str(),
            refused.server.as_str(),
            refused.rule.as_deref()
        ),
        ("deny", "(gateway)", Some("invalid-request"))
    );
}

#[tokio::test]
async fn a_filter_that_does_not_read_is_refused() {
    let s = Setup::new("").await;
    let (url, _serving) = serve(&s.gw, None).await;
    let msg = listen(1, json!({ "toolsListChanged": "please" }));
    let refused = answer(post(&url, &msg, EITHER, None).await).await;
    assert_eq!(refused.error.unwrap()["code"], -32602);
    // The revision requires one.
    let mut msg = listen(2, json!({}));
    msg.params
        .as_mut()
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("notifications");
    let refused = answer(post(&url, &msg, EITHER, None).await).await;
    assert_eq!(refused.error.unwrap()["code"], -32602);
    assert_eq!(s.gw.listening(), 0);
}

#[tokio::test]
async fn a_2025_11_25_listen_is_not_served() {
    let s = Setup::new("").await;
    let msg = Message::request(
        Id::Num(1),
        method::SUBSCRIPTIONS_LISTEN,
        Some(json!({ "notifications": { "toolsListChanged": true } })),
    );
    let reply = s.gw.handle(msg).await.unwrap().unwrap();
    assert_eq!(reply.error.unwrap()["code"], -32601);
}

#[tokio::test]
async fn server_discover_offers_word_of_each_list_offered() {
    let s = Setup::new(r#"prompts = ["*"]"#).await;
    let discover = Message::request(
        Id::Num(1),
        method::SERVER_DISCOVER,
        Some(json!({ "_meta": { meta_key::PROTOCOL_VERSION: SPEC_2026_07_28 } })),
    );
    let reply = s.gw.handle(discover).await.unwrap().unwrap();
    let capabilities = &reply.result.unwrap()["capabilities"];
    assert_eq!(capabilities["tools"]["listChanged"], true);
    assert_eq!(capabilities["prompts"]["listChanged"], true);
    assert!(capabilities.get("resources").is_none(), "{capabilities}");
}

#[tokio::test]
async fn a_reload_that_no_longer_issues_its_key_ends_the_stream() {
    let s = Setup::new("").await;
    let token = "mcpdef_key_listening";
    let key = IssuedKey {
        name: "watcher".into(),
        digest: key_digest(token),
        roles: vec![],
    };
    s.gw.set_keys(vec![key.clone()]);
    let (url, _serving) = serve(&s.gw, Some(AuthState::keys())).await;
    let msg = listen(4, json!({ "toolsListChanged": true }));
    let mut events = Events::open_with(&url, &msg, Some(token)).await;
    events.told().await;
    // A reload that keeps it keeps the stream.
    s.gw.set_keys(vec![key]);
    s.up.add("fresh");
    s.up.say(method::TOOLS_LIST_CHANGED);
    let told = events.told().await;
    assert!(is_change(&told, method::TOOLS_LIST_CHANGED, 4), "{told:?}");
    // One that takes it away ends it.
    s.gw.set_keys(vec![]);
    assert_eq!(events.told().await, completion(4));
    assert!(events.next().await.is_none());
}

/// A reload that keeps a stream's key but takes a role from it ends the
/// stream too: it was let in by a role its key no longer holds. One that
/// gives the key a role more keeps it.
#[tokio::test]
async fn a_reload_that_takes_a_role_from_its_key_ends_the_stream() {
    let s = Setup::new("").await;
    let token = "mcpdef_key_listening";
    let key = |roles: &[&str]| IssuedKey {
        name: "watcher".into(),
        digest: key_digest(token),
        roles: roles.iter().map(|role| role.to_string()).collect(),
    };
    s.gw.set_keys(vec![key(&["a", "b"])]);
    let (url, _serving) = serve(&s.gw, Some(AuthState::keys())).await;
    let msg = listen(4, json!({ "toolsListChanged": true }));
    let mut events = Events::open_with(&url, &msg, Some(token)).await;
    events.told().await;
    s.gw.set_keys(vec![key(&["a", "b", "c"])]);
    s.up.add("fresh");
    s.up.say(method::TOOLS_LIST_CHANGED);
    let told = events.told().await;
    assert!(is_change(&told, method::TOOLS_LIST_CHANGED, 4), "{told:?}");
    s.gw.set_keys(vec![key(&["a", "c"])]);
    assert_eq!(events.told().await, completion(4));
    assert!(events.next().await.is_none());
}

/// A listen let in by a role a reload took from its key before its stream
/// could open opens none, as one whose key it took away does not.
#[tokio::test]
async fn a_key_that_lost_a_role_as_its_listen_comes_opens_no_stream() {
    let s = Setup::new("").await;
    let token = "mcpdef_key_narrowed";
    s.gw.set_keys(vec![IssuedKey {
        name: "watcher".into(),
        digest: key_digest(token),
        roles: vec!["a".into()],
    }]);
    let caller = Caller {
        key: Some(key_digest(token)),
        principal: Some(Principal {
            subject: "watcher".into(),
            scopes: vec![],
            roles: vec!["a".into(), "b".into()],
            client_id: None,
            issuer: "mcpdef".into(),
        }),
        ..Caller::default()
    };
    let msg = listen(4, json!({ "toolsListChanged": true }));
    let refused = s.gw.listen(Id::Num(4), &msg, &caller).await.err();
    let refused = refused.expect("refused");
    assert_eq!(refused.error.unwrap()["code"], -32000);
    assert_eq!(s.gw.listening(), 0);
    let records = read_all(s.dir.path().join("audit.log")).unwrap();
    let refused = records.last().expect("the refusal is recorded");
    assert_eq!(
        (refused.decision.as_str(), refused.rule.as_deref()),
        ("deny", Some("key-revoked"))
    );
}

#[tokio::test]
async fn a_key_taken_away_as_its_listen_comes_opens_no_stream() {
    let s = Setup::new("").await;
    // Let in by a key a reload took away before its stream could open.
    let caller = Caller {
        key: Some(key_digest("mcpdef_key_taken_away")),
        ..Caller::default()
    };
    let msg = listen(4, json!({ "toolsListChanged": true }));
    let refused = s.gw.listen(Id::Num(4), &msg, &caller).await.err();
    let refused = refused.expect("refused");
    assert_eq!(refused.error.unwrap()["code"], -32000);
    assert_eq!(s.gw.listening(), 0);
    let records = read_all(s.dir.path().join("audit.log")).unwrap();
    let refused = records.last().expect("the refusal is recorded");
    assert_eq!(
        (refused.decision.as_str(), refused.rule.as_deref()),
        ("deny", Some("key-revoked"))
    );
}

/// A stdio client of a gateway.
struct Stdio {
    to: Option<DuplexStream>,
    from: Lines<BufReader<DuplexStream>>,
    served: JoinHandle<anyhow::Result<()>>,
}

impl Stdio {
    fn serve(gw: &Gateway) -> Self {
        Stdio::serve_reading(gw, 64 * 1024)
    }

    /// One whose stdout holds `room` bytes it has not read.
    fn serve_reading(gw: &Gateway, room: usize) -> Self {
        let (to, gateway_in) = tokio::io::duplex(64 * 1024);
        let (gateway_out, from) = tokio::io::duplex(room);
        let gw = gw.clone();
        let served = tokio::spawn(async move {
            serve_stdio_on(&gw, BufReader::new(gateway_in), gateway_out).await
        });
        Stdio {
            to: Some(to),
            from: BufReader::new(from).lines(),
            served,
        }
    }

    async fn write(&mut self, msg: Message) {
        let line = format!("{}\n", msg.to_json_line());
        let to = self.to.as_mut().expect("input still open");
        to.write_all(line.as_bytes()).await.unwrap();
    }

    /// The next line, which must come.
    async fn next(&mut self) -> Message {
        let line = tokio::time::timeout(PATIENCE, self.from.next_line())
            .await
            .expect("a line in time")
            .unwrap()
            .expect("a line");
        Message::from_json_line(&line).unwrap()
    }

    /// Whatever it was sent before, answered once a ping sent now is.
    async fn ping(&mut self, id: i64) -> Vec<Message> {
        self.write(Message::request(Id::Num(id), method::PING, None))
            .await;
        let mut before = Vec::new();
        loop {
            let next = self.next().await;
            if next.id == Some(Id::Num(id)) && next.result.is_some() {
                return before;
            }
            before.push(next);
        }
    }
}

fn cancelled(id: i64) -> Message {
    Message::notification(method::CANCELLED, Some(json!({ "requestId": id })))
}

#[tokio::test]
async fn a_stdio_stream_is_told_of_changes_and_ended_with_the_input() {
    let s = Setup::new("").await;
    let mut client = Stdio::serve(&s.gw);
    client
        .write(listen(11, json!({ "toolsListChanged": true })))
        .await;
    let ack = client.next().await;
    assert_eq!(ack.method(), Some(method::SUBSCRIPTIONS_ACKNOWLEDGED));
    assert_eq!(subscription(&ack), 11);
    s.up.add("fresh");
    s.up.say(method::TOOLS_LIST_CHANGED);
    let told = client.next().await;
    assert!(is_change(&told, method::TOOLS_LIST_CHANGED, 11), "{told:?}");
    // The client's input ends: so does the stream, and over stdio the
    // gateway says it tore it down.
    client.to = None;
    assert_eq!(client.next().await, completion(11));
    let torn_down = client.next().await;
    assert_eq!(torn_down.method(), Some(method::CANCELLED));
    assert_eq!(torn_down.params.unwrap()["requestId"], 11);
    let served = tokio::time::timeout(PATIENCE, client.served).await;
    assert!(served.expect("the server returns").unwrap().is_ok());
}

#[tokio::test]
async fn a_stdio_stream_its_client_cancels_says_nothing_more() {
    let s = Setup::new("").await;
    let mut client = Stdio::serve(&s.gw);
    client
        .write(listen(11, json!({ "toolsListChanged": true })))
        .await;
    client.next().await;
    client.write(cancelled(11)).await;
    eventually("the stream closes", || s.gw.listening() == 0).await;
    s.up.add("fresh");
    s.up.say(method::TOOLS_LIST_CHANGED);
    relisted(&s.gw).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(client.ping(1).await, Vec::<Message>::new());
}

#[tokio::test]
async fn stdio_streams_hold_no_place_among_the_requests() {
    let s = Setup::new("").await;
    let many = STDIO_INFLIGHT + STDIO_WAITING + 8;
    s.gw.set_max_subscriptions(many);
    let mut client = Stdio::serve(&s.gw);
    // Each is acknowledged before the next is sent: none was refused, and
    // none waits for a place, though more are open than there are places.
    for id in 1..=many as i64 {
        client
            .write(listen(id, json!({ "toolsListChanged": true })))
            .await;
        let ack = client.next().await;
        assert_eq!(
            ack.method(),
            Some(method::SUBSCRIPTIONS_ACKNOWLEDGED),
            "{ack:?}"
        );
        assert_eq!(subscription(&ack), id);
    }
    assert_eq!(s.gw.listening(), many);
    // And a request still runs.
    assert_eq!(client.ping(0).await, Vec::<Message>::new());
}

#[tokio::test]
async fn a_shutdown_ends_a_stdio_stream_and_its_reading() {
    let s = Setup::new("").await;
    let mut client = Stdio::serve(&s.gw);
    client
        .write(listen(11, json!({ "toolsListChanged": true })))
        .await;
    client.next().await;
    s.gw.shut_down();
    assert_eq!(client.next().await, completion(11));
    assert_eq!(client.next().await.method(), Some(method::CANCELLED));
    // Its input still open, it reads no more and returns.
    let served = tokio::time::timeout(PATIENCE, client.served).await;
    assert!(served.expect("the server returns").unwrap().is_ok());
}

#[tokio::test]
async fn a_stdio_stream_its_client_can_no_longer_be_written_to_closes() {
    let s = Setup::new("").await;
    let mut client = Stdio::serve(&s.gw);
    client
        .write(listen(11, json!({ "toolsListChanged": true })))
        .await;
    client.next().await;
    // The client's stdin is gone, though its stdout is still open: once the
    // gateway finds it cannot write, the stream gives its place back.
    let Stdio { to, from, .. } = client;
    drop(from);
    let mut to = to.unwrap();
    let ping = Message::request(Id::Num(1), method::PING, None);
    to.write_all(format!("{}\n", ping.to_json_line()).as_bytes())
        .await
        .unwrap();
    eventually("the stream closes", || s.gw.listening() == 0).await;
}

#[tokio::test]
async fn a_stdio_client_that_stops_reading_is_told_once_of_what_changed_meanwhile() {
    let s = Setup::new(r#"prompts = ["*"]"#).await;
    // Its stdout holds a few lines it has not read, and no more.
    let mut client = Stdio::serve_reading(&s.gw, 512);
    client
        .write(listen(11, json!({ "promptsListChanged": true })))
        .await;
    client.next().await;
    // It reads nothing while its prompts change, time and again.
    for _ in 0..300 {
        s.up.say(method::PROMPTS_LIST_CHANGED);
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // Once it reads again, it is told of them as they fit, and once more of
    // the rest: not once for each.
    let told = client.ping(1).await;
    assert!(!told.is_empty());
    assert!(told.len() <= 8, "{} told", told.len());
    for told in &told {
        assert!(
            is_change(told, method::PROMPTS_LIST_CHANGED, 11),
            "{told:?}"
        );
    }
}

#[tokio::test]
async fn a_request_not_read_when_the_gateway_stops_is_not_answered() {
    let s = Setup::new("").await;
    s.gw.shut_down();
    // Each time, a request is waiting to be read as the server starts, the
    // gateway already asked to stop.
    for id in 1..=10 {
        let mut client = Stdio::serve(&s.gw);
        client
            .write(Message::request(Id::Num(id), method::PING, None))
            .await;
        let served = tokio::time::timeout(PATIENCE, &mut client.served).await;
        assert!(served.expect("the server returns").unwrap().is_ok());
        let line = tokio::time::timeout(PATIENCE, client.from.next_line()).await;
        assert_eq!(line.expect("its output ends").unwrap(), None, "{id}");
    }
}

#[tokio::test]
async fn a_stdio_stream_its_client_is_not_reading_ends_after_what_changed() {
    let s = Setup::new(r#"prompts = ["*"]"#).await;
    let mut client = Stdio::serve_reading(&s.gw, 512);
    let asks = json!({ "toolsListChanged": true, "promptsListChanged": true });
    client.write(listen(11, asks)).await;
    client.next().await;
    // It reads nothing until its stdout is full, and then the tools change
    // too, and the gateway stops.
    for _ in 0..100 {
        s.up.say(method::PROMPTS_LIST_CHANGED);
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    s.up.add("fresh");
    s.up.say(method::TOOLS_LIST_CHANGED);
    relisted(&s.gw).await;
    s.gw.shut_down();
    // It ends without waiting for the client to read.
    eventually("the stream ends", || s.gw.listening() == 0).await;
    // What changed is told before the end, though no room was left for it.
    let mut told = Vec::new();
    loop {
        let next = client.next().await;
        if next == completion(11) {
            break;
        }
        told.push(next);
    }
    assert!(
        told.iter()
            .any(|told| is_change(told, method::TOOLS_LIST_CHANGED, 11)),
        "{told:?}"
    );
    assert_eq!(client.next().await.method(), Some(method::CANCELLED));
}
