// SPDX-License-Identifier: Apache-2.0
//! `resourceSubscriptions` (0.6 W7a): a 2026-07-28 client's listen names
//! resources it would hear of. MCPdef honours each the caller may read, on a
//! server that tells of it changing, subscribes upstream once for each
//! however many streams hold it, and passes word of a change on only while
//! the caller may still read it.

use mcpdef::gateway::{
    key_digest, Caller, Heard, Isolation, IssuedKey, Listening, RESOURCE_SUBSCRIPTIONS_MAX,
};
use mcpdef::listener::{serve_http_on, HttpConfig};
use mcpdef::{
    Config, Gateway, HealthState, Planned, Reconfig, Startup, Supervised, UpstreamOptions,
};
use mcpdef_audit::{read_all, Ledger, Record};
use mcpdef_auth::Principal;
use mcpdef_core::wire::{meta_key, SpecSetting, WireMode, SPEC_2026_07_28};
use mcpdef_core::{method, Id, Message};
use mcpdef_transport::{duplex_pair, Duplex, Transport};
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;

const PATIENCE: Duration = Duration::from_secs(10);

/// How long a stream is watched for word that should not come.
const QUIET: Duration = Duration::from_millis(300);

/// A server over an in-memory pipe, its resources under `file:///`. A
/// 2025-11-25 one answers `resources/subscribe` and `resources/unsubscribe`;
/// a 2026-07-28 one holds each `subscriptions/listen` open, and says a
/// resource changed on each listen that names it. It keeps what it was
/// asked.
#[derive(Clone, Default)]
struct Upstream {
    /// It speaks 2026-07-28: opened with `server/discover`.
    modern: bool,
    /// It is set `isolation = "per-caller"`.
    per_caller: bool,
    /// Each listen it was sent, in order.
    listens: Arc<Mutex<Vec<Asked>>>,
    /// What befell its listens, in order: each `listen <id> <uris>` asked,
    /// `cancelled <id>`, and `ended <id>`.
    events: Arc<Mutex<Vec<String>>>,
    /// The resources its acknowledgements leave out.
    leaves_out: Arc<Mutex<Vec<String>>>,
    /// Whether it holds each acknowledgement back until `acknowledge`.
    holding: Arc<AtomicBool>,
    held: Arc<Mutex<Vec<(usize, Message)>>>,
    /// Whether it answers a listen `-32601`.
    serves_no_listen: Arc<AtomicBool>,
    /// Whether it says it tells of a resource changing.
    silent: Arc<AtomicBool>,
    /// Whether it refuses `resources/subscribe`.
    refusing: Arc<AtomicBool>,
    /// Whether it leaves `resources/subscribe` and `resources/unsubscribe`
    /// unanswered.
    hanging: Arc<AtomicBool>,
    /// Each `resources/unsubscribe` it was sent, answered or not.
    asked_to_unsubscribe: Arc<Mutex<Vec<String>>>,
    /// The resources it refuses to subscribe, whatever else it does.
    refused: Arc<Mutex<Vec<String>>>,
    /// Each `resources/subscribe` it was sent, answered or not.
    asked: Arc<Mutex<Vec<String>>>,
    subscribed: Arc<Mutex<Vec<String>>>,
    unsubscribed: Arc<Mutex<Vec<String>>>,
    outboxes: Arc<Mutex<Vec<mpsc::UnboundedSender<Message>>>>,
    kills: Arc<Mutex<Vec<oneshot::Sender<()>>>>,
}

impl Upstream {
    /// One that does not say it tells of a resource changing.
    fn silent() -> Self {
        let up = Upstream::default();
        up.silent.store(true, SeqCst);
        up
    }

    fn asked(&self) -> Vec<String> {
        self.asked.lock().unwrap().clone()
    }

    fn subscribed(&self) -> Vec<String> {
        self.subscribed.lock().unwrap().clone()
    }

    /// A 2026-07-28 one.
    fn modern() -> Self {
        Upstream {
            modern: true,
            ..Upstream::default()
        }
    }

    /// The resources each listen open now names.
    fn listening(&self) -> Vec<Vec<String>> {
        let listens = self.listens.lock().unwrap();
        listens
            .iter()
            .filter(|asked| asked.open)
            .map(|asked| asked.uris.clone())
            .collect()
    }

    fn events(&self) -> Vec<String> {
        self.events.lock().unwrap().clone()
    }

    /// Send each acknowledgement held back, and hold none back after.
    fn acknowledge(&self) {
        self.holding.store(false, SeqCst);
        for asked in self.listens.lock().unwrap().iter_mut() {
            asked.acked = true;
        }
        let held: Vec<(usize, Message)> = self.held.lock().unwrap().drain(..).collect();
        let outboxes = self.outboxes.lock().unwrap();
        for (conn, ack) in held {
            let _ = outboxes[conn].send(ack);
        }
    }

    /// Complete each listen open now: its answer, as a server that ends a
    /// listen sends it.
    fn end_listens(&self) {
        let mut listens = self.listens.lock().unwrap();
        let outboxes = self.outboxes.lock().unwrap();
        for asked in listens.iter_mut().filter(|asked| asked.open) {
            asked.open = false;
            self.events
                .lock()
                .unwrap()
                .push(format!("ended {}", asked.id));
            let done = Message::result(id_of(&asked.id), json!({ "resultType": "complete" }));
            let _ = outboxes[asked.conn].send(done);
        }
    }

    fn asked_to_unsubscribe(&self) -> Vec<String> {
        self.asked_to_unsubscribe.lock().unwrap().clone()
    }

    fn unsubscribed(&self) -> Vec<String> {
        self.unsubscribed.lock().unwrap().clone()
    }

    /// Say `uri` changed: a 2025-11-25 one on each connection, a 2026-07-28
    /// one on each listen open that names it and was not left out, tagged
    /// with that listen's subscription.
    fn changed(&self, uri: &str) {
        let outboxes = self.outboxes.lock().unwrap();
        if !self.modern {
            for outbox in outboxes.iter() {
                let note =
                    Message::notification(method::RESOURCES_UPDATED, Some(json!({ "uri": uri })));
                let _ = outbox.send(note);
            }
            return;
        }
        let left_out = self.leaves_out.lock().unwrap().clone();
        for asked in self.listens.lock().unwrap().iter() {
            if asked.open
                && asked.acked
                && asked.uris.iter().any(|u| u == uri)
                && !left_out.iter().any(|u| u == uri)
            {
                let note = Message::notification(
                    method::RESOURCES_UPDATED,
                    Some(json!({ "uri": uri, "_meta": { meta_key::SUBSCRIPTION_ID: asked.id } })),
                );
                let _ = outboxes[asked.conn].send(note);
            }
        }
    }

    /// End each connection, as a crash would.
    fn kill(&self) {
        for kill in self.kills.lock().unwrap().drain(..) {
            let _ = kill.send(());
        }
        for asked in self.listens.lock().unwrap().iter_mut() {
            asked.open = false;
        }
    }

    fn connect(&self) -> Duplex {
        let (near, mut far) = duplex_pair();
        let (outbox, mut pending) = mpsc::unbounded_channel::<Message>();
        let (kill, mut killed) = oneshot::channel();
        let conn = {
            let mut outboxes = self.outboxes.lock().unwrap();
            outboxes.push(outbox);
            outboxes.len() - 1
        };
        self.kills.lock().unwrap().push(kill);
        let me = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    msg = far.recv() => {
                        let Ok(Some(msg)) = msg else { break };
                        for reply in me.answer(&msg, conn) {
                            if far.send(reply).await.is_err() {
                                break;
                            }
                        }
                    }
                    Some(note) = pending.recv() => {
                        if far.send(note).await.is_err() {
                            break;
                        }
                    }
                    _ = &mut killed => break,
                }
            }
        });
        near
    }

    /// What it sends back for `msg`, which came on connection `conn`.
    fn answer(&self, msg: &Message, conn: usize) -> Vec<Message> {
        if msg.method() == Some(method::CANCELLED) {
            let named = msg.params.as_ref().map(|p| p["requestId"].clone());
            for asked in self.listens.lock().unwrap().iter_mut() {
                if asked.open && Some(&asked.id) == named.as_ref() {
                    asked.open = false;
                    self.events
                        .lock()
                        .unwrap()
                        .push(format!("cancelled {}", asked.id));
                }
            }
            return Vec::new();
        }
        let Some(id) = msg.id.clone() else {
            return Vec::new();
        };
        let uri = || {
            msg.params
                .as_ref()
                .and_then(|p| p["uri"].as_str())
                .unwrap_or_default()
                .to_string()
        };
        let resources = if self.silent.load(SeqCst) {
            json!({})
        } else {
            json!({ "subscribe": true })
        };
        vec![match msg.method() {
            Some(method::INITIALIZE) => Message::result(
                id,
                json!({
                    "protocolVersion": "2025-11-25",
                    "capabilities": { "tools": {}, "resources": resources },
                    "serverInfo": { "name": "mock", "version": "1" },
                }),
            ),
            Some(method::SERVER_DISCOVER) if self.modern => Message::result(
                id,
                json!({
                    "supportedVersions": [SPEC_2026_07_28],
                    "capabilities": { "tools": {}, "resources": resources },
                    "serverInfo": { "name": "mock", "version": "1" },
                }),
            ),
            Some(method::SUBSCRIPTIONS_LISTEN) if self.modern => {
                if self.serves_no_listen.load(SeqCst) {
                    self.events.lock().unwrap().push("refused".into());
                    return vec![Message::error(id, -32601, "no listens here")];
                }
                let uris: Vec<String> = msg
                    .params
                    .as_ref()
                    .and_then(|p| {
                        p["notifications"]["resourceSubscriptions"]
                            .as_array()
                            .cloned()
                    })
                    .unwrap_or_default()
                    .iter()
                    .filter_map(|u| u.as_str().map(str::to_string))
                    .collect();
                let id = json!(id);
                self.events
                    .lock()
                    .unwrap()
                    .push(format!("listen {id} {uris:?}"));
                let left_out = self.leaves_out.lock().unwrap().clone();
                let honoured: Vec<&String> =
                    uris.iter().filter(|u| !left_out.contains(u)).collect();
                let ack = Message::notification(
                    method::SUBSCRIPTIONS_ACKNOWLEDGED,
                    Some(json!({
                        "notifications": { "resourceSubscriptions": honoured },
                        "_meta": { meta_key::SUBSCRIPTION_ID: id },
                    })),
                );
                let holding = self.holding.load(SeqCst);
                self.listens.lock().unwrap().push(Asked {
                    conn,
                    id,
                    uris,
                    open: true,
                    acked: !holding,
                });
                if holding {
                    self.held.lock().unwrap().push((conn, ack));
                    return Vec::new();
                }
                ack
            }
            Some(method::TOOLS_LIST) => Message::result(id, json!({ "tools": [] })),
            Some(method::RESOURCES_SUBSCRIBE) => {
                self.asked.lock().unwrap().push(uri());
                if self.hanging.load(SeqCst) {
                    return Vec::new();
                }
                if self.refusing.load(SeqCst) || self.refused.lock().unwrap().contains(&uri()) {
                    return vec![Message::error(id, -32603, "not now")];
                }
                self.subscribed.lock().unwrap().push(uri());
                Message::result(id, json!({}))
            }
            Some(method::RESOURCES_UNSUBSCRIBE) => {
                self.asked_to_unsubscribe.lock().unwrap().push(uri());
                if self.hanging.load(SeqCst) {
                    return Vec::new();
                }
                self.unsubscribed.lock().unwrap().push(uri());
                Message::result(id, json!({}))
            }
            _ => Message::error(id, -32601, "not served"),
        }]
    }

    fn supervised(&self, id: &str) -> Supervised {
        let me = self.clone();
        let spec = if self.modern {
            SpecSetting::V20260728
        } else {
            SpecSetting::default()
        };
        Supervised {
            id: id.into(),
            connect: Arc::new(move || {
                let me = me.clone();
                Box::pin(async move { Ok(Box::new(me.connect()) as Box<dyn Transport>) })
            }),
            options: UpstreamOptions {
                spec,
                isolation: match self.per_caller {
                    true => Isolation::PerCaller,
                    false => Isolation::Shared,
                },
                ..UpstreamOptions::default()
            },
        }
    }
}

/// A listen a 2026-07-28 upstream was sent: on which connection, under which
/// id, naming which resources, whether it is still open, and whether its
/// acknowledgement went out: it tells of a change only after.
struct Asked {
    conn: usize,
    id: Value,
    uris: Vec<String>,
    open: bool,
    acked: bool,
}

/// `id`, a listen's as JSON, as the id its answer goes under.
fn id_of(id: &Value) -> Id {
    serde_json::from_value(id.clone()).unwrap()
}

/// A gateway fronting `servers`, each a `[[server]]` id with the lines of
/// its table and its upstream, under `extra` config.
struct Setup {
    gw: Gateway,
    dir: TempDir,
    servers: Vec<(String, Upstream)>,
}

fn config(servers: &[(&str, &str)], extra: &str) -> Config {
    let mut text = String::from("[gateway]\n");
    for (id, lines) in servers {
        text.push_str(&format!(
            "[[server]]\nid = \"{id}\"\ntransport = \"stdio\"\ncommand = [\"unused\"]\n{lines}\n"
        ));
    }
    text.push_str(extra);
    let cfg = Config::parse(&text).unwrap();
    assert_eq!(cfg.validate(), Vec::<String>::new());
    cfg
}

impl Setup {
    async fn new(servers: &[(&str, &str, Upstream)], extra: &str) -> Setup {
        let dir = tempfile::tempdir().unwrap();
        let ledger = Ledger::open(dir.path().join("audit.log")).unwrap();
        let tables: Vec<(&str, &str)> =
            servers.iter().map(|(id, lines, _)| (*id, *lines)).collect();
        let cfg = config(&tables, extra);
        let gw = Gateway::new(cfg.to_policy(), ledger, "agent:test")
            .with_wire(WireMode::Dual)
            .with_rbac(Some(cfg.rbac()))
            .with_policy_rules(cfg.policy_rules());
        let supervised = servers
            .iter()
            .map(|(id, _, up)| up.supervised(id))
            .collect();
        gw.start_supervised(supervised, Startup::FailFast)
            .await
            .unwrap();
        let servers = servers
            .iter()
            .map(|(id, _, up)| (id.to_string(), up.clone()))
            .collect();
        Setup { gw, dir, servers }
    }

    /// One server, `a`, its resources `file:///srv/**`.
    async fn one(up: &Upstream) -> Setup {
        Setup::new(
            &[("a", r#"resources = ["file:///srv/**"]"#, up.clone())],
            "",
        )
        .await
    }

    /// Open a stream as `caller`, naming `uris`.
    async fn listen_as(&self, id: i64, uris: &[&str], caller: &Caller) -> Listening {
        let msg = listen(id, json!({ "resourceSubscriptions": uris }));
        self.gw
            .listen(Id::Num(id), &msg, caller)
            .await
            .unwrap_or_else(|refused| panic!("refused: {refused:?}"))
    }

    async fn listen(&self, id: i64, uris: &[&str]) -> Listening {
        self.listen_as(id, uris, &Caller::default()).await
    }

    /// Reload to the same servers, with `extra` config.
    async fn reload(&self, servers: &[(&str, &str)], extra: &str) {
        let cfg = config(servers, extra);
        let upstreams = self
            .servers
            .iter()
            .map(|(id, up)| Planned {
                server: up.supervised(id),
                changed: false,
            })
            .collect();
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
                upstreams,
            })
            .await;
    }

    /// The `subscriptions/listen` records, after the stream's own: (decision,
    /// rule, server, URI).
    fn refusals(&self) -> Vec<(String, String, String, String)> {
        records(&self.dir)
            .into_iter()
            .filter(|r| {
                r.method.as_deref() == Some(method::SUBSCRIPTIONS_LISTEN) && r.uri.is_some()
            })
            .map(|r| {
                (
                    r.decision,
                    r.rule.unwrap_or_default(),
                    r.server,
                    r.uri.unwrap_or_default(),
                )
            })
            .collect()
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

fn records(dir: &TempDir) -> Vec<Record> {
    read_all(dir.path().join("audit.log")).unwrap()
}

/// A `subscriptions/listen` under `id`, as a 2026-07-28 client sends it.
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

/// What a stream's acknowledgement says it honours.
fn honoured(stream: &Listening) -> Value {
    stream.acknowledged().params.unwrap()["notifications"].clone()
}

/// The next word on `stream`, which must come.
async fn told(stream: &mut Listening) -> Message {
    match tokio::time::timeout(PATIENCE, stream.next()).await {
        Ok(Heard::Told(word)) => word,
        Ok(Heard::Ended(end)) => panic!("ended: {end:?}"),
        Err(_) => panic!("nothing was told"),
    }
}

/// Nothing is told on `stream` for a while.
async fn quiet(stream: &mut Listening) {
    if let Ok(heard) = tokio::time::timeout(QUIET, stream.next()).await {
        panic!("told {heard:?}");
    }
}

/// The URI a word of an update names, and the subscription it is tagged with.
fn update(word: &Message) -> (String, Value) {
    assert_eq!(word.method(), Some(method::RESOURCES_UPDATED), "{word:?}");
    let params = word.params.as_ref().unwrap();
    (
        params["uri"].as_str().unwrap().to_string(),
        params["_meta"][meta_key::SUBSCRIPTION_ID].clone(),
    )
}

/// Wait until `until` holds.
async fn eventually(what: &str, until: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !until() {
        assert!(Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn principal(roles: &[&str]) -> Caller {
    Caller {
        principal: Some(Principal {
            subject: "alice".into(),
            scopes: vec![],
            roles: roles.iter().map(|r| r.to_string()).collect(),
            client_id: None,
            issuer: "https://auth.example.com".into(),
        }),
        ..Caller::default()
    }
}

/// A resource the caller may read, on a server that tells of it changing, is
/// honoured as the client named it, subscribed upstream in normal form, and
/// each change the server says of it is told on the stream, tagged with it.
#[tokio::test]
async fn a_resource_a_listen_names_is_subscribed_and_each_change_told() {
    let up = Upstream::default();
    let s = Setup::one(&up).await;
    let mut stream = s.listen(7, &["file:///srv/./docs/a"]).await;
    assert_eq!(
        honoured(&stream),
        json!({ "resourceSubscriptions": ["file:///srv/./docs/a"] })
    );
    eventually("subscribed upstream", || {
        up.subscribed() == ["file:///srv/docs/a"]
    })
    .await;

    up.changed("file:///srv/docs/a");
    let (uri, subscription) = update(&told(&mut stream).await);
    assert_eq!(uri, "file:///srv/./docs/a");
    assert_eq!(subscription, 7);
    // Word of another resource is not this stream's.
    up.changed("file:///srv/docs/b");
    quiet(&mut stream).await;
    // Each change is told again.
    up.changed("file:///srv/docs/a");
    assert_eq!(update(&told(&mut stream).await).0, "file:///srv/./docs/a");
}

/// Each resource the read rules refuse is left out of the acknowledgement and
/// recorded with the rule that refused it; one only a server that cannot tell
/// of it changing serves is left out, and is no refusal.
#[tokio::test]
async fn a_resource_the_caller_may_not_read_or_hear_of_is_left_out() {
    let s = Setup::new(
        &[
            (
                "a",
                r#"resources = ["file:///srv/**"]"#,
                Upstream::default(),
            ),
            (
                "b",
                r#"resources = ["file:///quiet/**"]"#,
                Upstream::silent(),
            ),
        ],
        r#"
[[role]]
name            = "reader"
grants          = ["a:*", "b:*"]
resource_grants = ["a:file:///srv/docs/**", "b:file:///quiet/**"]
"#,
    )
    .await;
    let stream = s
        .listen_as(
            1,
            &[
                "file:///srv/docs/a",
                "file:///srv/secret/b",
                "file:///elsewhere/c",
                "file:///srv\\x",
                "file:///quiet/d",
            ],
            &principal(&["reader"]),
        )
        .await;
    assert_eq!(
        honoured(&stream),
        json!({ "resourceSubscriptions": ["file:///srv/docs/a"] })
    );
    let refusals = s.refusals();
    let rules: Vec<(&str, &str, &str)> = refusals
        .iter()
        .map(|(decision, rule, server, _)| (decision.as_str(), rule.as_str(), server.as_str()))
        .collect();
    assert_eq!(
        rules,
        [
            ("deny", "rbac", "a"),
            ("deny", "resource-not-allowed", "(unrouted)"),
            ("deny", "uri-refused", "(unrouted)"),
        ],
        "{refusals:?}"
    );
    assert_eq!(refusals[0].3, "file:///srv/secret/b");
}

/// A per-caller server's resources are its callers' instances', and a
/// stream holds no subscription on one: a resource only such a server serves
/// is left out, as one a server that cannot tell of it changing serves is,
/// and is no refusal. The connection the gateway keeps to it is asked to
/// subscribe nothing, and with no other server, resource subscriptions are
/// not offered.
#[tokio::test]
async fn a_per_caller_servers_resources_are_not_subscribed() {
    let up = Upstream {
        per_caller: true,
        ..Upstream::default()
    };
    let s = Setup::one(&up).await;
    let resources = &discovered(&s.gw).await["resources"];
    assert!(resources.get("subscribe").is_none(), "{resources}");
    let mut stream = s.listen(7, &["file:///srv/docs/a"]).await;
    assert_eq!(honoured(&stream), json!({}), "none is honoured");
    assert_eq!(s.refusals(), []);
    quiet(&mut stream).await;
    assert_eq!(up.asked(), Vec::<String>::new());
}

/// The ledger keeps at most 2048 bytes of a resource a listen was refused,
/// whatever refused it: the caller chose it.
#[tokio::test]
async fn the_ledger_keeps_at_most_2048_bytes_of_a_refused_resource() {
    let s = Setup::new(
        &[(
            "a",
            r#"resources = ["file:///srv/**"]"#,
            Upstream::default(),
        )],
        r#"
[[role]]
name            = "reader"
grants          = ["a:*"]
resource_grants = ["a:file:///srv/docs/**"]
"#,
    )
    .await;
    let long = |at: &str| format!("{at}{}", "x".repeat(5000));
    let denied = long("file:///srv/secret/");
    let unrouted = long("file:///elsewhere/");
    let unread = long("file:///srv\\");
    s.listen_as(1, &[&denied, &unrouted, &unread], &principal(&["reader"]))
        .await;
    let refusals = s.refusals();
    let kept: Vec<(&str, &str, usize)> = refusals
        .iter()
        .map(|(_, rule, server, uri)| (rule.as_str(), server.as_str(), uri.len()))
        .collect();
    assert_eq!(
        kept,
        [
            ("rbac", "a", 2048),
            ("resource-not-allowed", "(unrouted)", 2048),
            ("uri-refused", "(unrouted)", 2048),
        ]
    );
    assert!(denied.starts_with(refusals[0].3.as_str()));
    assert!(unrouted.starts_with(refusals[1].3.as_str()));
}

/// Two streams on one resource make one subscription upstream: the first to
/// close lets go of nothing there, and the last unsubscribes it.
#[tokio::test]
async fn one_subscription_upstream_serves_every_stream_that_holds_a_resource() {
    let up = Upstream::default();
    let s = Setup::one(&up).await;
    let mut first = s.listen(1, &["file:///srv/a"]).await;
    let mut second = s.listen(2, &["file:///srv/a"]).await;
    eventually("subscribed", || up.subscribed() == ["file:///srv/a"]).await;

    up.changed("file:///srv/a");
    assert_eq!(update(&told(&mut first).await).1, 1);
    assert_eq!(update(&told(&mut second).await).1, 2);

    drop(first);
    tokio::time::sleep(QUIET).await;
    assert_eq!(up.unsubscribed(), Vec::<String>::new());
    assert_eq!(up.subscribed(), ["file:///srv/a"]);
    drop(second);
    eventually("unsubscribed", || up.unsubscribed() == ["file:///srv/a"]).await;
}

/// Each server is asked for the resources held on it, and only those.
#[tokio::test]
async fn each_server_is_asked_for_the_resources_held_on_it() {
    let a = Upstream::default();
    let b = Upstream::default();
    let s = Setup::new(
        &[
            ("a", r#"resources = ["file:///srv/**"]"#, a.clone()),
            ("b", r#"resources = ["file:///other/**"]"#, b.clone()),
        ],
        "",
    )
    .await;
    let stream = s.listen(1, &["file:///srv/x", "file:///other/y"]).await;
    eventually("subscribed on a", || a.subscribed() == ["file:///srv/x"]).await;
    eventually("subscribed on b", || b.subscribed() == ["file:///other/y"]).await;
    drop(stream);
    eventually("unsubscribed on a", || {
        a.unsubscribed() == ["file:///srv/x"]
    })
    .await;
    eventually("unsubscribed on b", || {
        b.unsubscribed() == ["file:///other/y"]
    })
    .await;
}

/// A change is told only while the caller may still read the resource: a
/// reload that takes it from their role stops it, and another caller's
/// stream on it still hears.
#[tokio::test]
async fn a_change_is_told_only_while_the_caller_may_read_the_resource() {
    let up = Upstream::default();
    let roles = |grant: &str| {
        format!(
            r#"
[[role]]
name            = "reader"
grants          = ["a:*"]
resource_grants = [{grant}]

[[role]]
name            = "keeper"
grants          = ["a:*"]
resource_grants = ["a:file:///srv/**"]
"#
        )
    };
    let table = r#"resources = ["file:///srv/**"]"#;
    let s = Setup::new(&[("a", table, up.clone())], &roles(r#""a:file:///srv/**""#)).await;
    let mut reader = s
        .listen_as(1, &["file:///srv/a"], &principal(&["reader"]))
        .await;
    let mut keeper = s
        .listen_as(2, &["file:///srv/a"], &principal(&["keeper"]))
        .await;
    eventually("subscribed", || up.subscribed().len() == 1).await;

    s.reload(&[("a", table)], &roles(r#""a:file:///srv/other/**""#))
        .await;
    up.changed("file:///srv/a");
    assert_eq!(update(&told(&mut keeper).await).1, 2);
    quiet(&mut reader).await;
}

/// A server whose connection is replaced is asked for each resource held on
/// it again, and each stream that holds one is told it may have changed:
/// what the server said meanwhile went unheard.
#[tokio::test]
async fn a_new_connection_is_subscribed_again_and_its_holders_told() {
    let up = Upstream::default();
    let s = Setup::one(&up).await;
    let mut stream = s.listen(1, &["file:///srv/a"]).await;
    eventually("subscribed", || up.subscribed().len() == 1).await;

    up.kill();
    s.restarted(1).await;
    eventually("subscribed again", || up.subscribed().len() == 2).await;
    assert_eq!(update(&told(&mut stream).await).0, "file:///srv/a");
    // And word on the new connection is heard.
    up.changed("file:///srv/a");
    assert_eq!(update(&told(&mut stream).await).0, "file:///srv/a");
}

/// A subscription the server refuses is asked for again, and the resource
/// stays held meanwhile. Once it is subscribed, each stream that holds it is
/// told it may have changed: what the server said of it before then went
/// unheard.
#[tokio::test]
async fn a_refused_subscription_is_asked_for_again() {
    let up = Upstream::default();
    up.refusing.store(true, SeqCst);
    let s = Setup::one(&up).await;
    let mut stream = s.listen(1, &["file:///srv/a"]).await;
    assert_eq!(
        honoured(&stream),
        json!({ "resourceSubscriptions": ["file:///srv/a"] })
    );
    quiet(&mut stream).await;
    up.refusing.store(false, SeqCst);
    eventually("subscribed after a refusal", || up.subscribed().len() == 1).await;
    assert_eq!(update(&told(&mut stream).await).0, "file:///srv/a");
    quiet(&mut stream).await;
    up.changed("file:///srv/a");
    assert_eq!(update(&told(&mut stream).await).0, "file:///srv/a");
}

/// A subscribe the server leaves unanswered ends its round: those not yet
/// asked wait for the next, a second on, rather than each waiting out its own
/// timeout. Once each is subscribed, its holders are told it may have
/// changed.
#[tokio::test]
async fn a_subscribe_left_unanswered_puts_off_the_rest_to_the_next_round() {
    let up = Upstream::default();
    up.hanging.store(true, SeqCst);
    let s = Setup::one(&up).await;
    // Once the upstream is in place: its opening has a timeout of its own.
    let _ =
        s.gw.clone()
            .with_upstream_timeout(Some(Duration::from_millis(200)));
    let uris = ["file:///srv/a", "file:///srv/b", "file:///srv/c"];
    let mut stream = s.listen(1, &uris).await;
    eventually("asked", || up.asked().len() == 1).await;
    // Asked in turn, each waiting out its 200 ms, a second would be asked by
    // now; the next round is a second after the first ends.
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(up.asked().len(), 1, "{:?}", up.asked());

    up.hanging.store(false, SeqCst);
    eventually("subscribed", || up.subscribed().len() == 3).await;
    let mut heard = Vec::new();
    for _ in 0..3 {
        heard.push(update(&told(&mut stream).await).0);
    }
    heard.sort();
    assert_eq!(heard, uris);
    quiet(&mut stream).await;
}

/// An unsubscribe the server leaves unanswered ends its round too, and is
/// not asked again: those not yet asked wait for the next round.
#[tokio::test]
async fn an_unsubscribe_left_unanswered_puts_off_the_rest_to_the_next_round() {
    let up = Upstream::default();
    let s = Setup::one(&up).await;
    let _ =
        s.gw.clone()
            .with_upstream_timeout(Some(Duration::from_millis(200)));
    let uris = ["file:///srv/a", "file:///srv/b", "file:///srv/c"];
    let stream = s.listen(1, &uris).await;
    eventually("subscribed", || up.subscribed().len() == 3).await;

    up.hanging.store(true, SeqCst);
    drop(stream);
    eventually("asked", || up.asked_to_unsubscribe().len() == 1).await;
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(
        up.asked_to_unsubscribe().len(),
        1,
        "{:?}",
        up.asked_to_unsubscribe()
    );
    up.hanging.store(false, SeqCst);
    eventually("the rest unsubscribed", || up.unsubscribed().len() == 2).await;
    tokio::time::sleep(QUIET).await;
    assert_eq!(up.asked_to_unsubscribe().len(), 3);
}

/// A subscribe the server refuses puts off none of the rest: they are asked
/// in the same round.
#[tokio::test]
async fn a_refused_subscribe_puts_off_none_of_the_rest() {
    let up = Upstream::default();
    let refused: Vec<String> = (0..8).map(|n| format!("file:///srv/no/{n}")).collect();
    up.refused.lock().unwrap().extend(refused.iter().cloned());
    let s = Setup::one(&up).await;
    let mut uris: Vec<&str> = refused.iter().map(String::as_str).collect();
    uris.push("file:///srv/yes");
    let _stream = s.listen(1, &uris).await;
    let started = Instant::now();
    eventually("each asked", || up.asked().len() >= uris.len()).await;
    // Well before the next round, a second on.
    assert!(
        started.elapsed() < Duration::from_millis(900),
        "{:?}",
        up.asked()
    );
    assert_eq!(up.subscribed(), ["file:///srv/yes"]);
}

/// A resource held as its server's connection is replaced, which the new
/// connection refuses at first, is told of once it is subscribed there, and
/// not before.
#[tokio::test]
async fn a_new_connection_tells_of_a_resource_once_it_is_subscribed_there() {
    let up = Upstream::default();
    let s = Setup::one(&up).await;
    let mut stream = s.listen(1, &["file:///srv/a"]).await;
    eventually("subscribed", || up.subscribed().len() == 1).await;

    up.refusing.store(true, SeqCst);
    up.kill();
    s.restarted(1).await;
    eventually("asked again", || up.asked().len() == 2).await;
    quiet(&mut stream).await;
    up.refusing.store(false, SeqCst);
    eventually("subscribed again", || up.subscribed().len() == 2).await;
    assert_eq!(update(&told(&mut stream).await).0, "file:///srv/a");
}

/// A listen naming more resources than one stream may hear of is refused,
/// and nothing is subscribed.
#[tokio::test]
async fn a_listen_naming_too_many_resources_is_refused() {
    let up = Upstream::default();
    let s = Setup::one(&up).await;
    let uris: Vec<String> = (0..=RESOURCE_SUBSCRIPTIONS_MAX)
        .map(|n| format!("file:///srv/{n}"))
        .collect();
    let msg = listen(1, json!({ "resourceSubscriptions": uris }));
    let refused =
        s.gw.listen(Id::Num(1), &msg, &Caller::default())
            .await
            .err()
            .unwrap();
    assert_eq!(refused.error.as_ref().unwrap()["code"], -32602);
    tokio::time::sleep(QUIET).await;
    assert_eq!(up.subscribed(), Vec::<String>::new());
}

/// A stream's place is let go with it: once the last stream that held a
/// resource is gone, word of it goes nowhere, and a stream opened after holds
/// it anew.
#[tokio::test]
async fn word_of_a_resource_no_stream_holds_goes_nowhere() {
    let up = Upstream::default();
    let s = Setup::one(&up).await;
    let first = s.listen(1, &["file:///srv/a"]).await;
    eventually("subscribed", || up.subscribed().len() == 1).await;
    drop(first);
    eventually("unsubscribed", || up.unsubscribed().len() == 1).await;
    up.changed("file:///srv/a");
    // Heard, and gone nowhere, before the next stream holds the resource.
    tokio::time::sleep(QUIET).await;
    let mut later = s.listen(2, &["file:///srv/a"]).await;
    eventually("subscribed anew", || up.subscribed().len() == 2).await;
    // The change before it held the resource is not this stream's.
    quiet(&mut later).await;
    up.changed("file:///srv/a");
    assert_eq!(update(&told(&mut later).await).1, 2);
}

/// A stream whose client key is taken away is told of a change made before
/// then, and of none after: then it ends.
#[tokio::test]
async fn a_change_after_its_key_is_taken_away_is_not_told() {
    let up = Upstream::default();
    let s = Setup::one(&up).await;
    let token = "mcpdef_key_watching";
    s.gw.set_keys(vec![IssuedKey {
        name: "watcher".into(),
        digest: key_digest(token),
        roles: vec![],
    }]);
    let caller = Caller {
        key: Some(key_digest(token)),
        ..Caller::default()
    };
    let mut stream = s
        .listen_as(1, &["file:///srv/a", "file:///srv/b"], &caller)
        .await;
    eventually("subscribed", || up.subscribed().len() == 2).await;
    up.changed("file:///srv/a");
    tokio::time::sleep(QUIET).await;
    s.gw.set_keys(vec![]);
    up.changed("file:///srv/b");
    tokio::time::sleep(QUIET).await;
    assert_eq!(update(&told(&mut stream).await).0, "file:///srv/a");
    match tokio::time::timeout(PATIENCE, stream.next()).await {
        Ok(Heard::Ended(_)) => {}
        other => panic!("not ended: {other:?}"),
    }
}

/// Serve `gw` over HTTP: its URL, and the task serving.
async fn serve(gw: &Gateway) -> (String, JoinHandle<anyhow::Result<()>>) {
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
        tokio::spawn(serve_http_on(listener, gw.clone(), cfg, None)),
    )
}

/// The events of a listen's SSE answer, each as a message.
struct Events {
    resp: reqwest::Response,
    read: Vec<u8>,
}

impl Events {
    async fn open(url: &str, msg: &Message) -> Events {
        mcpdef_transport::install_crypto_provider();
        let sent = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(url)
            .header("content-type", "application/json")
            .header("accept", "application/json, text/event-stream")
            .header("mcp-protocol-version", SPEC_2026_07_28)
            .header("mcp-method", msg.method().unwrap())
            .body(msg.to_json_line())
            .send();
        let resp = tokio::time::timeout(PATIENCE, sent).await.unwrap().unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(resp.headers()["content-type"], "text/event-stream");
        Events {
            resp,
            read: Vec::new(),
        }
    }

    /// The next event's message, which must come.
    async fn told(&mut self) -> Message {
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
                    return Message::from_json_line(&data).unwrap();
                }
                continue;
            }
            let chunk = tokio::time::timeout_at(deadline, self.resp.chunk())
                .await
                .expect("an event in time")
                .unwrap()
                .expect("the stream is still open");
            self.read.extend_from_slice(&chunk);
        }
    }
}

/// Over HTTP: the acknowledgement names the resource as the client named it,
/// and word of a change comes on the stream as an event, tagged with it.
#[tokio::test]
async fn over_http_word_of_a_change_comes_on_the_listen_stream() {
    let up = Upstream::default();
    let s = Setup::one(&up).await;
    let (url, _serving) = serve(&s.gw).await;
    let msg = listen(9, json!({ "resourceSubscriptions": ["file:///srv/a"] }));
    let mut events = Events::open(&url, &msg).await;
    let ack = events.told().await;
    assert_eq!(ack.method(), Some(method::SUBSCRIPTIONS_ACKNOWLEDGED));
    assert_eq!(
        ack.params.unwrap()["notifications"],
        json!({ "resourceSubscriptions": ["file:///srv/a"] })
    );
    eventually("subscribed", || up.subscribed().len() == 1).await;
    up.changed("file:///srv/a");
    let (uri, subscription) = update(&events.told().await);
    assert_eq!((uri.as_str(), subscription), ("file:///srv/a", json!(9)));
}

/// A 2026-07-28 client is told it may hear of a resource changing; a
/// 2025-11-25 one, which has no stream to hear on, is not.
#[tokio::test]
async fn only_a_client_that_can_listen_is_offered_resource_subscriptions() {
    let s = Setup::one(&Upstream::default()).await;
    let resources = &discovered(&s.gw).await["resources"];
    assert_eq!(resources["subscribe"], true, "{resources}");
    assert_eq!(resources["listChanged"], true, "{resources}");

    let initialize = Message::request(
        Id::Num(2),
        method::INITIALIZE,
        Some(json!({
            "protocolVersion": "2025-11-25",
            "capabilities": {},
            "clientInfo": { "name": "legacy", "version": "1" },
        })),
    );
    let reply = s.gw.handle(initialize).await.unwrap().unwrap();
    let resources = &reply.result.unwrap()["capabilities"]["resources"];
    assert!(resources.get("subscribe").is_none(), "{resources}");
}

/// Resource subscriptions are offered only while some server tells of a
/// resource changing: with none, a listen would honour no resource.
#[tokio::test]
async fn resource_subscriptions_are_not_offered_while_no_server_tells_of_a_change() {
    let s = Setup::one(&Upstream::silent()).await;
    let resources = &discovered(&s.gw).await["resources"];
    assert!(resources.get("subscribe").is_none(), "{resources}");
    assert_eq!(resources["listChanged"], true, "{resources}");
}

/// The capabilities `server/discover` offers a 2026-07-28 client.
async fn discovered(gw: &Gateway) -> Value {
    let discover = Message::request(
        Id::Num(1),
        method::SERVER_DISCOVER,
        Some(json!({ "_meta": { meta_key::PROTOCOL_VERSION: SPEC_2026_07_28 } })),
    );
    let reply = gw.handle(discover).await.unwrap().unwrap();
    reply.result.unwrap()["capabilities"].clone()
}

/// A 2026-07-28 server that tells of a resource changing is asked on a
/// listen of MCPdef's own, naming each resource held there in normal form.
/// Each change it says of one on that listen is told on the stream that
/// holds it, and a resource first held now is told of nothing before then.
#[tokio::test]
async fn a_2026_07_28_server_is_asked_on_a_listen_of_mcpdefs_own_and_each_change_told() {
    let up = Upstream::modern();
    let s = Setup::one(&up).await;
    let mut stream = s.listen(3, &["file:///srv/./a"]).await;
    assert_eq!(
        honoured(&stream),
        json!({ "resourceSubscriptions": ["file:///srv/./a"] })
    );
    eventually("a listen naming it", || {
        up.listening() == [vec!["file:///srv/a".to_string()]]
    })
    .await;
    quiet(&mut stream).await;

    up.changed("file:///srv/a");
    assert_eq!(
        update(&told(&mut stream).await),
        ("file:///srv/./a".to_string(), json!(3))
    );
    up.changed("file:///srv/b");
    quiet(&mut stream).await;
}

/// A resource held anew opens a listen naming it and those held before, and
/// the listen before it is let go of only once the new one is acknowledged:
/// a change the old one tells of meanwhile is heard. Once the last stream
/// lets go, so does the listen.
#[tokio::test]
async fn a_listen_naming_more_is_open_before_the_one_before_it_is_let_go_of() {
    let up = Upstream::modern();
    let s = Setup::one(&up).await;
    let mut first = s.listen(1, &["file:///srv/a"]).await;
    eventually("a listen naming a", || up.listening().len() == 1).await;

    up.holding.store(true, SeqCst);
    let second = s.listen(2, &["file:///srv/b"]).await;
    eventually("a listen naming both", || up.listening().len() == 2).await;
    up.changed("file:///srv/a");
    assert_eq!(update(&told(&mut first).await).0, "file:///srv/a");

    up.acknowledge();
    let both = vec!["file:///srv/a".to_string(), "file:///srv/b".to_string()];
    eventually("the first let go of", || up.listening() == [both.clone()]).await;
    let events = up.events();
    assert_eq!(events.len(), 3, "{events:?}");
    assert!(events[0].ends_with(r#"["file:///srv/a"]"#), "{events:?}");
    assert!(
        events[1].ends_with(r#"["file:///srv/a", "file:///srv/b"]"#),
        "{events:?}"
    );
    assert!(events[2].starts_with("cancelled "), "{events:?}");

    drop(first);
    drop(second);
    eventually("the listen let go of", || up.listening().is_empty()).await;
}

/// A listen the server ends is opened again, and each stream that holds a
/// resource it named is told the resource may have changed: what the server
/// said meanwhile went unheard.
#[tokio::test]
async fn a_listen_the_server_ends_is_opened_again_and_its_holders_told() {
    let up = Upstream::modern();
    let s = Setup::one(&up).await;
    let mut stream = s.listen(1, &["file:///srv/a"]).await;
    eventually("listening", || up.listening().len() == 1).await;

    up.end_listens();
    eventually("listening again", || {
        up.listening().len() == 1 && up.events().len() == 3
    })
    .await;
    assert_eq!(update(&told(&mut stream).await).0, "file:///srv/a");
    up.changed("file:///srv/a");
    assert_eq!(update(&told(&mut stream).await).0, "file:///srv/a");
}

/// A resource a listen's acknowledgement leaves out is asked for again, on a
/// new listen, after a wait. Once one honours it, its holders are told it may
/// have changed; one honoured from the first is told of nothing.
#[tokio::test]
async fn a_resource_a_listen_leaves_out_is_asked_for_again_and_told_of_once_honoured() {
    let up = Upstream::modern();
    up.leaves_out.lock().unwrap().push("file:///srv/b".into());
    let s = Setup::one(&up).await;
    let mut stream = s.listen(1, &["file:///srv/a", "file:///srv/b"]).await;
    eventually("listening", || up.listening().len() == 1).await;
    quiet(&mut stream).await;

    up.leaves_out.lock().unwrap().clear();
    let asked = || {
        up.events()
            .iter()
            .filter(|event| event.starts_with("listen "))
            .count()
    };
    eventually("asked again", || asked() == 2).await;
    assert_eq!(update(&told(&mut stream).await).0, "file:///srv/b");
    eventually("the first let go of", || up.listening().len() == 1).await;
    quiet(&mut stream).await;
}

/// A 2026-07-28 server that answers a listen `-32601` is not asked again on
/// that connection, even as more is held there.
#[tokio::test]
async fn a_2026_07_28_server_that_serves_no_listen_is_not_asked_again() {
    let up = Upstream::modern();
    up.serves_no_listen.store(true, SeqCst);
    let s = Setup::one(&up).await;
    let _first = s.listen(1, &["file:///srv/a"]).await;
    eventually("refused", || up.events() == ["refused"]).await;
    let _second = s.listen(2, &["file:///srv/b"]).await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert_eq!(up.events(), ["refused"]);
}

/// A 2026-07-28 server's new connection opens a listen naming the resources
/// held there, and each stream that holds one is told it may have changed.
#[tokio::test]
async fn a_new_connection_listens_for_the_resources_held_and_tells_their_holders() {
    let up = Upstream::modern();
    let s = Setup::one(&up).await;
    let mut stream = s.listen(1, &["file:///srv/a"]).await;
    eventually("listening", || up.listening().len() == 1).await;

    up.kill();
    s.restarted(1).await;
    eventually("listening again", || up.listening().len() == 1).await;
    assert_eq!(update(&told(&mut stream).await).0, "file:///srv/a");
    up.changed("file:///srv/a");
    assert_eq!(update(&told(&mut stream).await).0, "file:///srv/a");
}

/// A 2026-07-28 server that does not say it tells of a resource changing is
/// not asked: a listen leaves its resources out.
#[tokio::test]
async fn a_2026_07_28_server_that_does_not_tell_is_not_asked() {
    let up = Upstream::modern();
    up.silent.store(true, SeqCst);
    let s = Setup::one(&up).await;
    let stream = s.listen(1, &["file:///srv/a"]).await;
    assert_eq!(honoured(&stream), json!({}));
    tokio::time::sleep(QUIET).await;
    assert_eq!(up.events(), Vec::<String>::new());
}

/// `server/discover` offers resource subscriptions with only a 2026-07-28
/// server that tells of a change.
#[tokio::test]
async fn resource_subscriptions_are_offered_with_a_2026_07_28_server_that_tells() {
    let s = Setup::one(&Upstream::modern()).await;
    let resources = &discovered(&s.gw).await["resources"];
    assert_eq!(resources["subscribe"], true, "{resources}");
}
