// SPDX-License-Identifier: Apache-2.0
//! An upstream's own stream. What a 2025-11-25 Streamable-HTTP server says
//! only on its standalone `GET` stream, and what a 2026-07-28 server says only
//! on a `subscriptions/listen` stream, over HTTP or stdio, is heard: its tools
//! are listed again. MCPdef keeps the stream open while the connection lasts,
//! opens it again when it ends, and lists the tools again each time it opens,
//! since what came while none was open went unheard. An upstream that offers
//! no such stream, or says nothing of changes, is not asked again.

use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use mcpdef::gateway::{Caller, Heard};
use mcpdef::{Config, Gateway, UpstreamOptions};
use mcpdef_audit::Ledger;
use mcpdef_core::wire::{meta_key, SpecSetting, WireMode, SPEC_2026_07_28};
use mcpdef_core::{method, Id, Message};
use mcpdef_transport::{duplex_pair, Duplex, HttpClient, Transport};
use serde_json::{json, Value};
use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::sync::{broadcast, mpsc, watch};
use tokio_stream::wrappers::ReceiverStream;

/// How long a test waits for what it expects.
const PATIENCE: Duration = Duration::from_secs(10);

/// Long enough for a stream that would wrongly be asked for again to be.
const SETTLE: Duration = Duration::from_millis(1500);

const SUBSCRIPTION_ID: &str = "io.modelcontextprotocol/subscriptionId";

/// What the server does with the answer to a request it put on a stream.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Answers {
    /// Takes it, `202`.
    Take,
    /// Never answers the POST.
    Hang,
    /// `404`: the session it was sent under is gone.
    Gone,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Era {
    /// 2025-11-25: `initialize`, a session, and a `GET` stream.
    Legacy,
    /// 2026-07-28: `server/discover`, and `subscriptions/listen`.
    Modern,
}

/// The session and the revision a `GET` named.
type Named = (Option<String>, Option<String>);

/// One stream open, counted while it is.
struct Open(Arc<AtomicUsize>);

impl Open {
    fn new(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, SeqCst);
        Open(Arc::clone(count))
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.fetch_sub(1, SeqCst);
    }
}

/// A Streamable-HTTP upstream that says its tools changed only on a stream of
/// its own.
#[derive(Clone)]
struct Server {
    era: Era,
    /// It says, as it opens, that it tells of a change to its tools.
    tells: bool,
    /// It offers the stream: a `GET` answered with one, or a listen served.
    offers: bool,
    /// It says it tells of a resource it was asked to watch
    /// (`resources.subscribe`).
    watches: bool,
    /// The resources `resources/subscribe` named.
    subscribed: Arc<Mutex<Vec<String>>>,
    answers: Answers,
    /// Answers posted to it.
    answered: Arc<AtomicUsize>,
    tools: Arc<Mutex<Vec<String>>>,
    /// Word put on each stream open now.
    word: broadcast::Sender<Message>,
    /// Ends each stream open now, a listen with its completion result.
    ends: Arc<watch::Sender<u64>>,
    /// Streams asked for: each `GET`, or listen.
    asked: Arc<AtomicUsize>,
    /// Streams open now.
    open: Arc<AtomicUsize>,
    /// `tools/list` answered.
    lists: Arc<AtomicUsize>,
    /// The session and revision each `GET` named.
    gets: Arc<Mutex<Vec<Named>>>,
    /// The params of each listen.
    listens: Arc<Mutex<Vec<Value>>>,
}

impl Server {
    fn new(era: Era, tells: bool, offers: bool) -> Self {
        Server {
            era,
            tells,
            offers,
            watches: false,
            subscribed: Arc::default(),
            answers: Answers::Take,
            answered: Arc::default(),
            tools: Arc::new(Mutex::new(vec!["echo".into()])),
            word: broadcast::channel(16).0,
            ends: Arc::new(watch::channel(0).0),
            asked: Arc::default(),
            open: Arc::default(),
            lists: Arc::default(),
            gets: Arc::default(),
            listens: Arc::default(),
        }
    }

    /// Serve it, and return its endpoint.
    async fn serve(&self) -> String {
        let app = axum::Router::new()
            .route("/mcp", axum::routing::post(post).get(get))
            .with_state(self.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}/mcp")
    }

    fn add(&self, name: &str) {
        self.tools.lock().unwrap().push(name.into());
    }

    /// Say on each stream open now that the tools changed.
    fn tell(&self) {
        self.word
            .send(Message::notification(method::TOOLS_LIST_CHANGED, None))
            .unwrap();
    }

    /// Ask on each stream open now for a `ping`.
    fn ping(&self) {
        self.word
            .send(Message::request(Id::Num(77), method::PING, None))
            .unwrap();
    }

    /// End each stream open now.
    fn end(&self) {
        self.ends.send_modify(|n| *n += 1);
    }

    fn tools_json(&self) -> Value {
        let tools: Vec<Value> = self
            .tools
            .lock()
            .unwrap()
            .iter()
            .map(|name| json!({ "name": name, "inputSchema": { "type": "object" } }))
            .collect();
        json!({ "tools": tools })
    }

    /// A stream: the acknowledgement first, for a listen, honouring what it
    /// asked for, then each word told, until it is ended or its client goes.
    fn stream(&self, listen: Option<(Id, Value)>) -> Response {
        let (tx, rx) = mpsc::channel::<Result<String, Infallible>>(16);
        let mut word = self.word.subscribe();
        let mut ends = self.ends.subscribe();
        let open = Open::new(&self.open);
        tokio::spawn(async move {
            let _open = open;
            let frame = |m: &Message| format!("event: message\ndata: {}\n\n", m.to_json_line());
            if let Some((id, asked)) = &listen {
                let ack = Message::notification(
                    method::SUBSCRIPTIONS_ACKNOWLEDGED,
                    Some(json!({
                        "notifications": asked,
                        "_meta": { SUBSCRIPTION_ID: id },
                    })),
                );
                if tx.send(Ok(frame(&ack))).await.is_err() {
                    return;
                }
            }
            loop {
                tokio::select! {
                    told = word.recv() => match told {
                        Ok(mut told) => {
                            // On a listen stream, word is tagged with its
                            // subscription, the listen's own id.
                            if let (Some((id, _)), true) = (&listen, told.is_notification()) {
                                let mut params = told.params.take().unwrap_or_else(|| json!({}));
                                params["_meta"] = json!({ SUBSCRIPTION_ID: id });
                                told.params = Some(params);
                            }
                            if tx.send(Ok(frame(&told))).await.is_err() {
                                return;
                            }
                        }
                        Err(_) => return,
                    },
                    _ = ends.changed() => {
                        if let Some((id, _)) = listen {
                            let done = Message::result(
                                id.clone(),
                                json!({ "resultType": "complete", "_meta": { SUBSCRIPTION_ID: id } }),
                            );
                            let _ = tx.send(Ok(frame(&done))).await;
                        }
                        return;
                    }
                    () = tx.closed() => return,
                }
            }
        });
        Response::builder()
            .header(header::CONTENT_TYPE, "text/event-stream")
            .body(Body::from_stream(ReceiverStream::new(rx)))
            .unwrap()
    }
}

fn json_answer(message: &Message) -> Response {
    (
        [(header::CONTENT_TYPE, "application/json")],
        message.to_json_line(),
    )
        .into_response()
}

async fn post(State(s): State<Server>, body: String) -> Response {
    let Ok(msg) = Message::from_json_line(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    // The answer to a request it put on a stream.
    if msg.is_response() {
        s.answered.fetch_add(1, SeqCst);
        return match s.answers {
            Answers::Take => StatusCode::ACCEPTED.into_response(),
            Answers::Hang => std::future::pending().await,
            Answers::Gone => StatusCode::NOT_FOUND.into_response(),
        };
    }
    let Some(id) = msg.id.clone() else {
        return StatusCode::ACCEPTED.into_response();
    };
    let mut capabilities = json!({ "tools": { "listChanged": s.tells } });
    if s.watches {
        capabilities["resources"] = json!({ "subscribe": true });
    }
    let result = match (s.era, msg.method()) {
        (Era::Legacy, Some(method::INITIALIZE)) => json!({
            "protocolVersion": "2025-11-25",
            "capabilities": capabilities,
            "serverInfo": { "name": "mock", "version": "1" },
        }),
        (Era::Modern, Some(method::SERVER_DISCOVER)) => json!({
            "supportedVersions": [SPEC_2026_07_28],
            "capabilities": capabilities,
            "serverInfo": { "name": "mock", "version": "1" },
        }),
        (_, Some(method::TOOLS_LIST)) => {
            s.lists.fetch_add(1, SeqCst);
            s.tools_json()
        }
        (Era::Legacy, Some(method::RESOURCES_SUBSCRIBE)) => {
            let uri = msg.params.as_ref().and_then(|p| p["uri"].as_str());
            s.subscribed
                .lock()
                .unwrap()
                .push(uri.unwrap_or_default().into());
            json!({})
        }
        (Era::Modern, Some(method::SUBSCRIPTIONS_LISTEN)) => {
            s.asked.fetch_add(1, SeqCst);
            s.listens
                .lock()
                .unwrap()
                .push(msg.params.clone().unwrap_or(Value::Null));
            if !s.offers {
                return json_answer(&Message::error(id, -32601, "no subscriptions here"));
            }
            let asked = msg
                .params
                .as_ref()
                .map_or(Value::Null, |p| p["notifications"].clone());
            return s.stream(Some((id, asked)));
        }
        _ => return json_answer(&Message::error(id, -32601, "not served here")),
    };
    let mut answer = json_answer(&Message::result(id, result));
    if s.era == Era::Legacy && msg.method() == Some(method::INITIALIZE) {
        answer
            .headers_mut()
            .insert("mcp-session-id", "session-1".parse().unwrap());
    }
    answer
}

async fn get(State(s): State<Server>, headers: HeaderMap) -> Response {
    if s.era == Era::Modern {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    s.asked.fetch_add(1, SeqCst);
    let named = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    s.gets
        .lock()
        .unwrap()
        .push((named("mcp-session-id"), named("mcp-protocol-version")));
    if !s.offers {
        return StatusCode::METHOD_NOT_ALLOWED.into_response();
    }
    s.stream(None)
}

/// A gateway with `transport` added as server `remote`, speaking `spec`.
async fn gateway(transport: Box<dyn Transport>, spec: SpecSetting) -> (Gateway, TempDir) {
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ledger = Ledger::open(dir.path().join("audit.log")).unwrap();
    let cfg = Config::parse(
        "[gateway]\n[[server]]\nid = \"remote\"\ntransport = \"stdio\"\ncommand = [\"unused\"]\n",
    )
    .unwrap();
    let mut gw = Gateway::new(cfg.to_policy(), ledger, "agent:test");
    let options = UpstreamOptions {
        spec,
        ..UpstreamOptions::default()
    };
    gw.add_upstream_with("remote", transport, options)
        .await
        .unwrap();
    (gw, dir)
}

async fn over_http(server: &Server) -> (Gateway, TempDir) {
    let url = server.serve().await;
    let spec = match server.era {
        Era::Legacy => SpecSetting::V20251125,
        Era::Modern => SpecSetting::V20260728,
    };
    gateway(Box::new(HttpClient::streamable(url).unwrap()), spec).await
}

/// The names `tools/list` shows.
async fn listed(gw: &Gateway) -> Vec<String> {
    let reply = gw
        .handle(Message::request(Id::Num(7), method::TOOLS_LIST, None))
        .await
        .unwrap()
        .unwrap();
    reply.result.expect("a list")["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap().to_string())
        .collect()
}

async fn listed_becomes(gw: &Gateway, names: &[&str]) {
    let until = Instant::now() + PATIENCE;
    loop {
        let listed = listed(gw).await;
        if listed == names {
            return;
        }
        assert!(
            Instant::now() < until,
            "still listing {listed:?}, not {names:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

async fn eventually(what: &str, until: impl Fn() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !until() {
        assert!(Instant::now() < deadline, "{what}: not in time");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Word on its stream once it is open and the tools listed again for it, as
/// each opening does: what the opening listed may already be behind.
async fn opened_and_caught_up(server: &Server, opens: usize, lists: usize) {
    eventually("the stream opens", || server.open.load(SeqCst) == opens).await;
    eventually("the tools are listed again", || {
        server.lists.load(SeqCst) == lists
    })
    .await;
}

#[tokio::test]
async fn word_a_2025_11_25_upstream_says_only_on_its_get_stream_is_heard() {
    let server = Server::new(Era::Legacy, true, true);
    let (gw, _dir) = over_http(&server).await;
    // Listed as it opens, and again once its stream is open.
    opened_and_caught_up(&server, 1, 2).await;
    assert_eq!(
        server.gets.lock().unwrap()[0],
        (Some("session-1".into()), Some("2025-11-25".into())),
        "the GET names the session and revision the opening settled"
    );
    server.add("fresh");
    server.tell();
    listed_becomes(&gw, &["echo", "fresh"]).await;
    assert_eq!(server.lists.load(SeqCst), 3);
}

#[tokio::test]
async fn word_a_2026_07_28_upstream_says_only_on_its_listen_stream_is_heard() {
    let server = Server::new(Era::Modern, true, true);
    let (gw, _dir) = over_http(&server).await;
    opened_and_caught_up(&server, 1, 2).await;
    let listen = server.listens.lock().unwrap()[0].clone();
    assert_eq!(
        listen["notifications"],
        json!({ "toolsListChanged": true }),
        "{listen}"
    );
    assert_eq!(
        listen["_meta"]["io.modelcontextprotocol/protocolVersion"],
        SPEC_2026_07_28
    );
    server.add("fresh");
    server.tell();
    listed_becomes(&gw, &["echo", "fresh"]).await;
}

#[tokio::test]
async fn a_get_stream_the_upstream_ends_is_opened_again_and_what_changed_meanwhile_listed() {
    let server = Server::new(Era::Legacy, true, true);
    let (gw, _dir) = over_http(&server).await;
    opened_and_caught_up(&server, 1, 2).await;
    server.end();
    eventually("the stream closes", || server.open.load(SeqCst) == 0).await;
    // Changed while no stream was open, with no word of it.
    server.add("fresh");
    eventually("the stream is asked for again", || {
        server.asked.load(SeqCst) == 2
    })
    .await;
    listed_becomes(&gw, &["echo", "fresh"]).await;
}

#[tokio::test]
async fn a_listen_stream_the_upstream_completes_is_opened_again_and_what_changed_meanwhile_listed()
{
    let server = Server::new(Era::Modern, true, true);
    let (gw, _dir) = over_http(&server).await;
    opened_and_caught_up(&server, 1, 2).await;
    server.end();
    eventually("the stream closes", || server.open.load(SeqCst) == 0).await;
    server.add("fresh");
    eventually("the stream is asked for again", || {
        server.asked.load(SeqCst) == 2
    })
    .await;
    listed_becomes(&gw, &["echo", "fresh"]).await;
}

#[tokio::test]
async fn an_upstream_that_offers_no_get_stream_is_not_asked_again() {
    let server = Server::new(Era::Legacy, true, false);
    let (gw, _dir) = over_http(&server).await;
    eventually("the stream is asked for", || server.asked.load(SeqCst) == 1).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(server.asked.load(SeqCst), 1);
    // It is still served: its word in answers is heard there.
    assert_eq!(listed(&gw).await, ["echo"]);
}

#[tokio::test]
async fn an_upstream_that_serves_no_listen_is_not_asked_again() {
    let server = Server::new(Era::Modern, true, false);
    let (gw, _dir) = over_http(&server).await;
    eventually("the stream is asked for", || server.asked.load(SeqCst) == 1).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(server.asked.load(SeqCst), 1);
    assert_eq!(listed(&gw).await, ["echo"]);
}

#[tokio::test]
async fn an_upstream_that_says_nothing_of_changes_is_not_asked_for_a_stream() {
    for era in [Era::Legacy, Era::Modern] {
        let server = Server::new(era, false, true);
        let (gw, _dir) = over_http(&server).await;
        tokio::time::sleep(SETTLE).await;
        assert_eq!(server.asked.load(SeqCst), 0);
        assert_eq!(server.lists.load(SeqCst), 1);
        drop(gw);
    }
}

#[tokio::test]
async fn a_get_stream_ends_with_its_connection() {
    let server = Server::new(Era::Legacy, true, true);
    let (gw, _dir) = over_http(&server).await;
    opened_and_caught_up(&server, 1, 2).await;
    drop(gw);
    eventually("the stream closes", || server.open.load(SeqCst) == 0).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(server.asked.load(SeqCst), 1, "not asked for again");
}

/// A 2026-07-28 upstream over stdio, on the other end of `end`: it answers
/// `server/discover` and `tools/list`, holds a listen open, puts each word
/// sent on `word` on it, and keeps each `notifications/cancelled`.
struct Stdio {
    tools: Arc<Mutex<Vec<String>>>,
    lists: Arc<AtomicUsize>,
    listens: Arc<AtomicUsize>,
    listening: watch::Receiver<Option<Id>>,
    say: mpsc::UnboundedSender<Say>,
    cancelled: Arc<Mutex<Vec<Value>>>,
}

/// What the stdio server says on its own.
enum Say {
    /// That its tools changed, on the listen.
    Word,
    /// That the listen is over: `notifications/cancelled` naming it.
    Cancel,
}

impl Stdio {
    fn start(mut end: Duplex) -> Stdio {
        let tools: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(vec!["echo".into()]));
        let lists = Arc::new(AtomicUsize::new(0));
        let listens = Arc::new(AtomicUsize::new(0));
        let (listening_tx, listening) = watch::channel(None::<Id>);
        let (say, mut says) = mpsc::unbounded_channel::<Say>();
        let cancelled: Arc<Mutex<Vec<Value>>> = Arc::default();
        let stdio = Stdio {
            tools: Arc::clone(&tools),
            lists: Arc::clone(&lists),
            listens: Arc::clone(&listens),
            listening,
            say,
            cancelled: Arc::clone(&cancelled),
        };
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    received = end.recv() => {
                        let Ok(Some(msg)) = received else { return };
                        let id = msg.id.clone();
                        let answer = match msg.method() {
                            Some(method::SERVER_DISCOVER) => Some(json!({
                                "supportedVersions": [SPEC_2026_07_28],
                                "capabilities": { "tools": { "listChanged": true } },
                                "serverInfo": { "name": "mock", "version": "1" },
                            })),
                            Some(method::TOOLS_LIST) => {
                                lists.fetch_add(1, SeqCst);
                                let names = tools.lock().unwrap().clone();
                                let listed: Vec<Value> = names
                                    .iter()
                                    .map(|n| json!({ "name": n, "inputSchema": { "type": "object" } }))
                                    .collect();
                                Some(json!({ "tools": listed }))
                            }
                            Some(method::SUBSCRIPTIONS_LISTEN) => {
                                listens.fetch_add(1, SeqCst);
                                let id = id.clone().unwrap();
                                let ack = Message::notification(
                                    method::SUBSCRIPTIONS_ACKNOWLEDGED,
                                    Some(json!({
                                        "notifications": { "toolsListChanged": true },
                                        "_meta": { SUBSCRIPTION_ID: id },
                                    })),
                                );
                                let _ = end.send(ack).await;
                                let _ = listening_tx.send(Some(id));
                                None
                            }
                            Some(method::CANCELLED) => {
                                cancelled.lock().unwrap().push(msg.params.clone().unwrap_or(Value::Null));
                                None
                            }
                            _ => None,
                        };
                        if let (Some(id), Some(answer)) = (id, answer) {
                            let _ = end.send(Message::result(id, answer)).await;
                        }
                    }
                    Some(said) = says.recv() => {
                        let id = listening_tx.borrow().clone();
                        let word = match said {
                            Say::Word => Message::notification(
                                method::TOOLS_LIST_CHANGED,
                                Some(json!({ "_meta": { SUBSCRIPTION_ID: id } })),
                            ),
                            Say::Cancel => Message::notification(
                                method::CANCELLED,
                                Some(json!({ "requestId": id, "reason": "over" })),
                            ),
                        };
                        let _ = end.send(word).await;
                    }
                }
            }
        });
        stdio
    }
}

#[tokio::test]
async fn word_a_2026_07_28_stdio_upstream_says_on_its_listen_stream_is_heard_and_it_is_cancelled_with_its_connection(
) {
    let (ours, theirs) = duplex_pair();
    let upstream = Stdio::start(theirs);
    let (gw, _dir) = gateway(Box::new(ours), SpecSetting::V20260728).await;
    let mut listening = upstream.listening.clone();
    tokio::time::timeout(PATIENCE, listening.wait_for(Option::is_some))
        .await
        .expect("a listen in time")
        .unwrap();
    let id = listening.borrow().clone().unwrap();
    eventually("the tools are listed again", || {
        upstream.lists.load(SeqCst) == 2
    })
    .await;
    upstream.tools.lock().unwrap().push("fresh".into());
    upstream.say.send(Say::Word).unwrap();
    listed_becomes(&gw, &["echo", "fresh"]).await;
    // Its connection gone, the upstream is told the listen is over, as the
    // revision has a client end one over stdio.
    drop(gw);
    eventually("the listen is cancelled", || {
        upstream
            .cancelled
            .lock()
            .unwrap()
            .iter()
            .any(|params| params["requestId"] == json!(id))
    })
    .await;
}

#[tokio::test]
async fn an_answer_the_upstream_never_takes_does_not_hold_up_its_get_stream() {
    let mut server = Server::new(Era::Legacy, true, true);
    server.answers = Answers::Hang;
    let (_gw, _dir) = over_http(&server).await;
    opened_and_caught_up(&server, 1, 2).await;
    server.ping();
    eventually("the ping is answered", || server.answered.load(SeqCst) == 1).await;
    server.end();
    // The answer is given up past its bound, and the stream's end is seen.
    eventually("the stream is asked for again", || {
        server.asked.load(SeqCst) == 2
    })
    .await;
}

#[tokio::test]
async fn a_get_stream_whose_session_the_upstream_ended_is_let_go() {
    let mut server = Server::new(Era::Legacy, true, true);
    server.answers = Answers::Gone;
    let (_gw, _dir) = over_http(&server).await;
    opened_and_caught_up(&server, 1, 2).await;
    server.ping();
    // The answer to its ping finds the session gone, and so is the
    // connection: its stream is let go, and not asked for again on it.
    eventually("the stream closes", || server.open.load(SeqCst) == 0).await;
    tokio::time::sleep(SETTLE).await;
    assert_eq!(server.asked.load(SeqCst), 1);
}

#[tokio::test]
async fn a_listen_a_2026_07_28_stdio_upstream_ends_is_opened_again_with_no_word_back() {
    let (ours, theirs) = duplex_pair();
    let upstream = Stdio::start(theirs);
    let (_gw, _dir) = gateway(Box::new(ours), SpecSetting::V20260728).await;
    eventually("a listen", || upstream.listens.load(SeqCst) == 1).await;
    let id = upstream.listening.borrow().clone().unwrap();
    upstream.say.send(Say::Cancel).unwrap();
    eventually("a listen again", || upstream.listens.load(SeqCst) == 2).await;
    assert!(
        !upstream
            .cancelled
            .lock()
            .unwrap()
            .iter()
            .any(|params| params["requestId"] == json!(id)),
        "MCPdef cancels nothing the upstream ended"
    );
}

/// A 2025-11-25 server that tells of no list, but of a resource it was asked
/// to watch, says so on its `GET` stream: that is kept open for it alone, and
/// a listen that holds the resource hears of each change.
#[tokio::test]
async fn a_2025_11_25_server_that_only_watches_resources_is_heard_on_its_get_stream() {
    let mut server = Server::new(Era::Legacy, false, true);
    server.watches = true;
    let url = server.serve().await;
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ledger = Ledger::open(dir.path().join("audit.log")).unwrap();
    let cfg = Config::parse(
        "[gateway]\n[[server]]\nid = \"remote\"\ntransport = \"stdio\"\n\
         command = [\"unused\"]\nresources = [\"file:///srv/**\"]\n",
    )
    .unwrap();
    let mut gw = Gateway::new(cfg.to_policy(), ledger, "agent:test").with_wire(WireMode::Dual);
    let options = UpstreamOptions {
        spec: SpecSetting::V20251125,
        ..UpstreamOptions::default()
    };
    let transport = Box::new(HttpClient::streamable(url).unwrap());
    gw.add_upstream_with("remote", transport, options)
        .await
        .unwrap();
    let listen = Message::request(
        Id::Num(5),
        method::SUBSCRIPTIONS_LISTEN,
        Some(json!({
            "_meta": {
                meta_key::PROTOCOL_VERSION: SPEC_2026_07_28,
                meta_key::CLIENT_CAPABILITIES: {},
            },
            "notifications": { "resourceSubscriptions": ["file:///srv/a"] },
        })),
    );
    let mut stream = gw
        .listen(Id::Num(5), &listen, &Caller::default())
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while server.subscribed.lock().unwrap().len() != 1 || server.open.load(SeqCst) != 1 {
        assert!(
            Instant::now() < deadline,
            "never subscribed on an open stream"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let told = |heard| match heard {
        Ok(Heard::Told(word)) => {
            assert_eq!(word.method(), Some(method::RESOURCES_UPDATED));
            assert_eq!(word.params.unwrap()["uri"], "file:///srv/a");
        }
        other => panic!("not told: {other:?}"),
    };
    // The stream opening is word that the resource may have changed, when the
    // listen held it before: what the server said before then went nowhere.
    // Let that go by.
    loop {
        match tokio::time::timeout(Duration::from_millis(300), stream.next()).await {
            Ok(Heard::Told(_)) => {}
            Ok(Heard::Ended(end)) => panic!("ended: {end:?}"),
            Err(_) => break,
        }
    }
    let change = json!({ "uri": "file:///srv/a" });
    let note = Message::notification(method::RESOURCES_UPDATED, Some(change));
    server.word.send(note).unwrap();
    told(tokio::time::timeout(Duration::from_secs(10), stream.next()).await);
    // The stream ends, and is opened again: what the server said meanwhile
    // went nowhere, so the resource counts as changed, unsaid.
    server.end();
    let deadline = Instant::now() + Duration::from_secs(10);
    while server.asked.load(SeqCst) < 2 {
        assert!(Instant::now() < deadline, "the GET was not asked for again");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    told(tokio::time::timeout(Duration::from_secs(10), stream.next()).await);
}

/// A 2026-07-28 server that tells of a resource changing is heard on a
/// listen MCPdef opens for the resources held there: its acknowledgement and
/// each change come on that listen's own stream. A listen the server ends is
/// opened again, and the resource counts as changed: what the server said
/// meanwhile went unheard.
#[tokio::test]
async fn a_2026_07_28_server_tells_of_a_resource_on_the_listen_mcpdef_opens_for_it() {
    let mut server = Server::new(Era::Modern, false, true);
    server.watches = true;
    let url = server.serve().await;
    mcpdef_transport::install_crypto_provider();
    let dir = tempfile::tempdir().unwrap();
    let ledger = Ledger::open(dir.path().join("audit.log")).unwrap();
    let cfg = Config::parse(
        "[gateway]\n[[server]]\nid = \"remote\"\ntransport = \"stdio\"\n\
         command = [\"unused\"]\nresources = [\"file:///srv/**\"]\n",
    )
    .unwrap();
    let mut gw = Gateway::new(cfg.to_policy(), ledger, "agent:test").with_wire(WireMode::Dual);
    let options = UpstreamOptions {
        spec: SpecSetting::V20260728,
        ..UpstreamOptions::default()
    };
    let transport = Box::new(HttpClient::streamable(url).unwrap());
    gw.add_upstream_with("remote", transport, options)
        .await
        .unwrap();
    let listen = Message::request(
        Id::Num(5),
        method::SUBSCRIPTIONS_LISTEN,
        Some(json!({
            "_meta": {
                meta_key::PROTOCOL_VERSION: SPEC_2026_07_28,
                meta_key::CLIENT_CAPABILITIES: {},
            },
            "notifications": { "resourceSubscriptions": ["file:///srv/a"] },
        })),
    );
    let mut stream = gw
        .listen(Id::Num(5), &listen, &Caller::default())
        .await
        .unwrap();
    let asked_for_it = || {
        server.listens.lock().unwrap().iter().any(|params| {
            params["notifications"]["resourceSubscriptions"] == json!(["file:///srv/a"])
        })
    };
    let deadline = Instant::now() + Duration::from_secs(10);
    while !asked_for_it() || server.open.load(SeqCst) != 1 {
        assert!(Instant::now() < deadline, "never listened for it");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let told = |heard| match heard {
        Ok(Heard::Told(word)) => {
            assert_eq!(word.method(), Some(method::RESOURCES_UPDATED));
            assert_eq!(word.params.unwrap()["uri"], "file:///srv/a");
        }
        other => panic!("not told: {other:?}"),
    };
    let change = json!({ "uri": "file:///srv/a" });
    let note = Message::notification(method::RESOURCES_UPDATED, Some(change));
    server.word.send(note).unwrap();
    told(tokio::time::timeout(Duration::from_secs(10), stream.next()).await);

    server.end();
    let deadline = Instant::now() + Duration::from_secs(10);
    while server.asked.load(SeqCst) < 2 {
        assert!(Instant::now() < deadline, "the listen was not opened again");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    told(tokio::time::timeout(Duration::from_secs(10), stream.next()).await);
}
