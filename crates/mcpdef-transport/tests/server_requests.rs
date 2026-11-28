// SPDX-License-Identifier: Apache-2.0
//! A request of the upstream's own. A 2025-11-25 server asks its client for
//! something (an elicitation, a sampling, its roots, a ping) and waits for the
//! answer. MCPdef passes none of them on, so it answers each at once: `-32601`,
//! saying so, or `{}` for a ping. It used to drop them, and the call the server
//! was making waited for good.

use async_trait::async_trait;
use axum::body::Body;
use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use mcpdef_core::{Id, Message};
use mcpdef_transport::{
    duplex_pair, Asks, Duplex, HttpClient, Transport, TransportError, UpstreamHandle,
};
use serde_json::json;
use std::collections::VecDeque;
use std::convert::Infallible;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio_stream::wrappers::ReceiverStream;

/// Long enough for any answer on a slow machine: a regression fails the test
/// rather than hanging it.
const PATIENCE: Duration = Duration::from_secs(10);

/// What MCPdef answers a request for `asked` it does not pass on.
fn refusal(id: Id, asked: &str) -> Message {
    Message::error(
        id,
        -32601,
        format!(
            "MCPdef does not relay `{asked}` to its clients: through it, a server asks for \
             input in its result, on the 2026-07-28 wire"
        ),
    )
}

/// What the far end of a pipe is sent next.
async fn next(far: &mut Duplex) -> Message {
    tokio::time::timeout(PATIENCE, far.recv())
        .await
        .expect("an answer")
        .unwrap()
        .unwrap()
}

fn call() -> Message {
    Message::request(Id::Num(1), "tools/call", Some(json!({ "name": "ask" })))
}

#[tokio::test]
async fn over_a_pipe_each_request_is_answered_and_the_call_goes_on() {
    let (near, mut far) = duplex_pair();
    let up = UpstreamHandle::spawn("pipe", Box::new(near), 4);
    let calling = tokio::spawn({
        let up = up.clone();
        async move { up.call(call(), Some(PATIENCE)).await }
    });
    let sent = far.recv().await.unwrap().unwrap();
    for (id, asked) in [
        ("e", "elicitation/create"),
        ("s", "sampling/createMessage"),
        ("r", "roots/list"),
    ] {
        let id = Id::Str(id.into());
        let ask = Message::request(id.clone(), asked, Some(json!({})));
        far.send(ask).await.unwrap();
        assert_eq!(next(&mut far).await, refusal(id, asked));
    }
    // Numbered as a call of the handle's own is: still a request, not a reply.
    let ping = Message::request(sent.id.clone().unwrap(), "ping", None);
    far.send(ping).await.unwrap();
    assert_eq!(
        next(&mut far).await,
        Message::result(sent.id.clone().unwrap(), json!({}))
    );

    let answer = Message::result(sent.id.clone().unwrap(), json!({ "content": [] }));
    far.send(answer).await.unwrap();
    let reply = calling.await.unwrap().unwrap();
    assert_eq!(reply.id, Some(Id::Num(1)));
    assert_eq!(reply.result, Some(json!({ "content": [] })));
}

/// Like the in-process sandboxes: each reply is produced by the `send` that
/// carries its request. This one asks for an elicitation before it answers.
#[derive(Default)]
struct AsksInline {
    sent: Arc<Mutex<Vec<Message>>>,
    inbox: VecDeque<Message>,
}

#[async_trait]
impl Transport for AsksInline {
    async fn send(&mut self, msg: Message) -> Result<(), TransportError> {
        self.sent.lock().unwrap().push(msg.clone());
        if let Some(id) = msg.id.clone().filter(|_| msg.is_request()) {
            let ask = Message::request(Id::Str("e".into()), "elicitation/create", None);
            self.inbox.push_back(ask);
            self.inbox.push_back(Message::result(id, json!({})));
        }
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<Message>, TransportError> {
        Ok(self.inbox.pop_front())
    }

    fn replies_inline(&self) -> bool {
        true
    }
}

/// The call that made the request has run to its end by the time it is read,
/// so there is nothing to answer it for.
#[tokio::test]
async fn an_inline_peers_request_is_not_answered() {
    let inline = AsksInline::default();
    let sent = Arc::clone(&inline.sent);
    let up = UpstreamHandle::spawn("inline", Box::new(inline), 1);
    let reply = up.call(call(), Some(PATIENCE)).await.unwrap();
    assert_eq!(reply.result, Some(json!({})));
    let methods: Vec<Option<String>> = sent
        .lock()
        .unwrap()
        .iter()
        .map(|m| m.method.clone())
        .collect();
    assert_eq!(methods, [Some("tools/call".to_string())]);
}

const SESSION: &str = "s-1";

/// A 2025-11-25 Streamable HTTP server whose `tools/call` answer is an SSE
/// stream: it sends a request of its own on it, waits for the client to POST
/// the answer, then sends the call's result, which says what it was answered
/// and under which session and revision.
#[derive(Default)]
struct Asking {
    answer: Mutex<Option<oneshot::Sender<(Message, HeaderMap)>>>,
}

async fn mcp(State(asking): State<Arc<Asking>>, headers: HeaderMap, body: String) -> Response {
    let msg = Message::from_json_line(body.trim()).unwrap();
    if msg.is_response() {
        if let Some(waiting) = asking.answer.lock().unwrap().take() {
            let _ = waiting.send((msg, headers));
        }
        return StatusCode::ACCEPTED.into_response();
    }
    let Some(id) = msg.id.clone() else {
        return StatusCode::ACCEPTED.into_response();
    };
    if msg.method() == Some("initialize") {
        let hello = Message::result(
            id,
            json!({ "protocolVersion": "2025-11-25", "capabilities": { "tools": {} },
                    "serverInfo": { "name": "asking", "version": "0" } }),
        );
        let mut response = (
            [(header::CONTENT_TYPE, "application/json")],
            hello.to_json_line(),
        )
            .into_response();
        response
            .headers_mut()
            .insert("mcp-session-id", HeaderValue::from_static(SESSION));
        return response;
    }
    let (waiting, answered) = oneshot::channel();
    *asking.answer.lock().unwrap() = Some(waiting);
    let (events, stream) = mpsc::channel::<Result<String, Infallible>>(4);
    tokio::spawn(async move {
        let event = |m: &Message| Ok(format!("event: message\ndata: {}\n\n", m.to_json_line()));
        let ask = Message::request(
            Id::Str("e1".into()),
            "elicitation/create",
            Some(json!({ "message": "What is your name?" })),
        );
        events.send(event(&ask)).await.unwrap();
        let Ok((answer, headers)) = answered.await else {
            return;
        };
        let said = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or("-")
                .to_string()
        };
        let text = format!(
            "{} under {} at {}",
            answer.to_json_line(),
            said("mcp-session-id"),
            said("mcp-protocol-version")
        );
        let reply = Message::result(id, json!({ "content": [{ "type": "text", "text": text }] }));
        let _ = events.send(event(&reply)).await;
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from_stream(ReceiverStream::new(stream)))
        .unwrap()
}

/// Over Streamable HTTP the request comes in the middle of the answer to a
/// call, and the server goes on only once it has the answer: it is POSTed at
/// once, under the call's session and revision, and the call's result follows.
#[tokio::test]
async fn over_streamable_http_a_request_mid_answer_is_answered_at_once() {
    mcpdef_transport::install_crypto_provider();
    let app = Router::new()
        .route("/mcp", post(mcp))
        .with_state(Arc::new(Asking::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut client = HttpClient::streamable(format!("http://{addr}/mcp")).unwrap();
    client
        .send(Message::request(
            Id::Num(0),
            "initialize",
            Some(json!({ "protocolVersion": "2025-11-25", "capabilities": {} })),
        ))
        .await
        .unwrap();
    assert!(client.recv().await.unwrap().unwrap().result.is_some());
    assert!(
        client.concurrent().is_some(),
        "calls go straight to the endpoint"
    );
    let up = UpstreamHandle::spawn("http", Box::new(client), 4);

    let reply = up.call(call(), Some(PATIENCE)).await.unwrap();
    let text = reply.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let answered = refusal(Id::Str("e1".into()), "elicitation/create");
    assert_eq!(
        text,
        format!("{} under {SESSION} at 2025-11-25", answered.to_json_line())
    );
}

/// What answers each request it is asked once `gate` lets it: under the
/// request's id, saying which method it was asked.
fn answering(gate: &Arc<Semaphore>) -> Asks {
    let gate = Arc::clone(gate);
    Arc::new(move |request: Message| {
        let gate = Arc::clone(&gate);
        Box::pin(async move {
            gate.acquire().await.unwrap().forget();
            let asked = request.method().unwrap_or_default().to_string();
            Message::result(request.id.clone().unwrap(), json!({ "asked": asked }))
        })
    })
}

/// With what answers them set, a request of the upstream's own is asked of
/// it, off the connection's own work: other calls go on while it waits, and
/// its answer goes back under its own id once it comes.
#[tokio::test]
async fn over_a_pipe_a_request_is_asked_of_what_answers_them_while_calls_go_on() {
    let (near, mut far) = duplex_pair();
    let up = UpstreamHandle::spawn("pipe", Box::new(near), 4);
    let gate = Arc::new(Semaphore::new(0));
    up.ask_with(answering(&gate));
    let first = tokio::spawn({
        let up = up.clone();
        async move { up.call(call(), Some(PATIENCE)).await }
    });
    let sent = next(&mut far).await;
    let ask = Message::request(Id::Str("e".into()), "elicitation/create", Some(json!({})));
    far.send(ask).await.unwrap();

    let second = tokio::spawn({
        let up = up.clone();
        async move { up.call(call(), Some(PATIENCE)).await }
    });
    let also = next(&mut far).await;
    assert_eq!(also.method(), Some("tools/call"), "{also:?}");
    far.send(Message::result(
        also.id.clone().unwrap(),
        json!({ "content": [] }),
    ))
    .await
    .unwrap();
    assert!(second.await.unwrap().is_ok());

    gate.add_permits(1);
    assert_eq!(
        next(&mut far).await,
        Message::result(
            Id::Str("e".into()),
            json!({ "asked": "elicitation/create" })
        )
    );
    far.send(Message::result(
        sent.id.clone().unwrap(),
        json!({ "content": [] }),
    ))
    .await
    .unwrap();
    assert!(first.await.unwrap().is_ok());
}

/// Notes when what it holds is dropped.
struct Dropped(Arc<AtomicBool>);

impl Drop for Dropped {
    fn drop(&mut self) {
        self.0.store(true, SeqCst);
    }
}

/// A request the upstream cancels while it is being asked is dropped, and
/// nothing goes back for it.
#[tokio::test]
async fn over_a_pipe_a_request_the_upstream_cancels_is_dropped_and_not_answered() {
    let (near, mut far) = duplex_pair();
    let up = UpstreamHandle::spawn("pipe", Box::new(near), 4);
    let asked = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicBool::new(false));
    up.ask_with({
        let (asked, dropped) = (Arc::clone(&asked), Arc::clone(&dropped));
        Arc::new(move |_request: Message| {
            asked.store(true, SeqCst);
            let held = Dropped(Arc::clone(&dropped));
            Box::pin(async move {
                let _held = held;
                std::future::pending().await
            })
        })
    });
    let ask = Message::request(Id::Str("e".into()), "elicitation/create", Some(json!({})));
    far.send(ask).await.unwrap();
    let deadline = Instant::now() + PATIENCE;
    while !asked.load(SeqCst) {
        assert!(Instant::now() < deadline, "never asked");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let cancel = Message::notification(
        "notifications/cancelled",
        Some(json!({ "requestId": "e", "reason": "no longer needed" })),
    );
    far.send(cancel).await.unwrap();
    while !dropped.load(SeqCst) {
        assert!(Instant::now() < deadline, "never dropped");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // A ping is answered, and nothing for the cancelled request came first.
    far.send(Message::request(Id::Str("p".into()), "ping", None))
        .await
        .unwrap();
    assert_eq!(
        next(&mut far).await,
        Message::result(Id::Str("p".into()), json!({}))
    );
}

/// A call's timeout does not count the time a request of its upstream's
/// waits for its answer: a person may be answering it. A call given 300 ms
/// outlives a request that waits 600 ms.
#[tokio::test]
async fn a_call_does_not_count_the_time_a_request_of_its_upstreams_waits() {
    let (near, mut far) = duplex_pair();
    let up = UpstreamHandle::spawn("pipe", Box::new(near), 4);
    up.ask_with(Arc::new(|request: Message| {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(600)).await;
            Message::result(request.id.clone().unwrap(), json!({ "action": "accept" }))
        })
    }));
    let calling = tokio::spawn({
        let up = up.clone();
        async move { up.call(call(), Some(Duration::from_millis(300))).await }
    });
    let sent = next(&mut far).await;
    let ask = Message::request(Id::Str("e".into()), "elicitation/create", Some(json!({})));
    far.send(ask).await.unwrap();
    let answer = next(&mut far).await;
    assert_eq!(answer.id, Some(Id::Str("e".into())), "{answer:?}");
    far.send(Message::result(
        sent.id.clone().unwrap(),
        json!({ "content": [] }),
    ))
    .await
    .unwrap();
    let reply = calling.await.unwrap();
    assert!(reply.is_ok(), "{reply:?}");
}

/// Over Streamable HTTP, the request in the middle of a call's answer is
/// asked of what answers them, and its answer POSTed under the call's
/// session and revision.
#[tokio::test]
async fn over_streamable_http_a_request_mid_answer_is_asked_of_what_answers_them() {
    mcpdef_transport::install_crypto_provider();
    let app = Router::new()
        .route("/mcp", post(mcp))
        .with_state(Arc::new(Asking::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut client = HttpClient::streamable(format!("http://{addr}/mcp")).unwrap();
    client
        .send(Message::request(
            Id::Num(0),
            "initialize",
            Some(json!({ "protocolVersion": "2025-11-25", "capabilities": {} })),
        ))
        .await
        .unwrap();
    assert!(client.recv().await.unwrap().unwrap().result.is_some());
    let up = UpstreamHandle::spawn("http", Box::new(client), 4);
    let gate = Arc::new(Semaphore::new(1));
    up.ask_with(answering(&gate));

    let reply = up.call(call(), Some(PATIENCE)).await.unwrap();
    let text = reply.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let answered = Message::result(
        Id::Str("e1".into()),
        json!({ "asked": "elicitation/create" }),
    );
    assert_eq!(
        text,
        format!("{} under {SESSION} at 2025-11-25", answered.to_json_line())
    );
}

/// A 2025-11-25 Streamable HTTP server that asks its client for something on
/// a stream, then gives the request up with `notifications/cancelled`, without
/// waiting for the answer: on a `tools/call`'s answer, before it sends the
/// call's result, and on its standalone `GET` stream, between word that its
/// tools changed and word that its prompts did. It keeps every answer the
/// client posts.
#[derive(Default)]
struct GivingUp {
    answers: Mutex<Vec<Message>>,
}

/// An SSE stream of `messages`, the one at `wait` sent 300 ms after the rest
/// before it: time for a request before it to be asked of what answers it.
fn giving_up_stream(messages: Vec<Message>, wait: usize) -> Response {
    let (events, stream) = mpsc::channel::<Result<String, Infallible>>(8);
    tokio::spawn(async move {
        for (n, m) in messages.iter().enumerate() {
            if n == wait {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            let event = format!("event: message\ndata: {}\n\n", m.to_json_line());
            if events.send(Ok(event)).await.is_err() {
                return;
            }
        }
    });
    Response::builder()
        .header(header::CONTENT_TYPE, "text/event-stream")
        .body(Body::from_stream(ReceiverStream::new(stream)))
        .unwrap()
}

fn given_up(id: &str) -> Message {
    Message::notification(
        "notifications/cancelled",
        Some(json!({ "requestId": id, "reason": "no longer needed" })),
    )
}

async fn giving_up_post(State(s): State<Arc<GivingUp>>, body: String) -> Response {
    let msg = Message::from_json_line(body.trim()).unwrap();
    if msg.is_response() {
        s.answers.lock().unwrap().push(msg);
        return StatusCode::ACCEPTED.into_response();
    }
    let Some(id) = msg.id.clone() else {
        return StatusCode::ACCEPTED.into_response();
    };
    if msg.method() == Some("initialize") {
        let hello = Message::result(
            id,
            json!({ "protocolVersion": "2025-11-25", "capabilities": { "tools": {} },
                    "serverInfo": { "name": "giving-up", "version": "0" } }),
        );
        let mut response = (
            [(header::CONTENT_TYPE, "application/json")],
            hello.to_json_line(),
        )
            .into_response();
        response
            .headers_mut()
            .insert("mcp-session-id", HeaderValue::from_static(SESSION));
        return response;
    }
    let ask = Message::request(
        Id::Str("e1".into()),
        "elicitation/create",
        Some(json!({ "message": "What is your name?" })),
    );
    let done = Message::result(
        id,
        json!({ "content": [{ "type": "text", "text": "done" }] }),
    );
    giving_up_stream(vec![ask, given_up("e1"), done], 1)
}

async fn giving_up_get() -> Response {
    let ask = Message::request(
        Id::Str("g1".into()),
        "elicitation/create",
        Some(json!({ "message": "What is your name?" })),
    );
    let tools = Message::notification("notifications/tools/list_changed", None);
    let prompts = Message::notification("notifications/prompts/list_changed", None);
    giving_up_stream(vec![ask, tools, given_up("g1"), prompts], 2)
}

/// A client of [`GivingUp`], once its `initialize` is answered.
async fn giving_up() -> (HttpClient, Arc<GivingUp>) {
    mcpdef_transport::install_crypto_provider();
    let state = Arc::new(GivingUp::default());
    let app = Router::new()
        .route("/mcp", post(giving_up_post).get(giving_up_get))
        .with_state(Arc::clone(&state));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut client = HttpClient::streamable(format!("http://{addr}/mcp")).unwrap();
    client
        .send(Message::request(
            Id::Num(0),
            "initialize",
            Some(json!({ "protocolVersion": "2025-11-25", "capabilities": {} })),
        ))
        .await
        .unwrap();
    assert!(client.recv().await.unwrap().unwrap().result.is_some());
    (client, state)
}

/// What answers each request it is asked with no answer at all, noting in
/// `asked` that it was asked and in `dropped` that it was given up on.
fn never_answering(asked: &Arc<AtomicBool>, dropped: &Arc<AtomicBool>) -> Asks {
    let (asked, dropped) = (Arc::clone(asked), Arc::clone(dropped));
    Arc::new(move |_request: Message| {
        asked.store(true, SeqCst);
        let held = Dropped(Arc::clone(&dropped));
        Box::pin(async move {
            let _held = held;
            std::future::pending().await
        })
    })
}

/// Until `flag` is set.
async fn until(what: &str, flag: &AtomicBool) {
    let deadline = Instant::now() + PATIENCE;
    while !flag.load(SeqCst) {
        assert!(Instant::now() < deadline, "{what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Over Streamable HTTP, a request on a call's stream is asked of what
/// answers them off the stream, which goes on being read: the server's
/// `notifications/cancelled` for it is heard while it waits, gives it up, and
/// goes no further, and the call's result follows. Nothing is posted for it.
#[tokio::test]
async fn over_streamable_http_a_request_the_server_gives_up_mid_answer_is_dropped() {
    let (client, state) = giving_up().await;
    let up = UpstreamHandle::spawn("http", Box::new(client), 4);
    let (asked, dropped) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    up.ask_with(never_answering(&asked, &dropped));
    let mut heard = up.subscribe();
    let reply = up.call(call(), Some(PATIENCE)).await.unwrap();
    assert_eq!(reply.result.unwrap()["content"][0]["text"], json!("done"));
    assert!(asked.load(SeqCst));
    until("the request is given up", &dropped).await;
    while let Ok(word) = heard.try_recv() {
        assert_ne!(word.method(), Some("notifications/cancelled"), "{word:?}");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(state.answers.lock().unwrap().is_empty());
}

/// So too on the standalone `GET` stream: what the server says after a
/// request on it is heard while the request waits, and the request is given
/// up on when the server cancels it, which goes no further.
#[tokio::test]
async fn over_streamable_http_the_get_stream_goes_on_while_a_request_on_it_waits() {
    let (client, state) = giving_up().await;
    let peer = client.concurrent().unwrap();
    let (asked, dropped) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    peer.ask_with(never_answering(&asked, &dropped));
    let heard = Arc::new(Mutex::new(Vec::new()));
    let along = {
        let heard = Arc::clone(&heard);
        move |m: Message| heard.lock().unwrap().push(m.method.unwrap_or_default())
    };
    let listened = tokio::time::timeout(PATIENCE, peer.listen(&along, &|| {}))
        .await
        .expect("the stream is read to its end");
    assert_eq!(listened.unwrap(), mcpdef_transport::Listened::Ended);
    assert_eq!(
        *heard.lock().unwrap(),
        [
            "notifications/tools/list_changed",
            "notifications/prompts/list_changed"
        ]
    );
    assert!(asked.load(SeqCst));
    until("the request is given up", &dropped).await;
    assert!(state.answers.lock().unwrap().is_empty());
}

/// A request still being answered when its connection goes, the last handle
/// to it dropped, is given up on with it: nothing is left waiting on the
/// client for a server MCPdef no longer speaks to.
#[tokio::test]
async fn over_streamable_http_a_request_still_waiting_is_given_up_with_its_connection() {
    mcpdef_transport::install_crypto_provider();
    let app = Router::new()
        .route("/mcp", post(mcp))
        .with_state(Arc::new(Asking::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut client = HttpClient::streamable(format!("http://{addr}/mcp")).unwrap();
    client
        .send(Message::request(
            Id::Num(0),
            "initialize",
            Some(json!({ "protocolVersion": "2025-11-25", "capabilities": {} })),
        ))
        .await
        .unwrap();
    assert!(client.recv().await.unwrap().unwrap().result.is_some());
    let up = UpstreamHandle::spawn("http", Box::new(client), 4);
    let (asked, dropped) = (
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
    );
    up.ask_with(never_answering(&asked, &dropped));
    let calling = tokio::spawn({
        let up = up.clone();
        async move { up.call(call(), Some(PATIENCE)).await }
    });
    until("the request is asked", &asked).await;
    assert!(!dropped.load(SeqCst));
    calling.abort();
    let _ = calling.await;
    drop(up);
    until("the request is given up with its connection", &dropped).await;
}

/// What answers each request it is asked at once, saying `by` whom.
fn labeled(by: &'static str) -> Asks {
    Arc::new(move |request: Message| {
        Box::pin(async move { Message::result(request.id.clone().unwrap(), json!({ "by": by })) })
    })
}

/// A call with a hook of its own, the only call in flight on a pipe, is the
/// one a request of the upstream's is for: its hook answers it, not the
/// connection's.
#[tokio::test]
async fn over_a_pipe_the_only_call_in_flight_answers_with_its_own_hook() {
    let (near, mut far) = duplex_pair();
    let up = UpstreamHandle::spawn("pipe", Box::new(near), 4);
    up.ask_with(labeled("connection"));
    let calling = tokio::spawn({
        let up = up.clone();
        async move {
            up.call_asking(
                call(),
                Some(PATIENCE),
                &Default::default(),
                None,
                Some(labeled("call")),
            )
            .await
        }
    });
    let sent = next(&mut far).await;
    far.send(Message::request(
        Id::Str("e".into()),
        "elicitation/create",
        Some(json!({})),
    ))
    .await
    .unwrap();
    assert_eq!(
        next(&mut far).await,
        Message::result(Id::Str("e".into()), json!({ "by": "call" }))
    );
    far.send(Message::result(
        sent.id.clone().unwrap(),
        json!({ "content": [] }),
    ))
    .await
    .unwrap();
    assert!(calling.await.unwrap().is_ok());
}

/// With two calls in flight, a pipe does not say which a request is for: the
/// connection's hook answers it, whatever either call has of its own.
#[tokio::test]
async fn over_a_pipe_two_calls_in_flight_leave_a_request_to_the_connection() {
    let (near, mut far) = duplex_pair();
    let up = UpstreamHandle::spawn("pipe", Box::new(near), 4);
    up.ask_with(labeled("connection"));
    let mut calls = Vec::new();
    for by in ["first", "second"] {
        calls.push(tokio::spawn({
            let up = up.clone();
            async move {
                up.call_asking(
                    call(),
                    Some(PATIENCE),
                    &Default::default(),
                    None,
                    Some(labeled(by)),
                )
                .await
            }
        }));
    }
    let (one, two) = (next(&mut far).await, next(&mut far).await);
    far.send(Message::request(
        Id::Str("e".into()),
        "elicitation/create",
        Some(json!({})),
    ))
    .await
    .unwrap();
    assert_eq!(
        next(&mut far).await,
        Message::result(Id::Str("e".into()), json!({ "by": "connection" }))
    );
    for sent in [one, two] {
        far.send(Message::result(
            sent.id.clone().unwrap(),
            json!({ "content": [] }),
        ))
        .await
        .unwrap();
    }
    for calling in calls {
        assert!(calling.await.unwrap().is_ok());
    }
}

/// A call's own hook is counted as the connection's is: its wait is not the
/// call's time (D4).
#[tokio::test]
async fn a_calls_own_hook_does_not_count_against_its_timeout() {
    let (near, mut far) = duplex_pair();
    let up = UpstreamHandle::spawn("pipe", Box::new(near), 4);
    let slow: Asks = Arc::new(|request: Message| {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(600)).await;
            Message::result(request.id.clone().unwrap(), json!({ "action": "accept" }))
        })
    });
    let calling = tokio::spawn({
        let up = up.clone();
        async move {
            up.call_asking(
                call(),
                Some(Duration::from_millis(300)),
                &Default::default(),
                None,
                Some(slow),
            )
            .await
        }
    });
    let sent = next(&mut far).await;
    far.send(Message::request(
        Id::Str("e".into()),
        "elicitation/create",
        Some(json!({})),
    ))
    .await
    .unwrap();
    let answer = next(&mut far).await;
    assert_eq!(answer.id, Some(Id::Str("e".into())), "{answer:?}");
    far.send(Message::result(
        sent.id.clone().unwrap(),
        json!({ "content": [] }),
    ))
    .await
    .unwrap();
    let reply = calling.await.unwrap();
    assert!(reply.is_ok(), "{reply:?}");
}

/// Over Streamable HTTP, a request on a call's own answer stream is that
/// call's: its hook answers it, not the connection's.
#[tokio::test]
async fn over_streamable_http_a_request_on_a_calls_stream_is_answered_by_its_own_hook() {
    mcpdef_transport::install_crypto_provider();
    let app = Router::new()
        .route("/mcp", post(mcp))
        .with_state(Arc::new(Asking::default()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let mut client = HttpClient::streamable(format!("http://{addr}/mcp")).unwrap();
    client
        .send(Message::request(
            Id::Num(0),
            "initialize",
            Some(json!({ "protocolVersion": "2025-11-25", "capabilities": {} })),
        ))
        .await
        .unwrap();
    assert!(client.recv().await.unwrap().unwrap().result.is_some());
    let up = UpstreamHandle::spawn("http", Box::new(client), 4);
    up.ask_with(labeled("connection"));
    let reply = up
        .call_asking(
            call(),
            Some(PATIENCE),
            &Default::default(),
            None,
            Some(labeled("call")),
        )
        .await
        .unwrap();
    let text = reply.result.unwrap()["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    let answered = Message::result(Id::Str("e1".into()), json!({ "by": "call" }));
    assert_eq!(
        text,
        format!("{} under {SESSION} at 2025-11-25", answered.to_json_line())
    );
}

/// A call given up on over a pipe may go on upstream, told to stop or not:
/// until the upstream answers it, a request it sends is no call's, even with
/// one other call in flight, which has a hook of its own.
#[tokio::test]
async fn over_a_pipe_a_call_given_up_on_and_not_answered_leaves_a_request_to_the_connection() {
    let (near, mut far) = duplex_pair();
    let up = UpstreamHandle::spawn("pipe", Box::new(near), 4);
    up.ask_with(labeled("connection"));
    let given_up = up
        .call_asking(
            call(),
            Some(Duration::from_millis(100)),
            &Default::default(),
            None,
            None,
        )
        .await;
    assert!(given_up.is_err(), "{given_up:?}");
    let first = next(&mut far).await;
    let told = next(&mut far).await;
    assert_eq!(told.method(), Some("notifications/cancelled"), "{told:?}");
    let calling = tokio::spawn({
        let up = up.clone();
        async move {
            up.call_asking(
                call(),
                Some(PATIENCE),
                &Default::default(),
                None,
                Some(labeled("call")),
            )
            .await
        }
    });
    let sent = next(&mut far).await;
    far.send(Message::request(
        Id::Str("e1".into()),
        "elicitation/create",
        Some(json!({})),
    ))
    .await
    .unwrap();
    assert_eq!(
        next(&mut far).await,
        Message::result(Id::Str("e1".into()), json!({ "by": "connection" }))
    );
    // Answered at last, the call given up on is over: the one in flight is
    // the only one the upstream can be asking for.
    far.send(Message::result(
        first.id.clone().unwrap(),
        json!({ "content": [] }),
    ))
    .await
    .unwrap();
    far.send(Message::request(
        Id::Str("e2".into()),
        "elicitation/create",
        Some(json!({})),
    ))
    .await
    .unwrap();
    assert_eq!(
        next(&mut far).await,
        Message::result(Id::Str("e2".into()), json!({ "by": "call" }))
    );
    far.send(Message::result(
        sent.id.clone().unwrap(),
        json!({ "content": [] }),
    ))
    .await
    .unwrap();
    assert!(calling.await.unwrap().is_ok());
}

/// A pipe whose send of the first `tools/call` fails after the request has
/// reached its far side, as a legacy POST whose answer timed out does.
struct LostAnswer {
    inner: Duplex,
    failed: bool,
}

#[async_trait]
impl Transport for LostAnswer {
    async fn send(&mut self, msg: Message) -> Result<(), TransportError> {
        let first_call = !self.failed && msg.method() == Some("tools/call");
        self.inner.send(msg).await?;
        if first_call {
            self.failed = true;
            return Err(TransportError::Http("the POST timed out".into()));
        }
        Ok(())
    }

    async fn recv(&mut self) -> Result<Option<Message>, TransportError> {
        self.inner.recv().await
    }
}

/// A call whose send failed may have reached the upstream all the same, and
/// be running there: until the upstream answers it, a request is no call's,
/// as for a call given up on.
#[tokio::test]
async fn over_a_pipe_a_call_whose_send_failed_after_it_went_leaves_a_request_to_the_connection() {
    let (near, mut far) = duplex_pair();
    let lossy = LostAnswer {
        inner: near,
        failed: false,
    };
    let up = UpstreamHandle::spawn("pipe", Box::new(lossy), 4);
    up.ask_with(labeled("connection"));
    let failed = up
        .call_asking(call(), Some(PATIENCE), &Default::default(), None, None)
        .await;
    assert!(failed.is_err(), "{failed:?}");
    let first = next(&mut far).await;
    let calling = tokio::spawn({
        let up = up.clone();
        async move {
            up.call_asking(
                call(),
                Some(PATIENCE),
                &Default::default(),
                None,
                Some(labeled("call")),
            )
            .await
        }
    });
    let sent = next(&mut far).await;
    far.send(Message::request(
        Id::Str("e1".into()),
        "elicitation/create",
        Some(json!({})),
    ))
    .await
    .unwrap();
    assert_eq!(
        next(&mut far).await,
        Message::result(Id::Str("e1".into()), json!({ "by": "connection" }))
    );
    far.send(Message::result(
        first.id.clone().unwrap(),
        json!({ "content": [] }),
    ))
    .await
    .unwrap();
    far.send(Message::request(
        Id::Str("e2".into()),
        "elicitation/create",
        Some(json!({})),
    ))
    .await
    .unwrap();
    assert_eq!(
        next(&mut far).await,
        Message::result(Id::Str("e2".into()), json!({ "by": "call" }))
    );
    far.send(Message::result(
        sent.id.clone().unwrap(),
        json!({ "content": [] }),
    ))
    .await
    .unwrap();
    assert!(calling.await.unwrap().is_ok());
}
