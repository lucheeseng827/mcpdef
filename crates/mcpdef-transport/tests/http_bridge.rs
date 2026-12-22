// SPDX-License-Identifier: Apache-2.0
//! HTTP transport integration tests (ROADMAP Phase 1 Streamable HTTP + Phase 1.5
//! legacy HTTP+SSE bridge). A small axum app mocks both wire formats so we can
//! exercise `HttpClient` end-to-end: modern request/response, the legacy
//! GET-SSE → `endpoint` → POST flow, the dual-transport probe that falls back to
//! legacy on a 405, and `Last-Event-ID` resumption across a dropped stream.

use axum::extract::State;
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::sse::{Event, Sse};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use futures_util::{stream, Stream, StreamExt};
use mcpdef_core::{Id, Message};
use mcpdef_transport::{Binding, HttpClient, Transport, UpstreamHandle};
use std::convert::Infallible;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_stream::wrappers::BroadcastStream;

#[derive(Clone)]
struct AppState {
    tx: tokio::sync::broadcast::Sender<String>,
    seq: Arc<AtomicU64>,
}

/// The MCP server logic shared by both wire formats: echoes the request id and
/// exposes `echo` + `delete_repo` tools (matching the stdio mock).
fn respond(req: &Message) -> Option<Message> {
    let id = req.id.clone();
    match req.method() {
        Some("initialize") => Some(Message::result(
            id?,
            serde_json::json!({
                "protocolVersion": "2025-11-25",
                "capabilities": { "tools": {} },
                "serverInfo": { "name": "mock", "version": "0" }
            }),
        )),
        Some("notifications/initialized") => None,
        Some("tools/list") => Some(Message::result(
            id?,
            serde_json::json!({ "tools": [{ "name": "echo" }, { "name": "delete_repo" }] }),
        )),
        Some("tools/call") => {
            let name = req.tool_name().unwrap_or_default();
            Some(Message::result(
                id?,
                serde_json::json!({
                    "content": [{ "type": "text", "text": name }],
                    "isError": false
                }),
            ))
        }
        Some("ping") => Some(Message::result(id?, serde_json::json!({}))),
        _ => id.map(|i| Message::error(i, -32601, "method not found")),
    }
}

fn notif(n: u64) -> String {
    format!(r#"{{"jsonrpc":"2.0","method":"notifications/message","params":{{"n":{n}}}}}"#)
}

// ── Streamable HTTP (modern): POST returns a single JSON response ──
async fn modern_mcp(body: String) -> Response {
    let Ok(msg) = Message::from_json_line(body.trim()) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match respond(&msg) {
        Some(resp) => {
            let mut r = (
                [(header::CONTENT_TYPE, "application/json")],
                resp.to_json_line(),
            )
                .into_response();
            if msg.method() == Some("initialize") {
                r.headers_mut()
                    .insert("mcp-session-id", HeaderValue::from_static("sess-123"));
            }
            r
        }
        None => StatusCode::ACCEPTED.into_response(),
    }
}

// ── Legacy HTTP+SSE: GET opens the stream and emits `endpoint`, then forwards
//    broadcast messages; POST publishes the response onto the broadcast. ──
async fn legacy_sse(
    State(st): State<AppState>,
) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let rx = st.tx.subscribe();
    let seq = st.seq.clone();
    let endpoint =
        stream::once(async { Ok(Event::default().event("endpoint").data("/legacy/messages")) });
    let messages = BroadcastStream::new(rx).map(move |item| {
        let payload = item.unwrap_or_default();
        let id = seq.fetch_add(1, Ordering::SeqCst) + 1;
        Ok(Event::default()
            .event("message")
            .id(id.to_string())
            .data(payload))
    });
    Sse::new(endpoint.chain(messages))
}

async fn legacy_post(State(st): State<AppState>, body: String) -> StatusCode {
    if let Ok(msg) = Message::from_json_line(body.trim()) {
        if let Some(resp) = respond(&msg) {
            let _ = st.tx.send(resp.to_json_line());
        }
    }
    StatusCode::ACCEPTED
}

// ── Resumption probe: first GET emits one message then closes; the reconnect
//    (carrying Last-Event-ID) emits the next message. ──
async fn resume_sse(headers: HeaderMap) -> Sse<impl Stream<Item = Result<Event, Infallible>>> {
    let leid = headers
        .get("last-event-id")
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let mut evs: Vec<Result<Event, Infallible>> = vec![Ok(Event::default()
        .event("endpoint")
        .data("/resume/messages"))];
    match leid.as_deref() {
        None => evs.push(Ok(Event::default().event("message").id("1").data(notif(1)))),
        Some("1") => evs.push(Ok(Event::default().event("message").id("2").data(notif(2)))),
        _ => {}
    }
    Sse::new(stream::iter(evs))
}

fn build_app() -> Router {
    let (tx, _rx) = tokio::sync::broadcast::channel::<String>(64);
    let state = AppState {
        tx,
        seq: Arc::new(AtomicU64::new(0)),
    };
    Router::new()
        .route("/mcp", post(modern_mcp))
        .route("/legacy", get(legacy_sse))
        .route("/legacy/messages", post(legacy_post))
        // The same legacy bridge, but answering an unexpected POST the way a
        // real framework does rather than the way axum's router does: a body,
        // and not a JSON one. Express sends exactly this for `Cannot POST /sse`.
        // A modern (2026-07-28) endpoint: it answers `initialize` normally, and
        // answers anything else the way the revision requires — `404` carrying a
        // JSON-RPC `-32601`. One route exercises both the opening probe and a
        // request sent after the wire is resolved.
        .route(
            "/modern-404",
            post(|body: String| async move {
                let msg = Message::from_json_line(body.trim()).ok();
                let id = msg
                    .as_ref()
                    .and_then(|m| m.id.clone())
                    .unwrap_or(Id::Num(0));
                match msg.as_ref().and_then(|m| m.method()) {
                    Some("initialize") => (
                        StatusCode::OK,
                        Message::result(
                            id,
                            serde_json::json!({
                                "protocolVersion": "2026-07-28",
                                "capabilities": { "tools": {} },
                                "serverInfo": { "name": "mock", "version": "0" }
                            }),
                        )
                        .to_json_line(),
                    ),
                    _ => (
                        StatusCode::NOT_FOUND,
                        Message::error(id, -32601, "no such method here").to_json_line(),
                    ),
                }
            }),
        )
        // One that refuses even the opening request, with a modern error body.
        .route(
            "/modern-refuses",
            post(|body: String| async move {
                let id = Message::from_json_line(body.trim())
                    .ok()
                    .and_then(|m| m.id)
                    .unwrap_or(Id::Num(0));
                let mut err = Message::error(id, -32022, "unsupported protocol version");
                err.error.as_mut().unwrap()["data"] =
                    serde_json::json!({ "supported": ["2026-07-28"] });
                (StatusCode::BAD_REQUEST, err.to_json_line())
            }),
        )
        .route(
            "/framework",
            get(legacy_sse).post(|| async {
                (
                    StatusCode::NOT_FOUND,
                    "<!DOCTYPE html>\n<html><body>Cannot POST /framework</body></html>",
                )
            }),
        )
        .route("/resume", get(resume_sse))
        .route("/resume/messages", post(|| async { StatusCode::ACCEPTED }))
        .with_state(state)
}

async fn spawn_app() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, build_app()).await.unwrap();
    });
    format!("http://{addr}")
}

async fn recv_msg(c: &mut HttpClient) -> Message {
    tokio::time::timeout(Duration::from_secs(5), c.recv())
        .await
        .expect("recv timed out")
        .expect("transport error")
        .expect("stream closed unexpectedly")
}

fn init() -> Message {
    Message::request(
        Id::Num(1),
        "initialize",
        Some(serde_json::json!({ "clientInfo": { "name": "t" } })),
    )
}

#[tokio::test]
async fn streamable_http_request_response() {
    let base = spawn_app().await;
    let mut c = HttpClient::streamable(format!("{base}/mcp")).unwrap();

    c.send(init()).await.unwrap();
    let resp = recv_msg(&mut c).await;
    assert!(resp.is_response());
    assert_eq!(resp.result.unwrap()["serverInfo"]["name"], "mock");

    c.send(Message::notification("notifications/initialized", None))
        .await
        .unwrap();
    c.send(Message::request(
        Id::Num(2),
        "tools/call",
        Some(serde_json::json!({ "name": "echo", "arguments": { "x": 1 } })),
    ))
    .await
    .unwrap();
    let r = recv_msg(&mut c).await;
    assert_eq!(r.id, Some(Id::Num(2)));
    assert_eq!(r.result.unwrap()["isError"], serde_json::json!(false));
}

/// What `mcpdef conform` reads of a connection, and changes: the binding it
/// settled on, the session the server gave it, and the session each request
/// after a change goes under, none or one the server never gave.
#[tokio::test]
async fn a_connection_says_its_binding_and_session_and_sends_under_the_session_it_is_given() {
    let seen: Arc<Mutex<Vec<Option<String>>>> = Arc::default();
    let app = {
        let seen = Arc::clone(&seen);
        Router::new().route(
            "/mcp",
            post(move |headers: HeaderMap, body: String| {
                let seen = Arc::clone(&seen);
                async move {
                    let session = headers
                        .get("mcp-session-id")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    seen.lock().unwrap().push(session);
                    modern_mcp(body).await
                }
            }),
        )
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut c = HttpClient::streamable(format!("http://{addr}/mcp")).unwrap();
    assert_eq!(c.binding(), None);
    assert_eq!(c.session_id(), None);
    c.send(init()).await.unwrap();
    recv_msg(&mut c).await;
    assert_eq!(c.binding(), Some(Binding::Streamable));
    assert_eq!(c.session_id().as_deref(), Some("sess-123"));

    let ping = |n| Message::request(Id::Num(n), "ping", None);
    c.send(ping(2)).await.unwrap();
    assert_eq!(recv_msg(&mut c).await.id, Some(Id::Num(2)));
    c.set_session_id(None);
    assert_eq!(c.session_id(), None);
    c.send(ping(3)).await.unwrap();
    assert_eq!(recv_msg(&mut c).await.id, Some(Id::Num(3)));
    c.set_session_id(Some("never-given".into()));
    assert_eq!(c.session_id().as_deref(), Some("never-given"));
    c.send(ping(4)).await.unwrap();
    assert_eq!(recv_msg(&mut c).await.id, Some(Id::Num(4)));

    assert_eq!(
        *seen.lock().unwrap(),
        [
            None,
            Some("sess-123".to_string()),
            None,
            Some("never-given".to_string())
        ]
    );

    // The 2024-11-05 bridge has no such header: it says so, and a session
    // set on it changes nothing.
    let base = spawn_app().await;
    let mut bridge = HttpClient::legacy_sse(format!("{base}/legacy")).unwrap();
    bridge.send(init()).await.unwrap();
    recv_msg(&mut bridge).await;
    assert_eq!(bridge.binding(), Some(Binding::Sse));
    bridge.set_session_id(Some("never-given".into()));
    assert_eq!(bridge.session_id(), None);
}

/// A bridge whose stream names what `endpoint` makes of its own address to
/// post to, and then sends a notification, and which counts each POST it is
/// sent to `/messages`: its URL, and the count.
async fn naming(endpoint: impl Fn(std::net::SocketAddr) -> String) -> (String, Arc<AtomicU64>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let named = endpoint(addr);
    let posts = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&posts);
    let app = Router::new()
        .route(
            "/sse",
            get(move || {
                let named = named.clone();
                async move {
                    let first = stream::iter([
                        Ok::<_, Infallible>(Event::default().event("endpoint").data(named)),
                        Ok(Event::default().event("message").data(notif(1))),
                    ]);
                    // Kept open: what it named is refused for what it is.
                    Sse::new(first.chain(stream::pending()))
                }
            }),
        )
        .route(
            "/messages",
            post(move || {
                let counted = Arc::clone(&counted);
                async move {
                    counted.fetch_add(1, Ordering::SeqCst);
                    StatusCode::ACCEPTED
                }
            }),
        );
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}/sse"), posts)
}

/// A stream's messages go to its own origin alone. One that names another
/// origin to post to, another port here, is refused, and nothing is posted
/// there, the connection's credentials least of all. One that names its own
/// origin in full is posted to.
#[tokio::test]
async fn a_bridge_posts_to_its_own_origin_alone() {
    let (own, own_posts) = naming(|addr| format!("http://{addr}/messages")).await;
    let elsewhere = own.replace("/sse", "/messages");
    let (url, posts) = naming(move |_| elsewhere.clone()).await;

    let bearer = mcpdef_transport::StaticAuth::read(mcpdef_transport::Credential::Bearer(
        mcpdef_secrets::SecretRef::Literal("t0k3n".into()),
    ))
    .await
    .unwrap();
    let mut bridge = HttpClient::legacy_sse(url.clone())
        .unwrap()
        .with_auth(Arc::new(bearer));
    let refused = bridge.send(init()).await.unwrap_err().to_string();
    let other = own.trim_end_matches("/sse");
    assert!(
        refused.contains(&format!(
            "the legacy SSE stream at {} names {other} to post to",
            url.trim_end_matches("/sse")
        )),
        "{refused}"
    );
    assert_eq!(
        own_posts.load(Ordering::SeqCst),
        0,
        "nothing went elsewhere"
    );
    assert_eq!(posts.load(Ordering::SeqCst), 0);
    // Nor does anything the refused stream sends come through.
    if let Ok(Ok(Some(message))) =
        tokio::time::timeout(Duration::from_millis(200), bridge.recv()).await
    {
        panic!("a message of a refused stream came through: {message:?}");
    }

    let mut bridge = HttpClient::legacy_sse(own).unwrap();
    bridge.send(init()).await.unwrap();
    assert_eq!(own_posts.load(Ordering::SeqCst), 1);
}

/// A handle over a Streamable HTTP connection ends the connection's session
/// with a `DELETE` under it, once; one over a pipe has none to end.
#[tokio::test]
async fn a_handle_ends_its_connections_session() {
    let deleted: Arc<Mutex<Vec<Option<String>>>> = Arc::default();
    let app = {
        let deleted = Arc::clone(&deleted);
        Router::new().route(
            "/mcp",
            post(|body: String| async move { modern_mcp(body).await }).delete(
                move |headers: HeaderMap| {
                    let deleted = Arc::clone(&deleted);
                    async move {
                        let session = headers
                            .get("mcp-session-id")
                            .and_then(|v| v.to_str().ok())
                            .map(str::to_string);
                        deleted.lock().unwrap().push(session);
                        StatusCode::OK
                    }
                },
            ),
        )
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut c = HttpClient::streamable(format!("http://{addr}/mcp")).unwrap();
    assert_eq!(c.session_given(), None, "nothing known before it opens");
    c.send(init()).await.unwrap();
    recv_msg(&mut c).await;
    assert_eq!(c.session_given(), Some(true));
    let handle = UpstreamHandle::spawn("h", Box::new(c), 4);
    assert_eq!(handle.end_session().await.unwrap(), Some(200));
    assert_eq!(handle.end_session().await.unwrap(), None, "ended once");
    assert_eq!(*deleted.lock().unwrap(), [Some("sess-123".to_string())]);

    let (ours, _theirs) = mcpdef_transport::duplex_pair();
    let piped = UpstreamHandle::spawn("p", Box::new(ours), 4);
    assert_eq!(piped.end_session().await.unwrap(), None);
}

/// A session is ended with a `DELETE` under it, the revision settled and the
/// connection's credentials, and then there is none: nothing more is sent to
/// end it. A server that lets no client end one says so with a `405`, which
/// is handed back.
#[tokio::test]
async fn a_session_is_ended_with_a_delete_under_it() {
    // The `Mcp-Session-Id`, `MCP-Protocol-Version` and `Authorization` of
    // each `DELETE`.
    type Sent = (Option<String>, Option<String>, Option<String>);
    let deleted: Arc<Mutex<Vec<Sent>>> = Arc::default();
    let refuse = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let app = {
        let (deleted, refuse) = (Arc::clone(&deleted), Arc::clone(&refuse));
        Router::new().route(
            "/mcp",
            post(|body: String| async move { modern_mcp(body).await }).delete(
                move |headers: HeaderMap| {
                    let (deleted, refuse) = (Arc::clone(&deleted), Arc::clone(&refuse));
                    async move {
                        let header = |name: &str| {
                            headers
                                .get(name)
                                .and_then(|v| v.to_str().ok())
                                .map(str::to_string)
                        };
                        deleted.lock().unwrap().push((
                            header("mcp-session-id"),
                            header("mcp-protocol-version"),
                            header("authorization"),
                        ));
                        if refuse.load(Ordering::SeqCst) {
                            StatusCode::METHOD_NOT_ALLOWED
                        } else {
                            StatusCode::OK
                        }
                    }
                },
            ),
        )
    };
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let url = format!("http://{addr}/mcp");

    let bearer = mcpdef_transport::StaticAuth::read(mcpdef_transport::Credential::Bearer(
        mcpdef_secrets::SecretRef::Literal("t0k3n".into()),
    ))
    .await
    .unwrap();
    let mut c = HttpClient::streamable(url.clone())
        .unwrap()
        .with_auth(Arc::new(bearer));
    // No session before the first send, so nothing to end.
    assert_eq!(c.end_session().await.unwrap(), None);
    c.send(Message::request(
        Id::Num(1),
        "initialize",
        Some(serde_json::json!({ "protocolVersion": "2025-11-25", "clientInfo": { "name": "t" } })),
    ))
    .await
    .unwrap();
    recv_msg(&mut c).await;
    assert_eq!(c.end_session().await.unwrap(), Some(200));
    assert_eq!(c.session_id(), None);
    assert_eq!(c.end_session().await.unwrap(), None);
    assert_eq!(
        *deleted.lock().unwrap(),
        [(
            Some("sess-123".to_string()),
            Some("2025-11-25".to_string()),
            Some("Bearer t0k3n".to_string())
        )]
    );

    refuse.store(true, Ordering::SeqCst);
    let mut c = HttpClient::streamable(url).unwrap();
    c.send(init()).await.unwrap();
    recv_msg(&mut c).await;
    assert_eq!(c.end_session().await.unwrap(), Some(405));
    assert_eq!(c.session_id(), None);

    // The bridge has no session to end.
    let base = spawn_app().await;
    let mut bridge = HttpClient::legacy_sse(format!("{base}/legacy")).unwrap();
    bridge.send(init()).await.unwrap();
    recv_msg(&mut bridge).await;
    assert_eq!(bridge.end_session().await.unwrap(), None);
}

/// Streamable HTTP alone: a first request refused with no JSON-RPC answer
/// fails with its status, the bridge is never tried, and the endpoint is
/// kept for the next request.
#[tokio::test]
async fn streamable_only_reads_a_refusal_as_the_answer_and_keeps_the_endpoint() {
    let base = spawn_app().await;
    // `/legacy` answers a POST with 405 and has a bridge behind a GET: the
    // `Auto` probe would go to the bridge.
    let mut c = HttpClient::streamable_only(format!("{base}/legacy")).unwrap();
    let refused = c.send(init()).await.unwrap_err();
    assert_eq!(refused.status(), Some(405), "{refused}");
    assert_eq!(c.binding(), Some(Binding::Streamable));

    // A refusal with a JSON-RPC answer is delivered, as the answer.
    let mut c = HttpClient::streamable_only(format!("{base}/modern-refuses")).unwrap();
    c.send(init()).await.unwrap();
    assert_eq!(recv_msg(&mut c).await.error.unwrap()["code"], -32022);
    assert_eq!(c.binding(), Some(Binding::Streamable));

    // And a request after a refusal goes to the same endpoint.
    let mut c = HttpClient::streamable_only(format!("{base}/modern-404")).unwrap();
    c.send(Message::request(Id::Num(5), "server/discover", None))
        .await
        .unwrap();
    assert_eq!(recv_msg(&mut c).await.error.unwrap()["code"], -32601);
    c.send(init()).await.unwrap();
    assert_eq!(
        recv_msg(&mut c).await.result.unwrap()["protocolVersion"],
        "2026-07-28"
    );
}

#[tokio::test]
async fn legacy_sse_bridge_request_response() {
    let base = spawn_app().await;
    let mut c = HttpClient::legacy_sse(format!("{base}/legacy")).unwrap();

    // send() connects the SSE stream, reads `endpoint`, and POSTs the request;
    // the response arrives back over the held-open SSE stream.
    c.send(init()).await.unwrap();
    let resp = recv_msg(&mut c).await;
    assert!(resp.is_response());
    assert_eq!(resp.result.unwrap()["serverInfo"]["name"], "mock");
}

#[tokio::test]
async fn streamable_probe_falls_back_to_legacy() {
    let base = spawn_app().await;
    // Point the *streamable* client at the legacy endpoint: the POST probe gets a
    // 405, so it must fall back to the GET-SSE legacy bridge automatically.
    let mut c = HttpClient::streamable(format!("{base}/legacy")).unwrap();

    c.send(init()).await.unwrap();
    let resp = recv_msg(&mut c).await;
    assert!(
        resp.is_response(),
        "fallback should deliver the response via the legacy SSE stream"
    );
    assert_eq!(resp.result.unwrap()["serverInfo"]["name"], "mock");
}

/// The same fallback, against a server that answers the probe with a body.
///
/// `streamable_probe_falls_back_to_legacy` above gets axum's own `405`, which
/// carries nothing — so it passed even while the fallback was broken for real
/// servers. A framework-generated `404` or `405` carries HTML, and decoding that
/// strictly returned `Err` from the probe before the fallback branch was ever
/// reached. The body of an error status is only interesting when it is JSON-RPC.
#[tokio::test]
async fn streamable_probe_falls_back_when_the_error_page_is_not_json() {
    let base = spawn_app().await;
    let mut c = HttpClient::streamable(format!("{base}/framework")).unwrap();

    c.send(init()).await.unwrap();
    let resp = recv_msg(&mut c).await;
    assert!(
        resp.is_response(),
        "an HTML error page must not stop the legacy fallback"
    );
    assert_eq!(resp.result.unwrap()["serverInfo"]["name"], "mock");
}

#[tokio::test]
async fn legacy_sse_resumes_with_last_event_id() {
    let base = spawn_app().await;
    let mut c = HttpClient::legacy_sse(format!("{base}/resume")).unwrap();

    // First send connects (endpoint + message id:1, then the server closes).
    c.send(init()).await.unwrap();
    let m1 = recv_msg(&mut c).await;
    assert_eq!(m1.params.unwrap()["n"], serde_json::json!(1));

    // The reader reconnects with Last-Event-ID:1; the server replays message id:2.
    let m2 = recv_msg(&mut c).await;
    assert_eq!(m2.params.unwrap()["n"], serde_json::json!(2));

    // After id:2 the server replays nothing on further reconnects; the reader
    // exhausts its bounded retries and surfaces a terminal signal rather than
    // blocking recv() forever.
    let terminal = tokio::time::timeout(Duration::from_secs(5), c.recv())
        .await
        .expect("third recv timed out — give-up must not hang");
    assert!(
        matches!(terminal, Err(_) | Ok(None)),
        "expected a terminal close after retries, got {terminal:?}"
    );
}

// ── SSRF / egress guard (end-to-end through HttpClient::send) ────────────────

use mcpdef_transport::{EgressPolicy, TransportError};

#[tokio::test]
async fn ssrf_blocks_cloud_metadata_upstream() {
    // The single highest-value SSRF target is always blocked, before any connect,
    // even under the permissive default policy.
    let mut c = HttpClient::streamable("http://169.254.169.254/mcp").unwrap();
    let err = c.send(init()).await.unwrap_err();
    assert!(
        matches!(err, TransportError::Egress(_)),
        "metadata upstream must be blocked, got {err:?}"
    );
}

#[tokio::test]
async fn ssrf_blocks_plaintext_public_upstream() {
    // A public IP over plain HTTP leaks creds — refused by default.
    let mut c = HttpClient::streamable("http://8.8.8.8/mcp").unwrap();
    let err = c.send(init()).await.unwrap_err();
    assert!(matches!(err, TransportError::Egress(_)), "got {err:?}");
}

#[tokio::test]
async fn ssrf_hardened_policy_blocks_loopback_upstream() {
    // A real loopback mock is up, but the hardened policy refuses private/loopback
    // destinations — so the guard, not the server, terminates the call.
    let base = spawn_app().await;
    let mut c = HttpClient::streamable(format!("{base}/mcp"))
        .unwrap()
        .with_egress(EgressPolicy::hardened());
    let err = c.send(init()).await.unwrap_err();
    assert!(
        matches!(err, TransportError::Egress(_)),
        "hardened policy must block loopback, got {err:?}"
    );
}

#[tokio::test]
async fn default_policy_allows_loopback_upstream() {
    // The default policy permits loopback so MCPdef can front local MCP servers —
    // this is the same flow the other tests rely on, asserted explicitly.
    let base = spawn_app().await;
    let mut c = HttpClient::streamable(format!("{base}/mcp")).unwrap();
    assert!(c.send(init()).await.is_ok());
}

/// A modern upstream's JSON-RPC error is the answer to the request, not a
/// transport failure.
///
/// The revision has a modern server return `404` with a `-32601` body for a
/// method it does not implement, and `400` with `-32022` or `-32020` for an
/// unsupported version or a header mismatch. Dropping those bodies for a
/// `TransportError` means the gateway can only report "gateway error", and the
/// reason the upstream stated never reaches whoever could act on it.
#[tokio::test]
async fn a_modern_error_body_reaches_the_caller_instead_of_a_transport_failure() {
    let base = spawn_app().await;
    let mut c = HttpClient::streamable(format!("{base}/modern-404")).unwrap();

    // The opening request succeeds, so the wire resolves to Streamable HTTP.
    c.send(init()).await.unwrap();
    let resp = recv_msg(&mut c).await;
    assert_eq!(resp.result.unwrap()["serverInfo"]["name"], "mock");

    // A later method the upstream does not implement: `404` + `-32601`. That is
    // its answer, and it has to survive the hop.
    c.send(Message::request(Id::Num(2), "prompts/list", None))
        .await
        .expect("a 404 carrying JSON-RPC is an answer, not a send failure");
    let resp = recv_msg(&mut c).await;
    assert!(resp.is_response(), "got: {resp:?}");
    assert_eq!(
        resp.error.as_ref().and_then(|e| e["code"].as_i64()),
        Some(-32601),
        "the upstream's own error must survive the hop: {resp:?}"
    );
}

/// The same, on the *opening* request. An error only a modern server produces
/// settles the transport question — it is a Streamable-HTTP endpoint that did
/// not like this request — so the client is left able to retry with a version
/// the upstream named, rather than holding a failed transport.
#[tokio::test]
async fn a_probe_refused_with_a_modern_error_resolves_rather_than_failing() {
    let base = spawn_app().await;
    let mut c = HttpClient::streamable(format!("{base}/modern-refuses")).unwrap();

    c.send(init())
        .await
        .expect("a modern refusal is an answer, not a dead transport");
    let resp = recv_msg(&mut c).await;

    assert_eq!(
        resp.error.as_ref().and_then(|e| e["code"].as_i64()),
        Some(-32022)
    );
    assert_eq!(
        resp.error.as_ref().unwrap()["data"]["supported"],
        serde_json::json!(["2026-07-28"]),
        "the versions it does serve are the useful half: {resp:?}"
    );
}

/// A later `initialize` settles the revision afresh, and one that settles none
/// clears the old one rather than repeating it to a session that never agreed
/// to it. MCPdef itself opens once; this is `HttpClient` keeping its own state
/// right for any caller that initializes again, as the spec has a client do
/// when its session expires.
#[tokio::test]
async fn a_later_initialize_that_settles_no_revision_clears_the_old_one() {
    // Records each POST's method and `MCP-Protocol-Version`. The first
    // `initialize` settles on 2025-06-18; the second names no revision at all.
    type Sent = Vec<(String, Option<String>)>;
    let seen: Arc<Mutex<Sent>> = Arc::default();
    let inits = Arc::new(AtomicU64::new(0));
    let app = Router::new().route(
        "/mcp",
        post({
            let (seen, inits) = (Arc::clone(&seen), Arc::clone(&inits));
            move |headers: HeaderMap, body: String| {
                let (seen, inits) = (Arc::clone(&seen), Arc::clone(&inits));
                async move {
                    let msg = Message::from_json_line(body.trim()).unwrap();
                    let method = msg.method().unwrap_or_default().to_string();
                    let version = headers
                        .get("mcp-protocol-version")
                        .and_then(|v| v.to_str().ok())
                        .map(str::to_string);
                    seen.lock().unwrap().push((method.clone(), version));
                    let result = if method == "initialize" {
                        if inits.fetch_add(1, Ordering::SeqCst) == 0 {
                            serde_json::json!({ "protocolVersion": "2025-06-18" })
                        } else {
                            serde_json::json!({ "capabilities": {} })
                        }
                    } else {
                        serde_json::json!({})
                    };
                    (
                        [(header::CONTENT_TYPE, "application/json")],
                        Message::result(msg.id.clone().unwrap(), result).to_json_line(),
                    )
                        .into_response()
                }
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let mut c = HttpClient::streamable(format!("http://{addr}/mcp")).unwrap();
    for (id, method) in [
        (1, "initialize"),
        (2, "ping"),
        (3, "initialize"),
        (4, "ping"),
    ] {
        c.send(Message::request(Id::Num(id), method, None))
            .await
            .unwrap();
        recv_msg(&mut c).await;
    }

    let seen = seen.lock().unwrap();
    let sent: Vec<_> = seen
        .iter()
        .map(|(method, version)| (method.as_str(), version.as_deref()))
        .collect();
    assert_eq!(
        sent,
        [
            ("initialize", None),
            ("ping", Some("2025-06-18")),
            ("initialize", None),
            ("ping", None),
        ],
        "the second session settled no revision, so none is sent for it"
    );
}
