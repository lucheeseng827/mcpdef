// SPDX-License-Identifier: Apache-2.0
//! `mcpdef_conform::run` against Streamable HTTP servers, each made to behave
//! one way: the session it gives, what it requires of it and what a `DELETE`
//! does to it, the revisions it speaks, and the tools it lists, a page at a
//! time. Each server records the method of every request it is sent, so that
//! what conform sent can be told.

use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::Router;
use mcpdef_conform::{
    run, run_with, Check, Connection, Dial, Options, Plain, Report, Seen, Status, Target, CHECKS,
    UNKNOWN_METHOD,
};
use mcpdef_core::wire::{self, SPEC_2026_07_28};
use mcpdef_core::{Id, Message};
use mcpdef_transport::Binding;
use serde_json::{json, Value};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Clone, Copy, PartialEq)]
enum Session {
    /// Given, and a request without it is refused with a bare `400`.
    Required,
    /// Given, and a request without it is refused with a `400` carrying a
    /// JSON-RPC error whose id is null, as the TypeScript SDK refuses one.
    RequiredSaying,
    /// Given, and a request without it is refused with a `400` carrying a
    /// JSON-RPC error whose id is `server-error`, as the Python SDK's 1.x
    /// servers refuse one.
    RequiredNaming,
    /// Given, and a request without it served.
    Optional,
    /// Never given.
    None,
}

/// What it does with a `DELETE` under a session it gave.
#[derive(Clone, Copy, PartialEq)]
enum Ending {
    /// Refuses it with a `405`: it lets no client end a session.
    Refused,
    /// Ends the session, with a `200`.
    Ends,
    /// Takes it with a `200`, and serves the session all the same.
    Ignored,
}

#[derive(Clone)]
struct Mock {
    session: Session,
    ending: Ending,
    /// What it refuses a request under a session it does not have with.
    unknown: StatusCode,
    /// What it speaks by `initialize`, oldest first: none, and it refuses
    /// `initialize` as a 2026-07-28 server does.
    revisions: Vec<&'static str>,
    /// Whether it speaks 2026-07-28.
    modern: bool,
    /// What its `server/discover` lists.
    supported: Vec<&'static str>,
    /// What it answers an `initialize` naming a revision it does not speak:
    /// its newest, unless this says otherwise.
    fallback: Option<&'static str>,
    /// Each page of `tools/list`.
    pages: Vec<Vec<Value>>,
    /// Whether its second page names itself as the next.
    loops: bool,
    /// The page of `tools/list` it answers with an error, if any.
    fails_at: Option<usize>,
    /// The method of each request it was sent, and `DELETE` for each
    /// `DELETE`; the sessions it gave, each a `DELETE` named, and each it
    /// ended.
    heard: Arc<Mutex<Vec<String>>>,
    given: Arc<Mutex<Vec<String>>>,
    deleted: Arc<Mutex<Vec<String>>>,
    ended: Arc<Mutex<Vec<String>>>,
}

impl Mock {
    fn new(session: Session, revisions: &[&'static str], modern: bool) -> Mock {
        Mock {
            session,
            ending: Ending::Refused,
            unknown: StatusCode::NOT_FOUND,
            revisions: revisions.to_vec(),
            modern,
            supported: vec![SPEC_2026_07_28],
            fallback: None,
            pages: vec![vec![tool("echo")]],
            loops: false,
            fails_at: None,
            heard: Arc::default(),
            given: Arc::default(),
            deleted: Arc::default(),
            ended: Arc::default(),
        }
    }

    fn heard(&self) -> Vec<String> {
        self.heard.lock().unwrap().clone()
    }

    async fn serve(self) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let deleting = self.clone();
        let app = Router::new().route(
            "/mcp",
            post(move |headers: HeaderMap, body: String| {
                let mock = self.clone();
                async move { mock.answer(&headers, &body) }
            })
            .delete(move |headers: HeaderMap| {
                let mock = deleting.clone();
                async move { mock.delete(&headers) }
            }),
        );
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}/mcp")
    }

    /// Whether `sent` is a session it gave, and has not ended.
    fn live(&self, sent: &str) -> bool {
        self.given.lock().unwrap().iter().any(|g| g == sent)
            && !self.ended.lock().unwrap().iter().any(|e| e == sent)
    }

    fn delete(&self, headers: &HeaderMap) -> Response {
        self.heard.lock().unwrap().push("DELETE".to_string());
        let Some(sent) = headers.get("mcp-session-id").and_then(|v| v.to_str().ok()) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        self.deleted.lock().unwrap().push(sent.to_string());
        match self.ending {
            Ending::Refused => StatusCode::METHOD_NOT_ALLOWED.into_response(),
            Ending::Ends => {
                self.ended.lock().unwrap().push(sent.to_string());
                StatusCode::OK.into_response()
            }
            Ending::Ignored => StatusCode::OK.into_response(),
        }
    }

    fn answer(&self, headers: &HeaderMap, body: &str) -> Response {
        let Ok(msg) = Message::from_json_line(body.trim()) else {
            return StatusCode::BAD_REQUEST.into_response();
        };
        let Some(method) = msg.method().map(str::to_string) else {
            return StatusCode::ACCEPTED.into_response();
        };
        self.heard.lock().unwrap().push(method.clone());
        let Some(id) = msg.id.clone() else {
            return StatusCode::ACCEPTED.into_response();
        };
        if msg.jsonrpc != "2.0"
            || !matches!(
                msg.params,
                None | Some(Value::Object(_)) | Some(Value::Array(_))
            )
        {
            return json_rpc(
                StatusCode::BAD_REQUEST,
                Message::error(id, -32600, "invalid request"),
            );
        }
        let modern_request = wire::protocol_version(&msg) == Some(SPEC_2026_07_28);
        if modern_request && self.modern {
            return match method.as_str() {
                "server/discover" => ok(Message::result(
                    id,
                    json!({
                        "supportedVersions": self.supported,
                        "capabilities": { "tools": {} },
                        "serverInfo": { "name": "mock", "version": "7" }
                    }),
                )),
                "tools/list" => ok(self.page(id, &msg)),
                "ping" => ok(Message::result(id, json!({}))),
                _ => json_rpc(
                    StatusCode::NOT_FOUND,
                    Message::error(id, -32601, "no such method"),
                ),
            };
        }
        if method == "initialize" {
            let Some(newest) = self.revisions.last() else {
                return json_rpc(
                    StatusCode::NOT_FOUND,
                    Message::error(id, -32601, "initialize was removed in 2026-07-28"),
                );
            };
            let asked = msg
                .params
                .as_ref()
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            let answered = self
                .revisions
                .iter()
                .find(|r| **r == asked)
                .or(self.fallback.as_ref())
                .unwrap_or(newest);
            let mut response = ok(Message::result(
                id,
                json!({
                    "protocolVersion": answered,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "mock", "version": "7" }
                }),
            ));
            if self.session != Session::None {
                let mut given = self.given.lock().unwrap();
                let session = format!("session-{}", given.len());
                response
                    .headers_mut()
                    .insert("mcp-session-id", HeaderValue::from_str(&session).unwrap());
                given.push(session);
            }
            return response;
        }
        let sent = headers.get("mcp-session-id").and_then(|v| v.to_str().ok());
        match (self.session, sent) {
            (Session::None, _) => {}
            (_, Some(sent)) if !self.live(sent) => return self.unknown.into_response(),
            (Session::Required, None) => return StatusCode::BAD_REQUEST.into_response(),
            (Session::RequiredSaying, None) => {
                return (
                    StatusCode::BAD_REQUEST,
                    [(axum::http::header::CONTENT_TYPE, "application/json")],
                    r#"{"jsonrpc":"2.0","error":{"code":-32000,"message":"Bad Request: No valid session ID provided"},"id":null}"#,
                )
                    .into_response();
            }
            (Session::RequiredNaming, None) => {
                return json_rpc(
                    StatusCode::BAD_REQUEST,
                    Message::error(
                        Id::Str("server-error".into()),
                        -32600,
                        "Bad Request: Missing session ID",
                    ),
                );
            }
            _ => {}
        }
        match method.as_str() {
            "tools/list" => ok(self.page(id, &msg)),
            "ping" => ok(Message::result(id, json!({}))),
            _ => ok(Message::error(id, -32601, "method not found")),
        }
    }

    /// The page `msg`'s cursor names, the first when it names none.
    fn page(&self, id: Id, msg: &Message) -> Message {
        let at = msg
            .params
            .as_ref()
            .and_then(|p| p.get("cursor"))
            .and_then(Value::as_str)
            .and_then(|c| c.strip_prefix("page-"))
            .and_then(|n| n.parse::<usize>().ok())
            .unwrap_or(0);
        if self.fails_at == Some(at) {
            return Message::error(id, -32603, "the tools could not be listed");
        }
        let mut result = json!({ "tools": self.pages[at] });
        if at + 1 < self.pages.len() {
            result["nextCursor"] = json!(format!("page-{}", at + 1));
        }
        if self.loops && at == 1 {
            result["nextCursor"] = json!("page-1");
        }
        Message::result(id, result)
    }
}

fn tool(name: &str) -> Value {
    json!({
        "name": name,
        "description": "Says it back.",
        "inputSchema": { "type": "object", "properties": { "text": { "type": "string" } } },
        "annotations": { "readOnlyHint": true }
    })
}

fn ok(message: Message) -> Response {
    json_rpc(StatusCode::OK, message)
}

fn json_rpc(status: StatusCode, message: Message) -> Response {
    (
        status,
        [(axum::http::header::CONTENT_TYPE, "application/json")],
        message.to_json_line(),
    )
        .into_response()
}

fn options() -> Options {
    Options {
        timeout: Duration::from_secs(5),
        ..Options::default()
    }
}

async fn conform(url: String) -> Report {
    let report = run(&Target::Http { url }, &options()).await;
    let ids: Vec<&str> = report.checks.iter().map(|c| c.id.as_str()).collect();
    assert_eq!(ids, CHECKS, "every check, in order");
    report
}

fn check<'r>(report: &'r Report, id: &str) -> &'r Check {
    report
        .checks
        .iter()
        .find(|c| c.id == id)
        .unwrap_or_else(|| panic!("no check {id} in {:#?}", report.checks))
}

fn status(report: &Report, id: &str) -> Status {
    check(report, id).status
}

#[tokio::test]
async fn a_server_that_requires_the_session_it_gives_is_seen_to() {
    let mock = Mock::new(Session::Required, &["2025-06-18", "2025-11-25"], false);
    let report = conform(mock.clone().serve().await).await;

    assert!(report.reached());
    assert_eq!(report.format, 1);
    assert!(!report.calls_tools);
    let spoken: Vec<&str> = report
        .revisions
        .iter()
        .filter(|r| r.spoken)
        .map(|r| r.revision.as_str())
        .collect();
    assert_eq!(spoken, ["2025-06-18", "2025-11-25"]);
    assert_eq!(status(&report, "revision.2024-11-05"), Status::Info);
    assert_eq!(
        check(&report, "revision.2024-11-05").detail,
        "asked for 2024-11-05 with `initialize`, it answered with 2025-11-25"
    );
    assert_eq!(status(&report, "revision.2025-11-25"), Status::Pass);
    // `server/discover` outside a session is refused, as a 2025-11-25 server
    // refuses any request outside one: read as its answer, on the binding
    // the first answer settled.
    assert_eq!(status(&report, "revision.2026-07-28"), Status::Info);
    assert_eq!(
        report.revisions[4].seen,
        Seen::Refused { status: 400 },
        "{:?}",
        report.revisions[4]
    );
    assert_eq!(status(&report, "revision.unknown"), Status::Pass);
    assert_eq!(
        report.server,
        Some(json!({ "name": "mock", "version": "7" }))
    );

    let handshake = &report.handshake;
    assert!(handshake.initialize && !handshake.meta);
    assert_eq!(handshake.binding, Some("streamable"));
    assert_eq!(handshake.session, Some("required"));
    assert_eq!(
        handshake.without_session,
        Some(Seen::Refused { status: 400 })
    );
    assert_eq!(
        handshake.unknown_session,
        Some(Seen::Refused { status: 404 })
    );
    assert_eq!(status(&report, "session.unknown"), Status::Pass);
    // It lets no client end a session.
    assert_eq!(handshake.end_session, Some(Seen::Refused { status: 405 }));
    assert_eq!(handshake.ended_session, None);
    assert_eq!(status(&report, "session.end"), Status::Info);

    assert_eq!(report.tools.listed_under.as_deref(), Some("2025-11-25"));
    assert_eq!(report.tools.tools.len(), 1);
    assert_eq!(status(&report, "tools.list"), Status::Pass);
    assert_eq!(status(&report, "errors.unknown-method"), Status::Pass);
    assert_eq!(status(&report, "errors.malformed"), Status::Pass);
    assert_eq!(status(&report, "errors.still-serving"), Status::Pass);
    assert!(
        report.checks.iter().all(|c| c.status != Status::Fail),
        "{:#?}",
        report.checks
    );

    let shown = report.to_string();
    for line in [
        "server     mock 7",
        "handshake  initialize: yes, meta: no, binding: streamable, session: required",
        "tools      1 tool, under 2025-11-25: `echo`",
    ] {
        assert!(shown.lines().any(|l| l == line), "{line:?} in {shown}");
    }
}

/// A server that refuses a request outside a session under an id of its own,
/// as the Python SDK's 1.x servers do, is heard as it answers: not as silent,
/// which would fail its 2026-07-28 row and leave its session unclear.
#[tokio::test]
async fn a_refusal_under_the_servers_own_id_is_its_answer() {
    let mock = Mock::new(Session::RequiredNaming, &["2025-11-25"], false);
    let report = conform(mock.serve().await).await;
    let refused = Seen::Error {
        code: Some(-32600),
        message: "Bad Request: Missing session ID".to_string(),
    };
    assert_eq!(report.revisions[4].seen, refused);
    assert_eq!(status(&report, "revision.2026-07-28"), Status::Info);
    assert_eq!(report.handshake.without_session, Some(refused));
    assert_eq!(report.handshake.session, Some("required"));
}

/// Each session a server gives is ended once conform is done with it, each
/// with a `DELETE` of its own. The one the session probe ends is asked under
/// after: a server that ended it refuses it with a `404`.
#[tokio::test]
async fn each_session_given_is_ended_and_one_ended_is_refused_after() {
    let mut mock = Mock::new(Session::Required, &["2025-06-18", "2025-11-25"], false);
    mock.ending = Ending::Ends;
    let report = conform(mock.clone().serve().await).await;
    assert_eq!(
        report.handshake.end_session,
        Some(Seen::Accepted { status: 200 })
    );
    assert_eq!(
        report.handshake.ended_session,
        Some(Seen::Refused { status: 404 })
    );
    assert_eq!(status(&report, "session.end"), Status::Pass);
    let mut given = mock.given.lock().unwrap().clone();
    let mut deleted = mock.deleted.lock().unwrap().clone();
    given.sort();
    deleted.sort();
    assert_eq!(given.len(), 8, "{given:?}");
    assert_eq!(deleted, given, "each session it gave, ended once");
}

/// A `DELETE` it takes and a session it serves after is a session that did
/// not end. One it refuses an ended session with a `400` for has ended it,
/// and says so short of a `404`.
#[tokio::test]
async fn what_comes_after_a_delete_is_read_as_the_session_ending_or_not() {
    let mut mock = Mock::new(Session::Required, &["2025-11-25"], false);
    mock.ending = Ending::Ignored;
    let report = conform(mock.serve().await).await;
    assert_eq!(report.handshake.ended_session, Some(Seen::Result));
    let ignored = check(&report, "session.end");
    assert_eq!(ignored.status, Status::Fail);
    assert!(
        ignored.detail.ends_with("the session did not end"),
        "{ignored:?}"
    );

    let mut mock = Mock::new(Session::Required, &["2025-11-25"], false);
    mock.ending = Ending::Ends;
    mock.unknown = StatusCode::BAD_REQUEST;
    let report = conform(mock.serve().await).await;
    assert_eq!(
        report.handshake.ended_session,
        Some(Seen::Refused { status: 400 })
    );
    assert_eq!(status(&report, "session.end"), Status::Warn);
    assert_eq!(status(&report, "session.unknown"), Status::Warn);
}

/// A dial that opens as [`Plain`] does, and records the binding each
/// connection was asked for.
struct Recording<'t> {
    plain: Plain<'t>,
    asked: Mutex<Vec<Option<Binding>>>,
}

impl Dial for Recording<'_> {
    async fn dial(&self, binding: Option<Binding>) -> Result<Connection, String> {
        self.asked.lock().unwrap().push(binding);
        self.plain.dial(binding).await
    }
}

/// A dial that never opens a connection.
struct Hanging;

impl Dial for Hanging {
    async fn dial(&self, _: Option<Binding>) -> Result<Connection, String> {
        std::future::pending().await
    }
}

/// A connection not opened within the timeout fails the probe it was for, as
/// an answer that does not come is silence: the run ends all the same.
#[tokio::test]
async fn a_connection_not_opened_within_the_timeout_fails_its_probe() {
    let target = Target::Http {
        url: "http://127.0.0.1:9/mcp".to_string(),
    };
    let options = Options {
        timeout: Duration::from_millis(100),
        ..Options::default()
    };
    let report = tokio::time::timeout(
        Duration::from_secs(10),
        run_with(&target, &Hanging, &options),
    )
    .await
    .expect("the run ends");
    assert!(!report.reached());
    assert_eq!(
        report.revisions[3].seen,
        Seen::Failed {
            reason: "it was not opened within the timeout".to_string()
        }
    );
}

/// Each connection is opened by the dial `run_with` is given: the first by
/// the binding it is given, or none, and each after by the binding the
/// first settled on, or by the one given when nothing answered the first.
#[tokio::test]
async fn each_connection_is_dialed_by_the_binding_the_first_settled() {
    let target = Target::Http {
        url: Mock::new(Session::None, &["2025-11-25"], false)
            .serve()
            .await,
    };
    let dial = Recording {
        plain: Plain(&target),
        asked: Mutex::default(),
    };
    let named = Options {
        name: Some("files".to_string()),
        ..options()
    };
    let report = run_with(&target, &dial, &named).await;
    assert!(report.reached());
    assert_eq!(report.name.as_deref(), Some("files"));
    assert_eq!(serde_json::to_value(&report).unwrap()["name"], "files");
    let asked = dial.asked.lock().unwrap().clone();
    // Five `initialize`s, a `server/discover`, the session probe, the
    // listing and the errors.
    assert_eq!(asked.len(), 9, "{asked:?}");
    assert_eq!(asked[0], None);
    assert!(
        asked[1..].iter().all(|b| *b == Some(Binding::Streamable)),
        "{asked:?}"
    );

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let dead = Target::Http {
        url: format!("http://{}/mcp", listener.local_addr().unwrap()),
    };
    drop(listener);
    let dial = Recording {
        plain: Plain(&dead),
        asked: Mutex::default(),
    };
    let sse = Options {
        binding: Some(Binding::Sse),
        ..options()
    };
    let report = run_with(&dead, &dial, &sse).await;
    assert!(!report.reached());
    assert_eq!(report.name, None);
    assert!(serde_json::to_value(&report).unwrap().get("name").is_none());
    let asked = dial.asked.lock().unwrap().clone();
    assert_eq!(asked.len(), 6, "{asked:?}");
    assert!(asked.iter().all(|b| *b == Some(Binding::Sse)), "{asked:?}");
}

#[tokio::test]
async fn a_session_served_without_or_never_given_is_seen_so() {
    let optional = conform(
        Mock::new(Session::Optional, &["2025-11-25"], false)
            .serve()
            .await,
    )
    .await;
    assert_eq!(optional.handshake.session, Some("optional"));
    assert_eq!(optional.handshake.without_session, Some(Seen::Result));
    assert_eq!(status(&optional, "session.unknown"), Status::Pass);

    let saying = conform(
        Mock::new(Session::RequiredSaying, &["2025-11-25"], false)
            .serve()
            .await,
    )
    .await;
    assert_eq!(saying.handshake.session, Some("required"));
    let refused = Seen::Error {
        code: Some(-32000),
        message: "Bad Request: No valid session ID provided".to_string(),
    };
    assert_eq!(saying.handshake.without_session, Some(refused.clone()));
    assert_eq!(saying.revisions[4].seen, refused);
    assert_eq!(status(&saying, "revision.2026-07-28"), Status::Info);

    let never = Mock::new(Session::None, &["2025-11-25"], false);
    let none = conform(never.clone().serve().await).await;
    assert_eq!(none.handshake.session, Some("none"));
    assert_eq!(none.handshake.unknown_session, None);
    assert_eq!(none.handshake.end_session, None);
    assert_eq!(status(&none, "session.unknown"), Status::Skip);
    let unended = check(&none, "session.end");
    assert_eq!(unended.status, Status::Skip);
    assert_eq!(unended.detail, "it gives no session");
    // With no session, there is none to end.
    assert!(!never.heard().iter().any(|m| m == "DELETE"));
}

#[tokio::test]
async fn a_2026_07_28_server_is_found_by_server_discover_and_listed_under_it() {
    let mock = Mock::new(Session::None, &[], true);
    let report = conform(mock.serve().await).await;

    assert!(!report.handshake.initialize && report.handshake.meta);
    assert_eq!(status(&report, "revision.2026-07-28"), Status::Pass);
    let refused = check(&report, "revision.2025-11-25");
    assert_eq!(refused.status, Status::Info);
    assert!(
        refused.detail.ends_with("as only a 2026-07-28 server does"),
        "{refused:?}"
    );
    assert_eq!(status(&report, "revision.unknown"), Status::Skip);
    assert_eq!(report.handshake.session, None);
    assert_eq!(status(&report, "session.unknown"), Status::Skip);
    assert_eq!(status(&report, "session.end"), Status::Skip);
    assert_eq!(report.tools.listed_under.as_deref(), Some(SPEC_2026_07_28));
    assert_eq!(status(&report, "tools.list"), Status::Pass);
    assert_eq!(status(&report, "errors.unknown-method"), Status::Pass);
    assert_eq!(status(&report, "errors.still-serving"), Status::Pass);
    assert_eq!(
        report.server,
        Some(json!({ "name": "mock", "version": "7" }))
    );
}

/// A `server/discover` whose list leaves 2026-07-28 out is no sign it
/// speaks it, and a revision no server speaks answered with one it does not
/// take is short of what negotiation asks.
#[tokio::test]
async fn what_a_server_lists_and_falls_back_to_is_read_as_it_says() {
    let mut mock = Mock::new(Session::None, &["2025-11-25"], true);
    mock.supported = vec!["2027-01-01"];
    mock.fallback = Some("2024-10-07");
    let report = conform(mock.serve().await).await;
    assert!(!report.handshake.meta);
    assert_eq!(status(&report, "revision.2026-07-28"), Status::Info);
    assert_eq!(report.revisions[4].supported, ["2027-01-01"]);
    assert_eq!(status(&report, "revision.unknown"), Status::Warn);
    assert_eq!(
        check(&report, "revision.2024-11-05").detail,
        "asked for 2024-11-05 with `initialize`, it answered with 2024-10-07"
    );
    assert_eq!(report.tools.listed_under.as_deref(), Some("2025-11-25"));
}

#[tokio::test]
async fn a_server_of_both_eras_is_listed_under_the_newer() {
    let report = conform(
        Mock::new(Session::Required, &["2025-11-25"], true)
            .serve()
            .await,
    )
    .await;
    assert!(report.handshake.initialize && report.handshake.meta);
    assert_eq!(report.handshake.session, Some("required"));
    assert_eq!(report.tools.listed_under.as_deref(), Some(SPEC_2026_07_28));
}

#[tokio::test]
async fn each_tool_is_examined_on_every_page() {
    let mut mock = Mock::new(Session::None, &["2025-11-25"], false);
    let mut nameless_schema = tool("bad_schema");
    nameless_schema["inputSchema"] =
        json!({ "type": "object", "properties": { "n": { "type": "int" } } });
    let mut undescribed = tool("quiet");
    undescribed.as_object_mut().unwrap().remove("description");
    let mut claimed = tool("claims");
    claimed["annotations"] = json!({ "destructiveHint": "maybe" });
    mock.pages = vec![
        vec![tool("echo"), tool("has space"), undescribed],
        vec![nameless_schema, tool("echo"), claimed],
    ];
    let report = conform(mock.serve().await).await;

    assert_eq!(report.tools.pages, 2);
    assert_eq!(report.tools.tools.len(), 6);
    assert_eq!(report.tools.shared_names, ["echo"]);
    assert_eq!(status(&report, "tools.list"), Status::Pass);
    assert_eq!(status(&report, "tools.unique"), Status::Fail);
    assert_eq!(status(&report, "tools.names"), Status::Warn);
    assert!(check(&report, "tools.names").detail.contains("`has space`"));
    assert_eq!(status(&report, "tools.descriptions"), Status::Warn);
    assert!(check(&report, "tools.descriptions")
        .detail
        .contains("`quiet`"));
    assert_eq!(status(&report, "tools.schemas"), Status::Fail);
    assert_eq!(
        check(&report, "tools.schemas").detail,
        "1 schema with problems: bad_schema: inputSchema.properties.n.type: \"int\" is not a \
         JSON Schema type"
    );
    assert_eq!(status(&report, "tools.annotations"), Status::Warn);
    let echo = &report.tools.tools[0];
    assert_eq!(echo.digest, mcpdef_pin::tool_hash(&tool("echo")));
    assert_eq!(echo.claims.read_only, Some(true));
}

/// A cursor given twice ends the listing, rather than asking for the same
/// page again and again.
#[tokio::test]
async fn a_listing_whose_cursor_comes_back_stops_there() {
    let mut mock = Mock::new(Session::None, &["2025-11-25"], false);
    mock.pages = vec![vec![tool("a")], vec![tool("b")]];
    mock.loops = true;
    let report = conform(mock.serve().await).await;
    assert_eq!(report.tools.pages, 2);
    assert_eq!(report.tools.tools.len(), 2);
    assert_eq!(status(&report, "tools.list"), Status::Warn);
    assert!(
        check(&report, "tools.list")
            .detail
            .contains("was given before"),
        "{:?}",
        check(&report, "tools.list")
    );
}

/// A listing that does not come leaves no tool to check: the checks of
/// its tools are skipped, rather than passed on none. One that comes in part
/// is checked on what came, and says so.
#[tokio::test]
async fn a_listing_that_fails_leaves_its_tools_unchecked() {
    let mut mock = Mock::new(Session::None, &["2025-11-25"], false);
    mock.fails_at = Some(0);
    let report = conform(mock.serve().await).await;
    assert_eq!(status(&report, "tools.list"), Status::Fail);
    assert_eq!(report.tools.pages, 0);
    for id in [
        "tools.unique",
        "tools.names",
        "tools.descriptions",
        "tools.schemas",
        "tools.annotations",
    ] {
        let skipped = check(&report, id);
        assert_eq!(skipped.status, Status::Skip, "{skipped:?}");
        assert!(skipped.detail.contains("no tools to check"), "{skipped:?}");
    }

    let mut mock = Mock::new(Session::None, &["2025-11-25"], false);
    mock.pages = vec![vec![tool("a")], vec![tool("b")]];
    mock.fails_at = Some(1);
    let report = conform(mock.serve().await).await;
    assert_eq!(status(&report, "tools.list"), Status::Fail);
    assert_eq!(report.tools.pages, 1);
    let unique = check(&report, "tools.unique");
    assert_eq!(unique.status, Status::Pass);
    assert!(
        unique
            .detail
            .ends_with("(of the 1 tool on the 1 page that came)"),
        "{unique:?}"
    );
}

/// What `mcpdef conform` promises: whatever a server lists, conform sends no
/// `tools/call`. What it does send, it sends to find out what this report
/// says.
#[tokio::test]
async fn no_probe_sends_a_tools_call() {
    for mock in [
        Mock::new(Session::Required, &["2024-11-05", "2025-11-25"], false),
        Mock::new(Session::None, &[], true),
        Mock::new(Session::Optional, &["2025-11-25"], true),
    ] {
        let report = conform(mock.clone().serve().await).await;
        assert!(report.reached());
        let heard = mock.heard();
        assert!(!heard.iter().any(|m| m == "tools/call"), "{heard:?}");
        for asked in ["tools/list", "server/discover", UNKNOWN_METHOD] {
            assert!(heard.iter().any(|m| m == asked), "{asked} in {heard:?}");
        }
    }
}

#[tokio::test]
async fn a_server_that_cannot_be_reached_is_said_to_be_so() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    drop(listener);
    let report = conform(url).await;
    assert!(!report.reached());
    assert!(matches!(report.revisions[0].seen, Seen::Failed { .. }));
    assert_eq!(status(&report, "revision.2025-11-25"), Status::Fail);
    assert_eq!(status(&report, "tools.list"), Status::Skip);
    assert_eq!(status(&report, "errors.unknown-method"), Status::Skip);
}
