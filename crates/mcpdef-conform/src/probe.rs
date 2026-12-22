// SPDX-License-Identifier: Apache-2.0
//! One connection to the server, and every message conform sends on it.

use crate::dial::{Connection, Dial};
use mcpdef_core::wire::{self, SPEC_2026_07_28};
use mcpdef_core::{method, Id, Message};
use mcpdef_transport::{Answering, Binding, HttpClient, StdioChild, Transport, TransportError};
use serde::Serialize;
use serde_json::Value;
use std::time::Duration;

/// The `jsonrpc` of the malformed request: JSON-RPC 2.0 has `"2.0"`, and
/// nothing else.
pub(crate) const MALFORMED_VERSION: &str = "1.0";

/// Why a `tools/call` is not sent: conform sends none.
pub(crate) const NEVER_CALLS: &str = "conform calls no tool: it sends no `tools/call`";

/// What the server did with one request.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(tag = "as", rename_all = "snake_case")]
pub enum Seen {
    /// It answered with a result.
    Result,
    /// It answered with a JSON-RPC error.
    Error {
        /// The error's code, or `None` when it gave none.
        code: Option<i64>,
        message: String,
    },
    /// Over HTTP, it refused the request with this status, and no JSON-RPC
    /// answer.
    Refused { status: u16 },
    /// Over HTTP, it took the request with this status, and no JSON-RPC
    /// answer: as a server takes the `DELETE` that ends a session.
    Accepted { status: u16 },
    /// It answered nothing within the timeout.
    Silence,
    /// The connection could not be made, or ended, or failed: why.
    Failed { reason: String },
}

/// What it did, in words that follow "it": "it answered with a result".
impl std::fmt::Display for Seen {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Seen::Result => write!(f, "answered with a result"),
            Seen::Error {
                code: Some(code),
                message,
            } => write!(f, "answered with error {code}: {message}"),
            Seen::Error {
                code: None,
                message,
            } => write!(f, "answered with an error with no code: {message}"),
            Seen::Refused { status } => write!(f, "refused it with HTTP {status}"),
            Seen::Accepted { status } => write!(f, "took it with HTTP {status}"),
            Seen::Silence => write!(f, "answered nothing within the timeout"),
            Seen::Failed { reason } => write!(f, "could not be asked: {reason}"),
        }
    }
}

impl Seen {
    /// The JSON-RPC error code it answered with, if it answered with one.
    pub fn code(&self) -> Option<i64> {
        match self {
            Seen::Error { code, .. } => *code,
            _ => None,
        }
    }
}

/// How the requests on a connection are sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Era {
    /// As they are: an `initialize`, and what follows it.
    Legacy,
    /// Each request with the `_meta` 2026-07-28 has a request carry.
    Modern,
}

/// The connection itself.
pub(crate) enum Link {
    Stdio(StdioChild),
    Http(HttpClient),
    #[cfg(test)]
    Duplex(mcpdef_transport::Duplex),
}

impl Link {
    fn transport(&mut self) -> &mut dyn Transport {
        match self {
            Link::Stdio(child) => child,
            Link::Http(client) => client,
            #[cfg(test)]
            Link::Duplex(duplex) => duplex,
        }
    }
}

/// A request's answer: what it was, and the reply, when there was one.
pub(crate) struct Asked {
    pub seen: Seen,
    pub reply: Option<Message>,
}

impl Asked {
    /// The reply's result, when it was one.
    pub(crate) fn result(&self) -> Option<&Value> {
        self.reply.as_ref().and_then(|reply| reply.result.as_ref())
    }
}

/// A connection, and the requests conform sends on it.
pub(crate) struct Probe {
    link: Link,
    era: Era,
    timeout: Duration,
    sent: u64,
}

impl Probe {
    /// A new connection, as `dial` opens it, whose requests go as `era` has
    /// them. Over HTTP, by `binding` once it is known, and otherwise by the
    /// one its first request settles on. Opening it is waited for as an
    /// answer is.
    pub(crate) async fn connect(
        dial: &impl Dial,
        era: Era,
        timeout: Duration,
        binding: Option<Binding>,
    ) -> Result<Probe, Seen> {
        let link = match tokio::time::timeout(timeout, dial.dial(binding)).await {
            Ok(Ok(Connection::Stdio(child))) => Link::Stdio(child),
            Ok(Ok(Connection::Http(client))) => Link::Http(client),
            Ok(Err(reason)) => return Err(Seen::Failed { reason }),
            Err(_) => {
                return Err(Seen::Failed {
                    reason: "it was not opened within the timeout".to_string(),
                })
            }
        };
        Ok(Probe::over(link, era, timeout))
    }

    pub(crate) fn over(link: Link, era: Era, timeout: Duration) -> Probe {
        Probe {
            link,
            era,
            timeout,
            sent: 0,
        }
    }

    /// The connection, when it is one over HTTP.
    pub(crate) fn http(&self) -> Option<&HttpClient> {
        match &self.link {
            Link::Http(client) => Some(client),
            _ => None,
        }
    }

    /// The binding an HTTP connection settled on.
    pub(crate) fn binding(&self) -> Option<Binding> {
        self.http().and_then(HttpClient::binding)
    }

    /// Over Streamable HTTP, send each request after this under `session`,
    /// or under none, in place of the session the server gave.
    pub(crate) fn set_session(&self, session: Option<&str>) {
        if let Some(http) = self.http() {
            http.set_session_id(session.map(str::to_string));
        }
    }

    /// Over Streamable HTTP, end the session the connection is under with a
    /// `DELETE`, as a client that no longer needs one is to end it: what the
    /// server did with it, waited for as an answer is. `None`, with nothing
    /// sent, when there is no session to end.
    pub(crate) async fn end_session(&self) -> Option<Seen> {
        let http = self.http()?;
        Some(
            match tokio::time::timeout(self.timeout, http.end_session()).await {
                Ok(Ok(None)) => return None,
                Ok(Ok(Some(status))) if (200..300).contains(&status) => Seen::Accepted { status },
                Ok(Ok(Some(status))) => Seen::Refused { status },
                Ok(Err(e)) => failed(&e),
                Err(_) => Seen::Silence,
            },
        )
    }

    /// Ask `method`, with `params`, as the connection's era has a request go.
    pub(crate) async fn ask(&mut self, method: &str, params: Option<Value>) -> Asked {
        let mut request = Message::request(self.next_id(), method, params);
        if self.era == Era::Modern {
            wire::stamp_request(&mut request, SPEC_2026_07_28, &crate::client_info());
        }
        self.exchange(request).await
    }

    /// Ask `method` in a request that is not JSON-RPC 2.0: its `jsonrpc` is
    /// [`MALFORMED_VERSION`]. All else is as the era has a request go, its
    /// `_meta` with it, so that a refusal is of the version, and of nothing
    /// else.
    pub(crate) async fn ask_malformed(&mut self, method: &str) -> Asked {
        let mut request = Message::request(self.next_id(), method, None);
        if self.era == Era::Modern {
            wire::stamp_request(&mut request, SPEC_2026_07_28, &crate::client_info());
        }
        request.jsonrpc = MALFORMED_VERSION.to_string();
        self.exchange(request).await
    }

    /// Tell the server `method`, a notification.
    pub(crate) async fn tell(&mut self, method: &str) -> Result<(), Seen> {
        self.send(Message::notification(method, None)).await
    }

    async fn exchange(&mut self, request: Message) -> Asked {
        let Some(id) = request.id.clone() else {
            unreachable!("a request has an id");
        };
        if let Err(seen) = self.send(request).await {
            return Asked { seen, reply: None };
        }
        self.answer_to(&id).await
    }

    /// Every message conform sends goes through here, and a `tools/call`
    /// goes no further.
    pub(crate) async fn send(&mut self, message: Message) -> Result<(), Seen> {
        if message.method() == Some(method::TOOLS_CALL) {
            return Err(Seen::Failed {
                reason: NEVER_CALLS.to_string(),
            });
        }
        match tokio::time::timeout(self.timeout, self.link.transport().send(message)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(e)) => Err(failed(&e)),
            Err(_) => Err(Seen::Silence),
        }
    }

    /// The reply to `id`, past whatever comes before it: a notification, a
    /// reply to something else, or a request of the server's own, which
    /// [`Answering`] answers as MCPdef does when it has nothing to ask with,
    /// refusing all but a `ping`. A probe waits on one request at a time, so
    /// an error with no id is the reply too, as JSON-RPC answers a request
    /// whose id could not be read, and so is one under an id conform never
    /// sent, as the Python SDK's 1.x servers refuse a request over HTTP. One
    /// under the id of an earlier request is that request's, come late.
    async fn answer_to(&mut self, id: &Id) -> Asked {
        let deadline = tokio::time::Instant::now() + self.timeout;
        loop {
            let mut answering = Answering::new(self.link.transport(), None);
            let seen = match tokio::time::timeout_at(deadline, answering.recv()).await {
                Err(_) => Seen::Silence,
                Ok(Err(e)) => failed(&e),
                Ok(Ok(None)) => Seen::Failed {
                    reason: "the connection ended".to_string(),
                },
                Ok(Ok(Some(message))) => {
                    let ours = message.id.as_ref() == Some(id)
                        || (message.error.is_some()
                            && !message.id.as_ref().is_some_and(sent_by_us));
                    if message.is_response() && ours {
                        return Asked {
                            seen: seen_in(&message),
                            reply: Some(message),
                        };
                    }
                    continue;
                }
            };
            return Asked { seen, reply: None };
        }
    }

    fn next_id(&mut self) -> Id {
        self.sent += 1;
        Id::Str(format!("{ID_PREFIX}{}", self.sent))
    }

    /// End the connection: over Streamable HTTP, the session it is under is
    /// ended first ([`end_session`](Self::end_session)), and a stdio server
    /// is stopped.
    pub(crate) async fn close(mut self) {
        self.end_session().await;
        let _ = tokio::time::timeout(self.timeout, self.link.transport().close()).await;
    }
}

/// What each request's id begins with, before its number.
const ID_PREFIX: &str = "mcpdef-conform-";

/// Whether `id` is one conform gives a request.
fn sent_by_us(id: &Id) -> bool {
    matches!(id, Id::Str(id) if id.starts_with(ID_PREFIX))
}

/// What a reply was.
fn seen_in(reply: &Message) -> Seen {
    match &reply.error {
        None => Seen::Result,
        Some(error) => Seen::Error {
            code: error.get("code").and_then(Value::as_i64),
            message: error
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_string(),
        },
    }
}

/// What a transport error was, as seen from here.
fn failed(e: &TransportError) -> Seen {
    match e.status() {
        Some(status) => Seen::Refused { status },
        None => Seen::Failed {
            reason: e.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mcpdef_transport::duplex_pair;

    /// However a probe is asked to, it sends no `tools/call`: the server's
    /// end of the connection gets nothing.
    #[tokio::test]
    async fn no_tools_call_leaves_a_probe() {
        let (ours, mut theirs) = duplex_pair();
        let mut probe = Probe::over(Link::Duplex(ours), Era::Legacy, Duration::from_secs(1));
        let call = Message::request(
            Id::Num(1),
            method::TOOLS_CALL,
            Some(serde_json::json!({ "name": "echo", "arguments": {} })),
        );
        assert_eq!(
            probe.send(call).await,
            Err(Seen::Failed {
                reason: NEVER_CALLS.to_string()
            })
        );
        let asked = probe
            .ask(
                method::TOOLS_CALL,
                Some(serde_json::json!({ "name": "echo" })),
            )
            .await;
        assert_eq!(
            asked.seen,
            Seen::Failed {
                reason: NEVER_CALLS.to_string()
            }
        );
        drop(probe);
        assert_eq!(theirs.recv().await.unwrap(), None);
    }

    /// A reply is matched to its request: what comes before it is passed
    /// over, and a request of the server's own is refused, but for `ping`.
    #[tokio::test]
    async fn a_probe_waits_for_its_own_reply_and_refuses_what_the_server_asks() {
        let (ours, mut theirs) = duplex_pair();
        let server = tokio::spawn(async move {
            let request = theirs.recv().await.unwrap().unwrap();
            let id = request.id.clone().unwrap();
            theirs
                .send(Message::notification("notifications/message", None))
                .await
                .unwrap();
            theirs
                .send(Message::result(Id::Num(99), serde_json::json!({})))
                .await
                .unwrap();
            theirs
                .send(Message::request(Id::Str("s1".into()), "roots/list", None))
                .await
                .unwrap();
            let refusal = theirs.recv().await.unwrap().unwrap();
            theirs
                .send(Message::result(id, serde_json::json!({ "ok": true })))
                .await
                .unwrap();
            refusal
        });
        let mut probe = Probe::over(Link::Duplex(ours), Era::Legacy, Duration::from_secs(5));
        let asked = probe.ask(method::PING, None).await;
        assert_eq!(asked.seen, Seen::Result);
        assert_eq!(asked.result(), Some(&serde_json::json!({ "ok": true })));
        let refusal = server.await.unwrap();
        assert_eq!(refusal.id, Some(Id::Str("s1".into())));
        assert_eq!(
            refusal.error.as_ref().and_then(|e| e.get("code")),
            Some(&serde_json::json!(-32601))
        );
    }

    /// An error with no id is what JSON-RPC answers a request whose id could
    /// not be read, and it is taken as the reply. A result with none is not.
    #[tokio::test]
    async fn an_error_with_no_id_is_the_reply() {
        let (ours, mut theirs) = duplex_pair();
        tokio::spawn(async move {
            theirs.recv().await.unwrap().unwrap();
            let mut stray = Message::result(Id::Num(0), serde_json::json!({}));
            stray.id = None;
            theirs.send(stray).await.unwrap();
            let mut refusal = Message::error(Id::Num(0), -32000, "no valid session");
            refusal.id = None;
            theirs.send(refusal).await.unwrap();
            // Kept open until the probe is done.
            theirs.recv().await
        });
        let mut probe = Probe::over(Link::Duplex(ours), Era::Legacy, Duration::from_secs(5));
        assert_eq!(
            probe.ask(method::PING, None).await.seen,
            Seen::Error {
                code: Some(-32000),
                message: "no valid session".to_string()
            }
        );
    }

    /// An error under an id conform never sent is the reply too: the Python
    /// SDK's 1.x servers refuse a request over HTTP under the id
    /// `server-error`. One under the id of an earlier request is that
    /// request's, come late, and a result under another id is no reply.
    #[tokio::test]
    async fn an_error_under_an_id_never_sent_is_the_reply_and_a_late_one_is_not() {
        let (ours, mut theirs) = duplex_pair();
        let mut probe = Probe::over(Link::Duplex(ours), Era::Legacy, Duration::from_millis(100));
        assert_eq!(probe.ask(method::PING, None).await.seen, Seen::Silence);
        let earlier = theirs.recv().await.unwrap().unwrap().id.unwrap();
        tokio::spawn(async move {
            theirs.recv().await.unwrap().unwrap();
            let late = Message::error(earlier, -32603, "too late");
            theirs.send(late).await.unwrap();
            let other = Id::Str("server-error".into());
            let stray = Message::result(other.clone(), serde_json::json!({}));
            theirs.send(stray).await.unwrap();
            let refusal = Message::error(other, -32600, "Bad Request: Missing session ID");
            theirs.send(refusal).await.unwrap();
            // Kept open until the probe is done.
            theirs.recv().await
        });
        probe.timeout = Duration::from_secs(5);
        assert_eq!(
            probe.ask(method::PING, None).await.seen,
            Seen::Error {
                code: Some(-32600),
                message: "Bad Request: Missing session ID".to_string()
            }
        );
    }

    /// A server that says nothing is heard as silence, once the timeout has
    /// passed, and one whose connection ends as a failure.
    #[tokio::test]
    async fn silence_and_an_ended_connection_are_told_apart() {
        let (ours, theirs) = duplex_pair();
        let mut probe = Probe::over(Link::Duplex(ours), Era::Legacy, Duration::from_millis(100));
        assert_eq!(probe.ask(method::PING, None).await.seen, Seen::Silence);
        drop(theirs);
        assert!(matches!(
            probe.ask(method::PING, None).await.seen,
            Seen::Failed { .. }
        ));
    }

    /// Under 2026-07-28 a request carries its `_meta`, and so does the
    /// malformed one: what is wrong with it is its `jsonrpc`, and nothing else.
    #[tokio::test]
    async fn a_modern_request_is_stamped_and_a_malformed_one_keeps_its_meta() {
        let (ours, mut theirs) = duplex_pair();
        let mut probe = Probe::over(Link::Duplex(ours), Era::Modern, Duration::from_millis(50));
        probe.ask(method::PING, None).await;
        let stamped = theirs.recv().await.unwrap().unwrap();
        assert_eq!(stamped.jsonrpc, "2.0");
        assert_eq!(
            wire::protocol_version(&stamped),
            Some(SPEC_2026_07_28),
            "{stamped:?}"
        );
        probe.ask_malformed(method::SERVER_DISCOVER).await;
        let malformed = theirs.recv().await.unwrap().unwrap();
        assert_eq!(malformed.jsonrpc, MALFORMED_VERSION);
        assert_eq!(malformed.method(), Some(method::SERVER_DISCOVER));
        assert_eq!(wire::protocol_version(&malformed), Some(SPEC_2026_07_28));

        let (ours, mut theirs) = duplex_pair();
        let mut probe = Probe::over(Link::Duplex(ours), Era::Legacy, Duration::from_millis(50));
        probe.ask_malformed(method::PING).await;
        let malformed = theirs.recv().await.unwrap().unwrap();
        assert_eq!(malformed.jsonrpc, MALFORMED_VERSION);
        assert_eq!(malformed.params, None);
    }
}
