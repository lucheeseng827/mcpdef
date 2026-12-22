// SPDX-License-Identifier: Apache-2.0
//! A 2025-11-25 server's requests to its client: an `elicitation/create`, a
//! `sampling/createMessage` or a `roots/list`, sent while one of MCPdef's
//! calls is in flight, and waited on. A 2026-07-28 server asks in its result
//! instead ([`super::input`]).
//!
//! Each connection's transport hands the gateway every such request
//! ([`Gateway::asks_for`]). One goes on to the client, under an id of
//! MCPdef's own, when:
//! - `[gateway] input_capabilities` names what it asks for. That is also what
//!   MCPdef tells such a server at `initialize` its client may be asked for;
//! - a client that can be asked is served: a 2025-11-25 client on stdio, once
//!   it says it is initialized ([`InputClient`]). One over HTTP cannot be
//!   (D1);
//! - that client declared, at `initialize`, that it can answer it;
//! - the scanner lets it by, reading it as it reads an interim result;
//! - fewer than [`INPUT_WAITING`] already wait on the client.
//!
//! The client's answer goes back to the server under the server's own id, as
//! it came. Any other request is refused: `-32601` where MCPdef does not relay
//! it, `-32603` where it would but cannot. Each is recorded, relayed or
//! refused, under `rule = "input-required"`; one the scanner blocks, under
//! the rule that found it.
//!
//! A relayed request waits `[gateway] input_timeout_ms` at most for the
//! client, since a person may be answering it. The calls on that server do
//! not count the wait against `upstream_timeout_ms` (D4). Past it, or once
//! the client goes away, the server is answered `-32603`. One the server
//! cancels, or gives up on, is given up on: the client is told so with
//! `notifications/cancelled`, and nothing goes back.
//!
//! While a client that can answer for its roots is served, and
//! `input_capabilities` names `roots`, each 2025-11-25 server is told when
//! they change ([`Gateway::roots_changed`]).

use super::caller::{Caller, Who};
use super::input::{self, INPUT_REQUIRED};
use super::{
    blocked, deny_reason, inspect_result, read, write, Gateway, Governance, Inner, Inspected,
};
use mcpdef_audit::Attrs;
use mcpdef_core::wire::{self, error_code};
use mcpdef_core::{method, Decision, Id, Message};
use mcpdef_transport::Asks;
use serde_json::{json, Value};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};
use tokio::sync::OwnedSemaphorePermit;

/// A future, boxed to go from task to task.
pub(crate) type Boxed<T> = Pin<Box<dyn Future<Output = T> + Send + 'static>>;

/// How long a request relayed to the client waits for its answer, unless
/// `[gateway] input_timeout_ms` says otherwise: ten minutes, since a person
/// may be answering it.
pub const DEFAULT_INPUT_TIMEOUT: Duration = Duration::from_secs(600);

/// How many requests relayed to the client may wait for its answer at once,
/// every server's together. Past it, one is refused `-32603`.
pub const INPUT_WAITING: usize = 16;

/// The code a request MCPdef would relay, but cannot, is answered with: one
/// the scanner blocks, past [`INPUT_WAITING`], or not answered in time.
pub(super) const UNANSWERED: i64 = -32603;

/// Why a request that is no call's to put to its client is refused while no
/// 2025-11-25 client is served on stdio. A request a 2026-07-28 client's call
/// is bridged for is put to that client instead ([`super::bridge`]).
const NO_CLIENT: &str = "it came for no call whose 2026-07-28 client can be asked, and no \
                         2025-11-25 client is served on stdio";

/// Why a request an instance of a per-caller server sends its client is
/// refused when no call of its caller's can carry it: a client served on
/// stdio, the one it would go to otherwise, is not its caller.
const NOT_ITS_CALLER: &str = "it came for no call whose 2026-07-28 client can be asked, and it \
                              came from a caller's own instance, whose requests no other \
                              client is asked";

/// The surface a finding in a server's request is noted under.
const SURFACE: &str = "input-request";

/// A client a server's request can be relayed to: a 2025-11-25 client on
/// stdio, once it says it is initialized.
pub(crate) trait InputClient: Send + Sync {
    /// What it declared, at `initialize`, it can be asked for.
    fn capabilities(&self) -> &Value;

    /// Send it `request` under an id of MCPdef's own, and wait for its
    /// answer, which carries that id: `None` if it goes away first. Dropped
    /// before then, the request is given up on, and the client told so.
    fn ask(&self, request: Message) -> Boxed<Option<Message>>;
}

/// While held, the requests servers send their client are relayed to the
/// client it was made for ([`Gateway::serve_input`]). Dropped, they are
/// relayed to none, unless another client is served by then.
pub(crate) struct ServingInput {
    inner: Weak<Inner>,
    client: Arc<dyn InputClient>,
}

impl Drop for ServingInput {
    fn drop(&mut self) {
        if let Some(inner) = self.inner.upgrade() {
            let mut input = write(&inner.input);
            if input.as_ref().is_some_and(|c| Arc::ptr_eq(c, &self.client)) {
                *input = None;
            }
        }
    }
}

/// What becomes of a server's request.
enum Judged {
    /// Relayed: the client's answer, once it comes, while the request holds
    /// a place among those waiting on the client.
    Relayed {
        asking: Boxed<Option<Message>>,
        timeout: Duration,
        place: OwnedSemaphorePermit,
    },
    /// Answered at once, refused.
    Refused(Message),
}

impl Gateway {
    /// Relay the requests servers send their client to `client`, for as long
    /// as what this returns is held.
    pub(crate) fn serve_input(&self, client: Arc<dyn InputClient>) -> ServingInput {
        *write(&self.inner.input) = Some(Arc::clone(&client));
        ServingInput {
            inner: Arc::downgrade(&self.inner),
            client,
        }
    }

    /// Tell each server told at `initialize` that its client's roots change
    /// (`roots.listChanged`) that they may have changed
    /// (`notifications/roots/list_changed`), so that it asks for them again:
    /// when the client served says they did, and when one that can answer
    /// for them is first served, since each server that asked before then
    /// was refused. Only while they can be asked for: the client served
    /// declared, at `initialize`, that it can answer for them, and
    /// `[gateway] input_capabilities` names `roots`. A server open before a
    /// reload named them was told nothing of them, and is told nothing now.
    /// A 2026-07-28 server has no `initialize`: it asks for them in the call
    /// that needs them, and is told nothing either.
    pub(crate) fn roots_changed(&self) {
        let rooted = read(&self.inner.input)
            .as_ref()
            .is_some_and(|client| client.capabilities().get("roots").is_some());
        let g = self.inner.governance.load();
        if !rooted || g.input_capabilities.get("roots").is_none() {
            return;
        }
        let changing = Some(&Value::Bool(true));
        for up in g.upstreams.iter().filter_map(|slot| slot.conn.as_ref()) {
            let told = up.told.as_deref();
            if told.and_then(|told| told.pointer("/roots/listChanged")) == changing {
                up.handle
                    .notify(Message::notification(method::ROOTS_LIST_CHANGED, None));
            }
        }
    }

    /// What a 2025-11-25 server may ask MCPdef's client for (`capabilities`,
    /// as it is told them at `initialize`: `[gateway] input_capabilities`),
    /// and how long a request relayed to the client waits for its answer
    /// (`[gateway] input_timeout_ms`). A reload changes them with the scanner,
    /// as one step ([`super::Reconfig::input`]).
    pub fn with_input(self, capabilities: Value, timeout: Duration) -> Self {
        let capabilities = Arc::new(capabilities);
        self.govern(|g| {
            g.input_capabilities = Arc::clone(&capabilities);
            g.input_timeout = timeout;
        });
        self
    }

    /// What answers the requests upstream `server` sends its client
    /// ([`mcpdef_transport::UpstreamHandle::ask_with`]). It holds the
    /// gateway only while it judges one, not while the client answers.
    pub(super) fn asks_for(&self, server: &str) -> Asks {
        let me = Arc::downgrade(&self.inner);
        let server: Arc<str> = Arc::from(server);
        Arc::new(move |request: Message| -> Boxed<Message> {
            Box::pin(relay(me.clone(), Arc::clone(&server), request))
        })
    }

    /// What answers the requests that `who`'s own instance of the per-caller
    /// server `server` sends its client, when no call of the caller's can
    /// carry them to it: judged as the server's are, recorded under the
    /// caller and the instance, and refused. They are never relayed to a
    /// client served on stdio, which is not the caller.
    pub(super) fn asks_of_instance(&self, server: &str, who: &Who<'_>) -> Asks {
        let me = Arc::downgrade(&self.inner);
        let server: Arc<str> = Arc::from(server);
        let (agent, instance) = (who.agent.clone(), who.instance.clone());
        Arc::new(move |request: Message| -> Boxed<Message> {
            let (me, server) = (me.clone(), Arc::clone(&server));
            let (agent, instance) = (agent.clone(), instance.clone());
            Box::pin(async move {
                let Some(gw) = Gateway::upgrade(&me) else {
                    let asked = request.method().unwrap_or_default();
                    return Message::error(
                        id_of(&request),
                        UNANSWERED,
                        format!(
                            "MCPdef could not relay `{asked}` to its client: MCPdef is stopping"
                        ),
                    );
                };
                let named = Who::named(agent);
                let who = named.served_by(instance);
                gw.refuse_for_instance(&server, &who, request).await
            })
        })
    }

    /// Judge `request`, which `who`'s own instance of `server` sent its
    /// client, and refuse it, recorded.
    async fn refuse_for_instance(&self, server: &str, who: &Who<'_>, request: Message) -> Message {
        let started = Instant::now();
        let governance = self.inner.governance.load_full();
        let g = &*governance;
        if let Err(refused) = self.input_asked(g, who, server, &request, started).await {
            return *refused;
        }
        let refusal = Refusal {
            code: error_code::METHOD_NOT_FOUND,
            why: NOT_ITS_CALLER.into(),
            server,
        };
        self.refuse_input(g, who, &request, refusal, started).await
    }

    /// Judge `request`, which upstream `server` sent its client, for the
    /// client served on stdio, and record what is decided.
    async fn judge_input(&self, server: &str, request: Message) -> Judged {
        let started = Instant::now();
        let governance = self.inner.governance.load_full();
        let g = &*governance;
        // Recorded as the client's: the one a stdio client's `initialize`
        // named, as its own requests are.
        let nobody = Caller::default();
        let who = Who::of(&nobody, || read(&self.inner.agent).clone());
        if let Err(refused) = self.input_asked(g, &who, server, &request, started).await {
            return Judged::Refused(*refused);
        }
        let client = read(&self.inner.input).clone();
        let Some(client) = client else {
            let refusal = Refusal {
                code: error_code::METHOD_NOT_FOUND,
                why: NO_CLIENT.into(),
                server,
            };
            return Judged::Refused(self.refuse_input(g, &who, &request, refusal, started).await);
        };
        match self
            .input_admitted(g, &who, server, &request, client.capabilities(), started)
            .await
        {
            Ok(place) => Judged::Relayed {
                asking: client.ask(request),
                timeout: g.input_timeout,
                place,
            },
            Err(refused) => Judged::Refused(*refused),
        }
    }

    /// The gates `request`, which upstream `server` sent its client, meets
    /// before it is known who would be asked: what it asks for, and whether
    /// `[gateway] input_capabilities` names that. Refused, it is recorded,
    /// and the answer the server gets is returned.
    pub(super) async fn input_asked(
        &self,
        g: &Governance,
        who: &Who<'_>,
        server: &str,
        request: &Message,
        started: Instant,
    ) -> Result<(), Box<Message>> {
        let asked = request.method().unwrap_or_default();
        let refusal = |why: String| Refusal {
            code: error_code::METHOD_NOT_FOUND,
            why,
            server,
        };
        let Some(capability) = wire::input_capability(asked) else {
            let why = "it relays only `elicitation/create`, `sampling/createMessage` and \
                       `roots/list`"
                .to_string();
            return Err(Box::new(
                self.refuse_input(g, who, request, refusal(why), started)
                    .await,
            ));
        };
        if g.input_capabilities.get(capability).is_none() {
            let why = format!("`[gateway] input_capabilities` does not name `{capability}`");
            return Err(Box::new(
                self.refuse_input(g, who, request, refusal(why), started)
                    .await,
            ));
        }
        Ok(())
    }

    /// The gates `request` meets once a client that declared `declared`
    /// would be asked: whether it can answer it, the scanner, and room among
    /// those waiting on a client. Admitted, it is recorded as allowed under
    /// `input-required`, and holds its place until its answer comes or it is
    /// given up on. Refused, it is recorded, and the answer the server gets
    /// is returned.
    pub(super) async fn input_admitted(
        &self,
        g: &Governance,
        who: &Who<'_>,
        server: &str,
        request: &Message,
        declared: &Value,
        started: Instant,
    ) -> Result<OwnedSemaphorePermit, Box<Message>> {
        let asked = request.method().unwrap_or_default();
        let params = request.params.as_ref();
        if wire::can_answer(asked, params, declared) != Some(true) {
            let refusal = Refusal {
                code: error_code::METHOD_NOT_FOUND,
                why: format!(
                    "the client did not declare it can answer it{}",
                    wire::asked_in(asked, params)
                ),
                server,
            };
            return Err(Box::new(
                self.refuse_input(g, who, request, refusal, started).await,
            ));
        }
        // Read as an interim result's `inputRequests` are: what the user or
        // the client's model is asked was written by the server.
        let mut probe = Message::result(id_of(request), params.cloned().unwrap_or(json!({})));
        let inspected = inspect_result(g, &mut probe, None, false);
        self.note_inspected(g, &inspected, &probe, SURFACE, server, asked);
        match inspected {
            Inspected::Clean | Inspected::Redacted(_) => {}
            Inspected::Warned(f) => eprintln!(
                "mcpdef: inspect (warn) — `{asked}` from '{server}' to its client: {}",
                f.reason("request")
            ),
            Inspected::Blocked(f, why) => {
                let dec = Decision::Deny {
                    rule: f.category.rule().to_string(),
                    reason: format!(
                        "upstream '{server}' asked its client for `{asked}`: {}",
                        blocked(&f, why.as_deref(), "request")
                    ),
                };
                self.audit_with(
                    g,
                    who,
                    &dec,
                    Some(asked),
                    None,
                    server,
                    started,
                    Attrs::default(),
                )
                .await;
                return Err(Box::new(Message::error(
                    id_of(request),
                    UNANSWERED,
                    format!("MCPdef blocked: {}", deny_reason(&dec)),
                )));
            }
        }
        let Ok(place) = Arc::clone(&self.inner.input_waiting).try_acquire_owned() else {
            let refusal = Refusal {
                code: UNANSWERED,
                why: format!("{INPUT_WAITING} requests wait on a client already"),
                server,
            };
            return Err(Box::new(
                self.refuse_input(g, who, request, refusal, started).await,
            ));
        };
        let attrs = input::relayed(Attrs::default());
        self.audit_with(
            g,
            who,
            &Decision::Allow,
            Some(asked),
            None,
            server,
            started,
            attrs,
        )
        .await;
        Ok(place)
    }

    /// Refuse `request` as `refusal` says: logged, recorded, and the answer
    /// the server gets returned.
    async fn refuse_input(
        &self,
        g: &Governance,
        who: &Who<'_>,
        request: &Message,
        refusal: Refusal<'_>,
        started: Instant,
    ) -> Message {
        let Refusal { code, why, server } = refusal;
        let asked = request.method().unwrap_or_default();
        eprintln!("mcpdef: upstream '{server}' asked its client for `{asked}`; refused: {why}");
        let dec = Decision::Deny {
            rule: INPUT_REQUIRED.into(),
            reason: format!("upstream '{server}' asked its client for `{asked}`: {why}"),
        };
        self.audit_with(
            g,
            who,
            &dec,
            Some(asked),
            None,
            server,
            started,
            Attrs::default(),
        )
        .await;
        let said = match code {
            error_code::METHOD_NOT_FOUND => "does not relay",
            _ => "could not relay",
        };
        Message::error(
            id_of(request),
            code,
            format!("MCPdef {said} `{asked}` to its client: {why}"),
        )
    }
}

/// Why a server's request is refused, and with what code.
struct Refusal<'a> {
    code: i64,
    why: String,
    server: &'a str,
}

/// Answer `request`, which upstream `server` sent its client: judged and
/// recorded while the gateway is held, then, relayed, waited on without it.
async fn relay(me: Weak<Inner>, server: Arc<str>, request: Message) -> Message {
    let id = id_of(&request);
    let asked = request.method().unwrap_or_default().to_string();
    let Some(gw) = Gateway::upgrade(&me) else {
        let why = "MCPdef is stopping";
        return Message::error(
            id,
            UNANSWERED,
            format!("MCPdef could not relay `{asked}` to its client: {why}"),
        );
    };
    let judged = gw.judge_input(&server, request).await;
    drop(gw);
    let (asking, timeout, place) = match judged {
        Judged::Refused(answer) => return answer,
        Judged::Relayed {
            asking,
            timeout,
            place,
        } => (asking, timeout, place),
    };
    let answered = tokio::time::timeout(timeout, asking).await;
    drop(place);
    let why = match answered {
        Ok(Some(mut answer)) => {
            // The client's answer, result or error, under the server's id.
            answer.id = Some(id);
            return answer;
        }
        Ok(None) => "the client went away before it answered".to_string(),
        Err(_) => format!(
            "the client did not answer within {} ms (`input_timeout_ms`)",
            timeout.as_millis()
        ),
    };
    eprintln!("mcpdef: upstream '{server}' asked its client for `{asked}`, and {why}");
    Message::error(
        id,
        UNANSWERED,
        format!("MCPdef could not relay `{asked}` to its client: {why}"),
    )
}

/// The id `request` is answered under. The transport hands on only requests,
/// and every request has one.
pub(super) fn id_of(request: &Message) -> Id {
    request.id.clone().unwrap_or(Id::Num(0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

    /// A client that takes every request and answers none.
    struct Silent {
        capabilities: Value,
        asked: Arc<AtomicUsize>,
    }

    impl InputClient for Silent {
        fn capabilities(&self) -> &Value {
            &self.capabilities
        }

        fn ask(&self, _: Message) -> Boxed<Option<Message>> {
            self.asked.fetch_add(1, SeqCst);
            Box::pin(std::future::pending())
        }
    }

    fn elicitation(n: i64) -> Message {
        Message::request(
            Id::Num(n),
            method::ELICITATION_CREATE,
            Some(json!({ "message": "?", "requestedSchema": { "type": "object" } })),
        )
    }

    /// Until `asked` has counted `n`.
    async fn until(asked: &AtomicUsize, n: usize) {
        let counted = async {
            while asked.load(SeqCst) < n {
                tokio::task::yield_now().await;
            }
        };
        tokio::time::timeout(Duration::from_secs(10), counted)
            .await
            .expect("asked in time");
    }

    /// At most [`INPUT_WAITING`] wait on the client, every server's
    /// together: past them, one is refused `-32603` and recorded, and one
    /// given up on makes room.
    #[tokio::test]
    async fn at_most_input_waiting_wait_on_the_client() {
        let dir = tempfile::tempdir().unwrap();
        let audit = dir.path().join("audit.log");
        let ledger = mcpdef_audit::Ledger::open(&audit).unwrap();
        let gw = Gateway::new(mcpdef_policy::Policy::new(), ledger, "agent:test")
            .with_input(json!({ "elicitation": {} }), Duration::from_secs(60));
        let asked = Arc::new(AtomicUsize::new(0));
        let _serving = gw.serve_input(Arc::new(Silent {
            capabilities: json!({ "elicitation": {} }),
            asked: Arc::clone(&asked),
        }));
        let (one, other) = (gw.asks_for("one"), gw.asks_for("other"));
        let mut waiting: Vec<_> = (0..INPUT_WAITING as i64)
            .map(|n| match n % 2 {
                0 => tokio::spawn(one(elicitation(n))),
                _ => tokio::spawn(other(elicitation(n))),
            })
            .collect();
        until(&asked, INPUT_WAITING).await;

        let refused = one(elicitation(99)).await;
        assert_eq!(refused.id, Some(Id::Num(99)));
        assert_eq!(
            refused.error.unwrap(),
            json!({
                "code": -32603,
                "message": "MCPdef could not relay `elicitation/create` to its client: 16 \
                            requests wait on a client already",
            })
        );
        assert_eq!(asked.load(SeqCst), INPUT_WAITING);

        let given_up = waiting.pop().unwrap();
        given_up.abort();
        assert!(given_up.await.unwrap_err().is_cancelled());
        let _relayed = tokio::spawn(other(elicitation(100)));
        until(&asked, INPUT_WAITING + 1).await;

        // The gateway's, after the record that says the ledger's format.
        let mut records = mcpdef_audit::read_all(&audit).unwrap();
        records.retain(|r| r.kind.as_deref() != Some(mcpdef_audit::LEDGER_KIND));
        let decided = |decision: &str| records.iter().filter(|r| r.decision == decision).count();
        assert_eq!((decided("allow"), decided("deny")), (INPUT_WAITING + 1, 1));
        assert!(records
            .iter()
            .all(|r| r.method.as_deref() == Some(method::ELICITATION_CREATE)
                && r.rule.as_deref() == Some(INPUT_REQUIRED)));
    }

    /// With no gateway left, a request is answered at once, and the client
    /// is not asked.
    #[tokio::test]
    async fn a_gateway_gone_answers_at_once() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = mcpdef_audit::Ledger::open(dir.path().join("audit.log")).unwrap();
        let gw = Gateway::new(mcpdef_policy::Policy::new(), ledger, "agent:test");
        let asks = gw.asks_for("one");
        drop(gw);
        let answer = asks(elicitation(1)).await;
        assert_eq!(answer.error.unwrap()["code"], json!(-32603));
    }
}
