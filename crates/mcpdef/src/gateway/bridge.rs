// SPDX-License-Identifier: Apache-2.0
//! The MRTR bridge: a 2025-11-25 server's requests, sent while a 2026-07-28
//! client's `tools/call` runs on it, put to that client in an
//! `InputRequiredResult` (SEP-2322), and answered when it asks again.
//!
//! A 2026-07-28 client is never sent a request of the server's own. It is
//! asked for input in an interim result, and answers in a request of its own.
//! So a `tools/call` from such a client to a 2025-11-25 server, declaring some
//! of what `[gateway] input_capabilities` names, runs in a task of its own,
//! with a hook for the requests its server sends while it runs
//! ([`mcpdef_transport::UpstreamHandle::call_asking`]). Over Streamable HTTP a
//! request is the call's when it comes on the call's own stream. Over a pipe,
//! it is the call's only while the call is the one in flight there, and no
//! call given up on may still be running.
//!
//! Each such request meets the gates a relayed one does ([`super::ask`]),
//! judged by what the call's client declared, and recorded as the call's
//! caller. Refused, the server is answered at once, and the call goes on.
//! Admitted, the call is parked, and the client is answered with an interim
//! result: the server's request, under a key, and a `requestState` MCPdef
//! made. The client asks again, with its answer under that key and that
//! state. The retry meets every gate a call does. Then its state is checked,
//! the server is answered, and the call waited on again: for its next
//! request, which makes the next interim result, or its answer.
//!
//! A state is MCPdef's, signed with a key made when the gateway is, so a
//! restart voids every one. It names its exchange and when it expires. The
//! exchange keeps whose call it is, its tool and a digest of its arguments,
//! and the retry must match them all. A state is good once. With no retry
//! within `[gateway] input_timeout_ms`, the server is answered `-32603`, and
//! the call runs to its end with no one to hear it.

use super::ask::{id_of, UNANSWERED};
use super::caller::Who;
use super::input;
use super::{lock, Gateway, Governance, Inner};
use axum::http::HeaderMap;
use base64::Engine as _;
use mcpdef_audit::Attrs;
use mcpdef_core::wire::{result_type, WireModel};
use mcpdef_core::{method, Decision, Id, Message};
use mcpdef_transport::{Along, Asks, CallError, UpstreamHandle};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::{json, Value};
use std::collections::hash_map::Entry;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot, OwnedSemaphorePermit};
use tokio::task::{AbortHandle, JoinHandle};

/// How a `requestState` MCPdef made begins. One that begins otherwise is the
/// upstream's, and goes up with the retry.
pub(super) const STATE_PREFIX: &str = "mcpdef1.";

/// Base64url without padding, as a state is written.
const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// Why a retry is refused: its state is not one MCPdef made, or was altered.
const FORGED: &str = "its `requestState` is not one MCPdef gave";

/// A request a bridged call's upstream sent while it ran, and where its
/// answer goes.
type Asked = (Message, oneshot::Sender<Message>);

/// Where a bridged call's own messages go: on to the request waiting on it,
/// while one does. Once its client is asked, that request has its answer, and
/// what the call says after goes nowhere: a stream that waits for the call to
/// let go of it is let go of then.
type Heard = Arc<Mutex<Option<Along>>>;

/// The calls parked until their clients ask again, and the key their states
/// are signed with.
pub(super) struct Bridge {
    key: hmac::Key,
    parked: Mutex<HashMap<[u8; 16], Parked>>,
}

impl Bridge {
    pub(super) fn new() -> Self {
        Bridge {
            key: hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new())
                .expect("the system's random source"),
            parked: Mutex::default(),
        }
    }

    /// The state for `exchange`, good until `deadline` (unix ms).
    fn mint(&self, exchange: &[u8; 16], deadline: u64) -> String {
        let claims = json!({ "x": hex::encode(exchange), "d": deadline });
        let signed = format!("{STATE_PREFIX}{}", B64.encode(claims.to_string()));
        let tag = hmac::sign(&self.key, signed.as_bytes());
        format!("{signed}.{}", B64.encode(tag.as_ref()))
    }

    /// The exchange `state` names, and when it expires (unix ms), if it is
    /// one this gateway made.
    fn read(&self, state: &str) -> Option<([u8; 16], u64)> {
        let (signed, tag) = state.rsplit_once('.')?;
        let claims = signed.strip_prefix(STATE_PREFIX)?;
        hmac::verify(&self.key, signed.as_bytes(), &B64.decode(tag).ok()?).ok()?;
        let claims: Value = serde_json::from_slice(&B64.decode(claims).ok()?).ok()?;
        let exchange = hex::decode(claims.get("x")?.as_str()?).ok()?;
        Some((exchange.try_into().ok()?, claims.get("d")?.as_u64()?))
    }
}

/// Whether a `tools/call` from a client speaking `era`, which can be asked
/// for `offered` ([`mcpdef_core::wire::input_capabilities`]), to an upstream
/// speaking `upstream`, is bridged: a 2026-07-28 client's call to a
/// 2025-11-25 server, declaring something `[gateway] input_capabilities`
/// (`named`) names.
pub(super) fn bridges(era: WireModel, upstream: WireModel, offered: &Value, named: &Value) -> bool {
    era == WireModel::Modern
        && upstream == WireModel::Legacy
        && offered
            .as_object()
            .is_some_and(|offered| offered.keys().any(|key| named.get(key).is_some()))
}

/// The state `msg` carries, if it is the retry of a bridged call: a
/// `tools/call` from a 2026-07-28 client, to a 2025-11-25 server, whose
/// `requestState` is one MCPdef writes.
pub(super) fn retried(msg: &Message, era: WireModel, upstream: WireModel) -> Option<&str> {
    if era != WireModel::Modern || upstream != WireModel::Legacy {
        return None;
    }
    msg.params
        .as_ref()?
        .get("requestState")?
        .as_str()
        .filter(|state| state.starts_with(STATE_PREFIX))
}

/// The digest a call's arguments are kept by, as its client sent them: its
/// retry must send the same. A JSON object's members are written in the
/// order of their names, so the digest does not depend on how a client
/// orders them.
pub(super) fn arguments_of(msg: &Message) -> [u8; 32] {
    use sha2::Digest as _;
    let arguments = msg
        .params
        .as_ref()
        .and_then(|params| params.get("arguments"))
        .unwrap_or(&Value::Null);
    sha2::Sha256::digest(arguments.to_string().as_bytes()).into()
}

/// `at`, in milliseconds since the Unix epoch.
fn unix_ms(at: SystemTime) -> u64 {
    at.duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// A bridged call, run in a task of its own, and the requests its upstream
/// sends while it runs. Dropped, the call is given up on, as a call whose
/// caller stops waiting is, unless it was let run on ([`Running::detach`]).
pub(super) struct Running {
    call: Option<JoinHandle<Result<Message, CallError>>>,
    asked: mpsc::Receiver<Asked>,
    /// How many requests of its upstream's were put to its client: the next
    /// one's key is `mcpdef-<put + 1>`.
    put: u32,
    heard: Heard,
}

/// What a bridged call does next.
enum Turn {
    /// Its upstream asks its client something.
    Asked(Asked),
    /// It is answered, or failed.
    Done(Result<Message, CallError>),
}

impl Running {
    /// Send `request` on `handle` as [`UpstreamHandle::call_along`] would, in
    /// a task of its own, with a hook that hands this each request its
    /// upstream sends for it.
    pub(super) fn start(
        handle: &UpstreamHandle,
        request: Message,
        timeout: Option<Duration>,
        params: HeaderMap,
        along: Option<Along>,
    ) -> Self {
        let (asking, asked) = mpsc::channel::<Asked>(1);
        let hook: Asks = Arc::new(move |request: Message| {
            let asking = asking.clone();
            Box::pin(async move {
                let id = id_of(&request);
                let what = request.method().unwrap_or_default().to_string();
                let (answer, answered) = oneshot::channel();
                if asking.send((request, answer)).await.is_ok() {
                    if let Ok(answer) = answered.await {
                        return answer;
                    }
                }
                Message::error(
                    id,
                    UNANSWERED,
                    format!(
                        "MCPdef could not relay `{what}` to its client: no one waits on the \
                         call any more"
                    ),
                )
            })
        });
        // The call's own messages go through a relay of its own, so that the
        // request waiting on it can be let go of while the call runs on.
        let heard: Heard = Arc::default();
        let relay = along.map(|along| {
            let (relay, mut notes) = mpsc::channel::<Message>(along.max_capacity());
            *lock(&heard) = Some(along);
            let heard = Arc::clone(&heard);
            tokio::spawn(async move {
                while let Some(note) = notes.recv().await {
                    if let Some(along) = lock(&heard).as_ref() {
                        let _ = along.try_send(note);
                    }
                }
            });
            relay
        });
        let handle = handle.clone();
        let call = tokio::spawn(async move {
            handle
                .call_asking(request, timeout, &params, relay, Some(hook))
                .await
        });
        Running {
            call: Some(call),
            asked,
            put: 0,
            heard,
        }
    }

    /// Let go of the request waiting on the call, which has its answer: what
    /// the call says from now on goes nowhere.
    fn unheard(&self) {
        lock(&self.heard).take();
    }

    /// Wait for the call's next turn: a request of its upstream's, or its
    /// answer. A request still waiting when the answer comes is not put to
    /// the client: the call that made it is over.
    async fn next(&mut self) -> Turn {
        let Some(call) = self.call.as_mut() else {
            return Turn::Done(Err(CallError::Failed("the call was let go".into())));
        };
        tokio::select! {
            biased;
            done = call => {
                self.call = None;
                Turn::Done(done.unwrap_or_else(|e| {
                    Err(CallError::Failed(format!("the call's task ended: {e}").into()))
                }))
            }
            Some(asked) = self.asked.recv() => Turn::Asked(asked),
        }
    }

    /// Let the call run to its end, its answer going to no one.
    fn detach(mut self) {
        self.call = None;
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        self.unheard();
        if let Some(call) = self.call.take() {
            call.abort();
        }
    }
}

/// A call parked until its client asks again with its answer to what its
/// upstream asked.
struct Parked {
    running: Running,
    /// Where the answer to the upstream's request goes.
    answer: oneshot::Sender<Message>,
    /// The upstream's request: its id, and what it asks for.
    request: Id,
    asked: String,
    /// What the client answers it under, in `inputResponses`.
    key: String,
    /// Whose call it is, and what it called: a retry must be the same.
    agent: String,
    server: String,
    tool: String,
    arguments: [u8; 32],
    /// A place among the requests waiting on a client, held until the retry
    /// takes it or it is swept.
    _place: OwnedSemaphorePermit,
    /// What answers the upstream if no retry comes in time.
    sweep: AbortHandle,
}

/// What came of waiting on a bridged call for the request that waits on it.
pub(super) enum Bridged {
    /// Its answer, or why it has none.
    Answered(Result<Message, CallError>),
    /// What the client is answered with: an interim result, recorded.
    Asks(Message),
    /// The caller gave up first.
    Cancelled,
}

impl Bridged {
    /// Wait on `call`, a call no bridge stands in, until it is answered or
    /// `cancel` says its caller gave up. Given up, the call is dropped, and
    /// its upstream told as its revision is.
    pub(super) async fn waited(
        call: impl std::future::Future<Output = Result<Message, CallError>>,
        cancel: Option<&super::Cancellation>,
    ) -> Self {
        match cancel {
            None => Bridged::Answered(call.await),
            Some(cancel) => tokio::select! {
                biased;
                () = cancel.cancelled() => Bridged::Cancelled,
                answered = call => Bridged::Answered(answered),
            },
        }
    }
}

/// The request waiting on a bridged call: the client's `tools/call`, or its
/// retry.
pub(super) struct Waiter<'a> {
    /// The client's id for it.
    pub(super) id: &'a Id,
    pub(super) server: &'a str,
    pub(super) tool: &'a str,
    /// [`arguments_of`] it.
    pub(super) arguments: [u8; 32],
    /// What its client declared it can be asked for.
    pub(super) offered: &'a Value,
    pub(super) started: Instant,
    /// Its records' attributes, such as the transforms that fired.
    pub(super) attrs: Attrs,
}

impl Gateway {
    /// Wait on `running` for `waiter`: judge each request its upstream sends
    /// meanwhile, refusing it or putting it to the client, until the call is
    /// answered, the client is to be asked, or the caller gives up.
    pub(super) async fn bridge(
        &self,
        g: &Governance,
        who: &Who<'_>,
        waiter: Waiter<'_>,
        mut running: Running,
    ) -> Bridged {
        loop {
            let turn = match who.cancel {
                None => running.next().await,
                Some(cancel) => tokio::select! {
                    biased;
                    () = cancel.cancelled() => return Bridged::Cancelled,
                    turn = running.next() => turn,
                },
            };
            let (request, answer) = match turn {
                // Under the id of the request waiting on it, which may be a
                // retry's.
                Turn::Done(answered) => {
                    running.unheard();
                    return Bridged::Answered(answered.map(|mut answer| {
                        answer.id = Some(waiter.id.clone());
                        answer
                    }));
                }
                Turn::Asked(asked) => asked,
            };
            let started = Instant::now();
            let admitted = match self
                .input_asked(g, who, waiter.server, &request, started)
                .await
            {
                Ok(()) => {
                    self.input_admitted(g, who, waiter.server, &request, waiter.offered, started)
                        .await
                }
                Err(refused) => Err(refused),
            };
            match admitted {
                Ok(place) => {
                    let interim = self.park(g, who, &waiter, running, request, answer, place);
                    self.audit_with(
                        g,
                        who,
                        &Decision::Allow,
                        Some(method::TOOLS_CALL),
                        Some(waiter.tool),
                        waiter.server,
                        waiter.started,
                        input::relayed(waiter.attrs.clone()),
                    )
                    .await;
                    return Bridged::Asks(interim);
                }
                // The upstream has its answer, and the call goes on.
                Err(refused) => {
                    let _ = answer.send(*refused);
                }
            }
        }
    }

    /// Park `running` until its client asks again, holding `place`, with
    /// `answer` to answer `request` then: the interim result that asks the
    /// client for it.
    #[allow(clippy::too_many_arguments)]
    fn park(
        &self,
        g: &Governance,
        who: &Who<'_>,
        waiter: &Waiter<'_>,
        mut running: Running,
        request: Message,
        answer: oneshot::Sender<Message>,
        place: OwnedSemaphorePermit,
    ) -> Message {
        running.unheard();
        running.put += 1;
        let key = format!("mcpdef-{}", running.put);
        let mut exchange = [0u8; 16];
        SystemRandom::new()
            .fill(&mut exchange)
            .expect("the system's random source");
        let timeout = g.input_timeout;
        let state = self
            .inner
            .bridge
            .mint(&exchange, unix_ms(SystemTime::now() + timeout));
        let asked = request.method().unwrap_or_default().to_string();
        let mut put = json!({ "method": asked });
        if let Some(params) = &request.params {
            put["params"] = params.clone();
        }
        let sweep = tokio::spawn(sweep(
            Arc::downgrade(&self.inner),
            exchange,
            tokio::time::Instant::now() + timeout,
            timeout,
        ))
        .abort_handle();
        let parked = Parked {
            running,
            answer,
            request: id_of(&request),
            asked,
            key: key.clone(),
            agent: who.agent.clone(),
            server: waiter.server.to_string(),
            tool: waiter.tool.to_string(),
            arguments: waiter.arguments,
            _place: place,
            sweep,
        };
        lock(&self.inner.bridge.parked).insert(exchange, parked);
        Message::result(
            waiter.id.clone(),
            json!({
                "resultType": result_type::INPUT_REQUIRED,
                "inputRequests": { key: put },
                "requestState": state,
            }),
        )
    }

    /// The call a retry's `state` continues, for `who`, to `tool` on `server`
    /// with arguments of digest `arguments`: its upstream's request answered
    /// with `responses` (the retry's `inputResponses`), and it handed back to
    /// be waited on. `Err` says why the retry is refused; the call it names,
    /// if any, stays parked.
    pub(super) fn resume(
        &self,
        who: &Who<'_>,
        state: &str,
        server: &str,
        tool: &str,
        arguments: &[u8; 32],
        responses: Option<&Value>,
    ) -> Result<Running, &'static str> {
        let (exchange, deadline) = self.inner.bridge.read(state).ok_or(FORGED)?;
        if unix_ms(SystemTime::now()) >= deadline {
            return Err("its `requestState` has expired");
        }
        let parked = match lock(&self.inner.bridge.parked).entry(exchange) {
            Entry::Vacant(_) => {
                return Err("the call its `requestState` continues no longer waits for it")
            }
            Entry::Occupied(parked) => {
                let it = parked.get();
                if it.agent != who.agent {
                    return Err("its `requestState` was given to another caller");
                }
                if it.server != server || it.tool != tool {
                    return Err("its `requestState` was given for another tool");
                }
                if &it.arguments != arguments {
                    return Err("its `requestState` was given for other arguments");
                }
                parked.remove()
            }
        };
        parked.sweep.abort();
        let Parked {
            running,
            answer,
            request,
            asked,
            key,
            ..
        } = parked;
        let reply = match responses.and_then(|responses| responses.get(&key)) {
            Some(response) if response.is_object() => Message::result(request, response.clone()),
            given => {
                let why = match given {
                    None => "the client gave no response for it",
                    Some(_) => "the client's response for it is not an object",
                };
                Message::error(
                    request,
                    UNANSWERED,
                    format!("MCPdef could not relay `{asked}` to its client: {why}"),
                )
            }
        };
        let _ = answer.send(reply);
        Ok(running)
    }
}

/// At `at`, if exchange `exchange` is still parked, answer its upstream that
/// the client did not ask again within `timeout`, and let its call run on.
async fn sweep(me: Weak<Inner>, exchange: [u8; 16], at: tokio::time::Instant, timeout: Duration) {
    tokio::time::sleep_until(at).await;
    let Some(inner) = me.upgrade() else {
        return;
    };
    let parked = lock(&inner.bridge.parked).remove(&exchange);
    drop(inner);
    let Some(parked) = parked else {
        return;
    };
    let why = format!(
        "the client did not ask again within {} ms (`input_timeout_ms`)",
        timeout.as_millis()
    );
    eprintln!(
        "mcpdef: upstream '{}' asked its client for `{}` in a call to '{}', and {why}",
        parked.server, parked.asked, parked.tool
    );
    let Parked {
        running,
        answer,
        request,
        asked,
        ..
    } = parked;
    let _ = answer.send(Message::error(
        request,
        UNANSWERED,
        format!("MCPdef could not relay `{asked}` to its client: {why}"),
    ));
    running.detach();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_state_reads_back_only_as_it_was_made_under_its_own_key() {
        let bridge = Bridge::new();
        let exchange = [7u8; 16];
        let state = bridge.mint(&exchange, 1_700_000_000_000);
        assert!(state.starts_with(STATE_PREFIX), "{state}");
        assert_eq!(bridge.read(&state), Some((exchange, 1_700_000_000_000)));

        // Another gateway's key, as after a restart.
        assert_eq!(Bridge::new().read(&state), None);
        // Its claims changed under the same tag.
        let (signed, tag) = state.rsplit_once('.').unwrap();
        let other = B64.encode(json!({ "x": hex::encode([8u8; 16]), "d": u64::MAX }).to_string());
        assert_eq!(bridge.read(&format!("{STATE_PREFIX}{other}.{tag}")), None);
        // Its tag cut short, or gone.
        assert_eq!(bridge.read(&state[..state.len() - 2]), None);
        assert_eq!(bridge.read(signed), None);
        // Not MCPdef's at all.
        assert_eq!(bridge.read("eyJsb2NhdGlvbiI6Ik5ldyBZb3JrIn0"), None);
    }

    #[test]
    fn only_a_modern_clients_call_to_a_legacy_server_naming_what_is_relayed_is_bridged() {
        let named = json!({ "elicitation": {} });
        let offered = json!({ "elicitation": {}, "sampling": {} });
        assert!(bridges(
            WireModel::Modern,
            WireModel::Legacy,
            &offered,
            &named
        ));
        assert!(!bridges(
            WireModel::Legacy,
            WireModel::Legacy,
            &offered,
            &named
        ));
        assert!(!bridges(
            WireModel::Modern,
            WireModel::Modern,
            &offered,
            &named
        ));
        assert!(!bridges(
            WireModel::Modern,
            WireModel::Legacy,
            &json!({}),
            &named
        ));
        assert!(!bridges(
            WireModel::Modern,
            WireModel::Legacy,
            &json!({ "sampling": {} }),
            &named
        ));
    }

    #[test]
    fn a_retry_is_one_whose_state_mcpdef_wrote() {
        let retry = |state: &str| {
            Message::request(
                Id::Num(2),
                method::TOOLS_CALL,
                Some(json!({ "name": "ask", "requestState": state })),
            )
        };
        let ours = retry("mcpdef1.e30.AAAA");
        assert_eq!(
            retried(&ours, WireModel::Modern, WireModel::Legacy),
            Some("mcpdef1.e30.AAAA")
        );
        assert_eq!(retried(&ours, WireModel::Modern, WireModel::Modern), None);
        assert_eq!(retried(&ours, WireModel::Legacy, WireModel::Legacy), None);
        let theirs = retry("eyJsb2NhdGlvbiI6Ik5ldyBZb3JrIn0");
        assert_eq!(retried(&theirs, WireModel::Modern, WireModel::Legacy), None);
    }

    #[test]
    fn the_arguments_digest_does_not_depend_on_their_order() {
        let call = |arguments: &str| {
            Message::from_json_line(&format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"t","arguments":{arguments}}}}}"#
            ))
            .unwrap()
        };
        assert_eq!(
            arguments_of(&call(r#"{"a":1,"b":[2,3]}"#)),
            arguments_of(&call(r#"{"b":[2,3],"a":1}"#))
        );
        assert_ne!(
            arguments_of(&call(r#"{"a":1}"#)),
            arguments_of(&call(r#"{"a":2}"#))
        );
    }
}
