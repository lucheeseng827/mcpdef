// SPDX-License-Identifier: Apache-2.0
//! `mcpdef` — the MCP gateway & governance plane (Phase 1: transport-mux proxy +
//! allowlist + tamper-evident audit, over stdio).
//!
//! The binary (`src/main.rs`) is a thin CLI over this library: [`Config`] loads
//! `mcpdef.toml`, [`Gateway`] is the proxy/governance loop, and [`serve_stdio`]
//! drives it as a stdio MCP server. See the module docs in
//! [`gateway`] for the Phase-1 governance scope.

pub mod admin;
pub mod bridge;
pub mod bundle;
pub mod clients;
pub mod config;
pub mod connect;
pub mod discovery;
pub mod doctor;
pub mod filter;
pub mod gateway;
pub mod hook;
pub mod import;
pub mod listener;
pub mod metrics;
pub mod otel;
pub mod redact;
pub mod reload;
pub mod sso;
pub mod tls;

pub use self::admin::{
    serve_admin, serve_admin_on, serve_admin_with, AdminState, ServerView, CONTENT_SECURITY_POLICY,
};
pub use self::config::Config;
pub use self::gateway::{
    handshake_list, list_tools_speaking, Connect, ConnectFuture, CredentialStatus, Gateway,
    HealthState, LastError, LastOk, Offers, Planned, RateScope, Reconfig, Reconfigured, Startup,
    Supervised, TlsStatus, ToolCollision, ToolCost, UpstreamOptions, UpstreamStatus,
    LISTED_NAME_WARN, TOOL_PREFIX_SEPARATOR,
};
pub use self::listener::{serve_http, serve_https, serve_proxied, HttpConfig};
pub use self::metrics::Metrics;

use self::gateway::{Caller, Cancellation, Heard, InputClient, Listening, ServingInput};
use anyhow::{Context, Result};
use mcpdef_core::{method, Id, Message};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use tokio::io::{AsyncBufRead, AsyncBufReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::{mpsc, watch, OwnedSemaphorePermit, Semaphore};

/// How many stdio requests may run at once. Past this, a request waits for one
/// to finish.
pub const STDIO_INFLIGHT: usize = 64;

/// How many stdio requests may wait for their turn, past the
/// [`STDIO_INFLIGHT`] running. Past these, a request is refused at once: a
/// client that floods the gateway costs it no more tasks than both together,
/// and reading never pauses, so a client's `notifications/cancelled` is read
/// however many of its requests wait.
pub const STDIO_WAITING: usize = 64;

/// The JSON-RPC error a stdio request past those waiting is refused with: one
/// of the codes JSON-RPC leaves to the server.
const REFUSED: i64 = -32000;

/// How many calls' own messages, their progress and log messages, may wait for
/// a client before more are dropped: on HTTP, each call's on their way to its
/// response; on stdio, all of a client's calls' together, on their way to its
/// stdin. They say how a call is going, and the call does not wait on its
/// client to read them.
const CALL_NOTES: usize = 64;

/// How many lines of a stdio client's listen streams may wait to be written
/// at once, all its streams' together: their acknowledgements, word of their
/// changes, and their ends. A stream with a line to send while they all
/// wait waits too, and one the client cancels meanwhile sends nothing: a
/// client that stops reading costs no more than these, however many streams
/// it opens and cancels.
pub const STDIO_STREAM_LINES: usize = 64;

/// A line for the stdio client, with, for a message of a request still
/// going, a call's own or a listen stream's, its [`Note`].
type Line = (String, Option<Note>);

/// What a message of a request still going carries while it waits to be
/// written: for a call's own, its place among the messages waiting; for a
/// listen stream's, its place among the streams' lines, and for its word of
/// a change, its stream's room too, each given back once it is; and what
/// gives up its request. One whose request has been given up on by its turn
/// is not written.
struct Note {
    _place: Option<OwnedSemaphorePermit>,
    _line: Option<OwnedSemaphorePermit>,
    cancel: Option<Cancellation>,
}

/// The requests a stdio client has running, by the id it gave each, with what
/// gives each up.
type Running = Arc<Mutex<HashMap<Id, Cancellation>>>;

/// The requests the servers MCPdef fronts have sent the stdio client, while
/// it can be sent them: each under an id of MCPdef's own, waiting for the
/// client's answer.
#[derive(Default)]
struct Asking {
    /// Where one is written to the client: `None` once its input has ended,
    /// when it can be sent nothing more.
    replies: Option<mpsc::UnboundedSender<Line>>,
    /// Each waiting for the client's answer, by the id it was sent under.
    waiting: HashMap<Id, tokio::sync::oneshot::Sender<Message>>,
    /// How many have been sent: the next goes as `mcpdef-input-<sent + 1>`.
    sent: u64,
}

/// The stdio client, as a server's request is relayed to it
/// ([`InputClient`]): once it says it is initialized, with what it declared
/// at `initialize`.
struct StdioInput {
    capabilities: serde_json::Value,
    asking: Arc<Mutex<Asking>>,
}

impl InputClient for StdioInput {
    fn capabilities(&self) -> &serde_json::Value {
        &self.capabilities
    }

    fn ask(&self, mut request: Message) -> gateway::Boxed<Option<Message>> {
        let mut asking = locked(&self.asking);
        let Some(replies) = asking.replies.clone() else {
            return Box::pin(async { None });
        };
        asking.sent += 1;
        let id = Id::Str(format!("mcpdef-input-{}", asking.sent));
        let (answer, answered) = tokio::sync::oneshot::channel();
        asking.waiting.insert(id.clone(), answer);
        request.id = Some(id.clone());
        // Under the lock, so that it is written before word of its being given
        // up on can be. One that cannot be written, its output gone, is not
        // waited on: the client went away.
        if replies.send((request.to_json_line(), None)).is_err() {
            asking.waiting.remove(&id);
            return Box::pin(async { None });
        }
        drop(asking);
        let waiting = Waiting {
            asking: Arc::clone(&self.asking),
            id,
        };
        Box::pin(async move {
            let _waiting = waiting;
            // A client whose output can no longer be written, the request
            // perhaps among what was lost, is waited on no more.
            tokio::select! {
                answer = answered => answer.ok(),
                () = replies.closed() => None,
            }
        })
    }
}

/// A request sent to the stdio client, waiting for its answer. Dropped while
/// it still waits, by a server that gave it up or by MCPdef past
/// `input_timeout_ms`, the client is told with `notifications/cancelled`.
struct Waiting {
    asking: Arc<Mutex<Asking>>,
    id: Id,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut asking = locked(&self.asking);
        // Answered, or the client went away, and there is no one to tell.
        if asking.waiting.remove(&self.id).is_none() {
            return;
        }
        if let Some(replies) = &asking.replies {
            let given_up = Message::notification(
                method::CANCELLED,
                Some(serde_json::json!({
                    "requestId": self.id,
                    "reason": "MCPdef no longer waits for the answer",
                })),
            );
            let _ = replies.send((given_up.to_json_line(), None));
        }
    }
}

/// Hand `answer`, a response the stdio client sent, to the request of
/// MCPdef's it answers. One that answers none still waiting is dropped, and
/// said so.
fn hand_answer(asking: &Mutex<Asking>, answer: Message) {
    let waiter = answer
        .id
        .as_ref()
        .and_then(|id| locked(asking).waiting.remove(id));
    match waiter {
        Some(waiter) => {
            let _ = waiter.send(answer);
        }
        None => eprintln!(
            "mcpdef: dropping a response from the client that answers no request MCPdef \
             still waits on"
        ),
    }
}

/// What a client's `initialize` declares it can do: its `capabilities`.
fn declared_by(initialize: &Message) -> serde_json::Value {
    initialize
        .params
        .as_ref()
        .and_then(|params| params.get("capabilities"))
        .filter(|capabilities| capabilities.is_object())
        .cloned()
        .unwrap_or_else(|| serde_json::json!({}))
}

/// `mutex`, locked: what it guards is written in short steps, so one a panic
/// interrupted is used as it stands.
fn locked<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Serve the gateway as a stdio MCP server to a downstream client: read
/// newline-delimited JSON-RPC from `stdin`, handle each message, and write
/// responses to `stdout`. Returns when `stdin` reaches EOF and every request read
/// by then has been answered.
///
/// See [`serve_stdio_on`] for how requests are run.
pub async fn serve_stdio(gw: &Gateway) -> Result<()> {
    let (input, failed) = stdin_unwaited().context("starting to read stdin")?;
    serve_stdio_on(gw, BufReader::new(input), tokio::io::stdout()).await?;
    // stdin that failed, rather than ended, fails the server, once what was
    // read by then has been answered.
    let failure = failed.lock().unwrap_or_else(PoisonError::into_inner).take();
    match failure {
        Some(e) => Err(anyhow::Error::new(e).context("reading stdin")),
        None => Ok(()),
    }
}

/// Why reading stdin failed, once it has: none while it reads, or once it
/// has ended.
type StdinFailed = Arc<Mutex<Option<std::io::Error>>>;

/// How much of stdin may be read ahead of the gateway.
const STDIN_READ_AHEAD: usize = 64 * 1024;

/// This process's stdin, read on a thread of its own that nothing waits for.
///
/// A read of stdin blocks, and cannot be given up: on the runtime's own
/// blocking threads, one still waiting for a client that keeps its end open
/// would hold the runtime, and so the process, from ending when the gateway
/// is asked to stop. This thread ends with the process instead, or once
/// stdin does, or once nothing reads what it read. A read that fails ends
/// what it hands on, as the end of stdin would, and says why in what is
/// returned with it.
fn stdin_unwaited() -> std::io::Result<(tokio::io::DuplexStream, StdinFailed)> {
    let (mut ahead, reader) = tokio::io::duplex(STDIN_READ_AHEAD);
    let failed = StdinFailed::default();
    let failing = Arc::clone(&failed);
    let runtime = tokio::runtime::Handle::current();
    std::thread::Builder::new()
        .name("mcpdef-stdin".into())
        .spawn(move || {
            use std::io::Read;
            let mut stdin = std::io::stdin().lock();
            let mut buf = vec![0; STDIN_READ_AHEAD];
            loop {
                let read = match stdin.read(&mut buf) {
                    Ok(0) => break,
                    Ok(read) => read,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(e) => {
                        *failing.lock().unwrap_or_else(PoisonError::into_inner) = Some(e);
                        break;
                    }
                };
                // An in-memory pipe, with no timer or I/O of the runtime's.
                if runtime.block_on(ahead.write_all(&buf[..read])).is_err() {
                    break;
                }
            }
        })?;
    Ok((reader, failed))
}

/// [`serve_stdio`] over any reader and writer.
///
/// Requests run concurrently, up to [`STDIO_INFLIGHT`]: a client that sends
/// several tool calls at once (Claude Code does) gets each reply as soon as it
/// is ready, in whatever order they finish. Up to [`STDIO_WAITING`] more wait
/// for their turn; past those, a request is refused at once with a JSON-RPC
/// error (`-32000`), and anything else is dropped. One task writes every
/// reply, a whole line at a time. A request that fails at the gateway gets a
/// JSON-RPC error reply (`-32603`), and the session goes on. A call to an
/// upstream that is down is not such a failure: it gets a tool error, like a
/// denied call.
///
/// A `tools/call`'s progress, under the client's own token, and the log
/// messages in its upstream's answer are written as they come, before its
/// result, each read by the scanner first when one is configured.
///
/// A client gives up on a request it sent with `notifications/cancelled`,
/// which is not answered, and nothing more of it is written. A `tools/call`
/// stops, and is recorded as the gates decided it, under `rule = "cancelled"`.
/// If it had gone up, its upstream is told in the way its revision cancels;
/// one given up on before it went up, waiting for its turn among them, is
/// never sent. A 2025-11-25 client cannot cancel its `initialize`, as that
/// revision has it. A `notifications/cancelled` that is not a JSON-RPC 2.0
/// notification, under another version or with an `id`, is ignored.
///
/// The client is told when the tools change. The `initialize` a 2025-11-25
/// client is answered offers `tools.listChanged`, and once it sends
/// `notifications/initialized`, each change to what `tools/list` shows is sent
/// to it as `notifications/tools/list_changed`: an upstream's tools changing,
/// a reload, a restarted upstream listing different tools. A 2026-07-28
/// client, which sends no `initialize`, asks with `subscriptions/listen`, and
/// is told on that stream, each message tagged with its subscription, of the
/// lists it asked about (see [`Gateway::listen`]). Its streams share stdout
/// with everything else. Each holds no place among the requests running once
/// it is open. The client ends one with `notifications/cancelled`. The end of
/// its input ends each, as the gateway stopping does: its completion result,
/// then the `notifications/cancelled` with which, over stdio, a server says it
/// tore a stream down.
///
/// A server MCPdef fronts may ask the client for something with a request of
/// its own: an elicitation, a sampling or its roots, as a 2025-11-25 server
/// does. Once a 2025-11-25 client has said it is initialized, such a request
/// for what it declared at `initialize` that it can answer is written to it,
/// under an id of MCPdef's own, `mcpdef-input-<n>`, if the gateway relays it
/// (`[gateway] input_capabilities`). The client's answer, a response, goes
/// back to that server, and is not run as a request. One given up on is
/// cancelled with the client by `notifications/cancelled`. The end of the
/// input answers each still waiting for the client as unanswered. While it
/// can be asked for its roots, each 2025-11-25 server told at `initialize`
/// that they change is told `notifications/roots/list_changed` when the
/// client says they changed, and once when it says it is initialized, since
/// a server that asked before then was refused.
///
/// Reading stops when the gateway is asked to stop ([`Gateway::shut_down`]),
/// as at the end of the input: what was read is answered.
pub async fn serve_stdio_on<R, W>(gw: &Gateway, input: R, output: W) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin + Send + 'static,
{
    let (replies, queue) = mpsc::unbounded_channel::<Line>();
    let writer = tokio::spawn(write_lines(queue, output));
    // What `tools/list` showed when the client said it was initialized.
    let (initialized, ready) = watch::channel(None);
    let listing = gw.tool_list_changes();
    let relay = tokio::spawn(relay_list_changes(
        gw.tool_list_changes(),
        ready,
        replies.clone(),
    ));
    let slots = Arc::new(Semaphore::new(STDIO_INFLIGHT));
    // Every request read and not yet done with, running or waiting its turn.
    let admission = Arc::new(Semaphore::new(STDIO_INFLIGHT + STDIO_WAITING));
    // Where the calls' own messages wait, all of them together: a client that
    // stops reading while it goes on sending calls costs no more than this.
    let room = Arc::new(Semaphore::new(CALL_NOTES));
    // Where the lines of the client's listen streams wait, all of them
    // together.
    let streamed = Arc::new(Semaphore::new(STDIO_STREAM_LINES));
    let running = Running::default();
    // Ends the client's listen streams, once its input does.
    let (ended, ending) = watch::channel(false);
    // The requests the servers send the client, relayed to it.
    let asking = Arc::new(Mutex::new(Asking {
        replies: Some(replies.clone()),
        ..Asking::default()
    }));
    // What the client declared at `initialize`, and, once it says it is
    // initialized, the gateway relaying servers' requests to it.
    let mut declared = None;
    let mut serving: Option<ServingInput> = None;
    let reading = async {
        let closed = gw.closed();
        tokio::pin!(closed);
        let mut lines = input.lines();
        loop {
            // Asked to stop, it reads no more, however much is waiting.
            let line = tokio::select! {
                biased;
                () = &mut closed => break,
                line = lines.next_line() => line?,
            };
            let Some(line) = line else { break };
            if line.trim().is_empty() {
                continue;
            }
            let msg = match Message::from_json_line(&line) {
                Ok(m) => m,
                Err(e) => {
                    eprintln!("mcpdef: dropping invalid JSON-RPC frame: {e}");
                    continue;
                }
            };
            // The client's answer to a server's request relayed to it goes
            // to that request, and is not run.
            if msg.is_response() {
                hand_answer(&asking, msg);
                continue;
            }
            let asked = msg.method();
            if asked == Some(method::INITIALIZE) && msg.is_request() {
                declared = Some(declared_by(&msg));
            }
            if asked == Some(method::INITIALIZED) && msg.is_notification() {
                let showing = *listing.borrow();
                initialized.send_if_modified(|seen| seen.replace(showing).is_none());
                // A server may ask it from now on, for what it declared it can
                // answer.
                if serving.is_none() {
                    let client = StdioInput {
                        capabilities: declared.take().unwrap_or_else(|| serde_json::json!({})),
                        asking: Arc::clone(&asking),
                    };
                    serving = Some(gw.serve_input(Arc::new(client)));
                    // A server that asked for its roots before now was
                    // refused, and is told to ask again.
                    gw.roots_changed();
                }
            }
            if asked == Some(method::ROOTS_LIST_CHANGED) && msg.is_notification() {
                // Its servers are told, if they can ask it for them: not
                // before it says it is initialized.
                gw.roots_changed();
                continue;
            }
            if asked == Some(method::CANCELLED) && msg.is_notification() {
                // One that is not a notification as JSON-RPC 2.0 has it is
                // ignored, as an invalid cancellation should be.
                if well_formed_notification(&line) {
                    cancel_named(&running, &msg);
                }
                continue;
            }
            // Reading never waits for a request's turn: past those waiting,
            // it is refused at once, and the next line is read.
            let Ok(admitted) = Arc::clone(&admission).try_acquire_owned() else {
                refuse(&msg, &replies);
                continue;
            };
            let offers = asked == Some(method::INITIALIZE);
            let calls = asked == Some(method::TOOLS_CALL) && msg.is_request();
            let listens = asked == Some(method::SUBSCRIPTIONS_LISTEN) && msg.is_request();
            let ending = listens.then(|| ending.clone());
            let cancel = (msg.is_request() && !offers).then(Cancellation::default);
            let tracked = Tracked::start(&running, msg.id.as_ref(), cancel.as_ref());
            let (gw, replies) = (gw.clone(), replies.clone());
            let (slots, room) = (Arc::clone(&slots), Arc::clone(&room));
            let streamed = Arc::clone(&streamed);
            tokio::spawn(async move {
                let _admitted = admitted;
                let _tracked = tracked;
                // A request given up on while it waits for its turn is not
                // run, but a `tools/call`: it goes through the gates without
                // one, to be recorded as they decide it, and is never sent.
                let slot = turn(&slots, cancel.as_ref()).await;
                if slot.is_none() && !calls {
                    return;
                }
                let _slot = slot;
                if let (Some(ending), Some(cancel), Some(id)) = (ending, &cancel, msg.id.clone()) {
                    let caller = Caller {
                        cancel: Some(cancel.clone()),
                        ..Caller::default()
                    };
                    match gw.listen(id, &msg, &caller).await {
                        Ok(listening) => {
                            // Open, it holds no place among the requests:
                            // `max_subscriptions` caps the streams.
                            drop((_slot, _admitted));
                            let listening = listening.ends_with(ending);
                            carry(listening, &replies, &streamed, cancel).await;
                        }
                        Err(_) if cancel.is_cancelled() => {}
                        Err(refusal) => {
                            let _ = replies.send((refusal.to_json_line(), None));
                        }
                    }
                    return;
                }
                let id = msg.id.clone();
                // A call's own messages go out as they come. Each is written
                // before its reply: the reply waits for the last of them, which
                // has come once the call lets go of its side.
                let (along, heard) = match calls {
                    true => {
                        let (along, heard) = mpsc::channel::<Message>(CALL_NOTES);
                        (Some(along), Some(heard))
                    }
                    false => (None, None),
                };
                let notes = async {
                    if let Some(heard) = heard {
                        hand_on_notes(heard, &replies, &room, cancel.as_ref()).await;
                    }
                };
                let caller = Caller {
                    along,
                    cancel: cancel.clone(),
                    ..Caller::default()
                };
                // The caller goes with the call: the notes end once its side,
                // which the caller holds, is let go.
                let answer = async {
                    let caller = caller;
                    gw.handle_from(msg, &caller).await
                };
                let (reply, ()) = tokio::join!(answer, notes);
                // A request its client gave up on is not answered.
                if cancel.as_ref().is_some_and(Cancellation::is_cancelled) {
                    return;
                }
                let reply = match reply {
                    Ok(reply) => reply,
                    Err(e) => {
                        id.map(|id| Message::error(id, -32603, format!("gateway error: {e}")))
                    }
                };
                if let Some(mut reply) = reply {
                    if offers {
                        offer_list_changed(&mut reply);
                    }
                    let _ = replies.send((reply.to_json_line(), None));
                }
            });
        }
        Ok::<_, anyhow::Error>(())
    }
    .await;
    // The client can be asked nothing more: each server's request waiting on
    // it is answered that it went away.
    drop(serving);
    {
        let mut asking = locked(&asking);
        asking.replies = None;
        asking.waiting.clear();
    }
    // Each listen stream ends with its completion result.
    ended.send_replace(true);
    // No word of a change after the client's end: the relay goes first, so
    // its sender is gone before the writer waits for the last.
    relay.abort();
    let _ = relay.await;
    // However reading ended, the requests already running finish, and are
    // answered and audited, before this returns: each holds a sender, so the
    // writer only runs dry once the last has replied.
    drop(replies);
    let written = writer.await?;
    reading?;
    written?;
    Ok(())
}

/// Carry a listen stream to a stdio client on `replies`: its
/// acknowledgement, and word of each change it asked for, each tagged with its
/// subscription. When the gateway ends it, or its transport does (the end of
/// the client's input), its completion result goes out, then the
/// `notifications/cancelled` with which, over stdio, a server says it tore a
/// stream down. A client that cancels it is sent nothing more, and one that
/// can no longer be written to is sent nothing at all.
///
/// One word of a change waits to be written at a time: a client that stops
/// reading is told of what changed meanwhile once it reads again, once for
/// each list, and costs no more than that while it does not. The word due
/// as it ends does not wait for that room, so a stream it does not read
/// still ends. Each line takes a place among the lines of the client's
/// streams (`streamed`), waiting for one if it must, so that streams it
/// opens and cancels without reading leave no more than those behind.
async fn carry(
    mut listening: Listening,
    replies: &mpsc::UnboundedSender<Line>,
    streamed: &Arc<Semaphore>,
    cancel: &Cancellation,
) {
    let room = Arc::new(Semaphore::new(1));
    // A place among the streams' lines, unless the stream is given up on or
    // its client can no longer be written to first.
    let line_place = || async {
        tokio::select! {
            biased;
            () = cancel.cancelled() => None,
            () = replies.closed() => None,
            place = Arc::clone(streamed).acquire_owned() => place.ok(),
        }
    };
    let line = |m: &Message, line: OwnedSemaphorePermit, place: Option<OwnedSemaphorePermit>| {
        let note = Note {
            _place: place,
            _line: Some(line),
            cancel: Some(cancel.clone()),
        };
        (m.to_json_line(), Some(note))
    };
    let Some(first) = line_place().await else {
        return;
    };
    if replies
        .send(line(&listening.acknowledged(), first, None))
        .is_err()
    {
        return;
    }
    let completion = loop {
        let place = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            () = replies.closed() => return,
            place = Arc::clone(&room).acquire_owned() => place.ok(),
            // What is due as it ends needs no room: it is one word of each
            // list at most.
            () = listening.ends() => None,
        };
        let heard = tokio::select! {
            biased;
            () = cancel.cancelled() => return,
            () = replies.closed() => return,
            heard = listening.next() => heard,
        };
        match heard {
            Heard::Told(told) => {
                let Some(at) = line_place().await else {
                    return;
                };
                if replies.send(line(&told, at, place)).is_err() {
                    return;
                }
            }
            Heard::Ended(completion) => break completion,
        }
    };
    for end in [completion, listening.torn_down()] {
        let Some(at) = line_place().await else {
            return;
        };
        if replies.send(line(&end, at, None)).is_err() {
            return;
        }
    }
}

/// Write each line for the client, a whole line at a time, but for a message
/// of a request given up on before stdout takes any of it: nothing more of a
/// request its client cancelled reaches it, even one that waits for a stdout
/// that is full. A line already begun is finished, so the next one starts
/// whole.
async fn write_lines<W>(
    mut queue: mpsc::UnboundedReceiver<Line>,
    mut output: W,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    while let Some((line, note)) = queue.recv().await {
        let cancel = note.as_ref().and_then(|note| note.cancel.as_ref());
        if cancel.is_some_and(Cancellation::is_cancelled) {
            continue;
        }
        let mut whole = line.into_bytes();
        whole.push(b'\n');
        let took = match cancel {
            Some(cancel) => tokio::select! {
                biased;
                () = cancel.cancelled() => continue,
                took = output.write(&whole) => took?,
            },
            None => output.write(&whole).await?,
        };
        if took == 0 {
            return Err(std::io::ErrorKind::WriteZero.into());
        }
        output.write_all(&whole[took..]).await?;
        output.flush().await?;
    }
    Ok(())
}

/// A request's turn to run: a slot, once one is free, unless its client gives
/// up on it first. `None` if it did.
async fn turn(
    slots: &Arc<Semaphore>,
    cancel: Option<&Cancellation>,
) -> Option<OwnedSemaphorePermit> {
    let free = Arc::clone(slots).acquire_owned();
    match cancel {
        None => free.await.ok(),
        Some(cancel) => tokio::select! {
            biased;
            () = cancel.cancelled() => None,
            slot = free => slot.ok(),
        },
    }
}

/// Refuse a request read past those waiting, at once, so that reading goes
/// on. Anything else past them is dropped, as stderr says.
fn refuse(msg: &Message, replies: &mpsc::UnboundedSender<Line>) {
    let busy = format!("{STDIO_INFLIGHT} requests are running and {STDIO_WAITING} waiting");
    match msg.id.clone().filter(|_| msg.is_request()) {
        Some(id) => {
            let refusal = Message::error(
                id,
                REFUSED,
                format!("MCPdef: {busy}; send it again once some are answered"),
            );
            let _ = replies.send((refusal.to_json_line(), None));
        }
        None => eprintln!("mcpdef: dropping a message: {busy}"),
    }
}

/// Whether `line` is a notification as JSON-RPC 2.0 has it: `"jsonrpc"` is
/// `"2.0"`, and there is no `id`, not even a null one, which [`Message`] reads
/// as none.
fn well_formed_notification(line: &str) -> bool {
    serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(line).is_ok_and(|frame| {
        frame.get("jsonrpc").and_then(serde_json::Value::as_str) == Some("2.0")
            && !frame.contains_key("id")
    })
}

/// Give up on the request a client's `notifications/cancelled` names, if it is
/// running. One already answered, or never sent, is no matter: the revision
/// lets a cancellation cross the answer on its way.
fn cancel_named(running: &Running, msg: &Message) {
    let named = msg
        .params
        .as_ref()
        .and_then(|params| params.get("requestId"))
        .and_then(|id| serde_json::from_value::<Id>(id.clone()).ok());
    let cancel = named.and_then(|id| {
        running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&id)
            .cloned()
    });
    if let Some(cancel) = cancel {
        cancel.cancel();
    }
}

/// A request in [`Running`] while it runs.
struct Tracked {
    running: Running,
    id: Id,
    cancel: Cancellation,
}

impl Tracked {
    fn start(running: &Running, id: Option<&Id>, cancel: Option<&Cancellation>) -> Option<Self> {
        let (id, cancel) = (id?.clone(), cancel?.clone());
        running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(id.clone(), cancel.clone());
        Some(Tracked {
            running: Arc::clone(running),
            id,
            cancel,
        })
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        let mut running = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        // Its own entry only: a client that sent another request under the
        // same id has that one running under it now.
        if running
            .get(&self.id)
            .is_some_and(|cancel| cancel.same(&self.cancel))
        {
            running.remove(&self.id);
        }
    }
}

/// Hand a call's own messages, as they come on `heard`, to the writer, until
/// the call lets go of its side. Each takes a place in `room`, which the
/// client's calls share, until it is written; with no place free, it is
/// dropped. A client slow to read its stdin then costs the gateway no more
/// than that, however much its upstreams say and however many calls it sends.
/// Once `cancel` gives up the call, what comes is dropped, and what waits is
/// not written.
async fn hand_on_notes(
    mut heard: mpsc::Receiver<Message>,
    replies: &mpsc::UnboundedSender<Line>,
    room: &Arc<Semaphore>,
    cancel: Option<&Cancellation>,
) {
    while let Some(message) = heard.recv().await {
        if cancel.is_some_and(Cancellation::is_cancelled) {
            continue;
        }
        if let Ok(place) = Arc::clone(room).try_acquire_owned() {
            let note = Note {
                _place: Some(place),
                _line: None,
                cancel: cancel.cloned(),
            };
            let _ = replies.send((message.to_json_line(), Some(note)));
        }
    }
}

/// Say in an `initialize` result that the server sends
/// `notifications/tools/list_changed`: over stdio it does.
fn offer_list_changed(reply: &mut Message) {
    let tools = reply
        .result
        .as_mut()
        .and_then(|result| result.get_mut("capabilities"))
        .and_then(|capabilities| capabilities.get_mut("tools"))
        .and_then(|tools| tools.as_object_mut());
    if let Some(tools) = tools {
        tools.insert("listChanged".into(), true.into());
    }
}

/// Tell the client each time what `tools/list` shows changes, from when it
/// says it is initialized: `ready` then holds what it showed. What changed
/// before then, its first `tools/list` shows it anyway.
async fn relay_list_changes(
    mut changes: watch::Receiver<u64>,
    mut ready: watch::Receiver<Option<u64>>,
    replies: mpsc::UnboundedSender<Line>,
) {
    let Ok(seen) = ready.wait_for(Option::is_some).await.map(|seen| *seen) else {
        return;
    };
    let notice = Message::notification(method::TOOLS_LIST_CHANGED, None).to_json_line();
    // A change between the client's word and this task's turn is told at once.
    if Some(*changes.borrow_and_update()) != seen && replies.send((notice.clone(), None)).is_err() {
        return;
    }
    while changes.changed().await.is_ok() {
        if replies.send((notice.clone(), None)).is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::time::Duration;

    fn progress(done: usize) -> Message {
        Message::notification(
            method::PROGRESS,
            Some(json!({ "progressToken": 1, "progress": done })),
        )
    }

    /// A call's `count` messages, all sent, its side let go.
    fn sent(count: usize) -> mpsc::Receiver<Message> {
        let (along, heard) = mpsc::channel(count.max(1));
        for done in 0..count {
            along.try_send(progress(done)).unwrap();
        }
        heard
    }

    #[tokio::test]
    async fn streams_opened_and_cancelled_unread_leave_no_more_lines_than_their_room() {
        let dir = tempfile::tempdir().unwrap();
        let ledger = mcpdef_audit::Ledger::open(dir.path().join("audit.log")).unwrap();
        let gw = Gateway::new(mcpdef_policy::Policy::new(), ledger, "agent:test");
        let listen = Message::request(
            Id::Num(1),
            method::SUBSCRIPTIONS_LISTEN,
            Some(json!({
                "_meta": { "io.modelcontextprotocol/protocolVersion": "2026-07-28" },
                "notifications": { "toolsListChanged": true },
            })),
        );
        // A client that reads nothing opens a stream and cancels it, time
        // and again.
        let (replies, queue) = mpsc::unbounded_channel::<Line>();
        let streamed = Arc::new(Semaphore::new(STDIO_STREAM_LINES));
        for _ in 0..STDIO_STREAM_LINES * 2 {
            let cancel = Cancellation::default();
            let caller = Caller {
                cancel: Some(cancel.clone()),
                ..Caller::default()
            };
            let listening = gw.listen(Id::Num(1), &listen, &caller).await.unwrap();
            let (replies, streamed) = (replies.clone(), Arc::clone(&streamed));
            let carried =
                tokio::spawn(async move { carry(listening, &replies, &streamed, &cancel).await });
            for _ in 0..8 {
                tokio::task::yield_now().await;
            }
            caller.cancel.as_ref().unwrap().cancel();
            tokio::time::timeout(Duration::from_secs(10), carried)
                .await
                .expect("the stream closes")
                .unwrap();
        }
        // What waits for it is no more than the streams' lines may be.
        assert_eq!(queue.len(), STDIO_STREAM_LINES);
        assert_eq!(gw.listening(), 0);
    }

    #[tokio::test]
    async fn a_line_given_up_on_before_stdout_takes_any_of_it_is_not_written() {
        use tokio::io::AsyncReadExt;
        let (output, mut read) = tokio::io::duplex(16);
        let (replies, queue) = mpsc::unbounded_channel::<Line>();
        let writer = tokio::spawn(write_lines(queue, output));
        // A line that fills stdout, then one whose request is given up on
        // while it waits for room.
        let full = "x".repeat(15);
        replies.send((full.clone(), None)).unwrap();
        let cancel = Cancellation::default();
        let note = Note {
            _place: None,
            _line: None,
            cancel: Some(cancel.clone()),
        };
        replies.send(("given up".into(), Some(note))).unwrap();
        replies.send(("last".into(), None)).unwrap();
        for _ in 0..16 {
            tokio::task::yield_now().await;
        }
        cancel.cancel();
        drop(replies);
        let mut written = String::new();
        read.read_to_string(&mut written).await.unwrap();
        writer.await.unwrap().unwrap();
        assert_eq!(written, format!("{full}\nlast\n"));
    }

    #[tokio::test]
    async fn a_calls_messages_past_those_waiting_to_be_written_are_dropped() {
        let (replies, mut queue) = mpsc::unbounded_channel();
        let room = Arc::new(Semaphore::new(CALL_NOTES));
        hand_on_notes(sent(CALL_NOTES * 10), &replies, &room, None).await;
        // Nothing has been written: the first of them wait, in order, and
        // the rest were dropped.
        let mut waiting = vec![];
        while let Ok((line, _place)) = queue.try_recv() {
            waiting.push(Message::from_json_line(&line).unwrap());
        }
        let said: Vec<_> = waiting
            .iter()
            .map(|m| m.params.clone().unwrap()["progress"].clone())
            .collect();
        assert_eq!(
            said,
            (0..CALL_NOTES).map(|done| json!(done)).collect::<Vec<_>>()
        );
    }

    #[tokio::test]
    async fn the_calls_of_a_client_that_reads_nothing_share_one_room() {
        let (replies, mut queue) = mpsc::unbounded_channel();
        let room = Arc::new(Semaphore::new(CALL_NOTES));
        // One call after another, each finished, none of it read.
        for _ in 0..10 {
            hand_on_notes(sent(CALL_NOTES / 2 + 1), &replies, &room, None).await;
        }
        let mut waiting = 0;
        while queue.try_recv().is_ok() {
            waiting += 1;
        }
        assert_eq!(waiting, CALL_NOTES);
    }

    /// A call's messages, as [`sent`] has them, under `token`.
    fn sent_under(token: &str, count: usize) -> mpsc::Receiver<Message> {
        let (along, heard) = mpsc::channel(count.max(1));
        for done in 0..count {
            let progress = json!({ "progressToken": token, "progress": done });
            along
                .try_send(Message::notification(method::PROGRESS, Some(progress)))
                .unwrap();
        }
        heard
    }

    #[tokio::test]
    async fn a_given_up_calls_messages_still_waiting_are_not_written() {
        let (replies, queue) = mpsc::unbounded_channel();
        let room = Arc::new(Semaphore::new(CALL_NOTES));
        let (given_up, going_on) = (Cancellation::default(), Cancellation::default());
        hand_on_notes(sent_under("given up", 2), &replies, &room, Some(&given_up)).await;
        hand_on_notes(sent_under("going on", 1), &replies, &room, Some(&going_on)).await;
        let reply = Message::result(Id::Num(7), json!({}));
        let _ = replies.send((reply.to_json_line(), None));
        // Given up on while its messages wait, behind a client slow to read.
        given_up.cancel();
        drop(replies);
        let mut written = Vec::new();
        write_lines(queue, &mut written).await.unwrap();
        let written: Vec<Message> = String::from_utf8(written)
            .unwrap()
            .lines()
            .map(|line| Message::from_json_line(line).unwrap())
            .collect();
        assert_eq!(written.len(), 2, "{written:?}");
        assert_eq!(
            written[0].params.as_ref().unwrap()["progressToken"],
            "going on"
        );
        assert_eq!(written[1], reply);
        // Every place is given back, written or not.
        assert_eq!(room.available_permits(), CALL_NOTES);
    }

    #[tokio::test]
    async fn what_a_given_up_call_says_next_is_dropped() {
        let (replies, mut queue) = mpsc::unbounded_channel();
        let room = Arc::new(Semaphore::new(CALL_NOTES));
        let given_up = Cancellation::default();
        given_up.cancel();
        hand_on_notes(sent(3), &replies, &room, Some(&given_up)).await;
        assert!(queue.try_recv().is_err());
        assert_eq!(room.available_permits(), CALL_NOTES);
    }

    #[test]
    fn a_notification_has_no_id_and_is_json_rpc_2() {
        let cancel = r#""method":"notifications/cancelled","params":{"requestId":1}"#;
        assert!(well_formed_notification(&format!(
            r#"{{"jsonrpc":"2.0",{cancel}}}"#
        )));
        for malformed in [
            format!(r#"{{"jsonrpc":"2.0","id":null,{cancel}}}"#),
            format!(r#"{{"jsonrpc":"2.0","id":3,{cancel}}}"#),
            format!(r#"{{"jsonrpc":"1.0",{cancel}}}"#),
            format!(r#"{{{cancel}}}"#),
        ] {
            assert!(!well_formed_notification(&malformed), "{malformed}");
        }
    }

    #[tokio::test]
    async fn a_client_that_keeps_up_hears_them_all() {
        let (along, heard) = mpsc::channel(1);
        let (replies, mut queue) = mpsc::unbounded_channel();
        let room = Arc::new(Semaphore::new(CALL_NOTES));
        tokio::spawn(async move { hand_on_notes(heard, &replies, &room, None).await });
        for done in 0..CALL_NOTES * 3 {
            along.send(progress(done)).await.unwrap();
            // Written, and its place given back, before the next comes.
            let line = tokio::time::timeout(Duration::from_secs(10), queue.recv()).await;
            let (line, place) = line.unwrap().unwrap();
            drop(place);
            let note = Message::from_json_line(&line).unwrap();
            assert_eq!(note.params.unwrap()["progress"], done);
        }
    }
}
